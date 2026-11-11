//! A device's long-term Olm account and its published key bundle.
//!
//! Each device owns one [`DeviceAccount`]: a Curve25519 identity (Olm key
//! agreement) and an Ed25519 identity (signatures). It publishes a signed
//! [`DeviceKeys`] bundle plus signed one-time keys; senders verify those
//! signatures against the Ed25519 key they pinned for the device, so the
//! server can relay keys but cannot substitute its own.

use serde::{Deserialize, Serialize};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, PreKeyMessage, SessionConfig};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};

use crate::error::{E2eeError, Result};
use crate::olm_channel::OlmChannel;

/// Version of the signed key-bundle format.
pub const DEVICE_KEYS_VERSION: u32 = 1;

/// Public identity of a device, as published to (and relayed by) the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeys {
    pub v: u32,
    pub user_id: String,
    pub device_id: String,
    /// Curve25519 identity key (base64, unpadded).
    pub curve25519: String,
    /// Ed25519 identity key (base64, unpadded).
    pub ed25519: String,
    /// Ed25519 signature over [`DeviceKeys::canonical`].
    pub signature: String,
}

/// The exact bytes a device signs for its key bundle. Field order is fixed by
/// this struct, so every client (all built from this crate) agrees on it.
#[derive(Serialize)]
struct DeviceKeysSigningInput<'a> {
    v: u32,
    user_id: &'a str,
    device_id: &'a str,
    curve25519: &'a str,
    ed25519: &'a str,
}

impl DeviceKeys {
    fn canonical(&self) -> Vec<u8> {
        serde_json::to_vec(&DeviceKeysSigningInput {
            v: self.v,
            user_id: &self.user_id,
            device_id: &self.device_id,
            curve25519: &self.curve25519,
            ed25519: &self.ed25519,
        })
        .expect("serializing a struct of strings cannot fail")
    }

    /// Check the bundle is self-consistent and signed by its own Ed25519 key.
    ///
    /// This proves the bundle was produced by the holder of that Ed25519 key;
    /// whether that key is the *right* one for `user_id`/`device_id` is a
    /// trust decision (pinning / verification) made by the caller.
    pub fn verify(&self) -> Result<()> {
        if self.v != DEVICE_KEYS_VERSION {
            return Err(E2eeError::UnsupportedVersion(self.v));
        }
        Curve25519PublicKey::from_base64(&self.curve25519)
            .map_err(|e| E2eeError::InvalidKey(e.to_string()))?;
        let ed25519 = parse_ed25519(&self.ed25519)?;
        verify_signature(&ed25519, &self.canonical(), &self.signature)
    }
}

impl DeviceKeys {
    /// Bytes a device signs with its *v2 device identity* (the Ed25519 key
    /// behind the safety fingerprint users verify) to vouch for this v3
    /// bundle. Verifying that device then also verifies its v3 keys, and the
    /// server cannot pair a verified device with v3 keys it chose itself.
    /// Web (`lib/e2ee/v3.ts`) and mobile (`v3_engine.dart`) build the same
    /// string; keep them in sync.
    ///
    /// The label is the protocol's original one (from before the project
    /// was named Synvora) and is fixed: every published bundle is vouched for
    /// over it, so changing it would invalidate all of them.
    pub fn identity_signing_input(&self) -> String {
        format!(
            "hearth-e2ee/v3-device-keys/1\n{}\n{}\n{}\n{}",
            self.user_id, self.device_id, self.curve25519, self.ed25519
        )
    }
}

/// A one-time key, signed by the device's Ed25519 identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOneTimeKey {
    pub key_id: String,
    /// Curve25519 public key (base64, unpadded).
    pub key: String,
    pub signature: String,
}

#[derive(Serialize)]
struct OneTimeKeySigningInput<'a> {
    user_id: &'a str,
    device_id: &'a str,
    key_id: &'a str,
    key: &'a str,
}

impl SignedOneTimeKey {
    fn canonical(&self, user_id: &str, device_id: &str) -> Vec<u8> {
        serde_json::to_vec(&OneTimeKeySigningInput {
            user_id,
            device_id,
            key_id: &self.key_id,
            key: &self.key,
        })
        .expect("serializing a struct of strings cannot fail")
    }

    /// Verify this key was signed by `device` (whose bundle the caller has
    /// already verified and trusts).
    pub fn verify_for(&self, device: &DeviceKeys) -> Result<()> {
        let ed25519 = parse_ed25519(&device.ed25519)?;
        verify_signature(
            &ed25519,
            &self.canonical(&device.user_id, &device.device_id),
            &self.signature,
        )
    }
}

/// This device's private Olm account.
pub struct DeviceAccount {
    account: Account,
    user_id: String,
    device_id: String,
}

/// Persisted form: ids in clear (not secret), the account encrypted by
/// vodozemac's own pickle encryption under the device's pickle key.
#[derive(Serialize, Deserialize)]
struct DeviceAccountPickle {
    user_id: String,
    device_id: String,
    account: String,
}

impl DeviceAccount {
    pub fn new(user_id: impl Into<String>, device_id: impl Into<String>) -> Self {
        Self {
            account: Account::new(),
            user_id: user_id.into(),
            device_id: device_id.into(),
        }
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn curve25519_key(&self) -> String {
        self.account.curve25519_key().to_base64()
    }

    pub fn ed25519_key(&self) -> String {
        self.account.ed25519_key().to_base64()
    }

    /// The signed bundle to publish for this device.
    pub fn device_keys(&self) -> DeviceKeys {
        let mut keys = DeviceKeys {
            v: DEVICE_KEYS_VERSION,
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            curve25519: self.curve25519_key(),
            ed25519: self.ed25519_key(),
            signature: String::new(),
        };
        keys.signature = self.account.sign(keys.canonical()).to_base64();
        keys
    }

    /// Generate `count` fresh one-time keys and return them signed, ready to
    /// upload. Call [`DeviceAccount::mark_keys_as_published`] once uploaded.
    pub fn generate_one_time_keys(&mut self, count: usize) -> Vec<SignedOneTimeKey> {
        self.account.generate_one_time_keys(count);
        self.unpublished_one_time_keys()
    }

    /// Signed one-time keys not yet marked as published.
    pub fn unpublished_one_time_keys(&self) -> Vec<SignedOneTimeKey> {
        let mut keys: Vec<SignedOneTimeKey> = self
            .account
            .one_time_keys()
            .into_iter()
            .map(|(key_id, key)| {
                let mut signed = SignedOneTimeKey {
                    key_id: key_id.to_base64(),
                    key: key.to_base64(),
                    signature: String::new(),
                };
                signed.signature = self
                    .account
                    .sign(signed.canonical(&self.user_id, &self.device_id))
                    .to_base64();
                signed
            })
            .collect();
        keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        keys
    }

    pub fn mark_keys_as_published(&mut self) {
        self.account.mark_keys_as_published();
    }

    /// How many one-time keys the server can still hand out for us (the
    /// caller tops up when this runs low).
    pub fn max_one_time_keys(&self) -> usize {
        self.account.max_number_of_one_time_keys()
    }

    /// Start an Olm channel to another device, from its verified bundle and a
    /// one-time key claimed from the server (verified against that bundle).
    pub fn open_channel(
        &self,
        recipient: &DeviceKeys,
        one_time_key: &SignedOneTimeKey,
    ) -> Result<OlmChannel> {
        recipient.verify()?;
        one_time_key.verify_for(recipient)?;
        let identity = Curve25519PublicKey::from_base64(&recipient.curve25519)
            .map_err(|e| E2eeError::InvalidKey(e.to_string()))?;
        let otk = Curve25519PublicKey::from_base64(&one_time_key.key)
            .map_err(|e| E2eeError::InvalidKey(e.to_string()))?;
        let session = self
            .account
            .create_outbound_session(SessionConfig::version_1(), identity, otk)
            .map_err(|e| E2eeError::Session(e.to_string()))?;
        Ok(OlmChannel::new(session, recipient.clone()))
    }

    /// Accept the first (pre-key) message of a channel opened by `sender`.
    /// Returns the channel and the decrypted bytes of that first message.
    pub fn accept_channel(
        &mut self,
        sender: &DeviceKeys,
        message_type: usize,
        body_base64: &str,
    ) -> Result<(OlmChannel, Vec<u8>)> {
        sender.verify()?;
        let identity = Curve25519PublicKey::from_base64(&sender.curve25519)
            .map_err(|e| E2eeError::InvalidKey(e.to_string()))?;
        let bytes = decode_b64(body_base64)?;
        let message = OlmMessage::from_parts(message_type, &bytes)
            .map_err(|e| E2eeError::Malformed(e.to_string()))?;
        let OlmMessage::PreKey(pre_key) = message else {
            return Err(E2eeError::Session(
                "expected a pre-key message to open a channel".into(),
            ));
        };
        let pre_key: PreKeyMessage = pre_key;
        let created = self
            .account
            .create_inbound_session(SessionConfig::version_1(), identity, &pre_key)
            .map_err(|e| E2eeError::Session(e.to_string()))?;
        Ok((
            OlmChannel::new(created.session, sender.clone()),
            created.plaintext,
        ))
    }

    /// Serialize the account, encrypted with a 32-byte key held in the
    /// platform's secure storage (Keychain / Keystore / non-extractable
    /// WebCrypto key on the web).
    pub fn pickle(&self, pickle_key: &[u8; 32]) -> Result<String> {
        let pickle = DeviceAccountPickle {
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            account: self.account.pickle().encrypt(pickle_key),
        };
        serde_json::to_string(&pickle).map_err(|e| E2eeError::Pickle(e.to_string()))
    }

    pub fn from_pickle(pickled: &str, pickle_key: &[u8; 32]) -> Result<Self> {
        let pickle: DeviceAccountPickle =
            serde_json::from_str(pickled).map_err(|e| E2eeError::Pickle(e.to_string()))?;
        let account = AccountPickle::from_encrypted(&pickle.account, pickle_key)
            .map_err(|e| E2eeError::Pickle(e.to_string()))?;
        Ok(Self {
            account: Account::from_pickle(account),
            user_id: pickle.user_id,
            device_id: pickle.device_id,
        })
    }
}

pub(crate) fn parse_ed25519(value: &str) -> Result<Ed25519PublicKey> {
    Ed25519PublicKey::from_base64(value).map_err(|e| E2eeError::InvalidKey(e.to_string()))
}

pub(crate) fn verify_signature(
    key: &Ed25519PublicKey,
    message: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let signature =
        Ed25519Signature::from_base64(signature_b64).map_err(|_| E2eeError::BadSignature)?;
    key.verify(message, &signature)
        .map_err(|_| E2eeError::BadSignature)
}

pub(crate) fn decode_b64(value: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(value.trim_end_matches('='))
        .map_err(|e| E2eeError::Malformed(e.to_string()))
}

pub(crate) fn encode_b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
}
