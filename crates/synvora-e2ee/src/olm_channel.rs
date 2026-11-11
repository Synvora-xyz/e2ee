//! Olm (Double Ratchet) channels between two devices.
//!
//! Used for device-to-device payloads only: Megolm room keys, history exports,
//! voice room keys, device transfer. Every payload is wrapped in a
//! [`ToDeviceEnvelope`] naming sender *and* recipient inside the ciphertext, so
//! a relay can neither re-address a payload to another device nor attribute it
//! to a different sender.

use serde::{Deserialize, Serialize};
use vodozemac::olm::{OlmMessage, Session, SessionPickle};

use crate::device::{decode_b64, encode_b64, DeviceAccount, DeviceKeys};
use crate::error::{E2eeError, Result};

pub const TO_DEVICE_VERSION: u32 = 1;

/// Wire form of one Olm message (what the server queues for the recipient).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OlmCiphertext {
    /// 0 = pre-key (first message of a channel), 1 = normal.
    pub message_type: usize,
    /// Base64 (unpadded) Olm message body.
    pub body: String,
}

/// Plaintext inside every Olm message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToDeviceEnvelope {
    pub v: u32,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub sender_ed25519: String,
    pub recipient_user_id: String,
    pub recipient_device_id: String,
    pub recipient_ed25519: String,
    /// Payload kind, e.g. `room_key`, `forwarded_room_keys`, `voice_key`.
    pub kind: String,
    pub content: serde_json::Value,
}

/// A decrypted, validated device-to-device payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToDeviceMessage {
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub kind: String,
    pub content: serde_json::Value,
}

pub struct OlmChannel {
    session: Session,
    peer: DeviceKeys,
}

#[derive(Serialize, Deserialize)]
struct OlmChannelPickle {
    peer: DeviceKeys,
    session: String,
}

impl OlmChannel {
    pub(crate) fn new(session: Session, peer: DeviceKeys) -> Self {
        Self { session, peer }
    }

    pub fn session_id(&self) -> String {
        self.session.session_id()
    }

    pub fn peer(&self) -> &DeviceKeys {
        &self.peer
    }

    /// Encrypt `content` for the peer device.
    pub fn encrypt(
        &mut self,
        me: &DeviceAccount,
        kind: &str,
        content: serde_json::Value,
    ) -> Result<OlmCiphertext> {
        let envelope = ToDeviceEnvelope {
            v: TO_DEVICE_VERSION,
            sender_user_id: me.user_id().to_string(),
            sender_device_id: me.device_id().to_string(),
            sender_ed25519: me.ed25519_key(),
            recipient_user_id: self.peer.user_id.clone(),
            recipient_device_id: self.peer.device_id.clone(),
            recipient_ed25519: self.peer.ed25519.clone(),
            kind: kind.to_string(),
            content,
        };
        let plaintext =
            serde_json::to_vec(&envelope).map_err(|e| E2eeError::Malformed(e.to_string()))?;
        let message = self
            .session
            .encrypt(plaintext)
            .map_err(|e| E2eeError::Session(e.to_string()))?;
        let (message_type, body) = message.to_parts();
        Ok(OlmCiphertext {
            message_type,
            body: encode_b64(&body),
        })
    }

    /// Decrypt a message from the peer on an established channel.
    pub fn decrypt(
        &mut self,
        me: &DeviceAccount,
        ciphertext: &OlmCiphertext,
    ) -> Result<ToDeviceMessage> {
        let bytes = decode_b64(&ciphertext.body)?;
        let message = OlmMessage::from_parts(ciphertext.message_type, &bytes)
            .map_err(|e| E2eeError::Malformed(e.to_string()))?;
        let plaintext = self
            .session
            .decrypt(&message)
            .map_err(|e| E2eeError::Decryption(e.to_string()))?;
        validate_to_device(me, &self.peer, &plaintext)
    }

    pub fn pickle(&self, pickle_key: &[u8; 32]) -> Result<String> {
        serde_json::to_string(&OlmChannelPickle {
            peer: self.peer.clone(),
            session: self.session.pickle().encrypt(pickle_key),
        })
        .map_err(|e| E2eeError::Pickle(e.to_string()))
    }

    pub fn from_pickle(pickled: &str, pickle_key: &[u8; 32]) -> Result<Self> {
        let pickle: OlmChannelPickle =
            serde_json::from_str(pickled).map_err(|e| E2eeError::Pickle(e.to_string()))?;
        let session = SessionPickle::from_encrypted(&pickle.session, pickle_key)
            .map_err(|e| E2eeError::Pickle(e.to_string()))?;
        Ok(Self {
            session: Session::from_pickle(session),
            peer: pickle.peer,
        })
    }
}

/// Check that decrypted Olm bytes are a well-formed envelope from `sender`
/// addressed to `me`. Olm already authenticates the *channel* (3DH binds both
/// Curve25519 identities); this binds the *claimed* identities inside the
/// payload to that channel.
pub fn validate_to_device(
    me: &DeviceAccount,
    sender: &DeviceKeys,
    plaintext: &[u8],
) -> Result<ToDeviceMessage> {
    let envelope: ToDeviceEnvelope =
        serde_json::from_slice(plaintext).map_err(|e| E2eeError::Malformed(e.to_string()))?;
    if envelope.v != TO_DEVICE_VERSION {
        return Err(E2eeError::UnsupportedVersion(envelope.v));
    }
    if envelope.recipient_user_id != me.user_id()
        || envelope.recipient_device_id != me.device_id()
        || envelope.recipient_ed25519 != me.ed25519_key()
    {
        return Err(E2eeError::WrongRecipient);
    }
    if envelope.sender_user_id != sender.user_id
        || envelope.sender_device_id != sender.device_id
        || envelope.sender_ed25519 != sender.ed25519
    {
        return Err(E2eeError::SenderMismatch);
    }
    Ok(ToDeviceMessage {
        sender_user_id: envelope.sender_user_id,
        sender_device_id: envelope.sender_device_id,
        kind: envelope.kind,
        content: envelope.content,
    })
}
