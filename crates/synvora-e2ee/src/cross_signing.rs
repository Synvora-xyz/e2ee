//! Cross-signing (ADR 0003, option B): one identity per account instead of
//! one per device.
//!
//! Each account has three Ed25519 keys:
//! * **master** — the account's identity. Contacts verify it once (the
//!   contact safety code v3 is computed over master keys), and it signs the
//!   two keys below.
//! * **self-signing** — signs each of the account's own devices
//!   (`device_id`, v2 identity key, message public key). The v2 identity in
//!   turn signs the device's v3 bundle, so one chain covers every key a
//!   message can be encrypted to.
//! * **user-signing** — signs the master keys of contacts the user verified.
//!   Those signatures are only meaningful to the signer.
//!
//! A device additionally *endorses* its account's master key with its v2
//! identity, so a contact who verified that device the old way (per device)
//! can tell the master key is really its owner's.
//!
//! Everything here is pure: callers fetch the published keys and signatures
//! from the server (an untrusted relay) and keep the private keys in the
//! platform's secure storage. Trust starts from the master key a device
//! *anchored* itself — by creating it, by restoring it from the passphrase
//! backup, or by comparing a device-approval code with an approved device —
//! never from what the server says.
//!
//! Every signed string starts with a domain tag and joins fields with `\n`;
//! fields are decimal ids and base64 keys, which cannot contain `\n`, so no
//! two different inputs produce the same bytes.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use vodozemac::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};

use crate::error::{E2eeError, Result};

/// Version of the published key format.
pub const CROSS_SIGNING_VERSION: u32 = 1;

const SELF_SIGNING_TAG: &str = "synvora-xsign/1/self-signing";
const USER_SIGNING_TAG: &str = "synvora-xsign/1/user-signing";
const DEVICE_TAG: &str = "synvora-xsign/1/device";
const USER_TAG: &str = "synvora-xsign/1/user";
const ENDORSEMENT_TAG: &str = "synvora-xsign/1/master-endorsement";
const DEVICE_LIST_TAG: &str = "synvora-xsign/2/device-list";

pub const CONTACT_CODE_DOMAIN_V3: &str = "synvora-contact-safety-v3";
pub const CONTACT_QR_PREFIX_V3: &str = "synvora-verify:2:";
/// Contact safety code over the two accounts' device lists too (see
/// [`contact_code`]).
pub const CONTACT_CODE_DOMAIN_V4: &str = "synvora-contact-safety-v4";
pub const CONTACT_QR_PREFIX_V4: &str = "synvora-verify:3:";
pub const DEVICE_CODE_DOMAIN: &str = "synvora-device-approval-v1";
pub const DEVICE_QR_PREFIX: &str = "synvora-device:1:";
/// Device-approval code over the account's device list too (see
/// [`device_code`]).
pub const DEVICE_CODE_DOMAIN_V2: &str = "synvora-device-approval-v2";
pub const DEVICE_QR_PREFIX_V2: &str = "synvora-device:2:";

/* ───────────────────────── field checks ───────────────────────── */

fn is_decimal_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit())
}

/// Standard-alphabet base64, padded or not (keys from every client).
fn is_base64(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

fn check_id(value: &str, name: &str) -> Result<()> {
    if is_decimal_id(value) {
        Ok(())
    } else {
        Err(E2eeError::Malformed(format!("invalid {name}")))
    }
}

fn check_key(value: &str, name: &str) -> Result<()> {
    if is_base64(value, 64) {
        Ok(())
    } else {
        Err(E2eeError::Malformed(format!("invalid {name}")))
    }
}

/// A device's RSA message key (SPKI, base64) may be absent (empty) right
/// after registration; when present it is a base64 string.
fn check_message_key(value: &str) -> Result<()> {
    if value.is_empty() || is_base64(value, 4096) {
        Ok(())
    } else {
        Err(E2eeError::Malformed("invalid message key".into()))
    }
}

fn parse_public(value: &str) -> Result<Ed25519PublicKey> {
    Ed25519PublicKey::from_base64(value.trim_end_matches('='))
        .map_err(|e| E2eeError::InvalidKey(e.to_string()))
}

fn verify(key: &str, message: &str, signature: &str) -> bool {
    let Ok(key) = parse_public(key) else {
        return false;
    };
    let Ok(signature) = Ed25519Signature::from_base64(signature.trim_end_matches('=')) else {
        return false;
    };
    key.verify(message.as_bytes(), &signature).is_ok()
}

/// A v2 device identity: raw Ed25519 in standard (padded) base64.
pub(crate) fn verify_v2_identity(identity_key: &str, message: &str, signature: &str) -> bool {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
    let (Ok(key), Ok(signature)) = (
        engine.decode(identity_key.trim().trim_end_matches('=')),
        engine.decode(signature.trim().trim_end_matches('=')),
    ) else {
        return false;
    };
    let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (
        Ed25519PublicKey::from_slice(&key),
        Ed25519Signature::from_slice(&signature),
    ) else {
        return false;
    };
    key.verify(message.as_bytes(), &signature).is_ok()
}

/* ───────────────────────── signing inputs ───────────────────────── */

fn self_signing_input(user_id: &str, master: &str, self_signing: &str) -> String {
    format!("{SELF_SIGNING_TAG}\n{user_id}\n{master}\n{self_signing}")
}

fn user_signing_input(user_id: &str, master: &str, user_signing: &str) -> String {
    format!("{USER_SIGNING_TAG}\n{user_id}\n{master}\n{user_signing}")
}

/// One device as committed to by the self-signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDevice {
    pub device_id: String,
    /// v2 Ed25519 identity (standard base64), which also signs the v3 bundle.
    pub identity_key: String,
    /// RSA-OAEP message public key (SPKI, base64); empty if not yet set.
    #[serde(default)]
    pub message_key: String,
}

impl SignedDevice {
    fn check(&self) -> Result<()> {
        check_id(&self.device_id, "device id")?;
        check_key(&self.identity_key, "identity key")?;
        check_message_key(&self.message_key)
    }
}

fn device_input(user_id: &str, self_signing: &str, device: &SignedDevice) -> String {
    format!(
        "{DEVICE_TAG}\n{user_id}\n{self_signing}\n{}\n{}\n{}",
        device.device_id, device.identity_key, device.message_key
    )
}

fn user_input(signer: &str, user_signing: &str, target: &str, target_master: &str) -> String {
    format!("{USER_TAG}\n{signer}\n{user_signing}\n{target}\n{target_master}")
}

/// What a device signs with its v2 identity to endorse its account's master
/// key. Clients sign it themselves (the web never exports that key).
pub fn master_endorsement_input(user_id: &str, device_id: &str, master: &str) -> Result<String> {
    check_id(user_id, "user id")?;
    check_id(device_id, "device id")?;
    check_key(master, "master key")?;
    Ok(format!(
        "{ENDORSEMENT_TAG}\n{user_id}\n{device_id}\n{master}"
    ))
}

/* ───────────────────────── keys ───────────────────────── */

/// The published half: public keys plus the master's signatures over the
/// other two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossSigningPublic {
    pub v: u32,
    pub user_id: String,
    pub master_key: String,
    pub self_signing_key: String,
    pub self_signing_signature: String,
    pub user_signing_key: String,
    pub user_signing_signature: String,
}

impl CrossSigningPublic {
    /// Well-formed, for `user_id`, and both sub-keys signed by the master.
    pub fn verify(&self, user_id: &str) -> Result<()> {
        if self.v != CROSS_SIGNING_VERSION {
            return Err(E2eeError::UnsupportedVersion(self.v));
        }
        check_id(&self.user_id, "user id")?;
        if self.user_id != user_id {
            return Err(E2eeError::Malformed("keys of another user".into()));
        }
        for (key, name) in [
            (&self.master_key, "master key"),
            (&self.self_signing_key, "self-signing key"),
            (&self.user_signing_key, "user-signing key"),
        ] {
            check_key(key, name)?;
            parse_public(key)?;
        }
        if self.master_key == self.self_signing_key
            || self.master_key == self.user_signing_key
            || self.self_signing_key == self.user_signing_key
        {
            return Err(E2eeError::Malformed(
                "cross-signing keys must differ".into(),
            ));
        }
        let ssk = self_signing_input(user_id, &self.master_key, &self.self_signing_key);
        let usk = user_signing_input(user_id, &self.master_key, &self.user_signing_key);
        if verify(&self.master_key, &ssk, &self.self_signing_signature)
            && verify(&self.master_key, &usk, &self.user_signing_signature)
        {
            Ok(())
        } else {
            Err(E2eeError::BadSignature)
        }
    }

    /// Whether `signature` by this account's self-signing key covers `device`.
    pub fn device_signature_valid(&self, device: &SignedDevice, signature: &str) -> bool {
        device.check().is_ok()
            && verify(
                &self.self_signing_key,
                &device_input(&self.user_id, &self.self_signing_key, device),
                signature,
            )
    }

    /// Whether `signature` by this account's user-signing key covers
    /// `target_user_id`'s master key `target_master`.
    pub fn user_signature_valid(
        &self,
        target_user_id: &str,
        target_master: &str,
        signature: &str,
    ) -> bool {
        is_decimal_id(target_user_id)
            && is_base64(target_master, 64)
            && verify(
                &self.user_signing_key,
                &user_input(
                    &self.user_id,
                    &self.user_signing_key,
                    target_user_id,
                    target_master,
                ),
                signature,
            )
    }
}

/// Whether `device_id`'s v2 identity endorsed `master` for `user_id`.
pub fn master_endorsement_valid(
    user_id: &str,
    device_id: &str,
    identity_key: &str,
    master: &str,
    signature: &str,
) -> bool {
    master_endorsement_input(user_id, device_id, master)
        .map(|input| verify_v2_identity(identity_key, &input, signature))
        .unwrap_or(false)
}

/// The private half, held by the account's approved devices (and in the
/// passphrase backup). Serialized only to move it between those places.
pub struct CrossSigningSecrets {
    master: Ed25519SecretKey,
    self_signing: Ed25519SecretKey,
    user_signing: Ed25519SecretKey,
}

#[derive(Serialize, Deserialize)]
struct SecretsWire {
    v: u32,
    master: String,
    self_signing: String,
    user_signing: String,
}

impl CrossSigningSecrets {
    pub fn generate() -> Self {
        Self {
            master: Ed25519SecretKey::new(),
            self_signing: Ed25519SecretKey::new(),
            user_signing: Ed25519SecretKey::new(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&SecretsWire {
            v: CROSS_SIGNING_VERSION,
            master: self.master.to_base64(),
            self_signing: self.self_signing.to_base64(),
            user_signing: self.user_signing.to_base64(),
        })
        .expect("serializing a struct of strings cannot fail")
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let wire: SecretsWire =
            serde_json::from_str(text).map_err(|e| E2eeError::Malformed(e.to_string()))?;
        if wire.v != CROSS_SIGNING_VERSION {
            return Err(E2eeError::UnsupportedVersion(wire.v));
        }
        let parse = |value: &str| {
            Ed25519SecretKey::from_base64(value).map_err(|e| E2eeError::InvalidKey(e.to_string()))
        };
        Ok(Self {
            master: parse(&wire.master)?,
            self_signing: parse(&wire.self_signing)?,
            user_signing: parse(&wire.user_signing)?,
        })
    }

    /// Key material for sealing the account's identity records
    /// (`identity_records`): only approved devices hold it.
    pub(crate) fn user_signing_seed(&self) -> Box<[u8; 32]> {
        self.user_signing.to_bytes()
    }

    pub fn master_key(&self) -> String {
        self.master.public_key().to_base64()
    }

    /// The published half for `user_id` (deterministic: Ed25519 signatures
    /// are, so the same secrets always give the same bundle).
    pub fn public(&self, user_id: &str) -> Result<CrossSigningPublic> {
        check_id(user_id, "user id")?;
        let master = self.master_key();
        let self_signing = self.self_signing.public_key().to_base64();
        let user_signing = self.user_signing.public_key().to_base64();
        Ok(CrossSigningPublic {
            v: CROSS_SIGNING_VERSION,
            user_id: user_id.to_string(),
            self_signing_signature: self
                .master
                .sign(self_signing_input(user_id, &master, &self_signing).as_bytes())
                .to_base64(),
            user_signing_signature: self
                .master
                .sign(user_signing_input(user_id, &master, &user_signing).as_bytes())
                .to_base64(),
            master_key: master,
            self_signing_key: self_signing,
            user_signing_key: user_signing,
        })
    }

    /// Whether these are the private keys of `public` — how a device checks
    /// keys it received (backup, another device) against the master key it
    /// anchored. All three must match; a partial match is rejected.
    pub fn matches(&self, public: &CrossSigningPublic) -> bool {
        self.public(&public.user_id)
            .map(|own| own == *public)
            .unwrap_or(false)
    }

    /// Sign one of this account's devices with the self-signing key.
    pub fn sign_device(&self, user_id: &str, device: &SignedDevice) -> Result<String> {
        check_id(user_id, "user id")?;
        device.check()?;
        let ssk = self.self_signing.public_key().to_base64();
        Ok(self
            .self_signing
            .sign(device_input(user_id, &ssk, device).as_bytes())
            .to_base64())
    }

    /// Sign a verified contact's master key with the user-signing key.
    pub fn sign_user(
        &self,
        signer_user_id: &str,
        target_user_id: &str,
        target_master: &str,
    ) -> Result<String> {
        check_id(signer_user_id, "user id")?;
        check_id(target_user_id, "target user id")?;
        check_key(target_master, "target master key")?;
        parse_public(target_master)?;
        if signer_user_id == target_user_id {
            return Err(E2eeError::Malformed(
                "cannot sign yourself as a contact".into(),
            ));
        }
        let usk = self.user_signing.public_key().to_base64();
        Ok(self
            .user_signing
            .sign(user_input(signer_user_id, &usk, target_user_id, target_master).as_bytes())
            .to_base64())
    }
}

/* ───────────────────────── device list ───────────────────────── */

/// One device in an account's device list: its id and v2 identity key (the
/// key that signs its messages and its v3 bundle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceListEntry {
    pub device_id: String,
    pub identity_key: String,
}

/// The fields of a [`DeviceList`] that are signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceListBody {
    pub version: u64,
    /// Hash of the previous list ([`device_list_hash`]); none only for
    /// version 1.
    pub parent: Option<String>,
    /// The device that made this version. It must be current in the
    /// previous version (in its own list for version 1) and signs it with its
    /// own identity key, which no other device holds.
    pub author: DeviceListEntry,
    /// Current devices, sorted by id.
    pub devices: Vec<DeviceListEntry>,
    /// Every device ever removed, sorted by id; only ever grows.
    pub revoked: Vec<DeviceListEntry>,
}

/// The account's devices, as stated by one of them.
///
/// The account's private keys are shared by its approved devices, so a
/// self-signing signature alone proves nothing about *which* device speaks:
/// a stolen device holds those keys too. Each version is therefore also
/// signed by its author device's own identity key, the author must be
/// current in the version before, and versions form a hash chain whose
/// revocations only grow. A removed device can then neither re-admit itself
/// nor rewrite the list after its removal; clients that saw a version detect
/// a different list at the same version (a fork) or an older one (a
/// rollback). Limit: a client that never saw the newer versions can be shown
/// a fork from before them (no transparency log).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    pub v: u32,
    pub user_id: String,
    pub master_key: String,
    #[serde(flatten)]
    pub body: DeviceListBody,
    /// By the account's self-signing key.
    pub signature: String,
    /// By the author device's v2 identity key, over the same input.
    pub author_signature: String,
}

/// Format version of [`DeviceList`].
pub const DEVICE_LIST_VERSION: u32 = 2;

/// Most devices (current plus revoked) a list may hold.
pub const MAX_DEVICE_LIST_ENTRIES: usize = 1000;

fn sort_entries(entries: &[DeviceListEntry], name: &str) -> Result<Vec<DeviceListEntry>> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        check_id(&entry.device_id, name)?;
        if !is_base64(&entry.identity_key, 64) {
            return Err(E2eeError::Malformed(format!("invalid {name} identity key")));
        }
        out.push(entry.clone());
    }
    out.sort_by(|a, b| {
        (
            a.device_id.len(),
            a.device_id.as_str(),
            a.identity_key.as_str(),
        )
            .cmp(&(
                b.device_id.len(),
                b.device_id.as_str(),
                b.identity_key.as_str(),
            ))
    });
    out.dedup();
    Ok(out)
}

/// Canonical (sorted, checked) body: current ids unique, no key both
/// current and revoked.
fn normalize_body(body: &DeviceListBody) -> Result<DeviceListBody> {
    if body.version == 0 {
        return Err(E2eeError::Malformed("device list version 0".into()));
    }
    if (body.version == 1) != body.parent.is_none() {
        return Err(E2eeError::Malformed("only version 1 has no parent".into()));
    }
    if let Some(parent) = &body.parent {
        if parent.len() != 64 || !parent.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(E2eeError::Malformed("invalid parent hash".into()));
        }
    }
    check_id(&body.author.device_id, "author device id")?;
    if !is_base64(&body.author.identity_key, 64) {
        return Err(E2eeError::Malformed("invalid author identity key".into()));
    }
    let devices = sort_entries(&body.devices, "device")?;
    let revoked = sort_entries(&body.revoked, "revoked device")?;
    if devices.len() + revoked.len() > MAX_DEVICE_LIST_ENTRIES {
        return Err(E2eeError::Malformed("device list too long".into()));
    }
    if devices
        .windows(2)
        .any(|pair| pair[0].device_id == pair[1].device_id)
    {
        return Err(E2eeError::Malformed("a device is listed twice".into()));
    }
    if devices
        .iter()
        .any(|d| revoked.iter().any(|r| r.identity_key == d.identity_key))
    {
        return Err(E2eeError::Malformed(
            "a revoked key is listed as current".into(),
        ));
    }
    Ok(DeviceListBody {
        version: body.version,
        parent: body.parent.clone(),
        author: body.author.clone(),
        devices,
        revoked,
    })
}

fn join_entries(entries: &[DeviceListEntry]) -> String {
    entries
        .iter()
        .map(|e| format!("{}:{}", e.device_id, e.identity_key))
        .collect::<Vec<_>>()
        .join(",")
}

/// What both signatures of a list cover (and what its hash is taken over).
pub fn device_list_input(keys: &CrossSigningPublic, body: &DeviceListBody) -> Result<String> {
    let body = normalize_body(body)?;
    Ok(format!(
        "{DEVICE_LIST_TAG}\n{}\n{}\n{}\n{}\n{}\n{}:{}\n{}\n{}",
        keys.user_id,
        keys.master_key,
        keys.self_signing_key,
        body.version,
        body.parent.as_deref().unwrap_or("-"),
        body.author.device_id,
        body.author.identity_key,
        join_entries(&body.devices),
        join_entries(&body.revoked),
    ))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The hash a child version names as its parent.
pub fn device_list_hash(keys: &CrossSigningPublic, list: &DeviceList) -> Result<String> {
    use sha2::Sha256;
    let input = device_list_input(keys, &list.body)?;
    Ok(hex(&Sha256::digest(input.as_bytes())))
}

impl CrossSigningSecrets {
    /// Finish a list whose author already signed [`device_list_input`]:
    /// add the self-signing signature. The author signature is checked.
    pub fn sign_device_list(
        &self,
        user_id: &str,
        body: &DeviceListBody,
        author_signature: &str,
    ) -> Result<DeviceList> {
        let keys = self.public(user_id)?;
        let body = normalize_body(body)?;
        let input = device_list_input(&keys, &body)?;
        if !verify_v2_identity(&body.author.identity_key, &input, author_signature) {
            return Err(E2eeError::Malformed(
                "the author signature is invalid".into(),
            ));
        }
        Ok(DeviceList {
            v: DEVICE_LIST_VERSION,
            user_id: user_id.to_string(),
            master_key: keys.master_key.clone(),
            signature: self.self_signing.sign(input.as_bytes()).to_base64(),
            author_signature: author_signature.to_string(),
            body,
        })
    }
}

impl CrossSigningPublic {
    /// Whether `list` is well formed, of this identity, and signed by both
    /// its self-signing key and its author device. (Whether the author may
    /// write it depends on the previous version: [`check_device_transition`].)
    pub fn device_list_valid(&self, list: &DeviceList) -> bool {
        if list.v != DEVICE_LIST_VERSION
            || list.user_id != self.user_id
            || list.master_key != self.master_key
            || self.verify(&self.user_id).is_err()
        {
            return false;
        }
        let Ok(body) = normalize_body(&list.body) else {
            return false;
        };
        // Only the canonical form is signed.
        if body != list.body {
            return false;
        }
        // Version 1 is written by one of its own devices.
        if body.version == 1 && !body.devices.contains(&body.author) {
            return false;
        }
        let Ok(input) = device_list_input(self, &body) else {
            return false;
        };
        verify(&self.self_signing_key, &input, &list.signature)
            && verify_v2_identity(&body.author.identity_key, &input, &list.author_signature)
    }
}

/// Whether `child` may follow `parent`: the next version, naming its hash,
/// written by a device current in `parent`, keeping every revocation, and
/// not bringing back any device or key that `parent` revoked.
pub fn check_device_transition(
    keys: &CrossSigningPublic,
    parent: &DeviceList,
    child: &DeviceList,
) -> Result<()> {
    let malformed = |why: &str| Err(E2eeError::Malformed(why.into()));
    if !keys.device_list_valid(parent) || !keys.device_list_valid(child) {
        return malformed("invalid device list");
    }
    if child.body.version != parent.body.version + 1 {
        return malformed("not the next version");
    }
    if child.body.parent.as_deref() != Some(device_list_hash(keys, parent)?.as_str()) {
        return malformed("parent hash mismatch");
    }
    if !parent.body.devices.contains(&child.body.author) {
        return malformed("the author is not a current device");
    }
    if !parent
        .body
        .revoked
        .iter()
        .all(|entry| child.body.revoked.contains(entry))
    {
        return malformed("a revocation was dropped");
    }
    // Devices that left the list are revoked, not just forgotten.
    for device in &parent.body.devices {
        if !child.body.devices.contains(device) && !child.body.revoked.contains(device) {
            return malformed("a device left without being revoked");
        }
    }
    // Every version changes something (a version that only grows the
    // history is refused).
    if child.body.devices == parent.body.devices && child.body.revoked == parent.body.revoked {
        return malformed("nothing changes");
    }
    Ok(())
}

/// What a client may conclude from what the server served for an identity,
/// given its checkpoint (the newest version it accepted, kept whole).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeviceChainCheck {
    /// The newest version, verified from the checkpoint (or from version 1):
    /// the new checkpoint.
    Current { list: Box<DeviceList>, hash: String },
    /// No list served and none seen: an account whose apps do not publish
    /// one yet.
    Absent,
    /// A different list at a version already seen: the server shows
    /// different histories.
    Fork,
    /// Older than (or missing after) a version already seen: a removal being
    /// undone.
    Stale,
    /// Not a valid history of this identity.
    Invalid,
}

/// Verify the served `head` and the `chain` of versions after the
/// checkpoint (all versions from 1 without one), ending at `head`.
pub fn check_device_chain(
    keys: &CrossSigningPublic,
    checkpoint: Option<&DeviceList>,
    head: Option<&DeviceList>,
    chain: &[DeviceList],
) -> DeviceChainCheck {
    let Some(head) = head else {
        return if checkpoint.is_some() {
            DeviceChainCheck::Stale
        } else {
            DeviceChainCheck::Absent
        };
    };
    if !keys.device_list_valid(head) {
        return DeviceChainCheck::Invalid;
    }
    let Ok(head_hash) = device_list_hash(keys, head) else {
        return DeviceChainCheck::Invalid;
    };
    let mut previous = match checkpoint {
        Some(cp) => {
            if !keys.device_list_valid(cp) {
                return DeviceChainCheck::Invalid;
            }
            let Ok(cp_hash) = device_list_hash(keys, cp) else {
                return DeviceChainCheck::Invalid;
            };
            if head.body.version < cp.body.version {
                return DeviceChainCheck::Stale;
            }
            if head.body.version == cp.body.version {
                return if head_hash == cp_hash {
                    DeviceChainCheck::Current {
                        list: Box::new(cp.clone()),
                        hash: cp_hash,
                    }
                } else {
                    DeviceChainCheck::Fork
                };
            }
            Some(cp.clone())
        }
        None => None,
    };
    let start = previous.as_ref().map_or(1, |p| p.body.version + 1);
    for list in chain.iter().filter(|l| l.body.version >= start) {
        let expected = previous.as_ref().map_or(1, |p| p.body.version + 1);
        if list.body.version != expected {
            return DeviceChainCheck::Invalid;
        }
        match &previous {
            None => {
                if !keys.device_list_valid(list) || list.body.version != 1 {
                    return DeviceChainCheck::Invalid;
                }
            }
            Some(parent) => {
                if check_device_transition(keys, parent, list).is_err() {
                    // Right after the checkpoint, a list that does not follow
                    // it is another history.
                    return if checkpoint.is_some_and(|cp| cp.body.version == parent.body.version) {
                        DeviceChainCheck::Fork
                    } else {
                        DeviceChainCheck::Invalid
                    };
                }
            }
        }
        previous = Some(list.clone());
        if list.body.version == head.body.version {
            break;
        }
    }
    match previous {
        Some(last)
            if last.body.version == head.body.version
                && device_list_hash(keys, &last).ok().as_deref() == Some(head_hash.as_str()) =>
        {
            DeviceChainCheck::Current {
                list: Box::new(last),
                hash: head_hash,
            }
        }
        _ => DeviceChainCheck::Invalid,
    }
}

/// The next version `author` (a current device of `parent`) writes: with
/// `add` approved and `remove` (device ids) revoked; a device whose id is
/// added again with another key has its old entry revoked. Version 1 when
/// there is no parent (`add` must then include the author). None when
/// nothing changes. Refuses to add a key that was ever revoked.
pub fn next_device_list(
    keys: &CrossSigningPublic,
    parent: Option<&DeviceList>,
    author: &DeviceListEntry,
    add: &[DeviceListEntry],
    remove: &[String],
) -> Result<Option<DeviceListBody>> {
    let add = sort_entries(add, "added device")?;
    let Some(parent) = parent else {
        if !add.contains(author) {
            return Err(E2eeError::Malformed(
                "the first list must include its author".into(),
            ));
        }
        return normalize_body(&DeviceListBody {
            version: 1,
            parent: None,
            author: author.clone(),
            devices: add,
            revoked: Vec::new(),
        })
        .map(Some);
    };
    if !parent.body.devices.contains(author) {
        return Err(E2eeError::Malformed(
            "the author is not a current device".into(),
        ));
    }
    let mut devices = parent.body.devices.clone();
    let mut revoked = parent.body.revoked.clone();
    for entry in &add {
        if revoked.iter().any(|r| r.identity_key == entry.identity_key) {
            return Err(E2eeError::Malformed(
                "a revoked device key cannot be added again".into(),
            ));
        }
    }
    let mut revoke = |entry: DeviceListEntry, devices: &mut Vec<DeviceListEntry>| {
        devices.retain(|d| d != &entry);
        if !revoked.contains(&entry) {
            revoked.push(entry);
        }
    };
    for id in remove {
        if let Some(entry) = devices.iter().find(|d| &d.device_id == id).cloned() {
            revoke(entry, &mut devices);
        }
    }
    for entry in add {
        if devices.contains(&entry) {
            continue;
        }
        if let Some(old) = devices
            .iter()
            .find(|d| d.device_id == entry.device_id)
            .cloned()
        {
            revoke(old, &mut devices);
        }
        devices.push(entry);
    }
    let devices = sort_entries(&devices, "device")?;
    let revoked = sort_entries(&revoked, "revoked device")?;
    if devices == parent.body.devices && revoked == parent.body.revoked {
        return Ok(None);
    }
    normalize_body(&DeviceListBody {
        version: parent.body.version + 1,
        parent: Some(device_list_hash(keys, parent)?),
        author: author.clone(),
        devices,
        revoked,
    })
    .map(Some)
}

/// JSON entry points shared by the WASM and FFI bindings (one shape each).
pub mod device_list_json {
    use super::*;
    use serde_json::Value;

    fn lists(value: Option<&Value>) -> std::result::Result<Vec<DeviceList>, ()> {
        match value {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| serde_json::from_value(item.clone()).map_err(|_| ()))
                .collect(),
            Some(_) => Err(()),
        }
    }

    fn one(value: Option<&Value>) -> std::result::Result<Option<DeviceList>, ()> {
        match value {
            None | Some(Value::Null) => Ok(None),
            Some(item) => serde_json::from_value(item.clone())
                .map(Some)
                .map_err(|_| ()),
        }
    }

    fn keys(input: &Value) -> Result<CrossSigningPublic> {
        serde_json::from_value(input.get("keys").cloned().unwrap_or(Value::Null))
            .map_err(|e| E2eeError::Malformed(format!("invalid keys: {e}")))
    }

    /// `{keys, checkpoint, head, chain}` → [`DeviceChainCheck`]. Anything
    /// that does not parse as a list is `invalid`.
    pub fn check_chain(input: &Value) -> Result<DeviceChainCheck> {
        let keys = keys(input)?;
        let (Ok(checkpoint), Ok(head), Ok(chain)) = (
            one(input.get("checkpoint")),
            one(input.get("head")),
            lists(input.get("chain")),
        ) else {
            return Ok(DeviceChainCheck::Invalid);
        };
        Ok(check_device_chain(
            &keys,
            checkpoint.as_ref(),
            head.as_ref(),
            &chain,
        ))
    }

    /// `{keys, parent, author, add, remove}` → body or null.
    pub fn next(input: &Value) -> Result<Option<DeviceListBody>> {
        let keys = keys(input)?;
        let parent = one(input.get("parent"))
            .map_err(|_| E2eeError::Malformed("invalid parent list".into()))?;
        let field = |name: &str| input.get(name).cloned().unwrap_or(Value::Null);
        let author: DeviceListEntry = serde_json::from_value(field("author"))
            .map_err(|e| E2eeError::Malformed(format!("invalid author: {e}")))?;
        let add: Vec<DeviceListEntry> = serde_json::from_value(field("add")).unwrap_or_default();
        let remove: Vec<String> = serde_json::from_value(field("remove")).unwrap_or_default();
        next_device_list(&keys, parent.as_ref(), &author, &add, &remove)
    }

    /// `{keys, body}` → what the author device signs.
    pub fn input(input: &Value) -> Result<String> {
        let keys = keys(input)?;
        let body: DeviceListBody =
            serde_json::from_value(input.get("body").cloned().unwrap_or(Value::Null))
                .map_err(|e| E2eeError::Malformed(format!("invalid body: {e}")))?;
        device_list_input(&keys, &body)
    }
}

/* ───────────────────────── trust evaluation ───────────────────────── */

/// A device of the evaluated user, with its self-signing signature and
/// master endorsement as published.
#[derive(Debug, Clone, Deserialize)]
pub struct ListedDevice {
    pub device_id: String,
    pub identity_key: String,
    #[serde(default)]
    pub message_key: String,
    /// Self-signing signature over exactly these keys, if any.
    #[serde(default)]
    pub signature: Option<String>,
    /// The master key this device's identity endorsed, and the signature.
    #[serde(default)]
    pub endorsed_master: Option<String>,
    #[serde(default)]
    pub endorsement: Option<String>,
}

/// The viewer's user-signing signature over a master key of the target.
#[derive(Debug, Clone, Deserialize)]
pub struct ViewerSignature {
    pub target_master_key: String,
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrustInput {
    pub viewer_user_id: String,
    /// The master key this device anchored (created, restored from backup or
    /// approved by code comparison). None: this device has no identity yet.
    #[serde(default)]
    pub viewer_anchor: Option<String>,
    /// The viewer's published keys (to check its user-signing key).
    #[serde(default)]
    pub viewer_keys: Option<CrossSigningPublic>,
    pub target_user_id: String,
    #[serde(default)]
    pub target_keys: Option<CrossSigningPublic>,
    #[serde(default)]
    pub devices: Vec<ListedDevice>,
    #[serde(default)]
    pub viewer_signature: Option<ViewerSignature>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeviceTrust {
    pub device_id: String,
    /// Signed by the target's self-signing key, under a valid master key.
    pub cross_signed: bool,
    /// The device's identity endorsed the target's current master key.
    pub endorses_master: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrustReport {
    /// The target's master key, when its published keys are valid.
    pub master_key: Option<String>,
    /// The viewer trusts that master key: its own anchored master for
    /// itself, or its anchored user-signing key signed it for a contact.
    pub verified: bool,
    /// The viewer signed a *different* master key of the target before: the
    /// identity changed since the user verified it.
    pub previously_verified: bool,
    /// Whether the viewer can sign contacts (has a valid anchored identity).
    pub viewer_ready: bool,
    pub devices: Vec<DeviceTrust>,
}

/// How much the viewer can trust `target_user_id` and each of their devices.
pub fn evaluate(input: &TrustInput) -> TrustReport {
    // The viewer's own keys count only if they are the master it anchored.
    let viewer_keys = match (&input.viewer_anchor, &input.viewer_keys) {
        (Some(anchor), Some(keys))
            if keys.master_key == *anchor && keys.verify(&input.viewer_user_id).is_ok() =>
        {
            Some(keys)
        }
        _ => None,
    };
    let target_keys = input
        .target_keys
        .as_ref()
        .filter(|keys| keys.verify(&input.target_user_id).is_ok());
    let master_key = target_keys.map(|keys| keys.master_key.clone());

    let is_self = input.viewer_user_id == input.target_user_id;
    let (verified, previously_verified) = match (target_keys, viewer_keys) {
        (Some(target), Some(_)) if is_self => (
            input.viewer_anchor.as_ref() == Some(&target.master_key),
            false,
        ),
        (Some(target), Some(viewer)) => match &input.viewer_signature {
            Some(signed)
                if viewer.user_signature_valid(
                    &input.target_user_id,
                    &signed.target_master_key,
                    &signed.signature,
                ) =>
            {
                let current = signed.target_master_key == target.master_key;
                (current, !current)
            }
            _ => (false, false),
        },
        (None, Some(viewer)) if !is_self => {
            // The target removed its keys, but the viewer had verified some.
            let earlier = input.viewer_signature.as_ref().is_some_and(|signed| {
                viewer.user_signature_valid(
                    &input.target_user_id,
                    &signed.target_master_key,
                    &signed.signature,
                )
            });
            (false, earlier)
        }
        _ => (false, false),
    };

    let devices = input
        .devices
        .iter()
        .map(|listed| {
            let device = SignedDevice {
                device_id: listed.device_id.clone(),
                identity_key: listed.identity_key.clone(),
                message_key: listed.message_key.clone(),
            };
            let cross_signed = match (target_keys, &listed.signature) {
                (Some(keys), Some(signature)) => keys.device_signature_valid(&device, signature),
                _ => false,
            };
            let endorses_master = match (&master_key, &listed.endorsed_master, &listed.endorsement)
            {
                (Some(current), Some(endorsed), Some(signature)) => {
                    endorsed == current
                        && master_endorsement_valid(
                            &input.target_user_id,
                            &listed.device_id,
                            &listed.identity_key,
                            current,
                            signature,
                        )
                }
                _ => false,
            };
            DeviceTrust {
                device_id: listed.device_id.clone(),
                cross_signed,
                endorses_master,
            }
        })
        .collect();

    TrustReport {
        master_key,
        verified,
        previously_verified,
        viewer_ready: viewer_keys.is_some(),
        devices,
    }
}

/* ───────────────────────── human-comparable codes ───────────────────────── */

/// A code shown on two screens: 60 digits in 12 groups of 5, plus the QR
/// payload the other side can scan instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComparisonCode {
    pub digits: Vec<String>,
    pub qr_payload: String,
}

fn digits_of(digest: &[u8]) -> Vec<String> {
    (0..12)
        .map(|group| {
            let mut value: u64 = 0;
            for byte in &digest[group * 5..group * 5 + 5] {
                value = (value * 256 + u64::from(*byte)) % 100_000;
            }
            format!("{value:05}")
        })
        .collect()
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Numeric order of snowflake ids given as decimal strings.
fn id_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn check_list_hash(value: Option<&str>) -> Result<()> {
    match value {
        Some(hash)
            if hash.len() != 64
                || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Err(E2eeError::Malformed("invalid device list hash".into()))
        }
        _ => Ok(()),
    }
}

/// Contact safety code over the two accounts' master keys and, when either
/// account has one, the newest version of each account's device list (its
/// [`device_list_hash`], as each side verified it; `-` for an account
/// without one). The identity verified stays the master key — a device
/// added later changes the code, not the verification — but at the moment
/// of the comparison both sides must see the same device lists: otherwise a
/// server could show one side an older version of the other's list, from
/// before a device was removed, and have it encrypt to that device.
///
/// Without any device list (`None` on both sides) the code is v3, over the
/// master keys only, which apps that do not keep device lists compute too.
pub fn contact_code(
    self_user_id: &str,
    self_master: &str,
    self_list: Option<&str>,
    contact_user_id: &str,
    contact_master: &str,
    contact_list: Option<&str>,
) -> Result<ComparisonCode> {
    check_id(self_user_id, "user id")?;
    check_id(contact_user_id, "contact user id")?;
    check_key(self_master, "master key")?;
    check_key(contact_master, "contact master key")?;
    check_list_hash(self_list)?;
    check_list_hash(contact_list)?;
    if self_user_id == contact_user_id {
        return Err(E2eeError::Malformed("a code needs two users".into()));
    }
    let mut sides = [
        (self_user_id, self_master, self_list),
        (contact_user_id, contact_master, contact_list),
    ];
    sides.sort_by(|a, b| id_order(a.0, b.0));
    let (input, prefix) = if self_list.is_none() && contact_list.is_none() {
        (
            format!(
                "{CONTACT_CODE_DOMAIN_V3}\n{}:{}\n{}:{}",
                sides[0].0, sides[0].1, sides[1].0, sides[1].1
            ),
            CONTACT_QR_PREFIX_V3,
        )
    } else {
        (
            format!(
                "{CONTACT_CODE_DOMAIN_V4}\n{}:{}:{}\n{}:{}:{}",
                sides[0].0,
                sides[0].1,
                sides[0].2.unwrap_or("-"),
                sides[1].0,
                sides[1].1,
                sides[1].2.unwrap_or("-")
            ),
            CONTACT_QR_PREFIX_V4,
        )
    };
    let digest = Sha512::digest(input.as_bytes());
    Ok(ComparisonCode {
        digits: digits_of(&digest),
        qr_payload: format!(
            "{prefix}{}:{}:{}",
            sides[0].0,
            sides[1].0,
            base64_url(&digest[..32])
        ),
    })
}

/// What a device-approval code covers besides the master key and the new
/// device: the newest version of the account's device list (its
/// [`device_list_hash`]) and the approving device the user compares with.
pub struct ApprovalContext<'a> {
    pub device_list: &'a str,
    pub approver: &'a DeviceListEntry,
}

/// Code compared between a new device and an approved one of the same
/// account. It commits to the master key (as the approved device anchored
/// it), to the new device's keys (as the new device knows them) and, when
/// the account has a device list, to its newest version as each side
/// verified it and to the approving device (its id and identity key): a
/// match means none of them was swapped by the server. The new device
/// starts with no checkpoint of the list, so without it in the code a
/// server could show it an older version (from before a device was
/// removed); and without the approver, another device current in that
/// version could hand it the keys instead of the one the user compared
/// with. The new device therefore takes the keys only from that approver.
///
/// Without a device list (`None`) the code is the original one, which apps
/// that do not keep a device list compute too.
pub fn device_code(
    user_id: &str,
    master: &str,
    device: &SignedDevice,
    context: Option<&ApprovalContext<'_>>,
) -> Result<ComparisonCode> {
    check_id(user_id, "user id")?;
    check_key(master, "master key")?;
    device.check()?;
    let (input, prefix) = match context {
        None => (
            format!(
                "{DEVICE_CODE_DOMAIN}\n{user_id}\n{master}\n{}\n{}\n{}",
                device.device_id, device.identity_key, device.message_key
            ),
            DEVICE_QR_PREFIX,
        ),
        Some(context) => {
            check_list_hash(Some(context.device_list))?;
            check_id(&context.approver.device_id, "approver id")?;
            check_key(&context.approver.identity_key, "approver key")?;
            if context.approver.device_id == device.device_id {
                return Err(E2eeError::Malformed(
                    "a device cannot approve itself".into(),
                ));
            }
            (
                format!(
                    "{DEVICE_CODE_DOMAIN_V2}\n{user_id}\n{master}\n{}\n{}\n{}\n{}\n{}:{}",
                    device.device_id,
                    device.identity_key,
                    device.message_key,
                    context.device_list,
                    context.approver.device_id,
                    context.approver.identity_key
                ),
                DEVICE_QR_PREFIX_V2,
            )
        }
    };
    let digest = Sha512::digest(input.as_bytes());
    Ok(ComparisonCode {
        digits: digits_of(&digest),
        qr_payload: format!(
            "{prefix}{user_id}:{}:{}",
            device.device_id,
            base64_url(&digest[..32])
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str) -> SignedDevice {
        use base64::Engine as _;
        let identity = Ed25519SecretKey::new();
        SignedDevice {
            device_id: id.into(),
            identity_key: base64::engine::general_purpose::STANDARD
                .encode(identity.public_key().as_bytes()),
            message_key: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA".into(),
        }
    }

    /// A device with its v2 identity secret, to sign endorsements.
    fn device_with_identity(id: &str) -> (SignedDevice, Ed25519SecretKey) {
        use base64::Engine as _;
        let identity = Ed25519SecretKey::new();
        (
            SignedDevice {
                device_id: id.into(),
                identity_key: base64::engine::general_purpose::STANDARD
                    .encode(identity.public_key().as_bytes()),
                message_key: String::new(),
            },
            identity,
        )
    }

    fn endorse(identity: &Ed25519SecretKey, user: &str, device: &str, master: &str) -> String {
        use base64::Engine as _;
        let input = master_endorsement_input(user, device, master).unwrap();
        base64::engine::general_purpose::STANDARD.encode(identity.sign(input.as_bytes()).to_bytes())
    }

    #[test]
    fn published_keys_verify_and_round_trip() {
        let secrets = CrossSigningSecrets::generate();
        let public = secrets.public("42").unwrap();
        public.verify("42").unwrap();
        assert!(public.verify("43").is_err(), "bound to its user");
        let restored = CrossSigningSecrets::from_json(&secrets.to_json()).unwrap();
        assert_eq!(restored.public("42").unwrap(), public, "deterministic");
        assert!(restored.matches(&public));
        assert!(!CrossSigningSecrets::generate().matches(&public));
    }

    #[test]
    fn a_swapped_sub_key_is_rejected() {
        let public = CrossSigningSecrets::generate().public("42").unwrap();
        let other = CrossSigningSecrets::generate().public("42").unwrap();
        let mut forged = public.clone();
        forged.self_signing_key = other.self_signing_key.clone();
        assert!(forged.verify("42").is_err());
        let mut forged = public;
        forged.user_signing_signature = other.user_signing_signature;
        assert!(forged.verify("42").is_err());
    }

    #[test]
    fn device_signatures_cover_every_key() {
        let secrets = CrossSigningSecrets::generate();
        let public = secrets.public("42").unwrap();
        let laptop = device("7");
        let signature = secrets.sign_device("42", &laptop).unwrap();
        assert!(public.device_signature_valid(&laptop, &signature));

        let mut other_message_key = laptop.clone();
        other_message_key.message_key = "AAAA".into();
        assert!(!public.device_signature_valid(&other_message_key, &signature));
        let mut other_identity = laptop.clone();
        other_identity.identity_key = device("7").identity_key;
        assert!(!public.device_signature_valid(&other_identity, &signature));
        let mut other_id = laptop;
        other_id.device_id = "8".into();
        assert!(!public.device_signature_valid(&other_id, &signature));
    }

    #[test]
    fn user_signatures_bind_signer_target_and_master() {
        let alice = CrossSigningSecrets::generate();
        let alice_public = alice.public("1").unwrap();
        let bob_master = CrossSigningSecrets::generate().master_key();
        let signature = alice.sign_user("1", "2", &bob_master).unwrap();
        assert!(alice_public.user_signature_valid("2", &bob_master, &signature));
        assert!(!alice_public.user_signature_valid("3", &bob_master, &signature));
        let eve_master = CrossSigningSecrets::generate().master_key();
        assert!(!alice_public.user_signature_valid("2", &eve_master, &signature));
        assert!(alice.sign_user("1", "1", &bob_master).is_err());
    }

    fn input(viewer: &str, target: &str) -> TrustInput {
        TrustInput {
            viewer_user_id: viewer.into(),
            viewer_anchor: None,
            viewer_keys: None,
            target_user_id: target.into(),
            target_keys: None,
            devices: vec![],
            viewer_signature: None,
        }
    }

    #[test]
    fn a_contact_is_verified_only_through_the_anchored_identity() {
        let alice = CrossSigningSecrets::generate();
        let alice_public = alice.public("1").unwrap();
        let bob = CrossSigningSecrets::generate();
        let bob_public = bob.public("2").unwrap();
        let phone = device("20");
        let mut trust = input("1", "2");
        trust.viewer_keys = Some(alice_public.clone());
        trust.target_keys = Some(bob_public.clone());
        trust.devices = vec![ListedDevice {
            device_id: phone.device_id.clone(),
            identity_key: phone.identity_key.clone(),
            message_key: phone.message_key.clone(),
            signature: Some(bob.sign_device("2", &phone).unwrap()),
            endorsed_master: None,
            endorsement: None,
        }];
        trust.viewer_signature = Some(ViewerSignature {
            target_master_key: bob_public.master_key.clone(),
            signature: alice.sign_user("1", "2", &bob_public.master_key).unwrap(),
        });

        // Without an anchor the viewer's own keys are just the server's word.
        let report = evaluate(&trust);
        assert!(!report.verified && !report.viewer_ready);
        assert!(report.devices[0].cross_signed, "device trust is per target");

        trust.viewer_anchor = Some(alice_public.master_key.clone());
        let report = evaluate(&trust);
        assert!(report.verified && report.viewer_ready && !report.previously_verified);

        // The server swaps the viewer's keys for its own: nothing verifies.
        let eve = CrossSigningSecrets::generate();
        trust.viewer_keys = Some(eve.public("1").unwrap());
        trust.viewer_signature = Some(ViewerSignature {
            target_master_key: bob_public.master_key.clone(),
            signature: eve.sign_user("1", "2", &bob_public.master_key).unwrap(),
        });
        assert!(!evaluate(&trust).verified);
    }

    #[test]
    fn a_new_master_key_reads_as_changed() {
        let alice = CrossSigningSecrets::generate();
        let alice_public = alice.public("1").unwrap();
        let old_bob = CrossSigningSecrets::generate().public("2").unwrap();
        let new_bob = CrossSigningSecrets::generate().public("2").unwrap();
        let mut trust = input("1", "2");
        trust.viewer_anchor = Some(alice_public.master_key.clone());
        trust.viewer_keys = Some(alice_public);
        trust.target_keys = Some(new_bob);
        trust.viewer_signature = Some(ViewerSignature {
            target_master_key: old_bob.master_key.clone(),
            signature: alice.sign_user("1", "2", &old_bob.master_key).unwrap(),
        });
        let report = evaluate(&trust);
        assert!(!report.verified && report.previously_verified);
    }

    #[test]
    fn own_devices_are_trusted_through_the_anchor() {
        let me = CrossSigningSecrets::generate();
        let public = me.public("1").unwrap();
        let (laptop, identity) = device_with_identity("11");
        let mut trust = input("1", "1");
        trust.viewer_anchor = Some(public.master_key.clone());
        trust.viewer_keys = Some(public.clone());
        trust.target_keys = Some(public.clone());
        trust.devices = vec![
            ListedDevice {
                device_id: "11".into(),
                identity_key: laptop.identity_key.clone(),
                message_key: String::new(),
                signature: Some(me.sign_device("1", &laptop).unwrap()),
                endorsed_master: Some(public.master_key.clone()),
                endorsement: Some(endorse(&identity, "1", "11", &public.master_key)),
            },
            ListedDevice {
                device_id: "12".into(),
                identity_key: device("12").identity_key,
                message_key: String::new(),
                signature: None,
                endorsed_master: None,
                endorsement: None,
            },
        ];
        let report = evaluate(&trust);
        assert!(report.verified);
        assert!(report.devices[0].cross_signed && report.devices[0].endorses_master);
        assert!(!report.devices[1].cross_signed, "an unapproved device");

        trust.viewer_anchor = Some(CrossSigningSecrets::generate().master_key());
        assert!(!evaluate(&trust).verified, "another anchor trusts nothing");
    }

    #[test]
    fn endorsements_are_bound_to_device_and_master() {
        let (laptop, identity) = device_with_identity("11");
        let master = CrossSigningSecrets::generate().master_key();
        let signature = endorse(&identity, "1", "11", &master);
        assert!(master_endorsement_valid(
            "1",
            "11",
            &laptop.identity_key,
            &master,
            &signature
        ));
        assert!(!master_endorsement_valid(
            "1",
            "12",
            &laptop.identity_key,
            &master,
            &signature
        ));
        assert!(!master_endorsement_valid(
            "2",
            "11",
            &laptop.identity_key,
            &master,
            &signature
        ));
        let other = CrossSigningSecrets::generate().master_key();
        assert!(!master_endorsement_valid(
            "1",
            "11",
            &laptop.identity_key,
            &other,
            &signature
        ));
    }

    #[test]
    fn contact_codes_match_on_both_sides_and_ignore_devices() {
        let alice = CrossSigningSecrets::generate().master_key();
        let bob = CrossSigningSecrets::generate().master_key();
        let mine = contact_code("1", &alice, None, "2", &bob, None).unwrap();
        let theirs = contact_code("2", &bob, None, "1", &alice, None).unwrap();
        assert_eq!(mine, theirs);
        assert_eq!(mine.digits.len(), 12);
        assert!(mine.digits.iter().all(|group| group.len() == 5));
        assert!(mine.qr_payload.starts_with("synvora-verify:2:1:2:"));
        let eve = CrossSigningSecrets::generate().master_key();
        assert_ne!(
            contact_code("1", &alice, None, "2", &eve, None).unwrap(),
            mine
        );
        // Numeric, not lexical, order of ids.
        let code = contact_code("10", &alice, None, "9", &bob, None).unwrap();
        assert!(code.qr_payload.starts_with("synvora-verify:2:9:10:"));
    }

    #[test]
    fn contact_codes_cover_both_device_lists() {
        let alice = CrossSigningSecrets::generate().master_key();
        let bob = CrossSigningSecrets::generate().master_key();
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let mine = contact_code("1", &alice, Some(&a), "2", &bob, Some(&b)).unwrap();
        let theirs = contact_code("2", &bob, Some(&b), "1", &alice, Some(&a)).unwrap();
        assert_eq!(mine, theirs, "symmetric");
        assert!(mine.qr_payload.starts_with("synvora-verify:3:1:2:"));
        // An older version of Bob's list (before a removal): another code.
        let older = "c".repeat(64);
        assert_ne!(
            contact_code("1", &alice, Some(&a), "2", &bob, Some(&older)).unwrap(),
            mine
        );
        // Swapping whose list is whose changes it too.
        assert_ne!(
            contact_code("1", &alice, Some(&b), "2", &bob, Some(&a)).unwrap(),
            mine
        );
        // One side without a list still uses the new code.
        let one = contact_code("1", &alice, None, "2", &bob, Some(&b)).unwrap();
        assert!(one.qr_payload.starts_with("synvora-verify:3:"));
        assert_ne!(
            one,
            contact_code("1", &alice, None, "2", &bob, None).unwrap()
        );
        assert!(contact_code("1", &alice, Some("x"), "2", &bob, None).is_err());
    }

    #[test]
    fn device_codes_change_with_any_key() {
        let master = CrossSigningSecrets::generate().master_key();
        let laptop = device("7");
        let code = device_code("1", &master, &laptop, None).unwrap();
        assert!(code.qr_payload.starts_with("synvora-device:1:1:7:"));
        let other_master = CrossSigningSecrets::generate().master_key();
        assert_ne!(
            device_code("1", &other_master, &laptop, None).unwrap(),
            code
        );
        let mut other = laptop.clone();
        other.identity_key = device("7").identity_key;
        assert_ne!(device_code("1", &master, &other, None).unwrap(), code);

        // With a device list: bound to its version and to the approver.
        let list = "a".repeat(64);
        let approver = DeviceListEntry {
            device_id: "3".into(),
            identity_key: device("3").identity_key,
        };
        let at = |list: &str, approver: &DeviceListEntry| {
            device_code(
                "1",
                &master,
                &laptop,
                Some(&ApprovalContext {
                    device_list: list,
                    approver,
                }),
            )
        };
        let with_list = at(&list, &approver).unwrap();
        assert!(with_list.qr_payload.starts_with("synvora-device:2:1:7:"));
        assert_ne!(with_list.digits, code.digits);
        assert_ne!(at(&"b".repeat(64), &approver).unwrap(), with_list);
        // Another device current in that version: another code.
        let stolen = DeviceListEntry {
            device_id: "4".into(),
            identity_key: device("4").identity_key,
        };
        assert_ne!(at(&list, &stolen).unwrap(), with_list);
        let rekeyed = DeviceListEntry {
            device_id: "3".into(),
            identity_key: device("3").identity_key,
        };
        assert_ne!(at(&list, &rekeyed).unwrap(), with_list);
        assert!(at("nothex", &approver).is_err());
        let itself = DeviceListEntry {
            device_id: "7".into(),
            identity_key: laptop.identity_key.clone(),
        };
        assert!(at(&list, &itself).is_err());
    }

    #[test]
    fn malformed_fields_are_rejected() {
        let secrets = CrossSigningSecrets::generate();
        let mut bad = device("7");
        bad.device_id = "7\n8".into();
        assert!(secrets.sign_device("1", &bad).is_err());
        assert!(secrets.public("1\n").is_err());
        assert!(master_endorsement_input("1", "x", &secrets.master_key()).is_err());
    }

    /// A device with its v2 identity secret, as a list entry.
    fn list_device(id: &str) -> (DeviceListEntry, Ed25519SecretKey) {
        let (device, secret) = device_with_identity(id);
        (
            DeviceListEntry {
                device_id: device.device_id,
                identity_key: device.identity_key,
            },
            secret,
        )
    }

    fn sign_v2(secret: &Ed25519SecretKey, input: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(secret.sign(input.as_bytes()).to_bytes())
    }

    /// The author signs, then the account keys finish the list.
    fn publish(
        secrets: &CrossSigningSecrets,
        body: DeviceListBody,
        author: &Ed25519SecretKey,
    ) -> DeviceList {
        let keys = secrets.public("1").unwrap();
        let input = device_list_input(&keys, &body).unwrap();
        secrets
            .sign_device_list("1", &body, &sign_v2(author, &input))
            .unwrap()
    }

    struct Account {
        secrets: CrossSigningSecrets,
        keys: CrossSigningPublic,
        laptop: (DeviceListEntry, Ed25519SecretKey),
        phone: (DeviceListEntry, Ed25519SecretKey),
        v1: DeviceList,
        v2: DeviceList,
    }

    /// v1: laptop and phone; v2: the phone removes the stolen laptop.
    fn account() -> Account {
        let secrets = CrossSigningSecrets::generate();
        let keys = secrets.public("1").unwrap();
        let laptop = list_device("7");
        let phone = list_device("8");
        let body = next_device_list(
            &keys,
            None,
            &phone.0,
            &[laptop.0.clone(), phone.0.clone()],
            &[],
        )
        .unwrap()
        .unwrap();
        let v1 = publish(&secrets, body, &phone.1);
        let body = next_device_list(&keys, Some(&v1), &phone.0, &[], &["7".into()])
            .unwrap()
            .unwrap();
        let v2 = publish(&secrets, body, &phone.1);
        Account {
            secrets,
            keys,
            laptop,
            phone,
            v1,
            v2,
        }
    }

    #[test]
    fn device_lists_chain_and_revoke() {
        let a = account();
        assert!(a.keys.device_list_valid(&a.v1));
        assert_eq!(a.v2.body.devices, vec![a.phone.0.clone()]);
        assert_eq!(a.v2.body.revoked, vec![a.laptop.0.clone()]);
        check_device_transition(&a.keys, &a.v1, &a.v2).unwrap();
        assert_eq!(
            check_device_chain(&a.keys, None, Some(&a.v2), &[a.v1.clone(), a.v2.clone()]),
            DeviceChainCheck::Current {
                list: Box::new(a.v2.clone()),
                hash: device_list_hash(&a.keys, &a.v2).unwrap()
            }
        );
        assert_eq!(
            check_device_chain(
                &a.keys,
                Some(&a.v1),
                Some(&a.v2),
                std::slice::from_ref(&a.v2)
            ),
            DeviceChainCheck::Current {
                list: Box::new(a.v2.clone()),
                hash: device_list_hash(&a.keys, &a.v2).unwrap()
            }
        );
        // Nothing to change: no new version.
        assert_eq!(
            next_device_list(
                &a.keys,
                Some(&a.v2),
                &a.phone.0,
                std::slice::from_ref(&a.phone.0),
                &[]
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn a_removed_device_cannot_readmit_itself() {
        // The reviewer's case: the stolen laptop holds the account keys and
        // signs v3 = {7, 8} with no revocation.
        let a = account();
        let forged = DeviceListBody {
            version: 3,
            parent: Some(device_list_hash(&a.keys, &a.v2).unwrap()),
            author: a.laptop.0.clone(),
            devices: vec![a.laptop.0.clone(), a.phone.0.clone()],
            revoked: vec![],
        };
        let v3 = publish(&a.secrets, forged, &a.laptop.1);
        assert!(a.keys.device_list_valid(&v3), "both signatures hold");
        assert!(
            check_device_transition(&a.keys, &a.v2, &v3).is_err(),
            "but the author was revoked"
        );
        assert_eq!(
            check_device_chain(&a.keys, Some(&a.v2), Some(&v3), std::slice::from_ref(&v3)),
            DeviceChainCheck::Fork
        );
        // Even keeping the revocations, a revoked author cannot write.
        let polite = DeviceListBody {
            version: 3,
            parent: Some(device_list_hash(&a.keys, &a.v2).unwrap()),
            author: a.laptop.0.clone(),
            devices: vec![a.laptop.0.clone(), a.phone.0.clone()],
            revoked: vec![a.laptop.0.clone()],
        };
        assert!(
            normalize_body(&polite).is_err(),
            "a revoked key cannot be current"
        );
        // And the phone cannot add it back either.
        assert!(next_device_list(
            &a.keys,
            Some(&a.v2),
            &a.phone.0,
            std::slice::from_ref(&a.laptop.0),
            &[]
        )
        .is_err());
    }

    #[test]
    fn forks_and_rollbacks_are_detected() {
        let a = account();
        // The laptop forks from v1, where it was still current.
        let other = DeviceListBody {
            version: 2,
            parent: Some(device_list_hash(&a.keys, &a.v1).unwrap()),
            author: a.laptop.0.clone(),
            devices: vec![a.laptop.0.clone()],
            revoked: vec![a.phone.0.clone()],
        };
        let fork = publish(&a.secrets, other, &a.laptop.1);
        check_device_transition(&a.keys, &a.v1, &fork).unwrap();
        // Anyone who saw the real v2 detects it.
        assert_eq!(
            check_device_chain(&a.keys, Some(&a.v2), Some(&fork), &[]),
            DeviceChainCheck::Fork
        );
        // An older list, or none at all, after v2 was seen.
        assert_eq!(
            check_device_chain(&a.keys, Some(&a.v2), Some(&a.v1), &[]),
            DeviceChainCheck::Stale
        );
        assert_eq!(
            check_device_chain(&a.keys, Some(&a.v2), None, &[]),
            DeviceChainCheck::Stale
        );
        assert_eq!(
            check_device_chain(&a.keys, None, None, &[]),
            DeviceChainCheck::Absent
        );
        // A chain with a gap, or another identity's lists.
        assert_eq!(
            check_device_chain(&a.keys, None, Some(&a.v2), std::slice::from_ref(&a.v2)),
            DeviceChainCheck::Invalid
        );
        let other_keys = CrossSigningSecrets::generate().public("1").unwrap();
        assert_eq!(
            check_device_chain(&other_keys, None, Some(&a.v1), std::slice::from_ref(&a.v1)),
            DeviceChainCheck::Invalid
        );
    }

    #[test]
    fn device_list_signatures_bind_every_field() {
        let a = account();
        let mut tampered = a.v2.clone();
        tampered.body.revoked.clear();
        assert!(!a.keys.device_list_valid(&tampered));
        let mut tampered = a.v2.clone();
        tampered.author_signature = a.v2.signature.clone();
        assert!(
            !a.keys.device_list_valid(&tampered),
            "the author's own key must sign"
        );
        // A body not signed by its author is refused when finishing it.
        let body = next_device_list(&a.keys, Some(&a.v2), &a.phone.0, &[list_device("9").0], &[])
            .unwrap()
            .unwrap();
        let input = device_list_input(&a.keys, &body).unwrap();
        assert!(a
            .secrets
            .sign_device_list("1", &body, &sign_v2(&a.laptop.1, &input))
            .is_err());
        // A rotated key replaces the old entry, which is revoked.
        let rotated = list_device("8");
        let body = next_device_list(
            &a.keys,
            Some(&a.v2),
            &a.phone.0,
            std::slice::from_ref(&rotated.0),
            &[],
        )
        .unwrap()
        .unwrap();
        assert_eq!(body.devices, vec![rotated.0.clone()]);
        assert!(body.revoked.contains(&a.phone.0));
    }
}
