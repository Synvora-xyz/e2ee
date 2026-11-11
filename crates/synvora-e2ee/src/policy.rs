//! Protocol rules the clients used to implement twice (web TS, mobile Dart):
//! who a conversation is encrypted to, which directory entries are usable,
//! and the formats of attachment and voice-key payloads. Pure functions over
//! JSON-shaped inputs; storage, network, locks and the device's v2 signing key
//! stay on the platform side.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vodozemac::{Ed25519PublicKey, Ed25519Signature};

use crate::device::DeviceKeys;
use crate::error::{E2eeError, Result};

/// Olm payload kind of a server-voice room key.
pub const VOICE_ROOM_KEY_KIND: &str = "voice_room_key";

/* ───────────────────────── device directory ───────────────────────── */

/// One device as listed by `POST /e2ee/devices/query`.
#[derive(Debug, Clone, Deserialize)]
pub struct DirectoryDevice {
    pub device_id: String,
    pub device_keys: Option<DeviceKeys>,
    /// The device's v2 identity (Ed25519, behind its safety fingerprint).
    #[serde(default)]
    pub identity_key: Option<String>,
    /// That identity's signature over the v3 bundle.
    #[serde(default)]
    pub identity_signature: Option<String>,
}

/// A directory entry after checking its v2 identity signature.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckedDevice {
    pub device_id: String,
    /// `None` for a v2-only device — or for a bundle whose identity signature
    /// is present but invalid (attack or corruption: never use it).
    pub keys: Option<DeviceKeys>,
    /// The v2 identity that validly signed `keys`, if any.
    pub vouched_by: Option<String>,
}

fn decode_standard_b64(value: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .ok()
}

/// Whether `signature` (standard base64) by `identity_key` (raw Ed25519,
/// standard base64 — the v2 encoding) covers `keys`.
pub fn identity_signature_valid(identity_key: &str, keys: &DeviceKeys, signature: &str) -> bool {
    let (Some(key), Some(signature)) = (
        decode_standard_b64(identity_key),
        decode_standard_b64(signature),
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
    key.verify(keys.identity_signing_input().as_bytes(), &signature)
        .is_ok()
}

/// Check a directory entry listed under `user_id`.
pub fn check_device(user_id: &str, entry: &DirectoryDevice) -> CheckedDevice {
    let device_id = entry.device_id.clone();
    let Some(keys) = entry.device_keys.clone() else {
        return CheckedDevice {
            device_id,
            keys: None,
            vouched_by: None,
        };
    };
    // A bundle must belong to the user and device it is listed under, and be
    // signed by its own Ed25519 key.
    if keys.user_id != user_id || keys.device_id != entry.device_id || keys.verify().is_err() {
        return CheckedDevice {
            device_id,
            keys: None,
            vouched_by: None,
        };
    }
    match (&entry.identity_key, &entry.identity_signature) {
        (Some(identity), Some(signature)) => {
            if identity_signature_valid(identity, &keys, signature) {
                CheckedDevice {
                    device_id,
                    keys: Some(keys),
                    vouched_by: Some(identity.clone()),
                }
            } else {
                CheckedDevice {
                    device_id,
                    keys: None,
                    vouched_by: None,
                }
            }
        }
        _ => CheckedDevice {
            device_id,
            keys: Some(keys),
            vouched_by: None,
        },
    }
}

/* ───────────────────────── conversation plan ───────────────────────── */

#[derive(Debug, Clone, Deserialize)]
pub struct ConversationInput {
    pub self_user_id: String,
    pub self_device_id: String,
    /// Every member (this user included) → their listed devices.
    pub directory: BTreeMap<String, Vec<DirectoryDevice>>,
    /// Strict mode: only devices the user verified may receive keys.
    #[serde(default)]
    pub strict: bool,
    /// Strict mode: `"user:device"` → the v2 identity the user verified.
    #[serde(default)]
    pub pins: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConversationPlan {
    /// Write this conversation in v3 (else the caller uses v2).
    pub write_v3: bool,
    /// Why not, when `write_v3` is false: `no_devices`, `v2_only_device`
    /// or `unverified_device`.
    pub blocker: Option<String>,
    /// Every listed member device (for Megolm rotation on membership change).
    pub members: Vec<(String, String)>,
    /// Devices that may receive keys (this device excluded). When
    /// `write_v3`, every member device but this one.
    pub recipients: Vec<DeviceKeys>,
}

/// The ADR 0002 rollout rule in one place: v3 only when every device of
/// every member has a valid bundle and, in strict mode, was verified and
/// vouched for by the identity the user verified.
pub fn plan_conversation(input: &ConversationInput) -> ConversationPlan {
    let mut blocker: Option<&str> = None;
    let mut members = Vec::new();
    let mut recipients = Vec::new();
    for (user_id, devices) in &input.directory {
        if devices.is_empty() {
            blocker.get_or_insert("no_devices");
        }
        for entry in devices {
            members.push((user_id.clone(), entry.device_id.clone()));
            let checked = check_device(user_id, entry);
            let Some(keys) = checked.keys else {
                blocker.get_or_insert("v2_only_device");
                continue;
            };
            if *user_id == input.self_user_id && entry.device_id == input.self_device_id {
                continue;
            }
            if input.strict {
                let pinned = input.pins.get(&format!("{user_id}:{}", entry.device_id));
                if checked.vouched_by.is_none() || pinned != checked.vouched_by.as_ref() {
                    blocker.get_or_insert("unverified_device");
                    continue;
                }
            }
            recipients.push(keys);
        }
    }
    ConversationPlan {
        write_v3: blocker.is_none(),
        blocker: blocker.map(str::to_string),
        members,
        recipients,
    }
}

/* ───────────────────────── attachment payload ───────────────────────── */

/// Plaintext of a v3 attachment envelope (`attachments.e2ee_key_ciphertext`
/// is a Megolm message carrying this).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttachmentPayload {
    /// Raw AES-GCM-256 file key, standard base64.
    pub key: String,
    /// Client metadata (name, type, size, poster…), opaque here.
    pub meta: Value,
}

pub fn encode_attachment_payload(payload: &AttachmentPayload) -> String {
    serde_json::json!({ "t": "attachment", "v": 1, "key": payload.key, "meta": payload.meta })
        .to_string()
}

pub fn decode_attachment_payload(text: &str) -> Result<AttachmentPayload> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| E2eeError::Malformed(e.to_string()))?;
    if value.get("t").and_then(Value::as_str) != Some("attachment")
        || value.get("v").and_then(Value::as_u64) != Some(1)
    {
        return Err(E2eeError::Malformed("not an attachment payload".into()));
    }
    let key = value
        .get("key")
        .and_then(Value::as_str)
        .filter(|key| decode_standard_b64(key).is_some_and(|raw| raw.len() == 32))
        .ok_or_else(|| E2eeError::Malformed("invalid attachment key".into()))?;
    let meta = match value.get("meta") {
        Some(meta @ Value::Object(_)) => meta.clone(),
        _ => Value::Object(Default::default()),
    };
    Ok(AttachmentPayload {
        key: key.to_string(),
        meta,
    })
}

/* ───────────────────────── voice room keys ───────────────────────── */

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceKeyContent {
    pub server_id: String,
    pub channel_id: String,
    pub e2ee_version: u64,
    pub key: String,
}

/// The room key from a decrypted Olm payload, only if it is a voice key for
/// exactly this room and version (a relay cannot move a key between rooms).
pub fn validate_voice_key(
    kind: &str,
    content: &Value,
    server_id: &str,
    channel_id: &str,
    version: u64,
) -> Result<String> {
    if kind != VOICE_ROOM_KEY_KIND {
        return Err(E2eeError::Malformed(format!("not a voice key: {kind}")));
    }
    let content: VoiceKeyContent =
        serde_json::from_value(content.clone()).map_err(|e| E2eeError::Malformed(e.to_string()))?;
    if content.server_id != server_id
        || content.channel_id != channel_id
        || content.e2ee_version != version
        || content.key.is_empty()
    {
        return Err(E2eeError::WrongChannel);
    }
    Ok(content.key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceAccount;
    use serde_json::json;

    fn device(user: &str, id: &str) -> DeviceKeys {
        DeviceAccount::new(user, id).device_keys()
    }

    fn entry(keys: Option<DeviceKeys>, id: &str) -> DirectoryDevice {
        DirectoryDevice {
            device_id: id.into(),
            device_keys: keys,
            identity_key: None,
            identity_signature: None,
        }
    }

    fn input(directory: Vec<(&str, Vec<DirectoryDevice>)>) -> ConversationInput {
        ConversationInput {
            self_user_id: "me".into(),
            self_device_id: "M1".into(),
            directory: directory
                .into_iter()
                .map(|(user, devices)| (user.to_string(), devices))
                .collect(),
            strict: false,
            pins: BTreeMap::new(),
        }
    }

    #[test]
    fn v3_only_when_every_device_has_a_bundle() {
        let ok = input(vec![
            ("me", vec![entry(Some(device("me", "M1")), "M1")]),
            ("bob", vec![entry(Some(device("bob", "B1")), "B1")]),
        ]);
        let plan = plan_conversation(&ok);
        assert!(plan.write_v3);
        assert_eq!(plan.recipients.len(), 1, "this device is never a recipient");
        assert_eq!(plan.members.len(), 2);

        let v2 = input(vec![
            ("me", vec![entry(Some(device("me", "M1")), "M1")]),
            (
                "bob",
                vec![entry(Some(device("bob", "B1")), "B1"), entry(None, "B2")],
            ),
        ]);
        let plan = plan_conversation(&v2);
        assert!(!plan.write_v3);
        assert_eq!(plan.blocker.as_deref(), Some("v2_only_device"));

        let empty = input(vec![
            ("me", vec![entry(Some(device("me", "M1")), "M1")]),
            ("bob", vec![]),
        ]);
        assert_eq!(
            plan_conversation(&empty).blocker.as_deref(),
            Some("no_devices")
        );
    }

    #[test]
    fn a_bundle_listed_under_another_device_is_unusable() {
        let swapped = entry(Some(device("bob", "B9")), "B1");
        assert!(check_device("bob", &swapped).keys.is_none());
        let other_user = entry(Some(device("eve", "B1")), "B1");
        assert!(check_device("bob", &other_user).keys.is_none());
        let fine = entry(Some(device("bob", "B1")), "B1");
        assert!(check_device("bob", &fine).keys.is_some());
    }

    #[test]
    fn invalid_identity_signature_disables_the_bundle() {
        let mut listed = entry(Some(device("bob", "B1")), "B1");
        listed.identity_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
        listed.identity_signature = Some("AAAA".into());
        let checked = check_device("bob", &listed);
        assert!(checked.keys.is_none() && checked.vouched_by.is_none());
    }

    #[test]
    fn strict_mode_needs_a_verified_vouching_identity() {
        let bob = device("bob", "B1");
        // A v2 identity (raw Ed25519) vouching for bob's bundle.
        let identity = vodozemac::Ed25519SecretKey::new();
        let signature = identity.sign(bob.identity_signing_input().as_bytes());
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let identity_key = b64(identity.public_key().as_bytes());
        let mut listed = entry(Some(bob), "B1");
        listed.identity_key = Some(identity_key.clone());
        listed.identity_signature = Some(b64(&signature.to_bytes()));

        let mut strict = input(vec![("bob", vec![listed])]);
        strict.strict = true;
        let plan = plan_conversation(&strict);
        assert_eq!(plan.blocker.as_deref(), Some("unverified_device"));
        assert!(
            plan.recipients.is_empty(),
            "never encrypt to an unverified device"
        );

        strict.pins.insert("bob:B1".into(), identity_key);
        let plan = plan_conversation(&strict);
        assert!(plan.write_v3);
        assert_eq!(plan.recipients.len(), 1);
    }

    #[test]
    fn attachment_payload_round_trip_and_validation() {
        let payload = AttachmentPayload {
            key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            meta: json!({ "filename": "a.png" }),
        };
        let text = encode_attachment_payload(&payload);
        assert_eq!(decode_attachment_payload(&text).unwrap(), payload);
        assert!(decode_attachment_payload(r#"{"t":"attachment","v":1,"key":"c2hvcnQ="}"#).is_err());
        assert!(decode_attachment_payload(r#"{"t":"other","v":1}"#).is_err());
    }

    #[test]
    fn voice_keys_are_bound_to_their_room() {
        let content = json!({ "server_id": "s", "channel_id": "c", "e2ee_version": 2, "key": "k" });
        assert_eq!(
            validate_voice_key(VOICE_ROOM_KEY_KIND, &content, "s", "c", 2).unwrap(),
            "k"
        );
        assert!(validate_voice_key(VOICE_ROOM_KEY_KIND, &content, "s", "other", 2).is_err());
        assert!(validate_voice_key(VOICE_ROOM_KEY_KIND, &content, "s", "c", 3).is_err());
        assert!(validate_voice_key("room_key", &content, "s", "c", 2).is_err());
    }
}
