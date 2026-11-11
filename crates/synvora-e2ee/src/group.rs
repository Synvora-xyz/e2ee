//! Megolm group sessions: the encryption of conversation content (v3).
//!
//! Each sending device keeps one [`OutboundGroupSession`] per conversation and
//! shares its key with every member device over Olm (a `room_key` payload).
//! Receivers hold an [`InboundGroupSession`] bound to the conversation and to
//! the device that shared it.
//!
//! What v3 guarantees on top of Megolm itself:
//! * **context binding** — the encrypted payload carries the conversation id
//!   and a client nonce; a message moved to another conversation is rejected;
//! * **sender binding** — the author the server claims must be the device that
//!   shared the session key over Olm;
//! * **replay protection** — a `(session, message_index)` pair can only ever
//!   belong to one message id ([`ReplayGuard`]).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vodozemac::megolm::{
    ExportedSessionKey, GroupSession, GroupSessionPickle, InboundGroupSession as VInbound,
    InboundGroupSessionPickle, MegolmMessage, SessionConfig, SessionKey,
};

use crate::device::{decode_b64, encode_b64, DeviceAccount, DeviceKeys};
use crate::error::{E2eeError, Result};
use crate::olm_channel::ToDeviceMessage;

/// `v` of conversation messages encrypted by this crate.
pub const MESSAGE_VERSION: u32 = 3;
pub const MESSAGE_ALGORITHM: &str = "megolm.v1";
/// Olm payload kinds.
pub const ROOM_KEY_KIND: &str = "room_key";
pub const FORWARDED_ROOM_KEYS_KIND: &str = "forwarded_room_keys";

/// Rotate an outbound session after this many messages…
pub const ROTATION_MAX_MESSAGES: u64 = 100;
/// …or after this long (ms), whichever comes first. Bounds how much history a
/// single leaked session key exposes.
pub const ROTATION_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Content of a `room_key` Olm payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomKey {
    pub v: u32,
    pub channel_id: String,
    pub session_id: String,
    pub session_key: String,
}

/// How a receiver obtained a session key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAuthenticity {
    /// Received over Olm from the device that created the session: messages
    /// are cryptographically attributable to that device.
    Direct,
    /// Imported from a history share, backup or device transfer: the Megolm
    /// signature still proves integrity, but the session→sender binding rests
    /// on whoever forwarded it. UIs should say "shared history".
    Forwarded,
}

/// A conversation message as stored on the server (`messages.ciphertext`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMessage {
    pub v: u32,
    pub alg: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    /// Base64 (unpadded) Megolm message.
    pub ciphertext: String,
}

impl EncryptedMessage {
    /// Encoding used in the `ciphertext` column: base64 of the JSON, like v2,
    /// so both versions share storage and the reader dispatches on `v`.
    pub fn to_wire(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(self).expect("serializable"))
    }

    pub fn from_wire(wire: &str) -> Result<Self> {
        let bytes = decode_wire(wire)?;
        let version = version_of(&bytes)?;
        if version != MESSAGE_VERSION {
            return Err(E2eeError::UnsupportedVersion(version));
        }
        let message: Self =
            serde_json::from_slice(&bytes).map_err(|e| E2eeError::Malformed(e.to_string()))?;
        if message.alg != MESSAGE_ALGORITHM {
            return Err(E2eeError::Malformed(format!(
                "unknown algorithm {}",
                message.alg
            )));
        }
        Ok(message)
    }
}

fn decode_wire(wire: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(wire.trim())
        .map_err(|e| E2eeError::Malformed(e.to_string()))
}

fn version_of(json: &[u8]) -> Result<u32> {
    #[derive(Deserialize)]
    struct Versioned {
        v: u32,
    }
    serde_json::from_slice::<Versioned>(json)
        .map(|versioned| versioned.v)
        .map_err(|e| E2eeError::Malformed(e.to_string()))
}

/// Envelope version of a stored `ciphertext` (2 = legacy RSA envelope, 3 =
/// Megolm). Clients dispatch on this: v2 goes to the frozen legacy reader so
/// pre-migration history stays readable forever.
pub fn wire_version(wire: &str) -> Result<u32> {
    version_of(&decode_wire(wire)?)
}

/// Plaintext inside every v3 message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MessagePayload {
    v: u32,
    channel_id: String,
    /// Client-generated id, unique per message (also used for send dedupe).
    nonce: String,
    sent_at_ms: u64,
    body: String,
}

/// Result of decrypting a v3 message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecryptedMessage {
    pub body: String,
    pub nonce: String,
    pub sent_at_ms: u64,
    pub message_index: u32,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub authenticity: KeyAuthenticity,
}

/// This device's sending session for one conversation.
pub struct OutboundGroupSession {
    channel_id: String,
    session: GroupSession,
    created_at_ms: u64,
    message_count: u64,
    /// `user_id\ndevice_id` of every device the key was shared with.
    shared_with: BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
struct OutboundPickle {
    channel_id: String,
    created_at_ms: u64,
    message_count: u64,
    shared_with: BTreeSet<String>,
    session: String,
}

fn device_slot(user_id: &str, device_id: &str) -> String {
    format!("{user_id}\n{device_id}")
}

impl OutboundGroupSession {
    pub fn new(channel_id: impl Into<String>, now_ms: u64) -> Self {
        Self {
            channel_id: channel_id.into(),
            session: GroupSession::new(SessionConfig::version_1()),
            created_at_ms: now_ms,
            message_count: 0,
            shared_with: BTreeSet::new(),
        }
    }

    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    pub fn session_id(&self) -> String {
        self.session.session_id()
    }

    /// The key to send (over Olm) to a device that should read this session
    /// from its current position onwards.
    pub fn room_key(&self) -> RoomKey {
        RoomKey {
            v: 1,
            channel_id: self.channel_id.clone(),
            session_id: self.session.session_id(),
            session_key: self.session.session_key().to_base64(),
        }
    }

    pub fn mark_shared_with(&mut self, user_id: &str, device_id: &str) {
        self.shared_with.insert(device_slot(user_id, device_id));
    }

    pub fn is_shared_with(&self, user_id: &str, device_id: &str) -> bool {
        self.shared_with.contains(&device_slot(user_id, device_id))
    }

    /// Whether to start a new session before the next send: too old, too many
    /// messages, or a device that had the key is no longer a member (it must
    /// not read what comes next).
    pub fn needs_rotation(&self, now_ms: u64, member_devices: &[(String, String)]) -> bool {
        if self.message_count >= ROTATION_MAX_MESSAGES
            || now_ms.saturating_sub(self.created_at_ms) >= ROTATION_MAX_AGE_MS
        {
            return true;
        }
        let members: BTreeSet<String> = member_devices
            .iter()
            .map(|(user, device)| device_slot(user, device))
            .collect();
        self.shared_with.iter().any(|slot| !members.contains(slot))
    }

    /// The matching receiving session for this device itself, so it can read
    /// its own messages (a Megolm sender cannot decrypt with the outbound
    /// session). Created when the outbound session is.
    pub fn own_inbound(&self, me: &DeviceAccount) -> InboundGroupSession {
        InboundGroupSession {
            channel_id: self.channel_id.clone(),
            sender_user_id: me.user_id().to_string(),
            sender_device_id: me.device_id().to_string(),
            sender_ed25519: me.ed25519_key(),
            authenticity: KeyAuthenticity::Direct,
            session: VInbound::new(&self.session.session_key(), SessionConfig::version_1()),
        }
    }

    /// Encrypt a message body for this conversation.
    pub fn encrypt(
        &mut self,
        me: &DeviceAccount,
        body: &str,
        nonce: &str,
        now_ms: u64,
    ) -> Result<EncryptedMessage> {
        if nonce.is_empty() {
            return Err(E2eeError::Malformed("a message nonce is required".into()));
        }
        let payload = MessagePayload {
            v: MESSAGE_VERSION,
            channel_id: self.channel_id.clone(),
            nonce: nonce.to_string(),
            sent_at_ms: now_ms,
            body: body.to_string(),
        };
        let plaintext =
            serde_json::to_vec(&payload).map_err(|e| E2eeError::Malformed(e.to_string()))?;
        let message = self.session.encrypt(plaintext);
        self.message_count += 1;
        Ok(EncryptedMessage {
            v: MESSAGE_VERSION,
            alg: MESSAGE_ALGORITHM.to_string(),
            session_id: self.session.session_id(),
            sender_user_id: me.user_id().to_string(),
            sender_device_id: me.device_id().to_string(),
            ciphertext: encode_b64(&message.to_bytes()),
        })
    }

    pub fn pickle(&self, pickle_key: &[u8; 32]) -> Result<String> {
        serde_json::to_string(&OutboundPickle {
            channel_id: self.channel_id.clone(),
            created_at_ms: self.created_at_ms,
            message_count: self.message_count,
            shared_with: self.shared_with.clone(),
            session: self.session.pickle().encrypt(pickle_key),
        })
        .map_err(|e| E2eeError::Pickle(e.to_string()))
    }

    pub fn from_pickle(pickled: &str, pickle_key: &[u8; 32]) -> Result<Self> {
        let pickle: OutboundPickle =
            serde_json::from_str(pickled).map_err(|e| E2eeError::Pickle(e.to_string()))?;
        let session = GroupSessionPickle::from_encrypted(&pickle.session, pickle_key)
            .map_err(|e| E2eeError::Pickle(e.to_string()))?;
        Ok(Self {
            channel_id: pickle.channel_id,
            session: GroupSession::from_pickle(session),
            created_at_ms: pickle.created_at_ms,
            message_count: pickle.message_count,
            shared_with: pickle.shared_with,
        })
    }
}

/// A session key exported for history sharing, backup or device transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedRoomKey {
    pub v: u32,
    pub channel_id: String,
    pub session_id: String,
    /// vodozemac exported session key (base64), valid from `first_index` on.
    pub session_key: String,
    pub first_index: u32,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub sender_ed25519: String,
}

/// A receiving session for one sender device in one conversation.
pub struct InboundGroupSession {
    channel_id: String,
    sender_user_id: String,
    sender_device_id: String,
    sender_ed25519: String,
    authenticity: KeyAuthenticity,
    session: VInbound,
}

#[derive(Serialize, Deserialize)]
struct InboundPickle {
    channel_id: String,
    sender_user_id: String,
    sender_device_id: String,
    sender_ed25519: String,
    authenticity: KeyAuthenticity,
    session: String,
}

impl InboundGroupSession {
    /// Build from a `room_key` payload received over Olm from `sender` (the
    /// payload was already validated by [`crate::olm_channel`]).
    pub fn from_room_key(message: &ToDeviceMessage, sender: &DeviceKeys) -> Result<Self> {
        if message.kind != ROOM_KEY_KIND {
            return Err(E2eeError::Malformed(format!(
                "not a room key: {}",
                message.kind
            )));
        }
        if message.sender_user_id != sender.user_id || message.sender_device_id != sender.device_id
        {
            return Err(E2eeError::SenderMismatch);
        }
        let key: RoomKey = serde_json::from_value(message.content.clone())
            .map_err(|e| E2eeError::Malformed(e.to_string()))?;
        let session_key = SessionKey::from_base64(&key.session_key)
            .map_err(|e| E2eeError::InvalidKey(e.to_string()))?;
        let session = VInbound::new(&session_key, SessionConfig::version_1());
        if session.session_id() != key.session_id {
            return Err(E2eeError::Malformed(
                "session id does not match its key".into(),
            ));
        }
        Ok(Self {
            channel_id: key.channel_id,
            sender_user_id: sender.user_id.clone(),
            sender_device_id: sender.device_id.clone(),
            sender_ed25519: sender.ed25519.clone(),
            authenticity: KeyAuthenticity::Direct,
            session,
        })
    }

    /// Import a forwarded key (history share / backup / device transfer).
    pub fn from_export(export: &ExportedRoomKey) -> Result<Self> {
        Self::from_export_shared_by(export, None)
    }

    /// Import a history-share key. `shared_by` is the (user, device) that
    /// signed the share envelope — verified by the caller. When it is the
    /// session's own sender device, the author handed over its own key: as
    /// attributable as a direct room key, so it is not marked forwarded.
    pub fn from_export_shared_by(
        export: &ExportedRoomKey,
        shared_by: Option<(&str, &str)>,
    ) -> Result<Self> {
        let key = ExportedSessionKey::from_base64(&export.session_key)
            .map_err(|e| E2eeError::InvalidKey(e.to_string()))?;
        let session = VInbound::import(&key, SessionConfig::version_1());
        if session.session_id() != export.session_id {
            return Err(E2eeError::Malformed(
                "session id does not match its key".into(),
            ));
        }
        Ok(Self {
            channel_id: export.channel_id.clone(),
            sender_user_id: export.sender_user_id.clone(),
            sender_device_id: export.sender_device_id.clone(),
            sender_ed25519: export.sender_ed25519.clone(),
            authenticity: match shared_by {
                Some((user, device))
                    if user == export.sender_user_id && device == export.sender_device_id =>
                {
                    KeyAuthenticity::Direct
                }
                _ => KeyAuthenticity::Forwarded,
            },
            session,
        })
    }

    pub fn session_id(&self) -> String {
        self.session.session_id()
    }

    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    pub fn authenticity(&self) -> KeyAuthenticity {
        self.authenticity
    }

    /// Export from the first index this session knows (to share everything
    /// this device can read).
    pub fn export(&self) -> ExportedRoomKey {
        self.export_with(
            self.session.export_at_first_known_index(),
            self.first_known_index(),
        )
    }

    /// Export from `index` on (e.g. share only recent history). `None` if this
    /// session cannot reach that far back.
    pub fn export_from(&mut self, index: u32) -> Option<ExportedRoomKey> {
        let key = self.session.export_at(index)?;
        Some(self.export_with(key, index))
    }

    fn first_known_index(&self) -> u32 {
        self.session.first_known_index()
    }

    fn export_with(&self, key: ExportedSessionKey, first_index: u32) -> ExportedRoomKey {
        ExportedRoomKey {
            v: 1,
            channel_id: self.channel_id.clone(),
            session_id: self.session.session_id(),
            session_key: key.to_base64(),
            first_index,
            sender_user_id: self.sender_user_id.clone(),
            sender_device_id: self.sender_device_id.clone(),
            sender_ed25519: self.sender_ed25519.clone(),
        }
    }

    /// Decrypt a message of this conversation.
    ///
    /// `expected_channel_id` and `claimed_author_id` come from the server's
    /// message row; `message_id` is its id. All three are checked against what
    /// is cryptographically bound to the message.
    pub fn decrypt(
        &mut self,
        message: &EncryptedMessage,
        expected_channel_id: &str,
        claimed_author_id: &str,
        message_id: &str,
        replay: &mut ReplayGuard,
    ) -> Result<DecryptedMessage> {
        if message.session_id != self.session.session_id() {
            return Err(E2eeError::Malformed(
                "message is for another session".into(),
            ));
        }
        if self.channel_id != expected_channel_id {
            return Err(E2eeError::WrongChannel);
        }
        if message.sender_user_id != self.sender_user_id
            || message.sender_device_id != self.sender_device_id
            || claimed_author_id != self.sender_user_id
        {
            return Err(E2eeError::SenderMismatch);
        }
        let megolm = MegolmMessage::from_bytes(&decode_b64(&message.ciphertext)?)
            .map_err(|e| E2eeError::Malformed(e.to_string()))?;
        let decrypted = self
            .session
            .decrypt(&megolm)
            .map_err(|e| E2eeError::Decryption(e.to_string()))?;
        let payload: MessagePayload = serde_json::from_slice(&decrypted.plaintext)
            .map_err(|e| E2eeError::Malformed(e.to_string()))?;
        if payload.v != MESSAGE_VERSION {
            return Err(E2eeError::UnsupportedVersion(payload.v));
        }
        if payload.channel_id != expected_channel_id {
            return Err(E2eeError::WrongChannel);
        }
        replay.check_and_record(&message.session_id, decrypted.message_index, message_id)?;
        Ok(DecryptedMessage {
            body: payload.body,
            nonce: payload.nonce,
            sent_at_ms: payload.sent_at_ms,
            message_index: decrypted.message_index,
            sender_user_id: self.sender_user_id.clone(),
            sender_device_id: self.sender_device_id.clone(),
            authenticity: self.authenticity,
        })
    }

    pub fn pickle(&self, pickle_key: &[u8; 32]) -> Result<String> {
        serde_json::to_string(&InboundPickle {
            channel_id: self.channel_id.clone(),
            sender_user_id: self.sender_user_id.clone(),
            sender_device_id: self.sender_device_id.clone(),
            sender_ed25519: self.sender_ed25519.clone(),
            authenticity: self.authenticity,
            session: self.session.pickle().encrypt(pickle_key),
        })
        .map_err(|e| E2eeError::Pickle(e.to_string()))
    }

    pub fn from_pickle(pickled: &str, pickle_key: &[u8; 32]) -> Result<Self> {
        let pickle: InboundPickle =
            serde_json::from_str(pickled).map_err(|e| E2eeError::Pickle(e.to_string()))?;
        let session = InboundGroupSessionPickle::from_encrypted(&pickle.session, pickle_key)
            .map_err(|e| E2eeError::Pickle(e.to_string()))?;
        Ok(Self {
            channel_id: pickle.channel_id,
            sender_user_id: pickle.sender_user_id,
            sender_device_id: pickle.sender_device_id,
            sender_ed25519: pickle.sender_ed25519,
            authenticity: pickle.authenticity,
            session: VInbound::from_pickle(session),
        })
    }
}

/// Remembers which message id used each `(session, message_index)`, so the
/// server cannot present the same ciphertext as a second, different message.
/// Re-decrypting the same message (same id) is fine.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ReplayGuard {
    seen: BTreeMap<String, String>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(
        &mut self,
        session_id: &str,
        index: u32,
        message_id: &str,
    ) -> Result<()> {
        let slot = format!("{session_id}:{index}");
        match self.seen.get(&slot) {
            Some(existing) if existing != message_id => Err(E2eeError::Replay {
                session_id: session_id.to_string(),
                index,
            }),
            Some(_) => Ok(()),
            None => {
                self.seen.insert(slot, message_id.to_string());
                Ok(())
            }
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}
