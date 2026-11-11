//! JavaScript bindings (web + desktop). Structured values cross the boundary
//! as JSON strings, so the TypeScript side stays a thin, typed wrapper
//! (`web/src/lib/e2ee/core.ts`) and every rule lives in Rust.

use wasm_bindgen::prelude::*;

use crate::device::{DeviceAccount, DeviceKeys, SignedOneTimeKey};
use crate::error::E2eeError;
use crate::group::{
    EncryptedMessage, ExportedRoomKey, InboundGroupSession, OutboundGroupSession, ReplayGuard,
};
use crate::olm_channel::{validate_to_device, OlmChannel, OlmCiphertext, ToDeviceMessage};

fn js_error(error: E2eeError) -> JsError {
    JsError::new(&error.to_string())
}

fn parse<T: serde::de::DeserializeOwned>(json: &str, what: &str) -> Result<T, JsError> {
    serde_json::from_str(json).map_err(|e| JsError::new(&format!("invalid {what}: {e}")))
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(|e| JsError::new(&e.to_string()))
}

fn pickle_key(bytes: &[u8]) -> Result<[u8; 32], JsError> {
    bytes
        .try_into()
        .map_err(|_| JsError::new("pickle key must be 32 bytes"))
}

/// Milliseconds from JS (`Date.now()`); negative/NaN clamp to 0.
fn ms(value: f64) -> u64 {
    if value.is_finite() && value > 0.0 {
        value as u64
    } else {
        0
    }
}

#[wasm_bindgen(js_name = wireVersion)]
pub fn wire_version(wire: &str) -> Result<u32, JsError> {
    crate::group::wire_version(wire).map_err(js_error)
}

#[wasm_bindgen]
pub struct Device(DeviceAccount);

#[wasm_bindgen]
impl Device {
    #[wasm_bindgen(constructor)]
    pub fn new(user_id: &str, device_id: &str) -> Device {
        Device(DeviceAccount::new(user_id, device_id))
    }

    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<Device, JsError> {
        DeviceAccount::from_pickle(pickle, &pickle_key(key)?)
            .map(Device)
            .map_err(js_error)
    }

    pub fn pickle(&self, key: &[u8]) -> Result<String, JsError> {
        self.0.pickle(&pickle_key(key)?).map_err(js_error)
    }

    #[wasm_bindgen(getter, js_name = userId)]
    pub fn user_id(&self) -> String {
        self.0.user_id().to_string()
    }

    #[wasm_bindgen(getter, js_name = deviceId)]
    pub fn device_id(&self) -> String {
        self.0.device_id().to_string()
    }

    #[wasm_bindgen(js_name = deviceKeys)]
    pub fn device_keys(&self) -> Result<String, JsError> {
        to_json(&self.0.device_keys())
    }

    /// JSON array of signed one-time keys to upload.
    #[wasm_bindgen(js_name = generateOneTimeKeys)]
    pub fn generate_one_time_keys(&mut self, count: usize) -> Result<String, JsError> {
        to_json(&self.0.generate_one_time_keys(count))
    }

    #[wasm_bindgen(js_name = unpublishedOneTimeKeys)]
    pub fn unpublished_one_time_keys(&self) -> Result<String, JsError> {
        to_json(&self.0.unpublished_one_time_keys())
    }

    #[wasm_bindgen(js_name = markKeysAsPublished)]
    pub fn mark_keys_as_published(&mut self) {
        self.0.mark_keys_as_published();
    }

    #[wasm_bindgen(js_name = maxOneTimeKeys)]
    pub fn max_one_time_keys(&self) -> usize {
        self.0.max_one_time_keys()
    }

    #[wasm_bindgen(js_name = openChannel)]
    pub fn open_channel(
        &self,
        recipient_keys: &str,
        one_time_key: &str,
    ) -> Result<Channel, JsError> {
        let recipient: DeviceKeys = parse(recipient_keys, "device keys")?;
        let otk: SignedOneTimeKey = parse(one_time_key, "one-time key")?;
        self.0
            .open_channel(&recipient, &otk)
            .map(Channel)
            .map_err(js_error)
    }

    /// Accept the pre-key message that opens a channel from `sender`.
    #[wasm_bindgen(js_name = acceptChannel)]
    pub fn accept_channel(
        &mut self,
        sender_keys: &str,
        message_type: usize,
        body: &str,
    ) -> Result<AcceptedChannel, JsError> {
        let sender: DeviceKeys = parse(sender_keys, "device keys")?;
        let (channel, plaintext) = self
            .0
            .accept_channel(&sender, message_type, body)
            .map_err(js_error)?;
        let message = validate_to_device(&self.0, &sender, &plaintext).map_err(js_error)?;
        Ok(AcceptedChannel {
            channel: Some(channel),
            message,
        })
    }
}

#[wasm_bindgen]
pub struct AcceptedChannel {
    channel: Option<OlmChannel>,
    message: ToDeviceMessage,
}

#[wasm_bindgen]
impl AcceptedChannel {
    /// The decrypted first payload (JSON `ToDeviceMessage`).
    pub fn message(&self) -> Result<String, JsError> {
        to_json(&self.message)
    }

    /// Take the channel out (can be called once).
    #[wasm_bindgen(js_name = takeChannel)]
    pub fn take_channel(&mut self) -> Result<Channel, JsError> {
        self.channel
            .take()
            .map(Channel)
            .ok_or_else(|| JsError::new("channel already taken"))
    }
}

#[wasm_bindgen]
pub struct Channel(OlmChannel);

#[wasm_bindgen]
impl Channel {
    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<Channel, JsError> {
        OlmChannel::from_pickle(pickle, &pickle_key(key)?)
            .map(Channel)
            .map_err(js_error)
    }

    pub fn pickle(&self, key: &[u8]) -> Result<String, JsError> {
        self.0.pickle(&pickle_key(key)?).map_err(js_error)
    }

    #[wasm_bindgen(getter, js_name = sessionId)]
    pub fn session_id(&self) -> String {
        self.0.session_id()
    }

    #[wasm_bindgen(js_name = peerKeys)]
    pub fn peer_keys(&self) -> Result<String, JsError> {
        to_json(self.0.peer())
    }

    /// Returns JSON `OlmCiphertext`.
    pub fn encrypt(
        &mut self,
        device: &Device,
        kind: &str,
        content_json: &str,
    ) -> Result<String, JsError> {
        let content: serde_json::Value = parse(content_json, "content")?;
        to_json(&self.0.encrypt(&device.0, kind, content).map_err(js_error)?)
    }

    /// Returns JSON `ToDeviceMessage`.
    pub fn decrypt(&mut self, device: &Device, ciphertext_json: &str) -> Result<String, JsError> {
        let ciphertext: OlmCiphertext = parse(ciphertext_json, "ciphertext")?;
        to_json(&self.0.decrypt(&device.0, &ciphertext).map_err(js_error)?)
    }
}

#[wasm_bindgen]
pub struct Outbound(OutboundGroupSession);

#[wasm_bindgen]
impl Outbound {
    #[wasm_bindgen(constructor)]
    pub fn new(channel_id: &str, now_ms: f64) -> Outbound {
        Outbound(OutboundGroupSession::new(channel_id, ms(now_ms)))
    }

    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<Outbound, JsError> {
        OutboundGroupSession::from_pickle(pickle, &pickle_key(key)?)
            .map(Outbound)
            .map_err(js_error)
    }

    pub fn pickle(&self, key: &[u8]) -> Result<String, JsError> {
        self.0.pickle(&pickle_key(key)?).map_err(js_error)
    }

    #[wasm_bindgen(getter, js_name = sessionId)]
    pub fn session_id(&self) -> String {
        self.0.session_id()
    }

    #[wasm_bindgen(getter, js_name = channelId)]
    pub fn channel_id(&self) -> String {
        self.0.channel_id().to_string()
    }

    #[wasm_bindgen(js_name = roomKey)]
    pub fn room_key(&self) -> Result<String, JsError> {
        to_json(&self.0.room_key())
    }

    /// Receiving session for this device's own messages.
    #[wasm_bindgen(js_name = ownInbound)]
    pub fn own_inbound(&self, device: &Device) -> Inbound {
        Inbound(self.0.own_inbound(&device.0))
    }

    #[wasm_bindgen(js_name = markSharedWith)]
    pub fn mark_shared_with(&mut self, user_id: &str, device_id: &str) {
        self.0.mark_shared_with(user_id, device_id);
    }

    #[wasm_bindgen(js_name = isSharedWith)]
    pub fn is_shared_with(&self, user_id: &str, device_id: &str) -> bool {
        self.0.is_shared_with(user_id, device_id)
    }

    /// `members_json`: `[["userId","deviceId"], ...]` of current member devices.
    #[wasm_bindgen(js_name = needsRotation)]
    pub fn needs_rotation(&self, now_ms: f64, members_json: &str) -> Result<bool, JsError> {
        let members: Vec<(String, String)> = parse(members_json, "members")?;
        Ok(self.0.needs_rotation(ms(now_ms), &members))
    }

    /// Returns the wire string to store in the message's `ciphertext`.
    pub fn encrypt(
        &mut self,
        device: &Device,
        body: &str,
        nonce: &str,
        now_ms: f64,
    ) -> Result<String, JsError> {
        Ok(self
            .0
            .encrypt(&device.0, body, nonce, ms(now_ms))
            .map_err(js_error)?
            .to_wire())
    }
}

#[wasm_bindgen]
pub struct Inbound(InboundGroupSession);

#[wasm_bindgen]
impl Inbound {
    /// From a validated `room_key` to-device message and its sender's bundle.
    #[wasm_bindgen(js_name = fromRoomKey)]
    pub fn from_room_key(message_json: &str, sender_keys: &str) -> Result<Inbound, JsError> {
        let message: ToDeviceMessage = parse(message_json, "to-device message")?;
        let sender: DeviceKeys = parse(sender_keys, "device keys")?;
        InboundGroupSession::from_room_key(&message, &sender)
            .map(Inbound)
            .map_err(js_error)
    }

    #[wasm_bindgen(js_name = fromExport)]
    pub fn from_export(export_json: &str) -> Result<Inbound, JsError> {
        let export: ExportedRoomKey = parse(export_json, "exported room key")?;
        InboundGroupSession::from_export(&export)
            .map(Inbound)
            .map_err(js_error)
    }

    /// A history-share key; not marked forwarded when the (verified) sharing
    /// device is the session's own sender.
    #[wasm_bindgen(js_name = fromSharedExport)]
    pub fn from_shared_export(
        export_json: &str,
        shared_by_user: &str,
        shared_by_device: &str,
    ) -> Result<Inbound, JsError> {
        let export: ExportedRoomKey = parse(export_json, "exported room key")?;
        InboundGroupSession::from_export_shared_by(
            &export,
            Some((shared_by_user, shared_by_device)),
        )
        .map(Inbound)
        .map_err(js_error)
    }

    /// True when the key came from a forward (history share by someone else,
    /// backup), not from the sender device itself.
    #[wasm_bindgen(getter)]
    pub fn forwarded(&self) -> bool {
        self.0.authenticity() == crate::group::KeyAuthenticity::Forwarded
    }

    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<Inbound, JsError> {
        InboundGroupSession::from_pickle(pickle, &pickle_key(key)?)
            .map(Inbound)
            .map_err(js_error)
    }

    pub fn pickle(&self, key: &[u8]) -> Result<String, JsError> {
        self.0.pickle(&pickle_key(key)?).map_err(js_error)
    }

    #[wasm_bindgen(getter, js_name = sessionId)]
    pub fn session_id(&self) -> String {
        self.0.session_id()
    }

    #[wasm_bindgen(getter, js_name = channelId)]
    pub fn channel_id(&self) -> String {
        self.0.channel_id().to_string()
    }

    pub fn export(&self) -> Result<String, JsError> {
        to_json(&self.0.export())
    }

    #[wasm_bindgen(js_name = exportFrom)]
    pub fn export_from(&mut self, index: u32) -> Result<Option<String>, JsError> {
        self.0
            .export_from(index)
            .map(|export| to_json(&export))
            .transpose()
    }

    /// Returns JSON `DecryptedMessage`.
    pub fn decrypt(
        &mut self,
        wire: &str,
        expected_channel_id: &str,
        claimed_author_id: &str,
        message_id: &str,
        guard: &mut Guard,
    ) -> Result<String, JsError> {
        let message = EncryptedMessage::from_wire(wire).map_err(js_error)?;
        let decrypted = self
            .0
            .decrypt(
                &message,
                expected_channel_id,
                claimed_author_id,
                message_id,
                &mut guard.0,
            )
            .map_err(js_error)?;
        to_json(&decrypted)
    }
}

/// Session id + sender of a v3 wire message, to find the inbound session.
#[wasm_bindgen(js_name = inspectMessage)]
pub fn inspect_message(wire: &str) -> Result<String, JsError> {
    let message = EncryptedMessage::from_wire(wire).map_err(js_error)?;
    to_json(&serde_json::json!({
        "session_id": message.session_id,
        "sender_user_id": message.sender_user_id,
        "sender_device_id": message.sender_device_id,
    }))
}

#[wasm_bindgen]
pub struct Guard(ReplayGuard);

#[wasm_bindgen]
impl Guard {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Guard {
        Guard(ReplayGuard::new())
    }

    #[wasm_bindgen(js_name = fromJson)]
    pub fn from_json(json: &str) -> Result<Guard, JsError> {
        parse(json, "replay guard").map(Guard)
    }

    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> Result<String, JsError> {
        to_json(&self.0)
    }
}

impl Default for Guard {
    fn default() -> Self {
        Self::new()
    }
}

/* ───────────────────────── shared protocol rules (policy) ───────────────────────── */

/// A directory entry listed under `user_id`, checked (JSON `CheckedDevice`).
#[wasm_bindgen(js_name = checkDevice)]
pub fn check_device(user_id: &str, entry_json: &str) -> Result<String, JsError> {
    let entry: crate::policy::DirectoryDevice = parse(entry_json, "directory entry")?;
    to_json(&crate::policy::check_device(user_id, &entry))
}

/// Who a conversation is encrypted to (JSON `ConversationPlan`).
#[wasm_bindgen(js_name = planConversation)]
pub fn plan_conversation(input_json: &str) -> Result<String, JsError> {
    let input: crate::policy::ConversationInput = parse(input_json, "conversation input")?;
    to_json(&crate::policy::plan_conversation(&input))
}

/// What a device's v2 identity signs to vouch for its v3 bundle.
#[wasm_bindgen(js_name = identitySigningInput)]
pub fn identity_signing_input(keys_json: &str) -> Result<String, JsError> {
    let keys: DeviceKeys = parse(keys_json, "device keys")?;
    Ok(keys.identity_signing_input())
}

#[wasm_bindgen(js_name = encodeAttachmentPayload)]
pub fn encode_attachment_payload(key: &str, meta_json: &str) -> Result<String, JsError> {
    let meta: serde_json::Value = parse(meta_json, "attachment metadata")?;
    Ok(crate::policy::encode_attachment_payload(
        &crate::policy::AttachmentPayload {
            key: key.to_string(),
            meta,
        },
    ))
}

/// JSON `{key, meta}` of a decrypted attachment payload, or an error.
#[wasm_bindgen(js_name = decodeAttachmentPayload)]
pub fn decode_attachment_payload(text: &str) -> Result<String, JsError> {
    to_json(&crate::policy::decode_attachment_payload(text).map_err(js_error)?)
}

/// The room key of a decrypted Olm payload, if it is for exactly this room.
#[wasm_bindgen(js_name = validateVoiceKey)]
pub fn validate_voice_key(
    kind: &str,
    content_json: &str,
    server_id: &str,
    channel_id: &str,
    version: f64,
) -> Result<String, JsError> {
    let content: serde_json::Value = parse(content_json, "voice key content")?;
    crate::policy::validate_voice_key(kind, &content, server_id, channel_id, ms(version))
        .map_err(js_error)
}

#[wasm_bindgen(js_name = voiceRoomKeyKind)]
pub fn voice_room_key_kind() -> String {
    crate::policy::VOICE_ROOM_KEY_KIND.to_string()
}

/* ───────────────────────── cross-signing (ADR 0003) ───────────────────────── */

use crate::cross_signing::{self as xsign, CrossSigningPublic, CrossSigningSecrets, SignedDevice};

fn secrets(json: &str) -> Result<CrossSigningSecrets, JsError> {
    CrossSigningSecrets::from_json(json).map_err(js_error)
}

/// New account identity: JSON `{secrets, public}` (`secrets` is itself a
/// JSON string, to be kept in secure storage).
#[wasm_bindgen(js_name = xsignGenerate)]
pub fn xsign_generate(user_id: &str) -> Result<String, JsError> {
    let generated = CrossSigningSecrets::generate();
    let public = generated.public(user_id).map_err(js_error)?;
    to_json(&serde_json::json!({ "secrets": generated.to_json(), "public": public }))
}

/// The published keys (JSON `CrossSigningPublic`) of stored secrets.
#[wasm_bindgen(js_name = xsignPublic)]
pub fn xsign_public(user_id: &str, secrets_json: &str) -> Result<String, JsError> {
    to_json(&secrets(secrets_json)?.public(user_id).map_err(js_error)?)
}

#[wasm_bindgen(js_name = xsignVerifyPublic)]
pub fn xsign_verify_public(user_id: &str, public_json: &str) -> bool {
    serde_json::from_str::<CrossSigningPublic>(public_json)
        .map(|public| public.verify(user_id).is_ok())
        .unwrap_or(false)
}

/// Whether received secrets are exactly the private half of `public`.
#[wasm_bindgen(js_name = xsignSecretsMatch)]
pub fn xsign_secrets_match(secrets_json: &str, public_json: &str) -> bool {
    match (
        CrossSigningSecrets::from_json(secrets_json),
        serde_json::from_str::<CrossSigningPublic>(public_json),
    ) {
        (Ok(secrets), Ok(public)) => secrets.matches(&public),
        _ => false,
    }
}

#[wasm_bindgen(js_name = xsignSignDevice)]
pub fn xsign_sign_device(
    user_id: &str,
    secrets_json: &str,
    device_json: &str,
) -> Result<String, JsError> {
    let device: SignedDevice = parse(device_json, "device")?;
    secrets(secrets_json)?
        .sign_device(user_id, &device)
        .map_err(js_error)
}

/// The next device list body: input JSON `{keys, parent, author, add,
/// remove}`, output JSON body or `null` (nothing changes).
#[wasm_bindgen(js_name = xsignNextDeviceList)]
pub fn xsign_next_device_list(input_json: &str) -> Result<String, JsError> {
    let input: serde_json::Value = parse(input_json, "next device list")?;
    to_json(&xsign::device_list_json::next(&input).map_err(js_error)?)
}

/// What the author device signs: input JSON `{keys, body}`.
#[wasm_bindgen(js_name = xsignDeviceListInput)]
pub fn xsign_device_list_input(input_json: &str) -> Result<String, JsError> {
    let input: serde_json::Value = parse(input_json, "device list input")?;
    xsign::device_list_json::input(&input).map_err(js_error)
}

/// Finish a device list the author signed: input JSON `{body,
/// author_signature}`, output JSON `DeviceList`.
#[wasm_bindgen(js_name = xsignSignDeviceList)]
pub fn xsign_sign_device_list(
    user_id: &str,
    secrets_json: &str,
    input_json: &str,
) -> Result<String, JsError> {
    #[derive(serde::Deserialize)]
    struct Input {
        body: xsign::DeviceListBody,
        author_signature: String,
    }
    let input: Input = parse(input_json, "device list")?;
    to_json(
        &secrets(secrets_json)?
            .sign_device_list(user_id, &input.body, &input.author_signature)
            .map_err(js_error)?,
    )
}

/// Verify a served device list history: input JSON `{keys, checkpoint,
/// head, chain}`, output JSON `DeviceChainCheck` (`status`: current /
/// absent / fork / stale / invalid; `current` carries `list` and `hash`).
#[wasm_bindgen(js_name = xsignCheckDeviceChain)]
pub fn xsign_check_device_chain(input_json: &str) -> Result<String, JsError> {
    let input: serde_json::Value = parse(input_json, "device chain")?;
    to_json(&xsign::device_list_json::check_chain(&input).map_err(js_error)?)
}

#[wasm_bindgen(js_name = xsignSignUser)]
pub fn xsign_sign_user(
    signer_user_id: &str,
    target_user_id: &str,
    target_master: &str,
    secrets_json: &str,
) -> Result<String, JsError> {
    secrets(secrets_json)?
        .sign_user(signer_user_id, target_user_id, target_master)
        .map_err(js_error)
}

/// What a device's v2 identity signs to endorse its account's master key.
#[wasm_bindgen(js_name = xsignEndorsementInput)]
pub fn xsign_endorsement_input(
    user_id: &str,
    device_id: &str,
    master: &str,
) -> Result<String, JsError> {
    xsign::master_endorsement_input(user_id, device_id, master).map_err(js_error)
}

/// Trust of a user and their devices (JSON `TrustReport`).
#[wasm_bindgen(js_name = xsignEvaluate)]
pub fn xsign_evaluate(input_json: &str) -> Result<String, JsError> {
    let input: xsign::TrustInput = parse(input_json, "trust input")?;
    to_json(&xsign::evaluate(&input))
}

/// Contact safety code (JSON `{digits, qr_payload}`) over the master keys
/// and each account's newest verified device list hash (empty: none).
#[wasm_bindgen(js_name = xsignContactCode)]
pub fn xsign_contact_code(
    self_user_id: &str,
    self_master: &str,
    self_list: &str,
    contact_user_id: &str,
    contact_master: &str,
    contact_list: &str,
) -> Result<String, JsError> {
    let list = |value: &str| (!value.is_empty()).then_some(value.to_string());
    let (self_list, contact_list) = (list(self_list), list(contact_list));
    to_json(
        &xsign::contact_code(
            self_user_id,
            self_master,
            self_list.as_deref(),
            contact_user_id,
            contact_master,
            contact_list.as_deref(),
        )
        .map_err(js_error)?,
    )
}

/// Device-approval code (JSON `{digits, qr_payload}`). `device_list`: the
/// hash of the account's newest verified device list, and `approver_json`
/// the approving device (JSON `DeviceListEntry`); both empty when the
/// account has no device list.
#[wasm_bindgen(js_name = xsignDeviceCode)]
pub fn xsign_device_code(
    user_id: &str,
    master: &str,
    device_json: &str,
    device_list: &str,
    approver_json: &str,
) -> Result<String, JsError> {
    let device: SignedDevice = parse(device_json, "device")?;
    let approver: Option<xsign::DeviceListEntry> = if approver_json.is_empty() {
        None
    } else {
        Some(parse(approver_json, "approver")?)
    };
    let context = match (device_list.is_empty(), approver.as_ref()) {
        (true, None) => None,
        (false, Some(approver)) => Some(xsign::ApprovalContext {
            device_list,
            approver,
        }),
        _ => return Err(JsError::new("device_list and approver go together")),
    };
    to_json(&xsign::device_code(user_id, master, &device, context.as_ref()).map_err(js_error)?)
}

/* ───────────────────────── identity records (ADR 0003) ───────────────────────── */

/// Seal a manifest (JSON `Manifest`) with the account's keys.
#[wasm_bindgen(js_name = manifestSeal)]
pub fn manifest_seal(secrets_json: &str, manifest_json: &str) -> Result<String, JsError> {
    let manifest: crate::identity_records::Manifest = parse(manifest_json, "manifest")?;
    crate::identity_records::seal(&secrets(secrets_json)?, &manifest).map_err(js_error)
}

/// Open a sealed manifest of `user_id` (JSON `Manifest`), or an error.
#[wasm_bindgen(js_name = manifestOpen)]
pub fn manifest_open(secrets_json: &str, user_id: &str, sealed: &str) -> Result<String, JsError> {
    to_json(
        &crate::identity_records::open(&secrets(secrets_json)?, user_id, sealed)
            .map_err(js_error)?,
    )
}

/// Entry-wise merge of two manifests (JSON `Manifest`).
#[wasm_bindgen(js_name = manifestMerge)]
pub fn manifest_merge(a_json: &str, b_json: &str) -> Result<String, JsError> {
    let a: crate::identity_records::Manifest = parse(a_json, "manifest")?;
    let b: crate::identity_records::Manifest = parse(b_json, "manifest")?;
    to_json(&crate::identity_records::merge(&a, &b).map_err(js_error)?)
}

/// What this device signs (v2 identity) to upload a manifest.
#[wasm_bindgen(js_name = manifestUploadInput)]
pub fn manifest_upload_input(
    user_id: &str,
    device_id: &str,
    version: f64,
    expected_version: f64,
    parent: &str,
    sealed: &str,
) -> Result<String, JsError> {
    crate::identity_records::upload_signing_input(
        user_id,
        device_id,
        ms(version),
        ms(expected_version),
        parent,
        sealed,
    )
    .map_err(js_error)
}

/// Whether `signature` by the v2 identity `identity_key` covers this
/// manifest upload (who wrote a version: see `identity_records`).
#[wasm_bindgen(js_name = manifestUploadValid)]
#[allow(clippy::too_many_arguments)]
pub fn manifest_upload_valid(
    identity_key: &str,
    user_id: &str,
    device_id: &str,
    version: f64,
    expected_version: f64,
    parent: &str,
    sealed: &str,
    signature: &str,
) -> bool {
    crate::identity_records::upload_signature_valid(
        identity_key,
        &crate::identity_records::Upload {
            user_id,
            device_id,
            version: ms(version),
            expected_version: ms(expected_version),
            parent,
            sealed,
        },
        signature,
    )
}

/// Open `sealed` as exactly the manifest of `checkpoint_json` (JSON
/// `Checkpoint`): hash and version must match. JSON `Manifest`.
#[wasm_bindgen(js_name = manifestOpenCheckpoint)]
pub fn manifest_open_checkpoint(
    secrets_json: &str,
    user_id: &str,
    sealed: &str,
    checkpoint_json: &str,
) -> Result<String, JsError> {
    let checkpoint: crate::identity_records::Checkpoint = parse(checkpoint_json, "checkpoint")?;
    to_json(
        &crate::identity_records::open_checkpoint(
            &secrets(secrets_json)?,
            user_id,
            sealed,
            &checkpoint,
        )
        .map_err(js_error)?,
    )
}

/// Verify `chain_json` (JSON array of sealed manifests, oldest first) as the
/// continuation of `anchor_json` (JSON `Checkpoint`, or empty for the whole
/// history). Returns JSON `VerifiedChain`, or an error on a gap or graft.
#[wasm_bindgen(js_name = manifestVerifyChain)]
pub fn manifest_verify_chain(
    secrets_json: &str,
    user_id: &str,
    anchor_json: &str,
    chain_json: &str,
) -> Result<String, JsError> {
    let anchor: Option<crate::identity_records::Checkpoint> = if anchor_json.is_empty() {
        None
    } else {
        Some(parse(anchor_json, "anchor")?)
    };
    let chain: Vec<String> = parse(chain_json, "chain")?;
    to_json(
        &crate::identity_records::verify_chain(
            &secrets(secrets_json)?,
            user_id,
            anchor.as_ref(),
            &chain,
        )
        .map_err(js_error)?,
    )
}
