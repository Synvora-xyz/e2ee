//! C ABI for the mobile client (Flutter via `dart:ffi`).
//!
//! One stateless entry point: `synvora_e2ee_call(json) -> json`. State never
//! lives on the Rust side — every request carries the pickles it needs and
//! every response returns the updated ones — so Dart owns persistence and no
//! object lifetimes cross the boundary. Pickles are encrypted under the
//! caller's 32-byte pickle key (base64 in `pickle_key`).
//!
//! Response: `{"ok": <value>}` or `{"error": "<message>"}`. Panics are caught
//! and reported as errors; the app never aborts because of the core.

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

use serde_json::{json, Value};

use crate::cross_signing::{CrossSigningPublic, CrossSigningSecrets, SignedDevice};
use crate::device::{DeviceAccount, DeviceKeys, SignedOneTimeKey};
use crate::group::{
    wire_version, EncryptedMessage, ExportedRoomKey, InboundGroupSession, OutboundGroupSession,
    ReplayGuard,
};
use crate::olm_channel::{validate_to_device, OlmChannel, OlmCiphertext, ToDeviceMessage};

type CallResult = std::result::Result<Value, String>;

/// # Safety
/// `request` must be a valid NUL-terminated UTF-8 string. The returned
/// pointer must be released with [`synvora_e2ee_free`].
#[no_mangle]
pub unsafe extern "C" fn synvora_e2ee_call(request: *const c_char) -> *mut c_char {
    let response = if request.is_null() {
        json!({ "error": "null request" })
    } else {
        // SAFETY: the caller guarantees a valid NUL-terminated string.
        let text = unsafe { CStr::from_ptr(request) }
            .to_string_lossy()
            .into_owned();
        match catch_unwind(AssertUnwindSafe(|| dispatch(&text))) {
            Ok(Ok(value)) => json!({ "ok": value }),
            Ok(Err(error)) => json!({ "error": error }),
            Err(_) => json!({ "error": "internal error" }),
        }
    };
    CString::new(response.to_string())
        .unwrap_or_else(|_| CString::new(r#"{"error":"encoding"}"#).expect("static"))
        .into_raw()
}

/// # Safety
/// `ptr` must come from [`synvora_e2ee_call`] and be freed only once.
#[no_mangle]
pub unsafe extern "C" fn synvora_e2ee_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: allocated by CString::into_raw in synvora_e2ee_call.
        drop(unsafe { CString::from_raw(ptr) });
    }
}

/// Same contract without the C ABI (used by tests and any Rust host).
pub fn call(request: &str) -> String {
    match catch_unwind(AssertUnwindSafe(|| dispatch(request))) {
        Ok(Ok(value)) => json!({ "ok": value }),
        Ok(Err(error)) => json!({ "error": error }),
        Err(_) => json!({ "error": "internal error" }),
    }
    .to_string()
}

fn field<'a>(request: &'a Value, name: &str) -> Result<&'a Value, String> {
    request
        .get(name)
        .ok_or_else(|| format!("missing field `{name}`"))
}

fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str, String> {
    field(request, name)?
        .as_str()
        .ok_or_else(|| format!("field `{name}` must be a string"))
}

fn typed<T: serde::de::DeserializeOwned>(request: &Value, name: &str) -> Result<T, String> {
    serde_json::from_value(field(request, name)?.clone())
        .map_err(|e| format!("invalid `{name}`: {e}"))
}

fn number(request: &Value, name: &str) -> Result<u64, String> {
    field(request, name)?
        .as_u64()
        .ok_or_else(|| format!("field `{name}` must be a non-negative integer"))
}

fn pickle_key(request: &Value) -> Result<[u8; 32], String> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(text(request, "pickle_key")?)
        .map_err(|e| format!("invalid pickle key: {e}"))?;
    raw.try_into()
        .map_err(|_| "pickle key must be 32 bytes".to_string())
}

fn secrets(request: &Value) -> Result<CrossSigningSecrets, String> {
    CrossSigningSecrets::from_json(text(request, "secrets")?).map_err(err)
}

fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn dispatch(request: &str) -> CallResult {
    let request: Value = serde_json::from_str(request).map_err(err)?;
    let op = text(&request, "op")?;
    match op {
        "wire_version" => Ok(json!(wire_version(text(&request, "wire")?).map_err(err)?)),
        "inspect" => {
            let message = EncryptedMessage::from_wire(text(&request, "wire")?).map_err(err)?;
            Ok(json!({
                "session_id": message.session_id,
                "sender_user_id": message.sender_user_id,
                "sender_device_id": message.sender_device_id,
            }))
        }
        "device_new" => {
            let key = pickle_key(&request)?;
            let device =
                DeviceAccount::new(text(&request, "user_id")?, text(&request, "device_id")?);
            Ok(json!({ "account": device.pickle(&key).map_err(err)? }))
        }
        "device_keys" => {
            let key = pickle_key(&request)?;
            let device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            Ok(json!({
                "device_keys": device.device_keys(),
                "max_one_time_keys": device.max_one_time_keys(),
            }))
        }
        "device_generate_one_time_keys" => {
            let key = pickle_key(&request)?;
            let mut device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            let keys = device.generate_one_time_keys(number(&request, "count")? as usize);
            Ok(json!({ "account": device.pickle(&key).map_err(err)?, "one_time_keys": keys }))
        }
        "device_mark_published" => {
            let key = pickle_key(&request)?;
            let mut device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            device.mark_keys_as_published();
            Ok(json!({ "account": device.pickle(&key).map_err(err)? }))
        }
        "channel_open" => {
            let key = pickle_key(&request)?;
            let device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            let recipient: DeviceKeys = typed(&request, "recipient")?;
            let otk: SignedOneTimeKey = typed(&request, "one_time_key")?;
            let channel = device.open_channel(&recipient, &otk).map_err(err)?;
            Ok(json!({ "channel": channel.pickle(&key).map_err(err)? }))
        }
        "channel_accept" => {
            let key = pickle_key(&request)?;
            let mut device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            let sender: DeviceKeys = typed(&request, "sender")?;
            let (channel, plaintext) = device
                .accept_channel(
                    &sender,
                    number(&request, "message_type")? as usize,
                    text(&request, "body")?,
                )
                .map_err(err)?;
            let message = validate_to_device(&device, &sender, &plaintext).map_err(err)?;
            Ok(json!({
                "account": device.pickle(&key).map_err(err)?,
                "channel": channel.pickle(&key).map_err(err)?,
                "message": message,
            }))
        }
        "channel_encrypt" => {
            let key = pickle_key(&request)?;
            let device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            let mut channel =
                OlmChannel::from_pickle(text(&request, "channel")?, &key).map_err(err)?;
            let ciphertext = channel
                .encrypt(
                    &device,
                    text(&request, "kind")?,
                    field(&request, "content")?.clone(),
                )
                .map_err(err)?;
            Ok(json!({ "channel": channel.pickle(&key).map_err(err)?, "ciphertext": ciphertext }))
        }
        "channel_decrypt" => {
            let key = pickle_key(&request)?;
            let device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            let mut channel =
                OlmChannel::from_pickle(text(&request, "channel")?, &key).map_err(err)?;
            let ciphertext: OlmCiphertext = typed(&request, "ciphertext")?;
            let message = channel.decrypt(&device, &ciphertext).map_err(err)?;
            Ok(json!({ "channel": channel.pickle(&key).map_err(err)?, "message": message }))
        }
        "outbound_new" => {
            let key = pickle_key(&request)?;
            let device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            let outbound = OutboundGroupSession::new(
                text(&request, "channel_id")?,
                number(&request, "now_ms")?,
            );
            let own = outbound.own_inbound(&device);
            Ok(json!({
                "session_id": outbound.session_id(),
                "outbound": outbound.pickle(&key).map_err(err)?,
                "own_inbound": own.pickle(&key).map_err(err)?,
            }))
        }
        "outbound_status" => {
            // Rotation verdict + which member devices still need the key.
            let key = pickle_key(&request)?;
            let outbound = OutboundGroupSession::from_pickle(text(&request, "outbound")?, &key)
                .map_err(err)?;
            let members: Vec<(String, String)> = typed(&request, "members")?;
            let needs_rotation = outbound.needs_rotation(number(&request, "now_ms")?, &members);
            let unshared: Vec<&(String, String)> = members
                .iter()
                .filter(|(user, device)| !outbound.is_shared_with(user, device))
                .collect();
            Ok(json!({
                "session_id": outbound.session_id(),
                "needs_rotation": needs_rotation,
                "unshared": unshared,
                "room_key": outbound.room_key(),
            }))
        }
        "outbound_mark_shared" => {
            let key = pickle_key(&request)?;
            let mut outbound = OutboundGroupSession::from_pickle(text(&request, "outbound")?, &key)
                .map_err(err)?;
            let devices: Vec<(String, String)> = typed(&request, "devices")?;
            for (user, device) in &devices {
                outbound.mark_shared_with(user, device);
            }
            Ok(json!({ "outbound": outbound.pickle(&key).map_err(err)? }))
        }
        "outbound_encrypt" => {
            let key = pickle_key(&request)?;
            let device =
                DeviceAccount::from_pickle(text(&request, "account")?, &key).map_err(err)?;
            let mut outbound = OutboundGroupSession::from_pickle(text(&request, "outbound")?, &key)
                .map_err(err)?;
            let message = outbound
                .encrypt(
                    &device,
                    text(&request, "body")?,
                    text(&request, "nonce")?,
                    number(&request, "now_ms")?,
                )
                .map_err(err)?;
            Ok(json!({
                "outbound": outbound.pickle(&key).map_err(err)?,
                "wire": message.to_wire(),
            }))
        }
        "inbound_from_room_key" => {
            let key = pickle_key(&request)?;
            let message: ToDeviceMessage = typed(&request, "message")?;
            let sender: DeviceKeys = typed(&request, "sender")?;
            let inbound = InboundGroupSession::from_room_key(&message, &sender).map_err(err)?;
            Ok(json!({
                "forwarded": false,
                "session_id": inbound.session_id(),
                "inbound": inbound.pickle(&key).map_err(err)?,
            }))
        }
        "inbound_export_from" => {
            // History sharing: the session key from `index` on (null if this
            // device cannot reach that far back).
            let key = pickle_key(&request)?;
            let mut inbound =
                InboundGroupSession::from_pickle(text(&request, "inbound")?, &key).map_err(err)?;
            let index = u32::try_from(number(&request, "index")?).map_err(err)?;
            Ok(json!({ "export": inbound.export_from(index) }))
        }
        "inbound_from_export" => {
            let key = pickle_key(&request)?;
            let export: ExportedRoomKey = typed(&request, "export")?;
            // Optional verified sharer: not forwarded when it is the sender.
            let shared_by = match (
                request.get("shared_by_user").and_then(Value::as_str),
                request.get("shared_by_device").and_then(Value::as_str),
            ) {
                (Some(user), Some(device)) => Some((user, device)),
                _ => None,
            };
            let inbound =
                InboundGroupSession::from_export_shared_by(&export, shared_by).map_err(err)?;
            Ok(json!({
                "session_id": inbound.session_id(),
                "inbound": inbound.pickle(&key).map_err(err)?,
                "forwarded": inbound.authenticity() == crate::group::KeyAuthenticity::Forwarded,
            }))
        }
        "inbound_decrypt" => {
            let key = pickle_key(&request)?;
            let mut inbound =
                InboundGroupSession::from_pickle(text(&request, "inbound")?, &key).map_err(err)?;
            let mut guard: ReplayGuard = match request.get("guard") {
                Some(Value::Null) | None => ReplayGuard::new(),
                Some(value) => serde_json::from_value(value.clone()).map_err(err)?,
            };
            let message = EncryptedMessage::from_wire(text(&request, "wire")?).map_err(err)?;
            let decrypted = inbound
                .decrypt(
                    &message,
                    text(&request, "channel_id")?,
                    text(&request, "author_id")?,
                    text(&request, "message_id")?,
                    &mut guard,
                )
                .map_err(err)?;
            Ok(json!({ "message": decrypted, "guard": guard }))
        }
        // ── shared protocol rules (policy) ──
        "check_device" => {
            let entry: crate::policy::DirectoryDevice = typed(&request, "entry")?;
            Ok(json!(crate::policy::check_device(
                text(&request, "user_id")?,
                &entry
            )))
        }
        "plan_conversation" => {
            let input: crate::policy::ConversationInput = typed(&request, "input")?;
            Ok(json!(crate::policy::plan_conversation(&input)))
        }
        "identity_signing_input" => {
            let keys: DeviceKeys = typed(&request, "device_keys")?;
            Ok(json!(keys.identity_signing_input()))
        }
        "encode_attachment_payload" => Ok(json!(crate::policy::encode_attachment_payload(
            &crate::policy::AttachmentPayload {
                key: text(&request, "key")?.to_string(),
                meta: field(&request, "meta")?.clone(),
            }
        ))),
        "decode_attachment_payload" => Ok(json!(crate::policy::decode_attachment_payload(text(
            &request, "text"
        )?)
        .map_err(err)?)),
        "validate_voice_key" => Ok(json!(crate::policy::validate_voice_key(
            text(&request, "kind")?,
            field(&request, "content")?,
            text(&request, "server_id")?,
            text(&request, "channel_id")?,
            number(&request, "version")?,
        )
        .map_err(err)?)),
        // ── cross-signing (ADR 0003) ──
        "xsign_generate" => {
            let generated = CrossSigningSecrets::generate();
            let public = generated.public(text(&request, "user_id")?).map_err(err)?;
            Ok(json!({ "secrets": generated.to_json(), "public": public }))
        }
        "xsign_public" => Ok(json!(secrets(&request)?
            .public(text(&request, "user_id")?)
            .map_err(err)?)),
        "xsign_verify_public" => {
            let public: CrossSigningPublic = typed(&request, "public")?;
            Ok(json!(public.verify(text(&request, "user_id")?).is_ok()))
        }
        "xsign_secrets_match" => {
            let public: CrossSigningPublic = typed(&request, "public")?;
            Ok(json!(CrossSigningSecrets::from_json(text(
                &request, "secrets"
            )?)
            .map(|secrets| secrets.matches(&public))
            .unwrap_or(false)))
        }
        "xsign_sign_device" => {
            let device: SignedDevice = typed(&request, "device")?;
            Ok(json!(secrets(&request)?
                .sign_device(text(&request, "user_id")?, &device)
                .map_err(err)?))
        }
        "xsign_next_device_list" => Ok(json!(crate::cross_signing::device_list_json::next(
            &request
        )
        .map_err(err)?)),
        "xsign_device_list_input" => Ok(json!(crate::cross_signing::device_list_json::input(
            &request
        )
        .map_err(err)?)),
        "xsign_sign_device_list" => {
            let body: crate::cross_signing::DeviceListBody = typed(&request, "body")?;
            Ok(json!(secrets(&request)?
                .sign_device_list(
                    text(&request, "user_id")?,
                    &body,
                    text(&request, "author_signature")?,
                )
                .map_err(err)?))
        }
        "xsign_check_device_chain" => Ok(json!(
            crate::cross_signing::device_list_json::check_chain(&request).map_err(err)?
        )),
        "xsign_sign_user" => Ok(json!(secrets(&request)?
            .sign_user(
                text(&request, "signer_user_id")?,
                text(&request, "target_user_id")?,
                text(&request, "target_master")?,
            )
            .map_err(err)?)),
        "xsign_endorsement_input" => Ok(json!(crate::cross_signing::master_endorsement_input(
            text(&request, "user_id")?,
            text(&request, "device_id")?,
            text(&request, "master")?,
        )
        .map_err(err)?)),
        "xsign_evaluate" => {
            let input: crate::cross_signing::TrustInput = typed(&request, "input")?;
            Ok(json!(crate::cross_signing::evaluate(&input)))
        }
        "xsign_contact_code" => {
            let list = |name: &str| match request.get(name) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(_) => text(&request, name).map(Some),
            };
            Ok(json!(crate::cross_signing::contact_code(
                text(&request, "self_user_id")?,
                text(&request, "self_master")?,
                list("self_list")?,
                text(&request, "contact_user_id")?,
                text(&request, "contact_master")?,
                list("contact_list")?,
            )
            .map_err(err)?))
        }
        "xsign_device_code" => {
            let device: SignedDevice = typed(&request, "device")?;
            let device_list = match request.get("device_list") {
                None | Some(serde_json::Value::Null) => None,
                Some(_) => Some(text(&request, "device_list")?),
            };
            let approver: Option<crate::cross_signing::DeviceListEntry> =
                match request.get("approver") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(_) => Some(typed(&request, "approver")?),
                };
            let context = match (device_list, approver.as_ref()) {
                (None, None) => None,
                (Some(device_list), Some(approver)) => {
                    Some(crate::cross_signing::ApprovalContext {
                        device_list,
                        approver,
                    })
                }
                _ => return Err("`device_list` and `approver` go together".into()),
            };
            Ok(json!(crate::cross_signing::device_code(
                text(&request, "user_id")?,
                text(&request, "master")?,
                &device,
                context.as_ref(),
            )
            .map_err(err)?))
        }
        // ── identity records (ADR 0003) ──
        "manifest_seal" => {
            let manifest: crate::identity_records::Manifest = typed(&request, "manifest")?;
            Ok(json!(crate::identity_records::seal(
                &secrets(&request)?,
                &manifest
            )
            .map_err(err)?))
        }
        "manifest_open" => Ok(json!(crate::identity_records::open(
            &secrets(&request)?,
            text(&request, "user_id")?,
            text(&request, "sealed")?,
        )
        .map_err(err)?)),
        "manifest_merge" => {
            let a: crate::identity_records::Manifest = typed(&request, "a")?;
            let b: crate::identity_records::Manifest = typed(&request, "b")?;
            Ok(json!(crate::identity_records::merge(&a, &b).map_err(err)?))
        }
        "manifest_upload_input" => Ok(json!(crate::identity_records::upload_signing_input(
            text(&request, "user_id")?,
            text(&request, "device_id")?,
            number(&request, "version")?,
            number(&request, "expected_version")?,
            text(&request, "parent")?,
            text(&request, "sealed")?,
        )
        .map_err(err)?)),
        "manifest_upload_valid" => Ok(json!(crate::identity_records::upload_signature_valid(
            text(&request, "identity_key")?,
            &crate::identity_records::Upload {
                user_id: text(&request, "user_id")?,
                device_id: text(&request, "device_id")?,
                version: number(&request, "version")?,
                expected_version: number(&request, "expected_version")?,
                parent: text(&request, "parent")?,
                sealed: text(&request, "sealed")?,
            },
            text(&request, "signature")?,
        ))),
        "manifest_verify_chain" => {
            let anchor: Option<crate::identity_records::Checkpoint> = match request.get("anchor") {
                None | Some(serde_json::Value::Null) => None,
                Some(_) => Some(typed(&request, "anchor")?),
            };
            let chain: Vec<String> = typed(&request, "chain")?;
            Ok(json!(crate::identity_records::verify_chain(
                &secrets(&request)?,
                text(&request, "user_id")?,
                anchor.as_ref(),
                &chain,
            )
            .map_err(err)?))
        }
        other => Err(format!("unknown op `{other}`")),
    }
}
