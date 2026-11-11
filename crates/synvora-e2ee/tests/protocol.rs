//! End-to-end protocol tests for the v3 core: what must work, and every
//! manipulation a malicious server or relay could attempt.

use synvora_e2ee::group::{ROOM_KEY_KIND, ROTATION_MAX_AGE_MS, ROTATION_MAX_MESSAGES};
use synvora_e2ee::*;

const PICKLE_KEY: [u8; 32] = [7u8; 32];
const NOW: u64 = 1_790_000_000_000;

/// Alice's device opens an Olm channel to Bob's device (claiming one of Bob's
/// published one-time keys) and Bob accepts it from the first message.
fn olm_pair(
    alice: &DeviceAccount,
    bob: &mut DeviceAccount,
    first: (&str, serde_json::Value),
) -> (OlmChannel, OlmChannel, ToDeviceMessage) {
    let bob_keys = bob.device_keys();
    let otk = bob.generate_one_time_keys(1).remove(0);
    bob.mark_keys_as_published();

    let mut alice_to_bob = alice.open_channel(&bob_keys, &otk).expect("open channel");
    let ciphertext = alice_to_bob
        .encrypt(alice, first.0, first.1)
        .expect("encrypt first message");
    assert_eq!(
        ciphertext.message_type, 0,
        "first message is a pre-key message"
    );

    let (bob_from_alice, plaintext) = bob
        .accept_channel(
            &alice.device_keys(),
            ciphertext.message_type,
            &ciphertext.body,
        )
        .expect("accept channel");
    let message =
        synvora_e2ee::olm_channel::validate_to_device(bob, &alice.device_keys(), &plaintext)
            .expect("valid envelope");
    (alice_to_bob, bob_from_alice, message)
}

/// Alice creates a session for `channel`, shares its key with Bob over Olm.
fn shared_session(
    channel: &str,
) -> (
    DeviceAccount,
    DeviceAccount,
    OutboundGroupSession,
    InboundGroupSession,
) {
    let alice = DeviceAccount::new("alice", "A1");
    let mut bob = DeviceAccount::new("bob", "B1");
    let mut outbound = OutboundGroupSession::new(channel, NOW);
    let room_key = serde_json::to_value(outbound.room_key()).unwrap();
    let (_, _, message) = olm_pair(&alice, &mut bob, (ROOM_KEY_KIND, room_key));
    outbound.mark_shared_with("bob", "B1");
    let inbound =
        InboundGroupSession::from_room_key(&message, &alice.device_keys()).expect("inbound");
    (alice, bob, outbound, inbound)
}

#[test]
fn device_keys_are_self_signed_and_tamper_evident() {
    let device = DeviceAccount::new("alice", "A1");
    let keys = device.device_keys();
    keys.verify().expect("valid bundle");

    let mut forged = keys.clone();
    forged.curve25519 = DeviceAccount::new("x", "y").curve25519_key();
    assert_eq!(forged.verify(), Err(E2eeError::BadSignature));

    let mut renamed = keys.clone();
    renamed.device_id = "A2".into();
    assert_eq!(renamed.verify(), Err(E2eeError::BadSignature));
}

#[test]
fn one_time_keys_must_be_signed_by_the_device() {
    let alice = DeviceAccount::new("alice", "A1");
    let mut bob = DeviceAccount::new("bob", "B1");
    let mut mallory = DeviceAccount::new("bob", "B1");
    // The server swaps in a one-time key it controls: signature check fails.
    let fake_otk = mallory.generate_one_time_keys(1).remove(0);
    let _ = bob.generate_one_time_keys(1);
    assert!(matches!(
        alice.open_channel(&bob.device_keys(), &fake_otk),
        Err(E2eeError::BadSignature)
    ));
}

#[test]
fn olm_round_trip_both_directions() {
    let alice = DeviceAccount::new("alice", "A1");
    let mut bob = DeviceAccount::new("bob", "B1");
    let (mut a2b, mut b2a, first) =
        olm_pair(&alice, &mut bob, ("hello", serde_json::json!({"n": 1})));
    assert_eq!(first.kind, "hello");
    assert_eq!(first.sender_user_id, "alice");

    let reply = b2a
        .encrypt(&bob, "reply", serde_json::json!({"n": 2}))
        .unwrap();
    let got = a2b.decrypt(&alice, &reply).unwrap();
    assert_eq!(got.content, serde_json::json!({"n": 2}));
    assert_eq!(got.sender_device_id, "B1");
}

#[test]
fn olm_payload_cannot_be_redirected_to_another_device() {
    let alice = DeviceAccount::new("alice", "A1");
    let mut bob = DeviceAccount::new("bob", "B1");
    let bob_keys = bob.device_keys();
    let otk = bob.generate_one_time_keys(1).remove(0);
    let mut channel = alice.open_channel(&bob_keys, &otk).unwrap();
    let ciphertext = channel.encrypt(&alice, "k", serde_json::json!({})).unwrap();
    let (_, plaintext) = bob
        .accept_channel(
            &alice.device_keys(),
            ciphertext.message_type,
            &ciphertext.body,
        )
        .unwrap();

    // Another device of Bob (or anyone) cannot accept a payload addressed to B1…
    let other = DeviceAccount::new("bob", "B2");
    assert_eq!(
        synvora_e2ee::olm_channel::validate_to_device(&other, &alice.device_keys(), &plaintext),
        Err(E2eeError::WrongRecipient)
    );
    // …and the payload cannot be attributed to a different sender.
    let carol = DeviceAccount::new("carol", "C1");
    assert_eq!(
        synvora_e2ee::olm_channel::validate_to_device(&bob, &carol.device_keys(), &plaintext),
        Err(E2eeError::SenderMismatch)
    );
}

#[test]
fn group_message_round_trip() {
    let (alice, _bob, mut outbound, mut inbound) = shared_session("chan-1");
    let mut replay = ReplayGuard::new();
    let wire = outbound
        .encrypt(&alice, "ciao 👋", "nonce-1", NOW)
        .unwrap()
        .to_wire();

    let message = EncryptedMessage::from_wire(&wire).unwrap();
    let decrypted = inbound
        .decrypt(&message, "chan-1", "alice", "msg-1", &mut replay)
        .unwrap();
    assert_eq!(decrypted.body, "ciao 👋");
    assert_eq!(decrypted.nonce, "nonce-1");
    assert_eq!(decrypted.sender_device_id, "A1");
    assert_eq!(decrypted.authenticity, KeyAuthenticity::Direct);

    // Re-decrypting the same message (refetch) is fine.
    inbound
        .decrypt(&message, "chan-1", "alice", "msg-1", &mut replay)
        .unwrap();
}

#[test]
fn sender_reads_its_own_messages() {
    let (alice, _bob, mut outbound, _inbound) = shared_session("chan-1");
    let mut own = outbound.own_inbound(&alice);
    let message = outbound.encrypt(&alice, "mine", "n1", NOW).unwrap();
    let got = own
        .decrypt(&message, "chan-1", "alice", "m1", &mut ReplayGuard::new())
        .unwrap();
    assert_eq!(got.body, "mine");
}

#[test]
fn message_moved_to_another_conversation_is_rejected() {
    let (alice, _bob, mut outbound, mut inbound) = shared_session("dm-alice-bob");
    let message = outbound.encrypt(&alice, "sì", "n1", NOW).unwrap();
    // The server re-posts Alice's DM into a group chat Bob is also in.
    assert_eq!(
        inbound.decrypt(
            &message,
            "group-chat",
            "alice",
            "m9",
            &mut ReplayGuard::new()
        ),
        Err(E2eeError::WrongChannel)
    );
}

#[test]
fn replayed_message_is_rejected() {
    let (alice, _bob, mut outbound, mut inbound) = shared_session("chan-1");
    let mut replay = ReplayGuard::new();
    let message = outbound.encrypt(&alice, "transfer 10€", "n1", NOW).unwrap();
    inbound
        .decrypt(&message, "chan-1", "alice", "m1", &mut replay)
        .unwrap();
    // Same ciphertext presented again as a new message.
    assert!(matches!(
        inbound.decrypt(&message, "chan-1", "alice", "m2", &mut replay),
        Err(E2eeError::Replay { .. })
    ));
}

#[test]
fn server_cannot_attribute_a_message_to_another_author() {
    let (alice, _bob, mut outbound, mut inbound) = shared_session("chan-1");
    let message = outbound.encrypt(&alice, "hi", "n1", NOW).unwrap();
    assert_eq!(
        inbound.decrypt(&message, "chan-1", "carol", "m1", &mut ReplayGuard::new()),
        Err(E2eeError::SenderMismatch)
    );
    let mut relabelled = message.clone();
    relabelled.sender_user_id = "carol".into();
    assert_eq!(
        inbound.decrypt(
            &relabelled,
            "chan-1",
            "carol",
            "m1",
            &mut ReplayGuard::new()
        ),
        Err(E2eeError::SenderMismatch)
    );
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let (alice, _bob, mut outbound, mut inbound) = shared_session("chan-1");
    let mut message = outbound.encrypt(&alice, "hi", "n1", NOW).unwrap();
    let mut bytes = synvora_e2ee_test_b64_decode(&message.ciphertext);
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    message.ciphertext = synvora_e2ee_test_b64_encode(&bytes);
    assert!(matches!(
        inbound.decrypt(&message, "chan-1", "alice", "m1", &mut ReplayGuard::new()),
        Err(E2eeError::Decryption(_))
    ));
}

#[test]
fn history_share_exports_only_from_the_requested_index() {
    let (alice, _bob, mut outbound, mut inbound) = shared_session("chan-1");
    let mut messages = Vec::new();
    for i in 0..5 {
        messages.push(
            outbound
                .encrypt(&alice, &format!("m{i}"), &format!("n{i}"), NOW)
                .unwrap(),
        );
    }
    // Share only from message index 3 on with a late joiner.
    let export = inbound.export_from(3).expect("export");
    let mut joiner = InboundGroupSession::from_export(&export).unwrap();
    assert_eq!(joiner.authenticity(), KeyAuthenticity::Forwarded);

    let mut replay = ReplayGuard::new();
    assert!(joiner
        .decrypt(&messages[2], "chan-1", "alice", "m2", &mut replay)
        .is_err());
    let got = joiner
        .decrypt(&messages[4], "chan-1", "alice", "m4", &mut replay)
        .unwrap();
    assert_eq!(got.body, "m4");
    assert_eq!(got.authenticity, KeyAuthenticity::Forwarded);
}

#[test]
fn rotation_policy() {
    let (alice, _bob, mut outbound, _inbound) = shared_session("chan-1");
    let members = vec![
        ("alice".to_string(), "A1".to_string()),
        ("bob".to_string(), "B1".to_string()),
    ];
    assert!(!outbound.needs_rotation(NOW, &members));
    // Bob's device left: the next message must use a new session.
    assert!(outbound.needs_rotation(NOW, &members[..1]));
    // Age and message-count limits.
    assert!(outbound.needs_rotation(NOW + ROTATION_MAX_AGE_MS, &members));
    for i in 0..ROTATION_MAX_MESSAGES {
        outbound
            .encrypt(&alice, "x", &format!("n{i}"), NOW)
            .unwrap();
    }
    assert!(outbound.needs_rotation(NOW, &members));
}

#[test]
fn state_survives_pickling() {
    let (alice, _bob, outbound, inbound) = shared_session("chan-1");
    let alice =
        DeviceAccount::from_pickle(&alice.pickle(&PICKLE_KEY).unwrap(), &PICKLE_KEY).unwrap();
    let mut outbound =
        OutboundGroupSession::from_pickle(&outbound.pickle(&PICKLE_KEY).unwrap(), &PICKLE_KEY)
            .unwrap();
    let mut inbound =
        InboundGroupSession::from_pickle(&inbound.pickle(&PICKLE_KEY).unwrap(), &PICKLE_KEY)
            .unwrap();
    assert!(outbound.is_shared_with("bob", "B1"));
    let message = outbound
        .encrypt(&alice, "after restart", "n1", NOW)
        .unwrap();
    let got = inbound
        .decrypt(&message, "chan-1", "alice", "m1", &mut ReplayGuard::new())
        .unwrap();
    assert_eq!(got.body, "after restart");

    // A wrong pickle key cannot open the state.
    assert!(DeviceAccount::from_pickle(&alice.pickle(&PICKLE_KEY).unwrap(), &[9u8; 32]).is_err());
}

#[test]
fn v2_ciphertexts_are_not_mistaken_for_v3() {
    // The reader dispatches on `v`; a legacy v2 envelope must be refused by the
    // v3 parser (and handled by the frozen v2 path instead).
    let v2 = base64_std(
        br#"{"v":2,"alg":"RSA-OAEP-256/AES-GCM-256","iv":"x","ciphertext":"y","keys":[]}"#,
    );
    assert_eq!(wire_version(&v2), Ok(2));
    assert_eq!(
        EncryptedMessage::from_wire(&v2),
        Err(E2eeError::UnsupportedVersion(2))
    );
}

fn base64_std(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn synvora_e2ee_test_b64_decode(value: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(value)
        .unwrap()
}

fn synvora_e2ee_test_b64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
}

#[test]
fn identity_signing_input_is_stable() {
    // Clients build this exact string by hand; changing it breaks them.
    let keys = synvora_e2ee::DeviceKeys {
        v: 1,
        user_id: "u1".into(),
        device_id: "d1".into(),
        curve25519: "C".into(),
        ed25519: "E".into(),
        signature: "S".into(),
    };
    assert_eq!(
        keys.identity_signing_input(),
        "hearth-e2ee/v3-device-keys/1\nu1\nd1\nC\nE"
    );
}

#[test]
fn a_session_shared_by_its_own_sender_is_not_forwarded() {
    let alice = DeviceAccount::new("alice", "A1");
    let outbound = OutboundGroupSession::new("c1", 1);
    let own = outbound.own_inbound(&alice);
    let export = own.export();
    let by_author =
        InboundGroupSession::from_export_shared_by(&export, Some(("alice", "A1"))).unwrap();
    assert_eq!(by_author.authenticity(), KeyAuthenticity::Direct);
    let by_other =
        InboundGroupSession::from_export_shared_by(&export, Some(("bob", "B1"))).unwrap();
    assert_eq!(by_other.authenticity(), KeyAuthenticity::Forwarded);
    assert_eq!(
        InboundGroupSession::from_export(&export)
            .unwrap()
            .authenticity(),
        KeyAuthenticity::Forwarded
    );
}
