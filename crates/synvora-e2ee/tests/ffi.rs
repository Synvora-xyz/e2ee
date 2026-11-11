//! The mobile C ABI, exercised end to end through JSON only — exactly what
//! the Dart engine sends and receives.

use serde_json::{json, Value};
use synvora_e2ee::ffi::call;

const PK: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="; // 32 x 0x03

fn ok(request: Value) -> Value {
    let response: Value = serde_json::from_str(&call(&request.to_string())).unwrap();
    assert!(
        response.get("error").is_none(),
        "unexpected error: {response}"
    );
    response["ok"].clone()
}

fn error(request: Value) -> String {
    let response: Value = serde_json::from_str(&call(&request.to_string())).unwrap();
    response["error"].as_str().expect("an error").to_string()
}

#[test]
fn full_exchange_over_json() {
    let alice = ok(json!({"op":"device_new","user_id":"alice","device_id":"A1","pickle_key":PK}))
        ["account"]
        .clone();
    let bob = ok(json!({"op":"device_new","user_id":"bob","device_id":"B1","pickle_key":PK}))
        ["account"]
        .clone();
    let alice_keys =
        ok(json!({"op":"device_keys","account":alice,"pickle_key":PK}))["device_keys"].clone();
    let bob_keys =
        ok(json!({"op":"device_keys","account":bob,"pickle_key":PK}))["device_keys"].clone();

    let generated =
        ok(json!({"op":"device_generate_one_time_keys","account":bob,"count":2,"pickle_key":PK}));
    let bob =
        ok(json!({"op":"device_mark_published","account":generated["account"],"pickle_key":PK}))
            ["account"]
            .clone();
    let otk = generated["one_time_keys"][0].clone();

    let outbound = ok(
        json!({"op":"outbound_new","account":alice,"channel_id":"c1","now_ms":1,"pickle_key":PK}),
    );
    let status = ok(
        json!({"op":"outbound_status","outbound":outbound["outbound"],"now_ms":1,
        "members":[["alice","A1"],["bob","B1"]],"pickle_key":PK}),
    );
    assert_eq!(status["needs_rotation"], json!(false));
    assert_eq!(status["unshared"], json!([["alice", "A1"], ["bob", "B1"]]));

    let channel = ok(json!({"op":"channel_open","account":alice,"recipient":bob_keys,"one_time_key":otk,"pickle_key":PK}))["channel"].clone();
    let sent = ok(
        json!({"op":"channel_encrypt","account":alice,"channel":channel,"kind":"room_key",
        "content":status["room_key"],"pickle_key":PK}),
    );
    let ct = sent["ciphertext"].clone();

    let accepted = ok(
        json!({"op":"channel_accept","account":bob,"sender":alice_keys,
        "message_type":ct["message_type"],"body":ct["body"],"pickle_key":PK}),
    );
    assert_eq!(accepted["message"]["kind"], json!("room_key"));
    let inbound = ok(
        json!({"op":"inbound_from_room_key","message":accepted["message"],"sender":alice_keys,"pickle_key":PK}),
    );
    assert_eq!(inbound["session_id"], outbound["session_id"]);

    let marked = ok(
        json!({"op":"outbound_mark_shared","outbound":outbound["outbound"],"devices":[["bob","B1"]],"pickle_key":PK}),
    );
    let encrypted = ok(
        json!({"op":"outbound_encrypt","account":alice,"outbound":marked["outbound"],
        "body":"ciao","nonce":"n1","now_ms":2,"pickle_key":PK}),
    );
    let wire = encrypted["wire"].clone();
    assert_eq!(ok(json!({"op":"wire_version","wire":wire})), json!(3));
    assert_eq!(
        ok(json!({"op":"inspect","wire":wire}))["session_id"],
        outbound["session_id"]
    );

    let read = ok(
        json!({"op":"inbound_decrypt","inbound":inbound["inbound"],"wire":wire,"channel_id":"c1",
        "author_id":"alice","message_id":"m1","guard":null,"pickle_key":PK}),
    );
    assert_eq!(read["message"]["body"], json!("ciao"));
    // The returned guard remembers m1: replaying it as m2 fails.
    let replay = error(
        json!({"op":"inbound_decrypt","inbound":inbound["inbound"],"wire":wire,"channel_id":"c1",
        "author_id":"alice","message_id":"m2","guard":read["guard"],"pickle_key":PK}),
    );
    assert!(replay.contains("already used"), "{replay}");
    // The sender reads its own message.
    let own = ok(
        json!({"op":"inbound_decrypt","inbound":outbound["own_inbound"],"wire":wire,"channel_id":"c1",
        "author_id":"alice","message_id":"m1","guard":null,"pickle_key":PK}),
    );
    assert_eq!(own["message"]["body"], json!("ciao"));

    // History share: Bob forwards the session from index 0 to a new member,
    // who reads the same message with `forwarded` authenticity.
    let export = ok(
        json!({"op":"inbound_export_from","inbound":inbound["inbound"],"index":0,"pickle_key":PK}),
    )["export"]
        .clone();
    assert_eq!(export["first_index"], json!(0));
    let imported = ok(json!({"op":"inbound_from_export","export":export,"pickle_key":PK}));
    assert_eq!(imported["session_id"], outbound["session_id"]);
    let forwarded = ok(
        json!({"op":"inbound_decrypt","inbound":imported["inbound"],"wire":wire,"channel_id":"c1",
        "author_id":"alice","message_id":"m1","guard":null,"pickle_key":PK}),
    );
    assert_eq!(forwarded["message"]["body"], json!("ciao"));
    assert_eq!(forwarded["message"]["authenticity"], json!("forwarded"));
    assert_eq!(imported["forwarded"], json!(true));
    // Shared by the session's own sender device: not forwarded.
    let by_author = ok(json!({"op":"inbound_from_export","export":export,
        "shared_by_user":"alice","shared_by_device":"A1","pickle_key":PK}));
    assert_eq!(by_author["forwarded"], json!(false));
}

#[test]
fn bad_requests_are_errors_not_crashes() {
    assert!(error(json!({"op":"nope"})).contains("unknown op"));
    assert!(
        error(json!({"op":"device_new","user_id":"a","device_id":"b","pickle_key":"short"}))
            .contains("pickle key")
    );
    assert!(error(json!({"op":"inspect","wire":"!!!"})).contains("malformed"));
    let response: Value = serde_json::from_str(&call("not json")).unwrap();
    assert!(response.get("error").is_some());
}

#[test]
fn policy_ops_over_json() {
    let me = ok(json!({"op":"device_new","user_id":"me","device_id":"M1","pickle_key":PK}))
        ["account"]
        .clone();
    let me_keys =
        ok(json!({"op":"device_keys","account":me,"pickle_key":PK}))["device_keys"].clone();
    let plan = ok(json!({"op":"plan_conversation","input":{
        "self_user_id":"me","self_device_id":"M1",
        "directory":{"me":[{"device_id":"M1","device_keys":me_keys}],
                     "bob":[{"device_id":"B1","device_keys":null}]}
    }}));
    assert_eq!(plan["write_v3"], json!(false));
    assert_eq!(plan["blocker"], json!("v2_only_device"));

    let input = ok(json!({"op":"identity_signing_input","device_keys":me_keys}));
    assert!(input
        .as_str()
        .unwrap()
        .starts_with("hearth-e2ee/v3-device-keys/1\nme\nM1\n"));

    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let text = ok(json!({"op":"encode_attachment_payload","key":key,"meta":{"filename":"a"}}));
    let decoded = ok(json!({"op":"decode_attachment_payload","text":text}));
    assert_eq!(decoded["key"], json!(key));

    let room = json!({"server_id":"s","channel_id":"c","e2ee_version":1,"key":"k"});
    assert_eq!(
        ok(
            json!({"op":"validate_voice_key","kind":"voice_room_key","content":room,
            "server_id":"s","channel_id":"c","version":1})
        ),
        json!("k")
    );
    assert!(error(
        json!({"op":"validate_voice_key","kind":"voice_room_key","content":room,
        "server_id":"s","channel_id":"other","version":1})
    )
    .contains("another conversation"));
}

#[test]
fn cross_signing_over_json() {
    let alice = ok(json!({"op":"xsign_generate","user_id":"1"}));
    let bob = ok(json!({"op":"xsign_generate","user_id":"2"}));
    let alice_secrets = alice["secrets"].as_str().unwrap().to_string();
    let alice_public = alice["public"].clone();
    let bob_public = bob["public"].clone();
    assert_eq!(
        ok(json!({"op":"xsign_verify_public","user_id":"1","public":alice_public})),
        json!(true)
    );
    assert_eq!(
        ok(json!({"op":"xsign_secrets_match","secrets":alice_secrets,"public":alice_public})),
        json!(true)
    );
    assert_eq!(
        ok(json!({"op":"xsign_secrets_match","secrets":alice_secrets,"public":bob_public})),
        json!(false)
    );

    let bob_master = bob_public["master_key"].clone();
    let signature = ok(json!({
        "op":"xsign_sign_user","secrets":alice_secrets,
        "signer_user_id":"1","target_user_id":"2","target_master":bob_master,
    }));
    let report = ok(json!({"op":"xsign_evaluate","input":{
        "viewer_user_id":"1",
        "viewer_anchor":alice_public["master_key"],
        "viewer_keys":alice_public,
        "target_user_id":"2",
        "target_keys":bob_public,
        "viewer_signature":{"target_master_key":bob_master,"signature":signature},
    }}));
    assert_eq!(report["verified"], json!(true));

    let code = ok(json!({
        "op":"xsign_contact_code","self_user_id":"1","self_master":alice_public["master_key"],
        "contact_user_id":"2","contact_master":bob_master,
    }));
    assert_eq!(code["digits"].as_array().unwrap().len(), 12);
    assert!(error(json!({"op":"xsign_sign_user","secrets":"{}","signer_user_id":"1","target_user_id":"2","target_master":bob_master})).contains("missing"));
}

#[test]
fn device_list_over_json() {
    use base64::Engine as _;
    let alice = ok(json!({"op":"xsign_generate","user_id":"1"}));
    let secrets = alice["secrets"].clone();
    let keys = alice["public"].clone();
    let identity = vodozemac::Ed25519SecretKey::new();
    let phone = json!({"device_id":"8","identity_key":
        base64::engine::general_purpose::STANDARD.encode(identity.public_key().as_bytes())});

    let body = ok(
        json!({"op":"xsign_next_device_list","keys":keys,"parent":null,
        "author":phone,"add":[phone],"remove":[]}),
    );
    assert_eq!(body["version"], 1);
    let input = ok(json!({"op":"xsign_device_list_input","keys":keys,"body":body}));
    let author_signature = base64::engine::general_purpose::STANDARD
        .encode(identity.sign(input.as_str().unwrap().as_bytes()).to_bytes());
    let list = ok(
        json!({"op":"xsign_sign_device_list","user_id":"1","secrets":secrets,
        "body":body,"author_signature":author_signature}),
    );
    let check = ok(
        json!({"op":"xsign_check_device_chain","keys":keys,"checkpoint":null,
        "head":list,"chain":[list]}),
    );
    assert_eq!(check["status"], "current");
    assert_eq!(check["list"], list);
    assert_eq!(check["hash"].as_str().unwrap().len(), 64);
    assert_eq!(
        ok(
            json!({"op":"xsign_check_device_chain","keys":keys,"checkpoint":list,"head":null,"chain":[]})
        )["status"],
        "stale"
    );
    assert_eq!(
        ok(
            json!({"op":"xsign_check_device_chain","keys":keys,"checkpoint":null,"head":{"garbage":1},"chain":[]})
        )["status"],
        "invalid"
    );
}
