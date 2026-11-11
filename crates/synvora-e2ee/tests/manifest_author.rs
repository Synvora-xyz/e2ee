//! Who wrote a manifest version: the account keys seal it (every device of
//! the account holds them, a removed one too), so clients check the upload
//! signature of its author device, which the server keeps with the version.
//! Only the author's own identity key validates it, and only for exactly
//! that version, parent and sealed text.

use base64::Engine as _;
use synvora_e2ee::cross_signing::CrossSigningSecrets;
use synvora_e2ee::identity_records::{
    seal, sealed_hash, upload_signature_valid, upload_signing_input, Manifest, Upload,
};
use vodozemac::Ed25519SecretKey;

fn identity() -> (String, Ed25519SecretKey) {
    let key = Ed25519SecretKey::new();
    let public = base64::engine::general_purpose::STANDARD.encode(key.public_key().as_bytes());
    (public, key)
}

fn sign(key: &Ed25519SecretKey, input: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.sign(input.as_bytes()).to_bytes())
}

#[test]
fn only_the_author_device_signs_a_version() {
    let secrets = CrossSigningSecrets::generate();
    let first = seal(
        &secrets,
        &Manifest {
            version: 1,
            ..Manifest::empty("1")
        },
    )
    .unwrap();
    let parent = sealed_hash(&first);
    let second = seal(
        &secrets,
        &Manifest {
            version: 2,
            parent: Some(parent.clone()),
            ..Manifest::empty("1")
        },
    )
    .unwrap();
    let (author_key, author) = identity();
    let (removed_key, removed) = identity();
    let signature = sign(
        &author,
        &upload_signing_input("1", "7", 2, 1, &parent, &second).unwrap(),
    );
    let upload = Upload {
        user_id: "1",
        device_id: "7",
        version: 2,
        expected_version: 1,
        parent: &parent,
        sealed: &second,
    };
    assert!(upload_signature_valid(&author_key, &upload, &signature));
    // Another device (one removed from the list, holding the same account
    // keys) cannot pass its version off as the author's.
    assert!(!upload_signature_valid(&removed_key, &upload, &signature));
    let forged = sign(
        &removed,
        &upload_signing_input("1", "7", 2, 1, &parent, &second).unwrap(),
    );
    assert!(!upload_signature_valid(&author_key, &upload, &forged));
    // Bound to the text, the version and the parent.
    let other = seal(
        &secrets,
        &Manifest {
            version: 2,
            parent: Some(parent.clone()),
            ..Manifest::empty("1")
        },
    )
    .unwrap();
    assert!(!upload_signature_valid(
        &author_key,
        &Upload {
            sealed: &other,
            ..upload
        },
        &signature
    ));
    assert!(!upload_signature_valid(
        &author_key,
        &Upload {
            parent: &sealed_hash("x"),
            ..upload
        },
        &signature
    ));
    assert!(!upload_signature_valid(
        &author_key,
        &Upload {
            device_id: "8",
            ..upload
        },
        &signature
    ));
}
