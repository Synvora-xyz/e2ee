//! Clients fetch a long device list history in pages (the server returns at
//! most 500 versions at a time) and verify each page from the last one, its
//! last version standing in as the head: the same verdict as checking the
//! whole history at once, and a fork after the checkpoint is still caught.

use base64::Engine as _;
use synvora_e2ee::cross_signing::{
    check_device_chain, check_device_transition, device_list_hash, device_list_input,
    next_device_list, CrossSigningPublic, CrossSigningSecrets, DeviceChainCheck, DeviceList,
    DeviceListBody, DeviceListEntry,
};
use vodozemac::Ed25519SecretKey;

const USER: &str = "1";

fn device(id: &str) -> (DeviceListEntry, Ed25519SecretKey) {
    let identity = Ed25519SecretKey::new();
    let entry = DeviceListEntry {
        device_id: id.into(),
        identity_key: base64::engine::general_purpose::STANDARD
            .encode(identity.public_key().as_bytes()),
    };
    (entry, identity)
}

fn publish(
    secrets: &CrossSigningSecrets,
    keys: &CrossSigningPublic,
    body: DeviceListBody,
    author: &Ed25519SecretKey,
) -> DeviceList {
    let input = device_list_input(keys, &body).unwrap();
    let signature =
        base64::engine::general_purpose::STANDARD.encode(author.sign(input.as_bytes()).to_bytes());
    secrets.sign_device_list(USER, &body, &signature).unwrap()
}

#[test]
fn a_history_checked_page_by_page_matches_the_whole() {
    let secrets = CrossSigningSecrets::generate();
    let keys = secrets.public(USER).unwrap();
    let phone = device("8");
    let genesis = next_device_list(&keys, None, &phone.0, std::slice::from_ref(&phone.0), &[])
        .unwrap()
        .unwrap();
    let mut chain = vec![publish(&secrets, &keys, genesis, &phone.1)];
    for i in 0..11 {
        let parent = chain.last().unwrap().clone();
        let added = device(&format!("{}", 100 + i)).0;
        let body = next_device_list(&keys, Some(&parent), &phone.0, &[added], &[])
            .unwrap()
            .unwrap();
        chain.push(publish(&secrets, &keys, body, &phone.1));
    }
    let head = chain.last().unwrap().clone();
    let whole = check_device_chain(&keys, None, Some(&head), &chain);
    assert!(matches!(whole, DeviceChainCheck::Current { .. }));

    let mut base: Option<DeviceList> = None;
    for page in chain.chunks(5) {
        let last = page.last().unwrap();
        match check_device_chain(&keys, base.as_ref(), Some(last), page) {
            DeviceChainCheck::Current { list, .. } => base = Some(*list),
            other => panic!("page refused: {other:?}"),
        }
    }
    assert_eq!(base.as_ref(), Some(&head));
    assert_eq!(
        check_device_chain(&keys, base.as_ref(), Some(&head), &[]),
        whole
    );

    // Right after a checkpoint, a version that does not follow it is another
    // history.
    let checkpoint = chain[5].clone();
    let forked = DeviceListBody {
        version: checkpoint.body.version + 1,
        parent: Some(device_list_hash(&keys, &chain[4]).unwrap()),
        author: phone.0.clone(),
        devices: chain[4].body.devices.clone(),
        revoked: chain[4].body.revoked.clone(),
    };
    let forked = publish(&secrets, &keys, forked, &phone.1);
    assert_eq!(
        check_device_chain(
            &keys,
            Some(&checkpoint),
            Some(&forked),
            std::slice::from_ref(&forked)
        ),
        DeviceChainCheck::Fork
    );
}

#[test]
fn a_version_that_changes_nothing_is_refused() {
    // Every version must add or revoke something: a history cannot be grown
    // with empty versions (storage, and the chain clients fetch).
    let secrets = CrossSigningSecrets::generate();
    let keys = secrets.public(USER).unwrap();
    let phone = device("8");
    let laptop = device("9");
    let genesis = next_device_list(
        &keys,
        None,
        &phone.0,
        &[phone.0.clone(), laptop.0.clone()],
        &[],
    )
    .unwrap()
    .unwrap();
    let first = publish(&secrets, &keys, genesis, &phone.1);
    // The same devices, written again (by another current device too).
    let same = DeviceListBody {
        version: 2,
        parent: Some(device_list_hash(&keys, &first).unwrap()),
        author: laptop.0.clone(),
        devices: first.body.devices.clone(),
        revoked: first.body.revoked.clone(),
    };
    let empty = publish(&secrets, &keys, same, &laptop.1);
    assert!(check_device_transition(&keys, &first, &empty).is_err());
    assert_eq!(
        next_device_list(
            &keys,
            Some(&first),
            &phone.0,
            std::slice::from_ref(&phone.0),
            &[]
        )
        .unwrap(),
        None
    );
}
