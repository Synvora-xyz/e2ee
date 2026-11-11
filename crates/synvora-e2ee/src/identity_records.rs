//! Identity records shared between one account's own devices (ADR 0003).
//!
//! Each device remembers, per contact, the master key the user verified and
//! the master key first seen (trust on first use). Kept only on the device
//! that learnt them, a newly approved device would start without them, and
//! a malicious server could then withhold a verification and present a new
//! identity as "first seen". So the records travel in a *manifest*:
//!
//! * sealed with ChaCha20-Poly1305 under a key derived from the account's
//!   user-signing secret, which only approved devices hold — the server can
//!   neither read who the user verified nor forge or edit an entry;
//! * versioned: the version is authenticated (AEAD associated data), the
//!   server only accepts increasing versions, and devices refuse a version
//!   lower than the highest they know (the approving device tells a new
//!   device that floor), so an old manifest cannot be replayed;
//! * chained: every manifest carries the SHA-256 of the sealed text it
//!   replaces (`parent`, inside the sealed part, and in the upload
//!   signature), and devices accept a newer version only through a chain of
//!   manifests linking it to the last one they verified ([`verify_chain`]).
//!   A server that showed two devices different contents cannot later graft
//!   one device's next version onto the other's history;
//! * authored: the key above is shared by all of the account's devices, a
//!   removed one included, so it proves nothing about who wrote a version.
//!   Each upload is therefore signed by its device's v2 identity
//!   ([`upload_signing_input`]); the server keeps that signature with the
//!   version, and devices accept a new newest version only when it is
//!   signed by a device current in the account's verified device list
//!   ([`upload_signature_valid`]). A removed device can still seal a
//!   manifest, but no device takes it as the newest, and devices build only
//!   on versions they accepted that way. A device holding a newest version
//!   whose author is no longer current writes the next one itself;
//! * merged entry by entry by causal revision, not by clock: a decision
//!   made on top of revision `r` of a contact's record carries `r + 1`, so
//!   it replaces what it saw whatever the devices' clocks say; two decisions
//!   on the same revision (made concurrently) resolve to the more
//!   restrictive one (removed > seen > verified).

use std::collections::BTreeMap;

use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::cross_signing::CrossSigningSecrets;
use crate::error::{E2eeError, Result};

pub const MANIFEST_VERSION: u32 = 1;
const DOMAIN: &str = "synvora-xsign-manifest/1";

/// What the user decided about one contact's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordState {
    /// No longer verified (verification removed).
    Removed,
    /// Trusted on first use, or explicitly accepted after a change.
    Seen,
    /// Codes compared over this master key.
    Verified,
}

impl RecordState {
    /// Which of two concurrent decisions wins: the more restrictive.
    fn restrictiveness(self) -> u8 {
        match self {
            Self::Removed => 2,
            Self::Seen => 1,
            Self::Verified => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub master: String,
    pub state: RecordState,
    /// Causal revision of this contact's record: one more than the revision
    /// the deciding device had synced. Decides merges (never `at`).
    #[serde(default)]
    pub rev: u64,
    /// When the decision was made (ms since epoch, from the deciding
    /// device's clock). Informational only: clocks are not trusted.
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u32,
    pub user_id: String,
    /// Strictly increasing on every upload.
    pub version: u64,
    /// [`sealed_hash`] of the manifest this one replaces (version − 1); none
    /// only for version 1.
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub entries: BTreeMap<String, IdentityRecord>,
}

impl Manifest {
    pub fn empty(user_id: &str) -> Self {
        Self {
            v: MANIFEST_VERSION,
            user_id: user_id.to_string(),
            version: 0,
            parent: None,
            entries: BTreeMap::new(),
        }
    }
}

/// Entry-wise union: the higher revision wins; on equal revisions
/// (concurrent decisions) the more restrictive state, then the larger
/// master key, so every device converges on the same result. Timestamps
/// play no part. The version is the larger of the two; the uploader bumps
/// it and sets the parent.
pub fn merge(a: &Manifest, b: &Manifest) -> Result<Manifest> {
    if a.user_id != b.user_id {
        return Err(E2eeError::Malformed("manifests of different users".into()));
    }
    let mut entries = a.entries.clone();
    for (contact, theirs) in &b.entries {
        let rank = |record: &IdentityRecord| {
            (
                record.rev,
                record.state.restrictiveness(),
                record.master.clone(),
            )
        };
        let keep_ours = entries
            .get(contact)
            .is_some_and(|ours| rank(ours) >= rank(theirs));
        if !keep_ours {
            entries.insert(contact.clone(), theirs.clone());
        }
    }
    Ok(Manifest {
        v: MANIFEST_VERSION,
        user_id: a.user_id.clone(),
        version: a.version.max(b.version),
        parent: if a.version >= b.version {
            a.parent.clone()
        } else {
            b.parent.clone()
        },
        entries,
    })
}

/// SHA-256 (lowercase hex) of a sealed manifest, exactly as stored.
pub fn sealed_hash(sealed: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(sealed.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Open `sealed` as exactly the manifest of `checkpoint`: its hash and its
/// version must both match (a backup's records and the checkpoint they are
/// restored at cannot come from different versions).
pub fn open_checkpoint(
    secrets: &CrossSigningSecrets,
    user_id: &str,
    sealed: &str,
    checkpoint: &Checkpoint,
) -> Result<Manifest> {
    if sealed_hash(sealed) != checkpoint.hash {
        return Err(E2eeError::Malformed(
            "records do not match their checkpoint".into(),
        ));
    }
    let manifest = open(secrets, user_id, sealed)?;
    if manifest.version != checkpoint.version {
        return Err(E2eeError::Malformed(
            "records do not match their checkpoint".into(),
        ));
    }
    Ok(manifest)
}

/// A verified point of the account's manifest history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u64,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedChain {
    /// Every version of the chain with its hash, oldest first.
    pub checkpoints: Vec<Checkpoint>,
    /// The newest manifest, opened.
    pub manifest: Manifest,
}

/// Verify `chain` (sealed manifests, oldest first) as the continuation of
/// `anchor`, the last version this device verified — or, with no anchor,
/// as the whole history from version 1. Each manifest must be sealed by
/// this account, carry the next version, and name the previous one's hash
/// as its parent. Fails on any gap or graft.
pub fn verify_chain(
    secrets: &CrossSigningSecrets,
    user_id: &str,
    anchor: Option<&Checkpoint>,
    chain: &[String],
) -> Result<VerifiedChain> {
    let broken = |why: &str| E2eeError::Malformed(format!("manifest chain: {why}"));
    if let Some(anchor) = anchor {
        if !valid_hash(&anchor.hash) {
            return Err(broken("invalid anchor"));
        }
    }
    let mut previous: Option<Checkpoint> = anchor.cloned();
    let mut checkpoints = Vec::with_capacity(chain.len());
    let mut last = None;
    for sealed in chain {
        let manifest = open(secrets, user_id, sealed)?;
        let expected_version = previous.as_ref().map_or(1, |p| p.version + 1);
        if manifest.version != expected_version || manifest.version > MAX_VERSION {
            return Err(broken("version gap"));
        }
        let expected_parent = previous.as_ref().map(|p| p.hash.as_str());
        if manifest.parent.as_deref() != expected_parent {
            return Err(broken("parent does not match"));
        }
        let checkpoint = Checkpoint {
            version: manifest.version,
            hash: sealed_hash(sealed),
        };
        checkpoints.push(checkpoint.clone());
        previous = Some(checkpoint);
        last = Some(manifest);
    }
    let manifest = last.ok_or_else(|| broken("empty"))?;
    Ok(VerifiedChain {
        checkpoints,
        manifest,
    })
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    v: u32,
    version: u64,
    salt: String,
    nonce: String,
    ciphertext: String,
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD_NO_PAD
}

fn cipher(secrets: &CrossSigningSecrets, user_id: &str, salt: &[u8]) -> Result<ChaCha20Poly1305> {
    let ikm = secrets.user_signing_seed();
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm.as_ref());
    let mut key = [0u8; 32];
    hkdf.expand(format!("{DOMAIN}\n{user_id}").as_bytes(), &mut key)
        .map_err(|_| E2eeError::Malformed("key derivation failed".into()))?;
    let cipher = ChaCha20Poly1305::new(&Key::from(key));
    zeroize::Zeroize::zeroize(&mut key);
    Ok(cipher)
}

fn associated_data(user_id: &str, version: u64) -> String {
    format!("{DOMAIN}\n{user_id}\n{version}")
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| E2eeError::Malformed(format!("no randomness: {e}")))?;
    Ok(bytes)
}

/// Seal `manifest` for the server (a JSON string).
pub fn seal(secrets: &CrossSigningSecrets, manifest: &Manifest) -> Result<String> {
    let salt = random::<16>()?;
    let nonce = random::<12>()?;
    let plaintext =
        serde_json::to_vec(manifest).map_err(|e| E2eeError::Malformed(e.to_string()))?;
    let aad = associated_data(&manifest.user_id, manifest.version);
    let ciphertext = cipher(secrets, &manifest.user_id, &salt)?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| E2eeError::Malformed("sealing failed".into()))?;
    serde_json::to_string(&Sealed {
        v: MANIFEST_VERSION,
        version: manifest.version,
        salt: b64().encode(salt),
        nonce: b64().encode(nonce),
        ciphertext: b64().encode(ciphertext),
    })
    .map_err(|e| E2eeError::Malformed(e.to_string()))
}

/// Open a sealed manifest of `user_id`. Fails if it was not sealed by a
/// holder of this account's keys, or if its version label was altered.
pub fn open(secrets: &CrossSigningSecrets, user_id: &str, sealed: &str) -> Result<Manifest> {
    let sealed: Sealed =
        serde_json::from_str(sealed).map_err(|e| E2eeError::Malformed(e.to_string()))?;
    if sealed.v != MANIFEST_VERSION {
        return Err(E2eeError::UnsupportedVersion(sealed.v));
    }
    let decode = |value: &str| {
        b64()
            .decode(value.trim_end_matches('='))
            .map_err(|e| E2eeError::Malformed(e.to_string()))
    };
    let salt = decode(&sealed.salt)?;
    let nonce: [u8; 12] = decode(&sealed.nonce)?
        .try_into()
        .map_err(|_| E2eeError::Malformed("invalid nonce".into()))?;
    let ciphertext = decode(&sealed.ciphertext)?;
    let aad = associated_data(user_id, sealed.version);
    let plaintext = cipher(secrets, user_id, &salt)?
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| E2eeError::BadSignature)?;
    let manifest: Manifest =
        serde_json::from_slice(&plaintext).map_err(|e| E2eeError::Malformed(e.to_string()))?;
    if manifest.v != MANIFEST_VERSION
        || manifest.user_id != user_id
        || manifest.version != sealed.version
    {
        return Err(E2eeError::Malformed(
            "manifest does not match its envelope".into(),
        ));
    }
    Ok(manifest)
}

/// Highest version a manifest may carry: integers stay exact in every
/// client (JavaScript numbers).
pub const MAX_VERSION: u64 = (1 << 53) - 1;

/// What an approved device signs, with its v2 identity, to upload a
/// manifest: the server only accepts uploads from devices the account's
/// identity signed, one version at a time, on top of the manifest it
/// replaces (`parent`: its [`sealed_hash`], empty for version 1) — a session
/// alone (or a device not approved) cannot replace the manifest, jump its
/// version, or graft it onto another history.
pub fn upload_signing_input(
    user_id: &str,
    device_id: &str,
    version: u64,
    expected_version: u64,
    parent: &str,
    sealed: &str,
) -> Result<String> {
    let ids_ok = |value: &str| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    if !ids_ok(user_id) || !ids_ok(device_id) {
        return Err(E2eeError::Malformed("invalid id".into()));
    }
    if version != expected_version + 1 || version > MAX_VERSION {
        return Err(E2eeError::Malformed("invalid manifest version".into()));
    }
    let parent_ok = if expected_version == 0 {
        parent.is_empty()
    } else {
        valid_hash(parent)
    };
    if !parent_ok {
        return Err(E2eeError::Malformed("invalid manifest parent".into()));
    }
    let hash = sealed_hash(sealed);
    Ok(format!(
        "{DOMAIN}/upload\n{user_id}\n{device_id}\n{version}\n{expected_version}\n{parent}\n{hash}"
    ))
}

/// One manifest upload, as the server checks it.
pub struct Upload<'a> {
    pub user_id: &'a str,
    pub device_id: &'a str,
    pub version: u64,
    pub expected_version: u64,
    /// [`sealed_hash`] of the manifest it replaces (empty for version 1).
    pub parent: &'a str,
    pub sealed: &'a str,
}

/// Whether `signature` by the v2 identity `identity_key` covers the upload.
pub fn upload_signature_valid(identity_key: &str, upload: &Upload<'_>, signature: &str) -> bool {
    upload_signing_input(
        upload.user_id,
        upload.device_id,
        upload.version,
        upload.expected_version,
        upload.parent,
        upload.sealed,
    )
    .map(|input| crate::cross_signing::verify_v2_identity(identity_key, &input, signature))
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(master: &str, state: RecordState, rev: u64) -> IdentityRecord {
        IdentityRecord {
            master: master.into(),
            state,
            rev,
            at: 0,
        }
    }

    fn at(mut record: IdentityRecord, at: u64) -> IdentityRecord {
        record.at = at;
        record
    }

    #[test]
    fn seal_and_open_round_trip_and_bind_version_and_user() {
        let secrets = CrossSigningSecrets::generate();
        let mut manifest = Manifest::empty("1");
        manifest.version = 7;
        manifest
            .entries
            .insert("2".into(), record("M2", RecordState::Verified, 10));
        let sealed = seal(&secrets, &manifest).unwrap();
        assert_eq!(open(&secrets, "1", &sealed).unwrap(), manifest);
        assert!(open(&secrets, "3", &sealed).is_err(), "bound to its user");
        assert!(
            open(&CrossSigningSecrets::generate(), "1", &sealed).is_err(),
            "other keys"
        );

        // The server relabels the version (to pass the anti-rollback check).
        let mut tampered: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        tampered["version"] = serde_json::json!(99);
        assert!(open(&secrets, "1", &tampered.to_string()).is_err());
    }

    #[test]
    fn merge_keeps_the_latest_decision_per_contact() {
        let mut a = Manifest::empty("1");
        a.version = 3;
        a.entries
            .insert("2".into(), record("M2", RecordState::Verified, 10));
        a.entries
            .insert("3".into(), record("M3", RecordState::Seen, 5));
        let mut b = Manifest::empty("1");
        b.version = 4;
        b.entries
            .insert("2".into(), record("M2", RecordState::Removed, 20));
        b.entries
            .insert("4".into(), record("M4", RecordState::Seen, 1));
        let merged = merge(&a, &b).unwrap();
        assert_eq!(merged.version, 4);
        assert_eq!(
            merged.entries["2"].state,
            RecordState::Removed,
            "later removal wins"
        );
        assert_eq!(merged.entries["3"].master, "M3");
        assert_eq!(merged.entries["4"].master, "M4");
        assert_eq!(merge(&b, &a).unwrap(), merged, "order does not matter");
        assert!(merge(&a, &Manifest::empty("9")).is_err());
    }

    #[test]
    fn clocks_never_decide_a_merge() {
        // A device whose clock is far ahead verified; another, with its
        // clock behind, removed that verification after syncing it.
        let mut ahead = Manifest::empty("1");
        ahead.entries.insert(
            "2".into(),
            at(record("M2", RecordState::Verified, 1), u64::MAX),
        );
        let mut behind = Manifest::empty("1");
        behind
            .entries
            .insert("2".into(), at(record("M2", RecordState::Removed, 2), 1));
        assert_eq!(
            merge(&ahead, &behind).unwrap().entries["2"].state,
            RecordState::Removed,
            "the removal made on top of the verification wins"
        );
        assert_eq!(
            merge(&behind, &ahead).unwrap(),
            merge(&ahead, &behind).unwrap()
        );
    }

    #[test]
    fn concurrent_decisions_resolve_to_the_most_restrictive() {
        let decide = |state| {
            let mut manifest = Manifest::empty("1");
            manifest.entries.insert("2".into(), record("M2", state, 3));
            manifest
        };
        let verified = decide(RecordState::Verified);
        let removed = decide(RecordState::Removed);
        let seen = decide(RecordState::Seen);
        for (a, b, winner) in [
            (&verified, &removed, RecordState::Removed),
            (&removed, &verified, RecordState::Removed),
            (&verified, &seen, RecordState::Seen),
            (&seen, &removed, RecordState::Removed),
        ] {
            assert_eq!(merge(a, b).unwrap().entries["2"].state, winner);
        }
    }

    #[test]
    fn backup_records_must_be_exactly_their_checkpoint() {
        let secrets = CrossSigningSecrets::generate();
        let chain = extend(&secrets, None, 2, "a");
        let checkpoints = verify_chain(&secrets, "1", None, &chain)
            .unwrap()
            .checkpoints;
        assert_eq!(
            open_checkpoint(&secrets, "1", &chain[1], &checkpoints[1])
                .unwrap()
                .version,
            2
        );
        // Records of version 1 read while another device moved to version 2:
        // the pair does not match.
        assert!(open_checkpoint(&secrets, "1", &chain[0], &checkpoints[1]).is_err());
        // Same version, other text (re-sealed): the hash does not match.
        let mut resealed = open(&secrets, "1", &chain[1]).unwrap();
        resealed.entries.clear();
        let resealed = seal(&secrets, &resealed).unwrap();
        assert!(open_checkpoint(&secrets, "1", &resealed, &checkpoints[1]).is_err());
        // Right hash, version label of another checkpoint.
        let wrong = Checkpoint {
            version: 3,
            hash: checkpoints[1].hash.clone(),
        };
        assert!(open_checkpoint(&secrets, "1", &chain[1], &wrong).is_err());
    }

    #[test]
    fn upload_input_binds_everything_and_steps_by_one() {
        let hash = sealed_hash("sealed");
        let parent = sealed_hash("previous");
        let input = upload_signing_input("1", "7", 5, 4, &parent, "sealed").unwrap();
        assert_eq!(
            input,
            format!("{DOMAIN}/upload\n1\n7\n5\n4\n{parent}\n{hash}")
        );
        assert_ne!(
            input,
            upload_signing_input("1", "7", 5, 4, &parent, "other").unwrap()
        );
        assert_ne!(
            input,
            upload_signing_input("1", "7", 5, 4, &sealed_hash("x"), "sealed").unwrap(),
            "bound to its parent"
        );
        assert!(
            upload_signing_input("1", "7", 6, 4, &parent, "sealed").is_err(),
            "skips a version"
        );
        assert!(upload_signing_input("1", "7", 5, 4, "", "sealed").is_err());
        assert!(upload_signing_input("1", "7", 1, 0, "", "sealed").is_ok());
        assert!(upload_signing_input("1", "7", 1, 0, &parent, "sealed").is_err());
        assert!(
            upload_signing_input("1", "7", MAX_VERSION + 1, MAX_VERSION, &parent, "s").is_err()
        );
        assert!(upload_signing_input("1", "x", 5, 4, &parent, "s").is_err());
    }

    /// Seal `count` consecutive versions after `from` (None: from version 1).
    fn extend(
        secrets: &CrossSigningSecrets,
        from: Option<&Checkpoint>,
        count: u64,
        marker: &str,
    ) -> Vec<String> {
        let mut parent = from.cloned();
        let mut chain = Vec::new();
        for _ in 0..count {
            let mut manifest = Manifest::empty("1");
            manifest.version = parent.as_ref().map_or(1, |p| p.version + 1);
            manifest.parent = parent.as_ref().map(|p| p.hash.clone());
            manifest.entries.insert(
                marker.into(),
                record("M", RecordState::Seen, manifest.version),
            );
            let sealed = seal(secrets, &manifest).unwrap();
            parent = Some(Checkpoint {
                version: manifest.version,
                hash: sealed_hash(&sealed),
            });
            chain.push(sealed);
        }
        chain
    }

    #[test]
    fn chain_verifies_from_genesis_and_from_an_anchor() {
        let secrets = CrossSigningSecrets::generate();
        let chain = extend(&secrets, None, 4, "a");
        let all = verify_chain(&secrets, "1", None, &chain).unwrap();
        assert_eq!(all.manifest.version, 4);
        assert_eq!(all.checkpoints.len(), 4);
        let anchor = all.checkpoints[1].clone();
        let tail = verify_chain(&secrets, "1", Some(&anchor), &chain[2..]).unwrap();
        assert_eq!(tail.checkpoints, all.checkpoints[2..].to_vec());
        assert!(
            verify_chain(&secrets, "1", None, &chain[1..]).is_err(),
            "without an anchor the chain starts at version 1"
        );
        assert!(
            verify_chain(&secrets, "1", Some(&anchor), &chain[3..]).is_err(),
            "no gaps"
        );
        assert!(verify_chain(&secrets, "1", Some(&anchor), &[]).is_err());
    }

    #[test]
    fn a_version_from_another_branch_cannot_be_grafted() {
        // The server shows device A and device B different contents at
        // version 2, then serves B the version 3 that A built on its branch.
        let secrets = CrossSigningSecrets::generate();
        let base = extend(&secrets, None, 1, "base");
        let one = verify_chain(&secrets, "1", None, &base)
            .unwrap()
            .checkpoints[0]
            .clone();
        let branch_a = extend(&secrets, Some(&one), 1, "a");
        let branch_b = extend(&secrets, Some(&one), 1, "b");
        let a2 = verify_chain(&secrets, "1", Some(&one), &branch_a)
            .unwrap()
            .checkpoints[0]
            .clone();
        let b2 = verify_chain(&secrets, "1", Some(&one), &branch_b)
            .unwrap()
            .checkpoints[0]
            .clone();
        assert_ne!(a2.hash, b2.hash);
        let a3 = extend(&secrets, Some(&a2), 1, "a3");
        assert!(verify_chain(&secrets, "1", Some(&a2), &a3).is_ok());
        assert!(
            verify_chain(&secrets, "1", Some(&b2), &a3).is_err(),
            "B refuses A's next version"
        );
        // Nor can the server hand B A's whole branch from B's anchor.
        let mut spliced = branch_a.clone();
        spliced.extend(a3);
        assert!(verify_chain(&secrets, "1", Some(&b2), &spliced).is_err());
    }
}
