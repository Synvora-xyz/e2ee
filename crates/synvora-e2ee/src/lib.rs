//! Synvora E2EE v3 core (ADR 0002): Olm + Megolm via vodozemac.
//!
//! One implementation shared by every client — compiled to WASM for the web
//! and desktop apps and bound to Flutter for mobile — so protocol rules,
//! wire formats and validation can never drift between platforms again.
//!
//! The crate is pure: no I/O, no clock, no storage. Callers pass time in,
//! persist the pickles it returns (encrypted under a device-held key) and move
//! the wire structs over the network.
//!
//! * [`device`] — a device's Olm account and signed key bundle.
//! * [`olm_channel`] — device-to-device channels (room keys, transfers).
//! * [`group`] — Megolm conversation sessions and the v3 message format.
//! * [`cross_signing`] — per-account identity: master, self-signing and
//!   user-signing keys, trust evaluation and comparison codes (ADR 0003).
//! * [`policy`] — who a conversation is encrypted to; attachment and
//!   voice-key payload formats (rules both clients share).

pub mod cross_signing;
pub mod device;
pub mod error;
pub mod ffi;
pub mod group;
pub mod identity_records;
pub mod olm_channel;
pub mod policy;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use device::{DeviceAccount, DeviceKeys, SignedOneTimeKey};
pub use error::{E2eeError, Result};
pub use group::wire_version;
pub use group::{
    DecryptedMessage, EncryptedMessage, ExportedRoomKey, InboundGroupSession, KeyAuthenticity,
    OutboundGroupSession, ReplayGuard, RoomKey,
};
pub use olm_channel::{OlmChannel, OlmCiphertext, ToDeviceMessage};
