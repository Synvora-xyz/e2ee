use thiserror::Error;

/// Every way the E2EE core can refuse an operation. Messages are safe to show
/// in logs: they never contain key material or plaintext.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum E2eeError {
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("malformed payload: {0}")]
    Malformed(String),
    #[error("unsupported version {0}")]
    UnsupportedVersion(u32),
    #[error("signature verification failed")]
    BadSignature,
    #[error("decryption failed: {0}")]
    Decryption(String),
    #[error("could not create session: {0}")]
    Session(String),
    #[error("could not restore pickled state: {0}")]
    Pickle(String),
    #[error("payload is addressed to another device")]
    WrongRecipient,
    #[error("sender identity does not match the expected device")]
    SenderMismatch,
    #[error("message belongs to another conversation")]
    WrongChannel,
    #[error("message index {index} of session {session_id} was already used by another message")]
    Replay { session_id: String, index: u32 },
}

pub type Result<T> = std::result::Result<T, E2eeError>;
