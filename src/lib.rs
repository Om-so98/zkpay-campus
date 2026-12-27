pub mod payment;
pub mod receipt;
pub mod selective;
pub mod sms;
pub mod storage;
pub mod ussd;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ZkPayError {
    #[error("invalid payment event: {0}")]
    InvalidEvent(String),
    #[error("provider authentication failed")]
    ProviderAuthentication,
    #[error("provider transaction was already processed")]
    DuplicateEvent,
    #[error("receipt not found")]
    NotFound,
    #[error("not authorized to retrieve this receipt")]
    Unauthorized,
    #[error("receipt signature is invalid")]
    InvalidReceiptSignature,
    #[error("receipt signing key is unknown")]
    UnknownSigningKey,
    #[error("USSD session expired or unknown")]
    SessionUnavailable,
    #[error("storage error: {0}")]
    Storage(#[from] sqlx::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
