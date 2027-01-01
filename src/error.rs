use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("HTTP/WebDAV error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Serialization error: {0}")]
    Serialize(String),

    #[error("Crypto error: {0}")]
    Crypto(String),

    #[error("Pack format error: {0}")]
    PackFormat(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Repository already initialized")]
    AlreadyInitialized,

    #[error("Repository locked by {0}")]
    Locked(String),

    #[error("Config error: {0}")]
    Config(String),

    #[error("任务已被用户手动停止")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, VaultError>;
