use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum ShumError {
    #[error("UCI parse error at line {line}: {message}")]
    UciParse { line: usize, message: String },

    #[error("configuration validation error: {0}")]
    Validation(String),

    #[error("unknown preset id: {0}")]
    UnknownPreset(String),

    #[error("unknown fake blob: {0}")]
    UnknownBlob(String),

    #[error("invalid list entry at line {line} ({kind}): {message}")]
    InvalidListEntry {
        kind: String,
        line: usize,
        message: String,
    },

    #[error("compiled config exceeds nfqws2 16381-byte limit ({0} bytes)")]
    ConfigTooLarge(usize),

    #[error("missing ipset backup file at {0}")]
    MissingIpsetBackup(PathBuf),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ShumError>;
