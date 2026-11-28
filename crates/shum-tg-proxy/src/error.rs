use thiserror::Error;

#[derive(Debug, Error)]
pub enum TgProxyError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("WebSocket handshake error (HTTP {status}): {reason}")]
    WsHandshake {
        status: u16,
        reason: String,
        location: Option<String>,
        retry_after_secs: Option<u64>,
    },

    #[error("WebSocket protocol error: {0}")]
    WsProtocol(String),

    #[error("HTTP/2 transport error: {0}")]
    H2(String),

    #[error("MTProto transport error code {0}")]
    MtprotoCode(i32),

    #[error("invalid MTProto frame: {0}")]
    InvalidFrame(String),

    #[error("invalid obfuscated2 handshake: {0}")]
    InvalidHandshake(String),

    #[error("operation timed out")]
    Timeout,

    #[error("all upstream transports exhausted for DC {dc}")]
    TransportsExhausted { dc: u16 },
}

impl TgProxyError {
    pub fn is_timeout(&self) -> bool {
        match self {
            TgProxyError::Timeout => true,
            TgProxyError::Io(e) => e.kind() == std::io::ErrorKind::TimedOut,
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, TgProxyError>;
