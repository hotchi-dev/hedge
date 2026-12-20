use thiserror::Error;

/// Convenience result alias for `hedge`.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by the `hedge` library facade.
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Core(#[from] hedge_core::Error),

    #[error("HTTP error for {url}: {detail}")]
    Http { url: String, detail: String },

    #[error("TLS configuration error: {0}")]
    Tls(String),
}
