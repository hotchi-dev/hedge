use std::path::PathBuf;
use thiserror::Error;

/// Convenience result alias for `hedge-core`.
pub type Result<T> = std::result::Result<T, Error>;

/// All errors returned by `hedge-core`.
#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error at {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("invalid SemVer string: {0}")]
    InvalidVersion(String),

    #[error("invalid release tag: {0}")]
    InvalidTag(String),

    #[error("invalid hex encoding for {field}: {detail}")]
    InvalidHex { field: &'static str, detail: String },

    #[error("invalid cryptographic key: {0}")]
    InvalidKey(String),

    #[error("unknown signing key id: {0}")]
    UnknownKeyId(String),

    #[error("manifest signature verification failed")]
    BadSignature,

    #[error("unsupported manifest schema version: {0}")]
    UnsupportedSchema(u32),

    #[error("manifest app_id mismatch: expected {expected}, got {actual}")]
    AppMismatch { expected: String, actual: String },

    #[error("manifest channel mismatch: expected {expected}, got {actual}")]
    ChannelMismatch { expected: String, actual: String },

    #[error("channel switch from {current} to {target} requires explicit opt-in")]
    ChannelSwitchRequired { current: String, target: String },

    #[error("manifest expired at unix timestamp {expires_at} (now={now})")]
    ManifestExpired { expires_at: i64, now: i64 },

    #[error("manifest serial {serial} does not advance past floor {floor}")]
    StaleSerial { serial: u64, floor: u64 },

    #[error("downgrade from {current} to {candidate} refused (rollback not permitted)")]
    DowngradeRefused { current: String, candidate: String },

    #[error("insecure or invalid URL: {0}")]
    InvalidUrl(String),

    #[error("artifact size {actual} exceeds cap {limit} bytes")]
    SizeLimitExceeded { actual: u64, limit: u64 },

    #[error("artifact size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },

    #[error("SHA-256 digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },

    #[error("no compatible artifact or source package available for target {target}")]
    NoCompatibleArtifact { target: String },

    #[error("unsafe archive path rejected: {0}")]
    UnsafeArchivePath(String),

    #[error("archive error: {0}")]
    Archive(String),

    #[error("on-device build failed: {0}")]
    BuildFailed(String),

    #[error("installation is externally managed by {manager}: {hint}")]
    ExternallyManaged { manager: String, hint: String },

    #[error("healthcheck failed for staged release {version}: {detail}")]
    HealthcheckFailed { version: String, detail: String },

    #[error("no previous version available to roll back to")]
    NoRollbackAvailable,

    #[error("install store at {0} is locked by another hedge operation")]
    StoreLocked(PathBuf),

    #[error("install store is inconsistent: {0}")]
    InconsistentStore(String),

    #[error("storefront generation failed: {0}")]
    Storefront(String),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

impl Error {
    pub(crate) fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
