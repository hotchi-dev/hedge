//! `hedge` — Embeddable per-app cross-platform updater, signed on-device builder,
//! and cleanup library for Hotchi Rust applications.
//!
//! Each application embeds `hedge` independently with its own feed URL, pinned
//! Ed25519 verifying key ring, install root, and UI.
//!
//! ```
//! use hedge::{KeyRing, SigningKeyPair, Version};
//!
//! let kp = SigningKeyPair::generate("app-2026-12").unwrap();
//! let ring = KeyRing::from_trusted(&[kp.trusted_key()]).unwrap();
//! let payload = br#"{"schema":1}"#;
//! let sig = kp.sign_manifest(payload).unwrap();
//! ring.verify_manifest(payload, &sig).unwrap();
//! assert!(Version::parse("0.2.0").unwrap() > Version::parse("0.1.0").unwrap());
//! ```

pub mod error;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "http")]
pub mod updater;

pub use error::{Error, Result};
pub use hedge_core as core;
pub use hedge_core::{
    AppSpec, AppliedRelease, ArchiveFormat, Artifact, ArtifactStrategy, BinExport, BuildKind,
    BuildLimits, BuildRecipe, BuildReport, BuiltOutput, CleanupPolicy, CleanupReport,
    DEFAULT_HEALTHCHECK_TIMEOUT_SECS, DesktopProjection, DiskUsage, GeneratedFile, HealthcheckSpec,
    InstallOrigin, InstallStore, KeyRing, LayoutKind, ManagedProjections, OriginMarker,
    PackageLayout, ParsedReleaseTag, PendingApply, PlannedReleaseTag, PolicyVerdict,
    ProjectionTargets, ProvenanceEnv, Receipt, ReleaseChannel, ReleaseManifest, SelectedArtifact,
    SignatureEnvelope, SigningKeyPair, SourcePackage, StagedRelease, StartupOutcome,
    StoreConsistency, StoreLock, StorefrontSpec, StorefrontTarget, TAG_ANNOTATION_SCHEMA_VERSION,
    TagAnnotation, TrustedKey, UpdateCapability, UpdatePolicy, VerifiedRelease, Version,
    VersionBump,
};

#[cfg(feature = "http")]
pub use http::{DownloadProgress, HttpClient, HttpConfig};
#[cfg(feature = "http")]
pub use updater::{CheckOutcome, Updater, UpdaterConfig};
