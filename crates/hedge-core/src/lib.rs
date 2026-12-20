//! Zero-network core engine for `hedge`: Ed25519 manifest signing and verification,
//! policy enforcement, install-origin provenance detection, hardened archive handling,
//! bounded on-device Rust source builds, atomic versioned install storage, cleanup/GC,
//! and Homebrew/Winget/Flatpak/bootstrap storefront generation.

pub mod archive;
pub mod builder;
pub mod cleanup;
pub mod error;
pub mod manifest;
pub mod policy;
pub mod provenance;
pub mod release_tag;
pub mod sign;
pub mod store;
pub mod storefront;
pub mod version;

pub use archive::{
    ArchiveStats, DEFAULT_SOURCE_EXCLUDES, extract_tar_gz, extract_tar_gz_with_strip, extract_zip,
    extract_zip_with_strip, pack_source_tar_gz, pack_source_tar_gz_vendored, pack_tar_gz, pack_zip,
    sanitize_rel_path, stage_raw_binary,
};
pub use builder::{
    BuildLimits, BuildReport, assemble_macos_app_bundle, build_from_source, write_macos_info_plist,
};
pub use cleanup::{CleanupPolicy, CleanupReport, DiskUsage, inspect_usage, run_cleanup, uninstall};
pub use error::{Error, Result};
pub use manifest::{
    AppSpec, ArchiveFormat, Artifact, BinExport, BuildKind, BuildRecipe, BuiltOutput,
    DesktopProjection, HealthcheckSpec, LayoutKind, MANIFEST_SCHEMA_VERSION, PackageLayout,
    ReleaseManifest, SourcePackage, StorefrontSpec,
};
pub use policy::{
    ArtifactStrategy, DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_MANIFEST_BYTES, PolicyVerdict,
    SelectedArtifact, UpdatePolicy, VerifiedRelease, current_target_triple, evaluate_manifest,
    validate_url,
};
pub use provenance::{
    InstallOrigin, ORIGIN_MARKER_FILENAME, OriginMarker, ProvenanceEnv, UpdateCapability,
    detect_capability, write_origin_marker,
};
pub use release_tag::{
    ParsedReleaseTag, PlannedReleaseTag, ReleaseChannel, TAG_ANNOTATION_SCHEMA_VERSION,
    TagAnnotation, VersionBump, classify_semver_tag, next_channel_serial, parse_trunk_tag,
    plan_stable_tag, plan_testing_tag,
};
pub use sign::{
    KeyRing, MANIFEST_SIGNATURE_DOMAIN, SignatureEnvelope, SigningKeyPair, TrustedKey, sha256_hex,
    sha256_reader, validate_sha256_hex,
};
pub use store::{
    AppliedRelease, DEFAULT_HEALTHCHECK_TIMEOUT_SECS, DEFAULT_MAX_UNHEALTHY_STARTS, InstallStore,
    ManagedProjections, PendingApply, ProjectionTargets, Receipt, StagedRelease, StartupOutcome,
    StoreConsistency, StoreLock, remove_managed_projections, render_desktop_entry, run_healthcheck,
};
pub use storefront::{
    GeneratedFile, StorefrontTarget, generate_flatpak_bundle, generate_homebrew_cask,
    generate_homebrew_formula, generate_install_scripts, generate_storefronts,
    generate_winget_manifests,
};
pub use version::Version;
