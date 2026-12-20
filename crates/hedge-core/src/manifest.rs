use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Current wire schema version for signed `release.json` manifests.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Signed release manifest published per app and per channel.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema: u32,
    pub app_id: String,
    pub version: String,
    pub serial: u64,
    pub channel: String,
    pub published_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub rollback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    /// Prebuilt binary/bundle artifacts keyed by Rust target triple
    /// (e.g. `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-gnu`).
    #[serde(default)]
    pub artifacts: BTreeMap<String, Artifact>,
    /// Optional x86-tested, signed, locked source package for on-device native builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourcePackage>,
    /// Declarative layout for CLI shims, desktop launchers, and healthcheck hooks.
    pub layout: PackageLayout,
}

/// Archive encoding of a release artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    RawBinary,
    TarGz,
    Zip,
}

/// Prebuilt platform artifact entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Artifact {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub format: ArchiveFormat,
    /// Executable filename when `format == ArchiveFormat::RawBinary`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_name: Option<String>,
    /// Number of leading path components to strip when extracting `TarGz` or `Zip`
    /// archives (e.g. `1` for release tarballs wrapped in `<app>-<version>-<target>/`).
    #[serde(default)]
    pub strip_components: u32,
}

/// Signed, locked source archive built & tested on an x86 Linux server and
/// compiled locally on the target device (then cleaned up automatically).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourcePackage {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub recipe: BuildRecipe,
}

/// Structured, declarative on-device build recipe (no arbitrary shell execution).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BuildRecipe {
    pub kind: BuildKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
    #[serde(default = "default_release_profile")]
    pub profile: String,
    #[serde(default = "default_true")]
    pub locked: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub no_default_features: bool,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub bins: Vec<String>,
    /// Maps compiled Cargo binary names to relative destinations inside the installed version dir.
    pub outputs: Vec<BuiltOutput>,
}

/// Supported declarative build systems.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildKind {
    CargoWorkspace,
}

/// Mapping from a built executable name to its destination inside the version directory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BuiltOutput {
    /// Cargo binary target name (without `.exe`; `.exe` is appended automatically on Windows).
    pub cargo_bin: String,
    /// Relative destination inside `versions/<version>/` (e.g. `bin/acme` or `AcmeStudio.app/Contents/MacOS/acme-desktop`).
    pub install_rel_path: String,
}

/// Declarative layout of an installed package version.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageLayout {
    pub kind: LayoutKind,
    /// Executables exposed on PATH (relative to `versions/<version>/`).
    #[serde(default)]
    pub bins: Vec<BinExport>,
    /// Optional desktop application launcher metadata (`.desktop`, `.app`, Start Menu).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop: Option<DesktopProjection>,
    /// Optional healthcheck command executed before committing an update swap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<HealthcheckSpec>,
}

/// Shape of an installed app bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutKind {
    SingleBinary,
    MultiBinary,
    MacAppBundle,
    LinuxDesktopApp,
    WindowsApp,
}

/// CLI binary exported into the user's bin directory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BinExport {
    /// Exposed command name (e.g. `acme`, `acme-cli`).
    pub name: String,
    /// Relative path inside `versions/<version>/`.
    pub rel_path: String,
}

/// Desktop launcher & OS bundle metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DesktopProjection {
    /// Human-readable display name (e.g. `Acme Studio`).
    pub display_name: String,
    /// Short summary for `.desktop` `Comment=` and storefront descriptions.
    pub summary: String,
    /// Reverse-DNS application identifier (e.g. `com.example.AcmeStudio`).
    pub bundle_id: String,
    /// Relative path to primary GUI executable inside `versions/<version>/`.
    pub exec_rel_path: String,
    /// Relative path to icon file inside `versions/<version>/` (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_rel_path: Option<String>,
    /// macOS `.app` bundle directory name inside `versions/<version>/` (e.g. `AcmeStudio.app`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_app_name: Option<String>,
    /// XDG desktop categories (e.g. `["Graphics", "AudioVideo"]`).
    #[serde(default)]
    pub categories: Vec<String>,
    /// Optional MIME types or file extensions associated with the app.
    #[serde(default)]
    pub mime_types: Vec<String>,
}

/// Safe pre-swap executable probe (fixed binary + fixed args, no shell).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HealthcheckSpec {
    /// Relative path inside `versions/<version>/` to invoke.
    pub rel_path: String,
    /// Fixed arguments passed directly to the process (e.g. `["--version"]`).
    #[serde(default)]
    pub args: Vec<String>,
    /// Wall-clock timeout in seconds before killing a hung healthcheck (default: 10s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// Optional substring that bounded stdout must contain (`{version}` is expanded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_stdout_contains: Option<String>,
}

/// Per-app repository descriptor (`hedge.toml`) used by `hedge-cli` to pack
/// releases and generate Homebrew Cask/Formula, Winget, Flatpak, and installer scripts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppSpec {
    pub app_id: String,
    pub display_name: String,
    pub summary: String,
    pub homepage: String,
    pub repository: String,
    pub license: String,
    pub publisher: String,
    pub bundle_id: String,
    /// Base HTTPS URL where `release.json` and `release.json.sig` are hosted per channel.
    pub feed_base_url: String,
    pub layout: PackageLayout,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_recipe: Option<BuildRecipe>,
    #[serde(default)]
    pub storefronts: StorefrontSpec,
}

/// Storefront-specific coordinates kept alongside `hedge.toml`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct StorefrontSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homebrew_token: Option<String>,
    #[serde(default = "default_true")]
    pub homebrew_auto_updates: bool,
    #[serde(default)]
    pub homebrew_zap_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flatpak_id: Option<String>,
    #[serde(default)]
    pub flatpak_finish_args: Vec<String>,
}

fn default_release_profile() -> String {
    "release".to_owned()
}

fn default_true() -> bool {
    true
}
