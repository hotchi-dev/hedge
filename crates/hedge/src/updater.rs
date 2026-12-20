use crate::error::Result;
use crate::http::{DownloadProgress, HttpClient, HttpConfig};
use hedge_core::{
    AppliedRelease, ArchiveFormat, ArtifactStrategy, BuildLimits, CleanupPolicy, CleanupReport,
    DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_UNHEALTHY_STARTS,
    DiskUsage, InstallOrigin, InstallStore, KeyRing, PackageLayout, PolicyVerdict,
    ProjectionTargets, ProvenanceEnv, Receipt, SelectedArtifact, SignatureEnvelope, StagedRelease,
    StartupOutcome, StoreConsistency, TrustedKey, UpdateCapability, UpdatePolicy, VerifiedRelease,
    Version, build_from_source, current_target_triple, detect_capability, evaluate_manifest,
    extract_tar_gz, extract_tar_gz_with_strip, extract_zip_with_strip, inspect_usage, run_cleanup,
    sha256_reader, stage_raw_binary, uninstall,
};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Complete configuration for an app's embedded [`Updater`] instance.
#[derive(Clone, Debug)]
pub struct UpdaterConfig {
    pub app_id: String,
    pub channel: String,
    pub current_version: Version,
    /// Base feed URL where `<feed_base_url>/<channel>/release.json` and `.sig` are served.
    pub feed_base_url: String,
    /// Optional local directory feed for offline / air-gapped updates and tests.
    /// When set, signed `release.json` + `.sig` and verified artifacts are read from disk
    /// without network I/O; manifest URLs never choose paths outside this directory.
    pub local_feed_dir: Option<PathBuf>,
    pub trusted_keys: Vec<TrustedKey>,
    pub install_root: PathBuf,
    pub projections: ProjectionTargets,
    pub strategy: ArtifactStrategy,
    pub target_triple: String,
    pub allow_rollback: bool,
    pub max_unhealthy_starts: u32,
    pub max_artifact_bytes: u64,
    pub build_limits: BuildLimits,
    pub cleanup_policy: CleanupPolicy,
    pub http: HttpConfig,
    pub provenance_env: ProvenanceEnv,
}

impl UpdaterConfig {
    /// Builds a strict, production-ready configuration for an application.
    pub fn new(
        app_id: impl Into<String>,
        channel: impl Into<String>,
        current_version: Version,
        feed_base_url: impl Into<String>,
        trusted_keys: Vec<TrustedKey>,
        install_root: impl Into<PathBuf>,
    ) -> Self {
        let root = install_root.into();
        let build_root = root.join("builds");
        Self {
            app_id: app_id.into(),
            channel: channel.into(),
            current_version,
            feed_base_url: feed_base_url.into(),
            local_feed_dir: None,
            trusted_keys,
            install_root: root,
            projections: ProjectionTargets::default(),
            strategy: ArtifactStrategy::PreferPrebuilt,
            target_triple: current_target_triple().to_owned(),
            allow_rollback: true,
            max_unhealthy_starts: DEFAULT_MAX_UNHEALTHY_STARTS,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            build_limits: BuildLimits {
                build_root: Some(build_root),
                ..BuildLimits::default()
            },
            cleanup_policy: CleanupPolicy::default(),
            http: HttpConfig::default(),
            provenance_env: ProvenanceEnv::live(),
        }
    }

    /// Configures an offline local directory feed while keeping all Ed25519 and SHA-256 checks.
    #[must_use]
    pub fn with_local_feed_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.local_feed_dir = Some(dir.into());
        self
    }
}

/// High-level update check outcome tailored for an embedding app's own UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckOutcome {
    /// Already on the newest signed release.
    UpToDate { version: Version, serial: u64 },
    /// A verified update can be staged and applied by `hedge`.
    UpdateAvailable(Box<VerifiedRelease>),
    /// A verified update exists, but this install is externally managed (e.g. Flatpak).
    ExternallyManagedUpdate {
        release: Box<VerifiedRelease>,
        origin: InstallOrigin,
        hint: String,
    },
}

/// Per-app decentralized updater facade embedded by desktop, CLI, or service apps.
#[derive(Debug)]
pub struct Updater {
    config: UpdaterConfig,
    keyring: KeyRing,
    store: InstallStore,
    client: HttpClient,
}

impl Updater {
    /// Validates configuration, key ring, and TLS client.
    pub fn new(config: UpdaterConfig) -> Result<Self> {
        let keyring = KeyRing::from_trusted(&config.trusted_keys)?;
        let store = InstallStore::new(&config.install_root);
        let client = HttpClient::new(&config.http)?;
        Ok(Self {
            config,
            keyring,
            store,
            client,
        })
    }

    /// Returns the underlying [`InstallStore`].
    #[must_use]
    pub fn store(&self) -> &InstallStore {
        &self.store
    }

    /// Loads the current on-disk receipt if present.
    pub fn receipt(&self) -> Result<Option<Receipt>> {
        Ok(self.store.load_receipt()?)
    }

    /// Returns the persisted channel from `receipt.json`, or falls back to `config.channel`
    /// on fresh or legacy installs.
    pub fn active_channel(&self) -> Result<String> {
        Ok(self
            .store
            .load_receipt()?
            .and_then(|r| r.current_channel)
            .unwrap_or_else(|| self.config.channel.clone()))
    }

    /// Detects whether this installation is self-managed or externally managed (e.g. Flatpak).
    pub fn capability(&self) -> Result<UpdateCapability> {
        Ok(detect_capability(
            &self.config.install_root,
            &self.config.provenance_env,
        )?)
    }

    /// 3-strike automatic rollback guard — call early on app boot.
    pub fn startup_check(&self) -> Result<StartupOutcome> {
        Ok(self.store.startup_check(self.config.max_unhealthy_starts)?)
    }

    /// Marks the active version healthy once the app has booted cleanly.
    pub fn mark_healthy(&self) -> Result<()> {
        Ok(self.store.mark_healthy()?)
    }

    /// Checks whether `receipt.json`, `current`, and managed projections are consistent.
    pub fn check_consistency(&self) -> Result<StoreConsistency> {
        Ok(self.store.check_consistency()?)
    }

    /// Repairs an interrupted activation under an exclusive store lock.
    pub fn recover(&self, layout: Option<&PackageLayout>) -> Result<AppliedRelease> {
        let _lock = self.store.try_lock()?;
        Ok(self.store.recover(layout, &self.config.projections)?)
    }

    /// Checks the configured channel feed (`config.channel`) for a same-channel update.
    /// Refuses silent cross-channel moves if `receipt.json` is currently on a different channel.
    pub fn check(&self, bearer_token: Option<&str>) -> Result<CheckOutcome> {
        self.check_channel(&self.config.channel, false, bearer_token)
    }

    /// Checks the device's currently active channel (from `receipt.json`, or `config.channel`
    /// on first install) without silently switching channels.
    pub fn check_active_channel(&self, bearer_token: Option<&str>) -> Result<CheckOutcome> {
        let active = self.active_channel()?;
        self.check_channel(&active, false, bearer_token)
    }

    /// Explicitly checks `target_channel` with two-way channel switching enabled
    /// (for example switching `stable` <-> `testing`), while strictly enforcing
    /// `target_channel`'s own monotonic serial floor and Ed25519 signature verification.
    pub fn check_channel_switch(
        &self,
        target_channel: &str,
        bearer_token: Option<&str>,
    ) -> Result<CheckOutcome> {
        self.check_channel(target_channel, true, bearer_token)
    }

    fn check_channel(
        &self,
        target_channel: &str,
        allow_channel_switch: bool,
        bearer_token: Option<&str>,
    ) -> Result<CheckOutcome> {
        validate_channel_name(target_channel)?;
        let (raw_manifest, raw_sig) = if let Some(local_dir) = &self.config.local_feed_dir {
            let manifest_path = resolve_local_metadata(local_dir, target_channel, "release.json")?;
            let sig_path = resolve_local_metadata(local_dir, target_channel, "release.json.sig")?;
            (
                read_bounded_local_file(&manifest_path, DEFAULT_MAX_MANIFEST_BYTES)?,
                read_bounded_local_file(&sig_path, 16 * 1024)?,
            )
        } else {
            let base = self.config.feed_base_url.trim_end_matches('/');
            let manifest_url = format!("{base}/{target_channel}/release.json");
            let sig_url = format!("{manifest_url}.sig");
            (
                self.client
                    .fetch_bytes(&manifest_url, DEFAULT_MAX_MANIFEST_BYTES, bearer_token)?,
                self.client.fetch_bytes(&sig_url, 16 * 1024, bearer_token)?,
            )
        };
        let sig: SignatureEnvelope =
            serde_json::from_slice(&raw_sig).map_err(hedge_core::Error::Json)?;

        let receipt = self.store.load_receipt()?;
        let serial_floor = receipt
            .as_ref()
            .map_or(0, |r| r.serial_floor_for_channel(target_channel));
        let current_channel = receipt.as_ref().map(|r| {
            r.current_channel
                .clone()
                .unwrap_or_else(|| self.config.channel.clone())
        });
        let current_version = receipt
            .as_ref()
            .and_then(|r| Version::parse(&r.current_version).ok())
            .unwrap_or_else(|| self.config.current_version.clone());

        let policy = UpdatePolicy {
            app_id: self.config.app_id.clone(),
            channel: target_channel.to_owned(),
            current_channel,
            current_version,
            serial_floor,
            target_triple: self.config.target_triple.clone(),
            strategy: self.config.strategy,
            allow_rollback: self.config.allow_rollback,
            allow_channel_switch,
            allow_loopback_http: self.config.http.allow_loopback_http,
            max_artifact_bytes: self.config.max_artifact_bytes,
        };

        let verdict = evaluate_manifest(
            &raw_manifest,
            &sig,
            &self.keyring,
            &policy,
            now_unix_seconds(),
        )?;

        match verdict {
            PolicyVerdict::UpToDate { version, serial } => {
                Ok(CheckOutcome::UpToDate { version, serial })
            }
            PolicyVerdict::UpdateAvailable(verified) => match self.capability()? {
                UpdateCapability::SelfManaged { .. } => Ok(CheckOutcome::UpdateAvailable(verified)),
                UpdateCapability::ExternallyManaged { origin, hint } => {
                    Ok(CheckOutcome::ExternallyManagedUpdate {
                        release: verified,
                        origin,
                        hint,
                    })
                }
            },
        }
    }

    /// Downloads, verifies, extracts (or compiles on-device from signed source),
    /// healthchecks, and stages a release into `versions/<version>/` without disturbing
    /// a running application. Temporary download/build trees are cleaned up automatically.
    pub fn stage<F>(
        &self,
        verified: &VerifiedRelease,
        bearer_token: Option<&str>,
        on_progress: F,
    ) -> Result<StagedRelease>
    where
        F: FnMut(DownloadProgress),
    {
        if let UpdateCapability::ExternallyManaged { origin, hint } = self.capability()? {
            return Err(hedge_core::Error::ExternallyManaged {
                manager: origin.display_name().to_owned(),
                hint,
            }
            .into());
        }

        let _lock = self.store.try_lock()?;
        ensure_manifest_fresh(verified)?;

        self.store.ensure_layout()?;
        let work_dir = tempfile::Builder::new()
            .prefix("stage-")
            .tempdir_in(self.store.staging_dir())
            .map_err(hedge_core::Error::Io)?;

        let payload_dir = work_dir.path().join("payload");
        fs::create_dir_all(&payload_dir).map_err(hedge_core::Error::Io)?;

        let artifact_sha = match &verified.selected {
            SelectedArtifact::Prebuilt { artifact, .. } => {
                let archive_file = work_dir.path().join("artifact.bin");
                self.fetch_verified_payload(
                    &verified.manifest.channel,
                    &artifact.url,
                    &archive_file,
                    artifact.size,
                    &artifact.sha256,
                    bearer_token,
                    on_progress,
                )?;
                let max_unpacked = self.config.max_artifact_bytes.saturating_mul(4);
                match artifact.format {
                    ArchiveFormat::TarGz => {
                        extract_tar_gz_with_strip(
                            &archive_file,
                            &payload_dir,
                            max_unpacked,
                            artifact.strip_components,
                        )?;
                    }
                    ArchiveFormat::Zip => {
                        extract_zip_with_strip(
                            &archive_file,
                            &payload_dir,
                            max_unpacked,
                            artifact.strip_components,
                        )?;
                    }
                    ArchiveFormat::RawBinary => {
                        let bin_name = artifact
                            .binary_name
                            .as_deref()
                            .unwrap_or(&self.config.app_id);
                        stage_raw_binary(&archive_file, &payload_dir, Path::new(bin_name))?;
                    }
                }
                artifact.sha256.clone()
            }
            SelectedArtifact::Source(src) => {
                let src_archive = work_dir.path().join("source.tar.gz");
                self.fetch_verified_payload(
                    &verified.manifest.channel,
                    &src.url,
                    &src_archive,
                    src.size,
                    &src.sha256,
                    bearer_token,
                    on_progress,
                )?;
                let src_tree = work_dir.path().join("src");
                let max_unpacked = self.config.max_artifact_bytes.saturating_mul(4);
                extract_tar_gz(&src_archive, &src_tree, max_unpacked)?;

                let _build_report = build_from_source(
                    &src_tree,
                    &src.recipe,
                    &verified.manifest.layout,
                    &verified.parsed_version.canonical(),
                    &payload_dir,
                    &self.config.build_limits,
                )?;
                src.sha256.clone()
            }
        };

        // Re-check manifest expiry in case a slow on-device build outlived the manifest window.
        ensure_manifest_fresh(verified)?;

        let staged = self.store.commit_stage(
            &payload_dir,
            &verified.manifest.app_id,
            &verified.parsed_version,
            &verified.manifest.channel,
            verified.manifest.serial,
            &artifact_sha,
            &verified.manifest.layout,
        )?;
        // `work_dir` drops here, automatically cleaning up downloaded archives and extracted source.
        drop(work_dir);
        Ok(staged)
    }

    /// Marks a staged release as pending restart (safe while a desktop app is live).
    pub fn mark_pending_apply(&self, staged: &StagedRelease) -> Result<()> {
        let _lock = self.store.try_lock()?;
        Ok(self.store.mark_pending_apply(staged)?)
    }

    /// Atomically activates a staged release, updates OS projections, and runs
    /// automatic cleanup according to `config.cleanup_policy`.
    pub fn apply(&self, staged: &StagedRelease) -> Result<(AppliedRelease, CleanupReport)> {
        let _lock = self.store.try_lock()?;
        if let StoreConsistency::Interrupted { issues } = self.store.check_consistency()? {
            return Err(hedge_core::Error::InconsistentStore(format!(
                "refusing to apply over interrupted activation (run recover first): {}",
                issues.join("; ")
            ))
            .into());
        }
        let cap = self.capability()?;
        let origin = match cap {
            UpdateCapability::SelfManaged { origin } => origin,
            UpdateCapability::ExternallyManaged { origin, hint } => {
                return Err(hedge_core::Error::ExternallyManaged {
                    manager: origin.display_name().to_owned(),
                    hint,
                }
                .into());
            }
        };
        let applied =
            self.store
                .apply(staged, origin, &self.config.projections, now_unix_seconds())?;
        let cleanup = run_cleanup(&self.store, &self.config.cleanup_policy)?;
        Ok((applied, cleanup))
    }

    /// Rolls back immediately to the previous installed version.
    pub fn rollback(&self) -> Result<AppliedRelease> {
        let _lock = self.store.try_lock()?;
        Ok(self.store.rollback()?)
    }

    /// Inspects disk usage under this app's `hedge` install root.
    pub fn disk_usage(&self) -> Result<DiskUsage> {
        Ok(inspect_usage(&self.store)?)
    }

    /// Runs garbage collection / cleanup under this app's `hedge` install root.
    pub fn cleanup(&self, policy: &CleanupPolicy) -> Result<CleanupReport> {
        let _lock = self.store.try_lock()?;
        Ok(run_cleanup(&self.store, policy)?)
    }

    /// Removes all `hedge`-managed versions, projections, and receipts without touching user data.
    pub fn uninstall(&self, dry_run: bool) -> Result<CleanupReport> {
        let _lock = self.store.try_lock()?;
        Ok(uninstall(&self.store, dry_run)?)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal helper carries channel and verified artifact constraints"
    )]
    fn fetch_verified_payload<F>(
        &self,
        channel: &str,
        url: &str,
        dest: &Path,
        expected_size: u64,
        expected_sha256: &str,
        bearer_token: Option<&str>,
        mut on_progress: F,
    ) -> Result<()>
    where
        F: FnMut(DownloadProgress),
    {
        if let Some(local_dir) = &self.config.local_feed_dir {
            let src_path = resolve_local_artifact(local_dir, channel, url)?;
            copy_verified_local_artifact(
                &src_path,
                dest,
                expected_size,
                expected_sha256,
                self.config.max_artifact_bytes,
                &mut on_progress,
            )?;
            Ok(())
        } else {
            self.client.download_verified(
                url,
                dest,
                expected_size,
                expected_sha256,
                self.config.max_artifact_bytes,
                bearer_token,
                on_progress,
            )?;
            Ok(())
        }
    }
}

fn validate_channel_name(channel: &str) -> Result<()> {
    if channel.is_empty()
        || channel == "."
        || channel == ".."
        || !channel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(hedge_core::Error::InvalidConfig(format!(
            "invalid release channel name: {channel:?}"
        ))
        .into());
    }
    Ok(())
}

fn ensure_manifest_fresh(verified: &VerifiedRelease) -> Result<()> {
    let now = now_unix_seconds();
    if verified.manifest.expires_at <= now {
        return Err(hedge_core::Error::ManifestExpired {
            expires_at: verified.manifest.expires_at,
            now,
        }
        .into());
    }
    Ok(())
}

fn resolve_local_metadata(local_dir: &Path, channel: &str, filename: &str) -> Result<PathBuf> {
    let channel_path = local_dir.join(channel).join(filename);
    if channel_path.exists() {
        return Ok(channel_path);
    }
    let root_path = local_dir.join(filename);
    if root_path.exists() {
        return Ok(root_path);
    }
    Err(hedge_core::Error::IoPath {
        path: channel_path,
        source: std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("missing {filename} in local feed {}", local_dir.display()),
        ),
    }
    .into())
}

fn resolve_local_artifact(local_dir: &Path, channel: &str, url: &str) -> Result<PathBuf> {
    let path_only = url.split('?').next().unwrap_or(url);
    let basename = path_only.rsplit('/').next().unwrap_or("");
    if basename.is_empty()
        || basename == "."
        || basename == ".."
        || basename.contains(['/', '\\', '\0'])
    {
        return Err(hedge_core::Error::InvalidUrl(url.to_owned()).into());
    }
    for candidate in [
        local_dir.join("artifacts").join(basename),
        local_dir.join(channel).join(basename),
        local_dir.join(basename),
    ] {
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            return Ok(candidate);
        }
    }
    Err(hedge_core::Error::IoPath {
        path: local_dir.join("artifacts").join(basename),
        source: std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "local artifact '{basename}' not found under {}",
                local_dir.display()
            ),
        ),
    }
    .into())
}

fn read_bounded_local_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|e| hedge_core::Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(hedge_core::Error::UnsafeArchivePath(format!(
            "local feed file must be a regular non-symlink file: {}",
            path.display()
        ))
        .into());
    }
    if meta.len() > max_bytes {
        return Err(hedge_core::Error::SizeLimitExceeded {
            actual: meta.len(),
            limit: max_bytes,
        }
        .into());
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    File::open(path)
        .map_err(|e| hedge_core::Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(hedge_core::Error::Io)?;
    if buf.len() as u64 > max_bytes {
        return Err(hedge_core::Error::SizeLimitExceeded {
            actual: buf.len() as u64,
            limit: max_bytes,
        }
        .into());
    }
    Ok(buf)
}

fn copy_verified_local_artifact<F>(
    src: &Path,
    dest: &Path,
    expected_size: u64,
    expected_sha256: &str,
    max_bytes: u64,
    on_progress: &mut F,
) -> Result<()>
where
    F: FnMut(DownloadProgress),
{
    if expected_size > max_bytes {
        return Err(hedge_core::Error::SizeLimitExceeded {
            actual: expected_size,
            limit: max_bytes,
        }
        .into());
    }
    let meta = fs::symlink_metadata(src).map_err(|e| hedge_core::Error::IoPath {
        path: src.to_path_buf(),
        source: e,
    })?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(hedge_core::Error::UnsafeArchivePath(format!(
            "local artifact must be a regular non-symlink file: {}",
            src.display()
        ))
        .into());
    }
    if meta.len() != expected_size {
        return Err(hedge_core::Error::SizeMismatch {
            expected: expected_size,
            actual: meta.len(),
        }
        .into());
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(hedge_core::Error::Io)?;
    }
    fs::copy(src, dest).map_err(hedge_core::Error::Io)?;
    let (actual_len, actual_sha) = sha256_reader(
        File::open(dest).map_err(hedge_core::Error::Io)?,
        expected_size,
    )?;
    if actual_len != expected_size {
        let _ = fs::remove_file(dest);
        return Err(hedge_core::Error::SizeMismatch {
            expected: expected_size,
            actual: actual_len,
        }
        .into());
    }
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(dest);
        return Err(hedge_core::Error::DigestMismatch {
            expected: expected_sha256.to_owned(),
            actual: actual_sha,
        }
        .into());
    }
    on_progress(DownloadProgress {
        downloaded_bytes: actual_len,
        total_bytes: Some(expected_size),
    });
    Ok(())
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hedge_core::{
        ArchiveFormat, Artifact, BinExport, BuildKind, BuildRecipe, BuiltOutput, HealthcheckSpec,
        LayoutKind, MANIFEST_SCHEMA_VERSION, PackageLayout, ReleaseManifest, SigningKeyPair,
        SourcePackage, pack_source_tar_gz, pack_tar_gz,
    };
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn end_to_end_prebuilt_check_stage_apply_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = SigningKeyPair::generate("k-2026").unwrap();

        // Build a tiny prebuilt executable script for healthcheck.
        let pkg_src = tmp.path().join("pkg-src");
        fs::create_dir_all(pkg_src.join("bin")).unwrap();
        let bin = pkg_src.join("bin/demo");
        fs::write(&bin, "#!/bin/sh\necho demo 1.1.0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let archive_path = tmp.path().join("demo-1.1.0.tar.gz");
        let stats = pack_tar_gz(&pkg_src, &archive_path, &[]).unwrap();
        let archive_bytes = fs::read(&archive_path).unwrap();

        // Start local loopback server (need URL first, so bind before signing).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            current_target_triple().to_owned(),
            Artifact {
                url: format!("{base_url}/artifacts/demo-1.1.0.tar.gz"),
                sha256: stats.sha256,
                size: stats.size,
                format: ArchiveFormat::TarGz,
                binary_name: None,
                strip_components: 0,
            },
        );
        let manifest = ReleaseManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            app_id: "demo".to_owned(),
            version: "1.1.0".to_owned(),
            serial: 2,
            channel: "stable".to_owned(),
            published_at: now_unix_seconds() - 60,
            expires_at: now_unix_seconds() + 3600,
            rollback: false,
            release_notes: Some("Release 1.1.0".to_owned()),
            artifacts,
            source: None,
            layout: PackageLayout {
                kind: LayoutKind::SingleBinary,
                bins: vec![BinExport {
                    name: "demo".to_owned(),
                    rel_path: "bin/demo".to_owned(),
                }],
                desktop: None,
                healthcheck: Some(HealthcheckSpec {
                    rel_path: "bin/demo".to_owned(),
                    args: vec!["--version".to_owned()],
                    timeout_secs: Some(5),
                    expected_stdout_contains: Some("demo {version}".to_owned()),
                }),
            },
        };
        let raw_manifest = serde_json::to_vec(&manifest).unwrap();
        let sig = kp.sign_manifest(&raw_manifest).unwrap();
        let raw_sig = serde_json::to_vec(&sig).unwrap();

        let mut routes = BTreeMap::new();
        routes.insert("/stable/release.json".to_owned(), raw_manifest);
        routes.insert("/stable/release.json.sig".to_owned(), raw_sig);
        routes.insert("/artifacts/demo-1.1.0.tar.gz".to_owned(), archive_bytes);

        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = routes.get(path).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });

        let install_root = tmp.path().join("install");
        let bin_dir = tmp.path().join("bin");
        let mut cfg = UpdaterConfig::new(
            "demo",
            "stable",
            Version::parse("1.0.0").unwrap(),
            &base_url,
            vec![kp.trusted_key()],
            &install_root,
        );
        cfg.http.allow_loopback_http = true;
        cfg.projections.bin_dir = Some(bin_dir.clone());

        let updater = Updater::new(cfg).unwrap();
        let CheckOutcome::UpdateAvailable(verified) = updater.check(None).unwrap() else {
            panic!("expected update available");
        };

        let mut progress_calls = 0usize;
        let staged = updater
            .stage(&verified, None, |_| {
                progress_calls += 1;
            })
            .unwrap();
        assert!(progress_calls >= 1);

        let (applied, _cleanup) = updater.apply(&staged).unwrap();
        assert_eq!(applied.version, "1.1.0");
        assert!(bin_dir.join("demo").exists());
        assert_eq!(
            fs::read_dir(updater.store().staging_dir()).unwrap().count(),
            0
        );
        server.join().unwrap();
    }

    #[test]
    fn end_to_end_signed_source_build_on_device_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = SigningKeyPair::generate("k-src").unwrap();

        // Create a tiny Rust crate to serve as the signed x86-tested source snapshot.
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            r#"[package]
name = "hedge-demo-app"
version = "0.2.0"
edition = "2024"
"#,
        )
        .unwrap();
        fs::write(
            repo.join("src/main.rs"),
            r#"fn main() { println!("hedge-demo-app 0.2.0"); }"#,
        )
        .unwrap();

        let src_archive = tmp.path().join("src.tar.gz");
        let stats = pack_source_tar_gz(&repo, &src_archive).unwrap();
        let src_bytes = fs::read(&src_archive).unwrap();

        // Bind server, sign manifest pointing ONLY at source (no prebuilt for host target!).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let manifest = ReleaseManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            app_id: "hedge-demo-app".to_owned(),
            version: "0.2.0".to_owned(),
            serial: 1,
            channel: "testing".to_owned(),
            published_at: now_unix_seconds() - 60,
            expires_at: now_unix_seconds() + 3600,
            rollback: false,
            release_notes: None,
            artifacts: BTreeMap::new(),
            source: Some(SourcePackage {
                url: format!("{base_url}/src/hedge-demo-app-0.2.0.tar.gz"),
                sha256: stats.sha256,
                size: stats.size,
                commit: Some("abc1234".to_owned()),
                recipe: BuildRecipe {
                    kind: BuildKind::CargoWorkspace,
                    toolchain: None,
                    profile: "dev".to_owned(),
                    locked: false,
                    offline: true,
                    no_default_features: false,
                    features: vec![],
                    packages: vec![],
                    bins: vec!["hedge-demo-app".to_owned()],
                    outputs: vec![BuiltOutput {
                        cargo_bin: "hedge-demo-app".to_owned(),
                        install_rel_path: "bin/hedge-demo-app".to_owned(),
                    }],
                },
            }),
            layout: PackageLayout {
                kind: LayoutKind::SingleBinary,
                bins: vec![BinExport {
                    name: "hedge-demo-app".to_owned(),
                    rel_path: "bin/hedge-demo-app".to_owned(),
                }],
                desktop: None,
                healthcheck: Some(HealthcheckSpec {
                    rel_path: "bin/hedge-demo-app".to_owned(),
                    args: vec![],
                    timeout_secs: Some(5),
                    expected_stdout_contains: Some("hedge-demo-app {version}".to_owned()),
                }),
            },
        };
        let raw_manifest = serde_json::to_vec(&manifest).unwrap();
        let raw_sig = serde_json::to_vec(&kp.sign_manifest(&raw_manifest).unwrap()).unwrap();

        let mut routes = BTreeMap::new();
        routes.insert("/testing/release.json".to_owned(), raw_manifest);
        routes.insert("/testing/release.json.sig".to_owned(), raw_sig);
        routes.insert("/src/hedge-demo-app-0.2.0.tar.gz".to_owned(), src_bytes);

        let srv = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = routes.get(path).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });

        let install_root = tmp.path().join("install-src");
        let mut cfg = UpdaterConfig::new(
            "hedge-demo-app",
            "testing",
            Version::parse("0.1.0").unwrap(),
            &base_url,
            vec![kp.trusted_key()],
            &install_root,
        );
        cfg.http.allow_loopback_http = true;
        cfg.build_limits.low_priority = false;
        cfg.build_limits.max_jobs = Some(2);

        let updater = Updater::new(cfg).unwrap();
        let CheckOutcome::UpdateAvailable(verified) = updater.check(None).unwrap() else {
            panic!("expected source update available");
        };
        assert!(matches!(verified.selected, SelectedArtifact::Source(_)));

        let staged = updater.stage(&verified, None, |_| {}).unwrap();
        let (applied, _cleanup) = updater.apply(&staged).unwrap();
        assert_eq!(applied.version, "0.2.0");
        assert!(
            updater
                .store()
                .current_link()
                .join("bin/hedge-demo-app")
                .is_file()
        );
        // Temporary build tree (`target/`) and staging tree MUST both be completely cleaned up!
        assert_eq!(updater.disk_usage().unwrap().builds_bytes, 0);
        assert_eq!(updater.disk_usage().unwrap().staging_bytes, 0);

        srv.join().unwrap();
    }

    #[test]
    fn offline_local_feed_unwraps_strip_components_and_blocks_rollback_replay() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = SigningKeyPair::generate("k-local").unwrap();
        let feed_dir = tmp.path().join("feed");
        fs::create_dir_all(feed_dir.join("stable")).unwrap();
        fs::create_dir_all(feed_dir.join("artifacts")).unwrap();

        let publish_release = |ver: &str, serial: u64| {
            let pkg = tmp.path().join(format!("pkg-{ver}"));
            let wrapped = pkg.join(format!("demo-{ver}-linux"));
            fs::create_dir_all(wrapped.join("bin")).unwrap();
            let bin = wrapped.join("bin/demo");
            fs::write(&bin, format!("#!/bin/sh\necho demo {ver}\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let tgz = feed_dir
                .join("artifacts")
                .join(format!("demo-{ver}.tar.gz"));
            let stats = pack_tar_gz(&pkg, &tgz, &[]).unwrap();

            let mut artifacts = BTreeMap::new();
            artifacts.insert(
                current_target_triple().to_owned(),
                Artifact {
                    url: format!("https://releases.example.com/demo/v{ver}/demo-{ver}.tar.gz"),
                    sha256: stats.sha256,
                    size: stats.size,
                    format: ArchiveFormat::TarGz,
                    binary_name: None,
                    strip_components: 1,
                },
            );
            let manifest = ReleaseManifest {
                schema: MANIFEST_SCHEMA_VERSION,
                app_id: "demo".to_owned(),
                version: ver.to_owned(),
                serial,
                channel: "stable".to_owned(),
                published_at: now_unix_seconds() - 60,
                expires_at: now_unix_seconds() + 3600,
                rollback: false,
                release_notes: None,
                artifacts,
                source: None,
                layout: PackageLayout {
                    kind: LayoutKind::SingleBinary,
                    bins: vec![BinExport {
                        name: "demo".to_owned(),
                        rel_path: "bin/demo".to_owned(),
                    }],
                    desktop: None,
                    healthcheck: Some(HealthcheckSpec {
                        rel_path: "bin/demo".to_owned(),
                        args: vec!["--version".to_owned()],
                        timeout_secs: Some(5),
                        expected_stdout_contains: Some("demo {version}".to_owned()),
                    }),
                },
            };
            let raw_manifest = serde_json::to_vec(&manifest).unwrap();
            let raw_sig = serde_json::to_vec(&kp.sign_manifest(&raw_manifest).unwrap()).unwrap();
            fs::write(feed_dir.join("stable/release.json"), raw_manifest).unwrap();
            fs::write(feed_dir.join("stable/release.json.sig"), raw_sig).unwrap();
        };

        let install_root = tmp.path().join("install");
        let bin_dir = tmp.path().join("bin");
        let mut cfg = UpdaterConfig::new(
            "demo",
            "stable",
            Version::parse("0.1.0").unwrap(),
            "https://releases.example.com/demo",
            vec![kp.trusted_key()],
            &install_root,
        )
        .with_local_feed_dir(&feed_dir);
        cfg.projections.bin_dir = Some(bin_dir.clone());
        let updater = Updater::new(cfg).unwrap();

        // 1. Deploy v1.0.0 (serial 1) from offline local directory feed with strip_components=1.
        publish_release("1.0.0", 1);
        let CheckOutcome::UpdateAvailable(v1) = updater.check(None).unwrap() else {
            panic!("expected v1.0.0 update");
        };
        let s1 = updater.stage(&v1, None, |_| {}).unwrap();
        let (a1, _) = updater.apply(&s1).unwrap();
        assert_eq!(a1.version, "1.0.0");
        assert!(bin_dir.join("demo").exists());
        updater.mark_healthy().unwrap();

        // 2. Deploy v2.0.0 (serial 2), then fail 3 boots -> automatic rollback to v1.0.0.
        publish_release("2.0.0", 2);
        let CheckOutcome::UpdateAvailable(v2) = updater.check(None).unwrap() else {
            panic!("expected v2.0.0 update");
        };
        let s2 = updater.stage(&v2, None, |_| {}).unwrap();
        updater.apply(&s2).unwrap();
        assert!(matches!(
            updater.startup_check().unwrap(),
            StartupOutcome::Probation { attempt: 1, .. }
        ));
        assert!(matches!(
            updater.startup_check().unwrap(),
            StartupOutcome::Probation { attempt: 2, .. }
        ));
        assert_eq!(
            updater.startup_check().unwrap(),
            StartupOutcome::RolledBack {
                from_version: "2.0.0".to_owned(),
                to_version: "1.0.0".to_owned(),
            }
        );

        // 3. Re-checking the same serial-2 feed MUST be rejected as StaleSerial (no replay!).
        let err = updater.check(None).unwrap_err();
        assert!(matches!(
            err,
            crate::Error::Core(hedge_core::Error::StaleSerial {
                serial: 2,
                floor: 2
            })
        ));
    }

    #[test]
    fn two_way_channel_switching_stable_testing_stable_enforces_per_channel_floors() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = SigningKeyPair::generate("k-ch").unwrap();
        let feed_dir = tmp.path().join("feed");
        fs::create_dir_all(feed_dir.join("stable")).unwrap();
        fs::create_dir_all(feed_dir.join("testing")).unwrap();
        fs::create_dir_all(feed_dir.join("artifacts")).unwrap();

        let publish = |channel: &str, ver: &str, serial: u64| {
            let pkg = tmp.path().join(format!("pkg-{channel}-{ver}-{serial}"));
            fs::create_dir_all(pkg.join("bin")).unwrap();
            let bin = pkg.join("bin/demo");
            fs::write(&bin, format!("#!/bin/sh\necho demo {ver} {channel}\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let tgz = feed_dir
                .join(channel)
                .join(format!("demo-{ver}-{channel}.tar.gz"));
            let stats = pack_tar_gz(&pkg, &tgz, &[]).unwrap();

            let mut artifacts = BTreeMap::new();
            artifacts.insert(
                current_target_triple().to_owned(),
                Artifact {
                    url: format!(
                        "https://releases.example.com/demo/{channel}/demo-{ver}-{channel}.tar.gz"
                    ),
                    sha256: stats.sha256,
                    size: stats.size,
                    format: ArchiveFormat::TarGz,
                    binary_name: None,
                    strip_components: 0,
                },
            );
            let manifest = ReleaseManifest {
                schema: MANIFEST_SCHEMA_VERSION,
                app_id: "demo".to_owned(),
                version: ver.to_owned(),
                serial,
                channel: channel.to_owned(),
                published_at: now_unix_seconds() - 60,
                expires_at: now_unix_seconds() + 3600,
                rollback: false,
                release_notes: None,
                artifacts,
                source: None,
                layout: PackageLayout {
                    kind: LayoutKind::SingleBinary,
                    bins: vec![BinExport {
                        name: "demo".to_owned(),
                        rel_path: "bin/demo".to_owned(),
                    }],
                    desktop: None,
                    healthcheck: Some(HealthcheckSpec {
                        rel_path: "bin/demo".to_owned(),
                        args: vec!["--version".to_owned()],
                        timeout_secs: Some(5),
                        expected_stdout_contains: Some("demo {version}".to_owned()),
                    }),
                },
            };
            let raw_manifest = serde_json::to_vec(&manifest).unwrap();
            let raw_sig = serde_json::to_vec(&kp.sign_manifest(&raw_manifest).unwrap()).unwrap();
            fs::write(feed_dir.join(channel).join("release.json"), raw_manifest).unwrap();
            fs::write(feed_dir.join(channel).join("release.json.sig"), raw_sig).unwrap();
        };

        let install_root = tmp.path().join("install");
        let bin_dir = tmp.path().join("bin");
        let mut cfg = UpdaterConfig::new(
            "demo",
            "stable",
            Version::parse("0.0.0").unwrap(),
            "https://releases.example.com/demo",
            vec![kp.trusted_key()],
            &install_root,
        )
        .with_local_feed_dir(&feed_dir);
        cfg.projections.bin_dir = Some(bin_dir.clone());
        let updater = Updater::new(cfg).unwrap();

        // 1. Install stable 1.0.0 (serial 1), then upgrade to stable 1.1.0 (serial 2).
        publish("stable", "1.0.0", 1);
        let CheckOutcome::UpdateAvailable(v1) = updater.check(None).unwrap() else {
            panic!("expected stable 1.0.0");
        };
        let s1 = updater.stage(&v1, None, |_| {}).unwrap();
        updater.apply(&s1).unwrap();
        updater.mark_healthy().unwrap();

        publish("stable", "1.1.0", 2);
        let CheckOutcome::UpdateAvailable(v2) = updater.check(None).unwrap() else {
            panic!("expected stable 1.1.0");
        };
        let s2 = updater.stage(&v2, None, |_| {}).unwrap();
        updater.apply(&s2).unwrap();
        updater.mark_healthy().unwrap();
        assert_eq!(updater.active_channel().unwrap(), "stable");

        // 2. Publish testing 1.2.0-build.1 (serial 10) and switch to testing explicitly.
        // Path traversal channel names MUST be rejected.
        assert!(updater.check_channel_switch("../testing", None).is_err());

        publish("testing", "1.2.0-build.1", 10);
        let CheckOutcome::UpdateAvailable(vt) =
            updater.check_channel_switch("testing", None).unwrap()
        else {
            panic!("expected testing switch");
        };
        assert!(vt.is_channel_switch);
        // Local feed artifact sits inside feed/testing/, proving stage() uses manifest.channel.
        let st = updater.stage(&vt, None, |_| {}).unwrap();
        let (at, _) = updater.apply(&st).unwrap();
        assert_eq!(at.version, "1.2.0-build.1");
        assert_eq!(at.channel, "testing");
        assert_eq!(at.previous_channel.as_deref(), Some("stable"));
        updater.mark_healthy().unwrap();
        assert_eq!(updater.active_channel().unwrap(), "testing");

        // 3. While on testing, background check() against default stable MUST refuse silent switch,
        // while check_active_channel() checks testing cleanly and sees UpToDate!
        assert!(matches!(
            updater.check(None),
            Err(crate::Error::Core(
                hedge_core::Error::ChannelSwitchRequired { current, target }
            )) if current == "testing" && target == "stable"
        ));
        assert!(matches!(
            updater.check_active_channel(None).unwrap(),
            CheckOutcome::UpToDate { serial: 10, .. }
        ));

        // 4. Switching back to an OLDER stable release (serial 1 < stable floor 2) MUST FAIL!
        publish("stable", "1.0.0", 1);
        assert!(matches!(
            updater.check_channel_switch("stable", None),
            Err(crate::Error::Core(hedge_core::Error::StaleSerial {
                serial: 1,
                floor: 2
            }))
        ));

        // 5. Switching back to current live stable (1.1.0, serial 2 == stable floor 2) SUCCEEDS!
        publish("stable", "1.1.0", 2);
        let CheckOutcome::UpdateAvailable(vs_back) =
            updater.check_channel_switch("stable", None).unwrap()
        else {
            panic!("expected switch back to stable 1.1.0");
        };
        assert!(vs_back.is_channel_switch);
        let s_back = updater.stage(&vs_back, None, |_| {}).unwrap();
        let (a_back, _) = updater.apply(&s_back).unwrap();
        assert_eq!(a_back.version, "1.1.0");
        assert_eq!(a_back.channel, "stable");
        assert_eq!(a_back.previous_channel.as_deref(), Some("testing"));
        assert_eq!(updater.active_channel().unwrap(), "stable");

        let receipt = updater.receipt().unwrap().unwrap();
        assert_eq!(receipt.serial_floor_for_channel("stable"), 2);
        assert_eq!(receipt.serial_floor_for_channel("testing"), 10);
    }
}
