use crate::archive::sanitize_rel_path;
use crate::error::{Error, Result};
use crate::manifest::{DesktopProjection, HealthcheckSpec, PackageLayout};
use crate::provenance::InstallOrigin;
use crate::version::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Default number of unhealthy startups before rolling back automatically.
pub const DEFAULT_MAX_UNHEALTHY_STARTS: u32 = 3;

/// Default wall-clock timeout for pre-swap healthcheck probes.
pub const DEFAULT_HEALTHCHECK_TIMEOUT_SECS: u64 = 10;

const MAX_HEALTHCHECK_OUTPUT_BYTES: u64 = 64 * 1024;

/// Receipt persisted atomically at `<install_root>/receipt.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub schema: u32,
    pub app_id: String,
    pub current_version: String,
    pub current_serial: u64,
    pub current_sha256: String,
    /// Release channel that `current_version` was installed from (e.g. `"stable"` or `"testing"`).
    /// `None` only for legacy v0.1/v0.2 receipts written before channel tracking existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_serial: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
    /// Release channel that `previous_version` was installed from (restored on rollback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_channel: Option<String>,
    /// Monotonic highest release serial ever activated in this store across all channels.
    /// Preserved across rollbacks so legacy readers and channel-less receipts stay fail-closed.
    #[serde(default)]
    pub high_water_serial: u64,
    /// Monotonic highest release serial ever activated per channel (`channel -> serial`).
    /// Preserved across rollbacks and two-way channel switches (`stable` <-> `testing`)
    /// so older releases on any channel can never be replayed.
    #[serde(default)]
    pub channel_high_water_serials: BTreeMap<String, u64>,
    pub origin: InstallOrigin,
    pub healthy: bool,
    pub unhealthy_starts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_apply: Option<PendingApply>,
    #[serde(default)]
    pub managed_projections: ManagedProjections,
    pub installed_at: i64,
}

impl Receipt {
    /// Returns the monotonic serial floor across the store, remaining safe even for
    /// older receipts written before `high_water_serial` existed.
    #[must_use]
    pub fn effective_serial_floor(&self) -> u64 {
        let per_channel_max = self
            .channel_high_water_serials
            .values()
            .copied()
            .max()
            .unwrap_or(0);
        self.high_water_serial
            .max(per_channel_max)
            .max(self.current_serial)
            .max(self.previous_serial.unwrap_or(0))
    }

    /// Returns the monotonic serial floor for a specific release channel.
    ///
    /// - For channels already recorded in `channel_high_water_serials`, returns that
    ///   channel's monotonic high-water serial (never polluted by higher serials from
    ///   another channel such as `testing`).
    /// - For legacy v0.1/v0.2 receipts with no channel metadata, fails closed with
    ///   [`Receipt::effective_serial_floor`] so upgrading never weakens anti-replay.
    /// - For a brand-new unseen channel on a channel-aware receipt, returns `0`.
    #[must_use]
    pub fn serial_floor_for_channel(&self, channel: &str) -> u64 {
        if let Some(&channel_floor) = self.channel_high_water_serials.get(channel) {
            if self.current_channel.as_deref() == Some(channel) {
                channel_floor.max(self.current_serial)
            } else {
                channel_floor
            }
        } else if self.current_channel.is_none() && self.channel_high_water_serials.is_empty() {
            self.effective_serial_floor()
        } else if self.current_channel.as_deref() == Some(channel) {
            self.current_serial
        } else {
            0
        }
    }
}

/// Exclusive advisory lock on `<install_root>/.hedge.lock`.
/// Released automatically when dropped.
#[derive(Debug)]
pub struct StoreLock {
    _file: fs::File,
}

/// Result of checking whether `receipt.json`, `current`, and managed projections agree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreConsistency {
    /// No `receipt.json` or active pointer exists yet.
    Uninitialized,
    /// `receipt.json`, `versions/<current>`, `current` pointer, and projections agree.
    Clean,
    /// An interrupted activation or external drift left store state out of sync.
    Interrupted { issues: Vec<String> },
}

/// Record of a verified version staged on disk waiting for restart/apply.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingApply {
    pub version: String,
    pub serial: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
    pub staged_dir: PathBuf,
}

/// External paths (PATH shims, `.desktop` file, macOS `.app` mirror) created by `hedge`.
///
/// Only files recorded here are updated or removed on upgrade/uninstall so
/// unmanaged user binaries or shortcuts are never clobbered.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManagedProjections {
    #[serde(default)]
    pub bin_links: BTreeMap<String, PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_app_link: Option<PathBuf>,
}

/// Optional target directories for OS integration projections.
#[derive(Clone, Debug, Default)]
pub struct ProjectionTargets {
    /// User bin directory (e.g. `~/.local/bin`) for CLI symlinks/shims.
    pub bin_dir: Option<PathBuf>,
    /// Linux XDG desktop applications directory (e.g. `~/.local/share/applications`).
    pub applications_dir: Option<PathBuf>,
    /// macOS Applications directory (e.g. `~/Applications` or `/Applications`).
    pub macos_apps_dir: Option<PathBuf>,
}

/// Verified version directory staged inside `<install_root>/versions/<version>/`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedRelease {
    pub app_id: String,
    pub version: String,
    pub channel: String,
    pub serial: u64,
    pub sha256: String,
    pub version_dir: PathBuf,
    pub layout: PackageLayout,
}

/// Result returned when an update is activated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedRelease {
    pub version: String,
    pub channel: String,
    pub previous_version: Option<String>,
    pub previous_channel: Option<String>,
    pub active_dir: PathBuf,
    pub projections: ManagedProjections,
}

/// Result of calling [`InstallStore::startup_check`] during application boot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StartupOutcome {
    /// Current version is healthy or has no rollback state pending.
    Healthy,
    /// Boot count incremented while waiting for [`InstallStore::mark_healthy`].
    Probation { attempt: u32, max_attempts: u32 },
    /// Exceeded `max_unhealthy_starts`; rolled back automatically to `to_version`.
    RolledBack {
        from_version: String,
        to_version: String,
    },
}

/// Manages versioned installs, staging, atomic activation, projections, and receipts
/// inside a single app's dedicated install root.
#[derive(Clone, Debug)]
pub struct InstallStore {
    root: PathBuf,
}

impl InstallStore {
    /// Creates a store handle rooted at `root` (does not mutate disk until needed).
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn versions_dir(&self) -> PathBuf {
        self.root.join("versions")
    }

    #[must_use]
    pub fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    #[must_use]
    pub fn builds_dir(&self) -> PathBuf {
        self.root.join("builds")
    }

    #[must_use]
    pub fn current_link(&self) -> PathBuf {
        self.root.join("current")
    }

    #[must_use]
    pub fn receipt_path(&self) -> PathBuf {
        self.root.join("receipt.json")
    }

    #[must_use]
    pub fn lock_path(&self) -> PathBuf {
        self.root.join(".hedge.lock")
    }

    /// Acquires a non-blocking exclusive advisory lock for this install store.
    pub fn try_lock(&self) -> Result<StoreLock> {
        ensure_private_dir(&self.root)?;
        let lock_path = self.lock_path();
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| Error::io_path(&lock_path, e))?;
        match file.try_lock() {
            Ok(()) => Ok(StoreLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(Error::StoreLocked(lock_path)),
            Err(fs::TryLockError::Error(e)) => Err(Error::io_path(&lock_path, e)),
        }
    }

    /// Ensures the base directory structure exists (mode `0700` on Unix).
    pub fn ensure_layout(&self) -> Result<()> {
        for dir in [
            self.root.as_path(),
            &self.versions_dir(),
            &self.staging_dir(),
            &self.builds_dir(),
        ] {
            ensure_private_dir(dir)?;
        }
        Ok(())
    }

    /// Loads `receipt.json` if present.
    pub fn load_receipt(&self) -> Result<Option<Receipt>> {
        let path = self.receipt_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path).map_err(|e| Error::io_path(&path, e))?;
        let receipt: Receipt = serde_json::from_slice(&raw)?;
        Ok(Some(receipt))
    }

    /// Saves `receipt.json` atomically with `sync_all`.
    pub fn save_receipt(&self, receipt: &Receipt) -> Result<()> {
        fs::create_dir_all(&self.root).map_err(|e| Error::io_path(&self.root, e))?;
        let bytes = serde_json::to_vec_pretty(receipt)?;
        let path = self.receipt_path();
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root)
            .map_err(|e| Error::io_path(&self.root, e))?;
        tmp.write_all(&bytes)
            .map_err(|e| Error::io_path(tmp.path(), e))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| Error::io_path(tmp.path(), e))?;
        tmp.persist(&path)
            .map_err(|e| Error::io_path(&path, e.error))?;
        Ok(())
    }

    /// Promotes a verified temporary stage directory into immutable `versions/<version>/`,
    /// running the declared healthcheck first (if any).
    #[allow(
        clippy::too_many_arguments,
        reason = "staging records complete verified release metadata atomically"
    )]
    pub fn commit_stage(
        &self,
        temp_stage_dir: &Path,
        app_id: &str,
        version: &Version,
        channel: &str,
        serial: u64,
        sha256: &str,
        layout: &PackageLayout,
    ) -> Result<StagedRelease> {
        if channel.is_empty() {
            return Err(Error::InvalidConfig(
                "release channel must not be empty".to_owned(),
            ));
        }
        self.ensure_layout()?;

        if let Some(hc) = &layout.healthcheck {
            run_healthcheck(temp_stage_dir, hc, &version.canonical())?;
        }

        let canonical = version.canonical();
        let target_dir = self.versions_dir().join(&canonical);
        if target_dir.exists() {
            if let Some(receipt) = self.load_receipt()?
                && receipt.current_version == canonical
            {
                return Err(Error::InvalidConfig(format!(
                    "refusing to overwrite active version directory {canonical}"
                )));
            }
            fs::remove_dir_all(&target_dir).map_err(|e| Error::io_path(&target_dir, e))?;
        }
        move_dir(temp_stage_dir, &target_dir)?;

        Ok(StagedRelease {
            app_id: app_id.to_owned(),
            version: canonical,
            channel: channel.to_owned(),
            serial,
            sha256: sha256.to_owned(),
            version_dir: target_dir,
            layout: layout.clone(),
        })
    }

    /// Records a staged release in `receipt.json` as pending activation on next restart
    /// (safe while a desktop GUI app is live).
    pub fn mark_pending_apply(&self, staged: &StagedRelease) -> Result<()> {
        if let Some(mut receipt) = self.load_receipt()? {
            receipt.pending_apply = Some(PendingApply {
                version: staged.version.clone(),
                serial: staged.serial,
                sha256: staged.sha256.clone(),
                channel: staged.channel.clone(),
                staged_dir: staged.version_dir.clone(),
            });
            self.save_receipt(&receipt)?;
        }
        Ok(())
    }

    /// Atomically activates a [`StagedRelease`], refreshes managed OS projections,
    /// and writes the updated `receipt.json` (in probation until `mark_healthy`).
    pub fn apply(
        &self,
        staged: &StagedRelease,
        origin: InstallOrigin,
        projections: &ProjectionTargets,
        now_unix: i64,
    ) -> Result<AppliedRelease> {
        self.ensure_layout()?;
        if !staged.version_dir.is_dir() {
            return Err(Error::InvalidConfig(format!(
                "staged version directory missing: {}",
                staged.version_dir.display()
            )));
        }

        let prev_receipt = self.load_receipt()?;
        let (previous_version, previous_serial, previous_sha256, previous_channel) =
            match &prev_receipt {
                Some(r) if r.current_version != staged.version => (
                    Some(r.current_version.clone()),
                    Some(r.current_serial),
                    Some(r.current_sha256.clone()),
                    r.current_channel.clone(),
                ),
                Some(r) => (
                    r.previous_version.clone(),
                    r.previous_serial,
                    r.previous_sha256.clone(),
                    r.previous_channel.clone(),
                ),
                None => (None, None, None, None),
            };

        // Atomically flip `current` pointer.
        switch_current_pointer(&self.root, &self.current_link(), &staged.version_dir)?;

        // Update OS projections (PATH shims, .desktop file, macOS .app link).
        let old_projections = prev_receipt
            .as_ref()
            .map(|r| r.managed_projections.clone())
            .unwrap_or_default();
        let managed_projections = sync_projections(
            &self.current_link(),
            &staged.app_id,
            &staged.layout,
            projections,
            &old_projections,
        )?;

        let high_water_serial = prev_receipt
            .as_ref()
            .map_or(0, Receipt::effective_serial_floor)
            .max(staged.serial);

        let mut channel_high_water_serials = prev_receipt
            .as_ref()
            .map(|r| r.channel_high_water_serials.clone())
            .unwrap_or_default();
        if let Some(prev) = &prev_receipt
            && let Some(prev_ch) = &prev.current_channel
        {
            let entry = channel_high_water_serials
                .entry(prev_ch.clone())
                .or_insert(0);
            *entry = (*entry).max(prev.current_serial);
        }
        let target_entry = channel_high_water_serials
            .entry(staged.channel.clone())
            .or_insert(0);
        *target_entry = (*target_entry).max(staged.serial);

        let receipt = Receipt {
            schema: 1,
            app_id: staged.app_id.clone(),
            current_version: staged.version.clone(),
            current_serial: staged.serial,
            current_sha256: staged.sha256.clone(),
            current_channel: Some(staged.channel.clone()),
            previous_version: previous_version.clone(),
            previous_serial,
            previous_sha256,
            previous_channel: previous_channel.clone(),
            high_water_serial,
            channel_high_water_serials,
            origin,
            healthy: previous_version.is_none(),
            unhealthy_starts: 0,
            pending_apply: None,
            managed_projections: managed_projections.clone(),
            installed_at: now_unix,
        };
        self.save_receipt(&receipt)?;

        Ok(AppliedRelease {
            version: staged.version.clone(),
            channel: staged.channel.clone(),
            previous_version,
            previous_channel,
            active_dir: self.current_link(),
            projections: managed_projections,
        })
    }

    /// 3-strike startup rollback guard. Call early during application startup.
    pub fn startup_check(&self, max_unhealthy_starts: u32) -> Result<StartupOutcome> {
        let Some(mut receipt) = self.load_receipt()? else {
            return Ok(StartupOutcome::Healthy);
        };
        if receipt.healthy {
            return Ok(StartupOutcome::Healthy);
        }
        let Some(prev_ver) = receipt.previous_version.clone() else {
            return Ok(StartupOutcome::Healthy);
        };
        let prev_dir = self.versions_dir().join(&prev_ver);
        if !prev_dir.is_dir() {
            return Ok(StartupOutcome::Healthy);
        }

        let max_attempts = max_unhealthy_starts.max(1);
        receipt.unhealthy_starts = receipt.unhealthy_starts.saturating_add(1);
        if receipt.unhealthy_starts >= max_attempts {
            let failed_version = receipt.current_version.clone();
            let high_water = receipt.effective_serial_floor();
            if let Some(failed_ch) = &receipt.current_channel {
                let entry = receipt
                    .channel_high_water_serials
                    .entry(failed_ch.clone())
                    .or_insert(0);
                *entry = (*entry).max(receipt.current_serial);
            }
            switch_current_pointer(&self.root, &self.current_link(), &prev_dir)?;
            receipt.current_version = prev_ver.clone();
            receipt.current_serial = receipt.previous_serial.unwrap_or(0);
            receipt.current_sha256 = receipt.previous_sha256.clone().unwrap_or_default();
            receipt.current_channel = receipt.previous_channel.clone();
            receipt.previous_version = None;
            receipt.previous_serial = None;
            receipt.previous_sha256 = None;
            receipt.previous_channel = None;
            receipt.high_water_serial = high_water;
            receipt.healthy = true;
            receipt.unhealthy_starts = 0;
            self.save_receipt(&receipt)?;
            return Ok(StartupOutcome::RolledBack {
                from_version: failed_version,
                to_version: prev_ver,
            });
        }

        self.save_receipt(&receipt)?;
        Ok(StartupOutcome::Probation {
            attempt: receipt.unhealthy_starts,
            max_attempts,
        })
    }

    /// Marks the currently active version healthy, disabling automatic rollback.
    pub fn mark_healthy(&self) -> Result<()> {
        if let Some(mut receipt) = self.load_receipt()?
            && (!receipt.healthy || receipt.unhealthy_starts > 0)
        {
            receipt.healthy = true;
            receipt.unhealthy_starts = 0;
            self.save_receipt(&receipt)?;
        }
        Ok(())
    }

    /// Rolls back immediately to the recorded previous version if present on disk.
    pub fn rollback(&self) -> Result<AppliedRelease> {
        let mut receipt = self.load_receipt()?.ok_or(Error::NoRollbackAvailable)?;
        let prev_ver = receipt
            .previous_version
            .clone()
            .ok_or(Error::NoRollbackAvailable)?;
        let prev_dir = self.versions_dir().join(&prev_ver);
        if !prev_dir.is_dir() {
            return Err(Error::NoRollbackAvailable);
        }

        let rolled_from = receipt.current_version.clone();
        let rolled_from_serial = receipt.current_serial;
        let rolled_from_sha256 = receipt.current_sha256.clone();
        let rolled_from_channel = receipt.current_channel.clone();
        let high_water = receipt.effective_serial_floor();
        if let Some(ch) = &rolled_from_channel {
            let entry = receipt
                .channel_high_water_serials
                .entry(ch.clone())
                .or_insert(0);
            *entry = (*entry).max(rolled_from_serial);
        }
        let restored_channel = receipt.previous_channel.clone();
        switch_current_pointer(&self.root, &self.current_link(), &prev_dir)?;
        receipt.current_version = prev_ver.clone();
        receipt.current_serial = receipt.previous_serial.unwrap_or(0);
        receipt.current_sha256 = receipt.previous_sha256.clone().unwrap_or_default();
        receipt.current_channel = restored_channel.clone();
        receipt.previous_version = Some(rolled_from.clone());
        receipt.previous_serial = Some(rolled_from_serial);
        receipt.previous_sha256 = Some(rolled_from_sha256);
        receipt.previous_channel = rolled_from_channel.clone();
        receipt.high_water_serial = high_water;
        receipt.healthy = true;
        receipt.unhealthy_starts = 0;
        self.save_receipt(&receipt)?;

        Ok(AppliedRelease {
            version: prev_ver,
            channel: restored_channel.unwrap_or_default(),
            previous_version: Some(rolled_from),
            previous_channel: rolled_from_channel,
            active_dir: self.current_link(),
            projections: receipt.managed_projections,
        })
    }

    /// Checks whether `receipt.json`, `versions/<current>`, `current`, and managed
    /// projections are consistent or left mid-activation after a crash.
    pub fn check_consistency(&self) -> Result<StoreConsistency> {
        let current_link = self.current_link();
        let Some(receipt) = self.load_receipt()? else {
            if fs::symlink_metadata(&current_link).is_ok() {
                return Ok(StoreConsistency::Interrupted {
                    issues: vec!["current pointer exists without receipt.json".to_owned()],
                });
            }
            return Ok(StoreConsistency::Uninitialized);
        };

        let mut issues = Vec::new();
        let expected_dir = self.versions_dir().join(&receipt.current_version);
        if !expected_dir.is_dir() {
            issues.push(format!(
                "active version directory missing: {}",
                expected_dir.display()
            ));
        }

        #[cfg(unix)]
        match fs::read_link(&current_link) {
            Ok(target) => {
                if target != expected_dir {
                    issues.push(format!(
                        "current link points to {} instead of {}",
                        target.display(),
                        expected_dir.display()
                    ));
                }
            }
            Err(_) => {
                issues.push(format!(
                    "current pointer missing or not a symlink: {}",
                    current_link.display()
                ));
            }
        }

        #[cfg(not(unix))]
        if !current_link.is_dir() {
            issues.push(format!(
                "current directory missing: {}",
                current_link.display()
            ));
        }

        for (name, path) in &receipt.managed_projections.bin_links {
            match fs::symlink_metadata(path) {
                Ok(_) =>
                {
                    #[cfg(unix)]
                    if !is_symlink_into(path, &current_link) {
                        issues.push(format!(
                            "managed bin link '{name}' at {} does not point into {}",
                            path.display(),
                            current_link.display()
                        ));
                    }
                }
                Err(_) => {
                    issues.push(format!(
                        "managed bin link '{name}' missing at {}",
                        path.display()
                    ));
                }
            }
        }

        if let Some(desktop) = &receipt.managed_projections.desktop_file
            && !desktop.is_file()
        {
            issues.push(format!(
                "managed desktop file missing at {}",
                desktop.display()
            ));
        }

        if let Some(app_link) = &receipt.managed_projections.macos_app_link {
            match fs::symlink_metadata(app_link) {
                Ok(_) =>
                {
                    #[cfg(unix)]
                    if !is_symlink_into(app_link, &current_link) {
                        issues.push(format!(
                            "managed macOS app link at {} does not point into {}",
                            app_link.display(),
                            current_link.display()
                        ));
                    }
                }
                Err(_) => {
                    issues.push(format!(
                        "managed macOS app link missing at {}",
                        app_link.display()
                    ));
                }
            }
        }

        if issues.is_empty() {
            Ok(StoreConsistency::Clean)
        } else {
            Ok(StoreConsistency::Interrupted { issues })
        }
    }

    /// Repairs an interrupted activation by re-pointing `current` at `versions/<current_version>`,
    /// cleaning up stale temporary link files, and optionally re-syncing OS projections.
    pub fn recover(
        &self,
        layout: Option<&PackageLayout>,
        targets: &ProjectionTargets,
    ) -> Result<AppliedRelease> {
        let mut receipt = self.load_receipt()?.ok_or_else(|| {
            Error::InconsistentStore("no receipt.json available to recover from".to_owned())
        })?;
        let target_dir = self.versions_dir().join(&receipt.current_version);
        if !target_dir.is_dir() {
            return Err(Error::InconsistentStore(format!(
                "cannot recover: active version directory missing at {}",
                target_dir.display()
            )));
        }

        if let Some(l) = layout
            && let Some(hc) = &l.healthcheck
        {
            run_healthcheck(&target_dir, hc, &receipt.current_version)?;
        }

        switch_current_pointer(&self.root, &self.current_link(), &target_dir)?;
        cleanup_stale_temp_links(&self.root);

        if let Some(l) = layout {
            receipt.managed_projections = sync_projections(
                &self.current_link(),
                &receipt.app_id,
                l,
                targets,
                &receipt.managed_projections,
            )?;
        }
        receipt.high_water_serial = receipt.effective_serial_floor();
        self.save_receipt(&receipt)?;

        Ok(AppliedRelease {
            version: receipt.current_version,
            channel: receipt.current_channel.unwrap_or_default(),
            previous_version: receipt.previous_version,
            previous_channel: receipt.previous_channel,
            active_dir: self.current_link(),
            projections: receipt.managed_projections,
        })
    }
}

/// Runs the fixed-argv pre-swap healthcheck inside a staged version directory with
/// cleared environment, bounded output capture, and a hard wall-clock timeout.
pub fn run_healthcheck(stage_dir: &Path, spec: &HealthcheckSpec, version: &str) -> Result<()> {
    let clean_rel = sanitize_rel_path(Path::new(&spec.rel_path))?;
    let exe = stage_dir.join(&clean_rel);
    if !exe.is_file() {
        return Err(Error::HealthcheckFailed {
            version: version.to_owned(),
            detail: format!("executable missing: {}", exe.display()),
        });
    }

    let mut child = Command::new(&exe)
        .args(&spec.args)
        .env_clear()
        .current_dir(stage_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::HealthcheckFailed {
            version: version.to_owned(),
            detail: format!("failed to spawn {}: {e}", exe.display()),
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe
                .take(MAX_HEALTHCHECK_OUTPUT_BYTES)
                .read_to_end(&mut buf);
        }
        buf
    });
    let stderr_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe
                .take(MAX_HEALTHCHECK_OUTPUT_BYTES)
                .read_to_end(&mut buf);
        }
        buf
    });

    let timeout_secs = spec
        .timeout_secs
        .unwrap_or(DEFAULT_HEALTHCHECK_TIMEOUT_SECS)
        .max(1);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::HealthcheckFailed {
                        version: version.to_owned(),
                        detail: format!("timed out after {timeout_secs}s"),
                    });
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::HealthcheckFailed {
                    version: version.to_owned(),
                    detail: format!("failed waiting on healthcheck: {e}"),
                });
            }
        }
    };

    let stdout_bytes = stdout_reader.join().unwrap_or_default();
    let stderr_bytes = stderr_reader.join().unwrap_or_default();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(Error::HealthcheckFailed {
            version: version.to_owned(),
            detail: format!("exited {status}: {}", stderr.trim()),
        });
    }

    if let Some(pattern) = &spec.expected_stdout_contains {
        let expected = pattern.replace("{version}", version);
        let stdout = String::from_utf8_lossy(&stdout_bytes);
        if !stdout.contains(&expected) {
            return Err(Error::HealthcheckFailed {
                version: version.to_owned(),
                detail: format!(
                    "stdout {:?} did not contain expected substring {:?}",
                    stdout.trim(),
                    expected
                ),
            });
        }
    }

    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| Error::io_path(dir, e))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| Error::io_path(dir, e))
    }
}

fn cleanup_stale_temp_links(root: &Path) {
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".hedge-link-")
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Removes managed projections recorded in `projections` without touching unmanaged files.
pub fn remove_managed_projections(projections: &ManagedProjections) -> Result<usize> {
    let mut removed = 0usize;
    for path in projections.bin_links.values() {
        if remove_link_or_file(path)? {
            removed += 1;
        }
    }
    if let Some(desktop) = &projections.desktop_file
        && remove_link_or_file(desktop)?
    {
        removed += 1;
    }
    if let Some(app_link) = &projections.macos_app_link
        && remove_link_or_file(app_link)?
    {
        removed += 1;
    }
    Ok(removed)
}

fn sync_projections(
    current_link: &Path,
    app_id: &str,
    layout: &PackageLayout,
    targets: &ProjectionTargets,
    previous: &ManagedProjections,
) -> Result<ManagedProjections> {
    let mut next = ManagedProjections::default();

    if let Some(bin_dir) = &targets.bin_dir {
        fs::create_dir_all(bin_dir).map_err(|e| Error::io_path(bin_dir, e))?;
        for bin in &layout.bins {
            let clean_name = sanitize_rel_path(Path::new(&bin.name))?;
            let clean_rel = sanitize_rel_path(Path::new(&bin.rel_path))?;
            let link_path = bin_dir.join(&clean_name);
            let target_path = current_link.join(&clean_rel);

            // Refuse to overwrite an unmanaged file not previously recorded by hedge.
            if link_path.symlink_metadata().is_ok()
                && previous.bin_links.get(&bin.name) != Some(&link_path)
                && !is_symlink_into(&link_path, current_link)
            {
                return Err(Error::InvalidConfig(format!(
                    "refusing to overwrite unmanaged binary at {}",
                    link_path.display()
                )));
            }
            install_shim(&link_path, &target_path)?;
            next.bin_links.insert(bin.name.clone(), link_path);
        }
        // Remove obsolete shims previously owned by this app.
        for (old_name, old_path) in &previous.bin_links {
            if !next.bin_links.contains_key(old_name) {
                let _ = remove_link_or_file(old_path);
            }
        }
    } else {
        next.bin_links = previous.bin_links.clone();
    }

    if let (Some(apps_dir), Some(desktop)) = (&targets.applications_dir, &layout.desktop) {
        fs::create_dir_all(apps_dir).map_err(|e| Error::io_path(apps_dir, e))?;
        let desktop_path = apps_dir.join(format!("{app_id}.desktop"));
        let content = render_desktop_entry(current_link, desktop)?;
        fs::write(&desktop_path, content).map_err(|e| Error::io_path(&desktop_path, e))?;
        next.desktop_file = Some(desktop_path);
    } else {
        next.desktop_file = previous.desktop_file.clone();
    }

    if let (Some(macos_dir), Some(desktop)) = (&targets.macos_apps_dir, &layout.desktop)
        && let Some(app_name) = &desktop.macos_app_name
    {
        fs::create_dir_all(macos_dir).map_err(|e| Error::io_path(macos_dir, e))?;
        let clean_app = sanitize_rel_path(Path::new(app_name))?;
        let bundle_src = current_link.join(&clean_app);
        let bundle_link = macos_dir.join(&clean_app);
        if bundle_src.exists() {
            if let Ok(meta) = bundle_link.symlink_metadata() {
                let managed = previous.macos_app_link.as_ref() == Some(&bundle_link)
                    || is_symlink_into(&bundle_link, current_link);
                if !managed || !meta.file_type().is_symlink() {
                    return Err(Error::InvalidConfig(format!(
                        "refusing to overwrite unmanaged macOS app bundle at {}",
                        bundle_link.display()
                    )));
                }
            }
            switch_current_pointer(macos_dir, &bundle_link, &bundle_src)?;
            next.macos_app_link = Some(bundle_link);
        }
    } else {
        next.macos_app_link = previous.macos_app_link.clone();
    }

    Ok(next)
}

/// Renders an XDG `.desktop` entry pointing at `current/<exec_rel_path>`.
pub fn render_desktop_entry(current_link: &Path, desktop: &DesktopProjection) -> Result<String> {
    let exec_rel = sanitize_rel_path(Path::new(&desktop.exec_rel_path))?;
    let exec_path = current_link.join(exec_rel);
    let mut lines = vec![
        "[Desktop Entry]".to_owned(),
        "Type=Application".to_owned(),
        format!("Name={}", sanitize_desktop_value(&desktop.display_name)),
        format!("Comment={}", sanitize_desktop_value(&desktop.summary)),
        format!("Exec=\"{}\"", exec_path.display()),
        "Terminal=false".to_owned(),
    ];
    if let Some(icon_rel) = &desktop.icon_rel_path {
        let icon_clean = sanitize_rel_path(Path::new(icon_rel))?;
        lines.push(format!("Icon={}", current_link.join(icon_clean).display()));
    }
    if !desktop.categories.is_empty() {
        let mut cats = desktop.categories.join(";");
        cats.push(';');
        lines.push(format!("Categories={cats}"));
    }
    if !desktop.mime_types.is_empty() {
        let mut mimes = desktop.mime_types.join(";");
        mimes.push(';');
        lines.push(format!("MimeType={mimes}"));
    }
    lines.push(format!(
        "StartupWMClass={}",
        sanitize_desktop_value(&desktop.bundle_id)
    ));
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn sanitize_desktop_value(val: &str) -> String {
    val.chars().filter(|c| *c != '\n' && *c != '\r').collect()
}

#[cfg(unix)]
fn switch_current_pointer(parent: &Path, link_path: &Path, target_dir: &Path) -> Result<()> {
    use std::os::unix::fs::symlink;
    let tmp_name = format!(
        ".hedge-link-{}-{}",
        std::process::id(),
        link_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("current")
    );
    let tmp_link = parent.join(tmp_name);
    let _ = fs::remove_file(&tmp_link);
    symlink(target_dir, &tmp_link).map_err(|e| Error::io_path(&tmp_link, e))?;
    fs::rename(&tmp_link, link_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_link);
        Error::io_path(link_path, e)
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn switch_current_pointer(_parent: &Path, link_path: &Path, target_dir: &Path) -> Result<()> {
    let prev = link_path.with_extension("prev");
    let _ = fs::remove_dir_all(&prev);
    if link_path.exists() {
        fs::rename(link_path, &prev).map_err(|e| Error::io_path(link_path, e))?;
    }
    copy_dir_recursive(target_dir, link_path)?;
    let _ = fs::remove_dir_all(&prev);
    Ok(())
}

#[cfg(unix)]
fn install_shim(link_path: &Path, target_path: &Path) -> Result<()> {
    let parent = link_path.parent().unwrap_or_else(|| Path::new("."));
    switch_current_pointer(parent, link_path, target_path)
}

#[cfg(not(unix))]
fn install_shim(link_path: &Path, target_path: &Path) -> Result<()> {
    let prev = link_path.with_extension("prev");
    let _ = fs::remove_file(&prev);
    if link_path.exists() {
        fs::rename(link_path, &prev).map_err(|e| Error::io_path(link_path, e))?;
    }
    fs::copy(target_path, link_path).map_err(|e| Error::io_path(link_path, e))?;
    let _ = fs::remove_file(&prev);
    Ok(())
}

fn is_symlink_into(path: &Path, root: &Path) -> bool {
    fs::read_link(path).is_ok_and(|target| target.starts_with(root))
}

fn remove_link_or_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path).map_err(|e| Error::io_path(path, e))?;
            } else {
                fs::remove_file(path).map_err(|e| Error::io_path(path, e))?;
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::io_path(path, e)),
    }
}

fn move_dir(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_dir_recursive(src, dst)?;
            fs::remove_dir_all(src).map_err(|e| Error::io_path(src, e))?;
            Ok(())
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).map_err(|e| Error::io_path(dst, e))?;
    for entry_res in fs::read_dir(src).map_err(|e| Error::io_path(src, e))? {
        let entry = entry_res.map_err(|e| Error::io_path(src, e))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&from).map_err(|e| Error::io_path(&from, e))?;
        if meta.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else {
            fs::copy(&from, &to).map_err(|e| Error::io_path(&to, e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{BinExport, LayoutKind};

    fn make_stage(root: &Path, version: &str, body: &str) -> PathBuf {
        let dir = root.join(format!("tmp-{version}"));
        fs::create_dir_all(dir.join("bin")).unwrap();
        let bin = dir.join("bin/demo");
        fs::write(&bin, body).unwrap();
        crate::archive::apply_unix_mode(&bin, 0o755).unwrap();
        dir
    }

    #[test]
    fn apply_probation_three_strike_rollback_and_projections() {
        let base = tempfile::tempdir().unwrap();
        let store = InstallStore::new(base.path().join("install"));
        let bin_dir = base.path().join("user-bin");
        let apps_dir = base.path().join("applications");
        let targets = ProjectionTargets {
            bin_dir: Some(bin_dir.clone()),
            applications_dir: Some(apps_dir.clone()),
            macos_apps_dir: None,
        };
        let layout = PackageLayout {
            kind: LayoutKind::LinuxDesktopApp,
            bins: vec![BinExport {
                name: "demo".to_owned(),
                rel_path: "bin/demo".to_owned(),
            }],
            desktop: Some(DesktopProjection {
                display_name: "Demo App".to_owned(),
                summary: "Demo summary".to_owned(),
                bundle_id: "com.example.Demo".to_owned(),
                exec_rel_path: "bin/demo".to_owned(),
                icon_rel_path: None,
                macos_app_name: None,
                categories: vec!["Utility".to_owned()],
                mime_types: vec![],
            }),
            healthcheck: None,
        };

        let s1_tmp = make_stage(base.path(), "1.0.0", "v1");
        let s1 = store
            .commit_stage(
                &s1_tmp,
                "demo",
                &Version::parse("1.0.0").unwrap(),
                "stable",
                1,
                "aaa",
                &layout,
            )
            .unwrap();
        store
            .apply(&s1, InstallOrigin::Standalone, &targets, 100)
            .unwrap();
        assert_eq!(fs::read_to_string(bin_dir.join("demo")).unwrap(), "v1");
        assert!(apps_dir.join("demo.desktop").is_file());

        // Apply v2.0.0 — enters probation (not healthy yet).
        let s2_tmp = make_stage(base.path(), "2.0.0", "v2");
        let s2 = store
            .commit_stage(
                &s2_tmp,
                "demo",
                &Version::parse("2.0.0").unwrap(),
                "stable",
                2,
                "bbb",
                &layout,
            )
            .unwrap();
        store
            .apply(&s2, InstallOrigin::Standalone, &targets, 200)
            .unwrap();
        assert_eq!(fs::read_to_string(bin_dir.join("demo")).unwrap(), "v2");

        // 3 consecutive crashes without mark_healthy trigger automatic rollback to v1.0.0.
        assert_eq!(
            store.startup_check(3).unwrap(),
            StartupOutcome::Probation {
                attempt: 1,
                max_attempts: 3
            }
        );
        assert_eq!(
            store.startup_check(3).unwrap(),
            StartupOutcome::Probation {
                attempt: 2,
                max_attempts: 3
            }
        );
        assert_eq!(
            store.startup_check(3).unwrap(),
            StartupOutcome::RolledBack {
                from_version: "2.0.0".to_owned(),
                to_version: "1.0.0".to_owned(),
            }
        );
        assert_eq!(fs::read_to_string(bin_dir.join("demo")).unwrap(), "v1");
        // High-water serial MUST remain 2 after rolling back from serial 2 to serial 1!
        let rolled_receipt = store.load_receipt().unwrap().unwrap();
        assert_eq!(rolled_receipt.current_serial, 1);
        assert_eq!(rolled_receipt.effective_serial_floor(), 2);
    }

    #[test]
    fn manual_rollback_swaps_metadata_and_keeps_high_water_serial() {
        let base = tempfile::tempdir().unwrap();
        let store = InstallStore::new(base.path().join("install"));
        let layout = PackageLayout {
            kind: LayoutKind::SingleBinary,
            bins: vec![],
            desktop: None,
            healthcheck: None,
        };
        let s1 = store
            .commit_stage(
                &make_stage(base.path(), "1.0.0", "v1"),
                "demo",
                &Version::parse("1.0.0").unwrap(),
                "stable",
                10,
                "sha-v1",
                &layout,
            )
            .unwrap();
        store
            .apply(
                &s1,
                InstallOrigin::Standalone,
                &ProjectionTargets::default(),
                100,
            )
            .unwrap();
        let s2 = store
            .commit_stage(
                &make_stage(base.path(), "2.0.0", "v2"),
                "demo",
                &Version::parse("2.0.0").unwrap(),
                "stable",
                11,
                "sha-v2",
                &layout,
            )
            .unwrap();
        store
            .apply(
                &s2,
                InstallOrigin::Standalone,
                &ProjectionTargets::default(),
                200,
            )
            .unwrap();
        store.mark_healthy().unwrap();

        let applied = store.rollback().unwrap();
        assert_eq!(applied.version, "1.0.0");
        assert_eq!(applied.channel, "stable");
        assert_eq!(applied.previous_version.as_deref(), Some("2.0.0"));
        assert_eq!(applied.previous_channel.as_deref(), Some("stable"));

        let receipt = store.load_receipt().unwrap().unwrap();
        assert_eq!(receipt.current_serial, 10);
        assert_eq!(receipt.current_sha256, "sha-v1");
        assert_eq!(receipt.current_channel.as_deref(), Some("stable"));
        assert_eq!(receipt.previous_serial, Some(11));
        assert_eq!(receipt.previous_sha256.as_deref(), Some("sha-v2"));
        assert_eq!(receipt.previous_channel.as_deref(), Some("stable"));
        assert_eq!(receipt.effective_serial_floor(), 11);
        assert_eq!(receipt.serial_floor_for_channel("stable"), 11);

        // Refuses to overwrite active version directory in place.
        let dup_tmp = make_stage(base.path(), "1.0.0-dup", "tampered");
        assert!(matches!(
            store.commit_stage(
                &dup_tmp,
                "demo",
                &Version::parse("1.0.0").unwrap(),
                "stable",
                12,
                "sha-dup",
                &layout,
            ),
            Err(Error::InvalidConfig(_))
        ));
    }

    #[test]
    fn advisory_store_lock_blocks_concurrent_operations() {
        let base = tempfile::tempdir().unwrap();
        let store = InstallStore::new(base.path().join("install"));
        let guard = store.try_lock().unwrap();
        assert!(matches!(store.try_lock(), Err(Error::StoreLocked(_))));
        drop(guard);
        let _reacquired = store.try_lock().unwrap();
    }

    #[test]
    fn consistency_check_and_recover_repair_interrupted_activation() {
        let base = tempfile::tempdir().unwrap();
        let store = InstallStore::new(base.path().join("install"));
        let bin_dir = base.path().join("user-bin");
        let targets = ProjectionTargets {
            bin_dir: Some(bin_dir.clone()),
            applications_dir: None,
            macos_apps_dir: None,
        };
        let layout = PackageLayout {
            kind: LayoutKind::SingleBinary,
            bins: vec![BinExport {
                name: "demo".to_owned(),
                rel_path: "bin/demo".to_owned(),
            }],
            desktop: None,
            healthcheck: None,
        };

        assert_eq!(
            store.check_consistency().unwrap(),
            StoreConsistency::Uninitialized
        );

        let s1 = store
            .commit_stage(
                &make_stage(base.path(), "1.0.0", "v1"),
                "demo",
                &Version::parse("1.0.0").unwrap(),
                "stable",
                1,
                "sha1",
                &layout,
            )
            .unwrap();
        store
            .apply(&s1, InstallOrigin::Standalone, &targets, 100)
            .unwrap();
        assert_eq!(store.check_consistency().unwrap(), StoreConsistency::Clean);

        // Simulate crash mid-apply: remove `current` pointer & bin link, leave stale temp link.
        fs::remove_file(store.current_link()).unwrap();
        fs::remove_file(bin_dir.join("demo")).unwrap();
        fs::write(store.root().join(".hedge-link-999-current"), "stale").unwrap();

        assert!(matches!(
            store.check_consistency().unwrap(),
            StoreConsistency::Interrupted { issues } if issues.len() >= 2
        ));

        let recovered = store.recover(Some(&layout), &targets).unwrap();
        assert_eq!(recovered.version, "1.0.0");
        assert_eq!(store.check_consistency().unwrap(), StoreConsistency::Clean);
        assert_eq!(fs::read_to_string(bin_dir.join("demo")).unwrap(), "v1");
        assert!(!store.root().join(".hedge-link-999-current").exists());
    }

    #[cfg(unix)]
    #[test]
    fn bounded_healthcheck_enforces_timeout_stdout_and_clean_env() {
        let base = tempfile::tempdir().unwrap();
        let stage = base.path().join("stage");
        fs::create_dir_all(stage.join("bin")).unwrap();

        // 1. Slow script hits 1s timeout.
        let slow = stage.join("bin/slow");
        fs::write(&slow, "#!/bin/sh\nsleep 30\n").unwrap();
        crate::archive::apply_unix_mode(&slow, 0o755).unwrap();
        let err = run_healthcheck(
            &stage,
            &HealthcheckSpec {
                rel_path: "bin/slow".to_owned(),
                args: vec![],
                timeout_secs: Some(1),
                expected_stdout_contains: None,
            },
            "1.0.0",
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::HealthcheckFailed { detail, .. } if detail.contains("timed out"))
        );

        // 2. Clean environment + stdout version pattern check.
        // CARGO_MANIFEST_DIR is always present under `cargo test`; env_clear() must strip it.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let probe = stage.join("bin/probe");
        fs::write(
            &probe,
            "#!/bin/sh\necho \"demo 1.2.3 leaked=${CARGO_MANIFEST_DIR:-CLEAN}\"\n",
        )
        .unwrap();
        crate::archive::apply_unix_mode(&probe, 0o755).unwrap();

        run_healthcheck(
            &stage,
            &HealthcheckSpec {
                rel_path: "bin/probe".to_owned(),
                args: vec![],
                timeout_secs: Some(5),
                expected_stdout_contains: Some("demo {version} leaked=CLEAN".to_owned()),
            },
            "1.2.3",
        )
        .unwrap();

        // Wrong expected stdout pattern must fail healthcheck.
        let mismatch = run_healthcheck(
            &stage,
            &HealthcheckSpec {
                rel_path: "bin/probe".to_owned(),
                args: vec![],
                timeout_secs: Some(5),
                expected_stdout_contains: Some("demo {version}".to_owned()),
            },
            "9.9.9",
        );
        assert!(matches!(mismatch, Err(Error::HealthcheckFailed { .. })));
    }

    #[test]
    fn refuses_to_overwrite_unmanaged_user_binary() {
        let base = tempfile::tempdir().unwrap();
        let store = InstallStore::new(base.path().join("install"));
        let bin_dir = base.path().join("user-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("demo"), "user-owned-script").unwrap();

        let layout = PackageLayout {
            kind: LayoutKind::SingleBinary,
            bins: vec![BinExport {
                name: "demo".to_owned(),
                rel_path: "bin/demo".to_owned(),
            }],
            desktop: None,
            healthcheck: None,
        };
        let s1_tmp = make_stage(base.path(), "1.0.0", "v1");
        let s1 = store
            .commit_stage(
                &s1_tmp,
                "demo",
                &Version::parse("1.0.0").unwrap(),
                "stable",
                1,
                "aaa",
                &layout,
            )
            .unwrap();
        let targets = ProjectionTargets {
            bin_dir: Some(bin_dir.clone()),
            applications_dir: None,
            macos_apps_dir: None,
        };

        let err = store
            .apply(&s1, InstallOrigin::Standalone, &targets, 100)
            .unwrap_err();
        assert!(matches!(err, Error::InvalidConfig(_)));
        assert_eq!(
            fs::read_to_string(bin_dir.join("demo")).unwrap(),
            "user-owned-script"
        );
    }

    #[test]
    fn refuses_to_overwrite_unmanaged_macos_app_bundle_and_links_managed_bundle() {
        let base = tempfile::tempdir().unwrap();
        let store = InstallStore::new(base.path().join("install"));
        let macos_apps = base.path().join("Applications");
        let existing_app = macos_apps.join("Demo.app");
        fs::create_dir_all(existing_app.join("Contents")).unwrap();
        fs::write(existing_app.join("Contents/marker"), "user-installed").unwrap();

        let layout = PackageLayout {
            kind: LayoutKind::MacAppBundle,
            bins: vec![],
            desktop: Some(DesktopProjection {
                display_name: "Demo".to_owned(),
                summary: "Demo macOS app".to_owned(),
                bundle_id: "com.example.Demo".to_owned(),
                exec_rel_path: "bin/demo".to_owned(),
                icon_rel_path: None,
                macos_app_name: Some("Demo.app".to_owned()),
                categories: vec![],
                mime_types: vec![],
            }),
            healthcheck: None,
        };

        let s1_tmp = make_stage(base.path(), "1.0.0", "v1");
        fs::create_dir_all(s1_tmp.join("Demo.app/Contents/MacOS")).unwrap();
        fs::write(s1_tmp.join("Demo.app/Contents/MacOS/demo"), b"bin").unwrap();
        let s1 = store
            .commit_stage(
                &s1_tmp,
                "demo",
                &Version::parse("1.0.0").unwrap(),
                "stable",
                1,
                "aaa",
                &layout,
            )
            .unwrap();
        let targets = ProjectionTargets {
            bin_dir: None,
            applications_dir: None,
            macos_apps_dir: Some(macos_apps.clone()),
        };

        // Must refuse to overwrite unmanaged user-installed Demo.app directory.
        let err = store
            .apply(&s1, InstallOrigin::Standalone, &targets, 100)
            .unwrap_err();
        assert!(matches!(err, Error::InvalidConfig(_)));
        assert_eq!(
            fs::read_to_string(existing_app.join("Contents/marker")).unwrap(),
            "user-installed"
        );

        // Once the unmanaged directory is absent, hedge links ~/Applications/Demo.app cleanly.
        fs::remove_dir_all(&existing_app).unwrap();
        let applied = store
            .apply(&s1, InstallOrigin::Standalone, &targets, 110)
            .unwrap();
        assert_eq!(
            applied.projections.macos_app_link.as_deref(),
            Some(existing_app.as_path())
        );
        assert_eq!(store.check_consistency().unwrap(), StoreConsistency::Clean);
    }

    #[test]
    fn per_channel_high_water_serials_and_legacy_receipt_compat() {
        let base = tempfile::tempdir().unwrap();
        let store = InstallStore::new(base.path().join("install"));
        let layout = PackageLayout {
            kind: LayoutKind::SingleBinary,
            bins: vec![],
            desktop: None,
            healthcheck: None,
        };

        // Legacy v0.2 receipt JSON (no current_channel / channel_high_water_serials) must deserialize
        // and fail closed using high_water_serial for any channel query.
        let legacy_json = r#"{
            "schema": 1,
            "app_id": "demo",
            "current_version": "0.2.0",
            "current_serial": 4,
            "current_sha256": "abc",
            "high_water_serial": 5,
            "origin": "standalone",
            "healthy": true,
            "unhealthy_starts": 0,
            "installed_at": 100
        }"#;
        let legacy: Receipt = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.current_channel, None);
        assert_eq!(legacy.serial_floor_for_channel("stable"), 5);
        assert_eq!(legacy.serial_floor_for_channel("testing"), 5);

        // Activate stable serial 2, then testing serial 15, then verify independent per-channel floors.
        let s_stable = store
            .commit_stage(
                &make_stage(base.path(), "1.0.0", "stable-1"),
                "demo",
                &Version::parse("1.0.0").unwrap(),
                "stable",
                2,
                "sha-s2",
                &layout,
            )
            .unwrap();
        store
            .apply(
                &s_stable,
                InstallOrigin::Standalone,
                &ProjectionTargets::default(),
                100,
            )
            .unwrap();
        let r1 = store.load_receipt().unwrap().unwrap();
        assert_eq!(r1.current_channel.as_deref(), Some("stable"));
        assert_eq!(r1.serial_floor_for_channel("stable"), 2);
        assert_eq!(r1.serial_floor_for_channel("testing"), 0);

        let s_testing = store
            .commit_stage(
                &make_stage(base.path(), "1.1.0-build.1", "testing-15"),
                "demo",
                &Version::parse("1.1.0-build.1").unwrap(),
                "testing",
                15,
                "sha-t15",
                &layout,
            )
            .unwrap();
        store
            .apply(
                &s_testing,
                InstallOrigin::Standalone,
                &ProjectionTargets::default(),
                200,
            )
            .unwrap();
        let r2 = store.load_receipt().unwrap().unwrap();
        assert_eq!(r2.current_channel.as_deref(), Some("testing"));
        assert_eq!(r2.previous_channel.as_deref(), Some("stable"));
        assert_eq!(r2.serial_floor_for_channel("stable"), 2);
        assert_eq!(r2.serial_floor_for_channel("testing"), 15);

        // 3-strike auto-rollback from broken testing release restores current_channel=stable
        // while keeping testing's floor at 15!
        assert!(matches!(
            store.startup_check(2).unwrap(),
            StartupOutcome::Probation { attempt: 1, .. }
        ));
        assert_eq!(
            store.startup_check(2).unwrap(),
            StartupOutcome::RolledBack {
                from_version: "1.1.0-build.1".to_owned(),
                to_version: "1.0.0".to_owned(),
            }
        );
        let r3 = store.load_receipt().unwrap().unwrap();
        assert_eq!(r3.current_channel.as_deref(), Some("stable"));
        assert_eq!(r3.serial_floor_for_channel("stable"), 2);
        assert_eq!(r3.serial_floor_for_channel("testing"), 15);
    }
}
