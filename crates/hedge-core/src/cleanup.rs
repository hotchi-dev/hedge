use crate::error::{Error, Result};
use crate::store::{InstallStore, remove_managed_projections};
use crate::version::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Policy governing how `hedge` cleans up old versions, staging trees, and build caches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupPolicy {
    /// How many historical versions to keep alongside `current` for offline rollback (default: 1).
    pub keep_previous: usize,
    /// Remove abandoned `staging/*` directories (default: true).
    pub prune_staging: bool,
    /// Remove abandoned `builds/*` temporary compilation trees (default: true).
    pub prune_builds: bool,
    /// Preview deletions without removing anything from disk.
    pub dry_run: bool,
}

impl Default for CleanupPolicy {
    fn default() -> Self {
        Self {
            keep_previous: 1,
            prune_staging: true,
            prune_builds: true,
            dry_run: false,
        }
    }
}

/// Disk-usage breakdown of an app's `hedge` install root.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub active_bytes: u64,
    pub retained_versions_bytes: u64,
    pub staging_bytes: u64,
    pub builds_bytes: u64,
    pub total_bytes: u64,
    pub version_count: usize,
}

/// Exact accounting returned by [`run_cleanup`] or [`uninstall`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub dry_run: bool,
    pub removed_versions: Vec<String>,
    pub removed_paths: Vec<PathBuf>,
    pub bytes_freed: u64,
    pub kept_versions: Vec<String>,
}

/// Inspects exact disk usage inside an [`InstallStore`].
pub fn inspect_usage(store: &InstallStore) -> Result<DiskUsage> {
    let receipt = store.load_receipt()?;
    let active_ver = receipt.as_ref().map(|r| r.current_version.as_str());

    let mut usage = DiskUsage::default();
    let versions_dir = store.versions_dir();
    if versions_dir.is_dir() {
        for entry_res in
            fs::read_dir(&versions_dir).map_err(|e| Error::io_path(&versions_dir, e))?
        {
            let entry = entry_res.map_err(|e| Error::io_path(&versions_dir, e))?;
            let path = entry.path();
            let bytes = dir_size(&path)?;
            usage.version_count += 1;
            if Some(entry.file_name().to_string_lossy().as_ref()) == active_ver {
                usage.active_bytes = usage.active_bytes.saturating_add(bytes);
            } else {
                usage.retained_versions_bytes = usage.retained_versions_bytes.saturating_add(bytes);
            }
        }
    }

    if store.staging_dir().is_dir() {
        usage.staging_bytes = dir_size(&store.staging_dir())?;
    }
    if store.builds_dir().is_dir() {
        usage.builds_bytes = dir_size(&store.builds_dir())?;
    }
    usage.total_bytes = usage
        .active_bytes
        .saturating_add(usage.retained_versions_bytes)
        .saturating_add(usage.staging_bytes)
        .saturating_add(usage.builds_bytes);
    Ok(usage)
}

/// Cleans up abandoned staging/build directories and prunes old versions beyond
/// `policy.keep_previous`.
///
/// Safety invariants:
/// - NEVER deletes `current_version`.
/// - NEVER deletes `previous_version` while `!receipt.healthy` (rollback protection).
/// - NEVER deletes a `pending_apply` staged version.
/// - NEVER touches user config/data directories outside `store.root()`.
pub fn run_cleanup(store: &InstallStore, policy: &CleanupPolicy) -> Result<CleanupReport> {
    let mut report = CleanupReport {
        dry_run: policy.dry_run,
        ..CleanupReport::default()
    };

    let receipt = store.load_receipt()?;
    let mut protected: BTreeSet<String> = BTreeSet::new();
    if let Some(r) = &receipt {
        protected.insert(r.current_version.clone());
        if let Some(prev) = &r.previous_version
            && (!r.healthy || policy.keep_previous > 0)
        {
            protected.insert(prev.clone());
        }
        if let Some(pending) = &r.pending_apply {
            protected.insert(pending.version.clone());
        }
    }

    // 1. Prune abandoned staging trees.
    if policy.prune_staging && store.staging_dir().is_dir() {
        prune_children(&store.staging_dir(), policy.dry_run, &mut report)?;
    }

    // 2. Prune abandoned on-device build trees (target/, extracted sources).
    if policy.prune_builds && store.builds_dir().is_dir() {
        prune_children(&store.builds_dir(), policy.dry_run, &mut report)?;
    }

    // 3. Prune old installed versions while honoring protection set and keep_previous.
    let versions_dir = store.versions_dir();
    if versions_dir.is_dir() {
        let mut candidates: Vec<(Option<Version>, String, PathBuf)> = Vec::new();
        for entry_res in
            fs::read_dir(&versions_dir).map_err(|e| Error::io_path(&versions_dir, e))?
        {
            let entry = entry_res.map_err(|e| Error::io_path(&versions_dir, e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if protected.contains(&name) {
                report.kept_versions.push(name);
            } else {
                candidates.push((Version::parse(&name).ok(), name, path));
            }
        }

        // Keep newest non-protected versions up to any remaining `keep_previous` budget.
        let non_current_protected = protected
            .len()
            .saturating_sub(usize::from(receipt.is_some()));
        let extra_keep = policy.keep_previous.saturating_sub(non_current_protected);

        candidates.sort_by(|a, b| match (&b.0, &a.0) {
            (Some(vb), Some(va)) => vb.cmp(va),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => b.1.cmp(&a.1),
        });

        for (idx, (_, name, path)) in candidates.into_iter().enumerate() {
            if idx < extra_keep {
                report.kept_versions.push(name);
                continue;
            }
            let bytes = dir_size(&path)?;
            if !policy.dry_run {
                remove_entry(&path)?;
            }
            report.removed_versions.push(name);
            report.removed_paths.push(path);
            report.bytes_freed = report.bytes_freed.saturating_add(bytes);
        }
    }

    report.kept_versions.sort();
    report.removed_versions.sort();
    Ok(report)
}

/// Removes all `hedge`-managed projections and the managed install root.
///
/// User configuration, models, Looks, and data stored outside `store.root()`
/// are never touched.
pub fn uninstall(store: &InstallStore, dry_run: bool) -> Result<CleanupReport> {
    let mut report = CleanupReport {
        dry_run,
        ..CleanupReport::default()
    };

    if let Some(receipt) = store.load_receipt()? {
        if dry_run {
            for path in receipt.managed_projections.bin_links.values() {
                report.removed_paths.push(path.clone());
            }
            if let Some(d) = receipt.managed_projections.desktop_file {
                report.removed_paths.push(d);
            }
            if let Some(m) = receipt.managed_projections.macos_app_link {
                report.removed_paths.push(m);
            }
        } else {
            let _ = remove_managed_projections(&receipt.managed_projections)?;
        }
    }

    if store.root().exists() {
        let bytes = dir_size(store.root())?;
        if !dry_run {
            fs::remove_dir_all(store.root()).map_err(|e| Error::io_path(store.root(), e))?;
        }
        report.removed_paths.push(store.root().to_path_buf());
        report.bytes_freed = bytes;
    }

    Ok(report)
}

fn prune_children(dir: &Path, dry_run: bool, report: &mut CleanupReport) -> Result<()> {
    for entry_res in fs::read_dir(dir).map_err(|e| Error::io_path(dir, e))? {
        let entry = entry_res.map_err(|e| Error::io_path(dir, e))?;
        let path = entry.path();
        let bytes = dir_size(&path)?;
        if !dry_run {
            remove_entry(&path)?;
        }
        report.removed_paths.push(path);
        report.bytes_freed = report.bytes_freed.saturating_add(bytes);
    }
    Ok(())
}

fn remove_entry(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| Error::io_path(path, e))?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path).map_err(|e| Error::io_path(path, e))
    } else {
        fs::remove_file(path).map_err(|e| Error::io_path(path, e))
    }
}

/// Computes total file bytes under `path` without following symlinks.
pub fn dir_size(path: &Path) -> Result<u64> {
    let meta = fs::symlink_metadata(path).map_err(|e| Error::io_path(path, e))?;
    if meta.file_type().is_symlink() {
        return Ok(0);
    }
    if meta.is_file() {
        return Ok(meta.len());
    }
    let mut total = 0u64;
    if meta.is_dir() {
        for entry_res in fs::read_dir(path).map_err(|e| Error::io_path(path, e))? {
            let entry = entry_res.map_err(|e| Error::io_path(path, e))?;
            total = total.saturating_add(dir_size(&entry.path())?);
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{LayoutKind, PackageLayout};
    use crate::provenance::InstallOrigin;
    use crate::store::ProjectionTargets;

    fn install_ver(store: &InstallStore, scratch: &Path, ver: &str, serial: u64) {
        let tmp = scratch.join(format!("s-{ver}"));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("app.bin"), vec![b'X'; 4096]).unwrap();
        let layout = PackageLayout {
            kind: LayoutKind::SingleBinary,
            bins: vec![],
            desktop: None,
            healthcheck: None,
        };
        let staged = store
            .commit_stage(
                &tmp,
                "demo",
                &Version::parse(ver).unwrap(),
                "stable",
                serial,
                "hash",
                &layout,
            )
            .unwrap();
        store
            .apply(
                &staged,
                InstallOrigin::Standalone,
                &ProjectionTargets::default(),
                serial as i64 * 100,
            )
            .unwrap();
    }

    #[test]
    fn cleanup_prunes_old_versions_and_abandoned_builds_but_protects_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let store = InstallStore::new(tmp.path().join("install"));

        install_ver(&store, tmp.path(), "1.0.0", 1);
        store.mark_healthy().unwrap();
        install_ver(&store, tmp.path(), "1.1.0", 2);
        store.mark_healthy().unwrap();
        install_ver(&store, tmp.path(), "1.2.0", 3);
        // Deliberately leave 1.2.0 unhealthy (in probation) — 1.1.0 MUST be protected!

        // Simulate abandoned build/staging junk.
        let junk_build = store.builds_dir().join("hedge-build-crashed");
        fs::create_dir_all(&junk_build).unwrap();
        fs::write(junk_build.join("artifact.o"), vec![0u8; 8192]).unwrap();

        let usage = inspect_usage(&store).unwrap();
        assert_eq!(usage.version_count, 3);
        assert_eq!(usage.builds_bytes, 8192);

        // Even with keep_previous = 0, unhealthy 1.2.0 MUST protect 1.1.0 for rollback,
        // while pruning 1.0.0 and junk_build.
        let dry = run_cleanup(
            &store,
            &CleanupPolicy {
                keep_previous: 0,
                prune_staging: true,
                prune_builds: true,
                dry_run: true,
            },
        )
        .unwrap();
        assert_eq!(dry.removed_versions, vec!["1.0.0"]);
        assert!(store.versions_dir().join("1.0.0").exists());
        assert!(junk_build.exists());

        let live = run_cleanup(
            &store,
            &CleanupPolicy {
                keep_previous: 0,
                prune_staging: true,
                prune_builds: true,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(live.removed_versions, vec!["1.0.0"]);
        assert_eq!(live.kept_versions, vec!["1.1.0", "1.2.0"]);
        assert!(!store.versions_dir().join("1.0.0").exists());
        assert!(store.versions_dir().join("1.1.0").exists());
        assert!(store.versions_dir().join("1.2.0").exists());
        assert!(!junk_build.exists());
        assert_eq!(live.bytes_freed, 4096 + 8192);
    }
}
