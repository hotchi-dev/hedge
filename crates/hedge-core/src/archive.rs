use crate::error::{Error, Result};
use crate::sign::sha256_reader;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Summary returned when creating a release archive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveStats {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub files_packed: usize,
}

/// Default directories skipped when packing a source tree on an x86 CI server.
pub const DEFAULT_SOURCE_EXCLUDES: &[&str] = &[".git", "target", ".DS_Store", "node_modules"];

/// Validates that an archive entry path is relative and cannot escape `dest_root`.
pub fn sanitize_rel_path(raw: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                return Err(Error::UnsafeArchivePath(raw.display().to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(Error::UnsafeArchivePath(raw.display().to_string()));
    }
    Ok(clean)
}

/// Strips `count` leading normal components from an already-sanitized relative path.
/// Returns `None` when the entry sits at or above the stripped prefix (e.g. the wrapper dir itself).
fn strip_sanitized_components(clean_rel: &Path, count: u32) -> Option<PathBuf> {
    if count == 0 {
        return Some(clean_rel.to_path_buf());
    }
    let mut out = PathBuf::new();
    for comp in clean_rel.components().skip(count as usize) {
        out.push(comp);
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Packs a directory deterministically into a `.tar.gz` archive.
pub fn pack_tar_gz(
    src_dir: &Path,
    out_path: &Path,
    exclude_names: &[&str],
) -> Result<ArchiveStats> {
    let files = collect_sorted_files(src_dir, exclude_names)?;
    write_tar_gz_entries(&files, out_path)
}

fn write_tar_gz_entries(files: &[(PathBuf, PathBuf)], out_path: &Path) -> Result<ArchiveStats> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
    }
    let file = File::create(out_path).map_err(|e| Error::io_path(out_path, e))?;
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(encoder);
    builder.follow_symlinks(false);

    for (abs_path, rel_path) in files {
        let meta = fs::symlink_metadata(abs_path).map_err(|e| Error::io_path(abs_path, e))?;
        let mut header = tar::Header::new_gnu();
        header.set_size(meta.len());
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(file_mode(&meta));
        header.set_entry_type(tar::EntryType::Regular);
        let mut input = File::open(abs_path).map_err(|e| Error::io_path(abs_path, e))?;
        builder
            .append_data(&mut header, rel_path, &mut input)
            .map_err(|e| Error::Archive(format!("append {}: {e}", rel_path.display())))?;
    }

    let encoder = builder
        .into_inner()
        .map_err(|e| Error::Archive(format!("finalize tar: {e}")))?;
    let out_file = encoder
        .finish()
        .map_err(|e| Error::Archive(format!("finalize gzip: {e}")))?;
    out_file
        .sync_all()
        .map_err(|e| Error::io_path(out_path, e))?;

    let (size, sha256) = sha256_reader(
        File::open(out_path).map_err(|e| Error::io_path(out_path, e))?,
        u64::MAX,
    )?;
    Ok(ArchiveStats {
        path: out_path.to_path_buf(),
        size,
        sha256,
        files_packed: files.len(),
    })
}

/// Packs a repository source tree into a clean `.tar.gz`, skipping `.git` and `target`.
pub fn pack_source_tar_gz(repo_dir: &Path, out_path: &Path) -> Result<ArchiveStats> {
    if !repo_dir.join("Cargo.toml").exists() {
        return Err(Error::InvalidConfig(format!(
            "source directory {} does not contain Cargo.toml",
            repo_dir.display()
        )));
    }
    pack_tar_gz(repo_dir, out_path, DEFAULT_SOURCE_EXCLUDES)
}

/// Packs a locked Rust repository together with `vendor/` and `.cargo/config.toml`
/// generated via `cargo vendor --locked` in a temporary directory (never mutating `repo_dir`).
///
/// Use this when the repository depends on private Git crates
/// so target devices can compile natively with `cargo build --locked --offline` and zero
/// GitHub credentials.
pub fn pack_source_tar_gz_vendored(repo_dir: &Path, out_path: &Path) -> Result<ArchiveStats> {
    let manifest_path = repo_dir.join("Cargo.toml");
    if !manifest_path.is_file() {
        return Err(Error::InvalidConfig(format!(
            "source directory {} does not contain Cargo.toml",
            repo_dir.display()
        )));
    }
    if !repo_dir.join("Cargo.lock").is_file() {
        return Err(Error::InvalidConfig(format!(
            "source directory {} does not contain Cargo.lock (required for vendored source pack)",
            repo_dir.display()
        )));
    }
    let abs_manifest =
        fs::canonicalize(&manifest_path).map_err(|e| Error::io_path(&manifest_path, e))?;

    let vendor_stage = tempfile::Builder::new()
        .prefix("hedge-vendor-")
        .tempdir()
        .map_err(Error::Io)?;

    let output = Command::new("cargo")
        .args([
            "vendor",
            "--locked",
            "--respect-source-config",
            "--manifest-path",
        ])
        .arg(&abs_manifest)
        .arg("vendor")
        .current_dir(vendor_stage.path())
        .output()
        .map_err(|e| Error::BuildFailed(format!("failed to spawn cargo vendor: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::BuildFailed(format!(
            "cargo vendor failed ({}): {}",
            output.status,
            stderr.trim()
        )));
    }

    let emitted_cfg = normalize_vendor_config(&String::from_utf8_lossy(&output.stdout));
    let mut entries = collect_sorted_files(repo_dir, DEFAULT_SOURCE_EXCLUDES)?;
    let cargo_cfg_rel = PathBuf::from(".cargo").join("config.toml");

    if !emitted_cfg.trim().is_empty() {
        // Merge with any existing `.cargo/config.toml` from the repository.
        let existing_cfg_path = repo_dir.join(&cargo_cfg_rel);
        let merged = if existing_cfg_path.is_file() {
            let base = fs::read_to_string(&existing_cfg_path)
                .map_err(|e| Error::io_path(&existing_cfg_path, e))?;
            format!("{}\n\n{emitted_cfg}\n", base.trim_end())
        } else {
            format!("{emitted_cfg}\n")
        };

        let stage_cfg_dir = vendor_stage.path().join(".cargo");
        fs::create_dir_all(&stage_cfg_dir).map_err(|e| Error::io_path(&stage_cfg_dir, e))?;
        let stage_cfg_path = stage_cfg_dir.join("config.toml");
        fs::write(&stage_cfg_path, merged).map_err(|e| Error::io_path(&stage_cfg_path, e))?;

        // Drop original `.cargo/config.toml` and any pre-existing `vendor/` from repo_dir
        // so the generated vendored layout has no duplicate entries.
        entries.retain(|(_, rel)| {
            rel != &cargo_cfg_rel
                && rel.components().next() != Some(Component::Normal("vendor".as_ref()))
        });
        entries.push((stage_cfg_path, cargo_cfg_rel));
    }

    let vendor_dir = vendor_stage.path().join("vendor");
    if vendor_dir.is_dir() {
        let mut vendor_entries = Vec::new();
        walk_dir(vendor_stage.path(), &vendor_dir, &[], &mut vendor_entries)?;
        entries.extend(vendor_entries);
    }

    entries.sort_by(|a, b| a.1.cmp(&b.1));
    write_tar_gz_entries(&entries, out_path)
}

fn normalize_vendor_config(raw: &str) -> String {
    let mut in_vendored_sources = false;
    let mut lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_vendored_sources = trimmed == "[source.vendored-sources]";
            lines.push(line.to_owned());
        } else if in_vendored_sources && trimmed.starts_with("directory") && trimmed.contains('=') {
            lines.push("directory = \"vendor\"".to_owned());
        } else {
            lines.push(line.to_owned());
        }
    }
    lines.join("\n")
}

/// Packs a directory deterministically into a `.zip` archive (pure-Rust deflate).
pub fn pack_zip(src_dir: &Path, out_path: &Path, exclude_names: &[&str]) -> Result<ArchiveStats> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
    }
    let files = collect_sorted_files(src_dir, exclude_names)?;
    let file = File::create(out_path).map_err(|e| Error::io_path(out_path, e))?;
    let mut writer = zip::ZipWriter::new(file);

    for (abs_path, rel_path) in &files {
        let meta = fs::symlink_metadata(abs_path).map_err(|e| Error::io_path(abs_path, e))?;
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(file_mode(&meta));
        let zip_name = rel_path.to_string_lossy().replace('\\', "/");
        writer
            .start_file(zip_name, options)
            .map_err(|e| Error::Archive(format!("zip start {}: {e}", rel_path.display())))?;
        let mut input = File::open(abs_path).map_err(|e| Error::io_path(abs_path, e))?;
        io::copy(&mut input, &mut writer).map_err(|e| Error::io_path(abs_path, e))?;
    }

    let out_file = writer
        .finish()
        .map_err(|e| Error::Archive(format!("finalize zip: {e}")))?;
    out_file
        .sync_all()
        .map_err(|e| Error::io_path(out_path, e))?;

    let (size, sha256) = sha256_reader(
        File::open(out_path).map_err(|e| Error::io_path(out_path, e))?,
        u64::MAX,
    )?;
    Ok(ArchiveStats {
        path: out_path.to_path_buf(),
        size,
        sha256,
        files_packed: files.len(),
    })
}

/// Hardened `.tar.gz` extraction with path-traversal, symlink, and zip-bomb defenses.
pub fn extract_tar_gz(
    archive_path: &Path,
    dest_dir: &Path,
    max_unpacked_bytes: u64,
) -> Result<u64> {
    extract_tar_gz_with_strip(archive_path, dest_dir, max_unpacked_bytes, 0)
}

/// Hardened `.tar.gz` extraction that strips `strip_components` leading path segments
/// *after* sanitizing every path against traversal and absolute escapes.
pub fn extract_tar_gz_with_strip(
    archive_path: &Path,
    dest_dir: &Path,
    max_unpacked_bytes: u64,
    strip_components: u32,
) -> Result<u64> {
    fs::create_dir_all(dest_dir).map_err(|e| Error::io_path(dest_dir, e))?;
    let file = File::open(archive_path).map_err(|e| Error::io_path(archive_path, e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    let mut total_written = 0u64;

    let entries = archive
        .entries()
        .map_err(|e| Error::Archive(format!("read tar entries: {e}")))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| Error::Archive(format!("tar entry: {e}")))?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| Error::Archive(format!("tar path: {e}")))?
            .into_owned();
        if raw_path == Path::new(".") || raw_path == Path::new("./") {
            continue;
        }
        let sanitized = sanitize_rel_path(&raw_path)?;
        let Some(clean_rel) = strip_sanitized_components(&sanitized, strip_components) else {
            continue;
        };
        let target = dest_dir.join(&clean_rel);

        if entry_type.is_dir() {
            fs::create_dir_all(&target).map_err(|e| Error::io_path(&target, e))?;
            continue;
        }
        if !entry_type.is_file() {
            return Err(Error::UnsafeArchivePath(format!(
                "unsupported tar entry type ({entry_type:?}) for {}",
                clean_rel.display()
            )));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
        }
        let mut out = File::create(&target).map_err(|e| Error::io_path(&target, e))?;
        let written = copy_bounded(&mut entry, &mut out, max_unpacked_bytes, total_written)?;
        total_written = total_written.saturating_add(written);
        out.sync_all().map_err(|e| Error::io_path(&target, e))?;

        let mode = entry.header().mode().unwrap_or(0o644);
        apply_unix_mode(&target, mode)?;
    }

    Ok(total_written)
}

/// Hardened `.zip` extraction with Zip-Slip and zip-bomb defenses.
pub fn extract_zip(archive_path: &Path, dest_dir: &Path, max_unpacked_bytes: u64) -> Result<u64> {
    extract_zip_with_strip(archive_path, dest_dir, max_unpacked_bytes, 0)
}

/// Hardened `.zip` extraction that strips `strip_components` leading path segments
/// *after* validating header consistency and sanitizing every path.
pub fn extract_zip_with_strip(
    archive_path: &Path,
    dest_dir: &Path,
    max_unpacked_bytes: u64,
    strip_components: u32,
) -> Result<u64> {
    fs::create_dir_all(dest_dir).map_err(|e| Error::io_path(dest_dir, e))?;
    let file = File::open(archive_path).map_err(|e| Error::io_path(archive_path, e))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| Error::Archive(format!("open zip: {e}")))?;
    archive
        .validate_header_consistency()
        .map_err(|e| Error::Archive(format!("zip header inconsistency: {e}")))?;
    let mut total_written = 0u64;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| Error::Archive(format!("zip entry {idx}: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| Error::Archive(format!("zip entry {idx} name: {e}")))?
            .into_owned();
        if entry.is_symlink() {
            return Err(Error::UnsafeArchivePath(format!(
                "symlink rejected in zip archive: {name}"
            )));
        }
        let sanitized = sanitize_rel_path(Path::new(&name))?;
        let Some(clean_rel) = strip_sanitized_components(&sanitized, strip_components) else {
            continue;
        };
        let target = dest_dir.join(&clean_rel);

        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|e| Error::io_path(&target, e))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
        }
        let mut out = File::create(&target).map_err(|e| Error::io_path(&target, e))?;
        let written = copy_bounded(&mut entry, &mut out, max_unpacked_bytes, total_written)?;
        total_written = total_written.saturating_add(written);
        out.sync_all().map_err(|e| Error::io_path(&target, e))?;

        if let Some(mode) = entry.unix_mode() {
            apply_unix_mode(&target, mode)?;
        }
    }

    Ok(total_written)
}

/// Stages a single verified raw executable file into `dest_dir/<rel_path>`.
pub fn stage_raw_binary(src_path: &Path, dest_dir: &Path, rel_path: &Path) -> Result<PathBuf> {
    let clean_rel = sanitize_rel_path(rel_path)?;
    let target = dest_dir.join(&clean_rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
    }
    fs::copy(src_path, &target).map_err(|e| Error::io_path(&target, e))?;
    apply_unix_mode(&target, 0o755)?;
    Ok(target)
}

fn copy_bounded(
    reader: &mut impl Read,
    writer: &mut impl Write,
    limit: u64,
    already_written: u64,
) -> Result<u64> {
    let mut buf = [0u8; 16384];
    let mut written = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(n as u64);
        let cumulative = already_written.saturating_add(written);
        if cumulative > limit {
            return Err(Error::SizeLimitExceeded {
                actual: cumulative,
                limit,
            });
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(written)
}

fn collect_sorted_files(root: &Path, exclude_names: &[&str]) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut out = Vec::new();
    walk_dir(root, root, exclude_names, &mut out)?;
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    exclude_names: &[&str],
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    for entry_res in fs::read_dir(dir).map_err(|e| Error::io_path(dir, e))? {
        let entry = entry_res.map_err(|e| Error::io_path(dir, e))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if exclude_names.iter().any(|ex| *ex == name_str) {
            continue;
        }
        let abs = entry.path();
        let meta = fs::symlink_metadata(&abs).map_err(|e| Error::io_path(&abs, e))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_dir(root, &abs, exclude_names, out)?;
        } else if meta.is_file() {
            let rel = abs
                .strip_prefix(root)
                .map_err(|e| Error::Archive(format!("strip prefix: {e}")))?
                .to_path_buf();
            out.push((abs, rel));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let raw = meta.permissions().mode() & 0o777;
    if raw & 0o111 != 0 { 0o755 } else { 0o644 }
}

#[cfg(not(unix))]
fn file_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(unix)]
pub(crate) fn apply_unix_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let safe_mode = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(safe_mode))
        .map_err(|e| Error::io_path(path, e))
}

#[cfg(not(unix))]
pub(crate) fn apply_unix_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_extract_tar_gz_and_zip_roundtrip() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("bin")).unwrap();
        fs::write(src.path().join("bin/app"), b"hello-binary").unwrap();
        apply_unix_mode(&src.path().join("bin/app"), 0o755).unwrap();
        fs::create_dir_all(src.path().join("target")).unwrap();
        fs::write(src.path().join("target/ignored.o"), b"skip me").unwrap();

        let out_dir = tempfile::tempdir().unwrap();
        let tgz = out_dir.path().join("pkg.tar.gz");
        let stats = pack_tar_gz(src.path(), &tgz, DEFAULT_SOURCE_EXCLUDES).unwrap();
        assert_eq!(stats.files_packed, 1);

        let unpacked = tempfile::tempdir().unwrap();
        extract_tar_gz(&tgz, unpacked.path(), 1024 * 1024).unwrap();
        assert_eq!(
            fs::read(unpacked.path().join("bin/app")).unwrap(),
            b"hello-binary"
        );
        assert!(!unpacked.path().join("target").exists());

        let zip_path = out_dir.path().join("pkg.zip");
        let zip_stats = pack_zip(src.path(), &zip_path, DEFAULT_SOURCE_EXCLUDES).unwrap();
        assert_eq!(zip_stats.files_packed, 1);
        let unpacked_zip = tempfile::tempdir().unwrap();
        extract_zip(&zip_path, unpacked_zip.path(), 1024 * 1024).unwrap();
        assert_eq!(
            fs::read(unpacked_zip.path().join("bin/app")).unwrap(),
            b"hello-binary"
        );
    }

    #[test]
    fn rejects_zip_slip_and_oversized_extraction() {
        assert!(matches!(
            sanitize_rel_path(Path::new("../escape")),
            Err(Error::UnsafeArchivePath(_))
        ));
        assert!(matches!(
            sanitize_rel_path(Path::new("/etc/passwd")),
            Err(Error::UnsafeArchivePath(_))
        ));

        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("big.bin"), vec![b'A'; 4096]).unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let tgz = out_dir.path().join("big.tar.gz");
        pack_tar_gz(src.path(), &tgz, &[]).unwrap();

        let dst = tempfile::tempdir().unwrap();
        assert!(matches!(
            extract_tar_gz(&tgz, dst.path(), 1024),
            Err(Error::SizeLimitExceeded { .. })
        ));
    }

    #[test]
    fn strip_components_unwraps_top_level_dir_for_tar_and_zip() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("acme-0.2.0-linux-x86_64/bin")).unwrap();
        fs::write(
            src.path().join("acme-0.2.0-linux-x86_64/bin/acme"),
            b"acme-elf",
        )
        .unwrap();

        let out = tempfile::tempdir().unwrap();
        let tgz = out.path().join("wrapped.tar.gz");
        pack_tar_gz(src.path(), &tgz, &[]).unwrap();
        let tgz_dst = tempfile::tempdir().unwrap();
        extract_tar_gz_with_strip(&tgz, tgz_dst.path(), 1024 * 1024, 1).unwrap();
        assert_eq!(
            fs::read(tgz_dst.path().join("bin/acme")).unwrap(),
            b"acme-elf"
        );
        assert!(!tgz_dst.path().join("acme-0.2.0-linux-x86_64").exists());

        let zip_path = out.path().join("wrapped.zip");
        pack_zip(src.path(), &zip_path, &[]).unwrap();
        let zip_dst = tempfile::tempdir().unwrap();
        extract_zip_with_strip(&zip_path, zip_dst.path(), 1024 * 1024, 1).unwrap();
        assert_eq!(
            fs::read(zip_dst.path().join("bin/acme")).unwrap(),
            b"acme-elf"
        );

        // Traversal MUST still be rejected even when strip_components > 0.
        assert!(matches!(
            sanitize_rel_path(Path::new("wrapper/../../escape")),
            Err(Error::UnsafeArchivePath(_))
        ));
    }

    #[test]
    fn pack_source_vendored_produces_relocatable_locked_archive() {
        let tmp = tempfile::tempdir().unwrap();
        // Create a tiny local git dependency and a consumer crate depending on it via git+file://
        let dep = tmp.path().join("private-dep");
        fs::create_dir_all(dep.join("src")).unwrap();
        fs::write(
            dep.join("Cargo.toml"),
            "[package]\nname = \"private-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(dep.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").unwrap();
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dep)
            .status()
            .unwrap();
        assert!(status.success());
        for args in [
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "user.name", "Test"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                Command::new("git")
                    .args(&args)
                    .current_dir(&dep)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        let app = tmp.path().join("app");
        fs::create_dir_all(app.join("src")).unwrap();
        fs::write(
            app.join("Cargo.toml"),
            format!(
                "[package]\nname = \"vendored-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nprivate-dep = {{ git = \"file://{}\" }}\n",
                dep.display()
            ),
        )
        .unwrap();
        fs::write(
            app.join("src/main.rs"),
            "fn main() { println!(\"answer={}\", private_dep::answer()); }\n",
        )
        .unwrap();

        // Generate Cargo.lock first while the local "private" git repo exists (no crates.io deps).
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile"])
                .current_dir(&app)
                .status()
                .unwrap()
                .success()
        );

        let out_tgz = tmp.path().join("vendored-src.tar.gz");
        let stats = pack_source_tar_gz_vendored(&app, &out_tgz).unwrap();
        assert!(stats.files_packed >= 4);
        // Repo working tree itself MUST remain untouched (no vendor/ created in repo).
        assert!(!app.join("vendor").exists());

        // Delete the original git repo completely to prove the vendored archive builds offline!
        fs::remove_dir_all(&dep).unwrap();

        let extracted = tmp.path().join("extracted");
        extract_tar_gz(&out_tgz, &extracted, 64 * 1024 * 1024).unwrap();
        assert!(extracted.join(".cargo/config.toml").is_file());
        assert!(extracted.join("vendor").is_dir());

        let stage = tmp.path().join("stage");
        let recipe = crate::manifest::BuildRecipe {
            kind: crate::manifest::BuildKind::CargoWorkspace,
            toolchain: None,
            profile: "dev".to_owned(),
            locked: true,
            offline: true,
            no_default_features: false,
            features: vec![],
            packages: vec![],
            bins: vec!["vendored-app".to_owned()],
            outputs: vec![crate::manifest::BuiltOutput {
                cargo_bin: "vendored-app".to_owned(),
                install_rel_path: "bin/vendored-app".to_owned(),
            }],
        };
        let layout = crate::manifest::PackageLayout {
            kind: crate::manifest::LayoutKind::SingleBinary,
            bins: vec![],
            desktop: None,
            healthcheck: None,
        };
        let limits = crate::builder::BuildLimits {
            max_jobs: Some(2),
            low_priority: false,
            build_root: Some(tmp.path().join("builds")),
            keep_on_failure: false,
        };
        crate::builder::build_from_source(&extracted, &recipe, &layout, "0.1.0", &stage, &limits)
            .unwrap();
        let bin = stage.join("bin/vendored-app");
        let out = Command::new(&bin).output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "answer=42");
    }
}
