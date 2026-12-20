use crate::archive::{apply_unix_mode, sanitize_rel_path};
use crate::error::{Error, Result};
use crate::manifest::{BuildKind, BuildRecipe, DesktopProjection, LayoutKind, PackageLayout};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resource and cleanup guardrails for on-device source builds.
#[derive(Clone, Debug)]
pub struct BuildLimits {
    /// Caps `CARGO_BUILD_JOBS` / `-j` so on-device builds don't starve the machine.
    pub max_jobs: Option<usize>,
    /// Runs `cargo` at lowered scheduling priority (`nice -n 19` on Unix).
    pub low_priority: bool,
    /// Optional explicit directory for temporary source + `CARGO_TARGET_DIR` (e.g. disk NVMe instead of RAM `/tmp`).
    pub build_root: Option<PathBuf>,
    /// Keep the temporary build workspace if `cargo` fails (default `false`: always clean up).
    pub keep_on_failure: bool,
}

impl Default for BuildLimits {
    fn default() -> Self {
        Self {
            max_jobs: Some(4),
            low_priority: true,
            build_root: None,
            keep_on_failure: false,
        }
    }
}

/// Summary returned after an on-device build finishes and cleans up its workspace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildReport {
    pub assembled_outputs: Vec<PathBuf>,
    pub workspace_cleaned: bool,
}

/// RAII cleanup guard ensuring temporary build trees (`target/` + extracted source)
/// are removed even on error or panic unless `keep_on_failure` is set.
struct TempBuildGuard {
    path: PathBuf,
    cleanup_on_drop: bool,
}

impl TempBuildGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cleanup_on_drop: true,
        }
    }

    fn disarm(&mut self) {
        self.cleanup_on_drop = false;
    }

    fn remove_now(mut self) -> Result<()> {
        self.cleanup_on_drop = false;
        if self.path.exists() {
            fs::remove_dir_all(&self.path).map_err(|e| Error::io_path(&self.path, e))?;
        }
        Ok(())
    }
}

impl Drop for TempBuildGuard {
    fn drop(&mut self) {
        if self.cleanup_on_drop && self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Compiles a verified, extracted source tree using a structured [`BuildRecipe`],
/// installs declared outputs into `output_stage_dir`, and cleans up all build artifacts.
///
/// The caller must have already verified the source archive signature and SHA-256.
pub fn build_from_source(
    source_dir: &Path,
    recipe: &BuildRecipe,
    layout: &PackageLayout,
    version: &str,
    output_stage_dir: &Path,
    limits: &BuildLimits,
) -> Result<BuildReport> {
    if recipe.outputs.is_empty() {
        return Err(Error::InvalidConfig(
            "build recipe must declare at least one output".to_owned(),
        ));
    }
    match recipe.kind {
        BuildKind::CargoWorkspace => {}
    }

    let workspace_parent = match &limits.build_root {
        Some(dir) => {
            fs::create_dir_all(dir).map_err(|e| Error::io_path(dir, e))?;
            dir.clone()
        }
        None => output_stage_dir
            .parent()
            .unwrap_or(output_stage_dir)
            .to_path_buf(),
    };
    let build_tmp = tempfile::Builder::new()
        .prefix("hedge-build-")
        .tempdir_in(&workspace_parent)
        .map_err(|e| Error::io_path(&workspace_parent, e))?;
    let build_work_path = build_tmp.keep();
    let target_dir = build_work_path.join("target");
    fs::create_dir_all(&target_dir).map_err(|e| Error::io_path(&target_dir, e))?;
    let mut guard = TempBuildGuard::new(build_work_path);

    let mut cmd = build_cargo_command(source_dir, &target_dir, recipe, limits);
    let output = cmd
        .output()
        .map_err(|e| Error::BuildFailed(format!("failed to spawn cargo: {e}")))?;
    if !output.status.success() {
        if limits.keep_on_failure {
            guard.disarm();
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: String = stderr
            .lines()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        return Err(Error::BuildFailed(format!(
            "cargo exited with {}: {}",
            output.status, tail
        )));
    }

    let profile_dir = match recipe.profile.as_str() {
        "dev" | "debug" => target_dir.join("debug"),
        other => target_dir.join(other),
    };

    fs::create_dir_all(output_stage_dir).map_err(|e| Error::io_path(output_stage_dir, e))?;
    let mut assembled_outputs = Vec::with_capacity(recipe.outputs.len());

    for out in &recipe.outputs {
        let bin_filename = format!("{}{}", out.cargo_bin, std::env::consts::EXE_SUFFIX);
        let built_bin = profile_dir.join(&bin_filename);
        if !built_bin.is_file() {
            return Err(Error::BuildFailed(format!(
                "expected built binary missing: {}",
                built_bin.display()
            )));
        }
        let rel = sanitize_rel_path(Path::new(&out.install_rel_path))?;
        let dest = output_stage_dir.join(&rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
        }
        fs::copy(&built_bin, &dest).map_err(|e| Error::io_path(&dest, e))?;
        apply_unix_mode(&dest, 0o755)?;
        assembled_outputs.push(rel);
    }

    if layout.kind == LayoutKind::MacAppBundle
        && let Some(desktop) = &layout.desktop
    {
        assemble_macos_app_bundle(
            output_stage_dir,
            Some(source_dir),
            desktop,
            &assembled_outputs,
            version,
        )?;
    }

    guard.remove_now()?;
    Ok(BuildReport {
        assembled_outputs,
        workspace_cleaned: true,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ResolvedCargo {
    exe: PathBuf,
    child_path: OsString,
    is_rustup_proxy: bool,
}

fn candidate_toolchain_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(h) = home {
        dirs.push(h.join(".cargo").join("bin"));
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        dirs.push(PathBuf::from("/usr/local/bin"));
    }
    dirs
}

fn is_rustup_proxy_dir(dir: &Path) -> bool {
    let rustup_name = format!("rustup{}", std::env::consts::EXE_SUFFIX);
    dir.join(rustup_name).is_file()
}

fn resolve_cargo_in(
    cargo_env: Option<&OsStr>,
    current_path: Option<&OsStr>,
    home: Option<&Path>,
    wants_toolchain_pin: bool,
) -> ResolvedCargo {
    let cargo_name = format!("cargo{}", std::env::consts::EXE_SUFFIX);
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(path_val) = current_path {
        search_dirs.extend(std::env::split_paths(path_val));
    }
    for dir in candidate_toolchain_dirs(home) {
        if !search_dirs.contains(&dir) {
            search_dirs.push(dir);
        }
    }

    let cargo_env_path = cargo_env
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_file());

    let mut chosen_exe: Option<PathBuf> = None;
    let mut chosen_is_proxy = false;

    // When a toolchain pin is requested (`+1.100.1`), prefer a rustup-managed `cargo` shim
    // (which has a sibling `rustup` binary) over a toolchain-internal `CARGO` env binary.
    if !wants_toolchain_pin && let Some(env_bin) = &cargo_env_path {
        chosen_is_proxy = env_bin.parent().is_some_and(is_rustup_proxy_dir);
        chosen_exe = Some(env_bin.clone());
    }

    if chosen_exe.is_none() {
        for dir in &search_dirs {
            let cand = dir.join(&cargo_name);
            if cand.is_file() {
                let proxy = is_rustup_proxy_dir(dir);
                if wants_toolchain_pin && !proxy {
                    if chosen_exe.is_none() {
                        chosen_exe = Some(cand);
                    }
                    continue;
                }
                chosen_exe = Some(cand);
                chosen_is_proxy = proxy;
                break;
            }
        }
    }

    if chosen_exe.is_none()
        && let Some(env_bin) = cargo_env_path
    {
        chosen_is_proxy = env_bin.parent().is_some_and(is_rustup_proxy_dir);
        chosen_exe = Some(env_bin);
    }

    let exe = chosen_exe.unwrap_or_else(|| PathBuf::from(&cargo_name));

    let mut path_entries: Vec<PathBuf> = Vec::new();
    if let Some(parent) = exe.parent()
        && !parent.as_os_str().is_empty()
    {
        path_entries.push(parent.to_path_buf());
    }
    for dir in search_dirs {
        if !path_entries.contains(&dir) {
            path_entries.push(dir);
        }
    }
    #[cfg(unix)]
    for fallback in ["/usr/bin", "/bin"] {
        let p = PathBuf::from(fallback);
        if !path_entries.contains(&p) {
            path_entries.push(p);
        }
    }

    let child_path = std::env::join_paths(&path_entries)
        .unwrap_or_else(|_| current_path.map(OsStr::to_os_string).unwrap_or_default());

    ResolvedCargo {
        exe,
        child_path,
        is_rustup_proxy: chosen_is_proxy,
    }
}

fn resolve_live_cargo(wants_toolchain_pin: bool) -> ResolvedCargo {
    let cargo_env = std::env::var_os("CARGO");
    let current_path = std::env::var_os("PATH");
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    resolve_cargo_in(
        cargo_env.as_deref(),
        current_path.as_deref(),
        home.as_deref(),
        wants_toolchain_pin,
    )
}

fn build_cargo_command(
    source_dir: &Path,
    target_dir: &Path,
    recipe: &BuildRecipe,
    limits: &BuildLimits,
) -> Command {
    let wants_pin = recipe
        .toolchain
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty() && !s.contains(char::is_whitespace));
    let resolved = resolve_live_cargo(wants_pin);

    let mut args: Vec<String> = Vec::new();
    if resolved.is_rustup_proxy
        && let Some(tc) = &recipe.toolchain
    {
        let trimmed = tc.trim();
        if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) {
            args.push(format!("+{trimmed}"));
        }
    }
    args.push("build".to_owned());
    if recipe.profile == "release" {
        args.push("--release".to_owned());
    } else if recipe.profile != "dev" && recipe.profile != "debug" {
        args.push("--profile".to_owned());
        args.push(recipe.profile.clone());
    }
    if recipe.locked {
        args.push("--locked".to_owned());
    }
    if recipe.offline {
        args.push("--offline".to_owned());
    }
    if recipe.no_default_features {
        args.push("--no-default-features".to_owned());
    }
    if !recipe.features.is_empty() {
        args.push("--features".to_owned());
        args.push(recipe.features.join(","));
    }
    for pkg in &recipe.packages {
        args.push("-p".to_owned());
        args.push(pkg.clone());
    }
    for bin in &recipe.bins {
        args.push("--bin".to_owned());
        args.push(bin.clone());
    }

    #[cfg(unix)]
    let mut cmd = if limits.low_priority {
        let mut c = Command::new("nice");
        c.args(["-n", "19"]).arg(&resolved.exe);
        c
    } else {
        Command::new(&resolved.exe)
    };

    #[cfg(not(unix))]
    let mut cmd = Command::new(&resolved.exe);

    cmd.args(&args)
        .current_dir(source_dir)
        .env("PATH", &resolved.child_path)
        .env("CARGO_TARGET_DIR", target_dir);
    if let Some(jobs) = limits.max_jobs {
        cmd.env("CARGO_BUILD_JOBS", jobs.max(1).to_string());
    }
    cmd
}

/// Assembles a launchable macOS `.app` bundle inside `stage_dir/<App.app>`, copying built
/// binaries into `Contents/MacOS/`, optional icon assets into `Contents/Resources/`, writing
/// `Contents/Info.plist`, and ad-hoc code signing the bundle on macOS (`codesign --force --deep --sign -`).
pub fn assemble_macos_app_bundle(
    stage_dir: &Path,
    source_dir: Option<&Path>,
    desktop: &DesktopProjection,
    assembled_outputs: &[PathBuf],
    version: &str,
) -> Result<PathBuf> {
    let app_name = desktop.macos_app_name.as_deref().unwrap_or("App.app");
    let clean_app = sanitize_rel_path(Path::new(app_name))?;
    let bundle_dir = stage_dir.join(&clean_app);
    let contents_dir = bundle_dir.join("Contents");
    let macos_dir = contents_dir.join("MacOS");
    let resources_dir = contents_dir.join("Resources");
    fs::create_dir_all(&macos_dir).map_err(|e| Error::io_path(&macos_dir, e))?;
    fs::create_dir_all(&resources_dir).map_err(|e| Error::io_path(&resources_dir, e))?;

    let macos_rel_prefix = clean_app.join("Contents").join("MacOS");

    for rel in assembled_outputs {
        if rel.starts_with(&macos_rel_prefix) {
            continue;
        }
        let src = stage_dir.join(rel);
        if !src.is_file() {
            continue;
        }
        let Some(fname) = rel.file_name() else {
            continue;
        };
        let dest = macos_dir.join(fname);
        fs::copy(&src, &dest).map_err(|e| Error::io_path(&dest, e))?;
        apply_unix_mode(&dest, 0o755)?;
    }

    let exec_rel = sanitize_rel_path(Path::new(&desktop.exec_rel_path))?;
    let exec_name = exec_rel
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            Error::InvalidConfig(format!(
                "invalid desktop exec_rel_path: {}",
                desktop.exec_rel_path
            ))
        })?;
    let bundle_exec = macos_dir.join(exec_name);
    if !bundle_exec.is_file() {
        let stage_exec = stage_dir.join(&exec_rel);
        if stage_exec.is_file() {
            fs::copy(&stage_exec, &bundle_exec).map_err(|e| Error::io_path(&bundle_exec, e))?;
            apply_unix_mode(&bundle_exec, 0o755)?;
        } else {
            return Err(Error::BuildFailed(format!(
                "macOS app bundle executable missing: expected {} or {}",
                bundle_exec.display(),
                stage_exec.display()
            )));
        }
    }

    let mut icon_file_name: Option<String> = None;
    if let Some(icon_rel) = &desktop.icon_rel_path {
        let icon_clean = sanitize_rel_path(Path::new(icon_rel))?;
        let candidate = [
            Some(stage_dir.join(&icon_clean)),
            source_dir.map(|s| s.join(&icon_clean)),
        ]
        .into_iter()
        .flatten()
        .find(|p| p.is_file());
        if let Some(src_icon) = candidate
            && let Some(fname) = icon_clean.file_name().and_then(|s| s.to_str())
        {
            let dest_icon = resources_dir.join(fname);
            fs::copy(&src_icon, &dest_icon).map_err(|e| Error::io_path(&dest_icon, e))?;
            icon_file_name = Some(fname.to_owned());
        }
    }

    write_macos_info_plist_with_icon(stage_dir, desktop, version, icon_file_name.as_deref())?;

    #[cfg(target_os = "macos")]
    adhoc_codesign_macos_bundle(&bundle_dir)?;

    Ok(bundle_dir)
}

#[cfg(target_os = "macos")]
fn adhoc_codesign_macos_bundle(bundle_dir: &Path) -> Result<()> {
    let codesign = Path::new("/usr/bin/codesign");
    if !codesign.is_file() {
        return Ok(());
    }
    let output = Command::new(codesign)
        .args(["--force", "--deep", "--sign", "-"])
        .arg(bundle_dir)
        .output()
        .map_err(|e| Error::BuildFailed(format!("failed to invoke codesign: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::BuildFailed(format!(
            "codesign failed for {} ({}): {}",
            bundle_dir.display(),
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}

/// Generates a minimal, valid macOS `Info.plist` inside `<stage>/<App.app>/Contents/Info.plist`.
pub fn write_macos_info_plist(
    stage_dir: &Path,
    desktop: &DesktopProjection,
    version: &str,
) -> Result<PathBuf> {
    write_macos_info_plist_with_icon(stage_dir, desktop, version, None)
}

fn write_macos_info_plist_with_icon(
    stage_dir: &Path,
    desktop: &DesktopProjection,
    version: &str,
    icon_file: Option<&str>,
) -> Result<PathBuf> {
    let app_name = desktop.macos_app_name.as_deref().unwrap_or("App.app");
    let clean_app = sanitize_rel_path(Path::new(app_name))?;
    let contents_dir = stage_dir.join(&clean_app).join("Contents");
    fs::create_dir_all(&contents_dir).map_err(|e| Error::io_path(&contents_dir, e))?;

    let exec_name = Path::new(&desktop.exec_rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app");

    let icon_xml = match icon_file {
        Some(name) => format!(
            "  <key>CFBundleIconFile</key>\n  <string>{}</string>\n",
            xml_escape(name)
        ),
        None => String::new(),
    };

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>{display}</string>
  <key>CFBundleExecutable</key>
  <string>{exec}</string>
  <key>CFBundleIdentifier</key>
  <string>{bundle_id}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>{display}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>{version}</string>
  <key>CFBundleVersion</key>
  <string>{version}</string>
{icon_xml}  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
"#,
        display = xml_escape(&desktop.display_name),
        exec = xml_escape(exec_name),
        bundle_id = xml_escape(&desktop.bundle_id),
        version = xml_escape(version),
    );

    let plist_path = contents_dir.join("Info.plist");
    fs::write(&plist_path, plist).map_err(|e| Error::io_path(&plist_path, e))?;
    Ok(plist_path)
}

pub(crate) fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::BuiltOutput;

    #[test]
    fn builds_tiny_cargo_project_and_cleans_target_dir() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("src")).unwrap();
        fs::write(
            src.path().join("Cargo.toml"),
            r#"[package]
name = "tiny-demo"
version = "0.1.0"
edition = "2024"
"#,
        )
        .unwrap();
        fs::write(
            src.path().join("src/main.rs"),
            r#"fn main() { println!("tiny-demo 0.1.0"); }"#,
        )
        .unwrap();

        let stage = tempfile::tempdir().unwrap();
        let build_root = tempfile::tempdir().unwrap();
        let recipe = BuildRecipe {
            kind: BuildKind::CargoWorkspace,
            toolchain: None,
            profile: "dev".to_owned(),
            locked: false,
            offline: true,
            no_default_features: false,
            features: vec![],
            packages: vec![],
            bins: vec!["tiny-demo".to_owned()],
            outputs: vec![BuiltOutput {
                cargo_bin: "tiny-demo".to_owned(),
                install_rel_path: "bin/tiny-demo".to_owned(),
            }],
        };
        let layout = PackageLayout {
            kind: LayoutKind::SingleBinary,
            bins: vec![],
            desktop: None,
            healthcheck: None,
        };
        let limits = BuildLimits {
            max_jobs: Some(2),
            low_priority: false,
            build_root: Some(build_root.path().to_path_buf()),
            keep_on_failure: false,
        };

        let report =
            build_from_source(src.path(), &recipe, &layout, "0.1.0", stage.path(), &limits)
                .unwrap();
        assert!(report.workspace_cleaned);
        assert!(stage.path().join("bin/tiny-demo").is_file());

        // Temporary build directory with target/ must be completely removed.
        let remaining: Vec<_> = fs::read_dir(build_root.path()).unwrap().collect();
        assert!(
            remaining.is_empty(),
            "expected build_root to be cleaned up, found {remaining:?}"
        );
    }

    #[test]
    fn resolves_cargo_from_home_when_launchservices_path_is_stripped() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        let cargo_bin = fake_home.join(".cargo/bin");
        fs::create_dir_all(&cargo_bin).unwrap();
        let cargo_exe = cargo_bin.join(format!("cargo{}", std::env::consts::EXE_SUFFIX));
        let rustup_exe = cargo_bin.join(format!("rustup{}", std::env::consts::EXE_SUFFIX));
        fs::write(&cargo_exe, b"fake-cargo").unwrap();
        fs::write(&rustup_exe, b"fake-rustup").unwrap();

        // Simulate macOS GUI LaunchServices minimal PATH (no ~/.cargo/bin).
        let minimal_path = OsStr::new("/usr/bin:/bin");
        let resolved = resolve_cargo_in(None, Some(minimal_path), Some(&fake_home), true);
        assert_eq!(resolved.exe, cargo_exe);
        assert!(resolved.is_rustup_proxy);
        let child_dirs: Vec<PathBuf> = std::env::split_paths(&resolved.child_path).collect();
        assert!(child_dirs.contains(&cargo_bin));

        // Without sibling `rustup` (e.g. Homebrew `brew install rust`), proxy flag must be false
        // so `+<toolchain>` is not passed to a non-rustup `cargo`.
        fs::remove_file(&rustup_exe).unwrap();
        let non_proxy = resolve_cargo_in(None, Some(minimal_path), Some(&fake_home), true);
        assert_eq!(non_proxy.exe, cargo_exe);
        assert!(!non_proxy.is_rustup_proxy);
    }

    #[test]
    fn mac_app_bundle_build_assembles_executable_icon_and_plist() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("src/bin")).unwrap();
        fs::create_dir_all(src.path().join("assets")).unwrap();
        fs::write(src.path().join("assets/demo.icns"), b"fake-icns-bytes").unwrap();
        fs::write(
            src.path().join("Cargo.toml"),
            r#"[package]
name = "mac-demo"
version = "0.1.0"
edition = "2024"
"#,
        )
        .unwrap();
        fs::write(
            src.path().join("src/main.rs"),
            r#"fn main() { println!("mac-demo 0.1.0"); }"#,
        )
        .unwrap();
        fs::write(
            src.path().join("src/bin/mac-helper.rs"),
            r#"fn main() { println!("mac-helper ok"); }"#,
        )
        .unwrap();

        let stage = tempfile::tempdir().unwrap();
        let build_root = tempfile::tempdir().unwrap();
        let recipe = BuildRecipe {
            kind: BuildKind::CargoWorkspace,
            toolchain: None,
            profile: "dev".to_owned(),
            locked: false,
            offline: true,
            no_default_features: false,
            features: vec![],
            packages: vec![],
            bins: vec!["mac-demo".to_owned(), "mac-helper".to_owned()],
            outputs: vec![
                BuiltOutput {
                    cargo_bin: "mac-demo".to_owned(),
                    install_rel_path: "bin/mac-demo".to_owned(),
                },
                BuiltOutput {
                    cargo_bin: "mac-helper".to_owned(),
                    install_rel_path: "bin/mac-helper".to_owned(),
                },
            ],
        };
        let layout = PackageLayout {
            kind: LayoutKind::MacAppBundle,
            bins: vec![],
            desktop: Some(DesktopProjection {
                display_name: "Mac Demo".to_owned(),
                summary: "Demo bundle".to_owned(),
                bundle_id: "com.example.MacDemo".to_owned(),
                exec_rel_path: "bin/mac-demo".to_owned(),
                icon_rel_path: Some("assets/demo.icns".to_owned()),
                macos_app_name: Some("MacDemo.app".to_owned()),
                categories: vec![],
                mime_types: vec![],
            }),
            healthcheck: None,
        };
        let limits = BuildLimits {
            max_jobs: Some(2),
            low_priority: false,
            build_root: Some(build_root.path().to_path_buf()),
            keep_on_failure: false,
        };

        let report =
            build_from_source(src.path(), &recipe, &layout, "0.2.1", stage.path(), &limits)
                .unwrap();
        assert!(report.workspace_cleaned);

        let bundle = stage.path().join("MacDemo.app");
        let bundle_exec = bundle.join("Contents/MacOS/mac-demo");
        let bundle_helper = bundle.join("Contents/MacOS/mac-helper");
        let plist_path = bundle.join("Contents/Info.plist");
        let icon_path = bundle.join("Contents/Resources/demo.icns");
        assert!(
            bundle_exec.is_file(),
            "executable must live in Contents/MacOS"
        );
        assert!(
            bundle_helper.is_file(),
            "sibling helper binary must also be bundled in Contents/MacOS"
        );
        assert!(plist_path.is_file());
        assert!(icon_path.is_file());

        let plist = fs::read_to_string(&plist_path).unwrap();
        assert!(plist.contains("<string>mac-demo</string>"));
        assert!(plist.contains("<string>demo.icns</string>"));
        assert!(plist.contains("<string>0.2.1</string>"));

        let out = Command::new(&bundle_exec).output().unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "mac-demo 0.1.0"
        );
        let helper_out = Command::new(&bundle_helper).output().unwrap();
        assert!(helper_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&helper_out.stdout).trim(),
            "mac-helper ok"
        );

        #[cfg(target_os = "macos")]
        {
            let verify = Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&bundle)
                .output()
                .unwrap();
            assert!(
                verify.status.success(),
                "codesign verify failed: {}",
                String::from_utf8_lossy(&verify.stderr)
            );
        }
    }
}
