#![allow(
    clippy::print_stdout,
    reason = "CLI writes human/JSON command output to stdout"
)]

use clap::{Parser, Subcommand, ValueEnum};
use hedge::{
    AppSpec, ArchiveFormat, Artifact, ArtifactStrategy, CheckOutcome, CleanupPolicy, InstallStore,
    KeyRing, ProjectionTargets, ReleaseChannel, ReleaseManifest, SignatureEnvelope, SigningKeyPair,
    SourcePackage, StoreConsistency, StorefrontTarget, TagAnnotation, TrustedKey, Updater,
    UpdaterConfig, Version, VersionBump,
};
use hedge_core::{
    MANIFEST_SCHEMA_VERSION, classify_semver_tag, generate_storefronts, inspect_usage,
    next_channel_serial, pack_source_tar_gz, pack_source_tar_gz_vendored, pack_tar_gz, pack_zip,
    plan_stable_tag, plan_testing_tag, run_cleanup, sha256_reader,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "hedge",
    version,
    about = "Maintainer, x86 CI, and cleanup CLI for hedge per-app updaters"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an Ed25519 signing keypair (0600 private key + public key JSON).
    Keygen {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Pack a built directory into a deterministic .tar.gz or .zip archive and print SHA-256 + size.
    Pack {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = PackFormat::TarGz)]
        format: PackFormat,
    },
    /// Pack an x86-tested Rust repository into a clean source .tar.gz (excluding .git and target/).
    /// Pass --vendor to include `vendor/` and `.cargo/config.toml` for offline / private-repo builds.
    PackSource {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        vendor: bool,
    },
    /// Assemble a release.json manifest from hedge.toml, prebuilt artifacts, and/or a source package.
    Manifest {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        serial: u64,
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long, default_value_t = 30)]
        expires_days: u64,
        #[arg(long)]
        rollback: bool,
        #[arg(long)]
        notes: Option<String>,
        /// Prebuilt artifacts as `target=url=sha256=size=format[=strip_components]` (repeatable).
        #[arg(long = "artifact")]
        artifacts: Vec<String>,
        /// Prebuilt artifact files hashed automatically: `target=local_path=url=format[=strip_components]`.
        #[arg(long = "artifact-file")]
        artifact_files: Vec<String>,
        /// Signed source archive as `url=sha256=size` (uses `source_recipe` from hedge.toml).
        #[arg(long)]
        source: Option<String>,
        /// Source archive file hashed automatically: `local_path=url` (uses `source_recipe` from hedge.toml).
        #[arg(long = "source-file")]
        source_file: Option<String>,
        /// Mark the source recipe `offline = true` (use with `pack-source --vendor`).
        #[arg(long)]
        offline_source: bool,
        #[arg(long)]
        commit: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a release.json manifest with a private key file (never passed in argv).
    Sign {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a release.json + release.json.sig offline against a trusted public key JSON file.
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        sig: PathBuf,
        #[arg(long)]
        pubkey_file: PathBuf,
    },
    /// Generate Homebrew Cask/Formula, Winget, Flatpak, and bootstrap installer files from one release.json.
    Storefront {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, value_enum, value_delimiter = ',')]
        targets: Vec<CliStorefrontTarget>,
    },
    /// Deploy or update an app on this device from a signed feed (prebuilt or on-device source build) and clean up.
    Deploy {
        #[arg(long)]
        app_id: String,
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long, default_value = "0.0.0")]
        current_version: String,
        #[arg(long)]
        feed_url: Option<String>,
        /// Optional local directory feed for offline / air-gapped deploys.
        #[arg(long)]
        local_feed: Option<PathBuf>,
        #[arg(long)]
        pubkey_file: PathBuf,
        #[arg(long)]
        install_root: PathBuf,
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        #[arg(long)]
        applications_dir: Option<PathBuf>,
        #[arg(long)]
        macos_apps_dir: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliStrategy::PreferPrebuilt)]
        strategy: CliStrategy,
        #[arg(long)]
        max_jobs: Option<usize>,
        #[arg(long)]
        build_root: Option<PathBuf>,
        #[arg(long)]
        keep_previous: Option<usize>,
        #[arg(long)]
        allow_loopback_http: bool,
        /// Explicitly allow switching channels (e.g. `stable` <-> `testing`), while still
        /// enforcing the target channel's monotonic serial floor and signature verification.
        #[arg(long)]
        switch_channel: bool,
    },
    /// Inspect installed version, active channel, per-channel serial floors, consistency, and disk usage.
    Status {
        #[arg(long)]
        install_root: PathBuf,
    },
    /// Plan the next trunk-based SemVer Git tag (`vX.Y.Z-build.N` for testing, `vX.Y.Z` for stable)
    /// and monotonic per-channel serial from existing tags merged into `main`.
    TagPlan {
        #[arg(long, value_enum)]
        channel: CliReleaseChannel,
        #[arg(long, value_enum, default_value_t = CliVersionBump::Auto)]
        bump: CliVersionBump,
        #[arg(long)]
        source_version: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        tags_file: Option<PathBuf>,
        #[arg(long)]
        annotations_file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        prev_serial: u64,
    },
    /// Classify a SemVer Git tag (`vX.Y.Z-build.N` / `vX.Y.Z-testing.N` -> testing, `vX.Y.Z` -> stable).
    TagClassify {
        #[arg(long)]
        tag: String,
    },
    /// Strictly validate an annotated Git tag's JSON payload against version, commit SHA, and channel.
    TagVerify {
        #[arg(long)]
        annotation_file: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        sha: String,
        #[arg(long, value_enum)]
        channel: CliReleaseChannel,
    },
    /// Roll back an installed app to its recorded previous version.
    Rollback {
        #[arg(long)]
        install_root: PathBuf,
    },
    /// Repair an interrupted activation (re-point `current`, clean stale temp links, and optionally re-sync projections).
    Recover {
        #[arg(long)]
        install_root: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        #[arg(long)]
        applications_dir: Option<PathBuf>,
        #[arg(long)]
        macos_apps_dir: Option<PathBuf>,
    },
    /// Inspect disk usage and prune old versions / staging / build trees inside an app's hedge install root.
    Cleanup {
        #[arg(long)]
        install_root: PathBuf,
        #[arg(long, default_value_t = 1)]
        keep_previous: usize,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum PackFormat {
    TarGz,
    Zip,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliStorefrontTarget {
    Cask,
    Formula,
    Winget,
    Flatpak,
    Installers,
}

impl From<CliStorefrontTarget> for StorefrontTarget {
    fn from(value: CliStorefrontTarget) -> Self {
        match value {
            CliStorefrontTarget::Cask => Self::HomebrewCask,
            CliStorefrontTarget::Formula => Self::HomebrewFormula,
            CliStorefrontTarget::Winget => Self::Winget,
            CliStorefrontTarget::Flatpak => Self::Flatpak,
            CliStorefrontTarget::Installers => Self::InstallScripts,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliStrategy {
    PreferPrebuilt,
    PrebuiltOnly,
    SourceOnly,
}

impl From<CliStrategy> for ArtifactStrategy {
    fn from(value: CliStrategy) -> Self {
        match value {
            CliStrategy::PreferPrebuilt => Self::PreferPrebuilt,
            CliStrategy::PrebuiltOnly => Self::PrebuiltOnly,
            CliStrategy::SourceOnly => Self::SourceOnly,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliReleaseChannel {
    Testing,
    Stable,
}

impl From<CliReleaseChannel> for ReleaseChannel {
    fn from(value: CliReleaseChannel) -> Self {
        match value {
            CliReleaseChannel::Testing => Self::Testing,
            CliReleaseChannel::Stable => Self::Stable,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliVersionBump {
    Auto,
    Patch,
    Minor,
    Major,
}

impl From<CliVersionBump> for VersionBump {
    fn from(value: CliVersionBump) -> Self {
        match value {
            CliVersionBump::Auto => Self::Auto,
            CliVersionBump::Patch => Self::Patch,
            CliVersionBump::Minor => Self::Minor,
            CliVersionBump::Major => Self::Major,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("hedge error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Keygen { key_id, out_dir } => {
            fs::create_dir_all(&out_dir)
                .map_err(|e| format!("create {}: {e}", out_dir.display()))?;
            let kp = SigningKeyPair::generate(&key_id).map_err(|e| e.to_string())?;
            let priv_path = out_dir.join(format!("{key_id}.private.json"));
            let pub_path = out_dir.join(format!("{key_id}.public.json"));

            let priv_bytes = serde_json::to_vec_pretty(&kp).map_err(|e| e.to_string())?;
            write_private_file(&priv_path, &priv_bytes)?;
            let pub_bytes =
                serde_json::to_vec_pretty(&kp.trusted_key()).map_err(|e| e.to_string())?;
            fs::write(&pub_path, pub_bytes)
                .map_err(|e| format!("write {}: {e}", pub_path.display()))?;

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "key_id": kp.key_id,
                    "public_key_hex": kp.public_key_hex,
                    "private_key_file": priv_path,
                    "public_key_file": pub_path,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Pack { input, out, format } => {
            let stats = match format {
                PackFormat::TarGz => pack_tar_gz(&input, &out, &[]).map_err(|e| e.to_string())?,
                PackFormat::Zip => pack_zip(&input, &out, &[]).map_err(|e| e.to_string())?,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": stats.path,
                    "size": stats.size,
                    "sha256": stats.sha256,
                    "files_packed": stats.files_packed,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::PackSource { repo, out, vendor } => {
            let stats = if vendor {
                pack_source_tar_gz_vendored(&repo, &out).map_err(|e| e.to_string())?
            } else {
                pack_source_tar_gz(&repo, &out).map_err(|e| e.to_string())?
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": stats.path,
                    "size": stats.size,
                    "sha256": stats.sha256,
                    "files_packed": stats.files_packed,
                    "vendored": vendor,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Manifest {
            config,
            version,
            serial,
            channel,
            expires_days,
            rollback,
            notes,
            artifacts,
            artifact_files,
            source,
            source_file,
            offline_source,
            commit,
            out,
        } => {
            let spec = load_app_spec(&config)?;
            let parsed_ver = Version::parse(&version).map_err(|e| e.to_string())?;
            let now = now_unix();
            let expires_at = now.saturating_add((expires_days as i64).saturating_mul(86_400));

            let mut artifact_map = BTreeMap::new();
            for raw in artifacts {
                let (target, art) = parse_artifact_arg(&raw)?;
                artifact_map.insert(target, art);
            }
            for raw in artifact_files {
                let (target, art) = parse_artifact_file_arg(&raw)?;
                artifact_map.insert(target, art);
            }

            let source_pkg = match (source, source_file) {
                (Some(_), Some(_)) => {
                    return Err("pass only one of --source or --source-file".to_owned());
                }
                (Some(raw_src), None) => {
                    let mut recipe = spec.source_recipe.clone().ok_or_else(|| {
                        "hedge.toml must define [source_recipe] when --source is passed".to_owned()
                    })?;
                    if offline_source {
                        recipe.offline = true;
                    }
                    let (url, sha256, size) = parse_source_arg(&raw_src)?;
                    Some(SourcePackage {
                        url,
                        sha256,
                        size,
                        commit,
                        recipe,
                    })
                }
                (None, Some(raw_src_file)) => {
                    let mut recipe = spec.source_recipe.clone().ok_or_else(|| {
                        "hedge.toml must define [source_recipe] when --source-file is passed"
                            .to_owned()
                    })?;
                    if offline_source {
                        recipe.offline = true;
                    }
                    let (url, sha256, size) = parse_source_file_arg(&raw_src_file)?;
                    Some(SourcePackage {
                        url,
                        sha256,
                        size,
                        commit,
                        recipe,
                    })
                }
                (None, None) => None,
            };

            let manifest = ReleaseManifest {
                schema: MANIFEST_SCHEMA_VERSION,
                app_id: spec.app_id,
                version: parsed_ver.canonical(),
                serial,
                channel,
                published_at: now,
                expires_at,
                rollback,
                release_notes: notes,
                artifacts: artifact_map,
                source: source_pkg,
                layout: spec.layout,
            };

            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let raw = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
            fs::write(&out, raw).map_err(|e| format!("write {}: {e}", out.display()))?;
            println!("wrote manifest to {}", out.display());
            Ok(())
        }
        Command::Sign {
            manifest,
            key_file,
            out,
        } => {
            let raw_manifest =
                fs::read(&manifest).map_err(|e| format!("read {}: {e}", manifest.display()))?;
            let raw_key =
                fs::read(&key_file).map_err(|e| format!("read {}: {e}", key_file.display()))?;
            let kp: SigningKeyPair =
                serde_json::from_slice(&raw_key).map_err(|e| format!("parse key: {e}"))?;
            let sig = kp.sign_manifest(&raw_manifest).map_err(|e| e.to_string())?;
            let sig_bytes = serde_json::to_vec_pretty(&sig).map_err(|e| e.to_string())?;
            fs::write(&out, sig_bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
            println!("signed {} with key_id {}", out.display(), sig.key_id);
            Ok(())
        }
        Command::Verify {
            manifest,
            sig,
            pubkey_file,
        } => {
            let raw_manifest =
                fs::read(&manifest).map_err(|e| format!("read {}: {e}", manifest.display()))?;
            let raw_sig = fs::read(&sig).map_err(|e| format!("read {}: {e}", sig.display()))?;
            let envelope: SignatureEnvelope =
                serde_json::from_slice(&raw_sig).map_err(|e| format!("parse sig: {e}"))?;
            let trusted = load_trusted_keys(&pubkey_file)?;
            let ring = KeyRing::from_trusted(&trusted).map_err(|e| e.to_string())?;
            ring.verify_manifest(&raw_manifest, &envelope)
                .map_err(|e| e.to_string())?;
            let parsed: ReleaseManifest =
                serde_json::from_slice(&raw_manifest).map_err(|e| e.to_string())?;
            println!(
                "verified {} {} (channel={}, serial={}, key_id={})",
                parsed.app_id, parsed.version, parsed.channel, parsed.serial, envelope.key_id
            );
            Ok(())
        }
        Command::Storefront {
            config,
            manifest,
            out_dir,
            targets,
        } => {
            let spec = load_app_spec(&config)?;
            let raw =
                fs::read(&manifest).map_err(|e| format!("read {}: {e}", manifest.display()))?;
            let rel: ReleaseManifest = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let chosen: Vec<StorefrontTarget> = if targets.is_empty() {
                vec![StorefrontTarget::InstallScripts]
            } else {
                targets.into_iter().map(Into::into).collect()
            };
            let generated =
                generate_storefronts(&spec, &rel, &chosen).map_err(|e| e.to_string())?;
            for file in &generated {
                let dest = out_dir.join(&file.rel_path);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&dest, &file.content)
                    .map_err(|e| format!("write {}: {e}", dest.display()))?;
                println!("generated {}", dest.display());
            }
            Ok(())
        }
        Command::Deploy {
            app_id,
            channel,
            current_version,
            feed_url,
            local_feed,
            pubkey_file,
            install_root,
            bin_dir,
            applications_dir,
            macos_apps_dir,
            strategy,
            max_jobs,
            build_root,
            keep_previous,
            allow_loopback_http,
            switch_channel,
        } => {
            let resolved_feed_url = match (feed_url, &local_feed) {
                (Some(url), _) => url,
                (None, Some(_)) => "https://local-feed.invalid".to_owned(),
                (None, None) => {
                    return Err("either --feed-url or --local-feed must be specified".to_owned());
                }
            };
            let cur_ver = Version::parse(&current_version).map_err(|e| e.to_string())?;
            let trusted = load_trusted_keys(&pubkey_file)?;
            let mut cfg = UpdaterConfig::new(
                app_id,
                channel.clone(),
                cur_ver,
                resolved_feed_url,
                trusted,
                install_root,
            );
            cfg.local_feed_dir = local_feed;
            cfg.strategy = strategy.into();
            cfg.http.allow_loopback_http = allow_loopback_http;
            cfg.projections.bin_dir = bin_dir;
            cfg.projections.applications_dir = applications_dir;
            cfg.projections.macos_apps_dir = macos_apps_dir;
            if let Some(j) = max_jobs {
                cfg.build_limits.max_jobs = Some(j);
            }
            if let Some(br) = build_root {
                cfg.build_limits.build_root = Some(br);
            }
            if let Some(kp) = keep_previous {
                cfg.cleanup_policy.keep_previous = kp;
            }

            let updater = Updater::new(cfg).map_err(|e| e.to_string())?;
            let outcome = if switch_channel {
                updater.check_channel_switch(&channel, None)
            } else {
                updater.check(None)
            }
            .map_err(|e| e.to_string())?;
            match outcome {
                CheckOutcome::UpToDate { version, serial } => {
                    println!("up to date at {version} (serial {serial})");
                }
                CheckOutcome::ExternallyManagedUpdate {
                    release,
                    origin,
                    hint,
                } => {
                    println!(
                        "update {} available (managed externally by {}): {hint}",
                        release.parsed_version,
                        origin.display_name()
                    );
                }
                CheckOutcome::UpdateAvailable(verified) => {
                    let staged = updater
                        .stage(&verified, None, |_| {})
                        .map_err(|e| e.to_string())?;
                    let (applied, cleaned) = updater.apply(&staged).map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "version": applied.version,
                            "channel": applied.channel,
                            "previous_version": applied.previous_version,
                            "previous_channel": applied.previous_channel,
                            "channel_switch": verified.is_channel_switch,
                            "active_dir": applied.active_dir,
                            "bytes_freed": cleaned.bytes_freed,
                            "removed_versions": cleaned.removed_versions,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                }
            }
            Ok(())
        }
        Command::Status { install_root } => {
            let store = InstallStore::new(install_root);
            let consistency = store.check_consistency().map_err(|e| e.to_string())?;
            let receipt = store.load_receipt().map_err(|e| e.to_string())?;
            let usage = inspect_usage(&store).map_err(|e| e.to_string())?;
            let consistency_json = match consistency {
                StoreConsistency::Uninitialized => serde_json::json!({ "state": "uninitialized" }),
                StoreConsistency::Clean => serde_json::json!({ "state": "clean" }),
                StoreConsistency::Interrupted { issues } => {
                    serde_json::json!({ "state": "interrupted", "issues": issues })
                }
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "consistency": consistency_json,
                    "receipt": receipt,
                    "disk_usage": usage,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::TagPlan {
            channel,
            bump,
            source_version,
            mut tags,
            tags_file,
            annotations_file,
            prev_serial,
        } => {
            if let Some(path) = tags_file {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        tags.push(trimmed.to_owned());
                    }
                }
            }
            let rel_channel: ReleaseChannel = channel.into();
            let rel_bump: VersionBump = bump.into();
            let planned = match rel_channel {
                ReleaseChannel::Testing => {
                    plan_testing_tag(&tags, rel_bump).map_err(|e| e.to_string())?
                }
                ReleaseChannel::Stable => {
                    plan_stable_tag(&tags, rel_bump, source_version.as_deref())
                        .map_err(|e| e.to_string())?
                }
            };

            let mut annotations = Vec::new();
            if let Some(path) = annotations_file {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(ann) = serde_json::from_str::<TagAnnotation>(trimmed) {
                        annotations.push(ann);
                    }
                }
            }
            let serial = next_channel_serial(&annotations, rel_channel, prev_serial)
                .map_err(|e| e.to_string())?;

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "tag": planned.tag,
                    "version": planned.version,
                    "channel": planned.channel.as_str(),
                    "serial": serial,
                    "source_tag": planned.source_tag,
                    "is_rollback": planned.is_rollback,
                    "already_exists": planned.already_exists,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::TagClassify { tag } => {
            let parsed = classify_semver_tag(&tag).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "tag": parsed.tag,
                    "version": parsed.version.canonical(),
                    "channel": parsed.channel.as_str(),
                    "build_number": parsed.build_number,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::TagVerify {
            annotation_file,
            version,
            sha,
            channel,
        } => {
            let raw = fs::read_to_string(&annotation_file)
                .map_err(|e| format!("read {}: {e}", annotation_file.display()))?;
            let verified = TagAnnotation::parse_and_verify(&raw, &version, &sha, channel.into())
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&verified).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Rollback { install_root } => {
            let store = InstallStore::new(install_root);
            let _lock = store.try_lock().map_err(|e| e.to_string())?;
            let applied = store.rollback().map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "version": applied.version,
                    "channel": applied.channel,
                    "previous_version": applied.previous_version,
                    "previous_channel": applied.previous_channel,
                    "active_dir": applied.active_dir,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Recover {
            install_root,
            config,
            bin_dir,
            applications_dir,
            macos_apps_dir,
        } => {
            let store = InstallStore::new(install_root);
            let _lock = store.try_lock().map_err(|e| e.to_string())?;
            let layout = match config {
                Some(path) => Some(load_app_spec(&path)?.layout),
                None => None,
            };
            let targets = ProjectionTargets {
                bin_dir,
                applications_dir,
                macos_apps_dir,
            };
            let applied = store
                .recover(layout.as_ref(), &targets)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "recovered_version": applied.version,
                    "active_dir": applied.active_dir,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Cleanup {
            install_root,
            keep_previous,
            dry_run,
        } => {
            let store = InstallStore::new(install_root);
            let _lock = store.try_lock().map_err(|e| e.to_string())?;
            let before = inspect_usage(&store).map_err(|e| e.to_string())?;
            let report = run_cleanup(
                &store,
                &CleanupPolicy {
                    keep_previous,
                    prune_staging: true,
                    prune_builds: true,
                    dry_run,
                },
            )
            .map_err(|e| e.to_string())?;
            let after = inspect_usage(&store).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "before": before,
                    "report": report,
                    "after": after,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}

fn load_app_spec(path: &Path) -> Result<AppSpec, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    toml::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn load_trusted_keys(path: &Path) -> Result<Vec<TrustedKey>, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if let Ok(single) = serde_json::from_slice::<TrustedKey>(&raw) {
        return Ok(vec![single]);
    }
    serde_json::from_slice::<Vec<TrustedKey>>(&raw)
        .map_err(|e| format!("parse trusted key(s) {}: {e}", path.display()))
}

fn parse_artifact_arg(raw: &str) -> Result<(String, Artifact), String> {
    let parts: Vec<&str> = raw.splitn(6, '=').collect();
    if parts.len() != 5 && parts.len() != 6 {
        return Err(format!(
            "expected --artifact target=url=sha256=size=format[=strip_components], got: {raw}"
        ));
    }
    let size: u64 = parts[3]
        .parse()
        .map_err(|e| format!("invalid artifact size '{}': {e}", parts[3]))?;
    let format = match parts[4] {
        "tar_gz" | "tar.gz" => ArchiveFormat::TarGz,
        "zip" => ArchiveFormat::Zip,
        "raw" | "raw_binary" => ArchiveFormat::RawBinary,
        other => return Err(format!("unknown archive format '{other}'")),
    };
    let strip_components: u32 = if parts.len() == 6 {
        parts[5]
            .parse()
            .map_err(|e| format!("invalid strip_components '{}': {e}", parts[5]))?
    } else {
        0
    };
    Ok((
        parts[0].to_owned(),
        Artifact {
            url: parts[1].to_owned(),
            sha256: parts[2].to_owned(),
            size,
            format,
            binary_name: None,
            strip_components,
        },
    ))
}

fn parse_source_arg(raw: &str) -> Result<(String, String, u64), String> {
    let parts: Vec<&str> = raw.splitn(3, '=').collect();
    if parts.len() != 3 {
        return Err(format!("expected --source url=sha256=size, got: {raw}"));
    }
    let size: u64 = parts[2]
        .parse()
        .map_err(|e| format!("invalid source size '{}': {e}", parts[2]))?;
    Ok((parts[0].to_owned(), parts[1].to_owned(), size))
}

fn parse_artifact_file_arg(raw: &str) -> Result<(String, Artifact), String> {
    let parts: Vec<&str> = raw.splitn(5, '=').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err(format!(
            "expected --artifact-file target=local_path=url=format[=strip_components], got: {raw}"
        ));
    }
    let path = Path::new(parts[1]);
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let (size, sha256) = sha256_reader(file, u64::MAX).map_err(|e| e.to_string())?;
    let format = match parts[3] {
        "tar_gz" | "tar.gz" => ArchiveFormat::TarGz,
        "zip" => ArchiveFormat::Zip,
        "raw" | "raw_binary" => ArchiveFormat::RawBinary,
        other => return Err(format!("unknown archive format '{other}'")),
    };
    let strip_components: u32 = if parts.len() == 5 {
        parts[4]
            .parse()
            .map_err(|e| format!("invalid strip_components '{}': {e}", parts[4]))?
    } else {
        0
    };
    Ok((
        parts[0].to_owned(),
        Artifact {
            url: parts[2].to_owned(),
            sha256,
            size,
            format,
            binary_name: None,
            strip_components,
        },
    ))
}

fn parse_source_file_arg(raw: &str) -> Result<(String, String, u64), String> {
    let parts: Vec<&str> = raw.splitn(2, '=').collect();
    if parts.len() != 2 {
        return Err(format!("expected --source-file local_path=url, got: {raw}"));
    }
    let path = Path::new(parts[0]);
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let (size, sha256) = sha256_reader(file, u64::MAX).map_err(|e| e.to_string())?;
    Ok((parts[1].to_owned(), sha256, size))
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
