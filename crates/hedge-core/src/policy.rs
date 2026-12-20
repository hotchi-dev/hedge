use crate::error::{Error, Result};
use crate::manifest::{Artifact, MANIFEST_SCHEMA_VERSION, ReleaseManifest, SourcePackage};
use crate::sign::{KeyRing, SignatureEnvelope, validate_sha256_hex};
use crate::version::Version;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Default maximum download size for a release artifact (512 MiB).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum size for a signed `release.json` manifest (256 KiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// How a device selects between prebuilt artifacts and signed source builds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactStrategy {
    /// Use a matching prebuilt artifact if present; fall back to signed on-device source build if available.
    #[default]
    PreferPrebuilt,
    /// Require a prebuilt artifact for the host target; never invoke a local compiler.
    PrebuiltOnly,
    /// Always pull the signed, x86-tested source snapshot and compile natively on this device.
    SourceOnly,
}

/// Selected payload after policy verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SelectedArtifact {
    Prebuilt { target: String, artifact: Artifact },
    Source(SourcePackage),
}

/// Verified and policy-checked release ready to stage or display to the user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedRelease {
    pub manifest: ReleaseManifest,
    pub parsed_version: Version,
    pub selected: SelectedArtifact,
    pub is_rollback: bool,
    pub is_channel_switch: bool,
}

/// Verification and selection policy supplied by the host application.
#[derive(Clone, Debug)]
pub struct UpdatePolicy {
    pub app_id: String,
    pub channel: String,
    /// Currently installed release channel from `receipt.json` (`None` on fresh install
    /// or legacy receipts without channel metadata).
    pub current_channel: Option<String>,
    pub current_version: Version,
    pub serial_floor: u64,
    pub target_triple: String,
    pub strategy: ArtifactStrategy,
    pub allow_rollback: bool,
    /// Explicit opt-in permitting a transition when `current_channel != channel`
    /// (for example switching `stable` <-> `testing`), while still enforcing the
    /// target channel's own monotonic `serial_floor`.
    pub allow_channel_switch: bool,
    pub allow_loopback_http: bool,
    pub max_artifact_bytes: u64,
}

impl UpdatePolicy {
    /// Creates a strict default policy for an application.
    pub fn new(
        app_id: impl Into<String>,
        channel: impl Into<String>,
        current_version: Version,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            channel: channel.into(),
            current_channel: None,
            current_version,
            serial_floor: 0,
            target_triple: current_target_triple().to_owned(),
            strategy: ArtifactStrategy::PreferPrebuilt,
            allow_rollback: true,
            allow_channel_switch: false,
            allow_loopback_http: false,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
        }
    }
}

/// Result of checking a signed manifest against local state and policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyVerdict {
    UpToDate { version: Version, serial: u64 },
    UpdateAvailable(Box<VerifiedRelease>),
}

/// Verifies the detached Ed25519 signature over `raw_manifest`, validates every
/// freshness, anti-rollback, URL, digest, and size rule, and selects the payload.
pub fn evaluate_manifest(
    raw_manifest: &[u8],
    sig: &SignatureEnvelope,
    keyring: &KeyRing,
    policy: &UpdatePolicy,
    now_unix: i64,
) -> Result<PolicyVerdict> {
    if raw_manifest.len() as u64 > DEFAULT_MAX_MANIFEST_BYTES {
        return Err(Error::SizeLimitExceeded {
            actual: raw_manifest.len() as u64,
            limit: DEFAULT_MAX_MANIFEST_BYTES,
        });
    }
    if sig.schema != MANIFEST_SCHEMA_VERSION {
        return Err(Error::UnsupportedSchema(sig.schema));
    }

    keyring.verify_manifest(raw_manifest, sig)?;
    let manifest: ReleaseManifest = serde_json::from_slice(raw_manifest)?;

    if manifest.schema != MANIFEST_SCHEMA_VERSION {
        return Err(Error::UnsupportedSchema(manifest.schema));
    }
    if manifest.app_id != policy.app_id {
        return Err(Error::AppMismatch {
            expected: policy.app_id.clone(),
            actual: manifest.app_id,
        });
    }
    if manifest.channel != policy.channel {
        return Err(Error::ChannelMismatch {
            expected: policy.channel.clone(),
            actual: manifest.channel,
        });
    }
    if manifest.expires_at <= now_unix {
        return Err(Error::ManifestExpired {
            expires_at: manifest.expires_at,
            now: now_unix,
        });
    }

    let candidate_version = Version::parse(&manifest.version)?;
    let is_cross_channel = policy
        .current_channel
        .as_deref()
        .is_some_and(|cur| cur != manifest.channel);

    if is_cross_channel && !policy.allow_channel_switch {
        return Err(Error::ChannelSwitchRequired {
            current: policy.current_channel.clone().unwrap_or_default(),
            target: manifest.channel,
        });
    }

    let (is_rollback, is_channel_switch) = if is_cross_channel {
        // Explicit channel switch: allow transitioning to the target channel's current
        // signed release (including returning to the exact last target-channel serial),
        // while strictly rejecting serial 0 or any serial older than target's floor.
        if manifest.serial == 0 || manifest.serial < policy.serial_floor {
            return Err(Error::StaleSerial {
                serial: manifest.serial,
                floor: policy.serial_floor,
            });
        }
        (false, true)
    } else {
        let cmp = candidate_version.cmp(&policy.current_version);

        if cmp == Ordering::Equal && manifest.serial <= policy.serial_floor {
            return Ok(PolicyVerdict::UpToDate {
                version: candidate_version,
                serial: manifest.serial,
            });
        }

        if manifest.serial <= policy.serial_floor {
            return Err(Error::StaleSerial {
                serial: manifest.serial,
                floor: policy.serial_floor,
            });
        }

        let is_rollback = cmp == Ordering::Less;
        if is_rollback && !(manifest.rollback && policy.allow_rollback) {
            return Err(Error::DowngradeRefused {
                current: policy.current_version.canonical(),
                candidate: candidate_version.canonical(),
            });
        }
        (is_rollback, false)
    };

    let selected = select_artifact(&manifest, policy)?;

    Ok(PolicyVerdict::UpdateAvailable(Box::new(VerifiedRelease {
        manifest,
        parsed_version: candidate_version,
        selected,
        is_rollback,
        is_channel_switch,
    })))
}

fn select_artifact(manifest: &ReleaseManifest, policy: &UpdatePolicy) -> Result<SelectedArtifact> {
    let prebuilt = manifest.artifacts.get(&policy.target_triple);
    let source = manifest.source.as_ref();

    let chosen = match policy.strategy {
        ArtifactStrategy::PreferPrebuilt => {
            if let Some(art) = prebuilt {
                SelectedArtifact::Prebuilt {
                    target: policy.target_triple.clone(),
                    artifact: art.clone(),
                }
            } else if let Some(src) = source {
                SelectedArtifact::Source(src.clone())
            } else {
                return Err(Error::NoCompatibleArtifact {
                    target: policy.target_triple.clone(),
                });
            }
        }
        ArtifactStrategy::PrebuiltOnly => {
            let art = prebuilt.ok_or_else(|| Error::NoCompatibleArtifact {
                target: policy.target_triple.clone(),
            })?;
            SelectedArtifact::Prebuilt {
                target: policy.target_triple.clone(),
                artifact: art.clone(),
            }
        }
        ArtifactStrategy::SourceOnly => {
            let src = source.ok_or_else(|| Error::NoCompatibleArtifact {
                target: format!("{} (source required)", policy.target_triple),
            })?;
            SelectedArtifact::Source(src.clone())
        }
    };

    match &chosen {
        SelectedArtifact::Prebuilt { artifact, .. } => {
            validate_url(&artifact.url, policy.allow_loopback_http)?;
            validate_sha256_hex(&artifact.sha256)?;
            if artifact.size == 0 || artifact.size > policy.max_artifact_bytes {
                return Err(Error::SizeLimitExceeded {
                    actual: artifact.size,
                    limit: policy.max_artifact_bytes,
                });
            }
        }
        SelectedArtifact::Source(src) => {
            validate_url(&src.url, policy.allow_loopback_http)?;
            validate_sha256_hex(&src.sha256)?;
            if src.size == 0 || src.size > policy.max_artifact_bytes {
                return Err(Error::SizeLimitExceeded {
                    actual: src.size,
                    limit: policy.max_artifact_bytes,
                });
            }
            if src.recipe.outputs.is_empty() {
                return Err(Error::InvalidConfig(
                    "source build recipe must declare at least one output".to_owned(),
                ));
            }
        }
    }

    Ok(chosen)
}

/// Validates that a URL is HTTPS (or loopback HTTP only when explicitly permitted)
/// and contains no credentials, fragments, backslashes, control characters, or path dot-segments.
pub fn validate_url(url: &str, allow_loopback_http: bool) -> Result<()> {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '#' || c == '\\')
    {
        return Err(Error::InvalidUrl(url.to_owned()));
    }

    let (rest, is_loopback_http) = if let Some(r) = url.strip_prefix("https://") {
        (r, false)
    } else if allow_loopback_http && let Some(r) = url.strip_prefix("http://") {
        (r, true)
    } else {
        return Err(Error::InvalidUrl(url.to_owned()));
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(Error::InvalidUrl(url.to_owned()));
    }

    if is_loopback_http {
        let host = authority
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or_else(|| authority.split(':').next().unwrap_or(""));
        if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Err(Error::InvalidUrl(url.to_owned()));
        }
    }

    let path_only = path_and_query.split('?').next().unwrap_or("");
    if path_only
        .split('/')
        .any(|seg| matches!(seg, "." | "..") || seg.eq_ignore_ascii_case("%2e%2e"))
    {
        return Err(Error::InvalidUrl(url.to_owned()));
    }

    Ok(())
}

/// Returns the canonical Rust target triple for the compiled host platform.
#[must_use]
pub fn current_target_triple() -> &'static str {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("x86_64", "linux") => "x86_64-unknown-linux-gnu",
        ("aarch64", "linux") => "aarch64-unknown-linux-gnu",
        ("aarch64", "macos") => "aarch64-apple-darwin",
        ("x86_64", "macos") => "x86_64-apple-darwin",
        ("x86_64", "windows") => "x86_64-pc-windows-gnu",
        ("aarch64", "windows") => "aarch64-pc-windows-msvc",
        _ => "unknown-unknown-unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        ArchiveFormat, BuildKind, BuildRecipe, BuiltOutput, LayoutKind, PackageLayout,
    };
    use crate::sign::{SigningKeyPair, sha256_hex};
    use std::collections::BTreeMap;

    fn sample_manifest() -> ReleaseManifest {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "x86_64-unknown-linux-gnu".to_owned(),
            Artifact {
                url: "https://releases.example.com/acme/v0.2.0/acme-linux-x86_64.tar.gz".to_owned(),
                sha256: sha256_hex(b"dummy"),
                size: 1024,
                format: ArchiveFormat::TarGz,
                binary_name: None,
                strip_components: 0,
            },
        );
        ReleaseManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            app_id: "acme".to_owned(),
            version: "0.2.0".to_owned(),
            serial: 2,
            channel: "stable".to_owned(),
            published_at: 1_700_000_000,
            expires_at: 1_800_000_000,
            rollback: false,
            release_notes: Some("Faster sync".to_owned()),
            artifacts,
            source: Some(SourcePackage {
                url: "https://releases.example.com/acme/v0.2.0/acme-src.tar.gz".to_owned(),
                sha256: sha256_hex(b"src"),
                size: 2048,
                commit: Some("deadbeef".to_owned()),
                recipe: BuildRecipe {
                    kind: BuildKind::CargoWorkspace,
                    toolchain: Some("1.100.1".to_owned()),
                    profile: "release".to_owned(),
                    locked: true,
                    offline: false,
                    no_default_features: false,
                    features: vec![],
                    packages: vec!["acme".to_owned()],
                    bins: vec!["acme".to_owned()],
                    outputs: vec![BuiltOutput {
                        cargo_bin: "acme".to_owned(),
                        install_rel_path: "bin/acme".to_owned(),
                    }],
                },
            }),
            layout: PackageLayout {
                kind: LayoutKind::SingleBinary,
                bins: vec![],
                desktop: None,
                healthcheck: None,
            },
        }
    }

    #[test]
    fn prefers_prebuilt_then_falls_back_to_source_on_mac() {
        let kp = SigningKeyPair::generate("k1").unwrap();
        let ring = KeyRing::from_trusted(&[kp.trusted_key()]).unwrap();
        let manifest = sample_manifest();
        let raw = serde_json::to_vec(&manifest).unwrap();
        let sig = kp.sign_manifest(&raw).unwrap();

        let mut linux_policy =
            UpdatePolicy::new("acme", "stable", Version::parse("0.1.0").unwrap());
        linux_policy.target_triple = "x86_64-unknown-linux-gnu".to_owned();
        let verdict = evaluate_manifest(&raw, &sig, &ring, &linux_policy, 1_750_000_000).unwrap();
        assert!(matches!(
            verdict,
            PolicyVerdict::UpdateAvailable(v) if matches!(v.selected, SelectedArtifact::Prebuilt { .. })
        ));

        let mut mac_policy = UpdatePolicy::new("acme", "stable", Version::parse("0.1.0").unwrap());
        mac_policy.target_triple = "aarch64-apple-darwin".to_owned();
        let mac_verdict = evaluate_manifest(&raw, &sig, &ring, &mac_policy, 1_750_000_000).unwrap();
        assert!(matches!(
            mac_verdict,
            PolicyVerdict::UpdateAvailable(v) if matches!(v.selected, SelectedArtifact::Source(_))
        ));

        mac_policy.strategy = ArtifactStrategy::PrebuiltOnly;
        assert!(matches!(
            evaluate_manifest(&raw, &sig, &ring, &mac_policy, 1_750_000_000),
            Err(Error::NoCompatibleArtifact { .. })
        ));
    }

    #[test]
    fn enforces_expiry_serial_and_rollback_rules() {
        let kp = SigningKeyPair::generate("k1").unwrap();
        let ring = KeyRing::from_trusted(&[kp.trusted_key()]).unwrap();
        let mut manifest = sample_manifest();
        let raw = serde_json::to_vec(&manifest).unwrap();
        let sig = kp.sign_manifest(&raw).unwrap();

        let mut policy = UpdatePolicy::new("acme", "stable", Version::parse("0.1.0").unwrap());
        policy.target_triple = "x86_64-unknown-linux-gnu".to_owned();

        // Expired manifest rejected.
        assert!(matches!(
            evaluate_manifest(&raw, &sig, &ring, &policy, 1_800_000_000),
            Err(Error::ManifestExpired { .. })
        ));

        // Stale serial rejected.
        policy.serial_floor = 2;
        assert!(matches!(
            evaluate_manifest(&raw, &sig, &ring, &policy, 1_750_000_000),
            Err(Error::StaleSerial { .. })
        ));

        // Unsigned/disallowed downgrade rejected.
        policy.serial_floor = 1;
        policy.current_version = Version::parse("0.3.0").unwrap();
        assert!(matches!(
            evaluate_manifest(&raw, &sig, &ring, &policy, 1_750_000_000),
            Err(Error::DowngradeRefused { .. })
        ));

        // Explicit signed rollback allowed when serial advances.
        manifest.rollback = true;
        manifest.serial = 3;
        let rb_raw = serde_json::to_vec(&manifest).unwrap();
        let rb_sig = kp.sign_manifest(&rb_raw).unwrap();
        let verdict = evaluate_manifest(&rb_raw, &rb_sig, &ring, &policy, 1_750_000_000).unwrap();
        assert!(matches!(
            verdict,
            PolicyVerdict::UpdateAvailable(v) if v.is_rollback
        ));
    }

    #[test]
    fn validate_url_rejects_credentials_traversal_fragments_and_plain_http() {
        assert!(validate_url("https://releases.example.com/app/v1.0.0/app.tar.gz", false).is_ok());
        assert!(
            validate_url(
                "https://cdn.example.com/objects/app.tar.gz?X-Amz-Signature=deadbeef",
                false
            )
            .is_ok()
        );
        assert!(validate_url("http://127.0.0.1:8080/stable/release.json", true).is_ok());

        for bad in [
            "",
            "http://releases.example.com/app.tar.gz",
            "http://127.0.0.1:8080/release.json",
            "https://user:pass@releases.example.com/app.tar.gz",
            "https://releases.example.com/app/../secret.tar.gz",
            "https://releases.example.com/app/%2e%2e/secret.tar.gz",
            "https://releases.example.com/app/./release.json",
            "https://releases.example.com/app.tar.gz#frag",
            "https://releases.example.com/app\\evil.tar.gz",
            "https://releases.example.com/app .tar.gz",
            "https:///missing-host",
        ] {
            assert!(
                matches!(validate_url(bad, false), Err(Error::InvalidUrl(_))),
                "expected InvalidUrl for {bad:?}"
            );
        }
        assert!(matches!(
            validate_url("http://127.0.0.1@evil.com/a", true),
            Err(Error::InvalidUrl(_))
        ));
    }

    #[test]
    fn channel_switch_requires_opt_in_and_enforces_target_channel_floor() {
        let kp = SigningKeyPair::generate("k1").unwrap();
        let ring = KeyRing::from_trusted(&[kp.trusted_key()]).unwrap();

        let sign_manifest = |channel: &str, version: &str, serial: u64, expires_at: i64| {
            let mut m = sample_manifest();
            m.channel = channel.to_owned();
            m.version = version.to_owned();
            m.serial = serial;
            m.expires_at = expires_at;
            let raw = serde_json::to_vec(&m).unwrap();
            let sig = kp.sign_manifest(&raw).unwrap();
            (raw, sig)
        };

        // 1. Device is on testing 0.3.0-build.1 (serial 15), stable floor is 2.
        // Without explicit opt-in, checking stable MUST return ChannelSwitchRequired.
        let (stable_cur_raw, stable_cur_sig) = sign_manifest("stable", "0.2.0", 2, 1_800_000_000);
        let mut policy =
            UpdatePolicy::new("acme", "stable", Version::parse("0.3.0-build.1").unwrap());
        policy.current_channel = Some("testing".to_owned());
        policy.serial_floor = 2;
        policy.target_triple = "x86_64-unknown-linux-gnu".to_owned();

        assert!(matches!(
            evaluate_manifest(
                &stable_cur_raw,
                &stable_cur_sig,
                &ring,
                &policy,
                1_750_000_000
            ),
            Err(Error::ChannelSwitchRequired { current, target })
                if current == "testing" && target == "stable"
        ));

        // 2. With allow_channel_switch = true, returning to current live stable (serial == floor 2)
        // succeeds even though 0.2.0 < 0.3.0-build.1!
        policy.allow_channel_switch = true;
        let verdict = evaluate_manifest(
            &stable_cur_raw,
            &stable_cur_sig,
            &ring,
            &policy,
            1_750_000_000,
        )
        .unwrap();
        assert!(matches!(
            verdict,
            PolicyVerdict::UpdateAvailable(v) if v.is_channel_switch && !v.is_rollback
        ));

        // 3. Replaying an OLDER stable release (serial 1 < stable floor 2) MUST STILL fail!
        let (stable_old_raw, stable_old_sig) = sign_manifest("stable", "0.1.0", 1, 1_800_000_000);
        assert!(matches!(
            evaluate_manifest(
                &stable_old_raw,
                &stable_old_sig,
                &ring,
                &policy,
                1_750_000_000
            ),
            Err(Error::StaleSerial {
                serial: 1,
                floor: 2
            })
        ));

        // 4. Serial 0 MUST be rejected even when switching to an unseen channel (floor == 0).
        let (zero_raw, zero_sig) = sign_manifest("testing", "0.3.0-build.1", 0, 1_800_000_000);
        let mut unseen_policy =
            UpdatePolicy::new("acme", "testing", Version::parse("0.2.0").unwrap());
        unseen_policy.current_channel = Some("stable".to_owned());
        unseen_policy.serial_floor = 0;
        unseen_policy.allow_channel_switch = true;
        unseen_policy.target_triple = "x86_64-unknown-linux-gnu".to_owned();
        assert!(matches!(
            evaluate_manifest(&zero_raw, &zero_sig, &ring, &unseen_policy, 1_750_000_000),
            Err(Error::StaleSerial {
                serial: 0,
                floor: 0
            })
        ));

        // 5. Expired manifest MUST STILL be rejected during a channel switch!
        let (exp_raw, exp_sig) = sign_manifest("stable", "0.2.0", 2, 1_700_000_000);
        assert!(matches!(
            evaluate_manifest(&exp_raw, &exp_sig, &ring, &policy, 1_750_000_000),
            Err(Error::ManifestExpired { .. })
        ));

        // 6. Same-channel check with allow_channel_switch = true stays strictly anti-replay/anti-downgrade.
        let mut same_ch_policy =
            UpdatePolicy::new("acme", "stable", Version::parse("0.2.0").unwrap());
        same_ch_policy.current_channel = Some("stable".to_owned());
        same_ch_policy.serial_floor = 2;
        same_ch_policy.allow_channel_switch = true;
        same_ch_policy.target_triple = "x86_64-unknown-linux-gnu".to_owned();
        assert!(matches!(
            evaluate_manifest(
                &stable_cur_raw,
                &stable_cur_sig,
                &ring,
                &same_ch_policy,
                1_750_000_000
            ),
            Ok(PolicyVerdict::UpToDate { serial: 2, .. })
        ));
        assert!(matches!(
            evaluate_manifest(
                &stable_old_raw,
                &stable_old_sig,
                &ring,
                &same_ch_policy,
                1_750_000_000
            ),
            Err(Error::StaleSerial {
                serial: 1,
                floor: 2
            })
        ));
    }
}
