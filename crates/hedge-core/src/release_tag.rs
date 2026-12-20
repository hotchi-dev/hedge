//! Trunk-based two-stage SemVer Git tag planning, classification, and annotation verification.
//!
//! Single-trunk (`main`) two-stage SemVer release model:
//! - **Stage 1 (`testing`):** annotated pre-release tag `vX.Y.Z-build.N` on a verified green `main` commit.
//! - **Stage 2 (`stable`):** annotated release tag `vX.Y.Z` promoted from a verified `vX.Y.Z-build.N`
//!   tag (or rolling back to a previous `vX.Y.Z` at the next production patch).

use crate::error::{Error, Result};
use crate::sign::validate_sha256_hex;
use crate::version::Version;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Current schema version for JSON payloads stored in annotated release Git tags.
pub const TAG_ANNOTATION_SCHEMA_VERSION: u32 = 1;

/// Canonical two-stage release channels for trunk-based delivery off `main`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseChannel {
    Testing,
    Stable,
}

impl ReleaseChannel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Testing => "testing",
            Self::Stable => "stable",
        }
    }
}

impl fmt::Display for ReleaseChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReleaseChannel {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "testing" => Ok(Self::Testing),
            "stable" => Ok(Self::Stable),
            other => Err(Error::InvalidConfig(format!(
                "expected release channel 'testing' or 'stable', got {other:?}"
            ))),
        }
    }
}

/// SemVer bump selector for trunk-based two-stage releases.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionBump {
    #[default]
    Auto,
    Patch,
    Minor,
    Major,
}

impl FromStr for VersionBump {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "auto" => Ok(Self::Auto),
            "patch" => Ok(Self::Patch),
            "minor" => Ok(Self::Minor),
            "major" => Ok(Self::Major),
            other => Err(Error::InvalidConfig(format!(
                "expected version bump 'auto', 'patch', 'minor', or 'major', got {other:?}"
            ))),
        }
    }
}

/// Parsed SemVer Git tag (`vX.Y.Z` or `vX.Y.Z-<pre>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedReleaseTag {
    /// Original Git tag name including leading `v` (e.g. `v0.3.0-build.1` or `v0.3.0`).
    pub tag: String,
    /// Parsed canonical SemVer without leading `v`.
    pub version: Version,
    /// Derived release channel (`Testing` for pre-release tags, `Stable` for final tags).
    pub channel: ReleaseChannel,
    /// Monotonic build counter `N` for canonical `vX.Y.Z-build.N` testing tags.
    pub build_number: Option<u64>,
}

impl ParsedReleaseTag {
    #[must_use]
    pub const fn core_triple(&self) -> (u64, u64, u64) {
        (self.version.major, self.version.minor, self.version.patch)
    }
}

/// Output of planning the next trunk-based `testing` or `stable` SemVer release tag.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlannedReleaseTag {
    /// Next Git tag to reserve (e.g. `v0.3.0-build.1` or `v0.3.0`).
    pub tag: String,
    /// Canonical SemVer string without leading `v` (for `release.json`).
    pub version: String,
    /// Target channel (`testing` or `stable`).
    pub channel: ReleaseChannel,
    /// Verified source tag being promoted (present for `stable`, `None` for `testing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tag: Option<String>,
    /// True when promoting a previous `stable` tag at a new patch version.
    pub is_rollback: bool,
    /// True when `tag` already exists in the supplied tag set (allows idempotent rerun verification).
    pub already_exists: bool,
}

/// Structured JSON payload stored inside annotated `vX.Y.Z-build.N` and `vX.Y.Z` Git tags.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TagAnnotation {
    pub schema: u32,
    pub app_id: String,
    pub version: String,
    pub sha: String,
    pub channel: String,
    pub serial: u64,
    pub manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_from: Option<String>,
}

impl TagAnnotation {
    /// Parses and strictly validates an annotated Git tag's JSON payload against the
    /// expected version, 40-hex commit SHA, and channel.
    pub fn parse_and_verify(
        raw_json: &str,
        expected_version: &str,
        expected_sha: &str,
        expected_channel: ReleaseChannel,
    ) -> Result<Self> {
        let ann: Self = serde_json::from_str(raw_json.trim())?;
        if ann.schema != TAG_ANNOTATION_SCHEMA_VERSION {
            return Err(Error::UnsupportedSchema(ann.schema));
        }
        if ann.app_id.is_empty() {
            return Err(Error::InvalidTag(
                "tag annotation missing app_id".to_owned(),
            ));
        }
        let expected_canonical = expected_version
            .strip_prefix('v')
            .unwrap_or(expected_version);
        if ann.version != expected_canonical && ann.version != expected_version {
            return Err(Error::InvalidTag(format!(
                "tag annotation version {:?} does not match expected {:?}",
                ann.version, expected_version
            )));
        }
        if !is_sha40(&ann.sha) || !ann.sha.eq_ignore_ascii_case(expected_sha) {
            return Err(Error::InvalidTag(format!(
                "tag annotation sha {:?} does not match commit {:?}",
                ann.sha, expected_sha
            )));
        }
        if ann.channel != expected_channel.as_str() {
            return Err(Error::ChannelMismatch {
                expected: expected_channel.as_str().to_owned(),
                actual: ann.channel,
            });
        }
        if ann.serial == 0 {
            return Err(Error::InvalidTag(
                "tag annotation serial must be >= 1".to_owned(),
            ));
        }
        validate_sha256_hex(&ann.manifest_sha256)?;
        if let Some(src_sha) = &ann.source_sha256 {
            validate_sha256_hex(src_sha)?;
        }
        Ok(ann)
    }
}

/// Parses a canonical Hotchi trunk release tag:
/// - `v<major>.<minor>.<patch>` -> [`ReleaseChannel::Stable`]
/// - `v<major>.<minor>.<patch>-build.<N>` (`N >= 1`) -> [`ReleaseChannel::Testing`]
pub fn parse_trunk_tag(tag: &str) -> Result<ParsedReleaseTag> {
    if !tag.starts_with('v') {
        return Err(Error::InvalidTag(format!(
            "release tag must start with 'v': {tag}"
        )));
    }
    let version = Version::parse(tag)?;
    let (channel, build_number) = match version.pre.as_deref() {
        None => (ReleaseChannel::Stable, None),
        Some(pre) => {
            let Some(num_str) = pre.strip_prefix("build.") else {
                return Err(Error::InvalidTag(format!(
                    "expected canonical trunk tag vX.Y.Z or vX.Y.Z-build.N, got {tag}"
                )));
            };
            if num_str.is_empty()
                || num_str.starts_with('0')
                || !num_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Error::InvalidTag(format!(
                    "invalid build number in tag {tag}"
                )));
            }
            let n: u64 = num_str
                .parse()
                .map_err(|_| Error::InvalidTag(format!("build number overflow in tag {tag}")))?;
            if n == 0 {
                return Err(Error::InvalidTag(format!(
                    "build number must be >= 1 in tag {tag}"
                )));
            }
            (ReleaseChannel::Testing, Some(n))
        }
    };

    Ok(ParsedReleaseTag {
        tag: format!("v{}", version.canonical()),
        version,
        channel,
        build_number,
    })
}

/// Classifies any `v`-prefixed SemVer Git tag into `testing` (any pre-release such as
/// `v0.3.0-build.1`, `v0.3.0-testing.1`, `v0.3.0-rc.1`) or `stable` (`v0.3.0`).
pub fn classify_semver_tag(tag: &str) -> Result<ParsedReleaseTag> {
    if !tag.starts_with('v') {
        return Err(Error::InvalidTag(format!(
            "SemVer release tag must start with 'v': {tag}"
        )));
    }
    let version = Version::parse(tag)?;
    let build_number = version
        .pre
        .as_deref()
        .and_then(|p| p.strip_prefix("build."))
        .and_then(|n| {
            if !n.is_empty() && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()) {
                n.parse::<u64>().ok().filter(|&v| v >= 1)
            } else {
                None
            }
        });
    let channel = if version.pre.is_some() {
        ReleaseChannel::Testing
    } else {
        ReleaseChannel::Stable
    };
    Ok(ParsedReleaseTag {
        tag: format!("v{}", version.canonical()),
        version,
        channel,
        build_number,
    })
}

/// Computes the next `testing` SemVer tag (`vX.Y.Z-build.N`) from tags merged into `main`.
pub fn plan_testing_tag(existing_tags: &[String], bump: VersionBump) -> Result<PlannedReleaseTag> {
    let parsed = sorted_trunk_tags(existing_tags);
    let latest = parsed.first();
    let stable = parsed.iter().find(|t| t.channel == ReleaseChannel::Stable);

    let (major, minor, patch, build) = match (bump, latest) {
        (VersionBump::Auto, None) => (0, 1, 0, 1),
        (VersionBump::Auto, Some(lat))
            if lat.build_number.is_some()
                && stable.is_none_or(|st| lat.core_triple() != st.core_triple()) =>
        {
            let prev_build = lat.build_number.unwrap_or(0);
            let next_build = checked_inc(prev_build, "build number")?;
            (
                lat.version.major,
                lat.version.minor,
                lat.version.patch,
                next_build,
            )
        }
        _ => {
            let (bmaj, bmin, bpat) = latest.map_or((0, 0, 0), ParsedReleaseTag::core_triple);
            match bump {
                VersionBump::Major => (checked_inc(bmaj, "major")?, 0, 0, 1),
                VersionBump::Minor => (bmaj, checked_inc(bmin, "minor")?, 0, 1),
                VersionBump::Patch | VersionBump::Auto => {
                    (bmaj, bmin, checked_inc(bpat, "patch")?, 1)
                }
            }
        }
    };

    let version = format!("{major}.{minor}.{patch}-build.{build}");
    let tag = format!("v{version}");
    let already_exists = parsed.iter().any(|t| t.tag == tag);
    Ok(PlannedReleaseTag {
        tag,
        version,
        channel: ReleaseChannel::Testing,
        source_tag: None,
        is_rollback: false,
        already_exists,
    })
}

/// Computes the next `stable` SemVer tag (`vX.Y.Z`) and its verified source tag from tags
/// merged into `main`.
pub fn plan_stable_tag(
    existing_tags: &[String],
    bump: VersionBump,
    requested_source: Option<&str>,
) -> Result<PlannedReleaseTag> {
    let parsed = sorted_trunk_tags(existing_tags);
    let latest = parsed.first();
    let stable = parsed.iter().find(|t| t.channel == ReleaseChannel::Stable);
    let newest_build = parsed.iter().find(|t| t.channel == ReleaseChannel::Testing);

    let source: ParsedReleaseTag = match requested_source.filter(|s| !s.is_empty()) {
        Some(req) => {
            let parsed_req = parse_trunk_tag(req)?;
            if !parsed.iter().any(|t| t.tag == parsed_req.tag) {
                return Err(Error::InvalidTag(format!(
                    "requested source tag {} is not present on main",
                    parsed_req.tag
                )));
            }
            parsed_req
        }
        None => newest_build
            .cloned()
            .ok_or_else(|| Error::InvalidTag("no testing build tag found on main".to_owned()))?,
    };

    let is_rollback = source.channel == ReleaseChannel::Stable;
    let target_ver = if bump == VersionBump::Auto && source.channel == ReleaseChannel::Testing {
        let candidate = Version {
            major: source.version.major,
            minor: source.version.minor,
            patch: source.version.patch,
            pre: None,
        };
        if let Some(st) = stable
            && candidate < st.version
        {
            return Err(Error::InvalidTag(format!(
                "v{} is behind latest stable {}; cut a fresh build on the next line or pass bump=patch",
                candidate.canonical(),
                st.tag
            )));
        }
        candidate
    } else {
        // Stable rollback advances the latest production patch even when a future minor
        // line already has testing builds on main.
        let (bmaj, bmin, bpat) = if bump == VersionBump::Auto {
            stable.map_or((0, 0, 0), ParsedReleaseTag::core_triple)
        } else {
            latest.map_or((0, 0, 0), ParsedReleaseTag::core_triple)
        };
        let (major, minor, patch) = match bump {
            VersionBump::Major => (checked_inc(bmaj, "major")?, 0, 0),
            VersionBump::Minor => (bmaj, checked_inc(bmin, "minor")?, 0),
            VersionBump::Patch | VersionBump::Auto => (bmaj, bmin, checked_inc(bpat, "patch")?),
        };
        Version {
            major,
            minor,
            patch,
            pre: None,
        }
    };

    let version = target_ver.canonical();
    let tag = format!("v{version}");
    let already_exists = parsed.iter().any(|t| t.tag == tag);
    Ok(PlannedReleaseTag {
        tag,
        version,
        channel: ReleaseChannel::Stable,
        source_tag: Some(source.tag),
        is_rollback,
        already_exists,
    })
}

/// Computes the next strictly monotonic release serial for `channel` from existing tag
/// annotations (plus an optional `min_prev_serial` floor), starting at `1`.
pub fn next_channel_serial(
    annotations: &[TagAnnotation],
    channel: ReleaseChannel,
    min_prev_serial: u64,
) -> Result<u64> {
    let ch = channel.as_str();
    let max_existing = annotations
        .iter()
        .filter(|a| a.channel == ch)
        .map(|a| a.serial)
        .max()
        .unwrap_or(0)
        .max(min_prev_serial);
    checked_inc(max_existing, "release serial")
}

fn sorted_trunk_tags(existing_tags: &[String]) -> Vec<ParsedReleaseTag> {
    let mut parsed: Vec<ParsedReleaseTag> = existing_tags
        .iter()
        .filter_map(|t| parse_trunk_tag(t.trim()).ok())
        .collect();
    parsed.sort_by(|a, b| b.version.cmp(&a.version));
    parsed.dedup_by(|a, b| a.tag == b.tag);
    parsed
}

fn checked_inc(val: u64, label: &str) -> Result<u64> {
    val.checked_add(1)
        .ok_or_else(|| Error::InvalidTag(format!("{label} overflow at {val}")))
}

fn is_sha40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::sha256_hex;

    fn tags(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn testing_tag_planning_matches_ci_commons_semver_progression() {
        // Empty repo starts at v0.1.0-build.1.
        let p0 = plan_testing_tag(&[], VersionBump::Auto).unwrap();
        assert_eq!(p0.tag, "v0.1.0-build.1");
        assert_eq!(p0.version, "0.1.0-build.1");
        assert_eq!(p0.channel, ReleaseChannel::Testing);

        // Next auto build on same prerelease line increments -build.N.
        let p1 = plan_testing_tag(&tags(&["v0.1.0-build.1"]), VersionBump::Auto).unwrap();
        assert_eq!(p1.tag, "v0.1.0-build.2");

        // After v0.1.0 is promoted to stable, next auto testing build advances patch.
        let p2 = plan_testing_tag(
            &tags(&["v0.1.0-build.1", "v0.1.0-build.2", "v0.1.0"]),
            VersionBump::Auto,
        )
        .unwrap();
        assert_eq!(p2.tag, "v0.1.1-build.1");

        // Explicit minor/major bumps work from both stable and prerelease lines.
        let p3 =
            plan_testing_tag(&tags(&["v0.1.0", "v0.1.1-build.3"]), VersionBump::Minor).unwrap();
        assert_eq!(p3.tag, "v0.2.0-build.1");

        let p4 = plan_testing_tag(&tags(&["v0.2.0-build.1"]), VersionBump::Major).unwrap();
        assert_eq!(p4.tag, "v1.0.0-build.1");

        // Non-trunk tags are ignored cleanly without failing planning.
        let p5 = plan_testing_tag(
            &tags(&["hotchi/v0.3.2", "v20261216-abc", "v0.3.0-build.2"]),
            VersionBump::Auto,
        )
        .unwrap();
        assert_eq!(p5.tag, "v0.3.0-build.3");
    }

    #[test]
    fn stable_tag_planning_promotes_testing_and_rolls_back_on_next_patch() {
        // Auto promotion strips -build.N from newest testing tag.
        let s1 = plan_stable_tag(
            &tags(&["v0.2.0", "v0.3.0-build.1", "v0.3.0-build.2"]),
            VersionBump::Auto,
            None,
        )
        .unwrap();
        assert_eq!(s1.tag, "v0.3.0");
        assert_eq!(s1.source_tag.as_deref(), Some("v0.3.0-build.2"));
        assert!(!s1.is_rollback);
        assert!(!s1.already_exists);

        // Promoting an older build line behind current stable fails under bump=auto.
        let err = plan_stable_tag(
            &tags(&["v0.2.0-build.1", "v0.2.0", "v0.3.0"]),
            VersionBump::Auto,
            Some("v0.2.0-build.1"),
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidTag(_)));

        // Rolling back to an older stable tag advances latest stable patch even when a
        // future minor line already exists in testing!
        let rb = plan_stable_tag(
            &tags(&["v0.1.0", "v0.2.0", "v0.3.0-build.1"]),
            VersionBump::Auto,
            Some("v0.1.0"),
        )
        .unwrap();
        assert_eq!(rb.tag, "v0.2.1");
        assert_eq!(rb.source_tag.as_deref(), Some("v0.1.0"));
        assert!(rb.is_rollback);

        // Promoting a non-existent tag fails closed.
        assert!(matches!(
            plan_stable_tag(
                &tags(&["v0.2.0"]),
                VersionBump::Auto,
                Some("v0.2.0-build.9")
            ),
            Err(Error::InvalidTag(_))
        ));

        // Idempotent retry when stable tag already exists flags already_exists=true.
        let retry = plan_stable_tag(
            &tags(&["v0.3.0-build.2", "v0.3.0"]),
            VersionBump::Auto,
            Some("v0.3.0-build.2"),
        )
        .unwrap();
        assert_eq!(retry.tag, "v0.3.0");
        assert!(retry.already_exists);
    }

    #[test]
    fn classify_semver_tag_and_annotation_verification_enforce_invariants() {
        assert_eq!(
            classify_semver_tag("v0.3.0-testing.1").unwrap().channel,
            ReleaseChannel::Testing
        );
        assert_eq!(
            classify_semver_tag("v0.3.0-rc.1").unwrap().channel,
            ReleaseChannel::Testing
        );
        assert_eq!(
            classify_semver_tag("v0.3.0-build.4").unwrap().build_number,
            Some(4)
        );
        assert_eq!(
            classify_semver_tag("v0.3.0").unwrap().channel,
            ReleaseChannel::Stable
        );
        assert!(classify_semver_tag("0.3.0").is_err());
        assert!(parse_trunk_tag("v0.3.0-build.0").is_err());
        assert!(parse_trunk_tag("v0.3.0-build.01").is_err());

        let sha = "a".repeat(40);
        let msha = sha256_hex(b"manifest");
        let ann = TagAnnotation {
            schema: TAG_ANNOTATION_SCHEMA_VERSION,
            app_id: "acme".to_owned(),
            version: "0.3.0-build.1".to_owned(),
            sha: sha.clone(),
            channel: "testing".to_owned(),
            serial: 7,
            manifest_sha256: msha.clone(),
            source_sha256: None,
            promoted_from: None,
        };
        let raw = serde_json::to_string(&ann).unwrap();
        let verified =
            TagAnnotation::parse_and_verify(&raw, "v0.3.0-build.1", &sha, ReleaseChannel::Testing)
                .unwrap();
        assert_eq!(verified.serial, 7);

        // Wrong commit SHA or wrong channel MUST fail verification.
        assert!(
            TagAnnotation::parse_and_verify(
                &raw,
                "v0.3.0-build.1",
                &"b".repeat(40),
                ReleaseChannel::Testing
            )
            .is_err()
        );
        assert!(
            TagAnnotation::parse_and_verify(&raw, "v0.3.0-build.1", &sha, ReleaseChannel::Stable)
                .is_err()
        );

        // Per-channel monotonic serial calculation is independent across channels.
        let stable_ann = TagAnnotation {
            channel: "stable".to_owned(),
            version: "0.2.0".to_owned(),
            serial: 2,
            ..ann.clone()
        };
        assert_eq!(
            next_channel_serial(
                &[ann.clone(), stable_ann.clone()],
                ReleaseChannel::Testing,
                0
            )
            .unwrap(),
            8
        );
        assert_eq!(
            next_channel_serial(&[ann, stable_ann], ReleaseChannel::Stable, 0).unwrap(),
            3
        );
        assert_eq!(
            next_channel_serial(&[], ReleaseChannel::Stable, 0).unwrap(),
            1
        );
    }
}
