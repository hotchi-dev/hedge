use crate::error::{Error, Result};
use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

/// Strict semantic version (`major.minor.patch` with optional `-prerelease`).
///
/// Build metadata (`+...`) is rejected in canonical release versions so
/// ordering and directory names remain unambiguous.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl Version {
    /// Parses a SemVer string with optional leading `v`.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.strip_prefix('v').unwrap_or(input);
        if trimmed.is_empty() || trimmed.contains('+') {
            return Err(Error::InvalidVersion(input.to_owned()));
        }

        let (core, pre) = match trimmed.split_once('-') {
            Some((c, p)) => {
                if p.is_empty() || !is_valid_pre(p) {
                    return Err(Error::InvalidVersion(input.to_owned()));
                }
                (c, Some(p.to_owned()))
            }
            None => (trimmed, None),
        };

        let mut parts = core.split('.');
        let major = parse_numeric_part(parts.next(), input)?;
        let minor = parse_numeric_part(parts.next(), input)?;
        let patch = parse_numeric_part(parts.next(), input)?;
        if parts.next().is_some() {
            return Err(Error::InvalidVersion(input.to_owned()));
        }

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    /// Returns a filesystem-safe canonical string without a leading `v`.
    #[must_use]
    pub fn canonical(&self) -> String {
        self.to_string()
    }
}

fn parse_numeric_part(part: Option<&str>, raw: &str) -> Result<u64> {
    let s = part.ok_or_else(|| Error::InvalidVersion(raw.to_owned()))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidVersion(raw.to_owned()));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(Error::InvalidVersion(raw.to_owned()));
    }
    s.parse::<u64>()
        .map_err(|_| Error::InvalidVersion(raw.to_owned()))
}

fn is_valid_pre(pre: &str) -> bool {
    pre.split('.').all(|ident| {
        !ident.is_empty()
            && ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !(ident.len() > 1
                && ident.starts_with('0')
                && ident.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn cmp_pre(a: &str, b: &str) -> Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => cmp_pre(a, b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl FromStr for Version {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_matches_semver_spec() {
        let ordered = [
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-beta.1",
            "0.1.0",
            "0.1.1",
            "v0.2.0",
            "1.0.0",
        ];
        let parsed: Vec<Version> = ordered.iter().map(|s| Version::parse(s).unwrap()).collect();
        for pair in parsed.windows(2) {
            assert!(pair[0] < pair[1], "{} should be < {}", pair[0], pair[1]);
        }
        assert_eq!(Version::parse("v1.2.3").unwrap().canonical(), "1.2.3");
    }

    #[test]
    fn rejects_invalid_versions() {
        for bad in [
            "",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.3-",
            "1.2.3+build.1",
            "1.2.3-../evil",
            "1.-2.3",
        ] {
            assert!(
                Version::parse(bad).is_err(),
                "expected invalid version: {bad}"
            );
        }
    }
}
