use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Marker filename stamped into an app's install root or share directory by installers/storefronts.
pub const ORIGIN_MARKER_FILENAME: &str = ".hedge-origin.json";

/// How the running installation was originally provisioned.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallOrigin {
    Standalone,
    HomebrewCask,
    HomebrewFormula,
    Winget,
    Flatpak,
    SystemPackage,
}

impl InstallOrigin {
    /// Human-readable name for UI messages and errors.
    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Standalone => "Standalone",
            Self::HomebrewCask => "Homebrew Cask",
            Self::HomebrewFormula => "Homebrew",
            Self::Winget => "Winget",
            Self::Flatpak => "Flatpak",
            Self::SystemPackage => "System package manager",
        }
    }
}

/// On-disk marker file written by installers and storefront packaging recipes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OriginMarker {
    pub schema: u32,
    pub origin: InstallOrigin,
    /// Overrides whether self-updates are permitted (e.g. `true` for Homebrew Cask with `auto_updates true`).
    #[serde(default = "default_auto_updates")]
    pub allow_self_update: bool,
    /// Optional human hint shown when updates are externally managed (e.g. `flatpak update com.example.AcmeStudio`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_hint: Option<String>,
}

/// Whether `hedge` may mutate this installation directly or should defer to an external manager.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateCapability {
    SelfManaged { origin: InstallOrigin },
    ExternallyManaged { origin: InstallOrigin, hint: String },
}

impl UpdateCapability {
    /// Returns `true` when `hedge` can safely download and swap this installation.
    #[must_use]
    pub fn can_self_update(&self) -> bool {
        matches!(self, Self::SelfManaged { .. })
    }

    /// Returns the detected install origin.
    #[must_use]
    pub fn origin(&self) -> InstallOrigin {
        match self {
            Self::SelfManaged { origin } | Self::ExternallyManaged { origin, .. } => *origin,
        }
    }
}

/// Environment snapshot passed into provenance detection (makes tests deterministic & isolated).
#[derive(Clone, Debug, Default)]
pub struct ProvenanceEnv {
    pub flatpak_id: Option<String>,
    pub has_flatpak_info: bool,
}

impl ProvenanceEnv {
    /// Reads provenance indicators from the live OS environment.
    #[must_use]
    pub fn live() -> Self {
        Self {
            flatpak_id: std::env::var("FLATPAK_ID").ok().filter(|v| !v.is_empty()),
            has_flatpak_info: Path::new("/.flatpak-info").exists(),
        }
    }
}

/// Detects installation provenance and whether self-updating is permitted.
pub fn detect_capability(install_root: &Path, env: &ProvenanceEnv) -> Result<UpdateCapability> {
    if env.has_flatpak_info || env.flatpak_id.is_some() {
        let hint = match &env.flatpak_id {
            Some(id) => format!("Update with: flatpak update {id}"),
            None => "Update via Flatpak or your software center.".to_owned(),
        };
        return Ok(UpdateCapability::ExternallyManaged {
            origin: InstallOrigin::Flatpak,
            hint,
        });
    }

    let marker_path = install_root.join(ORIGIN_MARKER_FILENAME);
    if marker_path.exists() {
        let raw = fs::read(&marker_path).map_err(|e| Error::io_path(&marker_path, e))?;
        let marker: OriginMarker = serde_json::from_slice(&raw)?;
        return Ok(capability_from_marker(&marker));
    }

    let root_str = install_root.to_string_lossy();
    if root_str.contains("/Caskroom/") {
        return Ok(UpdateCapability::SelfManaged {
            origin: InstallOrigin::HomebrewCask,
        });
    }
    if root_str.contains("/Cellar/") {
        return Ok(UpdateCapability::ExternallyManaged {
            origin: InstallOrigin::HomebrewFormula,
            hint: "Update with: brew upgrade".to_owned(),
        });
    }
    if root_str.starts_with("/usr/") || root_str.starts_with("/app/") {
        return Ok(UpdateCapability::ExternallyManaged {
            origin: InstallOrigin::SystemPackage,
            hint: "Update via your system package manager.".to_owned(),
        });
    }

    Ok(UpdateCapability::SelfManaged {
        origin: InstallOrigin::Standalone,
    })
}

fn capability_from_marker(marker: &OriginMarker) -> UpdateCapability {
    let default_hint = || match marker.origin {
        InstallOrigin::Flatpak => "Update via Flatpak or your software center.".to_owned(),
        InstallOrigin::HomebrewFormula => "Update with: brew upgrade".to_owned(),
        InstallOrigin::HomebrewCask => "Update with: brew upgrade --cask".to_owned(),
        InstallOrigin::Winget => "Update with: winget upgrade".to_owned(),
        InstallOrigin::SystemPackage => "Update via your system package manager.".to_owned(),
        InstallOrigin::Standalone => "Self-updates are disabled by local policy.".to_owned(),
    };

    if marker.origin == InstallOrigin::Flatpak || !marker.allow_self_update {
        return UpdateCapability::ExternallyManaged {
            origin: marker.origin,
            hint: marker.update_hint.clone().unwrap_or_else(default_hint),
        };
    }

    UpdateCapability::SelfManaged {
        origin: marker.origin,
    }
}

/// Writes `.hedge-origin.json` atomically into `install_root`.
pub fn write_origin_marker(install_root: &Path, marker: &OriginMarker) -> Result<()> {
    fs::create_dir_all(install_root).map_err(|e| Error::io_path(install_root, e))?;
    let bytes = serde_json::to_vec_pretty(marker)?;
    let target = install_root.join(ORIGIN_MARKER_FILENAME);
    let mut tmp = tempfile::NamedTempFile::new_in(install_root)
        .map_err(|e| Error::io_path(install_root, e))?;
    std::io::Write::write_all(&mut tmp, &bytes).map_err(|e| Error::io_path(tmp.path(), e))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| Error::io_path(tmp.path(), e))?;
    tmp.persist(&target)
        .map_err(|e| Error::io_path(&target, e.error))?;
    Ok(())
}

fn default_auto_updates() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatpak_always_defers_to_external_manager() {
        let dir = tempfile::tempdir().unwrap();
        let env = ProvenanceEnv {
            flatpak_id: Some("com.example.AcmeStudio".to_owned()),
            has_flatpak_info: true,
        };
        let cap = detect_capability(dir.path(), &env).unwrap();
        assert!(!cap.can_self_update());
        assert_eq!(cap.origin(), InstallOrigin::Flatpak);
        match cap {
            UpdateCapability::ExternallyManaged { hint, .. } => {
                assert!(hint.contains("flatpak update com.example.AcmeStudio"));
            }
            UpdateCapability::SelfManaged { .. } => panic!("expected externally managed"),
        }
    }

    #[test]
    fn marker_controls_homebrew_cask_and_winget() {
        let dir = tempfile::tempdir().unwrap();
        let marker = OriginMarker {
            schema: 1,
            origin: InstallOrigin::HomebrewCask,
            allow_self_update: true,
            update_hint: None,
        };
        write_origin_marker(dir.path(), &marker).unwrap();
        let cap = detect_capability(dir.path(), &ProvenanceEnv::default()).unwrap();
        assert!(cap.can_self_update());
        assert_eq!(cap.origin(), InstallOrigin::HomebrewCask);

        let locked = OriginMarker {
            schema: 1,
            origin: InstallOrigin::SystemPackage,
            allow_self_update: false,
            update_hint: Some("apt upgrade acme".to_owned()),
        };
        write_origin_marker(dir.path(), &locked).unwrap();
        let cap2 = detect_capability(dir.path(), &ProvenanceEnv::default()).unwrap();
        assert!(!cap2.can_self_update());
        assert_eq!(cap2.origin(), InstallOrigin::SystemPackage);
    }
}
