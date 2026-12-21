# hedge — Architecture & Integration Guide

## Goals & Boundaries

- **Decentralized per app:** Each app embeds `hedge` independently. No shared launcher, no central app-store UI, no runtime coupling between applications.
- **No UI inside `hedge`:** Apps own their own UX (native GUI banners/settings panels or CLI/local web controls). `hedge` exposes typed state (`CheckOutcome`, `DownloadProgress`, `StagedRelease`, `StartupOutcome`, `DiskUsage`, `CleanupReport`).
- **x86 Linux tests once, devices stay light:** x86 Linux servers execute the full test suite, Clippy/deny checks, Linux/cross-target builds, and signed source snapshotting (`hedge pack-source --vendor`). Devices without a prebuilt binary (for example, an Apple Silicon MacBook during development without paid macOS GitHub runner credits) pull the signed, x86-tested source snapshot, discover `cargo`/`rustup` even under macOS LaunchServices' stripped GUI `PATH`, compile locally with bounded jobs + `nice -n 19`, assemble & ad-hoc `codesign` `.app` bundles (`Contents/MacOS/`, `Contents/Resources/`, `Info.plist`) when `layout.kind = "mac_app_bundle"`, install atomically (safely refusing to overwrite unmanaged `~/Applications/<App>.app` bundles), and delete the temporary `target/` immediately.
- **Storefront-ready:** One verified `release.json` + `hedge.toml` generates Homebrew Casks (`auto_updates true`), Homebrew Formulae (including mixed Linux-prebuilt + macOS-from-signed-source formulae), Winget v1.6.0 manifests, Flatpak manifests + AppStream metainfo, and lightweight `install.sh` / `install.ps1` bootstrap scripts (supporting offline source builds, `strip_components`, and macOS `.app` assembly).

## Trust Model

1. **Manifest signing:** `release.json` is signed offline with Ed25519 over `b"hedge-release-v1\0" || raw_manifest_bytes`. Apps embed a `KeyRing` of `TrustedKey` entries keyed by `key_id`, enabling zero-downtime key rotation.
2. **Anti-freeze, anti-rollback, & safe two-way channel switching:** Every manifest carries a monotonic `serial` and Unix `expires_at`. `Receipt` persists `current_channel`, `previous_channel`, `high_water_serial`, and per-channel `channel_high_water_serials` (`BTreeMap<String, u64>`). Same-channel updates strictly enforce `serial > channel_floor` and refuse version downgrades unless the signed manifest explicitly sets `"rollback": true` **and** advances `serial`. Cross-channel moves (`stable` ↔ `testing`) are rejected with `ChannelSwitchRequired` unless the caller opts in explicitly (`Updater::check_channel_switch` / `UpdatePolicy.allow_channel_switch` / `hedge deploy --switch-channel`), in which case returning to the target channel's live release (`serial >= target_channel_floor` and `serial >= 1`) succeeds even across lower SemVer/serials relative to the *other* channel, while still strictly rejecting older target-channel serials (`serial < target_channel_floor`), expired manifests, and bad signatures. Legacy v0.1/v0.2 receipts without channel metadata stay fail-closed using `effective_serial_floor()`. `expires_at` is re-checked right before `commit_stage` so long downloads/source builds cannot activate a stale manifest.
3. **Transport & local feeds:** Sync `ureq` + `rustls` (no Tokio, no OpenSSL). HTTPS is mandatory (loopback HTTP requires explicit test opt-in), redirect downgrades to HTTP are refused, URLs with credentials (`@`), fragments (`#`), backslashes, whitespace/control chars, or dot-segments (`.`/`..`/`%2e%2e`) are rejected, response sizes are bounded, and optional `pinned_ca_pem` lets private feeds (such as an internal VPN or private-CA HTTPS hub) authenticate without modifying the OS trust store. For air-gapped or local testing, `UpdaterConfig::with_local_feed_dir` / `hedge deploy --local-feed <dir>` verifies the exact same Ed25519 signature + SHA-256 checksums against local files while confining lookups to basename-only regular files inside the feed root.
4. **Hardened archives, builds, healthchecks, & store locking:** `.tar.gz` and `.zip` extraction sanitizes every entry path strictly **before** applying `Artifact.strip_components`, rejecting `..`, absolute paths, symlinks, special device nodes, and unpacked byte overflows. On-device builds use a structured `CargoWorkspace` recipe with fixed argv — never shell `eval` — and `hedge pack-source --vendor` bundles `vendor/` + a relocatable `.cargo/config.toml` via `cargo vendor --locked` (without mutating the repo) so private Git dependencies compile offline on macOS/Windows without GitHub credentials. Healthchecks run with `env_clear()`, bounded 64 KiB stdout/stderr, a configurable wall-clock `timeout_secs` (default 10s), and optional `{version}`-expanded `expected_stdout_contains`. Store mutations hold a non-blocking advisory lock (`<install_root>/.hedge.lock`), create Unix store directories `0o700`, refuse to overwrite the active `current_version`, and expose `check_consistency()` / `recover()` to repair interrupted activations.

## Install Layout & Cleanup

Each app manages its own user-space install root (no `sudo` or UAC):

```text
<app_install_root>/
├── .hedge.lock          # cross-process advisory lock held during store mutations
├── .hedge-origin.json   # standalone | homebrew_cask | winget | flatpak | system_package
├── receipt.json         # atomic receipt: current/previous version, serial, high_water_serial, healthy, projections
├── current -> versions/<active>/
├── versions/
│   ├── 0.1.0/           # retained previous version for instant offline rollback
│   └── 0.2.0/           # active immutable version
├── staging/             # temporary downloads/extraction (swept automatically)
└── builds/              # temporary on-device cargo target/ trees (RAII-deleted on exit)
```

User configuration, project files, plugins, and third-party runtime libraries stay outside `<app_install_root>` and are never touched by updates, cleanup, or `uninstall()`.

### Cleanup guarantees

- Temporary download staging dirs and on-device `target/` directories delete automatically on completion or error via RAII guards (and any crash leftovers are swept on `cleanup()`).
- `cleanup()` prunes old versions past `keep_previous` while **strictly protecting**:
  - `current_version`,
  - `previous_version` whenever `!receipt.healthy` (even if `keep_previous == 0`), and
  - `pending_apply` (a staged version waiting for restart).

## Storefront Coexistence

| Origin | Self-update allowed? | Behavior |
|---|---|---|
| `Standalone` (`install.sh` / `install.ps1` / direct archive) | Yes | Full download/source-build, atomic swap, projections, cleanup |
| `HomebrewCask` (`auto_updates true`) | Yes | Full self-update; `brew install --cask` bootstraps initial install |
| `Winget` | Yes | Full self-update; Winget manifest pins verified Windows archive |
| `Flatpak` (`/.flatpak-info`, `FLATPAK_ID`, or `.hedge-origin.json`) | No | Reports `ExternallyManagedUpdate` with `flatpak update <id>` hint; never attempts writes to read-only `/app` |
| `HomebrewFormula` / `SystemPackage` | No | Reports `ExternallyManagedUpdate` with package manager hint |

## Example `hedge.toml` — Desktop App Bundle

```toml
app_id = "acme-studio"
display_name = "Acme Studio"
summary = "Cross-platform desktop creative application"
homepage = "https://example.com/acme-studio"
repository = "https://github.com/example/acme-studio"
license = "MIT OR Apache-2.0"
publisher = "Example"
bundle_id = "com.example.AcmeStudio"
feed_base_url = "https://releases.example.com/acme-studio"

[layout]
kind = "mac_app_bundle"

[[layout.bins]]
name = "acme-cli"
rel_path = "bin/acme-cli"

[[layout.bins]]
name = "acme-mcp"
rel_path = "bin/acme-mcp"

[layout.desktop]
display_name = "Acme Studio"
summary = "Cross-platform desktop creative application"
bundle_id = "com.example.AcmeStudio"
exec_rel_path = "bin/acme-desktop"
macos_app_name = "AcmeStudio.app"
categories = ["Graphics", "AudioVideo"]

[layout.healthcheck]
rel_path = "bin/acme-cli"
args = ["--version"]

[source_recipe]
kind = "cargo_workspace"
toolchain = "1.100.1"
profile = "release"
locked = true
packages = [
  "acme-desktop",
  "acme-worker",
  "acme-mcp",
  "acme-cli",
]

[[source_recipe.outputs]]
cargo_bin = "acme-desktop"
install_rel_path = "bin/acme-desktop"

[[source_recipe.outputs]]
cargo_bin = "acme-worker"
install_rel_path = "bin/acme-worker"

[[source_recipe.outputs]]
cargo_bin = "acme-mcp"
install_rel_path = "bin/acme-mcp"

[[source_recipe.outputs]]
cargo_bin = "acme-cli"
install_rel_path = "bin/acme-cli"

[storefronts]
homebrew_token = "acme-studio"
homebrew_auto_updates = true
homebrew_zap_paths = ["~/Library/Application Support/AcmeStudio"]
winget_id = "Example.AcmeStudio"
flatpak_id = "com.example.AcmeStudio"
```

## Example `hedge.toml` — CLI / Service Tool

```toml
app_id = "acme-cli"
display_name = "Acme CLI"
summary = "Cross-platform command-line and service tool"
homepage = "https://example.com/acme-cli"
repository = "https://github.com/example/acme-cli"
license = "MIT OR Apache-2.0"
publisher = "Example"
bundle_id = "com.example.AcmeCli"
feed_base_url = "https://releases.example.com/acme-cli"

[layout]
kind = "single_binary"

[[layout.bins]]
name = "acme"
rel_path = "bin/acme"

[layout.healthcheck]
rel_path = "bin/acme"
args = ["--version"]

[source_recipe]
kind = "cargo_workspace"
toolchain = "1.100.1"
profile = "release"
locked = true
packages = ["acme"]
bins = ["acme"]

[[source_recipe.outputs]]
cargo_bin = "acme"
install_rel_path = "bin/acme"

[storefronts]
homebrew_token = "acme-cli"
winget_id = "Example.AcmeCli"
```

## x86 Linux CI Release Flow

### Option A: Trunk-Based Two-Stage SemVer Release Workflow (recommended)

Apps land all PRs into protected `main` and release in two stages using annotated SemVer Git tags. The push workflow on that commit must have a successful `gate` check and a separate successful build or test job. The verifier uses the caller's read-only GitHub token to fetch private branches. No extra token is needed for the caller's repository.

1. **Stage 1 (`testing`):** Dispatch `channel=testing` on `main`. `.github/workflows/trunk-release.yml` proves exact green CI on `main`, plans the next `vX.Y.Z-build.N` tag and monotonic `testing` serial via `hedge tag-plan`, packs the vendored source snapshot (plus optional Linux x86_64 binaries), signs `testing/release.json` + `.sig`, and pushes the annotated `vX.Y.Z-build.N` tag.
2. **Stage 2 (`stable`):** Dispatch `channel=stable` on `main` (enforces `RELEASE_OPERATOR_ID` on every attempt and runs in the protected `production-release` environment). The workflow verifies the annotated `vX.Y.Z-build.N` tag (or an older `vX.Y.Z` for rollback at the next patch) on `main`, checks out that exact tested commit, signs `stable/release.json` + `.sig`, renders storefronts (`install.sh`, Homebrew, Winget, Flatpak), and pushes the annotated `vX.Y.Z` tag with `promoted_from`.

```yaml
name: Release
run-name: App · ${{ inputs.channel }} · ${{ inputs.source_version || inputs.bump }}
on:
  workflow_dispatch:
    inputs:
      channel:
        description: Channel to release (testing = vX.Y.Z-build.N, stable = vX.Y.Z)
        type: choice
        required: true
        default: testing
        options: [testing, stable]
      bump:
        description: SemVer bump (auto increments -build.N on testing or promotes -build.N -> vX.Y.Z on stable)
        type: choice
        required: true
        default: auto
        options: [auto, patch, minor, major]
      source_version:
        description: Optional source tag for stable (specific vX.Y.Z-build.N, or older vX.Y.Z to roll back)
        type: string
        required: false
        default: ""
permissions:
  contents: read

jobs:
  release:
    permissions:
      contents: write
      actions: read
      checks: read
      statuses: read
    uses: hotchi-dev/hedge/.github/workflows/trunk-release.yml@main
    with:
      channel: ${{ inputs.channel }}
      bump: ${{ inputs.bump }}
      source_version: ${{ inputs.source_version }}
      feed_base_url: https://releases.example.com/acme-cli
      vendor_source: true
      build_linux_x86_64: true
      linux_binaries: acme=bin/acme
      storefront_targets: formula,flatpak,installers
      runner: ${{ vars.CI_RUNNER || 'ubuntu-24.04' }}
    secrets:
      HEDGE_SIGNING_KEY_JSON: ${{ secrets.HEDGE_SIGNING_KEY_JSON }}
      HEDGE_PUBLIC_KEY_JSON: ${{ secrets.HEDGE_PUBLIC_KEY_JSON }}
      # Optional: only needed if the caller workspace has private Git dependencies.
      HEDGE_READ_TOKEN: ${{ secrets.HEDGE_READ_TOKEN }}
```

### Option B: Low-Level Packaging Workflow (`release-package.yml`)

For custom callers that supply explicit `version`, `serial`, and `channel` directly, call `hotchi-dev/hedge/.github/workflows/release-package.yml@main`:

```yaml
jobs:
  release-package:
    uses: hotchi-dev/hedge/.github/workflows/release-package.yml@main
    with:
      version: ${{ inputs.version }}
      serial: ${{ inputs.serial }}
      channel: stable
      feed_base_url: https://releases.example.com/acme-cli
      vendor_source: true
      build_linux_x86_64: true
      linux_binaries: acme=bin/acme
      storefront_targets: formula,flatpak,installers
      runner: ${{ vars.CI_RUNNER || 'ubuntu-24.04' }}
    secrets:
      HEDGE_SIGNING_KEY_JSON: ${{ secrets.HEDGE_SIGNING_KEY_JSON }}
      HEDGE_PUBLIC_KEY_JSON: ${{ secrets.HEDGE_PUBLIC_KEY_JSON }}
      # Optional: only needed if the caller workspace has private Git dependencies.
      HEDGE_READ_TOKEN: ${{ secrets.HEDGE_READ_TOKEN }}
```

### Option C: Direct CLI commands

```sh
# 1. Plan the next trunk SemVer tag & monotonic per-channel serial:
hedge tag-plan --channel testing --bump auto --tags-file tags.txt --annotations-file annotations.ndjson
hedge tag-plan --channel stable --bump auto --tags-file tags.txt --annotations-file annotations.ndjson

# 2. On x86 Linux CI (after full cargo test / clippy / deny pass):
hedge pack --input dist/linux-x86_64 --out out/app-linux-x86_64.tar.gz
hedge pack-source --repo . --vendor --out out/app-src.tar.gz

# 3. Assemble & sign release.json (--artifact-file / --source-file hash files directly):
hedge manifest \
  --config hedge.toml \
  --version 0.3.0 \
  --serial 2 \
  --channel stable \
  --offline-source \
  --artifact-file "x86_64-unknown-linux-gnu=out/app-linux-x86_64.tar.gz=https://.../app-linux-x86_64.tar.gz=tar_gz" \
  --source-file "out/app-src.tar.gz=https://.../app-src.tar.gz" \
  --out out/release.json
hedge sign --manifest out/release.json --key-file /secure/key.private.json --out out/release.json.sig
hedge verify --manifest out/release.json --sig out/release.json.sig --pubkey-file key.public.json

# 4. Generate storefront descriptors & lightweight bootstrap installers:
hedge storefront --config hedge.toml --manifest out/release.json --out-dir out/storefronts \
  --targets formula,flatpak,installers

# 5. Operator deploy, channel switch (stable <-> testing), status, recovery, and rollback:
hedge deploy --app-id app --channel stable --local-feed out/ --pubkey-file key.public.json --install-root ~/.local/share/app
hedge deploy --app-id app --channel testing --switch-channel --local-feed out/ --pubkey-file key.public.json --install-root ~/.local/share/app
hedge deploy --app-id app --channel stable --switch-channel --local-feed out/ --pubkey-file key.public.json --install-root ~/.local/share/app
hedge status --install-root ~/.local/share/app
hedge recover --install-root ~/.local/share/app --config hedge.toml
hedge rollback --install-root ~/.local/share/app
```
