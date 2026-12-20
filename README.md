# hedge

Lightweight, decentralized, cross-platform Rust updater library, on-device builder, cleanup manager, and storefront generator for desktop, CLI, and service applications.

## Why `hedge`?

1. **Decentralized per-app ownership.** Each application embeds `hedge` directly with its own Ed25519 verifying key ring, feed URL, channels, and native UI. There is no central launcher, shared daemon, or cross-app runtime coupling.
2. **x86-tested signed prebuilts *and* on-device source builds.**
   - x86 Linux CI runs full tests, Clippy/deny checks, Linux/cross-target builds, and signs both prebuilt archives and vendored source snapshots (`hedge pack-source --vendor`) without paid macOS or Windows CI minutes.
   - Devices use prebuilt binaries when present, or fall back seamlessly to downloading the signed, x86-tested source snapshot (including offline-vendored dependencies), compiling natively with bounded jobs + low priority (`nice -n 19`), assembling and ad-hoc signing macOS `.app` bundles (`Contents/MacOS/`, `Contents/Resources/`, `Info.plist`) when configured, installing atomically, and deleting the temporary build directory immediately.
   - Reusable x86 Linux GitHub Actions workflows (`.github/workflows/trunk-release.yml` and `.github/workflows/release-package.yml`) package and sign releases with zero Python or `jq` dependencies.
3. **Trunk-based two-stage SemVer releases & safe two-way channel switching (`stable` ↔ `testing`).**
   - Supports a single-trunk (`main`) delivery model: commits land on `main`, Stage 1 tags a verified green `main` commit with `vX.Y.Z-build.N` to publish the `testing` channel, and Stage 2 promotes a verified `vX.Y.Z-build.N` tag to `vX.Y.Z` (operator-gated) to publish the `stable` channel.
   - Daily-driver devices stay on `stable` by default and never silently switch channels (`ChannelSwitchRequired`). Users can explicitly opt in to switch to `testing` (`Updater::check_channel_switch` / `hedge deploy --channel testing --switch-channel`) and switch cleanly back to `stable` while `receipt.json` tracks independent monotonic `channel_high_water_serials` per channel so older releases on either channel can never be replayed.
4. **Automatic cleanup, store locking, & rollback safety.**
   - Temporary download staging trees and multi-gigabyte on-device `target/` build directories clean up automatically via RAII guards (including on failure).
   - Cross-process advisory locking (`<install_root>/.hedge.lock`), `0o700` Unix store directories, per-channel monotonic `channel_high_water_serials` + `high_water_serial` rollback-replay protection, bounded env-cleared healthchecks (`timeout_secs`, `expected_stdout_contains`), and interrupted-activation repair (`recover()` / `hedge recover`).
   - `cleanup()` / `hedge cleanup` reports exact disk usage and prunes stale versions while strictly protecting `current`, any unhealthy rollback target, and any staged release pending restart — and never touches user config or data.
   - 3-strike startup guard rolls back automatically to the previous working version and restores `previous_channel` if a new release crashes before calling `mark_healthy()`.
5. **Storefront coexistence, offline local feeds, & generation.**
   - One verified `release.json` + `hedge.toml` generates **Homebrew Casks** (`auto_updates true`), **Homebrew Formulae**, **Winget v1.6.0 manifests**, **Flatpak manifests + AppStream metainfo**, and **bootstrap install scripts** (`install.sh` / `install.ps1`).
   - Supports both HTTPS feeds (`ureq` + `rustls`, optional `pinned_ca_pem`) and verified offline/local directory feeds (`UpdaterConfig::with_local_feed_dir` / `hedge deploy --local-feed <dir>`).
   - At runtime, `hedge` detects installation origin (`Standalone`, `HomebrewCask`, `HomebrewFormula`, `Winget`, `Flatpak`, `SystemPackage`): standalone, Homebrew Cask, and Winget installs self-update cleanly, while Flatpak and read-only system installs report `ExternallyManagedUpdate` with an update hint instead of failing on read-only paths.

## Workspace crates

| Crate | Purpose |
|---|---|
| `crates/hedge-core` | Pure, zero-network, zero-async engine: Ed25519 signing/rotation, policy, provenance, hardened `.tar.gz`/`.zip` archives, bounded on-device Cargo builder, atomic install store + OS projections, cleanup/GC, and storefront generators. |
| `crates/hedge` | App-facing library crate: re-exports `hedge-core` plus bounded sync HTTPS (`ureq` + `rustls`, zero Tokio, optional private CA PEM) and the high-level `Updater` facade. |
| `crates/hedge-cli` | Maintainer / x86 CI / operator CLI (`hedge`): `keygen`, `pack`, `pack-source`, `manifest`, `sign`, `verify`, `storefront`, `deploy`, `status`, `rollback`, `recover`, `cleanup`, `tag-plan`, `tag-classify`, `tag-verify`. |

## Quickstart (embedding in an app)

```rust,no_run
use hedge::{CheckOutcome, TrustedKey, Updater, UpdaterConfig, Version};

let config = UpdaterConfig::new(
    "acme-studio",
    "stable",
    Version::parse("0.1.0")?,
    "https://releases.example.com/acme-studio",
    vec![TrustedKey {
        key_id: "acme-studio-2026-12".into(),
        public_key_hex: "<64-hex-ed25519-pubkey>".into(),
    }],
    "/home/user/.local/share/acme-studio",
);

let updater = Updater::new(config)?;
let _startup = updater.startup_check()?; // 3-strike rollback guard

match updater.check(None)? {
    CheckOutcome::UpToDate { .. } => {}
    CheckOutcome::ExternallyManagedUpdate { release, hint, .. } => {
        // Installed via Flatpak or system package manager — show notice in your UI.
        eprintln!("{} available: {hint}", release.parsed_version);
    }
    CheckOutcome::UpdateAvailable(verified) => {
        let staged = updater.stage(&verified, None, |_progress| {})?;
        let (_applied, _cleanup) = updater.apply(&staged)?;
    }
}

updater.mark_healthy()?;
# Ok::<(), hedge::Error>(())
```

See [docs/design.md](docs/design.md) for architecture details, security invariants, x86 CI release flow, and example `hedge.toml` templates for desktop bundles and CLI tools.

## Development

```sh
make check   # cargo fmt --check, clippy -D warnings, cargo deny
make test    # cargo nextest + doctests
make build   # release build of hedge-cli
```

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
