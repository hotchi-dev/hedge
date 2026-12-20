# hotchi-dev/hedge — agent instructions

`hedge` is a decentralized, lightweight, cross-platform Rust updater library,
on-device builder, cleanup manager, and storefront descriptor generator for
desktop, CLI, and service applications.

## Design invariants (never break these)

1. **Decentralized per-app ownership.** `hedge` is a Rust library crate (plus
   the `hedge` maintainer/CI CLI). There is no central app store, shared
   runtime daemon, or bundled GUI. Each app embeds `hedge`, owns its own feed
   URL, embedded Ed25519 verifying key ring, channels, and UI.
2. **Signed, fail-closed updates.** Every `release.json` is verified with
   strict Ed25519 (`hedge-release-v1\0` domain separation) against pinned
   verifying keys before any download or build starts. Reject expired
   manifests, regressed serials, unsigned rollbacks, non-HTTPS URLs (except
   explicit test-only loopback opt-in), and SHA-256 or byte-length mismatches.
3. **Dual artifact delivery (prebuilt + x86-tested signed source builds).**
   x86 Linux servers run full CI, tests, and signing without paid macOS or
   Windows GitHub runner minutes. Devices consume prebuilt archives when
   available, or pull the signed, locked source snapshot and compile natively
   on-device with bounded jobs, low priority, and deterministic argv (never
   shell `eval`), then clean up immediately.
4. **Storefront coexistence.** Runtime install-origin detection (`Standalone`,
   `HomebrewCask`, `HomebrewFormula`, `Winget`, `Flatpak`, `SystemPackage`)
   ensures Flatpak and read-only system installs report `ExternallyManaged`
   instead of failing on read-only paths, while standalone, Homebrew Cask
   (`auto_updates true`), and Winget installs self-update cleanly.
5. **Cleanup is first-class.** Staging trees and on-device build `target/`
   directories clean up automatically (including on failure via RAII guards).
   `cleanup()` prunes old versions beyond `keep_previous` while strictly
   protecting `current`, an unhealthy rollback target, and pending staged
   releases, and never touches user config or data directories.
6. **Zero hidden async runtime & rustls only.** Sync HTTP via `ureq` +
   `rustls`. No Tokio, OpenSSL, `native-tls`, `bincode`, or `unsafe_code`.

## Workspace layout

- `crates/hedge-core`: Pure, zero-network core engine (signing, manifest,
  policy, provenance, hardened archives, versioned store, on-device builder,
  cleanup/GC, OS projections, storefront generators).
- `crates/hedge`: App-facing library crate re-exporting `hedge-core` plus
  bounded sync HTTPS transport and the high-level `Updater` facade.
- `crates/hedge-cli`: Maintainer/CI CLI (`keygen`, `pack`, `pack-source`,
  `manifest`, `sign`, `verify`, `storefront`, `deploy`, `status`, `rollback`,
  `recover`, `cleanup`, `tag-plan`, `tag-classify`, `tag-verify`).

## Build, test, and landing

- Toolchain: pinned in `rust-toolchain.toml` (`1.100.1`), Edition 2024,
  workspace `resolver = "3"`.
- On shared or memory-constrained hosts, check `MemAvailable` (>10 GB) before
  large builds and run with `nice -n 19` and bounded `-j`.
- Required local gates before opening a PR into `main`:
  - `make check` (`cargo fmt --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo deny --locked check`)
  - `make test` (`cargo nextest run --no-tests=fail` + doc tests)
- Write tests that fail on regressions: no silent skips, mutation-verified
  security and cleanup assertions, and no outbound network in tests.
- Land changes through PRs into `main` (`gh pr create -R hotchi-dev/hedge -B main`).
