use std::fs;
use std::process::Command;

fn hedge_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hedge")
}

#[test]
fn cli_end_to_end_keygen_pack_sign_verify_storefront_and_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let keys_dir = tmp.path().join("keys");

    // 1. Keygen (must never print secret key to stdout, must chmod 0600 on Unix).
    let keygen = Command::new(hedge_bin())
        .args(["keygen", "--key-id", "rel-2026", "--out-dir"])
        .arg(&keys_dir)
        .output()
        .unwrap();
    assert!(
        keygen.status.success(),
        "{:?}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let keygen_out: serde_json::Value = serde_json::from_slice(&keygen.stdout).unwrap();
    assert!(keygen_out.get("secret_key_hex").is_none());

    let priv_key = keys_dir.join("rel-2026.private.json");
    let pub_key = keys_dir.join("rel-2026.public.json");
    assert!(priv_key.is_file());
    assert!(pub_key.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&priv_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private key must be owner-only 0600");
    }

    // 2. Pack a sample source repo + a sample prebuilt directory.
    let repo = tmp.path().join("sample-repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();

    let src_tar = tmp.path().join("out/sample-src.tar.gz");
    let pack_src = Command::new(hedge_bin())
        .args(["pack-source", "--repo"])
        .arg(&repo)
        .arg("--out")
        .arg(&src_tar)
        .output()
        .unwrap();
    assert!(pack_src.status.success());
    let src_json: serde_json::Value = serde_json::from_slice(&pack_src.stdout).unwrap();
    let src_sha = src_json["sha256"].as_str().unwrap();
    let src_size = src_json["size"].as_u64().unwrap();

    let linux_dir = tmp.path().join("dist-linux");
    fs::create_dir_all(linux_dir.join("bin")).unwrap();
    fs::write(linux_dir.join("bin/sample"), b"fake-elf").unwrap();
    let linux_tar = tmp.path().join("out/sample-linux.tar.gz");
    let pack_linux = Command::new(hedge_bin())
        .args(["pack", "--input"])
        .arg(&linux_dir)
        .arg("--out")
        .arg(&linux_tar)
        .output()
        .unwrap();
    assert!(pack_linux.status.success());
    let linux_json: serde_json::Value = serde_json::from_slice(&pack_linux.stdout).unwrap();
    let linux_sha = linux_json["sha256"].as_str().unwrap();
    let linux_size = linux_json["size"].as_u64().unwrap();

    // 3. Write hedge.toml and assemble manifest.
    let hedge_toml = tmp.path().join("hedge.toml");
    fs::write(
        &hedge_toml,
        r#"app_id = "sample"
display_name = "Sample"
summary = "Sample Hotchi app"
homepage = "https://example.com/sample"
repository = "https://github.com/hotchi-dev/sample"
license = "MIT"
publisher = "Hotchi"
bundle_id = "com.example.Sample"
feed_base_url = "https://releases.example.com/sample"

[layout]
kind = "single_binary"

[[layout.bins]]
name = "sample"
rel_path = "bin/sample"

[source_recipe]
kind = "cargo_workspace"
profile = "release"
locked = true

[[source_recipe.outputs]]
cargo_bin = "sample"
install_rel_path = "bin/sample"

[storefronts]
homebrew_token = "sample"
flatpak_id = "com.example.Sample"
"#,
    )
    .unwrap();

    let manifest_path = tmp.path().join("out/release.json");
    let sig_path = tmp.path().join("out/release.json.sig");

    let mk = Command::new(hedge_bin())
        .args(["manifest", "--config"])
        .arg(&hedge_toml)
        .args([
            "--version",
            "0.1.0",
            "--serial",
            "1",
            "--channel",
            "stable",
            "--artifact",
            &format!(
                "x86_64-unknown-linux-gnu=https://releases.example.com/sample/v0.1.0/sample-linux.tar.gz={linux_sha}={linux_size}=tar_gz"
            ),
            "--source-file",
            &format!(
                "{}=https://releases.example.com/sample/v0.1.0/sample-src.tar.gz",
                src_tar.display()
            ),
            "--offline-source",
            "--out",
        ])
        .arg(&manifest_path)
        .output()
        .unwrap();
    assert!(
        mk.status.success(),
        "{:?}",
        String::from_utf8_lossy(&mk.stderr)
    );
    let parsed_manifest: hedge_core::ReleaseManifest =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let src_meta = parsed_manifest.source.as_ref().unwrap();
    assert_eq!(src_meta.sha256, src_sha);
    assert_eq!(src_meta.size, src_size);
    assert!(src_meta.recipe.offline);

    // 4. Sign and verify manifest.
    let sign = Command::new(hedge_bin())
        .args(["sign", "--manifest"])
        .arg(&manifest_path)
        .arg("--key-file")
        .arg(&priv_key)
        .arg("--out")
        .arg(&sig_path)
        .output()
        .unwrap();
    assert!(sign.status.success());

    let verify = Command::new(hedge_bin())
        .args(["verify", "--manifest"])
        .arg(&manifest_path)
        .arg("--sig")
        .arg(&sig_path)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .output()
        .unwrap();
    assert!(verify.status.success());

    // Tampered manifest must fail verification!
    let tampered = tmp.path().join("out/tampered.json");
    let orig = fs::read_to_string(&manifest_path).unwrap();
    fs::write(&tampered, orig.replace("0.1.0", "9.9.9")).unwrap();
    let bad_verify = Command::new(hedge_bin())
        .args(["verify", "--manifest"])
        .arg(&tampered)
        .arg("--sig")
        .arg(&sig_path)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .output()
        .unwrap();
    assert!(
        !bad_verify.status.success(),
        "tampered manifest must fail verify"
    );

    // 5. Generate storefronts (formula, flatpak, installers).
    let sf_dir = tmp.path().join("out/storefronts");
    let sf = Command::new(hedge_bin())
        .args(["storefront", "--config"])
        .arg(&hedge_toml)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--out-dir")
        .arg(&sf_dir)
        .args(["--targets", "formula,flatpak,installers"])
        .output()
        .unwrap();
    assert!(
        sf.status.success(),
        "{:?}",
        String::from_utf8_lossy(&sf.stderr)
    );
    assert!(sf_dir.join("homebrew/Formula/sample.rb").is_file());
    assert!(sf_dir.join("flatpak/com.example.Sample.yaml").is_file());
    assert!(sf_dir.join("installers/install.sh").is_file());
    assert!(
        fs::read_to_string(sf_dir.join("installers/install.sh"))
            .unwrap()
            .contains(src_sha)
    );

    // 6. Cleanup command on an install root with abandoned build junk.
    let fake_root = tmp.path().join("fake-install");
    fs::create_dir_all(fake_root.join("builds/abandoned")).unwrap();
    fs::write(fake_root.join("builds/abandoned/big.rlib"), vec![1u8; 2048]).unwrap();
    let clean = Command::new(hedge_bin())
        .args(["cleanup", "--install-root"])
        .arg(&fake_root)
        .output()
        .unwrap();
    assert!(clean.status.success());
    assert!(!fake_root.join("builds/abandoned").exists());
}

#[test]
fn cli_deploy_local_feed_strip_components_recover_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let keys_dir = tmp.path().join("keys");
    assert!(
        Command::new(hedge_bin())
            .args(["keygen", "--key-id", "k-local", "--out-dir"])
            .arg(&keys_dir)
            .status()
            .unwrap()
            .success()
    );
    let priv_key = keys_dir.join("k-local.private.json");
    let pub_key = keys_dir.join("k-local.public.json");

    let hedge_toml = tmp.path().join("hedge.toml");
    fs::write(
        &hedge_toml,
        r#"app_id = "sample"
display_name = "Sample"
summary = "Sample app"
homepage = "https://example.com/sample"
repository = "https://github.com/hotchi-dev/sample"
license = "MIT"
publisher = "Hotchi"
bundle_id = "com.example.Sample"
feed_base_url = "https://releases.example.com/sample"

[layout]
kind = "single_binary"

[[layout.bins]]
name = "sample"
rel_path = "bin/sample"

[layout.healthcheck]
rel_path = "bin/sample"
args = ["--version"]
timeout_secs = 5
expected_stdout_contains = "sample {version}"
"#,
    )
    .unwrap();

    let feed_dir = tmp.path().join("feed");
    fs::create_dir_all(feed_dir.join("stable")).unwrap();
    fs::create_dir_all(feed_dir.join("artifacts")).unwrap();
    let triple = hedge_core::current_target_triple();

    let publish = |ver: &str, serial: &str| {
        let stage = tmp.path().join(format!("pkg-{ver}"));
        let wrapped = stage.join(format!("sample-{ver}-{triple}"));
        fs::create_dir_all(wrapped.join("bin")).unwrap();
        let bin = wrapped.join("bin/sample");
        fs::write(&bin, format!("#!/bin/sh\necho sample {ver}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let archive = feed_dir
            .join("artifacts")
            .join(format!("sample-{ver}.tar.gz"));
        let pack = Command::new(hedge_bin())
            .args(["pack", "--input"])
            .arg(&stage)
            .arg("--out")
            .arg(&archive)
            .output()
            .unwrap();
        assert!(pack.status.success());

        let manifest = feed_dir.join("stable/release.json");
        let sig = feed_dir.join("stable/release.json.sig");
        let mk = Command::new(hedge_bin())
            .args(["manifest", "--config"])
            .arg(&hedge_toml)
            .args([
                "--version",
                ver,
                "--serial",
                serial,
                "--channel",
                "stable",
                "--artifact-file",
                &format!(
                    "{triple}={}=https://releases.example.com/sample/v{ver}/sample-{ver}.tar.gz=tar_gz=1",
                    archive.display()
                ),
                "--out",
            ])
            .arg(&manifest)
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "{:?}",
            String::from_utf8_lossy(&mk.stderr)
        );

        let sg = Command::new(hedge_bin())
            .args(["sign", "--manifest"])
            .arg(&manifest)
            .arg("--key-file")
            .arg(&priv_key)
            .arg("--out")
            .arg(&sig)
            .output()
            .unwrap();
        assert!(sg.status.success());
    };

    let install_root = tmp.path().join("install");
    let bin_dir = tmp.path().join("bin");

    // Deploy 1.0.0 from offline local feed with strip_components=1.
    publish("1.0.0", "1");
    let d1 = Command::new(hedge_bin())
        .args([
            "deploy",
            "--app-id",
            "sample",
            "--channel",
            "stable",
            "--local-feed",
        ])
        .arg(&feed_dir)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .arg("--install-root")
        .arg(&install_root)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert!(
        d1.status.success(),
        "{:?}",
        String::from_utf8_lossy(&d1.stderr)
    );
    let out1 = Command::new(bin_dir.join("sample")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out1.stdout).trim(), "sample 1.0.0");

    // Deploy 2.0.0.
    publish("2.0.0", "2");
    let d2 = Command::new(hedge_bin())
        .args([
            "deploy",
            "--app-id",
            "sample",
            "--channel",
            "stable",
            "--local-feed",
        ])
        .arg(&feed_dir)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .arg("--install-root")
        .arg(&install_root)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert!(
        d2.status.success(),
        "{:?}",
        String::from_utf8_lossy(&d2.stderr)
    );
    let out2 = Command::new(bin_dir.join("sample")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out2.stdout).trim(), "sample 2.0.0");

    // Simulate interrupted activation and verify `hedge recover` repairs `current` + bin link.
    fs::remove_file(install_root.join("current")).unwrap();
    fs::remove_file(bin_dir.join("sample")).unwrap();
    let rec = Command::new(hedge_bin())
        .args(["recover", "--install-root"])
        .arg(&install_root)
        .arg("--config")
        .arg(&hedge_toml)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert!(
        rec.status.success(),
        "{:?}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let out_rec = Command::new(bin_dir.join("sample")).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_rec.stdout).trim(),
        "sample 2.0.0"
    );

    // Roll back via `hedge rollback` to 1.0.0.
    let rb = Command::new(hedge_bin())
        .args(["rollback", "--install-root"])
        .arg(&install_root)
        .output()
        .unwrap();
    assert!(
        rb.status.success(),
        "{:?}",
        String::from_utf8_lossy(&rb.stderr)
    );
    let out_rb = Command::new(bin_dir.join("sample")).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_rb.stdout).trim(),
        "sample 1.0.0"
    );
}

#[test]
fn cli_channel_switch_status_and_trunk_tag_commands() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Test trunk-based SemVer tag planning, classification, and annotation verification.
    let tags_file = tmp.path().join("tags.txt");
    fs::write(
        &tags_file,
        "v0.1.0-build.1\nv0.1.0\nv0.2.0-build.1\nv0.2.0-build.2\n",
    )
    .unwrap();
    let ann_file = tmp.path().join("annotations.ndjson");
    let sha = "a".repeat(40);
    let msha = hedge_core::sha256_hex(b"release-manifest");
    fs::write(
        &ann_file,
        format!(
            "{{\"schema\":1,\"app_id\":\"sample\",\"version\":\"0.1.0\",\"sha\":\"{sha}\",\"channel\":\"stable\",\"serial\":2,\"manifest_sha256\":\"{msha}\"}}\n\
             {{\"schema\":1,\"app_id\":\"sample\",\"version\":\"0.2.0-build.2\",\"sha\":\"{sha}\",\"channel\":\"testing\",\"serial\":7,\"manifest_sha256\":\"{msha}\"}}\n"
        ),
    )
    .unwrap();

    let plan_testing = Command::new(hedge_bin())
        .args(["tag-plan", "--channel", "testing", "--tags-file"])
        .arg(&tags_file)
        .arg("--annotations-file")
        .arg(&ann_file)
        .output()
        .unwrap();
    assert!(
        plan_testing.status.success(),
        "{:?}",
        String::from_utf8_lossy(&plan_testing.stderr)
    );
    let pt: serde_json::Value = serde_json::from_slice(&plan_testing.stdout).unwrap();
    assert_eq!(pt["tag"], "v0.2.0-build.3");
    assert_eq!(pt["version"], "0.2.0-build.3");
    assert_eq!(pt["channel"], "testing");
    assert_eq!(pt["serial"], 8);

    let plan_stable = Command::new(hedge_bin())
        .args(["tag-plan", "--channel", "stable", "--tags-file"])
        .arg(&tags_file)
        .arg("--annotations-file")
        .arg(&ann_file)
        .output()
        .unwrap();
    assert!(
        plan_stable.status.success(),
        "{:?}",
        String::from_utf8_lossy(&plan_stable.stderr)
    );
    let ps: serde_json::Value = serde_json::from_slice(&plan_stable.stdout).unwrap();
    assert_eq!(ps["tag"], "v0.2.0");
    assert_eq!(ps["source_tag"], "v0.2.0-build.2");
    assert_eq!(ps["channel"], "stable");
    assert_eq!(ps["serial"], 3);

    let classify = Command::new(hedge_bin())
        .args(["tag-classify", "--tag", "v0.3.0-testing.1"])
        .output()
        .unwrap();
    assert!(classify.status.success());
    let cl: serde_json::Value = serde_json::from_slice(&classify.stdout).unwrap();
    assert_eq!(cl["channel"], "testing");
    assert_eq!(cl["version"], "0.3.0-testing.1");

    let one_ann = tmp.path().join("one-ann.json");
    fs::write(
        &one_ann,
        format!(
            "{{\"schema\":1,\"app_id\":\"sample\",\"version\":\"0.2.0-build.2\",\"sha\":\"{sha}\",\"channel\":\"testing\",\"serial\":7,\"manifest_sha256\":\"{msha}\"}}"
        ),
    )
    .unwrap();
    assert!(
        Command::new(hedge_bin())
            .args([
                "tag-verify",
                "--annotation-file",
                one_ann.to_str().unwrap(),
                "--version",
                "v0.2.0-build.2",
                "--sha",
                &sha,
                "--channel",
                "testing",
            ])
            .status()
            .unwrap()
            .success()
    );
    // Wrong channel MUST fail tag-verify!
    assert!(
        !Command::new(hedge_bin())
            .args([
                "tag-verify",
                "--annotation-file",
                one_ann.to_str().unwrap(),
                "--version",
                "v0.2.0-build.2",
                "--sha",
                &sha,
                "--channel",
                "stable",
            ])
            .status()
            .unwrap()
            .success()
    );

    // 2. End-to-end two-way channel switching via `hedge deploy --switch-channel` + `hedge status`.
    let keys_dir = tmp.path().join("keys");
    assert!(
        Command::new(hedge_bin())
            .args(["keygen", "--key-id", "k-sw", "--out-dir"])
            .arg(&keys_dir)
            .status()
            .unwrap()
            .success()
    );
    let priv_key = keys_dir.join("k-sw.private.json");
    let pub_key = keys_dir.join("k-sw.public.json");

    let hedge_toml = tmp.path().join("hedge.toml");
    fs::write(
        &hedge_toml,
        r#"app_id = "sample"
display_name = "Sample"
summary = "Sample app"
homepage = "https://example.com/sample"
repository = "https://github.com/hotchi-dev/sample"
license = "MIT"
publisher = "Hotchi"
bundle_id = "com.example.Sample"
feed_base_url = "https://releases.example.com/sample"

[layout]
kind = "single_binary"

[[layout.bins]]
name = "sample"
rel_path = "bin/sample"

[layout.healthcheck]
rel_path = "bin/sample"
args = ["--version"]
timeout_secs = 5
expected_stdout_contains = "sample {version}"
"#,
    )
    .unwrap();

    let feed_dir = tmp.path().join("feed");
    fs::create_dir_all(feed_dir.join("stable")).unwrap();
    fs::create_dir_all(feed_dir.join("testing")).unwrap();
    let triple = hedge_core::current_target_triple();

    let publish = |channel: &str, ver: &str, serial: &str| {
        let stage = tmp.path().join(format!("pkg-{channel}-{ver}-{serial}"));
        fs::create_dir_all(stage.join("bin")).unwrap();
        let bin = stage.join("bin/sample");
        fs::write(&bin, format!("#!/bin/sh\necho sample {ver} {channel}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let archive = feed_dir
            .join(channel)
            .join(format!("sample-{ver}-{channel}.tar.gz"));
        assert!(
            Command::new(hedge_bin())
                .args(["pack", "--input"])
                .arg(&stage)
                .arg("--out")
                .arg(&archive)
                .status()
                .unwrap()
                .success()
        );
        let manifest = feed_dir.join(channel).join("release.json");
        let sig = feed_dir.join(channel).join("release.json.sig");
        assert!(
            Command::new(hedge_bin())
                .args(["manifest", "--config"])
                .arg(&hedge_toml)
                .args([
                    "--version",
                    ver,
                    "--serial",
                    serial,
                    "--channel",
                    channel,
                    "--artifact-file",
                    &format!(
                        "{triple}={}=https://releases.example.com/sample/{channel}/sample-{ver}-{channel}.tar.gz=tar_gz",
                        archive.display()
                    ),
                    "--out",
                ])
                .arg(&manifest)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(hedge_bin())
                .args(["sign", "--manifest"])
                .arg(&manifest)
                .arg("--key-file")
                .arg(&priv_key)
                .arg("--out")
                .arg(&sig)
                .status()
                .unwrap()
                .success()
        );
    };

    let install_root = tmp.path().join("install");
    let bin_dir = tmp.path().join("bin");

    // Deploy stable 1.0.0 (serial 1) -> upgrade stable 1.1.0 (serial 2).
    publish("stable", "1.0.0", "1");
    assert!(
        Command::new(hedge_bin())
            .args([
                "deploy",
                "--app-id",
                "sample",
                "--channel",
                "stable",
                "--local-feed"
            ])
            .arg(&feed_dir)
            .arg("--pubkey-file")
            .arg(&pub_key)
            .arg("--install-root")
            .arg(&install_root)
            .arg("--bin-dir")
            .arg(&bin_dir)
            .status()
            .unwrap()
            .success()
    );
    publish("stable", "1.1.0", "2");
    assert!(
        Command::new(hedge_bin())
            .args([
                "deploy",
                "--app-id",
                "sample",
                "--channel",
                "stable",
                "--local-feed"
            ])
            .arg(&feed_dir)
            .arg("--pubkey-file")
            .arg(&pub_key)
            .arg("--install-root")
            .arg(&install_root)
            .arg("--bin-dir")
            .arg(&bin_dir)
            .status()
            .unwrap()
            .success()
    );

    // Publish testing 1.2.0-build.1 (serial 10).
    publish("testing", "1.2.0-build.1", "10");

    // Without --switch-channel, deploying testing MUST fail!
    let refused = Command::new(hedge_bin())
        .args([
            "deploy",
            "--app-id",
            "sample",
            "--channel",
            "testing",
            "--local-feed",
        ])
        .arg(&feed_dir)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .arg("--install-root")
        .arg(&install_root)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert!(!refused.status.success());

    // With --switch-channel, switching stable -> testing succeeds!
    let to_testing = Command::new(hedge_bin())
        .args([
            "deploy",
            "--app-id",
            "sample",
            "--channel",
            "testing",
            "--switch-channel",
            "--local-feed",
        ])
        .arg(&feed_dir)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .arg("--install-root")
        .arg(&install_root)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert!(
        to_testing.status.success(),
        "{:?}",
        String::from_utf8_lossy(&to_testing.stderr)
    );
    let out_t = Command::new(bin_dir.join("sample")).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_t.stdout).trim(),
        "sample 1.2.0-build.1 testing"
    );

    // Replaying older stable 1.0.0 (serial 1 < stable floor 2) MUST STILL FAIL even with --switch-channel!
    publish("stable", "1.0.0", "1");
    let replay_old = Command::new(hedge_bin())
        .args([
            "deploy",
            "--app-id",
            "sample",
            "--channel",
            "stable",
            "--switch-channel",
            "--local-feed",
        ])
        .arg(&feed_dir)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .arg("--install-root")
        .arg(&install_root)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert!(!replay_old.status.success());

    // Switching back to current live stable 1.1.0 (serial 2 == stable floor 2) SUCCEEDS!
    publish("stable", "1.1.0", "2");
    let back_stable = Command::new(hedge_bin())
        .args([
            "deploy",
            "--app-id",
            "sample",
            "--channel",
            "stable",
            "--switch-channel",
            "--local-feed",
        ])
        .arg(&feed_dir)
        .arg("--pubkey-file")
        .arg(&pub_key)
        .arg("--install-root")
        .arg(&install_root)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert!(
        back_stable.status.success(),
        "{:?}",
        String::from_utf8_lossy(&back_stable.stderr)
    );
    let out_s = Command::new(bin_dir.join("sample")).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out_s.stdout).trim(),
        "sample 1.1.0 stable"
    );

    // `hedge status` reports clean state, active channel stable, and both channel floors preserved.
    let status = Command::new(hedge_bin())
        .args(["status", "--install-root"])
        .arg(&install_root)
        .output()
        .unwrap();
    assert!(status.status.success());
    let st: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(st["consistency"]["state"], "clean");
    assert_eq!(st["receipt"]["current_version"], "1.1.0");
    assert_eq!(st["receipt"]["current_channel"], "stable");
    assert_eq!(st["receipt"]["previous_version"], "1.2.0-build.1");
    assert_eq!(st["receipt"]["previous_channel"], "testing");
    assert_eq!(st["receipt"]["channel_high_water_serials"]["stable"], 2);
    assert_eq!(st["receipt"]["channel_high_water_serials"]["testing"], 10);
}
