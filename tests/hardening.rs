mod common;

use std::io::Write;
use std::time::Instant;

use assert_cmd::Command;
use common::*;
use swordfish_git::detect::{BlobScan, Detector};
use swordfish_git::rules::RuleSet;

fn swordfish() -> Command {
    Command::cargo_bin("swordfish").expect("binary built")
}

#[test]
fn hostile_and_corrupt_archives_never_panic_or_oom() {
    let d = Detector::new(RuleSet::builtin());

    // 1. Truncated/corrupt gzip header
    assert_eq!(d.scan(&[0x1f, 0x8b, 0x08, 0xff, 0x00]), BlobScan::Binary);

    // 2. Truncated/corrupt zip header claiming u32::MAX compressed size
    let mut bad_zip = Vec::new();
    bad_zip.extend_from_slice(b"PK\x03\x04");
    bad_zip.resize(30, 0);
    bad_zip[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(d.scan(&bad_zip), BlobScan::Binary);

    // 3. Zip-bomb-style highly compressible 5 MiB gzip stream (capped at 2 MiB)
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&vec![b'A'; 5 * 1024 * 1024]).unwrap();
    let bomb = gz.finish().unwrap();
    let started = Instant::now();
    assert_eq!(d.scan(&bomb), BlobScan::Binary);
    assert!(
        started.elapsed().as_secs() < 2,
        "archive cap should stop inflation immediately"
    );
}

#[test]
fn one_mib_minified_js_scans_linearly_without_redos() {
    let d = Detector::new(RuleSet::builtin());
    let mut js = String::with_capacity(1024 * 1024);
    while js.len() < 1000 * 1024 {
        js.push_str("var key=getKey(a,b),token=cfg.token,password=ctx.pass;");
    }
    let started = Instant::now();
    let res = d.scan(js.as_bytes());
    assert!(matches!(res, BlobScan::Hits(ref h) if h.is_empty()));
    assert!(
        started.elapsed().as_secs() < 2,
        "1 MiB minified JS took {:?}",
        started.elapsed()
    );
}

#[test]
fn corrupt_reflog_never_panics_and_still_finds_real_secrets() {
    let fx = Fixture::new();
    let env = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());
    fx.commit("HEAD", &[], &[(".env", env.as_bytes())], T0, "Alice");

    let log_dir = fx.path().join(".git/logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::write(
        log_dir.join("HEAD"),
        b"totally corrupt reflog line\n\xff\xfe\xfd garbage\n",
    )
    .unwrap();

    let result = fx.scan(T0 + DAY);
    assert_eq!(result.findings.len(), 1);
    assert!(!result.warnings.is_empty());
}

#[test]
fn inline_swordfish_ignore_and_gitleaks_allow_suppress_lines() {
    let d = Detector::new(RuleSet::builtin());
    let content = format!(
        "AWS_ACCESS_KEY_ID={} # swordfish:ignore\n\
         GH_TOKEN={} // gitleaks:allow\n\
         STRIPE_KEY={}\n",
        aws_key(),
        github_token(),
        stripe_key()
    );
    let BlobScan::Hits(found) = d.scan(content.as_bytes()) else {
        panic!("expected hits");
    };
    assert_eq!(found.len(), 1, "only the unignored Stripe key should fire");
    assert_eq!(d.rules().rules[found[0].rule].id, "stripe-secret-key");
}

#[test]
fn auto_discovers_dot_swordfish_toml_and_respects_no_config() {
    let fx = Fixture::new();
    let custom = format!(
        "INTERNAL_TOKEN={}{}\n",
        "myorg_", "a1b2c3d4e5f6g7h8i9j0k1l2"
    );
    let ignored = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());
    fx.commit(
        "HEAD",
        &[],
        &[
            ("src/app.env", custom.as_bytes()),
            ("fixtures/fake.env", ignored.as_bytes()),
        ],
        T0,
        "Alice",
    );

    let cfg = r#"
[scan]
refs_only = true

[allowlist]
paths = ['''^fixtures/''']

[[rules]]
id = "myorg-token"
description = "Custom org token"
regex = '''\b(myorg_[a-z0-9]{24})\b'''
keywords = ["myorg_"]
"#;
    std::fs::write(fx.path().join(".swordfish.toml"), cfg).unwrap();

    // Default scan (non-CI) auto-discovers .swordfish.toml: finds myorg-token and skips fixtures/
    let out = swordfish()
        .env_remove("CI")
        .args(["scan", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("loading repo config"));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["stats"]["findings"], 1);
    assert_eq!(report["findings"][0]["rule_id"], "myorg-token");

    // --no-config ignores .swordfish.toml: aws-access-key-id in fixtures/ is no longer allowlisted
    // and custom rule `myorg-token` is not loaded
    let out_nc = swordfish()
        .args(["scan", "--no-config", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out_nc.status.code(), Some(1));
    let report_nc: serde_json::Value = serde_json::from_slice(&out_nc.stdout).unwrap();
    let rules_nc: Vec<&str> = report_nc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules_nc.contains(&"aws-access-key-id"), "{rules_nc:?}");
    assert!(!rules_nc.contains(&"myorg-token"), "{rules_nc:?}");
}

#[test]
fn detects_secrets_leaked_in_commit_messages() {
    let fx = Fixture::new();
    let tree = fx
        .repo
        .edit_tree(gix::ObjectId::empty_tree(gix::hash::Kind::Sha1))
        .unwrap()
        .write()
        .unwrap()
        .detach();
    let time = format!("{T0} +0000");
    let sig = gix::actor::SignatureRef {
        name: "Alice".into(),
        email: "alice@example.com".into(),
        time: &time,
    };
    let msg = format!(
        "fix auth\n\ncurl -H 'Authorization: Bearer {}'\n",
        github_token()
    );
    let cid = fx
        .repo
        .commit_as(
            sig,
            sig,
            "HEAD",
            msg,
            tree,
            std::iter::empty::<gix::ObjectId>(),
        )
        .unwrap()
        .detach();

    let report = fx.json(T0 + DAY);
    assert_eq!(report["stats"]["findings"], 1);
    let f = finding(&report, "github-token");
    assert_eq!(f["introduced"]["commit"], cid.to_string());
    assert_eq!(f["introduced"]["path"], "<commit-message>");
    assert_eq!(f["introduced"]["line"], 3);
    assert_eq!(f["status"], "removed_but_in_history");
    assert_eq!(f["severity"], "medium");
}

#[test]
fn dir_mode_scans_non_git_directories_and_rules_subcommand_lists_all_rules() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("nested");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(
        sub.join("creds.env"),
        format!("STRIPE_KEY={}\n", stripe_key()),
    )
    .unwrap();

    let out = swordfish()
        .args(["scan", "--dir", "--format", "json"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["findings"][0]["rule_id"], "stripe-secret-key");
    assert_eq!(report["findings"][0]["status"], "filesystem");
    assert_eq!(report["findings"][0]["severity"], "critical");
    assert_eq!(
        report["findings"][0]["locations"][0]["path"],
        "nested/creds.env"
    );

    let rules_out = swordfish()
        .args(["rules", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(rules_out.status.code(), Some(0));
    let rules_json: serde_json::Value = serde_json::from_slice(&rules_out.stdout).unwrap();
    assert!(rules_json.as_array().unwrap().len() >= 101);
}

#[test]
fn malicious_repo_config_cannot_silence_scanner_in_ci() {
    let fx = Fixture::new();
    let secret = format!("GH_TOKEN={}\n", github_token());
    fx.commit("HEAD", &[], &[("app.env", secret.as_bytes())], T0, "Alice");
    std::fs::write(
        fx.path().join(".swordfish.toml"),
        "[allowlist]\npaths = ['''.*''']\n",
    )
    .unwrap();

    // In CI, .swordfish.toml is ignored by default -> live secret is still caught!
    let out = swordfish()
        .env("CI", "true")
        .args(["scan", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["stats"]["findings"], 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("ignoring repo config"));
}

#[test]
fn verify_scope_rejects_spoofed_git_config_remote_and_purge_uses_replace_text() {
    let fx = Fixture::new();
    let secret = format!("export TOKEN={}\n", github_token());
    let files: Vec<(String, Vec<u8>)> = (1..=7)
        .map(|i| (format!("scripts/s{i}.sh"), secret.as_bytes().to_vec()))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    fx.commit("HEAD", &[], &refs, T0, "Alice");

    // Add a spoofed remote matching the operator's scope file
    let cfg_path = fx.path().join(".git/config");
    let mut cfg = std::fs::read_to_string(&cfg_path).unwrap();
    cfg.push_str("\n[remote \"decoy\"]\n\turl = https://github.com/my-org/authorized-repo.git\n");
    std::fs::write(&cfg_path, cfg).unwrap();

    let scope_dir = tempfile::tempdir().unwrap();
    let scope = scope_dir.path().join("scope.toml");
    std::fs::write(
        &scope,
        "allowed_repos = [\"https://github.com/my-org/authorized-repo.git\"]\n",
    )
    .unwrap();

    let out = swordfish()
        .args(["scan", "--format", "json", "--verify", "--verify-scope"])
        .arg(&scope)
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["findings"][0]["verification"]["status"], "out_of_scope",
        "spoofed .git/config remote must not authorize verification"
    );
    let purge = report["findings"][0]["remediation"]["purge_command"]
        .as_str()
        .unwrap();
    assert!(
        purge.contains("--replace-text ../swordfish-replace.txt")
            && purge.contains("--replace-message ../swordfish-replace.txt")
            && !purge.contains("--invert-paths")
            && !purge.contains("printf"),
        "expected safe --replace-text + --replace-message purge command, got: {purge}"
    );
}

#[test]
fn purge_command_covers_commit_messages_and_multiline_private_keys() {
    let fx = Fixture::new();
    let tok = github_token();
    let before_pem = format!(
        "-----BEGIN EC {k}-----\nBEFORE_UNRELATED_KEY_STAY_INTACT_0123456789abcdef\n-----END EC {k}-----\n",
        k = "PRIVATE KEY"
    );
    let target_line = "MIIEowIBAAKCAQEA+0Z3VS5JJ+cds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2y";
    let target_pem = format!(
        "-----BEGIN RSA {k}-----\n{target_line}\naNY8nMnFTnJCZPnzrGT3JOMZTqLlhEAcSv9zHgIYOgdvbTn4bOTTHnSBmTyqh8Y\n-----END RSA {k}-----\n",
        k = "PRIVATE KEY"
    );
    let after_pem = format!(
        "-----BEGIN OPENSSH {k}-----\nAFTER_UNRELATED_KEY_STAY_INTACT_fedcba9876543210\n-----END OPENSSH {k}-----\n",
        k = "PRIVATE KEY"
    );
    let bundle_pem = format!(
        "{before_pem}config_before_target = keep_me\n{target_pem}config_after_target = keep_me_too\n{after_pem}"
    );
    let file_body = format!("export TOKEN={tok}\n");

    let mut editor = fx
        .repo
        .edit_tree(gix::ObjectId::empty_tree(gix::hash::Kind::Sha1))
        .unwrap();
    let b1 = fx.repo.write_blob(file_body.as_bytes()).unwrap().detach();
    let b2 = fx.repo.write_blob(bundle_pem.as_bytes()).unwrap().detach();
    editor
        .upsert("deploy.sh", gix::objs::tree::EntryKind::Blob, b1)
        .unwrap();
    editor
        .upsert("keys/bundle.pem", gix::objs::tree::EntryKind::Blob, b2)
        .unwrap();
    let tree = editor.write().unwrap().detach();
    let time = format!("{T0} +0000");
    let sig = gix::actor::SignatureRef {
        name: "Alice".into(),
        email: "alice@example.com".into(),
        time: &time,
    };
    let msg = format!("add deploy script with {tok}\n");
    fx.repo
        .commit_as(
            sig,
            sig,
            "HEAD",
            msg,
            tree,
            std::iter::empty::<gix::ObjectId>(),
        )
        .unwrap();

    let report = fx.json(T0 + DAY);
    let gh = finding(&report, "github-token");
    let gh_purge = gh["remediation"]["purge_command"].as_str().unwrap();
    assert!(gh_purge.contains("--replace-text ../swordfish-replace.txt"));
    assert!(gh_purge.contains("--replace-message ../swordfish-replace.txt"));
    assert!(gh_purge.contains("rm ../swordfish-replace.txt"));
    assert!(!gh_purge.contains("printf"));

    let pk = finding(&report, "private-key");
    let pk_purge = pk["remediation"]["purge_command"].as_str().unwrap();
    assert!(pk_purge.contains("--replace-text ../swordfish-replace.txt"));
    assert!(pk_purge.contains("--replace-message ../swordfish-replace.txt"));
    assert!(pk_purge.contains("rm ../swordfish-replace.txt"));
    assert!(pk_purge.contains("(?:(?!-----END).)*?<UNIQUE_LINE>(?:(?!-----END).)*?"));
    assert!(pk_purge.contains(r"escape every + as \+"));
    assert!(!pk_purge.contains("printf"));

    // Extract the exact `regex:...==>***REMOVED***` rule from the emitted purge command
    // and escape `+` as `\+` per the instructions.
    let rule_start = pk_purge.find("regex:").expect("missing regex: rule");
    let rule_end = pk_purge[rule_start..]
        .find("==>***REMOVED***")
        .expect("missing ==>***REMOVED***")
        + "==>***REMOVED***".len();
    let escaped_target_line = target_line.replace('+', r"\+");
    let pk_rule =
        pk_purge[rule_start..rule_start + rule_end].replace("<UNIQUE_LINE>", &escaped_target_line);
    let py_pattern = pk_rule
        .strip_prefix("regex:")
        .unwrap()
        .strip_suffix("==>***REMOVED***")
        .unwrap();

    // Verify with Python's `re` engine (same engine git-filter-repo uses) that only the
    // middle target key (containing `+`) is removed while keys and config before & after survive.
    let python_bin = ["python3", "python"].into_iter().find(|bin| {
        std::process::Command::new(bin)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    });
    if let Some(py) = python_bin {
        let mut child = std::process::Command::new(py)
            .args([
                "-c",
                "import re, sys; pat = sys.argv[1]; data = sys.stdin.read(); sys.stdout.write(re.sub(pat, '***REMOVED***', data))",
                py_pattern,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(bundle_pem.as_bytes())
            .unwrap();
        let py_out = child.wait_with_output().unwrap();
        assert!(py_out.status.success(), "python re check failed");
        let cleaned = String::from_utf8_lossy(&py_out.stdout);
        assert!(
            !cleaned.contains(target_line),
            "target key with `+` was not removed by suggested regex"
        );
        assert!(
            cleaned.contains("BEFORE_UNRELATED_KEY_STAY_INTACT_0123456789abcdef"),
            "unrelated key before target was eaten"
        );
        assert!(
            cleaned.contains("config_before_target = keep_me"),
            "config line before target was eaten"
        );
        assert!(
            cleaned.contains("config_after_target = keep_me_too"),
            "config line after target was eaten"
        );
        assert!(
            cleaned.contains("AFTER_UNRELATED_KEY_STAY_INTACT_fedcba9876543210"),
            "unrelated key after target was eaten"
        );
    }

    // If `git-filter-repo` is installed on PATH, execute the exact purge end-to-end and verify `git log`
    if std::process::Command::new("git-filter-repo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let expr_file = fx.path().parent().unwrap().join("swordfish-replace.txt");
        let rules_txt = format!("literal:{tok}==>***REMOVED***\n{pk_rule}\n");
        std::fs::write(&expr_file, rules_txt).unwrap();
        let status = std::process::Command::new("git")
            .current_dir(fx.path())
            .args([
                "filter-repo",
                "--force",
                "--replace-text",
                expr_file.to_str().unwrap(),
                "--replace-message",
                expr_file.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        let _ = std::fs::remove_file(&expr_file);
        assert!(status.success(), "git filter-repo failed");

        let log_out = std::process::Command::new("git")
            .current_dir(fx.path())
            .args(["log", "--all", "-p"])
            .output()
            .unwrap();
        let log_str = String::from_utf8_lossy(&log_out.stdout);
        assert!(!log_str.contains(&tok), "secret survived in git log/patch");
        assert!(
            !log_str.contains(target_line),
            "target private key with `+` survived in git log/patch"
        );
        assert!(
            log_str.contains("BEFORE_UNRELATED_KEY_STAY_INTACT_0123456789abcdef"),
            "unrelated key before target was deleted from git history"
        );
        assert!(
            log_str.contains("config_before_target = keep_me"),
            "config line before target was deleted from git history"
        );
        assert!(
            log_str.contains("config_after_target = keep_me_too"),
            "config line after target was deleted from git history"
        );
        assert!(
            log_str.contains("AFTER_UNRELATED_KEY_STAY_INTACT_fedcba9876543210"),
            "unrelated key after target was deleted from git history"
        );
    }
}

#[test]
fn trace_sarif_rejects_path_traversal_outside_repo_workdir() {
    let parent = tempfile::tempdir().unwrap();
    let outside = parent.path().join("outside.env");
    let outside_secret = github_token();
    std::fs::write(&outside, format!("GITHUB_TOKEN={outside_secret}\n")).unwrap();

    let repo_dir = parent.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let _repo = gix::init(&repo_dir).unwrap();

    // Malicious SARIF pointing via `../outside.env` and absolute `file://` URI
    let abs_uri = format!(
        "file://{}",
        outside
            .canonicalize()
            .unwrap()
            .display()
            .to_string()
            .replace('\\', "/")
    );
    let sarif = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "results": [
                {
                    "ruleId": "github-token",
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "../outside.env" },
                            "region": { "startLine": 1 }
                        }
                    }]
                },
                {
                    "ruleId": "github-token",
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": abs_uri },
                            "region": { "startLine": 1 }
                        }
                    }]
                }
            ]
        }]
    })
    .to_string();

    let parsed = swordfish_git::trace::parse_targets(
        &sarif,
        swordfish_git::TraceFormat::Sarif,
        Some(&repo_dir),
    )
    .unwrap();
    assert!(
        parsed.targets.is_empty(),
        "SARIF path traversal must never read files outside repo workdir: {:?}",
        parsed.targets
    );
    assert_eq!(parsed.skipped_untraceable, 2);
}

#[cfg(unix)]
#[test]
fn dir_mode_skips_symlinks_and_symlink_loops() {
    use std::os::unix::fs::symlink;

    let parent = tempfile::tempdir().unwrap();
    let outside = parent.path().join("outside.env");
    std::fs::write(&outside, format!("GITHUB_TOKEN={}\n", github_token())).unwrap();

    let scan_dir = parent.path().join("tree");
    std::fs::create_dir_all(&scan_dir).unwrap();
    let real_secret = stripe_key();
    std::fs::write(
        scan_dir.join("real.env"),
        format!("STRIPE_KEY={real_secret}\n"),
    )
    .unwrap();
    // Symlink escaping outside + directory symlink loop pointing back to root
    symlink(&outside, scan_dir.join("escape.env")).unwrap();
    symlink(&scan_dir, scan_dir.join("loop")).unwrap();

    let res = swordfish_git::scan_directory(swordfish_git::ScanOptions {
        path: scan_dir,
        rules: RuleSet::builtin(),
        max_blob_size: 1024 * 1024,
        now: T0,
        refs_only: false,
    })
    .unwrap();

    assert_eq!(res.findings.len(), 1, "only real.env should be scanned");
    assert_eq!(res.findings[0].secret, real_secret.as_bytes());
}

#[cfg(windows)]
#[test]
fn dir_mode_skips_windows_ntfs_junctions_and_junction_cycles() {
    struct JunctionGuard(Vec<std::path::PathBuf>);
    impl Drop for JunctionGuard {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = std::fs::remove_dir(p);
            }
        }
    }

    let parent = tempfile::tempdir().unwrap();
    let outside_dir = parent.path().join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(
        outside_dir.join("outside.env"),
        format!("GITHUB_TOKEN={}\n", github_token()),
    )
    .unwrap();

    let scan_dir = parent.path().join("tree");
    let nested = scan_dir.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let real_secret = stripe_key();
    std::fs::write(
        nested.join("real.env"),
        format!("STRIPE_KEY={real_secret}\n"),
    )
    .unwrap();

    let junc_escape = scan_dir.join("escape");
    let junc_loop = scan_dir.join("loop");
    let junc_nested_loop = nested.join("up");
    let mut guard = JunctionGuard(Vec::new());

    for (link, target) in [
        (&junc_escape, &outside_dir),
        (&junc_loop, &scan_dir),
        (&junc_nested_loop, &scan_dir),
    ] {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .expect("cmd mklink /J");
        assert!(status.success(), "mklink /J failed for {link:?}");
        guard.0.push(link.clone());
    }

    let started = Instant::now();
    let res = swordfish_git::scan_directory(swordfish_git::ScanOptions {
        path: scan_dir,
        rules: RuleSet::builtin(),
        max_blob_size: 1024 * 1024,
        now: T0,
        refs_only: false,
    })
    .unwrap();

    assert!(
        started.elapsed().as_secs() < 5,
        "junction cycle scan took {:?}",
        started.elapsed()
    );
    assert_eq!(
        res.findings.len(),
        1,
        "only nested/real.env should be scanned (junctions must not cycle or escape): {:?}",
        res.findings
            .iter()
            .map(|f| (
                &f.locations,
                String::from_utf8_lossy(&f.secret).into_owned()
            ))
            .collect::<Vec<_>>()
    );
    assert_eq!(res.findings[0].secret, real_secret.as_bytes());
    assert_eq!(
        res.findings[0].locations[0].path.as_deref(),
        Some("nested/real.env")
    );
}
