mod common;

use assert_cmd::Command;
use common::*;

fn swordfish() -> Command {
    Command::cargo_bin("swordfish").expect("binary built")
}

fn leaky_repo() -> Fixture {
    let fx = Fixture::new();
    let env = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());
    let c1 = fx.commit("HEAD", &[], &[(".env", env.as_bytes())], T0, "Alice");
    fx.commit("HEAD", &[c1], &[("README.md", b"gone\n")], T0 + DAY, "Bob");
    fx
}

#[test]
fn findings_exit_1_with_redacted_json() {
    let fx = leaky_repo();
    let out = swordfish()
        .args(["scan", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains(&aws_key()));
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["findings"][0]["secret"], "AKIA****");
    assert_eq!(report["findings"][0]["status"], "removed_but_in_history");
    assert_eq!(report["findings"][0]["exposure_days"], 1.0);
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn show_secrets_prints_full_value_and_warns_on_stderr() {
    let fx = leaky_repo();
    let out = swordfish()
        .args(["scan", "--format", "json", "--show-secrets"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["findings"][0]["secret"], aws_key());
    assert_eq!(report["findings"][0]["redacted"], false);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--show-secrets"));
}

#[test]
fn pretty_output_is_redacted_and_uncoloured_when_piped() {
    let fx = leaky_repo();
    let out = swordfish().arg("scan").arg(fx.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("aws-access-key-id"));
    assert!(stdout.contains("AKIA****"));
    assert!(stdout.contains("REMOVED, BUT STILL IN HISTORY"));
    assert!(stdout.contains(".env:1"));
    assert!(stdout.trim_end().ends_with("See you, space cowboy..."));
    assert!(!stdout.contains(&aws_key()));
    assert!(!stdout.contains('\x1b'), "no ANSI escapes when not a TTY");
}

#[test]
fn clean_repo_exits_0() {
    let fx = Fixture::new();
    fx.commit(
        "HEAD",
        &[],
        &[("README.md", b"nothing to see\n")],
        T0,
        "Alice",
    );
    let out = swordfish().arg("scan").arg(fx.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("No secrets found."));

    let json = swordfish()
        .args(["scan", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&json.stdout).contains("space cowboy"));
}

#[test]
fn scanning_from_a_subdirectory_discovers_the_repo() {
    let fx = leaky_repo();
    let sub = fx.path().join("some/dir");
    std::fs::create_dir_all(&sub).unwrap();
    let out = swordfish()
        .args(["scan", "--format", "json"])
        .arg(&sub)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn errors_exit_2() {
    let not_repo = tempfile::tempdir().unwrap();
    let out = swordfish()
        .arg("scan")
        .arg(not_repo.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not inside a git repository"));

    let fx = leaky_repo();
    let bad_rules = fx.path().join("bad.toml");
    std::fs::write(
        &bad_rules,
        "[[rules]]\nid = \"x\"\nregex = '''(unclosed'''\n",
    )
    .unwrap();
    let out = swordfish()
        .arg("scan")
        .arg(fx.path())
        .arg("--rules")
        .arg(&bad_rules)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = swordfish()
        .args(["scan", "--format", "xml"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "usage errors are errors too");
}

#[test]
fn scan_does_not_modify_the_repository() {
    let fx = leaky_repo();
    let before = snapshot(fx.path());
    swordfish().arg("scan").arg(fx.path()).output().unwrap();
    assert_eq!(before, snapshot(fx.path()));
}

#[test]
fn refs_only_flag_skips_orphan_blobs_and_pretty_renders_orphans() {
    let fx = Fixture::new();
    fx.commit("HEAD", &[], &[("README.md", b"clean\n")], T0, "Alice");
    let content = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());
    fx.repo.write_blob(content.as_bytes()).unwrap();

    // Default scan finds the orphan blob and renders it in pretty output
    let out = swordfish().arg("scan").arg(fx.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("UNREACHABLE FROM REFS (dangling object)"));
    assert!(stdout.contains("orphan blob"));
    assert!(stdout.contains("1 unreachable only"));
    assert!(!stdout.contains(&aws_key()));

    // --refs-only skips orphan blobs and exits 0
    let out = swordfish()
        .args(["scan", "--refs-only"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("No secrets found."));
}

#[test]
fn html_report_is_self_contained_redacted_and_classifies_exposure() {
    let fx = Fixture::new();
    let aws = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());
    let gh = format!("GH_TOKEN={}\n", github_token());
    let stripe = format!("STRIPE_KEY={}\n", stripe_key());

    let c1 = fx.commit("HEAD", &[], &[("a.env", aws.as_bytes())], T0, "Alice");
    let c2 = fx.commit(
        "refs/remotes/origin/main",
        &[c1],
        &[("a.env", aws.as_bytes()), ("b.env", gh.as_bytes())],
        T0 + DAY,
        "Alice",
    );
    let _c3 = fx.commit(
        "refs/remotes/corp/main",
        &[c1],
        &[("a.env", aws.as_bytes()), ("c.env", stripe.as_bytes())],
        T0 + 2 * DAY,
        "Bob",
    );
    // Point origin to GitHub (public) and corp to an internal host (pushed)
    let config_path = fx.path().join(".git/config");
    let mut cfg = std::fs::read_to_string(&config_path).unwrap();
    cfg.push_str(
        "\n[remote \"origin\"]\n\turl = https://github.com/example/repo.git\n\
         [remote \"corp\"]\n\turl = https://git.corp.internal/team/repo.git\n",
    );
    std::fs::write(&config_path, cfg).unwrap();
    // Keep a local-only branch with a different secret
    let _local = fx.commit(
        "refs/heads/local-only",
        &[c2],
        &[("README.md", b"hi\n")],
        T0 + 3 * DAY,
        "Bob",
    );

    // Default HTML output: redacted, no warning banner, no external links
    let out = swordfish()
        .args(["scan", "--format", "html"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let html = String::from_utf8(out.stdout).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<html lang=\"en\">"));
    assert!(html.contains("</html>"));
    assert!(!html.contains("warning-banner\" role=\"alert\""));
    assert!(!html.contains(&aws_key()));
    assert!(!html.contains(&github_token()));
    assert!(!html.contains(&stripe_key()));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<link "));

    // Extract embedded JSON payload and verify exposure classifications + shell has no external URLs
    let marker = r#"<script id="swordfish-data" type="application/json">"#;
    let start = html.find(marker).unwrap() + marker.len();
    let end = html[start..].find("</script>").unwrap() + start;
    let shell = format!("{}{}", &html[..start], &html[end..]);
    assert!(!shell.contains("https://"));
    assert!(!shell.contains("http://"));
    let payload: serde_json::Value = serde_json::from_str(&html[start..end]).unwrap();
    let find_exp = |rule: &str| {
        payload["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule_id"] == rule)
            .unwrap()["exposure"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(find_exp("aws-access-key-id"), "public");
    assert_eq!(find_exp("github-token"), "public");
    assert_eq!(find_exp("stripe-secret-key"), "pushed");

    // --show-secrets HTML output: includes warning banner and full values
    let out_show = swordfish()
        .args(["scan", "--format", "html", "--show-secrets"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out_show.status.code(), Some(1));
    let html_show = String::from_utf8(out_show.stdout).unwrap();
    assert!(html_show.contains("warning-banner\" role=\"alert\""));
    assert!(html_show.contains(&aws_key()));
}

#[test]
fn verify_is_fail_closed_without_valid_scope_and_skips_out_of_scope_repos() {
    let fx = leaky_repo();

    // --verify without --verify-scope fails closed with exit 2
    let out = swordfish()
        .args(["scan", "--verify"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--verify-scope"));

    // --verify with missing scope file fails closed with exit 2
    let missing = fx.path().join("no-such-scope.toml");
    let out = swordfish()
        .args(["scan", "--verify", "--verify-scope"])
        .arg(&missing)
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("fail-closed"));

    // --verify with valid scope file that does NOT include this repo skips verification
    let scope_dir = tempfile::tempdir().unwrap();
    let scope = scope_dir.path().join("scope.toml");
    std::fs::write(&scope, "allowed_repos = [\"github:someone/other-repo\"]\n").unwrap();
    let out = swordfish()
        .args(["scan", "--format", "json", "--verify", "--verify-scope"])
        .arg(&scope)
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["findings"][0]["verification"]["status"],
        "out_of_scope"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("fail-closed"));
}

#[test]
fn diff_subcommand_warns_on_removed_but_in_history_and_errors_on_new() {
    let dir = tempfile::tempdir().unwrap();
    let before = dir.path().join("before.json");
    let after = dir.path().join("after.json");

    let fx = Fixture::new();
    let env = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());
    let c1 = fx.commit("HEAD", &[], &[(".env", env.as_bytes())], T0, "Alice");
    let first = swordfish()
        .args(["scan", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    std::fs::write(&before, &first.stdout).unwrap();

    // Delete .env in c2 (secret is now removed_but_in_history)
    fx.commit("HEAD", &[c1], &[("README.md", b"clean\n")], T0 + DAY, "Bob");
    let second = swordfish()
        .args(["scan", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    std::fs::write(&after, &second.stdout).unwrap();

    let diff = swordfish()
        .args(["diff", "--format", "github-actions"])
        .arg(&before)
        .arg(&after)
        .output()
        .unwrap();
    // No new secrets, only a removal-in-history warning -> exit 0 with ::warning annotation
    assert_eq!(diff.status.code(), Some(0));
    let stdout = String::from_utf8(diff.stdout).unwrap();
    assert!(stdout.contains("::warning file=.env,title=Rotate this key"));
    assert!(stdout.contains("rotate this key"));
}

#[test]
fn sarif_output_is_valid_2_1_0_and_redacted() {
    let fx = leaky_repo();
    let out = swordfish()
        .args(["scan", "--format", "sarif"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains(&aws_key()));
    let sarif: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "swordfish");
    assert_eq!(
        sarif["runs"][0]["results"][0]["ruleId"],
        "aws-access-key-id"
    );
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "warning");
}

#[test]
fn baseline_suppresses_acknowledged_fingerprints() {
    let fx = leaky_repo();
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.json");

    let first = swordfish()
        .args(["scan", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1));
    std::fs::write(&baseline, &first.stdout).unwrap();

    // Scanning with the JSON report as baseline suppresses all acknowledged findings -> exit 0
    let suppressed = swordfish()
        .args(["scan", "--format", "json", "--baseline"])
        .arg(&baseline)
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(suppressed.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&suppressed.stdout).unwrap();
    assert!(report["findings"].as_array().unwrap().is_empty());
}

#[test]
fn staged_mode_scans_only_git_index_for_pre_commit_hooks() {
    let fx = Fixture::new();
    fx.commit("HEAD", &[], &[("README.md", b"clean\n")], T0, "Alice");

    // Stage a secret file via `git add` without committing
    let secret = format!("GH_TOKEN={}\n", github_token());
    std::fs::write(fx.path().join(".env"), secret).unwrap();
    let add = std::process::Command::new("git")
        .current_dir(fx.path())
        .args(["add", ".env"])
        .status()
        .unwrap();
    assert!(add.success());

    let out = swordfish()
        .args(["scan", "--staged", "--format", "json"])
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["stats"]["findings"], 1);
    assert_eq!(report["findings"][0]["rule_id"], "github-token");
    assert_eq!(report["findings"][0]["status"], "staged");
    assert_eq!(report["findings"][0]["reachable_via"], "staged");
    assert_eq!(report["findings"][0]["locations"][0]["path"], ".env");
    assert_eq!(report["findings"][0]["locations"][0]["line"], 1);
}

fn snapshot(root: &std::path::Path) -> Vec<(String, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                out.push((
                    entry
                        .path()
                        .strip_prefix(root)
                        .unwrap()
                        .display()
                        .to_string(),
                    meta.len(),
                    meta.modified().unwrap(),
                ));
            }
        }
    }
    out.sort();
    out
}
