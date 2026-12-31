use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

const T0: i64 = 1_700_000_000;
const DAY: i64 = 86_400;

fn swordfish() -> Command {
    Command::new(env!("CARGO_BIN_EXE_swordfish"))
}

struct RepoFixture {
    dir: tempfile::TempDir,
    repo: gix::Repository,
}

impl RepoFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init(dir.path()).unwrap();
        Self { dir, repo }
    }

    fn path(&self) -> &std::path::Path {
        self.dir.path()
    }

    fn commit(
        &self,
        files: &[(&str, &[u8])],
        msg: &str,
        time: i64,
        parent: Option<gix::ObjectId>,
    ) -> gix::ObjectId {
        let base_tree = match parent {
            Some(p) => self
                .repo
                .find_object(p)
                .unwrap()
                .into_commit()
                .tree_id()
                .unwrap()
                .detach(),
            None => gix::ObjectId::empty_tree(gix::hash::Kind::Sha1),
        };
        let mut editor = self.repo.edit_tree(base_tree).unwrap();
        for &(path, bytes) in files {
            if bytes.is_empty() {
                editor.remove(path).unwrap();
            } else {
                let blob = self.repo.write_blob(bytes).unwrap().detach();
                editor
                    .upsert(path, gix::objs::tree::EntryKind::Blob, blob)
                    .unwrap();
            }
        }
        let tree = editor.write().unwrap().detach();
        let ts = format!("{time} +0000");
        let sig = gix::actor::SignatureRef {
            name: "Alice".into(),
            email: "alice@example.com".into(),
            time: &ts,
        };
        let parents: Vec<gix::ObjectId> = parent.into_iter().collect();
        self.repo
            .commit_as(sig, sig, "HEAD", msg, tree, parents)
            .unwrap()
            .detach()
    }
}

fn run_trace_stdin(
    repo: &std::path::Path,
    extra_args: &[&str],
    stdin_data: &str,
) -> std::process::Output {
    let mut cmd = swordfish();
    cmd.arg("trace")
        .args(extra_args)
        .arg(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_data.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn trace_gitleaks_reconstructs_full_timeline_for_unknown_provider() {
    let fx = RepoFixture::new();
    // Custom vendor token that swordfish's 61 built-in rules do NOT detect
    let custom_secret = "vndr_custom_99887766554433221100";
    let c1 = fx.commit(
        &[(
            "service.cfg",
            format!("endpoint={custom_secret}\n").as_bytes(),
        )],
        "initial commit",
        T0,
        None,
    );
    // Tag v0.1.0 at c1 so the secret remains reachable from a release tag
    fx.repo
        .reference(
            "refs/tags/v0.1.0",
            c1,
            gix::refs::transaction::PreviousValue::Any,
            "tag v0.1.0",
        )
        .unwrap();
    let c2 = fx.commit(
        &[("README.md", b"docs\n")],
        "add readme",
        T0 + 2 * DAY,
        Some(c1),
    );
    let c3 = fx.commit(
        &[("service.cfg", b"endpoint=env:VENDOR_KEY\n")],
        "remove hardcoded vendor key",
        T0 + 5 * DAY,
        Some(c2),
    );

    // Pipe Gitleaks-schema JSON (same schema Betterleaks outputs) on stdin
    let gitleaks_report = serde_json::json!([
        {
            "RuleID": "stripe-access-token",
            "Description": "Custom vendor token from Gitleaks",
            "Secret": custom_secret,
            "File": "service.cfg",
            "Commit": c1.to_string(),
            "StartLine": 1
        },
        {
            // Duplicate hit in another commit — must deduplicate into one timeline
            "RuleID": "stripe-access-token",
            "Secret": custom_secret,
            "File": "service.cfg",
            "Commit": c2.to_string(),
            "StartLine": 1
        }
    ])
    .to_string();

    let out = run_trace_stdin(fx.path(), &["--format", "json"], &gitleaks_report);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f["rule_id"], "stripe-access-token");
    assert_eq!(f["status"], "removed_but_in_history");
    assert_eq!(f["introduced"]["commit"], c1.to_string());
    assert_eq!(f["introduced"]["path"], "service.cfg");
    assert_eq!(f["removed"]["commit"], c3.to_string());
    assert_eq!(f["exposure_days"], 5.0);
    let refs: Vec<&str> = f["refs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(refs.contains(&"refs/tags/v0.1.0"), "refs: {refs:?}");
    assert_eq!(
        f["remediation"]["revoke_url"],
        "https://dashboard.stripe.com/apikeys"
    );
    let purge = f["remediation"]["purge_command"].as_str().unwrap();
    assert!(purge.contains("--replace-text ../swordfish-replace.txt"));
    assert!(purge.contains("--replace-message ../swordfish-replace.txt"));
    assert!(purge.contains("rm ../swordfish-replace.txt"));
}

#[test]
fn trace_trufflehog_ndjson_handles_logs_verified_and_crlf_private_key() {
    let fx = RepoFixture::new();
    let live_tok = "thog_verified_secret_alpha_123456";
    let unverified_tok = "thog_unverified_secret_beta_654321";
    let pem_lf = format!(
        "-----BEGIN RSA {k}-----\nMIIEowIBAAKCAQEA+TRACE+LINE1\nMIIEowIBAAKCAQEA+TRACE+LINE2\n-----END RSA {k}-----",
        k = "PRIVATE KEY"
    );
    // Store CRLF inside git blob while TruffleHog report carries LF
    let pem_crlf = pem_lf.replace('\n', "\r\n");

    let c1 = fx.commit(
        &[
            (
                "app.env",
                format!("LIVE={live_tok}\nOTHER={unverified_tok}\n").as_bytes(),
            ),
            ("certs/key.pem", format!("{pem_crlf}\r\n").as_bytes()),
        ],
        "add creds and key",
        T0,
        None,
    );
    let _c2 = fx.commit(
        &[("app.env", format!("LIVE={live_tok}\n").as_bytes())],
        "drop other key",
        T0 + DAY,
        Some(c1),
    );

    let ndjson = format!(
        "{}\n{}\n{}\n{}\n",
        r#"{"level":"info-0","ts":"2026-01-01T00:00:00Z","logger":"trufflehog","msg":"running source"}"#,
        serde_json::json!({"DetectorName": "GitHub", "Raw": live_tok, "Verified": true}),
        serde_json::json!({"DetectorName": "Slack", "Raw": unverified_tok, "Verified": false}),
        serde_json::json!({"DetectorName": "PrivateKey", "Raw": pem_lf, "Verified": false}),
    );

    let input_dir = tempfile::tempdir().unwrap();
    let input_file = input_dir.path().join("trufflehog.ndjson");
    std::fs::write(&input_file, &ndjson).unwrap();

    let out = swordfish()
        .args([
            "trace",
            "--from",
            "trufflehog",
            "--format",
            "json",
            "--input",
        ])
        .arg(&input_file)
        .arg(fx.path())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3);

    let by_rule = |id: &str| {
        findings
            .iter()
            .find(|f| f["rule_id"] == id)
            .unwrap_or_else(|| panic!("missing rule {id} in {report}"))
    };

    let gh = by_rule("GitHub");
    assert_eq!(gh["status"], "live_in_head");
    assert_eq!(gh["verification"]["status"], "active");
    assert_eq!(
        gh["verification"]["detail"],
        "reported verified by trufflehog"
    );
    assert_eq!(
        gh["remediation"]["revoke_url"],
        "https://github.com/settings/tokens"
    );

    let slack = by_rule("Slack");
    assert_eq!(slack["status"], "removed_but_in_history");
    assert!(
        slack.get("verification").is_none() || slack["verification"].is_null(),
        "Verified=false must not fabricate a verification status"
    );

    let pk = by_rule("PrivateKey");
    assert_eq!(pk["status"], "live_in_head");
    assert_eq!(pk["introduced"]["path"], "certs/key.pem");
    let pk_purge = pk["remediation"]["purge_command"].as_str().unwrap();
    assert!(
        pk_purge.contains("(?:(?!-----END).)*?<UNIQUE_LINE>(?:(?!-----END).)*?"),
        "private key traced from TruffleHog must get bounded PEM purge command, got: {pk_purge}"
    );
}

#[test]
fn trace_commit_message_not_found_warning_and_strict_redacted() {
    let fx = RepoFixture::new();
    let msg_secret = "commit_only_secret_xyz987654321";
    let missing_secret = "secret_never_committed_00000000";
    let _c1 = fx.commit(
        &[("notes.txt", b"clean file\n")],
        &format!("oops pasted {msg_secret} in message"),
        T0,
        None,
    );

    let raw_input = format!("{msg_secret}\n{missing_secret}\n");
    let out = run_trace_stdin(
        fx.path(),
        &["--from", "raw", "--format", "json"],
        &raw_input,
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1 traced secret(s) not found in git history"),
        "expected not-found warning, got stderr: {stderr}"
    );
    assert!(
        !stderr.contains(missing_secret),
        "warning must redact missing secret, got stderr: {stderr}"
    );

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["introduced"]["path"], "<commit-message>");

    // Redacted gitleaks report fails under --strict with exit 2
    let redacted = r#"[{"RuleID":"generic","Secret":"REDACTED"}]"#;
    let strict_out = run_trace_stdin(fx.path(), &["--strict", "--format", "json"], redacted);
    assert_eq!(strict_out.status.code(), Some(2));

    // Empty report exits cleanly with code 0
    let empty_out = run_trace_stdin(fx.path(), &["--format", "json"], "[]\n");
    assert_eq!(empty_out.status.code(), Some(0));
}

#[test]
fn trace_sarif_with_properties_secret() {
    let fx = RepoFixture::new();
    let sec = "sarif_traced_key_abcdef123456789";
    let c1 = fx.commit(
        &[("config.toml", format!("token = \"{sec}\"\n").as_bytes())],
        "add config",
        T0,
        None,
    );

    let sarif = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "results": [{
                "ruleId": "openai-api-key",
                "properties": { "secret": sec }
            }]
        }]
    })
    .to_string();

    let out = run_trace_stdin(fx.path(), &["--from", "sarif", "--format", "json"], &sarif);
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["findings"][0]["introduced"]["commit"],
        c1.to_string()
    );
    assert_eq!(
        report["findings"][0]["remediation"]["revoke_url"],
        "https://platform.openai.com/api-keys"
    );
}

#[test]
fn trace_auto_detects_betterleaks_v2_and_kingfisher_v2() {
    let fx = RepoFixture::new();
    let bl_sec = "bl_vendor_secret_token_9876543210";
    let kf_sec = "kf_vendor_secret_token_0123456789";
    let c1 = fx.commit(
        &[("env.txt", format!("A={bl_sec}\nB={kf_sec}\n").as_bytes())],
        "add vendor secrets",
        T0,
        None,
    );

    let bl_json = serde_json::json!({
        "schema_version": "1",
        "findings": [{
            "rule_id": "linear-api-key",
            "description": "Linear API key",
            "match": { "value": bl_sec }
        }],
        "scan": { "betterleaks_version": "2.0.3" }
    })
    .to_string();

    let out_bl = run_trace_stdin(fx.path(), &["--format", "json"], &bl_json);
    assert_eq!(out_bl.status.code(), Some(1));
    let rep_bl: Value = serde_json::from_slice(&out_bl.stdout).unwrap();
    assert_eq!(
        rep_bl["findings"][0]["introduced"]["commit"],
        c1.to_string()
    );
    assert_eq!(
        rep_bl["findings"][0]["remediation"]["revoke_url"],
        "https://linear.app/settings/api"
    );

    let kf_json = serde_json::json!({
        "findings": [{
            "rule": { "name": "resend", "id": "kingfisher.resend.1", "description": "Resend API key" },
            "finding": {
                "snippet": kf_sec,
                "validation": { "outcome": "active", "status": "Active Credential" }
            }
        }],
        "audit": { "schema": "kingfisher.repository-audit.v1" }
    })
    .to_string();

    let out_kf = run_trace_stdin(fx.path(), &["--format", "json"], &kf_json);
    assert_eq!(out_kf.status.code(), Some(1));
    let rep_kf: Value = serde_json::from_slice(&out_kf.stdout).unwrap();
    assert_eq!(
        rep_kf["findings"][0]["introduced"]["commit"],
        c1.to_string()
    );
    assert_eq!(rep_kf["findings"][0]["verification"]["status"], "active");
    assert_eq!(
        rep_kf["findings"][0]["verification"]["detail"],
        "reported verified by kingfisher"
    );
    assert_eq!(
        rep_kf["findings"][0]["remediation"]["revoke_url"],
        "https://resend.com/api-keys"
    );
}

#[test]
fn trace_fails_closed_on_empty_redacted_unrelated_json_and_missing_secret() {
    let fx = RepoFixture::new();
    let _c1 = fx.commit(&[("notes.txt", b"clean file\n")], "init", T0, None);

    // 1. Empty or whitespace-only stdin must fail with exit 2 (failed upstream scanner)
    for empty in ["", "   \n\t\n"] {
        let out = run_trace_stdin(fx.path(), &[], empty);
        assert_eq!(
            out.status.code(),
            Some(2),
            "empty input {empty:?} should exit 2, stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("No secrets found"),
            "empty input must never print 'No secrets found'"
        );
    }

    // 2. Fully redacted report must fail closed with exit 2 even WITHOUT --strict
    for redacted in [
        r#"[{"RuleID":"github-pat","Secret":"REDACTED"}]"#,
        r#"{"schema_version":"1","findings":[{"rule_id":"github-pat","match":{"value":"REDACTED"}}],"scan":{"betterleaks_version":"2.0.3"}}"#,
        r#"{"DetectorName":"AWS","Raw":"","Verified":false}"#,
        r#"{"version":"2.1.0","runs":[{"results":[{"ruleId":"stripe-secret-key","message":{"text":"redacted"}}]}]}"#,
    ] {
        let out = run_trace_stdin(fx.path(), &[], redacted);
        assert_eq!(
            out.status.code(),
            Some(2),
            "fully redacted report {redacted} should exit 2, stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains("No secrets found"));
    }

    // 3. Unrelated / malformed JSON must fail with exit 2
    for unrelated in [
        r#"{"hello":"world"}"#,
        r#"{"error":"rate limited"}"#,
        r#"[1, 2, 3]"#,
        r#"[{"foo":"bar"}]"#,
        r#"{"broken": "#,
    ] {
        let out = run_trace_stdin(fx.path(), &[], unrelated);
        assert_eq!(
            out.status.code(),
            Some(2),
            "unrelated JSON {unrelated} should exit 2, stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains("No secrets found"));
    }

    // 4. A real secret that does not exist in the repo must fail with exit 2 (not "No secrets found")
    let missing = "sk_live_not_in_this_repo_999888777";
    for payload in [
        format!("{missing}\n"),
        format!(r#"[{{"RuleID":"stripe","Secret":"{missing}"}}]"#),
    ] {
        let out = run_trace_stdin(fx.path(), &[], &payload);
        assert_eq!(
            out.status.code(),
            Some(2),
            "missing secret should exit 2, stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains("No secrets found"));
        assert!(
            !stderr.contains(missing),
            "error output must redact missing secret: {stderr}"
        );
    }

    // 5. Genuine empty upstream scanner reports exit 0 cleanly without "No secrets found"
    for valid_empty in [
        "[]\n",
        "null\n",
        r#"{"schema_version":"1","findings":[],"scan":{"betterleaks_version":"2.0.3"}}"#,
        r#"{"findings":[],"audit":{"schema":"kingfisher.repository-audit.v1"}}"#,
        r#"{"version":"2.1.0","runs":[{"results":[]}]}"#,
        r#"{"level":"info-0","ts":"2026-01-01T00:00:00Z","logger":"trufflehog","msg":"finished scanning"}"#,
    ] {
        let out = run_trace_stdin(fx.path(), &[], valid_empty);
        assert_eq!(
            out.status.code(),
            Some(0),
            "valid empty report {valid_empty} should exit 0, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("upstream report contained 0 findings"),
            "expected explicit trace 0-finding message, got: {stdout}"
        );
        assert!(!stdout.contains("No secrets found"));
    }
}
