mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use common::*;
use swordfish_git::verify::{verify_findings, VerificationStatus, VerifyEndpoints};

fn spawn_verifier_mock(
    status_by_path: Vec<(&'static str, u16, &'static str)>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    let expected = status_by_path.len();

    thread::spawn(move || {
        for _ in 0..expected {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let first_line = req.lines().next().unwrap_or("").to_string();
            seen_clone.lock().unwrap().push(first_line.clone());

            let (status, body) = status_by_path
                .iter()
                .find(|(p, _, _)| first_line.contains(p))
                .map(|(_, s, b)| (*s, *b))
                .unwrap_or((404, "{}"));
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (format!("http://{addr}"), seen)
}

#[test]
fn verifies_active_revoked_and_unsupported_under_authorized_scope() {
    let fx = Fixture::new();
    let content = format!(
        "GH_TOKEN={}\nSTRIPE_KEY={}\nAWS_ACCESS_KEY_ID={}\n",
        github_token(),
        stripe_key(),
        aws_key()
    );
    fx.commit("HEAD", &[], &[(".env", content.as_bytes())], T0, "Alice");

    let mut result = fx.scan(T0 + DAY);
    assert_eq!(result.findings.len(), 3);

    let (base, seen) = spawn_verifier_mock(vec![
        ("/user", 200, r#"{"login":"alice"}"#),
        ("/v1/balance", 401, r#"{"error":"invalid"}"#),
    ]);

    let scope_dir = tempfile::tempdir().unwrap();
    let scope_path = scope_dir.path().join("scope.toml");
    let repo_id = result.repository.display().to_string();
    std::fs::write(
        &scope_path,
        format!(
            "allowed_repos = [{}]\n",
            serde_json::to_string(&repo_id).unwrap()
        ),
    )
    .unwrap();

    let endpoints = VerifyEndpoints {
        github_api: base.clone(),
        stripe_api: base,
        ..VerifyEndpoints::default()
    };

    let authorized = verify_findings(
        &mut result.findings,
        &result.rules,
        &[repo_id],
        &scope_path,
        &endpoints,
    )
    .unwrap();
    assert!(authorized);

    let gh = result
        .findings
        .iter()
        .find(|f| result.rules.rules[f.rule].id == "github-token")
        .unwrap()
        .verification
        .as_ref()
        .unwrap();
    assert_eq!(gh.status, VerificationStatus::Active);
    assert!(gh.detail.contains("user: alice"), "detail: {}", gh.detail);

    let status_of = |rule: &str| {
        result
            .findings
            .iter()
            .find(|f| result.rules.rules[f.rule].id == rule)
            .unwrap()
            .verification
            .as_ref()
            .unwrap()
            .status
    };
    assert_eq!(status_of("github-token"), VerificationStatus::Active);
    assert_eq!(status_of("stripe-secret-key"), VerificationStatus::Revoked);
    assert_eq!(
        status_of("aws-access-key-id"),
        VerificationStatus::Unsupported
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn out_of_scope_makes_zero_network_requests() {
    let fx = Fixture::new();
    let content = format!("GH_TOKEN={}\n", github_token());
    fx.commit("HEAD", &[], &[(".env", content.as_bytes())], T0, "Alice");
    let mut result = fx.scan(T0 + DAY);

    let (base, seen) = spawn_verifier_mock(vec![("/user", 200, "{}")]);
    let scope_dir = tempfile::tempdir().unwrap();
    let scope_path = scope_dir.path().join("scope.toml");
    std::fs::write(&scope_path, "allowed_repos = [\"github:other/repo\"]\n").unwrap();

    let endpoints = VerifyEndpoints {
        github_api: base,
        ..VerifyEndpoints::default()
    };

    let authorized = verify_findings(
        &mut result.findings,
        &result.rules,
        &[result.repository.display().to_string()],
        &scope_path,
        &endpoints,
    )
    .unwrap();
    assert!(!authorized);
    assert_eq!(
        result.findings[0].verification.as_ref().unwrap().status,
        VerificationStatus::OutOfScope
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "out-of-scope verification must make zero network calls"
    );
}

#[test]
fn paired_aws_keys_verify_via_sts_sigv4() {
    let fx = Fixture::new();
    let secret = format!("{}{}", "9aB3cD5eF7gH9iJ1kL3m", "N5oP7qR9sT1uV3wX5yZ7");
    let content = format!(
        "AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={secret}\n",
        aws_key()
    );
    fx.commit("HEAD", &[], &[(".env", content.as_bytes())], T0, "Alice");
    let mut result = fx.scan(T0 + DAY);
    assert_eq!(result.findings.len(), 2);

    let xml = "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/deploy</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>";
    let (base, seen) = spawn_verifier_mock(vec![("GetCallerIdentity", 200, xml)]);

    let scope_dir = tempfile::tempdir().unwrap();
    let scope_path = scope_dir.path().join("scope.toml");
    let repo_id = result.repository.display().to_string();
    std::fs::write(
        &scope_path,
        format!(
            "allowed_repos = [{}]\n",
            serde_json::to_string(&repo_id).unwrap()
        ),
    )
    .unwrap();

    let endpoints = VerifyEndpoints {
        aws_sts_api: base,
        ..VerifyEndpoints::default()
    };
    let authorized = verify_findings(
        &mut result.findings,
        &result.rules,
        &[repo_id],
        &scope_path,
        &endpoints,
    )
    .unwrap();
    assert!(authorized);
    for f in &result.findings {
        let v = f.verification.as_ref().unwrap();
        assert_eq!(v.status, VerificationStatus::Active);
        assert!(v.detail.contains("123456789012"), "detail: {}", v.detail);
        assert!(
            v.detail.contains("arn:aws:iam::123456789012:user/deploy"),
            "detail: {}",
            v.detail
        );
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
}
