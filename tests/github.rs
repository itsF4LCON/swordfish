mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use assert_cmd::Command;
use common::*;
use gix::objs::tree::EntryKind;
use gix::ObjectId;

fn swordfish() -> Command {
    Command::cargo_bin("swordfish").expect("binary built")
}

fn file_url(path: &Path) -> String {
    let s = path
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let stripped = s.strip_prefix("//?/").unwrap_or(&s);
    if stripped.starts_with('/') {
        format!("file://{stripped}")
    } else {
        format!("file:///{stripped}")
    }
}

fn commit_to_repo(
    repo: &gix::Repository,
    reference: &str,
    parents: &[ObjectId],
    files: &[(&str, &[u8])],
    time: i64,
    author: &str,
) -> ObjectId {
    let mut editor = repo
        .edit_tree(ObjectId::empty_tree(gix::hash::Kind::Sha1))
        .unwrap();
    for (path, content) in files {
        let blob = repo.write_blob(content).unwrap().detach();
        editor.upsert(*path, EntryKind::Blob, blob).unwrap();
    }
    let tree = editor.write().unwrap().detach();
    let email = format!("{}@example.com", author.to_lowercase());
    let time = format!("{time} +0000");
    let sig = gix::actor::SignatureRef {
        name: author.into(),
        email: email.as_str().into(),
        time: &time,
    };
    repo.commit_as(
        sig,
        sig,
        reference,
        format!("commit by {author}"),
        tree,
        parents.iter().copied(),
    )
    .unwrap()
    .detach()
}

type MockResponse = (u16, Vec<(&'static str, &'static str)>, String);

fn spawn_mock_api(responses: Vec<MockResponse>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    thread::spawn(move || {
        for (status, headers, body) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            seen_clone.lock().unwrap().push(req);

            let reason = match status {
                200 => "OK",
                403 => "Forbidden",
                429 => "Too Many Requests",
                _ => "Error",
            };
            let mut resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("\r\n");
            resp.push_str(&body);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (format!("http://{addr}"), seen)
}

#[test]
fn pr_head_and_fork_secrets_are_reported_without_token() {
    let tmp = tempfile::tempdir().unwrap();
    let git_root = tmp.path().join("git");
    let origin_path = git_root.join("acme/app.git");
    let fork_path = tmp.path().join("forks/alice/app.git");
    std::fs::create_dir_all(&origin_path).unwrap();
    std::fs::create_dir_all(&fork_path).unwrap();

    let origin_repo = gix::init_bare(&origin_path).unwrap();
    std::fs::write(origin_path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let readme: (&str, &[u8]) = ("README.md", b"hello\n");
    let c1 = commit_to_repo(&origin_repo, "refs/heads/main", &[], &[readme], T0, "Alice");

    let pr_secret = format!("GH_TOKEN={}\n", github_token());
    let pr_commit = commit_to_repo(
        &origin_repo,
        "refs/pull/42/head",
        &[c1],
        &[readme, ("pr.env", pr_secret.as_bytes())],
        T0 + DAY,
        "Bob",
    );

    let fork_repo = gix::init_bare(&fork_path).unwrap();
    std::fs::write(fork_path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let fork_secret = format!("STRIPE_KEY={}\n", stripe_key());
    let fork_commit = commit_to_repo(
        &fork_repo,
        "refs/heads/main",
        &[],
        &[("fork.env", fork_secret.as_bytes())],
        T0 + 2 * DAY,
        "Carol",
    );

    let fork_url = file_url(&fork_path);
    let body = serde_json::json!([
        { "full_name": "alice/app", "clone_url": fork_url }
    ])
    .to_string();
    let (api_base, seen) = spawn_mock_api(vec![(200, vec![("x-ratelimit-remaining", "59")], body)]);

    let out = swordfish()
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_TOKEN")
        .args([
            "github",
            "acme/app",
            "--format",
            "json",
            "--api-base",
            &api_base,
            "--git-base",
            &file_url(&git_root),
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["repository"], "github:acme/app");
    assert_eq!(report["stats"]["findings"], 2);

    let gh = finding(&report, "github-token");
    assert_eq!(gh["introduced"]["commit"], pr_commit.to_string());
    assert_eq!(gh["status"], "live_on_other_ref");
    assert!(
        gh["refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "refs/pull/42/head"),
        "expected PR 42 in refs: {:?}",
        gh["refs"]
    );

    let stripe = finding(&report, "stripe-secret-key");
    assert_eq!(stripe["introduced"]["commit"], fork_commit.to_string());
    assert!(
        stripe["refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "refs/remotes/forks/alice/app/main"),
        "expected fork ref in refs: {:?}",
        stripe["refs"]
    );

    // Verify no Authorization header was sent and only the forks endpoint was called
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].starts_with("GET /repos/acme/app/forks?"));
    assert!(
        !reqs[0].to_ascii_lowercase().contains("authorization:"),
        "no auth header should be sent without token"
    );
}

#[test]
fn rate_limit_saves_state_and_resumes_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let git_root = tmp.path().join("git");
    let origin_path = git_root.join("acme/app.git");
    std::fs::create_dir_all(&origin_path).unwrap();

    let origin_repo = gix::init_bare(&origin_path).unwrap();
    std::fs::write(origin_path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let secret = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());
    commit_to_repo(
        &origin_repo,
        "refs/heads/main",
        &[],
        &[(".env", secret.as_bytes())],
        T0,
        "Alice",
    );

    let (api_base, seen) = spawn_mock_api(vec![
        (
            403,
            vec![
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset", "1999999999"),
            ],
            r#"{"message":"API rate limit exceeded"}"#.to_string(),
        ),
        (200, vec![("x-ratelimit-remaining", "50")], "[]".to_string()),
    ]);

    let state_file = tmp.path().join("resume.json");
    let git_base = file_url(&git_root);

    // Run 1: hits rate limit, saves state, exits 2
    let first = swordfish()
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_TOKEN")
        .args([
            "github",
            "acme/app",
            "--format",
            "json",
            "--state",
            state_file.to_str().unwrap(),
            "--api-base",
            &api_base,
            "--git-base",
            &git_base,
        ])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert!(stderr.contains("rate limit"), "stderr: {stderr}");
    assert!(
        state_file.exists(),
        "state file should be saved on rate limit"
    );

    // Run 2: resumes from saved state and completes the scan
    let second = swordfish()
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_TOKEN")
        .args([
            "github",
            "acme/app",
            "--format",
            "json",
            "--state",
            state_file.to_str().unwrap(),
            "--api-base",
            &api_base,
            "--git-base",
            &git_base,
        ])
        .output()
        .unwrap();
    assert_eq!(
        second.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(report["stats"]["findings"], 1);
    assert_eq!(seen.lock().unwrap().len(), 2);
}
