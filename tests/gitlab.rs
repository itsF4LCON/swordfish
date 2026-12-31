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

#[test]
fn gitlab_mr_head_and_fork_secrets_are_reported() {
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

    let mr_secret = format!("GH_TOKEN={}\n", github_token());
    let mr_commit = commit_to_repo(
        &origin_repo,
        "refs/merge-requests/7/head",
        &[c1],
        &[readme, ("mr.env", mr_secret.as_bytes())],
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

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    let body = serde_json::json!([
        { "path_with_namespace": "alice/app", "http_url_to_repo": file_url(&fork_path) }
    ])
    .to_string();

    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            seen_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let out = swordfish()
        .env_remove("GITLAB_TOKEN")
        .env_remove("GL_TOKEN")
        .args([
            "gitlab",
            "acme/app",
            "--format",
            "json",
            "--api-base",
            &format!("http://{addr}"),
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
    assert_eq!(report["repository"], "gitlab:acme/app");
    assert_eq!(report["stats"]["findings"], 2);

    let gh = finding(&report, "github-token");
    assert_eq!(gh["introduced"]["commit"], mr_commit.to_string());
    assert_eq!(gh["status"], "live_on_other_ref");
    assert!(gh["refs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "refs/merge-requests/7/head"));

    let stripe = finding(&report, "stripe-secret-key");
    assert_eq!(stripe["introduced"]["commit"], fork_commit.to_string());
    assert!(stripe["refs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "refs/remotes/forks/alice/app/main"));

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].starts_with("GET /api/v4/projects/acme%2Fapp/forks?"));
}
