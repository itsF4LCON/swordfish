# swordfish

**Secrets you deleted still haunt your history.**

You commit an AWS key. A week later you notice, delete the file and push a
"remove secrets" commit. The key is still there: in every clone, in every tag
cut before the fix, and on every branch that forked before it.

swordfish finds secrets across git history — including merge-only commits,
deleted branches, reflogs, old stashes, dangling commits, orphan blobs, commit
messages, K8s `Secret` base64, and `.gz`/`.tar.gz`/`.zip` archives — and tells
**the story of each leak**: when it appeared, when it was "removed", how long
it was exposed, who can still reach it, and how to revoke or purge it.

`swordfish scan` is **read-only** and makes **no network calls** by default.
Network access is strictly opt-in (`swordfish github`, `swordfish gitlab`, and
`--verify --verify-scope FILE`).

## Example

```sh
cargo run --example demo -- /tmp/swordfish-demo
swordfish scan /tmp/swordfish-demo
```

```text
swordfish /tmp/swordfish-demo  (HEAD → refs/heads/main)
scanned 4 commits across 2 refs · 3 unique blobs (3 scanned, 0 binary, 0 too large, 0 allowlisted, 0 missing) · 1 ms

● [1/2] [HIGH] aws-access-key-id  AKIA****  fp 2407cc460656
  status      REMOVED, BUT STILL IN HISTORY (rotate this key)
  introduced  2025-03-05 09:00 UTC  e71a2363db  Alice <alice@example.com>
              .env:2
  removed     2025-03-26 09:00 UTC  e3b60ba34e  Alice <alice@example.com>  from .env
  exposed     21.00 days
  timeline    ███░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░
  reachable   refs/heads/main, refs/tags/v1.0.0
  seen at     .env:2 (8ec4b3f3)
  blast       Reachable from 1 tag, 1 local branch — rewriting history alone is not enough; rotate this credential immediately.
  revoke      https://console.aws.amazon.com/iam/home#/security_credentials

● [2/2] [CRITICAL] github-token  ghp_****  fp dc379ff48c75
  status      LIVE IN HEAD
  introduced  2025-03-12 09:00 UTC  3df24ec9b0  Bob <bob@example.com>
              scripts/deploy.sh:2
  removed     never
  exposed     574.48 days and counting
  timeline    ░███████████████████████████████████████
  reachable   refs/heads/main
  seen at     scripts/deploy.sh:2 (7f345bf9)
  blast       Reachable from 1 local branch (local only) — rotate if ever pushed, then rewrite history.
  revoke      https://github.com/settings/tokens

2 secrets found: 1 live in HEAD, 0 live on another ref, 1 removed but still in history

See you, space cowboy...
```

## Install

Download a signed prebuilt binary for Linux, macOS, or Windows from
[GitHub Releases](https://github.com/itsF4LCON/swordfish/releases), or install
via `cargo-binstall` / Cargo:

```sh
cargo binstall swordfish-git
# or from source
cargo install --git https://github.com/itsF4LCON/swordfish swordfish-git
```

The crate is `swordfish-git` (`swordfish` on crates.io is taken); the binary is
`swordfish`. A `Dockerfile` and `.pre-commit-hooks.yaml` (`swordfish-staged`)
are also included.

## Usage

```sh
swordfish scan [PATH] [--format pretty|json|html|sarif] [--staged] [--dir] [--baseline FILE]
swordfish github OWNER/REPO [--format pretty|json|html|sarif] [--no-forks] [--state FILE]
swordfish gitlab GROUP/PROJECT [--format pretty|json|html|sarif] [--no-forks] [--state FILE]
swordfish diff BEFORE.json AFTER.json [--format pretty|json|github-actions]
swordfish rules [--format pretty|json]
```

Exit codes: **0** no findings, **1** findings, **2** error.

Key options:
- `--format`: `pretty` (default), `json` (schema v1), `html` (self-contained offline timeline with CSV/JSON export), or `sarif` (SARIF 2.1.0 for GitHub Code Scanning).
- `--rules FILE`: extend or override the 61 built-in rules ([docs/RULES.md](docs/RULES.md)).
- `--staged` / `--dir`: fast pre-commit index scan or plain directory scan.
- `--baseline FILE`: suppress acknowledged SHA-256 fingerprints (JSON report, TOML, or line-delimited).
- `--no-config` / `--trust-repo-config`: `.swordfish.toml` is ignored automatically in CI unless `--trust-repo-config` is explicitly passed.
- `--verify --verify-scope FILE`: opt-in, fail-closed live verification across 17 providers (including paired AWS STS SigV4). Authorizes only the canonical local path or explicit `github:OWNER/REPO` / `gitlab:GROUP/PROJECT` target — never `.git/config` remote URLs.
- `--show-secrets`: print full secret values instead of redacted prefixes (warns on stderr).

Inline suppression: add `# swordfish:ignore` (or `# gitleaks:allow`) on a line
to silence intentional test fixtures.

### GitHub Action

```yaml
name: Secret History Scan
on: [push]

jobs:
  swordfish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: itsF4LCON/swordfish@v1
```

Diffs findings against the previous run, fails on new leaks, ignores untrusted
repo configs by default, downloads release binaries checksum-verified (and
signature-checked when `cosign` is available) when pinned to a release tag, and
annotates removal commits with `"Rotate this key"`.

## Speed & Accuracy

- **Speed:** Deduplicates blobs across history, prunes unchanged subtrees, and
  runs a two-stage Aho-Corasick + regex pipeline in parallel with rayon. Scans
  `rust-lang/cargo` (25k commits, 62k blobs) in **1.66 s** and `cli/cli` (14k
  commits, 31k blobs) in **651 ms**.
- **Accuracy (synthetic corpus):** On our author-built **synthetic** 6-seed
  benchmark (`bench/accuracy/`, measured with a local `--release` build of
  `v1.5.2`), swordfish achieves **98.9% in-scope / 99.1% reachable recall** on
  the default seed (`100.0%` on seed 1), **100.0% precision** across all 6 seeds
  (`0/342` decoys), and **100.0% leak timeline accuracy**. Across **15 external
  OSS repositories** (71k commits, 179k blobs), it completed in **4.7 s** with
  **0** provider-rule false positives. Full methodology, limits, and tables are
  in [bench/accuracy/README.md](bench/accuracy/README.md).

## Stability & License

`v1.x` commits to SemVer stability for CLI flags, JSON schema v1, and the
`rules` v1 format ([docs/RULES.md](docs/RULES.md)).

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.

---

built by F4LCON under solliia
