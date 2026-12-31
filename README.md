# swordfish

**Reconstruct the full git timeline of every leaked secret.**

You commit an AWS key. A week later you notice, delete the file, and push a
"remove secrets" commit. The key is still there: in every clone, in every tag
cut before the fix, and on every branch that forked before it.

swordfish tells **the story of each leak**: when it was introduced, when it was
"removed", how long it was exposed, and every branch, tag, PR/MR ref, fork,
reflog, and dangling object that still holds it. Use it standalone (`swordfish
scan`) or **pipe findings from Gitleaks, Betterleaks, TruffleHog, or Kingfisher
into `swordfish trace`** to keep their detection rules while adding git-DAG
timeline forensics.

`swordfish scan` and `swordfish trace` are **read-only** and make **no network
calls** by default. Network access is strictly opt-in (`swordfish github`,
`swordfish gitlab`, and `--verify --verify-scope FILE`).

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

## Trace Existing Scanner Alerts (`swordfish trace`)

Already running Gitleaks, Betterleaks, TruffleHog, or Kingfisher? Pipe their
reports straight into `swordfish trace` — format is auto-detected, secrets stay
out of shell history, and you get the full git-DAG timeline, reachability, and
safe `git filter-repo` commands for every hit:

```sh
gitleaks git --report-format json --report-path - . | swordfish trace .
betterleaks auto --output - . | swordfish trace .
trufflehog git file://. --json | swordfish trace .
kingfisher scan --format json . | swordfish trace .
swordfish trace --from sarif --input report.sarif .
swordfish trace --from raw --input ../secret.txt .
```

Pass `--strict` to exit `2` if an imported report contains redacted secrets
(e.g. Gitleaks run with `--redact`).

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
swordfish trace [PATH] [--from auto|gitleaks|betterleaks|trufflehog|kingfisher|sarif|raw] [--input FILE] [--strict]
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

## Benchmarks & Honest Tradeoffs

- **Third-party labeled head-to-head (Samsung CredData):** Across 25 pinned
  open-source repositories (1,061 human-reviewed files, 1,480 labeled true
  secrets, 3,377 labeled false positives) in offline default mode,
  **Betterleaks 2.0.3** (`49.4%` recall, `0.604` F1, `0.76 s`) and **Gitleaks
  8.30.1** (`24.6%` recall, `0.376` F1, `1.26 s`) beat standalone **swordfish
  1.6.0** (`18.0%` recall, `0.286` F1, `1.33 s`), while swordfish matches
  Gitleaks on Private Keys (`97.1%`), JWTs (`100.0%`), and AWS (`68.8%`).
  Kingfisher (`91.0%` labeled precision) and TruffleHog lead on live provider
  verification. Full per-category tables, pinned commits, and methodology are
  in [bench/creddata/RESULTS.md](bench/creddata/RESULTS.md). That coverage gap
  is why `swordfish trace` exists: pair Betterleaks/Gitleaks/TruffleHog/Kingfisher
  detection with swordfish's git-DAG timeline forensics.
- **Speed (full git history):** Deduplicates blobs across history, prunes
  unchanged subtrees, and runs a two-stage Aho-Corasick + regex pipeline in
  parallel with rayon. Scans `rust-lang/cargo` (25k commits, 62k blobs) in
  **1.66 s** and `cli/cli` (14k commits, 31k blobs) in **651 ms**.
- **Timeline & git edge-case accuracy (synthetic corpus):** On our author-built
  **synthetic** 6-seed git-history benchmark (`bench/accuracy/`, measured with
  a local `--release` build of `v1.5.3`; detection rules unchanged in `v1.6.0`),
  swordfish achieves **100.0% leak timeline accuracy** (exact intro/removal
  commits, evil merges, reflogs, dangling objects), **98.9% in-scope / 99.1%
  reachable recall** on the default seed (`100.0%` on seed 1), and **100.0%
  precision** (`0/342` decoys). Full methodology and limits are in
  [bench/accuracy/README.md](bench/accuracy/README.md).

## Stability & License

`v1.x` commits to SemVer stability for CLI flags, JSON schema v1, and the
`rules` v1 format ([docs/RULES.md](docs/RULES.md)).

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.

---

built by F4LCON under solliia
