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

`swordfish trace` fails closed (exit `2`) on empty stdin, unrecognized JSON,
fully redacted reports, or when none of the supplied secrets exist in the
target repository — so a crashed or redacted upstream scanner never looks like
a clean repo. Genuine empty scanner reports (`[]`, `null`, `{"findings":[]}`,
empty SARIF) exit `0`. Pass `--strict` to also fail with exit `2` on partially
redacted reports.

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
- `--rules FILE`: extend or override the 101 built-in rules ([docs/RULES.md](docs/RULES.md)).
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

- **Third-party labeled head-to-head (Samsung CredData, same-run offline default mode):**
  - **Frozen one-shot fresh cohort (repos `#76–100`, 25 repos / 1,032 files,
    1,229 `T`, 3,439 `F` — run once with rules frozen at `v1.8.0`/`v1.8.1`):**
    **swordfish** (local `--release` build, 101 rules) ranks **#1 on Overall
    Recall (`41.1%`), High-Signal Recall (`57.7%`), Strict Precision (`88.4%`,
    13 unlabeled hits), Labeled F1 (`0.565`), and Strict F1 (`0.561`)**, ahead
    of **Betterleaks 2.0.3** (`39.7%` recall, `72.9%` strict precision, `0.514`
    strict F1, `0.70 s`), **Gitleaks 8.30.1** (`31.0%` recall, `79.9%` strict
    precision, `0.447` strict F1, `1.70 s`), **Kingfisher 2.25.0** (`7.7%`
    recall, `87.2%` strict precision, `0.142` strict F1, `0.93 s`), and
    **TruffleHog 3.101.0** (`5.4%` recall, `73.3%` strict precision, `0.100`
    strict F1, `1.72 s`). Betterleaks (`0.70 s`) and Kingfisher (`0.93 s`)
    scanned faster than swordfish (`1.49 s`) on `#76–100`.
  - **50-repo dev + validation set (repos `#1–50`, 1,995 files, 2,879 `T`,
    8,067 `F`):** **swordfish** ranks **#1 on Labeled F1 (`0.590`), Strict F1
    (`0.565`), and Speed (`0.68 s`)** with `44.6%` recall and `87.4%` labeled /
    `77.1%` strict precision (`185` labeled FPs vs Betterleaks's `715`), while
    **Betterleaks 2.0.3** leads narrowly on `#1–50` recall (`45.2%` overall /
    `56.2%` high-signal, `0.515` strict F1, `1.36 s`) and **Gitleaks 8.30.1**
    scores `19.9%` recall / `77.6%` strict precision / `0.316` strict F1.
    Across all 75 repos (`#1–50` + `#76–100`), swordfish catches **`100.0%` of
    Private Keys / JWKs (`145/145`)**.
  - **Kingfisher** and **TruffleHog** focus on live provider verification
    (disabled offline). Full tables, per-category breakdowns, a hand-audit of
    the `187` unlabeled hits on `#26–50`, and all 75 pinned commits are in
    [bench/creddata/RESULTS.md](bench/creddata/RESULTS.md). Pair `betterleaks`
    or `trufflehog` with `swordfish trace` to combine their detectors with full
    git-DAG timeline forensics.
- **Speed (full git history):** Deduplicates blobs across history, prunes
  unchanged subtrees, and runs a two-stage Aho-Corasick + regex pipeline in
  parallel with rayon. Scans `rust-lang/cargo` (25k commits, 62k blobs) in
  **1.66 s** and `cli/cli` (14k commits, 31k blobs) in **651 ms**.
- **Timeline & git edge-case accuracy (synthetic corpus):** On our author-built
  **synthetic** 6-seed git-history benchmark (`bench/accuracy/`, measured with
  a local `--release` build of `v1.8.0`; detection rules unchanged in `v1.8.1`),
  swordfish achieves **100.0% leak timeline accuracy** (exact intro/removal
  commits, evil merges, reflogs, dangling objects), **98.9% in-scope / 99.1%
  reachable recall** on the default seed (`100.0%` / `1.000` F1 on seed 1,
  `97.2%`–`100.0%` across seeds), and **100.0% precision** across all 6 seeds
  (`0/342` decoys). Full methodology and limits are in
  [bench/accuracy/README.md](bench/accuracy/README.md).

## Stability & License

`v1.x` commits to SemVer stability for CLI flags, JSON schema v1, and the
`rules` v1 format ([docs/RULES.md](docs/RULES.md)).

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
