# swordfish

**Secrets you deleted still haunt your history.**

You commit an AWS key. A week later you notice, delete the file and push a
"remove secrets" commit. The key is still there: in every clone, in every tag
cut before the fix, and on every branch that forked before it.

Scanners like gitleaks and trufflehog tell you *that* a secret exists.
swordfish tells you **the story of each leak**:

- **when it appeared:** the commit, author, date, file and line
- **when it was "removed":** the commit that deleted it from the tree
- **how long it was exposed:** in days
- **who can still reach it:** the branches and tags that contain it today
- **its status:** `live_in_head`, `live_on_other_ref` (gone from HEAD but
  still on another branch), `removed_but_in_history` ("rotate this key"), or
  `unreachable_only` (only reachable from the reflog or dangling objects)

`swordfish scan` is **read-only** (it never writes to the repo it scans) and
makes **no network calls** by default. Network access is strictly opt-in
(`swordfish github` for PR refs & fork networks, and `--verify --verify-scope FILE`
for fail-closed live-secret verification).

## Install

Download a signed prebuilt binary for Linux, macOS, or Windows from
[GitHub Releases](https://github.com/itsF4LCON/swordfish/releases), install via
`cargo-binstall`, Docker, or build from source:

```sh
cargo binstall swordfish-git
# or from source
cargo install --git https://github.com/itsF4LCON/swordfish swordfish-git
# or as a pre-commit hook (.pre-commit-hooks.yaml included)
# repos: [{ repo: https://github.com/itsF4LCON/swordfish, rev: v1.2.0, hooks: [{ id: swordfish-staged }] }]
```

The crate is `swordfish-git` (the `swordfish` name on crates.io is taken), and
the binary is `swordfish`.

## Usage

```sh
swordfish scan [PATH] [--format pretty|json|html|sarif] [--rules FILE] [--max-blob-size N] [--show-secrets] [--refs-only] [--staged] [--dir] [--no-config] [--baseline FILE] [--verify --verify-scope FILE]
swordfish github OWNER/REPO [--format pretty|json|html|sarif] [--no-forks] [--max-forks N] [--state FILE] [--baseline FILE]
swordfish gitlab GROUP/PROJECT [--format pretty|json|html|sarif] [--no-forks] [--max-forks N] [--state FILE] [--baseline FILE]
swordfish diff BEFORE.json AFTER.json [--format pretty|json|github-actions]
swordfish rules [--rules FILE] [--format pretty|json]
```

| option | meaning |
|---|---|
| `PATH` | any directory inside the repository (default `.`) |
| `--format` | `pretty` (default, colour on a TTY, honours `NO_COLOR`), `json` (schema v1), `html` (self-contained offline timeline), or `sarif` (SARIF 2.1.0 for GitHub Code Scanning) |
| `--rules FILE` | extra rules in the frozen `rules` v1 TOML format (see [docs/RULES.md](docs/RULES.md)) |
| `--max-blob-size N` | skip blobs larger than N bytes (default 1048576) |
| `--show-secrets` | print secrets in full instead of `AKIA****` (prints a warning) |
| `--refs-only` | only scan commits reachable from refs (skip reflog and dangling objects) |
| `--staged` | (`scan`) scan only blobs staged in the git index (fast pre-commit hook mode) |
| `--dir` | (`scan`) scan a plain directory tree (non-git or working tree) in parallel |
| `--no-config` | (`scan`) ignore any `.swordfish.toml` in the repository root |
| `--baseline FILE` | suppress acknowledged fingerprints from a JSON report, TOML (`fingerprints = [...]`), or line-delimited file |
| `--verify` | opt-in live-secret verification against provider APIs (requires `--verify-scope`) |
| `--verify-scope FILE` | TOML file listing `allowed_repos` you are authorised to test (fail-closed) |
| `--no-forks` | (`github`) skip fork network enumeration |
| `--max-forks N` | (`github`) cap the number of forks fetched (default 50) |
| `--state FILE` | (`github`) save progress and resume after rate limits or interruptions |

For `swordfish github`, authentication is read from `GITHUB_TOKEN` (or `GH_TOKEN`)
in the environment and never logged. Without a token it degrades to public
endpoints.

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

On every push, the Action diffs findings against the previous run, fails on new
leaks, and emits a `"Rotate this key"` warning annotation on any commit that
deleted a secret that still lives in git history.

### HTML timeline report

```sh
swordfish scan --format html . > report.html
```

Writes a single self-contained HTML5 file (inline CSS/JS, zero CDN or network
calls) with interactive filters, **Export JSON/CSV**, one-click **Copy** for
purge commands, clickable revocation links, a shared UTC timeline axis, and bars
coloured offline from `.git/config` by exposure scope: **public remote**,
**pushed**, or **local only**. Secrets remain redacted unless `--show-secrets`
is passed (which adds a prominent warning banner).

### Live verification (opt-in, fail-closed)

```sh
swordfish scan --verify --verify-scope scope.toml .
```

```toml
# scope.toml — repositories you own or are authorised to test
allowed_repos = [
  "https://github.com/my-org/my-repo.git",
  "github:my-org/my-repo",
]
```

Live verification is strictly **fail-closed**: a missing, unreadable, or
unparsable scope file, or a repository not listed in `allowed_repos`, performs
zero network calls. Supports read-only checks (including **paired AWS STS
`GetCallerIdentity`** with pure-Rust SigV4 returning Account ID + IAM ARN,
GitHub `X-OAuth-Scopes` & user, and GitLab user inspection) across **17
providers**: AWS, GitHub, Stripe, Slack, OpenAI, Anthropic, GitLab, Hugging
Face, SendGrid, Linear, npm, DigitalOcean, Groq, Sentry, Doppler, and
Cloudflare.

### Actionable remediation & blast radius

Every finding includes a deterministic **severity** (`critical`, `high`,
`medium`, `low` — mapped to SARIF `security-severity` for GitHub Security tab
sorting) and a read-only `remediation` block in JSON, pretty terminal, and HTML
reports:
- **Blast-radius summary** counting tags, remote branches, PR/MR refs, forks, and reflogs
- **Direct provider revocation URL** (45+ rules mapped)
- **Copy-pasteable purge command** (`git filter-repo` or `git reset HEAD`)
- **Commit-message scanning** (catches provider tokens, private keys, JWTs, and DB URLs leaked inside commit messages)

Exit codes: **0** no findings, **1** findings, **2** error. Drop it straight
into CI.

### Example

Try it on the demo repository (fake secrets):

```sh
cargo run --example demo -- /tmp/swordfish-demo
swordfish scan /tmp/swordfish-demo
```

```text
swordfish /tmp/swordfish-demo  (HEAD → refs/heads/main)
scanned 4 commits across 2 refs · 3 unique blobs (3 scanned, 0 binary, 0 too large, 0 allowlisted, 0 missing) · 1 ms

● [1/2] aws-access-key-id  AKIA****  fp 2407cc460656
  status      REMOVED, BUT STILL IN HISTORY (rotate this key)
  introduced  2025-03-05 09:00 UTC  e71a2363db  Alice <alice@example.com>
              .env:2
  removed     2025-03-26 09:00 UTC  e3b60ba34e  Alice <alice@example.com>  from .env
  exposed     21.00 days
  timeline    ███░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░
  reachable   refs/heads/main, refs/tags/v1.0.0
  seen at     .env:2 (8ec4b3f3)

● [2/2] github-token  ghp_****  fp dc379ff48c75
  status      LIVE IN HEAD
  introduced  2025-03-12 09:00 UTC  3df24ec9b0  Bob <bob@example.com>
              scripts/deploy.sh:2
  removed     never
  exposed     574.48 days and counting
  timeline    ░███████████████████████████████████████
  reachable   refs/heads/main
  seen at     scripts/deploy.sh:2 (7f345bf9)

2 secrets found: 1 live in HEAD, 0 live on another ref, 1 removed but still in history

See you, space cowboy...
```

The `.env` file was deleted three weeks after it was committed, but the
`v1.0.0` tag still ships it.

JSON output (`--format json`, abridged):

```json
{
  "schema_version": 1,
  "head": "refs/heads/main",
  "stats": { "commits": 4, "unique_blobs": 3, "scanned_blobs": 3, "skipped_binary": 0, "findings": 2 },
  "findings": [
    {
      "fingerprint": "2407cc4606565445d89501b158bca8416593175db1275d2f2a5ac47bcdf55b2d",
      "rule_id": "aws-access-key-id",
      "secret": "AKIA****",
      "redacted": true,
      "status": "removed_but_in_history",
      "introduced": { "commit": "e71a2363…", "author": { "name": "Alice", "email": "alice@example.com" },
                      "date": "2025-03-05T09:00:00Z", "path": ".env", "line": 2 },
      "removed":    { "commit": "e3b60ba3…", "author": { "name": "Alice", "email": "alice@example.com" },
                      "date": "2025-03-26T09:00:00Z", "path": ".env" },
      "exposure_days": 21.0,
      "refs": ["refs/heads/main", "refs/tags/v1.0.0"],
      "locations": [{ "path": ".env", "blob": "8ec4b3f3…", "line": 2 }]
    }
  ]
}
```

JSON schema v1 is stable under SemVer (new optional fields may be added in minor
versions without breaking existing consumers).

## Built-in rules

**61 built-in rules** plus **Kubernetes `kind: Secret` base64 decoding**,
**zip-bomb-safe `.gz`/`.tar.gz`/`.zip` archive scanning**, and **same-file AWS
proximity pairing**, covering AWS, GCP, Azure, GitHub, GitLab,
Slack, Discord, Telegram, Stripe, Square, Google, OpenAI, Anthropic, Groq,
Perplexity, Replicate, xAI, Hugging Face, SendGrid, Mailgun, Mailchimp, Twilio,
npm, PyPI, crates.io, RubyGems, NuGet, Docker Hub, Shopify, DigitalOcean,
Databricks, Cloudflare, Vercel, Resend, PlanetScale, Neon, Doppler, 1Password,
Fly.io, Render, Terraform Cloud, Pulumi, Sentry, Grafana, Tailscale, Linear,
Supabase, Postman, HashiCorp Vault, Atlassian, Notion, Figma, `age`, database
URLs, XML/appSettings configs, private keys, JWTs, and generic high-entropy
assignments. Published example values such as `AKIAIOSFODNN7EXAMPLE` are
allowlisted. See [docs/RULES.md](docs/RULES.md) for the frozen `rules` v1 spec.

### Custom rules

```toml
[allowlist]                       # global
paths = ['''^fixtures/''']

[[rules]]
id = "internal-token"
description = "Internal service token"
regex = '''\b(itk_[a-z0-9]{24})\b'''
keywords = ["itk_"]
entropy = 3.0                     # optional
[rules.allowlist]                 # optional
stopwords = ["dummy"]
```

A rule with the same `id` as a built-in one replaces it.

### Repo config (`.swordfish.toml`) & inline ignores

Drop a `.swordfish.toml` in your repository root and `swordfish scan` picks it
up automatically (skip with `--no-config`):

```toml
[scan]
max_blob_size = 2097152
refs_only = false
baseline = ".swordfish-baseline.json"

[allowlist]
paths = ['''^tests/fixtures/''']
```

For individual test lines, add `# swordfish:ignore` (or `# gitleaks:allow` for
drop-in migration from gitleaks) on the same line to suppress that hit.

## How it's fast

- **Every unique blob is scanned once.** History is walked in topological order
  and each commit's tree is diffed against its first parent, skipping identical
  subtrees. Only new blob IDs are collected. The deduplicated set is then
  scanned in parallel with rayon.
- **Detection runs in two stages.** One Aho-Corasick automaton over all rule
  keywords prefilters each blob, and only rules whose keyword hit run their
  regex. Entropy is checked only on regex candidates.
- **Cheap skips.** Size comes from the object header, so oversized blobs are
  never inflated. Binary blobs are detected by a NUL byte in the first 8 KiB.

On `rust-lang/cargo` (35k commits, 9.7k refs, 71k unique blobs) a full scan
takes about 1 s on 20 cores and about 5 s on 2 threads. `bench/compare.sh`
runs a hyperfine comparison against gitleaks; see [bench/README.md](bench/README.md).

## Accuracy

On the labeled synthetic corpus (238 fake secrets planted across branches, tags,
deleted files, merge commits, and unreachable/reflog commits, plus 57 decoys),
swordfish v1.2.1 achieves **100.0% precision across all 6 benchmark seeds**
(`1,365/1,365` true positives, **0 false positives**, **0/342** decoys flagged)
and **100.0% exact leak timeline accuracy** (`1,341/1,341`):

| Seed | In-scope recall (n=176) | Reachable text-blob recall (n=226) | Third-party providers (n=50) | Unreachable/reflog (n=4) | Precision | F1 | Decoys (n=57) | Exact timeline |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `20261009` | **98.9%** | **99.1%** (224/226) | **100.0%** | **100.0%** | **100.0%** (228/228) | **0.994** | **0** | **224/224 (100%)** |
| `1` | **100.0%** | **100.0%** (226/226) | **100.0%** | **100.0%** | **100.0%** (230/230) | **1.000** | **0** | **226/226 (100%)** |
| `2` | **97.2%** | **97.8%** (221/226) | **100.0%** | **100.0%** | **100.0%** (225/225) | **0.986** | **0** | **221/221 (100%)** |
| `3` | **98.3%** | **98.7%** (223/226) | **100.0%** | **100.0%** | **100.0%** (227/227) | **0.991** | **0** | **223/223 (100%)** |
| `4` | **99.4%** | **99.6%** (225/226) | **100.0%** | **100.0%** | **100.0%** (229/229) | **0.997** | **0** | **225/225 (100%)** |
| `5` | **97.7%** | **98.2%** (222/226) | **100.0%** | **100.0%** | **100.0%** (226/226) | **0.989** | **0** | **222/222 (100%)** |

Methodology and full tables are in [bench/accuracy/](bench/accuracy/README.md).

### External & real-world validation

Tested with `swordfish v1.5.0` across **15 external repositories** (**71,096 commits**,
**178,881 unique blobs**) in **4.7 seconds total** (~38,000 blobs/sec) with zero
crashes and zero provider-rule false positives:

| External repo / suite | Commits | Unique blobs | Scan time | Result |
|---|---:|---:|---:|---|
| `trufflesecurity/test_keys` | 7 | 6 | **25 ms** | 5/5 keys caught (AWS + private key, live vs removed), 0 FPs |
| `Plazmaz/leaky-repo` | 26 | 129 | **30 ms** | 16 findings (private keys, Slack, Mailchimp, generic) |
| 8 Samsung CredData repos (`sarama`, `PyGithub`, `mailgun-ruby`, `awesome-compose`, `fabric`, `otplib`, `javalin`, `har-to-postman`) | 17,379 | 58,115 | **1.65 s** | 24 provider hits (private keys, AWS, GitHub, JWT, Google) + generic |
| `rust-lang/cargo` (Rust) | 25,106 | 62,356 | **1.66 s** | 23 provider fixtures (private keys, AWS), 0.09% generic rate |
| `cli/cli` (Go) | 14,080 | 31,499 | **651 ms** | 15 private-key fixtures, 0 commit-message FPs |
| `BurntSushi/ripgrep`, `pallets/flask`, `expressjs/express` | 14,498 | 26,776 | **683 ms** | 0 provider FPs, 6 generic hits total (0.02% per-blob rate) |

## Stability

`v1.x` commits to SemVer stability for CLI flags, JSON schema v1, and the
`rules` v1 format ([docs/RULES.md](docs/RULES.md)).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.

---

built by F4LCON under solliia
