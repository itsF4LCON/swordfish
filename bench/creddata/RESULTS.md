# Head-to-Head Benchmark on Samsung CredData (Labeled Ground Truth)

This benchmark compares five secret scanners on **human-labeled, third-party data**
from [Samsung/CredData](https://github.com/Samsung/CredData) (commit `0d706cdf2647`),
using CredData's own `meta/*.csv` ground-truth labels (`T` = true credential,
`F` = false positive, `X` = template/ambiguous).

Unlike the author-built synthetic timeline suite in `bench/accuracy/`, **swordfish loses
on raw detection recall and F1 here** to Betterleaks and Gitleaks. Those numbers are
published as measured below — and they are the main reason `swordfish trace` exists
(pipe Betterleaks, Gitleaks, TruffleHog, or Kingfisher findings into `swordfish trace`
to keep their detection rules while adding full git-DAG timeline forensics).

## Corpus & Methodology

- **Selection rule (deterministic, no cherry-picking):** First 25 repositories in
  CredData's `snapshot.json` sorted alphabetically by GitHub URL whose `meta/*.csv`
  has `15 <= T <= 300` and `<= 250` reviewed files.
- **Extracted:** **25/25** repositories,
  **1061** unmodified source files at their exact pinned CredData commit SHAs
  and exact original relative paths (0 files skipped for OS path
  constraints). Files were **not** obfuscated so checksums and path heuristics work
  identically for all five tools.
- **Ground truth:** **1480** unique labeled true-positive spans (`T`, of which
  **597** are high-signal provider/key/JWT/URL/token spans rather than generic
  passwords or bare UUIDs) and **3377** unique labeled false-positive spans (`F`).
- **Scan mode (offline, default rules, no custom tuning):**
  - `betterleaks 2.0.3`: `betterleaks auto --log-level error --output <out> <corpus>`
  - `gitleaks 8.30.1`: `gitleaks dir --no-banner --log-level error --exit-code 0 --report-format json --report-path <out> <corpus>`
  - `swordfish 1.6.0` (local `--release` build): `swordfish scan --dir --no-config --format json <corpus>`
  - `kingfisher 2.25.0`: `kingfisher scan --no-validate --git-history none --format json <corpus>`
  - `trufflehog 3.101.0`: `trufflehog filesystem --no-verification --json <corpus>`
- **Scoring:** A finding span `[start, end]` matches a CredData label `[LineStart, LineEnd]`
  in the same file when the line ranges overlap. Multiple hits on the same `T` label count
  once. Matches on `X` (template/ambiguous) are excluded from TP/FP. Hits on lines not
  present in `meta/*.csv` are reported separately as **Unlabeled** and penalized in
  **Strict Precision** (`TP / (TP + Labeled FP + Unlabeled)`).

## Overall Results

| Tool | Time | Overall Recall (`T`, n=1480) | High-Signal Recall (n=597) | Labeled FP (`F`) | Unlabeled Hits | Labeled Precision | Strict Precision | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| betterleaks 2.0.3 | 0.76 s | 49.4% (731/1480) | 57.5% (343/597) | 211 | 96 | 77.6% | 70.4% | 0.604 | 0.581 |
| gitleaks 8.30.1 | 1.26 s | 24.6% (364/1480) | 50.3% (300/597) | 91 | 36 | 80.0% | 74.1% | 0.376 | 0.369 |
| **swordfish 1.6.0** | 1.33 s | 18.0% (267/1480) | 33.7% (201/597) | 121 | 217 | 68.8% | 44.1% | 0.286 | 0.256 |
| kingfisher 2.25.0 | 0.91 s | 4.8% (71/1480) | 11.2% (67/597) | 7 | 6 | 91.0% | 84.5% | 0.091 | 0.091 |
| trufflehog 3.101.0 | 2.00 s | 3.2% (48/1480) | 8.0% (48/597) | 46 | 27 | 51.1% | 39.7% | 0.061 | 0.060 |

## Per-Category Recall Breakdown

| CredData Category | `T` count | Betterleaks 2.0.3 | Gitleaks 8.30.1 | **swordfish 1.6.0** | Kingfisher 2.25.0 | TruffleHog 3.101.0 |
|---|---:|---:|---:|---:|---:|---:|
| Generic Password / Secret | 682 | 386 (56.6%) | 62 (9.1%) | **61 (8.9%)** | 4 (0.6%) | 0 (0.0%) |
| API Key / Token | 250 | 166 (66.4%) | 143 (57.2%) | **44 (17.6%)** | 1 (0.4%) | 2 (0.8%) |
| UUID | 183 | 1 (0.5%) | 1 (0.5%) | **4 (2.2%)** | 0 (0.0%) | 0 (0.0%) |
| AWS | 144 | 106 (73.6%) | 99 (68.8%) | **99 (68.8%)** | 16 (11.1%) | 8 (5.6%) |
| HTTP Basic/Bearer Auth | 123 | 0 (0.0%) | 0 (0.0%) | **0 (0.0%)** | 0 (0.0%) | 0 (0.0%) |
| Private Key / JWK | 34 | 34 (100.0%) | 33 (97.1%) | **33 (97.1%)** | 21 (61.8%) | 13 (38.2%) |
| JWT | 25 | 25 (100.0%) | 25 (100.0%) | **25 (100.0%)** | 23 (92.0%) | 17 (68.0%) |
| URL Credentials | 21 | 12 (57.1%) | 0 (0.0%) | **0 (0.0%)** | 6 (28.6%) | 8 (38.1%) |
| Other | 18 | 1 (5.6%) | 1 (5.6%) | **1 (5.6%)** | 0 (0.0%) | 0 (0.0%) |

## What the Numbers Show

1. **Betterleaks 2.0.3 wins raw offline detection decisively** (`49.4%` overall recall,
   `0.604` labeled F1, `0.76 s`). Its generic password/secret and expanded provider rules
   outperform every other tool on CredData.
2. **Gitleaks 8.30.1 beats swordfish on both recall and precision** (`24.6%` vs `18.0%`
   overall recall, `50.3%` vs `33.7%` high-signal recall, `80.0%` vs `68.8%` labeled
   precision). The gap is driven almost entirely by **API Key / Token** rules (`57.2%` vs
   `17.6%`) and swordfish's noisier `generic-api-key` rule (which generated most of
   swordfish's `121` labeled FPs and `217` unlabeled hits).
3. **Where swordfish matches Gitleaks:** On **Private Keys / JWK** (`97.1%`, 33/34),
   **JWTs** (`100.0%`, 25/25), and **AWS** (`68.8%`, 99/144), swordfish matches Gitleaks
   item-for-item.
4. **Where swordfish has clear blind spots:**
   - **URL Credentials (`0/21`):** swordfish only matches database URI schemes
     (`postgres://`, `mysql://`, `redis://`, `mongodb://`), missing `http://user:pass@host`
     and `ftp://` URLs that Betterleaks (`12/21`), TruffleHog (`8/21`), and Kingfisher (`6/21`) catch.
   - **Long-tail API tokens (`44/250`):** 61 rules cannot cover the 460+ provider formats
     in Betterleaks or 600+ rules in Kingfisher.
5. **Why Kingfisher and TruffleHog show low CredData recall here:** Both intentionally
   skip generic passwords, bare UUIDs, and low-specificity tokens (which make up >60% of
   CredData's `T` rows) in favor of high-precision provider detectors backed by **live
   credential verification** — disabled in this offline run (`--no-validate` /
   `--no-verification`). Notice Kingfisher's **`91.0%` labeled precision / `84.5%` strict
   precision** (only 7 labeled FPs across 1,061 files).
6. **What CredData does *not* measure:** CredData labels single-commit file snapshots, not
   git history. It does not test merge-commit leaks, reflogs, dangling objects, removal
   commits, exposure duration, or reachability — which is where `swordfish` focuses.
   Combining the two via `betterleaks auto ... | swordfish trace .` or
   `trufflehog git ... --json | swordfish trace .` gives you Betterleaks/TruffleHog
   detection coverage plus swordfish's git-DAG timeline.

## Repositories Included

| Short ID | Repository | Pinned Commit | Files | `T` rows | `F` rows |
|---|---|---|---:|---:|---:|
| `bbb4193f` | https://github.com/alibaba/canal | `474063af3b51` | 46 | 32 | 72 |
| `bd14e9cf` | https://github.com/aqzt/kjyw | `eb4215d828c7` | 16 | 31 | 26 |
| `02dfa7ec` | https://github.com/arachnys/cabot | `eb0b3544f8c8` | 15 | 15 | 45 |
| `eab0f8ed` | https://github.com/aspnet-contrib/AspNet.Security.OAuth.Providers | `17b82420c9c3` | 80 | 38 | 157 |
| `f008dd40` | https://github.com/authelia/authelia | `50878b1e7f0c` | 93 | 85 | 253 |
| `6ac1fb2d` | https://github.com/aws/aws-sdk-php | `855bcaaa4c48` | 32 | 223 | 380 |
| `db218f09` | https://github.com/aws/chalice | `bd6e2a29f1bc` | 47 | 37 | 331 |
| `4dccc5be` | https://github.com/backup/backup | `b9e01da6d292` | 65 | 21 | 100 |
| `472d4c24` | https://github.com/binarylogic/authlogic | `5e0253dcd91e` | 30 | 77 | 79 |
| `c9201a51` | https://github.com/bitly/oauth2_proxy | `fa2771998a98` | 16 | 17 | 48 |
| `90aebe4a` | https://github.com/brianc/node-postgres | `7667e7c9e730` | 23 | 30 | 49 |
| `ec869dbc` | https://github.com/byt3bl33d3r/CrackMapExec | `215c479957ee` | 17 | 21 | 64 |
| `df70e863` | https://github.com/cli/cli | `75abeb13a836` | 27 | 19 | 104 |
| `48fd3902` | https://github.com/cloudfoundry/credhub | `262e02dd2f29` | 78 | 101 | 203 |
| `71455799` | https://github.com/cloudskiff/driftctl | `7604577ba78d` | 43 | 105 | 98 |
| `a53cc03a` | https://github.com/cloudtools/troposphere | `f5e01ae46eb0` | 55 | 16 | 120 |
| `55031e17` | https://github.com/conan-io/conan | `977a3c581dc9` | 69 | 25 | 199 |
| `7c7558cf` | https://github.com/CTFd/CTFd | `f3693cffd03d` | 27 | 63 | 9 |
| `e13d78bf` | https://github.com/curl/curl | `68720b483728` | 72 | 160 | 182 |
| `6aae1316` | https://github.com/danger/danger | `af3d856d5cba` | 30 | 199 | 93 |
| `cfdcc4f3` | https://github.com/davestephens/ansible-nas | `f08dbd903add` | 19 | 22 | 75 |
| `f710ac3c` | https://github.com/django/django | `faba5b702a9c` | 68 | 149 | 359 |
| `69d49010` | https://github.com/docker/docker-py | `96c12726fdb9` | 30 | 73 | 81 |
| `57154bcf` | https://github.com/doorkeeper-gem/doorkeeper | `e2d11ccf4275` | 43 | 20 | 137 |
| `a0abd87c` | https://github.com/doraemonext/wechat-python-sdk | `bf6f6f3d4a54` | 20 | 30 | 125 |

## Reproducing

```sh
git clone --depth 1 https://github.com/Samsung/CredData.git /tmp/CredData
python bench/creddata/run_creddata.py \
  --creddata /tmp/CredData \
  --workdir /tmp/creddata-work \
  --swordfish ./target/release/swordfish \
  --gitleaks gitleaks \
  --betterleaks betterleaks \
  --trufflehog trufflehog \
  --kingfisher kingfisher \
  --limit 25 \
  --markdown-out bench/creddata/RESULTS.md
```
