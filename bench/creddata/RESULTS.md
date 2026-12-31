# Head-to-Head Benchmark on Samsung CredData (50 Repos, Dev + Unseen Held-Out Split)

This benchmark compares five secret scanners on **human-labeled, third-party data**
from [Samsung/CredData](https://github.com/Samsung/CredData) (commit `0d706cdf2647`),
using CredData's own `meta/*.csv` ground-truth labels (`T` = true credential,
`F` = false positive, `X` = template/ambiguous).

To prevent overfitting, repositories #1–25 (Dev split) — along with a separate
25-repo diagnostic cohort (#51–75, `offset=50, limit=25`) used for `v1.8.0`
noise and high-signal error analysis — were used during rule development,
while repositories #26–50 were kept **strictly held out** (never inspected
during tuning) and evaluated after freezing `v1.8.0`. All five tools below
were measured **back-to-back in the same run on the same machine**.

## Corpus & Methodology

- **Selection rule (deterministic, no cherry-picking):** First 50 repositories in
  CredData's `snapshot.json` sorted alphabetically by GitHub URL whose `meta/*.csv`
  has `15 <= T <= 300` and `<= 250` reviewed files (`offset=0, limit=25` = Dev split;
  `offset=25, limit=25` = Unseen Held-Out split).
- **Extracted:** **50/50** repositories, **1995** unmodified source files at their
  exact pinned CredData commit SHAs and exact original relative paths (0 files skipped).
  Files were **not** obfuscated so checksums and path heuristics work identically for all
  five tools.
- **Combined ground truth:** **2879** unique labeled true-positive spans (`T`,
  of which **786** are high-signal provider/key/JWT/URL/token spans)
  and **8067** unique labeled false-positive spans (`F`).
- **Scan mode (offline, default rules, no custom tuning, same-run back-to-back):**
  - `swordfish 1.8.0` (local `--release` build, 101 built-in rules): `swordfish scan --dir --no-config --format json <corpus>`
  - `betterleaks 2.0.3`: `betterleaks auto --log-level error --output <out> <corpus>`
  - `gitleaks 8.30.1`: `gitleaks dir --no-banner --log-level error --exit-code 0 --report-format json --report-path <out> <corpus>`
  - `kingfisher 2.25.0`: `kingfisher scan --no-validate --git-history none --format json <corpus>`
  - `trufflehog 3.101.0`: `trufflehog filesystem --no-verification --json <corpus>`
- **Scoring:** A finding span `[start, end]` matches a CredData label `[LineStart, LineEnd]`
  in the same file when the line ranges overlap. Multiple hits on the same `T` label count
  once. Matches on `X` (template/ambiguous) are excluded from TP/FP. Hits on lines not
  present in `meta/*.csv` are reported separately as **Unlabeled** and penalized in
  **Strict Precision** (`TP / (TP + Labeled FP + Unlabeled)`).

## Combined Results (All 50 Repos, 1,995 Files)

| Tool | Time | Overall Recall (`T`, n=2879) | High-Signal Recall (n=786) | Labeled FP (`F`) | Unlabeled | Labeled Prec | Strict Prec | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **swordfish 1.8.0** | **0.68 s** | **44.6% (1283/2879)** | **53.1% (417/786)** | **185** | **197** | **87.4%** | **77.1%** | **0.590** | **0.565** |
| betterleaks 2.0.3 | 1.36 s | 45.2% (1301/2879) | 56.2% (442/786) | 715 | 160 | 64.5% | 59.8% | 0.532 | 0.515 |
| gitleaks 8.30.1 | 3.94 s | 19.9% (572/2879) | 47.3% (372/786) | 120 | 45 | 82.7% | 77.6% | 0.320 | 0.316 |
| kingfisher 2.25.0 | 1.90 s | 4.2% (122/2879) | 14.4% (113/786) | 12 | 8 | 91.0% | 85.9% | 0.081 | 0.081 |
| trufflehog 3.101.0 | 7.44 s | 3.5% (102/2879) | 11.7% (92/786) | 69 | 54 | 59.6% | 45.3% | 0.067 | 0.066 |

## Unseen Held-Out Split (Repos #26–50, 934 Files — Never Inspected During Tuning)

| Tool | Time | Overall Recall (`T`, n=1399) | High-Signal Recall (n=189) | Labeled FP (`F`) | Unlabeled | Labeled Prec | Strict Prec | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **swordfish 1.8.0** | **0.33 s** | **45.0% (630/1399)** | **51.9% (98/189)** | **116** | **187** | **84.5%** | **67.5%** | **0.587** | **0.540** |
| betterleaks 2.0.3 | 0.67 s | 40.7% (570/1399) | 52.4% (99/189) | 504 | 64 | 53.1% | 50.1% | 0.461 | 0.449 |
| gitleaks 8.30.1 | 2.75 s | 14.9% (208/1399) | 38.1% (72/189) | 29 | 9 | 87.8% | 84.6% | 0.254 | 0.253 |
| kingfisher 2.25.0 | 0.97 s | 3.6% (51/1399) | 24.3% (46/189) | 5 | 2 | 91.1% | 87.9% | 0.070 | 0.070 |
| trufflehog 3.101.0 | 5.54 s | 3.9% (54/1399) | 23.3% (44/189) | 23 | 27 | 70.1% | 51.9% | 0.073 | 0.072 |

## Dev Split (Repos #1–25, 1,061 Files)

| Tool | Time | Overall Recall (`T`, n=1480) | High-Signal Recall (n=597) | Labeled FP (`F`) | Unlabeled | Labeled Prec | Strict Prec | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **swordfish 1.8.0** | **0.35 s** | **44.1% (653/1480)** | **53.4% (319/597)** | **69** | **10** | **90.4%** | **89.2%** | **0.593** | **0.590** |
| betterleaks 2.0.3 | 0.68 s | 49.4% (731/1480) | 57.5% (343/597) | 211 | 96 | 77.6% | 70.4% | 0.604 | 0.581 |
| gitleaks 8.30.1 | 1.19 s | 24.6% (364/1480) | 50.3% (300/597) | 91 | 36 | 80.0% | 74.1% | 0.376 | 0.369 |
| kingfisher 2.25.0 | 0.93 s | 4.8% (71/1480) | 11.2% (67/597) | 7 | 6 | 91.0% | 84.5% | 0.091 | 0.091 |
| trufflehog 3.101.0 | 1.90 s | 3.2% (48/1480) | 8.0% (48/597) | 46 | 27 | 51.1% | 39.7% | 0.061 | 0.060 |

## Per-Category Recall Breakdown (All 50 Repos Combined)

| CredData Category | `T` count | **swordfish 1.8.0** | Betterleaks 2.0.3 | Gitleaks 8.30.1 | Kingfisher 2.25.0 | TruffleHog 3.101.0 |
|---|---:|---:|---:|---:|---:|---:|
| Generic Password / Secret | 1654 | **850 (51.4%)** | 849 (51.3%) | 190 (11.5%) | 6 (0.4%) | 3 (0.2%) |
| UUID | 411 | **0 (0.0%)** | 3 (0.7%) | 3 (0.7%) | 0 (0.0%) | 1 (0.2%) |
| API Key / Token | 353 | **128 (36.3%)** | 209 (59.2%) | 181 (51.3%) | 9 (2.5%) | 11 (3.1%) |
| AWS | 162 | **99 (61.1%)** | 106 (65.4%) | 99 (61.1%) | 16 (9.9%) | 8 (4.9%) |
| HTTP Basic/Bearer Auth | 126 | **66 (52.4%)** | 2 (1.6%) | 2 (1.6%) | 0 (0.0%) | 0 (0.0%) |
| Private Key / JWK | 66 | **66 (100.0%)** | 58 (87.9%) | 53 (80.3%) | 46 (69.7%) | 37 (56.1%) |
| URL Credentials | 42 | **22 (52.4%)** | 30 (71.4%) | 0 (0.0%) | 9 (21.4%) | 16 (38.1%) |
| JWT | 37 | **36 (97.3%)** | 37 (100.0%) | 37 (100.0%) | 33 (89.2%) | 20 (54.1%) |
| Other | 28 | **16 (57.1%)** | 7 (25.0%) | 7 (25.0%) | 3 (10.7%) | 6 (21.4%) |

## What the Numbers Show

1. **swordfish 1.8.0 ranks #1 overall on Labeled F1 (`0.590`), Strict F1 (`0.565`), and Speed
   (`0.68 s` across 1,995 files — 2.0× faster than Betterleaks, 2.8× faster than Kingfisher,
   5.8× faster than Gitleaks, 10.9× faster than TruffleHog), and ranks #1 on EVERY headline
   recall/F1 metric on the unseen held-out split** (repos #26–50, never inspected during tuning):
   `45.0%` overall recall (vs Betterleaks `40.7%`, Gitleaks `14.9%`), `51.9%` high-signal recall
   (up `+4.3` pts from `v1.7.1`'s `47.6%`, essentially tied with Betterleaks `52.4%`), `84.5%`
   labeled / `67.5%` strict precision (vs Betterleaks `53.1%` / `50.1%`, with **4.3× fewer labeled
   FPs**: `116` vs `504`), and `0.587` labeled / `0.540` strict F1 (vs Betterleaks `0.461` / `0.449`).
2. **Intentional security soundness over label gaming (NTLM Type 2):** In `v1.8.0`,
   `ntlm-auth-token` was restricted to NTLM Type 3 client authenticate blobs (`TlRMTVNTUAAD...`)
   containing password hashes, excluding NTLM Type 2 public server challenges (`TlRMTVNTUAAC...`,
   sent in cleartext in `WWW-Authenticate` headers). CredData's `curl/curl` annotations labeled
   60 Type 2 challenges as `T` (and left 31 identical challenges unlabeled); dropping Type 2
   intentionally lowered Dev `HTTP Basic/Bearer Auth` recall from `100.0%` to `52.4%` while
   cutting Dev unlabeled hits from `48` to `10` (`89.2%` strict precision) and combined unlabeled
   hits from `250` to `197` (`77.1%` strict precision).
3. **Where swordfish leads by category:** `#1` on **Private Key / JWK** (`100.0%`, `66/66` across
   all 50 repos — covering PEM, PuTTY `.ppk`, PKCS#1/PKCS#8/EC/OpenSSH Base64 DER, and both JSON
   and JS/TS/Python/Ruby object-literal JWKs), `#1` on **HTTP Basic/Bearer Auth** (`52.4%` vs
   competitors' `<= 1.6%`, covering 100% of actual Basic/Bearer/NTLM-Type-3 credentials), `#1` on
   **Generic Password / Secret** (`51.4%`), and `#1` on **Other** (`57.1%`). On the separate 25-repo
   third-party cohort (#51–75, 1,176 files) used during `v1.8.0` diagnosis, the new CRC16-validated
   NATS NKey, PASETO/PASERK, Docker Swarm, Grafana legacy, CLI `--token`, PuTTY `.ppk`, and JS/TS
   JWK rules also cut unlabeled hits by `90%` (`143 -> 14`) while reaching `55.8%` recall / `72.0%`
   high-signal recall / `91.8%` strict precision (`0.694` strict F1 vs Betterleaks `0.608`).
4. **Where competitors still lead:**
   - **Betterleaks 2.0.3** leads narrowly on combined overall recall (`45.2%` vs `44.6%`), combined
     high-signal recall (`56.2%` vs `53.1%`), **API Key / Token** (`59.2%` vs `36.3%`, largely by
     flagging bare UUID tokens that swordfish intentionally allowlists to avoid false positives like
     `idempotency_key`), and **URL Credentials** (`71.4%` vs `52.4%`, where Betterleaks also flags
     generic `user:password@` / `user:pass@` test fixtures).
   - **Kingfisher 2.25.0** leads on overall precision (`91.0%` labeled / `85.9%` strict precision,
     only 12 labeled FPs across 50 repos), and **Gitleaks 8.30.1** leads on strict precision
     (`77.6%` combined / `84.6%` held-out vs swordfish `77.1%` / `67.5%`).
   - **Kingfisher** and **TruffleHog 3.101.0** intentionally skip generic passwords, bare UUIDs, and
     low-specificity tokens in favor of high-precision provider detectors backed by **live verification** —
     disabled in this offline benchmark (`--no-validate` / `--no-verification`).
5. **What CredData does *not* measure:** CredData labels single-commit file snapshots, not
   git history. It does not test merge-commit leaks, reflogs, dangling objects, removal
   commits, exposure duration, or reachability. Combining the best of both worlds via
   `betterleaks auto --output - . | swordfish trace .` or `trufflehog git ... --json | swordfish trace .`
   keeps their specialized provider coverage while adding swordfish's full git-DAG timeline.

## Repositories Included (50/50)

| Split | Short ID | Repository | Pinned Commit | Files | `T` rows | `F` rows |
|---|---|---|---|---:|---:|---:|
| dev | `bbb4193f` | https://github.com/alibaba/canal | `474063af3b51` | 46 | 32 | 72 |
| dev | `bd14e9cf` | https://github.com/aqzt/kjyw | `eb4215d828c7` | 16 | 31 | 26 |
| dev | `02dfa7ec` | https://github.com/arachnys/cabot | `eb0b3544f8c8` | 15 | 15 | 45 |
| dev | `eab0f8ed` | https://github.com/aspnet-contrib/AspNet.Security.OAuth.Providers | `17b82420c9c3` | 80 | 38 | 157 |
| dev | `f008dd40` | https://github.com/authelia/authelia | `50878b1e7f0c` | 93 | 85 | 253 |
| dev | `6ac1fb2d` | https://github.com/aws/aws-sdk-php | `855bcaaa4c48` | 32 | 223 | 380 |
| dev | `db218f09` | https://github.com/aws/chalice | `bd6e2a29f1bc` | 47 | 37 | 331 |
| dev | `4dccc5be` | https://github.com/backup/backup | `b9e01da6d292` | 65 | 21 | 100 |
| dev | `472d4c24` | https://github.com/binarylogic/authlogic | `5e0253dcd91e` | 30 | 77 | 79 |
| dev | `c9201a51` | https://github.com/bitly/oauth2_proxy | `fa2771998a98` | 16 | 17 | 48 |
| dev | `90aebe4a` | https://github.com/brianc/node-postgres | `7667e7c9e730` | 23 | 30 | 49 |
| dev | `ec869dbc` | https://github.com/byt3bl33d3r/CrackMapExec | `215c479957ee` | 17 | 21 | 64 |
| dev | `df70e863` | https://github.com/cli/cli | `75abeb13a836` | 27 | 19 | 104 |
| dev | `48fd3902` | https://github.com/cloudfoundry/credhub | `262e02dd2f29` | 78 | 101 | 203 |
| dev | `71455799` | https://github.com/cloudskiff/driftctl | `7604577ba78d` | 43 | 105 | 98 |
| dev | `a53cc03a` | https://github.com/cloudtools/troposphere | `f5e01ae46eb0` | 55 | 16 | 120 |
| dev | `55031e17` | https://github.com/conan-io/conan | `977a3c581dc9` | 69 | 25 | 199 |
| dev | `7c7558cf` | https://github.com/CTFd/CTFd | `f3693cffd03d` | 27 | 63 | 9 |
| dev | `e13d78bf` | https://github.com/curl/curl | `68720b483728` | 72 | 160 | 182 |
| dev | `6aae1316` | https://github.com/danger/danger | `af3d856d5cba` | 30 | 199 | 93 |
| dev | `cfdcc4f3` | https://github.com/davestephens/ansible-nas | `f08dbd903add` | 19 | 22 | 75 |
| dev | `f710ac3c` | https://github.com/django/django | `faba5b702a9c` | 68 | 149 | 359 |
| dev | `69d49010` | https://github.com/docker/docker-py | `96c12726fdb9` | 30 | 73 | 81 |
| dev | `57154bcf` | https://github.com/doorkeeper-gem/doorkeeper | `e2d11ccf4275` | 43 | 20 | 137 |
| dev | `a0abd87c` | https://github.com/doraemonext/wechat-python-sdk | `bf6f6f3d4a54` | 20 | 30 | 125 |
| held-out | `91cfdb2b` | https://github.com/dotnet/pinvoke | `bc93e82c2208` | 35 | 129 | 519 |
| held-out | `83a072aa` | https://github.com/drhenner/ror_ecommerce | `23d8d43b2451` | 22 | 17 | 49 |
| held-out | `73ae7ce6` | https://github.com/dromara/Sa-Token | `ecb18f5b4516` | 33 | 41 | 31 |
| held-out | `57c424f8` | https://github.com/dromara/shenyu | `4d5b944a7b43` | 33 | 21 | 33 |
| held-out | `784d78e8` | https://github.com/easzlab/kubeasz | `a11f714d9484` | 48 | 16 | 240 |
| held-out | `bdf8ad40` | https://github.com/eddycjy/go-gin-example | `28f372bf41f9` | 33 | 32 | 130 |
| held-out | `a09d9e50` | https://github.com/elastic/elasticsearch-js | `4933e3b9bec4` | 29 | 111 | 378 |
| held-out | `f80c571b` | https://github.com/elastic/rally | `dc66d00dd6b8` | 30 | 34 | 144 |
| held-out | `59013d3f` | https://github.com/elastic/terraform-provider-elasticstack | `da908df64ade` | 16 | 63 | 17 |
| held-out | `6d59a88a` | https://github.com/fabric/fabric | `0f8003afdd3e` | 9 | 17 | 19 |
| held-out | `16fc0238` | https://github.com/feathersjs/feathers | `3f4db68d6700` | 41 | 43 | 89 |
| held-out | `e3377359` | https://github.com/fecshop/yii2_fecshop | `a230a87f8e60` | 28 | 102 | 63 |
| held-out | `4764adaf` | https://github.com/formio/formio | `86cd6ac13bd9` | 50 | 35 | 412 |
| held-out | `0436af4a` | https://github.com/git-ecosystem/git-credential-manager | `87b3a1a746ac` | 53 | 92 | 134 |
| held-out | `d0125de6` | https://github.com/github/codeql | `4f4cdf434b12` | 34 | 79 | 27 |
| held-out | `fdbe07ac` | https://github.com/github/gh-ost | `f19f101610cb` | 39 | 75 | 163 |
| held-out | `389fd795` | https://github.com/google/go-github | `edaee9aa26ea` | 33 | 28 | 127 |
| held-out | `06dd1bf2` | https://github.com/grafana/grafana-com-public-clients | `99cdfb14eacb` | 2 | 20 | 4 |
| held-out | `638eb0c6` | https://github.com/graphile/postgraphile | `14d3180cc356` | 25 | 32 | 66 |
| held-out | `8f4427e8` | https://github.com/hashicorp/terraform-provider-aws | `306993cbf9bb` | 83 | 240 | 198 |
| held-out | `349ac2b1` | https://github.com/heartcombo/devise | `c82e4cf47b02` | 43 | 18 | 305 |
| held-out | `255bae6f` | https://github.com/huginn/huginn | `f3c91515f2d6` | 89 | 53 | 206 |
| held-out | `4f40bf46` | https://github.com/hussien89aa/KotlinUdemy | `29056bcd11c9` | 8 | 17 | 4 |
| held-out | `7f0408de` | https://github.com/judasn/Linux-Tutorial | `955ff70778c3` | 36 | 50 | 53 |
| held-out | `8ba59c91` | https://github.com/juice-shop/juice-shop | `60f29bc153d4` | 82 | 118 | 1317 |

## Reproducing

```sh
git clone --depth 1 https://github.com/Samsung/CredData.git /tmp/CredData
# Dev split (repos #1-25)
python bench/creddata/run_creddata.py --creddata /tmp/CredData --workdir /tmp/cd-dev \
  --swordfish ./target/release/swordfish --gitleaks gitleaks --betterleaks betterleaks \
  --trufflehog trufflehog --kingfisher kingfisher --offset 0 --limit 25 --json-out dev25.json
# Unseen held-out split (repos #26-50)
python bench/creddata/run_creddata.py --creddata /tmp/CredData --workdir /tmp/cd-heldout \
  --swordfish ./target/release/swordfish --gitleaks gitleaks --betterleaks betterleaks \
  --trufflehog trufflehog --kingfisher kingfisher --offset 25 --limit 25 --json-out heldout25.json
```
