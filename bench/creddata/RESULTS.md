# Head-to-Head Benchmark on Samsung CredData (Frozen Fresh Cohort #76–100 + 50-Repo Set #1–50)

This benchmark compares five secret scanners on **human-labeled, third-party data**
from [Samsung/CredData](https://github.com/Samsung/CredData) (commit `0d706cdf2647`),
using CredData's own `meta/*.csv` ground-truth labels (`T` = true credential,
`F` = false positive, `X` = template/ambiguous). All five tools were run **back-to-back
in the same run on the same machine**, offline with default rules and zero custom tuning.

### Evaluation hygiene

- **Frozen one-shot fresh cohort (Repos `#76–100`, 25 repos, 1,032 files):** Rules were
  **frozen** at `v1.8.0` (identical detection rules in `v1.8.1`, which only changed
  `swordfish trace` fail-closed handling). Repos `#76–100` were downloaded and scored
  **once** after freezing, with results published verbatim below.
- **50-repo development & validation set (Repos `#1–50`, 1,995 files):** Repos `#1–25`
  (and a diagnostic cohort `#51–75`) were used for error analysis during `v1.6.1–v1.8.0`.
  Repos `#26–50` were not opened during tuning, **but their aggregate scores were published
  across iterations and informed later priorities**, so we label `#26–50` honestly as a
  **validation split** rather than "never inspected" and include a hand-audit of its
  `187` unlabeled hits below.

## Frozen One-Shot Fresh Cohort (Repos #76–100, 1,032 Files — Never Seen Before Freezing)

- **Selection:** `offset=75, limit=25` from CredData `snapshot.json` sorted alphabetically
  by URL (`15 <= T <= 300`, `<= 250` reviewed files). 25/25 repos extracted, **1,032**
  unmodified files (1 file skipped for Windows NTFS path constraints),
  **1229** unique `T` spans (**496** high-signal) and
  **3439** unique `F` spans.

| Tool | Time | Overall Recall (`T`, n=1229) | High-Signal Recall (n=496) | Labeled FP (`F`) | Unlabeled | Labeled Prec | Strict Prec | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **swordfish 1.8.0 / 1.8.1*** | 1.49 s | 41.1% (505/1229) | 57.7% (286/496) | 53 | 13 | 90.5% | 88.4% | 0.565 | 0.561 |
| betterleaks 2.0.3 | **0.70 s** | 39.7% (488/1229) | 54.0% (268/496) | 81 | 100 | 85.8% | 72.9% | 0.543 | 0.514 |
| gitleaks 8.30.1 | 1.70 s | 31.0% (381/1229) | 52.0% (258/496) | 28 | 68 | 93.2% | 79.9% | 0.465 | 0.447 |
| kingfisher 2.25.0 | 0.93 s | 7.7% (95/1229) | 16.9% (84/496) | 11 | 3 | 89.6% | 87.2% | 0.142 | 0.142 |
| trufflehog 3.101.0 | 1.72 s | 5.4% (66/1229) | 11.7% (58/496) | 15 | 9 | 81.5% | 73.3% | 0.101 | 0.100 |

<sub>*Measured with a local `--release` build of `swordfish` with rules frozen at `v1.8.0` (identical detection rules in `v1.8.1`).</sub>

### Per-Category Recall on Fresh Cohort (#76–100)

| CredData Category | `T` count | **swordfish (frozen)** | Betterleaks 2.0.3 | Gitleaks 8.30.1 | Kingfisher 2.25.0 | TruffleHog 3.101.0 |
|---|---:|---:|---:|---:|---:|---:|
| Generic Password / Secret | 459 | **217 (47.3%)** | 219 (47.7%) | 122 (26.6%) | 11 (2.4%) | 7 (1.5%) |
| API Key / Token | 272 | **139 (51.1%)** | 141 (51.8%) | 131 (48.2%) | 0 (0.0%) | 1 (0.4%) |
| UUID | 264 | **1 (0.4%)** | 1 (0.4%) | 1 (0.4%) | 0 (0.0%) | 0 (0.0%) |
| HTTP Basic/Bearer Auth | 80 | **9 (11.2%)** | 1 (1.2%) | 1 (1.2%) | 1 (1.2%) | 0 (0.0%) |
| Private Key / JWK | 79 | **79 (100.0%)** | 71 (89.9%) | 71 (89.9%) | 59 (74.7%) | 39 (49.4%) |
| JWT | 33 | **32 (97.0%)** | 28 (84.8%) | 28 (84.8%) | 17 (51.5%) | 4 (12.1%) |
| AWS | 32 | **27 (84.4%)** | 27 (84.4%) | 27 (84.4%) | 7 (21.9%) | 14 (43.8%) |
| Other | 10 | **1 (10.0%)** | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 1 (10.0%) |

---

## 50-Repo Development & Validation Set (#1–50, 1,995 Files)

### Combined Results (All 50 Repos, 1,995 Files)

| Tool | Time | Overall Recall (`T`, n=2879) | High-Signal Recall (n=786) | Labeled FP (`F`) | Unlabeled | Labeled Prec | Strict Prec | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **swordfish 1.8.0** | **0.68 s** | **44.6% (1283/2879)** | **53.1% (417/786)** | **185** | **197** | **87.4%** | **77.1%** | **0.590** | **0.565** |
| betterleaks 2.0.3 | 1.36 s | 45.2% (1301/2879) | 56.2% (442/786) | 715 | 160 | 64.5% | 59.8% | 0.532 | 0.515 |
| gitleaks 8.30.1 | 3.94 s | 19.9% (572/2879) | 47.3% (372/786) | 120 | 45 | 82.7% | 77.6% | 0.320 | 0.316 |
| kingfisher 2.25.0 | 1.90 s | 4.2% (122/2879) | 14.4% (113/786) | 12 | 8 | 91.0% | 85.9% | 0.081 | 0.081 |
| trufflehog 3.101.0 | 7.44 s | 3.5% (102/2879) | 11.7% (92/786) | 69 | 54 | 59.6% | 45.3% | 0.067 | 0.066 |

### Validation Split (Repos #26–50, 934 Files)

| Tool | Time | Overall Recall (`T`, n=1399) | High-Signal Recall (n=189) | Labeled FP (`F`) | Unlabeled | Labeled Prec | Strict Prec | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **swordfish 1.8.0** | **0.33 s** | **45.0% (630/1399)** | **51.9% (98/189)** | **116** | **187** | **84.5%** | **67.5%** | **0.587** | **0.540** |
| betterleaks 2.0.3 | 0.67 s | 40.7% (570/1399) | 52.4% (99/189) | 504 | 64 | 53.1% | 50.1% | 0.461 | 0.449 |
| gitleaks 8.30.1 | 2.75 s | 14.9% (208/1399) | 38.1% (72/189) | 29 | 9 | 87.8% | 84.6% | 0.254 | 0.253 |
| kingfisher 2.25.0 | 0.97 s | 3.6% (51/1399) | 24.3% (46/189) | 5 | 2 | 91.1% | 87.9% | 0.070 | 0.070 |
| trufflehog 3.101.0 | 5.54 s | 3.9% (54/1399) | 23.3% (44/189) | 23 | 27 | 70.1% | 51.9% | 0.073 | 0.072 |

### Dev Split (Repos #1–25, 1,061 Files)

| Tool | Time | Overall Recall (`T`, n=1480) | High-Signal Recall (n=597) | Labeled FP (`F`) | Unlabeled | Labeled Prec | Strict Prec | Labeled F1 | Strict F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **swordfish 1.8.0** | **0.35 s** | **44.1% (653/1480)** | **53.4% (319/597)** | **69** | **10** | **90.4%** | **89.2%** | **0.593** | **0.590** |
| betterleaks 2.0.3 | 0.68 s | 49.4% (731/1480) | 57.5% (343/597) | 211 | 96 | 77.6% | 70.4% | 0.604 | 0.581 |
| gitleaks 8.30.1 | 1.19 s | 24.6% (364/1480) | 50.3% (300/597) | 91 | 36 | 80.0% | 74.1% | 0.376 | 0.369 |
| kingfisher 2.25.0 | 0.93 s | 4.8% (71/1480) | 11.2% (67/597) | 7 | 6 | 91.0% | 84.5% | 0.091 | 0.091 |
| trufflehog 3.101.0 | 1.90 s | 3.2% (48/1480) | 8.0% (48/597) | 46 | 27 | 51.1% | 39.7% | 0.061 | 0.060 |

### Per-Category Recall Breakdown (All 50 Repos Combined)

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

### Hand-Audit of the 187 Unlabeled Hits on `#26–50`

Because unlabeled hits on `#26–50` rose to `187` (vs `10` on `#1–25` and `13` on fresh
`#76–100`), we broke them down by rule/repo and hand-sampled 43 items:

- **Rule breakdown:** `generic-api-key` (150), `generic-password` (17), `sql-cli-password` (15),
  `http-basic-auth` (3), `http-bearer-auth` (1), `database-url-password` (1).
- **Two repos account for 145/187 (77.5%):**
  1. **`github/codeql` (`d0125de6`, 94 hits — real unlabeled credentials):** CodeQL's own
     CWE-798 test suite (`HardcodedCredentials.js`, e.g., `secretAccessKey: "NotSoSecretKey1" // $ Alert`,
     `password: 'hgfedcba' // $ Alert`) that CredData left unlabeled in `meta/d0125de6.csv`.
     Combined with ~15 unlabeled SQL/HTTP credentials in `gh-ost`, `Linux-Tutorial`, and
     `elasticsearch-js`, roughly **~109/187 (~58%)** are real unlabeled credential fixtures.
  2. **`git-ecosystem/git-credential-manager` (`0436af4a`, 51 hits — genuine FPs):**
     Markdown reference-style links (`[gcm-credential-store]: environment.md#GCM_CREDENTIAL_STORE`)
     tripping `generic-api-key`'s bracketed-key syntax. Together with ~27 other FPs
     (C# interface `: IDisposable`, `application/vnd.*` MIME types, JS array destructuring
     `const [user, password] = transform`, `pubKey`, and `protocol://username[:password]@hostname`),
     roughly **~78/187 (~42%)** are genuine false-positive noise — documented transparently
     here and intentionally **not** patched prior to running `#76–100` so the frozen evaluation
     stays clean.

## What the Numbers Show

1. **On the frozen one-shot fresh cohort (`#76–100`, 1,032 files), swordfish ranks #1 on
   Overall Recall (`41.1%`), High-Signal Recall (`57.7%`), Strict Precision (`88.4%`, only
   `13` unlabeled hits), Labeled F1 (`0.565`), and Strict F1 (`0.561`)** — ahead of
   Betterleaks (`0.514` strict F1, `72.9%` strict prec) and Gitleaks (`0.447` strict F1,
   `79.9%` strict prec). Betterleaks (`0.70 s`) and Kingfisher (`0.93 s`) were faster than
   swordfish (`1.49 s`) on `#76–100`.
2. **On the 50-repo `#1–50` set, swordfish ranks #1 on Labeled F1 (`0.590`), Strict F1
   (`0.565`), and Speed (`0.68 s`), while Betterleaks leads narrowly on recall** (`45.2%` vs
   `44.6%` overall; `56.2%` vs `53.1%` high-signal) at the cost of `715` labeled FPs vs
   swordfish's `185` (`59.8%` vs `77.1%` strict precision).
3. **Across all 75 repos combined (`#1–50` + `#76–100`), swordfish achieves `100.0%`
   Private Key / JWK recall (`145/145`: `66/66` on `#1–50` + `79/79` on `#76–100`)**.
4. **Where competitors still lead:**
   - **Betterleaks 2.0.3** leads on `#1–50` combined recall (`45.2%` vs `44.6%`), `#1–50`
     `API Key / Token` (`59.2%` vs `36.3%`) and `URL Credentials` (`71.4%` vs `52.4%`), and
     raw scan speed on `#76–100` (`0.70 s` vs `1.49 s`).
   - **Gitleaks 8.30.1** leads on `#76–100` labeled precision (`93.2%` vs `90.5%`) and
     `#1–50` strict precision (`77.6%` vs `77.1%`).
   - **Kingfisher 2.25.0** and **TruffleHog 3.101.0** intentionally skip generic passwords
     and bare tokens in favor of live provider verification (disabled offline).
5. **What CredData does *not* measure:** CredData labels single-commit file snapshots, not
   git history (merge-commit leaks, reflogs, dangling objects, removal commits, exposure
   duration, reachability). Pair Betterleaks/Gitleaks/TruffleHog/Kingfisher with
   `swordfish trace` to combine their detection rules/verifiers with full git-DAG timelines.

## Repositories Included (75/75)

| Split | Short ID | Repository | Pinned Commit | Files | `T` rows | `F` rows |
|---|---|---|---|---:|---:|---:|
| dev (#1–25) | `bbb4193f` | https://github.com/alibaba/canal | `474063af3b51` | 46 | 32 | 72 |
| dev (#1–25) | `bd14e9cf` | https://github.com/aqzt/kjyw | `eb4215d828c7` | 16 | 31 | 26 |
| dev (#1–25) | `02dfa7ec` | https://github.com/arachnys/cabot | `eb0b3544f8c8` | 15 | 15 | 45 |
| dev (#1–25) | `eab0f8ed` | https://github.com/aspnet-contrib/AspNet.Security.OAuth.Providers | `17b82420c9c3` | 80 | 38 | 157 |
| dev (#1–25) | `f008dd40` | https://github.com/authelia/authelia | `50878b1e7f0c` | 93 | 85 | 253 |
| dev (#1–25) | `6ac1fb2d` | https://github.com/aws/aws-sdk-php | `855bcaaa4c48` | 32 | 223 | 380 |
| dev (#1–25) | `db218f09` | https://github.com/aws/chalice | `bd6e2a29f1bc` | 47 | 37 | 331 |
| dev (#1–25) | `4dccc5be` | https://github.com/backup/backup | `b9e01da6d292` | 65 | 21 | 100 |
| dev (#1–25) | `472d4c24` | https://github.com/binarylogic/authlogic | `5e0253dcd91e` | 30 | 77 | 79 |
| dev (#1–25) | `c9201a51` | https://github.com/bitly/oauth2_proxy | `fa2771998a98` | 16 | 17 | 48 |
| dev (#1–25) | `90aebe4a` | https://github.com/brianc/node-postgres | `7667e7c9e730` | 23 | 30 | 49 |
| dev (#1–25) | `ec869dbc` | https://github.com/byt3bl33d3r/CrackMapExec | `215c479957ee` | 17 | 21 | 64 |
| dev (#1–25) | `df70e863` | https://github.com/cli/cli | `75abeb13a836` | 27 | 19 | 104 |
| dev (#1–25) | `48fd3902` | https://github.com/cloudfoundry/credhub | `262e02dd2f29` | 78 | 101 | 203 |
| dev (#1–25) | `71455799` | https://github.com/cloudskiff/driftctl | `7604577ba78d` | 43 | 105 | 98 |
| dev (#1–25) | `a53cc03a` | https://github.com/cloudtools/troposphere | `f5e01ae46eb0` | 55 | 16 | 120 |
| dev (#1–25) | `55031e17` | https://github.com/conan-io/conan | `977a3c581dc9` | 69 | 25 | 199 |
| dev (#1–25) | `7c7558cf` | https://github.com/CTFd/CTFd | `f3693cffd03d` | 27 | 63 | 9 |
| dev (#1–25) | `e13d78bf` | https://github.com/curl/curl | `68720b483728` | 72 | 160 | 182 |
| dev (#1–25) | `6aae1316` | https://github.com/danger/danger | `af3d856d5cba` | 30 | 199 | 93 |
| dev (#1–25) | `cfdcc4f3` | https://github.com/davestephens/ansible-nas | `f08dbd903add` | 19 | 22 | 75 |
| dev (#1–25) | `f710ac3c` | https://github.com/django/django | `faba5b702a9c` | 68 | 149 | 359 |
| dev (#1–25) | `69d49010` | https://github.com/docker/docker-py | `96c12726fdb9` | 30 | 73 | 81 |
| dev (#1–25) | `57154bcf` | https://github.com/doorkeeper-gem/doorkeeper | `e2d11ccf4275` | 43 | 20 | 137 |
| dev (#1–25) | `a0abd87c` | https://github.com/doraemonext/wechat-python-sdk | `bf6f6f3d4a54` | 20 | 30 | 125 |
| val (#26–50) | `91cfdb2b` | https://github.com/dotnet/pinvoke | `bc93e82c2208` | 35 | 129 | 519 |
| val (#26–50) | `83a072aa` | https://github.com/drhenner/ror_ecommerce | `23d8d43b2451` | 22 | 17 | 49 |
| val (#26–50) | `73ae7ce6` | https://github.com/dromara/Sa-Token | `ecb18f5b4516` | 33 | 41 | 31 |
| val (#26–50) | `57c424f8` | https://github.com/dromara/shenyu | `4d5b944a7b43` | 33 | 21 | 33 |
| val (#26–50) | `784d78e8` | https://github.com/easzlab/kubeasz | `a11f714d9484` | 48 | 16 | 240 |
| val (#26–50) | `bdf8ad40` | https://github.com/eddycjy/go-gin-example | `28f372bf41f9` | 33 | 32 | 130 |
| val (#26–50) | `a09d9e50` | https://github.com/elastic/elasticsearch-js | `4933e3b9bec4` | 29 | 111 | 378 |
| val (#26–50) | `f80c571b` | https://github.com/elastic/rally | `dc66d00dd6b8` | 30 | 34 | 144 |
| val (#26–50) | `59013d3f` | https://github.com/elastic/terraform-provider-elasticstack | `da908df64ade` | 16 | 63 | 17 |
| val (#26–50) | `6d59a88a` | https://github.com/fabric/fabric | `0f8003afdd3e` | 9 | 17 | 19 |
| val (#26–50) | `16fc0238` | https://github.com/feathersjs/feathers | `3f4db68d6700` | 41 | 43 | 89 |
| val (#26–50) | `e3377359` | https://github.com/fecshop/yii2_fecshop | `a230a87f8e60` | 28 | 102 | 63 |
| val (#26–50) | `4764adaf` | https://github.com/formio/formio | `86cd6ac13bd9` | 50 | 35 | 412 |
| val (#26–50) | `0436af4a` | https://github.com/git-ecosystem/git-credential-manager | `87b3a1a746ac` | 53 | 92 | 134 |
| val (#26–50) | `d0125de6` | https://github.com/github/codeql | `4f4cdf434b12` | 34 | 79 | 27 |
| val (#26–50) | `fdbe07ac` | https://github.com/github/gh-ost | `f19f101610cb` | 39 | 75 | 163 |
| val (#26–50) | `389fd795` | https://github.com/google/go-github | `edaee9aa26ea` | 33 | 28 | 127 |
| val (#26–50) | `06dd1bf2` | https://github.com/grafana/grafana-com-public-clients | `99cdfb14eacb` | 2 | 20 | 4 |
| val (#26–50) | `638eb0c6` | https://github.com/graphile/postgraphile | `14d3180cc356` | 25 | 32 | 66 |
| val (#26–50) | `8f4427e8` | https://github.com/hashicorp/terraform-provider-aws | `306993cbf9bb` | 83 | 240 | 198 |
| val (#26–50) | `349ac2b1` | https://github.com/heartcombo/devise | `c82e4cf47b02` | 43 | 18 | 305 |
| val (#26–50) | `255bae6f` | https://github.com/huginn/huginn | `f3c91515f2d6` | 89 | 53 | 206 |
| val (#26–50) | `4f40bf46` | https://github.com/hussien89aa/KotlinUdemy | `29056bcd11c9` | 8 | 17 | 4 |
| val (#26–50) | `7f0408de` | https://github.com/judasn/Linux-Tutorial | `955ff70778c3` | 36 | 50 | 53 |
| val (#26–50) | `8ba59c91` | https://github.com/juice-shop/juice-shop | `60f29bc153d4` | 82 | 118 | 1317 |
| fresh (#76–100) | `d94d550a` | https://github.com/pennersr/django-allauth | `c50a30acc0e4` | 54 | 52 | 115 |
| fresh (#76–100) | `ac9be8d9` | https://github.com/phoenixframework/phoenix | `d3139b3bbd3a` | 62 | 16 | 321 |
| fresh (#76–100) | `894e3377` | https://github.com/phpseclib/phpseclib | `b6988f8ced12` | 61 | 71 | 344 |
| fresh (#76–100) | `e0b41e26` | https://github.com/plotly/falcon | `843628318423` | 30 | 64 | 59 |
| fresh (#76–100) | `c41bb134` | https://github.com/PostgREST/postgrest | `1b12b112a1e4` | 34 | 42 | 87 |
| fresh (#76–100) | `0f133e09` | https://github.com/PyGithub/PyGithub | `1265747e992b` | 203 | 121 | 913 |
| fresh (#76–100) | `f295f04f` | https://github.com/request/request | `3c0cddc7c8eb` | 21 | 123 | 101 |
| fresh (#76–100) | `c9b945fa` | https://github.com/requests/requests-oauthlib | `46f886ccb746` | 17 | 63 | 128 |
| fresh (#76–100) | `e3c63910` | https://github.com/rest-assured/rest-assured | `4eeb3d82b1d4` | 20 | 16 | 76 |
| fresh (#76–100) | `31423103` | https://github.com/sahat/hackathon-starter | `53e1ead2b52a` | 10 | 27 | 88 |
| fresh (#76–100) | `2e6b3af5` | https://github.com/scribejava/scribejava | `2706674ddfa7` | 40 | 22 | 38 |
| fresh (#76–100) | `5504e505` | https://github.com/sferik/t | `d8b549fc1c78` | 13 | 27 | 12 |
| fresh (#76–100) | `680ef0c1` | https://github.com/Shopify/sarama | `03b4a4f7a346` | 18 | 16 | 119 |
| fresh (#76–100) | `81a41883` | https://github.com/Shopify/shipit-engine | `c50c4a400c54` | 30 | 17 | 65 |
| fresh (#76–100) | `c8acf322` | https://github.com/Sorcery/sorcery | `829683b4bffc` | 43 | 15 | 278 |
| fresh (#76–100) | `9bc5ca9e` | https://github.com/spotify/docker-client | `14c955c05242` | 22 | 24 | 14 |
| fresh (#76–100) | `ec138349` | https://github.com/spring-projects/spring-security-oauth | `265ee115a74c` | 69 | 45 | 127 |
| fresh (#76–100) | `a0cd6261` | https://github.com/swisskyrepo/PayloadsAllTheThings | `ad9c15b82405` | 44 | 86 | 178 |
| fresh (#76–100) | `43e1f4ea` | https://github.com/testcontainers/testcontainers-java | `9a8df79f847d` | 41 | 17 | 28 |
| fresh (#76–100) | `b6263275` | https://github.com/threedr3am/learnjavabug | `04790a2ed2ec` | 13 | 26 | 23 |
| fresh (#76–100) | `34cb4bc8` | https://github.com/ThreeMammals/Ocelot | `3ef6abd7465f` | 42 | 82 | 105 |
| fresh (#76–100) | `7738e44d` | https://github.com/timdorr/tesla-api | `89c63a4e530e` | 61 | 279 | 69 |
| fresh (#76–100) | `e51ae6e8` | https://github.com/tomakehurst/wiremock | `c64957ea9be7` | 30 | 15 | 45 |
| fresh (#76–100) | `f623c7b3` | https://github.com/tornadoweb/tornado | `a9fbbeeec9ab` | 23 | 24 | 115 |
| fresh (#76–100) | `08295bf0` | https://github.com/tpolecat/skunk | `186096d9272a` | 31 | 33 | 28 |

## Reproducing

```sh
git clone --depth 1 https://github.com/Samsung/CredData.git /tmp/CredData
# Frozen fresh cohort (repos #76-100)
python bench/creddata/run_creddata.py --creddata /tmp/CredData --workdir /tmp/cd-fresh \
  --swordfish ./target/release/swordfish --gitleaks gitleaks --betterleaks betterleaks \
  --trufflehog trufflehog --kingfisher kingfisher --offset 75 --limit 25 --json-out fresh76_100.json
# Dev (#1-25) and Validation (#26-50)
python bench/creddata/run_creddata.py --creddata /tmp/CredData --workdir /tmp/cd-dev \
  --swordfish ./target/release/swordfish --gitleaks gitleaks --betterleaks betterleaks \
  --trufflehog trufflehog --kingfisher kingfisher --offset 0 --limit 25 --json-out dev25.json
python bench/creddata/run_creddata.py --creddata /tmp/CredData --workdir /tmp/cd-val \
  --swordfish ./target/release/swordfish --gitleaks gitleaks --betterleaks betterleaks \
  --trufflehog trufflehog --kingfisher kingfisher --offset 25 --limit 25 --json-out val25.json
```
