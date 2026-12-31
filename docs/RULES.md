# swordfish Rule Format (`rules` v1) & Rule-Writing Guide

Starting with `v1.0.0`, the swordfish rule format is **frozen** under semver:
new optional keys may be added in minor releases, while existing keys and their
semantics will not break without a major version bump.

swordfish supports a gitleaks-compatible TOML subset. Custom rules passed via
`--rules FILE` **extend** the built-in ruleset; a custom rule with the same `id`
as a built-in rule **replaces** it.

---

## 1. File structure

```toml
# Global allowlist (optional) — applies to all rules
[allowlist]
paths = ['''(^|/)vendor/''', '''(^|/)node_modules/''']
regexes = ['''EXAMPLE''']
stopwords = ["dummy", "changeme"]

# One or more rule definitions
[[rules]]
id = "acme-api-token"
description = "Acme internal API token"
regex = '''\b(acme_[a-zA-Z0-9]{32})\b'''
secretGroup = 1
entropy = 3.5
keywords = ["acme_"]
path = '''\.(env|ya?ml|toml|json|py|ts|go|rs)$'''

# Per-rule allowlist (optional; gitleaks <8.21 form)
[rules.allowlist]
regexes = ['''acme_0{32}''']
regexTarget = "secret"
paths = ['''^tests/fixtures/''']
stopwords = ["testtoken"]

# Multiple per-rule allowlists are also supported (gitleaks >=8.21 form)
[[rules.allowlists]]
paths = ['''^docs/''']
```

---

## 2. Rule fields

| Field | Required | Type | Semantics |
|---|---|---|---|
| `id` | Yes | string | Unique rule identifier (non-empty). Reusing a built-in `id` overrides that rule. |
| `description` | No | string | Human-readable summary shown in JSON and HTML reports. |
| `regex` | Yes | string | Rust `regex` pattern (linear-time, RE2-compatible; no backreferences or lookaround). |
| `secretGroup` | No | integer | Capture group index holding the secret value. Defaults to the first participating capture group (`1..`), else group `0` (whole match). |
| `entropy` | No | float | Minimum Shannon entropy (bits/byte). Candidate must satisfy `entropy(secret) > threshold`. |
| `keywords` | No | string[] | Case-insensitive Aho-Corasick prefilter tokens. If non-empty, the regex only runs on blobs containing at least one keyword. |
| `path` | No | string | Regex restricting which file paths the rule applies to. (Orphan blobs have no path, so path-restricted rules do not match orphan blobs.) |
| `allowlist` / `allowlists` | No | table(s) | Per-rule allowlists evaluated with OR semantics. |

### Compatibility notes
- `tags` and unknown keys are ignored silently.
- `commits`, `condition` values other than `OR`, and `[extend]` emit a warning and are ignored.
- Path-only rules (rules without `regex`) emit a warning and are skipped.

---

## 3. Allowlist evaluation order

1. **Global path allowlist (`[allowlist].paths`)**: blobs that *only* ever appear
   at globally allowlisted paths are never even read or inflated.
2. **Per-rule `path` & `[rules.allowlist].paths`**: applied when attaching blob
   hits to `(path, blob)` pairs during timeline construction.
3. **Content allowlists (`regexes` and `stopwords`)**:
   - `regexTarget`: `"secret"` (default), `"match"` (full regex match), or `"line"` (entire line).
   - `stopwords`: case-insensitive substring match against the extracted secret.

---

## 4. Writing fast, high-precision rules

1. **Always add `keywords` when possible.** Every keyword is compiled into a
   single Aho-Corasick automaton shared across all rules. A rule with a prefix
   keyword like `keywords = ["acme_"]` costs virtually nothing on non-matching
   blobs.
2. **Use raw TOML triple-quoted strings (`'''...'''`)** for regexes so backslashes
   don't need double escaping.
3. **Anchor token boundaries** with `\b` or explicit character classes, and put
   the secret itself in capture group `1` so fingerprints, redaction, and entropy
   measure only the secret—not surrounding assignment syntax.
4. **Tune `entropy` carefully.** High-entropy base64/hex tokens of 24+ chars
   typically score `> 3.5`–`4.0`; hex-only tokens max out at `4.0` bits/byte
   (`log2(16)`), so keep hex thresholds around `3.0`–`3.3`.
5. **Test your rules locally**:
   ```sh
   swordfish scan --rules ./my-rules.toml --format json .
   ```
   Verify that real tokens match, decoys/docs are allowlisted, and there are no
   rule-parsing warnings on stderr.
