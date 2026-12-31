use std::io::Read;
use std::ops::Range;

use aho_corasick::AhoCorasick;

use crate::entropy::shannon;
use crate::rules::RuleSet;

pub const BINARY_SNIFF_LEN: usize = 8000;
const MAX_ARCHIVE_INFLATE: usize = 2 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHit {
    pub rule: usize,
    pub secret: Vec<u8>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobScan {
    Binary,
    Hits(Vec<RawHit>),
}

pub struct Detector {
    rules: RuleSet,
    automaton: Option<AhoCorasick>,
    keyword_rules: Vec<Vec<usize>>,
    unconditional: Vec<usize>,
}

impl Detector {
    pub fn new(rules: RuleSet) -> Self {
        let mut keywords: Vec<String> = Vec::new();
        let mut keyword_rules: Vec<Vec<usize>> = Vec::new();
        let mut unconditional = Vec::new();
        for (idx, rule) in rules.rules.iter().enumerate() {
            if rule.keywords.is_empty() {
                unconditional.push(idx);
                continue;
            }
            for kw in &rule.keywords {
                match keywords.iter().position(|k| k == kw) {
                    Some(p) => keyword_rules[p].push(idx),
                    None => {
                        keywords.push(kw.clone());
                        keyword_rules.push(vec![idx]);
                    }
                }
            }
        }
        let automaton = (!keywords.is_empty()).then(|| {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&keywords)
                .expect("keyword automaton from plain literals")
        });
        Detector {
            rules,
            automaton,
            keyword_rules,
            unconditional,
        }
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub fn scan(&self, data: &[u8]) -> BlobScan {
        if is_gzip(data) || is_zip(data) {
            let mut hits = Vec::new();
            self.scan_archive(data, &mut hits);
            return if hits.is_empty() {
                BlobScan::Binary
            } else {
                BlobScan::Hits(hits)
            };
        }
        if is_binary(data) {
            return BlobScan::Binary;
        }
        let mut hits = self.scan_raw(data);
        self.scan_aws_proximity(data, &mut hits);
        self.scan_k8s_base64(data, &mut hits);
        BlobScan::Hits(hits)
    }

    fn scan_archive(&self, data: &[u8], hits: &mut Vec<RawHit>) {
        if is_gzip(data) {
            let mut decoder = flate2::read::GzDecoder::new(data).take(MAX_ARCHIVE_INFLATE as u64);
            let mut buf = Vec::new();
            if decoder.read_to_end(&mut buf).is_err() || buf.is_empty() {
                return;
            }
            if is_tar(&buf) {
                self.scan_tar(&buf, hits);
            } else if !is_binary(&buf) {
                self.scan_text_into(&buf, hits);
            }
        } else if is_zip(data) {
            self.scan_zip(data, hits);
        }
    }

    fn scan_text_into(&self, data: &[u8], out: &mut Vec<RawHit>) {
        let mut sub = self.scan_raw(data);
        self.scan_aws_proximity(data, &mut sub);
        self.scan_k8s_base64(data, &mut sub);
        for h in sub {
            if !out.iter().any(|existing| existing.secret == h.secret) {
                out.push(h);
            }
        }
    }

    fn scan_tar(&self, data: &[u8], hits: &mut Vec<RawHit>) {
        let mut pos = 0usize;
        let mut entries = 0usize;
        while pos + 512 <= data.len() && entries < MAX_ARCHIVE_ENTRIES {
            let header = &data[pos..pos + 512];
            if header.iter().all(|&b| b == 0) {
                break;
            }
            let size_field = &header[124..136];
            let size_str = std::str::from_utf8(size_field)
                .unwrap_or("")
                .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
            let Ok(size) = usize::from_str_radix(size_str, 8) else {
                break;
            };
            let typeflag = header[156];
            pos += 512;
            if pos + size > data.len() {
                break;
            }
            if (typeflag == 0 || typeflag == b'0') && size > 0 {
                let payload = &data[pos..pos + size];
                if !is_binary(payload) {
                    self.scan_text_into(payload, hits);
                }
            }
            let padded = (size + 511) & !511;
            pos = pos.saturating_add(padded);
            entries += 1;
        }
    }

    fn scan_zip(&self, data: &[u8], hits: &mut Vec<RawHit>) {
        let mut pos = 0usize;
        let mut entries = 0usize;
        let mut total_inflated = 0usize;
        while pos + 30 <= data.len()
            && entries < MAX_ARCHIVE_ENTRIES
            && total_inflated < MAX_ARCHIVE_INFLATE
        {
            if &data[pos..pos + 4] != b"PK\x03\x04" {
                break;
            }
            let flags = u16::from_le_bytes([data[pos + 6], data[pos + 7]]);
            let method = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
            let comp_size = u32::from_le_bytes([
                data[pos + 18],
                data[pos + 19],
                data[pos + 20],
                data[pos + 21],
            ]) as usize;
            let name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
            let extra_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
            let data_start = pos + 30 + name_len + extra_len;
            if data_start > data.len() {
                break;
            }
            // Bit 3 indicates data descriptor (comp_size may be 0 in local header); stop safely.
            if (flags & 0x08) != 0 && comp_size == 0 {
                break;
            }
            let data_end = data_start.saturating_add(comp_size);
            if data_end > data.len() {
                break;
            }
            let raw = &data[data_start..data_end];
            let budget = MAX_ARCHIVE_INFLATE.saturating_sub(total_inflated);
            match method {
                0 => {
                    let take = raw.len().min(budget);
                    total_inflated += take;
                    let slice = &raw[..take];
                    if !slice.is_empty() && !is_binary(slice) {
                        self.scan_text_into(slice, hits);
                    }
                }
                8 => {
                    let mut dec = flate2::read::DeflateDecoder::new(raw).take(budget as u64);
                    let mut buf = Vec::new();
                    if dec.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                        total_inflated += buf.len();
                        if !is_binary(&buf) {
                            self.scan_text_into(&buf, hits);
                        }
                    }
                }
                _ => {}
            }
            pos = data_end;
            entries += 1;
        }
    }

    fn scan_raw(&self, data: &[u8]) -> Vec<RawHit> {
        let n_rules = self.rules.rules.len();
        let mut candidate = vec![false; n_rules];
        for &idx in &self.unconditional {
            candidate[idx] = true;
        }
        if let Some(ac) = &self.automaton {
            let keyword_rule_count = n_rules - self.unconditional.len();
            let mut marked = 0;
            for m in ac.find_overlapping_iter(data) {
                for &idx in &self.keyword_rules[m.pattern().as_usize()] {
                    if !candidate[idx] {
                        candidate[idx] = true;
                        marked += 1;
                    }
                }
                if marked == keyword_rule_count {
                    break;
                }
            }
        }

        let mut hits = Vec::new();
        let mut taken: Vec<Range<usize>> = Vec::new();
        for (idx, rule) in self.rules.rules.iter().enumerate() {
            if !candidate[idx] {
                continue;
            }
            for caps in rule.regex.captures_iter(data) {
                let whole = caps.get(0).expect("group 0 always matches");
                let secret = match rule.secret_group {
                    Some(g) => caps.get(g),
                    None => caps.get(1).or(Some(whole)),
                };
                let Some(secret) = secret else { continue };
                if secret.is_empty() {
                    continue;
                }
                let span = secret.range();
                if taken
                    .iter()
                    .any(|t| t.start < span.end && span.start < t.end)
                {
                    continue;
                }
                let value = secret.as_bytes();
                if let Some(min) = rule.entropy {
                    if shannon(value) <= min {
                        continue;
                    }
                }
                let whole_bytes = whole.as_bytes();
                let pre_allowlisted = rule
                    .allowlists
                    .iter()
                    .chain(&self.rules.global)
                    .filter(|a| a.regex_target != crate::rules::RegexTarget::Line)
                    .any(|a| a.allows_content(value, whole_bytes, b""));
                if pre_allowlisted {
                    continue;
                }
                let line = line_around(data, whole.start(), whole.end());
                if is_inline_ignored(line) {
                    continue;
                }
                let line_allowlisted = rule
                    .allowlists
                    .iter()
                    .chain(&self.rules.global)
                    .filter(|a| a.regex_target == crate::rules::RegexTarget::Line)
                    .any(|a| a.allows_content(value, whole_bytes, line));
                if line_allowlisted {
                    continue;
                }
                hits.push(RawHit {
                    rule: idx,
                    secret: value.to_vec(),
                    line: line_number(data, span.start),
                });
                taken.push(span);
            }
        }
        hits
    }

    /// Pair an already-detected AWS access key ID with a high-entropy 40-char AWS secret
    /// key appearing within ±10 lines, even without an explicit `aws_secret_access_key` label.
    fn scan_aws_proximity(&self, data: &[u8], hits: &mut Vec<RawHit>) {
        let Some(akid_rule) = self
            .rules
            .rules
            .iter()
            .position(|r| r.id == "aws-access-key-id")
        else {
            return;
        };
        let Some(secret_rule) = self
            .rules
            .rules
            .iter()
            .position(|r| r.id == "aws-secret-access-key")
        else {
            return;
        };
        let akid_lines: Vec<u32> = hits
            .iter()
            .filter(|h| h.rule == akid_rule)
            .map(|h| h.line)
            .collect();
        if akid_lines.is_empty() {
            return;
        }
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        for (i, line) in text.lines().enumerate() {
            let ln = (i + 1) as u32;
            if !akid_lines.iter().any(|&a| a.abs_diff(ln) <= 10) {
                continue;
            }
            if is_inline_ignored(line.as_bytes()) {
                continue;
            }
            for token in line
                .split(|c: char| !matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '/' | '+' | '='))
            {
                if token.len() != 40 {
                    continue;
                }
                let bytes = token.as_bytes();
                if shannon(bytes) <= 4.2 {
                    continue;
                }
                let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
                let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
                let has_digit = bytes.iter().any(u8::is_ascii_digit);
                if !(has_upper && has_lower && has_digit) {
                    continue;
                }
                if hits.iter().any(|h| h.secret == bytes) {
                    continue;
                }
                let allowlisted = self.rules.rules[secret_rule]
                    .allowlists
                    .iter()
                    .chain(&self.rules.global)
                    .any(|a| a.allows_content(bytes, bytes, line.as_bytes()));
                if !allowlisted {
                    hits.push(RawHit {
                        rule: secret_rule,
                        secret: bytes.to_vec(),
                        line: ln,
                    });
                }
            }
        }
    }

    /// Decode base64-encoded values inside Kubernetes `kind: Secret` YAML/JSON `data:` blocks
    /// and scan the decoded plaintext through the full detector pipeline.
    fn scan_k8s_base64(&self, data: &[u8], hits: &mut Vec<RawHit>) {
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        if !(text.contains("Secret") && text.contains("kind") && text.contains("data")) {
            return;
        }
        let is_k8s_secret = text.lines().any(|l| {
            let t = l.trim();
            t == "kind: Secret"
                || t == "kind: \"Secret\""
                || t == "kind: 'Secret'"
                || t.starts_with("\"kind\": \"Secret\"")
                || t.starts_with("\"kind\":\"Secret\"")
        });
        if !is_k8s_secret {
            return;
        }

        let mut in_data = false;
        let mut data_indent: usize = 0;
        for (i, line) in text.lines().enumerate() {
            let ln = (i + 1) as u32;
            let trimmed = line.trim();
            let indent = line.len() - line.trim_start().len();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed == "data:" || trimmed.starts_with("\"data\":") {
                in_data = true;
                data_indent = indent;
                continue;
            }
            if in_data {
                if trimmed == "}" || (indent <= data_indent && !trimmed.starts_with('"')) {
                    in_data = false;
                    continue;
                }
                if is_inline_ignored(line.as_bytes()) {
                    continue;
                }
                let Some((k, v)) = trimmed.split_once(':') else {
                    continue;
                };
                let key = k.trim().trim_matches(|c| c == '"' || c == '\'');
                let val = v
                    .trim()
                    .trim_end_matches(',')
                    .trim_matches(|c| c == '"' || c == '\'');
                if val.len() < 12 || val.len() > 8192 {
                    continue;
                }
                let Some(decoded) = decode_base64(val.as_bytes()) else {
                    continue;
                };
                if is_binary(&decoded) {
                    continue;
                }
                let Ok(decoded_str) = std::str::from_utf8(&decoded) else {
                    continue;
                };
                let synthetic = format!("{key}={decoded_str}\n");
                for mut h in self.scan_raw(synthetic.as_bytes()) {
                    h.line = ln;
                    if !hits.iter().any(|existing| existing.secret == h.secret) {
                        hits.push(h);
                    }
                }
            }
        }
    }
}

fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for &b in input {
        match b {
            b'A'..=b'Z' => vals.push(b - b'A'),
            b'a'..=b'z' => vals.push(b - b'a' + 26),
            b'0'..=b'9' => vals.push(b - b'0' + 52),
            b'+' | b'-' => vals.push(62),
            b'/' | b'_' => vals.push(63),
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        }
    }
    if vals.len() < 2 || vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let a = chunk[0] as u32;
        let b = chunk[1] as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk.len() > 2 {
            let c = chunk[2] as u32;
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if chunk.len() > 3 {
                let d = chunk[3] as u32;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    Some(out)
}

pub fn is_binary(data: &[u8]) -> bool {
    data[..data.len().min(BINARY_SNIFF_LEN)].contains(&0)
}

fn is_inline_ignored(line: &[u8]) -> bool {
    // Fast ASCII case-insensitive substring check for `swordfish:ignore` or `gitleaks:allow`
    contains_ignore_ascii_case(line, b"swordfish:ignore")
        || contains_ignore_ascii_case(line, b"gitleaks:allow")
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == b"PK\x03\x04"
}

fn is_tar(data: &[u8]) -> bool {
    data.len() >= 265 && &data[257..262] == b"ustar"
}

fn line_number(data: &[u8], offset: usize) -> u32 {
    let newlines = data[..offset].iter().filter(|&&b| b == b'\n').count();
    u32::try_from(newlines + 1).unwrap_or(u32::MAX)
}

const MAX_LINE_CONTEXT: usize = 512;

fn line_around(data: &[u8], start: usize, end: usize) -> &[u8] {
    let win_start = start.saturating_sub(MAX_LINE_CONTEXT);
    let win_end = end.saturating_add(MAX_LINE_CONTEXT).min(data.len());
    let line_start = data[win_start..start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(win_start, |p| win_start + p + 1);
    let line_end = data[end..win_end]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(win_end, |p| end + p);
    &data[line_start..line_end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aws_key() -> String {
        format!("{}{}", "AKIA", "Z7Q3VXN2LMP4RT6Y")
    }

    fn hits(d: &Detector, text: &str) -> Vec<(String, String, u32)> {
        match d.scan(text.as_bytes()) {
            BlobScan::Hits(h) => h
                .into_iter()
                .map(|h| {
                    (
                        d.rules().rules[h.rule].id.clone(),
                        String::from_utf8(h.secret).unwrap(),
                        h.line,
                    )
                })
                .collect(),
            BlobScan::Binary => panic!("unexpected binary"),
        }
    }

    #[test]
    fn finds_builtin_secrets_with_line_numbers() {
        let d = Detector::new(RuleSet::builtin());
        let gh = format!("{}{}", "ghp_", "Xk9mP2qR7sT4vW8yZ1bC3dF6gH0jK5nL2pQ4");
        let stripe = format!("{}{}", "sk_live_", "4eC39HqLyjWDarjtT1zdp7dc");
        let google = format!("{}{}", "AIza", "SyD3x8Qk2Lm9Np4Rs7Tv1Wx6Yz0Ab5Cd8Ef");
        let text = format!(
            "# config\nAWS_ACCESS_KEY_ID={}\ntoken: {gh}\nstripe = \"{stripe}\"\nmaps={google}\n",
            aws_key()
        );
        let found = hits(&d, &text);
        assert!(
            found.contains(&("aws-access-key-id".into(), aws_key(), 2)),
            "{found:?}"
        );
        assert!(found.contains(&("github-token".into(), gh, 3)), "{found:?}");
        assert!(
            found.contains(&("stripe-secret-key".into(), stripe, 4)),
            "{found:?}"
        );
        assert!(
            found.contains(&("google-api-key".into(), google, 5)),
            "{found:?}"
        );
        assert_eq!(
            found.len(),
            4,
            "generic rule must not double-report: {found:?}"
        );
    }

    #[test]
    fn private_key_block_is_one_secret() {
        let d = Detector::new(RuleSet::builtin());
        let body = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\naNY8nMnFTnJCZPnzrGT3JOMZTqLlhEAcSv9zHgIYOgdvbTn4bOTTHnSBmTyqh8Y\n";
        let text = format!(
            "x\n-----BEGIN RSA {k}-----\n{body}-----END RSA {k}-----\n",
            k = "PRIVATE KEY"
        );
        let found = hits(&d, &text);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, "private-key");
        assert_eq!(found[0].2, 2);
    }

    #[test]
    fn keyword_prefilter_is_case_insensitive_and_required() {
        let rules = RuleSet::from_toml_str(
            "[[rules]]\nid = \"t\"\nregex = '''(?i)(zz_[a-z0-9]{6})'''\nkeywords = [\"ZZ_\"]",
            "t",
        )
        .unwrap();
        let d = Detector::new(rules);
        assert_eq!(hits(&d, "a zz_abc123 b").len(), 1);
        assert_eq!(hits(&d, "a ZZ_ABC123 b").len(), 1);
        assert!(hits(&d, "nothing here").is_empty());
    }

    #[test]
    fn entropy_threshold_rejects_low_randomness() {
        let d = Detector::new(RuleSet::builtin());
        assert!(hits(&d, "password = \"aaaaaaaaaaaaaaaa\"\n").is_empty());
        let found = hits(&d, "db_password = \"q8Zr4Lp2Vx9Nm3Kt\"\n");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, "generic-password");
        assert_eq!(found[0].1, "q8Zr4Lp2Vx9Nm3Kt");
        let found_api = hits(&d, "service_api_key = \"q8Zr4Lp2Vx9Nm3Kt\"\n");
        assert_eq!(found_api.len(), 1, "{found_api:?}");
        assert_eq!(found_api[0].0, "generic-api-key");
    }

    #[test]
    fn allowlisted_values_are_ignored() {
        let d = Detector::new(RuleSet::builtin());
        assert!(hits(&d, &format!("key={}{}\n", "AKIAIOSFODNN7", "EXAMPLE")).is_empty());
        assert!(hits(&d, "api_key = \"your_api_key_goes_here_123\"\n").is_empty());
        assert!(hits(&d, "token = process.env.SECRET_TOKEN_42\n").is_empty());
    }

    #[test]
    fn generic_rule_ignores_identifiers_and_paths() {
        let d = Detector::new(RuleSet::builtin());
        for line in [
            "key = LIBSSH2_KNOWNHOST_KEY_ECDSA_521\n",
            "key: CARGO_TARGET_X86_64_UNKNOWN_LINUX_musl_LINKER\n",
            "auth = workspace.lints.rust.rust-2018-idioms.unused\n",
            "credential = cargo-credential-1password\n",
            "key_path = /home/username/.ssh/id_rsa\n",
            "api_doc = docs/BINDINGS.md\n",
        ] {
            assert!(hits(&d, line).is_empty(), "false positive on {line:?}");
        }
        let paseto = format!("token = k3.secret.{}\n", "fNYVuMvBgOlljt9TDohnaYLblghqaHoQ");
        assert_eq!(hits(&d, &paseto).len(), 1);
    }

    #[test]
    fn binary_blobs_are_skipped() {
        let d = Detector::new(RuleSet::builtin());
        let mut data = b"\x89PNG\r\n\x1a\n\0\0".to_vec();
        data.extend_from_slice(aws_key().as_bytes());
        assert_eq!(d.scan(&data), BlobScan::Binary);
        assert!(is_binary(b"a\0b"));
        assert!(!is_binary(b"plain text"));
    }

    #[test]
    fn keywordless_rules_always_run() {
        let rules = RuleSet::from_toml_str(
            "[[rules]]\nid = \"n\"\nregex = '''\\b(n0kw[0-9]{4})\\b'''",
            "t",
        )
        .unwrap();
        let d = Detector::new(rules);
        assert_eq!(
            hits(&d, "x n0kw1234 y"),
            vec![("n".into(), "n0kw1234".into(), 1)]
        );
    }

    #[test]
    fn finds_expanded_provider_rules_without_false_positives() {
        let d = Detector::new(RuleSet::builtin());
        let cases = vec![
            (
                "openai-api-key",
                format!(
                    "sk-proj-{}T3BlbkFJ{}",
                    "Ab12Cd34Ef56Gh78Ij90Kl12", "Mn34Op56Qr78St90Uv12Wx34"
                ),
            ),
            (
                "anthropic-api-key",
                format!(
                    "sk-ant-api03-{}{}{}AA",
                    "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56",
                    "Qr78St90Uv12Wx34Yz56Ab78Cd90Ef12",
                    "Gh34Ij56Kl78Mn90Op12Qr34St56U"
                ),
            ),
            ("gitlab-pat", format!("glpat-{}", "Ab12Cd34Ef56Gh78Ij90")),
            (
                "sendgrid-api-key",
                format!(
                    "SG.{}.{}",
                    "Ab12Cd34Ef56Gh78Ij90Kl", "Mn34Op56Qr78St90Uv12Wx34Yz56Ab78Cd90Ef12Gh3"
                ),
            ),
            (
                "twilio-api-key",
                format!("SK{}", "a1b2c3d4e5f60718293a4b5c6d7e8f90"),
            ),
            (
                "npm-token",
                format!("npm_{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"),
            ),
            (
                "pypi-token",
                format!(
                    "pypi-AgEIcHlwaS5vcmc{}{}",
                    "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56", "Qr78St90Uv12Wx34Yz56Ab78Cd90"
                ),
            ),
            (
                "shopify-token",
                format!("shpat_{}", "a1b2c3d4e5f60718293a4b5c6d7e8f90"),
            ),
            (
                "digitalocean-token",
                format!(
                    "dop_v1_{}{}",
                    "a1b2c3d4e5f60718293a4b5c6d7e8f90", "09f8e7d6c5b4a39281706f5e4d3c2b1a"
                ),
            ),
            (
                "databricks-token",
                format!("dapi{}", "a1b2c3d4e5f60718293a4b5c6d7e8f90"),
            ),
            (
                "huggingface-token",
                format!("hf_{}", "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh"),
            ),
            (
                "linear-api-key",
                format!(
                    "lin_api_{}{}",
                    "Ab12Cd34Ef56Gh78Ij90", "Kl12Mn34Op56Qr78St90"
                ),
            ),
            (
                "supabase-secret-key",
                format!("sb_secret_{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34"),
            ),
            (
                "postman-api-key",
                format!(
                    "PMAK-{}-{}",
                    "a1b2c3d4e5f60718293a4b5c", "09f8e7d6c5b4a39281706f5e4d3c2b1a09"
                ),
            ),
            (
                "hashicorp-vault-token",
                format!("hvs.{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34"),
            ),
            (
                "discord-webhook-url",
                format!(
                    "https://discord.com/api/webhooks/123456789012345678/{}{}",
                    "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56", "Qr78St90Uv12Wx34Yz56Ab78Cd90Ef12"
                ),
            ),
            (
                "age-secret-key",
                format!(
                    "AGE-SECRET-KEY-1{}{}",
                    "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", "QPZRY9X8GF2TVDW0S3JN54KHCE"
                ),
            ),
            (
                "crates-io-token",
                format!("cio{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"),
            ),
            (
                "database-url-password",
                "postgres://app:q8Zr4Lp2Vx9Nm3Kt@db.internal:5432/app".to_string(),
            ),
        ];

        for (expected_rule, sample) in cases {
            let found = hits(&d, &format!("val = \"{sample}\"\n"));
            assert!(
                found.iter().any(|(r, _, _)| r == expected_rule),
                "expected {expected_rule} on {sample}, got {found:?}"
            );
        }

        // Negative decoys for database URLs, secret-manager paths, and keyword-arg calls
        assert!(hits(&d, "DATABASE_URL=postgres://localhost/app\n").is_empty());
        assert!(hits(
            &d,
            "DATABASE_URL=postgres://user:changeme123@db.internal/app\n"
        )
        .is_empty());
        assert!(hits(&d, "secret_name = \"prod/db/credentials\"\n").is_empty());
        assert!(hits(&d, "return Client(token=DIGITALOCEAN_TOKEN)\n").is_empty());
        assert!(hits(&d, "let key = try!(load_key());\n").is_empty());
        assert!(hits(&d, "let key = (pkg.package_id(), target);\n").is_empty());

        // XML / .NET appSettings secret detection
        let xml = r#"<add key="clientSecret" value="q8Zr4Lp2Vx9Nm3Kt7Yw1" />"#;
        let xml_hits = hits(&d, xml);
        assert!(
            xml_hits.iter().any(|(r, _, _)| r == "xml-config-secret"),
            "expected xml-config-secret, got {xml_hits:?}"
        );
    }

    #[test]
    fn decodes_kubernetes_secret_base64_and_pairs_aws_proximity() {
        let d = Detector::new(RuleSet::builtin());
        let b64_gh = format!(
            "{}{}",
            "Z2hwX1hrOW1QMnFSN3NUNHZXOHla", "MWJDM2RGNmdIMGpLNW5MMnBRNA=="
        );
        let k8s = format!(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-creds\ntype: Opaque\ndata:\n  GITHUB_TOKEN: {b64_gh}\n"
        );
        let found = hits(&d, &k8s);
        assert!(
            found
                .iter()
                .any(|(r, _, ln)| r == "github-token" && *ln == 7),
            "expected decoded K8s github-token on line 7, got {found:?}"
        );

        let fake_secret = format!("{}{}", "9aB3cD5eF7gH9iJ1kL3m", "N5oP7qR9sT1uV3wX5yZ7");
        let pair = format!(
            "id: {}\nregion: us-east-1\nval: \"{fake_secret}\"\n",
            aws_key()
        );
        let found = hits(&d, &pair);
        assert!(
            found
                .iter()
                .any(|(r, _, ln)| r == "aws-secret-access-key" && *ln == 3),
            "expected paired aws-secret-access-key on line 3, got {found:?}"
        );
    }

    #[test]
    fn scans_gzip_targz_and_zip_archives_safely() {
        use std::io::Write;
        let d = Detector::new(RuleSet::builtin());
        let payload = format!("AWS_ACCESS_KEY_ID={}\n", aws_key());

        // 1. Plain .gz file
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(payload.as_bytes()).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let BlobScan::Hits(gz_hits) = d.scan(&gz_bytes) else {
            panic!("expected hits in .gz");
        };
        assert_eq!(d.rules().rules[gz_hits[0].rule].id, "aws-access-key-id");

        // 2. .tar.gz archive
        let mut tar = vec![0u8; 512];
        tar[..4].copy_from_slice(b".env");
        let size_octal = format!("{:011o}\0", payload.len());
        tar[124..136].copy_from_slice(size_octal.as_bytes());
        tar[156] = b'0';
        tar[257..262].copy_from_slice(b"ustar");
        tar.extend_from_slice(payload.as_bytes());
        let pad = (512 - (payload.len() % 512)) % 512;
        tar.extend(std::iter::repeat_n(0u8, pad + 1024));
        let mut tgz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        tgz.write_all(&tar).unwrap();
        let tgz_bytes = tgz.finish().unwrap();
        let BlobScan::Hits(tgz_hits) = d.scan(&tgz_bytes) else {
            panic!("expected hits in .tar.gz");
        };
        assert_eq!(d.rules().rules[tgz_hits[0].rule].id, "aws-access-key-id");

        // 3. .zip archive (Store method 0)
        let name = b"creds.env";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        zip.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // comp size
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // uncomp size
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes()); // name len
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        zip.extend_from_slice(name);
        zip.extend_from_slice(payload.as_bytes());
        let BlobScan::Hits(zip_hits) = d.scan(&zip) else {
            panic!("expected hits in .zip");
        };
        assert_eq!(d.rules().rules[zip_hits[0].rule].id, "aws-access-key-id");
    }
}
