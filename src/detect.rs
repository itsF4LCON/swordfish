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
        self.scan_jwk_private_keys(data, &mut hits);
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
        self.scan_jwk_private_keys(data, &mut sub);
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
            let mut pos = 0usize;
            while pos <= data.len() {
                let Some(caps) = rule.regex.captures_at(data, pos) else {
                    break;
                };
                let whole = caps.get(0).expect("group 0 always matches");
                let next_pos = if whole.end() > whole.start() {
                    whole.end()
                } else {
                    whole.end() + 1
                };
                if rule.id == "private-key" {
                    // If an unclosed `-----BEGIN` marker caused the lazy regex to swallow a
                    // subsequent real `-----BEGIN ... -----END` block, restart right at that
                    // interior `-----BEGIN` instead of skipping past `-----END`.
                    let mbytes = whole.as_bytes();
                    if let Some(rel) = mbytes
                        .get(10..)
                        .and_then(|rest| rest.windows(10).position(|w| w == b"-----BEGIN"))
                    {
                        pos = whole.start() + 10 + rel;
                        continue;
                    }
                }
                pos = next_pos;

                let secret = match rule.secret_group {
                    Some(g) => caps.get(g),
                    None => (1..caps.len()).find_map(|g| caps.get(g)).or(Some(whole)),
                };
                let Some(secret) = secret else { continue };
                if secret.is_empty() {
                    continue;
                }
                let mut span = secret.range();
                let whole_bytes = whole.as_bytes();
                let val_offset = span.start.saturating_sub(whole.start());
                let is_quoted = val_offset > 0
                    && matches!(
                        whole_bytes.get(val_offset - 1).copied(),
                        Some(b'\'' | b'"' | b'`')
                    );
                if !is_quoted && matches!(rule.id.as_str(), "generic-api-key" | "generic-password")
                {
                    let raw_val = &data[span.clone()];
                    // In URL query/tag strings (`?key=val&...`, `&key=val&...`, `"key1=val1&key2=val2"`),
                    // `&` terminates the unquoted parameter value when either the match began with `?`/`&`
                    // or `&` is followed by another `param=` key-value pair.
                    if let Some(amp) = raw_val.iter().position(|&b| b == b'&') {
                        let starts_query = matches!(whole_bytes.first(), Some(b'?' | b'&'));
                        let next_is_kv = raw_val.get(amp + 1..).is_some_and(|rest| {
                            let eq_pos = rest.iter().position(|&b| {
                                !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                            });
                            eq_pos.is_some_and(|p| p > 0 && rest.get(p) == Some(&b'='))
                        });
                        if starts_query || next_is_kv {
                            span.end = span.start + amp;
                        }
                    }
                    // In chained calls (`with(token: var).method(...)`), `).` terminates the
                    // unquoted argument rather than extending across the closing parenthesis.
                    let cur_val = &data[span.clone()];
                    if let Some(close) = cur_val.windows(2).position(|w| w == b").") {
                        span.end = span.start + close;
                    }
                    let min_len = if rule.id == "generic-api-key" { 10 } else { 6 };
                    if span.len() < min_len {
                        continue;
                    }
                }
                if taken
                    .iter()
                    .any(|t| t.start < span.end && span.start < t.end)
                {
                    continue;
                }
                let value = &data[span.clone()];
                if let Some(min) = rule.entropy {
                    if shannon(value) <= min {
                        continue;
                    }
                }
                match rule.id.as_str() {
                    "private-key" if !is_valid_pem_private_key(value) => continue,
                    "http-basic-auth" if !is_valid_http_basic_auth(value) => continue,
                    "nats-nkey-seed" if !is_valid_nats_nkey_seed(value) => continue,
                    "grafana-legacy-api-key" if !is_valid_grafana_legacy_api_key(value) => continue,
                    "paseto-secret-key" if has_long_byte_run(value, 20) => continue,
                    "generic-api-key" | "generic-password" | "cli-flag-token"
                        if is_generic_false_positive(value, whole_bytes, val_offset) =>
                    {
                        continue;
                    }
                    "sql-cli-password"
                        if is_sql_cli_false_positive(value, whole_bytes, val_offset) =>
                    {
                        continue;
                    }
                    _ => {}
                }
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

    /// Detect JSON Web Key (JWK) private keys in JSON, JS/TS, Python, or Ruby object literals
    /// declaring `kty` (`RSA`, `EC`, `OKP`, `oct`) alongside a high-entropy private parameter
    /// (`d` or `k`). Public JWKs (only `n`/`e` or `x`/`y`) are ignored.
    fn scan_jwk_private_keys(&self, data: &[u8], hits: &mut Vec<RawHit>) {
        let Some(jwk_rule) = self
            .rules
            .rules
            .iter()
            .position(|r| r.id == "jwk-private-key")
        else {
            return;
        };
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        if !text.contains("kty") {
            return;
        }
        let bytes = text.as_bytes();
        let mut stack: Vec<usize> = Vec::new();
        let mut in_str = false;
        let mut escaped = false;
        for (i, &b) in bytes.iter().enumerate() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' || b == b'\n' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' => stack.push(i),
                b'}' => {
                    let Some(start) = stack.pop() else { continue };
                    let obj = &text[start..=i];
                    if obj.len() > 32_768 || !obj.contains("kty") {
                        continue;
                    }
                    let fields = parse_top_level_object_strings(obj, start);
                    let kty = fields
                        .iter()
                        .find(|(k, _, _)| *k == "kty")
                        .map(|(_, v, _)| *v);
                    let target_key = match kty {
                        Some("RSA" | "EC" | "OKP") => "d",
                        Some("oct") => "k",
                        _ => continue,
                    };
                    for &(k, val, val_offset) in &fields {
                        if k != target_key {
                            continue;
                        }
                        if val.len() < 24
                            || val.len() > 4096
                            || !val.bytes().all(|c| {
                                c.is_ascii_alphanumeric()
                                    || matches!(c, b'-' | b'_' | b'+' | b'/' | b'=')
                            })
                        {
                            continue;
                        }
                        let val_bytes = val.as_bytes();
                        if shannon(val_bytes) <= 3.5 {
                            continue;
                        }
                        let line_slice = line_around(data, val_offset, val_offset + val.len());
                        if is_inline_ignored(line_slice) {
                            continue;
                        }
                        if hits.iter().any(|h| h.secret == val_bytes) {
                            continue;
                        }
                        let allowlisted = self.rules.rules[jwk_rule]
                            .allowlists
                            .iter()
                            .chain(&self.rules.global)
                            .any(|a| a.allows_content(val_bytes, line_slice, line_slice));
                        if !allowlisted {
                            hits.push(RawHit {
                                rule: jwk_rule,
                                secret: val_bytes.to_vec(),
                                line: line_number(data, val_offset),
                            });
                        }
                    }
                }
                _ => {}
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

/// Validate a PEM private key match:
/// - rejects documentation ellipses (`...`)
/// - rejects matches bridging across multiple `-----BEGIN` / `-----END` headers
/// - requires at least 64 Base64 body characters outside PEM metadata header lines,
///   with at least one contiguous Base64 chunk of >= 16 characters and Shannon entropy > 3.5
///   (rejecting English prose placeholders and repeated dummy characters).
fn is_valid_pem_private_key(pem: &[u8]) -> bool {
    if pem.windows(3).any(|w| w == b"...") {
        return false;
    }
    let Some(header_end_rel) = pem.get(5..).and_then(|rest| {
        rest.windows(5)
            .position(|w| w == b"-----")
            .map(|p| 5 + p + 5)
    }) else {
        return false;
    };
    let Some(footer_start) = pem.windows(8).rposition(|w| w == b"-----END") else {
        return false;
    };
    if footer_start <= header_end_rel {
        return false;
    }
    let body = &pem[header_end_rel..footer_start];
    if body.windows(10).any(|w| w == b"-----BEGIN") || body.windows(8).any(|w| w == b"-----END") {
        return false;
    }
    let Ok(body_str) = std::str::from_utf8(body) else {
        return false;
    };
    let mut b64_buf: Vec<u8> = Vec::with_capacity(256);
    let mut max_run = 0usize;
    for raw_line in body_str.split('\n') {
        // Handle JSON-escaped `\r\n` and `\n` embedded PEM blocks as well as real newlines
        for sub in raw_line.split("\\n") {
            let sub = sub.strip_suffix("\\r").unwrap_or(sub);
            let trimmed = sub.trim();
            if trimmed.starts_with("Proc-Type:")
                || trimmed.starts_with("DEK-Info:")
                || trimmed.starts_with("Version:")
                || trimmed.starts_with("Comment:")
                || trimmed.starts_with("Hash:")
                || trimmed.starts_with("Charset:")
            {
                continue;
            }
            // Split on whitespace / quotes / string concatenation delimiters to measure
            // contiguous Base64 runs (rejects prose like "Paste your private key here...").
            for tok in trimmed.split(|c: char| {
                c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | '\\')
            }) {
                let tok = tok.trim_matches('+');
                if tok.len() >= 12
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                {
                    max_run = max_run.max(tok.len());
                    if b64_buf.len() < 512 {
                        let take = (512 - b64_buf.len()).min(tok.len());
                        b64_buf.extend_from_slice(&tok.as_bytes()[..take]);
                    }
                }
            }
        }
    }
    b64_buf.len() >= 64 && max_run >= 16 && shannon(&b64_buf) > 3.5
}

/// Validate a Base64-encoded HTTP Basic Auth credential (`Basic <base64>`):
/// must decode to printable ASCII `user:pass` with non-empty user and non-placeholder password.
fn is_valid_http_basic_auth(token: &[u8]) -> bool {
    if token.len() < 8 || token.len() > 512 {
        return false;
    }
    let Some(decoded) = decode_base64(token) else {
        return false;
    };
    if decoded.len() < 5 || decoded.len() > 512 {
        return false;
    }
    if !decoded.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return false;
    }
    let Ok(s) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((user, pass)) = s.split_once(':') else {
        return false;
    };
    if user.is_empty()
        || user.len() > 128
        || user.bytes().any(|b| b.is_ascii_whitespace())
        || pass.len() < 3
    {
        return false;
    }
    let low_pass = pass.to_ascii_lowercase();
    for bad in [
        "${",
        "{{",
        "<",
        ">",
        "example",
        "changeme",
        "placeholder",
        "your_",
        "redacted",
        "xxxx",
        "dummy",
    ] {
        if low_pass.contains(bad) {
            return false;
        }
    }
    true
}

/// Validate a 58-char Base32 NATS NKey seed (`S[AOUCNX]...`) using its embedded CRC16-XMODEM checksum.
fn is_valid_nats_nkey_seed(token: &[u8]) -> bool {
    if token.len() != 58 {
        return false;
    }
    let mut raw = Vec::with_capacity(36);
    let mut buf: u64 = 0;
    let mut bits: u32 = 0;
    for &b in token {
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u64,
            b'2'..=b'7' => (b - b'2' + 26) as u64,
            _ => return false,
        };
        buf = (buf << 5) | v;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            raw.push(((buf >> bits) & 0xff) as u8);
        }
    }
    // 58 * 5 = 290 bits = 36 bytes + 2 trailing zero bits
    if raw.len() != 36 || (buf & ((1u64 << bits) - 1)) != 0 {
        return false;
    }
    let payload = &raw[..34];
    let expected = u16::from_le_bytes([raw[34], raw[35]]);
    let mut crc: u16 = 0;
    for &b in payload {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc == expected
}

/// Validate a Grafana legacy API key (`eyJrIjoi...`): must decode to JSON containing `"k":"..."`
/// alongside `"n":` or `"id":`.
fn is_valid_grafana_legacy_api_key(token: &[u8]) -> bool {
    let Some(decoded) = decode_base64(token) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let trimmed = s.trim();
    trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && trimmed.contains("\"k\":")
        && (trimmed.contains("\"n\":") || trimmed.contains("\"id\":"))
}

/// Returns true if `value` contains a run of at least `min_run` identical consecutive bytes
/// (e.g. all-zero cryptographic test vectors encoded as `AAAAAAAAAAAAAAAAAAAA...`).
fn has_long_byte_run(value: &[u8], min_run: usize) -> bool {
    if value.len() < min_run || min_run == 0 {
        return false;
    }
    let mut run = 1usize;
    for w in value.windows(2) {
        if w[0] == w[1] {
            run += 1;
            if run >= min_run {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

/// Returns true for sequential-byte hex test vectors (e.g. `00010203...0b` or `70717273...7b`),
/// where at least 12 consecutive hex-encoded bytes increment by +1 mod 256.
fn is_sequential_hex_vector(value: &[u8]) -> bool {
    if value.len() < 24 || (value.len() & 1) != 0 || !value.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let hex_val = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0,
        }
    };
    let mut run = 1usize;
    let mut prev: Option<u8> = None;
    let mut i = 0;
    while i + 1 < value.len() {
        let byte = (hex_val(value[i]) << 4) | hex_val(value[i + 1]);
        if let Some(p) = prev {
            if byte == p.wrapping_add(1) {
                run += 1;
                if run >= 12 {
                    return true;
                }
            } else {
                run = 1;
            }
        }
        prev = Some(byte);
        i += 2;
    }
    false
}

/// Filter common non-secret code patterns from generic assignment rules:
/// - ellipsis placeholders (`...`) and sequential-byte hex test vectors (`000102...`, `707172...`)
/// - self-referential key=value (`passwordValue = "passwordValue"`, `Authentication = _Authentication_`)
/// - unquoted member access (`*resp.Credentials.Secret`, `!!this.options.withCredentials`, `t.context.rsa2040`),
///   arithmetic identifier expressions (`keyStart+keyLen`), camelCase / PascalCase / snake_case
///   variable & type names (`password: newPassword`, `credentials = awsS3Config`), and language keywords
fn is_generic_false_positive(value: &[u8], whole: &[u8], val_offset: usize) -> bool {
    if value.windows(3).any(|w| w == b"...") || is_sequential_hex_vector(value) {
        return true;
    }
    // Extract LHS identifier from `whole[..val_offset]` before the assignment operator
    let prefix = &whole[..val_offset.min(whole.len())];
    if let Some(lhs) = extract_lhs_ident(prefix) {
        let lhs_trim = trim_underscores(lhs);
        let val_trim = trim_underscores(value);
        if !lhs_trim.is_empty() && lhs_trim.eq_ignore_ascii_case(val_trim) {
            return true;
        }
    }
    let is_quoted = val_offset > 0
        && matches!(
            whole.get(val_offset - 1).copied(),
            Some(b'\'' | b'"' | b'`')
        );
    if !is_quoted {
        // Strip trailing Base64 `=` padding before checking for `==` / `!=` / `&&` / `||`
        // comparison/boolean operators so valid unquoted Base64 values (`userpwd=am9lOnNlY3JldA==`)
        // are preserved while JS/code comparisons (`"topKeyDown"===e`, `return-1!==g.indexOf(...)`)
        // are rejected.
        let mut core_end = value.len();
        while core_end > 0 && value[core_end - 1] == b'=' {
            core_end -= 1;
        }
        let core = &value[..core_end];
        if value.starts_with(b"=")
            || core
                .windows(2)
                .any(|w| matches!(w, b"==" | b"!=" | b"&&" | b"||"))
        {
            return true;
        }
        if let Ok(s) = std::str::from_utf8(value) {
            if is_unquoted_member_access(s) || is_unquoted_code_ident(s) {
                return true;
            }
            if s.contains('+') {
                let parts: Vec<&str> = s.trim_end_matches('+').split('+').collect();
                if parts.len() >= 2
                    && parts.iter().all(|p| {
                        !p.is_empty() && (is_plain_ascii_ident(p) || is_unquoted_member_access(p))
                    })
                    && parts
                        .iter()
                        .any(|p| is_unquoted_code_ident(p) || is_unquoted_member_access(p))
                {
                    return true;
                }
            }
            if matches!(
                s.to_ascii_lowercase().as_str(),
                "function"
                    | "undefined"
                    | "boolean"
                    | "string"
                    | "number"
                    | "object"
                    | "interface"
                    | "default"
                    | "nullable"
                    | "optional"
                    | "required"
                    | "readonly"
                    | "abstract"
                    | "virtual"
                    | "override"
                    | "private"
                    | "protected"
                    | "public"
                    | "static"
                    | "return"
                    | "import"
                    | "export"
                    | "whatever"
                    | "passphrase"
                    | "newpassword"
                    | "oldpassword"
                    | "rawpassword"
                    | "plainpassword"
                    | "hashedpassword"
                    | "invalidpassword"
                    | "wrongpassword"
            ) {
                return true;
            }
        }
    }
    false
}

fn is_plain_ascii_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 48
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn trim_underscores(mut b: &[u8]) -> &[u8] {
    while let Some(rest) = b.strip_prefix(b"_") {
        b = rest;
    }
    while let Some(rest) = b.strip_suffix(b"_") {
        b = rest;
    }
    b
}

/// Returns true for unquoted member-access expressions like `*resp.Credentials.SecretAccessKey`,
/// `!!this.options.withCredentials`, or `t.context.rsa2040`.
fn is_unquoted_member_access(s: &str) -> bool {
    let trimmed = s
        .strip_prefix("!!")
        .or_else(|| s.strip_prefix('!'))
        .or_else(|| s.strip_prefix('*'))
        .or_else(|| s.strip_prefix('&'))
        .unwrap_or(s);
    if !trimmed.contains('.') {
        return false;
    }
    let mut count = 0usize;
    let mut has_alpha_seg = false;
    for raw_seg in trimmed.split('.') {
        let seg = raw_seg.trim_end_matches('!');
        let b = seg.as_bytes();
        if b.is_empty() || b.len() > 48 {
            return false;
        }
        if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
            return false;
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
            return false;
        }
        if b.len() >= 2 && b.iter().all(|c| c.is_ascii_alphabetic() || *c == b'_') {
            has_alpha_seg = true;
        }
        count += 1;
    }
    count >= 2 && has_alpha_seg
}

/// Filter non-secret code identifiers and short multi-byte UTF-8 placeholders from `sql-cli-password`.
fn is_sql_cli_false_positive(value: &[u8], whole: &[u8], val_offset: usize) -> bool {
    let Ok(s) = std::str::from_utf8(value) else {
        return true;
    };
    if s.chars().count() < 4 {
        return true;
    }
    is_generic_false_positive(value, whole, val_offset)
}

fn extract_lhs_ident(prefix: &[u8]) -> Option<&[u8]> {
    // Walk backwards past spaces, quotes, assignment operators, brackets to find the identifier token
    let mut end = prefix.len();
    while end > 0
        && matches!(
            prefix[end - 1],
            b' ' | b'\t' | b'\'' | b'"' | b'`' | b'=' | b':' | b'>' | b'+' | b']'
        )
    {
        end -= 1;
    }
    let mut start = end;
    while start > 0
        && (prefix[start - 1].is_ascii_alphanumeric() || matches!(prefix[start - 1], b'_' | b'-'))
    {
        start -= 1;
    }
    (end > start).then_some(&prefix[start..end])
}

/// Returns true for unquoted `camelCase` (`newPassword`, `testLDAPPassword`, `_invalidPassword`,
/// `awsS3Config`), `PascalCase` (`CredentialView`, `EncodingAESKey`, `_Authentication_`),
/// or `snake_case` (`raw_password`, `friendly_token`, `d3_map_keys`) code identifiers.
fn is_unquoted_code_ident(s: &str) -> bool {
    let s = s.trim_matches('_');
    let bytes = s.as_bytes();
    if bytes.len() < 5 {
        return false;
    }
    // Unquoted snake_case identifier (e.g. raw_password, friendly_token, d3_map_keys)
    if bytes.contains(&b'_')
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        && s.split('_')
            .filter(|seg| !seg.is_empty())
            .any(|seg| seg.len() >= 3 && seg.bytes().all(|b| b.is_ascii_lowercase()))
    {
        return true;
    }
    if !bytes.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    // Single TitleCase word (e.g. `password: String`, `"password" => Resource`, `_Authentication_`)
    if bytes[0].is_ascii_uppercase() && bytes[1..].iter().all(u8::is_ascii_lowercase) {
        return true;
    }
    // camelCase / PascalCase with optional internal acronym or short version digits
    // (e.g. testLDAPPassword, EncodingAESKey, awsS3Config, oauth2Client)
    let mut humps = 0usize;
    let mut alpha_word_humps = 0usize;
    let mut digits_total = 0usize;
    let mut i = 0;
    if bytes[0].is_ascii_lowercase() {
        let mut lower = 0;
        while i < bytes.len() && bytes[i].is_ascii_lowercase() {
            lower += 1;
            i += 1;
        }
        let mut d = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            d += 1;
            i += 1;
        }
        if lower < 2 || d > 2 || i == bytes.len() {
            return false;
        }
        digits_total += d;
        humps += 1;
        alpha_word_humps += 1;
    }
    while i < bytes.len() {
        let mut upper = 0;
        while i < bytes.len() && bytes[i].is_ascii_uppercase() {
            upper += 1;
            i += 1;
        }
        let mut lower = 0;
        while i < bytes.len() && bytes[i].is_ascii_lowercase() {
            lower += 1;
            i += 1;
        }
        let mut d = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            d += 1;
            i += 1;
        }
        if upper == 0 || upper > 6 || d > 2 {
            return false;
        }
        // Allow short acronym+digit hump (e.g. `S3` in `awsS3Config`) only if followed by another hump
        if lower == 0 && (d == 0 || i == bytes.len()) {
            return false;
        }
        digits_total += d;
        humps += 1;
        if lower >= 2 {
            alpha_word_humps += 1;
        }
    }
    if digits_total > 0 {
        humps >= 2 && alpha_word_humps >= 2 && digits_total <= 2
    } else {
        humps >= 2 && alpha_word_humps >= 1
    }
}

/// Parse top-level `key: "value"` / `key: 'value'` string pairs inside a JSON or JS/TS/Python/Ruby
/// object literal `{ ... }`. Nested objects/arrays are skipped so each JWK object is evaluated
/// strictly within its own braces.
fn parse_top_level_object_strings(obj: &str, base_offset: usize) -> Vec<(&str, &str, usize)> {
    let bytes = obj.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'{' {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 1usize;
    let end = bytes.len() - 1;
    let mut depth = 0usize;

    while i < end {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }
        // Skip single-line `//` and `#` comments inside object literals
        if (b == b'/' && i + 1 < end && bytes[i + 1] == b'/') || b == b'#' {
            while i < end && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if depth > 0 {
            match b {
                b'"' | b'\'' => {
                    i = skip_quoted_string(bytes, i, b);
                }
                b'{' | b'[' => {
                    depth += 1;
                    i += 1;
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                }
                _ => i += 1,
            }
            continue;
        }
        let key = if b == b'"' || b == b'\'' {
            let key_start = i + 1;
            let key_next = skip_quoted_string(bytes, i, b);
            if key_next <= key_start + 1 {
                break;
            }
            i = key_next;
            &obj[key_start..key_next - 1]
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let key_start = i;
            while i < end && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-')) {
                i += 1;
            }
            &obj[key_start..i]
        } else {
            if b == b'{' || b == b'[' {
                depth += 1;
            }
            i += 1;
            continue;
        };
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            break;
        }
        if bytes[i] == b':' {
            i += 1;
        } else if bytes[i] == b'=' && i + 1 < end && bytes[i + 1] == b'>' {
            i += 2;
        } else {
            continue;
        }
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            break;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let val_start = i + 1;
            let val_next = skip_quoted_string(bytes, i, quote);
            if val_next <= val_start + 1 {
                break;
            }
            let val = &obj[val_start..val_next - 1];
            out.push((key, val, base_offset + val_start));
            i = val_next;
        } else if bytes[i] == b'{' || bytes[i] == b'[' {
            depth += 1;
            i += 1;
        } else {
            while i < end && !matches!(bytes[i], b',' | b'}' | b'\n') {
                if bytes[i] == b'{' || bytes[i] == b'[' {
                    depth += 1;
                    i += 1;
                    break;
                }
                i += 1;
            }
        }
    }
    out
}

fn skip_quoted_string(bytes: &[u8], start_quote: usize, quote: u8) -> usize {
    let mut i = start_quote + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == quote || b == b'\n' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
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

    #[test]
    fn detects_v17_http_auth_ntlm_der_jwk_sql_and_providers() {
        let d = Detector::new(RuleSet::builtin());

        // 1. Valid HTTP Basic Auth (decodes to "alice:s3cr3tPass!")
        let basic_ok = "Authorization: Basic YWxpY2U6czNjcjN0UGFzcyE=\n";
        assert!(
            hits(&d, basic_ok)
                .iter()
                .any(|(r, _, _)| r == "http-basic-auth"),
            "{:?}",
            hits(&d, basic_ok)
        );
        // Invalid Basic Auth (decodes to non-colon text or placeholder) must NOT fire
        assert!(hits(&d, "Basic dGhpcyBpcyBub3QgYSBjcmVkZW50aWFs\n").is_empty());
        assert!(hits(&d, "Basic YWxpY2U6Y2hhbmdlbWU=\n").is_empty());

        // 2. HTTP Bearer Auth
        let bearer_ok =
            "headers = {\"Authorization\": \"Bearer eW91J3JlIG5vdCBzdXBwb3NlZCB0byBkZWNvZGU=\"}\n";
        assert!(
            hits(&d, bearer_ok)
                .iter()
                .any(|(r, _, _)| r == "http-bearer-auth"),
            "{:?}",
            hits(&d, bearer_ok)
        );
        assert!(hits(&d, "Authorization: Bearer ${API_TOKEN}\n").is_empty());

        // 3. NTLM Type 2/3 blobs (Type 1 negotiation excluded)
        let ntlm = format!(
            "Authorization: NTLM {}{}\n",
            "TlRMTVNTUAADAAAAGAAYAEAAAAAYABgAWAAAAAAAAABw",
            "AAAACAAIAHAAAAALAAsAeAAAAAAAAAAAAAAAhoIBAFpk"
        );
        assert!(
            hits(&d, &ntlm)
                .iter()
                .any(|(r, _, _)| r == "ntlm-auth-token"),
            "{:?}",
            hits(&d, &ntlm)
        );
        assert!(hits(
            &d,
            "NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==\n"
        )
        .is_empty());

        // 4. Raw Base64 DER private key (must NOT flag public keys)
        let der = format!(
            "options.ClientSecret = \"MIIEpAIBAAKCAQEA{}\"\n",
            "4qTrblG1QjselyiQQnMnyjJHH2h/mxCOYYmyJbxv+OWAjKr+ZnAamRegZSC7YJ2NxnUCNsco"
        );
        assert!(
            hits(&d, &der)
                .iter()
                .any(|(r, _, _)| r == "private-key-der"),
            "{:?}",
            hits(&d, &der)
        );
        let pub_der = format!(
            "public_key = \"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA{}\"\n",
            "4qTrblG1QjselyiQQnMnyjJHH2h/mxCOYYmyJbxv+OWAjKr+ZnAamRegZSC7YJ2NxnUCNsco"
        );
        assert!(hits(&d, &pub_der).is_empty(), "{:?}", hits(&d, &pub_der));

        // 5. JWK Private Key (multi-line & compact) vs Public JWK
        let jwk_priv = "{\n  \"kty\": \"EC\",\n  \"crv\": \"P-256\",\n  \"x\": \"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\n  \"d\": \"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\"\n}\n";
        assert!(
            hits(&d, jwk_priv)
                .iter()
                .any(|(r, _, _)| r == "jwk-private-key"),
            "{:?}",
            hits(&d, jwk_priv)
        );
        let jwk_pub = "{\n  \"kty\": \"EC\",\n  \"crv\": \"P-256\",\n  \"x\": \"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\n  \"y\": \"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"\n}\n";
        assert!(hits(&d, jwk_pub).is_empty(), "{:?}", hits(&d, jwk_pub));

        // 6. PEM validator rejects ellipsis doc snippets & does not bridge across placeholders
        let pem_doc = format!(
            "\"private_key\": \"-----BEGIN RSA {k}-----...-----END RSA {k}-----\"\n",
            k = "PRIVATE KEY"
        );
        assert!(hits(&d, &pem_doc).is_empty(), "{:?}", hits(&d, &pem_doc));

        // 7. SQL/CLI/setter passwords & C prototype rejection
        assert!(hits(&d, "CREATE USER app PASSWORD 's3cr3t_db_pw';\n")
            .iter()
            .any(|(r, _, _)| r == "sql-cli-password"));
        assert!(hits(&d, "dataSource.setPassword(\"k9Vm3Lp2Qx7!\");\n")
            .iter()
            .any(|(r, _, _)| r == "sql-cli-password"));
        assert!(hits(
            &d,
            "CURLcode curl_easy_setopt(CURL *handle, CURLOPT_PASSWORD, char *pwd);\n"
        )
        .is_empty());

        // 8. Aligned structs, bracketed keys, query params, and code-identifier filtering
        assert!(!hits(
            &d,
            "HMACSecret:       \"rLABDrx87et5KvRHVUgTm3pezWWd8LMN\",\n"
        )
        .is_empty());
        assert!(!hits(&d, "app.config[\"API_TOKEN\"] = \"a9f4-f152e97ad808\"\n").is_empty());
        assert!(!hits(
            &d,
            "https://example.internal/cb?secret=5ZH7Y5CTFWOXN7EOLGBM\n"
        )
        .is_empty());
        assert!(!hits(&d, "ADMIN_PASS=\"P7Qgkx1C/HWuKookNPo+rBomp4mUYvE1=\"\n").is_empty());
        assert!(!hits(&d, "SECRET_KEY = \"A@(kyyCdm%1XUc(F\"\n").is_empty());

        for non_secret in [
            "final String passwordValue = \"passwordValue\";\n",
            "return Post(path, { password: newPassword });\n",
            "class PasswordView : CredentialView {\n",
            "self.password = raw_password\n",
            "key: JSONOutputType,\n",
            "\"SourceKeyMaterialId\": \"1c6be7ddbac6eef27907413567cad8c810e2883dc8a7534067a82ee1142fc1e6\"\n",
            "final UserCredentialVersion userCredential = (UserCredentialVersion) credential;\n",
            "Helix_JobToken: $(Helix_JobToken)\n",
        ] {
            assert!(
                hits(&d, non_secret).is_empty(),
                "unexpected FP on {non_secret:?}: {:?}",
                hits(&d, non_secret)
            );
        }

        // 9. New prefixed cloud & AI providers
        for (rule_id, tok) in [
            (
                "stripe-webhook-secret",
                format!("whsec_{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"),
            ),
            (
                "openrouter-api-key",
                format!(
                    "sk-or-v1-{}{}",
                    "a1b2c3d4e5f60718293a4b5c6d7e8f90", "09f8e7d6c5b4a39281706f5e4d3c2b1a"
                ),
            ),
            (
                "sonarqube-token",
                format!("squ_{}", "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"),
            ),
            (
                "newrelic-api-key",
                format!("NRAK-{}", "AB12CD34EF56GH78IJ90KL12MN3"),
            ),
            (
                "alibaba-access-key",
                format!("LTAI{}", "Ab12Cd34Ef56Gh78Ij90"),
            ),
            (
                "wandb-api-key",
                format!("wandb_v1_{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90"),
            ),
        ] {
            let found = hits(&d, &format!("k = \"{tok}\"\n"));
            assert!(
                found.iter().any(|(r, _, _)| r == rule_id),
                "expected {rule_id} on {tok}, got {found:?}"
            );
        }
    }

    #[test]
    fn detects_adversarial_edge_cases_without_false_positives() {
        let d = Detector::new(RuleSet::builtin());

        // 1. OpenSSH DER private key + trailing Base64 `==` padding preserved
        let openssh_der = format!(
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACB{}+/==",
            "1234567890abcdefABCDEF1234567890"
        );
        let found_ssh = hits(&d, &format!("k = \"{openssh_der}\"\n"));
        assert_eq!(found_ssh, vec![("private-key-der".into(), openssh_der, 1)]);

        let pkcs1_der = format!(
            "MIIEpAIBAAKCAQEA{}==",
            "4qTrblG1QjselyiQQnMnyjJHH2h/mxCOYYmyJbxv+OWAjKr+ZnAamRegZSC7YJ2NxnUCNsco"
        );
        let found_der = hits(&d, &format!("der = \"{pkcs1_der}\"\n"));
        assert_eq!(found_der, vec![("private-key-der".into(), pkcs1_der, 1)]);

        // 2. Unclosed BEGIN marker must NOT swallow a subsequent real PEM private key
        let body = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\naNY8nMnFTnJCZPnzrGT3JOMZTqLlhEAcSv9zHgIYOgdvbTn4bOTTHnSBmTyqh8Y\n";
        let unclosed_then_real = format!(
            "# marker: -----BEGIN RSA {k}-----\n-----BEGIN RSA {k}-----\n{body}-----END RSA {k}-----\n",
            k = "PRIVATE KEY"
        );
        let found_pem = hits(&d, &unclosed_then_real);
        assert_eq!(found_pem.len(), 1, "{found_pem:?}");
        assert_eq!(found_pem[0].0, "private-key");
        assert_eq!(found_pem[0].2, 2);

        // 3. Prose inside BEGIN/END PRIVATE KEY block must be rejected
        let prose_pem = format!(
            "-----BEGIN {k}-----\nPaste your private key material from the cloud console right here and keep it safe\n-----END {k}-----\n",
            k = "PRIVATE KEY"
        );
        assert!(
            hits(&d, &prose_pem).is_empty(),
            "{:?}",
            hits(&d, &prose_pem)
        );

        // 4. All `with*` setter variants in sql-cli-password must fire (no missing keywords)
        for line in [
            "client.withSecretKey(\"k9Vm3Lp2Qx7!Ab4#\");\n",
            "client.withClientSecret(\"z8Xw2Mn5Rp9!Cd6$\");\n",
            "client.withAccessToken(\"t7Yv1Kl4Qo8!Ef3%\");\n",
            "client.withPasswd(\"p6Wu0Jk3Pn7!Gh2^\");\n",
        ] {
            let found = hits(&d, line);
            assert!(
                found.iter().any(|(r, _, _)| r == "sql-cli-password"),
                "expected sql-cli-password on {line:?}, got {found:?}"
            );
        }

        // 5. Tab-separated HTTP Basic and Bearer headers
        let tab_auth = "Authorization: Basic\tYWxpY2U6czNjcjN0UGFzcyE=\nAuthorization: Bearer\teW91J3JlIG5vdCBzdXBwb3NlZCB0byBkZWNvZGU=\n";
        let found_tab = hits(&d, tab_auth);
        assert!(found_tab.iter().any(|(r, _, _)| r == "http-basic-auth"));
        assert!(found_tab.iter().any(|(r, _, _)| r == "http-bearer-auth"));

        // 6. Azure AD client secret starting/ending with `~` or `-`
        let az = "A=\"~aB8Q~xYz1234567890AbCdEfGhIjKlMnOpQrSt\"\nB=\"-x18Q~xYz1234567890AbCdEfGhIjKlMnOpQrSt~\"\n";
        let found_az = hits(&d, az);
        assert_eq!(found_az.len(), 2, "{found_az:?}");
        assert!(found_az
            .iter()
            .all(|(r, _, _)| r == "azure-ad-client-secret"));

        // 7. Single-line JWKS with multiple private keys (EC + oct) & public JWK isolation
        let jwks = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\"},{\"kty\":\"oct\",\"k\":\"GawgguFyGrWKav7AX4VKUg29384756192837465\"}]}\n";
        let found_jwks = hits(&d, jwks);
        assert_eq!(found_jwks.len(), 2, "{found_jwks:?}");
        assert!(found_jwks.iter().all(|(r, _, _)| r == "jwk-private-key"));

        let pub_plus_other = "{\"kty\": \"RSA\", \"n\": \"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78\", \"e\": \"AQAB\"}\n{\"svg\": true, \"d\": \"M10_20_L30_40_C50_60_70_80_Z90_100_abcDEF\"}\n";
        assert!(
            hits(&d, pub_plus_other).is_empty(),
            "public JWK must not taint unrelated JSON object: {:?}",
            hits(&d, pub_plus_other)
        );

        // 8. NTLM / 1Password / Sentry / Atlassian preserve trailing `==` padding
        let ntlm_eq = format!(
            "Authorization: NTLM {}{}==\n",
            "TlRMTVNTUAADAAAAGAAYAEAAAAAYABgAWAAAAAAAAABw",
            "AAAACAAIAHAAAAALAAsAeAAAAAAAAAAAAAAAhoIBAFpk"
        );
        let found_ntlm = hits(&d, &ntlm_eq);
        assert_eq!(found_ntlm.len(), 1, "{found_ntlm:?}");
        assert!(found_ntlm[0].1.ends_with("=="), "{found_ntlm:?}");

        // 9. URL query param truncation, unquoted Base64 `==` preservation, and code/minified JS FP filtering
        let url_clean = hits(
            &d,
            "url = \"https://api.example.com/cb?secret=5ZH7Y5CTFWOXN7EOLGBM&fmt=json&v=2\"\n",
        );
        assert_eq!(
            url_clean,
            vec![("generic-api-key".into(), "5ZH7Y5CTFWOXN7EOLGBM".into(), 1)]
        );
        let cookie_b64 = hits(&d, "Cookie: userpwd=am9lOnNlY3JldA==\n");
        assert_eq!(
            cookie_b64,
            vec![("generic-password".into(), "am9lOnNlY3JldA==".into(), 1)]
        );
        let env_sym = hits(&d, "ENV AUTH_TOKEN=CWSMkDvCf^(8v+tB&Exy\n");
        assert_eq!(env_sym.len(), 1, "{env_sym:?}");

        for fp_line in [
            "expect(repo).to receive(:find_by).with(token: hashed_token).and_return(token)\n",
            "this.credential = credentialDataService!!.save(this.credential)\n",
            "url = \"https://graph.qq.com/oauth2.0/me?access_token=secret-access-token&fmt=json&unionid=1\"\n",
            "if(\"topKeyDown\"===e)&&N&&N.value!==I)return I\n",
            "case\"topKeyUp\":return-1!==g.indexOf(t.keyCode);\n",
            "svn --username user --password passwd co $Code\n",
            "mycli --password MY_ENV_VAR\n",
            "mycli --password newPassword\n",
            "GRANT ALL ON *.* TO 'u'@'%' IDENTIFIED BY '密码';\n",
            "# \"password\"           => Resource Owner Password Credentials Grant Flow\n",
        ] {
            assert!(
                hits(&d, fp_line).is_empty(),
                "unexpected FP on {fp_line:?}: {:?}",
                hits(&d, fp_line)
            );
        }
    }

    #[test]
    fn detects_v18_providers_js_jwk_url_and_noise_filters() {
        let d = Detector::new(RuleSet::builtin());

        // 1. NTLM Type 2 public server challenge must NOT fire; Type 3 client auth MUST fire
        let ntlm_type2 = "WWW-Authenticate: NTLM TlRMTVNTUAACAAAACAAIADAAAACGgAEAq6U1NAWaJCIAAAAAAAAAAAAAAAA4AAAATlRMTUF1dGg=\n";
        assert!(
            hits(&d, ntlm_type2).is_empty(),
            "NTLM Type 2 server challenge must not fire: {:?}",
            hits(&d, ntlm_type2)
        );
        let ntlm_type3 = format!(
            "Authorization: NTLM {}{}\n",
            "TlRMTVNTUAADAAAAGAAYAEAAAAAYABgAWAAAAAAAAABw",
            "AAAACAAIAHAAAAALAAsAeAAAAAAAAAAAAAAAhoIBAFpk"
        );
        assert!(hits(&d, &ntlm_type3)
            .iter()
            .any(|(r, _, _)| r == "ntlm-auth-token"));

        // 2. NATS NKey seed (valid CRC16-XMODEM vs corrupted checksum)
        let nkey_ok = format!(
            "seed = '{}{}'\n",
            "SUAEL6GG2L2HIF7DUGZJGMRUFKXELGG", "YFMHF76UO2AYBG3K4YLWR3FKC2Q"
        );
        assert!(
            hits(&d, &nkey_ok)
                .iter()
                .any(|(r, _, _)| r == "nats-nkey-seed"),
            "{:?}",
            hits(&d, &nkey_ok)
        );
        let nkey_bad_crc = format!(
            "seed = '{}{}'\n",
            "SUAEL6GG2L2HIF7DUGZJGMRUFKXELGG", "YFMHF76UO2AYBG3K4YLWR3FKC2A"
        );
        assert!(
            hits(&d, &nkey_bad_crc).is_empty(),
            "corrupted NKey CRC16 must not fire: {:?}",
            hits(&d, &nkey_bad_crc)
        );

        // 3. PASETO symmetric local token & PASERK secret key (public & all-zero vectors excluded)
        let paseto_local = format!(
            "tok = \"v4.local.{}\"\n",
            "fNYVuMvBgOlljt9TDohnaYLblghqaHoQmR7sT4vW8yZ1"
        );
        assert!(hits(&d, &paseto_local)
            .iter()
            .any(|(r, _, _)| r == "paseto-secret-key"));
        let paseto_pub = format!(
            "tok = \"v4.public.{}\"\n",
            "fNYVuMvBgOlljt9TDohnaYLblghqaHoQmR7sT4vW8yZ1"
        );
        assert!(hits(&d, &paseto_pub).is_empty());
        let paseto_zero =
            "\"paserk\": \"k4.secret.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA7aie8zrakLWKjqNAqbw1zZTIVdx3iQ6Y6wEihi1naKQ\"\n";
        assert!(hits(&d, paseto_zero).is_empty());

        // 4. Docker Swarm join token & Grafana legacy API key
        let swarm = format!(
            "docker swarm join --token SWMTKN-1-{}-{} 10.0.0.1:2377\n",
            "1r8ap4o4fl5vbt3rtfanh7tr42t8h8lvempi1mmri745bcketd", "24av3jhw8etrlf7m1toc8ek9j"
        );
        assert!(hits(&d, &swarm)
            .iter()
            .any(|(r, _, _)| r == "docker-swarm-join-token"));
        let grafana_ok = format!(
            "key = \"{}{}\"\n",
            "eyJrIjoidjVuQXdwTWFmRlA2em5hUzR1cmhkV0RMUzU1MTFNNDIi", "LCJuIjoiYXNkIiwiaWQiOjF9"
        );
        assert!(hits(&d, &grafana_ok)
            .iter()
            .any(|(r, _, _)| r == "grafana-legacy-api-key"));

        // 5. PuTTY .ppk private key & 512/1024-bit PKCS#8 DER private key & JS/TS unquoted JWK
        let ppk = "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nPublic-Lines: 1\nAAAAB3NzaC1yc2EAAAADAQABAAABAQ==\nPrivate-Lines: 2\nAAACADW3YzUyGLLm4sD+t7+fzmEJZaus9DE827QMg8r5iQv7bL34p11Yw69mVq7+\n";
        assert!(hits(&d, ppk)
            .iter()
            .any(|(r, _, _)| r == "putty-private-key"));
        let pkcs8_small = format!(
            "KEY = \"MIIBVAIBADANBgkqhkiG9w0BAQEFAASC{}\"\n",
            "AT4wggE6AgEAAkEAocbCrurZGbC5GArEHKlAfDSZi7gFBnd4yxOt0rwTqKBFzGyhtQLu5aBcDeFgHiJkLmNoPqRs"
        );
        assert!(hits(&d, &pkcs8_small)
            .iter()
            .any(|(r, _, _)| r == "private-key-der"));
        let js_jwk = "// don't break on apostrophes\nconst jwk = {\n  kty: 'EC',\n  crv: 'P-256',\n  d: 'hRVo5TGE_d_4tQC1KEQIlCdo9rteZmLSmaMPpFOjeDI',\n};\n";
        assert!(hits(&d, js_jwk)
            .iter()
            .any(|(r, _, _)| r == "jwk-private-key"));

        // 6. URL credentials: password-only Redis/SSH, general schemes, and IMAP `;` FP rejection
        assert!(hits(
            &d,
            "CELERY_BROKER_URL = 'redis://:r3d1s_s3cr3t@127.0.0.1:6379/0'\n"
        )
        .iter()
        .any(|(r, _, _)| r == "database-url-password"));
        assert!(
            hits(&d, "--routes=nats-route://ruser:T0pS3cr3t@broker:6222\n")
                .iter()
                .any(|(r, _, _)| r == "database-url-password")
        );
        assert!(hits(&d, "url = \"imap://user:pass;option@server/path\"\n").is_empty());

        // 7. CLI `--token` flag & single-quoted HTTP header
        assert!(hits(
            &d,
            "codacy-coverage --token a5ea7c309f7543a3b7cfc662c1c88d67\n"
        )
        .iter()
        .any(|(r, _, _)| r == "cli-flag-token"));
        assert!(!hits(
            &d,
            "curl --header 'user-token: 75d7ce4350c7d6239347bf23d3a3e668' http://localhost\n"
        )
        .is_empty());

        // 8. Generalizable noise filters (K8s labels, sequential hex vectors, deref/negated member access,
        //    Node subpath imports, dotted placeholders, OIDs, Django hashes, PassThru, unquoted vars)
        for fp_line in [
            "- key: \"node-role.kubernetes.io/control-plane\"\n",
            "topologyKey: \"kubernetes.io/hostname\"\n",
            "- key: 00-network.conf\n",
            "keyRoot = '#dist/webcrypto';\n",
            "\"key\": \"707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f\"\n",
            "secretAccessKey = *resp.Credentials.SecretAccessKey\n",
            "xhr.withCredentials = !!this.options.withCredentials;\n",
            "const keyBad = t.context.rsa2040;\n",
            "options.credentials = awsS3Config;\n",
            "Authentication = _Authentication_;\n",
            "password = _invalidPassword;\n",
            "key.write_private_key_file(newfile, password=newpassword)\n",
            "user.password = passphrase;\n",
            "key := s[keyStart : keyStart+keyLen]\n",
            "key=field+Operator+\" \"+key;\n",
            "token: \"%CONNECT.STRING%\"\n",
            "authenticateHeaderKey = \"WWW-Authenticate\"\n",
            "\"CustomKeyStoreName\": \"VPCExternalKeystore\"\n",
            "\"Tagging\": \"key1=value1&key2=value2\"\n",
            "interface ISeekingPassThru : IUnknown\n",
            "ControlTypeVChuPasswordMustChange = \"2.16.840.1.113730.3.4.4\"\n",
            "\"password\": \"sha1$1b11b$edeb0a67a9622f1f2cfeabf9188a711f5ac7d236\"\n",
            "sb.Append(\"password=\").Append(Password).Append(\"\\n\");\n",
            "PASSWORD=O$(openssl rand -base64 6 | tr -d \"=+/\")_1\n",
            "ORACLE_PWD=###Default value set to generated by openssl###\n",
        ] {
            assert!(
                hits(&d, fp_line).is_empty(),
                "unexpected FP on {fp_line:?}: {:?}",
                hits(&d, fp_line)
            );
        }
    }
}
