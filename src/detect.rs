use std::ops::Range;

use aho_corasick::AhoCorasick;

use crate::entropy::shannon;
use crate::rules::RuleSet;

pub const BINARY_SNIFF_LEN: usize = 8000;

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
        if is_binary(data) {
            return BlobScan::Binary;
        }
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
                let line = line_around(data, whole.start(), whole.end());
                let allowlisted = rule
                    .allowlists
                    .iter()
                    .chain(&self.rules.global)
                    .any(|a| a.allows_content(value, whole.as_bytes(), line));
                if allowlisted {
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
        BlobScan::Hits(hits)
    }
}

pub fn is_binary(data: &[u8]) -> bool {
    data[..data.len().min(BINARY_SNIFF_LEN)].contains(&0)
}

fn line_number(data: &[u8], offset: usize) -> u32 {
    let newlines = data[..offset].iter().filter(|&&b| b == b'\n').count();
    u32::try_from(newlines + 1).unwrap_or(u32::MAX)
}

fn line_around(data: &[u8], start: usize, end: usize) -> &[u8] {
    let line_start = data[..start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |p| p + 1);
    let line_end = data[end..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(data.len(), |p| end + p);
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
        assert_eq!(found[0].0, "generic-api-key");
        assert_eq!(found[0].1, "q8Zr4Lp2Vx9Nm3Kt");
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
                format!("lin_api_{}", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90"),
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

        // Negative decoys for database URLs and secret-manager paths
        assert!(hits(&d, "DATABASE_URL=postgres://localhost/app\n").is_empty());
        assert!(hits(
            &d,
            "DATABASE_URL=postgres://user:changeme123@db.internal/app\n"
        )
        .is_empty());
        assert!(hits(&d, "secret_name = \"prod/db/credentials\"\n").is_empty());

        // XML / .NET appSettings secret detection
        let xml = r#"<add key="clientSecret" value="q8Zr4Lp2Vx9Nm3Kt7Yw1" />"#;
        let xml_hits = hits(&d, xml);
        assert!(
            xml_hits.iter().any(|(r, _, _)| r == "xml-config-secret"),
            "expected xml-config-secret, got {xml_hits:?}"
        );
    }
}
