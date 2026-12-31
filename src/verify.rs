use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::rules::RuleSet;
use crate::timeline::Finding;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Active,
    Revoked,
    Unknown,
    Unsupported,
    OutOfScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub status: VerificationStatus,
    pub detail: String,
}

#[derive(Debug, Deserialize)]
pub struct ScopeFile {
    #[serde(default)]
    pub allowed_repos: Vec<String>,
}

impl ScopeFile {
    /// Load and parse a scope file. Fails closed on missing or unparsable files.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "cannot read verification scope file {} (fail-closed: no verification performed)",
                path.display()
            )
        })?;
        let scope: ScopeFile = toml::from_str(&text).with_context(|| {
            format!(
                "cannot parse verification scope file {} (fail-closed: no verification performed)",
                path.display()
            )
        })?;
        Ok(scope)
    }

    /// Returns true only if at least one candidate repository identifier matches an entry in
    /// `allowed_repos`.
    pub fn authorizes(&self, candidates: &[String]) -> bool {
        if self.allowed_repos.is_empty() {
            return false;
        }
        let allowed: Vec<String> = self
            .allowed_repos
            .iter()
            .map(|s| normalize_repo_id(s))
            .filter(|s| !s.is_empty())
            .collect();
        candidates.iter().any(|c| {
            let norm = normalize_repo_id(c);
            !norm.is_empty() && allowed.iter().any(|a| a == &norm)
        })
    }
}

fn normalize_repo_id(s: &str) -> String {
    let trimmed = s.trim().trim_end_matches('/').trim_end_matches(".git");
    let stripped = trimmed
        .strip_prefix("\\\\?\\")
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed);
    stripped.replace('\\', "/").to_ascii_lowercase()
}

#[derive(Debug, Clone)]
pub struct VerifyEndpoints {
    pub github_api: String,
    pub stripe_api: String,
    pub slack_api: String,
    pub openai_api: String,
    pub anthropic_api: String,
    pub gitlab_api: String,
    pub huggingface_api: String,
    pub sendgrid_api: String,
    pub linear_api: String,
    pub npm_registry: String,
    pub digitalocean_api: String,
    pub groq_api: String,
    pub sentry_api: String,
    pub doppler_api: String,
    pub cloudflare_api: String,
    pub aws_sts_api: String,
}

impl Default for VerifyEndpoints {
    fn default() -> Self {
        VerifyEndpoints {
            github_api: "https://api.github.com".to_string(),
            stripe_api: "https://api.stripe.com".to_string(),
            slack_api: "https://slack.com".to_string(),
            openai_api: "https://api.openai.com".to_string(),
            anthropic_api: "https://api.anthropic.com".to_string(),
            gitlab_api: "https://gitlab.com".to_string(),
            huggingface_api: "https://huggingface.co".to_string(),
            sendgrid_api: "https://api.sendgrid.com".to_string(),
            linear_api: "https://api.linear.app".to_string(),
            npm_registry: "https://registry.npmjs.org".to_string(),
            digitalocean_api: "https://api.digitalocean.com".to_string(),
            groq_api: "https://api.groq.com".to_string(),
            sentry_api: "https://sentry.io".to_string(),
            doppler_api: "https://api.doppler.com".to_string(),
            cloudflare_api: "https://api.cloudflare.com".to_string(),
            aws_sts_api: "https://sts.amazonaws.com".to_string(),
        }
    }
}

/// Verify findings against provider APIs strictly under the fail-closed scope contract.
/// If the repository is not authorized by `scope_path`, zero network calls are made.
pub fn verify_findings(
    findings: &mut [Finding],
    rules: &RuleSet,
    repo_candidates: &[String],
    scope_path: &Path,
    endpoints: &VerifyEndpoints,
) -> Result<bool> {
    let scope = ScopeFile::load(scope_path)?;
    if !scope.authorizes(repo_candidates) {
        for f in findings.iter_mut() {
            f.verification = Some(Verification {
                status: VerificationStatus::OutOfScope,
                detail: "repository is not listed in verification scope file".to_string(),
            });
        }
        return Ok(false);
    }

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into();

    for f in findings.iter_mut() {
        let rule_id = rules.rules[f.rule].id.as_str();
        let Ok(secret) = std::str::from_utf8(&f.secret) else {
            f.verification = Some(Verification {
                status: VerificationStatus::Unsupported,
                detail: "non-UTF-8 secret cannot be verified".to_string(),
            });
            continue;
        };
        f.verification = Some(verify_one(&agent, rule_id, secret, endpoints));
    }
    verify_paired_aws(&agent, findings, rules, &endpoints.aws_sts_api);
    Ok(true)
}

fn verify_paired_aws(
    agent: &ureq::Agent,
    findings: &mut [Finding],
    rules: &RuleSet,
    sts_base: &str,
) {
    // Collect all candidate (line_distance, akid_idx, secret_idx) pairs sharing a file path
    // and match globally by closest line distance so arbitrary finding order cannot cause an
    // unpaired key to steal a closer key's secret.
    let mut candidates: Vec<(u32, usize, usize)> = Vec::new();
    for (i, akid) in findings.iter().enumerate() {
        if rules.rules[akid.rule].id != "aws-access-key-id" {
            continue;
        }
        let akid_locs: Vec<(&str, u32)> = akid
            .locations
            .iter()
            .filter_map(|l| l.path.as_deref().map(|p| (p, l.line)))
            .collect();
        for (j, sec) in findings.iter().enumerate() {
            if rules.rules[sec.rule].id != "aws-secret-access-key" {
                continue;
            }
            let mut min_dist: Option<u32> = None;
            for loc in &sec.locations {
                let Some(p) = loc.path.as_deref() else {
                    continue;
                };
                for &(ap, al) in &akid_locs {
                    if ap == p {
                        let dist = al.abs_diff(loc.line);
                        if min_dist.is_none_or(|d| dist < d) {
                            min_dist = Some(dist);
                        }
                    }
                }
            }
            if let Some(dist) = min_dist {
                candidates.push((dist, i, j));
            }
        }
    }
    candidates.sort_unstable();

    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut used_akids: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut used_secrets: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for (_, i, j) in candidates {
        if used_akids.contains(&i) || used_secrets.contains(&j) {
            continue;
        }
        used_akids.insert(i);
        used_secrets.insert(j);
        pairs.push((i, j));
    }

    for (i, j) in pairs {
        let (Ok(access_key), Ok(secret_key)) = (
            std::str::from_utf8(&findings[i].secret),
            std::str::from_utf8(&findings[j].secret),
        ) else {
            continue;
        };
        let v = verify_aws_sts(agent, access_key, secret_key, sts_base);
        findings[i].verification = Some(v.clone());
        findings[j].verification = Some(v);
    }
}

fn verify_aws_sts(
    agent: &ureq::Agent,
    access_key: &str,
    secret_key: &str,
    base: &str,
) -> Verification {
    let base = base.trim_end_matches('/');
    let host = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .unwrap_or(base)
        .split('/')
        .next()
        .unwrap_or("sts.amazonaws.com");
    let query = "Action=GetCallerIdentity&Version=2011-06-15";
    let url = format!("{base}/?{query}");

    let now = crate::scan::now_unix();
    let rfc = crate::report::rfc3339(now);
    let date_stamp = format!("{}{}{}", &rfc[0..4], &rfc[5..7], &rfc[8..10]);
    let amz_date = format!(
        "{date_stamp}T{}{}{}Z",
        &rfc[11..13],
        &rfc[14..16],
        &rfc[17..19]
    );
    let region = "us-east-1";
    let service = "sts";

    let auth = sign_aws_v4(
        "GET",
        "/",
        query,
        host,
        &amz_date,
        &date_stamp,
        region,
        service,
        access_key,
        secret_key,
    );

    let resp = agent
        .get(&url)
        .header("Host", host)
        .header("X-Amz-Date", &amz_date)
        .header("Authorization", &auth)
        .call();

    match resp {
        Ok(mut r) => match r.status().as_u16() {
            200 => {
                let body = r.body_mut().read_to_string().unwrap_or_default();
                let account = extract_xml_tag(&body, "Account");
                let arn = extract_xml_tag(&body, "Arn");
                let detail = match (account, arn) {
                    (Some(acc), Some(arn)) => {
                        format!("AWS STS accepted key pair (account: {acc}, arn: {arn})")
                    }
                    (Some(acc), None) => format!("AWS STS accepted key pair (account: {acc})"),
                    _ => "AWS STS accepted key pair (HTTP 200)".to_string(),
                };
                Verification {
                    status: VerificationStatus::Active,
                    detail,
                }
            }
            401 | 403 => Verification {
                status: VerificationStatus::Revoked,
                detail: format!("AWS STS rejected key pair (HTTP {})", r.status().as_u16()),
            },
            code => Verification {
                status: VerificationStatus::Unknown,
                detail: format!("AWS STS returned HTTP {code}"),
            },
        },
        Err(_) => Verification {
            status: VerificationStatus::Unknown,
            detail: "AWS STS verification request failed".to_string(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_aws_v4(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
) -> String {
    use sha2::{Digest, Sha256};

    let payload_hash = hex::encode(Sha256::digest(b""));
    let canonical_headers = format!("host:{host}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

fn verify_one(
    agent: &ureq::Agent,
    rule_id: &str,
    secret: &str,
    endpoints: &VerifyEndpoints,
) -> Verification {
    match rule_id {
        "github-token" | "github-fine-grained-pat" => {
            verify_github_with_scopes(agent, secret, &endpoints.github_api)
        }
        "stripe-secret-key" => verify_bearer_get(
            agent,
            "Stripe",
            &format!("{}/v1/balance", endpoints.stripe_api.trim_end_matches('/')),
            secret,
            &[],
        ),
        "slack-token" => verify_slack(agent, secret, &endpoints.slack_api),
        "openai-api-key" => verify_bearer_get(
            agent,
            "OpenAI",
            &format!("{}/v1/models", endpoints.openai_api.trim_end_matches('/')),
            secret,
            &[],
        ),
        "anthropic-api-key" => verify_anthropic(agent, secret, &endpoints.anthropic_api),
        "gitlab-pat" => verify_gitlab_with_user(agent, secret, &endpoints.gitlab_api),
        "huggingface-token" => verify_bearer_get(
            agent,
            "Hugging Face",
            &format!(
                "{}/api/whoami-v2",
                endpoints.huggingface_api.trim_end_matches('/')
            ),
            secret,
            &[],
        ),
        "sendgrid-api-key" => verify_bearer_get(
            agent,
            "SendGrid",
            &format!("{}/v3/scopes", endpoints.sendgrid_api.trim_end_matches('/')),
            secret,
            &[],
        ),
        "linear-api-key" => verify_linear(agent, secret, &endpoints.linear_api),
        "npm-token" => verify_bearer_get(
            agent,
            "npm",
            &format!("{}/-/whoami", endpoints.npm_registry.trim_end_matches('/')),
            secret,
            &[],
        ),
        "digitalocean-token" => verify_bearer_get(
            agent,
            "DigitalOcean",
            &format!(
                "{}/v2/account",
                endpoints.digitalocean_api.trim_end_matches('/')
            ),
            secret,
            &[],
        ),
        "groq-api-key" => verify_bearer_get(
            agent,
            "Groq",
            &format!(
                "{}/openai/v1/models",
                endpoints.groq_api.trim_end_matches('/')
            ),
            secret,
            &[],
        ),
        "sentry-auth-token" => verify_bearer_get(
            agent,
            "Sentry",
            &format!("{}/api/0/", endpoints.sentry_api.trim_end_matches('/')),
            secret,
            &[],
        ),
        "doppler-token" => verify_bearer_get(
            agent,
            "Doppler",
            &format!("{}/v3/me", endpoints.doppler_api.trim_end_matches('/')),
            secret,
            &[],
        ),
        "cloudflare-api-token" => verify_bearer_get(
            agent,
            "Cloudflare",
            &format!(
                "{}/client/v4/user/tokens/verify",
                endpoints.cloudflare_api.trim_end_matches('/')
            ),
            secret,
            &[],
        ),
        _ => Verification {
            status: VerificationStatus::Unsupported,
            detail: format!("no live verifier for rule `{rule_id}`"),
        },
    }
}

fn verify_github_with_scopes(agent: &ureq::Agent, token: &str, base: &str) -> Verification {
    let url = format!("{}/user", base.trim_end_matches('/'));
    let resp = agent
        .get(&url)
        .header(
            "User-Agent",
            &format!("swordfish/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("Accept", "application/vnd.github+json")
        .header("Authorization", &format!("Bearer {token}"))
        .call();
    match resp {
        Ok(mut r) => match r.status().as_u16() {
            200 => {
                let scopes = r
                    .headers()
                    .get("x-oauth-scopes")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let body = r.body_mut().read_to_string().unwrap_or_default();
                let login = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("login").and_then(|l| l.as_str()).map(str::to_string));
                let mut extra = Vec::new();
                if let Some(u) = login {
                    extra.push(format!("user: {u}"));
                }
                if let Some(s) = scopes {
                    extra.push(format!("scopes: {s}"));
                }
                let detail = if extra.is_empty() {
                    "GitHub API accepted credential (HTTP 200)".to_string()
                } else {
                    format!("GitHub API accepted credential ({})", extra.join(", "))
                };
                Verification {
                    status: VerificationStatus::Active,
                    detail,
                }
            }
            401 | 403 => Verification {
                status: VerificationStatus::Revoked,
                detail: format!(
                    "GitHub API rejected credential (HTTP {})",
                    r.status().as_u16()
                ),
            },
            code => Verification {
                status: VerificationStatus::Unknown,
                detail: format!("GitHub API returned HTTP {code}"),
            },
        },
        Err(_) => Verification {
            status: VerificationStatus::Unknown,
            detail: "GitHub verification request failed".to_string(),
        },
    }
}

fn verify_gitlab_with_user(agent: &ureq::Agent, token: &str, base: &str) -> Verification {
    let url = format!("{}/api/v4/user", base.trim_end_matches('/'));
    let resp = agent
        .get(&url)
        .header(
            "User-Agent",
            &format!("swordfish/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("PRIVATE-TOKEN", token)
        .call();
    match resp {
        Ok(mut r) => match r.status().as_u16() {
            200 => {
                let body = r.body_mut().read_to_string().unwrap_or_default();
                let user = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.get("username")
                            .and_then(|l| l.as_str())
                            .map(str::to_string)
                    });
                let detail = match user {
                    Some(u) => format!("GitLab API accepted credential (user: {u})"),
                    None => "GitLab API accepted credential (HTTP 200)".to_string(),
                };
                Verification {
                    status: VerificationStatus::Active,
                    detail,
                }
            }
            401 | 403 => Verification {
                status: VerificationStatus::Revoked,
                detail: format!(
                    "GitLab API rejected credential (HTTP {})",
                    r.status().as_u16()
                ),
            },
            code => Verification {
                status: VerificationStatus::Unknown,
                detail: format!("GitLab API returned HTTP {code}"),
            },
        },
        Err(_) => Verification {
            status: VerificationStatus::Unknown,
            detail: "GitLab verification request failed".to_string(),
        },
    }
}

fn verify_bearer_get(
    agent: &ureq::Agent,
    provider: &str,
    url: &str,
    token: &str,
    extra_headers: &[(&str, &str)],
) -> Verification {
    let mut req = agent
        .get(url)
        .header(
            "User-Agent",
            &format!("swordfish/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("Authorization", &format!("Bearer {token}"));
    for &(k, v) in extra_headers {
        req = req.header(k, v);
    }
    interpret_status(provider, req.call())
}

fn verify_anthropic(agent: &ureq::Agent, key: &str, base: &str) -> Verification {
    let url = format!("{}/v1/models", base.trim_end_matches('/'));
    let resp = agent
        .get(&url)
        .header(
            "User-Agent",
            &format!("swordfish/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01")
        .call();
    interpret_status("Anthropic", resp)
}

fn verify_linear(agent: &ureq::Agent, key: &str, base: &str) -> Verification {
    let url = format!("{}/graphql", base.trim_end_matches('/'));
    let resp = agent
        .post(&url)
        .header(
            "User-Agent",
            &format!("swordfish/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("Content-Type", "application/json")
        .header("Authorization", key)
        .send(r#"{"query":"{ viewer { id } }"}"#);
    interpret_status("Linear", resp)
}

fn interpret_status(
    provider: &str,
    resp: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Verification {
    match resp {
        Ok(r) => match r.status().as_u16() {
            200 => Verification {
                status: VerificationStatus::Active,
                detail: format!("{provider} API accepted credential (HTTP 200)"),
            },
            401 | 403 => Verification {
                status: VerificationStatus::Revoked,
                detail: format!(
                    "{provider} API rejected credential (HTTP {})",
                    r.status().as_u16()
                ),
            },
            code => Verification {
                status: VerificationStatus::Unknown,
                detail: format!("{provider} API returned HTTP {code}"),
            },
        },
        Err(_) => Verification {
            status: VerificationStatus::Unknown,
            detail: format!("{provider} verification request failed"),
        },
    }
}

fn verify_slack(agent: &ureq::Agent, token: &str, base: &str) -> Verification {
    let url = format!("{}/api/auth.test", base.trim_end_matches('/'));
    let resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_empty();
    match resp {
        Ok(mut r) => {
            if r.status().as_u16() != 200 {
                return Verification {
                    status: VerificationStatus::Unknown,
                    detail: format!("Slack API returned HTTP {}", r.status().as_u16()),
                };
            }
            let body = r.body_mut().read_to_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                match v.get("ok").and_then(|b| b.as_bool()) {
                    Some(true) => Verification {
                        status: VerificationStatus::Active,
                        detail: "Slack auth.test returned ok=true".to_string(),
                    },
                    Some(false) => Verification {
                        status: VerificationStatus::Revoked,
                        detail: "Slack auth.test returned ok=false".to_string(),
                    },
                    None => Verification {
                        status: VerificationStatus::Unknown,
                        detail: "Slack auth.test response missing `ok` field".to_string(),
                    },
                }
            } else {
                Verification {
                    status: VerificationStatus::Unknown,
                    detail: "Slack auth.test returned invalid JSON".to_string(),
                }
            }
        }
        Err(_) => Verification {
            status: VerificationStatus::Unknown,
            detail: "Slack verification request failed".to_string(),
        },
    }
}

pub fn require_scope_path(verify: bool, scope: Option<&Path>) -> Result<Option<&Path>> {
    match (verify, scope) {
        (false, _) => Ok(None),
        (true, Some(p)) => Ok(Some(p)),
        (true, None) => bail!(
            "--verify requires --verify-scope <FILE> listing repositories you are authorised to test (fail-closed)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_file_authorizes_matching_repo_and_rejects_others() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scope.toml");
        std::fs::write(
            &path,
            r#"allowed_repos = ["https://github.com/org/owned.git", "C:\\repos\\mine"]"#,
        )
        .unwrap();
        let scope = ScopeFile::load(&path).unwrap();
        assert!(scope.authorizes(&["https://github.com/org/owned".to_string()]));
        assert!(scope.authorizes(&["\\\\?\\C:\\repos\\mine".to_string()]));
        assert!(!scope.authorizes(&["https://github.com/other/repo.git".to_string()]));
    }

    #[test]
    fn missing_or_bad_scope_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ScopeFile::load(&dir.path().join("missing.toml")).is_err());

        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "not valid = [toml").unwrap();
        assert!(ScopeFile::load(&bad).is_err());
    }
}
