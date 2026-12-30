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
}

impl Default for VerifyEndpoints {
    fn default() -> Self {
        VerifyEndpoints {
            github_api: "https://api.github.com".to_string(),
            stripe_api: "https://api.stripe.com".to_string(),
            slack_api: "https://slack.com".to_string(),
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
    Ok(true)
}

fn verify_one(
    agent: &ureq::Agent,
    rule_id: &str,
    secret: &str,
    endpoints: &VerifyEndpoints,
) -> Verification {
    match rule_id {
        "github-token" | "github-fine-grained-pat" => {
            verify_github(agent, secret, &endpoints.github_api)
        }
        "stripe-secret-key" => verify_stripe(agent, secret, &endpoints.stripe_api),
        "slack-token" => verify_slack(agent, secret, &endpoints.slack_api),
        _ => Verification {
            status: VerificationStatus::Unsupported,
            detail: format!("no live verifier for rule `{rule_id}`"),
        },
    }
}

fn verify_github(agent: &ureq::Agent, token: &str, base: &str) -> Verification {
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
        Ok(r) => match r.status().as_u16() {
            200 => Verification {
                status: VerificationStatus::Active,
                detail: "GitHub API accepted token (HTTP 200)".to_string(),
            },
            401 => Verification {
                status: VerificationStatus::Revoked,
                detail: "GitHub API rejected token (HTTP 401)".to_string(),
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

fn verify_stripe(agent: &ureq::Agent, key: &str, base: &str) -> Verification {
    let url = format!("{}/v1/balance", base.trim_end_matches('/'));
    let resp = agent
        .get(&url)
        .header("Authorization", &format!("Bearer {key}"))
        .call();
    match resp {
        Ok(r) => match r.status().as_u16() {
            200 => Verification {
                status: VerificationStatus::Active,
                detail: "Stripe API accepted key (HTTP 200)".to_string(),
            },
            401 => Verification {
                status: VerificationStatus::Revoked,
                detail: "Stripe API rejected key (HTTP 401)".to_string(),
            },
            code => Verification {
                status: VerificationStatus::Unknown,
                detail: format!("Stripe API returned HTTP {code}"),
            },
        },
        Err(_) => Verification {
            status: VerificationStatus::Unknown,
            detail: "Stripe verification request failed".to_string(),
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
