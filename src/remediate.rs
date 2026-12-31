use std::collections::HashSet;

use serde::Serialize;

use crate::timeline::{Location, ReachableVia, Status};
use crate::verify::{Verification, VerificationStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }

    pub fn sarif_score(self) -> &'static str {
        match self {
            Severity::Critical => "9.5",
            Severity::High => "7.8",
            Severity::Medium => "5.3",
            Severity::Low => "2.5",
        }
    }
}

pub fn compute_severity(
    rule_id: &str,
    status: Status,
    reachable_via: ReachableVia,
    refs: &[String],
    public_remotes: &HashSet<String>,
    verification: Option<&Verification>,
) -> Severity {
    if let Some(v) = verification {
        match v.status {
            VerificationStatus::Active => return Severity::Critical,
            VerificationStatus::Revoked => return Severity::Low,
            _ => {}
        }
    }

    let is_public = refs.iter().any(|r| {
        r.strip_prefix("refs/remotes/")
            .and_then(|rest| rest.split('/').next())
            .is_some_and(|rem| public_remotes.contains(rem))
    });
    let is_pushed = refs.iter().any(|r| r.starts_with("refs/remotes/"));
    let is_tagged = refs.iter().any(|r| r.starts_with("refs/tags/"));
    let high_impact_rule = matches!(
        rule_id,
        "aws-access-key-id"
            | "aws-secret-access-key"
            | "aws-session-token"
            | "gcp-service-account-key"
            | "gcp-oauth-token"
            | "azure-storage-key"
            | "azure-sas-token"
            | "azure-ad-client-secret"
            | "github-token"
            | "github-fine-grained-pat"
            | "gitlab-pat"
            | "stripe-secret-key"
            | "stripe-webhook-secret"
            | "openai-api-key"
            | "anthropic-api-key"
            | "private-key"
            | "putty-private-key"
            | "private-key-der"
            | "jwk-private-key"
            | "nats-nkey-seed"
            | "paseto-secret-key"
            | "docker-swarm-join-token"
            | "database-url-password"
            | "hashicorp-vault-token"
            | "onepassword-service-token"
            | "cloudflare-api-token"
            | "alibaba-access-key"
            | "tencent-secret-id"
    );

    match status {
        Status::LiveInHead | Status::LiveOnOtherRef | Status::Staged | Status::Filesystem => {
            if is_public || high_impact_rule {
                Severity::Critical
            } else {
                Severity::High
            }
        }
        Status::RemovedButInHistory => {
            if is_public && high_impact_rule {
                Severity::Critical
            } else if is_public || is_pushed || is_tagged {
                Severity::High
            } else {
                Severity::Medium
            }
        }
        Status::UnreachableOnly => {
            if reachable_via == ReachableVia::Reflog {
                Severity::Medium
            } else {
                Severity::Low
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RemediationJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke_url: Option<&'static str>,
    pub blast_radius: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purge_command: Option<String>,
}

pub fn build_remediation(
    rule_id: &str,
    secret: &[u8],
    status: Status,
    reachable_via: ReachableVia,
    refs: &[String],
    reflogs: &[String],
    locations: &[Location],
) -> RemediationJson {
    RemediationJson {
        revoke_url: revoke_url_for(rule_id),
        blast_radius: summarize_blast_radius(status, reachable_via, refs, reflogs),
        purge_command: build_purge_command(rule_id, secret, status, locations),
    }
}

pub fn is_private_key_secret(secret: &[u8]) -> bool {
    secret
        .windows(b"-----BEGIN".len())
        .any(|w| w == b"-----BEGIN")
        && secret
            .windows(b"PRIVATE KEY".len())
            .any(|w| w == b"PRIVATE KEY")
}

pub fn revoke_url_for(rule_id: &str) -> Option<&'static str> {
    let norm = rule_id.to_ascii_lowercase().replace(['_', ' '], "-");
    match norm.as_str() {
        "aws-access-key-id"
        | "aws-secret-access-key"
        | "aws-session-token"
        | "aws"
        | "aws-access-token" => {
            Some("https://console.aws.amazon.com/iam/home#/security_credentials")
        }
        "github-token"
        | "github-fine-grained-pat"
        | "github"
        | "github-pat"
        | "github-oauth"
        | "github-app-token"
        | "github-refresh-token" => Some("https://github.com/settings/tokens"),
        "gitlab-pat" | "gitlab" => Some("https://gitlab.com/-/user_settings/personal_access_tokens"),
        "slack-token"
        | "slack-webhook-url"
        | "slack"
        | "slack-webhook"
        | "slack-bot-token"
        | "slack-user-token"
        | "slack-app-token" => Some("https://api.slack.com/apps"),
        "stripe-secret-key" | "stripe-webhook-secret" | "stripe" | "stripe-access-token" => {
            Some("https://dashboard.stripe.com/apikeys")
        }
        "google-api-key"
        | "gcp-service-account-key"
        | "gcp-oauth-token"
        | "firebase-fcm-key"
        | "gcp"
        | "gcp-api-key" => Some("https://console.cloud.google.com/apis/credentials"),
        "openai-api-key" | "openai" => Some("https://platform.openai.com/api-keys"),
        "anthropic-api-key" | "anthropic" => Some("https://console.anthropic.com/settings/keys"),
        "sendgrid-api-key" | "sendgrid" | "sendgrid-api-token" => {
            Some("https://app.sendgrid.com/settings/api_keys")
        }
        "twilio-api-key" | "twilio" => {
            Some("https://console.twilio.com/us1/account/keys-credentials/api-keys")
        }
        "npm-token" | "npm" | "npm-access-token" => {
            Some("https://www.npmjs.com/settings/~/tokens")
        }
        "pypi-token" | "pypi" | "pypi-upload-token" => {
            Some("https://pypi.org/manage/account/token/")
        }
        "shopify-token" | "shopify" | "shopify-access-token" | "shopify-private-app-access-token" => {
            Some("https://admin.shopify.com/settings/apps/development")
        }
        "digitalocean-token" | "digitalocean" | "digitalocean-pat" => {
            Some("https://cloud.digitalocean.com/account/api/tokens")
        }
        "databricks-token" | "databricks" | "databricks-api-token" => {
            Some("https://docs.databricks.com/en/dev-tools/auth/pat.html")
        }
        "huggingface-token" | "huggingface" | "huggingface-access-token" => {
            Some("https://huggingface.co/settings/tokens")
        }
        "linear-api-key" | "linear" => Some("https://linear.app/settings/api"),
        "supabase-secret-key" | "supabase" => {
            Some("https://supabase.com/dashboard/project/_/settings/api")
        }
        "postman-api-key" | "postman" | "postman-api-token" => {
            Some("https://go.postman.co/settings/me/api-keys")
        }
        "discord-webhook-url" | "discord-bot-token" | "discord" | "discord-webhook" => {
            Some("https://discord.com/developers/applications")
        }
        "crates-io-token" | "crates-io" => Some("https://crates.io/settings/tokens"),
        "cloudflare-api-token" | "cloudflare" | "cloudflare-api-key" => {
            Some("https://dash.cloudflare.com/profile/api-tokens")
        }
        "vercel-token" | "vercel" => Some("https://vercel.com/account/tokens"),
        "resend-api-key" | "resend" => Some("https://resend.com/api-keys"),
        "planetscale-token" | "planetscale" | "planetscale-api-token" => {
            Some("https://app.planetscale.com/~/settings/service-tokens")
        }
        "neon-api-key" | "neon" => Some("https://console.neon.tech/app/settings/api-keys"),
        "doppler-token" | "doppler" | "doppler-api-token" => {
            Some("https://dashboard.doppler.com/workplace")
        }
        "flyio-token" | "flyio" => Some("https://fly.io/user/personal_access_tokens"),
        "render-api-key" | "render" => Some("https://dashboard.render.com/u/settings#api-keys"),
        "terraform-cloud-token" | "terraform" | "terraform-cloud" => {
            Some("https://app.terraform.io/app/settings/tokens")
        }
        "docker-hub-pat" | "dockerhub" | "docker-hub" => {
            Some("https://app.docker.com/settings/personal-access-tokens")
        }
        "rubygems-api-key" | "rubygems" => Some("https://rubygems.org/profile/api_keys"),
        "nuget-api-key" | "nuget" => Some("https://www.nuget.org/account/apikeys"),
        "mailgun-api-key" | "mailgun" | "mailgun-private-api-token" => {
            Some("https://app.mailgun.com/settings/api_security")
        }
        "mailchimp-api-key" | "mailchimp" => Some("https://us1.admin.mailchimp.com/account/api/"),
        "sentry-auth-token" | "sentry" | "sentry-access-token" => {
            Some("https://sentry.io/settings/account/api/auth-tokens/")
        }
        "grafana-token" | "grafana-legacy-api-key" | "grafana" | "grafana-api-key" => {
            Some("https://grafana.com/profile/api-keys")
        }
        "square-access-token" | "square" => Some("https://developer.squareup.com/apps"),
        "tailscale-key" | "tailscale" => Some("https://login.tailscale.com/admin/settings/keys"),
        "groq-api-key" | "groq" => Some("https://console.groq.com/keys"),
        "perplexity-api-key" | "perplexity" => Some("https://www.perplexity.ai/settings/api"),
        "replicate-api-token" | "replicate" => Some("https://replicate.com/account/api-tokens"),
        "xai-api-key" | "xai" => Some("https://console.x.ai/"),
        "pulumi-access-token" | "pulumi" => Some("https://app.pulumi.com/account/tokens"),
        "atlassian-api-token" | "atlassian" => {
            Some("https://id.atlassian.com/manage-profile/security/api-tokens")
        }
        "notion-api-token" | "notion" => Some("https://www.notion.so/profile/integrations"),
        "figma-pat" | "figma" => Some("https://www.figma.com/developers/api#access-tokens"),
        "azure-storage-key" | "azure-sas-token" | "azure-ad-client-secret" | "azure" => Some("https://portal.azure.com/#view/HubsExtension/BrowseResource/resourceType/Microsoft.Storage%2FStorageAccounts"),
        "bitbucket-app-password" | "bitbucket" => {
            Some("https://bitbucket.org/account/settings/app-passwords/")
        }
        "dropbox-access-token" | "dropbox" => Some("https://www.dropbox.com/developers/apps"),
        "hubspot-api-key" | "hubspot" => Some("https://app.hubspot.com/private-apps/"),
        "airtable-pat" | "airtable" => Some("https://airtable.com/create/tokens"),
        "buildkite-token" | "buildkite" => Some("https://buildkite.com/user/api-access-tokens"),
        "newrelic-api-key" | "newrelic" => Some("https://one.newrelic.com/api-keys"),
        "dynatrace-api-token" | "dynatrace" => Some("https://www.dynatrace.com/support/help/dynatrace-api/basics/dynatrace-api-authentication"),
        "sonarqube-token" | "sonarqube" => Some("https://docs.sonarsource.com/sonarqube/latest/user-guide/managing-tokens/"),
        "openrouter-api-key" | "openrouter" => Some("https://openrouter.ai/settings/keys"),
        "fireworks-api-key" | "fireworks" => Some("https://fireworks.ai/account/api-keys"),
        "wandb-api-key" | "wandb" => Some("https://wandb.ai/authorize"),
        "elevenlabs-api-key" | "elevenlabs" => Some("https://elevenlabs.io/app/settings/api-keys"),
        "alibaba-access-key" | "alibaba" => Some("https://ram.console.aliyun.com/manage/ak"),
        "tencent-secret-id" | "tencent" => Some("https://console.cloud.tencent.com/cam/capi"),
        _ => None,
    }
}

fn summarize_blast_radius(
    status: Status,
    reachable_via: ReachableVia,
    refs: &[String],
    reflogs: &[String],
) -> String {
    if status == Status::Staged {
        return "Staged in git index (not yet committed) — unstage immediately before committing."
            .to_string();
    }
    if status == Status::Filesystem {
        return "Present on local filesystem — remove or move to a secret manager before committing."
            .to_string();
    }
    let tags = refs.iter().filter(|r| r.starts_with("refs/tags/")).count();
    let prs = refs
        .iter()
        .filter(|r| r.starts_with("refs/pull/") || r.starts_with("refs/merge-requests/"))
        .count();
    let forks = refs
        .iter()
        .filter(|r| r.starts_with("refs/remotes/forks/"))
        .count();
    let remotes = refs
        .iter()
        .filter(|r| r.starts_with("refs/remotes/") && !r.starts_with("refs/remotes/forks/"))
        .count();
    let local_branches = refs.iter().filter(|r| r.starts_with("refs/heads/")).count();

    let mut parts = Vec::new();
    if tags > 0 {
        parts.push(plural(tags, "tag", "tags"));
    }
    if forks > 0 {
        parts.push(plural(forks, "fork ref", "fork refs"));
    }
    if prs > 0 {
        parts.push(plural(prs, "PR/MR ref", "PR/MR refs"));
    }
    if remotes > 0 {
        parts.push(plural(remotes, "remote branch", "remote branches"));
    }
    if local_branches > 0 {
        parts.push(plural(local_branches, "local branch", "local branches"));
    }

    if !parts.is_empty() {
        let scope = parts.join(", ");
        if tags > 0 || forks > 0 || remotes > 0 || prs > 0 {
            format!(
                "Reachable from {scope} — rewriting history alone is not enough; rotate this credential immediately."
            )
        } else {
            format!(
                "Reachable from {scope} (local only) — rotate if ever pushed, then rewrite history."
            )
        }
    } else if reachable_via == ReachableVia::Reflog {
        format!(
            "Unreachable from refs but retained in {} — expire reflogs and run `git gc --prune=now`, and rotate if ever pushed.",
            plural(reflogs.len().max(1), "reflog entry", "reflog entries")
        )
    } else {
        "Dangling/orphan object in local ODB — run `git gc --prune=now` to purge locally; rotate if ever pushed.".to_string()
    }
}

fn build_purge_command(
    rule_id: &str,
    secret: &[u8],
    status: Status,
    locations: &[Location],
) -> Option<String> {
    if status == Status::Filesystem {
        return None;
    }
    let mut paths: Vec<&str> = locations.iter().filter_map(|l| l.path.as_deref()).collect();
    paths.sort_unstable();
    paths.dedup();

    if status == Status::Staged {
        if paths.is_empty() {
            return Some("git reset HEAD".to_string());
        }
        let quoted: Vec<String> = paths.iter().map(|p| shell_quote(p)).collect();
        return Some(format!("git reset HEAD -- {}", quoted.join(" ")));
    }
    if paths.is_empty() {
        return Some(
            "git reflog expire --expire=now --all && git gc --prune=now --aggressive".to_string(),
        );
    }
    let is_pk = rule_id.eq_ignore_ascii_case("private-key")
        || rule_id.eq_ignore_ascii_case("privatekey")
        || is_private_key_secret(secret);
    if is_pk {
        return Some(
            "git filter-repo --replace-text ../swordfish-replace.txt --replace-message ../swordfish-replace.txt && rm ../swordfish-replace.txt # create ../swordfish-replace.txt outside the repo in an editor with one line (escape every + as \\+ or pick a line without +): regex:(?s)-----BEGIN[ A-Z0-9_-]*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----END).)*?<UNIQUE_LINE>(?:(?!-----END).)*?-----END[ A-Z0-9_-]*PRIVATE KEY(?: BLOCK)?-----==>***REMOVED*** (delete ../swordfish-replace.txt afterwards even if filter-repo fails)"
                .to_string(),
        );
    }
    Some(
        "git filter-repo --replace-text ../swordfish-replace.txt --replace-message ../swordfish-replace.txt && rm ../swordfish-replace.txt # create ../swordfish-replace.txt outside the repo in an editor with: literal:<SECRET_VALUE>==>***REMOVED*** (delete ../swordfish-replace.txt afterwards even if filter-repo fails)"
            .to_string(),
    )
}

fn shell_quote(s: &str) -> String {
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn plural(n: usize, singular: &str, plural: &str) -> String {
    format!("{n} {}", if n == 1 { singular } else { plural })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_blast_radius_and_revoke_url() {
        let rem = build_remediation(
            "github-token",
            b"ghp_example",
            Status::RemovedButInHistory,
            ReachableVia::Refs,
            &[
                "refs/heads/main".into(),
                "refs/tags/v1.0.0".into(),
                "refs/remotes/forks/alice/repo/main".into(),
            ],
            &[],
            &[Location {
                path: Some(".env".into()),
                blob: gix::ObjectId::empty_blob(gix::hash::Kind::Sha1),
                line: 2,
            }],
        );
        assert_eq!(rem.revoke_url, Some("https://github.com/settings/tokens"));
        assert!(rem.blast_radius.contains("1 tag"));
        assert!(rem.blast_radius.contains("1 fork ref"));
        assert_eq!(
            rem.purge_command.as_deref(),
            Some("git filter-repo --replace-text ../swordfish-replace.txt --replace-message ../swordfish-replace.txt && rm ../swordfish-replace.txt # create ../swordfish-replace.txt outside the repo in an editor with: literal:<SECRET_VALUE>==>***REMOVED*** (delete ../swordfish-replace.txt afterwards even if filter-repo fails)")
        );

        let pem = build_remediation(
            "private-key",
            b"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
            Status::LiveInHead,
            ReachableVia::Refs,
            &["refs/heads/main".into()],
            &[],
            &[Location {
                path: Some("id_rsa".into()),
                blob: gix::ObjectId::empty_blob(gix::hash::Kind::Sha1),
                line: 1,
            }],
        );
        let pem_cmd = pem.purge_command.as_deref().unwrap();
        assert!(pem_cmd.contains("--replace-text ../swordfish-replace.txt"));
        assert!(pem_cmd.contains("--replace-message ../swordfish-replace.txt"));
        assert!(pem_cmd.contains("rm ../swordfish-replace.txt"));
        assert!(pem_cmd.contains("(?:(?!-----END).)*?<UNIQUE_LINE>(?:(?!-----END).)*?"));
        assert!(pem_cmd.contains(r"escape every + as \+"));
        assert!(!pem_cmd.contains("printf"));
    }
}
