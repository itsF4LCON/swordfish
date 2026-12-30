use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::rules::RuleSet;
use crate::scan::{scan, ScanOptions, ScanResult};

pub const DEFAULT_API_BASE: &str = "https://api.github.com";
pub const DEFAULT_GIT_BASE: &str = "https://github.com";
pub const DEFAULT_MAX_FORKS: usize = 50;

pub struct GithubScanOptions {
    pub repo: String,
    pub rules: RuleSet,
    pub max_blob_size: u64,
    pub now: i64,
    pub refs_only: bool,
    pub include_forks: bool,
    pub max_forks: usize,
    pub state_file: Option<PathBuf>,
    pub api_base: String,
    pub git_base: String,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ForkInfo {
    full_name: String,
    clone_url: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct GithubState {
    repo: String,
    workdir: PathBuf,
    fetched_origin: bool,
    next_forks_page: u32,
    forks_enumerated: bool,
    discovered_forks: Vec<ForkInfo>,
    fetched_forks: Vec<String>,
}

impl GithubState {
    fn new(repo: String, workdir: PathBuf) -> Self {
        GithubState {
            repo,
            workdir,
            fetched_origin: false,
            next_forks_page: 1,
            forks_enumerated: false,
            discovered_forks: Vec::new(),
            fetched_forks: Vec::new(),
        }
    }

    fn save(&self, path: Option<&Path>) -> Result<()> {
        let Some(path) = path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("cannot create state dir {}", parent.display()))?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)
            .with_context(|| format!("cannot write state file {}", path.display()))?;
        Ok(())
    }
}

pub fn token_from_env() -> Option<String> {
    std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("GH_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}

pub fn parse_owner_repo(spec: &str) -> Result<(&str, &str)> {
    let trimmed = spec.trim().trim_end_matches(".git");
    let mut parts = trimmed.split('/');
    let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        bail!("invalid GitHub repository `{spec}`: expected OWNER/REPO");
    };
    let valid = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid(owner) || !valid(repo) {
        bail!("invalid GitHub repository `{spec}`: expected OWNER/REPO");
    }
    Ok((owner, repo))
}

pub fn scan_github(opts: GithubScanOptions) -> Result<ScanResult> {
    let (owner, repo_name) = parse_owner_repo(&opts.repo)?;
    let full_name = format!("{owner}/{repo_name}");
    let token = opts.token.as_deref().filter(|s| !s.is_empty());

    let mut _temp_guard: Option<tempfile::TempDir> = None;
    let mut state = match &opts.state_file {
        Some(path) if path.exists() => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read state file {}", path.display()))?;
            let loaded: GithubState = serde_json::from_str(&text)
                .with_context(|| format!("cannot parse state file {}", path.display()))?;
            if loaded.repo != full_name {
                bail!(
                    "state file {} belongs to `{}` (requested `{}`)",
                    path.display(),
                    loaded.repo,
                    full_name
                );
            }
            loaded
        }
        Some(path) => {
            let workdir = path.with_extension("swordfish.git");
            GithubState::new(full_name.clone(), workdir)
        }
        None => {
            let tmp = tempfile::tempdir().context("cannot create temporary workspace")?;
            let workdir = tmp.path().join("repo.git");
            _temp_guard = Some(tmp);
            GithubState::new(full_name.clone(), workdir)
        }
    };

    let state_path = opts.state_file.as_deref();
    let mut warnings = Vec::new();
    let git_base = opts.git_base.trim_end_matches('/');
    let api_base = opts.api_base.trim_end_matches('/');
    let origin_url = format!("{git_base}/{full_name}.git");

    ensure_bare_repo(&state.workdir, &origin_url)?;

    if !state.fetched_origin {
        fetch_origin_and_prs(&state.workdir, &origin_url, token, &mut warnings)?;
        state.fetched_origin = true;
        state.save(state_path)?;
    }

    if opts.include_forks {
        if !state.forks_enumerated {
            enumerate_forks(
                api_base,
                git_base,
                &full_name,
                token,
                opts.max_forks,
                &mut state,
                state_path,
                &mut warnings,
            )?;
        }
        fetch_forks(token, &mut state, state_path, &mut warnings)?;
    }

    let mut result = scan(ScanOptions {
        path: state.workdir.clone(),
        rules: opts.rules,
        max_blob_size: opts.max_blob_size,
        now: opts.now,
        refs_only: opts.refs_only,
    })?;
    result.repository = PathBuf::from(format!("github:{full_name}"));
    result.warnings.extend(warnings);
    Ok(result)
}

fn ensure_bare_repo(workdir: &Path, origin_url: &str) -> Result<()> {
    if !workdir.join("HEAD").exists() {
        std::fs::create_dir_all(workdir)
            .with_context(|| format!("cannot create bare repo dir {}", workdir.display()))?;
        run_git(workdir, &["init", "--bare", "--quiet"], None).context("git init --bare failed")?;
    }
    // Store origin & forks URLs (never with credentials) so offline HTML exposure
    // classification sees the public remote host.
    let _ = run_git(workdir, &["config", "remote.origin.url", origin_url], None);
    let _ = run_git(workdir, &["config", "remote.forks.url", origin_url], None);
    Ok(())
}

fn fetch_origin_and_prs(
    workdir: &Path,
    origin_url: &str,
    token: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    run_git(
        workdir,
        &[
            "fetch",
            "--no-tags",
            "--quiet",
            origin_url,
            "+refs/heads/*:refs/remotes/origin/*",
            "+refs/tags/*:refs/tags/*",
        ],
        token,
    )
    .with_context(|| format!("failed to fetch {origin_url}"))?;

    // Point HEAD to origin's default branch so live_in_head matches the default branch.
    if let Ok(symref) = run_git_stdout(
        workdir,
        &["ls-remote", "--symref", origin_url, "HEAD"],
        token,
    ) {
        if let Some(target) = parse_head_symref(&symref) {
            if let Some(branch) = target.strip_prefix("refs/heads/") {
                let remote_ref = format!("refs/remotes/origin/{branch}");
                let _ = run_git(workdir, &["symbolic-ref", "HEAD", &remote_ref], None);
            }
        }
    }

    // Fetch GitHub PR head and merge refs; repos without PRs simply return non-zero with
    // no matching refs, which we treat as a clean no-op.
    for refspec in [
        "+refs/pull/*/head:refs/pull/*/head",
        "+refs/pull/*/merge:refs/pull/*/merge",
    ] {
        if let Err(e) = run_git(
            workdir,
            &["fetch", "--no-tags", "--quiet", origin_url, refspec],
            token,
        ) {
            let msg = e.to_string();
            if !msg.contains("couldn't find remote ref")
                && !msg.contains("Couldn't find remote ref")
                && !msg.contains("no such ref")
            {
                warnings.push(format!("could not fetch PR refs ({refspec}): {msg}"));
            }
        }
    }
    Ok(())
}

fn parse_head_symref(ls_remote: &str) -> Option<&str> {
    for line in ls_remote.lines() {
        if let Some(rest) = line.strip_prefix("ref: ") {
            if let Some((target, sym)) = rest.split_once('\t') {
                if sym.trim() == "HEAD" {
                    return Some(target.trim());
                }
            }
        }
    }
    None
}

#[derive(Deserialize)]
struct ApiFork {
    full_name: String,
    clone_url: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn enumerate_forks(
    api_base: &str,
    git_base: &str,
    full_name: &str,
    token: Option<&str>,
    max_forks: usize,
    state: &mut GithubState,
    state_path: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    if max_forks == 0 {
        state.forks_enumerated = true;
        state.save(state_path)?;
        return Ok(());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();

    loop {
        let page = state.next_forks_page.max(1);
        let url =
            format!("{api_base}/repos/{full_name}/forks?per_page=100&page={page}&sort=newest");
        let mut req = agent
            .get(&url)
            .header(
                "User-Agent",
                &format!("swordfish/{}", env!("CARGO_PKG_VERSION")),
            )
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }

        let mut resp = req
            .call()
            .with_context(|| format!("GitHub API request failed for {full_name} forks"))?;
        let status = resp.status().as_u16();
        let remaining = resp
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let reset = resp
            .headers()
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        if status == 429 || (status == 403 && remaining == Some(0)) {
            state.save(state_path)?;
            let hint = match state_path {
                Some(p) => format!(" Re-run with `--state {}` to resume.", p.display()),
                None => " Pass `--state FILE` to save progress and resume later.".to_string(),
            };
            let wait = retry_after
                .map(|s| format!("retry after {s}s"))
                .or_else(|| reset.map(|s| format!("resets at unix {s}")))
                .unwrap_or_else(|| "rate limit exceeded".to_string());
            bail!("GitHub API rate limit hit ({wait}).{hint}");
        }

        if status == 404 {
            warnings.push(format!(
                "GitHub API returned 404 for {full_name} forks; skipping fork enumeration"
            ));
            state.forks_enumerated = true;
            state.save(state_path)?;
            return Ok(());
        }

        if status != 200 {
            state.save(state_path)?;
            bail!("GitHub API returned HTTP {status} when listing forks for {full_name}");
        }

        if let Some(rem) = remaining {
            if rem <= 5 {
                warnings.push(format!(
                    "GitHub API rate limit low: {rem} requests remaining"
                ));
            }
        }

        let body = resp
            .body_mut()
            .read_to_string()
            .context("failed to read GitHub API response body")?;
        let forks: Vec<ApiFork> =
            serde_json::from_str(&body).context("failed to parse GitHub forks JSON")?;
        let count = forks.len();
        for f in forks {
            if state.discovered_forks.len() >= max_forks {
                break;
            }
            if state
                .discovered_forks
                .iter()
                .any(|existing| existing.full_name == f.full_name)
            {
                continue;
            }
            let clone_url = f
                .clone_url
                .unwrap_or_else(|| format!("{git_base}/{}.git", f.full_name));
            state.discovered_forks.push(ForkInfo {
                full_name: f.full_name,
                clone_url,
            });
        }
        state.next_forks_page = page + 1;
        if count < 100 || state.discovered_forks.len() >= max_forks {
            state.forks_enumerated = true;
            state.save(state_path)?;
            return Ok(());
        }
        state.save(state_path)?;
    }
}

fn fetch_forks(
    token: Option<&str>,
    state: &mut GithubState,
    state_path: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let forks = state.discovered_forks.clone();
    for fork in forks {
        if state.fetched_forks.contains(&fork.full_name) {
            continue;
        }
        let refspec = format!("+refs/heads/*:refs/remotes/forks/{}/*", fork.full_name);
        if let Err(e) = run_git(
            &state.workdir,
            &["fetch", "--no-tags", "--quiet", &fork.clone_url, &refspec],
            token,
        ) {
            warnings.push(format!("skipping fork {}: {e}", fork.full_name));
        }
        state.fetched_forks.push(fork.full_name);
        state.save(state_path)?;
    }
    Ok(())
}

fn git_command(workdir: &Path, args: &[&str], token: Option<&str>) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(workdir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(t) = token {
        let encoded = base64_encode(format!("x-access-token:{t}").as_bytes());
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.extraheader")
            .env(
                "GIT_CONFIG_VALUE_0",
                format!("AUTHORIZATION: basic {encoded}"),
            );
    }
    cmd
}

fn run_git(workdir: &Path, args: &[&str], token: Option<&str>) -> Result<()> {
    let out = git_command(workdir, args, token)
        .output()
        .context("failed to execute `git` (is git installed and on PATH?)")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("{}", sanitize_error(&stderr, token));
    }
    Ok(())
}

fn run_git_stdout(workdir: &Path, args: &[&str], token: Option<&str>) -> Result<String> {
    let out = git_command(workdir, args, token)
        .output()
        .context("failed to execute `git`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("{}", sanitize_error(&stderr, token));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn sanitize_error(msg: &str, token: Option<&str>) -> String {
    match token {
        Some(t) if !t.is_empty() => msg.replace(t, "[REDACTED]"),
        _ => msg.to_string(),
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_owner_repo() {
        assert_eq!(
            parse_owner_repo("octocat/hello-world").unwrap(),
            ("octocat", "hello-world")
        );
        assert_eq!(parse_owner_repo("org/repo.git").unwrap(), ("org", "repo"));
        assert!(parse_owner_repo("invalid").is_err());
        assert!(parse_owner_repo("a/b/c").is_err());
        assert!(parse_owner_repo("../evil").is_err());
        assert!(parse_owner_repo("owner/").is_err());
    }

    #[test]
    fn encodes_base64_and_sanitizes_tokens() {
        assert_eq!(
            base64_encode(b"x-access-token:abc"),
            "eC1hY2Nlc3MtdG9rZW46YWJj"
        );
        assert_eq!(
            sanitize_error(
                "fatal: auth failed for ghp_secret123",
                Some("ghp_secret123")
            ),
            "fatal: auth failed for [REDACTED]"
        );
    }

    #[test]
    fn parses_ls_remote_head_symref() {
        let sample = "ref: refs/heads/main\tHEAD\nabcdef1234567890\tHEAD\n";
        assert_eq!(parse_head_symref(sample), Some("refs/heads/main"));
    }
}
