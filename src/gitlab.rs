use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::rules::RuleSet;
use crate::scan::{scan, ScanOptions, ScanResult};

pub const DEFAULT_GITLAB_API_BASE: &str = "https://gitlab.com";
pub const DEFAULT_GITLAB_GIT_BASE: &str = "https://gitlab.com";
pub const DEFAULT_MAX_FORKS: usize = 50;

pub struct GitlabScanOptions {
    pub project: String,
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
    path_with_namespace: String,
    clone_url: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct GitlabState {
    project: String,
    workdir: PathBuf,
    fetched_origin: bool,
    next_forks_page: u32,
    forks_enumerated: bool,
    discovered_forks: Vec<ForkInfo>,
    fetched_forks: Vec<String>,
}

impl GitlabState {
    fn new(project: String, workdir: PathBuf) -> Self {
        GitlabState {
            project,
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
    std::env::var("GITLAB_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("GL_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}

pub fn parse_project_path(spec: &str) -> Result<String> {
    let trimmed = spec.trim().trim_matches('/').trim_end_matches(".git");
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() < 2 {
        bail!("invalid GitLab project `{spec}`: expected GROUP/PROJECT");
    }
    let valid = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !parts.iter().all(|p| valid(p)) {
        bail!("invalid GitLab project `{spec}`: expected GROUP/PROJECT");
    }
    Ok(trimmed.to_string())
}

pub fn scan_gitlab(opts: GitlabScanOptions) -> Result<ScanResult> {
    let project = parse_project_path(&opts.project)?;
    let token = opts.token.as_deref().filter(|s| !s.is_empty());

    let mut _temp_guard: Option<tempfile::TempDir> = None;
    let mut state = match &opts.state_file {
        Some(path) if path.exists() => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read state file {}", path.display()))?;
            let loaded: GitlabState = serde_json::from_str(&text)
                .with_context(|| format!("cannot parse state file {}", path.display()))?;
            if loaded.project != project {
                bail!(
                    "state file {} belongs to `{}` (requested `{}`)",
                    path.display(),
                    loaded.project,
                    project
                );
            }
            loaded
        }
        Some(path) => {
            let workdir = path.with_extension("swordfish.git");
            GitlabState::new(project.clone(), workdir)
        }
        None => {
            let tmp = tempfile::tempdir().context("cannot create temporary workspace")?;
            let workdir = tmp.path().join("repo.git");
            _temp_guard = Some(tmp);
            GitlabState::new(project.clone(), workdir)
        }
    };

    let state_path = opts.state_file.as_deref();
    let mut warnings = Vec::new();
    let git_base = opts.git_base.trim_end_matches('/');
    let api_base = opts.api_base.trim_end_matches('/');
    let origin_url = format!("{git_base}/{project}.git");

    ensure_bare_repo(&state.workdir, &origin_url)?;

    if !state.fetched_origin {
        fetch_origin_and_mrs(&state.workdir, &origin_url, token, &mut warnings)?;
        state.fetched_origin = true;
        state.save(state_path)?;
    }

    if opts.include_forks {
        if !state.forks_enumerated {
            enumerate_forks(
                api_base,
                git_base,
                &project,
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
    result.repository = PathBuf::from(format!("gitlab:{project}"));
    result.warnings.extend(warnings);
    Ok(result)
}

fn ensure_bare_repo(workdir: &Path, origin_url: &str) -> Result<()> {
    if !workdir.join("HEAD").exists() {
        std::fs::create_dir_all(workdir)
            .with_context(|| format!("cannot create bare repo dir {}", workdir.display()))?;
        run_git(workdir, &["init", "--bare", "--quiet"], None).context("git init --bare failed")?;
    }
    let _ = run_git(workdir, &["config", "remote.origin.url", origin_url], None);
    let _ = run_git(workdir, &["config", "remote.forks.url", origin_url], None);
    Ok(())
}

fn fetch_origin_and_mrs(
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

    if let Ok(symref) = run_git_stdout(
        workdir,
        &["ls-remote", "--symref", origin_url, "HEAD"],
        token,
    ) {
        for line in symref.lines() {
            if let Some(rest) = line.strip_prefix("ref: ") {
                if let Some((target, sym)) = rest.split_once('\t') {
                    if sym.trim() == "HEAD" {
                        if let Some(branch) = target.trim().strip_prefix("refs/heads/") {
                            let remote_ref = format!("refs/remotes/origin/{branch}");
                            let _ = run_git(workdir, &["symbolic-ref", "HEAD", &remote_ref], None);
                        }
                    }
                }
            }
        }
    }

    let refspec = "+refs/merge-requests/*/head:refs/merge-requests/*/head";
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
            warnings.push(format!("could not fetch MR refs ({refspec}): {msg}"));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ApiFork {
    path_with_namespace: String,
    http_url_to_repo: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn enumerate_forks(
    api_base: &str,
    git_base: &str,
    project: &str,
    token: Option<&str>,
    max_forks: usize,
    state: &mut GitlabState,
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

    let encoded = project.replace('/', "%2F");
    loop {
        let page = state.next_forks_page.max(1);
        let url = format!("{api_base}/api/v4/projects/{encoded}/forks?per_page=100&page={page}");
        let mut req = agent.get(&url).header(
            "User-Agent",
            &format!("swordfish/{}", env!("CARGO_PKG_VERSION")),
        );
        if let Some(t) = token {
            req = req.header("PRIVATE-TOKEN", t);
        }

        let mut resp = req
            .call()
            .with_context(|| format!("GitLab API request failed for {project} forks"))?;
        let status = resp.status().as_u16();
        let remaining = resp
            .headers()
            .get("ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        if status == 429 || (status == 403 && remaining == Some(0)) {
            state.save(state_path)?;
            let hint = match state_path {
                Some(p) => format!(" Re-run with `--state {}` to resume.", p.display()),
                None => " Pass `--state FILE` to save progress and resume later.".to_string(),
            };
            bail!("GitLab API rate limit hit.{hint}");
        }
        if status == 404 {
            warnings.push(format!(
                "GitLab API returned 404 for {project} forks; skipping fork enumeration"
            ));
            state.forks_enumerated = true;
            state.save(state_path)?;
            return Ok(());
        }
        if status != 200 {
            state.save(state_path)?;
            bail!("GitLab API returned HTTP {status} when listing forks for {project}");
        }

        let body = resp
            .body_mut()
            .read_to_string()
            .context("failed to read GitLab API response body")?;
        let forks: Vec<ApiFork> =
            serde_json::from_str(&body).context("failed to parse GitLab forks JSON")?;
        let count = forks.len();
        for f in forks {
            if state.discovered_forks.len() >= max_forks {
                break;
            }
            if state
                .discovered_forks
                .iter()
                .any(|e| e.path_with_namespace == f.path_with_namespace)
            {
                continue;
            }
            let clone_url = f
                .http_url_to_repo
                .unwrap_or_else(|| format!("{git_base}/{}.git", f.path_with_namespace));
            state.discovered_forks.push(ForkInfo {
                path_with_namespace: f.path_with_namespace,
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
    state: &mut GitlabState,
    state_path: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let forks = state.discovered_forks.clone();
    for fork in forks {
        if state.fetched_forks.contains(&fork.path_with_namespace) {
            continue;
        }
        let refspec = format!(
            "+refs/heads/*:refs/remotes/forks/{}/*",
            fork.path_with_namespace
        );
        if let Err(e) = run_git(
            &state.workdir,
            &["fetch", "--no-tags", "--quiet", &fork.clone_url, &refspec],
            token,
        ) {
            warnings.push(format!("skipping fork {}: {e}", fork.path_with_namespace));
        }
        state.fetched_forks.push(fork.path_with_namespace);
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
        let encoded = base64_encode(format!("oauth2:{t}").as_bytes());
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
        .context("failed to execute `git`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("{}", sanitize(&stderr, token));
    }
    Ok(())
}

fn run_git_stdout(workdir: &Path, args: &[&str], token: Option<&str>) -> Result<String> {
    let out = git_command(workdir, args, token)
        .output()
        .context("failed to execute `git`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("{}", sanitize(&stderr, token));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn sanitize(msg: &str, token: Option<&str>) -> String {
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
    fn validates_gitlab_project_paths_including_subgroups() {
        assert_eq!(parse_project_path("group/proj").unwrap(), "group/proj");
        assert_eq!(
            parse_project_path("group/sub/proj.git").unwrap(),
            "group/sub/proj"
        );
        assert!(parse_project_path("onlyone").is_err());
        assert!(parse_project_path("../evil").is_err());
    }
}
