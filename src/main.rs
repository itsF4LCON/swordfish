use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use swordfish_git::diff::{
    diff_reports, load_baseline, load_report, render_diff_github_actions, render_diff_pretty,
};
use swordfish_git::github::{
    scan_github, token_from_env, GithubScanOptions, DEFAULT_API_BASE, DEFAULT_GIT_BASE,
    DEFAULT_MAX_FORKS,
};
use swordfish_git::gitlab::{
    scan_gitlab, token_from_env as gitlab_token_from_env, GitlabScanOptions,
    DEFAULT_GITLAB_API_BASE, DEFAULT_GITLAB_GIT_BASE,
};
use swordfish_git::html::render_html;
use swordfish_git::redact::fingerprint;
use swordfish_git::report::{render_pretty, Report};
use swordfish_git::rules::{discover_repo_config, RepoConfig, RuleSet};
use swordfish_git::sarif::render_sarif;
use swordfish_git::scan::now_unix;
use swordfish_git::verify::{require_scope_path, verify_findings, VerifyEndpoints};
use swordfish_git::{
    scan, scan_directory, scan_staged, trace, ScanOptions, ScanResult, TraceFormat, TraceOptions,
    DEFAULT_MAX_BLOB_SIZE,
};

const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;

#[derive(Parser)]
#[command(
    name = "swordfish",
    version,
    about = "Hunt secrets in git history and tell the story of each leak",
    after_help = "Exit codes: 0 = no findings, 1 = findings, 2 = error.\n`swordfish scan` is read-only and offline; `swordfish github` is opt-in network access."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a local git repository or directory (read-only, offline)
    Scan(ScanArgs),
    /// Trace secrets from Gitleaks, Betterleaks, TruffleHog, Kingfisher, SARIF, or raw input through git history
    Trace(TraceArgs),
    /// Scan a GitHub repository including PR refs and fork networks (opt-in network)
    Github(GithubArgs),
    /// Scan a GitLab project including MR refs and fork networks (opt-in network)
    Gitlab(GitlabArgs),
    /// Diff two JSON scan reports (used in CI to warn on removed-but-in-history keys)
    Diff(DiffArgs),
    /// List active detection rules (built-in + custom)
    Rules(RulesArgs),
}

#[derive(clap::Args)]
struct CommonArgs {
    #[arg(long, value_enum, default_value_t = Format::Pretty)]
    format: Format,

    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,

    #[arg(long, value_name = "N")]
    max_blob_size: Option<u64>,

    #[arg(long)]
    show_secrets: bool,

    /// Only scan commits reachable from refs (skip reflog and dangling objects)
    #[arg(long)]
    refs_only: bool,

    /// Opt-in live secret verification against provider APIs (requires --verify-scope)
    #[arg(long)]
    verify: bool,

    /// TOML file listing repositories authorised for live verification (fail-closed)
    #[arg(long, value_name = "FILE")]
    verify_scope: Option<PathBuf>,

    /// Suppress findings whose fingerprints appear in a baseline JSON, TOML, or line-delimited file
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
}

#[derive(clap::Args)]
struct DiffArgs {
    /// Previous JSON report
    before: PathBuf,
    /// Current JSON report
    after: PathBuf,
    #[arg(long, value_enum, default_value_t = DiffFormat::Pretty)]
    format: DiffFormat,
}

#[derive(Clone, Copy, ValueEnum)]
enum DiffFormat {
    Pretty,
    Json,
    GithubActions,
}

#[derive(clap::Args)]
struct RulesArgs {
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = RulesFormat::Pretty)]
    format: RulesFormat,
}

#[derive(Clone, Copy, ValueEnum)]
enum RulesFormat {
    Pretty,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum TraceFrom {
    Auto,
    Gitleaks,
    Betterleaks,
    Trufflehog,
    Kingfisher,
    Sarif,
    Raw,
}

impl From<TraceFrom> for TraceFormat {
    fn from(v: TraceFrom) -> Self {
        match v {
            TraceFrom::Auto => TraceFormat::Auto,
            TraceFrom::Gitleaks => TraceFormat::Gitleaks,
            TraceFrom::Betterleaks => TraceFormat::Betterleaks,
            TraceFrom::Trufflehog => TraceFormat::Trufflehog,
            TraceFrom::Kingfisher => TraceFormat::Kingfisher,
            TraceFrom::Sarif => TraceFormat::Sarif,
            TraceFrom::Raw => TraceFormat::Raw,
        }
    }
}

#[derive(clap::Args)]
struct TraceArgs {
    /// Git repository path to reconstruct timelines in
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Input format: auto-detect, gitleaks, betterleaks, trufflehog, kingfisher, sarif, or raw
    #[arg(long, value_enum, default_value_t = TraceFrom::Auto)]
    from: TraceFrom,

    /// Read report or raw secrets from FILE instead of stdin (avoids shell history leaks)
    #[arg(short, long, value_name = "FILE")]
    input: Option<PathBuf>,

    /// Fail with exit code 2 if any imported finding has a missing or redacted secret
    #[arg(long)]
    strict: bool,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(clap::Args)]
struct ScanArgs {
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Scan only blobs staged in the git index (fast pre-commit hook mode)
    #[arg(long)]
    staged: bool,

    /// Scan a plain directory tree (non-git or working tree) instead of git history
    #[arg(long)]
    dir: bool,

    /// Ignore any `.swordfish.toml` configuration file in the repository
    #[arg(long)]
    no_config: bool,

    /// Explicitly trust `.swordfish.toml` inside the scanned repository (required in CI)
    #[arg(long)]
    trust_repo_config: bool,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(clap::Args)]
struct GithubArgs {
    /// Repository in OWNER/REPO format
    repo: String,

    /// Skip fork network enumeration via the GitHub API
    #[arg(long)]
    no_forks: bool,

    /// Maximum number of forks to fetch
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_FORKS)]
    max_forks: usize,

    /// Save and resume progress across rate limits or interruptions
    #[arg(long, value_name = "FILE")]
    state: Option<PathBuf>,

    /// Override the GitHub API base URL (e.g. for GitHub Enterprise)
    #[arg(long, value_name = "URL", default_value = DEFAULT_API_BASE)]
    api_base: String,

    /// Override the Git clone base URL
    #[arg(long, value_name = "URL", default_value = DEFAULT_GIT_BASE)]
    git_base: String,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(clap::Args)]
struct GitlabArgs {
    /// Project in GROUP/PROJECT (or GROUP/SUBGROUP/PROJECT) format
    project: String,

    /// Skip fork network enumeration via the GitLab API
    #[arg(long)]
    no_forks: bool,

    /// Maximum number of forks to fetch
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_FORKS)]
    max_forks: usize,

    /// Save and resume progress across rate limits or interruptions
    #[arg(long, value_name = "FILE")]
    state: Option<PathBuf>,

    /// Override the GitLab API base URL (e.g. for self-hosted GitLab)
    #[arg(long, value_name = "URL", default_value = DEFAULT_GITLAB_API_BASE)]
    api_base: String,

    /// Override the Git clone base URL
    #[arg(long, value_name = "URL", default_value = DEFAULT_GITLAB_GIT_BASE)]
    git_base: String,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Pretty,
    Json,
    Html,
    Sarif,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Trace(args) => run_trace(args),
        Command::Github(args) => run_github(args),
        Command::Gitlab(args) => run_gitlab(args),
        Command::Diff(args) => run_diff(args),
        Command::Rules(args) => run_rules(args),
    };
    match res {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("swordfish: error: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn load_rules(common: &CommonArgs, repo_cfg: Option<&RepoConfig>) -> anyhow::Result<RuleSet> {
    let mut rules = RuleSet::builtin();
    if let Some(cfg) = repo_cfg {
        rules.extend(cfg.rules.clone());
    }
    if let Some(path) = &common.rules {
        let extra = RuleSet::builtin_with_file(path)?;
        rules.extend(extra);
    }
    if common.show_secrets {
        eprintln!(
            "swordfish: warning: --show-secrets prints secrets in full; do not share this output"
        );
    }
    Ok(rules)
}

fn run_scan(args: ScanArgs) -> anyhow::Result<u8> {
    let scope_path = require_scope_path(args.common.verify, args.common.verify_scope.as_deref())?;
    let in_ci = std::env::var_os("CI").is_some();
    let repo_cfg = if args.no_config {
        None
    } else if let Some(cfg_path) = discover_repo_config(&args.path) {
        if in_ci && !args.trust_repo_config {
            eprintln!(
                "swordfish: warning: ignoring repo config {} in CI (pass --trust-repo-config to opt in)",
                cfg_path.display()
            );
            None
        } else {
            eprintln!(
                "swordfish: warning: loading repo config {} (pass --no-config to ignore)",
                cfg_path.display()
            );
            Some(RepoConfig::load(&cfg_path)?)
        }
    } else {
        None
    };

    let baseline_path = args.common.baseline.clone().or_else(|| {
        repo_cfg.as_ref().and_then(|cfg| {
            cfg.scan.baseline.as_ref().map(|rel| {
                if rel.is_absolute() {
                    rel.clone()
                } else {
                    cfg.path
                        .parent()
                        .map_or_else(|| rel.clone(), |dir| dir.join(rel))
                }
            })
        })
    });
    let baseline = baseline_path.as_deref().map(load_baseline).transpose()?;
    let rules = load_rules(&args.common, repo_cfg.as_ref())?;
    let max_blob_size = args
        .common
        .max_blob_size
        .or_else(|| repo_cfg.as_ref().and_then(|c| c.scan.max_blob_size))
        .unwrap_or(DEFAULT_MAX_BLOB_SIZE);
    let refs_only = args.common.refs_only
        || repo_cfg
            .as_ref()
            .and_then(|c| c.scan.refs_only)
            .unwrap_or(false);

    let now = now_unix();
    let opts = ScanOptions {
        path: args.path,
        rules,
        max_blob_size,
        now,
        refs_only,
    };
    let mut result = if args.dir {
        scan_directory(opts)?
    } else if args.staged {
        scan_staged(opts)?
    } else {
        scan(opts)?
    };
    if let Some(cfg) = &repo_cfg {
        if !cfg.rules.global.is_empty() && result.stats.skipped_allowlisted > 0 {
            result.warnings.push(format!(
                "repo config {} allowlists suppressed {} blob(s)",
                cfg.path.display(),
                result.stats.skipped_allowlisted
            ));
        }
    }
    apply_baseline(&mut result, baseline.as_ref());
    maybe_verify(&mut result, scope_path)?;
    emit_output(&result, &args.common, now)
}

fn run_trace(args: TraceArgs) -> anyhow::Result<u8> {
    let scope_path = require_scope_path(args.common.verify, args.common.verify_scope.as_deref())?;
    let baseline = args
        .common
        .baseline
        .as_deref()
        .map(load_baseline)
        .transpose()?;
    if args.common.show_secrets {
        eprintln!(
            "swordfish: warning: --show-secrets prints secrets in full; do not share this output"
        );
    }

    let input = match args.input.as_deref() {
        Some(p) if p.as_os_str() != "-" => std::fs::read_to_string(p)
            .map_err(|e| anyhow::anyhow!("cannot read trace input {}: {e}", p.display()))?,
        _ => {
            if std::io::stdin().is_terminal() {
                anyhow::bail!(
                    "no trace input on stdin; pipe a Gitleaks/TruffleHog report or pass --input <FILE>"
                );
            }
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            buf
        }
    };

    let now = now_unix();
    let mut result = trace(TraceOptions {
        path: args.path,
        input,
        format: args.from.into(),
        max_blob_size: args.common.max_blob_size.unwrap_or(DEFAULT_MAX_BLOB_SIZE),
        now,
        refs_only: args.common.refs_only,
        strict: args.strict,
    })?;
    let had_findings_before_baseline = !result.findings.is_empty();
    apply_baseline(&mut result, baseline.as_ref());
    maybe_verify(&mut result, scope_path)?;
    if result.findings.is_empty()
        && !had_findings_before_baseline
        && matches!(args.common.format, Format::Pretty)
    {
        for w in &result.warnings {
            eprintln!("swordfish: warning: {w}");
        }
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(
            stdout,
            "swordfish trace: upstream report contained 0 findings; nothing to trace."
        );
        return Ok(0);
    }
    emit_output(&result, &args.common, now)
}

fn run_github(args: GithubArgs) -> anyhow::Result<u8> {
    let scope_path = require_scope_path(args.common.verify, args.common.verify_scope.as_deref())?;
    let baseline = args
        .common
        .baseline
        .as_deref()
        .map(load_baseline)
        .transpose()?;
    let rules = load_rules(&args.common, None)?;
    let now = now_unix();
    let mut result = scan_github(GithubScanOptions {
        repo: args.repo,
        rules,
        max_blob_size: args.common.max_blob_size.unwrap_or(DEFAULT_MAX_BLOB_SIZE),
        now,
        refs_only: args.common.refs_only,
        include_forks: !args.no_forks,
        max_forks: args.max_forks,
        state_file: args.state,
        api_base: args.api_base,
        git_base: args.git_base,
        token: token_from_env(),
    })?;
    apply_baseline(&mut result, baseline.as_ref());
    maybe_verify(&mut result, scope_path)?;
    emit_output(&result, &args.common, now)
}

fn run_gitlab(args: GitlabArgs) -> anyhow::Result<u8> {
    let scope_path = require_scope_path(args.common.verify, args.common.verify_scope.as_deref())?;
    let baseline = args
        .common
        .baseline
        .as_deref()
        .map(load_baseline)
        .transpose()?;
    let rules = load_rules(&args.common, None)?;
    let now = now_unix();
    let mut result = scan_gitlab(GitlabScanOptions {
        project: args.project,
        rules,
        max_blob_size: args.common.max_blob_size.unwrap_or(DEFAULT_MAX_BLOB_SIZE),
        now,
        refs_only: args.common.refs_only,
        include_forks: !args.no_forks,
        max_forks: args.max_forks,
        state_file: args.state,
        api_base: args.api_base,
        git_base: args.git_base,
        token: gitlab_token_from_env(),
    })?;
    apply_baseline(&mut result, baseline.as_ref());
    maybe_verify(&mut result, scope_path)?;
    emit_output(&result, &args.common, now)
}

fn apply_baseline(result: &mut ScanResult, baseline: Option<&std::collections::HashSet<String>>) {
    let Some(fps) = baseline else {
        return;
    };
    result
        .findings
        .retain(|f| !fps.contains(&fingerprint(&f.secret)));
}

fn maybe_verify(
    result: &mut ScanResult,
    scope_path: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let Some(scope) = scope_path else {
        return Ok(());
    };
    // Fail-closed: only trust the canonical local path or the operator-supplied
    // `github:OWNER/REPO` / `gitlab:GROUP/PROJECT` target. Never trust remote URLs
    // read from the scanned repo's `.git/config`.
    let candidates = vec![result.repository.display().to_string()];
    let authorized = verify_findings(
        &mut result.findings,
        &result.rules,
        &candidates,
        scope,
        &VerifyEndpoints::default(),
    )?;
    if !authorized {
        result.warnings.push(format!(
            "live verification skipped (fail-closed): {} is not listed in {}",
            result.repository.display(),
            scope.display()
        ));
    }
    Ok(())
}

fn run_diff(args: DiffArgs) -> anyhow::Result<u8> {
    let before = load_report(&args.before)?;
    let after = load_report(&args.after)?;
    let diff = diff_reports(&before, &after);
    let rendered = match args.format {
        DiffFormat::Pretty => render_diff_pretty(&diff),
        DiffFormat::Json => serde_json::to_string_pretty(&diff)? + "\n",
        DiffFormat::GithubActions => render_diff_github_actions(&diff),
    };
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout
        .write_all(rendered.as_bytes())
        .and_then(|()| stdout.flush())
    {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            return Err(e.into());
        }
    }
    Ok(if diff.has_new_findings() {
        EXIT_FINDINGS
    } else {
        0
    })
}

fn run_rules(args: RulesArgs) -> anyhow::Result<u8> {
    let rules = match &args.rules {
        Some(path) => RuleSet::builtin_with_file(path)?,
        None => RuleSet::builtin(),
    };
    let rendered = match args.format {
        RulesFormat::Json => {
            let items: Vec<serde_json::Value> = rules
                .rules
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.id,
                        "description": r.description,
                        "keywords": r.keywords.len(),
                        "entropy": r.entropy,
                        "revoke_url": swordfish_git::remediate::revoke_url_for(&r.id),
                    })
                })
                .collect();
            serde_json::to_string_pretty(&items)? + "\n"
        }
        RulesFormat::Pretty => {
            let mut out = format!("swordfish active rules ({}):\n\n", rules.rules.len());
            for r in &rules.rules {
                out.push_str(&format!("  {:<28} {}\n", r.id, r.description));
            }
            out
        }
    };
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(rendered.as_bytes());
    Ok(0)
}

fn emit_output(result: &ScanResult, common: &CommonArgs, now: i64) -> anyhow::Result<u8> {
    for w in &result.warnings {
        eprintln!("swordfish: warning: {w}");
    }

    let report = Report::new(result, common.show_secrets, now);
    let rendered = match common.format {
        Format::Json => report.to_json() + "\n",
        Format::Pretty => {
            let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            render_pretty(&report, result.history_start, now, color)
        }
        Format::Html => render_html(
            &report,
            result.history_start,
            now,
            &result.public_remotes,
            common.show_secrets,
        ),
        Format::Sarif => render_sarif(&report),
    };
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout
        .write_all(rendered.as_bytes())
        .and_then(|()| stdout.flush())
    {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            return Err(e.into());
        }
    }
    Ok(if report.findings.is_empty() {
        0
    } else {
        EXIT_FINDINGS
    })
}
