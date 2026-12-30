use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use swordfish_git::github::{
    scan_github, token_from_env, GithubScanOptions, DEFAULT_API_BASE, DEFAULT_GIT_BASE,
    DEFAULT_MAX_FORKS,
};
use swordfish_git::html::render_html;
use swordfish_git::report::{render_pretty, Report};
use swordfish_git::rules::RuleSet;
use swordfish_git::scan::now_unix;
use swordfish_git::{scan, ScanOptions, ScanResult, DEFAULT_MAX_BLOB_SIZE};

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
    /// Scan a local git repository (read-only, offline)
    Scan(ScanArgs),
    /// Scan a GitHub repository including PR refs and fork networks (opt-in network)
    Github(GithubArgs),
}

#[derive(clap::Args)]
struct CommonArgs {
    #[arg(long, value_enum, default_value_t = Format::Pretty)]
    format: Format,

    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,

    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_BLOB_SIZE)]
    max_blob_size: u64,

    #[arg(long)]
    show_secrets: bool,

    /// Only scan commits reachable from refs (skip reflog and dangling objects)
    #[arg(long)]
    refs_only: bool,
}

#[derive(clap::Args)]
struct ScanArgs {
    #[arg(default_value = ".")]
    path: PathBuf,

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

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Pretty,
    Json,
    Html,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Github(args) => run_github(args),
    };
    match res {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("swordfish: error: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn load_rules(common: &CommonArgs) -> anyhow::Result<RuleSet> {
    let rules = match &common.rules {
        Some(path) => RuleSet::builtin_with_file(path)?,
        None => RuleSet::builtin(),
    };
    if common.show_secrets {
        eprintln!(
            "swordfish: warning: --show-secrets prints secrets in full; do not share this output"
        );
    }
    Ok(rules)
}

fn run_scan(args: ScanArgs) -> anyhow::Result<u8> {
    let rules = load_rules(&args.common)?;
    let now = now_unix();
    let result = scan(ScanOptions {
        path: args.path,
        rules,
        max_blob_size: args.common.max_blob_size,
        now,
        refs_only: args.common.refs_only,
    })?;
    emit_output(&result, &args.common, now)
}

fn run_github(args: GithubArgs) -> anyhow::Result<u8> {
    let rules = load_rules(&args.common)?;
    let now = now_unix();
    let result = scan_github(GithubScanOptions {
        repo: args.repo,
        rules,
        max_blob_size: args.common.max_blob_size,
        now,
        refs_only: args.common.refs_only,
        include_forks: !args.no_forks,
        max_forks: args.max_forks,
        state_file: args.state,
        api_base: args.api_base,
        git_base: args.git_base,
        token: token_from_env(),
    })?;
    emit_output(&result, &args.common, now)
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
