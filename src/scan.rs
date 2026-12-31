use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::{Context, Result};
use gix::bstr::BString;
use gix::ObjectId;
use rayon::prelude::*;

use crate::detect::{BlobScan, Detector};
use crate::history::{self, Graph, TreeDiffer};
use crate::rules::RuleSet;
use crate::timeline::{self, Finding, Hit, Interned, SecretDef};

pub const DEFAULT_MAX_BLOB_SIZE: u64 = 1024 * 1024;

const DIFF_BATCH: usize = 2048;
const OBJECT_CACHE_BYTES: usize = 32 * 1024 * 1024;

pub struct ScanOptions {
    pub path: PathBuf,
    pub rules: RuleSet,
    pub max_blob_size: u64,
    pub now: i64,
    pub refs_only: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub refs: usize,
    pub commits: usize,
    pub unique_blobs: usize,
    pub orphan_blobs: usize,
    pub scanned_blobs: usize,
    pub skipped_binary: usize,
    pub skipped_too_large: usize,
    pub skipped_allowlisted: usize,
    pub skipped_missing: usize,
    pub elapsed_ms: u128,
}

pub struct ScanResult {
    pub repository: PathBuf,
    pub head: Option<String>,
    pub history_start: Option<i64>,
    pub public_remotes: HashSet<String>,
    pub remote_urls: Vec<String>,
    pub stats: Stats,
    pub findings: Vec<Finding>,
    pub rules: RuleSet,
    pub warnings: Vec<String>,
}

enum BlobOutcome {
    NotNeeded,
    Binary,
    TooLarge,
    Missing,
    Hits(Vec<crate::detect::RawHit>),
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub fn scan(opts: ScanOptions) -> Result<ScanResult> {
    let started = Instant::now();
    let repo = open_repo(&opts.path)?;
    let repository = repo
        .workdir()
        .unwrap_or_else(|| repo.git_dir())
        .to_path_buf();
    let repository = repository.canonicalize().unwrap_or(repository);

    let (public_remotes, remote_urls) = collect_remotes(&repo);
    let graph = history::load_graph(&repo, !opts.refs_only)?;
    let shared = repo.into_sync();
    let missing = AtomicUsize::new(0);

    let interned = diff_all(&shared, &graph, &missing)?;
    let orphan_blobs = interned.blobs.len() - interned.orphan_blob_start;

    let path_ok: Vec<bool> = interned
        .paths
        .iter()
        .map(|p| !opts.rules.path_globally_allowlisted(p))
        .collect();
    let mut needed = vec![false; interned.blobs.len()];
    for changes in &interned.changes {
        for &(path, blob) in changes {
            if let Some(b) = blob {
                needed[b as usize] |= path_ok[path as usize];
            }
        }
    }
    for flag in &mut needed[interned.orphan_blob_start..] {
        *flag = true;
    }

    let detector = Detector::new(opts.rules);
    let max = opts.max_blob_size;
    let outcomes: Vec<BlobOutcome> = interned
        .blobs
        .par_iter()
        .zip(needed.par_iter())
        .map_init(
            || thread_repo(&shared),
            |repo, (&id, &needed)| {
                if !needed {
                    return BlobOutcome::NotNeeded;
                }
                scan_blob(repo, &detector, id, max)
            },
        )
        .collect();

    let mut stats = Stats {
        refs: graph.ref_count(),
        commits: graph.commits.len(),
        unique_blobs: interned.blobs.len(),
        orphan_blobs,
        ..Stats::default()
    };
    let mut secret_index: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut secrets: Vec<SecretDef> = Vec::new();
    let mut blob_hits: Vec<Vec<Hit>> = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        let mut hits = Vec::new();
        match outcome {
            BlobOutcome::NotNeeded => stats.skipped_allowlisted += 1,
            BlobOutcome::Binary => stats.skipped_binary += 1,
            BlobOutcome::TooLarge => stats.skipped_too_large += 1,
            BlobOutcome::Missing => stats.skipped_missing += 1,
            BlobOutcome::Hits(raw) => {
                stats.scanned_blobs += 1;
                for h in raw {
                    let id = *secret_index.entry(h.secret.clone()).or_insert_with(|| {
                        secrets.push(SecretDef {
                            value: h.secret,
                            rule: h.rule,
                        });
                        (secrets.len() - 1) as u32
                    });
                    let def = &mut secrets[id as usize];
                    def.rule = def.rule.min(h.rule);
                    match hits.iter_mut().find(|x: &&mut Hit| x.secret == id) {
                        Some(existing) => existing.line = existing.line.min(h.line),
                        None => hits.push(Hit {
                            secret: id,
                            rule: h.rule,
                            line: h.line,
                        }),
                    }
                }
            }
        }
        blob_hits.push(hits);
    }
    stats.skipped_missing += missing.load(Ordering::Relaxed) + graph.missing_parents;

    let rules = detector.rules().clone();
    let mut findings = timeline::build(&graph, &interned, &blob_hits, &secrets, &rules, opts.now);
    append_commit_message_findings(&graph, &detector, &rules, opts.now, &mut findings);
    findings.sort_by(|a, b| {
        let key = |f: &Finding| {
            (
                f.introduced.is_none(),
                f.introduced.as_ref().map(|e| e.time),
            )
        };
        key(a).cmp(&key(b)).then_with(|| {
            crate::redact::fingerprint(&a.secret).cmp(&crate::redact::fingerprint(&b.secret))
        })
    });

    let mut warnings = rules.warnings.clone();
    warnings.extend(graph.warnings.iter().cloned());
    stats.elapsed_ms = started.elapsed().as_millis();
    Ok(ScanResult {
        repository,
        head: graph.head_name.clone(),
        history_start: graph.commits.iter().map(|c| c.time).min(),
        public_remotes,
        remote_urls,
        stats,
        findings,
        rules,
        warnings,
    })
}

/// Scan only blobs staged in the git index (fast pre-commit hook mode).
pub fn scan_staged(opts: ScanOptions) -> Result<ScanResult> {
    let started = Instant::now();
    let repo = open_repo(&opts.path)?;
    let repository = repo
        .workdir()
        .unwrap_or_else(|| repo.git_dir())
        .to_path_buf();
    let repository = repository.canonicalize().unwrap_or(repository);

    let (public_remotes, remote_urls) = collect_remotes(&repo);
    let head = repo
        .head()
        .ok()
        .and_then(|h| h.referent_name().map(|n| n.as_bstr().to_string()));

    let index = repo
        .index_or_empty()
        .context("cannot read git index for --staged scan")?;
    let mut staged_entries: Vec<(BString, ObjectId)> = Vec::new();
    let mut blob_ids: HashMap<ObjectId, usize> = HashMap::new();
    let mut unique_blobs: Vec<ObjectId> = Vec::new();
    let mut needed: Vec<bool> = Vec::new();

    for entry in index.entries() {
        let mode = entry.mode;
        if mode != gix::index::entry::Mode::FILE && mode != gix::index::entry::Mode::FILE_EXECUTABLE
        {
            continue;
        }
        let path: BString = entry.path(&index).to_owned();
        let oid = entry.id;
        let path_ok = !opts.rules.path_globally_allowlisted(path.as_slice());
        let idx = *blob_ids.entry(oid).or_insert_with(|| {
            let i = unique_blobs.len();
            unique_blobs.push(oid);
            needed.push(false);
            i
        });
        needed[idx] |= path_ok;
        staged_entries.push((path, oid));
    }

    let shared = repo.into_sync();
    let detector = Detector::new(opts.rules);
    let max = opts.max_blob_size;
    let outcomes: Vec<BlobOutcome> = unique_blobs
        .par_iter()
        .zip(needed.par_iter())
        .map_init(
            || thread_repo(&shared),
            |repo, (&id, &needed)| {
                if !needed {
                    return BlobOutcome::NotNeeded;
                }
                scan_blob(repo, &detector, id, max)
            },
        )
        .collect();

    let mut stats = Stats {
        unique_blobs: unique_blobs.len(),
        ..Stats::default()
    };
    let mut blob_raw_hits: Vec<Vec<crate::detect::RawHit>> = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        match outcome {
            BlobOutcome::NotNeeded => {
                stats.skipped_allowlisted += 1;
                blob_raw_hits.push(Vec::new());
            }
            BlobOutcome::Binary => {
                stats.skipped_binary += 1;
                blob_raw_hits.push(Vec::new());
            }
            BlobOutcome::TooLarge => {
                stats.skipped_too_large += 1;
                blob_raw_hits.push(Vec::new());
            }
            BlobOutcome::Missing => {
                stats.skipped_missing += 1;
                blob_raw_hits.push(Vec::new());
            }
            BlobOutcome::Hits(raw) => {
                stats.scanned_blobs += 1;
                blob_raw_hits.push(raw);
            }
        }
    }

    let rules = detector.rules().clone();
    let mut by_secret: HashMap<Vec<u8>, (usize, Vec<timeline::Location>)> = HashMap::new();
    for (path, oid) in staged_entries {
        if rules.path_globally_allowlisted(path.as_slice()) {
            continue;
        }
        let idx = blob_ids[&oid];
        let path_str = String::from_utf8_lossy(path.as_slice()).into_owned();
        for h in &blob_raw_hits[idx] {
            if !rules.rules[h.rule].applies_to_path(path.as_slice()) {
                continue;
            }
            let entry = by_secret
                .entry(h.secret.clone())
                .or_insert_with(|| (h.rule, Vec::new()));
            entry.0 = entry.0.min(h.rule);
            let loc = timeline::Location {
                path: Some(path_str.clone()),
                blob: oid,
                line: h.line,
            };
            if !entry.1.contains(&loc) {
                entry.1.push(loc);
            }
        }
    }

    let mut findings: Vec<Finding> = by_secret
        .into_iter()
        .map(|(secret, (rule, mut locations))| {
            locations.sort();
            Finding {
                secret,
                rule,
                status: timeline::Status::Staged,
                reachable_via: timeline::ReachableVia::Staged,
                introduced: None,
                removed: None,
                exposure_days: None,
                refs: Vec::new(),
                reflogs: Vec::new(),
                locations,
                verification: None,
            }
        })
        .collect();
    findings.sort_by(|a, b| {
        crate::redact::fingerprint(&a.secret).cmp(&crate::redact::fingerprint(&b.secret))
    });

    let warnings = rules.warnings.clone();
    stats.elapsed_ms = started.elapsed().as_millis();
    Ok(ScanResult {
        repository,
        head,
        history_start: None,
        public_remotes,
        remote_urls,
        stats,
        findings,
        rules,
        warnings,
    })
}

/// Scan a plain directory tree (non-git or working tree) in parallel.
pub fn scan_directory(opts: ScanOptions) -> Result<ScanResult> {
    let started = Instant::now();
    let root_canon = opts.path.canonicalize().ok();
    let root = root_canon.clone().unwrap_or_else(|| opts.path.clone());
    if !root.exists() {
        anyhow::bail!("path does not exist: {}", opts.path.display());
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if root.is_file() {
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| root.display().to_string());
        files.push((name, root.clone()));
    } else {
        let mut visited = HashSet::new();
        visited.insert(root.clone());
        collect_dir_files(
            &root,
            root_canon.as_deref(),
            &root,
            0,
            &mut visited,
            &mut files,
        );
    }

    let detector = Detector::new(opts.rules);
    let max = opts.max_blob_size;
    let rules_ref = detector.rules();

    enum FileOutcome {
        Allowlisted,
        TooLarge,
        Binary,
        Unreadable,
        Hits(String, ObjectId, Vec<crate::detect::RawHit>),
    }

    let outcomes: Vec<FileOutcome> = files
        .par_iter()
        .map(|(rel, abs)| {
            if rules_ref.path_globally_allowlisted(rel.as_bytes()) {
                return FileOutcome::Allowlisted;
            }
            let Ok(meta) = std::fs::metadata(abs) else {
                return FileOutcome::Unreadable;
            };
            if meta.len() > max {
                return FileOutcome::TooLarge;
            }
            let Ok(bytes) = std::fs::read(abs) else {
                return FileOutcome::Unreadable;
            };
            match detector.scan(&bytes) {
                BlobScan::Binary => FileOutcome::Binary,
                BlobScan::Hits(raw) => {
                    let oid = gix::objs::compute_hash(
                        gix::hash::Kind::Sha1,
                        gix::objs::Kind::Blob,
                        &bytes,
                    )
                    .unwrap_or_else(|_| ObjectId::empty_blob(gix::hash::Kind::Sha1));
                    FileOutcome::Hits(rel.clone(), oid, raw)
                }
            }
        })
        .collect();

    let mut stats = Stats {
        unique_blobs: files.len(),
        ..Stats::default()
    };
    let rules = detector.rules().clone();
    let mut by_secret: HashMap<Vec<u8>, (usize, Vec<timeline::Location>)> = HashMap::new();
    for outcome in outcomes {
        match outcome {
            FileOutcome::Allowlisted => stats.skipped_allowlisted += 1,
            FileOutcome::TooLarge => stats.skipped_too_large += 1,
            FileOutcome::Binary => stats.skipped_binary += 1,
            FileOutcome::Unreadable => stats.skipped_missing += 1,
            FileOutcome::Hits(rel, oid, raw) => {
                stats.scanned_blobs += 1;
                for h in raw {
                    if !rules.rules[h.rule].applies_to_path(rel.as_bytes()) {
                        continue;
                    }
                    let entry = by_secret
                        .entry(h.secret)
                        .or_insert_with(|| (h.rule, Vec::new()));
                    entry.0 = entry.0.min(h.rule);
                    let loc = timeline::Location {
                        path: Some(rel.clone()),
                        blob: oid,
                        line: h.line,
                    };
                    if !entry.1.contains(&loc) {
                        entry.1.push(loc);
                    }
                }
            }
        }
    }

    let mut findings: Vec<Finding> = by_secret
        .into_iter()
        .map(|(secret, (rule, mut locations))| {
            locations.sort();
            Finding {
                secret,
                rule,
                status: timeline::Status::Filesystem,
                reachable_via: timeline::ReachableVia::Filesystem,
                introduced: None,
                removed: None,
                exposure_days: None,
                refs: Vec::new(),
                reflogs: Vec::new(),
                locations,
                verification: None,
            }
        })
        .collect();
    findings.sort_by(|a, b| {
        crate::redact::fingerprint(&a.secret).cmp(&crate::redact::fingerprint(&b.secret))
    });

    let warnings = rules.warnings.clone();
    stats.elapsed_ms = started.elapsed().as_millis();
    Ok(ScanResult {
        repository: root,
        head: None,
        history_start: None,
        public_remotes: HashSet::new(),
        remote_urls: Vec::new(),
        stats,
        findings,
        rules,
        warnings,
    })
}

const MAX_DIR_DEPTH: usize = 128;

fn is_dir_junction_or_link(path: &Path) -> bool {
    #[cfg(windows)]
    {
        // On Windows, `FileType::is_symlink()` returns `false` for NTFS directory junctions
        // (`IO_REPARSE_TAG_MOUNT_POINT`), whereas `fs::read_link()` succeeds on both symlinks
        // and mount-point junctions (while failing on ordinary and OneDrive cloud directories).
        if std::fs::read_link(path).is_ok() {
            return true;
        }
    }
    #[cfg(not(windows))]
    let _ = path;
    false
}

fn collect_dir_files(
    root: &Path,
    root_canon: Option<&Path>,
    dir: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf)>,
) {
    if depth >= MAX_DIR_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        if ft.is_dir() {
            if matches!(
                name.to_string_lossy().as_ref(),
                ".git" | "node_modules" | "target" | ".venv" | "__pycache__"
            ) {
                continue;
            }
            if is_dir_junction_or_link(&path) {
                continue;
            }
            let key = match root_canon {
                Some(rc) => {
                    let Ok(canon) = path.canonicalize() else {
                        continue;
                    };
                    if !canon.starts_with(rc) {
                        continue;
                    }
                    canon
                }
                None => path.clone(),
            };
            if !visited.insert(key) {
                continue;
            }
            collect_dir_files(root, root_canon, &path, depth + 1, visited, out);
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

fn append_commit_message_findings(
    graph: &Graph,
    detector: &Detector,
    rules: &RuleSet,
    now: i64,
    findings: &mut Vec<Finding>,
) {
    if graph.commits.is_empty() {
        return;
    }
    let msg_hits: Vec<(usize, Vec<crate::detect::RawHit>)> = graph
        .commits
        .par_iter()
        .enumerate()
        .filter_map(|(ci, c)| {
            if c.message.is_empty() {
                return None;
            }
            let BlobScan::Hits(raw) = detector.scan(&c.message) else {
                return None;
            };
            let filtered: Vec<_> = raw
                .into_iter()
                .filter(|h| {
                    let r = &rules.rules[h.rule];
                    r.path.is_none()
                        && !matches!(
                            r.id.as_str(),
                            "generic-api-key"
                                | "generic-password"
                                | "sql-cli-password"
                                | "cli-flag-token"
                        )
                })
                .collect();
            (!filtered.is_empty()).then_some((ci, filtered))
        })
        .collect();

    if msg_hits.is_empty() {
        return;
    }

    let mut existing: HashMap<Vec<u8>, usize> = findings
        .iter()
        .enumerate()
        .map(|(i, f)| (f.secret.clone(), i))
        .collect();

    type CommitMsgSecret = (usize, Vec<(usize, u32)>);
    // Group new commit-message secrets by value so duplicates across commits merge cleanly
    let mut new_secrets: HashMap<Vec<u8>, CommitMsgSecret> = HashMap::new();
    for (ci, hits) in msg_hits {
        let cid = graph.commits[ci].id;
        for h in hits {
            if let Some(&idx) = existing.get(&h.secret) {
                let loc = timeline::Location {
                    path: Some("<commit-message>".to_string()),
                    blob: cid,
                    line: h.line,
                };
                if !findings[idx].locations.contains(&loc) {
                    findings[idx].locations.push(loc);
                    findings[idx].locations.sort();
                }
            } else {
                let entry = new_secrets
                    .entry(h.secret)
                    .or_insert_with(|| (h.rule, Vec::new()));
                entry.0 = entry.0.min(h.rule);
                entry.1.push((ci, h.line));
            }
        }
    }

    for (secret, (rule, commits_and_lines)) in new_secrets {
        let commit_indices: Vec<u32> = commits_and_lines.iter().map(|&(ci, _)| ci as u32).collect();
        let &(intro_ci, intro_line) = commits_and_lines
            .iter()
            .min_by_key(|&&(ci, _)| (graph.commits[ci].time, graph.topo_pos[ci]))
            .expect("non-empty commit list");
        let intro_c = &graph.commits[intro_ci];
        let reach = timeline::descendants(graph, &commit_indices);
        let refs: Vec<String> = graph
            .tips
            .iter()
            .filter(|t| reach[t.commit as usize])
            .map(|t| t.name.clone())
            .collect();
        let mut reflogs: Vec<String> = if refs.is_empty() {
            graph
                .reflog_tips
                .iter()
                .filter(|t| reach[t.commit as usize])
                .map(|t| t.name.clone())
                .collect()
        } else {
            Vec::new()
        };
        reflogs.dedup();
        let (status, reachable_via) = if !refs.is_empty() {
            (
                timeline::Status::RemovedButInHistory,
                timeline::ReachableVia::Refs,
            )
        } else if !reflogs.is_empty() {
            (
                timeline::Status::UnreachableOnly,
                timeline::ReachableVia::Reflog,
            )
        } else {
            (
                timeline::Status::UnreachableOnly,
                timeline::ReachableVia::Dangling,
            )
        };
        let exposure_days = ((now - intro_c.time).max(0) as f64 / 86_400.0 * 100.0).round() / 100.0;
        let mut locations: Vec<timeline::Location> = commits_and_lines
            .into_iter()
            .map(|(ci, line)| timeline::Location {
                path: Some("<commit-message>".to_string()),
                blob: graph.commits[ci].id,
                line,
            })
            .collect();
        locations.sort();
        locations.dedup();

        existing.insert(secret.clone(), findings.len());
        findings.push(Finding {
            secret,
            rule,
            status,
            reachable_via,
            introduced: Some(timeline::Event {
                commit: intro_c.id,
                author_name: intro_c.author_name.clone(),
                author_email: intro_c.author_email.clone(),
                time: intro_c.time,
                path: "<commit-message>".to_string(),
                line: Some(intro_line),
            }),
            removed: None,
            exposure_days: Some(exposure_days),
            refs,
            reflogs,
            locations,
            verification: None,
        });
    }
}

pub(crate) fn collect_remotes(repo: &gix::Repository) -> (HashSet<String>, Vec<String>) {
    let mut public = HashSet::new();
    let mut urls = Vec::new();
    let config = repo.config_snapshot();
    if let Some(sections) = config.sections_by_name("remote") {
        for section in sections {
            let Some(name) = section.header().subsection_name() else {
                continue;
            };
            let Some(url) = section.value("url") else {
                continue;
            };
            let url_str = String::from_utf8_lossy(url.as_ref()).into_owned();
            if is_public_remote_url(&url_str) {
                public.insert(String::from_utf8_lossy(name.as_ref()).into_owned());
            }
            urls.push(url_str);
        }
    }
    (public, urls)
}

pub fn is_public_remote_url(url: &str) -> bool {
    let Some(host) = extract_host(url) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    matches!(
        host.as_str(),
        "github.com"
            | "gitlab.com"
            | "bitbucket.org"
            | "codeberg.org"
            | "git.sr.ht"
            | "sr.ht"
            | "gitea.com"
            | "sourceforge.net"
            | "git.code.sf.net"
    )
}

fn extract_host(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
        .or_else(|| trimmed.strip_prefix("git://"))
    {
        let authority = rest.split('/').next()?;
        let host_port = authority.rsplit('@').next()?;
        let host = host_port.split(':').next()?;
        return (!host.is_empty()).then_some(host);
    }
    // SCP-like syntax: git@github.com:owner/repo.git
    if !trimmed.contains("://") {
        if let Some((left, _right)) = trimmed.split_once(':') {
            if !left.contains('/') && !left.contains('\\') {
                let host = left.rsplit('@').next()?;
                return (!host.is_empty()).then_some(host);
            }
        }
    }
    None
}

pub(crate) fn open_repo(path: &Path) -> Result<gix::Repository> {
    gix::discover_opts(path, Default::default(), gix::open::Options::isolated())
        .with_context(|| format!("{} is not inside a git repository", path.display()))
}

pub(crate) fn thread_repo(shared: &gix::ThreadSafeRepository) -> gix::Repository {
    let mut repo = shared.to_thread_local();
    repo.object_cache_size_if_unset(OBJECT_CACHE_BYTES);
    repo
}

pub(crate) fn diff_all(
    shared: &gix::ThreadSafeRepository,
    graph: &Graph,
    missing: &AtomicUsize,
) -> Result<Interned> {
    let mut interned = Interned {
        changes: Vec::with_capacity(graph.commits.len()),
        ..Interned::default()
    };
    let mut path_ids: HashMap<BString, u32> = HashMap::new();
    let mut blob_ids: HashMap<ObjectId, u32> = HashMap::new();

    for batch in graph.commits.chunks(DIFF_BATCH) {
        let diffs: Vec<Vec<history::Change>> = batch
            .par_iter()
            .map_init(
                || thread_repo(shared),
                |repo, commit| {
                    let parent_tree = commit
                        .parents
                        .first()
                        .map(|&p| graph.commits[p as usize].tree);
                    TreeDiffer::new(repo, missing).diff(parent_tree, commit.tree)
                },
            )
            .collect::<Result<_>>()?;
        for diff in diffs {
            let mut changes: Vec<(u32, Option<u32>)> = diff
                .into_iter()
                .map(|ch| {
                    let next_path = path_ids.len() as u32;
                    let path = *path_ids.entry(ch.path).or_insert(next_path);
                    if path == next_path {
                        interned.paths.push(BString::default());
                    }
                    let blob = ch.blob.map(|oid| {
                        let next_blob = blob_ids.len() as u32;
                        *blob_ids.entry(oid).or_insert_with(|| {
                            interned.blobs.push(oid);
                            next_blob
                        })
                    });
                    (path, blob)
                })
                .collect();
            changes.sort_unstable_by_key(|c| c.0);
            interned.changes.push(changes);
        }
    }
    for (path, id) in path_ids {
        interned.paths[id as usize] = path;
    }
    interned.orphan_blob_start = interned.blobs.len();
    for &oid in &graph.odb_blobs {
        if let std::collections::hash_map::Entry::Vacant(e) = blob_ids.entry(oid) {
            let next_blob = interned.blobs.len() as u32;
            e.insert(next_blob);
            interned.blobs.push(oid);
        }
    }
    Ok(interned)
}

fn scan_blob(repo: &gix::Repository, detector: &Detector, id: ObjectId, max: u64) -> BlobOutcome {
    match repo.find_header(id) {
        Ok(header) if header.size() > max => return BlobOutcome::TooLarge,
        Ok(_) => {}
        Err(_) => return BlobOutcome::Missing,
    }
    let object = match repo.find_object(id) {
        Ok(o) => o,
        Err(_) => return BlobOutcome::Missing,
    };
    match detector.scan(&object.data) {
        BlobScan::Binary => BlobOutcome::Binary,
        BlobScan::Hits(h) => BlobOutcome::Hits(h),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_public_and_private_remote_urls() {
        assert!(is_public_remote_url("https://github.com/org/repo.git"));
        assert!(is_public_remote_url("git@github.com:org/repo.git"));
        assert!(is_public_remote_url("ssh://git@gitlab.com:22/org/repo.git"));
        assert!(is_public_remote_url("https://bitbucket.org/org/repo"));
        assert!(is_public_remote_url("https://codeberg.org/user/repo.git"));
        assert!(is_public_remote_url("https://git.sr.ht/~user/repo"));
        assert!(!is_public_remote_url("https://git.corp.internal/org/repo"));
        assert!(!is_public_remote_url("git@10.0.0.5:org/repo.git"));
        assert!(!is_public_remote_url("file:///tmp/repo"));
        assert!(!is_public_remote_url("/tmp/local-repo"));
        assert!(!is_public_remote_url("C:\\repos\\local"));
    }
}
