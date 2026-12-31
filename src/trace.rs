use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde_json::Value;

use crate::detect::{BlobScan, Detector};
use crate::history::{self, Graph};
use crate::redact::redact;
use crate::rules::{Rule, RuleSet};
use crate::scan::{collect_remotes, diff_all, open_repo, thread_repo, ScanResult, Stats};
use crate::timeline::{self, Finding, Hit, SecretDef};
use crate::verify::{Verification, VerificationStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceFormat {
    Auto,
    Gitleaks,
    Betterleaks,
    Trufflehog,
    Kingfisher,
    Sarif,
    Raw,
}

impl TraceFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            TraceFormat::Auto => "auto",
            TraceFormat::Gitleaks => "gitleaks",
            TraceFormat::Betterleaks => "betterleaks",
            TraceFormat::Trufflehog => "trufflehog",
            TraceFormat::Kingfisher => "kingfisher",
            TraceFormat::Sarif => "sarif",
            TraceFormat::Raw => "raw",
        }
    }
}

pub struct TraceOptions {
    pub path: PathBuf,
    pub input: String,
    pub format: TraceFormat,
    /// Maximum blob size in bytes (`0` means unlimited).
    pub max_blob_size: u64,
    pub now: i64,
    pub refs_only: bool,
    /// If true, return an error when imported entries have missing or redacted secrets.
    pub strict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceTarget {
    pub secret: Vec<u8>,
    pub rule_id: String,
    pub description: String,
    pub source_tool: &'static str,
    pub upstream_verified: Option<bool>,
}

#[derive(Debug, Default)]
pub struct ParsedTargets {
    pub detected_format: &'static str,
    pub targets: Vec<TraceTarget>,
    pub skipped_untraceable: usize,
    pub warnings: Vec<String>,
}

pub fn trace(opts: TraceOptions) -> Result<ScanResult> {
    let started = Instant::now();
    let repo = open_repo(&opts.path)?;
    let workdir = repo.workdir().map(Path::to_path_buf);
    let repository = repo
        .workdir()
        .unwrap_or_else(|| repo.git_dir())
        .to_path_buf();
    let repository = repository.canonicalize().unwrap_or(repository);

    let parsed = parse_targets(&opts.input, opts.format, workdir.as_deref())?;
    if parsed.targets.is_empty() && parsed.skipped_untraceable > 0 {
        bail!(
            "all {} imported finding(s) had missing or redacted secrets and could not be traced (re-run the upstream scanner without --redact)",
            parsed.skipped_untraceable
        );
    }
    if opts.strict && parsed.skipped_untraceable > 0 {
        bail!(
            "--strict: {} imported finding(s) had missing or redacted secrets and could not be traced",
            parsed.skipped_untraceable
        );
    }

    let (public_remotes, remote_urls) = collect_remotes(&repo);
    let graph = history::load_graph(&repo, !opts.refs_only)?;

    let mut warnings = parsed.warnings;
    warnings.extend(graph.warnings.iter().cloned());

    if parsed.targets.is_empty() {
        let stats = Stats {
            refs: graph.ref_count(),
            commits: graph.commits.len(),
            elapsed_ms: started.elapsed().as_millis(),
            ..Stats::default()
        };
        return Ok(ScanResult {
            repository,
            head: graph.head_name.clone(),
            history_start: graph.commits.iter().map(|c| c.time).min(),
            public_remotes,
            remote_urls,
            stats,
            findings: Vec::new(),
            rules: RuleSet::default(),
            warnings,
        });
    }

    let (ac, pattern_to_target) = build_matcher(&parsed.targets)?;

    let shared = repo.into_sync();
    let missing = AtomicUsize::new(0);
    let interned = diff_all(&shared, &graph, &missing)?;
    let orphan_blobs = interned.blobs.len() - interned.orphan_blob_start;
    let max = if opts.max_blob_size == 0 {
        u64::MAX
    } else {
        opts.max_blob_size
    };

    enum TraceBlobOutcome {
        TooLarge,
        Missing,
        Hits(Vec<(usize, u32)>),
    }

    let outcomes: Vec<TraceBlobOutcome> = interned
        .blobs
        .par_iter()
        .map_init(
            || thread_repo(&shared),
            |repo, &id| {
                match repo.find_header(id) {
                    Ok(header) if header.size() > max => return TraceBlobOutcome::TooLarge,
                    Ok(_) => {}
                    Err(_) => return TraceBlobOutcome::Missing,
                }
                let object = match repo.find_object(id) {
                    Ok(o) => o,
                    Err(_) => return TraceBlobOutcome::Missing,
                };
                TraceBlobOutcome::Hits(match_targets(&ac, &pattern_to_target, &object.data))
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

    let secrets: Vec<SecretDef> = parsed
        .targets
        .iter()
        .enumerate()
        .map(|(i, t)| SecretDef {
            value: t.secret.clone(),
            rule: i,
        })
        .collect();
    let rules = synthetic_rules(&parsed.targets);

    let mut blob_hits: Vec<Vec<Hit>> = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        let mut hits = Vec::new();
        match outcome {
            TraceBlobOutcome::TooLarge => stats.skipped_too_large += 1,
            TraceBlobOutcome::Missing => stats.skipped_missing += 1,
            TraceBlobOutcome::Hits(raw) => {
                stats.scanned_blobs += 1;
                for (target_idx, line) in raw {
                    let sid = target_idx as u32;
                    match hits.iter_mut().find(|x: &&mut Hit| x.secret == sid) {
                        Some(existing) => existing.line = existing.line.min(line),
                        None => hits.push(Hit {
                            secret: sid,
                            rule: target_idx,
                            line,
                        }),
                    }
                }
            }
        }
        blob_hits.push(hits);
    }
    stats.skipped_missing += missing.load(Ordering::Relaxed) + graph.missing_parents;

    let mut findings = timeline::build(&graph, &interned, &blob_hits, &secrets, &rules, opts.now);
    append_traced_commit_messages(
        &graph,
        &ac,
        &pattern_to_target,
        &parsed.targets,
        opts.now,
        &mut findings,
    );

    // Propagate TruffleHog upstream Verified=true status cleanly without faking local verification
    for finding in &mut findings {
        if let Some(target) = parsed.targets.get(finding.rule) {
            if target.upstream_verified == Some(true) {
                finding.verification = Some(Verification {
                    status: VerificationStatus::Active,
                    detail: format!("reported verified by {}", target.source_tool),
                });
            }
        }
    }

    // Warn on any traced target not found anywhere in repository history
    let found_rules: HashSet<usize> = findings.iter().map(|f| f.rule).collect();
    let not_found: Vec<&TraceTarget> = parsed
        .targets
        .iter()
        .enumerate()
        .filter(|(i, _)| !found_rules.contains(i))
        .map(|(_, t)| t)
        .collect();
    if !not_found.is_empty() {
        let previews: Vec<String> = not_found
            .iter()
            .take(5)
            .map(|t| format!("{} ({})", redact(&t.secret), t.rule_id))
            .collect();
        let suffix = if not_found.len() > 5 {
            format!(" (+{} more)", not_found.len() - 5)
        } else {
            String::new()
        };
        if findings.is_empty() {
            bail!(
                "none of the {} traced secret(s) were found in {} git history (wrong repository, uncommitted working-tree file, or skipped blob): {}{}",
                not_found.len(),
                repository.display(),
                previews.join(", "),
                suffix
            );
        }
        warnings.push(format!(
            "{} traced secret(s) not found in git history (may exist only outside git or in skipped blobs): {}{}",
            not_found.len(),
            previews.join(", "),
            suffix
        ));
    }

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

fn synthetic_rules(targets: &[TraceTarget]) -> RuleSet {
    let dummy = regex::bytes::Regex::new("^$").expect("dummy regex compiles");
    let rules = targets
        .iter()
        .map(|t| Rule {
            id: t.rule_id.clone(),
            description: t.description.clone(),
            regex: dummy.clone(),
            secret_group: None,
            entropy: None,
            keywords: Vec::new(),
            path: None,
            allowlists: Vec::new(),
        })
        .collect();
    RuleSet {
        rules,
        global: Vec::new(),
        warnings: Vec::new(),
    }
}

fn build_matcher(targets: &[TraceTarget]) -> Result<(AhoCorasick, Vec<usize>)> {
    let mut patterns: Vec<Vec<u8>> = Vec::with_capacity(targets.len());
    let mut pattern_to_target: Vec<usize> = Vec::with_capacity(targets.len());

    for (idx, t) in targets.iter().enumerate() {
        patterns.push(t.secret.clone());
        pattern_to_target.push(idx);

        // Match both LF and CRLF forms for multi-line secrets (e.g. PEM private keys across OSes)
        if t.secret.contains(&b'\n') {
            if t.secret.windows(2).any(|w| w == b"\r\n") {
                let lf: Vec<u8> = normalize_crlf_to_lf(&t.secret);
                if lf != t.secret {
                    patterns.push(lf);
                    pattern_to_target.push(idx);
                }
            } else {
                let crlf = lf_to_crlf(&t.secret);
                if crlf != t.secret {
                    patterns.push(crlf);
                    pattern_to_target.push(idx);
                }
            }
        }
    }

    let ac = AhoCorasickBuilder::new()
        .match_kind(MatchKind::Standard)
        .build(&patterns)
        .context("failed to build secret matcher")?;
    Ok((ac, pattern_to_target))
}

fn normalize_crlf_to_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'\r' && bytes[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn lf_to_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 16);
    for &b in bytes {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

fn match_targets(ac: &AhoCorasick, pattern_to_target: &[usize], data: &[u8]) -> Vec<(usize, u32)> {
    let mut best: HashMap<usize, u32> = HashMap::new();
    for m in ac.find_overlapping_iter(data) {
        let target_idx = pattern_to_target[m.pattern().as_usize()];
        let line = data[..m.start()].iter().filter(|&&b| b == b'\n').count() as u32 + 1;
        best.entry(target_idx)
            .and_modify(|l| *l = (*l).min(line))
            .or_insert(line);
    }
    let mut out: Vec<(usize, u32)> = best.into_iter().collect();
    out.sort_unstable();
    out
}

fn append_traced_commit_messages(
    graph: &Graph,
    ac: &AhoCorasick,
    pattern_to_target: &[usize],
    targets: &[TraceTarget],
    now: i64,
    findings: &mut Vec<Finding>,
) {
    if graph.commits.is_empty() {
        return;
    }
    let msg_hits: Vec<(usize, Vec<(usize, u32)>)> = graph
        .commits
        .par_iter()
        .enumerate()
        .filter_map(|(ci, c)| {
            if c.message.is_empty() {
                return None;
            }
            let hits = match_targets(ac, pattern_to_target, &c.message);
            (!hits.is_empty()).then_some((ci, hits))
        })
        .collect();

    if msg_hits.is_empty() {
        return;
    }

    let mut existing: HashMap<usize, usize> = findings
        .iter()
        .enumerate()
        .map(|(i, f)| (f.rule, i))
        .collect();
    let mut new_targets: HashMap<usize, Vec<(usize, u32)>> = HashMap::new();

    for (ci, hits) in msg_hits {
        let cid = graph.commits[ci].id;
        for (target_idx, line) in hits {
            if let Some(&finding_idx) = existing.get(&target_idx) {
                let loc = timeline::Location {
                    path: Some("<commit-message>".to_string()),
                    blob: cid,
                    line,
                };
                if !findings[finding_idx].locations.contains(&loc) {
                    findings[finding_idx].locations.push(loc);
                    findings[finding_idx].locations.sort();
                }
            } else {
                new_targets.entry(target_idx).or_default().push((ci, line));
            }
        }
    }

    for (target_idx, commits_and_lines) in new_targets {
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

        existing.insert(target_idx, findings.len());
        findings.push(Finding {
            secret: targets[target_idx].secret.clone(),
            rule: target_idx,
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

pub fn parse_targets(
    input: &str,
    format: TraceFormat,
    repo_workdir: Option<&Path>,
) -> Result<ParsedTargets> {
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        bail!(
            "empty trace input (did the upstream scanner fail? Pass a valid empty report such as `[]` for a clean scan)"
        );
    }

    let resolved = match format {
        TraceFormat::Auto => detect_format(trimmed)?,
        other => other,
    };

    let mut out = match resolved {
        TraceFormat::Gitleaks => parse_gitleaks(trimmed)?,
        TraceFormat::Betterleaks => parse_betterleaks(trimmed)?,
        TraceFormat::Trufflehog => parse_trufflehog(trimmed)?,
        TraceFormat::Kingfisher => parse_kingfisher(trimmed)?,
        TraceFormat::Sarif => parse_sarif(trimmed, repo_workdir)?,
        TraceFormat::Raw | TraceFormat::Auto => parse_raw(stripped),
    };
    dedup_targets(&mut out.targets);
    for t in &out.targets {
        if t.secret.len() < 4 {
            out.warnings.push(format!(
                "traced secret for rule `{}` is shorter than 4 bytes and may match unrelated lines",
                t.rule_id
            ));
        }
    }
    Ok(out)
}

fn detect_format(trimmed: &str) -> Result<TraceFormat> {
    if trimmed.eq_ignore_ascii_case("null") {
        return Ok(TraceFormat::Gitleaks);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            return classify_json_value(&val).ok_or_else(|| {
                anyhow::anyhow!(
                    "unrecognized JSON input: expected a Gitleaks, Betterleaks, TruffleHog, Kingfisher, or SARIF report (use --from raw to trace literal lines)"
                )
            });
        }
        // Try NDJSON line inspection
        let mut saw_json = false;
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(l) {
                saw_json = true;
                if let Some(fmt) = classify_json_value(&val) {
                    return Ok(fmt);
                }
            }
        }
        if saw_json {
            bail!(
                "unrecognized JSON/NDJSON input: expected a Gitleaks, Betterleaks, TruffleHog, Kingfisher, or SARIF report (use --from raw to trace literal lines)"
            );
        }
        bail!("invalid JSON input (use --from raw to trace literal lines)");
    }
    Ok(TraceFormat::Raw)
}

fn is_trufflehog_log_object(obj: &serde_json::Map<String, Value>) -> bool {
    obj.contains_key("level")
        && (obj
            .get("logger")
            .and_then(Value::as_str)
            .is_some_and(|s| s.to_ascii_lowercase().contains("trufflehog"))
            || (obj.contains_key("ts") && obj.contains_key("msg")))
}

fn classify_json_value(val: &Value) -> Option<TraceFormat> {
    match val {
        Value::Null => Some(TraceFormat::Gitleaks),
        Value::Object(obj) => {
            if obj.get("runs").is_some_and(Value::is_array) {
                Some(TraceFormat::Sarif)
            } else if obj
                .get("audit")
                .and_then(|a| a.get("schema"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("kingfisher."))
                || obj
                    .get("findings")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|f| {
                            f.get("rule").is_some_and(Value::is_object)
                                && f.get("finding").is_some_and(Value::is_object)
                        })
                    })
                || (obj.get("rule").is_some_and(Value::is_object)
                    && obj.get("finding").is_some_and(Value::is_object))
            {
                Some(TraceFormat::Kingfisher)
            } else if obj
                .get("scan")
                .and_then(|s| s.get("betterleaks_version"))
                .is_some()
                || obj
                    .get("findings")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|f| f.get("match").is_some_and(Value::is_object))
                    })
                || (obj.contains_key("rule_id") && obj.get("match").is_some_and(Value::is_object))
            {
                Some(TraceFormat::Betterleaks)
            } else if obj.contains_key("Raw")
                || obj.contains_key("DetectorName")
                || obj.contains_key("SourceMetadata")
                || is_trufflehog_log_object(obj)
            {
                Some(TraceFormat::Trufflehog)
            } else if obj.contains_key("Secret") || obj.contains_key("RuleID") {
                Some(TraceFormat::Gitleaks)
            } else {
                None
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return Some(TraceFormat::Gitleaks);
            }
            for item in arr {
                if let Some(fmt) = classify_json_value(item) {
                    return Some(fmt);
                }
            }
            None
        }
        _ => None,
    }
}

fn is_redacted_placeholder(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("REDACTED")
        || t == "***REMOVED***"
        || t.chars().all(|c| c == '*' || c == '•')
}

fn parse_gitleaks(trimmed: &str) -> Result<ParsedTargets> {
    let mut parsed = ParsedTargets {
        detected_format: "gitleaks",
        ..ParsedTargets::default()
    };
    if trimmed.eq_ignore_ascii_case("null") {
        return Ok(parsed);
    }

    let items: Vec<Value> = if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        match val {
            Value::Null => Vec::new(),
            Value::Array(arr) => arr,
            Value::Object(_) => vec![val],
            _ => bail!("expected Gitleaks JSON array or object"),
        }
    } else {
        // Fallback: NDJSON lines
        let mut out = Vec::new();
        for (i, line) in trimmed.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(l)
                .with_context(|| format!("invalid Gitleaks JSON on line {}", i + 1))?;
            out.push(v);
        }
        out
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            bail!("expected Gitleaks finding objects, got non-object JSON entry");
        };
        if !obj.contains_key("Secret") && !obj.contains_key("RuleID") {
            bail!(
                "JSON object does not look like a Gitleaks finding (missing `Secret` and `RuleID`)"
            );
        }
        let rule_id = obj
            .get("RuleID")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("gitleaks-finding")
            .to_string();
        let desc = obj
            .get("Description")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|d| format!("{d} (imported from gitleaks)"))
            .unwrap_or_else(|| format!("Imported from gitleaks ({rule_id})"));
        let secret = obj.get("Secret").and_then(Value::as_str).unwrap_or("");
        if is_redacted_placeholder(secret) {
            parsed.skipped_untraceable += 1;
            continue;
        }
        parsed.targets.push(TraceTarget {
            secret: secret.as_bytes().to_vec(),
            rule_id,
            description: desc,
            source_tool: "gitleaks",
            upstream_verified: None,
        });
    }

    if parsed.skipped_untraceable > 0 {
        parsed.warnings.push(format!(
            "skipped {} gitleaks finding(s) with empty or redacted Secret (re-run gitleaks without --redact to trace raw secrets)",
            parsed.skipped_untraceable
        ));
    }
    Ok(parsed)
}

fn parse_betterleaks(trimmed: &str) -> Result<ParsedTargets> {
    let mut parsed = ParsedTargets {
        detected_format: "betterleaks",
        ..ParsedTargets::default()
    };

    let items: Vec<Value> = if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        match val {
            Value::Null => Vec::new(),
            Value::Array(arr) => arr,
            Value::Object(mut obj) => {
                if let Some(Value::Array(arr)) = obj.remove("findings") {
                    arr
                } else if obj.contains_key("rule_id")
                    && obj.get("match").is_some_and(Value::is_object)
                {
                    vec![Value::Object(obj)]
                } else {
                    bail!("JSON object does not look like a Betterleaks report (missing `findings` array or `rule_id`/`match`)");
                }
            }
            _ => bail!("expected Betterleaks JSON report"),
        }
    } else {
        let mut out = Vec::new();
        for (i, line) in trimmed.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(l)
                .with_context(|| format!("invalid Betterleaks JSONL on line {}", i + 1))?;
            out.push(v);
        }
        out
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            bail!("expected Betterleaks finding objects, got non-object JSON entry");
        };
        if !obj.contains_key("rule_id") && !obj.get("match").is_some_and(Value::is_object) {
            bail!("JSON object does not look like a Betterleaks finding (missing `rule_id` and `match`)");
        }
        let rule_id = obj
            .get("rule_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("betterleaks-finding")
            .to_string();
        let desc = obj
            .get("description")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|d| format!("{d} (imported from betterleaks)"))
            .unwrap_or_else(|| format!("Imported from betterleaks ({rule_id})"));
        let secret = obj
            .get("match")
            .and_then(|m| {
                m.get("value")
                    .or_else(|| m.get("full"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        if is_redacted_placeholder(secret) {
            parsed.skipped_untraceable += 1;
            continue;
        }
        let verified = obj
            .get("status")
            .and_then(Value::as_str)
            .map(|s| s.eq_ignore_ascii_case("valid"));
        parsed.targets.push(TraceTarget {
            secret: secret.as_bytes().to_vec(),
            rule_id,
            description: desc,
            source_tool: "betterleaks",
            upstream_verified: verified.filter(|&v| v),
        });
    }

    if parsed.skipped_untraceable > 0 {
        parsed.warnings.push(format!(
            "skipped {} betterleaks finding(s) with empty or redacted match value (re-run betterleaks without --redact to trace raw secrets)",
            parsed.skipped_untraceable
        ));
    }
    Ok(parsed)
}

fn parse_kingfisher(trimmed: &str) -> Result<ParsedTargets> {
    let mut parsed = ParsedTargets {
        detected_format: "kingfisher",
        ..ParsedTargets::default()
    };

    let items: Vec<Value> = if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        match val {
            Value::Null => Vec::new(),
            Value::Array(arr) => arr,
            Value::Object(mut obj) => {
                if let Some(Value::Array(arr)) = obj.remove("findings") {
                    arr
                } else if obj.get("finding").is_some_and(Value::is_object) {
                    vec![Value::Object(obj)]
                } else {
                    bail!("JSON object does not look like a Kingfisher report (missing `findings` array or `finding` object)");
                }
            }
            _ => bail!("expected Kingfisher JSON report"),
        }
    } else {
        let mut out = Vec::new();
        for (i, line) in trimmed.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(l)
                .with_context(|| format!("invalid Kingfisher JSONL on line {}", i + 1))?;
            out.push(v);
        }
        out
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            bail!("expected Kingfisher finding objects, got non-object JSON entry");
        };
        let Some(finding) = obj.get("finding").and_then(Value::as_object) else {
            bail!("JSON object does not look like a Kingfisher finding (missing `finding` object)");
        };
        let rule = obj.get("rule").and_then(Value::as_object);
        let rule_id = rule
            .and_then(|r| {
                r.get("name")
                    .or_else(|| r.get("id"))
                    .and_then(Value::as_str)
            })
            .filter(|s| !s.is_empty())
            .unwrap_or("kingfisher-finding")
            .to_string();
        let desc = rule
            .and_then(|r| r.get("description").and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .map(|d| format!("{d} (imported from kingfisher)"))
            .unwrap_or_else(|| format!("Imported from kingfisher ({rule_id})"));
        let secret = finding.get("snippet").and_then(Value::as_str).unwrap_or("");
        if is_redacted_placeholder(secret) {
            parsed.skipped_untraceable += 1;
            continue;
        }
        let verified = finding
            .get("validation")
            .and_then(Value::as_object)
            .and_then(|v| {
                let status = v.get("status").and_then(Value::as_str).unwrap_or("");
                let outcome = v.get("outcome").and_then(Value::as_str).unwrap_or("");
                if outcome.eq_ignore_ascii_case("active")
                    || status.eq_ignore_ascii_case("active credential")
                {
                    Some(true)
                } else {
                    None
                }
            });
        parsed.targets.push(TraceTarget {
            secret: secret.as_bytes().to_vec(),
            rule_id,
            description: desc,
            source_tool: "kingfisher",
            upstream_verified: verified,
        });
    }

    if parsed.skipped_untraceable > 0 {
        parsed.warnings.push(format!(
            "skipped {} kingfisher finding(s) with empty or redacted snippet",
            parsed.skipped_untraceable
        ));
    }
    Ok(parsed)
}

fn parse_trufflehog(trimmed: &str) -> Result<ParsedTargets> {
    let mut parsed = ParsedTargets {
        detected_format: "trufflehog",
        ..ParsedTargets::default()
    };

    let items: Vec<Value> = if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        match val {
            Value::Null => Vec::new(),
            Value::Array(arr) => arr,
            Value::Object(_) => vec![val],
            _ => bail!("expected TruffleHog JSON or NDJSON"),
        }
    } else {
        let mut out = Vec::new();
        for (i, line) in trimmed.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(l)
                .with_context(|| format!("invalid TruffleHog JSON on line {}", i + 1))?;
            out.push(v);
        }
        out
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            bail!("expected TruffleHog JSON objects, got non-object entry");
        };
        let has_detector = obj.contains_key("DetectorName") || obj.contains_key("DetectorType");
        let has_raw = obj.contains_key("Raw");
        // TruffleHog emits JSON structured log lines (`{"level":"info-0","msg":...}`) alongside findings
        if !has_detector && !has_raw {
            if is_trufflehog_log_object(obj) {
                continue;
            }
            bail!("JSON object does not look like a TruffleHog finding or log line (missing `DetectorName`/`Raw`)");
        }
        let detector = obj
            .get("DetectorName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("trufflehog-finding");
        let raw = obj.get("Raw").and_then(Value::as_str).unwrap_or("");
        if is_redacted_placeholder(raw) {
            parsed.skipped_untraceable += 1;
            continue;
        }
        let verified = obj.get("Verified").and_then(Value::as_bool);
        parsed.targets.push(TraceTarget {
            secret: raw.as_bytes().to_vec(),
            rule_id: detector.to_string(),
            description: format!("Imported from trufflehog ({detector})"),
            source_tool: "trufflehog",
            upstream_verified: verified,
        });
    }

    if parsed.skipped_untraceable > 0 {
        parsed.warnings.push(format!(
            "skipped {} trufflehog finding(s) with empty or redacted Raw value",
            parsed.skipped_untraceable
        ));
    }
    Ok(parsed)
}

fn parse_sarif(trimmed: &str, repo_workdir: Option<&Path>) -> Result<ParsedTargets> {
    let mut parsed = ParsedTargets {
        detected_format: "sarif",
        ..ParsedTargets::default()
    };
    let root: Value = serde_json::from_str(trimmed).context("invalid SARIF JSON")?;
    let Some(runs) = root.get("runs").and_then(Value::as_array) else {
        bail!("SARIF document is missing a `runs` array");
    };

    let mut detector: Option<Detector> = None;

    for run in runs {
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        for res in results {
            let rule_id = res
                .get("ruleId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("sarif-finding")
                .to_string();

            // 1. Direct secret in properties (some tools / custom pipelines include it)
            let prop_secret = res.get("properties").and_then(|p| {
                p.get("secret")
                    .or_else(|| p.get("raw"))
                    .or_else(|| p.get("Secret"))
                    .and_then(Value::as_str)
            });
            if let Some(s) = prop_secret.filter(|s| !is_redacted_placeholder(s)) {
                parsed.targets.push(TraceTarget {
                    secret: s.as_bytes().to_vec(),
                    rule_id: rule_id.clone(),
                    description: format!("Imported from SARIF ({rule_id})"),
                    source_tool: "sarif",
                    upstream_verified: None,
                });
                continue;
            }

            // 2. Fallback: recover secret from SARIF snippet or worktree file+line via built-in detector
            let mut recovered: Vec<Vec<u8>> = Vec::new();
            if let Some(locs) = res.get("locations").and_then(Value::as_array) {
                for loc in locs {
                    let Some(phys) = loc.get("physicalLocation") else {
                        continue;
                    };
                    if let Some(snippet) = phys
                        .get("region")
                        .and_then(|r| r.get("snippet"))
                        .and_then(|s| s.get("text"))
                        .and_then(Value::as_str)
                    {
                        let det = detector.get_or_insert_with(|| Detector::new(RuleSet::builtin()));
                        if let BlobScan::Hits(hits) = det.scan(snippet.as_bytes()) {
                            for h in hits {
                                recovered.push(h.secret);
                            }
                        }
                    }
                    if recovered.is_empty() {
                        if let (Some(dir), Some(uri), Some(start_line)) = (
                            repo_workdir,
                            phys.get("artifactLocation")
                                .and_then(|a| a.get("uri"))
                                .and_then(Value::as_str),
                            phys.get("region")
                                .and_then(|r| r.get("startLine"))
                                .and_then(Value::as_u64),
                        ) {
                            let rel = uri.strip_prefix("file://").unwrap_or(uri);
                            let rel_path = Path::new(rel);
                            if rel_path.is_absolute()
                                || rel_path.components().any(|c| {
                                    matches!(
                                        c,
                                        std::path::Component::ParentDir
                                            | std::path::Component::RootDir
                                            | std::path::Component::Prefix(_)
                                    )
                                })
                            {
                                continue;
                            }
                            if let (Ok(canon_dir), Ok(canon_full)) =
                                (dir.canonicalize(), dir.join(rel_path).canonicalize())
                            {
                                if !canon_full.starts_with(&canon_dir) {
                                    continue;
                                }
                                if let Ok(bytes) = std::fs::read(&canon_full) {
                                    let det = detector
                                        .get_or_insert_with(|| Detector::new(RuleSet::builtin()));
                                    if let BlobScan::Hits(hits) = det.scan(&bytes) {
                                        for h in hits {
                                            if h.line as u64 == start_line {
                                                recovered.push(h.secret);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if recovered.is_empty() {
                parsed.skipped_untraceable += 1;
            } else {
                for sec in recovered {
                    parsed.targets.push(TraceTarget {
                        secret: sec,
                        rule_id: rule_id.clone(),
                        description: format!("Imported from SARIF ({rule_id})"),
                        source_tool: "sarif",
                        upstream_verified: None,
                    });
                }
            }
        }
    }

    if parsed.skipped_untraceable > 0 {
        parsed.warnings.push(format!(
            "skipped {} SARIF result(s) without raw secrets (SARIF typically redacts secrets; pipe Gitleaks/TruffleHog JSON without --redact or use --from raw)",
            parsed.skipped_untraceable
        ));
    }
    Ok(parsed)
}

fn parse_raw(input: &str) -> ParsedTargets {
    let mut parsed = ParsedTargets {
        detected_format: "raw",
        ..ParsedTargets::default()
    };
    let mut pem_buf: Option<String> = None;

    for raw_line in input.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(buf) = &mut pem_buf {
            buf.push('\n');
            buf.push_str(line);
            if line.contains("-----END") && line.contains("PRIVATE KEY") {
                let block = pem_buf.take().unwrap();
                parsed.targets.push(TraceTarget {
                    secret: block.into_bytes(),
                    rule_id: "private-key".to_string(),
                    description: "Traced raw private key".to_string(),
                    source_tool: "raw",
                    upstream_verified: None,
                });
            }
            continue;
        }
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
            pem_buf = Some(line.to_string());
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        parsed.targets.push(TraceTarget {
            secret: line.as_bytes().to_vec(),
            rule_id: "traced-secret".to_string(),
            description: "Traced raw secret".to_string(),
            source_tool: "raw",
            upstream_verified: None,
        });
    }

    // If an unclosed BEGIN block reached EOF, still trace what was given rather than silently dropping it
    if let Some(buf) = pem_buf {
        if !buf.trim().is_empty() {
            parsed.targets.push(TraceTarget {
                secret: buf.into_bytes(),
                rule_id: "private-key".to_string(),
                description: "Traced raw private key".to_string(),
                source_tool: "raw",
                upstream_verified: None,
            });
        }
    }

    parsed
}

fn dedup_targets(targets: &mut Vec<TraceTarget>) {
    let mut index_by_secret: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut deduped: Vec<TraceTarget> = Vec::with_capacity(targets.len());

    for t in targets.drain(..) {
        let key = normalize_crlf_to_lf(&t.secret);
        if let Some(&existing_idx) = index_by_secret.get(&key) {
            if t.upstream_verified == Some(true) {
                deduped[existing_idx].upstream_verified = Some(true);
            }
        } else {
            index_by_secret.insert(key, deduped.len());
            deduped.push(t);
        }
    }
    *targets = deduped;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_detects_and_parses_gitleaks_json() {
        let json = r#"[
            {"RuleID": "github-pat", "Description": "GitHub PAT", "Secret": "ghp_trace_test_fixture_0001"},
            {"RuleID": "github-pat", "Description": "GitHub PAT", "Secret": "ghp_trace_test_fixture_0001"},
            {"RuleID": "stripe", "Secret": "REDACTED"}
        ]"#;
        let parsed = parse_targets(json, TraceFormat::Auto, None).unwrap();
        assert_eq!(parsed.detected_format, "gitleaks");
        assert_eq!(parsed.targets.len(), 1);
        assert_eq!(parsed.targets[0].rule_id, "github-pat");
        assert_eq!(parsed.skipped_untraceable, 1);
        assert!(!parsed.warnings.is_empty());
    }

    #[test]
    fn auto_detects_and_parses_trufflehog_ndjson_with_logs() {
        let ndjson = concat!(
            "{\"level\":\"info-0\",\"ts\":\"2026-01-01T00:00:00Z\",\"logger\":\"trufflehog\",\"msg\":\"running source\"}\n",
            "{\"DetectorName\":\"AWS\",\"Raw\":\"AKIA_FAKE_KEY_0001\",\"Verified\":false}\n",
            "{\"DetectorName\":\"AWS\",\"Raw\":\"AKIA_FAKE_KEY_0001\",\"Verified\":true}\n",
            "{\"DetectorName\":\"Slack\",\"Raw\":\"xoxb-fake-token-999\",\"Verified\":false}\n"
        );
        let parsed = parse_targets(ndjson, TraceFormat::Auto, None).unwrap();
        assert_eq!(parsed.detected_format, "trufflehog");
        assert_eq!(parsed.targets.len(), 2);
        assert_eq!(parsed.targets[0].rule_id, "AWS");
        assert_eq!(parsed.targets[0].upstream_verified, Some(true));
        assert_eq!(parsed.targets[1].rule_id, "Slack");
        assert_eq!(parsed.targets[1].upstream_verified, Some(false));
    }

    #[test]
    fn parses_raw_single_and_multiline_pem_secrets() {
        let raw = format!(
            "first_secret_token\n\n-----BEGIN RSA {k}-----\nLINE1+PLUS\nLINE2\n-----END RSA {k}-----\nsecond_secret_token\n",
            k = "PRIVATE KEY"
        );
        let parsed = parse_targets(&raw, TraceFormat::Auto, None).unwrap();
        assert_eq!(parsed.detected_format, "raw");
        assert_eq!(parsed.targets.len(), 3);
        assert_eq!(parsed.targets[0].secret, b"first_secret_token");
        assert_eq!(parsed.targets[1].rule_id, "private-key");
        assert!(parsed.targets[1]
            .secret
            .windows(10)
            .any(|w| w == b"LINE1+PLUS"));
        assert_eq!(parsed.targets[2].secret, b"second_secret_token");
    }

    #[test]
    fn parses_sarif_with_properties_secret_and_warns_on_redacted() {
        let sarif = r#"{
            "version": "2.1.0",
            "runs": [{
                "results": [
                    {"ruleId": "stripe-secret-key", "properties": {"secret": "sk_live_traced_sarif_value"}},
                    {"ruleId": "generic-api-key", "message": {"text": "redacted"}}
                ]
            }]
        }"#;
        let parsed = parse_targets(sarif, TraceFormat::Auto, None).unwrap();
        assert_eq!(parsed.detected_format, "sarif");
        assert_eq!(parsed.targets.len(), 1);
        assert_eq!(parsed.targets[0].secret, b"sk_live_traced_sarif_value");
        assert_eq!(parsed.skipped_untraceable, 1);
    }

    #[test]
    fn empty_gitleaks_null_report_is_clean() {
        let parsed = parse_targets("null\n", TraceFormat::Auto, None).unwrap();
        assert_eq!(parsed.detected_format, "gitleaks");
        assert!(parsed.targets.is_empty());
        assert_eq!(parsed.skipped_untraceable, 0);
    }

    #[test]
    fn auto_detects_betterleaks_v2_and_kingfisher_v2() {
        let bl = r#"{
            "schema_version": "1",
            "findings": [{
                "rule_id": "github-pat",
                "description": "GitHub PAT",
                "match": {"value": "ghp_betterleaks_trace_1234567890"}
            }],
            "scan": {"betterleaks_version": "2.0.3"}
        }"#;
        let parsed = parse_targets(bl, TraceFormat::Auto, None).unwrap();
        assert_eq!(parsed.detected_format, "betterleaks");
        assert_eq!(parsed.targets.len(), 1);
        assert_eq!(parsed.targets[0].rule_id, "github-pat");

        let kf = r#"{
            "findings": [{
                "rule": {"name": "github-pat", "id": "betterleaks.github-pat", "description": "GitHub PAT"},
                "finding": {"snippet": "ghp_kingfisher_trace_1234567890", "validation": {"outcome": "active", "status": "Active Credential"}}
            }],
            "audit": {"schema": "kingfisher.repository-audit.v1"}
        }"#;
        let parsed_kf = parse_targets(kf, TraceFormat::Auto, None).unwrap();
        assert_eq!(parsed_kf.detected_format, "kingfisher");
        assert_eq!(parsed_kf.targets.len(), 1);
        assert_eq!(parsed_kf.targets[0].upstream_verified, Some(true));
    }
}
