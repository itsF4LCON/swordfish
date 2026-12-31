use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct TomlBaseline {
    #[serde(default)]
    fingerprints: Vec<String>,
}

/// Load a set of acknowledged SHA-256 secret fingerprints from either:
/// - a swordfish JSON report (`{"findings": [{"fingerprint": "..."}]}`),
/// - a TOML file (`fingerprints = ["..."]`), or
/// - a plain-text file with one fingerprint per line (`#` comments allowed).
pub fn load_baseline(path: &Path) -> Result<HashSet<String>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read baseline file {}", path.display()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(HashSet::new());
    }
    if trimmed.starts_with('{') {
        let report: StoredReport = serde_json::from_str(trimmed)
            .with_context(|| format!("cannot parse JSON baseline {}", path.display()))?;
        return Ok(report
            .findings
            .into_iter()
            .map(|f| f.fingerprint.to_ascii_lowercase())
            .collect());
    }
    if let Ok(t) = toml::from_str::<TomlBaseline>(trimmed) {
        if !t.fingerprints.is_empty() {
            return Ok(t
                .fingerprints
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect());
        }
    }
    let mut out = HashSet::new();
    for line in trimmed.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            out.insert(line.to_ascii_lowercase());
        }
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
pub struct StoredReport {
    #[serde(default)]
    pub findings: Vec<StoredFinding>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StoredFinding {
    pub fingerprint: String,
    pub rule_id: String,
    #[serde(default)]
    pub description: String,
    pub secret: String,
    pub status: String,
    #[serde(default)]
    pub introduced: Option<StoredIntroduced>,
    #[serde(default)]
    pub removed: Option<StoredRemoved>,
    #[serde(default)]
    pub exposure_days: Option<f64>,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StoredIntroduced {
    pub commit: String,
    pub date: String,
    pub path: String,
    pub line: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StoredRemoved {
    pub commit: String,
    pub date: String,
    pub path: String,
}

#[derive(Debug, Serialize)]
pub struct DiffResult {
    pub new_findings: Vec<StoredFinding>,
    pub newly_removed_in_history: Vec<StoredFinding>,
    pub resolved: Vec<StoredFinding>,
    pub unchanged_count: usize,
}

impl DiffResult {
    pub fn has_new_findings(&self) -> bool {
        !self.new_findings.is_empty()
    }
}

pub fn load_report(path: &Path) -> Result<StoredReport> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read report {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("cannot parse report {}", path.display()))
}

pub fn diff_reports(before: &StoredReport, after: &StoredReport) -> DiffResult {
    let prev: HashMap<&str, &StoredFinding> = before
        .findings
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();
    let curr: HashMap<&str, &StoredFinding> = after
        .findings
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();

    let mut new_findings = Vec::new();
    let mut newly_removed_in_history = Vec::new();
    let mut unchanged_count = 0usize;

    for f in &after.findings {
        match prev.get(f.fingerprint.as_str()) {
            None => {
                if f.status == "removed_but_in_history" && f.removed.is_some() {
                    newly_removed_in_history.push(f.clone());
                } else {
                    new_findings.push(f.clone());
                }
            }
            Some(old) => {
                let transitioned_to_removed =
                    old.status != "removed_but_in_history" && f.status == "removed_but_in_history";
                let got_removed_commit = old.removed.is_none() && f.removed.is_some();
                if transitioned_to_removed || got_removed_commit {
                    newly_removed_in_history.push(f.clone());
                } else {
                    unchanged_count += 1;
                }
            }
        }
    }

    let resolved: Vec<StoredFinding> = before
        .findings
        .iter()
        .filter(|f| !curr.contains_key(f.fingerprint.as_str()))
        .cloned()
        .collect();

    DiffResult {
        new_findings,
        newly_removed_in_history,
        resolved,
        unchanged_count,
    }
}

pub fn render_diff_pretty(diff: &DiffResult) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "swordfish diff: {} new, {} removed-but-still-in-history, {} resolved, {} unchanged",
        diff.new_findings.len(),
        diff.newly_removed_in_history.len(),
        diff.resolved.len(),
        diff.unchanged_count
    );
    for f in &diff.new_findings {
        let loc = f
            .introduced
            .as_ref()
            .map(|i| match i.line {
                Some(l) => format!("{}:{l}", i.path),
                None => i.path.clone(),
            })
            .unwrap_or_else(|| "orphan blob".to_string());
        let _ = writeln!(
            out,
            "  NEW     {}  {}  fp {}  ({})  {}",
            f.rule_id,
            f.secret,
            short_fp(&f.fingerprint),
            f.status,
            loc
        );
    }
    for f in &diff.newly_removed_in_history {
        let rem = f
            .removed
            .as_ref()
            .map(|r| format!("{} in {}", r.path, short_fp(&r.commit)))
            .unwrap_or_else(|| "history".to_string());
        let _ = writeln!(
            out,
            "  ROTATE  {}  {}  fp {}  deleted from {} but still in git history — rotate this key",
            f.rule_id,
            f.secret,
            short_fp(&f.fingerprint),
            rem
        );
    }
    out
}

/// Render GitHub Actions workflow commands (`::error` and `::warning`) that annotate
/// the offending or removal commit/file directly in the GitHub UI.
pub fn render_diff_github_actions(diff: &DiffResult) -> String {
    let mut out = String::new();
    for f in &diff.new_findings {
        let fp = short_fp(&f.fingerprint);
        match &f.introduced {
            Some(intro) => {
                let line_prop = intro.line.map(|l| format!(",line={l}")).unwrap_or_default();
                let commit = short_fp(&intro.commit);
                let _ = writeln!(
                    out,
                    "::error file={}{line_prop},title=New secret detected ({})::Secret {} (fp {fp}) introduced in commit {commit} — revoke and remove from history.",
                    escape_gha_prop(&intro.path),
                    escape_gha_prop(&f.rule_id),
                    escape_gha_msg(&f.secret),
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "::error title=New secret detected ({})::Secret {} (fp {fp}) detected in dangling/orphan object.",
                    escape_gha_prop(&f.rule_id),
                    escape_gha_msg(&f.secret),
                );
            }
        }
    }
    for f in &diff.newly_removed_in_history {
        let fp = short_fp(&f.fingerprint);
        match &f.removed {
            Some(rem) => {
                let commit = short_fp(&rem.commit);
                let _ = writeln!(
                    out,
                    "::warning file={},title=Rotate this key ({})::Secret {} (fp {fp}) was deleted in commit {commit} but still lives in git history — rotate this key.",
                    escape_gha_prop(&rem.path),
                    escape_gha_prop(&f.rule_id),
                    escape_gha_msg(&f.secret),
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "::warning title=Rotate this key ({})::Secret {} (fp {fp}) was removed from HEAD but still lives in git history — rotate this key.",
                    escape_gha_prop(&f.rule_id),
                    escape_gha_msg(&f.secret),
                );
            }
        }
    }
    out
}

fn short_fp(s: &str) -> &str {
    &s[..s.len().min(10)]
}

fn escape_gha_prop(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn escape_gha_msg(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(fp: &str, status: &str, removed: Option<StoredRemoved>) -> StoredFinding {
        StoredFinding {
            fingerprint: fp.to_string(),
            rule_id: "aws-access-key-id".to_string(),
            description: "AWS access key".to_string(),
            secret: "AKIA****".to_string(),
            status: status.to_string(),
            introduced: Some(StoredIntroduced {
                commit: "1111111111111111111111111111111111111111".to_string(),
                date: "2025-01-01T00:00:00Z".to_string(),
                path: ".env".to_string(),
                line: Some(2),
            }),
            removed,
            exposure_days: Some(5.0),
            refs: vec!["refs/heads/main".to_string()],
        }
    }

    #[test]
    fn diff_detects_new_and_newly_removed_secrets() {
        let before = StoredReport {
            findings: vec![mk("aaaa00000000", "live_in_head", None)],
        };
        let after = StoredReport {
            findings: vec![
                mk(
                    "aaaa00000000",
                    "removed_but_in_history",
                    Some(StoredRemoved {
                        commit: "2222222222222222222222222222222222222222".to_string(),
                        date: "2025-01-06T00:00:00Z".to_string(),
                        path: ".env".to_string(),
                    }),
                ),
                mk("bbbb00000000", "live_in_head", None),
            ],
        };
        let d = diff_reports(&before, &after);
        assert_eq!(d.new_findings.len(), 1);
        assert_eq!(d.newly_removed_in_history.len(), 1);
        let gha = render_diff_github_actions(&d);
        assert!(gha.contains("::error file=.env,line=2,title=New secret detected"));
        assert!(gha.contains("::warning file=.env,title=Rotate this key"));
        assert!(gha.contains("2222222222"));
    }
}
