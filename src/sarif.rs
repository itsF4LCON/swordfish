use std::collections::BTreeMap;

use serde::Serialize;

use crate::report::{FindingJson, Report};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult<'a>>,
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'a str,
    version: &'a str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    short_description: SarifMessage,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    partial_fingerprints: BTreeMap<&'static str, &'a str>,
    properties: SarifProperties<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u32,
}

#[derive(Serialize)]
struct SarifProperties<'a> {
    severity: &'a str,
    #[serde(rename = "security-severity")]
    security_severity: &'static str,
    status: &'a str,
    reachable_via: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    exposure_days: Option<f64>,
    refs: &'a [String],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reflogs: &'a Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    introduced_commit: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    removed_commit: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: &'a Option<crate::verify::Verification>,
}

pub fn render_sarif(report: &Report) -> String {
    let mut rule_map: BTreeMap<String, String> = BTreeMap::new();
    for f in &report.findings {
        rule_map
            .entry(f.rule_id.clone())
            .or_insert_with(|| f.description.clone());
    }
    let rules = rule_map
        .into_iter()
        .map(|(id, desc)| SarifRule {
            id,
            short_description: SarifMessage { text: desc },
        })
        .collect();

    let results = report.findings.iter().map(to_sarif_result).collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: report.tool.name,
                    version: report.tool.version,
                    information_uri: "https://github.com/itsF4LCON/swordfish",
                    rules,
                },
            },
            results,
        }],
    };
    serde_json::to_string_pretty(&log).expect("SARIF serializes") + "\n"
}

fn to_sarif_result(f: &FindingJson) -> SarifResult<'_> {
    let level = match f.status {
        "live_in_head" | "live_on_other_ref" | "staged" => "error",
        _ => "warning",
    };

    let text = match f.status {
        "removed_but_in_history" => {
            let rem = f
                .removed
                .as_ref()
                .map(|r| format!(" (deleted in {})", &r.commit[..r.commit.len().min(10)]))
                .unwrap_or_default();
            format!(
                "{}: {} (fp {}) was removed from HEAD{rem} but still lives in git history — rotate this key.",
                f.rule_id,
                f.secret,
                &f.fingerprint[..12]
            )
        }
        "staged" => format!(
            "{}: {} (fp {}) is staged for commit — unstage and revoke before committing.",
            f.rule_id,
            f.secret,
            &f.fingerprint[..12]
        ),
        "unreachable_only" => format!(
            "{}: {} (fp {}) is unreachable from refs but still present via {}.",
            f.rule_id,
            f.secret,
            &f.fingerprint[..12],
            f.reachable_via
        ),
        _ => {
            let days = f
                .exposure_days
                .map(|d| format!(", exposed {d:.1} days"))
                .unwrap_or_default();
            format!(
                "{}: {} (fp {}) is {} ({}{days}).",
                f.rule_id,
                f.secret,
                &f.fingerprint[..12],
                f.status,
                f.reachable_via
            )
        }
    };

    let (uri, start_line) = if let Some(intro) = &f.introduced {
        (intro.path.clone(), intro.line.map(|l| l.max(1)))
    } else if let Some(loc) = f.locations.first() {
        let uri = loc
            .path
            .clone()
            .unwrap_or_else(|| format!("blob:{}", loc.blob));
        (uri, Some(loc.line.max(1)))
    } else {
        ("unknown".to_string(), None)
    };

    let mut partial_fingerprints = BTreeMap::new();
    partial_fingerprints.insert("primaryLocationLineHash", f.fingerprint.as_str());

    let security_severity = match f.severity {
        "critical" => "9.5",
        "high" => "7.8",
        "medium" => "5.3",
        _ => "2.5",
    };

    SarifResult {
        rule_id: &f.rule_id,
        level,
        message: SarifMessage { text },
        locations: vec![SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation { uri },
                region: start_line.map(|start_line| SarifRegion { start_line }),
            },
        }],
        partial_fingerprints,
        properties: SarifProperties {
            severity: f.severity,
            security_severity,
            status: f.status,
            reachable_via: f.reachable_via,
            exposure_days: f.exposure_days,
            refs: &f.refs,
            reflogs: &f.reflogs,
            introduced_commit: f.introduced.as_ref().map(|i| i.commit.as_str()),
            removed_commit: f.removed.as_ref().map(|r| r.commit.as_str()),
            verification: &f.verification,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Author, IntroducedJson, LocationJson, StatsJson, Tool};

    #[test]
    fn renders_valid_sarif_2_1_0() {
        let report = Report {
            schema_version: 1,
            tool: Tool {
                name: "swordfish",
                version: "1.1.0",
            },
            repository: "/tmp/repo".to_string(),
            head: Some("refs/heads/main".to_string()),
            generated_at: "2025-01-02T00:00:00Z".to_string(),
            stats: StatsJson {
                refs: 1,
                commits: 2,
                unique_blobs: 2,
                orphan_blobs: 0,
                scanned_blobs: 2,
                skipped_binary: 0,
                skipped_too_large: 0,
                skipped_allowlisted: 0,
                skipped_missing: 0,
                findings: 1,
                elapsed_ms: 5,
            },
            findings: vec![FindingJson {
                fingerprint: "a".repeat(64),
                rule_id: "aws-access-key-id".to_string(),
                description: "AWS access key ID".to_string(),
                secret: "AKIA****".to_string(),
                redacted: true,
                severity: "high",
                status: "removed_but_in_history",
                reachable_via: "refs",
                introduced: Some(IntroducedJson {
                    commit: "1".repeat(40),
                    author: Author {
                        name: "Alice".to_string(),
                        email: "alice@example.com".to_string(),
                    },
                    date: "2025-01-01T00:00:00Z".to_string(),
                    path: ".env".to_string(),
                    line: Some(3),
                }),
                removed: None,
                exposure_days: Some(1.0),
                refs: vec!["refs/heads/main".to_string()],
                reflogs: Vec::new(),
                locations: vec![LocationJson {
                    path: Some(".env".to_string()),
                    blob: "2".repeat(40),
                    line: 3,
                }],
                verification: None,
                remediation: crate::remediate::RemediationJson {
                    revoke_url: Some(
                        "https://console.aws.amazon.com/iam/home#/security_credentials",
                    ),
                    blast_radius: "Reachable from 1 local branch".to_string(),
                    purge_command: None,
                },
            }],
        };

        let sarif: serde_json::Value = serde_json::from_str(&render_sarif(&report)).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "swordfish");
        assert_eq!(
            sarif["runs"][0]["results"][0]["ruleId"],
            "aws-access-key-id"
        );
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "warning");
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            ".env"
        );
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
                ["startLine"],
            3
        );
    }
}
