//! OASIS SARIF 2.1.0 reporter (`--format sarif` and TUI SARIF export) for
//! GitHub Code Scanning and CI security dashboards.

use std::collections::HashSet;

use serde_json::{json, Value};

use crate::model::{Finding, Outcome, Severity, FLAKE_LOCK};

use super::{display_order, outcome_message, Report};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const TOOL_URI: &str = "https://github.com/ilqqy/flakeaudit";

/// Renders a single-host audit report as SARIF 2.1.0 JSON.
pub fn render_sarif(report: &Report) -> String {
    render_sarif_multi(std::slice::from_ref(report))
}

/// Renders one or more host reports as a single SARIF 2.1.0 log.
pub fn render_sarif_multi(reports: &[Report]) -> String {
    let mut seen_rules = HashSet::new();
    let mut rules_json: Vec<Value> = Vec::new();
    let mut results_json: Vec<Value> = Vec::new();

    for report in reports {
        for finding in display_order(&report.findings) {
            if seen_rules.insert(finding.rule.id.clone()) {
                rules_json.push(rule_descriptor(finding));
            }
            if matches!(finding.outcome, Outcome::Fail(_) | Outcome::Error(_)) {
                results_json.push(result_entry(&report.host, finding));
            }
        }
    }

    let sarif = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "flakeaudit",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": TOOL_URI,
                        "rules": rules_json,
                    }
                },
                "results": results_json,
            }
        ]
    });

    match serde_json::to_string_pretty(&sarif) {
        Ok(mut text) => {
            text.push('\n');
            text
        }
        Err(_) => "{}\n".to_string(),
    }
}

fn sarif_level(severity: Severity, outcome: &Outcome) -> &'static str {
    if matches!(outcome, Outcome::Error(_)) {
        return "error";
    }
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

fn security_severity_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.5",
    }
}

fn rule_descriptor(finding: &Finding) -> Value {
    let rule = &finding.rule;
    // GitHub shows a rule as a security alert when it has `security-severity`.
    let properties = if rule.is_bloat() {
        json!({ "tags": ["maintainability", "nixos", "flake"] })
    } else {
        json!({
            "tags": ["security", "nixos", "flake"],
            "security-severity": security_severity_score(rule.severity),
        })
    };
    json!({
        "id": rule.id,
        "shortDescription": { "text": rule.title },
        "fullDescription": { "text": rule.rationale },
        "help": {
            "text": format!("Option: {}\n\nSuggested NixOS fix:\n{}", rule.option_path, rule.fix),
            "markdown": format!("**Option:** `{}`\n\n```nix\n{}\n```", rule.option_path, rule.fix),
        },
        "defaultConfiguration": {
            "level": sarif_level(rule.severity, &Outcome::Fail(String::new())),
        },
        "properties": properties,
    })
}

fn result_entry(host: &str, finding: &Finding) -> Value {
    let rule = &finding.rule;
    let detail = outcome_message(&finding.outcome).unwrap_or("rule did not pass");
    let kind = match finding.outcome {
        Outcome::Fail(_) => "FAIL",
        Outcome::Error(_) => "ERROR",
        _ => "INFO",
    };
    let message = format!(
        "[{host}] {kind} {}: {detail} (option: {})",
        rule.title, rule.option_path
    );
    let (file, logical_name) = if rule.option_path == FLAKE_LOCK {
        (FLAKE_LOCK, FLAKE_LOCK.to_string())
    } else {
        let name = format!("nixosConfigurations.{host}.config.{}", rule.option_path);
        ("flake.nix", name)
    };
    let fingerprint = format!("{host}:{}:{}", rule.id, rule.option_path);

    json!({
        "ruleId": rule.id,
        "level": sarif_level(rule.severity, &finding.outcome),
        "message": { "text": message },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": { "uri": file },
                    "region": { "startLine": 1 }
                },
                "logicalLocations": [
                    {
                        "name": rule.option_path,
                        "fullyQualifiedName": logical_name,
                        "kind": "module"
                    }
                ]
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": fingerprint
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::sample_report;

    #[test]
    fn sarif_output_conforms_to_v2_1_0_schema_and_filters_passes() {
        let report = sample_report();
        let text = render_sarif(&report);
        let parsed: Value = serde_json::from_str(&text).unwrap();

        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["$schema"], SARIF_SCHEMA);
        let run = &parsed["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "flakeaudit");

        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5);

        // Only FAIL (EX-005, EX-002) and ERROR (EX-003) are emitted as SARIF results.
        let results = run["results"].as_array().unwrap();
        let ids: Vec<&str> = results
            .iter()
            .map(|r| r["ruleId"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["EX-005", "EX-002", "EX-003"]);
        assert_eq!(results[0]["level"], "error");
    }

    #[test]
    fn a_lock_file_finding_is_not_a_security_alert() {
        let mut report = sample_report();
        for finding in &mut report.findings {
            finding.rule.id = "BLOAT-001".to_string();
            finding.rule.option_path = FLAKE_LOCK.to_string();
        }
        let parsed: Value = serde_json::from_str(&render_sarif(&report)).unwrap();
        let run = &parsed["runs"][0];
        let properties = &run["tool"]["driver"]["rules"][0]["properties"];
        assert_eq!(properties["tags"][0], "maintainability");
        assert!(properties["security-severity"].is_null());
        let location = &run["results"][0]["locations"][0];
        assert_eq!(
            location["physicalLocation"]["artifactLocation"]["uri"],
            FLAKE_LOCK
        );
        assert_eq!(
            location["logicalLocations"][0]["fullyQualifiedName"],
            FLAKE_LOCK
        );
    }
}
