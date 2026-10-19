//! Machine-readable JSON report.

use serde_json::{json, Value};

use super::{count, outcome_message, outcome_name, Report};

/// Renders the report as pretty-printed JSON. See the snapshot in
/// `tests/snapshots/report.json`.
pub fn render_json(report: &Report) -> String {
    let counts = count(&report.findings);

    let mut findings: Vec<Value> = Vec::new();
    for finding in &report.findings {
        let rule = &finding.rule;
        findings.push(json!({
            "id": rule.id,
            "title": rule.title,
            "severity": rule.severity.as_str(),
            "option": rule.option_path,
            "applies_if": rule.applies_if,
            "outcome": outcome_name(&finding.outcome),
            "message": outcome_message(&finding.outcome),
            "rationale": rule.rationale,
            "fix": rule.fix,
        }));
    }

    let value = json!({
        "tool": "flakeaudit",
        "version": env!("CARGO_PKG_VERSION"),
        "flake": report.flake,
        "host": report.host,
        "summary": {
            "total": report.findings.len(),
            "pass": counts.pass,
            "fail": counts.fail,
            "not_applicable": counts.not_applicable,
            "error": counts.error,
        },
        "findings": findings,
    });

    // The alternate Display of a `Value` pretty-prints with two-space
    // indentation and cannot fail, so there is no `Result` to handle.
    format!("{value:#}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::sample_report;

    #[test]
    fn matches_snapshot() {
        assert_eq!(
            render_json(&sample_report()),
            include_str!("../../tests/snapshots/report.json")
        );
    }

    #[test]
    fn output_parses_and_escaping_is_lossless() {
        let output = render_json(&sample_report());
        assert!(!output.contains('\u{1b}'));

        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["findings"].as_array().unwrap().len(), 5);
        assert_eq!(parsed["summary"]["total"], 5);
        let message = parsed["findings"][2]["message"].as_str().unwrap();
        assert!(message.contains('\u{1b}'));
    }

    #[test]
    fn empty_report_has_empty_findings() {
        let report = Report {
            flake: ".".to_string(),
            host: "h".to_string(),
            findings: Vec::new(),
        };
        let output = render_json(&report);
        assert!(output.contains("\"findings\": []"));
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["summary"]["total"], 0);
    }
}
