//! Markdown report, for example for a pull-request comment or a CI summary.

use super::{count, display_order, is_unsafe_char, outcome_message, Report};
use crate::model::{Finding, Outcome};

/// Renders the report as Markdown. See the snapshot in
/// `tests/snapshots/report.md`.
pub fn render_markdown(report: &Report) -> String {
    let counts = count(&report.findings);
    let ordered = display_order(&report.findings);

    let mut out = String::new();
    out.push_str(&format!(
        "# flakeaudit report for host {}\n\n",
        escape_markdown(&report.host)
    ));
    out.push_str(&format!("- Flake: {}\n", escape_markdown(&report.flake)));
    out.push_str(&format!(
        "- Rules: {} ({} failed, {} could not be checked, {} passed, {} not applicable)\n\n",
        report.findings.len(),
        counts.fail,
        counts.error,
        counts.pass,
        counts.not_applicable
    ));

    out.push_str("| Result | Severity | Rule | Title |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for finding in &ordered {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            result_label(&finding.outcome),
            finding.rule.severity.as_str(),
            finding.rule.id,
            escape_markdown(&finding.rule.title)
        ));
    }

    if counts.fail > 0 {
        out.push_str("\n## Failed rules\n");
        for finding in &ordered {
            if let Outcome::Fail(_) = finding.outcome {
                push_failed_section(&mut out, finding);
            }
        }
    }

    if counts.error > 0 {
        out.push_str("\n## Rules that could not be checked\n");
        for finding in &ordered {
            if let Outcome::Error(_) = finding.outcome {
                push_error_section(&mut out, finding);
            }
        }
    }

    out
}

fn result_label(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Fail(_) => "FAIL",
        Outcome::Error(_) => "ERROR",
        Outcome::Pass => "PASS",
        Outcome::NotApplicable(_) => "N/A",
    }
}

/// Appends the heading and the severity and option lines shared by the
/// failed and errored sections.
fn push_section_head(out: &mut String, finding: &Finding) {
    out.push_str(&format!(
        "\n### {}: {}\n\n",
        finding.rule.id,
        escape_markdown(&finding.rule.title)
    ));
    out.push_str(&format!("- Severity: {}\n", finding.rule.severity.as_str()));
    out.push_str(&format!("- Option: `{}`\n", finding.rule.option_path));
}

fn push_failed_section(out: &mut String, finding: &Finding) {
    push_section_head(out, finding);
    let message = outcome_message(&finding.outcome).unwrap_or_default();
    out.push_str(&format!("- Found: {}\n\n", escape_markdown(message)));
    out.push_str(&format!("{}\n\n", escape_markdown(&finding.rule.rationale)));
    out.push_str("```nix\n");
    out.push_str(&finding.rule.fix);
    out.push_str("\n```\n");
}

fn push_error_section(out: &mut String, finding: &Finding) {
    push_section_head(out, finding);
    let message = outcome_message(&finding.outcome).unwrap_or_default();
    out.push_str(&format!("- Error: {}\n", escape_markdown(message)));
}

/// Makes text from the audited flake safe to place in Markdown: control,
/// line-separator and bidirectional-control characters become spaces, and
/// characters that Markdown or HTML would interpret get a backslash.
pub(crate) fn escape_markdown(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe_char(c) {
            escaped.push(' ');
        } else if "\\`*_[]<>|~".contains(c) {
            escaped.push('\\');
            escaped.push(c);
        } else {
            escaped.push(c);
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Check, Rule, Severity};
    use crate::report::sample_report;
    use serde_json::Value;

    fn unused_check(_value: &Value) -> Outcome {
        Outcome::Pass
    }

    #[test]
    fn matches_the_snapshot() {
        assert_eq!(
            render_markdown(&sample_report()),
            include_str!("../../tests/snapshots/report.md")
        );
    }

    #[test]
    fn escape_markdown_leaves_plain_text_alone() {
        assert_eq!(
            escape_markdown("plain text 1.2, ok!"),
            "plain text 1.2, ok!"
        );
    }

    #[test]
    fn escape_markdown_escapes_special_characters() {
        assert_eq!(escape_markdown("<script>"), "\\<script\\>");
        assert_eq!(escape_markdown("a|b"), "a\\|b");
        assert_eq!(escape_markdown("`"), "\\`");
    }

    #[test]
    fn escape_markdown_turns_control_characters_into_spaces() {
        assert_eq!(escape_markdown("a\nb"), "a b");
        assert_eq!(escape_markdown("a\u{1b}b"), "a b");
        assert_eq!(escape_markdown("a\u{202e}b"), "a b");
        assert_eq!(escape_markdown("a\u{2028}b"), "a b");
    }

    #[test]
    fn output_has_no_escape_character_and_no_raw_html() {
        let output = render_markdown(&sample_report());
        assert!(!output.contains('\u{1b}'));
        assert!(!output.contains("<b>"));
    }

    #[test]
    fn passing_report_has_no_detail_sections() {
        let report = Report {
            flake: ".".to_string(),
            host: "h".to_string(),
            findings: vec![Finding {
                rule: Rule {
                    id: "P-1".to_string(),
                    title: "Passes".to_string(),
                    option_path: "example".to_string(),
                    applies_if: None,
                    severity: Severity::Low,
                    rationale: "Example.".to_string(),
                    fix: "example = true;".to_string(),
                    check: Check::One(unused_check),
                },
                outcome: Outcome::Pass,
            }],
        };
        let output = render_markdown(&report);
        assert!(!output.contains("## Failed rules"));
        assert!(!output.contains("## Rules that could not be checked"));
        assert!(output.ends_with("| PASS | low | P-1 | Passes |\n"));
    }
}
