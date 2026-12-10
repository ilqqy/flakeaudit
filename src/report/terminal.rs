//! Plain-text report for a terminal or a CI log.

use super::{count, display_order, is_unsafe_char, outcome_message, Report};
use crate::model::Outcome;

/// Renders the report as plain text. See the snapshot in
/// `tests/snapshots/terminal.txt`.
pub fn render_terminal(report: &Report) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "flakeaudit report for host {} (flake {})\n",
        sanitize(&report.host),
        sanitize(&report.flake)
    ));
    out.push('\n');

    for finding in display_order(&report.findings) {
        let label = match finding.outcome {
            Outcome::Pass => "PASS",
            Outcome::Fail(_) => "FAIL",
            Outcome::NotApplicable(_) => "N/A",
            Outcome::Error(_) => "ERROR",
        };
        out.push_str(&format!(
            "{:<7}{:<10}{:<12}{}\n",
            label,
            finding.rule.severity.as_str(),
            finding.rule.id,
            finding.rule.title
        ));

        if let Some(message) = outcome_message(&finding.outcome) {
            out.push_str("       ");
            out.push_str(&sanitize(message));
            out.push('\n');
        }

        if let Outcome::Fail(_) = finding.outcome {
            for (index, line) in finding.rule.fix.split('\n').enumerate() {
                if index == 0 {
                    out.push_str("       fix: ");
                } else {
                    out.push_str("            ");
                }
                out.push_str(line);
                out.push('\n');
            }
        }
    }

    let counts = count(&report.findings);
    out.push('\n');
    out.push_str(&format!(
        "{} rules: {} failed, {} could not be checked, {} passed, {} not applicable\n",
        report.findings.len(),
        counts.fail,
        counts.error,
        counts.pass,
        counts.not_applicable
    ));

    out
}

/// Escapes control, line-separator and Unicode bidirectional-control characters
/// so text from the audited flake cannot inject terminal escape sequences,
/// reorder displayed text, or fake extra lines in the report. Also used for
/// error messages printed to standard error.
pub fn sanitize(text: &str) -> String {
    let mut result = String::new();
    for c in text.chars() {
        if is_unsafe_char(c) {
            result.push_str(&c.escape_default().to_string());
        } else {
            result.push(c);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::sample_report;

    #[test]
    fn matches_the_snapshot() {
        assert_eq!(
            render_terminal(&sample_report()),
            include_str!("../../tests/snapshots/terminal.txt")
        );
    }

    #[test]
    fn output_contains_no_escape_character() {
        assert!(!render_terminal(&sample_report()).contains('\u{1b}'));
    }

    #[test]
    fn sanitize_leaves_plain_text_alone() {
        assert_eq!(sanitize("plain text, ünïcode"), "plain text, ünïcode");
    }

    #[test]
    fn sanitize_escapes_tab_and_escape() {
        assert_eq!(sanitize("a\tb"), "a\\tb");
        assert_eq!(sanitize("\u{1b}"), "\\u{1b}");
    }

    #[test]
    fn sanitize_escapes_bidi_controls_and_line_separators() {
        assert_eq!(sanitize("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(sanitize("a\u{2066}b\u{2069}c"), "a\\u{2066}b\\u{2069}c");
        assert_eq!(sanitize("a\u{2028}b\u{2029}c"), "a\\u{2028}b\\u{2029}c");
    }

    #[test]
    fn empty_report_renders_header_and_zero_summary() {
        let report = Report {
            flake: ".".to_string(),
            host: "h".to_string(),
            findings: Vec::new(),
        };
        assert_eq!(
            render_terminal(&report),
            "flakeaudit report for host h (flake .)\n\n\n0 rules: 0 failed, 0 could not be checked, 0 passed, 0 not applicable\n"
        );
    }
}
