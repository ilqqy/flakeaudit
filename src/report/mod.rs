//! Reporters: turn findings into text for people (terminal, Markdown) or for
//! programs (JSON).
//!
//! Every reporter is a function from `&Report` to `String`. Returning a
//! string instead of printing keeps reporters free of I/O, so tests can
//! compare their output with a stored snapshot.

use std::cmp::Reverse;

use crate::model::{Finding, Outcome, Severity};

mod json;
mod markdown;
mod nix_module;
mod sarif;
mod terminal;

pub use json::render_json;
pub(crate) use markdown::escape_markdown;
pub use markdown::render_markdown;
pub use nix_module::render_nix_module;
pub use sarif::{render_sarif, render_sarif_multi};
pub use terminal::{render_terminal, sanitize};

/// Characters that can spoof or corrupt terminal and Markdown output:
/// Unicode control characters (`Cc`), line/paragraph separators (`U+2028`,
/// `U+2029`), and Unicode bidirectional control characters (UAX #9).
pub(crate) fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Everything a reporter needs: what was audited and what was found.
#[derive(Debug, Clone)]
pub struct Report {
    /// The flake reference as given on the command line, for example `.`.
    pub flake: String,
    /// The host under `nixosConfigurations`.
    pub host: String,
    /// One finding per rule, in rule order.
    pub findings: Vec<Finding>,
}

/// How many findings had each outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    pub pass: usize,
    pub fail: usize,
    pub not_applicable: usize,
    pub error: usize,
}

pub fn count(findings: &[Finding]) -> Counts {
    let mut counts = Counts::default();
    for finding in findings {
        match finding.outcome {
            Outcome::Pass => counts.pass += 1,
            Outcome::Fail(_) => counts.fail += 1,
            Outcome::NotApplicable(_) => counts.not_applicable += 1,
            Outcome::Error(_) => counts.error += 1,
        }
    }
    counts
}

/// Severity-weighted security score (`0..=100`) and letter grade (`A+`..`F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityScore {
    pub score: u8,
    pub grade: &'static str,
    pub passed: usize,
    pub applicable: usize,
}

/// Computes a severity-weighted security score across all applicable findings.
/// Bloat rules do not count: a full disk is not a weaker host.
///
/// Weights: Critical=4, High=3, Medium=2, Low=1. `NotApplicable` findings are
/// excluded; `Error` findings count against the score (fail-closed). A
/// `Critical` rule that failed or could not be checked caps the grade at `C`.
pub fn security_score(findings: &[Finding]) -> SecurityScore {
    let mut earned: usize = 0;
    let mut possible: usize = 0;
    let mut passed: usize = 0;
    let mut applicable: usize = 0;
    let mut critical_not_passed = false;

    for finding in findings.iter().filter(|f| !f.rule.is_bloat()) {
        let weight = match finding.rule.severity {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
        };
        match finding.outcome {
            Outcome::Pass => {
                earned += weight;
                possible += weight;
                passed += 1;
                applicable += 1;
            }
            Outcome::Fail(_) | Outcome::Error(_) => {
                possible += weight;
                applicable += 1;
                if finding.rule.severity == Severity::Critical {
                    critical_not_passed = true;
                }
            }
            Outcome::NotApplicable(_) => {}
        }
    }

    let score = (earned * 100 + possible / 2)
        .checked_div(possible)
        .unwrap_or(100)
        .min(100) as u8;
    let mut grade = match score {
        100 if earned == possible && possible > 0 => "A+",
        90..=100 => "A",
        80..=89 => "B",
        65..=79 => "C",
        50..=64 => "D",
        _ => "F",
    };
    if critical_not_passed && matches!(grade, "A+" | "A" | "B") {
        grade = "C";
    }

    SecurityScore {
        score,
        grade,
        passed,
        applicable,
    }
}

/// Lowercase name of an outcome, used in JSON and as a sort key.
pub fn outcome_name(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Pass => "pass",
        Outcome::Fail(_) => "fail",
        Outcome::NotApplicable(_) => "not_applicable",
        Outcome::Error(_) => "error",
    }
}

/// The text an outcome carries, if any.
pub fn outcome_message(outcome: &Outcome) -> Option<&str> {
    match outcome {
        Outcome::Pass => None,
        Outcome::Fail(message) | Outcome::NotApplicable(message) | Outcome::Error(message) => {
            Some(message)
        }
    }
}

/// The order in which people read findings: failures first, most severe
/// first; then errors; then passes; then rules that did not apply. Within
/// each group the rule order is kept.
pub fn display_order(findings: &[Finding]) -> Vec<&Finding> {
    let mut ordered: Vec<&Finding> = Vec::new();
    let mut failures: Vec<&Finding> = Vec::new();
    for finding in findings {
        if let Outcome::Fail(_) = finding.outcome {
            failures.push(finding);
        }
    }
    // Most severe first. `sort_by_key` is stable: equal severities keep their
    // rule order. `Reverse` flips the comparison, so High sorts before Low.
    failures.sort_by_key(|finding| Reverse(finding.rule.severity));
    ordered.extend(failures);

    for wanted in ["error", "pass", "not_applicable"] {
        for finding in findings {
            if outcome_name(&finding.outcome) == wanted {
                ordered.push(finding);
            }
        }
    }
    ordered
}

/// The report that every reporter's snapshot test renders.
///
/// It covers every outcome and severity, a fix that spans several lines, and
/// messages with hostile text. Messages can contain text from the audited
/// flake (option values, Nix error messages), so reporters must not let it
/// inject terminal escape sequences or Markdown/HTML.
#[cfg(test)]
pub(crate) fn sample_report() -> Report {
    use crate::model::{Check, Rule, Severity};
    use serde_json::Value;

    fn unused_check(_value: &Value) -> Outcome {
        Outcome::Pass
    }

    fn sample_rule(id: &str, title: &str, severity: Severity, fix: &str) -> Rule {
        Rule {
            id: id.to_string(),
            title: title.to_string(),
            option_path: format!("example.{}", id.to_lowercase().replace('-', "_")),
            applies_if: None,
            severity,
            rationale: format!("Why {id} matters."),
            fix: fix.to_string(),
            check: Check::One(unused_check),
        }
    }

    let mut applies = sample_rule(
        "EX-004",
        "Applies only to a service",
        Severity::Critical,
        "x = 1;",
    );
    applies.applies_if = Some("example.service.enable".to_string());

    let findings = vec![
        Finding {
            rule: sample_rule("EX-001", "Low rule that passes", Severity::Low, "a = true;"),
            outcome: Outcome::Pass,
        },
        Finding {
            rule: sample_rule(
                "EX-002",
                "High rule that fails",
                Severity::High,
                "# First remove the old setting.\nb = false;",
            ),
            outcome: Outcome::Fail("b is true".to_string()),
        },
        Finding {
            rule: sample_rule("EX-003", "Medium rule that errors", Severity::Medium, "c = 1;"),
            outcome: Outcome::Error(
                "could not read example.ex_003: nix evaluation failed: value `x` is <b>bold</b> | [link](http://example.invalid) \u{1b}[31mred\u{1b}[0m\nsecond line"
                    .to_string(),
            ),
        },
        Finding {
            rule: applies,
            outcome: Outcome::NotApplicable("example.service.enable is false".to_string()),
        },
        Finding {
            rule: sample_rule("EX-005", "Critical rule that fails", Severity::Critical, "e = \"no\";"),
            outcome: Outcome::Fail("e is \"yes\"".to_string()),
        },
    ];

    Report {
        flake: ".".to_string(),
        host: "example-host".to_string(),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Check, Rule, Severity};
    use serde_json::Value;

    fn unused_check(_value: &Value) -> Outcome {
        Outcome::Pass
    }

    fn finding(id: &str, severity: Severity, outcome: Outcome) -> Finding {
        Finding {
            rule: Rule {
                id: id.to_string(),
                title: "Example".to_string(),
                option_path: "example".to_string(),
                applies_if: None,
                severity,
                rationale: "Example.".to_string(),
                fix: "example = true;".to_string(),
                check: Check::One(unused_check),
            },
            outcome,
        }
    }

    #[test]
    fn bloat_does_not_change_the_security_score() {
        let mut findings = vec![finding("FW-001", Severity::High, Outcome::Pass)];
        let before = security_score(&findings);
        findings.push(finding(
            "BLOAT-001",
            Severity::Low,
            Outcome::Fail("x".to_string()),
        ));
        assert_eq!(security_score(&findings), before);
        assert_eq!(before.grade, "A+");
    }

    #[test]
    fn sample_report_orders_as_documented() {
        let report = sample_report();
        let ids: Vec<&str> = display_order(&report.findings)
            .iter()
            .map(|f| f.rule.id.as_str())
            .collect();
        assert_eq!(ids, vec!["EX-005", "EX-002", "EX-003", "EX-001", "EX-004"]);
    }

    #[test]
    fn counts_each_outcome() {
        let findings = vec![
            finding("A", Severity::Low, Outcome::Pass),
            finding("B", Severity::Low, Outcome::Fail("x".to_string())),
            finding("C", Severity::Low, Outcome::Fail("x".to_string())),
            finding("D", Severity::Low, Outcome::Error("x".to_string())),
        ];
        assert_eq!(
            count(&findings),
            Counts {
                pass: 1,
                fail: 2,
                not_applicable: 0,
                error: 1
            }
        );
    }

    #[test]
    fn orders_failures_by_severity_then_errors_passes_and_not_applicable() {
        let findings = vec![
            finding(
                "NA",
                Severity::High,
                Outcome::NotApplicable("x".to_string()),
            ),
            finding("PASS", Severity::Critical, Outcome::Pass),
            finding("LOW", Severity::Low, Outcome::Fail("x".to_string())),
            finding("ERR", Severity::Medium, Outcome::Error("x".to_string())),
            finding("CRIT", Severity::Critical, Outcome::Fail("x".to_string())),
            finding("LOW2", Severity::Low, Outcome::Fail("x".to_string())),
        ];
        let ids: Vec<&str> = display_order(&findings)
            .iter()
            .map(|f| f.rule.id.as_str())
            .collect();
        assert_eq!(ids, vec!["CRIT", "LOW", "LOW2", "ERR", "PASS", "NA"]);
    }

    #[test]
    fn security_score_weights_severities_and_caps_critical_failures() {
        let all_pass = vec![
            finding("A", Severity::High, Outcome::Pass),
            finding(
                "B",
                Severity::Low,
                Outcome::NotApplicable("off".to_string()),
            ),
        ];
        let s = security_score(&all_pass);
        assert_eq!(s.score, 100);
        assert_eq!(s.grade, "A+");
        assert_eq!(s.applicable, 1);

        // Even with high numeric pass weight, a critical failure caps the grade at C.
        let crit_fail = vec![
            finding("A", Severity::Critical, Outcome::Fail("root".to_string())),
            finding("B", Severity::High, Outcome::Pass),
            finding("C", Severity::High, Outcome::Pass),
            finding("D", Severity::High, Outcome::Pass),
            finding("E", Severity::High, Outcome::Pass),
            finding("F", Severity::High, Outcome::Pass),
            finding("G", Severity::High, Outcome::Pass),
        ];
        let s2 = security_score(&crit_fail);
        assert!(s2.score >= 80);
        assert_eq!(s2.grade, "C");

        // Not knowing is no better than failing.
        let mut unreadable = crit_fail;
        unreadable[0].outcome = Outcome::Error("boom".to_string());
        assert_eq!(security_score(&unreadable), s2);
    }
}
