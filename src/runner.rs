//! Runner: loads the options the rules need, then runs every rule.
//!
//! The work is split in two so that the logic can be tested without Nix:
//! [`audit`] does the I/O (it asks the loader for option values), and
//! [`run_rules`] is a pure function from loaded values to findings.

use std::collections::{HashMap, HashSet};
use std::panic;

use serde_json::Value;

use crate::loader::{LoadError, Loader};
use crate::model::{Check, Finding, Outcome, Rule};

/// The result of evaluating each option path, keyed by that path.
///
/// Errors are kept next to the successes: a failed evaluation only affects
/// the rules that read that option.
pub type Values = HashMap<String, Result<Value, LoadError>>;

/// Progress update emitted by [`audit_with_progress`] before each `nix eval`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditProgress {
    /// Option path about to be evaluated.
    pub option_path: String,
    /// Number of option evaluations completed so far.
    pub completed: usize,
    /// Current total number of option evaluations expected for this audit.
    /// May shrink once `applies_if` options evaluate to `false`.
    pub total: usize,
}

/// Loads what `rules` need through `loader`, then runs them.
///
/// Each option is evaluated at most once, even when several rules read it.
/// Options of rules that do not apply (for example SSH settings when sshd is
/// off) are never evaluated, since every `nix eval` costs time.
pub fn audit(loader: &Loader, rules: &[Rule]) -> Vec<Finding> {
    audit_with_progress(loader, rules, |_| true)
}

/// Like [`audit`], calling `on_progress` before each batched `nix eval` round.
///
/// Returning `false` from `on_progress` stops loading further options early.
pub fn audit_with_progress<F>(loader: &Loader, rules: &[Rule], mut on_progress: F) -> Vec<Finding>
where
    F: FnMut(AuditProgress) -> bool,
{
    let mut values = Values::new();
    // Round 1 loads every `applies_if` condition plus unconditional options in
    // one batched `nix eval`. Round 2 loads every remaining option whose
    // condition evaluated to `true` in a second batched `nix eval`.
    loop {
        let paths = options_to_load(rules, &values);
        if paths.is_empty() {
            break;
        }
        let completed = values.len();
        let total = completed + remaining_option_count(rules, &values);
        let label = match paths.as_slice() {
            [single] => single.clone(),
            [first, rest @ ..] => format!("{first} (+{} more)", rest.len()),
            [] => String::new(),
        };
        if !on_progress(AuditProgress {
            option_path: label,
            completed,
            total,
        }) {
            break;
        }
        let batch = loader.eval_options(&paths);
        for path in paths {
            let result = batch.get(&path).cloned().unwrap_or_else(|| {
                Err(LoadError::MissingAttribute(format!(
                    "attribute '{path}' was not returned by batch eval"
                )))
            });
            values.insert(path, result);
        }
    }
    run_rules(rules, &values)
}

/// Counts distinct option paths still needed (or potentially needed) given the
/// values already loaded.
pub fn remaining_option_count(rules: &[Rule], values: &Values) -> usize {
    let mut remaining: HashSet<&str> = HashSet::new();
    for rule in rules {
        match &rule.applies_if {
            None => {}
            Some(condition) => match values.get(condition) {
                None => {
                    remaining.insert(condition);
                }
                Some(Ok(Value::Bool(true))) => {}
                Some(_) => continue,
            },
        }
        for path in rule.checked_paths() {
            if !values.contains_key(path) {
                remaining.insert(path);
            }
        }
    }
    remaining.len()
}

/// Returns the option paths that are needed next and not yet in `values`,
/// each once, in rule order.
pub fn options_to_load(rules: &[Rule], values: &Values) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for rule in rules {
        let needed = match &rule.applies_if {
            None => rule.checked_paths(),
            Some(condition) => match values.get(condition) {
                // Not loaded yet: load the condition first.
                None => vec![condition],
                // The rule applies: its own options are needed.
                Some(Ok(Value::Bool(true))) => rule.checked_paths(),
                // false, an error or a non-boolean: the rule's options are
                // not needed, `run_rules` reports the reason.
                Some(_) => continue,
            },
        };
        for path in needed {
            if !values.contains_key(path) && !paths.contains(path) {
                paths.push(path.clone());
            }
        }
    }
    paths
}

/// Runs every rule against values that were already loaded. No I/O.
///
/// Returns one finding per rule, in the order of `rules`.
pub fn run_rules(rules: &[Rule], values: &Values) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules {
        findings.push(Finding {
            rule: rule.clone(),
            outcome: evaluate_rule(rule, values),
        });
    }
    findings
}

/// One `Error` finding per rule, for a host that could not be audited at all.
pub fn unchecked(rules: &[Rule], error: &LoadError) -> Vec<Finding> {
    rules
        .iter()
        .map(|rule| Finding {
            rule: rule.clone(),
            outcome: Outcome::Error(error.to_string()),
        })
        .collect()
}

fn evaluate_rule(rule: &Rule, values: &Values) -> Outcome {
    if let Some(condition) = &rule.applies_if {
        match values.get(condition) {
            None => return not_loaded(condition),
            Some(Err(error)) => {
                return Outcome::Error(format!("could not read {condition}: {error}"))
            }
            Some(Ok(Value::Bool(true))) => {}
            Some(Ok(Value::Bool(false))) => {
                return Outcome::NotApplicable(format!("{condition} is false"))
            }
            Some(Ok(other)) => {
                return Outcome::Error(format!("{condition}: expected a boolean, got {other}"))
            }
        }
    }

    let value = match loaded(&rule.option_path, values) {
        Ok(value) => value,
        Err(outcome) => return outcome,
    };
    match &rule.check {
        Check::One(check) => run_check(rule, || check(value)),
        Check::Two { other_path, check } => match loaded(other_path, values) {
            Ok(other) => run_check(rule, || check(value, other)),
            Err(outcome) => outcome,
        },
    }
}

/// The value of `path`, or the `Error` outcome for a rule that needs it.
fn loaded<'a>(path: &str, values: &'a Values) -> Result<&'a Value, Outcome> {
    match values.get(path) {
        None => Err(not_loaded(path)),
        Some(Err(error)) => Err(Outcome::Error(format!("could not read {path}: {error}"))),
        Some(Ok(value)) => Ok(value),
    }
}

/// Only reachable through a bug: `audit` loads every path a rule needs.
fn not_loaded(path: &str) -> Outcome {
    Outcome::Error(format!("{path} was not loaded"))
}

/// Calls the rule's check, turning a panic into an `Error` outcome.
///
/// A check should never panic, but if one does (a bug in that rule), the
/// other rules must still run and the report must still be written.
/// `catch_unwind` does not catch everything: a build with `panic = "abort"`
/// would still stop the process. We do not set that.
fn run_check(rule: &Rule, check: impl FnOnce() -> Outcome + panic::UnwindSafe) -> Outcome {
    match panic::catch_unwind(check) {
        Ok(outcome) => outcome,
        Err(_) => Outcome::Error(format!(
            "the check for {} panicked; this is a bug in flakeaudit",
            rule.id
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use serde_json::json;

    fn passes_when_true(value: &Value) -> Outcome {
        if value == &json!(true) {
            Outcome::Pass
        } else {
            Outcome::Fail(format!("value is {value}"))
        }
    }

    fn always_panics(_value: &Value) -> Outcome {
        panic!("broken check")
    }

    fn rule(id: &str, option_path: &str, applies_if: Option<&str>) -> Rule {
        Rule {
            id: id.to_string(),
            title: "Example".to_string(),
            option_path: option_path.to_string(),
            applies_if: applies_if.map(|path| path.to_string()),
            severity: Severity::Low,
            rationale: "Example.".to_string(),
            fix: "example = true;".to_string(),
            check: Check::One(passes_when_true),
        }
    }

    fn values(entries: &[(&str, Result<Value, LoadError>)]) -> Values {
        let mut values = Values::new();
        for (path, result) in entries {
            values.insert(path.to_string(), result.clone());
        }
        values
    }

    fn outcomes(findings: &[Finding]) -> Vec<Outcome> {
        findings.iter().map(|f| f.outcome.clone()).collect()
    }

    #[test]
    fn runs_checks_in_rule_order() {
        let rules = [rule("A", "a", None), rule("B", "b", None)];
        let values = values(&[("a", Ok(json!(true))), ("b", Ok(json!(false)))]);
        let findings = run_rules(&rules, &values);
        assert_eq!(findings[0].rule.id, "A");
        assert_eq!(
            outcomes(&findings),
            vec![Outcome::Pass, Outcome::Fail("value is false".to_string())]
        );
    }

    #[test]
    fn rule_is_not_applicable_when_its_condition_is_false() {
        let rules = [rule("A", "a", Some("service.enable"))];
        let values = values(&[("service.enable", Ok(json!(false)))]);
        assert_eq!(
            outcomes(&run_rules(&rules, &values)),
            vec![Outcome::NotApplicable(
                "service.enable is false".to_string()
            )]
        );
    }

    #[test]
    fn unreadable_condition_is_an_error_not_a_pass() {
        let rules = [
            rule("A", "a", Some("service.enable")),
            rule("B", "b", Some("other.enable")),
        ];
        let values = values(&[
            (
                "service.enable",
                Err(LoadError::EvalFailed("boom".to_string())),
            ),
            ("other.enable", Ok(json!("yes"))),
        ]);
        assert_eq!(
            outcomes(&run_rules(&rules, &values)),
            vec![
                Outcome::Error(
                    "could not read service.enable: nix evaluation failed: boom".to_string()
                ),
                Outcome::Error("other.enable: expected a boolean, got \"yes\"".to_string()),
            ]
        );
    }

    #[test]
    fn unreadable_option_only_affects_its_own_rule() {
        let rules = [rule("A", "a", None), rule("B", "b", None)];
        let values = values(&[
            ("a", Err(LoadError::MissingAttribute("no a".to_string()))),
            ("b", Ok(json!(true))),
        ]);
        assert_eq!(
            outcomes(&run_rules(&rules, &values)),
            vec![
                Outcome::Error("could not read a: not found: no a".to_string()),
                Outcome::Pass,
            ]
        );
    }

    #[test]
    fn a_panicking_check_does_not_stop_the_run() {
        let mut broken = rule("A", "a", None);
        broken.check = Check::One(always_panics);
        let rules = [broken, rule("B", "b", None)];
        let values = values(&[("a", Ok(json!(true))), ("b", Ok(json!(true)))]);
        assert_eq!(
            outcomes(&run_rules(&rules, &values)),
            vec![
                Outcome::Error("the check for A panicked; this is a bug in flakeaudit".to_string()),
                Outcome::Pass,
            ]
        );
    }

    fn passes_when_equal(value: &Value, other: &Value) -> Outcome {
        if value == other {
            Outcome::Pass
        } else {
            Outcome::Fail(format!("{value} is not {other}"))
        }
    }

    #[test]
    fn a_two_option_rule_loads_both_and_errors_if_either_is_unreadable() {
        let mut two = rule("A", "s.a", Some("s.enable"));
        two.check = Check::Two {
            other_path: "s.b".to_string(),
            check: passes_when_equal,
        };
        let rules = [two];
        let on = ("s.enable", Ok(json!(true)));

        let start = values(std::slice::from_ref(&on));
        assert_eq!(options_to_load(&rules, &start), vec!["s.a", "s.b"]);
        assert_eq!(remaining_option_count(&rules, &start), 2);

        let both = values(&[on.clone(), ("s.a", Ok(json!(1))), ("s.b", Ok(json!(2)))]);
        assert_eq!(
            outcomes(&run_rules(&rules, &both)),
            vec![Outcome::Fail("1 is not 2".to_string())]
        );

        let half = values(&[
            on,
            ("s.a", Ok(json!(1))),
            ("s.b", Err(LoadError::EvalFailed("boom".to_string()))),
        ]);
        assert_eq!(
            outcomes(&run_rules(&rules, &half)),
            vec![Outcome::Error(
                "could not read s.b: nix evaluation failed: boom".to_string()
            )]
        );
    }

    #[test]
    fn unchecked_reports_every_rule_as_an_error() {
        let rules = [rule("A", "a", None), rule("B", "b", Some("s.enable"))];
        let error = LoadError::InvalidInput("bad host".to_string());
        assert_eq!(
            outcomes(&unchecked(&rules, &error)),
            vec![Outcome::Error("invalid input: bad host".to_string()); 2]
        );
    }

    #[test]
    fn a_path_that_was_never_loaded_is_an_error() {
        let rules = [rule("A", "a", None)];
        assert_eq!(
            outcomes(&run_rules(&rules, &Values::new())),
            vec![Outcome::Error("a was not loaded".to_string())]
        );
    }

    #[test]
    fn loads_conditions_first_and_each_path_once() {
        let rules = [
            rule("A", "s.a", Some("s.enable")),
            rule("B", "s.b", Some("s.enable")),
            rule("C", "c", None),
            rule("D", "c", None),
        ];
        let empty = Values::new();
        assert_eq!(options_to_load(&rules, &empty), vec!["s.enable", "c"]);

        let enabled = values(&[("s.enable", Ok(json!(true))), ("c", Ok(json!(1)))]);
        assert_eq!(options_to_load(&rules, &enabled), vec!["s.a", "s.b"]);
    }

    #[test]
    fn skips_options_of_rules_that_do_not_apply() {
        let rules = [rule("A", "s.a", Some("s.enable"))];
        let disabled = values(&[("s.enable", Ok(json!(false)))]);
        assert!(options_to_load(&rules, &disabled).is_empty());
        let broken = values(&[("s.enable", Err(LoadError::NixNotFound))]);
        assert!(options_to_load(&rules, &broken).is_empty());
    }

    #[test]
    fn remaining_option_count_shrinks_when_conditions_are_false() {
        let rules = [
            rule("A", "s.a", Some("s.enable")),
            rule("B", "s.b", Some("s.enable")),
            rule("C", "c", None),
        ];
        assert_eq!(remaining_option_count(&rules, &Values::new()), 4);

        let disabled = values(&[("s.enable", Ok(json!(false)))]);
        assert_eq!(remaining_option_count(&rules, &disabled), 1);

        let enabled = values(&[("s.enable", Ok(json!(true))), ("c", Ok(json!(true)))]);
        assert_eq!(remaining_option_count(&rules, &enabled), 2);
    }
}
