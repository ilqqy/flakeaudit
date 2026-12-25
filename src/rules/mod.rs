//! The audit rules, grouped by area. Each area file exposes `rules()`.
//!
//! Rules are plain data (see [`crate::model::Rule`]). Check functions only
//! look at the JSON value they are given; they never run Nix themselves.

use serde_json::Value;

use crate::model::{Outcome, Rule};

mod accounts;
mod audit;
mod bloat;
mod firewall;
mod kernel;
mod services;
mod ssh;

/// Every rule, in the order reports list them.
pub fn all_rules() -> Vec<Rule> {
    let mut rules = Vec::new();
    rules.extend(ssh::rules());
    rules.extend(firewall::rules());
    rules.extend(accounts::rules());
    rules.extend(kernel::rules());
    rules.extend(services::rules());
    rules.extend(audit::rules());
    rules.extend(bloat::rules());
    rules
}

/// Passes when `value` is the boolean `wanted` and fails when it is the other
/// boolean. Any other JSON type is an error, never a pass.
///
/// `name` is the option name used in the failure text, for example
/// `PasswordAuthentication is true`.
fn check_bool(name: &str, value: &Value, wanted: bool) -> Outcome {
    match value.as_bool() {
        Some(actual) if actual == wanted => Outcome::Pass,
        Some(actual) => Outcome::Fail(format!("{name} is {actual}")),
        None => wrong_type(name, "a boolean", value),
    }
}

/// The outcome for a value whose JSON type is not what the rule expects.
fn wrong_type(name: &str, expected: &str, value: &Value) -> Outcome {
    Outcome::Error(format!("{name}: expected {expected}, got {value}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::validate_option_path;
    use serde_json::json;
    use std::collections::HashSet;

    #[test]
    fn rule_ids_are_unique() {
        let mut seen = HashSet::new();
        for rule in all_rules() {
            assert!(seen.insert(rule.id.clone()), "duplicate id {}", rule.id);
        }
    }

    #[test]
    fn every_rule_has_its_texts() {
        for rule in all_rules() {
            assert!(!rule.title.is_empty(), "{} has no title", rule.id);
            assert!(!rule.rationale.is_empty(), "{} has no rationale", rule.id);
            assert!(!rule.fix.is_empty(), "{} has no fix", rule.id);
        }
    }

    #[test]
    fn every_option_path_is_accepted_by_the_loader() {
        for rule in all_rules() {
            assert_eq!(
                validate_option_path(&rule.option_path),
                Ok(()),
                "{}",
                rule.id
            );
            if let Some(path) = &rule.applies_if {
                assert_eq!(validate_option_path(path), Ok(()), "{}", rule.id);
            }
        }
    }

    #[test]
    fn check_bool_passes_fails_and_rejects_other_types() {
        assert_eq!(check_bool("X", &json!(false), false), Outcome::Pass);
        assert_eq!(
            check_bool("X", &json!(true), false),
            Outcome::Fail("X is true".to_string())
        );
        assert_eq!(
            check_bool("X", &json!("false"), false),
            Outcome::Error("X: expected a boolean, got \"false\"".to_string())
        );
        assert!(matches!(
            check_bool("X", &json!(null), true),
            Outcome::Error(_)
        ));
    }
}
