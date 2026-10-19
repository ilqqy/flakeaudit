//! Runs every rule check against the synthetic hosts in `tests/fixtures/`.
//!
//! Each fixture is a JSON object:
//!
//! ```json
//! {
//!   "description": "what this synthetic host is",
//!   "options": { "<option path>": <evaluated value>, ... },
//!   "expected": { "<rule id>": "pass" | "fail" | "error", ... }
//! }
//! ```
//!
//! `options` holds what `nix eval --json` would print for each option path.
//! For every rule listed in `expected`, the test looks up the rule's
//! `option_path` in `options`, runs the check and compares the outcome kind.

// clippy.toml allows unwrap only inside #[test] functions; the helpers below
// are test code too, and a panic is the right way for them to fail.
#![allow(clippy::unwrap_used)]

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use flakeaudit::model::{Outcome, Rule};
use flakeaudit::rules::all_rules;
use serde_json::Value;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Every `*.json` file directly inside `tests/fixtures/`, sorted by name.
fn fixture_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(fixtures_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn outcome_kind(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Pass => "pass",
        Outcome::Fail(_) => "fail",
        Outcome::NotApplicable(_) => "not_applicable",
        Outcome::Error(_) => "error",
    }
}

fn find_rule<'a>(rules: &'a [Rule], id: &str) -> &'a Rule {
    match rules.iter().find(|rule| rule.id == id) {
        Some(rule) => rule,
        None => panic!("no rule with id {id}"),
    }
}

/// One expectation from one fixture, after running the check.
struct CheckResult {
    fixture: String,
    rule_id: String,
    expected: String,
    actual: String,
}

fn run_all_fixtures() -> Vec<CheckResult> {
    let rules = all_rules();
    let mut results = Vec::new();
    for path in fixture_files() {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let text = fs::read_to_string(&path).unwrap();
        let fixture: Value = serde_json::from_str(&text)
            .unwrap_or_else(|error| panic!("{name} is not valid JSON: {error}"));
        let options = fixture["options"]
            .as_object()
            .unwrap_or_else(|| panic!("{name}: \"options\" must be an object"));
        let expected = fixture["expected"]
            .as_object()
            .unwrap_or_else(|| panic!("{name}: \"expected\" must be an object"));

        for (id, kind) in expected {
            let rule = find_rule(&rules, id);
            let value = options
                .get(&rule.option_path)
                .unwrap_or_else(|| panic!("{name}: {id} needs option {}", rule.option_path));
            let kind = kind
                .as_str()
                .unwrap_or_else(|| panic!("{name}: expected kind for {id} must be a string"));
            results.push(CheckResult {
                fixture: name.clone(),
                rule_id: id.clone(),
                expected: kind.to_string(),
                actual: outcome_kind(&(rule.check)(value)).to_string(),
            });
        }
    }
    results
}

#[test]
fn every_fixture_expectation_holds() {
    let mut failures = Vec::new();
    for result in run_all_fixtures() {
        if result.actual != result.expected {
            failures.push(format!(
                "{} in {}: expected {}, got {}",
                result.rule_id, result.fixture, result.expected, result.actual
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_rule_has_a_passing_and_a_failing_fixture() {
    let mut covered = HashSet::new();
    for result in run_all_fixtures() {
        covered.insert((result.rule_id, result.expected));
    }
    for rule in all_rules() {
        for kind in ["pass", "fail"] {
            assert!(
                covered.contains(&(rule.id.clone(), kind.to_string())),
                "{} has no fixture expecting {kind}",
                rule.id
            );
        }
    }
}
