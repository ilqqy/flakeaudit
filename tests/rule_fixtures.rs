//! Runs the rules against the synthetic hosts in `tests/fixtures/`.
//!
//! Each fixture is a JSON object:
//!
//! ```json
//! {
//!   "description": "what this synthetic host is",
//!   "options": { "<option path>": <evaluated value>, ... },
//!   "expected": { "<rule id>": "pass" | "fail" | "not_applicable" | "error", ... }
//! }
//! ```
//!
//! `options` holds what `nix eval --json` would print for each option path,
//! including the `applies_if` options. The rules listed in `expected` go
//! through the real runner ([`run_rules`]), so conditions are honoured: an
//! option missing from `options` shows up as an `error`.

// clippy.toml allows unwrap only inside #[test] functions; the helpers below
// are test code too, and a panic is the right way for them to fail.
#![allow(clippy::unwrap_used)]

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use flakeaudit::model::{Outcome, Rule, FLAKE_LOCK};
use flakeaudit::rules::all_rules;
use flakeaudit::runner::{run_rules, Values};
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

/// One expectation from one fixture, after running the check.
struct CheckResult {
    fixture: String,
    rule_id: String,
    expected: String,
    actual: String,
}

fn run_all_fixtures() -> Vec<CheckResult> {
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

        let mut values = Values::new();
        for (path, value) in options {
            values.insert(path.clone(), Ok(value.clone()));
        }

        // Only the rules this fixture has expectations for.
        let mut rules: Vec<Rule> = Vec::new();
        for id in expected.keys() {
            match all_rules().into_iter().find(|rule| &rule.id == id) {
                Some(rule) => rules.push(rule),
                None => panic!("{name}: no rule with id {id}"),
            }
        }

        for finding in run_rules(&rules, &values) {
            let id = &finding.rule.id;
            let kind = expected[id]
                .as_str()
                .unwrap_or_else(|| panic!("{name}: expected kind for {id} must be a string"));
            results.push(CheckResult {
                fixture: name.clone(),
                rule_id: id.clone(),
                expected: kind.to_string(),
                actual: outcome_kind(&finding.outcome).to_string(),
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

/// `lib.mkAuditCheck` lists the options it reads by hand. One that is missing
/// there would make its rule an error in every `nix flake check`.
#[test]
fn mk_audit_check_reads_every_option_the_rules_need() {
    let flake = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("flake.nix"));
    let flake = flake.unwrap();
    for rule in all_rules() {
        for path in rule.checked_paths().into_iter().chain(&rule.applies_if) {
            // The lock file is not an option, so it is not read with readPath.
            let reader = if path == FLAKE_LOCK { "{" } else { "readPath " };
            assert!(
                flake.contains(&format!("\"{path}\" = {reader}")),
                "{}: flake.nix does not read {path}",
                rule.id
            );
        }
    }
}

/// The README table is what people read to learn what a severity means for
/// them, so it must list every rule with the severity the code uses.
#[test]
fn readme_lists_every_rule_with_its_severity() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let readme = fs::read_to_string(path).unwrap();
    for rule in all_rules() {
        let row = readme
            .lines()
            .find(|line| line.starts_with(&format!("| `{}`", rule.id)))
            .unwrap_or_else(|| panic!("{} is not in the README table", rule.id));
        let severity = row.split('|').nth(2).unwrap();
        assert!(severity.contains(rule.severity.as_str()), "{row}");
    }
}
