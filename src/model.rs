//! Core types shared by every module: severities, outcomes, rules and findings.
//!
//! A rule is plain data. It names the NixOS option it reads and carries an
//! ordinary function that turns the evaluated JSON value of that option into
//! an [`Outcome`]. The runner does all I/O; check functions never do.

use serde_json::Value;

/// The `option_path` of rules that read the flake's lock file instead of an
/// option of one host.
pub const FLAKE_LOCK: &str = "flake.lock";

/// How serious a failed rule is. Rules are rated by what an attacker gains and
/// what they need first:
///
/// - `Critical`: someone on the network can take over the machine in one step.
/// - `High`: a direct path to root, or serious exposure of data or services.
/// - `Medium`: useful only with another weakness, or with physical access.
/// - `Low`: extra hardening or visibility; little risk on its own. Also every
///   bloat rule, which is not about security at all.
///
/// Variants are declared from least to most severe on purpose: the derived
/// `PartialOrd`/`Ord` compare enum variants in declaration order, so
/// `Severity::Low < Severity::Critical`. `--fail-on` depends on that order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Lowercase name used in reports and on the command line.
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// The inverse of [`Severity::as_str`]: `"high"` gives `Some(High)`.
    /// Any other text gives `None`.
    pub fn from_name(name: &str) -> Option<Severity> {
        match name {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

/// Result of checking one rule against one host's evaluated configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The configuration satisfies the rule.
    Pass,
    /// The configuration violates the rule. The text states what was found,
    /// for example `PermitRootLogin is "yes"`.
    Fail(String),
    /// The rule does not apply to this host, for example SSH rules when sshd
    /// is disabled. The text states why.
    NotApplicable(String),
    /// The rule could not be checked: the option does not exist, evaluation
    /// failed, or the value had an unexpected type. The text states what went
    /// wrong. An error is never a pass: we cannot vouch for a setting we could
    /// not read.
    Error(String),
}

/// One check, as plain data.
///
/// The runner evaluates `option_path` for a host and calls `check` with the
/// resulting JSON value. If `applies_if` is set, the runner evaluates that
/// option first and reports [`Outcome::NotApplicable`] when it is `false`.
#[derive(Debug, Clone)]
pub struct Rule {
    /// Stable identifier shown in reports, for example `SSH-001`.
    pub id: String,
    /// One-line summary.
    pub title: String,
    /// Option to evaluate, relative to `config`, for example
    /// `services.openssh.settings.PermitRootLogin`, or [`FLAKE_LOCK`].
    pub option_path: String,
    /// Boolean option that must be `true` for this rule to apply, for example
    /// `services.openssh.enable`. `None` means the rule always applies.
    ///
    /// This is a separate field instead of pointing `option_path` at a parent
    /// attrset such as `services.openssh`: evaluating a whole attrset to JSON
    /// forces every option in it, and a single removed option (which throws
    /// when read) makes the entire evaluation fail.
    pub applies_if: Option<String>,
    /// How serious a failure of this rule is.
    pub severity: Severity,
    /// Why the setting matters, in a sentence or two.
    pub rationale: String,
    /// Nix snippet that fixes a failure.
    pub fix: String,
    /// Turns the evaluated option value(s) into an outcome.
    pub check: Check,
}

impl Rule {
    /// Whether this rule is about wasted space instead of security.
    pub fn is_bloat(&self) -> bool {
        self.id.starts_with("BLOAT-")
    }

    /// The options `check` needs, without `applies_if`: `option_path`, plus
    /// the second option of a [`Check::Two`].
    pub fn checked_paths(&self) -> Vec<&String> {
        match &self.check {
            Check::One(_) => vec![&self.option_path],
            Check::Two { other_path, .. } => vec![&self.option_path, other_path],
        }
    }
}

/// How a rule judges option values. Plain function pointers: no captured
/// state, no I/O.
#[derive(Debug, Clone)]
pub enum Check {
    /// The value of `option_path` is enough to decide.
    One(fn(&Value) -> Outcome),
    /// `option_path` only makes sense together with a second option. For
    /// example, `PermitRootLogin = "yes"` allows a root password only while
    /// `PasswordAuthentication` is on.
    ///
    /// `check` gets the value of `option_path` first, then `other_path`. The
    /// runner calls it only when both could be read; otherwise the rule is an
    /// [`Outcome::Error`].
    Two {
        other_path: String,
        check: fn(&Value, &Value) -> Outcome,
    },
}

/// The result of running one rule against one host. Reporters consume these.
#[derive(Debug, Clone)]
pub struct Finding {
    /// A copy of the rule, not a reference, so a finding owns all of its data
    /// and the struct needs no lifetime parameter.
    pub rule: Rule,
    pub outcome: Outcome,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_order_from_low_to_critical() {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn severity_names_are_lowercase() {
        assert_eq!(Severity::Low.as_str(), "low");
        assert_eq!(Severity::Medium.as_str(), "medium");
        assert_eq!(Severity::High.as_str(), "high");
        assert_eq!(Severity::Critical.as_str(), "critical");
    }

    #[test]
    fn severity_names_round_trip() {
        for severity in [
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::from_name(severity.as_str()), Some(severity));
        }
        assert_eq!(Severity::from_name("High"), None);
        assert_eq!(Severity::from_name(""), None);
    }

    fn fails_unless_true(value: &Value) -> Outcome {
        if value.as_bool() == Some(true) {
            Outcome::Pass
        } else {
            Outcome::Fail(format!("value is {value}"))
        }
    }

    #[test]
    fn a_rule_carries_its_check_as_a_plain_function() {
        let rule = Rule {
            id: "TEST-001".to_string(),
            title: "Example".to_string(),
            option_path: "example.enable".to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "Example rationale.".to_string(),
            fix: "example.enable = true;".to_string(),
            check: Check::One(fails_unless_true),
        };
        assert_eq!(rule.checked_paths(), vec!["example.enable"]);
        let Check::One(check) = rule.check else {
            panic!("expected a one-option check");
        };
        assert_eq!(check(&Value::Bool(true)), Outcome::Pass);
        assert_eq!(
            check(&Value::Bool(false)),
            Outcome::Fail("value is false".to_string())
        );
    }
}
