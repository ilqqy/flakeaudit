//! Audit logging rules.

use serde_json::Value;

use super::check_bool;
use crate::model::{Check, Outcome, Rule, Severity};

pub fn rules() -> Vec<Rule> {
    vec![Rule {
        id: "AUDIT-001".to_string(),
        title: "The audit daemon is enabled".to_string(),
        option_path: "security.auditd.enable".to_string(),
        applies_if: None,
        severity: Severity::Medium,
        rationale: "auditd writes kernel audit events, such as logins, privilege changes and \
                    changes to watched files, to disk. Without it, an investigation after a \
                    compromise has much less to work with. It records little until audit \
                    rules are configured."
            .to_string(),
        fix: "security.auditd.enable = true;\n\
              security.audit.enable = true;\n\
              # Example rule: record writes to the sudo configuration.\n\
              # security.audit.rules = [ \"-w /etc/sudoers -p wa -k sudoers\" ];"
            .to_string(),
        check: Check::One(check_auditd),
    }]
}

fn check_auditd(value: &Value) -> Outcome {
    check_bool("security.auditd.enable", value, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn auditd_passes_when_enabled() {
        assert_eq!(check_auditd(&json!(true)), Outcome::Pass);
    }

    #[test]
    fn auditd_fails_when_disabled() {
        assert_eq!(
            check_auditd(&json!(false)),
            Outcome::Fail("security.auditd.enable is false".to_string())
        );
    }

    #[test]
    fn auditd_errors_on_a_wrong_type() {
        assert_eq!(
            check_auditd(&json!("yes")),
            Outcome::Error("security.auditd.enable: expected a boolean, got \"yes\"".to_string())
        );
    }
}
