//! Rules about who can become root: sudo, user accounts and the Nix daemon.

use serde_json::Value;

use super::{check_bool, wrong_type};
use crate::model::{Outcome, Rule, Severity};

const SUDO_ENABLED: &str = "security.sudo.enable";

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "SUDO-001".to_string(),
            title: "sudo asks wheel members for a password".to_string(),
            option_path: "security.sudo.wheelNeedsPassword".to_string(),
            applies_if: Some(SUDO_ENABLED.to_string()),
            severity: Severity::High,
            rationale: "Without a password, any program running as a wheel user, such as a \
                        compromised browser or a malicious build script, can become root \
                        without the user noticing. The password prompt is the last barrier \
                        between a compromised user account and root."
                .to_string(),
            fix: "security.sudo.wheelNeedsPassword = true;".to_string(),
            check: check_wheel_needs_password,
        },
        Rule {
            id: "SUDO-002".to_string(),
            title: "Only wheel members can run the sudo program".to_string(),
            option_path: "security.sudo.execWheelOnly".to_string(),
            applies_if: Some(SUDO_ENABLED.to_string()),
            severity: Severity::Low,
            rationale: "By default every local account can run sudo, so a bug in sudo itself \
                        can be exploited from any account: CVE-2021-3156 (\"Baron Samedit\") \
                        gave root to every local user. With execWheelOnly, only wheel members \
                        can execute the program. Sudo rules for users outside wheel stop \
                        working."
                .to_string(),
            fix: "security.sudo.execWheelOnly = true;".to_string(),
            check: check_exec_wheel_only,
        },
        Rule {
            id: "USERS-001".to_string(),
            title: "User accounts are managed only by the configuration".to_string(),
            option_path: "users.mutableUsers".to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "With mutableUsers on, accounts and passwords can also be changed with \
                        useradd and passwd, and those changes survive rebuilds. The \
                        configuration then no longer describes the real accounts, so an audit \
                        of the configuration cannot vouch for them."
                .to_string(),
            fix: "# Every account that logs in needs a password or SSH key in the\n\
                  # configuration first, or you will lock yourself out:\n\
                  # users.users.<name>.hashedPasswordFile = \"/run/secrets/<name>-password\";\n\
                  users.mutableUsers = false;"
                .to_string(),
            check: check_mutable_users,
        },
        Rule {
            id: "NIX-001".to_string(),
            title: "Only root is trusted by the Nix daemon".to_string(),
            option_path: "nix.settings.trusted-users".to_string(),
            applies_if: None,
            severity: Severity::High,
            rationale: "Trusted users can add binary caches and import store paths without \
                        valid signatures; the Nix manual says this is essentially equivalent \
                        to root access. An entry like \"@wheel\" trusts every member of that \
                        group."
                .to_string(),
            fix: "# Other users can still build and install packages without being trusted.\n\
                  nix.settings.trusted-users = [ \"root\" ];"
                .to_string(),
            check: check_trusted_users,
        },
    ]
}

fn check_wheel_needs_password(value: &Value) -> Outcome {
    check_bool("wheelNeedsPassword", value, true)
}

fn check_exec_wheel_only(value: &Value) -> Outcome {
    check_bool("execWheelOnly", value, true)
}

fn check_mutable_users(value: &Value) -> Outcome {
    check_bool("mutableUsers", value, false)
}

/// NIX-001. `value` must be a JSON array of strings.
/// - Passes when every element is `"root"` (an empty list also passes).
/// - Fails when any other entry is present, listing every such entry in
///   list order, each in JSON quotes, joined by `, `, for example
///   `trusted-users includes "@wheel", "alice"`.
/// - Not an array: `wrong_type("trusted-users", "a list of strings", value)`.
/// - An element that is not a string: an error naming that element.
fn check_trusted_users(value: &Value) -> Outcome {
    let Some(elements) = value.as_array() else {
        return wrong_type("trusted-users", "a list of strings", value);
    };

    let mut others = Vec::new();
    for element in elements {
        let Some(name) = element.as_str() else {
            return Outcome::Error(format!(
                "trusted-users contains a non-string value {element}"
            ));
        };
        if name != "root" {
            // Display of the JSON element keeps the double quotes.
            others.push(element.to_string());
        }
    }

    if others.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("trusted-users includes {}", others.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wheel_needs_password_passes_only_when_true() {
        assert_eq!(check_wheel_needs_password(&json!(true)), Outcome::Pass);
        assert_eq!(
            check_wheel_needs_password(&json!(false)),
            Outcome::Fail("wheelNeedsPassword is false".to_string())
        );
        assert_eq!(
            check_wheel_needs_password(&json!("true")),
            Outcome::Error("wheelNeedsPassword: expected a boolean, got \"true\"".to_string())
        );
    }

    #[test]
    fn exec_wheel_only_passes_only_when_true() {
        assert_eq!(check_exec_wheel_only(&json!(true)), Outcome::Pass);
        assert_eq!(
            check_exec_wheel_only(&json!(false)),
            Outcome::Fail("execWheelOnly is false".to_string())
        );
        assert_eq!(
            check_exec_wheel_only(&json!(null)),
            Outcome::Error("execWheelOnly: expected a boolean, got null".to_string())
        );
    }

    #[test]
    fn mutable_users_passes_only_when_false() {
        assert_eq!(check_mutable_users(&json!(false)), Outcome::Pass);
        assert_eq!(
            check_mutable_users(&json!(true)),
            Outcome::Fail("mutableUsers is true".to_string())
        );
        assert_eq!(
            check_mutable_users(&json!(0)),
            Outcome::Error("mutableUsers: expected a boolean, got 0".to_string())
        );
    }

    #[test]
    fn trusted_users_passes_for_root_only_and_for_an_empty_list() {
        assert_eq!(check_trusted_users(&json!(["root"])), Outcome::Pass);
        assert_eq!(check_trusted_users(&json!(["root", "root"])), Outcome::Pass);
        assert_eq!(check_trusted_users(&json!([])), Outcome::Pass);
    }

    #[test]
    fn trusted_users_fails_listing_every_other_entry_in_order() {
        assert_eq!(
            check_trusted_users(&json!(["root", "@wheel", "alice"])),
            Outcome::Fail("trusted-users includes \"@wheel\", \"alice\"".to_string())
        );
        assert_eq!(
            check_trusted_users(&json!(["bob"])),
            Outcome::Fail("trusted-users includes \"bob\"".to_string())
        );
    }

    #[test]
    fn trusted_users_rejects_a_value_that_is_not_a_list() {
        assert_eq!(
            check_trusted_users(&json!("root")),
            Outcome::Error("trusted-users: expected a list of strings, got \"root\"".to_string())
        );
        assert!(matches!(
            check_trusted_users(&json!(null)),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn trusted_users_rejects_an_element_that_is_not_a_string() {
        assert_eq!(
            check_trusted_users(&json!(["root", 42])),
            Outcome::Error("trusted-users contains a non-string value 42".to_string())
        );
        // A bad element is an error even when an earlier entry already fails.
        assert_eq!(
            check_trusted_users(&json!(["alice", null])),
            Outcome::Error("trusted-users contains a non-string value null".to_string())
        );
    }
}
