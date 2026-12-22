//! OpenSSH server rules. They apply only when sshd is enabled.

use serde_json::Value;

use super::{check_bool, wrong_type};
use crate::model::{Check, Outcome, Rule, Severity};

const SSHD_ENABLED: &str = "services.openssh.enable";
const PASSWORD_AUTHENTICATION: &str = "services.openssh.settings.PasswordAuthentication";

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "SSH-001".to_string(),
            title: "Root cannot log in over SSH with a password".to_string(),
            option_path: "services.openssh.settings.PermitRootLogin".to_string(),
            applies_if: Some(SSHD_ENABLED.to_string()),
            severity: Severity::Critical,
            rationale: "With PermitRootLogin \"yes\", anyone who guesses or steals the root \
                        password controls the whole machine in one step, and every guess \
                        targets an account name that exists on every system. With \
                        PasswordAuthentication off, \"yes\" only allows root keys, so the \
                        rule passes."
                .to_string(),
            fix: r#"services.openssh.settings.PermitRootLogin = "no";"#.to_string(),
            check: Check::Two {
                other_path: PASSWORD_AUTHENTICATION.to_string(),
                check: check_root_password_login,
            },
        },
        Rule {
            id: "SSH-002".to_string(),
            title: "SSH does not accept passwords".to_string(),
            option_path: PASSWORD_AUTHENTICATION.to_string(),
            applies_if: Some(SSHD_ENABLED.to_string()),
            severity: Severity::High,
            rationale: "Passwords can be guessed, brute-forced or reused from a leak; SSH keys \
                        cannot be guessed. NixOS accepts passwords by default."
                .to_string(),
            fix: "# Add your public key first, or you will lock yourself out:\n\
                  # users.users.<name>.openssh.authorizedKeys.keys = [ \"ssh-ed25519 ...\" ];\n\
                  services.openssh.settings.PasswordAuthentication = false;"
                .to_string(),
            check: Check::One(check_password_authentication),
        },
        Rule {
            id: "SSH-003".to_string(),
            title: "SSH does not offer keyboard-interactive login".to_string(),
            option_path: "services.openssh.settings.KbdInteractiveAuthentication".to_string(),
            applies_if: Some(SSHD_ENABLED.to_string()),
            severity: Severity::Medium,
            rationale: "Keyboard-interactive login hands authentication to PAM. On NixOS, \
                        PAM checks passwords for sshd only while PasswordAuthentication is on, \
                        so this setting alone does not allow passwords. It does once \
                        PasswordAuthentication is on, or once PAM modules such as one-time \
                        passwords or LDAP are added. Turning it off removes a login path \
                        that key-only servers do not need. NixOS enables it by default."
                .to_string(),
            fix: "services.openssh.settings.KbdInteractiveAuthentication = false;".to_string(),
            check: Check::One(check_kbd_interactive_authentication),
        },
        Rule {
            id: "SSH-004".to_string(),
            title: "SSH does not forward X11".to_string(),
            option_path: "services.openssh.settings.X11Forwarding".to_string(),
            applies_if: Some(SSHD_ENABLED.to_string()),
            severity: Severity::Low,
            rationale: "X11 forwarding connects programs on the server to the client's \
                        graphical display. An attacker who controls the server can use that \
                        channel against the client, for example to log keystrokes when the \
                        client trusts the forwarding (ssh -Y)."
                .to_string(),
            fix: "services.openssh.settings.X11Forwarding = false;".to_string(),
            check: Check::One(check_x11_forwarding),
        },
        Rule {
            id: "SSH-005".to_string(),
            title: "Repeated failed logins are blocked (fail2ban)".to_string(),
            option_path: "services.fail2ban.enable".to_string(),
            applies_if: Some(SSHD_ENABLED.to_string()),
            severity: Severity::Low,
            rationale: "fail2ban bans addresses after repeated failed logins, which slows down \
                        password guessing and cuts log noise. Once password logins are off \
                        (SSH-002, SSH-003) it adds little, which is why this rule is low."
                .to_string(),
            fix: "services.fail2ban.enable = true;".to_string(),
            check: Check::One(check_fail2ban),
        },
    ]
}

/// Like [`check_bool`], for an option under `services.openssh.settings`.
///
/// Those options may be `null`. NixOS then leaves the line out of
/// sshd_config (sshd.nix filters out null settings), so OpenSSH's built-in
/// default applies; `openssh_default` is that default.
fn check_sshd_bool(name: &str, value: &Value, wanted: bool, openssh_default: bool) -> Outcome {
    if !value.is_null() {
        return check_bool(name, value, wanted);
    }
    if openssh_default == wanted {
        Outcome::Pass
    } else {
        Outcome::Fail(format!(
            "{name} is not set, so the OpenSSH default {openssh_default} applies"
        ))
    }
}

/// SSH-001. `PermitRootLogin "yes"` lets root use a password only while sshd
/// accepts passwords at all, so it passes when `PasswordAuthentication` is
/// `false`. (NixOS also turns off PAM password checks for sshd then, which
/// covers keyboard-interactive login.)
fn check_root_password_login(root_login: &Value, password_authentication: &Value) -> Outcome {
    let outcome = check_permit_root_login(root_login);
    if !matches!(outcome, Outcome::Fail(_)) {
        return outcome;
    }
    match password_authentication {
        Value::Bool(false) => Outcome::Pass,
        // `null` leaves the OpenSSH default, which accepts passwords.
        Value::Bool(true) | Value::Null => outcome,
        other => wrong_type("PasswordAuthentication", "a boolean", other),
    }
}

/// The `PermitRootLogin` half of SSH-001. `value` must be a string or `null`.
/// - `"yes"` fails with the text `PermitRootLogin is "yes"`.
/// - `"no"`, `"prohibit-password"`, `"without-password"` and
///   `"forced-commands-only"` pass: none of them allows a root password.
/// - `null` passes: the OpenSSH default is `prohibit-password`.
/// - Any other string is an error naming the unknown value.
/// - Any other JSON type is `wrong_type("PermitRootLogin", "a string", value)`.
fn check_permit_root_login(value: &Value) -> Outcome {
    match value {
        Value::Null => Outcome::Pass,
        Value::String(text) => match text.as_str() {
            "yes" => Outcome::Fail("PermitRootLogin is \"yes\"".to_string()),
            "no" | "prohibit-password" | "without-password" | "forced-commands-only" => {
                Outcome::Pass
            }
            _ => Outcome::Error(format!("PermitRootLogin has unknown value {value}")),
        },
        _ => wrong_type("PermitRootLogin", "a string", value),
    }
}

fn check_password_authentication(value: &Value) -> Outcome {
    check_sshd_bool("PasswordAuthentication", value, false, true)
}

fn check_kbd_interactive_authentication(value: &Value) -> Outcome {
    check_sshd_bool("KbdInteractiveAuthentication", value, false, true)
}

fn check_x11_forwarding(value: &Value) -> Outcome {
    check_sshd_bool("X11Forwarding", value, false, false)
}

fn check_fail2ban(value: &Value) -> Outcome {
    check_bool("services.fail2ban.enable", value, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn root_login_yes_fails() {
        assert_eq!(
            check_permit_root_login(&json!("yes")),
            Outcome::Fail("PermitRootLogin is \"yes\"".to_string())
        );
    }

    #[test]
    fn root_login_yes_is_harmless_only_when_passwords_are_off() {
        let yes = json!("yes");
        assert_eq!(
            check_root_password_login(&yes, &json!(false)),
            Outcome::Pass
        );
        for accepts_passwords in [json!(true), json!(null)] {
            assert_eq!(
                check_root_password_login(&yes, &accepts_passwords),
                Outcome::Fail("PermitRootLogin is \"yes\"".to_string())
            );
        }
        assert!(matches!(
            check_root_password_login(&yes, &json!("no")),
            Outcome::Error(_)
        ));
        assert_eq!(
            check_root_password_login(&json!("no"), &json!(true)),
            Outcome::Pass
        );
    }

    #[test]
    fn root_login_without_a_root_password_passes() {
        let settings = [
            "no",
            "prohibit-password",
            "without-password",
            "forced-commands-only",
        ];
        for setting in settings {
            assert_eq!(
                check_permit_root_login(&json!(setting)),
                Outcome::Pass,
                "{setting}"
            );
        }
    }

    #[test]
    fn root_login_null_passes() {
        assert_eq!(check_permit_root_login(&json!(null)), Outcome::Pass);
    }

    #[test]
    fn root_login_unknown_string_is_an_error() {
        assert_eq!(
            check_permit_root_login(&json!("sometimes")),
            Outcome::Error("PermitRootLogin has unknown value \"sometimes\"".to_string())
        );
        // Matching is exact: no case folding.
        assert_eq!(
            check_permit_root_login(&json!("Yes")),
            Outcome::Error("PermitRootLogin has unknown value \"Yes\"".to_string())
        );
    }

    #[test]
    fn root_login_other_types_are_errors() {
        assert_eq!(
            check_permit_root_login(&json!(true)),
            Outcome::Error("PermitRootLogin: expected a string, got true".to_string())
        );
        assert_eq!(
            check_permit_root_login(&json!(1)),
            Outcome::Error("PermitRootLogin: expected a string, got 1".to_string())
        );
        assert_eq!(
            check_permit_root_login(&json!(["yes"])),
            Outcome::Error("PermitRootLogin: expected a string, got [\"yes\"]".to_string())
        );
    }

    #[test]
    fn sshd_bool_with_a_value_behaves_like_check_bool() {
        assert_eq!(
            check_sshd_bool("X", &json!(false), false, true),
            Outcome::Pass
        );
        assert_eq!(
            check_sshd_bool("X", &json!(true), false, true),
            Outcome::Fail("X is true".to_string())
        );
        assert_eq!(
            check_sshd_bool("X", &json!(true), true, false),
            Outcome::Pass
        );
    }

    #[test]
    fn sshd_bool_null_uses_the_openssh_default() {
        // Default true, wanted false: the unset option fails.
        assert_eq!(
            check_sshd_bool("X", &json!(null), false, true),
            Outcome::Fail("X is not set, so the OpenSSH default true applies".to_string())
        );
        // Default false, wanted false: the unset option passes.
        assert_eq!(
            check_sshd_bool("X", &json!(null), false, false),
            Outcome::Pass
        );
        // Wanted true: default true passes, default false fails.
        assert_eq!(
            check_sshd_bool("X", &json!(null), true, true),
            Outcome::Pass
        );
        assert_eq!(
            check_sshd_bool("X", &json!(null), true, false),
            Outcome::Fail("X is not set, so the OpenSSH default false applies".to_string())
        );
    }

    #[test]
    fn sshd_bool_rejects_other_types() {
        assert_eq!(
            check_sshd_bool("X", &json!("no"), false, true),
            Outcome::Error("X: expected a boolean, got \"no\"".to_string())
        );
    }

    #[test]
    fn password_authentication() {
        assert_eq!(check_password_authentication(&json!(false)), Outcome::Pass);
        assert_eq!(
            check_password_authentication(&json!(true)),
            Outcome::Fail("PasswordAuthentication is true".to_string())
        );
        // The OpenSSH default is yes.
        assert_eq!(
            check_password_authentication(&json!(null)),
            Outcome::Fail(
                "PasswordAuthentication is not set, so the OpenSSH default true applies"
                    .to_string()
            )
        );
        assert!(matches!(
            check_password_authentication(&json!("no")),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn kbd_interactive_authentication() {
        assert_eq!(
            check_kbd_interactive_authentication(&json!(false)),
            Outcome::Pass
        );
        assert_eq!(
            check_kbd_interactive_authentication(&json!(true)),
            Outcome::Fail("KbdInteractiveAuthentication is true".to_string())
        );
        // The OpenSSH default is yes.
        assert_eq!(
            check_kbd_interactive_authentication(&json!(null)),
            Outcome::Fail(
                "KbdInteractiveAuthentication is not set, so the OpenSSH default true applies"
                    .to_string()
            )
        );
        assert!(matches!(
            check_kbd_interactive_authentication(&json!(0)),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn x11_forwarding() {
        assert_eq!(check_x11_forwarding(&json!(false)), Outcome::Pass);
        assert_eq!(
            check_x11_forwarding(&json!(true)),
            Outcome::Fail("X11Forwarding is true".to_string())
        );
        // The OpenSSH default is no.
        assert_eq!(check_x11_forwarding(&json!(null)), Outcome::Pass);
        assert!(matches!(
            check_x11_forwarding(&json!("yes")),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn fail2ban() {
        assert_eq!(check_fail2ban(&json!(true)), Outcome::Pass);
        assert_eq!(
            check_fail2ban(&json!(false)),
            Outcome::Fail("services.fail2ban.enable is false".to_string())
        );
        // fail2ban.enable is a plain bool in NixOS: null is not valid.
        assert!(matches!(check_fail2ban(&json!(null)), Outcome::Error(_)));
    }
}
