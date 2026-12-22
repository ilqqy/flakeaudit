//! Rules about who can become root: sudo, user accounts and the Nix daemon.

use serde_json::Value;

use super::{check_bool, wrong_type};
use crate::model::{Check, Outcome, Rule, Severity};

const SUDO_ENABLED: &str = "security.sudo.enable";
const WHEEL_NEEDS_PASSWORD: &str = "security.sudo.wheelNeedsPassword";

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "SUDO-001".to_string(),
            title: "sudo asks wheel members for a password".to_string(),
            option_path: WHEEL_NEEDS_PASSWORD.to_string(),
            applies_if: Some(SUDO_ENABLED.to_string()),
            severity: Severity::High,
            rationale: "Without a password, any program running as a wheel user, such as a \
                        compromised browser or a malicious build script, can become root \
                        without the user noticing. The password prompt is the last barrier \
                        between a compromised user account and root."
                .to_string(),
            fix: "security.sudo.wheelNeedsPassword = true;".to_string(),
            check: Check::One(check_wheel_needs_password),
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
            check: Check::One(check_exec_wheel_only),
        },
        Rule {
            id: "SUDO-003".to_string(),
            title: "sudo extraRules do not grant passwordless privileges".to_string(),
            option_path: "security.sudo.extraRules".to_string(),
            applies_if: Some(SUDO_ENABLED.to_string()),
            severity: Severity::High,
            rationale: "Even when wheelNeedsPassword is true, entries in security.sudo.extraRules \
                        with the NOPASSWD option let matching users or groups run commands as \
                        root without authenticating. A compromised process in that user session \
                        can abuse those NOPASSWD commands silently."
                .to_string(),
            fix: "# Remove \"NOPASSWD\" from options in security.sudo.extraRules\n\
                  # If one specific command really needs it, keep the rule and add \"SUDO-003\"\n\
                  # to `ignore` in .flakeaudit.toml."
                .to_string(),
            check: Check::Two {
                other_path: WHEEL_NEEDS_PASSWORD.to_string(),
                check: check_sudo_extra_rules,
            },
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
            check: Check::One(check_mutable_users),
        },
        Rule {
            id: "USERS-002".to_string(),
            title: "No plaintext user passwords are stored in the Nix store".to_string(),
            option_path: "users.users".to_string(),
            applies_if: None,
            severity: Severity::High,
            rationale: "Setting users.users.<name>.password or initialPassword writes the \
                        plaintext password into the NixOS activation script inside /nix/store, \
                        which is world-readable by every local user and often committed to git. \
                        Use hashedPasswordFile managed by sops-nix or agenix instead."
                .to_string(),
            fix: "# Replace `password` / `initialPassword` with an out-of-store hash file:\n\
                  # users.users.<name>.hashedPasswordFile = \"/run/secrets/<name>-password\";"
                .to_string(),
            check: Check::One(check_plaintext_user_passwords),
        },
        Rule {
            id: "USERS-003".to_string(),
            title: "No account can log in without a password".to_string(),
            option_path: "users.users".to_string(),
            applies_if: None,
            severity: Severity::Medium,
            rationale: "An empty hashedPassword or initialHashedPassword means no password at \
                        all: anyone at the machine's console can log in as that user. NixOS \
                        does not allow it over SSH, su or sudo. It is meant for live systems \
                        such as the installer image."
                .to_string(),
            fix: "# Set a password hash (create one with mkpasswd), or use \"!\" to disable\n\
                  # password login for the account:\n\
                  # users.users.<name>.hashedPasswordFile = \"/run/secrets/<name>-password\";"
                .to_string(),
            check: Check::One(check_empty_passwords),
        },
        Rule {
            id: "SECRET-001".to_string(),
            title: "No secret-like values are exposed in global environment.variables".to_string(),
            option_path: "environment.variables".to_string(),
            applies_if: None,
            severity: Severity::High,
            rationale: "Everything in environment.variables is written into world-readable \
                        /etc/profile inside /nix/store and exported into every user process. \
                        Storing tokens, API keys, or passwords there leaks them to every local \
                        user and process."
                .to_string(),
            fix: "# Move secret environment variables out of environment.variables into\n\
                  # systemd EnvironmentFile / sops-nix / agenix runtime secrets."
                .to_string(),
            check: Check::One(check_env_variable_secrets),
        },
        Rule {
            id: "AUTH-001".to_string(),
            title: "Graphical automatic login is disabled".to_string(),
            option_path: "services.displayManager.autoLogin.enable".to_string(),
            applies_if: None,
            severity: Severity::Medium,
            rationale: "With autoLogin enabled, anyone with physical access to the machine can \
                        reboot it and immediately receive an unlocked user session without a \
                        password."
                .to_string(),
            fix: "services.displayManager.autoLogin.enable = false;".to_string(),
            check: Check::One(check_auto_login),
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
            check: Check::One(check_trusted_users),
        },
        Rule {
            id: "NIX-002".to_string(),
            title: "No extra users are trusted via extra-trusted-users".to_string(),
            option_path: "nix.settings".to_string(),
            applies_if: None,
            severity: Severity::High,
            rationale: "nix.settings.extra-trusted-users appends directly to the Nix daemon's \
                        trusted-users list even when trusted-users itself only lists \"root\". \
                        Any non-root entry grants root-equivalent privileges over the Nix store."
                .to_string(),
            fix: "nix.settings.extra-trusted-users = [ ];".to_string(),
            check: Check::One(check_extra_trusted_users),
        },
        Rule {
            id: "NIX-003".to_string(),
            title: "Nix build sandbox and store signature checks are enabled".to_string(),
            option_path: "nix.settings".to_string(),
            applies_if: None,
            severity: Severity::High,
            rationale: "Disabling the Nix sandbox lets package builds read arbitrary host files \
                        and access the network, while setting require-sigs = false allows \
                        unsigned binary cache substitutes into /nix/store."
                .to_string(),
            fix: "nix.settings.sandbox = true;\nnix.settings.require-sigs = true;".to_string(),
            check: Check::One(check_nix_sandbox_and_sigs),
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

fn check_auto_login(value: &Value) -> Outcome {
    check_bool("services.displayManager.autoLogin.enable", value, false)
}

/// USERS-002. Reads the projected `users.users` map where each user entry has
/// `hasPassword` and `hasInitialPassword` booleans (never raw password values).
fn check_plaintext_user_passwords(value: &Value) -> Outcome {
    let Some(users) = value.as_object() else {
        return wrong_type("users.users", "an attribute set of users", value);
    };

    let mut exposed = Vec::new();
    for (name, entry) in users {
        let Some(obj) = entry.as_object() else {
            return Outcome::Error(format!(
                "users.users.{name}: expected an attribute set, got {entry}"
            ));
        };
        let has_pw = obj
            .get("hasPassword")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| obj.get("password").is_some_and(|v| !v.is_null()));
        let has_init = obj
            .get("hasInitialPassword")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| obj.get("initialPassword").is_some_and(|v| !v.is_null()));
        if has_pw && has_init {
            exposed.push(format!("{name} (password, initialPassword)"));
        } else if has_pw {
            exposed.push(format!("{name} (password)"));
        } else if has_init {
            exposed.push(format!("{name} (initialPassword)"));
        }
    }
    exposed.sort();

    if exposed.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!(
            "plaintext password configured for {}",
            exposed.join(", ")
        ))
    }
}

/// USERS-003. Reads `hasEmptyPassword` from the same projection of
/// `users.users`; Nix works out which password option takes effect.
fn check_empty_passwords(value: &Value) -> Outcome {
    let Some(users) = value.as_object() else {
        return wrong_type("users.users", "an attribute set of users", value);
    };
    let mut open_accounts = Vec::new();
    for (name, entry) in users {
        match entry.get("hasEmptyPassword").and_then(Value::as_bool) {
            Some(true) => open_accounts.push(name.as_str()),
            Some(false) => {}
            None => {
                return Outcome::Error(format!(
                    "users.users.{name}: could not tell whether the password is empty"
                ));
            }
        }
    }
    open_accounts.sort_unstable();

    if open_accounts.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!(
            "no password needed for {}",
            open_accounts.join(", ")
        ))
    }
}

/// SECRET-001. Reads the projected `environment.variables` map (`name -> bool`
/// indicating non-empty value) and flags high-confidence secret variable names.
fn check_env_variable_secrets(value: &Value) -> Outcome {
    let Some(vars) = value.as_object() else {
        return wrong_type("environment.variables", "an attribute set", value);
    };

    let mut flagged = Vec::new();
    for (name, val) in vars {
        let non_empty = match val {
            Value::Bool(b) => *b,
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Null => false,
            _ => true,
        };
        if non_empty && is_secret_env_name(name) {
            flagged.push(name.clone());
        }
    }
    flagged.sort();

    if flagged.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!(
            "secret-like environment.variables set in /nix/store: {}",
            flagged.join(", ")
        ))
    }
}

fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const EXACT: &[&str] = &[
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "SECRET_KEY",
        "API_KEY",
        "APIKEY",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
        "PRIVATE_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "DATABASE_URL",
        "JWT_SECRET",
    ];
    if EXACT.contains(&upper.as_str()) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_SECRET",
        "_SECRET_KEY",
        "_TOKEN",
        "_API_KEY",
        "_APIKEY",
        "_PASSWORD",
        "_PASSWD",
        "_PRIVATE_KEY",
        "_CLIENT_SECRET",
        "_SIGNING_KEY",
    ];
    SUFFIXES.iter().any(|suffix| upper.ends_with(suffix))
}

/// SUDO-003. Fails when any `security.sudo.extraRules` entry grants `NOPASSWD`
/// to non-root users or any group.
///
/// With `wheelNeedsPassword = false`, NixOS itself adds a `NOPASSWD` rule for
/// wheel to `extraRules`. SUDO-001 already reports that grant, so it is
/// skipped here instead of being counted twice.
fn check_sudo_extra_rules(value: &Value, wheel_needs_password: &Value) -> Outcome {
    let Some(wheel_needs_password) = wheel_needs_password.as_bool() else {
        return wrong_type("wheelNeedsPassword", "a boolean", wheel_needs_password);
    };
    let Some(rules) = value.as_array() else {
        return wrong_type("security.sudo.extraRules", "a list of sudo rules", value);
    };

    let mut offenders = Vec::new();
    for entry in rules {
        let Some(obj) = entry.as_object() else {
            return Outcome::Error(format!(
                "security.sudo.extraRules contains a non-object entry {entry}"
            ));
        };
        let (users, groups) = match (
            sudo_subjects(obj.get("users")),
            sudo_subjects(obj.get("groups")),
        ) {
            (Ok(users), Ok(groups)) => (users, groups),
            (Err(bad), _) | (_, Err(bad)) => {
                return Outcome::Error(format!(
                    "security.sudo.extraRules names an invalid user or group {bad}"
                ));
            }
        };

        // Rules applying strictly to root are benign.
        let non_root_users: Vec<String> = users
            .into_iter()
            .filter(|u| u != "root" && u != "#0")
            .collect();
        if non_root_users.is_empty() && groups.is_empty() {
            continue;
        }

        let Some(commands) = obj.get("commands").and_then(Value::as_array) else {
            continue;
        };
        let has_nopasswd = commands.iter().any(|cmd| {
            cmd.get("options")
                .and_then(Value::as_array)
                .is_some_and(|opts| opts.iter().any(|o| o.as_str() == Some("NOPASSWD")))
        });
        let is_wheel_default = !wheel_needs_password
            && non_root_users.is_empty()
            && groups == ["wheel"]
            && commands
                .iter()
                .all(|cmd| cmd.get("command").and_then(Value::as_str) == Some("ALL"));
        if has_nopasswd && !is_wheel_default {
            let mut subjects = non_root_users;
            for g in groups {
                subjects.push(format!("%{g}"));
            }
            offenders.push(subjects.join(", "));
        }
    }

    if offenders.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("NOPASSWD granted to {}", offenders.join("; ")))
    }
}

/// Reads the `users` or `groups` of a sudo rule. NixOS accepts names and
/// numeric IDs; an ID is returned the way sudoers writes it, `#1006`.
/// `Err` is the first element that is neither.
fn sudo_subjects(value: Option<&Value>) -> Result<Vec<String>, &Value> {
    let elements = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(value) => value.as_array().ok_or(value)?,
    };
    elements
        .iter()
        .map(|element| match element {
            Value::String(name) => Ok(name.clone()),
            Value::Number(id) => Ok(format!("#{id}")),
            other => Err(other),
        })
        .collect()
}

fn check_extra_trusted_users(value: &Value) -> Outcome {
    let Some(settings) = value.as_object() else {
        return wrong_type("nix.settings", "an attribute set", value);
    };
    match settings.get("extra-trusted-users") {
        None | Some(Value::Null) => Outcome::Pass,
        Some(list) => check_trusted_user_list("extra-trusted-users", list),
    }
}

fn check_nix_sandbox_and_sigs(value: &Value) -> Outcome {
    let Some(settings) = value.as_object() else {
        return wrong_type("nix.settings", "an attribute set", value);
    };

    let mut problems = Vec::new();
    match settings.get("sandbox") {
        None | Some(Value::Null) | Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => problems.push("sandbox is false".to_string()),
        Some(Value::String(s)) if s == "relaxed" => {
            problems.push("sandbox is \"relaxed\"".to_string());
        }
        Some(Value::String(s)) if s == "true" => {}
        Some(other) => {
            return Outcome::Error(format!("nix.settings.sandbox has unexpected value {other}"));
        }
    }

    match settings.get("require-sigs") {
        None | Some(Value::Null) | Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => problems.push("require-sigs is false".to_string()),
        Some(other) => {
            return Outcome::Error(format!(
                "nix.settings.require-sigs: expected a boolean, got {other}"
            ));
        }
    }

    if problems.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(problems.join("; "))
    }
}

/// NIX-001. `value` must be a JSON array of strings.
fn check_trusted_users(value: &Value) -> Outcome {
    check_trusted_user_list("trusted-users", value)
}

fn check_trusted_user_list(name: &str, value: &Value) -> Outcome {
    let Some(elements) = value.as_array() else {
        return wrong_type(name, "a list of strings", value);
    };

    let mut others = Vec::new();
    for element in elements {
        let Some(entry) = element.as_str() else {
            return Outcome::Error(format!("{name} contains a non-string value {element}"));
        };
        if entry != "root" {
            others.push(element.to_string());
        }
    }

    if others.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("{name} includes {}", others.join(", ")))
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

    #[test]
    fn sudo_extra_rules_detects_nopasswd_for_non_root() {
        let clean = json!([
            {
                "users": ["root"],
                "groups": [],
                "commands": [{ "command": "ALL", "options": ["NOPASSWD"] }]
            },
            {
                "users": [],
                "groups": ["wheel"],
                "commands": [{ "command": "ALL", "options": ["SETENV"] }]
            }
        ]);
        let on = json!(true);
        assert_eq!(check_sudo_extra_rules(&clean, &on), Outcome::Pass);

        let risky = json!([
            {
                "users": ["alice"],
                "groups": ["wheel"],
                "commands": [{ "command": "ALL", "options": ["NOPASSWD"] }]
            }
        ]);
        assert_eq!(
            check_sudo_extra_rules(&risky, &on),
            Outcome::Fail("NOPASSWD granted to alice, %wheel".to_string())
        );
    }

    fn nopasswd_rule(users: Value, groups: Value, command: &str) -> Value {
        json!([{
            "users": users,
            "groups": groups,
            "commands": [{ "command": command, "options": ["NOPASSWD"] }]
        }])
    }

    #[test]
    fn sudo_extra_rules_understands_numeric_ids() {
        let on = json!(true);
        assert_eq!(
            check_sudo_extra_rules(&nopasswd_rule(json!([1000]), json!([1006]), "ALL"), &on),
            Outcome::Fail("NOPASSWD granted to #1000, %#1006".to_string())
        );
        // User ID 0 is root.
        assert_eq!(
            check_sudo_extra_rules(&nopasswd_rule(json!([0]), json!([]), "ALL"), &on),
            Outcome::Pass
        );
        assert!(matches!(
            check_sudo_extra_rules(&nopasswd_rule(json!([true]), json!([]), "ALL"), &on),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn sudo_extra_rules_leaves_the_nixos_wheel_rule_to_sudo_001() {
        let wheel = nopasswd_rule(json!([]), json!(["wheel"]), "ALL");
        assert_eq!(check_sudo_extra_rules(&wheel, &json!(false)), Outcome::Pass);
        // With wheelNeedsPassword on, somebody wrote this rule by hand.
        assert!(matches!(
            check_sudo_extra_rules(&wheel, &json!(true)),
            Outcome::Fail(_)
        ));
        // Other grants are still reported.
        for other in [
            nopasswd_rule(json!(["alice"]), json!([]), "ALL"),
            nopasswd_rule(json!([]), json!(["wheel", "ops"]), "ALL"),
        ] {
            assert!(matches!(
                check_sudo_extra_rules(&other, &json!(false)),
                Outcome::Fail(_)
            ));
        }
        assert!(matches!(
            check_sudo_extra_rules(&wheel, &json!(null)),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn extra_trusted_users_and_sandbox_checks() {
        assert_eq!(
            check_extra_trusted_users(&json!({ "sandbox": true })),
            Outcome::Pass
        );
        assert_eq!(
            check_extra_trusted_users(&json!({ "extra-trusted-users": ["@wheel"] })),
            Outcome::Fail("extra-trusted-users includes \"@wheel\"".to_string())
        );
        assert_eq!(
            check_nix_sandbox_and_sigs(&json!({ "sandbox": true, "require-sigs": true })),
            Outcome::Pass
        );
        assert_eq!(
            check_nix_sandbox_and_sigs(&json!({ "sandbox": false, "require-sigs": false })),
            Outcome::Fail("sandbox is false; require-sigs is false".to_string())
        );
    }

    #[test]
    fn plaintext_user_passwords_detects_password_and_initial_password() {
        let clean = json!({
            "root": { "hasPassword": false, "hasInitialPassword": false },
            "alice": { "hasPassword": false, "hasInitialPassword": false }
        });
        assert_eq!(check_plaintext_user_passwords(&clean), Outcome::Pass);

        let leaked = json!({
            "alice": { "hasPassword": true, "hasInitialPassword": false },
            "bob": { "hasPassword": false, "hasInitialPassword": true }
        });
        assert_eq!(
            check_plaintext_user_passwords(&leaked),
            Outcome::Fail(
                "plaintext password configured for alice (password), bob (initialPassword)"
                    .to_string()
            )
        );
    }

    #[test]
    fn empty_passwords_fail_and_a_missing_flag_is_an_error() {
        assert_eq!(
            check_empty_passwords(&json!({ "root": { "hasEmptyPassword": false } })),
            Outcome::Pass
        );
        assert_eq!(
            check_empty_passwords(&json!({
                "root": { "hasEmptyPassword": true },
                "bob": { "hasEmptyPassword": false },
                "alice": { "hasEmptyPassword": true }
            })),
            Outcome::Fail("no password needed for alice, root".to_string())
        );
        for bad in [json!(null), json!({ "root": {} }), json!({ "root": 1 })] {
            assert!(matches!(check_empty_passwords(&bad), Outcome::Error(_)));
        }
    }

    #[test]
    fn env_variable_secrets_flags_tokens_without_false_positives() {
        let clean = json!({
            "EDITOR": true,
            "SSH_ASKPASS": false,
            "LESSKEYIN_SYSTEM": true,
            "GITHUB_TOKEN": false
        });
        assert_eq!(check_env_variable_secrets(&clean), Outcome::Pass);

        let leaked = json!({
            "EDITOR": true,
            "GITHUB_TOKEN": true,
            "STRIPE_API_KEY": true
        });
        assert_eq!(
            check_env_variable_secrets(&leaked),
            Outcome::Fail(
                "secret-like environment.variables set in /nix/store: GITHUB_TOKEN, STRIPE_API_KEY"
                    .to_string()
            )
        );
    }
}
