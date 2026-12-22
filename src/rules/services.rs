//! Mandatory access control and container runtime rules.

use serde_json::Value;

use super::check_bool;
use crate::model::{Check, Outcome, Rule, Severity};

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "SEC-001".to_string(),
            title: "AppArmor mandatory access control is enabled".to_string(),
            option_path: "security.apparmor.enable".to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "AppArmor confines services and applications to explicitly allowed files \
                        and capabilities, limiting the blast radius when a process is compromised. NixOS ships \
                        few profiles, so it confines little until you add some."
                .to_string(),
            fix: "security.apparmor.enable = true;".to_string(),
            check: Check::One(check_apparmor_enabled),
        },
        Rule {
            id: "CONT-001".to_string(),
            title: "Rootful Docker daemon is not enabled".to_string(),
            option_path: "virtualisation.docker.enable".to_string(),
            applies_if: None,
            severity: Severity::Medium,
            rationale: "The standard Docker daemon runs as root; anyone granted access to its \
                        socket (the `docker` group) can mount the host filesystem and gain root \
                        instantly. Prefer rootless Docker or rootless Podman."
                .to_string(),
            fix: "virtualisation.docker.enable = false;\n\
                  # Prefer rootless containers:\n\
                  # virtualisation.docker.rootless.enable = true;\n\
                  # or: virtualisation.podman.enable = true;"
                .to_string(),
            check: Check::One(check_rootful_docker),
        },
    ]
}

fn check_apparmor_enabled(value: &Value) -> Outcome {
    check_bool("security.apparmor.enable", value, true)
}

fn check_rootful_docker(value: &Value) -> Outcome {
    check_bool("virtualisation.docker.enable", value, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn apparmor_passes_only_when_enabled() {
        assert_eq!(check_apparmor_enabled(&json!(true)), Outcome::Pass);
        assert_eq!(
            check_apparmor_enabled(&json!(false)),
            Outcome::Fail("security.apparmor.enable is false".to_string())
        );
        assert!(matches!(
            check_apparmor_enabled(&json!(null)),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn rootful_docker_passes_only_when_disabled() {
        assert_eq!(check_rootful_docker(&json!(false)), Outcome::Pass);
        assert_eq!(
            check_rootful_docker(&json!(true)),
            Outcome::Fail("virtualisation.docker.enable is true".to_string())
        );
        assert!(matches!(
            check_rootful_docker(&json!("false")),
            Outcome::Error(_)
        ));
    }
}
