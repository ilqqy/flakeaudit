//! Kernel hardening rules.
//!
//! The sysctl rules read the whole `boot.kernel.sysctl` attribute set and
//! look up one key in it. The keys contain dots (`kernel.kptr_restrict`), so
//! they cannot be part of an option path; and a key that is not set at all is
//! a normal state, not an evaluation error.

use serde_json::Value;

use super::check_bool;
use crate::model::{Check, Outcome, Rule, Severity};

const SYSCTL: &str = "boot.kernel.sysctl";

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "KERNEL-001".to_string(),
            title: "Kernel addresses are hidden from unprivileged users".to_string(),
            option_path: SYSCTL.to_string(),
            applies_if: None,
            severity: Severity::Medium,
            rationale: "kernel.kptr_restrict hides kernel memory addresses in files such as \
                        /proc/kallsyms. Kernel exploits often need those addresses to get \
                        around address randomisation (KASLR). NixOS sets 1 by default; 2 also \
                        hides them from root."
                .to_string(),
            fix: "boot.kernel.sysctl.\"kernel.kptr_restrict\" = 2;".to_string(),
            check: Check::One(check_kptr_restrict),
        },
        Rule {
            id: "KERNEL-002".to_string(),
            title: "The kernel log is readable only by root".to_string(),
            option_path: SYSCTL.to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "The kernel log (dmesg) can contain kernel addresses and hardware \
                        details that help an exploit. Kernels built by nixpkgs restrict it by \
                        default (CONFIG_SECURITY_DMESG_RESTRICT=y), so this rule fails only \
                        when the sysctl turns the restriction off."
                .to_string(),
            fix: "boot.kernel.sysctl.\"kernel.dmesg_restrict\" = 1;".to_string(),
            check: Check::One(check_dmesg_restrict),
        },
        Rule {
            id: "KERNEL-003".to_string(),
            title: "The running kernel cannot be replaced without a reboot".to_string(),
            option_path: "security.protectKernelImage".to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "This disables kexec and hibernation, so even root cannot load a \
                        modified kernel into the running system. It closes one way for an \
                        attacker who already has root to hide in the kernel. Hibernation \
                        stops working."
                .to_string(),
            fix: "security.protectKernelImage = true;".to_string(),
            check: Check::One(check_protect_kernel_image),
        },
        Rule {
            id: "KERNEL-004".to_string(),
            title: "Unprivileged process memory inspection (ptrace) is restricted".to_string(),
            option_path: SYSCTL.to_string(),
            applies_if: None,
            severity: Severity::Medium,
            rationale: "With kernel.yama.ptrace_scope set to 0, any process running under your \
                        user can attach to another process (such as ssh-agent, gpg-agent, or a \
                        browser) and dump secrets from its memory. Setting it to 1 restricts \
                        ptrace to direct parent-child relationships. That is also the \
                        default of kernels built by nixpkgs, so this rule fails only when the \
                        sysctl turns the restriction off."
                .to_string(),
            fix: "boot.kernel.sysctl.\"kernel.yama.ptrace_scope\" = 1;".to_string(),
            check: Check::One(check_ptrace_scope),
        },
        Rule {
            id: "KERNEL-005".to_string(),
            title: "Unprivileged eBPF is disabled".to_string(),
            option_path: SYSCTL.to_string(),
            applies_if: None,
            severity: Severity::Medium,
            rationale: "Unprivileged eBPF has been a recurring source of local privilege \
                        escalation bugs in the Linux kernel. Disabling it restricts eBPF \
                        loading to processes with CAP_BPF / CAP_SYS_ADMIN. Kernels built by \
                        nixpkgs disable it by default (CONFIG_BPF_UNPRIV_DEFAULT_OFF=y), so \
                        this rule fails only when the sysctl turns it back on."
                .to_string(),
            fix: "boot.kernel.sysctl.\"kernel.unprivileged_bpf_disabled\" = 1;".to_string(),
            check: Check::One(check_unprivileged_bpf_disabled),
        },
        Rule {
            id: "KERNEL-006".to_string(),
            title: "IPv4 reverse-path filtering (rp_filter) is not turned off".to_string(),
            option_path: SYSCTL.to_string(),
            applies_if: None,
            severity: Severity::Low,
            rationale: "net.ipv4.conf.all.rp_filter drops packets arriving on an interface that \
                        does not match the routing table back to the source address, helping \
                        prevent IP spoofing attacks (1 = strict, 2 = loose). NixOS ships \
                        systemd's default of 2 for every interface, so this rule fails only \
                        when the sysctl is set to 0."
                .to_string(),
            fix: "boot.kernel.sysctl.\"net.ipv4.conf.all.rp_filter\" = 1;".to_string(),
            check: Check::One(check_rp_filter),
        },
    ]
}

/// Reads `key` from the `boot.kernel.sysctl` attribute set as a number.
///
/// NixOS writes non-null entries of `boot.kernel.sysctl` in ASCII key order,
/// and `systemd-sysctl` treats `.` and `/` equivalently with later lines
/// overriding earlier ones. Because `'/'` (0x2F) sorts after `'.'` (0x2E), a
/// non-null slash-form entry (e.g. `kernel/kptr_restrict`) takes precedence
/// over the dotted entry (`kernel.kptr_restrict`).
///
/// - `Ok(None)`: neither key is set, or set only to `null` (NixOS skips null entries).
/// - `Ok(Some(n))`: a JSON integer `n`; a string holding an integer after
///   trimming ASCII spaces/tabs (without a leading `+`, which Linux `/proc/sys`
///   rejects), such as `"2"`; or a boolean (`true` is 1, `false` is 0),
///   which is how NixOS writes booleans to sysctl.conf.
/// - `Err(text)`: `sysctl` is not a JSON object, or the effective value has
///   another type or is a string that is not a valid sysctl integer. The text
///   names the key and the value.
fn sysctl_number(sysctl: &Value, key: &str) -> Result<Option<i64>, String> {
    let map = match sysctl.as_object() {
        Some(map) => map,
        None => {
            return Err(format!(
                "boot.kernel.sysctl: expected an attribute set, got {sysctl}"
            ))
        }
    };
    let slash_key = key.replace('.', "/");
    let (effective_key, value) = match map.get(&slash_key) {
        Some(value) if slash_key != key && !value.is_null() => (slash_key.as_str(), value),
        _ => match map.get(key) {
            None | Some(Value::Null) => return Ok(None),
            Some(value) => (key, value),
        },
    };
    let unexpected = || format!("{effective_key} has an unexpected value {value}");
    match value {
        Value::Bool(true) => Ok(Some(1)),
        Value::Bool(false) => Ok(Some(0)),
        Value::Number(_) => match value.as_i64() {
            Some(number) => Ok(Some(number)),
            None => Err(unexpected()),
        },
        Value::String(text) => {
            let trimmed = text.trim_matches([' ', '\t']);
            if trimmed.starts_with('+') {
                return Err(unexpected());
            }
            match trimmed.parse::<i64>() {
                Ok(number) => Ok(Some(number)),
                Err(_) => Err(unexpected()),
            }
        }
        _ => Err(unexpected()),
    }
}

/// KERNEL-001, using `sysctl_number(value, "kernel.kptr_restrict")`.
/// - 1 or 2 passes.
/// - Any other number fails: `kernel.kptr_restrict is 0`.
/// - Not set fails: `kernel.kptr_restrict is not set, so the kernel default 0 applies`.
/// - `Err(text)` is `Outcome::Error(text)`.
fn check_kptr_restrict(value: &Value) -> Outcome {
    match sysctl_number(value, "kernel.kptr_restrict") {
        Ok(Some(1)) | Ok(Some(2)) => Outcome::Pass,
        Ok(Some(number)) => Outcome::Fail(format!("kernel.kptr_restrict is {number}")),
        Ok(None) => Outcome::Fail(
            "kernel.kptr_restrict is not set, so the kernel default 0 applies".to_string(),
        ),
        Err(text) => Outcome::Error(text),
    }
}

/// KERNEL-002, using `sysctl_number(value, "kernel.dmesg_restrict")`.
/// - 1 passes. Not set also passes (nixpkgs kernels default to 1).
/// - Any other number fails: `kernel.dmesg_restrict is 0`.
/// - `Err(text)` is `Outcome::Error(text)`.
fn check_dmesg_restrict(value: &Value) -> Outcome {
    match sysctl_number(value, "kernel.dmesg_restrict") {
        Ok(Some(1)) | Ok(None) => Outcome::Pass,
        Ok(Some(number)) => Outcome::Fail(format!("kernel.dmesg_restrict is {number}")),
        Err(text) => Outcome::Error(text),
    }
}

fn check_protect_kernel_image(value: &Value) -> Outcome {
    check_bool("protectKernelImage", value, true)
}

/// KERNEL-004. Not set passes: nixpkgs kernels enable Yama, whose built-in
/// default is 1.
fn check_ptrace_scope(value: &Value) -> Outcome {
    match sysctl_number(value, "kernel.yama.ptrace_scope") {
        Ok(None) => Outcome::Pass,
        Ok(Some(n)) if (1..=3).contains(&n) => Outcome::Pass,
        Ok(Some(n)) => Outcome::Fail(format!("kernel.yama.ptrace_scope is {n}")),
        Err(text) => Outcome::Error(text),
    }
}

/// KERNEL-005. Not set passes: nixpkgs kernels are built with
/// `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`, which makes the default 2.
fn check_unprivileged_bpf_disabled(value: &Value) -> Outcome {
    match sysctl_number(value, "kernel.unprivileged_bpf_disabled") {
        Ok(None) | Ok(Some(1)) | Ok(Some(2)) => Outcome::Pass,
        Ok(Some(n)) => Outcome::Fail(format!("kernel.unprivileged_bpf_disabled is {n}")),
        Err(text) => Outcome::Error(text),
    }
}

/// KERNEL-006. Not set passes: NixOS installs systemd's `50-default.conf`,
/// which sets `net.ipv4.conf.*.rp_filter = 2` for every interface.
fn check_rp_filter(value: &Value) -> Outcome {
    match sysctl_number(value, "net.ipv4.conf.all.rp_filter") {
        Ok(None) | Ok(Some(1)) | Ok(Some(2)) => Outcome::Pass,
        Ok(Some(n)) => Outcome::Fail(format!("net.ipv4.conf.all.rp_filter is {n}")),
        Err(text) => Outcome::Error(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn number(sysctl: Value) -> Result<Option<i64>, String> {
        sysctl_number(&sysctl, "k")
    }

    #[test]
    fn sysctl_number_missing_and_null_are_none() {
        assert_eq!(number(json!({})), Ok(None));
        assert_eq!(number(json!({ "other": 1 })), Ok(None));
        assert_eq!(number(json!({ "k": null })), Ok(None));
    }

    #[test]
    fn sysctl_number_reads_integers_and_integer_strings() {
        assert_eq!(number(json!({ "k": 2 })), Ok(Some(2)));
        assert_eq!(number(json!({ "k": "2" })), Ok(Some(2)));
        assert_eq!(number(json!({ "k": " 1 " })), Ok(Some(1)));
    }

    #[test]
    fn sysctl_number_reads_booleans_as_one_and_zero() {
        assert_eq!(number(json!({ "k": true })), Ok(Some(1)));
        assert_eq!(number(json!({ "k": false })), Ok(Some(0)));
    }

    #[test]
    fn sysctl_number_rejects_other_values() {
        assert_eq!(
            number(json!({ "k": 1.5 })),
            Err("k has an unexpected value 1.5".to_string())
        );
        assert_eq!(
            number(json!({ "k": "abc" })),
            Err("k has an unexpected value \"abc\"".to_string())
        );
        assert_eq!(
            number(json!({ "k": "+1" })),
            Err("k has an unexpected value \"+1\"".to_string())
        );
        assert_eq!(
            number(json!({ "k": "1\n" })),
            Err("k has an unexpected value \"1\\n\"".to_string())
        );
        assert_eq!(
            number(json!({ "k": [1] })),
            Err("k has an unexpected value [1]".to_string())
        );
    }

    #[test]
    fn sysctl_number_handles_slash_form_keys_and_precedence() {
        assert_eq!(
            check_kptr_restrict(&json!({ "kernel/kptr_restrict": 2 })),
            Outcome::Pass
        );
        // Slash-form sorts after dotted-form in NixOS 60-nixos.conf, so it wins.
        assert_eq!(
            check_kptr_restrict(&json!({
                "kernel.kptr_restrict": 1,
                "kernel/kptr_restrict": 0
            })),
            Outcome::Fail("kernel.kptr_restrict is 0".to_string())
        );
        // A null slash-form entry is skipped by NixOS, so the dotted entry applies.
        assert_eq!(
            check_kptr_restrict(&json!({
                "kernel.kptr_restrict": 2,
                "kernel/kptr_restrict": null
            })),
            Outcome::Pass
        );
        assert_eq!(
            check_dmesg_restrict(&json!({ "kernel/dmesg_restrict": 0 })),
            Outcome::Fail("kernel.dmesg_restrict is 0".to_string())
        );
        assert_eq!(
            check_kptr_restrict(&json!({
                "kernel.kptr_restrict": 1,
                "kernel/kptr_restrict": "bad"
            })),
            Outcome::Error("kernel/kptr_restrict has an unexpected value \"bad\"".to_string())
        );
    }

    #[test]
    fn sysctl_number_rejects_a_sysctl_that_is_not_an_object() {
        assert_eq!(
            number(json!([1, 2])),
            Err("boot.kernel.sysctl: expected an attribute set, got [1,2]".to_string())
        );
        assert_eq!(
            number(json!(null)),
            Err("boot.kernel.sysctl: expected an attribute set, got null".to_string())
        );
    }

    #[test]
    fn kptr_restrict_passes_for_one_and_two() {
        assert_eq!(
            check_kptr_restrict(&json!({ "kernel.kptr_restrict": 1 })),
            Outcome::Pass
        );
        assert_eq!(
            check_kptr_restrict(&json!({ "kernel.kptr_restrict": "2" })),
            Outcome::Pass
        );
    }

    #[test]
    fn kptr_restrict_fails_for_other_numbers() {
        assert_eq!(
            check_kptr_restrict(&json!({ "kernel.kptr_restrict": 0 })),
            Outcome::Fail("kernel.kptr_restrict is 0".to_string())
        );
        assert_eq!(
            check_kptr_restrict(&json!({ "kernel.kptr_restrict": 3 })),
            Outcome::Fail("kernel.kptr_restrict is 3".to_string())
        );
    }

    #[test]
    fn kptr_restrict_fails_when_not_set() {
        let expected = Outcome::Fail(
            "kernel.kptr_restrict is not set, so the kernel default 0 applies".to_string(),
        );
        assert_eq!(check_kptr_restrict(&json!({})), expected);
        assert_eq!(
            check_kptr_restrict(&json!({ "kernel.kptr_restrict": null })),
            expected
        );
    }

    #[test]
    fn kptr_restrict_errors_on_bad_values() {
        assert_eq!(
            check_kptr_restrict(&json!({ "kernel.kptr_restrict": "abc" })),
            Outcome::Error("kernel.kptr_restrict has an unexpected value \"abc\"".to_string())
        );
        assert_eq!(
            check_kptr_restrict(&json!("nope")),
            Outcome::Error(
                "boot.kernel.sysctl: expected an attribute set, got \"nope\"".to_string()
            )
        );
    }

    #[test]
    fn dmesg_restrict_passes_for_one_and_when_not_set() {
        assert_eq!(
            check_dmesg_restrict(&json!({ "kernel.dmesg_restrict": 1 })),
            Outcome::Pass
        );
        assert_eq!(check_dmesg_restrict(&json!({})), Outcome::Pass);
        assert_eq!(
            check_dmesg_restrict(&json!({ "kernel.dmesg_restrict": null })),
            Outcome::Pass
        );
    }

    #[test]
    fn dmesg_restrict_fails_for_other_numbers() {
        assert_eq!(
            check_dmesg_restrict(&json!({ "kernel.dmesg_restrict": 0 })),
            Outcome::Fail("kernel.dmesg_restrict is 0".to_string())
        );
        assert_eq!(
            check_dmesg_restrict(&json!({ "kernel.dmesg_restrict": "2" })),
            Outcome::Fail("kernel.dmesg_restrict is 2".to_string())
        );
    }

    #[test]
    fn dmesg_restrict_errors_on_bad_values() {
        assert_eq!(
            check_dmesg_restrict(&json!({ "kernel.dmesg_restrict": 1.5 })),
            Outcome::Error("kernel.dmesg_restrict has an unexpected value 1.5".to_string())
        );
        assert_eq!(
            check_dmesg_restrict(&json!(null)),
            Outcome::Error("boot.kernel.sysctl: expected an attribute set, got null".to_string())
        );
    }

    #[test]
    fn unset_sysctls_with_a_safe_nixos_default_pass() {
        type SysctlCheck = fn(&Value) -> Outcome;
        let checks: [(&str, SysctlCheck); 3] = [
            ("kernel.yama.ptrace_scope", check_ptrace_scope),
            (
                "kernel.unprivileged_bpf_disabled",
                check_unprivileged_bpf_disabled,
            ),
            ("net.ipv4.conf.all.rp_filter", check_rp_filter),
        ];
        for (key, check) in checks {
            assert_eq!(check(&json!({})), Outcome::Pass, "{key}");
            assert_eq!(check(&json!({ key: null })), Outcome::Pass, "{key}");
            assert_eq!(check(&json!({ key: 1 })), Outcome::Pass, "{key}");
            assert_eq!(
                check(&json!({ key: 0 })),
                Outcome::Fail(format!("{key} is 0"))
            );
            assert!(matches!(check(&json!({ key: "x" })), Outcome::Error(_)));
        }
    }

    #[test]
    fn protect_kernel_image_passes_fails_and_rejects_other_types() {
        assert_eq!(check_protect_kernel_image(&json!(true)), Outcome::Pass);
        assert_eq!(
            check_protect_kernel_image(&json!(false)),
            Outcome::Fail("protectKernelImage is false".to_string())
        );
        assert_eq!(
            check_protect_kernel_image(&json!("true")),
            Outcome::Error("protectKernelImage: expected a boolean, got \"true\"".to_string())
        );
    }
}
