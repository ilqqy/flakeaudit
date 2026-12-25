// Clippy's test exemption does not cover helper functions in integration-test files.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-end tests: run the real `flakeaudit` binary against small flakes.
//!
//! Most tests use `tests/fixtures/fake-flake`, whose hosts are plain
//! attribute sets, so they are fast and need no network. One ignored test
//! evaluates a real NixOS system and needs network access.

use std::collections::HashMap;
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// A temporary directory that removes itself when dropped, even if a test fails.
struct TempDir(PathBuf);

impl TempDir {
    fn new(test_name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "flakeaudit-test-{}-{}",
            std::process::id(),
            test_name
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Copies the `flake.nix` of a fixture into a fresh directory and returns
/// that directory. The result is a plain path flake that does not depend on
/// git. The directory is named after the test, so tests never share one.
fn copy_flake(fixture: &str, test_name: &str) -> TempDir {
    let dir = TempDir::new(test_name);

    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture)
        .join("flake.nix");
    fs::copy(source, dir.join("flake.nix")).unwrap();
    dir
}

/// Runs the flakeaudit binary with `args` and waits for it to finish.
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_flakeaudit"))
        .args(args)
        .output()
        .unwrap()
}

/// Runs flakeaudit on `host` of the flake in `dir`, with extra arguments.
fn run_host(dir: &Path, host: &str, extra: &[&str]) -> Output {
    let mut args = vec!["--flake", dir.to_str().unwrap(), "--host", host];
    args.extend_from_slice(extra);
    run(&args)
}

/// Parses a JSON report and maps each rule id to its outcome.
fn json_outcomes(stdout: &[u8]) -> HashMap<String, String> {
    let report: Value = serde_json::from_slice(stdout).unwrap();
    let mut outcomes = HashMap::new();
    for finding in report["findings"].as_array().unwrap() {
        let id = finding["id"].as_str().unwrap().to_string();
        let outcome = finding["outcome"].as_str().unwrap().to_string();
        outcomes.insert(id, outcome);
    }
    outcomes
}

/// The message of one rule in a JSON report.
fn json_message(stdout: &[u8], id: &str) -> String {
    let report: Value = serde_json::from_slice(stdout).unwrap();
    for finding in report["findings"].as_array().unwrap() {
        if finding["id"] == id {
            return finding["message"].as_str().unwrap().to_string();
        }
    }
    panic!("rule {id} is not in the report");
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn hardened_host_passes_every_rule() {
    let dir = copy_flake("fake-flake", "hardened_terminal");
    let output = run_host(&dir, "hardened", &[]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    assert!(stdout_text(&output)
        .contains("40 rules: 0 failed, 0 could not be checked, 39 passed, 1 not applicable"));
}

#[test]
fn weak_host_reports_each_kind_of_outcome() {
    let dir = copy_flake("fake-flake", "weak_json");
    let output = run_host(&dir, "weak", &["--format", "json"]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    assert_eq!(outcomes["SSH-001"], "fail");
    assert_eq!(outcomes["NIX-001"], "fail");
    assert_eq!(outcomes["FW-002"], "fail");
    assert_eq!(outcomes["AUDIT-001"], "error");
    assert_eq!(outcomes["KERNEL-003"], "error");
    assert_eq!(outcomes["SSH-002"], "fail");
    assert_eq!(outcomes["SSH-003"], "pass");
    assert!(json_message(&output.stdout, "KERNEL-003").contains("synthetic evaluation failure"));
}

#[test]
fn fail_on_critical_still_fails_for_a_critical_rule() {
    let dir = copy_flake("fake-flake", "weak_fail_on_critical");
    let output = run_host(&dir, "weak", &["--fail-on", "critical"]);

    // SSH-001 is critical and fails, so the exit code stays 1.
    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
}

#[test]
fn ssh_rules_are_not_applicable_when_sshd_is_off() {
    let dir = copy_flake("fake-flake", "nossh_json");
    let output = run_host(&dir, "nossh", &["--format", "json"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    for id in ["SSH-001", "SSH-002", "SSH-003", "SSH-004", "SSH-005"] {
        assert_eq!(outcomes[id], "not_applicable", "{id}");
    }
}

#[test]
fn empty_host_cannot_be_checked_and_exits_three() {
    let dir = copy_flake("fake-flake", "empty_json");
    let output = run_host(&dir, "empty", &["--format", "json"]);

    assert_eq!(output.status.code(), Some(3), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    assert_eq!(outcomes.len(), 40);
    for (id, outcome) in &outcomes {
        // The lock file belongs to the flake, so it is readable for any host.
        let expected = if id == "BLOAT-001" { "pass" } else { "error" };
        assert_eq!(outcome, expected, "{id}");
    }
}

#[test]
fn unreadable_password_is_an_error_not_a_pass() {
    let dir = copy_flake("fake-flake", "unreadable_password");
    let output = run_host(&dir, "unreadable", &["--format", "json"]);

    assert_eq!(output.status.code(), Some(3), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    for (id, outcome) in &outcomes {
        let expected = match id.as_str() {
            "USERS-002" | "USERS-003" => "error",
            "BLOAT-005" => "not_applicable",
            _ => "pass",
        };
        assert_eq!(outcome, expected, "{id}");
    }
    assert!(json_message(&output.stdout, "USERS-002").contains("synthetic password failure"));
}

#[test]
fn missing_host_option_lists_the_hosts_and_exits_two() {
    let dir = copy_flake("fake-flake", "no_host");
    let output = run(&["--flake", dir.to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(2));
    let stderr = stderr_text(&output);
    assert!(stderr.contains("hardened"), "{stderr}");
    assert!(stderr.contains("weak"), "{stderr}");
}

#[test]
fn unknown_host_exits_two() {
    let dir = copy_flake("fake-flake", "unknown_host");
    let output = run_host(&dir, "doesnotexist", &[]);

    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn flake_reference_with_a_hash_is_rejected() {
    let output = run(&["--flake", "/some/dir#hardened", "--host", "hardened"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains('#'));
}

#[test]
fn invalid_host_is_rejected_before_running_nix() {
    let output = run(&[
        "--flake",
        "/nonexistent/flakeaudit-must-not-be-evaluated",
        "--host",
        "bad.host",
    ]);

    assert_eq!(output.status.code(), Some(2));
    let stderr = stderr_text(&output);
    assert!(stderr.contains("host name"), "{stderr}");
}

#[test]
fn tui_flag_without_a_tty_exits_two() {
    let output = run(&["--tui"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr_text(&output).contains("interactive terminal"),
        "{}",
        stderr_text(&output)
    );
}

#[test]
fn decoys_under_packages_do_not_shadow_the_real_hosts() {
    // The fake flake also defines insecure copies of the hosts under
    // packages.<system> and legacyPackages.<system>.
    let dir = copy_flake("fake-flake", "shadowing");

    let audit = run_host(&dir, "hardened", &["--format", "json"]);
    assert_eq!(audit.status.code(), Some(0), "{}", stderr_text(&audit));
    assert_eq!(json_outcomes(&audit.stdout)["SSH-001"], "pass");

    let list = run(&["--flake", dir.to_str().unwrap()]);
    assert!(
        !stderr_text(&list).contains("decoy"),
        "{}",
        stderr_text(&list)
    );
}

#[test]
fn control_characters_in_nix_errors_are_escaped_on_stderr() {
    // Written here instead of as a fixture file, because the flake must
    // contain a raw backspace and a raw C1 control character (U+009B, CSI).
    let dir = TempDir::new("control_characters");
    fs::write(
        dir.join("flake.nix"),
        "{ outputs = { self }: { nixosConfigurations = throw \"A\u{8}B\u{9b}31m\"; }; }\n",
    )
    .unwrap();

    let output = run(&["--flake", dir.to_str().unwrap(), "--host", "x"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = stderr_text(&output);
    assert!(!stderr.contains('\u{8}'), "{stderr:?}");
    assert!(!stderr.contains('\u{9b}'), "{stderr:?}");
    assert!(stderr.contains("A\\u{8}B\\u{9b}31m"), "{stderr:?}");
}

#[test]
fn audit_does_not_write_a_lock_file() {
    let dir = copy_flake("fake-flake", "no_lock_file");
    let output = run_host(&dir, "hardened", &[]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    assert!(!dir.join("flake.lock").exists());
}

#[test]
fn profile_desktop_and_ignore_flags_skip_selected_rules() {
    let dir = copy_flake("fake-flake", "profile_ignore");
    let output = run_host(
        &dir,
        "hardened",
        &[
            "--format",
            "json",
            "--profile",
            "desktop",
            "--ignore",
            "NIX-001,CONT-001",
        ],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    assert!(!outcomes.contains_key("FW-003"));
    assert!(!outcomes.contains_key("AUDIT-001"));
    assert!(!outcomes.contains_key("NIX-001"));
    assert!(!outcomes.contains_key("CONT-001"));
    assert!(outcomes.contains_key("SSH-001"));
}

#[test]
fn flakeaudit_toml_in_flake_dir_configures_profile_and_ignores() {
    let dir = copy_flake("fake-flake", "toml_config");
    fs::write(
        dir.join(".flakeaudit.toml"),
        "profile = \"desktop\"\nfail_on = \"critical\"\nignore = [\"SSH-001\"]\n",
    )
    .unwrap();

    // `weak` normally fails SSH-001 (critical), NIX-001 (high), FW-002 (high),
    // and errors on AUDIT-001 + KERNEL-003. With desktop profile (skips AUDIT-001
    // and KERNEL-003), ignore SSH-001, and fail_on = critical, exit code is 0!
    let output = run_host(&dir, "weak", &["--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    assert!(!outcomes.contains_key("SSH-001"));
    assert!(!outcomes.contains_key("AUDIT-001"));
    assert!(!outcomes.contains_key("KERNEL-003"));
}

#[test]
fn all_hosts_audits_every_host_and_exits_with_worst_status() {
    let dir = copy_flake("fake-flake", "all_hosts_json");
    let output = run(&[
        "--flake",
        dir.to_str().unwrap(),
        "--all-hosts",
        "--format",
        "json",
    ]);

    // `weak` has failures, so worst exit code is 1.
    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    let root: Value = serde_json::from_slice(&output.stdout).unwrap();
    let hosts: Vec<&str> = root["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["host"].as_str().unwrap())
        .collect();
    assert_eq!(
        hosts,
        vec!["empty", "hardened", "nossh", "unreadable", "weak"]
    );
}

#[test]
fn all_hosts_reports_a_host_with_an_unsupported_name_as_unchecked() {
    let dir = TempDir::new("all_hosts_odd_names");
    fs::write(
        dir.join("flake.nix"),
        r#"{ outputs = { self }: { nixosConfigurations = {
            ok.config.security.auditd.enable = true;
            "web.example".config = { };
            "<b>|x`".config = { };
        }; }; }"#,
    )
    .unwrap();
    let flake = dir.to_str().unwrap();

    let output = run(&["--flake", flake, "--all-hosts", "--format", "json"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_text(&output));
    let root: Value = serde_json::from_slice(&output.stdout).unwrap();
    let hosts = root["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 3);
    for host in hosts {
        // AUDIT-001 and, from the lock file, BLOAT-001.
        let passed = if host["host"] == "ok" { 2 } else { 0 };
        assert_eq!(host["summary"]["pass"], passed, "{}", host["host"]);
        assert_eq!(host["summary"]["error"], 40 - passed, "{}", host["host"]);
    }

    let markdown = run(&["--flake", flake, "--all-hosts", "--format", "markdown"]);
    let text = stdout_text(&markdown);
    assert!(text.contains("| \\<b\\>\\|x\\` | F (0%)"), "{text}");
}

#[test]
fn empty_password_is_reported_only_when_it_takes_effect() {
    let dir = TempDir::new("empty_password");
    fs::write(
        dir.join("flake.nix"),
        r#"{ outputs = { self }: { nixosConfigurations.box.config.users.users = {
            root.initialHashedPassword = "";
            alice = { initialHashedPassword = ""; hashedPasswordFile = "/run/pw"; };
            bob.hashedPassword = "!";
            carol = { enable = false; hashedPassword = ""; };
            dave.hashedPassword = "";
            erin = { };
        }; }; }"#,
    )
    .unwrap();

    let output = run_host(&dir, "box", &["--format", "json"]);
    assert_eq!(
        json_message(&output.stdout, "USERS-003"),
        "no password needed for dave, root"
    );
}

#[test]
fn an_input_with_its_own_nixpkgs_is_named() {
    // Only the lock file matters here, so it is written by hand. The hashes
    // are made up; Nix would only notice if it had to fetch the inputs.
    let dir = TempDir::new("nixpkgs_copies");
    fs::write(
        dir.join("flake.nix"),
        r#"{
            inputs.nixpkgs.url = "github:NixOS/nixpkgs";
            inputs.app.url = "github:example/app";
            outputs = { self, ... }: { nixosConfigurations.box.config = { }; };
        }"#,
    )
    .unwrap();
    let locked = |owner: &str, repo: &str, digit: &str| {
        serde_json::json!({
            "locked": {
                "type": "github", "owner": owner, "repo": repo, "lastModified": 1,
                "narHash": format!("sha256-{}=", digit.repeat(43)), "rev": digit.repeat(40),
            },
            "original": { "type": "github", "owner": owner, "repo": repo },
        })
    };
    let mut app = locked("example", "app", "0");
    app["inputs"] = serde_json::json!({ "nixpkgs": "nixpkgs" });
    let lock = serde_json::json!({
        "version": 7,
        "root": "root",
        "nodes": {
            "root": { "inputs": { "app": "app", "nixpkgs": "nixpkgs_2" } },
            "app": app,
            "nixpkgs": locked("NixOS", "nixpkgs", "4"),
            "nixpkgs_2": locked("NixOS", "nixpkgs", "8"),
        },
    });
    fs::write(dir.join("flake.lock"), lock.to_string()).unwrap();

    let output = run_host(&dir, "box", &["--format", "json"]);
    assert_eq!(
        json_message(&output.stdout, "BLOAT-001"),
        "2 copies of nixpkgs are locked; extra ones come from app/nixpkgs"
    );
}

#[test]
fn incomplete_bloat_options_only_affect_their_own_rule() {
    let dir = TempDir::new("incomplete_bloat");
    fs::write(
        dir.join("flake.nix"),
        r#"{ outputs = { self }: { nixosConfigurations.box.config = {
            nix.enable = true;
            nix.gc.automatic = true;
            programs.nh.clean.enable = false;
            environment.systemPackages = [
                { pname = "a"; version = null; }
                { pname = "b"; version = "1"; }
                { name = "b-2"; }
            ];
        }; }; }"#,
    )
    .unwrap();

    let output = run_host(&dir, "box", &["--format", "json"]);
    assert_eq!(json_outcomes(&output.stdout)["BLOAT-002"], "error");
    assert_eq!(
        json_message(&output.stdout, "BLOAT-006"),
        "several versions of b (1, 2)"
    );
}

#[test]
fn unknown_ignored_rule_prints_a_warning() {
    let dir = copy_flake("fake-flake", "ignore_typo");
    let output = run_host(&dir, "hardened", &["--ignore", "FW-02,FW-003"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(stderr_text(&output).contains("warning: no such rule to ignore: FW-02\n"));
}

#[test]
fn sarif_and_nix_formats_produce_valid_outputs() {
    let dir = copy_flake("fake-flake", "sarif_and_nix");

    let sarif_out = run_host(&dir, "weak", &["--format", "sarif"]);
    assert_eq!(
        sarif_out.status.code(),
        Some(1),
        "{}",
        stderr_text(&sarif_out)
    );
    let sarif: Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let nix_out = run_host(&dir, "weak", &["--format", "nix"]);
    assert_eq!(nix_out.status.code(), Some(1), "{}", stderr_text(&nix_out));
    let nix_text = stdout_text(&nix_out);
    assert!(nix_text.contains("{ lib, ... }:\n{"));
    assert!(nix_text.contains("PermitRootLogin = lib.mkForce \"no\";"));
    // The Redis port needs a manual change; the module must not open any port.
    assert!(!nix_text.contains("\n  networking.firewall"), "{nix_text}");
    assert!(nix_text.contains("SSH-001"));
    assert!(nix_text.contains("NIX-001"));
}

#[test]
fn eval_json_runs_hermetic_audit_without_nix() {
    let dir = TempDir::new("eval_json");
    let json_file = dir.join("snapshot.json");
    fs::write(
        &json_file,
        r#"{
            "services.openssh.enable": { "ok": true, "val": false },
            "networking.firewall.enable": { "ok": true, "val": false }
        }"#,
    )
    .unwrap();

    let output = run(&[
        "--eval-json",
        json_file.to_str().unwrap(),
        "--host",
        "sandbox-box",
        "--profile",
        "desktop",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    assert_eq!(outcomes["SSH-001"], "not_applicable");
    assert_eq!(outcomes["FW-001"], "fail");
}

#[test]
#[ignore = "evaluates real nixpkgs; needs network, run with --ignored"]
fn stock_nixos_host_has_no_unreadable_options() {
    let dir = copy_flake("nixos-flake", "stock_nixos");
    let output = run_host(&dir, "stock", &["--format", "json"]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    let outcomes = json_outcomes(&output.stdout);
    assert_eq!(outcomes["SSH-001"], "pass");
    assert_eq!(outcomes["SSH-002"], "fail");
    assert_eq!(outcomes["SSH-003"], "fail");
    assert_eq!(outcomes["FW-001"], "pass");
    assert_eq!(outcomes["AUDIT-001"], "fail");
    // Unset sysctls whose NixOS default is already safe must not fail.
    for id in [
        "KERNEL-001",
        "KERNEL-002",
        "KERNEL-004",
        "KERNEL-005",
        "KERNEL-006",
    ] {
        assert_eq!(outcomes[id], "pass", "{id}");
    }
    // An "error" here means an option was renamed or removed in nixpkgs.
    for (id, outcome) in &outcomes {
        assert_ne!(outcome, "error", "{id}");
    }
}

#[test]
#[ignore = "evaluates real nixpkgs; needs network, run with --ignored"]
fn generated_module_fixes_a_real_host_when_imported() {
    let dir = copy_flake("nixos-flake", "generated_module");
    let module = run_host(&dir, "weak", &["--format", "nix"]);
    assert_eq!(module.status.code(), Some(1), "{}", stderr_text(&module));
    fs::write(dir.join("hardening.nix"), &module.stdout).unwrap();

    let output = run_host(&dir, "hardened", &["--format", "json"]);
    let outcomes = json_outcomes(&output.stdout);
    for (id, outcome) in &outcomes {
        let expected = match id.as_str() {
            // The open SNMP port is the one finding without an automatic fix.
            "FW-005" => "fail",
            // This host has neither systemd-boot nor Docker.
            "BLOAT-004" | "BLOAT-005" => "not_applicable",
            _ => "pass",
        };
        assert_eq!(outcome, expected, "{id}\n{}", stdout_text(&module));
    }
}
