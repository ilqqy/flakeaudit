//! Command-line interface: arguments, the audit run, and the exit code.
//!
//! Exit codes, so that CI can tell the cases apart:
//! - 0: nothing at or above `--fail-on` failed or could not be checked.
//! - 1: at least one rule at or above `--fail-on` failed.
//! - 2: the audit could not run: bad arguments, Nix missing, unknown host.
//! - 3: nothing failed, but a rule at or above `--fail-on` could not be
//!   checked. An unreadable setting is never treated as a pass.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use serde_json::Value;

use crate::config::{select_rules, unknown_ignores_warning, AuditConfig, Profile};
use crate::loader::{list_hosts, LoadError, Loader};
use crate::model::{Finding, Outcome, Severity};
use crate::report::{
    count, escape_markdown, render_json, render_markdown, render_nix_module, render_sarif,
    render_sarif_multi, render_terminal, sanitize, security_score, Report,
};
use crate::rules::all_rules;
use crate::runner::{audit, run_rules, unchecked, Values};
use crate::tui::run_tui;

pub const EXIT_OK: u8 = 0;
pub const EXIT_FAILED: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_UNCHECKED: u8 = 3;

/// Read-only security audit of the NixOS configurations in a flake.
///
/// flakeaudit evaluates options of one host with `nix eval` and checks them
/// against a fixed set of rules. It never changes the configuration and
/// never inspects a running system.
#[derive(Debug, Parser)]
#[command(name = "flakeaudit", version)]
pub struct Args {
    /// Flake to audit: a path such as `.` or `/etc/nixos`, or a flake
    /// reference such as `github:owner/repo`.
    #[arg(long, default_value = ".")]
    pub flake: String,

    /// Host to audit, a name under `nixosConfigurations`. Without it, the
    /// hosts of the flake are listed.
    #[arg(long, conflicts_with = "all_hosts")]
    pub host: Option<String>,

    /// Audit every host under `nixosConfigurations` in one run.
    #[arg(long)]
    pub all_hosts: bool,

    /// Report format.
    #[arg(long, value_enum, default_value_t = Format::Terminal)]
    pub format: Format,

    /// Lowest severity that makes the exit code nonzero: low, medium, high
    /// or critical. Overrides `fail_on` in `.flakeaudit.toml`.
    #[arg(long, value_name = "SEVERITY", value_parser = parse_severity)]
    pub fail_on: Option<Severity>,

    /// Built-in rule profile (`server` runs every rule; `desktop` skips
    /// server-only checks). Overrides `profile` in `.flakeaudit.toml`.
    #[arg(long, value_enum)]
    pub profile: Option<Profile>,

    /// Rule IDs to skip (comma-separated or repeatable, e.g. `--ignore FW-003,USERS-001`).
    /// Merged with `ignore` in `.flakeaudit.toml`.
    #[arg(long, value_name = "RULE_ID", value_delimiter = ',')]
    pub ignore: Vec<String>,

    /// Audit pre-evaluated NixOS option JSON directly without invoking `nix`
    /// (used by `lib.mkAuditCheck` inside the pure Nix flake check sandbox).
    #[arg(long, value_name = "FILE", hide = true)]
    pub eval_json: Option<PathBuf>,

    /// Launch the interactive terminal UI (also starts automatically when run
    /// in a terminal without `--host`).
    #[arg(long)]
    pub tui: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Terminal,
    Json,
    Markdown,
    Nix,
    Sarif,
}

/// Parses `--fail-on`. The error text is shown by clap.
fn parse_severity(text: &str) -> Result<Severity, String> {
    match Severity::from_name(text) {
        Some(severity) => Ok(severity),
        None => Err("expected low, medium, high or critical".to_string()),
    }
}

/// Runs the audit described by `args`, writes the report to standard output
/// and returns the exit code. An `Err` means the audit could not run.
pub fn run(args: &Args) -> Result<u8> {
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    let auto_tui = interactive
        && args.host.is_none()
        && !args.all_hosts
        && args.eval_json.is_none()
        && args.format == Format::Terminal;

    let file_cfg = AuditConfig::load_for_flake(&args.flake)?;
    let effective_fail_on = args
        .fail_on
        .or_else(|| file_cfg.as_ref().and_then(|c| c.fail_on))
        .unwrap_or(Severity::Low);
    let effective_profile = args
        .profile
        .or_else(|| file_cfg.as_ref().and_then(|c| c.profile))
        .unwrap_or(Profile::Server);
    let mut effective_ignore = file_cfg.map(|c| c.ignore).unwrap_or_default();
    effective_ignore.extend(args.ignore.iter().cloned());
    // The TUI shows this warning itself.
    if !args.tui && !auto_tui {
        if let Some(warning) = unknown_ignores_warning(&all_rules(), &effective_ignore) {
            let _ = writeln!(io::stderr(), "flakeaudit: warning: {}", sanitize(&warning));
        }
    }

    if let Some(json_path) = &args.eval_json {
        let raw = fs::read_to_string(json_path)
            .with_context(|| format!("could not read {}", json_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", json_path.display()))?;
        let Some(obj) = parsed.as_object() else {
            bail!("--eval-json expects a JSON object mapping option paths to values");
        };
        let mut values = Values::new();
        for (path, val) in obj {
            // Supports either `{ ok, val, missing }` envelopes from mkAuditCheck
            // or raw option values directly.
            if let Some(entry) = val.as_object() {
                if let Some(ok) = entry.get("ok").and_then(Value::as_bool) {
                    if ok {
                        if let Some(inner) = entry.get("val") {
                            values.insert(path.clone(), Ok(inner.clone()));
                        } else {
                            values.insert(
                                path.clone(),
                                Err(LoadError::InvalidJson(format!("missing val for {path}"))),
                            );
                        }
                    } else if entry
                        .get("missing")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        values.insert(
                            path.clone(),
                            Err(LoadError::MissingAttribute(format!(
                                "attribute '{path}' does not exist"
                            ))),
                        );
                    } else {
                        values.insert(
                            path.clone(),
                            Err(LoadError::EvalFailed(format!(
                                "could not evaluate '{path}'"
                            ))),
                        );
                    }
                    continue;
                }
            }
            values.insert(path.clone(), Ok(val.clone()));
        }
        let host = args.host.clone().unwrap_or_else(|| "host".to_string());
        let rules = select_rules(all_rules(), effective_profile, &effective_ignore);
        let findings = run_rules(&rules, &values);
        let code = exit_code(&findings, effective_fail_on);
        let report = Report {
            flake: args.flake.clone(),
            host,
            findings,
        };
        let text = render_single_report(&report, args.format);
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(text.as_bytes())
            .and_then(|()| stdout.flush())
            .context("could not write the report")?;
        return Ok(code);
    }

    if args.tui || auto_tui {
        if !interactive {
            bail!("--tui requires an interactive terminal");
        }
        let initial_flake = if args.flake != "." || args.host.is_some() {
            Some(args.flake.clone())
        } else {
            None
        };
        return run_tui(
            initial_flake,
            args.host.clone(),
            effective_fail_on,
            effective_profile,
            args.profile.is_some(),
            args.ignore.clone(),
        );
    }

    // Validate the host name before running Nix, so invalid arguments fail
    // immediately without evaluating the flake or fetching inputs.
    let target = match &args.host {
        Some(host) => Some((host.as_str(), Loader::new(&args.flake, host)?)),
        None => None,
    };

    let hosts = list_hosts(&args.flake)
        .with_context(|| format!("could not list the hosts of flake {:?}", args.flake))?;

    if args.all_hosts {
        let mut sorted_hosts = hosts;
        sorted_hosts.sort();
        if sorted_hosts.is_empty() {
            bail!("flake {:?} defines no nixosConfigurations", args.flake);
        }
        let rules = select_rules(all_rules(), effective_profile, &effective_ignore);
        let mut reports = Vec::with_capacity(sorted_hosts.len());
        let mut worst_code = EXIT_OK;
        for host in sorted_hosts {
            let _ = writeln!(
                io::stderr(),
                "flakeaudit: auditing host {host:?} (profile: {}, {} rules)...",
                effective_profile.as_str(),
                rules.len()
            );
            // A host we cannot address (for example with a `.` in its name) must
            // not hide the others, nor look clean.
            let findings = match Loader::new(&args.flake, &host) {
                Ok(loader) => audit(&loader, &rules),
                Err(error) => unchecked(&rules, &error),
            };
            let host_code = exit_code(&findings, effective_fail_on);
            worst_code = combine_exit_codes(worst_code, host_code);
            reports.push(Report {
                flake: args.flake.clone(),
                host,
                findings,
            });
        }
        let text = render_multi_report(&args.flake, &reports, args.format, effective_fail_on);
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(text.as_bytes())
            .and_then(|()| stdout.flush())
            .context("could not write the report")?;
        return Ok(worst_code);
    }

    let Some((host, loader)) = target else {
        // Host names come from the flake, so print them with {:?}: that
        // escapes control characters instead of sending them to the terminal.
        // Ignore broken-pipe errors on stderr instead of panicking.
        let _ = writeln!(
            io::stderr(),
            "flakeaudit: choose a host with --host. Hosts in {:?}: {:?}",
            args.flake,
            hosts
        );
        return Ok(EXIT_USAGE);
    };
    if !hosts.iter().any(|candidate| candidate == host) {
        bail!(
            "flake {:?} has no host {:?}; its hosts are {:?}",
            args.flake,
            host,
            hosts
        );
    }

    let rules = select_rules(all_rules(), effective_profile, &effective_ignore);

    // Progress goes to standard error so it never mixes with a JSON report.
    let _ = writeln!(
        io::stderr(),
        "flakeaudit: auditing host {host:?} (profile: {}, {} rules)...",
        effective_profile.as_str(),
        rules.len()
    );
    let findings = audit(&loader, &rules);
    let code = exit_code(&findings, effective_fail_on);

    let report = Report {
        flake: args.flake.clone(),
        host: host.to_string(),
        findings,
    };
    let text = render_single_report(&report, args.format);
    // write_all + flush instead of print!: print! panics when the reader has
    // gone away (for example `flakeaudit ... | head -1`), and flush catches
    // write errors (such as ENOSPC) that stay hidden in the stdout buffer.
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .context("could not write the report")?;

    Ok(code)
}

/// Picks the exit code for a finished audit. See the module documentation.
pub fn exit_code(findings: &[Finding], fail_on: Severity) -> u8 {
    let mut failed = false;
    let mut unchecked = false;
    for finding in findings {
        if finding.rule.severity < fail_on {
            continue;
        }
        match finding.outcome {
            Outcome::Fail(_) => failed = true,
            Outcome::Error(_) => unchecked = true,
            Outcome::Pass | Outcome::NotApplicable(_) => {}
        }
    }
    if failed {
        EXIT_FAILED
    } else if unchecked {
        EXIT_UNCHECKED
    } else {
        EXIT_OK
    }
}

fn combine_exit_codes(a: u8, b: u8) -> u8 {
    if a == EXIT_FAILED || b == EXIT_FAILED {
        EXIT_FAILED
    } else if a == EXIT_UNCHECKED || b == EXIT_UNCHECKED {
        EXIT_UNCHECKED
    } else {
        EXIT_OK
    }
}

fn render_multi_report(
    flake: &str,
    reports: &[Report],
    format: Format,
    fail_on: Severity,
) -> String {
    use std::fmt::Write as _;

    match format {
        Format::Terminal => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "flakeaudit multi-host summary (flake {}, {} hosts)\n",
                sanitize(flake),
                reports.len()
            );
            let _ = writeln!(
                out,
                "{:<20} {:<8} {:>5} {:>5} {:>5} {:>5}  STATUS",
                "HOST", "SCORE", "FAIL", "ERR", "PASS", "N/A"
            );
            for r in reports {
                let c = count(&r.findings);
                let s = security_score(&r.findings);
                let status = match exit_code(&r.findings, fail_on) {
                    EXIT_OK => "PASS",
                    EXIT_FAILED => "FAIL",
                    EXIT_UNCHECKED => "UNCHECKED",
                    _ => "ERROR",
                };
                let _ = writeln!(
                    out,
                    "{:<20} {:<8} {:>5} {:>5} {:>5} {:>5}  {status}",
                    sanitize(&r.host),
                    format!("{} {}%", s.grade, s.score),
                    c.fail,
                    c.error,
                    c.pass,
                    c.not_applicable,
                );
            }
            for r in reports {
                out.push('\n');
                out.push_str(&render_terminal(r));
            }
            out
        }
        Format::Json => {
            let host_values: Vec<serde_json::Value> = reports
                .iter()
                .filter_map(|r| serde_json::from_str(&render_json(r)).ok())
                .collect();
            let root = serde_json::json!({
                "flake": flake,
                "hosts": host_values,
            });
            match serde_json::to_string_pretty(&root) {
                Ok(mut s) => {
                    s.push('\n');
                    s
                }
                Err(_) => "{}\n".to_string(),
            }
        }
        Format::Markdown => {
            let mut out = String::new();
            let _ = writeln!(out, "# flakeaudit multi-host report\n");
            let _ = writeln!(out, "| Host | Score | Fail | Error | Pass | N/A |");
            let _ = writeln!(out, "| --- | --- | ---: | ---: | ---: | ---: |");
            for r in reports {
                let c = count(&r.findings);
                let s = security_score(&r.findings);
                let _ = writeln!(
                    out,
                    "| {} | {} ({}%) | {} | {} | {} | {} |",
                    escape_markdown(&r.host),
                    s.grade,
                    s.score,
                    c.fail,
                    c.error,
                    c.pass,
                    c.not_applicable
                );
            }
            for r in reports {
                out.push_str("\n---\n\n");
                out.push_str(&render_markdown(r));
            }
            out
        }
        Format::Nix => {
            let mut out = String::new();
            for (idx, r) in reports.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&render_nix_module(r));
            }
            out
        }
        Format::Sarif => render_sarif_multi(reports),
    }
}

fn render_single_report(report: &Report, format: Format) -> String {
    match format {
        Format::Terminal => render_terminal(report),
        Format::Json => render_json(report),
        Format::Markdown => render_markdown(report),
        Format::Nix => render_nix_module(report),
        Format::Sarif => render_sarif(report),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Check, Rule};
    use serde_json::Value;

    fn unused_check(_value: &Value) -> Outcome {
        Outcome::Pass
    }

    fn finding(severity: Severity, outcome: Outcome) -> Finding {
        Finding {
            rule: Rule {
                id: "EX-001".to_string(),
                title: "Example".to_string(),
                option_path: "example".to_string(),
                applies_if: None,
                severity,
                rationale: "Example.".to_string(),
                fix: "example = true;".to_string(),
                check: Check::One(unused_check),
            },
            outcome,
        }
    }

    fn fail() -> Outcome {
        Outcome::Fail("x".to_string())
    }

    fn error() -> Outcome {
        Outcome::Error("x".to_string())
    }

    #[test]
    fn clean_audit_exits_zero() {
        let findings = vec![
            finding(Severity::Critical, Outcome::Pass),
            finding(Severity::High, Outcome::NotApplicable("x".to_string())),
        ];
        assert_eq!(exit_code(&findings, Severity::Low), EXIT_OK);
        assert_eq!(exit_code(&[], Severity::Low), EXIT_OK);
    }

    #[test]
    fn failure_at_or_above_the_threshold_exits_one() {
        let findings = vec![finding(Severity::High, fail())];
        assert_eq!(exit_code(&findings, Severity::Low), EXIT_FAILED);
        assert_eq!(exit_code(&findings, Severity::High), EXIT_FAILED);
        assert_eq!(exit_code(&findings, Severity::Critical), EXIT_OK);
    }

    #[test]
    fn unchecked_rule_exits_three_unless_something_failed() {
        let only_error = vec![finding(Severity::Medium, error())];
        assert_eq!(exit_code(&only_error, Severity::Low), EXIT_UNCHECKED);
        assert_eq!(exit_code(&only_error, Severity::High), EXIT_OK);

        let both = vec![
            finding(Severity::Medium, error()),
            finding(Severity::Low, fail()),
        ];
        assert_eq!(exit_code(&both, Severity::Low), EXIT_FAILED);
    }

    #[test]
    fn parses_defaults() {
        let args = Args::try_parse_from(["flakeaudit"]).unwrap();
        assert_eq!(args.flake, ".");
        assert_eq!(args.host, None);
        assert_eq!(args.format, Format::Terminal);
        assert_eq!(args.fail_on, None);
        assert_eq!(args.profile, None);
        assert!(args.ignore.is_empty());
        assert!(!args.tui);
    }

    #[test]
    fn parses_tui_flag() {
        let args = Args::try_parse_from(["flakeaudit", "--tui"]).unwrap();
        assert!(args.tui);
    }

    #[test]
    fn parses_every_option() {
        let args = Args::try_parse_from([
            "flakeaudit",
            "--flake",
            "/etc/nixos",
            "--host",
            "web01",
            "--format",
            "json",
            "--fail-on",
            "high",
            "--profile",
            "desktop",
            "--ignore",
            "FW-003,USERS-001",
        ])
        .unwrap();
        assert_eq!(args.flake, "/etc/nixos");
        assert_eq!(args.host.as_deref(), Some("web01"));
        assert_eq!(args.format, Format::Json);
        assert_eq!(args.fail_on, Some(Severity::High));
        assert_eq!(args.profile, Some(Profile::Desktop));
        assert_eq!(args.ignore, vec!["FW-003", "USERS-001"]);
    }

    #[test]
    fn rejects_unknown_values() {
        assert!(Args::try_parse_from(["flakeaudit", "--fail-on", "severe"]).is_err());
        assert!(Args::try_parse_from(["flakeaudit", "--format", "html"]).is_err());
        assert!(Args::try_parse_from(["flakeaudit", "--profile", "laptop"]).is_err());
    }
}
