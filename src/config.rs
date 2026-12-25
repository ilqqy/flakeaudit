//! Audit profiles (`server` / `desktop`), rule ignore lists, and `.flakeaudit.toml`
//! configuration loading.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::ValueEnum;

use crate::model::{Rule, Severity};

/// Built-in rule profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum Profile {
    /// Full hardening baseline for servers (all rules enabled).
    #[default]
    Server,
    /// Workstation/laptop profile that skips server-specific rules such as
    /// `FW-003` (ping), `USERS-001` (mutableUsers), `KERNEL-003` (disables
    /// hibernation), `SEC-001` (AppArmor), `AUDIT-001` (auditd), `BLOAT-007`
    /// (NixOS manual), and `BLOAT-008` (graphical desktop).
    Desktop,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Server => "server",
            Profile::Desktop => "desktop",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "server" => Some(Profile::Server),
            "desktop" => Some(Profile::Desktop),
            _ => None,
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Profile::Server => Profile::Desktop,
            Profile::Desktop => Profile::Server,
        }
    }

    /// Rules skipped by default under this profile.
    pub fn ignored_rules(self) -> &'static [&'static str] {
        match self {
            Profile::Server => &[],
            Profile::Desktop => &[
                "FW-003",
                "USERS-001",
                "KERNEL-003",
                "SEC-001",
                "AUDIT-001",
                "BLOAT-007",
                "BLOAT-008",
            ],
        }
    }
}

/// Optional settings loaded from `.flakeaudit.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditConfig {
    pub profile: Option<Profile>,
    pub fail_on: Option<Severity>,
    pub ignore: Vec<String>,
}

impl AuditConfig {
    /// Loads `.flakeaudit.toml` from the flake directory (if `flake` is a local
    /// directory) or from the current working directory. Returns `Ok(None)`
    /// when no config file exists.
    pub fn load_for_flake(flake: &str) -> Result<Option<Self>> {
        let Some(path) = find_config_path(flake) else {
            return Ok(None);
        };
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("could not read config file {}", path.display()))?;
        let parsed = parse_toml_config(&raw)
            .with_context(|| format!("invalid config in {}", path.display()))?;
        Ok(Some(parsed))
    }
}

fn find_config_path(flake: &str) -> Option<PathBuf> {
    let flake_path = Path::new(flake);
    if flake_path.is_dir() {
        let candidate = flake_path.join(".flakeaudit.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let cwd_candidate = PathBuf::from(".flakeaudit.toml");
    if cwd_candidate.is_file() {
        return Some(cwd_candidate);
    }
    None
}

/// Filters `rules` according to the active `profile` and explicit `ignored`
/// rule IDs (case-insensitive).
pub fn select_rules(rules: Vec<Rule>, profile: Profile, ignored: &[String]) -> Vec<Rule> {
    let mut skip: HashSet<String> = profile
        .ignored_rules()
        .iter()
        .map(|id| (*id).to_ascii_uppercase())
        .collect();
    for id in ignored {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            skip.insert(trimmed.to_ascii_uppercase());
        }
    }
    rules
        .into_iter()
        .filter(|r| !skip.contains(&r.id.to_ascii_uppercase()))
        .collect()
}

/// A warning for IDs in `ignored` that match no rule, usually typos: such an
/// entry does nothing, and the rule the user meant still runs.
pub fn unknown_ignores_warning(rules: &[Rule], ignored: &[String]) -> Option<String> {
    let unknown: Vec<&str> = ignored
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty() && !rules.iter().any(|r| r.id.eq_ignore_ascii_case(id)))
        .collect();
    if unknown.is_empty() {
        None
    } else {
        Some(format!("no such rule to ignore: {}", unknown.join(", ")))
    }
}

/// Minimal, zero-dependency parser for `.flakeaudit.toml`.
///
/// Supports comments (`# ...`), `profile = "server" | "desktop"`,
/// `fail_on = "low" | "medium" | "high" | "critical"` (or `fail-on`), and
/// `ignore = [ "FW-003", "USERS-001" ]` (single-line or multi-line).
pub fn parse_toml_config(input: &str) -> Result<AuditConfig> {
    let mut cfg = AuditConfig::default();
    let mut pending_ignore: Option<String> = None;

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(buf) = &mut pending_ignore {
            buf.push(' ');
            buf.push_str(line);
            if line.contains(']') {
                let items = parse_string_array(buf, line_no)?;
                cfg.ignore.extend(items);
                pending_ignore = None;
            }
            continue;
        }

        let Some((key_raw, val_raw)) = line.split_once('=') else {
            bail!("line {line_no}: expected `key = value`");
        };
        let key = key_raw.trim();
        let val = val_raw.trim();

        match key {
            "profile" => {
                let s = parse_toml_string(val, line_no)?;
                cfg.profile = Some(Profile::from_name(&s).ok_or_else(|| {
                    anyhow::anyhow!(
                        "line {line_no}: unknown profile {s:?} (expected server or desktop)"
                    )
                })?);
            }
            "fail_on" | "fail-on" => {
                let s = parse_toml_string(val, line_no)?;
                cfg.fail_on = Some(Severity::from_name(&s).ok_or_else(|| {
                    anyhow::anyhow!(
                        "line {line_no}: unknown fail_on severity {s:?} (expected low, medium, high or critical)"
                    )
                })?);
            }
            "ignore" => {
                if !val.starts_with('[') {
                    bail!("line {line_no}: `ignore` must be a list of rule IDs like [\"FW-003\"]");
                }
                if val.contains(']') {
                    cfg.ignore.extend(parse_string_array(val, line_no)?);
                } else {
                    pending_ignore = Some(val.to_string());
                }
            }
            other => {
                bail!("line {line_no}: unknown config key {other:?}");
            }
        }
    }

    if pending_ignore.is_some() {
        bail!("unterminated `ignore` array (missing `]`)");
    }

    Ok(cfg)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(val: &str, line_no: usize) -> Result<String> {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        Ok(val[1..val.len() - 1].to_string())
    } else {
        bail!("line {line_no}: expected a quoted string, got {val:?}");
    }
}

fn parse_string_array(raw: &str, line_no: usize) -> Result<Vec<String>> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        bail!("line {line_no}: expected `[...]` array");
    };
    let mut items = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        items.push(parse_toml_string(part, line_no)?);
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::all_rules;

    #[test]
    fn parses_valid_flakeaudit_toml_including_multiline_ignore() {
        let toml = r#"
            # Desktop workstation config
            profile = "desktop"
            fail_on = "high"
            ignore = [
                "NIX-001",
                "CONT-001", # allow docker locally
            ]
        "#;
        let cfg = parse_toml_config(toml).unwrap();
        assert_eq!(cfg.profile, Some(Profile::Desktop));
        assert_eq!(cfg.fail_on, Some(Severity::High));
        assert_eq!(cfg.ignore, vec!["NIX-001", "CONT-001"]);
    }

    #[test]
    fn rejects_invalid_config_keys_and_values() {
        assert!(parse_toml_config("unknown = true").is_err());
        assert!(parse_toml_config("profile = \"laptop\"").is_err());
        assert!(parse_toml_config("fail_on = \"extreme\"").is_err());
        assert!(parse_toml_config("ignore = [\"FW-003\"").is_err());
    }

    #[test]
    fn warns_about_ignored_ids_that_match_no_rule() {
        let ids = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
        let rules = all_rules();
        assert_eq!(
            unknown_ignores_warning(&rules, &ids(&["fw-002", " NIX-001 ", ""])),
            None
        );
        assert_eq!(
            unknown_ignores_warning(&rules, &ids(&["FW-02", "NIX-001", "SHH-001"])),
            Some("no such rule to ignore: FW-02, SHH-001".to_string())
        );
    }

    #[test]
    fn select_rules_applies_desktop_profile_and_case_insensitive_ignore() {
        let all = all_rules();
        let total = all.len();

        let desktop = select_rules(all.clone(), Profile::Desktop, &["nix-001".to_string()]);
        assert_eq!(
            desktop.len(),
            total - Profile::Desktop.ignored_rules().len() - 1
        );
        assert!(!desktop.iter().any(|r| r.id == "FW-003"));
        assert!(!desktop.iter().any(|r| r.id == "NIX-001"));
        assert!(desktop.iter().any(|r| r.id == "SSH-001"));
    }
}
