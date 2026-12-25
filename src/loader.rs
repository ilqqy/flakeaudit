//! Loader: reads options from a host's evaluated NixOS configuration.
//!
//! Every read runs one `nix eval --json` process, or `nix flake metadata` for
//! the lock file. The command is built as an argument list for
//! [`std::process::Command`], never as a shell string, and the flake
//! reference, host name and option path are validated first.
//!
//! The loader only reads. `--no-write-lock-file` stops Nix from creating or
//! updating `flake.lock` in the audited flake.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::process::Command;

use serde_json::Value;

use crate::model::FLAKE_LOCK;
use crate::report::is_unsafe_char;

/// The program we run. Found through `PATH`, like any other command.
const NIX_PROGRAM: &str = "nix";

/// Everything that can go wrong while reading from a flake.
///
/// Variants hold `String`s instead of the original error types so the enum
/// can derive `Clone` and `PartialEq`: the runner reuses results, and tests
/// compare them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// A flake reference, host name or option path was rejected before
    /// running Nix. The text says which input and why.
    InvalidInput(String),
    /// The `nix` program is not installed or not on `PATH`.
    NixNotFound,
    /// Nix says the attribute does not exist: the option is not defined in
    /// this configuration, or the host does not exist.
    MissingAttribute(String),
    /// Nix ran but evaluation failed, for example because a removed option
    /// was read. The text is Nix's own error message.
    EvalFailed(String),
    /// Nix succeeded but printed something that is not JSON.
    InvalidJson(String),
    /// Nix could not be started for another reason, for example missing
    /// permissions.
    Io(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            LoadError::InvalidInput(reason) => write!(f, "invalid input: {reason}"),
            LoadError::NixNotFound => write!(
                f,
                "the `nix` command was not found; install Nix or add it to PATH"
            ),
            LoadError::MissingAttribute(message) => write!(f, "not found: {message}"),
            LoadError::EvalFailed(message) => write!(f, "nix evaluation failed: {message}"),
            LoadError::InvalidJson(message) => {
                write!(f, "nix printed output that is not valid JSON: {message}")
            }
            LoadError::Io(message) => write!(f, "could not run nix: {message}"),
        }
    }
}

/// Lets `?` convert a `LoadError` into other error types, such as
/// `anyhow::Error` in the command-line code.
impl std::error::Error for LoadError {}

/// Reads options from one host of one flake.
///
/// The fields are private, and [`Loader::new`] is the only way to build a
/// `Loader`, so the flake reference and host name are always validated.
#[derive(Debug, Clone)]
pub struct Loader {
    flake: String,
    host: String,
}

impl Loader {
    /// Validates the flake reference and host name. This does not run Nix,
    /// so it does not check that the host exists; use [`list_hosts`] for that.
    pub fn new(flake: &str, host: &str) -> Result<Loader, LoadError> {
        validate_flake(flake)?;
        validate_host(host)?;
        Ok(Loader {
            flake: flake.to_string(),
            host: host.to_string(),
        })
    }

    /// Evaluates `config.<option_path>` for this host and returns it as JSON.
    /// [`FLAKE_LOCK`] gives the content of the flake's lock file instead.
    pub fn eval_option(&self, option_path: &str) -> Result<Value, LoadError> {
        if option_path == FLAKE_LOCK {
            return read_lock(NIX_PROGRAM, &self.flake);
        }
        validate_option_path(option_path)?;
        let attr_path = format!("nixosConfigurations.{}.config.{}", self.host, option_path);
        let apply = projection_expr(option_path);
        let args = eval_args(&self.flake, &attr_path, apply);
        run_nix(NIX_PROGRAM, &args)
    }

    /// Evaluates multiple `config.<option_path>` attributes in a single batched
    /// `nix eval --json --apply` call, preserving per-option error isolation.
    ///
    /// Each option is read inside `builtins.tryEval` and forced through
    /// `builtins.toJSON` so one failing or non-JSON option never aborts the
    /// batch. For any individual option that threw an evaluation error (rather
    /// than simply being absent), falls back to [`Loader::eval_option`] for
    /// that single path so Nix's exact error message is preserved.
    pub fn eval_options(
        &self,
        option_paths: &[String],
    ) -> HashMap<String, Result<Value, LoadError>> {
        let mut results = HashMap::with_capacity(option_paths.len());
        if option_paths.is_empty() {
            return results;
        }
        if option_paths.len() == 1 {
            if let Some(path) = option_paths.first() {
                results.insert(path.clone(), self.eval_option(path));
            }
            return results;
        }

        let mut valid_paths = Vec::with_capacity(option_paths.len());
        for path in option_paths {
            if path == FLAKE_LOCK {
                results.insert(path.clone(), self.eval_option(path));
            } else if let Err(err) = validate_option_path(path) {
                results.insert(path.clone(), Err(err));
            } else {
                valid_paths.push(path.clone());
            }
        }
        if valid_paths.is_empty() {
            return results;
        }

        let apply_expr = build_batch_apply_expr(&valid_paths);
        let attr_path = format!("nixosConfigurations.{}.config", self.host);
        let args = eval_args(&self.flake, &attr_path, Some(&apply_expr));

        match run_nix(NIX_PROGRAM, &args) {
            Ok(Value::Object(mut map)) => {
                for path in valid_paths {
                    let outcome = match map.remove(&path) {
                        Some(Value::Object(mut entry)) => {
                            let ok = entry.get("ok").and_then(Value::as_bool).unwrap_or(false);
                            if ok {
                                match entry.remove("val") {
                                    Some(val) => Ok(val),
                                    None => Err(LoadError::InvalidJson(format!(
                                        "missing 'val' for option '{path}'"
                                    ))),
                                }
                            } else if entry
                                .get("missing")
                                .and_then(Value::as_bool)
                                .unwrap_or(false)
                            {
                                Err(LoadError::MissingAttribute(format!(
                                    "attribute '{path}' does not exist"
                                )))
                            } else {
                                // Only this single option threw an error; run a
                                // targeted eval to capture Nix's exact error text.
                                self.eval_option(&path)
                            }
                        }
                        Some(other) => Err(LoadError::InvalidJson(format!(
                            "unexpected batch entry for '{path}': {other}"
                        ))),
                        None => Err(LoadError::MissingAttribute(format!(
                            "attribute '{path}' missing from batch result"
                        ))),
                    };
                    results.insert(path, outcome);
                }
            }
            Ok(other) => {
                let err = LoadError::InvalidJson(format!(
                    "expected a JSON object from batched eval, got {other}"
                ));
                for path in valid_paths {
                    results.insert(path, Err(err.clone()));
                }
            }
            Err(
                err @ (LoadError::NixNotFound | LoadError::MissingAttribute(_) | LoadError::Io(_)),
            ) => {
                for path in valid_paths {
                    results.insert(path, Err(err.clone()));
                }
            }
            Err(_) => {
                // Rare: e.g. `abort` or uncatchable error inside one option.
                // Fall back to per-option eval so healthy rules still succeed.
                for path in valid_paths {
                    results.insert(path.clone(), self.eval_option(&path));
                }
            }
        }
        results
    }
}

/// Optional Nix projection applied to sensitive or derivation-bearing options
/// so neither raw secret values nor unserializable derivations leave Nix.
///
/// A value that throws is not caught here: the whole option then becomes an
/// error, because "could not read" must never look like "no password set".
fn projection_expr(option_path: &str) -> Option<&'static str> {
    match option_path {
        // Project only boolean flags indicating whether a plaintext password is set.
        // `hasEmptyPassword` looks at the option that takes effect: the list is in
        // NixOS's order of precedence, strongest first. `enable` comes last because
        // for some system users it depends on unrelated options (fileSystems).
        // Never export password strings or touch user `packages`/`shell` derivations.
        "users.users" => Some(
            "v: if builtins.isAttrs v then builtins.mapAttrs (_: u: if builtins.isAttrs u then { hasPassword = (u.password or null) != null; hasInitialPassword = (u.initialPassword or null) != null; hasEmptyPassword = let set = builtins.filter (p: p != null) [ (u.hashedPasswordFile or null) (u.password or null) (u.hashedPassword or null) (u.initialPassword or null) (u.initialHashedPassword or null) ]; in set != [] && builtins.head set == \"\" && (u.enable or true); } else u) v else v",
        ),
        // Project only key -> non-empty boolean so secret values never leave Nix.
        "environment.variables" => Some(
            "v: if builtins.isAttrs v then builtins.mapAttrs (_: val: val != null && val != \"\" && val != []) v else v",
        ),
        // Only what the rule needs; reading all of `nix.gc` could hit a removed option.
        // `or null` because `tryEval` cannot catch a missing attribute.
        "nix.gc" => Some("v: { automatic = v.automatic or null; options = v.options or null; }"),
        // Names and versions only: a derivation in JSON is just its store path.
        "environment.systemPackages" => Some(
            "v: if builtins.isList v then builtins.map (p: let n = builtins.parseDrvName (p.name or \"\"); in { pname = p.pname or n.name; version = p.version or n.version; }) v else v",
        ),
        _ => None,
    }
}

/// Builds a pure Nix `--apply` function that reads each validated option path
/// from `cfg` inside `builtins.tryEval` and forces JSON-serializability.
///
/// The `seq` matters: Nix is lazy, so without it the value would only be
/// evaluated after `tryEval` returned, and one option that throws would abort
/// the whole batch.
fn build_batch_apply_expr(paths: &[String]) -> String {
    let mut expr = String::from(
        "cfg: let readPath = proj: parts: let step = cur: rem: if rem == [] then { ok = true; val = proj cur; } else if builtins.isAttrs cur && builtins.hasAttr (builtins.head rem) cur then step (builtins.getAttr (builtins.head rem) cur) (builtins.tail rem) else { ok = false; missing = true; }; res = builtins.tryEval (let r = step cfg parts; in if r.ok then builtins.seq (builtins.toJSON r.val) r else r); in if res.success then res.value else { ok = false; missing = false; }; id = x: x; in { ",
    );
    for path in paths {
        expr.push('"');
        expr.push_str(path);
        expr.push_str("\" = readPath ");
        if let Some(proj) = projection_expr(path) {
            expr.push('(');
            expr.push_str(proj);
            expr.push_str(") [ ");
        } else {
            expr.push_str("id [ ");
        }
        for seg in path.split('.') {
            expr.push('"');
            expr.push_str(seg);
            expr.push_str("\" ");
        }
        expr.push_str("]; ");
    }
    expr.push('}');
    expr
}

/// Returns the content of the flake's lock file.
///
/// `nix flake metadata` also works for remote flakes, and for a flake without
/// a lock file, for which Nix computes the locks without writing them.
fn read_lock(program: &str, flake: &str) -> Result<Value, LoadError> {
    let mut args = vec!["flake".to_string(), "metadata".to_string()];
    args.extend(common_args());
    args.push("--".to_string());
    args.push(flake.to_string());
    match run_nix(program, &args)? {
        Value::Object(mut metadata) => metadata.remove("locks"),
        _ => None,
    }
    .ok_or_else(|| LoadError::InvalidJson("`nix flake metadata` printed no locks".to_string()))
}

/// Returns the names of the NixOS configurations in a flake, that is, the
/// attribute names of `nixosConfigurations`.
pub fn list_hosts(flake: &str) -> Result<Vec<String>, LoadError> {
    validate_flake(flake)?;
    let args = eval_args(flake, "nixosConfigurations", Some("builtins.attrNames"));
    let value = run_nix(NIX_PROGRAM, &args)?;

    let Some(items) = value.as_array() else {
        return Err(LoadError::InvalidJson(format!(
            "expected a list of host names, got {value}"
        )));
    };
    let mut hosts = Vec::new();
    for item in items {
        match item.as_str() {
            Some(name) => hosts.push(name.to_string()),
            None => {
                return Err(LoadError::InvalidJson(format!(
                    "expected a host name, got {item}"
                )))
            }
        }
    }
    Ok(hosts)
}

/// Checks a flake reference such as `.`, `/etc/nixos` or `github:owner/repo`.
///
/// Even without a shell, an argument can be misread: one starting with `-`
/// looks like a flag to Nix, and a `#` would let the caller choose the
/// attribute path and bypass the host check.
fn validate_flake(flake: &str) -> Result<(), LoadError> {
    if flake.is_empty() {
        return Err(LoadError::InvalidInput(
            "the flake reference is empty".to_string(),
        ));
    }
    if flake.starts_with('-') {
        return Err(LoadError::InvalidInput(format!(
            "flake reference {flake:?} must not start with '-'"
        )));
    }
    if flake.contains('#') {
        return Err(LoadError::InvalidInput(format!(
            "flake reference {flake:?} must not contain '#'; pass the host with --host"
        )));
    }
    if flake
        .chars()
        .any(|c| c.is_whitespace() || is_unsafe_char(c))
    {
        return Err(LoadError::InvalidInput(format!(
            "flake reference {flake:?} must not contain spaces or control characters"
        )));
    }
    Ok(())
}

/// Checks a host name, the attribute under `nixosConfigurations`.
///
/// Only letters, digits, `-` and `_` are accepted. A `.` would be read as an
/// extra level of the attribute path.
fn validate_host(host: &str) -> Result<(), LoadError> {
    if host.is_empty() {
        return Err(LoadError::InvalidInput(
            "the host name is empty".to_string(),
        ));
    }
    if host.starts_with('-') {
        return Err(LoadError::InvalidInput(format!(
            "host name {host:?} must not start with '-'"
        )));
    }
    if !host.chars().all(is_name_char) {
        return Err(LoadError::InvalidInput(format!(
            "host name {host:?} may only contain letters, digits, '-' and '_'"
        )));
    }
    Ok(())
}

/// Checks an option path such as `services.openssh.settings.PermitRootLogin`:
/// one or more names separated by single dots.
pub(crate) fn validate_option_path(path: &str) -> Result<(), LoadError> {
    for part in path.split('.') {
        if part.is_empty() || part.starts_with('-') || !part.chars().all(is_name_char) {
            return Err(LoadError::InvalidInput(format!(
                "option path {path:?} must be names made of letters, digits, '-' and '_', separated by single dots"
            )));
        }
    }
    Ok(())
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// Builds the arguments for `nix eval`. Each element becomes exactly one
/// argument of the process; nothing is split on spaces or interpreted.
fn eval_args(flake: &str, attr_path: &str, apply: Option<&str>) -> Vec<String> {
    let mut args = vec!["eval".to_string()];
    args.extend(common_args());
    if let Some(expression) = apply {
        args.push("--apply".to_string());
        args.push(expression.to_string());
    }
    // `--` ends the options, so the next argument is never read as a flag.
    args.push("--".to_string());
    // The `.` after `#` makes the attribute path absolute. Without it Nix
    // tries `packages.<system>.<path>` and `legacyPackages.<system>.<path>`
    // first, so a flake could make us audit a different value.
    args.push(format!("{flake}#.{attr_path}"));
    args
}

/// Options that every `nix` command we run gets.
fn common_args() -> Vec<String> {
    vec![
        // Flakes are still "experimental" in Nix; enable them for this
        // command only instead of requiring a change to nix.conf.
        "--extra-experimental-features".to_string(),
        "nix-command flakes".to_string(),
        "--json".to_string(),
        // Read-only: never create or update flake.lock in the audited flake.
        "--no-write-lock-file".to_string(),
        // Never apply the `nixConfig` settings of the audited flake (for
        // example extra binary caches), even if nix.conf would accept them.
        "--option".to_string(),
        "accept-flake-config".to_string(),
        "false".to_string(),
    ]
}

/// Runs `program` with `args` and parses its standard output as JSON.
///
/// `program` is a parameter so tests can run a stand-in instead of Nix.
fn run_nix(program: &str, args: &[String]) -> Result<Value, LoadError> {
    let output = match Command::new(program).args(args).output() {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(LoadError::NixNotFound)
        }
        Err(error) => return Err(LoadError::Io(error.to_string())),
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(classify_failure(&stderr, &output.status.to_string()));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|error| LoadError::InvalidJson(error.to_string()))
}

/// Turns the standard error of a failed `nix eval` into a [`LoadError`].
///
/// Nix has no machine-readable error codes here, so this matches on the
/// message text. Anything we do not recognise is reported as `EvalFailed`,
/// never silently ignored.
fn classify_failure(stderr: &str, status: &str) -> LoadError {
    let message = match last_error_message(stderr) {
        Some(message) => message,
        None => fallback_error_message(stderr, status),
    };
    // The text Nix prints when an installable's attribute path does not exist.
    if message.contains("does not provide attribute") {
        LoadError::MissingAttribute(message)
    } else {
        LoadError::EvalFailed(message)
    }
}

/// Fallback when Nix exited nonzero without a non-empty `error: ...` line.
/// Preserves real stderr text (for example `throw ""` traces or fatal messages)
/// instead of claiming Nix printed nothing.
fn fallback_error_message(stderr: &str, status: &str) -> String {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return format!("nix exited with {status} and printed no error message");
    }
    for line in trimmed.lines() {
        let line = line.trim();
        if !line.is_empty() && line != "error:" {
            return line.to_string();
        }
    }
    format!("nix exited with {status} with an empty error message")
}

/// Returns the text after the last `error:` in Nix's output.
///
/// When evaluation fails deep inside nixpkgs, Nix prints a trace of
/// `… while evaluating` lines, and the root cause is the last `error:` line.
fn last_error_message(stderr: &str) -> Option<String> {
    let mut found = None;
    for line in stderr.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("error:") {
            let rest = rest.trim();
            if !rest.is_empty() {
                found = Some(rest.to_string());
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_common_flake_references() {
        for flake in [".", "/etc/nixos", "github:owner/repo", "path:./x?dir=sub"] {
            assert_eq!(validate_flake(flake), Ok(()), "{flake}");
        }
    }

    #[test]
    fn rejects_flake_references_that_could_change_the_command() {
        for flake in ["", "--impure", ".#other", "a b", "a\nb", "a\u{202e}b"] {
            assert!(
                matches!(validate_flake(flake), Err(LoadError::InvalidInput(_))),
                "{flake:?}"
            );
        }
    }

    #[test]
    fn accepts_plain_host_names() {
        for host in ["web01", "my-laptop", "build_box"] {
            assert_eq!(validate_host(host), Ok(()), "{host}");
        }
    }

    #[test]
    fn rejects_host_names_that_could_change_the_attribute_path() {
        for host in ["", "-x", "a.b", "a b", "a\"b", "a;b", "a/b", "${x}"] {
            assert!(
                matches!(validate_host(host), Err(LoadError::InvalidInput(_))),
                "{host:?}"
            );
        }
    }

    #[test]
    fn checks_option_paths() {
        assert_eq!(
            validate_option_path("services.openssh.settings.PermitRootLogin"),
            Ok(())
        );
        assert_eq!(validate_option_path("nix.settings.trusted-users"), Ok(()));
        for path in ["", ".a", "a.", "a..b", "-a", "a.-b", "a.\"b.c\"", "a b"] {
            assert!(
                matches!(validate_option_path(path), Err(LoadError::InvalidInput(_))),
                "{path:?}"
            );
        }
    }

    #[test]
    fn loader_new_validates_both_inputs() {
        assert!(Loader::new(".", "web01").is_ok());
        assert!(Loader::new("-x", "web01").is_err());
        assert!(Loader::new(".", "a.b").is_err());
    }

    #[test]
    fn builds_an_absolute_attribute_path_after_end_of_options() {
        let args = eval_args(".", "nixosConfigurations.web01.config.a.b", None);
        assert_eq!(
            args,
            vec![
                "eval",
                "--extra-experimental-features",
                "nix-command flakes",
                "--json",
                "--no-write-lock-file",
                "--option",
                "accept-flake-config",
                "false",
                "--",
                ".#.nixosConfigurations.web01.config.a.b",
            ]
        );
    }

    #[test]
    fn adds_the_apply_expression_before_the_installable() {
        let args = eval_args(".", "nixosConfigurations", Some("builtins.attrNames"));
        let apply = args.iter().position(|a| a == "--apply");
        let end = args.iter().position(|a| a == "--");
        assert!(apply.is_some() && apply < end);
        assert_eq!(
            args.last().map(String::as_str),
            Some(".#.nixosConfigurations")
        );
    }

    #[test]
    fn missing_program_is_reported_as_nix_not_found() {
        let result = run_nix("flakeaudit-test-no-such-program", &[]);
        assert_eq!(result, Err(LoadError::NixNotFound));
    }

    #[test]
    fn parses_standard_output_as_json() {
        // `echo` stands in for nix: it prints its argument and succeeds.
        let result = run_nix("echo", &["{\"enable\": true}".to_string()]);
        assert_eq!(result, Ok(serde_json::json!({ "enable": true })));
    }

    #[test]
    fn a_lock_file_that_cannot_be_read_is_an_error() {
        // `echo` prints the arguments, which is not JSON.
        assert!(matches!(
            read_lock("echo", "."),
            Err(LoadError::InvalidJson(_))
        ));
    }

    #[test]
    fn non_json_output_is_an_error() {
        let result = run_nix("echo", &["not json".to_string()]);
        assert!(matches!(result, Err(LoadError::InvalidJson(_))));
    }

    #[test]
    fn failure_without_message_is_still_an_error() {
        // `false` exits with status 1 and prints nothing.
        let result = run_nix("false", &[]);
        assert!(matches!(result, Err(LoadError::EvalFailed(_))));
    }

    #[test]
    fn classifies_a_missing_attribute() {
        let stderr = "warning: Git tree '/src/demo' is dirty\n\
                      error: flake 'path:/src/demo' does not provide attribute 'nixosConfigurations.web01.config.services.nope'\n\
                      \x20      Did you mean one of gnome or ntp?\n";
        assert_eq!(
            classify_failure(stderr, "exit status: 1"),
            LoadError::MissingAttribute(
                "flake 'path:/src/demo' does not provide attribute 'nixosConfigurations.web01.config.services.nope'"
                    .to_string()
            )
        );
    }

    #[test]
    fn reports_the_root_cause_of_an_evaluation_trace() {
        let stderr = "error:\n\
                      \x20      … while evaluating the attribute 'banner'\n\
                      \n\
                      \x20      error: The option `services.openssh.banner' can no longer be used since it's been removed.\n";
        assert_eq!(
            classify_failure(stderr, "exit status: 1"),
            LoadError::EvalFailed(
                "The option `services.openssh.banner' can no longer be used since it's been removed."
                    .to_string()
            )
        );
    }

    #[test]
    fn preserves_stderr_when_no_error_prefix_has_text() {
        let empty_throw = "error:\n\
                           \x20      … while calling the 'throw' builtin\n\
                           \n\
                           \x20      error:\n";
        assert_eq!(
            classify_failure(empty_throw, "exit status: 1"),
            LoadError::EvalFailed("… while calling the 'throw' builtin".to_string())
        );

        assert_eq!(
            classify_failure("fatal: out of memory\n", "exit status: 1"),
            LoadError::EvalFailed("fatal: out of memory".to_string())
        );

        assert_eq!(
            classify_failure("", "exit status: 1"),
            LoadError::EvalFailed(
                "nix exited with exit status: 1 and printed no error message".to_string()
            )
        );
    }

    #[test]
    fn batch_apply_expr_encodes_every_path_and_segment() {
        let expr = build_batch_apply_expr(&[
            "services.openssh.enable".to_string(),
            "nix.settings.trusted-users".to_string(),
        ]);
        assert!(expr.contains("builtins.tryEval"));
        // `seq` forces the value inside `tryEval`, see the function's docs.
        assert!(expr.contains("builtins.seq (builtins.toJSON r.val) r"));
        assert!(expr.contains(
            "\"services.openssh.enable\" = readPath id [ \"services\" \"openssh\" \"enable\" ];"
        ));
        assert!(expr.contains(
            "\"nix.settings.trusted-users\" = readPath id [ \"nix\" \"settings\" \"trusted-users\" ];"
        ));

        let projected = build_batch_apply_expr(&[
            "users.users".to_string(),
            "environment.variables".to_string(),
        ]);
        assert!(projected.contains("hasPassword"));
        assert!(projected.contains("hasInitialPassword"));
        assert!(projected.contains("\"environment.variables\" = readPath ("));
    }
}
