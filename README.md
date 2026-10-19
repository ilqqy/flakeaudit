# flakeaudit

flakeaudit is a read-only security audit of the evaluated NixOS configurations in a flake.

## What it does and does not do

flakeaudit reads each option it needs from the evaluated configuration of one host with `nix eval --json`. It never parses `.nix` source files.

It is read-only:

- It never modifies your configuration.
- It never writes `flake.lock`. Every `nix eval` call runs with `--no-write-lock-file`.
- It never scans or connects to a live system. It only looks at what the configuration evaluates to.

## Example

The output below is synthetic, for a host called `web01`. The line `...` stands for left-out lines.

```text
flakeaudit report for host web01 (flake .)

FAIL   critical  SSH-001     Root cannot log in over SSH with a password
       PermitRootLogin is "yes"
       fix: services.openssh.settings.PermitRootLogin = "no";
FAIL   high      SSH-003     SSH does not offer keyboard-interactive login
       KbdInteractiveAuthentication is true
       fix: services.openssh.settings.KbdInteractiveAuthentication = false;
...
PASS   medium    AUDIT-001   The audit daemon is enabled

16 rules: 2 failed, 0 could not be checked, 14 passed, 0 not applicable
```

Failures come first, most severe first. Then come rules that could not be checked (`ERROR`), passes (`PASS`), and rules that do not apply (`N/A`).

## Install and build

flakeaudit needs Nix with flakes. It enables `nix-command flakes` on each `nix eval` call, so you do not have to change `nix.conf`.

```sh
nix develop
cargo build --release
```

The binary is `target/release/flakeaudit`.

## Usage

```text
flakeaudit [--flake <FLAKE>] [--host <HOST>] [--format <FORMAT>] [--fail-on <SEVERITY>]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--flake` | `.` | Flake to audit: a path such as `.` or `/etc/nixos`, or a flake reference such as `github:owner/repo`. |
| `--host` | none | Host to audit, a name under `nixosConfigurations`. Without it, the hosts of the flake are listed. |
| `--format` | `terminal` | Report format: `terminal`, `json` or `markdown`. |
| `--fail-on` | `low` | Lowest severity that makes the exit code nonzero: `low`, `medium`, `high` or `critical`. |

The report goes to standard output. Progress and the host list go to standard error, so they do not mix with a JSON report.

Examples:

```sh
# List the hosts of the flake in the current directory (printed to standard error, exit code 2).
flakeaudit

# Audit one host.
flakeaudit --flake /etc/nixos --host web01

# JSON report for CI.
flakeaudit --host web01 --format json > report.json

# Markdown report, for example for a pull-request comment.
flakeaudit --host web01 --format markdown > report.md

# Only fail the run for high and critical findings.
flakeaudit --host web01 --fail-on high
```

The flake reference must not be empty, start with `-`, contain `#`, or contain whitespace or control characters. A host name may only contain letters, digits, `-` and `_`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Nothing at or above `--fail-on` failed or could not be checked. |
| 1 | At least one rule at or above `--fail-on` failed. |
| 2 | The audit could not run: bad arguments, Nix missing, unknown host. Also used when `--host` is missing and the hosts are listed. |
| 3 | Nothing failed, but a rule at or above `--fail-on` could not be checked. An unreadable setting is never treated as a pass. |

## Rules

There are 16 rules, listed in the order reports use. A rule with "only if ... is true" is reported as not applicable when that option is `false`.

| ID | Severity | Checks | Option |
| --- | --- | --- | --- |
| SSH-001 | critical | Root cannot log in over SSH with a password (fails on `PermitRootLogin = "yes"`). | `services.openssh.settings.PermitRootLogin`, only if `services.openssh.enable` is true |
| SSH-002 | high | SSH does not accept passwords. | `services.openssh.settings.PasswordAuthentication`, only if `services.openssh.enable` is true |
| SSH-003 | high | SSH does not offer keyboard-interactive login. | `services.openssh.settings.KbdInteractiveAuthentication`, only if `services.openssh.enable` is true |
| SSH-004 | low | SSH does not forward X11. | `services.openssh.settings.X11Forwarding`, only if `services.openssh.enable` is true |
| SSH-005 | low | Repeated failed logins are blocked (fail2ban). | `services.fail2ban.enable`, only if `services.openssh.enable` is true |
| FW-001 | high | The firewall is enabled. | `networking.firewall.enable` |
| FW-002 | high | No risky TCP service ports are open on all interfaces. | `networking.firewall.allowedTCPPorts`, only if `networking.firewall.enable` is true |
| FW-003 | low | The host does not answer ping. | `networking.firewall.allowPing`, only if `networking.firewall.enable` is true |
| SUDO-001 | high | sudo asks wheel members for a password. | `security.sudo.wheelNeedsPassword`, only if `security.sudo.enable` is true |
| SUDO-002 | low | Only wheel members can run the sudo program. | `security.sudo.execWheelOnly`, only if `security.sudo.enable` is true |
| USERS-001 | low | User accounts are managed only by the configuration. | `users.mutableUsers` |
| NIX-001 | high | Only root is trusted by the Nix daemon. | `nix.settings.trusted-users` |
| KERNEL-001 | medium | Kernel addresses are hidden from unprivileged users (`kernel.kptr_restrict` is 1 or 2). | `boot.kernel.sysctl` |
| KERNEL-002 | low | The kernel log is readable only by root (fails if `kernel.dmesg_restrict` is set to a value other than 1). | `boot.kernel.sysctl` |
| KERNEL-003 | low | The running kernel cannot be replaced without a reboot. | `security.protectKernelImage` |
| AUDIT-001 | medium | The audit daemon is enabled. | `security.auditd.enable` |

Notes on specific rules:

- SSH-001 to SSH-004 accept `null` for their option. NixOS then leaves the line out of `sshd_config`, so the OpenSSH default applies and the rule judges that default.
- FW-002 checks `allowedTCPPorts` against a fixed list of 16 ports: 21, 23, 111, 135, 139, 445, 2049, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211 and 27017.
- NIX-001 fails on any entry other than `"root"`, including group entries such as `"@wheel"`.

## How it works

1. **Loader** (`src/loader.rs`). Runs `nix eval --json` once per option. The command is an argument list, not a shell string. It uses `--extra-experimental-features "nix-command flakes"` and `--no-write-lock-file`, then `--`, then `<flake>#.nixosConfigurations.<host>.config.<option>`. The `.` after `#` makes the attribute path absolute, so the flake cannot redirect the lookup to `packages` or `legacyPackages`. The flake reference, host name and option path are validated before Nix runs.
2. **Rules** (`src/rules/`, `src/model.rs`). A rule is plain data: id, title, severity, an option path, an optional `applies_if` option, a rationale, a fix snippet and a check function. The check function only looks at the JSON value it is given and never runs Nix. The rules are grouped in `ssh.rs`, `firewall.rs`, `accounts.rs`, `kernel.rs` and `audit.rs`, and `all_rules()` in `src/rules/mod.rs` returns them in report order.
3. **Runner** (`src/runner.rs`). `audit` asks the loader for the options the rules need, each at most once. It loads the `applies_if` options first, and loads the option of a rule only if the rule applies. `run_rules` then turns the loaded values into one finding per rule without any I/O. A failed read affects only the rules that use that option and becomes an error outcome, never a pass. A check that panics also becomes an error outcome.
4. **Reporters** (`src/report/`). `terminal.rs`, `json.rs` and `markdown.rs` each turn a report into a string. Terminal output escapes control characters, and Markdown output escapes Markdown and HTML, because messages can contain text from the audited flake.
5. **CLI** (`src/cli.rs`, `src/main.rs`). Parses the flags, lists the hosts, checks that `--host` exists, runs the audit, prints the report and chooses the exit code.

## Development

The three gates:

```sh
nix develop -c cargo fmt --check
nix develop -c cargo clippy --all-targets -- -D warnings
nix develop -c cargo test
```

`tests/fixtures/` holds synthetic hosts as JSON files. Each file lists option values, as `nix eval --json` would print them, and the expected outcome of each rule. `tests/rule_fixtures.rs` runs them through the real runner. `tests/snapshots/` holds hand-written expected reports (`terminal.txt`, `report.json`, `report.md`) that the reporter tests compare against.

## Threat model

TODO(opus): written by the reviewer.

## Limitations

TODO(opus): written by the reviewer.

## Future work

- A separate low-severity rule for root login with SSH keys (`PermitRootLogin = "prohibit-password"`).
- Per-interface firewall ports, port ranges and UDP ports.
- sudo-rs equivalents of the sudo rules.
- Evaluating all options in a single `nix eval` while keeping per-option error isolation.
- Auditing all hosts in one run.
- SARIF output for GitHub code scanning.
- Coloured terminal output.
- Rule selection and documented suppressions.
- More rules, for example AppArmor, kernel module blacklists and services listening on all interfaces.

## License

MIT. See [LICENSE](LICENSE).
