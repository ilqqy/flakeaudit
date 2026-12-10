# flakeaudit: a security audit for NixOS flake configurations
flakeaudit is a read-only CLI that checks the evaluated NixOS configurations in a flake for security misconfigurations. It is unrelated to the `nix-audit` crate, which audits flake efficiency, not security.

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
FAIL   medium    SSH-003     SSH does not offer keyboard-interactive login
       KbdInteractiveAuthentication is true
       fix: services.openssh.settings.KbdInteractiveAuthentication = false;
...
PASS   medium    AUDIT-001   The audit daemon is enabled

16 rules: 2 failed, 0 could not be checked, 14 passed, 0 not applicable
```

Failures come first, most severe first. Then come rules that could not be checked (`ERROR`), passes (`PASS`), and rules that do not apply (`N/A`).

## Install and build

flakeaudit needs Nix with flakes. It enables `nix-command flakes` on each `nix eval` call, so you do not have to change `nix.conf`.

Run directly without cloning:

```sh
nix run github:ilqqy/flakeaudit
```

Or install into your Nix profile:

```sh
nix profile install github:ilqqy/flakeaudit
```

Or build from a local checkout:

```sh
nix build
# or with Cargo inside the dev shell:
nix develop -c cargo build --release
```

The Cargo binary is `target/release/flakeaudit`.

## Usage

```text
flakeaudit [--flake <FLAKE>] [--host <HOST> | --all-hosts] [--format <FORMAT>] [--fail-on <SEVERITY>] [--profile <PROFILE>] [--ignore <RULE_ID,...>] [--tui]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--flake` | `.` | Flake to audit: a path such as `.` or `/etc/nixos`, or a flake reference such as `github:owner/repo`. |
| `--host` | none | Host to audit, a name under `nixosConfigurations`. Without it, launches the interactive TUI in a terminal (or lists hosts when piped/non-interactive). |
| `--all-hosts` | `false` | Audit every host under `nixosConfigurations` in one run and exit with the worst status. |
| `--format` | `terminal` | Report format: `terminal`, `json`, `markdown`, `nix` (hardening module), or `sarif` (SARIF 2.1.0 for GitHub Code Scanning). |
| `--fail-on` | `low` | Lowest severity that makes the exit code nonzero: `low`, `medium`, `high` or `critical`. |
| `--profile` | `server` | Built-in rule profile: `server` (all 29 rules) or `desktop` (skips server-oriented checks `FW-003`, `USERS-001`, `KERNEL-003`, `SEC-001`, `AUDIT-001`). |
| `--ignore` | none | Comma-separated or repeatable rule IDs to skip (e.g. `--ignore FW-003,NIX-001`). |
| `--tui` | `false` | Launch the interactive terminal UI (also starts automatically when run in a terminal without `--host`). |

### Nix flake check integration (`lib.mkAuditCheck`)

Add `flakeaudit` directly to `checks.<system>` so `nix flake check` audits your host hermetically inside the Nix sandbox:

```nix
{
  inputs.flakeaudit.url = "github:ilqqy/flakeaudit";

  outputs = { self, nixpkgs, flakeaudit, ... }: {
    checks.x86_64-linux.security-audit = flakeaudit.lib.mkAuditCheck {
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
      host = "my-host";
      nixosConfiguration = self.nixosConfigurations.my-host;
      profile = "desktop"; # or "server"
      failOn = "high";
      ignore = [ "NIX-001" ];
    };
  };
}
```

### Configuration file (`.flakeaudit.toml`)

Drop a `.flakeaudit.toml` in your flake directory (or current directory) to set defaults for both CLI and TUI runs:

```toml
profile = "desktop"
fail_on = "high"
ignore = ["NIX-001", "CONT-001"]
```

CLI flags always override `.flakeaudit.toml`, and `--ignore` merges with the file's `ignore` list.

### Interactive TUI

Run `flakeaudit` (or `nix run github:ilqqy/flakeaudit`) in a terminal to open the interactive interface:

- Type, paste, or drag-and-drop a flake directory, `flake.nix` file, or flake reference (including `flake#host`).
- Local flakes (`.`, `/etc/nixos`, `~/nixos`, etc.) are auto-detected for one-click / `Alt+1..9` selection.
- Batched `nix eval` evaluates all options in 1–2 rounds with per-option `tryEval` isolation.
- Inspect the severity-weighted Security Score (`A+`..`F`), audit all hosts at once (`a`), filter by outcome (`1`–`5` / `Tab`), live-search rules and options (`/`), copy the NixOS fix snippet straight to your clipboard (`y`), switch `server` / `desktop` profiles (`p`), toggle `--fail-on` (`s`), re-run (`r`), switch hosts (`h`) or flakes (`f`), and export Markdown, JSON, `hardening.nix`, or SARIF reports (`e`).

The report goes to standard output. Progress and the host list go to standard error, so they do not mix with a JSON report.

Examples:

```sh
# Launch the interactive TUI (or run directly from GitHub).
flakeaudit
nix run github:ilqqy/flakeaudit

# Audit one host in CLI mode.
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

There are 29 rules, listed in the order reports use. A rule with "only if ... is true" is reported as not applicable when that option is `false`.

| ID | Severity | Checks | Option |
| --- | --- | --- | --- |
| SSH-001 | critical | Root cannot log in over SSH with a password (fails on `PermitRootLogin = "yes"`). | `services.openssh.settings.PermitRootLogin`, only if `services.openssh.enable` is true |
| SSH-002 | high | SSH does not accept passwords. | `services.openssh.settings.PasswordAuthentication`, only if `services.openssh.enable` is true |
| SSH-003 | medium | SSH does not offer keyboard-interactive login. | `services.openssh.settings.KbdInteractiveAuthentication`, only if `services.openssh.enable` is true |
| SSH-004 | low | SSH does not forward X11. | `services.openssh.settings.X11Forwarding`, only if `services.openssh.enable` is true |
| SSH-005 | low | Repeated failed logins are blocked (fail2ban). | `services.fail2ban.enable`, only if `services.openssh.enable` is true |
| FW-001 | high | The firewall is enabled. | `networking.firewall.enable` |
| FW-002 | high | No risky TCP service ports are open on all interfaces. | `networking.firewall.allowedTCPPorts`, only if `networking.firewall.enable` is true |
| FW-003 | low | The host does not answer ping. | `networking.firewall.allowPing`, only if `networking.firewall.enable` is true |
| FW-004 | high | No open TCP port range covers a risky service port. | `networking.firewall.allowedTCPPortRanges`, only if `networking.firewall.enable` is true |
| FW-005 | high | No risky UDP service ports are open on all interfaces. | `networking.firewall.allowedUDPPorts`, only if `networking.firewall.enable` is true |
| SUDO-001 | high | sudo asks wheel members for a password. | `security.sudo.wheelNeedsPassword`, only if `security.sudo.enable` is true |
| SUDO-002 | low | Only wheel members can run the sudo program. | `security.sudo.execWheelOnly`, only if `security.sudo.enable` is true |
| SUDO-003 | high | sudo `extraRules` do not grant `NOPASSWD` to non-root users/groups. | `security.sudo.extraRules`, only if `security.sudo.enable` is true |
| USERS-001 | low | User accounts are managed only by the configuration. | `users.mutableUsers` |
| USERS-002 | critical | No plaintext user passwords (`password` / `initialPassword`) are stored in `/nix/store`. | `users.users` (boolean projection) |
| SECRET-001 | high | No secret-like values (`*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `*_API_KEY`) are exposed in `environment.variables`. | `environment.variables` (key-only projection) |
| AUTH-001 | high | Graphical automatic login is disabled. | `services.displayManager.autoLogin.enable` |
| NIX-001 | high | Only root is trusted by the Nix daemon. | `nix.settings.trusted-users` |
| NIX-002 | high | No extra untrusted users are added via `extra-trusted-users`. | `nix.settings` |
| NIX-003 | high | Nix build sandbox and store signature checks are enabled. | `nix.settings` |
| KERNEL-001 | medium | Kernel addresses are hidden from unprivileged users (`kernel.kptr_restrict` is 1 or 2). | `boot.kernel.sysctl` |
| KERNEL-002 | low | The kernel log is readable only by root (`kernel.dmesg_restrict`). | `boot.kernel.sysctl` |
| KERNEL-003 | low | The running kernel cannot be replaced without a reboot. | `security.protectKernelImage` |
| KERNEL-004 | medium | Unprivileged `ptrace` is restricted (`kernel.yama.ptrace_scope` >= 1). | `boot.kernel.sysctl` |
| KERNEL-005 | medium | Unprivileged eBPF is disabled (`kernel.unprivileged_bpf_disabled` is 1 or 2). | `boot.kernel.sysctl` |
| KERNEL-006 | low | IPv4 reverse-path filtering (`net.ipv4.conf.all.rp_filter`) is enabled. | `boot.kernel.sysctl` |
| SEC-001 | medium | AppArmor mandatory access control is enabled. | `security.apparmor.enable` |
| CONT-001 | medium | Rootful Docker daemon is not enabled. | `virtualisation.docker.enable` |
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

`tests/cli.rs` runs the real binary and real `nix eval` against `tests/fixtures/fake-flake`, a flake without inputs whose hosts are plain attribute sets, so it needs no network. One ignored test evaluates a real NixOS system from pinned nixpkgs; it needs network access and catches options that were renamed or removed:

```sh
nix develop -c cargo test --test cli -- --ignored
```

## Threat model

**What flakeaudit is for.** It catches insecure settings in a NixOS configuration before the configuration is deployed, for example in CI on every pull request. It answers one question: what will these 16 settings be on this host, according to the flake?

**What it trusts.** Auditing a flake means evaluating it, and evaluating a flake runs its Nix code with your Nix privileges. flakeaudit does not pass `--impure`, so the evaluation is pure (no environment variables, no files outside the flake and its inputs). Evaluation can still fetch the flake's inputs from the network, and import-from-derivation can build derivations in the Nix sandbox and add them to the Nix store. Do not audit a flake you would not run `nix eval` on yourself; flakeaudit is not a sandbox for untrusted code.

**What "read-only" means here.** flakeaudit never changes the audited flake (it passes `--no-write-lock-file`), never changes the system configuration and never connects to a host. The Nix store may still grow from fetched inputs and evaluation-time builds, as with any `nix eval`.

**What it defends against.**

- Argument injection into the `nix` command: the command is an argument list (no shell), inputs are validated (no leading `-`, no `#`, no whitespace or control characters, host names limited to letters, digits, `-` and `_`), and `--` ends the options.
- Settings smuggled in by the flake: every call passes `--option accept-flake-config false`, so the flake's `nixConfig` (for example an extra binary cache) is never applied, whatever `nix.conf` says.
- Attribute-path confusion: the absolute attribute path (`#.nixosConfigurations...`) stops a flake from making `packages.<system>.nixosConfigurations.<host>` shadow the real host.
- Injection through the report: messages can contain text from the flake (option values, Nix error messages). The terminal report and error messages on standard error escape control characters, the Markdown report escapes Markdown and HTML characters, and JSON escaping is lossless.
- False reassurance: a setting that cannot be read is an error, never a pass, and exit code 3 makes CI fail when that happens. One broken rule cannot stop the others.

**What it does not defend against.** Someone who can change the flake can also change the CI workflow that runs flakeaudit, so in CI flakeaudit only adds a check, not a trust boundary. It audits `nixosConfigurations.<host>`; if you deploy from another output (for example a deployment tool's own host list), the results may not describe what is deployed.

## Limitations

- **Coverage.** A clean report means these 16 checks passed, not that the host is secure. Package vulnerabilities, secrets, service-specific settings and the running system are out of scope.
- **One option per rule.** Each rule reads one option, but NixOS often has other options that produce the same setting, and the rule does not see them. Confirmed examples where a rule passes although the effective setting is insecure:
  - NIX-001: `nix.settings.extra-trusted-users`, or `trusted-users` written into `nix.extraOptions` (appended to `nix.conf`, so it wins).
  - SUDO-001: a `NOPASSWD` rule in `security.sudo.extraRules` or `security.sudo.extraConfig`.
  - FW-002: an open port range in `allowedTCPPortRanges`, or a port opened per interface.
  - KERNEL-003: `boot.kernel.sysctl."kernel.kexec_load_disabled"` forced back to false; `protectKernelImage` only sets it with `mkDefault`.
  - AUDIT-001: `security.audit.enable` forced to false while auditd is on.
- **nixpkgs version.** Option names, types and defaults were verified against nixpkgs `fe13242` (nixos-unstable, 2026-10-15). On other versions an option may be named differently; that shows up as an error, not as a pass.
- **SSH.** The SSH rules read `services.openssh.settings` only; `services.openssh.extraConfig` is not parsed. NixOS appends it after the generated settings and sshd uses the first value it reads, so a setting with a value wins. But a setting left `null` can be set by `extraConfig`, and a `Match` block in `extraConfig` can turn passwords back on for some users or addresses; in both cases the SSH rules can pass although sshd accepts what they check against. `PermitRootLogin = "prohibit-password"` (the NixOS default) passes: root can still log in with a key.
- **Firewall.** FW-002 reads only `networking.firewall.allowedTCPPorts`. Ports opened per interface, port ranges, UDP ports and hand-written iptables or nftables rules are not checked. Most NixOS services with an `openFirewall` option add their ports to `allowedTCPPorts`, so those are covered; a few open UDP ports or port ranges instead, and those are not.
- **sudo.** The sudo rules do not apply when `security.sudo.enable` is false. sudo-rs and doas have their own options, which are not checked.
- **Kernel log.** When `kernel.dmesg_restrict` is not set, KERNEL-002 passes because kernels built by nixpkgs restrict the log by default. A custom kernel may not.
- **Error detection.** Nix has no machine-readable error codes for evaluation, so the loader tells "option missing" from other failures by matching Nix's English error text. If a future Nix changes that text, a missing option is reported as an evaluation failure. Either way it is an error, never a pass. The message shown is the last `error:` line Nix printed; code in the flake can choose that text (for example with `throw`), so treat it as a hint, not as proof of the cause.
- **Speed.** Each option is a separate `nix eval` process that evaluates the host again. A full audit takes seconds to minutes, depending on the configuration and on Nix's evaluation cache. There is no timeout: an evaluation that never ends hangs the audit, so run it under a job timeout in CI (the included workflow uses 30 minutes).
- **Host names.** Hosts whose names contain characters other than letters, digits, `-` and `_` (for example a `.`) are rejected.
- **Report escaping.** In Markdown, URLs and mentions such as `@user` in a message are not escaped; posted as a GitHub comment, they may become links or notify people.
- **Panics.** A panicking check becomes an error outcome. This relies on unwinding; a build with `panic = "abort"` would stop the whole run.

## Future work

- A separate low-severity rule for root login with SSH keys (`PermitRootLogin = "prohibit-password"`).
- Per-interface firewall ports, port ranges and UDP ports.
- sudo-rs equivalents of the sudo rules.
- Evaluating all options in a single `nix eval` while keeping per-option error isolation.
- Auditing all hosts in one run.
- SARIF output for GitHub code scanning.
- Coloured terminal output.
- Rule selection and documented suppressions.
- Checking the options that can override a rule's option (`services.openssh.extraConfig`, `nix.extraOptions`, `nix.settings.extra-trusted-users`, `security.sudo.extraRules` and `extraConfig`, port ranges, the effective sysctls), as listed under Limitations.
- A timeout for each `nix eval`.
- More rules, for example AppArmor, kernel module blacklists and services listening on all interfaces.

## License

MIT. See [LICENSE](LICENSE).
