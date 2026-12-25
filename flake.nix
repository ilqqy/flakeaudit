{
  description = "Read-only security audit of the evaluated NixOS configurations in a flake";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          flakeaudit = pkgs.rustPlatform.buildRustPackage {
            pname = "flakeaudit";
            version = "0.1.0";
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            # Integration tests in tests/cli.rs invoke a live `nix` daemon,
            # which is unavailable inside the Nix build sandbox.
            cargoTestFlags = [
              "--lib"
              "--test"
              "rule_fixtures"
            ];
            meta = {
              description = "Read-only security audit of the evaluated NixOS configurations in a flake";
              homepage = "https://github.com/ilqqy/flakeaudit";
              license = pkgs.lib.licenses.mit;
              mainProgram = "flakeaudit";
            };
          };
        in
        {
          inherit flakeaudit;
          default = flakeaudit;
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = nixpkgs.lib.getExe self.packages.${system}.default;
          inherit (self.packages.${system}.default) meta;
        };
      });

      # Pure Nix flake check helper: evaluates the audited host's config inside
      # Nix (never writing secret values into /nix/store) and runs flakeaudit
      # hermetically inside `nix flake check`.
      lib = {
        mkAuditCheck =
          {
            pkgs,
            host,
            nixosConfiguration,
            profile ? "server",
            failOn ? "low",
            ignore ? [ ],
            # Your ./flake.lock, for BLOAT-001. Without it that rule is skipped.
            flakeLock ? null,
          }:
          let
            cfg = nixosConfiguration.config;
            readPath =
              proj: parts:
              let
                step =
                  cur: rem:
                  if rem == [ ] then
                    {
                      ok = true;
                      val = proj cur;
                    }
                  else if builtins.isAttrs cur && builtins.hasAttr (builtins.head rem) cur then
                    step (builtins.getAttr (builtins.head rem) cur) (builtins.tail rem)
                  else
                    {
                      ok = false;
                      missing = true;
                    };
                res = builtins.tryEval (
                  let
                    r = step cfg parts;
                  in
                  # `seq` forces the value inside `tryEval`; Nix is lazy.
                  if r.ok then builtins.seq (builtins.toJSON r.val) r else r
                );
              in
              if res.success then
                res.value
              else
                {
                  ok = false;
                  missing = false;
                };
            id = x: x;
            projUsers =
              v:
              if builtins.isAttrs v then
                builtins.mapAttrs (
                  _: u:
                  if builtins.isAttrs u then
                    {
                      hasPassword = (u.password or null) != null;
                      hasInitialPassword = (u.initialPassword or null) != null;
                      # The option that takes effect, strongest first. `enable` is
                      # read last: it can depend on unrelated options.
                      hasEmptyPassword =
                        let
                          set = builtins.filter (p: p != null) [
                            (u.hashedPasswordFile or null)
                            (u.password or null)
                            (u.hashedPassword or null)
                            (u.initialPassword or null)
                            (u.initialHashedPassword or null)
                          ];
                        in
                        set != [ ] && builtins.head set == "" && (u.enable or true);
                    }
                  else
                    u
                ) v
              else
                v;
            projEnv =
              v:
              if builtins.isAttrs v then
                builtins.mapAttrs (_: val: val != null && val != "" && val != [ ]) v
              else
                v;
            # `or null`: `tryEval` cannot catch a missing attribute.
            projGc = v: {
              automatic = v.automatic or null;
              options = v.options or null;
            };
            projPackages =
              v:
              if builtins.isList v then
                builtins.map (
                  p:
                  let
                    n = builtins.parseDrvName (p.name or "");
                  in
                  {
                    pname = p.pname or n.name;
                    version = p.version or n.version;
                  }
                ) v
              else
                v;
            snapshot = {
              "flake.lock" = {
                ok = true;
                val = if flakeLock == null then null else builtins.fromJSON (builtins.readFile flakeLock);
              };
              "services.openssh.enable" = readPath id [
                "services"
                "openssh"
                "enable"
              ];
              "services.openssh.settings.PermitRootLogin" = readPath id [
                "services"
                "openssh"
                "settings"
                "PermitRootLogin"
              ];
              "services.openssh.settings.PasswordAuthentication" = readPath id [
                "services"
                "openssh"
                "settings"
                "PasswordAuthentication"
              ];
              "services.openssh.settings.KbdInteractiveAuthentication" = readPath id [
                "services"
                "openssh"
                "settings"
                "KbdInteractiveAuthentication"
              ];
              "services.openssh.settings.X11Forwarding" = readPath id [
                "services"
                "openssh"
                "settings"
                "X11Forwarding"
              ];
              "services.fail2ban.enable" = readPath id [
                "services"
                "fail2ban"
                "enable"
              ];
              "networking.firewall.enable" = readPath id [
                "networking"
                "firewall"
                "enable"
              ];
              "networking.firewall.allowedTCPPorts" = readPath id [
                "networking"
                "firewall"
                "allowedTCPPorts"
              ];
              "networking.firewall.allowPing" = readPath id [
                "networking"
                "firewall"
                "allowPing"
              ];
              "networking.firewall.allowedTCPPortRanges" = readPath id [
                "networking"
                "firewall"
                "allowedTCPPortRanges"
              ];
              "networking.firewall.allowedUDPPorts" = readPath id [
                "networking"
                "firewall"
                "allowedUDPPorts"
              ];
              "networking.firewall.allowedUDPPortRanges" = readPath id [
                "networking"
                "firewall"
                "allowedUDPPortRanges"
              ];
              "security.sudo.enable" = readPath id [
                "security"
                "sudo"
                "enable"
              ];
              "security.sudo.wheelNeedsPassword" = readPath id [
                "security"
                "sudo"
                "wheelNeedsPassword"
              ];
              "security.sudo.execWheelOnly" = readPath id [
                "security"
                "sudo"
                "execWheelOnly"
              ];
              "security.sudo.extraRules" = readPath id [
                "security"
                "sudo"
                "extraRules"
              ];
              "users.mutableUsers" = readPath id [
                "users"
                "mutableUsers"
              ];
              "users.users" = readPath projUsers [
                "users"
                "users"
              ];
              "environment.variables" = readPath projEnv [
                "environment"
                "variables"
              ];
              "services.displayManager.autoLogin.enable" = readPath id [
                "services"
                "displayManager"
                "autoLogin"
                "enable"
              ];
              "nix.settings.trusted-users" = readPath id [
                "nix"
                "settings"
                "trusted-users"
              ];
              "nix.settings" = readPath id [
                "nix"
                "settings"
              ];
              "boot.kernel.sysctl" = readPath id [
                "boot"
                "kernel"
                "sysctl"
              ];
              "security.protectKernelImage" = readPath id [
                "security"
                "protectKernelImage"
              ];
              "security.apparmor.enable" = readPath id [
                "security"
                "apparmor"
                "enable"
              ];
              "virtualisation.docker.enable" = readPath id [
                "virtualisation"
                "docker"
                "enable"
              ];
              "security.auditd.enable" = readPath id [
                "security"
                "auditd"
                "enable"
              ];
              "nix.enable" = readPath id [
                "nix"
                "enable"
              ];
              "nix.gc" = readPath projGc [
                "nix"
                "gc"
              ];
              "programs.nh.clean.enable" = readPath id [
                "programs"
                "nh"
                "clean"
                "enable"
              ];
              "nix.optimise.automatic" = readPath id [
                "nix"
                "optimise"
                "automatic"
              ];
              "boot.loader.systemd-boot.enable" = readPath id [
                "boot"
                "loader"
                "systemd-boot"
                "enable"
              ];
              "boot.loader.systemd-boot.configurationLimit" = readPath id [
                "boot"
                "loader"
                "systemd-boot"
                "configurationLimit"
              ];
              "virtualisation.docker.autoPrune.enable" = readPath id [
                "virtualisation"
                "docker"
                "autoPrune"
                "enable"
              ];
              "environment.systemPackages" = readPath projPackages [
                "environment"
                "systemPackages"
              ];
              "documentation.enable" = readPath id [
                "documentation"
                "enable"
              ];
              "documentation.nixos.enable" = readPath id [
                "documentation"
                "nixos"
                "enable"
              ];
              "services.xserver.enable" = readPath id [
                "services"
                "xserver"
                "enable"
              ];
              "services.displayManager.enable" = readPath id [
                "services"
                "displayManager"
                "enable"
              ];
            };
            snapshotFile = pkgs.writeText "flakeaudit-${host}.json" (builtins.toJSON snapshot);
            auditBin = nixpkgs.lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.default;
            ignoreArgs = nixpkgs.lib.concatMapStringsSep " " (
              r: "--ignore ${nixpkgs.lib.escapeShellArg r}"
            ) ignore;
          in
          pkgs.runCommand "flakeaudit-${host}" { } ''
            mkdir -p "$out"
            ${auditBin} \
              --eval-json ${snapshotFile} \
              --host ${nixpkgs.lib.escapeShellArg host} \
              --profile ${nixpkgs.lib.escapeShellArg profile} \
              --fail-on ${nixpkgs.lib.escapeShellArg failOn} \
              ${ignoreArgs} \
              | tee "$out/report.txt"
          '';
      };

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.rustc
              pkgs.clippy
              pkgs.rustfmt
            ];
          };
        }
      );
    };
}
