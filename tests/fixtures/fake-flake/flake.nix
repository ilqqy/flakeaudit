# Test fixture for tests/cli.rs. Not a real NixOS system: each `config` below
# is a plain attribute set standing in for an evaluated NixOS configuration,
# which is all `nix eval .#.nixosConfigurations.<host>.config.<path>` needs.
# That is why there are no inputs: no nixpkgs, no network, no flake.lock, and
# an evaluation takes milliseconds.
{
  outputs = { self }:
    let
      # A configuration where every flakeaudit rule passes, except BLOAT-005:
      # Docker is off, so it does not apply. The arguments are the few
      # settings the other hosts change.
      config =
        { permitRootLogin ? "no"
        , passwordAuthentication ? false
        , sshEnable ? true
        , trustedUsers ? [ "root" ]
        , tcpPorts ? [ 22 ]
        }: {
          services.openssh.enable = sshEnable;
          services.openssh.settings = {
            PermitRootLogin = permitRootLogin;
            PasswordAuthentication = passwordAuthentication;
            KbdInteractiveAuthentication = false;
            X11Forwarding = false;
          };
          services.fail2ban.enable = true;
          networking.firewall = {
            enable = true;
            allowedTCPPorts = tcpPorts;
            allowedTCPPortRanges = [ ];
            allowedUDPPorts = [ ];
            allowedUDPPortRanges = [ ];
            allowPing = false;
          };
          security.sudo = {
            enable = true;
            wheelNeedsPassword = true;
            execWheelOnly = true;
            extraRules = [ ];
          };
          users.mutableUsers = false;
          users.users = {
            root = { };
          };
          environment.variables = {
            EDITOR = "vim";
          };
          services.displayManager.autoLogin.enable = false;
          nix.settings = {
            trusted-users = trustedUsers;
            extra-trusted-users = [ ];
            sandbox = true;
            require-sigs = true;
          };
          boot.kernel.sysctl = {
            "kernel.kptr_restrict" = 2;
            "kernel.dmesg_restrict" = 1;
            "kernel.yama.ptrace_scope" = 1;
            "kernel.unprivileged_bpf_disabled" = 1;
            "net.ipv4.conf.all.rp_filter" = 1;
          };
          security.protectKernelImage = true;
          security.apparmor.enable = true;
          virtualisation.docker.enable = false;
          security.auditd.enable = true;
          nix.enable = true;
          nix.gc = { automatic = true; options = "--delete-older-than 30d"; };
          nix.optimise.automatic = true;
          programs.nh.clean.enable = false;
          boot.loader.systemd-boot = { enable = true; configurationLimit = 10; };
          environment.systemPackages = [
            { pname = "git"; version = "2.50.0"; }
            { name = "vim-9.1"; }
          ];
          documentation.enable = true;
          documentation.nixos.enable = false;
          services.xserver.enable = false;
          services.displayManager.enable = false;
        };

      # Four rules fail here: SSH-001 and SSH-002 (root login, passwords),
      # NIX-001 (@wheel is trusted) and FW-002 (Redis port open). KERNEL-003 fails to evaluate
      # and AUDIT-001 has no option at all, so those two are errors.
      weakBase = config {
        permitRootLogin = "yes";
        passwordAuthentication = true;
        trustedUsers = [ "root" "@wheel" ];
        tcpPorts = [ 22 6379 ];
      };
      weak = weakBase // {
        # Replace the whole `security` set: no auditd attribute.
        security = {
          sudo = weakBase.security.sudo;
          apparmor.enable = true;
          protectKernelImage = throw "synthetic evaluation failure";
        };
      };
      # Decoys for the attribute-path test. Without the `.` after `#`, Nix
      # looks up `packages.<system>.<path>` and `legacyPackages.<system>.<path>`
      # before `<path>`, so it would audit these insecure copies instead.
      decoy = {
        nixosConfigurations.hardened.config = config {
          permitRootLogin = "yes";
          passwordAuthentication = true;
        };
        nixosConfigurations.decoy.config = config { };
      };
      everySystem = {
        x86_64-linux = decoy;
        aarch64-linux = decoy;
      };
    in
    {
      packages = everySystem;
      legacyPackages = everySystem;

      nixosConfigurations = {
        hardened.config = config { };
        weak.config = weak;
        # sshd is off, so the SSH rules do not apply.
        nossh.config = config { sshEnable = false; };
        # A password that cannot be read must not look like "no password".
        unreadable.config = config { } // {
          users.mutableUsers = false;
          users.users.alice.password = throw "synthetic password failure";
        };
        # Nothing is defined at all.
        empty.config = { };
      };
    };
}
