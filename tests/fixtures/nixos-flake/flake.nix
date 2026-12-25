# Test fixture for the ignored tests in tests/cli.rs: real, minimal NixOS
# systems. Evaluating them downloads nixpkgs. The revision is pinned in the
# URL, so no flake.lock is needed, and a renamed or removed option shows up as
# an "error" outcome in the audit.
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/fe13242281a67641c0102cdb1087f0ebe586c7df";

  outputs = { self, nixpkgs }:
    let
      host = modules: nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          {
            boot.loader.grub.enable = false;
            fileSystems."/" = { device = "/dev/sda1"; fsType = "ext4"; };
            system.stateVersion = "25.11";
            services.openssh.enable = true;
          }
        ] ++ modules;
      };
      # Sets insecure values explicitly, so a fix has to override them.
      weak = {
        services.openssh.settings.PermitRootLogin = "yes";
        services.openssh.settings.PasswordAuthentication = true;
        security.sudo.wheelNeedsPassword = false;
        nix.settings.trusted-users = [ "alice" ];
        boot.kernel.sysctl."kernel.yama.ptrace_scope" = 0;
        networking.firewall.allowedUDPPorts = [ 161 ];
      };
    in
    {
      nixosConfigurations = {
        stock = host [ ];
        weak = host [ weak ];
        # The test writes hardening.nix (`--format nix` for `weak`) first.
        hardened = host [ weak ./hardening.nix ];
      };
    };
}
