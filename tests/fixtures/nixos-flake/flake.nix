# Test fixture for the ignored test in tests/cli.rs: a real, minimal NixOS
# system. Evaluating it downloads nixpkgs. The revision is pinned in the URL,
# so no flake.lock is needed, and a renamed or removed option shows up as an
# "error" outcome in the audit.
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/fe13242281a67641c0102cdb1087f0ebe586c7df";

  outputs = { self, nixpkgs }: {
    nixosConfigurations.stock = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        {
          boot.loader.grub.enable = false;
          fileSystems."/".device = "/dev/sda1";
          system.stateVersion = "25.11";
          services.openssh.enable = true;
        }
      ];
    };
  };
}
