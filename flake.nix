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
