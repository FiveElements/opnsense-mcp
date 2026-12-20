{
  description = "opnsense-mcp : serveur MCP (Model Context Protocol) pour administrer OPNsense";

  # nixos-unstable et nixos-26.11 fournissent rustPackages_1_100 (le rustc par défaut y est encore 1.99).
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      packageFor = pkgs: self.packages.${pkgs.stdenv.hostPlatform.system}.default;
    in
    {
      # pkgs.opnsense-mcp dans un nixpkgs qui fournit rustPackages_1_100.
      overlays.default = final: _prev: {
        opnsense-mcp = final.callPackage ./nix/package.nix { };
      };

      packages = forAllSystems (pkgs: {
        opnsense-mcp = pkgs.callPackage ./nix/package.nix { };
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.opnsense-mcp;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = lib.getExe (packageFor pkgs);
          meta.description = "Serveur MCP pour OPNsense";
        };
      });

      # services.opnsense-mcp, avec le paquet de ce flake par défaut (nix/module.nix seul suppose pkgs.opnsense-mcp).
      nixosModules = {
        opnsense-mcp =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/module.nix ];
            services.opnsense-mcp.package = lib.mkDefault (packageFor pkgs);
          };
        default = self.nixosModules.opnsense-mcp;
      };

      devShells = forAllSystems (
        pkgs:
        let
          rust = pkgs.rustPackages_1_100;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ (packageFor pkgs) ];
            packages = [
              rust.cargo
              rust.rustc
              rust.clippy
              rust.rustfmt
              pkgs.rust-analyzer
              pkgs.cargo-deny
              pkgs.cargo-llvm-cov
              pkgs.nixfmt
            ];
            RUST_SRC_PATH = "${rust.rustPlatform.rustLibSrc}";
          };
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          pkg = packageFor pkgs;
          rust = pkgs.rustPackages_1_100;
        in
        {
          # Compilation release et cargo test (unitaires, wiremock en boucle locale, socket Unix, doctests).
          package = pkg;

          # cargo clippy --all-targets -D warnings, comme ci.yml. cargo appelé directement : l'enveloppe
          # cargo-auditable de buildRustPackage ne sert qu'à cargo build.
          clippy = pkg.overrideAttrs (old: {
            pname = "opnsense-mcp-clippy";
            nativeBuildInputs = old.nativeBuildInputs ++ [ rust.clippy ];
            dontCargoBuild = true;
            dontCargoInstall = true;
            buildPhase = ''
              runHook preBuild
              ${lib.getExe' rust.cargo "cargo"} clippy --all-targets --locked --offline -- -D warnings
              runHook postBuild
            '';
            doCheck = false;
            doInstallCheck = false;
            installPhase = "touch $out";
            dontFixup = true;
          });

          # rustfmt --check sur toutes les sources (rustfmt.toml du dépôt).
          fmt = pkgs.runCommand "opnsense-mcp-fmt" { nativeBuildInputs = [ rust.rustfmt ]; } ''
            cd ${pkg.src}
            rustfmt --check $(find src tests examples -name '*.rs')
            touch $out
          '';

          # Mise en forme Nix (nix fmt corrige).
          nixfmt = pkgs.runCommand "opnsense-mcp-nixfmt" { nativeBuildInputs = [ pkgs.nixfmt ]; } ''
            nixfmt --check ${./flake.nix} $(find ${./nix} ${./examples/nixos} -name '*.nix')
            touch $out
          '';
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # Test NixOS en VM (KVM) : TCP en boucle locale et socket Unix, jeton, durcissement, état en 0700.
          module = pkgs.testers.runNixOSTest (import ./nix/tests/module.nix { inherit self; });
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
