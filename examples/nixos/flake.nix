# Exemple générique : configuration NixOS d'un hôte qui importe le flake opnsense-mcp.
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    opnsense-mcp = {
      url = "github:FiveElements/opnsense-mcp"; # ou une version : "github:FiveElements/opnsense-mcp/v0.4.0"
      inputs.nixpkgs.follows = "nixpkgs"; # rustPackages_1_100 est présent dans nixos-26.11
    };
    agenix = {
      url = "github:ryantm/agenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      opnsense-mcp,
      agenix,
      ...
    }:
    {
      nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          ./configuration.nix
          agenix.nixosModules.default
          opnsense-mcp.nixosModules.default
          # Facultatif : pkgs.opnsense-mcp (client stdio, outils) via l'overlay.
          { nixpkgs.overlays = [ opnsense-mcp.overlays.default ]; }
          ./opnsense-mcp-agenix.nix
        ];
      };
    };
}
