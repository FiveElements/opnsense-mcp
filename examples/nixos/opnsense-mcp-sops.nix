# Secrets avec sops-nix (module sops-nix.nixosModules.sops importé) et écoute sur socket Unix.
# secrets.yaml (chiffré) :
#   opnsense:
#     key: ...
#     secret: ...
#   opnsense-mcp-token: ...   # openssl rand -hex 32
{ config, ... }:
{
  sops = {
    defaultSopsFile = ./secrets.yaml;
    secrets = {
      "opnsense/key" = { };
      "opnsense/secret" = { };
      "opnsense-mcp-token" = {
        owner = "alice"; # le client MCP lit aussi le jeton
        restartUnits = [ "opnsense-mcp.service" ];
      };
    };
    # Reconstitue le format apikey.txt attendu par le service (root 0400 par défaut).
    templates."opnsense-apikey" = {
      content = ''
        key=${config.sops.placeholder."opnsense/key"}
        secret=${config.sops.placeholder."opnsense/secret"}
      '';
      restartUnits = [ "opnsense-mcp.service" ];
    };
  };

  services.opnsense-mcp = {
    enable = true;
    url = "https://firewall.example.internal";
    apiKeyFile = config.sops.templates."opnsense-apikey".path;
    http.tokenFile = config.sops.secrets."opnsense-mcp-token".path;
    caCertFile = ./opnsense-ca.pem;
    # /run/opnsense-mcp/mcp.sock en 0660 : seuls les membres du groupe opnsense-mcp-clients s'y connectent.
    http.unixSocket.enable = true;
  };

  users.users.alice.extraGroups = [ "opnsense-mcp-clients" ];
}
