# Secrets avec agenix. secrets.nix (agenix) :
#   "opnsense-api-key.age".publicKeys = [ hostKey adminKey ];   # contenu : apikey.txt d'OPNsense (key=… secret=…)
#   "opnsense-mcp-token.age".publicKeys = [ hostKey adminKey ]; # contenu : openssl rand -hex 32
{ config, ... }:
{
  age.secrets = {
    # root 0400 (défaut d'agenix) : systemd le lit en root (LoadCredential), le service ne voit que sa copie privée.
    opnsense-api-key.file = ./secrets/opnsense-api-key.age;
    # Le client MCP (compte « alice ») doit aussi connaître le jeton ; LoadCredential le lit toujours en root.
    opnsense-mcp-token = {
      file = ./secrets/opnsense-mcp-token.age;
      owner = "alice";
      mode = "0400";
    };
  };

  services.opnsense-mcp = {
    enable = true;
    url = "https://firewall.example.internal";
    apiKeyFile = config.age.secrets.opnsense-api-key.path;
    http.tokenFile = config.age.secrets.opnsense-mcp-token.path;
    certSha256 = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
    allowWrites = false;
    # Filtrage de sortie : OPNsense seulement.
    # allowedAddresses = [ "192.0.2.1/32" ];
  };

  # agenix ne redémarre pas les services : le faire quand un secret chiffré change.
  systemd.services.opnsense-mcp.restartTriggers = [
    config.age.secrets.opnsense-api-key.file
    config.age.secrets.opnsense-mcp-token.file
  ];
}
