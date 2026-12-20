# Test NixOS (VM) du module : nix build .#checks.x86_64-linux.module -L
# Aucun OPNsense n'est requis : le serveur démarre sans appel réseau ; l'adresse est réservée à la documentation.
{ self }:
let
  token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  initialize = ''{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"vm-test","version":"0"}}}'';

  # Secrets de test seulement (dans le store) ; en production : agenix ou sops-nix.
  common =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];

      environment.etc."opnsense-mcp-test/apikey" = {
        text = "key=test-key\nsecret=test-secret\n";
        mode = "0400";
      };
      environment.etc."opnsense-mcp-test/token" = {
        text = token;
        mode = "0400";
      };
      environment.systemPackages = [ pkgs.curl ];

      services.opnsense-mcp = {
        enable = true;
        url = "https://192.0.2.1";
        apiKeyFile = "/etc/opnsense-mcp-test/apikey";
        http.tokenFile = "/etc/opnsense-mcp-test/token";
        certSha256 = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
      };
    };
in
{
  name = "opnsense-mcp-module";

  nodes = {
    # Transport HTTP en boucle locale (défaut).
    tcp = common;

    # Socket Unix réservé au groupe des clients : alice en est, bob non.
    uds = {
      imports = [ common ];
      services.opnsense-mcp.http.unixSocket.enable = true;
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "opnsense-mcp-clients" ];
      };
      users.users.bob.isNormalUser = true;
    };
  };

  testScript = ''
    import shlex

    initialize = shlex.quote('${initialize}')
    post = (
      "curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X POST "
      "-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' "
    )

    start_all()

    with subtest("TCP : boucle locale, jeton exigé"):
      tcp.wait_for_unit("opnsense-mcp.service")
      tcp.wait_for_open_port(8765, "127.0.0.1")
      tcp.succeed(f"test \"$({post} -d {initialize} http://127.0.0.1:8765/mcp)\" = 401")
      tcp.succeed(
        f"test \"$({post} -H 'Authorization: Bearer ${token}' -d {initialize} http://127.0.0.1:8765/mcp)\" = 200"
      )
      tcp.fail("ss -Htln | grep 8765 | grep -v -e '127.0.0.1:8765'")

    with subtest("TCP : compte non root, état en 0700, secrets hors environnement et ligne de commande"):
      # PID du processus principal du service : sans lui, les contrôles ci-dessous passeraient à vide (ps sans
      # processus, /proc//cmdline illisible).
      pid = tcp.succeed("systemctl show -P MainPID opnsense-mcp.service").strip()
      assert pid.isdigit() and pid != "0", f"processus opnsense-mcp introuvable (MainPID={pid!r})"
      tcp.succeed(f"test -r /proc/{pid}/cmdline && test -r /proc/{pid}/environ")
      tcp.succeed(f"test \"$(stat -c %u /proc/{pid})\" -ne 0")
      tcp.succeed("test \"$(stat -c %a /var/lib/private/opnsense-mcp)\" = 700")
      # Code de grep : 0 trouvé, 1 absent, 2 illisible. Seul « absent » passe ; execute() ne lève pas sur un code non
      # nul (succeed exécute sous set -e, grep -c | grep -qx 0 échoue sous pipefail).
      for path, patterns in ((f"/proc/{pid}/cmdline", "-e '${token}'"), (f"/proc/{pid}/environ", "-e '${token}' -e test-secret")):
        status, _ = tcp.execute(f"grep -a -q {patterns} {path}")
        assert status == 1, f"secret présent ou fichier illisible : {path} (grep = {status})"
      print(tcp.succeed("systemd-analyze security opnsense-mcp.service --no-pager | tail -n 1"))

    with subtest("Socket Unix : 0660, groupe des clients, aucun port TCP"):
      uds.wait_for_unit("opnsense-mcp.service")
      uds.succeed("test \"$(stat -c '%a %G' /run/opnsense-mcp/mcp.sock)\" = '660 opnsense-mcp-clients'")
      uds.fail("ss -Htln | grep -q ':8765'")
      sock = "--unix-socket /run/opnsense-mcp/mcp.sock http://localhost/mcp"
      uds.succeed(f"test \"$(runuser -u alice -- {post} -d {initialize} {sock})\" = 401")
      uds.succeed(
        f"test \"$(runuser -u alice -- {post} -H 'Authorization: Bearer ${token}' -d {initialize} {sock})\" = 200"
      )
      # bob n'est pas dans le groupe : connexion refusée par le système de fichiers, même avec le jeton.
      uds.fail(f"runuser -u bob -- {post} -H 'Authorization: Bearer ${token}' -d {initialize} {sock}")
  '';
}
