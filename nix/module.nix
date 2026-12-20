{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.opnsense-mcp;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    mkPackageOption
    optional
    optionalAttrs
    types
    ;

  boolStr = b: if b then "true" else "false";

  # Secret lu par systemd (LoadCredential) : chemin absolu hors du store Nix, lisible par tous. Une valeur Nix de type
  # chemin (./apikey.txt) serait copiée dans le store : refusée.
  secretPath = types.pathWith {
    inStore = false;
    absolute = true;
  };

  stateDir = "/var/lib/opnsense-mcp";
  runtimeDir = "/run/opnsense-mcp";
  socketPath = "${runtimeDir}/mcp.sock";
  useSocket = cfg.http.unixSocket.enable;

  bindAddress =
    if cfg.http.listenAddress == "::1" then
      "[::1]:${toString cfg.http.port}"
    else
      "${cfg.http.listenAddress}:${toString cfg.http.port}";

  # Modes TLS choisis : au plus un.
  tlsModes = lib.filter lib.id [
    cfg.insecure
    (cfg.caCertFile != null)
    (cfg.certSha256 != null)
  ];

  # Variables posées par le module ou secrètes : extraEnvironment ne peut pas les surcharger. Il passerait outre les
  # gardes (confirmations, TLS, écoute en boucle locale, origines) ou mettrait un secret dans l'environnement et le store.
  protectedVariables = [
    "OPNSENSE_URL"
    "OPNSENSE_API_KEY"
    "OPNSENSE_API_SECRET"
    "OPNSENSE_API_KEY_FILE"
    "OPNSENSE_CA_CERT"
    "OPNSENSE_CERT_SHA256"
    "OPNSENSE_INSECURE"
    "OPNSENSE_ALLOW_WRITES"
    "OPNSENSE_SKIP_CONFIRMATION"
    "OPNSENSE_REDACT_PUBKEYS"
    "OPNSENSE_BACKUP_DIR"
    "OPNSENSE_BACKUP_KEEP"
    "OPNSENSE_TIMEOUT_SECS"
    "OPNSENSE_SHUTDOWN_SECS"
    "OPNSENSE_POLL_SECS"
    "OPNSENSE_MCP_LOG"
    "MCP_TRANSPORT"
    "MCP_BIND"
    "MCP_HTTP_TOKEN"
    "MCP_HTTP_TOKEN_FILE"
    "MCP_HTTP_UNIX_SOCKET"
    "MCP_ALLOWED_ORIGINS"
    "CREDENTIALS_DIRECTORY"
  ];
  overriddenVariables = lib.filter (n: lib.elem n protectedVariables) (
    lib.attrNames cfg.extraEnvironment
  );

  # Groupe du processus : celui du socket (accès des clients), sinon celui du compte nommé, sinon dynamique.
  group =
    if useSocket then
      cfg.http.unixSocket.group
    else if cfg.user != null then
      cfg.user
    else
      null;
in
{
  options.services.opnsense-mcp = {
    enable = mkEnableOption "le serveur MCP opnsense-mcp (transport HTTP en boucle locale ou sur socket Unix)";

    package = mkPackageOption pkgs "opnsense-mcp" { };

    url = mkOption {
      type = types.strMatching "https?://.+";
      example = "https://firewall.example.internal";
      description = "URL de base d'OPNsense (OPNSENSE_URL). https obligatoire hors boucle locale.";
    };

    apiKeyFile = mkOption {
      type = secretPath;
      example = lib.literalExpression "config.age.secrets.opnsense-api-key.path";
      description = ''
        Fichier de clé API tel que téléchargé depuis OPNsense (lignes key=… et secret=…). Lu par systemd en root
        (LoadCredential, credential apikey) : il peut appartenir à root en 0400. Le service le trouve dans
        $CREDENTIALS_DIRECTORY, jamais dans son environnement.
      '';
    };

    caCertFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Certificat d'autorité PEM d'OPNsense (OPNSENSE_CA_CERT), chargé par LoadCredential (ca.pem). Public : le store convient.";
    };

    certSha256 = mkOption {
      type = types.nullOr (types.strMatching "([0-9A-Fa-f]{2}[: ]?){31}[0-9A-Fa-f]{2}");
      default = null;
      example = "AB:CD:EF:…";
      description = "Empreinte SHA-256 du certificat d'OPNsense (OPNSENSE_CERT_SHA256), alternative à caCertFile.";
    };

    insecure = mkOption {
      type = types.bool;
      default = false;
      description = "Désactive la vérification TLS (OPNSENSE_INSECURE). Déconseillé.";
    };

    allowWrites = mkOption {
      type = types.bool;
      default = false;
      description = "Autorise les écritures (OPNSENSE_ALLOW_WRITES). Lecture seule par défaut.";
    };

    skipConfirmation = mkOption {
      type = types.bool;
      default = false;
      description = "Supprime toutes les confirmations humaines (OPNSENSE_SKIP_CONFIRMATION). Décision de l'utilisateur, jamais de l'agent.";
    };

    redactPubkeys = mkOption {
      type = types.bool;
      default = false;
      description = "Masque aussi les clés publiques (OPNSENSE_REDACT_PUBKEYS).";
    };

    backupKeep = mkOption {
      type = types.ints.positive;
      default = 30;
      description = "Nombre de sauvegardes config.xml conservées (OPNSENSE_BACKUP_KEEP) dans ${stateDir}/backups.";
    };

    timeoutSecs = mkOption {
      type = types.ints.between 1 300;
      default = 30;
      description = "Délai des requêtes vers OPNsense (OPNSENSE_TIMEOUT_SECS).";
    };

    shutdownSecs = mkOption {
      type = types.ints.between 1 3600;
      default = 300;
      description = "Attente des opérations en cours à l'arrêt (OPNSENSE_SHUTDOWN_SECS) ; TimeoutStopSec en découle.";
    };

    pollSecs = mkOption {
      type = types.ints.between 10 86400;
      default = 30;
      description = "Intervalle des sondes d'abonnement (OPNSENSE_POLL_SECS), 10 s au moins.";
    };

    logLevel = mkOption {
      type = types.str;
      default = "info";
      example = "info,opnsense_mcp=debug";
      description = "Filtre des journaux (OPNSENSE_MCP_LOG, syntaxe EnvFilter). Les bibliothèques restent plafonnées à info.";
    };

    http = {
      listenAddress = mkOption {
        type = types.enum [
          "127.0.0.1"
          "::1"
        ];
        default = "127.0.0.1";
        description = "Adresse d'écoute TCP : boucle locale uniquement, par conception (le binaire refuse toute autre adresse).";
      };

      port = mkOption {
        type = types.port;
        default = 8765;
        description = "Port d'écoute TCP (MCP_BIND). Le pare-feu n'est jamais ouvert par ce module.";
      };

      tokenFile = mkOption {
        type = secretPath;
        example = lib.literalExpression "config.age.secrets.opnsense-mcp-token.path";
        description = ''
          Fichier contenant le jeton Bearer (32 caractères au moins, 10 distincts ; ex. openssl rand -hex 32). Lu par
          systemd (LoadCredential, credential http-token) : ni dans l'environnement ni dans la ligne de commande du
          service. Exigé aussi sur socket Unix.
        '';
      };

      allowedOrigins = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "http://localhost:6274" ];
        description = "Origines navigateur autorisées (MCP_ALLOWED_ORIGINS). Vide : toute requête avec Origin est refusée.";
      };

      unixSocket = {
        enable = mkEnableOption "l'écoute sur le socket Unix ${socketPath} (mode 0660, réservé au groupe http.unixSocket.group et à root, jeton toujours exigé) à la place du port TCP";

        group = mkOption {
          type = types.str;
          default = "opnsense-mcp-clients";
          description = ''
            Groupe propriétaire du socket, créé s'il n'existe pas. Y ajouter les comptes des clients MCP
            (`users.users.alice.extraGroups`). C'est aussi le groupe du processus : l'état (${stateDir}, 0700) lui
            reste inaccessible.
          '';
        };
      };
    };

    user = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = ''
        Compte système du service. null : DynamicUser (compte éphémère, état dans /var/lib/private). Un nom crée
        un utilisateur système fixe (utile pour sauvegarder ${stateDir} ou y accéder en root).
      '';
    };

    allowedAddresses = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "192.0.2.1/32" ];
      description = ''
        Si non vide, filtrage de sortie par systemd (IPAddressDeny=any) : seules la boucle locale et ces adresses
        (OPNsense, et le résolveur DNS si l'URL porte un nom et que nscd n'est pas utilisé) sont joignables.
      '';
    };

    extraEnvironment = mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = ''
        Variables d'environnement supplémentaires (non secrètes). Les variables posées par le module ou secrètes
        (OPNSENSE_SKIP_CONFIRMATION, OPNSENSE_INSECURE, MCP_BIND, OPNSENSE_API_SECRET, MCP_HTTP_TOKEN…) sont refusées :
        utiliser l'option correspondante (skipConfirmation, insecure, http.*, apiKeyFile, http.tokenFile…).
      '';
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.length tlsModes <= 1;
        message = "services.opnsense-mcp : insecure, caCertFile et certSha256 sont mutuellement exclusifs.";
      }
      {
        assertion = overriddenVariables == [ ];
        message = "services.opnsense-mcp.extraEnvironment ne peut pas définir ${lib.concatStringsSep ", " overriddenVariables} : utiliser les options du module (skipConfirmation, insecure, caCertFile, certSha256, http.*, apiKeyFile, http.tokenFile…), qui gardent les secrets hors de l'environnement et les gardes visibles.";
      }
    ];

    warnings =
      optional cfg.skipConfirmation "services.opnsense-mcp.skipConfirmation : toutes les confirmations humaines sont désactivées."
      ++ optional cfg.insecure "services.opnsense-mcp.insecure : TLS non vérifié, préférer caCertFile ou certSha256.";

    # optionalAttrs (et non mkIf) : le nom d'attribut n'est évalué que si le compte est nommé.
    users.users = optionalAttrs (cfg.user != null) {
      ${cfg.user} = {
        isSystemUser = true;
        group = cfg.user;
        home = stateDir;
      };
    };

    users.groups =
      optionalAttrs (cfg.user != null) { ${cfg.user} = { }; }
      // optionalAttrs useSocket { ${cfg.http.unixSocket.group} = { }; };

    systemd.services.opnsense-mcp = {
      description = "Serveur MCP OPNsense";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];

      # Secrets absents de l'environnement : le binaire lit apikey, http-token et ca.pem dans $CREDENTIALS_DIRECTORY.
      environment = {
        MCP_TRANSPORT = "http";
        OPNSENSE_URL = cfg.url;
        OPNSENSE_BACKUP_DIR = "${stateDir}/backups";
        OPNSENSE_BACKUP_KEEP = toString cfg.backupKeep;
        OPNSENSE_ALLOW_WRITES = boolStr cfg.allowWrites;
        OPNSENSE_SKIP_CONFIRMATION = boolStr cfg.skipConfirmation;
        OPNSENSE_REDACT_PUBKEYS = boolStr cfg.redactPubkeys;
        OPNSENSE_INSECURE = boolStr cfg.insecure;
        OPNSENSE_TIMEOUT_SECS = toString cfg.timeoutSecs;
        OPNSENSE_SHUTDOWN_SECS = toString cfg.shutdownSecs;
        OPNSENSE_POLL_SECS = toString cfg.pollSecs;
        OPNSENSE_MCP_LOG = cfg.logLevel;
      }
      // optionalAttrs useSocket { MCP_HTTP_UNIX_SOCKET = socketPath; }
      // optionalAttrs (!useSocket) { MCP_BIND = bindAddress; }
      // optionalAttrs (cfg.certSha256 != null) { OPNSENSE_CERT_SHA256 = cfg.certSha256; }
      // optionalAttrs (cfg.http.allowedOrigins != [ ]) {
        MCP_ALLOWED_ORIGINS = lib.concatStringsSep "," cfg.http.allowedOrigins;
      }
      // cfg.extraEnvironment;

      serviceConfig = {
        # READY=1 envoyé une fois le port ou le socket ouvert.
        Type = "notify";
        ExecStart = lib.getExe cfg.package;
        Restart = "on-failure";
        RestartSec = "5s";
        # Laisser au binaire le temps de terminer un apply ou un rollback (OPNSENSE_SHUTDOWN_SECS) avant SIGKILL.
        TimeoutStopSec = cfg.shutdownSecs + 15;

        # Secrets : lus par systemd (root) puis exposés en lecture seule au seul compte du service.
        LoadCredential = [
          "apikey:${cfg.apiKeyFile}"
          "http-token:${cfg.http.tokenFile}"
        ]
        ++ optional (cfg.caCertFile != null) "ca.pem:${cfg.caCertFile}";

        # Compte
        DynamicUser = cfg.user == null;
        User = mkIf (cfg.user != null) cfg.user;
        Group = mkIf (group != null) group;

        # État : sauvegardes config.xml en clair, réservées au service.
        StateDirectory = "opnsense-mcp";
        StateDirectoryMode = "0700";
        WorkingDirectory = stateDir;
        UMask = "0077";

        # Durcissement
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        PrivateUsers = true;
        PrivateIPC = true;
        PrivateMounts = true;
        DevicePolicy = "closed";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectProc = "invisible";
        ProcSubset = "pid";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX" # socket d'écoute, notification systemd, nscd / nss-systemd
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RemoveIPC = true;
        KeyringMode = "private";
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "~@resources"
        ];
        SystemCallErrorNumber = "EPERM";
        # Aucun port TCP ne peut être lié, sauf le sien en mode TCP (les connexions sortantes ne sont pas concernées).
        SocketBindDeny = "any";
      }
      // optionalAttrs (!useSocket) { SocketBindAllow = "tcp:${toString cfg.http.port}"; }
      // optionalAttrs useSocket {
        # Répertoire du socket : traversable par le groupe des clients seulement, supprimé à l'arrêt.
        RuntimeDirectory = "opnsense-mcp";
        RuntimeDirectoryMode = "0750";
      }
      // optionalAttrs (cfg.allowedAddresses != [ ]) {
        IPAddressDeny = "any";
        IPAddressAllow = [ "localhost" ] ++ cfg.allowedAddresses;
      };
    };
  };
}
