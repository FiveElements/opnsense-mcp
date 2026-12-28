# Politique de sécurité

## Versions prises en charge

Seule la dernière version publiée reçoit des correctifs de sécurité.

## Signaler une vulnérabilité

Ne publiez pas de vulnérabilité dans une issue publique. Utilisez le signalement privé de GitHub :
onglet **Security**, puis **Report a vulnerability** sur https://github.com/FiveElements/opnsense-mcp/security/advisories/new.

Merci d'indiquer la version, la configuration (transport stdio ou HTTP, `OPNSENSE_ALLOW_WRITES`), les étapes de
reproduction et l'impact estimé. Une première réponse est visée sous 7 jours.

## Modèle de menace

Le serveur se place entre un agent (LLM) jugé **non fiable** — il peut être manipulé par un contenu qu'il lit
(injection de prompt) — et un pare-feu. Ses garanties (listes de refus, masquage des secrets, confirmations humaines,
anti-lockout) ne tiennent que si l'agent **ne peut pas les contourner par un autre chemin**. Elles reposent sur ces
hypothèses, à respecter au déploiement :

1. **L'agent n'a pas de shell sur l'hôte du serveur MCP**, ni d'accès en lecture à ses fichiers. Un agent qui exécute
   des commandes sous le même compte (Claude Code avec l'outil Bash, par exemple) peut lire la clé API et appeler
   OPNsense directement, relancer le serveur avec `OPNSENSE_SKIP_CONFIRMATION=1`, lire les sauvegardes ou, en HTTP,
   lire `MCP_HTTP_TOKEN` et répondre lui-même aux confirmations : la signature HMAC des confirmations MRTR prouve que
   la question vient du serveur, pas qu'un humain y a répondu. Dans ce cas, faire tourner le serveur sous un **compte
   système distinct**, dans un conteneur ou sur un autre hôte (transport HTTP, jeton hors de portée de l'agent), ou
   refuser à l'agent l'accès au shell et aux fichiers. Le module NixOS (`services.opnsense-mcp`, section NixOS du
   README) applique ce modèle : compte éphémère `DynamicUser`, clé API et jeton remis par `LoadCredential=` (absents de
   l'environnement et de la ligne de commande, lus via `MCP_HTTP_TOKEN_FILE`/`$CREDENTIALS_DIRECTORY`), état en 0700,
   et en option un socket Unix réservé à un groupe de comptes clients.
2. **La clé API reste hors de la configuration du client** (`.mcp.json`, souvent dans le dépôt de l'agent) :
   `OPNSENSE_API_KEY_FILE` (fichier `apikey.txt` téléchargé depuis OPNsense, `chmod 600`, refusé sous Unix s'il est
   lisible par d'autres comptes), ou variables d'environnement définies hors du projet (`"${OPNSENSE_API_SECRET}"` dans
   `.mcp.json`). Préférer un **utilisateur API OPNsense dédié** dont les privilèges excluent ce que le serveur n'a pas
   à faire (`System: Firmware`, `Diagnostics: Backup & Restore`, gestion des utilisateurs et des clés…).
3. **Les sauvegardes sont en clair** : chaque écriture enregistre un `config.xml` complet (clés privées WireGuard et
   IPsec, PSK, clés de certificats, hachages de mots de passe) dans `OPNSENSE_BACKUP_DIR`, réservé au propriétaire
   (0700/0600 sous Unix ; ACL limitée à l'utilisateur courant, sans héritage, sous Windows, l'écriture étant refusée
   si un autre compte y garde un droit). Seul le nom de fichier est
   renvoyé à l'agent. Placer ce répertoire sur un disque chiffré et hors de portée de l'agent.
4. **`OPNSENSE_SKIP_CONFIRMATION` est une décision de l'utilisateur** : elle supprime toutes les confirmations
   humaines. Le serveur l'annonce au démarrage (journal `warn`), dans ses instructions et dans chaque réponse
   d'opération (`confirmation: "disabled"`). Elle ne doit jamais être modifiable par l'agent.
5. **Une seule instance écrit** : les écritures non appliquées (changesets, pre-images de rollback) vivent en mémoire du
   processus. Plusieurs processus stdio sur le même pare-feu ne se voient pas ; préférer une instance HTTP partagée
   dès qu'il y a plusieurs clients.
6. **TLS** : `OPNSENSE_CA_CERT` (CA) ou `OPNSENSE_CERT_SHA256` (épinglage du certificat auto-signé d'OPNsense) ;
   `OPNSENSE_INSECURE` expose les identifiants Basic à un MITM sur le réseau.

Ni le serveur ni l'API OPNsense ne doivent être exposés sur Internet. Le transport HTTP n'écoute que sur 127.0.0.1 ou ::1.

## Périmètre

- Fuite de secrets OPNsense (clés API, PSK, clés privées, certificats, contenu de `config.xml`) dans les réponses
  MCP, les journaux ou les sauvegardes.
- Contournement d'une confirmation humaine (élicitation, MRTR, tâches) ou du mode lecture seule, dans le cadre du
  modèle de menace ci-dessus.
- Contournement des listes de refus d'`api_get`, d'`api_search` et d'`action`.
- Exposition du transport HTTP au-delà de la boucle locale ou, sur socket Unix, au-delà du propriétaire et du groupe
  du socket ; contournement du jeton Bearer et de la validation d'`Origin`.

Hors périmètre : un agent qui dispose déjà d'un shell ou d'un accès aux fichiers sous le compte du serveur (hypothèse 1).
