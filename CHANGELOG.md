# Journal des modifications

Toutes les évolutions notables de ce projet sont consignées ici. Format inspiré de
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions selon [SemVer](https://semver.org/lang/fr/).

## [0.3.1](https://github.com/FiveElements/opnsense-mcp/compare/v0.3.0...v0.3.1) (2026-12-20)


### Features

* **app:** sûreté transactionnelle des écritures (dérive, rollback, écritures indéterminées) ([7076c75](https://github.com/FiveElements/opnsense-mcp/commit/7076c758f3292808d67c4b5c5ca41e093fc7c42b))
* **domain:** couverture DNS et DHCP (Unbound, dnsmasq, Kea v4/v6) ([89ae116](https://github.com/FiveElements/opnsense-mcp/commit/89ae11681a2db40cca3ffc1b2f9747080473c9b5))
* **domain:** couverture VPN et plugins (WireGuard, OpenVPN, IPsec, HAProxy, nginx, Caddy, ACME, FRR…) ([2043514](https://github.com/FiveElements/opnsense-mcp/commit/204351460f6791609eea64cf7d5bd2dd7c5075ba))
* **domain:** domaine système (interfaces, routes, trust, firmware, sauvegardes…) et kinds « settings » ([debb8b4](https://github.com/FiveElements/opnsense-mcp/commit/debb8b4a3c09bce5f9f4d628b2b159b9be628125))
* **domain:** registre de kinds généré depuis OPNsense 26.7.11, api_search et action ([fdd8f28](https://github.com/FiveElements/opnsense-mcp/commit/fdd8f280da9738b84d93f82cc9b0b3797ecdb4ef))
* **firewall:** couverture du domaine pare-feu et NAT, contrôle anti-lockout avant apply ([17a8f0e](https://github.com/FiveElements/opnsense-mcp/commit/17a8f0ee2203edef50cab1f542e6ee1f9effed7b))
* **mcp:** MCP 2026-07-28 — confirmations MRTR signées et extension Tasks ([ba07459](https://github.com/FiveElements/opnsense-mcp/commit/ba074591e1983d82bcbdf13966f0fae683dc3beb))
* **mcp:** progression, journal MCP et abonnements aux resources ([8a35a3c](https://github.com/FiveElements/opnsense-mcp/commit/8a35a3cc08853673beb91785d0f8e77eda388406))
* serveur MCP OPNsense en Rust (rmcp 3.16) ([49377e9](https://github.com/FiveElements/opnsense-mcp/commit/49377e94b11a3f1bb59ed1307eac2770233f7407))


### Bug Fixes

* **app:** sûreté des écritures (P0/P1 de l'audit homelab) ([f58c1c8](https://github.com/FiveElements/opnsense-mcp/commit/f58c1c8addc2778875ea08179643a0b7d8018eff))
* arrêt propre, transport HTTP, journaux, client OPNsense et sauvegardes (audit final) ([c115fb2](https://github.com/FiveElements/opnsense-mcp/commit/c115fb2cb21fb8472cfacc2687c3c3a14773eafb))
* **changeset:** corrections des audits sur service, changeset, confirmations et anti-verrouillage ([c35994d](https://github.com/FiveElements/opnsense-mcp/commit/c35994d5277837a80f799e0cbb1a40c4e907ec32))
* corrections des tests réels en lecture seule (26.7.11) ([5c2ccf1](https://github.com/FiveElements/opnsense-mcp/commit/5c2ccf17da100149ee2e4b1306a2f6c19eb91c22))
* **domaine:** exécution de commandes, secrets, bascules et niveaux de risque du registre ([b15e02d](https://github.com/FiveElements/opnsense-mcp/commit/b15e02d3bff2ad0ea05133d16e0689df35300ca6))
* masquage des webhooks et URL à jeton, alertes IDS bornées, vue réduite du firmware ([d71eda8](https://github.com/FiveElements/opnsense-mcp/commit/d71eda874fcb9cb693203dea5b1a4a5b76fa042b))
* **search:** charger les recherches par pages serveur de 50 lignes ([deed3d0](https://github.com/FiveElements/opnsense-mcp/commit/deed3d043ef7618e680b28ff92c267e106e2fefd))
* **securite:** durcir TLS, transport HTTP et arguments des outils MCP ([4fd6f48](https://github.com/FiveElements/opnsense-mcp/commit/4fd6f48069cece676bff3e5c367ec7e510597914))
* **securite:** renforcer le masquage des secrets et la liste de refus d'api_get ([0e447bb](https://github.com/FiveElements/opnsense-mcp/commit/0e447bb0f3338f1e81fe661eb4a65522bb78585d))


### Performance Improvements

* **search:** retirer les libellés « %champ » dupliqués hors full ([b8196b3](https://github.com/FiveElements/opnsense-mcp/commit/b8196b3a8f2559bcfe633ea406878586891c2362))

## [0.3.0](https://github.com/FiveElements/opnsense-mcp/releases/tag/v0.3.0) (2026-12-20)

Première version publiée avec un journal : cette section résume tout ce qui a été fait depuis le premier commit.

### Fonctionnalités

- **Serveur MCP OPNsense en Rust** (rmcp 3.16) : outils génériques par type d'objet (`kind`), resources d'état
  (WireGuard, baux Kea, services) et prompts de workflow ; transports stdio et Streamable HTTP (boucle locale et
  jeton porteur) ; lecture seule par défaut (`OPNSENSE_ALLOW_WRITES`).
- **Registre de kinds généré** depuis le source d'OPNsense 26.7.11 (`examples/gen_models.rs`,
  `data/opnsense_models.json`) : contrôleurs CRUD du cœur et des plugins, toggles (cible, inversé, bascule seule),
  applies, secrets, séparateurs, kinds « settings » (réglages globaux sans uuid) ; alias courts et suggestion des
  trois kinds les plus proches ; `list_kinds` filtrable.
- **Catalogue de 2 471 endpoints** (`find_endpoints`), `api_get` (lectures GET sur liste blanche, paramètres de
  requête contrôlés), `api_search` (recherches et journaux paginés par 50) et `action` (actions hors CRUD classées
  none / confirm / critical / forbidden, corps contrôlé avant toute question).
- **Domaines couverts** : pare-feu et NAT (filtre, d_nat, source NAT, 1:1, NPT, alias, groupes, catégories),
  DNS et DHCP (Unbound, dnsmasq, Kea v4/v6), système (interfaces, routes et passerelles, trust, cron, syslog, Monit,
  IDS, shaper, portail captif, firmware, sauvegardes), VPN et plugins (WireGuard, OpenVPN, IPsec, HAProxy, nginx,
  Caddy, ACME, FRR, ZeroTier…).
- **Génération de clés par l'API** (`"<generate>"` : clé privée WireGuard, PSK, clé statique OpenVPN), toujours
  confirmée, jamais renvoyée ; plugin absent signalé avec le paquet à installer.
- **Sûreté transactionnelle des écritures** : sauvegarde locale avant écriture et sauvegarde de référence protégée
  de la rotation ; contrôle de dérive (empreinte SHA-256 des collections touchées) avant apply ; rollback objet par
  objet (état d'avant notre première écriture, sans écraser un tiers) et relance du service si l'apply échoue ;
  `rollback_pending` ; réponses perdues vérifiées par relecture, jamais de nouvel essai d'un POST ; diff
  `config.xml` masqué ; révisions récentes d'autres comptes signalées.
- **Contrôle anti-lockout** avant tout rechargement de pf (pare-feu, NAT, alias, groupes, et applies d'autres
  modules qui rechargent pf : dnsmasq, portail captif, IPsec, affectations d'interfaces, routes, Tor, WireGuard) :
  simulation de pf (ordre réel, `quick`, refus par défaut, clients observés dans les états), refus certain ou
  confirmation renforcée, puis sondes de l'API sur une connexion neuve.
- **MCP 2026-07-28** et compatibilité 2025-06-18 / 2025-11-25 : confirmations MRTR signées (HMAC, usage unique,
  TTL 120 s) et élicitation classique ; extension Tasks (SEP-2663) pour apply et service_control, tâches liées à
  leur session ; progression, journal MCP et abonnements aux resources.
- **Arrêt propre** (fin de stdin, Ctrl-C, SIGTERM) : attente des écritures et tâches en cours, au plus
  `OPNSENSE_SHUTDOWN_SECS`.
- **Configuration** : épinglage du certificat (`OPNSENSE_CERT_SHA256`), clé API dans un fichier
  (`OPNSENSE_API_KEY_FILE`), `OPNSENSE_POLL_SECS`, `OPNSENSE_SKIP_CONFIRMATION` annoncé partout (instructions,
  descriptions d'outils, `next_step`, champ `confirmation: "disabled"`).

### Corrections et durcissements

- **Exécution de commandes** (P0) : champs qui font exécuter une commande par le pare-feu (Monit `custom`/`exec`,
  commandes NRPE, `userparameter` Zabbix, Lua HAProxy, SSH distant ACME, `path` relayd) refusés avant toute question,
  aussi dans le corps d'`action` ; champs à risque (cron, configd ACME, hôtes SFTP/SSH, `customOptions` HAProxy)
  confirmés en critique avec la valeur montrée en entier.
- **Applies qui rechargent pf** (P0) : traités comme le pare-feu (anti-lockout, risque critique, sondes, écritures
  pare-feu en attente listées et chargées : `loaded_targets`) au lieu d'une confirmation simple trompeuse.
- **Groupes de pare-feu** (P0) : `ifname` toujours renvoyé (sinon OPNsense vidait les règles qui citent le groupe),
  écritures confirmées ; `name` des catégories et `network` des routes préservés de même ; `servers` des pairs
  WireGuard réinjecté.
- **Confirmations** : valeurs `champ : «avant» → «après»` masquées, liste exacte des écritures chargées et empreinte
  salée de leur contenu (liée à l'accord MRTR), objet et rattachés revérifiés après l'accord
  (`concurrent_modification`), annulation respectée même après un accord, texte neutralisé (contrôles, caractères
  invisibles et bidirectionnels retirés, troncature annoncée) ; création confirmée dans les modules critiques ;
  activation d'une règle confirmée ; bascules seules (HAProxy, ACME) jamais inversées à l'aveugle.
- **Rollback** : plus d'objet fantôme (création puis suppression), valeurs d'origine restaurées (mise à jour puis
  suppression), objet d'un tiers jamais adopté ni supprimé, état `service_maybe_stopped` ; cascades multiples
  (IPsec : locals, remotes, children) ; lot transactionnel non exposé retiré.
- **Verrou d'écriture borné** (`busy` après 60 s), services protégés (`protected_service`), erreurs typées avec
  `code` et chemin.
- **Marqueurs `.keep` orphelins** : une seule gestion, signalés au démarrage puis à la première écriture ou au premier
  apply, levés seulement au-delà de 7 jours ; un marqueur sans sauvegarde est retiré.
- **Masquage des secrets** : heuristique par nom et par contenu (clés base64, PEM), secrets ACME (Namecheap, DNSExit,
  KAS, netcup) et cookie Tor, erreurs et validations OPNsense masquées, moins de faux positifs.
- **Actions** : tables internes `sshlockout`, `virusprot`, `bogons`, `__*` refusées pour `alias_util` (même en
  `dry_run`) ; suppressions irréversibles et actions de haute disponibilité critiques, `hasync stop` interdit ;
  plancher critique pour les règles de domaine des modules qui portent l'accès.
- **Transport et client** : TLS strict (CA fourni seul, pas de redirection), Origin et entropie du jeton contrôlés,
  Bearer insensible à la casse, écoute sur la boucle locale seulement, réponses plafonnées, erreurs tronquées sans
  corps brut, recherches par pages de 50 (réponses > 64 Ko corrompues par OPNsense 26.7.11).
- **Sauvegardes** : fichiers privés (ACL propriétaire seul sous Windows), rotation au mieux.
- **Fuite d'identifiants de webhook** (audit en lecture seule) : le `HandlePath` Caddy `/api/webhook/<id>` (secret
  partagé Home Assistant) sortait en clair. Masquage générique des URL partout où le Redactor agit (get, search,
  api_get, api_search, diffs, config.xml, erreurs, notifications) : `user:pass@`, paramètres `token=`, `key=`,
  `apikey=`, `secret=`, `password=`, `auth=`…, suite des chemins de webhook (Home Assistant, Discord, Slack, Teams,
  Telegram, ntfy) ; valeur partiellement masquée toujours signalée dans un diff, écriture contenant `<set>` refusée ;
  clé d'abonnement du firmware masquée.
- **Alertes IDS** (`ids.alert`, `api_search ids/service/query_alerts`) : recherche bornée (pages de 50 lignes, 20 pages
  au plus, 20 s par page puis `read_timeout`) ; l'API relit `eve.json` à chaque page et n'a pas de filtre de date.
- **`core/firmware/info`** (> 64 Ko, corrompu par OPNsense) : vue réduite et paginée (produit, opération en cours,
  dépôt, plugins configurés par `limit`/`offset`) sans appeler l'endpoint ; réglages webgui/SSH et fichiers `caddy.d`
  documentés hors API.
- **Alias du pare-feu** : champs volatils `eval_nomatch`, `current_items`, `last_updated` retirés des recherches hors
  `full` (`search` et `api_search`).

### CI, documentation

- CI : fmt, clippy, tests sur 3 OS, couverture (85 % au total, 80 % sur le changeset), cargo-deny (OpenSSL et
  native-tls interdits) et audit RustSec hebdomadaire, données régénérées de façon reproductible, Dependabot avec
  délai de 7 jours, release-please et binaires attestés.
- Documentation : README par domaine, DESIGN (domaines, changeset, cycle de vie), SECURITY.md et modèle de menace,
  LICENSE.
