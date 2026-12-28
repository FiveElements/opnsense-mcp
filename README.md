# opnsense-mcp

[![CI](https://github.com/FiveElements/opnsense-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/FiveElements/opnsense-mcp/actions/workflows/ci.yml)
[![Release](https://github.com/FiveElements/opnsense-mcp/actions/workflows/release.yml/badge.svg)](https://github.com/FiveElements/opnsense-mcp/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/FiveElements/opnsense-mcp?sort=semver)](https://github.com/FiveElements/opnsense-mcp/releases/latest)
[![Dependabot](https://img.shields.io/badge/dependabot-cooldown%207%20j-025E8C?logo=dependabot)](https://github.com/FiveElements/opnsense-mcp/blob/main/.github/dependabot.yml)
[![Rust](https://img.shields.io/badge/rust-1.100-orange?logo=rust)](rust-toolchain.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Serveur [MCP](https://modelcontextprotocol.io) en Rust (SDK officiel `rmcp` 3.16) pour administrer **OPNsense** en sécurité depuis un agent (Claude Code…).

- **Un seul binaire** (environ 9,5 Mo : 9,4 Mio en release Windows x86_64), aucune dépendance d'exécution ; **~7 Mo** de working set par instance.
- **17 outils génériques** paramétrés par `kind` plutôt qu'un outil par module × méthode : **220 types** (208 générés depuis le code d'OPNsense 26.7.11, cœur et plugins, plus kinds manuels et réglages globaux), plus des lectures et des actions génériques classées par risque.
- **Sécurité par défaut** : lecture seule, secrets masqués côté serveur (y compris dans les URL : identifiants `user:pass@`, paramètres `token=`, `key=`, `apikey=`, `secret=`, `password=`, `auth=`, identifiants de webhook comme le `HandlePath` Caddy `/api/webhook/<id>`, et dans les en-têtes HTTP : `Bearer …`, `Basic …`, valeur d'un `Authorization` ou `X-Api-Key` Caddy ou HAProxy), sauvegarde locale avant toute écriture, dry-run/diff, confirmation humaine (élicitation, ou MRTR en 2026-07-28) des actions destructives, rechargement du pare-feu confirmé et précédé d'une sauvegarde.
- **Écritures transactionnelles** : contrôle de dérive (empreinte SHA-256 des collections touchées) avant chaque apply, rollback objet par objet (état d'avant notre première écriture, sans écraser un changement d'un tiers) puis relance du service si l'apply échoue, réponses perdues vérifiées par relecture (jamais de nouvel essai d'un POST), sauvegarde de référence protégée de la rotation, diff de configuration masqué : voir [Sûreté des écritures](#sûreté-des-écritures).
- **MCP 2026-07-28** (dernière révision) et compatibilité 2025-06-18 / 2025-11-25 (les révisions antérieures, sans élicitation, ne sont pas proposées) : voir [Protocole MCP](#protocole-mcp).
- **Modèle de menace** : l'agent ne doit avoir ni shell ni accès aux fichiers sur l'hôte du serveur, la clé API reste hors de `.mcp.json` et les sauvegardes sont en clair : voir [Modèle de menace](#modèle-de-menace) et [SECURITY.md](SECURITY.md).

## Installation

**1. Binaire de la release (recommandé).** Télécharger `opnsense-mcp-<target>[.exe]` et son `.sha256` depuis
[les releases](https://github.com/FiveElements/opnsense-mcp/releases), puis vérifier l'empreinte et la provenance :

```sh
sha256sum -c opnsense-mcp-x86_64-unknown-linux-gnu.sha256
gh attestation verify opnsense-mcp-x86_64-unknown-linux-gnu --repo FiveElements/opnsense-mcp \
  --signer-workflow FiveElements/opnsense-mcp/.github/workflows/release.yml
```

**2. cargo-binstall.** `cargo binstall opnsense-mcp --git https://github.com/FiveElements/opnsense-mcp` récupère le même
binaire sans compiler (`[package.metadata.binstall]`). binstall ne vérifie pas l'attestation : la vérifier à part
(`gh attestation verify` ci-dessus).

**3. Compilation.** `cargo install --git https://github.com/FiveElements/opnsense-mcp --tag vX.Y.Z --locked`.
`cargo install --git` n'applique pas `rust-toolchain.toml` : il faut Rust ≥ 1.100 déjà installé. `aws-lc-rs` (TLS)
compile du C : un compilateur C est nécessaire (cmake et clang seulement sur les cibles peu courantes).

**NixOS** : le binaire `gnu` tourne avec `programs.nix-ld.enable = true` ; sinon utiliser le flake du dépôt (section
« NixOS »).

## Outils

| Outil | Rôle | Annotations |
|---|---|---|
| `list_kinds` | Types gérés : sans argument, modules et alias ; `module` et/ou `query` (mots) pour les fiches (opérations, toggle, apply, risque, `confirmation` : besoin réel par opération) ; aussi en resource `opnsense://kinds` | lecture |
| `search` | `search_*` paginé, lignes avec `uuid` ; hors `full`, sans colonnes de tri, compteurs ni champs volatils (`eval_match`, `eval_nomatch`, `current_items`, `last_updated` des alias) ; listes choisies dans l'ordre enregistré par OPNsense | lecture |
| `get` | Objet par uuid (selects aplatis, `raw` possible) ; sans uuid pour un kind « settings » (réglages globaux en champs pointés) | lecture |
| `create` | Création (`dry_run`) ; **confirmation utilisateur** (valeurs masquées montrées, champs d'exécution montrés en entier) pour les types `critical_writes`, les modules critiques (pare-feu, NAT, interfaces, routes, VPN) et ceux dont l'apply recharge pf ; conteneurs en nom pointé (`destination.port`, `option_data.routers`) ; `"<generate>"` : clé générée par OPNsense après confirmation, jamais renvoyée | écriture |
| `update` | Patch partiel + **diff** (`dry_run`) ; kind « settings » : sans uuid, **confirmation utilisateur** (`champ : «avant» → «après»`) ; confirmé aussi pour les types `critical_writes`, et comme `toggle` quand `enabled`/`disabled` change ; `"<generate>"` comme `create` (nouvelle clé à chaque appel) | destructif, non idempotent |
| `delete` | Suppression après **confirmation utilisateur** (objets rattachés lus avant la question et revérifiés après l'accord) | destructif, idempotent |
| `toggle` | Activer / désactiver (confirmation pour une désactivation, une bascule ou un module critique) ; pour une **bascule seule** (HAProxy, client ACME, FRR… : OPNsense ignore l'état demandé), l'état courant est lu d'abord : rien n'est envoyé s'il est déjà celui demandé, refus s'il est illisible, jamais d'inversion à l'aveugle | écriture |
| `apply` | `reconfigure` du service (applique **tout** ce qui est en attente dans le module) ; **confirmation utilisateur** pour tout type qui a quelque chose à appliquer, **renforcée** (`apply_risk: critical`) pour pare-feu et NAT, interfaces, routes et passerelles, VPN ; tout apply qui recharge pf (pare-feu, NAT, alias, groupes, dnsmasq, portail captif, IPsec, affectations et réglages d'interfaces, routes, Tor, WireGuard, Tayga) : contrôle **anti-lockout** → confirmation listant **toutes** les écritures chargées (règles et NAT en attente compris, `loaded_targets` ; refus au-delà de 60 000 caractères, avec les issues possibles) → contrôle anti-lockout rejoué → sauvegarde → apply → sondes de l'API sur une connexion neuve. Refus `refused_stale` si la configuration a changé hors MCP (`accept_drift`), rollback des écritures si OPNsense refuse ; `rollback_pending=true` : défaire les écritures en attente au lieu d'appliquer | destructif, non idempotent |
| `batch` | Lot de 1 à 50 écritures (`create`, `update`, `delete`, `toggle`) d'une même cible d'apply (ou pare-feu + module qui le recharge, ex. alias + règles) : **une seule confirmation** quand une opération l'exige, qui liste chaque opération (valeurs avant → après en entier, secrets masqués) et l'**empreinte** du contenu exact ; mêmes contrôles que les outils unitaires (champs d'exécution, règles automatiques, cascades lues avant la question, bascule à l'aveugle refusée ; ni kind « settings » ni `"<generate>"`) ; chaque objet relu avant son écriture ; sauvegarde avant la première ; échec d'une opération → **rollback des écritures du lot** (`batch_failed`, écritures antérieures conservées) ; `dry_run` ; actif après un seul `apply` (confirmé à part, anti-lockout) | destructif, non idempotent |
| `service_status` / `service_control` | Services (`stop` et `restart` confirmés par l'utilisateur) | lecture / destructif |
| `wireguard_status`, `system_status` | État sans secrets | lecture |
| `find_endpoints` / `api_get` | Catalogue des 2480 endpoints (26.7.11 ; mots-clés, outil utilisable par endpoint : `usable_with`) et lecture GET générique sûre (dont journal et états du pare-feu, ressources système, statistiques Unbound). Paramètres de requête dans `query`, jamais de `?` dans `path` : liste blanche (`limit` 1 à 500 et `offset` partout ; `current`, `rowCount` ≤ 50 et `searchPhrase` sur les `search*`/`query*`, 50 lignes par défaut ; `digest` sur `diagnostics/firewall/log`), valeurs validées ; journaux limités à **50 lignes par défaut** (`limit`) | lecture |
| `api_search` | Recherche POST générique en lecture : `search*`/`query*` du catalogue (états pf, règles de tous les modules, y compris celles que le catalogue marque GET seulement comme `firewall/filter/search_rule`, avec repli GET si OPNsense refuse le POST) et journaux `diagnostics/log/<module>/<scope>` ; pages serveur de 50 lignes, `filters` scalaires, secrets masqués | lecture |
| `action` | Action hors CRUD classée par risque : `none` (exécutée), `confirm` (confirmation), `critical` (confirmation renforcée), `forbidden` (arrêt, réglages d'usine, effacement de journaux, sauvegardes…) ; sauvegarde avant toute action confirmée ; corps exact (masqué) montré dans la question ; paramètres contrôlés par le domaine avant toute question (ex. `kill_states` ciblé) ; `dry_run` donne le niveau ; renvoie vers les outils de kind pour le CRUD et l'apply | destructif, non idempotent |

**Kinds** : un par collection de chaque contrôleur CRUD (`ApiMutableModelControllerBase`) d'OPNsense 26.7.11 et des plugins, id `module.controller.noun` (`firewall.d_nat.rule`, `unbound.settings.forward`, `haproxy.settings.backend`, `routes.routes.route`…), générés dans `data/opnsense_models.json` puis ajustés à la main (`src/domain/overrides.rs`). Les ids historiques restent acceptés comme alias : `kea.subnet`, `kea.reservation`, `kea.lease`, `unbound.host_override`, `unbound.host_alias`, `wireguard.client`, `wireguard.server`, `firewall.alias`, `firewall.rule`, `core.service` (et `firewall.d_nat`, `unbound.forward`, `dnsmasq.host`, `kea.option`, `routes.static`, `routing.gateway`…). Alias courts pour les types courants : `caddy.reverse_proxy`, `acme.certificate` (et `acme.account`, `acme.validation`, `acme.action`), `routes.gateway`, `routes.route`, `openvpn.instance`, `ipsec.connection`, `haproxy.backend`, `nginx.location`, `frr.bgp.neighbor`… Un kind inconnu est refusé avec les **trois kinds les plus proches**. Le module `auth` (comptes, groupes, privilèges, clés d'API) n'a pas de kind : lecture masquée par `api_get`/`api_search`, écritures interdites (voir [Comptes et clés d'API](#comptes-et-clés-dapi-lecture-seule)).

**Resources** : `opnsense://kinds`, `opnsense://status/system`, `opnsense://status/services`, `opnsense://status/wireguard`, `opnsense://kea/leases` (500 baux au plus, `truncated: true` au-delà), et les `skill://<nom>/SKILL.md` des skills.

**Skills** (extension SEP-2640 `io.modelcontextprotocol/skills` : `skills/list`, `skills/get`, fichiers par `resources/read`) : guides d'une page, chargés à la demande, génériques (aucune IP ni convention de réseau) — `firewall-change` (ordre des écritures, lot puis un seul apply, anti-lockout, `rollback_pending`, vérification), `port-forward` (redirection, règle de filtrage associée, alias de source, suppression propre), `dns-dhcp-host` (override Unbound puis réservation Kea hors pool, pas de double A, apply des deux, caches), `wireguard-peer` (PSK `"<generate>"`, allowed IPs, apply, contrôle par `wireguard_status`). Sources dans `skills/`, embarquées dans le binaire. Une seule ligne des instructions du serveur les cite ; aucune description d'outil n'est allongée. Repli pour les clients sans l'extension : les mêmes fichiers en resources, et chaque skill en prompt du même nom (argument `request` facultatif).

Les arguments des outils refusent les champs inconnus et déclarent leurs bornes (`page` ≥ 1, `rows` 1–500, `limit` 1–500, `uuid` au format 8-4-4-4-12 pour les écritures) ; un argument invalide revient en erreur d'outil (`isError`) que l'agent peut corriger.

**Prompts** : les quatre skills (`firewall-change`, `port-forward`, `dns-dhcp-host`, `wireguard-peer`, aucun argument obligatoire), `add-device` (alias complété entrée par entrée par `firewall/alias_util/add`), `rotate-psk` (PSK `"<generate>"` : aucun secret dans la conversation, l'utilisateur récupère la clé dans l'interface d'OPNsense), `block-host` (hôte ajouté à un alias de blocage), `reserve-ip` (Kea ou dnsmasq), `block-domain` (domaine ajouté par `unbound/settings/update_blocklist`, sans réécrire la liste). Doublons retirés en 0.3.1 au profit des skills : `open-port` (→ `port-forward`), `publish-service` et `dns-override` (→ `dns-dhcp-host`) ; le prompt `wireguard-peer` sert désormais le skill du même nom. Aucun prompt ne réécrit une liste entière.

## Domaines

Chaque domaine (pare-feu et NAT, DNS et DHCP, système, VPN et plugins) est décrit dans un fichier `src/domain/overrides/<domaine>.rs` vérifié contre le source d'OPNsense 26.7.11 : surcharges des kinds générés, kinds écrits à la main, kinds « settings », règles de l'outil `action` et contrôle des paramètres d'actions. Un domaine s'enregistre par une ligne dans `overrides::DOMAINS` et **ne peut pas assouplir** les règles centrales (risque d'apply, confirmations, endpoints exclus) sauf exception explicite et justifiée : voir [docs/DESIGN.md](docs/DESIGN.md#domaines-domainoverrides). Toutes les écritures des domaines passent par le changeset (voir [Sûreté des écritures](#sûreté-des-écritures)).

### Pare-feu et NAT

- Groupes et catégories : `ifname` d'un groupe et `name` d'une catégorie sont renvoyés à chaque update (absents, OPNsense viderait les interfaces des règles du groupe ou renommerait la catégorie à vide) ; les écritures de groupe sont confirmées.
- Kinds : `firewall.filter.rule` (alias `firewall.rule`), `firewall.d_nat.rule` (`firewall.port_forward`, `firewall.d_nat`), `firewall.source_nat.rule` (`firewall.outbound_nat`), `firewall.one_to_one.rule`, `firewall.npt.rule`, `firewall.alias.item` (`firewall.alias`, contenu une entrée par ligne), `firewall.group.item`, `firewall.category.item`. Créations et modifications de NAT confirmées par l'utilisateur.
- Règles automatiques (anti-lockout, NAT réflexif, NAT sortant automatique…) : visibles avec `scope`, en lecture seule.
- Redirection de port : champs imbriqués en noms pointés (`destination.port`, `source.network`…), envoyés imbriqués à OPNsense ; toggle inversé géré par le serveur. Le NAT sortant n'est appliqué qu'en mode hybride ou avancé (`firewall/source_nat/set`, action critique).
- Contrôle **anti-lockout** avant tout rechargement pf (`apply` d'un kind pare-feu/NAT, `reconfigure` des alias et groupes, et des modules dont l'apply recharge pf : dnsmasq, portail captif, IPsec, affectations et réglages d'interfaces, routes, Tor, WireGuard, Tayga ; actions et `service_control` start/restart de WireGuard, Tayga et OpenVPN) : à partir de l'hôte (résolu) et du port de `OPNSENSE_URL`, le serveur relit interfaces, groupes, états pf des connexions d'administration (interface d'arrivée réelle, adresses des clients), règles de filtrage (automatiques comprises), redirections et NAT 1:1, et **simule pf** : ordre réel (flottantes, groupes, interface), `quick`, refus par défaut. L'évaluation se limite à l'interface par laquelle le MCP joint l'API quand elle est déterminable (adresse source locale, sans proxy), et compare l'état avant et après les écritures en attente. Un refus **certain** introduit par ces écritures — y compris la suppression ou la désactivation de la règle `pass` qui laisse entrer l'administration — fait refuser l'apply (`lockout_refused`, rien n'est appliqué) ; un blocage déjà présent ailleurs est seulement signalé, sauf si une révision d'un autre compte depuis le dernier rechargement de pf fait par le MCP (ou des dernières 24 h) a pu l'enregistrer sans l'appliquer, ou si l'historique d'OPNsense est trop court pour l'exclure : refus prudent (`accept_drift=true` après vérification) ; un refus **possible** (alias, source non résolue, critère non simulé comme une planification ou un marquage…) est cité dans une confirmation renforcée ; le contrôle est rejoué après l'accord et refuse si le verdict s'est aggravé ; un contrôle incomplet est signalé. Pas de retour arrière automatique en 26.x (`savepoint` n'existe plus). Une écriture pare-feu laissée en attente peut être chargée à tout moment par OPNsense lui-même, sans ce contrôle (renouvellement DHCP/PPPoE du WAN, alarme de passerelle, cron des règles planifiées, fin d'une signature ACME, qui tourne en arrière-plan) : l'appliquer sans tarder ou la défaire.
- Actions : `firewall/alias_util/add|delete` (une adresse IP/CIDR dans un alias, confirmé ; tables internes `sshlockout`, `virusprot`, `bogons`, `bogonsv6`, `__*` **refusées**, même en `dry_run` ; **critique** pour un alias cité par les règles du trafic d'administration ; action inverse proposée dans `undo`), `flush` (critique) ; `diagnostics/firewall/kill_states` exige un filtre ciblé (IP ou réseau ≥ /16, /48 en IPv6, ou id de règle) et une confirmation, `flush_states` est critique ; `move_rule_before`, `toggle_rule_log` envoyés en POST.
- Diagnostics en lecture : `api_get` (`diagnostics/firewall/log`, 50 lignes par défaut, `query: {"limit": 200}` pour plus, `digest` pour la suite ; `pf_states`, `pf_statistics/*`), `api_search` (`diagnostics/firewall/query_states`, `firewall/filter/search_rule`).
- Limite d'OPNsense 26.7 : une réponse de plus d'environ 64 Ko arrive corrompue (transfert chunked). Le serveur pagine ses lectures par 50 et renvoie alors l'erreur « réponse > 64 Ko corrompue par OPNsense, paginer ou utiliser api_search » ; un échec de lecture n'est jamais marqué `indeterminate` (drapeau réservé aux écritures).

### DNS et DHCP

Unbound, dnsmasq et Kea (v4 et v6), vérifiés contre le source 26.7.11 (`src/domain/overrides/dns_dhcp.rs`). Les écritures ne prennent effet qu'après `apply`, toujours confirmé par l'utilisateur.

| Kind (alias) | Enveloppe | Toggle | Apply | Confirmation des écritures | Pièges |
|---|---|---|---|---|---|
| `unbound.settings.host_override` (`unbound.host_override`) | `host` | oui | `unbound/service/reconfigure` | delete | A/AAAA : `server` ; MX : `mx`+`mxprio` ; `aliases` en lecture seule (refusé à l'écriture : passer par `unbound.host_alias`) ; la suppression emporte les alias (nombre cité dans la confirmation) |
| `unbound.settings.host_alias` | `alias` | oui | idem | delete | `host` = uuid de l'override |
| `unbound.settings.forward`, `unbound.settings.dot` (DoT) | `dot` | oui | idem | **create/update/toggle** | `domain` vide = toute la résolution ; DoT : `verify` = nom du certificat |
| `unbound.settings.acl` | `acl` | oui | idem | **create/update/toggle** | `networks` à virgules ; `deny`/`refuse` sur le LAN coupe le DNS |
| `unbound.settings.dnsbl` | `blocklist` | oui | **`unbound/service/dnsbl`** (retéléchargement des listes) | delete | `blocklists`/`allowlists`/`wildcards`/`source_nets` à virgules ; `description` obligatoire |
| `dnsmasq.settings.host`, `domain`, `option`, `tag`, `boot` | `host`, `domainoverride`, `option`, `tag`, `boot` | non | `dnsmasq/service/reconfigure` | delete | SafeDelete (refus si référencé) ; `option` : le `type` est toujours renvoyé (le contrôleur vide `set_tag` ou `tag` selon lui) |
| `dnsmasq.settings.range` | `range` | non | idem | **create/update** | plage sur la bonne interface |
| `kea.dhcpv4.subnet` (`kea.subnet`), `kea.dhcpv6.subnet` (`kea.subnet6`) | `subnet4`, `subnet6` | non | `kea/service/reconfigure` (arrêt/redémarrage) | **create/update** | `pools` : **une plage par ligne** (liste JSON jointe par `\n`) ; `option_data.routers`, `option_data.domain_name_servers`… en nom pointé ; `ddns_domain_key_secret` masqué |
| `kea.dhcpv4.reservation` (`kea.reservation`), `kea.dhcpv6.reservation` (`kea.reservation6`) | `reservation` | non | idem | delete | `subnet` = uuid ; `hw_address` **ou** `client_id`/`duid` |
| `kea.dhcpv4.option`, `kea.dhcpv6.option` (`kea.option6`) | `option` | non | idem | delete | `code`, `encoding`, `data`, `description` obligatoires |
| `kea.dhcpv4.peer` (`kea.peer`), `kea.dhcpv6.peer` (`kea.peer6`), `kea.dhcpv6.pd_pool` (`kea.pd_pool`) | `peer`, `pd_pool` | non | idem | **create/update** | HA : nom local = `this_server_name` ; `delegated_len` ≥ `prefix_len` |
| `kea.leases4.lease` (`kea.lease`), `kea.leases6.lease` (`kea.lease6`), `dnsmasq.leases.lease` (`dnsmasq.lease`) | — | — | — | lecture seule | pages de 50 |

Actions (outil `action`) : `unbound/settings/update_blocklist` (ajout immédiat d'un domaine à une politique DNSBL) et `unbound/service/dnsbl` : **confirm** ; `unbound/diagnostics/test_blocklist` : sans confirmation ; `kea/leases{4,6}/del_lease`, imports CSV (`upload_*`), réglages généraux `kea/dhcpv{4,6}/set`, `kea/ddns/set`, `dnsmasq/settings/set`, `unbound/settings/set` : **confirm** ; `kea/ctrl_agent/set` (API Kea sans authentification) et `unbound/service/reconfigure_general` : **critical** ; exports CSV (`download_*`) et vidage du cache (`dumpcache`, `dumpinfra` : historique de résolution de tous les clients, réponse non paginée au-delà de 64 Ko) : **forbidden**. Lectures (`api_get`) : `unbound/diagnostics/stats`, `listlocaldata`, `listlocalzones`, `unbound/overview/totals/<n>`, `rolling`, réglages `kea/dhcpv4/get`, `kea/ctrl_agent/get`, `dnsmasq/settings/get`.

**Journal des requêtes Unbound** (`unbound/overview/search_queries`) : ouvert en lecture par décision de l'utilisateur, par pages de 50 via `api_search` (ou `api_get` avec `current`/`rowCount`). **Attention : il expose les requêtes DNS de chaque client** (adresse du client, domaine demandé, réponse, horodatage) à l'agent et à son fournisseur ; ne l'utiliser que pour un diagnostic ciblé (`phrase` sur un client ou un domaine).

### Système

Vérifié contre le source d'OPNsense 26.7.11 (`src/domain/overrides/system.rs`).

| Famille | Kinds (alias) | Particularités |
|---|---|---|
| Interfaces | `interfaces.vlan`, `.lagg`, `.bridge`, `.gif`, `.gre`, `.loopback`, `.vxlan`, `.vip` (ids `interfaces.<x>_settings.item`), `interfaces.assignment.item` ; `interfaces.overview` (lecture seule) | create/update confirmés ; `if`, `tag` et `vlanif` d'un VLAN, `network` et `interface` d'une VIP renvoyés à chaque update ; adresse d'une VIP : `network` (`subnet`/`subnet_bits` refusés) ; apply **critique** (coupure de l'interface) |
| Routes et passerelles | `routes.static`, `routing.gateway`, `routing.gateway_group` | apply critique ; `network` d'une route renvoyé à chaque update ; passerelles dynamiques (uuid = nom) en lecture seule ; suppression refusée par OPNsense si la passerelle est utilisée ; état : `api_get routes/gateway/status` |
| Cron, syslog, monit | `cron.job`, `syslog.destination`, `monit.service`, `monit.test`, `monit.alert` | tâches cron d'un service (origin ≠ cron) : command et parameters réinjectés à chaque update, suppression refusée ; **exécution de commandes** (voir [Sûreté des écritures](#sûreté-des-écritures)) : service Monit `custom`, `path`/`start`/`stop` et test `exec` refusés, `command` d'une tâche cron confirmée en critique |
| Trust | `trust.ca`, `trust.cert` | écritures confirmées et effectives sans apply ; clés privées masquées (`prv`, `prv_payload`) ; **export du certificat public** sans confirmation : `action trust/ca/generate_file/<uuid>/crt` ou `trust/cert/generate_file/<uuid>/crt` (type `crt` seulement, contrôlé avant l'appel ; réponse refusée si elle contient un bloc `PRIVATE KEY`, un PEM encodé ou un PKCS#12) ; `prv`, `pkcs12`, `csr` et tout autre type **refusés** ; `api_get trust/{ca,cert,crl}/raw_dump/<uuid>` (texte `openssl -text`, bloc PEM retiré) et `trust/cert/user_list` |
| Tunables | `core.tunable` | écritures confirmées, apply critique |
| Services | `dyndns.account`, `wol.host`, `captiveportal.zone`, `ids.policy`, `ids.policy_rule`, `ids.user_rule`, `trafficshaper.pipe` / `.queue` / `.rule` ; `ids.rule` (règles installées) et `ids.alert` en lecture seule (alertes : OPNsense relit `eve.json` depuis la fin à chaque page et n'a **pas de filtre de date** ; pages de 50 lignes, 20 pages au plus, lecture abandonnée après 20 s : `read_timeout` ; `filters: {"fileid": n}` d'`api_search` pour un journal tourné) | ajustement d'une règle installée : `action ids/settings/set_rule` ou `toggle_rule` (confirmées) |
| Réglages globaux | `syslog.settings`, `monit.settings`, `interfaces.settings`, `trust.settings`, `ids.settings`, `core.hasync`, `hostdiscovery.settings`, `dyndns.settings` | kinds « settings » : `get` et `update` **sans uuid**, champs pointés (`general.enabled`), collections résumées (gérées par leur kind) ; tout set est confirmé par l'humain avec le diff ; clé inconnue refusée |

- **Firmware** : lectures sans confirmation, `api_get` pour les GET (`core/firmware/get` : dépôt, clé d'abonnement masquée ; `getOptions`, `running`, `upgradestatus`, `info`), `action` de risque `none` pour les lectures en POST (`status`, `changelog/<version>`, `log` sans paramètre : son effacement `log/<x>` est refusé, `details/<paquet>`, `license/<paquet>`) et les contrôles en tâche de fond (`check`, `audit`, `health`, `connection`) ; toute réponse du firmware est ramenée sous **60 Ko** (journal tronqué par le début, `truncated: true`) ; `update`, `upgrade`, `reboot`, `install`, `remove`, `set` (miroir)… en **critical** ; `poweroff` interdit ; `api_get core/firmware/info` renvoie une **vue réduite** (`view: "reduced"`) sans appeler l'endpoint, qui sert d'un bloc tous les paquets locaux et distants (> 64 Ko, corrompu, sans pagination) : produit et versions, opération en cours, dépôt, plugins configurés paginés par `limit`/`offset` (50 par défaut) ; détail d'un paquet : `action core/firmware/details/<paquet>`.
- **Sauvegardes** : `api_get core/backup/backups/this` (liste) et `core/backup/diff/this/<a>/<b>` (ordre brut d'OPNsense : diff de `<b>` vers `<a>`, donc `<récente>/<ancienne>` pour lire ancien → nouveau ; diff **masqué** ligne par ligne : contenu des éléments XML secrets → `<set>`, PEM et clés base64) ; téléchargement toujours refusé ; `core/backup/revert_backup` en **critical** (sauvegarde locale prise avant).
- **Diagnostics** (`api_get`) : `diagnostics/activity/get_activity`, `diagnostics/system/{memory,system_disk,system_temperature,system_resources…}`, `interfaces/overview/interfaces_info`, résolution inverse `diagnostics/dns/reverse_lookup` (`query: {"address": "192.0.2.1"}`, adresse IPv4/IPv6 validée).
- **Lectures sans confirmation** (vérifiées dans le source 26.7.11 : aucune écriture, aucun service relancé) : une lecture GET reconnue n'est plus jamais une action, même couverte par une règle large (`core/firmware/*`, `captiveportal/voucher/*`) : `api_get` pour `captiveportal/voucher/list_providers` et `list_voucher_groups/<fournisseur>`, `trust/cert/user_list`, `trust/*/raw_dump`, `core/menu/tree`, `ids/settings/check_policy_rule`, `relayd/settings/dirty`, `chrony/service/chronyauthdata`, `iperf/{client,instance}/view`, présence d'un paquet (`cicap/service/checkclamav`, `ntopng/service/checkredis`, `postfix/service/checkrspamd`) ; `action` de risque `none` pour les lectures en POST `smart/service/{list,info,logs}` et `bind/general/zonetest`. **Restent confirmés** : `captiveportal/voucher/list_vouchers` (identifiants des vouchers, refusé par `api_get`), et les GET qui rechargent des templates, lancent une commande ou exportent en CSV (`haproxy/maintenance/cert_diff`, `core/hasync_status/*`, `hwprobe/service/report`, `*/download_*`…).
- **Interdits** : effacement des journaux (`syslog/service/reset`, `ids/service/drop_alert_log`), historique des graphes, génération de vouchers du portail captif, authentification des clients du portail.
- **Hors API** (vérifié dans le source 26.7.11, aucun contournement) : réglages d'administration **webgui, SSH et ports d'administration** (pages legacy `system_advanced_admin.php`, aucun contrôleur d'API ; seul `config.xml` les contient, jamais renvoyé) ; **contenu des fichiers `/usr/local/etc/caddy/caddy.d/`** (lus par Caddy seul ; le plugin n'expose que le Caddyfile généré et la configuration active, `caddy/diagnostics/caddyfile` et `config`, non lus par le MCP) ; **liste complète des paquets** du firmware (seulement dans `core/firmware/info`, voir ci-dessus).

### Comptes et clés d'API (lecture seule)

Module `auth` d'OPNsense 26.7.11 (`src/domain/auth.rs`), sans kind, lu par `api_get` et `api_search` : `auth/user/search`, `auth/user/get/<uuid>`, `auth/group/search`, `auth/group/get/<uuid>`, `auth/priv/search`, `auth/priv/get`, `auth/priv/get_item/<id>`, `auth/user/search_api_key`, `auth/user_api_key/search`.

- **Masqués** (`<set>`/`<empty>`) : `password` (OPNsense ne renvoie jamais le hachage, masqué quand même), `otp_seed` (graine TOTP en clair dans la réponse d'OPNsense), `otp_uri` (URI `otpauth://` qui la contient), `authorizedkeys` (clés SSH : on ne montre que leur présence), `apikeys`, `secret`, et toute valeur au format d'un hachage crypt (`$2y$`, `$6$`, `$argon2…`).
- **Clés d'API** : seule leur existence apparaît (utilisateur, date de création, description) avec un `prefix` de 6 caractères suivis de « … » (36 bits d'une clé de 480, de quoi la reconnaître dans `apikey.txt`) ; `key`, `id` et `uuid` (le base64 de la clé entière) sont retirés, le secret n'est jamais renvoyé par OPNsense ; contrôle de sortie : une réponse où subsisterait une clé entière est refusée.
- **Pas de recherche par phrase ni de filtre** sur `auth/user` et `auth/user_api_key` : OPNsense cherche dans tous les champs, une recherche par préfixe ferait deviner la graine OTP ou la clé caractère par caractère. Les groupes et les privilèges acceptent `phrase`.
- **Écritures interdites**, sans confirmation possible : création, modification et suppression de comptes, groupes, privilèges et clés d'API, `add_api_key`, `new_otp_seed`, import et export CSV. Un agent qui crée un compte ou une clé d'API s'élève en privilèges hors de la confirmation humaine : la clé générée lui serait renvoyée en clair et resterait utilisable sans le MCP, sans sauvegarde ni journal de nos confirmations. Ces opérations restent à faire dans la GUI.

### VPN et plugins

Vérifié contre les contrôleurs PHP et modèles XML d'OPNsense 26.7.11 (cœur et plugins), surcharges et actions dans `src/domain/overrides/vpn_plugins.rs`.

| Module | Kinds | Particularités |
|---|---|---|
| WireGuard | `wireguard.server` (instances, écritures confirmées), `wireguard.client` (pairs) | `servers` d'un pair conservé quand le patch l'omet ; clés privées et PSK masquées ; **génération par l'API** : `privkey: "<generate>"` (instance : paire générée par `key_pair`, seule la clé publique apparaît) et `psk: "<generate>"` (pair), toujours confirmées par l'humain, la clé part directement vers OPNsense ; réglages globaux : `api_get wireguard/general/get`, `action wireguard/general/set` (renforcée) |
| OpenVPN | `openvpn.instances.instance` (écritures confirmées), `openvpn.instances.static_key`, `openvpn.client_overwrites.cso` | clés statiques jamais renvoyées, `key: "<generate>"` selon `mode` (crypt → tls-crypt, auth → tls-auth, crypt-v2 → tls-crypt-v2-server) ; export client interdit ; sessions par `api_get openvpn/service/search_sessions` |
| IPsec | `ipsec.connections.{connection,local,remote,child}` (alias `ipsec.connection`…), `ipsec.pools.pool`, `ipsec.vti.vti`, `ipsec.manual_spd.spd`, `ipsec.pre_shared_keys.item`, `ipsec.key_pairs.item` | supprimer une connexion supprime ses locals, remotes et children (chacun compté dans la confirmation, tous restaurés par un rollback) ; PSK et clés privées masquées ; `gen_key_pair` interdit ; sessions : `api_get ipsec/sessions/search_phase1`/`search_phase2`, `connect` (confirmé) / `disconnect` (renforcé) par `action` |
| HAProxy, nginx, Caddy | `haproxy.settings.*`, `nginx.settings.*`, `caddy.reverse_proxy.*` | SafeDelete ; mots de passe masqués ; toggles HAProxy = bascules (état lu d'abord) ; script Lua HAProxy refusé, options brutes (`customOptions`, `advanced` d'un serveur, `custom` d'une action, `custom_acl`) confirmées en critique ; `configtest`/`testconfig` libres, arrêt du service renforcé, maintenance des serveurs HAProxy confirmée ; exports et configurations générées interdits |
| Client ACME | `acmeclient.{accounts,certificates,validations,actions}.*` | `set` = `update` ; toggles = bascules ; clés de compte, EAB et identifiants d'API DNS masqués (dont namecheap, dnsexit, kas, netcup) ; automatisations : commande SSH distante et type `configd_remote_ssh` refusés, action configd, hôtes SFTP/SSH confirmés en critique ; tests SFTP/SSH confirmés ; `sign`, `register`, `automation` confirmés, `revoke` et `removekey` renforcés, `reset` interdit |
| FRR (`quagga`) | BGP, OSPF, OSPFv3, BFD, routes statiques (écritures confirmées) | toggles = bascules ; SafeDelete ; apply renforcé |
| Tailscale, ZeroTier | `tailscale.settings.subnet`, `zerotier.network.network` | ZeroTier sans apply : toggle et delete rejoignent/quittent le réseau immédiatement (confirmés) |
| Telegraf, CrowdSec, ntopng | aucun kind (réglages globaux, listes) | lecture par `api_get`, réglages par `action` (`*/general/set`, confirmé) ; jetons Telegraf jamais exposés ; `crowdsec/decisions/del` confirmé |

Un plugin non installé répond HTTP 404 : l'erreur l'indique avec son paquet (`os-haproxy`, `os-frr`, `os-acme-client`…).

## Protocole MCP

| Révision du client | Démarrage | Confirmations humaines | Opérations longues |
|---|---|---|---|
| `2025-06-18`, `2025-11-25` | `initialize` | élicitation (requête serveur → client, 120 s) | appel bloquant |
| `2026-07-28` | `server/discover` puis `_meta` par requête (stdio, ou Streamable HTTP **sans session**) | **MRTR** : `InputRequiredResult` (élicitation « confirm » + `requestState`), puis nouvel appel avec `inputResponses` | extension **Tasks** si le client la déclare |

- Le serveur annonce `2026-07-28` ; un client qui fait encore `initialize` obtient au plus `2025-11-25` (la révision 2026 n'a plus de poignée de main). `2024-11-05` et `2025-03-26` (sans élicitation ni `structuredContent`) ne sont jamais retenues : le serveur propose `2025-11-25`, au client de continuer ou non.
- **Forme des confirmations** : formulaire d'élicitation **sans champ** ; le bouton *Accepter* vaut accord, *Refuser* ou *Annuler* valent refus (élicitation, MRTR et tâches). Il n'y a rien à cocher ni à remplir, et un Accepter ne repose jamais la question (en 0.3.0, le booléen requis `confirm` s'affichait en champ texte « not set » et un Accepter sans le remplir valait refus). Un client qui renverrait encore `confirm: false` refuse.
- **MRTR** (`delete`, `toggle`, `batch`, `create`/`update` des types critiques, `apply`, `action` confirm/critical, `service_control` stop/restart) : le premier appel ne modifie rien et renvoie la question ; le `requestState` est signé (HMAC-SHA256, clé aléatoire tirée au démarrage), lié à l'outil, aux arguments exacts et au message montré à l'humain, valable 2 minutes et à usage unique. Un jeton absent, falsifié, expiré, rejoué ou émis pour une autre opération ne vaut jamais accord : la question est reposée. Le verrou d'écriture n'est plus tenu pendant que l'humain réfléchit : l'opération est entièrement rejouée (et l'état relu) au second tour.
- **Tasks** (SEP-2663, `io.modelcontextprotocol/tasks`) : si le client déclare l'extension, `apply` (rechargement, sauvegarde, sonde du pare-feu), `action` et `batch` (hors `dry_run`), `service_control` répondent `CreateTaskResult` ; suivi par `tasks/get` (`notifications/tasks` au mieux sur une session), confirmation **dans** la tâche (`input_required` → `tasks/update`), `tasks/cancel` avant l'accord = rien n'est appliqué. En HTTP avec session, une tâche n'est visible, confirmable et annulable que depuis la session (`Mcp-Session-Id`) qui l'a créée ; en HTTP sans session, rien ne distingue deux porteurs du jeton : aucune tâche n'est créée, l'opération s'exécute dans la requête (confirmation MRTR).
- Outils avec `title` lisible ; `serverInfo` avec titre, description, site et icône SVG embarquée. Les descriptions citent le nombre exact de types et d'endpoints embarqués.
- **Arrêt propre** : à la fin de stdin, sur Ctrl-C ou SIGTERM (stdio comme HTTP), le serveur attend que les appels d'écriture en cours et les tâches (écritures, apply, rollback) se terminent, au plus `OPNSENSE_SHUTDOWN_SECS` (300 s), avant de quitter (une tâche qui attend encore une confirmation est annulée : rien n'est écrit) ; un dépassement est journalisé en `error`.
- **Transport HTTP** : écoute sur `127.0.0.1` ou `::1` uniquement (les seuls hôtes que la validation de l'en-tête `Host` de rmcp accepte avec `localhost`) ; schéma `Bearer` insensible à la casse ; un 401 porte `WWW-Authenticate: Bearer`.

### Notifications et abonnements

- **Progression** (`notifications/progress`, si la requête porte un `progressToken`) pour `apply` (confirmation → sauvegarde → rechargement ; pare-feu : une étape par sonde de l'API ; aussi quand `apply` tourne en tâche, sur le `progressToken` de l'appel d'origine) et `delete` (confirmation → revérification → sauvegarde → suppression).
- **Journal MCP** (`notifications/message`, logger `opnsense-mcp`) pour les étapes notables : sauvegarde prise (`info`), configuration appliquée ou objet supprimé (`notice`), API injoignable après rechargement (`warning`), échec (`error`). Envoyé seulement si le client le demande : `logging/setLevel` (≤ 2025-11-25) ou `_meta.io.modelcontextprotocol/logLevel` de la requête (2026-07-28). Messages repassés par le masquage : ni secret ni contenu de `config.xml`.
- **Abonnements** aux resources `opnsense://status/wireguard`, `opnsense://kea/leases` et `opnsense://status/services` : `resources/subscribe`/`unsubscribe` (≤ 2025-11-25) ou `subscriptions/listen` avec `resourceSubscriptions` (2026-07-28), puis `notifications/resources/updated` à chaque changement. OPNsense n'émettant aucun événement, le serveur sonde la resource (`OPNSENSE_POLL_SECS`) **uniquement tant qu'elle a un abonné** (une sonde par resource, partagée entre sessions), compare l'empreinte du contenu masqué (compteurs d'octets et âge du handshake WireGuard, renouvellements de baux ignorés), espace ses lectures en cas d'erreur (×2 jusqu'à 15 min) et s'arrête au désabonnement ou à la fin de la session. Les autres resources ne sont pas observables (`invalid params`). `listChanged` n'est pas déclaré : les listes d'outils, de prompts et de resources sont fixes.

## Sûreté des écritures

Les écritures non appliquées d'une même cible d'apply (ex. `kea/service/reconfigure` pour `kea.subnet` et `kea.reservation`) forment un *changeset* :

- **Sauvegarde de référence** : celle prise avant la première écriture non appliquée, avec la révision OPNsense en vigueur (`reference_backup.revision`) ; jamais supprimée par la rotation (`OPNSENSE_BACKUP_KEEP`) tant que ces écritures ne sont ni appliquées ni défaites (marqueur `<fichier>.keep`).
- **Dérive** : la collection de chaque type touché est lue en entier (pages de 50, lecture incomplète refusée) et hachée avant sa première écriture ; à l'`apply`, elle doit être l'état de départ plus nos seules mutations, et chaque objet créé ou modifié doit être tel que relu juste après notre écriture (`own_write_overwritten`, champs dans `fields`), sinon `status: refused_stale` avec `drift` et rien n'est écrit ni chargé. Les colonnes d'état propres à un type (latence d'une passerelle, état d'un relais…) et les champs qu'une de nos écritures change dans un type lié (`peers` d'une instance WireGuard, `aliases` d'un override) n'en sont pas. `apply(accept_drift=true)` charge quand même, après confirmation de l'humain qui voit la dérive. Limite : un changement fait dans la GUI, enregistré mais non appliqué **avant** la première écriture, sera chargé ; il est signalé (`warnings`) si la révision de départ est récente et vient d'un autre compte que celui du MCP.
- **Rollback** : si OPNsense refuse l'apply (réponse HTTP 200 au `status` d'échec comprise : `error (1)`, `failed`… ; ou sur `apply(rollback_pending=true)`, après confirmation), chaque objet touché revient à son état d'avant notre **première** écriture, dernier objet touché d'abord : création puis suppression → rien à recréer ; update puis delete → recréé avec les valeurs d'origine ; ancienne valeur restaurée, ou objet créé supprimé, seulement si aucun champ n'a changé depuis (sinon « non restauré » ou « non supprimé », la modification du tiers est gardée) ; supprimés recréés — avec un **nouvel uuid**, reporté dans les objets restant à recréer ou à restaurer. Un alias que cite une règle encore en attente ne peut pas être défait avant elle : l'ordre à suivre est donné. Le service est ensuite relancé avec la configuration restaurée. `status` : `not_loaded`, `service_maybe_stopped` ou `partial_rollback_failed`, détail par mutation dans `mutations[]`.
- **Confirmation d'apply** : liste exacte des écritures chargées (valeurs masquées) et empreinte salée de leur contenu : un accord MRTR donné pour un contenu ne vaut pas pour un autre. Une requête ou une tâche annulée avant le premier effet ne fait rien, même en attente du verrou ; une écriture qui attend le verrou plus de 150 s (délai de confirmation de 120 s plus une marge) échoue (`busy`) ; un client qui annule l'appel pendant la question libère aussitôt le verrou. Erreurs typées (champ `code`).
- **Redémarrage** : les écritures non appliquées d'un processus arrêté sont signalées à la première écriture ou au premier apply (marqueurs `.keep` de moins de 7 jours), leurs protections levées au-delà.
- **Réponse perdue** (délai, corps interrompu, réponse trop grande, 502/503/504) : l'objet est relu (plusieurs fois en quelques secondes) pour savoir si l'écriture a eu lieu ; sans effet visible, l'issue reste inconnue (`indeterminate`) et l'écriture est suivie comme incertaine, sans inviter à la refaire ; aucun POST n'est retenté. Un échec de connexion et un refus explicite sont des échecs certains. Un `status` d'apply vide (configd muet après 120 s) laisse l'issue inconnue : `indeterminate`, rien n'est défait.
- **Réglages globaux** (kinds « settings ») : même changeset ; l'empreinte a une ligne par champ (une modification extérieure d'un autre champ est une dérive), la pre-image ne garde que les anciennes valeurs des champs modifiés et un rollback ne réécrit qu'eux.
- **Clés générées** (`<generate>`) : générées après l'accord, envoyées à OPNsense, jamais renvoyées ; la pre-image d'un update reste l'objet d'avant (ancienne clé), qu'un rollback restaure.
- **Anti-lockout** : avant un rechargement pf, refus si l'accès à l'API serait certainement coupé (les écritures restent en attente).
- **Exécution de commandes** : un champ qui fait exécuter une commande ou du code par le pare-feu (en root) n'est **jamais écrit par ce serveur** : refus avant toute question (service Monit `custom` et ses `path`/`start`/`stop`, test Monit `exec`, commandes NRPE, `userparameter` Zabbix, scripts Lua HAProxy, commande SSH distante du client ACME, `path` de relayd), aussi dans le corps de l'outil `action`. À configurer dans la GUI. Les champs qui choisissent une action configd dans une liste fermée, injectent des options brutes ou désignent un hôte de destination (tâche cron, automatisations ACME, `customOptions`, `advanced`, `custom` et `custom_acl` HAProxy) sont permis mais toujours confirmés en **critique**, avec chaque valeur montrée **en entier**.
- **Valeurs écrites** : caractères de contrôle (retour ligne hors champs multi-lignes), invisibles et bidirectionnels refusés ; ils sont aussi retirés du texte montré à l'humain dans les confirmations.
- Réponse d'`apply` : `mutations`, `fingerprints`, `loaded_targets` (autres cibles chargées par un rechargement de pf), `pending_targets` (autres cibles toujours en attente), `foreign_revisions`, `config_diff` (diff `config.xml` référence → actuelle, masqué ligne par ligne).

## Modèle de menace

Les garanties du serveur (listes de refus, masquage, confirmations humaines, anti-lockout) supposent que l'agent ne puisse
pas les contourner par un autre chemin. Détail et périmètre dans [SECURITY.md](SECURITY.md) :

- **Pas de shell ni d'accès aux fichiers pour l'agent sur l'hôte du serveur MCP.** Un agent qui exécute des commandes sous
  le même compte peut lire la clé API et appeler OPNsense directement, relancer le serveur sans confirmations, lire les
  sauvegardes ou le jeton HTTP et répondre lui-même aux confirmations. Sinon : compte système distinct, conteneur ou autre
  hôte (transport HTTP).
- **Clé API hors de `.mcp.json`** : `OPNSENSE_API_KEY_FILE` (fichier protégé) ou variables d'environnement définies hors du
  projet ; utilisateur API OPNsense dédié, aux privilèges réduits.
- **Sauvegardes en clair** : `config.xml` complet (clés privées, PSK) à chaque écriture, dans un répertoire réservé au
  propriétaire ; seul le nom de fichier est renvoyé à l'agent.
- **`OPNSENSE_SKIP_CONFIRMATION`** retire toute confirmation humaine : choix de l'utilisateur, annoncé partout.

## Configuration

| Variable | Rôle | Défaut |
|---|---|---|
| `OPNSENSE_URL` | URL d'OPNsense | requis |
| `OPNSENSE_API_KEY` / `OPNSENSE_API_SECRET` | Identifiants API (jamais journalisés ; `--api-secret` en argument est déprécié) | requis, sauf avec `OPNSENSE_API_KEY_FILE` |
| `OPNSENSE_API_KEY_FILE` | Fichier `apikey.txt` téléchargé depuis OPNsense (`key=…`, `secret=…`), prioritaire sur les deux variables ; sous Unix, refusé s'il est lisible par d'autres comptes (`chmod 600`) ; sous Windows, ACL non vérifiée (avertissement au démarrage) : la réserver au compte du service (`icacls <fichier> /inheritance:r /grant:r "%USERNAME%:R"`) | — |
| `OPNSENSE_CA_CERT` | CA PEM (un ou plusieurs certificats) : **seul** ce CA est accepté, sans repli sur les racines publiques | — |
| `OPNSENSE_CERT_SHA256` | Empreinte SHA-256 du certificat d'OPNsense (sortie de `openssl x509 -noout -fingerprint -sha256`, « : » tolérés) : **seul** ce certificat est accepté (chaîne et nom non vérifiés, signature de la poignée de main vérifiée). Recommandé pour le certificat auto-signé par défaut, à la place d'`OPNSENSE_INSECURE` ; à mettre à jour quand le certificat est renouvelé | — |
| `OPNSENSE_INSECURE` | Désactive la vérification TLS (déconseillé : un MITM sur le réseau obtient les identifiants ; avertissement au démarrage ; refusé avec `OPNSENSE_CA_CERT` ou `OPNSENSE_CERT_SHA256`) | `false` |
| `OPNSENSE_TIMEOUT_SECS` | Délai maximal d'une requête, de 1 à 300 s (connexion : 5 s au plus) | `30` |
| `OPNSENSE_SHUTDOWN_SECS` | Attente maximale des opérations en cours à l'arrêt, de 1 à 3600 s | `300` |
| `OPNSENSE_POLL_SECS` | Intervalle des sondes des resources abonnées (au moins 10 s ; aucune sonde sans abonné) | `30` |
| `OPNSENSE_ALLOW_WRITES` | Autorise les écritures | `false` |
| `OPNSENSE_BACKUP_DIR` / `OPNSENSE_BACKUP_KEEP` | Sauvegardes `config.xml` avant écriture | `%LOCALAPPDATA%/opnsense-mcp/backups`, 30 |
| `OPNSENSE_REDACT_PUBKEYS` | Masque aussi les clés publiques | `false` |
| `OPNSENSE_SKIP_CONFIRMATION` | Désactive les confirmations (élicitation, MRTR, tâches) pour les clients sans support — décision de l'utilisateur, jamais de l'agent ; annoncée par un avertissement au démarrage, en tête des instructions du serveur et par `confirmation: "disabled"` dans chaque réponse d'opération | `false` |
| `MCP_TRANSPORT` | `stdio` ou `http` | `stdio` |
| `MCP_BIND` / `MCP_HTTP_TOKEN` | HTTP : boucle locale **obligatoire**, jeton aléatoire ≥ 32 caractères (≥ 10 caractères distincts) obligatoire ; `--http-token` en argument est déprécié | `127.0.0.1:8765` |
| `MCP_HTTP_TOKEN_FILE` | HTTP : fichier contenant le jeton (prioritaire sur `MCP_HTTP_TOKEN`, hors de l'environnement du processus) ; sous Unix, refusé s'il est lisible par d'autres comptes ; sous Windows, ACL non vérifiée (avertissement, voir `OPNSENSE_API_KEY_FILE`) | — |
| `MCP_HTTP_UNIX_SOCKET` | HTTP : écoute sur ce socket Unix (chemin absolu, Unix seulement) au lieu de `MCP_BIND` ; socket en 0660 (propriétaire et groupe), créé dans un répertoire privé voisin puis renommé (aucune fenêtre avant le chmod ; répertoire parent de 91 octets au plus sous Linux, 87 sous macOS), jeton toujours exigé | — |
| `MCP_ALLOWED_ORIGINS` | HTTP : origines navigateur autorisées (virgules, ex. `http://localhost:6274`) ; par défaut toute requête portant un en-tête `Origin` est refusée (403) | — |
| `CREDENTIALS_DIRECTORY` | Posée par systemd (`LoadCredential=`) : à défaut de valeur explicite, les credentials `apikey` (clé API), `http-token` (jeton HTTP) et `ca.pem` (CA) y sont lus ; le contrôle de mode ne s'y applique pas (répertoire privé au service, ACL systemd) | — |
| `NOTIFY_SOCKET` | Posée par systemd (`Type=notify`) : `READY=1` est envoyé une fois le port ou le socket ouvert | — |
| `OPNSENSE_MCP_LOG` | Filtre de logs (stderr, syntaxe `EnvFilter`) ; les bibliothèques (rmcp, hyper, reqwest…) restent plafonnées à `info` quelle que soit la directive (leurs traces contiennent les arguments bruts) | `info` |

Les booléens acceptent `1/0`, `true/false`, `yes/no`, `on/off`.

Client HTTP vers OPNsense : `https` obligatoire (sauf vers une IP de boucle locale littérale, `127.0.0.1` ou `[::1]` ; le nom `localhost` est refusé en `http` ; les proxys d'environnement y sont ignorés), URL sans identifiants (`user:pass@` refusé), aucune redirection suivie (les identifiants Basic ne quittent jamais l'hôte configuré), réponses JSON plafonnées à 4 Mio, un seul nouvel essai pour un GET en échec de connexion (jamais pour un POST). Les erreurs distinguent l'échec de connexion (rien n'est parti) de l'échange interrompu (issue inconnue pour une écriture). Les messages d'erreur d'OPNsense renvoyés à l'agent sont réduits à `errorMessage`/`message` et aux validations, masqués puis tronqués à 240 caractères ; un corps non JSON (trace PHP, page HTML) n'est jamais renvoyé. La sonde de l'API après un rechargement du pare-feu ouvre une **nouvelle connexion** (pas de keep-alive : un état pf établi survivrait au rechargement).

Sauvegardes : répertoire réservé au propriétaire (0700/0600 sous Unix ; sous Windows, ACL réduite à l'utilisateur courant, sans héritage, posée avec `icacls` puis relue : l'écriture est refusée si un autre compte y garde un droit). Au démarrage, un marqueur `.keep` (sauvegarde de référence d'écritures non appliquées) de plus de 7 jours ou sans sauvegarde est levé et signalé, les plus récents sont signalés ; un échec de rotation n'empêche plus l'écriture (avertissement).

Exemple Claude Code (`.mcp.json`) :

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "C:/tools/opnsense-mcp.exe",
      "env": {
        "OPNSENSE_URL": "https://192.168.1.1",
        "OPNSENSE_API_KEY_FILE": "C:/Users/moi/.config/opnsense-mcp/apikey.txt",
        "OPNSENSE_CERT_SHA256": "AB:CD:…:EF"
      }
    }
  }
}
```

La clé API n'est **jamais** écrite dans `.mcp.json` (souvent versionné, et lisible par l'agent) : fichier `apikey.txt` d'OPNsense réservé au propriétaire, ou variables d'environnement définies hors du projet et reprises par `"OPNSENSE_API_KEY": "${OPNSENSE_API_KEY}"` (expansion de Claude Code).

Plusieurs clients ou fenêtres : préférer **une** instance HTTP partagée à plusieurs processus stdio, qui ne voient pas les écritures non appliquées des autres (changesets en mémoire).

Instance partagée en HTTP : `opnsense-mcp --transport http` avec `MCP_HTTP_TOKEN` (ex. `openssl rand -hex 32`), puis client sur `http://127.0.0.1:8765/mcp` avec l'en-tête `Authorization: Bearer <jeton>`. Les clients non navigateurs n'envoient pas d'en-tête `Origin` ; pour un client web (inspecteur MCP…), déclarer son origine dans `MCP_ALLOWED_ORIGINS`.

## NixOS

Le dépôt est un flake : paquet compilé depuis les sources (`rustPackages_1_100` de nixpkgs, `Cargo.lock` sans hash à
maintenir, version lue dans `Cargo.toml`), module `services.opnsense-mcp`, overlay et shell de développement. Il faut un
nixpkgs qui fournit `rustPackages_1_100` (nixos-unstable, nixos-26.11).

```sh
nix run github:FiveElements/opnsense-mcp -- --version   # essai
nix develop                                             # cargo/clippy/rustfmt 1.100, rust-analyzer, cargo-deny, nixfmt
nix flake check -L                                      # paquet + cargo test, clippy, rustfmt, nixfmt, test NixOS en VM
nix fmt                                                 # mise en forme des fichiers Nix
```

Configuration d'hôte (exemple complet : [`examples/nixos/`](examples/nixos)) :

```nix
# flake.nix de l'hôte
inputs.opnsense-mcp = {
  url = "github:FiveElements/opnsense-mcp";
  inputs.nixpkgs.follows = "nixpkgs";
};
# modules = [ opnsense-mcp.nixosModules.default ./opnsense-mcp.nix ];

# opnsense-mcp.nix
{ config, ... }:
{
  services.opnsense-mcp = {
    enable = true;
    url = "https://firewall.example.internal";
    apiKeyFile = config.age.secrets.opnsense-api-key.path; # apikey.txt d'OPNsense
    http.tokenFile = config.age.secrets.opnsense-mcp-token.path; # openssl rand -hex 32
    certSha256 = "AB:CD:…:EF"; # ou caCertFile = ./opnsense-ca.pem;
    # allowWrites = true;
    # http.unixSocket.enable = true;   # /run/opnsense-mcp/mcp.sock au lieu de 127.0.0.1:8765
  };
}
```

Le service tourne en HTTP sous un compte éphémère (`DynamicUser`, ou `user = "…"` pour un compte fixe), avec
`Type=notify`, un état (`/var/lib/private/opnsense-mcp`, sauvegardes `config.xml`) en 0700 et un durcissement systemd
complet (`ProtectSystem=strict`, `PrivateUsers`, `SystemCallFilter`, `MemoryDenyWriteExecute`, aucun port TCP autre que
le sien, `allowedAddresses` pour filtrer la sortie vers OPNsense). Le module n'ouvre jamais le pare-feu. `TimeoutStopSec`
suit `shutdownSecs` : un arrêt attend la fin d'un apply ou d'un rollback.

**Secrets** : `apiKeyFile`, `http.tokenFile` (et `caCertFile`) sont lus par systemd en root (`LoadCredential=`) et
remis au seul compte du service dans `$CREDENTIALS_DIRECTORY` ; ils n'apparaissent ni dans l'environnement, ni dans la
ligne de commande, ni dans le store Nix (le module refuse un chemin du store pour la clé et le jeton). Les fichiers
d'origine peuvent rester `root:root` 0400 :

- **agenix** : `age.secrets.opnsense-api-key.file = ./secrets/opnsense-api-key.age;` puis
  `apiKeyFile = config.age.secrets.opnsense-api-key.path;` ; le jeton appartient au compte du client MCP (`owner`), qui
  doit le présenter. agenix ne redémarre pas les services : `systemd.services.opnsense-mcp.restartTriggers`
  ([`opnsense-mcp-agenix.nix`](examples/nixos/opnsense-mcp-agenix.nix)).
- **sops-nix** : `sops.secrets."opnsense-mcp-token"` et un `sops.templates` qui reconstitue `key=…`/`secret=…`, avec
  `restartUnits = [ "opnsense-mcp.service" ]` ([`opnsense-mcp-sops.nix`](examples/nixos/opnsense-mcp-sops.nix)).

**Accès client** : le serveur ne s'expose jamais au-delà de l'hôte ; ne pas le contourner (pas de reverse proxy ni de
`socat` sur le LAN).

- Sur l'hôte même, sous un **autre compte** que le service : `http://127.0.0.1:8765/mcp` avec
  `Authorization: Bearer <jeton>` ([`claude-code-http.mcp.json`](examples/mcp-client/claude-code-http.mcp.json), jeton
  dans une variable définie hors du dépôt). Tout compte local peut joindre le port TCP, mais sans jeton il reçoit 401.
- **Socket Unix** (`http.unixSocket.enable = true`) : `/run/opnsense-mcp/mcp.sock` en 0660, réservé au groupe
  `opnsense-mcp-clients` (`http.unixSocket.group`, comptes clients via `users.users.<nom>.extraGroups`), en plus du
  jeton ; aucun port TCP n'est ouvert.
- Depuis une **autre machine** : tunnel SSH authentifié par clé vers le compte du client (jamais root ni le compte du
  service), vers le port ou vers le socket :

  ```sh
  ssh -N -L 127.0.0.1:8765:127.0.0.1:8765 client@hote-mcp            # transport TCP
  ssh -N -L 127.0.0.1:8765:/run/opnsense-mcp/mcp.sock client@hote-mcp  # socket Unix (client membre du groupe)
  ```

  Le client utilise alors `http://127.0.0.1:8765/mcp` et le jeton. Compte dédié au tunnel : `Match User` avec
  `PermitOpen` / `PermitListen none`, `AllowTcpForwarding local` (et `AllowStreamLocalForwarding local` pour le
  socket), `ForceCommand` sans shell.
- **stdio** (`pkgs.opnsense-mcp` via `overlays.default`, [`claude-code-stdio.mcp.json`](examples/mcp-client/claude-code-stdio.mcp.json)) :
  simple, mais la clé API est lisible par le compte de l'agent ; réservé aux agents sans shell (voir le modèle de menace).

Après `nixos-rebuild switch` : `systemctl status opnsense-mcp`, `ss -tlnp | grep 8765` (127.0.0.1 seulement),
`curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8765/mcp` (401), `systemd-analyze security opnsense-mcp`.

## Architecture

```
src/
  config.rs          CLI/env, SecretString (Debug masqué)
  systemd.rs         credentials systemd ($CREDENTIALS_DIRECTORY) et notification READY=1, sans dépendance
  listen.rs          écoute HTTP sur socket Unix (0660)
  opnsense/          port OpnsenseApi + HttpClient (reqwest/rustls), ApiPath validé, détection des échecs « HTTP 200 »
  domain/            pur et testé : catalogue et politique de lecture, registre des kinds (kinds.rs, généré + overrides.rs,
                     surcharges par domaine dans overrides/<domaine>.rs), classement des actions (actions.rs), masquage
                     des secrets, aplatissement/diff, analyse anti-lockout (lockout.rs)
  backup.rs          sauvegarde locale avec rotation (contenu jamais renvoyé), sauvegardes de référence protégées (pin)
  app/               cas d'usage et règles de sécurité (lecture seule, sauvegarde, confirmation)
    changeset/       sûreté transactionnelle : empreintes/dérive, pre-images et rollback, vérification des écritures indéterminées, révisions et diff masqué
    service/batch.rs lot d'écritures : une question, empreinte, exécution ordonnée, rollback du lot
  mcp/               adaptateur rmcp : outils, resources, prompts, transport HTTP ;
                     confirm.rs (formulaire sans champ, élicitation 2025-x), mrtr.rs (MRTR 2026-07-28), tasks.rs (SEP-2663),
                     skills.rs (SEP-2640, repli resources et prompts), metadata.rs (titres, icône)
    events/          progression, journal MCP, abonnements (sondes partagées, empreintes, retour arrière)
skills/              SKILL.md des skills, embarqués dans le binaire
data/opnsense_endpoints.json   catalogue des endpoints 26.7.11 (examples/gen_catalog.rs)
data/opnsense_models.json      contrôleurs CRUD 26.7.11 : commandes, enveloppe, toggle, apply, secrets (examples/gen_models.rs)
```

Les dépendances vont vers l'intérieur : `mcp → app → domain/opnsense`. La couche `app` dépend de traits (`OpnsenseApi`, `BackupStore`, `Confirmer`, `ProgressSink`), d'où des tests unitaires rapides avec des doublures.

## Développement

```sh
cargo test                       # unitaires + wiremock + bout en bout MCP
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --all
cargo deny check
cargo build --release
# régénérer le catalogue et le registre (sources au tag visé ; détail dans examples/gen_catalog.rs)
git clone --depth 1 --branch 26.7.11 https://github.com/opnsense/core    /tmp/src-opnsense/core
git clone --depth 1 --branch 26.7.11 https://github.com/opnsense/plugins /tmp/src-opnsense/plugins
git init /tmp/opnsense-docs && git -C /tmp/opnsense-docs fetch --depth 1 https://github.com/opnsense/docs a3dfcddcbea12ae5c4340d1e71c3c82f01860da6 \
  && git -C /tmp/opnsense-docs checkout FETCH_HEAD   # commit épinglé ; collect_api_endpoints.py sur les deux sources (examples/gen_catalog.rs),
                                                     # dépendances : pip install -r examples/collect_api_endpoints.requirements.txt
cargo run --example gen_catalog -- /tmp/opnsense-docs > data/opnsense_endpoints.json
cargo run --example gen_models -- /tmp/src-opnsense/core /tmp/src-opnsense/plugins 26.7.11 > data/opnsense_models.json
```

## CI/CD

| Workflow | Rôle |
|---|---|
| `ci.yml` | fmt, clippy et tests Linux/Windows/macOS, couverture (cargo-llvm-cov : ≥ 85 % des lignes au total hors code de test, ≥ 80 % pour chaque fichier de `src/app/changeset` et pour `src/app/service/batch.rs`, `src/opnsense/client.rs`, `src/opnsense/pin.rs` et `src/mcp/http.rs` ; 93,5 % au total et 91,7 % au plus bas par fichier mesurés sous Windows en 0.3.2) ; `timeout-minutes` sur chaque job, cargo-deny (avis RustSec, licences, sources, interdiction d'OpenSSL et native-tls) ; job agrégé `ci-success` (check requis sur `main`, avec `flake-check`) |
| `nix.yml` | `nix flake check -L` sur ubuntu-latest (paquet et `cargo test` dans la sandbox Nix, clippy, rustfmt, nixfmt, test NixOS du module en VM accélérée par KVM, que `cachix/install-nix-action` active) puis `nix run . -- --version`. Son job `flake-check` est **requis** par la protection de `main`, avec `ci-success`. `flake.lock` (nixpkgs) se met à jour par `nix flake update` |
| `scheduled.yml` | Chaque lundi et à la demande : `cargo deny check advisories` (avis publiés sur des dépendances inchangées) et job `data` qui régénère `data/*.json` (`gen_catalog` sur le commit épinglé d'opnsense/docs, `gen_models` sur les sources au tag 26.7.11) et exige un `git diff` vide |
| `release-please.yml` | Tient à jour une PR de release (version + `CHANGELOG.md`) à partir des [commits conventionnels](https://www.conventionalcommits.org) ; sa fusion crée le tag et la release GitHub **en brouillon** (`draft` + `force-tag-creation`) puis appelle `release.yml`. Job `release-pr-ci` : lance la CI sur la PR de release (voir ci-dessous) |
| `release.yml` | Binaires Windows/Linux/macOS (x86_64 + arm64), sommes SHA-256, attestation de provenance, attachés à la release, **publiée seulement ensuite** (un build en échec laisse un brouillon sans asset, invisible). Lancé par `release-please.yml` ou à la main (`gh workflow run release.yml -f tag=vX.Y.Z`, aussi pour un tag poussé à la main) ; pas de déclencheur `push: tags` (doublon avec `RELEASE_PLEASE_TOKEN`) et `concurrency` par tag |
| `dependabot.yml` + `dependabot-automerge.yml` | Mises à jour hebdomadaires groupées (crates et actions épinglées par SHA) avec un **délai de 7 jours** après publication (`cooldown`) ; **auto-merge** des seuls correctifs (semver patch) de crates dès que `ci-success` et `flake-check` sont verts ; mises à jour de sécurité (Dependabot ne leur applique pas `cooldown`), mineures, majeures et **toutes les actions GitHub** en revue humaine (ces dernières tournent avec `contents: write` et `id-token: write` en release) |

**PR de release et CI requise** : une PR ouverte ou mise à jour avec `GITHUB_TOKEN` ne déclenche aucun workflow (le run `pull_request` reste en `action_required`), donc `ci-success` et `flake-check` ne seraient jamais rapportés sur la PR de release-please. Seule exception documentée par GitHub : `workflow_dispatch` et `repository_dispatch` créent toujours un run ([Triggering a workflow from a workflow](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow#triggering-a-workflow-from-a-workflow)). Le job `release-pr-ci` de `release-please.yml` lance donc `gh workflow run` pour `ci.yml` et `nix.yml` (`--ref <branche de la PR>`) chaque fois que release-please crée ou met à jour la PR (sortie `prs_created`) : les runs partent du dernier commit de la branche, qui est la tête de la PR, et leurs jobs `ci-success` et `flake-check` y créent les check runs requis. **Aucun secret à créer.** Ce job n'a que `actions: write`, ne fait aucun checkout, refuse une branche qui ne commence pas par `release-please--`, ne relance rien si la PR est inchangée et ne boucle pas (`ci.yml` et `nix.yml` ne déclenchent aucun workflow). Dans la PR, le run `pull_request` « CI » en `action_required` (ou en échec une fois la PR fermée) peut être ignoré : il ne porte aucun check run, seuls comptent les checks `ci-success` et `flake-check` des runs `workflow_dispatch`. Relance à la main si besoin : `gh workflow run ci.yml --ref release-please--branches--main--components--opnsense-mcp` (de même pour `nix.yml`).

Facultatif : un secret `RELEASE_PLEASE_TOKEN` (jeton d'une GitHub App dédiée ou PAT à grain fin limité à ce dépôt, `contents` et `pull-requests` en écriture) fait ouvrir la PR sous cette identité ; elle déclenche alors la CI par `pull_request` et `release-pr-ci` ne lance rien (pas de doublon). Même limite de `GITHUB_TOKEN` pour une fusion Dependabot automatique : elle ne relance pas `release-please.yml` sur `main` (le push suivant le fera).

Toolchain : Rust **1.100** (`rust-toolchain.toml`), aussi version minimale (`rust-version`).

Vérifier un binaire : `gh attestation verify opnsense-mcp-<cible> --repo FiveElements/opnsense-mcp --signer-workflow FiveElements/opnsense-mcp/.github/workflows/release.yml`.
