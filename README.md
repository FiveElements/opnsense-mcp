# opnsense-mcp

[![CI](https://github.com/FiveElements/opnsense-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/FiveElements/opnsense-mcp/actions/workflows/ci.yml)
[![Release](https://github.com/FiveElements/opnsense-mcp/actions/workflows/release.yml/badge.svg)](https://github.com/FiveElements/opnsense-mcp/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/FiveElements/opnsense-mcp?sort=semver)](https://github.com/FiveElements/opnsense-mcp/releases/latest)
[![Dependabot](https://img.shields.io/badge/dependabot-auto--merge-025E8C?logo=dependabot)](https://github.com/FiveElements/opnsense-mcp/blob/main/.github/dependabot.yml)
[![Rust](https://img.shields.io/badge/rust-1.100-orange?logo=rust)](rust-toolchain.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Serveur [MCP](https://modelcontextprotocol.io) en Rust (SDK officiel `rmcp` 3.16) pour administrer **OPNsense** en sécurité depuis un agent (Claude Code…).

- **Un seul binaire** (~8 Mo), aucune dépendance d'exécution ; **~7 Mo** de working set par instance.
- **16 outils génériques** paramétrés par `kind` plutôt qu'un outil par module × méthode : **~210 types** générés depuis le code d'OPNsense 26.7.11 (cœur et plugins), plus des lectures et des actions génériques classées par risque.
- **Sécurité par défaut** : lecture seule, secrets masqués côté serveur, sauvegarde locale avant toute écriture, dry-run/diff, confirmation humaine (élicitation, ou MRTR en 2026-07-28) des actions destructives, rechargement du pare-feu confirmé et précédé d'une sauvegarde.
- **MCP 2026-07-28** (dernière révision) et compatibilité 2025-06-18 / 2025-11-25 : voir [Protocole MCP](#protocole-mcp).

## Outils

| Outil | Rôle | Annotations |
|---|---|---|
| `list_kinds` | Types gérés : sans argument, modules et alias ; `module` et/ou `query` (mots) pour les fiches (opérations, toggle, apply, risque) ; aussi en resource `opnsense://kinds` | lecture |
| `search` | `search_*` paginé, lignes avec `uuid` | lecture |
| `get` | Objet par uuid (selects aplatis, `raw` possible) ; sans uuid pour un kind « settings » (réglages globaux en champs pointés) | lecture |
| `create` | Création (`dry_run`) ; **confirmation utilisateur** pour les types `critical_writes` | écriture |
| `update` | Patch partiel + **diff** (`dry_run`) ; kind « settings » : sans uuid, **confirmation utilisateur** | destructif, idempotent |
| `delete` | Suppression après **confirmation utilisateur** | destructif, idempotent |
| `toggle` | Activer / désactiver | écriture |
| `apply` | `reconfigure` du service (applique **tout** ce qui est en attente dans le module) ; **confirmation utilisateur** pour tout type qui a quelque chose à appliquer, **renforcée** (`apply_risk: critical`) pour pare-feu et NAT, interfaces, routes et passerelles, VPN ; pare-feu et NAT : confirmation → sauvegarde → `firewall/filter/apply` → vérification que l'API répond | destructif, non idempotent |
| `service_status` / `service_control` | Services (`stop` et `restart` confirmés par l'utilisateur) | lecture / destructif |
| `wireguard_status`, `system_status` | État sans secrets | lecture |
| `find_endpoints` / `api_get` | Catalogue des 2480 endpoints (26.7.11 ; mots-clés, outil utilisable par endpoint : `usable_with`) et lecture GET générique sûre (dont journal et états du pare-feu, ressources système, statistiques Unbound) | lecture |
| `api_search` | Recherche POST générique en lecture : `search*`/`query*` du catalogue (états pf, règles de tous les modules…) et journaux `diagnostics/log/<module>/<scope>` ; pages serveur de 50 lignes, `filters` scalaires, secrets masqués | lecture |
| `action` | Action hors CRUD classée par risque : `none` (exécutée), `confirm` (confirmation), `critical` (confirmation renforcée), `forbidden` (arrêt, réglages d'usine, effacement de journaux, sauvegardes…) ; sauvegarde avant toute action confirmée ; `dry_run` donne le niveau ; renvoie vers les outils de kind pour le CRUD et l'apply | destructif, non idempotent |

**Kinds** : un par collection de chaque contrôleur CRUD (`ApiMutableModelControllerBase`) d'OPNsense 26.7.11 et des plugins, id `module.controller.noun` (`firewall.d_nat.rule`, `unbound.settings.forward`, `haproxy.settings.backend`, `routes.routes.route`…), générés dans `data/opnsense_models.json` puis ajustés à la main (`src/domain/overrides.rs`). Les ids historiques restent acceptés comme alias : `kea.subnet`, `kea.reservation`, `kea.lease`, `unbound.host_override`, `unbound.host_alias`, `wireguard.client`, `wireguard.server`, `firewall.alias`, `firewall.rule`, `core.service` (et `firewall.d_nat`, `unbound.forward`, `dnsmasq.host`, `kea.option`, `routes.static`, `routing.gateway`…). Le module `auth` (comptes, clés d'API) n'est jamais exposé.

**Resources** : `opnsense://kinds`, `opnsense://status/system`, `opnsense://status/services`, `opnsense://status/wireguard`, `opnsense://kea/leases` (500 baux au plus, `truncated: true` au-delà).

Les arguments des outils refusent les champs inconnus et déclarent leurs bornes (`page` ≥ 1, `rows` 1–500, `limit` 1–500, `uuid` au format 8-4-4-4-12 pour les écritures) ; un argument invalide revient en erreur d'outil (`isError`) que l'agent peut corriger.

**Prompts** : `add-device`, `publish-service`, `wireguard-peer`, `rotate-psk`.

### Domaine système

Vérifié contre le source d'OPNsense 26.7.11 (`src/domain/overrides/system.rs`).

| Famille | Kinds (alias) | Particularités |
|---|---|---|
| Interfaces | `interfaces.vlan`, `.lagg`, `.bridge`, `.gif`, `.gre`, `.loopback`, `.vxlan`, `.vip` (ids `interfaces.<x>_settings.item`), `interfaces.assignment.item` ; `interfaces.overview` (lecture seule) | create/update confirmés ; apply **critique** (coupure de l'interface) |
| Routes et passerelles | `routes.static`, `routing.gateway`, `routing.gateway_group` | apply critique ; passerelles dynamiques (uuid = nom) en lecture seule ; suppression refusée par OPNsense si la passerelle est utilisée ; état : `api_get routes/gateway/status` |
| Cron, syslog, monit | `cron.job`, `syslog.destination`, `monit.service`, `monit.test`, `monit.alert` | tâches cron d'un service (origin ≠ cron) : command et parameters réinjectés à chaque update, suppression refusée |
| Trust | `trust.ca`, `trust.cert` | écritures confirmées et effectives sans apply ; clés privées masquées (`prv`, `prv_payload`) ; `generate_file` (export de clé, PKCS#12) **interdit** |
| Tunables | `core.tunable` | écritures confirmées, apply critique |
| Services | `dyndns.account`, `wol.host`, `captiveportal.zone`, `ids.policy`, `ids.policy_rule`, `ids.user_rule`, `trafficshaper.pipe` / `.queue` / `.rule` ; `ids.rule` (règles installées) et `ids.alert` en lecture seule | ajustement d'une règle installée : `action ids/settings/set_rule` ou `toggle_rule` (confirmées) |
| Réglages globaux | `syslog.settings`, `monit.settings`, `interfaces.settings`, `trust.settings`, `ids.settings`, `core.hasync`, `hostdiscovery.settings`, `dyndns.settings` | kinds « settings » : `get` et `update` **sans uuid**, champs pointés (`general.enabled`), collections résumées (gérées par leur kind) ; tout set est confirmé par l'humain avec le diff ; clé inconnue refusée |

- **Firmware** (`action`) : `check`, `status`, `changelog` sans confirmation ; `update`, `upgrade`, `reboot`, `set` (miroir) en **critical** ; `poweroff` interdit. Lectures : `api_get core/firmware/info`, `upgradestatus`.
- **Sauvegardes** : `api_get core/backup/backups/this` (liste) et `core/backup/diff/this/<a>/<b>` (diff **masqué** ligne par ligne : contenu des éléments XML secrets → `<set>`, PEM et clés base64) ; téléchargement toujours refusé ; `core/backup/revert_backup` en **critical** (sauvegarde locale prise avant).
- **Diagnostics** (`api_get`) : `diagnostics/activity/get_activity`, `diagnostics/system/{memory,system_disk,system_temperature,system_resources…}`, `interfaces/overview/interfaces_info`.
- **Interdits** : effacement des journaux (`syslog/service/reset`, `ids/service/drop_alert_log`), historique des graphes, génération de vouchers du portail captif, authentification des clients du portail.

## Protocole MCP

| Révision du client | Démarrage | Confirmations humaines | Opérations longues |
|---|---|---|---|
| `2025-06-18`, `2025-11-25` | `initialize` | élicitation (requête serveur → client, 45 s) | appel bloquant |
| `2026-07-28` | `server/discover` puis `_meta` par requête (stdio, ou Streamable HTTP **sans session**) | **MRTR** : `InputRequiredResult` (élicitation « confirm » + `requestState`), puis nouvel appel avec `inputResponses` | extension **Tasks** si le client la déclare |

- Le serveur annonce `2026-07-28` ; un client qui fait encore `initialize` obtient au plus `2025-11-25` (la révision 2026 n'a plus de poignée de main).
- **MRTR** (`delete`, `toggle`, `create`/`update` des types critiques, `apply`, `action` confirm/critical, `service_control` stop/restart) : le premier appel ne modifie rien et renvoie la question ; le `requestState` est signé (HMAC-SHA256, clé aléatoire tirée au démarrage), lié à l'outil, aux arguments exacts et au message montré à l'humain, valable 2 minutes et à usage unique. Un jeton absent, falsifié, expiré, rejoué ou émis pour une autre opération ne vaut jamais accord : la question est reposée. Le verrou d'écriture n'est plus tenu pendant que l'humain réfléchit : l'opération est entièrement rejouée (et l'état relu) au second tour.
- **Tasks** (SEP-2663, `io.modelcontextprotocol/tasks`) : si le client déclare l'extension, `apply` (rechargement, sauvegarde, sonde du pare-feu), `action` (hors `dry_run`) et `service_control` répondent `CreateTaskResult` ; suivi par `tasks/get` (`notifications/tasks` au mieux sur une session), confirmation **dans** la tâche (`input_required` → `tasks/update`), `tasks/cancel` avant l'accord = rien n'est appliqué.
- Outils avec `title` lisible ; `serverInfo` avec titre, description, site et icône SVG embarquée.

### Notifications et abonnements

- **Progression** (`notifications/progress`, si la requête porte un `progressToken`) pour `apply` (confirmation → sauvegarde → rechargement ; pare-feu : une étape par sonde de l'API ; aussi quand `apply` tourne en tâche, sur le `progressToken` de l'appel d'origine) et `delete` (confirmation → revérification → sauvegarde → suppression).
- **Journal MCP** (`notifications/message`, logger `opnsense-mcp`) pour les étapes notables : sauvegarde prise (`info`), configuration appliquée ou objet supprimé (`notice`), API injoignable après rechargement (`warning`), échec (`error`). Envoyé seulement si le client le demande : `logging/setLevel` (≤ 2025-11-25) ou `_meta.io.modelcontextprotocol/logLevel` de la requête (2026-07-28). Messages repassés par le masquage : ni secret ni contenu de `config.xml`.
- **Abonnements** aux resources `opnsense://status/wireguard`, `opnsense://kea/leases` et `opnsense://status/services` : `resources/subscribe`/`unsubscribe` (≤ 2025-11-25) ou `subscriptions/listen` avec `resourceSubscriptions` (2026-07-28), puis `notifications/resources/updated` à chaque changement. OPNsense n'émettant aucun événement, le serveur sonde la resource (`OPNSENSE_POLL_SECS`) **uniquement tant qu'elle a un abonné** (une sonde par resource, partagée entre sessions), compare l'empreinte du contenu masqué (compteurs d'octets WireGuard et renouvellements de baux ignorés), espace ses lectures en cas d'erreur (×2 jusqu'à 15 min) et s'arrête au désabonnement ou à la fin de la session. Les autres resources ne sont pas observables (`invalid params`). `listChanged` n'est pas déclaré : les listes d'outils, de prompts et de resources sont fixes.

## Configuration

| Variable | Rôle | Défaut |
|---|---|---|
| `OPNSENSE_URL` | URL d'OPNsense | requis |
| `OPNSENSE_API_KEY` / `OPNSENSE_API_SECRET` | Identifiants API (jamais journalisés ; `--api-secret` en argument est déprécié) | requis |
| `OPNSENSE_CA_CERT` | CA PEM (un ou plusieurs certificats) : **seul** ce CA est accepté, sans repli sur les racines publiques | — |
| `OPNSENSE_INSECURE` | Désactive la vérification TLS (déconseillé, avertissement au démarrage ; refusé avec `OPNSENSE_CA_CERT`) | `false` |
| `OPNSENSE_TIMEOUT_SECS` | Délai maximal d'une requête (connexion : 5 s au plus) | `30` |
| `OPNSENSE_POLL_SECS` | Intervalle des sondes des resources abonnées (au moins 10 s ; aucune sonde sans abonné) | `30` |
| `OPNSENSE_ALLOW_WRITES` | Autorise les écritures | `false` |
| `OPNSENSE_BACKUP_DIR` / `OPNSENSE_BACKUP_KEEP` | Sauvegardes `config.xml` avant écriture | `%LOCALAPPDATA%/opnsense-mcp/backups`, 30 |
| `OPNSENSE_REDACT_PUBKEYS` | Masque aussi les clés publiques | `false` |
| `OPNSENSE_SKIP_CONFIRMATION` | Désactive les confirmations (élicitation, MRTR, tâches) pour les clients sans support — décision de l'utilisateur | `false` |
| `MCP_TRANSPORT` | `stdio` ou `http` | `stdio` |
| `MCP_BIND` / `MCP_HTTP_TOKEN` | HTTP : boucle locale **obligatoire**, jeton aléatoire ≥ 32 caractères (≥ 10 caractères distincts) obligatoire ; `--http-token` en argument est déprécié | `127.0.0.1:8765` |
| `MCP_ALLOWED_ORIGINS` | HTTP : origines navigateur autorisées (virgules, ex. `http://localhost:6274`) ; par défaut toute requête portant un en-tête `Origin` est refusée (403) | — |
| `OPNSENSE_MCP_LOG` | Filtre de logs (stderr) | `info` |

Les booléens acceptent `1/0`, `true/false`, `yes/no`, `on/off`.

Client HTTP vers OPNsense : `https` obligatoire (sauf boucle locale), URL sans identifiants (`user:pass@` refusé), aucune redirection suivie (les identifiants Basic ne quittent jamais l'hôte configuré), réponses JSON plafonnées à 4 Mio, un seul nouvel essai pour un GET en échec de connexion (jamais pour un POST).

Exemple Claude Code (`.mcp.json`) :

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "C:/tools/opnsense-mcp.exe",
      "env": {
        "OPNSENSE_URL": "https://192.168.1.1",
        "OPNSENSE_API_KEY": "...",
        "OPNSENSE_API_SECRET": "...",
        "OPNSENSE_CA_CERT": "C:/tools/opnsense-ca.pem"
      }
    }
  }
}
```

Instance partagée en HTTP : `opnsense-mcp --transport http` avec `MCP_HTTP_TOKEN` (ex. `openssl rand -hex 32`), puis client sur `http://127.0.0.1:8765/mcp` avec l'en-tête `Authorization: Bearer <jeton>`. Les clients non navigateurs n'envoient pas d'en-tête `Origin` ; pour un client web (inspecteur MCP…), déclarer son origine dans `MCP_ALLOWED_ORIGINS`.

## Architecture

```
src/
  config.rs          CLI/env, SecretString (Debug masqué)
  opnsense/          port OpnsenseApi + HttpClient (reqwest/rustls), ApiPath validé, détection des échecs « HTTP 200 »
  domain/            pur et testé : catalogue et politique de lecture, registre des kinds (kinds.rs, généré + overrides.rs),
                     classement des actions (actions.rs), masquage des secrets, aplatissement/diff
  backup.rs          sauvegarde locale avec rotation (contenu jamais renvoyé)
  app/               cas d'usage et règles de sécurité (lecture seule, sauvegarde, confirmation)
  mcp/               adaptateur rmcp : outils, resources, prompts, transport HTTP ;
                     confirm.rs (élicitation 2025-x), mrtr.rs (MRTR 2026-07-28), tasks.rs (SEP-2663), metadata.rs (titres, icône)
    events/          progression, journal MCP, abonnements (sondes partagées, empreintes, retour arrière)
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
git clone --depth 1 https://github.com/opnsense/docs /tmp/opnsense-docs   # puis collect_api_endpoints.py sur les deux sources
cargo run --example gen_catalog -- /tmp/opnsense-docs > data/opnsense_endpoints.json
cargo run --example gen_models -- /tmp/src-opnsense/core /tmp/src-opnsense/plugins 26.7.11 > data/opnsense_models.json
```

## CI/CD

| Workflow | Rôle |
|---|---|
| `ci.yml` | fmt, clippy, tests Linux/Windows/macOS, couverture (cargo-llvm-cov, ≥ 60 %), cargo-deny ; job agrégé `ci-success` (seul check requis sur `main`) |
| `release-please.yml` | Tient à jour une PR de release (version + `CHANGELOG.md`) à partir des [commits conventionnels](https://www.conventionalcommits.org) ; sa fusion crée le tag et la release GitHub puis appelle `release.yml` |
| `release.yml` | Binaires Windows/Linux/macOS (x86_64 + arm64), sommes SHA-256, attestation de provenance, attachés à la release |
| `dependabot.yml` + `dependabot-automerge.yml` | Mises à jour hebdomadaires groupées (crates et actions épinglées par SHA) ; **auto-merge** des correctifs/mineures dès que `ci-success` est vert, majeures en revue manuelle |

Toolchain : Rust **1.100** (`rust-toolchain.toml`), aussi version minimale (`rust-version`).

Vérifier un binaire : `gh attestation verify opnsense-mcp-<cible> --repo FiveElements/opnsense-mcp`.
