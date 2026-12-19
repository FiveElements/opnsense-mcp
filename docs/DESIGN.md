# opnsense-mcp — conception

## Principes
- **Peu d'outils, paramétrés par `kind`** (16 outils) plutôt qu'un outil par endpoint (2 480 dans l'API OPNsense 26.7.11).
- **Les kinds sont des données** : générés depuis le code d'OPNsense, ajustés par une table de surcharges (voir plus bas).
- **Sûr par défaut** : lecture seule, secrets masqués côté serveur, sauvegarde locale avant toute écriture,
  dry-run/diff, confirmation de l'humain (élicitation MCP) pour les actions destructives.
- **Erreurs fidèles** : les `validations` OPNsense sont renvoyées champ par champ ; un HTTP 200 `{"result":"failed"}` est une erreur.
- **Empreinte minimale** : binaire unique (~8 Mo), ~7 Mo de mémoire, aucun appel réseau au démarrage.

## Couches
`mcp` (adaptateur rmcp) → `app` (cas d'usage, règles de sécurité) → `domain` (pur : catalogue, kinds, masquage, diff) et `opnsense` (client HTTP).
`app` ne dépend que de traits (`OpnsenseApi`, `BackupStore`, `Confirmer`, `ProgressSink`), d'où des tests rapides avec doublures.
`ProgressSink` (implémentation vide `NoProgress` par défaut) reçoit les étapes et événements notables d'`apply`/`delete` ;
`mcp/events` le traduit en `notifications/progress` et `notifications/message`, sans que `app` dépende de rmcp.

## Faits API OPNsense 26.7 (vérifiés dans le source 26.7.11 et sur une instance réelle)
- Recherche : POST JSON `{current,rowCount,searchPhrase}` → `{rows,total,rowCount,current}` ; `kea/leases4/search` hérite du contrôleur abstrait `leases`.
- Enveloppes : premier argument de `getBase`/`addBase`/`setBase` (`subnet4`, `reservation`, `host`, `alias`, `dot` pour les forwards
  Unbound, `blocklist` pour la DNSBL, `gateway_item`…), relevées par le générateur.
- Kea, dnsmasq et de nombreux plugins n'ont pas de toggle ; `toggle_x/{uuid}/{0|1}` en général, bascule seule (`toggle_x/{uuid}`)
  quand l'action n'a pas de second paramètre, et **sens inversé** sur `firewall/d_nat/toggle_rule/{uuid}/{disabled}` (1 = désactiver).
- Formes particulières : `routes/routes/{search,get,add,set,del,toggle}route` sans underscore, recherches au pluriel
  (`cron/settings/search_jobs`, `haproxy/settings/search_backends`), `unbound/settings/*_dot` routés par `__call` vers `*Forward`,
  lecteur de journaux `diagnostics/log/<module>/<scope>` (`__call` : POST paginé ; `/clear` efface).
- NAT (`d_nat`, `source_nat`, `one_to_one`, `npt`) hérite de `FilterBaseController` : son `apply` est le rechargement pf du
  filtre (`Apply::FirewallReload`) ; `search_rule` y mêle aussi des règles automatiques (`is_automatic`, uuid `automatic_…`).
- Pare-feu : plus de `savepoint`/`cancel_rollback`/`revert` ; `firewall/filter/apply` recharge simplement. D'où : confirmation **avant**, sauvegarde, apply, vérification que l'API répond.
- `search_rule` mêle règles utilisateur et règles automatiques/legacy (`is_automatic`, `legacy`) : ces dernières sont en lecture seule (paramètre `scope`).
- `wireguard/service/show` : un pair runtime sans `name` n'existe plus en configuration → changement en attente d'apply.
- `core/backup/download/this` renvoie la dernière révision de `/conf/backup`.

## Registre générique des kinds (`domain/kinds.rs`)
- **Génération** (`examples/gen_models.rs`, lancé à la main, sortie committée dans `data/opnsense_models.json`) : lit les contrôleurs
  `Api/*.php` de opnsense/core et opnsense/plugins au tag 26.7.11. Pour chaque classe concrète qui hérite
  d'`ApiMutableModelControllerBase` (classes de base locales comprises, ex. `QuaggaControllerBase`), les actions sont groupées par
  nom (`getHostOverrideAction` → `get_host_override`, noun `host_override`) ; un groupe devient un kind s'il a un `get` à paramètre
  qui appelle `getBase` (ou l'ancien style `getNodeByReference` + `array("clé" => …getNodes())`) et un `add` ou un `set`. Un verbe
  sans action du même nom est retrouvé par le chemin du modèle (`searchBase('jobs.job')` → `search_jobs`). On relève aussi :
  sens du toggle (2e paramètre `$disabled` = inversé, absent = bascule), application (`apply` hérité de `FilterBaseController` →
  rechargement pf ; sinon `reconfigure` du contrôleur ; sinon `reconfigure` du contrôleur `service` du module), champs secrets
  (`PasswordField` ou nom reconnu par le `Redactor`) et séparateurs de liste autres que la virgule (`AliasContentField`,
  `<FieldSeparator>`), lus dans le XML du modèle. Chaque commande est vérifiée dans le catalogue embarqué. 208 kinds en 26.7.11.
- **Chargement** : `Registry::embedded()` (`OnceLock`) construit les `KindSpec` (chaînes possédées, références `'static`) :
  kinds générés hors `DENIED_MODULES` (`auth`) et `DENIED_KINDS`, puis kinds manuels (`MANUAL` : baux Kea/dnsmasq, services,
  `unbound.settings.dot`), puis surcharges (`OVERRIDES`). Doublon d'id ou d'alias, ou surcharge d'un id inconnu = échec (testé).
  `KindId` est une référence copiable vers un `KindSpec` du registre, (dé)sérialisée par son id ; les alias sont acceptés en entrée,
  l'id canonique est renvoyé en sortie. Le schéma JSON est une chaîne à motif, sans énumération (le registre est trop grand).
- **Risque → confirmation** (`KindSpec::derive_risk`) : tout type qui a un apply demande une confirmation ; `apply_risk = critical`
  (message « OPÉRATION CRITIQUE ») pour `CRITICAL_APPLY_MODULES` (pare-feu et NAT, interfaces, routes, passerelles, IPsec, OpenVPN,
  WireGuard, FRR, autres VPN) et pour tout `FirewallReload` ; `critical_writes` (create/update/toggle confirmés) pour
  `CRITICAL_WRITE_MODULES` (interfaces, routes, routing, trust) et par surcharge (Kea subnet et peer, WireGuard server, NAT, ACL
  Unbound, plages dnsmasq…). Delete est toujours confirmé ; désactiver ou basculer aussi.
- **Comportements génériques du service** (aucun test sur l'identité d'un kind dans `app/service.rs`) : `system_rows` (lignes
  générées en lecture seule, paramètre `scope`), `cascade` (compte des objets supprimés avec l'objet, cité dans la confirmation),
  `preserve_fields` (champs réinjectés quand le contrôleur les remettrait à vide), `secret_fields` (masqués en plus des noms
  reconnus, y compris dans les diffs), séparateurs par champ, toggle `Flip`/`Target`/`Inverted`.
- **Domaines** : chaque domaine a son fichier `domain/overrides/<domaine>.rs` qui expose un `Domain` (surcharges, kinds
  manuels, kinds « settings », règles d'action), enregistré par une ligne dans `overrides::DOMAINS`. Le registre
  enchaîne la table centrale puis les domaines ; les règles d'action des domaines passent **avant** `actions::RULES`.
- **Surcharger un kind** (`domain/overrides.rs` ou le fichier du domaine) : ajouter
  `Override { champ: valeur, ..Override::new("module.controller.noun") }` à `OVERRIDES`. Champs : `aliases`, `description`,
  `apply_risk`, `critical_writes`, `separators`, `secret_fields`, `system_rows`, `toggle_mode`, `cascade`, `preserve_fields`,
  `read_only`, `apply_none`, `notes` (montrées dans `list_kinds`). Un type sans contrôleur CRUD détectable s'ajoute dans
  `MANUAL` ; un type à retirer dans `DENIED_KINDS`. Le test `every_endpoint_exists_in_catalog` vérifie chaque chemin. Un
  comportement nouveau se code une fois dans le service, piloté par un champ de `KindSpec`, jamais par un id.
- **Découverte** : `list_kinds` sans argument renvoie les modules (nombre de types) et les alias ; avec `module` et/ou `query`
  (tous les mots dans l'id, les alias ou la description), des fiches limitées à `limit` (50 par défaut, 200 au plus).

## Kinds « settings » (modèle unique)
- Contrôleurs dont `get`/`set` (hérités d'`ApiMutableModelControllerBase`) lisent et écrivent tout le modèle, enveloppé
  dans `internalModelName` (`syslog`, `monit`, `settings`, `trust`, `ids`, `hasync`, `hostdiscovery`, `ddclient`).
  Déclarés par `SettingsKind` (`KindSpec::singleton`), sans search/add/del/toggle ; `critical_writes` toujours vrai.
- **Lecture** (`get` sans uuid) : selects aplatis, feuilles en champs pointés (`general.enabled`), secrets masqués ;
  les collections (objets dont toutes les clés sont des uuid, ou listes) sont retirées et comptées (`collections`) :
  elles ont leur propre kind. `raw` = forme OPNsense sans les collections.
- **Écriture** (`update` sans uuid) : patch pointé normalisé comme un patch d'objet ; **toute clé absente des champs lus
  est refusée** (`BaseField::setNodes` d'OPNsense ignore une clé inconnue mais **crée un élément** pour une clé inconnue
  d'une collection) ; diff (secrets toujours « modifiés ») ; confirmation de l'humain avec le diff (élicitation ou MRTR,
  message déterministe) ; sauvegarde ; `set` avec le corps imbriqué (`{"syslog": {"general": {"enabled": "0"}}}`),
  que `setNodes` applique partiellement. Puis `apply` du module, confirmé comme les autres.
- Outils MCP : `uuid` devient optionnel dans `get` et `update` ; obligatoire (et validé) pour les autres kinds,
  refusé pour un kind settings.

## Lectures et actions génériques
- **Catalogue** (`data/opnsense_endpoints.json`) : régénéré au tag 26.7.11 en lançant le collecteur de opnsense/docs sur les sources
  du tag (la documentation publiée suit la branche de développement), plus les `__call` connus (`SUPPLEMENT` de
  `gen_catalog.rs`) ; le `_` initial que le collecteur ajoute aux méthodes en majuscule (`_rolling`) est retiré. Les contrôleurs
  NAT héritent des endpoints abstraits de `filter_base` (`INHERITED`).
- **Sauvegardes** : le contrôleur `core/backup` reste exclu, sauf `READ_EXCEPTIONS` : `backups` (liste),
  `providers` et `diff`. Le diff (`{"items": [lignes]}`, échappées en HTML, config.xml brut) passe par
  `Redactor::redact_config_diff` : décodage, contenu des éléments XML dont le nom est secret remplacé par `<set>`/`<empty>`
  (y compris sur plusieurs lignes), puis masquage des PEM et clés base64. `download` et `delete_backup` restent refusés ;
  `revert_backup` est une action critique. Limite : un diff de plus de ~64 Ko est servi corrompu par OPNsense (non paginable).
- **`api_get`** : préfixes de lecture, plus `READ_PATHS` (journal, états et statistiques pf, ressources système, statistiques Unbound,
  diagnostics FRR, état des interfaces…). Restent refusés : flux SSE, exports CSV ou porteurs de secrets, contenu de trafic, cache DNS.
- **`api_search`** : POST sur `search*`/`query*` acceptant POST, et `diagnostics/log/<module>/<scope>` (un seul argument : ni
  `clear`, ni `export`, ni `live`). Mêmes refus qu'`api_get`. Corps : pagination imposée par le serveur (`rowCount` = 50 par
  requête, à cause des réponses chunked corrompues au-delà de ~64 Ko) et `filters` (16 au plus, noms simples, scalaires ou listes de
  scalaires, sans écraser `current`/`rowCount`/`searchPhrase`/`sort`).
- **`action`** (`domain/actions.rs`) : refus si l'endpoint est absent du catalogue ; `forbidden` pour les flux et l'effacement
  des journaux ; puis table `RULES` (première règle qui correspond, `*` = segment quelconque) ; puis `forbidden` pour les
  endpoints exclus des lectures (auth, sauvegardes, générateurs de clés) ; puis renvoi vers les outils de kind (CRUD et apply d'un
  type connu : l'apply du pare-feu garde ainsi ses sondes) et vers `api_get`/`api_search` (lectures) ; sinon `critical` dans un
  module critique, `confirm` ailleurs. `core/service/*` est interdit (passer par `service_control` et sa liste de services
  protégés). Exécution : classement (sans effet), `dry_run`, écritures autorisées, verrou, **confirmation avant tout effet**,
  sauvegarde (confirm/critical), appel (POST, ou GET pour les endpoints GET seulement, sans corps), réponse masquée.

## Protocole MCP (rmcp 3.16)
- Annoncé : `2026-07-28` (`ProtocolVersion::LATEST`), toutes les révisions connues acceptées. `initialize` n'existe plus en 2026 :
  rmcp redescend la poignée de main à `2025-11-25` (`LATEST_WITH_INITIALIZE`) ; un client 2026 démarre par `server/discover` et porte
  version et capacités dans le `_meta` de chaque requête. En Streamable HTTP, rmcp sert ces requêtes **sans session**
  (une instance de serveur clonée par requête) : tout état partagé (clé MRTR, accords consommés, tâches) vit derrière des `Arc`.
- **Confirmations**, abstraction `app::Confirmer` inchangée et indépendante du transport. Contrat : toute confirmation précède le
  premier effet de bord ; la réponse `Confirmation::Deferred` arrête l'opération (`ServiceError::ConfirmationPending`) sans rien modifier.
  L'adaptateur choisit par appel (`mcp::mrtr::Gate`) :
  - 2025-06-18 / 2025-11-25 : `PeerConfirmer` (élicitation, requête serveur → client) ;
  - 2026-07-28 : `MrtrConfirmer`. Premier tour : `Deferred` + `InputRequiredResult` (clé `confirm`, formulaire booléen) et
    `requestState` = `RequestStateCodec` (HMAC-SHA256, clé de 256 bits tirée au démarrage) portant un nonce, scellé avec TTL 120 s et
    les données associées `domaine ‖ outil ‖ arguments canoniques (clés triées) ‖ message`. Second tour : la question recalculée par
    le service doit ouvrir le jeton (même outil, mêmes arguments, même objet résumé, même diff de champs), le nonce est consommé
    (registre en mémoire purgé à expiration) et seul `accept` + `confirm: true` vaut accord. Tout échec repose la question.
    Les arguments sont capturés par l'extracteur `ToolRound`, déclaré avant `Parameters` (qui les consomme) ;
  - client sans élicitation : refus (`Unavailable`) ; `OPNSENSE_SKIP_CONFIRMATION` : `AlwaysApprove`.
  Un agent ne peut pas forger l'accord : `inputResponses`/`requestState` sont des champs du protocole remplis par le client hôte
  (pas des arguments d'outil), le jeton est signé et lié à l'opération. Limite connue : un seul accord par appel (aucune opération
  n'en demande deux).
- **Tasks** (SEP-2663) : `apply`, `action` (hors `dry_run`) et `service_control` deviennent des tâches (`TaskManager` de rmcp, TTL 10 min, sondage 500 ms) quand
  le client déclare `io.modelcontextprotocol/tasks`. Confirmation dans la tâche (`TaskContext::request_input` → `input_required`,
  réponse par `tasks/update`, délai 120 s) ; `tasks/cancel` n'est honoré qu'avant l'accord (statut `cancelled`), jamais au milieu
  d'un rechargement. `notifications/tasks` : envoyées au mieux par un observateur de l'état ; rmcp 3.16 ne sait pas les router par
  `subscriptions/listen` (pas de filtre par tâche), donc elles n'arrivent que sur une session (stdio) — sinon `tasks/get`.
- **Métadonnées** : `title` de chaque outil, `serverInfo` (titre, description, site, icône SVG en `data:`). Pas d'`outputSchema` :
  les erreurs d'outil sont aussi en `structuredContent` (validations champ par champ) et plusieurs outils renvoient un JSON
  OPNsense libre ; un schéma de sortie ferait rejeter ces réponses par les clients qui le valident.

## Notifications et abonnements (`mcp/events`)
- **Progression** : uniquement si la requête porte un `progressToken` ; valeurs strictement croissantes, `total` connu
  (pare-feu : confirmation, sauvegarde, rechargement + une étape par sonde, l'étape finale saute les sondes inutiles).
  Avec MRTR, chaque tour est une requête distincte : le premier s'arrête avant toute étape (rien n'est notifié), le second
  porte toute la progression. En tâche (SEP-2663), l'observateur est pris sur la requête d'origine : son `progressToken`
  et son niveau de journal restent valables jusqu'au statut terminal (envoi au mieux : rien sans session HTTP).
- **Journal** : déprécié par SEP-2577 en 2026-07-28 mais toujours spécifié. Niveau = `_meta.io.modelcontextprotocol/logLevel`
  de la requête, sinon celui de `logging/setLevel` pour la session ; aucun message sans l'un ni l'autre (MUST NOT en
  2026-07-28, choix prudent avant). Textes sans contenu d'objet ni de `config.xml`, repassés par le `Redactor`.
- **Abonnements** : OPNsense n'a pas d'événements → `Watcher` sonde chaque resource observable (`status/wireguard`,
  `kea/leases`, `status/services`) tant qu'elle a au moins un abonné ; une sonde par URI partagée entre sessions
  (abonnés : session `resources/subscribe` ou flux `subscriptions/listen`). Première lecture = référence, puis
  notification quand l'empreinte (SipHash du JSON trié, sans compteurs WireGuard ni `expire`/`cltt` Kea) change.
  Erreur → retour arrière ×2 jusqu'à 15 min. Arrêt par `CancellationToken` : dernier désabonnement, annulation du
  `listen`, fin de session (l'état de session, créé par `for_session()` pour chaque session HTTP, libère ses abonnements),
  ou notification impossible (transport fermé).
- **listChanged** non déclaré : outils, prompts et resources sont fixes. `subscriptions/listen` n'accepte donc que
  `resourceSubscriptions` (filtré aux URI observables).
- Limites rmcp 3.16 : `resources/subscribe`, `unsubscribe` et `logging/setLevel` sont réservés au cycle de vie
  `initialize` (`-32601` sinon) et marqués dépréciés ; `subscriptions/listen` est réservé au cycle sans `initialize`
  (discover / 2026-07-28) ; `SubscriptionSink` refuse `notifications/message` et `progress` (par requête uniquement) ;
  `Peer` n'a pas d'identité comparable, d'où l'état de session porté par l'instance du serveur.

## Feuille de route
- `firewall_explain` : résoudre une ligne du journal (rid/label) vers sa règle, automatique comprise.
- Abonnements : passerelles/failover (`routes/gateway/status`) ; progression de create/update/toggle et de `service_control`.
- Audit des dernières modifications via `core/backup/backups/this`.
- Réglages généraux des autres domaines en kinds « settings » (mécanisme générique en place, déclarés par domaine ;
  à terme, détection par le générateur des `get`/`set` hérités).
- Surcharges fines par domaine (pare-feu/NAT, DNS/DHCP, système, VPN) : contrôles métier (port de la WebGUI sur le WAN,
  mode du NAT sortant, plages DHCP hors pool…), `MANUAL` pour les quelques contrôleurs à forme atypique (`bind/domain` à trois `add`,
  `proxy/settings` PAC enveloppé dans `pac`, `zerotier/network`, `core/snapshots`, `firewall/alias_util`).
