# opnsense-mcp — conception

## Principes
- **Peu d'outils, paramétrés par `kind`** (13 outils) plutôt qu'un outil par endpoint (2 471 dans l'API OPNsense).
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
- Enveloppes : `subnet4`, `reservation`, `host` (host_override), `alias` (host_alias et alias de pare-feu), `client`, `server`, `rule`.
- Kea n'a pas d'action toggle ; WireGuard `toggle_client|server/{uuid}/{0|1}`.
- Pare-feu : plus de `savepoint`/`cancel_rollback`/`revert` ; `firewall/filter/apply` recharge simplement. D'où : confirmation **avant**, sauvegarde, apply, vérification que l'API répond.
- `search_rule` mêle règles utilisateur et règles automatiques/legacy (`is_automatic`, `legacy`) : ces dernières sont en lecture seule (paramètre `scope`).
- `wireguard/service/show` : un pair runtime sans `name` n'existe plus en configuration → changement en attente d'apply.
- `core/backup/download/this` renvoie la dernière révision de `/conf/backup`.
- `core/backup/backups/this` → `{items:[{id, time, time_iso, username, description, filesize}]}` (5 plus récentes, `id` = nom
  de fichier de la révision) ; `core/backup/diff/this/{a}/{b}` → `{items:[lignes de diff unifié]}` du `config.xml` **brut**.
- Bug 26.7.11 : une réponse de plus d'environ 64 Ko est servie en chunked corrompu → toute recherche est paginée par 50 lignes
  (`search`, empreintes, vérifications, listes internes).

## Sûreté transactionnelle des écritures (`app/changeset`)
Inspirée de `mechubsec/rustopnsmcp` (MIT). OPNsense n'a ni candidate ni point de retour : `add/set/del_*` écrivent `config.xml`
tout de suite, seul `apply` charge. Les écritures non appliquées sont regroupées par **cible d'apply** (`apply_label` :
`kea/service/reconfigure` couvre `kea.subnet` et `kea.reservation`) dans un *changeset* (en mémoire, sous `write_lock`). L'API
du service reste générique : tout passe par `&'static KindSpec` (`crud_path`, `search_path`, `body_key`, `separator`).
- **Sauvegarde de référence** : la sauvegarde prise avant la première écriture non appliquée, avec la révision OPNsense en vigueur
  (`BackupRecord.revision`, lue dans `core/backup/backups/this`) ; protégée de la rotation (`BackupStore::pin`, marqueur
  `<fichier>.keep` sur disque, respecté par toutes les instances) jusqu'à un apply réussi ou un rollback complet.
- **Dérive** (`fingerprint`) : avant la première écriture d'un type, sa collection est lue en entier par pages de 50 (lecture
  incomplète — lignes ≠ `total` ou `total` absent — refusée : l'écriture n'a pas lieu), chaque ligne mise en forme canonique (clés
  triées, champs volatils retirés au premier niveau : `current_items`, `last_updated`, `eval_match`/`eval_nomatch`,
  `in_|out_` `block|pass` `_*`, `%*`, `sort_*`) et hachée en SHA-256 ; seuls les hachages sont gardés. À l'apply, la
  collection relue doit être celle de départ modifiée par nos seules mutations (créés présents, supprimés absents, modifiés libres,
  issues inconnues tolérées) ; sinon `refused_stale` sans rien écrire ni charger, avec la liste `drift` et les empreintes.
  `apply(accept_drift=true)` charge quand même, après avoir montré la dérive à l'humain dans la confirmation. Contrôle refait
  après l'accord (l'humain peut mettre des minutes à répondre).
  **Limite** : un changement GUI enregistré mais non appliqué **avant** notre première écriture fait partie de l'état de départ et
  sera chargé. Il est signalé (`warnings`, et dans la question posée à l'humain) quand la révision de départ date de moins de 24 h
  et vient d'un autre compte que celui du MCP (appris de la révision créée par sa première écriture). Les révisions d'autres
  comptes postérieures à la référence sont listées à l'apply (`foreign_revisions`, 5 révisions visibles au plus). Faux positif
  connu : une écriture qui change le libellé affiché dans une autre collection de la même cible (ex. CIDR d'un subnet vu
  depuis les réservations) est vue comme une dérive.
- **Pre-images et rollback** : avant chaque update/toggle/delete, l'objet brut (`get_*`, secrets compris, en mémoire
  seulement, `Debug` masqué, jamais sérialisé ni journalisé) ; après un create, l'uuid ; pour la suppression d'une surcharge
  d'hôte Unbound, les alias supprimés en cascade. Si l'apply est refusé, si un write d'un lot échoue, ou sur `rollback_pending`,
  les mutations sont rejouées en ordre inverse : `del` des créés, `set` de l'ancienne valeur (selects aplatis), `add` des
  supprimés (**nouvel uuid** : les références par uuid ailleurs ne sont pas réparées, sauf les alias Unbound rattachés au nouveau
  parent). Aucun apply après rollback. La sauvegarde de référence reste le filet de dernier recours.
- **États** : `applied`, `partial` (write d'un lot en échec, précédents défaits), `not_loaded` (apply refusé par OPNsense,
  tout défait), `partial_rollback_failed` (un rejeu a échoué : les mutations concernées restent en attente, référence toujours
  protégée), `refused_stale`, `indeterminate` (réponse de l'apply perdue : rien n'est défait ni relancé), `api_unreachable`
  (pare-feu). Chaque mutation : `succeeded` / `failed` / `not_attempted` / `indeterminate`, et son `rollback`.
- **Erreurs indéterminées** (`ApiError::is_indeterminate`) : après un POST d'écriture, délai dépassé ou corps interrompu
  (`Interrupted`), réponse illisible ou trop grande (`Decode`) et 502/503/504 ne valent pas échec : l'objet est relu (update :
  champs envoyés vs pre-image ; toggle : `enabled` ; delete : existence ; create : collection relue comparée aux uuid connus,
  départage par les champs envoyés) avant toute autre action. Résultat : écriture confirmée (avertissement), `NotApplied`
  (vérifié absent, nouvel essai possible) ou `Indeterminate` (enregistrée comme incertaine, prise en compte par la dérive et le
  rollback). Aucun POST n'est retenté. `Connect` (rien n'est parti) et tout refus explicite (validations, 4xx, 500) sont des
  échecs certains.
- **Une cible par apply** : l'apply liste les autres cibles en attente (`pending_targets`, aussi dans la question) ; un lot
  (`OpnsenseService::transaction`, une seule confirmation pour tout le lot) est refusé s'il vise plusieurs cibles ou si des
  écritures non appliquées existent déjà.
- **Diff** : `core/backup/diff/this/{référence}/{actuelle}` dans la réponse d'apply ou d'échec (`config_diff`), masqué ligne par
  ligne (valeur des balises secrètes, y compris sur plusieurs lignes, puis PEM/clés base64), 400 lignes au plus.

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
- **Tasks** (SEP-2663) : `apply` et `service_control` deviennent des tâches (`TaskManager` de rmcp, TTL 10 min, sondage 500 ms) quand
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
- Outils MCP pour `transaction` (lot) et `rollback_pending` (déjà dans le service, non exposés).
- Champ unique par kind (registre) pour retrouver un create indéterminé sans relire toute la collection.
- Kinds supplémentaires : routes/passerelles, Unbound forward/dnsbl, Kea DHCPv6, NAT.
