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
- Audit des dernières modifications via `core/backup/backups/this`.
- Kinds supplémentaires : routes/passerelles, Unbound forward/dnsbl, Kea DHCPv6, NAT.
