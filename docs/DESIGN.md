# opnsense-mcp — conception

## Principes
- **Peu d'outils, paramétrés par `kind`** (17 outils) plutôt qu'un outil par endpoint (2 480 dans l'API OPNsense 26.7.11).
- **Les kinds sont des données** : générés depuis le code d'OPNsense, ajustés par une table de surcharges (voir plus bas).
- **Sûr par défaut** : lecture seule, secrets masqués côté serveur, sauvegarde locale avant toute écriture,
  dry-run/diff, confirmation de l'humain (élicitation MCP) pour les actions destructives.
- **Erreurs fidèles** : les `validations` OPNsense sont renvoyées champ par champ ; un HTTP 200 `{"result":"failed"}` est une erreur.
- **Empreinte minimale** : binaire unique (environ 9,5 Mo ; 9,4 Mio mesurés en release Windows x86_64, LTO), ~7 Mo de mémoire, aucun appel réseau au démarrage.
- **Modèle de menace** : l'agent est non fiable et n'a ni shell ni accès aux fichiers sur l'hôte du serveur ; sans cette
  séparation, ni les confirmations ni le masquage ne tiennent (voir `SECURITY.md`). La signature MRTR prouve qu'une
  question vient du serveur, pas qu'un humain y a répondu.

## Couches
`mcp` (adaptateur rmcp) → `app` (cas d'usage, règles de sécurité) → `domain` (sans E/S : catalogue, kinds, masquage, diff) et `opnsense` (client HTTP).
Écarts connus : `domain` utilise les types valeur `opnsense::ApiPath` et `ApiError` (masquage des erreurs), `opnsense` utilise
`config::SecretString`.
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
- Pare-feu : plus de `savepoint`/`cancel_rollback`/`revert` ; `firewall/filter/apply` recharge simplement. D'où : confirmation **avant**, sauvegarde, apply, vérification que l'API répond (connexion neuve).
- `search_rule` mêle règles utilisateur et règles automatiques/legacy (`is_automatic`, `legacy`) : ces dernières sont en lecture seule (paramètre `scope`).
- `wireguard/service/show` : un pair runtime sans `name` n'existe plus en configuration → changement en attente d'apply.
- `core/backup/download/this` renvoie la dernière révision de `/conf/backup`.
- `core/backup/backups/this` → `{items:[{id, time, time_iso, username, description, filesize}]}` (toutes celles que garde OPNsense,
  `system > backupcount`, 100 par défaut ; `id` = nom
  de fichier de la révision) ; `core/backup/diff/this/{a}/{b}` → `{items:[lignes de diff unifié]}` du `config.xml` **brut**, de `b` (`---`) vers
  `a` (`+++`) : `api_get` transmet cet ordre tel quel ; `config_diff` appelle `{récente}/{référence}` (ancien → nouveau).
- Bug 26.7.11 : une réponse de plus d'environ 64 Ko est servie en chunked corrompu → toute recherche est paginée par 50 lignes
  (`search`, empreintes, vérifications, listes internes, `rowCount`/`limit` par défaut d'`api_get`). Un corps interrompu par
  une erreur de décodage chunked, ou un JSON illisible au-delà de ~60 Ko, devient `ApiError::Oversized` : « réponse > 64 Ko
  corrompue par OPNsense, paginer ou utiliser api_search ».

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
  `in_|out_` `block|pass` `_*`, `%*`, `sort_*`, et les colonnes d'état du kind, `overrides::VOLATILE_FIELDS` : `status` ou
  `source` sont de la configuration ailleurs) et hachée en SHA-256 ; seuls les hachages sont gardés. À l'apply, la
  collection relue doit être celle de départ modifiée par nos seules mutations (créés présents, supprimés absents, objets
  touchés contrôlés à part, voir « Image d'un objet écrit » ; issues inconnues tolérées ; une ligne qui ne diffère que par un champ de `overrides::LINKED_FIELDS` est la nôtre si nous
  avons écrit dans le kind lié : `peers` d'une instance WireGuard après un pair) ; sinon `refused_stale` sans rien écrire ni charger, avec la liste `drift` et les empreintes.
  `apply(accept_drift=true)` charge quand même, après avoir montré la dérive à l'humain dans la confirmation. Contrôle refait
  après l'accord (l'humain peut mettre des minutes à répondre) ; une dérive acceptée ne vaut que pour les empreintes montrées.
  **Limite** : un changement GUI enregistré mais non appliqué **avant** notre première écriture fait partie de l'état de départ et
  sera chargé. Il est signalé (`warnings`, et dans la question posée à l'humain) quand la révision de départ date de moins de 24 h
  et vient d'un autre compte que celui du MCP (auteur de la révision dont la description cite le chemin de sa première écriture : une
  révision GUI intercalée n'est pas prise pour la sienne). Les révisions d'autres
  comptes postérieures à la référence sont listées à l'apply (`foreign_revisions`, dans la limite de l'historique gardé par OPNsense). Faux positif
  connu : une écriture qui change le libellé affiché dans une autre collection de la même cible (ex. CIDR d'un subnet vu
  depuis les réservations) est vue comme une dérive ; de même le renommage d'un alias, qu'OPNsense reporte dans les règles et
  les alias qui le citent. Les décorations des règles et du NAT (`alias_meta_*`, `category_colors`, `prio_group`) sont exclues.
- **Image d'un objet écrit** (`changeset::image`) : après chaque create, update ou toggle certain, l'objet est relu et
  l'empreinte de chaque valeur enregistrée est gardée (hachages seulement ; hors champs volatils, d'état et déduits). À l'apply et
  avant d'être défait, l'objet doit encore y correspondre : sinon dérive `own_write_overwritten` avec les champs (`fields`),
  et rollback qui ne le restaure ni ne le supprime. Les champs de `LINKED_FIELDS` ne comptent pas si nous avons écrit dans le
  kind lié. L'objet lu avant une nouvelle écriture est comparé à l'image précédente : une valeur d'un tiers posée entre deux de
  nos écritures est signalée à l'apply et gardée par la restauration. Kind « settings » : champs envoyés seulement.
  Entre le POST et la relecture, un tiers a pu écrire : une valeur ni envoyée ni d'avant est signalée (`warnings`, question
  d'apply et de rollback) sans conclure, car OPNsense normalise et recalcule des champs. Relecture impossible : l'écriture reste
  réussie, c'est dit, et seuls les champs envoyés sont contrôlés. **Limite** : un objet modifié par un tiers après l'ouverture
  du changeset mais **avant** notre première écriture de cet objet n'est pas signalé (sa pre-image contient cette modification,
  qu'un rollback garde).
- **Pre-images et rollback** : avant chaque update/toggle/delete, l'objet brut (`get_*`, secrets compris, en mémoire
  seulement, `Debug` masqué, jamais sérialisé ni journalisé) et les valeurs envoyées ; après un create, l'uuid ; pour la
  suppression d'un objet dont le kind porte des `cascades` (ex. surcharge d'hôte Unbound → alias ; connexion IPsec → locals,
  remotes, children), les objets rattachés de chaque cascade, lus
  **avant** la question (liste illisible → suppression refusée) et relus après l'accord (changés → `concurrent_modification`).
  Si l'apply est refusé, ou sur `apply(rollback_pending=true)`, le rollback est planifié **par objet** (`changeset::plan` :
  mutations groupées par kind et uuid, dernier objet touché d'abord, un objet créé comptant à sa création ; ordre commun aux
  cibles d'un lot ; un refus, par exemple d'un objet encore référencé, est retenté tant que défaire d'autres objets avance) et chaque objet revient à son état d'avant notre
  **première** écriture (`undo_group`) : création puis suppression du même objet → rien à faire (pas de fantôme) ; update puis
  delete → recréé avec les valeurs d'avant l'update ; `del` d'un créé ; `set` de l'ancienne valeur (selects aplatis) seulement si
  l'objet est encore tel que nous l'avons laissé (sinon un tiers l'a modifié : `rollback_failed` « non restauré » ou « non
  supprimé », rien n'est écrasé) ; `add` des supprimés (**nouvel uuid**, reporté dans les pre-images qui restent à rejouer,
  `Mutation::follow` ; les références d'objets que nous n'avons pas touchés ne sont pas réparées, sauf les objets rattachés au
  nouveau parent, via `cascade.field`). Une recréation partielle (parent recréé, enfants non) laisse une mutation résiduelle avec le
  nouvel uuid et les enfants restants ; une recréation à réponse perdue est cherchée parmi les nouveaux objets, tout de suite puis
  au rollback suivant (`attempted`), avant d'en créer une autre : un nouveau rollback est idempotent. Objet créé que citent des
  écritures en attente d'une autre cible (alias et règle) : rien n'est défait dans l'autre cible, l'ordre à suivre est donné. Le changeset est mis à jour **après chaque objet**
  (une interruption ne laisse jamais une écriture défaite marquée en attente). Les champs déduits d'autres objets
  (`overrides::DERIVED_FIELDS`, ex. `aliases` d'une surcharge d'hôte : l'écrire crée ou supprime les alias) ne sont jamais
  rejoués, et refusés dans un patch (`check_write`). Après un rollback complet d'un `reconfigure`
  refusé (qui a pu arrêter le service avant d'échouer), le reconfigure est **relancé** une fois avec la configuration restaurée ;
  pas de relance pour le pare-feu (pf garde l'ancien jeu de règles) ni quand la relance rechargerait aussi des règles en attente.
  La sauvegarde de référence reste le filet de dernier recours.
- **États** : `applied`, `not_loaded` (apply refusé par OPNsense, tout défait, service relancé), `service_maybe_stopped`
  (tout défait mais relance en échec ou impossible), `partial_rollback_failed` (un rejeu a échoué : les mutations
  concernées restent en attente, référence toujours protégée), `refused_stale`, `indeterminate` (réponse de l'apply perdue :
  rien n'est défait ni relancé), `api_unreachable` (sondes en échec après un rechargement de pf ou un apply critique). Chaque
  mutation : `succeeded` / `failed` / `not_attempted` / `indeterminate`, et son `rollback`.
- **Réponse d'un apply** (`outcome::apply_answer`) : OPNsense rend ses échecs en HTTP 200 (`failed`, `error (1)`,
  `error reloading routes (…)`, `error installing…`). Seuls `ok` (toute casse) et une réponse sans `status` ni `result`
  valent succès ; un `status` vide (`Backend::configdRun` après 120 s ou configd injoignable) est une issue inconnue
  (`indeterminate`) ; le reste est un échec, rollback compris. Même lecture pour la relance après rollback.
- **Processus arrêté** : marqueurs `.keep` sans changeset signalés puis levés au-delà de 7 jours (voir « Durée de vie »).
- **Tâches MCP** : l'opération d'une tâche tourne dans sa propre tâche tokio (`tasks::detached`) : l'expiration de la tâche
  MCP (TTL 10 min, `sweep_expired` de rmcp) n'interrompt jamais un apply ou un rollback entre deux écritures.
- **Erreurs indéterminées** (`ApiError::is_indeterminate`) : après un POST d'écriture, délai dépassé ou corps interrompu
  (`Interrupted`), réponse illisible ou trop grande (`Decode`) et 502/503/504 ne valent pas échec : l'objet est relu (update :
  champs envoyés vs pre-image ; toggle : `enabled`, ou `disabled` pour un toggle `Inverted` ou un modèle qui ne porte que
  `disabled` ; delete : existence ; create : collection relue comparée aux uuid présents **juste avant le POST** (relecture
  fraîche), un nouvel objet n'étant adopté que si au moins un champ envoyé comparable a notre valeur — un ajout simultané d'un
  tiers n'est jamais pris pour le nôtre, donc jamais supprimé par un rollback) avant toute autre action, quatre fois en 6 s au plus (`verify::settle`). Résultat : écriture confirmée (avertissement) ou
  `Indeterminate` (enregistrée comme incertaine, prise en compte par la dérive et le rollback, qui recherche une création
  perdue) : un effet absent n'est jamais une preuve, OPNsense pouvant traiter la requête après la dernière relecture. Aucun POST n'est retenté. `Connect` (rien n'est parti) et tout refus explicite (validations, 4xx, 500) sont des
  échecs certains.
- **Cibles chargées** : un apply charge sa cible, et aussi la cible `firewall/filter/apply` (règles, NAT) quand il recharge pf
  (`KindSpec::reloads_filter`, voir Pare-feu) : `loaded_targets`, contrôle de dérive, liste dans la question, fermeture après
  succès. Les autres cibles en attente sont listées (`pending_targets`). Le lot transactionnel (`transaction`) est **retiré** :
  jamais exposé en MCP, il contournait la confirmation par écriture et l'anti-lockout avant écriture.
- **Confirmations** : create (types `critical_writes`, modules critiques ou apply qui recharge pf), update (types `critical_writes`,
  kinds « settings », ou changement de `enabled`/`disabled` : mêmes règles que toggle, aussi dans un lot), toggle
  (désactivation, bascule, activation dans un module critique ; déjà dans l'état demandé → aucune écriture), delete et apply
  (besoin réel par opération : champ `confirmation` de `list_kinds`, `confirmation_needs`)
  montrent les **valeurs** masquées (`champ : «avant» → «après»`, `sanitize` retire contrôles, bidi, largeur nulle et
  séparateurs de ligne via `text::for_human`, qui annonce aussi la troncature). La question d'apply liste **exactement** les mutations chargées (cible et cibles chargées),
  une ligne par écriture, sans en omettre ni tronquer les valeurs (longue liste : ajouts et retraits) ; au-delà de 60 000 caractères
  l'apply est refusé en citant les issues (`rollback_pending=true`, dont la question peut être résumée, ou lots plus petits). Elle porte une **empreinte salée** (SHA-256, sel aléatoire du processus) de leur contenu exact, secrets compris : liée au
  message, donc à l'accord MRTR, elle change dès que le contenu change. La suppression, le toggle et l'update portent
  l'empreinte de l'objet entier (et des rattachés pour la suppression). Une requête annulée (`notifications/cancelled`, `tasks/cancel`) avant le premier effet ne fait rien, même avec
  un accord (`Confirmer::is_cancelled`, erreur `cancelled`) : contrôlée après l'accord puis juste avant le premier effet, jamais
  au milieu d'une écriture. Le verrou d'écriture s'attend 150 s au plus (`busy`) : plus que le délai de réponse d'une
  confirmation (`CONFIRMATION_TTL`, 120 s), sous assertion de compilation ; l'annulation (requête ou tâche) interrompt
  l'attente du verrou (`Confirmer::cancelled`) comme celle de la réponse.
- **Durée de vie** : les changesets vivent en mémoire du processus. Au redémarrage, pre-images et empreintes sont perdues ;
  seuls restent les marqueurs `.keep`. Gestion unique (`backup::STALE_PIN_AGE`, 7 jours) : signalés au démarrage
  (journal, `FsBackupStore::pins_at_startup`) puis à la première écriture ou au premier apply (avertissement et question
  d'apply, `OpnsenseService::orphan_pins` ; répétés jusqu'à un apply réussi) ; levés **seulement** au-delà de 7 jours, à ce moment-là (un marqueur plus récent
  peut protéger la référence d'une autre instance vivante). Un marqueur dont la sauvegarde a disparu est retiré. L'arrêt
  attend les opérations en cours (voir « Cycle de vie ») pour ne pas couper un apply ou un rollback.
- **Erreurs typées** : champ `code` stable (`declined`, `busy`, `cancelled`, `lockout_refused`, `concurrent_modification`,
  `protected_service`, `api_error` avec `path` pour `action` et `service_control`…).
- **Registre** : tout est piloté par les champs de `KindSpec` (`cascades`, `preserve_fields`, `toggle_mode`, `crud`,
  `search_command`), jamais par l'id. Un kind sans commande de recherche (`bind.domain.domain`,
  `proxy.settings.remote_blacklist`) n'a pas d'empreinte possible : ses écritures sont refusées (lecture incomplète).
- **Outil `action`** : hors changeset (pas de pre-image ni de rollback : ses effets ne sont pas des CRUD de collection). Sa
  sauvegarde reste celle d'avant l'appel ; la question posée à l'humain et la réponse listent les écritures non appliquées
  (`pending_targets`), qu'une action (rechargement, `set` d'un modèle, restauration) peut charger ou rendre caduques. Un `set`
  fait par `action` sur une collection gouvernée apparaît comme une dérive au prochain apply.
- **Diff** : `core/backup/diff/this/{référence}/{actuelle}` dans la réponse d'apply ou d'échec (`config_diff`), masqué ligne par
  ligne (valeur des balises secrètes, y compris sur plusieurs lignes, puis PEM/clés base64), 400 lignes au plus.

## Registre générique des kinds (`domain/kinds.rs`)
- **Génération** (`examples/gen_models.rs`, lancé à la main, sortie committée dans `data/opnsense_models.json`) : lit les contrôleurs
  `Api/*.php` de opnsense/core et opnsense/plugins au tag 26.7.11. Pour chaque classe concrète qui hérite
  d'`ApiMutableModelControllerBase` (classes de base locales comprises, ex. `QuaggaControllerBase`), les actions sont groupées par
  nom (`getHostOverrideAction` → `get_host_override`, noun `host_override`) ; un groupe devient un kind s'il a un `get` à paramètre
  qui appelle `getBase` (ou l'ancien style `getNodeByReference` + `array("clé" => …getNodes())`) et un `add` ou un `set`. Un verbe
  sans action du même nom est retrouvé par le chemin du modèle (`searchBase('jobs.job')` → `search_jobs`). On relève aussi :
  sens du toggle (2e paramètre `$disabled` = inversé, absent **ou jamais lu dans le corps** = bascule, cas de HAProxy et du client ACME qui déclarent `$enabled` sans le passer à `toggleBase`), application (`apply` hérité de `FilterBaseController` →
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
  WireGuard, FRR, autres VPN) et pour tout `FirewallReload` ; `critical_writes` (toute écriture confirmée ; à `false`, d'autres règles peuvent quand même en demander une) pour
  `CRITICAL_WRITE_MODULES` (interfaces, routes, routing, trust) et par surcharge (Kea subnet et peer, WireGuard server, NAT, ACL
  Unbound, plages dnsmasq…). Delete est toujours confirmé ; désactiver ou basculer aussi.
- **Comportements génériques du service** (objectif : aucun test sur l'identité d'un kind dans `app/service.rs` ; restent
  `core.service`, le module `firewall` pour l'anti-lockout, les avertissements d'apply par module et les listes de services protégés) : `system_rows` (lignes
  générées en lecture seule, paramètre `scope`), `cascades` (compte des objets supprimés avec l'objet, cité dans la confirmation),
  `preserve_fields` (champs réinjectés quand le contrôleur les remettrait à vide ou les recalculerait : adresse d'une VIP,
  nom d'un VLAN), `ordered_fields` (listes dont l'ordre compte : relations `<Sorted>` relevées par le générateur et
  `ORDERED_FIELDS` ; ailleurs les comparaisons ignorent l'ordre), `secret_fields` (masqués en plus des noms
  reconnus, y compris dans les diffs), séparateurs par champ, toggle `Flip`/`Target`/`Inverted` (un `toggle(enabled=…)` sur une bascule `Flip` lit
  d'abord l'état, `KindSpec::enabled_state` : `enabled`, sinon `disabled` inversé ; rien n'est envoyé si l'état est déjà
  le bon, refus si l'état est illisible), `exec_fields` (section « Exécution de commandes »).
- **Alias courts et suggestions** : alias courts déclarés dans `OVERRIDES` (`caddy.reverse_proxy`, `acme.certificate`,
  `routes.gateway`, `openvpn.instance`, `ipsec.*`, `haproxy.*`, `nginx.*`, `frr.*`…) ; un nom inconnu est refusé par
  `unknown_kind_message`, avec les trois kinds les plus proches (`Registry::suggest` : distance d'édition sur l'id et les
  alias, ou par segment avec préfixes acceptés).
- **Surcharger un kind** (`domain/overrides.rs` ou le fichier du domaine) : ajouter
  `Override { champ: valeur, ..Override::new("module.controller.noun") }` à `OVERRIDES`. Champs : `aliases`, `description`,
  `apply_risk`, `critical_writes`, `separators`, `secret_fields`, `system_rows`, `toggle_mode`, `cascades`, `exec_fields`, `preserve_fields`,
  `read_only`, `apply_none`, `apply` (autre endpoint d'application), `notes` (montrées dans `list_kinds`). Un type sans contrôleur CRUD détectable s'ajoute dans
  `MANUAL` ; un type à retirer dans `DENIED_KINDS`. Le test `every_endpoint_exists_in_catalog` vérifie chaque chemin. Un
  comportement nouveau se code une fois dans le service, piloté par un champ de `KindSpec`, jamais par un id.
- **Domaines** (`domain/overrides/<domaine>.rs`) : chaque domaine exporte un `Domain { overrides, manual, rules, check_body, .. }`
  inscrit par une ligne dans `overrides::DOMAINS` (ordre de priorité et règle de non-assouplissement : section « Domaines »).
  `rule_post` impose POST quand le catalogue documente GET à tort (`move_rule_before`, `toggle_rule_log`, `upload_rules`) ;
  `actions::check_body` soumet au domaine les paramètres d'une action avant toute confirmation (paramètre trop large ou
  invalide = `InvalidInput`, l'humain n'est pas dérangé).
- **Conteneurs** (`option_data` des sous-réseaux et réservations Kea) : `setNodes` attend un objet imbriqué. Le patch accepte
  un objet ou un nom pointé (`option_data.routers`) ; `item::normalize_patch` construit l'objet (4 niveaux au plus, séparateur
  cherché sous le nom pointé), le diff et `strip_masked` travaillent sur les feuilles pointées, et `update` refuse un objet
  qui ne désigne pas un conteneur de l'objet courant (sinon HTTP 500 d'OPNsense).
- **Séparateurs `\n` détectés** par le générateur : `AliasContentField`, `<FieldSeparator>`, et les types de champ propres au
  module qui découpent leur valeur sur `"\n"` (`KeaPoolsField` des `pools` Kea, options DHCP des interfaces).
- **DNS et DHCP** (`overrides/dns_dhcp.rs`) : la DNSBL s'applique par `unbound/service/dnsbl` (bouton Apply de sa page :
  rechargement des templates puis `blocklists.py update`), pas par `reconfigure` ; les forwards (dont DoT) et les ACL
  Unbound, les plages dnsmasq, les sous-réseaux, pools de préfixes et pairs HA Kea demandent une confirmation à l'écriture ;
  `dnsmasq.settings.option` renvoie toujours son `type` (le contrôleur vide `set_tag` ou `tag` selon le type posté) ;
  dnsmasq et Kea sont en SafeDelete. Le vidage du cache Unbound reste interdit (historique de résolution, réponse non paginée).
- **Génération de clé** (`keygen`, champ `KeyGen`) : la valeur `<generate>` dans le champ cible d'un create/update
  (`privkey` d'une instance WireGuard, `psk` d'un pair, `key` d'une clé statique OpenVPN) fait appeler le générateur
  d'OPNsense (`key_pair`, `psk`, `gen_key/<type>` choisi par `mode`) **après** la confirmation de l'humain (toujours
  demandée, même pour un type non critique ; rien n'est appelé en dry_run, en refus ou au premier tour MRTR) ; la clé
  est injectée dans le corps envoyé, jamais renvoyée (diff masqué). `<generate>` ailleurs est refusé. Les générateurs
  restent interdits à `action` et `api_get`.
- **Plugin absent** : un HTTP 404 sur un kind du groupe `plugins` (recherche, lecture, création, apply) devient
  `ServiceError::ModuleMissing` (module et paquet `os-…` cités) ; un 404 du cœur reste une erreur HTTP.
- **Découverte** : `list_kinds` sans argument renvoie les modules (nombre de types) et les alias ; avec `module` et/ou `query`
  (tous les mots dans l'id, les alias ou la description), des fiches limitées à `limit` (50 par défaut, 200 au plus).

## Kinds « settings » (modèle unique)
- Contrôleurs dont `get`/`set` (hérités d'`ApiMutableModelControllerBase`) lisent et écrivent tout le modèle, enveloppé
  dans `internalModelName` (`syslog`, `monit`, `settings`, `trust`, `ids`, `hasync`, `hostdiscovery`, `ddclient`).
  Déclarés par `SettingsKind` (`KindSpec::singleton`), sans search/add/del/toggle ; `critical_writes` toujours vrai.
- **Lecture** (`get` sans uuid) : selects aplatis (clés choisies dans l'ordre enregistré : `serde_json/preserve_order`), feuilles en champs pointés (`general.enabled`), secrets masqués ;
  les collections (objets dont toutes les clés sont des uuid, ou listes) sont retirées et comptées (`collections`) :
  elles ont leur propre kind. `raw` = forme OPNsense sans les collections.
- **Écriture** (`update` sans uuid) : patch pointé normalisé comme un patch d'objet ; **toute clé absente des champs lus
  est refusée** (`BaseField::setNodes` d'OPNsense ignore une clé inconnue mais **crée un élément** pour une clé inconnue
  d'une collection) ; diff (secrets toujours « modifiés ») ; confirmation de l'humain avec le diff (élicitation ou MRTR,
  message déterministe) ; sauvegarde ; `set` avec le corps imbriqué (`{"syslog": {"general": {"enabled": "0"}}}`),
  que `setNodes` applique partiellement. Puis `apply` du module, confirmé comme les autres.
- **Changeset** : l'écriture passe par `pre_write`/`commit` comme un update d'objet, sur la ligne fictive
  `SETTINGS_ROW` (`"settings"`). L'empreinte d'un kind settings a **une ligne par champ feuille** (`{"uuid": champ,
  "value": v}`, collections exclues) : une modification extérieure d'un autre champ est une dérive (`Stale`) au moment de
  l'apply. La pre-image est **partielle** (anciennes valeurs des seuls champs modifiés, imbriquées) : le rollback la renvoie
  par `set` (sans uuid) et ne touche pas aux autres champs ; la vérification après réponse perdue compare feuille à feuille.
- Outils MCP : `uuid` devient optionnel dans `get` et `update` ; obligatoire (et validé) pour les autres kinds,
  refusé pour un kind settings.

## Domaines (`domain/overrides`)
- **Mécanisme unique** : chaque domaine expose `pub const DOMAIN: Domain = Domain { overrides, manual, settings, rules,
  check_body, ..Domain::new("nom") }` dans `domain/overrides/<domaine>.rs`, inscrit par **une ligne** dans
  `overrides::DOMAINS` (`firewall`, `dns-dhcp`, `system`, `vpn-plugins`). Le registre (`all_overrides`, `all_manual`,
  `all_settings`) et `actions` (`all_rules`, `body_checks`) ne lisent que cette liste ; aucun autre point d'enregistrement.
- **Ordre de priorité** :
  1. Tables centrales : `DENIED_MODULES`/`DENIED_KINDS`, `derive_risk` (`CRITICAL_APPLY_MODULES`,
     `CRITICAL_WRITE_MODULES`), `OVERRIDES` central, `actions::RULES`, refus des flux et des endpoints exclus des lectures.
  2. Domaines, dans l'ordre de `DOMAINS`. Les surcharges d'un même kind se cumulent (centrale puis domaines) ; les kinds
     manuels et settings s'ajoutent (doublon d'id ou d'alias = échec au chargement, testé).
  3. Règles d'action : la règle de domaine qui correspond est examinée avant `RULES`, mais `find_rule` garde la règle
     centrale correspondante si elle est plus stricte (risque plus élevé, ou `forbidden`). Les exceptions de lecture
     (`READ_EXCEPTIONS` → `api_get`) passent avant toute règle.
  4. `check_body` des domaines : contrôle supplémentaire des paramètres d'action (ne peut que refuser).
- **Non-assouplissement** : une surcharge de domaine ne peut ni baisser `apply_risk`, ni passer `critical_writes` à
  `false`, ni poser `apply_none` sur un kind dont l'apply est confirmé (`KindSpec::check_not_relaxed`, erreur au
  chargement du registre, testée) ; `from_settings` garde `apply_risk.max(dérivé)`. Une règle d'action de domaine ne peut
  pas ouvrir un endpoint exclu des lectures (auth, sauvegardes, générateurs) sauf si elle est elle-même `forbidden`.
  **Exception explicite** : `relax: Some("raison")` sur `Override` ou `Rule::relaxing("raison")`, revue au cas par cas
  (règles d'action annotées : `find_references`, mise à jour et déplacement d'alias/règles, sessions IPsec, vouchers du
  portail…). Une règle de domaine sans `relax` ne descend pas non plus sous le défaut critique de son module
  (`module_default_risk`, `CRITICAL_APPLY_MODULES`) : `find_rule` la relève. Tests :
  `domain_rules_never_relax_central_rules_silently`, `domain_rules_below_a_critical_module_default_are_justified`.
  **Jamais assouplissable, même avec `relax`** : rouvrir un kind en lecture seule (apply, keygen, toggle), retirer un
  champ secret (contrôlé après toutes les surcharges dans `Registry::build`), déclarer à état une bascule `Flip`,
  retirer la confirmation des écritures d'un kind qui exécute des commandes.
- **Exécution de commandes** (`ExecField`, `Exec::{Forbidden, ForbiddenValues, Critical}`, relevés dans le source
  26.7.11) : décision : une commande, un script ou du code arbitraire exécuté par le pare-feu n'est jamais écrit par le
  serveur (`Forbidden` : `path`/`start`/`stop` de Monit, `type=custom`, test `action=exec`, `nrpecommand` et
  `arguments` NRPE, `command` d'un userparameter Zabbix, `content` d'un script Lua HAProxy, `remote_ssh_command` et
  `type=configd_remote_ssh` du client ACME, `path` de relayd par `ACTION_EXEC_FIELDS`). Choisir une action configd dans
  une liste fermée (`command`/`parameters` de cron, `configd` et `configd_generic_command` ACME), injecter des options
  brutes (`customOptions`, `advanced`, `custom`, `custom_acl` HAProxy) ou désigner un hôte de destination (`sftp_host`, `remote_ssh_host`) reste permis en
  `Critical` : `critical_writes` et apply critique forcés, et `KindSpec::exec_notice` ajoute à la confirmation chaque
  valeur envoyée **en entier** (secrets masqués, invisibles retirés). `KindSpec::check_write` refuse avant toute question
  (create, update, settings) ; `actions::check_body` refuse le même champ dans le corps d'une action du module (un `set`
  global écrit aussi les collections). Test : `no_kind_writes_a_command_field_without_critical_confirmation`.
- **Valeurs écrites et texte montré** : `item::check_values` refuse contrôles (sauf tabulation, et retours ligne dans un
  champ multi-ligne ou à séparateur `\n`), caractères invisibles et bidirectionnels (`text::is_invisible`) ; les pre-images
  rejouées par un rollback n'y passent pas. Tout texte venu d'OPNsense ou de l'agent et montré à l'humain passe par
  `text::for_human` (invisibles retirés, contrôles en espaces, troncature annoncée avec la longueur réelle).
- **Intégration au changeset** (aucun chemin d'écriture propre à un domaine) :
  - *settings* : voir « Kinds settings » (empreinte par champ, pre-image partielle, rollback ciblé) ;
  - *keygen* : la clé est générée après la confirmation et injectée dans le corps envoyé ; la mutation journalisée garde
    comme pre-image l'objet **avant** l'écriture (pour un update, l'ancienne clé ; pour un create, rien), jamais la clé
    générée ; un rollback restaure l'ancienne clé ;
  - *anti-lockout* : `lockout_guard` est appelé par `apply_locked` pour tout apply qui recharge pf, avant la question (refus
    certain = `lockout_refused`, rien n'est appliqué, les écritures restent en attente) ;
  - *plugin absent* : `module_missing` convertit un 404 du groupe `plugins` à toutes les étapes (`pre_write`, `commit`,
    reconfigure).
- **Tests** : `FakeApi::with_defaults()` (recherche vide pour chaque kind, liste de révisions, sauvegarde) et `ModelApi`
  servent tous les tests de domaine (`app/tests_*.rs`, `domain/overrides/dns_dhcp/tests.rs`).

## Domaine VPN et plugins (`overrides/vpn_plugins.rs`)
- WireGuard : `setClientAction` repart de `servers=[]` (préservé) ; `delClientAction` retire le pair des `peers` ;
  `privkey` d'instance obligatoire (`<generate>`). OpenVPN : `gen_key` accepte `secret`, `tls-auth`, `tls-crypt`,
  `tls-crypt-v2-server` ; clés statiques sans toggle. IPsec : `delConnectionAction` supprime locals, remotes et
  children (trois cascades, comptées et restaurées par un rollback) ; `get_connection` ajoute `uuid`/`org_uuid`.
- Plugins : HAProxy, nginx, Caddy et FRR (BGP/OSPF/OSPFv3) en SafeDelete ; toggles FRR, HAProxy et client ACME = bascules (détectées par le générateur) ;
  client ACME en `search/get/add/update/del/toggle` nus ; ZeroTier écrit sans apply (`join`/`leave`) et renvoie
  `not_found`/`service_not_enabled` en `result` ; Telegraf, CrowdSec, ntopng n'ont que des réglages globaux.
- Masquage : par nom, seulement si la valeur peut porter un secret. Restent affichés sous un nom évocateur : nombres et
  booléens (`dnscrypt.cert` des statistiques Unbound), arbres de compteurs, listes d'options d'un select (valeurs fermées :
  `d_nat.pass`, `key` de `limit_zone` nginx), communautés BGP (`ASN:n`, `ASN:a:b`, noms bien connus), variables nginx
  connues, `pass` = `pass`. Noms non secrets : `hash_algorithm`, `lagghash`, `removeprivateas`, `wpa_key_mgmt`,
  `private` (membres d'un pont), `certificate` (référence de certificat). Ajoutés en 26.7.11 : `dns_namecheap_api`,
  `dns_dnsexit_api` (surcharges : `_api` n'est pas un suffixe secret, `dns_ispconfig_api` est une URL), `dns_kas_authdata`,
  `dns_netcup_pw` (suffixe `_pw`, fragment `authdata`), `auth_cookie` de Tor. Les champs `UpdateOnlyTextField` du source (`password`, `setupKey`, `api_key`, `basicauthpass`…)
  sont tous déjà reconnus par leur nom. Les champs déclarés secrets par le modèle sont
  toujours masqués ; `<set>`/`<empty>` est calculé une seule fois (une valeur vide n'est jamais `<set>`). La détection par
  contenu (PEM, PEM en base64, clé base64 de 32 octets) s'applique partout, y compris sous ces noms. Les clés publiques
  WireGuard apparaissent masquées dans les diffs (détection par contenu) mais lisibles par `get`.
- **URL et webhooks** (`Redactor::redact_urls`, appliqué à toute chaîne masquée par `redact` et à tout texte de
  `redact_text` : lectures, diffs, `config.xml`, erreurs, notifications) : identifiants `user:pass@` (mot de passe, ou
  userinfo entier sans « : »), valeur des paramètres de requête au nom secret (`token`, `key`, `apikey`, `secret`,
  `password`, `auth`, `sig`…, aussi après `&amp;`) et suite des chemins de webhook (`/webhook/`, `/webhooks/`,
  `/webhookb2/`, Slack, Telegram, ntfy.sh : `HandlePath` Caddy `/api/webhook/<id>*` → `/api/webhook/<set>*`). Une
  valeur partiellement masquée est toujours signalée dans un diff (pas d'oracle d'égalité) et une écriture qui contient
  `<set>` au milieu d'une valeur est refusée (`normalize_patch`) : elle remplacerait le vrai secret.

## Comptes et clés d'API (`domain/auth.rs`)
- **Lecture seule masquée**, sans kind (`DENIED_MODULES` des kinds inchangé) : `auth::READS` (`user/search`, `user/get`,
  `user/search_api_key`, `user_api_key/search`, `group/search`, `group/get`, `priv/search`, `priv/get`, `priv/get_item`) sont
  des exceptions de `Catalog::is_denied` ; tout le reste du module reste exclu (`forbidden` dans `action`, refusé par
  `api_get`/`api_search`) : `new_otp_seed` (GET qui génère une graine), `download` (CSV), `user_api_key/get/<id>` (l'id est
  le base64 de la clé entière) et toutes les écritures.
- **Faits 26.7.11** : `searchBase('user')` et `getBase` renvoient `otp_seed` en clair (et `otp_uri` qui le contient),
  `authorizedkeys` décodé, `password` (`UpdateOnlyTextField`) et `apikeys` (`ApiKeyField`) vides ; `getApiKeys`/`ApiKey`
  renvoient la clé entière (`key`), `id` = `base64(key)` et, pour `user_api_key`, `uuid` = `id` ; le secret est haché
  (`crypt $6$`) et jamais renvoyé.
- **`auth::sanitize`** (avant le `Redactor`, dans `api_get` et pour chaque ligne d'`api_search`) : `SECRET_FIELDS` →
  `<set>`/`<empty>` ; sur les chemins de clés, `key` → `prefix` (6 caractères + « … »), `id` et `uuid` retirés ; toute chaîne
  au format crypt masquée ; **contrôle de sortie** : si une clé ou un id lu dans la réponse brute figure encore dans la
  réponse masquée, erreur `Unexpected` et rien n'est renvoyé.
- **Oracle de recherche** : `searchBase` cherche dans tous les champs (graine OTP, clé) ; `searchPhrase` (`api_get`) et
  `phrase`/`filters` (`api_search`) sont refusés sur `auth/user` et `auth/user_api_key` (`auth::phrase_refusal`).
- **Écritures interdites, choix délibéré** : créer un compte, une clé d'API, une graine OTP ou changer des privilèges est une
  élévation de privilèges ; la clé générée reviendrait en clair à l'agent et resterait valable hors du MCP (ni
  confirmation, ni sauvegarde, ni changeset). Aucune confirmation humaine ne l'ouvre ; la GUI reste le seul chemin.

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
  Paramètres de requête dans `query` (`Catalog::check_query`), jamais de `?` dans le chemin : `limit`/`offset` partout,
  `current`/`rowCount` (≤ 50)/`searchPhrase` sur les recherches, `QUERY_BY_PATH` (`digest` du journal du pare-feu) ;
  entiers bornés, jetons alphanumériques, texte d'une ligne, adresse IP (`address` de `diagnostics/dns/reverse_lookup`,
  `QueryValue::Ip`) ; encodés par le client HTTP. Défauts : `limit` = 50 sur les journaux (`LOG_READS`), `current` = 1
  et `rowCount` = 50 sur les recherches.
- **Lectures confirmées** (`CONFIRMED_READS`) : GET sans effet de bord mais porteurs d'identifiants d'accès, refusés par
  `api_get` et laissés à `action` (confirmation) : `captiveportal/voucher/list_vouchers` (`username` de chaque voucher, qui
  suffit à se connecter au portail). **Texte avec PEM** (`PEM_TEXT_READS`, `trust/*/raw_dump` : `openssl x509|crl -text`
  suivi du certificat) : `Redactor::redact_pem_text` retire les blocs PEM du texte au lieu de masquer toute la valeur.
- **Balayage des faux positifs** (issue #5, vérifié dans le source 26.7.11) : endpoints GET sans écriture ni commande
  classés `confirm`/`critical` faute de préfixe de lecture, ajoutés à `READ_PATHS` (résolution inverse, `trust/*/raw_dump`,
  `trust/cert/user_list`, `core/menu/tree`, `ids/settings/check_policy_rule`, `relayd/settings/dirty`,
  `chrony/service/chronyauthdata`, `iperf/*/view`, `*/service/check{clamav,redis,rspamd}` = `opnsense-version -c`), lectures
  en POST passées en `none` (`smart/service/{list,info,logs}`, `bind/general/zonetest`). Laissés confirmés : rechargement de
  templates (`haproxy/maintenance/cert_*`), commandes configd à effet (`core/hasync_status/remote_service`, `hwprobe/service/report`
  qui envoie un rapport, `acmeclient/actions/*_identity`), exports CSV ou binaires (`*/download_*`, `export*`, `core/dashboard/picture`
  au-delà de 64 Ko), `quagga/diagnostics/generalrunningconfig` et `ipsec/connections/swanctl` (configuration avec secrets,
  `CONFIG_DUMP_ACTIONS` : renvoyée masquée ligne par ligne, ce que la confirmation annonce).
- **Lectures d'exécution** (statuts, diagnostics, hors modèle) : `ipsec/sad/search` (clés de session `m_enc`/`m_auth` de
  `setkey -D`, phrase de recherche appliquée localement), `tailscale/status/status` (`AuthURL`) et
  `diagnostics/activity/get_activity` (arguments secrets des lignes de commande, `redact_command_lines`) sont masqués.
- **`core/firmware/info`** : jamais appelé (paquets locaux et distants d'un bloc, > 64 Ko, sans pagination ni filtre en
  26.7.11) ; `OpnsenseService::firmware_info` compose une vue réduite (`system_information`, `firmware/running`,
  `firmware/get`) et pagine les plugins configurés par `limit`/`offset`.
- **Firmware** (issue #3) : les GET (`get`, `getOptions`, `running`, `upgradestatus`, `info`) sont des lectures `api_get`
  (`classify` les renvoie vers `api_get` malgré la règle `core/firmware/*` critique) ; lectures en POST en `none`
  (`status`, `changelog`, `details`, `license`, `log` : `logAction($clear)` efface le journal si le paramètre est non vide,
  refusé par `system::check_body`). Toute réponse `core/firmware/*` (`api_get` et `action`) passe par `cap_response` :
  sous 60 Ko de JSON, la plus grande chaîne est raccourcie (fin gardée pour un champ `*log*`) ou la plus grande liste
  coupée, avec `truncated: true`.
- **Export de certificat** (issue #4, `overrides/system.rs`) : `generateFileAction` (26.7.11) sert `crt` (`crt_payload`),
  `csr`, `prv` (`prv_payload` en clair) et `pkcs12` (certificat et clé, `payload_b64`) ; type absent = `crt`. Règle `none`,
  `check_body` n'accepte que `generate_file/<uuid>` ou `generate_file/<uuid>/crt` sans corps (refus en `dry_run` aussi) ;
  contrôle de sortie `public_certificate` : réponse refusée si elle contient `PRIVATE KEY` (toute casse), un PEM encodé en
  base64 ou `payload_b64`, ou si `payload` n'est pas fait que de blocs `CERTIFICATE` ; `payload` est alors renvoyé tel quel
  (le masquage par contenu le remplacerait par `<set>`), le reste masqué.
- **Recherches bornées** (`BOUNDED_SEARCHES`, `search` et `api_search`) : `ids/service/query_alerts` relit `eve.json` à rebours
  jusqu'à `offset + rowCount` alertes retenues (pas de filtre de date) ; 50 lignes par page, 20 pages au plus (refus avant
  tout appel), 20 s par page puis `read_timeout`.
- **Échecs de lecture** : jamais `indeterminate` (réservé aux écritures dont la réponse est perdue) ; `respond_read` des
  outils de lecture.
- **`api_search`** : POST sur `search*`/`query*` (y compris celles que le catalogue marque GET seulement à tort :
  `firewall/filter/search_rule`, `unbound/overview/search_queries` ; repli GET avec la pagination en requête si OPNsense
  répond 405 ou `result: failed`), et `diagnostics/log/<module>/<scope>` (un seul argument : ni
  `clear`, ni `export`, ni `live`). Mêmes refus qu'`api_get`. Corps : pagination imposée par le serveur (`rowCount` = 50 par
  requête, à cause des réponses chunked corrompues au-delà de ~64 Ko) et `filters` (16 au plus, noms simples, scalaires ou listes de
  scalaires, sans écraser `current`/`rowCount`/`searchPhrase`/`sort`).
- **`action`** (`domain/actions.rs`) : refus si l'endpoint est absent du catalogue ; `forbidden` pour les flux et l'effacement
  des journaux ; puis table `RULES` (première règle qui correspond, `*` = segment quelconque), sauf pour une lecture GET
  reconnue (`is_safe_read`) qu'une règle non `forbidden` ne transforme jamais en action (renvoi vers `api_get`) ; puis `forbidden` pour les
  endpoints exclus des lectures (auth, sauvegardes, générateurs de clés) ; puis renvoi vers les outils de kind (CRUD et apply d'un
  type connu : l'apply du pare-feu garde ainsi ses sondes) et vers `api_get`/`api_search` (lectures) ; sinon `critical` dans un
  module critique, `confirm` ailleurs. `core/service/*` est interdit (passer par `service_control` et sa liste de services
  protégés). Exécution : classement (sans effet), `dry_run`, écritures autorisées, verrou, **confirmation avant tout effet**,
  sauvegarde (confirm/critical), appel (POST, ou GET pour les endpoints GET seulement, sans corps), réponse masquée.

## Pare-feu et NAT (`domain/overrides/firewall.rs`, `domain/lockout.rs`, `app/service/lockout.rs`)
- Règles automatiques : filtre (`legacy`/`is_automatic`), `d_nat` (uuid `automatic_<fournisseur>_<n>`, dont l'anti-lockout
  `nordr`), `source_nat` (`automatic_<if>` ; règles manuelles actives seulement en mode hybride/avancé) ; `one_to_one` et
  `npt` n'en ont pas. Toutes en lecture seule via `system_rows`.
- **Applies qui rechargent pf** (`overrides::RELOADS_FILTER_APPLY`, vérifié dans le source 26.7.11) : `firewall/*/apply`,
  `firewall/alias|group/reconfigure` (`filter reload`), `dnsmasq`, `captiveportal`, `ipsec` (`invokeFirewallReload()` →
  `filter reload skip_alias`), `interfaces/assignment/reconfigure`, `tor` (reconfigure → start → reload), `wireguard`
  (rechargement quand une instance est recréée), `routes`/`routing` (`rc.routing_configure` → `filter_configure_sync`). Le
  proxy n'en fait pas partie (`invokeFirewallReload` non surchargé). Ces applies sont critiques et ont le traitement du
  pare-feu : anti-lockout avant la question, confirmation renforcée listant les écritures pare-feu chargées, sauvegarde, sondes.
- **Sondes** : après un apply qui recharge pf ou un apply critique, `OpnsenseApi::probe` sur une **connexion neuve** à chaque
  essai (client sans connexion persistante, `Connection: close`) : une connexion gardée ouverte survit à un nouveau jeu de
  règles grâce à l'état pf et ne prouve rien.
- **Anti-lockout** : l'anti-lockout d'OPNsense ne couvre que l'interface principale et peut être désactivé ; aucun `savepoint`
  en 26.7.11. **Avant** la question à l'humain, `lockout_view` lit en parallèle `interfaces_info`, les groupes, les états pf
  vers l'API (`diagnostics/firewall/query_states` : interface d'arrivée réelle et adresses des clients d'administration), le
  filtre (règles automatiques comprises), `d_nat` et `one_to_one` ; un nom d'hôte dans l'URL est résolu.
  `lockout::analyze` (pur) **simule pf** pour le trafic d'administration : ordre réel (`sort_order`, sinon flottantes 200000,
  groupes 300000, interface 400000 puis `sequence`), première règle `quick` qui correspond, sinon dernière non `quick`, sinon
  **refus par défaut** ; une règle `pass` supprimée ou désactivée qui laissait entrer l'admin donne donc un refus certain.
  Interface d'arrivée = celle des états observés (VPN, autre VLAN), à défaut celle qui porte l'adresse de l'API ; source
  comparée aux clients observés et aux réseaux d'interface. Chemin du MCP : son adresse source locale vers l'API
  (`OpnsenseApi::source_address`, socket UDP connecté sans trafic ; inconnue derrière un proxy) restreint l'évaluation à
  l'interface d'arrivée de ses propres états pf, à défaut à l'interface dont le réseau la contient. **Avant/après**
  (`lockout::assess`) : l'état de départ est reconstitué en défaisant les mutations en attente du MCP (pre-images) sur les
  règles relues ; un refus certain n'est refusé que s'il est nouveau, ou si l'état de départ est inconnu (mutation
  indéterminée, groupes modifiés, dérive, révision d'un autre compte, ou historique trop court pour l'exclure), ou s'il bloquait déjà le chemin actuel du MCP
  (contradiction : modification non appliquée hors MCP). Un blocage pré-existant ailleurs n'est qu'un avertissement.
  Toutes les adresses résolues de l'API sont évaluées (4 au plus) ; une adresse que le MCP n'utilise pas ne fait refuser que si le
  chemin du MCP est inconnu, sinon le risque est cité. Critères non simulés (planification, marquage, TOS, `received-on`,
  passerelle imposée…) : « possible », jamais certain. Contrôle **rejoué après l'accord** (`lockout_recheck` : apply, action,
  `service_control`) : verdict aggravé → `lockout_refused`.
  Certain et nouveau → `lockout_refused`, impossible à contourner par une confirmation ; incertain (alias, source non résolue…) → avertissement dans la confirmation renforcée ; lecture impossible ou
  aucune règle automatique lue (réponse inattendue) → contrôle déclaré incomplet ou seulement « possible ».
- **`alias_util`** (effet immédiat sur une table pf, hors changeset) : table système (`sshlockout`, `virusprot`, `bogons`,
  `bogonsv6`, `__*`) → refusée, même en `dry_run` ; alias cité par une règle du trafic d'administration → critique, avec
  les règles citées dans la question ; corps exact montré (refus au-delà de 1500 caractères) ; l'action inverse est proposée dans `undo`.
- Générateur : les types `BooleanField`, `OptionField`, `IntegerField`… ne sont plus marqués secrets d'après leur nom
  (`NON_SECRET_TYPES` ; faux positifs comme `d_nat.pass`), ni la liste de communautés BGP de FRR
  (`NAME_ONLY_FALSE_POSITIVES`). À l'exécution, le `Redactor` masque par nom selon la valeur (voir Masquage).

## Protocole MCP (rmcp 3.16)
- Annoncé : `2026-07-28` (`ProtocolVersion::LATEST`) ; révisions acceptées : `2025-06-18`, `2025-11-25`, `2026-07-28`
  (`SUPPORTED_VERSIONS`). `2024-11-05` et `2025-03-26` n'ont ni élicitation ni `structuredContent` : jamais négociées
  (`initialize` répond `2025-11-25`). `initialize` n'existe plus en 2026 :
  rmcp redescend la poignée de main à `2025-11-25` (`LATEST_WITH_INITIALIZE`) ; un client 2026 démarre par `server/discover` et porte
  version et capacités dans le `_meta` de chaque requête. En Streamable HTTP, rmcp sert ces requêtes **sans session**
  (une instance de serveur clonée par requête) : tout état partagé (clé MRTR, accords consommés, tâches) vit derrière des `Arc`.
- **Confirmations**, abstraction `app::Confirmer` inchangée et indépendante du transport. Contrat : toute confirmation précède le
  premier effet de bord ; la réponse `Confirmation::Deferred` arrête l'opération (`ServiceError::ConfirmationPending`) sans rien modifier.
  L'adaptateur choisit par appel (`mcp::mrtr::Gate`) :
  - 2025-06-18 / 2025-11-25 : `PeerConfirmer` (élicitation, requête serveur → client) ;
  - 2026-07-28 : `MrtrConfirmer`. Premier tour : `Deferred` + `InputRequiredResult` (clé `confirm`, formulaire sans champ) et
    `requestState` = `RequestStateCodec` (HMAC-SHA256, clé de 256 bits tirée au démarrage) portant un nonce, scellé avec TTL 120 s et
    les données associées `domaine ‖ outil ‖ arguments canoniques (clés triées) ‖ message`. Second tour : la question recalculée par
    le service doit ouvrir le jeton (même outil, mêmes arguments, même objet résumé, même diff de champs), le nonce est consommé
    (registre en mémoire purgé à expiration) et la réponse est lue par `mcp::confirm::decision`. Tout échec repose la question.
    Les arguments sont capturés par l'extracteur `ToolRound`, déclaré avant `Parameters` (qui les consomme) ;
  - **forme de la question** (`mcp::confirm`) : schéma `{"type": "object", "properties": {}}` (titre et description
    seulement), commun à l'élicitation, au MRTR et aux tâches. `decision` : `action: "accept"` vaut accord, `decline`,
    `cancel` ou toute autre réponse valent refus ; seule exception, un `content.confirm` présent et différent de `true`
    (ancien formulaire) refuse. Avant 0.3.1, le booléen requis `confirm` était rendu par Claude Code en champ texte « not
    set » et un Accepter sans contenu valait refus : l'agent rappelait l'outil et la question revenait en boucle.
    L'accord reste humain : seul le client hôte remplit `inputResponses` ou répond à l'élicitation, et le jeton MRTR lie
    toujours la réponse à la question exacte ;
  - client sans élicitation : refus (`Unavailable`) ; `OPNSENSE_SKIP_CONFIRMATION` : accord automatique, annoncé partout :
    instructions du serveur, descriptions des outils qui parlent de confirmation (`metadata::disclose_skipped_confirmations`),
    résultats (`confirmation: "disabled"`, `next_step` qui n'annonce plus de question, texte régénéré).
  Un agent ne peut pas forger l'accord par ses appels d'outil : `inputResponses`/`requestState` sont des champs du protocole
  remplis par le client hôte (pas des arguments d'outil), le jeton est signé et lié à l'opération. Cela suppose que l'agent ne
  contrôle pas le client hôte ni l'hôte du serveur (modèle de menace, `SECURITY.md`) : la signature prouve que la question
  vient du serveur, pas qu'un humain y a répondu. Limite connue : un seul accord par appel (aucune opération
  n'en demande deux ; un lot n'en demande qu'un).
- **Lot d'écritures** (`batch`, `app/service/batch.rs`) : 1 à 50 opérations `create`/`update`/`delete`/`toggle`.
  - *Cibles* : une seule cible d'apply, ou `firewall/filter/apply` plus une cible dont l'apply recharge pf (alias, groupes…),
    puisqu'un seul apply de cette dernière charge les deux (`loaded_targets`). Tout autre mélange est refusé : un lot = un
    apply. Refusés aussi : kinds « settings » (pre-images partielles, `update` unitaire),
    `"<generate>"` (une clé par appel), un même objet deux fois.
  - *Préparation* (verrou d'écriture tenu) : chaque opération passe par les mêmes fonctions que l'outil unitaire
    (`prepare_create`/`prepare_patch` donc `check_write` et champs d'exécution, `fetch_writable` donc règles automatiques
    refusées, `check_containers`, cascades lues avant la question, `flip_needed`). Une opération sans effet est listée
    « inchangé ».
  - *Question unique* si au moins une opération l'exigerait seule (mêmes critères que les outils unitaires) : une ligne
    par opération, valeurs avant → après **en entier** (masquées ; pas de limite de champs ni de longueur, contrairement
    aux questions unitaires) ; au-delà de 60 000 caractères le lot est refusé (à scinder) plutôt que tronqué. Elle finit
    par l'empreinte salée (`content_digest`) des opérations exactes (chemin, corps envoyé, état demandé), des objets lus et
    de leurs rattachés. En MRTR, le jeton est lié à l'outil, aux arguments et à ce message : un objet modifié entre les
    deux tours change l'empreinte, l'accord ne s'ouvre plus et la question est reposée sur le nouvel état.
  - *Exécution* dans l'ordre : chaque objet est relu et comparé à l'état montré (`concurrent_modification` sinon ; rattachés
    et champs liés que le lot a lui-même écrits mis à part : « alias puis son override » est accepté) ; une
    sauvegarde avant la première écriture (référence du changeset si le lot l'ouvre) ; `commit` comme les outils
    unitaires (réponse perdue vérifiée par relecture, jamais de nouvel essai).
  - *Échec* : `rollback_targets([(cible, from)], …)` ne défait que les mutations du lot (indices ≥ nombre de mutations en
    attente avant le lot), dans l'ordre inverse des écritures (`Mutation::seq`), toutes cibles confondues ; les écritures antérieures restent en
    attente (et défaisables par `rollback_pending`). Erreur `batch_failed` : rang de l'opération, code de la cause,
    validations OPNsense, `status` `partial` (lot entièrement défait) ou `partial_rollback_failed`, mutations et pas de
    rollback, sauvegarde de référence. Rien n'est appliqué : l'apply, son anti-lockout et sa confirmation restent à part.
- **Skills** (SEP-2640, `mcp/skills.rs`) : quatre `SKILL.md` (`skills/<nom>/`) embarqués par `include_str!` ; `enable_skills()`
  sans `directoryRead` (un fichier par skill) ; `skills/list` et `skills/get` renvoient l'en-tête (`name`, `description`
  lus dans le bloc `---`, fins de ligne \n ou \r\n) et le manifeste (`sha256:` et taille calculés par
  `SkillResource::from_bytes`) ; `resources/read` sert le fichier (`text/markdown`). Repli : `resources/list` liste les
  mêmes URI, et chaque skill est un prompt du même nom (corps sans en-tête, argument `request` facultatif). À la demande
  seulement : une ligne des instructions du serveur, rien dans les descriptions d'outils. Contenu générique (dépôt
  public : test sans IP ni nom de domaine local), une page par skill, sans redite du flux CRUD. Prompts recoupant les
  skills retirés (`open-port`, `publish-service`, `dns-override`) ; `wireguard-peer` sert le skill. `listChanged`
  reste non déclaré : la liste est fixe.
- **Tasks** (SEP-2663) : `apply`, `action` et `batch` (hors `dry_run`), `service_control` deviennent des tâches (`TaskManager` de rmcp, TTL 10 min, sondage 500 ms) quand
  le client déclare `io.modelcontextprotocol/tasks`. Confirmation dans la tâche (`TaskContext::request_input` → `input_required`,
  réponse par `tasks/update`, délai 120 s) ; `tasks/cancel` est honoré jusqu'au premier effet (attente du verrou comprise, même sans
  question posée ; statut `cancelled`), jamais au milieu
  d'un rechargement. `notifications/tasks` : envoyées au mieux par un observateur de l'état ; rmcp 3.16 ne sait pas les router par
  `subscriptions/listen` (pas de filtre par tâche), donc elles n'arrivent que sur une session (stdio) — sinon `tasks/get`.
- **Tâches et sessions** : `tasks/get`, `tasks/update` (réponse à la confirmation) et `tasks/cancel` sont refusés (« tâche
  inconnue ») depuis une autre session HTTP que celle qui a créé la tâche (`Mcp-Session-Id`, `mcp::lifecycle::TaskOwners`) ;
  une tâche créée en stdio appartient au seul pair. En HTTP sans session (2026-07-28), rien ne distingue deux porteurs du
  jeton : aucune tâche n'est créée (`lifecycle::task_owner`), l'opération s'exécute directement, confirmation en MRTR.
- **`OPNSENSE_SKIP_CONFIRMATION`** : avertissement au démarrage, instructions préfixées d'un avertissement, champ
  `confirmation: "disabled"` ajouté au résultat structuré de chaque opération (appel direct ou tâche).
- **Métadonnées** : `title` de chaque outil, `serverInfo` (titre, description, site, icône SVG en `data:`). Pas d'`outputSchema` :
  les erreurs d'outil sont aussi en `structuredContent` (validations champ par champ) et plusieurs outils renvoient un JSON
  OPNsense libre ; un schéma de sortie ferait rejeter ces réponses par les clients qui le valident.

## Cycle de vie, transport et journaux
- **Arrêt propre** (`main.rs`, `mcp::lifecycle`) : rmcp exécute chaque requête dans une tâche détachée et ne l'attend que
  quelques secondes (5 s au plus) quand le transport se ferme ; la fin de `main` détruirait alors le runtime au milieu d'un apply ou d'un rollback. Chaque
  outil susceptible d'écrire (`create`, `update`, `delete`, `toggle`, `batch`, `apply`, `service_control`, `action`) tient un
  garde `InFlight` ; à la fin de stdin, sur Ctrl-C ou SIGTERM (stdio et HTTP), `OpnsenseMcp::drain` attend que ces appels
  et les tâches SEP-2663 non terminées (`TaskManager::running_task_count`) reviennent à zéro, au plus `OPNSENSE_SHUTDOWN_SECS`.
  Les tâches sont d'abord annulées (`cancel_task`, coopératif) : une confirmation à laquelle plus personne ne peut répondre
  ne retient pas l'arrêt ; une opération qui a produit son premier effet va à son terme.
  Le registre et le catalogue embarqués sont chargés au démarrage. Au bout de son TTL (10 min), rmcp clôt
  la tâche, sans interrompre l'opération (`tasks::detached`).
- **HTTP** : boucle locale limitée à `127.0.0.1` et `::1` (la validation `Host` de rmcp n'accepte que `localhost`, `127.0.0.1`
  et `::1`) ; schéma `Bearer` insensible à la casse ; 401 avec `WWW-Authenticate: Bearer realm="opnsense-mcp"`.
- **Journaux** : `config::log_filter` combine le filtre `OPNSENSE_MCP_LOG` et un plafond `info` pour toute cible hors
  `opnsense_mcp` (rmcp journalise les arguments bruts en trace) ; second filtre combiné par « et » : aucune directive plus
  spécifique ne le lève. Un `requestState` MRTR refusé (falsifié, expiré, rejoué, autre question) est journalisé en `warn`
  avec l'outil ; une tâche demandée par une autre session aussi.
- **Client OPNsense** : erreurs réduites à `errorMessage`/`message` et aux validations, masquées puis
  tronquées à 240 caractères (une clé coupée ne serait plus reconnue ; `scrub` repasse ensuite) ; corps non JSON jamais
  renvoyé. Proxy d'environnement ignoré en `http` (boucle locale).
  `OpnsenseApi::probe` (sonde après rechargement pf) passe par un client sans pool et `Connection: close`. `OPNSENSE_CERT_SHA256` : vérificateur rustls (`opnsense::pin`) qui compare
  l'empreinte SHA-256 du certificat feuille et vérifie la signature de la poignée de main, sans chaîne ni nom.
- **Sauvegardes** : sous Windows, ACL du répertoire réduite à l'utilisateur courant sans héritage (`whoami` + `icacls`, par SID
  et SDDL, relue ensuite : échec si une autre entrée subsiste ; le crate interdit `unsafe`) ; rotation au mieux
  (un fichier verrouillé ne fait plus échouer l'écriture) ; marqueurs `.keep`
  orphelins levés au démarrage.
- **Identifiants** : `OPNSENSE_API_KEY_FILE` (fichier `apikey.txt` d'OPNsense, refusé sous Unix s'il est lisible par
  d'autres comptes) garde la clé hors de la configuration du client.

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
- Kinds « settings » : détection par le générateur des `get`/`set` hérités.
- Non-assouplissement : étendre `check_not_relaxed` aux `secret_fields` et `read_only` retirés par une surcharge.
- Contrôles métier (plages DHCP hors pool…), `MANUAL` pour les contrôleurs atypiques (`bind/domain` à trois `add`,
  `proxy/settings` PAC enveloppé dans `pac`, `zerotier/network`, `core/snapshots`).
- Pare-feu : résoudre le contenu des alias dans la simulation anti-lockout ; mode du NAT sortant avec diff.
- Persistance des changesets sur disque (aujourd'hui : signalement puis levée des `.keep` orphelins).
- Champ unique par kind (registre) pour retrouver un create indéterminé sans relire toute la collection.
- `action` et changesets : actions marquées « configuration » dans `RULES` (`set` de réglages, `revert_backup`) intégrées à
  la logique de cibles (référence prise avant, empreintes des collections du module) ; après `core/backup/revert_backup`,
  fermer les changesets (leurs pre-images ne correspondent plus à la configuration restaurée) au lieu de compter sur la dérive.
