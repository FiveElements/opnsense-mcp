# Journal des modifications

Toutes les évolutions notables de ce projet sont consignées ici. Format inspiré de
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions selon [SemVer](https://semver.org/lang/fr/).

## [0.3.5](https://github.com/FiveElements/opnsense-mcp/compare/v0.3.4...v0.3.5) (2026-12-28)


### Features

* **mcp:** signaler les données lues comme non fiables et retirer leurs caractères invisibles ([80697a7](https://github.com/FiveElements/opnsense-mcp/commit/80697a77ddac7b0cf2a896fae45d2465f3e56462))


### Bug Fixes

* **apply:** reconnaître les échecs d'OPNsense rendus en HTTP 200 ([17ab530](https://github.com/FiveElements/opnsense-mcp/commit/17ab5309703d114e11ad3bfeaa7dceb2c58f801e))
* **changeset:** voir et garder les changements d'un tiers, rollback entre objets liés, réponses perdues ([beda0bd](https://github.com/FiveElements/opnsense-mcp/commit/beda0bd04b4c8ea08d33aea2be67cd350f511e2e))
* **client:** masquer avant de tronquer, ignorer les proxys en http, ne plus citer une URL invalide ([951d5b8](https://github.com/FiveElements/opnsense-mcp/commit/951d5b8f6f00bd12ee02ebad74152de54e33a645))
* **confirmation:** calculer l'empreinte d'objet avec le type (après fusion des lots) ([e6b9327](https://github.com/FiveElements/opnsense-mcp/commit/e6b9327565872c90d935999342eb6bbf8b313e57))
* corrections de l'audit complet (sécurité, écritures, MCP, client) ([74bcaeb](https://github.com/FiveElements/opnsense-mcp/commit/74bcaeba679dbfe57837cbc0815259989c8aca81))
* **derive:** ignorer les décorations d'affichage des règles et du NAT ([faac678](https://github.com/FiveElements/opnsense-mcp/commit/faac67835252e5175b4a410cbec7b33d9196ac7e))
* **domaine:** lire, comparer et rejouer les objets comme OPNsense les enregistre ([2a17903](https://github.com/FiveElements/opnsense-mcp/commit/2a17903fd0eed1333708d426aa1d765125c6cb5c))
* **events:** ne plus notifier l'âge du handshake WireGuard à chaque sonde ([d079797](https://github.com/FiveElements/opnsense-mcp/commit/d079797757627342adbec590e3ef4f398de515aa))
* **haproxy:** confirmer en critique les options brutes des serveurs, actions et ACL ([5d373f7](https://github.com/FiveElements/opnsense-mcp/commit/5d373f7226c0a50db65a06784d06ffbc91ef16a6))
* **mcp:** annuler à l'arrêt les tâches sans réponse possible ; arrêt et isolation testés de bout en bout ([b75e223](https://github.com/FiveElements/opnsense-mcp/commit/b75e223858815d0b40e4538a20e4c213b5b1c5b6))
* **mcp:** list_kinds annonce la confirmation réelle de chaque opération ([4b177f2](https://github.com/FiveElements/opnsense-mcp/commit/4b177f241452c86f613c2a755585af66e059d1f7))
* **sauvegardes:** ACL Windows par SID et SDDL, relue, échec si un autre compte garde un droit ([ddbcf5e](https://github.com/FiveElements/opnsense-mcp/commit/ddbcf5eee5f7dff721bf37a7c115b63774d17a95))
* **securite:** masquer clés de session IPsec, en-têtes HTTP secrets, liens Tailscale, arguments de processus et PEM décalés ([e90fc2b](https://github.com/FiveElements/opnsense-mcp/commit/e90fc2b71010ce9cffe6ddb1f318faad0e628331))
* **securite:** masquer les PSK de swanctl.conf renvoyé par action ([20b9576](https://github.com/FiveElements/opnsense-mcp/commit/20b9576d5cc52024ff53c1d42ed68a538b4cd0c0))
* **skills:** bonne cible d'apply avec un alias ; block-host vérifie la règle de blocage ([2f81e59](https://github.com/FiveElements/opnsense-mcp/commit/2f81e59ca99879c9453a0c72f750db1346a65b06))
* **surete:** confirmations complètes, anti-lockout rejoué et annulation avant effet ([3b5d711](https://github.com/FiveElements/opnsense-mcp/commit/3b5d711436f2a681a33e197ac7a86c9f4790324f))
* **tasks:** tasks/cancel atteint l'opération même sans question à poser ([ddbafcc](https://github.com/FiveElements/opnsense-mcp/commit/ddbafcc72c8f6bbe2b271d1dd7ba4a70a16c697d))

## [Unreleased]

Corrections issues d'un audit complet du code (sécurité, écritures, protocole MCP, client OPNsense, tests et CI).

### Sécurité

- **Clés de session IPsec en clair.** `ipsec/sad/search` renvoyait les clés ESP (`m_enc`, `m_auth`) : masquées, et la
  phrase de recherche ne porte plus sur elles.
- **PSK IPsec en clair.** `action ipsec/connections/swanctl` renvoie la configuration avec ses secrets masqués.
- **Autres secrets masqués** : valeurs d'en-têtes HTTP secrets (Caddy, HAProxy, telegraf), `Bearer …` et `Basic …`,
  arguments secrets des processus, lien de connexion Tailscale, clé statique OpenVPN legacy, mots de passe d'URL
  contenant `, ; ( ) '`. Les messages d'erreur sont masqués avant d'être tronqués.
- **Client HTTP** : proxys d'environnement ignorés en `http` (boucle locale) ; une `OPNSENSE_URL` invalide n'est plus citée.
- **Sauvegardes sous Windows** : l'ACL du répertoire est réellement restreinte quelle que soit la langue du système ;
  l'écriture est refusée si un autre compte y garde un droit.
- **Confirmation d'apply complète** : toutes les écritures chargées sont montrées, valeurs entières ; refus au-delà de
  60 000 caractères, avec la marche à suivre.
- **Confirmations** : un `update` qui change `enabled`/`disabled` est confirmé comme un `toggle`, aussi dans un lot ;
  l'accord donné à `toggle`, `update` et aux réglages est lié à l'état complet de l'objet ; options brutes HAProxy
  (`advanced`, `custom`, `custom_acl`) confirmées en critique.
- **Anti-lockout** : contrôle rejoué après l'accord ; alias dont le nom finit par « ip », groupes système, critères non
  simulés, adresses multiples de l'API et historique de révisions trop court pris en compte.
- **Données lues signalées comme non fiables** dans les instructions ; caractères invisibles retirés des réponses.

### Corrections

- **Apply en échec annoncé `applied`** : un échec rendu en HTTP 200 (`error (1)`, `error reloading…`) est reconnu et suivi
  du rollback ; un statut vide (configd muet) donne `indeterminate`.
- **Dérive** : tout champ d'un objet créé ou modifié par le MCP puis changé par un tiers est signalé à l'apply
  (`own_write_overwritten`, `fields`) ; un rollback ne l'écrase ni ne le supprime plus.
- **Fausses dérives** supprimées : état des passerelles et relais, colonnes d'affichage des règles et NAT, écritures du MCP
  dans un type lié (WireGuard, Unbound, IPsec).
- **Rollback** : références reportées vers les objets recréés, créations défaites en ordre inverse, plus de doublon après
  une recréation à réponse perdue, ordre à suivre donné pour un alias cité par une règle en attente.
- **Réponse perdue** sans effet visible : `indeterminate` après plusieurs relectures ; le code `not_applied` disparaît.
- **Selects rendus en liste JSON** (version IPsec, verbosité OpenVPN, TLS Caddy…) : lecture, apply et rollback corrects.
- **Ordre enregistré des listes** (règles HAProxy, serveurs DNS…) affiché, comparé et restauré.
- **Unbound** : `aliases` d'un override est refusé à l'écriture (utiliser `unbound.host_alias`) et n'est plus rejoué par un
  rollback.
- **VIP et VLAN** : une mise à jour partielle conserve l'adresse et le nom du périphérique.
- **`batch`** : supprimer ou modifier un objet rattaché puis son parent est accepté.
- **Annulation** : une requête ou une tâche annulée pendant l'attente du verrou n'écrit plus rien ; à l'arrêt, une tâche qui
  attend une confirmation est annulée.
- **Avertissement de sauvegardes orphelines** conservé jusqu'à un apply réussi ; compte du MCP lu dans la révision de sa
  propre écriture.
- **Abonnement WireGuard** : plus de notification à chaque sonde (âge du handshake ignoré).
- **Skill `port-forward`** : un lot avec alias s'applique par `apply(firewall.alias)`. **Prompt `block-host`** : vérifie qu'une
  règle `block` active cite l'alias.

### Ajouts

- `list_kinds` : champ `confirmation`, besoin réel par opération.

### CI, tests et documentation

- Mises à jour de sécurité Dependabot exclues de l'auto-merge ; seuil de couverture par fichier étendu au client OPNsense,
  à l'épinglage TLS et au transport HTTP.
- Nouveaux tests : lecture seule de chaque opération, poignée de main TLS, arrêt du binaire, tâches entre sessions HTTP.
- Vérification de provenance limitée au dépôt et à `release.yml`.

## [0.3.4](https://github.com/FiveElements/opnsense-mcp/compare/v0.3.3...v0.3.4) (2026-12-20)

### Sécurité

- **Jeton d'API en clair dans le diff de configuration.** Le `config_diff` du compte rendu d'apply (et du rollback)
  ne décodait pas l'échappement HTML des lignes de `core/backup/diff` : aucune balise n'était reconnue et le bloc
  `<revision>` laissait passer `user_apitoken` (jeton du compte qui écrit), comme toute autre valeur secrète. Les
  deux sorties de diff (compte rendu d'apply, `api_get core/backup/diff`) passent désormais par le même masquage :
  décodage, blocs `<revision>` retirés, valeur de toute balise au nom secret (`token`, `password`, `psk`, `key`…)
  ou déclarée secrète par un modèle de kind masquée, puis PEM et clés base64.
- **Sens du diff de configuration.** Il va de la révision de référence (`---`, `from`) à la plus récente (`+++`,
  `to`) : OPNsense compare ses deux arguments en sens inverse, ils sont donc passés dans l'ordre `{to}/{from}`.

### Corrections

- **Écritures sur une connexion neuve.** Les POST d'écriture (apply et `reconfigure` compris) ne réutilisent plus
  une connexion keep-alive du pool : une connexion que lighttpd fermait au moment de sa réutilisation faisait
  échouer l'envoi (`error sending request`, issue `indeterminate`, sans nouvel essai possible), par exemple sur
  l'apply de `kea/service/reconfigure`. Le pool reste réservé aux lectures. Les erreurs d'envoi citent leur cause
  (connexion fermée, délai dépassé) ; un délai dépassé indique le délai configuré et `OPNSENSE_TIMEOUT_SECS`.
- **Apply des alias : rechargement complet annoncé.** `firewall/alias/reconfigure` exécute `filter reload` dans
  OPNsense 26.7.11 : règles et NAT sont chargés aussi (et leurs écritures en attente, déjà reportées dans
  `loaded_targets` et fermées). Le compte rendu le dit désormais explicitement (pas d'`apply(firewall.rule)`
  ensuite) ; le skill `firewall-change` recommande `apply(firewall.alias)` pour un lot qui touche des alias,
  `apply(firewall.rule)` ne rechargeant pas les tables d'alias.

## [0.3.3](https://github.com/FiveElements/opnsense-mcp/compare/v0.3.2...v0.3.3) (2026-12-20)

### Corrections

- **Anti-lockout : modification GUI non appliquée détectée au moment du contrôle.** Les révisions de `config.xml`
  d'un autre compte depuis le dernier rechargement de pf fait par le MCP (à défaut des dernières 24 h) sont lues
  avant tout rechargement (apply, action, `service_control`) ; s'il y en a (ou si l'historique est illisible), un
  blocage certain déjà enregistré hors du chemin du MCP est refusé par prudence au lieu d'être présenté comme
  « n'aggravant pas ». `accept_drift=true` (après vérification) l'applique avec une confirmation qui dit que le
  blocage serait chargé. Le message d'un blocage déjà présent est exact (supposé chargé, chargé sinon).
- **Anti-lockout : refus prudent explicite.** Il cite la cause (dérive, écriture incertaine comme une suppression
  de règle à la réponse perdue, écriture de groupe en attente, révision d'un autre compte) et la marche à suivre
  (vérifier par `get`, `rollback_pending=true`, `accept_drift=true`).
- **Rechargements de pf oubliés.** `interfaces/settings/reconfigure` et `tayga/service/reconfigure` (apply
  critique, contrôle anti-lockout, écritures pare-feu chargées annoncées), `tayga/service/start|restart` (action
  critique) ; `service_control` start/restart de WireGuard, Tayga et OpenVPN passe par le même contrôle que
  l'action équivalente (refus si des écritures pare-feu sont en attente, anti-lockout, confirmation critique même
  pour `start`, sauvegarde, sonde de l'API).
- **Anti-lockout en IPv6.** Le filtre d'états envoyé à `query_states` est l'adresse seule (`[v6]:port` n'était
  pas lu comme une adresse par `states.py` et ne retenait aucun état) ; les faux OPNsense appliquent désormais ce
  filtre comme `states.py`.
- **Chemin du MCP derrière un NAT.** États pf lus sans état TCP établi de la source du MCP (ou sur plusieurs
  interfaces) : chemin indéterminé, signalé, au lieu du réseau d'interface qui contient l'adresse locale ; seuls
  les états entrants TCP `ESTABLISHED:ESTABLISHED` comptent.
- **Rechargements asynchrones signalés.** Signature ACME : la confirmation et le compte rendu disent que le
  rechargement de pf viendra plus tard, hors de la sonde ; une écriture pare-feu laissée en attente est signalée
  comme chargeable à tout moment par OPNsense (DHCP/PPPoE du WAN, passerelles, cron des règles planifiées, ACME).
- **Verrou d'écriture et confirmation.** Le verrou s'attend désormais 150 s (au-delà du délai de confirmation de
  120 s, sous assertion de compilation) : une écriture n'échoue plus en `busy` pendant qu'une question légitime le
  tient. Un client qui annule l'appel pendant la question (`notifications/cancelled`) interrompt l'attente et libère
  aussitôt le verrou (`cancelled`, rien n'est fait).
- **Rollback : objet recréé que le MCP avait créé.** Les écritures en attente qui visent un objet recréé sous un
  nouvel uuid le suivent : plus de faux `refused_stale` à l'apply suivant ni de rollback vers un uuid disparu.
- **Suppression : revérification sur les valeurs enregistrées**, comme update, bascule et lot (une seule fonction) :
  un objet créé ailleurs pendant la question (options de select) ne provoque plus de faux `concurrent_modification`.
- **Secrets en écriture seule** (`UpdateOnlyTextField` : mot de passe Caddy basic_auth, DynDNS) : un rollback ne les
  annonce plus restaurés (« secret non restauré, à ressaisir »), ne tente plus la recréation impossible d'un objet
  dont le secret est requis (pas d'échec en boucle) et la question de suppression le dit. Une réponse perdue sur le
  seul secret est d'issue inconnue, plus « non enregistrée ».
- **Types sans apply** : plus de changeset préparé (référence, révisions, empreinte) pour une écriture unitaire ; une
  écriture d'issue inconnue dit que sa pre-image n'est pas gardée. `action` lit les écritures en attente sous le
  verrou. Le message « ligne de plus de 64 Ko » signale aussi une pagination ignorée quand rien ne les distingue.
- **Sécurité : socket Unix sans fenêtre d'accès.** Le socket était créé avec le mode du umask puis passé en 0660 :
  entre les deux, un autre compte local pouvait s'y connecter. Il est désormais créé dans un répertoire privé (0700)
  voisin, mis en 0660, puis renommé de façon atomique. Un chemin trop long pour `sun_path` (répertoire parent de plus
  de 91 octets sous Linux, 87 sous macOS) est refusé avec un message explicite.
- **Sécurité : plus de tâche MCP hors session en HTTP.** Une tâche créée en HTTP sans session (2026-07-28) était
  consultable, confirmable et annulable par tout porteur du jeton. Ces requêtes s'exécutent maintenant hors tâche
  (confirmation MRTR dans la requête) ; une tâche stdio n'est plus accessible depuis une session HTTP.
- **Sécurité : HTTP en clair limité aux IP de boucle locale littérales.** `http://localhost` était accepté alors que
  la résolution du nom dépend du système (fichier hosts, résolveur) ; seuls `127.0.0.0/8` et `[::1]` le sont.
- **Sécurité : fichiers secrets sous Windows.** L'ACL n'étant pas vérifiable sans code `unsafe` ni dépendance Win32,
  chaque lecture de la clé API ou du jeton avertit et propose la commande `icacls` qui réserve le fichier au compte
  du service (documenté dans le README).
- **NixOS : `extraEnvironment` ne contourne plus les options du module.** Une assertion refuse les variables posées
  par le module ou secrètes (`OPNSENSE_SKIP_CONFIRMATION`, `OPNSENSE_INSECURE`, `MCP_BIND`, `OPNSENSE_API_SECRET`,
  `MCP_HTTP_TOKEN`…), qui passaient outre les gardes et leurs avertissements ou mettaient un secret dans le store.
- **Tests : `from_source` des faux refuse une adresse invalide** au lieu de basculer silencieusement sur le chemin
  « source inconnue ».
- **Tests et CI (audit v0.3.2).**
  - Non-régression du keep-alive : un serveur de test ferme, comme lighttpd, une connexion restée inactive au moment
    où la requête suivante arrive. Une écriture après la garde du pool part sur une connexion neuve ; le témoin sans
    garde courte montre l'écriture `indeterminate` et la lecture retentée sur le client `Connection: close`.
  - Couverture : seuil de 80 % **par fichier** pour `src/app/changeset/*` et `service/batch.rs` (un fichier attendu
    absent du rapport fait échouer la CI) au lieu d'un agrégat ; le seuil global de 85 % exclut le code de test
    (`src/app/tests_*.rs`, faux OPNsense).
  - Notes de release : le corps écrit par release-please (section du CHANGELOG) n'est plus remplacé par les notes
    générées par GitHub à la publication.
  - Faux OPNsense : `post_read` enregistré à part (`POST_READ`) et réservé aux lectures (une écriture par cette voie,
    que le client réel peut retenter, fait échouer le test) ; une adresse source de test invalide fait échouer le test
    au lieu de simuler une source inconnue.
  - Test bout en bout du binaire en stdio (initialize, tools/list, lecture), exécuté aussi sous Windows et macOS.
  - Clippy sur Linux, Windows et macOS ; `timeout-minutes` sur tous les jobs restants ; job planifié `data` :
    dépendances Python installées avec `--require-hashes`, sources core et plugins lues au commit du tag.
  - Attente sur l'état au lieu d'un délai fixe dans `mcp_events` ; en-tête de l'auto-merge Dependabot à jour
    (`flake-check` aussi requis).
- **Sécurité : réponses de l'outil `action` masquées comme une lecture.** Champs secrets déclarés par les modèles du
  module (`secret_fields`) et secrets reconnaissables dans le texte libre (PEM, clés, URL), en plus du masquage par
  nom. Configuration générée renvoyée en texte (`quagga/diagnostics/generalrunningconfig` : mots de passe BGP, clés
  OSPF) : tout ce qui suit un mot secret (`password`, `…-key`, `key-string`, `secret`…) est masqué ligne par ligne,
  et la confirmation prévient que la réponse contient la configuration du service.
- **Panic d'un appel d'outil : toujours une réponse.** Hors tâche, un panic laissait le client sans réponse
  (l'annonce de 0.3.2, « capturé dans un handler », était inexacte : seules les tâches l'étaient). `call_tool` le
  capture désormais ; en tâche comme hors tâche, l'erreur est générique (`code: interrupted`, `indeterminate` pour un
  outil qui écrit) et le message du panic n'est plus transmis, seulement journalisé.
- **Action qui recharge pf en échec, puis API injoignable** : `code: api_unreachable` (au lieu de `unexpected`),
  `indeterminate` de l'erreur d'origine conservé, sauvegarde à restaurer dans `restore`.
- **`batch_failed`** : `indeterminate: true` de premier niveau quand l'opération en échec est d'issue inconnue, et
  `next_step` (ne pas appliquer, `apply(kind, rollback_pending=true)`) quand le rollback est incomplet. Le skill
  `firewall-change` traite `batch_failed` et `confirmation_timeout`.
- **MRTR : question reposée expliquée.** Accord arrivé après le délai, lié à une question qui a changé ou déjà utilisé :
  la nouvelle question dit pourquoi elle est reposée.
- **`batch`** : progression notifiée par écriture, et exécution en tâche (SEP-2663) si le client la déclare.
- **`resources/read`** : erreurs explicites (module absent → resource introuvable -32002 ; `code` et `uri` dans
  `data`, jamais `indeterminate`) au lieu d'un -32603 opaque.
- **Recherches lues en GET (`searchRecordsetBase`)** : la phrase et les filtres y sont ignorés par OPNsense.
  `api_get` refuse `searchPhrase` (utiliser `api_search`) ; le repli GET d'`api_search` applique la phrase
  localement après masquage et refuse les filtres. Une page au-delà de la fin est vide (et non la page 1). Message
  « réponse > 64 Ko » corrigé.
- **ZeroTier** : les erreurs de `set` (champ `validation` au singulier) sont rendues champ par champ ; create et
  update disent qu'ils n'enregistrent que la configuration (join/leave seulement par toggle ou delete).

## [0.3.2](https://github.com/FiveElements/opnsense-mcp/compare/v0.3.1...v0.3.2) (2026-12-20)

### Corrections

- **`structuredContent` toujours un objet JSON.** Un résultat qui n'est pas un objet (tableau renvoyé par
  `api_get` pour `diagnostics/interface/get_arp`, corps vide lu comme `null`, scalaire) est enveloppé dans
  `{"result": …}` : un client strict (SDK TypeScript) rejetait toute la réponse.
- **Prompt `block-domain` : `subdomains` accepté en chaîne.** Les arguments de `prompts/get` sont des chaînes ;
  `"true"`/`"false"` (ainsi que `oui`/`non`, `1`/`0`) sont acceptés au même titre qu'un booléen JSON, au lieu
  d'une erreur -32602. Une autre valeur reste refusée.
- **Champ `code` dans toutes les réponses d'erreur** (`api_error`, `apply_failed`, `refused_stale`,
  `indeterminate`… comprises, lectures et écritures) : l'agent teste le code au lieu d'analyser le message.
- **Élicitation : mode formulaire exigé en MRTR et en tâche.** Un client qui ne déclare que l'élicitation par URL
  reçoit `confirmation_unavailable` au lieu d'un formulaire qu'il ne sait pas afficher (comme déjà en élicitation
  directe).
- **Délai de confirmation homogène et expiration explicite.** L'élicitation directe attend 120 s comme MRTR et les
  tâches (45 s auparavant). Sans réponse dans le délai, l'erreur dédiée `confirmation_timeout` dit que rien n'a été
  modifié, qu'une acceptation tardive est sans effet et qu'il faut relancer, au lieu d'un `confirmation_unavailable`
  laissant croire que le client ne sait pas confirmer.
- **Sécurité : la phrase de recherche ne sert plus d'oracle sur les secrets.** `searchBase` d'OPNsense cherche la
  phrase dans tous les champs du modèle, secrets compris : un `total` non nul permettait de reconstruire une PSK
  IPsec, une clé WireGuard… par sous-chaînes, sans confirmation. Pour tout contrôleur portant un kind à champs secrets,
  `search` et `api_search` ne transmettent plus la phrase : 500 lignes au plus sont lues, masquées, puis filtrées
  localement (tous les mots, casse ignorée ; `truncated` si OPNsense en annonce davantage). `api_get` y refuse
  `searchPhrase`.
- **Sécurité : `api_get` et `api_search` masquent les secrets déclarés par les modèles.** Le masquage générique ne
  reconnaissait que les noms évocateurs : `acmeclient/validations/get` ou `acmeclient/settings/get` renvoyaient en
  clair les clés `dns_namecheap_api`/`dns_dnsexit_api`. Les champs secrets de tous les kinds du module sont désormais
  masqués aussi dans les lectures génériques (test transverse sur chaque champ secret connu).
- **Fichiers secrets : contrôle de mode non contournable par `..` ou lien symbolique.** L'appartenance au répertoire
  des credentials systemd (qui dispense du contrôle « lisible par d'autres comptes ») se juge sur les chemins
  canonisés et non plus lexicalement.
- **Pagination : réponse de plus de 64 Ko qui bloquait tout un kind.** Les recherches (`search`, `api_search`,
  empreinte des collections avant écriture et apply, contrôle anti-lockout) demandaient toujours 50 lignes par page :
  un alias de quelques milliers d'entrées rendait la page corrompue (bug chunked d'OPNsense) et interdisait toute
  écriture sur le kind. Une page trop volumineuse est relue à la même position par pages de 10 puis de 1, puis la
  taille normale reprend ; `rows` demandé est désormais la taille de page envoyée. Une ligne trop grosse même seule
  donne une erreur dédiée (position de la ligne) ; l'écriture reste refusée (empreinte impossible).
- **Actions qui rechargent pf passées au niveau des applies du pare-feu.** `tor/service/start|restart`,
  `ftpproxy/service/reload`, signature ACME (`acmeclient/certificates/sign`, `acmeclient/service/signallcerts`),
  `crowdsec/service/reconfigure` et `wireguard/service/start|restart` (vérifiés dans le source 26.7.11) sont
  critiques ; refusées tant que des écritures pare-feu (ou d'une cible dont l'apply recharge pf) sont en attente,
  contrôle anti-lockout dans la confirmation, sonde de l'API après l'appel.
- **`set` global d'un module : collections refusées.** `unbound/settings/set`, `kea/*/set`, `dnsmasq/settings/set`,
  `firewall/group/set`… écrivaient les collections exposées par un kind (overrides, réservations, pairs HA, groupes)
  hors changeset (ni pre-image, ni rollback, ni contrôle de dérive, ni `refactor` d'un groupe renommé). Un corps qui
  atteint le chemin de collection d'un kind du module est refusé, avec renvoi vers create/update/delete du kind.
- **Anti-lockout : états pf filtrés sur `ip:port` de l'API.** Le filtre sur l'adresse seule retenait aussi DNS, NTP,
  DHCP… (200 premiers états, ordre quelconque) et pouvait manquer la connexion d'administration ; lecture paginée
  (500 états au plus).
- **Recherches `searchRecordsetBase` lues en GET.** Elles ignorent `current`/`rowCount` hors POST et renvoient tout
  le jeu : `api_get` découpe la page demandée (signalé par `paging`) et le repli GET d'`api_search` ne relit plus
  les pages suivantes (fini les doublons). Commentaire du catalogue corrigé.
- **ZeroTier : `service_not_enabled` et `not_found` ne passent plus pour des succès** (toggle et suppression sur un
  service désactivé).
- **Anti-lockout : faux positif `lockout_refused`** : un blocage déjà en place (refus par défaut, `sshlockout`,
  `virusprot`… sur une interface où la WebGUI est volontairement fermée) faisait refuser tout apply qui recharge pf. Le
  contrôle compare désormais la simulation pf **avant** (écritures en attente du MCP défaites d'après leurs pre-images)
  et **après** : seul un refus certain introduit par les écritures en attente est refusé ; un blocage pré-existant n'est
  qu'un avertissement dans la confirmation. L'évaluation se limite à l'interface par laquelle le MCP joint l'API quand
  elle est déterminable (adresse source locale sans trafic, ignorée derrière un proxy : états pf de cette source, à
  défaut réseau d'interface qui la contient). Prudence conservée : état de départ inconnu (mutation indéterminée, groupe
  d'interfaces modifié, dérive, révision d'un autre compte) → comportement précédent ; blocage déjà enregistré sur le
  chemin actuel du MCP (modification non appliquée hors MCP) → refusé. Sonde sur connexion neuve après apply inchangée.
- **Lot (`batch`) : plus de `concurrent_modification` causée par le lot lui-même.** Le contrôle « modifié pendant la
  confirmation » compare les valeurs enregistrées de l'objet (selects réduits aux options choisies) et non sa lecture
  brute : `get_*` renvoie avec chaque select toutes les options possibles, et supprimer l'alias A plus tôt dans le lot
  retirait A des options de l'alias B. Une vraie modification (valeur, option choisie, objet rattaché) reste détectée.
- **Lot : message exact après un échec.** « rien n'a été modifié » (propre à l'opération refusée) n'est plus repris
  pour le lot : le message et la réponse (`written`, `rolled_back`, `not_rolled_back`) disent combien d'écritures
  ont été faites, défaites et laissées en place ; `mutations[]` suit l'ordre d'exécution, avec le rang de
  l'opération (`index`), d'une cible d'apply à l'autre.
- **Lot : ordre d'exécution documenté.** Les opérations sont exécutées dans l'ordre donné, jamais réordonnées
  (description de l'outil et question) : pour des suppressions, les référents avant les objets référencés ; le
  rollback défait en ordre inverse.
- **Rollback : recréation et restauration en HTTP 500.** Le corps rejoué depuis une pre-image ne contient plus que des
  chaînes : un select sans option lu `[]` ou `{}` (catégories quand il n'en existe aucune…) était renvoyé tel quel et
  faisait échouer `BaseField::setNodes` ; champs d'affichage `%…` retirés.
- **Suppression d'issue inconnue jamais déclarée « non appliquée ».** Après une réponse perdue, un objet encore présent
  à la relecture laisse la suppression indéterminée (OPNsense a pu la traiter après la relecture) : elle est suivie
  dans les écritures en attente, l'apply ne la prend plus pour une dérive (`refused_stale`) et aucun nouvel essai
  n'est suggéré.
- **Types sans apply : plus d'écritures « en attente » à vie.** Les écritures des types dont l'écriture est
  effective immédiatement (`trust.cert`, `trust.ca`, `firewall.category`, `wol`…) n'ouvrent plus de changeset
  « aucune » que rien ne fermait : après l'écriture (unitaire ou lot réussi), pre-images (clé privée comprise) oubliées,
  sauvegarde de référence rendue à la rotation, plus d'annonce « écritures non appliquées » dans les autres apply ni
  d'alerte d'épinglage orphelin au redémarrage. Seuls les résidus d'un rollback de lot inachevé restent à défaire.
- **Rollback partiel : plus de fausse dérive `refused_stale`.** Quand le rollback d'un lot recrée un objet supprimé
  (nouvel uuid, objets rattachés compris) ou restaure un objet alors que d'autres écritures restent en attente,
  l'empreinte de départ suit ces objets ; l'apply suivant ne les prend plus pour une dérive (removed/added). Collection
  illisible ou objet introuvable : empreinte inchangée et avertissement (la dérive reste signalée).
- **Rollback d'une suppression d'issue inconnue : plus de doublon.** Une relecture en échec n'est plus comptée comme
  une absence : rien n'est recréé, la suppression reste à défaire et un nouveau rollback conclut.
- **Modification, bascule et réglages revérifiés après la confirmation.** Comme la suppression et le lot, l'objet (ou
  les réglages) est relu après l'accord de l'humain : modifié pendant la question, rien n'est écrit
  (`concurrent_modification`) au lieu de réinjecter des valeurs périmées et de garder une pre-image fausse.
- **Client HTTP : `error sending request` sur connexion keep-alive fermée.** Connexions inactives gardées 3 s au plus
  (moins que le keep-alive de la WebGUI) ; une lecture (GET, recherche paginée) dont l'envoi échoue est retentée une
  fois sur une connexion neuve. Les POST d'écriture ne sont jamais retentés.
- **Profil release sans `panic = "abort"`.** Un panic dans une opération lancée en tâche MCP (apply, sonde, rollback)
  ou dans un handler tuait tout le processus (autres sessions coupées, écritures non appliquées perdues de vue) :
  les binaires publiés sont désormais en unwind, le panic est rendu en « opération interrompue » (`tasks::detached`),
  comme dans les tests. Test : profil release sans `panic`, panic d'une opération rendu en erreur d'outil.
- **Release : plus de double exécution ni de release publiée sans binaires.** `release.yml` n'a plus de déclencheur
  `push: tags` (doublon avec l'appel de `release-please.yml` dès que `RELEASE_PLEASE_TOKEN` existe ; relance manuelle
  par `workflow_dispatch`) et sérialise les runs d'un même tag (`concurrency`). release-please crée la release en
  brouillon (`draft` + `force-tag-creation`, tag créé tout de suite) ; le job `publish` la publie une fois les
  binaires, sommes et attestations attachés.
- **CI : `timeout-minutes`** sur tous les jobs de `ci.yml`, `release.yml` et `scheduled.yml` (un test bloqué
  consommait jusqu'à 6 h de runner).
- **Tests des chemins transactionnels.** Toggle à réponse perdue dans les trois modes (`Flip`, `Target`, `Inverted`
  du NAT de destination, où `disabled` prime sur `enabled`), appliqué ou non, puis défait ; relectures
  indéterminées de toggle et de création (objet de tiers, plusieurs candidats, collection illisible) ; rollback d'une
  suppression en cascade dont un objet rattaché n'est pas recréé, repris par un second rollback sans recréer le
  parent. Lot : toggles (désactivation confirmée, activation sans question, sans effet), suppression avec objets
  rattachés (question et rollback), rattachés illisibles, réponse perdue au milieu du lot. Le faux OPNsense
  (`ModelApi`) suit le mode de toggle du type. `src/app/service/batch.rs` entre dans le seuil de couverture des
  modules transactionnels (80 %).
- **Test VM NixOS : contrôles de sécurité non vacants.** Compte non root et secrets absents de la ligne de commande et
  de l'environnement vérifiés sur le `MainPID` du service (échec si le processus est absent ou `/proc` illisible),
  au lieu de `ps -C`/`pgrep` qui passaient à vide sans processus.

## [0.3.1](https://github.com/FiveElements/opnsense-mcp/compare/v0.3.0...v0.3.1) (2026-12-20)

### Fonctionnalités

- **Paquet et module NixOS** : `flake.nix` (paquet compilé depuis les sources avec `rustPackages_1_100` et
  `Cargo.lock`, overlay, `nix develop`, `nix fmt`) et module `services.opnsense-mcp` : transport HTTP en boucle locale
  ou sur socket Unix, `DynamicUser`, secrets par `LoadCredential=` (compatibles agenix et sops-nix), `Type=notify`,
  durcissement systemd, filtrage de sortie facultatif. `nix flake check` couvre le paquet et `cargo test`, clippy,
  rustfmt, nixfmt et un test NixOS en VM du module. Exemples dans `examples/nixos` et `examples/mcp-client`.
- **`MCP_HTTP_TOKEN_FILE`** (`--http-token-file`) : jeton HTTP lu dans un fichier réservé à son propriétaire (même
  contrôle que `OPNSENSE_API_KEY_FILE`), prioritaire sur `MCP_HTTP_TOKEN` ; le jeton quitte l'environnement du processus.
- **Socket Unix** (`MCP_HTTP_UNIX_SOCKET`, `--unix-socket`, Unix seulement) : le transport HTTP écoute sur un socket en
  0660 au lieu du port TCP ; l'accès est réservé au propriétaire et au groupe du socket, le jeton reste exigé. Un socket
  orphelin est remplacé, un socket encore servi refusé. Comportement TCP par défaut inchangé.
- **Intégration systemd sans dépendance** : à défaut de valeur explicite, la clé API, le jeton et le CA sont lus dans
  `$CREDENTIALS_DIRECTORY` (`apikey`, `http-token`, `ca.pem`), où le contrôle de mode ne s'applique pas (ACL de
  systemd, mode affiché 0440) ; `READY=1` est envoyé sur `NOTIFY_SOCKET` une fois le port ou le socket ouvert.
  `OPNSENSE_API_KEY`/`OPNSENSE_API_SECRET` ne sont plus exigés par l'analyse des arguments : leur absence est signalée au
  démarrage si aucune autre source n'existe.

- **Comptes et clés d'API en lecture** (#2) : `api_get`/`api_search` sur `auth/user`, `auth/group`, `auth/priv` et les
  listes de clés d'API ; graine OTP, URI OTP, clés SSH, hachages et secrets masqués ; clé d'API réduite à un préfixe de
  6 caractères (`key`, `id`, `uuid` retirés), réponse refusée si une clé entière subsiste ; recherche par phrase refusée
  sur les comptes et les clés (oracle). Les écritures du module `auth` restent interdites (élévation de privilèges).
- **Firmware** (#3) : `core/firmware/get`, `getOptions`, `running`, `upgradestatus` et `info` (vue réduite) sont des
  lectures `api_get` (plus `action (critical)` dans `find_endpoints`) ; `core/firmware/log` lisible sans confirmation
  (effacement refusé) ; réponses du firmware ramenées sous 60 Ko (`truncated: true`).
- **Export du certificat public** (#4) : `action trust/{ca,cert}/generate_file/<uuid>/crt` sans confirmation ; tout autre
  type (`prv`, `pkcs12`, `csr`…) refusé avant l'appel, réponse refusée si elle contient un bloc `PRIVATE KEY`, un PEM
  encodé ou un PKCS#12.
- **Lectures inoffensives sans confirmation** (#5) : une lecture GET reconnue n'est plus une action ; `api_get` pour
  `diagnostics/dns/reverse_lookup` (`address` validée), `trust/cert/user_list`, `trust/*/raw_dump` (PEM retiré),
  `captiveportal/voucher/list_providers` et `list_voucher_groups`, `core/menu/tree`, `ids/settings/check_policy_rule`,
  `relayd/settings/dirty`, `chrony/service/chronyauthdata`, `iperf/*/view` et des tests de présence de paquets ; `action`
  `none` pour `smart/service/{list,info,logs}` et `bind/general/zonetest`.
- **Lot d'écritures confirmé une fois** (outil `batch`) : 1 à 50 `create`, `update`, `delete` ou `toggle` d'une même
  cible d'apply (ou pare-feu + alias/groupes), une seule question qui liste chaque opération (avant → après, valeurs
  en entier, secrets masqués) et l'empreinte du contenu exact ; mêmes contrôles que les outils unitaires ; objets
  relus avant écriture ; si une opération échoue, les écritures du lot sont défaites (`batch_failed`), celles d'avant
  le lot restent en attente. En MRTR, un objet modifié entre les deux tours invalide l'accord.
- **Skills MCP** (SEP-2640, `io.modelcontextprotocol/skills`) : `firewall-change`, `port-forward`, `dns-dhcp-host` et
  `wireguard-peer`, une page chacun, chargés à la demande (`skills/list`, `skills/get`, `skill://<nom>/SKILL.md`) ;
  repli en resources et en prompts du même nom pour les clients sans l'extension ; une ligne dans les instructions.

### Sécurité

- `captiveportal/voucher/list_vouchers` n'est plus lisible par `api_get` (identifiants des vouchers) : seulement par
  `action`, avec confirmation.

- **Installation** : `cargo binstall` (`[package.metadata.binstall]` vers les binaires de la release) et section
  « Installation » du README (binaire vérifié par sha256 et attestation, cargo-binstall, compilation, NixOS).

### Corrections

- **Confirmations** : le formulaire n'a plus de champ ; *Accepter* vaut accord, *Refuser* ou *Annuler* refus
  (élicitation, MRTR et tâches). Le booléen requis `confirm` s'affichait en champ texte « not set » dans Claude Code
  et un Accepter sans le remplir valait refus, d'où une question reposée en boucle.

### Changements

- Prompts recoupant les skills retirés : `open-port` (→ `port-forward`), `publish-service` et `dns-override`
  (→ `dns-dhcp-host`) ; `wireguard-peer` sert désormais le skill (argument `request` facultatif au lieu de `name`,
  `server` et `tunnel_address` obligatoires).

### Intégration continue

- **Job Nix** (`nix.yml`) : `nix flake check -L` sur ubuntu-latest, KVM activé par `cachix/install-nix-action` (épinglée
  par SHA) pour le test NixOS ; pas encore un check requis.
- **CI sur la PR de release sans secret** : la PR de release-please, ouverte avec `GITHUB_TOKEN`, ne déclenchait pas
  la CI (run `pull_request` en `action_required`) et le check requis `ci-success` n'était jamais rapporté. Le job
  `release-pr-ci` de `release-please.yml` lance désormais `ci.yml` par `workflow_dispatch` sur la branche de la PR
  dès qu'elle est créée ou mise à jour (droit `actions: write` seul, sans checkout) ; `RELEASE_PLEASE_TOKEN` reste
  facultatif et, s'il existe, ce lancement est omis. Sans ce jeton, les runs `pull_request` de la PR restent à
  approuver (`gh api -X POST …/actions/runs/<id>/approve`) avant que GitHub autorise la fusion.
- **Fins de ligne** : `.gitattributes` force LF à l'extraction (les skills sont servis et hachés octet par octet ;
  le test échouait sous Windows en CRLF). Build Nix : `AWS_LC_SYS_USE_SYSTEM`, exporté par le hook cargo de nixpkgs,
  est retiré avant le build pour compiler l'aws-lc vendorisé.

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
