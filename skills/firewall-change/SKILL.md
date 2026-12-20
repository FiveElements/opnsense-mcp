---
name: firewall-change
description: Modifier des règles de filtrage, du NAT ou des alias OPNsense sans perdre l'accès d'administration (ordre des écritures, un seul apply, anti-lockout, rollback_pending, vérification).
---

# Modifier le pare-feu sans perdre l'accès

S'applique à firewall.rule, firewall.port_forward (d_nat), firewall.outbound_nat, firewall.one_to_one, firewall.alias,
firewall.group. Flux CRUD détaillé : instructions du serveur et list_kinds.

## Étapes

1. **Lire d'abord** : search(kind) (scope="all" pour voir aussi les règles automatiques, dont l'anti-lockout), get
   des objets visés. Repérer l'interface et la règle par lesquelles arrive l'administration (WebGUI, API, SSH).
2. **Ordonner** : dépendances d'abord. Ajout : alias, puis règles ou NAT qui le citent. Retrait : règles et NAT
   d'abord, alias ensuite (OPNsense refuse de supprimer un alias utilisé). Restreindre un accès : créer la nouvelle
   règle pass avant de retirer ou de durcir l'ancienne.
3. **Regrouper** : dry_run de chaque écriture, puis un seul `batch` (une confirmation pour tout le lot, rollback du
   lot si une écriture échoue). Aucun apply entre deux écritures.
4. **Un seul apply** : lot avec des alias → apply(firewall.alias), qui recharge tout pf (règles, NAT et tables
   d'alias) et charge aussi les règles et NAT en attente (loaded_targets) : pas d'apply(firewall.rule) ensuite.
   Sans alias → apply(firewall.rule) (règles et NAT ; il ne recharge pas les tables d'alias). Lire la question :
   écritures chargées, dérive éventuelle, verdict anti-lockout.
5. **Vérifier** : relire les objets (search/get), quelques lignes de api_get diagnostics/firewall/log,
   api_search diagnostics/firewall/query_states sur l'hôte concerné ; demander à l'utilisateur si l'accès répond.

## Pièges

- `lockout_refused` : l'apply couperait certainement l'API. Corriger la règle, ne jamais contourner. Un risque
  seulement possible (alias, source non résolue) est cité dans la confirmation renforcée.
- Renoncer avant l'apply : apply(kind, rollback_pending=true) défait les écritures en attente de la cible (un objet
  supprimé revient avec un nouvel uuid).
- `batch_failed` : le lot s'est arrêté ; lire written, rolled_back, not_rolled_back. Si not_rolled_back > 0
  (rollback incomplet), NE PAS appliquer : suivre next_step (apply(kind, rollback_pending=true)). Avec
  indeterminate=true, l'opération en échec a peut-être eu lieu : relire avec get/search avant toute reprise.
- `confirmation_timeout` : l'utilisateur n'a pas répondu dans le délai ; rien n'a été modifié. Relancer l'appel
  seulement s'il le souhaite (une acceptation tardive du premier dialogue est sans effet).
- `refused_stale` : la configuration a changé hors de ce serveur. Relire ; accept_drift=true seulement si
  l'utilisateur accepte de charger ces changements.
- Après un apply réussi, pas de retour arrière automatique (OPNsense 26.x) : en cas de coupure, restaurer la
  sauvegarde de référence (reference_backup) depuis la console.
- Règles automatiques et legacy : lecture seule. L'ordre suit sequence ; avec quick=1, la première règle qui
  correspond l'emporte.
- Contenu d'un alias : action firewall/alias_util/add ou delete (une entrée, effet immédiat), pas update de content
  (qui remplace toute la liste).
- Réponse perdue : le serveur relit l'objet et ne renvoie jamais un POST ; vérifier avec get avant toute reprise.
