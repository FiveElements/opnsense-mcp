# opnsense-mcp — conception

## Principes
- **Peu d'outils, paramétrés par `kind`** (13 outils) plutôt qu'un outil par endpoint (2 471 dans l'API OPNsense).
- **Sûr par défaut** : lecture seule, secrets masqués côté serveur, sauvegarde locale avant toute écriture,
  dry-run/diff, confirmation de l'humain (élicitation MCP) pour les actions destructives.
- **Erreurs fidèles** : les `validations` OPNsense sont renvoyées champ par champ ; un HTTP 200 `{"result":"failed"}` est une erreur.
- **Empreinte minimale** : binaire unique (~8 Mo), ~7 Mo de mémoire, aucun appel réseau au démarrage.

## Couches
`mcp` (adaptateur rmcp) → `app` (cas d'usage, règles de sécurité) → `domain` (pur : catalogue, kinds, masquage, diff) et `opnsense` (client HTTP).
`app` ne dépend que de traits (`OpnsenseApi`, `BackupStore`, `Confirmer`), d'où des tests rapides avec doublures.

## Faits API OPNsense 26.7 (vérifiés dans le source 26.7.11 et sur une instance réelle)
- Recherche : POST JSON `{current,rowCount,searchPhrase}` → `{rows,total,rowCount,current}` ; `kea/leases4/search` hérite du contrôleur abstrait `leases`.
- Enveloppes : `subnet4`, `reservation`, `host` (host_override), `alias` (host_alias et alias de pare-feu), `client`, `server`, `rule`.
- Kea n'a pas d'action toggle ; WireGuard `toggle_client|server/{uuid}/{0|1}`.
- Pare-feu : plus de `savepoint`/`cancel_rollback`/`revert` ; `firewall/filter/apply` recharge simplement. D'où : confirmation **avant**, sauvegarde, apply, vérification que l'API répond.
- `search_rule` mêle règles utilisateur et règles automatiques/legacy (`is_automatic`, `legacy`) : ces dernières sont en lecture seule (paramètre `scope`).
- `wireguard/service/show` : un pair runtime sans `name` n'existe plus en configuration → changement en attente d'apply.
- `core/backup/download/this` renvoie la dernière révision de `/conf/backup`.

## Protocole MCP
Annoncé et plafonné à `2025-11-25` : l'élicitation classique (requête serveur → client) n'existe plus en `2026-07-28` (remplacée par MRTR).

## Feuille de route
- `firewall_explain` : résoudre une ligne du journal (rid/label) vers sa règle, automatique comprise.
- Subscriptions `resources/updated` (nouveau bail Kea, handshake WireGuard, passerelles/failover).
- MRTR (2026-07-28) et Tasks pour les opérations longues.
- Audit des dernières modifications via `core/backup/backups/this`.
- Kinds supplémentaires : routes/passerelles, Unbound forward/dnsbl, Kea DHCPv6, NAT.
