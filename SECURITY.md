# Politique de sécurité

## Versions prises en charge

Seule la dernière version publiée reçoit des correctifs de sécurité.

## Signaler une vulnérabilité

Ne publiez pas de vulnérabilité dans une issue publique. Utilisez le signalement privé de GitHub :
onglet **Security**, puis **Report a vulnerability** sur https://github.com/FiveElements/opnsense-mcp/security/advisories/new.

Merci d'indiquer la version, la configuration (transport stdio ou HTTP, `OPNSENSE_ALLOW_WRITES`), les étapes de
reproduction et l'impact estimé. Une première réponse est visée sous 7 jours.

## Périmètre

- Fuite de secrets OPNsense (clés API, PSK, clés privées, certificats, contenu de `config.xml`) dans les réponses
  MCP, les journaux ou les sauvegardes.
- Contournement d'une confirmation humaine (élicitation) ou du mode lecture seule.
- Contournement des listes de refus d'`api_get`.
- Exposition du transport HTTP au-delà de la boucle locale, ou contournement du jeton Bearer et de la validation
  d'`Origin`.

Le serveur ne doit jamais être exposé sur Internet, et l'API OPNsense non plus.
