---
name: port-forward
description: Publier un service interne par redirection de port OPNsense (NAT de destination), avec sa règle de filtrage associée, un alias de source éventuel et la suppression propre de l'ensemble.
---

# Redirection de port (NAT de destination)

Compléter avec le skill firewall-change (ordre, apply unique, anti-lockout).

## Créer

1. **Garde-fous** : le port externe ne doit pas être celui de la WebGUI, de l'API ou de SSH sur l'interface
   d'entrée (la redirection les masquerait). search(kind="firewall.port_forward", phrase="<port>") : pas de doublon.
   La cible doit avoir une adresse fixe (réservation DHCP : skill dns-dhcp-host).
2. **Source** : préférer un alias (hôtes, réseaux, GeoIP) à any. Créer ou compléter l'alias avant la redirection.
3. **Redirection** : create(kind="firewall.port_forward", item={interface, ipprotocol: "inet", protocol: "tcp",
   "source.network": "<alias ou any>", "destination.network": "<interface>ip", "destination.port": "<port externe>",
   target: "<IP interne>", "local-port": "<port interne>", pass: "pass", descr}), dry_run d'abord.
4. **Règle de filtrage associée** : pass="pass" fait générer la règle pass par OPNsense (rien d'autre à créer).
   pass="" : règle manuelle à créer dans le même lot, firewall.rule {action: "pass", interface, direction: "in",
   protocol, destination_net: "<IP interne>", destination_port: "<port interne>", description reprenant celle de la
   redirection}.
5. Alias, redirection et règle dans un seul `batch`, puis un seul apply : lot avec un alias →
   apply(kind="firewall.alias"), qui charge aussi redirections et règles en attente ; sans alias →
   apply(kind="firewall.port_forward"), qui ne recharge pas les tables d'alias.
6. **Vérifier** : search de la redirection, api_get diagnostics/firewall/log filtré sur le port, test depuis
   l'extérieur par l'utilisateur.

## Supprimer proprement

1. get de la redirection : relever pass, la description, la cible et l'alias de source.
2. Règle manuelle liée (pass="") : la retrouver (search firewall.rule sur la description ou l'IP interne).
3. Un seul `batch` : supprimer la redirection, puis la règle manuelle ; l'alias en dernier et seulement s'il ne sert
   plus ailleurs (OPNsense refuse sinon). Puis un seul apply, choisi comme à la création
   (alias supprimé dans le lot → firewall.alias).

## Pièges

- Les ports n'existent qu'avec protocol tcp, udp ou tcp/udp.
- La règle générée par pass="pass" suit la redirection : ne pas la modifier à part.
- Un client interne qui vise l'adresse publique a besoin du NAT réflexif (réglage global), pas d'une seconde
  redirection.
- toggle d'une redirection : sens inversé côté OPNsense (disabled), traduit par le serveur.
