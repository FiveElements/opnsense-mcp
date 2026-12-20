---
name: wireguard-peer
description: Ajouter un pair WireGuard sur OPNsense avec une PSK générée par OPNsense ("<generate>"), des allowed IPs correctes, l'apply et le contrôle du handshake avec wireguard_status.
---

# Ajouter un pair WireGuard

## Étapes

1. **Instance** : search(kind="wireguard.server") puis get : uuid, réseau du tunnel, port d'écoute.
2. **Adresse du pair** : une IP libre du réseau du tunnel (search(kind="wireguard.client") pour celles déjà prises),
   en /32 (/128 en IPv6).
3. **Clés** : la clé privée est générée sur l'appareil et ne transite jamais par la conversation ; demander à
   l'utilisateur la seule clé publique.
4. **Créer** : create(kind="wireguard.client", item={name, pubkey, psk: "<generate>", tunneladdress: "<IP>/32",
   keepalive: "25", servers: "<uuid de l'instance>"}), dry_run d'abord puis confirmation (la PSK est générée par
   OPNsense après l'accord, jamais renvoyée).
5. **Allowed IPs** : côté OPNsense, tunneladdress = adresses que le pair peut émettre (son /32, plus les réseaux
   situés derrière lui s'il route un site). Côté appareil, AllowedIPs = réseaux à joindre par le tunnel (réseau du
   tunnel et LAN voulus, 0.0.0.0/0 pour tout le trafic).
6. **Apply** : apply(kind="wireguard.client") recharge WireGuard et pf (anti-lockout, coupure brève des tunnels).
7. **Contrôle** : après connexion de l'appareil, wireguard_status : le pair a un handshake récent. L'utilisateur
   copie lui-même la PSK depuis l'interface OPNsense (VPN > WireGuard > Peers) vers l'appareil.

## Pièges

- servers est une chaîne d'uuids séparés par des virgules, jamais un tableau.
- "<generate>" crée une nouvelle clé à chaque appel : un seul create (ou update) ; rotation : prompt rotate-psk.
- Pas de handshake : endpoint ou port faux côté appareil, pas de règle pass UDP sur le port de l'instance (WAN),
  clé publique erronée.
- Handshake sans trafic : pas de règle pass sur l'interface WireGuard, ou AllowedIPs trop étroites.
