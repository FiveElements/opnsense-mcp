---
name: dns-dhcp-host
description: Publier un hôte sur le réseau local avec OPNsense, override DNS Unbound puis réservation DHCP Kea (IP hors pool, pas de double A), apply d'Unbound et de Kea, caches.
---

# Publier un hôte (DNS Unbound + réservation Kea)

## Étapes

1. **Lire** : search(kind="kea.lease", phrase="<MAC>") pour le bail et le sous-réseau ; search(kind="kea.subnet")
   puis get : réseau et pools (une plage par ligne).
2. **Choisir l'IP** : dans le sous-réseau, hors de tous les pools. Contrôler
   search(kind="kea.reservation", phrase="<IP>") et search(kind="unbound.host_override", phrase="<nom>") : s'il
   existe déjà une réservation ou un enregistrement pour ce nom, le modifier (update) au lieu d'en créer un second.
3. **Override Unbound** : create(kind="unbound.host_override", item={hostname, domain, rr: "A" (AAAA en IPv6),
   server: "<IP>", description}), dry_run d'abord.
4. **Réservation Kea** : create(kind="kea.reservation", item={subnet: "<uuid du sous-réseau>", ip_address,
   hw_address, hostname, description}), dry_run d'abord.
5. **Appliquer** les deux cibles (un apply chacune, chacun confirmé) : apply(kind="unbound.host_override") recharge
   Unbound (courte coupure DNS) ; apply(kind="kea.reservation") arrête puis redémarre Kea (courte coupure DHCP).
6. **Caches** : l'appareil ne prend l'IP qu'au renouvellement de son bail ; pour forcer, action
   kea/leases4/del_lease/<IP actuelle> (confirmée) puis reconnexion de l'appareil. Les clients DNS gardent
   l'ancienne réponse jusqu'au TTL : vider le cache de l'OS ou du navigateur ; si Unbound répond encore l'ancienne
   valeur, service_control(name="unbound", action="restart") (confirmé).
7. **Vérifier** : api_get unbound/diagnostics/listlocaldata, search(kind="kea.reservation", phrase="<IP>").

## Pièges

- IP dans un pool : refus de Kea (« within the dynamic pool ») ou conflit avec un bail futur.
- Double A : deux overrides du même nom donnent des réponses alternées ; un seul override par nom, des alias
  (unbound.host_alias) pour les autres noms.
- hw_address ou client_id, jamais les deux ; subnet est l'uuid du sous-réseau, pas son CIDR.
- Unbound et Kea ont des apply distincts : un `batch` par cible, pas un lot mêlant les deux.
- Supprimer un override supprime aussi ses alias (le nombre est cité dans la confirmation).
