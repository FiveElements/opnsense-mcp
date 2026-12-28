//! Domaine DNS et DHCP : Unbound, dnsmasq et Kea (DHCPv4 et DHCPv6).
//!
//! Vérifié contre le source d'OPNsense 26.7.11 (`Unbound/Api/SettingsController.php`, `Dnsmasq/Api/SettingsController.php`,
//! `Kea/Api/Dhcpv{4,6}Controller.php` et leurs modèles XML) :
//! - enveloppes : `host`/`alias`/`dot`/`acl`/`blocklist` (Unbound), `host`/`domainoverride`/`range`/`option`/`tag`/
//!   `boot` (dnsmasq), `subnet4`/`subnet6`/`reservation`/`option`/`peer`/`pd_pool` (Kea) ;
//! - toggle `toggle_x/{uuid}/{0|1}` pour Unbound seulement ; dnsmasq et Kea n'en ont pas ;
//! - suppression refusée si l'objet est référencé (`internalModelUseSafeDelete`) pour dnsmasq et Kea ;
//! - séparateurs : listes à virgules (`AsList`, `CSVListField`, `Multiple`) sauf `pools` des sous-réseaux Kea
//!   (`KeaPoolsField` : une plage par ligne, relevé par le générateur) ;
//! - conteneurs : `option_data` des sous-réseaux et réservations Kea (nom pointé `option_data.routers`) ;
//! - application : `unbound/service/reconfigure`, sauf la DNSBL appliquée par `unbound/service/dnsbl` (bouton Apply de
//!   la page, `blocklists.py update`), `dnsmasq/service/reconfigure`, `kea/service/reconfigure` (arrêt puis
//!   redémarrage de Kea) ;
//! - lecture seule : baux Kea v4/v6 et dnsmasq (`MANUAL` du fichier central).
use super::{Domain, Override};
use crate::domain::actions::{ActionRisk, Rule, rule};

/// Domaine enregistré dans `super::DOMAINS`.
pub const DOMAIN: Domain = Domain { overrides: OVERRIDES, rules: RULES, ..Domain::new("dns-dhcp") };

const SAFE_DELETE: &str =
    "suppression refusée par OPNsense tant qu'un autre objet le référence (SafeDelete) ; pas d'action toggle";

pub const OVERRIDES: &[Override] = &[
    // ---------- Unbound ----------
    Override {
        notes: &[
            "rr=A ou AAAA : server (IP) obligatoire ; rr=MX : mx et mxprio ; rr=TXT : txtdata",
            "hostname vide ou « * » = tout le domaine ; domain obligatoire",
            "aliases est un reflet en lecture, refusé à l'écriture : créer les noms supplémentaires avec unbound.host_alias (host = uuid de l'override)",
            "supprimer un override supprime aussi ses alias (cascade, comptés dans la confirmation)",
        ],
        ..Override::new("unbound.settings.host_override")
    },
    Override {
        notes: &["host (obligatoire) = uuid d'un unbound.host_override ; hostname/domain = nom supplémentaire"],
        ..Override::new("unbound.settings.host_alias")
    },
    Override {
        description: Some("Forwarders DNS Unbound (requêtes d'un domaine, ou de tout le DNS, envoyées à un serveur)"),
        // un forward sans domaine détourne toute la résolution ; un serveur injoignable coupe le DNS
        critical_writes: Some(true),
        notes: &[
            "server obligatoire (IP) ; domain vide = TOUTES les requêtes ; port optionnel",
            "le type est imposé à « forward » par OPNsense ; DNS over TLS : kind unbound.settings.dot",
        ],
        ..Override::new("unbound.settings.forward")
    },
    Override {
        critical_writes: Some(true),
        notes: &[
            "server obligatoire (IP) ; verify = nom attendu dans le certificat TLS ; port 853 par défaut",
            "domain vide = TOUTES les requêtes passent par ce serveur DoT",
        ],
        ..Override::new("unbound.settings.dot")
    },
    Override {
        description: Some("Listes de contrôle d'accès Unbound (clients autorisés à résoudre)"),
        notes: &[
            "name et networks obligatoires ; networks = réseaux CIDR séparés par des virgules",
            "action : allow, deny, refuse, allow_snoop, deny_non_local, refuse_non_local ; deny/refuse sur le LAN coupe le DNS",
        ],
        ..Override::new("unbound.settings.acl")
    },
    Override {
        description: Some(
            "Politiques DNSBL Unbound (listes de blocage, domaines bloqués ou autorisés, réseaux sources)",
        ),
        // la page DNSBL applique par unbound/service/dnsbl (téléchargement des listes puis rechargement)
        apply: Some("unbound/service/dnsbl"),
        notes: &[
            "description obligatoire ; type = listes prédéfinies (ids séparés par des virgules) ; lists = URL de listes",
            "blocklists / allowlists / wildcards : domaines séparés par des virgules (bloquer un domaine : l'ajouter à blocklists)",
            "source_nets : réseaux clients concernés (virgules, même taille et même famille IP) ; vide = tous les clients",
            "apply = unbound/service/dnsbl : retélécharge les listes (accès Internet, charge CPU), effet sans redémarrer Unbound",
            "ajout rapide d'un domaine : action unbound/settings/update_blocklist {uuid, domain, type: blocklists|allowlists}",
        ],
        ..Override::new("unbound.settings.dnsbl")
    },
    // ---------- dnsmasq ----------
    Override {
        description: Some("Hôtes dnsmasq (enregistrements DNS et réservations DHCP)"),
        notes: &[
            "DNS : host + domain + ip ; réservation DHCP : hwaddr (ou client_id) + ip, une seule IPv4, sans joker",
            "ip, hwaddr, cnames et aliases sont des listes séparées par des virgules ; set_tag = uuid d'un dnsmasq.settings.tag",
        ],
        ..Override::new("dnsmasq.settings.host")
    },
    Override {
        description: Some("Surcharges de domaine dnsmasq (serveur DNS par domaine, ipset)"),
        notes: &["domain obligatoire ; ip = serveur amont pour ce domaine (vide + ipset = alias de pare-feu alimenté)"],
        ..Override::new("dnsmasq.settings.domain")
    },
    Override {
        description: Some("Plages DHCP dnsmasq (v4, v6 et annonces de routeur)"),
        notes: &[
            "start_addr obligatoire, end_addr, interface ; IPv6 : constructor + prefix_len ; mode et ra_mode : listes à virgules",
            "une plage sur le mauvais réseau distribue des adresses fausses : vérifier l'interface",
        ],
        ..Override::new("dnsmasq.settings.range")
    },
    Override {
        description: Some("Options DHCP dnsmasq (envoyées ou de correspondance)"),
        // le contrôleur vide set_tag (type=set) ou tag/interface/force (type=match) selon le type posté
        preserve_fields: &["type"],
        notes: &[
            "type=set : option envoyée (option ou option6 + value) ; type=match : pose set_tag quand le client demande l'option",
            "tag et set_tag = uuids de dnsmasq.settings.tag (tag : liste à virgules)",
        ],
        ..Override::new("dnsmasq.settings.option")
    },
    Override {
        description: Some("Étiquettes DHCP dnsmasq (référencées par hôtes, plages, options et démarrage)"),
        notes: &["tag obligatoire ; supprimer une étiquette encore utilisée est refusé"],
        ..Override::new("dnsmasq.settings.tag")
    },
    Override {
        description: Some("Démarrage réseau dnsmasq (PXE : fichier, serveur TFTP)"),
        notes: &["filename obligatoire ; servername/address = serveur TFTP ; tag : uuids séparés par des virgules"],
        ..Override::new("dnsmasq.settings.boot")
    },
    // ---------- Kea DHCPv4 ----------
    Override {
        notes: &[
            "subnet obligatoire (CIDR) ; l'interface doit être cochée dans les réglages généraux (api_get kea/dhcpv4/get)",
            "pools : UNE plage par ligne (« 10.0.0.100-10.0.0.199 » ou CIDR), dans le sous-réseau ; une liste JSON est jointe par retours ligne",
            "option_data.routers, option_data.domain_name_servers, option_data.ntp_servers… : listes à virgules (nom pointé ou objet option_data) ; option_data_autocollect=1 les déduit de l'interface",
            SAFE_DELETE,
        ],
        ..Override::new("kea.dhcpv4.subnet")
    },
    Override {
        notes: &[
            "subnet obligatoire = uuid d'un kea.dhcpv4.subnet ; ip_address dans ce sous-réseau, de préférence hors pools",
            "hw_address OU client_id (pas les deux) ; hostname = nom DNS",
            SAFE_DELETE,
        ],
        ..Override::new("kea.dhcpv4.reservation")
    },
    Override {
        description: Some("Options DHCPv4 Kea personnalisées (code, encodage, données)"),
        notes: &[
            "code, encoding, data et description obligatoires ; rattachées par le champ option des sous-réseaux/réservations",
            SAFE_DELETE,
        ],
        ..Override::new("kea.dhcpv4.option")
    },
    Override {
        description: Some("Pairs de haute disponibilité Kea DHCPv4"),
        notes: &[
            "name, role (primary/standby) et url obligatoires ; le nom local doit valoir ha.this_server_name (défaut : hostname)",
            SAFE_DELETE,
        ],
        ..Override::new("kea.dhcpv4.peer")
    },
    // ---------- Kea DHCPv6 ----------
    Override {
        description: Some("Sous-réseaux DHCPv6 Kea"),
        notes: &[
            "interface obligatoire (cochée dans les réglages généraux v6) ; subnet obligatoire sauf dynamic_prefix=1 (alors vide, pools interdits)",
            "pools : UNE plage par ligne ; option_data.dns_servers / option_data.domain_search : listes à virgules",
            SAFE_DELETE,
        ],
        ..Override::new("kea.dhcpv6.subnet")
    },
    Override {
        description: Some("Réservations DHCPv6 Kea (DUID ou MAC → adresse ou préfixe)"),
        notes: &[
            "subnet obligatoire (uuid kea.dhcpv6.subnet, sans dynamic_prefix) ; ip_address OU prefix ; duid OU hw_address",
            SAFE_DELETE,
        ],
        ..Override::new("kea.dhcpv6.reservation")
    },
    Override {
        aliases: &["kea.pd_pool"],
        description: Some("Pools de délégation de préfixe DHCPv6 Kea"),
        critical_writes: Some(true),
        notes: &[
            "subnet obligatoire ; prefix et prefix_len (sauf sous-réseau à préfixe dynamique) ; delegated_len ≥ prefix_len",
            SAFE_DELETE,
        ],
        ..Override::new("kea.dhcpv6.pd_pool")
    },
    Override {
        aliases: &["kea.option6"],
        description: Some("Options DHCPv6 Kea personnalisées"),
        notes: &["code, encoding, data et description obligatoires", SAFE_DELETE],
        ..Override::new("kea.dhcpv6.option")
    },
    Override {
        aliases: &["kea.peer6"],
        description: Some("Pairs de haute disponibilité Kea DHCPv6"),
        critical_writes: Some(true),
        notes: &["name, role et url obligatoires", SAFE_DELETE],
        ..Override::new("kea.dhcpv6.peer")
    },
];

/// Actions du domaine (après les règles du fichier central : un refus central l'emporte).
pub const RULES: &[Rule] = &[
    rule(
        "kea/ctrl_agent/set",
        ActionRisk::Critical,
        "agent de contrôle Kea : API REST sans authentification, ne jamais l'écouter ailleurs que sur 127.0.0.1",
    ),
    rule("kea/leases4/del_lease", ActionRisk::Confirm, "efface un bail actif : le client devra en redemander un"),
    rule("kea/leases6/del_lease", ActionRisk::Confirm, "efface un bail actif : le client devra en redemander un"),
    rule("kea/*/upload_reservations", ActionRisk::Confirm, "import CSV de réservations en masse (actif après apply)"),
    rule("kea/*/download_reservations", ActionRisk::Forbidden, "export CSV (pas du JSON) : lire par search"),
    rule("kea/ddns/set", ActionRisk::Confirm, "mises à jour DNS dynamiques de Kea (actif après apply)"),
    rule(
        "kea/*/set",
        ActionRisk::Confirm,
        "réglages généraux Kea (interfaces servies, HA, durées de bail ; sous-réseaux, réservations, pairs HA : refusés, passer par leur kind) : actif après apply(kind=\"kea.subnet\")",
    ),
    rule(
        "dnsmasq/settings/upload_hosts",
        ActionRisk::Confirm,
        "import CSV d'hôtes dnsmasq en masse (actif après apply)",
    ),
    rule("dnsmasq/settings/download_hosts", ActionRisk::Forbidden, "export CSV (pas du JSON) : lire par search"),
    rule(
        "dnsmasq/settings/set",
        ActionRisk::Confirm,
        "réglages généraux dnsmasq (interfaces, port 53 partagé avec Unbound ; hôtes, plages, options : refusés, passer par leur kind) : actif après apply",
    ),
    rule(
        "unbound/settings/upload_host_overrides",
        ActionRisk::Confirm,
        "import CSV d'overrides Unbound (remplace ceux de même uuid ; actif après apply)",
    ),
    rule(
        "unbound/settings/download_host_overrides",
        ActionRisk::Forbidden,
        "export CSV (pas du JSON) : lire par search",
    ),
    rule(
        "unbound/settings/set",
        ActionRisk::Confirm,
        "réglages généraux Unbound (overrides, ACL, DoT, DNSBL : refusés, passer par leur kind ; actifs après reconfigure_general)",
    ),
];

#[cfg(test)]
mod tests;
