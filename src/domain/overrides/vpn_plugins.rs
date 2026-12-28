//! Domaine **VPN et plugins** : WireGuard, OpenVPN, IPsec (cœur 26.7.11) et plugins courants (HAProxy, nginx, Caddy,
//! client ACME, FRR, Telegraf, ZeroTier, Tailscale, CrowdSec, ntopng).
//!
//! Surcharges des kinds générés (vérifiées dans les contrôleurs PHP et les modèles XML de 26.7.11) et règles de
//! l'outil `action` propres au domaine. Enregistré par une ligne dans `overrides::DOMAINS`.
//!
//! Faits vérifiés dans le source :
//! - WireGuard : `setClientAction` repart de `servers=[]` si le champ manque (d'où `preserve_fields`, surcharge
//!   centrale) ; `delClientAction` retire aussi le pair des `peers` des instances ; `privkey` d'une instance est
//!   obligatoire (`Required`), `pubkey` d'un pair obligatoire et unique. `key_pair` et `psk` (GET) génèrent des
//!   secrets : jamais exposés tels quels, seulement par le déclencheur `<generate>` (`KeyGen`).
//! - OpenVPN : `gen_key/<type>` (`secret`, `tls-auth`, `tls-crypt`, `tls-crypt-v2-server`), choisi d'après le
//!   `mode` de la clé statique comme dans la GUI ; export client interdit (clés).
//! - IPsec : `delConnectionAction` supprime aussi locals, remotes et children de la connexion ; PSK et clés privées
//!   masquées ; `gen_key_pair` reste interdit.
//! - Plugins : HAProxy, nginx, Caddy (reverse proxy) et FRR (BGP, OSPF, OSPFv3) utilisent `internalModelUseSafeDelete` ;
//!   les toggles FRR et le frontend HAProxy sont des bascules ; ZeroTier écrit sans apply (`join`/`leave` immédiats).
//!   Un plugin non installé répond HTTP 404 : le service le traduit en `ServiceError::ModuleMissing` (paquet cité).
use super::{Domain, KeyGen, Override};
use crate::domain::{
    actions::{ActionRisk, Rule, rule},
    kinds::Cascade,
};

const SAFE_DELETE: &[&str] = &["suppression refusée par OPNsense si l'objet est encore référencé (SafeDelete)"];

/// Kind d'un contrôleur à SafeDelete, sans autre surcharge.
const fn safe(id: &'static str) -> Override {
    Override { notes: SAFE_DELETE, ..Override::new(id) }
}

/// Paquet OPNsense d'un module de plugin (message « plugin non installé »).
const PACKAGES: &[(&str, &str)] = &[
    ("acmeclient", "os-acme-client"),
    ("quagga", "os-frr"),
    ("haproxy", "os-haproxy"),
    ("nginx", "os-nginx"),
    ("caddy", "os-caddy"),
    ("telegraf", "os-telegraf"),
    ("zerotier", "os-zerotier"),
    ("tailscale", "os-tailscale"),
    ("crowdsec", "os-crowdsec"),
    ("ntopng", "os-ntopng"),
];

/// Domaine enregistré dans `super::DOMAINS`.
pub const DOMAIN: Domain = Domain { overrides: OVERRIDES, rules: RULES, ..Domain::new("vpn-plugins") };

/// Nom du paquet du plugin qui fournit `module` (`os-<module>` par défaut).
pub fn plugin_package(module: &str) -> String {
    PACKAGES.iter().find(|(m, _)| *m == module).map_or_else(|| format!("os-{module}"), |(_, p)| (*p).to_owned())
}

pub const OVERRIDES: &[Override] = &[
    // ---- WireGuard (cœur) ----
    Override {
        keygen: Some(KeyGen {
            endpoint: "wireguard/client/psk",
            arg_field: "",
            arg_map: &[],
            fields: &[("psk", "psk")],
        }),
        notes: &[
            "pubkey (clé publique du pair) obligatoire et unique ; tunneladdress en CIDR",
            "servers : uuid des instances (virgules) ; conservé tel quel quand le patch ne le donne pas",
            "delete retire aussi le pair des peers de ses instances",
            "psk=\"<generate>\" : PSK générée par OPNsense après confirmation, jamais affichée (à relire dans la GUI pour le pair distant)",
        ],
        ..Override::new("wireguard.client.client")
    },
    Override {
        keygen: Some(KeyGen {
            endpoint: "wireguard/server/key_pair",
            arg_field: "",
            arg_map: &[],
            fields: &[("privkey", "privkey"), ("pubkey", "pubkey")],
        }),
        notes: &[
            "privkey obligatoire : privkey=\"<generate>\" fait générer la paire par OPNsense (confirmé ; seule pubkey apparaît)",
            "peers : uuid des pairs (wireguard.client.client) ; réglages globaux : api_get wireguard/general/get, action wireguard/general/set",
        ],
        ..Override::new("wireguard.server.server")
    },
    // ---- OpenVPN (cœur) ----
    Override {
        description: Some("Instances OpenVPN (serveurs et clients)"),
        critical_writes: Some(true),
        notes: &[
            "cert/ca : références du magasin de certificats ; tls_key : uuid d'une openvpn.instances.static_key",
            "export des configurations clientes interdit (clés) ; sessions : api_get openvpn/service/search_sessions",
        ],
        ..Override::new("openvpn.instances.instance")
    },
    Override {
        description: Some("Clés statiques OpenVPN (tls-auth, tls-crypt)"),
        keygen: Some(KeyGen {
            endpoint: "openvpn/instances/gen_key",
            arg_field: "mode",
            arg_map: &[("crypt", "tls-crypt"), ("auth", "tls-auth"), ("crypt-v2", "tls-crypt-v2-server")],
            fields: &[("key", "key")],
        }),
        notes: &[
            "key jamais renvoyée ; key=\"<generate>\" la fait générer selon mode (crypt → tls-crypt, auth → tls-auth, crypt-v2 → tls-crypt-v2-server)",
            "pas d'action toggle",
        ],
        ..Override::new("openvpn.instances.static_key")
    },
    Override {
        description: Some("Surcharges par client OpenVPN (CSO : réseaux poussés, adresse fixe)"),
        notes: &["common_name = CN du certificat client ; servers : instances concernées"],
        ..Override::new("openvpn.client_overwrites.cso")
    },
    // ---- IPsec (cœur, swanctl) ----
    Override {
        description: Some("Connexions IPsec (swanctl : version IKE, adresses, propositions)"),
        critical_writes: Some(true),
        // delConnectionAction supprime aussi locals, remotes et children : pre-images de tous, rejouées par un rollback
        cascades: &[
            Cascade { kind: "ipsec.connections.local", field: "connection" },
            Cascade { kind: "ipsec.connections.remote", field: "connection" },
            Cascade { kind: "ipsec.connections.child", field: "connection" },
        ],
        notes: &[
            "delete supprime aussi les locals, remotes et children de la connexion",
            "sessions en lecture : api_get ipsec/sessions/search_phase1 et search_phase2 ; connect/disconnect par action",
        ],
        ..Override::new("ipsec.connections.connection")
    },
    Override {
        description: Some("Authentification locale d'une connexion IPsec (psk, pubkey, eap…)"),
        notes: &["connection (uuid) obligatoire ; la PSK elle-même vit dans ipsec.pre_shared_keys.item"],
        ..Override::new("ipsec.connections.local")
    },
    Override {
        description: Some("Authentification distante d'une connexion IPsec"),
        notes: &["connection (uuid) obligatoire"],
        ..Override::new("ipsec.connections.remote")
    },
    Override {
        description: Some("Enfants IPsec (SA, sélecteurs de trafic)"),
        notes: &["connection (uuid) obligatoire"],
        ..Override::new("ipsec.connections.child")
    },
    Override { description: Some("Pools d'adresses IPsec (clients nomades)"), ..Override::new("ipsec.pools.pool") },
    Override { description: Some("Entrées SPD manuelles IPsec"), ..Override::new("ipsec.manual_spd.spd") },
    Override {
        description: Some("Interfaces VTI IPsec (IPsec routé)"),
        critical_writes: Some(true),
        ..Override::new("ipsec.vti.vti")
    },
    Override {
        description: Some("Clés pré-partagées IPsec (PSK, EAP, XAuth)"),
        notes: &["Key jamais renvoyée (<set>/<empty>) ; ident/remote_ident identifient la paire ; pas d'action toggle"],
        ..Override::new("ipsec.pre_shared_keys.item")
    },
    Override {
        description: Some("Paires de clés IPsec (RSA/ECDSA, clé privée masquée)"),
        notes: &["génération (ipsec/key_pairs/gen_key_pair) non exposée : créer la paire dans la GUI"],
        ..Override::new("ipsec.key_pairs.item")
    },
    // ---- HAProxy (os-haproxy, SafeDelete) ----
    Override {
        description: Some("Frontends HAProxy (écoute, certificats, règles)"),
        notes: &[
            "suppression refusée par OPNsense si l'objet est encore référencé (SafeDelete) ; toggle = bascule seule",
        ],
        ..Override::new("haproxy.settings.frontend")
    },
    Override {
        description: Some("Backends HAProxy (pools de serveurs)"),
        notes: SAFE_DELETE,
        ..Override::new("haproxy.settings.backend")
    },
    Override {
        description: Some("Serveurs réels HAProxy"),
        notes: SAFE_DELETE,
        ..Override::new("haproxy.settings.server")
    },
    Override {
        description: Some("Utilisateurs HAProxy (mot de passe masqué)"),
        notes: SAFE_DELETE,
        ..Override::new("haproxy.settings.user")
    },
    safe("haproxy.settings.acl"),
    safe("haproxy.settings.action"),
    safe("haproxy.settings.cpu"),
    safe("haproxy.settings.errorfile"),
    safe("haproxy.settings.fcgi"),
    safe("haproxy.settings.group"),
    safe("haproxy.settings.healthcheck"),
    safe("haproxy.settings.lua"),
    safe("haproxy.settings.mailer"),
    safe("haproxy.settings.mapfile"),
    safe("haproxy.settings.resolver"),
    // ---- nginx (os-nginx, SafeDelete, pas de toggle) ----
    safe("nginx.settings.cache_path"),
    safe("nginx.settings.credential"),
    safe("nginx.settings.custompolicy"),
    safe("nginx.settings.errorpage"),
    safe("nginx.settings.httprewrite"),
    safe("nginx.settings.httpserver"),
    safe("nginx.settings.ipacl"),
    safe("nginx.settings.limit_request_connection"),
    Override {
        notes: &[
            "suppression refusée par OPNsense si l'objet est encore référencé (SafeDelete)",
            "key (variable de limitation, pas un secret) est masqué par prudence : le relire dans la GUI",
        ],
        ..Override::new("nginx.settings.limit_zone")
    },
    safe("nginx.settings.location"),
    safe("nginx.settings.naxsirule"),
    safe("nginx.settings.proxy_cache_valid"),
    safe("nginx.settings.resolver"),
    safe("nginx.settings.security_header"),
    safe("nginx.settings.snifwd"),
    safe("nginx.settings.streamserver"),
    safe("nginx.settings.syslog_target"),
    safe("nginx.settings.tls_fingerprint"),
    safe("nginx.settings.upstream"),
    safe("nginx.settings.upstreamserver"),
    safe("nginx.settings.userlist"),
    // ---- Caddy (os-caddy, SafeDelete) ----
    Override {
        description: Some("Domaines du reverse proxy Caddy"),
        notes: SAFE_DELETE,
        ..Override::new("caddy.reverse_proxy.reverse_proxy")
    },
    Override {
        description: Some("Handlers Caddy (routage vers les upstreams)"),
        notes: SAFE_DELETE,
        ..Override::new("caddy.reverse_proxy.handle")
    },
    Override {
        description: Some("Authentification basique Caddy (mot de passe masqué)"),
        notes: SAFE_DELETE,
        ..Override::new("caddy.reverse_proxy.basic_auth")
    },
    safe("caddy.reverse_proxy.access_list"),
    Override {
        description: Some(
            "En-têtes HTTP Caddy (valeur masquée si le nom est secret : Authorization, Cookie, X-Api-Key…)",
        ),
        notes: SAFE_DELETE,
        ..Override::new("caddy.reverse_proxy.header")
    },
    safe("caddy.reverse_proxy.layer4"),
    safe("caddy.reverse_proxy.layer4_openvpn"),
    safe("caddy.reverse_proxy.subdomain"),
    // ---- client ACME (os-acme-client) ----
    Override {
        description: Some("Comptes ACME (clé de compte et EAB masquées)"),
        notes: &["enregistrement auprès de l'AC : action acmeclient/accounts/register/<uuid>"],
        ..Override::new("acmeclient.accounts.account")
    },
    Override {
        description: Some("Certificats ACME (Let's Encrypt…)"),
        notes: &[
            "delete supprime aussi le certificat émis (remove-cert)",
            "émission/renouvellement : action acmeclient/certificates/sign/<uuid> ; révocation : revoke (renforcée)",
        ],
        ..Override::new("acmeclient.certificates.certificate")
    },
    Override {
        description: Some("Validations ACME (HTTP-01, DNS-01 : identifiants d'API DNS masqués)"),
        ..Override::new("acmeclient.validations.validation")
    },
    Override {
        description: Some("Automatisations ACME après émission (secrets masqués)"),
        ..Override::new("acmeclient.actions.action")
    },
    // ---- FRR (os-frr, module quagga ; BGP/OSPF/OSPFv3 en SafeDelete) ----
    Override {
        description: Some("Voisins BGP (FRR, mot de passe masqué)"),
        notes: &["suppression refusée si l'objet est encore référencé (SafeDelete) ; toggle = bascule seule"],
        ..Override::new("quagga.bgp.neighbor")
    },
    Override {
        notes: &[
            "suppression refusée si l'objet est encore référencé (SafeDelete) ; toggle = bascule seule",
            "community est masqué par prudence (nom partagé avec SNMP) : le relire dans la GUI",
        ],
        ..Override::new("quagga.bgp.communitylist")
    },
    safe("quagga.bgp.aspath"),
    safe("quagga.bgp.peergroup"),
    safe("quagga.bgp.prefixlist"),
    safe("quagga.bgp.redistribution"),
    safe("quagga.bgp.routemap"),
    safe("quagga.ospfsettings.area"),
    Override {
        description: Some("Interfaces OSPF (FRR, clé d'authentification masquée)"),
        notes: SAFE_DELETE,
        ..Override::new("quagga.ospfsettings.interface")
    },
    safe("quagga.ospfsettings.neighbor"),
    safe("quagga.ospfsettings.network"),
    safe("quagga.ospfsettings.prefixlist"),
    safe("quagga.ospfsettings.redistribution"),
    safe("quagga.ospfsettings.routemap"),
    safe("quagga.ospf6settings.area"),
    safe("quagga.ospf6settings.interface"),
    safe("quagga.ospf6settings.prefixlist"),
    safe("quagga.ospf6settings.redistribution"),
    safe("quagga.ospf6settings.routemap"),
    Override {
        description: Some("Routes statiques FRR (staticd)"),
        // une route statique fausse détourne le trafic, administration comprise
        critical_writes: Some(true),
        ..Override::new("quagga.static.route")
    },
    // ---- Tailscale, ZeroTier ----
    Override {
        description: Some("Sous-réseaux annoncés par Tailscale (subnet router)"),
        notes: &["clé d'authentification : api_get tailscale/authentication/get (masquée)"],
        ..Override::new("tailscale.settings.subnet")
    },
    Override {
        description: Some("Réseaux ZeroTier rejoints"),
        // toggle et delete font join/leave immédiatement (pas d'apply)
        critical_writes: Some(true),
        notes: &[
            "pas d'apply : seuls toggle et delete rejoignent ou quittent le réseau (join/leave immédiats, toggle = bascule seule) ; create et update n'enregistrent que la configuration : create avec enabled=1 ne rejoint pas le réseau, un networkId modifié sur un réseau actif laisse l'ancien rejoint (désactiver puis réactiver par toggle)",
            "add ne renvoie pas d'uuid : le relire par search ; service ZeroTier désactivé → result=service_not_enabled",
        ],
        ..Override::new("zerotier.network.network")
    },
];

use ActionRisk::{Confirm, Critical, Forbidden, None as Free};

/// Actions du domaine (précisent `actions::RULES` sans l'assouplir, voir `actions::find_rule`).
pub const RULES: &[Rule] = &[
    // ---- générateurs de secrets : seulement via create/update et le déclencheur <generate> ----
    rule(
        "wireguard/server/key_pair",
        Forbidden,
        "génère une clé privée : create/update wireguard.server avec privkey=\"<generate>\"",
    ),
    rule("wireguard/client/psk", Forbidden, "génère une PSK : create/update wireguard.client avec psk=\"<generate>\""),
    rule(
        "wireguard/client/add_client_builder",
        Forbidden,
        "générateur de configuration cliente (clé privée du pair) : utiliser create(kind=wireguard.client)",
    ),
    rule("acmeclient/service/reset", Forbidden, "efface l'état du client ACME (comptes, certificats)"),
    // ---- WireGuard ----
    rule("wireguard/general/set", Critical, "active ou désactive WireGuard entier (tous les tunnels)"),
    // ---- IPsec ----
    rule("ipsec/sessions/connect", Confirm, "établit un tunnel IPsec")
        .relaxing("établir un tunnel n'en coupe aucun : confirmation simple, sous le défaut critique du module"),
    rule("ipsec/sessions/disconnect", Critical, "coupe un tunnel IPsec (accès distant perdu possible)"),
    rule("ipsec/connections/toggle", Critical, "active ou désactive IPsec entier"),
    rule("ipsec/tunnel/toggle", Critical, "active ou désactive IPsec entier (anciens tunnels)"),
    rule("ipsec/legacy_subsystem/apply_config", Critical, "recharge IPsec : tous les tunnels sont renégociés"),
    // ---- OpenVPN ----
    rule("openvpn/service/start_service", Confirm, "démarre une instance OpenVPN")
        .relaxing("démarrer une instance n'en coupe aucune : confirmation simple, sous le défaut critique du module"),
    // ---- client ACME ----
    rule("acmeclient/service/configtest", Free, "vérification de la configuration"),
    // connexion sortante vers l'hôte choisi dans le corps (sftp_host, remote_ssh_host…) avec l'identité SSH du pare-feu
    rule(
        "acmeclient/actions/sftp_test_connection",
        Confirm,
        "connexion SFTP sortante vers l'hôte du corps, avec l'identité SSH du pare-feu",
    ),
    rule(
        "acmeclient/actions/ssh_test_connection",
        Confirm,
        "connexion SSH sortante vers l'hôte du corps, avec l'identité SSH du pare-feu",
    ),
    rule(
        "acmeclient/actions/sftp_get_identity",
        Confirm,
        "crée au besoin l'identité SSH du client ACME (clé publique renvoyée)",
    ),
    rule(
        "acmeclient/actions/ssh_get_identity",
        Confirm,
        "crée au besoin l'identité SSH du client ACME (clé publique renvoyée)",
    ),
    rule("acmeclient/accounts/register", Confirm, "enregistre le compte auprès de l'autorité de certification"),
    rule("acmeclient/certificates/sign", Confirm, "émet ou renouvelle un certificat (limites de taux de l'AC)"),
    rule("acmeclient/certificates/automation", Confirm, "exécute les automatisations (redémarrages, envois SFTP…)"),
    rule("acmeclient/certificates/import", Confirm, "importe le certificat dans le magasin OPNsense"),
    rule("acmeclient/certificates/revoke", Critical, "révoque un certificat (irréversible, services TLS concernés)"),
    rule("acmeclient/certificates/removekey", Critical, "supprime la clé privée du certificat (irréversible)"),
    rule("acmeclient/service/signallcerts", Confirm, "renouvelle tous les certificats (limites de taux de l'AC)"),
    rule("acmeclient/settings/fetch_cron_integration", Confirm, "crée ou modifie la tâche cron de renouvellement"),
    rule(
        "acmeclient/settings/fetch_h_a_proxy_integration",
        Confirm,
        "modifie la configuration HAProxy et le redémarre",
    ),
    // ---- HAProxy ----
    rule("haproxy/service/configtest", Free, "vérification de la configuration générée"),
    rule("haproxy/service/stop", Critical, "arrête le reverse proxy : services publiés coupés"),
    rule("haproxy/maintenance/server_state", Confirm, "change l'état d'un serveur (maintenance, drain : trafic coupé)"),
    rule("haproxy/maintenance/server_state_bulk", Confirm, "change l'état de plusieurs serveurs"),
    rule("haproxy/maintenance/server_weight", Confirm, "change le poids d'un serveur"),
    rule("haproxy/maintenance/server_weight_bulk", Confirm, "change le poids de plusieurs serveurs"),
    rule("haproxy/maintenance/cert_sync", Confirm, "synchronise les certificats (rechargement à chaud)"),
    rule("haproxy/maintenance/cert_sync_bulk", Confirm, "synchronise tous les certificats (rechargement à chaud)"),
    rule("haproxy/maintenance/cert_actions", Confirm, "régénère les templates HAProxy (comparaison de certificats)"),
    rule("haproxy/maintenance/cert_diff", Confirm, "régénère les templates HAProxy (comparaison de certificats)"),
    rule("haproxy/maintenance/fetch_cron_integration", Confirm, "crée ou modifie les tâches cron HAProxy"),
    // ---- nginx, Caddy ----
    rule("nginx/settings/testconfig", Free, "vérification de la configuration générée"),
    rule("nginx/settings/downloadrules", Confirm, "télécharge les règles NAXSI"),
    rule("nginx/bans/delban", Confirm, "lève un bannissement (débloque une IP)"),
    rule("nginx/service/stop", Critical, "arrête le reverse proxy : services publiés coupés"),
    rule("caddy/service/stop", Critical, "arrête le reverse proxy : services publiés coupés"),
    // ---- CrowdSec, ntopng ----
    rule("crowdsec/service/stop", Critical, "arrête CrowdSec : plus aucun blocage"),
    rule("ntopng/service/checkredis", Confirm, "vérifie ou installe la dépendance Redis"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{
            actions::classify,
            catalog::Catalog,
            kinds::{Apply, KindId, Risk, ToggleMode},
        },
        opnsense::ApiPath,
    };

    /// Modules du domaine (cœur et plugins).
    pub const MODULES: &[&str] = &[
        "wireguard",
        "openvpn",
        "ipsec",
        "haproxy",
        "nginx",
        "caddy",
        "acmeclient",
        "quagga",
        "telegraf",
        "zerotier",
        "tailscale",
        "crowdsec",
        "ntopng",
    ];

    #[test]
    fn overrides_target_domain_kinds() {
        for o in OVERRIDES {
            let m = o.id.split('.').next().unwrap();
            assert!(MODULES.contains(&m), "{} hors domaine", o.id);
            assert!(KindId::parse(o.id).is_some(), "{}", o.id);
        }
        for r in RULES {
            let m = r.pattern.split('/').next().unwrap();
            assert!(MODULES.contains(&m), "{} hors domaine", r.pattern);
        }
    }

    #[test]
    fn keygen_endpoints_exist_and_targets_are_secret() {
        let c = Catalog::embedded();
        for k in KindId::all().filter(|k| k.spec().keygen.is_some()) {
            let s = k.spec();
            let kg = s.keygen.unwrap();
            let e = crate::domain::kinds::Endpoint3::parse(kg.endpoint).unwrap();
            let found = c.lookup(&e.module, &e.controller, &e.command).unwrap_or_else(|| panic!("{}", kg.endpoint));
            assert!(found.allows_get(), "{}", kg.endpoint);
            let trigger = kg.trigger_field();
            assert!(
                crate::domain::redact::Redactor::default().is_secret_field_in(trigger, &s.secret_fields),
                "{} : le déclencheur {trigger} doit être un champ secret",
                s.id
            );
            // le générateur n'est jamais atteignable par action ni api_get
            assert!(classify(&e.path()).is_ok_and(|p| p.risk == ActionRisk::Forbidden), "{}", kg.endpoint);
            assert!(c.is_safe_read(&e.module, &e.controller, &e.command).is_err(), "{}", kg.endpoint);
        }
        assert_eq!(KindId::of("wireguard.server").spec().keygen.unwrap().trigger_field(), "privkey");
        assert_eq!(KindId::of("wireguard.client").spec().keygen.unwrap().trigger_field(), "psk");
        assert_eq!(KindId::of("openvpn.instances.static_key").spec().keygen.unwrap().trigger_field(), "key");
    }

    #[test]
    fn vpn_specs_match_the_php_source() {
        let wg = KindId::of("wireguard.client").spec();
        assert_eq!(wg.preserve_fields, vec!["servers".to_string()]);
        assert!(wg.secret_fields.iter().any(|f| f == "psk") && wg.secret_fields.iter().any(|f| f == "privkey"));
        assert_eq!(wg.crud.as_ref().unwrap().toggle.as_ref().unwrap().mode, ToggleMode::Target);
        let srv = KindId::of("wireguard.server").spec();
        assert!(srv.critical_writes && srv.apply_risk == Risk::Critical);
        assert_eq!(srv.apply_label(), "wireguard/service/reconfigure");

        let inst = KindId::of("openvpn.instances.instance").spec();
        assert_eq!(inst.crud.as_ref().unwrap().body_key, "instance");
        assert_eq!(inst.crud_path(crate::domain::kinds::CrudVerb::Set).unwrap().to_string(), "openvpn/instances/set");
        assert!(inst.critical_writes);
        let sk = KindId::of("openvpn.instances.static_key").spec();
        assert_eq!(sk.crud.as_ref().unwrap().body_key, "statickey");
        assert!(sk.crud.as_ref().unwrap().toggle.is_none());
        assert!(sk.secret_fields.iter().any(|f| f == "key"));

        let conn = KindId::of("ipsec.connections.connection").spec();
        // delConnectionAction supprime locals, remotes et children : tous ont leur pre-image avant la suppression
        let cascaded: Vec<&str> = conn.cascades.iter().map(|c| c.kind).collect();
        assert_eq!(cascaded, ["ipsec.connections.local", "ipsec.connections.remote", "ipsec.connections.child"]);
        assert!(conn.cascades.iter().all(|c| c.field == "connection"));
        assert!(conn.critical_writes);
        assert_eq!(conn.apply_label(), "ipsec/service/reconfigure");
        assert_eq!(KindId::of("ipsec.pre_shared_keys.item").spec().crud.as_ref().unwrap().body_key, "preSharedKey");
        assert!(KindId::of("ipsec.pre_shared_keys.item").spec().secret_fields.iter().any(|f| f == "Key"));
        assert!(KindId::of("ipsec.key_pairs.item").spec().secret_fields.iter().any(|f| f == "privateKey"));

        // plugins
        let fe = KindId::of("haproxy.settings.frontend").spec();
        assert_eq!(fe.crud.as_ref().unwrap().toggle.as_ref().unwrap().mode, ToggleMode::Flip);
        assert_eq!(fe.search_command.as_deref(), Some("search_frontends"));
        assert_eq!(KindId::of("haproxy.settings.mailer").spec().search_command.as_deref(), Some("searchmailers"));
        let acme = KindId::of("acmeclient.accounts.account").spec();
        assert_eq!(
            acme.crud_path(crate::domain::kinds::CrudVerb::Set).unwrap().to_string(),
            "acmeclient/accounts/update"
        );
        assert!(acme.secret_fields.iter().any(|f| f == "key") && acme.secret_fields.iter().any(|f| f == "eab_hmac"));
        assert_eq!(KindId::of("tailscale.settings.subnet").spec().crud.as_ref().unwrap().body_key, "subnet4");
        assert_eq!(KindId::of("nginx.settings.snifwd").spec().crud.as_ref().unwrap().body_key, "snihostname");
        let zt = KindId::of("zerotier.network.network").spec();
        assert_eq!(zt.apply, Apply::None);
        assert!(zt.critical_writes);
        assert!(KindId::parse("telegraf.key.key").is_none(), "jetons d'API Telegraf jamais exposés");
        assert!(KindId::of("quagga.static.route").spec().critical_writes);
        assert!(KindId::of("quagga.bgp.neighbor").spec().secret_fields.iter().any(|f| f == "password"));
    }

    #[test]
    fn plugin_applies_are_service_reconfigures() {
        for k in KindId::all().filter(|k| MODULES.contains(&k.spec().module.as_str())) {
            let s = k.spec();
            match &s.apply {
                Apply::Reconfigure(e) => {
                    assert_eq!(e.module, s.module, "{}", s.id);
                    assert_eq!(e.command, "reconfigure", "{}", s.id);
                    assert!(s.apply_needs_confirmation, "{}", s.id);
                }
                Apply::None => assert_eq!(s.module, "zerotier", "{} sans apply", s.id),
                Apply::FirewallReload => panic!("{} : rechargement pf inattendu", s.id),
            }
            let critical = ["wireguard", "openvpn", "ipsec", "quagga", "tailscale", "zerotier"];
            if s.apply != Apply::None && critical.contains(&s.module.as_str()) {
                assert_eq!(s.apply_risk, Risk::Critical, "{}", s.id);
            }
        }
    }

    #[test]
    fn domain_actions_are_classified() {
        let class = |p: &str| classify(&ApiPath::parse(p).unwrap());
        for (p, risk) in [
            ("wireguard/server/key_pair", ActionRisk::Forbidden),
            ("wireguard/client/psk", ActionRisk::Forbidden),
            ("openvpn/instances/gen_key/secret", ActionRisk::Forbidden),
            ("openvpn/export/download/1", ActionRisk::Forbidden),
            ("ipsec/key_pairs/gen_key_pair/rsa", ActionRisk::Forbidden),
            ("acmeclient/service/reset", ActionRisk::Forbidden),
            ("haproxy/export/config", ActionRisk::Forbidden),
            ("caddy/diagnostics/caddyfile", ActionRisk::Forbidden),
            ("wireguard/general/set", ActionRisk::Critical),
            ("ipsec/sessions/connect/con1", ActionRisk::Confirm),
            ("ipsec/sessions/disconnect/con1", ActionRisk::Critical),
            ("openvpn/service/stop_service/1", ActionRisk::Critical),
            // validation HTTP/TLS-ALPN : ancre pf puis `filter reload` (RELOADS_FILTER_ACTIONS)
            ("acmeclient/certificates/sign/u", ActionRisk::Critical),
            ("acmeclient/certificates/revoke/u", ActionRisk::Critical),
            ("acmeclient/service/configtest", ActionRisk::None),
            ("haproxy/service/configtest", ActionRisk::None),
            ("haproxy/service/stop", ActionRisk::Critical),
            ("haproxy/maintenance/server_state", ActionRisk::Confirm),
            ("crowdsec/decisions/del/1", ActionRisk::Confirm),
            ("tailscale/settings/reload", ActionRisk::Critical),
            ("quagga/general/set", ActionRisk::Critical),
            ("telegraf/general/set", ActionRisk::Confirm),
        ] {
            assert_eq!(class(p).map(|a| a.risk), Ok(risk), "{p}");
        }
        // CRUD et apply des kinds : renvoi vers les outils dédiés
        assert!(class("haproxy/service/reconfigure").unwrap_err().contains("apply"));
        assert!(class("wireguard/client/set_client/u").unwrap_err().contains("update"));
        assert!(class("ipsec/sessions/search_phase1").unwrap_err().contains("api_get"));
    }

    #[test]
    fn plugin_packages() {
        assert_eq!(plugin_package("quagga"), "os-frr");
        assert_eq!(plugin_package("acmeclient"), "os-acme-client");
        assert_eq!(plugin_package("haproxy"), "os-haproxy");
        assert_eq!(plugin_package("bind"), "os-bind");
    }
}
