//! Domaine **système** : interfaces, routes et passerelles, cron, syslog, monit, trust (autorités et
//! certificats), firmware, sauvegardes, diagnostics, DynDNS, Wake-on-LAN, portail captif, IDS, traffic shaper,
//! tunables et réglages globaux (kinds « settings »).
//!
//! Vérifié contre le source d'OPNsense 26.7.11 (cœur et plugins) ; enregistré dans [`super::DOMAINS`].
use serde_json::{Map, Value};

use super::{Domain, ManualCrud, ManualKind, Override, SettingsKind};
use crate::{
    domain::{
        actions::{
            ActionRisk::{Confirm, Critical, Forbidden, None as Free},
            Rule, rule,
        },
        kinds::Risk,
        redact::Redactor,
    },
    opnsense::ApiPath,
};

pub const DOMAIN: Domain = Domain {
    overrides: OVERRIDES,
    manual: MANUAL,
    settings: SETTINGS,
    rules: RULES,
    check_body: Some(check_body),
    ..Domain::new("system")
};

/// Seul type exporté par `trust/{ca,cert}/generate_file` : `crt`, le certificat public (`crt_payload`).
/// `CaController`/`CertController::generateFileAction` (26.7.11) servent aussi `prv` (clé privée en clair), `pkcs12`
/// (certificat **et** clé, `payload_b64`) et, pour un certificat, `csr` ; un type absent vaut `crt` côté PHP.
pub const PUBLIC_EXPORT_TYPE: &str = "crt";

/// Export de certificat public (`trust/ca/generate_file`, `trust/cert/generate_file`).
pub fn is_certificate_export(path: &ApiPath) -> bool {
    path.module() == "trust" && matches!(path.controller(), "ca" | "cert") && path.command() == "generate_file"
}

/// Paramètres des actions du domaine, contrôlés avant toute confirmation (dry_run compris).
fn check_body(path: &ApiPath, body: Option<&Map<String, Value>>) -> Option<Result<(), String>> {
    if is_certificate_export(path) {
        return Some(check_certificate_export(path, body));
    }
    if (path.module(), path.controller(), path.command()) == ("core", "firmware", "log") {
        // logAction($clear) : un paramètre non vide fait `firmware log clear`
        let clears = path.args().iter().any(|a| !a.is_empty());
        return Some(if clears {
            Err(format!("{path} : effacement du journal du firmware refusé (lecture seule : core/firmware/log)"))
        } else {
            Ok(())
        });
    }
    None
}

/// `generate_file/<uuid>[/crt]` seulement : tout autre type (`prv`, `pkcs12`, `csr`, casse différente…) est refusé
/// avant tout appel, de même qu'un corps (mot de passe PKCS#12).
fn check_certificate_export(path: &ApiPath, body: Option<&Map<String, Value>>) -> Result<(), String> {
    let refused = |what: String| {
        Err(format!(
            "{path} : {what} ; seul le certificat public est exporté (generate_file/<uuid>/{PUBLIC_EXPORT_TYPE}), la clé privée (prv, pkcs12) ne l'est jamais"
        ))
    };
    match path.args() {
        [uuid] | [uuid, _] if uuid.is_empty() => refused("uuid manquant".into()),
        [_] => Ok(()),
        [_, t] if t == PUBLIC_EXPORT_TYPE => Ok(()),
        [_, t] => refused(format!("type « {} » refusé", crate::domain::text::for_human(t, 20))),
        [] => refused("uuid manquant".into()),
        _ => refused("paramètres en trop".into()),
    }?;
    if body.is_some_and(|b| !b.is_empty()) {
        return refused("corps refusé (mot de passe PKCS#12)".into());
    }
    Ok(())
}

/// Contrôle de sortie d'un export de certificat : aucune clé privée (`PRIVATE KEY`, PEM encodé en base64,
/// `payload_b64` PKCS#12) n'est renvoyée, et `payload` ne contient que des blocs `CERTIFICATE`. La réponse est
/// masquée normalement, sauf `payload` (le certificat public, sinon masqué comme matériel PEM).
pub fn public_certificate(resp: &Value, redactor: &Redactor) -> Result<Value, String> {
    let text = resp.to_string();
    let upper = text.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") || text.contains("LS0tLS1CRUdJTi") || resp.get("payload_b64").is_some() {
        return Err("réponse refusée : elle contient une clé privée (bloc PRIVATE KEY ou PKCS#12)".into());
    }
    let payload = resp.get("payload").cloned();
    if let Some(p) = &payload {
        let pem = p.as_str().ok_or("réponse refusée : payload inattendu")?;
        if !is_certificate_pem(pem) {
            return Err("réponse refusée : payload n'est pas uniquement un certificat PEM".into());
        }
    }
    let mut out = resp.clone();
    if let Some(o) = out.as_object_mut() {
        o.remove("payload");
    }
    let mut out = redactor.redact(&out);
    if let (Some(o), Some(p)) = (out.as_object_mut(), payload) {
        o.insert("payload".into(), p);
    }
    Ok(out)
}

/// Texte fait uniquement de blocs `-----BEGIN CERTIFICATE-----` … `-----END CERTIFICATE-----` (base64 entre les deux).
fn is_certificate_pem(pem: &str) -> bool {
    let mut inside = false;
    let mut blocks = 0;
    for line in pem.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line {
            "-----BEGIN CERTIFICATE-----" if !inside => inside = true,
            "-----END CERTIFICATE-----" if inside => {
                inside = false;
                blocks += 1;
            }
            l if inside && l.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')) => {}
            _ => return false,
        }
    }
    !inside && blocks > 0
}

const APPLY_INTERFACE: &[&str] =
    &["apply reconfigure le type d'interface : coupure du trafic qui la traverse, administration comprise"];

const OVERRIDES: &[Override] = &[
    // ---- interfaces (critical_writes et apply critique par module) ----
    Override {
        notes: &[
            "retirer ou réaffecter une interface supprime l'interface logique (règles, DHCP, passerelles qui en dépendent)",
            "apply = interfaces/assignment/reconfigure : coupure possible de l'administration",
        ],
        ..Override::new("interfaces.assignment.item")
    },
    Override {
        aliases: &["interfaces.vlan"],
        // generateVlanIfName lit if, tag et vlanif dans le corps : sans eux, un périphérique au nom historique
        // (em0_vlan10) ou QinQ (qinq01) serait renommé, ou l'update refusé si l'interface est assignée.
        preserve_fields: &["if", "tag", "vlanif"],
        notes: APPLY_INTERFACE,
        ..Override::new("interfaces.vlan_settings.item")
    },
    Override {
        aliases: &["interfaces.lagg"],
        notes: APPLY_INTERFACE,
        ..Override::new("interfaces.lagg_settings.item")
    },
    Override {
        aliases: &["interfaces.bridge"],
        notes: APPLY_INTERFACE,
        ..Override::new("interfaces.bridge_settings.item")
    },
    Override { aliases: &["interfaces.gif"], notes: APPLY_INTERFACE, ..Override::new("interfaces.gif_settings.item") },
    Override { aliases: &["interfaces.gre"], notes: APPLY_INTERFACE, ..Override::new("interfaces.gre_settings.item") },
    Override {
        aliases: &["interfaces.loopback"],
        notes: APPLY_INTERFACE,
        ..Override::new("interfaces.loopback_settings.item")
    },
    Override {
        aliases: &["interfaces.vxlan"],
        notes: APPLY_INTERFACE,
        ..Override::new("interfaces.vxlan_settings.item")
    },
    Override {
        aliases: &["interfaces.vip"],
        // getVipOverlay vide subnet et subnet_bits sans network ; setItemAction planifie le retrait de l'adresse
        // (/tmp/delete_vip_<uuid>.todo) quand network ou interface manquent ou changent.
        preserve_fields: &["network", "interface"],
        notes: &[
            "network = adresse/préfixe (ex. 10.0.0.5/24) ; subnet et subnet_bits en sont déduits",
            "apply reconfigure le type d'interface : coupure du trafic qui la traverse, administration comprise",
        ],
        ..Override::new("interfaces.vip_settings.item")
    },
    // ---- routes et passerelles ----
    Override {
        // RoutesController::setrouteAction lit $_POST['route']['network'] : absent du patch, il planifie la
        // suppression de la route (/tmp/delete_route_<uuid>.todo), recréée à l'apply (coupure brève).
        preserve_fields: &["network"],
        notes: &["une route vers le réseau d'administration ou via une mauvaise passerelle peut couper l'accès"],
        ..Override::new("routes.routes.route")
    },
    Override {
        aliases: &["routing.gateway_item"],
        notes: &[
            "passerelles dynamiques (virtual=true, uuid = nom) : lecture seule, les modifier les fige en configuration",
            "le modèle stocke disabled (1 = désactivée) ; toggle(enabled) est inversé par OPNsense",
            "suppression refusée si la passerelle sert à une interface, un groupe de passerelles ou une route statique",
            "état en direct : api_get routes/gateway/status",
        ],
        ..Override::new("routing.settings.gateway")
    },
    Override { aliases: &["routing.gateway_group"], ..Override::new("routing.group_settings.gateway_group") },
    // ---- cron ----
    Override {
        // setJobAction compare command et parameters du corps à l'existant pour les tâches enregistrées par un autre
        // service (origin ≠ cron) : un patch partiel sans eux échouerait.
        preserve_fields: &["command", "parameters"],
        notes: &[
            "tâches créées par un service (origin ≠ cron) : command et parameters non modifiables, suppression refusée",
        ],
        ..Override::new("cron.settings.job")
    },
    // ---- syslog, monit ----
    Override {
        notes: &["certificate : référence de certificat (TLS), pas un secret"],
        ..Override::new("syslog.settings.destination")
    },
    Override { aliases: &["monit.alert"], ..Override::new("monit.settings.alert") },
    Override { aliases: &["monit.service"], ..Override::new("monit.settings.service") },
    Override {
        aliases: &["monit.test"],
        notes: &["un test référencé par un service Monit (champ tests) doit d'abord en être retiré"],
        ..Override::new("monit.settings.test")
    },
    // ---- trust : matériel cryptographique ----
    Override {
        aliases: &["trust.ca"],
        description: Some("Autorités de certification (clés privées masquées, jamais exportées)"),
        secret_fields: &["prv_payload", "prv"],
        notes: &[
            "écriture effective immédiatement (system trust configure) : pas d'apply",
            "action=internal génère la clé sur le pare-feu ; existing importe crt_payload (+ prv_payload, masqué)",
            "suppression refusée si l'autorité est utilisée",
            "export du certificat public : action trust/ca/generate_file/<uuid>/crt (sans confirmation) ; export de la clé (prv) interdit",
        ],
        ..Override::new("trust.ca.ca")
    },
    Override {
        aliases: &["trust.cert"],
        description: Some("Certificats (clés privées masquées, jamais exportées)"),
        secret_fields: &["prv_payload", "prv"],
        notes: &[
            "écriture effective immédiatement (system trust configure) : pas d'apply",
            "certificat de la WebGUI : le remplacer ou le supprimer peut couper l'accès HTTPS",
            "export du certificat public : action trust/cert/generate_file/<uuid>/crt (sans confirmation) ; clé (prv), PKCS#12 et CSR refusés",
        ],
        ..Override::new("trust.cert.cert")
    },
    // ---- tunables ----
    Override {
        aliases: &["core.tunable"],
        critical_writes: Some(true),
        apply_risk: Some(Risk::Critical),
        notes: &["sysctl réseau ou noyau : une valeur erronée peut couper le réseau ou empêcher le démarrage"],
        ..Override::new("core.tunables.item")
    },
    // ---- services ----
    Override {
        aliases: &["dyndns.account"],
        notes: &[
            "password en écriture seule (UpdateOnlyTextField) ; mise à jour immédiate : action dyndns/accounts/force_refresh",
        ],
        ..Override::new("dyndns.accounts.item")
    },
    Override {
        aliases: &["wol.host"],
        notes: &[
            "pas d'apply ; réveil : action wol/wol/set, corps {\"uuid\": …} ou {\"wake\": {\"interface\", \"mac\"}}",
        ],
        ..Override::new("wol.wol.host")
    },
    Override { aliases: &["captiveportal.zone"], ..Override::new("captiveportal.settings.zone") },
    Override { aliases: &["ids.policy"], ..Override::new("ids.settings.policy") },
    Override {
        aliases: &["ids.policy_rule"],
        notes: &["ajustements par sid ; au-delà de ~100, OPNsense recommande une politique (ids.policy)"],
        ..Override::new("ids.settings.policy_rule")
    },
    Override { aliases: &["ids.user_rule"], ..Override::new("ids.settings.user_rule") },
    Override { aliases: &["trafficshaper.pipe"], ..Override::new("trafficshaper.settings.pipe") },
    Override { aliases: &["trafficshaper.queue"], ..Override::new("trafficshaper.settings.queue") },
    Override { aliases: &["trafficshaper.rule"], ..Override::new("trafficshaper.settings.rule") },
];

const fn read_only(
    id: &'static str,
    aliases: &'static [&'static str],
    description: &'static str,
    module: &'static str,
    controller: &'static str,
    search: &'static str,
) -> ManualKind {
    ManualKind {
        id,
        aliases,
        description,
        module,
        controller,
        search,
        crud: None::<ManualCrud>,
        apply: "",
        apply_is_filter: false,
        separators: &[],
        secret_fields: &[],
    }
}

const MANUAL: &[ManualKind] = &[
    // searchRecordsetBase : POST paginé (current, rowCount, searchPhrase)
    read_only(
        "interfaces.overview.interface",
        &["interfaces.overview"],
        "Vue d'ensemble des interfaces (état, adresses, compteurs ; lecture seule)",
        "interfaces",
        "overview",
        "interfaces_info",
    ),
    // configd « ids query rules » : lignes par sid (pas d'uuid) ; set_rule et toggle_rule passent par action
    read_only(
        "ids.settings.installed_rule",
        &["ids.rule"],
        "Règles IDS installées (sid, action, état ; lecture seule, ajustement par ids.policy_rule)",
        "ids",
        "settings",
        "search_installed_rules",
    ),
    read_only(
        "ids.service.alert",
        &["ids.alert"],
        "Alertes IDS (Suricata, eve.json ; lecture seule)",
        "ids",
        "service",
        "query_alerts",
    ),
];

const SETTINGS: &[SettingsKind] = &[
    SettingsKind {
        id: "syslog.settings.settings",
        aliases: &["syslog.settings"],
        description: "Réglages généraux de la journalisation (journal local, rétention)",
        module: "syslog",
        controller: "settings",
        body_key: "syslog",
        apply: "syslog/service/reconfigure",
        apply_risk: None,
        secret_fields: &[],
        notes: &[],
    },
    SettingsKind {
        id: "monit.settings.settings",
        aliases: &["monit.settings"],
        description: "Réglages généraux de Monit (intervalle, serveur de mail, interface HTTP)",
        module: "monit",
        controller: "settings",
        body_key: "monit",
        apply: "monit/service/reconfigure",
        apply_risk: None,
        secret_fields: &["password", "httpdPassword"],
        notes: &[],
    },
    SettingsKind {
        id: "interfaces.settings.settings",
        aliases: &["interfaces.settings"],
        description: "Réglages globaux des interfaces (offloading, IPv6, DHCPv6)",
        module: "interfaces",
        controller: "settings",
        body_key: "settings",
        apply: "interfaces/settings/reconfigure",
        apply_risk: None,
        secret_fields: &[],
        notes: &["l'offloading matériel s'applique aux cartes réseau : coupure brève possible"],
    },
    SettingsKind {
        id: "trust.settings.settings",
        aliases: &["trust.settings"],
        description: "Réglages du magasin de confiance (CRL, intermédiaires, contraintes OpenSSL)",
        module: "trust",
        controller: "settings",
        body_key: "trust",
        apply: "trust/settings/reconfigure",
        apply_risk: None,
        secret_fields: &[],
        notes: &["MinProtocol et chiffrements trop stricts peuvent casser des connexions TLS sortantes"],
    },
    SettingsKind {
        id: "ids.settings.settings",
        aliases: &["ids.settings"],
        description: "Réglages généraux de l'IDS/IPS Suricata (mode, interfaces, journalisation)",
        module: "ids",
        controller: "settings",
        body_key: "ids",
        apply: "ids/service/reconfigure",
        apply_risk: None,
        secret_fields: &[],
        notes: &[
            "mode IPS (netmap) sur une interface : le trafic passe par Suricata, coupure si le service tombe",
            "réponse volumineuse si beaucoup d'ajustements de règles",
        ],
    },
    SettingsKind {
        id: "core.hasync.settings",
        aliases: &["core.hasync"],
        description: "Haute disponibilité : pfsync et synchronisation XMLRPC vers le pair",
        module: "core",
        controller: "hasync",
        body_key: "hasync",
        apply: "core/hasync/reconfigure",
        apply_risk: Some(Risk::Critical),
        secret_fields: &["password"],
        notes: &["une synchronisation mal ciblée écrase la configuration du pair"],
    },
    SettingsKind {
        id: "hostdiscovery.settings.settings",
        aliases: &["hostdiscovery.settings"],
        description: "Découverte d'hôtes (hostwatch : interfaces, réseaux ignorés)",
        module: "hostdiscovery",
        controller: "settings",
        body_key: "hostdiscovery",
        apply: "hostdiscovery/service/reconfigure",
        apply_risk: None,
        secret_fields: &[],
        notes: &[],
    },
    SettingsKind {
        id: "dyndns.settings.settings",
        aliases: &["dyndns.settings"],
        description: "Réglages généraux du client DynDNS (os-ddclient : backend, délai)",
        module: "dyndns",
        controller: "settings",
        body_key: "ddclient",
        apply: "dyndns/service/reconfigure",
        apply_risk: None,
        secret_fields: &[],
        notes: &[],
    },
];

/// Règles du domaine, consultées avant la table générale.
const RULES: &[Rule] = &[
    // ---- jamais exposé ----
    rule("syslog/service/reset", Forbidden, "efface les journaux locaux"),
    rule("ids/service/drop_alert_log", Forbidden, "efface un journal d'alertes IDS"),
    rule("diagnostics/systemhealth/del_r_r_d", Forbidden, "efface l'historique des graphes système"),
    rule("captiveportal/voucher/generate_vouchers", Forbidden, "génère des identifiants (mots de passe de vouchers)"),
    rule("captiveportal/access/*", Forbidden, "authentification des clients du portail, hors administration"),
    // ---- sans confirmation ----
    rule("core/system/dismiss_status", Free, "acquitte une notification système"),
    // type crt seulement (check_body), réponse contrôlée (public_certificate) : jamais de clé privée
    rule("trust/ca/generate_file", Free, "export du certificat public de l'autorité (type crt seulement)"),
    rule("trust/cert/generate_file", Free, "export du certificat public (type crt seulement)"),
    // ---- confirmation simple ----
    // (portail captif, IDS et traffic shaper sont des modules critiques : ces actions descendent sous le défaut
    // par exception documentée)
    rule("captiveportal/session/disconnect", Confirm, "déconnecte un client du portail captif")
        .relaxing("déconnecte un seul client du portail, qui peut se reconnecter"),
    rule(
        "captiveportal/voucher/drop_voucher_group",
        Critical,
        "supprime un groupe de vouchers (irréversible : clients du portail déconnectés)",
    ),
    rule("captiveportal/voucher/*", Confirm, "expire ou supprime des vouchers du portail captif")
        .relaxing("vouchers individuels du portail (expiration, nettoyage des vouchers expirés)"),
    rule("ids/service/update_rules", Confirm, "télécharge les jeux de règles IDS (redémarre Suricata)")
        .relaxing("mise à jour des jeux de règles déjà choisis ; le mode IPS se règle par ids.settings (critique)"),
    rule("ids/service/reload_rules", Confirm, "recharge les règles IDS")
        .relaxing("recharge les règles déjà enregistrées, sans changer le mode ni les interfaces"),
    rule("ids/settings/toggle_rule", Confirm, "active ou désactive des règles installées (sid) ; actif après apply")
        .relaxing("enregistré seulement : l'apply IDS qui le charge est critique"),
    rule("ids/settings/set_rule", Confirm, "change l'action d'une règle installée (sid) ; actif après apply")
        .relaxing("enregistré seulement : l'apply IDS qui le charge est critique"),
    rule("ids/settings/toggle_ruleset", Confirm, "active ou désactive des jeux de règles IDS ; actif après apply")
        .relaxing("enregistré seulement : l'apply IDS qui le charge est critique"),
    rule("ids/settings/set_ruleset", Confirm, "règle un jeu de règles IDS ; actif après apply")
        .relaxing("enregistré seulement : l'apply IDS qui le charge est critique"),
    rule("ids/settings/set_rulesetproperties", Confirm, "propriétés des jeux de règles IDS ; actif après apply")
        .relaxing("enregistré seulement : l'apply IDS qui le charge est critique"),
    rule("trafficshaper/service/flushreload", Confirm, "vide et recharge le shaper (files d'attente réinitialisées)")
        .relaxing("recharge la configuration du shaper déjà enregistrée (files réinitialisées, pas de règle nouvelle)"),
    // ---- confirmation renforcée ----
    rule("core/firmware/update", Critical, "mise à jour : services redémarrés, redémarrage possible"),
    rule("core/firmware/upgrade", Critical, "mise à niveau majeure : redémarrage, échec = accès console nécessaire"),
    rule("core/firmware/reboot", Critical, "redémarrage : indisponibilité totale"),
    rule("core/firmware/set", Critical, "change le miroir ou la branche des mises à jour"),
    rule("core/tunables/reset", Critical, "remet tous les tunables (sysctl) par défaut"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{
            actions::{ActionRisk, classify},
            catalog::Catalog,
            kinds::{Apply, CrudVerb, KindId, Risk},
        },
        opnsense::ApiPath,
    };

    fn class(p: &str) -> Result<ActionRisk, String> {
        classify(&ApiPath::parse(p).unwrap()).map(|a| a.risk)
    }

    /// Chaque règle du domaine désigne au moins un endpoint du catalogue (motifs `*` compris).
    #[test]
    fn rules_point_to_catalog_endpoints() {
        let c = Catalog::embedded();
        let all = c.find(None, None, usize::MAX);
        for r in RULES {
            let segs: Vec<&str> = r.pattern.split('/').collect();
            assert_eq!(segs.len(), 3, "{}", r.pattern);
            let hit = all.iter().any(|e| {
                [&e.module, &e.controller, &e.command].iter().zip(&segs).all(|(s, p)| *p == "*" || s.as_str() == *p)
            });
            assert!(hit, "règle sans endpoint : {}", r.pattern);
        }
    }

    #[test]
    fn system_action_risks() {
        for p in [
            "syslog/service/reset",
            "ids/service/drop_alert_log",
            "captiveportal/voucher/generate_vouchers/p",
            "core/firmware/poweroff",
            "core/system/halt",
        ] {
            assert_eq!(class(p), Ok(ActionRisk::Forbidden), "{p}");
        }
        for p in ["core/firmware/update", "core/firmware/upgrade", "core/firmware/reboot", "core/system/reboot"] {
            assert_eq!(class(p), Ok(ActionRisk::Critical), "{p}");
        }
        assert_eq!(class("core/backup/revert_backup/config-1.xml"), Ok(ActionRisk::Critical));
        for p in ["core/firmware/check", "core/firmware/changelog/26.7.11", "core/firmware/status"] {
            assert_eq!(class(p), Ok(ActionRisk::None), "{p}");
        }
        assert_eq!(class("ids/settings/toggle_rule/2000001/0"), Ok(ActionRisk::Confirm));
        assert_eq!(class("ids/settings/toggle_ruleset/a.rules/1"), Ok(ActionRisk::Confirm));
        assert_eq!(class("interfaces/overview/reload_interface/lan"), Ok(ActionRisk::Critical));
        assert_eq!(class("wol/wol/set"), Ok(ActionRisk::None));
        assert_eq!(class("dyndns/accounts/force_refresh"), Ok(ActionRisk::None));
        // lectures et CRUD redirigés
        assert!(class("core/backup/backups/this").unwrap_err().contains("api_get"));
        assert!(class("core/backup/diff/this/a/b").unwrap_err().contains("api_get"));
        assert!(class("diagnostics/system/memory").unwrap_err().contains("api_get"));
        assert!(class("syslog/settings/set").unwrap_err().contains("syslog.settings.settings"));
        assert!(class("routes/routes/reconfigure").unwrap_err().contains("apply"));
    }

    #[test]
    fn system_kinds_shape() {
        // enveloppes et commandes vérifiées dans le source 26.7.11
        let expect = [
            ("interfaces.vlan", "vlan", "interfaces/vlan_settings/reconfigure"),
            ("interfaces.lagg", "lagg", "interfaces/lagg_settings/reconfigure"),
            ("interfaces.bridge", "bridge", "interfaces/bridge_settings/reconfigure"),
            ("interfaces.gif", "gif", "interfaces/gif_settings/reconfigure"),
            ("interfaces.gre", "gre", "interfaces/gre_settings/reconfigure"),
            ("interfaces.loopback", "loopback", "interfaces/loopback_settings/reconfigure"),
            ("interfaces.vxlan", "vxlan", "interfaces/vxlan_settings/reconfigure"),
            ("routes.static", "route", "routes/routes/reconfigure"),
            ("routing.gateway", "gateway_item", "routing/settings/reconfigure"),
            ("cron.job", "job", "cron/service/reconfigure"),
            ("syslog.destination", "destination", "syslog/service/reconfigure"),
            ("monit.service", "service", "monit/service/reconfigure"),
            ("monit.test", "test", "monit/service/reconfigure"),
            ("monit.alert", "alert", "monit/service/reconfigure"),
            ("trust.ca", "ca", "aucune"),
            ("trust.cert", "cert", "aucune"),
            ("dyndns.account", "account", "dyndns/service/reconfigure"),
            ("wol.host", "host", "aucune"),
            ("captiveportal.zone", "zone", "captiveportal/service/reconfigure"),
            ("ids.policy", "policy", "ids/service/reconfigure"),
            ("ids.policy_rule", "rule", "ids/service/reconfigure"),
            ("ids.user_rule", "rule", "ids/service/reconfigure"),
            ("trafficshaper.pipe", "pipe", "trafficshaper/service/reconfigure"),
            ("trafficshaper.queue", "queue", "trafficshaper/service/reconfigure"),
            ("trafficshaper.rule", "rule", "trafficshaper/service/reconfigure"),
            ("core.tunable", "sysctl", "core/tunables/reconfigure"),
        ];
        for (k, body, apply) in expect {
            let s = KindId::of(k).spec();
            assert_eq!(s.crud.as_ref().unwrap().body_key, body, "{k}");
            assert_eq!(s.apply_label(), apply, "{k}");
            assert!(!s.singleton, "{k}");
        }
        // apply critique : interfaces, routes, passerelles
        for k in ["interfaces.vlan", "interfaces.vxlan", "routes.static", "routing.gateway", "core.tunable"] {
            let s = KindId::of(k).spec();
            assert_eq!(s.apply_risk, Risk::Critical, "{k}");
            assert!(s.critical_writes, "{k}");
        }
        // trust : écritures confirmées, pas d'apply, clés privées masquées
        for k in ["trust.ca", "trust.cert"] {
            let s = KindId::of(k).spec();
            assert!(s.critical_writes && s.apply == Apply::None, "{k}");
            assert!(s.secret_fields.iter().any(|f| f == "prv_payload"), "{k}");
            assert_eq!(s.crud_path(CrudVerb::Del).unwrap().to_string(), format!("trust/{}/del", &k[6..]));
        }
        // toggles : routes et passerelles (Target), pas de toggle sur monit.test ni trust
        assert!(KindId::of("routing.gateway").spec().crud.as_ref().unwrap().toggle.is_some());
        assert!(KindId::of("monit.test").spec().crud.as_ref().unwrap().toggle.is_none());
        assert_eq!(KindId::of("cron.job").spec().preserve_fields, vec!["command", "parameters"]);
        // lecture seule
        for k in ["interfaces.overview", "ids.rule", "ids.alert"] {
            assert!(KindId::of(k).spec().is_read_only(), "{k}");
        }
    }

    #[test]
    fn settings_kinds_are_singletons() {
        for s in SETTINGS {
            let k = KindId::of(s.id).spec();
            assert!(k.singleton && k.search_command.is_none(), "{}", s.id);
            assert_eq!(k.crud_path(CrudVerb::Get).unwrap().to_string(), format!("{}/{}/get", s.module, s.controller));
            assert_eq!(k.crud_path(CrudVerb::Set).unwrap().to_string(), format!("{}/{}/set", s.module, s.controller));
            assert!(k.crud_path(CrudVerb::Add).is_none() && k.crud_path(CrudVerb::Del).is_none(), "{}", s.id);
            assert!(k.critical_writes, "{} : set toujours confirmé", s.id);
        }
        assert_eq!(KindId::of("interfaces.settings").spec().apply_risk, Risk::Critical);
        assert_eq!(KindId::of("core.hasync").spec().apply_risk, Risk::Critical);
        assert_eq!(KindId::of("syslog.settings").spec().apply_risk, Risk::Normal);
    }

    /// Issue #4 : export du certificat public seulement ; contrôle d'entrée (type) et de sortie (PRIVATE KEY).
    #[test]
    fn certificate_export_is_public_only() {
        let body = |p: &str, b: Option<serde_json::Value>| {
            crate::domain::actions::check_body(&ApiPath::parse(p).unwrap(), b.as_ref().and_then(|v| v.as_object()))
        };
        for p in ["trust/cert/generate_file/u", "trust/cert/generate_file/u/crt", "trust/ca/generate_file/u/crt"] {
            assert_eq!(class(p), Ok(ActionRisk::None), "{p}");
            assert!(body(p, None).is_ok(), "{p}");
        }
        for p in [
            "trust/ca/generate_file/u/prv",
            "trust/cert/generate_file/u/prv",
            "trust/cert/generate_file/u/pkcs12",
            "trust/cert/generate_file/u/p12",
            "trust/cert/generate_file/u/csr",
            "trust/cert/generate_file/u/CRT",
            "trust/cert/generate_file/u/crt/x",
        ] {
            let err = body(p, None).unwrap_err();
            assert!(err.contains("jamais"), "{p}: {err}");
        }
        assert!(body("trust/cert/generate_file/u/crt", Some(serde_json::json!({"password": "x"}))).is_err());
        let r = Redactor::default();
        let cert = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\nAbC+/9=\n-----END CERTIFICATE-----\n";
        let ok = public_certificate(&serde_json::json!({"status": "ok", "descr": "ca", "payload": cert}), &r).unwrap();
        assert_eq!(ok["payload"], cert);
        for bad in [
            serde_json::json!({"status": "ok", "payload": format!("{cert}-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----")}),
            serde_json::json!({"status": "ok", "payload": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"}),
            serde_json::json!({"status": "ok", "payload_b64": "MIIKaQIBAzCCCi8"}),
            serde_json::json!({"status": "ok", "payload": "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t"}),
            serde_json::json!({"status": "ok", "payload": "Bag Attributes\n-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----"}),
        ] {
            assert!(public_certificate(&bad, &r).is_err(), "{bad}");
        }
        // firmware : lecture du journal libre, effacement refusé
        assert!(body("core/firmware/log", None).is_ok());
        assert!(body("core/firmware/log/1", None).is_err());
    }
}
