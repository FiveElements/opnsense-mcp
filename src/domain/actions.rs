//! Actions non CRUD (outil `action`) : classement par risque dans une table.
//!
//! Ordre de décision de [`classify`] :
//! 1. lecteur de journaux `diagnostics/log` (effacement interdit, lecture par `api_search`) et flux `stream*` (interdits) ;
//! 2. endpoint absent du catalogue : refusé ;
//! 3. lectures autorisées d'un contrôleur exclu (liste des sauvegardes) : renvoyées vers `api_get` ; puis règle
//!    applicable ([`find_rule`], `*` = n'importe quel segment) : la règle d'un domaine (`overrides::DOMAINS`) précise
//!    la règle centrale de [`RULES`] sans pouvoir l'assouplir ni ouvrir seule un endpoint exclu (sauf exception
//!    `relax` documentée). Une lecture GET reconnue (`Catalog::is_safe_read`) n'est jamais une action, quelle que soit
//!    la règle large qui la couvre (`core/firmware/*`, `captiveportal/voucher/*`) : renvoi vers `api_get`, sauf
//!    règle `Forbidden` ;
//! 4. module ou chemin exclus des lectures (auth, sauvegardes, générateurs de clés…) : interdit ;
//! 5. endpoint CRUD ou d'application d'un kind du registre : renvoi vers search/get/create/update/delete/toggle/apply ;
//! 6. lecture reconnue : renvoi vers `api_get`/`api_search` ;
//! 7. sinon : confirmation, renforcée pour les modules critiques (pare-feu, interfaces, routes, VPN…).
//!
//! **Ajouter une règle** : une ligne `rule("module/controller/command", Risk, "raison")` dans [`RULES`], avant les
//! règles plus générales du même chemin.
use serde::Serialize;

use serde_json::{Map, Value};

use super::{
    catalog::Catalog,
    kinds::{Apply, CRITICAL_APPLY_MODULES, CrudVerb, Exec, ExecField, KindId},
    overrides,
};
use crate::opnsense::ApiPath;

/// Niveau de risque d'une action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionRisk {
    /// Sans confirmation (déclenchement d'une lecture, action idempotente sans impact).
    None,
    /// Confirmation simple de l'humain.
    Confirm,
    /// Confirmation renforcée : coupure, perte d'accès, indisponibilité.
    Critical,
    /// Jamais exposé.
    Forbidden,
}

#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub pattern: &'static str,
    pub risk: ActionRisk,
    pub reason: &'static str,
    /// Verbe imposé quand le catalogue se trompe (ex. `isPost()` exigé mais documenté GET).
    pub method: Option<&'static str>,
    /// Exception explicite (règle de domaine seulement) : justification qui autorise la règle à être moins stricte
    /// que la règle centrale correspondante, ou à ouvrir un endpoint exclu du catalogue.
    pub relax: Option<&'static str>,
}

pub const fn rule(pattern: &'static str, risk: ActionRisk, reason: &'static str) -> Rule {
    Rule { pattern, risk, reason, method: None, relax: None }
}

/// Règle dont l'endpoint exige POST quel que soit le verbe documenté.
pub const fn rule_post(pattern: &'static str, risk: ActionRisk, reason: &'static str) -> Rule {
    Rule { pattern, risk, reason, method: Some("POST"), relax: None }
}

impl Rule {
    /// Marque une règle de domaine comme exception documentée (voir [`find_rule`]).
    pub const fn relaxing(self, why: &'static str) -> Rule {
        Rule { relax: Some(why), ..self }
    }
}

pub use ActionRisk::{Confirm, Critical, Forbidden, None as Free};

/// Services (`service_control`) dont l'arrêt ou le redémarrage peut couper l'accès d'administration ou la
/// journalisation : refusés (console seulement).
pub const PROTECTED_SERVICES: &[&str] = &["webgui", "configd", "pf", "filter", "openssh", "sshd", "login"];
pub const PROTECTED_SERVICE_PREFIXES: &[&str] = &["syslog"];
/// Services réseau critiques (DNS, DHCP, VPN, reverse proxy, passerelles) : confirmation avec avertissement renforcé.
/// Les VPN portent souvent la session de l'administrateur distant.
pub const CRITICAL_SERVICE_PREFIXES: &[&str] = &[
    "unbound",
    "kea",
    "dnsmasq",
    "wireguard",
    "openvpn",
    "strongswan",
    "ipsec",
    "tailscale",
    "zerotier",
    "netbird",
    "openconnect",
    "tinc",
    "caddy",
    "haproxy",
    "nginx",
    "dpinger",
];

/// Service protégé (`service_control` refuse stop et restart).
pub fn is_protected_service(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    PROTECTED_SERVICES.contains(&n.as_str()) || PROTECTED_SERVICE_PREFIXES.iter().any(|p| n.starts_with(p))
}

/// Service réseau critique (avertissement renforcé dans la confirmation de `service_control`).
pub fn is_critical_service(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    CRITICAL_SERVICE_PREFIXES.iter().any(|p| n.starts_with(p))
}

/// Risque par défaut d'une action d'un module : critique pour les modules qui portent l'accès (pare-feu,
/// interfaces, routes, VPN, IPS…), confirmation simple ailleurs. Une règle de domaine ne descend pas en dessous
/// sans exception `relax` (voir [`find_rule`]).
pub fn module_default_risk(module: &str) -> ActionRisk {
    if CRITICAL_APPLY_MODULES.contains(&module) { Critical } else { Confirm }
}

/// Table des actions connues, la première règle qui correspond l'emporte.
pub const RULES: &[Rule] = &[
    // ---- jamais exposé ----
    rule("core/system/halt", Forbidden, "arrêt : un accès physique serait nécessaire pour redémarrer"),
    rule("core/firmware/poweroff", Forbidden, "arrêt : un accès physique serait nécessaire pour redémarrer"),
    rule("core/defaults/*", Forbidden, "retour aux réglages d'usine"),
    rule("core/initial_setup/*", Forbidden, "assistant de première installation"),
    rule("core/backup/revert_backup", Critical, "restaure toute la configuration : perte d'accès possible"),
    rule("core/backup/*", Forbidden, "sauvegardes : configuration en clair, effacement de l'historique"),
    rule("core/service/*", Forbidden, "utiliser service_control (services protégés, confirmation)"),
    rule("syslog/service/stop", Forbidden, "arrêt de la journalisation"),
    rule("syslog/service/restart", Forbidden, "interruption de la journalisation (service protégé de service_control)"),
    rule("diagnostics/packet_capture/*", Forbidden, "capture du contenu du trafic"),
    rule("unbound/diagnostics/dumpcache", Forbidden, "historique de résolution DNS (vie privée)"),
    rule("unbound/diagnostics/dumpinfra", Forbidden, "historique de résolution DNS (vie privée)"),
    rule("ipsec/key_pairs/gen_key_pair", Forbidden, "génère une clé privée"),
    rule("openvpn/instances/gen_key", Forbidden, "génère une clé statique"),
    rule("openvpn/export/*", Forbidden, "configurations clientes avec clés"),
    rule("haproxy/export/*", Forbidden, "configuration générée (certificats, mots de passe)"),
    rule("caddy/diagnostics/*", Forbidden, "configuration générée (secrets)"),
    rule("redis/service/resetdb", Forbidden, "efface la base Redis"),
    rule("vnstat/service/resetdb", Forbidden, "efface l'historique vnStat"),
    // ---- sans confirmation ----
    rule("core/firmware/check", Free, "recherche de mises à jour (tâche de fond)"),
    rule("core/firmware/changelog", Free, "journal des modifications d'une version"),
    rule("core/firmware/audit", Free, "audit de sécurité (tâche de fond)"),
    rule("core/firmware/health", Free, "contrôle d'intégrité (tâche de fond)"),
    rule("core/firmware/connection", Free, "test de connexion au miroir"),
    rule("core/firmware/status", Free, "état de la dernière opération"),
    rule("core/firmware/details", Free, "détails d'un paquet"),
    rule("core/firmware/license", Free, "licence d'un paquet"),
    // POST seulement ; `log/<clear>` non vide efface le journal : refusé par le domaine système (check_body)
    rule("core/firmware/log", Free, "journal de la dernière opération du firmware (lecture)"),
    rule("unbound/diagnostics/test_blocklist", Free, "test d'un domaine contre la DNSBL"),
    rule("dyndns/accounts/force_refresh", Free, "mise à jour DynDNS immédiate"),
    rule("wol/wol/set", Free, "réveil Wake-on-LAN d'un hôte"),
    rule("core/snapshots/add", Free, "instantané ZFS (point de retour)"),
    // lectures en POST vérifiées dans le source 26.7.11 (smartctl -i/-H/-A/-l, named-checkzone)
    rule("smart/service/list", Free, "liste des disques (lecture)"),
    rule("smart/service/info", Free, "informations SMART d'un disque (lecture)"),
    rule("smart/service/logs", Free, "journaux SMART d'un disque (lecture)"),
    rule_post("bind/general/zonetest", Free, "vérification d'une zone BIND (named-checkzone, lecture)"),
    // ---- confirmation simple ----
    rule("unbound/service/dnsbl", Confirm, "rafraîchit les listes DNSBL (brève interruption DNS)"),
    rule("unbound/settings/update_blocklist", Confirm, "modifie une liste d'autorisation ou de blocage"),
    rule("unbound/overview/reset", Confirm, "remet à zéro les statistiques Unbound"),
    rule("diagnostics/interface/flush_arp", Confirm, "vide la table ARP (brève perte de connectivité locale)"),
    rule("*/*/move_rule_before", Confirm, "réordonne les règles (la sémantique change ; actif après apply)"),
    rule("wol/wol/wakeall", Confirm, "réveille tous les hôtes"),
    rule("crowdsec/decisions/del", Confirm, "lève une décision CrowdSec (débloque une IP)"),
    // écrit la configuration hors changeset (dérive, pre-image) : confirmé
    rule("*/*/toggle_rule_log", Confirm, "journalisation d'une règle (configuration écrite, actif après apply)"),
    // ---- confirmation renforcée ----
    rule("core/firmware/*", Critical, "mise à jour, installation ou redémarrage : indisponibilité possible"),
    rule("core/system/reboot", Critical, "redémarrage : indisponibilité totale"),
    rule("core/snapshots/activate", Critical, "change l'environnement de démarrage"),
    rule(
        "core/snapshots/del",
        Critical,
        "supprime un environnement de démarrage : point de retour perdu (irréversible)",
    ),
    rule(
        "trust/crl/del",
        Critical,
        "supprime une liste de révocation (irréversible : certificats révoqués de nouveau acceptés)",
    ),
    rule("proxysso/service/deletekeytab", Critical, "supprime le keytab Kerberos du proxy (irréversible, SSO coupé)"),
    rule(
        "captiveportal/voucher/drop_voucher_group",
        Critical,
        "supprime un groupe de vouchers (irréversible : clients du portail déconnectés)",
    ),
    // haute disponibilité : agit sur le pair, dont la configuration est écrasée par la synchronisation
    rule("core/hasync_status/stop", Forbidden, "arrête un service sur le pair HA (contourne les services protégés)"),
    rule("core/hasync_status/start", Critical, "démarre un service sur le pair HA"),
    rule("core/hasync_status/restart", Critical, "redémarre un service sur le pair HA (accès possible coupé)"),
    rule("core/hasync_status/restart_all", Critical, "redémarre tous les services du pair HA"),
    rule("diagnostics/interface/del_route", Critical, "supprime une route du noyau : perte d'accès possible"),
    rule("interfaces/overview/reload_interface", Critical, "recharge une interface : coupure réseau"),
    rule("unbound/service/reconfigure_general", Critical, "recharge le DNS et redémarre le DHCP"),
];

/// Règles du fichier central puis celles des domaines (`overrides::DOMAINS`).
pub fn all_rules() -> impl Iterator<Item = &'static Rule> {
    RULES.iter().chain(overrides::domain_rules())
}

/// Règle applicable à un chemin, et `true` si une règle centrale correspond. La règle de domaine (plus précise)
/// l'emporte sur la règle centrale, sauf si elle est moins stricte sans exception (`relax`) : la règle centrale
/// est alors gardée, avec le verbe imposé par le domaine s'il y en a un.
///
/// Une règle de domaine sans exception ne descend pas non plus sous le défaut critique d'un module qui porte l'accès
/// ([`module_default_risk`] : pare-feu, interfaces, routes, VPN…) : elle est alors relevée à ce défaut.
pub fn find_rule(path: &ApiPath) -> Option<(Rule, bool)> {
    let central = RULES.iter().find(|r| matches(r.pattern, path)).copied();
    let domain = overrides::domain_rules().find(|r| matches(r.pattern, path)).copied().map(|d| {
        let floor = module_default_risk(path.module());
        if floor == Critical && d.relax.is_none() && d.risk < floor { Rule { risk: floor, ..d } } else { d }
    });
    let rule = match (domain, central) {
        (Some(d), Some(c)) if d.risk < c.risk && d.relax.is_none() => Rule { method: d.method.or(c.method), ..c },
        (Some(d), Some(c)) => Rule { method: d.method.or(c.method), ..d },
        (d, c) => d.or(c)?,
    };
    Some((rule, central.is_some()))
}

/// Décision pour un chemin d'action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionPolicy {
    pub risk: ActionRisk,
    pub reason: String,
    /// Verbe HTTP à utiliser (POST si l'endpoint l'accepte, sinon GET).
    pub method: &'static str,
}

/// Segment normalisé comme le routeur d'OPNsense (module insensible à la casse, action sans `_` ni casse) : une
/// variante de casse ou de soulignés d'un chemin désigne la même action PHP et doit tomber sous la même règle.
fn norm(s: &str) -> String {
    s.chars().filter(|c| *c != '_').map(|c| c.to_ascii_lowercase()).collect()
}

fn matches(pattern: &str, path: &ApiPath) -> bool {
    let mut p = pattern.split('/');
    let segs = [path.module(), path.controller(), path.command()];
    segs.iter().all(|s| p.next().is_some_and(|pat| pat == "*" || norm(pat) == norm(s))) && p.next().is_none()
}

/// Kind dont l'endpoint est une action CRUD ou d'application (à passer par les outils dédiés).
fn owning_kind(path: &ApiPath) -> Option<(KindId, &'static str)> {
    KindId::all().find_map(|k| {
        let s = k.spec();
        if s.module != path.module() || s.controller != path.controller() {
            let applies = matches!(&s.apply, Apply::Reconfigure(e) if e.module == path.module() && e.controller == path.controller() && e.command == path.command())
                || (s.apply == Apply::FirewallReload && path.module() == "firewall" && path.command() == "apply");
            return applies.then_some((k, "apply"));
        }
        if s.search_command.as_deref() == Some(path.command()) {
            return Some((k, "search"));
        }
        for (verb, tool) in [
            (CrudVerb::Get, "get"),
            (CrudVerb::Add, "create"),
            (CrudVerb::Set, "update"),
            (CrudVerb::Del, "delete"),
            (CrudVerb::Toggle, "toggle"),
        ] {
            if s.crud_command(verb) == Some(path.command()) {
                return Some((k, tool));
            }
        }
        let applies = matches!(&s.apply, Apply::Reconfigure(e) if e.command == path.command())
            || (s.apply == Apply::FirewallReload && path.command() == "apply");
        applies.then_some((k, "apply"))
    })
}

/// Action qui recharge aussi le filtre pf ([`overrides::RELOADS_FILTER_ACTIONS`]) : critique, refusée tant que des
/// écritures pare-feu sont en attente, contrôle anti-lockout et sonde de l'API (`OpnsenseService::action`).
pub fn reloads_filter(path: &ApiPath) -> bool {
    overrides::RELOADS_FILTER_ACTIONS.iter().any(|p| matches(p, path))
}

/// `service_control` qui recharge aussi le filtre pf ([`overrides::RELOADS_FILTER_SERVICES`], `start` ou `restart`) :
/// confirmation critique (même pour `start`), refus tant que des écritures pare-feu sont en attente, contrôle
/// anti-lockout et sonde de l'API.
pub fn service_reloads_filter(name: &str, start_or_restart: bool) -> bool {
    start_or_restart && overrides::RELOADS_FILTER_SERVICES.contains(&name.to_ascii_lowercase().as_str())
}

/// Actions qui renvoient la configuration générée d'un service en texte (mots de passe BGP, clés OSPF, PSK IPsec
/// `secret = 0s<base64>` de swanctl.conf…) : réponse masquée ligne par ligne (`Redactor::redact_config_text`) et humain
/// prévenu dans la confirmation.
const CONFIG_DUMP_ACTIONS: &[&str] = &["quagga/diagnostics/generalrunningconfig", "ipsec/connections/swanctl"];

/// L'action renvoie une configuration générée en texte ([`CONFIG_DUMP_ACTIONS`]).
pub fn is_config_dump(path: &ApiPath) -> bool {
    CONFIG_DUMP_ACTIONS.iter().any(|p| matches(p, path))
}

/// Classe une action ; `Err` = l'outil `action` n'est pas le bon (message explicatif pour l'agent). Une action qui
/// recharge pf ([`reloads_filter`]) est au moins critique.
pub fn classify(path: &ApiPath) -> Result<ActionPolicy, String> {
    let policy = classify_rule(path)?;
    if reloads_filter(path) && policy.risk < Critical {
        return Ok(ActionPolicy {
            risk: Critical,
            reason: format!(
                "{} ; recharge aussi le filtre pf (règles, NAT et alias en attente chargés, perte d'accès possible)",
                policy.reason
            ),
            ..policy
        });
    }
    Ok(policy)
}

fn classify_rule(path: &ApiPath) -> Result<ActionPolicy, String> {
    let catalog = Catalog::embedded();
    let forbidden = |reason: &str| ActionPolicy { risk: Forbidden, reason: reason.into(), method: "POST" };
    if (path.module(), path.controller()) == ("diagnostics", "log") {
        return if path.args().iter().any(|a| a == "clear") {
            Ok(forbidden("effacement d'un journal système"))
        } else {
            Err(format!("{path} : lecture de journal, utiliser api_search"))
        };
    }
    if path.command().starts_with("stream") {
        return Ok(forbidden("flux sans fin (server-sent events)"));
    }
    let e = catalog.lookup(path.module(), path.controller(), path.command()).ok_or_else(|| {
        format!("{}/{}/{} absent du catalogue (voir find_endpoints)", path.module(), path.controller(), path.command())
    })?;
    let method = if e.verb.split(',').any(|v| v == "POST") { "POST" } else { "GET" };
    if Catalog::is_read_exception(path.module(), path.controller(), path.command()) {
        return Err(format!("{path} est une lecture : utiliser api_get"));
    }
    let p = (path.module(), path.controller(), path.command());
    let read = catalog.is_safe_read(p.0, p.1, p.2).is_ok();
    if let Some((r, central)) = find_rule(path) {
        if read && r.risk != ActionRisk::Forbidden {
            return Err(format!("{path} est une lecture sans effet de bord : utiliser api_get"));
        }
        // Une règle de domaine seule n'ouvre pas un endpoint exclu (sauf exception explicite).
        if !central
            && r.relax.is_none()
            && r.risk != ActionRisk::Forbidden
            && Catalog::is_denied(path.module(), path.controller(), path.command())
        {
            return Ok(ActionPolicy {
                method,
                ..forbidden("module ou endpoint exclu (comptes, secrets, effets de bord)")
            });
        }
        return Ok(ActionPolicy { risk: r.risk, reason: r.reason.into(), method: r.method.unwrap_or(method) });
    }
    if Catalog::is_denied(path.module(), path.controller(), path.command()) {
        return Ok(ActionPolicy { method, ..forbidden("module ou endpoint exclu (comptes, secrets, effets de bord)") });
    }
    if let Some((k, tool)) = owning_kind(path) {
        return Err(format!("{path} relève du kind {k} : utiliser l'outil {tool}(kind=\"{k}\")"));
    }
    if read || catalog.is_safe_search(path).is_ok() {
        return Err(format!("{path} est une lecture : utiliser api_get ou api_search"));
    }
    let risk = if CRITICAL_APPLY_MODULES.contains(&path.module()) { Critical } else { Confirm };
    let reason = match risk {
        Critical => "action d'un module critique (pare-feu, interfaces, routes, VPN) : coupure possible",
        _ => "action avec effet de bord (configuration ou service)",
    };
    Ok(ActionPolicy { risk, reason: reason.into(), method })
}

/// Paramètres d'une action, contrôlés par le domaine concerné (`overrides::Domain::check_body`) avant toute
/// confirmation : un paramètre trop large ou invalide est refusé sans déranger l'humain.
///
/// Le corps ne peut jamais écrire un champ d'exécution de commande ([`ExecField`]) d'un kind du module (un `set`
/// global écrit aussi les collections) : refusé, avec renvoi vers create/update du kind (valeur montrée en entier).
/// Un `set` global ne peut pas non plus écrire une collection exposée par un kind ([`check_collection_body`]).
pub fn check_body(path: &ApiPath, body: Option<&Map<String, Value>>) -> Result<(), String> {
    if let Some(b) = body {
        check_exec_body(path, b)?;
        check_collection_body(path, b)?;
    }
    overrides::body_checks().find_map(|check| check(path, body)).unwrap_or(Ok(()))
}

/// `<module>/<contrôleur>/set` global (`ApiMutableModelControllerBase::setAction` → `BaseField::setNodes`) : il modifie
/// les éléments existants des collections et en crée pour toute clé inconnue, hors changeset (ni pre-image, ni
/// rollback, ni contrôle de dérive, ni confirmation des écritures critiques, ni `preserve_fields`, ni cascade, ni le
/// `refactor` d'un renommage de groupe). Un corps qui atteint le chemin de collection d'un kind du module
/// (`model_path`, relatif à la racine du modèle : `{"<modèle>": {"hosts": {"host": …}}}`) est refusé, avec renvoi vers
/// le kind ; les autres clés (réglages généraux) restent permises.
fn check_collection_body(path: &ApiPath, body: &Map<String, Value>) -> Result<(), String> {
    if norm(path.command()) != "set" {
        return Ok(());
    }
    let collections: Vec<(&'static str, Vec<&'static str>)> = KindId::all()
        .filter(|k| k.spec().module.eq_ignore_ascii_case(path.module()))
        .filter_map(|k| k.spec().model_path.as_deref().map(|p| (k.id(), p.split('.').collect())))
        .collect();
    if collections.is_empty() {
        return Ok(());
    }
    // Chemins de clés du corps sous l'enveloppe du modèle (premier niveau, quel que soit son nom).
    let mut stack: Vec<(Vec<&str>, &Map<String, Value>)> = vec![(vec![], body)];
    while let Some((keys, map)) = stack.pop() {
        for (k, v) in map {
            let mut here = keys.clone();
            here.push(k.as_str());
            for (kind, segs) in &collections {
                if here.len() == segs.len() + 1 && here[1..].iter().zip(segs).all(|(a, b)| a.eq_ignore_ascii_case(b)) {
                    return Err(format!(
                        "{path} : le corps écrit la collection {} du kind {kind} ; un set global la modifierait hors changeset (ni pre-image, ni rollback, ni contrôle de dérive) : utiliser create/update/delete(kind=\"{kind}\")",
                        super::text::for_human(&here.join("."), 120)
                    ));
                }
            }
            if let Value::Object(child) = v {
                stack.push((here, child));
            }
        }
    }
    Ok(())
}

/// Champs d'exécution des kinds du module de `path` (et des modules sans kind exposé).
fn module_exec_fields(module: &str) -> Vec<(String, ExecField)> {
    let mut out: Vec<(String, ExecField)> = KindId::all()
        .filter(|k| k.spec().module.eq_ignore_ascii_case(module))
        .flat_map(|k| k.spec().exec_fields.iter().map(move |e| (k.id().to_owned(), *e)))
        .collect();
    out.extend(
        overrides::ACTION_EXEC_FIELDS
            .iter()
            .filter(|(m, _)| m.eq_ignore_ascii_case(module))
            .map(|(m, e)| ((*m).to_owned(), *e)),
    );
    out
}

fn check_exec_body(path: &ApiPath, body: &Map<String, Value>) -> Result<(), String> {
    let fields = module_exec_fields(path.module());
    if fields.is_empty() {
        return Ok(());
    }
    let mut stack: Vec<&Map<String, Value>> = vec![body];
    while let Some(map) = stack.pop() {
        for (k, v) in map {
            for (kind, e) in fields.iter().filter(|(_, e)| e.field.eq_ignore_ascii_case(k)) {
                let hit = match e.exec {
                    Exec::Forbidden | Exec::Critical => !matches!(v, Value::Object(_)),
                    Exec::ForbiddenValues(values) => v.as_str().is_some_and(|s| {
                        s.split(',').map(str::trim).any(|t| values.iter().any(|x| x.eq_ignore_ascii_case(t)))
                    }),
                };
                if hit {
                    return Err(format!(
                        "{path} : le corps écrit le champ {} ({}) ; exécution de commandes : utiliser create/update(kind=\"{kind}\") ou la GUI",
                        super::text::for_human(k, 40),
                        e.why
                    ));
                }
            }
            if let Value::Object(child) = v {
                stack.push(child);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(p: &str) -> Result<ActionPolicy, String> {
        classify(&ApiPath::parse(p).unwrap())
    }

    #[test]
    fn forbidden_actions() {
        for p in [
            "core/system/halt",
            "core/firmware/poweroff",
            "core/backup/delete_backup/x",
            "core/service/stop/sshd",
            "diagnostics/log/core/system/clear",
            "auth/user/add",
            "wireguard/server/key_pair",
            "diagnostics/firewall/stream_log",
        ] {
            assert_eq!(class(p).map(|a| a.risk), Ok(ActionRisk::Forbidden), "{p}");
        }
    }

    #[test]
    fn risk_levels() {
        assert_eq!(class("core/firmware/check").unwrap().risk, ActionRisk::None);
        assert_eq!(class("core/firmware/update").unwrap().risk, ActionRisk::Critical);
        assert_eq!(class("core/system/reboot").unwrap().risk, ActionRisk::Critical);
        assert_eq!(class("core/backup/revert_backup/x").unwrap().risk, ActionRisk::Critical);
        assert_eq!(class("diagnostics/firewall/flush_states").unwrap().risk, ActionRisk::Critical);
        assert_eq!(class("diagnostics/firewall/kill_states").unwrap().risk, ActionRisk::Confirm);
        assert_eq!(class("firewall/d_nat/move_rule_before/a/b").unwrap().risk, ActionRisk::Confirm);
        // défaut : module critique = renforcée, sinon simple
        assert_eq!(class("interfaces/overview/reload_interface/lan").unwrap().risk, ActionRisk::Critical);
        assert_eq!(class("unbound/service/restart").unwrap().risk, ActionRisk::Confirm);
        assert_eq!(class("kea/dhcpv4/set").unwrap().risk, ActionRisk::Confirm);
        assert_eq!(class("wireguard/service/restart").unwrap().risk, ActionRisk::Critical);
        // verbe : GET si l'endpoint n'accepte que GET, sauf correction d'une règle (toggleRuleLogBase exige POST)
        assert_eq!(class("diagnostics/interface/flush_arp").unwrap().method, "POST");
        assert_eq!(class("firewall/filter/toggle_rule_log/u/1").unwrap().method, "POST");
    }

    #[test]
    fn crud_reads_and_applies_are_redirected() {
        assert!(class("kea/dhcpv4/add_reservation").unwrap_err().contains("create"));
        assert!(class("firewall/filter/apply").unwrap_err().contains("apply"));
        assert!(class("firewall/d_nat/apply").unwrap_err().contains("apply"));
        assert!(class("kea/service/reconfigure").unwrap_err().contains("apply"));
        assert!(class("core/system/status").unwrap_err().contains("api_get"));
        assert!(class("diagnostics/log/core/system").unwrap_err().contains("api_search"));
        assert!(class("nope/nope/nope").is_err());
    }

    /// Deux motifs peuvent désigner un même chemin (segment égal ou joker).
    fn overlap(a: &str, b: &str) -> bool {
        a.split('/').zip(b.split('/')).all(|(x, y)| x == "*" || y == "*" || x == y)
    }

    #[test]
    fn domain_rules_never_relax_central_rules_silently() {
        for d in overrides::domain_rules().filter(|d| d.relax.is_none()) {
            for c in RULES.iter().filter(|c| overlap(c.pattern, d.pattern)) {
                assert!(
                    d.risk >= c.risk,
                    "règle de domaine {} ({:?}) moins stricte que la règle centrale {} ({:?}) sans exception relax",
                    d.pattern,
                    d.risk,
                    c.pattern,
                    c.risk
                );
            }
        }
        for d in overrides::domain_rules().filter(|d| d.relax.is_some()) {
            assert!(d.relax.is_some_and(|w| w.len() > 20), "exception sans justification : {}", d.pattern);
        }
    }

    #[test]
    fn rules_point_to_catalog_endpoints() {
        let c = Catalog::embedded();
        for r in all_rules() {
            let segs: Vec<&str> = r.pattern.split('/').collect();
            assert_eq!(segs.len(), 3, "{}", r.pattern);
            let hit = c.find(None, None, usize::MAX).into_iter().any(|e| {
                [&e.module, &e.controller, &e.command].iter().zip(&segs).all(|(s, p)| *p == "*" || s.as_str() == *p)
            }) || c.lookup(segs[0], segs[1], segs[2]).is_some();
            assert!(hit, "règle sans endpoint : {}", r.pattern);
        }
    }

    #[test]
    fn irreversible_and_ha_actions_are_critical() {
        for p in [
            "core/snapshots/del/x",
            "trust/crl/del/x",
            "proxysso/service/deletekeytab",
            "captiveportal/voucher/drop_voucher_group/p/g",
            "core/hasync_status/restart/unbound",
            "core/hasync_status/restart_all",
            "firewall/alias_util/add/BLOCK",
        ] {
            assert_eq!(class(p).map(|a| a.risk), Ok(ActionRisk::Critical), "{p}");
        }
        assert_eq!(class("core/hasync_status/stop/sshd").map(|a| a.risk), Ok(ActionRisk::Forbidden));
        assert_eq!(class("acmeclient/actions/sftp_test_connection").map(|a| a.risk), Ok(ActionRisk::Confirm));
        // casse et soulignés : même règle que la forme canonique
        assert!(matches("core/snapshots/del", &ApiPath::parse("core/Snapshots/De_l/x").unwrap()));
        assert!(class("core/Snapshots/Del/x").is_err_and(|e| e.contains("catalogue")));
    }

    #[test]
    fn vpn_services_are_critical_and_access_services_protected() {
        for s in ["openvpn", "strongswan", "ipsec", "wireguard", "unbound", "haproxy"] {
            assert!(is_critical_service(s), "{s}");
        }
        for s in ["webgui", "configd", "openssh", "syslog-ng", "SSHD"] {
            assert!(is_protected_service(s), "{s}");
        }
        assert!(!is_critical_service("ntpd") && !is_protected_service("ntpd"));
    }

    /// Une règle de domaine moins stricte que le défaut critique de son module doit le justifier (relax).
    #[test]
    fn domain_rules_below_a_critical_module_default_are_justified() {
        for d in overrides::domain_rules() {
            let module = d.pattern.split('/').next().unwrap();
            if module != "*" && module_default_risk(module) == Critical && d.risk < Critical {
                assert!(d.relax.is_some(), "règle {} ({:?}) sous le défaut critique sans relax", d.pattern, d.risk);
            }
        }
    }

    #[test]
    fn action_bodies_cannot_write_command_fields() {
        let check = |p: &str, b: serde_json::Value| check_body(&ApiPath::parse(p).unwrap(), b.as_object());
        let err = check(
            "monit/settings/set",
            serde_json::json!({"monit": {"test": {"x": {"action": "exec", "path": "/bin/id"}}}}),
        )
        .unwrap_err();
        assert!(err.contains("monit.settings.test") && err.contains("create/update"), "{err}");
        assert!(
            check("cron/settings/set", serde_json::json!({"job": {"jobs": {"u": {"command": "system reboot"}}}}))
                .is_err()
        );
        assert!(check("relayd/settings/set", serde_json::json!({"relayd": {"host": {"path": "/x"}}})).is_err());
        assert!(check("monit/settings/set", serde_json::json!({"monit": {"general": {"interval": "120"}}})).is_ok());
        // collection monit.settings.test : refusée par le contrôle des collections (renvoi vers le kind)
        let err = check("monit/settings/set", serde_json::json!({"monit": {"test": {"x": {"action": "alert"}}}}))
            .unwrap_err();
        assert!(err.contains("monit.settings.test"), "{err}");
    }

    /// H2 : les actions qui rechargent pf sont critiques, et chacune existe dans le catalogue.
    #[test]
    fn filter_reloading_actions_are_critical() {
        let c = Catalog::embedded();
        for p in overrides::RELOADS_FILTER_ACTIONS {
            let segs: Vec<&str> = p.split('/').collect();
            assert!(c.lookup(segs[0], segs[1], segs[2]).is_some(), "absent du catalogue : {p}");
        }
        for p in [
            "tor/service/start",
            "tor/service/restart",
            "ftpproxy/service/reload",
            "acmeclient/certificates/sign/u",
            "acmeclient/service/signallcerts",
            "crowdsec/service/reconfigure",
            "wireguard/service/restart",
            "tayga/service/start",
            "tayga/service/restart",
        ] {
            let policy = class(p).unwrap();
            assert_eq!(policy.risk, ActionRisk::Critical, "{p}");
            assert!(reloads_filter(&ApiPath::parse(p).unwrap()), "{p}");
        }
        assert!(class("tor/service/start").unwrap().reason.contains("filtre pf"));
        assert!(!reloads_filter(&ApiPath::parse("tor/service/stop").unwrap()));
        assert_eq!(class("tor/service/stop").unwrap().risk, ActionRisk::Confirm);
        // service_control : start/restart des services qui rechargent pf, pas stop
        for s in ["wireguard", "Tayga", "openvpn"] {
            assert!(service_reloads_filter(s, true), "{s}");
            assert!(!service_reloads_filter(s, false), "{s}");
        }
        assert!(!service_reloads_filter("unbound", true));
    }

    /// M1 : un set global ne peut pas écrire une collection couverte par un kind (renvoi vers le kind).
    #[test]
    fn global_set_cannot_write_kind_collections() {
        let check = |p: &str, b: serde_json::Value| check_body(&ApiPath::parse(p).unwrap(), b.as_object());
        let err = check(
            "unbound/settings/set",
            serde_json::json!({"unbound": {"hosts": {"host": {"u1": {"server": "192.0.2.6"}}}}}),
        )
        .unwrap_err();
        assert!(err.contains("unbound.settings.host_override") && err.contains("create/update/delete"), "{err}");
        for (p, b) in [
            ("kea/dhcpv4/set", serde_json::json!({"dhcpv4": {"ha_peers": {"peer": {"n": {"name": "x"}}}}})),
            ("kea/dhcpv6/set", serde_json::json!({"dhcpv6": {"pd_pools": {"pd_pool": {}}}})),
            ("firewall/group/set", serde_json::json!({"group": {"ifgroupentry": {"u": {"ifname": "x"}}}})),
            ("firewall/alias/set", serde_json::json!({"alias": {"aliases": {"alias": {}}}})),
        ] {
            assert!(check(p, b).is_err(), "{p}");
        }
        // réglages généraux, ou clé homonyme hors de la racine du modèle : acceptés
        assert!(check("unbound/settings/set", serde_json::json!({"unbound": {"general": {"port": "53"}}})).is_ok());
        assert!(check("monit/settings/set", serde_json::json!({"monit": {"general": {"test": "1"}}})).is_ok());
        assert!(check("kea/dhcpv4/set", serde_json::json!({"dhcpv4": {"general": {"interfaces": "lan"}}})).is_ok());
        // autre commande que set : non concernée
        assert!(check("unbound/settings/update_blocklist", serde_json::json!({"hosts": {"host": {}}})).is_ok());
    }

    /// Issue #3 : les lectures GET du firmware ne sont plus des actions critiques (renvoi vers api_get) ; les vraies
    /// actions gardent leur niveau.
    #[test]
    fn firmware_reads_are_not_actions() {
        for p in ["core/firmware/info", "core/firmware/get", "core/firmware/running", "core/firmware/upgradestatus"] {
            assert!(class(p).is_err_and(|e| e.contains("api_get")), "{p}: {:?}", class(p));
        }
        for p in ["core/firmware/status", "core/firmware/changelog/26.7.11", "core/firmware/log", "core/firmware/check"]
        {
            assert_eq!(class(p).map(|a| a.risk), Ok(ActionRisk::None), "{p}");
        }
        for p in [
            "core/firmware/update",
            "core/firmware/upgrade",
            "core/firmware/reboot",
            "core/firmware/install/os-x",
            "core/firmware/remove/os-x",
        ] {
            assert_eq!(class(p).map(|a| a.risk), Ok(ActionRisk::Critical), "{p}");
        }
    }

    /// Issue #5 : lectures inoffensives hors confirmation (api_get ou action « none ») ; les vouchers restent confirmés.
    #[test]
    fn harmless_reads_need_no_confirmation() {
        for p in [
            "diagnostics/dns/reverse_lookup",
            "trust/cert/user_list",
            "trust/ca/raw_dump/u",
            "captiveportal/voucher/list_providers",
            "captiveportal/voucher/list_voucher_groups/v",
            "relayd/settings/dirty",
        ] {
            assert!(class(p).is_err_and(|e| e.contains("api_get")), "{p}: {:?}", class(p));
        }
        for p in ["smart/service/list", "smart/service/info", "smart/service/logs", "bind/general/zonetest"] {
            assert_eq!(class(p).map(|a| a.risk), Ok(ActionRisk::None), "{p}");
        }
        assert_eq!(class("bind/general/zonetest").unwrap().method, "POST");
        assert_eq!(class("captiveportal/voucher/list_vouchers/v/g").map(|a| a.risk), Ok(ActionRisk::Confirm));
        assert_eq!(class("captiveportal/voucher/generate_vouchers/v").map(|a| a.risk), Ok(ActionRisk::Forbidden));
    }
}
