//! Domaine pare-feu et NAT (OPNsense 26.7.11) : surcharges des kinds, actions classées par risque et contrôle
//! des paramètres d'actions. Enregistré dans [`super::DOMAINS`].
//!
//! Vérifié dans le source 26.7.11 (`controllers/OPNsense/Firewall/Api`, modèles `Filter.xml`, `DNat.xml`) :
//! - enveloppe `rule` pour le filtre et les quatre NAT, `alias`, `category`, `group` ;
//! - `apply` des NAT = `FilterBaseController::applyAction` = `filter reload skip_alias`, comme `filter/apply` ;
//!   `alias/reconfigure` et `group/reconfigure` rechargent aussi tout le filtre ; aucun savepoint ni rollback ;
//! - toggle inversé de `d_nat` (`toggleRuleAction($uuid, $disabled)`), `toggle_x/$uuid/$enabled` ailleurs ;
//!   pas de toggle pour les catégories et les groupes ;
//! - règles automatiques : `filter` (legacy et automatiques, `filter list non_mvc_rules`), `d_nat`
//!   (`automatic_<fournisseur>_<n>`, dont l'anti-lockout `no rdr`), `source_nat` (`automatic_<if>`, listées selon le
//!   mode) ; `one_to_one` et `npt` n'en ont pas (`searchBase`) ;
//! - `d_nat` : champs imbriqués `source.*`/`destination.*`, `pass` est une option (règle associée), pas un secret ;
//! - `alias_util/add|delete` : **persistés** dans la configuration pour les alias `host`/`network` (puis table pf) ;
//!   runtime seulement pour les autres types ; `flush` vide la table pf ;
//! - `move_rule_before`, `toggle_rule_log`, `upload_rules` exigent POST (`isPost`) malgré le catalogue (GET).
use std::net::IpAddr;

use serde_json::{Map, Value};

use super::{Domain, Override};
use crate::{
    domain::{
        actions::{Confirm, Critical, Free, Rule, rule, rule_post},
        kinds::ToggleMode,
    },
    opnsense::ApiPath,
};

pub const DOMAIN: Domain =
    Domain { overrides: OVERRIDES, rules: RULES, check_body: Some(check_body), ..Domain::new("firewall") };

const APPLY_FILTER: &str = "apply recharge toutes les règles et le NAT en attente, pas les tables d'alias (alias créé ou modifié : apply(firewall.alias), qui charge aussi règles et NAT), après un contrôle anti-lockout : refus si les modifications en attente coupent certainement l'accès à l'API, confirmation renforcée si elles le peuvent";

const OVERRIDES: &[Override] = &[
    Override {
        aliases: &["firewall.rule"],
        description: Some("Règles de filtrage (Firewall > Rules)"),
        system_rows: true,
        notes: &[
            "search mêle règles utilisateur, automatiques et legacy (is_automatic/legacy) : ces dernières sont en lecture seule (scope=automatic pour les voir)",
            "champs : action pass|block|reject, interface (liste, vide = flottante), direction in|out|any, ipprotocol inet|inet6|inet46, protocol (any, TCP, UDP, TCP/UDP…), source_net/destination_net (liste : any, (self), lanip, IP, CIDR, alias), destination_port, quick (1 par défaut), sequence",
            "l'ordre compte : sequence ; réordonner par action firewall/filter/move_rule_before/<uuids>/<cible>",
            APPLY_FILTER,
        ],
        ..Override::new("firewall.filter.rule")
    },
    Override {
        aliases: &["firewall.d_nat", "firewall.port_forward"],
        description: Some("NAT de destination (port-forward)"),
        system_rows: true,
        critical_writes: Some(true),
        toggle_mode: Some(ToggleMode::Inverted),
        notes: &[
            "champs imbriqués en noms pointés : source.network, source.port, source.not, destination.network, destination.port, destination.not (ex. item={\"destination.port\": \"443\"})",
            "interface (liste), protocol (tcp, udp, tcp/udp ; les ports n'existent qu'en tcp/udp), target (IP interne) et local-port pour rediriger ; nordr=1 exige target et local-port vides",
            "pass : règle de filtrage associée ('' = manuelle, 'pass' = règle pass générée) ; option affichée telle quelle, pas un secret",
            "toggle : paramètre $disabled d'OPNsense (1 = désactiver), traduit par le serveur",
            "règles automatiques (uuid automatic_…, dont l'anti-lockout no rdr) en lecture seule",
            "expose un service interne : vérifier qu'aucune redirection ne masque la WebGUI, l'API ou SSH",
            APPLY_FILTER,
        ],
        ..Override::new("firewall.d_nat.rule")
    },
    Override {
        aliases: &["firewall.source_nat", "firewall.outbound_nat"],
        description: Some("NAT sortant (règles manuelles, modes hybrid/advanced)"),
        system_rows: true,
        critical_writes: Some(true),
        notes: &[
            "search ne liste les règles manuelles qu'en mode hybrid ou advanced (automatic : règles automatiques seules, disabled : aucune) ; mode : api_get firewall/source_nat/get, changement : action firewall/source_nat/set (critique)",
            "interface (une seule), source_net, destination_net, target (vide = adresse de l'interface), nonat=1 pour exclure",
            "désactiver ou supprimer la règle LAN→WAN coupe l'accès Internet",
            APPLY_FILTER,
        ],
        ..Override::new("firewall.source_nat.rule")
    },
    Override {
        aliases: &["firewall.one_to_one"],
        description: Some("NAT 1:1 (BINAT)"),
        critical_writes: Some(true),
        notes: &[
            "pas de règle automatique",
            "interface, type binat|nat, external (IP externe), source_net (interne) obligatoires",
            "une adresse externe égale à celle de l'API ou de la WebGUI détourne l'administration (signalé avant apply)",
            APPLY_FILTER,
        ],
        ..Override::new("firewall.one_to_one.rule")
    },
    Override {
        aliases: &["firewall.npt"],
        description: Some("NAT IPv6 préfixe à préfixe (NPTv6)"),
        notes: &[
            "pas de règle automatique",
            "interface et source_net (préfixe interne) obligatoires ; destination_net vide exige trackif",
            APPLY_FILTER,
        ],
        ..Override::new("firewall.npt.rule")
    },
    Override {
        aliases: &["firewall.alias"],
        description: Some("Alias du pare-feu (hôtes, réseaux, ports, URL, GeoIP…)"),
        separators: &[("content", "\n")],
        notes: &[
            "ajouter ou retirer UNE adresse sans réécrire content : action firewall/alias_util/add/<nom> ou delete/<nom>, body {\"address\": \"IP ou CIDR\"} (alias host/network : enregistré dans la configuration et appliqué tout de suite à la table pf)",
            "update de content remplace toute la liste (séparateur retour ligne)",
            "get liste tous les alias dans content (selected=0) : lire la valeur aplatie",
            "suppression refusée par OPNsense si l'alias est utilisé (règles, NAT, autres alias)",
            "apply = firewall/alias/reconfigure : recharge tout le pare-feu (règles et NAT en attente compris) puis les tables, après contrôle anti-lockout ; un alias vidé peut couper l'accès d'administration",
        ],
        ..Override::new("firewall.alias.item")
    },
    Override {
        aliases: &["firewall.category"],
        description: Some("Catégories (étiquettes) des règles et alias"),
        // CategoryController::setItemAction compare le nom posté à l'ancien : absent (null), il « renomme » la
        // catégorie à vide dans toutes les règles et alias qui la portent.
        preserve_fields: &["name"],
        notes: &[
            "écriture effective immédiatement, sans apply ; pas de toggle",
            "suppression refusée si la catégorie est utilisée",
        ],
        ..Override::new("firewall.category.item")
    },
    Override {
        aliases: &["firewall.group"],
        description: Some("Groupes d'interfaces (règles communes à plusieurs interfaces)"),
        // GroupController::setItemAction : un ifname absent du patch vaut null et déclenche Group::refactor(ancien,
        // null), qui vide interface/source/destination de toutes les règles et NAT du groupe, sauvegardé aussitôt.
        preserve_fields: &["ifname"],
        // un groupe porte des règles de filtrage et de NAT : chaque écriture est confirmée
        critical_writes: Some(true),
        notes: &[
            "ifname : nom du groupe (renvoyé tel quel à chaque update, sinon OPNsense viderait les règles du groupe) ; members : interfaces (liste) ; pas de toggle",
            "renommer un groupe (ifname) réécrit toutes les règles et NAT qui le référencent, immédiatement",
            "suppression refusée si le groupe est utilisé",
            "apply = firewall/group/reconfigure : enregistre les interfaces puis recharge tout le pare-feu, après contrôle anti-lockout",
        ],
        ..Override::new("firewall.group.item")
    },
];

/// Actions du domaine, consultées avant [`crate::domain::actions::RULES`].
const RULES: &[Rule] = &[
    // ---- diagnostics (états pf) ----
    rule("diagnostics/firewall/flush_states", Critical, "coupe TOUTES les connexions, administration comprise"),
    rule(
        "diagnostics/firewall/kill_states",
        Confirm,
        "coupe les connexions d'un hôte ou d'un réseau (filter = IP ou CIDR) ou d'une règle (ruleid)",
    ),
    rule("diagnostics/firewall/del_state", Confirm, "coupe une connexion (état pf)"),
    rule("diagnostics/firewall/flush_sources", Confirm, "vide la table des sources pf (limites de connexions)"),
    // ---- tables d'alias (effet immédiat, hors changeset et hors anti-lockout) ----
    rule("firewall/alias_util/find_references", Free, "lecture : alias contenant une adresse (body {ip})")
        .relaxing("lecture seule (recherche des alias qui contiennent une IP), POST exigé par OPNsense"),
    rule(
        "firewall/alias_util/add",
        Critical,
        "ajoute une adresse à un alias : table pf modifiée immédiatement (hors changeset, sans contrôle anti-lockout), enregistrée pour host/network",
    ),
    rule(
        "firewall/alias_util/delete",
        Critical,
        "retire une adresse d'un alias : table pf modifiée immédiatement (hors changeset, sans contrôle anti-lockout) ; perte d'accès si l'alias autorise l'administration",
    ),
    rule("firewall/alias_util/flush", Critical, "vide une table pf : perte d'accès si elle autorise l'administration"),
    rule("firewall/alias/update", Confirm, "rafraîchit les alias GeoIP ou bogons (téléchargements)")
        .relaxing("rafraîchit le contenu des alias externes déjà configurés, sans changer les règles"),
    rule("firewall/alias/import", Critical, "importe ou remplace des alias en masse"),
    // ---- règles et NAT ----
    rule(
        "firewall/source_nat/set",
        Critical,
        "change le mode du NAT sortant (automatic, hybrid, advanced, disabled) : coupure Internet possible ; actif après apply",
    ),
    rule_post(
        "firewall/*/move_rule_before",
        Confirm,
        "réordonne des règles (la sémantique change ; actif après apply)",
    )
    .relaxing("enregistré seulement : l'apply du pare-feu qui le charge est critique et passe l'anti-lockout"),
    rule_post(
        "firewall/*/toggle_rule_log",
        Confirm,
        "journalisation d'une règle (configuration écrite hors changeset, actif après apply)",
    )
    .relaxing("ne change pas le verdict des règles, seulement leur journalisation ; actif après apply critique"),
    rule_post("firewall/*/upload_rules", Critical, "importe des règles en masse (CSV)"),
    rule("firewall/filter/flush_inspect_cache", Free, "remet à zéro les compteurs des règles")
        .relaxing("remet à zéro des compteurs de statistiques, sans effet sur le trafic"),
    rule(
        "firewall/migration/flush",
        Critical,
        "supprime toutes les règles legacy (dont celles d'administration éventuelles)",
    ),
    rule("firewall/migration/flush_outbound", Critical, "supprime toutes les règles legacy de NAT sortant"),
];

/// Tables pf internes ou statiques d'OPNsense (`static_aliases/core.json`, alias générés `__*`) : bloquées avant
/// l'anti-lockout (sshlockout, virusprot, à la priorité 1, port de la WebGUI compris) ou réservées au système.
const PROTECTED_TABLES: &[&str] = &["sshlockout", "virusprot", "bogons", "bogonsv6"];

/// Préfixe minimal d'un filtre `kill_states` (au-delà, `flush_states`, critique).
const MIN_KILL_PREFIX_V4: u8 = 16;
const MIN_KILL_PREFIX_V6: u8 = 48;

fn ip_or_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse::<u8>().ok()?),
        None => (s, if s.contains(':') { 128 } else { 32 }),
    };
    let ip: IpAddr = addr.parse().ok()?;
    (bits <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, bits))
}

fn string_field<'a>(body: Option<&'a Map<String, Value>>, key: &str) -> Option<&'a str> {
    body?.get(key)?.as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn only_keys(body: Option<&Map<String, Value>>, allowed: &[&str]) -> Result<(), String> {
    match body.and_then(|b| b.keys().find(|k| !allowed.contains(&k.as_str()))) {
        Some(k) => Err(format!("paramètre inattendu : {}", k.chars().take(40).collect::<String>())),
        None => Ok(()),
    }
}

fn alias_arg(path: &ApiPath) -> Result<(), String> {
    match path.args() {
        [name] if PROTECTED_TABLES.iter().any(|t| t.eq_ignore_ascii_case(name)) || name.starts_with("__") => Err(
            format!("{path} : table interne d'OPNsense (sshlockout, virusprot, bogons, __*) : modification refusée"),
        ),
        [name]
            if !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
        {
            Ok(())
        }
        _ => Err(format!("{path} : nom d'alias attendu (firewall/alias_util/<commande>/<alias>)")),
    }
}

fn address(body: Option<&Map<String, Value>>, key: &str) -> Result<(), String> {
    let raw = string_field(body, key).ok_or_else(|| format!("body.{key} requis (IP ou CIDR)"))?;
    ip_or_cidr(raw).map(|_| ()).ok_or_else(|| format!("body.{key} : IP ou CIDR attendu"))
}

/// Paramètres des actions du domaine : un filtre de `kill_states` trop large reviendrait à vider tous les états,
/// une adresse invalide serait refusée par OPNsense après la confirmation.
fn check_body(path: &ApiPath, body: Option<&Map<String, Value>>) -> Option<Result<(), String>> {
    let res = match (path.module(), path.controller(), path.command()) {
        ("diagnostics", "firewall", "kill_states") => kill_states(body),
        ("firewall", "alias_util", "add" | "delete") => {
            alias_arg(path).and_then(|()| only_keys(body, &["address"])).and_then(|()| address(body, "address"))
        }
        ("firewall", "alias_util", "flush") => alias_arg(path).and_then(|()| only_keys(body, &[])),
        ("firewall", "alias_util", "find_references") => only_keys(body, &["ip"]).and_then(|()| address(body, "ip")),
        ("diagnostics", "firewall", "del_state") => match path.args() {
            [s, c]
                if [s, c]
                    .iter()
                    .all(|a| !a.is_empty() && a.len() <= 32 && a.chars().all(|ch| ch.is_ascii_hexdigit())) =>
            {
                only_keys(body, &[])
            }
            _ => Err(format!(
                "{path} : del_state/<stateid>/<creatorid> (hexadécimaux, voir api_search diagnostics/firewall/query_states)"
            )),
        },
        _ => return None,
    };
    Some(res)
}

fn kill_states(body: Option<&Map<String, Value>>) -> Result<(), String> {
    only_keys(body, &["filter", "ruleid"])?;
    let filter = string_field(body, "filter");
    let ruleid = string_field(body, "ruleid");
    if let Some(id) = ruleid
        && !(id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err("ruleid : identifiant hexadécimal attendu (diagnostics/firewall/list_rule_ids)".into());
    }
    match (filter, ruleid) {
        (None, None) => Err("kill_states exige filter (IP ou CIDR) ou ruleid : sans filtre, rien n'est coupé ; flush_states vide tout (critique)".into()),
        (Some(f), _) => match ip_or_cidr(f) {
            Some((ip, bits)) if bits >= if ip.is_ipv4() { MIN_KILL_PREFIX_V4 } else { MIN_KILL_PREFIX_V6 } => Ok(()),
            Some(_) => Err(format!(
                "filter trop large : /{MIN_KILL_PREFIX_V4} (IPv4) ou /{MIN_KILL_PREFIX_V6} (IPv6) au plus ; flush_states pour tout vider (critique)"
            )),
            None => Err("filter : IP ou CIDR attendu (un texte libre correspondrait à n'importe quel état)".into()),
        },
        (None, Some(_)) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::domain::{
        actions::{ActionRisk, check_body as checked, classify},
        kinds::{Apply, CrudVerb, KindId, Risk},
    };

    fn body(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn check(p: &str, b: Option<Value>) -> Result<(), String> {
        let b = b.map(body);
        checked(&ApiPath::parse(p).unwrap(), b.as_ref())
    }

    #[test]
    fn kinds_match_the_source() {
        for (id, key, search, toggle, apply) in [
            (
                "firewall.filter.rule",
                "rule",
                "search_rule",
                Some((ToggleMode::Target, "toggle_rule")),
                "firewall/filter/apply",
            ),
            (
                "firewall.d_nat.rule",
                "rule",
                "search_rule",
                Some((ToggleMode::Inverted, "toggle_rule")),
                "firewall/filter/apply",
            ),
            (
                "firewall.source_nat.rule",
                "rule",
                "search_rule",
                Some((ToggleMode::Target, "toggle_rule")),
                "firewall/filter/apply",
            ),
            (
                "firewall.one_to_one.rule",
                "rule",
                "search_rule",
                Some((ToggleMode::Target, "toggle_rule")),
                "firewall/filter/apply",
            ),
            (
                "firewall.npt.rule",
                "rule",
                "search_rule",
                Some((ToggleMode::Target, "toggle_rule")),
                "firewall/filter/apply",
            ),
            (
                "firewall.alias.item",
                "alias",
                "search_item",
                Some((ToggleMode::Target, "toggle_item")),
                "firewall/alias/reconfigure",
            ),
            ("firewall.category.item", "category", "search_item", None, "aucune"),
            ("firewall.group.item", "group", "search_item", None, "firewall/group/reconfigure"),
        ] {
            let s = KindId::of(id).spec();
            let crud = s.crud.as_ref().unwrap();
            assert_eq!(crud.body_key, key, "{id}");
            assert_eq!(s.search_command.as_deref(), Some(search), "{id}");
            assert_eq!(crud.toggle.as_ref().map(|t| (t.mode, t.command.as_str())), toggle, "{id}");
            assert_eq!(s.apply_label(), apply, "{id}");
            for verb in [CrudVerb::Add, CrudVerb::Set, CrudVerb::Del] {
                assert!(s.crud_command(verb).is_some(), "{id} {verb:?}");
            }
            if s.apply != Apply::None {
                assert_eq!(s.apply_risk, Risk::Critical, "{id}");
            }
            assert!(!s.notes.is_empty(), "{id}");
        }
        // règles automatiques : filtre, port-forward et NAT sortant seulement
        let sys: Vec<&str> =
            KindId::all().filter(|k| k.spec().module == "firewall" && k.spec().system_rows).map(KindId::id).collect();
        assert_eq!(sys, ["firewall.d_nat.rule", "firewall.filter.rule", "firewall.source_nat.rule"]);
        // confirmation de chaque écriture : NAT qui expose ou détourne du trafic
        for id in ["firewall.d_nat.rule", "firewall.source_nat.rule", "firewall.one_to_one.rule"] {
            assert!(KindId::of(id).spec().critical_writes, "{id}");
        }
        assert!(!KindId::of("firewall.filter.rule").spec().critical_writes);
        // pass de d_nat est une option, pas un secret de modèle
        assert!(KindId::of("firewall.d_nat.rule").spec().secret_fields.is_empty());
        assert_eq!(KindId::of("firewall.alias").spec().secret_fields, ["password"]);
        assert_eq!(KindId::of("firewall.port_forward").id(), "firewall.d_nat.rule");
        assert_eq!(KindId::of("firewall.outbound_nat").id(), "firewall.source_nat.rule");
    }

    #[test]
    fn action_risks() {
        let risk = |p: &str| classify(&ApiPath::parse(p).unwrap()).map(|a| (a.risk, a.method));
        assert_eq!(risk("diagnostics/firewall/flush_states"), Ok((ActionRisk::Critical, "POST")));
        assert_eq!(risk("diagnostics/firewall/kill_states"), Ok((ActionRisk::Confirm, "POST")));
        assert_eq!(risk("diagnostics/firewall/del_state/ab/cd"), Ok((ActionRisk::Confirm, "POST")));
        // effet pf immédiat, hors changeset et hors anti-lockout : critique
        assert_eq!(risk("firewall/alias_util/add/BLOCK"), Ok((ActionRisk::Critical, "POST")));
        assert_eq!(risk("firewall/alias_util/delete/BLOCK"), Ok((ActionRisk::Critical, "POST")));
        assert_eq!(risk("firewall/alias_util/flush/BLOCK"), Ok((ActionRisk::Critical, "POST")));
        assert_eq!(risk("firewall/alias_util/find_references"), Ok((ActionRisk::None, "POST")));
        assert_eq!(risk("firewall/source_nat/set"), Ok((ActionRisk::Critical, "POST")));
        // POST exigé par OPNsense malgré le catalogue
        assert_eq!(risk("firewall/d_nat/move_rule_before/a/b"), Ok((ActionRisk::Confirm, "POST")));
        // écrit la configuration hors changeset : confirmé
        assert_eq!(risk("firewall/filter/toggle_rule_log/u/1"), Ok((ActionRisk::Confirm, "POST")));
        assert_eq!(risk("firewall/npt/upload_rules"), Ok((ActionRisk::Critical, "POST")));
        assert_eq!(risk("firewall/migration/flush"), Ok((ActionRisk::Critical, "POST")));
        // CRUD et apply renvoyés vers les outils de kind ; lectures vers api_get/api_search
        for p in [
            "firewall/one_to_one/apply",
            "firewall/npt/apply",
            "firewall/group/reconfigure",
            "firewall/alias/reconfigure",
        ] {
            assert!(classify(&ApiPath::parse(p).unwrap()).unwrap_err().contains("apply"), "{p}");
        }
        assert!(classify(&ApiPath::parse("firewall/d_nat/toggle_rule/u").unwrap()).unwrap_err().contains("toggle"));
        for p in [
            "diagnostics/firewall/log",
            "diagnostics/firewall/pf_statistics/rules",
            "diagnostics/firewall/query_states",
        ] {
            assert!(classify(&ApiPath::parse(p).unwrap()).unwrap_err().contains("api_"), "{p}");
        }
    }

    #[test]
    fn diagnostics_reads_are_exposed() {
        let c = crate::domain::catalog::Catalog::embedded();
        for p in [
            "diagnostics/firewall/log",
            "diagnostics/firewall/pf_states",
            "diagnostics/firewall/pf_statistics",
            "diagnostics/firewall/list_rule_ids",
            "diagnostics/firewall/stats",
            "firewall/alias_util/list",
            "firewall/alias_util/aliases",
            "firewall/source_nat/get",
            "firewall/filter_util/rule_stats",
            "interfaces/overview/interfaces_info",
        ] {
            let s: Vec<&str> = p.split('/').collect();
            assert!(c.is_safe_read(s[0], s[1], s[2]).is_ok(), "{p}");
        }
        for p in ["diagnostics/firewall/query_states", "diagnostics/firewall/query_pf_top"] {
            assert!(c.is_safe_search(&ApiPath::parse(p).unwrap()).is_ok(), "{p}");
        }
        assert!(c.is_safe_read("diagnostics", "firewall", "stream_log").is_err());
    }

    #[test]
    fn kill_states_needs_a_narrow_filter() {
        assert!(check("diagnostics/firewall/kill_states", Some(json!({"filter": "192.168.1.50"}))).is_ok());
        assert!(check("diagnostics/firewall/kill_states", Some(json!({"filter": "10.0.0.0/24"}))).is_ok());
        assert!(check("diagnostics/firewall/kill_states", Some(json!({"ruleid": "0a1b2c"}))).is_ok());
        for bad in [
            None,
            Some(json!({})),
            Some(json!({"filter": ""})),
            Some(json!({"filter": "tcp"})),
            Some(json!({"filter": "."})),
            Some(json!({"filter": "0.0.0.0/0"})),
            Some(json!({"filter": "10.0.0.0/8"})),
            Some(json!({"filter": "::/0"})),
            Some(json!({"ruleid": "x; rm"})),
            Some(json!({"filter": "1.2.3.4", "other": 1})),
        ] {
            assert!(check("diagnostics/firewall/kill_states", bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn alias_util_parameters() {
        assert!(check("firewall/alias_util/add/BLOCKED", Some(json!({"address": "203.0.113.7"}))).is_ok());
        assert!(check("firewall/alias_util/delete/BLOCKED", Some(json!({"address": "2001:db8::/64"}))).is_ok());
        assert!(check("firewall/alias_util/add/BLOCKED", Some(json!({"address": "evil.example"}))).is_err());
        assert!(check("firewall/alias_util/add/BLOCKED", None).is_err());
        assert!(check("firewall/alias_util/add", Some(json!({"address": "1.2.3.4"}))).is_err(), "alias manquant");
        assert!(check("firewall/alias_util/add/BLOCKED", Some(json!({"address": "1.2.3.4", "x": 1}))).is_err());
        assert!(check("firewall/alias_util/flush/BLOCKED", None).is_ok());
        assert!(check("firewall/alias_util/find_references", Some(json!({"ip": "10.0.0.1"}))).is_ok());
        assert!(check("diagnostics/firewall/del_state/0a/1b", None).is_ok());
        assert!(check("diagnostics/firewall/del_state/zz/1b", None).is_err());
        // hors domaine : pas de contrôle
        assert!(check("core/firmware/check", None).is_ok());
    }
}
