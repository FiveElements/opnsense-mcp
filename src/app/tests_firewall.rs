//! Domaine pare-feu et NAT de bout en bout avec un faux OPNsense : chaque kind (search, get, create en dry_run avec
//! diff, update, delete confirmé, apply), règles automatiques en lecture seule, toggle inversé du port-forward,
//! champs imbriqués, contrôle anti-lockout avant rechargement, actions et leurs paramètres.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use pretty_assertions::assert_eq;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::kinds::{Apply, CrudVerb, KindId},
    opnsense::fake::{FakeApi, ModelApi},
};

const XML: &str = "<?xml version=\"1.0\"?><opnsense></opnsense>";
const UUID: &str = "11111111-2222-3333-4444-555555555555";

struct Scripted {
    answer: Confirmation,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(answer: Confirmation) -> Self {
        Self { answer, asked: Mutex::new(vec![]) }
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl Confirmer for Scripted {
    async fn confirm(&self, message: &str) -> Confirmation {
        self.asked.lock().unwrap().push(message.into());
        self.answer.clone()
    }
}

fn yes() -> Scripted {
    Scripted::new(Confirmation::Approved)
}

fn service(api: FakeApi) -> (OpnsenseService, Arc<FakeApi>, Arc<MemoryBackupStore>) {
    let api = Arc::new(
        api.with_defaults()
            .on("core/backup/download/this", json!(XML))
            .on("core/system/status", json!({"status": "ok"})),
    );
    let backups = Arc::new(MemoryBackupStore::default());
    let svc =
        OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes: true, redact_pubkeys: false });
    (svc, api, backups)
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn sel(keys: &[(&str, bool)]) -> Value {
    Value::Object(
        keys.iter()
            .map(|(k, s)| ((*k).to_owned(), json!({"value": k.to_uppercase(), "selected": u8::from(*s)})))
            .collect(),
    )
}

fn path(kind: KindId, verb: CrudVerb) -> String {
    kind.spec().crud_path(verb).unwrap().to_string()
}

/// Un kind du domaine : objet renvoyé par get, création, patch et corps attendu du set.
struct Case {
    kind: &'static str,
    get: Value,
    /// Champ et valeur aplatie attendus dans get.
    shown: (&'static str, &'static str),
    create: Value,
    /// Champ attendu dans le diff de création.
    created_field: &'static str,
    update: Value,
    /// Corps envoyé à set (enveloppe comprise).
    sent: Value,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            kind: "firewall.filter.rule",
            get: json!({"rule": {"enabled": "1", "action": sel(&[("pass", true), ("block", false)]), "interface": sel(&[("lan", true), ("wan", false)]),
                "destination_net": "(self)", "destination_port": "443", "description": "web"}}),
            shown: ("action", "pass"),
            create: json!({"action": "pass", "interface": "lan", "protocol": "TCP", "destination_net": "(self)", "destination_port": "443", "description": "web"}),
            created_field: "destination_port",
            update: json!({"description": "web admin"}),
            sent: json!({"rule": {"description": "web admin"}}),
        },
        Case {
            kind: "firewall.d_nat.rule",
            get: json!({"rule": {"disabled": "0", "interface": sel(&[("wan", true)]), "protocol": sel(&[("tcp", true), ("udp", false)]),
                "source": {"network": "any", "port": "", "not": "0"}, "destination": {"network": "wanip", "port": "443", "not": "0"},
                "target": "192.168.1.10", "local-port": "443", "descr": "web", "pass": sel(&[("", false), ("pass", true)])}}),
            shown: ("target", "192.168.1.10"),
            create: json!({"interface": "wan", "protocol": "tcp", "destination.network": "wanip", "destination.port": "8443",
                "target": "192.168.1.10", "local-port": "443", "descr": "web"}),
            created_field: "destination.port",
            update: json!({"destination.port": "8443", "descr": "web alt"}),
            sent: json!({"rule": {"destination": {"port": "8443"}, "descr": "web alt"}}),
        },
        Case {
            kind: "firewall.source_nat.rule",
            get: json!({"rule": {"enabled": "1", "interface": sel(&[("wan", true)]), "source_net": "lan", "target": "", "description": "out"}}),
            shown: ("interface", "wan"),
            create: json!({"interface": "wan", "source_net": "192.168.2.0/24", "description": "vlan2"}),
            created_field: "source_net",
            update: json!({"description": "sortie"}),
            sent: json!({"rule": {"description": "sortie"}}),
        },
        Case {
            kind: "firewall.one_to_one.rule",
            get: json!({"rule": {"enabled": "1", "interface": sel(&[("wan", true)]), "type": sel(&[("binat", true), ("nat", false)]),
                "external": "203.0.113.10", "source_net": "192.168.1.10", "description": "srv"}}),
            shown: ("type", "binat"),
            create: json!({"interface": "wan", "type": "binat", "external": "203.0.113.11", "source_net": "192.168.1.11"}),
            created_field: "external",
            update: json!({"external": "203.0.113.12"}),
            sent: json!({"rule": {"external": "203.0.113.12"}}),
        },
        Case {
            kind: "firewall.npt.rule",
            get: json!({"rule": {"enabled": "1", "interface": sel(&[("wan", true)]), "source_net": "fd00::/64", "destination_net": "2001:db8::/64", "description": "v6"}}),
            shown: ("source_net", "fd00::/64"),
            create: json!({"interface": "wan", "source_net": "fd01::/64", "destination_net": "2001:db8:1::/64"}),
            created_field: "source_net",
            update: json!({"description": "préfixe"}),
            sent: json!({"rule": {"description": "préfixe"}}),
        },
        Case {
            kind: "firewall.alias.item",
            get: json!({"alias": {"enabled": "1", "name": "BLOCKED", "type": sel(&[("host", true), ("network", false)]),
                "content": {"203.0.113.7": {"value": "203.0.113.7", "selected": 1}, "OTHER": {"value": "OTHER", "selected": 0, "description": ""}},
                "description": "bannis", "password": "s3cret"}}),
            shown: ("content", "203.0.113.7"),
            create: json!({"name": "ADMINS", "type": "host", "content": ["192.168.1.20", "192.168.1.21"]}),
            created_field: "content",
            update: json!({"content": ["203.0.113.7", "198.51.100.9"]}),
            sent: json!({"alias": {"content": "203.0.113.7\n198.51.100.9"}}),
        },
        Case {
            kind: "firewall.category.item",
            get: json!({"category": {"name": "web", "color": "ff0000", "auto": "0"}}),
            shown: ("color", "ff0000"),
            create: json!({"name": "iot", "color": "00ff00"}),
            created_field: "name",
            update: json!({"color": "0000ff"}),
            // name renvoyé : absent, CategoryController renommerait la catégorie à vide dans les règles et alias
            sent: json!({"category": {"color": "0000ff", "name": "web"}}),
        },
        Case {
            kind: "firewall.group.item",
            get: json!({"group": {"ifname": "ADMIN", "members": sel(&[("lan", true), ("opt1", true), ("wan", false)]), "descr": "admin"}}),
            shown: ("members", "lan,opt1"),
            create: json!({"ifname": "IOT", "members": "opt2,opt3"}),
            created_field: "members",
            update: json!({"members": "lan"}),
            // ifname renvoyé : absent, GroupController::refactor viderait interface/source/destination des règles
            sent: json!({"group": {"members": "lan", "ifname": "ADMIN"}}),
        },
    ]
}

#[tokio::test]
async fn every_firewall_kind_end_to_end() {
    for case in cases() {
        let kind = KindId::of(case.kind);
        let spec = kind.spec();
        let search = spec.search_path().unwrap().to_string();
        let get = format!("{}/{UUID}", path(kind, CrudVerb::Get));
        let set = format!("{}/{UUID}", path(kind, CrudVerb::Set));
        let del = format!("{}/{UUID}", path(kind, CrudVerb::Del));
        let mut rows = vec![json!({"uuid": UUID, "description": "user"})];
        if spec.system_rows {
            rows.push(json!({"uuid": "automatic_wan", "is_automatic": true, "description": "auto"}));
        }
        let mut api = FakeApi::new()
            .on(&search, json!({"rows": rows, "total": rows.len()}))
            .on(&get, case.get.clone())
            .on(&path(kind, CrudVerb::Add), json!({"result": "saved", "uuid": UUID}))
            .on(&set, json!({"result": "saved"}))
            .on(&del, json!({"result": "deleted"}));
        let apply_path = match &spec.apply {
            Apply::FirewallReload => Some("firewall/filter/apply".to_owned()),
            Apply::Reconfigure(e) => Some(e.to_string()),
            Apply::None => None,
        };
        if let Some(p) = &apply_path {
            api = api.on(p, json!({"status": "OK"}));
        }
        let (svc, api, backups) = service(api);

        // search : lignes utilisateur seulement par défaut, automatiques en lecture seule sur demande
        let page = svc.search(kind, &SearchOptions::default()).await.unwrap();
        assert_eq!(page.rows.len(), 1, "{}", case.kind);
        assert_eq!(page.rows[0]["uuid"], UUID);
        if spec.system_rows {
            let all = svc.search(kind, &SearchOptions { scope: RuleScope::All, ..Default::default() }).await.unwrap();
            assert_eq!(all.rows[1]["read_only"], true, "{}", case.kind);
        }

        // get : selects aplatis, secrets masqués
        let item = svc.get(kind, UUID, false).await.unwrap();
        assert_eq!(item[case.shown.0], case.shown.1, "{}", case.kind);

        // create en dry_run : diff, aucune écriture
        let before = api.calls().len();
        let out = svc.create(kind, obj(case.create.clone()), true, &yes()).await.unwrap();
        assert!(out.dry_run);
        assert!(out.changes.iter().any(|c| c.field == case.created_field), "{} {:?}", case.kind, out.changes);
        assert_eq!(api.calls().len(), before, "{} : dry_run sans appel", case.kind);

        // update : diff puis set enveloppé (champs pointés imbriqués), confirmé si critical_writes
        let confirm = yes();
        let out = svc.update(kind, UUID, obj(case.update.clone()), false, &confirm).await.unwrap();
        assert!(!out.changes.is_empty(), "{}", case.kind);
        let sent = api.calls().into_iter().rfind(|c| c.path == set).unwrap();
        assert_eq!(sent.body, Some(case.sent.clone()), "{}", case.kind);
        assert_eq!(confirm.asked().len(), usize::from(spec.critical_writes), "{}", case.kind);

        // delete : toujours confirmé, sauvegarde avant
        let confirm = yes();
        let stored = backups.stored.lock().unwrap().len();
        svc.delete(kind, UUID, &confirm).await.unwrap();
        assert_eq!(confirm.asked().len(), 1, "{}", case.kind);
        assert!(confirm.asked()[0].contains(UUID));
        assert!(api.paths().contains(&format!("POST {del}")), "{}", case.kind);
        assert_eq!(backups.stored.lock().unwrap().len(), stored + 1);
        // l'objet supprimé disparaît de la collection (sinon l'apply refuse pour dérive)
        let left: Vec<&Value> = rows.iter().filter(|r| r["uuid"] != UUID).collect();
        api.set(&search, json!({"rows": left, "total": left.len()}));

        // apply : confirmation renforcée, sauvegarde, rechargement
        let confirm = yes();
        match apply_path {
            Some(p) => {
                let out = svc.apply(kind, &confirm).await.unwrap();
                assert_eq!(out.status, "applied", "{}", case.kind);
                assert!(confirm.asked()[0].contains("CRITIQUE"), "{}", case.kind);
                let reload = if p.ends_with("/apply") { "firewall/filter/apply".to_owned() } else { p };
                assert!(api.paths().contains(&format!("POST {reload}")), "{}", case.kind);
            }
            None => {
                let err = svc.apply(kind, &confirm).await.unwrap_err();
                assert!(matches!(err, ServiceError::InvalidInput(_)), "{} : {err}", case.kind);
                assert!(confirm.asked().is_empty());
            }
        }
    }
}

#[tokio::test]
async fn port_forward_create_nests_fields_and_is_confirmed() {
    let kind = KindId::of("firewall.port_forward");
    let api = FakeApi::new().on("firewall/d_nat/add_rule", json!({"result": "saved", "uuid": UUID}));
    let (svc, api, _) = service(api);
    let item = json!({"interface": "wan", "protocol": "tcp", "destination.network": "wanip", "destination.port": "8443",
        "target": "192.168.1.10", "local-port": "443", "pass": "pass"});
    let confirm = yes();
    let out = svc.create(kind, obj(item), false, &confirm).await.unwrap();
    assert_eq!(out.uuid.as_deref(), Some(UUID));
    assert_eq!(confirm.asked().len(), 1, "port-forward : création confirmée");
    let body = api.calls().into_iter().find(|c| c.path == "firewall/d_nat/add_rule").unwrap().body.unwrap();
    assert_eq!(body["rule"]["destination"], json!({"network": "wanip", "port": "8443"}));
    assert_eq!(body["rule"]["target"], "192.168.1.10");
    assert_eq!(body["rule"]["pass"], "pass");
    // champ donné seul et imbriqué : refus avant toute écriture
    let err =
        svc.create(kind, obj(json!({"destination": "x", "destination.port": "1"})), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInput(_)), "{err}");
}

#[tokio::test]
async fn port_forward_toggle_is_inverted() {
    let kind = KindId::of("firewall.d_nat");
    let get = json!({"rule": {"disabled": "0", "descr": "web"}});
    let api = FakeApi::new()
        .on(&format!("firewall/d_nat/get_rule/{UUID}"), get)
        .on(&format!("firewall/d_nat/toggle_rule/{UUID}/1"), json!({"result": "Disabled"}))
        .on(&format!("firewall/d_nat/toggle_rule/{UUID}/0"), json!({"result": "Enabled"}));
    let (svc, api, _) = service(api);
    svc.toggle(kind, UUID, Some(false), &yes()).await.unwrap();
    api.set(&format!("firewall/d_nat/get_rule/{UUID}"), json!({"rule": {"disabled": "1", "descr": "web"}}));
    svc.toggle(kind, UUID, Some(true), &yes()).await.unwrap();
    let toggles: Vec<String> = api.paths().into_iter().filter(|p| p.contains("toggle_rule")).collect();
    assert_eq!(
        toggles,
        [format!("POST firewall/d_nat/toggle_rule/{UUID}/1"), format!("POST firewall/d_nat/toggle_rule/{UUID}/0")]
    );
}

#[tokio::test]
async fn automatic_nat_rules_are_read_only() {
    for (kind, search, auto) in [
        ("firewall.d_nat.rule", "firewall/d_nat/search_rule", "automatic_lockout_1"),
        ("firewall.source_nat.rule", "firewall/source_nat/search_rule", "automatic_wan"),
        ("firewall.filter.rule", "firewall/filter/search_rule", "f0e1d2c3b4a5"),
    ] {
        let k = KindId::of(kind);
        let api = FakeApi::new()
            .on(&format!("{}/{auto}", path(k, CrudVerb::Get)), json!([]))
            .on(search, json!({"rows": [{"uuid": auto, "is_automatic": true, "legacy": kind.ends_with("filter.rule")}], "total": 1}));
        let (svc, api, backups) = service(api);
        let patch = obj(json!({"description": "x"}));
        let err = svc.update(k, auto, patch, false, &yes()).await.unwrap_err();
        assert!(err.to_string().contains("lecture seule"), "{kind} : {err}");
        let confirm = yes();
        let err = svc.delete(k, auto, &confirm).await.unwrap_err();
        assert!(err.to_string().contains("lecture seule"), "{kind} : {err}");
        assert!(confirm.asked().is_empty(), "{kind} : refus avant toute question");
        assert!(backups.stored.lock().unwrap().is_empty());
        assert!(!api.paths().iter().any(|p| p.contains("set_rule") || p.contains("del_rule")), "{kind}");
    }
}

#[tokio::test]
async fn port_forward_pass_option_is_not_a_secret() {
    let search = KindId::of("firewall.d_nat").spec().search_path().unwrap().to_string();
    let api = FakeApi::new()
        .on(
            &format!("firewall/d_nat/get_rule/{UUID}"),
            json!({"rule": {"pass": sel(&[("", false), ("pass", true)]), "descr": "web"}}),
        )
        .on(&search, json!({"rows": [{"uuid": UUID, "pass": "pass", "descr": "web"}], "total": 1}));
    let (svc, _, _) = service(api);
    // option d'un select (valeurs fermées) : affichée, plus masquée par son nom
    let item = svc.get(KindId::of("firewall.d_nat"), UUID, false).await.unwrap();
    assert_eq!(item["pass"], "pass");
    let page = svc.search(KindId::of("firewall.d_nat"), &SearchOptions::default()).await.unwrap();
    assert_eq!(page.rows[0]["pass"], "pass");
}

// ---------- anti-lockout ----------

/// OPNsense joint sur 192.168.1.1:443 (interface lan), avec les règles données, suivies comme sur une vraie
/// instance d'une règle « pass » du LAN et de la règle automatique de refus par défaut.
fn lockout_api(filter: Vec<Value>, d_nat: Vec<Value>) -> FakeApi {
    let mut filter = filter;
    filter.push(json!({"uuid": "allow-lan", "enabled": "1", "action": "pass", "quick": "1", "interface": "lan",
        "direction": "in", "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "sequence": "1000",
        "description": "Default allow LAN to any rule"}));
    filter.push(json!({"uuid": "auto-deny", "is_automatic": true, "action": "block", "quick": "0", "interface": "",
        "direction": "in", "description": "Default deny / state violation rule"}));
    FakeApi::new()
        .at("192.168.1.1", 443)
        // le MCP joint l'API depuis le LAN : chemin évalué = lan
        .from_source("192.168.1.20")
        .on(
            "interfaces/overview/interfaces_info",
            json!({"rows": [
                {"identifier": "wan", "addr4": "203.0.113.2/24"},
                {"identifier": "lan", "addr4": "192.168.1.1/24", "ipv4": [{"ipaddr": "192.168.1.1/24"}]}
            ], "total": 2}),
        )
        .on("firewall/group/search_item", json!({"rows": [{"ifname": "ADMIN", "members": "lan"}], "total": 1}))
        .on("firewall/filter/search_rule", json!({"rows": filter, "total": filter.len()}))
        .on("firewall/d_nat/search_rule", json!({"rows": d_nat, "total": d_nat.len()}))
        .on("firewall/one_to_one/search_rule", json!({"rows": [], "total": 0}))
        // propre connexion du MCP (TCP établie, entrante sur lan) : chemin observé
        .on("diagnostics/firewall/query_states", json!({"rows": [own_state("lan", "192.168.1.20")], "total": 1}))
        .on("firewall/filter/apply", json!({"status": "OK"}))
        .on("firewall/alias/reconfigure", json!({"status": "ok"}))
}

/// État pf de la connexion d'un client vers l'API 192.168.1.1:443, entrant sur `interface` (TCP établi).
fn own_state(interface: &str, src: &str) -> Value {
    json!({"interface": interface, "proto": "tcp", "direction": "in", "src_addr": src, "src_port": "50000",
        "dst_addr": "192.168.1.1", "dst_port": "443", "state": "ESTABLISHED:ESTABLISHED"})
}

fn block_admin(interface: &str, destination: &str) -> Value {
    json!({"uuid": UUID, "enabled": "1", "action": "block", "quick": "1", "interface": interface, "direction": "in",
        "ipprotocol": "inet", "protocol": "TCP", "source_net": "any", "destination_net": destination,
        "destination_port": "443", "sequence": "5", "description": "bloque tout"})
}

#[tokio::test]
async fn apply_is_refused_when_a_rule_certainly_cuts_the_api() {
    for kind in ["firewall.rule", "firewall.d_nat", "firewall.alias", "firewall.npt"] {
        let (svc, api, backups) = service(lockout_api(vec![block_admin("lan", "(self)")], vec![]));
        let confirm = yes();
        let err = svc.apply(KindId::of(kind), &confirm).await.unwrap_err();
        let text = err.to_string();
        assert!(text.contains("anti-lockout") && text.contains(UUID), "{kind} : {text}");
        assert!(confirm.asked().is_empty(), "{kind} : aucune question, refus direct");
        assert!(backups.stored.lock().unwrap().is_empty(), "{kind}");
        assert!(!api.paths().iter().any(|p| p.ends_with("/apply") || p.ends_with("/reconfigure")), "{kind}");
    }
    // redirection du port de l'API par un port-forward
    let rdr = json!({"uuid": UUID, "interface": "lan", "protocol": "tcp", "source.network": "any",
        "destination.network": "lanip", "destination.port": "443", "target": "192.168.1.50", "local-port": "443"});
    let (svc, _, _) = service(lockout_api(vec![], vec![rdr]));
    let err = svc.apply(KindId::of("firewall.d_nat"), &yes()).await.unwrap_err();
    assert!(err.to_string().contains("192.168.1.50"), "{err}");
}

#[tokio::test]
async fn possible_lockout_requires_a_reinforced_confirmation() {
    let rule = block_admin("lan", "ADMIN_HOSTS");
    let (svc, api, _) = service(lockout_api(vec![rule], vec![]));
    let no = Scripted::new(Confirmation::Declined);
    let err = svc.apply(KindId::of("firewall.rule"), &no).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined), "{err}");
    let asked = no.asked();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].contains("OPÉRATION CRITIQUE") && asked[0].contains("RISQUE DE PERTE D'ACCÈS"), "{}", asked[0]);
    assert!(asked[0].contains("interface lan"), "{}", asked[0]);
    assert!(!api.paths().contains(&"POST firewall/filter/apply".to_owned()));
    // accord : appliqué
    let out = svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap();
    assert_eq!(out.status, "applied");
}

#[tokio::test]
async fn anti_lockout_rule_and_unrelated_rules_do_not_warn() {
    let anti = json!({"uuid": "x", "legacy": true, "is_automatic": true, "action": "pass", "interface": "lan",
        "destination_net": "(self)", "destination_port": "443", "description": "anti-lockout rule"});
    for filter in [
        vec![anti, block_admin("lan", "(self)")],
        vec![block_admin("wan", "(self)")],
        vec![block_admin("ADMIN", "10.9.9.9")],
    ] {
        let (svc, _, _) = service(lockout_api(filter, vec![]));
        let confirm = yes();
        svc.apply(KindId::of("firewall.rule"), &confirm).await.unwrap();
        assert!(!confirm.asked()[0].contains("RISQUE"), "{}", confirm.asked()[0]);
    }
    // groupe d'interfaces contenant l'interface de l'API
    let (svc, _, _) = service(lockout_api(vec![block_admin("ADMIN", "(self)")], vec![]));
    assert!(svc.apply(KindId::of("firewall.rule"), &yes()).await.is_err());
}

#[tokio::test]
async fn incomplete_lockout_check_is_said_in_the_confirmation() {
    let api = FakeApi::new()
        .at("192.168.1.1", 443)
        .on_error("interfaces/overview/interfaces_info", "boom")
        .on_error("firewall/d_nat/search_rule", "boom")
        .on("firewall/filter/search_rule", json!({"rows": [], "total": 0}))
        .on("firewall/one_to_one/search_rule", json!({"rows": [], "total": 0}))
        .on("firewall/filter/apply", json!({"status": "OK"}));
    let (svc, _, _) = service(api);
    let confirm = yes();
    svc.apply(KindId::of("firewall.rule"), &confirm).await.unwrap();
    let q = &confirm.asked()[0];
    assert!(q.contains("incomplet") && q.contains("interfaces") && q.contains("port-forwards"), "{q}");
}

#[tokio::test]
async fn other_modules_skip_the_lockout_check() {
    let api = FakeApi::new().at("192.168.1.1", 443).on("kea/service/reconfigure", json!({"status": "ok"}));
    let (svc, api, _) = service(api);
    svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert!(!api.paths().iter().any(|p| p.contains("interfaces_info") || p.contains("search_rule")));
}

// ---------- actions ----------

#[tokio::test]
async fn kill_states_is_targeted_and_confirmed() {
    let api = FakeApi::new().on("diagnostics/firewall/kill_states", json!({"result": "ok", "dropped_states": 3}));
    let (svc, api, backups) = service(api);
    for bad in [None, Some(json!({"filter": "tcp"})), Some(json!({"filter": "0.0.0.0/0"}))] {
        let confirm = yes();
        let err = svc.action("diagnostics/firewall/kill_states", bad.map(obj), false, &confirm).await.unwrap_err();
        assert!(matches!(err, ServiceError::InvalidInput(_)), "{err}");
        assert!(confirm.asked().is_empty(), "refus avant la question");
    }
    assert!(api.calls().is_empty() && backups.stored.lock().unwrap().is_empty());
    let confirm = yes();
    let out = svc
        .action("diagnostics/firewall/kill_states", Some(obj(json!({"filter": "192.168.1.50"}))), false, &confirm)
        .await
        .unwrap();
    assert_eq!(out.response["dropped_states"], 3);
    assert_eq!(confirm.asked().len(), 1);
    let call = api.calls().into_iter().find(|c| c.path == "diagnostics/firewall/kill_states").unwrap();
    assert_eq!(call.body, Some(json!({"filter": "192.168.1.50"})));
    // refusé par l'humain : rien
    let no = Scripted::new(Confirmation::Declined);
    let calls = api.calls().len();
    let err = svc
        .action("diagnostics/firewall/kill_states", Some(obj(json!({"filter": "192.168.1.51"}))), false, &no)
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert_eq!(api.calls().len(), calls);
}

#[tokio::test]
async fn alias_entries_are_added_and_removed_one_by_one() {
    let api = FakeApi::new()
        .on("firewall/alias_util/add/BLOCKED", json!({"status": "done"}))
        .on("firewall/alias_util/delete/BLOCKED", json!({"status": "done"}));
    let (svc, api, _) = service(api);
    for cmd in ["add", "delete"] {
        let confirm = yes();
        let path = format!("firewall/alias_util/{cmd}/BLOCKED");
        let out = svc.action(&path, Some(obj(json!({"address": "203.0.113.7"}))), false, &confirm).await.unwrap();
        assert_eq!(out.method, "POST");
        assert_eq!(confirm.asked().len(), 1, "{cmd}");
        let call = api.calls().into_iter().rfind(|c| c.path == path).unwrap();
        assert_eq!(call.body, Some(json!({"address": "203.0.113.7"})));
    }
    let err = svc
        .action("firewall/alias_util/add/BLOCKED", Some(obj(json!({"address": "x.example"}))), false, &yes())
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInput(_)));
}

#[tokio::test]
async fn rule_log_toggle_and_reorder_use_post() {
    let api = FakeApi::new()
        .on(&format!("firewall/filter/toggle_rule_log/{UUID}/1"), json!({"status": "ok"}))
        .on(&format!("firewall/d_nat/move_rule_before/{UUID}/{UUID}"), json!({"status": "ok"}));
    let (svc, api, _) = service(api);
    svc.action(&format!("firewall/filter/toggle_rule_log/{UUID}/1"), None, false, &yes()).await.unwrap();
    let confirm = yes();
    svc.action(&format!("firewall/d_nat/move_rule_before/{UUID}/{UUID}"), None, false, &confirm).await.unwrap();
    assert_eq!(confirm.asked().len(), 1);
    assert!(
        api.paths().iter().filter(|p| p.contains("rule_log") || p.contains("move_rule")).all(|p| p.starts_with("POST"))
    );
}

/// Pare-feu à état : une règle créée qui couperait l'API fait refuser l'apply (lockout_refused) avant toute
/// question ; rien n'est rechargé, l'écriture reste en attente (corrigeable par toggle/update ou rollback_pending).
#[tokio::test]
async fn created_rule_cutting_the_api_refuses_the_reload() {
    let rule = KindId::of("firewall.rule").spec();
    let api = ModelApi::new()
        .at("192.168.1.1", 443)
        .collection(rule)
        .collection(KindId::of("firewall.group.item").spec())
        .collection(KindId::of("firewall.d_nat").spec())
        .collection(KindId::of("firewall.one_to_one").spec())
        .on(
            "interfaces/overview/interfaces_info",
            json!({"rows": [{"identifier": "lan", "addr4": "192.168.1.1/24"}], "total": 1}),
        )
        .on("firewall/filter/apply", json!({"status": "OK"}));
    let api = Arc::new(api);
    let backups = Arc::new(MemoryBackupStore::default());
    let svc =
        OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes: true, redact_pubkeys: false });
    let mut item = block_admin("lan", "(self)").as_object().unwrap().clone();
    item.remove("uuid");
    let confirm = yes();
    svc.create(KindId::of("firewall.rule"), item, false, &confirm).await.unwrap();
    assert_eq!(confirm.asked().len(), 1, "création d'une règle de filtrage confirmée");
    let human = yes();
    let err = svc.apply(KindId::of("firewall.rule"), &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert_eq!(err.to_json()["code"], "lockout_refused");
    assert!(human.asked().is_empty(), "refus avant toute question");
    assert!(!api.posts().iter().any(|p| p == "firewall/filter/apply"), "rien n'est rechargé");
    assert_eq!(api.rows(rule).len(), 1, "l'écriture reste en attente");
    svc.rollback_pending(KindId::of("firewall.rule"), &yes()).await.unwrap();
    assert!(api.rows(rule).is_empty());
    assert!(backups.pinned.lock().unwrap().is_empty(), "changeset fermé");
}

/// Un apply qui recharge pf (dnsmasq : invokeFirewallReload) passe par le contrôle anti-lockout, refuse s'il
/// couperait l'API, et sinon montre puis charge les écritures du pare-feu en attente (loaded_targets).
#[tokio::test]
async fn filter_reloading_apply_of_another_module_gets_the_firewall_treatment() {
    let (svc, api, _) = service(
        lockout_api(vec![block_admin("lan", "(self)")], vec![])
            .on("dnsmasq/service/reconfigure", json!({"status": "ok"})),
    );
    let human = yes();
    let err = svc.apply(KindId::of("dnsmasq.host"), &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert!(human.asked().is_empty() && !api.paths().iter().any(|p| p.contains("reconfigure")));

    let rule = KindId::of("firewall.rule").spec();
    let model = ModelApi::new()
        .at("192.168.1.1", 443)
        .collection(rule)
        .collection(KindId::of("firewall.group.item").spec())
        .collection(KindId::of("firewall.d_nat").spec())
        .collection(KindId::of("firewall.one_to_one").spec())
        .on(
            "interfaces/overview/interfaces_info",
            json!({"rows": [{"identifier": "lan", "addr4": "192.168.1.1/24"}], "total": 1}),
        )
        .on("dnsmasq/service/reconfigure", json!({"status": "ok"}))
        .on("core/system/status", json!({"status": "ok"}))
        .on("firewall/filter/apply", json!({"status": "OK"}));
    let model = Arc::new(model);
    let svc = OpnsenseService::new(
        model.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let pass = json!({"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
        "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "description": "autorise lan"});
    svc.create(KindId::of("firewall.rule"), pass.as_object().unwrap().clone(), false, &yes()).await.unwrap();
    let human = yes();
    let out = svc.apply(KindId::of("dnsmasq.host"), &human).await.unwrap();
    let asked = human.asked()[0].clone();
    assert!(asked.contains("OPÉRATION CRITIQUE") && asked.contains("pare-feu"), "{asked}");
    assert!(asked.contains("[firewall/filter/apply] créer firewall.filter.rule"), "{asked}");
    assert_eq!(out.report.loaded_targets.len(), 1);
    assert_eq!(out.report.loaded_targets[0].target, "firewall/filter/apply");
    assert!(out.detail.contains("API toujours joignable"), "{}", out.detail);
    // chargées : plus rien en attente côté pare-feu
    let err = svc.rollback_pending(KindId::of("firewall.rule"), &yes()).await.unwrap_err();
    assert!(err.to_string().contains("aucune écriture non appliquée"), "{err}");
}

/// Activer une règle de filtrage peut couper l'accès : confirmation, avec l'état avant → après.
#[tokio::test]
async fn enabling_a_filter_rule_is_confirmed() {
    let api = FakeApi::new()
        .on(&format!("firewall/filter/get_rule/{UUID}"), json!({"rule": {"description": "r", "enabled": "0"}}))
        .on(&format!("firewall/filter/toggle_rule/{UUID}/1"), json!({"result": "Enabled"}));
    let (svc, _, _) = service(api);
    let human = yes();
    svc.toggle(KindId::of("firewall.rule"), UUID, Some(true), &human).await.unwrap();
    assert_eq!(human.asked().len(), 1);
    assert!(human.asked()[0].contains("désactivé → activé"), "{}", human.asked()[0]);
}

/// alias_util sur une table interne d'OPNsense (sshlockout, virusprot, bogons, __*) : refusé avant toute question
/// (audit : bloquée à prio 1, avant l'anti-lockout) ; sur un alias de l'administration : critique, corps montré,
/// action inverse proposée.
#[tokio::test]
async fn alias_util_on_system_tables_is_refused_and_admin_alias_is_critical() {
    let api = lockout_api(vec![], vec![]).on("firewall/alias_util/delete/sshlockout", json!({"status": "done"}));
    let (svc, fake, _) = service(api);
    let body = json!({"address": "10.0.0.5"}).as_object().unwrap().clone();
    for path in [
        "firewall/alias_util/delete/sshlockout",
        "firewall/alias_util/add/virusprot",
        "firewall/alias_util/add/__lan_network",
    ] {
        for dry_run in [true, false] {
            let human = yes();
            let err = svc.action(path, Some(body.clone()), dry_run, &human).await.unwrap_err();
            assert!(err.to_string().contains("table interne"), "{path} : {err}");
            assert!(human.asked().is_empty(), "{path}");
        }
    }
    assert!(!fake.paths().iter().any(|p| p.contains("alias_util")), "{:?}", fake.paths());
    // alias cité par une règle qui laisse entrer l'administration : critique
    let rule = json!({"uuid": "u-a", "enabled": "1", "action": "pass", "quick": "1", "interface": "lan",
        "direction": "in", "ipprotocol": "inet", "source_net": "ADMINS", "destination_net": "(self)",
        "destination_port": "443", "description": "admins"});
    let (svc, _, _) =
        service(lockout_api(vec![rule], vec![]).on("firewall/alias_util/add/ADMINS", json!({"status": "done"})));
    let human = yes();
    let out = svc.action("firewall/alias_util/add/ADMINS", Some(body), false, &human).await.unwrap();
    assert_eq!(out.risk, crate::domain::actions::ActionRisk::Critical);
    let asked = human.asked()[0].clone();
    assert!(asked.contains("RISQUE DE PERTE D'ACCÈS"), "{asked}");
    assert!(asked.starts_with("ACTION CRITIQUE") && asked.contains("\"address\": \"10.0.0.5\""), "{asked}");
    assert!(out.undo.as_deref().unwrap().contains("alias_util/delete/ADMINS"), "{:?}", out.undo);
}

/// Erreur d'API d'une action : typée, avec le chemin.
#[tokio::test]
async fn action_errors_carry_their_path() {
    let (svc, _, _) = service(FakeApi::new().on_error("firewall/alias_util/flush/ADMINS", "boom"));
    let err = svc.action("firewall/alias_util/flush/ADMINS", None, false, &yes()).await.unwrap_err();
    let v = err.to_json();
    assert_eq!(v["path"], "firewall/alias_util/flush/ADMINS", "{v}");
    assert_eq!(err.code(), "api_error");
}

/// Audit homelab (point 4) : statistiques et état d'exécution des alias (`eval_nomatch`, `eval_match`,
/// `current_items`, `last_updated`) retirés hors `full`, par `search` comme par `api_search` ; gardés avec `full`.
#[tokio::test]
async fn alias_search_drops_volatile_fields_outside_full() {
    let row = json!({
        "uuid": "11111111-2222-3333-4444-555555555555", "name": "blocklist", "type": "urltable", "content": "https://x/l.txt",
        "eval_match": "12", "eval_nomatch": "3", "current_items": "4021", "last_updated": "2026-12-19T22:00:00"
    });
    let api = FakeApi::new().on("firewall/alias/search_item", json!({"rows": [row], "total": 1}));
    let (svc, _, _) = service(api);
    let volatile = ["eval_match", "eval_nomatch", "current_items", "last_updated"];
    let k = KindId::of("firewall.alias");
    let page = svc.search(k, &SearchOptions::default()).await.unwrap();
    let found = svc.api_search("firewall/alias/search_item", &SearchOptions::default(), &Map::new()).await.unwrap();
    for r in [&page.rows[0], &found.rows[0]] {
        assert_eq!(r["name"], json!("blocklist"));
        for f in volatile {
            assert!(r.get(f).is_none(), "{f} : {r}");
        }
    }
    let full = svc.search(k, &SearchOptions { full: true, ..Default::default() }).await.unwrap();
    for f in volatile {
        assert!(full.rows[0].get(f).is_some(), "{f} gardé avec full");
    }
}

// ---------- anti-lockout : avant/après et chemin du MCP ----------

/// OPNsense avec une interface WireGuard (opt4) où la WebGUI est volontairement bloquée (refus par défaut, sshlockout),
/// un état pf d'un pair WireGuard vers l'API, et aucune écriture en attente qui touche opt4.
fn wireguard_blocked_api(source: Option<&str>) -> FakeApi {
    let filter = vec![
        json!({"uuid": "auto-ssh", "is_automatic": true, "enabled": "1", "action": "block", "quick": "1",
            "interface": "", "direction": "in", "source_net": "sshlockout", "destination_net": "any",
            "description": "sshlockout"}),
        json!({"uuid": "allow-lan", "enabled": "1", "action": "pass", "quick": "1", "interface": "lan",
            "direction": "in", "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "sequence": "1000",
            "description": "Default allow LAN to any rule"}),
        json!({"uuid": "auto-deny", "is_automatic": true, "action": "block", "quick": "0", "interface": "",
            "direction": "in", "description": "Default deny / state violation rule"}),
    ];
    let api = FakeApi::new()
        .at("192.168.1.1", 443)
        .on(
            "interfaces/overview/interfaces_info",
            json!({"rows": [
                {"identifier": "lan", "device": "igb1", "addr4": "192.168.1.1/24"},
                {"identifier": "opt4", "device": "wg1", "addr4": "10.8.0.1/24"}
            ], "total": 2}),
        )
        .on("firewall/group/search_item", json!({"rows": [], "total": 0}))
        .on("firewall/filter/search_rule", json!({"rows": filter, "total": filter.len()}))
        .on("firewall/d_nat/search_rule", json!({"rows": [], "total": 0}))
        .on("firewall/one_to_one/search_rule", json!({"rows": [], "total": 0}))
        .on("firewall/alias/reconfigure", json!({"status": "ok"}))
        .on("core/system/status", json!({"status": "ok"}))
        .on("core/backup/backups/this", json!({"items": []}));
    let peer = json!({"iface": "wg1", "proto": "tcp", "direction": "in", "src_addr": "10.8.0.2", "dst_addr": "192.168.1.1",
        "dst_port": "443", "state": "ESTABLISHED:ESTABLISHED"});
    match source {
        // propre connexion du MCP, entrante sur lan
        Some(s) => api
            .on("diagnostics/firewall/query_states", json!({"rows": [peer, own_state("lan", s)], "total": 2}))
            .from_source(s),
        None => api.on("diagnostics/firewall/query_states", json!({"rows": [peer], "total": 1})),
    }
}

/// Blocage pré-existant sur une autre interface, chemin du MCP indéterminé : l'apply n'est plus refusé
/// (lockout_refused à tort en v0.3.1), le blocage est seulement signalé dans la confirmation.
#[tokio::test]
async fn preexisting_block_on_another_interface_no_longer_refuses_the_apply() {
    let (svc, api, _) = service(wireguard_blocked_api(None));
    let human = yes();
    let out = svc.apply(KindId::of("firewall.alias"), &human).await.unwrap();
    assert_eq!(out.status, "applied");
    let asked = &human.asked()[0];
    assert!(asked.contains("déjà présent dans la configuration enregistrée") && asked.contains("opt4"), "{asked}");
    // M3 : message exact, plus de « n'aggrave pas » : supposé chargé faute de révision d'un autre compte, chargé sinon
    assert!(asked.contains("supposé déjà chargé") && asked.contains("ce rechargement le chargera"), "{asked}");
    assert!(!asked.contains("aggrav"), "{asked}");
    assert!(api.paths().contains(&"POST firewall/alias/reconfigure".to_owned()));
}

/// Chemin du MCP connu (adresse source dans le réseau du LAN) : opt4 n'est pas évaluée du tout.
#[tokio::test]
async fn only_the_interface_used_by_the_mcp_is_evaluated() {
    let (svc, _, _) = service(wireguard_blocked_api(Some("192.168.1.20")));
    let human = yes();
    svc.apply(KindId::of("firewall.alias"), &human).await.unwrap();
    let asked = &human.asked()[0];
    assert!(!asked.contains("opt4") && !asked.contains("déjà présent"), "{asked}");
}

/// Pare-feu à état, MCP sur le LAN : une nouvelle règle qui ne bloque qu'une autre interface est appliquée ; une
/// nouvelle règle qui bloque l'interface du MCP fait refuser l'apply.
#[tokio::test]
async fn new_rule_is_judged_on_the_mcp_interface() {
    let model = || {
        let rule = KindId::of("firewall.rule").spec();
        let api = ModelApi::new()
            .at("192.168.1.1", 443)
            .from_source("192.168.1.20")
            .collection(rule)
            .collection(KindId::of("firewall.group.item").spec())
            .collection(KindId::of("firewall.d_nat").spec())
            .collection(KindId::of("firewall.one_to_one").spec())
            .row(
                rule,
                "allow-lan",
                json!({"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
                    "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "sequence": "1000"}),
            )
            .on(
                "interfaces/overview/interfaces_info",
                json!({"rows": [
                    {"identifier": "lan", "addr4": "192.168.1.1/24"},
                    {"identifier": "opt4", "addr4": "10.8.0.1/24"}
                ], "total": 2}),
            )
            .on("core/system/status", json!({"status": "ok"}))
            .on("firewall/filter/apply", json!({"status": "OK"}));
        let api = Arc::new(api);
        let svc = OpnsenseService::new(
            api.clone(),
            Arc::new(MemoryBackupStore::default()),
            ServicePolicy { allow_writes: true, redact_pubkeys: false },
        );
        (svc, api)
    };
    let create = |interface: &str| {
        let mut item = block_admin(interface, "(self)").as_object().unwrap().clone();
        item.remove("uuid");
        item
    };
    let (svc, api) = model();
    svc.create(KindId::of("firewall.rule"), create("opt4"), false, &yes()).await.unwrap();
    let out = svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap();
    assert_eq!(out.status, "applied");
    assert!(api.posts().iter().any(|p| p == "firewall/filter/apply"));

    let (svc, api) = model();
    svc.create(KindId::of("firewall.rule"), create("lan"), false, &yes()).await.unwrap();
    let human = yes();
    let err = svc.apply(KindId::of("firewall.rule"), &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert!(err.to_string().contains("interface lan") && !err.to_string().contains("inconnu"), "{err}");
    assert!(human.asked().is_empty() && !api.posts().iter().any(|p| p == "firewall/filter/apply"));
}

/// H2 : une action qui recharge pf (Tor `restart` : `filter reload`) est critique, refusée tant que des écritures
/// pare-feu sont en attente (elles seraient chargées sans contrôle), puis contrôlée et suivie d'une sonde de l'API.
#[tokio::test]
async fn filter_reloading_action_is_guarded_like_an_apply() {
    let rule = KindId::of("firewall.rule").spec();
    let model = Arc::new(
        ModelApi::new()
            .at("192.168.1.1", 443)
            .collection(rule)
            .collection(KindId::of("firewall.group.item").spec())
            .collection(KindId::of("firewall.d_nat").spec())
            .collection(KindId::of("firewall.one_to_one").spec())
            .on(
                "interfaces/overview/interfaces_info",
                json!({"rows": [{"identifier": "lan", "addr4": "192.168.1.1/24"}], "total": 1}),
            )
            .on("diagnostics/firewall/query_states", json!({"rows": [], "total": 0}))
            .on("tor/service/restart", json!({"response": "OK"}))
            .on("core/system/status", json!({"status": "ok"}))
            .on("firewall/filter/apply", json!({"status": "OK"})),
    );
    let svc = OpnsenseService::new(
        model.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let pass = json!({"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
        "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "description": "autorise lan"});
    svc.create(KindId::of("firewall.rule"), obj(pass), false, &yes()).await.unwrap();
    let human = yes();
    let err = svc.action("tor/service/restart", None, false, &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert!(err.to_string().contains("firewall/filter/apply"), "{err}");
    assert!(human.asked().is_empty(), "refus avant toute question");
    assert!(!model.posts().contains(&"tor/service/restart".to_owned()));
    // écritures appliquées : confirmation critique, appel, puis sonde de l'API sur une connexion neuve
    svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap();
    let human = yes();
    let out = svc.action("tor/service/restart", None, false, &human).await.unwrap();
    assert_eq!(out.risk, crate::domain::actions::ActionRisk::Critical);
    let asked = human.asked()[0].clone();
    assert!(asked.contains("ACTION CRITIQUE") && asked.contains("filtre pf"), "{asked}");
    assert!(out.next_step.contains("API toujours joignable"), "{}", out.next_step);
    let calls = model.calls();
    let at = calls.iter().rposition(|c| c.path == "tor/service/restart").unwrap();
    assert!(calls[at + 1..].iter().any(|c| c.path == "core/system/status"), "sonde après l'action");
}

/// H2 : API injoignable après une action qui recharge pf : signalé avec la sauvegarde à restaurer.
#[tokio::test]
async fn filter_reloading_action_reports_an_unreachable_api() {
    let api = Arc::new(
        lockout_api(vec![], vec![])
            .with_defaults()
            .on("core/backup/download/this", json!(XML))
            .on("tor/service/start", json!({"response": "OK"}))
            .on_fault("core/system/status", crate::opnsense::fake::Fault::Connect),
    );
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let out = svc.action("tor/service/start", None, false, &yes()).await.unwrap();
    assert!(out.next_step.contains("API injoignable") && out.next_step.contains("sauvegarde"), "{}", out.next_step);
    assert!(out.backup.is_some());
}

// ---------- anti-lockout : état de départ inconnu, révisions d'un autre compte (audit 0.3.2) ----------

/// Révision `config.xml` récente d'un autre compte (GUI), il y a `ago` secondes.
fn gui_revision(ago: u64) -> Value {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    json!({"id": format!("config-{}.xml", now - ago), "time": format!("{}.00", now - ago), "time_iso": "",
        "username": "root@192.0.2.10", "description": "/api/firewall/filter/set_rule made changes"})
}

/// H1/M3 (architecture, sécurité) : blocage déjà enregistré hors du chemin du MCP et révision récente d'un autre compte
/// (règle GUI peut-être non appliquée) : refus prudent, avec la marche à suivre, pour un apply comme pour une action ;
/// accept_drift : appliqué après une confirmation qui dit que le blocage serait chargé ; ensuite les révisions sont
/// connues chargées et l'action passe.
#[tokio::test]
async fn foreign_revision_makes_a_preexisting_block_a_prudent_refusal() {
    let (svc, api, _) = service(
        wireguard_blocked_api(None)
            .on("core/backup/backups/this", json!({"items": [gui_revision(600)]}))
            .on("core/backup/download/this", json!(XML))
            .on("tor/service/restart", json!({"response": "OK"})),
    );
    let human = yes();
    let err = svc.apply(KindId::of("firewall.alias"), &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains("contrôle prudent") && text.contains("root@192.0.2.10") && text.contains("opt4"), "{text}");
    assert!(text.contains("accept_drift=true"), "{text}");
    assert!(human.asked().is_empty() && !api.paths().iter().any(|p| p.contains("reconfigure")));
    // action qui recharge pf : même refus, issue par un apply contrôlé du pare-feu
    let err = svc.action("tor/service/restart", None, false, &human).await.unwrap_err();
    assert!(err.to_string().contains("contrôle prudent"), "{err}");
    assert!(err.to_string().contains("apply(kind=\"firewall.rule\", accept_drift=true)"), "{err}");
    assert!(!api.paths().iter().any(|p| p.contains("tor/service")));
    // accept_drift : la confirmation dit que le blocage serait chargé et couperait l'accès
    let opts = ApplyOptions { accept_drift: true, ..Default::default() };
    let out = svc.apply_with(KindId::of("firewall.alias"), opts, &human, &NoProgress).await.unwrap();
    assert_eq!(out.status, "applied");
    let asked = &human.asked()[0];
    assert!(asked.contains("acceptée(s) (accept_drift)") && asked.contains("COUPERA CET ACCÈS"), "{asked}");
    // rechargement réussi : la révision est connue chargée, l'action passe avec l'avertissement ordinaire
    let human = yes();
    svc.action("tor/service/restart", None, false, &human).await.unwrap();
    let asked = &human.asked()[0];
    assert!(asked.contains("dernier rechargement de pf fait par le MCP"), "{asked}");
}

/// Historique des révisions illisible : une modification GUI non appliquée ne peut être exclue, refus prudent.
#[tokio::test]
async fn unreadable_revisions_make_a_preexisting_block_a_prudent_refusal() {
    let (svc, _, _) = service(wireguard_blocked_api(None).on_error("core/backup/backups/this", "boom"));
    let err = svc.apply(KindId::of("firewall.alias"), &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert!(err.to_string().contains("historique des révisions illisible"), "{err}");
}

/// OPNsense « à état » : API sur lan (192.168.1.1:443), WebGUI volontairement bloquée sur opt4 (refus par défaut),
/// un pair WireGuard connecté par opt4, source du MCP inconnue (chemin non observé).
fn wireguard_model() -> (OpnsenseService, Arc<ModelApi>) {
    let rule = KindId::of("firewall.rule").spec();
    let api = ModelApi::new()
        .at("192.168.1.1", 443)
        .collection(rule)
        .collection(KindId::of("firewall.group.item").spec())
        .collection(KindId::of("firewall.d_nat").spec())
        .collection(KindId::of("firewall.one_to_one").spec())
        .row(
            rule,
            "allow-lan",
            json!({"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
                "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "sequence": "1000"}),
        )
        .row(
            rule,
            "auto-deny",
            json!({"is_automatic": true, "action": "block", "quick": "0", "interface": "", "direction": "in",
                "description": "Default deny / state violation rule"}),
        )
        .on(
            "interfaces/overview/interfaces_info",
            json!({"rows": [
                {"identifier": "lan", "device": "igb1", "addr4": "192.168.1.1/24"},
                {"identifier": "opt4", "device": "wg1", "addr4": "10.8.0.1/24"}
            ], "total": 2}),
        )
        .on(
            "diagnostics/firewall/query_states",
            json!({"rows": [{"iface": "wg1", "proto": "tcp", "direction": "in", "src_addr": "10.8.0.2",
                "dst_addr": "192.168.1.1", "dst_port": "443", "state": "ESTABLISHED:ESTABLISHED"}], "total": 1}),
        )
        .on("core/system/status", json!({"status": "ok"}))
        .on("firewall/filter/apply", json!({"status": "OK"}))
        .on("firewall/group/reconfigure", json!({"status": "ok"}));
    let api = Arc::new(api);
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    (svc, api)
}

fn lan_pass() -> Map<String, Value> {
    obj(json!({"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
        "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "description": "autorise lan"}))
}

/// M2 (tests/CI) : refus prudent au niveau du service quand la configuration a dérivé hors du MCP (accept_drift ne
/// lève pas le contrôle anti-lockout).
#[tokio::test]
async fn drift_makes_a_preexisting_block_a_prudent_refusal() {
    let (svc, api) = wireguard_model();
    let rule = KindId::of("firewall.rule").spec();
    let out = svc.create(KindId::of("firewall.rule"), lan_pass(), false, &yes()).await.unwrap();
    // M1 (opnsense) : l'écriture pare-feu en attente peut être chargée par OPNsense lui-même
    assert!(out.next_step.contains("à tout moment") && out.next_step.contains("rollback_pending"), "{}", out.next_step);
    api.external_set(rule, "allow-lan", "description", "modifiée dans la GUI", "root@192.0.2.10");
    let opts = ApplyOptions { accept_drift: true, ..Default::default() };
    let human = yes();
    let err = svc.apply_with(KindId::of("firewall.rule"), opts, &human, &NoProgress).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert!(err.to_string().contains("dérive") && err.to_string().contains("contrôle prudent"), "{err}");
    assert!(human.asked().is_empty() && !api.posts().iter().any(|p| p == "firewall/filter/apply"));
}

/// M2 (tests/CI) : écriture de groupe d'interfaces en attente (appartenance non simulée) : refus prudent qui cite
/// l'écriture et la marche à suivre (rollback_pending).
#[tokio::test]
async fn pending_group_write_makes_the_start_state_unknown() {
    let (svc, api) = wireguard_model();
    let group = obj(json!({"ifname": "ADMINS", "members": "lan", "descr": "groupe"}));
    svc.create(KindId::of("firewall.group.item"), group, false, &yes()).await.unwrap();
    let human = yes();
    let err = svc.apply(KindId::of("firewall.group.item"), &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains("firewall.group.item") && text.contains("rollback_pending=true"), "{text}");
    assert!(human.asked().is_empty() && !api.posts().iter().any(|p| p == "firewall/group/reconfigure"));
}

/// Un tiers enregistre `rows` comme règles de filtrage pendant que l'humain lit la question.
struct SavesRule {
    api: Arc<FakeApi>,
    rows: Value,
}

#[async_trait]
impl Confirmer for SavesRule {
    async fn confirm(&self, _message: &str) -> Confirmation {
        self.api.set("firewall/filter/search_rule", self.rows.clone());
        Confirmation::Approved
    }
}

/// Contrôle anti-lockout rejoué après l'accord (apply, action, service_control) : règle bloquante enregistrée dans la GUI
/// pendant la question → refus, rien n'est rechargé ; risque seulement possible mais absent de la question → refus aussi.
#[tokio::test]
async fn lockout_check_is_replayed_after_the_approval() {
    let with = |rule: Value| {
        let rows = json!([rule,
            {"uuid": "allow-lan", "enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
                "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "sequence": "1000"},
            {"uuid": "auto-deny", "is_automatic": true, "action": "block", "quick": "0", "interface": "",
                "direction": "in"}]);
        json!({"rows": rows, "total": 3})
    };
    for (destination, expected) in [("(self)", "couperait l'accès"), ("ADMIN_HOSTS", "absent de la question")] {
        let api = lockout_api(vec![], vec![])
            .on("tor/service/restart", json!({"response": "OK"}))
            .on("core/service/restart/wireguard", json!({"response": "OK"}));
        let (svc, api, backups) = service(api);
        let human = SavesRule { api: api.clone(), rows: with(block_admin("lan", destination)) };
        let harmless = with(block_admin("wan", "(self)"));
        for step in ["apply", "action", "service_control"] {
            api.set("firewall/filter/search_rule", harmless.clone());
            let err = match step {
                "apply" => svc.apply(KindId::of("firewall.alias"), &human).await.unwrap_err(),
                "action" => svc.action("tor/service/restart", None, false, &human).await.unwrap_err(),
                _ => svc.service_control("wireguard", None, ServiceAction::Restart, &human).await.unwrap_err(),
            };
            assert!(matches!(err, ServiceError::LockoutRefused(_)), "{step} : {err}");
            assert!(err.to_string().contains(expected) && err.to_string().contains(UUID), "{step} : {err}");
        }
        let reloads = ["alias/reconfigure", "tor/service", "core/service/restart"];
        assert!(!api.paths().iter().any(|p| reloads.iter().any(|r| p.contains(r))), "{:?}", api.paths());
        assert!(backups.stored.lock().unwrap().is_empty());
        // règle sans effet sur l'accès enregistrée pendant la question : l'accord tient
        api.set("firewall/filter/search_rule", harmless.clone());
        let human = SavesRule { api: api.clone(), rows: harmless };
        assert_eq!(svc.apply(KindId::of("firewall.alias"), &human).await.unwrap().status, "applied");
    }
}

/// Historique des révisions qui ne remonte pas jusqu'au point de comparaison : les écritures du MCP ont pu en chasser une
/// révision GUI non appliquée. Blocage pré-existant : refus prudent, que accept_drift lève en le disant.
#[tokio::test]
async fn a_truncated_revision_history_is_not_proof_of_no_foreign_change() {
    let (svc, api) = wireguard_model();
    let k = KindId::of("firewall.rule");
    api.external_revision("root@192.0.2.10", "/api/firewall/filter/set_rule made changes");
    for _ in 0..6 {
        svc.create(k, lan_pass(), false, &yes()).await.unwrap();
    }
    let human = yes();
    let err = svc.apply(k, &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains("trop court") && text.contains("accept_drift=true"), "{text}");
    assert!(human.asked().is_empty());
    let opts = ApplyOptions { accept_drift: true, ..Default::default() };
    svc.apply_with(k, opts, &human, &NoProgress).await.unwrap();
    let asked = &human.asked()[0];
    assert!(asked.contains("incomplet, accepté") && !asked.contains("Aucune révision d'un autre compte"), "{asked}");
}

/// Un update qui change `enabled`/`disabled` suit les règles de toggle, seul ou dans un lot ; un update ordinaire d'une
/// règle de filtrage reste sans question.
#[tokio::test]
async fn an_update_of_the_enabled_state_is_confirmed_like_a_toggle() {
    let (rule, host) = (KindId::of("firewall.rule"), KindId::of("unbound.host_override"));
    let model = || {
        let api = ModelApi::new()
            .collection(rule.spec())
            .collection(host.spec())
            .row(rule.spec(), "on", json!({"enabled": "1", "action": "pass", "description": "a"}))
            .row(rule.spec(), "off", json!({"enabled": "0", "action": "pass", "description": "b"}))
            .row(host.spec(), "on", json!({"enabled": "1", "hostname": "a"}))
            .row(host.spec(), "off", json!({"enabled": "0", "hostname": "b"}));
        let p = ServicePolicy { allow_writes: true, redact_pubkeys: false };
        OpnsenseService::new(Arc::new(api), Arc::new(MemoryBackupStore::default()), p)
    };
    // (type, objet, patch, question attendue)
    let cases = [
        (rule, "on", json!({"enabled": "0"}), true),
        (rule, "off", json!({"enabled": true}), true),
        (rule, "on", json!({"description": "x", "enabled": "1"}), false),
        (rule, "on", json!({"source_net": "any"}), false),
        (host, "on", json!({"enabled": "0", "hostname": "x"}), true),
        (host, "off", json!({"enabled": "1"}), false),
    ];
    for (kind, uuid, patch, expected) in cases {
        let human = yes();
        model().update(kind, uuid, obj(patch.clone()), false, &human).await.unwrap();
        assert_eq!(human.asked().len(), usize::from(expected), "{kind} {uuid} {patch}");
        if expected {
            assert!(human.asked()[0].contains("activé"), "{}", human.asked()[0]);
        }
        let human = yes();
        let op = json!({"op": "update", "kind": kind.id(), "uuid": uuid, "item": patch.clone()});
        model().batch(vec![serde_json::from_value(op).unwrap()], false, &human).await.unwrap();
        assert_eq!(human.asked().len(), usize::from(expected), "lot : {kind} {uuid} {patch}");
    }
}

/// M4 (architecture) : suppression de règle à l'issue incertaine : le refus prudent cite la suppression et dit
/// comment débloquer (vérifier, puis rollback_pending).
#[tokio::test]
async fn uncertain_rule_deletion_refusal_says_how_to_unblock() {
    let (svc, api) = wireguard_model();
    let rule = KindId::of("firewall.rule").spec();
    let created = svc.create(KindId::of("firewall.rule"), lan_pass(), false, &yes()).await.unwrap();
    let uuid = created.uuid.unwrap();
    api.fail(&format!("firewall/filter/del_rule/{uuid}"), crate::opnsense::fake::Fault::Interrupted);
    let _ = svc.delete(KindId::of("firewall.rule"), &uuid, &yes()).await;
    assert!(api.rows(rule).contains_key(&uuid), "suppression non faite, issue inconnue");
    let err = svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains(&format!("delete de firewall.filter.rule {uuid}")), "{text}");
    assert!(text.contains("get") && text.contains("rollback_pending=true"), "{text}");
}

/// M1 (tests/CI) : API en IPv6 ; le filtre d'états envoyé est l'adresse seule (states.py lit « [v6]:port » comme un
/// filtre texte qui ne retient rien) et le faux applique ce filtrage : la connexion du MCP, arrivée par opt4, est
/// retrouvée et une règle qui bloque opt4 fait refuser l'apply.
#[tokio::test]
async fn ipv6_api_states_are_found_with_the_real_filter() {
    let filter = vec![
        json!({"uuid": UUID, "enabled": "1", "action": "block", "quick": "1", "interface": "opt4", "direction": "in",
            "ipprotocol": "inet6", "protocol": "TCP", "source_net": "any", "destination_net": "(self)",
            "destination_port": "8443", "sequence": "5", "description": "bloque opt4"}),
        json!({"uuid": "allow-lan", "enabled": "1", "action": "pass", "quick": "1", "interface": "lan",
            "direction": "in", "ipprotocol": "inet6", "source_net": "any", "destination_net": "any", "sequence": "1000"}),
        json!({"uuid": "auto-deny", "is_automatic": true, "action": "block", "quick": "0", "interface": "",
            "direction": "in", "description": "Default deny / state violation rule"}),
    ];
    let (svc, api, _) = service(
        FakeApi::new()
            .at("2001:db8::1", 8443)
            .from_source("fd00::2")
            .on(
                "interfaces/overview/interfaces_info",
                json!({"rows": [
                    {"identifier": "lan", "device": "igb1", "addr6": "2001:db8::1/64"},
                    {"identifier": "opt4", "device": "wg1", "addr6": "fd00::1/64"}
                ], "total": 2}),
            )
            .on("firewall/group/search_item", json!({"rows": [], "total": 0}))
            .on("firewall/filter/search_rule", json!({"rows": filter, "total": filter.len()}))
            .on("firewall/d_nat/search_rule", json!({"rows": [], "total": 0}))
            .on("firewall/one_to_one/search_rule", json!({"rows": [], "total": 0}))
            .on(
                "diagnostics/firewall/query_states",
                json!({"rows": [
                    {"iface": "wg1", "proto": "tcp", "direction": "in", "src_addr": "fd00::2", "src_port": "50000",
                        "dst_addr": "2001:db8::1", "dst_port": "8443", "state": "ESTABLISHED:ESTABLISHED"},
                    {"iface": "igb1", "proto": "udp", "direction": "in", "src_addr": "2001:db8::5", "src_port": "5353",
                        "dst_addr": "2001:db8::1", "dst_port": "53", "state": "MULTIPLE:MULTIPLE"}
                ], "total": 2}),
            )
            .on("core/backup/backups/this", json!({"items": []}))
            .on("firewall/alias/reconfigure", json!({"status": "ok"})),
    );
    let err = svc.apply(KindId::of("firewall.alias"), &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert!(err.to_string().contains(UUID), "{err}");
    let phrase = api
        .calls()
        .into_iter()
        .find(|c| c.path == "diagnostics/firewall/query_states")
        .and_then(|c| c.body)
        .and_then(|b| b.get("searchPhrase").cloned());
    assert_eq!(phrase, Some(json!("2001:db8::1")));
}

/// H1/H2 (opnsense) et H1 (sécurité) : service_control de WireGuard/Tayga recharge pf : refusé tant qu'une écriture
/// pare-feu est en attente ; start confirmé comme une action critique ; sonde de l'API après l'appel.
#[tokio::test]
async fn filter_reloading_service_control_is_guarded() {
    let (svc2, api2) = {
        let rule = KindId::of("firewall.rule").spec();
        let api = Arc::new(
            ModelApi::new()
                .at("192.168.1.1", 443)
                .collection(rule)
                .collection(KindId::of("firewall.group.item").spec())
                .collection(KindId::of("firewall.d_nat").spec())
                .collection(KindId::of("firewall.one_to_one").spec())
                .on(
                    "interfaces/overview/interfaces_info",
                    json!({"rows": [{"identifier": "lan", "addr4": "192.168.1.1/24"}], "total": 1}),
                )
                .on("diagnostics/firewall/query_states", json!({"rows": [], "total": 0}))
                .on("core/service/restart/wireguard/w1", json!({"result": "ok"}))
                .on("core/service/start/tayga", json!({"result": "ok"}))
                .on("core/system/status", json!({"status": "ok"}))
                .on("firewall/filter/apply", json!({"status": "OK"})),
        );
        let svc = OpnsenseService::new(
            api.clone(),
            Arc::new(MemoryBackupStore::default()),
            ServicePolicy { allow_writes: true, redact_pubkeys: false },
        );
        (svc, api)
    };
    svc2.create(KindId::of("firewall.rule"), lan_pass(), false, &yes()).await.unwrap();
    let human = yes();
    let err = svc2.service_control("wireguard", Some("w1"), ServiceAction::Restart, &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::LockoutRefused(_)), "{err}");
    assert!(err.to_string().contains("firewall/filter/apply"), "{err}");
    assert!(human.asked().is_empty() && !api2.posts().iter().any(|p| p.starts_with("core/service")));
    svc2.apply(KindId::of("firewall.rule"), &yes()).await.unwrap();
    // start de Tayga : confirmé (critique) ; refusé par l'humain, rien n'est envoyé
    let no = Scripted::new(Confirmation::Declined);
    assert!(svc2.service_control("tayga", None, ServiceAction::Start, &no).await.is_err());
    assert!(no.asked()[0].starts_with("ACTION CRITIQUE") && no.asked()[0].contains("filtre pf"), "{:?}", no.asked());
    assert!(!api2.posts().iter().any(|p| p == "core/service/start/tayga"));
    svc2.service_control("tayga", None, ServiceAction::Start, &yes()).await.unwrap();
    let calls = api2.calls();
    let at = calls.iter().rposition(|c| c.path == "core/service/start/tayga").unwrap();
    assert!(calls[at + 1..].iter().any(|c| c.path == "core/system/status"), "sonde après le service");
}

/// API injoignable après un service qui recharge pf : erreur qui cite la sauvegarde à restaurer.
#[tokio::test]
async fn filter_reloading_service_control_reports_an_unreachable_api() {
    let api = Arc::new(
        lockout_api(vec![], vec![])
            .with_defaults()
            .on("core/backup/download/this", json!(XML))
            .on("core/service/restart/wireguard/w1", json!({"result": "ok"}))
            .on_fault("core/system/status", crate::opnsense::fake::Fault::Connect),
    );
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let err = svc.service_control("wireguard/w1", None, ServiceAction::Restart, &yes()).await.unwrap_err();
    assert!(err.to_string().contains("API injoignable") && err.to_string().contains("sauvegarde"), "{err}");
}

/// M1 (opnsense) : signature ACME exécutée par un démon : la confirmation et le compte rendu disent que le rechargement
/// de pf viendra plus tard, hors de la sonde.
#[tokio::test]
async fn acme_signature_says_the_filter_reload_is_deferred() {
    let api = Arc::new(
        lockout_api(vec![], vec![])
            .with_defaults()
            .on("core/backup/download/this", json!(XML))
            .on("acmeclient/service/signallcerts", json!({"response": "OK"})),
    );
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let human = yes();
    let out = svc.action("acmeclient/service/signallcerts", None, false, &human).await.unwrap();
    assert!(human.asked()[0].contains("arrière-plan"), "{}", human.asked()[0]);
    assert!(out.next_step.contains("plus tard") && !out.next_step.contains("filtre pf rechargé"), "{}", out.next_step);
}

/// B2 : action qui recharge pf dont la réponse est perdue, puis API injoignable : code propre, `indeterminate` gardé.
#[tokio::test]
async fn failed_filter_reloading_action_with_unreachable_api_stays_indeterminate() {
    let api = Arc::new(
        lockout_api(vec![], vec![])
            .with_defaults()
            .on("core/backup/download/this", json!(XML))
            .on_fault("tor/service/start", crate::opnsense::fake::Fault::Interrupted)
            .on_fault("core/system/status", crate::opnsense::fake::Fault::Connect),
    );
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let err = svc.action("tor/service/start", None, false, &yes()).await.unwrap_err();
    let v = err.to_json();
    assert_eq!((v["code"].clone(), v["indeterminate"].clone()), (json!("api_unreachable"), json!(true)), "{v}");
    assert!(v["restore"].as_str().unwrap_or_default().contains("sauvegarde"), "{v}");
}

/// M1 : configuration générée renvoyée par une action (running-config FRR) : secrets masqués, humain prévenu.
#[tokio::test]
async fn generated_config_returned_by_an_action_is_redacted() {
    let model = Arc::new(ModelApi::new().on(
        "quagga/diagnostics/generalrunningconfig",
        json!({"response": "router bgp 65000\n neighbor 192.0.2.2 password S3cr3tBgp\n neighbor 192.0.2.2 remote-as 65001\n"}),
    ));
    let svc = OpnsenseService::new(
        model,
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let human = yes();
    let out = svc.action("quagga/diagnostics/generalrunningconfig", None, false, &human).await.unwrap();
    let text = out.response.to_string();
    assert!(
        !text.contains("S3cr3tBgp") && text.contains("password <set>") && text.contains("remote-as 65001"),
        "{text}"
    );
    assert!(human.asked()[0].contains("mots de passe et clés y sont masqués"), "{:?}", human.asked());
}

/// `ipsec/connections/swanctl` renvoie swanctl.conf : PSK (`secret = 0s<base64>`) masquées, humain prévenu.
#[tokio::test]
async fn swanctl_conf_returned_by_an_action_is_redacted() {
    let model = Arc::new(ModelApi::new().on(
        "ipsec/connections/swanctl",
        json!({"status": "success", "content": "secrets {\n    ike-1 {\n        id-0 = vpn.example\n        secret = 0sczNjcjN0\n    }\n}\n"}),
    ));
    let svc = OpnsenseService::new(
        model,
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let human = yes();
    let out = svc.action("ipsec/connections/swanctl", None, false, &human).await.unwrap();
    let text = out.response.to_string();
    assert!(
        !text.contains("0sczNjcjN0") && text.contains("secret <set>") && text.contains("id-0 = vpn.example"),
        "{text}"
    );
    assert!(human.asked()[0].contains("mots de passe et clés y sont masqués"), "{:?}", human.asked());
}

/// `firewall/alias/reconfigure` = `filter reload skip_alias` + rechargement des tables (source OPNsense 26.7.11) : un
/// apply des alias charge aussi les règles et NAT en attente ; le compte rendu le dit (loaded_targets), ferme leur
/// changeset, et le détail précise que le filtre entier a été rechargé (pas d'apply(firewall.rule) à faire ensuite).
#[tokio::test]
async fn alias_apply_loads_and_reports_pending_rules_and_nat() {
    let rule = KindId::of("firewall.rule").spec();
    let model = ModelApi::new()
        .at("192.168.1.1", 443)
        .collection(rule)
        .collection(KindId::of("firewall.alias").spec())
        .collection(KindId::of("firewall.group.item").spec())
        .collection(KindId::of("firewall.d_nat").spec())
        .collection(KindId::of("firewall.one_to_one").spec())
        .on(
            "interfaces/overview/interfaces_info",
            json!({"rows": [{"identifier": "lan", "addr4": "192.168.1.1/24"}], "total": 1}),
        )
        .on("firewall/alias/reconfigure", json!({"status": "ok"}))
        .on("core/system/status", json!({"status": "ok"}));
    let model = Arc::new(model);
    let svc = OpnsenseService::new(
        model.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let pass = json!({"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
        "ipprotocol": "inet", "source_net": "any", "destination_net": "any", "description": "autorise lan"});
    svc.create(KindId::of("firewall.rule"), obj(pass), false, &yes()).await.unwrap();
    let alias = json!({"enabled": "1", "name": "WEB", "type": "port", "content": "8080", "description": "ports web"});
    svc.create(KindId::of("firewall.alias"), obj(alias), false, &yes()).await.unwrap();
    let human = yes();
    let out = svc.apply(KindId::of("firewall.alias"), &human).await.unwrap();
    assert_eq!(out.status, "applied");
    let asked = &human.asked()[0];
    assert!(asked.contains("[firewall/filter/apply] créer firewall.filter.rule"), "{asked}");
    assert_eq!(out.report.loaded_targets.len(), 1, "{:?}", out.report);
    assert_eq!(out.report.loaded_targets[0].target, "firewall/filter/apply");
    assert!(out.report.pending_targets.is_empty(), "{:?}", out.report.pending_targets);
    let err = svc.rollback_pending(KindId::of("firewall.rule"), &yes()).await.unwrap_err();
    assert!(err.to_string().contains("aucune écriture non appliquée"), "{err}");
    assert!(model.posts().iter().all(|p| p != "firewall/filter/apply"), "un seul rechargement");
    assert!(
        out.detail.contains("filtre pf entier rechargé") && out.detail.contains("aucun apply(firewall.rule)"),
        "{}",
        out.detail
    );
}
