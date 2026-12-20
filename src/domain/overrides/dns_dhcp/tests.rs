//! Domaine DNS et DHCP : registre vérifié contre le source 26.7.11 et cycle complet de chaque kind sur un faux
//! OPNsense (search, get, create en dry_run avec diff, update, delete confirmé, apply), plus les pièges du domaine.
//!
//! Ces tests passent par `app::OpnsenseService` (comme `app::tests`) : ils vérifient que les surcharges du domaine
//! produisent les bons appels HTTP, pas seulement les bonnes données.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use pretty_assertions::assert_eq;
use serde_json::{Map, Value, json};

use crate::{
    app::{Confirmation, Confirmer, OpnsenseService, SearchOptions, ServiceError, ServicePolicy},
    backup::memory::MemoryBackupStore,
    domain::{
        actions::{ActionRisk, classify},
        kinds::{Apply, CrudVerb, KindId, Risk, ToggleMode},
    },
    opnsense::{ApiPath, fake::FakeApi},
};

const UUID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const XML: &str = "<?xml version=\"1.0\"?><opnsense></opnsense>";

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
    let api = Arc::new(api.with_defaults().on("core/backup/download/this", json!(XML)));
    let backups = Arc::new(MemoryBackupStore::default());
    let policy = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    (OpnsenseService::new(api.clone(), backups.clone(), policy), api, backups)
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

fn sel(selected: &str, other: &str) -> Value {
    json!({selected: {"value": selected, "selected": 1}, other: {"value": other, "selected": 0}})
}

/// Un kind du domaine tel qu'il est dans le source (contrôleur, enveloppe, apply) et des données de test.
struct Case {
    kind: &'static str,
    /// `module/controller` des actions CRUD.
    base: &'static str,
    /// Suffixe des actions (`search_<noun>`, `get_<noun>`…).
    noun: &'static str,
    body_key: &'static str,
    apply: &'static str,
    toggle: bool,
    critical_writes: bool,
    current: Value,
    create: Value,
    patch: Value,
}

fn cases() -> Vec<Case> {
    let unbound = |kind, noun, body_key, critical_writes, current, create, patch| Case {
        kind,
        base: "unbound/settings",
        noun,
        body_key,
        apply: "unbound/service/reconfigure",
        toggle: true,
        critical_writes,
        current,
        create,
        patch,
    };
    let dnsmasq = |kind, noun, body_key, critical_writes, current, create, patch| Case {
        kind,
        base: "dnsmasq/settings",
        noun,
        body_key,
        apply: "dnsmasq/service/reconfigure",
        toggle: false,
        critical_writes,
        current,
        create,
        patch,
    };
    let kea = |kind, base, noun, body_key, critical_writes, current, create, patch| Case {
        kind,
        base,
        noun,
        body_key,
        apply: "kea/service/reconfigure",
        toggle: false,
        critical_writes,
        current,
        create,
        patch,
    };
    vec![
        unbound(
            "unbound.settings.host_override",
            "host_override",
            "host",
            false,
            json!({"enabled": "1", "hostname": "nas", "domain": "lan", "rr": sel("A", "MX"), "server": "10.0.0.5", "description": ""}),
            json!({"hostname": "nas", "domain": "lan", "rr": "A", "server": "10.0.0.5"}),
            json!({"server": "10.0.0.6"}),
        ),
        unbound(
            "unbound.settings.host_alias",
            "host_alias",
            "alias",
            false,
            json!({"enabled": "1", "host": sel("h1", "h2"), "hostname": "files", "domain": "lan", "description": ""}),
            json!({"host": "h1", "hostname": "files", "domain": "lan"}),
            json!({"hostname": "share"}),
        ),
        unbound(
            "unbound.settings.forward",
            "forward",
            "dot",
            true,
            json!({"enabled": "1", "type": sel("forward", "dot"), "domain": "corp", "server": "10.9.0.53", "port": ""}),
            json!({"domain": "corp", "server": "10.9.0.53"}),
            json!({"server": "10.9.0.54"}),
        ),
        unbound(
            "unbound.settings.dot",
            "dot",
            "dot",
            true,
            json!({"enabled": "1", "type": sel("dot", "forward"), "domain": "", "server": "9.9.9.9", "verify": "dns.quad9.net", "port": "853"}),
            json!({"server": "9.9.9.9", "verify": "dns.quad9.net", "port": "853"}),
            json!({"server": "149.112.112.112"}),
        ),
        unbound(
            "unbound.settings.acl",
            "acl",
            "acl",
            true,
            json!({"enabled": "1", "name": "lan", "action": sel("allow", "deny"), "networks": "10.0.0.0/24", "description": ""}),
            json!({"name": "iot", "action": "allow", "networks": ["10.0.3.0/24", "10.0.4.0/24"]}),
            json!({"networks": ["10.0.0.0/24", "10.0.1.0/24"]}),
        ),
        Case {
            apply: "unbound/service/dnsbl",
            ..unbound(
                "unbound.settings.dnsbl",
                "dnsbl",
                "blocklist",
                false,
                json!({"enabled": "1", "type": sel("atf", "ag"), "blocklists": "ads.example", "allowlists": "", "source_nets": "", "description": "défaut"}),
                json!({"description": "enfants", "type": ["atf"], "source_nets": ["10.0.5.0/24", "10.0.6.0/24"]}),
                json!({"blocklists": ["ads.example", "tracker.example"]}),
            )
        },
        dnsmasq(
            "dnsmasq.settings.host",
            "host",
            "host",
            false,
            json!({"host": "tv", "domain": "lan", "ip": "10.0.0.20", "hwaddr": "aa:bb:cc:dd:ee:ff", "descr": ""}),
            json!({"host": "tv", "domain": "lan", "ip": "10.0.0.20", "hwaddr": "aa:bb:cc:dd:ee:ff"}),
            json!({"descr": "téléviseur"}),
        ),
        dnsmasq(
            "dnsmasq.settings.domain",
            "domain",
            "domainoverride",
            false,
            json!({"sequence": "1", "domain": "corp", "ip": "10.9.0.53", "descr": ""}),
            json!({"domain": "corp", "ip": "10.9.0.53"}),
            json!({"ip": "10.9.0.54"}),
        ),
        dnsmasq(
            "dnsmasq.settings.range",
            "range",
            "range",
            true,
            json!({"interface": sel("lan", "opt1"), "start_addr": "10.0.0.100", "end_addr": "10.0.0.199", "domain_type": sel("range", "interface")}),
            json!({"interface": "opt1", "start_addr": "10.0.1.100", "end_addr": "10.0.1.199"}),
            json!({"end_addr": "10.0.0.149"}),
        ),
        dnsmasq(
            "dnsmasq.settings.option",
            "option",
            "option",
            false,
            json!({"type": sel("set", "match"), "option": sel("6", "3"), "value": "10.0.0.1", "description": ""}),
            json!({"type": "set", "option": "6", "value": "10.0.0.1"}),
            json!({"value": "10.0.0.2"}),
        ),
        dnsmasq(
            "dnsmasq.settings.tag",
            "tag",
            "tag",
            false,
            json!({"tag": "imprimantes"}),
            json!({"tag": "pxe"}),
            json!({"tag": "imprimantes-bureau"}),
        ),
        dnsmasq(
            "dnsmasq.settings.boot",
            "boot",
            "boot",
            false,
            json!({"interface": sel("lan", "opt1"), "filename": "pxelinux.0", "servername": "", "address": "10.0.0.9"}),
            json!({"filename": "ipxe.efi", "address": "10.0.0.9"}),
            json!({"filename": "ipxe.efi"}),
        ),
        kea(
            "kea.dhcpv4.subnet",
            "kea/dhcpv4",
            "subnet",
            "subnet4",
            true,
            json!({"subnet": "10.0.0.0/24", "pools": "10.0.0.100-10.0.0.199", "option_data_autocollect": "0",
                   "option_data": {"routers": "10.0.0.1", "domain_name_servers": "10.0.0.1"}, "description": "LAN"}),
            json!({"subnet": "10.0.7.0/24", "pools": ["10.0.7.100-10.0.7.199"], "option_data.routers": "10.0.7.1"}),
            json!({"option_data": {"domain_name_servers": ["10.0.0.1", "9.9.9.9"]}}),
        ),
        kea(
            "kea.dhcpv4.reservation",
            "kea/dhcpv4",
            "reservation",
            "reservation",
            false,
            json!({"subnet": sel("s1", "s2"), "ip_address": "10.0.0.20", "hw_address": "aa:bb:cc:dd:ee:ff", "hostname": "tv", "description": ""}),
            json!({"subnet": "s1", "ip_address": "10.0.0.21", "hw_address": "aa:bb:cc:dd:ee:00", "hostname": "radio"}),
            json!({"description": "TV salon"}),
        ),
        kea(
            "kea.dhcpv4.option",
            "kea/dhcpv4",
            "option",
            "option",
            false,
            json!({"code": sel("66", "67"), "encoding": sel("string", "hex"), "data": "10.0.0.9", "description": "tftp"}),
            json!({"code": "67", "encoding": "string", "data": "pxelinux.0", "description": "boot"}),
            json!({"data": "10.0.0.10"}),
        ),
        kea(
            "kea.dhcpv4.peer",
            "kea/dhcpv4",
            "peer",
            "peer",
            true,
            json!({"name": "fw1", "role": sel("primary", "standby"), "url": "http://10.0.0.2:8001/"}),
            json!({"name": "fw2", "role": "standby", "url": "http://10.0.0.3:8001/"}),
            json!({"url": "http://10.0.0.2:8002/"}),
        ),
        kea(
            "kea.dhcpv6.subnet",
            "kea/dhcpv6",
            "subnet",
            "subnet6",
            true,
            json!({"subnet": "fd00::/64", "interface": sel("lan", "opt1"), "pools": "fd00::100-fd00::1ff", "dynamic_prefix": "0",
                   "option_data": {"dns_servers": "fd00::1"}, "description": ""}),
            json!({"subnet": "fd01::/64", "interface": "opt1", "pools": ["fd01::100-fd01::1ff", "fd01::1000-fd01::10ff"]}),
            json!({"option_data.dns_servers": ["fd00::1", "fd00::2"]}),
        ),
        kea(
            "kea.dhcpv6.reservation",
            "kea/dhcpv6",
            "reservation",
            "reservation",
            false,
            json!({"subnet": sel("s6", "s7"), "ip_address": "fd00::20", "duid": "00:01:00:01:aa:bb", "hostname": "nas", "description": ""}),
            json!({"subnet": "s6", "ip_address": "fd00::21", "duid": "00:01:00:01:aa:cc"}),
            json!({"hostname": "nas2"}),
        ),
        kea(
            "kea.dhcpv6.option",
            "kea/dhcpv6",
            "option",
            "option",
            false,
            json!({"code": sel("23", "24"), "encoding": sel("ipv6-address", "hex"), "data": "fd00::1", "description": "dns"}),
            json!({"code": "24", "encoding": "fqdn", "data": "lan", "description": "search"}),
            json!({"data": "fd00::2"}),
        ),
        kea(
            "kea.dhcpv6.pd_pool",
            "kea/dhcpv6",
            "pd_pool",
            "pd_pool",
            true,
            json!({"subnet": sel("s6", "s7"), "prefix": "fd10::", "prefix_len": "48", "delegated_len": "56", "description": ""}),
            json!({"subnet": "s6", "prefix": "fd20::", "prefix_len": "48", "delegated_len": "56"}),
            json!({"delegated_len": "60"}),
        ),
        kea(
            "kea.dhcpv6.peer",
            "kea/dhcpv6",
            "peer",
            "peer",
            true,
            json!({"name": "fw1", "role": sel("primary", "standby"), "url": "http://[fd00::2]:8001/"}),
            json!({"name": "fw2", "role": "standby", "url": "http://[fd00::3]:8001/"}),
            json!({"url": "http://[fd00::2]:8002/"}),
        ),
    ]
}

/// Le registre correspond au source : chemins CRUD, enveloppe, toggle, apply et confirmations.
fn check_spec(c: &Case) {
    let s = KindId::of(c.kind).spec();
    let crud = s.crud.as_ref().unwrap_or_else(|| panic!("{} en lecture seule", c.kind));
    let path = |verb: &str| format!("{}/{verb}_{}", c.base, c.noun);
    assert_eq!(crud.body_key, c.body_key, "{}", c.kind);
    assert_eq!(s.search_path().map(|p| p.to_string()), Some(path("search")), "{}", c.kind);
    for (verb, name) in [(CrudVerb::Get, "get"), (CrudVerb::Add, "add"), (CrudVerb::Set, "set"), (CrudVerb::Del, "del")]
    {
        assert_eq!(s.crud_path(verb).map(|p| p.to_string()), Some(path(name)), "{} {name}", c.kind);
    }
    match &crud.toggle {
        Some(t) => {
            assert!(c.toggle, "{} : toggle inattendu", c.kind);
            assert_eq!((t.command.as_str(), t.mode), (format!("toggle_{}", c.noun).as_str(), ToggleMode::Target));
        }
        None => assert!(!c.toggle, "{} : toggle manquant", c.kind),
    }
    assert_eq!(s.apply_label(), c.apply, "{}", c.kind);
    assert!(s.apply_needs_confirmation, "{} : tout apply est confirmé", c.kind);
    // dnsmasq : son reconfigure recharge aussi pf (invokeFirewallReload) → critique ; Kea et Unbound : non.
    let expected = if s.reloads_filter() { Risk::Critical } else { Risk::Normal };
    assert_eq!(s.apply_risk, expected, "{} : risque d'apply", c.kind);
    assert_eq!(s.critical_writes, c.critical_writes, "{}", c.kind);
    assert!(!s.notes.is_empty(), "{} : notes pour l'agent", c.kind);
}

/// Cycle complet sur le faux OPNsense.
async fn cycle(c: &Case) {
    check_spec(c);
    let kind = KindId::of(c.kind);
    let path = |verb: &str| format!("{}/{verb}_{}", c.base, c.noun);
    let row = json!({"uuid": UUID, "description": "ligne"});
    let api = FakeApi::new()
        // cascade d'unbound.host_override : aucun alias (remplacé par la recherche du kind host_alias lui-même)
        .on("unbound/settings/search_host_alias", json!({"rows": [], "total": 0}))
        .on(&path("search"), json!({"rows": [row], "total": 1, "rowCount": 1, "current": 1}))
        .on(&format!("{}/{UUID}", path("get")), json!({c.body_key: c.current}))
        .on(&path("add"), json!({"result": "saved", "uuid": "new"}))
        .on(&format!("{}/{UUID}", path("set")), json!({"result": "saved"}))
        .on(&format!("{}/{UUID}", path("del")), json!({"result": "deleted"}))
        .on(c.apply, json!({"status": "ok"}));
    let (svc, api, backups) = service(api);

    // search : POST de lecture (post_read) paginé par 50
    let page = svc.search(kind, &SearchOptions::default()).await.unwrap();
    assert_eq!((page.total, page.rows.len()), (1, 1), "{}", c.kind);
    let call = &api.calls()[0];
    assert_eq!((call.method, call.path.as_str()), (crate::opnsense::fake::POST_READ, path("search").as_str()));
    assert_eq!(call.body.as_ref().unwrap()["rowCount"], 50);

    // get : selects aplatis
    let item = svc.get(kind, UUID, false).await.unwrap();
    assert!(!item.to_string().contains("\"selected\""), "{} : {item}", c.kind);

    // create en dry_run : diff, aucune écriture, aucune confirmation
    let none = yes();
    let out = svc.create(kind, obj(c.create.clone()), true, &none).await.unwrap();
    assert!(out.dry_run && !out.changes.is_empty(), "{}", c.kind);
    assert!(none.asked().is_empty());
    assert!(api.paths().iter().all(|p| !p.contains("/add_")), "{} : dry_run n'écrit pas", c.kind);

    // create réel : corps enveloppé, confirmation selon critical_writes
    let conf = yes();
    let out = svc.create(kind, obj(c.create.clone()), false, &conf).await.unwrap();
    assert_eq!(out.uuid.as_deref(), Some("new"));
    let add = api.calls().into_iter().find(|k| k.path == path("add")).unwrap();
    assert!(add.body.as_ref().unwrap().get(c.body_key).is_some_and(Value::is_object), "{}", c.kind);
    // dnsmasq (son apply recharge pf) : toute création est confirmée
    assert_eq!(
        conf.asked().len(),
        usize::from(c.critical_writes || kind.spec().reloads_filter()),
        "{} : confirmation de create",
        c.kind
    );

    // update : diff puis POST set enveloppé
    let conf = yes();
    let out = svc.update(kind, UUID, obj(c.patch.clone()), false, &conf).await.unwrap();
    assert!(!out.changes.is_empty(), "{} : le patch doit changer quelque chose", c.kind);
    assert!(out.next_step.contains("apply"));
    let set = api.calls().into_iter().rev().find(|k| k.path.starts_with(&path("set"))).unwrap();
    assert_eq!(set.method, "POST");
    assert!(set.body.as_ref().unwrap().get(c.body_key).is_some(), "{}", c.kind);
    assert_eq!(conf.asked().len(), usize::from(c.critical_writes), "{} : confirmation d'update", c.kind);

    // delete : toujours confirmé, puis POST del
    let conf = yes();
    svc.delete(kind, UUID, &conf).await.unwrap();
    assert_eq!(conf.asked().len(), 1, "{}", c.kind);
    assert!(conf.asked()[0].contains(c.kind));
    assert_eq!(api.paths().last().unwrap(), &format!("POST {}/{UUID}", path("del")));
    // la collection relue avant l'apply reflète nos écritures (sinon refus pour dérive)
    api.set(&path("search"), json!({"rows": [{"uuid": "new", "description": "créé"}], "total": 1}));

    // apply : confirmé, sauvegarde, POST sur l'endpoint du service
    let conf = yes();
    let applied = svc.apply(kind, &conf).await.unwrap();
    assert_eq!(applied.status, "applied");
    assert_eq!(conf.asked().len(), 1, "{}", c.kind);
    assert!(conf.asked()[0].contains(c.apply), "{}", conf.asked()[0]);
    assert!(api.paths().contains(&format!("POST {}", c.apply)), "{}", c.kind);
    // create + update + delete + apply : une sauvegarde chacun
    assert_eq!(backups.stored.lock().unwrap().len(), 4, "{}", c.kind);
}

#[tokio::test]
async fn every_dns_dhcp_kind_runs_a_full_cycle() {
    let cases = cases();
    for c in &cases {
        cycle(c).await;
    }
    // tous les kinds modifiables des trois modules sont couverts
    let covered: Vec<&str> = cases.iter().map(|c| c.kind).collect();
    for k in KindId::all() {
        let s = k.spec();
        if ["unbound", "dnsmasq", "kea"].contains(&s.module.as_str()) && !s.is_read_only() {
            assert!(covered.contains(&s.id.as_str()), "kind sans test de cycle : {}", s.id);
        }
    }
}

#[tokio::test]
async fn leases_are_read_only_and_searched_by_pages_of_50() {
    for (kind, search) in [
        ("kea.lease", "kea/leases4/search"),
        ("kea.lease6", "kea/leases6/search"),
        ("dnsmasq.lease", "dnsmasq/leases/search"),
    ] {
        let api = FakeApi::new().on(
            search,
            json!({"rows": [{"address": "10.0.0.20", "hwaddr": "aa:bb:cc:dd:ee:ff", "hostname": "tv"}], "total": 1}),
        );
        let (svc, api, _) = service(api);
        let k = KindId::of(kind);
        assert!(k.spec().is_read_only() && k.spec().apply == Apply::None, "{kind}");
        let page = svc.search(k, &SearchOptions::default()).await.unwrap();
        assert_eq!(page.rows[0]["hostname"], "tv");
        assert_eq!(api.calls()[0].body.as_ref().unwrap()["rowCount"], 50);
        let err = svc.update(k, UUID, obj(json!({"hostname": "x"})), false, &yes()).await.unwrap_err();
        assert!(matches!(err, ServiceError::ReadOnlyKind(_)), "{kind}: {err}");
        assert!(svc.apply(k, &yes()).await.is_err(), "{kind} : rien à appliquer");
    }
}

#[tokio::test]
async fn kea_subnet_pools_are_newline_separated_and_option_data_is_nested() {
    let get = json!({"subnet4": {"subnet": "10.0.0.0/24", "pools": "10.0.0.100-10.0.0.199", "ddns_domain_key_secret": "S3CR3T",
                                 "option_data": {"routers": "10.0.0.1", "domain_name_servers": "10.0.0.1"}}});
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_subnet/{UUID}"), get)
        .on(&format!("kea/dhcpv4/set_subnet/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api);
    let kind = KindId::of("kea.subnet");
    assert_eq!(kind.spec().separator("pools"), "\n");
    assert_eq!(kind.spec().separator("option_data.routers"), ",");
    // secret du modèle (Base64Field) masqué à la lecture
    let item = svc.get(kind, UUID, false).await.unwrap();
    assert_eq!(item["ddns_domain_key_secret"], "<set>");
    assert_eq!(item["option_data"]["routers"], "10.0.0.1");
    let patch = obj(json!({
        "pools": ["10.0.0.100-10.0.0.149", "10.0.0.200-10.0.0.249"],
        "option_data.routers": "10.0.0.254",
        "option_data": {"domain_name_servers": ["10.0.0.1", "9.9.9.9"]},
        "ddns_domain_key_secret": "<set>",
    }));
    let conf = yes();
    let out = svc.update(kind, UUID, patch, false, &conf).await.unwrap();
    let fields: Vec<&str> = out.changes.iter().map(|c| c.field.as_str()).collect();
    assert_eq!(fields, vec!["option_data.domain_name_servers", "option_data.routers", "pools"]);
    assert_eq!(out.ignored_fields, vec!["ddns_domain_key_secret".to_string()], "secret masqué recopié : ignoré");
    let body = api.calls().last().unwrap().body.clone().unwrap();
    assert_eq!(
        body,
        json!({"subnet4": {
            "pools": "10.0.0.100-10.0.0.149\n10.0.0.200-10.0.0.249",
            "option_data": {"routers": "10.0.0.254", "domain_name_servers": "10.0.0.1,9.9.9.9"},
        }})
    );
    // sous-réseau = critical_writes : la question cite les champs pointés
    assert!(conf.asked()[0].contains("option_data.routers"), "{}", conf.asked()[0]);
}

#[tokio::test]
async fn kea_secret_change_is_masked_in_diff() {
    let api = FakeApi::new().on(
        &format!("kea/dhcpv6/get_subnet/{UUID}"),
        json!({"subnet6": {"subnet": "fd00::/64", "ddns_domain_key_secret": "OLD"}}),
    );
    let (svc, _, _) = service(api);
    let patch = obj(json!({"ddns_domain_key_secret": "TmV3U2VjcmV0"}));
    let out = svc.update(KindId::of("kea.subnet6"), UUID, patch, true, &yes()).await.unwrap();
    let shown = serde_json::to_string(&out).unwrap();
    assert!(!shown.contains("OLD") && !shown.contains("TmV3U2VjcmV0"), "{shown}");
}

#[tokio::test]
async fn host_override_delete_announces_cascaded_aliases() {
    let alias = |uuid: &str, host: &str| json!({"uuid": uuid, "host": host, "hostname": "x", "domain": "lan"});
    let api = FakeApi::new()
        .on(
            &format!("unbound/settings/get_host_override/{UUID}"),
            json!({"host": {"hostname": "nas", "domain": "lan", "server": "10.0.0.5"}}),
        )
        .on(
            "unbound/settings/search_host_alias",
            json!({"rows": [alias("a1", UUID), alias("a2", UUID), alias("a3", "other")], "total": 3}),
        )
        .on("unbound/settings/get_host_alias/a1", json!({"alias": alias("a1", UUID)}))
        .on("unbound/settings/get_host_alias/a2", json!({"alias": alias("a2", UUID)}))
        .on(&format!("unbound/settings/del_host_override/{UUID}"), json!({"result": "deleted"}));
    let (svc, api, _) = service(api);
    let conf = yes();
    svc.delete(KindId::of("unbound.host_override"), UUID, &conf).await.unwrap();
    assert!(conf.asked()[0].contains("2 objet(s) unbound.settings.host_alias"), "{}", conf.asked()[0]);
    assert_eq!(api.paths().last().unwrap(), &format!("POST unbound/settings/del_host_override/{UUID}"));
    // refus : rien n'est supprimé
    let no = Scripted::new(Confirmation::Declined);
    let err = svc.delete(KindId::of("unbound.host_override"), UUID, &no).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert_eq!(api.paths().iter().filter(|p| p.contains("del_host_override")).count(), 1);
}

#[tokio::test]
async fn unbound_toggle_uses_target_state_and_dnsmasq_kea_have_none() {
    let api = FakeApi::new()
        .on(&format!("unbound/settings/get_acl/{UUID}"), json!({"acl": {"name": "lan", "networks": "10.0.0.0/24"}}))
        .on(&format!("unbound/settings/toggle_acl/{UUID}/0"), json!({"result": "Disabled", "changed": true}));
    let (svc, api, _) = service(api);
    let conf = yes();
    svc.toggle(KindId::of("unbound.acl"), UUID, Some(false), &conf).await.unwrap();
    assert_eq!(conf.asked().len(), 1, "désactiver une ACL est confirmé");
    assert_eq!(api.paths().last().unwrap(), &format!("POST unbound/settings/toggle_acl/{UUID}/0"));
    for kind in ["dnsmasq.host", "kea.reservation", "kea.subnet6"] {
        let err = svc.toggle(KindId::of(kind), UUID, Some(true), &yes()).await.unwrap_err();
        assert!(err.to_string().contains("toggle"), "{kind}: {err}");
    }
}

#[tokio::test]
async fn dnsmasq_option_update_keeps_its_type() {
    // setOptionAction vide set_tag (type=set) ou tag/interface (type=match) selon le type posté : on le renvoie toujours.
    let api = FakeApi::new()
        .on(
            &format!("dnsmasq/settings/get_option/{UUID}"),
            json!({"option": {"type": sel("match", "set"), "option": sel("77", "6"), "set_tag": sel("t1", "t2")}}),
        )
        .on(&format!("dnsmasq/settings/set_option/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api);
    svc.update(KindId::of("dnsmasq.option"), UUID, obj(json!({"set_tag": "t2"})), false, &yes()).await.unwrap();
    assert_eq!(api.calls().last().unwrap().body, Some(json!({"option": {"set_tag": "t2", "type": "match"}})));
}

#[tokio::test]
async fn dnsbl_apply_refreshes_blocklists() {
    let api = FakeApi::new().on("unbound/service/dnsbl", json!({"status": "OK"}));
    let (svc, api, _) = service(api);
    let conf = yes();
    let out = svc.apply(KindId::of("unbound.dnsbl"), &conf).await.unwrap();
    assert_eq!(out.detail, "OK");
    assert!(conf.asked()[0].contains("unbound/service/dnsbl") && conf.asked()[0].contains("coupure DNS"));
    assert_eq!(api.paths().last().unwrap(), "POST unbound/service/dnsbl");
    // refus : aucun appel
    let (svc, api, backups) = service(FakeApi::new());
    let err = svc.apply(KindId::of("unbound.dnsbl"), &Scripted::new(Confirmation::Declined)).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert!(api.calls().is_empty() && backups.stored.lock().unwrap().is_empty());
}

#[tokio::test]
async fn block_domain_action_is_confirmed_and_backed_up() {
    let api = FakeApi::new().on("unbound/settings/update_blocklist", json!({"status": "OK"}));
    let (svc, api, backups) = service(api);
    let body = obj(json!({"uuid": UUID, "domain": "ads.example", "type": "blocklists"}));
    let dry = svc.action("unbound/settings/update_blocklist", Some(body.clone()), true, &yes()).await.unwrap();
    assert_eq!(dry.risk, ActionRisk::Confirm);
    assert!(api.calls().is_empty(), "dry_run : aucun appel");
    let conf = yes();
    svc.action("unbound/settings/update_blocklist", Some(body.clone()), false, &conf).await.unwrap();
    assert_eq!(conf.asked().len(), 1);
    assert_eq!(backups.stored.lock().unwrap().len(), 1);
    assert_eq!(api.calls().last().unwrap().body, Some(Value::Object(body)));
    // MRTR / tâche : premier tour sans accord → rien n'est exécuté
    let (svc, api, _) = service(FakeApi::new());
    let deferred = Scripted::new(Confirmation::Deferred);
    let err = svc
        .action("unbound/settings/update_blocklist", Some(obj(json!({"uuid": UUID}))), false, &deferred)
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::ConfirmationPending));
    assert!(api.calls().is_empty());
}

fn class(p: &str) -> Result<ActionRisk, String> {
    classify(&ApiPath::parse(p).unwrap()).map(|a| a.risk)
}

#[test]
fn domain_actions_have_the_right_risk() {
    assert_eq!(class("kea/ctrl_agent/set"), Ok(ActionRisk::Critical));
    assert_eq!(class("kea/leases4/del_lease/10.0.0.20"), Ok(ActionRisk::Confirm));
    assert_eq!(class("kea/leases6/del_lease/fd00::20"), Ok(ActionRisk::Confirm));
    assert_eq!(class("kea/dhcpv4/upload_reservations"), Ok(ActionRisk::Confirm));
    assert_eq!(class("kea/dhcpv6/set"), Ok(ActionRisk::Confirm));
    assert_eq!(class("kea/ddns/set"), Ok(ActionRisk::Confirm));
    assert_eq!(class("dnsmasq/settings/upload_hosts"), Ok(ActionRisk::Confirm));
    assert_eq!(class("dnsmasq/settings/set"), Ok(ActionRisk::Confirm));
    assert_eq!(class("unbound/settings/upload_host_overrides"), Ok(ActionRisk::Confirm));
    assert_eq!(class("unbound/settings/update_blocklist"), Ok(ActionRisk::Confirm));
    assert_eq!(class("unbound/service/dnsbl"), Ok(ActionRisk::Confirm));
    assert_eq!(class("unbound/service/reconfigure_general"), Ok(ActionRisk::Critical));
    assert_eq!(class("unbound/diagnostics/test_blocklist"), Ok(ActionRisk::None));
    for forbidden in [
        "kea/dhcpv4/download_reservations",
        "dnsmasq/settings/download_hosts",
        "unbound/settings/download_host_overrides",
        "unbound/diagnostics/dumpcache",
        "unbound/diagnostics/dumpinfra",
    ] {
        assert_eq!(class(forbidden), Ok(ActionRisk::Forbidden), "{forbidden}");
    }
    // CRUD et apply : renvoyés vers les outils de kind ; statistiques : lectures
    assert!(class("unbound/settings/add_dnsbl").unwrap_err().contains("create"));
    assert!(class("dnsmasq/service/reconfigure").unwrap_err().contains("apply"));
    assert!(class("unbound/diagnostics/stats").unwrap_err().contains("api_get"));
    assert!(class("unbound/overview/totals/10").unwrap_err().contains("api_get"));
}

#[test]
fn statistics_are_readable_but_the_cache_dump_is_not() {
    let c = crate::domain::catalog::Catalog::embedded();
    for (m, ctl, cmd) in [
        ("unbound", "diagnostics", "stats"),
        ("unbound", "diagnostics", "listlocaldata"),
        ("unbound", "overview", "totals"),
        ("unbound", "overview", "rolling"),
        ("kea", "ctrl_agent", "get"),
        ("kea", "dhcpv4", "get"),
        ("dnsmasq", "settings", "get"),
    ] {
        assert!(c.is_safe_read(m, ctl, cmd).is_ok(), "{m}/{ctl}/{cmd}");
    }
    // cache DNS : historique de résolution de tous les clients, réponse non paginée (> 64 Ko servis corrompus)
    assert!(c.is_safe_read("unbound", "diagnostics", "dumpcache").is_err());
}

#[test]
fn aliases_and_registration() {
    for (alias, id) in
        [("kea.pd_pool", "kea.dhcpv6.pd_pool"), ("kea.option6", "kea.dhcpv6.option"), ("kea.peer6", "kea.dhcpv6.peer")]
    {
        assert_eq!(KindId::of(alias).id(), id);
    }
    assert!(super::super::DOMAINS.iter().any(|d| d.name == "dns-dhcp"));
}
