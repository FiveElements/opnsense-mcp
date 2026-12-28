//! Secrets jamais devinables ni lisibles par les lectures génériques (audit v0.3.1, H1 et H2) : la phrase de
//! recherche d'un contrôleur à secrets n'est jamais transmise à OPNsense (`searchBase` la chercherait aussi dans les
//! secrets), et `api_get`/`api_search` masquent les champs secrets déclarés par les modèles des kinds du module.
use std::sync::Arc;

use pretty_assertions::assert_eq;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::{
        catalog::Catalog,
        kinds::{self, CrudVerb, KindId},
    },
    opnsense::fake::FakeApi,
};

/// Clé fictive : jamais une vraie donnée.
const PSK: &str = "zebra-quartz-0123";

fn service(api: FakeApi) -> (OpnsenseService, Arc<FakeApi>) {
    let api = Arc::new(api.with_defaults());
    let backups = Arc::new(MemoryBackupStore::default());
    let svc = OpnsenseService::new(api.clone(), backups, ServicePolicy { allow_writes: false, redact_pubkeys: false });
    (svc, api)
}

fn psk_rows() -> Value {
    json!({"rows": [
        {"uuid": "u1", "ident": "site-a", "remote_ident": "site-b", "keyType": "PSK", "Key": PSK, "description": "lien"},
        {"uuid": "u2", "ident": "site-c", "remote_ident": "", "keyType": "PSK", "Key": "other-secret", "description": ""}
    ], "total": 2})
}

fn sent_phrases(api: &FakeApi) -> Vec<Value> {
    api.calls().iter().filter_map(|c| c.body.as_ref().map(|b| b["searchPhrase"].clone())).collect()
}

#[tokio::test]
async fn search_phrase_on_secret_kind_is_filtered_locally_after_redaction() {
    let path = "ipsec/pre_shared_keys/search_item";
    let (svc, api) = service(FakeApi::new().on(path, psk_rows()));
    let kind = KindId::of("ipsec.pre_shared_keys.item");
    // sous-chaîne de la PSK : aucune ligne, quel que soit le découpage ou la casse
    for probe in ["zebra", "QUARTZ", "0123", "site zebra", "other"] {
        let opts = SearchOptions { phrase: Some(probe.into()), ..Default::default() };
        let page = svc.search(kind, &opts).await.unwrap();
        assert_eq!((page.total, page.rows.len()), (0, 0), "{probe}");
    }
    // champ non secret : filtre appliqué, tous les mots requis
    let opts = SearchOptions { phrase: Some("SITE-A lien".into()), ..Default::default() };
    let page = svc.search(kind, &opts).await.unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.rows[0]["uuid"], "u1");
    assert_eq!(page.rows[0]["Key"], "<set>");
    assert!(!page.truncated);
    // la phrase n'est jamais partie vers OPNsense
    let phrases = sent_phrases(&api);
    assert!(!phrases.is_empty());
    assert!(phrases.iter().all(|p| p == ""), "{phrases:?}");
}

#[tokio::test]
async fn api_search_phrase_on_secret_controller_is_filtered_locally() {
    let path = "ipsec/pre_shared_keys/search_item";
    let (svc, api) = service(FakeApi::new().on(path, psk_rows()));
    for probe in ["zebra", "secret"] {
        let opts = SearchOptions { phrase: Some(probe.into()), ..Default::default() };
        let page = svc.api_search(path, &opts, &Map::new()).await.unwrap();
        assert_eq!((page.total, page.rows.len()), (0, 0), "{probe}");
    }
    let opts = SearchOptions { phrase: Some("site-c".into()), rows: Some(1), ..Default::default() };
    let page = svc.api_search(path, &opts, &Map::new()).await.unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.rows[0]["uuid"], "u2");
    assert_eq!(page.rows[0]["Key"], "<set>");
    assert!(sent_phrases(&api).iter().all(|p| p == ""));
    // page au-delà des lignes retenues : vide, total exact
    let opts = SearchOptions { phrase: Some("site".into()), rows: Some(1), page: Some(3), ..Default::default() };
    let page = svc.api_search(path, &opts, &Map::new()).await.unwrap();
    assert_eq!((page.total, page.rows.len()), (2, 0));
}

/// `ipsec/sad/search` : clés de session masquées, et jamais devinables par la phrase (OPNsense la chercherait dans `m_enc`).
#[tokio::test]
async fn ipsec_sad_keys_are_masked_and_never_searched() {
    let path = "ipsec/sad/search";
    let rows =
        json!({"rows": [{"src": "192.0.2.1", "spi": "c1", "m_enc": ["0a1b2c3d"], "m_auth": ["99887766"]}], "total": 1});
    let (svc, api) = service(FakeApi::new().on(path, rows));
    let v = svc.api_get(path, &Map::new()).await.unwrap();
    assert_eq!((v["rows"][0]["m_enc"].clone(), v["rows"][0]["m_auth"].clone()), (json!("<set>"), json!("<set>")));
    for (probe, hits) in [("0a1b", 0), ("9988", 0), ("192.0.2.1", 1)] {
        let opts = SearchOptions { phrase: Some(probe.into()), ..Default::default() };
        let page = svc.api_search(path, &opts, &Map::new()).await.unwrap();
        assert_eq!(page.total, hits, "{probe}");
        assert!(!json!(page.rows).to_string().contains("0a1b2c3d"));
    }
    assert!(sent_phrases(&api).iter().all(|p| p == ""));
}

/// Liste des processus : arguments secrets masqués (clé d'authentification de `tailscale up`).
#[tokio::test]
async fn process_list_hides_secret_arguments() {
    let path = "diagnostics/activity/get_activity";
    let rows = json!({"headers": [], "details": [{"PID": "1", "COMMAND": "tailscale up --auth-key=tskey-abc"}]});
    let (svc, _) = service(FakeApi::new().on(path, rows));
    let v = svc.api_get(path, &Map::new()).await.unwrap();
    assert_eq!(v["details"][0]["COMMAND"], "tailscale up --auth-key=<set>");
}

/// En-têtes Caddy : la phrase d'une recherche ne part pas vers OPNsense (elle porterait sur `HeaderValue`).
#[test]
fn header_kinds_are_searched_locally() {
    for (module, controller) in [("caddy", "reverse_proxy"), ("haproxy", "settings")] {
        assert!(kinds::controller_has_secrets(module, controller), "{module}/{controller}");
    }
}

#[tokio::test]
async fn local_phrase_reports_truncation_beyond_the_load_limit() {
    let path = "wireguard/client/search_client";
    let rows: Vec<Value> = (0..50).map(|i| json!({"uuid": format!("u{i}"), "name": format!("peer{i}")})).collect();
    let (svc, _) = service(FakeApi::new().on(path, json!({"rows": rows, "total": 900})));
    let opts = SearchOptions { phrase: Some("peer1".into()), ..Default::default() };
    let page = svc.api_search(path, &opts, &Map::new()).await.unwrap();
    assert!(page.truncated, "900 lignes annoncées, 500 au plus lues");
    let page = svc.search(KindId::of("wireguard.client"), &opts).await.unwrap();
    assert!(page.truncated);
}

#[tokio::test]
async fn phrase_on_controller_without_secrets_is_still_sent_to_opnsense() {
    let path = "unbound/settings/search_forward";
    assert!(!kinds::controller_has_secrets("unbound", "settings"));
    let (svc, api) = service(FakeApi::new().on(path, json!({"rows": [], "total": 0})));
    let opts = SearchOptions { phrase: Some("dns".into()), ..Default::default() };
    svc.api_search(path, &opts, &Map::new()).await.unwrap();
    assert_eq!(sent_phrases(&api), vec![json!("dns")]);
}

#[tokio::test]
async fn api_get_refuses_search_phrase_on_secret_controller() {
    let path = "ipsec/pre_shared_keys/search_item";
    let (svc, api) = service(FakeApi::new().on(path, psk_rows()));
    let q = |p: &str| {
        let mut m = Map::new();
        m.insert("searchPhrase".into(), json!(p));
        m
    };
    let err = svc.api_get(path, &q("zebra")).await.unwrap_err();
    assert!(err.to_string().contains("api_search"), "{err}");
    assert!(api.calls().is_empty());
    // phrase vide : rien à deviner
    assert!(Catalog::check_query("ipsec", "pre_shared_keys", "search_item", &q("")).is_ok());
}

#[tokio::test]
async fn api_get_and_api_search_mask_acme_dns_keys_declared_by_the_model() {
    let get = "acmeclient/validations/get";
    let search = "acmeclient/validations/search";
    let settings = "acmeclient/settings/get";
    let row = json!({"uuid": "u", "name": "dns", "dns_namecheap_api": "plainkey1", "dns_dnsexit_api": "plainkey2"});
    let api = FakeApi::new()
        .on(get, json!({"validation": row.clone()}))
        .on(search, json!({"rows": [row.clone()], "total": 1}))
        .on(settings, json!({"acmeclient": {"validations": {"validation": {"u": row}}}}));
    let (svc, _) = service(api);
    let v = svc.api_get(get, &Map::new()).await.unwrap();
    assert_eq!(v["validation"]["dns_namecheap_api"], "<set>");
    assert_eq!(v["validation"]["dns_dnsexit_api"], "<set>");
    assert_eq!(v["validation"]["name"], "dns");
    let v = svc.api_get(settings, &Map::new()).await.unwrap();
    assert_eq!(v["acmeclient"]["validations"]["validation"]["u"]["dns_namecheap_api"], "<set>");
    let page = svc.api_search(search, &SearchOptions::default(), &Map::new()).await.unwrap();
    assert_eq!(page.rows[0]["dns_dnsexit_api"], "<set>");
    let all = serde_json::to_string(&page.rows).unwrap() + &v.to_string();
    assert!(!all.contains("plainkey"));
}

/// Test transverse : chaque champ secret déclaré par un kind est masqué par `api_get` (lecture `get` du contrôleur) et
/// par `api_search` (recherche du kind), même sous une valeur anodine que la détection par forme laisserait passer.
#[tokio::test]
async fn every_model_secret_field_is_masked_by_generic_reads() {
    const PLAIN: &str = "plain-value-42";
    let mut api = FakeApi::new();
    let mut checks = Vec::new();
    for k in KindId::all().filter(|k| !k.spec().secret_fields.is_empty()) {
        let spec = k.spec();
        let fields: Map<String, Value> =
            spec.secret_fields.iter().map(|f| (f.rsplit('.').next().unwrap_or(f).to_owned(), json!(PLAIN))).collect();
        if let Some(p) = spec.crud_path(CrudVerb::Get)
            && Catalog::embedded().is_safe_read(p.module(), p.controller(), p.command()).is_ok()
        {
            api = api.on(&p.to_string(), json!({"item": {"nested": fields.clone()}}));
            checks.push((spec.id.clone(), p.to_string(), false));
        }
        if let Some(p) = spec.search_path()
            && Catalog::embedded().is_safe_search(&p).is_ok()
        {
            api = api.on(&p.to_string(), json!({"rows": [Value::Object(fields)], "total": 1}));
            checks.push((spec.id.clone(), p.to_string(), true));
        }
    }
    let (svc, _) = service(api);
    let mut covered = std::collections::BTreeSet::new();
    for (id, path, search) in &checks {
        let out = if *search {
            let opts = SearchOptions { full: true, ..Default::default() };
            Value::Array(svc.api_search(path, &opts, &Map::new()).await.unwrap().rows)
        } else {
            svc.api_get(path, &Map::new()).await.unwrap()
        };
        assert!(!out.to_string().contains(PLAIN), "{id} : {path} laisse passer un secret : {out}");
        covered.insert(id.clone());
    }
    let uncovered: Vec<&str> = KindId::all()
        .filter(|k| !k.spec().secret_fields.is_empty() && !covered.contains(&k.spec().id))
        .map(KindId::id)
        .collect();
    // kinds sans lecture générique ouverte (singletons, lectures exclues) : rien à vérifier par api_get/api_search
    assert!(covered.len() >= 30, "{} kinds couverts ; non couverts : {uncovered:?}", covered.len());
}

#[test]
fn module_secret_fields_cover_every_kind_of_the_module() {
    for k in KindId::all() {
        let s = k.spec();
        let union = kinds::module_secret_fields(&s.module);
        for f in &s.secret_fields {
            assert!(union.contains(f), "{} : {f}", s.id);
        }
        if !s.secret_fields.is_empty() {
            assert!(kinds::controller_has_secrets(&s.module, &s.controller), "{}", s.id);
        }
    }
    assert!(kinds::module_secret_fields("acmeclient").iter().any(|f| f == "dns_namecheap_api"));
    assert!(kinds::module_secret_fields("no-such-module").is_empty());
    let all = kinds::all_secret_fields();
    assert!(KindId::all().all(|k| k.spec().secret_fields.iter().all(|f| all.contains(f))));
    assert!(all.windows(2).all(|w| w[0] < w[1]), "triée, sans doublon");
}
