//! Domaine VPN et plugins : chaque kind de bout en bout avec un faux OPNsense (search, get, create en dry_run avec
//! diff, update, toggle, delete confirmé, apply), génération de clés par l'API et plugins absents (HTTP 404).
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::kinds::{Apply, CrudVerb, KindId, ToggleMode},
    opnsense::fake::FakeApi,
};

const XML: &str = "<?xml version=\"1.0\"?><opnsense></opnsense>";
const UUID: &str = "11111111-2222-3333-4444-555555555555";
const SECRET: &str = "S3CRET-VALUE";
const WG_PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const WG_PUB: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

/// Modules du domaine.
const MODULES: &[&str] = &[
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
    let svc =
        OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes: true, redact_pubkeys: false });
    (svc, api, backups)
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn domain_kinds() -> Vec<KindId> {
    KindId::all().filter(|k| MODULES.contains(&k.spec().module.as_str()) && k.spec().crud.is_some()).collect()
}

/// Objet tel que renvoyé par get_* : un champ secret renseigné (le premier du modèle, s'il y en a).
fn stored(spec: &crate::domain::kinds::KindSpec) -> Value {
    let mut o = obj(json!({"description": "avant", "enabled": "1"}));
    if let Some(s) = spec.secret_fields.first() {
        o.insert(s.rsplit('.').next().unwrap().to_owned(), json!(SECRET));
    }
    for f in &spec.preserve_fields {
        o.insert(f.clone(), json!({"s1": {"value": "wg0", "selected": 1}}));
    }
    Value::Object(o)
}

#[tokio::test]
async fn every_domain_kind_round_trips_through_the_service() {
    let kinds = domain_kinds();
    assert!(kinds.len() >= 80, "{} kinds VPN/plugins", kinds.len());
    for k in kinds {
        let s = k.spec();
        let crud = s.crud.as_ref().unwrap();
        let path = |verb| s.crud_path(verb).unwrap().to_string();
        let current = stored(s);
        let mut fake = FakeApi::new()
            .on(
                &s.search_path().unwrap().to_string(),
                json!({"rows": [{"uuid": UUID, "description": "avant", "secret_probe": SECRET}], "total": 1}),
            )
            .on(&format!("{}/{UUID}", path(CrudVerb::Get)), json!({ crud.body_key.as_str(): current.clone() }))
            .on(&path(CrudVerb::Add), json!({"result": "saved", "uuid": UUID}));
        if crud.set.is_some() {
            fake = fake.on(&format!("{}/{UUID}", path(CrudVerb::Set)), json!({"result": "saved"}));
        }
        if crud.del.is_some() {
            fake = fake.on(&format!("{}/{UUID}", path(CrudVerb::Del)), json!({"result": "deleted"}));
        }
        for c in &s.cascades {
            let child = KindId::of(c.kind).spec();
            fake = fake
                .on(
                    &child.search_path().unwrap().to_string(),
                    json!({"rows": [{"uuid": "c1", c.field: UUID}], "total": 1}),
                )
                .on(
                    &format!("{}/c1", child.crud_path(CrudVerb::Get).unwrap()),
                    json!({ child.crud.as_ref().unwrap().body_key.as_str(): {c.field: UUID, "description": "enfant"} }),
                );
        }
        if let Some(t) = &crud.toggle {
            let p = format!("{}/{UUID}", path(CrudVerb::Toggle));
            let p = if t.mode == ToggleMode::Flip { p } else { format!("{p}/1") };
            fake = fake.on(&p, json!({"result": "Enabled", "changed": true}));
        }
        if let Apply::Reconfigure(e) = &s.apply {
            fake = fake.on(&e.to_string(), json!({"status": "ok"}));
        }
        let (svc, api, backups) = service(fake);

        // search : lignes paginées par 50, secrets masqués par nom
        let page = svc.search(k, &SearchOptions::default()).await.unwrap_or_else(|e| panic!("{} search: {e}", s.id));
        assert_eq!(page.rows.len(), 1, "{}", s.id);
        assert_eq!(api.calls()[0].body.as_ref().unwrap()["rowCount"], 50, "{}", s.id);
        // get : champ secret du modèle masqué
        let item = svc.get(k, UUID, false).await.unwrap_or_else(|e| panic!("{} get: {e}", s.id));
        assert!(!item.to_string().contains(SECRET), "{} : secret renvoyé par get", s.id);
        if let Some(f) = s.secret_fields.first() {
            assert_eq!(item[f.rsplit('.').next().unwrap()], "<set>", "{}", s.id);
        }

        // create en dry_run : diff, aucun appel
        let before = api.calls().len();
        let out = svc
            .create(k, obj(json!({"description": "nouveau"})), true, &yes())
            .await
            .unwrap_or_else(|e| panic!("{} create: {e}", s.id));
        assert!(
            out.dry_run && out.changes.iter().any(|c| c.field == "description" && c.after == "nouveau"),
            "{}",
            s.id
        );
        assert_eq!(api.calls().len(), before, "{} : dry_run sans appel", s.id);

        // create réel : enveloppe body_key, sauvegarde préalable
        let confirm = yes();
        let out = svc.create(k, obj(json!({"description": "nouveau"})), false, &confirm).await.unwrap();
        assert_eq!(out.uuid.as_deref(), Some(UUID), "{}", s.id);
        assert_eq!(
            api.calls().into_iter().rfind(|c| c.path == path(CrudVerb::Add)).unwrap().body,
            Some(json!({ crud.body_key.as_str(): {"description": "nouveau"} })),
            "{}",
            s.id
        );
        // module critique (VPN, pare-feu…) ou apply qui recharge pf : création confirmée
        let critical = s.critical_writes
            || crate::domain::kinds::CRITICAL_APPLY_MODULES.contains(&s.module.as_str())
            || s.reloads_filter();
        assert_eq!(confirm.asked().len(), usize::from(critical), "{} : confirmation de create", s.id);

        // update : diff, enveloppe, champs préservés, confirmation selon le risque
        if crud.set.is_some() {
            let confirm = yes();
            let out = svc.update(k, UUID, obj(json!({"description": "après"})), false, &confirm).await.unwrap();
            assert_eq!(out.changes.len(), 1, "{}", s.id);
            let set = format!("{}/{UUID}", path(CrudVerb::Set));
            let body = api.calls().into_iter().rfind(|c| c.path == set).unwrap().body.unwrap();
            assert_eq!(body[crud.body_key.as_str()]["description"], "après", "{}", s.id);
            for f in &s.preserve_fields {
                assert_eq!(body[crud.body_key.as_str()][f.as_str()], "s1", "{} : {f} préservé", s.id);
            }
            assert_eq!(confirm.asked().len(), usize::from(s.critical_writes), "{} : confirmation d'update", s.id);
            assert!(out.next_step.contains(if s.apply == Apply::None { "aucune" } else { "apply" }), "{}", s.id);
        }

        // toggle : activer ne se confirme que pour les types critiques ; une bascule se confirme toujours
        if let Some(t) = &crud.toggle {
            let confirm = yes();
            let enabled = if t.mode == ToggleMode::Flip { None } else { Some(true) };
            let out = svc.toggle(k, UUID, enabled, &confirm).await.unwrap_or_else(|e| panic!("{} toggle: {e}", s.id));
            let critical =
                crate::domain::kinds::CRITICAL_APPLY_MODULES.contains(&s.module.as_str()) || s.reloads_filter();
            // déjà dans l'état demandé : aucune écriture, aucune question
            let noop = out.next_step.starts_with("aucun changement");
            let expected = usize::from(!noop && (s.critical_writes || critical || enabled.is_none()));
            assert_eq!(confirm.asked().len(), expected, "{} : confirmation du toggle", s.id);
        }

        // delete : refusé sans accord, effectué après accord
        if crud.del.is_some() {
            let no = Scripted::new(Confirmation::Declined);
            let n = api.calls().len();
            assert!(matches!(svc.delete(k, UUID, &no).await, Err(ServiceError::Declined)), "{}", s.id);
            assert!(api.calls()[n..].iter().all(|c| !c.path.contains(&path(CrudVerb::Del))), "{}", s.id);
            let confirm = yes();
            svc.delete(k, UUID, &confirm).await.unwrap_or_else(|e| panic!("{} delete: {e}", s.id));
            assert_eq!(confirm.asked().len(), 1, "{}", s.id);
            assert!(!confirm.asked()[0].contains(SECRET), "{} : secret dans la confirmation", s.id);
            assert_eq!(api.calls().last().unwrap().path, format!("{}/{UUID}", path(CrudVerb::Del)), "{}", s.id);
            // la collection relue avant l'apply ne contient plus l'objet supprimé (sinon refus pour dérive)
            api.set(&s.search_path().unwrap().to_string(), json!({"rows": [], "total": 0}));
        }

        // apply : confirmé (renforcé pour les VPN), précédé d'une sauvegarde
        match &s.apply {
            Apply::Reconfigure(e) => {
                let confirm = yes();
                let out = svc.apply(k, &confirm).await.unwrap_or_else(|err| panic!("{} apply: {err}", s.id));
                assert_eq!(out.status, "applied");
                assert!(api.paths().contains(&format!("POST {e}")), "{}", s.id);
                assert_eq!(confirm.asked().len(), 1, "{}", s.id);
                let critical = confirm.asked()[0].starts_with("OPÉRATION CRITIQUE");
                assert_eq!(critical, s.apply_risk == crate::domain::kinds::Risk::Critical, "{}", s.id);
            }
            Apply::None => assert!(svc.apply(k, &yes()).await.is_err(), "{}", s.id),
            Apply::FirewallReload => unreachable!("{}", s.id),
        }
        assert!(!backups.stored.lock().unwrap().is_empty(), "{}", s.id);
    }
}

#[tokio::test]
async fn wireguard_server_private_key_is_generated_by_opnsense_and_never_shown() {
    let api = FakeApi::new()
        .on("wireguard/server/key_pair", json!({"privkey": WG_PRIV, "pubkey": WG_PUB}))
        .on("wireguard/server/add_server", json!({"result": "saved", "uuid": UUID}));
    let (svc, api, _) = service(api);
    let k = KindId::of("wireguard.server");
    let item = obj(json!({"name": "wg0", "tunneladdress": "10.9.0.1/24", "privkey": "<generate>"}));

    // dry_run : rien n'est généré
    let out = svc.create(k, item.clone(), true, &yes()).await.unwrap();
    assert!(out.next_step.contains("wireguard/server/key_pair"));
    assert!(api.calls().is_empty());

    // refus de l'humain : le générateur n'est jamais appelé
    let no = Scripted::new(Confirmation::Declined);
    assert!(matches!(svc.create(k, item.clone(), false, &no).await, Err(ServiceError::Declined)));
    assert!(no.asked()[0].contains("générée par OPNsense"));
    assert!(api.calls().is_empty());
    // MRTR premier tour : rien n'est fait non plus
    let deferred = Scripted::new(Confirmation::Deferred);
    assert!(matches!(svc.create(k, item.clone(), false, &deferred).await, Err(ServiceError::ConfirmationPending)));
    assert!(api.calls().is_empty());

    let confirm = yes();
    let out = svc.create(k, item, false, &confirm).await.unwrap();
    // génération après l'accord, avant la sauvegarde et l'écriture
    let paths = api.paths();
    let at = |p: &str| paths.iter().position(|x| x == p).unwrap_or_else(|| panic!("{p} absent : {paths:?}"));
    assert!(at("GET wireguard/server/key_pair") < at("GET core/backup/download/this"));
    assert!(at("GET core/backup/download/this") < at("POST wireguard/server/add_server"));
    let body = api.calls().into_iter().find(|c| c.path == "wireguard/server/add_server").unwrap().body.unwrap();
    assert_eq!(body["server"]["privkey"], WG_PRIV);
    assert_eq!(body["server"]["pubkey"], WG_PUB);
    let shown = serde_json::to_string(&out).unwrap();
    assert!(!shown.contains(WG_PRIV), "clé privée renvoyée : {shown}");
    assert!(out.changes.iter().any(|c| c.field == "pubkey"), "la clé publique générée figure au diff");
    assert!(out.changes.iter().any(|c| c.field == "privkey" && c.after.starts_with("<set>")));
    assert!(!confirm.asked()[0].contains(WG_PRIV));
}

#[tokio::test]
async fn wireguard_psk_and_openvpn_static_key_regeneration() {
    let wg_client = json!({"client": {"name": "phone", "pubkey": WG_PUB, "psk": "old", "servers": {"s1": {"value": "wg0", "selected": 1}}}});
    let static_key = json!({"statickey": {"description": "tls", "key": "-----BEGIN OpenVPN Static key V1-----\nold\n-----END OpenVPN Static key V1-----", "mode": {"auth": {"value": "auth", "selected": 1}, "crypt": {"value": "crypt", "selected": 0}}}});
    let api = FakeApi::new()
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client)
        .on(&format!("wireguard/client/set_client/{UUID}"), json!({"result": "saved"}))
        .on("wireguard/client/psk", json!({"psk": WG_PRIV, "status": "ok"}))
        .on(&format!("openvpn/instances/get_static_key/{UUID}"), static_key)
        .on(&format!("openvpn/instances/set_static_key/{UUID}"), json!({"result": "saved"}))
        .on("openvpn/instances/gen_key/tls-auth", json!({"result": "ok", "key": "NEWKEY"}));
    let (svc, api, _) = service(api);

    // PSK : wireguard.client n'est pas critique, mais générer une clé se confirme toujours
    let confirm = yes();
    let out = svc
        .update(KindId::of("wireguard.client"), UUID, obj(json!({"psk": "<generate>"})), false, &confirm)
        .await
        .unwrap();
    assert_eq!(confirm.asked().len(), 1);
    let set = format!("wireguard/client/set_client/{UUID}");
    let body = api.calls().into_iter().rfind(|c| c.path == set).unwrap().body.unwrap();
    assert_eq!(body["client"]["psk"], WG_PRIV);
    assert_eq!(body["client"]["servers"], "s1", "servers préservé");
    assert!(!serde_json::to_string(&out).unwrap().contains(WG_PRIV));

    // clé statique OpenVPN : type déduit du mode courant (auth → tls-auth)
    let confirm = yes();
    let out = svc
        .update(KindId::of("openvpn.instances.static_key"), UUID, obj(json!({"key": "<generate>"})), false, &confirm)
        .await
        .unwrap();
    assert!(api.paths().contains(&"GET openvpn/instances/gen_key/tls-auth".to_string()));
    let set = format!("openvpn/instances/set_static_key/{UUID}");
    assert_eq!(api.calls().into_iter().rfind(|c| c.path == set).unwrap().body.unwrap()["statickey"]["key"], "NEWKEY");
    assert!(!serde_json::to_string(&out).unwrap().contains("NEWKEY"));
    // mode explicite inconnu : refus avant toute génération
    let err = svc
        .update(
            KindId::of("openvpn.instances.static_key"),
            UUID,
            obj(json!({"key": "<generate>", "mode": "x"})),
            false,
            &yes(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInput(_)), "{err}");
}

#[tokio::test]
async fn generate_trigger_is_refused_elsewhere() {
    let (svc, api, _) = service(FakeApi::new());
    for (kind, field) in
        [("wireguard.server", "pubkey"), ("ipsec.pre_shared_keys.item", "Key"), ("haproxy.settings.user", "password")]
    {
        let err = svc.create(KindId::of(kind), obj(json!({ field: "<generate>" })), false, &yes()).await.unwrap_err();
        assert!(matches!(err, ServiceError::InvalidInput(_)), "{kind}: {err}");
    }
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn missing_plugin_gives_a_clear_error() {
    // FakeApi répond 404 à tout chemin non programmé, comme OPNsense pour un contrôleur absent (sans les réponses
    // par défaut de with_defaults, qui simulent des collections vides).
    let api = Arc::new(FakeApi::new().on("core/backup/download/this", json!(XML)));
    let policy = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    let svc = OpnsenseService::new(api, Arc::new(MemoryBackupStore::default()), policy);
    let err = svc.search(KindId::of("haproxy.settings.backend"), &SearchOptions::default()).await.unwrap_err();
    assert!(matches!(err, ServiceError::ModuleMissing { .. }), "{err}");
    assert!(err.to_string().contains("os-haproxy"), "{err}");
    let err = svc.get(KindId::of("quagga.bgp.neighbor"), UUID, false).await.unwrap_err();
    assert!(err.to_string().contains("os-frr"), "{err}");
    let err = svc
        .create(KindId::of("acmeclient.accounts.account"), obj(json!({"name": "le"})), false, &yes())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("os-acme-client"), "{err}");
    let err = svc.apply(KindId::of("nginx.settings.location"), &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::ModuleMissing { module: "nginx", .. }), "{err}");
    // module du cœur : l'erreur HTTP reste telle quelle
    let err = svc.search(KindId::of("wireguard.client"), &SearchOptions::default()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Api(_)), "{err}");
}

#[tokio::test]
async fn ipsec_connection_delete_announces_the_cascade_and_masks_psk() {
    let api = FakeApi::new()
        .on(&format!("ipsec/connections/get_connection/{UUID}"), json!({"connection": {"description": "site-b", "enabled": "1"}}))
        .on("ipsec/connections/search_child", json!({"rows": [{"uuid": "c1", "connection": UUID}, {"uuid": "c2", "connection": UUID}, {"uuid": "c3", "connection": "other"}], "total": 3}))
        .on(&format!("ipsec/connections/del_connection/{UUID}"), json!({"result": "deleted"}))
        .on("ipsec/connections/get_child/c1", json!({"child": {"connection": UUID, "description": "lan-a"}}))
        .on("ipsec/connections/get_child/c2", json!({"child": {"connection": UUID, "description": "lan-b"}}))
        .on(&format!("ipsec/pre_shared_keys/get_item/{UUID}"), json!({"preSharedKey": {"ident": "a", "Key": "topsecret"}}))
        .on("ipsec/pre_shared_keys/search_item", json!({"rows": [{"uuid": UUID, "ident": "a", "Key": "topsecret"}], "total": 1}));
    let (svc, _, _) = service(api);
    let confirm = yes();
    svc.delete(KindId::of("ipsec.connections.connection"), UUID, &confirm).await.unwrap();
    let msg = &confirm.asked()[0];
    assert!(msg.contains("2 objet(s) ipsec.connections.child"), "{msg}");
    assert!(msg.contains("OPÉRATION SENSIBLE"), "{msg}");
    let psk = svc.get(KindId::of("ipsec.pre_shared_keys.item"), UUID, false).await.unwrap();
    assert_eq!(psk["Key"], "<set>");
    let rows = svc.search(KindId::of("ipsec.pre_shared_keys.item"), &SearchOptions::default()).await.unwrap();
    assert_eq!(rows.rows[0]["Key"], "<set>");
}

/// Génération de clé et changeset : la pre-image d'un update reste l'objet d'avant (ancienne clé), jamais la clé
/// générée ; rollback_pending restaure l'ancienne clé.
#[tokio::test]
async fn generated_key_stays_out_of_the_preimage_and_rollback_restores_the_old_one() {
    let wg_client = json!({"client": {"name": "phone", "pubkey": WG_PUB, "psk": "old-psk", "servers": {"s1": {"value": "wg0", "selected": 1}}}});
    let api = FakeApi::new()
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client)
        .on(&format!("wireguard/client/set_client/{UUID}"), json!({"result": "saved"}))
        .on("wireguard/client/search_client", json!({"rows": [{"uuid": UUID, "name": "phone"}], "total": 1}))
        .on("wireguard/client/psk", json!({"psk": WG_PRIV, "status": "ok"}));
    let (svc, api, _) = service(api);
    let k = KindId::of("wireguard.client");
    let out = svc.update(k, UUID, obj(json!({"psk": "<generate>"})), false, &yes()).await.unwrap();
    assert!(!format!("{out:?}").contains(WG_PRIV), "clé générée dans le compte rendu");
    let undone = svc.rollback_pending(k, &yes()).await.unwrap();
    assert!(!format!("{undone:?}").contains(WG_PRIV) && !format!("{undone:?}").contains("old-psk"));
    let set = format!("wireguard/client/set_client/{UUID}");
    let restore = api.calls().into_iter().rfind(|c| c.path == set).unwrap().body.unwrap();
    assert_eq!(restore["client"]["psk"], "old-psk", "pre-image = objet d'avant");
    assert!(!restore.to_string().contains(WG_PRIV), "la clé générée n'est pas dans la pre-image");
}

/// Bascule seule (HAProxy, client ACME : l'état demandé est ignoré par OPNsense) : l'état est lu d'abord, aucun
/// appel s'il est déjà celui demandé, sinon une bascule sans paramètre d'état.
#[tokio::test]
async fn flip_toggle_reads_the_state_and_never_inverts_it() {
    let k = KindId::of("haproxy.settings.backend");
    let s = k.spec();
    let get = format!("{}/{UUID}", s.crud_path(CrudVerb::Get).unwrap());
    let toggle = format!("{}/{UUID}", s.crud_path(CrudVerb::Toggle).unwrap());
    let (svc, api, _) = service(
        FakeApi::new()
            .on(&get, json!({"backend": {"enabled": "1", "name": "b"}}))
            .on(&toggle, json!({"result": "Disabled", "changed": true})),
    );
    svc.toggle(k, UUID, Some(true), &yes()).await.unwrap();
    assert!(api.calls().iter().all(|c| !c.path.starts_with(&toggle)), "déjà activé : aucune bascule");
    svc.toggle(k, UUID, Some(false), &yes()).await.unwrap();
    assert_eq!(api.calls().iter().filter(|c| c.path == toggle).count(), 1);
    // état illisible : refus plutôt qu'une bascule à l'aveugle
    api.set(&get, json!({"backend": {"name": "b"}}));
    assert!(svc.toggle(k, UUID, Some(true), &yes()).await.is_err());
}

/// Champs d'exécution de commande : refusés avant toute confirmation, aucun appel d'écriture.
#[tokio::test]
async fn command_fields_are_refused_before_confirmation() {
    let (svc, api, _) = service(FakeApi::new());
    let confirm = yes();
    for (kind, item) in [
        ("monit.settings.test", json!({"name": "t", "action": "exec", "path": "/bin/id"})),
        ("nrpe.command.command", json!({"name": "c", "nrpecommand": "/bin/sh"})),
        ("monit.settings.service", json!({"name": "s", "type": "custom", "path": "/bin/sh -c id"})),
        ("zabbixagent.settings.userparameter", json!({"key": "k", "command": "id"})),
        ("haproxy.settings.lua", json!({"name": "l", "content": "os.execute('id')"})),
    ] {
        let err = svc.create(KindId::of(kind), obj(item), false, &confirm).await.unwrap_err();
        assert!(err.to_string().contains("GUI"), "{kind}: {err}");
    }
    assert!(confirm.asked().is_empty());
    assert!(api.calls().iter().all(|c| c.method != "POST" || c.path.starts_with("core/backup")), "{:?}", api.paths());
}

/// Audit homelab (point 1) : l'identifiant de webhook Home Assistant d'un `HandlePath` Caddy (`/api/webhook/<id>`) ne
/// sort par aucune lecture (get, search, api_get, api_search), ni par le diff d'un dry_run (toujours signalé, pas
/// d'oracle d'égalité), et une valeur recopiée avec `<set>` au milieu est refusée avant tout appel.
#[tokio::test]
async fn caddy_webhook_path_never_leaks() {
    const HOOK: &str = "a1B2c3D4e5F6g7H8-homeassistant";
    let path = format!("/api/webhook/{HOOK}*");
    let k = KindId::of("caddy.reverse_proxy.handle");
    let api = FakeApi::new()
        .on(
            &format!("caddy/reverse_proxy/get_handle/{UUID}"),
            json!({"handle": {"HandlePath": path, "description": "Home Assistant", "enabled": "1"}}),
        )
        .on(
            "caddy/reverse_proxy/search_handle",
            json!({"rows": [{"uuid": UUID, "HandlePath": path, "description": "Home Assistant"}], "total": 1}),
        );
    let (svc, api, _) = service(api);
    let leaks = |v: &Value| v.to_string().contains(HOOK);

    let got = svc.get(k, UUID, false).await.unwrap();
    assert_eq!(got["HandlePath"], json!("/api/webhook/<set>*"));
    assert!(!leaks(&svc.get(k, UUID, true).await.unwrap()));
    let page = svc.search(k, &SearchOptions::default()).await.unwrap();
    assert_eq!(page.rows[0]["HandlePath"], json!("/api/webhook/<set>*"));
    assert!(!leaks(&serde_json::to_value(&page).unwrap()));
    let raw = svc.api_get(&format!("caddy/reverse_proxy/get_handle/{UUID}"), &Map::new()).await.unwrap();
    assert!(!leaks(&raw), "{raw}");
    let found = svc.api_search("caddy/reverse_proxy/search_handle", &SearchOptions::default(), &Map::new()).await;
    assert!(!leaks(&serde_json::to_value(found.unwrap()).unwrap()));

    // dry_run : même valeur → changement signalé quand même, avant et après masqués
    let same = svc.update(k, UUID, obj(json!({"HandlePath": path})), true, &yes()).await.unwrap();
    assert_eq!(same.changes.len(), 1, "pas d'oracle d'égalité sur un identifiant masqué");
    let other = svc.update(k, UUID, obj(json!({"HandlePath": "/api/webhook/other-id"})), true, &yes()).await.unwrap();
    let shown = serde_json::to_string(&other.changes).unwrap();
    assert!(!shown.contains(HOOK) && !shown.contains("other-id"), "{shown}");

    // valeur lue (masquée) renvoyée telle quelle : refus, rien n'est envoyé
    let err = svc.update(k, UUID, obj(json!({"HandlePath": "/api/webhook/<set>*"})), false, &yes()).await.unwrap_err();
    assert!(matches!(&err, ServiceError::InvalidInput(m) if m.contains("partie masquée")), "{err}");
    assert!(api.paths().iter().all(|p| !p.starts_with("POST caddy/reverse_proxy/set_handle")));
}
