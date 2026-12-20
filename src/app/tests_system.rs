//! Domaine système de bout en bout sur un faux OPNsense : chaque kind (search, get, create en dry_run avec diff,
//! update, delete confirmé, toggle, apply), kinds « settings », sauvegardes, firmware et diagnostics.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use pretty_assertions::assert_eq;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::{
        actions::ActionRisk,
        kinds::{Apply, KindId, Risk, ToggleMode},
        overrides,
    },
    opnsense::fake::FakeApi,
};

const XML: &str = "<?xml version=\"1.0\"?><opnsense></opnsense>";
const UUID: &str = "11111111-2222-3333-4444-555555555555";
const SYSTEM_MODULES: &[&str] = &[
    "interfaces",
    "routes",
    "routing",
    "cron",
    "syslog",
    "monit",
    "trust",
    "core",
    "dyndns",
    "wol",
    "captiveportal",
    "ids",
    "trafficshaper",
    "diagnostics",
    "hostdiscovery",
];

struct Human {
    answer: Confirmation,
    asked: Mutex<Vec<String>>,
}

impl Human {
    fn says(answer: Confirmation) -> Self {
        Self { answer, asked: Mutex::new(vec![]) }
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl Confirmer for Human {
    async fn confirm(&self, message: &str) -> Confirmation {
        self.asked.lock().unwrap().push(message.into());
        self.answer.clone()
    }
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

fn system_kinds() -> Vec<KindId> {
    KindId::all().filter(|k| SYSTEM_MODULES.contains(&k.spec().module.as_str())).collect()
}

fn posts(api: &FakeApi) -> Vec<String> {
    api.paths().into_iter().filter(|p| p.starts_with("POST")).collect()
}

/// Faux OPNsense pour un kind CRUD : recherche, lecture (avec un secret), set, del, toggle, apply.
fn crud_api(k: KindId) -> FakeApi {
    let s = k.spec();
    let crud = s.crud.as_ref().unwrap();
    let base = format!("{}/{}", s.module, s.controller);
    let mut api = FakeApi::new().on(
        &format!("{base}/{}/{UUID}", crud.get),
        json!({ crud.body_key.as_str(): {"description": "old", "enabled": "1", "password": "hunter2"} }),
    );
    if let Some(search) = &s.search_command {
        api = api.on(
            &format!("{base}/{search}"),
            json!({"rows": [{"uuid": UUID, "description": "old", "password": "hunter2"}], "total": 1}),
        );
    }
    for (cmd, resp) in [(&crud.set, json!({"result": "saved"})), (&crud.del, json!({"result": "deleted"}))] {
        if let Some(c) = cmd {
            api = api.on(&format!("{base}/{c}/{UUID}"), resp);
        }
    }
    if let Some(t) = &crud.toggle {
        api = api.on(&format!("{base}/{}/{UUID}/0", t.command), json!({"result": "Disabled", "changed": true}));
    }
    if let Some(add) = &crud.add {
        api = api.on(&format!("{base}/{add}"), json!({"result": "saved", "uuid": UUID}));
    }
    if let Apply::Reconfigure(e) = &s.apply {
        api = api.on(&e.to_string(), json!({"status": "ok"}));
    }
    api
}

#[tokio::test]
async fn every_system_kind_round_trips() {
    let kinds: Vec<KindId> =
        system_kinds().into_iter().filter(|k| k.spec().crud.is_some() && !k.spec().singleton).collect();
    assert!(kinds.len() >= 30, "{}", kinds.len());
    for k in kinds {
        let s = k.spec();
        let crud = s.crud.as_ref().unwrap();
        let (svc, api, backups) = service(crud_api(k));
        let human = Human::says(Confirmation::Approved);

        // search : secrets masqués
        if s.search_command.is_some() {
            let page = svc.search(k, &SearchOptions::default()).await.unwrap();
            assert_eq!(page.rows[0]["password"], "<set>", "{k}");
            assert_eq!(api.calls().last().unwrap().body.as_ref().unwrap()["rowCount"], 50, "{k}");
        }
        // get : secrets masqués
        let item = svc.get(k, UUID, false).await.unwrap();
        assert_eq!(item["description"], "old", "{k}");
        assert_eq!(item["password"], "<set>", "{k}");
        assert!(!item.to_string().contains("hunter2"), "{k}");

        // create en dry_run : diff, aucun appel
        if crud.add.is_some() {
            let before = api.calls().len();
            let out = svc.create(k, obj(json!({"description": "new", "password": "pw"})), true, &human).await.unwrap();
            assert!(out.dry_run, "{k}");
            assert_eq!(out.changes.len(), 2, "{k}");
            assert!(out.changes.iter().any(|c| c.field == "password" && !c.after.contains("pw")), "{k}");
            assert_eq!(api.calls().len(), before, "{k} : dry_run sans appel");
        }

        // update : diff, confirmation si critical_writes, sauvegarde puis set enveloppé
        let asked = human.asked().len();
        let out = svc.update(k, UUID, obj(json!({"description": "new"})), false, &human).await.unwrap();
        assert_eq!(out.changes.len(), 1, "{k}");
        assert_eq!(human.asked().len(), asked + usize::from(s.critical_writes), "{k}");
        let set = api
            .calls()
            .into_iter()
            .rev()
            .find(|c| c.path.ends_with(&format!("{}/{UUID}", crud.set.as_deref().unwrap())))
            .unwrap();
        assert_eq!(set.body.as_ref().unwrap()[crud.body_key.as_str()]["description"], "new", "{k}");
        assert!(out.backup.is_some(), "{k}");

        // toggle : désactiver demande toujours une confirmation
        if let Some(t) = &crud.toggle {
            assert_eq!(t.mode, ToggleMode::Target, "{k}");
            let asked = human.asked().len();
            svc.toggle(k, UUID, Some(false), &human).await.unwrap();
            assert_eq!(human.asked().len(), asked + 1, "{k}");
        }

        // delete : toujours confirmé
        let asked = human.asked().len();
        let out = svc.delete(k, UUID, &human).await.unwrap();
        assert_eq!(out.action, "delete", "{k}");
        assert_eq!(human.asked().len(), asked + 1, "{k}");
        assert!(human.asked().last().unwrap().contains("Supprimer"), "{k}");
        // la collection relue avant l'apply ne contient plus l'objet supprimé (sinon refus pour dérive)
        if let Some(search) = &s.search_command {
            api.set(&format!("{}/{}/{search}", s.module, s.controller), json!({"rows": [], "total": 0}));
        }

        // apply : confirmé (renforcé pour les modules critiques) ; rien à appliquer pour trust et wol
        let asked = human.asked().len();
        match &s.apply {
            Apply::Reconfigure(e) => {
                let out = svc.apply(k, &human).await.unwrap();
                assert_eq!(out.status, "applied", "{k}");
                assert_eq!(posts(&api).last().unwrap(), &format!("POST {e}"), "{k}");
                let msg = human.asked().last().unwrap().clone();
                assert_eq!(human.asked().len(), asked + 1, "{k}");
                assert_eq!(msg.contains("OPÉRATION CRITIQUE"), s.apply_risk == Risk::Critical, "{k} : {msg}");
            }
            _ => assert!(matches!(svc.apply(k, &human).await, Err(ServiceError::InvalidInput(_))), "{k}"),
        }
        assert!(!backups.stored.lock().unwrap().is_empty(), "{k}");
        assert!(!format!("{:?}", api.calls()).contains("<set>"), "{k} : jamais de masque renvoyé à OPNsense");
    }
}

#[tokio::test]
async fn critical_writes_declined_touch_nothing() {
    for k in ["interfaces.vlan", "routes.static", "routing.gateway", "trust.cert", "core.tunable"] {
        let k = KindId::of(k);
        let (svc, api, backups) = service(crud_api(k));
        let no = Human::says(Confirmation::Declined);
        let err = svc.update(k, UUID, obj(json!({"description": "x"})), false, &no).await.unwrap_err();
        assert!(matches!(err, ServiceError::Declined), "{k}");
        assert!(matches!(svc.delete(k, UUID, &no).await, Err(ServiceError::Declined)), "{k}");
        assert!(posts(&api).is_empty(), "{k}");
        assert!(backups.stored.lock().unwrap().is_empty(), "{k}");
        // MRTR : premier tour différé, rien n'est modifié
        let later = Human::says(Confirmation::Deferred);
        assert!(matches!(
            svc.apply(k, &later).await,
            Err(ServiceError::ConfirmationPending) | Err(ServiceError::InvalidInput(_))
        ));
        assert!(posts(&api).is_empty(), "{k}");
    }
}

#[tokio::test]
async fn cron_update_keeps_command_and_parameters() {
    let api = FakeApi::new()
        .on(
            &format!("cron/settings/get_job/{UUID}"),
            json!({"job": {"origin": "IDS", "command": {"ids.update": {"value": "Update IDS", "selected": 1}}, "parameters": "", "description": "ids"}}),
        )
        .on(&format!("cron/settings/set_job/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api);
    svc.update(KindId::of("cron.job"), UUID, obj(json!({"hours": "3"})), false, &Human::says(Confirmation::Approved))
        .await
        .unwrap();
    assert_eq!(
        api.calls().last().unwrap().body,
        Some(json!({"job": {"hours": "3", "command": "ids.update", "parameters": ""}}))
    );
}

#[tokio::test]
async fn read_only_system_kinds_search_and_refuse_writes() {
    for (k, path) in [
        ("interfaces.overview", "interfaces/overview/interfaces_info"),
        ("ids.rule", "ids/settings/search_installed_rules"),
        ("ids.alert", "ids/service/query_alerts"),
    ] {
        let api = FakeApi::new().on(path, json!({"rows": [{"sid": 1, "msg": "m"}], "total": 1}));
        let (svc, api, _) = service(api);
        let k = KindId::of(k);
        let page = svc.search(k, &SearchOptions::default()).await.unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(api.calls()[0].body.as_ref().unwrap()["rowCount"], 50);
        assert!(matches!(svc.get(k, UUID, false).await, Err(ServiceError::ReadOnlyKind(_))));
        let human = Human::says(Confirmation::Approved);
        assert!(svc.create(k, obj(json!({"a": "b"})), false, &human).await.is_err());
        assert!(svc.delete(k, UUID, &human).await.is_err());
        assert!(human.asked().is_empty());
        assert_eq!(api.calls().len(), 1);
    }
}

// ---------- kinds « settings » ----------

fn settings_api(k: KindId) -> FakeApi {
    let s = k.spec();
    let crud = s.crud.as_ref().unwrap();
    let base = format!("{}/{}", s.module, s.controller);
    let mut api = FakeApi::new()
        .on(
            &format!("{base}/get"),
            json!({ crud.body_key.as_str(): {
                "general": {
                    "enabled": "1",
                    "password": "hunter2",
                    "mode": {"a": {"value": "A", "selected": 1}, "b": {"value": "B", "selected": 0}}
                },
                "items": {"item": {UUID: {"name": "x"}}}
            }, "duids": {"x": "y"}}),
        )
        .on(&format!("{base}/set"), json!({"result": "saved"}));
    if let Apply::Reconfigure(e) = &s.apply {
        api = api.on(&e.to_string(), json!({"status": "ok"}));
    }
    api
}

#[tokio::test]
async fn every_settings_kind_reads_diffs_confirms_and_applies() {
    let kinds: Vec<KindId> = overrides::all_settings().map(|s| KindId::of(s.id)).collect();
    assert!(kinds.len() >= 8);
    for k in kinds {
        let s = k.spec();
        let crud = s.crud.as_ref().unwrap();
        let (svc, api, backups) = service(settings_api(k));
        let human = Human::says(Confirmation::Approved);

        // lecture : champs pointés, selects aplatis, secrets masqués, collections résumées
        let got = svc.get(k, "", false).await.unwrap();
        assert_eq!(got["fields"]["general.enabled"], "1", "{k}");
        assert_eq!(got["fields"]["general.mode"], "a", "{k}");
        assert_eq!(got["fields"]["general.password"], "<set>", "{k}");
        assert_eq!(got["collections"]["items.item"], 1, "{k}");
        assert!(!got.to_string().contains("hunter2"), "{k}");
        let raw = svc.get(k, "", true).await.unwrap();
        assert!(raw["fields"]["items"].get("item").is_none(), "{k} : collections hors forme brute");
        assert!(matches!(svc.get(k, UUID, false).await, Err(ServiceError::InvalidInput(_))), "{k}");

        // dry_run : diff sans écriture ni confirmation
        let before = api.calls().len();
        let out =
            svc.update(k, "", obj(json!({"general.enabled": false, "general.mode": "a"})), true, &human).await.unwrap();
        assert_eq!(out.changes.len(), 1, "{k}");
        assert_eq!(out.changes[0].before.as_deref(), Some("1"), "{k}");
        assert_eq!(out.changes[0].after, "0", "{k}");
        assert!(human.asked().is_empty(), "{k}");
        assert!(posts(&api).is_empty(), "{k}");
        assert_eq!(api.calls().len(), before + 1, "{k}");

        // clé inconnue ou dans une collection : refus (setNodes créerait un élément)
        for bad in ["general.nope", "items.item.x", "items"] {
            let err = svc.update(k, "", obj(json!({ bad: "1" })), false, &human).await.unwrap_err();
            assert!(matches!(err, ServiceError::InvalidInput(_)), "{k} {bad}");
        }
        assert!(posts(&api).is_empty() && human.asked().is_empty(), "{k}");

        // refus de l'humain : rien d'écrit
        let no = Human::says(Confirmation::Declined);
        let err = svc.update(k, "", obj(json!({"general.enabled": "0"})), false, &no).await.unwrap_err();
        assert!(matches!(err, ServiceError::Declined), "{k}");
        assert!(posts(&api).is_empty() && backups.stored.lock().unwrap().is_empty(), "{k}");

        // accord : confirmation avec le diff, sauvegarde, set partiel imbriqué
        let out = svc
            .update(k, "", obj(json!({"general.enabled": "0", "general.password": "n3wpass"})), false, &human)
            .await
            .unwrap();
        let msg = human.asked()[0].clone();
        assert!(msg.contains("general.enabled : «1» → «0»"), "{k} : {msg}");
        assert!(!msg.contains("n3wpass") && !msg.contains("hunter2"), "{k} : {msg}");
        assert!(out.backup.is_some() && out.next_step.contains("apply"), "{k}");
        assert_eq!(
            api.calls().last().unwrap().body,
            Some(json!({ crud.body_key.as_str(): {"general": {"enabled": "0", "password": "n3wpass"}} })),
            "{k}"
        );
        assert!(!serde_json::to_string(&out).unwrap().contains("n3wpass"), "{k}");

        // apply confirmé
        let out = svc.apply(k, &human).await.unwrap();
        assert_eq!(out.status, "applied", "{k}");
        assert_eq!(human.asked().len(), 2, "{k}");

        // pas de recherche, création, suppression ni toggle
        assert!(svc.search(k, &SearchOptions::default()).await.is_err(), "{k}");
        assert!(svc.create(k, obj(json!({"a": "b"})), false, &human).await.is_err(), "{k}");
        assert!(svc.delete(k, "", &human).await.is_err(), "{k}");
        assert!(svc.toggle(k, UUID, None, &human).await.is_err(), "{k}");
        assert_eq!(human.asked().len(), 2, "{k}");
    }
}

#[tokio::test]
async fn settings_require_write_permission_but_not_for_dry_run() {
    let k = KindId::of("syslog.settings");
    let api = Arc::new(settings_api(k).on("core/backup/download/this", json!(XML)));
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: false, redact_pubkeys: false },
    );
    let human = Human::says(Confirmation::Approved);
    assert!(svc.update(k, "", obj(json!({"general.enabled": "0"})), true, &human).await.is_ok());
    let err = svc.update(k, "", obj(json!({"general.enabled": "0"})), false, &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::WritesDisabled));
    assert!(human.asked().is_empty());
}

/// Réglages et changeset : empreinte des champs avant l'écriture, pre-image limitée aux champs modifiés,
/// restaurée par rollback_pending (set partiel sans uuid) ; une modification extérieure refuse l'apply.
#[tokio::test]
async fn settings_update_is_journaled_and_can_be_restored() {
    let k = KindId::of("syslog.settings");
    let s = k.spec();
    let key = s.crud.as_ref().unwrap().body_key.clone();
    let (svc, api, backups) = service(settings_api(k));
    let human = Human::says(Confirmation::Approved);
    svc.update(k, "", obj(json!({"general.enabled": "0"})), false, &human).await.unwrap();
    assert_eq!(backups.pinned.lock().unwrap().len(), 1, "sauvegarde de référence protégée");
    let out = svc.rollback_pending(k, &human).await.unwrap();
    assert_eq!(out.status, "not_loaded", "{out:?}");
    let restore = api.calls().into_iter().rfind(|c| c.path == format!("{}/{}/set", s.module, s.controller));
    assert_eq!(
        restore.unwrap().body,
        Some(json!({ key.as_str(): {"general": {"enabled": "1"}} })),
        "seuls les champs modifiés sont restaurés"
    );
    assert!(backups.pinned.lock().unwrap().is_empty(), "changeset fermé");

    // dérive : un autre compte change un autre champ entre l'écriture et l'apply
    let (svc, api, _) = service(settings_api(k));
    svc.update(k, "", obj(json!({"general.enabled": "0"})), false, &human).await.unwrap();
    api.set(
        &format!("{}/{}/get", s.module, s.controller),
        json!({ key.as_str(): {"general": {"enabled": "0", "password": "autre", "mode": "b"}} }),
    );
    let err = svc.apply(k, &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::Stale { .. }), "{err}");
}

/// Confirmation pendant laquelle un tiers modifie l'objet lu (réponse de `get` remplacée).
struct Meanwhile(Arc<FakeApi>, String, Value);

#[async_trait]
impl Confirmer for Meanwhile {
    async fn confirm(&self, _message: &str) -> Confirmation {
        self.0.set(&self.1, self.2.clone());
        Confirmation::Approved
    }
}

/// Modification et réglages confirmés : l'objet relu après la question doit être celui montré, sinon rien n'est
/// écrit (champs réinjectés et pre-image périmés).
#[tokio::test]
async fn confirmed_update_and_settings_recheck_after_the_question() {
    let get = format!("cron/settings/get_job/{UUID}");
    let api = FakeApi::new()
        .on(&get, json!({"job": {"origin": "", "command": "x", "parameters": "a", "description": "job"}}))
        .on(&format!("cron/settings/set_job/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api);
    let gui = Meanwhile(
        api.clone(),
        get,
        json!({"job": {"origin": "", "command": "x", "parameters": "b", "description": "job"}}),
    );
    let err = svc.update(KindId::of("cron.job"), UUID, obj(json!({"hours": "3"})), false, &gui).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConcurrentModification { .. }), "{err}");
    assert!(posts(&api).iter().all(|p| !p.contains("set_job")), "rien n'est écrit");

    let k = KindId::of("syslog.settings");
    let s = k.spec();
    let key = s.crud.as_ref().unwrap().body_key.clone();
    let (svc, api, backups) = service(settings_api(k));
    let gui = Meanwhile(
        api.clone(),
        format!("{}/{}/get", s.module, s.controller),
        json!({ key.as_str(): {"general": {"enabled": "1", "password": "hunter2", "mode": "b"}} }),
    );
    let err = svc.update(k, "", obj(json!({"general.enabled": "0"})), false, &gui).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConcurrentModification { .. }), "{err}");
    assert!(posts(&api).iter().all(|p| !p.ends_with("/set")), "rien n'est écrit");
    assert!(backups.stored.lock().unwrap().is_empty());
}

// ---------- sauvegardes, firmware, diagnostics, trust ----------

#[tokio::test]
async fn backups_list_and_masked_diff_are_readable_but_not_downloads() {
    let api = FakeApi::new()
        .on(
            "core/backup/backups/this",
            json!({"items": [{"time": "1797673979.33", "description": "/api/x made changes", "username": "root", "filesize": 1, "id": "config-1.xml"}]}),
        )
        .on(
            "core/backup/diff/this/config-1.xml/config-2.xml",
            json!({"items": ["-  &lt;password&gt;hunter2&lt;/password&gt;", "+  &lt;password&gt;s3cret&lt;/password&gt;", " &lt;hostname&gt;fw&lt;/hostname&gt;", " &lt;revision&gt;", "-  &lt;user_apitoken&gt;APITOKENSECRET&lt;/user_apitoken&gt;", " &lt;/revision&gt;"]}),
        );
    let (svc, api, _) = service(api);
    let list = svc.api_get("core/backup/backups/this", &Map::new()).await.unwrap();
    assert_eq!(list["items"][0]["id"], "config-1.xml");
    let diff = svc.api_get("core/backup/diff/this/config-1.xml/config-2.xml", &Map::new()).await.unwrap();
    assert_eq!(
        diff["items"],
        json!(["-  <password><set></password>", "+  <password><set></password>", " <hostname>fw</hostname>"])
    );
    assert!(!diff.to_string().contains("hunter2") && !diff.to_string().contains("s3cret"));
    assert!(!diff.to_string().contains("APITOKENSECRET"), "jeton d'API du bloc <revision> retiré");
    for refused in ["core/backup/download/this", "core/backup/delete_backup/config-1.xml"] {
        assert!(svc.api_get(refused, &Map::new()).await.is_err(), "{refused}");
    }
    assert_eq!(api.calls().len(), 2);
}

#[tokio::test]
async fn backup_restore_is_critical_and_needs_the_human() {
    let api = FakeApi::new().on("core/backup/revert_backup/config-1.xml", json!({"status": "reverted"}));
    let (svc, api, _) = service(api);
    let no = Human::says(Confirmation::Declined);
    let err = svc.action("core/backup/revert_backup/config-1.xml", None, false, &no).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert!(no.asked()[0].starts_with("ACTION CRITIQUE"), "{}", no.asked()[0]);
    assert!(api.calls().is_empty());
    let out = svc
        .action("core/backup/revert_backup/config-1.xml", None, false, &Human::says(Confirmation::Approved))
        .await
        .unwrap();
    assert_eq!(out.risk, ActionRisk::Critical);
    assert!(out.backup.is_some(), "sauvegarde avant restauration");
}

#[tokio::test]
async fn firmware_reads_are_free_updates_and_reboot_are_critical() {
    let api = FakeApi::new()
        .on("core/firmware/check", json!({"status": "ok", "msg_uuid": "m"}))
        .on("core/firmware/status", json!({"status": "none", "updates": []}))
        .on("core/firmware/changelog/26.7.11", json!({"html": "x"}))
        .on("core/firmware/upgradestatus", json!({"status": "done"}));
    let (svc, api, _) = service(firmware_fakes(api, ""));
    let nobody = Human::says(Confirmation::Declined);
    for p in ["core/firmware/check", "core/firmware/status", "core/firmware/changelog/26.7.11"] {
        let out = svc.action(p, None, false, &nobody).await.unwrap();
        assert_eq!(out.risk, ActionRisk::None, "{p}");
    }
    assert!(nobody.asked().is_empty());
    svc.api_get("core/firmware/info", &Map::new()).await.unwrap();
    svc.api_get("core/firmware/upgradestatus", &Map::new()).await.unwrap();
    for p in ["core/firmware/update", "core/firmware/upgrade", "core/firmware/reboot", "core/system/reboot"] {
        let err = svc.action(p, None, false, &nobody).await.unwrap_err();
        assert!(matches!(err, ServiceError::Declined), "{p}");
        assert!(nobody.asked().last().unwrap().starts_with("ACTION CRITIQUE"), "{p}");
    }
    assert!(svc.action("core/firmware/poweroff", None, false, &nobody).await.is_err());
    assert!(posts(&api).iter().all(|p| !p.contains("update") && !p.contains("upgrade") && !p.contains("reboot")));
}

#[tokio::test]
async fn system_diagnostics_are_plain_reads() {
    let paths = [
        "diagnostics/activity/get_activity",
        "diagnostics/system/memory",
        "diagnostics/system/system_disk",
        "diagnostics/system/system_temperature",
        "diagnostics/system/system_resources",
        "routes/gateway/status",
        "interfaces/overview/interfaces_info",
        "syslog/service/stats",
        "monit/status/get",
        "trust/ca/ca_list",
    ];
    let api = paths.iter().fold(FakeApi::new(), |a, p| a.on(p, json!({"ok": 1, "secret": "x"})));
    let (svc, api, _) = service(api);
    for p in paths {
        let v = svc.api_get(p, &Map::new()).await.unwrap();
        assert_eq!(v["secret"], "<set>", "{p}");
    }
    assert_eq!(api.calls().len(), paths.len());
}

#[tokio::test]
async fn private_keys_are_never_exported() {
    let api = FakeApi::new().on(
        &format!("trust/cert/get/{UUID}"),
        json!({"cert": {
            "descr": "webgui",
            "crt_payload": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "prv_payload": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
            "prv": "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t"
        }}),
    );
    let (svc, api, _) = service(api);
    let cert = svc.get(KindId::of("trust.cert"), UUID, false).await.unwrap();
    assert_eq!(cert["prv_payload"], "<set>");
    assert_eq!(cert["prv"], "<set>");
    assert!(!cert.to_string().contains("MIIE"));
    let yes = Human::says(Confirmation::Approved);
    for p in [format!("trust/cert/generate_file/{UUID}/prv"), format!("trust/ca/generate_file/{UUID}/pkcs12")] {
        let err = svc.action(&p, None, false, &yes).await.unwrap_err();
        assert!(err.to_string().contains("jamais"), "{p}: {err}");
        assert!(svc.api_get(&p, &Map::new()).await.is_err());
    }
    assert!(yes.asked().is_empty());
    assert_eq!(api.calls().len(), 1);
}

/// Lectures courtes de la vue réduite de `core/firmware/info`.
fn firmware_fakes(api: FakeApi, plugins: &str) -> FakeApi {
    api.on(
        "diagnostics/system/system_information",
        json!({"name": "fw.lan", "versions": ["OPNsense 26.7.11-amd64", "FreeBSD 14.3"], "updates": "x"}),
    )
    .on("core/firmware/running", json!({"status": "ready"}))
    .on(
        "core/firmware/get",
        json!({"firmware": {"mirror": "", "flavour": "", "type": "", "subscription": "ABCD-1234-SECRET", "plugins": plugins}}),
    )
}

/// Audit homelab (point 3) : `core/firmware/info` (> 64 Ko, corrompu par OPNsense, sans pagination) n'est jamais
/// appelé ; la vue réduite pagine les plugins configurés et reste bien en deçà de 64 Ko.
#[tokio::test]
async fn firmware_info_is_a_reduced_paginated_view() {
    let plugins: Vec<String> = (0..2000).map(|i| format!("os-plugin-{i:04}")).collect();
    let (svc, api, _) = service(firmware_fakes(FakeApi::new(), &plugins.join(",")));
    let out = svc.api_get("core/firmware/info", &Map::new()).await.unwrap();
    assert_eq!(out["view"], json!("reduced"));
    assert_eq!(out["product"]["versions"][0], json!("OPNsense 26.7.11-amd64"));
    assert_eq!(out["running"], json!("ready"));
    assert_eq!(out["repository"]["subscription"], json!("<set>"), "clé d'abonnement masquée");
    assert_eq!(out["plugins"]["total"], json!(2000));
    assert_eq!(out["plugins"]["configured"].as_array().unwrap().len(), 50, "50 par défaut");
    assert!(out.to_string().len() < 64 * 1024);
    let next = svc.api_get("core/firmware/info", &obj(json!({"limit": 500, "offset": 1950}))).await.unwrap();
    assert_eq!(next["plugins"]["configured"].as_array().unwrap().len(), 50);
    assert_eq!(next["plugins"]["configured"][0], json!("os-plugin-1950"));
    assert!(next.to_string().len() < 64 * 1024);
    assert!(api.paths().iter().all(|p| !p.contains("core/firmware/info")), "{:?}", api.paths());
    assert!(svc.api_get("core/firmware/info", &obj(json!({"limit": 501}))).await.is_err());
}

/// Audit homelab (point 2) : `ids/service/query_alerts` relit eve.json à chaque page ; pages de 50 lignes au plus,
/// 20 pages au plus, délai de 20 s par page, pour le kind `ids.alert` comme pour `api_search`.
#[tokio::test(start_paused = true)]
async fn ids_alert_search_is_bounded() {
    let rows: Vec<Value> = (0..50).map(|i| json!({"filepos": i, "alert": "ET SCAN", "src_ip": "10.0.0.1"})).collect();
    let api = FakeApi::new().on("ids/service/query_alerts", json!({"rows": rows, "total": 51, "rowCount": 50}));
    let (svc, api, _) = service(api);
    let k = KindId::of("ids.alert");
    let page = svc.search(k, &SearchOptions { rows: Some(500), ..Default::default() }).await.unwrap();
    assert_eq!(page.rows_per_page, 50);
    assert_eq!(page.rows.len(), 50);
    let posts = api.calls().into_iter().filter(|c| c.path == "ids/service/query_alerts").collect::<Vec<_>>();
    assert_eq!(posts.len(), 1, "une seule requête de 50 lignes");
    assert_eq!(posts[0].body.as_ref().unwrap()["rowCount"], json!(50));
    let wide = SearchOptions { rows: Some(200), ..Default::default() };
    assert_eq!(svc.api_search("ids/service/query_alerts", &wide, &Map::new()).await.unwrap().rows_per_page, 50);

    let calls = api.calls().len();
    let err = svc.search(k, &SearchOptions { page: Some(21), ..Default::default() }).await.unwrap_err();
    assert!(matches!(&err, ServiceError::InvalidInput(m) if m.contains("pas de filtre de date")), "{err}");
    let far = SearchOptions { page: Some(21), ..Default::default() };
    let err = svc.api_search("ids/service/query_alerts", &far, &Map::new()).await;
    assert!(matches!(err, Err(ServiceError::InvalidInput(_))));
    assert_eq!(api.calls().len(), calls, "refus avant tout appel");

    // OPNsense lent (gros eve.json, phrase rare) : abandon après 20 s, erreur explicite
    let slow = FakeApi::new()
        .on("ids/service/query_alerts", json!({"rows": [], "total": 0}))
        .slow("ids/service/query_alerts", std::time::Duration::from_secs(600));
    let (svc, _, _) = service(slow);
    let err = svc.search(k, &SearchOptions { phrase: Some("rare".into()), ..Default::default() }).await.unwrap_err();
    assert_eq!(err.code(), "read_timeout");
    assert!(err.to_string().contains("20 s"), "{err}");
    let err = svc.api_search("ids/service/query_alerts", &SearchOptions::default(), &Map::new()).await.unwrap_err();
    assert_eq!(err.code(), "read_timeout");
}

// ---------- issues #2 à #5 : auth, firmware, export de certificat, lectures inoffensives ----------

/// Issue #2 : comptes, groupes et clés d'API lisibles, masqués (graine OTP, clés SSH, hachages, clé d'API réduite
/// à un préfixe) ; écritures, génération de graine OTP et recherche par phrase refusées.
#[tokio::test]
async fn auth_reads_are_masked_and_writes_refused() {
    let key = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3";
    let id = "UVVKRFJFVkdSMGhKU2t0TVRVNVBVRkZTVTFSVlZsZFlXVnBo";
    let api = FakeApi::new()
        .on(
            "auth/user/search",
            json!({"rows": [{"uuid": UUID, "name": "alice", "otp_seed": "JBSWY3DPEHPK3PXP", "authorizedkeys": "ssh-ed25519 AAAAC3NzaC1 alice", "password": "", "is_admin": "1"}], "total": 1}),
        )
        .on(
            &format!("auth/user/get/{UUID}"),
            json!({"user": {"name": "alice", "otp_seed": "JBSWY3DPEHPK3PXP", "otp_uri": "otpauth://totp/alice@fw?secret=JBSWY3DPEHPK3PXP&issuer=OPNsense", "password": "$argon2id$v=19$m=65536$abc", "priv": "page-all"}}),
        )
        .on("auth/user/search_api_key", json!({"rows": [{"username": "root", "key": key, "id": id, "created": "1700000000", "descr": "mcp"}], "total": 1}))
        .on("auth/user_api_key/search", json!({"rows": [{"uuid": id, "username": "root", "key": key, "created": "1700000000", "descr": "mcp"}], "total": 1}))
        .on("auth/group/search", json!({"rows": [{"uuid": UUID, "name": "admins", "member": "0,2000", "priv": "page-all"}], "total": 1}));
    let (svc, api, _) = service(api);
    let opts = SearchOptions::default();
    let users = svc.api_search("auth/user/search", &opts, &Map::new()).await.unwrap();
    assert_eq!(users.rows[0]["name"], "alice");
    assert_eq!(users.rows[0]["otp_seed"], "<set>");
    assert_eq!(users.rows[0]["authorizedkeys"], "<set>");
    let user = svc.api_get(&format!("auth/user/get/{UUID}"), &Map::new()).await.unwrap();
    assert_eq!(user["user"]["otp_uri"], "<set>");
    assert_eq!(user["user"]["password"], "<set>");
    assert!(!user.to_string().contains("JBSWY3DP") && !user.to_string().contains("argon2"));
    for out in [
        svc.api_get("auth/user/search_api_key", &Map::new()).await.unwrap(),
        serde_json::to_value(svc.api_search("auth/user_api_key/search", &opts, &Map::new()).await.unwrap().rows)
            .unwrap(),
    ] {
        let text = out.to_string();
        assert!(text.contains("QUJDRE…") && text.contains("root"), "{text}");
        assert!(!text.contains(key) && !text.contains(id), "{text}");
    }
    let groups = svc.api_search("auth/group/search", &opts, &Map::new()).await.unwrap();
    assert_eq!(groups.rows[0]["name"], "admins");
    // recherche par phrase : oracle sur graines OTP et clés d'API, refusée avant tout appel
    let phrase = SearchOptions { phrase: Some("JB".into()), ..Default::default() };
    let before = api.calls().len();
    assert!(svc.api_search("auth/user/search", &phrase, &Map::new()).await.is_err());
    assert!(svc.api_search("auth/user_api_key/search", &phrase, &Map::new()).await.is_err());
    assert!(svc.api_get("auth/user/search", &obj(json!({"searchPhrase": "JB"}))).await.is_err());
    // écritures, génération de secrets, export : refusés sans appel
    let yes = Human::says(Confirmation::Approved);
    for p in [
        "auth/user/add",
        "auth/user/add_api_key/root",
        "auth/user/set/u",
        "auth/group/del/u",
        "auth/user_api_key/del/u",
        "auth/priv/set_item/page-all",
    ] {
        let err = svc.action(p, None, false, &yes).await.unwrap_err();
        assert!(err.to_string().contains("jamais"), "{p}: {err}");
    }
    for p in ["auth/user/new_otp_seed", "auth/user/download", &format!("auth/user_api_key/get/{id}")] {
        assert!(svc.api_get(p, &Map::new()).await.is_err(), "{p}");
    }
    assert!(yes.asked().is_empty());
    assert_eq!(api.calls().len(), before);
}

/// Issue #3 : lectures du firmware sans confirmation, réponses bornées sous 64 Ko ; effacement du journal refusé.
#[tokio::test]
async fn firmware_reads_are_free_and_bounded() {
    let log = "ligne de mise à jour\n".repeat(10_000);
    let api = FakeApi::new()
        .on("core/firmware/upgradestatus", json!({"status": "running", "log": format!("début\n{log}fin")}))
        .on("core/firmware/log", json!({"status": "ok", "log": "x".repeat(200_000)}))
        .on("core/firmware/getOptions", json!({"mirrors": {"default": "Default"}}));
    let (svc, api, _) = service(firmware_fakes(api, ""));
    let nobody = Human::says(Confirmation::Declined);
    for p in ["core/firmware/get", "core/firmware/running", "core/firmware/getOptions", "core/firmware/info"] {
        let out = svc.api_get(p, &Map::new()).await.unwrap();
        assert!(out.to_string().len() < 64 * 1024, "{p}");
        assert!(!out.to_string().contains("ABCD-1234-SECRET"), "{p}");
    }
    let status = svc.api_get("core/firmware/upgradestatus", &Map::new()).await.unwrap();
    let text = status.to_string();
    assert!(text.len() < 64 * 1024, "{}", text.len());
    assert_eq!(status["truncated"], true);
    assert!(status["log"].as_str().unwrap().ends_with("fin"), "fin du journal gardée");
    let out = svc.action("core/firmware/log", None, false, &nobody).await.unwrap();
    assert_eq!(out.risk, ActionRisk::None);
    assert!(serde_json::to_string(&out).unwrap().len() < 64 * 1024);
    assert!(svc.action("core/firmware/log/1", None, false, &nobody).await.is_err(), "effacement refusé");
    assert!(nobody.asked().is_empty());
    assert!(posts(&api).iter().all(|p| !p.contains("log/1")));
}

/// Issue #4 : export du certificat public sans confirmation ; clé privée refusée à l'entrée et à la sortie.
#[tokio::test]
async fn certificate_export_returns_only_the_public_certificate() {
    let cert = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----\n";
    let api = FakeApi::new()
        .on(&format!("trust/ca/generate_file/{UUID}/crt"), json!({"status": "ok", "descr": "ca", "payload": cert}))
        .on(&format!("trust/cert/generate_file/{UUID}"), json!({"status": "ok", "descr": "web", "payload": cert}))
        .on(
            &format!("trust/cert/generate_file/{UUID}/crt"),
            json!({"status": "ok", "payload": format!("{cert}-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n")}),
        );
    let (svc, api, _) = service(api);
    let nobody = Human::says(Confirmation::Declined);
    for p in [format!("trust/ca/generate_file/{UUID}/crt"), format!("trust/cert/generate_file/{UUID}")] {
        let out = svc.action(&p, None, false, &nobody).await.unwrap();
        assert_eq!(out.risk, ActionRisk::None, "{p}");
        assert_eq!(out.response["payload"], cert, "{p}");
        assert!(out.backup.is_none());
    }
    // OPNsense renverrait une clé avec le certificat : réponse refusée, rien de la clé ne sort
    let err = svc.action(&format!("trust/cert/generate_file/{UUID}/crt"), None, false, &nobody).await.unwrap_err();
    assert!(err.to_string().contains("PRIVATE KEY") && !err.to_string().contains("MIIE"), "{err}");
    let before = api.calls().len();
    for t in ["prv", "pkcs12", "p12", "csr"] {
        let err = svc.action(&format!("trust/cert/generate_file/{UUID}/{t}"), None, false, &nobody).await.unwrap_err();
        assert!(err.to_string().contains("jamais"), "{t}: {err}");
    }
    assert!(
        svc.action(&format!("trust/ca/generate_file/{UUID}/prv"), None, true, &nobody).await.is_err(),
        "dry_run aussi"
    );
    assert_eq!(api.calls().len(), before);
    assert!(nobody.asked().is_empty());
}

/// Issue #5 : lectures inoffensives sans confirmation (api_get), vouchers toujours confirmés.
#[tokio::test]
async fn harmless_reads_skip_confirmation() {
    let dump = "Certificate:\n    Subject: CN=fw\nSHA256 Fingerprint=AB:CD\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let api = FakeApi::new()
        .on("diagnostics/dns/reverse_lookup", json!({"192.0.2.1": "host.example"}))
        .on("trust/cert/user_list", json!({"rows": [{"name": "root"}], "count": 1}))
        .on(&format!("trust/cert/raw_dump/{UUID}"), json!({"stdout": dump, "stderr": ""}))
        .on("captiveportal/voucher/list_providers", json!(["Vouchers"]))
        .on("captiveportal/voucher/list_voucher_groups/Vouchers", json!(["g1"]))
        .on("captiveportal/voucher/list_vouchers/Vouchers/g1", json!([{"username": "abcdef", "state": "unused"}]));
    let (svc, api, _) = service(api);
    let out = svc.api_get("diagnostics/dns/reverse_lookup", &obj(json!({"address": "192.0.2.1"}))).await.unwrap();
    assert_eq!(out["192.0.2.1"], "host.example");
    assert!(svc.api_get("diagnostics/dns/reverse_lookup", &obj(json!({"address": "host; id"}))).await.is_err());
    assert_eq!(svc.api_get("trust/cert/user_list", &Map::new()).await.unwrap()["rows"][0]["name"], "root");
    let raw = svc.api_get(&format!("trust/cert/raw_dump/{UUID}"), &Map::new()).await.unwrap();
    let stdout = raw["stdout"].as_str().unwrap();
    assert!(stdout.contains("Subject: CN=fw") && stdout.contains("<set>") && !stdout.contains("MIIB"), "{stdout}");
    assert_eq!(svc.api_get("captiveportal/voucher/list_providers", &Map::new()).await.unwrap()[0], "Vouchers");
    assert_eq!(svc.api_get("captiveportal/voucher/list_voucher_groups/Vouchers", &Map::new()).await.unwrap()[0], "g1");
    // identifiants des vouchers : api_get refusé, action confirmée
    assert!(svc.api_get("captiveportal/voucher/list_vouchers/Vouchers/g1", &Map::new()).await.is_err());
    let no = Human::says(Confirmation::Declined);
    let err = svc.action("captiveportal/voucher/list_vouchers/Vouchers/g1", None, false, &no).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert_eq!(no.asked().len(), 1);
    assert!(api.paths().iter().all(|p| !p.contains("list_vouchers")));
}
