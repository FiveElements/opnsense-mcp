//! Détection des échecs dans des réponses HTTP 200 (P3).
//!
//! OPNsense renvoie souvent `200 OK` avec `{"result":"failed","validations":{...}}`.
use std::collections::BTreeMap;

use serde_json::Value;

use super::{ApiError, client::agent_message};

/// Champs portant un message d'échec global, par ordre de préférence.
const MESSAGE_FIELDS: &[&str] = &["status_msg", "message", "errorMessage", "errorTitle"];

/// Valide une réponse JSON : `Err(Rejected)` si elle décrit un échec.
pub fn check(value: &Value) -> Result<(), ApiError> {
    let Some(obj) = value.as_object() else { return Ok(()) };

    let mut validations = obj.get("validations").map(flatten_validations).unwrap_or_default();
    let result = obj.get("result").and_then(Value::as_str).map(str::to_ascii_lowercase);
    let status = obj.get("status").and_then(Value::as_str).map(str::to_ascii_lowercase);

    // `service_not_enabled` : refus de ZeroTier (toggle, delete) quand le service est désactivé, rien n'est modifié.
    let failed_result = matches!(result.as_deref(), Some("failed" | "error" | "service_not_enabled"));
    let failed_status = matches!(status.as_deref(), Some("failed"));
    // ZeroTier (`NetworkController::setAction`) remplit `validation` au singulier et laisse `validations` vide. Lu
    // seulement sur un échec déclaré : `validation` est aussi le nom d'un modèle (enveloppe du get ACME).
    if failed_result || failed_status {
        for (k, v) in obj.get("validation").map(flatten_validations).unwrap_or_default() {
            validations.entry(k).or_insert(v);
        }
    }

    if failed_result || failed_status || !validations.is_empty() {
        let mut validations = validations;
        // Message global éventuel (status_msg, message, errorTitle) : seule explication fournie par certains contrôleurs.
        if let Some(msg) =
            MESSAGE_FIELDS.iter().find_map(|f| obj.get(*f).and_then(Value::as_str)).filter(|m| !m.trim().is_empty())
        {
            validations.entry("_message".into()).or_insert_with(|| msg.to_owned());
        }
        // Chaque message est masqué puis tronqué : OPNsense peut y recopier une valeur soumise (renvoyée à l'agent).
        let validations = validations.into_iter().map(|(k, v)| (k, agent_message(&v))).collect();
        return Err(ApiError::Rejected { result: result.or(status).unwrap_or_else(|| "failed".into()), validations });
    }
    Ok(())
}

/// Réponse HTTP 200 d'un `apply` ou d'un `reconfigure` (déjà passée par [`check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyAnswer {
    /// Fait (texte de `status` ou `result`).
    Done(String),
    /// Échec annoncé par OPNsense.
    Failed(String),
    /// configd n'a rien répondu en 120 s (ou est injoignable) : la commande tourne peut-être encore.
    Unknown(String),
}

/// Lit `status`, sinon `result`. Relevé des contrôleurs d'OPNsense 26.7.11 : un succès est toujours `ok` ou `OK`
/// (retours ligne compris quand la sortie de configd est rendue telle quelle : `firewall/filter/apply`,
/// `unbound/service/dnsbl`, `proxy/acl/apply`) ; un script en échec donne `error (1)`, `Error (1)` ou `error reloading
/// routes (Error (1))` ; `Backend::configdRun` rend une chaîne vide après son délai de 120 s, seule ou entre
/// parenthèses. Une réponse sans aucun des deux champs n'annonce pas d'échec.
pub fn apply_answer(resp: &Value) -> ApplyAnswer {
    let Some(answer) = resp.get("status").or_else(|| resp.get("result")) else {
        return ApplyAnswer::Done("ok".into());
    };
    let text = answer.as_str().unwrap_or_default().trim();
    if text.eq_ignore_ascii_case("ok") {
        ApplyAnswer::Done(text.to_owned())
    } else if text.is_empty() || text.ends_with("()") {
        ApplyAnswer::Unknown(text.to_owned())
    } else {
        ApplyAnswer::Failed(text.to_owned())
    }
}

/// Les validations peuvent être une chaîne, une liste ou un objet imbriqué : on les aplatit.
fn flatten_validations(v: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    collect(v, String::new(), &mut out);
    out
}

fn collect(v: &Value, prefix: String, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                let key = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                collect(child, key, out);
            }
        }
        Value::Array(items) => {
            let text: Vec<String> = items.iter().map(scalar_text).collect();
            if !text.is_empty() {
                out.insert(key_or_general(prefix), text.join(" | "));
            }
        }
        Value::Null => {}
        other => {
            out.insert(key_or_general(prefix), scalar_text(other));
        }
    }
}

fn key_or_general(prefix: String) -> String {
    if prefix.is_empty() { "_general".into() } else { prefix }
}

fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn long_messages_are_truncated() {
        let long = "v".repeat(2000);
        let Err(ApiError::Rejected { validations, .. }) =
            check(&json!({"result": "failed", "validations": {"a": long}, "message": long}))
        else {
            panic!("échec attendu")
        };
        assert!(validations.values().all(|m| m.chars().count() < 300), "{validations:?}");
    }

    /// Une clé coupée par la troncature n'aurait plus la forme reconnue par le masquage : elle est masquée avant.
    #[test]
    fn secrets_are_masked_before_truncation() {
        let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let msg = format!("{} {key} invalide", "x".repeat(210));
        let err = check(&json!({"result": "failed", "validations": {"a": msg}})).unwrap_err();
        assert!(!err.to_string().contains(&key[..10]) && err.to_string().contains("<set>"), "{err}");
    }

    #[test]
    fn success_responses_pass() {
        for ok in [
            json!({"result": "saved", "uuid": "1"}),
            json!({"status": "ok"}),
            json!({"rows": [], "total": 0}),
            json!([]),
            json!({"status": "running"}),
            json!({"validations": {}}),
        ] {
            assert!(check(&ok).is_ok(), "{ok}");
        }
    }

    /// Toutes les formes de réponse des applies du registre (source 26.7.11).
    #[test]
    fn apply_answers_of_opnsense() {
        for ok in [
            json!({"status": "ok"}),
            json!({"status": "OK"}),
            json!({"status": "OK\n\n"}),
            json!({"result": "ok"}),
            json!({}),
            json!([]),
        ] {
            assert!(matches!(apply_answer(&ok), ApplyAnswer::Done(_)), "{ok}");
        }
        for failed in [
            json!({"status": "error (1)"}),
            json!({"status": "Error (99)\n\n"}),
            json!({"status": "error reloading routes (Error (1))"}),
            json!({"status": "error installing ids rules (Error (1))"}),
            json!({"status": "error"}),
            json!({"status": "action not allowed or missing"}),
            json!({"result": "error (1)"}),
        ] {
            assert!(matches!(apply_answer(&failed), ApplyAnswer::Failed(_)), "{failed}");
        }
        for unknown in [json!({"status": ""}), json!({"status": null}), json!({"status": "error reloading ipfw ()"})] {
            assert!(matches!(apply_answer(&unknown), ApplyAnswer::Unknown(_)), "{unknown}");
        }
    }

    #[test]
    fn failed_result_carries_validations() {
        let resp = json!({
            "result": "failed",
            "validations": {"reservation.hw_address": "Invalid MAC address.", "reservation.ip_address": ["In use", "Outside subnet"]}
        });
        let err = check(&resp).unwrap_err();
        let ApiError::Rejected { result, validations } = &err else { panic!("{err:?}") };
        assert_eq!(result, "failed");
        assert_eq!(validations["reservation.hw_address"], "Invalid MAC address.");
        assert_eq!(validations["reservation.ip_address"], "In use | Outside subnet");
        let msg = err.to_string();
        assert!(msg.contains("reservation.hw_address: Invalid MAC address."), "{msg}");
    }

    #[test]
    fn validations_without_result_are_failures() {
        let err = check(&json!({"validations": {"alias.name": "exists"}})).unwrap_err();
        assert!(matches!(err, ApiError::Rejected { .. }));
    }

    #[test]
    fn failure_keeps_global_message() {
        let err = check(&json!({"status": "failed", "status_msg": "template error"})).unwrap_err();
        let ApiError::Rejected { validations, .. } = &err else { panic!("{err:?}") };
        assert_eq!(validations["_message"], "template error");
        assert!(err.to_string().contains("template error"));
        // pas de message parasite sur un succès
        assert!(check(&json!({"result": "saved", "message": "ok"})).is_ok());
    }

    #[test]
    fn singular_validation_is_read_too() {
        let resp = json!({
            "result": "failed",
            "validations": [],
            "validation": {"network.networkId": "Network ID must be 16 hexadecimal characters"}
        });
        let ApiError::Rejected { validations, .. } = check(&resp).unwrap_err() else { panic!("refus attendu") };
        assert_eq!(validations["network.networkId"], "Network ID must be 16 hexadecimal characters");
        // sans échec déclaré, `validation` est une enveloppe de modèle (get ACME), pas une erreur
        assert!(check(&json!({"validation": {"name": "dns", "enabled": "1"}})).is_ok());
        assert!(check(&json!({"result": "saved", "validation": {"x": "y"}})).is_ok());
    }

    #[test]
    fn failed_status_is_failure() {
        assert!(check(&json!({"status": "failed", "message": "x"})).is_err());
        assert!(check(&json!({"result": "Error"})).is_err());
        assert!(check(&json!({"result": "service_not_enabled"})).is_err(), "ZeroTier désactivé");
    }
}
