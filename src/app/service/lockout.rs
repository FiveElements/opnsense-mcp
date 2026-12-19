//! Contrôle anti-lockout avant un rechargement du pare-feu (analyse pure dans [`crate::domain::lockout`]).
//!
//! Lit, sans rien modifier : les interfaces (pour trouver celle qui porte l'adresse de l'API), les groupes
//! d'interfaces, les règles de filtrage (automatiques comprises, dont l'anti-lockout), les port-forwards et le NAT 1:1.
use serde_json::{Map, Value};

use super::{ApplyReport, KindSpec, MAX_ROWS, OpnsenseService, sanitize};
use crate::{
    app::ServiceError,
    domain::{
        kinds::KindId,
        lockout::{self, ApiTarget, Finding, Ruleset, Severity},
    },
    opnsense::ApiPath,
};

/// Règles citées au plus dans un message (confirmation ou refus).
const MAX_LISTED: usize = 5;

/// Longueur maximale d'une règle citée.
const MAX_LINE: usize = 200;

fn listed(findings: &[&Finding]) -> String {
    let clean = |s: String| s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(MAX_LINE).collect::<String>();
    let mut text: Vec<String> = findings.iter().take(MAX_LISTED).map(|f| clean(f.line())).collect();
    if findings.len() > MAX_LISTED {
        text.push(format!("… et {} autre(s)", findings.len() - MAX_LISTED));
    }
    text.join(" ; ")
}

impl OpnsenseService {
    /// Lignes de recherche d'un kind (500 au plus) ; `None` si la lecture échoue ou est tronquée.
    async fn lockout_rows(&self, kind: &str) -> Option<Vec<Value>> {
        let path = KindId::parse(kind)?.spec().search_path()?;
        let (rows, total) = self.fetch_rows(&path, "", &Map::new(), 0, MAX_ROWS).await.ok()?;
        (total <= rows.len() as u64).then_some(rows)
    }

    /// Avertissement à ajouter à la confirmation d'un rechargement du pare-feu (vide si rien n'est suspect).
    /// `Err` si une règle coupe **certainement** l'accès à l'API : rien n'est demandé à l'humain ni appliqué.
    pub(super) async fn lockout_guard(&self) -> Result<String, ServiceError> {
        let Some((host, port)) = self.api.endpoint() else { return Ok(String::new()) };
        let mut target = ApiTarget::new(&host, port);
        let mut gaps: Vec<&str> = Vec::new();
        if let Some(ip) = target.ip() {
            match self.api.get(&ApiPath::new("interfaces", "overview", "interfaces_info")).await {
                Ok(v) => {
                    let rows = v.get("rows").and_then(Value::as_array).cloned().unwrap_or_default();
                    target.interfaces = lockout::interfaces_with_address(&rows, ip);
                }
                Err(_) => gaps.push("interfaces"),
            }
        }
        if !target.interfaces.is_empty() {
            match self.lockout_rows("firewall.group.item").await {
                Some(groups) => target.groups = lockout::groups_of(&groups, &target.interfaces),
                None => gaps.push("groupes d'interfaces"),
            }
        }
        let mut read = |rows: Option<Vec<Value>>, what: &'static str| {
            rows.unwrap_or_else(|| {
                gaps.push(what);
                vec![]
            })
        };
        let filter = read(self.lockout_rows("firewall.filter.rule").await, "règles de filtrage");
        let d_nat = read(self.lockout_rows("firewall.d_nat.rule").await, "port-forwards");
        let one_to_one = read(self.lockout_rows("firewall.one_to_one.rule").await, "NAT 1:1");
        let findings = lockout::analyze(&target, &Ruleset { filter: &filter, d_nat: &d_nat, one_to_one: &one_to_one });
        let (certain, possible): (Vec<&Finding>, Vec<&Finding>) =
            findings.iter().partition(|f| f.severity == Severity::Certain);
        let api = sanitize(&format!("{}:{}", target.host, target.port));
        if !certain.is_empty() {
            return Err(ServiceError::Unexpected(format!(
                "rechargement du pare-feu refusé par le contrôle anti-lockout : ces règles couperaient l'accès à l'API ({api}) : {}. Rien n'a été appliqué : désactiver ou corriger ces règles (toggle/update), ou appliquer depuis la console ou la GUI si c'est voulu.",
                listed(&certain)
            )));
        }
        let mut warning = String::new();
        if !possible.is_empty() {
            let iface = if target.interfaces.is_empty() {
                " (interface de l'API non déterminée)".to_owned()
            } else {
                format!(" (interface {})", sanitize(&target.interfaces.join(",")))
            };
            warning.push_str(&format!(" RISQUE DE PERTE D'ACCÈS À L'API {api}{iface} : {}.", listed(&possible)));
        }
        if !gaps.is_empty() {
            warning.push_str(&format!(" Contrôle anti-lockout incomplet (lecture impossible : {}).", gaps.join(", ")));
        }
        Ok(warning)
    }

    /// Contrôle anti-lockout d'un apply. Interactif (`apply`) : le refus et l'avertissement précèdent la question à
    /// l'humain, les écritures restent en attente. En lot (`transaction`, accord déjà donné, écritures faites) :
    /// un refus défait les écritures du lot (rollback), un risque possible passe dans les avertissements du compte rendu.
    pub(super) async fn lockout_checked(
        &self,
        spec: &'static KindSpec,
        interactive: bool,
        report: &mut ApplyReport,
    ) -> Result<String, ServiceError> {
        match self.lockout_guard().await {
            Ok(warning) if interactive => Ok(warning),
            Ok(warning) => {
                if !warning.is_empty() {
                    report.warnings.push(warning.trim().to_owned());
                }
                Ok(String::new())
            }
            Err(e) if interactive => Err(e),
            Err(e) => Err(self.apply_failed(spec, e.to_string(), None, false, std::mem::take(report)).await),
        }
    }
}
