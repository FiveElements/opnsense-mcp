//! Contrôle anti-lockout avant un rechargement du pare-feu (analyse pure dans [`crate::domain::lockout`]).
//!
//! Lit, sans rien modifier et en parallèle : les interfaces (adresse et réseau de chacune), les groupes
//! d'interfaces, les états pf des connexions d'administration en cours (interface d'arrivée et adresse des clients),
//! les règles de filtrage (automatiques comprises, dans l'ordre d'évaluation de pf), les port-forwards et le NAT 1:1.
//! Un nom d'hôte dans `OPNSENSE_URL` est résolu. Toute lecture impossible rend le contrôle incomplet (signalé).
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::{KindSpec, MAX_ROWS, OpnsenseService, sanitize};
use crate::{
    app::ServiceError,
    domain::{
        kinds::KindId,
        lockout::{self, ApiTarget, Arrival, Finding, Ruleset, Severity},
    },
    opnsense::ApiPath,
};

/// Règles citées au plus dans un message (confirmation ou refus).
const MAX_LISTED: usize = 5;

/// Longueur maximale d'une règle citée.
const MAX_LINE: usize = 200;

/// Délai de résolution du nom d'hôte de l'API.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

fn listed(findings: &[&Finding]) -> String {
    let mut text: Vec<String> = findings.iter().take(MAX_LISTED).map(|f| sanitize_line(&f.line())).collect();
    if findings.len() > MAX_LISTED {
        text.push(format!("… et {} autre(s)", findings.len() - MAX_LISTED));
    }
    text.join(" ; ")
}

fn sanitize_line(s: &str) -> String {
    s.chars().map(|c| if lockout::is_invisible(c) { ' ' } else { c }).take(MAX_LINE).collect()
}

/// Ce que le contrôle a lu : cible résolue, règles, lectures manquantes.
pub(super) struct LockoutView {
    pub target: ApiTarget,
    pub filter: Vec<Value>,
    pub d_nat: Vec<Value>,
    pub one_to_one: Vec<Value>,
    pub gaps: Vec<&'static str>,
}

impl OpnsenseService {
    /// Lignes de recherche d'un kind (500 au plus) ; `None` si la lecture échoue ou est tronquée.
    async fn lockout_rows(&self, kind: &str) -> Option<Vec<Value>> {
        let path = KindId::parse(kind)?.spec().search_path()?;
        let (rows, total) = self.fetch_rows(&path, "", &Map::new(), 0, MAX_ROWS).await.ok()?;
        (total <= rows.len() as u64).then_some(rows)
    }

    /// États pf vers l'adresse de l'API (connexions d'administration en cours).
    async fn admin_states(&self, ip: std::net::IpAddr) -> Option<Vec<Value>> {
        let body = json!({ "current": 1, "rowCount": 200, "searchPhrase": ip.to_string() });
        let v = self.api.post_read(&ApiPath::new("diagnostics", "firewall", "query_states"), Some(&body)).await.ok()?;
        v.get("rows").and_then(Value::as_array).cloned()
    }

    /// Lit tout ce que l'analyse anti-lockout utilise. `None` : l'URL de l'API est inconnue (pas de contrôle).
    pub(super) async fn lockout_view(&self) -> Option<LockoutView> {
        let (host, port) = self.api.endpoint()?;
        let mut target = ApiTarget::new(&host, port);
        let mut gaps: Vec<&'static str> = Vec::new();
        if target.address.is_none() {
            let name = target.host.clone();
            let lookup = tokio::task::spawn_blocking(move || {
                use std::net::ToSocketAddrs;
                (name.as_str(), port).to_socket_addrs().ok().and_then(|mut a| a.next()).map(|a| a.ip())
            });
            let resolved = tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await.ok().and_then(Result::ok).flatten();
            match resolved {
                Some(ip) => target.address = Some(ip),
                None => gaps.push("résolution du nom de l'API"),
            }
        }
        let ip = target.address;
        let info_path = ApiPath::new("interfaces", "overview", "interfaces_info");
        let (info, groups, states, filter, d_nat, one_to_one) = tokio::join!(
            self.api.get(&info_path),
            self.lockout_rows("firewall.group.item"),
            async {
                match ip {
                    Some(ip) => self.admin_states(ip).await,
                    None => None,
                }
            },
            self.lockout_rows("firewall.filter.rule"),
            self.lockout_rows("firewall.d_nat.rule"),
            self.lockout_rows("firewall.one_to_one.rule"),
        );
        let interfaces = match info {
            Ok(v) => v.get("rows").and_then(Value::as_array).cloned().unwrap_or_default(),
            Err(_) => {
                gaps.push("interfaces");
                vec![]
            }
        };
        let groups = groups.unwrap_or_else(|| {
            gaps.push("groupes d'interfaces");
            vec![]
        });
        if let Some(ip) = ip {
            target.interfaces = lockout::interfaces_with_address(&interfaces, ip);
            target.groups = lockout::groups_of(&groups, &target.interfaces);
            match states {
                Some(states) => {
                    let (arrival, clients) = lockout::admin_flows(&states, &interfaces, ip, port);
                    target.arrival = arrival
                        .into_iter()
                        .map(|i| Arrival {
                            groups: lockout::groups_of(&groups, std::slice::from_ref(&i)),
                            interface: i,
                        })
                        .collect();
                    target.clients = clients;
                }
                None => gaps.push("connexions d'administration (états pf)"),
            }
        }
        target.all_groups =
            groups.iter().filter_map(|g| g.get("ifname").and_then(Value::as_str)).map(str::to_owned).collect();
        target.networks = lockout::networks_of(&interfaces);
        let mut read = |rows: Option<Vec<Value>>, what: &'static str| {
            rows.unwrap_or_else(|| {
                gaps.push(what);
                vec![]
            })
        };
        let filter = read(filter, "règles de filtrage");
        let d_nat = read(d_nat, "port-forwards");
        let one_to_one = read(one_to_one, "NAT 1:1");
        Some(LockoutView { target, filter, d_nat, one_to_one, gaps })
    }

    /// Avertissement à ajouter à la confirmation d'un apply qui recharge pf (vide si rien n'est suspect).
    /// `Err(LockoutRefused)` si l'accès à l'API serait **certainement** coupé : rien n'est demandé ni appliqué.
    pub(super) async fn lockout_guard(&self, spec: &'static KindSpec) -> Result<String, ServiceError> {
        let Some(view) = self.lockout_view().await else { return Ok(String::new()) };
        let target = &view.target;
        let findings = lockout::analyze(
            target,
            &Ruleset { filter: &view.filter, d_nat: &view.d_nat, one_to_one: &view.one_to_one },
        );
        let (certain, possible): (Vec<&Finding>, Vec<&Finding>) =
            findings.iter().partition(|f| f.severity == Severity::Certain);
        let api = sanitize(&format!("{}:{}", target.host, target.port));
        if !certain.is_empty() {
            return Err(ServiceError::LockoutRefused(format!(
                "apply de {} refusé par le contrôle anti-lockout : le rechargement de pf couperait l'accès à l'API ({api}) : {}. Rien n'a été appliqué : corriger ces règles (toggle/update), ou appliquer depuis la console ou la GUI si c'est voulu.",
                spec.id,
                listed(&certain)
            )));
        }
        let mut warning = String::new();
        if !possible.is_empty() {
            let arrival: Vec<String> = if target.arrival.is_empty() {
                target.interfaces.clone()
            } else {
                target.arrival.iter().map(|a| a.interface.clone()).collect()
            };
            let iface = if arrival.is_empty() {
                " (interface d'arrivée non déterminée)".to_owned()
            } else {
                format!(" (interface {})", sanitize(&arrival.join(",")))
            };
            warning.push_str(&format!(" RISQUE DE PERTE D'ACCÈS À L'API {api}{iface} : {}.", listed(&possible)));
        }
        if !view.gaps.is_empty() {
            warning.push_str(&format!(
                " Contrôle anti-lockout incomplet (lecture impossible : {}).",
                view.gaps.join(", ")
            ));
        }
        Ok(warning)
    }

    /// `alias_util` (effet immédiat sur la table pf) : règles qui citent l'alias et portent sur le trafic
    /// d'administration. Renvoie le texte à montrer (vide si aucune) et si l'accès à l'API en dépend.
    pub(super) async fn alias_lockout(&self, alias: &str) -> (String, bool) {
        let Some(view) = self.lockout_view().await else { return (String::new(), false) };
        let found = lockout::alias_findings(&view.target, &view.filter, alias);
        let mut text = String::new();
        if !found.is_empty() {
            let refs: Vec<&Finding> = found.iter().collect();
            text.push_str(&format!(
                " RISQUE DE PERTE D'ACCÈS À L'API : l'alias {} est cité par des règles du trafic d'administration : {}.",
                sanitize(alias),
                listed(&refs)
            ));
        }
        if view.gaps.contains(&"règles de filtrage") {
            text.push_str(" Contrôle anti-lockout incomplet (règles de filtrage illisibles).");
        }
        (text, !found.is_empty())
    }
}
