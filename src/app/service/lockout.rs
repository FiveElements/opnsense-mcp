//! Contrôle anti-lockout avant un rechargement du pare-feu (analyse pure dans [`crate::domain::lockout`]).
//!
//! Lit, sans rien modifier et en parallèle : les interfaces (adresse et réseau de chacune), les groupes
//! d'interfaces, les états pf des connexions d'administration en cours (interface d'arrivée et adresse des clients),
//! les règles de filtrage (automatiques comprises, dans l'ordre d'évaluation de pf), les port-forwards et le NAT 1:1.
//! Un nom d'hôte dans `OPNSENSE_URL` est résolu. Toute lecture impossible rend le contrôle incomplet (signalé).
//!
//! L'adresse source locale du MCP vers l'API ([`OpnsenseApi::source_address`]) restreint l'évaluation au chemin du MCP.
//! L'état de départ (avant les écritures en attente) est reconstitué en défaisant nos mutations en attente sur les
//! règles relues ; il est inconnu (contrôle prudent : tout refus certain refuse) si une mutation ne se défait pas avec
//! certitude ou si la configuration a changé hors du MCP (dérive, révision d'un autre compte).
use std::time::Duration;

use serde_json::{Map, Value};

use super::{MAX_ROWS, OpnsenseService, sanitize};
use crate::{
    app::{
        ServiceError,
        changeset::{ApplyReport, Mutation, Preimage, WriteAction},
    },
    domain::{
        item,
        kinds::KindId,
        lockout::{self, ApiTarget, Arrival, Finding, Ruleset},
    },
    opnsense::ApiPath,
};

/// Types simulés (règles relues) : leurs mutations en attente sont défaites pour retrouver l'état de départ.
const SIMULATED: [&str; 3] = ["firewall.filter.rule", "firewall.d_nat.rule", "firewall.one_to_one.rule"];

/// Types dont une mutation en attente change la simulation sans pouvoir être défaite ici (appartenance aux groupes).
const UNDOABLE_NOT: [&str; 1] = ["firewall.group.item"];

/// Ligne de recherche d'avant une mutation : la ligne courante (si elle existe) recouverte par la pre-image aplatie.
/// Ordre pf recalculé d'après la séquence et l'interface d'avant ; un champ imbriqué de la pre-image (`source`)
/// remplace les champs pointés de la ligne (`source.network`).
fn preimage_row(pre: &Preimage, uuid: &str, current: Option<&Value>) -> Value {
    let mut row = current.and_then(Value::as_object).cloned().unwrap_or_default();
    row.remove("sort_order");
    row.remove("prio_group");
    if let Value::Object(old) = item::flatten(pre.value()) {
        for (k, v) in old {
            if v.is_object() {
                let prefix = format!("{k}.");
                row.retain(|key, _| !key.starts_with(&prefix));
            }
            row.insert(k, v);
        }
    }
    row.insert("uuid".into(), Value::String(uuid.into()));
    Value::Object(row)
}

/// Lignes d'un type avant nos écritures en attente : `rows` relues, mutations de `kind` défaites en ordre inverse.
/// `None` si l'une ne se défait pas avec certitude (issue indéterminée, uuid ou pre-image absente, ligne introuvable).
fn undo(rows: &[Value], kind: &str, mutations: &[Mutation]) -> Option<Vec<Value>> {
    let mut rows = rows.to_vec();
    for m in mutations.iter().rev().filter(|m| m.spec.id.as_str() == kind) {
        if !m.certain {
            return None;
        }
        let uuid = m.uuid.as_deref()?;
        let pos = rows.iter().position(|r| r.get("uuid").and_then(Value::as_str) == Some(uuid));
        match m.action {
            WriteAction::Create => {
                rows.remove(pos?);
            }
            WriteAction::Delete => {
                if pos.is_some() || m.recreated.is_some() {
                    return None;
                }
                rows.push(preimage_row(m.preimage.as_ref()?, uuid, None));
            }
            WriteAction::Update | WriteAction::Toggle => {
                let p = pos?;
                rows[p] = preimage_row(m.preimage.as_ref()?, uuid, Some(&rows[p]));
            }
        }
    }
    Some(rows)
}

/// Règles (filtrage, port-forwards, NAT 1:1) d'avant les écritures en attente `mutations`.
fn rules_before(view: &LockoutView, mutations: &[Mutation]) -> Option<[Vec<Value>; 3]> {
    if mutations.iter().any(|m| UNDOABLE_NOT.contains(&m.spec.id.as_str())) {
        return None;
    }
    Some([
        undo(&view.filter, SIMULATED[0], mutations)?,
        undo(&view.d_nat, SIMULATED[1], mutations)?,
        undo(&view.one_to_one, SIMULATED[2], mutations)?,
    ])
}

/// Règles citées au plus dans un message (confirmation ou refus).
const MAX_LISTED: usize = 5;

/// Longueur maximale d'une règle citée.
const MAX_LINE: usize = 200;

/// États pf lus au plus pour les connexions d'administration.
const MAX_ADMIN_STATES: u64 = 500;

/// Filtre `searchPhrase` de `diagnostics/firewall/query_states` sur l'adresse **et** le port de l'API
/// (`states.py::split_filter_clauses` : `ip:port`, `[v6]:port`). Une adresse seule retient tous les états où elle
/// apparaît (DNS, NTP, DHCP vers le pare-feu…), dans un ordre quelconque : la connexion d'administration pouvait
/// manquer dans les lignes lues.
fn state_filter(ip: std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(a) => format!("{a}:{port}"),
        std::net::IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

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

    /// États pf vers l'adresse et le port de l'API (connexions d'administration en cours), par pages de 50 (réduites
    /// sur une réponse de plus de ~64 Ko), [`MAX_ADMIN_STATES`] au plus.
    async fn admin_states(&self, ip: std::net::IpAddr, port: u16) -> Option<Vec<Value>> {
        let path = ApiPath::new("diagnostics", "firewall", "query_states");
        let (rows, _) = self.fetch_rows(&path, &state_filter(ip, port), &Map::new(), 0, MAX_ADMIN_STATES).await.ok()?;
        Some(rows)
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
        // Adresse source locale du MCP vers l'API (sans trafic) : restreint l'évaluation à son chemin.
        let source = ip.and_then(|ip| self.api.source_address(ip, port));
        let info_path = ApiPath::new("interfaces", "overview", "interfaces_info");
        let (info, groups, states, filter, d_nat, one_to_one) = tokio::join!(
            self.api.get(&info_path),
            self.lockout_rows("firewall.group.item"),
            async {
                match ip {
                    Some(ip) => self.admin_states(ip, port).await,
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
            let own =
                source.map(|s| lockout::mcp_arrival(states.as_deref(), &interfaces, ip, port, s)).unwrap_or_default();
            if let (Some(s), false) = (source, own.is_empty()) {
                target.arrival = own
                    .into_iter()
                    .map(|i| Arrival { groups: lockout::groups_of(&groups, std::slice::from_ref(&i)), interface: i })
                    .collect();
                target.clients = vec![s];
                target.observed = true;
            } else {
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

    /// Avertissement à ajouter à la confirmation d'un apply (ou d'une action) qui recharge pf (vide si rien n'est
    /// suspect) ; `what` : opération nommée dans un refus (« apply de firewall.filter.rule »).
    /// `Err(LockoutRefused)` si les écritures en attente couperaient **certainement** l'accès à l'API (ou si l'état de
    /// départ est inconnu) : rien n'est demandé ni appliqué. Un blocage déjà présent avant elles, hors du chemin du
    /// MCP, n'est qu'un avertissement.
    pub(super) async fn lockout_guard(&self, what: &str, report: &ApplyReport) -> Result<String, ServiceError> {
        let Some(view) = self.lockout_view().await else { return Ok(String::new()) };
        let target = &view.target;
        // Configuration changée hors du MCP depuis sa première écriture : état de départ inconnu.
        let foreign = !report.drift.is_empty() || !report.foreign_revisions.is_empty();
        let mutations: Vec<Mutation> = self.changesets(|m| {
            m.values()
                .flat_map(|c| c.mutations.iter())
                .filter(|m| SIMULATED.contains(&m.spec.id.as_str()) || UNDOABLE_NOT.contains(&m.spec.id.as_str()))
                .cloned()
                .collect()
        });
        let before = if foreign { None } else { rules_before(&view, &mutations) };
        let assessment = lockout::assess(
            target,
            before.as_ref().map(|[f, d, o]| Ruleset { filter: f, d_nat: d, one_to_one: o }).as_ref(),
            &Ruleset { filter: &view.filter, d_nat: &view.d_nat, one_to_one: &view.one_to_one },
        );
        let api = sanitize(&format!("{}:{}", target.host, target.port));
        if !assessment.refused.is_empty() {
            let refused: Vec<&Finding> = assessment.refused.iter().collect();
            let origin = if before.is_none() {
                " (état d'avant les écritures en attente inconnu : contrôle prudent)"
            } else {
                ""
            };
            return Err(ServiceError::LockoutRefused(format!(
                "{what} refusé par le contrôle anti-lockout : le rechargement de pf couperait l'accès à l'API ({api}){origin} : {}. Rien n'a été appliqué : corriger ces règles (toggle/update), ou appliquer depuis la console ou la GUI si c'est voulu.",
                listed(&refused)
            )));
        }
        let possible: Vec<&Finding> = assessment.possible.iter().collect();
        let mut warning = String::new();
        if !assessment.preexisting.is_empty() {
            let pre: Vec<&Finding> = assessment.preexisting.iter().collect();
            warning.push_str(&format!(
                " Accès à l'API {api} déjà bloqué avant ces modifications, qui ne l'aggravent pas : {}.",
                listed(&pre)
            ));
        }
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn mutation(kind: &str, action: WriteAction, uuid: Option<&str>, pre: Option<Value>) -> Mutation {
        let mut m = Mutation::new(KindId::of(kind).spec(), action, uuid.map(str::to_owned), true);
        m.preimage = pre.map(Preimage::new);
        m
    }

    fn uuids(rows: &[Value]) -> Vec<&str> {
        rows.iter().filter_map(|r| r.get("uuid").and_then(Value::as_str)).collect()
    }

    /// M2 : le filtre des états porte sur l'adresse et le port de l'API (forme lue par states.py).
    #[test]
    fn admin_states_filter_on_address_and_port() {
        assert_eq!(state_filter("192.0.2.1".parse().unwrap(), 443), "192.0.2.1:443");
        assert_eq!(state_filter("2001:db8::1".parse().unwrap(), 8443), "[2001:db8::1]:8443");
    }

    #[test]
    fn pending_mutations_are_undone_in_reverse_order() {
        let rule = "firewall.filter.rule";
        let rows = vec![
            json!({"uuid": "a", "action": "block", "interface": "lan", "sort_order": "400000.1"}),
            json!({"uuid": "new", "action": "block"}),
        ];
        let select = json!({"pass": {"value": "Pass", "selected": 1}, "block": {"value": "Block", "selected": 0}});
        let muts = vec![
            mutation(rule, WriteAction::Update, Some("a"), Some(json!({"action": select, "interface": "lan"}))),
            mutation(rule, WriteAction::Create, Some("new"), None),
            mutation(rule, WriteAction::Delete, Some("gone"), Some(json!({"action": "pass", "interface": "opt4"}))),
            // autre type : ignoré
            mutation("firewall.alias", WriteAction::Create, Some("x"), None),
        ];
        let before = undo(&rows, rule, &muts).unwrap();
        assert_eq!(uuids(&before), ["a", "gone"]);
        assert_eq!(before[0]["action"], "pass", "pre-image aplatie");
        assert!(before[0].get("sort_order").is_none(), "ordre recalculé");
        assert_eq!(before[1]["interface"], "opt4");
        // champ imbriqué de la pre-image (port-forward) : remplace les champs pointés de la ligne
        let nat = vec![json!({"uuid": "r", "destination.port": "8443"})];
        let m = [mutation(
            "firewall.d_nat.rule",
            WriteAction::Toggle,
            Some("r"),
            Some(json!({"destination": {"port": "443"}})),
        )];
        let before = undo(&nat, "firewall.d_nat.rule", &m).unwrap();
        assert!(before[0].get("destination.port").is_none());
        assert_eq!(before[0]["destination"]["port"], "443");
    }

    #[test]
    fn uncertain_pending_mutations_make_the_start_state_unknown() {
        let rule = "firewall.filter.rule";
        let rows = vec![json!({"uuid": "a"})];
        let mut uncertain = mutation(rule, WriteAction::Update, Some("a"), Some(json!({})));
        uncertain.certain = false;
        for m in [
            uncertain,
            mutation(rule, WriteAction::Create, None, None),
            mutation(rule, WriteAction::Create, Some("absent"), None),
            mutation(rule, WriteAction::Update, Some("a"), None),
            mutation(rule, WriteAction::Delete, Some("a"), Some(json!({}))),
        ] {
            assert!(undo(&rows, rule, std::slice::from_ref(&m)).is_none(), "{m:?}");
        }
        let view =
            LockoutView { target: ApiTarget::default(), filter: rows, d_nat: vec![], one_to_one: vec![], gaps: vec![] };
        assert!(rules_before(&view, &[]).is_some());
        let group = mutation("firewall.group.item", WriteAction::Update, Some("g"), Some(json!({})));
        assert!(rules_before(&view, &[group]).is_none(), "appartenance aux groupes changée");
    }
}
