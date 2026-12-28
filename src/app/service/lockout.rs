//! Contrôle anti-lockout avant un rechargement du pare-feu (analyse pure dans [`crate::domain::lockout`]).
//!
//! Lit, sans rien modifier et en parallèle : les interfaces (adresse et réseau de chacune), les groupes
//! d'interfaces, les états pf des connexions d'administration en cours (interface d'arrivée et adresse des clients),
//! les règles de filtrage (automatiques comprises, dans l'ordre d'évaluation de pf), les port-forwards et le NAT 1:1.
//! Un nom d'hôte dans `OPNSENSE_URL` est résolu (toutes ses adresses sont évaluées). Toute lecture impossible rend le contrôle incomplet (signalé).
//!
//! L'adresse source locale du MCP vers l'API ([`OpnsenseApi::source_address`]) restreint l'évaluation au chemin du MCP.
//! L'état de départ (avant les écritures en attente) est reconstitué en défaisant nos mutations en attente sur les
//! règles relues ; il est inconnu (contrôle prudent : tout refus certain refuse) si une mutation ne se défait pas avec
//! certitude ou si la configuration a changé hors du MCP (dérive, révision d'un autre compte depuis le dernier
//! rechargement de pf connu du MCP, lue au moment du contrôle : une règle enregistrée dans la GUI sans être appliquée
//! y est, et le rechargement la chargerait). Le refus prudent dit pourquoi et comment le lever.
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Map, Value};

use super::{MAX_ROWS, OpnsenseService, RECENT_REVISION_SECS, sanitize};
use crate::{
    app::{
        ServiceError,
        changeset::{ApplyReport, Mutation, Preimage, WriteAction, revisions},
    },
    backup::ConfigRevision,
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

/// Mutation citée dans un refus prudent : « delete de firewall.filter.rule <uuid> ».
fn named(m: &Mutation) -> String {
    format!("{} de {} {}", m.action.as_str(), m.spec.id, sanitize(m.uuid.as_deref().unwrap_or("(uuid inconnu)")))
}

/// Lignes d'un type avant nos écritures en attente : `rows` relues, mutations de `kind` défaites en ordre inverse.
/// `Err(raison)` si l'une ne se défait pas avec certitude (issue indéterminée, uuid ou pre-image absente, ligne
/// introuvable).
fn undo(rows: &[Value], kind: &str, mutations: &[Mutation]) -> Result<Vec<Value>, String> {
    let mut rows = rows.to_vec();
    for m in mutations.iter().rev().filter(|m| m.spec.id.as_str() == kind) {
        let fail = |why: &str| format!("{} : {why}", named(m));
        if !m.certain {
            return Err(fail("issue incertaine (réponse perdue)"));
        }
        let Some(uuid) = m.uuid.as_deref() else { return Err(fail("uuid inconnu")) };
        let pos = rows.iter().position(|r| r.get("uuid").and_then(Value::as_str) == Some(uuid));
        let pre = || m.preimage.as_ref().ok_or_else(|| fail("état d'avant non conservé"));
        match m.action {
            WriteAction::Create => {
                rows.remove(pos.ok_or_else(|| fail("objet introuvable dans les règles relues"))?);
            }
            WriteAction::Delete => {
                if pos.is_some() || m.recreated.is_some() {
                    return Err(fail("objet encore présent ou recréé"));
                }
                rows.push(preimage_row(pre()?, uuid, None));
            }
            WriteAction::Update | WriteAction::Toggle => {
                let p = pos.ok_or_else(|| fail("objet introuvable dans les règles relues"))?;
                rows[p] = preimage_row(pre()?, uuid, Some(&rows[p]));
            }
        }
    }
    Ok(rows)
}

/// Règles (filtrage, port-forwards, NAT 1:1) d'avant les écritures en attente `mutations` ; `Err(raison)` : état de
/// départ inconnu.
fn rules_before(view: &LockoutView, mutations: &[Mutation]) -> Result<[Vec<Value>; 3], String> {
    if let Some(m) = mutations.iter().find(|m| UNDOABLE_NOT.contains(&m.spec.id.as_str())) {
        return Err(format!("{} : appartenance aux groupes d'interfaces non simulée", named(m)));
    }
    Ok([
        undo(&view.filter, SIMULATED[0], mutations)?,
        undo(&view.d_nat, SIMULATED[1], mutations)?,
        undo(&view.one_to_one, SIMULATED[2], mutations)?,
    ])
}

/// Révisions citées au plus dans un message.
const MAX_REVISIONS: usize = 5;

fn revisions_text(revs: &[ConfigRevision]) -> String {
    let mut text: Vec<String> = revs
        .iter()
        .take(MAX_REVISIONS)
        .map(|r| {
            let when = if r.time_iso.is_empty() { &r.time } else { &r.time_iso };
            let who = if r.username.is_empty() { "(compte inconnu)" } else { r.username.as_str() };
            format!("{} ({}, « {} »)", sanitize_line(who), sanitize_line(when), sanitize_line(&r.description))
        })
        .collect();
    if revs.len() > MAX_REVISIONS {
        text.push(format!("… et {} autre(s)", revs.len() - MAX_REVISIONS));
    }
    text.join(", ")
}

/// Rechargement de pf contrôlé par [`OpnsenseService::lockout_guard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reload {
    /// `apply` ; `true` : `accept_drift` (révisions d'un autre compte acceptées après vérification).
    Apply { accept_foreign: bool },
    /// Action ou `service_control` qui recharge pf (pas d'option pour accepter des révisions étrangères).
    Action,
}

/// État de départ inconnu : pourquoi, et comment lever le refus prudent.
struct Unknown {
    why: String,
    unblock: String,
}

/// Règles citées au plus dans un message (confirmation ou refus).
const MAX_LISTED: usize = 5;

/// Longueur maximale d'une règle citée.
const MAX_LINE: usize = 200;

/// États pf lus au plus pour les connexions d'administration.
const MAX_ADMIN_STATES: u64 = 500;

/// Filtre `searchPhrase` de `diagnostics/firewall/query_states` (`states.py::split_filter_clauses` d'OPNsense
/// 26.7.11). IPv4 : adresse **et** port (`ip:port`) ; une adresse seule retient tous les états où elle apparaît
/// (DNS, NTP, DHCP vers le pare-feu…) et la connexion d'administration pouvait manquer dans les lignes lues. IPv6 :
/// adresse seule, la forme `[v6]:port` gardant le crochet ouvrant (`addr.split(']')[0]`) n'est pas une adresse
/// pour `ip_network` et devient un filtre texte qui ne retient aucun état ; le port est filtré localement
/// ([`lockout::admin_flows`]).
fn state_filter(ip: std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(a) => format!("{a}:{port}"),
        std::net::IpAddr::V6(a) => a.to_string(),
    }
}

/// Lecture manquante : états pf.
const NO_STATES: &str = "connexions d'administration (états pf)";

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

/// Adresses évaluées au plus pour un nom d'hôte.
const MAX_ADDRESSES: usize = 4;

/// Résultat d'un contrôle anti-lockout qui ne refuse pas : texte à montrer à l'humain et risques qu'il annonce, pour
/// comparer avec le contrôle rejoué après l'accord ([`Self::ensure_not_worse`]).
#[derive(Debug, Default)]
pub(super) struct LockoutVerdict {
    pub warning: String,
    /// (type, identifiant) → (gravité : 1 possible ou contrôle incomplet, 2 certain, texte).
    risks: BTreeMap<(String, String), (u8, String)>,
}

impl LockoutVerdict {
    fn note(&mut self, findings: &[Finding], level: u8) {
        for f in findings {
            let key = (f.kind.to_owned(), f.uuid.clone());
            let known = self.risks.get(&key).is_some_and(|(l, _)| *l >= level);
            if !known {
                self.risks.insert(key, (level, sanitize_line(&f.line())));
            }
        }
    }

    fn note_other(&mut self, what: &str, id: &str) {
        self.risks.insert((what.to_owned(), id.to_owned()), (1, format!("{what} : {}", sanitize_line(id))));
    }

    /// Refus si `now` (contrôle rejoué après l'accord) annonce un risque absent de la question, ou plus grave :
    /// l'accord ne le couvre pas.
    pub fn ensure_not_worse(&self, what: &str, now: &Self) -> Result<(), ServiceError> {
        let new: Vec<&str> = now
            .risks
            .iter()
            .filter(|(k, (level, _))| self.risks.get(*k).is_none_or(|(before, _)| before < level))
            .map(|(_, (_, line))| line.as_str())
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        let more = if new.len() > MAX_LISTED {
            format!(" ; … et {} autre(s)", new.len() - MAX_LISTED)
        } else {
            String::new()
        };
        Err(ServiceError::LockoutRefused(format!(
            "{what} refusé : le contrôle anti-lockout rejoué après l'accord annonce un risque absent de la question (configuration modifiée entre-temps ?) : {}{more}. Rien n'a été appliqué : relancer l'opération, la nouvelle question le montrera.",
            new.into_iter().take(MAX_LISTED).collect::<Vec<_>>().join(" ; ")
        )))
    }
}

/// Révisions qu'un rechargement de pf chargerait sans que le MCP les connaisse.
struct Unloaded {
    foreign: Vec<ConfigRevision>,
    /// Un rechargement de pf réussi du MCP est connu.
    reloaded: bool,
    /// L'historique remonte jusqu'au point de comparaison. OPNsense n'en garde qu'un nombre limité (`system >
    /// backupcount`) : les écritures du MCP lui-même peuvent en avoir chassé la révision d'un tiers.
    complete: bool,
}

/// Ce que le contrôle a lu : cible résolue, règles, lectures manquantes.
pub(super) struct LockoutView {
    /// Adresse de l'API par laquelle passe le MCP, à défaut la première résolue.
    pub target: ApiTarget,
    /// Autres adresses du nom d'hôte (double pile).
    pub others: Vec<ApiTarget>,
    pub filter: Vec<Value>,
    pub d_nat: Vec<Value>,
    pub one_to_one: Vec<Value>,
    pub gaps: Vec<&'static str>,
    /// Remarques montrées avec le contrôle (chemin du MCP indéterminé malgré son adresse source connue…).
    pub notes: Vec<&'static str>,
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
        let base = ApiTarget::new(&host, port);
        let mut gaps: Vec<&'static str> = Vec::new();
        let mut notes: Vec<&'static str> = Vec::new();
        let mut ips: Vec<std::net::IpAddr> = base.address.into_iter().collect();
        if ips.is_empty() {
            let name = base.host.clone();
            let lookup = tokio::task::spawn_blocking(move || {
                use std::net::ToSocketAddrs;
                (name.as_str(), port)
                    .to_socket_addrs()
                    .map(|a| a.map(|a| a.ip()).collect::<Vec<_>>())
                    .unwrap_or_default()
            });
            for ip in tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await.ok().and_then(Result::ok).unwrap_or_default()
            {
                if !ips.contains(&ip) && ips.len() < MAX_ADDRESSES {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                gaps.push("résolution du nom de l'API");
            }
        }
        let info_path = ApiPath::new("interfaces", "overview", "interfaces_info");
        let (info, groups, states, filter, d_nat, one_to_one) = tokio::join!(
            self.api.get(&info_path),
            self.lockout_rows("firewall.group.item"),
            async {
                let mut states = Vec::with_capacity(ips.len());
                for ip in &ips {
                    states.push(self.admin_states(*ip, port).await);
                }
                states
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
        let base = ApiTarget {
            all_groups: groups
                .iter()
                .filter_map(|g| g.get("ifname").and_then(Value::as_str))
                .map(str::to_owned)
                .collect(),
            networks: lockout::networks_of(&interfaces),
            devices: lockout::devices_of(&interfaces),
            ..base
        };
        let arrivals = |names: Vec<String>| -> Vec<Arrival> {
            names
                .into_iter()
                .map(|i| Arrival { groups: lockout::groups_of(&groups, std::slice::from_ref(&i)), interface: i })
                .collect()
        };
        let mut targets: Vec<ApiTarget> = Vec::with_capacity(ips.len());
        let mut undetermined = false;
        for (ip, states) in ips.iter().copied().zip(states) {
            let mut target = ApiTarget { address: Some(ip), ..base.clone() };
            target.interfaces = lockout::interfaces_with_address(&interfaces, ip);
            target.groups = lockout::groups_of(&groups, &target.interfaces);
            // Adresse source locale du MCP vers l'API (sans trafic) : restreint l'évaluation à son chemin.
            let source = self.api.source_address(ip, port);
            let own =
                source.map(|s| lockout::mcp_arrival(states.as_deref(), &interfaces, ip, port, s)).unwrap_or_default();
            if let (Some(s), false) = (source, own.is_empty()) {
                target.arrival = arrivals(own);
                target.clients = vec![s];
                target.observed = true;
            } else {
                undetermined |= source.is_some() && states.is_some();
                match states {
                    Some(states) => {
                        let (arrival, clients) = lockout::admin_flows(&states, &interfaces, ip, port);
                        target.arrival = arrivals(arrival);
                        target.clients = clients;
                    }
                    None if !gaps.contains(&NO_STATES) => gaps.push(NO_STATES),
                    None => {}
                }
            }
            targets.push(target);
        }
        let primary = targets.iter().position(|t| t.observed);
        if undetermined && primary.is_none() {
            notes.push(
                "chemin du MCP indéterminé : son adresse source n'a pas d'état TCP établi vers l'API sur une seule interface (adresse traduite par un NAT ?) ; toutes les interfaces d'arrivée observées sont évaluées",
            );
        }
        let target = if targets.is_empty() { base } else { targets.remove(primary.unwrap_or(0)) };
        let mut read = |rows: Option<Vec<Value>>, what: &'static str| {
            rows.unwrap_or_else(|| {
                gaps.push(what);
                vec![]
            })
        };
        let filter = read(filter, "règles de filtrage");
        let d_nat = read(d_nat, "port-forwards");
        let one_to_one = read(one_to_one, "NAT 1:1");
        Some(LockoutView { target, others: targets, filter, d_nat, one_to_one, gaps, notes })
    }

    /// Révisions de `config.xml` qu'un rechargement de pf chargerait sans que le MCP les connaisse : enregistrées par
    /// un autre compte que le sien (tout compte tant que le sien est inconnu) depuis le dernier rechargement de pf
    /// réussi du MCP, à défaut depuis [`RECENT_REVISION_SECS`]. Retient la plus récente révision lue, marquée chargée
    /// si le rechargement réussit ([`Self::mark_filter_loaded`]). `Err` : historique illisible.
    async fn unloaded_foreign_revisions(&self) -> Result<Unloaded, String> {
        let lock = |m: &std::sync::Mutex<Option<f64>>| *m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *self.reload_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let revs =
            revisions::fetch_revisions(&*self.api).await.map_err(|e| self.redactor.redact_error(e).to_string())?;
        *self.reload_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            revs.iter().filter_map(ConfigRevision::epoch).reduce(f64::max);
        let loaded = lock(&self.filter_loaded);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let since = loaded.unwrap_or(now - RECENT_REVISION_SECS);
        let user = self.mcp_user.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let complete = revs.is_empty() || revs.iter().any(|r| r.epoch().is_some_and(|t| t <= since));
        let foreign = revs
            .into_iter()
            .filter(|r| r.epoch().is_some_and(|t| t > since) && user.as_deref() != Some(r.username.as_str()))
            .collect();
        Ok(Unloaded { foreign, reloaded: loaded.is_some(), complete })
    }

    /// Après un rechargement de pf réussi (apply, action ou service contrôlés) : les révisions lues par le contrôle
    /// anti-lockout qui l'a précédé sont chargées.
    pub(super) fn mark_filter_loaded(&self) {
        let seen = self.reload_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(t) = seen {
            let mut loaded = self.filter_loaded.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *loaded = Some(loaded.map_or(t, |l| l.max(t)));
        }
    }

    /// Verdict d'un apply (ou d'une action) qui recharge pf : avertissement à ajouter à la confirmation (vide si rien
    /// n'est suspect) ; `what` : opération nommée dans un refus (« apply de firewall.filter.rule »).
    /// `Err(LockoutRefused)` si les écritures en attente couperaient **certainement** l'accès à l'API, ou si un blocage
    /// certain est trouvé alors que l'état de départ est inconnu (dérive, mutation incertaine, groupe en attente,
    /// révision d'un autre compte non chargée par le MCP, historique illisible ou incomplet) : rien n'est demandé ni appliqué, le
    /// refus dit comment le lever. Un blocage déjà présent avant elles, hors du chemin du MCP, sans révision étrangère,
    /// n'est qu'un avertissement (il est supposé chargé ; le message dit qu'il serait chargé sinon).
    pub(super) async fn lockout_guard(
        &self,
        what: &str,
        report: &ApplyReport,
        reload: Reload,
    ) -> Result<LockoutVerdict, ServiceError> {
        // Aucune révision lue (pas de contrôle) : rien ne sera marqué chargé par ce rechargement.
        *self.reload_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let Some(view) = self.lockout_view().await else { return Ok(LockoutVerdict::default()) };
        let revisions = self.unloaded_foreign_revisions().await;
        let target = &view.target;
        let mutations: Vec<Mutation> = self.changesets(|m| {
            m.values()
                .flat_map(|c| c.mutations.iter())
                .filter(|m| SIMULATED.contains(&m.spec.id.as_str()) || UNDOABLE_NOT.contains(&m.spec.id.as_str()))
                .cloned()
                .collect()
        });
        let rollback = "défaire les écritures en attente de la cible avec apply(kind=…, rollback_pending=true) (toutes celles de la cible), puis les refaire";
        // Configuration changée hors du MCP depuis sa première écriture, ou mutation qui ne se défait pas : état de
        // départ inconnu.
        let mut unknown = if report.drift.is_empty() {
            None
        } else {
            Some(Unknown {
                why: format!("{} objet(s) modifié(s) hors du MCP (dérive)", report.drift.len()),
                unblock: format!("vérifier la dérive (search/get) et la défaire dans la GUI, ou {rollback}"),
            })
        };
        let mut before = None;
        if unknown.is_none() {
            match rules_before(&view, &mutations) {
                Ok(b) => before = Some(b),
                Err(why) => {
                    unknown = Some(Unknown {
                        why,
                        unblock: format!("vérifier l'objet (get) : s'il est dans l'état voulu, {rollback}"),
                    });
                }
            }
        }
        let after = Ruleset { filter: &view.filter, d_nat: &view.d_nat, one_to_one: &view.one_to_one };
        fn ruleset(b: &[Vec<Value>; 3]) -> Ruleset<'_> {
            Ruleset { filter: &b[0], d_nat: &b[1], one_to_one: &b[2] }
        }
        let mut assessment = lockout::assess_all(target, &view.others, before.as_ref().map(ruleset).as_ref(), &after);
        // Blocage déjà présent hors du chemin du MCP : supposé chargé seulement si aucune révision d'un autre compte
        // n'a pu l'enregistrer sans l'appliquer depuis le dernier rechargement connu.
        let mut history = Unloaded { foreign: Vec::new(), reloaded: false, complete: true };
        if !assessment.preexisting.is_empty() {
            let accept = matches!(reload, Reload::Apply { accept_foreign: true });
            let why = match revisions {
                Err(e) => Some(format!(
                    "historique des révisions illisible ({e}) : modification non appliquée faite hors du MCP impossible à exclure"
                )),
                Ok(u) if !u.foreign.is_empty() && !accept => Some(format!(
                    "{} révision(s) d'un autre compte non chargée(s) par le MCP : {} ; une règle enregistrée sans être appliquée y serait, et ce rechargement la chargerait",
                    u.foreign.len(),
                    revisions_text(&u.foreign)
                )),
                Ok(u) if !u.complete && !accept => Some(format!(
                    "historique des révisions trop court pour remonter {} (OPNsense n'en garde qu'un nombre limité, les écritures du MCP comprises) : modification non appliquée faite hors du MCP impossible à exclure",
                    if u.reloaded { "au dernier rechargement de pf fait par le MCP" } else { "à 24 h" }
                )),
                Ok(u) => {
                    history = u;
                    None
                }
            };
            if let Some(why) = why {
                let unblock = match reload {
                    Reload::Apply { .. } => {
                        "vérifier ces modifications dans la GUI (aucune application en attente) ; si elles sont appliquées ou voulues, relancer apply avec accept_drift=true (le blocage sera montré dans la confirmation)"
                    }
                    Reload::Action => {
                        "vérifier ces modifications dans la GUI (aucune application en attente) ; si elles sont appliquées ou voulues, appliquer d'abord le pare-feu avec apply(kind=\"firewall.rule\", accept_drift=true), qui les marque comme chargées, puis relancer"
                    }
                };
                unknown = Some(Unknown { why, unblock: unblock.into() });
                before = None;
                assessment = lockout::assess_all(target, &view.others, None, &after);
            }
        }
        let api = sanitize(&format!("{}:{}", target.host, target.port));
        if !assessment.refused.is_empty() {
            let refused: Vec<&Finding> = assessment.refused.iter().collect();
            let (origin, unblock) = match (&unknown, &before) {
                (Some(u), None) => (
                    format!(
                        " (état d'avant les écritures en attente inconnu : {} ; contrôle prudent, tout blocage certain est refusé)",
                        sanitize_line(&u.why)
                    ),
                    format!("{} ; ou ", u.unblock),
                ),
                _ => (String::new(), String::new()),
            };
            return Err(ServiceError::LockoutRefused(format!(
                "{what} refusé par le contrôle anti-lockout : le rechargement de pf couperait l'accès à l'API ({api}){origin} : {}. Rien n'a été appliqué : {unblock}corriger ces règles (toggle/update), ou appliquer depuis la console ou la GUI si c'est voulu.",
                listed(&refused)
            )));
        }
        let possible: Vec<&Finding> = assessment.possible.iter().collect();
        let mut verdict = LockoutVerdict::default();
        verdict.note(&assessment.possible, 1);
        verdict.note(&assessment.preexisting, 2);
        for gap in &view.gaps {
            verdict.note_other("contrôle incomplet, lecture impossible", gap);
        }
        let mut warning = String::new();
        if !assessment.preexisting.is_empty() {
            let pre: Vec<&Finding> = assessment.preexisting.iter().collect();
            for r in &history.foreign {
                verdict.note_other("révision d'un autre compte", &format!("{} ({})", r.id, r.username));
            }
            if !history.complete {
                verdict.note_other("historique des révisions", "incomplet");
            }
            let state = if history.foreign.is_empty() && !history.complete {
                "Historique des révisions incomplet, accepté (accept_drift) : une modification faite hors du MCP peut manquer. S'il n'est pas encore appliqué, CE RECHARGEMENT LE CHARGERA ET COUPERA CET ACCÈS.".to_owned()
            } else if history.foreign.is_empty() {
                format!(
                    "Aucune révision d'un autre compte depuis {} : il est supposé déjà chargé par pf ; s'il ne l'est pas (modification plus ancienne non appliquée), ce rechargement le chargera.",
                    if history.reloaded { "le dernier rechargement de pf fait par le MCP" } else { "24 h" }
                )
            } else {
                format!(
                    "Révision(s) d'un autre compte acceptée(s) (accept_drift) : {}. S'il n'est pas encore appliqué, CE RECHARGEMENT LE CHARGERA ET COUPERA CET ACCÈS.",
                    revisions_text(&history.foreign)
                )
            };
            warning.push_str(&format!(
                " Blocage de l'accès à l'API {api} déjà présent dans la configuration enregistrée avant ces modifications, hors du chemin du MCP : {}. {state}",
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
        for note in &view.notes {
            warning.push_str(&format!(" Contrôle anti-lockout : {note}."));
        }
        verdict.warning = warning;
        Ok(verdict)
    }

    /// Après l'accord : la question a pu rester ouverte deux minutes, pendant lesquelles un tiers a pu enregistrer une
    /// règle. Contrôle rejoué, refusé s'il refuse maintenant ou s'il est plus grave que celui montré (`shown`).
    pub(super) async fn lockout_recheck(
        &self,
        what: &str,
        report: &ApplyReport,
        reload: Reload,
        shown: &LockoutVerdict,
    ) -> Result<(), ServiceError> {
        let now = self.lockout_guard(what, report, reload).await?;
        shown.ensure_not_worse(what, &now)
    }

    /// `alias_util` (effet immédiat sur la table pf) : règles qui citent l'alias et portent sur le trafic
    /// d'administration. Renvoie le verdict à montrer (vide si aucune) et si l'accès à l'API en dépend.
    pub(super) async fn alias_lockout(&self, alias: &str) -> (LockoutVerdict, bool) {
        let Some(view) = self.lockout_view().await else { return (LockoutVerdict::default(), false) };
        let mut found = lockout::alias_findings(&view.target, &view.filter, alias);
        for f in view.others.iter().flat_map(|t| lockout::alias_findings(t, &view.filter, alias)) {
            if !found.iter().any(|o| o.uuid == f.uuid) {
                found.push(f);
            }
        }
        let mut verdict = LockoutVerdict::default();
        verdict.note(&found, 1);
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
            verdict.note_other("contrôle incomplet, lecture impossible", "règles de filtrage");
            text.push_str(" Contrôle anti-lockout incomplet (règles de filtrage illisibles).");
        }
        verdict.warning = text;
        (verdict, !found.is_empty())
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
        // IPv6 : adresse seule (states.py garde « [ » dans « [v6]:port », qui devient un filtre texte sans résultat)
        assert_eq!(state_filter("2001:db8::1".parse().unwrap(), 8443), "2001:db8::1");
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
            assert!(undo(&rows, rule, std::slice::from_ref(&m)).is_err(), "{m:?}");
        }
        // M4 : la raison cite la mutation (action, type, uuid) pour que l'humain sache quoi vérifier
        let mut lost = mutation(rule, WriteAction::Delete, Some("gone"), Some(json!({})));
        lost.certain = false;
        let why = undo(&rows, rule, &[lost]).unwrap_err();
        assert!(why.contains("firewall.filter.rule gone") && why.contains("incertaine"), "{why}");
        let view = LockoutView {
            target: ApiTarget::default(),
            others: vec![],
            filter: rows,
            d_nat: vec![],
            one_to_one: vec![],
            gaps: vec![],
            notes: vec![],
        };
        assert!(rules_before(&view, &[]).is_ok());
        let group = mutation("firewall.group.item", WriteAction::Update, Some("g"), Some(json!({})));
        let why = rules_before(&view, &[group]).unwrap_err();
        assert!(why.contains("firewall.group.item g"), "appartenance aux groupes changée : {why}");
    }
}
