//! Contrôle anti-lockout statique avant un rechargement du pare-feu (pur, sans E/S).
//!
//! OPNsense 26.7.11 n'a plus de savepoint ni de retour arrière automatique (vérifié dans le source : aucun
//! `savepoint`/`cancel_rollback`, `firewall/*/apply` = `configctl filter reload skip_alias`). Avant d'appliquer, on
//! **simule le verdict de pf** pour le trafic d'administration (client MCP → adresse et port de l'API, entrant sur
//! l'interface d'arrivée) avec les règles enregistrées, règles automatiques comprises :
//! - ordre réel d'évaluation (`sort_order` d'OPNsense : flottantes 200000, groupes 300000, interface 400000, puis
//!   `sequence`) ; la première règle `quick` qui correspond décide, sinon la dernière règle non `quick` qui
//!   correspond, sinon le **refus par défaut** d'OPNsense ;
//! - une règle `pass` désactivée ou supprimée ne laisse donc plus entrer : le refus par défaut est un constat ;
//! - interface d'arrivée = celle des connexions d'administration observées (états pf vers l'API), à défaut celle qui
//!   porte l'adresse de l'API ; source comparée aux adresses des clients observées quand elles sont connues ;
//! - port-forward (`d_nat`) qui redirige ce port de cette adresse ailleurs ; NAT 1:1 dont l'adresse externe est celle
//!   de l'API.
//!
//! Un verdict **certain** de refus (tous les critères connus) fait refuser l'apply **s'il est introduit par les
//! écritures en attente** : la simulation est faite avant (état de départ, nos écritures défaites) et après
//! ([`assess`]) ; un refus déjà présent avant n'est qu'un avertissement, sauf sur le chemin par lequel le MCP joint
//! l'API en ce moment (la configuration enregistrée contredit alors celle chargée : refus prudent). Un verdict
//! **possible** (alias, source restreinte, interface inconnue, critère non simulé comme une passerelle forcée ou une
//! planification, aucune règle automatique lue…) exige une confirmation renforcée.
//!
//! Chemin évalué : quand l'adresse source du MCP est connue, seule l'interface par laquelle il joint l'API (états pf
//! TCP établis de cette source ; états illisibles : interface dont le réseau la contient, [`mcp_arrival`]) ; sinon
//! (NAT, proxy…) toutes les interfaces d'arrivée observées, comme avant.
use std::net::IpAddr;

use serde::Serialize;
use serde_json::Value;

/// Interface d'arrivée du trafic d'administration et ses groupes d'interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrival {
    pub interface: String,
    pub groups: Vec<String>,
}

/// Ce que l'on sait du lien vers l'API.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApiTarget {
    /// Hôte de `OPNSENSE_URL` (IP ou nom).
    pub host: String,
    pub port: u16,
    /// Adresse de l'API : l'hôte s'il est une IP, sinon le nom résolu (`None` = inconnue).
    pub address: Option<IpAddr>,
    /// Identifiants OPNsense des interfaces qui portent l'adresse de l'API (`lan`, `opt1`…) ; vide = inconnu.
    pub interfaces: Vec<String>,
    /// Groupes d'interfaces contenant l'une de ces interfaces.
    pub groups: Vec<String>,
    /// Interfaces d'arrivée des connexions d'administration observées (états pf vers l'API) ; vide = celles qui
    /// portent l'adresse de l'API.
    pub arrival: Vec<Arrival>,
    /// Tous les groupes d'interfaces (priorité pf d'une règle de groupe).
    pub all_groups: Vec<String>,
    /// Adresses source observées des connexions d'administration (vide = inconnues).
    pub clients: Vec<IpAddr>,
    /// Réseaux des interfaces (`lan` → 192.168.1.0/24), pour les sources et destinations « réseau d'interface ».
    pub networks: Vec<(String, IpAddr, u8)>,
    /// `true` : `arrival` est le chemin par lequel le MCP lui-même joint l'API en ce moment ([`mcp_arrival`]).
    pub observed: bool,
    /// Périphérique de chaque interface (`opt4` → `wg1`), pour l'appartenance aux groupes système
    /// ([`SYSTEM_GROUPS`]).
    pub devices: Vec<(String, String)>,
}

impl ApiTarget {
    pub fn new(host: &str, port: u16) -> Self {
        let host = host.trim_matches(|c| c == '[' || c == ']').to_owned();
        Self { address: host.parse().ok(), host, port, ..Default::default() }
    }
    pub fn ip(&self) -> Option<IpAddr> {
        self.address
    }
    /// Interfaces d'arrivée effectives (observées, sinon celles de l'adresse de l'API, avec leurs groupes).
    fn arrivals(&self) -> Vec<Arrival> {
        if !self.arrival.is_empty() {
            return self.arrival.clone();
        }
        self.interfaces.iter().map(|i| Arrival { interface: i.clone(), groups: self.groups.clone() }).collect()
    }
}

/// Groupes d'interfaces créés par OPNsense (`GroupField::getStaticChildren`) : leurs membres, rattachés par
/// `ifconfig … group` au démarrage du service, ne figurent pas dans `firewall/group/search_item`.
const SYSTEM_GROUPS: [&str; 3] = ["wireguard", "openvpn", "enc0"];

/// Groupe système d'un périphérique (`wg1` → `wireguard`, `ovpns2` → `openvpn`).
fn system_group(device: &str) -> Option<&'static str> {
    let numbered = |prefix: &str| {
        device.strip_prefix(prefix).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    if numbered("wg") {
        Some("wireguard")
    } else if numbered("ovpns") || numbered("ovpnc") {
        Some("openvpn")
    } else {
        (device == "enc0").then_some("enc0")
    }
}

/// Caractère invisible ou trompeur dans un texte montré à l'humain : contrôles (Cc), formats (Cf : bidi, largeur
/// nulle…), séparateurs de ligne et de paragraphe (Zl, Zp). Liste des formats unique : [`super::text::is_invisible`].
pub fn is_invisible(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || super::text::is_invisible(c)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Un critère n'est pas évaluable (alias, source restreinte, interface inconnue…) : confirmation renforcée.
    Possible,
    /// Tous les critères correspondent : l'apply est refusé.
    Certain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub kind: &'static str,
    pub uuid: String,
    pub description: String,
    pub severity: Severity,
    pub reason: String,
}

impl Finding {
    pub fn line(&self) -> String {
        let label = if self.description.is_empty() { String::new() } else { format!(" « {} »", self.description) };
        format!("{} {}{label} : {}", self.kind, self.uuid, self.reason)
    }
}

/// Règles à examiner (lignes de `search_rule`, règles automatiques comprises).
#[derive(Debug, Default)]
pub struct Ruleset<'a> {
    pub filter: &'a [Value],
    pub d_nat: &'a [Value],
    pub one_to_one: &'a [Value],
}

/// Résultat d'un critère : non, peut-être, oui.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hit {
    No,
    Maybe,
    Yes,
}

impl Hit {
    fn and(self, other: Hit) -> Hit {
        self.min(other)
    }
    fn or(self, other: Hit) -> Hit {
        self.max(other)
    }
    fn negate(self) -> Hit {
        match self {
            Hit::No => Hit::Yes,
            Hit::Maybe => Hit::Maybe,
            Hit::Yes => Hit::No,
        }
    }
}

/// Valeur texte d'un champ (nom pointé « destination.port » ou objet imbriqué) ; booléens et nombres en "1"/"0".
fn text(row: &Value, field: &str) -> String {
    let v = row.get(field).or_else(|| field.split('.').try_fold(row, |v, s| v.get(s)));
    match v {
        Some(Value::String(s)) => s.trim().to_owned(),
        Some(Value::Bool(b)) => if *b { "1" } else { "0" }.into(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn truthy(row: &Value, field: &str) -> bool {
    matches!(text(row, field).to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

fn list(raw: &str) -> Vec<String> {
    raw.split([',', '\n']).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect()
}

fn is_automatic(row: &Value) -> bool {
    truthy(row, "is_automatic") || truthy(row, "legacy")
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse().ok()?),
        None => (s, if s.contains(':') { 128 } else { 32 }),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (bits <= max).then_some((ip, bits))
}

fn cidr_contains(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits)) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - u32::from(bits)) };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// Ports connus des champs PortField (`PortField::getWellKnown`) utiles ici.
fn well_known(name: &str) -> Option<u16> {
    match name.to_ascii_lowercase().as_str() {
        "http" | "www" => Some(80),
        "https" => Some(443),
        "ssh" => Some(22),
        "http-alt" => Some(8080),
        _ => None,
    }
}

/// Le champ port (vide = tous ; nombre, plage « a:b » ou « a-b », nom connu, alias) couvre-t-il `port` ?
fn port_hit(raw: &str, port: u16) -> Hit {
    let items = list(raw);
    if items.is_empty() || items.iter().any(|p| p.eq_ignore_ascii_case("any")) {
        return Hit::Yes;
    }
    items.iter().fold(Hit::No, |acc, p| {
        let one = if let Ok(n) = p.parse::<u16>() {
            if n == port { Hit::Yes } else { Hit::No }
        } else if let Some((a, b)) = p.split_once([':', '-']) {
            match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                (Ok(a), Ok(b)) if a <= port && port <= b => Hit::Yes,
                (Ok(_), Ok(_)) => Hit::No,
                _ => Hit::Maybe,
            }
        } else if let Some(n) = well_known(p) {
            if n == port { Hit::Yes } else { Hit::No }
        } else {
            // alias de ports : contenu non résolu
            Hit::Maybe
        };
        acc.or(one)
    })
}

/// Le réseau de destination (liste) désigne-t-il l'adresse de l'API ?
fn address_hit(raw: &str, target: &ApiTarget) -> Hit {
    let items = list(raw);
    if items.is_empty() {
        return Hit::Yes;
    }
    let ip = target.ip();
    items.iter().fold(Hit::No, |acc, item| {
        let lower = item.to_ascii_lowercase();
        let one = if lower == "any" || lower == "(self)" || lower == "self" || lower == "this firewall" {
            Hit::Yes
        } else if let Some((net, bits)) = parse_cidr(item) {
            match ip {
                Some(ip) if cidr_contains(net, bits, ip) => Hit::Yes,
                Some(_) => Hit::No,
                None => Hit::Maybe,
            }
        } else if let Some(ifname) = item.strip_suffix("ip").filter(|n| looks_like_interface(n)) {
            // « lanip » : adresse du pare-feu sur l'interface. Comme `Rule::loadAliasMap`, seulement pour `wan`, `lan`
            // et `optN`, casse comprise : « FW_VIP », « mgmt_ip » ou « LANIP » sont des alias.
            interface_name_hit(ifname, target)
        } else if target.interfaces.iter().any(|i| i == item) {
            // « lan » : réseau de l'interface, qui contient l'adresse du pare-feu sur cette interface
            Hit::Yes
        } else if let Some(hit) = ip.and_then(|ip| network_hit(item, ip, target)) {
            hit
        } else if looks_like_interface(item) && !target.interfaces.is_empty() {
            Hit::No
        } else {
            // alias (hôtes, réseaux, GeoIP…) ou interface inconnue : non résolu
            Hit::Maybe
        };
        acc.or(one)
    })
}

/// Identifiants d'interface OPNsense (`wan`, `lan`, `optN`) : jamais des alias.
fn looks_like_interface(name: &str) -> bool {
    name == "wan"
        || name == "lan"
        || name.strip_prefix("opt").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn interface_name_hit(name: &str, target: &ApiTarget) -> Hit {
    if target.interfaces.is_empty() {
        return Hit::Maybe;
    }
    let hit = target.interfaces.iter().chain(&target.groups).any(|i| i.eq_ignore_ascii_case(name));
    if hit { Hit::Yes } else { Hit::No }
}

/// Réseau d'une interface (`lan`) contenant `ip` ; `None` si le réseau de ce nom est inconnu.
fn network_hit(name: &str, ip: IpAddr, target: &ApiTarget) -> Option<Hit> {
    let nets: Vec<&(String, IpAddr, u8)> = target.networks.iter().filter(|(i, _, _)| i == name).collect();
    if nets.is_empty() {
        return None;
    }
    Some(if nets.iter().any(|(_, n, b)| cidr_contains(*n, *b, ip)) { Hit::Yes } else { Hit::No })
}

/// Les interfaces d'une règle (liste, vide = flottante sur toutes) couvrent-elles l'interface d'arrivée du trafic
/// d'administration ? Plusieurs interfaces d'arrivée possibles : oui pour toutes, non pour aucune, sinon peut-être.
fn interfaces_hit(raw: &str, negated: bool, target: &ApiTarget) -> Hit {
    let items = list(raw);
    if items.is_empty() {
        return Hit::Yes;
    }
    let arrivals = target.arrivals();
    if arrivals.is_empty() {
        return Hit::Maybe;
    }
    let covered = |a: &Arrival| {
        let listed = items.iter().fold(Hit::No, |acc, i| {
            acc.or(if i.eq_ignore_ascii_case(&a.interface) || a.groups.iter().any(|g| g.eq_ignore_ascii_case(i)) {
                Hit::Yes
            } else {
                system_group_hit(i, a, target)
            })
        });
        if negated { listed.negate() } else { listed }
    };
    let hits: Vec<Hit> = arrivals.iter().map(covered).collect();
    if hits.iter().all(|h| *h == hits[0]) { hits[0] } else { Hit::Maybe }
}

/// Une règle sur un groupe système couvre-t-elle l'interface d'arrivée ? D'après son périphérique ; inconnu :
/// peut-être.
fn system_group_hit(group: &str, arrival: &Arrival, target: &ApiTarget) -> Hit {
    let Some(group) = SYSTEM_GROUPS.iter().find(|g| g.eq_ignore_ascii_case(group)) else { return Hit::No };
    // Arrivée connue par son seul groupe (tunnel non assigné, voir [`admin_flows`]).
    if SYSTEM_GROUPS.contains(&arrival.interface.as_str()) {
        return Hit::No;
    }
    match target.devices.iter().find(|(i, _)| i.eq_ignore_ascii_case(&arrival.interface)) {
        Some((_, device)) if system_group(device) == Some(group) => Hit::Yes,
        Some(_) => Hit::No,
        None => Hit::Maybe,
    }
}

fn protocol_hit(raw: &str) -> Hit {
    match raw.to_ascii_lowercase().as_str() {
        "" | "any" | "tcp" | "tcp/udp" => Hit::Yes,
        _ => Hit::No,
    }
}

fn family_hit(raw: &str, target: &ApiTarget) -> Hit {
    match (raw, target.ip()) {
        ("inet", Some(IpAddr::V6(_))) | ("inet6", Some(IpAddr::V4(_))) => Hit::No,
        _ => Hit::Yes,
    }
}

/// La source d'une règle couvre-t-elle les clients d'administration ? Source quelconque = oui ; adresses ou réseaux
/// d'interface comparés aux clients observés (tous = oui, aucun = non, certains = peut-être) ; alias, port source ou
/// clients inconnus = peut-être.
fn source_hit(net: &str, negated: bool, port: &str, target: &ApiTarget) -> Hit {
    if !port.trim().is_empty() {
        return Hit::Maybe;
    }
    let items = list(net);
    let any = items.is_empty() || items.iter().all(|n| n.eq_ignore_ascii_case("any"));
    let hit = if any {
        Hit::Yes
    } else if target.clients.is_empty() {
        Hit::Maybe
    } else {
        items.iter().fold(Hit::No, |acc, item| {
            let per_client: Vec<Option<bool>> = target
                .clients
                .iter()
                .map(|c| {
                    if let Some((n, b)) = parse_cidr(item) {
                        Some(cidr_contains(n, b, *c))
                    } else {
                        network_hit(item, *c, target).map(|h| h == Hit::Yes)
                    }
                })
                .collect();
            let one = if per_client.iter().any(Option::is_none) {
                Hit::Maybe
            } else if per_client.iter().all(|m| *m == Some(true)) {
                Hit::Yes
            } else if per_client.iter().all(|m| *m == Some(false)) {
                Hit::No
            } else {
                Hit::Maybe
            };
            acc.or(one)
        })
    };
    match (negated, hit) {
        (false, h) => h,
        (true, Hit::Yes) => Hit::No,
        (true, Hit::No) => Hit::Yes,
        (true, Hit::Maybe) => Hit::Maybe,
    }
}

/// Critères de pf non évalués par la simulation qui peuvent écarter la règle (ou, pour une règle `pass`, en détourner
/// le trafic) : planification, marque, interface de réception, TOS, priorité VLAN, passerelle forcée (route-to) et
/// `divert-to`. Une passerelle est sans effet sur un refus (`FilterRule::parseFilterRules` la retire).
fn unmodelled(row: &Value) -> bool {
    let set = |f: &str| !text(row, f).is_empty();
    ["sched", "tagged", "received-on", "tos"].iter().any(|f| set(f))
        // règles automatiques : `prio` y est l'ordre d'évaluation, pas la priorité VLAN
        || (!is_automatic(row) && set("prio"))
        || (action(row) == "pass" && (set("gateway") || set("divert-to")))
}

/// Drapeaux TCP exigés par la règle (`tcpflags1` levés parmi `tcpflags2`) : satisfaits par un SYN (nouvelle
/// connexion) ?
fn flags_hit(row: &Value) -> Hit {
    let mask = list(&text(row, "tcpflags2").to_ascii_lowercase());
    if mask.is_empty() || truthy(row, "tcpflags_any") || !text(row, "protocol").eq_ignore_ascii_case("tcp") {
        return Hit::Yes;
    }
    let wanted = list(&text(row, "tcpflags1").to_ascii_lowercase());
    let syn = mask.iter().any(|f| f == "syn");
    if wanted.iter().all(|f| f == "syn") && wanted.is_empty() != syn { Hit::Yes } else { Hit::Maybe }
}

/// Une règle de filtrage (forme MVC) laisse-t-elle passer ou bloque-t-elle le trafic vers l'API ?
fn filter_hit(row: &Value, target: &ApiTarget) -> Hit {
    let enabled = text(row, "enabled").is_empty() || truthy(row, "enabled");
    if !enabled || truthy(row, "disabled") {
        return Hit::No;
    }
    let direction = text(row, "direction").to_ascii_lowercase();
    if direction == "out" {
        return Hit::No;
    }
    let mut hit = interfaces_hit(&text(row, "interface"), truthy(row, "interfacenot"), target)
        .and(family_hit(&text(row, "ipprotocol"), target))
        .and(protocol_hit(&text(row, "protocol")))
        .and(port_hit(&text(row, "destination_port"), target.port))
        .and(address_hit(&text(row, "destination_net"), target))
        .and(source_hit(&text(row, "source_net"), truthy(row, "source_not"), &text(row, "source_port"), target))
        .and(flags_hit(row));
    if truthy(row, "destination_not") || unmodelled(row) {
        hit = hit.and(Hit::Maybe);
    }
    hit
}

fn action(row: &Value) -> String {
    let a = text(row, "action").to_ascii_lowercase();
    if a.is_empty() { "pass".into() } else { a }
}

fn quick(row: &Value) -> bool {
    text(row, "quick").is_empty() || truthy(row, "quick")
}

fn sequence(row: &Value) -> u64 {
    text(row, "sequence").parse().unwrap_or(u64::MAX / 2)
}

/// Position de la règle dans l'évaluation pf : `sort_order` d'OPNsense (« priorité.séquence »), sinon priorité
/// déduite (`prio_group`, ou : règle automatique sans indication en tête, flottante 200000, groupe 300000,
/// interface 400000) puis `sequence`.
fn order_key(row: &Value, target: &ApiTarget) -> (u64, u64) {
    let sort = text(row, "sort_order");
    if let Some((p, s)) = sort.split_once('.')
        && let (Ok(p), Ok(s)) = (p.parse::<u64>(), s.parse::<u64>())
    {
        return (p, s);
    }
    let prio = text(row, "prio_group").parse::<u64>().unwrap_or_else(|_| {
        let ifaces = list(&text(row, "interface"));
        if is_automatic(row) {
            0
        } else if ifaces.len() != 1 || truthy(row, "interfacenot") {
            200_000
        } else if target.all_groups.iter().any(|g| g.eq_ignore_ascii_case(&ifaces[0]))
            || SYSTEM_GROUPS.iter().any(|g| g.eq_ignore_ascii_case(&ifaces[0]))
        {
            300_000
        } else {
            400_000
        }
    });
    (prio, sequence(row))
}

fn description(row: &Value) -> String {
    let d = text(row, "description");
    let d = if d.is_empty() { text(row, "descr") } else { d };
    d.chars().filter(|c| !is_invisible(*c)).take(60).collect()
}

fn uuid(row: &Value) -> String {
    text(row, "uuid")
}

/// L'anti-lockout automatique d'OPNsense (règle `pass` en tête, ou `no rdr` pour le NAT) couvre-t-il ce lien ?
fn anti_lockout(rows: &[Value], target: &ApiTarget, nat: bool) -> bool {
    rows.iter().filter(|r| is_automatic(r)).any(|r| {
        let label = format!("{} {}", text(r, "description"), text(r, "descr")).to_ascii_lowercase();
        let port_field = if nat { "destination.port" } else { "destination_port" };
        label.contains("anti-lockout")
            && (!nat || truthy(r, "nordr"))
            && interfaces_hit(&text(r, "interface"), false, target) == Hit::Yes
            && !target.arrivals().is_empty()
            && port_hit(&text(r, port_field), target.port) == Hit::Yes
    })
}

/// Verdict simulé de pf pour le trafic d'administration : actions possibles et règles qui en décident.
struct Verdict<'a> {
    /// `true` : la seule issue possible est le refus.
    certain_block: bool,
    /// Le refus est possible (issue incertaine ou certaine).
    may_block: bool,
    /// Règles de refus qui décident ou peuvent décider ; `None` = refus par défaut d'OPNsense.
    blockers: Vec<Option<&'a Value>>,
}

fn is_block(action: &str) -> bool {
    action == "block" || action == "reject"
}

/// Simule l'évaluation pf : première règle `quick` qui correspond, sinon dernière règle non `quick` qui correspond,
/// sinon refus par défaut. Une correspondance incertaine ouvre plusieurs issues.
fn simulate<'a>(target: &ApiTarget, rows: &'a [Value]) -> Verdict<'a> {
    let mut ordered: Vec<&Value> = rows
        .iter()
        .filter(|r| {
            let a = action(r);
            a == "pass" || is_block(&a)
        })
        .collect();
    ordered.sort_by_key(|r| order_key(r, target));
    // Issues possibles : (action, règle) ; quick incertaines rencontrées avant la décision.
    let mut quick_maybe: Vec<(String, &Value)> = Vec::new();
    // Dernière non-quick certaine, et non-quick incertaines qui la suivent.
    let mut base: Option<(String, &Value)> = None;
    let mut after_base: Vec<(String, &Value)> = Vec::new();
    let mut decided: Option<(String, &Value)> = None;
    for row in ordered {
        let hit = filter_hit(row, target);
        if hit == Hit::No {
            continue;
        }
        let a = action(row);
        match (quick(row), hit) {
            (true, Hit::Yes) => {
                decided = Some((a, row));
                break;
            }
            (true, _) => quick_maybe.push((a, row)),
            (false, Hit::Yes) => {
                base = Some((a, row));
                after_base.clear();
            }
            (false, _) => after_base.push((a, row)),
        }
    }
    let mut outcomes: Vec<(String, Option<&Value>)> = quick_maybe.into_iter().map(|(a, r)| (a, Some(r))).collect();
    match decided {
        Some((a, r)) => outcomes.push((a, Some(r))),
        None => {
            match base {
                Some((a, r)) => outcomes.push((a, Some(r))),
                None => outcomes.push(("block".into(), None)),
            }
            outcomes.extend(after_base.into_iter().map(|(a, r)| (a, Some(r))));
        }
    }
    let blockers: Vec<Option<&Value>> = outcomes.iter().filter(|(a, _)| is_block(a)).map(|(_, r)| *r).collect();
    Verdict { certain_block: outcomes.iter().all(|(a, _)| is_block(a)), may_block: !blockers.is_empty(), blockers }
}

fn arrival_label(target: &ApiTarget) -> String {
    let names: Vec<String> = target.arrivals().into_iter().map(|a| a.interface).collect();
    if names.is_empty() { "interface d'arrivée inconnue".into() } else { format!("interface {}", names.join(",")) }
}

/// Règles susceptibles de couper l'accès à l'API après rechargement, de la plus grave à la moins grave.
pub fn analyze(target: &ApiTarget, rules: &Ruleset<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    // ---- filtrage : verdict simulé ----
    let verdict = simulate(target, rules.filter);
    if verdict.may_block {
        // Sans aucune règle automatique lue (anti-lockout, refus par défaut…), la réponse d'OPNsense est inattendue :
        // le refus par défaut n'est alors pas tenu pour certain.
        let automatic_seen = rules.filter.iter().any(is_automatic);
        let resolved = !target.arrivals().is_empty();
        for blocker in &verdict.blockers {
            let certain = verdict.certain_block && resolved && (blocker.is_some() || automatic_seen);
            let severity = if certain { Severity::Certain } else { Severity::Possible };
            let unresolved = if certain { "" } else { " ; critère non résolu (alias, source, interface ou ordre)" };
            out.push(match blocker {
                Some(row) => Finding {
                    kind: "firewall.filter.rule",
                    uuid: uuid(row),
                    description: description(row),
                    severity,
                    reason: format!(
                        "{} vers {}:{} ({}){unresolved}",
                        action(row),
                        target.host,
                        target.port,
                        arrival_label(target)
                    ),
                },
                None => Finding {
                    kind: "firewall.filter.rule",
                    uuid: "default-deny".into(),
                    description: String::new(),
                    severity,
                    reason: format!(
                        "aucune règle pass ne laisse entrer {}:{} ({}) : refus par défaut d'OPNsense{unresolved}{}",
                        target.host,
                        target.port,
                        arrival_label(target),
                        if automatic_seen { "" } else { " ; aucune règle automatique lue (réponse inattendue)" }
                    ),
                },
            });
        }
    }
    // ---- port-forward ----
    if !anti_lockout(rules.d_nat, target, true) {
        for row in rules.d_nat.iter().filter(|r| !is_automatic(r)) {
            if truthy(row, "disabled") || truthy(row, "nordr") {
                continue;
            }
            let mut hit = interfaces_hit(&text(row, "interface"), false, target)
                .and(family_hit(&text(row, "ipprotocol"), target))
                .and(protocol_hit(&text(row, "protocol")))
                .and(port_hit(&text(row, "destination.port"), target.port))
                .and(address_hit(&text(row, "destination.network"), target))
                .and(source_hit(
                    &text(row, "source.network"),
                    truthy(row, "source.not"),
                    &text(row, "source.port"),
                    target,
                ));
            if truthy(row, "destination.not") || !text(row, "tagged").is_empty() {
                hit = hit.and(Hit::Maybe);
            }
            if hit == Hit::No {
                continue;
            }
            let to = text(row, "target");
            out.push(Finding {
                kind: "firewall.d_nat.rule",
                uuid: uuid(row),
                description: description(row),
                severity: if hit == Hit::Yes { Severity::Certain } else { Severity::Possible },
                reason: format!(
                    "redirige {}:{} vers {}{}",
                    target.host,
                    target.port,
                    if to.is_empty() { "une autre cible" } else { to.as_str() },
                    if hit == Hit::Maybe { " ; critère non résolu (alias, source ou interface)" } else { "" }
                ),
            });
        }
    }
    // ---- NAT 1:1 ----
    if let Some(ip) = target.ip() {
        for row in rules.one_to_one {
            let enabled = text(row, "enabled").is_empty() || truthy(row, "enabled");
            let Some((net, bits)) = parse_cidr(&text(row, "external")) else { continue };
            if !enabled || !cidr_contains(net, bits, ip) {
                continue;
            }
            if interfaces_hit(&text(row, "interface"), false, target) == Hit::No {
                continue;
            }
            out.push(Finding {
                kind: "firewall.one_to_one.rule",
                uuid: uuid(row),
                description: description(row),
                severity: Severity::Possible,
                reason: format!("traduit l'adresse externe {} (adresse de l'API) vers un hôte interne", target.host),
            });
        }
    }
    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out
}

/// Constats répartis selon l'effet des écritures en attente ([`assess`]).
#[derive(Debug, Default)]
pub struct Assessment {
    /// Refus certain introduit par les écritures en attente, ou dont l'origine ne peut être établie : apply refusé.
    pub refused: Vec<Finding>,
    /// Refus certain déjà présent avant les écritures en attente, hors du chemin du MCP : avertissement seulement.
    pub preexisting: Vec<Finding>,
    /// Refus possible : confirmation renforcée.
    pub possible: Vec<Finding>,
}

/// Compare la simulation avant (`before` : état de départ, `None` = inconnu) et après les écritures en attente.
/// Refus certain après : refusé s'il est nouveau, si l'état de départ est inconnu, ou s'il était déjà là sur le chemin
/// par lequel le MCP joint l'API (`observed` : contradiction avec la connexion en cours, une modification non appliquée
/// faite hors du MCP la couperait) ; sinon pré-existant. Filtrage : comparé sur le verdict (refus certain avant ou
/// non) ; NAT : règle par règle (uuid).
pub fn assess(target: &ApiTarget, before: Option<&Ruleset<'_>>, after: &Ruleset<'_>) -> Assessment {
    let before = before.map(|b| analyze(target, b));
    let mut out = Assessment::default();
    for mut f in analyze(target, after) {
        if f.severity == Severity::Possible {
            out.possible.push(f);
            continue;
        }
        let already = before.as_ref().map(|b| {
            b.iter().any(|o| {
                o.severity == Severity::Certain
                    && o.kind == f.kind
                    && (f.kind == "firewall.filter.rule" || o.uuid == f.uuid)
            })
        });
        match already {
            Some(true) if !target.observed => out.preexisting.push(f),
            Some(true) => {
                f.reason.push_str(
                    " ; déjà dans la configuration enregistrée alors que le MCP joint l'API par ce chemin (modification non appliquée faite hors du MCP ?)",
                );
                out.refused.push(f);
            }
            _ => out.refused.push(f),
        }
    }
    out
}

/// [`assess`] pour chaque adresse de l'API : `target`, puis `others` quand le nom d'hôte en a plusieurs (double pile ;
/// le client HTTP peut utiliser l'une ou l'autre). Une adresse par laquelle le MCP est vu passer compte autant que
/// `target`. Une autre ne fait refuser que si le blocage est nouveau **et** que le chemin du MCP est inconnu ; sinon ses
/// blocages certains nouveaux sont signalés comme possibles (une IPv6 volontairement fermée ne refuse pas tout apply).
pub fn assess_all(
    target: &ApiTarget,
    others: &[ApiTarget],
    before: Option<&Ruleset<'_>>,
    after: &Ruleset<'_>,
) -> Assessment {
    fn add(list: &mut Vec<Finding>, f: Finding) {
        if !list.iter().any(|o| o.kind == f.kind && o.uuid == f.uuid) {
            list.push(f);
        }
    }
    let mut out = assess(target, before, after);
    for t in others {
        let address = t.ip().map(|ip| format!(" ; adresse {ip} de l'API")).unwrap_or_default();
        let labelled = |f: Finding, severity: Severity, note: &str| Finding {
            reason: format!("{}{address}{note}", f.reason),
            severity,
            ..f
        };
        let a = assess(t, before, after);
        for f in a.refused {
            if t.observed || (!target.observed && before.is_some()) {
                add(&mut out.refused, labelled(f, Severity::Certain, ""));
            } else {
                let note = ", que le MCP n'utilise pas à sa connaissance";
                add(&mut out.possible, labelled(f, Severity::Possible, note));
            }
        }
        for f in a.preexisting {
            // Chemin du MCP observé ailleurs : blocage sans effet sur lui et déjà là, rien à signaler.
            if !target.observed {
                add(&mut out.possible, labelled(f, Severity::Possible, ", blocage déjà présent"));
            }
        }
        for f in a.possible {
            add(&mut out.possible, labelled(f, Severity::Possible, ""));
        }
    }
    out
}

/// État pf entrant d'une connexion TCP établie dans les deux sens (`ESTABLISHED:ESTABLISHED`) : un SYN usurpé ou
/// une connexion en cours d'ouverture ou de fermeture n'en est pas un.
fn established_inbound(s: &Value) -> bool {
    !text(s, "direction").eq_ignore_ascii_case("out")
        && text(s, "proto").eq_ignore_ascii_case("tcp")
        && text(s, "state").eq_ignore_ascii_case("ESTABLISHED:ESTABLISHED")
}

/// Interfaces par lesquelles le MCP lui-même joint l'API, d'après son adresse source `source`. États pf lus
/// (`states`) : interface d'arrivée des états entrants TCP établis de cette source (la propre connexion du MCP y
/// figure, les lectures passant par elle) ; aucun (adresse traduite : NAT d'un conteneur, d'un routeur ou d'un
/// tunnel) ou plusieurs interfaces (état usurpé ?) : indéterminable, sans repli sur les réseaux d'interface (une
/// coïncidence d'adressage). États illisibles : interfaces dont le réseau contient `source`. Vide : indéterminable.
pub fn mcp_arrival(
    states: Option<&[Value]>,
    interfaces: &[Value],
    ip: IpAddr,
    port: u16,
    source: IpAddr,
) -> Vec<String> {
    if let Some(states) = states {
        let own: Vec<Value> = states
            .iter()
            .filter(|s| text(s, "src_addr").parse::<IpAddr>().ok() == Some(source) && established_inbound(s))
            .cloned()
            .collect();
        let (arrival, _) = admin_flows(&own, interfaces, ip, port);
        return if arrival.len() == 1 { arrival } else { Vec::new() };
    }
    let mut out: Vec<String> = Vec::new();
    for (id, net, bits) in networks_of(interfaces) {
        if cidr_contains(net, bits, source) && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// Interfaces OPNsense (`identifier`) qui portent l'adresse `ip`, d'après `interfaces/overview/interfaces_info`.
pub fn interfaces_with_address(rows: &[Value], ip: IpAddr) -> Vec<String> {
    let has = |r: &Value| {
        let mut addrs: Vec<String> = ["addr4", "addr6"].iter().map(|f| text(r, f)).collect();
        for fam in ["ipv4", "ipv6"] {
            if let Some(items) = r.get(fam).and_then(Value::as_array) {
                addrs.extend(items.iter().map(|i| text(i, "ipaddr")));
            }
        }
        addrs.iter().any(|a| a.split('/').next().and_then(|s| s.parse::<IpAddr>().ok()) == Some(ip))
    };
    rows.iter().filter(|r| has(r)).map(|r| text(r, "identifier")).filter(|i| !i.is_empty()).collect()
}

/// Groupes d'interfaces (`firewall/group/search_item` : `ifname`, `members`) contenant l'une des interfaces.
pub fn groups_of(rows: &[Value], interfaces: &[String]) -> Vec<String> {
    rows.iter()
        .filter(|g| list(&text(g, "members")).iter().any(|m| interfaces.iter().any(|i| i.eq_ignore_ascii_case(m))))
        .map(|g| text(g, "ifname"))
        .filter(|n| !n.is_empty())
        .collect()
}

/// Interfaces d'arrivée et adresses des clients des connexions d'administration, d'après les états pf
/// (`diagnostics/firewall/query_states` : `iface` = périphérique, `direction`, `src_addr`, `dst_addr`, `dst_port`)
/// et les interfaces (`interfaces_info` : `identifier`, `device`).
pub fn admin_flows(states: &[Value], interfaces: &[Value], ip: IpAddr, port: u16) -> (Vec<String>, Vec<IpAddr>) {
    let mut arrival: Vec<String> = Vec::new();
    let mut clients: Vec<IpAddr> = Vec::new();
    for s in states {
        let dst = text(s, "dst_addr").parse::<IpAddr>().ok();
        let dport = text(s, "dst_port").parse::<u16>().ok();
        if dst != Some(ip) || dport != Some(port) || text(s, "direction").eq_ignore_ascii_case("out") {
            continue;
        }
        let dev = text(s, "iface");
        let shown = text(s, "interface");
        let ident = interfaces
            .iter()
            .find(|i| {
                (!dev.is_empty() && (text(i, "device") == dev || text(i, "if") == dev))
                    || (!shown.is_empty() && (text(i, "description") == shown || text(i, "identifier") == shown))
            })
            .map(|i| text(i, "identifier"))
            .filter(|i| !i.is_empty())
            // Tunnel non assigné : sans identifiant, il n'est visé que par les règles de son groupe système.
            .or_else(|| system_group(&dev).map(str::to_owned));
        if let Some(ident) = ident
            && !arrival.contains(&ident)
        {
            arrival.push(ident);
        }
        if let Ok(src) = text(s, "src_addr").parse::<IpAddr>()
            && !clients.contains(&src)
        {
            clients.push(src);
        }
    }
    (arrival, clients)
}

/// Périphérique de chaque interface (`identifier`, `device`) d'après `interfaces_info`.
pub fn devices_of(rows: &[Value]) -> Vec<(String, String)> {
    let device = |r: &Value| Some(text(r, "device")).filter(|d| !d.is_empty()).unwrap_or_else(|| text(r, "if"));
    rows.iter().map(|r| (text(r, "identifier"), device(r))).filter(|(i, d)| !i.is_empty() && !d.is_empty()).collect()
}

/// Réseaux des interfaces (`identifier`, réseau, préfixe) d'après `interfaces_info`.
pub fn networks_of(rows: &[Value]) -> Vec<(String, IpAddr, u8)> {
    let mut out = Vec::new();
    for r in rows {
        let id = text(r, "identifier");
        if id.is_empty() {
            continue;
        }
        let mut addrs: Vec<String> = ["addr4", "addr6"].iter().map(|f| text(r, f)).collect();
        for fam in ["ipv4", "ipv6"] {
            if let Some(items) = r.get(fam).and_then(Value::as_array) {
                addrs.extend(items.iter().map(|i| text(i, "ipaddr")));
            }
        }
        for a in addrs {
            if let Some((ip, bits)) = a.contains('/').then(|| parse_cidr(&a)).flatten()
                && bits < if ip.is_ipv4() { 32 } else { 128 }
                && !out.iter().any(|(i, n, b)| *i == id && *n == ip && *b == bits)
            {
                out.push((id.clone(), ip, bits));
            }
        }
    }
    out
}

/// Règles de filtrage qui citent l'alias `alias` (source ou destination) et portent sur le trafic d'administration :
/// modifier le contenu de cet alias (`alias_util`) peut ouvrir ou couper l'accès à l'API, immédiatement.
pub fn alias_findings(target: &ApiTarget, filter: &[Value], alias: &str) -> Vec<Finding> {
    filter
        .iter()
        .filter(|r| {
            ["source_net", "destination_net", "source_port", "destination_port"]
                .iter()
                .any(|f| list(&text(r, f)).iter().any(|i| i.eq_ignore_ascii_case(alias)))
        })
        .filter(|r| filter_hit(r, target) != Hit::No)
        .map(|r| Finding {
            kind: "firewall.filter.rule",
            uuid: uuid(r),
            description: description(r),
            severity: Severity::Possible,
            reason: format!("{} vers {}:{} selon le contenu de l'alias {alias}", action(r), target.host, target.port),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn lan() -> ApiTarget {
        ApiTarget { interfaces: vec!["lan".into()], ..ApiTarget::new("192.168.1.1", 443) }
    }

    fn block(extra: Value) -> Value {
        let mut r = json!({
            "uuid": "u-block", "enabled": "1", "action": "block", "quick": "1", "interface": "lan",
            "direction": "in", "ipprotocol": "inet", "protocol": "TCP", "source_net": "any",
            "destination_net": "(self)", "destination_port": "443", "sequence": "10", "description": "test"
        });
        for (k, v) in extra.as_object().unwrap() {
            r[k] = v.clone();
        }
        r
    }

    /// Règle automatique de refus par défaut (non quick) : présente dans toute réponse réelle de search_rule.
    fn default_deny() -> Value {
        json!({"uuid": "auto-deny", "is_automatic": true, "action": "block", "quick": "0", "interface": "",
            "direction": "in", "description": "Default deny / state violation rule"})
    }

    /// Règle « pass lan any » ordinaire, évaluée après la règle testée.
    fn allow_lan() -> Value {
        block(json!({"uuid": "u-allow", "action": "pass", "destination_net": "any", "destination_port": "",
            "sequence": "1000", "description": "allow lan"}))
    }

    fn analyze_filter(target: &ApiTarget, rows: &[Value]) -> Vec<Finding> {
        analyze(target, &Ruleset { filter: rows, ..Default::default() })
    }

    /// Règle testée, puis pass ordinaire et refus par défaut.
    fn with_allow(rule: Value) -> Vec<Value> {
        vec![rule, allow_lan(), default_deny()]
    }

    #[test]
    fn exact_block_on_api_interface_is_certain() {
        let f = analyze_filter(&lan(), &with_allow(block(json!({}))));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Certain);
        assert!(f[0].line().contains("u-block"));
    }

    #[test]
    fn block_variants() {
        let t = lan();
        let sev = |extra: Value| analyze_filter(&t, &with_allow(block(extra))).first().map(|f| f.severity);
        assert_eq!(sev(json!({"destination_net": "192.168.1.0/24"})), Some(Severity::Certain));
        assert_eq!(sev(json!({"destination_net": "lanip"})), Some(Severity::Certain));
        assert_eq!(sev(json!({"destination_net": "any", "destination_port": ""})), Some(Severity::Certain));
        assert_eq!(sev(json!({"destination_port": "400:500"})), Some(Severity::Certain));
        assert_eq!(sev(json!({"destination_port": "https"})), Some(Severity::Certain));
        assert_eq!(sev(json!({"interface": ""})), Some(Severity::Certain), "flottante");
        assert_eq!(sev(json!({"action": "reject"})), Some(Severity::Certain));
        // incertain
        assert_eq!(sev(json!({"destination_net": "MON_ALIAS"})), Some(Severity::Possible));
        assert_eq!(sev(json!({"source_net": "10.0.0.0/8"})), Some(Severity::Possible));
        assert_eq!(sev(json!({"destination_port": "PORTS_ADMIN"})), Some(Severity::Possible));
        // non quick : la règle pass quick qui suit l'emporte
        assert_eq!(sev(json!({"quick": "0"})), None);
        // sans rapport
        assert_eq!(sev(json!({"destination_port": "22"})), None);
        assert_eq!(sev(json!({"interface": "wan"})), None);
        assert_eq!(sev(json!({"interface": "lan", "interfacenot": "1"})), None);
        assert_eq!(sev(json!({"destination_net": "10.0.0.0/8"})), None);
        assert_eq!(sev(json!({"destination_net": "wanip"})), None);
        assert_eq!(sev(json!({"protocol": "UDP"})), None);
        assert_eq!(sev(json!({"enabled": "0"})), None);
        assert_eq!(sev(json!({"action": "pass"})), None);
        assert_eq!(sev(json!({"direction": "out"})), None);
        assert_eq!(sev(json!({"ipprotocol": "inet6"})), None);
    }

    /// Seuls « wanip », « lanip » et « optNip » désignent une interface : tout autre nom en « ip » est un alias, non résolu.
    #[test]
    fn aliases_ending_in_ip_are_not_interface_addresses() {
        let t = lan();
        for alias in ["FW_VIP", "mgmt_ip", "LANIP", "LAN", "ip"] {
            let rules = with_allow(block(json!({"destination_net": alias})));
            assert_eq!(analyze_filter(&t, &rules).first().map(|f| f.severity), Some(Severity::Possible), "{alias}");
            assert_eq!(alias_findings(&t, &rules, alias).len(), 1, "{alias} : alias du trafic d'administration");
            // pass vers cet alias : l'accès n'est pas tenu pour coupé
            let pass = [block(json!({"action": "pass", "destination_net": alias})), default_deny()];
            assert_eq!(analyze_filter(&t, &pass)[0].severity, Severity::Possible, "{alias}");
        }
        assert_eq!(address_hit("opt3ip", &t), Hit::No);
        assert_eq!(address_hit("lanip", &t), Hit::Yes);
    }

    /// Critères non simulés : ni refus certain, ni accès tenu pour certain ; valeurs vides ou ordinaires sans effet.
    #[test]
    fn unmodelled_criteria_are_uncertain() {
        let sev = |extra: Value| analyze_filter(&lan(), &with_allow(block(extra))).first().map(|f| f.severity);
        for extra in
            [json!({"sched": "nuit"}), json!({"tagged": "x"}), json!({"received-on": "wan"}), json!({"prio": "3"})]
        {
            assert_eq!(sev(extra.clone()), Some(Severity::Possible), "{extra}");
        }
        // passerelle ignorée par OPNsense sur un refus ; champs vides et SYN ordinaire
        for extra in [
            json!({"gateway": "WAN_GW"}),
            json!({"sched": "", "tagged": "", "gateway": "", "prio": "", "tos": ""}),
            json!({"tcpflags1": "syn", "tcpflags2": "syn,ack"}),
            json!({"tcpflags1": "ack", "tcpflags2": "ack", "tcpflags_any": "1"}),
        ] {
            assert_eq!(sev(extra.clone()), Some(Severity::Certain), "{extra}");
        }
        assert_eq!(sev(json!({"tcpflags1": "ack", "tcpflags2": "syn,ack"})), Some(Severity::Possible));
        // seule règle pass avec passerelle forcée ou planification : accès signalé, pas refusé
        for extra in [json!({"gateway": "WAN_GW"}), json!({"sched": "jour"})] {
            let mut pass = allow_lan();
            pass.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let f = analyze_filter(&lan(), &[pass, default_deny()]);
            assert_eq!(f[0].severity, Severity::Possible, "{extra}");
        }
        // `prio` d'une règle automatique : ordre d'évaluation
        let auto = json!({"uuid": "a", "is_automatic": true, "action": "pass", "interface": "lan", "prio": 1});
        assert!(analyze_filter(&lan(), &[auto, default_deny()]).is_empty());
    }

    /// Groupes système : appartenance d'après le périphérique, incertaine s'il est inconnu.
    #[test]
    fn system_groups_follow_the_arrival_device() {
        let on = |device: Option<&str>| ApiTarget {
            arrival: vec![Arrival { interface: "opt4".into(), groups: vec![] }],
            devices: device.map(|d| ("opt4".to_owned(), d.to_owned())).into_iter().collect(),
            ..lan()
        };
        assert_eq!(interfaces_hit("wireguard", false, &on(Some("wg1"))), Hit::Yes);
        assert_eq!(interfaces_hit("wireguard", true, &on(Some("wg1"))), Hit::No);
        assert_eq!(interfaces_hit("openvpn", false, &on(Some("ovpns1"))), Hit::Yes);
        assert_eq!(interfaces_hit("wireguard", false, &on(Some("igb1"))), Hit::No);
        assert_eq!(interfaces_hit("wireguard", false, &on(None)), Hit::Maybe);
        // tunnel non assigné : arrivée connue par son groupe
        let state = json!({"iface": "wg0", "direction": "in", "src_addr": "10.8.0.2", "dst_addr": "192.168.1.1",
            "dst_port": "443"});
        let info = [json!({"identifier": "", "device": "wg0"}), json!({"identifier": "lan", "device": "igb1"})];
        let (arrival, _) = admin_flows(&[state], &info, "192.168.1.1".parse().unwrap(), 443);
        assert_eq!(arrival, ["wireguard"]);
    }

    /// Nom à deux adresses : la seconde est évaluée aussi, sans refuser pour une adresse que le MCP n'utilise pas.
    #[test]
    fn every_resolved_address_is_assessed() {
        let v4 = lan();
        let v6 = ApiTarget { interfaces: vec!["lan".into()], ..ApiTarget::new("fd00::1", 443) };
        let allow6 = block(json!({"uuid": "allow6", "action": "pass", "ipprotocol": "inet6", "destination_net": "any",
            "destination_port": "", "sequence": "1000"}));
        let before = vec![allow_lan(), allow6, default_deny()];
        let mut after = before.clone();
        after.push(block(json!({"uuid": "block6", "ipprotocol": "inet6"})));
        let b = Ruleset { filter: &before, ..Default::default() };
        let a = Ruleset { filter: &after, ..Default::default() };
        let others = std::slice::from_ref(&v6);
        // chemin du MCP inconnu : blocage nouveau refusé ; état de départ inconnu, signalé seulement
        let new = assess_all(&v4, others, Some(&b), &a);
        assert_eq!(new.refused.iter().map(|f| f.uuid.as_str()).collect::<Vec<_>>(), ["block6"]);
        assert!(new.refused[0].reason.contains("adresse fd00::1"), "{:?}", new.refused);
        let unknown = assess_all(&v4, others, None, &a);
        assert!(unknown.refused.is_empty() && unknown.possible.len() == 1, "{unknown:?}");
        // MCP observé en IPv4 : signalé s'il est nouveau, passé sous silence s'il était déjà là
        let seen = ApiTarget { observed: true, ..v4.clone() };
        let new = assess_all(&seen, others, Some(&b), &a);
        assert!(new.refused.is_empty() && new.possible.len() == 1, "{new:?}");
        let old = assess_all(&seen, others, Some(&a), &a);
        assert!(old.refused.is_empty() && old.possible.is_empty() && old.preexisting.is_empty(), "{old:?}");
    }

    #[test]
    fn non_quick_block_without_later_pass_is_certain() {
        let f = analyze_filter(&lan(), &[block(json!({"quick": "0"})), default_deny()]);
        assert_eq!(f[0].severity, Severity::Certain);
    }

    #[test]
    fn unknown_api_interface_is_only_possible() {
        let t = ApiTarget::new("192.168.1.1", 443);
        let f = analyze_filter(&t, &with_allow(block(json!({}))));
        assert_eq!(f[0].severity, Severity::Possible);
    }

    #[test]
    fn interface_groups_are_resolved() {
        let groups = vec![json!({"ifname": "ADMIN", "members": "lan,opt2"})];
        let t = ApiTarget { groups: groups_of(&groups, &["lan".to_owned()]), ..lan() };
        assert_eq!(t.groups, vec!["ADMIN".to_owned()]);
        let f = analyze_filter(&t, &with_allow(block(json!({"interface": "ADMIN"}))));
        assert_eq!(f[0].severity, Severity::Certain);
    }

    #[test]
    fn anti_lockout_and_earlier_pass_protect() {
        let anti = json!({"uuid": "x", "legacy": true, "is_automatic": true, "action": "pass", "interface": "lan",
            "destination_net": "(self)", "destination_port": "443", "description": "anti-lockout rule"});
        assert!(analyze_filter(&lan(), &[anti.clone(), block(json!({})), default_deny()]).is_empty());
        // anti-lockout sur une autre interface : sans effet
        let mut other = anti;
        other["interface"] = json!("opt1");
        assert_eq!(analyze_filter(&lan(), &[other, block(json!({})), default_deny()]).len(), 1);
        // pass quick évaluée avant (sequence plus petite) : pf la retient, aucun constat
        let pass = block(json!({"uuid": "u-pass", "action": "pass", "sequence": "1"}));
        assert!(analyze_filter(&lan(), &[pass, block(json!({})), default_deny()]).is_empty());
    }

    /// Ordre réel de pf : une règle flottante (200000) passe avant une règle d'interface (400000), quelle que soit
    /// leur `sequence` ; une règle de groupe (300000) aussi.
    #[test]
    fn pf_order_floating_then_groups_then_interfaces() {
        let t = ApiTarget { groups: vec!["ADMIN".into()], all_groups: vec!["ADMIN".into()], ..lan() };
        let floating_block = block(json!({"uuid": "u-float", "interface": "", "sequence": "50"}));
        let lan_pass = block(json!({"uuid": "u-pass", "action": "pass", "sequence": "10"}));
        let f = analyze_filter(&t, &[lan_pass.clone(), floating_block, default_deny()]);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].uuid.as_str(), f[0].severity), ("u-float", Severity::Certain));
        let group_block = block(json!({"uuid": "u-group", "interface": "ADMIN", "sequence": "90"}));
        let f = analyze_filter(&t, &[lan_pass.clone(), group_block, default_deny()]);
        assert_eq!((f[0].uuid.as_str(), f[0].severity), ("u-group", Severity::Certain));
        // sort_order d'OPNsense prioritaire sur la déduction
        let ordered_pass = block(json!({"uuid": "u-pass", "action": "pass", "sort_order": "100000.0000001"}));
        let floating_block = block(json!({"uuid": "u-float", "interface": "", "sort_order": "200000.0000050"}));
        assert!(analyze_filter(&t, &[floating_block, ordered_pass, default_deny()]).is_empty());
    }

    /// Supprimer ou désactiver la règle pass qui laisse entrer l'admin : refus par défaut, certain.
    #[test]
    fn removed_or_disabled_admin_pass_is_a_default_deny_lockout() {
        let wg = ApiTarget { arrival: vec![Arrival { interface: "opt3".into(), groups: vec![] }], ..lan() };
        let pass_wg = block(json!({"uuid": "u-wg", "action": "pass", "interface": "opt3", "source_net": "any"}));
        assert!(analyze_filter(&wg, &[pass_wg.clone(), default_deny()]).is_empty());
        let mut disabled = pass_wg;
        disabled["enabled"] = json!("0");
        for rows in [vec![disabled, default_deny()], vec![default_deny()]] {
            let f = analyze_filter(&wg, &rows);
            assert_eq!(f.len(), 1, "{f:?}");
            // la règle automatique de refus par défaut décide
            assert_eq!((f[0].uuid.as_str(), f[0].severity), ("auto-deny", Severity::Certain));
            assert!(f[0].reason.contains("opt3"), "{}", f[0].reason);
        }
        // aucune règle automatique lue : réponse inattendue, seulement possible
        let f = analyze_filter(&wg, &[]);
        assert_eq!((f[0].uuid.as_str(), f[0].severity), ("default-deny", Severity::Possible));
        assert!(f[0].reason.contains("inattendue"));
    }

    /// Interface d'arrivée (VPN, autre VLAN) distincte de celle qui porte l'adresse de l'API.
    #[test]
    fn arrival_interface_is_used_rather_than_the_address_interface() {
        let wg = ApiTarget { arrival: vec![Arrival { interface: "wg0".into(), groups: vec![] }], ..lan() };
        let block_wg = block(json!({"uuid": "u-wg", "interface": "wg0", "destination_net": "192.168.1.1"}));
        let f = analyze_filter(&wg, &[block_wg.clone(), allow_lan(), default_deny()]);
        assert_eq!((f[0].uuid.as_str(), f[0].severity), ("u-wg", Severity::Certain));
        // une règle bloquante sur lan ne concerne pas un admin arrivant par wg0 (mais aucun pass sur wg0 : refus)
        let f = analyze_filter(&wg, &[block(json!({})), default_deny()]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].uuid, "auto-deny");
    }

    #[test]
    fn known_client_addresses_resolve_restricted_sources() {
        let t = ApiTarget {
            clients: vec!["192.168.1.20".parse().unwrap()],
            networks: vec![("lan".into(), "192.168.1.0".parse().unwrap(), 24)],
            ..lan()
        };
        let pass_lan_net = block(json!({"uuid": "u-pass", "action": "pass", "source_net": "lan", "sequence": "1"}));
        assert!(analyze_filter(&t, &[pass_lan_net, default_deny()]).is_empty());
        let other_net = block(json!({"uuid": "u-pass", "action": "pass", "source_net": "10.0.0.0/8"}));
        let f = analyze_filter(&t, &[other_net, default_deny()]);
        assert_eq!((f[0].uuid.as_str(), f[0].severity), ("auto-deny", Severity::Certain));
        let blocked_client = block(json!({"source_net": "192.168.1.20/32"}));
        assert_eq!(analyze_filter(&t, &with_allow(blocked_client))[0].severity, Severity::Certain);
    }

    #[test]
    fn admin_flows_come_from_pf_states() {
        let ifaces = vec![
            json!({"identifier": "lan", "device": "igb1", "description": "LAN", "addr4": "192.168.1.1/24"}),
            json!({"identifier": "opt3", "device": "wg0", "description": "WG"}),
        ];
        let states = vec![
            json!({"iface": "wg0", "direction": "in", "src_addr": "10.8.0.2", "dst_addr": "192.168.1.1", "dst_port": "443"}),
            json!({"iface": "igb1", "direction": "in", "src_addr": "192.168.1.5", "dst_addr": "192.168.1.1", "dst_port": "22"}),
            json!({"iface": "igb1", "direction": "out", "src_addr": "192.168.1.1", "dst_addr": "192.168.1.1", "dst_port": "443"}),
        ];
        let (arrival, clients) = admin_flows(&states, &ifaces, "192.168.1.1".parse().unwrap(), 443);
        assert_eq!(arrival, vec!["opt3".to_owned()]);
        assert_eq!(clients, vec!["10.8.0.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(networks_of(&ifaces), vec![("lan".to_owned(), "192.168.1.1".parse().unwrap(), 24)]);
    }

    #[test]
    fn alias_referenced_by_admin_rules_is_found() {
        let rows = [block(json!({"uuid": "u-a", "action": "pass", "source_net": "ADMINS"})), allow_lan()];
        let f = alias_findings(&lan(), &rows, "admins");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].uuid, "u-a");
        assert!(alias_findings(&lan(), &rows, "OTHER").is_empty());
    }

    #[test]
    fn invisible_characters_are_detected() {
        for c in ['\u{202E}', '\u{200B}', '\u{2066}', '\u{FEFF}', '\n', '\u{2028}'] {
            assert!(is_invisible(c), "{c:?}");
        }
        assert!(!is_invisible('é') && !is_invisible(' '));
    }

    #[test]
    fn port_forward_of_api_port() {
        let rdr = json!({"uuid": "u-rdr", "interface": "lan", "protocol": "tcp", "ipprotocol": "inet",
            "source.network": "any", "destination.network": "lanip", "destination.port": "443",
            "target": "192.168.1.50", "local-port": "443", "descr": "web"});
        let rs = |rows: &[Value]| analyze(&lan(), &Ruleset { d_nat: rows, ..Default::default() });
        let only_nat =
            |rows: &[Value]| rs(rows).into_iter().filter(|f| f.kind != "firewall.filter.rule").collect::<Vec<_>>();
        let f = only_nat(std::slice::from_ref(&rdr));
        assert_eq!(f[0].severity, Severity::Certain);
        assert!(f[0].reason.contains("192.168.1.50"));
        // désactivée, no rdr, autre port, protégée par l'anti-lockout automatique
        let mut off = rdr.clone();
        off["disabled"] = json!("1");
        assert!(only_nat(&[off]).is_empty());
        let mut port = rdr.clone();
        port["destination.port"] = json!("8443");
        assert!(only_nat(&[port]).is_empty());
        let anti = json!({"uuid": "automatic_x_1", "is_automatic": true, "nordr": "1", "interface": "lan",
            "destination.network": "lanip", "destination.port": "443",
            "descr": "Anti-lockout; prevent redirects for protected ports to this interface address"});
        assert!(only_nat(&[anti, rdr.clone()]).is_empty());
        // forme imbriquée (get_rule)
        let nested = json!({"uuid": "n", "interface": "lan", "protocol": "tcp",
            "destination": {"network": "(self)", "port": "443"}, "source": {"network": "any"}});
        assert_eq!(only_nat(&[nested])[0].severity, Severity::Certain);
    }

    #[test]
    fn one_to_one_on_api_address() {
        let rows = [json!({"uuid": "o", "enabled": "1", "interface": "lan", "external": "192.168.1.1"})];
        let f: Vec<Finding> = analyze(&lan(), &Ruleset { one_to_one: &rows, ..Default::default() })
            .into_iter()
            .filter(|f| f.kind == "firewall.one_to_one.rule")
            .collect();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Possible);
    }

    #[test]
    fn interfaces_are_found_by_address() {
        let rows = vec![
            json!({"identifier": "wan", "addr4": "203.0.113.2/24"}),
            json!({"identifier": "lan", "addr4": "192.168.1.1/24", "ipv4": [{"ipaddr": "192.168.1.1/24"}]}),
            json!({"identifier": "opt1", "ipv4": [{"ipaddr": "10.0.0.1/24"}, {"ipaddr": "192.168.1.1/32", "vhid": "1"}]}),
            json!({"identifier": "", "addr4": "192.168.1.1/24"}),
        ];
        assert_eq!(interfaces_with_address(&rows, "192.168.1.1".parse().unwrap()), vec!["lan", "opt1"]);
        assert!(interfaces_with_address(&rows, "8.8.8.8".parse().unwrap()).is_empty());
    }

    #[test]
    fn ipv6_and_hostnames() {
        let t6 = ApiTarget { interfaces: vec!["lan".into()], ..ApiTarget::new("[fd00::1]", 443) };
        assert_eq!(t6.host, "fd00::1");
        let f = analyze_filter(&t6, &with_allow(block(json!({"ipprotocol": "inet6", "destination_net": "fd00::/64"}))));
        assert_eq!(f[0].severity, Severity::Certain);
        let pass6 = block(
            json!({"uuid": "u-pass6", "action": "pass", "ipprotocol": "inet6", "destination_net": "any", "destination_port": "", "sequence": "900"}),
        );
        let rows = [block(json!({})), pass6, default_deny()];
        assert!(analyze_filter(&t6, &rows).is_empty(), "règle IPv4 seulement");
        // nom d'hôte non résolu : possible seulement
        let named = ApiTarget::new("fw.home.arpa", 443);
        assert_eq!(
            analyze_filter(&named, &with_allow(block(json!({"destination_net": "192.168.1.1"}))))[0].severity,
            Severity::Possible
        );
        // nom d'hôte résolu : l'adresse est connue
        let resolved = ApiTarget {
            address: Some("192.168.1.1".parse().unwrap()),
            interfaces: vec!["lan".into()],
            ..ApiTarget::new("fw.home.arpa", 443)
        };
        assert_eq!(
            analyze_filter(&resolved, &with_allow(block(json!({"destination_net": "192.168.1.1"}))))[0].severity,
            Severity::Certain
        );
    }

    /// Rapport de la session de tests v0.3.1 : refus par défaut, sshlockout… sur une interface WireGuard où la WebGUI
    /// est volontairement bloquée, sans écriture en attente qui la touche : déjà présent avant, simple avertissement.
    #[test]
    fn preexisting_block_on_another_interface_is_not_refused() {
        let wg = ApiTarget { arrival: vec![Arrival { interface: "opt4".into(), groups: vec![] }], ..lan() };
        let sshlockout =
            block(json!({"uuid": "auto-ssh", "is_automatic": true, "interface": "", "destination_port": "",
            "destination_net": "any", "source_net": "sshlockout", "sequence": "1"}));
        let rows = [sshlockout, allow_lan(), default_deny()];
        let rs = Ruleset { filter: &rows, ..Default::default() };
        let a = assess(&wg, Some(&rs), &rs);
        assert!(a.refused.is_empty(), "{:?}", a.refused);
        assert!(a.preexisting.iter().any(|f| f.uuid == "auto-deny"), "{:?}", a.preexisting);
        // état de départ inconnu : prudence, refusé comme avant
        assert!(!assess(&wg, None, &rs).refused.is_empty());
        // le MCP joint l'API par lan : opt4 n'est pas évaluée, rien à signaler
        let mcp =
            ApiTarget { arrival: vec![Arrival { interface: "lan".into(), groups: vec![] }], observed: true, ..lan() };
        let a = assess(&mcp, Some(&rs), &rs);
        assert!(a.refused.is_empty() && a.preexisting.is_empty(), "{a:?}");
        assert!(a.possible.iter().all(|f| f.uuid == "auto-ssh"), "{a:?}");
    }

    #[test]
    fn new_rule_blocking_the_mcp_interface_is_refused_and_another_interface_is_not() {
        let mcp = ApiTarget {
            arrival: vec![Arrival { interface: "lan".into(), groups: vec![] }],
            clients: vec!["192.168.1.20".parse().unwrap()],
            observed: true,
            ..lan()
        };
        let before = [allow_lan(), default_deny()];
        let before = Ruleset { filter: &before, ..Default::default() };
        let after = with_allow(block(json!({})));
        let a = assess(&mcp, Some(&before), &Ruleset { filter: &after, ..Default::default() });
        assert_eq!(a.refused.len(), 1);
        assert_eq!(a.refused[0].uuid, "u-block");
        assert!(!a.refused[0].reason.contains("déjà"), "{}", a.refused[0].reason);
        let other = with_allow(block(json!({"interface": "opt4"})));
        let a = assess(&mcp, Some(&before), &Ruleset { filter: &other, ..Default::default() });
        assert!(a.refused.is_empty() && a.preexisting.is_empty(), "{a:?}");
        // blocage déjà enregistré sur le chemin du MCP : contradiction avec la connexion en cours, refusé
        let a = assess(
            &mcp,
            Some(&Ruleset { filter: &after, ..Default::default() }),
            &Ruleset { filter: &after, ..Default::default() },
        );
        assert_eq!(a.refused.len(), 1);
        assert!(a.refused[0].reason.contains("déjà dans la configuration enregistrée"), "{}", a.refused[0].reason);
    }

    #[test]
    fn port_forwards_are_compared_rule_by_rule() {
        let rdr = |uuid: &str| {
            json!({"uuid": uuid, "interface": "lan", "protocol": "tcp", "source.network": "any",
                "destination.network": "lanip", "destination.port": "443", "target": "192.168.1.50"})
        };
        let pass = [allow_lan(), default_deny()];
        let old = [rdr("r-old")];
        let both = [rdr("r-old"), rdr("r-new")];
        let before = Ruleset { filter: &pass, d_nat: &old, ..Default::default() };
        let after = Ruleset { filter: &pass, d_nat: &both, ..Default::default() };
        let a = assess(&lan(), Some(&before), &after);
        assert_eq!(a.refused.iter().map(|f| f.uuid.as_str()).collect::<Vec<_>>(), ["r-new"]);
        assert_eq!(a.preexisting.iter().map(|f| f.uuid.as_str()).collect::<Vec<_>>(), ["r-old"]);
        // possible : confirmation renforcée, quel que soit l'état de départ
        let alias = [block(json!({"destination_net": "MON_ALIAS"})), allow_lan(), default_deny()];
        let a = assess(&lan(), None, &Ruleset { filter: &alias, ..Default::default() });
        assert_eq!(a.possible.len(), 1);
        assert!(a.refused.is_empty());
    }

    #[test]
    fn mcp_arrival_from_its_own_states_then_from_subnets() {
        let ifaces = vec![
            json!({"identifier": "lan", "device": "igb1", "addr4": "192.168.1.1/24"}),
            json!({"identifier": "opt4", "device": "wg1", "addr4": "10.8.0.1/24"}),
        ];
        let api: IpAddr = "192.168.1.1".parse().unwrap();
        let state = |iface: &str, src: &str, state: &str| {
            json!({"iface": iface, "proto": "tcp", "direction": "in", "src_addr": src, "dst_addr": "192.168.1.1",
                "dst_port": "443", "state": state})
        };
        let est = "ESTABLISHED:ESTABLISHED";
        let states = vec![state("wg1", "10.8.0.2", est), state("igb1", "192.168.1.20", est)];
        let at = |s: &str, st: Option<&[Value]>| mcp_arrival(st, &ifaces, api, 443, s.parse().unwrap());
        assert_eq!(at("10.8.0.2", Some(&states)), ["opt4"]);
        assert_eq!(at("192.168.1.20", Some(&states)), ["lan"]);
        // M2 : états lus sans état de cette source (adresse traduite par un NAT) : indéterminable, pas de repli
        // sur le réseau d'interface qui contient l'adresse locale (coïncidence)
        assert!(at("192.168.1.30", Some(&states)).is_empty());
        // états illisibles : réseau d'interface contenant l'adresse
        assert_eq!(at("10.8.0.9", None), ["opt4"]);
        assert_eq!(at("192.168.1.30", None), ["lan"]);
        // hors de tout réseau connu (NAT, routé) : indéterminable
        assert!(at("172.16.5.5", None).is_empty());
        // B1 : état non établi (SYN usurpé), sortant ou UDP : ignoré
        for s in [
            state("wg1", "192.168.1.20", "SYN_SENT:CLOSED"),
            json!({"iface": "wg1", "proto": "tcp", "direction": "out", "src_addr": "192.168.1.20",
                "dst_addr": "192.168.1.1", "dst_port": "443", "state": est}),
            json!({"iface": "wg1", "proto": "udp", "direction": "in", "src_addr": "192.168.1.20",
                "dst_addr": "192.168.1.1", "dst_port": "443", "state": "MULTIPLE:MULTIPLE"}),
        ] {
            let mut with = states.clone();
            with.push(s);
            assert_eq!(at("192.168.1.20", Some(&with)), ["lan"]);
        }
        // B1 : la source du MCP établie sur deux interfaces : chemin indéterminé plutôt que cumulé
        let two = vec![state("igb1", "192.168.1.20", est), state("wg1", "192.168.1.20", est)];
        assert!(at("192.168.1.20", Some(&two)).is_empty());
    }
}
