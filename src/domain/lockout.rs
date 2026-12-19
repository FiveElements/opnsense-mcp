//! Contrôle anti-lockout statique avant un rechargement du pare-feu (pur, sans E/S).
//!
//! OPNsense 26.7.11 n'a plus de savepoint ni de retour arrière automatique (vérifié dans le source : aucun
//! `savepoint`/`cancel_rollback`, `firewall/*/apply` = `configctl filter reload skip_alias`). Avant d'appliquer, on
//! cherche donc dans la configuration les règles qui couperaient le lien entre ce serveur MCP et l'API (même hôte
//! et même port que la WebGUI) :
//! - règle de filtrage `block`/`reject` entrante sur l'interface qui porte l'adresse de l'API, vers cette adresse
//!   (`(self)`, `<if>ip`, l'IP, un réseau qui la contient, `any`) et ce port ;
//! - port-forward (`d_nat`) qui redirige ce port de cette adresse ailleurs ;
//! - NAT 1:1 dont l'adresse externe est celle de l'API.
//!
//! Les règles automatiques anti-lockout d'OPNsense (interface principale, port de la WebGUI : `pass` en tête et
//! `no rdr`) protègent l'interface qu'elles couvrent. Une correspondance **certaine** (tous les critères connus,
//! source quelconque, règle `quick`, pas d'anti-lockout ni de `pass` antérieure) fait refuser l'apply ; une
//! correspondance **possible** (alias, source restreinte, interface de l'API inconnue…) exige une confirmation renforcée.
use std::net::IpAddr;

use serde::Serialize;
use serde_json::Value;

/// Ce que l'on sait du lien vers l'API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiTarget {
    /// Hôte de `OPNSENSE_URL` (IP ou nom).
    pub host: String,
    pub port: u16,
    /// Identifiants OPNsense des interfaces qui portent l'adresse de l'API (`lan`, `opt1`…) ; vide = inconnu.
    pub interfaces: Vec<String>,
    /// Groupes d'interfaces contenant l'une de ces interfaces.
    pub groups: Vec<String>,
}

impl ApiTarget {
    pub fn new(host: &str, port: u16) -> Self {
        Self { host: host.trim_matches(|c| c == '[' || c == ']').to_owned(), port, interfaces: vec![], groups: vec![] }
    }
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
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
        } else if let Some(ifname) = lower.strip_suffix("ip") {
            // « lanip » : adresse du pare-feu sur l'interface
            interface_name_hit(ifname, target)
        } else if target.interfaces.iter().any(|i| i.eq_ignore_ascii_case(&lower)) {
            // « lan » : réseau de l'interface, qui contient l'adresse du pare-feu sur cette interface
            Hit::Yes
        } else if looks_like_interface(&lower) && !target.interfaces.is_empty() {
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

/// Les interfaces d'une règle (liste, vide = flottante sur toutes) couvrent-elles celle de l'API ?
fn interfaces_hit(raw: &str, negated: bool, target: &ApiTarget) -> Hit {
    let items = list(raw);
    if items.is_empty() {
        return Hit::Yes;
    }
    if target.interfaces.is_empty() {
        return Hit::Maybe;
    }
    let listed = items.iter().any(|i| interface_name_hit(i, target) == Hit::Yes);
    if listed != negated { Hit::Yes } else { Hit::No }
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

/// Source quelconque = certain ; source restreinte (réseau, alias, négation, port source) = peut-être.
fn source_hit(net: &str, negated: bool, port: &str) -> Hit {
    let any = list(net).iter().all(|n| n.eq_ignore_ascii_case("any")) && !negated && port.trim().is_empty();
    if any { Hit::Yes } else { Hit::Maybe }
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
        .and(source_hit(&text(row, "source_net"), truthy(row, "source_not"), &text(row, "source_port")));
    if truthy(row, "destination_not") {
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
    text(row, "sequence").parse().unwrap_or(u64::MAX)
}

fn description(row: &Value) -> String {
    let d = text(row, "description");
    let d = if d.is_empty() { text(row, "descr") } else { d };
    d.chars().filter(|c| !c.is_control()).take(60).collect()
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
            && !target.interfaces.is_empty()
            && port_hit(&text(r, port_field), target.port) == Hit::Yes
    })
}

/// Règles susceptibles de couper l'accès à l'API après rechargement, de la plus grave à la moins grave.
pub fn analyze(target: &ApiTarget, rules: &Ruleset<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    // ---- filtrage ----
    if !anti_lockout(rules.filter, target, false) {
        let user: Vec<&Value> = rules.filter.iter().filter(|r| !is_automatic(r)).collect();
        for row in &user {
            let a = action(row);
            if a != "block" && a != "reject" {
                continue;
            }
            let mut hit = filter_hit(row, target);
            if hit == Hit::No {
                continue;
            }
            let mut reason = format!("{a} vers {}:{} (interface de l'API)", target.host, target.port);
            if !quick(row) {
                // sans « quick », une règle pass plus loin peut l'emporter
                hit = hit.and(Hit::Maybe);
            }
            let seq = sequence(row);
            let earlier_pass = user
                .iter()
                .any(|p| action(p) == "pass" && quick(p) && sequence(p) < seq && filter_hit(p, target) == Hit::Yes);
            if earlier_pass {
                hit = hit.and(Hit::Maybe);
                reason.push_str(" ; une règle pass antérieure semble le permettre");
            }
            if hit == Hit::Maybe {
                reason.push_str(" ; critère non résolu (alias, source, interface ou ordre)");
            }
            out.push(Finding {
                kind: "firewall.filter.rule",
                uuid: uuid(row),
                description: description(row),
                severity: if hit == Hit::Yes { Severity::Certain } else { Severity::Possible },
                reason,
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
                .and(source_hit(&text(row, "source.network"), truthy(row, "source.not"), &text(row, "source.port")));
            if truthy(row, "destination.not") {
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

    fn analyze_filter(target: &ApiTarget, rows: &[Value]) -> Vec<Finding> {
        analyze(target, &Ruleset { filter: rows, ..Default::default() })
    }

    #[test]
    fn exact_block_on_api_interface_is_certain() {
        let f = analyze_filter(&lan(), &[block(json!({}))]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Certain);
        assert!(f[0].line().contains("u-block"));
    }

    #[test]
    fn block_variants() {
        let t = lan();
        let sev = |extra: Value| analyze_filter(&t, &[block(extra)]).first().map(|f| f.severity);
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
        assert_eq!(sev(json!({"quick": "0"})), Some(Severity::Possible));
        assert_eq!(sev(json!({"destination_port": "PORTS_ADMIN"})), Some(Severity::Possible));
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

    #[test]
    fn unknown_api_interface_is_only_possible() {
        let t = ApiTarget::new("192.168.1.1", 443);
        let f = analyze_filter(&t, &[block(json!({}))]);
        assert_eq!(f[0].severity, Severity::Possible);
    }

    #[test]
    fn interface_groups_are_resolved() {
        let groups = vec![json!({"ifname": "ADMIN", "members": "lan,opt2"})];
        let t = ApiTarget { groups: groups_of(&groups, &["lan".to_owned()]), ..lan() };
        assert_eq!(t.groups, vec!["ADMIN".to_owned()]);
        let f = analyze_filter(&t, &[block(json!({"interface": "ADMIN"}))]);
        assert_eq!(f[0].severity, Severity::Certain);
    }

    #[test]
    fn anti_lockout_and_earlier_pass_protect() {
        let anti = json!({"uuid": "x", "legacy": true, "is_automatic": true, "action": "pass", "interface": "lan",
            "destination_net": "(self)", "destination_port": "443", "description": "anti-lockout rule"});
        assert!(analyze_filter(&lan(), &[anti.clone(), block(json!({}))]).is_empty());
        // anti-lockout sur une autre interface : sans effet
        let mut other = anti;
        other["interface"] = json!("opt1");
        assert_eq!(analyze_filter(&lan(), &[other, block(json!({}))]).len(), 1);
        // pass antérieure
        let pass = block(json!({"uuid": "u-pass", "action": "pass", "sequence": "1"}));
        let f = analyze_filter(&lan(), &[pass, block(json!({}))]);
        assert_eq!(f[0].severity, Severity::Possible);
        assert!(f[0].reason.contains("antérieure"));
    }

    #[test]
    fn port_forward_of_api_port() {
        let rdr = json!({"uuid": "u-rdr", "interface": "lan", "protocol": "tcp", "ipprotocol": "inet",
            "source.network": "any", "destination.network": "lanip", "destination.port": "443",
            "target": "192.168.1.50", "local-port": "443", "descr": "web"});
        let rs = |rows: &[Value]| analyze(&lan(), &Ruleset { d_nat: rows, ..Default::default() });
        let f = rs(std::slice::from_ref(&rdr));
        assert_eq!(f[0].severity, Severity::Certain);
        assert!(f[0].reason.contains("192.168.1.50"));
        // désactivée, no rdr, autre port, protégée par l'anti-lockout automatique
        let mut off = rdr.clone();
        off["disabled"] = json!("1");
        assert!(rs(&[off]).is_empty());
        let mut port = rdr.clone();
        port["destination.port"] = json!("8443");
        assert!(rs(&[port]).is_empty());
        let anti = json!({"uuid": "automatic_x_1", "is_automatic": true, "nordr": "1", "interface": "lan",
            "destination.network": "lanip", "destination.port": "443",
            "descr": "Anti-lockout; prevent redirects for protected ports to this interface address"});
        assert!(rs(&[anti, rdr.clone()]).is_empty());
        // forme imbriquée (get_rule)
        let nested = json!({"uuid": "n", "interface": "lan", "protocol": "tcp",
            "destination": {"network": "(self)", "port": "443"}, "source": {"network": "any"}});
        assert_eq!(rs(&[nested])[0].severity, Severity::Certain);
    }

    #[test]
    fn one_to_one_on_api_address() {
        let rows = [json!({"uuid": "o", "enabled": "1", "interface": "lan", "external": "192.168.1.1"})];
        let f = analyze(&lan(), &Ruleset { one_to_one: &rows, ..Default::default() });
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
        let f = analyze_filter(&t6, &[block(json!({"ipprotocol": "inet6", "destination_net": "fd00::/64"}))]);
        assert_eq!(f[0].severity, Severity::Certain);
        assert!(analyze_filter(&t6, &[block(json!({}))]).is_empty(), "règle IPv4 seulement");
        let named = ApiTarget::new("fw.home.arpa", 443);
        assert_eq!(
            analyze_filter(&named, &[block(json!({"destination_net": "192.168.1.1"}))])[0].severity,
            Severity::Possible
        );
    }
}
