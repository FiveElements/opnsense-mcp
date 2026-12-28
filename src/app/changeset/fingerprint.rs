//! Empreinte canonique d'une collection gouvernée : contrôle de dérive entre la première écriture non
//! appliquée d'une cible et son `apply`.
//!
//! Une collection est lue **en entier**, par pages de 50 lignes, réduites à 10 puis à 1 sur une page de plus d'environ
//! 64 Ko (OPNsense 26.7 la sert corrompue, voir [`fetch_range`]) ; une lecture incomplète (lignes ≠ `total`, ou `total` absent) est refusée :
//! une liste partielle ressemblerait à une suppression ou masquerait une modification.
//! Chaque ligne est mise en forme canonique (clés triées à toute profondeur, champs volatils, communs ou propres au
//! kind, retirés au premier niveau seulement) puis hachée en SHA-256.
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    app::ServiceError,
    domain::kinds::{CrudVerb, KindSpec},
    opnsense::{ApiError, ApiPath, OpnsenseApi},
};

/// Tailles de page serveur (`rowCount`), de la plus grande à la plus petite : OPNsense 26.7 sert corrompue
/// ([`ApiError::Oversized`]) toute réponse de plus d'environ 64 Ko ; une telle page est relue par pages plus petites
/// (50, puis 10, puis 1) : un alias de plusieurs milliers d'entrées ne rend plus toute sa collection illisible.
pub const PAGE_SIZES: [u64; 3] = [50, 10, 1];

/// Taille de page suivante après une réponse trop volumineuse.
fn smaller(size: u64) -> u64 {
    PAGE_SIZES.iter().copied().find(|s| *s < size).unwrap_or(1)
}

/// Lignes lues par [`fetch_range`].
#[derive(Debug, Default)]
pub(crate) struct Fetched {
    pub rows: Vec<Value>,
    /// `total` annoncé par chaque page lue (`None` : absent de la réponse).
    pub totals: Vec<Option<u64>>,
    /// Une page sans `rows` (lecture arrêtée).
    pub missing_rows: bool,
}

/// Échec de [`fetch_range`].
#[derive(Debug)]
pub(crate) enum RangeError {
    Api(ApiError),
    /// Une ligne lue seule (`rowCount` = 1) dépasse encore ~64 Ko : `position` (à partir de 0) dans la recherche.
    /// `paged` : une page précédente a respecté `rowCount` ; sinon, la réponse trop grosse peut aussi être le jeu
    /// complet d'un endpoint qui ignore la pagination (aucune page lue ne permet de les distinguer).
    RowTooLarge {
        position: u64,
        received: usize,
        paged: bool,
    },
}

impl RangeError {
    /// Texte de l'échec d'une ligne trop volumineuse.
    pub fn row_too_large(position: u64, received: usize, paged: bool) -> String {
        if paged {
            format!(
                "ligne n° {} de plus de 64 Ko même lue seule (rowCount=1, {received} octets reçus) : OPNsense la sert corrompue, objet illisible par l'API (le réduire depuis la GUI)",
                position + 1
            )
        } else {
            format!(
                "réponse de plus de 64 Ko même avec rowCount=1 à partir de la ligne n° {} ({received} octets reçus) : soit cette ligne est trop grosse, soit l'endpoint ignore la pagination et renvoie tout son jeu (plus de 64 Ko) ; OPNsense la sert corrompue, illisible par l'API dans les deux cas",
                position + 1
            )
        }
    }
}

/// Lignes `[offset, offset + count)` d'une recherche paginée (`current`/`rowCount` ajoutés à `base`, envoyé par
/// `send`). Pages de `count` lignes (50 au plus) : un `rows` demandé petit reste petit côté serveur. Une page
/// servie corrompue (> ~64 Ko) est relue à la même position par pages plus petites ([`PAGE_SIZES`]), puis la taille
/// demandée est reprise une fois ce bloc passé ; une ligne trop grosse même seule : [`RangeError::RowTooLarge`].
///
/// Un serveur qui ignore la pagination (`searchRecordsetBase` lu en GET : plus de lignes que `rowCount`) renvoie le
/// jeu complet à chaque page : il est découpé ici, sans relire les pages suivantes (pas de doublons).
pub(crate) async fn fetch_range<F, Fut>(
    send: F,
    base: &Map<String, Value>,
    offset: u64,
    count: u64,
) -> Result<Fetched, RangeError>
where
    F: Fn(Value) -> Fut,
    Fut: std::future::Future<Output = Result<Value, ApiError>>,
{
    let end = offset.saturating_add(count);
    let initial = count.clamp(1, PAGE_SIZES[0]);
    let mut size = initial;
    let mut pos = offset;
    let mut out = Fetched::default();
    // Une page a été lue en respectant `rowCount` : la pagination est suivie par le serveur.
    let mut paged = false;
    let index = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    while pos < end {
        let page = pos / size;
        let start = page * size;
        let mut body = base.clone();
        body.insert("current".into(), json!(page + 1));
        body.insert("rowCount".into(), json!(size));
        let resp = match send(Value::Object(body)).await {
            Ok(r) => r,
            Err(ApiError::Oversized { received, .. }) if size == 1 => {
                return Err(RangeError::RowTooLarge { position: pos, received, paged });
            }
            Err(ApiError::Oversized { .. }) => {
                size = smaller(size);
                continue;
            }
            Err(e) => return Err(RangeError::Api(e)),
        };
        let total = read_total(&resp);
        let Some(chunk) = resp.get("rows").and_then(Value::as_array) else {
            out.totals.push(total);
            out.missing_rows = true;
            break;
        };
        let n = chunk.len() as u64;
        // `searchRecordsetBase` en GET : jeu complet (plus de lignes que `rowCount`), toujours annoncé en page 1
        // (`current`) ; une page au-delà de la fin est alors vide, jamais la page 1 renvoyée à sa place.
        let echoed = resp.get("current").and_then(Value::as_u64);
        if n > size || echoed.is_some_and(|c| c != page + 1) {
            // pagination ignorée : jeu complet depuis la première ligne
            out.rows = chunk.iter().skip(index(offset)).take(index(count)).cloned().collect();
            out.totals = vec![Some(total.unwrap_or(n).max(n))];
            return Ok(out);
        }
        paged = true;
        out.totals.push(total);
        out.rows.extend(chunk.iter().skip(index(pos - start)).take(index(end - pos)).cloned());
        let next = start + n;
        if n < size || next <= pos || total.is_some_and(|t| next >= t) {
            break;
        }
        pos = next;
        // bloc trop volumineux passé : retour à la taille demandée, par étapes alignées
        if size < initial {
            let up = if size == 1 && initial > PAGE_SIZES[1] { PAGE_SIZES[1] } else { initial };
            if pos.is_multiple_of(up) {
                size = up;
            }
        }
    }
    Ok(out)
}

/// Champ recalculé par OPNsense indépendamment de la configuration (compteurs pf, tailles de tables,
/// libellés d'affichage, colonnes de tri) : exclu de l'empreinte de tous les kinds. Les colonnes propres à un kind sont
/// dans [`crate::domain::overrides::VOLATILE_FIELDS`].
pub fn is_volatile(key: &str) -> bool {
    matches!(key, "current_items" | "last_updated" | "eval_match" | "eval_nomatch")
        || key.starts_with('%')
        || key.starts_with("sort_")
        || ["in_block_", "in_pass_", "out_block_", "out_pass_"].iter().any(|p| key.starts_with(p))
}

/// `total` d'une recherche, nombre ou chaîne selon les contrôleurs.
pub fn read_total(resp: &Value) -> Option<u64> {
    let t = resp.get("total")?;
    t.as_u64().or_else(|| t.as_str().and_then(|s| s.trim().parse().ok()))
}

/// Toutes les lignes d'une collection, par pages de 50 (réduites sur une page trop volumineuse, voir
/// [`fetch_range`]) ; refuse une lecture incomplète.
pub async fn fetch_collection(api: &dyn OpnsenseApi, spec: &'static KindSpec) -> Result<Vec<Value>, ServiceError> {
    if spec.singleton {
        return fetch_settings(api, spec).await;
    }
    // Sans commande de recherche, la collection ne peut pas être relue : pas d'empreinte possible.
    let path = spec.search_path().ok_or_else(|| ServiceError::IncompleteListing {
        kind: spec.id.as_str(),
        detail: "pas de commande de recherche : collection illisible".into(),
    })?;
    fetch_all(api, spec.id.as_str(), &path).await
}

/// Kind « settings » : une ligne par champ feuille pointé (`{"uuid": "general.enabled", "value": "1"}`), pour qu'une
/// modification extérieure d'un autre champ que les nôtres soit une dérive ; les collections du modèle ont leur
/// propre kind et leur propre empreinte.
async fn fetch_settings(api: &dyn OpnsenseApi, spec: &'static KindSpec) -> Result<Vec<Value>, ServiceError> {
    let unreadable = |detail: &str| ServiceError::IncompleteListing { kind: spec.id.as_str(), detail: detail.into() };
    let (Some(crud), Some(path)) = (spec.crud.as_ref(), spec.crud_path(CrudVerb::Get)) else {
        return Err(unreadable("réglages sans commande get"));
    };
    let resp = api.get(&path).await?;
    let model = resp.get(crud.body_key.as_str()).filter(|m| m.as_object().is_some_and(|o| !o.is_empty()));
    let model = model.ok_or_else(|| unreadable("réponse sans modèle"))?;
    let (fields, _) = crate::app::service::settings::split_settings(&spec.stable_values(model), &|f| spec.separator(f));
    Ok(fields.into_iter().map(|(field, value)| json!({"uuid": field, "value": value})).collect())
}

pub(crate) async fn fetch_all(
    api: &dyn OpnsenseApi,
    kind: &'static str,
    path: &ApiPath,
) -> Result<Vec<Value>, ServiceError> {
    let incomplete = |detail: String| ServiceError::IncompleteListing { kind, detail };
    let base = Map::from_iter([("searchPhrase".to_owned(), json!("")), ("sort".to_owned(), json!({}))]);
    let send = |body: Value| async move { api.post_read(path, Some(&body)).await };
    let fetched = match fetch_range(send, &base, 0, u64::MAX).await {
        Ok(f) => f,
        Err(RangeError::Api(e)) => return Err(e.into()),
        Err(RangeError::RowTooLarge { position, received, paged }) => {
            return Err(incomplete(RangeError::row_too_large(position, received, paged)));
        }
    };
    if fetched.missing_rows {
        return Err(incomplete("rows absent".into()));
    }
    if fetched.totals.iter().any(Option::is_none) {
        return Err(incomplete("total absent de la réponse".into()));
    }
    let total = fetched.totals.first().copied().flatten().unwrap_or_default();
    if fetched.totals.iter().any(|t| *t != Some(total)) {
        return Err(incomplete("total modifié pendant la lecture".into()));
    }
    if fetched.rows.len() as u64 != total {
        return Err(incomplete(format!("{} lignes lues sur {total} annoncées", fetched.rows.len())));
    }
    Ok(fetched.rows)
}

/// Forme canonique d'une ligne : clés triées partout, champs volatils et champs refusés par `keep` retirés au premier
/// niveau seulement (plus bas, une clé est une option choisie par l'utilisateur et peut porter n'importe quel nom).
pub fn canonical(row: &Value, keep: &dyn Fn(&str) -> bool) -> String {
    let mut out = String::new();
    match row {
        Value::Object(map) => {
            let filtered: BTreeMap<&String, &Value> = map.iter().filter(|(k, _)| !is_volatile(k) && keep(k)).collect();
            write_object(filtered.into_iter(), &mut out);
        }
        other => write_canonical(other, &mut out),
    }
    out
}

fn write_object<'a>(entries: impl Iterator<Item = (&'a String, &'a Value)>, out: &mut String) {
    out.push('{');
    for (i, (k, v)) in entries.enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&Value::String(k.clone()).to_string());
        out.push(':');
        write_canonical(v, out);
    }
    out.push('}');
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            write_object(sorted.into_iter(), out);
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Empreinte d'une collection à un instant : hachage par ligne (clé : uuid) et empreinte globale.
/// Seuls des hachages sont conservés, jamais le contenu (qui peut contenir des secrets).
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub rows: BTreeMap<String, String>,
    pub fingerprint: String,
    /// Hachage par ligne sans les champs liés à un autre kind (`KindSpec::linked_fields`) ; vide si le kind n'en a pas.
    unlinked: BTreeMap<String, String>,
}

impl Snapshot {
    pub fn of(spec: &KindSpec, rows: &[Value]) -> Self {
        let linked: Vec<&str> = spec.linked_fields().map(|l| l.field).collect();
        let mut map = BTreeMap::new();
        let mut unlinked = BTreeMap::new();
        for row in rows {
            let hash = sha256_hex(canonical(row, &|k| !spec.is_live_column(k)).as_bytes());
            let key = match row.get("uuid").and_then(Value::as_str) {
                Some(u) if !u.is_empty() => u.to_owned(),
                _ => format!("#{hash}"),
            };
            if !linked.is_empty() {
                let rest = canonical(row, &|k| !spec.is_live_column(k) && !linked.contains(&k));
                unlinked.insert(key.clone(), sha256_hex(rest.as_bytes()));
            }
            map.insert(key, hash);
        }
        Self { fingerprint: Self::global(&map), rows: map, unlinked }
    }

    fn global(rows: &BTreeMap<String, String>) -> String {
        let all: String = rows.iter().map(|(k, h)| format!("{k}={h}\n")).collect();
        format!("sha256:{}", sha256_hex(all.as_bytes()))
    }

    /// Remplace la ligne `old` (si donnée) par la ligne `uuid` relue dans `now` (objet restauré ou recréé par un
    /// rollback, état de départ retrouvé) et recalcule l'empreinte globale.
    pub fn replace_row(&mut self, old: Option<&str>, uuid: &str, now: &Snapshot) {
        for (mine, theirs) in [(&mut self.rows, &now.rows), (&mut self.unlinked, &now.unlinked)] {
            if let Some(old) = old {
                mine.remove(old);
            }
            if let Some(hash) = theirs.get(uuid) {
                mine.insert(uuid.to_owned(), hash.clone());
            }
        }
        self.fingerprint = Self::global(&self.rows);
    }
}

/// Ce que nos propres écritures non appliquées autorisent à avoir changé dans une collection.
#[derive(Debug, Clone, Default)]
pub struct Expectations {
    pub updated: BTreeSet<String>,
    pub created: BTreeSet<String>,
    pub deleted: BTreeSet<String>,
    /// Écritures d'issue inconnue : l'objet peut être présent ou non, modifié ou non.
    pub uncertain: BTreeSet<String>,
    /// Créations dont l'uuid n'a pas pu être établi (écriture indéterminée).
    pub unknown_creates: usize,
    /// Nous avons aussi écrit dans un kind dont dépendent des champs de celui-ci (`KindSpec::linked_fields`) : une
    /// ligne qui ne diffère que par eux n'est pas une dérive.
    pub linked_writes: bool,
}

/// Écart constaté entre l'état attendu et l'état relu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriftItem {
    pub kind: &'static str,
    pub uuid: String,
    pub change: &'static str,
    /// Champs changés depuis notre écriture (`own_write_overwritten`) : noms seulement.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// Écarts entre la collection de départ, nos mutations, et la collection relue.
pub fn drift(kind: &'static str, baseline: &Snapshot, current: &Snapshot, exp: &Expectations) -> Vec<DriftItem> {
    let mut out = Vec::new();
    let mut push =
        |uuid: &str, change: &'static str| out.push(DriftItem { kind, uuid: uuid.to_owned(), change, fields: vec![] });
    for u in &exp.created {
        if !current.rows.contains_key(u) {
            push(u, "own_create_missing");
        }
    }
    for u in &exp.deleted {
        if current.rows.contains_key(u) {
            push(u, "own_delete_reappeared");
        }
    }
    for u in &exp.updated {
        if baseline.rows.contains_key(u)
            && !current.rows.contains_key(u)
            && !exp.deleted.contains(u)
            && !exp.uncertain.contains(u)
        {
            push(u, "own_update_removed");
        }
    }
    let ours = |u: &String| {
        exp.created.contains(u) || exp.deleted.contains(u) || exp.updated.contains(u) || exp.uncertain.contains(u)
    };
    let mut unknown_creates = exp.unknown_creates;
    for (u, hash) in &current.rows {
        if ours(u) {
            continue;
        }
        match baseline.rows.get(u) {
            Some(h) if h == hash => {}
            Some(_)
                if exp.linked_writes
                    && baseline.unlinked.contains_key(u)
                    && baseline.unlinked.get(u) == current.unlinked.get(u) => {}
            Some(_) => push(u, "modified"),
            None if unknown_creates > 0 => unknown_creates -= 1,
            None => push(u, "added"),
        }
    }
    for u in baseline.rows.keys() {
        if !ours(u) && !current.rows.contains_key(u) {
            push(u, "removed");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: &str) -> &'static KindSpec {
        crate::domain::kinds::KindId::of(kind).spec()
    }

    fn snap(rows: Value) -> Snapshot {
        Snapshot::of(spec("kea.reservation"), rows.as_array().unwrap())
    }

    fn canonical(row: &Value) -> String {
        super::canonical(row, &|_| true)
    }

    #[test]
    fn key_and_row_order_do_not_matter() {
        let a =
            snap(json!([{"uuid": "1", "name": "a", "content": {"x": {"selected": 1, "value": "x"}}}, {"uuid": "2"}]));
        let b =
            snap(json!([{"uuid": "2"}, {"content": {"x": {"value": "x", "selected": 1}}, "name": "a", "uuid": "1"}]));
        assert_eq!(a, b);
        assert!(a.fingerprint.starts_with("sha256:") && a.fingerprint.len() == 7 + 64);
    }

    #[test]
    fn volatile_fields_are_ignored_at_top_level_only() {
        let base = json!({"uuid": "1", "name": "a"});
        for (k, v) in [
            ("current_items", "12"),
            ("last_updated", "now"),
            ("eval_match", "3"),
            ("eval_nomatch", "4"),
            ("in_block_p", "1"),
            ("out_pass_b", "9"),
            ("%type", "Host(s)"),
            ("sort_order", "1"),
        ] {
            let mut ticked = base.clone();
            ticked[k] = json!(v);
            assert_eq!(canonical(&base), canonical(&ticked), "{k}");
        }
        let nested = json!({"uuid": "1", "name": "a", "content": {"current_items": 1}});
        let nested2 = json!({"uuid": "1", "name": "a", "content": {"current_items": 2}});
        assert_ne!(canonical(&nested), canonical(&nested2), "option imbriquée : configuration");
        let mut changed = base.clone();
        changed["enabled"] = json!("0");
        assert_ne!(canonical(&base), canonical(&changed));
    }

    #[test]
    fn live_columns_are_ignored_for_their_kind_only() {
        let rows = |delay: &str, status: &str| {
            [json!({"uuid": "g", "name": "WAN", "delay": delay, "status": status, "upstream": true})]
        };
        let gateway = spec("routing.settings.gateway");
        assert_eq!(Snapshot::of(gateway, &rows("1 ms", "Online")), Snapshot::of(gateway, &rows("9 ms", "Loss")));
        let other = spec("kea.reservation");
        assert_ne!(Snapshot::of(other, &rows("1 ms", "a")), Snapshot::of(other, &rows("1 ms", "b")));
    }

    /// Un champ lié n'est excusé que si nous avons écrit dans l'autre kind, et seulement s'il change seul.
    #[test]
    fn linked_fields_are_excused_only_by_our_own_linked_writes() {
        let server = spec("wireguard.server");
        let rows = |peers: &str, port: &str| [json!({"uuid": "s", "peers": peers, "port": port})];
        let base = Snapshot::of(server, &rows("p1", "51820"));
        let peers = Snapshot::of(server, &rows("p1,p2", "51820"));
        let port = Snapshot::of(server, &rows("p1,p2", "1"));
        let ours = Expectations { linked_writes: true, ..Default::default() };
        assert!(drift("k", &base, &peers, &ours).is_empty());
        assert_eq!(drift("k", &base, &peers, &Expectations::default()).len(), 1);
        assert_eq!(drift("k", &base, &port, &ours).len(), 1);
    }

    #[test]
    fn drift_ignores_own_mutations_and_reports_others() {
        let baseline =
            snap(json!([{"uuid": "a", "v": 1}, {"uuid": "b", "v": 1}, {"uuid": "c", "v": 1}, {"uuid": "d", "v": 1}]));
        let exp = Expectations {
            updated: ["a".to_owned()].into(),
            created: ["n".to_owned()].into(),
            deleted: ["b".to_owned()].into(),
            ..Default::default()
        };
        let expected_now =
            snap(json!([{"uuid": "a", "v": 2}, {"uuid": "c", "v": 1}, {"uuid": "d", "v": 1}, {"uuid": "n", "v": 1}]));
        assert!(drift("k", &baseline, &expected_now, &exp).is_empty());
        let drifted =
            snap(json!([{"uuid": "a", "v": 2}, {"uuid": "b", "v": 1}, {"uuid": "c", "v": 9}, {"uuid": "x", "v": 1}]));
        let changes: Vec<(String, &str)> =
            drift("k", &baseline, &drifted, &exp).into_iter().map(|d| (d.uuid, d.change)).collect();
        assert_eq!(
            changes,
            vec![
                ("n".to_owned(), "own_create_missing"),
                ("b".to_owned(), "own_delete_reappeared"),
                ("c".to_owned(), "modified"),
                ("x".to_owned(), "added"),
                ("d".to_owned(), "removed"),
            ]
        );
    }

    #[test]
    fn replaced_row_is_the_snapshot_of_the_new_state() {
        let mut base = snap(json!([{"uuid": "a", "v": 1}, {"uuid": "b", "v": 2}]));
        let now = snap(json!([{"uuid": "a", "v": 1}, {"uuid": "n", "v": 2}]));
        base.replace_row(Some("b"), "n", &now);
        assert_eq!(base, now);
        assert!(drift("k", &base, &now, &Expectations::default()).is_empty());
    }

    #[test]
    fn unknown_create_absorbs_one_new_row() {
        let baseline = snap(json!([]));
        let now = snap(json!([{"uuid": "x"}]));
        let exp = Expectations { unknown_creates: 1, ..Default::default() };
        assert!(drift("k", &baseline, &now, &exp).is_empty());
        let two = snap(json!([{"uuid": "x"}, {"uuid": "y"}]));
        assert_eq!(drift("k", &baseline, &two, &exp).len(), 1);
    }

    /// Recherche simulée : `n` lignes ; une page de plus d'une ligne qui contient `big` dépasse 64 Ko, la ligne
    /// `huge` la dépasse même seule ; `ignore_paging` : jeu complet à chaque page (`searchRecordsetBase` en GET).
    struct Pager {
        n: u64,
        big: Option<u64>,
        huge: Option<u64>,
        ignore_paging: bool,
        calls: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    impl Pager {
        fn new(n: u64) -> Self {
            Pager { n, big: None, huge: None, ignore_paging: false, calls: Default::default() }
        }
        fn answer(&self, body: &Value) -> Result<Value, ApiError> {
            let (current, size) = (body["current"].as_u64().unwrap(), body["rowCount"].as_u64().unwrap());
            self.calls.lock().unwrap().push((current, size));
            let row = |i: u64| json!({"uuid": format!("u{i}")});
            if self.ignore_paging {
                // `searchRecordsetBase` en GET : jeu complet, toujours annoncé en page 1
                return Ok(json!({"rows": (0..self.n).map(row).collect::<Vec<_>>(), "total": self.n, "current": 1}));
            }
            let start = (current - 1) * size;
            let page: Vec<u64> = (start..(start + size).min(self.n)).collect();
            let oversized = page.iter().any(|i| Some(*i) == self.huge)
                || (page.len() > 1 && page.iter().any(|i| Some(*i) == self.big));
            if oversized {
                return Err(ApiError::Oversized { received: 65_536, detail: "error decoding response body".into() });
            }
            Ok(json!({"rows": page.into_iter().map(row).collect::<Vec<_>>(), "total": self.n}))
        }
        async fn range(&self, offset: u64, count: u64) -> Result<Fetched, RangeError> {
            fetch_range(|b: Value| async move { self.answer(&b) }, &Map::new(), offset, count).await
        }
    }

    fn ids(rows: &[Value]) -> Vec<u64> {
        rows.iter().map(|r| r["uuid"].as_str().unwrap()[1..].parse().unwrap()).collect()
    }

    /// H1 : une page de plus de 64 Ko est relue par pages de 10 puis de 1, puis la lecture reprend par 50.
    #[tokio::test]
    async fn oversized_pages_are_reread_with_smaller_pages() {
        let pager = Pager { big: Some(57), ..Pager::new(120) };
        let got = pager.range(0, u64::MAX).await.unwrap();
        assert_eq!(ids(&got.rows), (0..120).collect::<Vec<_>>());
        assert!(got.totals.iter().all(|t| *t == Some(120)));
        let calls = pager.calls.lock().unwrap().clone();
        let mut expected = vec![(1, 50), (2, 50), (6, 10)];
        expected.extend((51..=60).map(|c| (c, 1)));
        expected.extend([(7, 10), (8, 10), (9, 10), (10, 10), (3, 50)]);
        assert_eq!(calls, expected);
    }

    /// Le nombre de lignes demandé est la taille de page envoyée au serveur.
    #[tokio::test]
    async fn requested_rows_set_the_server_page_size() {
        let pager = Pager::new(120);
        let got = pager.range(20, 10).await.unwrap();
        assert_eq!(ids(&got.rows), (20..30).collect::<Vec<_>>());
        assert_eq!(pager.calls.lock().unwrap().clone(), [(3, 10)]);
        // position non alignée : page englobante puis découpage local
        let pager = Pager::new(120);
        assert_eq!(ids(&pager.range(5, 10).await.unwrap().rows), (5..15).collect::<Vec<_>>());
        assert_eq!(pager.calls.lock().unwrap().clone(), [(1, 10), (2, 10)]);
    }

    /// Une ligne trop grosse même seule : erreur dédiée (position), pas de boucle.
    #[tokio::test]
    async fn a_single_oversized_row_is_reported() {
        let pager = Pager { huge: Some(3), ..Pager::new(20) };
        let err = pager.range(0, u64::MAX).await.unwrap_err();
        assert!(matches!(err, RangeError::RowTooLarge { position: 3, .. }), "{err:?}");
        assert!(matches!(err, RangeError::RowTooLarge { paged: true, .. }), "{err:?}");
        assert!(RangeError::row_too_large(3, 65_536, true).contains("ligne n° 4 de plus de 64 Ko"));
        let ambiguous = RangeError::row_too_large(0, 65_536, false);
        assert!(ambiguous.contains("ignore la pagination") && ambiguous.contains("ligne n° 1"), "{ambiguous}");
        // Aucune page lue : ligne trop grosse ou pagination ignorée, indiscernables (message prudent).
        let pager = Pager { huge: Some(0), ..Pager::new(20) };
        let err = pager.range(0, u64::MAX).await.unwrap_err();
        assert!(matches!(err, RangeError::RowTooLarge { position: 0, paged: false, .. }), "{err:?}");
    }

    /// Pagination ignorée par le serveur : jeu complet découpé localement, sans doublons ni pages suivantes.
    #[tokio::test]
    async fn ignored_paging_is_sliced_locally() {
        let pager = Pager { ignore_paging: true, ..Pager::new(120) };
        let got = pager.range(50, 10).await.unwrap();
        assert_eq!(ids(&got.rows), (50..60).collect::<Vec<_>>());
        assert_eq!(got.totals, [Some(120)]);
        assert_eq!(pager.calls.lock().unwrap().len(), 1);
    }

    /// B1 : pagination ignorée et jeu complet plus petit qu'une page : une page au-delà de la fin est vide (jamais la
    /// page 1 renvoyée à sa place), repérée par le `current` annoncé.
    #[tokio::test]
    async fn a_page_past_the_end_of_an_ignored_paging_is_empty() {
        let pager = Pager { ignore_paging: true, ..Pager::new(30) };
        let got = pager.range(50, 50).await.unwrap();
        assert!(got.rows.is_empty(), "{:?}", got.rows);
        assert_eq!(got.totals, [Some(30)]);
        assert_eq!(pager.calls.lock().unwrap().clone(), [(2, 50)]);
        // première page : inchangée
        let pager = Pager { ignore_paging: true, ..Pager::new(30) };
        assert_eq!(ids(&pager.range(0, 50).await.unwrap().rows), (0..30).collect::<Vec<_>>());
    }
}
