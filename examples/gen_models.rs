//! Génère `data/opnsense_models.json` : les contrôleurs CRUD (ApiMutableModelControllerBase) d'OPNsense,
//! lus dans les sources de opnsense/core et opnsense/plugins (même tag que le catalogue).
//!
//! ```sh
//! git clone --depth 1 --branch 26.7.11 https://github.com/opnsense/core    /tmp/src-opnsense/core
//! git clone --depth 1 --branch 26.7.11 https://github.com/opnsense/plugins /tmp/src-opnsense/plugins
//! cargo run --example gen_models -- /tmp/src-opnsense/core /tmp/src-opnsense/plugins 26.7.11 > data/opnsense_models.json
//! ```
//!
//! Pour chaque contrôleur concret qui hérite d'ApiMutableModelControllerBase, les actions sont regroupées par nom
//! (`searchHostOverrideAction` → `search_host_override`, `addrouteAction` → `addroute`) ; un groupe devient un kind s'il a
//! un `get` appelant `getBase`. On relève : clé d'enveloppe (1er argument de getBase/addBase/setBase), chemin du modèle,
//! sens du toggle (`$disabled` = inversé), endpoint d'application (apply hérité de FilterBaseController, reconfigure du
//! contrôleur, sinon reconfigure du contrôleur de service du module), champs secrets (PasswordField…) et séparateurs de
//! liste différents de la virgule (AliasContentField, FieldSeparator, types de champ propres au module qui découpent leur
//! valeur sur les retours ligne, comme KeaPoolsField) et relations dont l'ordre est gardé (`<Sorted>Y</Sorted>`).
//! Chaque chemin est vérifié contre le catalogue embarqué : une action absente du catalogue est abandonnée (avertissement).
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
};

use opnsense_mcp::domain::{catalog::Catalog, redact::Redactor};
use serde::Serialize;

// ---------- mini analyseur XML (modèles OPNsense : balises, attributs, texte, commentaires) ----------

#[derive(Debug, Default)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
    text: String,
}

impl Node {
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

fn unescape(s: &str) -> String {
    s.replace("&#10;", "\n")
        .replace("&#xA;", "\n")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn parse_xml(src: &str) -> Option<Node> {
    let mut stack: Vec<Node> = vec![Node::default()];
    let mut rest = src;
    while let Some(lt) = rest.find('<') {
        let text = &rest[..lt];
        if let Some(top) = stack.last_mut() {
            top.text.push_str(text);
        }
        rest = &rest[lt..];
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = &r[r.find("-->")? + 3..];
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r.find("]]>")?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&r[..end]);
            }
            rest = &r[end + 3..];
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            rest = &rest[rest.find('>')? + 1..];
        } else if let Some(r) = rest.strip_prefix("</") {
            rest = &r[r.find('>')? + 1..];
            let node = stack.pop()?;
            stack.last_mut()?.children.push(Node { text: unescape(node.text.trim()), ..node });
        } else {
            let end = rest.find('>')?;
            let tag = &rest[1..end];
            rest = &rest[end + 1..];
            let self_closing = tag.ends_with('/');
            let tag = tag.trim_end_matches('/');
            let mut parts = tag.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or_default().to_owned();
            let mut attrs = Vec::new();
            let mut a = parts.next().unwrap_or_default();
            while let Some(eq) = a.find('=') {
                let key = a[..eq].trim().to_owned();
                let after = a[eq + 1..].trim_start();
                let quote = after.chars().next().unwrap_or('"');
                let body = &after[1..];
                let close = body.find(quote).unwrap_or(body.len());
                attrs.push((key, unescape(&body[..close])));
                a = body.get(close + 1..).unwrap_or_default();
            }
            let node = Node { name, attrs, ..Default::default() };
            if self_closing {
                stack.last_mut()?.children.push(node);
            } else {
                stack.push(node);
            }
        }
    }
    stack.into_iter().next()?.children.into_iter().next()
}

// ---------- analyse des contrôleurs PHP ----------

#[derive(Debug, Clone)]
struct Method {
    /// Nom d'URL (snake_case, sans « Action »).
    url: String,
    params: Vec<String>,
    body: String,
}

#[derive(Debug, Clone)]
struct Class {
    name: String,
    parent: String,
    is_abstract: bool,
    group: &'static str,
    module: String,
    controller: String,
    model_class: Option<String>,
    app_dir: PathBuf,
    methods: Vec<Method>,
}

fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn after_last_backslash(s: &str) -> &str {
    s.rsplit('\\').next().unwrap_or(s)
}

fn parse_class(path: &Path, group: &'static str) -> Option<Class> {
    let src = fs::read_to_string(path).ok()?;
    let norm = path.to_string_lossy().replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    let module = parts.get(parts.len().checked_sub(3)?)?.to_lowercase();
    let last = parts.last()?;
    let file = last.strip_suffix("Controller.php").or_else(|| last.strip_suffix(".php"))?;
    let app_dir = PathBuf::from(&norm[..norm.find("/mvc/app/")? + "/mvc/app".len()]);
    let decl = src.lines().find(|l| {
        let t = l.trim_start();
        (t.starts_with("class ") || t.starts_with("abstract class ")) && t.contains(" extends ")
    })?;
    let is_abstract = decl.trim_start().starts_with("abstract");
    let name = decl.split("class ").nth(1)?.split_whitespace().next()?.to_owned();
    let parent = after_last_backslash(decl.split(" extends ").nth(1)?.split_whitespace().next()?).to_owned();
    let model_class = src.lines().find(|l| l.contains("$internalModelClass")).and_then(|l| {
        let q = l.find(['\'', '"'])?;
        let rest = &l[q + 1..];
        Some(rest[..rest.find(['\'', '"'])?].trim_start_matches('\\').replace("\\\\", "\\"))
    });
    // Découpe par fonction : la suite du fichier jusqu'à la fonction suivante.
    let mut methods = Vec::new();
    let marks: Vec<usize> = src.match_indices("function ").map(|(i, _)| i).collect();
    for (n, &start) in marks.iter().enumerate() {
        let end = marks.get(n + 1).copied().unwrap_or(src.len());
        let chunk = &src[start..end];
        let line_start = src[..start].rfind('\n').map_or(0, |i| i + 1);
        if !src[line_start..start].contains("public") {
            continue;
        }
        let sig = &chunk["function ".len()..];
        let Some(open) = sig.find('(') else { continue };
        let fname = sig[..open].trim();
        let Some(action) = fname.strip_suffix("Action") else { continue };
        if action.is_empty() || fname.starts_with("__") {
            continue;
        }
        let close = sig.find(')').unwrap_or(open);
        let params = sig[open + 1..close]
            .split(',')
            .filter_map(|p| {
                p.split('=').next()?.split_whitespace().last().map(|s| s.trim_start_matches(['$', '&']).to_owned())
            })
            .filter(|p| !p.is_empty())
            .collect();
        methods.push(Method { url: snake(action), params, body: chunk.to_owned() });
    }
    Some(Class { name, parent, is_abstract, group, module, controller: snake(file), model_class, app_dir, methods })
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, out);
        } else if p.to_string_lossy().replace('\\', "/").contains("/mvc/app/controllers/")
            && p.parent().is_some_and(|d| d.ends_with("Api"))
            // classes de base locales comprises (QuaggaControllerBase.php…)
            && p.file_name().is_some_and(|f| f.to_string_lossy().ends_with(".php"))
        {
            out.push(p);
        }
    }
}

/// Arguments littéraux (chaînes) d'un appel `->name(` dans un corps de méthode ; `None` pour un argument non littéral.
/// La variable `$name` est lue dans le corps de la méthode (au-delà de sa déclaration dans la signature).
fn uses_var(body: &str, name: &str) -> bool {
    let needle = format!("${name}");
    body.match_indices(&needle)
        .filter(|(i, _)| {
            body[i + needle.len()..].chars().next().is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
        })
        .count()
        > 1
}

fn call_args(body: &str, name: &str) -> Option<Vec<Option<String>>> {
    let needle = format!("->{name}(");
    let start = body.find(&needle)? + needle.len();
    let mut depth = 1;
    let mut end = start;
    for (i, c) in body[start..].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => {
                depth -= 1;
                if depth == 0 {
                    end = start + i;
                    break;
                }
            }
            _ => {}
        }
    }
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0;
    for c in body[start..end].chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                args.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    args.push(cur);
    Some(
        args.into_iter()
            .map(|a| {
                let a = a.trim();
                let lit = a.len() >= 2
                    && ((a.starts_with('\'') && a.ends_with('\'')) || (a.starts_with('"') && a.ends_with('"')));
                lit.then(|| a[1..a.len() - 1].to_owned()).filter(|s| !s.contains('$'))
            })
            .collect(),
    )
}

/// Ancien style (sans getBase) : `getNodeByReference('a.b.' . $uuid)` puis `return array("key" => $node->getNodes())`.
fn legacy_get(body: &str) -> Option<(String, Option<String>)> {
    let path = body.find("getNodeByReference(").and_then(|i| {
        let rest = &body[i + "getNodeByReference(".len()..];
        let q = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
        let lit = &rest[1..];
        Some(lit[..lit.find(q)?].trim_end_matches('.').to_owned())
    });
    let i = body.find("getNodes()")?;
    let before = &body[..i];
    let arrow = before.rfind("=>")?;
    let key = before[..arrow].trim_end();
    let q = key.chars().last().filter(|c| *c == '\'' || *c == '"')?;
    let inner = &key[..key.len() - 1];
    let start = inner.rfind(q)?;
    Some((inner[start + 1..].to_owned(), path))
}

// ---------- sortie ----------

#[derive(Debug, Serialize)]
struct KindOut {
    id: String,
    group: &'static str,
    module: String,
    controller: String,
    noun: String,
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_path: Option<String>,
    body_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    search: Option<String>,
    get: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    add: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    set: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    del: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    toggle: Option<String>,
    /// flip : bascule seule ; target : `/<0|1>` = état activé ; inverted : `/<0|1>` = état désactivé.
    #[serde(skip_serializing_if = "Option::is_none")]
    toggle_mode: Option<&'static str>,
    /// Endpoint d'application `module/controller/command`.
    #[serde(skip_serializing_if = "Option::is_none")]
    apply: Option<String>,
    /// `filter` : apply hérité de FilterBaseController (rechargement pf) ; `reconfigure` sinon.
    #[serde(skip_serializing_if = "Option::is_none")]
    apply_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    secret_fields: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    list_separators: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ordered_fields: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Output {
    core: String,
    plugins: String,
    kinds: Vec<KindOut>,
}

const VERBS: [&str; 6] = ["search", "get", "add", "set", "del", "toggle"];

/// (verbe, nom) d'une action CRUD : `search_host_override` → (search, host_override)`, `addroute` → (add, route)`, `set` → (set, "").
fn split_verb(url: &str) -> Option<(&'static str, String)> {
    VERBS.iter().find_map(|v| {
        let rest = url.strip_prefix(v)?;
        let noun = rest.strip_prefix('_').unwrap_or(rest);
        Some((*v, noun.to_owned()))
    })
}

/// Champs (noms pointés) d'un nœud de modèle, avec leur type.
fn fields(node: &Node, prefix: &str, out: &mut Vec<(String, String, Option<String>)>) {
    for c in &node.children {
        let name = format!("{prefix}{}", c.name);
        match c.attr("type") {
            Some(t) => {
                let sep = c.child("FieldSeparator").map(|s| s.text.clone());
                out.push((name, after_last_backslash(t).trim_start_matches('.').to_owned(), sep));
            }
            None if !c.children.is_empty() => fields(c, &format!("{name}."), out),
            None => {}
        }
    }
}

/// Relations dont OPNsense garde l'ordre enregistré (`ModelRelationField` avec `<Sorted>Y</Sorted>` : règles d'un
/// frontend HAProxy…). `OptionField` ignore cette option et `AsList` ne dit rien du sens de l'ordre : ces listes sont
/// déclarées à la main (`overrides::ORDERED_FIELDS`).
fn sorted_relations(node: &Node, prefix: &str, out: &mut Vec<String>) {
    for c in &node.children {
        let name = format!("{prefix}{}", c.name);
        match c.attr("type") {
            Some(t) if t.ends_with("ModelRelationField") => {
                if c.child("Sorted").is_some_and(|s| s.text.trim().eq_ignore_ascii_case("y")) {
                    out.push(name);
                }
            }
            Some(_) => {}
            None => sorted_relations(c, &format!("{name}."), out),
        }
    }
}

/// Types de champs à valeurs fermées ou structurées : jamais un secret, quel que soit leur nom.
const NON_SECRET_TYPES: &[&str] = &[
    "BooleanField",
    "OptionField",
    "IntegerField",
    "NumericField",
    "ModelRelationField",
    "InterfaceField",
    "PortField",
];

/// Champs nommés comme un secret mais publics par nature, par modèle (`<chemin du modèle>`, champ) : liste de
/// communautés BGP de FRR (`ASN:valeur`, pas la communauté SNMP).
const NAME_ONLY_FALSE_POSITIVES: &[(&str, &str)] = &[("OPNsense/Quagga/BGP", "community")];

/// Type de champ propre au module (`.\KeaPoolsField`, dans `models/<module>/FieldTypes`) dont la valeur est une liste
/// séparée par des retours ligne : son code découpe la valeur (`$data` validé ou valeur interne) sur `"\n"`.
fn newline_list_type(app_dirs: &[PathBuf], model_dir: &str, field_type: &str) -> bool {
    app_dirs
        .iter()
        .find_map(|d| {
            fs::read_to_string(d.join("models").join(model_dir).join("FieldTypes").join(format!("{field_type}.php")))
                .ok()
        })
        .is_some_and(|src| {
            ["explode(\"\\n\", $data", "explode(\"\\n\", $this->internalValue"].iter().any(|p| src.contains(p))
        })
}

/// Ce que le modèle XML dit d'un kind.
#[derive(Default)]
struct ModelInfo {
    description: String,
    secret_fields: Vec<String>,
    list_separators: BTreeMap<String, String>,
    ordered_fields: Vec<String>,
}

fn model_info(app_dirs: &[PathBuf], model_class: &str, path: &str) -> ModelInfo {
    let rel = model_class.replace('\\', "/");
    let model_dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
    let Some(xml) = app_dirs.iter().find_map(|d| fs::read_to_string(d.join("models").join(format!("{rel}.xml"))).ok())
    else {
        return ModelInfo::default();
    };
    let Some(root) = parse_xml(&xml) else { return ModelInfo::default() };
    let description =
        root.child("description").map(|d| d.text.split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_default();
    let mut node = root.child("items");
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        node = node.and_then(|n| n.child(seg));
    }
    let Some(node) = node else { return ModelInfo { description, ..Default::default() } };
    let mut fs_ = Vec::new();
    fields(node, "", &mut fs_);
    let mut ordered_fields = Vec::new();
    sorted_relations(node, "", &mut ordered_fields);
    let redactor = Redactor::default();
    let secrets = fs_
        .iter()
        .filter(|(n, t, _)| {
            t.contains("Password")
                || t.contains("Secret")
                // un nom évocateur ne suffit pas pour un champ à valeurs fermées (`pass` de d_nat : option de règle associée)
                || (!NON_SECRET_TYPES.contains(&t.as_str())
                    && redactor.is_secret_field(n.rsplit('.').next().unwrap_or(n))
                    && !NAME_ONLY_FALSE_POSITIVES.contains(&(rel.as_str(), n.as_str())))
        })
        .map(|(n, _, _)| n.clone())
        .collect();
    let seps = fs_
        .iter()
        .filter_map(|(n, t, s)| {
            let sep = match s {
                Some(s) if !s.is_empty() => s.clone(),
                _ if t == "AliasContentField" || newline_list_type(app_dirs, model_dir, t) => "\n".to_owned(),
                _ => return None,
            };
            (sep != ",").then(|| (n.clone(), sep))
        })
        .collect();
    ModelInfo { description, secret_fields: secrets, list_separators: seps, ordered_fields }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (Some(core), Some(plugins)) = (args.get(1), args.get(2)) else {
        anyhow::bail!("usage: gen_models <opnsense/core> <opnsense/plugins> [tag]");
    };
    let tag = args.get(3).cloned().unwrap_or_else(|| "26.7.11".into());
    let mut files = Vec::new();
    walk(&Path::new(core).join("src"), &mut files);
    let n_core = files.len();
    walk(Path::new(plugins), &mut files);
    let classes: Vec<Class> = files
        .iter()
        .enumerate()
        .filter_map(|(i, f)| parse_class(f, if i < n_core { "core" } else { "plugins" }))
        .collect();
    // Classes parentes : même module d'abord (plusieurs plugins ont un SettingsController), sinon ailleurs.
    let find_class = |name: &str, module: &str| -> Option<&Class> {
        classes
            .iter()
            .find(|c| c.name == name && c.module == module)
            .or_else(|| classes.iter().find(|c| c.name == name))
    };
    let ancestors = |c: &Class| -> Vec<&Class> {
        let mut out: Vec<&Class> = Vec::new();
        let mut p = c.parent.clone();
        while let Some(pc) = find_class(&p, &c.module) {
            if out.len() > 10 || std::ptr::eq(pc, c) {
                break;
            }
            out.push(pc);
            p = pc.parent.clone();
        }
        out
    };
    let chain = |c: &Class| -> Vec<String> {
        let mut out = vec![c.name.clone()];
        let anc = ancestors(c);
        out.extend(anc.iter().map(|a| a.name.clone()));
        out.push(anc.last().map_or_else(|| c.parent.clone(), |a| a.parent.clone()));
        out
    };
    let catalog = Catalog::embedded();
    let exists = |m: &str, c: &str, cmd: &str| catalog.lookup(m, c, cmd).is_some();
    // Contrôleur de service (ApiMutableServiceControllerBase) par module.
    let mut service_of: HashMap<String, String> = HashMap::new();
    // Contrôleur « service » avec une action reconfigure, sinon tout ApiMutableServiceControllerBase du module.
    for c in &classes {
        let is_service = c.controller == "service" && c.methods.iter().any(|m| m.url == "reconfigure");
        if !c.is_abstract && is_service && exists(&c.module, &c.controller, "reconfigure") {
            service_of.insert(c.module.clone(), c.controller.clone());
        }
    }
    for c in &classes {
        if !c.is_abstract
            && chain(c).iter().any(|n| n == "ApiMutableServiceControllerBase")
            && exists(&c.module, &c.controller, "reconfigure")
        {
            service_of.entry(c.module.clone()).or_insert_with(|| c.controller.clone());
        }
    }
    let app_dirs: Vec<PathBuf> = {
        let mut v: Vec<PathBuf> = classes.iter().map(|c| c.app_dir.clone()).collect();
        v.sort();
        v.dedup();
        v
    };
    let mut kinds = Vec::new();
    for c in classes.iter().filter(|c| !c.is_abstract) {
        let ch = chain(c);
        if !ch.iter().any(|n| n == "ApiMutableModelControllerBase") {
            continue;
        }
        // Méthodes propres puis héritées (une redéfinition masque le parent).
        let mut methods: Vec<&Method> = Vec::new();
        for cls in std::iter::once(c).chain(ancestors(c)) {
            for m in &cls.methods {
                if !methods.iter().any(|x| x.url == m.url) {
                    methods.push(m);
                }
            }
        }
        let from_filter_base = ch.iter().any(|n| n == "FilterBaseController");
        let apply = if methods.iter().any(|m| m.url == "apply")
            && (from_filter_base || exists(&c.module, &c.controller, "apply"))
        {
            Some((
                format!("{}/{}/apply", c.module, c.controller),
                if from_filter_base { "filter" } else { "reconfigure" },
            ))
        } else if methods.iter().any(|m| m.url == "reconfigure") && exists(&c.module, &c.controller, "reconfigure") {
            Some((format!("{}/{}/reconfigure", c.module, c.controller), "reconfigure"))
        } else {
            service_of.get(&c.module).map(|s| (format!("{}/{s}/reconfigure", c.module), "reconfigure"))
        };
        let mut groups: BTreeMap<String, BTreeMap<&'static str, &Method>> = BTreeMap::new();
        for m in &methods {
            if let Some((verb, noun)) = split_verb(&m.url) {
                groups.entry(noun).or_default().insert(verb, m);
            }
        }
        for (noun, g) in groups {
            let Some(get) = g.get("get") else { continue };
            let get_args = match call_args(&get.body, "getBase") {
                Some(a) => a,
                None => match legacy_get(&get.body) {
                    Some((key, path)) => vec![Some(key), path],
                    None => continue,
                },
            };
            let base_path = |verb: &str, fun: &str, idx: usize| -> Option<String> {
                g.get(verb).and_then(|m| call_args(&m.body, fun)).and_then(|a| a.get(idx).cloned().flatten())
            };
            let model_path = get_args.get(1).cloned().flatten().or_else(|| base_path("search", "searchBase", 0));
            let Some(body_key) = get_args
                .first()
                .cloned()
                .flatten()
                .or_else(|| base_path("add", "addBase", 0))
                .or_else(|| base_path("set", "setBase", 0))
            else {
                eprintln!("{}/{}: {noun} sans clé d'enveloppe littérale, ignoré", c.module, c.controller);
                continue;
            };
            // Action d'un verbe : celle du même nom, sinon celle qui appelle <verbe>Base sur le même chemin de
            // modèle (search_jobs pour job, update pour set…).
            let by_path = |verb: &str| -> Option<&Method> {
                let (fun, idx) = match verb {
                    "search" => ("searchBase", 0),
                    "add" => ("addBase", 1),
                    "set" => ("setBase", 1),
                    "del" => ("delBase", 0),
                    "toggle" => ("toggleBase", 0),
                    _ => return None,
                };
                let mp = model_path.as_deref()?;
                methods.iter().copied().find(|m| {
                    call_args(&m.body, fun).and_then(|a| a.get(idx).cloned().flatten()).as_deref() == Some(mp)
                })
            };
            let has = |verb: &str| -> Option<String> {
                let m = g.get(verb).copied().or_else(|| by_path(verb))?;
                if exists(&c.module, &c.controller, &m.url) {
                    Some(m.url.clone())
                } else {
                    eprintln!("{}/{}/{} absent du catalogue, ignoré", c.module, c.controller, m.url);
                    None
                }
            };
            let Some(get_cmd) = has("get") else { continue };
            // Un objet de collection se lit par uuid et se crée ou se modifie (exclut les réglages « general »).
            if get.params.is_empty() || (has("add").is_none() && has("set").is_none()) {
                continue;
            }
            let toggle = has("toggle");
            let toggle_mode = toggle.as_ref().and_then(|t| methods.iter().find(|m| &m.url == t)).map(|m| {
                // Un paramètre d'état déclaré mais jamais transmis à toggleBase (HAProxy, client ACME…) : bascule
                // seule, l'état demandé est ignoré par OPNsense.
                match m.params.get(1).map(String::as_str) {
                    Some(p) if !uses_var(&m.body, p) => "flip",
                    Some("disabled") => "inverted",
                    Some(_) => "target",
                    None => "flip",
                }
            });
            let info = match (&c.model_class, &model_path) {
                (Some(mc), Some(p)) => model_info(&app_dirs, mc, p),
                _ => ModelInfo::default(),
            };
            let noun_id = if noun.is_empty() { body_key.clone() } else { noun.clone() };
            let (search, add, set, del) = (has("search"), has("add"), has("set"), has("del"));
            kinds.push(KindOut {
                id: format!("{}.{}.{}", c.module, c.controller, noun_id),
                group: c.group,
                module: c.module.clone(),
                controller: c.controller.clone(),
                noun: noun.clone(),
                description: info.description,
                model_path: model_path.clone(),
                body_key,
                search,
                get: get_cmd,
                add,
                set,
                del,
                toggle,
                toggle_mode,
                apply: apply.as_ref().map(|(p, _)| p.clone()),
                apply_kind: apply.as_ref().map(|(_, k)| *k),
                secret_fields: info.secret_fields,
                list_separators: info.list_separators,
                ordered_fields: info.ordered_fields,
            });
        }
    }
    kinds.sort_by(|a, b| a.id.cmp(&b.id));
    kinds.dedup_by(|a, b| a.id == b.id);
    eprintln!("{} kinds", kinds.len());
    println!("{}", serde_json::to_string_pretty(&Output { core: tag.clone(), plugins: tag, kinds })?);
    Ok(())
}
