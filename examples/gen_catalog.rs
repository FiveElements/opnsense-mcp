//! Régénère `data/opnsense_endpoints.json` depuis les fichiers `.rst` de https://github.com/opnsense/docs.
//!
//! La documentation publiée suit la branche de développement : pour coller à une version précise (26.7.11),
//! on régénère d'abord les `.rst` avec le collecteur de opnsense/docs sur les sources au bon tag. Le commit de
//! opnsense/docs et les dépendances Python sont épinglés : avec eux, la sortie est identique à l'octet près à
//! `data/opnsense_endpoints.json` (vérifié chaque semaine par le job `data` de `.github/workflows/scheduled.yml`).
//!
//! ```sh
//! git init /tmp/opnsense-docs && cd /tmp/opnsense-docs
//! git fetch --depth 1 https://github.com/opnsense/docs a3dfcddcbea12ae5c4340d1e71c3c82f01860da6 && git checkout FETCH_HEAD
//! git clone --depth 1 --branch 26.7.11 https://github.com/opnsense/core    /tmp/src-opnsense/core
//! git clone --depth 1 --branch 26.7.11 https://github.com/opnsense/plugins /tmp/src-opnsense/plugins
//! # pip install -r examples/collect_api_endpoints.requirements.txt ; sous Windows, normaliser les « \\ » de lib/utils.py
//! find source/development/api/core source/development/api/plugins -name '*.rst' ! -name firmware.rst -delete
//! python collect_api_endpoints.py /tmp/src-opnsense/core/src --repo core
//! python collect_api_endpoints.py /tmp/src-opnsense/plugins --repo plugins
//! cargo run --example gen_catalog -- /tmp/opnsense-docs > data/opnsense_endpoints.json
//! ```
//!
//! Les endpoints servis par `__call` (invisibles du collecteur) sont ajoutés depuis [`SUPPLEMENT`].
use std::{fs, path::Path};

use opnsense_mcp::domain::catalog::Endpoint;

fn parse_rst(group: &str, text: &str, out: &mut Vec<Endpoint>) {
    let mut is_abstract = false;
    for line in text.lines() {
        if let Some(rest) = line.trim_start().strip_prefix(".. csv-table::") {
            is_abstract = rest.contains("Abstract");
            continue;
        }
        let l = line.trim();
        if !l.starts_with("\"``") {
            continue;
        }
        let cols: Vec<String> = l.split("\",\"").map(|c| c.trim_matches('"').replace("``", "")).collect();
        if cols.len() != 5 || cols[0].starts_with("<<") {
            continue;
        }
        out.push(Endpoint {
            group: group.into(),
            verb: cols[0].clone(),
            module: cols[1].clone(),
            controller: cols[2].clone(),
            // « RollingAction » donne « _rolling » au collecteur ; PHP ignore la casse, l'URL est « rolling ».
            command: cols[3].trim_start_matches('_').to_owned(),
            params: cols[4].clone(),
            r#abstract: is_abstract,
        });
    }
}

/// Endpoints routés par `__call` dans 26.7.11, absents de la documentation : (verbe, module, contrôleur, commande, paramètres).
/// `unbound/settings/*_dot` : `SettingsController::__call` renvoie vers les méthodes `*Forward` avec `type=dot`.
const SUPPLEMENT: &[(&str, &str, &str, &str, &str)] = &[
    ("GET,POST", "unbound", "settings", "search_dot", ""),
    ("GET", "unbound", "settings", "get_dot", "$uuid=null"),
    ("POST", "unbound", "settings", "add_dot", ""),
    ("POST", "unbound", "settings", "set_dot", "$uuid"),
    ("POST", "unbound", "settings", "del_dot", "$uuid"),
    ("POST", "unbound", "settings", "toggle_dot", "$uuid,$enabled=null"),
];

fn main() -> anyhow::Result<()> {
    let root = std::env::args().nth(1).ok_or_else(|| anyhow::anyhow!("usage: gen_catalog <chemin opnsense/docs>"))?;
    let mut out = Vec::new();
    for group in ["core", "plugins"] {
        let dir = Path::new(&root).join("source/development/api").join(group);
        let mut files: Vec<_> = fs::read_dir(&dir)?.filter_map(Result::ok).map(|e| e.path()).collect();
        files.sort();
        for f in files.iter().filter(|p| p.extension().is_some_and(|e| e == "rst")) {
            parse_rst(group, &fs::read_to_string(f)?, &mut out);
        }
    }
    for (verb, module, controller, command, params) in SUPPLEMENT {
        let known = out.iter().any(|e| e.module == *module && e.controller == *controller && e.command == *command);
        if !known {
            out.push(Endpoint {
                group: "core".into(),
                verb: (*verb).into(),
                module: (*module).into(),
                controller: (*controller).into(),
                command: (*command).into(),
                params: (*params).into(),
                r#abstract: false,
            });
        }
    }
    eprintln!("{} endpoints", out.len());
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}
