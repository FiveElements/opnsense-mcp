//! Régénère `data/opnsense_endpoints.json` depuis un clone local de https://github.com/opnsense/docs.
//!
//! ```sh
//! git clone --depth 1 https://github.com/opnsense/docs /tmp/opnsense-docs
//! cargo run --example gen_catalog -- /tmp/opnsense-docs > data/opnsense_endpoints.json
//! ```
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
            command: cols[3].clone(),
            params: cols[4].clone(),
            r#abstract: is_abstract,
        });
    }
}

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
    eprintln!("{} endpoints", out.len());
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}
