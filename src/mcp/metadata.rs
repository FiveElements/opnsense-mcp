//! Métadonnées exposées aux clients (titres lisibles, icône et description du serveur).
use rmcp::{
    handler::server::router::tool::ToolRouter,
    model::{Icon, Implementation},
};

use crate::domain::{catalog::Catalog, kinds::Registry};

/// Titres lisibles par un humain (affichés par les clients, notamment dans les demandes de confirmation).
const TITLES: &[(&str, &str)] = &[
    ("list_kinds", "Types d'objets gérés"),
    ("search", "Rechercher des objets"),
    ("get", "Lire un objet"),
    ("create", "Créer un objet"),
    ("update", "Modifier un objet"),
    ("delete", "Supprimer un objet"),
    ("toggle", "Activer ou désactiver un objet"),
    ("apply", "Appliquer les modifications en attente"),
    ("service_status", "État des services"),
    ("service_control", "Démarrer, arrêter ou redémarrer un service"),
    ("wireguard_status", "État des pairs WireGuard"),
    ("system_status", "État du système"),
    ("find_endpoints", "Chercher un endpoint de l'API"),
    ("api_get", "Lecture générique de l'API"),
    ("api_search", "Recherche générique de l'API"),
    ("action", "Action OPNsense (redémarrage, états, mises à jour…)"),
    ("batch", "Lot d'écritures (une seule confirmation)"),
];

/// Icône du serveur (SVG embarqué : aucune requête réseau pour l'afficher).
const ICON: &str = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PHBhdGggZD0iTTMyIDQgOCAxM3YxN2MwIDE1IDEwIDI2IDI0IDMwIDE0LTQgMjQtMTUgMjQtMzBWMTNaIiBmaWxsPSIjZDk0ZjAwIi8+PHBhdGggZD0iTTIwIDMyaDI0TTMyIDIwdjI0IiBzdHJva2U9IiNmZmYiIHN0cm9rZS13aWR0aD0iNiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+PC9zdmc+";

/// Ajoute les titres aux outils déclarés par `#[tool]` et remplace dans leurs descriptions `{kinds}` et
/// `{endpoints}` par les tailles réelles du registre et du catalogue embarqués (jamais d'approximation périmée).
pub fn decorate<S>(router: &mut ToolRouter<S>) {
    for (name, title) in TITLES {
        if let Some(route) = router.map.get_mut(*name) {
            route.attr.title = Some((*title).to_owned());
        }
    }
    for route in router.map.values_mut() {
        if let Some(d) = route.attr.description.as_ref().filter(|d| d.contains('{')) {
            let text = fill_counts(d);
            route.attr.description = Some(text.into());
        }
    }
}

/// Note ajoutée aux descriptions d'outils qui annoncent une confirmation, quand l'utilisateur les a désactivées.
pub const SKIP_DESCRIPTION_NOTE: &str = " ATTENTION, sur ce serveur : confirmations humaines DÉSACTIVÉES (OPNSENSE_SKIP_CONFIRMATION, choix de l'utilisateur) : aucune question n'est posée, l'opération s'exécute dès l'appel.";

/// Descriptions honnêtes quand `OPNSENSE_SKIP_CONFIRMATION` est actif : chaque outil dont la description annonce une
/// confirmation de l'utilisateur porte la note [`SKIP_DESCRIPTION_NOTE`].
pub fn disclose_skipped_confirmations<S>(router: &mut ToolRouter<S>) {
    for route in router.map.values_mut() {
        if let Some(d) = route.attr.description.as_ref().filter(|d| d.to_lowercase().contains("confirm")) {
            let text = format!("{d}{SKIP_DESCRIPTION_NOTE}");
            route.attr.description = Some(text.into());
        }
    }
}

/// Remplace les compteurs `{kinds}` et `{endpoints}`.
fn fill_counts(text: &str) -> String {
    text.replace("{kinds}", &Registry::embedded().len().to_string())
        .replace("{endpoints}", &Catalog::embedded().len().to_string())
}

/// Identité du serveur (`serverInfo`).
pub fn implementation() -> Implementation {
    Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
        .with_title("OPNsense")
        .with_description(env!("CARGO_PKG_DESCRIPTION"))
        .with_website_url(env!("CARGO_PKG_REPOSITORY"))
        .with_icons(vec![Icon::new(ICON).with_mime_type("image/svg+xml").with_sizes(vec!["any".into()])])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles_are_unique_and_icon_is_inline() {
        let mut names: Vec<&str> = TITLES.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TITLES.len());
        assert!(ICON.starts_with("data:image/svg+xml;base64,"));
        assert_eq!(implementation().title.as_deref(), Some("OPNsense"));
    }

    #[test]
    fn counts_are_exact() {
        let text = fill_counts("{kinds} types, {endpoints} endpoints");
        assert_eq!(text, format!("{} types, {} endpoints", Registry::embedded().len(), Catalog::embedded().len()));
        assert!(!text.contains('~') && !text.contains('{'));
    }
}
