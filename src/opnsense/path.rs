//! Chemins d'API validés : empêche l'injection de segments (`/`, `..`, `?`).
use std::fmt;

use super::ApiError;

/// `<module>/<controller>/<command>[/<arg>...]`, relatif à `/api/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiPath {
    segments: Vec<String>,
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
}

impl ApiPath {
    /// Construit un chemin à partir de constantes connues (catalogue, types d'objets).
    pub fn new(module: &str, controller: &str, command: &str) -> Self {
        Self { segments: vec![module.into(), controller.into(), command.into()] }
    }

    /// Ajoute un paramètre positionnel fourni par l'appelant (uuid, nom…), après validation.
    pub fn arg(mut self, value: impl AsRef<str>) -> Result<Self, ApiError> {
        let v = value.as_ref();
        if !valid_segment(v) {
            return Err(ApiError::InvalidPath(format!("paramètre invalide: {v:?}")));
        }
        self.segments.push(v.to_owned());
        Ok(self)
    }

    /// Analyse un chemin brut `module/controller/command/args...` (préfixe `/api/` toléré).
    pub fn parse(raw: &str) -> Result<Self, ApiError> {
        let trimmed = raw.trim().trim_start_matches('/');
        let trimmed = trimmed.strip_prefix("api/").unwrap_or(trimmed).trim_end_matches('/');
        let segments: Vec<String> = trimmed.split('/').map(str::to_owned).collect();
        if segments.len() < 3 || !segments.iter().all(|s| valid_segment(s)) {
            return Err(ApiError::InvalidPath(format!("chemin invalide: {raw:?}")));
        }
        Ok(Self { segments })
    }

    pub fn module(&self) -> &str {
        &self.segments[0]
    }
    pub fn controller(&self) -> &str {
        &self.segments[1]
    }
    pub fn command(&self) -> &str {
        &self.segments[2]
    }
    pub fn args(&self) -> &[String] {
        &self.segments[3..]
    }
}

impl fmt::Display for ApiPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.segments.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_path_with_args() {
        let p = ApiPath::new("kea", "dhcpv4", "get_reservation").arg("6f1c-aa").unwrap();
        assert_eq!(p.to_string(), "kea/dhcpv4/get_reservation/6f1c-aa");
        assert_eq!(p.args(), ["6f1c-aa"]);
    }

    #[test]
    fn rejects_injection_in_args() {
        for bad in ["", "..", "a/b", "x?y=1", "a#b", "a b", "%2e%2e"] {
            assert!(ApiPath::new("m", "c", "x").arg(bad).is_err(), "{bad:?} doit être refusé");
        }
    }

    #[test]
    fn parses_raw_paths() {
        let p = ApiPath::parse("/api/core/system/status/").unwrap();
        assert_eq!((p.module(), p.controller(), p.command()), ("core", "system", "status"));
        assert!(ApiPath::parse("core/system").is_err());
        assert!(ApiPath::parse("core/../system/status").is_err());
    }
}
