//! Serveur MCP pour l'administration d'OPNsense.
//!
//! Architecture en couches :
//! - [`opnsense`] : accès HTTP à l'API REST (client, erreurs, détection des échecs « HTTP 200 »).
//! - [`domain`] : règles métier pures et testables (catalogue, types d'objets, masquage des secrets, diff).
//! - [`backup`] : sauvegarde locale de la configuration avant toute écriture.
//! - [`app`] : cas d'usage (recherche, CRUD, apply sûr du pare-feu…), indépendants du protocole MCP.
//! - [`mcp`] : adaptateur rmcp (outils, resources, prompts, élicitation).
//! - [`systemd`], [`listen`] : intégration au service manager (credentials, notification) et socket Unix.
#![forbid(unsafe_code)]

pub mod app;
pub mod backup;
pub mod config;
pub mod domain;
pub mod listen;
pub mod mcp;
pub mod opnsense;
pub mod systemd;
