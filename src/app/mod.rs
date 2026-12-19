//! Cas d'usage, indépendants du protocole MCP.
pub mod confirm;
mod error;
mod service;

pub use confirm::{Confirmation, Confirmer};
pub use error::ServiceError;
pub use service::{
    ApplyOutcome, OpnsenseService, RuleScope, SearchOptions, SearchPage, ServiceAction, ServicePolicy, WriteOutcome,
};

#[cfg(test)]
mod tests;
