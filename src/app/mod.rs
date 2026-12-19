//! Cas d'usage, indépendants du protocole MCP.
pub mod confirm;
mod error;
pub mod progress;
mod service;

pub use confirm::{Confirmation, Confirmer};
pub use error::ServiceError;
pub use progress::{EventLevel, NoProgress, ProgressSink};
pub use service::{
    ActionOutcome, ApiSearchPage, ApplyOutcome, OpnsenseService, RuleScope, SearchOptions, SearchPage, ServiceAction,
    ServicePolicy, WriteOutcome,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_vpn_plugins;
