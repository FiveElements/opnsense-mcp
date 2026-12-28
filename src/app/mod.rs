//! Cas d'usage, indépendants du protocole MCP.
pub mod changeset;
pub mod confirm;
mod error;
pub mod progress;
mod service;

pub use changeset::{ApplyReport, ChangesetState, MutationReport, PendingTarget};
pub use confirm::{Confirmation, Confirmer};
pub use error::ServiceError;
pub use progress::{EventLevel, NoProgress, ProgressSink};
pub use service::batch::{BatchItemOutcome, BatchOp, BatchOutcome, BatchVerb, MAX_BATCH_OPS};
pub use service::{
    ActionOutcome, ApiSearchPage, ApplyOptions, ApplyOutcome, OpnsenseService, RuleScope, SearchOptions, SearchPage,
    ServiceAction, ServicePolicy, WriteOutcome, confirmation_needs,
};

#[cfg(test)]
mod changeset_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_batch;
#[cfg(test)]
mod tests_domaine;
#[cfg(test)]
mod tests_firewall;
#[cfg(test)]
mod tests_read_only;
#[cfg(test)]
mod tests_rollback;
#[cfg(test)]
mod tests_secrets;
#[cfg(test)]
mod tests_system;
#[cfg(test)]
mod tests_vpn_plugins;
