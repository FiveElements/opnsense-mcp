//! Adaptateur MCP (rmcp) : expose la couche applicative en outils, resources et prompts.
mod confirm;
mod events;
pub mod http;
mod lifecycle;
mod metadata;
mod mrtr;
mod prompts;
mod resources;
mod server;
mod skills;
mod tasks;
mod unwind;

pub use confirm::PeerConfirmer;
pub use server::OpnsenseMcp;
