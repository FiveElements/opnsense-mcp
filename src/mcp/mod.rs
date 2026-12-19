//! Adaptateur MCP (rmcp) : expose la couche applicative en outils, resources et prompts.
mod confirm;
mod events;
pub mod http;
mod metadata;
mod mrtr;
mod prompts;
mod prompts_firewall;
mod resources;
mod server;
mod tasks;

pub use confirm::PeerConfirmer;
pub use server::OpnsenseMcp;
