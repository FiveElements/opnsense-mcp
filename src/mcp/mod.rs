//! Adaptateur MCP (rmcp) : expose la couche applicative en outils, resources et prompts.
mod confirm;
mod events;
pub mod http;
mod prompts;
mod resources;
mod server;

pub use confirm::PeerConfirmer;
pub use server::OpnsenseMcp;
