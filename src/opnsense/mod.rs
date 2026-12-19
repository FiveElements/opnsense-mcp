//! Accès à l'API REST d'OPNsense.
mod client;
mod error;
pub mod outcome;
mod path;

pub use client::{HttpClient, HttpClientOptions, OpnsenseApi};
pub use error::ApiError;
pub use path::ApiPath;

#[cfg(test)]
pub mod fake;
