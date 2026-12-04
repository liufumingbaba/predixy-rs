pub mod auth;
pub mod config;
pub mod error;
pub mod handler;
pub mod observability;
pub mod pool;
pub mod protocol;

pub const PREDIXY_RS_VERSION: &str = env!("CARGO_PKG_VERSION");
