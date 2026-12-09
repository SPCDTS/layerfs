//! Where a Store lives: a sqlite file on a machine (`sqlite`), a
//! PostgreSQL database (`postgresql`), or a Cloudflare Store (`cloudflare`).
//! They never import each other.
pub mod cloudflare;
pub mod postgresql;
pub mod sqlite;
