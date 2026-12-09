//! The S3 API, shared by S3-compatible providers: thin adapter over
//! [`layerfs_persistence::s3`] that preserves `layerfs-store`'s `Driver`
//! implementation, transfer progress/cancellation hooks, and `tls` feature gate.
mod client;
mod config;

pub use client::S3Client;
pub use config::S3Config;
pub use layerfs_persistence::s3::{
    diagnostic_within, part_size, time, DiagnosticObject, DiagnosticResolver, DIAGNOSTIC_PREFIX,
    MAX_PART, MAX_PARTS, MIN_PART,
};
