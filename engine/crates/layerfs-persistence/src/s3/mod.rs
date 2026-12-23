//! One-attempt SigV4 S3 API client over hand-written HTTP/1.1 and optional
//! `native-tls` keep-alive connections.

mod client;
mod config;
mod connection;
mod deadline;
mod diagnostic;
mod http;
mod multipart;
mod sign;
/// S3 reply timestamp parsers (`Last-Modified` HTTP dates and ISO-8601).
pub mod time;
mod types;

pub use client::{S3Client, S3Metrics, S3MetricsSnapshot};
pub use config::{S3Config, DEFAULT_MAX_KEPT};
pub use deadline::within as diagnostic_within;
pub use diagnostic::{DiagnosticObject, DIAGNOSTIC_PREFIX};
pub use multipart::{part_size, MAX_PART, MAX_PARTS, MIN_PART};
pub use types::{
    check_metadata, check_name, open_span, Credentials, DiagnosticResolver, Limits, Listed,
    Metadata, RemoteError, Span, Stat, TransferObserver, MAX_LIST_PAGES, MAX_NAME,
};

pub(crate) fn kept_idle() -> std::time::Duration {
    connection::KEPT_IDLE
}
