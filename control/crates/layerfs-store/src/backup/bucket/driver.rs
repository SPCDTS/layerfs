//! The provider-neutral driver: a remote holds files by name.
use crate::backup::bucket::error::RemoteError;
use crate::backup::bucket::limits::Limits;
pub use layerfs_persistence::s3::{
    check_metadata, check_name, open_span, Listed, Metadata, Span, Stat, MAX_LIST_PAGES, MAX_NAME,
};
use std::io::Write;
use std::path::Path;

/// Only this crate's providers implement [`Driver`]: the trait is sealed
/// (#535 G2, #536 §9.4); a new provider is a folder under `bucket/`.
pub(crate) mod sealed {
    pub trait Sealed {}
}

/// One remote. Each call sends each of its requests once; a sent request
/// with an unknown outcome is `Uncertain` and never resent.
pub trait Driver: sealed::Sealed + Send + Sync {
    /// What this remote allows.
    fn limits(&self) -> Limits;

    /// Uploads `path` (or `span` of it) as `name`, replacing any file of that
    /// name, with `metadata`. Refuses a body larger than `limits().max_file`.
    fn upload_file(
        &self,
        name: &str,
        path: &Path,
        span: Option<Span>,
        metadata: &Metadata,
    ) -> Result<(), RemoteError>;

    /// Writes `name` (or `span` of it) to `out`; returns the bytes written.
    fn download_file(
        &self,
        name: &str,
        span: Option<Span>,
        out: &mut dyn Write,
    ) -> Result<u64, RemoteError>;

    /// The file's size and metadata, or `None` when it is absent.
    fn stat(&self, name: &str) -> Result<Option<Stat>, RemoteError>;

    /// Removes `name`. An absent file is not an error.
    fn delete(&self, name: &str) -> Result<(), RemoteError>;

    /// Every file whose name starts with `prefix`, in name order, in one
    /// paged pass. A remote that cannot list refuses `Unsupported`.
    fn list(&self, prefix: &str) -> Result<Vec<Listed>, RemoteError>;
}
