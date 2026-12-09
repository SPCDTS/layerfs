//! What a remote request reports. Only `Uncertain` and `PartsLeft` say a
//! sent request's outcome is unknown; nothing is resent for either.
pub use layerfs_persistence::s3::RemoteError;

/// A local file error, with what was being done.
pub(crate) fn local(doing: &str, error: std::io::Error) -> RemoteError {
    RemoteError::Local(format!("{doing}: {error}"))
}
