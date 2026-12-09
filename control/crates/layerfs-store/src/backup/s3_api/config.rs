//! One S3 endpoint, bucket and namespace, credentials and bounds.
use crate::backup::bucket::auth::Credentials;
use crate::backup::bucket::error::RemoteError;
use crate::backup::bucket::limits::Limits;
use std::time::Duration;

/// Connection and namespace inputs for one S3-compatible remote.
#[derive(Clone, Debug)]
pub struct S3Config {
    /// `http://host[:port]` or `https://host[:port]` with any host name,
    /// IPv4 or bracketed IPv6 address (a container on a Docker network
    /// reaches MinIO by its container name), an optional trailing `/`, no
    /// path or credentials. `https://` needs the `tls` feature; the server's
    /// certificate is checked against the system's roots.
    pub endpoint: String,
    /// Existing bucket; this client does not create buckets.
    pub bucket: String,
    /// Optional slash-separated namespace within the bucket.
    pub prefix: String,
    /// SigV4 region.
    pub region: String,
    pub credentials: Credentials,
    /// Bound for the one TCP connection attempt.
    pub connect_timeout: Duration,
    /// Bound for each socket read or write, so a stalled peer fails while a
    /// long transfer that keeps moving does not.
    pub io_timeout: Duration,
    /// Multipart part size; a file larger than this goes up in parts.
    pub part_size: u64,
    /// What the provider allows.
    pub limits: Limits,
}

impl S3Config {
    pub(crate) fn to_engine(&self) -> layerfs_persistence::s3::S3Config {
        layerfs_persistence::s3::S3Config {
            endpoint: self.endpoint.clone(),
            bucket: self.bucket.clone(),
            prefix: self.prefix.clone(),
            region: self.region.clone(),
            credentials: self.credentials.clone(),
            connect_timeout: self.connect_timeout,
            io_timeout: self.io_timeout,
            part_size: self.part_size,
            limits: self.limits,
            allow_endpoint_path: false,
            max_kept: layerfs_persistence::s3::DEFAULT_MAX_KEPT,
            allow_tls: cfg!(feature = "tls"),
        }
    }

    /// Refuses unusable inputs before anything is sent.
    pub fn validate(&self) -> Result<(), RemoteError> {
        self.to_engine().validate()
    }
}
