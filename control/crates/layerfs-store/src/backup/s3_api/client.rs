//! Thin `layerfs-store` wrapper over `layerfs_persistence::s3::S3Client`,
//! implementing [`Driver`] and bridging thread-local transfer progress and
//! cooperative stop checks.
use crate::backup::bucket::driver::{Driver, Listed, Metadata, Span, Stat};
use crate::backup::bucket::error::RemoteError;
use crate::backup::bucket::limits::Limits;
use crate::backup::bucket::progress;
use crate::backup::s3_api::config::S3Config;
use crate::backup::s3_api::{DiagnosticObject, DiagnosticResolver};
use layerfs_persistence::s3::TransferObserver;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

struct StoreObserver;

impl TransferObserver for StoreObserver {
    fn stopped(&self) -> bool {
        progress::stopped()
    }

    fn advance(&self, bytes: u64) {
        progress::add(bytes);
    }
}

/// One S3-compatible remote.
#[derive(Debug)]
pub struct S3Client {
    config: S3Config,
    inner: layerfs_persistence::s3::S3Client,
}

impl S3Client {
    /// Checks `config`; sends nothing.
    pub fn new(config: S3Config) -> Result<Self, RemoteError> {
        let inner = layerfs_persistence::s3::S3Client::new(config.to_engine())?;
        Ok(Self { config, inner })
    }

    /// Supplies the network owner's bounded resolver for diagnostic requests.
    /// Ordinary transfers keep their existing resolver and timeout behavior.
    pub fn with_diagnostic_resolver(mut self, resolver: DiagnosticResolver) -> Self {
        self.inner = self.inner.with_diagnostic_resolver(resolver);
        self
    }

    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Upload ids of unfinished multipart uploads of `name`. An operator
    /// aborts these when a failed upload's abort itself failed.
    pub fn pending_uploads(&self, name: &str) -> Result<Vec<String>, RemoteError> {
        self.inner.pending_uploads(name)
    }

    /// Aborts the multipart upload `upload` of `name`.
    pub fn abort_upload(&self, name: &str, upload: &str) -> Result<(), RemoteError> {
        self.inner.abort_upload(name, upload)
    }

    pub fn diagnostic_list(&self, until: Instant) -> Result<(), RemoteError> {
        self.inner.diagnostic_list(until)
    }

    pub fn diagnostic_versioning(&self, until: Instant) -> Result<(), RemoteError> {
        self.inner.diagnostic_versioning(until)
    }

    pub fn diagnostic_key(&self, token: &str) -> Result<String, RemoteError> {
        self.inner.diagnostic_key(token)
    }

    pub fn diagnostic_create(
        &self,
        token: &str,
        until: Instant,
    ) -> Result<DiagnosticObject, RemoteError> {
        self.inner.diagnostic_create(token, until)
    }

    pub fn diagnostic_reconcile(
        &self,
        token: &str,
        until: Instant,
    ) -> Result<DiagnosticObject, RemoteError> {
        self.inner.diagnostic_reconcile(token, until)
    }

    pub fn diagnostic_read(
        &self,
        object: &DiagnosticObject,
        until: Instant,
    ) -> Result<(), RemoteError> {
        self.inner.diagnostic_read(object, until)
    }

    pub fn diagnostic_delete(
        &self,
        object: &DiagnosticObject,
        until: Instant,
    ) -> Result<(), RemoteError> {
        self.inner.diagnostic_delete(object, until)
    }
}

impl crate::backup::bucket::driver::sealed::Sealed for S3Client {}

impl Driver for S3Client {
    fn limits(&self) -> Limits {
        self.config.limits
    }

    fn upload_file(
        &self,
        name: &str,
        path: &Path,
        span: Option<Span>,
        metadata: &Metadata,
    ) -> Result<(), RemoteError> {
        self.inner
            .upload_file_observed(name, path, span, metadata, Some(&StoreObserver))
    }

    fn download_file(
        &self,
        name: &str,
        span: Option<Span>,
        out: &mut dyn Write,
    ) -> Result<u64, RemoteError> {
        self.inner
            .download_file_observed(name, span, out, Some(&StoreObserver))
    }

    fn stat(&self, name: &str) -> Result<Option<Stat>, RemoteError> {
        self.inner.stat_observed(name, Some(&StoreObserver))
    }

    fn list(&self, prefix: &str) -> Result<Vec<Listed>, RemoteError> {
        self.inner.list_observed(prefix, Some(&StoreObserver))
    }

    fn delete(&self, name: &str) -> Result<(), RemoteError> {
        self.inner.delete_observed(name, Some(&StoreObserver))
    }
}
