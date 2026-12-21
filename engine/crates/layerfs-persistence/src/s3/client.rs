//! The S3 API client: single PUT up to the part size, multipart above it,
//! in-memory PUT/GET (`put_bytes`/`get_bytes`), ranged GET, HEAD, DELETE and
//! ListObjectsV2 paging. One attempt per request, on a connection the client
//! kept alive from an earlier reply or a new one.
use super::config::S3Config;
use super::connection::Kept;
use super::http::{exchange, parse_length, Body, Reply, Sink, Transport};
use super::types::{
    check_metadata, check_stop, local, open_span, DiagnosticResolver, Limits, Listed, Metadata,
    RemoteError, Span, Stat, StopMeter, TransferObserver, MAX_LIST_PAGES,
};
use super::{multipart, sign, time};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const META: &str = "x-amz-meta-";

/// Bounded, toggleable S3 transport counters (zero extra clocks/work when off).
#[derive(Debug, Default)]
pub struct S3Metrics {
    enabled: AtomicBool,
    requests: AtomicU64,
    get_requests: AtomicU64,
    range_requests: AtomicU64,
    put_requests: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    retries: AtomicU64,
    failures: AtomicU64,
}

/// Snapshot of [`S3Metrics`]; contains no URLs, keys, paths, or credentials.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct S3MetricsSnapshot {
    /// Whether S3 metrics collection was enabled when the snapshot was taken.
    pub enabled: bool,
    /// Total HTTP requests attempted on this client.
    pub requests: u64,
    /// HTTP GET requests attempted.
    pub get_requests: u64,
    /// HTTP GET requests carrying a `Range` header.
    pub range_requests: u64,
    /// HTTP PUT requests attempted.
    pub put_requests: u64,
    /// Request body bytes submitted.
    pub bytes_tx: u64,
    /// Reply body bytes received (streamed plus small buffered bodies).
    pub bytes_rx: u64,
    /// Automatic retries performed (zero under the one-attempt rule).
    pub retries: u64,
    /// Requests that failed at transport or returned HTTP status >= 400.
    pub failures: u64,
}

impl S3Metrics {
    /// Returns whether metric collection is enabled.
    #[inline]
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Enables or disables metric collection.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Resets all transport counters to zero.
    pub fn reset(&self) {
        self.requests.store(0, Ordering::Relaxed);
        self.get_requests.store(0, Ordering::Relaxed);
        self.range_requests.store(0, Ordering::Relaxed);
        self.put_requests.store(0, Ordering::Relaxed);
        self.bytes_tx.store(0, Ordering::Relaxed);
        self.bytes_rx.store(0, Ordering::Relaxed);
        self.retries.store(0, Ordering::Relaxed);
        self.failures.store(0, Ordering::Relaxed);
    }

    /// Captures a point-in-time [`S3MetricsSnapshot`].
    pub fn snapshot(&self) -> S3MetricsSnapshot {
        S3MetricsSnapshot {
            enabled: self.enabled(),
            requests: self.requests.load(Ordering::Relaxed),
            get_requests: self.get_requests.load(Ordering::Relaxed),
            range_requests: self.range_requests.load(Ordering::Relaxed),
            put_requests: self.put_requests.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
        }
    }
}

/// One S3-compatible remote.
#[derive(Debug)]
pub struct S3Client {
    config: S3Config,
    /// Idle connections for the next requests.
    kept: Kept,
    diagnostic_resolver: Option<DiagnosticResolver>,
    metrics: S3Metrics,
}

impl S3Client {
    /// Checks `config`; sends nothing.
    pub fn new(config: S3Config) -> Result<Self, RemoteError> {
        config.validate()?;
        let endpoint = config.parse_endpoint()?;
        let kept = Kept::for_endpoint(
            config.max_kept,
            config.io_timeout,
            endpoint.host,
            endpoint.port,
            endpoint.tls,
        );
        Ok(Self {
            config,
            kept,
            diagnostic_resolver: None,
            metrics: S3Metrics::default(),
        })
    }

    /// Enables or disables S3 transport metric collection.
    pub fn set_metrics_enabled(&self, enabled: bool) {
        self.metrics.set_enabled(enabled);
    }

    /// Returns whether S3 transport metric collection is enabled.
    pub fn metrics_enabled(&self) -> bool {
        self.metrics.enabled()
    }

    /// Resets S3 transport counters.
    pub fn reset_metrics(&self) {
        self.metrics.reset();
    }

    /// Returns a snapshot of S3 transport counters.
    pub fn metrics_snapshot(&self) -> S3MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Supplies the network owner's bounded resolver for diagnostic requests.
    /// Ordinary transfers keep their existing resolver and timeout behavior.
    pub fn with_diagnostic_resolver(mut self, resolver: DiagnosticResolver) -> Self {
        self.diagnostic_resolver = Some(resolver);
        self
    }

    /// Returns the client's validated configuration.
    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Returns the provider size limits configured on this client.
    pub fn limits(&self) -> Limits {
        self.config.limits
    }

    /// Signs and sends one request to `path` (an object or bucket path).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        headers: BTreeMap<String, String>,
        body: Body<'_>,
        payload: [u8; 32],
        sink: Option<Sink<'_>>,
    ) -> Result<Reply, RemoteError> {
        self.send_with(method, path, query, headers, body, payload, sink, None)
    }

    /// Signs and sends one request to `path`, reporting progress and stop checks to `observer`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_with(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        mut headers: BTreeMap<String, String>,
        body: Body<'_>,
        payload: [u8; 32],
        sink: Option<Sink<'_>>,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<Reply, RemoteError> {
        let query = sign::query_string(query);
        sign::authorize(&self.config, method, path, &query, &mut headers, &payload)?;
        let target = if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        };
        let metrics_on = self.metrics.enabled();
        let tx_len = if metrics_on { body.length() } else { 0 };
        let res = exchange(
            Transport {
                config: &self.config,
                kept: &self.kept,
                resolver: self.diagnostic_resolver,
                observer,
            },
            method,
            &target,
            &headers,
            body,
            sink,
        );
        if metrics_on {
            self.metrics.requests.fetch_add(1, Ordering::Relaxed);
            if method == "GET" {
                self.metrics.get_requests.fetch_add(1, Ordering::Relaxed);
                if headers.contains_key("range") {
                    self.metrics.range_requests.fetch_add(1, Ordering::Relaxed);
                }
            } else if method == "PUT" {
                self.metrics.put_requests.fetch_add(1, Ordering::Relaxed);
            }
            if tx_len > 0 {
                self.metrics.bytes_tx.fetch_add(tx_len, Ordering::Relaxed);
            }
            match &res {
                Ok(reply) => {
                    let rx = reply.streamed.saturating_add(reply.body.len() as u64);
                    if rx > 0 {
                        self.metrics.bytes_rx.fetch_add(rx, Ordering::Relaxed);
                    }
                    if reply.status >= 400 {
                        self.metrics.failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    self.metrics.failures.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        res
    }

    /// Uploads in-memory `bytes` as `name` in one attempt (no retry loop).
    pub fn put_bytes(&self, name: &str, bytes: &[u8]) -> Result<(), RemoteError> {
        let object = self.config.object_path(name)?;
        let len = bytes.len() as u64;
        let limits = self.config.limits;
        if len > limits.max_file {
            return Err(RemoteError::TooLarge {
                bytes: len,
                max: limits.max_file,
            });
        }
        if len > self.config.part_size || len > limits.max_request {
            return multipart::upload_bytes(self, &object, bytes, &Metadata::new(), None);
        }
        let payload = sign::hash(bytes);
        let headers = BTreeMap::from([(
            "content-type".to_owned(),
            "application/octet-stream".to_owned(),
        )]);
        let reply = self.send_with(
            "PUT",
            &object,
            &[],
            headers,
            Body::Bytes(bytes),
            payload,
            None,
            None,
        )?;
        match reply.status {
            200 => Ok(()),
            _ => Err(refused(&reply)),
        }
    }

    /// Downloads `name` (or byte range `(offset, length)`) into memory in one attempt.
    pub fn get_bytes(&self, name: &str, span: Option<(u64, u64)>) -> Result<Vec<u8>, RemoteError> {
        let span = span.map(|(offset, length)| Span { offset, length });
        let capacity = span
            .map(|s| usize::try_from(s.length).unwrap_or(0).min(4 * 1024 * 1024))
            .unwrap_or(0);
        let mut out = Vec::with_capacity(capacity);
        self.download_file_observed(name, span, &mut out, None)?;
        Ok(out)
    }

    /// Uploads `path` (or `span` of it) as `name`, replacing any object of that
    /// name, with `metadata`.
    pub fn upload_file(
        &self,
        name: &str,
        path: &Path,
        span: Option<Span>,
        metadata: &Metadata,
    ) -> Result<(), RemoteError> {
        self.upload_file_observed(name, path, span, metadata, None)
    }

    /// [`Self::upload_file`] with an optional progress and cancellation observer.
    pub fn upload_file_observed(
        &self,
        name: &str,
        path: &Path,
        span: Option<Span>,
        metadata: &Metadata,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<(), RemoteError> {
        let object = self.config.object_path(name)?;
        check_metadata(metadata)?;
        let (mut file, span) = open_span(path, span)?;
        let limits = self.config.limits;
        if span.length > limits.max_file {
            return Err(RemoteError::TooLarge {
                bytes: span.length,
                max: limits.max_file,
            });
        }
        if span.length > self.config.part_size || span.length > limits.max_request {
            return multipart::upload_file(self, &object, &mut file, span, metadata, observer);
        }
        let payload = hash_span(&mut file, span, observer)?;
        let mut headers = metadata_headers(metadata);
        headers.insert(
            "content-type".to_owned(),
            "application/octet-stream".to_owned(),
        );
        let body = Body::File {
            file: &mut file,
            span,
        };
        let reply = self.send_with("PUT", &object, &[], headers, body, payload, None, observer)?;
        match reply.status {
            200 => Ok(()),
            _ => Err(refused(&reply)),
        }
    }

    /// Writes `name` (or `span` of it) to `out`; returns the bytes written.
    pub fn download_file(
        &self,
        name: &str,
        span: Option<Span>,
        out: &mut dyn Write,
    ) -> Result<u64, RemoteError> {
        self.download_file_observed(name, span, out, None)
    }

    /// [`Self::download_file`] with an optional progress and cancellation observer.
    pub fn download_file_observed(
        &self,
        name: &str,
        span: Option<Span>,
        out: &mut dyn Write,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<u64, RemoteError> {
        let object = self.config.object_path(name)?;
        let mut headers = BTreeMap::new();
        if let Some(span) = span {
            let end = span
                .offset
                .checked_add(span.length)
                .filter(|_| span.length > 0)
                .ok_or_else(|| {
                    RemoteError::Invalid(format!(
                        "the range of {} bytes at byte {} is empty or too large",
                        span.length, span.offset
                    ))
                })?;
            headers.insert(
                "range".to_owned(),
                format!("bytes={}-{}", span.offset, end - 1),
            );
        }
        let expected = if span.is_some() { 206 } else { 200 };
        let sink = Sink {
            status: expected,
            out,
        };
        let reply = self.send_with(
            "GET",
            &object,
            &[],
            headers,
            Body::Empty,
            sign::hash(&[]),
            Some(sink),
            observer,
        )?;
        if reply.status == 404 {
            return Err(RemoteError::Missing);
        }
        if reply.status != expected {
            return Err(refused(&reply));
        }
        let integrity = |why: &str| RemoteError::Integrity(format!("GET {name}: {why}"));
        if let Some(span) = span {
            let prefix = format!("bytes {}-{}/", span.offset, span.offset + span.length - 1);
            reply
                .headers
                .get("content-range")
                .filter(|range| range.starts_with(&prefix))
                .ok_or_else(|| integrity("content-range"))?;
            if reply.streamed != span.length {
                return Err(integrity("range length"));
            }
        }
        Ok(reply.streamed)
    }

    /// The file's size and metadata, or `None` when it is absent.
    pub fn stat(&self, name: &str) -> Result<Option<Stat>, RemoteError> {
        self.stat_observed(name, None)
    }

    /// [`Self::stat`] with an optional progress and cancellation observer.
    pub fn stat_observed(
        &self,
        name: &str,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<Option<Stat>, RemoteError> {
        let object = self.config.object_path(name)?;
        let reply = self.send_with(
            "HEAD",
            &object,
            &[],
            BTreeMap::new(),
            Body::Empty,
            sign::hash(&[]),
            None,
            observer,
        )?;
        match reply.status {
            404 => Ok(None),
            200 => {
                let bytes = reply
                    .headers
                    .get("content-length")
                    .ok_or_else(|| RemoteError::Uncertain(format!("HEAD {name}: no length")))
                    .and_then(|v| parse_length(v).map_err(RemoteError::Uncertain))?;
                let metadata = reply
                    .headers
                    .iter()
                    .filter_map(|(k, v)| Some((k.strip_prefix(META)?.to_owned(), v.clone())))
                    .collect();
                let modified = reply
                    .headers
                    .get("last-modified")
                    .and_then(|text| time::http_date(text));
                Ok(Some(Stat {
                    bytes,
                    metadata,
                    modified,
                }))
            }
            _ => Err(refused(&reply)),
        }
    }

    /// Every file whose name starts with `prefix`, in name order, in one paged pass.
    pub fn list(&self, prefix: &str) -> Result<Vec<Listed>, RemoteError> {
        self.list_observed(prefix, None)
    }

    /// [`Self::list`] with an optional progress and cancellation observer.
    pub fn list_observed(
        &self,
        prefix: &str,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<Vec<Listed>, RemoteError> {
        if !prefix.is_empty() {
            self.config.object_path(prefix.trim_end_matches('/'))?;
        }
        let bucket_path = self.config.bucket_path()?;
        let key = self.config.key(prefix);
        // the namespace's own prefix is cut from each key listed
        let namespace = self.config.key("");
        let mut found = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let mut query = vec![("list-type", "2".to_owned()), ("prefix", key.clone())];
            if let Some(token) = &token {
                query.push(("continuation-token", token.clone()));
            }
            let reply = self.send_with(
                "GET",
                &bucket_path,
                &query,
                BTreeMap::new(),
                Body::Empty,
                sign::hash(&[]),
                None,
                observer,
            )?;
            if reply.status != 200 {
                return Err(refused(&reply));
            }
            let text = String::from_utf8_lossy(&reply.body);
            for entry in text.split("<Contents>").skip(1) {
                let entry = entry.split("</Contents>").next().unwrap_or_default();
                let name = xml_text(entry, "Key")
                    .and_then(|key| key.strip_prefix(namespace.as_str()).map(str::to_owned))
                    .ok_or_else(|| {
                        RemoteError::Uncertain("listing: a key outside the prefix".to_owned())
                    })?;
                let bytes = xml_text(entry, "Size")
                    .and_then(|size| parse_length(&size).ok())
                    .ok_or_else(|| {
                        RemoteError::Uncertain(format!("listing: {name} has no size"))
                    })?;
                found.push(Listed {
                    modified: xml_text(entry, "LastModified").and_then(|t| time::iso8601(&t)),
                    metadata: None,
                    bytes,
                    name,
                });
            }
            if xml_text(&text, "IsTruncated").as_deref() != Some("true") {
                return Ok(found);
            }
            token = Some(
                xml_text(&text, "NextContinuationToken")
                    .filter(|token| !token.is_empty())
                    .ok_or_else(|| {
                        RemoteError::Uncertain(
                            "listing: truncated with no continuation token".to_owned(),
                        )
                    })?,
            );
        }
        Err(RemoteError::Invalid(format!(
            "the listing of {prefix:?} has more than {MAX_LIST_PAGES} pages"
        )))
    }

    /// Removes `name`. An absent file is not an error.
    pub fn delete(&self, name: &str) -> Result<(), RemoteError> {
        self.delete_observed(name, None)
    }

    /// [`Self::delete`] with an optional progress and cancellation observer.
    pub fn delete_observed(
        &self,
        name: &str,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<(), RemoteError> {
        let object = self.config.object_path(name)?;
        let reply = self.send_with(
            "DELETE",
            &object,
            &[],
            BTreeMap::new(),
            Body::Empty,
            sign::hash(&[]),
            None,
            observer,
        )?;
        match reply.status {
            200 | 204 | 404 => Ok(()),
            _ => Err(refused(&reply)),
        }
    }

    /// Upload ids of unfinished multipart uploads of `name`. An operator
    /// aborts these when a failed upload's abort itself failed.
    pub fn pending_uploads(&self, name: &str) -> Result<Vec<String>, RemoteError> {
        self.config.object_path(name)?;
        let bucket_path = self.config.bucket_path()?;
        let key = self.config.key(name);
        let reply = self.send(
            "GET",
            &bucket_path,
            &[("uploads", String::new()), ("prefix", key.clone())],
            BTreeMap::new(),
            Body::Empty,
            sign::hash(&[]),
            None,
        )?;
        if reply.status != 200 {
            return Err(refused(&reply));
        }
        let text = String::from_utf8_lossy(&reply.body);
        Ok(text
            .split("<Upload>")
            .skip(1)
            .filter(|upload| xml_text(upload, "Key").as_deref() == Some(key.as_str()))
            .filter_map(|upload| xml_text(upload, "UploadId"))
            .collect())
    }

    /// Aborts the multipart upload `upload` of `name`.
    pub fn abort_upload(&self, name: &str, upload: &str) -> Result<(), RemoteError> {
        multipart::abort(self, &self.config.object_path(name)?, upload)
    }
}

/// A failure reply's status and S3 error code.
pub(crate) fn refused(reply: &Reply) -> RemoteError {
    RemoteError::Refused {
        status: reply.status,
        code: xml_text(&String::from_utf8_lossy(&reply.body), "Code").unwrap_or_default(),
    }
}

/// The unescaped text of the first `<tag>…</tag>` in `text`.
pub(crate) fn xml_text(text: &str, tag: &str) -> Option<String> {
    let start = text.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + text[start..].find(&format!("</{tag}>"))?;
    Some(
        text[start..end]
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

/// The sha256 of `span` of `file`, read once before the request that sends it.
pub(crate) fn hash_span(
    file: &mut File,
    span: Span,
    observer: Option<&dyn TransferObserver>,
) -> Result<[u8; 32], RemoteError> {
    check_stop(observer)?;
    file.seek(SeekFrom::Start(span.offset))
        .map_err(|e| local("seek", e))?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    let mut left = span.length;
    let mut meter = StopMeter::new();
    while left > 0 {
        let want = left.min(buffer.len() as u64) as usize;
        let n = file
            .read(&mut buffer[..want])
            .map_err(|e| local("read", e))?;
        if n == 0 {
            return Err(RemoteError::Local("upload source shrank".to_owned()));
        }
        digest.update(&buffer[..n]);
        meter.advance(n as u64, observer)?;
        left -= n as u64;
    }
    Ok(digest.finalize().into())
}

/// `x-amz-meta-*` headers for `metadata`.
pub(crate) fn metadata_headers(metadata: &Metadata) -> BTreeMap<String, String> {
    metadata
        .iter()
        .map(|(key, value)| (format!("{META}{key}"), value.clone()))
        .collect()
}
