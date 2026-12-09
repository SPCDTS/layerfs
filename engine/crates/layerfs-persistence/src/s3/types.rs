//! Shared error, credential, limit, span, metadata, and transfer-observer
//! primitives for the S3 client.
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::path::Path;
use std::time::Instant;

/// Network-owner callback; must return by the absolute deadline and reap helpers.
pub type DiagnosticResolver =
    fn(&str, u16, Instant) -> std::io::Result<Vec<std::net::SocketAddr>>;

/// A file's user metadata: lowercase `[a-z0-9-]` keys, printable ASCII values.
pub type Metadata = BTreeMap<String, String>;

/// Most pages one listing reads (1000 names each on S3) before it refuses.
pub const MAX_LIST_PAGES: usize = 10_000;

/// Longest file name a driver accepts.
pub const MAX_NAME: usize = 512;

/// Why a remote operation did not complete.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemoteError {
    /// Bad input or configuration; nothing was sent.
    Invalid(String),
    /// The provider could not be reached; no request byte was sent.
    Unavailable(String),
    /// A cancelled operation did not send this request.
    Cancelled,
    /// The provider answered with a failure status and error code.
    Refused {
        /// HTTP status code from the remote.
        status: u16,
        /// S3 XML error code, or empty when absent.
        code: String,
    },
    /// The named file is absent from the remote.
    Missing,
    /// The file is larger than this provider or layout allows.
    TooLarge {
        /// Actual byte length requested.
        bytes: u64,
        /// Maximum byte length allowed.
        max: u64,
    },
    /// Downloaded bytes do not match their recorded size or sha256.
    Integrity(String),
    /// A local file operation failed.
    Local(String),
    /// A request was sent and its outcome is unknown. It is never resent.
    Uncertain(String),
    /// A multipart upload failed and its abort failed too: its parts may
    /// remain on the remote under `upload`.
    PartsLeft {
        /// Underlying failure that triggered the abort.
        cause: Box<RemoteError>,
        /// Multipart upload identifier whose parts may remain.
        upload: String,
        /// Failure returned by the abort attempt.
        abort: Box<RemoteError>,
    },
    /// Not built in this phase (for example TLS endpoints when disallowed).
    Unsupported(String),
    /// Stopped at the caller's request.
    Stopped,
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "invalid remote request: {why}"),
            Self::Unavailable(why) => write!(f, "remote unavailable (nothing sent): {why}"),
            Self::Cancelled => f.write_str("remote request cancelled before send"),
            Self::Refused { status, code } => write!(f, "remote refused: HTTP {status} {code}"),
            Self::Missing => f.write_str("remote file missing"),
            Self::TooLarge { bytes, max } => {
                write!(f, "file of {bytes} bytes exceeds the remote's {max}")
            }
            Self::Integrity(why) => write!(f, "remote file integrity: {why}"),
            Self::Local(why) => write!(f, "local file: {why}"),
            Self::Uncertain(why) => write!(f, "remote outcome unknown (not resent): {why}"),
            Self::PartsLeft {
                cause,
                upload,
                abort,
            } => write!(
                f,
                "{cause}; abort of multipart upload {upload} failed ({abort}), its parts may remain"
            ),
            Self::Unsupported(why) => write!(f, "unsupported: {why}"),
            Self::Stopped => f.write_str("stopped"),
        }
    }
}

impl std::error::Error for RemoteError {}

/// A local file error, with what was being done.
pub(crate) fn local(doing: &str, error: std::io::Error) -> RemoteError {
    RemoteError::Local(format!("{doing}: {error}"))
}

/// An access key and secret, redacted by `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct Credentials {
    /// S3 access key identifier.
    pub access_key: String,
    /// S3 secret access key.
    pub secret_key: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials([redacted])")
    }
}

impl Credentials {
    /// The key as a request may send it: refused when either part is empty
    /// or holds a byte that is not printable ASCII.
    pub fn checked(&self) -> Result<Credentials, RemoteError> {
        let (access_key, secret_key) = (&self.access_key, &self.secret_key);
        if access_key.is_empty()
            || secret_key.is_empty()
            || access_key
                .bytes()
                .chain(secret_key.bytes())
                .any(|b| !(0x21..0x7f).contains(&b))
        {
            return Err(RemoteError::Invalid(
                "empty or unprintable credentials".to_owned(),
            ));
        }
        Ok(self.clone())
    }
}

/// One provider's size limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Largest file the provider holds as one object.
    pub max_file: u64,
    /// Largest body one request may carry; a driver sends a larger file in
    /// parts (S3 multipart) when the provider supports it.
    pub max_request: u64,
    /// Size of each piece when a file is larger than `max_file` (the last
    /// piece may be smaller). At most `max_file`.
    pub piece_size: u64,
}

impl Limits {
    /// Refuses limits that cannot hold a piece.
    pub fn validate(&self) -> Result<(), RemoteError> {
        if self.max_file == 0
            || self.max_request == 0
            || self.piece_size == 0
            || self.piece_size > self.max_file
        {
            return Err(RemoteError::Invalid(format!(
                "size limits: largest file {}, largest request {} and piece size {} bytes; \
                 each is above 0 and a piece is no larger than a file",
                self.max_file, self.max_request, self.piece_size
            )));
        }
        Ok(())
    }

    /// How many pieces a file of `bytes` needs: 0 when it fits in one object.
    pub fn pieces(&self, bytes: u64) -> u64 {
        if bytes <= self.max_file {
            0
        } else {
            bytes.div_ceil(self.piece_size)
        }
    }
}

/// A byte range of a file: `length` bytes from `offset`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span {
    /// Starting byte offset.
    pub offset: u64,
    /// Number of bytes in the span.
    pub length: u64,
}

/// A remote file's size, user metadata and last change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stat {
    /// Object size in bytes.
    pub bytes: u64,
    /// User metadata (`x-amz-meta-*`) returned by the remote.
    pub metadata: Metadata,
    /// When the file was last written, in milliseconds since the Unix
    /// epoch, when the remote says.
    pub modified: Option<u64>,
}

/// One file of a listing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Listed {
    /// Its name, as the other calls take it.
    pub name: String,
    /// Object size in bytes.
    pub bytes: u64,
    /// Milliseconds since the Unix epoch, when the remote says.
    pub modified: Option<u64>,
    /// Its user metadata when the listing carries it; `None` when a stat
    /// is needed to read it.
    pub metadata: Option<Metadata>,
}

/// Refuses a name that is not slash-separated segments of `[A-Za-z0-9._-]`,
/// none empty or starting with a dot.
pub fn check_name(name: &str) -> Result<(), RemoteError> {
    let segment = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if name.len() > MAX_NAME || !name.split('/').all(segment) {
        return Err(RemoteError::Invalid(format!("remote file name {name:?}")));
    }
    Ok(())
}

/// Refuses metadata a provider could not carry as headers unchanged.
pub fn check_metadata(metadata: &Metadata) -> Result<(), RemoteError> {
    for (key, value) in metadata {
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || value.len() > 256
            || !value.bytes().all(|b| (0x21..0x7f).contains(&b))
        {
            return Err(RemoteError::Invalid(format!("metadata {key:?}")));
        }
    }
    Ok(())
}

/// Opens `path` and checks `span` (default: the whole file) lies within it.
pub fn open_span(path: &Path, span: Option<Span>) -> Result<(File, Span), RemoteError> {
    let file = File::open(path).map_err(|e| local("open upload source", e))?;
    let bytes = file
        .metadata()
        .map_err(|e| local("stat upload source", e))?
        .len();
    let span = span.unwrap_or(Span {
        offset: 0,
        length: bytes,
    });
    if span
        .offset
        .checked_add(span.length)
        .is_none_or(|end| end > bytes)
    {
        return Err(RemoteError::Invalid(format!(
            "the range of {} bytes at byte {} lies beyond a {bytes}-byte file",
            span.length, span.offset
        )));
    }
    Ok((file, span))
}

/// Lowercase hex encoding of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

/// Optional progress and cooperative cancellation observer for one transfer.
pub trait TransferObserver: Send + Sync {
    /// Returns `true` when the caller requested the transfer to stop.
    fn stopped(&self) -> bool {
        false
    }

    /// Reports `bytes` transferred during the active phase.
    fn advance(&self, _bytes: u64) {}
}

pub(crate) fn check_stop(observer: Option<&dyn TransferObserver>) -> Result<(), RemoteError> {
    if observer.is_some_and(TransferObserver::stopped) {
        Err(RemoteError::Stopped)
    } else {
        Ok(())
    }
}

pub(crate) struct StopMeter {
    bytes: u64,
}

impl StopMeter {
    pub(crate) const CHUNK: u64 = 8 << 20;

    pub(crate) fn new() -> Self {
        Self { bytes: 0 }
    }

    pub(crate) fn advance(
        &mut self,
        n: u64,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<(), RemoteError> {
        self.bytes += n;
        if self.bytes >= Self::CHUNK {
            self.bytes %= Self::CHUNK;
            check_stop(observer)?;
        }
        Ok(())
    }
}
