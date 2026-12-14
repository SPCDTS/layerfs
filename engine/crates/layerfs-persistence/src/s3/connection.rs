//! The connections of one S3 client: TCP, or TLS over it, kept alive
//! between requests (#510).
//!
//! A request no longer asks the server to close after its reply
//! (`Connection: close`): on Cloudflare R2 that header made the edge end
//! about one ranged reply in a hundred with a clean TLS close a few KiB
//! before its `content-length`. A connection whose last reply was read to
//! its exact end, with nothing left over and no `Connection: close` from the
//! server, goes back to its client's [`Kept`] connections and the client's
//! next request may take it instead of connecting.
//!
//! Taking a kept connection sends nothing: one older than [`KEPT_IDLE`], or
//! one with anything to read (a close, an alert, stray bytes), is closed
//! and the request connects afresh. That check happens before any byte of
//! the request is written, so it is not a resend. Once a request's first
//! byte is written on a kept connection, a failure is that request's
//! outcome, as on a new connection: it is never sent again on another.
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long an idle connection may wait for its client's next request.
/// Short, so the server's own idle close is seen (by the quiet check)
/// before a request is written rather than after.
pub(crate) const KEPT_IDLE: Duration = Duration::from_secs(10);

/// One connection: TCP, or TLS over it.
pub(crate) enum Connection {
    Plain(TimedSocket),
    Tls(Box<native_tls::TlsStream<TimedSocket>>),
}

impl Connection {
    /// Wraps `socket` in TLS for `host` when `tls`; the handshake checks the
    /// certificate against the system's roots and `host`.
    pub(crate) fn open(
        socket: TcpStream,
        host: &str,
        tls: bool,
        connector: Option<&native_tls::TlsConnector>,
    ) -> Result<Self, String> {
        let _ = socket.set_nodelay(true);
        let socket = TimedSocket {
            read_timeout: socket
                .read_timeout()
                .ok()
                .flatten()
                .unwrap_or(Duration::from_secs(60)),
            write_timeout: socket
                .write_timeout()
                .ok()
                .flatten()
                .unwrap_or(Duration::from_secs(60)),
            socket,
            deadline: super::deadline::current(),
        };
        if !tls {
            return Ok(Self::Plain(socket));
        }
        let owned;
        let connector = match connector {
            Some(c) => c,
            None => {
                owned = native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}"))?;
                &owned
            }
        };
        let stream = connector
            .connect(host, socket)
            .map_err(|e| format!("TLS handshake with {host}: {e}"))?;
        Ok(Self::Tls(Box::new(stream)))
    }

    fn check_deadline(&self) -> io::Result<()> {
        let deadline = match self {
            Self::Plain(socket) => socket.deadline,
            Self::Tls(stream) => stream.get_ref().deadline,
        };
        super::deadline::remaining(deadline, Duration::from_secs(60)).map(|_| ())
    }

    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(socket) => &socket.socket,
            Self::Tls(stream) => &stream.get_ref().socket,
        }
    }

    /// Whether an idle connection is still quiet: a non-blocking read finds
    /// nothing to read, neither bytes nor a close. TLS records that carry no
    /// data (session tickets) are taken in passing. It sends nothing.
    fn quiet(&mut self) -> bool {
        if self.socket().set_nonblocking(true).is_err() {
            return false;
        }
        let mut byte = [0; 1];
        let quiet = matches!(self.read(&mut byte), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        quiet && self.socket().set_nonblocking(false).is_ok()
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.check_deadline()?;
        match self {
            Self::Plain(socket) => socket.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.check_deadline()?;
        match self {
            Self::Plain(socket) => socket.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_deadline()?;
        match self {
            Self::Plain(socket) => socket.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// A client's idle connections, newest last, plus a cached TLS connector.
pub(crate) struct Kept {
    idle: Mutex<Vec<(Connection, Instant)>>,
    max_kept: usize,
    tls_connector: OnceLock<Result<native_tls::TlsConnector, String>>,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Kept")
    }
}

impl Kept {
    pub(crate) fn new(max_kept: usize) -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
            max_kept,
            tls_connector: OnceLock::new(),
        }
    }

    pub(crate) fn tls_connector(&self) -> Result<&native_tls::TlsConnector, String> {
        self.tls_connector
            .get_or_init(|| native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}")))
            .as_ref()
            .map_err(Clone::clone)
    }

    /// The newest idle connection that is recent and quiet, with how long
    /// it was idle; every stale or noisy one met on the way is closed.
    pub(crate) fn take(&self) -> Option<(Connection, Duration)> {
        let mut idle = self
            .idle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        idle.retain(|(_, since)| since.elapsed() < KEPT_IDLE);
        while let Some((mut connection, since)) = idle.pop() {
            let quiet_for = since.elapsed();
            if quiet_for < KEPT_IDLE && connection.quiet() {
                return Some((connection, quiet_for));
            }
        }
        None
    }

    /// Keeps `connection` for a later request, or closes it when enough
    /// are kept.
    pub(crate) fn put(&self, connection: Connection) {
        if self.max_kept == 0 {
            return;
        }
        let mut idle = self
            .idle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        idle.retain(|(_, since)| since.elapsed() < KEPT_IDLE);
        if idle.len() < self.max_kept {
            idle.push((connection, Instant::now()));
        }
    }
}

/// Socket-level budget covers every TLS handshake and application I/O operation.
#[derive(Debug)]
pub(crate) struct TimedSocket {
    socket: TcpStream,
    deadline: Option<Instant>,
    read_timeout: Duration,
    write_timeout: Duration,
}

impl Read for TimedSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.deadline.is_some() {
            self.socket
                .set_read_timeout(Some(super::deadline::remaining(
                    self.deadline,
                    self.read_timeout,
                )?))?;
        }
        self.socket.read(buffer)
    }
}

impl Write for TimedSocket {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.deadline.is_some() {
            self.socket
                .set_write_timeout(Some(super::deadline::remaining(
                    self.deadline,
                    self.write_timeout,
                )?))?;
        }
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.deadline.is_some() {
            self.socket
                .set_write_timeout(Some(super::deadline::remaining(
                    self.deadline,
                    self.write_timeout,
                )?))?;
        }
        self.socket.flush()
    }
}
