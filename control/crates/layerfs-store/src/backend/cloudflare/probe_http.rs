//! Keep-alive HTTP/1.1 + TLS worker probe client for `check` (`GET /v1/health`
//! followed by `POST /v1/open { discover: true }` on the same warm socket).
use super::{at_step, encode_segment, parse_worker_url};
use layerfs_home::reply::outcome::refused;
use layerfs_persistence::diagnostic::ConnectionStep;
use layerfs_persistence::CloudflareSelection;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_storage::port::PersistenceError;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, SdkRefusal>;

const HEADER_LIMIT: usize = 16 * 1024;
const BODY_LIMIT: u64 = 4 * 1024 * 1024;
const DISCOVER_BODY: &[u8] = br#"{"discover":true,"schema_version":1}"#;

#[derive(Clone)]
struct WorkerEndpoint {
    tls: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

enum WorkerConn {
    Plain(TcpStream),
    Tls(Box<native_tls::TlsStream<TcpStream>>),
}

impl WorkerConn {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(s) => s.get_ref(),
        }
    }

    fn set_timeouts(&self, timeout: Duration) {
        let _ = self.socket().set_read_timeout(Some(timeout));
        let _ = self.socket().set_write_timeout(Some(timeout));
    }

    fn quiet(&mut self) -> bool {
        if self.socket().set_nonblocking(true).is_err() {
            return false;
        }
        let mut byte = [0u8; 1];
        let quiet = matches!(self.read(&mut byte), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        quiet && self.socket().set_nonblocking(false).is_ok()
    }
}

impl Read for WorkerConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for WorkerConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

pub(super) struct WorkerProbe<'a> {
    selection: &'a CloudflareSelection,
    endpoint: Option<WorkerEndpoint>,
    conn: Option<WorkerConn>,
}

#[derive(Clone)]
pub(super) struct OpenProbeReply {
    pub(super) binding_key: Vec<u8>,
    pub(super) raw_json: String,
    pub(super) has_full_open: bool,
    pub(super) r2_prefix: Option<String>,
    pub(super) catalog: super::probe_cache::ProbeCatalogVersion,
}

impl<'a> WorkerProbe<'a> {
    pub(super) fn new(selection: &'a CloudflareSelection) -> Self {
        Self {
            selection,
            endpoint: None,
            conn: None,
        }
    }

    fn ensure_endpoint(&mut self) -> Result<WorkerEndpoint> {
        if let Some(ep) = &self.endpoint {
            return Ok(ep.clone());
        }
        let (tls, host, port, host_header, base_path) =
            parse_worker_url(&self.selection.worker_url)?;
        if self
            .selection
            .store_key
            .chars()
            .any(|c| c.is_ascii_control())
            || self
                .selection
                .worker_token
                .chars()
                .any(|c| c.is_ascii_control())
            || host_header.chars().any(|c| c.is_ascii_control())
            || base_path.chars().any(|c| c.is_ascii_control())
        {
            return Err(at_step(
                refused(
                    "InvalidInput",
                    "Cloudflare worker request parameters contain control characters",
                ),
                ConnectionStep::Configuration,
            ));
        }
        let ep = WorkerEndpoint {
            tls,
            host,
            port,
            host_header,
            base_path,
        };
        self.endpoint = Some(ep.clone());
        Ok(ep)
    }

    fn dial(&self, ep: &WorkerEndpoint, deadline: Instant) -> Result<WorkerConn> {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(at_step(
                refused("Timeout", "Cloudflare Worker health check timed out"),
                ConnectionStep::Transport,
            ));
        }
        let timeout = self.selection.connect_timeout.min(rem);
        let addrs =
            layerfs_os::network::resolve_all_within(&ep.host, ep.port, deadline).map_err(|e| {
                at_step(
                    refused("Unavailable", format!("{}:{}: {e}", ep.host, ep.port)),
                    ConnectionStep::Transport,
                )
            })?;
        let mut stream = None;
        let mut last_err = None;
        for addr in addrs {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(at_step(
                    refused("Timeout", "Cloudflare Worker health check timed out"),
                    ConnectionStep::Transport,
                ));
            }
            match TcpStream::connect_timeout(&addr, timeout.min(left)) {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        let stream = stream.ok_or_else(|| {
            let msg = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "address not resolved".to_owned());
            at_step(
                refused("Unavailable", format!("{}:{}: {msg}", ep.host, ep.port)),
                ConnectionStep::Transport,
            )
        })?;
        let io_timeout = self.selection.io_timeout.min(rem);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));
        if !ep.tls {
            return Ok(WorkerConn::Plain(stream));
        }
        let connector = native_tls::TlsConnector::new().map_err(|e| {
            at_step(
                refused("Failed", format!("TLS setup: {e}")),
                ConnectionStep::Tls,
            )
        })?;
        let tls_stream = connector.connect(&ep.host, stream).map_err(|e| {
            at_step(
                refused(
                    "Unavailable",
                    format!("TLS handshake with {}: {e}", ep.host),
                ),
                ConnectionStep::Tls,
            )
        })?;
        Ok(WorkerConn::Tls(Box::new(tls_stream)))
    }

    fn take_or_dial(&mut self, deadline: Instant) -> Result<(WorkerConn, WorkerEndpoint)> {
        let ep = self.ensure_endpoint()?;
        if let Some(mut conn) = self.conn.take() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(at_step(
                    refused("Timeout", "Cloudflare Store reach check timed out"),
                    ConnectionStep::Transport,
                ));
            }
            if conn.quiet() {
                conn.set_timeouts(self.selection.io_timeout.min(rem));
                return Ok((conn, ep));
            }
        }
        let conn = self.dial(&ep, deadline)?;
        Ok((conn, ep))
    }

    pub(super) fn check_health(&mut self, deadline: Instant) -> Result<String> {
        let (mut conn, ep) = self.take_or_dial(deadline)?;
        let target = format!(
            "{}/stores/{}/v1/health",
            ep.base_path,
            encode_segment(&self.selection.store_key)
        );
        let req = format!(
            "GET {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Layerfs-Store: {}\r\nConnection: keep-alive\r\n\r\n",
            ep.host_header, self.selection.worker_token, self.selection.store_key
        );
        conn.write_all(req.as_bytes()).map_err(|e| {
            at_step(
                refused("Unavailable", format!("Worker health write failed: {e}")),
                ConnectionStep::Transport,
            )
        })?;
        let _ = conn.flush();
        let reply = read_http_reply(&mut conn, "GET").map_err(|why| {
            at_step(
                refused(
                    "Unavailable",
                    if why.contains("closed before") {
                        "Cloudflare Worker closed connection before health response".to_owned()
                    } else {
                        format!("Worker health read failed: {why}")
                    },
                ),
                ConnectionStep::Transport,
            )
        })?;
        if reply.reusable {
            self.conn = Some(conn);
        }
        parse_health_status(reply.status, &reply.body)
    }

    pub(super) fn discover_binding_reply(
        &mut self,
        deadline: Instant,
        default_r2_prefix: &str,
    ) -> std::result::Result<OpenProbeReply, PersistenceError> {
        let (mut conn, ep) =
            self.take_or_dial(deadline)
                .map_err(|err| PersistenceError::Refused {
                    status: format!("cloudflare unavailable: {}", err.message),
                })?;
        let target = format!(
            "{}/stores/{}/v1/open",
            ep.base_path,
            encode_segment(&self.selection.store_key)
        );
        let head = format!(
            "POST {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Layerfs-Store: {}\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            ep.host_header,
            self.selection.worker_token,
            self.selection.store_key,
            DISCOVER_BODY.len()
        );
        if conn.write_all(head.as_bytes()).is_err()
            || conn.write_all(DISCOVER_BODY).is_err()
            || conn.flush().is_err()
        {
            return Err(PersistenceError::Uncertain);
        }
        let reply = read_http_reply(&mut conn, "POST").map_err(|_| PersistenceError::Uncertain)?;
        if reply.reusable {
            self.conn = Some(conn);
        }
        parse_discover_reply(reply.status, &reply.body, default_r2_prefix)
    }
}

struct HttpReply {
    status: u16,
    body: Vec<u8>,
    reusable: bool,
}

enum Framing {
    Length(u64),
    Chunked,
    Close,
    None,
}

fn read_http_reply(conn: &mut WorkerConn, method: &str) -> std::result::Result<HttpReply, String> {
    let mut reader = BufReader::with_capacity(16 * 1024, conn);
    let mut remaining = HEADER_LIMIT;
    let status_line = read_http_line(&mut reader, &mut remaining)?;
    let mut words = status_line.splitn(3, ' ');
    let version = match words.next() {
        Some("HTTP/1.1") => "HTTP/1.1",
        Some("HTTP/1.0") => "HTTP/1.0",
        _ => return Err(format!("bad HTTP version in {status_line:?}")),
    };
    let status = words
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (200..=599).contains(s))
        .ok_or_else(|| format!("bad HTTP status in {status_line:?}"))?;
    let mut headers = BTreeMap::new();
    loop {
        let line = read_http_line(&mut reader, &mut remaining)?;
        if line.is_empty() {
            break;
        }
        let (name, val) = line.split_once(':').ok_or("malformed reply header")?;
        headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
    }
    let framing = if method == "HEAD" || status == 204 || status == 304 {
        Framing::None
    } else {
        match (
            headers.get("content-length"),
            headers.get("transfer-encoding"),
        ) {
            (Some(len), None) => Framing::Length(
                len.parse::<u64>()
                    .map_err(|_| format!("bad content-length {len:?}"))?,
            ),
            (None, Some(te)) if te.eq_ignore_ascii_case("chunked") => Framing::Chunked,
            (None, None) => Framing::Close,
            _ => return Err("ambiguous HTTP reply framing".to_owned()),
        }
    };
    let until_close = matches!(framing, Framing::Close);
    let mut body = Vec::new();
    match framing {
        Framing::None => {}
        Framing::Close => {
            reader
                .by_ref()
                .take(BODY_LIMIT + 1)
                .read_to_end(&mut body)
                .map_err(|e| format!("body read: {e}"))?;
            if body.len() as u64 > BODY_LIMIT {
                return Err("reply body exceeded limit".to_owned());
            }
        }
        Framing::Length(len) => {
            if len > BODY_LIMIT {
                return Err("reply body exceeded limit".to_owned());
            }
            body.resize(len as usize, 0);
            reader
                .read_exact(&mut body)
                .map_err(|e| format!("truncated content-length body: {e}"))?;
        }
        Framing::Chunked => read_chunked_body(&mut reader, &mut body)?,
    }
    let reusable = version == "HTTP/1.1"
        && !until_close
        && reader.buffer().is_empty()
        && !headers
            .get("connection")
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    Ok(HttpReply {
        status,
        body,
        reusable,
    })
}

fn read_http_line(
    reader: &mut impl BufRead,
    remaining: &mut usize,
) -> std::result::Result<String, String> {
    let mut buf = Vec::new();
    let n = reader
        .take(*remaining as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("reply read: {e}"))?;
    if n == 0 {
        return Err("connection closed before reply".to_owned());
    }
    if n > *remaining || !buf.ends_with(b"\r\n") {
        return Err("reply line too long or unterminated".to_owned());
    }
    *remaining -= n;
    buf.truncate(n - 2);
    String::from_utf8(buf).map_err(|_| "reply line not UTF-8".to_owned())
}

fn read_chunked_body(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    loop {
        let mut rem = 128;
        let line = read_http_line(reader, &mut rem)?;
        let size_hex = line.split(';').next().unwrap_or("");
        let size = u64::from_str_radix(size_hex.trim(), 16)
            .map_err(|_| "invalid chunk size".to_owned())?;
        if size == 0 {
            let mut trailer_rem = HEADER_LIMIT;
            while !read_http_line(reader, &mut trailer_rem)?.is_empty() {}
            return Ok(());
        }
        if (out.len() as u64).saturating_add(size) > BODY_LIMIT {
            return Err("reply body exceeded limit".to_owned());
        }
        let start = out.len();
        out.resize(start + size as usize, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| format!("truncated chunk: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("chunk CRLF: {e}"))?;
        if crlf != *b"\r\n" {
            return Err("missing chunk CRLF".to_owned());
        }
    }
}

fn parse_health_status(status: u16, body: &[u8]) -> Result<String> {
    if status == 401 || status == 403 {
        return Err(at_step(
            refused(
                "Denied",
                format!("Cloudflare Worker rejected bearer token (HTTP {status})"),
            ),
            ConnectionStep::Authentication,
        ));
    }
    if !(200..300).contains(&status) {
        return Err(at_step(
            refused(
                "Unavailable",
                format!("Cloudflare Worker health returned HTTP {status}"),
            ),
            ConnectionStep::Transport,
        ));
    }
    let json_body = String::from_utf8_lossy(body);
    if let Ok(val) = layerfs_home::json::parse(json_body.trim()) {
        if let Some(version) = val.get_text("server_version") {
            if let Some(rest) = version.strip_prefix("layerfs-cf/") {
                let major = rest.split('.').next().unwrap_or("");
                if major != "1" {
                    return Err(at_step(
                        refused(
                            "Unsupported",
                            format!("incompatible Cloudflare Worker server_version `{version}`"),
                        ),
                        ConnectionStep::Schema,
                    ));
                }
            }
            return Ok(version.to_owned());
        }
    }
    Ok("cloudflare/1".to_owned())
}

fn parse_discover_reply(
    status: u16,
    body: &[u8],
    default_r2_prefix: &str,
) -> std::result::Result<OpenProbeReply, PersistenceError> {
    let text = std::str::from_utf8(body).map_err(|_| PersistenceError::Uncertain)?;
    let val = if text.trim().is_empty() {
        SdkValue::Map(Vec::new())
    } else {
        layerfs_home::json::parse(text).map_err(|_| PersistenceError::Uncertain)?
    };
    if !(200..300).contains(&status) {
        let err = val.get("error");
        let code = err.and_then(|e| e.get_text("code")).unwrap_or("http_error");
        let message = err
            .and_then(|e| e.get_text("message"))
            .unwrap_or("request refused");
        return Err(match (status, code) {
            (404, _) => PersistenceError::Missing,
            (400, "malformed" | "invalid_input" | "invalid_json") => PersistenceError::Malformed,
            (429, _) => PersistenceError::BackendUnavailable,
            (500..=599, _) => PersistenceError::Uncertain,
            (401 | 403, _) => PersistenceError::Refused {
                status: format!("{code}: {message} (HTTP {status})"),
            },
            _ => PersistenceError::Refused {
                status: format!("{code}: {message}"),
            },
        });
    }
    let hex = val
        .get_text("binding_key")
        .ok_or(PersistenceError::Malformed)?;
    let binding_key = hex_decode(hex).ok_or(PersistenceError::Malformed)?;
    let catalog_id = match val.get_text("catalog_id") {
        Some(cid) => cid.to_owned(),
        None => {
            let derived = layerfs_history::CatalogId::derive(&binding_key)
                .map_err(|_| PersistenceError::Malformed)?;
            layerfs_protocol::sdk::hex(&derived.to_bytes())
        }
    };
    let incarnation = val
        .get_int("incarnation")
        .or_else(|| {
            val.get("history_meta")
                .and_then(|m| m.get_int("catalog_incarnation"))
        })
        .unwrap_or(1);
    let schema_version = val.get_int("schema_version").unwrap_or(1);
    let r2_prefix = val
        .get_text("r2_prefix")
        .map(|p| p.trim_matches('/').to_owned());
    let has_full_open = val.get("history_meta").is_some() && val.get("store_policy").is_some();
    Ok(OpenProbeReply {
        binding_key,
        raw_json: text.to_owned(),
        has_full_open,
        catalog: super::probe_cache::ProbeCatalogVersion {
            catalog_id,
            incarnation,
            schema_version,
            r2_prefix: r2_prefix
                .clone()
                .unwrap_or_else(|| default_r2_prefix.trim_matches('/').to_owned()),
        },
        r2_prefix,
    })
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
