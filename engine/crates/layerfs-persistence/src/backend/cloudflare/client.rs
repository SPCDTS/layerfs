//! One-attempt HTTP/1.1 + `native-tls` keep-alive client for the Cloudflare
//! Store Worker / Durable Object API.
use super::codec::JsonValue;
use crate::backend::error::BackendError;
use layerfs_history::error::{
    GcHolder, HistoryError, HolderKind, HolderState, Missing, MountHolders, MovedState, NameHolder,
    NameSource, NameTakenState, OpConflict,
};
use layerfs_history::records::{GcIntentKind, GcScopeKind};
use layerfs_history::LayerId;
use layerfs_storage::port::PersistenceError;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const HEADER_LIMIT: usize = 16 * 1024;
const SMALL_BODY_LIMIT: u64 = 16 * 1024 * 1024;
const IO_BUF_SIZE: usize = 64 * 1024;
const KEPT_IDLE: Duration = Duration::from_secs(10);
const DEFAULT_MAX_KEPT: usize = 16;

#[derive(Clone, Debug)]
pub(crate) struct Endpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) host_header: String,
    pub(crate) base_path: String,
    pub(crate) tls: bool,
}

#[derive(Debug)]
pub(crate) enum DoError {
    Invalid(String),
    Unavailable(String),
    Unknown(String),
    Http {
        status: u16,
        code: String,
        message: String,
        body: JsonValue,
    },
    Local(String),
}

impl DoError {

    pub(crate) fn into_persistence(self) -> PersistenceError {
        match self {
            Self::Invalid(msg) => PersistenceError::Refused {
                status: format!("invalid cloudflare request: {msg}"),
            },
            Self::Unavailable(msg) => PersistenceError::Refused {
                status: format!("cloudflare unavailable: {msg}"),
            },
            Self::Unknown(msg) => {
                let _ = msg;
                PersistenceError::Uncertain
            }
            Self::Local(msg) => PersistenceError::Refused { status: msg },
            Self::Http {
                status,
                code,
                message,
                ..
            } => match (status, code.as_str()) {
                (404, _) => PersistenceError::Missing,
                (409, "busy" | "lane_lost" | "busy_op" | "mounts_active") => PersistenceError::Busy,
                (400, "malformed" | "invalid_input" | "invalid_json") => {
                    PersistenceError::Malformed
                }
                (429, _) => PersistenceError::BackendUnavailable,
                (500..=599, _) => PersistenceError::Uncertain,
                _ => PersistenceError::Refused {
                    status: format!("{code}: {message}"),
                },
            },
        }
    }

    pub(crate) fn into_backend(self) -> BackendError {
        match self {
            Self::Invalid(_) => BackendError::Integrity,
            Self::Unavailable(_) => BackendError::Rejected,
            Self::Unknown(_) => BackendError::Unknown,
            Self::Local(_) => BackendError::Unknown,
            Self::Http { status, code, .. } => match (status, code.as_str()) {
                (401 | 429, _) => BackendError::Rejected,
                (403, _) => BackendError::Integrity,
                (409, "busy" | "lane_lost" | "busy_op" | "mounts_active") => BackendError::Busy,
                (409, "stale_store") => BackendError::Stale,
                (409, "capacity") => BackendError::Capacity,
                (400 | 409, _) => BackendError::Integrity,
                (500..=599, _) => BackendError::Unknown,
                _ => BackendError::Integrity,
            },
        }
    }

    pub(crate) fn into_history(self) -> HistoryError {
        match self {
            Self::Invalid(_) => HistoryError::InvalidInput("cloudflare request"),
            Self::Unavailable(_) => HistoryError::OwnershipUnavailable,
            Self::Unknown(_) | Self::Local(_) => HistoryError::UnknownOutcome,
            Self::Http {
                status,
                code,
                message,
                body,
            } => map_http_history_error(status, &code, &message, &body),
        }
    }
}

fn map_http_history_error(
    status: u16,
    code: &str,
    _message: &str,
    body: &JsonValue,
) -> HistoryError {
    match code {
        "busy" | "lane_lost" => HistoryError::Busy,
        "stale_store" => HistoryError::StaleStore,
        "capacity" => HistoryError::Capacity("cloudflare store"),
        "missing_layer_stack" => HistoryError::Missing(Missing::LayerStack),
        "missing_branch" => HistoryError::Missing(Missing::Branch),
        "missing_commit" => HistoryError::Missing(Missing::Commit),
        "missing_layer" => HistoryError::Missing(Missing::Layer),
        "not_found" => HistoryError::Missing(Missing::Branch),
        "not_in_history" => HistoryError::NotInHistory("commit"),
        "name_taken" => parse_name_taken(body).unwrap_or(HistoryError::Conflict("name taken")),
        "head_moved" => parse_head_moved(body).unwrap_or(HistoryError::Conflict("head moved")),
        "stack_moved" | "base_mismatch" | "conflict" | "race" | "exists" => {
            HistoryError::Conflict("cloudflare conflict")
        }
        "mounts_active" => parse_mounts_active(body).unwrap_or(HistoryError::Busy),
        "busy_op" => parse_op_conflict(body, false)
            .map(|c| HistoryError::BusyOp(Box::new(c)))
            .unwrap_or(HistoryError::Busy),
        "unresolved" => parse_op_conflict(body, true)
            .map(|c| HistoryError::Unresolved(Box::new(c)))
            .unwrap_or(HistoryError::Conflict("unresolved gc intent")),
        "invalid_input" | "invalid_json" | "malformed" => {
            HistoryError::InvalidInput("cloudflare request")
        }
        "integrity" => HistoryError::Integrity("cloudflare integrity"),
        _ if status >= 500 => HistoryError::UnknownOutcome,
        _ if status == 401 || status == 429 => HistoryError::OwnershipUnavailable,
        _ if status == 403 => HistoryError::Integrity("cloudflare authority"),
        _ => HistoryError::Conflict("cloudflare refusal"),
    }
}

fn parse_name_taken(body: &JsonValue) -> Option<HistoryError> {
    let kind = match body.get_str("holder_kind") {
        Some("branch") => HolderKind::Branch,
        _ => HolderKind::Project,
    };
    let state = match body.get_str("state") {
        Some("retired") => HolderState::Retired,
        _ => HolderState::Live,
    };
    let name = body.get_str("name")?.to_owned();
    Some(HistoryError::NameTaken(Box::new(NameTakenState::new(
        NameHolder::new(kind, name, state),
        NameSource::Store,
    ))))
}

fn parse_head_moved(body: &JsonValue) -> Option<HistoryError> {
    let expected_head = match body.opt_str("expected_head")? {
        Some(hex) => Some(BranchId_commit(hex)?),
        None => None,
    };
    let actual_head = match body.opt_str("actual_head")? {
        Some(hex) => Some(BranchId_commit(hex)?),
        None => None,
    };
    let expected_base = parse_layer_id(body.get_str("expected_base")?)?;
    let actual_base = parse_layer_id(body.get_str("actual_base")?)?;
    Some(HistoryError::HeadMoved(Box::new(MovedState {
        expected_head,
        actual_head,
        expected_base,
        actual_base,
    })))
}

#[allow(non_snake_case)]
fn BranchId_commit(hex: &str) -> Option<layerfs_history::CommitId> {
    let bytes = super::codec::hex_decode(hex)?;
    layerfs_history::CommitId::from_slice(&bytes).ok()
}

fn parse_layer_id(hex: &str) -> Option<LayerId> {
    let bytes = super::codec::hex_decode(hex)?;
    LayerId::from_slice(&bytes).ok()
}

fn parse_intent_kind(s: &str) -> Option<GcIntentKind> {
    match s {
        "mount" => Some(GcIntentKind::Mount),
        "init" => Some(GcIntentKind::Init),
        "merge" => Some(GcIntentKind::Merge),
        "removal" => Some(GcIntentKind::Removal),
        "compaction" => Some(GcIntentKind::Compaction),
        _ => None,
    }
}

fn parse_scope_kind(s: &str) -> Option<GcScopeKind> {
    match s {
        "store" => Some(GcScopeKind::Store),
        "project" => Some(GcScopeKind::Project),
        "branch" => Some(GcScopeKind::Branch),
        _ => None,
    }
}

fn parse_mounts_active(body: &JsonValue) -> Option<HistoryError> {
    let holders_arr = body.get("holders")?.as_array()?;
    let mut holders = Vec::with_capacity(holders_arr.len());
    for item in holders_arr {
        holders.push(GcHolder {
            kind: parse_intent_kind(item.get_str("kind")?)?,
            entity: item.get_str("entity")?.to_owned(),
            workspace: item.opt_str("workspace")?.map(str::to_owned),
            sandbox: item.opt_str("sandbox")?.map(str::to_owned),
            machine: item.opt_str("machine")?.map(str::to_owned),
            op: item.get_str("op")?.to_owned(),
        });
    }
    Some(HistoryError::MountsActive(Box::new(MountHolders::new(
        holders,
    ))))
}

fn parse_op_conflict(body: &JsonValue, uncertain_default: bool) -> Option<OpConflict> {
    let c = body.get("conflict")?;
    Some(OpConflict::new(
        parse_intent_kind(c.get_str("kind")?)?,
        parse_scope_kind(c.get_str("scope_kind")?)?,
        c.get_str("entity")?.to_owned(),
        c.opt_str("phase")?.map(str::to_owned),
        c.get_str("op")?.to_owned(),
        c.get_bool("uncertain").unwrap_or(uncertain_default),
    ))
}

enum Connection {
    Plain(TcpStream),
    Tls(Box<native_tls::TlsStream<TcpStream>>),
}

impl Connection {
    fn open(socket: TcpStream, host: &str, tls: bool) -> Result<Self, String> {
        if !tls {
            return Ok(Self::Plain(socket));
        }
        let connector = native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}"))?;
        let stream = connector
            .connect(host, socket)
            .map_err(|e| format!("TLS handshake with {host}: {e}"))?;
        Ok(Self::Tls(Box::new(stream)))
    }

    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(s) => s.get_ref(),
        }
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

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Connection {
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

struct Kept {
    idle: Mutex<Vec<(Connection, Instant)>>,
    max_kept: usize,
}

impl Kept {
    fn new(max_kept: usize) -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
            max_kept,
        }
    }

    fn take(&self) -> Option<Connection> {
        let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        idle.retain(|(_, since)| since.elapsed() < KEPT_IDLE);
        while let Some((mut conn, since)) = idle.pop() {
            if since.elapsed() < KEPT_IDLE && conn.quiet() {
                return Some(conn);
            }
        }
        None
    }

    fn put(&self, conn: Connection) {
        if self.max_kept == 0 {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        idle.retain(|(_, since)| since.elapsed() < KEPT_IDLE);
        if idle.len() < self.max_kept {
            idle.push((conn, Instant::now()));
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ChangeEntry {
    pub(crate) seq: u64,
    pub(crate) kind: String,
    pub(crate) payload: JsonValue,
}

pub(crate) struct HttpReply {
    pub(crate) status: u16,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) body: Vec<u8>,
}

/// Keep-alive HTTP/1.1 + TLS client for one Cloudflare DO Store.
pub(crate) struct DoClient {
    endpoint: Endpoint,
    store_key: String,
    worker_token: String,
    connect_timeout: Duration,
    io_timeout: Duration,
    kept: Kept,
    pub(crate) round_trips: AtomicU64,
    pub(crate) connect_ns: AtomicU64,
}

impl fmt::Debug for DoClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoClient")
            .field("endpoint", &self.endpoint)
            .field("store_key", &self.store_key)
            .field("worker_token", &"[redacted]")
            .finish()
    }
}

impl DoClient {
    pub(crate) fn new(
        worker_url: &str,
        store_key: &str,
        worker_token: &str,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Self, DoError> {
        let endpoint = parse_endpoint(worker_url)?;
        if has_ctl_or_crlf(&endpoint.host_header) {
            return Err(DoError::Invalid("invalid worker endpoint host".to_owned()));
        }
        if store_key.is_empty() || store_key.len() > 256 || has_ctl_or_crlf(store_key) {
            return Err(DoError::Invalid("invalid store_key".to_owned()));
        }
        if worker_token.is_empty() || has_ctl_or_crlf(worker_token) {
            return Err(DoError::Invalid("invalid worker_token".to_owned()));
        }
        if connect_timeout.is_zero() || io_timeout.is_zero() {
            return Err(DoError::Invalid("timeouts must be non-zero".to_owned()));
        }
        Ok(Self {
            endpoint,
            store_key: store_key.to_owned(),
            worker_token: worker_token.to_owned(),
            connect_timeout,
            io_timeout,
            kept: Kept::new(DEFAULT_MAX_KEPT),
            round_trips: AtomicU64::new(0),
            connect_ns: AtomicU64::new(0),
        })
    }

    pub(crate) fn store_key(&self) -> &str {
        &self.store_key
    }

    pub(crate) fn round_trips(&self) -> u64 {
        self.round_trips.load(Ordering::Relaxed)
    }

    pub(crate) fn connect_ns(&self) -> u64 {
        self.connect_ns.load(Ordering::Relaxed)
    }

    fn connect(&self) -> Result<Connection, DoError> {
        let started = Instant::now();
        let addr = (self.endpoint.host.as_str(), self.endpoint.port)
            .to_socket_addrs()
            .map_err(|e| {
                DoError::Unavailable(format!(
                    "{}:{}: {e}",
                    self.endpoint.host, self.endpoint.port
                ))
            })?
            .next()
            .ok_or_else(|| DoError::Unavailable("worker endpoint has no address".to_owned()))?;
        let socket = TcpStream::connect_timeout(&addr, self.connect_timeout).map_err(|e| {
            DoError::Unavailable(format!(
                "{}:{}: {e}",
                self.endpoint.host, self.endpoint.port
            ))
        })?;
        socket
            .set_nodelay(true)
            .and_then(|()| socket.set_read_timeout(Some(self.io_timeout)))
            .and_then(|()| socket.set_write_timeout(Some(self.io_timeout)))
            .map_err(|e| DoError::Unavailable(format!("socket setup: {e}")))?;
        let conn = Connection::open(socket, &self.endpoint.host, self.endpoint.tls)
            .map_err(DoError::Unavailable)?;
        self.connect_ns
            .fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        Ok(conn)
    }

    fn target_path(&self, v1_path_and_query: &str) -> String {
        let encoded_key = percent_encode_segment(&self.store_key);
        format!(
            "{}/stores/{encoded_key}{v1_path_and_query}",
            self.endpoint.base_path
        )
    }

    fn send_raw(
        &self,
        method: &str,
        v1_path_and_query: &str,
        body: Option<&[u8]>,
    ) -> Result<HttpReply, DoError> {
        let mut conn = match self.kept.take() {
            Some(c) => c,
            None => self.connect()?,
        };
        self.round_trips.fetch_add(1, Ordering::Relaxed);
        let target = self.target_path(v1_path_and_query);
        let payload = body.unwrap_or(&[]);
        let mut head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Layerfs-Store: {}\r\nConnection: keep-alive\r\n",
            self.endpoint.host_header, self.worker_token, self.store_key
        );
        if body.is_some() {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));

        let uncertain = |why: String| DoError::Unknown(format!("{method} {v1_path_and_query}: {why}"));
        conn.write_all(head.as_bytes())
            .map_err(|e| uncertain(format!("send head: {e}")))?;
        if !payload.is_empty() {
            conn.write_all(payload)
                .map_err(|e| uncertain(format!("send body: {e}")))?;
        }
        conn.flush()
            .map_err(|e| uncertain(format!("flush: {e}")))?;

        let mut reader = BufReader::with_capacity(IO_BUF_SIZE, &mut conn);
        let (version, status, headers) = read_head(&mut reader).map_err(uncertain)?;
        let framing = response_framing(method, status, &headers).map_err(uncertain)?;
        let until_close = matches!(framing, Framing::Close);
        let mut resp_body = Vec::new();
        read_body_into(&mut reader, framing, &mut resp_body, SMALL_BODY_LIMIT).map_err(uncertain)?;
        let reusable = is_reusable(version, until_close, &reader, &headers);
        drop(reader);
        if reusable {
            self.kept.put(conn);
        }
        Ok(HttpReply {
            status,
            headers,
            body: resp_body,
        })
    }

    pub(crate) fn request_json(
        &self,
        method: &str,
        v1_path_and_query: &str,
        body: Option<&JsonValue>,
    ) -> Result<(u16, BTreeMap<String, String>, JsonValue), DoError> {
        let encoded = body.map(|b| b.to_json_string());
        let reply = self.send_raw(method, v1_path_and_query, encoded.as_deref().map(str::as_bytes))?;
        let text = std::str::from_utf8(&reply.body).map_err(|_| {
            DoError::Unknown(format!("{method} {v1_path_and_query}: non-UTF-8 reply"))
        })?;
        let json = if text.trim().is_empty() {
            JsonValue::Object(BTreeMap::new())
        } else {
            JsonValue::parse(text).map_err(|e| {
                DoError::Unknown(format!("{method} {v1_path_and_query}: invalid JSON: {e}"))
            })?
        };
        Ok((reply.status, reply.headers, json))
    }

    pub(crate) fn post_checked(
        &self,
        v1_path: &str,
        body: &JsonValue,
    ) -> Result<JsonValue, DoError> {
        let (status, _headers, json) = self.request_json("POST", v1_path, Some(body))?;
        if (200..300).contains(&status) {
            Ok(json)
        } else {
            Err(http_error_from_json(status, json))
        }
    }

    pub(crate) fn get_checked(&self, v1_path_and_query: &str) -> Result<JsonValue, DoError> {
        let (status, _headers, json) = self.request_json("GET", v1_path_and_query, None)?;
        if (200..300).contains(&status) {
            Ok(json)
        } else {
            Err(http_error_from_json(status, json))
        }
    }

    /// Streams uncompressed NDJSON lines from `GET /v1/snapshot` without
    /// buffering the entire snapshot body in memory.
    pub(crate) fn stream_snapshot(
        &self,
        seq: Option<u64>,
        mut on_line: impl FnMut(&str) -> Result<(), PersistenceError>,
    ) -> Result<(), DoError> {
        let path = match seq {
            Some(s) => format!("/v1/snapshot?seq={s}"),
            None => "/v1/snapshot".to_owned(),
        };
        let mut conn = match self.kept.take() {
            Some(c) => c,
            None => self.connect()?,
        };
        self.round_trips.fetch_add(1, Ordering::Relaxed);
        let target = self.target_path(&path);
        let head = format!(
            "GET {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Layerfs-Store: {}\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
            self.endpoint.host_header, self.worker_token, self.store_key
        );
        let uncertain = |why: String| DoError::Unknown(format!("GET {path}: {why}"));
        conn.write_all(head.as_bytes())
            .map_err(|e| uncertain(format!("send: {e}")))?;
        conn.flush()
            .map_err(|e| uncertain(format!("flush: {e}")))?;

        let mut reader = BufReader::with_capacity(IO_BUF_SIZE, &mut conn);
        let (version, status, headers) = read_head(&mut reader).map_err(uncertain)?;
        let framing = response_framing("GET", status, &headers).map_err(uncertain)?;
        let until_close = matches!(framing, Framing::Close);
        if status != 200 {
            let mut err_body = Vec::new();
            read_body_into(&mut reader, framing, &mut err_body, SMALL_BODY_LIMIT)
                .map_err(uncertain)?;
            let reusable = is_reusable(version, until_close, &reader, &headers);
            drop(reader);
            if reusable {
                self.kept.put(conn);
            }
            let json = std::str::from_utf8(&err_body)
                .ok()
                .and_then(|t| JsonValue::parse(t).ok())
                .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));
            return Err(http_error_from_json(status, json));
        }

        let mut line_reader = BufReader::with_capacity(
            IO_BUF_SIZE,
            FramedStream {
                reader: &mut reader,
                framing,
                chunk_left: 0,
                done: false,
            },
        );
        let mut line = String::new();
        loop {
            line.clear();
            let n = line_reader
                .read_line(&mut line)
                .map_err(|e| uncertain(format!("snapshot stream: {e}")))?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                on_line(trimmed).map_err(|e| DoError::Local(format!("{e:?}")))?;
            }
        }
        let inner = line_reader.into_inner();
        let fully_consumed = inner.done;
        let reusable = fully_consumed && is_reusable(version, until_close, &reader, &headers);
        drop(reader);
        if reusable {
            self.kept.put(conn);
        }
        Ok(())
    }
}

pub(crate) fn http_error_from_json(status: u16, body: JsonValue) -> DoError {
    let err = body.get("error");
    let code = err
        .and_then(|e| e.get_str("code"))
        .unwrap_or("http_error")
        .to_owned();
    let message = err
        .and_then(|e| e.get_str("message"))
        .unwrap_or("request refused")
        .to_owned();
    DoError::Http {
        status,
        code,
        message,
        body,
    }
}

pub(crate) fn parse_change_entries(val: &JsonValue) -> Result<Vec<ChangeEntry>, DoError> {
    let Some(arr) = val.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let seq = item
            .get_u64("seq")
            .ok_or_else(|| DoError::Unknown("change entry missing seq".to_owned()))?;
        let kind = item
            .get_str("kind")
            .ok_or_else(|| DoError::Unknown("change entry missing kind".to_owned()))?
            .to_owned();
        let payload = item
            .get("payload")
            .cloned()
            .ok_or_else(|| DoError::Unknown("change entry missing payload".to_owned()))?;
        out.push(ChangeEntry {
            seq,
            kind,
            payload,
        });
    }
    Ok(out)
}

fn parse_endpoint(raw: &str) -> Result<Endpoint, DoError> {
    let invalid = || DoError::Invalid(format!("invalid worker_url {raw:?}"));
    let (rest, tls) = if let Some(rest) = raw.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (rest, false)
    } else {
        return Err(invalid());
    };
    let default_port = if tls { 443 } else { 80 };
    let (authority, base_path) = match rest.split_once('/') {
        Some((auth, path)) => {
            let trimmed = path.trim_end_matches('/');
            let base = if trimmed.is_empty() {
                String::new()
            } else {
                format!("/{trimmed}")
            };
            (auth, base)
        }
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (addr, after) = bracketed.split_once(']').ok_or_else(invalid)?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid())?,
            None if after.is_empty() => default_port,
            None => return Err(invalid()),
        };
        (addr, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().map_err(|_| invalid())?),
            None => (authority, default_port),
        }
    };
    if host.is_empty() || port == 0 {
        return Err(invalid());
    }
    Ok(Endpoint {
        host: host.to_owned(),
        port,
        host_header: authority.to_owned(),
        base_path,
        tls,
    })
}

fn percent_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || b"._-~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push('%');
            let hi = (byte >> 4) & 0xf;
            let lo = byte & 0xf;
            out.push(char::from(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 }));
            out.push(char::from(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 }));
        }
    }
    out
}

enum Framing {
    Length(u64),
    Chunked,
    Close,
    None,
}

fn response_framing(
    method: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
) -> Result<Framing, String> {
    if method == "HEAD" || status == 204 || status == 304 {
        return Ok(Framing::None);
    }
    match (headers.get("content-length"), headers.get("transfer-encoding")) {
        (Some(len), None) => Ok(Framing::Length(
            len.parse::<u64>()
                .map_err(|_| format!("bad content-length {len:?}"))?,
        )),
        (None, Some(te)) if te.eq_ignore_ascii_case("chunked") => Ok(Framing::Chunked),
        (None, None) => Ok(Framing::Close),
        _ => Err("ambiguous HTTP reply framing".to_owned()),
    }
}

fn is_reusable(
    version: &str,
    until_close: bool,
    reader: &BufReader<&mut Connection>,
    headers: &BTreeMap<String, String>,
) -> bool {
    version == "HTTP/1.1"
        && !until_close
        && reader.buffer().is_empty()
        && !headers.get("connection").is_some_and(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("close"))
        })
}

fn read_head(
    reader: &mut impl BufRead,
) -> Result<(&'static str, u16, BTreeMap<String, String>), String> {
    let mut remaining = HEADER_LIMIT;
    let line = read_http_line(reader, &mut remaining)?;
    let mut words = line.splitn(3, ' ');
    let version = match words.next() {
        Some("HTTP/1.1") => "HTTP/1.1",
        Some("HTTP/1.0") => "HTTP/1.0",
        _ => return Err(format!("bad HTTP version in {line:?}")),
    };
    let status = words
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (200..=599).contains(s))
        .ok_or_else(|| format!("bad HTTP status in {line:?}"))?;
    let mut headers = BTreeMap::new();
    loop {
        let line = read_http_line(reader, &mut remaining)?;
        if line.is_empty() {
            return Ok((version, status, headers));
        }
        let (name, val) = line.split_once(':').ok_or("malformed reply header")?;
        headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
    }
}

fn read_http_line(reader: &mut impl BufRead, remaining: &mut usize) -> Result<String, String> {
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

fn read_body_into(
    reader: &mut impl BufRead,
    framing: Framing,
    out: &mut Vec<u8>,
    limit: u64,
) -> Result<(), String> {
    let mut stream = FramedStream {
        reader,
        framing,
        chunk_left: 0,
        done: false,
    };
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut buf).map_err(|e| format!("body: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        if (out.len() as u64) + (n as u64) > limit {
            return Err("reply body exceeded limit".to_owned());
        }
        out.extend_from_slice(&buf[..n]);
    }
}

struct FramedStream<'a, R: BufRead> {
    reader: &'a mut R,
    framing: Framing,
    chunk_left: u64,
    done: bool,
}

impl<R: BufRead> Read for FramedStream<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.done || out.is_empty() {
            return Ok(0);
        }
        match &mut self.framing {
            Framing::None => {
                self.done = true;
                Ok(0)
            }
            Framing::Close => {
                let n = self.reader.read(out)?;
                if n == 0 {
                    self.done = true;
                }
                Ok(n)
            }
            Framing::Length(left) => {
                if *left == 0 {
                    self.done = true;
                    return Ok(0);
                }
                let want = out.len().min(*left as usize);
                let n = self.reader.read(&mut out[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated content-length body",
                    ));
                }
                *left -= n as u64;
                if *left == 0 {
                    self.done = true;
                }
                Ok(n)
            }
            Framing::Chunked => {
                if self.chunk_left == 0 {
                    let mut rem = 128;
                    let line = read_http_line(self.reader, &mut rem)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let size_hex = line.split(';').next().unwrap_or("");
                    let size = u64::from_str_radix(size_hex.trim(), 16)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size"))?;
                    if size == 0 {
                        let mut rem = HEADER_LIMIT;
                        while !read_http_line(self.reader, &mut rem)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                            .is_empty()
                        {}
                        self.done = true;
                        return Ok(0);
                    }
                    self.chunk_left = size;
                }
                let want = out.len().min(self.chunk_left as usize);
                let n = self.reader.read(&mut out[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated chunk",
                    ));
                }
                self.chunk_left -= n as u64;
                if self.chunk_left == 0 {
                    let mut crlf = [0u8; 2];
                    self.reader.read_exact(&mut crlf)?;
                    if crlf != *b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing chunk CRLF",
                        ));
                    }
                }
                Ok(n)
            }
        }
    }
}

fn has_ctl_or_crlf(s: &str) -> bool {
    s.bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b.is_ascii_control())
}
