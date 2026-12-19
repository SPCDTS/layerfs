//! One-attempt HTTP/1.1 + `native-tls` keep-alive client for the Cloudflare
//! Store Worker / Durable Object API.
#[path = "client_wire.rs"]
mod client_wire;

use super::codec::JsonValue;
use super::read_metrics::ReadMetricsRecorder;
use crate::backend::error::BackendError;
use client_wire::{
    has_ctl_or_crlf, is_reusable, parse_endpoint, percent_encode_segment, read_body_into,
    read_head, response_framing, FramedStream, Framing, GzipReader,
};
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
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const SMALL_BODY_LIMIT: u64 = 16 * 1024 * 1024;
const IO_BUF_SIZE: usize = 64 * 1024;
const KEPT_IDLE: Duration = Duration::from_secs(55);
const DEFAULT_MAX_KEPT: usize = 16;
const GLOBAL_MAX_KEPT_PER_ENDPOINT: usize = 16;
const GLOBAL_MAX_ENDPOINTS: usize = 64;

type GlobalEndpointKey = (String, u16, bool);
type GlobalIdleMap = BTreeMap<GlobalEndpointKey, Vec<(Connection, Instant)>>;

static GLOBAL_DO_KEPT: OnceLock<Mutex<GlobalIdleMap>> = OnceLock::new();
static SHARED_TLS_CONNECTOR: OnceLock<Result<native_tls::TlsConnector, String>> = OnceLock::new();

fn shared_tls_connector() -> Result<native_tls::TlsConnector, DoError> {
    SHARED_TLS_CONNECTOR
        .get_or_init(|| native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}")))
        .clone()
        .map_err(DoError::Unavailable)
}

fn global_kept_pool() -> &'static Mutex<GlobalIdleMap> {
    GLOBAL_DO_KEPT.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn global_take(endpoint: &Endpoint, io_timeout: Duration) -> Option<Connection> {
    let key = (endpoint.host.clone(), endpoint.port, endpoint.tls);
    loop {
        let mut expired = Vec::new();
        let candidate = {
            let mut map = global_kept_pool().lock().unwrap_or_else(|p| p.into_inner());
            let bucket = map.get_mut(&key)?;
            while bucket
                .first()
                .is_some_and(|(_, s)| s.elapsed() >= KEPT_IDLE)
            {
                expired.push(bucket.remove(0));
            }
            let popped = bucket.pop();
            if bucket.is_empty() {
                map.remove(&key);
            }
            popped
        };
        drop(expired);
        let (mut conn, since) = candidate?;
        if since.elapsed() < KEPT_IDLE
            && conn.quiet()
            && conn.socket().set_read_timeout(Some(io_timeout)).is_ok()
            && conn.socket().set_write_timeout(Some(io_timeout)).is_ok()
        {
            return Some(conn);
        }
    }
}

fn global_donate(endpoint: &Endpoint, mut conns: Vec<(Connection, Instant)>) {
    conns.retain(|(_, since)| since.elapsed() < KEPT_IDLE);
    if conns.is_empty() {
        return;
    }
    let key = (endpoint.host.clone(), endpoint.port, endpoint.tls);
    let mut to_drop: Vec<(Connection, Instant)> = Vec::new();
    {
        let mut map = global_kept_pool().lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, bucket| {
            let mut i = 0;
            while i < bucket.len() {
                if bucket[i].1.elapsed() >= KEPT_IDLE {
                    to_drop.push(bucket.remove(i));
                } else {
                    i += 1;
                }
            }
            !bucket.is_empty()
        });
        if !map.contains_key(&key) && map.len() >= GLOBAL_MAX_ENDPOINTS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, bucket)| bucket.last().map(|(_, t)| *t))
                .map(|(k, _)| k.clone())
            {
                if let Some(evicted) = map.remove(&oldest_key) {
                    to_drop.extend(evicted);
                }
            }
        }
        let bucket = map.entry(key).or_default();
        bucket.extend(conns);
        bucket.sort_by_key(|(_, since)| *since);
        if bucket.len() > GLOBAL_MAX_KEPT_PER_ENDPOINT {
            let excess = bucket.len() - GLOBAL_MAX_KEPT_PER_ENDPOINT;
            to_drop.extend(bucket.drain(..excess));
        }
    }
    drop(to_drop);
}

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
    fn open(
        socket: TcpStream,
        host: &str,
        tls: Option<&native_tls::TlsConnector>,
    ) -> Result<Self, String> {
        let Some(connector) = tls else {
            return Ok(Self::Plain(socket));
        };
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
        loop {
            let mut expired = Vec::new();
            let candidate = {
                let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
                while idle.first().is_some_and(|(_, s)| s.elapsed() >= KEPT_IDLE) {
                    expired.push(idle.remove(0));
                }
                idle.pop()
            };
            drop(expired);
            let (mut conn, since) = candidate?;
            if since.elapsed() < KEPT_IDLE && conn.quiet() {
                return Some(conn);
            }
        }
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

    fn drain(&self) -> Vec<(Connection, Instant)> {
        let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut *idle)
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

pub(crate) enum SnapshotItem<'a> {
    Binary(&'a mut dyn Read),
    NdjsonLine(&'a str),
}

const COALESCE_BODY_LIMIT: usize = 16 * 1024;

/// Keep-alive HTTP/1.1 + TLS client for one Cloudflare DO Store.
pub(crate) struct DoClient {
    endpoint: Endpoint,
    store_key: String,
    store_path_prefix: String,
    common_headers: String,
    tls_connector: Option<native_tls::TlsConnector>,
    connect_timeout: Duration,
    io_timeout: Duration,
    kept: Kept,
    pub(crate) round_trips: AtomicU64,
    pub(crate) connect_ns: AtomicU64,
    metrics: OnceLock<Arc<ReadMetricsRecorder>>,
}

impl Drop for DoClient {
    fn drop(&mut self) {
        let drained = self.kept.drain();
        global_donate(&self.endpoint, drained);
    }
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
        let tls_connector = if endpoint.tls {
            Some(shared_tls_connector()?)
        } else {
            None
        };
        let encoded_key = percent_encode_segment(store_key);
        let store_path_prefix = format!("{}/stores/{encoded_key}", endpoint.base_path);
        let common_headers = format!(
            " HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {worker_token}\r\nX-Layerfs-Store: {store_key}\r\nConnection: keep-alive\r\n",
            endpoint.host_header
        );
        Ok(Self {
            endpoint,
            store_key: store_key.to_owned(),
            store_path_prefix,
            common_headers,
            tls_connector,
            connect_timeout,
            io_timeout,
            kept: Kept::new(DEFAULT_MAX_KEPT),
            round_trips: AtomicU64::new(0),
            connect_ns: AtomicU64::new(0),
            metrics: OnceLock::new(),
        })
    }

    pub(crate) fn attach_metrics(&self, metrics: Arc<ReadMetricsRecorder>) {
        let _ = self.metrics.set(metrics);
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
        let conn = Connection::open(socket, &self.endpoint.host, self.tls_connector.as_ref())
            .map_err(DoError::Unavailable)?;
        self.connect_ns
            .fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        Ok(conn)
    }

    fn take_or_connect(&self) -> Result<Connection, DoError> {
        if let Some(c) = self.kept.take() {
            return Ok(c);
        }
        if let Some(c) = global_take(&self.endpoint, self.io_timeout) {
            return Ok(c);
        }
        self.connect()
    }

    fn write_head_buf(
        &self,
        method: &str,
        v1_path_and_query: &str,
        extra_headers: &str,
        has_json_body: bool,
        payload_len: usize,
        extra_cap: usize,
    ) -> Vec<u8> {
        use std::io::Write as _;
        let cap = method.len()
            + 1
            + self.store_path_prefix.len()
            + v1_path_and_query.len()
            + self.common_headers.len()
            + extra_headers.len()
            + 64
            + extra_cap;
        let mut buf = Vec::with_capacity(cap);
        buf.extend_from_slice(method.as_bytes());
        buf.push(b' ');
        buf.extend_from_slice(self.store_path_prefix.as_bytes());
        buf.extend_from_slice(v1_path_and_query.as_bytes());
        buf.extend_from_slice(self.common_headers.as_bytes());
        if !extra_headers.is_empty() {
            buf.extend_from_slice(extra_headers.as_bytes());
        }
        if has_json_body {
            buf.extend_from_slice(b"Content-Type: application/json\r\n");
        }
        let _ = write!(buf, "Content-Length: {payload_len}\r\n\r\n");
        buf
    }

    fn send_raw(
        &self,
        method: &str,
        v1_path_and_query: &str,
        body: Option<&[u8]>,
    ) -> Result<HttpReply, DoError> {
        let metrics = self.metrics.get().filter(|m| m.is_enabled());
        let t0 = metrics.map(|_| Instant::now());
        let res = (|| -> Result<HttpReply, DoError> {
            let mut conn = self.take_or_connect()?;
            self.round_trips.fetch_add(1, Ordering::Relaxed);
            let payload = body.unwrap_or(&[]);
            let coalesce = !payload.is_empty() && payload.len() <= COALESCE_BODY_LIMIT;
            let mut req_buf = self.write_head_buf(
                method,
                v1_path_and_query,
                "",
                body.is_some(),
                payload.len(),
                if coalesce { payload.len() } else { 0 },
            );
            if coalesce {
                req_buf.extend_from_slice(payload);
            }

            let uncertain =
                |why: String| DoError::Unknown(format!("{method} {v1_path_and_query}: {why}"));
            conn.write_all(&req_buf)
                .map_err(|e| uncertain(format!("send head: {e}")))?;
            if !coalesce && !payload.is_empty() {
                conn.write_all(payload)
                    .map_err(|e| uncertain(format!("send body: {e}")))?;
            }
            conn.flush().map_err(|e| uncertain(format!("flush: {e}")))?;

            let mut reader = BufReader::with_capacity(IO_BUF_SIZE, &mut conn);
            let (version, status, headers) = read_head(&mut reader).map_err(uncertain)?;
            let framing = response_framing(method, status, &headers).map_err(uncertain)?;
            let until_close = matches!(framing, Framing::Close);
            let mut resp_body = Vec::new();
            read_body_into(&mut reader, framing, &mut resp_body, SMALL_BODY_LIMIT)
                .map_err(uncertain)?;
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
        })();
        if let (Some(m), Some(started)) = (metrics, t0) {
            m.do_requests.fetch_add(1, Ordering::Relaxed);
            m.do_bytes_tx
                .fetch_add(body.map_or(0, |b| b.len() as u64), Ordering::Relaxed);
            m.do_latency.record_duration(started.elapsed());
            match &res {
                Ok(reply) => {
                    m.do_bytes_rx
                        .fetch_add(reply.body.len() as u64, Ordering::Relaxed);
                    if reply.status >= 400 {
                        m.do_failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    m.do_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        res
    }

    pub(crate) fn request_json(
        &self,
        method: &str,
        v1_path_and_query: &str,
        body: Option<&JsonValue>,
    ) -> Result<(u16, BTreeMap<String, String>, JsonValue), DoError> {
        let encoded = body.map(|b| b.to_json_string());
        let reply = self.send_raw(
            method,
            v1_path_and_query,
            encoded.as_deref().map(str::as_bytes),
        )?;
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

    /// Streams NDJSON lines from `GET /v1/snapshot` (transparently decoding
    /// `Content-Encoding: gzip` when returned) without buffering the full snapshot.
    pub(crate) fn stream_snapshot(
        &self,
        seq: Option<u64>,
        mut on_line: impl FnMut(&str) -> Result<(), PersistenceError>,
    ) -> Result<(), DoError> {
        let path = match seq {
            Some(s) => format!("/v1/snapshot?seq={s}"),
            None => "/v1/snapshot".to_owned(),
        };
        self.stream_snapshot_path(&path, |item| match item {
            SnapshotItem::Binary(_) => Err(DoError::Local(
                "unexpected binary snapshot on ndjson request".to_owned(),
            )),
            SnapshotItem::NdjsonLine(line) => {
                on_line(line).map_err(|e| DoError::Local(format!("{e:?}")))
            }
        })
    }

    /// Requests compact binary snapshot (`?format=bin`) and dispatches either
    /// binary stream (`application/vnd.layerfs.snapshot`) or NDJSON lines
    /// (`application/x-ndjson`, transparently decoding `Content-Encoding: gzip`)
    /// in a single RTT.
    pub(crate) fn stream_snapshot_auto(
        &self,
        seq: Option<u64>,
        on_item: impl FnMut(SnapshotItem<'_>) -> Result<(), DoError>,
    ) -> Result<(), DoError> {
        let path = match seq {
            Some(s) => format!("/v1/snapshot?seq={s}&format=bin"),
            None => "/v1/snapshot?format=bin".to_owned(),
        };
        self.stream_snapshot_path(&path, on_item)
    }

    fn stream_snapshot_path(
        &self,
        path: &str,
        mut on_item: impl FnMut(SnapshotItem<'_>) -> Result<(), DoError>,
    ) -> Result<(), DoError> {
        let metrics = self.metrics.get().filter(|m| m.is_enabled());
        let t0 = metrics.map(|_| Instant::now());
        if let Some(m) = metrics {
            m.do_requests.fetch_add(1, Ordering::Relaxed);
        }
        let fail = |err: DoError| {
            if let (Some(m), Some(started)) = (metrics, t0) {
                m.do_failures.fetch_add(1, Ordering::Relaxed);
                m.do_latency.record_duration(started.elapsed());
            }
            err
        };
        let mut conn = self.take_or_connect().map_err(fail)?;
        self.round_trips.fetch_add(1, Ordering::Relaxed);
        let head = self.write_head_buf(
            "GET",
            path,
            "Accept-Encoding: gzip\r\nX-Layerfs-Accept-Encoding: gzip\r\n",
            false,
            0,
            0,
        );
        let uncertain = |why: String| DoError::Unknown(format!("GET {path}: {why}"));
        conn.write_all(&head)
            .map_err(|e| fail(uncertain(format!("send: {e}"))))?;
        conn.flush()
            .map_err(|e| fail(uncertain(format!("flush: {e}"))))?;

        let mut reader = BufReader::with_capacity(IO_BUF_SIZE, &mut conn);
        let (version, status, headers) = read_head(&mut reader).map_err(|e| fail(uncertain(e)))?;
        let framing = response_framing("GET", status, &headers).map_err(|e| fail(uncertain(e)))?;
        let until_close = matches!(framing, Framing::Close);
        if status != 200 {
            let mut err_body = Vec::new();
            read_body_into(&mut reader, framing, &mut err_body, SMALL_BODY_LIMIT)
                .map_err(|e| fail(uncertain(e)))?;
            let reusable = is_reusable(version, until_close, &reader, &headers);
            drop(reader);
            if reusable {
                self.kept.put(conn);
            }
            if let (Some(m), Some(started)) = (metrics, t0) {
                m.do_bytes_rx
                    .fetch_add(err_body.len() as u64, Ordering::Relaxed);
                m.do_failures.fetch_add(1, Ordering::Relaxed);
                m.do_latency.record_duration(started.elapsed());
            }
            let json = std::str::from_utf8(&err_body)
                .ok()
                .and_then(|t| JsonValue::parse(t).ok())
                .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));
            return Err(http_error_from_json(status, json));
        }

        let is_bin = headers.get("content-type").is_some_and(|ct| {
            ct.to_ascii_lowercase()
                .starts_with("application/vnd.layerfs.snapshot")
        });
        let is_gzip = !is_bin
            && headers.get("content-encoding").is_some_and(|v| {
                let enc = v.trim();
                enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip")
            });
        struct CountRead<'a, R> {
            inner: R,
            total: &'a mut u64,
        }
        impl<R: Read> Read for CountRead<'_, R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.inner.read(buf)?;
                *self.total = self.total.saturating_add(n as u64);
                Ok(n)
            }
        }
        let mut rx_bytes = 0u64;
        let counted = CountRead {
            inner: FramedStream {
                reader: &mut reader,
                framing,
                chunk_left: 0,
                done: false,
            },
            total: &mut rx_bytes,
        };
        let fully_consumed = if is_bin {
            let mut bin_reader = BufReader::with_capacity(IO_BUF_SIZE, counted);
            on_item(SnapshotItem::Binary(&mut bin_reader)).map_err(fail)?;
            bin_reader.into_inner().inner.done
        } else if is_gzip {
            let mut line_reader = BufReader::with_capacity(IO_BUF_SIZE, GzipReader::new(counted));
            read_snapshot_lines(&mut line_reader, path, &mut on_item).map_err(fail)?;
            line_reader.into_inner().into_inner().inner.done
        } else {
            let mut line_reader = BufReader::with_capacity(IO_BUF_SIZE, counted);
            read_snapshot_lines(&mut line_reader, path, &mut on_item).map_err(fail)?;
            line_reader.into_inner().inner.done
        };
        let reusable = fully_consumed && is_reusable(version, until_close, &reader, &headers);
        drop(reader);
        if reusable {
            self.kept.put(conn);
        }
        if let (Some(m), Some(started)) = (metrics, t0) {
            m.do_bytes_rx.fetch_add(rx_bytes, Ordering::Relaxed);
            m.do_latency.record_duration(started.elapsed());
        }
        Ok(())
    }
}

fn read_snapshot_lines(
    line_reader: &mut impl BufRead,
    path: &str,
    on_item: &mut impl FnMut(SnapshotItem<'_>) -> Result<(), DoError>,
) -> Result<(), DoError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = line_reader
            .read_line(&mut line)
            .map_err(|e| DoError::Unknown(format!("GET {path}: snapshot stream: {e}")))?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            on_item(SnapshotItem::NdjsonLine(trimmed))?;
        }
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
        out.push(ChangeEntry { seq, kind, payload });
    }
    Ok(out)
}
