//! Cloudflare Store connectivity checks (DO `/v1/health` + `/v1/open` +
//! R2 `ListObjectsV2(max-keys=1)`), plus machine attachment/detachment.
use super::login;
use crate::admin::record::store::{StoreKind, StoreRecord};
use layerfs_home::disk;
use layerfs_home::names::StoreName;
use layerfs_home::reply::outcome::{public_code, refused, with_next, NEXT};
use layerfs_persistence::diagnostic::ConnectionStep;
use layerfs_persistence::s3::{Credentials, Limits, RemoteError, S3Client, S3Config};
use layerfs_persistence::{CloudflareHandles, CloudflareSelection};
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_storage::port::PersistenceError;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Instant;

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Prefix of a refusal when a DO holds a different Store's `binding_key`.
pub const ANOTHER_STORE: &str = "the Cloudflare Store holds another Store than";

/// Key naming the connection step where a check stopped.
pub const STEP: &str = "step";

/// Reads Cloudflare Store `name`'s record, refusing non-Cloudflare kinds cleanly.
pub fn cloudflare_record(home: &Path, name: &str) -> Result<StoreRecord> {
    let record = StoreRecord::of(home, name)?;
    match record.kind()? {
        StoreKind::Cloudflare => Ok(record),
        StoreKind::Sqlite => Err(refused(
            "InvalidInput",
            format!(
                "Store {name} is a sqlite Store, which has no connection; `layerfs store remove {name}` deletes it"
            ),
        )),
        StoreKind::Postgresql => Err(refused(
            "InvalidInput",
            format!("Store {name} is a PostgreSQL Store, not a Cloudflare Store"),
        )),
    }
}

/// Attaches the `step` field to `refusal`.
pub fn at_step(refusal: SdkRefusal, step: ConnectionStep) -> SdkRefusal {
    with_next(refusal, STEP, SdkValue::text(step.name()))
}

/// Extracts the `step` field attached to `refusal`, if any.
pub fn step_of(refusal: &SdkRefusal) -> Option<&str> {
    refusal
        .detail
        .get(NEXT)
        .and_then(|next| next.get_text(STEP))
}

/// Formats a check result as the `TESTED` dry-run row (`ok`, `latency_ms`,
/// `server_version`, or `step`/`code`/`message`).
pub fn tested(checked: &Result<SdkValue>) -> SdkValue {
    match checked {
        Ok(answer) => {
            let copied = |key: &str| answer.get(key).cloned().unwrap_or_default();
            SdkValue::map([
                ("ok", SdkValue::Bool(true)),
                ("latency_ms", copied("latency_ms")),
                ("server_version", copied("server_version")),
            ])
        }
        Err(refusal) => SdkValue::map([
            ("ok", SdkValue::Bool(false)),
            (
                "step",
                SdkValue::opt_text(step_of(refusal).map(str::to_owned)),
            ),
            ("code", SdkValue::text(public_code(&refusal.code))),
            ("message", SdkValue::text(&refusal.message)),
        ]),
    }
}

/// Probes the Cloudflare Store on initial `store.connect` (before `/v1/init`):
/// checks DO `/v1/health`, R2 `ListObjectsV2(max-keys=1)`, and DO `/v1/open { discover: true }`.
/// Returns `(reached_row, Some(binding))` if initialized, or `(reached_row, None)` if uninitialized.
pub fn first(selection: &CloudflareSelection) -> Result<(SdkValue, Option<Vec<u8>>)> {
    let deadline = Instant::now() + selection.io_timeout;
    let started = Instant::now();
    let version = probe_health(selection, deadline)?;
    probe_r2(selection, deadline)?;
    let binding = match CloudflareHandles::binding(selection) {
        Ok(b) => Some(b),
        Err(PersistenceError::Missing) => None,
        Err(err) => return Err(map_do_open_error(err)),
    };
    let elapsed_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    Ok((reached_row(&version, elapsed_ms), binding))
}

/// Verifies connectivity and `binding` ownership of an already connected Cloudflare Store.
pub fn check(record: &StoreRecord, selection: &CloudflareSelection) -> Result<SdkValue> {
    check_before(record, selection, Instant::now() + selection.io_timeout)
}

/// Verifies connectivity and `binding` ownership within `deadline`.
pub fn check_before(
    record: &StoreRecord,
    selection: &CloudflareSelection,
    deadline: Instant,
) -> Result<SdkValue> {
    let mut bounded = selection.clone();
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(at_step(
            refused("Timeout", "Cloudflare Store reach check timed out"),
            ConnectionStep::Transport,
        ));
    }
    bounded.connect_timeout = bounded.connect_timeout.min(rem);
    bounded.io_timeout = bounded.io_timeout.min(rem);
    let started = Instant::now();
    let version = probe_health(&bounded, deadline)?;
    probe_r2(&bounded, deadline)?;
    let binding = CloudflareHandles::binding(&bounded).map_err(|err| match err {
        PersistenceError::Missing => another(record, ConnectionStep::Schema),
        other => map_do_open_error(other),
    })?;
    if record.binding() != Some(binding.as_slice()) {
        return Err(another(record, ConnectionStep::Identity));
    }
    let elapsed_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    Ok(reached_row(&version, elapsed_ms))
}

fn reached_row(server_version: &str, latency_ms: i64) -> SdkValue {
    SdkValue::map([
        ("at", SdkValue::Int(disk::now_ms())),
        ("server_version", SdkValue::text(server_version)),
        ("latency_ms", SdkValue::Int(latency_ms)),
    ])
}

fn another(record: &StoreRecord, step: ConnectionStep) -> SdkRefusal {
    at_step(
        refused("Unavailable", format!("{ANOTHER_STORE} {}", record.name())),
        step,
    )
}

fn map_do_open_error(err: PersistenceError) -> SdkRefusal {
    match &err {
        PersistenceError::Refused { status }
            if status.contains("unauthorized") || status.contains("401") || status.contains("403") =>
        {
            at_step(
                refused("Denied", format!("Cloudflare Worker refused auth: {status}")),
                ConnectionStep::Authentication,
            )
        }
        PersistenceError::Refused { status } if status.contains("unavailable") => at_step(
            refused("Unavailable", format!("Cloudflare Worker unreachable: {status}")),
            ConnectionStep::Transport,
        ),
        PersistenceError::Uncertain => at_step(
            refused("Unavailable", "Cloudflare Worker returned an uncertain response"),
            ConnectionStep::Transport,
        ),
        other => at_step(
            refused(
                "Failed",
                format!(
                    "Cloudflare Store open failed: {}",
                    crate::words::persistence(other)
                ),
            ),
            ConnectionStep::Identity,
        ),
    }
}

fn s3_config(selection: &CloudflareSelection) -> S3Config {
    S3Config {
        endpoint: selection.r2.endpoint.clone(),
        bucket: selection.r2.bucket.clone(),
        prefix: selection.r2.prefix.trim_matches('/').to_owned(),
        region: selection.r2.region.clone(),
        credentials: Credentials {
            access_key: selection.r2.access_key.clone(),
            secret_key: selection.r2.secret_key.clone(),
        },
        connect_timeout: selection.connect_timeout,
        io_timeout: selection.io_timeout,
        part_size: 16 * 1024 * 1024,
        limits: Limits {
            max_file: 16 * 1024 * 1024 * 1024,
            max_request: 16 * 1024 * 1024,
            piece_size: 16 * 1024 * 1024,
        },
        allow_endpoint_path: selection.r2.allow_endpoint_path,
        max_kept: 64,
        allow_tls: selection.r2.allow_tls,
    }
}

fn probe_r2(selection: &CloudflareSelection, deadline: Instant) -> Result<()> {
    let client = S3Client::new(s3_config(selection))
        .map_err(|err| {
            at_step(
                refused("InvalidInput", format!("invalid R2 configuration: {err}")),
                ConnectionStep::Configuration,
            )
        })?
        .with_diagnostic_resolver(layerfs_os::network::resolve_all_within);
    client.diagnostic_list(deadline).map_err(|err| match err {
        RemoteError::Refused { status: 401 | 403, code } => at_step(
            refused("Denied", format!("R2 rejected credentials ({code})")),
            ConnectionStep::Authentication,
        ),
        RemoteError::Refused { status, code } => at_step(
            refused("Unavailable", format!("R2 refused check: HTTP {status} {code}")),
            ConnectionStep::Transport,
        ),
        RemoteError::Unavailable(msg) | RemoteError::Uncertain(msg) => at_step(
            refused("Unavailable", format!("R2 unreachable: {msg}")),
            ConnectionStep::Transport,
        ),
        other => at_step(
            refused("Failed", format!("R2 check failed: {other}")),
            ConnectionStep::Transport,
        ),
    })
}

fn probe_health(selection: &CloudflareSelection, deadline: Instant) -> Result<String> {
    let (tls, host, port, host_header, base_path) = parse_worker_url(&selection.worker_url)?;
    if selection.store_key.chars().any(|c| c.is_ascii_control())
        || selection.worker_token.chars().any(|c| c.is_ascii_control())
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
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(at_step(
            refused("Timeout", "Cloudflare Worker health check timed out"),
            ConnectionStep::Transport,
        ));
    }
    let timeout = selection.connect_timeout.min(rem);
    let addrs = layerfs_os::network::resolve_all_within(&host, port, deadline).map_err(|e| {
        at_step(
            refused("Unavailable", format!("{host}:{port}: {e}")),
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
            refused("Unavailable", format!("{host}:{port}: {msg}")),
            ConnectionStep::Transport,
        )
    })?;
    let io_timeout = selection.io_timeout.min(rem);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
    let target = format!("{base_path}/stores/{}/v1/health", encode_segment(&selection.store_key));
    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {}\r\nX-Layerfs-Store: {}\r\nConnection: close\r\n\r\n",
        selection.worker_token, selection.store_key
    );
    let reply = send_health(stream, &host, tls, req.as_bytes())?;
    parse_health_reply(&reply)
}

fn send_health(mut stream: TcpStream, host: &str, tls: bool, req: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    if !tls {
        stream.write_all(req).map_err(|e| {
            at_step(
                refused("Unavailable", format!("Worker health write failed: {e}")),
                ConnectionStep::Transport,
            )
        })?;
        let read = stream.read_to_end(&mut buf);
        if buf.is_empty() {
            if let Err(e) = read {
                return Err(at_step(
                    refused("Unavailable", format!("Worker health read failed: {e}")),
                    ConnectionStep::Transport,
                ));
            }
        }
        return Ok(buf);
    }
    let connector = native_tls::TlsConnector::new().map_err(|e| {
        at_step(
            refused("Failed", format!("TLS setup: {e}")),
            ConnectionStep::Tls,
        )
    })?;
    let mut tls_stream = connector.connect(host, stream).map_err(|e| {
        at_step(
            refused("Unavailable", format!("TLS handshake with {host}: {e}")),
            ConnectionStep::Tls,
        )
    })?;
    tls_stream.write_all(req).map_err(|e| {
        at_step(
            refused("Unavailable", format!("Worker health write failed: {e}")),
            ConnectionStep::Transport,
        )
    })?;
    let read = tls_stream.read_to_end(&mut buf);
    if buf.is_empty() {
        if let Err(e) = read {
            return Err(at_step(
                refused("Unavailable", format!("Worker health read failed: {e}")),
                ConnectionStep::Transport,
            ));
        }
    }
    Ok(buf)
}

fn parse_health_reply(raw: &[u8]) -> Result<String> {
    let text = String::from_utf8_lossy(raw);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Err(at_step(
            refused("Unavailable", "Cloudflare Worker closed connection before health response"),
            ConnectionStep::Transport,
        ));
    };
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    if status == 401 || status == 403 {
        return Err(at_step(
            refused("Denied", format!("Cloudflare Worker rejected bearer token (HTTP {status})")),
            ConnectionStep::Authentication,
        ));
    }
    if !(200..300).contains(&status) {
        return Err(at_step(
            refused("Unavailable", format!("Cloudflare Worker health returned HTTP {status}")),
            ConnectionStep::Transport,
        ));
    }
    let json_body = body.trim();
    if let Ok(val) = layerfs_home::json::parse(json_body) {
        if let Some(version) = val.get_text("server_version") {
            return Ok(version.to_owned());
        }
    }
    Ok("cloudflare/1".to_owned())
}

fn parse_worker_url(url: &str) -> Result<(bool, String, u16, String, String)> {
    let (tls, default_port, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, 443u16, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, 80u16, rest)
    } else {
        return Err(at_step(
            refused("InvalidInput", "Cloudflare Worker URL must use http:// or https://"),
            ConnectionStep::Configuration,
        ));
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    let base_path = if path == "/" { String::new() } else { path };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(|| {
            at_step(
                refused("InvalidInput", "malformed IPv6 host in Cloudflare Worker URL"),
                ConnectionStep::Configuration,
            )
        })?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| {
                at_step(
                    refused("InvalidInput", "invalid port in Cloudflare Worker URL"),
                    ConnectionStep::Configuration,
                )
            })?,
            None => default_port,
        };
        (h.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            at_step(
                refused("InvalidInput", "invalid port in Cloudflare Worker URL"),
                ConnectionStep::Configuration,
            )
        })?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    Ok((tls, host, port, authority.to_owned(), base_path))
}

fn encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn current(
    home_dir: &Path,
    name: &str,
    binding: Option<&[u8]>,
    doing: &str,
) -> Result<StoreRecord> {
    let record = StoreRecord::read(home_dir, name)?.filter(|r| r.binding() == binding);
    record.ok_or_else(|| {
        refused(
            "Conflict",
            format!("Store {name} changed while {doing}; run the call again"),
        )
    })
}

/// Attaches `machine` to Cloudflare Store `name` under home and Store locks.
pub fn attach(
    home_dir: &Path,
    name: &StoreName,
    machine: &str,
    binding: Option<&[u8]>,
) -> Result<bool> {
    let _lock = layerfs_home::lock::home::take(home_dir)?;
    let _store = crate::admin::record::store::lock(home_dir, name)?;
    let doing = format!("machine {machine} was checked");
    let record = current(home_dir, name, binding, &doing)?;
    if record.is_attached(machine) {
        return Ok(false);
    }
    record.with_attached(machine, true).write(home_dir)?;
    Ok(true)
}

/// Detaches `machine` from Cloudflare Store `name` under home and Store locks.
pub fn detach(
    home_dir: &Path,
    name: &StoreName,
    machine: &str,
    idle: &dyn Fn(&Path) -> Result<()>,
) -> Result<()> {
    let _lock = layerfs_home::lock::home::take(home_dir)?;
    let _store = crate::admin::record::store::lock(home_dir, name)?;
    let record = StoreRecord::of(home_dir, name)?;
    if !record.is_attached(machine) {
        return Err(refused(
            "NotFound",
            format!("machine {machine} is not attached to Store {name}"),
        ));
    }
    idle(home_dir)?;
    record.with_attached(machine, false).write(home_dir)?;
    crate::admin::status::observed::forget_locked(home_dir, name, machine)?;
    Ok(())
}

/// Forgets `machine` across all Cloudflare Stores when a machine is removed.
pub fn forget_machine(home_dir: &Path, machine: &str) -> Result<()> {
    let _lock = layerfs_home::lock::home::take(home_dir)?;
    for record in crate::admin::record::store::stores(home_dir)? {
        if record.kind().ok() != Some(StoreKind::Cloudflare) {
            continue;
        }
        let _store = crate::admin::record::store::lock(home_dir, record.name())?;
        if record.is_attached(machine) {
            let record = record.clone().with_attached(machine, false);
            record.write(home_dir)?;
        }
        crate::admin::status::observed::forget_locked(home_dir, record.name(), machine)?;
    }
    Ok(())
}

/// Helper for doctor/status when a Store record has missing credentials.
pub fn credentials_saved(record: &StoreRecord) -> bool {
    record
        .home()
        .and_then(|home| login::read(home, record.name()).ok().flatten())
        .is_some()
}

/// Diagnoses a registered Cloudflare Store (worker health + R2 + identity binding)
/// for `store.doctor` and `store.verify`.
pub fn diagnose_store(
    home: &Path,
    record: &StoreRecord,
    options: layerfs_persistence::diagnostic::Options<'_>,
    connection_only: bool,
    observer: &mut dyn FnMut(layerfs_persistence::diagnostic::Observation),
) -> Result<()> {
    use layerfs_persistence::diagnostic::{Observation, Outcome};
    let selection = super::open::selection(home, record)?;
    let deadline = options
        .deadline
        .unwrap_or_else(|| Instant::now() + selection.io_timeout);
    match probe_health(&selection, deadline) {
        Ok(version) => observer(Observation::new(
            "store.connection.worker",
            Outcome::Pass,
            format!("Cloudflare Worker answered ({version})"),
        )),
        Err(refusal) => {
            observer(Observation::new(
                "store.connection.worker",
                Outcome::Fail,
                refusal.message.clone(),
            ));
            return Err(refusal);
        }
    }
    match probe_r2(&selection, deadline) {
        Ok(()) => observer(Observation::new(
            "store.connection.r2",
            Outcome::Pass,
            "R2 pack bucket reachable and authenticated",
        )),
        Err(refusal) => {
            observer(Observation::new(
                "store.connection.r2",
                Outcome::Fail,
                refusal.message.clone(),
            ));
            return Err(refusal);
        }
    }
    let mut bounded = selection.clone();
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        let refusal = at_step(
            refused("Timeout", "Cloudflare Store reach check timed out"),
            ConnectionStep::Transport,
        );
        observer(Observation::new(
            "store.connection.identity",
            Outcome::Fail,
            refusal.message.clone(),
        ));
        return Err(refusal);
    }
    bounded.connect_timeout = bounded.connect_timeout.min(rem);
    bounded.io_timeout = bounded.io_timeout.min(rem);
    match CloudflareHandles::binding(&bounded) {
        Ok(binding) if record.binding() == Some(binding.as_slice()) => observer(Observation::new(
            "store.connection.identity",
            Outcome::Pass,
            "Cloudflare Store Durable Object binding verified",
        )),
        Ok(_) => {
            let err = another(record, ConnectionStep::Identity);
            observer(Observation::new(
                "store.connection.identity",
                Outcome::Fail,
                err.message.clone(),
            ));
            return Err(err);
        }
        Err(err) => {
            let refusal = map_do_open_error(err);
            observer(Observation::new(
                "store.connection.identity",
                Outcome::Fail,
                refusal.message.clone(),
            ));
            return Err(refusal);
        }
    }
    if !connection_only {
        let identity = crate::admin::record::identity::identity_in(record)?;
        let _ = verify(home, record, &identity, None, options, observer)?;
    }
    Ok(())
}

/// Verifies a Cloudflare Store (or a single project within it) in read-only mode.
pub fn verify(
    home: &Path,
    record: &StoreRecord,
    identity: &crate::admin::record::identity::Identity,
    project: Option<&str>,
    options: layerfs_persistence::diagnostic::Options<'_>,
    observer: &mut dyn FnMut(layerfs_persistence::diagnostic::Observation),
) -> Result<bool> {
    use layerfs_history::{HistoryCatalog, Page};
    use layerfs_persistence::diagnostic::{Observation, Outcome};
    let mut selection = super::open::selection(home, record)?;
    selection.prefetch_max_packs = 0;
    if let Some(deadline) = options.deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(refused("Timeout", "Cloudflare Store verify timed out"));
        }
        selection.connect_timeout = selection.connect_timeout.min(rem);
        selection.io_timeout = selection.io_timeout.min(rem);
    }
    let handles = CloudflareHandles::open_read_only(&selection, &identity.binding, identity.cursor_key)
        .map_err(map_do_open_error)?;
    let mut count = 0usize;
    let mut found = project.is_none();
    let mut cursor = None;
    loop {
        let page = handles
            .history
            .layer_stacks(&Page { cursor, limit: 128 })
            .map_err(|err| refused("Failed", format!("failed listing Cloudflare stacks: {err}")))?;
        count += page.records.len();
        if let Some(name) = project {
            if page.records.iter().any(|s| s.name.as_str() == name) {
                found = true;
            }
        }
        if page.continuation.is_none() {
            break;
        }
        cursor = page.continuation;
    }
    if found {
        observer(Observation::new(
            "store.catalog.sync",
            Outcome::Pass,
            format!("Cloudflare local catalog synchronized ({count} project(s))"),
        ));
    }
    handles.close();
    Ok(found)
}
