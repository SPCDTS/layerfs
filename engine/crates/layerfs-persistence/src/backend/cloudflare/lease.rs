//! Background DO mount lease heartbeat & release (`layerfs-cf-lease`).
use super::client::{DoClient, DoError};
use super::codec::{hex_encode, JsonValue};
use layerfs_storage::port::PersistenceError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LEASE_TTL_MS: i64 = 300_000;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(90);
const FRESH_LEASE_TTL: Duration = Duration::from_secs(5);
static LEASE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Snapshot of a Cloudflare Store's Durable Object mount lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudflareLeaseStatus {
    /// Unique lease identifier registered with the Durable Object.
    pub lease_id: String,
    /// Whether the last heartbeat confirmed the lease active.
    pub active: bool,
    /// Epoch millisecond expiry reported by the Durable Object, or `0` if unknown.
    pub expires_ms: i64,
    /// Error from the last failed heartbeat attempt, if any.
    pub last_error: Option<String>,
}

#[derive(Debug)]
struct SharedState {
    stopped: bool,
    pinned_roots: Vec<String>,
    active: bool,
    expires_ms: i64,
    last_ok_at: Option<Instant>,
    fresh_open_lease: bool,
    last_error: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct LeaseProbe {
    client: Arc<DoClient>,
    lease_id: String,
    machine: String,
    holder: String,
    shared: Arc<(Mutex<SharedState>, Condvar)>,
}

impl LeaseProbe {
    pub(crate) fn status(&self) -> CloudflareLeaseStatus {
        let guard = self
            .shared
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        CloudflareLeaseStatus {
            lease_id: self.lease_id.clone(),
            active: guard.active,
            expires_ms: guard.expires_ms,
            last_error: guard.last_error.clone(),
        }
    }

    pub(crate) fn check_now(&self) -> Result<CloudflareLeaseStatus, PersistenceError> {
        let (roots, fresh) = {
            let mut guard = self
                .shared
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.stopped {
                return Err(PersistenceError::Refused {
                    status: "lease already released".to_owned(),
                });
            }
            let fresh = guard.fresh_open_lease
                && guard.active
                && guard
                    .last_ok_at
                    .is_some_and(|at| at.elapsed() < FRESH_LEASE_TTL);
            guard.fresh_open_lease = false;
            (guard.pinned_roots.clone(), fresh)
        };
        if fresh {
            return Ok(self.status());
        }
        let body = build_heartbeat_body(&self.lease_id, &self.machine, &self.holder, &roots);
        let reply = self.client.post_checked("/v1/lease/heartbeat", &body);
        let failed = reply.as_ref().err().map(describe_do_error);
        record_heartbeat(&self.shared.0, reply);
        if let Some(err) = failed {
            return Err(err);
        }
        Ok(self.status())
    }
}

#[derive(Debug)]
pub(crate) struct LeaseHandle {
    client: Arc<DoClient>,
    lease_id: String,
    machine: String,
    holder: String,
    shared: Arc<(Mutex<SharedState>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl LeaseHandle {
    pub(crate) fn next_lease_id() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let seq = LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(
            "lease-{}-{}-{seq}",
            std::process::id(),
            hex_encode(&now.to_le_bytes())
        )
    }

    pub(crate) fn start_with_initial(
        client: Arc<DoClient>,
        lease_id: String,
        machine: String,
        holder: String,
        initial: Option<Result<JsonValue, DoError>>,
    ) -> Self {
        let from_open = matches!(&initial, Some(Ok(_)));
        let shared = Arc::new((
            Mutex::new(SharedState {
                stopped: false,
                pinned_roots: Vec::new(),
                active: false,
                expires_ms: 0,
                last_ok_at: None,
                fresh_open_lease: false,
                last_error: None,
            }),
            Condvar::new(),
        ));

        let initial_reply = match initial {
            Some(reply) => reply,
            None => {
                let body = build_heartbeat_body(&lease_id, &machine, &holder, &[]);
                client.post_checked("/v1/lease/heartbeat", &body)
            }
        };
        record_heartbeat(&shared.0, initial_reply);
        if from_open {
            let mut guard = shared
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.active {
                guard.fresh_open_lease = true;
            }
        }

        let bg_client = Arc::clone(&client);
        let bg_shared = Arc::clone(&shared);
        let bg_lease_id = lease_id.clone();
        let bg_machine = machine.clone();
        let bg_holder = holder.clone();
        let thread = std::thread::Builder::new()
            .name("layerfs-cf-lease".to_owned())
            .spawn(move || loop {
                let (lock, cvar) = &*bg_shared;
                let roots = {
                    let mut guard = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    if guard.stopped {
                        return;
                    }
                    let (g, _) = match cvar.wait_timeout(guard, HEARTBEAT_INTERVAL) {
                        Ok(res) => res,
                        Err(_) => return,
                    };
                    guard = g;
                    if guard.stopped {
                        return;
                    }
                    guard.pinned_roots.clone()
                };
                let body = build_heartbeat_body(&bg_lease_id, &bg_machine, &bg_holder, &roots);
                let reply = bg_client.post_checked("/v1/lease/heartbeat", &body);
                record_heartbeat(&bg_shared.0, reply);
            })
            .ok();

        Self {
            client,
            lease_id,
            machine,
            holder,
            shared,
            thread,
        }
    }

    pub(crate) fn probe(&self) -> LeaseProbe {
        LeaseProbe {
            client: Arc::clone(&self.client),
            lease_id: self.lease_id.clone(),
            machine: self.machine.clone(),
            holder: self.holder.clone(),
            shared: Arc::clone(&self.shared),
        }
    }

    pub(crate) fn status(&self) -> CloudflareLeaseStatus {
        self.probe().status()
    }

    pub(crate) fn set_pinned_roots(&self, roots: Vec<String>) {
        if let Ok(mut guard) = self.shared.0.lock() {
            guard.pinned_roots = roots;
        }
    }

    pub(crate) fn stop_and_release(&mut self) {
        if let Ok(mut guard) = self.shared.0.lock() {
            if guard.stopped {
                return;
            }
            guard.stopped = true;
            guard.active = false;
            self.shared.1.notify_all();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let body = JsonValue::object([
            ("lease_id", JsonValue::Str(self.lease_id.clone())),
            ("release", JsonValue::Bool(true)),
        ]);
        let _ = self.client.post_checked("/v1/lease/heartbeat", &body);
    }
}

impl Drop for LeaseHandle {
    fn drop(&mut self) {
        self.stop_and_release();
    }
}

fn record_heartbeat(shared: &Mutex<SharedState>, reply: Result<JsonValue, DoError>) {
    let mut guard = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.stopped {
        return;
    }
    match reply {
        Ok(val) => {
            guard.active = val.get_bool("active").unwrap_or(true);
            guard.expires_ms = val.get_i64("expires_ms").unwrap_or(0);
            guard.last_ok_at = guard.active.then(Instant::now);
            guard.last_error = None;
        }
        Err(err) => {
            guard.active = false;
            guard.last_ok_at = None;
            guard.fresh_open_lease = false;
            guard.last_error = Some(do_error_text(&err));
        }
    }
}

fn do_error_text(err: &DoError) -> String {
    match err {
        DoError::Invalid(msg) => format!("invalid cloudflare request: {msg}"),
        DoError::Unavailable(msg) => format!("cloudflare unavailable: {msg}"),
        DoError::Unknown(msg) => format!("uncertain cloudflare lease response: {msg}"),
        DoError::Local(msg) => msg.clone(),
        DoError::Http {
            status,
            code,
            message,
            ..
        } => format!("HTTP {status} ({code}): {message}"),
    }
}

fn describe_do_error(err: &DoError) -> PersistenceError {
    match err {
        DoError::Http {
            status,
            code,
            message,
            ..
        } => {
            if *status == 401 || *status == 403 {
                PersistenceError::Refused {
                    status: format!("unauthorized ({status}): {code}: {message}"),
                }
            } else if *status == 429 || *status == 503 {
                PersistenceError::BackendUnavailable
            } else if *status >= 500 {
                PersistenceError::Uncertain
            } else {
                PersistenceError::Refused {
                    status: format!("{code}: {message}"),
                }
            }
        }
        DoError::Unavailable(msg) => PersistenceError::Refused {
            status: format!("unavailable: {msg}"),
        },
        DoError::Invalid(msg) | DoError::Local(msg) => PersistenceError::Refused {
            status: msg.clone(),
        },
        DoError::Unknown(_) => PersistenceError::Uncertain,
    }
}

pub(crate) fn build_heartbeat_body(
    lease_id: &str,
    machine: &str,
    holder: &str,
    pinned_roots: &[String],
) -> JsonValue {
    let roots = pinned_roots
        .iter()
        .cloned()
        .map(JsonValue::Str)
        .collect::<Vec<_>>();
    JsonValue::object([
        ("lease_id", JsonValue::Str(lease_id.to_owned())),
        ("machine", JsonValue::Str(machine.to_owned())),
        ("holder", JsonValue::Str(holder.to_owned())),
        ("ttl_ms", JsonValue::Int(LEASE_TTL_MS)),
        ("pinned_roots", JsonValue::Array(roots)),
    ])
}
