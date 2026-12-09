//! Background DO mount lease heartbeat & release (`layerfs-cf-lease`).
use super::client::DoClient;
use super::codec::{hex_encode, JsonValue};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LEASE_TTL_MS: i64 = 300_000;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(90);
static LEASE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct SharedState {
    stopped: bool,
    pinned_roots: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct LeaseHandle {
    client: Arc<DoClient>,
    lease_id: String,
    shared: Arc<(Mutex<SharedState>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl LeaseHandle {
    pub(crate) fn start(client: Arc<DoClient>, machine: String, holder: String) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let seq = LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
        let lease_id = format!(
            "lease-{}-{}-{seq}",
            std::process::id(),
            hex_encode(&now.to_le_bytes())
        );
        let shared = Arc::new((
            Mutex::new(SharedState {
                stopped: false,
                pinned_roots: Vec::new(),
            }),
            Condvar::new(),
        ));

        let body = build_heartbeat_body(&lease_id, &machine, &holder, &[]);
        let _ = client.post_checked("/v1/lease/heartbeat", &body);

        let bg_client = Arc::clone(&client);
        let bg_shared = Arc::clone(&shared);
        let bg_lease_id = lease_id.clone();
        let bg_machine = machine;
        let bg_holder = holder;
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
                let _ = bg_client.post_checked("/v1/lease/heartbeat", &body);
            })
            .ok();

        Self {
            client,
            lease_id,
            shared,
            thread,
        }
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

fn build_heartbeat_body(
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
