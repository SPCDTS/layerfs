//! Cloudflare Store doctor probe: checks DO `/v1/health`, R2 pack bucket
//! reach/auth, and DO identity binding, recording observed `here` reach.
use super::{Findings, CONNECTION};
use crate::doctor::probe::Probe;
use crate::doctor::verdict::{Reason, Status, Verdict};
use layerfs_protocol::sdk::SdkValue;
use layerfs_store::admin::record::identity::Identity;
use layerfs_store::admin::record::store::StoreRecord;
use layerfs_store::admin::status::observed::{self, Reach};
use layerfs_store::backend::sqlite::diagnostic::{Observation, Options, Outcome};

const UNREACHED: &str = "no proven remedy: `layerfs store connect` with the right URL and credentials reconnects it once its cause is known";

/// Probes Cloudflare Store `record` within `probe.deadline`.
pub(super) fn probe(probe: &Probe<'_>, record: &StoreRecord, _identity: &Identity) -> Verdict {
    let options = Options {
        quick: true,
        deadline: Some(probe.deadline),
        cancelled: None,
    };
    let mut seen = Vec::new();
    let res = layerfs_store::backend::cloudflare::check::diagnose_store(
        probe.home,
        record,
        options,
        true,
        &mut |o| seen.push(o),
    );
    if probe.cancelled() {
        return Verdict::unchecked(Reason::Cancelled, Some(CONNECTION));
    }
    if probe.expired() || matches!(&res, Err(refusal) if refusal.code == "Timeout") {
        return Verdict::unchecked(Reason::Timeout, Some(CONNECTION));
    }
    if let Err(err) = &res {
        observed::record(
            probe.home,
            record.name(),
            None,
            &Reach::failed(&err.message),
        );
        if let Some(fail) = seen.iter().find(|o| o.outcome == Outcome::Fail) {
            let step = fail.id.strip_prefix("store.connection.").unwrap_or(fail.id);
            return Verdict::found(
                Status::Error,
                CONNECTION,
                format!("this computer cannot connect: {}", fail.message),
            )
            .evidence(SdkValue::map([("step", SdkValue::text(step))]))
            .no_fix(UNREACHED);
        }
        return Verdict::found(
            Status::Error,
            CONNECTION,
            format!("this computer cannot connect: {}", err.message),
        )
        .evidence(SdkValue::map([("step", SdkValue::text("login"))]))
        .no_fix(UNREACHED);
    }
    here(probe, record);
    let _ = seen;
    Findings::default().end()
}

fn here(probe: &Probe<'_>, record: &StoreRecord) {
    if probe.expired() {
        return;
    }
    let checked = layerfs_store::backend::cloudflare::reach::reach_here(
        probe.home,
        record,
        probe.deadline.saturating_duration_since(std::time::Instant::now()),
    );
    if checked.is_err() && probe.expired() {
        return;
    }
    observed::record(probe.home, record.name(), None, &Reach::of(&checked));
}

#[allow(dead_code)]
fn _step(o: &Observation) -> &str {
    o.id.strip_prefix("store.connection.").unwrap_or(o.id)
}
