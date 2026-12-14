//! `backend.daemon.store.lease`: reports or verifies the daemon's Store lease.
use crate::workspace::Service;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_storage::port::PersistenceError;
use layerfs_store_service::lookup::Answer;

/// Returns `{ engine, lease_id, active, expires_ms, error }` for Cloudflare Stores,
/// or `{ engine: "local_or_pg", active: true }` for non-Cloudflare Stores.
pub(crate) fn status(service: &Service, args: &SdkValue) -> Answer {
    let refresh = args.get_bool("refresh");
    match service.store.cloudflare_lease(refresh) {
        Ok(Some(lease)) => Ok(SdkValue::map([
            ("engine", SdkValue::text("cloudflare")),
            ("lease_id", SdkValue::text(lease.lease_id)),
            ("active", SdkValue::Bool(lease.active)),
            ("expires_ms", SdkValue::Int(lease.expires_ms)),
            ("error", SdkValue::opt_text(lease.last_error)),
        ])),
        Ok(None) => Ok(SdkValue::map([
            ("engine", SdkValue::text("local_or_pg")),
            ("active", SdkValue::Bool(true)),
        ])),
        Err(err) => Err(map_error(err)),
    }
}

fn map_error(err: PersistenceError) -> SdkRefusal {
    let (code, message) = match &err {
        PersistenceError::Refused { status }
            if status.contains("unauthorized")
                || status.contains("401")
                || status.contains("403") =>
        {
            ("Denied", format!("Cloudflare lease rejected: {status}"))
        }
        PersistenceError::Refused { status } if status.contains("unavailable") => (
            "Unavailable",
            format!("Cloudflare lease unreachable: {status}"),
        ),
        PersistenceError::BackendUnavailable | PersistenceError::Uncertain => (
            "Unavailable",
            format!("Cloudflare lease check unavailable: {err}"),
        ),
        other => ("Failed", format!("Cloudflare lease check failed: {other}")),
    };
    SdkRefusal {
        code: code.to_owned(),
        message,
        detail: SdkValue::Null,
    }
}
