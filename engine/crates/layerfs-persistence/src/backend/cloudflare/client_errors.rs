//! HTTP error JSON to [`HistoryError`] mapping for [`super::DoClient`].
use super::super::codec::{hex_decode, JsonValue};
use layerfs_history::error::{
    GcHolder, HistoryError, HolderKind, HolderState, Missing, MountHolders, MovedState, NameHolder,
    NameSource, NameTakenState, OpConflict,
};
use layerfs_history::records::{GcIntentKind, GcScopeKind};
use layerfs_history::{CommitId, LayerId};

pub(super) fn map_http_history_error(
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
        Some(hex) => Some(parse_commit_id(hex)?),
        None => None,
    };
    let actual_head = match body.opt_str("actual_head")? {
        Some(hex) => Some(parse_commit_id(hex)?),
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

fn parse_commit_id(hex: &str) -> Option<CommitId> {
    let bytes = hex_decode(hex)?;
    CommitId::from_slice(&bytes).ok()
}

fn parse_layer_id(hex: &str) -> Option<LayerId> {
    let bytes = hex_decode(hex)?;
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
