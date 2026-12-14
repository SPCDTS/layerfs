//! Cloudflare GC admission operations over DO `/v1/history/op` with
//! `PlaceView` uncertainty checks over local `catalog.sqlite`.
use super::codec::{b64_decode, b64_encode, hex_encode, JsonValue};
use super::history::{decode_path_removal_outcome, CloudflareSession};
use crate::gc::admission::intents::{classify, query, OwnerView, PlaceView};
use crate::gc::admission::place::has_place_view;
use layerfs_history::error::{HistoryError, HistoryResult};
use layerfs_history::identity::{BranchId, LayerStackId, NodeId};
use layerfs_history::records::{
    GcDeletion, GcIntent, GcReconcile, GcScopeKind, PathRemovalOutcome, PathRemovalRecord,
    PathRemovalRequest,
};
use layerfs_history::{Liveness, MountMarkers};
use layerfs_storage::port::PackPersistence;
use std::sync::Arc;

pub(crate) fn gc_register(
    session: &Arc<CloudflareSession>,
    intent: &GcIntent,
) -> HistoryResult<()> {
    let res = session.post_history_op("gc_register", vec![("intent", encode_intent(intent))]);
    recheck_conflict(session, intent, res).map(|_| ())
}

pub(crate) fn gc_register_mount(
    session: &Arc<CloudflareSession>,
    intent: &GcIntent,
    node: Option<(LayerStackId, NodeId)>,
) -> HistoryResult<MountMarkers> {
    let mut fields = vec![("intent", encode_intent(intent))];
    let mut pinned_root_hex = None;
    if let Some((stack, n)) = node {
        fields.push(("stack", JsonValue::Str(hex_encode(stack.as_slice()))));
        let n_hex = hex_encode(n.as_slice());
        pinned_root_hex = Some(n_hex.clone());
        fields.push(("node", JsonValue::Str(n_hex)));
    }
    let res = session.post_history_op("gc_register_mount", fields);
    let result = recheck_conflict(session, intent, res)?;
    if let Some(hex) = pinned_root_hex {
        session.storage.set_pinned_roots(vec![hex]);
        if let Some((_, n)) = node {
            if let Ok(Some(root_oid)) = session.read_tx(|tx| match n {
                NodeId::Commit(c) => {
                    crate::history::graph::commit::commit(tx, c).map(|r| r.map(|rec| rec.root))
                }
                NodeId::Layer(l) => {
                    crate::history::graph::layerstack::layer(tx, l).map(|r| r.map(|rec| rec.root))
                }
            }) {
                let mut locs = Vec::new();
                if session.storage.locate(&[root_oid], &mut locs).is_ok() {
                    let digests: Vec<[u8; 32]> =
                        locs.iter().map(|l| *l.pack.key.as_bytes()).collect();
                    session.storage.cache.pin_packs(&digests);
                }
            }
        }
    }
    let Some(markers) = result.get("markers") else {
        return Ok(MountMarkers::NotRead);
    };
    match markers.get_str("kind") {
        Some("read") => {
            let serial = markers
                .get_u64("serial")
                .ok_or(HistoryError::UnknownOutcome)?;
            let arr = markers
                .get("markers")
                .and_then(JsonValue::as_array)
                .ok_or(HistoryError::UnknownOutcome)?;
            let mut decoded = Vec::with_capacity(arr.len());
            for m in arr {
                let path_b64 = m.get_str("path_b64").ok_or(HistoryError::UnknownOutcome)?;
                let path = b64_decode(path_b64).ok_or(HistoryError::UnknownOutcome)?;
                let frontier_serial = m
                    .get_u64("frontier_serial")
                    .ok_or(HistoryError::UnknownOutcome)?;
                let removed_ms = m
                    .get_i64("removed_ms")
                    .ok_or(HistoryError::UnknownOutcome)?;
                decoded.push(PathRemovalRecord {
                    path,
                    frontier_serial,
                    removed_ms,
                });
            }
            Ok(MountMarkers::Read(Some((serial, decoded))))
        }
        _ => Ok(MountMarkers::NotRead),
    }
}

pub(crate) fn gc_release(session: &Arc<CloudflareSession>, op_id: &[u8; 16]) -> HistoryResult<()> {
    session.storage.set_pinned_roots(Vec::new());
    session.storage.cache.unpin_all();
    session.post_history_op(
        "gc_release",
        vec![("op_id", JsonValue::Str(hex_encode(op_id)))],
    )?;
    Ok(())
}

pub(crate) fn gc_release_done(
    session: &Arc<CloudflareSession>,
    op_id: &[u8; 16],
    evidence: &str,
) -> HistoryResult<bool> {
    let result = session.post_history_op(
        "gc_release_done",
        vec![
            ("op_id", JsonValue::Str(hex_encode(op_id))),
            ("evidence", JsonValue::Str(evidence.to_owned())),
        ],
    )?;
    Ok(result.get_bool("retained").unwrap_or(false))
}

pub(crate) fn gc_mark_uncertain(
    session: &Arc<CloudflareSession>,
    op_id: &[u8; 16],
) -> HistoryResult<bool> {
    let result = session.post_history_op(
        "gc_mark_uncertain",
        vec![("op_id", JsonValue::Str(hex_encode(op_id)))],
    )?;
    Ok(result.get_bool("marked").unwrap_or(false))
}

pub(crate) fn gc_remove_branch(
    session: &Arc<CloudflareSession>,
    branch: BranchId,
    removed_ms: i64,
    intent: &GcIntent,
) -> HistoryResult<()> {
    let res = session.post_history_op(
        "gc_remove_branch",
        vec![
            ("branch", JsonValue::Str(hex_encode(branch.as_slice()))),
            ("removed_ms", JsonValue::Int(removed_ms)),
            ("intent", encode_intent(intent)),
        ],
    );
    recheck_conflict(session, intent, res).map(|_| ())
}

pub(crate) fn gc_delete_stack(
    session: &Arc<CloudflareSession>,
    stack: LayerStackId,
    deleted_ms: i64,
    intent: &GcIntent,
) -> HistoryResult<GcDeletion> {
    let res = session.post_history_op(
        "gc_delete_stack",
        vec![
            ("stack", JsonValue::Str(hex_encode(stack.as_slice()))),
            ("deleted_ms", JsonValue::Int(deleted_ms)),
            ("intent", encode_intent(intent)),
        ],
    );
    let result = recheck_conflict(session, intent, res)?;
    match result.get_str("kind") {
        Some("absent") => Ok(GcDeletion::Absent),
        Some("retired") => Ok(GcDeletion::Retired {
            deleted_ms: result
                .get_i64("deleted_ms")
                .ok_or(HistoryError::UnknownOutcome)?,
        }),
        Some("marked") => Ok(GcDeletion::Marked {
            deleted_ms: result
                .get_i64("deleted_ms")
                .ok_or(HistoryError::UnknownOutcome)?,
        }),
        _ => Err(HistoryError::UnknownOutcome),
    }
}

pub(crate) fn gc_remove_path(
    session: &Arc<CloudflareSession>,
    request: &PathRemovalRequest,
    checked: &[NodeId],
    intent: &GcIntent,
) -> HistoryResult<PathRemovalOutcome> {
    let checked_json: Vec<JsonValue> = checked
        .iter()
        .map(|n| JsonValue::Str(hex_encode(n.as_slice())))
        .collect();
    let req_json = JsonValue::object([
        (
            "stack",
            JsonValue::Str(hex_encode(request.stack.as_slice())),
        ),
        ("path_b64", JsonValue::Str(b64_encode(&request.path))),
        ("removed_ms", JsonValue::Int(request.removed_ms)),
    ]);
    let res = session.post_history_op(
        "gc_remove_path",
        vec![
            ("request", req_json),
            ("checked", JsonValue::Array(checked_json)),
            ("intent", encode_intent(intent)),
        ],
    );
    let result = recheck_conflict(session, intent, res)?;
    decode_path_removal_outcome(&result, request.stack)
}

pub(crate) fn gc_reconcile_machine(
    session: &Arc<CloudflareSession>,
    machine: &str,
    incarnation: &str,
) -> HistoryResult<GcReconcile> {
    if machine.is_empty() || incarnation.is_empty() {
        return Err(HistoryError::InvalidInput("GC machine authority"));
    }
    let result = session.post_history_op(
        "gc_reconcile_machine",
        vec![
            ("machine", JsonValue::Str(machine.to_owned())),
            ("incarnation", JsonValue::Str(incarnation.to_owned())),
        ],
    )?;
    let settled_arr = result
        .get("settled")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    let mut settled = Vec::with_capacity(settled_arr.len());
    for item in settled_arr {
        if let Some(hex) = item.as_str() {
            if let Some(bytes) = super::codec::hex_decode(hex) {
                if let Ok(op) = <[u8; 16]>::try_from(bytes) {
                    settled.push(op);
                }
            }
        }
    }
    let held = result.get_u64("held").unwrap_or(0);
    let uncertain = result.get_u64("uncertain").unwrap_or(0);
    Ok(GcReconcile {
        machine: machine.to_owned(),
        incarnation: incarnation.to_owned(),
        settled,
        held,
        uncertain,
    })
}

fn recheck_conflict(
    session: &Arc<CloudflareSession>,
    intent: &GcIntent,
    res: HistoryResult<JsonValue>,
) -> HistoryResult<JsonValue> {
    match res {
        Ok(v) => Ok(v),
        Err(
            err @ (HistoryError::Busy | HistoryError::BusyOp(_) | HistoryError::MountsActive(_)),
        ) if has_place_view() => {
            if session.sync().is_ok() {
                let scope_bytes = intent.scope_id.as_slice();
                if let Ok(rows) = session.read_tx(|tx| {
                    query(
                        tx,
                        "gc_intent_list",
                        vec![
                            crate::backend::seam::Param::Text(
                                intent.scope_kind.as_str().to_owned(),
                            ),
                            crate::backend::seam::Param::Bytes(scope_bytes.to_vec()),
                        ],
                    )
                }) {
                    let owners = OwnerView::now();
                    let mut place = PlaceView::for_intent(intent);
                    let mut annotated = Vec::new();
                    for mut row in rows {
                        if row.op_id == intent.op_id {
                            continue;
                        }
                        if place.liveness(&row, true, &owners)? == Liveness::Uncertain {
                            row.uncertain = true;
                        }
                        annotated.push(row);
                    }
                    if annotated.iter().any(|r| r.uncertain) {
                        return Err(classify(&annotated));
                    }
                }
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

fn encode_intent(intent: &GcIntent) -> JsonValue {
    let opt_str = |v: &Option<String>| match v {
        Some(s) => JsonValue::Str(s.clone()),
        None => JsonValue::Null,
    };
    JsonValue::object([
        ("op_id", JsonValue::Str(hex_encode(&intent.op_id))),
        ("kind", JsonValue::Str(intent.kind.as_str().to_owned())),
        (
            "scope_kind",
            JsonValue::Str(intent.scope_kind.as_str().to_owned()),
        ),
        ("scope_id", JsonValue::Str(hex_encode(&intent.scope_id))),
        (
            "project_id",
            match &intent.project_id {
                Some(p) => JsonValue::Str(hex_encode(p)),
                None => JsonValue::Null,
            },
        ),
        (
            "workspace",
            match &intent.workspace {
                Some(w) => JsonValue::Str(hex_encode(w)),
                None => JsonValue::Null,
            },
        ),
        ("sandbox", opt_str(&intent.sandbox)),
        ("machine", opt_str(&intent.machine)),
        ("project", opt_str(&intent.project)),
        ("branch", opt_str(&intent.branch)),
        ("owner_runtime", opt_str(&intent.owner_runtime)),
        ("owner_boot", opt_str(&intent.owner_boot)),
        ("phase", opt_str(&intent.phase)),
        ("machine_incarnation", opt_str(&intent.machine_incarnation)),
        ("sandbox_generation", opt_str(&intent.sandbox_generation)),
        ("uncertain", JsonValue::Bool(intent.uncertain)),
    ])
}

#[allow(dead_code)]
fn _unused_scope(_k: GcScopeKind) {}
