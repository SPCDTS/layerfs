//! 1-RTT fused Workspace Commit (`POST /v1/commit/fused`) over Cloudflare DO + R2.
use super::client::http_error_from_json;
use super::codec::{b64_encode, hex_decode, hex_encode, JsonValue};
use super::fused_inline::{
    apply_reserved_reply, build_inline_packs_json, encode_inline_commit_frame,
    inline_packs_eligible, maybe_fused_reserve_refill_json,
};
use super::history::CloudflareSession;
use super::objects::upload_packs_parallel;
use super::objects_publish::{build_publish_json, fits_single_do_wave};
use crate::history::counters::facts;
use crate::history::graph::commit;
use crate::history::Fused;
use crate::storage::blocks::hints::Block;
use layerfs_content::ObjectId;
use layerfs_history::error::{HistoryError, HistoryResult, Missing};
use layerfs_history::identity::{CommitId, LayerId, LayerStackId};
use layerfs_history::records::{CommitMeta, CommitOutcome, CommitRequest};
use layerfs_storage::port::Publication;
use std::sync::Arc;

pub(crate) fn commit_fused(
    session: &Arc<CloudflareSession>,
    tail: Option<&Publication>,
    stack: LayerStackId,
    request: &CommitRequest,
    blocks: &[Block],
    time_ms: Option<i64>,
) -> Result<CommitOutcome, Fused> {
    session.check_writable().map_err(Fused::History)?;
    session.clear_fresh_sync();
    if request.meta.attempt.is_none() {
        return Err(Fused::Race);
    }
    let use_inline = inline_packs_eligible(&session.storage, tail);
    if let Some(batch) = tail {
        crate::publication::validate(
            batch,
            layerfs_storage::policy::TRANSACTION_CANONICAL_BYTES_LIMIT,
        )
        .map_err(|_| Fused::Overflow)?;
        let encoded_blocks = crate::storage::blocks::values::encode(&batch.inode_values)
            .map_err(|e| Fused::History(persistence_to_history(e.into())))?;
        if !fits_single_do_wave(batch, encoded_blocks.len()) {
            return Err(Fused::Overflow);
        }
        if !use_inline {
            upload_packs_parallel(&session.storage, &batch.packs)
                .map_err(|e| Fused::History(persistence_to_history(e)))?;
        }
    }

    let meta_json = build_commit_meta_json(&request.meta, time_ms)?;
    let hints_json: Vec<JsonValue> = blocks
        .iter()
        .map(|b| {
            JsonValue::object([
                ("grp", JsonValue::Int(b.group)),
                ("body_b64", JsonValue::Str(b64_encode(&b.body))),
            ])
        })
        .collect();
    let tail_json = match tail {
        Some(batch) => build_publish_json(batch, session.incarnation, None)
            .map_err(|e| Fused::History(persistence_to_history(e)))?,
        None => JsonValue::Null,
    };

    let mut pairs = vec![
        ("catalog_incarnation", JsonValue::Int(session.incarnation)),
        (
            "branch",
            JsonValue::Str(hex_encode(request.branch.as_slice())),
        ),
        (
            "expected_head",
            match request.expected_head {
                Some(h) => JsonValue::Str(hex_encode(h.as_slice())),
                None => JsonValue::Null,
            },
        ),
        (
            "expected_base",
            JsonValue::Str(hex_encode(request.expected_base.as_slice())),
        ),
        (
            "expected_root",
            JsonValue::Str(hex_encode(request.expected_root.as_bytes())),
        ),
        (
            "candidate_root",
            JsonValue::Str(hex_encode(request.candidate_root.as_bytes())),
        ),
        (
            "profile",
            JsonValue::Str(hex_encode(request.profile.as_bytes())),
        ),
        (
            "scope",
            JsonValue::Str(hex_encode(request.scope.as_bytes())),
        ),
        (
            "second_parent",
            match request.second_parent {
                Some(p) => JsonValue::Str(hex_encode(p.as_slice())),
                None => JsonValue::Null,
            },
        ),
        (
            "required_head",
            match request.required_head {
                Some(r) => JsonValue::Str(hex_encode(r.as_slice())),
                None => JsonValue::Null,
            },
        ),
        ("force", JsonValue::Bool(request.force)),
        ("meta", meta_json),
        ("tail", tail_json),
        ("binding_hint_blocks", JsonValue::Array(hints_json)),
    ];
    let held_token = session.current_lane_token();
    if let Some(ref token) = held_token {
        pairs.push(("lane_token", JsonValue::Str(token.clone())));
        pairs.push(("release_lane", JsonValue::Bool(true)));
    }
    if tail.is_some() {
        if let Some(reserve_json) = maybe_fused_reserve_refill_json(&session.storage) {
            pairs.push(("reserve", reserve_json));
        }
    }
    let (status, _headers, json) = if use_inline {
        let batch = tail.expect("inline eligible requires tail");
        pairs.push(("inline_packs", build_inline_packs_json(&batch.packs)));
        let body = JsonValue::object(pairs);
        let frame = encode_inline_commit_frame(&body.to_json_string(), &batch.packs)
            .map_err(|e| Fused::History(persistence_to_history(e)))?;
        session
            .storage
            .client
            .request_binary_json(
                "POST",
                "/v1/commit/fused-inline",
                "application/octet-stream",
                &frame,
            )
            .map_err(|e| Fused::History(e.into_history()))?
    } else {
        let body = JsonValue::object(pairs);
        session
            .storage
            .client
            .request_json("POST", "/v1/commit/fused", Some(&body))
            .map_err(|e| Fused::History(e.into_history()))?
    };

    if status == 200 {
        session.apply_reply_changes(&json).map_err(Fused::History)?;
        apply_reserved_reply(&session.storage, &json);
        if let Some(batch) = tail {
            if use_inline {
                for pack in &batch.packs {
                    session
                        .storage
                        .cache
                        .put_pack(pack.info().key.as_bytes(), pack.body());
                }
            }
            session
                .storage
                .reclaim_released_ordinals(batch.release_ordinals);
        }
        if json.get_bool("lane_released") == Some(true) {
            if let Some(ref token) = held_token {
                session.mark_lane_released(token);
            }
        }
        return match json.get_str("outcome") {
            Some("up_to_date") => {
                let head = match json.opt_str("head") {
                    Some(Some(h)) => Some(parse_commit_id(h)?),
                    _ => None,
                };
                let root = parse_object_id(
                    json.get_str("root")
                        .ok_or(Fused::History(HistoryError::UnknownOutcome))?,
                )?;
                Ok(CommitOutcome::UpToDate { head, root })
            }
            Some("committed") => {
                let cid = parse_commit_id(
                    json.get_str("commit_id")
                        .ok_or(Fused::History(HistoryError::UnknownOutcome))?,
                )?;
                let displaced = match json.opt_str("displaced_id") {
                    Some(Some(h)) => Some(parse_commit_id(h)?),
                    _ => None,
                };
                let record = session
                    .read_tx(|tx| commit::commit(tx, cid))
                    .map_err(Fused::History)?
                    .ok_or(Fused::History(HistoryError::Integrity(
                        "missing committed row",
                    )))?;
                let _ = stack;
                Ok(CommitOutcome::Committed {
                    record: Box::new(record),
                    displaced,
                })
            }
            _ => Err(Fused::History(HistoryError::UnknownOutcome)),
        };
    }

    if status == 404 {
        return match (json.get_str("outcome"), json.get_str("reason")) {
            (Some("conflict"), Some("missing_branch")) => {
                Err(Fused::History(HistoryError::Missing(Missing::Branch)))
            }
            _ => Err(Fused::History(
                http_error_from_json(status, json).into_history(),
            )),
        };
    }

    if status == 409 {
        return match json.get_str("outcome") {
            Some("race") | Some("head_moved") => Err(Fused::Race),
            Some("stale_store") => Err(Fused::History(HistoryError::StaleStore)),
            Some("conflict") => match json.get_str("reason") {
                Some("commit_context") => {
                    Err(Fused::History(HistoryError::Integrity("Commit context")))
                }
                Some("expected_root_mismatch") => Err(Fused::History(HistoryError::Integrity(
                    "expected root mismatch",
                ))),
                _ => Err(Fused::History(HistoryError::Conflict(
                    "cloudflare fused commit",
                ))),
            },
            _ => Err(Fused::History(
                http_error_from_json(status, json).into_history(),
            )),
        };
    }
    Err(Fused::History(
        http_error_from_json(status, json).into_history(),
    ))
}

pub(crate) fn build_commit_meta_json(
    meta: &CommitMeta,
    time_ms: Option<i64>,
) -> Result<JsonValue, Fused> {
    let lww = facts::encode(&meta.lww, &meta.units).map_err(Fused::History)?;
    let mut pairs = vec![
        ("via", JsonValue::Int(i64::from(meta.via.code()))),
        (
            "message",
            match &meta.message {
                Some(m) => JsonValue::Str(m.clone()),
                None => JsonValue::Null,
            },
        ),
        (
            "caller",
            match &meta.caller {
                Some(c) => JsonValue::Str(c.clone()),
                None => JsonValue::Null,
            },
        ),
        (
            "merged_from",
            match meta.merged_from {
                Some(n) => JsonValue::Str(hex_encode(n.as_slice())),
                None => JsonValue::Null,
            },
        ),
        (
            "displaced",
            match meta.displaced {
                Some(d) => JsonValue::Str(hex_encode(d.as_slice())),
                None => JsonValue::Null,
            },
        ),
        (
            "attempt",
            match meta.attempt {
                Some(a) => JsonValue::Str(hex_encode(a.as_slice())),
                None => JsonValue::Null,
            },
        ),
        ("lww_b64", JsonValue::Str(b64_encode(&lww))),
        ("logical", JsonValue::Int(meta.statistics.logical as i64)),
        (
            "new_canonical",
            JsonValue::Int(meta.statistics.new_canonical as i64),
        ),
        (
            "new_stored",
            JsonValue::Int(meta.statistics.new_stored as i64),
        ),
        (
            "new_metadata",
            JsonValue::Int(meta.statistics.new_metadata as i64),
        ),
    ];
    if let Some(ms) = Some(time_ms.unwrap_or(meta.time_ms)) {
        pairs.push(("time_ms", JsonValue::Int(ms)));
    }
    Ok(JsonValue::object(pairs))
}

pub(crate) fn parse_commit_id(hex: &str) -> Result<CommitId, Fused> {
    let bytes = hex_decode(hex).ok_or(Fused::History(HistoryError::UnknownOutcome))?;
    CommitId::from_slice(&bytes).map_err(|_| Fused::History(HistoryError::UnknownOutcome))
}

pub(crate) fn parse_layer_id(hex: &str) -> HistoryResult<LayerId> {
    let bytes = hex_decode(hex).ok_or(HistoryError::UnknownOutcome)?;
    LayerId::from_slice(&bytes)
}

pub(crate) fn parse_object_id(hex: &str) -> Result<ObjectId, Fused> {
    let bytes = hex_decode(hex).ok_or(Fused::History(HistoryError::UnknownOutcome))?;
    ObjectId::from_bytes(&bytes).map_err(|_| Fused::History(HistoryError::UnknownOutcome))
}

pub(crate) fn persistence_to_history(err: layerfs_storage::port::PersistenceError) -> HistoryError {
    match err {
        layerfs_storage::port::PersistenceError::Busy => HistoryError::Busy,
        layerfs_storage::port::PersistenceError::BackendUnavailable => {
            HistoryError::OwnershipUnavailable
        }
        layerfs_storage::port::PersistenceError::Refused { .. } => {
            HistoryError::Conflict("cloudflare storage")
        }
        layerfs_storage::port::PersistenceError::Uncertain => HistoryError::UnknownOutcome,
        _ => HistoryError::Integrity("cloudflare storage"),
    }
}
