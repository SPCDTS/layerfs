//! Applies DO snapshots and `change_log` deltas into local `catalog.sqlite`
//! inside `BEGIN IMMEDIATE` transactions.
use super::client::ChangeEntry;
use super::codec::{b64_decode, hex_decode, JsonValue};
use super::local_catalog::OpenMetadata;
use super::schema::SCHEMA_VERSION;
use crate::backend::error::BackendError;
use crate::backend::sqlite::session::rows;
use rusqlite::{params, Transaction};
use std::time::Instant;

pub(super) fn err_integrity() -> BackendError {
    BackendError::Integrity
}

pub(super) fn exec_cached(
    tx: &Transaction<'_>,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<usize, BackendError> {
    tx.prepare_cached(sql)
        .map_err(sql_err)?
        .execute(params)
        .map_err(sql_err)
}

pub(super) fn sql_err(e: rusqlite::Error) -> BackendError {
    rows::error(e)
}

pub(super) fn req_str<'a>(obj: &'a JsonValue, key: &str) -> Result<&'a str, BackendError> {
    obj.get_str(key).ok_or_else(err_integrity)
}

pub(super) fn req_i64(obj: &JsonValue, key: &str) -> Result<i64, BackendError> {
    obj.get_i64(key).ok_or_else(err_integrity)
}

pub(super) fn req_hex(obj: &JsonValue, key: &str, len: usize) -> Result<Vec<u8>, BackendError> {
    let s = req_str(obj, key)?;
    let b = hex_decode(s).ok_or_else(err_integrity)?;
    (b.len() == len).then_some(b).ok_or_else(err_integrity)
}

fn opt_hex(obj: &JsonValue, key: &str, len: usize) -> Result<Option<Vec<u8>>, BackendError> {
    match obj.opt_str(key).ok_or_else(err_integrity)? {
        None => Ok(None),
        Some(s) => {
            let b = hex_decode(s).ok_or_else(err_integrity)?;
            (b.len() == len)
                .then_some(Some(b))
                .ok_or_else(err_integrity)
        }
    }
}

pub(super) fn req_b64(obj: &JsonValue, key: &str) -> Result<Vec<u8>, BackendError> {
    let s = req_str(obj, key)?;
    b64_decode(s).ok_or_else(err_integrity)
}

fn opt_b64(obj: &JsonValue, key: &str) -> Result<Option<Vec<u8>>, BackendError> {
    match obj.opt_str(key).ok_or_else(err_integrity)? {
        None => Ok(None),
        Some(s) => b64_decode(s).map(Some).ok_or_else(err_integrity),
    }
}

fn opt_str_owned(obj: &JsonValue, key: &str) -> Result<Option<String>, BackendError> {
    Ok(obj
        .opt_str(key)
        .ok_or_else(err_integrity)?
        .map(str::to_owned))
}

fn opt_i64(obj: &JsonValue, key: &str) -> Result<Option<i64>, BackendError> {
    obj.opt_i64(key).ok_or_else(err_integrity)
}

/// Applies one snapshot NDJSON `"row"` record. Returns `Some(row)` when
/// `table == "store_totals"` so the caller applies it after `commit`/`layer`
/// triggers finish at the footer.
pub(crate) fn apply_snapshot_row(
    tx: &Transaction<'_>,
    table: &str,
    row: &JsonValue,
) -> Result<Option<JsonValue>, BackendError> {
    match table {
        "store_policy" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO store_policy (
                    id, schema_version, format_profile, small_file_threshold_bytes,
                    whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth,
                    next_pack_id, next_ordinal, trace_salt
                ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    req_i64(row, "schema_version")?,
                    req_i64(row, "format_profile")?,
                    req_i64(row, "small_file_threshold_bytes")?,
                    req_i64(row, "whole_file_delta_max_depth")?,
                    req_i64(row, "chunk_delta_max_depth")?,
                    req_i64(row, "metadata_delta_max_depth")?,
                    req_i64(row, "next_pack_id")?,
                    req_i64(row, "next_ordinal")?,
                    req_hex(row, "trace_salt", 32)?,
                ],
            )?;
        }
        "store_totals" => return Ok(Some(row.clone())),
        "history_meta" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO history_meta (
                    id, catalog_id, catalog_incarnation, binding_key, identity_format,
                    schema_version, next_history_serial, schema_source, schema_definition
                ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    req_hex(row, "catalog_id", 32)?,
                    req_i64(row, "catalog_incarnation")?,
                    hex_decode(req_str(row, "binding_key")?).ok_or_else(err_integrity)?,
                    req_i64(row, "identity_format")?,
                    req_i64(row, "schema_version")?,
                    req_i64(row, "next_history_serial")?,
                    req_str(row, "schema_source")?,
                    req_str(row, "schema_definition")?,
                ],
            )?;
        }
        "pack" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO pack (pack_id, domain, digest, length, directory) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    req_i64(row, "pack_id")?,
                    req_i64(row, "domain")?,
                    req_hex(row, "digest", 32)?,
                    req_i64(row, "length")?,
                    req_b64(row, "directory_b64")?,
                ],
            )?;
        }
        "object_location" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO object_location (object_id, role, canonical_length, pack_id, group_number, record_number, ancestors)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    req_hex(row, "object_id", 32)?,
                    req_i64(row, "role")?,
                    req_i64(row, "canonical_length")?,
                    req_i64(row, "pack_id")?,
                    req_i64(row, "group_number")?,
                    req_i64(row, "record_number")?,
                    opt_b64(row, "ancestors_b64")?,
                ],
            )?;
        }
        "inode_value_block" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO inode_value_block (first_ordinal, last_ordinal, body) VALUES (?1, ?2, ?3)",
                params![
                    req_i64(row, "first_ordinal")?,
                    req_i64(row, "last_ordinal")?,
                    req_b64(row, "body_b64")?,
                ],
            )?;
        }
        "content_signature" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO content_signature (slot, stamp, object_id, signature) VALUES (?1, ?2, ?3, ?4)",
                params![
                    req_i64(row, "slot")?,
                    req_i64(row, "stamp")?,
                    req_hex(row, "object_id", 32)?,
                    req_hex(row, "signature", 32)?,
                ],
            )?;
        }
        "layer_stack" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer_stack (layer_stack_id, name, scope_id, profile_id, head_layer_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    req_hex(row, "layer_stack_id", 17)?,
                    req_str(row, "name")?,
                    req_hex(row, "scope_id", 32)?,
                    req_hex(row, "profile_id", 32)?,
                    req_hex(row, "head_layer_id", 33)?,
                ],
            )?;
        }
        "layer" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer (layer_id, layer_stack_id, parent_layer_id, root_id, source_branch_id, logical, overwrote, source_commit_id, history_serial)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    req_hex(row, "layer_id", 33)?,
                    req_hex(row, "layer_stack_id", 17)?,
                    opt_hex(row, "parent_layer_id", 33)?,
                    req_hex(row, "root_id", 32)?,
                    opt_hex(row, "source_branch_id", 17)?,
                    req_i64(row, "logical")?,
                    req_b64(row, "overwrote_b64")?,
                    opt_hex(row, "source_commit_id", 33)?,
                    req_i64(row, "history_serial")?,
                ],
            )?;
        }
        "commit" => insert_commit_row(tx, row)?,
        "branch" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO branch (branch_id, layer_stack_id, name, base_layer_id, forked_from_id, head_commit_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    req_hex(row, "branch_id", 17)?,
                    req_hex(row, "layer_stack_id", 17)?,
                    req_str(row, "name")?,
                    req_hex(row, "base_layer_id", 33)?,
                    opt_hex(row, "forked_from_id", 33)?,
                    opt_hex(row, "head_commit_id", 33)?,
                ],
            )?;
        }
        "scope_allocator" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO scope_allocator (scope_id, highwater, authority_id) VALUES (?1, ?2, ?3)",
                params![
                    req_hex(row, "scope_id", 32)?,
                    req_i64(row, "highwater")?,
                    req_hex(row, "authority_id", 32)?,
                ],
            )?;
        }
        "binding_hint_block" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO binding_hint_block (grp, seq, body) VALUES (?1, ?2, ?3)",
                params![
                    req_i64(row, "grp")?,
                    req_i64(row, "seq")?,
                    req_b64(row, "body_b64")?,
                ],
            )?;
        }
        "layer_lineage" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer_lineage (layer_id, layer_stack_id, height, overwrote_count) VALUES (?1, ?2, ?3, ?4)",
                params![
                    req_hex(row, "layer_id", 33)?,
                    req_hex(row, "layer_stack_id", 17)?,
                    req_i64(row, "height")?,
                    req_i64(row, "overwrote_count")?,
                ],
            )?;
        }
        "commit_lineage" => insert_commit_lineage(tx, row)?,
        "absorbed" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO absorbed (run, depth, height) VALUES (?1, ?2, ?3)",
                params![
                    req_hex(row, "run", 33)?,
                    req_i64(row, "depth")?,
                    req_i64(row, "height")?,
                ],
            )?;
        }
        "reach" => {
            let key = hex_decode(req_str(row, "key")?).ok_or_else(err_integrity)?;
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO reach (key, x, height) VALUES (?1, ?2, ?3)",
                params![key, req_i64(row, "x")?, req_i64(row, "height")?],
            )?;
        }
        "file_digest" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO file_digest (digest, length, root) VALUES (?1, ?2, ?3)",
                params![
                    req_hex(row, "digest", 32)?,
                    req_i64(row, "length")?,
                    req_hex(row, "root", 32)?,
                ],
            )?;
        }
        "branch_retired" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO branch_retired (branch_id, removed_ms) VALUES (?1, ?2)",
                params![req_hex(row, "branch_id", 17)?, req_i64(row, "removed_ms")?],
            )?;
        }
        "layer_stack_retired" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer_stack_retired (layer_stack_id, deleted_ms) VALUES (?1, ?2)",
                params![req_hex(row, "layer_stack_id", 17)?, req_i64(row, "deleted_ms")?],
            )?;
        }
        "path_removed" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO path_removed (layer_stack_id, path_key, path, frontier_serial, removed_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    req_hex(row, "layer_stack_id", 17)?,
                    req_hex(row, "path_key", 32)?,
                    req_b64(row, "path_b64")?,
                    req_i64(row, "frontier_serial")?,
                    req_i64(row, "removed_ms")?,
                ],
            )?;
        }
        "project_epoch" => {
            exec_cached(
                tx,
                "INSERT OR REPLACE INTO project_epoch (layer_stack_id, epoch) VALUES (?1, ?2)",
                params![req_hex(row, "layer_stack_id", 17)?, req_i64(row, "epoch")?],
            )?;
        }
        "gc_intent" => insert_gc_intent(tx, row)?,
        _ => return Err(err_integrity()),
    }
    Ok(None)
}

pub(crate) fn apply_store_totals(
    tx: &Transaction<'_>,
    row: &JsonValue,
) -> Result<(), BackendError> {
    exec_cached(
        tx,
        "INSERT OR REPLACE INTO store_totals (
            id, logical, canonical, stored, metadata,
            init_entries, init_files, init_bytes, init_canonical,
            init_stored, init_metadata, init_millis
        ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            req_i64(row, "logical")?,
            req_i64(row, "canonical")?,
            req_i64(row, "stored")?,
            req_i64(row, "metadata")?,
            req_i64(row, "init_entries")?,
            req_i64(row, "init_files")?,
            req_i64(row, "init_bytes")?,
            req_i64(row, "init_canonical")?,
            req_i64(row, "init_stored")?,
            req_i64(row, "init_metadata")?,
            req_i64(row, "init_millis")?,
        ],
    )?;
    Ok(())
}

pub(crate) fn apply_change_entry(
    tx: &Transaction<'_>,
    entry: &ChangeEntry,
) -> Result<(), BackendError> {
    let p = &entry.payload;
    match entry.kind.as_str() {
        "reserve" => {
            exec_cached(
                tx,
                "UPDATE store_policy SET next_pack_id = ?1, next_ordinal = ?2 WHERE id = 1",
                params![req_i64(p, "next_pack_id")?, req_i64(p, "next_ordinal")?],
            )?;
        }
        "publish" => apply_publication(tx, p)?,
        "commit_fused" => {
            if let Some(pub_val) = p
                .get("publication")
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                apply_publication(tx, pub_val)?;
            }
            if let Some(hints) = p.get("binding_hint_blocks").and_then(JsonValue::as_array) {
                for b in hints {
                    exec_cached(
                        tx,
                        "INSERT OR IGNORE INTO binding_hint_block (grp, seq, body) VALUES (?1, ?2, ?3)",
                        params![req_i64(b, "grp")?, req_i64(b, "seq")?, req_b64(b, "body_b64")?],
                    )?;
                }
            }
            let c = p.get("commit").ok_or_else(err_integrity)?;
            insert_commit_row(tx, c)?;
            bump_serial(tx, req_i64(c, "history_serial")? + 1)?;
            insert_commit_lineage(tx, p.get("commit_lineage").ok_or_else(err_integrity)?)?;
            let adv = p.get("branch_advance").ok_or_else(err_integrity)?;
            exec_cached(
                tx,
                "UPDATE branch SET head_commit_id = ?1 WHERE branch_id = ?2",
                params![
                    req_hex(adv, "head_commit_id", 33)?,
                    req_hex(adv, "branch_id", 17)?
                ],
            )?;
        }
        "initialize_layerstack" => {
            let s = p.get("layer_stack").ok_or_else(err_integrity)?;
            let g = p.get("genesis_layer").ok_or_else(err_integrity)?;
            let stack_id = req_hex(s, "id", 17)?;
            let head_layer = req_hex(s, "head_layer", 33)?;
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer_stack (layer_stack_id, name, scope_id, profile_id, head_layer_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    &stack_id,
                    req_str(s, "name")?,
                    req_hex(s, "scope", 32)?,
                    req_hex(s, "profile", 32)?,
                    &head_layer,
                ],
            )?;
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO project_epoch (layer_stack_id, epoch) VALUES (?1, 0)",
                params![&stack_id],
            )?;
            let serial = req_i64(g, "history_serial")?;
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer (layer_id, layer_stack_id, parent_layer_id, root_id, source_branch_id, logical, overwrote, source_commit_id, history_serial)
                 VALUES (?1, ?2, NULL, ?3, NULL, ?4, ?5, NULL, ?6)",
                params![
                    req_hex(g, "layer_id", 33)?,
                    &stack_id,
                    req_hex(g, "root_id", 32)?,
                    req_i64(g, "logical")?,
                    &[][..],
                    serial,
                ],
            )?;
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer_lineage (layer_id, layer_stack_id, height, overwrote_count) VALUES (?1, ?2, 0, 0)",
                params![&head_layer, &stack_id],
            )?;
            bump_serial(tx, serial + 1)?;
        }
        "fork" => {
            let snap = p.get("snapshot").ok_or_else(err_integrity)?;
            let b = snap.get("branch").ok_or_else(err_integrity)?;
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO branch (branch_id, layer_stack_id, name, base_layer_id, forked_from_id, head_commit_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    req_hex(b, "id", 17)?,
                    req_hex(b, "stack", 17)?,
                    req_str(b, "name")?,
                    req_hex(b, "base_layer", 33)?,
                    opt_hex(b, "forked_from", 33)?,
                    opt_hex(b, "head_commit", 33)?,
                ],
            )?;
        }
        "commit_branch" => {
            let c = p.get("commit").ok_or_else(err_integrity)?;
            insert_commit_row(tx, c)?;
            bump_serial(tx, req_i64(c, "history_serial")? + 1)?;
            insert_commit_lineage(tx, p.get("commit_lineage").ok_or_else(err_integrity)?)?;
            let adv = p.get("branch_advance").ok_or_else(err_integrity)?;
            exec_cached(
                tx,
                "UPDATE branch SET head_commit_id = ?1 WHERE branch_id = ?2",
                params![
                    req_hex(adv, "head_commit_id", 33)?,
                    req_hex(adv, "branch_id", 17)?
                ],
            )?;
        }
        "add_layer" => {
            let l = p.get("layer").ok_or_else(err_integrity)?;
            let lin = p.get("lineage").ok_or_else(err_integrity)?;
            let adv = p.get("stack_advance").ok_or_else(err_integrity)?;
            let layer_id = req_hex(l, "id", 33)?;
            let stack_id = req_hex(l, "stack", 17)?;
            let source_commit = req_hex(l, "source_commit", 33)?;
            let height = req_i64(lin, "height")?;
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer (layer_id, layer_stack_id, parent_layer_id, root_id, source_branch_id, logical, overwrote, source_commit_id, history_serial)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    &layer_id,
                    &stack_id,
                    req_hex(l, "parent", 33)?,
                    req_hex(l, "root", 32)?,
                    req_hex(l, "source_branch", 17)?,
                    req_i64(l, "logical")?,
                    &[][..],
                    &source_commit,
                    req_i64(l, "history_serial")?,
                ],
            )?;
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer_lineage (layer_id, layer_stack_id, height, overwrote_count) VALUES (?1, ?2, ?3, ?4)",
                params![&layer_id, &stack_id, height, req_i64(lin, "overwrote_count")?],
            )?;
            exec_cached(
                tx,
                "UPDATE layer_stack SET head_layer_id = ?1 WHERE layer_stack_id = ?2",
                params![
                    req_hex(adv, "head_layer_id", 33)?,
                    req_hex(adv, "layer_stack_id", 17)?
                ],
            )?;
            super::catalog_apply_history::absorb_layer_local(
                tx,
                &stack_id,
                &source_commit,
                height,
            )?;
        }
        "merge_branch" | "merge_into_branch" => {
            if let Some(c) = p.get("commit").filter(|v| !matches!(v, JsonValue::Null)) {
                insert_commit_row(tx, c)?;
                bump_serial(tx, req_i64(c, "history_serial")? + 1)?;
            }
            if let Some(cl) = p
                .get("commit_lineage")
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                insert_commit_lineage(tx, cl)?;
            }
            let snap = p.get("snapshot").ok_or_else(err_integrity)?;
            let b = snap.get("branch").ok_or_else(err_integrity)?;
            exec_cached(
                tx,
                "INSERT INTO branch (branch_id, layer_stack_id, name, base_layer_id, forked_from_id, head_commit_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(branch_id) DO UPDATE SET
                   base_layer_id = excluded.base_layer_id,
                   head_commit_id = excluded.head_commit_id",
                params![
                    req_hex(b, "id", 17)?,
                    req_hex(b, "stack", 17)?,
                    req_str(b, "name")?,
                    req_hex(b, "base_layer", 33)?,
                    opt_hex(b, "forked_from", 33)?,
                    opt_hex(b, "head_commit", 33)?,
                ],
            )?;
        }
        "reserve_inodes" => {
            exec_cached(
                tx,
                "INSERT INTO scope_allocator (scope_id, highwater, authority_id) VALUES (?1, ?2, ?3)
                 ON CONFLICT(scope_id) DO UPDATE SET highwater = excluded.highwater",
                params![
                    req_hex(p, "scope_id", 32)?,
                    req_i64(p, "highwater")?,
                    req_hex(p, "authority_id", 32)?,
                ],
            )?;
        }
        "record_bindings" => {
            if let Some(blocks) = p.get("blocks").and_then(JsonValue::as_array) {
                for b in blocks {
                    exec_cached(
                        tx,
                        "INSERT OR IGNORE INTO binding_hint_block (grp, seq, body) VALUES (?1, ?2, ?3)",
                        params![req_i64(b, "grp")?, req_i64(b, "seq")?, req_b64(b, "body_b64")?],
                    )?;
                }
            }
        }
        "record_file_digests" => {
            if let Some(rows) = p.get("rows").and_then(JsonValue::as_array) {
                for r in rows {
                    exec_cached(
                        tx,
                        "INSERT INTO file_digest (digest, length, root) VALUES (?1, ?2, ?3)
                         ON CONFLICT(digest, length) DO UPDATE SET root = excluded.root",
                        params![
                            req_hex(r, "digest", 32)?,
                            req_i64(r, "length")?,
                            req_hex(r, "root", 32)?,
                        ],
                    )?;
                }
            }
        }
        other => super::catalog_apply_history::apply_tail_change(tx, other, p)?,
    }
    Ok(())
}

fn bump_serial(tx: &Transaction<'_>, next_val: i64) -> Result<(), BackendError> {
    exec_cached(
        tx,
        "UPDATE history_meta SET next_history_serial = MAX(next_history_serial, ?1) WHERE id = 1",
        params![next_val],
    )?;
    Ok(())
}

fn apply_publication(tx: &Transaction<'_>, p: &JsonValue) -> Result<(), BackendError> {
    let mut stored_added = 0i64;
    let mut metadata_added = 0i64;
    let mut canonical_added = 0i64;
    if let Some(packs) = p.get("packs").and_then(JsonValue::as_array) {
        for pk in packs {
            let domain = req_i64(pk, "domain")?;
            let length = req_i64(pk, "length")?;
            let changed = exec_cached(
                tx,
                "INSERT OR IGNORE INTO pack (pack_id, domain, digest, length, directory) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    req_i64(pk, "pack_id")?,
                    domain,
                    req_hex(pk, "digest", 32)?,
                    length,
                    req_b64(pk, "directory_b64")?,
                ],
            )?;
            if changed > 0 {
                stored_added += length;
                if domain == 0 {
                    metadata_added += length;
                }
            }
        }
    }
    if let Some(objs) = p.get("objects").and_then(JsonValue::as_array) {
        for o in objs {
            let canonical_length = req_i64(o, "canonical_length")?;
            let changed = exec_cached(
                tx,
                "INSERT OR IGNORE INTO object_location (object_id, role, canonical_length, pack_id, group_number, record_number, ancestors)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    req_hex(o, "object_id", 32)?,
                    req_i64(o, "role")?,
                    canonical_length,
                    req_i64(o, "pack_id")?,
                    req_i64(o, "group_number")?,
                    req_i64(o, "record_number")?,
                    opt_b64(o, "ancestors_b64")?,
                ],
            )?;
            if changed > 0 {
                canonical_added += canonical_length;
            }
        }
    }
    if let Some(vals) = p.get("inode_values").and_then(JsonValue::as_array) {
        for v in vals {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO inode_value_block (first_ordinal, last_ordinal, body) VALUES (?1, ?2, ?3)",
                params![
                    req_i64(v, "first_ordinal")?,
                    req_i64(v, "last_ordinal")?,
                    req_b64(v, "body_b64")?,
                ],
            )?;
        }
    }
    if let Some(sigs) = p.get("signatures").and_then(JsonValue::as_array) {
        for s in sigs {
            exec_cached(
                tx,
                "INSERT INTO content_signature (slot, stamp, object_id, signature) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(slot) DO UPDATE SET stamp=excluded.stamp, object_id=excluded.object_id, signature=excluded.signature
                 WHERE excluded.stamp>=content_signature.stamp",
                params![
                    req_i64(s, "slot")?,
                    req_i64(s, "stamp")?,
                    req_hex(s, "object_id", 32)?,
                    req_hex(s, "signature", 32)?,
                ],
            )?;
        }
    }
    if let Some(rel) = p
        .get("release_ordinals")
        .filter(|v| !matches!(v, JsonValue::Null))
    {
        let first = req_i64(rel, "first")?;
        let count = req_i64(rel, "count")?;
        if count > 0 {
            exec_cached(
                tx,
                "UPDATE store_policy SET next_ordinal = ?1 WHERE id = 1 AND next_ordinal = ?2",
                params![first, first + count],
            )?;
        }
    }
    if canonical_added != 0 || stored_added != 0 || metadata_added != 0 {
        exec_cached(
            tx,
            "UPDATE store_totals SET canonical = canonical + ?1, stored = stored + ?2, metadata = metadata + ?3 WHERE id = 1",
            params![canonical_added, stored_added, metadata_added],
        )?;
    }
    Ok(())
}

fn insert_commit_row(tx: &Transaction<'_>, c: &JsonValue) -> Result<(), BackendError> {
    exec_cached(
        tx,
        "INSERT OR IGNORE INTO \"commit\" (
            commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id,
            second_parent_id, branch_id, via, message, merged_from_id, created_ms,
            logical, new_canonical, new_stored, new_metadata, lww, displaced_id,
            attempt, history_serial, caller
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        params![
            req_hex(c, "commit_id", 33)?,
            req_hex(c, "layer_stack_id", 17)?,
            req_hex(c, "root_id", 32)?,
            opt_hex(c, "parent_commit_id", 33)?,
            req_hex(c, "base_layer_id", 33)?,
            opt_hex(c, "second_parent_id", 33)?,
            opt_hex(c, "branch_id", 17)?,
            req_i64(c, "via")?,
            opt_str_owned(c, "message")?,
            opt_hex(c, "merged_from_id", 33)?,
            req_i64(c, "created_ms")?,
            req_i64(c, "logical")?,
            req_i64(c, "new_canonical")?,
            req_i64(c, "new_stored")?,
            req_i64(c, "new_metadata")?,
            req_b64(c, "lww_b64")?,
            opt_hex(c, "displaced_id", 33)?,
            opt_hex(c, "attempt", 16)?,
            req_i64(c, "history_serial")?,
            opt_str_owned(c, "caller")?,
        ],
    )?;
    Ok(())
}

fn insert_commit_lineage(tx: &Transaction<'_>, cl: &JsonValue) -> Result<(), BackendError> {
    exec_cached(
        tx,
        "INSERT OR IGNORE INTO commit_lineage (commit_id, run, depth, newest, merged) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            req_hex(cl, "commit_id", 33)?,
            req_hex(cl, "run", 33)?,
            req_i64(cl, "depth")?,
            req_i64(cl, "newest")?,
            opt_hex(cl, "merged", 33)?,
        ],
    )?;
    Ok(())
}

pub(super) fn insert_gc_intent(tx: &Transaction<'_>, row: &JsonValue) -> Result<(), BackendError> {
    let scope_id = hex_decode(req_str(row, "scope_id")?).ok_or_else(err_integrity)?;
    exec_cached(
        tx,
        "INSERT OR REPLACE INTO gc_intent (
            op_id, kind, scope_kind, scope_id, workspace, sandbox, machine,
            project, branch, owner_runtime, owner_boot, state, uncertain, phase,
            generation, artifact, high_water, evidence, updated_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        params![
            req_hex(row, "op_id", 16)?,
            req_str(row, "kind")?,
            req_str(row, "scope_kind")?,
            scope_id,
            opt_str_owned(row, "workspace")?,
            opt_str_owned(row, "sandbox")?,
            opt_str_owned(row, "machine")?,
            opt_str_owned(row, "project")?,
            opt_str_owned(row, "branch")?,
            opt_str_owned(row, "owner_runtime")?,
            opt_str_owned(row, "owner_boot")?,
            req_str(row, "state")?,
            req_i64(row, "uncertain")?,
            opt_str_owned(row, "phase")?,
            opt_i64(row, "generation")?,
            opt_str_owned(row, "artifact")?,
            opt_i64(row, "high_water")?,
            opt_str_owned(row, "evidence")?,
            req_i64(row, "updated_ms")?,
        ],
    )?;
    Ok(())
}

pub(crate) fn normalize_r2_prefix(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_ndjson_line(
    line: &str,
    tx: &Transaction<'_>,
    meta: &OpenMetadata,
    snapshot_seq_seen: &mut u64,
    totals_row: &mut Option<JsonValue>,
    snapshot_err: &mut Option<BackendError>,
    parse_ns: &mut u64,
    apply_ns: &mut u64,
    snap_bytes: &mut u64,
    snap_rows: &mut u64,
) {
    *snap_bytes += line.len() as u64 + 1;
    let t_p = Instant::now();
    let val = match JsonValue::parse(line) {
        Ok(v) => v,
        Err(_) => {
            *parse_ns += t_p.elapsed().as_nanos() as u64;
            *snapshot_err = Some(BackendError::Integrity);
            return;
        }
    };
    *parse_ns += t_p.elapsed().as_nanos() as u64;
    if snapshot_err.is_some() {
        return;
    }
    match val.get_str("type") {
        Some("header") => {
            if let Some(s) = val.get_u64("snapshot_seq") {
                *snapshot_seq_seen = s;
            }
            if let Some(sv) = val.get_i64("schema_version") {
                if sv != SCHEMA_VERSION {
                    *snapshot_err = Some(BackendError::Integrity);
                    return;
                }
            }
            if let Some(cid_hex) = val.get_str("catalog_id") {
                if hex_decode(cid_hex).as_deref() != Some(&meta.catalog_id) {
                    *snapshot_err = Some(BackendError::Integrity);
                    return;
                }
            }
            if let Some(inc) = val.get_i64("incarnation") {
                if inc != meta.incarnation {
                    *snapshot_err = Some(BackendError::Integrity);
                    return;
                }
            }
            if let Some(prefix) = val.get_str("r2_prefix") {
                if prefix != meta.r2_prefix
                    && normalize_r2_prefix(prefix) != normalize_r2_prefix(&meta.r2_prefix)
                {
                    *snapshot_err = Some(BackendError::Integrity);
                }
            }
        }
        Some("row") => {
            let Some(table) = val.get_str("table") else {
                *snapshot_err = Some(BackendError::Integrity);
                return;
            };
            let Some(row) = val.get("row") else {
                *snapshot_err = Some(BackendError::Integrity);
                return;
            };
            *snap_rows += 1;
            let t_a = Instant::now();
            match apply_snapshot_row(tx, table, row) {
                Ok(Some(totals)) => *totals_row = Some(totals),
                Ok(None) => {}
                Err(err) => *snapshot_err = Some(err),
            }
            *apply_ns += t_a.elapsed().as_nanos() as u64;
        }
        Some("footer") => {
            if let Some(s) = val.get_u64("snapshot_seq") {
                if s != *snapshot_seq_seen {
                    *snapshot_err = Some(BackendError::Integrity);
                    return;
                }
            }
            if let Some(rc) = val.get_u64("row_count") {
                if rc != *snap_rows {
                    *snapshot_err = Some(BackendError::Integrity);
                }
            }
        }
        _ => *snapshot_err = Some(BackendError::Integrity),
    }
}
