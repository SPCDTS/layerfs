//! History retirement, path removal, GC intent, and compaction local catalog appliers.
use super::catalog_apply::{
    err_integrity, exec_cached, insert_gc_intent, req_b64, req_hex, req_i64, req_str, sql_err,
};
use super::codec::{hex_decode, JsonValue};
use crate::backend::error::BackendError;
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::HashMap;

pub(super) fn apply_tail_change(
    tx: &Transaction<'_>,
    kind: &str,
    p: &JsonValue,
) -> Result<(), BackendError> {
    match kind {
        "remove_layerstack" => {
            let stack = req_hex(p, "stack", 17)?;
            exec_cached(
                tx,
                "UPDATE store_totals SET logical = logical
                 - (SELECT COALESCE(SUM(logical), 0) FROM layer WHERE layer_stack_id = ?1)
                 - (SELECT COALESCE(SUM(logical), 0) FROM \"commit\" WHERE layer_stack_id = ?1)
                 WHERE id = 1",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM absorbed WHERE run IN (SELECT l.run FROM commit_lineage l JOIN \"commit\" c ON c.commit_id = l.commit_id WHERE c.layer_stack_id = ?1)",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM reach WHERE key = ?1 OR key IN (SELECT l.run FROM commit_lineage l JOIN \"commit\" c ON c.commit_id = l.commit_id WHERE c.layer_stack_id = ?1)",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM commit_lineage WHERE commit_id IN (SELECT commit_id FROM \"commit\" WHERE layer_stack_id = ?1)",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM layer_lineage WHERE layer_stack_id = ?1",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM branch WHERE layer_stack_id = ?1",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM \"commit\" WHERE layer_stack_id = ?1",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM layer WHERE layer_stack_id = ?1",
                params![&stack],
            )?;
            exec_cached(
                tx,
                "DELETE FROM layer_stack WHERE layer_stack_id = ?1",
                params![&stack],
            )?;
        }
        "mark_branch_removed" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO branch_retired (branch_id, removed_ms) VALUES (?1, ?2)",
                params![req_hex(p, "branch_id", 17)?, req_i64(p, "removed_ms")?],
            )?;
            exec_cached(
                tx,
                "UPDATE project_epoch SET epoch = ?1 WHERE layer_stack_id = ?2",
                params![req_i64(p, "epoch")?, req_hex(p, "layer_stack_id", 17)?],
            )?;
        }
        "mark_stack_deleted" => {
            exec_cached(
                tx,
                "INSERT OR IGNORE INTO layer_stack_retired (layer_stack_id, deleted_ms) VALUES (?1, ?2)",
                params![req_hex(p, "layer_stack_id", 17)?, req_i64(p, "deleted_ms")?],
            )?;
            exec_cached(
                tx,
                "UPDATE project_epoch SET epoch = ?1 WHERE layer_stack_id = ?2",
                params![req_i64(p, "epoch")?, req_hex(p, "layer_stack_id", 17)?],
            )?;
        }
        "mark_path_removed" | "remove_path" => {
            let stack = req_hex(p, "layer_stack_id", 17)?;
            exec_cached(
                tx,
                "INSERT INTO path_removed (layer_stack_id, path_key, path, frontier_serial, removed_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(layer_stack_id, path_key) DO UPDATE SET
                   path = excluded.path, frontier_serial = excluded.frontier_serial, removed_ms = excluded.removed_ms",
                params![
                    &stack,
                    req_hex(p, "path_key", 32)?,
                    req_b64(p, "path_b64")?,
                    req_i64(p, "frontier_serial")?,
                    req_i64(p, "removed_ms")?,
                ],
            )?;
            if let Some(epoch) = p.get_i64("epoch") {
                exec_cached(
                    tx,
                    "UPDATE project_epoch SET epoch = ?1 WHERE layer_stack_id = ?2",
                    params![epoch, &stack],
                )?;
            }
        }
        "remove_unreachable" => {
            let stack = req_hex(p, "stack", 17)?;
            remove_unreachable_local(tx, &stack)?;
        }
        "gc_register" => insert_gc_intent(tx, p)?,
        "gc_release" => {
            exec_cached(
                tx,
                "DELETE FROM gc_intent WHERE op_id = ?1 AND state <> 'done'",
                params![req_hex(p, "op_id", 16)?],
            )?;
        }
        "gc_mark_uncertain" => {
            exec_cached(
                tx,
                "UPDATE gc_intent SET state = 'uncertain', uncertain = 1, updated_ms = ?1 WHERE op_id = ?2 AND state <> 'done'",
                params![req_i64(p, "updated_ms")?, req_hex(p, "op_id", 16)?],
            )?;
        }
        "gc_release_done" => {
            let op_id = req_hex(p, "op_id", 16)?;
            let scope_kind = req_str(p, "scope_kind")?;
            let scope_id = hex_decode(req_str(p, "scope_id")?).ok_or_else(err_integrity)?;
            exec_cached(
                tx,
                "UPDATE gc_intent SET state = 'done', uncertain = 0, owner_runtime = NULL, owner_boot = NULL, evidence = ?1, updated_ms = ?2
                 WHERE op_id = ?3 AND state <> 'done'",
                params![req_str(p, "evidence")?, req_i64(p, "updated_ms")?, &op_id],
            )?;
            exec_cached(
                tx,
                "DELETE FROM gc_intent WHERE state = 'done' AND scope_kind = ?1 AND scope_id = ?2 AND op_id <> ?3
                 AND op_id NOT IN (
                   SELECT op_id FROM gc_intent WHERE state = 'done' AND scope_kind = ?1 AND scope_id = ?2
                   ORDER BY updated_ms DESC, op_id DESC LIMIT 100
                 )",
                params![scope_kind, &scope_id, &op_id],
            )?;
        }
        "gc_reconcile_machine" => {
            if let Some(arr) = p.get("settled").and_then(JsonValue::as_array) {
                for item in arr {
                    let s = item.as_str().ok_or_else(err_integrity)?;
                    let id = hex_decode(s).ok_or_else(err_integrity)?;
                    exec_cached(
                        tx,
                        "DELETE FROM gc_intent WHERE op_id = ?1 AND state <> 'done'",
                        params![id],
                    )?;
                }
            }
        }
        "record_init" => {
            exec_cached(
                tx,
                "UPDATE store_totals SET init_entries = ?1, init_files = ?2, init_bytes = ?3,
                 init_canonical = ?4, init_stored = ?5, init_metadata = ?6, init_millis = ?7
                 WHERE id = 1",
                params![
                    req_i64(p, "entries")?,
                    req_i64(p, "files")?,
                    req_i64(p, "bytes")?,
                    req_i64(p, "canonical")?,
                    req_i64(p, "stored")?,
                    req_i64(p, "metadata")?,
                    req_i64(p, "millis")?,
                ],
            )?;
        }
        _ => return Err(err_integrity()),
    }
    Ok(())
}

pub(super) fn absorb_layer_local(
    tx: &Transaction<'_>,
    stack: &[u8],
    source_commit: &[u8],
    height: i64,
) -> Result<(), BackendError> {
    let (run, depth): (Vec<u8>, i64) = tx
        .prepare_cached("SELECT run, depth FROM commit_lineage WHERE commit_id = ?1")
        .map_err(sql_err)?
        .query_row(params![source_commit], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(sql_err)?;
    let before: Option<i64> = tx
        .prepare_cached(
            "SELECT height FROM absorbed WHERE run = ?1 AND depth >= ?2 ORDER BY depth LIMIT 1",
        )
        .map_err(sql_err)?
        .query_row(params![&run, depth], |r| r.get(0))
        .optional()
        .map_err(sql_err)?;

    let mut explored: HashMap<Vec<u8>, (i64, i64)> = HashMap::new();
    let mut pending: Vec<(Vec<u8>, i64)> = vec![(run.clone(), depth)];
    while let Some((cur_run, hi)) = pending.pop() {
        let (lo, from, first) = match explored.get(&cur_run) {
            Some(&(_, done)) if done >= hi => continue,
            Some(&(lo, done)) => (lo, done.max(lo), false),
            None => (0i64, 0i64, true),
        };
        if hi <= lo {
            explored.insert(cur_run, (lo, lo));
            continue;
        }
        explored.insert(cur_run.clone(), (lo, hi));
        exec_cached(
            tx,
            "INSERT OR REPLACE INTO absorbed (run, depth, height) VALUES (?1, ?2, ?3)",
            params![&cur_run, hi, height],
        )?;
        let merges: Vec<Vec<u8>> = {
            let mut stmt = tx
                .prepare_cached("SELECT merged FROM commit_lineage WHERE run = ?1 AND depth > ?2 AND depth <= ?3 AND merged IS NOT NULL")
                .map_err(sql_err)?;
            let mapped = stmt
                .query_map(params![&cur_run, from, hi], |r| r.get(0))
                .map_err(sql_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(sql_err)?
        };
        for merged in merges {
            let (m_run, m_depth): (Vec<u8>, i64) = tx
                .prepare_cached("SELECT run, depth FROM commit_lineage WHERE commit_id = ?1")
                .map_err(sql_err)?
                .query_row(params![merged], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sql_err)?;
            pending.push((m_run, m_depth));
        }
        if first && lo == 0 {
            let parent: Option<Vec<u8>> = tx
                .prepare_cached("SELECT parent_commit_id FROM \"commit\" WHERE commit_id = ?1")
                .map_err(sql_err)?
                .query_row(params![&cur_run], |r| r.get(0))
                .optional()
                .map_err(sql_err)?
                .flatten();
            if let Some(p_id) = parent {
                let (p_run, p_depth): (Vec<u8>, i64) = tx
                    .prepare_cached("SELECT run, depth FROM commit_lineage WHERE commit_id = ?1")
                    .map_err(sql_err)?
                    .query_row(params![p_id], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(sql_err)?;
                pending.push((p_run, p_depth));
            }
        }
    }
    exec_cached(
        tx,
        "DELETE FROM reach WHERE key = ?1 AND x >= ?2",
        params![&run, depth],
    )?;
    exec_cached(
        tx,
        "INSERT INTO reach (key, x, height) VALUES (?1, ?2, ?3)",
        params![&run, depth, height],
    )?;
    if let Some(b) = before {
        exec_cached(
            tx,
            "DELETE FROM reach WHERE key = ?1 AND x >= ?2",
            params![stack, b],
        )?;
        exec_cached(
            tx,
            "INSERT INTO reach (key, x, height) VALUES (?1, ?2, ?3)",
            params![stack, b, height],
        )?;
    }
    Ok(())
}

fn remove_unreachable_local(tx: &Transaction<'_>, stack: &[u8]) -> Result<(), BackendError> {
    tx.execute("DELETE FROM kept_node", []).map_err(sql_err)?;
    tx.execute_batch(
        "INSERT OR IGNORE INTO kept_node (layer_stack_id, kind, node_id, serial)
         SELECT s.layer_stack_id, 'stack', s.layer_stack_id, 0 FROM layer_stack s
           WHERE NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = s.layer_stack_id)
         UNION ALL
         SELECT l.layer_stack_id, 'layer', l.layer_id, l.history_serial FROM layer l
           WHERE NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = l.layer_stack_id)
         UNION ALL
         SELECT b.layer_stack_id, 'branch', b.branch_id, 0 FROM branch b
           WHERE NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = b.branch_id)
             AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = b.layer_stack_id);",
    )
    .map_err(sql_err)?;
    loop {
        let added = tx
            .execute_batch(include_str!("../../../sql/sqlite/gc/kept_node/expand.sql"))
            .map(|_| tx.changes())
            .map_err(sql_err)?;
        if added == 0 {
            break;
        }
    }
    tx.execute(
        "UPDATE store_totals SET logical = logical
         - (SELECT COALESCE(SUM(c.logical), 0) FROM \"commit\" c WHERE c.layer_stack_id = ?1 AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'commit' AND k.node_id = c.commit_id))
         - (SELECT COALESCE(SUM(l.logical), 0) FROM layer l WHERE l.layer_stack_id = ?1 AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'layer' AND k.node_id = l.layer_id))
         WHERE id = 1",
        params![stack],
    ).map_err(sql_err)?;
    for stmt in [
        "DELETE FROM \"commit\" WHERE layer_stack_id = ?1 AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'commit' AND k.node_id = \"commit\".commit_id)",
        "DELETE FROM layer WHERE layer_stack_id = ?1 AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'layer' AND k.node_id = layer.layer_id)",
        "DELETE FROM branch WHERE layer_stack_id = ?1 AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'branch' AND k.node_id = branch.branch_id)",
        "DELETE FROM layer_stack WHERE layer_stack_id = ?1 AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'stack' AND k.node_id = layer_stack.layer_stack_id)",
        "DELETE FROM layer_lineage WHERE layer_stack_id = ?1 AND NOT EXISTS (SELECT 1 FROM layer l WHERE l.layer_id = layer_lineage.layer_id)",
    ] {
        tx.execute(stmt, params![stack]).map_err(sql_err)?;
    }
    tx.execute_batch(
        "DELETE FROM commit_lineage WHERE NOT EXISTS (SELECT 1 FROM \"commit\" c WHERE c.commit_id = commit_lineage.commit_id);
         DELETE FROM absorbed WHERE NOT EXISTS (SELECT 1 FROM commit_lineage cl WHERE cl.run = absorbed.run);
         DELETE FROM reach WHERE NOT EXISTS (SELECT 1 FROM layer_stack s WHERE s.layer_stack_id = reach.key AND NOT EXISTS (SELECT 1 FROM layer_stack_retired sr WHERE sr.layer_stack_id = s.layer_stack_id)) AND NOT EXISTS (SELECT 1 FROM commit_lineage cl WHERE cl.run = reach.key);",
    )
    .map_err(sql_err)?;
    Ok(())
}
