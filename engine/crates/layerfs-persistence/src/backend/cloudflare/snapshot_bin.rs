//! Streaming decoder and zero-allocation SQLite applier for the compact
//! binary snapshot format (`LFSNAP01`).
use super::local_catalog::OpenMetadata;
use super::schema::SCHEMA_VERSION;
use crate::backend::error::BackendError;
use crate::backend::sqlite::session::rows;
use rusqlite::{params, Transaction};
use std::io::Read;

pub(crate) const BIN_SNAPSHOT_MAGIC: &[u8; 8] = b"LFSNAP01";
const BIN_SNAPSHOT_END_MAGIC: &[u8; 8] = b"LFSEND01";
const TAG_SNAP_BINDING_V1: &[u8] = b"layerfs/snapshot/binding/v1\0";
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
const MAX_STR_BYTES: usize = 64 * 1024;

pub(crate) fn compute_snapshot_binding_digest(binding_key: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TAG_SNAP_BINDING_V1);
    h.update(binding_key);
    *h.finalize().as_bytes()
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StoreTotalsRow {
    pub(crate) logical: i64,
    pub(crate) canonical: i64,
    pub(crate) stored: i64,
    pub(crate) metadata: i64,
    pub(crate) init_entries: i64,
    pub(crate) init_files: i64,
    pub(crate) init_bytes: i64,
    pub(crate) init_canonical: i64,
    pub(crate) init_stored: i64,
    pub(crate) init_metadata: i64,
    pub(crate) init_millis: i64,
}

pub(crate) struct BinApplyOutcome {
    pub(crate) snapshot_seq: u64,
    pub(crate) row_count: u64,
    pub(crate) bytes_read: u64,
    pub(crate) totals: Option<StoreTotalsRow>,
    pub(crate) apply_ns: u64,
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], BackendError> {
        let end = self.pos.checked_add(n).ok_or(BackendError::Integrity)?;
        if end > self.buf.len() {
            return Err(BackendError::Integrity);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, BackendError> {
        let s = self.take(1)?;
        Ok(s[0])
    }

    fn u32_le(&mut self) -> Result<u32, BackendError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64_le(&mut self) -> Result<u64, BackendError> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn uvarint(&mut self) -> Result<u64, BackendError> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            let low = (b & 0x7f) as u64;
            if shift == 63 && low > 1 {
                return Err(BackendError::Integrity);
            }
            out |= low << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(BackendError::Integrity)
    }

    fn uvarint_i64(&mut self) -> Result<i64, BackendError> {
        i64::try_from(self.uvarint()?).map_err(|_| BackendError::Integrity)
    }

    fn ivarint(&mut self) -> Result<i64, BackendError> {
        let zz = self.uvarint()?;
        let val = ((zz >> 1) as i64) ^ (-((zz & 1) as i64));
        Ok(val)
    }

    fn opt_ivarint(&mut self) -> Result<Option<i64>, BackendError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.ivarint()?)),
            _ => Err(BackendError::Integrity),
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], BackendError> {
        let len = usize::try_from(self.uvarint()?).map_err(|_| BackendError::Integrity)?;
        self.take(len)
    }

    fn opt_bytes(&mut self) -> Result<Option<&'a [u8]>, BackendError> {
        let tag = self.uvarint()?;
        if tag == 0 {
            return Ok(None);
        }
        let len = usize::try_from(tag - 1).map_err(|_| BackendError::Integrity)?;
        Ok(Some(self.take(len)?))
    }

    fn str(&mut self) -> Result<&'a str, BackendError> {
        let b = self.bytes()?;
        if b.len() > MAX_STR_BYTES {
            return Err(BackendError::Integrity);
        }
        std::str::from_utf8(b).map_err(|_| BackendError::Integrity)
    }

    fn opt_str(&mut self) -> Result<Option<&'a str>, BackendError> {
        let Some(b) = self.opt_bytes()? else {
            return Ok(None);
        };
        if b.len() > MAX_STR_BYTES {
            return Err(BackendError::Integrity);
        }
        std::str::from_utf8(b)
            .map(Some)
            .map_err(|_| BackendError::Integrity)
    }
}

fn read_exact_or_err<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> Result<(), BackendError> {
    r.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            BackendError::Integrity
        } else {
            BackendError::Unknown
        }
    })
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

pub(crate) fn apply_bin_snapshot_stream<R: Read + ?Sized>(
    reader: &mut R,
    tx: &Transaction<'_>,
    meta: &OpenMetadata,
) -> Result<BinApplyOutcome, BackendError> {
    let mut hasher = blake3::Hasher::new();
    let mut bytes_read = 0u64;

    let mut magic_and_tag = [0u8; 9];
    read_exact_or_err(reader, &mut magic_and_tag)?;
    bytes_read += 9;
    if &magic_and_tag[..8] != BIN_SNAPSHOT_MAGIC || magic_and_tag[8] != 0x01 {
        return Err(BackendError::Integrity);
    }
    hasher.update(&magic_and_tag);

    // Header frame: u32 schema_version + 32B catalog_id + u64 inc + u64 snap_seq + varint+str r2_prefix + 32B binding_digest
    let mut fixed_hdr = [0u8; 4 + 32 + 8 + 8];
    read_exact_or_err(reader, &mut fixed_hdr)?;
    bytes_read += fixed_hdr.len() as u64;
    hasher.update(&fixed_hdr);

    let mut hc = Cursor::new(&fixed_hdr);
    let schema_ver = i64::from(hc.u32_le()?);
    let catalog_id = hc.take(32)?;
    let incarnation = i64::try_from(hc.u64_le()?).map_err(|_| BackendError::Integrity)?;
    let snapshot_seq = hc.u64_le()?;

    // Read r2_prefix varint len + bytes + 32B binding_digest
    let mut prefix_len_bytes = Vec::with_capacity(10);
    let prefix_len =
        read_uvarint_hashed(reader, &mut hasher, &mut bytes_read, &mut prefix_len_bytes)?;
    if prefix_len > 1024 {
        return Err(BackendError::Integrity);
    }
    let mut hdr_tail = vec![0u8; prefix_len + 32];
    read_exact_or_err(reader, &mut hdr_tail)?;
    bytes_read += hdr_tail.len() as u64;
    hasher.update(&hdr_tail);

    let r2_prefix =
        std::str::from_utf8(&hdr_tail[..prefix_len]).map_err(|_| BackendError::Integrity)?;
    let binding_digest = &hdr_tail[prefix_len..prefix_len + 32];

    if schema_ver != SCHEMA_VERSION
        || catalog_id != meta.catalog_id
        || incarnation != meta.incarnation
        || (r2_prefix != meta.r2_prefix
            && normalize_prefix(r2_prefix) != normalize_prefix(&meta.r2_prefix))
        || snapshot_seq < meta.compacted_seq
        || (meta.snapshot_seq > 0 && snapshot_seq < meta.snapshot_seq)
    {
        return Err(BackendError::Integrity);
    }
    if let Some(expected_bd) = meta.binding_digest.as_ref() {
        if binding_digest != expected_bd {
            return Err(BackendError::Integrity);
        }
    }

    let mut batch_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut totals: Option<StoreTotalsRow> = None;
    let mut row_count = 0u64;
    let mut apply_ns = 0u64;

    loop {
        let mut frame_type = [0u8; 1];
        read_exact_or_err(reader, &mut frame_type)?;
        bytes_read += 1;
        match frame_type[0] {
            0x02 => {
                let mut batch_hdr = [0u8; 9];
                read_exact_or_err(reader, &mut batch_hdr)?;
                bytes_read += 9;
                hasher.update(&frame_type);
                hasher.update(&batch_hdr);

                let table_id = batch_hdr[0];
                let batch_rows =
                    u32::from_le_bytes([batch_hdr[1], batch_hdr[2], batch_hdr[3], batch_hdr[4]]);
                let payload_len =
                    u32::from_le_bytes([batch_hdr[5], batch_hdr[6], batch_hdr[7], batch_hdr[8]])
                        as usize;
                if payload_len > MAX_BATCH_BYTES {
                    return Err(BackendError::Integrity);
                }
                batch_buf.resize(payload_len, 0);
                read_exact_or_err(reader, &mut batch_buf)?;
                bytes_read += payload_len as u64;
                hasher.update(&batch_buf);

                let t_apply = std::time::Instant::now();
                let mut c = Cursor::new(&batch_buf);
                apply_bin_batch(tx, table_id, batch_rows, &mut c, &mut totals)?;
                if c.remaining() != 0 {
                    return Err(BackendError::Integrity);
                }
                apply_ns += t_apply.elapsed().as_nanos() as u64;
                row_count += u64::from(batch_rows);
            }
            0x03 => {
                let mut ftr = [0u8; 8 + 8 + 8 + 32];
                read_exact_or_err(reader, &mut ftr)?;
                bytes_read += ftr.len() as u64;
                let mut fc = Cursor::new(&ftr);
                let end_magic = fc.take(8)?;
                let ftr_seq = fc.u64_le()?;
                let ftr_rows = fc.u64_le()?;
                let ftr_hash = fc.take(32)?;
                if end_magic != BIN_SNAPSHOT_END_MAGIC
                    || ftr_seq != snapshot_seq
                    || ftr_rows != row_count
                    || ftr_hash != hasher.finalize().as_bytes()
                {
                    return Err(BackendError::Integrity);
                }
                // Confirm clean EOF (no trailing garbage); map transport errors to Unknown.
                let mut eof_probe = [0u8; 1];
                loop {
                    match reader.read(&mut eof_probe) {
                        Ok(0) => break,
                        Ok(_) => return Err(BackendError::Integrity),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return Err(BackendError::Unknown),
                    }
                }
                break;
            }
            _ => return Err(BackendError::Integrity),
        }
    }

    Ok(BinApplyOutcome {
        snapshot_seq,
        row_count,
        bytes_read,
        totals,
        apply_ns,
    })
}

fn read_uvarint_hashed<R: Read + ?Sized>(
    r: &mut R,
    hasher: &mut blake3::Hasher,
    bytes_read: &mut u64,
    scratch: &mut Vec<u8>,
) -> Result<usize, BackendError> {
    scratch.clear();
    let mut out = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let mut b = [0u8; 1];
        read_exact_or_err(r, &mut b)?;
        *bytes_read += 1;
        scratch.push(b[0]);
        let low = (b[0] & 0x7f) as u64;
        if shift == 63 && low > 1 {
            return Err(BackendError::Integrity);
        }
        out |= low << shift;
        if b[0] & 0x80 == 0 {
            hasher.update(scratch);
            return usize::try_from(out).map_err(|_| BackendError::Integrity);
        }
        shift += 7;
    }
    Err(BackendError::Integrity)
}

pub(crate) fn apply_store_totals_row(
    tx: &Transaction<'_>,
    t: StoreTotalsRow,
) -> Result<(), BackendError> {
    tx.prepare_cached(
        "INSERT OR REPLACE INTO store_totals (
            id, logical, canonical, stored, metadata,
            init_entries, init_files, init_bytes, init_canonical,
            init_stored, init_metadata, init_millis
        ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .map_err(rows::error)?
    .execute(params![
        t.logical,
        t.canonical,
        t.stored,
        t.metadata,
        t.init_entries,
        t.init_files,
        t.init_bytes,
        t.init_canonical,
        t.init_stored,
        t.init_metadata,
        t.init_millis,
    ])
    .map_err(rows::error)?;
    Ok(())
}

fn apply_bin_batch(
    tx: &Transaction<'_>,
    table_id: u8,
    count: u32,
    c: &mut Cursor<'_>,
    totals: &mut Option<StoreTotalsRow>,
) -> Result<(), BackendError> {
    match table_id {
        1 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO store_policy (
                        id, schema_version, format_profile, small_file_threshold_bytes,
                        whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth,
                        next_pack_id, next_ordinal, trace_salt
                    ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.ivarint()?,
                    c.ivarint()?,
                    c.ivarint()?,
                    c.ivarint()?,
                    c.ivarint()?,
                    c.ivarint()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.bytes()?,
                ])
                .map_err(rows::error)?;
            }
        }
        2 => {
            for _ in 0..count {
                *totals = Some(StoreTotalsRow {
                    logical: c.uvarint_i64()?,
                    canonical: c.uvarint_i64()?,
                    stored: c.uvarint_i64()?,
                    metadata: c.uvarint_i64()?,
                    init_entries: c.uvarint_i64()?,
                    init_files: c.uvarint_i64()?,
                    init_bytes: c.uvarint_i64()?,
                    init_canonical: c.uvarint_i64()?,
                    init_stored: c.uvarint_i64()?,
                    init_metadata: c.uvarint_i64()?,
                    init_millis: c.uvarint_i64()?,
                });
            }
        }
        3 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO history_meta (
                        id, catalog_id, catalog_incarnation, binding_key, identity_format,
                        schema_version, next_history_serial, schema_source, schema_definition
                    ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.uvarint_i64()?,
                    c.bytes()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.ivarint()?,
                    c.str()?,
                    c.str()?,
                ])
                .map_err(rows::error)?;
            }
        }
        4 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO pack (pack_id, domain, digest, length, directory) VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.bytes()?,
                    c.uvarint_i64()?,
                    c.bytes()?,
                ])
                .map_err(rows::error)?;
            }
        }
        5 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO object_location (object_id, role, canonical_length, pack_id, group_number, record_number, ancestors)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.opt_bytes()?,
                ])
                .map_err(rows::error)?;
            }
        }
        6 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO inode_value_block (first_ordinal, last_ordinal, body) VALUES (?1, ?2, ?3)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.uvarint_i64()?, c.uvarint_i64()?, c.bytes()?])
                    .map_err(rows::error)?;
            }
        }
        7 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO content_signature (slot, stamp, object_id, signature) VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.bytes()?,
                    c.bytes()?,
                ])
                .map_err(rows::error)?;
            }
        }
        8 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO layer_stack (layer_stack_id, name, scope_id, profile_id, head_layer_id)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.str()?,
                    c.bytes()?,
                    c.bytes()?,
                    c.bytes()?
                ])
                .map_err(rows::error)?;
            }
        }
        9 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO layer (layer_id, layer_stack_id, parent_layer_id, root_id, source_branch_id, logical, overwrote, source_commit_id, history_serial)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.bytes()?,
                    c.opt_bytes()?,
                    c.bytes()?,
                    c.opt_bytes()?,
                    c.uvarint_i64()?,
                    c.bytes()?,
                    c.opt_bytes()?,
                    c.ivarint()?,
                ])
                .map_err(rows::error)?;
            }
        }
        10 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO \"commit\" (
                        commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id,
                        second_parent_id, branch_id, via, message, merged_from_id, created_ms,
                        logical, new_canonical, new_stored, new_metadata, lww, displaced_id,
                        attempt, history_serial, caller
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.bytes()?,
                    c.bytes()?,
                    c.opt_bytes()?,
                    c.bytes()?,
                    c.opt_bytes()?,
                    c.opt_bytes()?,
                    c.uvarint_i64()?,
                    c.opt_str()?,
                    c.opt_bytes()?,
                    c.ivarint()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.bytes()?,
                    c.opt_bytes()?,
                    c.opt_bytes()?,
                    c.ivarint()?,
                    c.opt_str()?,
                ])
                .map_err(rows::error)?;
            }
        }
        11 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO branch (branch_id, layer_stack_id, name, base_layer_id, forked_from_id, head_commit_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.bytes()?,
                    c.str()?,
                    c.bytes()?,
                    c.opt_bytes()?,
                    c.opt_bytes()?,
                ])
                .map_err(rows::error)?;
            }
        }
        12 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO scope_allocator (scope_id, highwater, authority_id) VALUES (?1, ?2, ?3)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.bytes()?, c.uvarint_i64()?, c.bytes()?])
                    .map_err(rows::error)?;
            }
        }
        13 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO binding_hint_block (grp, seq, body) VALUES (?1, ?2, ?3)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.uvarint_i64()?, c.uvarint_i64()?, c.bytes()?])
                    .map_err(rows::error)?;
            }
        }
        14 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO layer_lineage (layer_id, layer_stack_id, height, overwrote_count) VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.bytes()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                ])
                .map_err(rows::error)?;
            }
        }
        15 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO commit_lineage (commit_id, run, depth, newest, merged) VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.bytes()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                    c.opt_bytes()?,
                ])
                .map_err(rows::error)?;
            }
        }
        16 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO absorbed (run, depth, height) VALUES (?1, ?2, ?3)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.bytes()?, c.uvarint_i64()?, c.uvarint_i64()?])
                    .map_err(rows::error)?;
            }
        }
        17 => {
            let mut stmt = tx
                .prepare_cached("INSERT OR REPLACE INTO reach (key, x, height) VALUES (?1, ?2, ?3)")
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.bytes()?, c.uvarint_i64()?, c.uvarint_i64()?])
                    .map_err(rows::error)?;
            }
        }
        18 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO file_digest (digest, length, root) VALUES (?1, ?2, ?3)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.bytes()?, c.uvarint_i64()?, c.bytes()?])
                    .map_err(rows::error)?;
            }
        }
        19 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO branch_retired (branch_id, removed_ms) VALUES (?1, ?2)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.bytes()?, c.uvarint_i64()?])
                    .map_err(rows::error)?;
            }
        }
        20 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO layer_stack_retired (layer_stack_id, deleted_ms) VALUES (?1, ?2)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.bytes()?, c.uvarint_i64()?])
                    .map_err(rows::error)?;
            }
        }
        21 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO path_removed (layer_stack_id, path_key, path, frontier_serial, removed_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.bytes()?,
                    c.bytes()?,
                    c.uvarint_i64()?,
                    c.uvarint_i64()?,
                ])
                .map_err(rows::error)?;
            }
        }
        22 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO project_epoch (layer_stack_id, epoch) VALUES (?1, ?2)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![c.bytes()?, c.uvarint_i64()?])
                    .map_err(rows::error)?;
            }
        }
        23 => {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO gc_intent (
                        op_id, kind, scope_kind, scope_id, workspace, sandbox, machine,
                        project, branch, owner_runtime, owner_boot, state, uncertain, phase,
                        generation, artifact, high_water, evidence, updated_ms
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                )
                .map_err(rows::error)?;
            for _ in 0..count {
                stmt.execute(params![
                    c.bytes()?,
                    c.str()?,
                    c.str()?,
                    c.bytes()?,
                    c.opt_str()?,
                    c.opt_str()?,
                    c.opt_str()?,
                    c.opt_str()?,
                    c.opt_str()?,
                    c.opt_str()?,
                    c.opt_str()?,
                    c.str()?,
                    c.uvarint_i64()?,
                    c.opt_str()?,
                    c.opt_ivarint()?,
                    c.opt_str()?,
                    c.opt_ivarint()?,
                    c.opt_str()?,
                    c.ivarint()?,
                ])
                .map_err(rows::error)?;
            }
        }
        _ => return Err(BackendError::Integrity),
    }
    Ok(())
}
