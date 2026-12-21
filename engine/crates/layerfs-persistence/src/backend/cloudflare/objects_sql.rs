//! Read-only SQLite catalog queries for [`CloudflareStorage`] and [`CloudflareCatalogTx`].
use crate::backend::error::BackendError;
use crate::backend::seam::pack_info;
use crate::backend::sqlite::session::rows;
use layerfs_content::{ObjectId, ObjectRole};
use layerfs_storage::location::{
    ChainMember, InodeValueRow, LocatedChain, LocatedChains, LocatedObject, ObjectLocation,
    PackDirectory, PackInfo, SignatureRow,
};
use layerfs_storage::policy::{
    CANONICAL_LIMIT, DEPENDENCY_PACK_CACHE_BYTES, GROUP_COUNT_LIMIT, RECORD_COUNT_LIMIT,
};
use layerfs_storage::port::PersistenceError;
use layerfs_storage::StoragePolicy;
use rusqlite::{params, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

const SQL_BUCKETS: [usize; 10] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 500];

fn sql_bucket_index(len: usize) -> usize {
    SQL_BUCKETS
        .iter()
        .position(|&b| b >= len)
        .unwrap_or(SQL_BUCKETS.len() - 1)
}

fn build_bucketed_sql(build: fn(&str) -> String) -> [String; 10] {
    std::array::from_fn(|i| {
        let placeholders = std::iter::repeat_n("?", SQL_BUCKETS[i])
            .collect::<Vec<_>>()
            .join(",");
        build(&placeholders)
    })
}

fn pack_rows_sql(bucket_idx: usize) -> &'static str {
    static SQLS: OnceLock<[String; 10]> = OnceLock::new();
    &SQLS.get_or_init(|| {
        build_bucketed_sql(|ph| {
            format!(
                "SELECT pack_id, domain, digest, length, directory
                 FROM pack WHERE pack_id IN ({ph}) ORDER BY pack_id"
            )
        })
    })[bucket_idx]
}

fn locate_sql(bucket_idx: usize) -> &'static str {
    static SQLS: OnceLock<[String; 10]> = OnceLock::new();
    &SQLS.get_or_init(|| {
        build_bucketed_sql(|ph| {
            format!(
                "SELECT o.object_id, o.role, o.canonical_length, o.group_number, o.record_number,
                        p.pack_id, p.domain, p.digest, p.length
                 FROM object_location o
                 JOIN pack p ON p.pack_id = o.pack_id
                 WHERE o.object_id IN ({ph})"
            )
        })
    })[bucket_idx]
}

fn locate_chains_sql(bucket_idx: usize) -> &'static str {
    static SQLS: OnceLock<[String; 10]> = OnceLock::new();
    &SQLS.get_or_init(|| {
        build_bucketed_sql(|ph| {
            format!(
                "SELECT o.object_id, o.role, o.canonical_length, o.group_number, o.record_number,
                        o.pack_id, o.ancestors, p.domain, p.digest, p.length, p.directory
                 FROM object_location o
                 LEFT JOIN pack p ON p.pack_id = o.pack_id
                 WHERE o.object_id IN ({ph})"
            )
        })
    })[bucket_idx]
}

#[derive(Default, Debug)]
pub(crate) struct ChainPacks {
    incarnation: i64,
    rows: BTreeMap<i64, (PackInfo, Vec<u8>)>,
    bytes: usize,
}

impl ChainPacks {
    fn keep(&mut self, incarnation: i64, packs: &BTreeMap<i64, (PackInfo, Vec<u8>)>) {
        if self.incarnation != incarnation {
            *self = Self {
                incarnation,
                ..Self::default()
            };
        }
        for (id, row) in packs {
            if self.bytes + row.1.len() > DEPENDENCY_PACK_CACHE_BYTES {
                *self = Self {
                    incarnation,
                    ..Self::default()
                };
            }
            if self.rows.insert(*id, row.clone()).is_none() {
                self.bytes += row.1.len();
            }
        }
    }
}

pub(crate) fn read_policy_tx(tx: &Transaction<'_>) -> Result<StoragePolicy, BackendError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT schema_version, format_profile, small_file_threshold_bytes,
                    whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth
             FROM store_policy WHERE id = 1",
        )
        .map_err(rows::error)?;
    let row = stmt
        .query_row([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })
        .map_err(rows::error)?;
    if row.0 != 1 || row.1 != 1 {
        return Err(BackendError::Integrity);
    }
    StoragePolicy::new(
        u8::try_from(row.1).map_err(|_| BackendError::Integrity)?,
        u64::try_from(row.2).map_err(|_| BackendError::Integrity)?,
        u8::try_from(row.3).map_err(|_| BackendError::Integrity)?,
        u8::try_from(row.4).map_err(|_| BackendError::Integrity)?,
    )
    .with_metadata_depth(u8::try_from(row.5).map_err(|_| BackendError::Integrity)?)
    .validated()
    .map_err(|_| BackendError::Integrity)
}

pub(crate) fn read_pack_rows_tx(
    tx: &Transaction<'_>,
    ids: &[i64],
) -> Result<Vec<(PackInfo, Vec<u8>)>, BackendError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(ids.len());
    for page in ids.chunks(500) {
        let b_idx = sql_bucket_index(page.len());
        let b_len = SQL_BUCKETS[b_idx];
        let mut stmt = tx
            .prepare_cached(pack_rows_sql(b_idx))
            .map_err(rows::error)?;
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        };
        if b_len == 1 {
            let mapped = stmt.query_map([page[0]], map_row).map_err(rows::error)?;
            for item in mapped {
                let (pack_id, domain, digest, length, dir) = item.map_err(rows::error)?;
                out.push((pack_info(pack_id, domain, &digest, length)?, dir));
            }
        } else {
            let last = page.last().expect("non-empty page");
            let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(b_len);
            for id in page {
                params.push(id);
            }
            while params.len() < b_len {
                params.push(last);
            }
            let mapped = stmt
                .query_map(params.as_slice(), map_row)
                .map_err(rows::error)?;
            for item in mapped {
                let (pack_id, domain, digest, length, dir) = item.map_err(rows::error)?;
                out.push((pack_info(pack_id, domain, &digest, length)?, dir));
            }
        }
    }
    Ok(out)
}

pub(crate) fn locate_tx(
    tx: &Transaction<'_>,
    ids: &[ObjectId],
    out: &mut Vec<LocatedObject>,
) -> Result<(), BackendError> {
    if ids.is_empty() {
        return Ok(());
    }
    let unique: Vec<ObjectId> = ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for page in unique.chunks(500) {
        let b_idx = sql_bucket_index(page.len());
        let b_len = SQL_BUCKETS[b_idx];
        let mut stmt = tx.prepare_cached(locate_sql(b_idx)).map_err(rows::error)?;
        let slices: Vec<&[u8]> = page.iter().map(|id| id.as_bytes().as_slice()).collect();
        let last = *slices.last().expect("non-empty page");
        let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(b_len);
        for s in &slices {
            params.push(s);
        }
        while params.len() < b_len {
            params.push(&last);
        }
        let mapped = stmt
            .query_map(params.as_slice(), |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })
            .map_err(rows::error)?;
        for item in mapped {
            let (oid, role, clen, grp, rec, pid, dom, dig, plen) = item.map_err(rows::error)?;
            let object_id = ObjectId::from_bytes(&oid).map_err(|_| BackendError::Integrity)?;
            let role =
                ObjectRole::from_code(u8::try_from(role).map_err(|_| BackendError::Integrity)?)
                    .map_err(|_| BackendError::Integrity)?;
            let pack = pack_info(pid, dom, &dig, plen)?;
            out.push(LocatedObject {
                location: ObjectLocation {
                    object_id,
                    role,
                    canonical_length: usize::try_from(clen).map_err(|_| BackendError::Integrity)?,
                    pack_id: pack.pack_id,
                    group_number: usize::try_from(grp).map_err(|_| BackendError::Integrity)?,
                    record_number: usize::try_from(rec).map_err(|_| BackendError::Integrity)?,
                    base: None,
                },
                pack,
            });
        }
    }
    Ok(())
}

pub(crate) fn inode_values_tx(
    tx: &Transaction<'_>,
    ordinals: &[u32],
    out: &mut Vec<InodeValueRow>,
) -> Result<(), BackendError> {
    if ordinals.is_empty() {
        return Ok(());
    }
    let mut sorted: Vec<u32> = ordinals.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let min_ord = i64::from(sorted[0]);
    let max_ord = i64::from(*sorted.last().unwrap_or(&0));
    let mut stmt = tx
        .prepare_cached(
            "SELECT first_ordinal, last_ordinal, body
             FROM inode_value_block
             WHERE last_ordinal >= ?1 AND first_ordinal <= ?2
             ORDER BY first_ordinal",
        )
        .map_err(rows::error)?;
    let mut blocks: Vec<(u32, u32, Vec<u8>)> = Vec::new();
    let mapped = stmt
        .query_map(params![min_ord, max_ord], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(rows::error)?;
    for item in mapped {
        let (f, l, b) = item.map_err(rows::error)?;
        blocks.push((
            u32::try_from(f).map_err(|_| BackendError::Integrity)?,
            u32::try_from(l).map_err(|_| BackendError::Integrity)?,
            b,
        ));
    }
    crate::storage::blocks::values::pick(
        &sorted,
        blocks.into_iter().map(Ok::<_, BackendError>),
        out,
    )?;
    Ok(())
}

pub(crate) fn signatures_tx(
    tx: &Transaction<'_>,
    out: &mut Vec<SignatureRow>,
) -> Result<(), BackendError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT slot, stamp, object_id, signature
             FROM content_signature ORDER BY rowid",
        )
        .map_err(rows::error)?;
    let mapped = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })
        .map_err(rows::error)?;
    for item in mapped {
        let (slot, stamp, oid, sig) = item.map_err(rows::error)?;
        let object_id = ObjectId::from_bytes(&oid).map_err(|_| BackendError::Integrity)?;
        let signature: [u8; 32] = sig.try_into().map_err(|_| BackendError::Integrity)?;
        out.push(SignatureRow {
            slot: usize::try_from(slot).map_err(|_| BackendError::Integrity)?,
            stamp: u64::try_from(stamp).map_err(|_| BackendError::Integrity)?,
            object_id,
            signature,
        });
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct DecodedEntry {
    pub(crate) pack_id: i64,
    group_number: usize,
    record_number: usize,
    canonical_length: usize,
}

fn varint(list: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *list.get(*at)?;
        *at += 1;
        let bits = u64::from(byte & 0x7f);
        if shift == 63 && bits > 1 {
            return None;
        }
        value |= bits << shift;
        if byte < 0x80 {
            return Some(value);
        }
    }
    None
}

pub(crate) fn decode_ancestors(own: i64, list: &[u8]) -> Option<Vec<DecodedEntry>> {
    let (mut at, mut previous, mut out) = (0usize, own, Vec::new());
    while at < list.len() {
        let zigzag = varint(list, &mut at)?;
        let delta = ((zigzag >> 1) as i64) ^ -((zigzag & 1) as i64);
        let pack_id = previous.checked_add(delta).filter(|id| *id > 0)?;
        let group_number = usize::from(*list.get(at)?);
        at += 1;
        let record_number = usize::try_from(varint(list, &mut at)?).ok()?;
        let canonical_length = usize::try_from(varint(list, &mut at)?.checked_add(1)?).ok()?;
        if group_number >= GROUP_COUNT_LIMIT
            || record_number >= RECORD_COUNT_LIMIT
            || canonical_length > CANONICAL_LIMIT
        {
            return None;
        }
        out.push(DecodedEntry {
            pack_id,
            group_number,
            record_number,
            canonical_length,
        });
        previous = pack_id;
    }
    Some(out)
}

fn chain_depth(policy: &StoragePolicy, role: ObjectRole) -> usize {
    usize::from(match role {
        ObjectRole::Chunk => policy.chunk_delta_max_depth(),
        ObjectRole::InodeLeaf => policy.metadata_delta_max_depth(),
        _ => policy.whole_file_delta_max_depth(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn locate_chains_tx(
    tx: &Transaction<'_>,
    policy: &StoragePolicy,
    kept_packs: &Mutex<ChainPacks>,
    incarnation: i64,
    roots: &[ObjectId],
    rows_out: &mut Vec<LocatedObject>,
    chains: &mut LocatedChains,
    mut unpacked: Option<&mut Vec<ObjectId>>,
) -> Result<(), PersistenceError> {
    let unique: Vec<ObjectId> = roots
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut located: Vec<(ObjectLocation, Option<Vec<u8>>)> = Vec::new();
    let mut packs: BTreeMap<i64, (PackInfo, Vec<u8>)> = BTreeMap::new();

    for page in unique.chunks(500) {
        let b_idx = sql_bucket_index(page.len());
        let b_len = SQL_BUCKETS[b_idx];
        let mut stmt = tx
            .prepare_cached(locate_chains_sql(b_idx))
            .map_err(|e| PersistenceError::from(rows::error(e)))?;
        let slices: Vec<&[u8]> = page.iter().map(|id| id.as_bytes().as_slice()).collect();
        let last = *slices.last().expect("non-empty page");
        let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(b_len);
        for s in &slices {
            params.push(s);
        }
        while params.len() < b_len {
            params.push(&last);
        }
        let mapped = stmt
            .query_map(params.as_slice(), |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<Vec<u8>>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Option<Vec<u8>>>(10)?,
                ))
            })
            .map_err(|e| PersistenceError::from(rows::error(e)))?;
        for item in mapped {
            let (oid, role, clen, grp, rec, pid, anc, dom, dig, plen, dir) =
                item.map_err(|e| PersistenceError::from(rows::error(e)))?;
            let object_id = ObjectId::from_bytes(&oid).map_err(|_| PersistenceError::Malformed)?;
            let role =
                ObjectRole::from_code(u8::try_from(role).map_err(|_| PersistenceError::Malformed)?)
                    .map_err(|_| PersistenceError::Malformed)?;
            if let (Some(dom), Some(dig), Some(plen), Some(dir)) = (dom, dig, plen, dir) {
                let info = pack_info(pid, dom, &dig, plen)?;
                packs.insert(pid, (info, dir));
            }
            located.push((
                ObjectLocation {
                    object_id,
                    role,
                    canonical_length: usize::try_from(clen)
                        .map_err(|_| PersistenceError::Malformed)?,
                    pack_id: pid,
                    group_number: usize::try_from(grp).map_err(|_| PersistenceError::Malformed)?,
                    record_number: usize::try_from(rec).map_err(|_| PersistenceError::Malformed)?,
                    base: None,
                },
                anc,
            ));
        }
    }

    let mut kept = Vec::with_capacity(located.len());
    for (loc, anc) in located {
        let pack = match (packs.get(&loc.pack_id), unpacked.as_deref_mut()) {
            (Some(p), _) => p.0,
            (None, Some(u)) => {
                u.push(loc.object_id);
                continue;
            }
            (None, None) => return Err(PersistenceError::Missing),
        };
        kept.push((
            LocatedObject {
                location: loc,
                pack,
            },
            anc,
        ));
    }

    let mut decoded: Vec<Option<Vec<DecodedEntry>>> = Vec::with_capacity(kept.len());
    let mut missing = BTreeSet::new();
    for (obj, anc) in &kept {
        let entries = anc
            .as_deref()
            .filter(|l| !l.is_empty())
            .and_then(|l| decode_ancestors(obj.location.pack_id, l))
            .filter(|e| e.len() <= chain_depth(policy, obj.location.role));
        if let Some(entries) = &entries {
            for e in entries {
                if !packs.contains_key(&e.pack_id) {
                    missing.insert(e.pack_id);
                }
            }
        }
        decoded.push(entries);
    }

    if !missing.is_empty() {
        let cache = kept_packs.lock().map_err(|_| PersistenceError::Malformed)?;
        if cache.incarnation == incarnation {
            missing.retain(|id| match cache.rows.get(id) {
                Some(row) => {
                    packs.insert(*id, row.clone());
                    false
                }
                None => true,
            });
        }
    }
    if !missing.is_empty() {
        let ids: Vec<i64> = missing.into_iter().collect();
        for (info, dir) in read_pack_rows_tx(tx, &ids)? {
            packs.insert(info.pack_id, (info, dir));
        }
    }
    if let Ok(mut cache) = kept_packs.lock() {
        cache.keep(incarnation, &packs);
    }

    let (mut named, mut chained) = (BTreeSet::new(), BTreeSet::new());
    for ((obj, _), entries) in kept.iter().zip(decoded) {
        named.insert(obj.location.pack_id);
        let Some(entries) = entries else {
            continue;
        };
        if !chained.insert(obj.location.object_id) {
            continue;
        }
        let members: Option<Vec<ChainMember>> = entries
            .iter()
            .map(|e| {
                packs.get(&e.pack_id).map(|(pack, _)| ChainMember {
                    object_id: None,
                    pack: *pack,
                    group_number: e.group_number,
                    record_number: e.record_number,
                    canonical_length: e.canonical_length,
                })
            })
            .collect();
        let Some(members) = members else {
            continue;
        };
        named.extend(members.iter().map(|m| m.pack.pack_id));
        chains.chains.push(LocatedChain {
            root: obj.location.object_id,
            members,
        });
    }
    for id in named {
        if let Some((pack, prefix)) = packs.remove(&id) {
            chains.directories.push(PackDirectory { pack, prefix });
        }
    }
    rows_out.extend(kept.into_iter().map(|(obj, _)| obj));
    Ok(())
}
