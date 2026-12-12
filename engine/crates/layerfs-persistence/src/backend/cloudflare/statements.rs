//! Read-only [`HistoryStatements`] and [`Mechanics`] over the local
//! replicated `catalog.sqlite` paired with [`CloudflareStorage`] pack reads.
use super::objects::{
    inode_values_tx, locate_tx, read_pack_rows_tx, read_policy_tx, signatures_tx,
    CloudflareStorage,
};
use crate::backend::error::BackendError;
use crate::backend::seam::{Column, Param, Record, Value};
use crate::backend::sqlite::history as sqlite_history;
use crate::backend::sqlite::session::rows;
use crate::backend::{HistoryStatements, Mechanics};
use layerfs_content::{ObjectId, ObjectRole};
use layerfs_storage::location::{InodeValueRow, LocatedObject, ObjectLocation, SignatureRow};
use layerfs_storage::port::{
    AcquiredPackRead, GroupRead, GroupReadAnswer, PackPersistence, PackRange, PackReadPlan,
    PersistedPack, PersistenceError,
};
use layerfs_storage::StoragePolicy;
use rusqlite::types::ValueRef;
use rusqlite::{ToSql, Transaction};
use std::sync::Arc;

pub(crate) struct CloudflareCatalogTx<'a> {
    tx: &'a Transaction<'a>,
    storage: &'a Arc<CloudflareStorage>,
}

impl<'a> CloudflareCatalogTx<'a> {
    pub(crate) fn new(tx: &'a Transaction<'a>, storage: &'a Arc<CloudflareStorage>) -> Self {
        Self { tx, storage }
    }

    fn query_sql(&self, sql: &str, params: &[Param]) -> Result<Vec<Record>, BackendError> {
        let mut stmt = self.tx.prepare_cached(sql).map_err(|e| rows::error(e))?;
        let borrowed: Vec<BorrowedParam<'_>> = params.iter().map(BorrowedParam).collect();
        let refs: Vec<&dyn ToSql> = borrowed.iter().map(|v| v as &dyn ToSql).collect();
        run_mapped(&mut stmt, refs.as_slice())
    }

    fn query_sql_uncached(&self, sql: &str, refs: &[&dyn ToSql]) -> Result<Vec<Record>, BackendError> {
        let mut stmt = self.tx.prepare(sql).map_err(|e| rows::error(e))?;
        run_mapped(&mut stmt, refs)
    }

    fn batch_bytes(
        &self,
        prefix: &str,
        suffix: &str,
        ids: &[Vec<u8>],
    ) -> Result<Vec<Record>, BackendError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(ids.len());
        for page in ids.chunks(500) {
            if page.len() == 1 {
                let sql = format!("{prefix}(?){suffix}");
                let mut stmt = self.tx.prepare_cached(&sql).map_err(|e| rows::error(e))?;
                let slice: &[u8] = page[0].as_slice();
                out.extend(run_mapped(&mut stmt, &[&slice])?);
                continue;
            }
            let mut sql = String::with_capacity(prefix.len() + suffix.len() + page.len() * 2 + 2);
            sql.push_str(prefix);
            sql.push('(');
            for i in 0..page.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push('?');
            }
            sql.push(')');
            sql.push_str(suffix);
            let slices: Vec<&[u8]> = page.iter().map(Vec::as_slice).collect();
            let refs: Vec<&dyn ToSql> = slices.iter().map(|s| s as &dyn ToSql).collect();
            out.extend(self.query_sql_uncached(&sql, refs.as_slice())?);
        }
        Ok(out)
    }

    fn batch_i64(
        &self,
        prefix: &str,
        suffix: &str,
        values: &[i64],
    ) -> Result<Vec<Record>, BackendError> {
        if values.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(values.len());
        for page in values.chunks(500) {
            if page.len() == 1 {
                let sql = format!("{prefix}(?){suffix}");
                let mut stmt = self.tx.prepare_cached(&sql).map_err(|e| rows::error(e))?;
                out.extend(run_mapped(&mut stmt, &[&page[0]])?);
                continue;
            }
            let mut sql = String::with_capacity(prefix.len() + suffix.len() + page.len() * 2 + 2);
            sql.push_str(prefix);
            sql.push('(');
            for i in 0..page.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push('?');
            }
            sql.push(')');
            sql.push_str(suffix);
            let refs: Vec<&dyn ToSql> = page.iter().map(|v| v as &dyn ToSql).collect();
            out.extend(self.query_sql_uncached(&sql, refs.as_slice())?);
        }
        Ok(out)
    }
}

fn run_mapped(
    stmt: &mut rusqlite::Statement<'_>,
    refs: &[&dyn ToSql],
) -> Result<Vec<Record>, BackendError> {
    let col_count = stmt.column_count();
    let mapped = stmt
        .query_map(refs, |row| {
            let mut cells = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let cell = match row.get_ref(i)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => Value::Integer(n),
                    ValueRef::Real(_) => {
                        return Err(rusqlite::Error::InvalidColumnType(
                            i,
                            "real".to_owned(),
                            rusqlite::types::Type::Real,
                        ))
                    }
                    ValueRef::Text(bytes) => {
                        let s = std::str::from_utf8(bytes).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                i,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?;
                        Value::Text(s.to_owned())
                    }
                    ValueRef::Blob(bytes) => Value::Bytes(bytes.to_vec()),
                };
                cells.push(cell);
            }
            Ok(Record { cells })
        })
        .map_err(|e| rows::error(e))?;
    let mut out = Vec::new();
    for item in mapped {
        out.push(item.map_err(|e| rows::error(e))?);
    }
    Ok(out)
}

impl HistoryStatements for CloudflareCatalogTx<'_> {
    fn history(&self, key: &str, params: Vec<Param>) -> Result<Vec<Record>, BackendError> {
        let sql = sqlite_history::history(key)?;
        self.query_sql(sql, &params)
    }

    fn history_arrays(
        &self,
        key: &str,
        columns: Vec<Column>,
    ) -> Option<Result<Vec<Record>, BackendError>> {
        match (key, columns.as_slice()) {
            ("commit_roots_by_ids", [Column::Bytes(ids)]) => Some(self.batch_bytes(
                r#"SELECT commit_id, root_id FROM "commit" WHERE commit_id IN"#,
                "",
                ids,
            )),
            ("layer_roots_by_ids", [Column::Bytes(ids)]) => Some(self.batch_bytes(
                "SELECT layer_id, root_id FROM layer WHERE layer_id IN",
                "",
                ids,
            )),
            ("hint_blocks_of_groups", [Column::I64(groups)]) => Some(self.batch_i64(
                "SELECT grp, body FROM binding_hint_block WHERE grp IN",
                " ORDER BY grp, seq",
                groups,
            )),
            _ => None,
        }
    }

    fn mechanics(&self) -> &dyn Mechanics {
        self
    }
}

impl Mechanics for CloudflareCatalogTx<'_> {
    fn policy(&self) -> Result<StoragePolicy, PersistenceError> {
        read_policy_tx(self.tx).map_err(Into::into)
    }

    fn allocation_cursor(&self) -> Result<(i64, i64), BackendError> {
        let mut stmt = self
            .tx
            .prepare_cached("SELECT next_pack_id, next_ordinal FROM store_policy WHERE id = 1")
            .map_err(|e| rows::error(e))?;
        stmt.query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| rows::error(e))
    }

    fn advance_allocation(&self, _pack: i64, _ordinal: i64) -> Result<(), BackendError> {
        Err(BackendError::Integrity)
    }

    fn locate(
        &self,
        ids: &[ObjectId],
        out: &mut Vec<LocatedObject>,
    ) -> Result<(), PersistenceError> {
        locate_tx(self.tx, ids, out).map_err(Into::into)
    }

    fn locations_after(
        &self,
        after: Option<&ObjectId>,
        limit: usize,
        out: &mut Vec<ObjectLocation>,
    ) -> Result<(), PersistenceError> {
        let limit_i64 = i64::try_from(limit).map_err(|_| PersistenceError::Malformed)?;
        let (sql, bound): (&str, [&dyn ToSql; 2]) = match after {
            Some(id) => (
                "SELECT object_id, role, canonical_length, group_number, record_number, pack_id
                 FROM object_location WHERE object_id > ?1 ORDER BY object_id LIMIT ?2",
                [&id.as_bytes().as_slice(), &limit_i64],
            ),
            None => (
                "SELECT object_id, role, canonical_length, group_number, record_number, pack_id
                 FROM object_location ORDER BY object_id LIMIT ?1",
                [&limit_i64, &limit_i64],
            ),
        };
        let param_count = if after.is_some() { 2 } else { 1 };
        let mut stmt = self
            .tx
            .prepare_cached(sql)
            .map_err(|e| PersistenceError::from(rows::error(e)))?;
        let mapped = stmt
            .query_map(&bound[..param_count], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })
            .map_err(|e| PersistenceError::from(rows::error(e)))?;
        for item in mapped {
            let (oid, role, clen, grp, rec, pid) =
                item.map_err(|e| PersistenceError::from(rows::error(e)))?;
            let object_id = ObjectId::from_bytes(&oid).map_err(|_| PersistenceError::Malformed)?;
            let role = ObjectRole::from_code(
                u8::try_from(role).map_err(|_| PersistenceError::Malformed)?,
            )
            .map_err(|_| PersistenceError::Malformed)?;
            out.push(ObjectLocation {
                object_id,
                role,
                canonical_length: usize::try_from(clen).map_err(|_| PersistenceError::Malformed)?,
                pack_id: pid,
                group_number: usize::try_from(grp).map_err(|_| PersistenceError::Malformed)?,
                record_number: usize::try_from(rec).map_err(|_| PersistenceError::Malformed)?,
                base: None,
            });
        }
        Ok(())
    }

    fn closure_in_batches(&self) -> bool {
        true
    }

    fn scratch_directory(&self) -> std::path::PathBuf {
        self.storage.catalog.store_dir().to_path_buf()
    }

    fn inode_values(
        &self,
        ordinals: &[u32],
        out: &mut Vec<InodeValueRow>,
    ) -> Result<(), PersistenceError> {
        inode_values_tx(self.tx, ordinals, out).map_err(Into::into)
    }

    fn signatures(&self, out: &mut Vec<SignatureRow>) -> Result<(), PersistenceError> {
        signatures_tx(self.tx, out).map_err(Into::into)
    }

    fn read_packs(
        &self,
        ids: &[i64],
        out: &mut Vec<PersistedPack>,
    ) -> Result<(), PersistenceError> {
        self.storage.read_packs(ids, out)
    }

    fn pack_prefix(&self, id: i64, limit: usize) -> Result<Option<(usize, Vec<u8>)>, PersistenceError> {
        let rows = read_pack_rows_tx(self.tx, &[id]).map_err(PersistenceError::from)?;
        let Some((info, dir)) = rows.into_iter().next() else {
            return Ok(None);
        };
        if dir.len() <= limit {
            return Ok(Some((info.length, dir)));
        }
        let pack = self.storage.fetch_whole_pack(info)?;
        let slice = pack.body()[..info.length.min(limit)].to_vec();
        Ok(Some((info.length, slice)))
    }

    fn pack_range_fill(&self) -> usize {
        8 * 1024
    }

    fn pack_ranges(
        &self,
        requests: &[(i64, Vec<PackRange>)],
        out: &mut Vec<Vec<Vec<u8>>>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        if requests.is_empty() {
            return Ok(());
        }
        let ids: Vec<i64> = requests.iter().map(|(id, _)| *id).collect();
        let infos = read_pack_rows_tx(self.tx, &ids).map_err(PersistenceError::from)?;
        let by_id: std::collections::HashMap<i64, _> =
            infos.into_iter().map(|(i, _)| (i.pack_id, i)).collect();
        let mut reads = Vec::with_capacity(requests.len());
        for (id, ranges) in requests {
            let info = *by_id.get(id).ok_or(PersistenceError::Missing)?;
            reads.push(GroupRead {
                pack: info,
                ranges: ranges.clone(),
            });
        }
        let mut answers = Vec::new();
        self.storage.read_groups(&reads, &mut answers)?;
        for ans in answers {
            match ans {
                GroupReadAnswer::Ranges(r) => out.push(r),
                GroupReadAnswer::Whole(w) => out.push(vec![w.body().to_vec()]),
            }
        }
        Ok(())
    }

    fn read_scoped_pack(
        &self,
        id: i64,
        plan: &mut dyn PackReadPlan,
    ) -> Result<AcquiredPackRead, PersistenceError> {
        self.storage.read_scoped_pack(id, plan)
    }
}

struct BorrowedParam<'a>(&'a Param);

impl ToSql for BorrowedParam<'_> {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        let vr = match self.0 {
            Param::I64(n) => ValueRef::Integer(*n),
            Param::Text(s) => ValueRef::Text(s.as_bytes()),
            Param::Bytes(b) => ValueRef::Blob(b.as_slice()),
            Param::OptionalBytes(Some(b)) => ValueRef::Blob(b.as_slice()),
            Param::OptionalBytes(None) | Param::OptionalText(None) => ValueRef::Null,
            Param::OptionalText(Some(s)) => ValueRef::Text(s.as_bytes()),
        };
        Ok(rusqlite::types::ToSqlOutput::Borrowed(vr))
    }
}
