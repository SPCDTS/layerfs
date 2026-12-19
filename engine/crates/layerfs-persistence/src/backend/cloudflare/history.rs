//! Cloudflare history authority (`CloudflareSession`), DO lane hold,
//! 1-RTT fused commits, and `/v1/history/op` RPCs paired with local `catalog.sqlite`.
use super::client::{parse_change_entries, DoError};
use super::codec::{b64_encode, hex_decode, hex_encode, JsonValue};
use super::objects::CloudflareStorage;
use super::statements::CloudflareCatalogTx;
use crate::history::graph::{branch, commit, layerstack};
use crate::history::statement::transaction::Transaction as HistoryTx;
use crate::history::Fused;
use layerfs_content::ObjectId;
use layerfs_history::error::{HistoryError, HistoryResult};
use layerfs_history::identity::{
    BranchId, CommitAttempt, CommitId, HistoryName, LayerId, LayerStackId, NodeId,
};
use layerfs_history::records::{
    AddLayerOutcome, AddLayerRequest, BindingHint, BranchMergeRequest, BranchRecord,
    BranchSnapshot, CommitOutcome, CommitRecord, CommitRequest, ForkOutcome, ForkRequest,
    ForkSource, LayerStackRecord, MergeHead, MergeSide, PathRemovalKind, PathRemovalOutcome,
    PathRemovalRequest, Reservation, ReserveRequest, StackInitialization,
};
use layerfs_history::{FileDigest, InitStatistics, StoreStatistics};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

static HOLDER_NONCE: AtomicU64 = AtomicU64::new(1);
const LANE_PRERESERVE_MIN_PACKS: usize = 8;
const LANE_PRERESERVE_MIN_ORDINALS: usize = 256;
const LANE_PRERESERVE_PACKS: i64 = 32;
const LANE_PRERESERVE_ORDINALS: i64 = 2048;

/// Opened Cloudflare engine session backing [`crate::backend::Engine::Cloudflare`].
#[derive(Debug)]
pub(crate) struct CloudflareSession {
    pub(crate) storage: Arc<CloudflareStorage>,
    pub(crate) writable: bool,
    pub(crate) incarnation: i64,
    closed: AtomicBool,
}

impl CloudflareSession {
    pub(crate) fn new(
        storage: Arc<CloudflareStorage>,
        writable: bool,
        _catalog_id: [u8; 32],
        incarnation: i64,
    ) -> Self {
        Self {
            storage,
            writable,
            incarnation,
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.storage.close();
    }

    pub(crate) fn check_open(&self) -> HistoryResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(HistoryError::OwnershipUnavailable);
        }
        Ok(())
    }

    pub(crate) fn check_writable(&self) -> HistoryResult<()> {
        self.check_open()?;
        if !self.writable {
            return Err(HistoryError::OwnershipUnavailable);
        }
        Ok(())
    }

    pub(crate) fn sync(&self) -> HistoryResult<u64> {
        self.check_open()?;
        self.storage
            .catalog
            .sync(&self.storage.client)
            .map_err(|_| HistoryError::UnknownOutcome)
    }

    pub(crate) fn read_tx<T>(
        &self,
        f: impl FnOnce(&HistoryTx<'_>) -> HistoryResult<T>,
    ) -> HistoryResult<T> {
        self.check_open()?;
        self.storage
            .catalog
            .with_read_tx(|tx| {
                let stmts = CloudflareCatalogTx::new(tx, &self.storage);
                let htx = HistoryTx::new(&stmts);
                match f(&htx) {
                    Ok(val) => Ok(Ok(val)),
                    Err(err) => Ok(Err(err)),
                }
            })
            .map_err(|_| HistoryError::UnknownOutcome)?
    }

    pub(crate) fn current_lane_token(&self) -> Option<String> {
        self.storage
            .lane_token
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(t, _)| t.clone()))
    }

    pub(crate) fn mark_lane_released(&self, token: &str) {
        if let Ok(mut guard) = self.storage.lane_token.lock() {
            if guard.as_ref().is_some_and(|(t, _)| t == token) {
                if let Some((_, released)) = guard.take() {
                    released.store(true, Ordering::Release);
                }
            }
        }
    }

    pub(crate) fn post_history_op(
        &self,
        op: &str,
        mut fields: Vec<(&str, JsonValue)>,
    ) -> HistoryResult<JsonValue> {
        self.check_writable()?;
        fields.push(("op", JsonValue::Str(op.to_owned())));
        fields.push(("catalog_incarnation", JsonValue::Int(self.incarnation)));
        if let Some(token) = self.current_lane_token() {
            fields.push(("lane_token", JsonValue::Str(token)));
        }
        let body = JsonValue::object(fields);
        let reply = self
            .storage
            .client
            .post_checked("/v1/history/op", &body)
            .map_err(DoError::into_history)?;
        self.apply_reply_changes(&reply)?;
        Ok(reply
            .get("result")
            .cloned()
            .unwrap_or_else(|| JsonValue::object(std::iter::empty::<(&str, JsonValue)>())))
    }

    pub(crate) fn apply_reply_changes(&self, reply: &JsonValue) -> HistoryResult<()> {
        if let Some(val) = reply.get("change_entries") {
            let entries = parse_change_entries(val).map_err(DoError::into_history)?;
            self.storage
                .catalog
                .apply_piggybacked(&self.storage.client, &entries)
                .map_err(|_| HistoryError::UnknownOutcome)?;
        }
        Ok(())
    }

    pub(crate) fn hold_lane(self: &Arc<Self>) -> HistoryResult<CloudflareLaneHold> {
        self.hold_lane_unmoved(None).map(|(h, _)| h)
    }

    pub(crate) fn hold_lane_unmoved(
        self: &Arc<Self>,
        probe: Option<(BranchId, Option<CommitId>, LayerId)>,
    ) -> HistoryResult<(CloudflareLaneHold, bool)> {
        self.check_writable()?;
        if self.current_lane_token().is_some() {
            return Err(HistoryError::Integrity("nested publication lane"));
        }
        let seq = HOLDER_NONCE.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let mut nonce = Vec::with_capacity(16);
        nonce.extend_from_slice(&seq.to_le_bytes());
        nonce.extend_from_slice(&now.to_le_bytes());
        let need_reserve = self
            .storage
            .pre_reserved
            .lock()
            .map(|pre| {
                pre.rem_packs < LANE_PRERESERVE_MIN_PACKS
                    || pre.rem_ordinals < LANE_PRERESERVE_MIN_ORDINALS
            })
            .unwrap_or(false);
        let mut pairs = vec![
            ("holder_nonce", JsonValue::Str(hex_encode(&nonce))),
            ("ttl_ms", JsonValue::Int(30_000)),
            ("catalog_incarnation", JsonValue::Int(self.incarnation)),
        ];
        if let Some((branch, head, base)) = probe {
            pairs.push((
                "probe",
                JsonValue::object([
                    ("branch_id", JsonValue::Str(hex_encode(branch.as_slice()))),
                    ("expected_base", JsonValue::Str(hex_encode(base.as_slice()))),
                    (
                        "expected_head",
                        match head {
                            Some(h) => JsonValue::Str(hex_encode(h.as_slice())),
                            None => JsonValue::Null,
                        },
                    ),
                ]),
            ));
        }
        if need_reserve {
            pairs.push((
                "reserve",
                JsonValue::object([
                    ("packs", JsonValue::Int(LANE_PRERESERVE_PACKS)),
                    ("ordinals", JsonValue::Int(LANE_PRERESERVE_ORDINALS)),
                ]),
            ));
        }
        let reply = self
            .storage
            .client
            .post_checked("/v1/lane/hold", &JsonValue::object(pairs))
            .map_err(DoError::into_history)?;
        self.apply_reply_changes(&reply)?;
        if let Some(res_obj) = reply.get("reserved") {
            if let (Some(fp), Some(np), Some(fo), Some(no)) = (
                res_obj.get_i64("first_pack_id"),
                res_obj.get_u64("packs"),
                res_obj.get_u64("first_ordinal"),
                res_obj.get_u64("ordinals"),
            ) {
                if let (Ok(fo_u32), Ok(np_usize), Ok(no_usize)) =
                    (u32::try_from(fo), usize::try_from(np), usize::try_from(no))
                {
                    if (np_usize > 0 || no_usize > 0)
                        && u32::try_from(no_usize)
                            .ok()
                            .and_then(|c| fo_u32.checked_add(c))
                            .is_some()
                    {
                        if let Ok(mut pre) = self.storage.pre_reserved.lock() {
                            pre.next_pack_id = fp;
                            pre.rem_packs = np_usize;
                            pre.next_ordinal = fo_u32;
                            pre.rem_ordinals = no_usize;
                        }
                    }
                }
            }
        }
        let token = reply
            .get_str("owner_token")
            .ok_or(HistoryError::UnknownOutcome)?
            .to_owned();
        let unmoved = reply.get_bool("unmoved").unwrap_or(false);
        let released = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = self.storage.lane_token.lock() {
            *guard = Some((token.clone(), Arc::clone(&released)));
        }
        Ok((
            CloudflareLaneHold {
                session: Arc::clone(self),
                owner_token: token,
                released,
                _thread: PhantomData,
            },
            unmoved,
        ))
    }

    pub(crate) fn pass_lane(&self) -> HistoryResult<()> {
        let taken = {
            let Ok(mut guard) = self.storage.lane_token.lock() else {
                return Ok(());
            };
            guard.take()
        };
        if let Some((owner_token, released)) = taken {
            if !released.swap(true, Ordering::AcqRel) {
                let body = JsonValue::object([("owner_token", JsonValue::Str(owner_token))]);
                let _ = self
                    .storage
                    .client
                    .post_checked("/v1/lane/pass", &body)
                    .map_err(DoError::into_history)?;
            }
        }
        Ok(())
    }
}

/// Held DO publication lane guard; releases via `POST /v1/lane/pass` on Drop
/// unless already released atomically inside `POST /v1/commit/fused`.
pub struct CloudflareLaneHold {
    session: Arc<CloudflareSession>,
    owner_token: String,
    released: Arc<AtomicBool>,
    _thread: PhantomData<*const ()>,
}

impl Drop for CloudflareLaneHold {
    fn drop(&mut self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut guard) = self.session.storage.lane_token.lock() {
            if guard.as_ref().is_some_and(|(t, _)| t == &self.owner_token) {
                *guard = None;
            }
        }
        let body = JsonValue::object([("owner_token", JsonValue::Str(self.owner_token.clone()))]);
        let _ = self
            .session
            .storage
            .client
            .post_checked("/v1/lane/pass", &body);
    }
}

pub(crate) use super::fused::{
    build_commit_meta_json, commit_fused, parse_commit_id, parse_layer_id, parse_object_id,
};

pub(crate) fn statistics(session: &Arc<CloudflareSession>) -> HistoryResult<StoreStatistics> {
    let (logical, canonical, stored, metadata, init) = session.read_tx(|tx| {
        let rows = tx.query("statistics_totals", Vec::new())?;
        let row = rows
            .first()
            .filter(|_| rows.len() == 1)
            .ok_or(HistoryError::Integrity("Store totals"))?;
        let get = |i| -> HistoryResult<u64> {
            u64::try_from(crate::history::statement::rows::cell::<i64>(row, i)?)
                .map_err(|_| HistoryError::Integrity("negative Store size"))
        };
        let init = match get(7)? {
            0 => None,
            entries => Some(InitStatistics {
                entries,
                files: get(8)?,
                bytes: get(9)?,
                canonical: get(10)?,
                stored: get(11)?,
                metadata: get(12)?,
                millis: get(13)?,
            }),
        };
        Ok((get(0)?, get(1)?, get(2)?, get(3)?, init))
    })?;
    let catalog_bytes = session
        .storage
        .catalog
        .catalog_bytes()
        .map_err(|_| HistoryError::UnknownOutcome)?;
    Ok(StoreStatistics {
        logical,
        canonical,
        stored,
        metadata: metadata.saturating_add(catalog_bytes),
        file: stored.saturating_add(catalog_bytes),
        free: 0,
        init,
    })
}

pub(crate) fn record_init(
    session: &Arc<CloudflareSession>,
    totals: &InitStatistics,
) -> HistoryResult<()> {
    if totals.entries == 0 {
        return Err(HistoryError::InvalidInput("Init entries"));
    }
    let to_i64 = |v: u64| i64::try_from(v).map_err(|_| HistoryError::Capacity("Init totals"));
    session.post_history_op(
        "record_init",
        vec![
            ("entries", JsonValue::Int(to_i64(totals.entries)?)),
            ("files", JsonValue::Int(to_i64(totals.files)?)),
            ("bytes", JsonValue::Int(to_i64(totals.bytes)?)),
            ("canonical", JsonValue::Int(to_i64(totals.canonical)?)),
            ("stored", JsonValue::Int(to_i64(totals.stored)?)),
            ("metadata", JsonValue::Int(to_i64(totals.metadata)?)),
            ("millis", JsonValue::Int(to_i64(totals.millis)?)),
        ],
    )?;
    Ok(())
}

pub(crate) fn record_bindings(
    session: &Arc<CloudflareSession>,
    rows: &[BindingHint],
) -> HistoryResult<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let blocks = crate::storage::blocks::hints::encode(rows)
        .map_err(|_| HistoryError::Integrity("binding hint block encoding"))?;
    if blocks.is_empty() {
        return Ok(());
    }
    let arr: Vec<JsonValue> = blocks
        .into_iter()
        .map(|b| {
            JsonValue::object([
                ("grp", JsonValue::Int(b.group)),
                ("body_b64", JsonValue::Str(b64_encode(&b.body))),
            ])
        })
        .collect();
    session.post_history_op("record_bindings", vec![("blocks", JsonValue::Array(arr))])?;
    Ok(())
}

pub(crate) fn record_file_digests(
    session: &Arc<CloudflareSession>,
    rows: &[FileDigest],
    floor: u64,
) -> HistoryResult<()> {
    if rows.iter().all(|r| r.length < floor) {
        return Ok(());
    }
    let arr: Vec<JsonValue> = rows
        .iter()
        .filter(|r| r.length >= floor)
        .map(|r| {
            JsonValue::object([
                ("digest", JsonValue::Str(hex_encode(&r.digest))),
                ("length", JsonValue::Int(r.length as i64)),
                ("root", JsonValue::Str(hex_encode(&r.root))),
            ])
        })
        .collect();
    if arr.is_empty() {
        return Ok(());
    }
    session.post_history_op("record_file_digests", vec![("rows", JsonValue::Array(arr))])?;
    Ok(())
}

pub(crate) fn commit_by_attempt(
    session: &Arc<CloudflareSession>,
    attempt: CommitAttempt,
) -> HistoryResult<Option<CommitRecord>> {
    if let Some(rec) = session.read_tx(|tx| commit::commit_by_attempt(tx, attempt))? {
        return Ok(Some(rec));
    }
    session.sync()?;
    session.read_tx(|tx| commit::commit_by_attempt(tx, attempt))
}

pub(crate) fn initialize_layerstack(
    session: &Arc<CloudflareSession>,
    request: &StackInitialization,
) -> HistoryResult<LayerStackRecord> {
    let logical =
        i64::try_from(request.logical).map_err(|_| HistoryError::Capacity("LayerStack logical"))?;
    session.post_history_op(
        "initialize_layerstack",
        vec![
            (
                "stack",
                JsonValue::Str(hex_encode(request.stack.as_slice())),
            ),
            ("name", JsonValue::Str(request.name.as_str().to_owned())),
            (
                "scope",
                JsonValue::Str(hex_encode(request.scope.as_bytes())),
            ),
            (
                "profile",
                JsonValue::Str(hex_encode(request.profile.as_bytes())),
            ),
            (
                "genesis_root",
                JsonValue::Str(hex_encode(request.genesis_root.as_bytes())),
            ),
            ("logical", JsonValue::Int(logical)),
        ],
    )?;
    session
        .read_tx(|tx| layerstack::layer_stack(tx, request.stack))?
        .ok_or(HistoryError::Integrity("missing initialized LayerStack"))
}

pub(crate) fn fork(
    session: &Arc<CloudflareSession>,
    request: &ForkRequest,
) -> HistoryResult<BranchSnapshot> {
    fork_or_ensure(session, request, false).map(ForkOutcome::into_snapshot)
}

pub(crate) fn fork_or_ensure(
    session: &Arc<CloudflareSession>,
    request: &ForkRequest,
    ensure: bool,
) -> HistoryResult<ForkOutcome> {
    let source = match request.source {
        ForkSource::Layer(layer) => JsonValue::object([
            ("kind", JsonValue::Str("layer".to_owned())),
            ("layer", JsonValue::Str(hex_encode(layer.as_slice()))),
        ]),
        ForkSource::Commit { branch, commit } => JsonValue::object([
            ("kind", JsonValue::Str("commit".to_owned())),
            ("branch", JsonValue::Str(hex_encode(branch.as_slice()))),
            ("commit", JsonValue::Str(hex_encode(commit.as_slice()))),
        ]),
    };
    let mut fields = vec![
        (
            "stack",
            JsonValue::Str(hex_encode(request.stack.as_slice())),
        ),
        (
            "branch",
            JsonValue::Str(hex_encode(request.branch.as_slice())),
        ),
        ("name", JsonValue::Str(request.name.as_str().to_owned())),
        ("source", source),
    ];
    if ensure {
        fields.push(("ensure", JsonValue::Bool(true)));
    }
    let result = session.post_history_op("fork", fields)?;
    if ensure && result.get_bool("existing") == Some(true) {
        if let Some(remote_snap) = result
            .get("snapshot")
            .and_then(|val| decode_branch_snapshot(val).transpose())
            .transpose()?
        {
            let local_matches = session
                .read_tx(|tx| branch::branch_snapshot(tx, request.branch))?
                .as_ref()
                == Some(&remote_snap);
            if !local_matches {
                session.sync()?;
            }
            return Ok(ForkOutcome::Existing(remote_snap));
        }
        session.sync()?;
        let existing = session
            .read_tx(|tx| branch::branch_snapshot(tx, request.branch))?
            .ok_or(HistoryError::Integrity("missing existing Branch"))?;
        return Ok(ForkOutcome::Existing(existing));
    }
    let snapshot = session
        .read_tx(|tx| branch::branch_snapshot(tx, request.branch))?
        .ok_or(HistoryError::Integrity("missing forked Branch"))?;
    Ok(ForkOutcome::Forked(snapshot))
}

fn decode_branch_snapshot(val: &JsonValue) -> HistoryResult<Option<BranchSnapshot>> {
    fn req_str<'a>(parent: &'a JsonValue, key: &str) -> HistoryResult<&'a str> {
        parent.get_str(key).ok_or(HistoryError::UnknownOutcome)
    }
    if val.get("effective_root").is_none() {
        return Ok(None);
    }
    let b = val.get("branch").ok_or(HistoryError::UnknownOutcome)?;
    let parse_bytes = |hex: &str| hex_decode(hex).ok_or(HistoryError::UnknownOutcome);
    let parse_obj = |hex: &str| {
        ObjectId::from_bytes(&parse_bytes(hex)?).map_err(|_| HistoryError::UnknownOutcome)
    };
    let parse_opt_obj = |parent: &JsonValue, key: &str| -> HistoryResult<Option<ObjectId>> {
        match parent.opt_str(key).ok_or(HistoryError::UnknownOutcome)? {
            Some(hex) => parse_obj(hex).map(Some),
            None => Ok(None),
        }
    };
    let id = BranchId::from_slice(&parse_bytes(req_str(b, "id")?)?)?;
    let stack = LayerStackId::from_slice(&parse_bytes(req_str(b, "stack")?)?)?;
    let name = HistoryName::new(req_str(b, "name")?)?;
    let base_layer = LayerId::from_slice(&parse_bytes(req_str(b, "base_layer")?)?)?;
    let head_commit = match b
        .opt_str("head_commit")
        .ok_or(HistoryError::UnknownOutcome)?
    {
        Some(hex) => Some(CommitId::from_slice(&parse_bytes(hex)?)?),
        None => None,
    };
    let forked_from = match b
        .opt_str("forked_from")
        .ok_or(HistoryError::UnknownOutcome)?
    {
        Some(hex) => Some(NodeId::from_slice(&parse_bytes(hex)?)?),
        None => None,
    };
    Ok(Some(BranchSnapshot {
        branch: BranchRecord {
            id,
            stack,
            name,
            base_layer,
            head_commit,
            forked_from,
        },
        head_root: parse_opt_obj(val, "head_root")?,
        base_root: parse_obj(req_str(val, "base_root")?)?,
        effective_root: parse_obj(req_str(val, "effective_root")?)?,
        scope: parse_obj(req_str(val, "scope")?)?,
        profile: parse_obj(req_str(val, "profile")?)?,
    }))
}

pub(crate) fn remove_layerstack(
    session: &Arc<CloudflareSession>,
    stack: LayerStackId,
) -> HistoryResult<()> {
    session.post_history_op(
        "remove_layerstack",
        vec![("stack", JsonValue::Str(hex_encode(stack.as_slice())))],
    )?;
    Ok(())
}

pub(crate) fn mark_stack_deleted(
    session: &Arc<CloudflareSession>,
    stack: LayerStackId,
    deleted_ms: i64,
) -> HistoryResult<()> {
    session.post_history_op(
        "mark_stack_deleted",
        vec![
            ("stack", JsonValue::Str(hex_encode(stack.as_slice()))),
            ("deleted_ms", JsonValue::Int(deleted_ms)),
        ],
    )?;
    Ok(())
}

pub(crate) fn commit_branch(
    session: &Arc<CloudflareSession>,
    request: &CommitRequest,
) -> HistoryResult<CommitOutcome> {
    let meta_json = build_commit_meta_json(&request.meta, None).map_err(|e| match e {
        Fused::History(err) => err,
        _ => HistoryError::Integrity("commit meta"),
    })?;
    let result = session.post_history_op(
        "commit_branch",
        vec![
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
        ],
    )?;
    match result.get_str("outcome") {
        Some("up_to_date") => {
            let head = match result.opt_str("head") {
                Some(Some(h)) => {
                    Some(parse_commit_id(h).map_err(|_| HistoryError::UnknownOutcome)?)
                }
                _ => None,
            };
            let root = parse_object_id(result.get_str("root").ok_or(HistoryError::UnknownOutcome)?)
                .map_err(|_| HistoryError::UnknownOutcome)?;
            Ok(CommitOutcome::UpToDate { head, root })
        }
        Some("committed") => {
            let cid_hex = result
                .get("commit")
                .and_then(|c| c.get_str("commit_id"))
                .ok_or(HistoryError::UnknownOutcome)?;
            let cid = parse_commit_id(cid_hex).map_err(|_| HistoryError::UnknownOutcome)?;
            let displaced = match result.opt_str("displaced") {
                Some(Some(h)) => {
                    Some(parse_commit_id(h).map_err(|_| HistoryError::UnknownOutcome)?)
                }
                _ => None,
            };
            let record = session
                .read_tx(|tx| commit::commit(tx, cid))?
                .ok_or(HistoryError::Integrity("missing committed row"))?;
            Ok(CommitOutcome::Committed {
                record: Box::new(record),
                displaced,
            })
        }
        _ => Err(HistoryError::UnknownOutcome),
    }
}

pub(crate) fn add_layer(
    session: &Arc<CloudflareSession>,
    request: &AddLayerRequest,
    prepared_root: Option<ObjectId>,
) -> HistoryResult<AddLayerOutcome> {
    let op = if prepared_root.is_some() {
        "add_layer_with_root"
    } else {
        "add_layer"
    };
    let mut fields = vec![
        (
            "stack",
            JsonValue::Str(hex_encode(request.stack.as_slice())),
        ),
        (
            "branch",
            JsonValue::Str(hex_encode(request.branch.as_slice())),
        ),
        (
            "commit",
            JsonValue::Str(hex_encode(request.commit.as_slice())),
        ),
        (
            "expected_stack_head",
            JsonValue::Str(hex_encode(request.expected_stack_head.as_slice())),
        ),
        (
            "expected_branch_base",
            JsonValue::Str(hex_encode(request.expected_branch_base.as_slice())),
        ),
    ];
    if let Some(root) = prepared_root {
        fields.push(("prepared_root", JsonValue::Str(hex_encode(root.as_bytes()))));
    }
    let result = session.post_history_op(op, fields)?;
    match result.get_str("outcome") {
        Some("up_to_date") => {
            let lid = parse_layer_id(
                result
                    .get_str("layer")
                    .ok_or(HistoryError::UnknownOutcome)?,
            )?;
            Ok(AddLayerOutcome::UpToDate { layer: lid })
        }
        Some("no_changes") => {
            let lid = parse_layer_id(result.get_str("head").ok_or(HistoryError::UnknownOutcome)?)?;
            Ok(AddLayerOutcome::NoChanges { head: lid })
        }
        Some("added") => {
            let lid_hex = result
                .get("layer")
                .and_then(|l| l.get_str("id"))
                .ok_or(HistoryError::UnknownOutcome)?;
            let lid = parse_layer_id(lid_hex)?;
            let layer = session
                .read_tx(|tx| layerstack::layer(tx, lid))?
                .ok_or(HistoryError::Integrity("missing added Layer"))?;
            Ok(AddLayerOutcome::Added { layer })
        }
        _ => Err(HistoryError::UnknownOutcome),
    }
}

pub(crate) fn merge_branch(
    session: &Arc<CloudflareSession>,
    request: &BranchMergeRequest,
    into_existing: bool,
) -> HistoryResult<BranchSnapshot> {
    let op = if into_existing {
        "merge_into_branch"
    } else {
        "merge_branch"
    };
    let sides = request
        .sides
        .iter()
        .map(|(side, node)| match side {
            MergeSide::Main => JsonValue::object([
                ("kind", JsonValue::Str("main".to_owned())),
                ("node", JsonValue::Str(hex_encode(node.as_slice()))),
            ]),
            MergeSide::Branch(b) => JsonValue::object([
                ("kind", JsonValue::Str("branch".to_owned())),
                ("branch", JsonValue::Str(hex_encode(b.as_slice()))),
                ("node", JsonValue::Str(hex_encode(node.as_slice()))),
            ]),
        })
        .collect();
    let head = match &request.head {
        MergeHead::Node(n) => JsonValue::object([
            ("kind", JsonValue::Str("node".to_owned())),
            ("node", JsonValue::Str(hex_encode(n.as_slice()))),
        ]),
        MergeHead::Commit(c) => JsonValue::object([
            ("kind", JsonValue::Str("commit".to_owned())),
            ("base", JsonValue::Str(hex_encode(c.base.as_slice()))),
            (
                "parent",
                match c.parent {
                    Some(p) => JsonValue::Str(hex_encode(p.as_slice())),
                    None => JsonValue::Null,
                },
            ),
            (
                "second_parent",
                JsonValue::Str(hex_encode(c.second_parent.as_slice())),
            ),
            ("root", JsonValue::Str(hex_encode(c.root.as_bytes()))),
            (
                "meta",
                build_commit_meta_json(&c.meta, c.time_ms)
                    .map_err(|_| HistoryError::Integrity("commit meta"))?,
            ),
        ]),
    };
    session.post_history_op(
        op,
        vec![
            (
                "stack",
                JsonValue::Str(hex_encode(request.stack.as_slice())),
            ),
            (
                "branch",
                JsonValue::Str(hex_encode(request.branch.as_slice())),
            ),
            ("name", JsonValue::Str(request.name.as_str().to_owned())),
            ("sides", JsonValue::Array(sides)),
            ("head", head),
        ],
    )?;
    session
        .read_tx(|tx| branch::branch_snapshot(tx, request.branch))?
        .ok_or(HistoryError::Integrity("missing merged Branch"))
}

pub(crate) fn mark_branch_removed(
    session: &Arc<CloudflareSession>,
    branch_id: BranchId,
    removed_ms: i64,
) -> HistoryResult<()> {
    session.post_history_op(
        "mark_branch_removed",
        vec![
            ("branch", JsonValue::Str(hex_encode(branch_id.as_slice()))),
            ("removed_ms", JsonValue::Int(removed_ms)),
        ],
    )?;
    Ok(())
}

pub(crate) fn reserve_inodes(
    session: &Arc<CloudflareSession>,
    request: &ReserveRequest,
) -> HistoryResult<Reservation> {
    let count =
        i64::try_from(request.count).map_err(|_| HistoryError::Capacity("inode reservation"))?;
    let result = session.post_history_op(
        "reserve_inodes",
        vec![
            (
                "scope",
                JsonValue::Str(hex_encode(request.scope.as_bytes())),
            ),
            ("count", JsonValue::Int(count)),
        ],
    )?;
    let r = result
        .get("reservation")
        .ok_or(HistoryError::UnknownOutcome)?;
    let start = r.get_u64("start").ok_or(HistoryError::UnknownOutcome)?;
    let got_count = r.get_u64("count").ok_or(HistoryError::UnknownOutcome)?;
    Ok(Reservation {
        scope: request.scope,
        start,
        count: got_count,
    })
}

pub(crate) fn mark_path_removed(
    session: &Arc<CloudflareSession>,
    stack: LayerStackId,
    path: &[u8],
    frontier_serial: u64,
    removed_ms: i64,
) -> HistoryResult<()> {
    let frontier =
        i64::try_from(frontier_serial).map_err(|_| HistoryError::Capacity("path frontier"))?;
    session.post_history_op(
        "mark_path_removed",
        vec![
            ("stack", JsonValue::Str(hex_encode(stack.as_slice()))),
            ("path_b64", JsonValue::Str(b64_encode(path))),
            ("frontier_serial", JsonValue::Int(frontier)),
            ("removed_ms", JsonValue::Int(removed_ms)),
        ],
    )?;
    Ok(())
}

pub(crate) fn remove_path(
    session: &Arc<CloudflareSession>,
    request: &PathRemovalRequest,
) -> HistoryResult<PathRemovalOutcome> {
    let result = session.post_history_op(
        "remove_path",
        vec![
            (
                "stack",
                JsonValue::Str(hex_encode(request.stack.as_slice())),
            ),
            ("path_b64", JsonValue::Str(b64_encode(&request.path))),
            ("removed_ms", JsonValue::Int(request.removed_ms)),
        ],
    )?;
    decode_path_removal_outcome(&result, request.stack)
}

pub(crate) fn remove_unreachable(
    session: &Arc<CloudflareSession>,
    stack: LayerStackId,
    dry_run: bool,
) -> HistoryResult<u64> {
    let result = session.post_history_op(
        "remove_unreachable",
        vec![
            ("stack", JsonValue::Str(hex_encode(stack.as_slice()))),
            ("dry_run", JsonValue::Bool(dry_run)),
        ],
    )?;
    result.get_u64("count").ok_or(HistoryError::UnknownOutcome)
}

pub(crate) fn decode_path_removal_outcome(
    result: &JsonValue,
    stack: LayerStackId,
) -> HistoryResult<PathRemovalOutcome> {
    let kind = match result.get_str("kind") {
        Some("up_to_date") => PathRemovalKind::UpToDate,
        Some("removed") => PathRemovalKind::Removed,
        _ => return Err(HistoryError::UnknownOutcome),
    };
    let path_b64 = result
        .get_str("path_b64")
        .ok_or(HistoryError::UnknownOutcome)?;
    let path = super::codec::b64_decode(path_b64).ok_or(HistoryError::UnknownOutcome)?;
    let frontier_serial = result
        .get_u64("frontier_serial")
        .ok_or(HistoryError::UnknownOutcome)?;
    let removed_ms = result
        .get_i64("removed_ms")
        .ok_or(HistoryError::UnknownOutcome)?;
    Ok(PathRemovalOutcome {
        kind,
        stack,
        path,
        frontier_serial,
        removed_ms,
    })
}
