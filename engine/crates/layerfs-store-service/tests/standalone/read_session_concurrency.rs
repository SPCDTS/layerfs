//! Concurrency and >3 MiB cache-retention checks over `Store`'s public APIs.
use layerfs_content::{
    file::encode_whole_file_payload, AuthenticatedObjects, FinalizedObject, ObjectId, ObjectRole,
};
use layerfs_history::{
    AddLayerOutcome, AddLayerRequest, BranchId, BranchMergeRequest, BranchRecord, BranchSnapshot,
    CatalogId, CommitHistoryRequest, CommitId, CommitOutcome, CommitRecord, CommitRequest,
    ForkRequest, HistoryCatalog, HistoryError, HistoryName, HistoryResult, LayerHistoryRequest,
    LayerId, LayerRecord, LayerStackId, LayerStackRecord, NodeId, Page, PageResult, Reservation,
    ReserveRequest, StackInitialization, WorkspaceId,
};
use layerfs_storage::{
    location::{InodeValueRow, LocatedObject, ObjectLocation, PackInfo, SignatureRow},
    port::{
        AcquiredPackRead, PackPersistence, PackReadPlan, PersistedPack, PersistenceError,
        Publication, Published, Reserve, Reserved,
    },
    KeptReads, ReservationBlocks, Storage, StoragePolicy,
};
use layerfs_store_service::store::{PortError, ReaderFactory, Store, StoreReader};
use layerfs_telemetry::timer::Timing;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Barrier, Mutex,
    },
    thread,
    time::Duration,
};

#[derive(Default)]
struct Inner {
    next_pack_id: i64,
    next_ordinal: u32,
    packs: BTreeMap<i64, (PackInfo, Arc<Vec<u8>>)>,
    objects: HashMap<ObjectId, ObjectLocation>,
    inode_values: BTreeMap<u32, InodeValueRow>,
    signatures: Vec<SignatureRow>,
}

struct MemPersistence {
    policy: StoragePolicy,
    inner: Mutex<Inner>,
    pack_reads: Mutex<BTreeMap<i64, usize>>,
    fail_on_id: Option<ObjectId>,
    on_locate: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl MemPersistence {
    fn new(policy: StoragePolicy) -> Arc<Self> {
        Arc::new(Self {
            policy,
            inner: Mutex::new(Inner {
                next_pack_id: 1,
                next_ordinal: 1,
                ..Inner::default()
            }),
            pack_reads: Mutex::new(BTreeMap::new()),
            fail_on_id: None,
            on_locate: None,
        })
    }
    fn clone_with(
        &self,
        fail_on_id: Option<ObjectId>,
        on_locate: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let guard = self.inner.lock().unwrap();
        Arc::new(Self {
            policy: self.policy,
            inner: Mutex::new(Inner {
                next_pack_id: guard.next_pack_id,
                next_ordinal: guard.next_ordinal,
                packs: guard.packs.clone(),
                objects: guard.objects.clone(),
                inode_values: guard.inode_values.clone(),
                signatures: guard.signatures.clone(),
            }),
            pack_reads: Mutex::new(BTreeMap::new()),
            fail_on_id,
            on_locate,
        })
    }
    fn reads_of(&self, pack_id: i64) -> usize {
        self.pack_reads
            .lock()
            .unwrap()
            .get(&pack_id)
            .copied()
            .unwrap_or(0)
    }
    fn pack_of(&self, id: ObjectId) -> i64 {
        self.inner.lock().unwrap().objects[&id].pack_id
    }
}

impl PackPersistence for MemPersistence {
    fn policy(&self) -> Result<StoragePolicy, PersistenceError> {
        Ok(self.policy)
    }
    fn locate(
        &self,
        ids: &[ObjectId],
        out: &mut Vec<LocatedObject>,
    ) -> Result<(), PersistenceError> {
        if let Some(hook) = &self.on_locate {
            hook();
        }
        if let Some(fail_id) = self.fail_on_id {
            if ids.contains(&fail_id) {
                return Err(PersistenceError::Refused {
                    status: "injected".to_owned(),
                });
            }
        }
        out.clear();
        let inner = self.inner.lock().unwrap();
        for id in ids {
            if let Some(location) = inner.objects.get(id) {
                let (pack, _) = inner.packs[&location.pack_id];
                out.push(LocatedObject {
                    location: *location,
                    pack,
                });
            }
        }
        Ok(())
    }
    fn read_packs(
        &self,
        ids: &[i64],
        out: &mut Vec<PersistedPack>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        let inner = self.inner.lock().unwrap();
        let mut counts = self.pack_reads.lock().unwrap();
        for id in ids {
            *counts.entry(*id).or_insert(0) += 1;
            let (info, body) = inner.packs.get(id).ok_or(PersistenceError::Missing)?;
            let pack = PersistedPack::authenticate(*info, body.as_ref().clone())
                .map_err(|_| PersistenceError::Malformed)?;
            out.push(pack);
        }
        Ok(())
    }
    fn read_scoped_pack(
        &self,
        id: i64,
        plan: &mut dyn PackReadPlan,
    ) -> Result<AcquiredPackRead, PersistenceError> {
        let (info, body) = {
            let inner = self.inner.lock().unwrap();
            let mut counts = self.pack_reads.lock().unwrap();
            *counts.entry(id).or_insert(0) += 1;
            let (info, body) = inner.packs.get(&id).ok_or(PersistenceError::Missing)?;
            (*info, body.clone())
        };
        AcquiredPackRead::acquire(info, plan, |offset, dst| {
            let end = offset
                .checked_add(dst.len())
                .ok_or(PersistenceError::Malformed)?;
            let slice = body.get(offset..end).ok_or(PersistenceError::Malformed)?;
            dst.copy_from_slice(slice);
            Ok(())
        })
    }
    fn inode_values(
        &self,
        ordinals: &[u32],
        out: &mut Vec<InodeValueRow>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        let inner = self.inner.lock().unwrap();
        for ordinal in ordinals {
            if let Some(row) = inner.inode_values.get(ordinal) {
                out.push(*row);
            }
        }
        Ok(())
    }
    fn signatures(&self, out: &mut Vec<SignatureRow>) -> Result<(), PersistenceError> {
        out.clear();
        out.extend_from_slice(&self.inner.lock().unwrap().signatures);
        Ok(())
    }
    fn reserve(&self, request: Reserve) -> Result<Reserved, PersistenceError> {
        let mut inner = self.inner.lock().unwrap();
        let first_pack_id = if request.packs > 0 {
            let first = inner.next_pack_id;
            inner.next_pack_id += request.packs as i64;
            first
        } else {
            0
        };
        let first_ordinal = if request.ordinals > 0 {
            let first = inner.next_ordinal;
            inner.next_ordinal += request.ordinals as u32;
            first
        } else {
            0
        };
        Ok(Reserved {
            first_pack_id,
            first_ordinal,
        })
    }
    fn publish(&self, batch: &Publication) -> Result<Published, PersistenceError> {
        let mut inner = self.inner.lock().unwrap();
        for pack in &batch.packs {
            inner
                .packs
                .insert(pack.info().pack_id, (pack.info(), pack.body().clone()));
        }
        for loc in &batch.objects {
            inner.objects.entry(loc.object_id).or_insert(*loc);
        }
        for row in &batch.inode_values {
            inner.inode_values.insert(row.ordinal, *row);
        }
        inner.signatures.extend_from_slice(&batch.signatures);
        Ok(Published::default())
    }
}

struct StubHistory {
    barrier: Option<Arc<Barrier>>,
    panic_on_call: bool,
}

impl HistoryCatalog for StubHistory {
    fn catalog_id(&self) -> CatalogId {
        CatalogId::from_bytes([9; 32])
    }
    fn incarnation(&self) -> u64 {
        1
    }
    fn layer_stack(&self, _id: LayerStackId) -> HistoryResult<Option<LayerStackRecord>> {
        if self.panic_on_call {
            panic!("injected history panic");
        }
        if let Some(barrier) = &self.barrier {
            barrier.wait();
        }
        Ok(None)
    }
    fn layer_stacks(&self, _page: &Page) -> HistoryResult<PageResult<LayerStackRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn branch(&self, _id: BranchId) -> HistoryResult<Option<BranchRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn branch_named(
        &self,
        _stack: LayerStackId,
        _name: &HistoryName,
    ) -> HistoryResult<Option<BranchRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn branch_snapshot(&self, _id: BranchId) -> HistoryResult<Option<BranchSnapshot>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn branches(
        &self,
        _stack: LayerStackId,
        _page: &Page,
    ) -> HistoryResult<PageResult<BranchRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn commit(&self, _id: CommitId) -> HistoryResult<Option<CommitRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn layer(&self, _id: LayerId) -> HistoryResult<Option<LayerRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn commit_history(
        &self,
        _request: &CommitHistoryRequest,
    ) -> HistoryResult<PageResult<CommitRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn layer_history(
        &self,
        _request: &LayerHistoryRequest,
    ) -> HistoryResult<PageResult<LayerRecord>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn initialize_layerstack(
        &self,
        _request: &StackInitialization,
    ) -> HistoryResult<LayerStackRecord> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn fork(&self, _request: &ForkRequest) -> HistoryResult<BranchSnapshot> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn merge_base(&self, _left: NodeId, _right: NodeId) -> HistoryResult<Option<NodeId>> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn is_ancestor(&self, _ancestor: NodeId, _descendant: NodeId) -> HistoryResult<bool> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn commit_branch(&self, _request: &CommitRequest) -> HistoryResult<CommitOutcome> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn add_layer(&self, _request: &AddLayerRequest) -> HistoryResult<AddLayerOutcome> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn merge_branch(&self, _request: &BranchMergeRequest) -> HistoryResult<BranchSnapshot> {
        Err(HistoryError::Unsupported("stub"))
    }
    fn reserve_inodes(&self, _request: &ReserveRequest) -> HistoryResult<Reservation> {
        Err(HistoryError::Unsupported("stub"))
    }
}

fn save_object(backend: &Arc<MemPersistence>, role: ObjectRole, raw: &[u8]) -> ObjectId {
    let storage = Storage::new(backend.clone()).unwrap();
    let canonical = encode_whole_file_payload(raw).unwrap();
    let obj = FinalizedObject::new(role, canonical).unwrap();
    let id = obj.id();
    let save = storage.begin_save().unwrap();
    save.accept(obj).unwrap();
    save.finish().unwrap();
    id
}

fn save_oversized_singleton(backend: &Arc<MemPersistence>, raw: &[u8]) -> ObjectId {
    use layerfs_storage::{location::PackDomain, port::ObjectKey};
    let canonical = encode_whole_file_payload(raw).unwrap();
    let id = ObjectId::for_bytes(&canonical);
    let mut record = Vec::with_capacity(1 + 4 + 4 + raw.len());
    record.push(2u8);
    record.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    record.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    record.extend_from_slice(raw);
    let mut group = Vec::with_capacity(8 + record.len());
    group.extend_from_slice(&1u32.to_le_bytes());
    group.extend_from_slice(&(record.len() as u32).to_le_bytes());
    group.extend_from_slice(&record);
    let body_offset = 24 + 16;
    let total = body_offset + group.len();
    let mut pack = Vec::with_capacity(total);
    pack.extend_from_slice(b"LFPACK\0\0");
    pack.extend_from_slice(&16u32.to_le_bytes());
    pack.extend_from_slice(&1u32.to_le_bytes());
    pack.extend_from_slice(&(total as u32).to_le_bytes());
    pack.extend_from_slice(&0u32.to_le_bytes());
    pack.extend_from_slice(&(body_offset as u32).to_le_bytes());
    pack.extend_from_slice(&(group.len() as u32).to_le_bytes());
    pack.extend_from_slice(&(group.len() as u32).to_le_bytes());
    pack.extend_from_slice(&0u32.to_le_bytes());
    pack.extend_from_slice(&group);
    assert!(pack.len() > KeptReads::ORDINARY_BYTES);
    let mut inner = backend.inner.lock().unwrap();
    let pack_id = inner.next_pack_id;
    inner.next_pack_id += 1;
    let info = PackInfo {
        pack_id,
        domain: PackDomain::Payload,
        key: ObjectKey::for_bytes(&pack),
        length: pack.len(),
    };
    inner.packs.insert(pack_id, (info, Arc::new(pack)));
    inner.objects.insert(
        id,
        ObjectLocation {
            object_id: id,
            role: ObjectRole::WholeFile,
            canonical_length: canonical.len(),
            pack_id,
            group_number: 0,
            record_number: 0,
            base: None,
        },
    );
    id
}

fn incompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn stack_id(n: u8) -> LayerStackId {
    let mut bytes = [n; 17];
    bytes[0] = 0x31;
    LayerStackId::from_bytes(bytes).unwrap()
}

fn make_store(backend: Arc<MemPersistence>, history: Arc<StubHistory>) -> Arc<Store> {
    let control = StoreReader::new(Storage::new(backend.clone()).unwrap(), history.clone());
    let b_factory = backend.clone();
    let h_factory = history.clone();
    let factory: ReaderFactory = Arc::new(move |_| {
        Ok(StoreReader::new(
            Storage::new(b_factory.clone()).unwrap(),
            h_factory.clone(),
        ))
    });
    Arc::new(
        Store::new(
            backend,
            history,
            control,
            factory,
            0,
            ReservationBlocks::default(),
            2,
        )
        .unwrap(),
    )
}

#[test]
fn store_published_runs_concurrently_across_four_threads_through_read_session() {
    let backend = MemPersistence::new(StoragePolicy::frozen_default());
    let history = Arc::new(StubHistory {
        barrier: Some(Arc::new(Barrier::new(4))),
        panic_on_call: false,
    });
    let store = make_store(backend, history);
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let s = store.clone();
            thread::spawn(move || s.published(|h| h.layer_stack(stack_id(3))).unwrap())
        })
        .collect();
    for handle in threads {
        assert!(handle.join().unwrap().is_none());
    }
    store.stop_reads();
}

#[test]
fn oversized_budgeted_and_unbounded_reads_handle_kept_cache_correctly() {
    let backend = MemPersistence::new(StoragePolicy::frozen_default());
    let small_id = save_object(&backend, ObjectRole::WholeFile, b"warm ordinary pack");
    let big_bytes = incompressible_bytes(3 * 1024 * 1024 + 128 * 1024, 123);
    let big_id = save_oversized_singleton(&backend, &big_bytes);
    let small_pack = backend.pack_of(small_id);
    let big_pack = backend.pack_of(big_id);
    assert_ne!(small_pack, big_pack);

    let history = Arc::new(StubHistory {
        barrier: None,
        panic_on_call: false,
    });
    let store = make_store(backend.clone(), history);
    let ws = WorkspaceId::from_authority([1; 32]).unwrap();
    store.mount_reader(ws).unwrap();
    let scope = ObjectId::for_bytes(b"scope");
    let client = store.ports_for(scope, ws).client();

    // Warm the ordinary pack into the Workspace's KeptReads cache.
    assert_eq!(client.read_canonical_batch(&[small_id]).unwrap().len(), 1);
    assert_eq!(backend.reads_of(small_pack), 1);

    // Explicit >3 MiB budgeted read bypasses KeptReads without wiping warm pack.
    let got_big = Timing::disabled("test.big", |s| {
        client.read_canonical_batch_within(&[big_id], 4 * 1024 * 1024, s.child("big"))
    })
    .0
    .unwrap();
    assert_eq!(got_big.len(), 1);
    assert_eq!(backend.reads_of(big_pack), 1);

    // Re-reading the ordinary object must still hit the warm KeptReads cache.
    assert_eq!(client.read_canonical_batch(&[small_id]).unwrap().len(), 1);
    assert_eq!(
        backend.reads_of(small_pack),
        1,
        "explicit >3 MiB read must leave ordinary cached pack warm"
    );

    // Unbounded >3 MiB read drops only the checked-out slot's cache; next ordinary read re-warms.
    assert_eq!(client.read_canonical_batch(&[big_id]).unwrap().len(), 1);
    assert_eq!(client.read_canonical_batch(&[small_id]).unwrap().len(), 1);
    assert_eq!(backend.reads_of(small_pack), 2);
    assert_eq!(client.read_canonical_batch(&[small_id]).unwrap().len(), 1);
    assert_eq!(backend.reads_of(small_pack), 2);

    store.close_reader(ws).unwrap();
    store.stop_reads();
}

#[test]
fn failed_read_close_fence_and_panic_quarantine_preserve_session_invariants() {
    let base = MemPersistence::new(StoragePolicy::frozen_default());
    let small_id = save_object(&base, ObjectRole::WholeFile, b"fence test pack");
    let small_id_2 = save_object(&base, ObjectRole::WholeFile, b"fence test pack 2");
    let bad_id = ObjectId::for_bytes(b"fail-this-object");
    let entered = Arc::new(AtomicBool::new(false));
    let allow_finish = Arc::new(AtomicBool::new(false));
    let entered_h = entered.clone();
    let allow_h = allow_finish.clone();
    let backend = base.clone_with(
        Some(bad_id),
        Some(Arc::new(move || {
            entered_h.store(true, Ordering::Release);
            while !allow_h.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(1));
            }
        })),
    );
    let history = Arc::new(StubHistory {
        barrier: None,
        panic_on_call: false,
    });
    let store = make_store(backend, history);
    let ws = WorkspaceId::from_authority([2; 32]).unwrap();
    store.mount_reader(ws).unwrap();
    let scope = ObjectId::for_bytes(b"scope-2");

    // Non-uncertain error leaves the session usable.
    allow_finish.store(true, Ordering::Release);
    assert!(store
        .ports_for(scope, ws)
        .client()
        .read_canonical_batch(&[bad_id])
        .is_err());
    assert!(store.reader_failures().is_empty());
    assert_eq!(
        store
            .ports_for(scope, ws)
            .client()
            .read_canonical_batch(&[small_id])
            .unwrap()
            .len(),
        1
    );

    // close_reader waits for in-flight read to finish (use fresh uncached id so locate fires).
    entered.store(false, Ordering::Release);
    allow_finish.store(false, Ordering::Release);
    let s_read = store.clone();
    let reader_t = thread::spawn(move || {
        s_read
            .ports_for(scope, ws)
            .client()
            .read_canonical_batch(&[small_id_2])
            .unwrap()
    });
    while !entered.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(1));
    }
    let closed = Arc::new(AtomicBool::new(false));
    let closed_c = closed.clone();
    let s_close = store.clone();
    let close_t = thread::spawn(move || {
        s_close.close_reader(ws).unwrap();
        closed_c.store(true, Ordering::Release);
    });
    thread::sleep(Duration::from_millis(20));
    assert!(
        !closed.load(Ordering::Acquire),
        "close_reader must wait for in-flight read"
    );
    allow_finish.store(true, Ordering::Release);
    assert_eq!(reader_t.join().unwrap().len(), 1);
    close_t.join().unwrap();
    store.stop_reads();

    // Panic in a history call quarantines the session with PortError::Poisoned and retains reader.
    let panic_history = Arc::new(StubHistory {
        barrier: None,
        panic_on_call: true,
    });
    let panic_store = make_store(base, panic_history);
    let sp = panic_store.clone();
    let panicker = thread::spawn(move || {
        let _ = sp.published(|h| h.layer_stack(stack_id(4)));
    });
    assert!(panicker.join().is_err());
    let failures = panic_store.reader_failures();
    assert_eq!(failures.len(), 1);
    assert!(matches!(failures[0].1.as_ref(), PortError::Poisoned));
    panic_store.stop_reads();
    assert_eq!(panic_store.read_handles(), 1);
}
