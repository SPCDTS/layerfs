//! Local SQLite-backed [`Acquisition`] working state for Cloudflare Init
//! (`<store_dir>/acquisition.sqlite`), lazily initialized on first use.
use crate::acquisition::failure::Failure;
use crate::{AcquisitionProvider, PersistenceConfig, SqliteHandles};
use layerfs_content::ObjectId;
use layerfs_history::HistoryCatalogConfig;
use layerfs_storage::port::acquisition::{
    Abandoned, Acquisition, AcquisitionResult, AcquisitionWork, Begin, Binding, Directory,
    Discarded, Disposal, Entry, EntryKey, FileRoot, Job, Limits, NewEntry, Owner, Phase, Placed,
    Unplaced,
};
use layerfs_storage::StoragePolicy;
use std::path::PathBuf;
use std::sync::Mutex;

/// Initial-acquisition working state for a Cloudflare Store, stored locally on
/// the machine running Init (`<cache_dir>/cloudflare/<store_hash>/acquisition.sqlite`).
pub struct CloudflareAcquisition {
    db_path: PathBuf,
    binding: Vec<u8>,
    cursor_key: [u8; 32],
    writable: bool,
    inner: Mutex<Option<AcquisitionProvider>>,
}

impl std::fmt::Debug for CloudflareAcquisition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareAcquisition")
            .field("db_path", &self.db_path)
            .field("writable", &self.writable)
            .finish_non_exhaustive()
    }
}

impl CloudflareAcquisition {
    pub(crate) fn new(
        store_dir: PathBuf,
        binding: Vec<u8>,
        cursor_key: [u8; 32],
        writable: bool,
    ) -> Self {
        Self {
            db_path: store_dir.join("acquisition.sqlite"),
            binding,
            cursor_key,
            writable,
            inner: Mutex::new(None),
        }
    }

    fn with_provider<T>(
        &self,
        f: impl FnOnce(&AcquisitionProvider) -> AcquisitionResult<T>,
    ) -> AcquisitionResult<T> {
        if !self.writable {
            return Err(Failure::Unavailable.into());
        }
        let mut guard = self.inner.lock().map_err(|_| Failure::Unavailable)?;
        if guard.is_none() {
            if let Some(parent) = self.db_path.parent() {
                std::fs::create_dir_all(parent).map_err(|_| Failure::Unavailable)?;
            }
            let cfg = PersistenceConfig::sqlite(&self.db_path)
                .with_sqlite_acquisition(crate::SqliteAcquisitionSchema::Tables);
            let handles = if self.db_path.exists() {
                SqliteHandles::open_writable(cfg, &self.binding, self.cursor_key)
            } else {
                let history_cfg = HistoryCatalogConfig {
                    incarnation: 1,
                    binding_key: self.binding.clone(),
                    cursor_key: self.cursor_key,
                };
                SqliteHandles::create(cfg, StoragePolicy::default(), &history_cfg)
            }
            .map_err(|_| Failure::Unavailable)?;
            *guard = Some(handles.acquisition);
        }
        let provider = guard.as_ref().ok_or(Failure::Unavailable)?;
        f(provider)
    }
}

impl Acquisition for CloudflareAcquisition {
    fn begin(&self, facts: &Begin) -> AcquisitionResult<Owner> {
        self.with_provider(|p| p.begin(facts))
    }

    fn placement(&self) -> Option<PathBuf> {
        self.db_path.parent().map(PathBuf::from)
    }

    fn put_entries(&self, owner: Owner, entries: &[NewEntry]) -> AcquisitionResult<Vec<u64>> {
        self.with_provider(|p| p.put_entries(owner, entries))
    }

    fn unplaced_children(
        &self,
        owner: Owner,
        parent: u64,
        after: Option<&[u8]>,
        limits: Limits,
    ) -> AcquisitionResult<Vec<Unplaced>> {
        self.with_provider(|p| p.unplaced_children(owner, parent, after, limits))
    }

    fn place_children(
        &self,
        owner: Owner,
        parent: u64,
        placed: &[Placed],
    ) -> AcquisitionResult<Vec<u64>> {
        self.with_provider(|p| p.place_children(owner, parent, placed))
    }

    fn directories(
        &self,
        owner: Owner,
        after: Option<u64>,
        limits: Limits,
    ) -> AcquisitionResult<Vec<Directory>> {
        self.with_provider(|p| p.directories(owner, after, limits))
    }

    fn directory_path(&self, owner: Owner, position: u64) -> AcquisitionResult<Option<Vec<u8>>> {
        self.with_provider(|p| p.directory_path(owner, position))
    }

    fn jobs(
        &self,
        owner: Owner,
        after: Option<u64>,
        limits: Limits,
    ) -> AcquisitionResult<Vec<Job>> {
        self.with_provider(|p| p.jobs(owner, after, limits))
    }

    fn job(&self, owner: Owner, position: u64) -> AcquisitionResult<Option<Job>> {
        self.with_provider(|p| p.job(owner, position))
    }

    fn complete_files(&self, owner: Owner, roots: &[(u64, ObjectId)]) -> AcquisitionResult<()> {
        self.with_provider(|p| p.complete_files(owner, roots))
    }

    fn file_roots(
        &self,
        owner: Owner,
        after: Option<u64>,
        limits: Limits,
    ) -> AcquisitionResult<Vec<FileRoot>> {
        self.with_provider(|p| p.file_roots(owner, after, limits))
    }

    fn entries(
        &self,
        owner: Owner,
        after: Option<&EntryKey>,
        limits: Limits,
    ) -> AcquisitionResult<Vec<Entry>> {
        self.with_provider(|p| p.entries(owner, after, limits))
    }

    fn bindings(
        &self,
        owner: Owner,
        after: Option<&EntryKey>,
        limits: Limits,
    ) -> AcquisitionResult<Vec<Binding>> {
        self.with_provider(|p| p.bindings(owner, after, limits))
    }

    fn set_directory_roots(
        &self,
        owner: Owner,
        roots: &[(u64, ObjectId)],
    ) -> AcquisitionResult<()> {
        self.with_provider(|p| p.set_directory_roots(owner, roots))
    }

    fn advance(&self, owner: Owner, phase: Phase) -> AcquisitionResult<()> {
        self.with_provider(|p| p.advance(owner, phase))
    }

    fn discard(&self, owner: Owner, rows: usize) -> AcquisitionResult<Discarded> {
        self.with_provider(|p| p.discard(owner, rows))
    }

    fn dispose(&self, owner: Owner, rows: usize) -> AcquisitionResult<Disposal> {
        self.with_provider(|p| p.dispose(owner, rows))
    }

    fn release(&self, owner: Owner) -> AcquisitionResult<()> {
        self.with_provider(|p| p.release(owner))
    }

    fn work(&self, owner: Owner) -> AcquisitionResult<AcquisitionWork> {
        self.with_provider(|p| p.work(owner))
    }

    fn abandoned(&self, after: Option<u64>, limit: usize) -> AcquisitionResult<Vec<Abandoned>> {
        self.with_provider(|p| p.abandoned(after, limit))
    }

    fn discard_abandoned(&self, abandoned: Owner, rows: usize) -> AcquisitionResult<Discarded> {
        self.with_provider(|p| p.discard_abandoned(abandoned, rows))
    }
}
