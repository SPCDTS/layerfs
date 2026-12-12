//! Adding a project into a connected Cloudflare Store.
use crate::admin::record::identity as stores;
use crate::admin::record::store::StoreRecord;
use crate::data::project::init::sqlite::ProjectAdd;
use layerfs_history::{BranchId, HistoryName, LayerStackId};
use layerfs_home::record::token::random;
use layerfs_home::reply::outcome::{failed, refused, Outcome};
use layerfs_project::store::{AddRequest, ProjectApi};
use layerfs_protocol::sdk::{hex, SdkValue};
use std::path::Path;
use std::sync::{atomic::AtomicBool, Arc};

/// Inits `request.source` as a new project in the Cloudflare Store named by `record`.
/// Answers `{ layer, root, stack }`.
pub fn add_project_stoppable(
    home: &Path,
    record: &StoreRecord,
    add: &ProjectAdd,
    stop: Option<Arc<AtomicBool>>,
) -> Outcome {
    let (store, name) = (add.store.as_str(), add.name.as_str());
    let identity = stores::identity(&add.open())?;
    if !matches!(identity.kind, stores::Kind::Cloudflare) {
        return Err(refused("InvalidInput", "the Store is not Cloudflare"));
    }
    let deadline = crate::data::project::init::worker::deadline(add.timeout_ms)?;
    let counters = Arc::new(layerfs_project::InitCounters::new());
    let mut selection = crate::backend::cloudflare::open::selection(home, record)?;
    // Project init builds and uploads new packs; skip background prefetch of unrelated packs
    // so open_writable does not spawn R2 GETs or stall close() joining prefetch threads.
    selection.prefetch_max_packs = 0;
    let history = |text: &str| HistoryName::new(text).map_err(failed);
    let stack = LayerStackId::from_authority(crate::data::project::init::worker::sixteen(random()?));
    let branch = BranchId::from_authority(crate::data::project::init::worker::sixteen(random()?));
    let request = AddRequest {
        source: add.source.clone(),
        store: layerfs_persistence::StoreSelection::Cloudflare(selection),
        binding: identity.binding,
        cursor_key: identity.cursor_key,
        stack,
        stack_name: history(name)?,
        branch,
        branch_name: history("main")?,
        scope_seed: random()?,
        deadline,
    };
    let (added, _) = layerfs_telemetry::timer::Timing::disabled("store.add_project", |timer| {
        ProjectApi::new().add_project_with_stop(request, stop, timer, counters)
    });
    let added = added.map_err(|failure| {
        crate::data::project::init::sqlite::add_failure(failure.error, None, name, store)
    })?;
    Ok(SdkValue::map([
        (
            "layer",
            SdkValue::text(hex(added.branch.branch.base_layer.as_slice())),
        ),
        (
            "root",
            SdkValue::text(hex(added.branch.effective_root.as_bytes())),
        ),
        ("stack", SdkValue::text(hex(stack.as_slice()))),
    ]))
}
