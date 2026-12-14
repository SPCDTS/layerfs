//! Cloudflare Store connect, update, disconnect, and status views.
use super::address::{self, ParsedAddress};
use super::{check, login, open, probe_cache, reach};
use crate::admin::open::args::OpenArgs;
use crate::admin::record::identity::Identity;
use crate::admin::record::store::{StoreKind, StoreRecord};
use crate::data::project::record::project::ProjectRecord;
use crate::data::project::status::listing;
use crate::Related;
use layerfs_history::{CatalogId, HistoryCatalog, HistoryCatalogConfig, Page};
use layerfs_home::disk::{self, paths, with_field};
use layerfs_home::names::StoreName;
use layerfs_home::reply::outcome::{failed, refused, shell_word, with_fix, Outcome};
use layerfs_home::secret::wipe;
use layerfs_persistence::diagnostic::ConnectionStep;
use layerfs_persistence::{CloudflareHandles, CloudflareSelection};
use layerfs_protocol::sdk::{hex, SdkRefusal, SdkValue};
use layerfs_storage::port::PersistenceError;
use layerfs_storage::StoragePolicy;
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::Duration;

type Result<T> = std::result::Result<T, SdkRefusal>;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// `store.connect(store, url, { user, password, synchronous_commit, dry_run })`
/// routed to Cloudflare. Secrets are redacted in `Debug` and wiped on drop.
#[derive(Clone)]
pub struct StoreConnect {
    /// The Store's name.
    pub store: StoreName,
    /// The `cloudflare+https://...` or `cloudflare+http://...` URL (address alone).
    pub url: String,
    /// R2 access key ID (`--user`); required for a new Store.
    pub user: Option<String>,
    /// Raw `--password-stdin` payload (JSON or 2-line `<worker_token>\n<r2_secret_key>`).
    pub password: Option<String>,
    /// Must be `None`; refused if passed for Cloudflare.
    pub synchronous_commit: Option<String>,
    /// Probe only without initializing DO or mutating `home`.
    pub dry_run: bool,
}

impl fmt::Debug for StoreConnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreConnect")
            .field("store", &self.store)
            .field("url", &address::shown(&self.url))
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("synchronous_commit", &self.synchronous_commit)
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

impl Drop for StoreConnect {
    fn drop(&mut self) {
        if let Some(pw) = self.password.take() {
            wipe::text(pw);
        }
    }
}

/// Refuses `Exists` if another Cloudflare Store in `home` already holds `binding`.
pub fn unclaimed_by_others(home: &Path, name: &str, binding: &[u8]) -> Result<()> {
    for record in crate::admin::record::store::stores(home)? {
        if record.name() == name || record.kind()? != StoreKind::Cloudflare {
            continue;
        }
        if record.binding() == Some(binding) {
            return Err(refused(
                "Exists",
                format!(
                    "Store {} connects the same Cloudflare Store (its binding is the same)",
                    record.name()
                ),
            ));
        }
    }
    Ok(())
}

/// This computer's last recorded reach of Cloudflare Store `record`.
pub fn reach(record: &StoreRecord) -> SdkValue {
    let seen = record
        .home()
        .map(|home| crate::admin::status::observed::read(home, record.name()));
    seen.and_then(|seen| seen.here).unwrap_or_default()
}

/// Attached machines of Cloudflare Store `record` (`rows = true` for `store.get`).
pub fn machines(record: &StoreRecord, rows: bool) -> SdkValue {
    let attached = record.attached();
    if !rows {
        return SdkValue::List(attached.iter().map(SdkValue::text).collect());
    }
    let seen = record
        .home()
        .map(|home| crate::admin::status::observed::read(home, record.name()))
        .unwrap_or_default();
    let list = attached.into_iter().map(|machine| {
        let reach = seen.of(&machine);
        SdkValue::map([
            ("machine", SdkValue::text(machine)),
            (
                "reached",
                crate::admin::status::observed::reached(reach.as_ref()),
            ),
            ("reach", reach.unwrap_or_default()),
        ])
    });
    SdkValue::List(list.collect())
}

/// `(password_saved, password_changed_at)` for `store.get`.
pub fn password_changed(record: &StoreRecord) -> (bool, SdkValue) {
    let saved = record
        .home()
        .and_then(|home| login::read(home, record.name()).ok().flatten());
    let at = saved.as_ref().and_then(|s| s.changed_ms);
    (saved.is_some(), crate::admin::status::get::at(at))
}

/// `store.connect` answer shape matching `calls.json` `store.connect` form.
pub fn answer(record: &StoreRecord, outcome: &str, projects: Option<&[String]>) -> SdkValue {
    answer_with_branches(record, outcome, projects, None)
}

/// `store.connect` answer shape including per-project live branch names.
pub fn answer_with_branches(
    record: &StoreRecord,
    outcome: &str,
    projects: Option<&[String]>,
    branches: Option<&BTreeMap<String, Vec<String>>>,
) -> SdkValue {
    let (names, count) = match projects {
        Some(found) => layerfs_home::reply::values::shown_names(found),
        None => (SdkValue::Null, SdkValue::Null),
    };
    let branches_value = match branches {
        Some(map) => SdkValue::Map(
            map.iter()
                .map(|(project, list)| {
                    (
                        project.clone(),
                        SdkValue::List(list.iter().map(SdkValue::text).collect()),
                    )
                })
                .collect(),
        ),
        None => SdkValue::Null,
    };
    let text = |key: &str| record.text(key).map_or(SdkValue::Null, SdkValue::text);
    SdkValue::map([
        ("ok", SdkValue::Bool(true)),
        ("projects", names),
        ("projects_count", count),
        ("branches", branches_value),
        ("outcome", SdkValue::text(outcome)),
        ("store", SdkValue::text(record.name())),
        ("engine", SdkValue::text("cloudflare")),
        ("url", text("url")),
        ("user", text("user")),
        ("synchronous_commit", SdkValue::Null),
        ("machines", machines(record, false)),
    ])
}

/// Dry-run answer shape matching `calls.json`.
pub fn tested(store: &str, url: &str, here: SdkValue, machines: Vec<SdkValue>) -> SdkValue {
    let passed = |row: &SdkValue| row.get("ok") == Some(&SdkValue::Bool(true));
    let ok = passed(&here) && machines.iter().all(passed);
    SdkValue::map([
        ("ok", SdkValue::Bool(ok)),
        ("outcome", SdkValue::text("tested")),
        ("store", SdkValue::text(store)),
        ("engine", SdkValue::text("cloudflare")),
        ("url", SdkValue::text(url)),
        ("here", here),
        ("machines", SdkValue::List(machines)),
    ])
}

fn refuse_sync_commit(request: &StoreConnect) -> Result<()> {
    if request.synchronous_commit.is_some() {
        return Err(refused(
            "InvalidInput",
            "synchronous_commit applies only to postgresql Stores",
        ));
    }
    Ok(())
}

fn refuse_url(store: &str, url: &str, new: bool) -> Result<()> {
    address::scheme(url)?;
    let login_hint = if new || address::holds_login(url) {
        " --user <r2_access_key_id> --password-stdin"
    } else {
        ""
    };
    let fix = format!(
        "layerfs store connect {} <url>{login_hint}",
        shell_word(store)
    );
    address::refuse_login(url).map_err(|r| with_fix(r, fix))
}

fn given<'a>(value: Option<&'a str>, what: &str) -> Result<Option<&'a str>> {
    match value {
        Some("") => Err(refused("InvalidInput", format!("the {what} is empty"))),
        Some(v) if what != "password" && v.chars().any(|c| c.is_ascii_control()) => Err(refused(
            "InvalidInput",
            format!("the {what} must not contain control characters"),
        )),
        other => Ok(other),
    }
}

/// Prepared update to an existing Cloudflare Store.
pub struct Update {
    record: StoreRecord,
    trial: StoreRecord,
    probe: CloudflareSelection,
    parsed: ParsedAddress,
    user: String,
    new_credentials: Option<(String, String)>,
    redials: bool,
    here: Result<SdkValue>,
}

impl Update {
    /// Result of probing from this host.
    pub fn here(&self) -> &Result<SdkValue> {
        &self.here
    }

    /// The Store's record with the proposed new connection fields applied (unsaved).
    pub fn trial(&self) -> &StoreRecord {
        &self.trial
    }

    /// The selection built from the proposed connection fields and credentials.
    pub fn probe(&self) -> &CloudflareSelection {
        &self.probe
    }

    /// Whether the URL, `--user`, or credentials changed relative to the saved record.
    pub fn redials(&self) -> bool {
        self.redials
    }
}

impl Drop for Update {
    fn drop(&mut self) {
        if let Some((wt, r2s)) = self.new_credentials.take() {
            wipe::text(wt);
            wipe::text(r2s);
        }
    }
}

impl Update {
    /// Applies and persists the validated update under locks.
    pub fn save(mut self, home_dir: &Path, request: &StoreConnect) -> Outcome {
        let name = request.store.as_str();
        let here = std::mem::replace(&mut self.here, Ok(SdkValue::Null));
        let reach = crate::admin::status::observed::Reach::of(&Ok(here?));
        let home_lock = layerfs_home::lock::home::take(home_dir)?;
        let store_lock = crate::admin::record::store::lock(home_dir, name)?;
        let binding = self.record.binding();
        let current = StoreRecord::read(home_dir, name)?.filter(|r| r.binding() == binding);
        let Some(current) = current else {
            return Err(refused(
                "Conflict",
                format!("Store {name} changed while its connection was checked; connect it again"),
            ));
        };
        let old_store_key = current.text("store_key").map(str::to_owned);
        current.unblocked()?;
        crate::admin::open::close::close(&current.cloudflare_key(home_dir, name))?;
        probe_cache::invalidate(&self.probe.cache_dir, &self.probe.store_key);
        if let Some(old_key) = old_store_key.as_deref() {
            probe_cache::invalidate(&self.probe.cache_dir, old_key);
        }
        let current = current
            .with("url", SdkValue::text(&request.url))
            .with("user", SdkValue::text(&self.user))
            .with("worker_url", SdkValue::text(&self.parsed.worker_url))
            .with("store_key", SdkValue::text(&self.parsed.store_key))
            .with("r2_endpoint", SdkValue::text(&self.parsed.r2_endpoint))
            .with("r2_bucket", SdkValue::text(&self.parsed.r2_bucket))
            .with("r2_prefix", SdkValue::text(&self.parsed.r2_prefix))
            .with("r2_region", SdkValue::text(&self.parsed.r2_region))
            .with_new_login_revision()?;

        let mut before = None;
        if let Some((wt, r2s)) = self.new_credentials.as_ref() {
            let kept = login::kept(home_dir, name)?;
            if let Err(refusal) = login::save(home_dir, name, wt, r2s) {
                if let Some(kept) = kept {
                    wipe::value(kept);
                }
                return Err(refusal);
            }
            before = Some(kept);
        }
        let written = current.write(home_dir);
        let put = match (&written, &before) {
            (Err(_), Some(kept)) => login::put_back(home_dir, name, kept.as_ref()),
            _ => Ok(()),
        };
        if let Some(Some(kept)) = before {
            wipe::value(kept);
        }
        if let Err(mut refusal) = written {
            if let Err(back) = put {
                refusal.message = format!(
                    "{}; the credentials it replaced could not be put back either ({})",
                    refusal.message, back.message
                );
            }
            return Err(refusal);
        }
        drop((store_lock, home_lock));
        crate::admin::status::observed::record(home_dir, name, None, &reach);
        Ok(answer(&current, "updated", None))
    }
}

/// Checks if `request.store` is an existing Cloudflare Store and prepares an update,
/// or returns `None` when no Store of that name exists yet.
pub fn prepare(home_dir: &Path, request: &StoreConnect) -> Result<Option<Update>> {
    let name = request.store.as_str();
    let Some(record) = StoreRecord::read(home_dir, name)? else {
        return Ok(None);
    };
    match record.kind()? {
        StoreKind::Cloudflare => {}
        StoreKind::Sqlite => {
            return Err(refused(
                "Exists",
                format!("a sqlite Store named {name} exists"),
            ));
        }
        StoreKind::Postgresql => {
            return Err(refused(
                "Exists",
                format!("a postgresql Store named {name} exists"),
            ));
        }
    }
    refuse_sync_commit(request)?;
    refuse_url(name, &request.url, false)?;
    let parsed = address::parse(&request.url, name)?;
    let user = match given(request.user.as_deref(), "user")? {
        Some(u) => u.to_owned(),
        None => record
            .text("user")
            .ok_or_else(|| {
                with_fix(
                    refused(
                        "InvalidInput",
                        format!("Store {name} has no saved --user (R2 access key ID)"),
                    ),
                    login::password_fix(&record),
                )
            })?
            .to_owned(),
    };
    let (worker_token, r2_secret_key, new_credentials) =
        match given(request.password.as_deref(), "password")? {
            Some(raw) => {
                let (wt, r2s) = login::parse_password_stdin(raw)?;
                (wt.clone(), r2s.clone(), Some((wt, r2s)))
            }
            None => {
                let saved = login::read(home_dir, name)?.ok_or_else(|| {
                    with_fix(
                        refused(
                            "InvalidInput",
                            format!(
                                "Store {name}'s credentials are not saved; pass --password-stdin"
                            ),
                        ),
                        login::password_fix(&record),
                    )
                })?;
                (
                    saved.worker_token().to_owned(),
                    saved.r2_secret_key().to_owned(),
                    None,
                )
            }
        };
    let cache = open::cache_dir(Some(home_dir))?;
    let probe = open::selection_from_parts(
        &parsed,
        &user,
        &worker_token,
        &r2_secret_key,
        cache,
        DEFAULT_CONNECT_TIMEOUT,
    );
    let redials = new_credentials.is_some()
        || record.text("url") != Some(request.url.as_str())
        || record.text("user") != Some(user.as_str());
    let trial = record
        .clone()
        .with("url", SdkValue::text(&request.url))
        .with("user", SdkValue::text(&user))
        .with("worker_url", SdkValue::text(&parsed.worker_url))
        .with("store_key", SdkValue::text(&parsed.store_key))
        .with("r2_endpoint", SdkValue::text(&parsed.r2_endpoint))
        .with("r2_bucket", SdkValue::text(&parsed.r2_bucket))
        .with("r2_prefix", SdkValue::text(&parsed.r2_prefix))
        .with("r2_region", SdkValue::text(&parsed.r2_region));
    let here = check::check(&record, &probe);
    Ok(Some(Update {
        record,
        trial,
        probe,
        parsed,
        user,
        new_credentials,
        redials,
        here,
    }))
}

/// Runs `store.connect` for a Cloudflare Store (new connect or update), checking attached machines.
pub fn connect_or_update(home_dir: &Path, request: &StoreConnect) -> Outcome {
    let mut sink = |_| {};
    let mut events = layerfs_home::reply::events::Events::new(&mut sink);
    reach::connect_with(home_dir, &mut events, request, &|_home, _machine, r| r)
}

/// Connects a new Cloudflare Store `request.store` in `home_dir`.
pub fn connect(home_dir: &Path, request: &StoreConnect) -> Outcome {
    let name = request.store.as_str();
    let given_url = request.url.as_str();
    refuse_sync_commit(request)?;
    refuse_url(name, given_url, true)?;
    let parsed = address::parse(given_url, name)?;

    let needs = |what: &str| {
        refused(
            "InvalidInput",
            format!(
                "connecting Store {name} needs its credentials: --user <r2_access_key_id> --password-stdin (no {what} was given)"
            ),
        )
    };
    let user = given(request.user.as_deref(), "user")?.ok_or_else(|| needs("user"))?;
    let raw_pw =
        given(request.password.as_deref(), "password")?.ok_or_else(|| needs("password"))?;
    let (worker_token, r2_secret_key) = login::parse_password_stdin(raw_pw)?;
    if paths::store_record(home_dir, name).exists() {
        return Err(refused("Exists", format!("a Store named {name} exists")));
    }

    let cache = open::cache_dir(Some(home_dir))?;
    let probe = open::selection_from_parts(
        &parsed,
        user,
        &worker_token,
        &r2_secret_key,
        cache,
        DEFAULT_CONNECT_TIMEOUT,
    );
    let checked = check::first_with_open(&probe);
    if request.dry_run {
        let here = match checked {
            Ok((answer, Some(discovered))) => {
                unclaimed_by_others(home_dir, name, &discovered.binding)?;
                check::tested(&Ok(answer))
            }
            Ok((answer, None)) => {
                with_field(check::tested(&Ok(answer)), "empty", SdkValue::Bool(true))
            }
            Err(refusal) => check::tested(&Err(refusal)),
        };
        return Ok(tested(name, given_url, here, Vec::new()));
    }

    let (checked_reach, found_store) = checked?;
    let fresh = Identity {
        kind: crate::admin::record::identity::Kind::Cloudflare,
        binding: layerfs_home::record::token::random()?.to_vec(),
        cursor_key: layerfs_home::record::token::random()?,
    };
    let server_version = checked_reach
        .get_text("server_version")
        .unwrap_or("cloudflare/1")
        .to_owned();
    let probe_latency_ms = checked_reach.get_int("latency_ms").unwrap_or(0);
    let (binding, open_reply_json, catalog_version, prelisted) = match found_store {
        Some(discovered) => (
            discovered.binding,
            discovered.open_reply_json,
            discovered.catalog,
            None,
        ),
        None => {
            let (binding, prelisted) = init_do(&probe, &fresh)?;
            let cid = CatalogId::derive(&binding)
                .map_err(|e| refused("Failed", format!("invalid catalog id: {e}")))?;
            let catalog = probe_cache::ProbeCatalogVersion {
                catalog_id: hex(&cid.to_bytes()),
                incarnation: 1,
                schema_version: 1,
                r2_prefix: probe.r2.prefix.trim_matches('/').to_owned(),
            };
            (binding, None, catalog, prelisted)
        }
    };

    let reach = crate::admin::status::observed::Reach::of(&Ok(checked_reach));
    unclaimed_by_others(home_dir, name, &binding)?;

    let mut record = StoreRecord::cloudflare_connected(name, given_url, user, &parsed)
        .in_home(home_dir)
        .with("binding", SdkValue::Bytes(binding.clone()))
        .with("cursor", SdkValue::Bytes(fresh.cursor_key.to_vec()))
        .with_new_login_revision()?;

    let (listed, branches) = match prelisted {
        Some(items) => items,
        None => list_remote_projects(home_dir, name, &record, &probe, open_reply_json.as_deref())?,
    };
    let _lock = layerfs_home::lock::home::take(home_dir)?;
    if paths::store_record(home_dir, name).exists() {
        return Err(refused("Exists", format!("a Store named {name} exists")));
    }
    unclaimed_by_others(home_dir, name, &binding)?;
    crate::admin::record::store::unrecorded(
        home_dir,
        name,
        &format!("Store {name} was not recorded: remove that folder, then connect it again"),
    )?;
    let directory = paths::store_dir(home_dir, name);
    disk::private_dir(&directory)?;
    login::save(home_dir, name, &worker_token, &r2_secret_key)?;
    if let Err(mut refusal) = record.write(home_dir) {
        if let Err(back) = login::forget(home_dir, name) {
            refusal.message = format!(
                "{}; its saved credentials could not be removed either ({})",
                refusal.message, back.message
            );
        }
        return Err(refusal);
    }

    let names = record_projects(home_dir, name, &listed)?;
    record = StoreRecord::of(home_dir, name)?;
    probe_cache::store(
        &record,
        &probe,
        &binding,
        &catalog_version,
        &server_version,
        probe_latency_ms,
    );
    crate::admin::status::observed::record(home_dir, name, None, &reach);
    Ok(answer_with_branches(
        &record,
        "connected",
        Some(&names),
        Some(&branches),
    ))
}

fn collect_live_branches(
    history: &dyn HistoryCatalog,
    projects: &[crate::data::project::frame::ListedProject],
) -> layerfs_history::HistoryResult<BTreeMap<String, Vec<String>>> {
    let mut map = BTreeMap::new();
    for project in projects {
        let mut names = Vec::new();
        let mut cursor = None;
        loop {
            let page = history.branches(project.stack, &Page { cursor, limit: 128 })?;
            for branch in page.records {
                names.push(branch.name.as_str().to_owned());
            }
            match page.continuation {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        names.sort();
        map.insert(project.name.clone(), names);
    }
    Ok(map)
}

pub(super) type ListedProjectsWithBranches = (
    Vec<crate::data::project::frame::ListedProject>,
    BTreeMap<String, Vec<String>>,
);

pub(super) fn init_do(
    probe: &CloudflareSelection,
    identity: &Identity,
) -> Result<(Vec<u8>, Option<ListedProjectsWithBranches>)> {
    let mut init_probe = probe.clone();
    init_probe.prefetch_max_packs = 0;
    let handles = CloudflareHandles::create(
        &init_probe,
        StoragePolicy::frozen_default(),
        &HistoryCatalogConfig {
            binding_key: identity.binding.clone(),
            cursor_key: identity.cursor_key,
            incarnation: 1,
        },
    );
    match handles {
        Ok(h) => {
            let listed = layerfs_project::store::projects(&h.history)
                .map(|stacks| {
                    stacks
                        .into_iter()
                        .map(|stack| crate::data::project::frame::ListedProject {
                            name: stack.name.as_str().to_owned(),
                            stack: stack.id,
                            head: Some(layerfs_protocol::sdk::node_text(
                                layerfs_history::NodeId::Layer(stack.head_layer),
                            )),
                            size: None,
                        })
                        .collect::<Vec<_>>()
                })
                .map_err(|err| {
                    refused(
                        "Failed",
                        format!("failed listing Cloudflare projects: {err}"),
                    )
                })
                .and_then(|projects| {
                    let branches = collect_live_branches(&h.history, &projects).map_err(|err| {
                        refused(
                            "Failed",
                            format!("failed listing Cloudflare branches: {err}"),
                        )
                    })?;
                    Ok((projects, branches))
                });
            h.close();
            Ok((identity.binding.clone(), Some(listed?)))
        }
        Err(PersistenceError::Refused { status })
            if status.contains("already_initialized") || status.contains("already initialized") =>
        {
            let binding = open::read_binding(probe)
                .map_err(|r| check::at_step(r, ConnectionStep::Identity))?;
            Ok((binding, None))
        }
        Err(err) => Err(check::at_step(
            refused(
                "Failed",
                format!(
                    "the Cloudflare Store could not be initialized: {}",
                    crate::words::persistence(&err)
                ),
            ),
            ConnectionStep::Schema,
        )),
    }
}

fn list_remote_projects(
    home_dir: &Path,
    name: &str,
    record: &StoreRecord,
    probe: &CloudflareSelection,
    open_reply_json: Option<&str>,
) -> Result<ListedProjectsWithBranches> {
    let mut read_probe = probe.clone();
    read_probe.prefetch_max_packs = 0;
    let identity = crate::admin::record::identity::identity_in(record)?;
    let open_args = OpenArgs::cloudflare_dialled(home_dir, name, record, &read_probe);
    let service = match open_reply_json {
        Some(json) => open::open_cloudflare_read_from_open_json(&open_args, &identity, json)?,
        None => open::open_cloudflare_read_args(&open_args, &identity)?,
    };
    let listed = listing::listed(&service, false)?;
    let branches = service
        .store
        .published(|history| collect_live_branches(history, &listed))
        .map_err(layerfs_store_service::lookup::published)?;
    drop(service);
    Ok((listed, branches))
}

fn record_projects(
    home_dir: &Path,
    store: &str,
    items: &[crate::data::project::frame::ListedProject],
) -> Result<Vec<String>> {
    let mut names = Vec::with_capacity(items.len());
    for project in items {
        let stack = SdkValue::text(hex(&project.stack.to_bytes()));
        ProjectRecord::found(store, &project.name, stack).write(home_dir)?;
        names.push(project.name.clone());
    }
    Ok(names)
}

/// Disconnects Cloudflare Store `name` locally (leaving DO + R2 intact).
pub fn disconnect(home_dir: &Path, name: &StoreName, related: Related) -> Outcome {
    if StoreRecord::read(home_dir, name)?.is_some_and(|record| record.store_ref().is_err()) {
        crate::admin::record::store::forget_unread(home_dir, name, related)?;
        login::forget(home_dir, name)?;
        return Ok(disconnected(name));
    }
    let lock = layerfs_home::lock::home::take(home_dir)?;
    let store = crate::admin::record::store::lock(home_dir, name)?;
    let record = StoreRecord::read(home_dir, name)?
        .ok_or_else(|| refused("NotFound", format!("no Store named {name}")))?;
    if record.kind()? != StoreKind::Cloudflare {
        return Err(refused(
            "InvalidInput",
            format!("Store {name} is not a Cloudflare Store"),
        ));
    }
    (related.store_idle)(home_dir, name)?;
    crate::admin::open::close::close(&record.cloudflare_key(home_dir, name))?;
    if let (Ok(cache_dir), Some(store_key)) =
        (open::cache_dir(Some(home_dir)), record.text("store_key"))
    {
        probe_cache::invalidate(&cache_dir, store_key);
    }
    crate::data::project::export::sweep_dead_staging(home_dir, name, record.binding());
    std::fs::remove_dir_all(paths::store_dir(home_dir, name)).map_err(failed)?;
    login::forget(home_dir, name)?;
    layerfs_home::record::generation::moved(home_dir);
    drop((store, lock));
    Ok(disconnected(name))
}

/// `store.disconnect` answer shape.
pub fn disconnected(store: &str) -> SdkValue {
    SdkValue::map([
        ("ok", SdkValue::Bool(true)),
        ("outcome", SdkValue::text("disconnected")),
        ("store", SdkValue::text(store)),
    ])
}

/// `store get --with live` status for a Cloudflare Store.
pub fn status(home: &Path, record: &StoreRecord) -> SdkValue {
    match reach::reach_here(home, record, DEFAULT_CONNECT_TIMEOUT) {
        Ok(reach) => SdkValue::map([
            ("reachable", SdkValue::Bool(true)),
            (
                "server_version",
                reach.get("server_version").cloned().unwrap_or_default(),
            ),
            (
                "latency_ms",
                reach.get("latency_ms").cloned().unwrap_or_default(),
            ),
        ]),
        Err(refusal) => SdkValue::map([("unavailable", SdkValue::Text(refusal.message))]),
    }
}
