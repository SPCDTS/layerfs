//! Cloudflare Store reachability checks from this host or a target machine.
use super::{check, connect, open};
use crate::admin::record::store::StoreRecord;
use crate::admin::route::executor::{self, Executor};
use layerfs_home::reply::events::Events;
use layerfs_home::reply::outcome::{refused, shell_word, with_fix, with_next, Outcome};
use layerfs_machine::route::Unreached;
use layerfs_persistence::diagnostic::ConnectionStep;
use layerfs_persistence::CloudflareSelection;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use std::path::Path;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Default timeout for a machine reach check.
pub const REACH_TIMEOUT: Duration = Duration::from_secs(10);

/// Checks reachability of Cloudflare Store `record` from this host using its saved
/// URL and credentials, within `timeout`.
pub fn reach_here(home: &Path, record: &StoreRecord, timeout: Duration) -> Result<SdkValue> {
    let selection = open::selection(home, record)?;
    check::check_before(record, &selection, Instant::now() + timeout)
}

/// Checks whether a machine `machine` can reach the Cloudflare Store's URL
/// (verifying loopback rules via `layerfs-machine` when the `machine` feature is enabled),
/// returning any `loopback_hint` alongside the selection to probe.
pub fn dialled(
    home: &Path,
    machine: &str,
    record: &StoreRecord,
) -> Result<Result<(CloudflareSelection, Option<String>)>> {
    dialled_with(home, machine, record, None)
}

/// Like [`dialled`], using `override_selection` when checking an unsaved update.
pub fn dialled_with(
    home: &Path,
    machine: &str,
    record: &StoreRecord,
    override_selection: Option<&CloudflareSelection>,
) -> Result<Result<(CloudflareSelection, Option<String>)>> {
    let url = record.text("url").ok_or_else(|| {
        refused(
            "Failed",
            format!("Cloudflare Store {}'s record has no url", record.name()),
        )
    })?;
    #[cfg(feature = "machine")]
    let hint = {
        let spec =
            layerfs_machine::machine_spec(home, &layerfs_machine::machine_of(home, machine)?)?;
        let store = record.name();
        let hint = layerfs_machine::platform::loopback_hint(&spec, store, url);
        if let Err(error) = layerfs_machine::platform::reach(&spec, store, url) {
            return Ok(Err(layerfs_machine::machine_refusal(error)));
        }
        hint
    };
    #[cfg(not(feature = "machine"))]
    let hint = {
        let _ = (machine, url);
        None
    };
    let selection = match override_selection {
        Some(sel) => sel.clone(),
        None => open::selection(home, record)?,
    };
    Ok(Ok((selection, hint)))
}

fn on_machine(refusal: SdkRefusal, machine: &str) -> SdkRefusal {
    with_next(refusal, "machine", SdkValue::text(machine))
}

fn not_checked() -> SdkValue {
    SdkValue::map([
        ("ok", SdkValue::Null),
        (
            "message",
            SdkValue::text("not checked: this computer's check failed first"),
        ),
    ])
}

fn cut_off(store: &str, failed: &[(&str, &SdkRefusal)]) -> SdkRefusal {
    let names: Vec<_> = failed.iter().map(|(machine, _)| *machine).collect();
    let message = format!(
        "the new connection of Cloudflare Store {store} does not reach attached machine(s) {}; nothing was saved",
        names.join(", ")
    );
    let rows = failed.iter().map(|(machine, refusal)| {
        SdkValue::map([
            ("machine", SdkValue::text(*machine)),
            ("ok", SdkValue::Bool(false)),
            ("step", SdkValue::opt_text(check::step_of(refusal))),
            ("message", SdkValue::text(&refusal.message)),
        ])
    });
    let refusal = with_next(
        refused("Conflict", message),
        "machines",
        SdkValue::List(rows.collect()),
    );
    let first = names.first().copied().unwrap_or_default();
    with_fix(
        refusal,
        format!(
            "layerfs store detach {} --machine {}",
            shell_word(store),
            shell_word(first)
        ),
    )
}

fn from_machine(
    refusal: SdkRefusal,
    (store, machine, host): (&str, &str, &str),
    hint: Option<&str>,
) -> SdkRefusal {
    let step = check::step_of(&refusal).map(str::to_owned);
    let message = refusal.message;
    let made = match refusal.code.as_str() {
        "InvalidInput" if message.contains("no operation store.reach") => {
            return refused(
                "Unsupported",
                format!(
                    "machine {machine}'s worker predates this check; `layerfs machine stop {machine}` and `layerfs machine start {machine}` update it"
                ),
            )
        }
        "Unavailable" if !message.starts_with(check::ANOTHER_STORE) => {
            let hint = hint
                .filter(|_| open::not_connected(&message))
                .map(|hint| format!("; {hint}"))
                .unwrap_or_default();
            refused(
                "Unavailable",
                format!(
                    "machine {machine} cannot reach Cloudflare Store {store}'s server at {host}: {message}{hint}"
                ),
            )
        }
        code => refused(
            code,
            format!("machine {machine}, Cloudflare Store {store} at {host}: {message}"),
        ),
    };
    match step {
        Some(step) => with_next(made, check::STEP, SdkValue::text(step)),
        None => made,
    }
}

/// Checks reachability of a Cloudflare Store from `machine` (in-process or via worker `store.reach`).
pub fn check_from(
    home: &Path,
    events: &mut Events<'_>,
    record: &StoreRecord,
    machine: &str,
    override_selection: Option<&CloudflareSelection>,
    nameless_fix: &dyn Fn(&Path, &str, SdkRefusal) -> SdkRefusal,
    deadline: Option<Instant>,
) -> (Option<String>, std::result::Result<SdkValue, SdkRefusal>) {
    check_from_with_cache(
        home,
        events,
        record,
        machine,
        override_selection,
        nameless_fix,
        deadline,
        false,
    )
}

/// Checks reachability of a Cloudflare Store from `machine`, optionally reusing
/// a valid short-lived local probe cache for local execution when `allow_cache` is true.
pub fn check_from_with_cache(
    home: &Path,
    events: &mut Events<'_>,
    record: &StoreRecord,
    machine: &str,
    override_selection: Option<&CloudflareSelection>,
    nameless_fix: &dyn Fn(&Path, &str, SdkRefusal) -> SdkRefusal,
    deadline: Option<Instant>,
    allow_cache: bool,
) -> (Option<String>, std::result::Result<SdkValue, SdkRefusal>) {
    let configuration = |refusal| check::at_step(refusal, ConnectionStep::Configuration);
    let (selection, hint) = match dialled_with(home, machine, record, override_selection) {
        Ok(Ok(reached)) => reached,
        Ok(Err(refusal)) => {
            return (
                None,
                Err(on_machine(
                    configuration(nameless_fix(home, machine, refusal)),
                    machine,
                )),
            )
        }
        Err(refusal) => {
            return (
                None,
                Err(on_machine(nameless_fix(home, machine, refusal), machine)),
            )
        }
    };
    let host = selection
        .worker_url
        .split_once("://")
        .map(|(_, r)| r.split(['/', '?']).next().unwrap_or(""))
        .unwrap_or("")
        .to_owned();
    let executor = match executor::on_machine(home, machine) {
        Ok(executor) => executor,
        Err(refusal) => return (Some(host), Err(refusal)),
    };
    let checked = match executor {
        Executor::Local => {
            let effective_deadline =
                deadline.unwrap_or_else(|| Instant::now() + selection.io_timeout);
            check::check_before_with_options(
                record,
                &selection,
                effective_deadline,
                allow_cache && override_selection.is_none(),
            )
        }
        Executor::Worker(mut worker) => {
            let request = SdkValue::map([
                ("store", SdkValue::text(record.name())),
                ("store_record", record.to_record().clone()),
                ("cloudflare", open::encode_selection(&selection)),
            ]);
            if let Some(deadline) = deadline {
                let ms = deadline.saturating_duration_since(Instant::now()).as_millis();
                let request = layerfs_home::disk::with_field(
                    request,
                    "timeout_ms",
                    SdkValue::Int(i64::try_from(ms).unwrap_or(i64::MAX).max(1)),
                );
                let mut sink = |event| {
                    events.event(event);
                    Ok(())
                };
                let checked = worker.diagnose_before(
                    layerfs_machine::route::DiagnosticOperation::StoreReach,
                    request,
                    deadline,
                    &mut sink,
                );
                return (Some(host), checked);
            }
            let mut sink = |event| events.event(event);
            match worker.attempt("store.reach", request, &mut sink) {
                Ok(outcome) => outcome,
                Err(Unreached(refusal)) => return (Some(host), Err(refusal)),
            }
        }
    };
    let checked = checked
        .map_err(|refusal| from_machine(refusal, (record.name(), machine, &host), hint.as_deref()))
        .map_err(|refusal| on_machine(refusal, machine));
    (Some(host), checked)
}

/// Runs `store.reach` inside a worker for a Cloudflare Store.
pub fn reach_in_worker(record: &StoreRecord, args: &SdkValue) -> Outcome {
    let selection = args
        .get("cloudflare")
        .ok_or_else(|| {
            refused(
                "InvalidInput",
                "store.reach carries the resolved cloudflare value",
            )
        })
        .and_then(open::decode_selection)?;
    match args.get_int("timeout_ms") {
        Some(ms) => {
            let limit = Duration::from_millis(ms.clamp(1, 5_000) as u64);
            check::check_before(record, &selection, Instant::now() + limit)
        }
        None => check::check(record, &selection),
    }
}

/// Runs `store.connect` for a Cloudflare Store (new connect or update), checking
/// attached machines on `--dry-run` and on credential/address updates.
pub fn connect_with(
    home: &Path,
    events: &mut Events<'_>,
    request: &connect::StoreConnect,
    nameless_fix: &dyn Fn(&Path, &str, SdkRefusal) -> SdkRefusal,
) -> Outcome {
    let Some(update) = connect::prepare(home, request)? else {
        return connect::connect(home, request);
    };
    if !request.dry_run {
        if let Err(refusal) = update.here() {
            return Err(refusal.clone());
        }
    }
    let machines = update.trial().attached();
    let mut checked = Vec::new();
    if update.here().is_ok() && (request.dry_run || update.redials()) {
        for machine in &machines {
            let seen = check_from(
                home,
                events,
                update.trial(),
                machine,
                Some(update.probe()),
                nameless_fix,
                None,
            )
            .1;
            checked.push((machine.as_str(), seen));
        }
    }
    let name = request.store.as_str();
    if request.dry_run {
        let row = |machine: &str, tested: SdkValue| {
            let mut fields = vec![("machine".to_owned(), SdkValue::text(machine))];
            if let SdkValue::Map(tested) = tested {
                fields.extend(tested);
            }
            SdkValue::Map(fields)
        };
        let rows = match update.here().is_ok() {
            true => checked
                .iter()
                .map(|(machine, seen)| row(machine, check::tested(seen)))
                .collect(),
            false => machines
                .iter()
                .map(|machine| row(machine, not_checked()))
                .collect(),
        };
        let here = check::tested(update.here());
        return Ok(connect::tested(name, &request.url, here, rows));
    }
    let failed: Vec<_> = checked
        .iter()
        .filter_map(|(machine, seen)| seen.as_ref().err().map(|refusal| (*machine, refusal)))
        .collect();
    if !failed.is_empty() {
        return Err(cut_off(name, &failed));
    }
    update.save(home, request)
}
