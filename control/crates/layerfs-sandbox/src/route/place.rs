//! Placement (records layout 4, D3): the daemon a mount from a Store uses
//! in the Sandbox it names, on the side that runs that Sandbox, inside the
//! one mount request (no separate operation, no window between them). A
//! Sandbox runs at most one daemon per Store (D9). What the recorded daemon
//! of the call's Store (`host.store`) is comes from one look at its
//! recorded endpoint (one-root §3.4a, `discovery::answer`):
//!
//! - gone (a definitive answer: nothing listens there, or another daemon
//!   answers; or no answer and its recorded process is proven gone): its
//!   Workspaces are closed (`serve::reclaim_daemon`: records removed,
//!   overlays discarded, whatever they hold) and another is started;
//! - busy (no answer in time, or the connection closed before a Hello
//!   answered): never gone. The mount is refused `Busy`, naming the daemon
//!   and its Workspaces ([`no_answer`]); `force` ends it with them;
//! - it answers: it is used, except in the host environment when it runs
//!   another build than the daemon this call starts (one-root §3.4: the
//!   sha256 of the executable `deploy.daemon` names, [`runs`]). Such a
//!   daemon serving Workspaces refuses the mount `Busy`, naming them, and
//!   `force` ends it with them; one serving none is ended.
//!
//! Then that Store's daemon is started once in the Sandbox's environment,
//! holding at most K Workspaces. Run under the Sandbox folder's guard,
//! which the mount holds.
use crate::lifecycle::registry::{self, SandboxState};
use crate::route::daemon::channel::pool::{Heard, ANSWER_WAIT};
use crate::route::machine::Host;
use layerfs_protocol::daemon::DaemonBuild;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use std::sync::Arc;

/// The daemon of the call's Store in the Sandbox it names, started there
/// holding at most `workspaces` Workspaces when none answers; with whether
/// this placement started it. `force` ends a daemon that gave no answer in
/// time, or a host daemon of another build that serves Workspaces, closing
/// them (`workspace mount --force`). A
/// Sandbox whose environment is gone is its `NoSuchSandbox`; a daemon that
/// does not start is its start's refusal.
pub fn place(
    host: &Host,
    workspaces: u32,
    force: bool,
) -> Result<(Arc<SandboxState>, bool), SdkRefusal> {
    let env = registry::environment(host)?;
    let directory = crate::record::discovery::sandbox_dir(host)?;
    let heard = crate::record::discovery::answer(&directory, &host.store, ANSWER_WAIT)?;
    match heard {
        // no daemon of that Store recorded
        None => {}
        // gone: its Workspaces are closed before another starts
        Some(Heard::Gone(_)) => crate::lifecycle::serve::reclaim_daemon(host, &host.store)?,
        // busy, never gone: only `force` ends it, closing its Workspaces
        Some(Heard::Busy(why)) => {
            if !force {
                return Err(no_answer(&directory, &host.store, &why));
            }
            crate::lifecycle::serve::reclaim_daemon(host, &host.store)?;
        }
        Some(heard) => match another_build(host, &heard) {
            None => match registry::daemon_live(host, &host.store) {
                Ok(state) => return Ok((state, false)),
                // it ended between the two looks
                Err(gone) if gone.detail.get_bool("containerGone") => {
                    crate::lifecycle::serve::reclaim_daemon(host, &host.store)?;
                }
                Err(refusal) => return Err(refusal),
            },
            Some(build) => {
                let serving = served(&directory, &host.store)?;
                if !serving.is_empty() && !force {
                    return Err(busy(&host.store, &serving, &build));
                }
                crate::lifecycle::serve::reclaim_daemon(host, &host.store)?;
            }
        },
    }
    let store = crate::lifecycle::serve::opened(host)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        crate::lifecycle::boot::start_daemon(host, env, store, workspaces)
            .map(|state| (state, true))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        drop((env, store, workspaces));
        Err(layerfs_home::reply::outcome::refused(
            "Unsupported",
            "a Sandbox runs on Linux (namespaces) or macOS (native)",
        ))
    }
}

/// The build in words of the host daemon that answered `heard`, when it is
/// not the daemon this call would start (`deploy.daemon`, [`runs`]): one
/// that answered in a form this build cannot read (an earlier build's
/// Hello) is another build. `None` for its own build, and for any daemon
/// outside the host environment (a Sandbox's daemon comes from its own
/// worker's bundle).
fn another_build(host: &Host, heard: &Heard) -> Option<String> {
    if !crate::record::built_ins::is_host(host.sandbox().ok()?) {
        return None;
    }
    let ours = host.deploy().and_then(|deploy| deploy.daemon.as_deref());
    let build = match heard {
        Heard::Answered(Some(status)) => &status.build,
        // full or still starting: its build is not known yet, and it is
        // not ended for that
        Heard::Answered(None) => return None,
        Heard::Unreadable | Heard::Gone(_) | Heard::Busy(_) => {
            return Some("a build whose answer this build cannot read".to_owned())
        }
    };
    let run_root = layerfs_home::disk::paths::run_root(&host.home);
    match ours {
        Some(ours) if runs_cached(build, std::path::Path::new(ours), &run_root) => None,
        _ => Some(words(build)),
    }
}

/// Whether a daemon that answered as `build` runs the executable at
/// `executable` (one-root §3.4): the same sha256 of its bytes, so a
/// byte-identical copy of a build folder anywhere is the same build and a
/// file with one byte changed is another. No path or file identity decides
/// it. The executable's sha256 is read once per process for each state of
/// the file ([`sha256_of`]).
pub fn runs(build: &DaemonBuild, executable: &std::path::Path) -> bool {
    sha256_of(executable, None).is_some_and(|ours| ours == build.sha256)
}

fn runs_cached(
    build: &DaemonBuild,
    executable: &std::path::Path,
    run_root: &std::path::Path,
) -> bool {
    sha256_of(executable, Some(run_root)).is_some_and(|ours| ours == build.sha256)
}

const EXE_CACHE_FILE: &str = "daemon-exe-cache.json";

fn read_disk_cache(
    cache_path: &std::path::Path,
    path: &std::path::Path,
    state: [i128; 5],
) -> Option<[u8; 32]> {
    let raw = std::fs::read_to_string(cache_path).ok()?;
    let value = layerfs_home::json::parse(&raw).ok()?;
    if value.get_text("path") != path.to_str() {
        return None;
    }
    let matches_key = |name: &str, want: i128| {
        value
            .get_text(name)
            .and_then(|s| s.parse::<i128>().ok())
            .is_some_and(|got| got == want)
    };
    if !matches_key("dev", state[0])
        || !matches_key("ino", state[1])
        || !matches_key("size", state[2])
        || !matches_key("mtime_sec", state[3])
        || !matches_key("mtime_nsec", state[4])
    {
        return None;
    }
    let hex = value.get_text("sha256")?;
    let bytes = layerfs_protocol::sdk::unhex(hex)?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

fn write_disk_cache(
    run_root: &std::path::Path,
    path: &std::path::Path,
    state: [i128; 5],
    sha256: &[u8; 32],
) {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let Some(path_str) = path.to_str() else {
        return;
    };
    if !run_root.is_dir() {
        return;
    }
    let payload = SdkValue::map([
        ("path", SdkValue::text(path_str)),
        ("dev", SdkValue::text(state[0].to_string())),
        ("ino", SdkValue::text(state[1].to_string())),
        ("size", SdkValue::text(state[2].to_string())),
        ("mtime_sec", SdkValue::text(state[3].to_string())),
        ("mtime_nsec", SdkValue::text(state[4].to_string())),
        ("sha256", SdkValue::text(layerfs_protocol::sdk::hex(sha256))),
    ]);
    let encoded = layerfs_home::json::print(&payload);
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = run_root.join(format!(
        ".{EXE_CACHE_FILE}.tmp.{}.{seq}",
        std::process::id()
    ));
    let dst = run_root.join(EXE_CACHE_FILE);
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(encoded.as_bytes())?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, &dst)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// The sha256 of the file at `path`, cached per process and optionally on disk
/// under `run_root` keyed by `(path, dev, ino, size, mtime_sec, mtime_nsec)`;
/// `None` when it cannot be read.
fn sha256_of(path: &std::path::Path, run_root: Option<&std::path::Path>) -> Option<[u8; 32]> {
    use sha2::Digest;
    use std::os::unix::fs::MetadataExt;
    type Key = (std::path::PathBuf, [i128; 5]);
    static READ: std::sync::Mutex<Vec<(Key, [u8; 32])>> = std::sync::Mutex::new(Vec::new());
    let found = std::fs::metadata(path).ok()?;
    let state = [
        i128::from(found.dev()),
        i128::from(found.ino()),
        i128::from(found.size()),
        i128::from(found.mtime()),
        i128::from(found.mtime_nsec()),
    ];
    let key = (path.to_owned(), state);
    let read = READ
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, sha256)) = read.iter().find(|(known, _)| *known == key) {
        return Some(*sha256);
    }
    drop(read);
    let sha256 = if let Some(sha) =
        run_root.and_then(|root| read_disk_cache(&root.join(EXE_CACHE_FILE), path, state))
    {
        sha
    } else {
        let sha: [u8; 32] = sha2::Sha256::digest(std::fs::read(path).ok()?).into();
        if let Some(root) = run_root {
            write_disk_cache(root, path, state, &sha);
        }
        sha
    };
    let mut read = READ
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    read.retain(|((known, _), _)| known != path);
    read.push((key, sha256));
    Some(sha256)
}

/// `build` as a person reads it: its short commit (and `dirty`), or that it
/// names none, and the start of its daemon's sha256.
fn words(build: &DaemonBuild) -> String {
    let sha256 = &build.sha256_hex()[..12];
    match DaemonBuild::commit_of(&build.stamp) {
        Some((commit, false)) => format!("build {}, daemon sha256 {sha256}", &commit[..12]),
        Some((commit, true)) => format!("build {} (dirty), daemon sha256 {sha256}", &commit[..12]),
        None => format!("a build that names no commit, daemon sha256 {sha256}"),
    }
}

/// The Workspaces of Store `store` recorded in Sandbox folder `directory`,
/// as `<sandbox>:<name>` (or `<sandbox>:<id>` for a record with no name):
/// those its daemon serves.
pub(crate) fn served(directory: &std::path::Path, store: &str) -> Result<Vec<String>, SdkRefusal> {
    let sandbox = directory
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let mut names: Vec<String> = (crate::record::discovery::workspaces(directory)?.into_iter())
        .filter(|(_, record)| record.store() == Some(store))
        .map(|(_, record)| {
            let handle = record.name().or(record.id()).unwrap_or_default();
            format!("{sandbox}:{handle}")
        })
        .collect();
    names.sort();
    Ok(names)
}

/// `Busy`: this host's daemon of Store `store` runs `build`, another than
/// this call's, and serves `serving`. Ending it would close them, so only
/// `--force` (or unmounting them) does; there is no `fix`: a fix never
/// closes Workspaces. Next field `workspaces` names them.
fn busy(store: &str, serving: &[String], build: &str) -> SdkRefusal {
    let verb = if serving.len() == 1 { "is" } else { "are" };
    let refusal = layerfs_home::reply::outcome::refused(
        "Busy",
        format!(
            "{} {verb} served by {build} (this host's daemon of Store {store}), not this \
             build's: unmount them, or mount with --force to close them",
            serving.join(", ")
        ),
    );
    let listed = serving.iter().map(SdkValue::text).collect();
    layerfs_home::reply::outcome::with_next(refusal, "workspaces", SdkValue::List(listed))
}

/// `Busy`: Store `store`'s daemon recorded in Sandbox folder `directory`
/// gave no definitive answer (`why`: no answer in time, or its connection
/// closed before a Hello answered; one-root §3.4a). A slow or saturated
/// daemon looks like this, so it is busy, never gone, and its Workspaces
/// are kept. The message names the daemon and the Workspaces it serves
/// (also `detail.next.workspaces`) and says what to do: retry, or mount
/// with `--force`, which ends it and closes them. `detail.unanswered` marks
/// it, so a mount's caller adds the retry as its `fix`; `detail.daemon`
/// says a daemon runs.
pub fn no_answer(directory: &std::path::Path, store: &str, why: &str) -> SdkRefusal {
    let sandbox = (directory.file_name())
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let daemon = match crate::record::built_ins::is_host(sandbox) {
        true => format!("this host's daemon of Store {store}"),
        false => format!("Sandbox {sandbox}'s daemon of Store {store}"),
    };
    let serving = served(directory, store).unwrap_or_default();
    let held = match serving.as_slice() {
        [] => "it serves no Workspace".to_owned(),
        names => format!("it serves {}", names.join(", ")),
    };
    let refusal = layerfs_home::reply::outcome::refused(
        "Busy",
        format!(
            "{daemon} did not answer: {why}. It is busy, not gone, and {held}: retry, or mount \
             with --force to end it, closing them"
        ),
    );
    let listed = serving.iter().map(SdkValue::text).collect();
    let refusal =
        layerfs_home::reply::outcome::with_next(refusal, "workspaces", SdkValue::List(listed));
    let detail = layerfs_home::disk::with_field(refusal.detail, "unanswered", SdkValue::Bool(true));
    let detail = layerfs_home::disk::with_field(detail, "daemon", SdkValue::Bool(true));
    SdkRefusal { detail, ..refusal }
}
