//! Post-run reporting, exec-spool draining, and close-checkpoint helpers for
//! [`super::send`].
use crate::deploy::{self, Side};
use crate::route::machine::send::Local;
use crate::route::machine::{Call, Host, Op};
use layerfs_home::disk;
use layerfs_home::reply::outcome::{refused, Outcome};
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Marks the image a Sandbox was just created from as used (its sidecar's
/// `last_used`). A sidecar that cannot be written does not fail the create.
pub(super) fn touched(side: &Side<'_>, choice: &deploy::Choice, out: &SdkValue) {
    if let Some(image) = out.get_text("image") {
        let _ = crate::image::cache::touch(side, choice.archive.as_deref(), image);
    }
}

/// Runs `call` (an exec whose record its caller keeps) with `runner` on a
/// thread of its own, passing each event its exec sends through `started`
/// to `events` as it comes, until it returns. The wait for events ends when
/// the runner does: nothing here times it.
pub(super) fn reporting(
    mut host: Host,
    call: Call,
    runner: Local,
    events: &mut dyn FnMut(SdkValue),
) -> Outcome {
    let (sender, received) = std::sync::mpsc::channel();
    host.started = Some(sender.clone());
    // the runner serves the same request: it keeps the home id the request
    // carried (`disk::guest`), which is this thread's
    let home_id = layerfs_home::disk::guest::current_id();
    std::thread::scope(|scope| {
        let ran = std::thread::Builder::new()
            .name("layerfs-exec-report".into())
            .spawn_scoped(scope, move || {
                let _home = layerfs_home::disk::guest::sent(home_id.as_deref());
                // its end is told even when the runner panics
                let _ended = Ended(sender);
                runner(host, call)
            })
            // both senders went with the closure, so nothing is received
            // and the runner never ran
            .map_err(|error| {
                refused(
                    "Unavailable",
                    format!("the exec could not start: its thread did not start ({error})"),
                )
            })?;
        while let Ok(event) = received.recv() {
            if event == SdkValue::Null {
                break;
            }
            events(event);
        }
        ran.join()
            .unwrap_or_else(|_| Err(refused("Failed", "the exec stopped before it answered")))
    })
}

/// Tells [`reporting`] that its runner ended, when dropped.
struct Ended(std::sync::mpsc::Sender<SdkValue>);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.send(SdkValue::Null);
    }
}

/// A closed Sandbox's sqlite Store, held open here at `opened`: its log is
/// checkpointed and truncated before the close is answered (#86).
/// The Store a call holds open while it runs, from its attempted open
/// `held`. A close and an unmount need none: a Store of an older schema
/// version (#776), which this build does not open, does not stop them. A
/// worker's close names each mount intent it cannot end there in its
/// `left`; an unmount asks only the Workspace's daemon, and one whose
/// daemon is gone is forgotten from records alone
/// (`discovery::forget_orphan`), so `store upgrade` is not needed first.
/// Every other call keeps the refusal. The home side asks this for an
/// unmount alone: a close there keeps `OldStore`, with its forced fix.
pub fn opened_for(op: Op, held: Result<PathBuf>) -> Result<Option<PathBuf>> {
    match held {
        Ok(path) => Ok(Some(path)),
        Err(refusal)
            if matches!(op, Op::SandboxClose | Op::Unmount)
                && layerfs_store::admin::status::state::outdated_status(&refusal).is_some() =>
        {
            Ok(None)
        }
        Err(refusal) => Err(refusal),
    }
}

pub(super) fn closed(op: Op, opened: Option<&Path>, out: &Outcome) {
    if let (Some(path), Op::SandboxClose, true) = (opened, op, out.is_ok()) {
        let _ = layerfs_store::admin::open::checkpoint::released(path);
    }
}

/// An exec result whose output the host spooled (a stream over 1 MiB):
/// each spooled stream goes to the caller as output events (`{ stream,
/// bytes }`), one page at a time and in order, then the spool is closed.
/// The reply keeps the stream null with its byte count and says
/// `streamed`; the CLI's `--stream` and the front ends' sinks receive it.
/// Any other result passes through.
pub(super) fn drain(out: SdkValue, emit: &mut dyn FnMut(SdkValue)) -> Outcome {
    let Some(id) = out.get_text("output").map(str::to_owned) else {
        return Ok(out);
    };
    let mut buffer = vec![0u8; crate::exec::output::INLINE];
    let sent = (|| {
        for (stream, size) in [("stdout", "stdoutBytes"), ("stderr", "stderrBytes")] {
            if !matches!(out.get(stream), Some(SdkValue::Null)) || out.get_int(size) == Some(0) {
                continue;
            }
            let mut offset = 0u64;
            loop {
                let (length, end) = crate::exec::output::page(&id, stream, offset, &mut buffer)?;
                if length > 0 {
                    emit(SdkValue::map([
                        ("stream", SdkValue::text(stream)),
                        ("bytes", SdkValue::Bytes(buffer[..length].to_vec())),
                    ]));
                }
                offset += length as u64;
                if end || length == 0 {
                    break;
                }
            }
        }
        Ok::<(), SdkRefusal>(())
    })();
    crate::exec::output::release(&id)?;
    sent?;
    let out = match out {
        SdkValue::Map(fields) => {
            SdkValue::Map(fields.into_iter().filter(|(n, _)| n != "output").collect())
        }
        other => other,
    };
    Ok(disk::with_field(out, "streamed", SdkValue::Bool(true)))
}
