//! `workspace.resume`: recover an existing Workspace in one call (or initialize
//! confirmed-missing Store/project/branch only when explicitly allowed).
use crate::dispatch::table::Kind::{Content, Int, Text};
use crate::dispatch::table::{call, opt, Call};
use crate::dispatch::{Context, Form};
use layerfs_home::reply::outcome::{refused, Outcome};
use layerfs_protocol::sdk::SdkValue;
use layerfs_workspace::resume::{resume, ResumeRequest};

const FORM: Form = Form::of(
    &["outcome"],
    &[
        "ws",
        "path",
        "missing",
        "failed_step",
        "last_completed_step",
        "error",
        "message",
    ],
    &[
        "ok",
        "outcome",
        "ws",
        "sandbox",
        "name",
        "path",
        "project",
        "store",
        "branch",
        "base",
        "base_layer",
        "root",
        "workspace_id",
        "namespace",
        "daemon_pid",
        "lease_id",
        "missing",
        "failed_step",
        "last_completed_step",
        "steps",
        "duration_ms",
        "error",
        "message",
    ],
);

/// Its table entry: configuration and short-lived credentials arrive only via
/// controlled stdin (`--config-stdin`).
pub(crate) const CALL: Call = call(
    "workspace",
    "resume",
    &[],
    &[
        opt("config", Content)
            .from_stdin("--config-stdin")
            .redact()
            .required(),
        opt("path", Text).redact_path(),
        opt("timeout_ms", Int),
    ],
    "recover an existing Workspace in one call, validating daemon, mount, binding, and lease",
    run,
)
.unopened()
.form(&FORM);

fn run(context: &mut Context<'_>, args: &SdkValue) -> Outcome {
    let config_json = match args.get("config") {
        Some(SdkValue::Bytes(bytes)) => String::from_utf8(bytes.clone())
            .map_err(|_| refused("InvalidInput", "workspace.resume config is not UTF-8 text"))?,
        Some(SdkValue::Text(text)) => text.clone(),
        _ => {
            return Err(refused(
                "InvalidInput",
                "workspace.resume requires `--config-stdin` JSON input",
            ));
        }
    };
    let timeout_ms = match args.get("timeout_ms") {
        None | Some(SdkValue::Null) => None,
        Some(SdkValue::Int(n)) => Some(*n),
        Some(_) => return Err(refused("InvalidInput", "`timeout_ms` must be an integer")),
    };
    let request = ResumeRequest {
        config_json,
        path: args.get_text("path").map(str::to_owned),
        timeout_ms,
        caller: args.get_text("caller").map(str::to_owned),
    };
    let (home, events) = context.parts();
    resume(home, events, &request)
}
