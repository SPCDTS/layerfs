//! `backend.daemon.workspace.resolve_expected`: resolves `--expected` against
//! the daemon's warm Store and returns the Workspace branch's current head.
use super::list_changes::selected;
use crate::workspace::Service;
use layerfs_protocol::sdk::SdkValue;
use layerfs_store_service::{
    families::args::text,
    history::resolve,
    lookup::{self as args, Answer},
};

/// Resolves `{ path, expected }` using the daemon's warm `Store`, returning
/// `{ expected, head }` as full 66-hex-character `NodeId` strings so callers
/// avoid opening a cold CLI `CloudflareHandles` handle for `--expected`.
pub(crate) fn resolve_expected(service: &Service, args: &SdkValue) -> Answer {
    let workspace = selected(service, args)?;
    let expected_text = text(args, "expected")?;
    let snapshot = workspace.snapshot().map_err(args::failed)?;
    // `branch_snapshot` unconditionally syncs Cloudflare `catalog.sqlite` over
    // the warm `DoClient` socket so `expected` and `head` reflect remote commits.
    let live_snap = service
        .store
        .published(|h| h.branch_snapshot(snapshot.branch.id))
        .map_err(args::published)?
        .ok_or_else(|| args::no_branch(snapshot.branch.name.as_str()))?;
    let stack = service
        .store
        .published(|h| h.layer_stack(snapshot.branch.stack))
        .map_err(args::published)?
        .ok_or_else(|| args::no_project("workspace stack"))?;
    let expected = resolve::commit(&service.store, &stack, expected_text)?;
    let head = args::branch_node(&live_snap.branch);
    Ok(SdkValue::map([
        ("expected", SdkValue::text(expected.text())),
        ("head", SdkValue::text(args::node_text(head))),
    ]))
}
