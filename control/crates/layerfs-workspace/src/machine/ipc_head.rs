//! Daemon-IPC branch head decoding and `--expected` resolution helpers
//! (`V-06b`) so warm `workspace status` and `workspace commit --expected`
//! never open a cold CLI Store handle.
use super::serve::Resolve;
type ServeResult<T> = std::result::Result<T, SdkRefusal>;
use layerfs_history::CommitId;
use layerfs_home::reply::outcome::with_next;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_sandbox::internal::Control;
use layerfs_sandbox::route::daemon::channel::operator;

/// Extracts the authoritative branch head from a `list_changed` reply when
/// the daemon advertised `branchHeadKnown: true`. Returns `None` when talking
/// to an older daemon that omitted the field.
pub(super) fn branch_head_from_changed(found: &SdkValue) -> Option<Option<CommitId>> {
    if !found.get_bool("branchHeadKnown") {
        return None;
    }
    match found.get("branchHead") {
        Some(SdkValue::Null) => Some(None),
        Some(SdkValue::Text(hex)) => layerfs_protocol::sdk::unhex(hex)
            .and_then(|bytes| CommitId::from_slice(&bytes).ok())
            .map(Some),
        _ => None,
    }
}

/// Resolves `--expected` and reads the branch head over the warm daemon
/// control channel (`RESOLVE_EXPECTED`), returning `Ok(None)` only when an
/// older daemon replies `UnknownMethod`.
pub(super) fn resolve_expected_via_daemon(
    control: &mut Control,
    path: &str,
    expected_text: &str,
) -> ServeResult<Option<(String, String)>> {
    let args = SdkValue::map([
        ("path", SdkValue::text(path)),
        ("expected", SdkValue::text(expected_text)),
    ]);
    match operator::call(control, operator::RESOLVE_EXPECTED, args) {
        Ok(value) => {
            let expected = value
                .get_text("expected")
                .map(str::to_owned)
                .ok_or_else(|| {
                    layerfs_home::reply::outcome::refused(
                        "Failed",
                        "the daemon named no Commit for --expected",
                    )
                })?;
            let head = value.get_text("head").map(str::to_owned).ok_or_else(|| {
                layerfs_home::reply::outcome::refused(
                    "Unavailable",
                    "the Branch's head could not be read to check --expected; nothing was committed",
                )
            })?;
            Ok(Some((expected, head)))
        }
        Err(layerfs_sandbox::SdkError::Refused(refusal)) if refusal.code == "UnknownMethod" => {
            Ok(None)
        }
        Err(err) => Err(forward_matches(
            layerfs_sandbox::route::daemon::refusal::sdk_error(err),
        )),
    }
}

pub(super) fn expected_id_fallback(text: &str, resolve: &mut Resolve<'_>) -> ServeResult<String> {
    let found = resolve(text).map_err(forward_matches)?;
    found.get_text("commit").map(str::to_owned).ok_or_else(|| {
        layerfs_home::reply::outcome::refused("Failed", "the Store named no Commit for --expected")
    })
}

fn forward_matches(refusal: SdkRefusal) -> SdkRefusal {
    match (
        refusal.code == "InvalidInput",
        refusal.detail.get("matches"),
    ) {
        (true, Some(matches)) => {
            let matches = matches.clone();
            with_next(refusal, "matches", matches)
        }
        _ => refusal,
    }
}
