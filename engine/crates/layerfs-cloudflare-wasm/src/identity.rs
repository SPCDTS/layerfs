//! Domain-separated BLAKE3 hashes, history identities, names, and Commit metadata checks.
use crate::abi::Cursor;
use layerfs_content::ObjectId;
use layerfs_history::{
    BranchId, CatalogId, CommitAttempt, CommitId, CommitMeta, CommitVia, HistoryName, LayerId,
    LayerStackId, NodeId,
};

/// Unkeyed 32-byte BLAKE3 digest of `input`.
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    *blake3::hash(input).as_bytes()
}

/// Keyed 32-byte BLAKE3 digest of `input` under `key`.
pub fn blake3_keyed(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, input).as_bytes()
}

/// Derives the 32-byte `CatalogId` from `binding_key` (`1..=128` bytes).
pub fn derive_catalog_id(binding_key: &[u8]) -> Result<[u8; 32], i32> {
    CatalogId::derive(binding_key)
        .map(CatalogId::to_bytes)
        .map_err(|_| -2)
}

/// Derives the 33-byte tagged `LayerId` (`0x32` + digest) for `(stack, parent, root)`.
pub fn derive_layer_id(
    stack: &[u8],
    parent: Option<&[u8]>,
    root: &[u8; 32],
) -> Result<[u8; 33], i32> {
    let stack_id = LayerStackId::from_slice(stack).map_err(|_| -2)?;
    let parent_id = match parent {
        Some(bytes) => Some(LayerId::from_slice(bytes).map_err(|_| -2)?),
        None => None,
    };
    let root_id = ObjectId::from_bytes(root).map_err(|_| -2)?;
    Ok(LayerId::derive(stack_id, parent_id, root_id).to_bytes())
}

/// Derives the 32-byte keyed path-removal trace digest (`blake3_keyed(trace_salt, stack || path)`).
pub fn derive_trace_key(trace_salt: &[u8; 32], stack: &[u8], path: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(trace_salt);
    hasher.update(stack);
    hasher.update(path);
    *hasher.finalize().as_bytes()
}

/// Validates a history name (`1..=63` lowercase alphanumeric / `.` / `_` / `-`, alphanumeric ends).
pub fn check_history_name(name: &str) -> Result<(), i32> {
    HistoryName::new(name).map(|_| ()).map_err(|_| -2)
}

/// Derives the deterministic 17-byte SDK named `BranchId` (`0x11` + 16B digest prefix).
pub fn derive_named_branch_id(stack: &[u8], name: &str) -> Result<[u8; 17], i32> {
    let stack_id = LayerStackId::from_slice(stack).map_err(|_| -2)?;
    let checked = HistoryName::new(name).map_err(|_| -2)?;
    Ok(BranchId::named(stack_id, &checked).to_bytes())
}

/// Validates `via` (`1..=3`), `message`, and `caller` against `CommitMeta::check`,
/// returning the normalized message (applying the default when `message` is `None`).
pub fn validate_commit_text(
    via_code: u8,
    message: Option<&str>,
    caller: Option<&str>,
) -> Result<String, i32> {
    let via = CommitVia::from_code(via_code).map_err(|_| -2)?;
    let default_msg = match via {
        CommitVia::Workspace => "Workspace filesystem change",
        CommitVia::Files => "Files filesystem change",
        CommitVia::Merge => "Merge filesystem change",
    };
    let resolved_message = message.unwrap_or(default_msg).to_owned();
    let mut meta = CommitMeta::new(via);
    meta.message = Some(resolved_message.clone());
    meta.caller = caller.map(str::to_owned);
    meta.check().map_err(|_| -3)?;
    Ok(resolved_message)
}

/// Binary frame handler for `derive_commit_id` via `layerfs_history::CommitId::derive`.
pub(crate) fn derive_commit_id_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let root = ObjectId::from_bytes(&cur.take_array::<32>()?).map_err(|_| -2)?;
    let parent = match cur.opt_fixed::<33>()? {
        Some(b) => Some(CommitId::from_bytes(b).map_err(|_| -2)?),
        None => None,
    };
    let base_layer = LayerId::from_bytes(cur.take_array::<33>()?).map_err(|_| -2)?;
    let second_parent = match cur.opt_fixed::<33>()? {
        Some(b) => Some(NodeId::from_slice(&b).map_err(|_| -2)?),
        None => None,
    };
    let branch = match cur.opt_fixed::<17>()? {
        Some(b) => Some(BranchId::from_bytes(b).map_err(|_| -2)?),
        None => None,
    };
    let via = CommitVia::from_code(cur.u8()?).map_err(|_| -2)?;
    let message = cur.opt_str_u32()?.map(str::to_owned);
    let merged_from = match cur.opt_fixed::<33>()? {
        Some(b) => Some(NodeId::from_slice(&b).map_err(|_| -2)?),
        None => None,
    };
    let displaced = match cur.opt_fixed::<33>()? {
        Some(b) => Some(CommitId::from_bytes(b).map_err(|_| -2)?),
        None => None,
    };
    let attempt = cur.opt_fixed::<16>()?.map(CommitAttempt::from_bytes);
    let caller = cur.opt_str_u32()?.map(str::to_owned);
    if !cur.is_empty() {
        return Err(-1);
    }

    let mut meta = CommitMeta::new(via);
    meta.branch = branch;
    meta.message = message;
    meta.merged_from = merged_from;
    meta.displaced = displaced;
    meta.attempt = attempt;
    meta.caller = caller;

    let id = CommitId::derive(root, parent, base_layer, second_parent, &meta);
    out.extend_from_slice(id.as_slice());
    Ok(())
}

pub(crate) fn derive_layer_id_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let stack = cur.take(17)?;
    let parent = cur.opt_fixed::<33>()?;
    let root = cur.take_array::<32>()?;
    if !cur.is_empty() {
        return Err(-1);
    }
    let id = derive_layer_id(stack, parent.as_ref().map(<[u8; 33]>::as_slice), &root)?;
    out.extend_from_slice(&id);
    Ok(())
}

pub(crate) fn validate_commit_text_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let via = cur.u8()?;
    let message = cur.opt_str_u32()?;
    let caller = cur.opt_str_u32()?;
    if !cur.is_empty() {
        return Err(-1);
    }
    let resolved = validate_commit_text(via, message, caller)?;
    out.extend_from_slice(resolved.as_bytes());
    Ok(())
}
