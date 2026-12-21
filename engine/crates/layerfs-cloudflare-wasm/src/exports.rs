//! Linear-memory `extern "C"` WebAssembly exports for the Cloudflare Worker.
//!
//! Kept in a dedicated thin forwarding module with per-item `#[allow(unsafe_code)]`
//! solely because `#[no_mangle]` triggers `rustc`'s `unsafe_code` lint; the
//! crate remains in `UNSAFE_FREE_CRATES` and contains zero `unsafe` blocks.

use crate::{abi, ancestors, identity, pack_gc, place};

/// Resizes the WASM input buffer to `len` bytes and returns its linear-memory pointer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_in_prepare(len: usize) -> *mut u8 {
    abi::prepare_input(len)
}

/// Returns the linear-memory pointer of the last WASM output buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_out_ptr() -> *const u8 {
    abi::output_ptr()
}

/// Returns the byte length of the last WASM output buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_out_len() -> usize {
    abi::output_len()
}

/// Computes an unkeyed 32-byte BLAKE3 digest of the input buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_blake3() -> i32 {
    abi::run_op(|input, out| {
        out.extend_from_slice(&identity::blake3_hash(input));
        Ok(())
    })
}

/// Computes a keyed 32-byte BLAKE3 digest (`[key: 32B][payload...]`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_blake3_keyed() -> i32 {
    abi::run_op(|input, out| {
        let key: &[u8; 32] = input.get(..32).and_then(|s| s.try_into().ok()).ok_or(-1)?;
        out.extend_from_slice(&identity::blake3_keyed(key, &input[32..]));
        Ok(())
    })
}

/// Derives `CatalogId` (`32B`) from `binding_key` (`1..=128B`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_derive_catalog_id() -> i32 {
    abi::run_op(|input, out| {
        let id = identity::derive_catalog_id(input)?;
        out.extend_from_slice(&id);
        Ok(())
    })
}

/// Derives `LayerId` (`33B`) from `[stack: 17B][has_parent: 1B][parent?: 33B][root: 32B]`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_derive_layer_id() -> i32 {
    abi::run_op(identity::derive_layer_id_frame)
}

/// Derives `CommitId` (`33B`) via `layerfs_history::CommitId::derive`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_derive_commit_id() -> i32 {
    abi::run_op(identity::derive_commit_id_frame)
}

/// Derives a 32-byte path-removal trace key (`[salt: 32B][stack: 17B][path...]`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_derive_trace_key() -> i32 {
    abi::run_op(|input, out| {
        if input.len() < 49 {
            return Err(-1);
        }
        let salt: &[u8; 32] = input[..32].try_into().map_err(|_| -1)?;
        let stack = &input[32..49];
        let path = &input[49..];
        out.extend_from_slice(&identity::derive_trace_key(salt, stack, path));
        Ok(())
    })
}

/// Checks a UTF-8 history name via `layerfs_history::HistoryName::new`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_check_history_name() -> i32 {
    abi::run_op(|input, _out| {
        let s = std::str::from_utf8(input).map_err(|_| -1)?;
        identity::check_history_name(s)
    })
}

/// Validates Commit `(via, message, caller)` via `layerfs_history::CommitMeta::check`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_validate_commit_text() -> i32 {
    abi::run_op(identity::validate_commit_text_frame)
}

/// Prepends one ancestor entry onto an ancestor byte list.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_encode_ancestor_step() -> i32 {
    abi::run_op(ancestors::encode_step_frame)
}

/// Decodes an ancestor byte list into fixed 20-byte LE records.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_decode_ancestors() -> i32 {
    abi::run_op(ancestors::decode_frame)
}

/// Decodes `place:v1;...` evidence tokens.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_decode_place_tokens() -> i32 {
    abi::run_op(place::decode_place_frame)
}

/// Evaluates shared-Store GC intent liveness via `layerfs_history::compare_place`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_evaluate_shared_liveness() -> i32 {
    abi::run_op(place::evaluate_liveness_frame)
}

/// Returns `1` if `role_code` carries logical child object references, else `0`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_role_has_references(role_code: u32) -> i32 {
    i32::from(u8::try_from(role_code).is_ok_and(pack_gc::role_has_references))
}

/// Computes the reflected Castagnoli CRC32C (`4B` LE) of the input buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_crc32c() -> i32 {
    abi::run_op(|input, out| {
        out.extend_from_slice(&pack_gc::crc32c(input).to_le_bytes());
        Ok(())
    })
}

/// Validates a published pack directory header; empty output means valid, non-empty is the error message.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_validate_pack_directory() -> i32 {
    abi::run_op(pack_gc::validate_pack_dir_frame)
}

/// Parses a pack directory header and its contiguous group table.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_parse_pack_directory() -> i32 {
    abi::run_op(pack_gc::parse_pack_dir_frame)
}

/// Extracts one record from an uncompressed framed group body.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_extract_framed_record() -> i32 {
    abi::run_op(pack_gc::extract_record_frame)
}

/// Extracts a 32-byte delta base `ObjectId` from a sparse payload record header if present.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_extract_sparse_delta_base() -> i32 {
    abi::run_op(pack_gc::sparse_base_frame)
}

/// Applies pooled copy/insert delta instructions against a base record body.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_apply_pooled_delta() -> i32 {
    abi::run_op(pack_gc::apply_delta_frame)
}

/// Extracts direct child `ObjectId`s or pooled `InodeLeaf` ordinals via `layerfs-content`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_inspect_object_references() -> i32 {
    abi::run_op(pack_gc::inspect_refs_frame)
}

/// Decodes a CRC32C-sealed Format 1 `inode_value_block` and extracts child `ObjectId`s.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cf_decode_inode_block_refs() -> i32 {
    abi::run_op(pack_gc::decode_inode_block_frame)
}
