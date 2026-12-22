//! Helpers for `POST /v1/commit/fused-inline` framing, Worker capabilities,
//! and pre-reservation refills matching `ReservationBlocks::default()`.
use super::codec::{hex_encode, JsonValue};
use super::objects::CloudflareStorage;
use layerfs_storage::port::{PersistenceError, Publication, PublishedPack};

/// Default pack reservation block matching `core`'s `ReservationBlocks::default()`.
pub(crate) const RESERVE_PACKS: i64 = 4096;
/// Default ordinal reservation block matching `core`'s `ReservationBlocks::default()`.
pub(crate) const RESERVE_ORDINALS: i64 = 16384;
/// Maximum number of inline packs accepted by `POST /v1/commit/fused-inline`.
pub(crate) const MAX_INLINE_PACK_COUNT: usize = 32;

/// Server capabilities advertised by `POST /v1/open`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CloudflareCapabilities {
    pub(crate) commit_fused_inline: bool,
    pub(crate) inline_pack_max_bytes: usize,
}

impl CloudflareCapabilities {
    pub(crate) fn from_open_json(reply: &JsonValue) -> Self {
        let Some(caps) = reply.get("capabilities") else {
            return Self::default();
        };
        let commit_fused_inline = caps.get_bool("commit_fused_inline").unwrap_or(false);
        let inline_pack_max_bytes = caps
            .get_u64("inline_pack_max_bytes")
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        Self {
            commit_fused_inline: commit_fused_inline && inline_pack_max_bytes > 0,
            inline_pack_max_bytes,
        }
    }
}

/// Returns `true` when `tail` carries 1..=32 packs fitting within the server's
/// advertised inline pack limit over the warm `DoClient` TLS socket.
pub(crate) fn inline_packs_eligible(
    storage: &CloudflareStorage,
    tail: Option<&Publication>,
) -> bool {
    if !storage.capabilities.commit_fused_inline {
        return false;
    }
    let Some(batch) = tail else {
        return false;
    };
    if batch.packs.is_empty() || batch.packs.len() > MAX_INLINE_PACK_COUNT {
        return false;
    }
    let mut total = 0usize;
    for pack in &batch.packs {
        match total.checked_add(pack.body().len()) {
            Some(next) if next <= storage.capabilities.inline_pack_max_bytes => total = next,
            _ => return false,
        }
    }
    true
}

/// Builds the `inline_packs: [{ digest, length }]` JSON array matching frame order.
pub(crate) fn build_inline_packs_json(packs: &[PublishedPack]) -> JsonValue {
    let items = packs
        .iter()
        .map(|pack| {
            JsonValue::object([
                (
                    "digest",
                    JsonValue::Str(hex_encode(pack.info().key.as_bytes())),
                ),
                ("length", JsonValue::Int(pack.body().len() as i64)),
            ])
        })
        .collect();
    JsonValue::Array(items)
}

/// Encodes `[4B u32-be json_len][UTF-8 JSON body][pack_0 bytes][pack_1 bytes]...`.
pub(crate) fn encode_inline_commit_frame(
    json_body: &str,
    packs: &[PublishedPack],
) -> Result<Vec<u8>, PersistenceError> {
    let json_bytes = json_body.as_bytes();
    let json_len = u32::try_from(json_bytes.len()).map_err(|_| PersistenceError::Malformed)?;
    let total_pack_bytes = packs
        .iter()
        .try_fold(0usize, |acc, p| acc.checked_add(p.body().len()))
        .ok_or(PersistenceError::Malformed)?;
    let frame_len = 4usize
        .checked_add(json_bytes.len())
        .and_then(|n| n.checked_add(total_pack_bytes))
        .ok_or(PersistenceError::Malformed)?;
    let mut out = Vec::with_capacity(frame_len);
    out.extend_from_slice(&json_len.to_be_bytes());
    out.extend_from_slice(json_bytes);
    for pack in packs {
        out.extend_from_slice(pack.body().as_slice());
    }
    Ok(out)
}

/// Returns the default `{ packs: 4096, ordinals: 16384 }` JSON object.
pub(crate) fn default_reserve_json() -> JsonValue {
    JsonValue::object([
        ("packs", JsonValue::Int(RESERVE_PACKS)),
        ("ordinals", JsonValue::Int(RESERVE_ORDINALS)),
    ])
}

/// Returns `Some(reserve_json)` when a `commit/fused` carrying a `tail` has
/// exhausted either pre-reserved counter (`rem_packs == 0 || rem_ordinals == 0`),
/// requesting only the exhausted counter(s) to avoid double-reserving blocks.
pub(crate) fn maybe_fused_reserve_refill_json(storage: &CloudflareStorage) -> Option<JsonValue> {
    let (need_packs, need_ordinals) = storage
        .pre_reserved
        .lock()
        .map(|pre| (pre.rem_packs == 0, pre.rem_ordinals == 0))
        .unwrap_or((false, false));
    if !need_packs && !need_ordinals {
        return None;
    }
    Some(JsonValue::object([
        (
            "packs",
            JsonValue::Int(if need_packs { RESERVE_PACKS } else { 0 }),
        ),
        (
            "ordinals",
            JsonValue::Int(if need_ordinals { RESERVE_ORDINALS } else { 0 }),
        ),
    ]))
}

/// Returns `Some(reserve_json)` when `lane/hold` has exhausted either
/// pre-reserved counter (`rem_packs == 0 || rem_ordinals == 0`), requesting
/// only the exhausted counter(s) to avoid discarding newly reserved blocks.
pub(crate) fn maybe_lane_reserve_refill_json(storage: &CloudflareStorage) -> Option<JsonValue> {
    maybe_fused_reserve_refill_json(storage)
}

/// Updates `storage.pre_reserved` from an optional `reserved` field returned by
/// `/v1/open`, `/v1/lane/hold`, or `/v1/commit/fused(-inline)`.
pub(crate) fn apply_reserved_reply(storage: &CloudflareStorage, reply: &JsonValue) {
    let Some(res_obj) = reply.get("reserved") else {
        return;
    };
    let (Some(fp), Some(np), Some(fo), Some(no)) = (
        res_obj.get_i64("first_pack_id"),
        res_obj.get_u64("packs"),
        res_obj.get_u64("first_ordinal"),
        res_obj.get_u64("ordinals"),
    ) else {
        return;
    };
    let (Ok(fo_u32), Ok(np_usize), Ok(no_usize)) =
        (u32::try_from(fo), usize::try_from(np), usize::try_from(no))
    else {
        return;
    };
    if (np_usize > 0 || no_usize > 0)
        && u32::try_from(no_usize)
            .ok()
            .and_then(|c| fo_u32.checked_add(c))
            .is_some()
    {
        if let Ok(mut pre) = storage.pre_reserved.lock() {
            if np_usize > 0 && pre.rem_packs == 0 {
                pre.next_pack_id = fp;
                pre.rem_packs = np_usize;
            }
            if no_usize > 0 && pre.rem_ordinals == 0 {
                pre.next_ordinal = fo_u32;
                pre.rem_ordinals = no_usize;
            }
        }
    }
}
