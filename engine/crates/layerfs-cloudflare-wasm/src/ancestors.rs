//! Ancestor chain binary codec (`object_location.ancestors` zigzag + LEB128 varint).
use crate::abi::Cursor;

/// Maximum persisted byte length of `object_location.ancestors`.
pub const MAX_ANCESTORS_BYTES: usize = 850;
const GROUP_COUNT_LIMIT: u32 = 256;
const RECORD_COUNT_LIMIT: u32 = 8_191;
const CANONICAL_LIMIT: u32 = 16_777_216;
const MAX_SAFE_JS_PACK_ID: i64 = 9_007_199_254_740_991;

/// One decoded ancestor chain entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AncestorEntry {
    /// Target pack identifier (`> 0`).
    pub pack_id: i64,
    /// Group index inside the pack (`0..256`).
    pub group_number: u32,
    /// Record index inside the group (`0..=8190`).
    pub record_number: u32,
    /// Canonical decoded byte length (`1..=16_777_216`).
    pub canonical_length: u32,
}

/// Zigzag-encodes a signed 64-bit pack-ID delta.
pub const fn zigzag64(delta: i64) -> u64 {
    ((delta << 1) ^ (delta >> 63)) as u64
}

/// Zigzag-decodes an unsigned 64-bit integer back into a signed delta.
pub const fn unzigzag64(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(list: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *list.get(*at)?;
        *at += 1;
        let bits = u64::from(byte & 0x7f);
        if shift == 63 && bits > 1 {
            return None;
        }
        value |= bits << shift;
        if byte < 0x80 {
            return Some(value);
        }
    }
    None
}

/// Prepends one base locator onto `base_ancestors`, returning `None` if the
/// combined list exceeds [`MAX_ANCESTORS_BYTES`] or parameters are out of range.
pub fn encode_ancestor_step(
    self_pack_id: i64,
    base_pack_id: i64,
    group_number: u32,
    record_number: u32,
    canonical_length: u32,
    base_ancestors: &[u8],
) -> Option<Vec<u8>> {
    if self_pack_id <= 0
        || base_pack_id <= 0
        || group_number >= GROUP_COUNT_LIMIT
        || record_number >= RECORD_COUNT_LIMIT
        || canonical_length == 0
        || canonical_length > CANONICAL_LIMIT
    {
        return None;
    }
    let delta = base_pack_id.checked_sub(self_pack_id)?;
    let mut out = Vec::with_capacity(base_ancestors.len() + 16);
    push_varint(&mut out, zigzag64(delta));
    out.push(group_number as u8);
    push_varint(&mut out, u64::from(record_number));
    push_varint(&mut out, u64::from(canonical_length - 1));
    if out.len() + base_ancestors.len() > MAX_ANCESTORS_BYTES {
        return None;
    }
    out.extend_from_slice(base_ancestors);
    Some(out)
}

/// Decodes an `object_location.ancestors` byte slice relative to `own_pack_id`.
pub fn decode_ancestors(own_pack_id: i64, list: &[u8]) -> Option<Vec<AncestorEntry>> {
    let mut at = 0usize;
    let mut previous = own_pack_id;
    let mut out = Vec::new();
    while at < list.len() {
        let z = read_varint(list, &mut at)?;
        let delta = unzigzag64(z);
        let pack_id = previous
            .checked_add(delta)
            .filter(|id| *id > 0 && *id <= MAX_SAFE_JS_PACK_ID)?;
        let group_number = u32::from(*list.get(at)?);
        at += 1;
        let record_number = u32::try_from(read_varint(list, &mut at)?).ok()?;
        let canonical_length = u32::try_from(read_varint(list, &mut at)?.checked_add(1)?).ok()?;
        if group_number >= GROUP_COUNT_LIMIT
            || record_number >= RECORD_COUNT_LIMIT
            || canonical_length == 0
            || canonical_length > CANONICAL_LIMIT
        {
            return None;
        }
        out.push(AncestorEntry {
            pack_id,
            group_number,
            record_number,
            canonical_length,
        });
        previous = pack_id;
    }
    Some(out)
}

pub(crate) fn encode_step_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let self_pack_id = cur.i64_le()?;
    let base_pack_id = cur.i64_le()?;
    let group_number = cur.u32_le()?;
    let record_number = cur.u32_le()?;
    let canonical_length = cur.u32_le()?;
    let base_ancestors = cur.rest();
    let encoded = encode_ancestor_step(
        self_pack_id,
        base_pack_id,
        group_number,
        record_number,
        canonical_length,
        base_ancestors,
    )
    .ok_or(-2)?;
    out.extend_from_slice(&encoded);
    Ok(())
}

pub(crate) fn decode_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let own_pack_id = cur.i64_le()?;
    let list = cur.rest();
    let entries = decode_ancestors(own_pack_id, list).ok_or(-2)?;
    out.reserve(entries.len() * 20);
    for entry in entries {
        out.extend_from_slice(&entry.pack_id.to_le_bytes());
        out.extend_from_slice(&entry.group_number.to_le_bytes());
        out.extend_from_slice(&entry.record_number.to_le_bytes());
        out.extend_from_slice(&entry.canonical_length.to_le_bytes());
    }
    Ok(())
}
