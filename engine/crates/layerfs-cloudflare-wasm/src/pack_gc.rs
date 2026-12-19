//! Pack directory parsing, pooled delta application, CRC32C-checked inode value
//! block decoding, and canonical object reference extraction via `layerfs-content`.
use crate::abi::Cursor;
use layerfs_content::filesystem::{FilesystemRoot, InodeScope};
use layerfs_content::object::{
    decode_inode_value, decode_pooled_body, decode_references, ObjectId, ObjectRole,
    INODE_VALUE_BYTES, POOLED_PREFIX_BYTES, POOLED_ROW_BYTES,
};
use layerfs_content::ConstructionPolicy;

const PACK_MAGIC: [u8; 8] = *b"LFPACK\0\0";
const HEADER_LEN: usize = 24;
const PACK_LIMIT: u32 = 262_144;
const SINGLETON_PACK_LIMIT: u32 = 16_781_312;
/// Maximum canonical byte length of a single object or pooled delta reconstruction (`16 MiB`).
pub const CANONICAL_LIMIT: u32 = 16_777_216;
const BODY_LIMIT: usize = 4_000;
const CRC_BYTES: usize = 4;

/// Pack lane classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackLane {
    /// Metadata / ordinary object group lane (`domain = 0`).
    Ordinary = 0,
    /// Content-defined chunk payload lane (`domain = 1`).
    Chunk = 1,
    /// Small whole-file payload lane (`domain = 1`).
    WholeFile = 2,
    /// Single large object pack lane (`domain = 1`).
    Singleton = 3,
}

/// One group entry inside a pack directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedGroupView {
    /// Inclusive byte start inside the pack.
    pub start: u32,
    /// Exclusive byte end inside the pack.
    pub end: u32,
    /// Uncompressed group byte length.
    pub decoded_length: u32,
    /// Whether the stored group slice is Zstandard-compressed.
    pub zstd: bool,
}

/// Parsed pack directory header and group views.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedPackDir {
    /// Lane of the pack.
    pub lane: PackLane,
    /// Total declared and covered byte length of the pack.
    pub used: u32,
    /// Byte offset where the first group body begins.
    pub body_offset: u32,
    /// Ordered group views (`1..=group_count`).
    pub groups: Vec<ParsedGroupView>,
}

/// Logical reference inspection outcome for one stored object body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InspectedRefs {
    /// Direct child `ObjectId`s extracted from a canonical object body.
    Direct(Vec<[u8; 32]>),
    /// Sorted unique value-block ordinals referenced by a pooled `InodeLeaf`.
    PooledOrdinals(Vec<u32>),
}

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut byte = 0usize;
    while byte < 256 {
        let mut crc = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[byte] = crc;
        byte += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Computes the reflected Castagnoli CRC32C checksum of `bytes`.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc = CRC32C_TABLE[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Returns whether a persisted `ObjectRole` code (`1..=13`) carries logical child references.
pub fn role_has_references(role_code: u8) -> bool {
    ObjectRole::from_code(role_code).is_ok_and(ObjectRole::has_references)
}

fn u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn classify_pack_version(version: u32) -> Option<(PackLane, u8, usize, bool, bool)> {
    let sized = matches!(version, 23..=26);
    let tight = matches!(version, 18..=20);
    match version {
        9 | 19 | 24 | 26 => Some((PackLane::Ordinary, 0, 16, sized, tight)),
        10 | 15 | 20 | 25 => Some((PackLane::Chunk, 1, 16, sized, tight)),
        11 | 14 | 17 | 18 | 23 => Some((PackLane::WholeFile, 1, 4, sized, tight)),
        13 | 16 => Some((PackLane::Singleton, 1, 16, false, false)),
        _ => None,
    }
}

/// Validates a published pack's control directory against `expected_len` and `domain`.
pub fn validate_pack_directory_header(
    domain: u8,
    expected_len: u32,
    directory: &[u8],
) -> Result<(), &'static str> {
    if domain != 0 && domain != 1 {
        return Err("invalid pack domain");
    }
    if !(32..=SINGLETON_PACK_LIMIT).contains(&expected_len) {
        return Err("pack length out of bounds");
    }
    if domain == 0 && expected_len > PACK_LIMIT {
        return Err("metadata pack exceeds 256 KiB");
    }
    if directory.len() < HEADER_LEN || directory.len() > expected_len as usize {
        return Err("pack directory length invalid");
    }
    if directory[..8] != PACK_MAGIC {
        return Err("invalid pack magic");
    }
    let version = u32_le(directory, 8).ok_or("pack directory truncated")?;
    let group_count = u32_le(directory, 12).ok_or("pack directory truncated")?;
    let used = u32_le(directory, 16).ok_or("pack directory truncated")?;
    let reserved = u32_le(directory, 20).ok_or("pack directory truncated")?;
    if reserved != 0 || used != expected_len {
        return Err("invalid pack header length or reserved field");
    }
    let Some((lane, expected_domain, entry_len, sized, tight)) = classify_pack_version(version)
    else {
        return Err("unsupported pack framing version");
    };
    if expected_domain != domain {
        return Err("pack lane does not match domain");
    }
    let is_singleton = lane == PackLane::Singleton;
    let max_groups: u32 = if is_singleton {
        1
    } else if tight || sized {
        16
    } else {
        256
    };
    if group_count == 0 || group_count > max_groups {
        return Err("invalid pack group count");
    }
    if !is_singleton && expected_len > PACK_LIMIT {
        return Err("non-singleton pack exceeds 256 KiB");
    }
    let slots = if sized { group_count } else { max_groups } as usize;
    let body_offset = HEADER_LEN
        .checked_add(entry_len.saturating_mul(slots))
        .ok_or("pack directory truncated")?;
    if directory.len() < body_offset || (expected_len as usize) < body_offset + 1 {
        return Err("pack directory truncated");
    }
    Ok(())
}

/// Parses a pack directory header and validates all contiguous group views.
pub fn parse_pack_directory(expected_len: u32, dir: &[u8]) -> Option<ParsedPackDir> {
    if dir.len() < HEADER_LEN || dir[..8] != PACK_MAGIC {
        return None;
    }
    let version = u32_le(dir, 8)?;
    let group_count = u32_le(dir, 12)?;
    let used = u32_le(dir, 16)?;
    let reserved = u32_le(dir, 20)?;
    if reserved != 0 || used != expected_len || group_count == 0 {
        return None;
    }
    let (lane, _, entry_len, sized, tight) = classify_pack_version(version)?;
    let slots: usize = if lane == PackLane::Singleton {
        if group_count != 1 {
            return None;
        }
        1
    } else if sized {
        group_count as usize
    } else if tight {
        16
    } else {
        256
    };
    if group_count as usize > slots {
        return None;
    }
    let body_offset = HEADER_LEN.checked_add(entry_len.checked_mul(slots)?)?;
    let body_offset_u32 = u32::try_from(body_offset).ok()?;
    if dir.len() < body_offset || used < body_offset_u32.checked_add(1)? {
        return None;
    }
    let count = group_count as usize;
    let mut groups = Vec::with_capacity(count);
    if lane == PackLane::WholeFile {
        let mut start = body_offset_u32;
        for idx in 0..count {
            let declared = u32_le(dir, HEADER_LEN + 4 * idx)?;
            if declared != start {
                return None;
            }
            let end = if idx + 1 == count {
                used
            } else {
                u32_le(dir, HEADER_LEN + 4 * (idx + 1))?
            };
            if end <= start || end > used {
                return None;
            }
            groups.push(ParsedGroupView {
                start,
                end,
                decoded_length: end - start,
                zstd: false,
            });
            start = end;
        }
    } else {
        let mut offset = body_offset_u32;
        for idx in 0..count {
            let e_off = HEADER_LEN + 16 * idx;
            let start = u32_le(dir, e_off)?;
            let encoded = u32_le(dir, e_off + 4)?;
            let decoded_length = u32_le(dir, e_off + 8)?;
            let codec_byte = *dir.get(e_off + 12)?;
            if start != offset || encoded == 0 || decoded_length == 0 {
                return None;
            }
            let end = start.checked_add(encoded)?;
            if end > used || (codec_byte != 0 && codec_byte != 1) {
                return None;
            }
            groups.push(ParsedGroupView {
                start,
                end,
                decoded_length,
                zstd: codec_byte == 1,
            });
            offset = end;
        }
        if offset != used {
            return None;
        }
    }
    Some(ParsedPackDir {
        lane,
        used,
        body_offset: body_offset_u32,
        groups,
    })
}

/// Extracts record `record_number` from an uncompressed framed group body.
pub fn extract_framed_record(group_body: &[u8], record_number: u32) -> Option<&[u8]> {
    let count = u32_le(group_body, 0)?;
    if count == 0 || record_number >= count {
        return None;
    }
    let area_start = 4usize.checked_add(4usize.checked_mul(count as usize)?)?;
    if area_start > group_body.len() {
        return None;
    }
    let rec_idx = record_number as usize;
    let prev_end = if rec_idx == 0 {
        0usize
    } else {
        u32_le(group_body, 4 + 4 * (rec_idx - 1))? as usize
    };
    let cur_end = u32_le(group_body, 4 + 4 * rec_idx)? as usize;
    let start = area_start.checked_add(prev_end)?;
    let end = area_start.checked_add(cur_end)?;
    if end <= start || end > group_body.len() {
        return None;
    }
    group_body.get(start..end)
}

/// Extracts the 32-byte delta base `ObjectId` from a sparse payload record header, when delta-encoded.
pub fn extract_sparse_delta_base(lane_code: u8, rec_header: &[u8]) -> Option<[u8; 32]> {
    if rec_header.first().copied() != Some(1) {
        return None;
    }
    let range = match lane_code {
        2 => 1..33, // WholeFile
        1 => 5..37, // Chunk
        3 => 9..41, // Singleton
        _ => return None,
    };
    rec_header.get(range)?.try_into().ok()
}

/// Reconstructs one delta-encoded ordinary/pooled record body from `base` and `instructions`.
pub fn apply_pooled_delta(
    base: &[u8],
    instructions: &[u8],
    op_count: u32,
    output_length: u32,
) -> Option<Vec<u8>> {
    if output_length > CANONICAL_LIMIT {
        return None;
    }
    let out_cap = output_length as usize;
    let mut out = Vec::with_capacity(out_cap);
    let mut cursor = 0usize;
    for _ in 0..op_count {
        let opcode = *instructions.get(cursor)?;
        cursor += 1;
        match opcode {
            0 => {
                let off = u32_le(instructions, cursor)? as usize;
                let len = u32_le(instructions, cursor + 4)? as usize;
                cursor += 8;
                let slice = base.get(off..off.checked_add(len)?)?;
                if out.len().checked_add(len)? > out_cap {
                    return None;
                }
                out.extend_from_slice(slice);
            }
            1 => {
                let len = u32_le(instructions, cursor)? as usize;
                cursor += 4;
                let slice = instructions.get(cursor..cursor.checked_add(len)?)?;
                cursor += len;
                if out.len().checked_add(len)? > out_cap {
                    return None;
                }
                out.extend_from_slice(slice);
            }
            _ => return None,
        }
    }
    if out.len() == out_cap && cursor == instructions.len() {
        Some(out)
    } else {
        None
    }
}

/// Extracts logical child references (or pooled `InodeLeaf` ordinals) using `layerfs-content`.
pub fn inspect_object_references(role_code: u8, body: &[u8]) -> Option<InspectedRefs> {
    let role = ObjectRole::from_code(role_code).ok()?;
    if !role.has_references() {
        return Some(InspectedRefs::Direct(Vec::new()));
    }
    if role == ObjectRole::InodeLeaf
        && body.len() >= POOLED_PREFIX_BYTES
        && body.starts_with(b"LFSO")
        && body.get(13..21) == Some(b"LFS6INT\0")
    {
        let hdr_count = usize::from(u16::from_be_bytes([body[26], body[27]]));
        if body.len()
            == POOLED_PREFIX_BYTES.saturating_add(hdr_count.saturating_mul(POOLED_ROW_BYTES))
        {
            let (_, rows) = decode_pooled_body(body).ok()?;
            let mut ordinals: Vec<u32> = rows.into_iter().map(|r| r.ordinal).collect();
            ordinals.sort_unstable();
            ordinals.dedup();
            return Some(InspectedRefs::PooledOrdinals(ordinals));
        }
    }
    let policy = ConstructionPolicy::frozen_default();
    let scope = if role == ObjectRole::FilesystemRoot {
        FilesystemRoot::decode(body).ok()?.scope()
    } else {
        InodeScope::from_object(ObjectId::for_bytes(b"gc.mark/object-closure"))
    };
    let refs = decode_references(role, body, policy, scope).ok()?;
    Some(InspectedRefs::Direct(
        refs.into_iter().map(|id| *id.as_bytes()).collect(),
    ))
}

fn read_leb128_minimal(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = *bytes.get(*at)?;
        *at += 1;
        let bits = u64::from(byte & 0x7f);
        if (index == 9 && byte > 1) || (index > 0 && byte == 0) {
            return None;
        }
        value |= bits << (7 * index);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Decodes a CRC32C-sealed Format 1 `inode_value_block` and extracts child `ObjectId`
/// references for every ordinal present in `wanted_sorted` via `decode_inode_value`.
pub fn decode_inode_block_refs(
    first: u32,
    last: u32,
    wanted_sorted: &[u32],
    body: &[u8],
) -> Option<Vec<[u8; 32]>> {
    if body.len() > BODY_LIMIT || last < first || body.len() < CRC_BYTES + 3 {
        return None;
    }
    let split = body.len() - CRC_BYTES;
    let (content, trailer) = body.split_at(split);
    let stored_crc = u32::from_le_bytes(trailer.try_into().ok()?);
    if crc32c(content) != stored_crc || content[0] != 1 {
        return None;
    }
    let count = usize::from(content[1]);
    if count == 0
        || last
            .checked_sub(first)
            .and_then(|d| u64::from(d).checked_add(1))
            != Some(count as u64)
    {
        return None;
    }
    let mode_count = usize::from(content[2]);
    let mut at = 3usize;
    let modes_end = at.checked_add(mode_count.checked_mul(4)?)?;
    if modes_end > content.len() {
        return None;
    }
    let modes_slice = &content[at..modes_end];
    at = modes_end;

    let mut previous_mtime = 0i64;
    let mut refs = Vec::new();
    for idx in 0..count {
        let ordinal = first + idx as u32;
        let needed = wanted_sorted.binary_search(&ordinal).is_ok();
        let mut value = [0u8; INODE_VALUE_BYTES];
        let tag = *content.get(at)?;
        at += 1;
        if tag == 0xff {
            let raw = content.get(at..at.checked_add(INODE_VALUE_BYTES)?)?;
            at += INODE_VALUE_BYTES;
            value.copy_from_slice(raw);
        } else {
            let ref_count = read_leb128_minimal(content, &mut at)?;
            let content_root = content.get(at..at.checked_add(32)?)?;
            at += 32;
            value[0] = tag;
            value[1..9].copy_from_slice(&ref_count.to_be_bytes());
            value[9..41].copy_from_slice(content_root);
            if tag & 0x80 == 0 {
                let attr_root = content.get(at..at.checked_add(32)?)?;
                at += 32;
                value[41..73].copy_from_slice(attr_root);
            } else {
                let mode_idx = usize::from(*content.get(at)?);
                at += 1;
                if mode_idx >= mode_count {
                    return None;
                }
                let mode = &modes_slice[mode_idx * 4..mode_idx * 4 + 4];
                let dz = read_leb128_minimal(content, &mut at)?;
                let delta = ((dz >> 1) as i64) ^ -((dz & 1) as i64);
                previous_mtime = previous_mtime.wrapping_add(delta);
                let nanos = content.get(at..at.checked_add(4)?)?;
                at += 4;
                value[41..45].copy_from_slice(mode);
                value[45..53].copy_from_slice(&previous_mtime.to_be_bytes());
                value[53..57].copy_from_slice(nanos);
            }
        }
        if needed {
            let decoded = decode_inode_value(&value).ok()?;
            refs.push(*decoded.content_root.as_bytes());
            if let Some(attr) = decoded.metadata_root.root() {
                refs.push(*attr.as_bytes());
            }
        }
    }
    if at != content.len() {
        return None;
    }
    Some(refs)
}

pub(crate) fn validate_pack_dir_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let domain = cur.u8()?;
    let expected_len = cur.u32_le()?;
    let dir = cur.rest();
    match validate_pack_directory_header(domain, expected_len, dir) {
        Ok(()) => Ok(()),
        Err(reason) => {
            out.extend_from_slice(reason.as_bytes());
            Ok(())
        }
    }
}

pub(crate) fn parse_pack_dir_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let expected_len = cur.u32_le()?;
    let parsed = parse_pack_directory(expected_len, cur.rest()).ok_or(-2)?;
    out.reserve(16 + parsed.groups.len() * 16);
    out.extend_from_slice(&[parsed.lane as u8, 0, 0, 0]);
    out.extend_from_slice(&parsed.used.to_le_bytes());
    out.extend_from_slice(&parsed.body_offset.to_le_bytes());
    out.extend_from_slice(&(parsed.groups.len() as u32).to_le_bytes());
    for g in parsed.groups {
        out.extend_from_slice(&g.start.to_le_bytes());
        out.extend_from_slice(&g.end.to_le_bytes());
        out.extend_from_slice(&g.decoded_length.to_le_bytes());
        out.extend_from_slice(&u32::from(g.zstd).to_le_bytes());
    }
    Ok(())
}

pub(crate) fn extract_record_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let rec_num = cur.u32_le()?;
    let slice = extract_framed_record(cur.rest(), rec_num).ok_or(-2)?;
    out.extend_from_slice(slice);
    Ok(())
}

pub(crate) fn sparse_base_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let lane_code = cur.u8()?;
    if let Some(base) = extract_sparse_delta_base(lane_code, cur.rest()) {
        out.extend_from_slice(&base);
    }
    Ok(())
}

pub(crate) fn apply_delta_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let output_len = cur.u32_le()?;
    let op_count = cur.u32_le()?;
    let base_len = cur.u32_le()? as usize;
    let base = cur.take(base_len)?;
    let instructions = cur.rest();
    let rebuilt = apply_pooled_delta(base, instructions, op_count, output_len).ok_or(-2)?;
    out.extend_from_slice(&rebuilt);
    Ok(())
}

pub(crate) fn inspect_refs_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let role_code = cur.u8()?;
    let inspected = inspect_object_references(role_code, cur.rest()).ok_or(-2)?;
    match inspected {
        InspectedRefs::Direct(refs) => {
            out.reserve(1 + refs.len() * 32);
            out.push(0);
            for id in refs {
                out.extend_from_slice(&id);
            }
        }
        InspectedRefs::PooledOrdinals(ords) => {
            out.reserve(1 + ords.len() * 4);
            out.push(1);
            for ord in ords {
                out.extend_from_slice(&ord.to_le_bytes());
            }
        }
    }
    Ok(())
}

/// Binary frame handler for `decode_inode_block_refs`.
pub fn decode_inode_block_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let first = cur.u32_le()?;
    let last = cur.u32_le()?;
    let wanted_count = cur.u32_le()? as usize;
    if cur.rest().len() / 4 < wanted_count {
        return Err(-1);
    }
    let mut wanted = Vec::with_capacity(wanted_count);
    for _ in 0..wanted_count {
        wanted.push(cur.u32_le()?);
    }
    wanted.sort_unstable();
    wanted.dedup();
    let refs = decode_inode_block_refs(first, last, &wanted, cur.rest()).ok_or(-2)?;
    out.reserve(refs.len() * 32);
    for id in refs {
        out.extend_from_slice(&id);
    }
    Ok(())
}
