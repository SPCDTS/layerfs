//! Publication serialization and bounded `<= 1024`-row / `<= 4 MiB` DO wave splitting.
use super::codec::{b64_encode, hex_decode, hex_encode, JsonValue};
use crate::storage::blocks::values::Block as EncodedBlock;
use layerfs_content::ObjectId;
use layerfs_storage::location::PackDomain;
use layerfs_storage::pack::layout;
use layerfs_storage::port::{PersistenceError, Publication, PublishedPack};
use std::collections::{HashMap, VecDeque};

pub(crate) const MAX_DO_PUBLICATION_ROWS: usize = 1024;
pub(crate) const MAX_DO_PUBLICATION_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn fits_single_do_wave(batch: &Publication, encoded_inode_blocks: usize) -> bool {
    let row_count = batch.packs.len()
        + batch.objects.len()
        + encoded_inode_blocks
        + batch.signatures.len()
        + usize::from(batch.release_ordinals.is_some());
    if row_count > MAX_DO_PUBLICATION_ROWS {
        return false;
    }
    let is_singleton = batch.objects.len() == 1
        && batch.packs.len() == 1
        && batch.packs[0].info().domain == PackDomain::Payload;
    if is_singleton {
        return true;
    }
    let physical: usize = batch
        .packs
        .iter()
        .fold(0usize, |acc, p| acc.saturating_add(p.info().length));
    let canonical: usize = batch
        .objects
        .iter()
        .fold(0usize, |acc, o| acc.saturating_add(o.canonical_length));
    physical <= MAX_DO_PUBLICATION_BYTES && canonical <= MAX_DO_PUBLICATION_BYTES
}

pub(crate) fn build_publish_json(
    batch: &Publication,
    incarnation: i64,
    lane_token: Option<&str>,
) -> Result<JsonValue, PersistenceError> {
    let encoded_blocks = crate::storage::blocks::values::encode(&batch.inode_values)
        .map_err(PersistenceError::from)?;
    let packs_json = batch
        .packs
        .iter()
        .map(encode_pack_json)
        .collect::<Result<Vec<_>, PersistenceError>>()?;
    let objects_json = batch.objects.iter().map(encode_object_json).collect();
    let inode_values_json = encoded_blocks.iter().map(encode_inode_block_json).collect();
    let signatures_json = batch.signatures.iter().map(encode_signature_json).collect();
    let release_ordinals = encode_release_ordinals(batch.release_ordinals);
    Ok(assemble_publish_payload(
        incarnation,
        lane_token,
        packs_json,
        objects_json,
        inode_values_json,
        signatures_json,
        release_ordinals,
    ))
}

pub(crate) fn build_publish_waves(
    batch: &Publication,
    incarnation: i64,
    lane_token: Option<&str>,
) -> Result<Vec<JsonValue>, PersistenceError> {
    let encoded_blocks = crate::storage::blocks::values::encode(&batch.inode_values)
        .map_err(PersistenceError::from)?;
    if fits_single_do_wave(batch, encoded_blocks.len()) {
        return Ok(vec![build_publish_json(batch, incarnation, lane_token)?]);
    }

    let mut oversized_packs = Vec::new();
    let mut normal_packs = Vec::new();
    let mut oversized_pack_ids = std::collections::HashSet::new();
    for pack in &batch.packs {
        let info = pack.info();
        if info.length > MAX_DO_PUBLICATION_BYTES {
            oversized_pack_ids.insert(info.pack_id);
            oversized_packs.push(pack);
        } else {
            normal_packs.push(pack);
        }
    }

    let mut singleton_objects: HashMap<i64, Vec<&layerfs_storage::location::ObjectLocation>> =
        HashMap::new();
    let mut normal_objects = Vec::new();
    for obj in &batch.objects {
        if oversized_pack_ids.contains(&obj.pack_id) {
            singleton_objects.entry(obj.pack_id).or_default().push(obj);
        } else {
            normal_objects.push(obj);
        }
    }
    let ordered_objects = topo_sort_objects(&normal_objects);

    let mut waves = Vec::new();
    let mut cur = WaveBuilder::default();

    for pack in normal_packs {
        let len = pack.info().length;
        if cur.rows > 0
            && (cur.rows + 1 > MAX_DO_PUBLICATION_ROWS
                || cur.physical_bytes.saturating_add(len) > MAX_DO_PUBLICATION_BYTES)
        {
            waves.push(cur.finish(incarnation, lane_token));
        }
        cur.packs.push(encode_pack_json(pack)?);
        cur.rows += 1;
        cur.physical_bytes = cur.physical_bytes.saturating_add(len);
    }

    for pack in oversized_packs {
        if cur.rows > 0 {
            waves.push(cur.finish(incarnation, lane_token));
        }
        let pack_id = pack.info().pack_id;
        let objs = singleton_objects.remove(&pack_id).unwrap_or_default();
        let objs_json = objs.into_iter().map(encode_object_json).collect();
        waves.push(assemble_publish_payload(
            incarnation,
            lane_token,
            vec![encode_pack_json(pack)?],
            objs_json,
            Vec::new(),
            Vec::new(),
            JsonValue::Null,
        ));
    }

    for obj in ordered_objects {
        if cur.rows > 0
            && (cur.rows + 1 > MAX_DO_PUBLICATION_ROWS
                || cur.canonical_bytes.saturating_add(obj.canonical_length)
                    > MAX_DO_PUBLICATION_BYTES)
        {
            waves.push(cur.finish(incarnation, lane_token));
        }
        cur.objects.push(encode_object_json(obj));
        cur.rows += 1;
        cur.canonical_bytes = cur.canonical_bytes.saturating_add(obj.canonical_length);
    }

    for blk in &encoded_blocks {
        if cur.rows + 1 > MAX_DO_PUBLICATION_ROWS {
            waves.push(cur.finish(incarnation, lane_token));
        }
        cur.inode_values.push(encode_inode_block_json(blk));
        cur.rows += 1;
    }

    for sig in &batch.signatures {
        if cur.rows + 1 > MAX_DO_PUBLICATION_ROWS {
            waves.push(cur.finish(incarnation, lane_token));
        }
        cur.signatures.push(encode_signature_json(sig));
        cur.rows += 1;
    }

    if batch.release_ordinals.is_some() {
        if cur.rows + 1 > MAX_DO_PUBLICATION_ROWS {
            waves.push(cur.finish(incarnation, lane_token));
        }
        cur.release_ordinals = Some(encode_release_ordinals(batch.release_ordinals));
        cur.rows += 1;
    }

    if cur.rows > 0 {
        waves.push(cur.finish(incarnation, lane_token));
    }
    Ok(waves)
}

#[derive(Default)]
struct WaveBuilder {
    packs: Vec<JsonValue>,
    objects: Vec<JsonValue>,
    inode_values: Vec<JsonValue>,
    signatures: Vec<JsonValue>,
    release_ordinals: Option<JsonValue>,
    rows: usize,
    physical_bytes: usize,
    canonical_bytes: usize,
}

impl WaveBuilder {
    fn finish(&mut self, incarnation: i64, lane_token: Option<&str>) -> JsonValue {
        let taken = std::mem::take(self);
        assemble_publish_payload(
            incarnation,
            lane_token,
            taken.packs,
            taken.objects,
            taken.inode_values,
            taken.signatures,
            taken.release_ordinals.unwrap_or(JsonValue::Null),
        )
    }
}

fn topo_sort_objects<'a>(
    objects: &[&'a layerfs_storage::location::ObjectLocation],
) -> Vec<&'a layerfs_storage::location::ObjectLocation> {
    if objects.len() <= 1 {
        return objects.to_vec();
    }
    let mut by_id = HashMap::with_capacity(objects.len());
    for (idx, obj) in objects.iter().enumerate() {
        by_id.insert(obj.object_id, idx);
    }
    let mut indegree = vec![0usize; objects.len()];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); objects.len()];
    for (idx, obj) in objects.iter().enumerate() {
        if let Some(base) = obj.base {
            if let Some(&base_idx) = by_id.get(&base) {
                if base_idx != idx {
                    indegree[idx] += 1;
                    children[base_idx].push(idx);
                }
            }
        }
    }
    let mut queue = VecDeque::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(idx);
        }
    }
    let mut seen = vec![false; objects.len()];
    let mut out = Vec::with_capacity(objects.len());
    while let Some(idx) = queue.pop_front() {
        seen[idx] = true;
        out.push(objects[idx]);
        for &child in &children[idx] {
            indegree[child] -= 1;
            if indegree[child] == 0 {
                queue.push_back(child);
            }
        }
    }
    if out.len() < objects.len() {
        for (idx, obj) in objects.iter().enumerate() {
            if !seen[idx] {
                out.push(obj);
            }
        }
    }
    out
}

fn assemble_publish_payload(
    incarnation: i64,
    lane_token: Option<&str>,
    packs: Vec<JsonValue>,
    objects: Vec<JsonValue>,
    inode_values: Vec<JsonValue>,
    signatures: Vec<JsonValue>,
    release_ordinals: JsonValue,
) -> JsonValue {
    let mut pairs: Vec<(&str, JsonValue)> = vec![
        ("catalog_incarnation", JsonValue::Int(incarnation)),
        ("packs", JsonValue::Array(packs)),
        ("objects", JsonValue::Array(objects)),
        ("inode_values", JsonValue::Array(inode_values)),
        ("signatures", JsonValue::Array(signatures)),
        ("release_ordinals", release_ordinals),
    ];
    if let Some(token) = lane_token {
        pairs.push(("lane_token", JsonValue::Str(token.to_owned())));
    }
    JsonValue::object(pairs)
}

fn encode_pack_json(p: &PublishedPack) -> Result<JsonValue, PersistenceError> {
    let info = p.info();
    let dir = pack_directory(p)?;
    Ok(JsonValue::object([
        ("pack_id", JsonValue::Int(info.pack_id)),
        (
            "domain",
            JsonValue::Int(i64::from(info.domain == PackDomain::Payload)),
        ),
        ("digest", JsonValue::Str(hex_encode(info.key.as_bytes()))),
        ("length", JsonValue::Int(info.length as i64)),
        ("directory_b64", JsonValue::Str(b64_encode(dir))),
    ]))
}

fn encode_object_json(o: &layerfs_storage::location::ObjectLocation) -> JsonValue {
    let base = match o.base {
        Some(b) => JsonValue::Str(hex_encode(b.as_bytes())),
        None => JsonValue::Null,
    };
    JsonValue::object([
        (
            "object_id",
            JsonValue::Str(hex_encode(o.object_id.as_bytes())),
        ),
        ("role", JsonValue::Int(i64::from(o.role.code()))),
        (
            "canonical_length",
            JsonValue::Int(o.canonical_length as i64),
        ),
        ("pack_id", JsonValue::Int(o.pack_id)),
        ("group_number", JsonValue::Int(o.group_number as i64)),
        ("record_number", JsonValue::Int(o.record_number as i64)),
        ("base", base),
    ])
}

fn encode_inode_block_json(v: &EncodedBlock) -> JsonValue {
    JsonValue::object([
        ("first_ordinal", JsonValue::Int(i64::from(v.first))),
        ("last_ordinal", JsonValue::Int(i64::from(v.last))),
        ("body_b64", JsonValue::Str(b64_encode(&v.body))),
    ])
}

fn encode_signature_json(s: &layerfs_storage::location::SignatureRow) -> JsonValue {
    JsonValue::object([
        ("slot", JsonValue::Int(s.slot as i64)),
        ("stamp", JsonValue::Int(s.stamp as i64)),
        (
            "object_id",
            JsonValue::Str(hex_encode(s.object_id.as_bytes())),
        ),
        ("signature", JsonValue::Str(hex_encode(&s.signature))),
    ])
}

fn encode_release_ordinals(release_ordinals: Option<(u32, usize)>) -> JsonValue {
    match release_ordinals {
        Some((first, count)) => JsonValue::object([
            ("first", JsonValue::Int(i64::from(first))),
            ("count", JsonValue::Int(count as i64)),
        ]),
        None => JsonValue::Null,
    }
}

fn pack_directory(pack: &PublishedPack) -> Result<&[u8], PersistenceError> {
    let body = pack.body();
    let header = layout::parse_header(body).map_err(|_| PersistenceError::Malformed)?;
    body.get(..header.body_offset)
        .ok_or(PersistenceError::Malformed)
}

pub(crate) fn parse_lost_ids(reply: &JsonValue) -> Result<Vec<ObjectId>, PersistenceError> {
    let Some(arr) = reply.get("lost").and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    let mut lost = Vec::with_capacity(arr.len());
    for item in arr {
        let hex = item.as_str().ok_or(PersistenceError::Malformed)?;
        let bytes = hex_decode(hex).ok_or(PersistenceError::Malformed)?;
        let id = ObjectId::from_bytes(&bytes).map_err(|_| PersistenceError::Malformed)?;
        lost.push(id);
    }
    Ok(lost)
}
