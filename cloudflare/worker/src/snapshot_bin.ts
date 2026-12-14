import { Blake3Hasher, snapshotBindingDigest } from "./hash";
import { toBytes, toOptBytes } from "./types";

export const BIN_SNAPSHOT_MAGIC = new Uint8Array([0x4c, 0x46, 0x53, 0x4e, 0x41, 0x50, 0x30, 0x31]); // LFSNAP01
export const BIN_SNAPSHOT_END_MAGIC = new Uint8Array([0x4c, 0x46, 0x53, 0x45, 0x4e, 0x44, 0x30, 0x31]); // LFSEND01
export const BIN_SNAPSHOT_CONTENT_TYPE = "application/vnd.layerfs.snapshot; version=1";

const TEXT_ENCODER = new TextEncoder();

export const SNAPSHOT_TABLE_IDS: Readonly<Record<string, number>> = {
  store_policy: 1,
  store_totals: 2,
  history_meta: 3,
  pack: 4,
  object_location: 5,
  inode_value_block: 6,
  content_signature: 7,
  layer_stack: 8,
  layer: 9,
  commit: 10,
  branch: 11,
  scope_allocator: 12,
  binding_hint_block: 13,
  layer_lineage: 14,
  commit_lineage: 15,
  absorbed: 16,
  reach: 17,
  file_digest: 18,
  branch_retired: 19,
  layer_stack_retired: 20,
  path_removed: 21,
  project_epoch: 22,
  gc_intent: 23,
};

export class BinBuf {
  private buf: Uint8Array;
  private len = 0;

  constructor(initialCap = 64 * 1024) {
    this.buf = new Uint8Array(initialCap);
  }

  reset(): void {
    this.len = 0;
  }

  length(): number {
    return this.len;
  }

  view(): Uint8Array {
    return this.buf.subarray(0, this.len);
  }

  private ensure(extra: number): void {
    const need = this.len + extra;
    if (need <= this.buf.length) {
      return;
    }
    let nextCap = this.buf.length * 2;
    while (nextCap < need) {
      nextCap *= 2;
    }
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.len), 0);
    this.buf = next;
  }

  writeU8(v: number): void {
    this.ensure(1);
    this.buf[this.len++] = v & 0xff;
  }

  writeU32Le(v: number): void {
    this.ensure(4);
    this.buf[this.len++] = v & 0xff;
    this.buf[this.len++] = (v >>> 8) & 0xff;
    this.buf[this.len++] = (v >>> 16) & 0xff;
    this.buf[this.len++] = (v >>> 24) & 0xff;
  }

  writeU64Le(v: number): void {
    this.ensure(8);
    let big = BigInt(v);
    for (let i = 0; i < 8; i++) {
      this.buf[this.len++] = Number(big & 0xffn);
      big >>= 8n;
    }
  }

  writeUVarint(v: number): void {
    if (v >= 0 && v < 0x80) {
      this.writeU8(v);
      return;
    }
    if (v >= 0 && v <= 0xffffffff) {
      this.ensure(5);
      let n = v >>> 0;
      while (n >= 0x80) {
        this.buf[this.len++] = (n & 0x7f) | 0x80;
        n >>>= 7;
      }
      this.buf[this.len++] = n;
      return;
    }
    this.writeBigUVarint(BigInt.asUintN(64, BigInt(v)));
  }

  writeBigUVarint(big: bigint): void {
    this.ensure(10);
    let n = big;
    while (n >= 0x80n) {
      this.buf[this.len++] = Number(n & 0x7fn) | 0x80;
      n >>= 7n;
    }
    this.buf[this.len++] = Number(n);
  }

  writeIVarint(v: number): void {
    if (v >= 0 && v <= 63) {
      this.writeU8(v << 1);
      return;
    }
    const b = BigInt(v);
    const zigzag = b >= 0n ? b << 1n : ((-b) << 1n) - 1n;
    this.writeBigUVarint(zigzag);
  }

  writeOptIVarint(v: SqlStorageValue): void {
    if (v === null || v === undefined) {
      this.writeU8(0);
    } else {
      this.writeU8(1);
      this.writeIVarint(v as number);
    }
  }

  writeRawBytes(bytes: Uint8Array): void {
    this.ensure(bytes.length);
    this.buf.set(bytes, this.len);
    this.len += bytes.length;
  }

  writeBytes(v: SqlStorageValue): void {
    const b = toBytes(v);
    this.writeUVarint(b.length);
    this.writeRawBytes(b);
  }

  writeOptBytes(v: SqlStorageValue): void {
    const b = toOptBytes(v);
    if (!b) {
      this.writeU8(0);
      return;
    }
    this.writeUVarint(b.length + 1);
    this.writeRawBytes(b);
  }

  writeStr(v: SqlStorageValue): void {
    const b = TEXT_ENCODER.encode(String(v));
    this.writeUVarint(b.length);
    this.writeRawBytes(b);
  }

  writeOptStr(v: SqlStorageValue): void {
    if (v === null || v === undefined) {
      this.writeU8(0);
      return;
    }
    const b = TEXT_ENCODER.encode(String(v));
    this.writeUVarint(b.length + 1);
    this.writeRawBytes(b);
  }
}

export function encodeBinHeader(params: {
  schemaVersion: number;
  catalogId: Uint8Array;
  incarnation: number;
  snapshotSeq: number;
  r2Prefix: string;
  bindingKey: Uint8Array;
}): Uint8Array {
  const b = new BinBuf(256);
  b.writeRawBytes(BIN_SNAPSHOT_MAGIC);
  b.writeU8(0x01); // Header frame
  b.writeU32Le(params.schemaVersion);
  b.writeRawBytes(params.catalogId);
  b.writeU64Le(params.incarnation);
  b.writeU64Le(params.snapshotSeq);
  b.writeStr(params.r2Prefix);
  b.writeRawBytes(snapshotBindingDigest(params.bindingKey));
  return b.view().slice();
}

export function encodeBinRow(table: string, r: Record<string, SqlStorageValue>, out: BinBuf): void {
  switch (table) {
    case "store_policy":
      out.writeIVarint(r.schema_version as number);
      out.writeIVarint(r.format_profile as number);
      out.writeIVarint(r.small_file_threshold_bytes as number);
      out.writeIVarint(r.whole_file_delta_max_depth as number);
      out.writeIVarint(r.chunk_delta_max_depth as number);
      out.writeIVarint(r.metadata_delta_max_depth as number);
      out.writeUVarint(r.next_pack_id as number);
      out.writeUVarint(r.next_ordinal as number);
      out.writeBytes(r.trace_salt);
      return;
    case "store_totals":
      out.writeUVarint(r.logical as number);
      out.writeUVarint(r.canonical as number);
      out.writeUVarint(r.stored as number);
      out.writeUVarint(r.metadata as number);
      out.writeUVarint(r.init_entries as number);
      out.writeUVarint(r.init_files as number);
      out.writeUVarint(r.init_bytes as number);
      out.writeUVarint(r.init_canonical as number);
      out.writeUVarint(r.init_stored as number);
      out.writeUVarint(r.init_metadata as number);
      out.writeUVarint(r.init_millis as number);
      return;
    case "history_meta":
      out.writeBytes(r.catalog_id);
      out.writeUVarint(r.catalog_incarnation as number);
      out.writeBytes(r.binding_key);
      out.writeUVarint(r.identity_format as number);
      out.writeUVarint(r.schema_version as number);
      out.writeIVarint(r.next_history_serial as number);
      out.writeStr(r.schema_source);
      out.writeStr(r.schema_definition);
      return;
    case "pack":
      out.writeUVarint(r.pack_id as number);
      out.writeUVarint(r.domain as number);
      out.writeBytes(r.digest);
      out.writeUVarint(r.length as number);
      out.writeBytes(r.directory);
      return;
    case "object_location":
      out.writeBytes(r.object_id);
      out.writeUVarint(r.role as number);
      out.writeUVarint(r.canonical_length as number);
      out.writeUVarint(r.pack_id as number);
      out.writeUVarint(r.group_number as number);
      out.writeUVarint(r.record_number as number);
      out.writeOptBytes(r.ancestors);
      return;
    case "inode_value_block":
      out.writeUVarint(r.first_ordinal as number);
      out.writeUVarint(r.last_ordinal as number);
      out.writeBytes(r.body);
      return;
    case "content_signature":
      out.writeUVarint(r.slot as number);
      out.writeUVarint(r.stamp as number);
      out.writeBytes(r.object_id);
      out.writeBytes(r.signature);
      return;
    case "layer_stack":
      out.writeBytes(r.layer_stack_id);
      out.writeStr(r.name);
      out.writeBytes(r.scope_id);
      out.writeBytes(r.profile_id);
      out.writeBytes(r.head_layer_id);
      return;
    case "layer":
      out.writeBytes(r.layer_id);
      out.writeBytes(r.layer_stack_id);
      out.writeOptBytes(r.parent_layer_id);
      out.writeBytes(r.root_id);
      out.writeOptBytes(r.source_branch_id);
      out.writeUVarint(r.logical as number);
      out.writeBytes(r.overwrote);
      out.writeOptBytes(r.source_commit_id);
      out.writeIVarint(r.history_serial as number);
      return;
    case "commit":
      out.writeBytes(r.commit_id);
      out.writeBytes(r.layer_stack_id);
      out.writeBytes(r.root_id);
      out.writeOptBytes(r.parent_commit_id);
      out.writeBytes(r.base_layer_id);
      out.writeOptBytes(r.second_parent_id);
      out.writeOptBytes(r.branch_id);
      out.writeUVarint(r.via as number);
      out.writeOptStr(r.message);
      out.writeOptBytes(r.merged_from_id);
      out.writeIVarint(r.created_ms as number);
      out.writeUVarint(r.logical as number);
      out.writeUVarint(r.new_canonical as number);
      out.writeUVarint(r.new_stored as number);
      out.writeUVarint(r.new_metadata as number);
      out.writeBytes(r.lww);
      out.writeOptBytes(r.displaced_id);
      out.writeOptBytes(r.attempt);
      out.writeIVarint(r.history_serial as number);
      out.writeOptStr(r.caller);
      return;
    case "branch":
      out.writeBytes(r.branch_id);
      out.writeBytes(r.layer_stack_id);
      out.writeStr(r.name);
      out.writeBytes(r.base_layer_id);
      out.writeOptBytes(r.forked_from_id);
      out.writeOptBytes(r.head_commit_id);
      return;
    case "scope_allocator":
      out.writeBytes(r.scope_id);
      out.writeUVarint(r.highwater as number);
      out.writeBytes(r.authority_id);
      return;
    case "binding_hint_block":
      out.writeUVarint(r.grp as number);
      out.writeUVarint(r.seq as number);
      out.writeBytes(r.body);
      return;
    case "layer_lineage":
      out.writeBytes(r.layer_id);
      out.writeBytes(r.layer_stack_id);
      out.writeUVarint(r.height as number);
      out.writeUVarint(r.overwrote_count as number);
      return;
    case "commit_lineage":
      out.writeBytes(r.commit_id);
      out.writeBytes(r.run);
      out.writeUVarint(r.depth as number);
      out.writeUVarint(r.newest as number);
      out.writeOptBytes(r.merged);
      return;
    case "absorbed":
      out.writeBytes(r.run);
      out.writeUVarint(r.depth as number);
      out.writeUVarint(r.height as number);
      return;
    case "reach":
      out.writeBytes(r.key);
      out.writeUVarint(r.x as number);
      out.writeUVarint(r.height as number);
      return;
    case "file_digest":
      out.writeBytes(r.digest);
      out.writeUVarint(r.length as number);
      out.writeBytes(r.root);
      return;
    case "branch_retired":
      out.writeBytes(r.branch_id);
      out.writeUVarint(r.removed_ms as number);
      return;
    case "layer_stack_retired":
      out.writeBytes(r.layer_stack_id);
      out.writeUVarint(r.deleted_ms as number);
      return;
    case "path_removed":
      out.writeBytes(r.layer_stack_id);
      out.writeBytes(r.path_key);
      out.writeBytes(r.path);
      out.writeUVarint(r.frontier_serial as number);
      out.writeUVarint(r.removed_ms as number);
      return;
    case "project_epoch":
      out.writeBytes(r.layer_stack_id);
      out.writeUVarint(r.epoch as number);
      return;
    case "gc_intent":
      out.writeBytes(r.op_id);
      out.writeStr(r.kind);
      out.writeStr(r.scope_kind);
      out.writeBytes(r.scope_id);
      out.writeOptStr(r.workspace);
      out.writeOptStr(r.sandbox);
      out.writeOptStr(r.machine);
      out.writeOptStr(r.project);
      out.writeOptStr(r.branch);
      out.writeOptStr(r.owner_runtime);
      out.writeOptStr(r.owner_boot);
      out.writeStr(r.state);
      out.writeUVarint(r.uncertain as number);
      out.writeOptStr(r.phase);
      out.writeOptIVarint(r.generation);
      out.writeOptStr(r.artifact);
      out.writeOptIVarint(r.high_water);
      out.writeOptStr(r.evidence);
      out.writeIVarint(r.updated_ms as number);
      return;
    default:
      throw new Error(`unknown snapshot table ${table}`);
  }
}

export function encodeBinFooter(snapshotSeq: number, rowCount: number, digest: Uint8Array): Uint8Array {
  const b = new BinBuf(64);
  b.writeU8(0x03); // Footer frame
  b.writeRawBytes(BIN_SNAPSHOT_END_MAGIC);
  b.writeU64Le(snapshotSeq);
  b.writeU64Le(rowCount);
  b.writeRawBytes(digest);
  return b.view().slice();
}

/**
 * Buffers streamed chunks and emits exact fixed-size multipart parts to R2
 * (required by R2: every non-trailing part must have identical byte length).
 */
export class MultipartPartBuffer {
  private multipart: R2MultipartUpload | null = null;
  private readonly uploadedParts: R2UploadedPart[] = [];
  private partNumber = 1;
  private buffered: Uint8Array[] = [];
  private bufferedBytes = 0;
  totalBytes = 0;

  constructor(
    private readonly bucket: R2Bucket,
    private readonly key: string,
    private readonly putOptions: R2PutOptions,
    private readonly multipartPartBytes = 5 * 1024 * 1024,
  ) {}

  async write(chunk: Uint8Array): Promise<void> {
    if (chunk.byteLength === 0) {
      return;
    }
    this.totalBytes += chunk.byteLength;
    this.buffered.push(chunk);
    this.bufferedBytes += chunk.byteLength;
    while (this.bufferedBytes >= this.multipartPartBytes) {
      if (!this.multipart) {
        this.multipart = await this.bucket.createMultipartUpload(this.key, this.putOptions);
      }
      const payload = this.takeExact(this.multipartPartBytes);
      const part = await this.multipart.uploadPart(this.partNumber++, payload);
      this.uploadedParts.push(part);
    }
  }

  async finish(): Promise<number> {
    if (this.multipart) {
      while (this.bufferedBytes >= this.multipartPartBytes) {
        const payload = this.takeExact(this.multipartPartBytes);
        const part = await this.multipart.uploadPart(this.partNumber++, payload);
        this.uploadedParts.push(part);
      }
      if (this.bufferedBytes > 0) {
        const tail = this.takeExact(this.bufferedBytes);
        const part = await this.multipart.uploadPart(this.partNumber++, tail);
        this.uploadedParts.push(part);
      }
      await this.multipart.complete(this.uploadedParts);
    } else {
      const single = this.takeExact(this.bufferedBytes);
      await this.bucket.put(this.key, single, this.putOptions);
    }
    return this.totalBytes;
  }

  async abort(): Promise<void> {
    if (this.multipart) {
      try {
        await this.multipart.abort();
      } catch {
        // ignore abort error
      }
    }
  }

  private takeExact(exactLen: number): Uint8Array {
    if (exactLen === 0) {
      return new Uint8Array(0);
    }
    const out = new Uint8Array(exactLen);
    let copied = 0;
    while (copied < exactLen && this.buffered.length > 0) {
      const head = this.buffered[0];
      const need = exactLen - copied;
      if (head.byteLength <= need) {
        out.set(head, copied);
        copied += head.byteLength;
        this.buffered.shift();
      } else {
        out.set(head.subarray(0, need), copied);
        this.buffered[0] = head.subarray(need);
        copied += need;
      }
    }
    this.bufferedBytes -= exactLen;
    return out;
  }
}

export class BinR2Uploader {
  private readonly hasher = new Blake3Hasher();
  private readonly parts: MultipartPartBuffer;

  constructor(
    bucket: R2Bucket,
    key: string,
    putOptions: R2PutOptions,
    multipartPartBytes = 5 * 1024 * 1024,
  ) {
    this.parts = new MultipartPartBuffer(bucket, key, putOptions, multipartPartBytes);
  }

  async writeHashed(chunk: Uint8Array): Promise<void> {
    if (chunk.byteLength === 0) {
      return;
    }
    this.hasher.update(chunk);
    await this.parts.write(chunk);
  }

  async finish(snapshotSeq: number, rowCount: number): Promise<number> {
    const footer = encodeBinFooter(snapshotSeq, rowCount, this.hasher.finalize());
    await this.parts.write(footer);
    return await this.parts.finish();
  }

  async abort(): Promise<void> {
    await this.parts.abort();
  }
}
