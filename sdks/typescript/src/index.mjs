// Official TypeScript / Node.js SDK for ZEP v7.0.1 (Zero-copy Execution Protocol)
// Pure zero-dependency ES Module implementing 32-byte ZEP headers (Castagnoli CRC32C),
// deterministic ZEP-Canon codecs for all normative payloads, binary framing, and zepd discovery helpers.

export const MAGIC = new Uint8Array([0x5a, 0x45, 0x50, 0x00]); // "ZEP\0"
export const ZEP_VERSION = 0x01;
export const HEADER_SIZE = 32;
export const MAX_FRAME_PAYLOAD = 16 * 1024 * 1024;
export const MAX_CONTENT_PARTS = 64;
export const MAX_CAP_INDEX_ENTRIES = 4096;
export const MAX_DAG_STEPS = 64;
export const SLAB_DESCRIPTOR_LEN = 40;
export const APPROVAL_RESP_LEN = 113;

export const Flags = Object.freeze({
  E2EE: 0x01,
  COMPRESSED_ZSTD: 0x02,
  END_STREAM: 0x04,
  PRIORITY_HIGH: 0x08,
  BATCH_DAG: 0x10,
  SLAB: 0x20,
  CODEC_CANON: 0x40,
  TYPED_RESULT: 0x80,
});

export const Opcode = Object.freeze({
  HELLO: 0x01,
  AUTH: 0x02,
  CAP_INDEX: 0x03,
  CAP_SCHEMA: 0x04,
  EXEC: 0x05,
  EXEC_DAG: 0x06,
  DATA: 0x07,
  RESULT: 0x08,
  CANCEL: 0x09,
  WINDOW_UPDATE: 0x0a,
  HEARTBEAT: 0x0b,
  RESUME: 0x0c,
  ERROR: 0x0d,
  CLOSE: 0x0e,
  PROGRESS: 0x0f,
  SUBSCRIBE: 0x10,
  EVENT: 0x11,
  APPROVAL_REQ: 0x12,
  APPROVAL_RESP: 0x13,
});

const VALID_OPCODES = new Set(Object.values(Opcode));

export const Lane = Object.freeze({
  CONTROL: 0,
  INTERACTIVE: 1,
  TOOL_CALL: 2,
  BULK_STREAM: 3,
});

export const ErrorCode = Object.freeze({
  INVALID_MAGIC: 1,
  UNSUPPORTED_VERSION: 2,
  INVALID_OPCODE: 3,
  INVALID_LANE: 4,
  BAD_CRC: 5,
  PAYLOAD_TOO_LARGE: 6,
  INVALID_STATE: 7,
  AUTH_DENIED: 8,
  SCHEMA_DRIFT: 9,
  CAP_NOT_FOUND: 10,
  EXEC_FAILED: 11,
  DECODE_ERROR: 12,
  FLOW_CONTROL_VIOLATION: 13,
  CRYPTO_ERROR: 14,
  REPLAY_DETECTED: 15,
  TOKEN_EXPIRED: 16,
  SCOPE_DENIED: 17,
  LEASE_EXPIRED: 18,
  JOB_NOT_FOUND: 19,
  APPROVAL_DENIED: 20,
  APPROVAL_REQUIRED: 21,
});

export const MediaType = Object.freeze({
  UTF8_TEXT: 1,
  JSON: 2,
  IMAGE_PNG: 3,
  IMAGE_JPEG: 4,
  IMAGE_WEBP: 5,
  PDF: 6,
  AUDIO_WAV: 7,
  OCTET_STREAM: 8,
  ARROW_IPC: 9,
  MARKDOWN_SKILL: 10,
});

const VALID_MEDIA_TYPES = new Set(Object.values(MediaType));

export class ZepWireError extends Error {
  constructor(code, detail = "") {
    super(`ZEP wire error (${code})${detail ? `: ${detail}` : ""}`);
    this.name = "ZepWireError";
    this.code = code;
  }
}

// Castagnoli CRC32C lookup table (reflected polynomial 0x82F63B78).
const CRC32C_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let b = 0; b < 8; b++) {
    c = (c & 1) !== 0 ? (c >>> 1) ^ 0x82f63b78 : c >>> 1;
  }
  CRC32C_TABLE[i] = c >>> 0;
}

export function crc32c(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32C_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function assertUintRange(v, max, name) {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) {
    throw new RangeError(`${name} must be an integer in 0..${max}, got ${v}`);
  }
  return v;
}

function assertBigUintRange(v, max, name) {
  const big = typeof v === "bigint" ? v : BigInt(assertUintRange(v, Number.MAX_SAFE_INTEGER, name));
  if (big < 0n || big > max) {
    throw new RangeError(`${name} out of unsigned range`);
  }
  return big;
}

const MAX_U64 = (1n << 64n) - 1n;
const MAX_U128 = (1n << 128n) - 1n;

export function encodeFrameHeader(h) {
  const buf = new Uint8Array(HEADER_SIZE);
  const view = new DataView(buf.buffer);
  buf.set(MAGIC, 0);
  buf[4] = assertUintRange(h.version ?? ZEP_VERSION, 0xff, "version");
  buf[5] = assertUintRange(h.opcode, 0xff, "opcode");
  buf[6] = assertUintRange(h.flags, 0xff, "flags");
  buf[7] = assertUintRange(h.lane, 0xff, "lane");
  view.setUint32(8, assertUintRange(h.streamId, 0xffffffff, "streamId"), true);
  view.setUint32(12, assertUintRange(h.payloadLen, 0xffffffff, "payloadLen"), true);
  view.setBigUint64(16, assertBigUintRange(h.seq, MAX_U64, "seq"), true);
  view.setUint32(24, assertUintRange(h.epoch, 0xffffffff, "epoch"), true);
  const crc = crc32c(buf.subarray(0, 28));
  view.setUint32(28, crc, true);
  return buf;
}

export function decodeFrameHeader(buf, maxPayload = MAX_FRAME_PAYLOAD) {
  if (!(buf instanceof Uint8Array) || buf.length < HEADER_SIZE) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR, "short header");
  }
  if (
    buf[0] !== MAGIC[0] ||
    buf[1] !== MAGIC[1] ||
    buf[2] !== MAGIC[2] ||
    buf[3] !== MAGIC[3]
  ) {
    throw new ZepWireError(ErrorCode.INVALID_MAGIC);
  }
  const view = new DataView(buf.buffer, buf.byteOffset, HEADER_SIZE);
  const expectedCrc = view.getUint32(28, true);
  if (crc32c(buf.subarray(0, 28)) !== expectedCrc) {
    throw new ZepWireError(ErrorCode.BAD_CRC);
  }
  const version = buf[4];
  if (version !== ZEP_VERSION) {
    throw new ZepWireError(ErrorCode.UNSUPPORTED_VERSION);
  }
  const opcode = buf[5];
  if (!VALID_OPCODES.has(opcode)) {
    throw new ZepWireError(ErrorCode.INVALID_OPCODE);
  }
  const flags = buf[6];
  if (
    (flags & Flags.SLAB) !== 0 &&
    ((flags & Flags.E2EE) !== 0 || (flags & Flags.COMPRESSED_ZSTD) !== 0)
  ) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR, "conflicting SLAB flags");
  }
  const lane = buf[7];
  if (lane > 3) {
    throw new ZepWireError(ErrorCode.INVALID_LANE);
  }
  const streamId = view.getUint32(8, true);
  const payloadLen = view.getUint32(12, true);
  if (payloadLen > maxPayload) {
    throw new ZepWireError(ErrorCode.PAYLOAD_TOO_LARGE);
  }
  const seq = view.getBigUint64(16, true);
  const epoch = view.getUint32(24, true);
  return { version, opcode, flags, lane, streamId, payloadLen, seq, epoch };
}

class CanonWriter {
  constructor() {
    this.chunks = [];
    this.total = 0;
  }
  pushRaw(u8) {
    this.chunks.push(u8);
    this.total += u8.length;
  }
  u8(v) {
    this.pushRaw(new Uint8Array([assertUintRange(v, 0xff, "u8")]));
  }
  u16(v) {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, assertUintRange(v, 0xffff, "u16"), true);
    this.pushRaw(b);
  }
  u32(v) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, assertUintRange(v, 0xffffffff, "u32"), true);
    this.pushRaw(b);
  }
  u64(v) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, assertBigUintRange(v, MAX_U64, "u64"), true);
    this.pushRaw(b);
  }
  u128(v) {
    const big = assertBigUintRange(v, MAX_U128, "u128");
    const b = new Uint8Array(16);
    const dv = new DataView(b.buffer);
    dv.setBigUint64(0, big & 0xffffffffffffffffn, true);
    dv.setBigUint64(8, (big >> 64n) & 0xffffffffffffffffn, true);
    this.pushRaw(b);
  }
  hash32(h) {
    if (!(h instanceof Uint8Array) || h.length !== 32) {
      throw new TypeError("hash must be 32-byte Uint8Array");
    }
    this.pushRaw(h);
  }
  str(s) {
    const raw = textEncoder.encode(s);
    if (raw.length > 0xffff) {
      // q03: reject rather than silently truncating (which could change a resource URI).
      throw new RangeError(
        `ZEP-Canon string is ${raw.length} UTF-8 bytes; limit is 65535`,
      );
    }
    this.u16(raw.length);
    this.pushRaw(raw);
  }
  bytes(b) {
    this.u32(b.length);
    this.pushRaw(b);
  }
  finish() {
    const out = new Uint8Array(this.total);
    let off = 0;
    for (const c of this.chunks) {
      out.set(c, off);
      off += c.length;
    }
    return out;
  }
}

class CanonReader {
  constructor(buf) {
    this.buf = buf;
    this.pos = 0;
  }
  take(n) {
    if (this.pos + n > this.buf.length) {
      throw new ZepWireError(ErrorCode.DECODE_ERROR, "unexpected EOF");
    }
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  u8() {
    return this.take(1)[0];
  }
  u16() {
    const s = this.take(2);
    return new DataView(s.buffer, s.byteOffset, 2).getUint16(0, true);
  }
  u32() {
    const s = this.take(4);
    return new DataView(s.buffer, s.byteOffset, 4).getUint32(0, true);
  }
  u64() {
    const s = this.take(8);
    return new DataView(s.buffer, s.byteOffset, 8).getBigUint64(0, true);
  }
  u128() {
    const s = this.take(16);
    const dv = new DataView(s.buffer, s.byteOffset, 16);
    const lo = dv.getBigUint64(0, true);
    const hi = dv.getBigUint64(8, true);
    return lo | (hi << 64n);
  }
  hash32() {
    return new Uint8Array(this.take(32));
  }
  str() {
    const n = this.u16();
    const raw = this.take(n);
    try {
      return textDecoder.decode(raw);
    } catch {
      throw new ZepWireError(ErrorCode.DECODE_ERROR, "invalid UTF-8");
    }
  }
  bytes() {
    const n = this.u32();
    return new Uint8Array(this.take(n));
  }
  finish() {
    if (this.pos !== this.buf.length) {
      throw new ZepWireError(ErrorCode.DECODE_ERROR, "trailing bytes");
    }
  }
}

export const MAX_CAP_INDEX_PAGE = 4096;

export function encodeCapIndexQueryCanon(query) {
  const w = new CanonWriter();
  const limit = Number(query.limit ?? 0);
  if (limit > MAX_CAP_INDEX_PAGE) {
    throw new ZepWireError(ErrorCode.PAYLOAD_TOO_LARGE, "CAP_INDEX limit too large");
  }
  w.u32(Number(query.offset ?? 0));
  w.u32(limit);
  w.str(query.filter ?? "");
  return w.finish();
}

export function decodeCapIndexQueryCanon(buf) {
  const r = new CanonReader(buf);
  const offset = r.u32();
  const limit = r.u32();
  if (limit > MAX_CAP_INDEX_PAGE) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR, "CAP_INDEX limit too large");
  }
  const filter = r.str();
  r.finish();
  return { offset, limit, filter };
}

export function encodeCapIndexCanon(payload) {
  const w = new CanonWriter();
  w.u32(payload.entries.length);
  for (const e of payload.entries) {
    w.u32(e.capId);
    w.hash32(e.schemaBlake3);
    w.str(e.name);
    w.str(e.tags);
  }
  return w.finish();
}

export function decodeCapIndexCanon(buf) {
  const r = new CanonReader(buf);
  const count = r.u32();
  if (count > MAX_CAP_INDEX_ENTRIES) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const entries = [];
  for (let i = 0; i < count; i++) {
    const capId = r.u32();
    const schemaBlake3 = r.hash32();
    const name = r.str();
    const tags = r.str();
    entries.push({ capId, name, tags, schemaBlake3 });
  }
  r.finish();
  return { entries };
}

export function encodeCapSchemaCanon(payload) {
  const w = new CanonWriter();
  w.u32(payload.capId);
  w.hash32(payload.schemaBlake3);
  w.bytes(payload.schemaBytes);
  return w.finish();
}

export function decodeCapSchemaCanon(buf) {
  const r = new CanonReader(buf);
  const capId = r.u32();
  const schemaBlake3 = r.hash32();
  const schemaBytes = r.bytes();
  r.finish();
  return { capId, schemaBlake3, schemaBytes };
}

export function encodeExecCanon(req) {
  const w = new CanonWriter();
  w.u32(req.capId);
  w.hash32(req.schemaBlake3);
  w.u128(req.idempotencyKey);
  w.bytes(req.arg);
  return w.finish();
}

export function decodeExecCanon(buf) {
  const r = new CanonReader(buf);
  const capId = r.u32();
  const schemaBlake3 = r.hash32();
  const idempotencyKey = r.u128();
  const arg = r.bytes();
  r.finish();
  return { capId, schemaBlake3, idempotencyKey, arg };
}

export function encodeExecDagCanon(req) {
  const w = new CanonWriter();
  w.u128(req.idempotencyKey);
  w.u32(req.steps.length);
  for (const s of req.steps) {
    w.u32(s.capId);
    w.hash32(s.schemaBlake3);
    w.bytes(s.arg);
  }
  return w.finish();
}

export function decodeExecDagCanon(buf) {
  const r = new CanonReader(buf);
  const idempotencyKey = r.u128();
  const count = r.u32();
  if (count > MAX_DAG_STEPS) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const steps = [];
  for (let i = 0; i < count; i++) {
    const capId = r.u32();
    const schemaBlake3 = r.hash32();
    const arg = r.bytes();
    steps.push({ capId, schemaBlake3, arg });
  }
  r.finish();
  return { idempotencyKey, steps };
}

export function encodeResultCanon(res) {
  const w = new CanonWriter();
  w.u32(res.status);
  w.bytes(res.body);
  return w.finish();
}

export function decodeResultCanon(buf) {
  const r = new CanonReader(buf);
  const status = r.u32();
  const body = r.bytes();
  r.finish();
  return { status, body };
}

export function encodeTypedResultCanon(res) {
  const w = new CanonWriter();
  w.u32(res.status);
  w.u16(res.parts.length);
  for (const p of res.parts) {
    w.u16(p.mediaType);
    w.u8(p.isSlab ? 1 : 0);
    w.u8(p.isUntrusted ? 1 : 0);
    w.bytes(p.data);
  }
  return w.finish();
}

export function decodeTypedResultCanon(buf) {
  const r = new CanonReader(buf);
  const status = r.u32();
  const count = r.u16();
  if (count > MAX_CONTENT_PARTS) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const parts = [];
  for (let i = 0; i < count; i++) {
    const mediaType = r.u16();
    if (!VALID_MEDIA_TYPES.has(mediaType)) {
      throw new ZepWireError(ErrorCode.DECODE_ERROR);
    }
    const slabFlag = r.u8();
    if (slabFlag > 1) {
      throw new ZepWireError(ErrorCode.DECODE_ERROR);
    }
    const reserved = r.u8();
    if (reserved > 1) {
      throw new ZepWireError(ErrorCode.DECODE_ERROR, "invalid taint flag byte");
    }
    const data = r.bytes();
    if (slabFlag === 1 && data.length !== SLAB_DESCRIPTOR_LEN) {
      throw new ZepWireError(ErrorCode.DECODE_ERROR);
    }
    parts.push({
      mediaType,
      isSlab: slabFlag === 1,
      isUntrusted: reserved === 1,
      data,
    });
  }
  r.finish();
  return { status, parts };
}

export function encodeProgressCanon(p) {
  const w = new CanonWriter();
  w.u32(p.streamId);
  w.u64(p.completed);
  w.u64(p.total);
  w.str(p.stage);
  return w.finish();
}

export function decodeProgressCanon(buf) {
  const r = new CanonReader(buf);
  const streamId = r.u32();
  const completed = r.u64();
  const total = r.u64();
  const stage = r.str();
  r.finish();
  return { streamId, completed, total, stage };
}

export function encodeSubscribeCanon(s) {
  const w = new CanonWriter();
  w.u32(s.subId);
  w.u8(s.unsubscribe ? 1 : 0);
  w.str(s.uri);
  return w.finish();
}

export function decodeSubscribeCanon(buf) {
  const r = new CanonReader(buf);
  const subId = r.u32();
  const unsub = r.u8();
  if (unsub > 1) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const uri = r.str();
  r.finish();
  return { subId, unsubscribe: unsub === 1, uri };
}

export function encodeEventCanon(ev) {
  const w = new CanonWriter();
  w.u32(ev.subId);
  w.u64(ev.revision);
  w.u16(ev.mediaType);
  w.str(ev.uri);
  w.bytes(ev.data);
  return w.finish();
}

export function decodeEventCanon(buf) {
  const r = new CanonReader(buf);
  const subId = r.u32();
  const revision = r.u64();
  const mediaType = r.u16();
  if (!VALID_MEDIA_TYPES.has(mediaType)) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const uri = r.str();
  const data = r.bytes();
  r.finish();
  return { subId, revision, mediaType, uri, data };
}

export function encodeApprovalReqCanon(req) {
  const w = new CanonWriter();
  w.u64(req.approvalId);
  w.u32(req.capId);
  w.hash32(req.argsBlake3);
  w.str(req.summary);
  return w.finish();
}

export function decodeApprovalReqCanon(buf) {
  const r = new CanonReader(buf);
  const approvalId = r.u64();
  const capId = r.u32();
  const argsBlake3 = r.hash32();
  const summary = r.str();
  r.finish();
  return { approvalId, capId, argsBlake3, summary };
}

export function encodeApprovalRespCanon(resp) {
  if (resp.approverPubkey.length !== 32 || resp.signature.length !== 64) {
    throw new TypeError("approverPubkey must be 32B and signature 64B");
  }
  const w = new CanonWriter();
  w.u64(resp.approvalId);
  w.u8(resp.approved ? 1 : 0);
  w.u64(resp.expiresAtUnix);
  w.pushRaw(resp.approverPubkey);
  w.pushRaw(resp.signature);
  return w.finish();
}

export function decodeApprovalRespCanon(buf) {
  if (buf.length !== APPROVAL_RESP_LEN) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, APPROVAL_RESP_LEN);
  const approvalId = dv.getBigUint64(0, true);
  const approvedByte = buf[8];
  if (approvedByte > 1) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const expiresAtUnix = dv.getBigUint64(9, true);
  const approverPubkey = new Uint8Array(buf.subarray(17, 49));
  const signature = new Uint8Array(buf.subarray(49, 113));
  return {
    approvalId,
    approved: approvedByte === 1,
    expiresAtUnix,
    approverPubkey,
    signature,
  };
}

const VALID_ERROR_CODES = new Set(Object.values(ErrorCode));
const MAX_HTTP_DISCOVERY_BYTES = 1024 * 1024;

export function encodeErrorPayload(err) {
  const w = new CanonWriter();
  w.u16(err.code);
  w.str(err.message);
  return w.finish();
}

export function decodeErrorPayload(buf) {
  const r = new CanonReader(buf);
  const code = r.u16();
  if (!VALID_ERROR_CODES.has(code)) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR, "unknown error code");
  }
  const message = r.str();
  r.finish();
  return { code, message };
}

export function encodeWindowUpdate(upd) {
  const w = new CanonWriter();
  w.u32(upd.streamId);
  w.u32(upd.creditDelta);
  return w.finish();
}

export function decodeWindowUpdate(buf) {
  if (!(buf instanceof Uint8Array) || buf.length !== 8) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, 8);
  return {
    streamId: dv.getUint32(0, true),
    creditDelta: dv.getUint32(4, true),
  };
}

export function encodeResumePayload(req) {
  const w = new CanonWriter();
  w.u64(req.jobId);
  w.u64(req.byteOffset);
  return w.finish();
}

export function decodeResumePayload(buf) {
  if (!(buf instanceof Uint8Array) || buf.length !== 16) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, 16);
  return {
    jobId: dv.getBigUint64(0, true),
    byteOffset: dv.getBigUint64(8, true),
  };
}

export function encodeSlabDescriptor(desc) {
  const w = new CanonWriter();
  w.u64(desc.length);
  w.hash32(desc.blake3);
  return w.finish();
}

export function decodeSlabDescriptor(buf) {
  if (!(buf instanceof Uint8Array) || buf.length !== SLAB_DESCRIPTOR_LEN) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR);
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, SLAB_DESCRIPTOR_LEN);
  return {
    length: dv.getBigUint64(0, true),
    blake3: new Uint8Array(buf.subarray(8, 40)),
  };
}

export function packBinaryFrame(header, payload) {
  if (!(payload instanceof Uint8Array)) {
    throw new TypeError("payload must be a Uint8Array");
  }
  const hdrBytes = encodeFrameHeader({ ...header, payloadLen: payload.length });
  const out = new Uint8Array(HEADER_SIZE + payload.length);
  out.set(hdrBytes, 0);
  out.set(payload, HEADER_SIZE);
  return out;
}

export function unpackBinaryFrame(buf, maxPayload = MAX_FRAME_PAYLOAD) {
  const header = decodeFrameHeader(buf, maxPayload);
  if (buf.length !== HEADER_SIZE + header.payloadLen) {
    throw new ZepWireError(ErrorCode.DECODE_ERROR, "frame payload length mismatch");
  }
  return {
    header,
    payload: new Uint8Array(buf.subarray(HEADER_SIZE)),
  };
}

function validateHttpUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new TypeError(`invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TypeError(`unsupported URL scheme '${parsed.protocol}' (only http/https allowed)`);
  }
  return rawUrl;
}

async function readBoundedJson(resp, label) {
  const text = await resp.text();
  if (text.length > MAX_HTTP_DISCOVERY_BYTES) {
    throw new Error(`${label} response exceeded 1 MiB safety limit`);
  }
  return JSON.parse(text);
}

export async function discoverWellKnown(baseUrl, timeoutMs = 5000) {
  const clean = validateHttpUrl(baseUrl.replace(/\/+$/, ""));
  const url = clean.endsWith("/.well-known/zep.json")
    ? clean
    : `${clean}/.well-known/zep.json`;
  const resp = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) {
    throw new Error(`ZEP discovery failed (${resp.status}) at ${url}`);
  }
  return await readBoundedJson(resp, "ZEP discovery");
}

export async function exchangeToken(baseUrl, request, timeoutMs = 5000) {
  const clean = validateHttpUrl(baseUrl.replace(/\/+$/, ""));
  const url = clean.endsWith("/zep/token") ? clean : `${clean}/zep/token`;
  const resp = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) {
    throw new Error(`ZEP token exchange failed (${resp.status}) at ${url}`);
  }
  return await readBoundedJson(resp, "ZEP token exchange");
}

function jcsEncode(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError("JCS rejects non-finite numbers");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map(jcsEncode).join(",") + "]";
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      parts.push(JSON.stringify(key) + ":" + jcsEncode(value[key]));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new TypeError(`unsupported JSON type: ${typeof value}`);
}

/**
 * RFC 8785 (JCS) canonical JSON string. Object keys are sorted by UTF-16 code units, strings
 * use minimal escaping, and numbers use ECMAScript `Number::toString` (the JCS reference).
 */
export function canonicalizeJson(raw) {
  const value = typeof raw === "string" ? JSON.parse(raw) : raw;
  return jcsEncode(value);
}

/**
 * Ergonomic helper defining a typed ZEP capability with RFC 8785 JCS canonicalized schema.
 */
export function defineZepTool({ capId, name, tags = "", schema = { type: "object", properties: {} }, handler }) {
  if (!Number.isInteger(capId) || capId <= 0) {
    throw new RangeError("capId must be a positive integer");
  }
  if (typeof name !== "string" || name.trim().length === 0) {
    throw new TypeError("name must be a non-empty string");
  }
  if (typeof handler !== "function") {
    throw new TypeError("handler must be a function");
  }
  const schemaJson = canonicalizeJson(schema);
  return Object.freeze({
    capId,
    name,
    tags,
    schemaJson,
    invoke: (args) => handler(args),
  });
}
