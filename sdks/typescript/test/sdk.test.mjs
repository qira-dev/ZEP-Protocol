import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ErrorCode,
  canonicalizeJson,
  Flags,
  Lane,
  MediaType,
  Opcode,
  ZepWireError,
  decodeApprovalReqCanon,
  decodeApprovalRespCanon,
  decodeCapIndexCanon,
  decodeCapIndexQueryCanon,
  decodeCapSchemaCanon,
  decodeErrorPayload,
  decodeEventCanon,
  decodeExecCanon,
  decodeExecDagCanon,
  decodeFrameHeader,
  decodeProgressCanon,
  decodeResultCanon,
  decodeResumePayload,
  decodeSlabDescriptor,
  decodeSubscribeCanon,
  decodeTypedResultCanon,
  decodeWindowUpdate,
  discoverWellKnown,
  encodeApprovalReqCanon,
  encodeApprovalRespCanon,
  encodeCapIndexCanon,
  encodeCapIndexQueryCanon,
  encodeCapSchemaCanon,
  encodeErrorPayload,
  encodeEventCanon,
  encodeExecCanon,
  encodeExecDagCanon,
  encodeFrameHeader,
  encodeProgressCanon,
  encodeResultCanon,
  encodeResumePayload,
  encodeSlabDescriptor,
  encodeSubscribeCanon,
  encodeTypedResultCanon,
  encodeWindowUpdate,
  exchangeToken,
  packBinaryFrame,
  unpackBinaryFrame,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_DIR = path.resolve(__dirname, "..", "..", "..", "spec", "vectors");
const enc = new TextEncoder();

function readVec(name) {
  return new Uint8Array(fs.readFileSync(path.join(VECTORS_DIR, name)));
}

function filled(byte, len) {
  return new Uint8Array(len).fill(byte);
}

test("32-byte FrameHeader + CRC32C golden vectors (valid and BadCrc)", () => {
  const hdr = {
    version: 1,
    opcode: Opcode.EXEC,
    flags: Flags.E2EE | Flags.END_STREAM | Flags.CODEC_CANON,
    lane: Lane.TOOL_CALL,
    streamId: 7,
    payloadLen: 512,
    seq: 42n,
    epoch: 3,
  };
  const expected = readVec("header_exec.bin");
  assert.deepEqual(encodeFrameHeader(hdr), expected);
  assert.deepEqual(decodeFrameHeader(expected), hdr);

  const bad = readVec("header_bad_crc.bin");
  assert.throws(
    () => decodeFrameHeader(bad),
    (err) => err instanceof ZepWireError && err.code === ErrorCode.BAD_CRC
  );
});

test("All 11 normative ZEP-Canon payloads match spec/vectors/*.bin byte-for-byte", () => {
  const cases = [
    [
      "cap_index_canon.bin",
      {
        entries: [
          {
            capId: 1,
            name: "ping",
            tags: "health,core",
            schemaBlake3: filled(0x11, 32),
          },
          {
            capId: 2,
            name: "read_file",
            tags: "fs,read",
            schemaBlake3: filled(0x22, 32),
          },
        ],
      },
      encodeCapIndexCanon,
      decodeCapIndexCanon,
    ],
    [
      "cap_schema_canon.bin",
      {
        capId: 2,
        schemaBlake3: filled(0x22, 32),
        schemaBytes: enc.encode('{"type":"object"}'),
      },
      encodeCapSchemaCanon,
      decodeCapSchemaCanon,
    ],
    [
      "exec_canon.bin",
      {
        capId: 2,
        schemaBlake3: filled(0x22, 32),
        idempotencyKey: 0x0102030405060708090a0b0c0d0e0f10n,
        arg: enc.encode("README.md"),
      },
      encodeExecCanon,
      decodeExecCanon,
    ],
    [
      "exec_dag_canon.bin",
      {
        idempotencyKey: 0xfeedfacecafebabe0000000000000001n,
        steps: [
          {
            capId: 2,
            schemaBlake3: filled(0x22, 32),
            arg: enc.encode("Cargo.toml"),
          },
          {
            capId: 5,
            schemaBlake3: filled(0x55, 32),
            arg: enc.encode("$PREV"),
          },
        ],
      },
      encodeExecDagCanon,
      decodeExecDagCanon,
    ],
    [
      "result_canon.bin",
      { status: 0, body: enc.encode("pong") },
      encodeResultCanon,
      decodeResultCanon,
    ],
    [
      "typed_result_canon.bin",
      {
        status: 0,
        parts: [
          {
            mediaType: MediaType.UTF8_TEXT,
            isSlab: false,
            isUntrusted: false,
            data: enc.encode("captured 1920x1080"),
          },
          {
            mediaType: MediaType.IMAGE_PNG,
            isSlab: false,
            isUntrusted: false,
            data: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
          },
        ],
      },
      encodeTypedResultCanon,
      decodeTypedResultCanon,
    ],
    [
      "progress_canon.bin",
      { streamId: 7, completed: 75n, total: 100n, stage: "indexing" },
      encodeProgressCanon,
      decodeProgressCanon,
    ],
    [
      "subscribe_canon.bin",
      { subId: 11, unsubscribe: false, uri: "file:///workspace/*" },
      encodeSubscribeCanon,
      decodeSubscribeCanon,
    ],
    [
      "event_canon.bin",
      {
        subId: 11,
        revision: 4n,
        mediaType: MediaType.JSON,
        uri: "file:///workspace/a.rs",
        data: enc.encode('{"event":"modified"}'),
      },
      encodeEventCanon,
      decodeEventCanon,
    ],
    [
      "approval_req_canon.bin",
      {
        approvalId: 9001n,
        capId: 6,
        argsBlake3: filled(0xab, 32),
        summary: "write_file Cargo.toml",
      },
      encodeApprovalReqCanon,
      decodeApprovalReqCanon,
    ],
    [
      "approval_resp_canon.bin",
      {
        approvalId: 9001n,
        approved: true,
        expiresAtUnix: 1900000000n,
        approverPubkey: filled(0x33, 32),
        signature: filled(0x44, 64),
      },
      encodeApprovalRespCanon,
      decodeApprovalRespCanon,
    ],
  ];

  for (const [name, obj, encode, decode] of cases) {
    const expected = readVec(name);
    const actual = encode(obj);
    assert.deepEqual(actual, expected, `encode mismatch for ${name}`);
    assert.deepEqual(decode(expected), obj, `decode mismatch for ${name}`);
  }
});

test("RFC 8785 JCS canonicalization golden vector", () => {
  const input = fs.readFileSync(path.join(VECTORS_DIR, "jcs_input.json"), "utf8");
  const expected = fs.readFileSync(path.join(VECTORS_DIR, "jcs_canon.bin"));
  assert.deepEqual(Buffer.from(canonicalizeJson(input), "utf8"), expected);
});

test("discoverWellKnown and exchangeToken HTTP helpers", async () => {
  const server = http.createServer((req, res) => {
    if (req.url === "/.well-known/zep.json") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ zep_version: "7.0.1", service_name: "test-zepd" }));
      return;
    }
    if (req.url === "/zep/token" && req.method === "POST") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          token_hex: "deadbeef",
          root_pubkey_hex: "00".repeat(32),
          expires_at_unix: 1900000000,
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const manifest = await discoverWellKnown(`http://127.0.0.1:${port}`);
    assert.equal(manifest.zep_version, "7.0.1");
    assert.equal(manifest.service_name, "test-zepd");

    const tok = await exchangeToken(`http://127.0.0.1:${port}`, {
      grant_type: "owner_grant",
      credential: "test-secret",
      subject_pubkey_hex: "11".repeat(32),
      requested_caps: [1, 2],
      requested_prefixes: [],
      ttl_secs: 600,
    });
    assert.equal(tok.token_hex, "deadbeef");
  } finally {
    server.close();
  }
});

test("Audit regressions: integer bounds, UTF-8 truncation, new codecs, binary frame pack, and URL scheme guard", async () => {
  assert.equal(Flags.TYPED_RESULT, 0x80);
  // Conflicting SLAB | E2EE rejected
  const badHdr = encodeFrameHeader({
    opcode: Opcode.DATA,
    flags: Flags.SLAB | Flags.E2EE,
    lane: Lane.TOOL_CALL,
    streamId: 1,
    payloadLen: 40,
    seq: 1n,
    epoch: 1,
  });
  assert.throws(() => decodeFrameHeader(badHdr), (e) => e instanceof ZepWireError);

  // Strict integer validation rejects NaN and negative numbers
  assert.throws(() => encodeResultCanon({ status: -1, body: new Uint8Array() }), RangeError);
  assert.throws(() => encodeResultCanon({ status: Number.NaN, body: new Uint8Array() }), RangeError);

  // q03: >65535-byte UTF-8 strings are rejected, never silently truncated/split.
  const longEmoji = "😀".repeat(20000);
  assert.throws(
    () => encodeProgressCanon({ streamId: 1, completed: 1n, total: 2n, stage: longEmoji }),
    RangeError,
  );
  // Exactly 65535 UTF-8 bytes is legal and round-trips intact.
  const exact = "a".repeat(0xffff);
  assert.equal(
    decodeProgressCanon(
      encodeProgressCanon({ streamId: 1, completed: 1n, total: 2n, stage: exact }),
    ).stage,
    exact,
  );

  // ErrorPayload, WindowUpdate, ResumePayload, SlabDescriptor, BinaryFrame roundtrip
  const errObj = { code: ErrorCode.SCOPE_DENIED, message: "denied" };
  assert.deepEqual(decodeErrorPayload(encodeErrorPayload(errObj)), errObj);
  const wu = { streamId: 3, creditDelta: 4096 };
  assert.deepEqual(decodeWindowUpdate(encodeWindowUpdate(wu)), wu);
  const ciq = { offset: 2, limit: 16, filter: "fs" };
  assert.deepEqual(decodeCapIndexQueryCanon(encodeCapIndexQueryCanon(ciq)), ciq);
  assert.throws(() => encodeCapIndexQueryCanon({ offset: 0, limit: 0xffff, filter: "" }));
  const res = { jobId: 99n, byteOffset: 1024n };
  assert.deepEqual(decodeResumePayload(encodeResumePayload(res)), res);
  const sd = { length: 12345n, blake3: filled(0xaa, 32) };
  assert.deepEqual(decodeSlabDescriptor(encodeSlabDescriptor(sd)), sd);

  const packed = packBinaryFrame(
    { opcode: Opcode.HEARTBEAT, flags: Flags.END_STREAM, lane: Lane.CONTROL, streamId: 0, seq: 5n, epoch: 1 },
    enc.encode("ping")
  );
  const unpacked = unpackBinaryFrame(packed);
  assert.equal(unpacked.header.opcode, Opcode.HEARTBEAT);
  assert.deepEqual(unpacked.payload, enc.encode("ping"));

  // Non-http(s) schemes rejected
  await assert.rejects(() => discoverWellKnown("file:///etc/passwd"), TypeError);
});

test("live cross-process zepd discovery and Ed25519 zep-cap token exchange", async (t) => {
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  const exe = process.platform === "win32" ? "zepd.exe" : "zepd";
  const zepdBin = path.join(repoRoot, "target", "release", exe);
  if (!fs.existsSync(zepdBin)) {
    t.skip("zepd release binary not built yet");
    return;
  }

  const child = spawn(
    zepdBin,
    [
      "--id",
      "ts-test-zepd",
      "--root",
      repoRoot,
      "--http",
      "127.0.0.1:0",
      "--quic",
      "127.0.0.1:0",
      "--wss",
      "127.0.0.1:0",
      "--no-local-reg",
    ],
    {
      env: { ...process.env, ZEP_OWNER_GRANT: "ts-live-test-grant" },
      stdio: ["ignore", "pipe", "pipe"],
    }
  );

  try {
    const discoveryUrl = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => reject(new Error("zepd startup timeout")), 5000);
      child.stdout.on("data", (chunk) => {
        buf += chunk.toString("utf-8");
        const m = buf.match(/Discovery\s*:\s*(http:\/\/\S+)/);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      child.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`zepd exited early (${code})`));
      });
    });

    const baseUrl = discoveryUrl.replace(/\/\.well-known\/zep\.json$/, "");
    const manifest = await discoverWellKnown(baseUrl);
    assert.equal(manifest.server_id, "ts-test-zepd");
    assert.equal(manifest.wire_version, 1);
    assert.ok(manifest.codecs.includes("zep-canon"));
    assert.ok(manifest.transports.length >= 2);

    const tok = await exchangeToken(baseUrl, {
      grant_type: "owner_grant",
      credential: "ts-live-test-grant",
      subject_pubkey_hex: "33".repeat(32),
      requested_caps: [1, 2, 3],
      requested_prefixes: [],
      ttl_secs: 120,
    });
    assert.ok(tok.token_hex.startsWith("5a434150")); // "ZCAP" magic
    assert.equal(tok.noise_static_pubkey, manifest.noise_static_pubkey);
  } finally {
    child.kill();
    await new Promise((resolve) => child.once("exit", resolve));
  }
});

test("defineZepTool canonicalizes JCS schema and invokes handler", async () => {
  const { defineZepTool } = await import("../src/index.mjs");
  const tool = defineZepTool({
    capId: 42,
    name: "multiply",
    tags: "math,read-only",
    schema: { properties: { b: { type: "number" }, a: { type: "number" } }, type: "object" },
    handler: ({ a, b }) => a * b,
  });
  assert.equal(tool.capId, 42);
  assert.equal(tool.name, "multiply");
  assert.equal(
    tool.schemaJson,
    '{"properties":{"a":{"type":"number"},"b":{"type":"number"}},"type":"object"}'
  );
  assert.equal(tool.invoke({ a: 6, b: 7 }), 42);
});
