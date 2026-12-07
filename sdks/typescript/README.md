# ZEP Protocol TypeScript / Node.js SDK (`@qira-dev/zep-protocol` v6.0.0)

Zero-dependency ES Module + TypeScript declarations for the **Zero-copy Execution Protocol (ZEP v6.0.0)**:

- Full 32-byte ZEP wire header encoder/decoder with Castagnoli `CRC32C` (`0x82F63B78`), `Flags.TYPED_RESULT`, and conflicting-flag checks.
- Binary frame helpers (`packBinaryFrame` / `unpackBinaryFrame`) for direct WebSocket / stream framing.
- Deterministic `ZEP-Canon` binary encoders/decoders for all 11 normative payloads (verified byte-for-byte against `spec/vectors/*.bin`) plus `ErrorPayload`, `WindowUpdatePayload`, `ResumePayload`, and `SlabDescriptor`.
- Hardened `discoverWellKnown()` and `exchangeToken()` helpers (`http`/`https`-only, bounded 1 MiB body, no silent redirect following).

## Quickstart

```js
import {
  Flags,
  Lane,
  Opcode,
  discoverWellKnown,
  encodeExecCanon,
  exchangeToken,
  packBinaryFrame,
} from "@qira-dev/zep-protocol";

const manifest = await discoverWellKnown("http://127.0.0.1:8820");
console.log(manifest.server_id, manifest.transports);

const tok = await exchangeToken("http://127.0.0.1:8820", {
  grant_type: "owner_grant",
  credential: "my-strong-secret",
  subject_pubkey_hex: "11".repeat(32),
  requested_caps: [1, 2],
  requested_prefixes: [],
  ttl_secs: 300,
});

const payload = encodeExecCanon({
  capId: 1,
  schemaBlake3: new Uint8Array(32),
  idempotencyKey: 1n,
  arg: new Uint8Array(),
});
const frame = packBinaryFrame(
  { opcode: Opcode.EXEC, flags: Flags.CODEC_CANON | Flags.END_STREAM, lane: Lane.TOOL_CALL, streamId: 1, seq: 1n, epoch: 1 },
  payload
);
```

## Run Tests

```bash
node --test sdks/typescript/test/sdk.test.mjs
```
