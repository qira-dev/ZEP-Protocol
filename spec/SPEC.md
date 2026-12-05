# ZEP — Zero-copy Execution Protocol Specification (v3.1.0)

**Status:** Release Standard (`v3.1.0`)  
**Wire Version:** `0x01`  
**Transport Independence:** Normative over any ordered, message- or byte-stream transport (`zep+quic://`, `zep+wss://`, `zep+shm://`, or custom bindings).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. Scope & Design Principles

ZEP defines a **transport-agnostic, language-agnostic, capability-secured binary execution protocol** for AI agents and tool providers. Any conforming client or server—implemented in Rust, Go, TypeScript, Python, C, or C++—MUST interoperate purely from this specification.

1. **Single Binary Wire Contract:** Every transport binding carries the exact same 32-byte little-endian header followed by raw binary payload bytes (zero JSON-RPC wrapper, zero Base64 inflation).
2. **Progressive Discovery & Batched Execution:** Capabilities are indexed via compact `CAP_INDEX` digests, fetched on-demand via `CAP_SCHEMA`, and chained server-side via `EXEC_DAG` (`$PREV` piping).
3. **Non-Optional Cryptographic Integrity:** End-to-end encryption (`Noise_IK` / `Noise_XX`), offline-attenuated `Ed25519` capability tokens (`zep-cap`), and constant-time `BLAKE3` schema-hash pinning are first-class protocol primitives.
4. **Deterministic Resilience:** Credit-based `WINDOW_UPDATE` flow control, 4-lane priority preemption, monotonic `epoch` recovery, `idempotency_key` deduplication, and byte-offset `RESUME` leases.

---

## 2. Wire Frame Format

All multi-byte integer fields are encoded in **little-endian** byte order. Every frame consists of a fixed **32-byte header** immediately followed by `payload_len` bytes.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   magic ("ZEP\0" = 0x5A455000)                |  0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    version    |    opcode     |     flags     |     lane      |  4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           stream_id                           |  8..12
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          payload_len                          | 12..16
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               | 16..24
+                              seq                              +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             epoch                             | 24..28
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         header_crc32c                         | 28..32
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    payload (payload_len B) ...                | 32..
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- Receivers **MUST** verify `magic == b"ZEP\0"`, `header_crc32c == CRC32C(bytes[0..28])`, `version == 0x01`, valid `opcode`, valid `lane`, and `payload_len <= MAX_FRAME_PAYLOAD` (default `16 MiB`) before reading or parsing the payload.
- On shared-memory transports, receivers **MUST** copy bytes `0..32` into private memory prior to validation (TOCTOU protection).

### 2.1 Opcodes

| Code | Name | Lane (Typical) | Semantics |
| :---: | :--- | :--- | :--- |
| `0x01` | `HELLO` | `Control` | Version negotiation & Noise handshake message |
| `0x02` | `AUTH` | `Control` | Encrypted `zep-cap` Ed25519 capability token presentation |
| `0x03` | `CAP_INDEX` | `Interactive` | Compact capability catalog (`cap_id`, `name`, `tags`, `schema_blake3`) |
| `0x04` | `CAP_SCHEMA` | `Interactive` | On-demand full schema fetch by `cap_id` |
| `0x05` | `EXEC` | `ToolCall` | Single capability execution (`cap_id`, `schema_blake3`, `idempotency_key`, `arg`) |
| `0x06` | `EXEC_DAG` | `ToolCall` | Bounded multi-step server-side pipeline (`idempotency_key`, `steps[1..=64]`) |
| `0x07` | `DATA` | `BulkStream` | Streaming binary/text output chunk |
| `0x08` | `RESULT` | `ToolCall` | Terminal execution result (`status: u32`, `body: bytes`) |
| `0x09` | `CANCEL` | `Control` | Preemptive stream/job cancellation |
| `0x0A` | `WINDOW_UPDATE` | `Control` | Credit replenishment (`stream_id: u32`, `credit_delta: u32`) |
| `0x0B` | `HEARTBEAT` | `Control` | Liveness & epoch sync |
| `0x0C` | `RESUME` | `Control` | WAL-backed job reattachment (`job_id: u64`, `byte_offset: u64`) |
| `0x0D` | `ERROR` | `Control` | Deterministic `ErrorCode` (`u16`) + diagnostic UTF-8 message |
| `0x0E` | `CLOSE` | `Control` | Graceful session drain and teardown |

### 2.2 Flags & Priority Lanes

- **Flags:** `0x01 = E2EE`, `0x02 = COMPRESSED_ZSTD`, `0x04 = END_STREAM`, `0x08 = PRIORITY_HIGH`, `0x10 = BATCH_DAG`, `0x20 = SLAB` (local-only immutable `F_SEAL_WRITE` `memfd` slab descriptor passed via `SCM_RIGHTS`).
- **Structured Payloads:** `CAP_INDEX`, `CAP_SCHEMA`, `EXEC`, `EXEC_DAG`, and `RESULT` use `rkyv` archived binary layouts verified with `bytecheck` prior to zero-copy dereference (never unchecked casts).
- **Priority Lanes:** `0 = Control` > `1 = Interactive` > `2 = ToolCall` > `3 = BulkStream`. Schedulers **MUST** dequeue higher-priority lanes before lower-priority lanes.

### 2.3 Deterministic Error Codes

| Code | Name | Meaning |
| :---: | :--- | :--- |
| `1` | `InvalidMagic` | Frame magic != `ZEP\0` |
| `2` | `UnsupportedVersion` | Protocol version unsupported |
| `3` | `InvalidOpcode` | Unknown opcode byte |
| `4` | `InvalidLane` | Lane value > 3 |
| `5` | `BadCrc` | `header_crc32c` mismatch |
| `6` | `PayloadTooLarge` | `payload_len` exceeds frame cap |
| `7` | `InvalidState` | Out-of-state opcode or non-monotonic `seq` |
| `8` | `AuthDenied` | Invalid signature, malformed token, or untrusted issuer |
| `9` | `SchemaDrift` | `BLAKE3` schema pin mismatch (rug pull / tool poisoning) |
| `10` | `CapNotFound` | Unknown `cap_id` |
| `11` | `ExecFailed` | Tool execution error |
| `12` | `DecodeError` | Malformed binary payload |
| `13` | `FlowControlViolation` | Credit window overdrawn or invalid `WINDOW_UPDATE` |
| `14` | `CryptoError` | Noise handshake or ChaCha20-Poly1305 AEAD failure |
| `15` | `ReplayDetected` | `seq <= last_accepted_seq` on E2EE session |
| `16` | `TokenExpired` | `now_unix > expires_at_unix` |
| `17` | `ScopeDenied` | Capability, path prefix, timeout, rate limit, or delegation denied |
| `18` | `LeaseExpired` | Session/job recovery lease expired |
| `19` | `JobNotFound` | Unknown `job_id` on `RESUME` |

---

## 3. Session State Machine

```text
INIT --(HELLO)--> AUTH_WAIT --(AUTH OK)--> READY --(CLOSE)--> DRAINING --(CLOSE)--> CLOSED
                                             |
                                      (peer crash / epoch++)
                                             v
                                         RECOVERING --(RESUME OK)--> READY
```

- Every inbound `seq` **MUST** be strictly greater than the previous accepted `seq` within the same `epoch`.
- Any illegal state transition **MUST** emit `ERROR(InvalidState)` and transition to `CLOSED`.

---

## 4. Cryptography & Capability Security

### 4.1 Noise E2EE Profile
- **Patterns:** `Noise_IK_25519_ChaChaPoly_BLAKE3` (known responder static key, 1-RTT) and `Noise_XX_25519_ChaChaPoly_BLAKE3` (first-contact mutual auth, 1.5-RTT).
- **Transport Nonce (96-bit):** `[epoch_le (4B) || seq_le (8B)]`.
- **Associated Data (AD):** Exact 28-byte wire header prefix `bytes[0..28]`. Any mutation of header fields (`opcode`, `flags`, `lane`, `stream_id`, `payload_len`, `seq`, `epoch`) **MUST** fail AEAD verification with `CryptoError(14)`.
- **Rekeying:** Both peers deterministically execute Noise `REKEY(k)` every `2^20` frames (default) or 1 hour.

### 4.2 Ed25519 Attenuated Capability Token (`zep-cap`)
- Binary magic: `ZCAP`, version `0x01`.
- Root token signed by trusted root authority Ed25519 key over `("ZEP-CAP-V1-ROOT" || token_id || issuer || subject || scope)`.
- Offline attenuation blocks signed by the current holder's Ed25519 key over `("ZEP-CAP-V1-ATTEN" || prev_sig || next_subject || narrowed_scope)`.
- Verifiers **MUST** enforce monotonic narrowing across every hop: `cap_ids` subset, canonical boundary-aware `path_prefixes` subset (rejecting `..` and NUL bytes), `max_timeout_ms <= parent`, `max_rate_per_sec <= parent`, `expires_at_unix <= parent`, and `parent.delegatable == true`.

### 4.3 BLAKE3 Schema Pinning
- Every `EXEC` and `EXEC_DAG` step carries `schema_blake3: [u8; 32]`.
- Servers **MUST** compare `schema_blake3` against the registered capability's `BLAKE3(canonical_schema)` in constant time and reject mismatches with `SchemaDrift(9)`.

---

## 5. Transport Bindings

ZEP is **transport-agnostic**; any transport preserving frame boundaries or byte ordering MAY carry ZEP:

| URI Scheme | Binding | Framing | Primary Use Case |
| :--- | :--- | :--- | :--- |
| `zep+quic://` | QUIC + TLS 1.3 (ALPN `zep/1`, 0-RTT reconnect) | 1:1 ZEP stream ↔ QUIC bi-stream | Remote LAN / WAN / VPS / Cloud |
| `zep+wss://` | Binary WebSocket over TLS 1.3 | 1 ZEP frame = 1 binary WS message | HTTP-only reverse proxies / CDNs / Tunnels |
| `zep+shm://` | Local IPC (optional accelerator) | Lock-free `memfd` ring + `F_SEAL_WRITE` slabs (Linux) / local socket fallback | Sub-microsecond same-host agent swarms |
