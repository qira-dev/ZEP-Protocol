# ZEP — Zero-copy Execution Protocol Specification (v7.0.1)

**Status:** Release Standard (`v7.0.1`)  
**Wire Version:** `0x01` (forward-compatible wire framing; adds `ZPOP` Proof-of-Possession `AUTH`, `ZEP-APPROVAL-V2` session-bound Ed25519 approvals, `flags::TYPED_RESULT (0x80)`, `TlvExtension`, `NoiseIkStrikeRegister` 0-RTT anti-replay, and Ed25519-signed `/.well-known/zep.json` manifests)  
**Transport Independence:** Normative over any ordered, message- or byte-stream transport (`zep+quic://`, `zep+wss://`, `zep+shm://`, or custom bindings).  
**Golden Binary Test Vectors:** `spec/vectors/*.bin` (normative byte-for-byte fixtures verified by Rust, Python, TypeScript/Node.js, and C11).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. Scope & Design Principles

ZEP defines a **transport-agnostic, language-agnostic, LLM-provider-agnostic, capability-secured binary execution protocol** for AI agents and tool providers. Any conforming client or server—implemented in Rust, Python, TypeScript/Node.js, Go, C, or C++—MUST interoperate purely from this specification and `spec/vectors/*.bin`.

1. **Single Binary Wire Contract (`ZEP-Canon` + optional `rkyv`):** Every transport binding carries the exact same 32-byte little-endian header followed by raw binary payload bytes (zero JSON-RPC wrapper, zero Base64 inflation). `ZEP-Canon` (`flags::CODEC_CANON = 0x40`) is the normative language-neutral binary codec; `rkyv` + `bytecheck` is an optional Rust-to-Rust zero-copy local fast path.
2. **Progressive Discovery, Multimodal Types & Batched Execution:** Capabilities are indexed via compact `CAP_INDEX` digests (optionally paginated/filtered by a `CapIndexQuery` on the request payload), fetched on-demand via `CAP_SCHEMA`, chained server-side via `EXEC_DAG` (`$PREV` = previous step output, `$STEP[i]` = output of step `i` in the same DAG, both expanded under the `MAX_FRAME_PAYLOAD` cap), and returned as typed multimodal `TypedResultPayload` parts (`UTF-8`, `JSON`, `PNG`, `JPEG`, `WEBP`, `PDF`, `WAV`, `Arrow IPC`, `F_SEAL_WRITE` Slabs). A `ContentPart` taint byte marks content from untrusted sources, and capabilities advertising the `read-only` tag are side-effect-free and safe to retry.
3. **Non-Optional Cryptographic Integrity:** End-to-end encryption (`Noise_IK` / `Noise_XX`), offline-attenuated `Ed25519` capability tokens (`zep-cap`), constant-time `BLAKE3` schema-hash pinning, and cryptographic `Ed25519` Human-in-the-Loop approvals (`APPROVAL_REQ` / `APPROVAL_RESP`) are first-class protocol primitives.
4. **Zero-MCP Direct LLM Interoperability & Standard Discovery:** Standalone `zepd` services advertise endpoints and cryptographic identities via `GET /.well-known/zep.json` (remote) and `$XDG_RUNTIME_DIR/zep/services.d/*.json` (local), exchange owner/OAuth grants at `POST /zep/token`, and project capabilities directly into Gemini, Anthropic Claude, OpenAI, and Ollama function-calling APIs without MCP or UTCP.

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

- Receivers **MUST** verify `magic == b"ZEP\0"`, `header_crc32c == CRC32C_Castagnoli(bytes[0..28])` (reflected polynomial `0x82F63B78`), `version == 0x01`, valid `opcode` (`0x01..=0x13`), valid `lane` (`0..=3`), and `payload_len <= MAX_FRAME_PAYLOAD` (default `16 MiB`) before reading or parsing the payload.
- On shared-memory transports, receivers **MUST** copy bytes `0..32` into private memory prior to validation (TOCTOU protection).

### 2.1 Opcodes (19 Total)

| Code | Name | Lane (Typical) | Semantics |
| :---: | :--- | :--- | :--- |
| `0x01` | `HELLO` | `Control` | Version/codec negotiation & Noise handshake message |
| `0x02` | `AUTH` | `Control` | Encrypted `zep-cap` Ed25519 capability token presentation |
| `0x03` | `CAP_INDEX` | `Interactive` | Compact capability catalog (`cap_id`, `name`, `tags`, `schema_blake3`) |
| `0x04` | `CAP_SCHEMA` | `Interactive` | On-demand full schema fetch by `cap_id` |
| `0x05` | `EXEC` | `ToolCall` | Single capability execution (`cap_id`, `schema_blake3`, `idempotency_key`, `arg`) |
| `0x06` | `EXEC_DAG` | `ToolCall` | Bounded multi-step server-side pipeline (`idempotency_key`, `steps[1..=64]`) |
| `0x07` | `DATA` | `BulkStream` | Streaming binary/text output chunk |
| `0x08` | `RESULT` | `ToolCall` | Terminal execution result (`ResultPayload` or multimodal `TypedResultPayload`) |
| `0x09` | `CANCEL` | `Control` | Preemptive stream/job cancellation |
| `0x0A` | `WINDOW_UPDATE` | `Control` | Credit replenishment (`stream_id: u32`, `credit_delta: u32`) |
| `0x0B` | `HEARTBEAT` | `Control` | Liveness & epoch sync |
| `0x0C` | `RESUME` | `Control` | WAL-backed job reattachment (`job_id: u64`, `byte_offset: u64`) |
| `0x0D` | `ERROR` | `Control` | Deterministic `ErrorCode` (`u16`) + diagnostic UTF-8 message |
| `0x0E` | `CLOSE` | `Control` | Graceful session drain and teardown |
| `0x0F` | `PROGRESS` | `Interactive` | Structured progress update (`stream_id`, `completed`, `total`, `stage`) |
| `0x10` | `SUBSCRIBE` | `Interactive` | Subscribe/unsubscribe to live resource URIs (exact, prefix `/*`, or wildcard `*`) |
| `0x11` | `EVENT` | `Interactive` | Real-time resource push event (`sub_id`, `revision`, `media_type`, `uri`, `data`) |
| `0x12` | `APPROVAL_REQ` | `Control` | Pause sensitive execution and request owner signature over `(approval_id, cap_id, args_blake3)` |
| `0x13` | `APPROVAL_RESP` | `Control` | Fixed 113-byte owner-signed Ed25519 approval/denial bound to `APPROVAL_REQ` |

### 2.2 Flags & Priority Lanes

- **Flags:**
  - `0x01 = E2EE` — Payload is ChaCha20-Poly1305 encrypted under the active Noise session.
  - `0x02 = COMPRESSED_ZSTD` — Payload compressed with Zstd prior to encryption.
  - `0x04 = END_STREAM` — Terminal frame on `stream_id`.
  - `0x08 = PRIORITY_HIGH` — Elevated scheduling hint within lane.
  - `0x10 = BATCH_DAG` — Payload belongs to an `EXEC_DAG` pipeline.
  - `0x20 = SLAB` — Local-only immutable `F_SEAL_WRITE` `memfd` slab descriptor passed via `SCM_RIGHTS` (**MUST NOT** be combined with `E2EE` or `COMPRESSED_ZSTD`).
  - `0x40 = CODEC_CANON` — Payload uses normative language-neutral `ZEP-Canon` encoding (when unset, legacy Rust `rkyv` + `bytecheck` fast path is used).
  - `0x80 = TYPED_RESULT` — `RESULT` frame carries a multimodal `TypedResultPayload` rather than a plain `ResultPayload`.
- **Priority Lanes:** `0 = Control` > `1 = Interactive` > `2 = ToolCall` > `3 = BulkStream`. Schedulers **MUST** dequeue higher-priority lanes before lower-priority lanes.

### 2.3 Normative `ZEP-Canon` Binary Grammar

All integers are unsigned little-endian. Primitive helpers:
- `str`: `u16_le len || utf8_bytes[len]` (strict UTF-8 validation required; encoders truncating oversized strings **MUST** preserve valid UTF-8 character boundaries).
- `bytes`: `u32_le len || raw_bytes[len]`.
- `hash32`: exact 32 raw bytes (`BLAKE3`).
- `TlvExtension` (optional forward-compatible extension blocks): `u16_le count || count * (u16_le tag || u32_le len || bytes[len])`.
- Receivers **MUST** check remaining byte counts before pre-allocating collections and **MUST** reject trailing unparsed bytes with `DecodeError(12)`.

| Payload | Exact `ZEP-Canon` / Wire Byte Layout | Golden Vector |
| :--- | :--- | :--- |
| `CapIndexPayload` | `u32 count` (`<= 4096`) `|| count * (u32 cap_id || hash32 schema_blake3 || str name || str tags)` | `spec/vectors/cap_index_canon.bin` |
| `CapIndexQuery` (optional request payload) | `u32 offset || u32 limit` (`0 = default 256`, max `4096`) `|| str filter` (case-insensitive substring over name/tags) | — |
| `CapSchemaResponse` | `u32 cap_id || hash32 schema_blake3 || bytes schema_bytes` | `spec/vectors/cap_schema_canon.bin` |
| `ExecRequest` | `u32 cap_id || hash32 schema_blake3 || u128 idempotency_key || bytes arg` | `spec/vectors/exec_canon.bin` |
| `ExecDagRequest` | `u128 idempotency_key || u32 count` (`<= 64`) `|| count * (u32 cap_id || hash32 schema_blake3 || bytes arg)` | `spec/vectors/exec_dag_canon.bin` |
| `ResultPayload` | `u32 status || bytes body` | `spec/vectors/result_canon.bin` |
| `TypedResultPayload` | `u32 status || u16 count` (`<= 64`) `|| count * (u16 media_type || u8 is_slab [0..=1] || u8 taint [0..=1] || bytes data)` | `spec/vectors/typed_result_canon.bin` |
| `ProgressPayload` | `u32 stream_id || u64 completed || u64 total || str stage` | `spec/vectors/progress_canon.bin` |
| `SubscribePayload` | `u32 sub_id || u8 unsubscribe [0..=1] || str uri` | `spec/vectors/subscribe_canon.bin` |
| `EventPayload` | `u32 sub_id || u64 revision || u16 media_type || str uri || bytes data` | `spec/vectors/event_canon.bin` |
| `ApprovalReqPayload` | `u64 approval_id || u32 cap_id || hash32 args_blake3 || str summary` | `spec/vectors/approval_req_canon.bin` |
| `ApprovalRespPayload` | Fixed 113 B: `u64 approval_id || u8 approved [0..=1] || u64 expires_at_unix || pubkey[32] || sig[64]` | `spec/vectors/approval_resp_canon.bin` |
| `ErrorPayload` | `u16 error_code || u16 msg_len || utf8_bytes[msg_len]` (no trailing bytes) | — |
| `WindowUpdatePayload` | Fixed 8 B: `u32 stream_id || u32 credit_delta` | — |
| `ResumePayload` | Fixed 16 B: `u64 job_id || u64 byte_offset` | — |
| `SlabDescriptor` | Fixed 40 B: `u64 length || hash32 blake3` | — |

### 2.4 Multimodal `MediaType` Registry (`u16`)

`1 = text/plain (Utf8Text)`, `2 = application/json (Json)`, `3 = image/png (ImagePng)`, `4 = image/jpeg (ImageJpeg)`, `5 = image/webp (ImageWebp)`, `6 = application/pdf (Pdf)`, `7 = audio/wav (AudioWav)`, `8 = application/octet-stream (OctetStream)`, `9 = application/vnd.apache.arrow.ipc (ArrowIpc)`, `10 = text/markdown (MarkdownSkill)`. When `is_slab == 1`, `data` MUST be an exact 40-byte `SlabDescriptor`.

### 2.5 Deterministic Error Codes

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
| `12` | `DecodeError` | Malformed binary payload or trailing bytes |
| `13` | `FlowControlViolation` | Credit window overdrawn or invalid `WINDOW_UPDATE` |
| `14` | `CryptoError` | Noise handshake or ChaCha20-Poly1305 AEAD failure |
| `15` | `ReplayDetected` | `seq <= last_accepted_seq` on E2EE session |
| `16` | `TokenExpired` | `now_unix > expires_at_unix` |
| `17` | `ScopeDenied` | Capability, path prefix, timeout, rate limit, or delegation denied |
| `18` | `LeaseExpired` | Session/job recovery lease expired |
| `19` | `JobNotFound` | Unknown `job_id` on `RESUME` |
| `20` | `ApprovalDenied` | Owner denied sensitive action or approval signature invalid/expired/mismatched |
| `21` | `ApprovalRequired` | Sensitive capability paused pending signed `APPROVAL_RESP` |

---

## 3. Session State Machine

```text
INIT --(HELLO)--> AUTH_WAIT --(AUTH OK)--> READY --(CLOSE)--> DRAINING --(CLOSE)--> CLOSED
                                             |
                                      (peer crash / epoch++)
                                             v
                                         RECOVERING --(AUTH OK)--> READY --(RESUME)--> READY
```

- Every inbound `seq` **MUST** be strictly greater than the previous accepted `seq` within the same `epoch`.
- Any illegal state transition **MUST** emit `ERROR(InvalidState)` and transition to `CLOSED`.

---

## 4. Cryptography, Capability Tokens & Human-in-the-Loop Approval

### 4.1 Noise E2EE Profile
- **Patterns:** `Noise_IK_25519_ChaChaPoly_BLAKE3` (known responder static key, 1-RTT) and `Noise_XX_25519_ChaChaPoly_BLAKE3` (first-contact mutual auth, 1.5-RTT). Key derivation uses BLAKE3 keyed-mode KDF (`blake3::keyed_hash`) with domain separation for `HKDF` and `REKEY`.
- **Transport Nonce (96-bit):** `[epoch_le (4B) || seq_le (8B)]`. Both TX and RX **MUST** enforce strictly monotonic `(epoch, seq)` ordering and **MUST** reject the reserved Noise `REKEY` nonce (`epoch = 0, seq = u64::MAX`, i.e. `[0, 0, 0, 0, 0xFF..0xFF]`) with `InvalidState`/`CryptoError` so transport frames can never collide with `REKEY(k)`.
- **Mandatory Post-`HELLO` Encryption:** Clients and servers **MUST** unconditionally require `flags::E2EE` and AEAD authentication on every post-`HELLO` frame (plaintext downgrade frames **MUST** be rejected).
- **Associated Data (AD):** Exact 28-byte wire header prefix `bytes[0..28]`. Any mutation of header fields (`opcode`, `flags`, `lane`, `stream_id`, `payload_len`, `seq`, `epoch`) **MUST** fail AEAD verification with `CryptoError(14)`.
- **0-RTT Anti-Replay:** Servers accepting QUIC TLS 1.3 0-RTT early data **MUST** maintain a bounded `NoiseIkStrikeRegister` over the 32-byte initiator ephemeral public key in `Opcode::Hello` and reject duplicates with `ReplayDetected(15)`.
- **Rekeying:** Both peers deterministically execute Noise `REKEY(k)` every `2^20` frames (default) or 1 hour.

### 4.2 Ed25519 Attenuated Capability Token (`zep-cap`) & `ZPOP` Proof-of-Possession
- Binary magic: `ZCAP`, version `0x01`.
- Root token signed by trusted root authority Ed25519 key over `("ZEP-CAP-V1-ROOT" || token_id || issuer || subject || scope)`.
- Offline attenuation blocks signed by the current holder's Ed25519 key over `("ZEP-CAP-V1-ATTEN" || prev_sig || next_subject || narrowed_scope)`.
- **Proof-of-Possession (`Opcode::Auth`):** Clients **MUST** wrap the `ZCAP` token in a `ZPOP` envelope (`"ZPOP" || u32_le token_len || token_bytes || sig[64]`), where `sig` is the holder's strict Ed25519 signature over `("ZEP-AUTH-POP-V1" || handshake_hash[32] || token_id_le[16])`. This cryptographically binds the capability token to the active Noise session and prevents stolen bearer-token replay.
- Verifiers **MUST** use strict Ed25519 verification (rejecting weak/small-subgroup public keys and non-canonical signatures) and enforce monotonic narrowing across every hop: `cap_ids` subset, canonical cross-platform (POSIX + Windows) boundary-aware `path_prefixes` subset (rejecting `..`, NUL, `:`, and Windows reserved device names), `max_timeout_ms <= parent`, `max_rate_per_sec <= parent`, `expires_at_unix <= parent`, and `parent.delegatable == true`.

### 4.3 BLAKE3 Schema Pinning
- Every `EXEC` and `EXEC_DAG` step carries `schema_blake3: [u8; 32]`.
- `canonical_schema` **MUST** be the **RFC 8785 (JCS)** canonicalization of the JSON schema (lexicographic UTF-16 key order, no insignificant whitespace, canonical number spelling). The golden vector `spec/vectors/jcs_input.json` → `jcs_canon.bin` pins the expected bytes across Rust, Python, and TypeScript. Non-JSON schemas are hashed as opaque bytes.
- Servers **MUST** compare `schema_blake3` against the registered capability's `BLAKE3(canonical_schema)` in constant time and reject mismatches with `SchemaDrift(9)`. `CAP_SCHEMA` returns the canonical bytes so verifiers can re-hash them.

### 4.4 Cryptographic Human-in-the-Loop Approval (`ZEP-APPROVAL-V2`)
- Sensitive capabilities emit `APPROVAL_REQ(approval_id, cap_id, args_blake3, summary)` using a CSPRNG `approval_id` and hashing the **post-`$PREV`-expanded** argument bytes.
- The trusted owner signs `("ZEP-APPROVAL-V2" || u16_le server_id.len || server_id || handshake_hash[32] || approval_id_le || cap_id_le || args_blake3 || blake3(summary) || approved_u8 || expires_at_unix_le)` with Ed25519 and replies with 113-byte `APPROVAL_RESP`.
- Workers **MUST** track consumed `approval_id` values per session (single-use) and reject approvals with mismatched `args_blake3`, `summary`, `server_id`, `handshake_hash`, untrusted `approver_pubkey`, expired `expires_at_unix`, or invalid signature with `ApprovalDenied(20)` (or `ReplayDetected(15)` on reuse).

---

## 5. Discovery, Federation & Transport Bindings

### 5.1 Standard Discovery
- **Remote (`GET /.well-known/zep.json`):** Publishes `zep_version`, `wire_version`, `codecs`, `server_id`, `noise_static_pubkey`, `root_authority_pubkey`, `transports[]`, optional `auth.token_exchange_url`, `capabilities_digest_blake3`, and a detached Ed25519 `signature_hex` signed by `root_authority_pubkey` over domain `"ZEP-MANIFEST-V1"` binding all manifest fields.
- **Local (`$XDG_RUNTIME_DIR/zep/services.d/<name>.json`):** `0600` per-user descriptors written atomically in a `0700` user-scoped directory (refusing symlinks), automatically registered by `zepd` on startup and removed on clean shutdown.
- **Zero-Trust Token Exchange (`POST /zep/token`):** Loopback-only by default (explicit opt-in for remote peers), brute-force rate-limited, exchanging an owner grant or OAuth 2.1 credential for a short-lived, scope-attenuated, non-delegatable Ed25519 `zep-cap` token bound to `subject_pubkey_hex` and confined to the daemon's sandbox root.

### 5.2 Transport Bindings

| URI Scheme | Binding | Framing | Primary Use Case |
| :--- | :--- | :--- | :--- |
| `zep+quic://` | QUIC + TLS 1.3 (ALPN `zep/1`, 0-RTT reconnect) | 1:1 ZEP stream ↔ QUIC bi-stream | Remote LAN / WAN / VPS / Cloud |
| `zep+wss://` | Binary WebSocket over TLS 1.3 | 1 ZEP frame = 1 binary WS message | HTTP-only reverse proxies / CDNs / Tunnels |
| `zep+shm://` | Local IPC accelerator (Linux `memfd` + `F_SEAL_WRITE` slabs; macOS/BSD POSIX `shm_open` + `mmap`; Windows loopback fallback) | 32B header + payload / zero-copy slab fd | Sub-microsecond same-host agent swarms |

---

## 6. Protocol Extensions, Operations & Post-Quantum Readiness (`v7.0.1`)

### 6.1 `HELLO` Capability Negotiation & Critical TLV Rules
- `HelloCapabilitiesPayload` (`ZEP-Canon`) is exchanged inside the encrypted `Noise_IK` `HELLO` handshake payload and negotiates `wire_version`, `codec_mask`, `CipherSuite` (`NoiseIkX25519ChaChaPolyBlake3 = 1`, `NoiseXxX25519ChaChaPolyBlake3 = 2`, `HybridX25519MlKem768ChaChaPolyBlake3 = 3`, requiring exact cipher suite agreement), and capability bitmask (`TLV_EXTENSIONS`, `ZSTD_COMPRESSION`, `SEALED_SLABS`, `CAP_INDEX_PAGINATION`, `STREAM_FSM`, `GRACEFUL_DRAIN`, `PQ_HYBRID_READY`).
- `TlvExtension` tags follow the critical-bit rule (`0x8000`): unknown non-critical tags are skipped safely; unknown critical tags **MUST** be rejected with `UnsupportedVersion(2)`.

### 6.2 Post-Quantum Hybrid Combiner (`Noise_IKpsk0_25519+MLKEM768_ChaChaPoly_BLAKE3`)
- `NoiseHandshake::new_hybrid_ik_initiator` / `new_hybrid_ik_responder` rejects all-zero inputs (`InvalidDhKey`) and mixes a caller-supplied 32-byte post-quantum KEM shared secret (e.g., from an external ML-KEM-768 encapsulation) using Noise §9.2 `MixKeyAndHash` (3-output BLAKE3 HKDF `(ck, temp_h, temp_k)` -> `mix_hash(temp_h)` + `initialize_key(temp_k)`), binding `CipherSuite::HybridX25519MlKem768ChaChaPolyBlake3` into the handshake transcript. Native in-protocol ML-KEM-768 KEM encapsulation is planned for a future wire revision.

### 6.3 Stream Lifecycle, Quotas, Policy-as-Code & Tamper-Evident Audit
- **Stream Table:** Per-stream HTTP/2-style state machine (`Idle -> Open -> HalfClosedLocal|HalfClosedRemote -> Closed`), capped at `MAX_CONCURRENT_STREAMS = 1024`, enforcing strictly monotonic peer stream IDs (closed/cancelled IDs cannot be reopened), with idempotent `CANCEL` and graceful `GOAWAY` draining.
- **Policy-as-Code (`ZEP-POLICY-V1`):** Local declarative policy files (`zepd --policy <file>`) lexically normalize paths (collapsing `//` and `/./`, stripping Windows `\\?\`, case-folding on macOS/Windows, and failing closed to `Deny` on `..` or NUL) and evaluate strict `Deny > RequireApproval > Allow > default` precedence before execution.
- **Tamper-Evident Audit (`--audit-log`):** Append-only OTLP-friendly JSONL records linked via a length-prefixed BLAKE3 hash chain (`ZEP-AUDIT-V2`, resuming from the last persisted `entry_hash` across daemon restarts), verifiable offline via `zep trace --audit <file.jsonl>`.
- **Enterprise Key Management:** `KeyRing::save_encrypted` / `load_encrypted` (`ZEP-KEYRING-ENC-V1`, stretched salted BLAKE3 KDF + ChaCha20-Poly1305 AEAD, fd-level `O_NOFOLLOW` + `fstat` mode `0600`), multi-issuer `TrustBundle` with per-issuer capability ceilings, `DaemonConfig::trusted_issuers`, `grant_type: "oidc_bearer"` (static bearer secret exchange intended behind a TLS/IdP-terminating reverse proxy), and pluggable `ApprovalBroker`.

