# ZEP Protocol — System Architecture (`v7.0.1`)

This document explains the internal architecture, crate dependency graph, OS-independence boundary, cryptographic trust lifecycle, and memory-safety guarantees of **ZEP (Zero-copy Execution Protocol) v7.0.1**.

---

## 1. Design Philosophy: OS-Independent Core, Optional Local Accelerator

A common question is whether ZEP depends on any operating system. **The protocol itself is 100% OS-independent and language-independent:**

| Layer | OS Dependency | Details |
| :--- | :---: | :--- |
| **Wire Frame (`32 B` header + Castagnoli `CRC32C`)** | **None (100% OS-agnostic)** | Little-endian fixed header verified identically across Linux, macOS, Windows, BSD, Rust, Python, TypeScript, and C11. |
| **Codecs (`ZEP-Canon` + optional `rkyv` + `TlvExtension`)** | **None (100% OS-agnostic)** | 13 normative binary vectors in [`spec/vectors/`](../spec/vectors/) guarantee byte-for-byte interoperability. |
| **Cryptography (`Noise_IK`/`Noise_XX`, `ZPOP`, `zep-cap`, `BLAKE3`, `ZEP-APPROVAL-V2`)** | **None (100% OS-agnostic)** | Pure-Rust, zero `unsafe`, OS CSPRNG via `getrandom`. |
| **Session FSM, Flow Control, Pub/Sub, WAL, `EXEC_DAG`** | **None (100% OS-agnostic)** | Deterministic state machine, credit accounting, and priority preemption (`Control > Interactive > ToolCall > BulkStream`). |
| **Remote Transports (`zep+quic://`, `zep+wss://`) & HTTPS Discovery** | **None (100% OS-agnostic)** | Strict **TLS 1.3-only** (`quinn` / `tokio-rustls` + `webpki-roots` or pinned cert DER) over IPv4 and IPv6. |
| **Optional Local Accelerator (`zep+shm://`)** | **Thin OS-specific adapter** | Linux: sealed `memfd_create` + `F_SEAL_WRITE` slabs + `SO_PEERCRED` + `pidfd_open`. macOS/BSD: POSIX `shm_open` + `fstat` anti-SIGBUS + `mmap`. Windows: authenticated CSPRNG loopback fallback. |

Running GitHub Actions CI across `ubuntu-latest`, `macos-latest`, and `windows-latest` ensures that the reference binaries (`zep`, `zepd`, `libzep`) and SDKs work natively on every platform — not because the protocol requires a specific OS.

---

## 2. Workspace Crate Graph & `unsafe` Containment Boundary

The reference implementation is split into **11 focused Rust crates**. Every protocol, wire, crypto, FSM, transport, bridge, daemon, LLM, and CLI crate enforces **`#![forbid(unsafe_code)]`**:

```mermaid
flowchart TB
    subgraph SafeCore["#![forbid(unsafe_code)] — Protocol, Crypto, Runtime & Apps"]
        WIRE["zep-wire\n32B Header · CRC32C · 19 Opcodes\nZEP-Canon · rkyv · TlvExtension"]
        SEC["zep-sec\nNoise_IK/XX · ZPOP · zep-cap\nBLAKE3 Pinning · ZEP-APPROVAL-V2"]
        CORE["zep-core\n19-Opcode FSM · FlowController\nPriorityScheduler · JobWal · DagRunner · Pub/Sub"]
        NET["zep-net\nZepTransport · ZepClient · TLS 1.3\nQUIC (0-RTT + StrikeRegister) · WSS · Discovery"]
        BRIDGE["zep-bridge\n13 Sandboxed PC Tools · pc_guard\nMCP Inbound · MCP/UTCP Importers"]
        LLM["zep-llm\nDirect Gemini / Claude / OpenAI / Ollama\nAuto Direct/Progressive · Multimodal"]
        DAEMON["zep-daemon (zepd)\nMulti-Transport Server · /zep/token\nWAL Resume · Session Approvals"]
        CLI["zep-cli (zep)\nconformance · daemon · discover\ncall · chat · mint/attenuate-token"]
    end

    subgraph AuditedBoundary["Explicit Audited unsafe OS / ABI Boundary"]
        SHM["zep-shm\nLinux memfd + F_SEAL_WRITE + eventfd\nPOSIX shm_open · Windows Loopback"]
        FFI["zep-ffi (libzep)\nC11 ABI · Box<[u8]> · catch_unwind\nZepWorkerHandle · ZepClientHandle"]
        BENCH["zep-bench\nHead-to-Head MCP vs UTCP vs ZEP\nChaos SIGKILL & Security Suite"]
    end

    SEC --> WIRE
    CORE --> WIRE
    SHM --> WIRE
    NET --> WIRE & SEC & SHM
    BRIDGE --> WIRE & CORE
    LLM --> WIRE & SEC & CORE & NET & BRIDGE
    DAEMON --> WIRE & SEC & CORE & SHM & NET & BRIDGE
    FFI --> WIRE & SEC & CORE & NET & BRIDGE
    CLI --> WIRE & SEC & CORE & SHM & NET & BRIDGE & LLM & DAEMON
    BENCH --> WIRE & SEC & CORE & SHM & NET & BRIDGE & LLM
```

### Strict Memory-Safety & ABI Rules
1. **`crates/zep-shm`:** All shared-memory rings use `AtomicU64`/`AtomicU32` metadata (zero `&mut` aliasing UB), verify `F_GET_SEALS` (`SHRINK|GROW|SEAL`), validate `S_ISREG` and power-of-2 sizes (`4096..=64 MiB`), copy headers into stack memory before CRC32C validation (anti-TOCTOU), and split `ShmSender`/`ShmReceiver` for deadlock-free full-duplex I/O.
2. **`crates/zep-ffi`:** Every `extern "C"` function wraps execution in `std::panic::catch_unwind`, validates all pointers before any side effect, and transfers owned buffers strictly via `Box<[u8]>` (`len == capacity` guaranteed by the Rust allocator contract, freed via `zep_buffer_free`), continuously verified in Linux CI with **`-fsanitize=address,undefined` (ASAN + UBSAN)**.
3. **All other 8 crates (`zep-wire`, `zep-sec`, `zep-core`, `zep-net`, `zep-bridge`, `zep-llm`, `zep-daemon`, `zep-cli`):** Compile-time `#![forbid(unsafe_code)]`.

---

## 3. End-to-End Request & Cryptographic Trust Lifecycle

Every remote ZEP session executes a defense-in-depth sequence where **no unauthenticated, unencrypted, unpinned, or unapproved sensitive execution can occur**:

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (CLI / LLM / Python / C11)
    participant H as zepd HTTP/HTTPS Discovery
    participant T as zepd Transport (QUIC / WSS / SHM)
    participant W as Sandboxed PcNativeWorker + JobWal

    C->>H: GET /.well-known/zep.json
    H-->>C: ZepDiscoveryManifest (signed with Ed25519 ZEP-MANIFEST-V1)
    Note over C: Verify manifest.signature_hex against root_authority_pubkey

    C->>H: POST /zep/token (owner_grant + client Ed25519 subject_pubkey)
    Note over H: Loopback-only (default) · Rate-limited · Root prefix confinement
    H-->>C: Short-lived non-delegatable Ed25519 zep-cap token (ZCAP)

    C->>T: Connect TLS 1.3 (zep+quic:// or zep+wss://) or 0600 UDS (zep+shm://)
    C->>T: Opcode::Hello (Noise_IK ephemeral + static handshake)
    Note over T: NoiseIkStrikeRegister rejects 0-RTT/network ephemeral replays
    T-->>C: Opcode::Hello (Noise_IK responder reply -> NoiseSession active)

    C->>T: [E2EE] Opcode::Auth (ZPOP: ZCAP token + Ed25519 PoP over handshake_hash)
    Note over T: Verify Ed25519 chain (verify_strict) + PoP binds token to this session
    T-->>C: [E2EE] Opcode::Auth ("OK")

    C->>T: [E2EE] Opcode::CapIndex / Opcode::CapSchema
    T-->>C: [E2EE] Token-filtered catalog + BLAKE3(canonical_schema) pins

    C->>T: [E2EE] Opcode::Exec or ExecDag (cap_id + schema_blake3 + idem_key + arg)
    Note over T: Enforce expiry · cap_ids · path_prefixes · timeout · RateLimiter · BLAKE3 pin
    alt Sensitive Capability (e.g., pc_write, pc_shell)
        T-->>C: [E2EE] Opcode::ApprovalReq (CSPRNG approval_id, BLAKE3(post-$PREV arg))
        C->>T: [E2EE] Opcode::ApprovalResp (113B ZEP-APPROVAL-V2 signed by owner)
        Note over T: Single-use check · Verify server_id + handshake_hash + args + summary
    end
    T->>W: spawn_blocking(execute_for_owner)
    W-->>T: Output bytes (recorded to JobWal if enabled)
    T-->>C: [E2EE] Opcode::Result (ZEP-Canon ResultPayload / TypedResultPayload)
```

---

## 4. Wire Frame & Codec Architecture

- **Fixed 32-Byte Header:** Little-endian, 8-byte aligned, authenticated by both hardware Castagnoli `CRC32C` (bytes `28..32`) and AEAD Associated Data (bytes `0..28`).
- **8 Wire Flags:**
  - `0x01` `E2EE` · `0x02` `COMPRESSED_ZSTD` · `0x04` `END_STREAM` · `0x08` `PRIORITY_HIGH` · `0x10` `BATCH_DAG` · `0x20` `SLAB` (mutually exclusive with `E2EE`/`ZSTD`) · `0x40` `CODEC_CANON` · `0x80` `TYPED_RESULT`.
- **Dual-Codec Strategy:**
  - **`ZEP-Canon` (`flags::CODEC_CANON`):** Normative, minimal, little-endian binary format implemented identically in Rust, Python, TypeScript, and C11 with pre-allocation bounds checks, trailing-byte rejection, UTF-8 char-boundary truncation, and forward-compatible `TlvExtension` blocks.
  - **`rkyv` + `bytecheck`:** Optional Rust-to-Rust zero-copy local fast path with strict archive validation.

---

## 5. Polyglot & Zero-MCP LLM Architecture

- **`zep-llm` (Zero-MCP Direct Drivers):** Translates `CapRegistry` entries directly into native function-calling schemas for **Gemini**, **Anthropic Claude**, **OpenAI**, and **Ollama/vLLM**:
  - **Direct Mode (`<= 8` caps):** Projects each tool directly with normalized provider schemas.
  - **Progressive Mode (`> 8` caps):** Automatically switches to 3 meta-tools (`zep_search`, `zep_inspect`, `zep_run_dag`), cutting 50-tool prompt overhead by **>85–90%**.
  - **Remote Mode (`ZepAgentLoop::with_remote_client`):** Fetches token-scoped `CAP_INDEX` + `CAP_SCHEMA` from a remote `zepd`, verifies every `BLAKE3` pin locally, enforces fail-closed local approval gates, and executes tool calls and multi-step `EXEC_DAG` batches over `Noise_IK` E2EE.
- **Polyglot SDK Parity:**
  - **Python (`sdks/python/`):** Zero external dependencies — pure-Python `ZEP-Canon` codecs + `ctypes` `libzep` bindings exposing both `ZepNativeWorker` (in-process) and `ZepRemoteClient` (full remote TLS 1.3 + `Noise_IK` + `ZPOP` over QUIC/WSS/SHM).
  - **TypeScript / Node.js (`sdks/typescript/`):** Zero-dependency ESM + `.d.ts` with full `ZEP-Canon`, binary frame packing (`packBinaryFrame`/`unpackBinaryFrame`), `ErrorPayload`/`WindowUpdate`/`ResumePayload`/`SlabDescriptor`, and hardened discovery/token helpers.
  - **C11 (`crates/zep-ffi/include/zep.h`):** Full C-ABI (`ZepWorkerHandle`, `ZepClientHandle`, `zep_generate_keypair`, `zep_blake3_hash`, wire header encode/decode).
