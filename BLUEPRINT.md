# ZEP — Technical Architecture & Protocol Blueprint

**Protocol:** Zero-copy Execution Protocol (ZEP v1 Draft)  
**Target Implementation Language:** Rust (Edition 2021/2024, `#![forbid(unsafe_code)]` outside `zep-shm`)

---

## 1. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Host["AI Host / Agent Runtime"]
        LLM["LLM / Orchestrator"]
        Cat["Progressive Capability Index"]
        Bridge["zep-bridge (MCP / UTCP Adapter)"]
        Client["ZEP Client Engine"]
        LLM --> Cat --> Client
        Bridge --> Client
    end

    subgraph Core["ZEP Protocol Core (6 Pillars)"]
        FSM["Strict FSM + Capability Verifier"]
        FC["Credit Flow Control + Priority Lanes"]
        Rec["Epoch / Lease / WAL Recovery"]
        Sec["Noise E2EE + BLAKE3 Schema Pinning"]
        Framing["32B Binary Frame + Zero-Copy Payload"]
        Client --> FSM --> FC --> Rec --> Sec --> Framing
    end

    subgraph Transport["Dual-Mode Transport"]
        SHM["Local: SHM Ring (memfd + eventfd / io_uring)"]
        QUIC["Remote: QUIC / TLS 1.3 Multiplexed Streams"]
        Framing --> SHM
        Framing --> QUIC
    end

    subgraph Exec["ZEP Worker / Tool Provider"]
        Server["ZEP Server Engine"]
        Sand["Scoped Tool & DAG Executor"]
        SHM --> Server
        QUIC --> Server
        Server --> Sand
    end
```

---

## 2. Pillar 1 — Zero-Copy Binary Framing & Token-Bloat Elimination

### 2.1 Fixed 32-Byte Aligned Wire Header
Every ZEP message — whether inside a shared-memory ring buffer or over a QUIC stream — uses the **exact same 32-byte little-endian header**, 8-byte aligned for direct cast/read on 64-bit CPUs:

| Offset | Size | Field | Description |
| :---: | :---: | :--- | :--- |
| `0` | 4 B | `magic` | ASCII `ZEP\0` (`0x5A, 0x45, 0x50, 0x00`) |
| `4` | 1 B | `version` | Protocol version (`0x01`) |
| `5` | 1 B | `opcode` | Frame type (see table below) |
| `6` | 1 B | `flags` | Bitmask: `0x01=E2EE`, `0x02=COMPRESSED_ZSTD`, `0x04=END_STREAM`, `0x08=PRIORITY_HIGH`, `0x10=BATCH_DAG` |
| `7` | 1 B | `lane` | Priority lane (`0=CONTROL`, `1=INTERACTIVE`, `2=TOOL_CALL`, `3=BULK_STREAM`) |
| `8` | 4 B | `stream_id` | Multiplexed logical stream ID (`0` = connection control) |
| `12` | 4 B | `payload_len` | Payload length in bytes (hard cap configurable, default 16 MiB per frame) |
| `16` | 8 B | `seq` | Strictly monotonic per-session sequence number (also AEAD nonce input) |
| `24` | 4 B | `epoch` | Monotonic session/recovery epoch |
| `28` | 4 B | `header_crc32c` | Hardware-accelerated CRC32C of bytes `0..28` (corrupt/torn frame guard) |

### 2.2 Opcodes
| Code | Name | Purpose |
| :---: | :--- | :--- |
| `0x01` | `HELLO` | Version, feature flags, Noise static pubkey, transport negotiation |
| `0x02` | `AUTH` | Noise handshake completion + Ed25519 capability token presentation |
| `0x03` | `CAP_INDEX` | Compact capability catalog (`cap_id: u32`, `schema_blake3: [u8;32]`, tags) |
| `0x04` | `CAP_SCHEMA` | On-demand full typed schema fetch for a specific `cap_id` |
| `0x05` | `EXEC` | Single tool invocation (`cap_id`, `idempotency_key: u128`, flat binary args) |
| `0x06` | `EXEC_DAG` | Multi-step batch execution graph (pipeline/filter/loop in 1 round-trip) |
| `0x07` | `DATA` | Streaming binary/text output chunk (stdout, files, images, PDFs) |
| `0x08` | `RESULT` | Terminal execution result + exit status + metrics |
| `0x09` | `CANCEL` | Preemptive cancellation (kills process group / aborts stream) |
| `0x0A` | `WINDOW_UPDATE` | Credit replenishment for per-stream / connection flow control |
| `0x0B` | `HEARTBEAT` | Liveness + lease renewal + peer clock/epoch sync |
| `0x0C` | `RESUME` | Reattach to session/job after disconnect or worker restart |
| `0x0D` | `ERROR` | Structured deterministic error code + diagnostic span |
| `0x0E` | `CLOSE` | Graceful draining and session teardown |

### 2.3 Zero-Copy Payload Format
- **Small structured messages & args:** Validated `rkyv` archived structs (zero allocations on read, strict bytecheck verification before dereference — **never** unchecked raw pointer casts over untrusted buffers).
- **Large binary payloads (files, PNG/JPEG/PDF, logs):** Raw byte slices directly following the 32-byte header — zero Base64 bloat (saves 33% bandwidth & CPU compared to MCP JSON!).

### 2.4 Solving MCP's Token Bloat (Progressive Indexing + `EXEC_DAG`)
1. On connection, `CAP_INDEX` sends only compact metadata (~20 bytes/tool: `cap_id`, short name, tags, `schema_blake3`) — **not** 50 verbose JSON schemas.
2. The agent host searches the local index and requests `CAP_SCHEMA` only for the 2–5 tools relevant to the current task.
3. For multi-step operations (e.g., list → grep → read 5 matches), `EXEC_DAG` executes the bounded graph server-side in **one round-trip**, returning only the filtered result.

---

## 3. Pillar 2 — Dual-Mode Transport (SHM IPC + QUIC/TLS)

### 3.1 Local Transport (`zep+shm://`)
1. **Bootstrap:** Client connects to a mode-`0600` Unix Domain Socket (`$XDG_RUNTIME_DIR/zep/<service>.sock`), verified via `SO_PEERCRED` (UID/GID/PID).
2. **Ring Creation:** Server allocates two unlinked anonymous shared-memory rings via `memfd_create` (TX ring + RX ring, power-of-two size e.g. 4 MiB default, sealed with `F_SEAL_SHRINK | F_SEAL_GROW`) and passes both file descriptors + two `eventfd` descriptors to the client via `SCM_RIGHTS`.
3. **Lock-Free Ring Layout (Cache-Line Padded):**
   - Cache line 0 (64 B): `Magic`, `RingSize`, `Epoch`, `Flags`, `PeerPid`
   - Cache line 1 (64 B): `AtomicU64 head` (producer-owned, `Release` store)
   - Cache line 2 (64 B): `AtomicU64 tail` (consumer-owned, `Release` store)
   - Cache line 3 (64 B): `AtomicU32 state` (`ALIVE=1`, `DRAINING=2`, `DEAD=3`) + `AtomicU32 wake_needed`
   - Offset `256..`: Data ring buffer holding sequential 32-byte-header ZEP frames (with wrap-around sentinel when remaining tail space < frame size).
4. **Wakeups:** Producer writes frame → updates `head` (`Ordering::Release`) → checks `wake_needed` (`Ordering::Acquire`) → triggers `eventfd` only if consumer is sleeping (zero syscalls under burst load!).

### 3.2 Remote Transport (`zep+quic://` and `zep+tls://`)
- **QUIC (`quinn` in Rust):** Maps each ZEP `stream_id` directly onto a QUIC bidirectional stream (zero head-of-line blocking, built-in TLS 1.3, connection migration across Wi-Fi/mobile switches).
- **TLS 1.3 / WebSocket Fallback:** For environments behind HTTP-only proxies or Cloudflare tunnels, ZEP frames ride inside binary WebSocket frames with zero protocol semantic changes.

---

## 4. Pillar 3 — Strict State Machine & Capability Security

### 4.1 Formal Session Finite State Machine

```mermaid
stateDiagram-v2
    [*] --> INIT
    INIT --> HANDSHAKE : HELLO
    HANDSHAKE --> AUTH_WAIT : Noise_Step_OK
    HANDSHAKE --> CLOSED : Invalid_Version_or_Crypto
    AUTH_WAIT --> READY : Capability_Token_Verified
    AUTH_WAIT --> CLOSED : Auth_Denied_or_Timeout
    READY --> READY : EXEC / EXEC_DAG / DATA / WINDOW_UPDATE / HEARTBEAT
    READY --> RECOVERING : Peer_Disconnect_or_Epoch_Mismatch
    RECOVERING --> READY : RESUME_OK
    RECOVERING --> CLOSED : Lease_Expired
    READY --> DRAINING : CLOSE
    DRAINING --> CLOSED : Inflight_Zero_or_Timeout
    CLOSED --> [*]
```

Any frame arriving out of state (e.g., `EXEC` before `READY`) immediately triggers `ERROR(ERR_INVALID_STATE)` and transitions to `CLOSED`.

### 4.2 Cryptographic Capabilities & Schema Pinning
- **Attenuated Capability Tokens:** Signed with Ed25519 (Biscuit/Macaroon-style attenuation). An orchestrator holding `fs.*:/home/user/work` can mint a narrower token `fs.read:/home/user/work/repoA` for a subagent without talking to the root authority.
- **Anti-Rug-Pull Schema Pinning:** Every `EXEC` frame carries the expected `schema_blake3: [u8; 32]` of the tool. If a remote server silently alters a tool's schema or description after approval, the hash mismatches and execution aborts (`ERR_SCHEMA_DRIFT`).

---

## 5. Pillar 4 — End-to-End Encryption & Memory Isolation

1. **Noise Protocol (`Noise_IK` for known server pubkey, `Noise_XX` for first-contact):**
   - Key exchange: `X25519`
   - AEAD Cipher: `ChaCha20-Poly1305` (fast in software even without AES-NI)
   - Hash/KDF: `BLAKE3`
   - Automatic rekeying every `2^20` frames or 1 hour (forward secrecy).
2. **Local SHM Memory Isolation & TOCTOU Protection:**
   - Every client session gets its **own private `memfd` pair** (clients can never observe another client's ring memory).
   - **No Double-Fetch Vulnerability:** Consumers ALWAYS copy the 32-byte header into local stack memory first, verify `magic`, `crc32c`, and `payload_len <= ring_cap`, and copy/verify untrusted payload bytes into a private buffer (or seal a dedicated immutable payload `memfd` with `F_SEAL_WRITE`) before parsing — preventing a malicious peer from mutating bytes between validation and execution!
   - Optional `FLAG_E2EE` can remain enabled even over SHM for defense-in-depth across privilege boundaries.

---

## 6. Pillar 5 — Crash Recovery, Leases & Resumable Jobs

1. **Deterministic Idempotency:** Every `EXEC` / `EXEC_DAG` carries a client-generated `idempotency_key: u128`. Re-sending after a network drop returns the cached/in-flight result instead of double-executing destructive commands.
2. **OS-Level Peer Death Detection:**
   - Local Linux: `pidfd_open(peer_pid)` monitored in `epoll` / `io_uring` — the instant a peer crashes (`SIGKILL`), the kernel notifies the coordinator in microseconds.
   - Remote: Adaptive `HEARTBEAT` lease (default 5s interval, 15s expiry).
3. **Torn-Slot & Ring Reclamation:** Because `head` is updated with `Release` *only after* the complete frame + `header_crc32c` is written, a crash mid-write never exposes a half-written frame to the consumer. On reconnect, `epoch` increments and a fresh ring is negotiated cleanly.
4. **WAL-Backed Long-Running Jobs:** Background jobs write metadata + output offsets to an append-only WAL (`data/zep-wal/`). Sending `RESUME(job_id, byte_offset)` reattaches the client stream at the exact last acknowledged byte.

---

## 7. Pillar 6 — Flow Control, Backpressure & Compatibility Bridge

1. **Credit-Based Flow Control:**
   - Both connection-level (`stream_id = 0`) and per-stream (`stream_id > 0`) byte credit windows (default 1 MiB per stream, 8 MiB per connection).
   - Producers MUST NOT emit `DATA` exceeding remaining credits; consumers emit `WINDOW_UPDATE` as they drain buffers. Eliminates unbounded memory growth and OOM crashes.
2. **Strict Priority Lanes:**
   - Lane `0 (CONTROL)`: `CANCEL`, `CLOSE`, `WINDOW_UPDATE`, `HEARTBEAT` — always dequeued before `EXEC` or `DATA`, guaranteeing instant kill/abort even when a bulk transfer saturates bandwidth.
3. **Migration Bridge (`zep-bridge`):**
   - **Inbound Bridge:** Exposes standard MCP Streamable HTTP (`tools/list`, `tools/call`) on the front while routing to native ZEP workers behind it — so Claude, ChatGPT, and Gemini work on Day 1.
   - **Outbound Bridge:** Wraps legacy MCP servers or UTCP manuals as ZEP capabilities so ZEP agents can immediately use the existing ecosystem.

---

## 8. Proposed Rust Cargo Workspace Layout

```text
ZEP-Protocol/
├── Cargo.toml                 # Workspace root
├── README.md                  # Overview & comparison
├── BLUEPRINT.md               # This technical specification
├── ROADMAP.md                 # Phased build & benchmark plan
├── THREAT_MODEL.md            # Security analysis & honest tradeoffs
└── crates/
    ├── zep-wire/              # 32B frame header, opcodes, CRC32C, rkyv schemas
    ├── zep-sec/               # Noise_IK/XX E2EE, Ed25519 capabilities, BLAKE3 pinning
    ├── zep-shm/               # memfd ring buffer, SCM_RIGHTS, eventfd, pidfd (only crate with unsafe)
    ├── zep-net/               # QUIC (quinn) + TLS/WebSocket remote transport
    ├── zep-core/              # FSM, credit flow control, priority scheduler, WAL job recovery, DAG runner
    ├── zep-bridge/            # Bidirectional MCP + UTCP compatibility adapter
    └── zep-cli/               # `zep` CLI (run server, inspect rings, bench, bridge, mint capability tokens)
```
