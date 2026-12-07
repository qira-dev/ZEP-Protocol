<div align="center">

<img alt="ZEP Protocol" src="assets/logo.png" width="120">

<h1>ZEP — Zero-copy Execution Protocol</h1>

**An open, OS-independent binary execution protocol for AI agents — combining 32-byte zero-copy framing, end-to-end encryption, offline-attenuated capability security, multimodal streaming, and direct multi-provider LLM execution.**

[![Release](https://img.shields.io/github/v/release/qira-dev/ZEP-Protocol?color=0EA5E9&label=Release)](https://github.com/qira-dev/ZEP-Protocol/releases/latest)
[![CI](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml)
[![Specification](https://img.shields.io/badge/Spec-Wire_v1-6366F1.svg)](spec/SPEC.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Security](https://img.shields.io/badge/Crypto-TLS1.3_%7C_Noise__IK_%7C_ZPOP_%7C_BLAKE3-10B981.svg)](SECURITY.md)
[![SDKs](https://img.shields.io/badge/SDKs-Rust_%7C_Python_%7C_TypeScript_%7C_C11-8B5CF6.svg)](#polyglot-sdks--c11-abi)

[**Why ZEP**](#why-zep) · [**Protocol Architecture**](#protocol-architecture) · [**Session Lifecycle**](#end-to-end-session--security-lifecycle) · [**Wire Specification**](#wire-format--opcodes) · [**System Structure**](#system--repository-structure) · [**Benchmarks**](#benchmarks) · [**Quickstart**](#quickstart)

</div>

---

## Why ZEP?

Modern AI agent tooling relies primarily on text-based JSON-RPC protocols (**MCP**) or ad-hoc HTTP/CLI wrappers (**UTCP**). Those designs break down in production agent systems across five fundamental dimensions:

| Bottleneck in Text-Based Agent Protocols | How ZEP Solves It at the Protocol Layer |
| :--- | :--- |
| **1. LLM Context Token Bloat** — Dumping 50+ verbose JSON tool schemas into every prompt wastes thousands of tokens per turn. | **Progressive Capability Discovery (`CAP_INDEX` / `CAP_SCHEMA`) + `EXEC_DAG`:** Compact binary capability digests + server-side `$PREV` multi-step batching cut 50-tool prompt overhead by **90.2%** and collapse multi-turn chains into 1 round-trip. |
| **2. Binary / Multimodal Inflation** — Screenshots, PDFs, audio, and Arrow tables are Base64-encoded inside JSON (+33% size, high CPU/GC overhead). | **Typed Multimodal Framing (`MediaType`) & Immutable Slabs:** Raw binary payloads (`PNG`, `JPEG`, `WEBP`, `PDF`, `WAV`, `Arrow IPC`) travel directly inside framed binary slices (+0.003–0.011% overhead) or zero-copy `F_SEAL_WRITE` memory slabs (**1.60+ GiB/s**). |
| **3. Tool Poisoning & Rug Pulls** — Remote servers can silently mutate tool descriptions or parameters after initial user consent. | **Mandatory Constant-Time `BLAKE3` Schema Pinning:** Every `EXEC` and `EXEC_DAG` step carries `BLAKE3(canonical_schema)`. A 1-bit drift immediately aborts execution with `SchemaDrift(9)`. |
| **4. Over-Privileged & Replayable Tokens** — Static bearer tokens grant broad host access and can be replayed if intercepted. | **Offline-Attenuated `zep-cap` + `ZPOP` Proof-of-Possession:** Ed25519 capability tokens narrow `cap_ids`, canonical paths, timeouts, rate limits, and expiry offline—and `Opcode::Auth` cryptographically binds each token to the active `Noise_IK` handshake hash. |
| **5. Unverified Destructive Actions & Fragile Streams** — Approvals are UI-only conventions; dropped connections lose in-flight work. | **Cryptographic `ZEP-APPROVAL-V2` + `JobWal` `RESUME`:** Sensitive calls pause for a single-use, session-bound Ed25519 owner signature over post-`$PREV`-expanded arguments; credit flow control (`WINDOW_UPDATE`) and disk WAL enable byte-exact recovery. |

---

## Protocol Architecture

ZEP is **100% OS-independent and language-independent** at the protocol layer. Every client and server—in Rust, Python, TypeScript/Node.js, Go, or C/C++—exchanges identical binary frames across a strict 5-layer stack:

```mermaid
flowchart TB
    subgraph L5["Layer 5 — Application, LLM & Polyglot Clients"]
        A1["Direct Zero-MCP LLM Runtime (zep-llm)\nGemini · Anthropic Claude · OpenAI · Ollama/vLLM"]
        A2["Polyglot SDKs & Native C11 ABI\nRust · Python (ZepRemoteClient) · TypeScript · C/C++"]
        A3["Optional Legacy Bridge (zep-bridge)\n3-Tool MCP Inbound · MCP/UTCP Importers"]
    end

    subgraph L4["Layer 4 — Capabilities, Multimodal Execution & Live State"]
        C1["CAP_INDEX · CAP_SCHEMA · BLAKE3 Schema Pinning"]
        C2["EXEC · EXEC_DAG ($PREV Piping) · Idempotency Dedup"]
        C3["Typed Multimodal (PNG/PDF/WAV/Arrow) · SUBSCRIBE/EVENT · PROGRESS"]
    end

    subgraph L3["Layer 3 — Cryptographic Trust Boundary (Non-Optional)"]
        S1["Noise_IK / Noise_XX E2EE (X25519 + ChaCha20-Poly1305 + BLAKE3)"]
        S2["ZPOP Ed25519 Proof-of-Possession + Offline-Attenuated zep-cap"]
        S3["ZEP-APPROVAL-V2 Single-Use Session-Bound Human Approval"]
    end

    subgraph L2["Layer 2 — Framing, Codecs, Multiplexing & Recovery"]
        F1["Fixed 32-Byte Little-Endian Header + Hardware Castagnoli CRC32C"]
        F2["ZEP-Canon (Normative Cross-Language + TLV) · rkyv (Rust Zero-Copy)"]
        F3["19-Opcode FSM · 4-Lane Priority Preemption · WINDOW_UPDATE · JobWal RESUME"]
    end

    subgraph L1["Layer 1 — Transport Bindings (Identical Wire Contract)"]
        T1["zep+quic://\nQUIC + Strict TLS 1.3\n(LAN / WAN / Cloud)"]
        T2["zep+wss://\nBinary WebSocket + TLS 1.3\n(Firewalls / Tunnels / Proxies)"]
        T3["zep+shm:// (Optional Local)\nLinux memfd+F_SEAL_WRITE\nmacOS/BSD shm_open · Win Loopback"]
    end

    A1 & A2 & A3 --> C1 & C2 & C3
    C1 & C2 & C3 --> S1 & S2 & S3
    S1 & S2 & S3 --> F1 & F2 & F3
    F1 & F2 & F3 --> T1 & T2 & T3
```

### OS-Independence Guarantee
- **Layers 2–5 and Remote Transports (`zep+quic://`, `zep+wss://`, HTTPS `/.well-known/zep.json`)** have **zero OS-specific protocol rules**—every byte on the wire is identical across Linux, macOS, Windows, and BSD.
- Only the **optional local same-host accelerator (`zep+shm://`)** adapts to native OS primitives (`memfd_create` + `F_SEAL_WRITE` + `SO_PEERCRED` on Linux, POSIX `shm_open` + `fstat` on macOS/BSD, authenticated loopback fallback on Windows).

---

## End-to-End Session & Security Lifecycle

No unauthenticated, unencrypted, unpinned, or unapproved sensitive execution can occur on a conforming ZEP daemon:

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client (CLI / LLM / Python / C11)
    participant Disc as Discovery & Token Endpoint
    participant Daemon as ZEP Transport (QUIC / WSS / SHM)
    participant Worker as Sandboxed Worker & WAL

    Client->>Disc: GET /.well-known/zep.json (HTTP or TLS 1.3 HTTPS)
    Disc-->>Client: Ed25519-Signed ZepDiscoveryManifest (ZEP-MANIFEST-V1)
    Note over Client: Verify signature_hex against root_authority_pubkey

    Client->>Disc: POST /zep/token (credential + client Ed25519 subject_pubkey)
    Note over Disc: Loopback-only (default) · Rate-limited · Root prefix confinement
    Disc-->>Client: Short-lived non-delegatable Ed25519 zep-cap token (ZCAP)

    Client->>Daemon: Connect TLS 1.3 (zep+quic:// or zep+wss://) or 0600 UDS
    Client->>Daemon: Opcode::Hello (Noise_IK initiator message)
    Note over Daemon: NoiseIkStrikeRegister blocks 0-RTT & network ephemeral replays
    Daemon-->>Client: Opcode::Hello (Noise_IK responder message -> E2EE session)

    Client->>Daemon: [E2EE] Opcode::Auth (ZPOP: ZCAP + Ed25519 PoP over handshake_hash)
    Note over Daemon: Strict Ed25519 chain verify + session binding (anti-token-theft)
    Daemon-->>Client: [E2EE] Opcode::Auth ("OK")

    Client->>Daemon: [E2EE] Opcode::CapIndex / Opcode::CapSchema
    Daemon-->>Client: [E2EE] Token-filtered catalog + BLAKE3(schema) pins

    Client->>Daemon: [E2EE] Opcode::Exec or Opcode::ExecDag (cap_id + schema_blake3 + arg)
    Note over Daemon: Check expiry · cap_ids · path_prefixes · timeout · rate limit · BLAKE3 pin
    alt Sensitive Capability (e.g. pc_write, pc_shell)
        Daemon-->>Client: [E2EE] Opcode::ApprovalReq (CSPRNG id + BLAKE3(post-$PREV arg))
        Client->>Daemon: [E2EE] Opcode::ApprovalResp (113B ZEP-APPROVAL-V2 owner signature)
        Note over Daemon: Single-use check · Verify server_id + handshake_hash + args + summary
    end
    Daemon->>Worker: spawn_blocking(execute_for_owner) -> record to JobWal
    Worker-->>Daemon: Typed binary/text output
    Daemon-->>Client: [E2EE] Opcode::Result (ZEP-Canon payload)
```

---

## Wire Format & Opcodes

Every ZEP frame begins with an aligned **32-byte little-endian header** immediately followed by `payload_len` raw bytes (hard cap `16 MiB`). Bytes `0..28` are authenticated both by hardware **Castagnoli `CRC32C`** (`0x82F63B78`) and as **ChaCha20-Poly1305 Associated Data (AD)**:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   magic ("ZEP\0" = 0x5A455000)                |  0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  version (1)  |    opcode     |     flags     |     lane      |  4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           stream_id                           |  8..12
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          payload_len                          | 12..16
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             seq                               | 16..24
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             epoch                             | 24..28
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         header_crc32c                         | 28..32
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    payload (payload_len B) ...                | 32..
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **8 Wire Flags:** `E2EE (0x01)` · `COMPRESSED_ZSTD (0x02)` · `END_STREAM (0x04)` · `PRIORITY_HIGH (0x08)` · `BATCH_DAG (0x10)` · `SLAB (0x20)` *(mutually exclusive with `E2EE`/`ZSTD`)* · `CODEC_CANON (0x40)` · `TYPED_RESULT (0x80)`.
- **4 Priority Lanes:** `0 = Control` > `1 = Interactive` > `2 = ToolCall` > `3 = BulkStream` (with lower-priority shedding under saturation so `Control` frames can never be starved).

### 19 Protocol Opcodes

| Category | Opcodes | Purpose |
| :--- | :--- | :--- |
| **Session & Control** | `HELLO (0x01)` · `AUTH (0x02)` · `HEARTBEAT (0x0B)` · `ERROR (0x0D)` · `CLOSE (0x0E)` | Noise_IK/XX handshake, `ZPOP` capability auth, liveness, deterministic errors (`1`–`21`), clean drain |
| **Discovery & Pinning** | `CAP_INDEX (0x03)` · `CAP_SCHEMA (0x04)` | Token-filtered progressive catalog and on-demand full schema fetch with `BLAKE3` pins |
| **Execution & Batching** | `EXEC (0x05)` · `EXEC_DAG (0x06)` · `RESULT (0x08)` | Single capability calls and 1-round-trip server-side `$PREV` DAG pipelines with idempotency dedup |
| **Streaming & Recovery** | `DATA (0x07)` · `CANCEL (0x09)` · `WINDOW_UPDATE (0x0A)` · `RESUME (0x0C)` | Streaming binary chunks, preemptive cancellation, credit backpressure, WAL byte-offset recovery |
| **Events & Approvals** | `PROGRESS (0x0F)` · `SUBSCRIBE (0x10)` · `EVENT (0x11)` · `APPROVAL_REQ (0x12)` · `APPROVAL_RESP (0x13)` | Structured progress, live resource pub/sub, and cryptographic `ZEP-APPROVAL-V2` gating |

### Dual Binary Codecs & Golden Test Vectors
- **`ZEP-Canon` (`flags::CODEC_CANON`):** Normative, cross-language little-endian binary codec with pre-allocation bounds checks, trailing-byte rejection, UTF-8 char-boundary truncation, and forward-compatible `TlvExtension` blocks.
- **`rkyv` + `bytecheck`:** Optional Rust-to-Rust zero-copy local fast path.
- **13 Golden Binary Fixtures ([`spec/vectors/`](spec/vectors/)):** Verified byte-for-byte in Rust, Python, TypeScript/Node.js, and C11.

---

## System & Repository Structure

The codebase is organized as a clean **specification + 11-crate Rust workspace + polyglot SDKs + documentation suite**. Every protocol, crypto, FSM, network, daemon, bridge, LLM, and CLI crate enforces **`#![forbid(unsafe_code)]`**; `unsafe` is strictly isolated to three audited OS/ABI boundary crates (`zep-shm`, `zep-ffi`, `zep-bench`):

```text
ZEP-Protocol/
├── spec/                          # Normative protocol standard & fixtures
│   ├── SPEC.md                    # Wire format, ZEP-Canon, Noise, ZPOP, ZEP-APPROVAL-V2, discovery
│   ├── CONFORMANCE.md             # 16-point local + 8-point remote conformance checklist
│   └── vectors/                   # 13 golden binary test vectors (*.bin, protected in .gitattributes)
├── crates/
│   ├── zep-wire/                  # [forbid(unsafe)] 32B header, CRC32C, 19 opcodes, ZEP-Canon, Zstd, HELLO/TLV, rkyv
│   ├── zep-sec/                   # [forbid(unsafe)] Noise_IK/XX + PQ Hybrid, ZPOP, KeyRing/TrustBundle, PolicyEngine, APPROVAL-V2
│   ├── zep-core/                  # [forbid(unsafe)] 19-opcode FSM, StreamTable, FlowController, WAL/JobStore, DAG, CircuitBreaker, AuditLogger
│   ├── zep-net/                   # [forbid(unsafe)] ZepTransport, unified ZepClient, TLS 1.3 QUIC/WSS, signed discovery
│   ├── zep-bridge/                # [forbid(unsafe)] 13 sandboxed PC tools (O_NOFOLLOW), pc_guard, MCP inbound, MCP/UTCP importers
│   ├── zep-llm/                   # [forbid(unsafe)] Direct Gemini/Anthropic/OpenAI/Ollama drivers + local/remote agent
│   ├── zep-daemon/                # [forbid(unsafe)] Standalone zepd (hyper 1.x HTTP/QUIC/WSS/SHM, Policy, Audit, Quotas, OIDC)
│   ├── zep-cli/                   # [forbid(unsafe)] Unified zep CLI (conformance, daemon, doctor, inspect, service, trace, rotate-keys, wrap-mcp)
│   ├── zep-shm/                   # [audited unsafe] Optional local SHM (Linux memfd/F_SEAL_WRITE, POSIX shm_open, Win)
│   ├── zep-ffi/                   # [audited unsafe] C11 shared library libzep (Box<[u8]>, catch_unwind, ASAN+UBSAN CI)
│   └── zep-bench/                 # [audited unsafe] MCP vs. UTCP vs. ZEP benchmark, chaos SIGKILL & security suite
├── sdks/
│   ├── python/                    # Zero-dep Python SDK (ZEP-Canon + @zep_tool + ZepNativeWorker + live ZepRemoteClient)
│   └── typescript/                # Zero-dep TypeScript/Node ESM SDK (ZEP-Canon + defineZepTool + binary framing + discovery)
└── docs/
    ├── ARCHITECTURE.md            # Deep crate dependency graph, trust lifecycle & OS-independence map
    ├── CLI_AND_DAEMON_GUIDE.md    # Complete CLI/daemon flags, remote workflows & Cloudflare Tunnel guide
    ├── THREAT_MODEL.md            # Threat matrix (T1–T11) & honest engineering tradeoffs
    └── ROADMAP.md                 # Completed engineering milestones & verification history
```

---

## Protocol Comparison: MCP vs. UTCP vs. ZEP

| Dimension | MCP | UTCP | ZEP |
| :--- | :--- | :--- | :--- |
| **Wire Format** | JSON-RPC 2.0 (text) | JSON / HTTP / CLI manuals | 32-byte binary + `ZEP-Canon` + `TlvExtension` + `rkyv` |
| **Transport Model** | stdio / Streamable HTTP | HTTP / HTTPS / CLI | OS-independent (`zep+quic://` TLS 1.3, `zep+wss://`) + optional `zep+shm://` |
| **Multimodal Binary Payloads** | Base64 inside JSON (+33% bloat) | HTTP body / multipart | Typed `MediaType` raw binary slices (+0.003–0.011%) & `F_SEAL_WRITE` slabs |
| **LLM Context Token Cost** | High (dumps full JSON catalog) | Medium (manual lookup) | Auto Direct/Progressive (`CAP_INDEX` + `EXEC_DAG` — **90.2% saved** at 50 tools) |
| **Discovery & Auth** | External OAuth; no schema pin | Underlying API auth | Signed `/.well-known/zep.json` · `Noise_IK`/`XX` · `ZPOP` `zep-cap` · `BLAKE3` pin |
| **Human-in-the-Loop Safety** | Client-side UI convention | None | Single-use session-bound `ZEP-APPROVAL-V2` over post-`$PREV` `BLAKE3(args)` |
| **Live Events & Recovery** | SSE / stateless | Stateless | `SUBSCRIBE`/`EVENT` Pub/Sub · `PROGRESS` · Credit `WINDOW_UPDATE` · WAL `RESUME` |
| **Direct LLM / Polyglot** | Host-mediated | Manual wrapper | Built-in `zep-llm` (Gemini/Claude/OpenAI/Ollama) + Rust/Python/TS/C11 SDKs |

---

## Benchmarks

Measured reproducibly via `./target/release/zep bench` comparing **MCP (Node.js)**, **Live MCP (Rust)**, **UTCP (Direct HTTP)**, and **ZEP (`zep+shm://` Plain, `Noise_IK` E2EE, `F_SEAL_WRITE` SealedSlab, & `zep+quic://` 0-RTT)**:

| Benchmark | MCP (Node) | MCP (Rust) | UTCP (HTTP) | ZEP (`zep+quic://`) | ZEP (`zep+shm://`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Ping-Pong Round-Trip (p50)** | 144.96 µs | 200.78 µs | 49.20 µs | **63.12 µs** (0-RTT verified) | **0.56 µs** Plain · **6.92 µs** `Noise_IK` E2EE |
| **File Read (`pc_read`, p50)** | — | 528.54 µs | — | — | **58.77 µs** (`Noise_IK` E2EE — **9.0x faster**) |
| **5.00 MiB PNG Transfer** | 28.70 ms (`+33.3%` B64) | 21.21 ms (`+33.4%` B64) | 2.45 ms (raw) | 24.96 ms (TLS 1.3 raw) | **2.55 ms** (`1,404 MiB/s` `F_SEAL_WRITE` — **8.3x vs Rust MCP**) |
| **1.00 MiB Zero-Copy Slab** | — | — | — | — | **1.60–1.74 GiB/s** (`F_SEAL_WRITE` + `SCM_RIGHTS`) |
| **3-Step Workflow (`list→grep→read`)** | — | 2,805 µs (3 RT) | — | — | **1,110 µs** (1 RT `EXEC_DAG` `Noise_IK` — **2.5x faster**) |
| **50-Tool LLM Context** | ~4,041 tok | ~4,041 tok | Manual lookup | **~398 tok** | **~398 tok** (**90.2% token reduction**) |
| **Idle Server Memory (`VmRSS`)** | — | 11.02–58.74 MiB | — | — | **4.09 MiB** idle (**4.51 MiB** post-load) |

---

## Polyglot SDKs & C11 ABI

Every language verifies the exact same 13 binary test vectors in [`spec/vectors/`](spec/vectors/) in CI across Linux, macOS, and Windows:

- **Rust:** Native workspace crates (`zep-wire`, `zep-sec`, `zep-core`, `zep-net`, `zep-llm`, `zep-daemon`, `zep-cli`).
- **Python ([`sdks/python/`](sdks/python/README.md)):** Zero-dependency `zep_protocol` package with pure-Python `ZEP-Canon` + `ctypes` bindings for `ZepNativeWorker` and full remote TLS 1.3 + `Noise_IK`/`ZPOP` **`ZepRemoteClient`** (verified live over QUIC & WSS).
- **TypeScript / Node.js ([`sdks/typescript/`](sdks/typescript/README.md)):** Zero-dependency `@qira-dev/zep-protocol` ESM + `.d.ts` with `ZEP-Canon`, `packBinaryFrame`/`unpackBinaryFrame`, and hardened `discoverWellKnown` / `exchangeToken`.
- **C / C++ ([`crates/zep-ffi/include/zep.h`](crates/zep-ffi/include/zep.h)):** C11 ABI (`libzep.{so,dylib}` / `zep.dll`) exposing `ZepWorkerHandle`, `ZepClientHandle`, `zep_generate_keypair`, `zep_blake3_hash`, and wire header codecs, tested under **`-fsanitize=address,undefined` (ASAN + UBSAN)**.

---

## Quickstart

```bash
git clone https://github.com/qira-dev/ZEP-Protocol.git
cd ZEP-Protocol

# 1. Verify formatting, clippy (0 warnings), full workspace tests & 0 security advisories
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo audit

# 2. Build release CLI (zep), standalone daemon (zepd), C11 library (libzep) & benchmark suite
cargo build --release --locked --workspace

# 3. Run the 16-point normative protocol conformance suite
./target/release/zep conformance

# 4. Start standalone multi-transport daemon & run live remote calls / conformance
ZEP_OWNER_GRANT="dev-secret" ./target/release/zepd --root . --write-cert /tmp/zepd.der &
./target/release/zep discover --url http://127.0.0.1:8820
./target/release/zep call ping --url http://127.0.0.1:8820 --grant dev-secret --cert /tmp/zepd.der --transport quic
./target/release/zep conformance --target http://127.0.0.1:8820 --grant dev-secret --cert /tmp/zepd.der --transport wss

# 5. Direct zero-MCP LLM chat (Gemini, Anthropic, OpenAI, or local Ollama — local or remote --url)
./target/release/zep chat --provider ollama --model qwen2.5-coder:7b --prompt "List files in this workspace"

# 6. Verify Python SDK (native + live ZepRemoteClient), TypeScript SDK & C11 ASAN+UBSAN
ZEP_REQUIRE_FFI=1 python3 -m unittest discover -s sdks/python/tests -v
node --test sdks/typescript/test/sdk.test.mjs
```

### Legacy MCP Client Bridge (Optional)
For legacy MCP hosts (Claude Code, Cursor, Gemini CLI), ZEP includes a lean **3-tool progressive MCP bridge** (`zep_discover`, `zep_schema`, `zep_exec`):

```json
{
  "mcpServers": {
    "zep-bridge": {
      "command": "/path/to/ZEP-Protocol/target/release/zep",
      "args": ["mcp-bridge", "--root", "/path/to/your/workspace"]
    }
  }
}
```

---

## Documentation Hub

| Document | Contents |
| :--- | :--- |
| [**`spec/SPEC.md`**](spec/SPEC.md) | Normative wire framing, `ZEP-Canon` + `TlvExtension`, 19 opcodes, 21 error codes, Noise E2EE, `ZPOP`, `ZEP-APPROVAL-V2`, discovery |
| [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) | 11-crate dependency graph, OS-independence boundary, trust sequence, and `unsafe` isolation guarantees |
| [**`docs/CLI_AND_DAEMON_GUIDE.md`**](docs/CLI_AND_DAEMON_GUIDE.md) | Complete `zep` & `zepd` flags, offline `mint-token → attenuate-token`, Python `ZepRemoteClient`, and Cloudflare Tunnel setup |
| [**`spec/CONFORMANCE.md`**](spec/CONFORMANCE.md) | 16-point local + 8-point remote conformance specification |
| [**`docs/THREAT_MODEL.md`**](docs/THREAT_MODEL.md) | Security threat matrix (`T1`–`T11`) and honest engineering tradeoffs |
| [**`SECURITY.md`**](SECURITY.md) | Security architecture and private vulnerability reporting policy |
| [**`CONTRIBUTING.md`**](CONTRIBUTING.md) | Engineering standards and mandatory cross-platform verification gates |
| [**`CHANGELOG.md`**](CHANGELOG.md) | Full release history |

---

## License

Licensed under the [MIT License](LICENSE) (`qira-dev`).
