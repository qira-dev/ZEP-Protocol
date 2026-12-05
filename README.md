<div align="center">

<img alt="ZEP Protocol" src="assets/logo.png" width="128">

<h1>ZEP Protocol</h1>

**Zero-Copy, Capability-Secured Binary Execution Protocol for AI Agents**

*A cross-platform Rust protocol (**Linux · macOS · Windows**) unifying local IPC (`zep+shm://`) and remote QUIC / TLS WebSocket (`zep+quic://`, `zep+wss://`) under one 32-byte wire frame—with `Noise_IK` E2EE, offline-attenuated `Ed25519` capabilities, `BLAKE3` schema pinning, crash recovery, and a lean 3-tool MCP/UTCP bridge.*

[![CI](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml)
[![Platforms](https://img.shields.io/badge/Platforms-Linux_%7C_macOS_%7C_Windows-0EA5E9.svg)](#cross-platform-transport-matrix-linux--macos--windows)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-8_Crates-orange.svg)](Cargo.toml)
[![Crypto](https://img.shields.io/badge/Crypto-Noise__IK_%7C_Ed25519_%7C_BLAKE3-10B981.svg)](crates/zep-sec)
[![MCP Bridge](https://img.shields.io/badge/Bridge-3--Tool_MCP_%7C_UTCP-8B5CF6.svg)](crates/zep-bridge)

[**Why ZEP**](#why-zep) · [**Architecture**](#system-architecture) · [**3-OS Matrix**](#cross-platform-transport-matrix-linux--macos--windows) · [**32B Wire Frame**](#32-byte-aligned-binary-wire-frame) · [**Benchmarks**](#verified-performance-benchmarks) · [**Security Proofs**](#security-resilience--transport-proofs) · [**Quickstart**](#quickstart) · [**Docs**](#documentation)

</div>

---

## Why ZEP?

Modern AI agents execute hundreds of file reads, searches, binary transfers, and multi-step tool chains—yet existing tool protocols were designed for text-era prototypes:

1. **MCP (Model Context Protocol)** dumps 40–50 verbose JSON tool schemas into every LLM prompt (consuming 40–50% of context), incurs multi-turn ping-pong latency, inflates binary images/PDFs by **+33% via Base64**, and lacks cryptographic schema pinning against tool poisoning or rug pulls.
2. **UTCP (Universal Tool Calling Protocol)** trims wrapper boilerplate by pointing directly at REST/CLI endpoints, but remains HTTP/text-bound with no zero-copy local IPC, no credit-based backpressure, no WAL crash recovery, and no attenuated capability delegation.

**ZEP** resolves all six structural bottlenecks in a single, `#![forbid(unsafe_code)]`-first Rust workspace (with `unsafe` strictly isolated inside `crates/zep-shm`):

- **Sub-Microsecond Local IPC (`zep+shm://`):** Lock-free `memfd_create` rings sealed with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, bootstrapped over `SO_PEERCRED` + `SCM_RIGHTS` with zero-syscall burst signaling (`eventfd`).
- **Identical Remote Wire (`zep+quic://` & `zep+wss://`):** The exact same 32-byte binary frame runs over `quinn` QUIC TLS 1.3 and Cloudflare/proxy-friendly Binary WebSocket TLS 1.3 via the unified `ZepTransport` trait.
- **Non-Optional Cryptography (`zep-sec`):** Pure-Rust `Noise_IK` & `Noise_XX` (`X25519` + `ChaCha20-Poly1305` + `BLAKE3`) binding `(epoch, seq)` into the AEAD nonce and the 28-byte wire header as Associated Data, paired with offline-attenuated `Ed25519` capability tokens (`zep-cap`) and constant-time `BLAKE3` schema pinning.
- **Production Crash Recovery & Backpressure (`zep-core`):** Linux `pidfd_open` peer death detection (`< 1 ms`), monotonic `epoch` ring reclamation, disk-backed append-only `JobWal` (`RESUME(job_id, byte_offset)` + `idempotency_key` deduplication), credit-based `WINDOW_UPDATE` flow control, and strict 4-lane priority preemption.
- **Day-1 Ecosystem Compatibility (`zep-bridge`):** Drops straight into Claude Desktop, Cursor, and Gemini via a lean **3-tool stdio MCP bridge** (`zep_discover`, `zep_schema`, `zep_exec`) that cuts 50-tool LLM prompt overhead by **>85%**, plus outbound importers for legacy MCP and UTCP manifests.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Surfaces["Access Surfaces"]
        S1["zep CLI (963 KB Single Binary)\ninfo · mcp-bridge · mint-token · import-manifest"]
        S2["zep-bridge (Inbound 3-Tool MCP / Outbound UTCP)\nzep_discover · zep_schema · zep_exec"]
    end

    subgraph Core["ZEP Protocol Core (#![forbid(unsafe_code)])"]
        C1["Wire Framing (zep-wire)\n32B Header · Hardware CRC32C · 14 Opcodes"]
        C2["Security Layer (zep-sec)\nNoise_IK/XX · Ed25519 zep-cap · BLAKE3 Pin"]
        C3["State & Resilience (zep-core)\nSessionFsm · FlowController · 4-Lane Priority"]
        C4["Execution & Recovery (zep-core)\nJobWal (RESUME) · DagRunner ($PREV + Dedup)"]
    end

    subgraph Transport["Unified ZepTransport Trait (zep-net · zep-shm)"]
        T1["Local SHM\nzep+shm://"]
        T2["Remote QUIC\nzep+quic://"]
        T3["TLS WebSocket\nzep+wss://"]
    end

    subgraph Worker["Sandboxed ZEP Worker"]
        W1["PcNativeWorker\nRoot-Sandboxed FS · Secret Denylist · DAG Exec"]
    end

    S1 & S2 --> C3
    C3 --> C4 --> C2 --> C1
    C1 --> T1 & T2 & T3
    T1 & T2 & T3 --> W1
```

### Frame-to-Execution Verification Pipeline

Every inbound frame passes through six deterministic gates before a single tool byte executes:

```mermaid
flowchart LR
    RX["Wire Frame\n32B Header + Payload"] --> CRC["1. Stack-Copy & CRC32C\nTOCTOU-Safe Header Guard"]
    CRC --> AEAD["2. Noise_IK AEAD\n(epoch,seq) Nonce + 28B AD"]
    AEAD --> FSM["3. SessionFsm\nStrict State + Replay Guard"]
    FSM --> CAP["4. Ed25519 zep-cap\nScope · Path · TTL · Rate"]
    CAP --> PIN["5. BLAKE3 Schema Pin\nBlocks Rug Pulls"]
    PIN --> EXEC["6. Executor / DagRunner\nWAL-Backed · Idempotent"]
```

---

## Cross-Platform Transport Matrix (Linux · macOS · Windows)

All 8 crates (`zep-wire`, `zep-sec`, `zep-shm`, `zep-core`, `zep-net`, `zep-bridge`, `zep-cli`, `zep-bench`) build, lint (`-D warnings`), and pass CI tests natively across **Linux, macOS, and Windows**:

| Operating System | Local IPC (`zep+shm://`) | Remote QUIC (`zep+quic://`) | Remote WSS (`zep+wss://`) | Core, Crypto & MCP Bridge |
| :--- | :--- | :---: | :---: | :---: |
| **Linux (`x86_64`)** | Sealed `memfd_create` ring + `SCM_RIGHTS` + `eventfd` + `pidfd_open` | `quinn` + TLS 1.3 | Binary WebSocket + TLS 1.3 | 100% Native Rust |
| **macOS (`aarch64` / `x86_64`)** | Portable `TCP_NODELAY` local framing (zero `unsafe`) | `quinn` + TLS 1.3 | Binary WebSocket + TLS 1.3 | 100% Native Rust |
| **Windows (`x86_64`)** | Portable `TCP_NODELAY` local framing (zero `unsafe`) | `quinn` + TLS 1.3 | Binary WebSocket + TLS 1.3 | 100% Native Rust |

---

## 32-Byte Aligned Binary Wire Frame

Every ZEP message—over local shared memory, QUIC, or TLS WebSocket—shares one 8-byte-aligned little-endian header:

| Offset | Size | Field | Purpose |
| :---: | :---: | :--- | :--- |
| `0` | 4 B | `magic` | ASCII `ZEP\0` (`0x5A 0x45 0x50 0x00`) |
| `4` | 1 B | `version` | Protocol version (`0x01`) |
| `5` | 1 B | `opcode` | `HELLO` · `AUTH` · `CAP_INDEX` · `CAP_SCHEMA` · `EXEC` · `EXEC_DAG` · `DATA` · `RESULT` · `CANCEL` · `WINDOW_UPDATE` · `HEARTBEAT` · `RESUME` · `ERROR` · `CLOSE` |
| `6` | 1 B | `flags` | Bitmask: `E2EE (0x01)` · `ZSTD (0x02)` · `END_STREAM (0x04)` · `PRIORITY_HIGH (0x08)` · `BATCH_DAG (0x10)` |
| `7` | 1 B | `lane` | `0=Control` · `1=Interactive` · `2=ToolCall` · `3=BulkStream` |
| `8` | 4 B | `stream_id` | Multiplexed logical stream ID (`0` = connection control) |
| `12` | 4 B | `payload_len` | Payload length in bytes (hard cap 16 MiB) |
| `16` | 8 B | `seq` | Strictly monotonic sequence number (bound into AEAD nonce) |
| `24` | 4 B | `epoch` | Monotonic session/recovery epoch (bound into AEAD nonce) |
| `28` | 4 B | `header_crc32c` | Hardware-accelerated CRC32C over bytes `0..28` |

---

## Verified Performance Benchmarks

Measured live across separate Linux OS processes (`cargo run --release -p zep-bench`) against a running Rust HTTP/1.1 MCP server (`pc_mcp`, `TCP_NODELAY`, keep-alive):

### Latency, Throughput & Footprint vs. Live Rust MCP

| Workload (Cross-Process) | Rust MCP (HTTP/1.1) | ZEP SHM (Plain) | ZEP SHM (`Noise_IK` E2EE + `Ed25519`) | Speedup |
| :--- | :---: | :---: | :---: | :---: |
| **Ping-Pong Round-Trip (p50)** | 189.54 µs (`2.7k ops/s`) | **0.50 µs** (`861k ops/s`) | **7.08 µs** (`93.7k ops/s`) | **379.8x** plain / **26.8x** E2EE |
| **Real File Read (`README.md`, p50)** | 534.33 µs (`543 ops/s`) | — | **29.90 µs** (`25.7k ops/s`) | **17.9x** faster (E2EE) |
| **2.00 MiB PNG Binary Transfer** | 201.5 MiB/s (`+33.4%` bloat) | — | **215.0 MiB/s** (`+0.011%` overhead) | Zero Base64 + full E2EE |
| **3-Step Workflow (`list→grep→read`)** | 2,114.78 µs (3 RT) | — | **471.90 µs** (1 RT `EXEC_DAG`) | **4.5x** faster, 3x fewer RTs |
| **Live Process Memory (`VmRSS`)** | 38.45 MiB | **3.24 MiB** | **5.24 MiB** | **7.3x – 11.8x** leaner |

---

## Security, Resilience & Transport Proofs

Every security and resilience claim is enforced by automated cross-process black-box tests in CI (`cargo test --workspace` + `cargo run --release -p zep-bench -- --sec-only`):

### Phase 3 Black-Box Security Matrix (10/10 Live Cross-Process Checks)

| Attack Vector | Live Test Scenario | Enforced Result |
| :--- | :--- | :--- |
| **Ciphertext Tampering** | 1-bit flip in encrypted `EXEC` payload | Rejected by ChaCha20-Poly1305 → `CryptoError(14)` |
| **Header / AD Spoofing** | Altered `stream_id` or `epoch` on wire header | Rejected by 28B AEAD AD → `CryptoError(14)` |
| **Frame Replay** | Re-sending a previously accepted encrypted frame (`seq=5`) | Rejected by monotonic guard → `ReplayDetected(15)` |
| **Tool Poisoning / Rug Pull** | Modified schema digest on `EXEC` | Rejected by constant-time BLAKE3 pin → `SchemaDrift(9)` |
| **Forged Capability Token** | Mutated scope field on signed Ed25519 token | Rejected by signature check → `AuthDenied(8)` |
| **Expired Capability Token** | Token with `expires_at_unix < now` | Rejected at `AUTH` → `TokenExpired(16)` |
| **Scope & Path Escalation** | Subagent token narrowed to `pc_read` calls `pc_list` or `/etc/passwd` | Blocked by monotonic verifier → `ScopeDenied(17)` |
| **Corrupt Wire Header** | 1-bit flip in 32-byte header | Rejected by hardware CRC32C → `BadCrc(5)` |
| **Pre-Auth Execution** | `EXEC` frame sent before `HELLO` / `AUTH` | Terminated by `SessionFsm` → `InvalidState(7)` |

### Phase 4 & Phase 5 Chaos, Backpressure & Multi-Transport Proofs

| Verification Gate | Measured Result | Target |
| :--- | :--- | :---: |
| **Chaos `SIGKILL` Crash Detection** | Detected via `pidfd_open` in **0.39 – 0.82 ms**, `epoch 1→2`, exact disk WAL `RESUME` | `< 50 ms` |
| **200 MiB Backpressure Stream (`WINDOW_UPDATE`)** | **2,859 – 5,008 MiB/s** sustained cross-process with **4.80 – 4.88 MiB** peak server RSS | `< 20 MiB` RSS |
| **Priority Lane Preemption** | `CONTROL` lane immediately preempts 10,000 queued `BULK_STREAM` frames | Strict `0 > 1 > 2 > 3` |
| **Unified Multi-Transport Parity** | Identical `Noise_IK` + `Ed25519` + `EXEC_DAG` + `SchemaDrift` suite passes over `zep+shm://`, `zep+quic://`, and `zep+wss://` | 3/3 transports |

---

## Honest Comparison: MCP vs. UTCP vs. ZEP

| Dimension | MCP | UTCP | ZEP |
| :--- | :--- | :--- | :--- |
| **Wire Format** | JSON-RPC 2.0 (text) | JSON / HTTP / CLI manuals | 32-byte aligned binary + flat zero-copy payloads |
| **Local Transport** | stdio pipes / localhost HTTP | Local HTTP / CLI spawn | Sealed `memfd` SPSC ring + `eventfd` |
| **Remote Transport** | Streamable HTTP / SSE | HTTP / HTTPS / gRPC | QUIC TLS 1.3 (`quinn`) · Binary WSS TLS 1.3 |
| **Binary Payloads** | Base64 in JSON (+33% bloat) | HTTP body / multipart | Raw binary slices (+0.011% overhead) |
| **LLM Token Cost** | High (all JSON schemas) | Medium | Minimal (`CAP_INDEX` + 3-tool bridge + `EXEC_DAG`) |
| **Security Model** | External OAuth, no schema pin | Underlying API auth | `Noise_IK/XX` E2EE + `Ed25519` `zep-cap` + `BLAKE3` pin |
| **Flow Control & Recovery** | TCP-only / stateless | HTTP-only / stateless | Credit `WINDOW_UPDATE` · `pidfd_open` · WAL `RESUME` |
| **Ecosystem Adoption** | High | Growing | Immediate via `zep mcp-bridge` |

---

## Quickstart

```bash
git clone https://github.com/qira-dev/ZEP-Protocol.git
cd ZEP-Protocol

# Verify formatting, strict clippy (0 warnings), and all 25 unit/integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked

# Run the live cross-process Phase 3 Security & Phase 4 Chaos/Backpressure suite
cargo run --release --locked -p zep-bench -- --sec-only

# Build the single-binary `zep` CLI (~963 KB)
cargo build --release --locked -p zep-cli
```

---

## `zep` CLI & MCP Client Integration

### CLI Subcommands

```bash
# Inspect protocol parameters and crypto/transport stack
./target/release/zep info

# Start the lean 3-tool MCP JSON-RPC 2.0 stdio bridge
./target/release/zep mcp-bridge --root /path/to/workspace

# Mint & self-verify an Ed25519 attenuated capability token (zep-cap)
./target/release/zep mint-token --caps 1,2,3 --prefix /path/to/workspace --ttl 3600

# Import a legacy MCP tools/list or UTCP manifest into ZEP CAP_INDEX
./target/release/zep import-manifest ./tools.json
```

### Drop-In MCP Client Config (Claude Code · Cursor · Gemini CLI)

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

## Workspace Crates (8 Crates)

| Crate | Responsibility | Unsafe Policy |
| :--- | :--- | :---: |
| [`crates/zep-wire`](crates/zep-wire) | 32-byte header, 14 opcodes, hardware `CRC32C`, compact binary codecs | `#![forbid(unsafe_code)]` |
| [`crates/zep-sec`](crates/zep-sec) | `Noise_IK`/`Noise_XX` E2EE, `Ed25519` `zep-cap` tokens, `BLAKE3` pinning | `#![forbid(unsafe_code)]` |
| [`crates/zep-shm`](crates/zep-shm) | Sealed `memfd` SPSC ring, `SCM_RIGHTS`, `eventfd`, Linux `pidfd_open` | Isolated `unsafe` |
| [`crates/zep-core`](crates/zep-core) | `SessionFsm`, `FlowController`, `PriorityScheduler`, `JobWal`, `DagRunner` | `#![forbid(unsafe_code)]` |
| [`crates/zep-net`](crates/zep-net) | Unified `ZepTransport` trait (`zep+shm://`, `zep+quic://`, `zep+wss://`) | `#![forbid(unsafe_code)]` |
| [`crates/zep-bridge`](crates/zep-bridge) | Inbound 3-tool MCP bridge, outbound MCP/UTCP importers, `PcNativeWorker` | `#![forbid(unsafe_code)]` |
| [`crates/zep-cli`](crates/zep-cli) | Single-binary `zep` CLI (`info`, `mcp-bridge`, `mint-token`, `import-manifest`) | `#![forbid(unsafe_code)]` |
| [`crates/zep-bench`](crates/zep-bench) | Head-to-head MCP vs. ZEP benchmark, Phase 3 security & Phase 4 chaos suite | Harness |

---

## Documentation

- **[Architecture Blueprint](docs/BLUEPRINT.md)** — Wire framing, SHM ring layout, FSM, Noise E2EE, WAL recovery, and flow control.
- **[Engineering Roadmap](docs/ROADMAP.md)** — 6-phase delivery plan and quantitative exit criteria.
- **[Threat Model](docs/THREAT_MODEL.md)** — Threat matrix (T1–T7) and honest engineering tradeoffs.
- **[Security Policy](SECURITY.md)** — Security boundaries and responsible disclosure.
- **[Contributing](CONTRIBUTING.md)** — Code quality gates and development workflow.
- **[Changelog](CHANGELOG.md)** — Release notes (`v0.1.0`).
- **[License](LICENSE)** — MIT License (`qira-dev`).
