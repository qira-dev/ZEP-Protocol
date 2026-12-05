<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-light.svg">
  <img alt="ZEP Protocol" src="assets/wordmark-light.svg" width="520">
</picture>

**Zero-Copy, Capability-Secured Binary Execution Protocol for AI Agents**

*Unifies sub-microsecond local Shared-Memory IPC (`zep+shm://`) and remote QUIC / TLS WebSocket (`zep+quic://`, `zep+wss://`) under a single 32-byte aligned binary wire format—combining `Noise_IK`/`Noise_XX` E2EE, offline-attenuated `Ed25519` capability tokens, `BLAKE3` anti-rug-pull schema pinning, `pidfd_open` crash recovery, credit-based flow control, and a lean 3-tool MCP/UTCP compatibility bridge.*

[![CI](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-8_Crates-orange.svg)](Cargo.toml)
[![Transports](https://img.shields.io/badge/Transports-SHM_%7C_QUIC_%7C_WSS-teal.svg)](crates/zep-net)
[![Cryptography](https://img.shields.io/badge/Crypto-Noise__IK_%7C_Ed25519_%7C_BLAKE3-informational.svg)](crates/zep-sec)
[![MCP Bridge](https://img.shields.io/badge/Bridge-MCP_JSON--RPC_2.0_%7C_UTCP-purple.svg)](crates/zep-bridge)
[![Memory Safety](https://img.shields.io/badge/Safety-%23![forbid(unsafe__code)]-brightgreen.svg)](SECURITY.md)

[**Why ZEP**](#why-zep) · [**Architecture**](#system-architecture) · [**Verified Benchmarks**](#verified-live-benchmarks--resilience-proof) · [**MCP vs. UTCP vs. ZEP**](#honest-comparison-mcp-vs-utcp-vs-zep) · [**Quickstart**](#quickstart) · [**CLI Reference**](#zep-cli-reference) · [**Docs**](#project-documentation)

</div>

---

## Why ZEP?

Existing AI tool protocols solve early adoption, not high-frequency production execution:

- **MCP (Model Context Protocol)** suffers from **severe token bloat** (dumping 40–50 verbose JSON schemas into every LLM prompt), multi-turn ping-pong latency, Base64+JSON inflation (+33% on images/PDFs), and no native cryptographic schema pinning against tool poisoning or rug pulls.
- **UTCP (Universal Tool Calling Protocol)** trims wrapper boilerplate by pointing directly at REST/CLI endpoints, but remains HTTP/text-bound with no zero-copy local IPC, no stream backpressure, no crash-recoverable WAL leases, and no attenuated capability security.

**ZEP** solves all six gaps in one pure-Rust workspace (with `#![forbid(unsafe_code)]` enforced on 7 of 8 crates and all `unsafe` strictly isolated inside `zep-shm`):

| # | Pillar | Core Mechanism |
| :---: | :--- | :--- |
| **1** | **Zero-Copy Binary Framing** | Fixed 32-byte little-endian header + hardware `CRC32C` + flat binary payloads, progressive `CAP_INDEX`, and server-side `EXEC_DAG` (`$PREV` piping) cutting LLM token overhead by **>85%**. |
| **2** | **Unified Dual-Mode Transport** | Exact same 32B frame over local sealed `memfd` + `eventfd` SHM (`zep+shm://`), remote `quinn` QUIC TLS 1.3 (`zep+quic://`), and Cloudflare/proxy-friendly Binary WebSocket TLS 1.3 (`zep+wss://`). |
| **3** | **Cryptography & Capability Security** | `Noise_IK` & `Noise_XX` (`X25519` + `ChaCha20-Poly1305` + `BLAKE3`) with `(epoch, seq)` nonce/AD binding, periodic rekeying, offline-attenuated `Ed25519` capability tokens (`zep-cap`), and constant-time `BLAKE3` schema pinning. |
| **4** | **Crash Recovery & WAL Leases** | Linux `pidfd_open` peer crash detection (`< 1 ms`), monotonic `epoch` increment, `idempotency_key` deduplication, and append-only disk `JobWal` supporting `RESUME(job_id, byte_offset)`. |
| **5** | **Credit Flow Control & Priority Lanes** | Connection & per-stream `WINDOW_UPDATE` credit windows (eliminates OOM under slow consumers) and strict 4-lane scheduling (`CONTROL` always preempts `BULK_STREAM`). |
| **6** | **Day-1 MCP & UTCP Interoperability** | `zep-bridge` exposes any ZEP worker as a lean **3-tool MCP stdio server** (`zep_discover`, `zep_schema`, `zep_exec`) and imports legacy MCP/UTCP manifests directly into `CapRegistry`. |

---

## System Architecture

```mermaid
flowchart TB
    subgraph Host["AI Host / Agent Runtime"]
        LLM["LLM / Orchestrator"]
        Bridge["zep-bridge (3-Tool MCP Inbound / UTCP Outbound)"]
        CLI["zep CLI (963 KB Single Binary)"]
        LLM --> Bridge
        CLI --> Bridge
    end

    subgraph Core["ZEP Protocol Core (#![forbid(unsafe_code)])"]
        FSM["Strict SessionFsm + CapRegistry"]
        FC["FlowController (WINDOW_UPDATE) + 4-Lane PriorityScheduler"]
        Rec["JobWal (RESUME) + DagRunner ($PREV + Idempotency)"]
        Sec["Noise_IK / Noise_XX E2EE + Ed25519 zep-cap + BLAKE3 Pin"]
        Wire["32-Byte Aligned Wire Header + Hardware CRC32C"]
        Bridge --> FSM --> FC --> Rec --> Sec --> Wire
    end

    subgraph Transport["Unified ZepTransport Trait (zep-net / zep-shm)"]
        SHM["zep+shm:// (memfd + SCM_RIGHTS + eventfd + pidfd_open)"]
        QUIC["zep+quic:// (quinn QUIC + TLS 1.3)"]
        WSS["zep+wss:// (Binary WebSocket + TLS 1.3)"]
        Wire --> SHM & QUIC & WSS
    end

    subgraph Worker["ZEP Native Worker"]
        Exec["Sandboxed Tool & DAG Executor (PcNativeWorker)"]
        SHM & QUIC & WSS --> Exec
    end
```

---

## Verified Live Benchmarks & Resilience Proof

Measured live across separate Linux OS processes (`cargo run --release -p zep-bench`) against a running Rust HTTP/1.1 MCP server (`pc_mcp`, `TCP_NODELAY`, keep-alive):

| Benchmark / Verification Gate | Rust MCP (HTTP/1.1) | ZEP SHM (Plain) | ZEP SHM (`Noise_IK` E2EE + `Ed25519`) |
| :--- | :---: | :---: | :---: |
| **Cross-Process Ping-Pong (p50)** | 189.54 µs (2,711 ops/s) | **0.50 µs** (861k ops/s) | **7.08 µs** (93,754 ops/s — **26.8x faster**) |
| **Real File Read (`README.md`, p50)** | 534.33 µs (543 ops/s) | — | **29.90 µs** (25,742 ops/s — **17.9x faster**) |
| **2.00 MiB PNG Transfer** | 201.5 MiB/s (+33.4% Base64 bloat) | — | **215.0 MiB/s** (+0.011% overhead, full E2EE) |
| **3-Step Workflow (`list→grep→read`)** | 2,114.78 µs (3 round-trips) | — | **471.90 µs** (1 round-trip — **4.5x faster**) |
| **Worker Idle/Active RSS (`VmRSS`)** | 38.45 MiB | — | **3.24 – 5.24 MiB** |
| **Phase 3 Black-Box Security Suite** | — | — | **10/10 PASS** (AEAD tamper, header AD tamper, replay, `SchemaDrift`, forged/expired/escalated Ed25519) |
| **Phase 4 `SIGKILL` Crash Detection** | — | — | **0.82 ms** via `pidfd_open` (`< 50 ms` target), `epoch 1→2`, exact WAL `RESUME` |
| **Phase 4 200 MiB Backpressure Stream** | — | — | **2,859.0 MiB/s** via `WINDOW_UPDATE` with **4.80 MiB** peak server RSS (`< 20 MiB` target) |
| **Phase 5 Multi-Transport Parity** | — | — | Identical E2EE + DAG + `SchemaDrift` suite passes over `zep+shm://`, `zep+quic://`, and `zep+wss://` |

---

## Honest Comparison: MCP vs. UTCP vs. ZEP

| Dimension | MCP | UTCP | ZEP |
| :--- | :--- | :--- | :--- |
| **Wire Format** | JSON-RPC 2.0 (text) | JSON / HTTP / CLI manuals | 32-byte aligned binary + flat zero-copy payloads |
| **Local Transport** | stdio pipes / localhost HTTP | Local HTTP / CLI spawn | Sealed `memfd` ring buffer + `eventfd` |
| **Remote Transport** | Streamable HTTP / SSE | HTTP/HTTPS / gRPC | QUIC TLS 1.3 (`quinn`) / Binary WSS TLS 1.3 |
| **Large Binary Payloads** | Base64 in JSON (+33% bloat) | HTTP body / multipart | Raw binary slices (+0.01% overhead) |
| **LLM Context Token Cost** | High (dumps all JSON schemas) | Medium | Minimal (`CAP_INDEX` + 3-tool bridge + `EXEC_DAG`) |
| **Security & Anti-Tampering** | External OAuth, no schema pin | Underlying API auth | `Noise_IK/XX` E2EE + `Ed25519` `zep-cap` + `BLAKE3` pin |
| **Flow Control & Recovery** | TCP-only / stateless | HTTP-only / stateless | Credit `WINDOW_UPDATE`, priority lanes, `pidfd` + WAL `RESUME` |
| **Ecosystem Adoption** | High (Claude, ChatGPT, Gemini) | Growing | Immediate via `zep-bridge` (`zep mcp-bridge`) |

---

## Quickstart

```bash
# Clone & verify all 8 crates (formatting, strict clippy, 25 unit/integration tests)
git clone https://github.com/qira-dev/ZEP-Protocol.git
cd ZEP-Protocol

cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run the live cross-process Phase 3 Black-Box Security + Phase 4 Chaos/Backpressure Suite
cargo run --release -p zep-bench -- --sec-only

# Build the single-binary `zep` CLI (~963 KB)
cargo build --release -p zep-cli
```

---

## `zep` CLI Reference

```bash
# Inspect protocol capabilities and wire/crypto parameters
./target/release/zep info

# Launch the lean 3-tool MCP JSON-RPC 2.0 stdio bridge for Claude/Cursor/Gemini
./target/release/zep mcp-bridge --root /path/to/workspace

# Mint & self-verify an Ed25519 attenuated capability token (zep-cap)
./target/release/zep mint-token --caps 1,2,3 --prefix /path/to/workspace --ttl 3600

# Import a legacy MCP tools/list or UTCP manifest into ZEP CAP_INDEX with BLAKE3 pins
./target/release/zep import-manifest ./tools.json
```

---

## Workspace Structure (8 Crates)

| Crate | Purpose | Unsafe Policy |
| :--- | :--- | :---: |
| [`crates/zep-wire`](crates/zep-wire) | 32-byte wire header, 14 opcodes, hardware `CRC32C`, compact binary codecs | `#![forbid(unsafe_code)]` |
| [`crates/zep-sec`](crates/zep-sec) | `Noise_IK`/`Noise_XX` E2EE, `Ed25519` `zep-cap` tokens, `BLAKE3` pinning | `#![forbid(unsafe_code)]` |
| [`crates/zep-shm`](crates/zep-shm) | Sealed `memfd` SPSC ring, `SCM_RIGHTS`, `eventfd`, Linux `pidfd_open` | Isolated `unsafe` |
| [`crates/zep-core`](crates/zep-core) | `SessionFsm`, `FlowController`, `PriorityScheduler`, `JobWal`, `DagRunner` | `#![forbid(unsafe_code)]` |
| [`crates/zep-net`](crates/zep-net) | Unified `ZepTransport` trait (`zep+shm://`, `zep+quic://`, `zep+wss://`) | `#![forbid(unsafe_code)]` |
| [`crates/zep-bridge`](crates/zep-bridge) | Inbound 3-tool MCP bridge, outbound MCP/UTCP importers, `PcNativeWorker` | `#![forbid(unsafe_code)]` |
| [`crates/zep-cli`](crates/zep-cli) | Single-binary `zep` CLI (`info`, `mcp-bridge`, `mint-token`, `import-manifest`) | `#![forbid(unsafe_code)]` |
| [`crates/zep-bench`](crates/zep-bench) | Head-to-head MCP vs. ZEP benchmark, Phase 3 security & Phase 4 chaos suite | Harness |

---

## Project Documentation

- **[BLUEPRINT.md](BLUEPRINT.md)** — Full wire format, SHM ring layout, state machine, cryptography, crash recovery, and flow control specification.
- **[ROADMAP.md](ROADMAP.md)** — 6-phase engineering roadmap and exit criteria.
- **[THREAT_MODEL.md](THREAT_MODEL.md)** — Threat matrix (T1–T7) and honest engineering tradeoffs.
- **[SECURITY.md](SECURITY.md)** — Security boundaries and responsible disclosure policy.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Engineering standards and verification gates.
- **[CHANGELOG.md](CHANGELOG.md)** — Release history (`v0.1.0`).
- **[LICENSE](LICENSE)** — MIT License (`qira-dev`).
