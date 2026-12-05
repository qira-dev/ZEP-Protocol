<div align="center">

<img alt="ZEP Protocol" src="assets/logo.png" width="124">

<h1>ZEP Protocol</h1>

**Zero-Copy Execution Protocol (`v2.1.0`) — Open Binary Protocol Standard & Reference Implementation for AI Agents**

*An open, transport-agnostic, language-agnostic binary execution protocol designed to supersede text-bound JSON-RPC tool protocols—combining a fixed 32-byte wire frame, progressive capability discovery, server-side `EXEC_DAG` pipelines, `Noise_IK`/`Noise_XX` E2EE, offline-attenuated `Ed25519` capability tokens, `BLAKE3` schema pinning, and Day-1 MCP/UTCP interoperability.*

[![Spec](https://img.shields.io/badge/Spec-ZEP_v2.1.0-0EA5E9.svg)](spec/SPEC.md)
[![CI](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Transports](https://img.shields.io/badge/Bindings-QUIC_%7C_WSS_%7C_SHM-6366F1.svg)](#transport-bindings)
[![Crypto](https://img.shields.io/badge/Security-Noise__IK_%7C_Ed25519_%7C_BLAKE3-10B981.svg)](spec/SPEC.md#4-cryptography--capability-security)
[![Bridge](https://img.shields.io/badge/Interoperability-MCP_%7C_UTCP-8B5CF6.svg)](crates/zep-bridge)

[**Specification (v2.1.0)**](spec/SPEC.md) · [**Conformance**](spec/CONFORMANCE.md) · [**Wire Format**](#wire-format-32-byte-header) · [**Transport Bindings**](#transport-bindings) · [**MCP vs. UTCP vs. ZEP**](#protocol-comparison-mcp-vs-utcp-vs-zep) · [**Benchmarks**](#reference-implementation-benchmarks) · [**Quickstart**](#reference-implementation-quickstart)

</div>

---

## What Is ZEP?

**ZEP (Zero-copy Execution Protocol)** is an open binary protocol standard for communication between AI hosts/agents and tool providers—just as **MCP** and **UTCP** define open tool-calling protocols, ZEP defines a next-generation binary contract engineered for high-frequency agent loops, large binary payloads, and strict cryptographic trust boundaries.

ZEP is **completely OS-independent and language-independent**. Any client or server implementing [`spec/SPEC.md`](spec/SPEC.md) and passing [`spec/CONFORMANCE.md`](spec/CONFORMANCE.md) (in Rust, Go, TypeScript, Python, C, or C++) interoperates seamlessly over any supported transport binding.

This repository contains both:
1. **The Formal Protocol Specification (`v2.1.0`)** — [`spec/SPEC.md`](spec/SPEC.md) & [`spec/CONFORMANCE.md`](spec/CONFORMANCE.md).
2. **The Official Pure-Rust Reference Implementation** — 8 modular crates (`#![forbid(unsafe_code)]` across the entire protocol core) including an inbound/outbound **MCP & UTCP Compatibility Bridge**.

---

## Protocol Architecture

```mermaid
flowchart TB
    subgraph Layer4["Application & Interoperability Layer"]
        A1["AI Host / Agent Orchestrator"]
        A2["MCP & UTCP Compatibility Bridge (zep-bridge)"]
    end

    subgraph Layer3["ZEP Protocol Layer (OS- & Transport-Agnostic)"]
        P1["Progressive Discovery & Batching\nCAP_INDEX · CAP_SCHEMA · EXEC · EXEC_DAG ($PREV)"]
        P2["Cryptographic Trust Boundary\nNoise_IK / Noise_XX · Ed25519 zep-cap · BLAKE3 Pin"]
        P3["Session State & Flow Control\nStrict FSM · Credit WINDOW_UPDATE · 4-Lane Priority · WAL RESUME"]
        P4["32-Byte Aligned Binary Wire Frame\nMagic · Opcode · Flags · Lane · Seq · Epoch · CRC32C"]
    end

    subgraph Layer2["Transport Bindings (Pluggable)"]
        T1["zep+quic://\nQUIC + TLS 1.3 (WAN / LAN / Cloud)"]
        T2["zep+wss://\nBinary WebSocket + TLS 1.3 (Proxies / Tunnels)"]
        T3["zep+shm://\nOptional Local Zero-Copy Accelerator"]
    end

    A1 & A2 --> P1 --> P2 --> P3 --> P4
    P4 --> T1 & T2 & T3
```

---

## Wire Format (32-Byte Header)

Every ZEP message—across every transport binding—uses one fixed **32-byte little-endian header** immediately followed by raw binary payload bytes (zero JSON-RPC envelope, zero Base64 encoding):

| Offset | Size | Field | Description |
| :---: | :---: | :--- | :--- |
| `0` | 4 B | `magic` | ASCII `ZEP\0` (`0x5A 0x45 0x50 0x00`) |
| `4` | 1 B | `version` | Wire version (`0x01`) |
| `5` | 1 B | `opcode` | 14 opcodes: `HELLO` (`0x01`) through `CLOSE` (`0x0E`) |
| `6` | 1 B | `flags` | `E2EE (0x01)` · `ZSTD (0x02)` · `END_STREAM (0x04)` · `PRIORITY_HIGH (0x08)` · `BATCH_DAG (0x10)` |
| `7` | 1 B | `lane` | Strict priority lane: `0=Control` > `1=Interactive` > `2=ToolCall` > `3=BulkStream` |
| `8` | 4 B | `stream_id` | Multiplexed logical stream ID (`0` = connection control) |
| `12` | 4 B | `payload_len` | Payload length in bytes (hard cap 16 MiB) |
| `16` | 8 B | `seq` | Strictly monotonic sequence number (bound into AEAD nonce) |
| `24` | 4 B | `epoch` | Monotonic session/recovery epoch (bound into AEAD nonce) |
| `28` | 4 B | `header_crc32c` | Hardware-accelerated CRC32C over bytes `0..28` |

See [`spec/SPEC.md`](spec/SPEC.md) for the complete binary payload grammars, 19 deterministic error codes, Noise AEAD nonce/AD binding, and `zep-cap` Ed25519 attenuation rules.

---

## Transport Bindings

Because ZEP separates the protocol contract from the transport layer (`ZepTransport`), the exact same wire frames and security guarantees operate identically over any ordered transport:

| URI Scheme | Transport Binding | Best For |
| :--- | :--- | :--- |
| **`zep+quic://`** | QUIC + TLS 1.3 (ALPN `zep/1`, 1:1 bi-stream mapping) | Remote servers, LAN/WAN, cloud agents, zero head-of-line blocking |
| **`zep+wss://`** | Binary WebSocket over TLS 1.3 | HTTP-only reverse proxies, corporate firewalls, Cloudflare Tunnels |
| **`zep+shm://`** | Optional local IPC accelerator (`memfd` ring where available, loopback socket fallback elsewhere) | Sub-microsecond same-host agent swarms and multi-MiB local binary transfers |

---

## Protocol Comparison: MCP vs. UTCP vs. ZEP

| Dimension | MCP | UTCP | ZEP (`v2.1.0`) |
| :--- | :--- | :--- | :--- |
| **Wire Format** | JSON-RPC 2.0 (text) | JSON / HTTP / CLI manuals | 32-byte aligned binary + raw zero-copy payloads |
| **Transport Model** | stdio / Streamable HTTP | HTTP / HTTPS / CLI | Transport-agnostic (`zep+quic://`, `zep+wss://`, `zep+shm://`) |
| **Binary Payloads (Images/PDFs)** | Base64 inside JSON (+33% bloat) | HTTP body / multipart | Raw binary slices (+0.011% framing overhead) |
| **LLM Context Token Cost** | High (dumps full JSON catalog) | Medium (manual lookup) | Minimal (`CAP_INDEX` + on-demand `CAP_SCHEMA` + `EXEC_DAG`) |
| **End-to-End Security** | External OAuth; no schema pin | Underlying API auth | Built-in `Noise_IK`/`Noise_XX` + `Ed25519` `zep-cap` + `BLAKE3` pin |
| **Flow Control & Recovery** | TCP-only / stateless | HTTP-only / stateless | Credit `WINDOW_UPDATE` · 4-lane priority · WAL `RESUME` |
| **Migration Path** | Native ecosystem | Native REST/CLI | Immediate via `zep-bridge` (3-tool MCP inbound + MCP/UTCP outbound) |

---

## Reference Implementation Benchmarks

Measured on the Rust reference implementation (`cargo run --release -p zep-bench`) against a live Rust HTTP/1.1 keep-alive MCP server (`pc_mcp`):

| Benchmark | Rust MCP (HTTP/1.1) | ZEP (`zep+shm://` Plain) | ZEP (`zep+shm://` `Noise_IK` + `Ed25519`) |
| :--- | :---: | :---: | :---: |
| **Ping-Pong Round-Trip (p50)** | 189.54 µs (`2.7k ops/s`) | **0.50 µs** (`861k ops/s`) | **7.08 µs** (`93.7k ops/s` — **26.8x faster**) |
| **File Read Tool Call (p50)** | 534.33 µs (`543 ops/s`) | — | **29.90 µs** (`25.7k ops/s` — **17.9x faster**) |
| **2.00 MiB PNG Transfer** | 201.5 MiB/s (`+33.4%` Base64) | — | **215.0 MiB/s** (`+0.011%` overhead, full E2EE) |
| **3-Step Workflow (`list→grep→read`)** | 2,114.78 µs (3 RT) | — | **471.90 µs** (1 RT `EXEC_DAG` — **4.5x faster**) |
| **Worker Memory (`VmRSS`)** | 38.45 MiB | **3.24 MiB** | **5.24 MiB** |

### Automated Conformance & Resilience Verification

- **Security Suite (10/10 PASS):** Ciphertext bit-flip (`CryptoError`), header AD tamper (`CryptoError`), frame replay (`ReplayDetected`), schema rug-pull (`SchemaDrift`), forged/expired/escalated Ed25519 `zep-cap` (`AuthDenied` / `TokenExpired` / `ScopeDenied`), CRC32C bit-flip (`BadCrc`), pre-auth `EXEC` (`InvalidState`).
- **Crash Recovery & Backpressure:** Mid-transfer `SIGKILL` detected in **0.39–0.82 ms** with monotonic `epoch` increment and exact disk WAL `RESUME`; **200 MiB** credit-controlled `WINDOW_UPDATE` stream sustained at **2,859–5,008 MiB/s** under **4.88 MiB** peak RSS.
- **Transport Parity:** Identical E2EE + `EXEC_DAG` + `SchemaDrift` integration suite verified across `zep+quic://`, `zep+wss://`, and `zep+shm://` in CI.

---

## Reference Implementation Quickstart

```bash
git clone https://github.com/qira-dev/ZEP-Protocol.git
cd ZEP-Protocol

# Verify formatting, strict clippy (0 warnings), and all 25 conformance tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked

# Build the reference `zep` CLI & MCP/UTCP bridge
cargo build --release --locked -p zep-cli
./target/release/zep info
```

### Using ZEP Today with MCP Clients (Claude Code · Cursor · Gemini CLI)

Expose any ZEP capability worker as a lean **3-tool progressive MCP bridge** (`zep_discover`, `zep_schema`, `zep_exec` — cutting 50-tool prompt overhead by **>85%**):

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

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`spec/SPEC.md`](spec/SPEC.md) | Formal ZEP v2.1.0 normative protocol specification |
| [`spec/CONFORMANCE.md`](spec/CONFORMANCE.md) | 12-point ZEP v2.1.0 conformance checklist |
| [`crates/zep-wire`](crates/zep-wire) | 32-byte wire header, opcodes, hardware `CRC32C`, binary codecs (`#![forbid(unsafe_code)]`) |
| [`crates/zep-sec`](crates/zep-sec) | `Noise_IK`/`Noise_XX` E2EE, `Ed25519` `zep-cap`, `BLAKE3` pinning (`#![forbid(unsafe_code)]`) |
| [`crates/zep-core`](crates/zep-core) | `SessionFsm`, `FlowController`, `PriorityScheduler`, `JobWal`, `DagRunner` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-net`](crates/zep-net) | Unified `ZepTransport` trait + `zep+quic://` + `zep+wss://` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-shm`](crates/zep-shm) | Optional local zero-copy `zep+shm://` accelerator (isolated `unsafe` on Linux, portable fallback elsewhere) |
| [`crates/zep-bridge`](crates/zep-bridge) | Inbound 3-tool MCP bridge, outbound MCP/UTCP importers, reference worker (`#![forbid(unsafe_code)]`) |
| [`crates/zep-cli`](crates/zep-cli) | Reference `zep` CLI (`info`, `mcp-bridge`, `mint-token`, `import-manifest`) |
| [`crates/zep-bench`](crates/zep-bench) | Head-to-head MCP vs. ZEP benchmark, security & chaos suite |
| [`docs/`](docs/) | [`BLUEPRINT.md`](docs/BLUEPRINT.md) · [`ROADMAP.md`](docs/ROADMAP.md) · [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) |

---

## License

Licensed under the [MIT License](LICENSE) (`qira-dev`).
