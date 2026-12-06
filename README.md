<div align="center">

<img alt="ZEP Protocol" src="assets/logo.png" width="124">

<h1>ZEP Protocol</h1>

**Zero-Copy Execution Protocol (`v4.0.0`) — Standalone Binary Execution Protocol Standard, Zero-MCP LLM Runtime & Polyglot SDKs for AI Agents**

*An open, transport-agnostic, language-agnostic, LLM-provider-agnostic binary execution protocol engineered as a complete standalone replacement for MCP and UTCP—combining a 32-byte wire frame, cross-language `ZEP-Canon` + `rkyv` zero-copy codecs, typed multimodal parts, `F_SEAL_WRITE` immutable slabs, `Noise_IK`/`Noise_XX` E2EE, offline-attenuated `Ed25519` tokens, cryptographic Human-in-the-Loop approval, live Pub/Sub, `/.well-known/zep.json` discovery, direct zero-MCP LLM drivers (Gemini, Anthropic, OpenAI, Ollama), and official Rust, Python, TypeScript, and C11 SDKs.*

[![Spec](https://img.shields.io/badge/Spec-ZEP_v4.0.0-0EA5E9.svg)](spec/SPEC.md)
[![CI](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Transports](https://img.shields.io/badge/Bindings-QUIC_0--RTT_%7C_WSS_%7C_SHM-6366F1.svg)](#transport-bindings)
[![Crypto](https://img.shields.io/badge/Security-Noise__IK_%7C_Ed25519_%7C_BLAKE3-10B981.svg)](spec/SPEC.md#4-cryptography-capability-tokens--human-in-the-loop-approval)
[![Polyglot](https://img.shields.io/badge/SDKs-Rust_%7C_Python_%7C_TypeScript_%7C_C11-8B5CF6.svg)](#polyglot-sdks--c-abi-libzep)

[**Specification (v4.0.0)**](spec/SPEC.md) · [**16-Point Conformance**](spec/CONFORMANCE.md) · [**Zero-MCP LLM Runtime**](#zero-mcp-direct-llm-runtime-zep-llm) · [**Polyglot SDKs**](#polyglot-sdks--c-abi-libzep) · [**MCP vs. UTCP vs. ZEP**](#protocol-comparison-mcp-vs-utcp-vs-zep) · [**Benchmarks**](#reference-implementation-benchmarks) · [**Quickstart**](#quickstart)

</div>

---

## What Is ZEP v4.0?

**ZEP (Zero-copy Execution Protocol)** is an open binary protocol standard for communication between AI hosts/agents and tool providers—designed from the ground up to replace text-bound JSON-RPC protocols (**MCP**) and stateless HTTP/CLI manifests (**UTCP**) across every LLM provider, every programming language, and every operating system.

This repository delivers the complete **`v4.0.0`** stack:
1. **Formal Protocol Standard & Golden Test Vectors (`v4.0.0`)** — [`spec/SPEC.md`](spec/SPEC.md), [`spec/CONFORMANCE.md`](spec/CONFORMANCE.md), and 13 normative binary fixtures in [`spec/vectors/`](spec/vectors/) verified byte-for-byte across Rust, Python, TypeScript/Node.js, and C11.
2. **Standalone Multi-Transport Daemon (`zepd`) & Discovery** — Serves `GET /.well-known/zep.json`, `POST /zep/token`, `$XDG_RUNTIME_DIR/zep/services.d`, `zep+quic://` (TLS 1.3 + 0-RTT), and `zep+wss://` concurrently with `Noise_IK` E2EE, `Ed25519` `zep-cap` tokens, `BLAKE3` pinning, `SUBSCRIBE`/`EVENT` Pub/Sub, and cryptographic `APPROVAL_REQ`/`APPROVAL_RESP`.
3. **Zero-MCP Direct LLM Drivers (`zep-llm`)** — Connects **Gemini**, **Anthropic Claude**, **OpenAI**, and **Ollama/vLLM** directly to ZEP capabilities with automatic Direct-vs-Progressive mode (`>85%` token savings on 50+ tools) and native multimodal binary pass-through (PNG/JPEG/WEBP/PDF/WAV).
4. **Polyglot SDKs & Native C-ABI (`libzep`)** — Official zero-dependency **Python** (`sdks/python/`, pure `ZEP-Canon` + `ctypes` `libzep`), **TypeScript/Node.js** (`sdks/typescript/`), and **C/C++** (`crates/zep-ffi/include/zep.h`).
5. **Optional Day-1 Compatibility Bridge (`zep-bridge`)** — 3-tool MCP inbound adapter for legacy MCP hosts + MCP/UTCP outbound importers + 13 native sandboxed `PC Control` tools.

---

## Protocol Architecture

```mermaid
flowchart TB
    subgraph Layer4["LLM Providers & Polyglot Clients (Zero MCP Required)"]
        L1["Direct LLM Runtime (zep-llm)\nGemini · Anthropic Claude · OpenAI · Ollama"]
        L2["Polyglot SDKs\nRust · Python (libzep) · TypeScript/Node · C/C++"]
        L3["Optional Legacy Bridge (zep-bridge)\n3-Tool MCP Adapter · MCP/UTCP Importers"]
    end

    subgraph Layer3["ZEP v4.0 Protocol Core (OS- & Language-Agnostic)"]
        P1["Discovery & Capabilities\n/.well-known/zep.json · CAP_INDEX · CAP_SCHEMA · EXEC_DAG ($PREV)"]
        P2["Typed Multimodal & Live Events\nMediaType (PNG/PDF/WAV/Arrow) · PROGRESS · SUBSCRIBE · EVENT"]
        P3["Cryptographic Trust Boundary\nNoise_IK/XX · Ed25519 zep-cap · BLAKE3 Pin · Ed25519 APPROVAL"]
        P4["32-Byte Wire Frame & ZEP-Canon\nMagic · 19 Opcodes · Flags (CODEC_CANON/SLAB) · Castagnoli CRC32C"]
    end

    subgraph Layer2["Transport Bindings (Standalone zepd)"]
        T1["zep+quic://\nQUIC + TLS 1.3 (0-RTT Reconnect)"]
        T2["zep+wss://\nBinary WebSocket + TLS 1.3 (Tunnels / Proxies)"]
        T3["zep+shm://\nLinux memfd + F_SEAL_WRITE Slabs / Unix POSIX shm_open"]
    end

    L1 & L2 & L3 --> P1 --> P2 --> P3 --> P4
    P4 --> T1 & T2 & T3
```

---

## Wire Format (32-Byte Header & `ZEP-Canon`)

Every ZEP message—across every language and transport—uses one fixed **32-byte little-endian header** immediately followed by raw binary payload bytes (zero JSON-RPC envelope, zero Base64 encoding):

| Offset | Size | Field | Description |
| :---: | :---: | :--- | :--- |
| `0` | 4 B | `magic` | ASCII `ZEP\0` (`0x5A 0x45 0x50 0x00`) |
| `4` | 1 B | `version` | Wire version (`0x01`) |
| `5` | 1 B | `opcode` | **19 opcodes:** `HELLO` (`0x01`)..`CLOSE` (`0x0E`) + `PROGRESS` (`0x0F`), `SUBSCRIBE` (`0x10`), `EVENT` (`0x11`), `APPROVAL_REQ` (`0x12`), `APPROVAL_RESP` (`0x13`) |
| `6` | 1 B | `flags` | `E2EE (0x01)` · `ZSTD (0x02)` · `END_STREAM (0x04)` · `PRIORITY_HIGH (0x08)` · `BATCH_DAG (0x10)` · `SLAB (0x20)` · `CODEC_CANON (0x40)` |
| `7` | 1 B | `lane` | Strict priority lane: `0=Control` > `1=Interactive` > `2=ToolCall` > `3=BulkStream` |
| `8` | 4 B | `stream_id` | Multiplexed logical stream ID (`0` = connection control) |
| `12` | 4 B | `payload_len` | Payload length in bytes (hard cap 16 MiB) |
| `16` | 8 B | `seq` | Strictly monotonic sequence number (bound into AEAD nonce) |
| `24` | 4 B | `epoch` | Monotonic session/recovery epoch (bound into AEAD nonce) |
| `28` | 4 B | `header_crc32c` | Hardware-accelerated Castagnoli CRC32C (`0x82F63B78`) over bytes `0..28` |

See [`spec/SPEC.md`](spec/SPEC.md) for the exact `ZEP-Canon` binary byte layouts, 21 deterministic error codes, `MediaType` registry, `Noise_IK`/`Noise_XX` AEAD binding, and Ed25519 `zep-cap` & `APPROVAL` transcripts.

---

## Transport Bindings

| URI Scheme | Transport Binding | OS Coverage | Best For |
| :--- | :--- | :--- | :--- |
| **`zep+quic://`** | QUIC + TLS 1.3 (ALPN `zep/1`, 0-RTT reconnect) | Linux · macOS · Windows · BSD | Remote servers, LAN/WAN, cloud agents, zero HOL blocking |
| **`zep+wss://`** | Binary WebSocket over TLS 1.3 | Linux · macOS · Windows · BSD | HTTP-only reverse proxies, corporate firewalls, Cloudflare Tunnels |
| **`zep+shm://`** | Linux `memfd` ring + `F_SEAL_WRITE` immutable slabs; macOS/BSD POSIX `shm_open` + `mmap`; Windows loopback fallback | All OSes | Sub-microsecond same-host agent swarms & multi-MiB binary transfers |

---

## Zero-MCP Direct LLM Runtime (`zep-llm`)

LLMs only speak native function calling—they do **not** speak MCP or UTCP. `zep-llm` projects ZEP capabilities directly into **Gemini**, **Anthropic Claude**, **OpenAI**, and **Ollama/vLLM** APIs with zero MCP server or JSON-RPC overhead:

```bash
# Direct native Gemini / Anthropic / OpenAI / Ollama chat over ZEP (zero MCP)
GEMINI_API_KEY=... ./target/release/zep chat \
  --provider gemini --model gemini-2.5-flash \
  --prompt "Inspect this workspace and summarize Cargo.toml"

# Local Ollama (zero API key required)
./target/release/zep chat \
  --provider ollama --model qwen2.5-coder:7b \
  --prompt "List files in the current workspace"
```

- **Auto Direct-vs-Progressive Mode:** `<= 8` capabilities project directly; `> 8` capabilities automatically switch to 3 ultra-lean progressive tools (`zep_search`, `zep_inspect`, `zep_run_dag`), saving **>85–90% prompt tokens** on 50+ tools.
- **Native Multimodal Pass-Through:** Binary PNG/JPEG/WEBP/PDF/WAV outputs map cleanly to Gemini `inlineData`, Anthropic `image`/`document`, and OpenAI `image_url`.
- **Cryptographic Approval Gate:** Sensitive operations (`pc_write`, `pc_edit`, `pc_shell`, `pc_job_start`, `pc_job_kill`) require a valid Ed25519 owner-signed `APPROVAL_RESP` bound to `BLAKE3(args)`.

---

## Polyglot SDKs & C-ABI (`libzep`)

All 4 languages share and verify the exact same 13 binary test vectors in [`spec/vectors/`](spec/vectors/):

- **Rust:** Workspace crates (`zep-wire`, `zep-sec`, `zep-core`, `zep-shm`, `zep-net`, `zep-bridge`, `zep-llm`, `zep-daemon`, `zep-ffi`, `zep-cli`, `zep-bench`).
- **Python (`sdks/python/`):** Zero-dependency `zep_protocol` package (pure-Python `ZEP-Canon` + Castagnoli CRC32C + `ctypes` bindings for native `libzep`).
- **TypeScript / Node.js (`sdks/typescript/`):** Zero-dependency `@qira-dev/zep-protocol` ES module + `.d.ts` declarations (`ZEP-Canon`, CRC32C, `discoverWellKnown`, `exchangeToken`).
- **C / C++ (`crates/zep-ffi/include/zep.h`):** C11 header + `libzep.{so,dylib}` / `zep.dll` exposing `zep_abi_version`, `zep_blake3_hash`, wire header codec, `CAP_INDEX`, `EXEC`, and `EXEC_DAG`.

```bash
# Run Python SDK (golden vectors + native Rust libzep FFI)
cargo build --release -p zep-ffi
ZEP_REQUIRE_FFI=1 python3 -m unittest discover -s sdks/python/tests -v

# Run TypeScript / Node.js SDK (golden vectors + discovery client)
node --test sdks/typescript/test/sdk.test.mjs
```

---

## Protocol Comparison: MCP vs. UTCP vs. ZEP v4.0

| Dimension | MCP | UTCP | ZEP (`v4.0.0`) |
| :--- | :--- | :--- | :--- |
| **Wire Format** | JSON-RPC 2.0 (text) | JSON / HTTP / CLI manuals | 32-byte binary + `ZEP-Canon` (cross-language) + `rkyv` (Rust zero-copy) |
| **Transport Model** | stdio / Streamable HTTP | HTTP / HTTPS / CLI | Transport-agnostic (`zep+quic://` 0-RTT, `zep+wss://`, `zep+shm://`) |
| **Multimodal Binary Payloads** | Base64 inside JSON (+33% bloat) | HTTP body / multipart | Typed `MediaType` raw binary slices (+0.003–0.011%) & `F_SEAL_WRITE` slabs |
| **LLM Context Token Cost** | High (dumps full JSON catalog) | Medium (manual lookup) | Auto Direct/Progressive (`CAP_INDEX` + `EXEC_DAG` — **90.2% saved** at 50 tools) |
| **Discovery & Auth** | External OAuth; no schema pin | Underlying API auth | `/.well-known/zep.json` · `$XDG_RUNTIME_DIR` · `Noise_IK`/`XX` · `Ed25519` `zep-cap` · `BLAKE3` pin |
| **Human-in-the-Loop Safety** | Client-side UI convention | None | Cryptographic Ed25519 `APPROVAL_REQ` / `APPROVAL_RESP` bound to `BLAKE3(args)` |
| **Live Events & Recovery** | SSE / stateless | Stateless | `SUBSCRIBE`/`EVENT` Pub/Sub · `PROGRESS` · Credit `WINDOW_UPDATE` · WAL `RESUME` |
| **Direct LLM / Polyglot** | Host-mediated | Manual wrapper | Built-in `zep-llm` (Gemini/Claude/OpenAI/Ollama) + Rust/Python/TS/C11 SDKs + MCP bridge |

---

## Reference Implementation Benchmarks

Measured reproducibly via `./target/release/zep bench` comparing **MCP (Node.js)**, **Live MCP (Rust `pc_mcp`)**, **UTCP (Direct HTTP)**, and **ZEP (`zep+shm://` Plain, `Noise_IK` E2EE, `F_SEAL_WRITE` SealedSlab, & `zep+quic://` 0-RTT)**:

| Benchmark | MCP (Node) | MCP (Rust) | UTCP (HTTP) | ZEP (`zep+quic://`) | ZEP (`zep+shm://`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Ping-Pong Round-Trip (p50)** | 144.96 µs | 200.78 µs | 49.20 µs | **63.12 µs** (0-RTT verified) | **0.52 µs** Plain · **6.92 µs** `Noise_IK` E2EE |
| **File Read (`pc_read`, p50)** | — | 528.54 µs | — | — | **58.77 µs** (`Noise_IK` E2EE — **9.0x faster**) |
| **5.00 MiB PNG Transfer** | 28.70 ms (`+33.3%` B64) | 21.21 ms (`+33.4%` B64) | 2.45 ms (raw) | 24.96 ms (TLS 1.3 raw) | **2.55 ms** (`1,404 MiB/s` `F_SEAL_WRITE` — **8.3x vs Rust MCP**) |
| **1.00 MiB Zero-Copy Slab** | — | — | — | — | **1.74 GiB/s** (`1,787 MiB/s`, `F_SEAL_WRITE` + `SCM_RIGHTS`) |
| **3-Step Workflow (`list→grep→read`)** | — | 2,805 µs (3 RT) | — | — | **1,110 µs** (1 RT `EXEC_DAG` `Noise_IK` — **2.5x faster**) |
| **50-Tool LLM Context** | ~4,041 tok | ~4,041 tok | Manual lookup | **~398 tok** | **~398 tok** (**90.2% token reduction**) |
| **Idle Server Memory (`VmRSS`)** | — | 11.02–58.74 MiB | — | — | **3.82–3.91 MiB** idle (**4.46–4.75 MiB** post-load) |

---

## Quickstart

```bash
git clone https://github.com/qira-dev/ZEP-Protocol.git
cd ZEP-Protocol

# Verify formatting, strict clippy (0 warnings), and full workspace tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked

# Build release CLI (zep), standalone daemon (zepd), and C-ABI shared library (libzep)
cargo build --release --locked --workspace

# Inspect protocol summary & run the 16-point live ZEP v4.0 conformance suite
./target/release/zep info
./target/release/zep conformance

# Start standalone multi-transport daemon (HTTP discovery + QUIC 0-RTT + WSS)
./target/release/zepd --root .
```

### Legacy MCP Client Bridge (Optional)

For legacy MCP hosts (Claude Code, Cursor, Gemini CLI), ZEP still ships a lean **3-tool progressive MCP bridge** (`zep_discover`, `zep_schema`, `zep_exec` — cutting 50-tool prompt overhead by **>85%**):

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
| [`spec/SPEC.md`](spec/SPEC.md) | Formal ZEP v4.0.0 normative protocol specification |
| [`spec/CONFORMANCE.md`](spec/CONFORMANCE.md) | 16-point ZEP v4.0.0 conformance checklist (`zep conformance`) |
| [`spec/vectors/`](spec/vectors/) | 13 deterministic Golden Binary Test Vectors shared across all languages |
| [`crates/zep-wire`](crates/zep-wire) | 32-byte wire header, 19 opcodes, Castagnoli `CRC32C`, `ZEP-Canon` + `rkyv`/`bytecheck` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-sec`](crates/zep-sec) | `Noise_IK`/`Noise_XX` E2EE, `Ed25519` `zep-cap`, `BLAKE3` pinning, Ed25519 Human Approval (`#![forbid(unsafe_code)]`) |
| [`crates/zep-core`](crates/zep-core) | `SessionFsm`, `FlowController`, `PriorityScheduler`, `JobWal`, `DagRunner`, `SubscriptionBroker` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-net`](crates/zep-net) | `ZepTransport` trait, `zep+quic://` (0-RTT), `zep+wss://`, `/.well-known/zep.json` & local discovery (`#![forbid(unsafe_code)]`) |
| [`crates/zep-shm`](crates/zep-shm) | Local zero-copy `zep+shm://` accelerator (Linux `memfd` + `F_SEAL_WRITE` slabs; macOS/BSD POSIX `shm_open` + `mmap`) |
| [`crates/zep-bridge`](crates/zep-bridge) | Native 13-tool `PcNativeWorker` (typed multimodal + POSIX `/bin/sh` fallback) + optional MCP/UTCP bridges (`#![forbid(unsafe_code)]`) |
| [`crates/zep-llm`](crates/zep-llm) | Zero-MCP direct LLM drivers (Gemini, Anthropic Claude, OpenAI, Ollama) + `ZepAgentLoop` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-daemon`](crates/zep-daemon) | Standalone `zepd` daemon serving HTTP discovery, `/zep/token`, QUIC 0-RTT, WSS, Pub/Sub & Approval (`#![forbid(unsafe_code)]`) |
| [`crates/zep-ffi`](crates/zep-ffi) | C-ABI shared library (`libzep`) + C11 header (`include/zep.h`) + smoke test (`examples/smoke.c`) |
| [`crates/zep-cli`](crates/zep-cli) | Unified `zep` CLI (`info`, `conformance`, `bench`, `daemon`, `discover`, `call`, `chat`, `mcp-bridge`, `mint-token`, `import-manifest`) |
| [`crates/zep-bench`](crates/zep-bench) | Head-to-head MCP(Node/Rust) vs. UTCP vs. ZEP(SHM/QUIC) benchmark, security & chaos suite |
| [`sdks/python`](sdks/python) | Official zero-dependency Python SDK (`zep_protocol` + native `libzep` `ctypes` bindings) |
| [`sdks/typescript`](sdks/typescript) | Official zero-dependency TypeScript / Node.js SDK (`@qira-dev/zep-protocol`) |
| [`docs/`](docs/) | [`V4_FULL_REPLACEMENT_BLUEPRINT.md`](docs/V4_FULL_REPLACEMENT_BLUEPRINT.md) · [`BLUEPRINT.md`](docs/BLUEPRINT.md) · [`ROADMAP.md`](docs/ROADMAP.md) · [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) |

---

## License

Licensed under the [MIT License](LICENSE) (`qira-dev`).
