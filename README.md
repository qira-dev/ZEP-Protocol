<div align="center">

<img alt="ZEP Protocol" src="assets/logo.png" width="124">

<h1>ZEP Protocol</h1>

**Zero-Copy Execution Protocol (`v5.0.0`) — OS-Independent Binary Execution Protocol Standard, Hardened E2EE Daemon, Zero-MCP LLM Runtime & Polyglot SDKs for AI Agents**

*An open, OS-independent, transport-agnostic, language-agnostic, LLM-provider-agnostic binary execution protocol engineered as a complete standalone replacement for MCP and UTCP—combining a 32-byte wire frame, cross-language `ZEP-Canon` + `rkyv` zero-copy codecs, typed multimodal parts, `F_SEAL_WRITE` immutable slabs, strict TLS 1.3 + `Noise_IK`/`Noise_XX` E2EE, `ZPOP` Proof-of-Possession Ed25519 tokens, `ZEP-APPROVAL-V2` session-bound Human-in-the-Loop approval, live Pub/Sub, Ed25519-signed `/.well-known/zep.json` discovery, direct zero-MCP LLM drivers (Gemini, Anthropic, OpenAI, Ollama), and official Rust, Python, TypeScript, and C11 SDKs.*

[![Spec](https://img.shields.io/badge/Spec-ZEP_v5.0.0-0EA5E9.svg)](spec/SPEC.md)
[![CI](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ZEP-Protocol/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Transports](https://img.shields.io/badge/Bindings-QUIC_TLS1.3_%7C_WSS_%7C_SHM-6366F1.svg)](#transport-bindings)
[![Crypto](https://img.shields.io/badge/Security-Noise__IK_%7C_ZPOP_%7C_Ed25519_%7C_BLAKE3-10B981.svg)](spec/SPEC.md#4-cryptography-capability-tokens--human-in-the-loop-approval)
[![Polyglot](https://img.shields.io/badge/SDKs-Rust_%7C_Python_%7C_TypeScript_%7C_C11-8B5CF6.svg)](#polyglot-sdks--c-abi-libzep)

[**Specification (v5.0.0)**](spec/SPEC.md) · [**Architecture**](docs/ARCHITECTURE.md) · [**CLI & Daemon Guide**](docs/CLI_AND_DAEMON_GUIDE.md) · [**16-Point Conformance**](spec/CONFORMANCE.md) · [**Threat Model**](docs/THREAT_MODEL.md) · [**Security**](SECURITY.md) · [**Benchmarks**](#reference-implementation-benchmarks)

</div>

---

## Documentation Hub

| Document | Purpose |
| :--- | :--- |
| [**`spec/SPEC.md`**](spec/SPEC.md) | Normative ZEP `v5.0.0` wire specification (32B header, 19 opcodes, `ZEP-Canon` + `TlvExtension`, `Noise_IK`/`XX`, `ZPOP`, `ZEP-APPROVAL-V2`, discovery) |
| [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) | Deep system structure: 11-crate dependency graph, OS-independence boundary, end-to-end trust sequence, and `unsafe` containment |
| [**`docs/CLI_AND_DAEMON_GUIDE.md`**](docs/CLI_AND_DAEMON_GUIDE.md) | Complete operational guide for `zep`, `zepd`, remote QUIC/WSS/SHM execution, token attenuation, remote `zep chat`, and Cloudflare Tunnel deployment |
| [**`spec/CONFORMANCE.md`**](spec/CONFORMANCE.md) | 16-point local + 8-point remote conformance checklist verified against 13 golden binary test vectors |
| [**`docs/THREAT_MODEL.md`**](docs/THREAT_MODEL.md) | Threat matrix (`T1`–`T11`) covering SHM TOCTOU, rug pulls, `ZPOP`, 0-RTT replay, `$PREV` approval TOCTOU, HTTP smuggling, and honest tradeoffs |
| [**`SECURITY.md`**](SECURITY.md) | Cryptographic guarantees, exact `unsafe` boundary, and responsible vulnerability disclosure policy |
| [**`CHANGELOG.md`**](CHANGELOG.md) | Complete release history (`v2.1.0` → `v3.1.0` → `v4.0.0` → **`v5.0.0`**) |

---

## What Is ZEP v5.0?

**ZEP (Zero-copy Execution Protocol)** is an open, **100% OS-independent** binary protocol standard for communication between AI hosts/agents and tool providers—engineered from the ground up to replace text-bound JSON-RPC protocols (**MCP**) and stateless HTTP/CLI manifests (**UTCP**) across every LLM provider, every programming language, and every operating system.

This repository delivers the complete, adversarially audited **`v5.0.0`** stack:
1. **Formal Protocol Standard & Golden Test Vectors (`v5.0.0`)** — [`spec/SPEC.md`](spec/SPEC.md), [`spec/CONFORMANCE.md`](spec/CONFORMANCE.md), and 13 normative binary fixtures in [`spec/vectors/`](spec/vectors/) verified byte-for-byte across Rust, Python, TypeScript/Node.js, and C11.
2. **Non-Optional Cryptographic Trust (`zep-sec`, 0 `cargo audit` advisories)** — Strict TLS 1.3-only transport, `Noise_IK`/`Noise_XX` E2EE with `NoiseIkStrikeRegister` 0-RTT anti-replay, `ed25519-dalek`/`x25519-dalek 3.0`, mandatory **`ZPOP` Proof-of-Possession** binding `zep-cap` tokens to the active Noise handshake, constant-time `BLAKE3` schema pinning, and single-use **`ZEP-APPROVAL-V2`** session-bound Human-in-the-Loop approvals.
3. **Standalone Multi-Transport Daemon (`zepd`) & Unified Remote Client (`ZepClient`)** — Serves Ed25519-signed `GET /.well-known/zep.json`, loopback-only brute-force-limited `POST /zep/token`, `$XDG_RUNTIME_DIR/zep/services.d`, `zep+quic://`, `zep+wss://`, and Linux `zep+shm://` (`0600` + `SO_PEERCRED`), paired with a single `zep_net::ZepClient` speaking all three transports + TLS 1.3 HTTPS discovery.
4. **Zero-MCP Direct LLM Runtime (`zep-llm`)** — Connects **Gemini**, **Anthropic Claude**, **OpenAI**, and **Ollama/vLLM** directly to local or remote ZEP capabilities with fail-closed approval gating, parallel tool-result batching, auto Direct-vs-Progressive disclosure (`>85%` token savings at 50 tools), and native multimodal binary pass-through (PNG/JPEG/WEBP/PDF/WAV).
5. **Polyglot SDKs & Native C-ABI (`libzep`)** — Official zero-dependency **Python** (`sdks/python/`, pure `ZEP-Canon` + `ZepNativeWorker` + live `ZepRemoteClient` over QUIC/WSS/SHM), **TypeScript/Node.js** (`sdks/typescript/`), and **C11** (`crates/zep-ffi/include/zep.h`, continuously verified under **ASAN + UBSAN**).
6. **Optional Day-1 Compatibility Bridge (`zep-bridge`)** — 3-tool MCP inbound adapter for legacy MCP hosts + MCP/UTCP outbound importers + 13 native sandboxed `PC Control` tools.

---

## Protocol Architecture

```mermaid
flowchart TB
    subgraph Layer4["LLM Providers & Polyglot Clients (Zero MCP Required)"]
        L1["Direct LLM Runtime (zep-llm)\nGemini · Anthropic Claude · OpenAI · Ollama\nLocal PcNativeWorker OR Remote ZepClient"]
        L2["Polyglot SDKs\nRust · Python (ZepRemoteClient + libzep) · TypeScript/Node · C11"]
        L3["Optional Legacy Bridge (zep-bridge)\n3-Tool MCP Adapter · MCP/UTCP Importers"]
    end

    subgraph Layer3["ZEP v5.0.0 Protocol Core (100% OS- & Language-Agnostic)"]
        P1["Signed Discovery & Capabilities\n/.well-known/zep.json (Ed25519) · CAP_INDEX · CAP_SCHEMA · EXEC_DAG ($PREV)"]
        P2["Typed Multimodal & Live Events\nMediaType (PNG/PDF/WAV/Arrow) · PROGRESS · SUBSCRIBE · EVENT · WAL RESUME"]
        P3["Cryptographic Trust Boundary\nNoise_IK/XX + StrikeRegister · ZPOP Ed25519 zep-cap · BLAKE3 Pin · ZEP-APPROVAL-V2"]
        P4["32-Byte Wire Frame & ZEP-Canon\nMagic · 19 Opcodes · 8 Flags (CODEC_CANON/TYPED_RESULT/SLAB) · Castagnoli CRC32C"]
    end

    subgraph Layer2["Transport Bindings (Standalone zepd)"]
        T1["zep+quic://\nQUIC + Strict TLS 1.3 (Optional 0-RTT)"]
        T2["zep+wss://\nBinary WebSocket + Strict TLS 1.3 (Tunnels / Proxies)"]
        T3["zep+shm:// (Optional Local Accelerator)\nLinux memfd + F_SEAL_WRITE / macOS & BSD shm_open / Windows Loopback"]
    end

    L1 & L2 & L3 --> P1 --> P2 --> P3 --> P4
    P4 --> T1 & T2 & T3
```

> See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full 11-crate dependency graph, `unsafe` containment map, and end-to-end cryptographic trust sequence diagram.

---

## Wire Format (32-Byte Header & `ZEP-Canon`)

Every ZEP message—across every language, OS, and transport—uses one fixed **32-byte little-endian header** immediately followed by raw binary payload bytes (zero JSON-RPC envelope, zero Base64 encoding):

| Offset | Size | Field | Description |
| :---: | :---: | :--- | :--- |
| `0` | 4 B | `magic` | ASCII `ZEP\0` (`0x5A 0x45 0x50 0x00`) |
| `4` | 1 B | `version` | Wire version (`0x01`) |
| `5` | 1 B | `opcode` | **19 opcodes:** `HELLO` (`0x01`)..`CLOSE` (`0x0E`) + `PROGRESS` (`0x0F`), `SUBSCRIBE` (`0x10`), `EVENT` (`0x11`), `APPROVAL_REQ` (`0x12`), `APPROVAL_RESP` (`0x13`) |
| `6` | 1 B | `flags` | `E2EE (0x01)` · `ZSTD (0x02)` · `END_STREAM (0x04)` · `PRIORITY_HIGH (0x08)` · `BATCH_DAG (0x10)` · `SLAB (0x20)` · `CODEC_CANON (0x40)` · `TYPED_RESULT (0x80)` |
| `7` | 1 B | `lane` | Strict priority lane: `0=Control` > `1=Interactive` > `2=ToolCall` > `3=BulkStream` |
| `8` | 4 B | `stream_id` | Multiplexed logical stream ID (`0` = connection control) |
| `12` | 4 B | `payload_len` | Payload length in bytes (hard cap 16 MiB) |
| `16` | 8 B | `seq` | Strictly monotonic sequence number (bound into AEAD nonce) |
| `24` | 4 B | `epoch` | Monotonic session/recovery epoch (bound into AEAD nonce) |
| `28` | 4 B | `header_crc32c` | Hardware-accelerated Castagnoli CRC32C (`0x82F63B78`) over bytes `0..28` |

See [`spec/SPEC.md`](spec/SPEC.md) for the exact `ZEP-Canon` + `TlvExtension` binary grammar, 21 deterministic error codes, `MediaType` registry, `Noise_IK`/`Noise_XX` AEAD binding, `ZPOP`, and `ZEP-APPROVAL-V2` transcripts.

---

## Transport Bindings

| URI Scheme | Transport Binding | OS Coverage | Best For |
| :--- | :--- | :--- | :--- |
| **`zep+quic://`** | QUIC + strict TLS 1.3 (ALPN `zep/1`, optional 0-RTT + `NoiseIkStrikeRegister`) | Linux · macOS · Windows · BSD | Remote servers, LAN/WAN, cloud agents, zero HOL blocking |
| **`zep+wss://`** | Binary WebSocket over strict TLS 1.3 | Linux · macOS · Windows · BSD | HTTP-only reverse proxies, corporate firewalls, Cloudflare Tunnels |
| **`zep+shm://`** | Linux `memfd` ring + `F_SEAL_WRITE` immutable slabs (`0600` + `SO_PEERCRED`); macOS/BSD POSIX `shm_open` + `fstat` + `mmap`; Windows CSPRNG loopback fallback | All OSes | Optional sub-microsecond same-host agent swarms & multi-MiB binary transfers |

---

## Zero-MCP Direct LLM Runtime (`zep-llm`)

LLMs speak native function calling—not MCP or UTCP. `zep-llm` projects ZEP capabilities directly into **Gemini**, **Anthropic Claude**, **OpenAI**, and **Ollama/vLLM** APIs against either a local worker or a remote `zepd` daemon:

```bash
# Local workspace chat over ZEP (zero MCP)
GEMINI_API_KEY=... ./target/release/zep chat \
  --provider gemini --model gemini-2.5-flash \
  --prompt "Inspect this workspace and summarize Cargo.toml"

# Remote encrypted zepd chat over QUIC/WSS
ANTHROPIC_API_KEY=... ./target/release/zep chat \
  --provider anthropic --model claude-sonnet-4-20250514 \
  --url http://127.0.0.1:8820 --grant "$ZEP_OWNER_GRANT" --cert /tmp/zepd.der --transport quic \
  --prompt "List files and inspect README.md"

# Local Ollama (zero API key required; never leaks OPENAI_API_KEY)
./target/release/zep chat \
  --provider ollama --model qwen2.5-coder:7b \
  --prompt "List files in the current workspace"
```

- **Auto Direct-vs-Progressive Mode:** `<= 8` capabilities project directly; `> 8` capabilities switch to 3 progressive meta-tools (`zep_search`, `zep_inspect`, `zep_run_dag`), saving **>85–90% prompt tokens** on 50+ tools.
- **Native Multimodal Pass-Through:** Binary PNG/JPEG/WEBP/PDF/WAV outputs map cleanly to Gemini `inlineData`, Anthropic `image`/`document`, and OpenAI follow-up `image_url`.
- **Fail-Closed Cryptographic Approval Gate:** Sensitive operations (`pc_write`, `pc_edit`, `pc_shell`, `pc_job_start`, `pc_job_input`, `pc_job_kill`) are **blocked by default** unless authorized by a valid owner-signed Ed25519 `APPROVAL_RESP` evaluated on post-`$PREV`-expanded arguments.

---

## Polyglot SDKs & C-ABI (`libzep`)

All 4 languages share and verify the exact same 13 binary test vectors in [`spec/vectors/`](spec/vectors/):

- **Rust:** 11 workspace crates (`zep-wire`, `zep-sec`, `zep-core`, `zep-shm`, `zep-net`, `zep-bridge`, `zep-llm`, `zep-daemon`, `zep-ffi`, `zep-cli`, `zep-bench`).
- **Python ([`sdks/python/`](sdks/python/README.md)):** Zero-dependency `zep_protocol` package (pure-Python `ZEP-Canon` + CRC32C + `ZepNativeWorker` + full remote TLS 1.3 `Noise_IK`/`ZPOP` **`ZepRemoteClient`** via `libzep`).
- **TypeScript / Node.js ([`sdks/typescript/`](sdks/typescript/README.md)):** Zero-dependency `@qira-dev/zep-protocol` ESM + `.d.ts` (`ZEP-Canon`, CRC32C, `packBinaryFrame`/`unpackBinaryFrame`, `discoverWellKnown`, `exchangeToken`).
- **C / C++ ([`crates/zep-ffi/include/zep.h`](crates/zep-ffi/include/zep.h)):** C11 header + `libzep.{so,dylib}` / `zep.dll` exposing `ZepWorkerHandle`, `ZepClientHandle`, `zep_generate_keypair`, `zep_blake3_hash`, wire header codec, `CAP_INDEX`, `EXEC`, and `EXEC_DAG`.

```bash
# Run Python SDK (golden vectors + native worker + live ZepRemoteClient over QUIC & WSS)
cargo build --release --locked -p zep-ffi -p zep-daemon
ZEP_REQUIRE_FFI=1 python3 -m unittest discover -s sdks/python/tests -v

# Run TypeScript / Node.js SDK (golden vectors + binary framing + live zepd interop)
node --test sdks/typescript/test/sdk.test.mjs

# Run C11 smoke test with ASAN + UBSAN (Linux)
gcc -std=c11 -Wall -Wextra -Werror -DNDEBUG -fsanitize=address,undefined \
  -I crates/zep-ffi/include crates/zep-ffi/examples/smoke.c \
  -L target/release -lzep -Wl,-rpath,'$ORIGIN' -o target/release/zep_c_smoke
LSAN_OPTIONS=detect_leaks=0 ./target/release/zep_c_smoke
```

---

## Protocol Comparison: MCP vs. UTCP vs. ZEP v5.0

| Dimension | MCP | UTCP | ZEP (`v5.0.0`) |
| :--- | :--- | :--- | :--- |
| **Wire Format** | JSON-RPC 2.0 (text) | JSON / HTTP / CLI manuals | 32-byte binary + `ZEP-Canon` + `TlvExtension` + `rkyv` |
| **Transport Model** | stdio / Streamable HTTP | HTTP / HTTPS / CLI | OS-independent (`zep+quic://` TLS 1.3, `zep+wss://`) + optional `zep+shm://` |
| **Multimodal Binary Payloads** | Base64 inside JSON (+33% bloat) | HTTP body / multipart | Typed `MediaType` raw binary slices (+0.003–0.011%) & `F_SEAL_WRITE` slabs |
| **LLM Context Token Cost** | High (dumps full JSON catalog) | Medium (manual lookup) | Auto Direct/Progressive (`CAP_INDEX` + `EXEC_DAG` — **90.2% saved** at 50 tools) |
| **Discovery & Auth** | External OAuth; no schema pin | Underlying API auth | Signed `/.well-known/zep.json` · `Noise_IK`/`XX` · `ZPOP` `Ed25519` `zep-cap` · `BLAKE3` pin |
| **Human-in-the-Loop Safety** | Client-side UI convention | None | Single-use session-bound `ZEP-APPROVAL-V2` bound to post-`$PREV` `BLAKE3(args)` |
| **Live Events & Recovery** | SSE / stateless | Stateless | `SUBSCRIBE`/`EVENT` Pub/Sub · `PROGRESS` · Credit `WINDOW_UPDATE` · WAL `RESUME` |
| **Direct LLM / Polyglot** | Host-mediated | Manual wrapper | Built-in `zep-llm` (Gemini/Claude/OpenAI/Ollama) + Rust/Python/TS/C11 SDKs + MCP bridge |

---

## Reference Implementation Benchmarks

Measured reproducibly via `./target/release/zep bench` comparing **MCP (Node.js)**, **Live MCP (Rust `pc_mcp`)**, **UTCP (Direct HTTP)**, and **ZEP (`zep+shm://` Plain, `Noise_IK` E2EE, `F_SEAL_WRITE` SealedSlab, & `zep+quic://` 0-RTT)**:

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

## Quickstart

```bash
git clone https://github.com/qira-dev/ZEP-Protocol.git
cd ZEP-Protocol

# 1. Verify formatting, strict clippy (0 warnings), tests, and security advisories
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo audit

# 2. Build release CLI (zep), daemon (zepd), C-ABI library (libzep), and bench suite
cargo build --release --locked --workspace

# 3. Inspect protocol summary & run the 16-point live ZEP v5.0.0 conformance suite
./target/release/zep info
./target/release/zep conformance

# 4. Start standalone multi-transport daemon & run live remote calls / conformance
ZEP_OWNER_GRANT="dev-secret" ./target/release/zepd --root . --write-cert /tmp/zepd.der &
./target/release/zep discover --url http://127.0.0.1:8820
./target/release/zep call ping --url http://127.0.0.1:8820 --grant dev-secret --cert /tmp/zepd.der --transport quic
./target/release/zep conformance --target http://127.0.0.1:8820 --grant dev-secret --cert /tmp/zepd.der --transport wss
```

> See [`docs/CLI_AND_DAEMON_GUIDE.md`](docs/CLI_AND_DAEMON_GUIDE.md) for offline `mint-token` → `attenuate-token` delegation, `--approval-caps`, `--wal-dir`, Linux `--shm`, and Cloudflare Tunnel deployment.

### Legacy MCP Client Bridge (Optional)

For legacy MCP hosts (Claude Code, Cursor, Gemini CLI), ZEP ships a lean **3-tool progressive MCP bridge** (`zep_discover`, `zep_schema`, `zep_exec` — cutting 50-tool prompt overhead by **>85%**):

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
| [`spec/SPEC.md`](spec/SPEC.md) | Formal ZEP `v5.0.0` normative protocol specification |
| [`spec/CONFORMANCE.md`](spec/CONFORMANCE.md) | 16-point local + 8-point remote conformance checklist (`zep conformance` / `--target`) |
| [`spec/vectors/`](spec/vectors/) | 13 deterministic Golden Binary Test Vectors shared across all languages |
| [`docs/`](docs/) | [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`CLI_AND_DAEMON_GUIDE.md`](docs/CLI_AND_DAEMON_GUIDE.md) · [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) · [`ROADMAP.md`](docs/ROADMAP.md) · [`BLUEPRINT.md`](docs/BLUEPRINT.md) |
| [`crates/zep-wire`](crates/zep-wire) | 32-byte wire header, 19 opcodes, Castagnoli `CRC32C`, `ZEP-Canon` + `TlvExtension` + `rkyv`/`bytecheck` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-sec`](crates/zep-sec) | `Noise_IK`/`Noise_XX` E2EE, `ZPOP` PoP, `Ed25519` `zep-cap` (`ed25519-dalek 3.0`), `BLAKE3` pinning, `ZEP-APPROVAL-V2` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-core`](crates/zep-core) | `SessionFsm`, `FlowController`, `PriorityScheduler`, `JobWal`, `DagRunner`, `SubscriptionBroker` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-net`](crates/zep-net) | `ZepTransport`, unified `ZepClient`, strict TLS 1.3 `zep+quic://` + `NoiseIkStrikeRegister`, `zep+wss://`, HTTPS/signed `/.well-known/zep.json` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-shm`](crates/zep-shm) | Optional local `zep+shm://` accelerator (Linux `memfd` + `F_SEAL_WRITE` slabs; macOS/BSD POSIX `shm_open` + `fstat`; Windows loopback) |
| [`crates/zep-bridge`](crates/zep-bridge) | Native 13-tool sandboxed `PcNativeWorker` (typed multimodal + POSIX `/bin/sh` fallback) + optional MCP/UTCP bridges (`#![forbid(unsafe_code)]`) |
| [`crates/zep-llm`](crates/zep-llm) | Zero-MCP direct LLM drivers (Gemini, Anthropic Claude, OpenAI, Ollama) + local/remote `ZepAgentLoop` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-daemon`](crates/zep-daemon) | Standalone `zepd` daemon serving signed discovery, `/zep/token`, QUIC, WSS, Linux SHM, WAL `RESUME`, Pub/Sub & `ZEP-APPROVAL-V2` (`#![forbid(unsafe_code)]`) |
| [`crates/zep-ffi`](crates/zep-ffi) | C-ABI shared library (`libzep`: `ZepWorkerHandle`, `ZepClientHandle`, `zep_generate_keypair`) + C11 header (`include/zep.h`) + ASAN/UBSAN `smoke.c` |
| [`crates/zep-cli`](crates/zep-cli) | Unified `zep` CLI (`info`, `conformance`, `bench`, `daemon`, `discover`, `call`, `chat`, `mcp-bridge`, `mint-token`, `attenuate-token`, `import-manifest`) |
| [`crates/zep-bench`](crates/zep-bench) | Head-to-head MCP(Node/Rust) vs. UTCP vs. ZEP(SHM/QUIC) benchmark, chaos `SIGKILL`, and security suite |
| [`sdks/python`](sdks/python) | Official zero-dependency Python SDK (`zep_protocol` + `ZepNativeWorker` + `ZepRemoteClient` via `libzep`) |
| [`sdks/typescript`](sdks/typescript) | Official zero-dependency TypeScript / Node.js SDK (`@qira-dev/zep-protocol`) |

---

## License

Licensed under the [MIT License](LICENSE) (`qira-dev`).
