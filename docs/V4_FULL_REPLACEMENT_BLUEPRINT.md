# ZEP v4.0 — Complete MCP & UTCP Replacement Blueprint

> **Goal:** Turn ZEP from a fast binary transport (`v3.1.0`) into a **complete, standalone, end-to-end AI Agent Tool Protocol & Runtime Stack** that replaces **both MCP and UTCP** natively across **any LLM provider** (Gemini, Claude, OpenAI, Ollama/vLLM), **any language** (Rust, TypeScript, Python, Go, C/C++), and **any OS** (Linux, macOS, Windows, FreeBSD/OpenBSD/Unix) — with **zero dependency on MCP or UTCP**.

---

## 1. Clearing the #1 Misconception: How AI Models Actually Talk to Protocols

A common misconception is that **Gemini, Claude, or GPT natively "understand MCP"** and therefore cannot use ZEP without a slow MCP adapter. **That is false.**

LLM APIs (Gemini API, Anthropic API, OpenAI API, Ollama/vLLM) **do NOT speak MCP, UTCP, or ZEP**. Every LLM API speaks only one thing: **Tool/Function Calling** (`tool definitions in -> tool_call out -> tool_result back in`).

The **Harness** (your agent app, CLI, IDE, or server holding your API key) is what speaks the tool protocol:

```mermaid
flowchart LR
    subgraph Legacy["Legacy MCP Stack (Text/JSON-RPC)"]
        LLM1["Gemini / Claude / GPT API\n(Function Calling Only)"] <-->|"JSON tool_call / tool_result"| H1["Agent Harness\n(Built-in MCP Client)"]
        H1 <-->|"MCP JSON-RPC + Base64\n(40-50% token bloat)"| S1["MCP Tool Server"]
    end

    subgraph NativeZEP["Native ZEP v4.0 Stack (Zero MCP, Zero Adapter Tax)"]
        LLM2["Gemini / Claude / GPT / Local LLM\n(Function Calling Only)"] <-->|"zep-llm Native Projection\n(Direct Multimodal + 90% Less Tokens)"| H2["Your / Any ZEP Harness\n(Native ZEP Host SDK)"]
        H2 <-->|"Native ZEP Binary\nSHM / F_SEAL_WRITE / QUIC 0-RTT / WSS\nNoise_IK + Ed25519 + BLAKE3 + EXEC_DAG"| S2["zepd / Native ZEP Worker"]
    end
```

### Concrete Code-Level Reality (What Actually Happens Step-by-Step)
Suppose you have a **Gemini API Key** inside your own harness and want Gemini to read a 5 MiB screenshot and run a 3-step file search on your PC using **Native ZEP (NO MCP)**:
1. Your harness starts `ZepHost` and connects locally via `zep+shm://` (or remotely via `zep+quic://` / `zep+wss://`).
2. `ZepHost` fetches `CAP_INDEX` (~160 bytes total for 13 tools) + cryptographic `BLAKE3` schema pins.
3. **`zep-llm`** projects that compact capability view straight into **Gemini's native `functionDeclarations`** format (or Anthropic `tools` / OpenAI `tools`) — **zero MCP involved, zero AI confusion**.
4. Gemini responds with a standard `functionCall` (e.g. a 3-step `EXEC_DAG` or `pc_read`).
5. `ZepHost` sends **one single ZEP binary frame** with `BLAKE3` pin + `Ed25519` capability token over `memfd`/QUIC.
6. The ZEP worker executes all 3 steps server-side (or returns the 5 MiB PNG via an immutable `F_SEAL_WRITE` slab with `MediaType::ImagePng`).
7. **`zep-llm`** hands the text/image directly back to Gemini's native `functionResponse` / `inlineData` block.

### When Is an Adapter (`zep-bridge`) Ever Needed?
- **Your own harness / open-source ZEP-native harnesses / enterprise agents:** **NEVER.** 100% native ZEP end-to-end, 0% adapter overhead.
- **Closed third-party apps you don't own** (e.g., Gemini Web UI, Claude Desktop, Cursor, Antigravity — where Google/Anthropic hardcoded an MCP client): **Only there** `zep-bridge` acts as a thin entry point so ZEP workers still work on Day 1 (and still keep 90% token savings via 3-tool discovery + server-side `EXEC_DAG` + `BLAKE3` pinning + `Noise_IK` behind the bridge).

---

## 2. Honest Audit: What ZEP `v3.1.0` Already Solves vs. The 7 Remaining Gaps for Total Replacement

`v3.1.0` solved the low-level transport, crypto, resilience, and reference worker. To **completely replace MCP and UTCP** as a standalone global protocol standard, **7 architectural gaps** must be closed in **`v4.0`**:

| # | Gap in `v3.1.0` | Why It Blocks Full Replacement | ZEP `v4.0` Architectural Solution |
| :---: | :--- | :--- | :--- |
| **1** | **No Native LLM Provider Layer (`zep-llm`)** | Developers using Gemini / Claude / OpenAI / Ollama still have to hand-write tool projection & multimodal wiring. | Built-in `zep-llm` crate projecting `CAP_INDEX` / `CAP_SCHEMA` / `EXEC_DAG` / typed media natively to **Gemini, Anthropic, OpenAI/Ollama** APIs + automatic Direct vs. Progressive token-budget mode. |
| **2** | **Rust-Only Payload Wire (`rkyv`) & No Polyglot SDKs** | `rkyv` relative-pointer format is Rust-specific; Python, TypeScript, Go, and C++ developers cannot implement `SPEC.md` independently without Rust. | Dual-track solution: **(a)** Canonical **language-neutral binary wire encoding** (`ZEP-Canon` fixed little-endian TLV/flat structs with official golden test vectors `spec/vectors/*.bin`) so ANY language implements ZEP from `SPEC.md` alone, AND **(b)** **`zep-ffi` (`libzep` C-ABI)** giving Python/TS/Go/C++ instant native Rust SHM/QUIC/Noise performance. |
| **3** | **Missing Protocol Primitives (Resources, Push Events, Approval, Skills)** | MCP supports resources, subscriptions, progress, prompts, and elicitation; `v3.1.0` only has `EXEC` / `EXEC_DAG` / `DATA`. | Add 5 first-class opcodes (`0x0F`–`0x13`): **Subscriptions/Push Events**, **Typed Progress**, **Cryptographic Human Approval (`APPROVAL_REQ`/`RESP`)**, **Resource Read/Watch**, and **`BLAKE3`-Pinned Skill/Prompt Catalogs**. |
| **4** | **Untyped `ResultPayload.body: Vec<u8>`** | Worker returns raw bytes without declaring whether payload is UTF-8 text, JSON, PNG, PDF, WAV, or Arrow IPC. | Add typed **`ContentPart` (`MediaType: u16` + optional `mime` + zero-copy bytes or `SlabDescriptor`)** inside `RESULT` and `DATA` frames so multimodal LLMs consume images/PDFs/audio directly with zero guessing. |
| **5** | **No Discovery Standard (`/.well-known/zep.json`) or Zero-Config Auth Exchange** | Remote servers need a standard way to advertise endpoints + Noise static pubkey + auth; local hosts need auto-discovery without manual config editing. | Standardize **`/.well-known/zep.json`** (remote discovery + OAuth 2.1/OIDC/API-key → `zep-cap` token exchange) and **`$XDG_RUNTIME_DIR/zep/services.d/`** (local auto-discovery). |
| **6** | **No Production Multi-Worker Daemon (`zepd`)** | `v3.1.0` has a CLI and bench worker, not a persistent production daemon serving `zep+shm://`, `zep+quic://`, and `zep+wss://` simultaneously. | Build **`zepd`** (production daemon + router + worker supervisor + WAL persistence + `zep connect` / `zep call` / `zep ps` CLI + native replacement for `pc_mcp` over Cloudflare Tunnel `zep+wss://` or direct `zep+quic://`). |
| **7** | **OS-Specific Local IPC & Shell Edge Cases + Formal Conformance Suite** | `pc_jobs.rs` hardcodes `bash` (missing on minimal OpenBSD/FreeBSD/Alpine); BSD/macOS lack shared-memory acceleration; no standalone conformance runner for 3rd-party SDKs. | Add `/bin/sh` POSIX fallback, POSIX `shm_open` local IPC path for macOS/FreeBSD, and a standalone **`zep-conformance`** binary + golden wire vectors to certify any language implementation. |

---

## 3. Detailed Technical Architecture of ZEP v4.0

### 3.1 Pillar A — Canonical Language-Neutral Wire Format (`ZEP-Canon` + `zep-ffi`)
To make ZEP a true **language-agnostic international protocol** (like HTTP/3 or gRPC) while keeping **zero-copy speed in Rust**:
1. **Wire Version Bump (`version = 0x02`)** or explicit **Codec Negotiation in `HELLO`**:
   - **Canonical Flat Binary (`CODEC_CANON = 0x01`, Mandatory in `SPEC.md`):** Simple, deterministic, 8-byte-aligned little-endian flat encoding with explicit length prefixes and bounded counts — trivial to implement in ~150 lines of Go, TypeScript, Python, Zig, or C with **zero external library lock-in**.
   - **Rust `rkyv` Fast-Path (`CODEC_RKYV = 0x02`, Optional Local Extension):** Negotiated in `HELLO` when both peers are Rust for sub-microsecond local zero-copy archive borrowing.
2. **Official Golden Test Vectors (`spec/vectors/`):**
   - Checked-in binary fixtures (`hello.bin`, `exec.bin`, `exec_dag.bin`, `noise_ik_transcript.bin`, `zep_cap_attenuated.bin`, `invalid_crc.bin`, `schema_drift.bin`) so any Go/Python/TS/C++ implementation proves byte-for-byte wire compatibility.
3. **`zep-ffi` (`libzep` C-ABI + `include/zep.h`):**
   - Exposes a minimal, safe opaque-handle C ABI (`zep_client_connect`, `zep_discover`, `zep_exec`, `zep_exec_dag`, `zep_free`) enabling thin official SDKs in **TypeScript (`@zep-protocol/sdk`)**, **Python (`zep-protocol`)**, and **Go (`zep-go`)** without re-implementing Noise/QUIC/SHM from scratch.

### 3.2 Pillar B — Complete Opcode & Multimodal Model (Superseding MCP + UTCP)
Extend the 14 existing opcodes (`0x01`–`0x0E`) with 5 clean, non-breaking opcodes (`0x0F`–`0x13`) for full parity + superiority over MCP & UTCP:

| Code | Name | Lane | Replaces / Exceeds |
| :---: | :--- | :--- | :--- |
| `0x0F` | `PROGRESS` | `Interactive` | Typed execution progress (`stream_id`, `completed: u64`, `total: u64`, `stage: utf8`) for long-running jobs. |
| `0x10` | `SUBSCRIBE` | `Interactive` | Subscribe/unsubscribe to live resource URIs (`file://`, `job://`, `db://`) — server pushes `EVENT` without polling. |
| `0x11` | `EVENT` | `Interactive` | Real-time push notification carrying changed resource URI, revision epoch, and compact delta/payload. |
| `0x12` | `APPROVAL_REQ` | `Control` | **Cryptographic Human-in-the-Loop:** Worker pauses a sensitive action and sends `(approval_id, cap_id, args_blake3, human_summary)`. |
| `0x13` | `APPROVAL_RESP` | `Control` | Host returns owner-signed Ed25519 approval bound to `(approval_id, args_blake3, expiry)` — LLM prompt injection can **never** forge or alter arguments after approval. |

**Typed Multimodal `ContentPart` inside `RESULT` & `DATA`:**
```text
MediaType (u16):
  0x0001 = text/plain (UTF-8)
  0x0002 = application/json
  0x0003 = image/png
  0x0004 = image/jpeg
  0x0005 = image/webp
  0x0006 = application/pdf
  0x0007 = audio/wav
  0x0008 = application/octet-stream
  0x0009 = application/vnd.apache.arrow.ipc   (zero-copy DataFrame / embeddings!)
  0x000A = text/markdown (pinned skill/prompt)
```
Every `ResultPayload` carries `status: u32` + `parts: Vec<ContentPart>` where each part is either inline raw bytes OR a `SlabDescriptor` (`flags::SLAB`), completely eliminating Base64 across the entire pipeline!

### 3.3 Pillar C — Native LLM Host & Provider Projection Engine (`zep-llm` + `zep-host`)
This is the **exact missing bridge between any LLM API Key and Native ZEP** — with ZERO MCP in the loop:

```mermaid
flowchart TB
    App["Your Agent App / Harness\n(Holds GEMINI_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY)"]
    Host["ZepHost Session Manager\n(Auto-discovers local & remote ZEP daemons)"]
    Proj["zep-llm Projection Engine\n(Direct Mode <= 8 caps | Progressive Mode > 8 caps)"]
    G["Gemini Native Adapter\n(functionDeclarations + inlineData)"]
    C["Claude Native Adapter\n(tools + image/document blocks)"]
    O["OpenAI / Ollama / vLLM Adapter\n(tools + multimodal content)"]
    T["ZEP Native Transport\n(zep+shm:// | zep+quic:// 0-RTT | zep+wss://)"]

    App --> Host --> Proj
    Proj --> G & C & O
    Host <--> T
```

**How `zep-llm` works in practice:**
1. **Budget-Aware Tool Projection:**
   - **Small workspace (<= 8 capabilities):** Projects full typed tool schemas directly into Gemini/Claude/OpenAI tool definitions (1-turn tool calls, zero discovery overhead).
   - **Large workspace (> 8 capabilities, e.g. 50–500 tools):** Automatically switches to **3-tool Progressive Mode** (`zep_search`, `zep_inspect`, `zep_run_dag`), cutting prompt tokens by **85–95%** while still executing everything over native ZEP binary frames.
2. **Automatic Multimodal Pass-Through:**
   - When a ZEP worker returns `ContentPart { media_type: ImagePng, bytes }` (even via a 5 MiB `F_SEAL_WRITE` slab), `zep-llm` formats it directly into the LLM provider's native multimodal input block — never dumping raw binary or Base64 strings into JSON text!
3. **Built-in Agent Loop (`ZepAgentLoop`):**
   - Handles `tool_call -> Ed25519 scope check -> BLAKE3 pin verify -> EXEC / EXEC_DAG -> APPROVAL_REQ callback -> tool_result` out of the box!
   - Includes a working runnable example **`examples/gemini_native_agent`** (and OpenAI/Ollama example) proving **Gemini + Native ZEP PC-Control works end-to-end with ZERO MCP!**

### 3.4 Pillar D — Standard Discovery & Zero-Trust Federation (`/.well-known/zep.json`)
Replaces both MCP's OAuth discovery and UTCP's manual discovery with one tiny, cryptographically verifiable manifest:

```json
{
  "zep_version": "4.0.0",
  "wire_version": 2,
  "server_id": "pc-control.qiranow.com",
  "noise_static_pubkey": "<hex-x25519-32B>",
  "root_authority_pubkey": "<hex-ed25519-32B>",
  "transports": [
    { "uri": "zep+quic://pc-zep.qiranow.com:4433", "zero_rtt": true },
    { "uri": "zep+wss://pc-zep.qiranow.com/zep" }
  ],
  "auth": {
    "token_exchange_url": "https://pc-zep.qiranow.com/zep/token",
    "methods": ["ed25519_signed_grant", "oauth2_pkce_exchange"]
  },
  "capabilities_digest_blake3": "<hex-32B>"
}
```
- **Local Zero-Config Discovery:** Daemons drop a mode-`0600` descriptor file in `$XDG_RUNTIME_DIR/zep/services.d/<name>.json` (`unix_socket`, `pid`, `noise_static_pubkey`, `capabilities_digest_blake3`). Any local `ZepHost` discovers all running ZEP services automatically!
- **Remote Auth Exchange:** A user authenticates once (OAuth 2.1 PKCE or owner key) at `/zep/token` and receives a short-lived, scope-attenuated **`zep-cap` Ed25519 token** — after that, 100% of traffic runs over `Noise_IK` E2EE + `zep+quic://` or `zep+wss://`!

### 3.5 Pillar E — Production Multi-Worker Daemon (`zepd`) & CLI Ecosystem
Replace prototype benchmark workers with a real production daemon binary **`zepd`**:
- **Multi-Transport Listener:** Serves `zep+shm://` (local), `zep+quic://` (remote UDP/0-RTT), and `zep+wss://` (Cloudflare Tunnel / HTTPS proxy) simultaneously from a single `< 5 MiB` idle Rust binary.
- **Process-Isolated Worker Pool:** Supervises sandboxed capability workers (e.g. `pc-control`, `git`, `browser`, `sql`) with `pidfd_open` / `kqueue` crash detection, automatic WAL recovery, and per-worker Ed25519 capability boundaries.
- **Complete `zep` CLI:**
  - `zep daemon start|stop|status` (manage `zepd`)
  - `zep discover [--url https://... | --local]` (inspect local or remote `/.well-known/zep.json`)
  - `zep call <cap> [args...]` (invoke any capability from terminal with `BLAKE3` pinning)
  - `zep chat --provider gemini|claude|openai|ollama` (interactive native ZEP agent harness — **ZERO MCP!**)
  - `zep mint-token` / `zep attenuate-token` (offline Ed25519 capability delegation)
  - `zep bench` (reproducible head-to-head benchmark suite)
  - `zep conformance --target <uri>` (certify any ZEP server in any language)

### 3.6 Pillar F — True Cross-Platform Portability (Linux + macOS + Windows + BSD/Unix)
- **`zep-bridge/src/pc_jobs.rs`:** Automatic Unix shell detection (`bash` if present in `PATH`, otherwise POSIX `/bin/sh`) so OpenBSD, FreeBSD, NetBSD, and Alpine Linux work out of the box with zero extra installs.
- **`zep-shm`:** Keep Linux `memfd` + `F_SEAL_WRITE` + `eventfd` + `pidfd_open`, add POSIX `shm_open` local fast-path for macOS/FreeBSD, and retain zero-`unsafe` loopback fallback for Windows/other OSes.
- **`zep-net`:** Feature-flag `rustls` crypto provider (`ring` default, optional pure-Rust fallback) for maximum portability on exotic architectures and OpenBSD.

---

## 4. Target Workspace Architecture (`ZEP v4.0`)

```text
ZEP-Protocol/
├── spec/
│   ├── SPEC.md                    # Normative ZEP v4.0 spec (Canonical Binary Wire + Opcodes 0x01-0x13)
│   ├── CONFORMANCE.md             # 16-point conformance checklist
│   └── vectors/                   # Official language-neutral golden binary test vectors
├── crates/
│   ├── zep-wire/                  # 32B header, opcodes 0x01-0x13, ZEP-Canon codec + optional rkyv, MediaType
│   ├── zep-sec/                   # Noise_IK/XX, Ed25519 zep-cap, BLAKE3 pinning, Approval signatures
│   ├── zep-shm/                   # Linux memfd+F_SEAL_WRITE+pidfd, POSIX shm_open, portable fallback
│   ├── zep-core/                  # Strict FSM, FlowControl, PriorityScheduler, WAL, DAG, Subscriptions
│   ├── zep-net/                   # ZepTransport + zep+quic:// (0-RTT) + zep+wss:// + /.well-known/zep.json
│   ├── zep-llm/                   # Native Gemini / Claude / OpenAI / Ollama projection & AgentLoop (ZERO MCP!)
│   ├── zep-daemon/                # `zepd` production multi-transport router & worker supervisor
│   ├── zep-ffi/                   # `libzep` C-ABI + `zep.h` for Python / TypeScript / Go / C++ SDKs
│   ├── zep-bridge/                # Optional Day-1 MCP/UTCP interop bridge + 13 native PC-Control tools
│   ├── zep-cli/                   # `zep` CLI (daemon, discover, call, chat, mint-token, bench, conformance)
│   └── zep-bench/                 # Reproducible MCP (Node/Rust) vs UTCP vs ZEP (SHM/QUIC/WSS) benchmarks
└── sdks/
    ├── python/                    # Thin Python SDK over libzep (`pip install zep-protocol`)
    └── typescript/                # Thin TypeScript/Node SDK over libzep (`@zep-protocol/sdk`)
```

---

## 5. Phased Execution Roadmap for ZEP v4.0

| Phase | Deliverables | Hard Exit Criteria (Must Prove in Tests/Benchmarks) |
| :---: | :--- | :--- |
| **v4.1 — Canonical Wire + Multimodal + New Opcodes** | `ZEP-Canon` language-neutral codec + `spec/vectors/*.bin`, `MediaType` typed `ContentPart`, opcodes `0x0F`–`0x13` (`PROGRESS`, `SUBSCRIBE`, `EVENT`, `APPROVAL_REQ/RESP`), POSIX `/bin/sh` fallback. | 100% golden vector round-trip tests; forged/mutated `APPROVAL_RESP` rejected; 1.2M+ fuzz inputs with 0 panics. |
| **v4.2 — Native LLM Engine (`zep-llm`) & Zero-MCP Harness** | `zep-llm` projections for Gemini, Claude, and OpenAI/Ollama + automatic Direct/Progressive budget switcher + multimodal PNG/PDF pass-through + working `zep chat --provider gemini\|openai\|ollama`. | Automated mock + live integration tests proving Gemini/Claude/OpenAI function-calling works natively against ZEP PC-Control with **zero MCP** and **> 85% token reduction** at 50 tools. |
| **v4.3 — Discovery & Production Daemon (`zepd`)** | `/.well-known/zep.json`, `$XDG_RUNTIME_DIR/zep/services.d/`, `zepd` serving `zep+shm://` + `zep+quic://` + `zep+wss://` concurrently, OAuth/grant → `zep-cap` token exchange. | Live end-to-end test: `zepd` starts with `< 5 MiB` idle RSS, auto-discovered locally and via `/.well-known/zep.json`, survives worker `SIGKILL` with WAL `RESUME`. |
| **v4.4 — Polyglot FFI (`zep-ffi`) + Python/TS SDKs + Conformance** | `libzep` C-ABI + `zep.h`, working Python & TypeScript SDKs passing golden vectors, standalone `zep conformance` runner, 3-OS GitHub CI + `v4.0.0` release. | Python & Node.js clients execute native ZEP `EXEC`, `EXEC_DAG`, `BLAKE3` pin verification, and `Noise_IK` E2EE against `zepd` in CI (Linux/macOS/Windows) with 0 warnings. |

---

## 6. Honest Tradeoffs & Engineering Reality

1. **No Magic Around Closed Web Apps:** Neither MCP, UTCP, nor ZEP can force Google's Gemini Web UI or Anthropic's Claude Web UI to speak a new protocol natively until those vendors adopt it. What ZEP v4.0 guarantees is:
   - **100% Native, Zero-MCP Execution** in **your own harness**, **any API-based agent** (Gemini API, Claude API, OpenAI API, Ollama), and **any open-source harness** that imports `zep-llm` / `libzep`.
   - **Zero-Loss Adoption Path** for closed third-party apps via optional `zep-bridge`.
2. **Why `ZEP-Canon` Matters More Than `rkyv` Alone:** An open protocol cannot depend on a single Rust crate's memory layout. Making `ZEP-Canon` the normative cross-language wire format while keeping `rkyv` as an optional Rust-to-Rust local fast-path eliminates vendor/language lock-in forever.
3. **Real Bottleneck Discipline:** On remote internet calls, LLM inference latency (300 ms–3 s) still dominates single-call transport time. ZEP wins decisively on the 4 bottlenecks that actually cost money and seconds in production: **90% fewer catalog tokens**, **server-side `EXEC_DAG` (1 LLM turn instead of 5)**, **zero-Base64 multimodal transfers**, and **cryptographic security (`Noise_IK` + `Ed25519` + `BLAKE3` + signed `APPROVAL`)**.
