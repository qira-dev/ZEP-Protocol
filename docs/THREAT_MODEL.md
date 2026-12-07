# ZEP — Threat Model & Honest Engineering Tradeoffs

No protocol is "unbeatable" by marketing claims alone. This document records the **real attack vectors** and **practical tradeoffs** ZEP must explicitly handle in code.

---

## 1. Security Threat Model

| # | Threat | How It Happens | ZEP Mitigation |
| :---: | :--- | :--- | :--- |
| **T1** | **SHM Double-Fetch / TOCTOU** | A compromised peer modifies frame bytes in shared memory *after* the receiver checks `payload_len` or validates fields, causing out-of-bounds reads or logic bypass. | Always copy the 32-byte header into private stack memory first; verify `crc32c` and bounds; copy untrusted variable payloads into private heap memory (or require `F_SEAL_WRITE` on separate immutable `memfd` slabs) before parsing. |
| **T2** | **Tool Poisoning & Rug Pulls** | A malicious/compromised remote tool silently changes its description to inject hidden instructions into the LLM after initial approval. | Every capability is pinned by `BLAKE3(canonical_schema)`. Any drift causes `ERR_SCHEMA_DRIFT` and blocks execution until the owner explicitly re-approves. |
| **T3** | **Scope Escalation / Stolen Token** | A leaked bearer token grants unrestricted access to all tools across the host. | Ed25519 attenuated capability tokens restrict exact tool IDs, path prefixes, max timeouts, and expiry; subagents receive strictly narrower tokens. |
| **T4** | **Ring / Memory Exhaustion (DoS)** | A buggy or hostile peer floods `DATA` frames faster than the consumer reads, causing OOM. | Per-stream and connection-level credit flow control (`WINDOW_UPDATE`); exceeding credits immediately closes the offending stream/session (`ERR_FLOW_CONTROL`). |
| **T5** | **Cross-Session SHM Snooping** | Two clients sharing one memory segment could read each other's secrets or payloads. | Strictly **one isolated `memfd` ring pair per authenticated session**, never a global shared ring; UDS checked via `SO_PEERCRED` (`mode 0600`). |
| **T6** | **Mid-Write Crash / Deadlock** | A worker crashes with `SIGKILL` halfway through writing a frame, leaving locks held or corrupted ring state. | Lock-free SPSC ring (no cross-process mutex to deadlock), `Release`-ordered `head` update only after full frame write, `header_crc32c` validation, and kernel `pidfd_open` instant crash notification. |
| **T7** | **Replay & Network MITM** | An attacker on the wire intercepts or replays an `EXEC` frame to re-run a destructive command. | Mandatory strict TLS 1.3 + `Noise_IK`/`Noise_XX` E2EE (`X25519` + `ChaCha20-Poly1305`), strictly monotonic TX/RX `(epoch, seq)` bound into AEAD nonce/AD, and content-hash-keyed `idempotency_key` tracking. |
| **T8** | **Stolen Bearer Capability Token** | A leaked `zep-cap` token is replayed by another client or hijacked connection. | Mandatory **`ZPOP` Proof-of-Possession** in `Opcode::Auth`: the holder signs `(handshake_hash \|\| token_id)` with its Ed25519 subject key (`verify_strict` + `!is_weak()`), cryptographically binding the token to the active Noise session. |
| **T9** | **QUIC 0-RTT Handshake Replay** | A network observer replays TLS 1.3 0-RTT packets containing `Opcode::Hello` to execute a side-effecting request twice. | 0-RTT is **disabled by default**; when explicitly enabled (`--enable-0rtt`), `NoiseIkStrikeRegister` records every 32-byte initiator ephemeral key and rejects replays with `ReplayDetected(15)`. |
| **T10** | **Approval Replay & `$PREV` TOCTOU** | An attacker replays an old approval across sessions/servers, or pipes an untrusted step output via `$PREV` into a sensitive step after pre-expansion approval. | **`ZEP-APPROVAL-V2`** binds `(server_id, handshake_hash, CSPRNG approval_id, cap_id, args_blake3, blake3(summary), approved, expires)`, tracks consumed IDs per session (single-use), and evaluates approval gates strictly on **post-`$PREV`-expanded** argument bytes. |
| **T11** | **HTTP Smuggling, SSRF & Sandbox Escape** | Oversized headers/bodies, duplicate `Content-Length`, `file://` discovery SSRF, symlink swaps, or Windows/POSIX path tricks (`\..`, NTFS ADS, reserved device names) bypass worker confinement. | Bounded HTTP parser (`16 KiB` headers / `64 KiB` body / `10s` timeout / `400`/`413`/`431`), loopback-only brute-force-limited `/zep/token` with root-prefix confinement, `http(s)`-only SDK URL guards, symlink-refusing atomic writes, and cross-platform POSIX + Windows path canonicalization. |

---

## 2. Honest Engineering Tradeoffs (What ZEP Does *Not* Magically Eliminate)

1. **LLM Inference Still Dominates End-to-End Chat Time:**
   - Moving local tool transport from 5 ms (HTTP) to 5 µs (SHM) saves ~5 ms per call. For a single tool call in a 2-second LLM reply, humans won't notice 5 ms — **where ZEP truly wins** is:
     - **High-frequency agent loops / swarms / robotics / local pipelines** (hundreds of calls per second),
     - **Multi-megabyte binary transfers** (screenshots, PDFs, audio, embeddings without Base64+JSON bloat),
     - **Token & round-trip savings** via `CAP_INDEX` + `EXEC_DAG` (cutting 10 LLM turns down to 1–2 turns saves *seconds* and *dollars*).
2. **SHM IPC Is Local-Only:**
   - Shared memory cannot cross the internet. That is why **Pillar 2** mandates the exact same 32-byte wire format over **QUIC / TLS WebSocket** for remote peers.
3. **Ecosystem Adoption Reality:**
   - Claude Web, ChatGPT, and Gemini Web currently speak MCP (not ZEP). Without **`zep-bridge`** (Phase 6), external commercial web models could not connect directly. Including `zep-bridge` from the start guarantees immediate real-world usability while building native ZEP clients/agents.
4. **Unsafe Code Containment:**
   - Rust's memory safety cannot automatically verify raw `mmap` shared memory written by another OS process or raw C pointers crossing an `extern "C"` ABI. Therefore, all `unsafe` code is strictly isolated inside three audited boundary crates (`zep-shm` for OS SHM/memfd syscalls, `zep-ffi` for the `libzep` C-ABI, and `zep-bench` for the Linux benchmark harness), while all wire parsing, crypto, FSM, network, bridge, daemon, LLM, and CLI crates enforce `#![forbid(unsafe_code)]`.
