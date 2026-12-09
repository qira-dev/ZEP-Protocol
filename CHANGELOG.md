# Changelog

All notable changes to **ZEP (Zero-copy Execution Protocol)** are documented in this file.

## [7.0.1] — 2026-12-09

### Full Adversarial Audit Hardening (`F-01`..`F-34`)
- **Cryptography & Wire Security:**
  - Rejected reserved Noise `REKEY_MAX_NONCE` (`epoch = 0, seq = u64::MAX`) in `CipherState` explicit-nonce encrypt/decrypt (`zep-sec`, `F-01`).
  - Removed plaintext downgrade helper `decrypt_or_plain` from `ZepClient`; all post-`HELLO` frames unconditionally require `NoiseSession::decrypt_frame` (`zep-net`, `F-02`).
  - Upgraded hybrid `Noise_IK` (`new_hybrid_ik_initiator`/`responder`) to reject all-zero `pq_shared_secret` (`InvalidDhKey`) and follow Noise §9.2 `MixKeyAndHash` 3-output BLAKE3 HKDF (`zep-sec`, `F-32`).
  - Wired `HelloCapabilitiesPayload` capability + `CipherSuite` negotiation live into `ZepClient` and `zepd` `HELLO` handshakes (`F-24`, `F-29`), and aligned unknown critical TLV rejection (`0x8000`) to `ErrorCode::UnsupportedVersion` (`F-28`).
  - Capped Zstd decoder window (`window_log_max(24)`, 16 MiB) to prevent large-window memory DoS (`F-11`), and moved Zstd compression per-chunk inside `send_result_maybe_streamed` so large streamed `DATA` results decompress cleanly (`F-09`).
- **Daemon, WAL, Policy & Operations Hardening:**
  - Persisted 32-byte `owner_pubkey` inside `JobWal` `ZWL2` headers with fail-closed `RESUME` owner enforcement across restarts, and fixed `EXEC_DAG` WAL owner attribution (`F-03`).
  - Hardened `PolicyEngine` with lexical path normalization (collapsing `//` and `/./`, stripping `\\?\`, case-folding on macOS/Windows, fail-closed `Deny` on `..` and NUL) (`F-04`).
  - Fixed `CircuitBreaker` `HalfOpen` probe latching by adding probe timeout recovery, moving `cb.allow()` immediately before worker execution, and wiring `record_success`/`record_failure` into `EXEC_DAG` (`F-07`).
  - Resumed `AuditLogger` BLAKE3 hash chain from the last persisted `entry_hash` on restart, serialized record+append under one lock (`F-08`), switched canonical hashing to length-prefixed `ZEP-AUDIT-V2`, and escaped `< 0x20` control bytes as `\u00XX` (`F-13`).
  - Gated `NoiseIkStrikeRegister` insertion on AEAD-authenticated Msg 1 via read-only `contains()` pre-check to block unauthenticated FIFO flood eviction (`F-12`).
  - Added idle-tenant eviction & bounded cap to `TenantQuotaTracker` (`F-14`), enforced monotonic peer stream IDs and `streams.on_recv` errors in `StreamTable` / `zepd` (`F-19`), wrapped HTTP control-plane body collection in `HTTP_READ_TIMEOUT`, and fixed `TokenFailLimiter` to prune expired entries instead of clearing all IPs (`F-34`).
  - Hardened `KeyRing` with fd-level `O_NOFOLLOW` + `fstat` mode checks and `Zeroizing` key/KDF buffers (`F-17`), and marked `PosixShmSegment::as_slice` `unsafe` (`F-15`).
- **CLI, Bridge, LLM, FFI & Polyglot SDKs:**
  - Hardened `zep service` against Linux `systemd` (`\r`/`\n`/`%`) and Windows `install-service.cmd` batch metacharacter injection (`F-05`, `F-06`), added symlink overwrite guard and `u32::try_from` audit trace check (`F-22`), and persisted ephemeral `ZEP_OWNER_GRANT` to a mode-`0600` runtime file in `zep daemon` (`F-25`).
  - Fixed Windows overwrite in `PcNativeWorker::write_atomic_no_symlink` (`F-16`) and routed `exec_sys("rules")` & `walk_grep` through `read_file_nofollow` (`F-20`).
  - Added `$STEP[i]` support to `zep-core::DagRunner` and `zep-llm`, wired `exec_dag_with_approval` for remote DAGs (`F-10`), and wrapped `is_untrusted` tool outputs with `<zep_untrusted_tool_output>` taint boundaries (`F-31`).
  - Guarded `zep-ffi` raw slices against `len > isize::MAX` and volatile-wiped secret key buffers (`F-21`).
  - Disabled HTTP redirects in Python SDK discovery/token calls (`F-18`), switched Python `@zep_tool` from SHA-256 to BLAKE3 (`schema_blake3`, `F-26`), added `permissions: { contents: read }` to `.github/workflows/ci.yml` (`F-23`), and synchronized `spec/SPEC.md` (`F-27`, `F-29`, `F-30`, `F-32`, `F-33`).

## [6.0.0] — 2026-12-08

### Phase 2–4 Hardening, Enterprise Operations, 3-OS Sandboxing & Post-Quantum Readiness
- **Fallible `ZEP-Canon` strings (`q03`):** `PROGRESS`, `SUBSCRIBE`, `EVENT`, `APPROVAL_REQ`, `CAP_INDEX`, and `ERROR` encoders now reject strings above 65,535 UTF-8 bytes instead of silently truncating (which could alter a resource URI or split a codepoint). Rust exposes `try_encode_canon`/`try_encode`; Python raises `ZepWireError(PAYLOAD_TOO_LARGE)`; TypeScript throws `RangeError`. Golden vectors and the 65,535-byte boundary are covered in all three languages.
- **Priority scheduler aging:** `PriorityScheduler` keeps `Control` (`CANCEL`/`CLOSE`/`HEARTBEAT`) strictly preemptive and promotes any `Interactive`/`ToolCall`/`BulkStream` frame that has waited `SCHEDULER_AGING_TICKS` (256) enqueue ticks, so data lanes cannot starve one another while control latency stays bounded.
- **Crash-recovery re-auth:** `SessionFsm` now requires a fresh `AUTH` in `Recovering`; `RESUME` is rejected until re-authentication succeeds.
- **Discovery hygiene:** `discover_local_services` prunes descriptors whose PID is dead (Linux `/proc`, macOS `kill -0`, Windows `tasklist`) and removes the stale file.
- **Error hygiene:** an over-long `ErrorPayload` diagnostic is replaced by an explicit `PayloadTooLarge` frame rather than a truncated message.
- **WAL durability & GC:** macOS writes use `F_FULLFSYNC`; completed WALs older than `WAL_RETENTION` (7 days) are garbage-collected on open, with completed-job eviction above `MAX_WAL_JOBS`. Active jobs are never removed.
- **`pc_grep` DoS bounds:** regex compilation is capped (`size_limit`/`dfa_size_limit` 10 MiB) and traversal carries a 64 MiB scan budget in addition to the 100-match, depth-12, 2 MiB-per-file caps.
- **macOS APFS NFC normalization:** `normalize_safe_path` normalizes user-supplied paths to NFC on macOS so canonically-equivalent spellings cannot dodge `path_prefixes` authorization.
- **Supply chain & advisories:** every GitHub Actions `uses:` is pinned to a full commit SHA; a RustSec `audit-check` job now gates CI; `serde_json` bumped to `1.0.157` to clear RUSTSEC-2026-0649/0650.
- **CLI diagnostics:** added `zep doctor` (registry permissions/symlink checks, live-service and transport reachability probes) and `zep inspect` (local or remote capability index with schema pins).
- **Zstd payload compression (`flags::COMPRESSED_ZSTD`):** `zepd --enable-zstd` compresses large `RESULT` payloads before AEAD; receivers decrypt first and inflate under a hard 16 MiB cap (`MAX_DECOMPRESSED_BYTES`) that rejects zip bombs with `PayloadTooLarge`. Supported end-to-end by `ZepClient` and covered by roundtrip/bomb unit tests plus a live QUIC/WSS/SHM e2e.
- **`EXEC_DAG` `$STEP[i]`:** DAG steps may reference the output of any earlier step in the same execution (`$STEP[0]`…), alongside `$PREV`; expansion is bounded by `MAX_FRAME_PAYLOAD`, and unknown/malformed indices fail with `DecodeError`. Covered by daemon unit tests and a live three-step DAG e2e.
- **MCP wrapping:** `zep wrap-mcp` is an alias for the existing stdio MCP server bridge (`zep mcp-bridge`).
- **Wire/API completion (Phase 4):** `CAP_INDEX` accepts an optional `CapIndexQuery` (`offset`, `limit`, case-insensitive `filter` over name/tags; default page 256, hard page cap 4096) and `ZepClient::cap_index_page` consumes it. `ContentPart`'s former reserved byte is now a taint flag (`is_untrusted`, values 0/1; 2+ rejected) across Rust/Python/TS. Capabilities advertise a `read-only` tag for side-effect-free, retry-safe operations.
- **RFC 8785 JCS schema pinning:** `CapRegistry::register` canonicalizes JSON schemas (serde_jcs) before `BLAKE3`, so key order/whitespace cannot shift pins; `CAP_SCHEMA` serves the canonical bytes. Python/TypeScript SDKs ship matching canonicalizers (integer schemas) validated by the shared `spec/vectors/jcs_input.json` → `jcs_canon.bin` golden vector.
- **Phase 3 completion:** `zep service install|start|stop|uninstall` renders platform supervisors (systemd user unit, launchd plist, Windows SCM `.cmd`; `--print` for dry runs); `zep trace` decodes captured 32-byte frame headers; large canon `RESULT` payloads stream as adaptive 64–256 KiB `DATA` frames (final `END_STREAM`) and `ZepClient` reassembles them under a 16 MiB cap; non-Linux `PidMonitor` now probes liveness via `kill(pid,0)` / `OpenProcess`+`WaitForSingleObject`.
- **CI hardening:** added `cargo-deny` (advisories/licenses/bans/sources, `deny.toml`), scoped **Miri** (wire header/canon tests; `rkyv`/zstd excluded as not interpretable), and nightly **cargo-fuzz** smoke targets (`frame_header`, `canon_payloads`). All crates now declare `license.workspace`.
- **Dual-key rotation & keystore (Phase 4):** `zep_sec::KeyRing` stores an active Ed25519 root plus an optional previous key, written atomically as a strict `ZEP-KEYRING-V1` file with `0600`/`0700` permissions (loads reject symlinks and loose modes). `verify_chain_any` / `verify_auth_with_pop_any` accept either root during the overlap window. New CLI `zep rotate-keys|revoke-key|key-info --keystore <path>` and `zepd --keystore` wire it into token minting and `Opcode::Auth`; a regression test proves old-root tokens verify only until `revoke-key`.
- **Phase 4A–4F (`v5.0.0` Enterprise, Operations, Sandboxing & Post-Quantum Readiness):**
  - **Wire & Core (`zep-wire`, `zep-core`, `zep-sec`):** Added `HelloCapabilitiesPayload` (`hello_caps`, `CipherSuite`, `negotiate`), critical-bit `validate_tlv_extensions`, HTTP/2-style `StreamTable` FSM (`MAX_CONCURRENT_STREAMS = 1024`, idempotent `cancel`, `begin_drain`), `CircuitBreaker`, `TenantQuotaTracker`, BLAKE3 hash-chained `AuditLogger`, pluggable `JobStore` trait (`JobWal` + `InMemoryJobStore`), `DagPartialFailure` / `DagRunner::execute_detailed`, and zero-dep `ZEP-POLICY-V1` `PolicyEngine`.
  - **Daemon & Enterprise Auth (`zep-sec`, `zep-daemon`):** Wired `--policy`, `--audit-log`, `CircuitBreaker`, `TenantQuotaTracker`, and `StreamTable` live into `zepd`. Added passphrase-encrypted `KeyRing` (`ZEP-KEYRING-ENC-V1`, stretched salted BLAKE3 KDF + ChaCha20-Poly1305 AEAD), multi-issuer `TrustBundle` with capability ceilings, pluggable `ApprovalBroker` (`LocalKeyApprovalBroker`, `DenyAllApprovalBroker`), federated `DaemonConfig::trusted_issuers`, and `grant_type: "oidc_bearer"` on `POST /zep/token`.
  - **3-OS Service & Sandboxing (`zep-cli`, `zep-bridge`):** Added cross-OS `zep service render|install --os <linux|macos|windows>` generating hardened `systemd` (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `RestrictSUIDSGID=yes`, `UMask=0077`), macOS `launchd` plist, and Windows SCM `sc.exe` failure-recovery scripts; hardened `PcNativeWorker` file opens with zero-`unsafe` `O_NOFOLLOW` symlink-TOCTOU protection and bounded `Read::take`.
  - **PQ Hybrid, Audit Trace & Polyglot SDKs (`zep-sec`, `zep-cli`, Python, TS):** Added post-quantum hybrid `NoiseHandshake::new_hybrid_ik_initiator` / `new_hybrid_ik_responder` (`Noise_IKpsk0_25519+MLKEM768_ChaChaPoly_BLAKE3`), `zep trace --audit <audit.jsonl>` BLAKE3 hash-chain verifier, Python `@zep_tool` decorator + `ZepToolRegistry`, TypeScript `defineZepTool(...)`, and full chaos/resilience tests (`chaos_resilience.rs`).

## [5.0.0] — 2026-12-07

### Security Hardening, Cryptographic Upgrades & Full Remote E2E Parity
- **Cryptographic Upgrades (`zep-sec`):**
  - Upgraded `ed25519-dalek` & `x25519-dalek` to `3.0` (`curve25519-dalek 5.1.0`), eliminating `RUSTSEC-2026-0620` (`cargo audit`: 0 vulnerabilities across 173 dependencies).
  - Enforced strict Ed25519 verification (`verify_strict` + `!vk.is_weak()`) across all token, manifest, PoP, and approval verifiers.
  - Added mandatory **`ZPOP` Proof-of-Possession** on `Opcode::Auth`, cryptographically binding `zep-cap` tokens to the active Noise `handshake_hash` against stolen bearer-token replay.
  - Upgraded Human-in-the-Loop approvals to single-use session-bound **`ZEP-APPROVAL-V2`** binding `(server_id, handshake_hash, approval_id, cap_id, args_blake3, blake3(summary), approved, expires)`.
  - Enforced strictly monotonic `(epoch, seq)` nonces on both TX and RX in `NoiseSession`, `Zeroizing` key temps, and atomic handshake rollback on error.
  - Added cross-platform POSIX + Windows (`C:\...`, `\\?\C:\...`, NTFS ADS, reserved device name) canonical path enforcement.
- **Wire, Memory Safety & Core Engine Hardening (`zep-wire`, `zep-shm`, `zep-core`, `zep-bridge`):**
  - Added `flags::TYPED_RESULT (0x80)`, mutual exclusion of `SLAB` with `E2EE`/`COMPRESSED_ZSTD`, UTF-8 char-boundary truncation, remaining-byte bounds checks, constant-time `SlabDescriptor::verify`, `TlvExtension`, and unified the locked `MAX_CAP_INDEX_ENTRIES = 4096` ceiling across the Rust implementation, `spec/SPEC.md`, Python, and TypeScript.
  - Eliminated `RingMeta` aliasing UB via atomics, hardened `recv_fds`/`send_fds` (`MSG_CTRUNC`, `MSG_NOSIGNAL`), enforced `F_GET_SEALS` & power-of-2 bounds on `ShmRing::attach`, fixed wrap deadlock, split `ShmSender`/`ShmReceiver`, hardened POSIX SHM with CSPRNG names and `fstat` anti-SIGBUS validation (including Apple Silicon 16 KiB pages), and added CSPRNG portable rendezvous tokens.
  - Hardened `JobWal` with `fsync` & collision-safe ID recovery, capped `$PREV` expansion, keyed DAG dedup by content hash + post-`$PREV` approval gating, and bounded `FlowController`, `PriorityScheduler` (with lower-priority shedding so `Control` never starves), and `SubscriptionBroker`.
  - Scrubbed hardcoded filenames from `pc_guard` (OPSEC), hardened secret-dir & shell guards, made 5-job reservation atomic with per-owner isolation, added symlink-refusing atomic writes, and enforced bounded shell/PDF timeouts.
- **Standalone Daemon & Strict TLS 1.3 Transport (`zep-net`, `zep-daemon`):**
  - Enforced strict **TLS 1.3-only** across QUIC, WSS, and HTTPS discovery, added `NoiseIkStrikeRegister` 0-RTT anti-replay, non-HoL per-connection handshake tasks with timeouts, WAN/IPv6 client bind, split `ShmTransport` TX/RX locks, private `0700`/`0600` local discovery, and Ed25519-signed `ZepDiscoveryManifest`.
  - Hardened `zepd`: removed hardcoded dev grant fallback (ephemeral CSPRNG grants are persisted to a private `0600` file and only the path is printed), refuses non-loopback `--http` binds without `--allow-remote-token-exchange`, replaced the hand-rolled HTTP parser with a minimal **`hyper 1.x`** HTTP/1.1 server (10 s header timeout, 16 KiB header cap, 64 KiB body cap, `Semaphore(256)` across HTTP/QUIC/WSS), enforced loopback-only rate-limited `POST /zep/token` with root-prefix confinement, Linux `0600`+`SO_PEERCRED` `zep+shm://` listener, full `zep-cap` enforcement across all opcodes, `spawn_blocking` worker isolation, wired `Heartbeat`/`WindowUpdate`/`Data`/`Cancel`/`Resume(WAL)`/disconnect cleanup, and added `--write-cert`.
- **Unified Remote Client, CLI, LLM, FFI & Polyglot SDKs (`zep-net`, `zep-cli`, `zep-llm`, `zep-ffi`, Python, TS, C11):**
  - Added unified `zep_net::ZepClient` (`zep+quic://`, `zep+wss://`, Linux `zep+shm://`) + TLS 1.3 HTTPS `fetch_well_known` / `exchange_token_http`.
  - Wired remote `zep discover --url https://...`, `zep call --url ...`, `zep chat --url ...` (`ZepAgentLoop::with_remote_client`), offline `zep attenuate-token`, and live 8-point `zep conformance --target ...`.
  - Hardened `zep-llm` with fail-closed approval gating, parallel tool-result batching for Anthropic & Gemini, OpenAI image follow-up messages, Anthropic MIME whitelist, recursive Gemini schema normalization, redacted `Debug`, IPv6/timeouts/size caps, Ollama inline args, and value-level `$PREV` substitution.
  - Hardened `zep-ffi` with `Box<[u8]>` allocator-sound buffers and `catch_unwind`, exposed `ZepClientHandle` + `zep_generate_keypair` in `libzep`/`zep.h`, added Python `ZepRemoteClient` (verified live over QUIC & WSS), expanded Python/TS codecs & SSRF guards, protected `*.bin` in `.gitattributes`, and enabled C11 ASAN+UBSAN in Linux CI.

## [4.0.0] — 2026-12-06

### Added & Upgraded (Complete Standalone MCP & UTCP Replacement — Stages v4.1–v4.4)
- **Stage v4.1 — Language-Neutral Wire, Multimodal Types, Approvals, Pub/Sub & Universal OS SHM:**
  - **`ZEP-Canon` Cross-Language Codec (`zep-wire`):** Added `flags::CODEC_CANON (0x40)` and deterministic little-endian binary encoders/decoders across all core & v4 payloads (`CapIndexPayload`, `CapSchemaResponse`, `ExecRequest`, `ExecDagRequest`, `ResultPayload`, `TypedResultPayload`, `ProgressPayload`, `SubscribePayload`, `EventPayload`, `ApprovalReqPayload`, `ApprovalRespPayload`) plus 1.2M fuzz coverage.
  - **5 New Opcodes & Multimodal `MediaType`:** Added `PROGRESS (0x0F)`, `SUBSCRIBE (0x10)`, `EVENT (0x11)`, `APPROVAL_REQ (0x12)`, `APPROVAL_RESP (0x13)`, `ErrorCode::ApprovalDenied (20)`, `ErrorCode::ApprovalRequired (21)`, and typed `MediaType` (`UTF-8`, `JSON`, `PNG`, `JPEG`, `WEBP`, `PDF`, `WAV`, `OctetStream`, `ArrowIpc`, `MarkdownSkill`) with magic-byte detection in `PcNativeWorker::execute_typed`.
  - **Cryptographic Human-in-the-Loop Approval (`zep-sec`):** Added Ed25519 `sign_approval` / `verify_approval` binding `(approval_id, cap_id, args_blake3, approved, expires_at_unix)`.
  - **Live Resource Pub/Sub (`zep-core`):** Added `SubscriptionBroker` supporting exact, prefix (`/*`), and wildcard (`*`) subscriptions with monotonic revisions and updated the exhaustive 19-opcode `SessionFsm`.
  - **Universal Unix SHM & Minimal BSD/Alpine Shell Fallback (`zep-shm`, `zep-bridge`):** Added cross-Unix `PosixShmSegment` (`shm_open` + `ftruncate` + `mmap` respecting macOS 31-byte `PSHMNAMLEN`) and automatic `bash` → `/bin/sh -c` fallback.
- **Stage v4.2 — Zero-MCP Direct LLM Drivers (`zep-llm`):**
  - Built `#![forbid(unsafe_code)]` direct HTTPS/HTTP LLM drivers for **Gemini**, **Anthropic Claude**, **OpenAI**, and **Ollama/vLLM** (`LiveProviderDriver` over `tokio-rustls` + `webpki-roots`).
  - Added `ProviderProjection` with automatic Direct-vs-Progressive disclosure (`>85%` token savings at 50 tools) and native multimodal mapping (`inlineData`, `image`/`document`, `image_url`).
  - Built `ZepAgentLoop` with mandatory `BLAKE3` pinning and Ed25519 Human-in-the-Loop approval gating on sensitive PC capabilities.
- **Stage v4.3 — Standalone Multi-Transport Daemon (`zepd`) & Standard Discovery (`zep-net`, `zep-daemon`):**
  - Added `GET /.well-known/zep.json` (`ZepDiscoveryManifest`), local zero-config registry (`$XDG_RUNTIME_DIR/zep/services.d/*.json`), and `POST /zep/token` grant-to-`zep-cap` exchange.
  - Built `zepd` serving HTTP discovery, `zep+quic://` (TLS 1.3 + 0-RTT), and `zep+wss://` concurrently with full E2EE, `EXEC_DAG`, Pub/Sub, and cryptographic Approval enforcement.
- **Stage v4.4 — Polyglot SDKs, C-ABI (`libzep`), Golden Vectors & 16-Point Conformance CLI:**
  - Committed **13 normative Golden Binary Test Vectors** (`spec/vectors/*.bin`) verified byte-for-byte in **Rust**, **Python**, **TypeScript/Node.js**, and **C11**.
  - Added `crates/zep-ffi` (`libzep.{so,dylib}` / `zep.dll` + `include/zep.h` + `examples/smoke.c`).
  - Added official zero-dependency **Python SDK** (`sdks/python/` — pure `ZEP-Canon` + `ctypes` `libzep` bindings) and **TypeScript/Node.js SDK** (`sdks/typescript/` — ES module + `.d.ts` + `/.well-known/zep.json` discovery client).
  - Upgraded `zep` CLI with `conformance` (16/16 live normative checks), `daemon`, `discover`, `call`, and `chat`.

## [3.1.0] — 2026-12-06

### Added & Upgraded (Complete 6-Phase Roadmap Alignment)
- **Phase 1 (`zep-wire`, `zep-core`):** Migrated structured binary payloads (`CAP_INDEX`, `CAP_SCHEMA`, `EXEC`, `EXEC_DAG`, `RESULT`) to `rkyv` 0.8 + `bytecheck` validated zero-copy archives (`view()` / `decode()`), expanded fuzz coverage to **1,200,000** random & mutated byte inputs (zero panics), and added exhaustive FSM transition-matrix coverage across all states and opcodes.
- **Phase 2 (`zep-shm`, `zep-wire`):** Implemented `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` immutable `SealedSlab` / `SealedSlabView` + `SlabDescriptor` (`flags::SLAB`) for zero-copy TOCTOU-proof multi-MiB transfers, verified **100,000** cross-process SHM ping-pong frames with zero drops/tears, and verified **> 1 GiB/s** 1 MiB slab throughput.
- **Phase 5 (`zep-net`):** Enabled true TLS 1.3 **QUIC 0-RTT reconnect** (`QuicClientEndpoint::connect_0rtt`, server `max_early_data_size`, `Connecting::into_0rtt()`) verified end-to-end by `quic_0rtt_reconnect_executes_full_zep_suite`.
- **Phase 6 (`zep-bridge`, `zep-cli`, `zep-bench`):**
  - Ported all **13 `PC Control` tools** (`pc_read`, `pc_write`, `pc_edit`, `pc_list`, `pc_grep`, `pc_shell`, `pc_job_start`, `pc_job_status`, `pc_job_logs`, `pc_job_input`, `pc_job_kill`, `pc_sys`, `pc_projects`) plus `ping` onto native ZEP (`PcNativeWorker`, `#![forbid(unsafe_code)]`, rkyv-validated args, process-group job isolation, secret & root-command guards).
  - Added `zep bench` subcommand to `zep-cli`.
  - Expanded `zep-bench` to compare **MCP (Node) vs. MCP (Rust) vs. UTCP vs. ZEP (SHM Plain, Noise_IK E2EE, `F_SEAL_WRITE` SealedSlab, & QUIC 0-RTT)** across **5.00 MiB** binary transfers, live **50-tool LLM token savings (> 85%)**, and **< 5 MiB idle server RSS** with RAII `ChildGuard` cleanup.

## [2.1.0] — 2026-12-06

### Added
- **Protocol Specification (`spec/SPEC.md`, `spec/CONFORMANCE.md`):** Formal RFC-style ZEP v2.1.0 wire, security, state machine, transport binding, and 12-point conformance specification.
- **Phase 1 (`zep-wire`, `zep-core`):** 32-byte little-endian aligned wire header with hardware `CRC32C`, 14 protocol opcodes, deterministic `SessionFsm`, compact zero-JSON binary codecs, and `CapRegistry`.
- **Phase 2 (`zep-shm`):** Sealed `memfd_create` (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) lock-free SPSC shared-memory rings, `SO_PEERCRED` + `SCM_RIGHTS` FD passing, `eventfd` sleep/wake signaling, and TOCTOU-safe stack-copied header reads.
- **Phase 3 (`zep-sec`):** Pure-Rust `Noise_IK` & `Noise_XX` (`X25519` + `ChaCha20-Poly1305` + `BLAKE3`) with `(epoch, seq)` AEAD nonce/AD binding, replay protection, automatic periodic rekeying, Ed25519 offline-attenuated capability tokens (`zep-cap`), O(1) rate limiting, and constant-time `BLAKE3` schema pinning.
- **Phase 4 (`zep-core`, `zep-shm`):** Credit-based `FlowController` (`WINDOW_UPDATE`), strict 4-lane `PriorityScheduler`, Linux `pidfd_open` peer crash detection (`< 1 ms`), monotonic `epoch` recovery, disk-backed append-only `JobWal` with `RESUME(job_id, offset)` + `idempotency_key` deduplication, and bounded `DagRunner` with `$PREV` piping.
- **Phase 5 (`zep-net`):** Unified transport-agnostic `ZepTransport` trait with `zep+shm://`, `zep+quic://` (`quinn` + TLS 1.3), and `zep+wss://` (`tokio-rustls` + `tokio-tungstenite` binary WebSocket) verified by an identical multi-transport integration suite.
- **Phase 6 (`zep-bridge`, `zep-cli`, `zep-bench`):** Lean 3-tool inbound MCP JSON-RPC 2.0 adapter (`zep_discover`, `zep_schema`, `zep_exec`), outbound MCP & UTCP manifest importers, sandboxed reference `PcNativeWorker`, single-binary `zep` CLI, and live cross-process benchmark + black-box security & chaos suite.
