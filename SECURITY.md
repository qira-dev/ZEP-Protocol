# Security Policy

## Security Architecture

ZEP is designed with non-optional cryptographic and memory-isolation boundaries:

- **Unsafe Code Containment:** All `unsafe` code is strictly isolated to three explicit OS/ABI boundary crates: `crates/zep-shm` (`memfd_create`, `mmap`, `SCM_RIGHTS`, `eventfd`, `pidfd_open`, POSIX `shm_open`), `crates/zep-ffi` (the `extern "C"` `libzep` ABI boundary), and `crates/zep-bench` (Linux benchmark harness). Every protocol, wire, crypto, FSM, transport, bridge, daemon, LLM, and CLI crate (`zep-wire`, `zep-sec`, `zep-core`, `zep-net`, `zep-bridge`, `zep-daemon`, `zep-llm`, `zep-cli`) enforces `#![forbid(unsafe_code)]`.
- **End-to-End Encryption:** Strict TLS 1.3-only transport (`zep+quic://`, `zep+wss://`) layered with `Noise_IK_25519_ChaChaPoly_BLAKE3` / `Noise_XX_25519_ChaChaPoly_BLAKE3`, strictly monotonic `(epoch, seq)` bound into the 96-bit AEAD nonce, the 28-byte wire header bound as Associated Data, and a `NoiseIkStrikeRegister` defending against 0-RTT handshake replay.
- **Capability Security & Proof-of-Possession:** Ed25519 attenuated capability tokens (`zep-cap`) with mandatory `ZPOP` Proof-of-Possession bound to the active Noise `handshake_hash`, monotonic offline attenuation, cross-platform POSIX/Windows path-traversal blocking, expiry enforcement, and O(1) rate limiting.
- **Anti-Rug-Pull Pinning & Session-Bound Approvals:** Constant-time `BLAKE3` schema-hash pinning enforced on every `EXEC` and `EXEC_DAG` invocation, paired with single-use `ZEP-APPROVAL-V2` Ed25519 human approvals bound to `(server_id, handshake_hash, approval_id, cap_id, args_blake3, blake3(summary), approved, expires)`.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full threat matrix (T1–T7) and honest tradeoffs.

## Reporting a Vulnerability

If you discover a security vulnerability in ZEP, please **do not** open a public issue with exploit details. Instead, report it privately via GitHub Security Advisories on `qira-dev/ZEP-Protocol`. Include reproduction steps, affected crate(s), and impact assessment.
