# Security Policy

## Security Architecture

ZEP is designed with non-optional cryptographic and memory-isolation boundaries:

- **Unsafe Code Containment:** All `unsafe` code is strictly isolated inside `crates/zep-shm` (`memfd_create`, `mmap`, `SCM_RIGHTS`, `eventfd`, `pidfd_open`). Every other crate (`zep-wire`, `zep-sec`, `zep-core`, `zep-net`, `zep-bridge`, `zep-cli`) enforces `#![forbid(unsafe_code)]`.
- **End-to-End Encryption:** `Noise_IK_25519_ChaChaPoly_BLAKE3` and `Noise_XX_25519_ChaChaPoly_BLAKE3` with `(epoch, seq)` bound into the 96-bit AEAD nonce and the 28-byte wire header bound as Associated Data.
- **Capability Security:** Ed25519 attenuated capability tokens (`zep-cap`) with monotonic scope-narrowing enforcement, path-traversal blocking, expiry checks, and O(1) rate limiting.
- **Anti-Rug-Pull Pinning:** Constant-time `BLAKE3` schema-hash pinning enforced on every `EXEC` and `EXEC_DAG` invocation.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full threat matrix (T1–T7) and honest tradeoffs.

## Reporting a Vulnerability

If you discover a security vulnerability in ZEP, please **do not** open a public issue with exploit details. Instead, report it privately via GitHub Security Advisories on `qira-dev/ZEP-Protocol`. Include reproduction steps, affected crate(s), and impact assessment.
