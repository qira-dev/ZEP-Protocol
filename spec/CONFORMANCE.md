# ZEP v3.1.0 Conformance Checklist

Any client or server implementation (in any language or OS) claiming **ZEP v3.1.0 conformance** MUST pass all 12 normative requirements:

1. **Wire Framing & Zero-Copy Codecs:** Encode/decode exact 32-byte little-endian headers, validate `rkyv` + `bytecheck` payloads, reject invalid magic (`InvalidMagic`), bad CRC32C (`BadCrc`), and oversized frames (`PayloadTooLarge`) without panicking across 1M+ arbitrary byte inputs.
2. **Strict FSM:** Reject `EXEC` / `EXEC_DAG` prior to `HELLO` + `AUTH` with `InvalidState(7)`.
3. **Noise E2EE:** Complete `Noise_IK_25519_ChaChaPoly_BLAKE3` (and optionally `Noise_XX`) and bind `(epoch, seq)` as the 96-bit AEAD nonce and header bytes `0..28` as Associated Data.
4. **Tamper Rejection:** Reject 1-bit ciphertext flips and wire header AD modifications with `CryptoError(14)`.
5. **Replay Rejection:** Reject any E2EE frame with `seq <= last_accepted_seq` with `ReplayDetected(15)`.
6. **Periodic Rekeying:** Deterministically rekey transport cipher states without desynchronization.
7. **Ed25519 Capability Verification:** Reject forged signatures (`AuthDenied(8)`) and expired tokens (`TokenExpired(16)`).
8. **Anti-Escalation Attenuation:** Verify offline-attenuated `zep-cap` chains and reject any widening of `cap_ids`, `path_prefixes`, `max_timeout_ms`, `max_rate_per_sec`, or `expires_at_unix` with `ScopeDenied(17)`.
9. **BLAKE3 Schema Pinning:** Reject `EXEC` / `EXEC_DAG` calls whose `schema_blake3` differs by even 1 bit from the registered schema with `SchemaDrift(9)`.
10. **Credit Flow Control & Priority:** Reject `DATA` exceeding connection or stream credit windows (`FlowControlViolation(13)`) and guarantee `Control` lane preemption over `BulkStream`.
11. **Idempotency & WAL Resume:** Deduplicate repeated `idempotency_key` submissions and serve byte-exact `RESUME(job_id, byte_offset)` recovery after disconnect/restart.
12. **Transport Parity & 0-RTT:** Pass the same protocol test suite identically across all supported transport bindings (`zep+quic://` including TLS 1.3 0-RTT reconnect, `zep+wss://`, and optional `zep+shm://` including `F_SEAL_WRITE` immutable slabs on Linux).
