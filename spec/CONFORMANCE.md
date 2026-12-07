# ZEP v5.0.0 Normative Conformance Checklist

Any client or server implementation (in Rust, Python, TypeScript/Node.js, Go, C, or C++) claiming **ZEP v5.0.0 conformance** MUST match all 13 normative binary test vectors in `spec/vectors/*.bin` byte-for-byte and pass all **16 normative protocol checks** (automated via `zep conformance`, plus live 8-point remote conformance via `zep conformance --target <url>`):

1. **Wire Framing & Castagnoli CRC32C:** Encode/decode exact 32-byte little-endian headers matching `spec/vectors/header_exec.bin`, reject `header_bad_crc.bin` (`BadCrc(5)`), `InvalidMagic(1)`, and `PayloadTooLarge(6)` without panicking across 1M+ arbitrary byte inputs.
2. **`ZEP-Canon` Cross-Language Codec & Multimodal `TypedResultPayload`:** Match all 11 `spec/vectors/*_canon.bin` golden fixtures byte-for-byte, support typed `MediaType` parts (UTF-8, JSON, PNG, JPEG, WEBP, PDF, WAV, Arrow IPC, Slabs), and reject trailing bytes with `DecodeError(12)`.
3. **Strict 19-Opcode Session FSM:** Enforce `INIT -> AUTH_WAIT -> READY -> DRAINING -> CLOSED` and `RECOVERING`, allow v4 opcodes (`0x0F`–`0x13`) only in `READY`, and reject out-of-state opcodes or non-monotonic `seq` with `InvalidState(7)`.
4. **Noise E2EE (`Noise_IK` & `Noise_XX`):** Complete `Noise_IK_25519_ChaChaPoly_BLAKE3` (1-RTT) and `Noise_XX_25519_ChaChaPoly_BLAKE3` (mutual auth) binding `(epoch, seq)` as the 96-bit AEAD nonce and header bytes `0..28` as Associated Data.
5. **1-Bit Tamper Rejection:** Reject 1-bit ciphertext flips and wire header AD modifications with `CryptoError(14)`.
6. **Replay Rejection:** Reject any E2EE frame with `seq <= last_accepted_seq` with `ReplayDetected(15)`.
7. **Periodic Rekeying:** Deterministically execute Noise `REKEY(k)` without peer desynchronization.
8. **Ed25519 Capability Verification:** Reject forged signatures or untrusted issuers (`AuthDenied(8)`) and expired tokens (`TokenExpired(16)`).
9. **Offline Attenuation Anti-Escalation:** Verify multi-hop `zep-cap` chains and reject any widening of `cap_ids`, `path_prefixes`, `max_timeout_ms`, `max_rate_per_sec`, or `expires_at_unix` with `ScopeDenied(17)`.
10. **Constant-Time `BLAKE3` Schema Pinning:** Reject `EXEC` / `EXEC_DAG` calls whose `schema_blake3` differs by even 1 bit from the registered schema with `SchemaDrift(9)`.
11. **Cryptographic Human-in-the-Loop Approval:** Pause sensitive capabilities with `APPROVAL_REQ` and verify owner-signed 113-byte Ed25519 `APPROVAL_RESP` bound to `(approval_id, cap_id, args_blake3)`, rejecting mutated arguments or non-owner signers with `ApprovalDenied(20)`.
12. **Live Resource Pub/Sub (`SUBSCRIBE` / `EVENT`):** Support exact, prefix (`/*`), and wildcard (`*`) subscriptions with monotonic per-subscription revisions and clean unsubscribe teardown.
13. **Credit Flow Control & 4-Lane Priority Preemption:** Reject `DATA` exceeding connection or stream credit windows (`FlowControlViolation(13)`) and guarantee `Control > Interactive > ToolCall > BulkStream` scheduling.
14. **Idempotency & WAL Byte-Offset `RESUME`:** Deduplicate repeated `idempotency_key` submissions and serve crash-safe byte-exact `RESUME(job_id, byte_offset)` recovery after restart.
15. **Multi-Transport Parity & Discovery:** Serve and verify `GET /.well-known/zep.json`, `POST /zep/token`, `zep+quic://` (including TLS 1.3 0-RTT reconnect), `zep+wss://`, and local `zep+shm://` (Linux `memfd` + `F_SEAL_WRITE` slabs / Unix POSIX `shm_open`).
16. **Zero-MCP Native LLM Projection:** Project ZEP capabilities directly into Gemini, Anthropic Claude, and OpenAI/Ollama function-calling schemas with automatic Direct-vs-Progressive disclosure achieving `>85%` 50-tool token savings and native multimodal pass-through.

## Automated Verification

```bash
# 1. Run all 16 Rust normative checks live
zep conformance

# 2. Verify cross-language Golden Binary Vectors + native libzep FFI
cargo test --workspace --locked
ZEP_REQUIRE_FFI=1 python3 -m unittest discover -s sdks/python/tests -v
node --test sdks/typescript/test/sdk.test.mjs
```
