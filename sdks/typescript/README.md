# ZEP Protocol TypeScript / Node.js SDK (`@qira-dev/zep-protocol` v4.0.0)

Zero-dependency ES Module + TypeScript declarations for the **Zero-copy Execution Protocol (ZEP v4.0)**:

- Full 32-byte ZEP wire header encoder/decoder with Castagnoli CRC32C (`0x82F63B78`).
- Deterministic `ZEP-Canon` binary encoders/decoders for all 11 ZEP v4.0 payloads (verified byte-for-byte against `spec/vectors/*.bin`).
- Built-in `discoverWellKnown()` and `exchangeToken()` helpers for `zepd` (`/.well-known/zep.json` & `/zep/token`).

## Run Tests

```bash
node --test sdks/typescript/test/sdk.test.mjs
```
