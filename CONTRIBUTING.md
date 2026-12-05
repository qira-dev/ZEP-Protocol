# Contributing to ZEP Protocol

Contributions are welcome across wire framing, cryptography, transport adapters, compatibility bridges, and benchmarks.

## Engineering Standards

1. **Zero `unsafe` Outside `zep-shm`:** All crates except `crates/zep-shm` must retain `#![forbid(unsafe_code)]`.
2. **Deterministic Verification:** Every PR must pass all local quality gates with zero warnings:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo run --release -p zep-bench -- --sec-only
   ```
3. **No Shortcuts or Stubs:** New protocol features must include unit tests and black-box integration proofs.
4. **Honest Tradeoffs:** Document real security or performance tradeoffs in `THREAT_MODEL.md` rather than hiding limitations.
