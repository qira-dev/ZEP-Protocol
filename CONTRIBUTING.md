# Contributing to ZEP Protocol (`v6.0.0`)

Contributions are welcome across wire framing, cryptography, transport bindings, direct LLM drivers, polyglot SDKs, conformance vectors, and benchmarks.

## Engineering Standards

1. **Strict `unsafe` Containment:** All protocol, wire, crypto, FSM, transport, bridge, daemon, LLM, and CLI crates (`zep-wire`, `zep-sec`, `zep-core`, `zep-net`, `zep-bridge`, `zep-daemon`, `zep-llm`, `zep-cli`) MUST retain `#![forbid(unsafe_code)]`. Any `unsafe` code is strictly restricted to the three audited OS/ABI boundary crates (`crates/zep-shm`, `crates/zep-ffi`, `crates/zep-bench`) and must document its safety invariants.
2. **Deterministic Cross-Platform Verification:** Every PR must pass all local quality gates with zero warnings and zero advisories:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace --locked
   cargo audit
   cargo build --release --locked -p zep-cli -p zep-daemon -p zep-ffi -p zep-bench
   ./target/release/zep conformance
   ./target/release/zep-bench --sec-only
   ZEP_REQUIRE_FFI=1 python3 -m unittest discover -s sdks/python/tests -v
   node --test sdks/typescript/test/sdk.test.mjs
   ```
   On Linux, also verify the C11 FFI smoke test under ASAN + UBSAN:
   ```bash
   gcc -std=c11 -Wall -Wextra -Werror -DNDEBUG -fsanitize=address,undefined \
     -I crates/zep-ffi/include crates/zep-ffi/examples/smoke.c \
     -L target/release -lzep -Wl,-rpath,'$ORIGIN' -o target/release/zep_c_smoke
   LSAN_OPTIONS=detect_leaks=0 ./target/release/zep_c_smoke
   ```
3. **Wire & Golden Vector Compatibility:** Any change to `ZEP-Canon` payloads or wire headers MUST update [`spec/SPEC.md`](spec/SPEC.md), preserve backward compatibility (or use `TlvExtension`), and verify all 13 binary fixtures in `spec/vectors/*.bin` across Rust, Python, TypeScript, and C11.
4. **No Shortcuts or Stubs:** New protocol features must include unit tests, negative/adversarial security regression tests, and end-to-end integration proofs.
5. **Honest Tradeoffs:** Document real security or performance tradeoffs in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) rather than hiding limitations.
