## Summary

<!-- Briefly describe what this PR changes, why, and any spec or wire impact. -->

## Verification Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `cargo audit` (0 vulnerabilities)
- [ ] `./target/release/zep conformance` (16/16 PASS)
- [ ] `cargo run --release --locked -p zep-bench -- --sec-only`
- [ ] `ZEP_REQUIRE_FFI=1 python3 -m unittest discover -s sdks/python/tests -v`
- [ ] `node --test sdks/typescript/test/sdk.test.mjs`
- [ ] C11 `smoke.c` verified with `-DNDEBUG -fsanitize=address,undefined` (Linux)
- [ ] `#![forbid(unsafe_code)]` preserved across all protocol, crypto, daemon, LLM, bridge & CLI crates
