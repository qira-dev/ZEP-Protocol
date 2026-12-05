## Summary

<!-- Briefly describe what this PR changes and why. -->

## Verification Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `cargo run --release --locked -p zep-bench -- --sec-only`
- [ ] Zero `unsafe` code introduced outside `crates/zep-shm`
