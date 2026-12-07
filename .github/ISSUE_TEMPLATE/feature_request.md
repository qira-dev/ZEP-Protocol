---
name: Feature or Protocol Enhancement
about: Propose a new ZEP capability, SDK binding, or specification extension
title: "[enhancement]: "
labels: enhancement
---

## Problem Statement
<!-- What workflow or interoperability gap does this solve? -->

## Proposed Design
<!-- Describe wire impact (if any), backward compatibility with wire v0x01 / ZEP-Canon TLV extensions, and security implications. -->

## Acceptance Criteria
- [ ] Specification updated (`spec/SPEC.md` / `spec/CONFORMANCE.md`)
- [ ] Golden binary vector(s) added if wire format changes
- [ ] Unit + integration tests across Rust / Python / TypeScript / C11
- [ ] Zero new `unsafe` outside audited OS/ABI boundary crates
