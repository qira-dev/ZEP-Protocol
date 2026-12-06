# ZEP Protocol Python SDK (`zep-protocol` v4.0.0)

Zero-dependency Python SDK for the **Zero-copy Execution Protocol (ZEP v4.0)**:

- **`zep_protocol.canon`** — Pure-Python 32-byte ZEP frame header codec (Castagnoli CRC32C) + deterministic `ZEP-Canon` encoders/decoders for all 11 ZEP v4.0 payloads + `/.well-known/zep.json` discovery helper. Verified byte-for-byte against `spec/vectors/*.bin`.
- **`zep_protocol.ffi`** — `ctypes` native bindings for `libzep` (`crates/zep-ffi`) exposing hardware-accelerated `BLAKE3`, wire framing, `CAP_INDEX`, `EXEC` with schema pinning, and server-side `EXEC_DAG` (`$PREV` piping) with zero JSON-RPC or MCP overhead.

## Quickstart

```python
from zep_protocol import ZepNativeWorker, discover_well_known

# 1. Native in-process ZEP worker via libzep
with ZepNativeWorker(".") as worker:
    index = worker.cap_index()
    ping = next(e for e in index.entries if e.name == "ping")
    res = worker.exec(ping.cap_id, ping.schema_blake3, b"")
    print(res.parts[0].text())

# 2. Remote discovery via /.well-known/zep.json
# manifest = discover_well_known("http://127.0.0.1:8787")
```

## Run Tests

```bash
cargo build --release -p zep-ffi
python3 -m unittest discover -s sdks/python/tests -v
```
