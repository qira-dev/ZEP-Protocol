# ZEP Protocol Python SDK (`zep-protocol` v6.0.0)

Zero-dependency Python SDK for the **Zero-copy Execution Protocol (ZEP v6.0.0)**:

- **`zep_protocol.canon`** — Pure-Python 32-byte ZEP wire header codec (Castagnoli `CRC32C`, `Flags.TYPED_RESULT`, conflicting `SLAB` flag checks) + deterministic `ZEP-Canon` encoders/decoders for all 11 normative payloads plus `ErrorPayload`, `WindowUpdatePayload`, `ResumePayload`, `SlabDescriptor`, and `http(s)`-only `discover_well_known()` / `exchange_token()` helpers. Verified byte-for-byte against `spec/vectors/*.bin`.
- **`zep_protocol.ffi`** — Thread-safe `ctypes` bindings for native `libzep` (`crates/zep-ffi`) exposing:
  - `ZepLib` (`abi_version`, hardware `blake3`, CSPRNG Ed25519 `generate_keypair`)
  - `ZepNativeWorker` (in-process sandboxed PC-Control worker with `CAP_INDEX`, `EXEC` + `BLAKE3` pinning, and `EXEC_DAG`)
  - `ZepRemoteClient` (full remote TLS 1.3 + `Noise_IK` E2EE + `ZPOP` Proof-of-Possession client over `zep+quic://`, `zep+wss://`, and Linux `zep+shm://` with zero external Python crypto packages)

## Quickstart

### 1. Native In-Process Worker (`ZepNativeWorker`)
```python
from zep_protocol import ZepNativeWorker

with ZepNativeWorker(".") as worker:
    index = worker.cap_index()
    ping = next(e for e in index.entries if e.name == "ping")
    res = worker.exec(ping.cap_id, ping.schema_blake3, b"")
    print(res.parts[0].text())  # pong
```

### 2. Authenticated Remote Client (`ZepRemoteClient` over QUIC / WSS / SHM)
```python
from pathlib import Path
from zep_protocol import (
    ZepLib,
    ZepRemoteClient,
    discover_well_known,
    exchange_token,
    find_libzep,
)

base_url = "http://127.0.0.1:8820"
manifest = discover_well_known(base_url)

lib = ZepLib(find_libzep())
holder_sec, holder_pub = lib.generate_keypair()

tok = exchange_token(
    base_url,
    credential="my-strong-secret",
    subject_pubkey_hex=holder_pub.hex(),
    requested_caps=[1, 2],
    ttl_secs=300,
)

uri = manifest["transports"][0]["uri"]
cert_der = Path("/tmp/zepd.der").read_bytes()  # omit / pass None for WAN WebPKI TLS 1.3

with ZepRemoteClient(
    uri=uri,
    noise_static_pubkey=manifest["noise_static_pubkey"],
    holder_secret_key=holder_sec,
    token=tok["token_hex"],
    cert_der=cert_der,
) as client:
    assert client.heartbeat(b"hi") == b"hi"
    idx = client.cap_index()
    ping = next(e for e in idx.entries if e.name == "ping")
    print(client.exec(ping.cap_id, ping.schema_blake3, b"").parts[0].text())
```

## Run Tests

```bash
cargo build --release --locked -p zep-ffi -p zep-daemon
ZEP_REQUIRE_FFI=1 python3 -m unittest discover -s sdks/python/tests -v
```
