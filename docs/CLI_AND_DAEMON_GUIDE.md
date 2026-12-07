# ZEP CLI & Standalone Daemon Guide (`v5.0.0`)

Complete operational reference for the **`zep`** CLI, **`zepd`** standalone multi-transport daemon, remote encrypted execution, offline capability attenuation, and polyglot client connections.

---

## 1. Building Release Binaries

```bash
cargo build --release --locked -p zep-cli -p zep-daemon -p zep-ffi -p zep-bench
```

Artifacts produced in `target/release/`:
- `zep` (`zep.exe` on Windows) — Unified CLI (conformance, discovery, remote call, zero-MCP LLM chat, token mint/attenuate, MCP bridge, daemon).
- `zepd` (`zepd.exe` on Windows) — Standalone multi-transport ZEP daemon.
- `libzep.so` / `libzep.dylib` / `zep.dll` — C11 shared library for Python, C/C++, Go, and Swift bindings.
- `zep-bench` — Head-to-head benchmark, chaos recovery, and black-box security verification harness.

---

## 2. Running the Standalone Daemon (`zepd`)

```bash
# Start zepd with explicit owner grant, WAL crash-recovery, and cert export for local TLS pinning
ZEP_OWNER_GRANT="my-strong-secret" ./target/release/zepd \
  --id my-workstation \
  --root /path/to/workspace \
  --http 127.0.0.1:8820 \
  --quic 127.0.0.1:4433 \
  --wss 127.0.0.1:8443 \
  --wal-dir /tmp/zep-wal \
  --write-cert /tmp/zepd.der
```

### All `zepd` (and `zep daemon`) Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--id <name>` | `pc-control` | Logical server identity embedded in manifest & `ZEP-APPROVAL-V2` transcript. |
| `--root <dir>` | Current directory | Strict sandbox root for all filesystem & shell capabilities (and `/zep/token` prefix confinement). |
| `--http <addr>` | `127.0.0.1:8820` | Bind address for `GET /.well-known/zep.json`, `GET /health`, and `POST /zep/token`. |
| `--quic <addr>` | `127.0.0.1:4433` | Bind address for `zep+quic://` (strict TLS 1.3, ALPN `zep/1`). |
| `--wss <addr>` | `127.0.0.1:8443` | Bind address for `zep+wss://` (binary WebSocket over TLS 1.3). |
| `--shm <sock>` | Disabled | *(Linux)* Bind `0600` Unix socket for `zep+shm://` sealed `memfd` rings with `SO_PEERCRED` UID enforcement. |
| `--wal-dir <dir>` | Disabled | Enables disk-backed `JobWal` supporting subject-isolated `Opcode::Resume(job_id, byte_offset)`. |
| `--approval-caps <csv>` | Empty | Comma-separated cap IDs (e.g. `6,7,8`) requiring `ZEP-APPROVAL-V2` Ed25519 owner approval. |
| `--owner-approval-pubkey <64-hex>` | Daemon root key | Trusted Ed25519 public key required to sign `APPROVAL_RESP`. |
| `--enable-0rtt` | `false` | Enables QUIC TLS 1.3 0-RTT early data (protected by `NoiseIkStrikeRegister`). |
| `--allow-remote-token-exchange` | `false` | Allows non-loopback peers to call `POST /zep/token` (default is strict loopback-only). |
| `--write-cert <path>` | None | Writes the daemon's self-signed DER certificate to `<path>` for strict local client pinning (removed on clean shutdown). |
| `--no-local-reg` | `false` | Skips registering a `0600` descriptor in `$XDG_RUNTIME_DIR/zep/services.d/`. |

> **Security Note:** If `ZEP_OWNER_GRANT` is unset or empty, `zepd` automatically generates a 256-bit CSPRNG ephemeral secret for that process rather than falling back to any hardcoded default.

---

## 3. Discovery, Remote Calls & Live Remote Conformance

### Discover Local & Remote Services (HTTP or TLS 1.3 HTTPS)
```bash
# Discover local services registered in $XDG_RUNTIME_DIR/zep/services.d/
./target/release/zep discover --local

# Discover a remote daemon and verify its Ed25519 manifest signature
./target/release/zep discover --url http://127.0.0.1:8820

# Discover a WAN HTTPS daemon (strict TLS 1.3 + Mozilla WebPKI roots)
./target/release/zep discover --url https://zep.example.com
```

### Execute Capabilities Locally or Remotely over `Noise_IK` E2EE
```bash
# Local in-process sandboxed call
./target/release/zep call pc_list . --root /path/to/workspace

# Remote encrypted call over QUIC (or --transport wss / --transport shm)
./target/release/zep call ping \
  --url http://127.0.0.1:8820 \
  --grant "my-strong-secret" \
  --cert /tmp/zepd.der \
  --transport quic
```

### Conformance Verification (Local 16-Point & Live Remote 8-Point)
```bash
# Self-contained 16-point normative protocol conformance suite
./target/release/zep conformance

# Live 8-point remote conformance against an external running zepd
./target/release/zep conformance \
  --target http://127.0.0.1:8820 \
  --grant "my-strong-secret" \
  --cert /tmp/zepd.der \
  --transport wss
```

---

## 4. Offline Ed25519 Capability Attenuation (`mint-token` → `attenuate-token`)

ZEP supports **zero-round-trip offline delegation**: a parent agent can narrow its `zep-cap` token for a subagent without contacting the root authority. Verifiers cryptographically reject any attempt to widen `cap_ids`, `path_prefixes`, `max_timeout_ms`, `max_rate_per_sec`, or `expires_at_unix`.

```bash
# 1. Mint a delegatable parent token
./target/release/zep mint-token \
  --caps 1,2,3,4 \
  --prefix /workspace \
  --ttl 3600 \
  --show-holder-secret

# 2. Offline-attenuate to a narrower subagent token (only caps 1,2 under /workspace/docs for 300s)
./target/release/zep attenuate-token \
  --token "<PARENT_TOKEN_HEX>" \
  --holder-key "<PARENT_HOLDER_SECRET_64HEX>" \
  --next-subject "<SUBAGENT_PUBKEY_64HEX>" \
  --caps 1,2 \
  --prefix /workspace/docs \
  --ttl 300
```

---

## 5. Zero-MCP Direct LLM Chat (Local or Remote `zepd`)

```bash
# Local worker with Gemini
GEMINI_API_KEY=... ./target/release/zep chat \
  --provider gemini --model gemini-2.5-flash \
  --root /path/to/workspace \
  --prompt "Inspect Cargo.toml and summarize the workspace crates"

# Remote zepd worker over Noise_IK E2EE with Claude or OpenAI
ANTHROPIC_API_KEY=... ./target/release/zep chat \
  --provider anthropic --model claude-sonnet-4-20250514 \
  --url http://127.0.0.1:8820 \
  --grant "my-strong-secret" \
  --cert /tmp/zepd.der \
  --transport quic \
  --prompt "List files and read README.md"

# Local Ollama (never sends OPENAI_API_KEY; optional OLLAMA_API_KEY)
./target/release/zep chat \
  --provider ollama --model qwen2.5-coder:7b \
  --prompt "List project files"
```

---

## 6. Remote Polyglot Clients (Python & C11)

### Python (`ZepRemoteClient` — Zero External Dependencies)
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
holder_secret, holder_pubkey = lib.generate_keypair()

tok = exchange_token(
    base_url,
    credential="my-strong-secret",
    subject_pubkey_hex=holder_pubkey.hex(),
    requested_caps=[1, 2],
    ttl_secs=300,
)

# Connect over zep+quic:// or zep+wss:// (pass cert_der=None for WAN WebPKI TLS 1.3)
quic_uri = next(t["uri"] for t in manifest["transports"] if t["uri"].startswith("zep+quic://"))
cert_der = Path("/tmp/zepd.der").read_bytes()

with ZepRemoteClient(
    uri=quic_uri,
    noise_static_pubkey=manifest["noise_static_pubkey"],
    holder_secret_key=holder_secret,
    token=tok["token_hex"],
    cert_der=cert_der,
) as client:
    assert client.heartbeat(b"hello") == b"hello"
    idx = client.cap_index()
    ping = next(e for e in idx.entries if e.name == "ping")
    print(client.exec(ping.cap_id, ping.schema_blake3, b"").parts[0].text())
```

### Cloudflare Tunnel / Reverse Proxy Deployment (`zep+wss://`)
When running `zepd` behind Cloudflare Tunnel, Caddy, or Nginx:
1. Terminate external HTTPS/WSS at the edge or proxy directly to `zep+wss://127.0.0.1:8443/zep`.
2. Keep `POST /zep/token` loopback-only by default, or place an OAuth 2.1 / Zero-Trust gateway in front before enabling `--allow-remote-token-exchange`.
3. Remote WAN clients pass `cert_der=None` (default), validating the edge certificate strictly via **TLS 1.3 + Mozilla WebPKI** while **inner `Noise_IK` E2EE** ensures even the TLS terminator cannot read or tamper with ZEP frames!
