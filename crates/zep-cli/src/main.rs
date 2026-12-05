#![forbid(unsafe_code)]

use serde_json::Value;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use zep_bridge::inbound::hex_encode;
use zep_bridge::{
    import_mcp_tools_json, import_utcp_manifest_json, McpInboundBridge, PcNativeWorker,
};
use zep_core::CapRegistry;
use zep_sec::{AuthorityKeypair, CapabilityScope, CapabilityToken};
use zep_wire::{HEADER_SIZE, MAX_FRAME_PAYLOAD, ZEP_VERSION};

fn print_usage() {
    eprintln!(
        "zep — Zero-copy Execution Protocol CLI v{}\n\
         \n\
         USAGE:\n\
           zep info\n\
           zep bench [--sec-only]\n\
           zep mcp-bridge [--root <dir>]\n\
           zep mint-token [--caps 1,2,3] [--prefix /path] [--ttl 3600]\n\
           zep import-manifest <file.json>\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_info() {
    println!(
        "ZEP Protocol v{} (wire v{ZEP_VERSION})",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "  Wire Header  : {HEADER_SIZE} bytes (little-endian, 8-byte aligned, hardware CRC32C)"
    );
    println!("  Payloads     : rkyv + bytecheck zero-copy archives + F_SEAL_WRITE immutable slabs");
    println!(
        "  Max Payload  : {} MiB per frame (zero Base64)",
        MAX_FRAME_PAYLOAD / (1024 * 1024)
    );
    println!("  Transports   : zep+shm:// (memfd+eventfd+pidfd), zep+quic:// (TLS 1.3 + 0-RTT), zep+wss:// (TLS 1.3)");
    println!("  Security     : Noise_IK & Noise_XX (X25519 + ChaCha20-Poly1305 + BLAKE3) + Ed25519 zep-cap");
    println!("  Resilience   : Credit Flow Control (WINDOW_UPDATE), 4-Lane Priority, WAL RESUME, EXEC_DAG");
    println!("  PC Worker    : 13 native PC-Control tools + ping (sandboxed, zero unsafe)");
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let cur = env::current_exe().map_err(|e| e.to_string())?;
    let sibling = cur
        .parent()
        .map(|d| {
            #[cfg(windows)]
            {
                d.join("zep-bench.exe")
            }
            #[cfg(not(windows))]
            {
                d.join("zep-bench")
            }
        })
        .filter(|p| p.exists());

    let status = if let Some(bin) = sibling {
        std::process::Command::new(bin)
            .args(args)
            .status()
            .map_err(|e| format!("failed to execute zep-bench: {e}"))?
    } else {
        std::process::Command::new("zep-bench")
            .args(args)
            .status()
            .map_err(|e| {
                format!("zep-bench binary not found alongside zep or in PATH ({e}); build with `cargo build --release -p zep-bench`")
            })?
    };

    if status.success() {
        Ok(())
    } else {
        Err(format!("zep-bench exited with status {status}"))
    }
}

fn cmd_mcp_bridge(args: &[String]) -> Result<(), String> {
    let mut root = env::current_dir()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--root" && i + 1 < args.len() {
            root = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }

    let worker = PcNativeWorker::new(&root);
    let mut bridge = McpInboundBridge::new(worker);
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(stdout, "{err}").map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };
        let resp = bridge.handle_jsonrpc(&req);
        writeln!(stdout, "{resp}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_mint_token(args: &[String]) -> Result<(), String> {
    let mut caps: Vec<u32> = vec![1, 2, 3];
    let mut prefixes: Vec<String> = Vec::new();
    let mut ttl: u64 = 3600;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--caps" if i + 1 < args.len() => {
                caps = args[i + 1]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        s.parse::<u32>()
                            .map_err(|e| format!("bad cap_id '{s}': {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                i += 2;
            }
            "--prefix" if i + 1 < args.len() => {
                prefixes.push(args[i + 1].clone());
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => {
                ttl = args[i + 1]
                    .parse::<u64>()
                    .map_err(|e| format!("bad ttl: {e}"))?;
                i += 2;
            }
            _ => i += 1,
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let root = AuthorityKeypair::generate();
    let holder = AuthorityKeypair::generate();
    let tok = CapabilityToken::mint(
        &root,
        holder.public_bytes(),
        CapabilityScope {
            cap_ids: caps.clone(),
            path_prefixes: prefixes.clone(),
            max_timeout_ms: 10_000,
            max_rate_per_sec: 100,
            expires_at_unix: now + ttl,
            delegatable: true,
        },
    );
    let encoded = tok.encode();
    // Self-verify before outputting
    let verified = CapabilityToken::decode(&encoded)
        .and_then(|t| t.verify_chain(&root.public_bytes(), now))
        .map_err(|e| e.to_string())?;

    println!("root_pubkey   : {}", hex_encode(&root.public_bytes()));
    println!("subject_pubkey: {}", hex_encode(&verified.subject_pubkey));
    println!("caps          : {:?}", verified.effective_scope.cap_ids);
    println!(
        "path_prefixes : {:?}",
        verified.effective_scope.path_prefixes
    );
    println!(
        "expires_unix  : {}",
        verified.effective_scope.expires_at_unix
    );
    println!("token_bytes   : {} B", encoded.len());
    println!("token_hex     : {}", hex_encode(&encoded));
    Ok(())
}

fn cmd_import_manifest(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .ok_or_else(|| "usage: zep import-manifest <file.json>".to_owned())?;
    let raw = fs::read_to_string(path).map_err(|e| format!("read '{path}': {e}"))?;
    let mut reg = CapRegistry::new();
    let summary = import_mcp_tools_json(&raw, &mut reg, 1)
        .or_else(|_| import_utcp_manifest_json(&raw, &mut reg, 1))?;

    let saved_pct = if summary.raw_json_bytes > 0 {
        (1.0 - (summary.zep_index_bytes as f64 / summary.raw_json_bytes as f64)) * 100.0
    } else {
        0.0
    };
    println!(
        "Imported {} capabilities into ZEP CapRegistry",
        summary.imported_count
    );
    println!(
        "  Raw JSON : {} B (~{} tokens)",
        summary.raw_json_bytes,
        summary.raw_json_bytes.div_ceil(4)
    );
    println!(
        "  ZEP Index: {} B ({:.1}% compact binary reduction)",
        summary.zep_index_bytes, saved_pct
    );
    for e in reg.index_payload().entries.iter().take(5) {
        println!(
            "  [cap_id={}] {} (tags={}) blake3={}..",
            e.cap_id,
            e.name,
            e.tags,
            &hex_encode(&e.schema_blake3)[..16]
        );
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    let res = match args[1].as_str() {
        "info" => {
            cmd_info();
            Ok(())
        }
        "bench" => cmd_bench(&args[2..]),
        "mcp-bridge" => cmd_mcp_bridge(&args[2..]),
        "mint-token" => cmd_mint_token(&args[2..]),
        "import-manifest" => cmd_import_manifest(&args[2..]),
        _ => {
            print_usage();
            Err(format!("unknown subcommand: {}", args[1]))
        }
    };

    if let Err(e) = res {
        eprintln!("zep error: {e}");
        std::process::exit(1);
    }
}
