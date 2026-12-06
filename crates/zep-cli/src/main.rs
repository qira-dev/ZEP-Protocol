#![forbid(unsafe_code)]

mod conformance;

use serde_json::Value;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use zep_bridge::inbound::hex_encode;
use zep_bridge::{
    import_mcp_tools_json, import_utcp_manifest_json, McpInboundBridge, PcNativeWorker,
};
use zep_core::CapRegistry;
use zep_daemon::{DaemonConfig, RunningDaemon};
use zep_llm::{
    ApprovalDecision, LiveProviderConfig, LiveProviderDriver, LlmProvider, ProjectionMode,
    ZepAgentLoop,
};
use zep_net::{
    default_services_dir, discover_local_services, ZepDiscoveryManifest, WELL_KNOWN_PATH,
};
use zep_sec::{sign_approval, AuthorityKeypair, CapabilityScope, CapabilityToken};
use zep_wire::{MediaType, HEADER_SIZE, MAX_FRAME_PAYLOAD, ZEP_VERSION};

fn print_usage() {
    eprintln!(
        "zep — Zero-copy Execution Protocol CLI v{}\n\
         \n\
         USAGE:\n\
           zep info\n\
           zep conformance\n\
           zep bench [--sec-only]\n\
           zep daemon [--id <name>] [--root <dir>] [--http <addr>] [--quic <addr>] [--wss <addr>]\n\
           zep discover [--local] [--url <http://host:port>]\n\
           zep call <capability> [arg] [--root <dir>]\n\
           zep chat --provider <gemini|anthropic|openai|ollama> --model <name> --prompt <text>\n\
                    [--root <dir>] [--base-url <url>] [--progressive|--direct] [--auto-approve]\n\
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
    println!("  Wire Codecs  : ZEP-Canon (normative cross-language) + rkyv/bytecheck (Rust zero-copy fast path)");
    println!(
        "  Opcodes (19) : HELLO..CLOSE + PROGRESS, SUBSCRIBE, EVENT, APPROVAL_REQ, APPROVAL_RESP"
    );
    println!("  Multimodal   : Typed MediaType (UTF-8, JSON, PNG, JPEG, WEBP, PDF, WAV, Arrow IPC, Slabs)");
    println!(
        "  Max Payload  : {} MiB per frame (zero Base64)",
        MAX_FRAME_PAYLOAD / (1024 * 1024)
    );
    println!("  Transports   : zep+shm:// (Linux memfd+F_SEAL_WRITE / POSIX shm_open), zep+quic:// (0-RTT), zep+wss://");
    println!("  Discovery    : /.well-known/zep.json + $XDG_RUNTIME_DIR/zep/services.d + POST /zep/token");
    println!("  Security     : Noise_IK/XX E2EE + Ed25519 zep-cap + BLAKE3 pinning + Ed25519 Human Approval");
    println!("  LLM Drivers  : Zero-MCP direct drivers for Gemini, Anthropic Claude, OpenAI, and Ollama/vLLM");
    println!("  Polyglot     : Rust, Python (zep_protocol + libzep), TypeScript/Node (@qira-dev/zep-protocol), C11 (zep.h)");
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

async fn cmd_daemon(args: &[String]) -> Result<(), String> {
    let mut root_dir = env::current_dir().map_err(|e| e.to_string())?;
    let mut quic_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let mut wss_addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut http_addr: SocketAddr = "127.0.0.1:8820".parse().unwrap();
    let mut server_id = "pc-control".to_owned();
    let grant = env::var("ZEP_OWNER_GRANT").unwrap_or_else(|_| "zep-local-dev-grant".to_owned());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--quic" if i + 1 < args.len() => {
                quic_addr = args[i + 1]
                    .parse()
                    .map_err(|e| format!("invalid --quic addr: {e}"))?;
                i += 2;
            }
            "--wss" if i + 1 < args.len() => {
                wss_addr = args[i + 1]
                    .parse()
                    .map_err(|e| format!("invalid --wss addr: {e}"))?;
                i += 2;
            }
            "--http" if i + 1 < args.len() => {
                http_addr = args[i + 1]
                    .parse()
                    .map_err(|e| format!("invalid --http addr: {e}"))?;
                i += 2;
            }
            "--id" if i + 1 < args.len() => {
                server_id = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let cfg = DaemonConfig {
        server_id,
        root_dir,
        quic_addr,
        wss_addr,
        http_addr,
        services_dir: Some(default_services_dir()),
        owner_grant_secret: grant,
        owner_approval_pubkey: None,
        approval_required_caps: Vec::new(),
    };

    let daemon = RunningDaemon::start(cfg)
        .await
        .map_err(|e| format!("zep daemon failed to start: {e}"))?;

    println!("zepd v{} ONLINE", env!("CARGO_PKG_VERSION"));
    println!("  Discovery : http://{}{WELL_KNOWN_PATH}", daemon.http_addr);
    println!("  QUIC 0-RTT: zep+quic://{}", daemon.quic_addr);
    println!("  WSS TLS   : zep+wss://{}/zep", daemon.wss_addr);
    println!("  Press Ctrl+C to shut down cleanly.");

    let _ = tokio::signal::ctrl_c().await;
    daemon.shutdown().await;
    Ok(())
}

async fn cmd_discover(args: &[String]) -> Result<(), String> {
    let mut url: Option<String> = None;
    let mut local = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" if i + 1 < args.len() => {
                url = Some(args[i + 1].clone());
                i += 2;
            }
            "--local" => {
                local = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if url.is_none() {
        local = true;
    }

    if local {
        let dir = default_services_dir();
        let svcs = discover_local_services(&dir).map_err(|e| format!("local discovery: {e}"))?;
        println!(
            "Local ZEP services in {} ({} found):",
            dir.display(),
            svcs.len()
        );
        for s in svcs {
            println!(
                "  • {} (pid={}, v={}, transports={})",
                s.name,
                s.pid,
                s.zep_version,
                s.transports.len()
            );
            for t in &s.transports {
                println!("      - {} (0rtt={})", t.uri, t.zero_rtt);
            }
        }
    }

    if let Some(u) = url {
        let raw = fetch_well_known_http(&u).await?;
        let manifest =
            ZepDiscoveryManifest::from_json(&raw).map_err(|e| format!("invalid manifest: {e}"))?;
        println!(
            "Remote ZEP service: {} (v{})",
            manifest.server_id, manifest.zep_version
        );
        println!("  Codecs   : {:?}", manifest.codecs);
        println!("  Noise PK : {}..", &manifest.noise_static_pubkey[..16]);
        println!("  Root PK  : {}..", &manifest.root_authority_pubkey[..16]);
        for t in &manifest.transports {
            println!("  Transport: {} (0rtt={})", t.uri, t.zero_rtt);
        }
    }
    Ok(())
}

async fn fetch_well_known_http(base_url: &str) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let trimmed = base_url
        .trim_end_matches('/')
        .strip_prefix("http://")
        .ok_or("zep discover --url currently supports http://host:port endpoints")?;
    let (host_port, prefix) = match trimmed.find('/') {
        Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
        None => (trimmed, ""),
    };
    let path = if prefix.ends_with(WELL_KNOWN_PATH) {
        prefix.to_owned()
    } else {
        format!("{prefix}{WELL_KNOWN_PATH}")
    };
    let mut stream = tokio::net::TcpStream::connect(host_port)
        .await
        .map_err(|e| format!("connect {host_port}: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8(buf).map_err(|e| e.to_string())?;
    let (_, body) = text
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    Ok(body.to_owned())
}

fn cmd_call(args: &[String]) -> Result<(), String> {
    let mut root = env::current_dir()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--root" && i + 1 < args.len() {
            root = args[i + 1].clone();
            i += 2;
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    let cap_name = positional
        .first()
        .ok_or("usage: zep call <capability> [arg] [--root <dir>]")?;
    let arg_bytes = positional
        .get(1)
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();

    let worker = PcNativeWorker::new(&root);
    let idx = worker.registry().index_payload();
    let entry = idx
        .entries
        .iter()
        .find(|e| e.name == *cap_name)
        .ok_or_else(|| {
            let names: Vec<_> = idx.entries.iter().map(|e| e.name.as_str()).collect();
            format!(
                "unknown capability '{cap_name}'; available: {}",
                names.join(", ")
            )
        })?;
    worker
        .registry()
        .verify_pin(entry.cap_id, &entry.schema_blake3)
        .map_err(|e| format!("pin check: {e}"))?;

    let typed = worker.execute_typed(entry.cap_id, &arg_bytes)?;
    for (idx_p, part) in typed.parts.iter().enumerate() {
        match part.media_type {
            MediaType::Utf8Text | MediaType::Json | MediaType::MarkdownSkill => {
                println!("{}", String::from_utf8_lossy(&part.data));
            }
            other => {
                let preview = hex_encode(&part.data[..part.data.len().min(16)]);
                println!(
                    "[part #{idx_p}] media={} bytes={} slab={} head_hex={preview}",
                    other.mime_str(),
                    part.data.len(),
                    part.is_slab
                );
            }
        }
    }
    Ok(())
}

async fn cmd_chat(args: &[String]) -> Result<(), String> {
    let mut provider_str = String::new();
    let mut model = String::new();
    let mut prompt = String::new();
    let mut root = env::current_dir()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    let mut base_url: Option<String> = None;
    let mut mode = ProjectionMode::default();
    let mut auto_approve = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--provider" if i + 1 < args.len() => {
                provider_str = args[i + 1].to_lowercase();
                i += 2;
            }
            "--model" if i + 1 < args.len() => {
                model = args[i + 1].clone();
                i += 2;
            }
            "--prompt" if i + 1 < args.len() => {
                prompt = args[i + 1].clone();
                i += 2;
            }
            "--root" if i + 1 < args.len() => {
                root = args[i + 1].clone();
                i += 2;
            }
            "--base-url" if i + 1 < args.len() => {
                base_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--progressive" => {
                mode = ProjectionMode::Progressive;
                i += 1;
            }
            "--direct" => {
                mode = ProjectionMode::Direct;
                i += 1;
            }
            "--auto-approve" => {
                auto_approve = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    if provider_str.is_empty() || model.is_empty() || prompt.is_empty() {
        return Err(
            "usage: zep chat --provider <gemini|anthropic|openai|ollama> --model <name> --prompt <text>".into(),
        );
    }

    let (provider, api_key) = match provider_str.as_str() {
        "gemini" => (
            LlmProvider::Gemini,
            env::var("GEMINI_API_KEY")
                .map_err(|_| "GEMINI_API_KEY environment variable not set")?,
        ),
        "anthropic" | "claude" => (
            LlmProvider::Anthropic,
            env::var("ANTHROPIC_API_KEY")
                .map_err(|_| "ANTHROPIC_API_KEY environment variable not set")?,
        ),
        "openai" => (
            LlmProvider::OpenAi,
            env::var("OPENAI_API_KEY")
                .map_err(|_| "OPENAI_API_KEY environment variable not set")?,
        ),
        "ollama" => {
            if base_url.is_none() {
                base_url = Some("http://127.0.0.1:11434".to_owned());
            }
            (
                LlmProvider::OpenAi,
                env::var("OPENAI_API_KEY").unwrap_or_default(),
            )
        }
        other => {
            return Err(format!(
                "unsupported provider '{other}' (expected gemini, anthropic, openai, or ollama)"
            ))
        }
    };

    let driver = LiveProviderDriver::new(LiveProviderConfig {
        provider,
        api_key,
        model,
        base_url,
    });
    let worker = PcNativeWorker::new(&root);
    let mut agent = ZepAgentLoop::new(driver, worker, mode);

    if auto_approve {
        let owner = AuthorityKeypair::generate();
        let owner_pub = owner.public_bytes();
        agent = agent.with_approval_gate(
            owner_pub,
            Box::new(move |req| {
                let exp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    + 60;
                ApprovalDecision::Signed(sign_approval(&owner, req, true, exp))
            }),
        );
    }

    let metrics = agent.run_turn(&prompt).await?;
    println!("{}", metrics.final_text);
    eprintln!(
        "\n[zep-llm: turns={} zep_calls={} tool_schema_bytes={} progressive={}]",
        metrics.llm_turns,
        metrics.zep_calls,
        metrics.projected_tools_bytes,
        metrics.used_progressive_mode
    );
    Ok(())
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

#[tokio::main]
async fn main() {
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
        "conformance" => conformance::run_conformance_suite().await,
        "bench" => cmd_bench(&args[2..]),
        "daemon" => cmd_daemon(&args[2..]).await,
        "discover" => cmd_discover(&args[2..]).await,
        "call" => cmd_call(&args[2..]),
        "chat" => cmd_chat(&args[2..]).await,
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
