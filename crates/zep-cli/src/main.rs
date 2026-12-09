#![forbid(unsafe_code)]

mod conformance;
mod service;

use serde_json::Value;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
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
    decode_hex32, decode_hex_vec, default_services_dir, discover_local_services,
    exchange_token_http, fetch_well_known, TokenExchangeRequest, ZepClient, WELL_KNOWN_PATH,
};
use zep_sec::{sign_approval, AuthorityKeypair, CapabilityScope, CapabilityToken};
use zep_wire::{FrameHeader, MediaType, HEADER_SIZE, MAX_FRAME_PAYLOAD, ZEP_VERSION};

fn print_usage() {
    eprintln!(
        "zep — Zero-copy Execution Protocol CLI v{}\n\
         \n\
         USAGE:\n\
           zep info\n\
           zep conformance [--target <http://...|https://...>] [--grant <secret>] [--cert <der>] [--transport <quic|wss|shm>]\n\
           zep bench [--sec-only]\n\
           zep daemon [--id <name>] [--root <dir>] [--http <addr>] [--quic <addr>] [--wss <addr>]\n\
                      [--shm <sock>] [--wal-dir <dir>] [--keystore <path>] [--approval-caps 6,7,8] [--owner-approval-pubkey <hex>]\n\
                      [--enable-0rtt] [--enable-zstd] [--allow-remote-token-exchange] [--write-cert <der>] [--no-local-reg]\n\
           zep discover [--local] [--url <http://...|https://...>] [--cert <der>]\n\
           zep doctor\n\
           zep inspect [--root <dir>] [--url <http://...|https://...>] [--grant <secret>]\n\
                       [--cert <der>] [--transport <quic|wss|shm>]\n\
           zep service <render|install|start|stop|uninstall> [--os <linux|macos|windows>] [--root <dir>] [--id <name>] [--policy <file>] [--audit-log <file>] [--print]\n\
           zep trace --hex <32-byte-header-hex...> | --file <headers.bin> | --audit <audit.jsonl>\n\
           zep rotate-keys --keystore <path>\n\
           zep revoke-key --keystore <path>\n\
           zep key-info --keystore <path>\n\
           zep call <capability> [arg] [--root <dir>] [--url <http://...|https://...>] [--grant <secret>]\n\
                    [--cert <der>] [--transport <quic|wss|shm>]\n\
           zep chat --provider <gemini|anthropic|openai|ollama> --model <name> --prompt <text>\n\
                    [--root <dir>] [--url <http://...|https://...>] [--grant <secret>] [--cert <der>]\n\
                    [--transport <quic|wss|shm>] [--base-url <url>] [--progressive|--direct] [--auto-approve]\n\
           zep mcp-bridge [--root <dir>]\n\
           zep wrap-mcp [--root <dir>]   (alias: expose the ZEP worker as an MCP stdio server)\n\
           zep mint-token [--caps 1,2,3] [--prefix /path] [--ttl 3600] [--subject-pubkey <hex>]\n\
                          [--no-delegatable] [--show-holder-secret]\n\
           zep attenuate-token --token <hex> --holder-key <64-hex> --next-subject <64-hex>\n\
                               [--caps 1,2] [--prefix /sub] [--timeout <ms>] [--rate <rps>] [--ttl <secs>] [--delegatable]\n\
           zep import-manifest <file.json>\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn load_optional_cert(path: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    match path {
        Some(p) => fs::read(p)
            .map(Some)
            .map_err(|e| format!("failed to read --cert '{p}': {e}")),
        None => Ok(None),
    }
}

async fn connect_remote_zep_client(
    url: &str,
    grant: Option<&str>,
    cert_der: Option<&[u8]>,
    preferred_transport: Option<&str>,
    requested_caps: Vec<u32>,
) -> Result<ZepClient, String> {
    let manifest = fetch_well_known(url, cert_der)
        .await
        .map_err(|e| format!("discovery failed for '{url}': {e}"))?;
    if manifest.signature_hex.is_some() {
        manifest
            .verify_signature()
            .map_err(|e| format!("manifest signature invalid: {e}"))?;
    }
    let secret = grant
        .map(ToOwned::to_owned)
        .or_else(|| env::var("ZEP_OWNER_GRANT").ok())
        .filter(|s| !s.trim().is_empty())
        .ok_or("remote execution requires --grant <secret> or ZEP_OWNER_GRANT env var")?;

    let holder = AuthorityKeypair::generate();
    let token_url = manifest
        .auth
        .as_ref()
        .map(|a| a.token_exchange_url.as_str())
        .unwrap_or(url);
    let tok_resp = exchange_token_http(
        token_url,
        &TokenExchangeRequest {
            grant_type: "owner_grant".into(),
            credential: secret,
            subject_pubkey_hex: hex_encode(&holder.public_bytes()),
            requested_caps,
            requested_prefixes: vec![],
            ttl_secs: Some(600),
        },
        cert_der,
    )
    .await
    .map_err(|e| format!("token exchange failed: {e}"))?;

    let tok_bytes = decode_hex_vec(&tok_resp.token_hex).map_err(|e| e.to_string())?;
    let noise_pub = manifest.noise_pubkey_bytes().map_err(|e| e.to_string())?;
    let uri = conformance::select_transport_uri(&manifest.transports, preferred_transport)
        .ok_or("remote manifest advertised no matching transport")?;

    ZepClient::connect_uri(&uri, noise_pub, &holder, &tok_bytes, cert_der)
        .await
        .map_err(|e| format!("failed to connect via '{uri}': {e}"))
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
    println!("  Transports   : zep+shm:// (Linux memfd+F_SEAL_WRITE / POSIX shm_open), zep+quic:// (TLS 1.3), zep+wss://");
    println!("  Discovery    : /.well-known/zep.json (Ed25519 signed) + $XDG_RUNTIME_DIR/zep/services.d + POST /zep/token");
    println!("  Security     : Noise_IK/XX E2EE + ZPOP Ed25519 zep-cap + BLAKE3 pinning + Session-Bound Approval");
    println!("  LLM Drivers  : Zero-MCP direct drivers for Gemini, Anthropic Claude, OpenAI, and Ollama/vLLM");
    println!("  Polyglot     : Rust, Python (zep_protocol + libzep), TypeScript/Node (@qira-dev/zep-protocol), C11 (zep.h)");
    println!("  PC Worker    : 13 native PC-Control tools + ping (sandboxed, zero unsafe)");
}

async fn cmd_conformance(args: &[String]) -> Result<(), String> {
    let mut target: Option<String> = None;
    let mut grant: Option<String> = None;
    let mut cert_path: Option<String> = None;
    let mut transport: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" if i + 1 < args.len() => {
                target = Some(args[i + 1].clone());
                i += 2;
            }
            "--grant" if i + 1 < args.len() => {
                grant = Some(args[i + 1].clone());
                i += 2;
            }
            "--cert" if i + 1 < args.len() => {
                cert_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--transport" if i + 1 < args.len() => {
                transport = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    if let Some(url) = target {
        let cert = load_optional_cert(cert_path.as_deref())?;
        conformance::run_remote_conformance(
            &url,
            grant.as_deref(),
            cert.as_deref(),
            transport.as_deref(),
        )
        .await
    } else {
        conformance::run_conformance_suite().await
    }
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

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn cmd_daemon(args: &[String]) -> Result<(), String> {
    let mut root_dir = env::current_dir().map_err(|e| e.to_string())?;
    let mut quic_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let mut wss_addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut http_addr: SocketAddr = "127.0.0.1:8820".parse().unwrap();
    let mut server_id = "pc-control".to_owned();
    let mut register_local = true;
    let mut enable_0rtt = false;
    let mut enable_zstd = false;
    let mut allow_remote_token_exchange = false;
    let mut approval_required_caps: Vec<u32> = Vec::new();
    let mut owner_approval_pubkey: Option<[u8; 32]> = None;
    let mut shm_socket_path: Option<PathBuf> = None;
    let mut wal_dir: Option<PathBuf> = None;
    let mut keystore_path: Option<PathBuf> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut audit_log_path: Option<PathBuf> = None;
    let mut write_cert_path: Option<PathBuf> = None;

    let (grant, ephemeral_grant) = match env::var("ZEP_OWNER_GRANT") {
        Ok(v) if !v.trim().is_empty() => (v, false),
        _ => {
            let mut secret = [0u8; 32];
            zep_sec::random_bytes(&mut secret);
            (hex_encode(&secret), true)
        }
    };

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
            "--approval-caps" if i + 1 < args.len() => {
                approval_required_caps = args[i + 1]
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| {
                        s.trim()
                            .parse::<u32>()
                            .map_err(|e| format!("bad cap id '{s}': {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                i += 2;
            }
            "--owner-approval-pubkey" if i + 1 < args.len() => {
                owner_approval_pubkey = Some(
                    decode_hex32(&args[i + 1])
                        .map_err(|e| format!("invalid --owner-approval-pubkey: {e}"))?,
                );
                i += 2;
            }
            "--shm" if i + 1 < args.len() => {
                shm_socket_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--wal-dir" if i + 1 < args.len() => {
                wal_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--keystore" if i + 1 < args.len() => {
                keystore_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                policy_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--audit-log" if i + 1 < args.len() => {
                audit_log_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--write-cert" if i + 1 < args.len() => {
                write_cert_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--enable-0rtt" => {
                enable_0rtt = true;
                i += 1;
            }
            "--enable-zstd" => {
                enable_zstd = true;
                i += 1;
            }
            "--allow-remote-token-exchange" => {
                allow_remote_token_exchange = true;
                i += 1;
            }
            "--no-local-reg" => {
                register_local = false;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let grant_file_path = if ephemeral_grant {
        match zep_daemon::write_owner_grant_file(&server_id, &grant) {
            Ok(p) => Some(p),
            Err(e) => {
                return Err(format!("failed to persist ephemeral owner grant file: {e}"));
            }
        }
    } else {
        None
    };

    let cfg = DaemonConfig {
        server_id,
        root_dir,
        quic_addr,
        wss_addr,
        http_addr,
        services_dir: register_local.then(default_services_dir),
        owner_grant_secret: grant,
        owner_approval_pubkey,
        approval_required_caps,
        enable_0rtt,
        enable_zstd,
        allow_remote_token_exchange,
        shm_socket_path,
        wal_dir,
        keystore_path,
        policy_path,
        audit_log_path,
        quota_limits: None,
        trusted_issuers: Vec::new(),
        oidc_bearer_secret: None,
    };

    let daemon = RunningDaemon::start(cfg)
        .await
        .map_err(|e| format!("zep daemon failed to start: {e}"))?;

    if let Some(ref cert_path) = write_cert_path {
        fs::write(cert_path, &daemon.cert.cert_der)
            .map_err(|e| format!("failed to write --write-cert: {e}"))?;
    }

    println!("zepd v{} ONLINE", env!("CARGO_PKG_VERSION"));
    println!("  Discovery : http://{}{WELL_KNOWN_PATH}", daemon.http_addr);
    println!("  QUIC TLS  : zep+quic://{}", daemon.quic_addr);
    println!("  WSS TLS   : zep+wss://{}/zep", daemon.wss_addr);
    if let Some(ref shm) = daemon.shm_socket_path {
        println!("  SHM IPC   : zep+shm://{}", shm.display());
    }
    if let Some(ref cert_path) = write_cert_path {
        println!("  TLS Cert  : {}", cert_path.display());
    }
    if let Some(ref grant_path) = grant_file_path {
        eprintln!(
            "  Notice    : ZEP_OWNER_GRANT was unset; generated an ephemeral CSPRNG grant secret."
        );
        eprintln!("  Grant file: {} (mode 0600)", grant_path.display());
    }
    println!("  Press Ctrl+C to shut down cleanly.");
    let _ = io::stdout().flush();

    wait_for_shutdown_signal().await;
    daemon.shutdown().await;
    if let Some(ref cert_path) = write_cert_path {
        let _ = fs::remove_file(cert_path);
    }
    if let Some(ref grant_path) = grant_file_path {
        let _ = fs::remove_file(grant_path);
    }
    Ok(())
}

async fn cmd_discover(args: &[String]) -> Result<(), String> {
    let mut url: Option<String> = None;
    let mut cert_path: Option<String> = None;
    let mut local = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" if i + 1 < args.len() => {
                url = Some(args[i + 1].clone());
                i += 2;
            }
            "--cert" if i + 1 < args.len() => {
                cert_path = Some(args[i + 1].clone());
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
        let cert = load_optional_cert(cert_path.as_deref())?;
        let manifest = fetch_well_known(&u, cert.as_deref())
            .await
            .map_err(|e| format!("remote discovery failed: {e}"))?;
        let sig_note = match manifest.signature_hex {
            Some(_) => {
                manifest
                    .verify_signature()
                    .map_err(|e| format!("manifest signature invalid: {e}"))?;
                "VERIFIED (Ed25519)"
            }
            None => "UNSIGNED",
        };
        println!(
            "Remote ZEP service: {} (v{})",
            manifest.server_id, manifest.zep_version
        );
        println!("  Signature: {sig_note}");
        println!("  Codecs   : {:?}", manifest.codecs);
        println!("  Noise PK : {}..", &manifest.noise_static_pubkey[..16]);
        println!("  Root PK  : {}..", &manifest.root_authority_pubkey[..16]);
        for t in &manifest.transports {
            println!("  Transport: {} (0rtt={})", t.uri, t.zero_rtt);
        }
    }
    Ok(())
}

async fn probe_tcp(authority: &str, default_port: u16) -> bool {
    let host = authority.split('/').next().unwrap_or(authority);
    let addr = if host.contains(':') || host.starts_with('[') {
        host.to_owned()
    } else {
        format!("{host}:{default_port}")
    };
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(&addr)
        )
        .await,
        Ok(Ok(_))
    )
}

async fn cmd_doctor(_args: &[String]) -> Result<(), String> {
    let mut failures = 0usize;
    println!("zep doctor — v{}", env!("CARGO_PKG_VERSION"));
    println!(
        "  [PASS] host os={} arch={} pid={}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::process::id()
    );

    let dir = default_services_dir();
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            println!("  [FAIL] registry {} is a symlink", dir.display());
            failures += 1;
        }
        Ok(meta) if !meta.is_dir() => {
            println!("  [FAIL] registry {} is not a directory", dir.display());
            failures += 1;
        }
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    println!(
                        "  [FAIL] registry {} mode {mode:o} is group/world accessible (expected 0700)",
                        dir.display()
                    );
                    failures += 1;
                } else {
                    println!("  [PASS] registry {} mode {mode:o}", dir.display());
                }
            }
            #[cfg(not(unix))]
            {
                let _ = &meta;
                println!("  [PASS] registry {}", dir.display());
            }

            match discover_local_services(&dir) {
                Ok(svcs) => {
                    println!("  [PASS] {} live local service(s)", svcs.len());
                    for s in svcs {
                        println!(
                            "         • {} (pid={}, v={}, transports={})",
                            s.name,
                            s.pid,
                            s.zep_version,
                            s.transports.len()
                        );
                        for t in &s.transports {
                            let (authority, port) =
                                if let Some(a) = t.uri.strip_prefix("zep+quic://") {
                                    (a, 4433)
                                } else if let Some(a) = t.uri.strip_prefix("zep+wss://") {
                                    (a, 8443)
                                } else if let Some(a) = t.uri.strip_prefix("zep+shm://") {
                                    (a, 0)
                                } else {
                                    continue;
                                };
                            if port == 0 {
                                let ok = std::path::Path::new(authority).exists();
                                println!(
                                    "         {} {}",
                                    if ok { "[PASS]" } else { "[WARN]" },
                                    t.uri
                                );
                            } else if probe_tcp(authority, port).await {
                                println!("         [PASS] {} reachable", t.uri);
                            } else {
                                println!("         [WARN] {} not reachable", t.uri);
                            }
                        }
                    }
                }
                Err(e) => {
                    println!("  [FAIL] local discovery: {e}");
                    failures += 1;
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!(
                "  [WARN] registry {} not created yet (no local daemon has run)",
                dir.display()
            );
        }
        Err(e) => {
            println!("  [FAIL] registry {}: {e}", dir.display());
            failures += 1;
        }
    }

    if failures > 0 {
        Err(format!("{failures} doctor check(s) failed"))
    } else {
        println!("  RESULT: healthy");
        Ok(())
    }
}

async fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let mut root = env::current_dir()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    let mut url: Option<String> = None;
    let mut grant: Option<String> = None;
    let mut cert_path: Option<String> = None;
    let mut transport: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root = args[i + 1].clone();
                i += 2;
            }
            "--url" if i + 1 < args.len() => {
                url = Some(args[i + 1].clone());
                i += 2;
            }
            "--grant" if i + 1 < args.len() => {
                grant = Some(args[i + 1].clone());
                i += 2;
            }
            "--cert" if i + 1 < args.len() => {
                cert_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--transport" if i + 1 < args.len() => {
                transport = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    if let Some(remote_url) = url {
        let cert = load_optional_cert(cert_path.as_deref())?;
        let mut client = connect_remote_zep_client(
            &remote_url,
            grant.as_deref(),
            cert.as_deref(),
            transport.as_deref(),
            (1..=14).collect(),
        )
        .await?;
        let idx = client
            .cap_index()
            .await
            .map_err(|e| format!("remote CAP_INDEX failed: {e}"))?;
        println!("Remote {}: {} capabilities", remote_url, idx.entries.len());
        for e in &idx.entries {
            println!(
                "  cap_id={:<3} {:<28} tags={:<24} blake3={}",
                e.cap_id,
                e.name,
                e.tags,
                &hex_encode(&e.schema_blake3)[..16]
            );
        }
        let _ = client.close().await;
    } else {
        let worker = PcNativeWorker::new(&root);
        let idx = worker.registry().index_payload();
        println!(
            "Local {}: {} capabilities",
            worker.allowed_root().display(),
            idx.entries.len()
        );
        for e in &idx.entries {
            println!(
                "  cap_id={:<3} {:<28} tags={:<24} blake3={}",
                e.cap_id,
                e.name,
                e.tags,
                &hex_encode(&e.schema_blake3)[..16]
            );
        }
    }
    Ok(())
}

async fn cmd_call(args: &[String]) -> Result<(), String> {
    let mut root = env::current_dir()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    let mut url: Option<String> = None;
    let mut grant: Option<String> = None;
    let mut cert_path: Option<String> = None;
    let mut transport: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root = args[i + 1].clone();
                i += 2;
            }
            "--url" if i + 1 < args.len() => {
                url = Some(args[i + 1].clone());
                i += 2;
            }
            "--grant" if i + 1 < args.len() => {
                grant = Some(args[i + 1].clone());
                i += 2;
            }
            "--cert" if i + 1 < args.len() => {
                cert_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--transport" if i + 1 < args.len() => {
                transport = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    let cap_name = positional.first().ok_or(
        "usage: zep call <capability> [arg] [--root <dir>] [--url <http://...|https://...>]",
    )?;
    let arg_bytes = positional
        .get(1)
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();

    if let Some(remote_url) = url {
        let cert = load_optional_cert(cert_path.as_deref())?;
        let mut client = connect_remote_zep_client(
            &remote_url,
            grant.as_deref(),
            cert.as_deref(),
            transport.as_deref(),
            (1..=14).collect(),
        )
        .await?;
        let idx = client
            .cap_index()
            .await
            .map_err(|e| format!("remote CAP_INDEX failed: {e}"))?;
        let entry = idx
            .entries
            .iter()
            .find(|e| e.name == *cap_name)
            .ok_or_else(|| {
                let names: Vec<_> = idx.entries.iter().map(|e| e.name.as_str()).collect();
                format!(
                    "unknown remote capability '{cap_name}'; available: {}",
                    names.join(", ")
                )
            })?
            .clone();
        let res = client
            .exec(entry.cap_id, entry.schema_blake3, arg_bytes, 0)
            .await
            .map_err(|e| format!("remote EXEC failed: {e}"))?;
        let _ = client.close().await;
        if let Ok(text) = std::str::from_utf8(&res.body) {
            println!("{text}");
        } else {
            let preview = hex_encode(&res.body[..res.body.len().min(16)]);
            println!(
                "[binary result] status={} bytes={} head_hex={preview}",
                res.status,
                res.body.len()
            );
        }
        return Ok(());
    }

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
    let mut remote_url: Option<String> = None;
    let mut grant: Option<String> = None;
    let mut cert_path: Option<String> = None;
    let mut transport: Option<String> = None;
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
            "--url" if i + 1 < args.len() => {
                remote_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--grant" if i + 1 < args.len() => {
                grant = Some(args[i + 1].clone());
                i += 2;
            }
            "--cert" if i + 1 < args.len() => {
                cert_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--transport" if i + 1 < args.len() => {
                transport = Some(args[i + 1].clone());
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
            // Never exfiltrate OPENAI_API_KEY to a local/custom Ollama endpoint!
            (
                LlmProvider::OpenAi,
                env::var("OLLAMA_API_KEY").unwrap_or_default(),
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

    if let Some(url) = remote_url {
        let cert = load_optional_cert(cert_path.as_deref())?;
        let client = connect_remote_zep_client(
            &url,
            grant.as_deref(),
            cert.as_deref(),
            transport.as_deref(),
            (1..=14).collect(),
        )
        .await?;
        agent = agent.with_remote_client(client).await?;
    }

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
        if let Some(resp) = bridge.handle_jsonrpc_opt(&req) {
            writeln!(stdout, "{resp}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn trace_header_lines(bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(HEADER_SIZE) {
        return Err(format!(
            "trace input must be a non-empty multiple of {HEADER_SIZE} bytes"
        ));
    }
    let mut out = Vec::new();
    for (idx, chunk) in bytes.as_chunks::<HEADER_SIZE>().0.iter().enumerate() {
        let raw = *chunk;
        match FrameHeader::decode(&raw) {
            Ok(h) => out.push(format!(
                "#{idx:04} opcode={:?} flags=0x{:02x} lane={:?} stream={} len={} seq={} epoch={} crc=0x{:08x}",
                h.opcode,
                h.flags,
                h.lane,
                h.stream_id,
                h.payload_len,
                h.seq,
                h.epoch,
                h.header_crc32c
            )),
            Err(e) => out.push(format!("#{idx:04} INVALID ({e:?})")),
        }
    }
    Ok(out)
}

fn trace_audit_jsonl(content: &str) -> Result<Vec<String>, String> {
    let mut records = Vec::new();
    let mut lines_out = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("line {}: invalid JSON: {e}", idx + 1))?;
        let ts_unix_ms = v
            .get("ts_unix_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("line {}: missing ts_unix_ms", idx + 1))?;
        let trace_id = v
            .get("trace_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {}: missing trace_id", idx + 1))?
            .to_owned();
        let session_id = v
            .get("session_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("line {}: missing session_id", idx + 1))?;
        let subject_pubkey_hex = v
            .get("subject")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {}: missing subject", idx + 1))?
            .to_owned();
        let cap_id_u64 = v
            .get("cap_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("line {}: missing cap_id", idx + 1))?;
        let cap_id = u32::try_from(cap_id_u64)
            .map_err(|_| format!("line {}: cap_id out of u32 range", idx + 1))?;
        let args_blake3_hex = v
            .get("args_blake3")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {}: missing args_blake3", idx + 1))?
            .to_owned();
        let decision = v
            .get("decision")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {}: missing decision", idx + 1))?
            .to_owned();
        let latency_us = v
            .get("latency_us")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("line {}: missing latency_us", idx + 1))?;
        let prev_hash = v
            .get("prev_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {}: missing prev_hash", idx + 1))?
            .to_owned();
        let entry_hash = v
            .get("entry_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("line {}: missing entry_hash", idx + 1))?
            .to_owned();
        lines_out.push(format!(
            "#{idx:04} ts={ts_unix_ms} trace={trace_id} cap={cap_id} decision={decision} latency_us={latency_us} subject={}.. hash={}..",
            &subject_pubkey_hex[..subject_pubkey_hex.len().min(12)],
            &entry_hash[..entry_hash.len().min(12)],
        ));
        records.push(zep_core::AuditRecord {
            ts_unix_ms,
            trace_id,
            session_id,
            subject_pubkey_hex,
            cap_id,
            args_blake3_hex,
            decision,
            latency_us,
            prev_hash,
            entry_hash,
        });
    }
    if !zep_core::AuditLogger::verify_chain(&records) {
        return Err("AUDIT_CHAIN_TAMPERED: BLAKE3 hash chain verification failed".into());
    }
    lines_out.push(format!(
        "VERIFIED {} audit record(s) — BLAKE3 hash chain intact",
        records.len()
    ));
    Ok(lines_out)
}

fn cmd_trace(args: &[String]) -> Result<(), String> {
    let mut hex: Option<String> = None;
    let mut file: Option<String> = None;
    let mut audit: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hex" if i + 1 < args.len() => {
                hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--file" if i + 1 < args.len() => {
                file = Some(args[i + 1].clone());
                i += 2;
            }
            "--audit" if i + 1 < args.len() => {
                audit = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }
    if let Some(a) = audit {
        let content = fs::read_to_string(&a).map_err(|e| format!("failed to read '{a}': {e}"))?;
        for line in trace_audit_jsonl(&content)? {
            println!("{line}");
        }
        return Ok(());
    }
    let bytes = if let Some(h) = hex {
        decode_hex_vec(&h).map_err(|e| format!("invalid --hex: {e}"))?
    } else if let Some(f) = file {
        fs::read(&f).map_err(|e| format!("failed to read '{f}': {e}"))?
    } else {
        return Err(
            "usage: zep trace --hex <64-hex-header...> | --file <headers.bin> | --audit <audit.jsonl>"
                .into(),
        );
    };
    for line in trace_header_lines(&bytes)? {
        println!("{line}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn service_action(action: &str) -> Result<(), String> {
    let status = Command::new("systemctl")
        .args(["--user", action, "zepd"])
        .status()
        .map_err(|e| format!("systemctl --user {action} zepd: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("systemctl --user {action} zepd failed: {status}"))
    }
}

#[cfg(target_os = "macos")]
fn service_action(action: &str) -> Result<(), String> {
    let status = Command::new("launchctl")
        .args([action, "dev.zep.zepd"])
        .status()
        .map_err(|e| format!("launchctl {action} dev.zep.zepd: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("launchctl {action} dev.zep.zepd failed: {status}"))
    }
}

#[cfg(windows)]
fn service_action(action: &str) -> Result<(), String> {
    let status = Command::new("sc.exe")
        .args([action, "ZEPDaemon"])
        .status()
        .map_err(|e| format!("sc.exe {action} ZEPDaemon: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("sc.exe {action} ZEPDaemon failed: {status}"))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn service_action(_action: &str) -> Result<(), String> {
    Err("no native service manager for this target".into())
}

fn keystore_arg(args: &[String]) -> Result<PathBuf, String> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keystore" if i + 1 < args.len() => return Ok(PathBuf::from(&args[i + 1])),
            flag if !flag.starts_with("--") => return Ok(PathBuf::from(flag)),
            _ => i += 1,
        }
    }
    Err("missing --keystore <path>".into())
}

fn cmd_rotate_keys(args: &[String]) -> Result<(), String> {
    let path = keystore_arg(args)?;
    let existed = path.exists();
    let mut ring = if existed {
        zep_sec::KeyRing::load(&path).map_err(|e| format!("load {}: {e}", path.display()))?
    } else {
        zep_sec::KeyRing::generate()
    };
    if existed {
        let new_active = ring.rotate();
        ring.save(&path)
            .map_err(|e| format!("save {}: {e}", path.display()))?;
        println!("Rotated keyring {}", path.display());
        println!("  active   : {}", hex_encode(&new_active));
        if let Some(prev) = ring.previous_public() {
            println!("  previous : {} (trusted overlap)", hex_encode(&prev));
        }
    } else {
        ring.save(&path)
            .map_err(|e| format!("save {}: {e}", path.display()))?;
        println!("Created keyring {}", path.display());
        println!("  active   : {}", hex_encode(&ring.active().public_bytes()));
    }
    Ok(())
}

fn cmd_revoke_key(args: &[String]) -> Result<(), String> {
    let path = keystore_arg(args)?;
    let mut ring =
        zep_sec::KeyRing::load(&path).map_err(|e| format!("load {}: {e}", path.display()))?;
    if ring.revoke_previous() {
        ring.save(&path)
            .map_err(|e| format!("save {}: {e}", path.display()))?;
        println!(
            "Revoked previous key; active remains {}",
            hex_encode(&ring.active().public_bytes())
        );
    } else {
        println!("No previous key to revoke in {}", path.display());
    }
    Ok(())
}

fn cmd_key_info(args: &[String]) -> Result<(), String> {
    let path = keystore_arg(args)?;
    let ring =
        zep_sec::KeyRing::load(&path).map_err(|e| format!("load {}: {e}", path.display()))?;
    println!("Keyring {}", path.display());
    println!("  active   : {}", hex_encode(&ring.active().public_bytes()));
    match ring.previous_public() {
        Some(prev) => println!("  previous : {} (trusted overlap)", hex_encode(&prev)),
        None => println!("  previous : none"),
    }
    Ok(())
}

fn cmd_service(args: &[String]) -> Result<(), String> {
    let action = args
        .first()
        .filter(|a| !a.starts_with("--"))
        .map(String::as_str)
        .unwrap_or("install");
    let mut root = env::current_dir()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    let mut id = "pc-control".to_owned();
    let mut target_os = service::TargetOs::current();
    let mut policy: Option<String> = None;
    let mut audit_log: Option<String> = None;
    let mut print_only = action == "render";
    let mut i = usize::from(args.first().is_some_and(|a| !a.starts_with("--")));
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root = args[i + 1].clone();
                i += 2;
            }
            "--id" if i + 1 < args.len() => {
                id = args[i + 1].clone();
                i += 2;
            }
            "--os" if i + 1 < args.len() => {
                target_os = service::TargetOs::parse(&args[i + 1])?;
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                policy = Some(args[i + 1].clone());
                i += 2;
            }
            "--audit-log" if i + 1 < args.len() => {
                audit_log = Some(args[i + 1].clone());
                i += 2;
            }
            "--print" => {
                print_only = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let exe = env::current_exe()
        .map_err(|e| format!("current_exe: {e}"))?
        .to_string_lossy()
        .into_owned();
    let spec = service::render_service_spec(
        target_os,
        &service::ServiceOptions {
            exe: &exe,
            root: &root,
            id: &id,
            policy: policy.as_deref(),
            audit_log: audit_log.as_deref(),
        },
    )?;

    match action {
        "render" | "install" => {
            if print_only {
                println!("{}", spec.content);
                println!("# target_os: {:?}", spec.os);
                println!("# path: {}", spec.path.display());
                println!("# next: {}", spec.hint);
                return Ok(());
            }
            if let Some(parent) = spec.path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
            if let Ok(meta) = fs::symlink_metadata(&spec.path) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to overwrite symlink at {}",
                        spec.path.display()
                    ));
                }
            }
            fs::write(&spec.path, &spec.content)
                .map_err(|e| format!("write {}: {e}", spec.path.display()))?;
            println!("Wrote {}\nNext: {}", spec.path.display(), spec.hint);
            Ok(())
        }
        "uninstall" => {
            if spec.path.exists() {
                fs::remove_file(&spec.path)
                    .map_err(|e| format!("remove {}: {e}", spec.path.display()))?;
                println!("Removed {}", spec.path.display());
            } else {
                println!("Not installed: {}", spec.path.display());
            }
            Ok(())
        }
        "start" => service_action("start"),
        "stop" => service_action("stop"),
        other => Err(format!(
            "unknown service action '{other}'; use render|install|start|stop|uninstall"
        )),
    }
}

fn parse_u32_csv(s: &str) -> Result<Vec<u32>, String> {
    s.split(',')
        .filter(|x| !x.trim().is_empty())
        .map(|x| {
            x.trim()
                .parse::<u32>()
                .map_err(|e| format!("bad cap_id '{x}': {e}"))
        })
        .collect()
}

fn cmd_mint_token(args: &[String]) -> Result<(), String> {
    let mut caps: Vec<u32> = vec![1, 2, 3];
    let mut prefixes: Vec<String> = Vec::new();
    let mut ttl: u64 = 3600;
    let mut subject_override: Option<[u8; 32]> = None;
    let mut delegatable = true;
    let mut show_holder_secret = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--caps" if i + 1 < args.len() => {
                caps = parse_u32_csv(&args[i + 1])?;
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
            "--subject-pubkey" if i + 1 < args.len() => {
                subject_override = Some(
                    decode_hex32(&args[i + 1])
                        .map_err(|e| format!("invalid --subject-pubkey: {e}"))?,
                );
                i += 2;
            }
            "--no-delegatable" => {
                delegatable = false;
                i += 1;
            }
            "--show-holder-secret" => {
                show_holder_secret = true;
                i += 1;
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
    let subject_pub = subject_override.unwrap_or_else(|| holder.public_bytes());
    let tok = CapabilityToken::mint(
        &root,
        subject_pub,
        CapabilityScope {
            cap_ids: caps,
            path_prefixes: prefixes,
            max_timeout_ms: 10_000,
            max_rate_per_sec: 100,
            expires_at_unix: now + ttl,
            delegatable,
        },
    );
    let encoded = tok.encode();
    let verified = CapabilityToken::decode(&encoded)
        .and_then(|t| t.verify_chain(&root.public_bytes(), now))
        .map_err(|e| e.to_string())?;

    println!("root_pubkey   : {}", hex_encode(&root.public_bytes()));
    println!("subject_pubkey: {}", hex_encode(&verified.subject_pubkey));
    if show_holder_secret && subject_override.is_none() {
        println!("holder_secret : {}", hex_encode(&holder.to_secret_bytes()));
    }
    println!("caps          : {:?}", verified.effective_scope.cap_ids);
    println!(
        "path_prefixes : {:?}",
        verified.effective_scope.path_prefixes
    );
    println!("delegatable   : {}", verified.effective_scope.delegatable);
    println!(
        "expires_unix  : {}",
        verified.effective_scope.expires_at_unix
    );
    println!("token_bytes   : {} B", encoded.len());
    println!("token_hex     : {}", hex_encode(&encoded));
    Ok(())
}

fn cmd_attenuate_token(args: &[String]) -> Result<(), String> {
    let mut token_hex: Option<String> = None;
    let mut holder_key_hex: Option<String> = None;
    let mut next_subject_hex: Option<String> = None;
    let mut caps_override: Option<Vec<u32>> = None;
    let mut prefixes_override: Vec<String> = Vec::new();
    let mut timeout_override: Option<u32> = None;
    let mut rate_override: Option<u32> = None;
    let mut ttl_override: Option<u64> = None;
    let mut delegatable = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--token" if i + 1 < args.len() => {
                token_hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--holder-key" if i + 1 < args.len() => {
                holder_key_hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--next-subject" if i + 1 < args.len() => {
                next_subject_hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--caps" if i + 1 < args.len() => {
                caps_override = Some(parse_u32_csv(&args[i + 1])?);
                i += 2;
            }
            "--prefix" if i + 1 < args.len() => {
                prefixes_override.push(args[i + 1].clone());
                i += 2;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_override = Some(
                    args[i + 1]
                        .parse::<u32>()
                        .map_err(|e| format!("bad --timeout: {e}"))?,
                );
                i += 2;
            }
            "--rate" if i + 1 < args.len() => {
                rate_override = Some(
                    args[i + 1]
                        .parse::<u32>()
                        .map_err(|e| format!("bad --rate: {e}"))?,
                );
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => {
                ttl_override = Some(
                    args[i + 1]
                        .parse::<u64>()
                        .map_err(|e| format!("bad --ttl: {e}"))?,
                );
                i += 2;
            }
            "--delegatable" => {
                delegatable = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let tok_hex = token_hex.ok_or(
        "usage: zep attenuate-token --token <hex> --holder-key <64-hex> --next-subject <64-hex> [--caps 1,2] [--prefix /sub] [--ttl 300]",
    )?;
    let key_hex = holder_key_hex.ok_or("missing --holder-key <64-hex>")?;
    let next_hex = next_subject_hex.ok_or("missing --next-subject <64-hex>")?;

    let tok_bytes = decode_hex_vec(&tok_hex).map_err(|e| format!("invalid --token hex: {e}"))?;
    let holder_secret =
        decode_hex32(&key_hex).map_err(|e| format!("invalid --holder-key hex: {e}"))?;
    let next_subject =
        decode_hex32(&next_hex).map_err(|e| format!("invalid --next-subject hex: {e}"))?;

    let parent_tok =
        CapabilityToken::decode(&tok_bytes).map_err(|e| format!("decode token: {e}"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let parent_verified = parent_tok
        .verify_chain(&parent_tok.issuer_pubkey, now)
        .map_err(|e| format!("parent token verification failed: {e}"))?;
    let parent_scope = &parent_verified.effective_scope;

    let narrowed_scope = CapabilityScope {
        cap_ids: caps_override.unwrap_or_else(|| parent_scope.cap_ids.clone()),
        path_prefixes: if prefixes_override.is_empty() {
            parent_scope.path_prefixes.clone()
        } else {
            prefixes_override
        },
        max_timeout_ms: timeout_override
            .map(|t| t.min(parent_scope.max_timeout_ms))
            .unwrap_or(parent_scope.max_timeout_ms),
        max_rate_per_sec: rate_override
            .map(|r| r.min(parent_scope.max_rate_per_sec))
            .unwrap_or(parent_scope.max_rate_per_sec),
        expires_at_unix: ttl_override
            .map(|t| now.saturating_add(t).min(parent_scope.expires_at_unix))
            .unwrap_or(parent_scope.expires_at_unix),
        delegatable,
    };

    let holder_kp = AuthorityKeypair::from_secret_bytes(holder_secret);
    let attenuated = parent_tok
        .attenuate(&holder_kp, narrowed_scope, next_subject)
        .map_err(|e| format!("attenuation failed: {e}"))?;
    let encoded = attenuated.encode();
    let verified = CapabilityToken::decode(&encoded)
        .and_then(|t| t.verify_chain(&attenuated.issuer_pubkey, now))
        .map_err(|e| format!("attenuated chain verification failed: {e}"))?;

    println!("root_pubkey   : {}", hex_encode(&attenuated.issuer_pubkey));
    println!("subject_pubkey: {}", hex_encode(&verified.subject_pubkey));
    println!("hops          : {}", attenuated.attenuations.len());
    println!("caps          : {:?}", verified.effective_scope.cap_ids);
    println!(
        "path_prefixes : {:?}",
        verified.effective_scope.path_prefixes
    );
    println!("delegatable   : {}", verified.effective_scope.delegatable);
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
        "conformance" => cmd_conformance(&args[2..]).await,
        "bench" => cmd_bench(&args[2..]),
        "daemon" => cmd_daemon(&args[2..]).await,
        "discover" => cmd_discover(&args[2..]).await,
        "doctor" => cmd_doctor(&args[2..]).await,
        "inspect" => cmd_inspect(&args[2..]).await,
        "service" => cmd_service(&args[2..]),
        "trace" => cmd_trace(&args[2..]),
        "rotate-keys" => cmd_rotate_keys(&args[2..]),
        "revoke-key" => cmd_revoke_key(&args[2..]),
        "key-info" => cmd_key_info(&args[2..]),
        "call" => cmd_call(&args[2..]).await,
        "chat" => cmd_chat(&args[2..]).await,
        "mcp-bridge" => cmd_mcp_bridge(&args[2..]),
        "wrap-mcp" => cmd_mcp_bridge(&args[2..]),
        "mint-token" => cmd_mint_token(&args[2..]),
        "attenuate-token" => cmd_attenuate_token(&args[2..]),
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

#[cfg(test)]
mod tests {
    use super::*;
    use zep_wire::{Lane, Opcode};

    #[test]
    fn trace_decodes_valid_and_invalid_headers() {
        let header = FrameHeader::new(Opcode::Exec, 0x01, Lane::ToolCall, 7, 3, 9, 2).encode();
        let lines = trace_header_lines(&header).unwrap();
        assert!(lines[0].contains("opcode=Exec"));
        assert!(lines[0].contains("stream=7"));
        assert!(lines[0].contains("len=3"));
        assert!(lines[0].contains("seq=9"));

        let mut bad = header.to_vec();
        bad[0] ^= 0xff;
        assert!(trace_header_lines(&bad).unwrap()[0].contains("INVALID"));
        assert!(trace_header_lines(&header[..HEADER_SIZE - 1]).is_err());
    }

    #[test]
    fn service_spec_renders_platform_launcher() {
        let spec = service::render_service_spec(
            service::TargetOs::current(),
            &service::ServiceOptions {
                exe: "/usr/local/bin/zep",
                root: "/tmp/root",
                id: "pc",
                policy: None,
                audit_log: None,
            },
        )
        .unwrap();
        #[cfg(target_os = "linux")]
        assert!(spec
            .content
            .contains("ExecStart=/usr/local/bin/zep daemon --root /tmp/root --id pc"));
        #[cfg(target_os = "macos")]
        assert!(spec.content.contains("<string>/usr/local/bin/zep</string>"));
        #[cfg(windows)]
        assert!(spec.content.contains("sc.exe create ZEPDaemon"));
        assert!(
            spec.hint.contains("systemctl")
                || spec.hint.contains("launchctl")
                || spec.hint.contains("elevated")
                || spec.hint.contains("manually")
        );
    }

    #[test]
    fn rotate_and_revoke_keyring_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "zep-cli-keys-{}-{}",
            std::process::id(),
            zep_sec::random_u64()
        ));
        let path = dir.join("keys.zep");
        let arg = vec!["--keystore".to_owned(), path.to_string_lossy().into_owned()];
        cmd_rotate_keys(&arg).unwrap(); // create active
        cmd_rotate_keys(&arg).unwrap(); // rotate: previous + active
        assert_eq!(
            zep_sec::KeyRing::load(&path).unwrap().trusted_roots().len(),
            2
        );
        cmd_revoke_key(&arg).unwrap();
        assert_eq!(
            zep_sec::KeyRing::load(&path).unwrap().trusted_roots().len(),
            1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trace_audit_log_verifies_valid_and_detects_tamper() {
        let mut logger = zep_core::AuditLogger::new(64);
        let r1 = logger.record(
            1000,
            "tr-1",
            1,
            "11".repeat(32).as_str(),
            1,
            "aa",
            "allow_ok",
            50,
        );
        let r2 = logger.record(
            1001,
            "tr-2",
            1,
            "11".repeat(32).as_str(),
            2,
            "bb",
            "deny",
            12,
        );
        let valid_jsonl = format!(
            "{}\n{}\n",
            zep_core::AuditLogger::format_jsonl(&r1),
            zep_core::AuditLogger::format_jsonl(&r2)
        );
        let out = trace_audit_jsonl(&valid_jsonl).unwrap();
        assert_eq!(out.len(), 3);
        assert!(out[2].contains("VERIFIED 2 audit record(s)"));

        let tampered = valid_jsonl.replace("\"allow_ok\"", "\"deny\"");
        let err = trace_audit_jsonl(&tampered).unwrap_err();
        assert!(err.contains("AUDIT_CHAIN_TAMPERED"));
    }
}
