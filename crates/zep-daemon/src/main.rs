#![forbid(unsafe_code)]

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use zep_daemon::{DaemonConfig, RunningDaemon};
use zep_net::{decode_hex32, default_services_dir, hex_encode};
use zep_sec::random_bytes;

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let mut root_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut quic_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let mut wss_addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut http_addr: SocketAddr = "127.0.0.1:8820".parse().unwrap();
    let mut server_id = "pc-control".to_owned();
    let mut register_local = true;
    let mut enable_0rtt = false;
    let mut allow_remote_token_exchange = false;
    let mut approval_required_caps: Vec<u32> = Vec::new();
    let mut owner_approval_pubkey: Option<[u8; 32]> = None;
    let mut shm_socket_path: Option<PathBuf> = None;
    let mut wal_dir: Option<PathBuf> = None;
    let mut write_cert_path: Option<PathBuf> = None;

    let (grant, generated_ephemeral) = match env::var("ZEP_OWNER_GRANT") {
        Ok(v) if !v.trim().is_empty() => (v, false),
        _ => {
            let mut secret = [0u8; 32];
            random_bytes(&mut secret);
            (hex_encode(&secret), true)
        }
    };

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--quic" if i + 1 < args.len() => {
                quic_addr = args[i + 1].parse().expect("valid --quic host:port");
                i += 2;
            }
            "--wss" if i + 1 < args.len() => {
                wss_addr = args[i + 1].parse().expect("valid --wss host:port");
                i += 2;
            }
            "--http" if i + 1 < args.len() => {
                http_addr = args[i + 1].parse().expect("valid --http host:port");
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
                            .expect("valid comma-separated u32 cap IDs")
                    })
                    .collect();
                i += 2;
            }
            "--owner-approval-pubkey" if i + 1 < args.len() => {
                owner_approval_pubkey = Some(
                    decode_hex32(&args[i + 1]).expect("valid 64-char hex Ed25519 approval pubkey"),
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
            "--write-cert" if i + 1 < args.len() => {
                write_cert_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--enable-0rtt" => {
                enable_0rtt = true;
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
        allow_remote_token_exchange,
        shm_socket_path,
        wal_dir,
    };

    let daemon = match RunningDaemon::start(cfg).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("zepd failed to start: {e}");
            std::process::exit(1);
        }
    };

    if let Some(ref cert_path) = write_cert_path {
        if let Err(e) = std::fs::write(cert_path, &daemon.cert.cert_der) {
            eprintln!(
                "zepd failed to write TLS cert to '{}': {e}",
                cert_path.display()
            );
            daemon.shutdown().await;
            std::process::exit(1);
        }
    }

    println!("zepd v{} ONLINE", env!("CARGO_PKG_VERSION"));
    println!(
        "  Discovery : http://{}/.well-known/zep.json",
        daemon.http_addr
    );
    println!("  QUIC TLS  : zep+quic://{}", daemon.quic_addr);
    println!("  WSS TLS   : zep+wss://{}/zep", daemon.wss_addr);
    if let Some(ref shm) = daemon.shm_socket_path {
        println!("  SHM IPC   : zep+shm://{}", shm.display());
    }
    if let Some(ref cert_path) = write_cert_path {
        println!("  TLS Cert  : {}", cert_path.display());
    }
    if generated_ephemeral {
        eprintln!(
            "  Notice    : ZEP_OWNER_GRANT was unset; generated an ephemeral CSPRNG grant secret for this process."
        );
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());

    wait_for_shutdown_signal().await;
    daemon.shutdown().await;
    if let Some(ref cert_path) = write_cert_path {
        let _ = std::fs::remove_file(cert_path);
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
