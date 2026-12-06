#![forbid(unsafe_code)]

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use zep_daemon::{DaemonConfig, RunningDaemon};
use zep_net::default_services_dir;

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let mut root_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut quic_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let mut wss_addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut http_addr: SocketAddr = "127.0.0.1:8820".parse().unwrap();
    let mut server_id = "pc-control".to_owned();
    let mut register_local = true;
    let grant = env::var("ZEP_OWNER_GRANT").unwrap_or_else(|_| "zep-local-dev-grant".to_owned());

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
        owner_approval_pubkey: None,
        approval_required_caps: Vec::new(),
    };

    let daemon = match RunningDaemon::start(cfg).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("zepd failed to start: {e}");
            std::process::exit(1);
        }
    };

    println!("zepd v{} ONLINE", env!("CARGO_PKG_VERSION"));
    println!(
        "  Discovery : http://{}/.well-known/zep.json",
        daemon.http_addr
    );
    println!("  QUIC 0-RTT: zep+quic://{}", daemon.quic_addr);
    println!("  WSS TLS   : zep+wss://{}/zep", daemon.wss_addr);
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let _ = tokio::signal::ctrl_c().await;
    daemon.shutdown().await;
}
