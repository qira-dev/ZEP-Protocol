#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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

    // When no grant was supplied, persist the generated CSPRNG secret to a private 0600 file so
    // a local client can complete `POST /zep/token` without the secret ever hitting stdout.
    let grant_file_path = if generated_ephemeral {
        match write_owner_grant_file(&server_id, &grant) {
            Ok(path) => Some(path),
            Err(e) => {
                eprintln!("zepd failed to persist the ephemeral owner grant: {e}");
                std::process::exit(1);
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
    if let Some(ref grant_path) = grant_file_path {
        eprintln!(
            "  Notice    : ZEP_OWNER_GRANT was unset; generated a CSPRNG grant secret (mode 0600)."
        );
        eprintln!("  Grant file : {}", grant_path.display());
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());

    wait_for_shutdown_signal().await;
    daemon.shutdown().await;
    if let Some(ref cert_path) = write_cert_path {
        let _ = fs::remove_file(cert_path);
    }
    if let Some(ref grant_path) = grant_file_path {
        let _ = fs::remove_file(grant_path);
    }
}

/// Private runtime directory for the ephemeral owner grant (`$XDG_RUNTIME_DIR/zep` on Unix,
/// `%LOCALAPPDATA%\zep` on Windows, a user-scoped temp dir otherwise).
fn owner_grant_dir() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("zep");
        }
    }
    #[cfg(windows)]
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("zep");
        }
    }
    let user = env::var("USER")
        .or_else(|_| env::var("USERNAME"))
        .unwrap_or_else(|_| "user".to_owned());
    env::temp_dir().join(format!("zep-{user}"))
}

fn owner_grant_file_name(server_id: &str) -> String {
    let safe_id: String = server_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("owner_grant_{safe_id}")
}

fn write_owner_grant_file(server_id: &str, grant: &str) -> std::io::Result<PathBuf> {
    write_owner_grant_file_in(&owner_grant_dir(), server_id, grant)
}

fn write_owner_grant_file_in(dir: &Path, server_id: &str, grant: &str) -> std::io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let path = dir.join(owner_grant_file_name(server_id));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    file.write_all(grant.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn owner_grant_file_is_private_and_path_sanitized() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("zep-grant-test-{}-{stamp}", std::process::id()));

        let path = write_owner_grant_file_in(&dir, "../pc/control", "c0ffee").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "c0ffee");
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            "owner_grant____pc_control"
        );
        assert!(!path.file_name().unwrap().to_string_lossy().contains(".."));
        assert!(!path.file_name().unwrap().to_string_lossy().contains('/'));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                file_mode, 0o600,
                "grant file must not be group/world readable"
            );
            assert_eq!(dir_mode, 0o700, "grant dir must be owner-only");
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
