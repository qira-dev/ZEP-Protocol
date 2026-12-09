#![forbid(unsafe_code)]

//! Production Multi-Transport ZEP Daemon (`zepd`).
//!
//! Serves native ZEP v7.0.1 simultaneously across:
//! - `zep+quic://` (TLS 1.3 + optional 0-RTT with mandatory Noise_IK anti-replay strike register)
//! - `zep+wss://` (TLS 1.3 Binary WebSocket — Cloudflare Tunnel / HTTP reverse-proxy ready)
//! - `zep+shm://` (Linux sealed `memfd` rings over `0600` Unix domain socket with `SO_PEERCRED`)
//! - HTTP Discovery (`GET /.well-known/zep.json`) & Zero-Trust Token Exchange (`POST /zep/token`)
//! - Local zero-config service registry (`$XDG_RUNTIME_DIR/zep/services.d/<name>.json`)
//!
//! Enforces `Noise_IK` E2EE, `ZPOP` Ed25519 Proof-of-Possession authentication, full `zep-cap`
//! scope enforcement (`cap_ids`, `path_prefixes`, `max_timeout_ms`, per-session `RateLimiter`,
//! mid-session expiry), constant-time `BLAKE3` schema pinning, `EXEC_DAG` batching with
//! post-`$PREV`-expansion approval gates, `FlowController` (`WINDOW_UPDATE`), `JobWal` (`RESUME`),
//! `HEARTBEAT`, `CANCEL`, `SUBSCRIBE`/`EVENT`, and session-bound cryptographic approvals.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use zep_bridge::PcNativeWorker;
use zep_core::{
    AuditLogger, CircuitBreaker, DagRunner, FlowController, JobWal, SessionFsm, StreamTable,
    SubscriptionBroker, TenantQuotaLimits, TenantQuotaTracker, MAX_DAG_STEPS,
};
use zep_net::{
    decode_hex32, default_services_dir, generate_self_signed_localhost, hex_encode,
    write_local_descriptor, AuthDiscovery, LocalServiceDescriptor, NetError, NoiseIkStrikeRegister,
    QuicServer, SelfSignedCert, TokenExchangeRequest, TokenExchangeResponse, TransportEndpoint,
    WsServer, ZepDiscoveryManifest, ZepTransport, TOKEN_EXCHANGE_PATH, WELL_KNOWN_PATH,
};
use zep_sec::{
    is_safe_path_within, random_u64, verify_approval_bound, verify_auth_with_pop_any,
    AuthorityKeypair, CapabilityScope, CapabilityToken, NoiseHandshake, PolicyDecision,
    PolicyEngine, PolicyRequest, RateLimiter, StaticKeypair, VerifiedCapability,
};
use zep_wire::{
    flags, schema_hash, ApprovalReqPayload, ApprovalRespPayload, CapIndexPayload, DagStep,
    ErrorCode, ErrorPayload, ExecDagRequest, ExecRequest, Lane, MediaType, Opcode, ResultPayload,
    ResumePayload, SubscribePayload, WindowUpdatePayload, MAX_FRAME_PAYLOAD,
};

const MAX_CONCURRENT_CONNS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_MAX_HEADER_BYTES: usize = 16 * 1024;
const HTTP_MAX_BODY_BYTES: usize = 64 * 1024;
const TOKEN_FAIL_WINDOW: Duration = Duration::from_secs(60);
const TOKEN_MAX_FAILS_PER_WINDOW: usize = 20;
const EXEC_CACHE_MAX_ENTRIES: usize = 64;
const EXEC_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;
const PREV_TOKEN: &[u8] = b"$PREV";
const STEP_PREFIX: &[u8] = b"$STEP[";

#[derive(Clone)]
pub struct DaemonConfig {
    pub server_id: String,
    pub root_dir: PathBuf,
    pub quic_addr: SocketAddr,
    pub wss_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub services_dir: Option<PathBuf>,
    pub owner_grant_secret: String,
    /// Optional trusted owner Ed25519 pubkey for `APPROVAL_RESP` verification.
    pub owner_approval_pubkey: Option<[u8; 32]>,
    /// Optional cap IDs requiring cryptographic `APPROVAL_REQ`/`APPROVAL_RESP` before execution.
    pub approval_required_caps: Vec<u32>,
    /// Enables QUIC TLS 1.3 0-RTT early data (protected by `NoiseIkStrikeRegister`).
    pub enable_0rtt: bool,
    /// Compresses large `RESULT` payloads with Zstd (`flags::COMPRESSED_ZSTD`).
    pub enable_zstd: bool,
    /// Allows non-loopback peers to call `POST /zep/token` (default `false` — loopback only).
    pub allow_remote_token_exchange: bool,
    /// Optional Linux Unix domain socket path for native `zep+shm://` sealed memfd ring sessions.
    pub shm_socket_path: Option<PathBuf>,
    /// Optional directory for disk-backed `JobWal` supporting `Opcode::Resume(job_id, byte_offset)`.
    pub wal_dir: Option<PathBuf>,
    /// Optional dual-key rotation keyring (`ZEP-KEYRING-V1`). When set, the daemon loads the
    /// active key for minting and trusts the active + previous key for token verification.
    pub keystore_path: Option<PathBuf>,
    /// Optional local declarative `ZEP-POLICY-V1` Policy-as-Code file (`--policy`).
    pub policy_path: Option<PathBuf>,
    /// Optional append-only BLAKE3 hash-chained JSONL audit log path (`--audit-log`).
    pub audit_log_path: Option<PathBuf>,
    /// Optional per-`subject_pubkey` multi-tenant resource quotas.
    pub quota_limits: Option<TenantQuotaLimits>,
    /// Additional federated root issuer Ed25519 public keys trusted by this daemon.
    pub trusted_issuers: Vec<[u8; 32]>,
    /// Optional OIDC bearer credential accepted via `grant_type: "oidc_bearer"` on `/zep/token`.
    pub oidc_bearer_secret: Option<String>,
}

impl std::fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("server_id", &self.server_id)
            .field("root_dir", &self.root_dir)
            .field("quic_addr", &self.quic_addr)
            .field("wss_addr", &self.wss_addr)
            .field("http_addr", &self.http_addr)
            .field("services_dir", &self.services_dir)
            .field("owner_grant_secret", &"<redacted>")
            .field("owner_approval_pubkey", &self.owner_approval_pubkey)
            .field("approval_required_caps", &self.approval_required_caps)
            .field("enable_0rtt", &self.enable_0rtt)
            .field("enable_zstd", &self.enable_zstd)
            .field(
                "allow_remote_token_exchange",
                &self.allow_remote_token_exchange,
            )
            .field("shm_socket_path", &self.shm_socket_path)
            .field("wal_dir", &self.wal_dir)
            .field("keystore_path", &self.keystore_path)
            .field("policy_path", &self.policy_path)
            .field("audit_log_path", &self.audit_log_path)
            .field("quota_limits", &self.quota_limits)
            .field("trusted_issuers_count", &self.trusted_issuers.len())
            .field(
                "oidc_bearer_secret",
                &self.oidc_bearer_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl DaemonConfig {
    pub fn local_ephemeral(root_dir: PathBuf, owner_grant_secret: impl Into<String>) -> Self {
        let zero: SocketAddr = "127.0.0.1:0".parse().unwrap();
        Self {
            server_id: format!("zepd-{}", std::process::id()),
            root_dir,
            quic_addr: zero,
            wss_addr: zero,
            http_addr: zero,
            services_dir: Some(default_services_dir()),
            owner_grant_secret: owner_grant_secret.into(),
            owner_approval_pubkey: None,
            approval_required_caps: Vec::new(),
            enable_0rtt: true,
            enable_zstd: false,
            allow_remote_token_exchange: false,
            shm_socket_path: None,
            wal_dir: None,
            keystore_path: None,
            policy_path: None,
            audit_log_path: None,
            quota_limits: None,
            trusted_issuers: Vec::new(),
            oidc_bearer_secret: None,
        }
    }
}

struct TokenFailLimiter {
    attempts: HashMap<IpAddr, VecDeque<Instant>>,
}

impl TokenFailLimiter {
    fn new() -> Self {
        Self {
            attempts: HashMap::new(),
        }
    }

    fn is_blocked(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let q = self.attempts.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.saturating_duration_since(front) >= TOKEN_FAIL_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        q.len() >= TOKEN_MAX_FAILS_PER_WINDOW
    }

    fn record_failure(&mut self, ip: IpAddr) {
        let now = Instant::now();
        if self.attempts.len() > 1024 && !self.attempts.contains_key(&ip) {
            self.attempts.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= TOKEN_FAIL_WINDOW {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if self.attempts.len() > 1024 {
                if let Some((&oldest_ip, _)) = self
                    .attempts
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                {
                    self.attempts.remove(&oldest_ip);
                }
            }
        }
        self.attempts.entry(ip).or_default().push_back(now);
    }
}

struct WalState {
    wal: JobWal,
}

/// Private runtime directory for ephemeral owner grant files (`0700` dir, `0600` file).
pub fn owner_grant_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("zep");
        }
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("zep");
        }
    }
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "user".to_owned());
    std::env::temp_dir().join(format!("zep-{user}"))
}

/// Atomically writes the ephemeral `ZEP_OWNER_GRANT` to a mode-`0600` runtime file so it is
/// never exposed via process arguments or terminal logs.
pub fn write_owner_grant_file(server_id: &str, grant: &str) -> std::io::Result<PathBuf> {
    write_owner_grant_file_in(&owner_grant_dir(), server_id, grant)
}

pub fn write_owner_grant_file_in(
    dir: &Path,
    server_id: &str,
    grant: &str,
) -> std::io::Result<PathBuf> {
    use std::io::Write as _;
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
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
    let path = dir.join(format!("owner_grant_{safe_id}"));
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

struct DaemonState {
    worker: PcNativeWorker,
    noise_kp: StaticKeypair,
    root_auth: AuthorityKeypair,
    trusted_roots: Vec<[u8; 32]>,
    owner_grant_hash: [u8; 32],
    oidc_bearer_hash: Option<[u8; 32]>,
    owner_approval_pubkey: [u8; 32],
    approval_required_caps: Vec<u32>,
    allow_remote_token_exchange: bool,
    enable_zstd: bool,
    manifest: ZepDiscoveryManifest,
    strike_register: NoiseIkStrikeRegister,
    token_fails: Mutex<TokenFailLimiter>,
    wal: Option<Mutex<WalState>>,
    policy: Option<PolicyEngine>,
    audit: Mutex<AuditLogger>,
    audit_log_path: Option<PathBuf>,
    circuit_breaker: Mutex<CircuitBreaker>,
    quotas: Mutex<TenantQuotaTracker>,
    conn_sem: Arc<Semaphore>,
}

pub struct RunningDaemon {
    pub quic_addr: SocketAddr,
    pub wss_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub shm_socket_path: Option<PathBuf>,
    pub cert: SelfSignedCert,
    pub noise_pubkey: [u8; 32],
    pub root_authority_pubkey: [u8; 32],
    pub manifest: ZepDiscoveryManifest,
    descriptor_path: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningDaemon {
    pub async fn start(cfg: DaemonConfig) -> Result<Self, NetError> {
        if cfg.owner_grant_secret.trim().is_empty() {
            return Err(NetError::Transport(
                "owner_grant_secret must not be empty".into(),
            ));
        }
        if !cfg.http_addr.ip().is_loopback() && !cfg.allow_remote_token_exchange {
            return Err(NetError::Transport(format!(
                "refusing to bind the HTTP control plane to non-loopback {} without \
                 --allow-remote-token-exchange; terminate TLS at a trusted reverse proxy \
                 (Cloudflare/Nginx/Envoy) before exposing it",
                cfg.http_addr
            )));
        }

        let cert = generate_self_signed_localhost()?;
        let quic_srv = Arc::new(if cfg.enable_0rtt {
            QuicServer::bind_0rtt(cfg.quic_addr, &cert)?
        } else {
            QuicServer::bind(cfg.quic_addr, &cert)?
        });
        let quic_addr = quic_srv.local_addr()?;

        let ws_srv = Arc::new(WsServer::bind(cfg.wss_addr, &cert).await?);
        let wss_addr = ws_srv.local_addr()?;

        let http_listener = TcpListener::bind(cfg.http_addr).await?;
        let http_addr = http_listener.local_addr()?;

        let wal = if let Some(ref dir) = cfg.wal_dir {
            Some(Mutex::new(WalState {
                wal: JobWal::open(dir)?,
            }))
        } else {
            None
        };

        let worker = PcNativeWorker::new(&cfg.root_dir);
        let noise_kp = StaticKeypair::generate();
        let (root_auth, mut trusted_roots) = match &cfg.keystore_path {
            Some(path) => {
                let ring = if path.exists() {
                    zep_sec::KeyRing::load(path)?
                } else {
                    let ring = zep_sec::KeyRing::generate();
                    ring.save(path)?;
                    ring
                };
                (ring.active().clone(), ring.trusted_roots())
            }
            None => {
                let key = AuthorityKeypair::generate();
                let roots = vec![key.public_bytes()];
                (key, roots)
            }
        };
        for extra in &cfg.trusted_issuers {
            if !trusted_roots.contains(extra) {
                trusted_roots.push(*extra);
            }
        }
        let owner_approval_pubkey = cfg
            .owner_approval_pubkey
            .unwrap_or_else(|| root_auth.public_bytes());

        let idx_canon = worker
            .registry()
            .index_payload()
            .try_encode_canon()
            .map_err(NetError::Wire)?;
        let cap_digest = hex_encode(&schema_hash(&idx_canon));
        let noise_pub_hex = hex_encode(&noise_kp.public_bytes());
        let root_pub_hex = hex_encode(&root_auth.public_bytes());

        #[allow(unused_mut)]
        let mut transports = vec![
            TransportEndpoint {
                uri: format!("zep+quic://{quic_addr}"),
                zero_rtt: cfg.enable_0rtt,
            },
            TransportEndpoint {
                uri: format!("zep+wss://{wss_addr}/zep"),
                zero_rtt: false,
            },
        ];
        #[cfg(target_os = "linux")]
        if let Some(ref sock) = cfg.shm_socket_path {
            transports.insert(
                0,
                TransportEndpoint {
                    uri: format!("zep+shm://{}", sock.display()),
                    zero_rtt: false,
                },
            );
        }

        let mut manifest = ZepDiscoveryManifest {
            zep_version: env!("CARGO_PKG_VERSION").to_owned(),
            wire_version: zep_wire::ZEP_VERSION,
            codecs: vec!["zep-canon".into(), "rkyv".into()],
            server_id: cfg.server_id.clone(),
            noise_static_pubkey: noise_pub_hex.clone(),
            root_authority_pubkey: root_pub_hex.clone(),
            transports: transports.clone(),
            auth: Some(AuthDiscovery {
                token_exchange_url: format!("http://{http_addr}{TOKEN_EXCHANGE_PATH}"),
                methods: {
                    let mut m = vec!["owner_grant".into()];
                    if cfg
                        .oidc_bearer_secret
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                    {
                        m.push("oidc_bearer".into());
                    }
                    m
                },
            }),
            capabilities_digest_blake3: cap_digest.clone(),
            signature_hex: None,
        };
        manifest.sign(&root_auth);

        let descriptor_path = if let Some(ref dir) = cfg.services_dir {
            let desc = LocalServiceDescriptor {
                name: cfg.server_id.clone(),
                pid: std::process::id(),
                zep_version: env!("CARGO_PKG_VERSION").to_owned(),
                transports,
                http_discovery_url: Some(format!("http://{http_addr}{WELL_KNOWN_PATH}")),
                noise_static_pubkey: noise_pub_hex,
                root_authority_pubkey: root_pub_hex,
                capabilities_digest_blake3: cap_digest,
            };
            Some(write_local_descriptor(dir, &desc)?)
        } else {
            None
        };

        let policy = match &cfg.policy_path {
            Some(p) => {
                let raw = fs::read_to_string(p).map_err(NetError::Io)?;
                let eng = PolicyEngine::parse_dsl(&raw)
                    .map_err(|e| NetError::Transport(format!("invalid --policy file: {e}")))?;
                Some(eng)
            }
            None => None,
        };
        let quota_limits = cfg.quota_limits.unwrap_or(TenantQuotaLimits {
            max_concurrent_conns: 64,
            max_active_jobs: 16,
            max_calls_per_minute: 10_000,
        });

        let owner_grant_hash = *blake3::hash(cfg.owner_grant_secret.as_bytes()).as_bytes();
        let oidc_bearer_hash = cfg
            .oidc_bearer_secret
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| *blake3::hash(s.as_bytes()).as_bytes());
        let initial_audit_hash = cfg
            .audit_log_path
            .as_deref()
            .and_then(load_last_audit_hash)
            .unwrap_or([0u8; 32]);
        let state = Arc::new(DaemonState {
            worker,
            noise_kp: noise_kp.clone(),
            root_auth: root_auth.clone(),
            trusted_roots,
            owner_grant_hash,
            oidc_bearer_hash,
            owner_approval_pubkey,
            approval_required_caps: cfg.approval_required_caps,
            allow_remote_token_exchange: cfg.allow_remote_token_exchange,
            enable_zstd: cfg.enable_zstd,
            manifest: manifest.clone(),
            strike_register: NoiseIkStrikeRegister::default(),
            token_fails: Mutex::new(TokenFailLimiter::new()),
            wal,
            policy,
            audit: Mutex::new(AuditLogger::with_last_hash(4096, initial_audit_hash)),
            audit_log_path: cfg.audit_log_path,
            circuit_breaker: Mutex::new(CircuitBreaker::new(8, Duration::from_secs(5))),
            quotas: Mutex::new(TenantQuotaTracker::new(quota_limits)),
            conn_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        // 1. HTTP discovery (`/.well-known/zep.json`) + token exchange (`/zep/token`)
        {
            let st = Arc::clone(&state);
            let mut rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = http_listener.accept() => {
                            if let Ok((stream, peer_addr)) = res {
                                let Ok(permit) = Arc::clone(&st.conn_sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let st2 = Arc::clone(&st);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_http_conn(stream, peer_addr, st2).await;
                                });
                            }
                        }
                    }
                }
            }));
        }

        // 2. QUIC (TLS 1.3) — spawn handshake + accept_bi per connection with timeout (no HoL DoS!)
        {
            let st = Arc::clone(&state);
            let mut rx = shutdown_rx.clone();
            let q = Arc::clone(&quic_srv);
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        maybe_inc = q.accept_incoming() => {
                            let Some(incoming) = maybe_inc else { break };
                            let Ok(permit) = Arc::clone(&st.conn_sem).try_acquire_owned() else {
                                drop(incoming);
                                continue;
                            };
                            let st2 = Arc::clone(&st);
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Ok(Ok(conn)) = tokio::time::timeout(
                                    HANDSHAKE_TIMEOUT,
                                    QuicServer::finish_accept(incoming),
                                )
                                .await
                                {
                                    serve_zep_transport(conn, st2).await;
                                }
                            });
                        }
                    }
                }
            }));
        }

        // 3. Binary WebSocket over TLS 1.3 (`zep+wss://`) — spawn TLS+WS handshake per connection!
        {
            let st = Arc::clone(&state);
            let mut rx = shutdown_rx.clone();
            let w = Arc::clone(&ws_srv);
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = w.accept_tcp() => {
                            if let Ok((tcp, acceptor)) = res {
                                let Ok(permit) = Arc::clone(&st.conn_sem).try_acquire_owned() else {
                                    drop(tcp);
                                    continue;
                                };
                                let st2 = Arc::clone(&st);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Ok(Ok(conn)) = tokio::time::timeout(
                                        HANDSHAKE_TIMEOUT,
                                        WsServer::handshake_ws(acceptor, tcp),
                                    )
                                    .await
                                    {
                                        serve_zep_transport(conn, st2).await;
                                    }
                                });
                            }
                        }
                    }
                }
            }));
        }

        // 4. Optional Linux `zep+shm://` Unix domain socket listener with SO_PEERCRED UID check
        #[allow(unused_mut)]
        let mut active_shm_path = None;
        #[cfg(target_os = "linux")]
        if let Some(sock_path) = cfg.shm_socket_path {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if let Ok(meta) = fs::symlink_metadata(&sock_path) {
                if meta.file_type().is_symlink() {
                    return Err(NetError::Transport(
                        "refusing to bind shm socket over symlink".into(),
                    ));
                }
                let _ = fs::remove_file(&sock_path);
            }
            if let Some(parent) = sock_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
            let expected_uid = fs::metadata(&sock_path)?.uid();
            active_shm_path = Some(sock_path);

            let st = Arc::clone(&state);
            let mut rx = shutdown_rx;
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = listener.accept() => {
                            if let Ok((unix_stream, _)) = res {
                                let Ok(permit) = Arc::clone(&st.conn_sem).try_acquire_owned() else {
                                    drop(unix_stream);
                                    continue;
                                };
                                let st2 = Arc::clone(&st);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let Ok(std_stream) = unix_stream.into_std() else { return };
                                    let _ = std_stream.set_nonblocking(false);
                                    let bootstrap = tokio::task::spawn_blocking(move || {
                                        let cred = zep_shm::peer_cred(&std_stream)?;
                                        if cred.uid != expected_uid {
                                            return Err(std::io::Error::new(
                                                std::io::ErrorKind::PermissionDenied,
                                                "SO_PEERCRED uid mismatch",
                                            ));
                                        }
                                        let (ch, cred) = zep_shm::ShmChannel::accept_over_unix(
                                            &std_stream,
                                            zep_shm::DEFAULT_RING_SIZE,
                                            1,
                                        )?;
                                        Ok((ch, cred.pid))
                                    })
                                    .await;
                                    if let Ok(Ok((ch, pid))) = bootstrap {
                                        let transport =
                                            zep_net::ShmTransport::new_with_peer_pid(ch, pid);
                                        serve_zep_transport(transport, st2).await;
                                    }
                                });
                            }
                        }
                    }
                }
            }));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = shutdown_rx;

        Ok(Self {
            quic_addr,
            wss_addr,
            http_addr,
            shm_socket_path: active_shm_path,
            cert,
            noise_pubkey: noise_kp.public_bytes(),
            root_authority_pubkey: root_auth.public_bytes(),
            manifest,
            descriptor_path,
            shutdown_tx,
            tasks,
        })
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for t in self.tasks.drain(..) {
            t.abort();
        }
        if let Some(p) = self.descriptor_path.take() {
            let _ = fs::remove_file(p);
        }
        if let Some(p) = self.shm_socket_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for t in &self.tasks {
            t.abort();
        }
        if let Some(p) = self.descriptor_path.take() {
            let _ = fs::remove_file(p);
        }
        if let Some(p) = self.shm_socket_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn status_code(status_line: &str) -> StatusCode {
    match status_line.split_whitespace().next().unwrap_or("500") {
        "200" => StatusCode::OK,
        "400" => StatusCode::BAD_REQUEST,
        "403" => StatusCode::FORBIDDEN,
        "404" => StatusCode::NOT_FOUND,
        "413" => StatusCode::PAYLOAD_TOO_LARGE,
        "429" => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::CONNECTION, "close")
        .body(Full::new(body.into()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"{}"))))
}

async fn handle_http_conn(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<DaemonState>,
) -> Result<(), NetError> {
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle_http_request(req, peer_addr, st).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP_READ_TIMEOUT)
        .max_buf_size(HTTP_MAX_HEADER_BYTES)
        .keep_alive(false)
        .serve_connection(io, svc);
    // Hyper closes the connection itself; per-connection failures are not daemon-fatal.
    let _ = conn.await;
    Ok(())
}

async fn handle_http_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<DaemonState>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let body = match tokio::time::timeout(
        HTTP_READ_TIMEOUT,
        Limited::new(req.into_body(), HTTP_MAX_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes().to_vec(),
        Ok(Err(_)) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                r#"{"error":"payload_too_large"}"#,
            )
        }
        Err(_) => {
            return json_response(
                StatusCode::REQUEST_TIMEOUT,
                r#"{"error":"request_body_timeout"}"#,
            )
        }
    };

    let (status, resp_body) = match (method.as_str(), path.as_str()) {
        ("GET", WELL_KNOWN_PATH) => match state.manifest.to_json_pretty() {
            Ok(j) => ("200 OK", j),
            Err(e) => ("500 Internal Server Error", format!(r#"{{"error":"{e}"}}"#)),
        },
        ("GET", "/health") => (
            "200 OK",
            serde_json::json!({
                "ok": true,
                "protocol": "zep",
                "version": env!("CARGO_PKG_VERSION"),
                "server_id": state.manifest.server_id,
                "caps": state.worker.registry().index_payload().entries.len()
            })
            .to_string(),
        ),
        ("POST", TOKEN_EXCHANGE_PATH) => {
            if !state.allow_remote_token_exchange && !peer_addr.ip().is_loopback() {
                (
                    "403 Forbidden",
                    r#"{"error":"loopback_only_token_exchange"}"#.to_owned(),
                )
            } else if state
                .token_fails
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_blocked(peer_addr.ip())
            {
                (
                    "429 Too Many Requests",
                    r#"{"error":"rate_limited"}"#.to_owned(),
                )
            } else {
                match serde_json::from_slice::<TokenExchangeRequest>(&body) {
                    Ok(req) => {
                        let got_hash = *blake3::hash(req.credential.as_bytes()).as_bytes();
                        let grant_ok = match req.grant_type.as_str() {
                            "owner_grant" => ct_eq_32(&got_hash, &state.owner_grant_hash),
                            "oidc_bearer" => state
                                .oidc_bearer_hash
                                .as_ref()
                                .is_some_and(|expected| ct_eq_32(&got_hash, expected)),
                            _ => false,
                        };
                        if !grant_ok {
                            state
                                .token_fails
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .record_failure(peer_addr.ip());
                            ("403 Forbidden", r#"{"error":"invalid_grant"}"#.to_owned())
                        } else if req.requested_caps.is_empty() {
                            (
                                "400 Bad Request",
                                r#"{"error":"requested_caps_must_be_non_empty"}"#.to_owned(),
                            )
                        } else if let Ok(subject_pub) = decode_hex32(&req.subject_pubkey_hex) {
                            let ttl = req.ttl_secs.unwrap_or(3600).clamp(10, 86_400);
                            let expires = now_unix() + ttl;
                            let all_caps: Vec<u32> = state
                                .worker
                                .registry()
                                .index_payload()
                                .entries
                                .into_iter()
                                .map(|e| e.cap_id)
                                .collect();
                            let caps: Vec<u32> = req
                                .requested_caps
                                .into_iter()
                                .filter(|c| all_caps.contains(c))
                                .collect();
                            if caps.is_empty() {
                                (
                                    "400 Bad Request",
                                    r#"{"error":"no_valid_requested_caps"}"#.to_owned(),
                                )
                            } else {
                                let root_str =
                                    state.worker.allowed_root().to_string_lossy().into_owned();
                                let prefixes_ok = req
                                    .requested_prefixes
                                    .iter()
                                    .all(|p| is_safe_path_within(p, &root_str));
                                if !prefixes_ok {
                                    (
                                        "403 Forbidden",
                                        r#"{"error":"requested_prefix_outside_root"}"#.to_owned(),
                                    )
                                } else {
                                    let prefixes = if req.requested_prefixes.is_empty() {
                                        vec![root_str]
                                    } else {
                                        req.requested_prefixes
                                    };
                                    let tok = CapabilityToken::mint(
                                        &state.root_auth,
                                        subject_pub,
                                        CapabilityScope {
                                            cap_ids: caps,
                                            path_prefixes: prefixes,
                                            max_timeout_ms: 120_000,
                                            max_rate_per_sec: 10_000,
                                            expires_at_unix: expires,
                                            delegatable: false,
                                        },
                                    );
                                    let resp = TokenExchangeResponse {
                                        token_hex: hex_encode(&tok.encode()),
                                        expires_at_unix: expires,
                                        root_authority_pubkey: hex_encode(
                                            &state.root_auth.public_bytes(),
                                        ),
                                        noise_static_pubkey: hex_encode(
                                            &state.noise_kp.public_bytes(),
                                        ),
                                    };
                                    (
                                        "200 OK",
                                        serde_json::to_string(&resp)
                                            .unwrap_or_else(|_| "{}".into()),
                                    )
                                }
                            }
                        } else {
                            (
                                "400 Bad Request",
                                r#"{"error":"invalid_subject_pubkey_hex"}"#.to_owned(),
                            )
                        }
                    }
                    Err(_) => (
                        "400 Bad Request",
                        r#"{"error":"malformed_json"}"#.to_owned(),
                    ),
                }
            }
        }
        _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
    };

    json_response(status_code(status), resp_body)
}

const STREAM_CHUNK_MIN: usize = 64 * 1024;
const STREAM_CHUNK_MAX: usize = 256 * 1024;

/// Sends a `RESULT` payload, splitting canonically-encoded bodies larger than 256 KiB into
/// adaptive 64–256 KiB `DATA` frames with `END_STREAM` on the final chunk. When `enable_zstd`
/// is true, each frame/chunk is compressed independently so receivers can decompress per-frame
/// without corrupting streamed `DATA` chunks.
#[allow(clippy::too_many_arguments)]
async fn send_result_maybe_streamed<T: ZepTransport>(
    transport: &mut T,
    sess: &mut zep_sec::NoiseSession,
    lane: Lane,
    stream_id: u32,
    opcode: Opcode,
    frame_flags: u8,
    bytes: &[u8],
    enable_zstd: bool,
) {
    let base_flags = frame_flags & !flags::COMPRESSED_ZSTD;
    let streamable = opcode == Opcode::Result
        && (base_flags & flags::CODEC_CANON) != 0
        && bytes.len() > STREAM_CHUNK_MAX;
    if !streamable {
        let mut fl = base_flags | flags::END_STREAM;
        let payload_cow: std::borrow::Cow<'_, [u8]> = if enable_zstd && bytes.len() >= 512 {
            match zep_wire::zstd_compress(bytes, 3) {
                Ok(c) if c.len() < bytes.len() => {
                    fl |= flags::COMPRESSED_ZSTD;
                    std::borrow::Cow::Owned(c)
                }
                _ => std::borrow::Cow::Borrowed(bytes),
            }
        } else {
            std::borrow::Cow::Borrowed(bytes)
        };
        let _ = send_e2ee(transport, sess, opcode, fl, lane, stream_id, &payload_cow).await;
        return;
    }

    let chunk_size = (bytes.len() / 8).clamp(STREAM_CHUNK_MIN, STREAM_CHUNK_MAX);
    let total = bytes.len().div_ceil(chunk_size);
    for (idx, chunk) in bytes.chunks(chunk_size).enumerate() {
        let mut fl = base_flags & !flags::END_STREAM;
        if idx + 1 == total {
            fl |= flags::END_STREAM;
        }
        let chunk_cow: std::borrow::Cow<'_, [u8]> = if enable_zstd && chunk.len() >= 512 {
            match zep_wire::zstd_compress(chunk, 3) {
                Ok(c) if c.len() < chunk.len() => {
                    fl |= flags::COMPRESSED_ZSTD;
                    std::borrow::Cow::Owned(c)
                }
                _ => std::borrow::Cow::Borrowed(chunk),
            }
        } else {
            std::borrow::Cow::Borrowed(chunk)
        };
        let _ = send_e2ee(
            transport,
            sess,
            Opcode::Data,
            fl,
            lane,
            stream_id,
            &chunk_cow,
        )
        .await;
    }
}

async fn send_e2ee<T: ZepTransport>(
    transport: &mut T,
    sess: &mut zep_sec::NoiseSession,
    opcode: Opcode,
    frame_flags: u8,
    lane: Lane,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), NetError> {
    let seq = transport.next_seq();
    let (hdr, ct) = sess
        .seal_frame(
            opcode,
            frame_flags,
            lane,
            stream_id,
            seq,
            transport.epoch(),
            payload,
        )
        .map_err(|e| NetError::Wire(e.to_wire_code()))?;
    transport.send_raw_frame(&hdr, &ct).await
}

async fn send_e2ee_error<T: ZepTransport>(
    transport: &mut T,
    sess: &mut zep_sec::NoiseSession,
    stream_id: u32,
    code: ErrorCode,
    message: impl Into<String>,
) {
    let err = ErrorPayload {
        code,
        message: message.into(),
    }
    .encode();
    let _ = send_e2ee(
        transport,
        sess,
        Opcode::Error,
        flags::END_STREAM,
        Lane::Control,
        stream_id,
        &err,
    )
    .await;
}

type ExecCacheKey = (u128, u32, [u8; 32]);

struct ExecDedupCache {
    map: HashMap<ExecCacheKey, (Opcode, Vec<u8>, u8)>,
    order: VecDeque<ExecCacheKey>,
    bytes: usize,
}

impl ExecDedupCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
        }
    }

    fn get(&self, key: &ExecCacheKey) -> Option<&(Opcode, Vec<u8>, u8)> {
        self.map.get(key)
    }

    fn insert(&mut self, key: ExecCacheKey, val: (Opcode, Vec<u8>, u8)) {
        let sz = val.1.len();
        if sz > EXEC_CACHE_MAX_BYTES {
            return;
        }
        while !self.order.is_empty()
            && (self.map.len() >= EXEC_CACHE_MAX_ENTRIES
                || self.bytes.saturating_add(sz) > EXEC_CACHE_MAX_BYTES)
        {
            if let Some(old) = self.order.pop_front() {
                if let Some(removed) = self.map.remove(&old) {
                    self.bytes = self.bytes.saturating_sub(removed.1.len());
                }
            }
        }
        self.bytes = self.bytes.saturating_add(sz);
        self.map.insert(key, val);
        self.order.push_back(key);
    }
}

enum PendingApproval {
    Single {
        expected: ApprovalReqPayload,
        exec_req: ExecRequest,
        use_canon: bool,
        stream_id: u32,
    },
    Dag {
        expected: ApprovalReqPayload,
        dag: ExecDagRequest,
        step_idx: usize,
        resolved_arg: Vec<u8>,
        combined: Vec<u8>,
        outputs: Vec<Vec<u8>>,
        use_canon: bool,
        stream_id: u32,
    },
}

impl PendingApproval {
    fn expected(&self) -> &ApprovalReqPayload {
        match self {
            Self::Single { expected, .. } | Self::Dag { expected, .. } => expected,
        }
    }

    fn stream_id(&self) -> u32 {
        match self {
            Self::Single { stream_id, .. } | Self::Dag { stream_id, .. } => *stream_id,
        }
    }
}

fn load_last_audit_hash(path: &Path) -> Option<[u8; 32]> {
    let content = fs::read_to_string(path).ok()?;
    let last_line = content.lines().rev().find(|l| !l.trim().is_empty())?;
    let v: serde_json::Value = serde_json::from_str(last_line).ok()?;
    let hex = v.get("entry_hash")?.as_str()?;
    AuditLogger::parse_hex_32(hex)
}

fn emit_audit(
    state: &DaemonState,
    session_id: u64,
    subject_pubkey: &[u8; 32],
    cap_id: u32,
    arg: &[u8],
    decision: &str,
    latency_us: u64,
) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let subj_hex = hex_encode(subject_pubkey);
    let arg_hex = hex_encode(&schema_hash(arg));
    let trace_id = format!("zep-{session_id:016x}-{ts_ms:012x}");
    // Keep the audit mutex held across record + file append so concurrent tasks can never
    // interleave JSONL lines out of hash-chain order.
    let mut guard = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    let rec = guard.record(
        ts_ms, &trace_id, session_id, &subj_hex, cap_id, &arg_hex, decision, latency_us,
    );
    if let Some(ref path) = state.audit_log_path {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
            use std::io::Write as _;
            let _ = writeln!(f, "{}", AuditLogger::format_jsonl(&rec));
        }
    }
}

/// Enforces token scopes, per-session rate limit, per-tenant quota, circuit breaker, and
/// declarative local Policy-as-Code (`--policy`). Returns `Ok(true)` when policy requires
/// human approval, `Ok(false)` when directly allowed.
fn authorize_cap_and_constraints(
    state: &DaemonState,
    vc: &VerifiedCapability,
    rate_limiter: &mut RateLimiter,
    cap_id: u32,
    arg: &[u8],
) -> Result<bool, (ErrorCode, String)> {
    let info = state
        .worker
        .inspect_exec_constraints(cap_id, arg)
        .map_err(|m| (ErrorCode::DecodeError, m))?;
    vc.authorize_exec(
        cap_id,
        info.target_path.as_deref(),
        info.requested_timeout_ms,
        now_unix(),
    )
    .map_err(|e| (e.to_wire_code(), e.to_string()))?;
    rate_limiter
        .check_and_record()
        .map_err(|e| (e.to_wire_code(), e.to_string()))?;
    {
        let mut quotas = state.quotas.lock().unwrap_or_else(|e| e.into_inner());
        quotas
            .record_call(vc.subject_pubkey)
            .map_err(|c| (c, "tenant call quota exceeded".to_owned()))?;
    }
    if let Some(ref policy) = state.policy {
        let subj_hex = hex_encode(&vc.subject_pubkey);
        match policy.evaluate(&PolicyRequest {
            subject_pubkey_hex: &subj_hex,
            cap_id,
            target_path: info.target_path.as_deref(),
        }) {
            PolicyDecision::Allow => Ok(false),
            PolicyDecision::RequireApproval => Ok(true),
            PolicyDecision::Deny => Err((
                ErrorCode::ScopeDenied,
                format!("capability {cap_id} denied by local policy"),
            )),
        }
    } else {
        Ok(false)
    }
}

fn append_expanded(
    out: &mut Vec<u8>,
    bytes: &[u8],
    label: &str,
    max_bytes: usize,
) -> Result<(), (ErrorCode, String)> {
    let next = out
        .len()
        .checked_add(bytes.len())
        .ok_or((ErrorCode::PayloadTooLarge, format!("{label} overflow")))?;
    if next > max_bytes {
        return Err((
            ErrorCode::PayloadTooLarge,
            format!("{label} expansion exceeded max payload"),
        ));
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Expands `$PREV` (previous step output) and `$STEP[i]` (output of step `i` in this DAG) with a
/// hard `MAX_FRAME_PAYLOAD` bound. Unknown/future step indices are rejected, never silently
/// substituted.
fn substitute_refs_bounded(
    arg: &[u8],
    prev: &[u8],
    outputs: &[Vec<u8>],
) -> Result<Vec<u8>, (ErrorCode, String)> {
    let max_bytes = MAX_FRAME_PAYLOAD as usize;
    let mut out = Vec::with_capacity(arg.len().min(max_bytes));
    let mut i = 0;
    while i < arg.len() {
        let rest = &arg[i..];
        if rest.starts_with(PREV_TOKEN) {
            append_expanded(&mut out, prev, "$PREV", max_bytes)?;
            i += PREV_TOKEN.len();
        } else if rest.starts_with(STEP_PREFIX) {
            let after = &rest[STEP_PREFIX.len()..];
            let Some(close) = after.iter().position(|&b| b == b']') else {
                return Err((ErrorCode::DecodeError, "unterminated $STEP[ index".into()));
            };
            let digits = &after[..close];
            if digits.is_empty() || digits.len() > 4 || !digits.iter().all(|b| b.is_ascii_digit()) {
                return Err((ErrorCode::DecodeError, "invalid $STEP[ index".into()));
            }
            let Ok(idx_str) = std::str::from_utf8(digits) else {
                return Err((ErrorCode::DecodeError, "invalid $STEP[ index".into()));
            };
            let Ok(idx) = idx_str.parse::<usize>() else {
                return Err((ErrorCode::DecodeError, "invalid $STEP[ index".into()));
            };
            let Some(step_out) = outputs.get(idx) else {
                return Err((
                    ErrorCode::DecodeError,
                    format!("$STEP[{idx}] refers to an unexecuted step"),
                ));
            };
            append_expanded(&mut out, step_out, "$STEP", max_bytes)?;
            i += STEP_PREFIX.len() + close + 1;
        } else {
            if out.len() >= max_bytes {
                return Err((
                    ErrorCode::PayloadTooLarge,
                    "$PREV expansion exceeded max payload".into(),
                ));
            }
            out.push(arg[i]);
            i += 1;
        }
    }
    Ok(out)
}

async fn run_worker_blocking(
    state: Arc<DaemonState>,
    owner: String,
    cap_id: u32,
    arg: Vec<u8>,
) -> Result<Vec<u8>, String> {
    tokio::task::spawn_blocking(move || state.worker.execute_for_owner(&owner, cap_id, &arg))
        .await
        .map_err(|e| format!("worker task panicked: {e}"))?
}

fn record_wal_completed(
    state: &DaemonState,
    owner_pubkey: [u8; 32],
    idem: u128,
    cap_id: u32,
    body: &[u8],
) {
    if idem == 0 {
        return;
    }
    let Some(ref wal_mtx) = state.wal else {
        return;
    };
    let mut guard = wal_mtx.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok((job_id, dup)) = guard
        .wal
        .create_or_dedup_owned(idem, cap_id, Some(owner_pubkey))
    {
        if !dup {
            let _ = guard.wal.append_output(job_id, body);
            let _ = guard.wal.mark_completed(job_id, 0);
        }
    }
}

async fn execute_worker_req_async(
    state: Arc<DaemonState>,
    session_owner: String,
    wal_owner_pubkey: [u8; 32],
    req: &ExecRequest,
    use_canon: bool,
) -> (Opcode, Vec<u8>, u8) {
    {
        let mut cb = state
            .circuit_breaker
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Err(code) = cb.allow(req.cap_id) {
            let err = ErrorPayload {
                code,
                message: format!("capability {} quarantined by circuit breaker", req.cap_id),
            }
            .encode();
            return (Opcode::Error, err, flags::END_STREAM);
        }
    }
    match run_worker_blocking(
        Arc::clone(&state),
        session_owner,
        req.cap_id,
        req.arg.clone(),
    )
    .await
    {
        Ok(body) => {
            {
                let mut cb = state
                    .circuit_breaker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                cb.record_success(req.cap_id);
            }
            record_wal_completed(
                &state,
                wal_owner_pubkey,
                req.idempotency_key,
                req.cap_id,
                &body,
            );
            let res = ResultPayload { status: 0, body };
            let bytes = if use_canon {
                res.encode_canon()
            } else {
                res.encode()
            };
            let fl = flags::END_STREAM
                | if use_canon {
                    flags::CODEC_CANON
                } else {
                    flags::NONE
                };
            (Opcode::Result, bytes, fl)
        }
        Err(msg) => {
            {
                let mut cb = state
                    .circuit_breaker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                cb.record_failure(req.cap_id);
            }
            (
                Opcode::Error,
                ErrorPayload {
                    code: ErrorCode::ExecFailed,
                    message: msg,
                }
                .encode(),
                flags::END_STREAM,
            )
        }
    }
}

/// Continues stepping a DAG from `start_idx`, pausing with `PendingApproval::Dag` whenever
/// a step requires human-in-the-loop approval (hashing the **post-`$PREV`-expanded** arg!).
#[allow(clippy::too_many_arguments)]
async fn advance_dag_execution(
    state: &Arc<DaemonState>,
    owner: &str,
    vc: &VerifiedCapability,
    rate_limiter: &mut RateLimiter,
    dag: ExecDagRequest,
    start_idx: usize,
    initial_approved_arg: Option<Vec<u8>>,
    mut combined: Vec<u8>,
    mut prev_out: Vec<u8>,
    mut outputs: Vec<Vec<u8>>,
    use_canon: bool,
    stream_id: u32,
) -> Result<Result<ResultPayload, PendingApproval>, (ErrorCode, String)> {
    let max_out = zep_core::DEFAULT_MAX_DAG_OUTPUT_BYTES;
    for idx in start_idx..dag.steps.len() {
        let step = &dag.steps[idx];
        let resolved_arg = if idx == start_idx {
            if let Some(ref approved) = initial_approved_arg {
                approved.clone()
            } else {
                substitute_refs_bounded(&step.arg, &prev_out, &outputs)?
            }
        } else {
            substitute_refs_bounded(&step.arg, &prev_out, &outputs)?
        };

        // Re-verify schema pin and full token scope on the post-$PREV-expanded argument!
        state
            .worker
            .registry()
            .verify_pin(step.cap_id, &step.schema_blake3)
            .map_err(|c| (c, format!("step {idx} schema pin mismatch")))?;
        let policy_requires_approval =
            authorize_cap_and_constraints(state, vc, rate_limiter, step.cap_id, &resolved_arg)?;

        let already_approved_this_step = idx == start_idx && initial_approved_arg.is_some();
        if !already_approved_this_step
            && (policy_requires_approval || state.approval_required_caps.contains(&step.cap_id))
        {
            let aid = random_u64();
            let areq = ApprovalReqPayload {
                approval_id: aid,
                cap_id: step.cap_id,
                args_blake3: schema_hash(&resolved_arg),
                summary: format!("Approve DAG step {idx} cap_id={} execution", step.cap_id),
            };
            return Ok(Err(PendingApproval::Dag {
                expected: areq,
                dag,
                step_idx: idx,
                resolved_arg,
                combined,
                outputs,
                use_canon,
                stream_id,
            }));
        }

        {
            let mut cb = state
                .circuit_breaker
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cb.allow(step.cap_id).map_err(|c| {
                (
                    c,
                    format!("capability {} quarantined by circuit breaker", step.cap_id),
                )
            })?;
        }
        let out = match run_worker_blocking(
            Arc::clone(state),
            owner.to_owned(),
            step.cap_id,
            resolved_arg,
        )
        .await
        {
            Ok(out) => {
                state
                    .circuit_breaker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_success(step.cap_id);
                out
            }
            Err(msg) => {
                state
                    .circuit_breaker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(step.cap_id);
                return Err((ErrorCode::ExecFailed, format!("step {idx} failed: {msg}")));
            }
        };

        let out_len_u32 = u32::try_from(out.len()).map_err(|_| {
            (
                ErrorCode::PayloadTooLarge,
                "dag step output exceeds u32::MAX".into(),
            )
        })?;
        if combined.len().saturating_add(4 + out.len()) > max_out {
            return Err((
                ErrorCode::PayloadTooLarge,
                format!("dag output exceeded {max_out} bytes"),
            ));
        }
        combined.extend_from_slice(&out_len_u32.to_le_bytes());
        combined.extend_from_slice(&out);
        prev_out = out;
        outputs.push(prev_out.clone());
    }

    Ok(Ok(ResultPayload {
        status: 0,
        body: combined,
    }))
}

async fn serve_zep_transport<T: ZepTransport>(mut transport: T, state: Arc<DaemonState>) {
    let mut fsm = SessionFsm::new(transport.epoch());
    let mut _dag_runner = DagRunner::default();
    let mut flow = FlowController::with_defaults();
    let mut streams = StreamTable::default();
    let mut pubsub = SubscriptionBroker::new();
    let mut exec_cache = ExecDedupCache::new();
    let mut noise: Option<zep_sec::NoiseSession> = None;
    let mut verified_cap: Option<VerifiedCapability> = None;
    let mut rate_limiter: Option<RateLimiter> = None;
    let session_id = random_u64();
    let mut session_owner = format!("anon_{session_id}");
    let mut quota_subject: Option<[u8; 32]> = None;
    let mut pending_approval: Option<PendingApproval> = None;
    let mut consumed_approvals: HashSet<u64> = HashSet::new();

    while let Ok(frame) = transport.recv_frame().await {
        let hdr = frame.header;
        let use_canon = (hdr.flags & flags::CODEC_CANON) != 0;
        let codec_flag = if use_canon {
            flags::CODEC_CANON
        } else {
            flags::NONE
        };

        let payload = if hdr.opcode != Opcode::Hello {
            if let Some(sess) = noise.as_mut() {
                match sess.decrypt_frame(&hdr, &frame.payload) {
                    Ok(pt) => pt,
                    Err(e) => {
                        let err = ErrorPayload {
                            code: e.to_wire_code(),
                            message: e.to_string(),
                        }
                        .encode();
                        let _ = transport
                            .send_frame(
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            )
                            .await;
                        break;
                    }
                }
            } else {
                frame.payload
            }
        } else {
            frame.payload
        };

        // Decrypt first, then inflate; the 16 MiB cap prevents a compressed zip-bomb.
        let payload = if (hdr.flags & flags::COMPRESSED_ZSTD) != 0 {
            match zep_wire::zstd_decompress(&payload) {
                Ok(p) => p,
                Err(code) => {
                    if let Some(sess) = noise.as_mut() {
                        send_e2ee_error(
                            &mut transport,
                            sess,
                            hdr.stream_id,
                            code,
                            "Zstd payload invalid or exceeds the 16 MiB decompression cap",
                        )
                        .await;
                    }
                    break;
                }
            }
        } else {
            payload
        };

        if let Err(code) = fsm.on_frame_checked(hdr.opcode, hdr.seq, hdr.epoch) {
            let err = ErrorPayload {
                code,
                message: "invalid fsm transition or epoch".into(),
            }
            .encode();
            let _ = transport
                .send_frame(
                    Opcode::Error,
                    flags::END_STREAM,
                    Lane::Control,
                    hdr.stream_id,
                    &err,
                )
                .await;
            break;
        }

        match hdr.opcode {
            Opcode::Hello => {
                // Anti-replay strike register over the 32-byte Noise_IK initiator ephemeral pubkey.
                if payload.len() < 32 {
                    let err = ErrorPayload {
                        code: ErrorCode::CryptoError,
                        message: "truncated Noise_IK hello".into(),
                    }
                    .encode();
                    let _ = transport
                        .send_frame(Opcode::Error, flags::END_STREAM, Lane::Control, 0, &err)
                        .await;
                    break;
                }
                let mut eph = [0u8; 32];
                eph.copy_from_slice(&payload[..32]);
                // Read-only replay check BEFORE authenticating Msg 1 so unauthenticated flood
                // packets cannot evict legitimate keys from the strike register.
                if state.strike_register.contains(&eph) {
                    let err = ErrorPayload {
                        code: ErrorCode::ReplayDetected,
                        message: "replayed Noise_IK ephemeral handshake".into(),
                    }
                    .encode();
                    let _ = transport
                        .send_frame(Opcode::Error, flags::END_STREAM, Lane::Control, 0, &err)
                        .await;
                    break;
                }

                let mut hs = NoiseHandshake::new_ik_responder(state.noise_kp.clone(), b"ZEP/1");
                let Ok(client_hello_pt) = hs.read_message(&payload) else {
                    break;
                };
                // Record ephemeral key ONLY after Noise_IK Msg 1 AEAD verification succeeds.
                if !state.strike_register.check_and_record(eph) {
                    let err = ErrorPayload {
                        code: ErrorCode::ReplayDetected,
                        message: "replayed Noise_IK ephemeral handshake".into(),
                    }
                    .encode();
                    let _ = transport
                        .send_frame(Opcode::Error, flags::END_STREAM, Lane::Control, 0, &err)
                        .await;
                    break;
                }

                let mut server_cap_bits = zep_wire::hello_caps::TLV_EXTENSIONS
                    | zep_wire::hello_caps::CAP_INDEX_PAGINATION
                    | zep_wire::hello_caps::STREAM_FSM
                    | zep_wire::hello_caps::GRACEFUL_DRAIN;
                if state.enable_zstd {
                    server_cap_bits |= zep_wire::hello_caps::ZSTD_COMPRESSION;
                }
                let server_caps = zep_wire::HelloCapabilitiesPayload {
                    wire_version: zep_wire::ZEP_VERSION,
                    codec_mask: 0x03, // Canon + rkyv
                    cipher_suite: zep_wire::CipherSuite::NoiseIkX25519ChaChaPolyBlake3,
                    capabilities: server_cap_bits,
                    extensions: Vec::new(),
                };
                let resp_hello_pt: Vec<u8> = if use_canon {
                    let client_caps =
                        match zep_wire::HelloCapabilitiesPayload::decode_canon(&client_hello_pt) {
                            Ok(c) => c,
                            Err(code) => {
                                let err = ErrorPayload {
                                    code,
                                    message: "malformed HELLO capabilities payload".into(),
                                }
                                .encode();
                                let _ = transport
                                    .send_frame(
                                        Opcode::Error,
                                        flags::END_STREAM,
                                        Lane::Control,
                                        0,
                                        &err,
                                    )
                                    .await;
                                break;
                            }
                        };
                    if let Err(code) =
                        zep_wire::validate_tlv_extensions(&client_caps.extensions, &[])
                            .and_then(|()| server_caps.negotiate(&client_caps).map(|_| ()))
                    {
                        let err = ErrorPayload {
                            code,
                            message: "HELLO capability negotiation failed".into(),
                        }
                        .encode();
                        let _ = transport
                            .send_frame(Opcode::Error, flags::END_STREAM, Lane::Control, 0, &err)
                            .await;
                        break;
                    }
                    server_caps.encode_canon()
                } else {
                    b"ZEP/4-IK-OK".to_vec()
                };

                let Ok(resp) = hs.write_message(&resp_hello_pt) else {
                    break;
                };
                let Ok(sess) = hs.into_transport() else {
                    break;
                };
                session_owner = format!("sess_{}", hex_encode(&sess.handshake_hash()[..12]));
                noise = Some(sess);
                if transport
                    .send_frame(
                        Opcode::Hello,
                        flags::END_STREAM | flags::E2EE,
                        Lane::Control,
                        0,
                        &resp,
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Opcode::Auth => {
                let Some(sess) = noise.as_mut() else { break };
                let hs_hash = sess.handshake_hash();
                match verify_auth_with_pop_any(&payload, &state.trusted_roots, &hs_hash, now_unix())
                {
                    Ok(vc) => {
                        let conn_quota_res = {
                            let mut quotas = state.quotas.lock().unwrap_or_else(|e| e.into_inner());
                            quotas.acquire_conn(vc.subject_pubkey)
                        };
                        if let Err(code) = conn_quota_res {
                            send_e2ee_error(
                                &mut transport,
                                sess,
                                0,
                                code,
                                "tenant concurrent connection quota exceeded",
                            )
                            .await;
                            break;
                        }
                        quota_subject = Some(vc.subject_pubkey);
                        let rps = vc.effective_scope.max_rate_per_sec;
                        rate_limiter = Some(RateLimiter::new(rps));
                        session_owner = format!(
                            "subj_{}_{}",
                            hex_encode(&vc.subject_pubkey[..8]),
                            hex_encode(&hs_hash[..8])
                        );
                        verified_cap = Some(vc);
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::Auth,
                            flags::END_STREAM,
                            Lane::Control,
                            0,
                            b"OK",
                        )
                        .await;
                    }
                    Err(e) => {
                        send_e2ee_error(&mut transport, sess, 0, e.to_wire_code(), e.to_string())
                            .await;
                        break;
                    }
                }
            }
            Opcode::Heartbeat => {
                let Some(sess) = noise.as_mut() else { break };
                let echo = &payload[..payload.len().min(64)];
                let _ = send_e2ee(
                    &mut transport,
                    sess,
                    Opcode::Heartbeat,
                    flags::END_STREAM,
                    Lane::Control,
                    0,
                    echo,
                )
                .await;
            }
            Opcode::WindowUpdate => {
                let Some(sess) = noise.as_mut() else { break };
                match WindowUpdatePayload::decode(&payload)
                    .and_then(|upd| flow.apply_window_update(upd))
                {
                    Ok(()) => {}
                    Err(code) => {
                        send_e2ee_error(
                            &mut transport,
                            sess,
                            hdr.stream_id,
                            code,
                            "invalid window update",
                        )
                        .await;
                    }
                }
            }
            Opcode::Data => {
                let Some(sess) = noise.as_mut() else { break };
                let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
                if let Err(code) = flow.consume(hdr.stream_id.max(1), len_u32) {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        code,
                        "flow control violation on DATA",
                    )
                    .await;
                    continue;
                }
                if (hdr.flags & flags::END_STREAM) != 0 {
                    flow.close_stream(hdr.stream_id.max(1));
                } else if len_u32 > 0 {
                    // Replenish stream and connection credits cleanly.
                    let _ = flow.apply_window_update(WindowUpdatePayload {
                        stream_id: hdr.stream_id.max(1),
                        credit_delta: len_u32,
                    });
                    let _ = flow.apply_window_update(WindowUpdatePayload {
                        stream_id: 0,
                        credit_delta: len_u32,
                    });
                    let ack = WindowUpdatePayload {
                        stream_id: hdr.stream_id.max(1),
                        credit_delta: len_u32,
                    }
                    .encode();
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::WindowUpdate,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &ack,
                    )
                    .await;
                }
            }
            Opcode::Cancel => {
                let Some(sess) = noise.as_mut() else { break };
                pending_approval = None;
                flow.close_stream(hdr.stream_id);
                let _ = streams.cancel(hdr.stream_id);
                let killed = state.worker.kill_owner_jobs(&session_owner);
                let body = format!("CANCELLED jobs={killed}").into_bytes();
                let res = ResultPayload { status: 0, body };
                let out = if use_canon {
                    res.encode_canon()
                } else {
                    res.encode()
                };
                let _ = send_e2ee(
                    &mut transport,
                    sess,
                    Opcode::Result,
                    flags::END_STREAM | codec_flag,
                    Lane::Control,
                    hdr.stream_id,
                    &out,
                )
                .await;
            }
            Opcode::Resume => {
                let (Some(sess), Some(vc)) = (noise.as_mut(), verified_cap.as_ref()) else {
                    break;
                };
                if now_unix() >= vc.effective_scope.expires_at_unix {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::TokenExpired,
                        "capability token expired",
                    )
                    .await;
                    continue;
                }
                let Ok(res_req) = ResumePayload::decode(&payload) else {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::DecodeError,
                        "malformed RESUME payload",
                    )
                    .await;
                    continue;
                };
                let Some(ref wal_mtx) = state.wal else {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::JobNotFound,
                        "WAL resume not enabled on this daemon",
                    )
                    .await;
                    continue;
                };
                let chunk_res = {
                    let guard = wal_mtx.lock().unwrap_or_else(|e| e.into_inner());
                    match guard.wal.get_meta(res_req.job_id) {
                        None => Err(ErrorCode::JobNotFound),
                        Some(meta) if meta.owner_pubkey != Some(vc.subject_pubkey) => {
                            Err(ErrorCode::ScopeDenied)
                        }
                        Some(_) => guard.wal.read_from_offset(
                            res_req.job_id,
                            res_req.byte_offset,
                            256 * 1024,
                        ),
                    }
                };
                match chunk_res {
                    Ok(chunk) => {
                        let op = if chunk.completed {
                            Opcode::Result
                        } else {
                            Opcode::Data
                        };
                        let out = if op == Opcode::Result {
                            let rp = ResultPayload {
                                status: chunk.exit_status,
                                body: chunk.data,
                            };
                            if use_canon {
                                rp.encode_canon()
                            } else {
                                rp.encode()
                            }
                        } else {
                            chunk.data
                        };
                        send_result_maybe_streamed(
                            &mut transport,
                            sess,
                            Lane::BulkStream,
                            hdr.stream_id,
                            op,
                            flags::END_STREAM | codec_flag,
                            &out,
                            state.enable_zstd,
                        )
                        .await;
                    }
                    Err(code) => {
                        send_e2ee_error(
                            &mut transport,
                            sess,
                            hdr.stream_id,
                            code,
                            "resume job failed",
                        )
                        .await;
                    }
                }
            }
            Opcode::CapIndex => {
                let (Some(sess), Some(vc)) = (noise.as_mut(), verified_cap.as_ref()) else {
                    break;
                };
                let mut idx: CapIndexPayload = state
                    .worker
                    .registry()
                    .filtered_index_payload(&vc.effective_scope.cap_ids);
                // Optional CAP_INDEX query: offset/limit page + case-insensitive name/tags filter.
                if use_canon && !payload.is_empty() {
                    match zep_wire::CapIndexQuery::decode_canon(&payload) {
                        Ok(q) => {
                            let needle = q.filter.to_ascii_lowercase();
                            let entries: Vec<_> = idx
                                .entries
                                .into_iter()
                                .filter(|e| {
                                    needle.is_empty()
                                        || e.name.to_ascii_lowercase().contains(&needle)
                                        || e.tags.to_ascii_lowercase().contains(&needle)
                                })
                                .skip(q.offset as usize)
                                .take(q.effective_limit())
                                .collect();
                            idx.entries = entries;
                        }
                        Err(code) => {
                            send_e2ee_error(
                                &mut transport,
                                sess,
                                hdr.stream_id,
                                code,
                                "invalid CAP_INDEX query",
                            )
                            .await;
                            continue;
                        }
                    }
                }
                let bytes = if use_canon {
                    match idx.try_encode_canon() {
                        Ok(b) => b,
                        Err(code) => {
                            send_e2ee_error(
                                &mut transport,
                                sess,
                                hdr.stream_id,
                                code,
                                "CAP_INDEX string exceeds 65535 UTF-8 bytes",
                            )
                            .await;
                            break;
                        }
                    }
                } else {
                    idx.encode()
                };
                let _ = send_e2ee(
                    &mut transport,
                    sess,
                    Opcode::CapIndex,
                    flags::END_STREAM | codec_flag,
                    Lane::Interactive,
                    hdr.stream_id,
                    &bytes,
                )
                .await;
            }
            Opcode::CapSchema => {
                let (Some(sess), Some(vc)) = (noise.as_mut(), verified_cap.as_ref()) else {
                    break;
                };
                if payload.len() != 4 {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::DecodeError,
                        "CAP_SCHEMA requires exact 4-byte cap_id",
                    )
                    .await;
                    continue;
                }
                let cap_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                if !vc.effective_scope.cap_ids.contains(&cap_id) {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::ScopeDenied,
                        format!("cap_id {cap_id} not permitted by token"),
                    )
                    .await;
                    continue;
                }
                match state.worker.registry().schema_response(cap_id) {
                    Ok(resp) => {
                        let bytes = if use_canon {
                            resp.encode_canon()
                        } else {
                            resp.encode()
                        };
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::CapSchema,
                            flags::END_STREAM | codec_flag,
                            Lane::Interactive,
                            hdr.stream_id,
                            &bytes,
                        )
                        .await;
                    }
                    Err(code) => {
                        send_e2ee_error(&mut transport, sess, hdr.stream_id, code, "cap not found")
                            .await;
                    }
                }
            }
            Opcode::Subscribe => {
                let (Some(sess), Some(vc)) = (noise.as_mut(), verified_cap.as_ref()) else {
                    break;
                };
                match SubscribePayload::decode_canon(&payload) {
                    Ok(sub) => {
                        // Enforce token path_prefixes on `file://` subscriptions!
                        if !sub.unsubscribe && !vc.effective_scope.path_prefixes.is_empty() {
                            if let Some(raw_path) = sub.uri.strip_prefix("file://") {
                                let cleaned = raw_path.trim_end_matches('*');
                                let allowed = vc
                                    .effective_scope
                                    .cap_ids
                                    .first()
                                    .copied()
                                    .is_some_and(|any_cap| {
                                        vc.authorize_exec(any_cap, Some(cleaned), None, now_unix())
                                            .is_ok()
                                    });
                                if !allowed {
                                    send_e2ee_error(
                                        &mut transport,
                                        sess,
                                        hdr.stream_id,
                                        ErrorCode::ScopeDenied,
                                        "subscribe URI outside token path_prefixes",
                                    )
                                    .await;
                                    continue;
                                }
                            }
                        }
                        if let Err(code) = pubsub.apply(&sub) {
                            send_e2ee_error(
                                &mut transport,
                                sess,
                                hdr.stream_id,
                                code,
                                "subscribe failed",
                            )
                            .await;
                        } else if !sub.unsubscribe {
                            let events = pubsub.publish(
                                &sub.uri,
                                MediaType::Json,
                                br#"{"subscribed":true}"#.to_vec(),
                            );
                            for ev in events {
                                let Ok(encoded) = ev.try_encode_canon() else {
                                    send_e2ee_error(
                                        &mut transport,
                                        sess,
                                        hdr.stream_id,
                                        ErrorCode::PayloadTooLarge,
                                        "EVENT uri exceeds 65535 UTF-8 bytes",
                                    )
                                    .await;
                                    continue;
                                };
                                let _ = send_e2ee(
                                    &mut transport,
                                    sess,
                                    Opcode::Event,
                                    flags::END_STREAM | flags::CODEC_CANON,
                                    Lane::Interactive,
                                    hdr.stream_id,
                                    &encoded,
                                )
                                .await;
                            }
                        }
                    }
                    Err(code) => {
                        send_e2ee_error(
                            &mut transport,
                            sess,
                            hdr.stream_id,
                            code,
                            "bad subscribe payload",
                        )
                        .await;
                    }
                }
            }
            Opcode::Exec => {
                let (Some(sess), Some(vc), Some(rl)) =
                    (noise.as_mut(), verified_cap.as_ref(), rate_limiter.as_mut())
                else {
                    break;
                };
                let req = if use_canon {
                    ExecRequest::decode_canon(&payload)
                } else {
                    ExecRequest::decode(&payload)
                };
                let Ok(req) = req else {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::DecodeError,
                        "bad exec payload",
                    )
                    .await;
                    continue;
                };

                let exec_started = Instant::now();
                if hdr.stream_id != 0 {
                    if let Err(code) =
                        streams.on_recv(hdr.stream_id, (hdr.flags & flags::END_STREAM) != 0)
                    {
                        send_e2ee_error(
                            &mut transport,
                            sess,
                            hdr.stream_id,
                            code,
                            "stream state violation",
                        )
                        .await;
                        continue;
                    }
                }
                let policy_requires_approval =
                    match authorize_cap_and_constraints(&state, vc, rl, req.cap_id, &req.arg) {
                        Ok(need_approval) => need_approval,
                        Err((code, msg)) => {
                            emit_audit(
                                &state,
                                session_id,
                                &vc.subject_pubkey,
                                req.cap_id,
                                &req.arg,
                                "deny",
                                exec_started.elapsed().as_micros() as u64,
                            );
                            if hdr.stream_id != 0 {
                                let _ = streams.on_send(hdr.stream_id, true);
                            }
                            send_e2ee_error(&mut transport, sess, hdr.stream_id, code, msg).await;
                            continue;
                        }
                    };
                if let Err(code) = state
                    .worker
                    .registry()
                    .verify_pin(req.cap_id, &req.schema_blake3)
                {
                    emit_audit(
                        &state,
                        session_id,
                        &vc.subject_pubkey,
                        req.cap_id,
                        &req.arg,
                        "schema_drift",
                        exec_started.elapsed().as_micros() as u64,
                    );
                    if hdr.stream_id != 0 {
                        let _ = streams.on_send(hdr.stream_id, true);
                    }
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        code,
                        "schema hash drift",
                    )
                    .await;
                    continue;
                }

                // Plain EXEC idempotency deduplication cache (keyed by key + cap + arg hash).
                let cache_key = if req.idempotency_key != 0 {
                    let k = (req.idempotency_key, req.cap_id, schema_hash(&req.arg));
                    if let Some((op, out_bytes, out_flags)) = exec_cache.get(&k) {
                        if hdr.stream_id != 0 {
                            let _ = streams.on_send(hdr.stream_id, true);
                        }
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            *op,
                            *out_flags,
                            Lane::ToolCall,
                            hdr.stream_id,
                            out_bytes,
                        )
                        .await;
                        continue;
                    }
                    Some(k)
                } else {
                    None
                };

                // Cryptographic Human-in-the-Loop Approval Gate when configured by cap list or policy
                if policy_requires_approval || state.approval_required_caps.contains(&req.cap_id) {
                    emit_audit(
                        &state,
                        session_id,
                        &vc.subject_pubkey,
                        req.cap_id,
                        &req.arg,
                        "approval_required",
                        exec_started.elapsed().as_micros() as u64,
                    );
                    let aid = random_u64();
                    let areq = ApprovalReqPayload {
                        approval_id: aid,
                        cap_id: req.cap_id,
                        args_blake3: schema_hash(&req.arg),
                        summary: format!("Approve cap_id={} execution", req.cap_id),
                    };
                    let Ok(encoded) = areq.try_encode_canon() else {
                        send_e2ee_error(
                            &mut transport,
                            sess,
                            hdr.stream_id,
                            ErrorCode::PayloadTooLarge,
                            "approval summary exceeds 65535 UTF-8 bytes",
                        )
                        .await;
                        continue;
                    };
                    pending_approval = Some(PendingApproval::Single {
                        expected: areq,
                        exec_req: req,
                        use_canon,
                        stream_id: hdr.stream_id,
                    });
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::ApprovalReq,
                        flags::END_STREAM | flags::CODEC_CANON,
                        Lane::Control,
                        hdr.stream_id,
                        &encoded,
                    )
                    .await;
                    continue;
                }

                let (op, out_bytes, out_flags) = execute_worker_req_async(
                    Arc::clone(&state),
                    session_owner.clone(),
                    vc.subject_pubkey,
                    &req,
                    use_canon,
                )
                .await;
                emit_audit(
                    &state,
                    session_id,
                    &vc.subject_pubkey,
                    req.cap_id,
                    &req.arg,
                    if op == Opcode::Result {
                        "allow_ok"
                    } else {
                        "exec_failed"
                    },
                    exec_started.elapsed().as_micros() as u64,
                );
                if hdr.stream_id != 0 {
                    let _ = streams.on_send(hdr.stream_id, true);
                }
                if let Some(k) = cache_key {
                    if op == Opcode::Result {
                        exec_cache.insert(k, (op, out_bytes.clone(), out_flags));
                    }
                }
                send_result_maybe_streamed(
                    &mut transport,
                    sess,
                    Lane::ToolCall,
                    hdr.stream_id,
                    op,
                    out_flags,
                    &out_bytes,
                    state.enable_zstd,
                )
                .await;
            }
            Opcode::ApprovalResp => {
                let (Some(sess), Some(vc), Some(rl)) =
                    (noise.as_mut(), verified_cap.as_ref(), rate_limiter.as_mut())
                else {
                    break;
                };
                let Some(pending) = pending_approval.take() else {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::InvalidState,
                        "no pending approval",
                    )
                    .await;
                    continue;
                };
                let orig_stream = pending.stream_id();
                let expected = pending.expected().clone();
                let hs_hash = sess.handshake_hash();

                if consumed_approvals.contains(&expected.approval_id) {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        orig_stream,
                        ErrorCode::ReplayDetected,
                        "approval_id already consumed",
                    )
                    .await;
                    continue;
                }

                let verified = ApprovalRespPayload::decode_canon(&payload)
                    .map_err(|_| None)
                    .and_then(|resp| {
                        verify_approval_bound(
                            &resp,
                            &expected,
                            &state.owner_approval_pubkey,
                            &state.manifest.server_id,
                            &hs_hash,
                            now_unix(),
                        )
                        .map_err(Some)
                    });

                match verified {
                    Ok(true) => {
                        consumed_approvals.insert(expected.approval_id);
                        match pending {
                            PendingApproval::Single {
                                exec_req,
                                use_canon: orig_canon,
                                ..
                            } => {
                                // Re-verify token expiry, scope, rate limit & schema pin right before execution!
                                if let Err((code, msg)) = authorize_cap_and_constraints(
                                    &state,
                                    vc,
                                    rl,
                                    exec_req.cap_id,
                                    &exec_req.arg,
                                ) {
                                    send_e2ee_error(&mut transport, sess, orig_stream, code, msg)
                                        .await;
                                    continue;
                                }
                                if let Err(code) = state
                                    .worker
                                    .registry()
                                    .verify_pin(exec_req.cap_id, &exec_req.schema_blake3)
                                {
                                    send_e2ee_error(
                                        &mut transport,
                                        sess,
                                        orig_stream,
                                        code,
                                        "schema hash drift",
                                    )
                                    .await;
                                    continue;
                                }
                                let (op, out_bytes, out_flags) = execute_worker_req_async(
                                    Arc::clone(&state),
                                    session_owner.clone(),
                                    vc.subject_pubkey,
                                    &exec_req,
                                    orig_canon,
                                )
                                .await;
                                if exec_req.idempotency_key != 0 && op == Opcode::Result {
                                    let k = (
                                        exec_req.idempotency_key,
                                        exec_req.cap_id,
                                        schema_hash(&exec_req.arg),
                                    );
                                    exec_cache.insert(k, (op, out_bytes.clone(), out_flags));
                                }
                                send_result_maybe_streamed(
                                    &mut transport,
                                    sess,
                                    Lane::ToolCall,
                                    orig_stream,
                                    op,
                                    out_flags,
                                    &out_bytes,
                                    state.enable_zstd,
                                )
                                .await;
                            }
                            PendingApproval::Dag {
                                dag,
                                step_idx,
                                resolved_arg,
                                combined,
                                outputs,
                                use_canon: orig_canon,
                                ..
                            } => {
                                match advance_dag_execution(
                                    &state,
                                    &session_owner,
                                    vc,
                                    rl,
                                    dag,
                                    step_idx,
                                    Some(resolved_arg),
                                    combined,
                                    Vec::new(),
                                    outputs,
                                    orig_canon,
                                    orig_stream,
                                )
                                .await
                                {
                                    Ok(Ok(res)) => {
                                        let bytes = if orig_canon {
                                            res.encode_canon()
                                        } else {
                                            res.encode()
                                        };
                                        let cflag = if orig_canon {
                                            flags::CODEC_CANON
                                        } else {
                                            flags::NONE
                                        };
                                        send_result_maybe_streamed(
                                            &mut transport,
                                            sess,
                                            Lane::ToolCall,
                                            orig_stream,
                                            Opcode::Result,
                                            flags::END_STREAM | flags::BATCH_DAG | cflag,
                                            &bytes,
                                            state.enable_zstd,
                                        )
                                        .await;
                                    }
                                    Ok(Err(next_pending)) => {
                                        let Ok(encoded) =
                                            next_pending.expected().try_encode_canon()
                                        else {
                                            send_e2ee_error(
                                                &mut transport,
                                                sess,
                                                orig_stream,
                                                ErrorCode::PayloadTooLarge,
                                                "approval summary exceeds 65535 UTF-8 bytes",
                                            )
                                            .await;
                                            continue;
                                        };
                                        pending_approval = Some(next_pending);
                                        let _ = send_e2ee(
                                            &mut transport,
                                            sess,
                                            Opcode::ApprovalReq,
                                            flags::END_STREAM | flags::CODEC_CANON,
                                            Lane::Control,
                                            orig_stream,
                                            &encoded,
                                        )
                                        .await;
                                    }
                                    Err((code, msg)) => {
                                        send_e2ee_error(
                                            &mut transport,
                                            sess,
                                            orig_stream,
                                            code,
                                            msg,
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                    }
                    Ok(false) | Err(_) => {
                        send_e2ee_error(
                            &mut transport,
                            sess,
                            orig_stream,
                            ErrorCode::ApprovalDenied,
                            "approval denied or invalid signature",
                        )
                        .await;
                    }
                }
            }
            Opcode::ExecDag => {
                let (Some(sess), Some(vc), Some(rl)) =
                    (noise.as_mut(), verified_cap.as_ref(), rate_limiter.as_mut())
                else {
                    break;
                };
                let dag = if use_canon {
                    ExecDagRequest::decode_canon(&payload)
                } else {
                    ExecDagRequest::decode(&payload)
                };
                let Ok(dag) = dag else {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::DecodeError,
                        "bad EXEC_DAG payload",
                    )
                    .await;
                    continue;
                };
                if dag.steps.is_empty() || dag.steps.len() > MAX_DAG_STEPS {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::DecodeError,
                        format!("dag step count {} out of bounds", dag.steps.len()),
                    )
                    .await;
                    continue;
                }

                // Pre-check pins & cap_ids across all steps before running any step.
                let mut pre_err = None;
                for (idx, s) in dag.steps.iter().enumerate() {
                    if let Err(code) = state
                        .worker
                        .registry()
                        .verify_pin(s.cap_id, &s.schema_blake3)
                    {
                        pre_err = Some((code, format!("step {idx} schema pin mismatch")));
                        break;
                    }
                    if !vc.effective_scope.cap_ids.contains(&s.cap_id) {
                        pre_err = Some((
                            ErrorCode::ScopeDenied,
                            format!("step {idx} cap_id {} not permitted", s.cap_id),
                        ));
                        break;
                    }
                }
                if let Some((code, msg)) = pre_err {
                    send_e2ee_error(&mut transport, sess, hdr.stream_id, code, msg).await;
                    continue;
                }

                let dag_idem = dag.idempotency_key;
                match advance_dag_execution(
                    &state,
                    &session_owner,
                    vc,
                    rl,
                    dag,
                    0,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    use_canon,
                    hdr.stream_id,
                )
                .await
                {
                    Ok(Ok(res)) => {
                        record_wal_completed(&state, vc.subject_pubkey, dag_idem, 0, &res.body);
                        let bytes = if use_canon {
                            res.encode_canon()
                        } else {
                            res.encode()
                        };
                        send_result_maybe_streamed(
                            &mut transport,
                            sess,
                            Lane::ToolCall,
                            hdr.stream_id,
                            Opcode::Result,
                            flags::END_STREAM | flags::BATCH_DAG | codec_flag,
                            &bytes,
                            state.enable_zstd,
                        )
                        .await;
                    }
                    Ok(Err(next_pending)) => {
                        let Ok(encoded) = next_pending.expected().try_encode_canon() else {
                            send_e2ee_error(
                                &mut transport,
                                sess,
                                hdr.stream_id,
                                ErrorCode::PayloadTooLarge,
                                "approval summary exceeds 65535 UTF-8 bytes",
                            )
                            .await;
                            continue;
                        };
                        pending_approval = Some(next_pending);
                        let _ = send_e2ee(
                            &mut transport,
                            sess,
                            Opcode::ApprovalReq,
                            flags::END_STREAM | flags::CODEC_CANON,
                            Lane::Control,
                            hdr.stream_id,
                            &encoded,
                        )
                        .await;
                    }
                    Err((code, msg)) => {
                        send_e2ee_error(&mut transport, sess, hdr.stream_id, code, msg).await;
                    }
                }
            }
            Opcode::Close => {
                let _ = streams.begin_drain();
                if let Some(sess) = noise.as_mut() {
                    let _ = send_e2ee(
                        &mut transport,
                        sess,
                        Opcode::Close,
                        flags::END_STREAM,
                        Lane::Control,
                        0,
                        b"BYE",
                    )
                    .await;
                }
                let _ = transport.shutdown().await;
                break;
            }
            other => {
                if let Some(sess) = noise.as_mut() {
                    send_e2ee_error(
                        &mut transport,
                        sess,
                        hdr.stream_id,
                        ErrorCode::DecodeError,
                        format!("unexpected client opcode {other:?}"),
                    )
                    .await;
                }
            }
        }
    }
    if let Some(sub) = quota_subject {
        let mut quotas = state.quotas.lock().unwrap_or_else(|e| e.into_inner());
        quotas.release_conn(sub);
    }

    // Ensure disconnected sessions never orphan background jobs.
    state.worker.kill_owner_jobs(&session_owner);
}

/// Helper to build a single-step `DagStep` cleanly for callers.
pub fn make_dag_step(cap_id: u32, schema_blake3: [u8; 32], arg: Vec<u8>) -> DagStep {
    DagStep {
        cap_id,
        schema_blake3,
        arg,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_and_prev_references_expand_with_bounds() {
        let outputs = vec![b"alpha".to_vec(), b"beta".to_vec()];
        assert_eq!(
            substitute_refs_bounded(b"[0]$STEP[1]!", b"prev", &outputs).unwrap(),
            b"[0]beta!"
        );
        assert_eq!(
            substitute_refs_bounded(b"A$PREV", b"P", &outputs).unwrap(),
            b"AP"
        );

        // Unknown / malformed step references are rejected, never silently substituted.
        for bad in [
            &b"$STEP[2]"[..],
            &b"$STEP[x]"[..],
            &b"$STEP["[..],
            &b"$STEP[999999]"[..],
        ] {
            assert_eq!(
                substitute_refs_bounded(bad, b"", &outputs).unwrap_err().0,
                ErrorCode::DecodeError,
                "input {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Expansion is hard-capped at MAX_FRAME_PAYLOAD.
        let huge = vec![0u8; MAX_FRAME_PAYLOAD as usize + 1];
        assert_eq!(
            substitute_refs_bounded(b"$PREV", &huge, &[]).unwrap_err().0,
            ErrorCode::PayloadTooLarge
        );
    }
}
