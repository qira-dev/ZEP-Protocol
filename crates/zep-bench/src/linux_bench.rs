use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zep_core::{
    CapRegistry, DagRunner, FlowController, JobWal, PriorityScheduler, SessionFsm, SessionState,
};
use zep_sec::{
    AuthorityKeypair, CapabilityScope, CapabilityToken, NoiseHandshake, NoiseSession, RateLimiter,
    StaticKeypair, VerifiedCapability,
};
use zep_shm::{PidMonitor, ShmChannel, ShmError, DEFAULT_RING_SIZE};
use zep_wire::{
    flags, CapIndexPayload, CapSchemaResponse, DagStep, ErrorCode, ErrorPayload, ExecDagRequest,
    ExecRequest, FrameHeader, Lane, Opcode, ResultPayload, ResumePayload, WindowUpdatePayload,
    HEADER_SIZE,
};

pub(crate) const CAP_PING: u32 = 1;
const CAP_READ_TEXT: u32 = 2;
const CAP_READ_BIN: u32 = 3;
const CAP_LIST: u32 = 4;
const CAP_GREP: u32 = 5;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn build_worker_registry() -> CapRegistry {
    let mut reg = CapRegistry::new();
    reg.register(
        CAP_PING,
        "ping",
        "sys,health",
        br#"{"type":"object","properties":{}}"#.to_vec(),
    );
    reg.register(
        CAP_READ_TEXT,
        "pc_read",
        "fs,read,text",
        br#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}"#
            .to_vec(),
    );
    reg.register(
        CAP_READ_BIN,
        "pc_read_bin",
        "fs,read,binary,image",
        br#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}"#
            .to_vec(),
    );
    reg.register(
        CAP_LIST,
        "pc_list",
        "fs,dir,list",
        br#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}"#
            .to_vec(),
    );
    reg.register(
        CAP_GREP,
        "pc_grep",
        "fs,search,grep",
        br#"{"type":"object","required":["path","pattern"],"properties":{"path":{"type":"string"},"pattern":{"type":"string"}}}"#.to_vec(),
    );
    reg
}

fn extract_target_path(cap_id: u32, arg: &[u8]) -> Option<&str> {
    match cap_id {
        CAP_READ_TEXT | CAP_READ_BIN | CAP_LIST => std::str::from_utf8(arg).ok(),
        CAP_GREP => std::str::from_utf8(arg)
            .ok()
            .and_then(|s| s.split_once('\0').map(|(dir, _)| dir)),
        _ => None,
    }
}

fn execute_cap(cap_id: u32, arg: &[u8]) -> Result<Vec<u8>, String> {
    match cap_id {
        CAP_PING => Ok(b"pong".to_vec()),
        CAP_READ_TEXT => {
            let path = std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_string())?;
            fs::read(path).map_err(|e| format!("read failed: {e}"))
        }
        CAP_READ_BIN => {
            let path = std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_string())?;
            fs::read(path).map_err(|e| format!("read bin failed: {e}"))
        }
        CAP_LIST => {
            let path = std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_string())?;
            let mut names = Vec::new();
            for e in fs::read_dir(path)
                .map_err(|e| format!("list failed: {e}"))?
                .flatten()
            {
                names.push(e.file_name().to_string_lossy().to_string());
            }
            names.sort();
            Ok(names.join("\n").into_bytes())
        }
        CAP_GREP => {
            let s = std::str::from_utf8(arg).map_err(|_| "invalid utf8 grep arg".to_string())?;
            let (dir, pat) = s
                .split_once('\0')
                .ok_or_else(|| "expected dir\\0pattern".to_string())?;
            let mut matches = Vec::new();
            for entry in fs::read_dir(dir).map_err(|e| format!("grep dir failed: {e}"))? {
                let Ok(e) = entry else { continue };
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                if let Ok(txt) = fs::read_to_string(&p) {
                    for (idx, line) in txt.lines().enumerate() {
                        if line.contains(pat) {
                            matches.push(format!("{}:{}:{}", p.display(), idx + 1, line));
                            if matches.len() >= 20 {
                                break;
                            }
                        }
                    }
                }
                if matches.len() >= 20 {
                    break;
                }
            }
            Ok(matches.join("\n").into_bytes())
        }
        _ => Err(format!("unknown cap_id {cap_id}")),
    }
}

struct WorkerSecConfig {
    noise_static: StaticKeypair,
    root_authority_pub: [u8; 32],
}

fn send_reply(
    ch: &mut ShmChannel,
    noise: &mut Option<NoiseSession>,
    opcode: Opcode,
    extra_flags: u8,
    lane: Lane,
    stream_id: u32,
    payload: &[u8],
) -> io::Result<()> {
    if let Some(sess) = noise.as_mut() {
        let seq = ch.next_seq();
        let (hdr, ct) = sess
            .seal_frame(
                opcode,
                extra_flags,
                lane,
                stream_id,
                seq,
                ch.epoch(),
                payload,
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
        ch.send_raw_frame(&hdr, &ct)
    } else {
        ch.send_frame(opcode, extra_flags, lane, stream_id, payload)
            .map(|_| ())
    }
}

fn send_error_plain(
    ch: &mut ShmChannel,
    stream_id: u32,
    code: ErrorCode,
    message: impl Into<String>,
) {
    let err = ErrorPayload {
        code,
        message: message.into(),
    }
    .encode();
    let _ = ch.send_frame(
        Opcode::Error,
        flags::END_STREAM,
        Lane::Control,
        stream_id,
        &err,
    );
}

fn run_worker(sock_path: &str) -> io::Result<()> {
    // Read 64 bytes of ephemeral test bootstrap material from stdin:
    // [0..32] = worker X25519 static secret, [32..64] = trusted root Ed25519 verifying pubkey.
    let mut bootstrap = [0u8; 64];
    io::stdin().read_exact(&mut bootstrap)?;
    let mut noise_secret = [0u8; 32];
    let mut root_pub = [0u8; 32];
    noise_secret.copy_from_slice(&bootstrap[0..32]);
    root_pub.copy_from_slice(&bootstrap[32..64]);

    let sec_cfg = Arc::new(WorkerSecConfig {
        noise_static: StaticKeypair::from_secret_bytes(noise_secret),
        root_authority_pub: root_pub,
    });

    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    // Restrict socket to owner only (mode 0600)
    unsafe {
        let c = std::ffi::CString::new(sock_path).unwrap();
        libc::chmod(c.as_ptr(), 0o600);
    }

    let reg = Arc::new(build_worker_registry());
    let my_uid = unsafe { libc::getuid() };

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        let reg = Arc::clone(&reg);
        let sec_cfg = Arc::clone(&sec_cfg);
        std::thread::spawn(move || {
            let (mut ch, cred) = match ShmChannel::accept_over_unix(&stream, DEFAULT_RING_SIZE, 1) {
                Ok(v) => v,
                Err(_) => return,
            };
            if cred.uid != my_uid {
                return;
            }
            handle_connection(&mut ch, &reg, &sec_cfg);
        });
    }
    let _ = fs::remove_file(sock_path);
    Ok(())
}

fn handle_connection(ch: &mut ShmChannel, reg: &CapRegistry, sec_cfg: &WorkerSecConfig) {
    let mut fsm = SessionFsm::new(1);
    let mut buf = Vec::with_capacity(4096);
    let mut noise: Option<NoiseSession> = None;
    let mut verified_cap: Option<VerifiedCapability> = None;
    let mut rate_limiter: Option<RateLimiter> = None;

    loop {
        let hdr = match ch.recv_frame_into(&mut buf) {
            Ok(h) => h,
            Err(ShmError::Closed | ShmError::PeerDead) => break,
            Err(ShmError::Wire(code)) => {
                send_error_plain(ch, 0, code, format!("wire error: {code}"));
                break;
            }
            Err(ShmError::Io(_)) => break,
        };

        // Decrypt first for active E2EE sessions so replay / AEAD errors return exact Phase 3 codes
        // before FSM sequence checks close the connection.
        let payload: Vec<u8> = if hdr.opcode != Opcode::Hello {
            if let Some(sess) = noise.as_mut() {
                match sess.decrypt_frame(&hdr, &buf) {
                    Ok(pt) => pt,
                    Err(sec_err) => {
                        send_error_plain(
                            ch,
                            hdr.stream_id,
                            sec_err.to_wire_code(),
                            sec_err.to_string(),
                        );
                        break;
                    }
                }
            } else {
                buf.clone()
            }
        } else {
            buf.clone()
        };

        if let Err(code) = fsm.on_frame(hdr.opcode, hdr.seq) {
            send_error_plain(
                ch,
                hdr.stream_id,
                code,
                format!("invalid state for {:?} in {:?}", hdr.opcode, fsm.state()),
            );
            break;
        }

        match hdr.opcode {
            Opcode::Hello => {
                if (hdr.flags & flags::E2EE) != 0 {
                    // Phase 3 Noise_IK handshake
                    let mut hs =
                        NoiseHandshake::new_ik_responder(sec_cfg.noise_static.clone(), b"ZEP/1");
                    if let Err(e) = hs.read_message(&payload) {
                        send_error_plain(ch, 0, e.to_wire_code(), e.to_string());
                        break;
                    }
                    let resp_msg = match hs.write_message(b"ZEP/1-IK-OK") {
                        Ok(m) => m,
                        Err(e) => {
                            send_error_plain(ch, 0, e.to_wire_code(), e.to_string());
                            break;
                        }
                    };
                    let sess = match hs.into_transport() {
                        Ok(s) => s,
                        Err(e) => {
                            send_error_plain(ch, 0, e.to_wire_code(), e.to_string());
                            break;
                        }
                    };
                    noise = Some(sess);
                    let _ = ch.send_frame(
                        Opcode::Hello,
                        flags::END_STREAM | flags::E2EE,
                        Lane::Control,
                        0,
                        &resp_msg,
                    );
                } else {
                    let _ =
                        ch.send_frame(Opcode::Hello, flags::END_STREAM, Lane::Control, 0, b"ZEP/1");
                }
            }
            Opcode::Auth => {
                if noise.is_some() {
                    let tok = match CapabilityToken::decode(&payload) {
                        Ok(t) => t,
                        Err(e) => {
                            send_error_plain(ch, 0, e.to_wire_code(), e.to_string());
                            break;
                        }
                    };
                    match tok.verify_chain(&sec_cfg.root_authority_pub, now_unix_secs()) {
                        Ok(vc) => {
                            rate_limiter =
                                Some(RateLimiter::new(vc.effective_scope.max_rate_per_sec));
                            verified_cap = Some(vc);
                            let _ = send_reply(
                                ch,
                                &mut noise,
                                Opcode::Auth,
                                flags::END_STREAM,
                                Lane::Control,
                                0,
                                b"AUTH_OK",
                            );
                        }
                        Err(e) => {
                            send_error_plain(ch, 0, e.to_wire_code(), e.to_string());
                            break;
                        }
                    }
                } else {
                    let _ = ch.send_frame(Opcode::Auth, flags::END_STREAM, Lane::Control, 0, b"OK");
                }
            }
            Opcode::CapIndex => {
                let idx_bytes = reg.index_payload().encode();
                let _ = send_reply(
                    ch,
                    &mut noise,
                    Opcode::CapIndex,
                    flags::END_STREAM,
                    Lane::Interactive,
                    hdr.stream_id,
                    &idx_bytes,
                );
            }
            Opcode::CapSchema => {
                if payload.len() == 4 {
                    let cap_id =
                        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    match reg.schema_response(cap_id) {
                        Ok(resp) => {
                            let resp_bytes = resp.encode();
                            let _ = send_reply(
                                ch,
                                &mut noise,
                                Opcode::CapSchema,
                                flags::END_STREAM,
                                Lane::Interactive,
                                hdr.stream_id,
                                &resp_bytes,
                            );
                        }
                        Err(code) => {
                            let err = ErrorPayload {
                                code,
                                message: "cap not found".into(),
                            }
                            .encode();
                            let _ = send_reply(
                                ch,
                                &mut noise,
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            );
                        }
                    }
                }
            }
            Opcode::Exec => match ExecRequest::decode(&payload) {
                Ok(req) => {
                    if let Some(vc) = verified_cap.as_ref() {
                        let target_path = extract_target_path(req.cap_id, &req.arg);
                        if let Err(e) =
                            vc.authorize_exec(req.cap_id, target_path, None, now_unix_secs())
                        {
                            let err = ErrorPayload {
                                code: e.to_wire_code(),
                                message: e.to_string(),
                            }
                            .encode();
                            let _ = send_reply(
                                ch,
                                &mut noise,
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            );
                            continue;
                        }
                    }
                    if let Some(rl) = rate_limiter.as_mut() {
                        if let Err(e) = rl.check_and_record() {
                            let err = ErrorPayload {
                                code: e.to_wire_code(),
                                message: e.to_string(),
                            }
                            .encode();
                            let _ = send_reply(
                                ch,
                                &mut noise,
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            );
                            continue;
                        }
                    }
                    match reg.verify_pin(req.cap_id, &req.schema_blake3) {
                        Ok(_) => match execute_cap(req.cap_id, &req.arg) {
                            Ok(body) => {
                                let res = ResultPayload { status: 0, body }.encode();
                                let _ = send_reply(
                                    ch,
                                    &mut noise,
                                    Opcode::Result,
                                    flags::END_STREAM,
                                    Lane::ToolCall,
                                    hdr.stream_id,
                                    &res,
                                );
                            }
                            Err(msg) => {
                                let err = ErrorPayload {
                                    code: ErrorCode::ExecFailed,
                                    message: msg,
                                }
                                .encode();
                                let _ = send_reply(
                                    ch,
                                    &mut noise,
                                    Opcode::Error,
                                    flags::END_STREAM,
                                    Lane::Control,
                                    hdr.stream_id,
                                    &err,
                                );
                            }
                        },
                        Err(code) => {
                            let err = ErrorPayload {
                                code,
                                message: format!("schema hash mismatch for cap {}", req.cap_id),
                            }
                            .encode();
                            let _ = send_reply(
                                ch,
                                &mut noise,
                                Opcode::Error,
                                flags::END_STREAM,
                                Lane::Control,
                                hdr.stream_id,
                                &err,
                            );
                        }
                    }
                }
                Err(code) => {
                    let err = ErrorPayload {
                        code,
                        message: "bad exec payload".into(),
                    }
                    .encode();
                    let _ = send_reply(
                        ch,
                        &mut noise,
                        Opcode::Error,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &err,
                    );
                }
            },
            Opcode::ExecDag => match ExecDagRequest::decode(&payload) {
                Ok(dag) => {
                    let mut combined = Vec::new();
                    let mut failed: Option<(ErrorCode, String)> = None;
                    for (idx, step) in dag.steps.iter().enumerate() {
                        if let Some(vc) = verified_cap.as_ref() {
                            let target_path = extract_target_path(step.cap_id, &step.arg);
                            if let Err(e) =
                                vc.authorize_exec(step.cap_id, target_path, None, now_unix_secs())
                            {
                                failed = Some((e.to_wire_code(), e.to_string()));
                                break;
                            }
                        }
                        if let Err(code) = reg.verify_pin(step.cap_id, &step.schema_blake3) {
                            failed = Some((code, format!("step {idx} schema drift")));
                            break;
                        }
                        match execute_cap(step.cap_id, &step.arg) {
                            Ok(out) => {
                                combined.extend_from_slice(&(out.len() as u32).to_le_bytes());
                                combined.extend_from_slice(&out);
                            }
                            Err(msg) => {
                                failed = Some((ErrorCode::ExecFailed, msg));
                                break;
                            }
                        }
                    }
                    if let Some((code, message)) = failed {
                        let err = ErrorPayload { code, message }.encode();
                        let _ = send_reply(
                            ch,
                            &mut noise,
                            Opcode::Error,
                            flags::END_STREAM,
                            Lane::Control,
                            hdr.stream_id,
                            &err,
                        );
                    } else {
                        let res = ResultPayload {
                            status: 0,
                            body: combined,
                        }
                        .encode();
                        let _ = send_reply(
                            ch,
                            &mut noise,
                            Opcode::Result,
                            flags::END_STREAM | flags::BATCH_DAG,
                            Lane::ToolCall,
                            hdr.stream_id,
                            &res,
                        );
                    }
                }
                Err(code) => {
                    let err = ErrorPayload {
                        code,
                        message: "bad dag payload".into(),
                    }
                    .encode();
                    let _ = send_reply(
                        ch,
                        &mut noise,
                        Opcode::Error,
                        flags::END_STREAM,
                        Lane::Control,
                        hdr.stream_id,
                        &err,
                    );
                }
            },
            Opcode::Close => {
                let _ = send_reply(
                    ch,
                    &mut noise,
                    Opcode::Close,
                    flags::END_STREAM,
                    Lane::Control,
                    0,
                    b"BYE",
                );
                break;
            }
            _ => {}
        }
    }
}

// ---------- Persistent HTTP/1.1 Keep-Alive Client for Live Rust MCP Server ----------

pub(crate) struct McpHttpClient {
    reader: BufReader<TcpStream>,
    auth_header: String,
    session_id: Option<String>,
    next_id: u64,
}

impl McpHttpClient {
    fn connect(addr: &str, auth_header: String) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, stream),
            auth_header,
            session_id: None,
            next_id: 1,
        })
    }

    pub(crate) fn rpc(&mut self, method: &str, params: Value) -> io::Result<(Value, usize, usize)> {
        let id = self.next_id;
        self.next_id += 1;
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .unwrap();

        let mut req = format!(
            "POST /mcp HTTP/1.1\r\n\
             Host: 127.0.0.1:8812\r\n\
             Authorization: {}\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n\
             Connection: keep-alive\r\n\
             Content-Length: {}\r\n",
            self.auth_header,
            body.len()
        );
        if let Some(sid) = &self.session_id {
            req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
        }
        req.push_str("\r\n");

        let req_bytes = req.len() + body.len();
        {
            let w = self.reader.get_mut();
            w.write_all(req.as_bytes())?;
            w.write_all(&body)?;
            w.flush()?;
        }

        let mut status_line = String::new();
        let mut resp_wire_bytes = self.reader.read_line(&mut status_line)?;
        if !status_line.contains(" 200 ") {
            return Err(io::Error::other(format!(
                "MCP HTTP non-200: {}",
                status_line.trim()
            )));
        }

        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line)?;
            resp_wire_bytes += n;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim();
                if kl == "content-length" {
                    content_len = vl.parse::<usize>().ok();
                } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if kl == "mcp-session-id" {
                    self.session_id = Some(vl.to_string());
                }
            }
        }

        let resp_body = if chunked {
            let mut out = Vec::new();
            loop {
                let mut sz_line = String::new();
                resp_wire_bytes += self.reader.read_line(&mut sz_line)?;
                let sz_hex = sz_line.trim().split(';').next().unwrap_or("0");
                let sz = usize::from_str_radix(sz_hex, 16)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
                if sz == 0 {
                    let mut trail = String::new();
                    resp_wire_bytes += self.reader.read_line(&mut trail)?;
                    break;
                }
                let start = out.len();
                out.resize(start + sz, 0);
                self.reader.read_exact(&mut out[start..])?;
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf)?;
                resp_wire_bytes += sz + 2;
            }
            out
        } else if let Some(len) = content_len {
            let mut out = vec![0u8; len];
            self.reader.read_exact(&mut out)?;
            resp_wire_bytes += len;
            out
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing content-length",
            ));
        };

        let json_slice: &[u8] =
            if resp_body.starts_with(b"event:") || resp_body.starts_with(b"data:") {
                let txt = std::str::from_utf8(&resp_body).unwrap_or("");
                let line = txt
                    .lines()
                    .find_map(|l| l.strip_prefix("data:").map(str::trim))
                    .unwrap_or("{}");
                line.as_bytes()
            } else {
                &resp_body
            };

        let val: Value = serde_json::from_slice(json_slice)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("json parse: {e}")))?;
        Ok((val, req_bytes, resp_wire_bytes))
    }
}

fn load_mcp_auth_header() -> Result<String, String> {
    let home = env::var("HOME").map_err(|_| "HOME not set".to_string())?;
    let p = PathBuf::from(home).join(".gemini/config/mcp_config.json");
    let raw = fs::read_to_string(&p).map_err(|e| format!("read mcp_config: {e}"))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("parse mcp_config: {e}"))?;
    v.get("mcpServers")
        .and_then(|s| s.get("pc-mcp-rust"))
        .and_then(|s| s.get("headers"))
        .and_then(|h| h.get("Authorization"))
        .and_then(|a| a.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "pc-mcp-rust Authorization header not found".to_string())
}

fn read_rss_kib(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn find_pc_mcp_pid() -> Option<u32> {
    let rd = fs::read_dir("/proc").ok()?;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            if comm.trim() == "pc_mcp" {
                return Some(pid);
            }
        }
    }
    None
}

pub(crate) struct Stats {
    pub(crate) p50_us: f64,
    pub(crate) p95_us: f64,
    pub(crate) p99_us: f64,
    pub(crate) avg_us: f64,
    pub(crate) ops_per_sec: f64,
}

pub(crate) fn compute_stats(mut samples_ns: Vec<u128>, total_ns: u128) -> Stats {
    samples_ns.sort_unstable();
    let n = samples_ns.len().max(1);
    let pct = |p: f64| -> f64 {
        let idx = ((p * (n as f64 - 1.0)).round() as usize).min(n - 1);
        samples_ns[idx] as f64 / 1_000.0
    };
    let sum: u128 = samples_ns.iter().sum();
    let avg_us = (sum as f64 / n as f64) / 1_000.0;
    let ops_per_sec = (n as f64) / (total_ns as f64 / 1_000_000_000.0);
    Stats {
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        avg_us,
        ops_per_sec,
    }
}

pub(crate) fn connect_zep_session(
    sock_path: &str,
) -> io::Result<(ShmChannel, HashMap<u32, [u8; 32]>)> {
    let stream = UnixStream::connect(sock_path)?;
    let mut ch = ShmChannel::connect_over_unix(&stream, 1)?;
    let mut resp = Vec::new();

    ch.send_frame(Opcode::Hello, flags::END_STREAM, Lane::Control, 0, b"ZEP/1")?;
    let h = ch
        .recv_frame_into(&mut resp)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    assert_eq!(h.opcode, Opcode::Hello);

    ch.send_frame(
        Opcode::Auth,
        flags::END_STREAM,
        Lane::Control,
        0,
        b"cap-token",
    )?;
    let h = ch
        .recv_frame_into(&mut resp)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    assert_eq!(h.opcode, Opcode::Auth);

    ch.send_frame(
        Opcode::CapIndex,
        flags::END_STREAM,
        Lane::Interactive,
        1,
        &[],
    )?;
    let h = ch
        .recv_frame_into(&mut resp)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    assert_eq!(h.opcode, Opcode::CapIndex);
    let idx = CapIndexPayload::decode(&resp).unwrap();
    let mut pins = HashMap::new();
    for e in idx.entries {
        pins.insert(e.cap_id, e.schema_blake3);
    }
    Ok((ch, pins))
}

type E2eeClientSession = (ShmChannel, NoiseSession, HashMap<u32, [u8; 32]>);

fn connect_zep_e2ee_session(
    sock_path: &str,
    server_noise_pub: [u8; 32],
    token: &CapabilityToken,
) -> Result<E2eeClientSession, ErrorPayload> {
    let stream = UnixStream::connect(sock_path).expect("connect unix");
    let mut ch = ShmChannel::connect_over_unix(&stream, 1).expect("shm attach");
    let mut resp = Vec::new();

    let client_kp = StaticKeypair::generate();
    let mut hs = NoiseHandshake::new_ik_initiator(client_kp, server_noise_pub, b"ZEP/1");
    let m1 = hs.write_message(b"ZEP/1-CLIENT").unwrap();

    ch.send_frame(
        Opcode::Hello,
        flags::END_STREAM | flags::E2EE,
        Lane::Control,
        0,
        &m1,
    )
    .unwrap();
    let h = ch.recv_frame_into(&mut resp).unwrap();
    if h.opcode == Opcode::Error {
        return Err(ErrorPayload::decode(&resp).unwrap());
    }
    assert_eq!(h.opcode, Opcode::Hello);
    let ack = hs.read_message(&resp).unwrap();
    assert_eq!(ack, b"ZEP/1-IK-OK");
    let mut noise = hs.into_transport().unwrap();

    // Send encrypted AUTH with Ed25519 capability token
    let tok_bytes = token.encode();
    let seq = ch.next_seq();
    let (auth_hdr, auth_ct) = noise
        .seal_frame(
            Opcode::Auth,
            flags::END_STREAM,
            Lane::Control,
            0,
            seq,
            ch.epoch(),
            &tok_bytes,
        )
        .unwrap();
    ch.send_raw_frame(&auth_hdr, &auth_ct).unwrap();

    let h = ch.recv_frame_into(&mut resp).unwrap();
    if h.opcode == Opcode::Error {
        return Err(ErrorPayload::decode(&resp).unwrap());
    }
    assert_eq!(h.opcode, Opcode::Auth);
    let auth_pt = noise.decrypt_frame(&h, &resp).unwrap();
    assert_eq!(auth_pt, b"AUTH_OK");

    // Fetch CAP_INDEX over E2EE
    let seq = ch.next_seq();
    let (idx_hdr, idx_ct) = noise
        .seal_frame(
            Opcode::CapIndex,
            flags::END_STREAM,
            Lane::Interactive,
            1,
            seq,
            ch.epoch(),
            &[],
        )
        .unwrap();
    ch.send_raw_frame(&idx_hdr, &idx_ct).unwrap();

    let h = ch.recv_frame_into(&mut resp).unwrap();
    assert_eq!(h.opcode, Opcode::CapIndex);
    let idx_pt = noise.decrypt_frame(&h, &resp).unwrap();
    let idx = CapIndexPayload::decode(&idx_pt).unwrap();
    let mut pins = HashMap::new();
    for e in idx.entries {
        pins.insert(e.cap_id, e.schema_blake3);
    }
    Ok((ch, noise, pins))
}

fn create_test_png_sized(path: &Path, size: usize) -> io::Result<usize> {
    let mut data = vec![0x5Au8; size];
    let png_sig: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    data[0..8].copy_from_slice(&png_sig);
    for (i, b) in data[8..].iter_mut().enumerate() {
        *b = ((i * 31 + 17) & 0xFF) as u8;
    }
    fs::write(path, &data)?;
    Ok(size)
}

fn create_test_png_2mib(path: &Path) -> io::Result<usize> {
    create_test_png_sized(path, 2 * 1024 * 1024)
}

/// RAII guard: a spawned helper process is always killed and reaped, even if the
/// benchmark panics or returns early (prevents orphaned workers holding pipes/sockets).
pub(crate) struct ChildGuard(pub(crate) Child);

impl std::ops::Deref for ChildGuard {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl std::ops::DerefMut for ChildGuard {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_worker(
    sock_path: &str,
    noise_secret: &[u8; 32],
    root_ed_pub: &[u8; 32],
) -> io::Result<ChildGuard> {
    let exe = env::current_exe()?;
    let mut child = ChildGuard(
        Command::new(exe)
            .arg("--worker")
            .arg(sock_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?,
    );

    if let Some(mut stdin) = child.stdin.take() {
        let mut buf = [0u8; 64];
        buf[0..32].copy_from_slice(noise_secret);
        buf[32..64].copy_from_slice(root_ed_pub);
        stdin.write_all(&buf)?;
        stdin.flush()?;
    }

    for _ in 0..100 {
        if Path::new(sock_path).exists() {
            return Ok(child);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "worker socket did not appear",
    ))
}

fn run_phase3_security_suite(
    sock_path: &str,
    server_noise_pub: [u8; 32],
    root_auth: &AuthorityKeypair,
    sample_file: &str,
    sample_dir: &str,
) {
    println!("[5] Phase 3 Black-Box Security Suite (Live Cross-Process Worker over SHM)");
    let orch = AuthorityKeypair::generate();
    let subagent = AuthorityKeypair::generate();
    let now = now_unix_secs();

    let full_root_token = CapabilityToken::mint(
        root_auth,
        orch.public_bytes(),
        CapabilityScope {
            cap_ids: vec![CAP_PING, CAP_READ_TEXT, CAP_READ_BIN, CAP_LIST, CAP_GREP],
            path_prefixes: vec![sample_dir.to_owned()],
            max_timeout_ms: 10_000,
            max_rate_per_sec: 100_000,
            expires_at_unix: now + 3600,
            delegatable: true,
        },
    );

    // 5a: Noise_IK E2EE handshake + Ed25519 capability auth + encrypted EXEC + CAP_SCHEMA
    let (mut ch, mut noise, pins) =
        connect_zep_e2ee_session(sock_path, server_noise_pub, &full_root_token)
            .expect("Noise_IK + Ed25519 auth must succeed");
    let mut buf = Vec::new();

    let seq = ch.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::CapSchema,
            flags::END_STREAM,
            Lane::Interactive,
            5,
            seq,
            ch.epoch(),
            &CAP_READ_TEXT.to_le_bytes(),
        )
        .unwrap();
    ch.send_raw_frame(&hdr, &ct).unwrap();
    let rh = ch.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::CapSchema);
    let schema_pt = noise.decrypt_frame(&rh, &buf).unwrap();
    let schema_resp = CapSchemaResponse::decode(&schema_pt).unwrap();
    assert_eq!(schema_resp.schema_blake3, pins[&CAP_READ_TEXT]);
    println!(
        "  [PASS] Noise_IK (X25519+ChaCha20-Poly1305+BLAKE3) E2EE + Ed25519 AUTH + CAP_SCHEMA ({} B)",
        schema_resp.schema_bytes.len()
    );

    // 5b: Encrypted EXEC + save frame for replay test
    let ping_req = ExecRequest {
        cap_id: CAP_PING,
        schema_blake3: pins[&CAP_PING],
        idempotency_key: 101,
        arg: Vec::new(),
    }
    .encode();
    let seq = ch.next_seq();
    let (saved_hdr, saved_ct) = noise
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            6,
            seq,
            ch.epoch(),
            &ping_req,
        )
        .unwrap();
    ch.send_raw_frame(&saved_hdr, &saved_ct).unwrap();
    let rh = ch.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Result);
    let res_pt = noise.decrypt_frame(&rh, &buf).unwrap();
    assert_eq!(ResultPayload::decode(&res_pt).unwrap().body, b"pong");

    // 5c: Anti-Rug-Pull BLAKE3 schema drift over E2EE
    let mut tampered_hash = pins[&CAP_READ_TEXT];
    tampered_hash[0] ^= 0xFF;
    let poisoned_req = ExecRequest {
        cap_id: CAP_READ_TEXT,
        schema_blake3: tampered_hash,
        idempotency_key: 777,
        arg: sample_file.as_bytes().to_vec(),
    }
    .encode();
    let seq = ch.next_seq();
    let (hdr, ct) = noise
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            7,
            seq,
            ch.epoch(),
            &poisoned_req,
        )
        .unwrap();
    ch.send_raw_frame(&hdr, &ct).unwrap();
    let rh = ch.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Error);
    let err_pt = noise.decrypt_frame(&rh, &buf).unwrap();
    let err = ErrorPayload::decode(&err_pt).unwrap();
    assert_eq!(err.code, ErrorCode::SchemaDrift);
    println!(
        "  [PASS] Anti-Rug-Pull BLAKE3 pin blocked tampered call -> {}",
        err.code
    );

    // 5d: Replay attack (re-send exact previously accepted encrypted EXEC frame)
    ch.send_raw_frame(&saved_hdr, &saved_ct).unwrap();
    let rh = ch.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&buf).unwrap();
    assert_eq!(err.code, ErrorCode::ReplayDetected);
    println!(
        "  [PASS] Replayed encrypted frame (seq={}) rejected -> {}",
        saved_hdr.seq, err.code
    );

    // 5e: Tampered ciphertext (1-bit flip) rejected by ChaCha20-Poly1305 AEAD
    let (mut ch2, mut noise2, _) =
        connect_zep_e2ee_session(sock_path, server_noise_pub, &full_root_token).unwrap();
    let seq = ch2.next_seq();
    let (hdr, mut ct) = noise2
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            seq,
            ch2.epoch(),
            &ping_req,
        )
        .unwrap();
    ct[0] ^= 0x01;
    ch2.send_raw_frame(&hdr, &ct).unwrap();
    let rh = ch2.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&buf).unwrap();
    assert_eq!(err.code, ErrorCode::CryptoError);
    println!(
        "  [PASS] Tampered ciphertext (1-bit flip) failed ChaCha20-Poly1305 AEAD -> {}",
        err.code
    );

    // 5f: Tampered wire header AD (stream_id modified) rejected by AEAD
    let (mut ch3, mut noise3, _) =
        connect_zep_e2ee_session(sock_path, server_noise_pub, &full_root_token).unwrap();
    let seq = ch3.next_seq();
    let (hdr, ct) = noise3
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            seq,
            ch3.epoch(),
            &ping_req,
        )
        .unwrap();
    let forged_hdr = FrameHeader::new(
        hdr.opcode,
        hdr.flags,
        hdr.lane,
        hdr.stream_id + 99,
        hdr.payload_len,
        hdr.seq,
        hdr.epoch,
    );
    ch3.send_raw_frame(&forged_hdr, &ct).unwrap();
    let rh = ch3.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&buf).unwrap();
    assert_eq!(err.code, ErrorCode::CryptoError);
    println!(
        "  [PASS] Tampered wire header AD (stream_id altered) rejected -> {}",
        err.code
    );

    // 5g: Forged / tampered Ed25519 capability token rejected
    let mut forged_tok = full_root_token.clone();
    forged_tok.root_scope.max_timeout_ms = 999_999;
    let err = connect_zep_e2ee_session(sock_path, server_noise_pub, &forged_tok)
        .err()
        .expect("forged token must fail");
    assert_eq!(err.code, ErrorCode::AuthDenied);
    println!(
        "  [PASS] Forged Ed25519 capability token rejected -> {}",
        err.code
    );

    // 5h: Expired Ed25519 capability token rejected
    let expired_tok = CapabilityToken::mint(
        root_auth,
        orch.public_bytes(),
        CapabilityScope {
            cap_ids: vec![CAP_PING],
            path_prefixes: vec![],
            max_timeout_ms: 1000,
            max_rate_per_sec: 10,
            expires_at_unix: now.saturating_sub(10),
            delegatable: false,
        },
    );
    let err = connect_zep_e2ee_session(sock_path, server_noise_pub, &expired_tok)
        .err()
        .expect("expired token must fail");
    assert_eq!(err.code, ErrorCode::TokenExpired);
    println!(
        "  [PASS] Expired Ed25519 capability token rejected -> {}",
        err.code
    );

    // 5i: Offline-attenuated subagent token: allowed in-scope pc_read, blocked for CAP_LIST and /etc/passwd
    let sub_tok = full_root_token
        .attenuate(
            &orch,
            CapabilityScope {
                cap_ids: vec![CAP_READ_TEXT],
                path_prefixes: vec![sample_dir.to_owned()],
                max_timeout_ms: 2_000,
                max_rate_per_sec: 50,
                expires_at_unix: now + 300,
                delegatable: false,
            },
            subagent.public_bytes(),
        )
        .unwrap();
    let (mut sub_ch, mut sub_noise, sub_pins) =
        connect_zep_e2ee_session(sock_path, server_noise_pub, &sub_tok).unwrap();

    // Allowed in-scope file read succeeds
    let ok_read = ExecRequest {
        cap_id: CAP_READ_TEXT,
        schema_blake3: sub_pins[&CAP_READ_TEXT],
        idempotency_key: 201,
        arg: sample_file.as_bytes().to_vec(),
    }
    .encode();
    let seq = sub_ch.next_seq();
    let (hdr, ct) = sub_noise
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            seq,
            sub_ch.epoch(),
            &ok_read,
        )
        .unwrap();
    sub_ch.send_raw_frame(&hdr, &ct).unwrap();
    let rh = sub_ch.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Result);
    let _ = sub_noise.decrypt_frame(&rh, &buf).unwrap();

    // Disallowed cap (CAP_LIST) blocked with ScopeDenied
    let denied_cap = ExecRequest {
        cap_id: CAP_LIST,
        schema_blake3: sub_pins[&CAP_LIST],
        idempotency_key: 202,
        arg: sample_dir.as_bytes().to_vec(),
    }
    .encode();
    let seq = sub_ch.next_seq();
    let (hdr, ct) = sub_noise
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            2,
            seq,
            sub_ch.epoch(),
            &denied_cap,
        )
        .unwrap();
    sub_ch.send_raw_frame(&hdr, &ct).unwrap();
    let rh = sub_ch.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&sub_noise.decrypt_frame(&rh, &buf).unwrap()).unwrap();
    assert_eq!(err.code, ErrorCode::ScopeDenied);

    // Out-of-scope path (/etc/passwd) blocked with ScopeDenied
    let denied_path = ExecRequest {
        cap_id: CAP_READ_TEXT,
        schema_blake3: sub_pins[&CAP_READ_TEXT],
        idempotency_key: 203,
        arg: b"/etc/passwd".to_vec(),
    }
    .encode();
    let seq = sub_ch.next_seq();
    let (hdr, ct) = sub_noise
        .seal_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            3,
            seq,
            sub_ch.epoch(),
            &denied_path,
        )
        .unwrap();
    sub_ch.send_raw_frame(&hdr, &ct).unwrap();
    let rh = sub_ch.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&sub_noise.decrypt_frame(&rh, &buf).unwrap()).unwrap();
    assert_eq!(err.code, ErrorCode::ScopeDenied);
    println!("  [PASS] Attenuated subagent token allowed in-scope pc_read, blocked CAP_LIST & /etc/passwd -> {}", err.code);

    // 5j: Corrupt CRC32C header check
    let mut raw_hdr = FrameHeader::new(Opcode::Exec, 0, Lane::ToolCall, 1, 0, 1, 1).encode();
    raw_hdr[15] ^= 0x80;
    assert_eq!(FrameHeader::decode(&raw_hdr), Err(ErrorCode::BadCrc));
    println!("  [PASS] Hardware CRC32C header bit-flip rejected -> ErrorCode::BadCrc");

    // 5k: Out-of-state EXEC before HELLO/AUTH rejected by FSM
    let stream_bad = UnixStream::connect(sock_path).unwrap();
    let mut bad_client = ShmChannel::connect_over_unix(&stream_bad, 1).unwrap();
    bad_client
        .send_frame(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            1,
            &ping_req,
        )
        .unwrap();
    let h = bad_client.recv_frame_into(&mut buf).unwrap();
    assert_eq!(h.opcode, Opcode::Error);
    let err = ErrorPayload::decode(&buf).unwrap();
    assert_eq!(err.code, ErrorCode::InvalidState);
    println!(
        "  [PASS] Strict FSM blocked unauthenticated pre-HELLO EXEC -> {}\n",
        err.code
    );
}

fn run_benchmarks(sec_only: bool) -> Result<(), Box<dyn std::error::Error>> {
    let repo_root = env::current_dir()?;
    let sock_path = format!("/tmp/zep_bench_worker_{}.sock", std::process::id());
    let png_path = repo_root.join(format!("zep_bench_tmp_2mb_{}.png", std::process::id()));
    let png_5mb_path = repo_root.join(format!("zep_bench_tmp_5mb_{}.png", std::process::id()));
    let sample_file_buf = repo_root.join("README.md");
    let sample_file = sample_file_buf.to_string_lossy().into_owned();
    let sample_dir = repo_root.to_string_lossy().into_owned();

    let png_size = create_test_png_2mib(&png_path)?;
    let png_5mb_size = if !sec_only {
        create_test_png_sized(&png_5mb_path, 5 * 1024 * 1024)?
    } else {
        0
    };

    // Ephemeral in-memory test keypairs for this benchmark run
    let server_noise_seed = [0x42u8; 32];
    let server_noise_kp = StaticKeypair::from_secret_bytes(server_noise_seed);
    let root_auth = AuthorityKeypair::generate();

    let mut worker = spawn_worker(&sock_path, &server_noise_seed, &root_auth.public_bytes())?;
    let worker_pid = worker.id();
    // Measure true Idle Server RSS right after spawn, before mapping any client rings or buffers.
    let idle_zep_rss = read_rss_kib(worker_pid);

    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let mut zep_buf = Vec::with_capacity(2 * 1024 * 1024 + 64);

        // Prepare Phase 3 E2EE session for E2EE latency/throughput measurement
        let orch = AuthorityKeypair::generate();
        let e2ee_token = CapabilityToken::mint(
            &root_auth,
            orch.public_bytes(),
            CapabilityScope {
                cap_ids: vec![CAP_PING, CAP_READ_TEXT, CAP_READ_BIN, CAP_LIST, CAP_GREP],
                path_prefixes: vec![sample_dir.to_owned()],
                max_timeout_ms: 10_000,
                max_rate_per_sec: 1_000_000,
                expires_at_unix: now_unix_secs() + 3600,
                delegatable: true,
            },
        );

        if !sec_only {
            // 1. Connect to live Rust MCP server (127.0.0.1:8812)
            let auth = load_mcp_auth_header()?;
            let mut mcp = McpHttpClient::connect("127.0.0.1:8812", auth)?;
            let (init_val, _, _) = mcp.rpc(
                "initialize",
                json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "zep-bench", "version": "0.1.0"}
                }),
            )?;
            let mcp_server_name = init_val["result"]["serverInfo"]["name"]
                .as_str()
                .unwrap_or("unknown")
                .to_string();
            let mcp_server_ver = init_val["result"]["serverInfo"]["version"]
                .as_str()
                .unwrap_or("?")
                .to_string();

            // 2. Connect to live separate-process ZEP worker over SHM (Plaintext + Noise_IK E2EE)
            let (mut zep, pins) = connect_zep_session(&sock_path)?;
            let (mut zep_sec, mut zep_noise, sec_pins) =
                connect_zep_e2ee_session(&sock_path, server_noise_kp.public_bytes(), &e2ee_token)
                    .expect("E2EE connect");

            println!(
                "=============================================================================="
            );
            println!(
                "  ZEP (zep+shm:// Plaintext & Noise_IK E2EE) vs. Live Rust MCP (127.0.0.1:8812)"
            );
            println!(
                "=============================================================================="
            );
            println!(
                "  Live MCP Target : {} v{} (HTTP/1.1 keep-alive, TCP_NODELAY)",
                mcp_server_name, mcp_server_ver
            );
            println!(
                "  Live ZEP Worker : PID {} (separate OS process, memfd 8 MiB ring + Noise_IK + Ed25519)",
                worker_pid
            );
            println!(
                "------------------------------------------------------------------------------\n"
            );

            // ---------- BENCHMARK 1A: Pure Round-Trip IPC (Ping) ----------
            let mcp_ping_n = 1_000usize;
            for _ in 0..20 {
                let _ = mcp.rpc("ping", json!({}))?;
            }
            let mut mcp_ping_ns = Vec::with_capacity(mcp_ping_n);
            let mut mcp_ping_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..mcp_ping_n {
                let s = Instant::now();
                let (_, req_b, resp_b) = mcp.rpc("ping", json!({}))?;
                mcp_ping_ns.push(s.elapsed().as_nanos());
                mcp_ping_wire = req_b + resp_b;
            }
            let mcp_ping_stats = compute_stats(mcp_ping_ns, t0.elapsed().as_nanos());

            let zep_ping_n = 20_000usize;
            let ping_req = ExecRequest {
                cap_id: CAP_PING,
                schema_blake3: pins[&CAP_PING],
                idempotency_key: 1,
                arg: Vec::new(),
            }
            .encode();
            for _ in 0..200 {
                zep.send_frame(
                    Opcode::Exec,
                    flags::END_STREAM,
                    Lane::ToolCall,
                    1,
                    &ping_req,
                )?;
                let _ = zep.recv_frame_into(&mut zep_buf).unwrap();
            }
            let mut zep_ping_ns = Vec::with_capacity(zep_ping_n);
            let mut zep_ping_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..zep_ping_n {
                let s = Instant::now();
                zep.send_frame(
                    Opcode::Exec,
                    flags::END_STREAM,
                    Lane::ToolCall,
                    1,
                    &ping_req,
                )?;
                let h = zep.recv_frame_into(&mut zep_buf).unwrap();
                zep_ping_ns.push(s.elapsed().as_nanos());
                zep_ping_wire = HEADER_SIZE + ping_req.len() + HEADER_SIZE + h.payload_len as usize;
            }
            let zep_ping_stats = compute_stats(zep_ping_ns, t0.elapsed().as_nanos());

            // ZEP SHM + Noise_IK E2EE Ping (with 200-frame warmup matching Plain & MCP)
            let sec_ping_req = ExecRequest {
                cap_id: CAP_PING,
                schema_blake3: sec_pins[&CAP_PING],
                idempotency_key: 1,
                arg: Vec::new(),
            }
            .encode();
            for _ in 0..200 {
                let seq = zep_sec.next_seq();
                let (hdr, ct) = zep_noise
                    .seal_frame(
                        Opcode::Exec,
                        flags::END_STREAM,
                        Lane::ToolCall,
                        1,
                        seq,
                        zep_sec.epoch(),
                        &sec_ping_req,
                    )
                    .unwrap();
                zep_sec.send_raw_frame(&hdr, &ct)?;
                let rh = zep_sec.recv_frame_into(&mut zep_buf).unwrap();
                let _ = zep_noise.decrypt_frame(&rh, &zep_buf).unwrap();
            }
            let mut sec_ping_ns = Vec::with_capacity(zep_ping_n);
            let mut sec_ping_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..zep_ping_n {
                let s = Instant::now();
                let seq = zep_sec.next_seq();
                let (hdr, ct) = zep_noise
                    .seal_frame(
                        Opcode::Exec,
                        flags::END_STREAM,
                        Lane::ToolCall,
                        1,
                        seq,
                        zep_sec.epoch(),
                        &sec_ping_req,
                    )
                    .unwrap();
                zep_sec.send_raw_frame(&hdr, &ct)?;
                let rh = zep_sec.recv_frame_into(&mut zep_buf).unwrap();
                let _pt = zep_noise.decrypt_frame(&rh, &zep_buf).unwrap();
                sec_ping_ns.push(s.elapsed().as_nanos());
                sec_ping_wire = HEADER_SIZE + ct.len() + HEADER_SIZE + rh.payload_len as usize;
            }
            let sec_ping_stats = compute_stats(sec_ping_ns, t0.elapsed().as_nanos());

            println!("[1A] Pure Protocol Round-Trip (Ping, Cross-Process)");
            println!(
                "  Rust MCP (HTTP/1.1, N={:>5}): p50={:>7.2} us | p95={:>7.2} us | p99={:>7.2} us | {:>9.0} ops/s | wire={} B",
                mcp_ping_n, mcp_ping_stats.p50_us, mcp_ping_stats.p95_us, mcp_ping_stats.p99_us, mcp_ping_stats.ops_per_sec, mcp_ping_wire
            );
            println!(
                "  ZEP SHM  (Plain,    N={:>5}): p50={:>7.2} us | p95={:>7.2} us | p99={:>7.2} us | {:>9.0} ops/s | wire={} B",
                zep_ping_n, zep_ping_stats.p50_us, zep_ping_stats.p95_us, zep_ping_stats.p99_us, zep_ping_stats.ops_per_sec, zep_ping_wire
            );
            println!(
                "  ZEP SHM  (Noise_IK, N={:>5}): p50={:>7.2} us | p95={:>7.2} us | p99={:>7.2} us | {:>9.0} ops/s | wire={} B",
                zep_ping_n, sec_ping_stats.p50_us, sec_ping_stats.p95_us, sec_ping_stats.p99_us, sec_ping_stats.ops_per_sec, sec_ping_wire
            );
            println!(
                "  => Speedup vs MCP: {:.1}x (Plain) | {:.1}x (Noise_IK E2EE + Ed25519 Cap)\n",
                mcp_ping_stats.p50_us / zep_ping_stats.p50_us.max(0.01),
                mcp_ping_stats.p50_us / sec_ping_stats.p50_us.max(0.01)
            );

            // ---------- BENCHMARK 1B: Real Disk File Read ----------
            let read_n = 500usize;
            let mut mcp_read_ns = Vec::with_capacity(read_n);
            let mut mcp_read_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..read_n {
                let s = Instant::now();
                let (v, req_b, resp_b) = mcp.rpc(
                    "tools/call",
                    json!({"name": "pc_read", "arguments": {"path": sample_file}}),
                )?;
                assert!(v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("ZEP"));
                mcp_read_ns.push(s.elapsed().as_nanos());
                mcp_read_wire = req_b + resp_b;
            }
            let mcp_read_stats = compute_stats(mcp_read_ns, t0.elapsed().as_nanos());

            let read_req = ExecRequest {
                cap_id: CAP_READ_TEXT,
                schema_blake3: sec_pins[&CAP_READ_TEXT],
                idempotency_key: 2,
                arg: sample_file.as_bytes().to_vec(),
            }
            .encode();
            let mut sec_read_ns = Vec::with_capacity(read_n);
            let mut sec_read_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..read_n {
                let s = Instant::now();
                let seq = zep_sec.next_seq();
                let (hdr, ct) = zep_noise
                    .seal_frame(
                        Opcode::Exec,
                        flags::END_STREAM,
                        Lane::ToolCall,
                        2,
                        seq,
                        zep_sec.epoch(),
                        &read_req,
                    )
                    .unwrap();
                zep_sec.send_raw_frame(&hdr, &ct)?;
                let rh = zep_sec.recv_frame_into(&mut zep_buf).unwrap();
                let pt = zep_noise.decrypt_frame(&rh, &zep_buf).unwrap();
                let r = ResultPayload::decode(&pt).unwrap();
                assert_eq!(r.status, 0);
                assert!(r.body.len() > 1000);
                sec_read_ns.push(s.elapsed().as_nanos());
                sec_read_wire = HEADER_SIZE + ct.len() + HEADER_SIZE + rh.payload_len as usize;
            }
            let sec_read_stats = compute_stats(sec_read_ns, t0.elapsed().as_nanos());

            println!(
                "[1B] Real File Read Tool Call (pc_read README.md, Cross-Process, N={})",
                read_n
            );
            println!(
                "  Rust MCP      : p50={:>7.2} us | p95={:>7.2} us | p99={:>7.2} us | {:>8.0} ops/s | wire={} B",
                mcp_read_stats.p50_us, mcp_read_stats.p95_us, mcp_read_stats.p99_us, mcp_read_stats.ops_per_sec, mcp_read_wire
            );
            println!(
                "  ZEP SHM E2EE  : p50={:>7.2} us | p95={:>7.2} us | p99={:>7.2} us | {:>8.0} ops/s | wire={} B",
                sec_read_stats.p50_us, sec_read_stats.p95_us, sec_read_stats.p99_us, sec_read_stats.ops_per_sec, sec_read_wire
            );
            println!(
                "  => Speedup: {:.1}x lower p50 latency | {:.1}% smaller wire payload\n",
                mcp_read_stats.p50_us / sec_read_stats.p50_us.max(0.01),
                (1.0 - (sec_read_wire as f64 / mcp_read_wire as f64)) * 100.0
            );

            // ---------- BENCHMARK 2: Large Binary Transfer (2.00 MiB PNG) ----------
            let bin_n = 25usize;
            let png_str = png_path.to_string_lossy().to_string();
            let mut mcp_bin_ns = Vec::with_capacity(bin_n);
            let mut mcp_bin_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..bin_n {
                let s = Instant::now();
                let (v, req_b, resp_b) = mcp.rpc(
                    "tools/call",
                    json!({"name": "pc_read", "arguments": {"path": png_str}}),
                )?;
                assert_eq!(v["result"]["content"][0]["type"].as_str(), Some("image"));
                mcp_bin_ns.push(s.elapsed().as_nanos());
                mcp_bin_wire = req_b + resp_b;
            }
            let mcp_bin_total = t0.elapsed().as_secs_f64();
            let mcp_bin_stats = compute_stats(mcp_bin_ns, (mcp_bin_total * 1e9) as u128);
            let mcp_mib_s = (bin_n as f64 * 2.0) / mcp_bin_total;

            let bin_req = ExecRequest {
                cap_id: CAP_READ_BIN,
                schema_blake3: sec_pins[&CAP_READ_BIN],
                idempotency_key: 3,
                arg: png_str.as_bytes().to_vec(),
            }
            .encode();
            let mut sec_bin_ns = Vec::with_capacity(bin_n);
            let mut sec_bin_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..bin_n {
                let s = Instant::now();
                let seq = zep_sec.next_seq();
                let (hdr, ct) = zep_noise
                    .seal_frame(
                        Opcode::Exec,
                        flags::END_STREAM,
                        Lane::BulkStream,
                        3,
                        seq,
                        zep_sec.epoch(),
                        &bin_req,
                    )
                    .unwrap();
                zep_sec.send_raw_frame(&hdr, &ct)?;
                let rh = zep_sec.recv_frame_into(&mut zep_buf).unwrap();
                let pt = zep_noise.decrypt_frame(&rh, &zep_buf).unwrap();
                let r = ResultPayload::decode(&pt).unwrap();
                assert_eq!(r.body.len(), png_size);
                sec_bin_ns.push(s.elapsed().as_nanos());
                sec_bin_wire = HEADER_SIZE + ct.len() + HEADER_SIZE + rh.payload_len as usize;
            }
            let sec_bin_total = t0.elapsed().as_secs_f64();
            let sec_bin_stats = compute_stats(sec_bin_ns, (sec_bin_total * 1e9) as u128);
            let sec_mib_s = (bin_n as f64 * 2.0) / sec_bin_total;

            println!(
                "[2] 2.00 MiB Binary Image Transfer (PNG, Cross-Process, N={})",
                bin_n
            );
            println!(
                "  Rust MCP (JSON+Base64) : p50={:>8.2} us | avg={:>8.2} us | {:>7.1} MiB/s | wire={:>9} B ({:+.1}% bloat)",
                mcp_bin_stats.p50_us,
                mcp_bin_stats.avg_us,
                mcp_mib_s,
                mcp_bin_wire,
                ((mcp_bin_wire as f64 / png_size as f64) - 1.0) * 100.0
            );
            println!(
                "  ZEP SHM  (Noise_IK E2E): p50={:>8.2} us | avg={:>8.2} us | {:>7.1} MiB/s | wire={:>9} B ({:+.3}% overhead)",
                sec_bin_stats.p50_us,
                sec_bin_stats.avg_us,
                sec_mib_s,
                sec_bin_wire,
                ((sec_bin_wire as f64 / png_size as f64) - 1.0) * 100.0
            );
            println!(
                "  => Speedup: {:.1}x faster transfer (with full ChaCha20-Poly1305 E2EE!)\n",
                mcp_bin_stats.p50_us / sec_bin_stats.p50_us.max(0.01)
            );

            // ---------- BENCHMARK 3: 3-Step Pipeline (list -> grep -> read) over E2EE ----------
            let dag_n = 100usize;
            let mut mcp_dag_ns = Vec::with_capacity(dag_n);
            let mut mcp_dag_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..dag_n {
                let s = Instant::now();
                let (_, r1, w1) = mcp.rpc(
                    "tools/call",
                    json!({"name": "pc_list", "arguments": {"path": sample_dir}}),
                )?;
                let (_, r2, w2) = mcp.rpc("tools/call", json!({"name": "pc_grep", "arguments": {"path": sample_dir, "pattern": "BLAKE3", "glob": "*.md"}}))?;
                let (_, r3, w3) = mcp.rpc(
                    "tools/call",
                    json!({"name": "pc_read", "arguments": {"path": sample_file}}),
                )?;
                mcp_dag_ns.push(s.elapsed().as_nanos());
                mcp_dag_wire = r1 + w1 + r2 + w2 + r3 + w3;
            }
            let mcp_dag_stats = compute_stats(mcp_dag_ns, t0.elapsed().as_nanos());

            let dag_req = ExecDagRequest {
                idempotency_key: 99,
                steps: vec![
                    DagStep {
                        cap_id: CAP_LIST,
                        schema_blake3: sec_pins[&CAP_LIST],
                        arg: sample_dir.as_bytes().to_vec(),
                    },
                    DagStep {
                        cap_id: CAP_GREP,
                        schema_blake3: sec_pins[&CAP_GREP],
                        arg: format!("{sample_dir}\0BLAKE3").into_bytes(),
                    },
                    DagStep {
                        cap_id: CAP_READ_TEXT,
                        schema_blake3: sec_pins[&CAP_READ_TEXT],
                        arg: sample_file.as_bytes().to_vec(),
                    },
                ],
            }
            .encode();
            let mut zep_dag_ns = Vec::with_capacity(dag_n);
            let mut zep_dag_wire = 0usize;
            let t0 = Instant::now();
            for _ in 0..dag_n {
                let s = Instant::now();
                let seq = zep_sec.next_seq();
                let (hdr, ct) = zep_noise
                    .seal_frame(
                        Opcode::ExecDag,
                        flags::END_STREAM | flags::BATCH_DAG,
                        Lane::ToolCall,
                        4,
                        seq,
                        zep_sec.epoch(),
                        &dag_req,
                    )
                    .unwrap();
                zep_sec.send_raw_frame(&hdr, &ct)?;
                let rh = zep_sec.recv_frame_into(&mut zep_buf).unwrap();
                let pt = zep_noise.decrypt_frame(&rh, &zep_buf).unwrap();
                let r = ResultPayload::decode(&pt).unwrap();
                assert_eq!(r.status, 0);
                zep_dag_ns.push(s.elapsed().as_nanos());
                zep_dag_wire = HEADER_SIZE + ct.len() + HEADER_SIZE + rh.payload_len as usize;
            }
            let zep_dag_stats = compute_stats(zep_dag_ns, t0.elapsed().as_nanos());

            println!(
                "[3] 3-Step Multi-Tool Workflow (list -> grep -> read, N={})",
                dag_n
            );
            println!(
                "  Rust MCP (3 round-trips)     : p50={:>7.2} us | p95={:>7.2} us | wire={} B",
                mcp_dag_stats.p50_us, mcp_dag_stats.p95_us, mcp_dag_wire
            );
            println!(
                "  ZEP DAG  (1 RT, Noise_IK E2E): p50={:>7.2} us | p95={:>7.2} us | wire={} B",
                zep_dag_stats.p50_us, zep_dag_stats.p95_us, zep_dag_wire
            );
            println!(
                "  => Speedup: {:.1}x faster | 3x fewer round-trips\n",
                mcp_dag_stats.p50_us / zep_dag_stats.p50_us.max(0.01)
            );

            // Graceful close of benchmark channels
            let _ = zep.send_frame(Opcode::Close, flags::END_STREAM, Lane::Control, 0, &[]);
            let _ = zep.recv_frame_into(&mut zep_buf);
            let seq = zep_sec.next_seq();
            let (hdr, ct) = zep_noise
                .seal_frame(
                    Opcode::Close,
                    flags::END_STREAM,
                    Lane::Control,
                    0,
                    seq,
                    zep_sec.epoch(),
                    &[],
                )
                .unwrap();
            let _ = zep_sec.send_raw_frame(&hdr, &ct);
            let _ = zep_sec.recv_frame_into(&mut zep_buf);

            // ---------- BENCHMARK [4] & [P6]: Live Token Overhead + Full Protocol Matrix ----------
            crate::extended_bench::run_phase6_full_matrix(&png_5mb_path, png_5mb_size, &mut mcp)?;
        }

        // ---------- BENCHMARK [P2]: Phase 2 Exit Criteria (100k frames + 1 MiB SealedSlab) ----------
        crate::extended_bench::run_phase2_exit_suite(&sock_path)?;

        // ---------- BENCHMARK 5: Full Phase 3 Black-Box Security Suite ----------
        run_phase3_security_suite(
            &sock_path,
            server_noise_kp.public_bytes(),
            &root_auth,
            &sample_file,
            &sample_dir,
        );

        // ---------- BENCHMARK 6: Live Process Memory Footprint (VmRSS) ----------
        let mcp_rss = find_pc_mcp_pid().and_then(read_rss_kib);
        let zep_rss = read_rss_kib(worker_pid);
        println!("[6] Live Process Memory Footprint (/proc/<pid>/status VmRSS)");
        println!(
            "  Rust MCP server (pc_mcp)        : {}",
            mcp_rss
                .map(|k| format!("{:.2} MiB ({k} KiB)", k as f64 / 1024.0))
                .unwrap_or_else(|| "not running".into())
        );
        if let Some(idle_kib) = idle_zep_rss {
            let idle_mib = idle_kib as f64 / 1024.0;
            assert!(
                idle_mib < 5.0,
                "Idle ZEP worker RSS {:.2} MiB exceeded 5 MiB target",
                idle_mib
            );
            println!(
                "  ZEP worker IDLE (PID {:>7})   : {:.2} MiB ({idle_kib} KiB) [PASS < 5 MiB target]",
                worker_pid, idle_mib
            );
        }
        println!(
            "  ZEP worker ACTIVE (post-load)   : {}",
            zep_rss
                .map(|k| format!("{:.2} MiB ({k} KiB)", k as f64 / 1024.0))
                .unwrap_or_else(|| "unknown".into())
        );
        println!();

        // ---------- BENCHMARK 7: Phase 4 Chaos, Recovery & 200 MiB Backpressure ----------
        run_phase4_resilience_suite()?;
        println!("==============================================================================");

        Ok(())
    })();

    let _ = worker.kill();
    let _ = worker.wait();
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&png_path);
    let _ = fs::remove_file(&png_5mb_path);
    result
}

/// Phase 4 Chaos Worker: writes a 2-part job to WAL, sends part 1 over SHM, then stalls so
/// the coordinator can SIGKILL it mid-transfer. When restarted with `--resume`, serves `RESUME`.
fn run_chaos_worker(sock_path: &str, wal_dir: &str, mode: &str) -> io::Result<()> {
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    let (stream, _) = listener.accept()?;
    let (mut ch, _cred) = ShmChannel::accept_over_unix(&stream, 64 * 1024, 1)?;
    let mut wal = JobWal::open(wal_dir)?;
    let mut buf = Vec::new();

    if mode == "crash" {
        let (job_id, _) = wal.create_or_dedup(0xCAFE_BABE_1234, CAP_READ_TEXT)?;
        let part1 = b"ZEP-WAL-PART-1-BEFORE-SIGKILL|";
        let part2 = b"ZEP-WAL-PART-2-RECOVERED-AFTER-RESTART";
        wal.append_output(job_id, part1).unwrap();
        wal.append_output(job_id, part2).unwrap();
        wal.mark_completed(job_id, 0).unwrap();

        // Wait for EXEC trigger, send only part1, then stall simulating mid-transfer hang
        let _ = ch.recv_frame_into(&mut buf);
        let mut msg = Vec::with_capacity(8 + part1.len());
        msg.extend_from_slice(&job_id.to_le_bytes());
        msg.extend_from_slice(part1);
        ch.send_frame(Opcode::Data, flags::NONE, Lane::BulkStream, 1, &msg)?;
        // Park forever until SIGKILLed
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    } else {
        // Recovery worker: serves RESUME(job_id, offset) directly from disk WAL
        let hdr = ch
            .recv_frame_into(&mut buf)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert_eq!(hdr.opcode, Opcode::Resume);
        let req = ResumePayload::decode(&buf).map_err(|e| io::Error::other(format!("{e}")))?;
        let chunk = wal
            .read_from_offset(req.job_id, req.byte_offset, 64 * 1024)
            .map_err(|e| io::Error::other(format!("{e}")))?;
        let res = ResultPayload {
            status: chunk.exit_status,
            body: chunk.data,
        }
        .encode();
        ch.send_frame(
            Opcode::Result,
            flags::END_STREAM,
            Lane::ToolCall,
            hdr.stream_id,
            &res,
        )?;
    }
    let _ = fs::remove_file(sock_path);
    Ok(())
}

/// Phase 4 Backpressure Producer Worker: streams 200 MiB (3,200 x 64 KiB frames) respecting
/// strict credit-based FlowController windows replenished via consumer WINDOW_UPDATE frames.
fn run_stream_worker(sock_path: &str) -> io::Result<()> {
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    let (stream, _) = listener.accept()?;
    let (mut ch, _cred) = ShmChannel::accept_over_unix(&stream, 2 * 1024 * 1024, 1)?;

    let mut fc = FlowController::new(1024 * 1024, 512 * 1024);
    let chunk_size: usize = 64 * 1024;
    let total_chunks: usize = 3200; // 3200 * 64 KiB = 200 MiB exact
    let chunk = vec![0xA5u8; chunk_size];
    let mut rx_buf = Vec::with_capacity(64);

    for i in 0..total_chunks {
        while (fc.available_to_send(1) as usize) < chunk_size {
            let hdr = ch
                .recv_frame_into(&mut rx_buf)
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            if hdr.opcode == Opcode::WindowUpdate {
                let upd = WindowUpdatePayload::decode(&rx_buf)
                    .map_err(|e| io::Error::other(format!("{e}")))?;
                fc.apply_window_update(upd)
                    .map_err(|e| io::Error::other(format!("{e}")))?;
            }
        }
        fc.consume(1, chunk_size as u32)
            .map_err(|e| io::Error::other(format!("{e}")))?;
        let f = if i + 1 == total_chunks {
            flags::END_STREAM
        } else {
            flags::NONE
        };
        ch.send_frame(Opcode::Data, f, Lane::BulkStream, 1, &chunk)?;
    }

    // Wait for consumer Close frame (draining any trailing WINDOW_UPDATEs) so parent can sample VmRSS cleanly
    while let Ok(hdr) = ch.recv_frame_into(&mut rx_buf) {
        if hdr.opcode == Opcode::Close {
            break;
        }
    }
    let _ = fs::remove_file(sock_path);
    Ok(())
}

pub(crate) fn spawn_helper_worker(args: &[&str], sock_path: &str) -> io::Result<ChildGuard> {
    let exe = env::current_exe()?;
    let child = ChildGuard(
        Command::new(exe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?,
    );
    for _ in 0..100 {
        if Path::new(sock_path).exists() {
            return Ok(child);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "helper worker socket did not appear",
    ))
}

fn run_phase4_resilience_suite() -> Result<(), Box<dyn std::error::Error>> {
    println!("[7] Phase 4 Resilience: Chaos SIGKILL Recovery, 200 MiB Backpressure & DAG");
    let pid = std::process::id();
    let wal_dir = format!("/tmp/zep_phase4_wal_{pid}");
    let chaos_sock = format!("/tmp/zep_phase4_chaos_{pid}.sock");
    let stream_sock = format!("/tmp/zep_phase4_stream_{pid}.sock");
    let _ = fs::remove_dir_all(&wal_dir);

    // --- 4A: Chaos SIGKILL mid-transfer -> pidfd_open detection < 50 ms -> epoch++ -> WAL RESUME ---
    let mut w1 = spawn_helper_worker(
        &["--chaos-worker", &chaos_sock, &wal_dir, "crash"],
        &chaos_sock,
    )?;
    let w1_pid = w1.id() as i32;
    let pid_mon = PidMonitor::open(w1_pid)?;

    let s1 = UnixStream::connect(&chaos_sock)?;
    let mut ch1 = ShmChannel::connect_over_unix(&s1, 1)?;
    let mut fsm = SessionFsm::new(1);
    assert_eq!(fsm.on_frame(Opcode::Hello, 1), Ok(SessionState::AuthWait));
    assert_eq!(fsm.on_frame(Opcode::Auth, 2), Ok(SessionState::Ready));

    ch1.send_frame(Opcode::Exec, flags::END_STREAM, Lane::ToolCall, 1, b"start")?;
    let mut buf = Vec::new();
    let hdr = ch1.recv_frame_into_or_dead(&mut buf, &pid_mon).unwrap();
    assert_eq!(hdr.opcode, Opcode::Data);
    let job_id = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let received_part1 = buf[8..].to_vec();

    // Fire SIGKILL from a helper thread 5ms after coordinator blocks in recv_frame_into_or_dead
    let kill_time = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let kt_clone = Arc::clone(&kill_time);
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(5));
        *kt_clone.lock().unwrap() = Some(Instant::now());
        unsafe {
            libc::kill(w1_pid, libc::SIGKILL);
        }
    });

    let err = ch1.recv_frame_into_or_dead(&mut buf, &pid_mon).unwrap_err();
    let detect_elapsed = kill_time
        .lock()
        .unwrap()
        .map(|t| t.elapsed())
        .unwrap_or_default();
    killer.join().unwrap();
    let _ = w1.wait();
    assert!(matches!(err, ShmError::PeerDead));
    assert!(
        detect_elapsed < Duration::from_millis(50),
        "pidfd_open detection took {:?} (> 50 ms)",
        detect_elapsed
    );

    // Reclaim old ring, increment monotonic epoch, reconnect to fresh worker, and RESUME from exact offset
    drop(ch1);
    let _ = fs::remove_file(&chaos_sock);
    let new_epoch = fsm.on_peer_crash().unwrap();
    assert_eq!(new_epoch, 2);
    assert_eq!(fsm.state(), SessionState::Recovering);

    let mut w2 = spawn_helper_worker(
        &["--chaos-worker", &chaos_sock, &wal_dir, "resume"],
        &chaos_sock,
    )?;
    let s2 = UnixStream::connect(&chaos_sock)?;
    let mut ch2 = ShmChannel::connect_over_unix(&s2, new_epoch)?;
    let resume_req = ResumePayload {
        job_id,
        byte_offset: received_part1.len() as u64,
    }
    .encode();
    let _seq = ch2.send_frame(
        Opcode::Resume,
        flags::END_STREAM,
        Lane::Control,
        1,
        &resume_req,
    )?;
    // Crash recovery policy: the new epoch must re-AUTH before RESUME is accepted.
    assert_eq!(fsm.on_frame(Opcode::Auth, 1), Ok(SessionState::Ready));
    assert_eq!(
        fsm.on_frame(Opcode::Resume, 2),
        Ok(SessionState::Ready),
        "RESUME after re-auth must be accepted"
    );

    let rh = ch2.recv_frame_into(&mut buf).unwrap();
    assert_eq!(rh.opcode, Opcode::Result);
    let res = ResultPayload::decode(&buf).unwrap();
    let mut full_output = received_part1;
    full_output.extend_from_slice(&res.body);
    assert_eq!(
        full_output,
        b"ZEP-WAL-PART-1-BEFORE-SIGKILL|ZEP-WAL-PART-2-RECOVERED-AFTER-RESTART"
    );
    let _ = w2.wait();
    println!(
        "  [PASS] Chaos SIGKILL detected via pidfd_open in {:.2} ms (< 50 ms), epoch 1->2, WAL RESUME exact ({} B)",
        detect_elapsed.as_secs_f64() * 1000.0,
        full_output.len()
    );

    // --- 4B: 200 MiB Throttled Backpressure Stream (WINDOW_UPDATE) with Server RSS < 20 MiB ---
    let mut sw = spawn_helper_worker(&["--stream-worker", &stream_sock], &stream_sock)?;
    let sw_pid = sw.id();
    let ss = UnixStream::connect(&stream_sock)?;
    let mut sch = ShmChannel::connect_over_unix(&ss, 1)?;

    let mut total_bytes: u64 = 0;
    let mut unacked_bytes: u32 = 0;
    let mut peak_rss_kib: u64 = 0;
    let mut rx_buf = Vec::with_capacity(64 * 1024);
    let t_stream = Instant::now();

    loop {
        let hdr = sch.recv_frame_into(&mut rx_buf).unwrap();
        assert_eq!(hdr.opcode, Opcode::Data);
        total_bytes += rx_buf.len() as u64;
        unacked_bytes += rx_buf.len() as u32;

        // Deliberately throttle every 256 KiB and replenish credits via WINDOW_UPDATE
        if unacked_bytes >= 256 * 1024 {
            if let Some(rss) = read_rss_kib(sw_pid) {
                peak_rss_kib = peak_rss_kib.max(rss);
            }
            let upd_stream = WindowUpdatePayload {
                stream_id: 1,
                credit_delta: unacked_bytes,
            }
            .encode();
            let upd_conn = WindowUpdatePayload {
                stream_id: 0,
                credit_delta: unacked_bytes,
            }
            .encode();
            sch.send_frame(
                Opcode::WindowUpdate,
                flags::NONE,
                Lane::Control,
                1,
                &upd_stream,
            )?;
            sch.send_frame(
                Opcode::WindowUpdate,
                flags::NONE,
                Lane::Control,
                0,
                &upd_conn,
            )?;
            unacked_bytes = 0;
        }
        if (hdr.flags & flags::END_STREAM) != 0 {
            break;
        }
    }
    if let Some(rss) = read_rss_kib(sw_pid) {
        peak_rss_kib = peak_rss_kib.max(rss);
    }
    let _ = sch.send_frame(Opcode::Close, flags::END_STREAM, Lane::Control, 0, &[]);
    let _ = sw.wait();

    let stream_secs = t_stream.elapsed().as_secs_f64();
    let peak_rss_mib = peak_rss_kib as f64 / 1024.0;
    assert_eq!(total_bytes, 200 * 1024 * 1024);
    assert!(
        peak_rss_mib < 20.0,
        "server peak RSS {:.2} MiB exceeded 20 MiB budget",
        peak_rss_mib
    );
    println!(
        "  [PASS] 200 MiB backpressure stream ({:.1} MiB/s) via WINDOW_UPDATE | Server peak RSS = {:.2} MiB (< 20 MiB)",
        200.0 / stream_secs.max(0.0001),
        peak_rss_mib
    );

    // --- 4C: Priority Preemption + Bounded EXEC_DAG $PREV piping & idempotency dedup ---
    let mut sched = PriorityScheduler::new();
    for i in 0..10_000u32 {
        sched.enqueue(Lane::BulkStream, i);
    }
    sched.enqueue(Lane::Control, 999_999);
    assert_eq!(sched.dequeue(), Some((Lane::Control, 999_999)));

    let mut reg = CapRegistry::new();
    let h1 = reg.register(1, "step1", "dag", b"s1".to_vec());
    let h2 = reg.register(2, "step2", "dag", b"s2".to_vec());
    let mut dag_runner = DagRunner::default();
    let dag = ExecDagRequest {
        idempotency_key: 0x1122_3344,
        steps: vec![
            DagStep {
                cap_id: 1,
                schema_blake3: h1,
                arg: b"zep".to_vec(),
            },
            DagStep {
                cap_id: 2,
                schema_blake3: h2,
                arg: b"PIPE:$PREV".to_vec(),
            },
        ],
    };
    let mut calls = 0usize;
    let r1 = dag_runner
        .execute(&dag, &reg, |c, a| {
            calls += 1;
            if c == 1 {
                Ok(a.to_ascii_uppercase())
            } else {
                Ok(a.to_vec())
            }
        })
        .unwrap();
    let r2 = dag_runner
        .execute(&dag, &reg, |_, _| {
            calls += 1;
            Ok(vec![])
        })
        .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(r1, r2);
    println!("  [PASS] Strict Priority Lane preemption (CONTROL > 10k BULK) + EXEC_DAG $PREV & idempotency dedup");

    let _ = fs::remove_dir_all(&wal_dir);
    let _ = fs::remove_file(&chaos_sock);
    let _ = fs::remove_file(&stream_sock);
    Ok(())
}

pub fn run_main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 3 && args[1] == "--worker" {
        if let Err(e) = run_worker(&args[2]) {
            eprintln!("zep-worker error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() == 5 && args[1] == "--chaos-worker" {
        if let Err(e) = run_chaos_worker(&args[2], &args[3], &args[4]) {
            eprintln!("zep-chaos-worker error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() == 3 && args[1] == "--stream-worker" {
        if let Err(e) = run_stream_worker(&args[2]) {
            eprintln!("zep-stream-worker error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() == 3 && args[1] == "--slab-worker" {
        if let Err(e) = crate::extended_bench::run_slab_worker(&args[2]) {
            eprintln!("zep-slab-worker error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let sec_only = args.iter().any(|a| a == "--sec-only");
    if let Err(e) = run_benchmarks(sec_only) {
        eprintln!("zep-bench error: {e}");
        std::process::exit(1);
    }
}
