#![forbid(unsafe_code)]

//! Safe background job runner for native ZEP `pc_job_*` capabilities.
//!
//! Uses `#![forbid(unsafe_code)]`: on Unix, places each job into its own process group via
//! `CommandExt::process_group(0)` and terminates the whole group with `kill -TERM / -KILL -- -<pgid>`.
//! On Windows, uses `cmd /C` and `taskkill /T /F`. All running jobs are cleaned up on `Drop`.

use crate::pc_guard::{check_command, check_stdin_input, truncate_utf8};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_CONCURRENT_JOBS: usize = 5;
pub const MAX_RETAINED_JOBS: usize = 128;
pub const DEFAULT_JOB_TIMEOUT_SEC: u64 = 3600;
pub const MAX_JOB_TIMEOUT_SEC: u64 = 21_600; // 6 hours
pub const MAX_JOB_LOG_BYTES: usize = 2 * 1024 * 1024; // 2 MiB rolling output buffer
pub const DEFAULT_TAIL_BYTES: usize = 20_000;
pub const MAX_TAIL_BYTES: usize = 200_000;

fn lock_unpoison<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStatus {
    Running,
    Exited(i32),
    Killed,
    TimedOut,
}

impl JobStatus {
    pub fn as_str(&self) -> String {
        match self {
            Self::Running => "running".to_owned(),
            Self::Exited(code) => format!("exited({code})"),
            Self::Killed => "killed".to_owned(),
            Self::TimedOut => "timed_out".to_owned(),
        }
    }

    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }
}

struct LogBuffer {
    bytes: Vec<u8>,
    base_offset: u64,
}

impl LogBuffer {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            base_offset: 0,
        }
    }

    fn append(&mut self, chunk: &[u8]) {
        self.bytes.extend_from_slice(chunk);
        if self.bytes.len() > MAX_JOB_LOG_BYTES {
            let drop_n = self.bytes.len() - MAX_JOB_LOG_BYTES;
            self.bytes.drain(0..drop_n);
            self.base_offset = self.base_offset.saturating_add(drop_n as u64);
        }
    }

    fn total_bytes(&self) -> u64 {
        self.base_offset + self.bytes.len() as u64
    }

    fn read_slice(&self, offset: Option<u64>, tail_bytes: usize) -> (u64, u64, String) {
        let total = self.total_bytes();
        let slice = if let Some(off) = offset {
            let rel = off.saturating_sub(self.base_offset) as usize;
            let start = rel.min(self.bytes.len());
            let end = (start + tail_bytes).min(self.bytes.len());
            &self.bytes[start..end]
        } else {
            let start = self.bytes.len().saturating_sub(tail_bytes);
            &self.bytes[start..]
        };
        let next_off = if let Some(off) = offset {
            let rel = off.saturating_sub(self.base_offset) as usize;
            let start = rel.min(self.bytes.len());
            let end = (start + tail_bytes).min(self.bytes.len());
            self.base_offset + end as u64
        } else {
            total
        };
        (
            self.base_offset,
            next_off,
            String::from_utf8_lossy(slice).into_owned(),
        )
    }
}

struct JobEntry {
    id: String,
    owner: String,
    pid: u32,
    command: String,
    started_at: Instant,
    timeout_sec: u64,
    status: Mutex<JobStatus>,
    killed_flag: AtomicBool,
    timed_out_flag: AtomicBool,
    stdin: Mutex<Option<ChildStdin>>,
    stdin_tail: Mutex<String>,
    logs: Mutex<LogBuffer>,
}

struct JobsState {
    jobs: HashMap<String, Arc<JobEntry>>,
    order: Vec<String>,
    reserved_slots: usize,
}

pub struct JobManager {
    state: Mutex<JobsState>,
    seq: AtomicU64,
}

impl Default for JobManager {
    fn default() -> Self {
        Self::new()
    }
}

impl JobManager {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(JobsState {
                jobs: HashMap::new(),
                order: Vec::new(),
                reserved_slots: 0,
            }),
            seq: AtomicU64::new(1),
        }
    }

    pub fn start(&self, cmd: &str, cwd: &Path, timeout_sec: Option<u64>) -> Result<String, String> {
        self.start_for_owner("local", cmd, cwd, timeout_sec)
    }

    pub fn start_for_owner(
        &self,
        owner: &str,
        cmd: &str,
        cwd: &Path,
        timeout_sec: Option<u64>,
    ) -> Result<String, String> {
        let clean = check_command(cmd)?;
        let timeout_s = timeout_sec
            .unwrap_or(DEFAULT_JOB_TIMEOUT_SEC)
            .clamp(1, MAX_JOB_TIMEOUT_SEC);

        // Atomically check running + reserved slots and reserve a slot before spawning.
        {
            let mut st = lock_unpoison(&self.state);
            let running = st
                .jobs
                .values()
                .filter(|j| lock_unpoison(&j.status).is_running())
                .count();
            if running + st.reserved_slots >= MAX_CONCURRENT_JOBS {
                return Err(format!(
                    "JOB_LIMIT_REACHED: max {MAX_CONCURRENT_JOBS} concurrent jobs active"
                ));
            }
            st.reserved_slots += 1;
        }

        let child_res = spawn_shell_child(&clean, cwd, true);
        let mut child = match child_res {
            Ok(c) => c,
            Err(e) => {
                let mut st = lock_unpoison(&self.state);
                st.reserved_slots = st.reserved_slots.saturating_sub(1);
                return Err(e);
            }
        };

        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let id_num = self.seq.fetch_add(1, Ordering::Relaxed);
        let id = format!("job_{id_num}");

        let entry = Arc::new(JobEntry {
            id: id.clone(),
            owner: owner.to_owned(),
            pid,
            command: truncate_utf8(&clean, 240),
            started_at: Instant::now(),
            timeout_sec: timeout_s,
            status: Mutex::new(JobStatus::Running),
            killed_flag: AtomicBool::new(false),
            timed_out_flag: AtomicBool::new(false),
            stdin: Mutex::new(stdin),
            stdin_tail: Mutex::new(String::new()),
            logs: Mutex::new(LogBuffer::new()),
        });

        if let Some(mut out) = stdout {
            let e = Arc::clone(&entry);
            thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n) = out.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    lock_unpoison(&e.logs).append(&buf[..n]);
                }
            });
        }
        if let Some(mut err) = stderr {
            let e = Arc::clone(&entry);
            thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(n) = err.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    lock_unpoison(&e.logs).append(&buf[..n]);
                }
            });
        }

        // Insert entry and release reservation atomically; evict oldest completed jobs if over cap.
        {
            let mut st = lock_unpoison(&self.state);
            st.reserved_slots = st.reserved_slots.saturating_sub(1);
            st.jobs.insert(id.clone(), Arc::clone(&entry));
            st.order.push(id.clone());

            while st.jobs.len() > MAX_RETAINED_JOBS {
                let evict_pos = st.order.iter().position(|jid| {
                    st.jobs
                        .get(jid)
                        .is_some_and(|j| !lock_unpoison(&j.status).is_running())
                });
                if let Some(idx) = evict_pos {
                    let old_id = st.order.remove(idx);
                    st.jobs.remove(&old_id);
                } else {
                    break;
                }
            }
        }

        // Watcher thread enforces timeout and captures exit status cleanly.
        let watcher_entry = Arc::clone(&entry);
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(timeout_s);
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => {
                        let final_st = if watcher_entry.timed_out_flag.load(Ordering::Acquire) {
                            JobStatus::TimedOut
                        } else if watcher_entry.killed_flag.load(Ordering::Acquire) {
                            JobStatus::Killed
                        } else {
                            JobStatus::Exited(st.code().unwrap_or(-1))
                        };
                        *lock_unpoison(&watcher_entry.status) = final_st;
                        *lock_unpoison(&watcher_entry.stdin) = None;
                        break;
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            watcher_entry.timed_out_flag.store(true, Ordering::Release);
                            kill_process_group(pid);
                            let _ = child.kill();
                            let _ = child.wait();
                            *lock_unpoison(&watcher_entry.status) = JobStatus::TimedOut;
                            *lock_unpoison(&watcher_entry.stdin) = None;
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        *lock_unpoison(&watcher_entry.status) = JobStatus::Exited(-1);
                        *lock_unpoison(&watcher_entry.stdin) = None;
                        break;
                    }
                }
            }
        });

        Ok(format!(
            "STARTED id={id} pid={pid} timeout_sec={timeout_s} cmd={}",
            truncate_utf8(&clean, 120)
        ))
    }

    pub fn status(&self, id: &str) -> Result<String, String> {
        self.status_for_owner("local", id)
    }

    pub fn status_for_owner(&self, owner: &str, id: &str) -> Result<String, String> {
        let st = lock_unpoison(&self.state);
        if id.trim().is_empty() {
            let mut lines = Vec::new();
            for jid in st.order.iter() {
                if let Some(j) = st.jobs.get(jid) {
                    if j.owner == owner {
                        lines.push(format_job_line(j));
                    }
                }
            }
            if lines.is_empty() {
                return Ok("(no jobs)".to_owned());
            }
            return Ok(lines.join("\n"));
        }
        let j = st
            .jobs
            .get(id.trim())
            .filter(|j| j.owner == owner)
            .ok_or_else(|| format!("JOB_NOT_FOUND: {}", id.trim()))?;
        Ok(format_job_line(j))
    }

    pub fn logs(
        &self,
        id: &str,
        tail_bytes: Option<u64>,
        offset: Option<u64>,
    ) -> Result<String, String> {
        self.logs_for_owner("local", id, tail_bytes, offset)
    }

    pub fn logs_for_owner(
        &self,
        owner: &str,
        id: &str,
        tail_bytes: Option<u64>,
        offset: Option<u64>,
    ) -> Result<String, String> {
        let j = {
            let st = lock_unpoison(&self.state);
            st.jobs
                .get(id.trim())
                .filter(|j| j.owner == owner)
                .cloned()
                .ok_or_else(|| format!("JOB_NOT_FOUND: {}", id.trim()))?
        };
        let limit =
            (tail_bytes.unwrap_or(DEFAULT_TAIL_BYTES as u64) as usize).clamp(1, MAX_TAIL_BYTES);
        let (base, next_off, text) = lock_unpoison(&j.logs).read_slice(offset, limit);
        let st = lock_unpoison(&j.status).as_str();
        Ok(format!(
            "[job={} status={} base_offset={} next_offset={}]\n{}",
            j.id, st, base, next_off, text
        ))
    }

    pub fn input(&self, id: &str, data: &str, close_stdin: bool) -> Result<String, String> {
        self.input_for_owner("local", id, data, close_stdin)
    }

    pub fn input_for_owner(
        &self,
        owner: &str,
        id: &str,
        data: &str,
        close_stdin: bool,
    ) -> Result<String, String> {
        let j = {
            let st = lock_unpoison(&self.state);
            st.jobs
                .get(id.trim())
                .filter(|j| j.owner == owner)
                .cloned()
                .ok_or_else(|| format!("JOB_NOT_FOUND: {}", id.trim()))?
        };
        if !lock_unpoison(&j.status).is_running() {
            return Err(format!("JOB_NOT_RUNNING: {}", j.id));
        }

        // Rolling tail guard catches split payloads like "su" + "do id" across calls.
        {
            let mut tail = lock_unpoison(&j.stdin_tail);
            let mut combined = tail.clone();
            combined.push_str(data);
            check_stdin_input(data, &combined)?;
            let keep = combined
                .char_indices()
                .rev()
                .nth(511)
                .map(|(idx, _)| idx)
                .unwrap_or(0);
            *tail = combined[keep..].to_owned();
        }

        let mut guard = lock_unpoison(&j.stdin);
        if !data.is_empty() {
            let Some(ref mut sin) = *guard else {
                return Err(format!("STDIN_CLOSED: {}", j.id));
            };
            sin.write_all(data.as_bytes())
                .and_then(|_| sin.flush())
                .map_err(|e| format!("STDIN_WRITE_FAIL: {e}"))?;
        }
        if close_stdin {
            *guard = None;
        }
        Ok(format!(
            "INPUT_OK id={} bytes={} closed={close_stdin}",
            j.id,
            data.len()
        ))
    }

    pub fn kill(&self, id: &str) -> Result<String, String> {
        self.kill_for_owner("local", id)
    }

    pub fn kill_for_owner(&self, owner: &str, id: &str) -> Result<String, String> {
        let j = {
            let st = lock_unpoison(&self.state);
            st.jobs
                .get(id.trim())
                .filter(|j| j.owner == owner)
                .cloned()
                .ok_or_else(|| format!("JOB_NOT_FOUND: {}", id.trim()))?
        };
        j.killed_flag.store(true, Ordering::Release);
        *lock_unpoison(&j.stdin) = None;
        kill_process_group(j.pid);
        // Wait briefly for watcher thread to reap the process group.
        for _ in 0..40 {
            if !lock_unpoison(&j.status).is_running() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let st = lock_unpoison(&j.status).as_str();
        Ok(format!("KILLED id={} pid={} status={st}", j.id, j.pid))
    }

    /// Terminates all running jobs belonging to `owner` (used on `Opcode::Cancel` / disconnect).
    pub fn kill_all_for_owner(&self, owner: &str) -> usize {
        let targets: Vec<Arc<JobEntry>> = {
            let st = lock_unpoison(&self.state);
            st.jobs
                .values()
                .filter(|j| j.owner == owner && lock_unpoison(&j.status).is_running())
                .cloned()
                .collect()
        };
        for j in &targets {
            j.killed_flag.store(true, Ordering::Release);
            *lock_unpoison(&j.stdin) = None;
            kill_process_group(j.pid);
        }
        targets.len()
    }
}

impl Drop for JobManager {
    fn drop(&mut self) {
        let st = lock_unpoison(&self.state);
        for j in st.jobs.values() {
            if lock_unpoison(&j.status).is_running() {
                j.killed_flag.store(true, Ordering::Release);
                kill_process_group(j.pid);
            }
        }
    }
}

fn format_job_line(j: &JobEntry) -> String {
    let st = lock_unpoison(&j.status).as_str();
    let elapsed = j.started_at.elapsed().as_secs();
    let total = lock_unpoison(&j.logs).total_bytes();
    format!(
        "id={} pid={} status={} elapsed={}s timeout={}s output_bytes={} cmd={}",
        j.id, j.pid, st, elapsed, j.timeout_sec, total, j.command
    )
}

/// Resolves the best available POSIX shell on Unix (`bash` when present, otherwise `/bin/sh`
/// so minimal FreeBSD, OpenBSD, NetBSD, and Alpine Linux environments work out of the box).
#[cfg(unix)]
fn detect_unix_shell() -> (&'static str, &'static str) {
    let has_bash = Path::new("/bin/bash").exists()
        || Path::new("/usr/bin/bash").exists()
        || std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| dir.join("bash").is_file())
        });
    if has_bash {
        ("bash", "-lc")
    } else {
        ("/bin/sh", "-c")
    }
}

/// Spawns a shell command inside its own OS process group (safe std API, zero unsafe).
pub(crate) fn spawn_shell_child(
    clean_cmd: &str,
    cwd: &Path,
    pipe_stdin: bool,
) -> Result<Child, String> {
    #[cfg(unix)]
    let mut cmd = {
        use std::os::unix::process::CommandExt;
        let (shell, flag) = detect_unix_shell();
        let mut c = Command::new(shell);
        c.arg(flag).arg(clean_cmd);
        c.process_group(0);
        c
    };

    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(clean_cmd);
        c
    };

    cmd.current_dir(cwd)
        .stdin(if pipe_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("ZEP_NATIVE", "1");

    cmd.spawn().map_err(|e| format!("SPAWN_FAIL: {e}"))
}

/// Terminates an entire process group cleanly without unsafe libc calls.
pub(crate) fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        let pg = format!("-{pid}");
        let _ = Command::new("kill")
            .args(["-TERM", "--", &pg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        thread::sleep(Duration::from_millis(80));
        let _ = Command::new("kill")
            .args(["-KILL", "--", &pg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}
