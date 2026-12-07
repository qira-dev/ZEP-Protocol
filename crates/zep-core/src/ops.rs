#![forbid(unsafe_code)]

//! Production operations primitives for `zepd` & distributed ZEP deployments:
//! - [`CircuitBreaker`]: Quarantines crash-looping or repeatedly failing capabilities (`Closed -> Open -> HalfOpen`).
//! - [`TenantQuotaTracker`]: Enforces per-`subject_pubkey` connection, active-job, and per-minute quotas.
//! - [`AuditLogger`]: Emits OTLP-compatible, BLAKE3 hash-chained tamper-evident JSONL audit records.

use std::collections::HashMap;
use std::time::{Duration, Instant};
use zep_wire::ErrorCode;

// ---------------------------------------------------------------------------
// 1. Worker / Capability Circuit Breaker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug)]
struct CapBreaker {
    failures: u32,
    opened_at: Option<Instant>,
    half_open_in_flight: bool,
}

/// Per-capability circuit breaker quarantining failing/crash-looping workers.
#[derive(Debug)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown: Duration,
    caps: HashMap<u32, CapBreaker>,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown,
            caps: HashMap::new(),
        }
    }

    pub fn state(&self, cap_id: u32) -> BreakerState {
        let Some(b) = self.caps.get(&cap_id) else {
            return BreakerState::Closed;
        };
        match b.opened_at {
            None => BreakerState::Closed,
            Some(at) if at.elapsed() >= self.cooldown => BreakerState::HalfOpen,
            Some(_) => BreakerState::Open,
        }
    }

    /// Checks whether a call to `cap_id` is permitted right now.
    pub fn allow(&mut self, cap_id: u32) -> Result<(), ErrorCode> {
        let Some(b) = self.caps.get_mut(&cap_id) else {
            return Ok(());
        };
        if let Some(at) = b.opened_at {
            if at.elapsed() < self.cooldown {
                return Err(ErrorCode::ExecFailed);
            }
            if b.half_open_in_flight {
                return Err(ErrorCode::ExecFailed);
            }
            b.half_open_in_flight = true;
        }
        Ok(())
    }

    pub fn record_success(&mut self, cap_id: u32) {
        if let Some(b) = self.caps.get_mut(&cap_id) {
            b.failures = 0;
            b.opened_at = None;
            b.half_open_in_flight = false;
        }
    }

    pub fn record_failure(&mut self, cap_id: u32) {
        let b = self.caps.entry(cap_id).or_insert(CapBreaker {
            failures: 0,
            opened_at: None,
            half_open_in_flight: false,
        });
        b.failures = b.failures.saturating_add(1);
        b.half_open_in_flight = false;
        if b.failures >= self.failure_threshold || b.opened_at.is_some() {
            b.opened_at = Some(Instant::now());
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Multi-Tenant Per-Subject Quota Tracker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantQuotaLimits {
    pub max_concurrent_conns: u32,
    pub max_active_jobs: u32,
    pub max_calls_per_minute: u32,
}

impl Default for TenantQuotaLimits {
    fn default() -> Self {
        Self {
            max_concurrent_conns: 16,
            max_active_jobs: 5,
            max_calls_per_minute: 600,
        }
    }
}

#[derive(Debug)]
struct TenantUsage {
    conns: u32,
    jobs: u32,
    window_start: Instant,
    calls_in_window: u32,
}

/// Enforces per-`subject_pubkey` resource quotas to prevent noisy-neighbor DoS.
#[derive(Debug)]
pub struct TenantQuotaTracker {
    limits: TenantQuotaLimits,
    tenants: HashMap<[u8; 32], TenantUsage>,
}

impl TenantQuotaTracker {
    pub fn new(limits: TenantQuotaLimits) -> Self {
        Self {
            limits,
            tenants: HashMap::new(),
        }
    }

    fn entry_mut(&mut self, subject: [u8; 32]) -> &mut TenantUsage {
        self.tenants.entry(subject).or_insert_with(|| TenantUsage {
            conns: 0,
            jobs: 0,
            window_start: Instant::now(),
            calls_in_window: 0,
        })
    }

    pub fn acquire_conn(&mut self, subject: [u8; 32]) -> Result<(), ErrorCode> {
        let max = self.limits.max_concurrent_conns;
        let u = self.entry_mut(subject);
        if u.conns >= max {
            return Err(ErrorCode::FlowControlViolation);
        }
        u.conns += 1;
        Ok(())
    }

    pub fn release_conn(&mut self, subject: [u8; 32]) {
        if let Some(u) = self.tenants.get_mut(&subject) {
            u.conns = u.conns.saturating_sub(1);
        }
    }

    pub fn acquire_job(&mut self, subject: [u8; 32]) -> Result<(), ErrorCode> {
        let max = self.limits.max_active_jobs;
        let u = self.entry_mut(subject);
        if u.jobs >= max {
            return Err(ErrorCode::ScopeDenied);
        }
        u.jobs += 1;
        Ok(())
    }

    pub fn release_job(&mut self, subject: [u8; 32]) {
        if let Some(u) = self.tenants.get_mut(&subject) {
            u.jobs = u.jobs.saturating_sub(1);
        }
    }

    pub fn record_call(&mut self, subject: [u8; 32]) -> Result<(), ErrorCode> {
        let max = self.limits.max_calls_per_minute;
        let u = self.entry_mut(subject);
        if u.window_start.elapsed() >= Duration::from_secs(60) {
            u.window_start = Instant::now();
            u.calls_in_window = 0;
        }
        if u.calls_in_window >= max {
            return Err(ErrorCode::ScopeDenied);
        }
        u.calls_in_window += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Tamper-Evident BLAKE3 Hash-Chained Structured Audit Log
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub ts_unix_ms: u64,
    pub trace_id: String,
    pub session_id: u64,
    pub subject_pubkey_hex: String,
    pub cap_id: u32,
    pub args_blake3_hex: String,
    pub decision: String,
    pub latency_us: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Hash-chained structured JSONL audit logger with tamper detection (`verify_jsonl_chain`).
#[derive(Debug)]
pub struct AuditLogger {
    last_hash: [u8; 32],
    entries: Vec<AuditRecord>,
    max_in_memory: usize,
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl AuditLogger {
    pub fn new(max_in_memory: usize) -> Self {
        Self {
            last_hash: [0u8; 32],
            entries: Vec::new(),
            max_in_memory: max_in_memory.max(1),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        ts_unix_ms: u64,
        trace_id: &str,
        session_id: u64,
        subject_pubkey_hex: &str,
        cap_id: u32,
        args_blake3_hex: &str,
        decision: &str,
        latency_us: u64,
    ) -> AuditRecord {
        let prev_hash = hex_encode_32(&self.last_hash);
        let canonical = format!(
            "{ts_unix_ms}|{trace_id}|{session_id}|{subject_pubkey_hex}|{cap_id}|{args_blake3_hex}|{decision}|{latency_us}|{prev_hash}"
        );
        let next = *blake3::hash(canonical.as_bytes()).as_bytes();
        self.last_hash = next;
        let rec = AuditRecord {
            ts_unix_ms,
            trace_id: trace_id.to_owned(),
            session_id,
            subject_pubkey_hex: subject_pubkey_hex.to_owned(),
            cap_id,
            args_blake3_hex: args_blake3_hex.to_owned(),
            decision: decision.to_owned(),
            latency_us,
            prev_hash,
            entry_hash: hex_encode_32(&next),
        };
        if self.entries.len() >= self.max_in_memory {
            self.entries.remove(0);
        }
        self.entries.push(rec.clone());
        rec
    }

    pub fn entries(&self) -> &[AuditRecord] {
        &self.entries
    }

    /// Formats one [`AuditRecord`] as an OTLP-friendly compact JSON line.
    pub fn format_jsonl(r: &AuditRecord) -> String {
        format!(
            "{{\"ts_unix_ms\":{},\"trace_id\":\"{}\",\"session_id\":{},\"subject\":\"{}\",\"cap_id\":{},\"args_blake3\":\"{}\",\"decision\":\"{}\",\"latency_us\":{},\"prev_hash\":\"{}\",\"entry_hash\":\"{}\"}}",
            r.ts_unix_ms,
            escape_json(&r.trace_id),
            r.session_id,
            escape_json(&r.subject_pubkey_hex),
            r.cap_id,
            escape_json(&r.args_blake3_hex),
            escape_json(&r.decision),
            r.latency_us,
            r.prev_hash,
            r.entry_hash
        )
    }

    /// Verifies an ordered slice of [`AuditRecord`]s has an unbroken BLAKE3 hash chain.
    pub fn verify_chain(records: &[AuditRecord]) -> bool {
        let mut expected_prev = hex_encode_32(&[0u8; 32]);
        for r in records {
            if r.prev_hash != expected_prev {
                return false;
            }
            let canonical = format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}",
                r.ts_unix_ms,
                r.trace_id,
                r.session_id,
                r.subject_pubkey_hex,
                r.cap_id,
                r.args_blake3_hex,
                r.decision,
                r.latency_us,
                r.prev_hash
            );
            let actual = hex_encode_32(blake3::hash(canonical.as_bytes()).as_bytes());
            if actual != r.entry_hash {
                return false;
            }
            expected_prev = r.entry_hash.clone();
        }
        true
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0F) as usize] as char);
    }
    s
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_breaker_opens_and_recovers_after_cooldown() {
        let mut cb = CircuitBreaker::new(2, Duration::from_millis(20));
        assert_eq!(cb.state(8), BreakerState::Closed);
        assert!(cb.allow(8).is_ok());
        cb.record_failure(8);
        assert_eq!(cb.state(8), BreakerState::Closed);
        cb.record_failure(8);
        assert_eq!(cb.state(8), BreakerState::Open);
        assert_eq!(cb.allow(8), Err(ErrorCode::ExecFailed));

        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(cb.state(8), BreakerState::HalfOpen);
        assert!(cb.allow(8).is_ok());
        // Second concurrent probe blocked while HalfOpen probe is in flight
        assert_eq!(cb.allow(8), Err(ErrorCode::ExecFailed));
        cb.record_success(8);
        assert_eq!(cb.state(8), BreakerState::Closed);
    }

    #[test]
    fn tenant_quota_enforces_conns_jobs_and_calls() {
        let mut qt = TenantQuotaTracker::new(TenantQuotaLimits {
            max_concurrent_conns: 1,
            max_active_jobs: 1,
            max_calls_per_minute: 2,
        });
        let sub = [0xAA; 32];
        assert!(qt.acquire_conn(sub).is_ok());
        assert_eq!(qt.acquire_conn(sub), Err(ErrorCode::FlowControlViolation));
        qt.release_conn(sub);
        assert!(qt.acquire_conn(sub).is_ok());

        assert!(qt.acquire_job(sub).is_ok());
        assert_eq!(qt.acquire_job(sub), Err(ErrorCode::ScopeDenied));
        qt.release_job(sub);

        assert!(qt.record_call(sub).is_ok());
        assert!(qt.record_call(sub).is_ok());
        assert_eq!(qt.record_call(sub), Err(ErrorCode::ScopeDenied));
    }

    #[test]
    fn audit_logger_hash_chain_detects_tampering() {
        let mut log = AuditLogger::new(16);
        let r1 = log.record(1000, "00-abc-01", 1, "aa", 3, "bb", "allow", 42);
        let r2 = log.record(1005, "00-abc-02", 1, "aa", 8, "cc", "deny", 15);
        assert!(AuditLogger::verify_chain(&[r1.clone(), r2.clone()]));
        assert!(AuditLogger::format_jsonl(&r1).contains("\"trace_id\":\"00-abc-01\""));

        // Tamper 1 field in r1 -> chain verification MUST fail
        let mut tampered = r1;
        tampered.decision = "deny".into();
        assert!(!AuditLogger::verify_chain(&[tampered, r2]));
    }
}
