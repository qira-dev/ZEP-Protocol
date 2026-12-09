#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use zep_wire::ErrorCode;

const WAL_MAGIC_V1: [u8; 4] = *b"ZWAL";
const WAL_HEADER_LEN_V1: u64 = 32; // magic(4) + cap_id(4) + idempotency_key(16) + status(4) + completed(4)
const WAL_MAGIC_V2: [u8; 4] = *b"ZWL2";
const WAL_HEADER_LEN_V2: u64 = 64; // v1(32) + owner_pubkey(32); flags bit 0 = completed, bit 1 = has_owner
const WAL_FLAG_COMPLETED: u32 = 1 << 0;
const WAL_FLAG_HAS_OWNER: u32 = 1 << 1;
pub const MAX_WAL_JOBS: usize = 4096;
pub const MAX_WAL_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Completed job WALs older than this are garbage-collected on open / explicit `gc()`.
pub const WAL_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

/// Durable file sync: macOS uses `F_FULLFSYNC` (the only call that guarantees the drive cache
/// is flushed), every other platform uses `sync_all`.
#[cfg(target_os = "macos")]
fn sync_file_durable(f: &File) -> io::Result<()> {
    nix::fcntl::fcntl(f, nix::fcntl::FcntlArg::F_FULLFSYNC)
        .map(|_| ())
        .map_err(io::Error::from)
}

#[cfg(not(target_os = "macos"))]
fn sync_file_durable(f: &File) -> io::Result<()> {
    f.sync_all()
}

#[derive(Debug, Clone)]
pub struct JobMeta {
    pub job_id: u64,
    pub cap_id: u32,
    pub idempotency_key: u128,
    pub total_bytes: u64,
    pub completed: bool,
    pub exit_status: u32,
    pub owner_pubkey: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeChunk {
    pub job_id: u64,
    pub offset: u64,
    pub next_offset: u64,
    pub completed: bool,
    pub exit_status: u32,
    pub data: Vec<u8>,
}

/// Append-only disk-backed WAL for long-running background jobs with:
/// - `idempotency_key` deduplication (prevents double-execution on retry)
/// - `RESUME(job_id, byte_offset)` byte-exact stream reattachment across restarts/disconnects.
#[derive(Debug)]
pub struct JobWal {
    dir: PathBuf,
    next_job_id: u64,
    jobs: HashMap<u64, JobMeta>,
    header_lens: HashMap<u64, u64>,
    idempotency_index: HashMap<u128, u64>,
}

impl JobWal {
    /// Opens or creates a WAL directory and recovers all persisted job indices from disk.
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut jobs = HashMap::new();
        let mut header_lens = HashMap::new();
        let mut idempotency_index = HashMap::new();
        let mut max_id = 0u64;

        for entry in fs::read_dir(&dir)?.flatten() {
            let fname = entry.file_name();
            let name = fname.to_string_lossy();
            let Some(rest) = name
                .strip_prefix("job_")
                .and_then(|s| s.strip_suffix(".wal"))
            else {
                continue;
            };
            let Ok(job_id) = rest.parse::<u64>() else {
                continue;
            };
            // Always reserve max_id BEFORE header validation so a truncated/corrupt `job_N.wal`
            // never collides with `next_job_id` on subsequent create_or_dedup calls.
            max_id = max_id.max(job_id);
            let path = entry.path();
            let Ok(mut f) = File::open(&path) else {
                continue;
            };
            let Ok(meta_fs) = f.metadata() else {
                continue;
            };
            if meta_fs.len() < WAL_HEADER_LEN_V1 {
                continue;
            }
            let mut hdr = [0u8; WAL_HEADER_LEN_V1 as usize];
            if f.read_exact(&mut hdr).is_err() {
                continue;
            }
            let (hdr_len, owner_pubkey, completed) = if hdr[0..4] == WAL_MAGIC_V2 {
                if meta_fs.len() < WAL_HEADER_LEN_V2 {
                    continue;
                }
                let mut owner_buf = [0u8; 32];
                if f.read_exact(&mut owner_buf).is_err() {
                    continue;
                }
                let flags = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
                let owner = if (flags & WAL_FLAG_HAS_OWNER) != 0 {
                    Some(owner_buf)
                } else {
                    None
                };
                (WAL_HEADER_LEN_V2, owner, (flags & WAL_FLAG_COMPLETED) != 0)
            } else if hdr[0..4] == WAL_MAGIC_V1 {
                let completed = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]) != 0;
                (WAL_HEADER_LEN_V1, None, completed)
            } else {
                continue;
            };

            let cap_id = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let mut key_bytes = [0u8; 16];
            key_bytes.copy_from_slice(&hdr[8..24]);
            let idempotency_key = u128::from_le_bytes(key_bytes);
            let exit_status = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
            let total_bytes = meta_fs.len() - hdr_len;

            idempotency_index.insert(idempotency_key, job_id);
            header_lens.insert(job_id, hdr_len);
            jobs.insert(
                job_id,
                JobMeta {
                    job_id,
                    cap_id,
                    idempotency_key,
                    total_bytes,
                    completed,
                    exit_status,
                    owner_pubkey,
                },
            );
        }

        let mut wal = Self {
            dir,
            next_job_id: max_id.saturating_add(1),
            jobs,
            header_lens,
            idempotency_index,
        };
        let _ = wal.gc();
        Ok(wal)
    }

    /// Garbage-collects completed WAL files older than [`WAL_RETENTION`], then evicts the oldest
    /// completed jobs until at most [`MAX_WAL_JOBS`] remain. Returns the number of files removed.
    /// Active (incomplete) jobs are never removed.
    pub fn gc(&mut self) -> usize {
        let now = SystemTime::now();
        let age_of = |job_id: u64| -> Option<Duration> {
            fs::metadata(self.job_path(job_id))
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| now.duration_since(t).ok())
        };

        let mut doomed: Vec<u64> = self
            .jobs
            .iter()
            .filter(|(_, meta)| meta.completed)
            .filter(|(id, _)| age_of(**id).is_some_and(|age| age >= WAL_RETENTION))
            .map(|(id, _)| *id)
            .collect();

        if self.jobs.len() > MAX_WAL_JOBS {
            let mut completed: Vec<(u64, Duration)> = self
                .jobs
                .iter()
                .filter(|(_, meta)| meta.completed)
                .filter_map(|(id, _)| age_of(*id).map(|age| (*id, age)))
                .collect();
            completed.sort_by_key(|(_, age)| std::cmp::Reverse(*age));
            let over = self.jobs.len() - MAX_WAL_JOBS;
            doomed.extend(completed.into_iter().take(over).map(|(id, _)| id));
        }

        let mut removed = 0usize;
        for id in doomed {
            if fs::remove_file(self.job_path(id)).is_ok() {
                self.jobs.remove(&id);
                self.header_lens.remove(&id);
                self.idempotency_index.retain(|_, mapped| *mapped != id);
                removed += 1;
            }
        }
        removed
    }

    fn job_path(&self, job_id: u64) -> PathBuf {
        self.dir.join(format!("job_{job_id}.wal"))
    }

    /// Creates a new WAL job or returns `(existing_job_id, true)` if `idempotency_key`
    /// was already submitted (guaranteeing at-most-once execution).
    pub fn create_or_dedup(
        &mut self,
        idempotency_key: u128,
        cap_id: u32,
    ) -> io::Result<(u64, bool)> {
        self.create_or_dedup_owned(idempotency_key, cap_id, None)
    }

    /// Creates a new WAL job durably persisting `owner_pubkey` inside the `ZWL2` header so
    /// cross-tenant `RESUME` isolation survives daemon restarts.
    pub fn create_or_dedup_owned(
        &mut self,
        idempotency_key: u128,
        cap_id: u32,
        owner_pubkey: Option<[u8; 32]>,
    ) -> io::Result<(u64, bool)> {
        if let Some(&existing) = self.idempotency_index.get(&idempotency_key) {
            return Ok((existing, true));
        }
        if self.jobs.len() >= MAX_WAL_JOBS {
            return Err(io::Error::other("wal job capacity reached"));
        }
        if self.next_job_id == u64::MAX {
            return Err(io::Error::other("wal job_id space exhausted"));
        }

        let job_id = self.next_job_id;

        let mut hdr = [0u8; WAL_HEADER_LEN_V2 as usize];
        hdr[0..4].copy_from_slice(&WAL_MAGIC_V2);
        hdr[4..8].copy_from_slice(&cap_id.to_le_bytes());
        hdr[8..24].copy_from_slice(&idempotency_key.to_le_bytes());
        let flags = if owner_pubkey.is_some() {
            WAL_FLAG_HAS_OWNER
        } else {
            0
        };
        hdr[28..32].copy_from_slice(&flags.to_le_bytes());
        if let Some(owner) = owner_pubkey {
            hdr[32..64].copy_from_slice(&owner);
        }

        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(self.job_path(job_id))?;
        f.write_all(&hdr)?;
        sync_file_durable(&f)?;
        sync_dir(&self.dir);

        self.next_job_id = job_id.saturating_add(1);
        self.idempotency_index.insert(idempotency_key, job_id);
        self.header_lens.insert(job_id, WAL_HEADER_LEN_V2);
        self.jobs.insert(
            job_id,
            JobMeta {
                job_id,
                cap_id,
                idempotency_key,
                total_bytes: 0,
                completed: false,
                exit_status: 0,
                owner_pubkey,
            },
        );
        Ok((job_id, false))
    }

    /// Appends output bytes to the job's WAL file and returns the new total byte offset.
    pub fn append_output(&mut self, job_id: u64, chunk: &[u8]) -> Result<u64, ErrorCode> {
        let meta = self.jobs.get_mut(&job_id).ok_or(ErrorCode::JobNotFound)?;
        let new_total = meta
            .total_bytes
            .checked_add(chunk.len() as u64)
            .ok_or(ErrorCode::PayloadTooLarge)?;
        if new_total > MAX_WAL_FILE_BYTES {
            return Err(ErrorCode::PayloadTooLarge);
        }
        let mut f = OpenOptions::new()
            .append(true)
            .open(self.dir.join(format!("job_{job_id}.wal")))
            .map_err(|_| ErrorCode::ExecFailed)?;
        f.write_all(chunk).map_err(|_| ErrorCode::ExecFailed)?;
        sync_file_durable(&f).map_err(|_| ErrorCode::ExecFailed)?;
        meta.total_bytes = new_total;
        Ok(meta.total_bytes)
    }

    /// Marks the job completed on disk and in memory.
    pub fn mark_completed(&mut self, job_id: u64, exit_status: u32) -> Result<(), ErrorCode> {
        let meta = self.jobs.get_mut(&job_id).ok_or(ErrorCode::JobNotFound)?;
        let mut f = OpenOptions::new()
            .write(true)
            .open(self.dir.join(format!("job_{job_id}.wal")))
            .map_err(|_| ErrorCode::ExecFailed)?;
        f.seek(SeekFrom::Start(24))
            .map_err(|_| ErrorCode::ExecFailed)?;
        f.write_all(&exit_status.to_le_bytes())
            .map_err(|_| ErrorCode::ExecFailed)?;
        let flags = WAL_FLAG_COMPLETED
            | if meta.owner_pubkey.is_some() {
                WAL_FLAG_HAS_OWNER
            } else {
                0
            };
        f.write_all(&flags.to_le_bytes())
            .map_err(|_| ErrorCode::ExecFailed)?;
        sync_file_durable(&f).map_err(|_| ErrorCode::ExecFailed)?;
        meta.completed = true;
        meta.exit_status = exit_status;
        Ok(())
    }

    pub fn get_meta(&self, job_id: u64) -> Option<&JobMeta> {
        self.jobs.get(&job_id)
    }

    /// Reads output bytes starting from `byte_offset` for `RESUME(job_id, byte_offset)`.
    pub fn read_from_offset(
        &self,
        job_id: u64,
        byte_offset: u64,
        max_bytes: usize,
    ) -> Result<ResumeChunk, ErrorCode> {
        let meta = self.jobs.get(&job_id).ok_or(ErrorCode::JobNotFound)?;
        if byte_offset > meta.total_bytes {
            return Err(ErrorCode::DecodeError);
        }
        let mut f = File::open(self.job_path(job_id)).map_err(|_| ErrorCode::JobNotFound)?;
        let avail = (meta.total_bytes - byte_offset) as usize;
        let to_read = avail
            .min(max_bytes)
            .min(zep_wire::MAX_FRAME_PAYLOAD as usize);
        let hdr_len = self
            .header_lens
            .get(&job_id)
            .copied()
            .unwrap_or(WAL_HEADER_LEN_V2);
        let mut data = vec![0u8; to_read];
        if to_read > 0 {
            f.seek(SeekFrom::Start(hdr_len + byte_offset))
                .map_err(|_| ErrorCode::ExecFailed)?;
            f.read_exact(&mut data).map_err(|_| ErrorCode::ExecFailed)?;
        }
        Ok(ResumeChunk {
            job_id,
            offset: byte_offset,
            next_offset: byte_offset + to_read as u64,
            completed: meta.completed,
            exit_status: meta.exit_status,
            data,
        })
    }
}

/// Pluggable job-persistence backend for `RESUME(job_id, byte_offset)` and `idempotency_key`
/// deduplication. Local single-node deployments use [`JobWal`]; multi-replica distributed
/// deployments can plug in Redis/S3/Postgres backends implementing this exact trait.
pub trait JobStore: Send {
    fn create_or_dedup(
        &mut self,
        idempotency_key: u128,
        cap_id: u32,
    ) -> Result<(u64, bool), ErrorCode>;
    fn append_output(&mut self, job_id: u64, chunk: &[u8]) -> Result<u64, ErrorCode>;
    fn mark_completed(&mut self, job_id: u64, exit_status: u32) -> Result<(), ErrorCode>;
    fn get_meta(&self, job_id: u64) -> Option<JobMeta>;
    fn read_from_offset(
        &self,
        job_id: u64,
        byte_offset: u64,
        max_bytes: usize,
    ) -> Result<ResumeChunk, ErrorCode>;
}

impl JobStore for JobWal {
    fn create_or_dedup(
        &mut self,
        idempotency_key: u128,
        cap_id: u32,
    ) -> Result<(u64, bool), ErrorCode> {
        JobWal::create_or_dedup(self, idempotency_key, cap_id).map_err(|_| ErrorCode::ExecFailed)
    }

    fn append_output(&mut self, job_id: u64, chunk: &[u8]) -> Result<u64, ErrorCode> {
        JobWal::append_output(self, job_id, chunk)
    }

    fn mark_completed(&mut self, job_id: u64, exit_status: u32) -> Result<(), ErrorCode> {
        JobWal::mark_completed(self, job_id, exit_status)
    }

    fn get_meta(&self, job_id: u64) -> Option<JobMeta> {
        JobWal::get_meta(self, job_id).cloned()
    }

    fn read_from_offset(
        &self,
        job_id: u64,
        byte_offset: u64,
        max_bytes: usize,
    ) -> Result<ResumeChunk, ErrorCode> {
        JobWal::read_from_offset(self, job_id, byte_offset, max_bytes)
    }
}

/// Bounded in-memory [`JobStore`] implementation for ephemeral sessions and unit/integration tests.
#[derive(Debug, Default)]
pub struct InMemoryJobStore {
    next_job_id: u64,
    jobs: HashMap<u64, (JobMeta, Vec<u8>)>,
    idempotency_index: HashMap<u128, u64>,
}

impl InMemoryJobStore {
    pub fn new() -> Self {
        Self {
            next_job_id: 1,
            jobs: HashMap::new(),
            idempotency_index: HashMap::new(),
        }
    }
}

impl JobStore for InMemoryJobStore {
    fn create_or_dedup(
        &mut self,
        idempotency_key: u128,
        cap_id: u32,
    ) -> Result<(u64, bool), ErrorCode> {
        if let Some(&existing) = self.idempotency_index.get(&idempotency_key) {
            return Ok((existing, true));
        }
        if self.jobs.len() >= MAX_WAL_JOBS {
            return Err(ErrorCode::FlowControlViolation);
        }
        let job_id = self.next_job_id.max(1);
        self.next_job_id = job_id + 1;
        self.idempotency_index.insert(idempotency_key, job_id);
        self.jobs.insert(
            job_id,
            (
                JobMeta {
                    job_id,
                    cap_id,
                    idempotency_key,
                    total_bytes: 0,
                    completed: false,
                    exit_status: 0,
                    owner_pubkey: None,
                },
                Vec::new(),
            ),
        );
        Ok((job_id, false))
    }

    fn append_output(&mut self, job_id: u64, chunk: &[u8]) -> Result<u64, ErrorCode> {
        let (meta, buf) = self.jobs.get_mut(&job_id).ok_or(ErrorCode::JobNotFound)?;
        let new_total = meta
            .total_bytes
            .checked_add(chunk.len() as u64)
            .ok_or(ErrorCode::PayloadTooLarge)?;
        if new_total > MAX_WAL_FILE_BYTES {
            return Err(ErrorCode::PayloadTooLarge);
        }
        buf.extend_from_slice(chunk);
        meta.total_bytes = new_total;
        Ok(new_total)
    }

    fn mark_completed(&mut self, job_id: u64, exit_status: u32) -> Result<(), ErrorCode> {
        let (meta, _) = self.jobs.get_mut(&job_id).ok_or(ErrorCode::JobNotFound)?;
        meta.completed = true;
        meta.exit_status = exit_status;
        Ok(())
    }

    fn get_meta(&self, job_id: u64) -> Option<JobMeta> {
        self.jobs.get(&job_id).map(|(m, _)| m.clone())
    }

    fn read_from_offset(
        &self,
        job_id: u64,
        byte_offset: u64,
        max_bytes: usize,
    ) -> Result<ResumeChunk, ErrorCode> {
        let (meta, buf) = self.jobs.get(&job_id).ok_or(ErrorCode::JobNotFound)?;
        if byte_offset > meta.total_bytes {
            return Err(ErrorCode::DecodeError);
        }
        let off = byte_offset as usize;
        let to_read = (buf.len() - off)
            .min(max_bytes)
            .min(zep_wire::MAX_FRAME_PAYLOAD as usize);
        Ok(ResumeChunk {
            job_id,
            offset: byte_offset,
            next_offset: byte_offset + to_read as u64,
            completed: meta.completed,
            exit_status: meta.exit_status,
            data: buf[off..off + to_read].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_job_store_matches_job_store_trait_contract() {
        let mut store: Box<dyn JobStore> = Box::new(InMemoryJobStore::new());
        let (id1, dup1) = store.create_or_dedup(0xCAFE, 3).unwrap();
        assert!(!dup1);
        let (id2, dup2) = store.create_or_dedup(0xCAFE, 3).unwrap();
        assert!(dup2);
        assert_eq!(id1, id2);
        assert_eq!(store.append_output(id1, b"hello ").unwrap(), 6);
        assert_eq!(store.append_output(id1, b"world").unwrap(), 11);
        store.mark_completed(id1, 0).unwrap();
        let chunk = store.read_from_offset(id1, 6, 128).unwrap();
        assert_eq!(chunk.data, b"world");
        assert!(chunk.completed);
        assert_eq!(store.get_meta(id1).unwrap().total_bytes, 11);
    }

    #[test]
    fn wal_idempotency_dedup_and_disk_resume_after_reopen() {
        let tmp = std::env::temp_dir().join(format!("zep_wal_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        {
            let mut wal = JobWal::open(&tmp).unwrap();
            let (id1, dup1) = wal.create_or_dedup(0xDEAD_BEEF, 2).unwrap();
            assert!(!dup1);
            let (id2, dup2) = wal.create_or_dedup(0xDEAD_BEEF, 2).unwrap();
            assert!(dup2);
            assert_eq!(id1, id2);

            wal.append_output(id1, b"chunk-1:").unwrap();
            wal.append_output(id1, b"chunk-2:").unwrap();
            wal.append_output(id1, b"chunk-3").unwrap();
            wal.mark_completed(id1, 0).unwrap();
        }

        // Simulate worker restart: reopen WAL from disk
        let wal2 = JobWal::open(&tmp).unwrap();
        // Client already received first 8 bytes ("chunk-1:") before crash, resumes at offset 8
        let chunk = wal2.read_from_offset(1, 8, 1024).unwrap();
        assert_eq!(chunk.data, b"chunk-2:chunk-3");
        assert_eq!(chunk.next_offset, 23);
        assert!(chunk.completed);
        assert_eq!(chunk.exit_status, 0);

        // Out-of-bounds offset must fail explicitly instead of silently clamping.
        assert_eq!(
            wal2.read_from_offset(1, 9999, 1024),
            Err(ErrorCode::DecodeError)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn audit_regression_corrupt_wal_does_not_collide_next_job_id() {
        let tmp = std::env::temp_dir().join(format!("zep_wal_corrupt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        // Plant a truncated/corrupt job_1.wal
        fs::write(tmp.join("job_1.wal"), b"PARTIAL").unwrap();

        let mut wal = JobWal::open(&tmp).unwrap();
        let (job_id, dup) = wal.create_or_dedup(0x1234, 1).unwrap();
        assert!(!dup);
        assert_eq!(job_id, 2, "must advance past corrupt job_1.wal");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wal_gc_removes_only_old_completed_jobs() {
        let tmp = std::env::temp_dir().join(format!("zep_wal_gc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        let mut wal = JobWal::open(&tmp).unwrap();
        let (done, _) = wal.create_or_dedup(0xA1, 1).unwrap();
        wal.append_output(done, b"payload").unwrap();
        wal.mark_completed(done, 0).unwrap();
        let (active, _) = wal.create_or_dedup(0xB2, 1).unwrap();

        // Backdate both WALs beyond the retention window; only the completed one may go.
        let old = SystemTime::now()
            .checked_sub(WAL_RETENTION + Duration::from_secs(60))
            .unwrap();
        for id in [done, active] {
            File::options()
                .write(true)
                .open(wal.job_path(id))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }

        assert_eq!(wal.gc(), 1);
        assert!(
            !wal.job_path(done).exists(),
            "old completed WAL must be GC'd"
        );
        assert!(
            wal.job_path(active).exists(),
            "active WAL must never be GC'd"
        );
        assert_eq!(wal.jobs.len(), 1);
        assert!(!wal.idempotency_index.contains_key(&0xA1));

        let _ = fs::remove_dir_all(&tmp);
    }
}
