#![forbid(unsafe_code)]

use crate::pc_args::{
    strip_rich_tag, PcEditArgs, PcGrepArgs, PcJobInputArgs, PcJobKillArgs, PcJobLogsArgs,
    PcJobStartArgs, PcJobStatusArgs, PcListArgs, PcProjectsArgs, PcReadArgs, PcShellArgs,
    PcSysArgs, PcWriteArgs,
};
use crate::pc_guard::{check_command, is_persistence_path, looks_secret, truncate_utf8};
use crate::pc_jobs::{kill_process_group, spawn_shell_child, JobManager};
use regex::{Regex, RegexBuilder};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use zep_core::CapRegistry;
use zep_sec::random_u64;
use zep_wire::{ContentPart, MediaType, TypedResultPayload};

/// Extracted path and timeout constraints for `zep-cap` token authorization before execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecConstraintInfo {
    pub target_path: Option<String>,
    pub requested_timeout_ms: Option<u32>,
}

// Legacy-compatible cap IDs (1..=5) — preserved for all existing callers & tests
pub const CAP_PING: u32 = 1;
pub const CAP_PC_LIST: u32 = 2;
pub const CAP_PC_READ: u32 = 3;
pub const CAP_PC_GREP: u32 = 4;
pub const CAP_PC_SYS: u32 = 5;

// Full 13-tool PC-Control native ZEP capability IDs (6..=14)
pub const CAP_PC_WRITE: u32 = 6;
pub const CAP_PC_EDIT: u32 = 7;
pub const CAP_PC_SHELL: u32 = 8;
pub const CAP_PC_JOB_START: u32 = 9;
pub const CAP_PC_JOB_STATUS: u32 = 10;
pub const CAP_PC_JOB_LOGS: u32 = 11;
pub const CAP_PC_JOB_INPUT: u32 = 12;
pub const CAP_PC_JOB_KILL: u32 = 13;
pub const CAP_PC_PROJECTS: u32 = 14;

const MAX_TEXT_READ_BYTES: u64 = 8 * 1024 * 1024;
const MAX_IMAGE_READ_BYTES: u64 = 5 * 1024 * 1024;
const MAX_PDF_READ_BYTES: u64 = 20 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TEXT_OUT_BYTES: usize = 200_000;
const MAX_SHELL_OUT_BYTES: usize = 256 * 1024;
const DEFAULT_SHELL_TIMEOUT_MS: u64 = 30_000;
const MAX_SHELL_TIMEOUT_MS: u64 = 120_000;
const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".next", "__pycache__"];

/// Reference production-grade native ZEP PC-Control worker porting all 13 `PC Control` tools
/// (`pc_read`, `pc_write`, `pc_edit`, `pc_list`, `pc_grep`, `pc_shell`, `pc_job_start`,
/// `pc_job_status`, `pc_job_logs`, `pc_job_input`, `pc_job_kill`, `pc_sys`, `pc_projects`) plus
/// `ping`, with strict root sandboxing, symlink-escape protection, secret blocking, and zero unsafe.
pub struct PcNativeWorker {
    allowed_root: PathBuf,
    registry: CapRegistry,
    jobs: JobManager,
}

impl PcNativeWorker {
    pub fn new(allowed_root: impl AsRef<Path>) -> Self {
        let root = fs::canonicalize(allowed_root.as_ref())
            .unwrap_or_else(|_| allowed_root.as_ref().to_path_buf());
        let mut reg = CapRegistry::new();
        reg.register(
            CAP_PING,
            "ping",
            "sys,health,read-only",
            br#"{"type":"object","properties":{}}"#.to_vec(),
        );
        reg.register(
            CAP_PC_LIST,
            "pc_list",
            "fs,dir,list,read-only",
            br#"{"type":"object","properties":{"path":{"type":"string"},"cwd":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_READ,
            "pc_read",
            "fs,read,file,image,pdf,read-only",
            br#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"cwd":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"},"page":{"type":"integer"},"as_image":{"type":"boolean"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_GREP,
            "pc_grep",
            "fs,search,grep,regex,read-only",
            br#"{"type":"object","required":["pattern"],"properties":{"pattern":{"type":"string"},"path":{"type":"string"},"glob":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_SYS,
            "pc_sys",
            "sys,info,metrics,guidelines,read-only",
            br#"{"type":"object","properties":{"what":{"type":"string"},"cwd":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_WRITE,
            "pc_write",
            "fs,write,create",
            br#"{"type":"object","required":["path","content"],"properties":{"path":{"type":"string"},"content":{"type":"string"},"cwd":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_EDIT,
            "pc_edit",
            "fs,edit,patch",
            br#"{"type":"object","required":["path","old_text","new_text"],"properties":{"path":{"type":"string"},"old_text":{"type":"string"},"new_text":{"type":"string"},"replace_all":{"type":"boolean"},"cwd":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_SHELL,
            "pc_shell",
            "exec,shell,bash",
            br#"{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"cwd":{"type":"string"},"timeout_ms":{"type":"integer"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_JOB_START,
            "pc_job_start",
            "exec,job,background",
            br#"{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"cwd":{"type":"string"},"timeout_sec":{"type":"integer"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_JOB_STATUS,
            "pc_job_status",
            "exec,job,status,read-only",
            br#"{"type":"object","properties":{"id":{"type":"string"}}}"#.to_vec(),
        );
        reg.register(
            CAP_PC_JOB_LOGS,
            "pc_job_logs",
            "exec,job,logs,read-only",
            br#"{"type":"object","required":["id"],"properties":{"id":{"type":"string"},"tail_bytes":{"type":"integer"},"offset":{"type":"integer"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_JOB_INPUT,
            "pc_job_input",
            "exec,job,stdin",
            br#"{"type":"object","required":["id","input"],"properties":{"id":{"type":"string"},"input":{"type":"string"},"close_stdin":{"type":"boolean"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_JOB_KILL,
            "pc_job_kill",
            "exec,job,kill",
            br#"{"type":"object","required":["id"],"properties":{"id":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_PROJECTS,
            "pc_projects",
            "fs,projects,workspace,read-only",
            br#"{"type":"object","properties":{"cwd":{"type":"string"}}}"#.to_vec(),
        );
        Self {
            allowed_root: root,
            registry: reg,
            jobs: JobManager::new(),
        }
    }

    pub fn registry(&self) -> &CapRegistry {
        &self.registry
    }

    pub fn allowed_root(&self) -> &Path {
        &self.allowed_root
    }

    fn resolve_cwd(&self, cwd: &str) -> Result<PathBuf, String> {
        let trimmed = cwd.trim();
        if trimmed.is_empty() {
            return Ok(self.allowed_root.clone());
        }
        let dir = self.resolve_existing_path(trimmed, "")?;
        if !dir.is_dir() {
            return Err(format!("cwd is not a directory: {}", dir.display()));
        }
        Ok(dir)
    }

    fn check_raw_syntax(raw: &str) -> Result<(), String> {
        if raw.contains('\0') {
            return Err("NUL byte blocked in path".to_owned());
        }
        // Reject parent traversal (`..`) as a path component across both POSIX `/` and Windows `\`,
        // while allowing legitimate filenames containing double dots like `report..final.txt`.
        let rest = if raw.len() >= 2
            && raw.as_bytes()[0].is_ascii_alphabetic()
            && raw.as_bytes()[1] == b':'
        {
            &raw[2..]
        } else {
            raw
        };
        if rest.contains(':') {
            return Err("NTFS alternate data stream / colon blocked in path".to_owned());
        }
        for seg in rest.split(['/', '\\']) {
            if seg == ".." {
                return Err("path traversal component '..' blocked".to_owned());
            }
            if !seg.is_empty() {
                let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
                if matches!(
                    stem.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                ) {
                    return Err(format!("reserved device name '{seg}' blocked in path"));
                }
            }
        }
        Ok(())
    }

    fn resolve_existing_path(&self, raw: &str, cwd: &str) -> Result<PathBuf, String> {
        Self::check_raw_syntax(raw)?;
        let base = if cwd.trim().is_empty() {
            self.allowed_root.clone()
        } else {
            self.resolve_cwd(cwd)?
        };
        let candidate = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            base.join(raw)
        };
        let canon = fs::canonicalize(&candidate).map_err(|e| format!("path error: {e}"))?;
        if !canon.starts_with(&self.allowed_root) {
            return Err(format!(
                "path '{}' escapes sandbox root '{}'",
                canon.display(),
                self.allowed_root.display()
            ));
        }
        let rel = canon
            .strip_prefix(&self.allowed_root)
            .unwrap_or(canon.as_path());
        if looks_secret(rel) {
            return Err("SECRET_BLOCKED: access to secret file blocked".to_owned());
        }
        Ok(canon)
    }

    fn resolve_writable_path(&self, raw: &str, cwd: &str) -> Result<PathBuf, String> {
        if raw.trim().is_empty() {
            return Err("path required".to_owned());
        }
        Self::check_raw_syntax(raw)?;
        let base = if cwd.trim().is_empty() {
            self.allowed_root.clone()
        } else {
            self.resolve_cwd(cwd)?
        };
        let candidate = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            base.join(raw)
        };

        // Refuse writing through a symlink at the target path (closes symlink-overwrite TOCTOU).
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                return Err("SYMLINK_WRITE_BLOCKED: refusing to write through symlink".to_owned());
            }
        }

        // Walk up until we hit an existing ancestor, canonicalize it, and verify it stays inside root.
        let mut missing_parts: Vec<std::ffi::OsString> = Vec::new();
        let mut cursor = candidate.as_path();
        let existing_ancestor = loop {
            if fs::symlink_metadata(cursor).is_ok() {
                break cursor.to_path_buf();
            }
            let Some(name) = cursor.file_name() else {
                return Err(format!(
                    "path '{}' escapes sandbox root '{}'",
                    candidate.display(),
                    self.allowed_root.display()
                ));
            };
            missing_parts.push(name.to_os_string());
            cursor = cursor.parent().ok_or_else(|| {
                format!(
                    "path '{}' escapes sandbox root '{}'",
                    candidate.display(),
                    self.allowed_root.display()
                )
            })?;
        };

        let canon_ancestor =
            fs::canonicalize(&existing_ancestor).map_err(|e| format!("path error: {e}"))?;
        if !canon_ancestor.starts_with(&self.allowed_root) {
            return Err(format!(
                "path '{}' escapes sandbox root '{}'",
                canon_ancestor.display(),
                self.allowed_root.display()
            ));
        }

        let mut full = canon_ancestor;
        for part in missing_parts.into_iter().rev() {
            full.push(part);
        }
        let rel = full
            .strip_prefix(&self.allowed_root)
            .map_err(|_| "path escapes sandbox root".to_owned())?;
        if looks_secret(rel) {
            return Err("SECRET_BLOCKED: writing to secret path blocked".to_owned());
        }
        if is_persistence_path(rel) {
            return Err("PERSISTENCE_BLOCKED: shell/systemd startup file write blocked".to_owned());
        }
        Ok(full)
    }

    fn resolve_policy_path(&self, raw: &str, cwd: &str) -> String {
        let base = if cwd.trim().is_empty() {
            self.allowed_root.clone()
        } else if Path::new(cwd).is_absolute() {
            PathBuf::from(cwd)
        } else {
            self.allowed_root.join(cwd)
        };
        let combined = if raw.trim().is_empty() {
            base
        } else if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            base.join(raw)
        };
        fs::canonicalize(&combined)
            .unwrap_or(combined)
            .to_string_lossy()
            .into_owned()
    }

    /// Extracts the effective target path and requested timeout from a capability invocation so
    /// `zep-daemon` can enforce `zep-cap` `path_prefixes` and `max_timeout_ms` BEFORE execution.
    pub fn inspect_exec_constraints(
        &self,
        cap_id: u32,
        arg: &[u8],
    ) -> Result<ExecConstraintInfo, String> {
        match cap_id {
            CAP_PING | CAP_PC_JOB_STATUS | CAP_PC_JOB_LOGS | CAP_PC_JOB_INPUT | CAP_PC_JOB_KILL => {
                Ok(ExecConstraintInfo::default())
            }
            CAP_PC_LIST => {
                let (p, cwd) = if strip_rich_tag(arg).is_some() {
                    let a = PcListArgs::decode(arg)?;
                    (a.path, a.cwd)
                } else {
                    let raw =
                        std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_owned())?;
                    (raw.to_owned(), String::new())
                };
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path(&p, &cwd)),
                    requested_timeout_ms: None,
                })
            }
            CAP_PC_READ => {
                let (p, cwd) = if strip_rich_tag(arg).is_some() {
                    let a = PcReadArgs::decode(arg)?;
                    (a.path, a.cwd)
                } else {
                    let raw =
                        std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_owned())?;
                    (raw.to_owned(), String::new())
                };
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path(&p, &cwd)),
                    requested_timeout_ms: None,
                })
            }
            CAP_PC_GREP => {
                let p = if strip_rich_tag(arg).is_some() {
                    PcGrepArgs::decode(arg)?.path
                } else {
                    let raw =
                        std::str::from_utf8(arg).map_err(|_| "invalid utf8 grep".to_owned())?;
                    raw.split_once('\0')
                        .or_else(|| raw.split_once('|'))
                        .map(|(d, _)| d.to_owned())
                        .unwrap_or_default()
                };
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path(&p, "")),
                    requested_timeout_ms: None,
                })
            }
            CAP_PC_SYS => {
                let cwd = if strip_rich_tag(arg).is_some() {
                    PcSysArgs::decode(arg)?.cwd
                } else {
                    String::new()
                };
                Ok(ExecConstraintInfo {
                    target_path: if cwd.trim().is_empty() {
                        None
                    } else {
                        Some(self.resolve_policy_path("", &cwd))
                    },
                    requested_timeout_ms: None,
                })
            }
            CAP_PC_WRITE => {
                let a = PcWriteArgs::decode(arg)?;
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path(&a.path, &a.cwd)),
                    requested_timeout_ms: None,
                })
            }
            CAP_PC_EDIT => {
                let a = PcEditArgs::decode(arg)?;
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path(&a.path, &a.cwd)),
                    requested_timeout_ms: None,
                })
            }
            CAP_PC_SHELL => {
                let a = PcShellArgs::decode(arg)?;
                let ms = a.timeout_ms.unwrap_or(DEFAULT_SHELL_TIMEOUT_MS);
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path("", &a.cwd)),
                    requested_timeout_ms: Some(ms.min(u32::MAX as u64) as u32),
                })
            }
            CAP_PC_JOB_START => {
                let a = PcJobStartArgs::decode(arg)?;
                let ms = a
                    .timeout_sec
                    .unwrap_or(crate::pc_jobs::DEFAULT_JOB_TIMEOUT_SEC)
                    .saturating_mul(1000);
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path("", &a.cwd)),
                    requested_timeout_ms: Some(ms.min(u32::MAX as u64) as u32),
                })
            }
            CAP_PC_PROJECTS => {
                let a = PcProjectsArgs::decode(arg)?;
                Ok(ExecConstraintInfo {
                    target_path: Some(self.resolve_policy_path("", &a.cwd)),
                    requested_timeout_ms: None,
                })
            }
            _ => Err(format!("unknown cap_id {cap_id}")),
        }
    }

    /// Terminates all running background jobs owned by `owner`.
    pub fn kill_owner_jobs(&self, owner: &str) -> usize {
        self.jobs.kill_all_for_owner(owner)
    }

    /// Executes a capability and returns a typed multimodal [`TypedResultPayload`] declaring the
    /// exact [`MediaType`] (`Utf8Text`, `ImagePng`, `ImageJpeg`, `ImageWebp`, `Pdf`, etc.) so
    /// native LLM hosts (`zep-llm`) and `zepd` pass images/PDFs directly without guessing or Base64.
    pub fn execute_typed(&self, cap_id: u32, arg: &[u8]) -> Result<TypedResultPayload, String> {
        self.execute_typed_for_owner("local", cap_id, arg)
    }

    /// Owner-scoped variant of [`Self::execute_typed`] isolating `pc_job_*` handles per session.
    pub fn execute_typed_for_owner(
        &self,
        owner: &str,
        cap_id: u32,
        arg: &[u8],
    ) -> Result<TypedResultPayload, String> {
        let raw = self.execute_for_owner(owner, cap_id, arg)?;
        let media_type = if cap_id == CAP_PC_READ {
            detect_media_type_from_bytes(&raw)
        } else {
            MediaType::Utf8Text
        };
        Ok(TypedResultPayload {
            status: 0,
            parts: vec![ContentPart::binary(media_type, raw)],
        })
    }

    pub fn execute(&self, cap_id: u32, arg: &[u8]) -> Result<Vec<u8>, String> {
        self.execute_for_owner("local", cap_id, arg)
    }

    /// Owner-scoped variant of [`Self::execute`] isolating background jobs per authenticated session.
    pub fn execute_for_owner(
        &self,
        owner: &str,
        cap_id: u32,
        arg: &[u8],
    ) -> Result<Vec<u8>, String> {
        match cap_id {
            CAP_PING => Ok(b"pong".to_vec()),
            CAP_PC_LIST => self.exec_list(arg),
            CAP_PC_READ => self.exec_read(arg),
            CAP_PC_GREP => self.exec_grep(arg),
            CAP_PC_SYS => self.exec_sys(arg),
            CAP_PC_WRITE => self.exec_write(arg),
            CAP_PC_EDIT => self.exec_edit(arg),
            CAP_PC_SHELL => self.exec_shell(arg),
            CAP_PC_JOB_START => {
                let a = PcJobStartArgs::decode(arg)?;
                let cwd = self.resolve_cwd(&a.cwd)?;
                self.jobs
                    .start_for_owner(owner, &a.command, &cwd, a.timeout_sec)
                    .map(String::into_bytes)
            }
            CAP_PC_JOB_STATUS => {
                let a = PcJobStatusArgs::decode(arg)?;
                self.jobs
                    .status_for_owner(owner, &a.id)
                    .map(String::into_bytes)
            }
            CAP_PC_JOB_LOGS => {
                let a = PcJobLogsArgs::decode(arg)?;
                self.jobs
                    .logs_for_owner(owner, &a.id, a.tail_bytes, a.offset)
                    .map(String::into_bytes)
            }
            CAP_PC_JOB_INPUT => {
                let a = PcJobInputArgs::decode(arg)?;
                self.jobs
                    .input_for_owner(owner, &a.id, &a.input, a.close_stdin)
                    .map(String::into_bytes)
            }
            CAP_PC_JOB_KILL => {
                let a = PcJobKillArgs::decode(arg)?;
                self.jobs
                    .kill_for_owner(owner, &a.id)
                    .map(String::into_bytes)
            }
            CAP_PC_PROJECTS => self.exec_projects(arg),
            _ => Err(format!("unknown cap_id {cap_id}")),
        }
    }

    fn exec_list(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        let (path_str, cwd) = if strip_rich_tag(arg).is_some() {
            let a = PcListArgs::decode(arg)?;
            (a.path, a.cwd)
        } else {
            let raw = std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_owned())?;
            (raw.to_owned(), String::new())
        };
        let target = if path_str.trim().is_empty() {
            self.resolve_cwd(&cwd)?
        } else {
            self.resolve_existing_path(&path_str, &cwd)?
        };
        let mut names = Vec::new();
        for e in fs::read_dir(&target).map_err(|e| e.to_string())?.flatten() {
            let p = e.path();
            let rel = p.strip_prefix(&self.allowed_root).unwrap_or(p.as_path());
            if looks_secret(rel) {
                continue;
            }
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names.join("\n").into_bytes())
    }

    fn exec_read(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        if strip_rich_tag(arg).is_none() {
            // Legacy raw UTF-8 path: return raw file bytes (text or binary) directly.
            let raw = std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_owned())?;
            let p = self.resolve_existing_path(raw, "")?;
            let md = fs::metadata(&p).map_err(|e| format!("stat failed: {e}"))?;
            if md.is_dir() {
                return Err(format!("IS_DIRECTORY: {}", p.display()));
            }
            if !md.is_file() {
                return Err(format!("NOT_REGULAR_FILE: {}", p.display()));
            }
            if is_image_ext(&p) && md.len() > MAX_IMAGE_READ_BYTES {
                return Err("IMAGE_TOO_LARGE (max 5 MiB)".to_owned());
            }
            if !is_image_ext(&p) && md.len() > MAX_TEXT_READ_BYTES {
                return Err("FILE_TOO_LARGE (max 8 MiB)".to_owned());
            }
            let cap = if is_image_ext(&p) {
                MAX_IMAGE_READ_BYTES
            } else {
                MAX_TEXT_READ_BYTES
            };
            return read_file_nofollow(&p, cap);
        }

        let a = PcReadArgs::decode(arg)?;
        let p = self.resolve_existing_path(&a.path, &a.cwd)?;
        let md = fs::metadata(&p).map_err(|e| format!("stat failed: {e}"))?;
        if md.is_dir() {
            return Err(format!("IS_DIRECTORY: {}", p.display()));
        }
        if !md.is_file() {
            return Err(format!("NOT_REGULAR_FILE: {}", p.display()));
        }

        if is_image_ext(&p) {
            if md.len() > MAX_IMAGE_READ_BYTES {
                return Err("IMAGE_TOO_LARGE (max 5 MiB)".to_owned());
            }
            return read_file_nofollow(&p, MAX_IMAGE_READ_BYTES);
        }

        if p.extension()
            .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("pdf"))
        {
            if md.len() > MAX_PDF_READ_BYTES {
                return Err("PDF_TOO_LARGE (max 20 MiB)".to_owned());
            }
            return read_pdf_file(&p, a.page, a.as_image, a.offset, a.limit);
        }

        if md.len() > MAX_TEXT_READ_BYTES {
            return Err("FILE_TOO_LARGE (max 8 MiB)".to_owned());
        }
        let raw = read_file_nofollow(&p, MAX_TEXT_READ_BYTES)?;
        let text = String::from_utf8_lossy(&raw);
        let offset = a.offset.unwrap_or(1).max(1) as usize;
        let limit = a.limit.unwrap_or(2000).clamp(1, 5000) as usize;
        let joined: String = text
            .lines()
            .skip(offset - 1)
            .take(limit)
            .collect::<Vec<_>>()
            .join("\n");
        let out = truncate_utf8(&joined, MAX_TEXT_OUT_BYTES);
        Ok(if out.is_empty() {
            b"(empty)".to_vec()
        } else {
            out.into_bytes()
        })
    }

    fn exec_grep(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        let (dir_str, pattern, glob_pat) = if strip_rich_tag(arg).is_some() {
            let a = PcGrepArgs::decode(arg)?;
            (a.path, a.pattern, a.glob)
        } else {
            let raw = std::str::from_utf8(arg).map_err(|_| "invalid utf8 grep arg".to_owned())?;
            let (d, p) = raw
                .split_once('\0')
                .or_else(|| raw.split_once('|'))
                .ok_or_else(|| "expected '<dir>|<pattern>' or '<dir>\\0<pattern>'".to_owned())?;
            (d.to_owned(), p.to_owned(), String::new())
        };

        if pattern.is_empty() {
            return Err("pattern required".to_owned());
        }
        if pattern.len() > 500 {
            return Err("pattern too long".to_owned());
        }
        let re = RegexBuilder::new(&pattern)
            .size_limit(10 * 1024 * 1024)
            .dfa_size_limit(10 * 1024 * 1024)
            .build()
            .map_err(|e| format!("bad pattern: {e}"))?;
        let glob_re = if glob_pat.trim().is_empty() {
            None
        } else {
            Some(glob_to_regex(&glob_pat))
        };

        let dir = if dir_str.trim().is_empty() {
            self.allowed_root.clone()
        } else {
            self.resolve_existing_path(&dir_str, "")?
        };

        let mut matches = Vec::new();
        // Cap total scanned bytes so a match-free tree cannot cause unbounded I/O.
        let mut budget: u64 = 64 * 1024 * 1024;
        self.walk_grep(
            &dir,
            &dir,
            &re,
            glob_re.as_ref(),
            &mut matches,
            0,
            &mut budget,
        );
        Ok(matches.join("\n").into_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_grep(
        &self,
        base: &Path,
        dir: &Path,
        re: &Regex,
        glob_re: Option<&Regex>,
        out: &mut Vec<String>,
        depth: usize,
        budget: &mut u64,
    ) {
        if depth > 12 || out.len() >= 100 || *budget == 0 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();

        for p in entries {
            if out.len() >= 100 {
                break;
            }
            // Skip symlinks completely during recursive grep to prevent loops/escapes.
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel_root = p.strip_prefix(&self.allowed_root).unwrap_or(p.as_path());
            if looks_secret(rel_root) {
                continue;
            }
            if meta.is_dir() {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                self.walk_grep(base, &p, re, glob_re, out, depth + 1, budget);
            } else if meta.is_file() && meta.len() <= 2 * 1024 * 1024 {
                if meta.len() > *budget {
                    continue;
                }
                *budget = budget.saturating_sub(meta.len());
                let rel_base = p
                    .strip_prefix(base)
                    .unwrap_or(p.as_path())
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Some(gre) = glob_re {
                    if !gre.is_match(&rel_base) {
                        continue;
                    }
                }
                if let Ok(bytes) = read_file_nofollow(&p, MAX_TEXT_READ_BYTES) {
                    if let Ok(txt) = String::from_utf8(bytes) {
                        for (idx, line) in txt.lines().enumerate() {
                            if re.is_match(line) {
                                out.push(format!("{}:{}:{}", p.display(), idx + 1, line));
                                if out.len() >= 100 {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn exec_sys(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        let (what, cwd) = if strip_rich_tag(arg).is_some() {
            let a = PcSysArgs::decode(arg)?;
            (a.what, a.cwd)
        } else {
            let s = std::str::from_utf8(arg).unwrap_or("").trim().to_owned();
            (s, String::new())
        };
        match what.trim().to_ascii_lowercase().as_str() {
            "" | "info" => {
                let info = format!(
                    "os={} arch={} pid={} root={} caps={}",
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    std::process::id(),
                    self.allowed_root.display(),
                    self.registry.index_payload().entries.len()
                );
                Ok(info.into_bytes())
            }
            "guidelines" => Ok(format!(
                "ZEP Native PC-Control Worker\nroot={}\n- Sandbox strictly confined to root\n- Secret paths & root/sudo commands blocked\n- pc_shell max 120s; use pc_job_* for long/interactive tasks\n- Zero-copy rkyv + BLAKE3 schema pinning enabled",
                self.allowed_root.display()
            )
            .into_bytes()),
            "rules" => {
                let dir = self.resolve_cwd(&cwd)?;
                let rules_path = dir.join("RULES.md");
                if rules_path.is_file() {
                    let safe = self.resolve_existing_path(
                        &rules_path.to_string_lossy(),
                        &dir.to_string_lossy(),
                    )?;
                    read_file_nofollow(&safe, MAX_TEXT_READ_BYTES)
                        .map_err(|e| format!("read RULES.md failed: {e}"))
                } else {
                    Ok(b"(no RULES.md in directory)".to_vec())
                }
            }
            "disk" | "ps" | "net" => {
                let info = format!(
                    "what={} os={} arch={} pid={}",
                    what.trim(),
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    std::process::id()
                );
                Ok(info.into_bytes())
            }
            other => Err(format!(
                "unknown pc_sys target '{other}' (expected info|guidelines|rules|ps|disk|net)"
            )),
        }
    }

    fn write_atomic_no_symlink(&self, target: &Path, bytes: &[u8]) -> Result<(), String> {
        if let Ok(meta) = fs::symlink_metadata(target) {
            if meta.file_type().is_symlink() {
                return Err("SYMLINK_WRITE_BLOCKED: refusing to write through symlink".to_owned());
            }
            if meta.is_dir() {
                return Err("IS_DIRECTORY".to_owned());
            }
        }
        let parent = target
            .parent()
            .ok_or_else(|| "missing parent directory".to_owned())?;
        fs::create_dir_all(parent).map_err(|e| format!("MKDIR_FAIL: {e}"))?;
        let canon_parent = fs::canonicalize(parent).map_err(|e| format!("path error: {e}"))?;
        if !canon_parent.starts_with(&self.allowed_root) {
            return Err("parent escapes sandbox root".to_owned());
        }
        let file_name = target
            .file_name()
            .ok_or_else(|| "missing file name".to_owned())?;
        let final_path = canon_parent.join(file_name);
        if let Ok(meta) = fs::symlink_metadata(&final_path) {
            if meta.file_type().is_symlink() {
                return Err("SYMLINK_WRITE_BLOCKED: refusing to write through symlink".to_owned());
            }
        }
        let tmp_path = canon_parent.join(format!(".zep_write_{}.tmp", random_u64()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        apply_nofollow_flag(&mut opts);
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("WRITE_FAIL: {e}"))?;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("WRITE_FAIL: {e}"));
        }
        drop(f);
        // On Windows `fs::rename` fails with AlreadyExists when replacing an existing file.
        #[cfg(windows)]
        if final_path.exists() {
            if let Ok(meta) = fs::symlink_metadata(&final_path) {
                if meta.file_type().is_symlink() {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(
                        "SYMLINK_WRITE_BLOCKED: refusing to write through symlink".to_owned()
                    );
                }
            }
            let _ = fs::remove_file(&final_path);
        }
        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("WRITE_FAIL: {e}"));
        }
        Ok(())
    }

    fn exec_write(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        let a = PcWriteArgs::decode(arg)?;
        if a.content.len() > MAX_WRITE_BYTES {
            return Err("CONTENT_TOO_LARGE (max 2 MiB)".to_owned());
        }
        let target = self.resolve_writable_path(&a.path, &a.cwd)?;
        self.write_atomic_no_symlink(&target, a.content.as_bytes())?;
        Ok(format!("WROTE {} ({} bytes)", target.display(), a.content.len()).into_bytes())
    }

    fn exec_edit(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        let a = PcEditArgs::decode(arg)?;
        if a.old_text.is_empty() {
            return Err("old_text must not be empty".to_owned());
        }
        let target = self.resolve_writable_path(&a.path, &a.cwd)?;
        let md = fs::symlink_metadata(&target).map_err(|e| format!("READ_FAIL: {e}"))?;
        if md.file_type().is_symlink() {
            return Err("SYMLINK_WRITE_BLOCKED: refusing to edit symlink".to_owned());
        }
        if !md.is_file() {
            return Err(format!("NOT_REGULAR_FILE: {}", target.display()));
        }
        if md.len() > MAX_WRITE_BYTES as u64 {
            return Err("FILE_TOO_LARGE (max 2 MiB)".to_owned());
        }
        let cur_bytes = read_file_nofollow(&target, MAX_WRITE_BYTES as u64)
            .map_err(|e| format!("READ_FAIL: {e}"))?;
        let cur = String::from_utf8(cur_bytes).map_err(|e| format!("READ_FAIL: {e}"))?;
        let count = cur.matches(&a.old_text).count();
        if count == 0 {
            return Err("old_text not found".to_owned());
        }
        if count > 1 && !a.replace_all {
            return Err(format!(
                "old_text matches {count} times; set replace_all=true"
            ));
        }
        let next = if a.replace_all {
            cur.replace(&a.old_text, &a.new_text)
        } else {
            cur.replacen(&a.old_text, &a.new_text, 1)
        };
        if next.len() > MAX_WRITE_BYTES {
            return Err("CONTENT_TOO_LARGE (max 2 MiB)".to_owned());
        }
        self.write_atomic_no_symlink(&target, next.as_bytes())?;
        let n = if a.replace_all { count } else { 1 };
        Ok(format!(
            "EDITED {} ({n} replacement{})",
            target.display(),
            if n == 1 { "" } else { "s" }
        )
        .into_bytes())
    }

    fn exec_shell(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        let a = PcShellArgs::decode(arg)?;
        let clean = check_command(&a.command)?;
        let cwd = self.resolve_cwd(&a.cwd)?;
        let timeout_ms = a
            .timeout_ms
            .unwrap_or(DEFAULT_SHELL_TIMEOUT_MS)
            .clamp(50, MAX_SHELL_TIMEOUT_MS);

        let mut child = spawn_shell_child(&clean, &cwd, false)?;
        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let (out_tx, out_rx) = mpsc::channel();
        let (err_tx, err_rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = out_tx.send(read_capped(stdout, MAX_SHELL_OUT_BYTES));
        });
        thread::spawn(move || {
            let _ = err_tx.send(read_capped(stderr, MAX_SHELL_OUT_BYTES));
        });

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut timed_out = false;
        let exit_code = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st.code().unwrap_or(-1),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        kill_process_group(pid);
                        let _ = child.kill();
                        let _ = child.wait();
                        break -1;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return Err(format!("WAIT_FAIL: {e}")),
            }
        };

        // Drain stdout/stderr with a bounded wait so orphaned grandchildren inheriting pipes
        // can never hang `exec_shell` indefinitely.
        let out_bytes = out_rx
            .recv_timeout(Duration::from_millis(250))
            .unwrap_or_default();
        let err_bytes = err_rx
            .recv_timeout(Duration::from_millis(250))
            .unwrap_or_default();

        if timed_out {
            return Err(format!(
                "SHELL_TIMEOUT: command exceeded {timeout_ms} ms (killed process group {pid})"
            ));
        }

        let mut combined = String::new();
        combined.push_str(&format!("[exit={exit_code}]\n"));
        if !out_bytes.is_empty() {
            combined.push_str(&String::from_utf8_lossy(&out_bytes));
        }
        if !err_bytes.is_empty() {
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str("[stderr]\n");
            combined.push_str(&String::from_utf8_lossy(&err_bytes));
        }
        Ok(truncate_utf8(&combined, MAX_SHELL_OUT_BYTES).into_bytes())
    }

    fn exec_projects(&self, arg: &[u8]) -> Result<Vec<u8>, String> {
        let a = PcProjectsArgs::decode(arg)?;
        let dir = self.resolve_cwd(&a.cwd)?;
        let markers = [
            "Cargo.toml",
            "package.json",
            "pyproject.toml",
            "go.mod",
            "RULES.md",
            ".git",
        ];
        let mut rows = Vec::new();
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();

        for p in entries {
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let rel = p.strip_prefix(&self.allowed_root).unwrap_or(p.as_path());
            if looks_secret(rel) {
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with('.') || SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            let found: Vec<&str> = markers
                .iter()
                .copied()
                .filter(|m| p.join(m).exists())
                .collect();
            if !found.is_empty() {
                rows.push(format!("{name} [{}]", found.join(",")));
            }
        }
        if rows.is_empty() {
            Ok(b"(no projects detected)".to_vec())
        } else {
            Ok(rows.join("\n").into_bytes())
        }
    }
}

fn read_capped<R: Read>(mut reader: Option<R>, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let Some(ref mut r) = reader else {
        return out;
    };
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf) {
        if n == 0 {
            break;
        }
        if out.len() < max {
            let take = (max - out.len()).min(n);
            out.extend_from_slice(&buf[..take]);
        }
    }
    out
}

fn detect_media_type_from_bytes(bytes: &[u8]) -> MediaType {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        MediaType::ImagePng
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        MediaType::ImageJpeg
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        MediaType::ImageWebp
    } else if bytes.starts_with(b"%PDF-") {
        MediaType::Pdf
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        MediaType::AudioWav
    } else if std::str::from_utf8(bytes).is_ok() {
        MediaType::Utf8Text
    } else {
        MediaType::OctetStream
    }
}

fn is_image_ext(p: &Path) -> bool {
    let Some(ext) = p.extension() else {
        return false;
    };
    matches!(
        ext.to_string_lossy().to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif"
    )
}

const PDF_TOOL_TIMEOUT_MS: u64 = 15_000;

fn run_command_bounded(
    cmd: &mut Command,
    max_stdout: usize,
    timeout_ms: u64,
    unavailable_tag: &str,
) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{unavailable_tag}: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = out_tx.send(read_capped(stdout, max_stdout));
    });
    thread::spawn(move || {
        let _ = err_tx.send(read_capped(stderr, 16 * 1024));
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{unavailable_tag}: timed out after {timeout_ms} ms"
                    ));
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(format!("{unavailable_tag}: wait failed: {e}")),
        }
    };
    let out = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    let err = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    Ok((status.success(), out, err))
}

fn read_pdf_file(
    p: &Path,
    page: Option<u64>,
    as_image: bool,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Vec<u8>, String> {
    if as_image {
        let pg = page.unwrap_or(1).max(1).to_string();
        let mut cmd = Command::new("pdftoppm");
        cmd.args(["-png", "-f", &pg, "-l", &pg, "-singlefile"])
            .arg(p)
            .arg("-");
        let (ok, stdout, stderr) = run_command_bounded(
            &mut cmd,
            MAX_IMAGE_READ_BYTES as usize,
            PDF_TOOL_TIMEOUT_MS,
            "PDF_RENDER_UNAVAILABLE (pdftoppm)",
        )?;
        if !ok {
            return Err(format!(
                "PDF_RENDER_FAIL: {}",
                String::from_utf8_lossy(&stderr)
            ));
        }
        return Ok(stdout);
    }

    let mut cmd = Command::new("pdftotext");
    if let Some(pg) = page {
        let s = pg.max(1).to_string();
        cmd.args(["-f", &s, "-l", &s]);
    }
    cmd.arg(p).arg("-");
    let (ok, stdout, stderr) = run_command_bounded(
        &mut cmd,
        MAX_TEXT_READ_BYTES as usize,
        PDF_TOOL_TIMEOUT_MS,
        "PDF_EXTRACT_UNAVAILABLE (pdftotext)",
    )?;
    if !ok {
        return Err(format!(
            "PDF_EXTRACT_FAIL: {}",
            String::from_utf8_lossy(&stderr)
        ));
    }
    let txt = String::from_utf8_lossy(&stdout);
    let off = offset.unwrap_or(1).max(1) as usize;
    let lim = limit.unwrap_or(2000).clamp(1, 5000) as usize;
    let joined: String = txt
        .lines()
        .skip(off - 1)
        .take(lim)
        .collect::<Vec<_>>()
        .join("\n");
    Ok(truncate_utf8(&joined, MAX_TEXT_OUT_BYTES).into_bytes())
}

fn glob_to_regex(g: &str) -> Regex {
    let mut out = String::from("^");
    let chars: Vec<char> = g.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        out.push_str("(?:.*/)?");
                        i += 2;
                    } else {
                        out.push_str(".*");
                        i += 1;
                    }
                } else {
                    out.push_str("[^/]*");
                }
            }
            '?' => out.push_str("[^/]"),
            c => out.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    out.push('$');
    Regex::new(&out).unwrap_or_else(|_| Regex::new("^.*$").unwrap())
}

#[allow(dead_code)]
fn _has_parent_dir(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir))
}

/// Apply OS-native `O_NOFOLLOW` on Unix (zero `unsafe`) to eliminate symlink TOCTOU races.
fn apply_nofollow_flag(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW_FLAG: i32 = 0x10000;

        #[cfg(all(
            target_os = "linux",
            not(any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ))]
        const O_NOFOLLOW_FLAG: i32 = 0x20000;

        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_NOFOLLOW_FLAG: i32 = 0x0100;

        #[cfg(not(any(
            all(
                target_os = "linux",
                not(any(
                    target_arch = "mips",
                    target_arch = "mips64",
                    target_arch = "powerpc",
                    target_arch = "powerpc64",
                    target_arch = "sparc",
                    target_arch = "sparc64"
                ))
            ),
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const O_NOFOLLOW_FLAG: i32 = 0;

        if O_NOFOLLOW_FLAG != 0 {
            opts.custom_flags(O_NOFOLLOW_FLAG);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = opts;
    }
}

/// Open and read a regular file without following symlinks (`O_NOFOLLOW` on Unix +
/// `symlink_metadata` check + `f.metadata()` check + bounded `Read::take`).
fn read_file_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("SYMLINK_READ_BLOCKED: refusing to open symlink".to_owned());
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow_flag(&mut opts);
    let file = opts.open(path).map_err(|e| format!("read failed: {e}"))?;
    let fmeta = file.metadata().map_err(|e| format!("stat failed: {e}"))?;
    if !fmeta.is_file() {
        return Err(format!("NOT_REGULAR_FILE: {}", path.display()));
    }
    let mut buf = Vec::with_capacity((fmeta.len().min(max_bytes) as usize).min(64 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("FILE_TOO_LARGE (max {max_bytes} bytes)"));
    }
    Ok(buf)
}

#[cfg(test)]
mod nofollow_tests {
    use super::*;

    #[test]
    fn read_file_nofollow_reads_regular_and_blocks_size_cap() {
        let dir = std::env::temp_dir().join(format!("zep_nofollow_{}", random_u64()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.txt");
        fs::write(&file, b"hello-nofollow").unwrap();

        let data = read_file_nofollow(&file, 64).unwrap();
        assert_eq!(data, b"hello-nofollow");

        let err = read_file_nofollow(&file, 5).unwrap_err();
        assert!(err.contains("FILE_TOO_LARGE"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_file_nofollow_rejects_symlink_directly() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("zep_nofollow_sym_{}", random_u64()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.txt");
        let link = dir.join("link.txt");
        fs::write(&target, b"secret").unwrap();
        symlink(&target, &link).unwrap();

        let err = read_file_nofollow(&link, 64).unwrap_err();
        assert!(
            err.contains("SYMLINK_READ_BLOCKED") || err.contains("read failed"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
