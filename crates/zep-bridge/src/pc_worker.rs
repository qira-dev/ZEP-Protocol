#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use zep_core::CapRegistry;

pub const CAP_PING: u32 = 1;
pub const CAP_PC_LIST: u32 = 2;
pub const CAP_PC_READ: u32 = 3;
pub const CAP_PC_GREP: u32 = 4;
pub const CAP_PC_SYS: u32 = 5;

const BLOCKED_SEGMENTS: &[&str] = &[".env", ".ssh", ".gnupg", ".aws", ".git-credentials"];

/// Reference production-grade native ZEP PC-Control worker with strict root sandboxing
/// and secret-path protection.
pub struct PcNativeWorker {
    allowed_root: PathBuf,
    registry: CapRegistry,
}

impl PcNativeWorker {
    pub fn new(allowed_root: impl AsRef<Path>) -> Self {
        let root = fs::canonicalize(allowed_root.as_ref())
            .unwrap_or_else(|_| allowed_root.as_ref().to_path_buf());
        let mut reg = CapRegistry::new();
        reg.register(
            CAP_PING,
            "ping",
            "sys,health",
            br#"{"type":"object","properties":{}}"#.to_vec(),
        );
        reg.register(
            CAP_PC_LIST,
            "pc_list",
            "fs,dir,list",
            br#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_READ,
            "pc_read",
            "fs,read,file",
            br#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}"#
                .to_vec(),
        );
        reg.register(
            CAP_PC_GREP,
            "pc_grep",
            "fs,search,grep",
            br#"{"type":"object","required":["path","pattern"],"properties":{"path":{"type":"string"},"pattern":{"type":"string"}}}"#.to_vec(),
        );
        reg.register(
            CAP_PC_SYS,
            "pc_sys",
            "sys,info,metrics",
            br#"{"type":"object","properties":{}}"#.to_vec(),
        );
        Self {
            allowed_root: root,
            registry: reg,
        }
    }

    pub fn registry(&self) -> &CapRegistry {
        &self.registry
    }

    fn resolve_safe_path(&self, raw: &str) -> Result<PathBuf, String> {
        if raw.contains('\0') || raw.contains("..") {
            return Err("path traversal or NUL byte blocked".to_owned());
        }
        let candidate = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            self.allowed_root.join(raw)
        };
        let canon = fs::canonicalize(&candidate).map_err(|e| format!("path error: {e}"))?;
        if !canon.starts_with(&self.allowed_root) {
            return Err(format!(
                "path '{}' escapes sandbox root '{}'",
                canon.display(),
                self.allowed_root.display()
            ));
        }
        let lower = canon.to_string_lossy().to_ascii_lowercase();
        if BLOCKED_SEGMENTS.iter().any(|s| lower.contains(s))
            || lower.ends_with(".key")
            || lower.ends_with(".pem")
        {
            return Err("access to secret file blocked".to_owned());
        }
        Ok(canon)
    }

    pub fn execute(&self, cap_id: u32, arg: &[u8]) -> Result<Vec<u8>, String> {
        match cap_id {
            CAP_PING => Ok(b"pong".to_vec()),
            CAP_PC_LIST => {
                let raw = std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_owned())?;
                let dir = self.resolve_safe_path(if raw.is_empty() { "." } else { raw })?;
                let mut names = Vec::new();
                for e in fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if BLOCKED_SEGMENTS.iter().any(|b| name.starts_with(b)) {
                        continue;
                    }
                    names.push(name);
                }
                names.sort();
                Ok(names.join("\n").into_bytes())
            }
            CAP_PC_READ => {
                let raw = std::str::from_utf8(arg).map_err(|_| "invalid utf8 path".to_owned())?;
                let p = self.resolve_safe_path(raw)?;
                fs::read(&p).map_err(|e| format!("read failed: {e}"))
            }
            CAP_PC_GREP => {
                let raw =
                    std::str::from_utf8(arg).map_err(|_| "invalid utf8 grep arg".to_owned())?;
                let (dir_str, pat) = raw
                    .split_once('\0')
                    .or_else(|| raw.split_once('|'))
                    .ok_or_else(|| {
                        "expected '<dir>|<pattern>' or '<dir>\\0<pattern>'".to_owned()
                    })?;
                let dir = self.resolve_safe_path(dir_str)?;
                let mut matches = Vec::new();
                for e in fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten() {
                    let p = e.path();
                    if !p.is_file() {
                        continue;
                    }
                    if let Ok(txt) = fs::read_to_string(&p) {
                        for (idx, line) in txt.lines().enumerate() {
                            if line.contains(pat) {
                                matches.push(format!("{}:{}:{}", p.display(), idx + 1, line));
                                if matches.len() >= 25 {
                                    break;
                                }
                            }
                        }
                    }
                    if matches.len() >= 25 {
                        break;
                    }
                }
                Ok(matches.join("\n").into_bytes())
            }
            CAP_PC_SYS => {
                let info = format!(
                    "os={} arch={} pid={} root={}",
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    std::process::id(),
                    self.allowed_root.display()
                );
                Ok(info.into_bytes())
            }
            _ => Err(format!("unknown cap_id {cap_id}")),
        }
    }
}
