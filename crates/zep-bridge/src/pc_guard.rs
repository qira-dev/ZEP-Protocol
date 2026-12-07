//! Path-secret policy and shell-command policy (compact port of PC_MCP `guard.rs`).
//!
//! NOTE: command filtering on a shell string is best-effort only; the sandbox root and OS-level
//! isolation remain the real enforcement boundary.

use regex::Regex;
use std::path::{Component, Path};
use std::sync::OnceLock;

const SECRET_BASENAMES: &[&str] = &[
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pypirc",
    "wallet.dat",
    "keystore",
    "kubeconfig",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "terraform.tfvars",
    "credentials.json",
    "service-account.json",
    "secrets.json",
    "secret.key",
    "private.key",
    "server.key",
    ".htpasswd",
    ".pgpass",
    ".my.cnf",
    ".boto",
    ".aws",
    ".vault-token",
    ".dockerconfigjson",
    ".emulator_console_auth_token",
    ".agentrouter_key",
    ".claude.json",
    "tunnel-credentials.json",
    "keys.json",
];

const SECRET_DIR_PARTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".gnome-keyring",
    "wallets",
    "keystore",
    ".password-store",
    ".proton",
    "proton drive",
    "authenticator",
    "1password",
    "bitwarden",
    "keepass",
    ".aws",
    ".kube",
    ".azure",
    ".docker",
    ".cloudflared",
    ".codex",
    ".claude",
];

const SECRET_EXTS: &[&str] = &[
    "pem", "key", "p12", "pfx", "ppk", "kdbx", "kwallet", "gpg", "asc", "cer", "crt", "jks",
    "keystore", "pk8", "der", "env", "tfvars", "tfstate",
];
const SECRET_PATH_FRAGMENTS: &[&str] = &[
    "/.config/gcloud",
    "/.config/gh",
    "/.config/cloudflare",
    "/.docker/config.json",
];
const PERSISTENCE_BASENAMES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".bash_logout",
    ".zshrc",
    ".zprofile",
    ".zshenv",
];

fn cached(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("bad built-in regex"))
}

/// True if `rel` (a path *relative to the sandbox root*) looks like a secret.
pub fn looks_secret(rel: &Path) -> bool {
    static NAME_RE: OnceLock<Regex> = OnceLock::new();
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    static ANCESTOR_RE: OnceLock<Regex> = OnceLock::new();

    let s = format!(
        "/{}",
        rel.to_string_lossy().replace('\\', "/").to_lowercase()
    );
    let base = rel
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    // Always evaluate secret directory/fragment ancestry FIRST so files named `rules.md` or
    // `guidelines.md` placed inside `~/.ssh/` or `~/.aws/` can NEVER bypass secret blocking.
    if SECRET_PATH_FRAGMENTS.iter().any(|f| s.contains(f)) {
        return true;
    }
    for c in rel.components() {
        if let Component::Normal(n) = c {
            let n = n.to_string_lossy().to_lowercase();
            if SECRET_DIR_PARTS.contains(&n.as_str()) {
                return true;
            }
        }
    }
    if let Some(parent) = rel.parent() {
        for c in parent.components() {
            if let Component::Normal(n) = c {
                let n = n.to_string_lossy().to_lowercase();
                if cached(&ANCESTOR_RE, r"secret|recover|password|wallet|vault").is_match(&n) {
                    return true;
                }
            }
        }
    }

    if base == "rules.md" || base == "guidelines.md" {
        return false;
    }
    if SECRET_BASENAMES.contains(&base.as_str()) || base.starts_with(".env") {
        return true;
    }
    // Check EVERY dot-separated segment after the stem so `server.pem.bak` or `prod.env.local`
    // cannot evade extension detection.
    if base.contains('.') {
        for seg in base.split('.').skip(1) {
            if SECRET_EXTS.contains(&seg) {
                return true;
            }
        }
    }
    if ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]
        .iter()
        .any(|p| base.starts_with(p))
    {
        return true;
    }
    if cached(
        &TOKEN_RE,
        r"password|passwd|secret|token|apikey|api_key|credential|oauth",
    )
    .is_match(&base)
        && !base.ends_with(".md")
        && !base.ends_with(".txt.example")
    {
        return true;
    }
    if cached(
        &NAME_RE,
        r"secret|recover|password|wallet|authenticator|ssh[_-]?key|vault",
    )
    .is_match(&base)
    {
        return true;
    }
    false
}

/// Shell/systemd start-up files that must never be written (persistence vectors).
pub fn is_persistence_path(rel: &Path) -> bool {
    let comps: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    if let Some(last) = comps.last() {
        if PERSISTENCE_BASENAMES.contains(&last.as_str()) {
            return true;
        }
    }
    comps
        .windows(2)
        .any(|w| w[0] == ".config" && (w[1] == "systemd" || w[1] == "autostart"))
}

// ---------------------------------------------------------------- command policy

const SU_BINARIES: &[&str] = &[
    "sudo",
    "su",
    "doas",
    "pkexec",
    "runuser",
    "sudoedit",
    "run0",
    "machinectl",
];

fn compile(pats: &[&str]) -> Vec<Regex> {
    pats.iter()
        .map(|p| Regex::new(p).expect("bad built-in regex"))
        .collect()
}

fn destructive() -> &'static Vec<Regex> {
    static V: OnceLock<Vec<Regex>> = OnceLock::new();
    V.get_or_init(|| {
        compile(&[
            r"\brm\s+(-[a-zA-Z-]+\s+)*(/+|~|\$HOME|/+\*|~/\*)(\s|$)",
            r"--no-preserve-root",
            r"\bfind\s+(/+|~)\s+[^;|&]*(-delete|-exec\s+rm\b)",
            r"\bmkfs(\.\w+)?\b",
            r"\bdd\b[^;|&]*\bof=/dev/(sd|nvme|hd|vd|mmcblk|loop)",
            r":\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:",
            r"(^|[\s;&|(])(shutdown|reboot|poweroff|halt)(\s|$|;|&|\|)",
            r"\b(init|telinit)\s+[06]\b",
            r"\bsystemctl\s+(--\S+\s+)*(reboot|poweroff|halt|kexec|suspend|hibernate)\b",
            r"\b(fdisk|sfdisk|cfdisk|gdisk|parted|wipefs|cryptsetup)\b",
            r"\bshred\s+/dev",
            r"\bchmod\s+(-[a-zA-Z]+\s+)*[0-7]*777\s+/",
            r"\bchown\s+.*\s+/etc/",
            r"(curl|wget)[^;|&]*\|\s*(sudo\s+)?(/[^\s|]+/)?(ba|z|da)?sh\b",
            r">\s*/etc/",
            r">\s*/dev/(sd|nvme|hd|vd|mmcblk)",
        ])
    })
}

fn secret_cmd() -> &'static Vec<Regex> {
    static V: OnceLock<Vec<Regex>> = OnceLock::new();
    V.get_or_init(|| {
        compile(&[
            r"\b(id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|git-credentials|seed phrase|mnemonic|kubeconfig|terraform\.tfstate|terraform\.tfvars)\b",
            r"\.boto\b",
            r"\.ssh\b",
            r"\.gnupg|\.password-store|\.docker/config\.json|proton-authenticator|aws_ssh_key",
            r"(^|[^A-Za-z0-9_])\.(env|npmrc|yarnrc|pypirc|netrc|pgpass|my\.cnf|vault-token)\b",
            r"\.env\.[A-Za-z0-9_]+",
            r"\.(pem|key|p12|pfx|ppk|kdbx|kwallet|gpg|asc|cer|crt|jks|pk8|der)(\.[A-Za-z0-9_]+)?(\s|$|;|&|\||\)|>|<)",
            r"\.config/(gcloud|gh|cloudflare)\b",
            r"\.cloudflared\b|\.claude(\.json|/)|\.codex\b|\.gemini/\S*(token|oauth|cred)",
            r"\b(keys\.json|tunnel-credentials\.json)\b",
            r"/proc/[0-9a-z]+/(environ|mem|fd|maps)",
            r"\.(bashrc|bash_profile|bash_login|bash_logout|zshrc|zprofile|zshenv)\b",
            r"(^|[^A-Za-z0-9_])\.profile\b",
            r"\.config/(systemd|autostart)\b",
            r"\bcrontab\b|\bloginctl\b",
            r"\bsystemctl\b.*\b(enable|link|mask|edit|daemon-reload)\b",
            r"(?i)\b(curl|wget|nc|ncat|socat|ssh|scp|rsync)\b[^;|&]*\b(git-credentials|id_rsa|\.env|\.ssh|token|password|keys\.json)\b",
        ])
    })
}

fn word_secret_with_reader() -> &'static (Regex, Regex) {
    static V: OnceLock<(Regex, Regex)> = OnceLock::new();
    V.get_or_init(|| {
        (
            Regex::new(r"(?i)\b(wallet|keystore|credential|apikey|api_key|secret)s?\b").unwrap(),
            Regex::new(r"\b(cat|read|open|print|base64|xxd|less|more|head|tail|grep|rg|cp|mv|tar|zip|curl)\b")
                .unwrap(),
        )
    })
}

fn obfuscation() -> &'static (Regex, Regex) {
    static V: OnceLock<(Regex, Regex)> = OnceLock::new();
    V.get_or_init(|| {
        (
            Regex::new(r"\b(base64\s+(-d|--decode)|xxd\s+-r|openssl\s+enc\s+.*-d)\b").unwrap(),
            Regex::new(
                r"(\$\(|`|\|\s*(/[^\s|]+/)?(ba|z|da)?sh\b|\beval\b|\b(/[^\s]+/)?(ba|z|da)?sh\s+-c\b|\bsource\b|\bexec\b|\b(python3?|perl|node)\s+-[ce]\b)",
            )
            .unwrap(),
        )
    })
}

pub fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn check_shell_policy(raw: &str) -> Result<(), String> {
    // De-obfuscate quoting: s'u'do, su"do", s\udo, $'s'udo, `sudo`, and collapse repeated slashes.
    let de_ansi = raw.replace("$'", "'").replace("$\"", "\"");
    let mut norm = String::with_capacity(de_ansi.len());
    let mut prev_slash = false;
    for c in de_ansi.chars() {
        let ch = if c == '`' { ' ' } else { c };
        if matches!(ch, '\'' | '"' | '\\') {
            continue;
        }
        if ch == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        norm.push(ch);
    }

    for tok in norm.split(|c: char| {
        !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '+' | '@'))
    }) {
        if tok.is_empty() {
            continue;
        }
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if SU_BINARIES.contains(&base) {
            return Err(format!(
                "ROOT_BLOCKED: sudo/root command. Owner must run it manually:\n\n```bash\n{raw}\n```"
            ));
        }
    }
    if destructive().iter().any(|r| r.is_match(&norm)) {
        return Err(format!("DESTRUCTIVE_BLOCKED: {}", truncate_utf8(raw, 200)));
    }
    if secret_cmd().iter().any(|r| r.is_match(&norm)) {
        return Err("SECRET_BLOCKED: command refers to a secret / protected path".to_owned());
    }
    let (w, rd) = word_secret_with_reader();
    if w.is_match(&norm) && rd.is_match(&norm) {
        return Err("SECRET_BLOCKED: secret-like word combined with a reader command".to_owned());
    }
    let (dec, exe) = obfuscation();
    if dec.is_match(&norm) && exe.is_match(&norm) {
        return Err("OBFUSCATION_BLOCKED: decoded content must not be executed".to_owned());
    }
    Ok(())
}

/// Validate a shell command string; returns the trimmed command.
pub fn check_command(cmd: &str) -> Result<String, String> {
    let raw = cmd.trim();
    if raw.is_empty() {
        return Err("empty command".to_owned());
    }
    if raw.len() > 8000 {
        return Err("command too long".to_owned());
    }
    if raw.contains('\0') {
        return Err("NUL in command".to_owned());
    }
    check_shell_policy(raw)?;
    Ok(raw.to_owned())
}

/// Guard interactive stdin sent to a running job (also checks the rolling tail so a payload
/// split across chunks is still caught).
pub fn check_stdin_input(input: &str, combined_tail: &str) -> Result<(), String> {
    if input.len() > 64 * 1024 {
        return Err("stdin input too large (max 64KB)".to_owned());
    }
    if input.contains('\0') {
        return Err("NUL in stdin input".to_owned());
    }
    let t = input.trim();
    if !t.is_empty() {
        check_shell_policy(t)?;
    }
    let ct = combined_tail.trim();
    if !ct.is_empty() {
        check_shell_policy(ct)?;
    }
    Ok(())
}
