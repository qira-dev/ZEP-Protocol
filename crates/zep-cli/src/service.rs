#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

/// Target operating system for ZEP daemon service unit generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Linux,
    MacOs,
    Windows,
}

impl TargetOs {
    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(windows)]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Self::Linux
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "linux" | "systemd" => Ok(Self::Linux),
            "macos" | "darwin" | "launchd" => Ok(Self::MacOs),
            "windows" | "win" | "scm" => Ok(Self::Windows),
            other => Err(format!(
                "unsupported --os '{other}'; expected linux, macos, or windows"
            )),
        }
    }
}

/// Parameters for rendering a hardened native OS service definition for `zepd`.
#[derive(Debug, Clone)]
pub struct ServiceOptions<'a> {
    pub exe: &'a str,
    pub root: &'a str,
    pub id: &'a str,
    pub policy: Option<&'a str>,
    pub audit_log: Option<&'a str>,
}

/// Rendered OS service artifact with default install path and activation hint.
#[derive(Debug, Clone)]
pub struct ServiceSpec {
    pub os: TargetOs,
    pub path: PathBuf,
    pub content: String,
    pub hint: String,
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn validate_no_control_chars(label: &str, val: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err(format!("service option '{label}' must not be empty"));
    }
    if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "service option '{label}' contains forbidden control character"
        ));
    }
    Ok(())
}

fn validate_windows_batch_safe(label: &str, val: &str) -> Result<(), String> {
    validate_no_control_chars(label, val)?;
    if val.bytes().any(|b| {
        matches!(
            b,
            b'"' | b'&' | b'|' | b'^' | b'%' | b'<' | b'>' | b'!' | b';'
        )
    }) {
        return Err(format!(
            "service option '{label}' contains forbidden Windows batch metacharacter"
        ));
    }
    Ok(())
}

fn systemd_escape_percent(input: &str) -> String {
    input.replace('%', "%%")
}

fn systemd_quote(arg: &str) -> String {
    let escaped_pct = systemd_escape_percent(arg);
    if escaped_pct
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
        && !escaped_pct.is_empty()
    {
        escaped_pct
    } else {
        let escaped = escaped_pct.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

/// Render a hardened native service definition for Linux (`systemd`), macOS (`launchd`),
/// or Windows (SCM `sc.exe`). Rejects control-character / metacharacter injection.
pub fn render_service_spec(os: TargetOs, opts: &ServiceOptions<'_>) -> Result<ServiceSpec, String> {
    let fields: [(&str, &str); 3] = [("exe", opts.exe), ("root", opts.root), ("id", opts.id)];
    for (label, val) in fields {
        if os == TargetOs::Windows {
            validate_windows_batch_safe(label, val)?;
        } else {
            validate_no_control_chars(label, val)?;
        }
    }
    for (label, opt) in [("policy", opts.policy), ("audit_log", opts.audit_log)] {
        if let Some(val) = opt {
            if os == TargetOs::Windows {
                validate_windows_batch_safe(label, val)?;
            } else {
                validate_no_control_chars(label, val)?;
            }
        }
    }

    match os {
        TargetOs::Linux => {
            let home = env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let path = home.join(".config/systemd/user/zepd.service");
            let mut exec_parts = vec![
                systemd_quote(opts.exe),
                "daemon".to_owned(),
                "--root".to_owned(),
                systemd_quote(opts.root),
                "--id".to_owned(),
                systemd_quote(opts.id),
            ];
            let mut rw_paths = vec![systemd_quote(opts.root)];
            if let Some(p) = opts.policy {
                exec_parts.push("--policy".to_owned());
                exec_parts.push(systemd_quote(p));
            }
            if let Some(a) = opts.audit_log {
                exec_parts.push("--audit-log".to_owned());
                exec_parts.push(systemd_quote(a));
                rw_paths.push(systemd_quote(a));
            }
            let safe_id = systemd_escape_percent(opts.id);
            let content = format!(
                "[Unit]\n\
                 Description=ZEP daemon ({id})\n\
                 After=network-online.target\n\
                 Wants=network-online.target\n\
                 \n\
                 [Service]\n\
                 Type=simple\n\
                 ExecStart={exec}\n\
                 Restart=on-failure\n\
                 RestartSec=2\n\
                 NoNewPrivileges=yes\n\
                 ProtectSystem=strict\n\
                 PrivateTmp=yes\n\
                 RestrictSUIDSGID=yes\n\
                 LockPersonality=yes\n\
                 UMask=0077\n\
                 ReadWritePaths={rw}\n\
                 \n\
                 [Install]\n\
                 WantedBy=default.target\n",
                id = safe_id,
                exec = exec_parts.join(" "),
                rw = rw_paths.join(" "),
            );
            Ok(ServiceSpec {
                os,
                path,
                content,
                hint: "systemctl --user daemon-reload && systemctl --user enable --now zepd"
                    .to_owned(),
            })
        }
        TargetOs::MacOs => {
            let home = env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let path = home.join("Library/LaunchAgents/dev.zep.zepd.plist");
            let mut args_xml = format!(
                "    <string>{}</string>\n    <string>daemon</string>\n    <string>--root</string>\n    <string>{}</string>\n    <string>--id</string>\n    <string>{}</string>\n",
                xml_escape(opts.exe),
                xml_escape(opts.root),
                xml_escape(opts.id),
            );
            if let Some(p) = opts.policy {
                args_xml.push_str(&format!(
                    "    <string>--policy</string>\n    <string>{}</string>\n",
                    xml_escape(p)
                ));
            }
            if let Some(a) = opts.audit_log {
                args_xml.push_str(&format!(
                    "    <string>--audit-log</string>\n    <string>{}</string>\n",
                    xml_escape(a)
                ));
            }
            let content = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\"><dict>\n\
                   <key>Label</key><string>dev.zep.zepd</string>\n\
                   <key>ProgramArguments</key><array>\n\
                 {args_xml}\
                   </array>\n\
                   <key>RunAtLoad</key><true/>\n\
                   <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n\
                   <key>Umask</key><integer>63</integer>\n\
                   <key>ProcessType</key><string>Background</string>\n\
                 </dict></plist>\n"
            );
            Ok(ServiceSpec {
                os,
                path,
                content,
                hint: "launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.zep.zepd.plist"
                    .to_owned(),
            })
        }
        TargetOs::Windows => {
            let base = env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let path = base.join("zep").join("install-service.cmd");
            let mut bin_args = format!(
                "\\\"{}\\\" daemon --root \\\"{}\\\" --id \\\"{}\\\"",
                opts.exe, opts.root, opts.id
            );
            if let Some(p) = opts.policy {
                bin_args.push_str(&format!(" --policy \\\"{p}\\\""));
            }
            if let Some(a) = opts.audit_log {
                bin_args.push_str(&format!(" --audit-log \\\"{a}\\\""));
            }
            let content = format!(
                "@echo off\r\n\
                 sc.exe create ZEPDaemon binPath= \"{bin_args}\" start= auto DisplayName= \"ZEP Protocol Daemon ({id})\"\r\n\
                 sc.exe description ZEPDaemon \"Zero-copy Execution Protocol daemon\"\r\n\
                 sc.exe failure ZEPDaemon reset= 86400 actions= restart/5000/restart/10000/restart/30000\r\n\
                 sc.exe start ZEPDaemon\r\n",
                id = opts.id,
            );
            Ok(ServiceSpec {
                os,
                path,
                content,
                hint: "Run install-service.cmd from an elevated Command Prompt".to_owned(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_systemd_unit_for_linux() {
        let spec = render_service_spec(
            TargetOs::Linux,
            &ServiceOptions {
                exe: "/usr/local/bin/zep",
                root: "/srv/zep-root",
                id: "prod-node",
                policy: Some("/etc/zep/policy.txt"),
                audit_log: Some("/var/log/zep/audit.jsonl"),
            },
        )
        .unwrap();
        assert_eq!(spec.os, TargetOs::Linux);
        assert!(spec.content.contains("NoNewPrivileges=yes"));
        assert!(spec.content.contains("ProtectSystem=strict"));
        assert!(spec.content.contains("PrivateTmp=yes"));
        assert!(spec.content.contains("RestrictSUIDSGID=yes"));
        assert!(spec.content.contains("UMask=0077"));
        assert!(spec.content.contains("--policy /etc/zep/policy.txt"));
        assert!(spec
            .content
            .contains("--audit-log /var/log/zep/audit.jsonl"));
    }

    #[test]
    fn renders_launchd_plist_for_macos_with_xml_escaping() {
        let spec = render_service_spec(
            TargetOs::MacOs,
            &ServiceOptions {
                exe: "/opt/zep/bin/zep",
                root: "/Users/alice/Work & Dev",
                id: "mac-node",
                policy: None,
                audit_log: Some("/Users/alice/zep.jsonl"),
            },
        )
        .unwrap();
        assert_eq!(spec.os, TargetOs::MacOs);
        assert!(spec
            .content
            .contains("<key>Label</key><string>dev.zep.zepd</string>"));
        assert!(spec.content.contains("Work &amp; Dev"));
        assert!(spec
            .content
            .contains("<key>Umask</key><integer>63</integer>"));
    }

    #[test]
    fn renders_windows_scm_script_with_failure_recovery() {
        let spec = render_service_spec(
            TargetOs::Windows,
            &ServiceOptions {
                exe: r"C:\Program Files\ZEP\zep.exe",
                root: r"C:\Users\Alice\Work",
                id: "win-node",
                policy: Some(r"C:\ProgramData\ZEP\policy.txt"),
                audit_log: None,
            },
        )
        .unwrap();
        assert_eq!(spec.os, TargetOs::Windows);
        assert!(spec.content.contains("sc.exe create ZEPDaemon"));
        assert!(spec.content.contains("sc.exe failure ZEPDaemon"));
        assert!(spec.content.contains("--policy"));
    }

    #[test]
    fn rejects_systemd_and_windows_batch_injection() {
        assert!(render_service_spec(
            TargetOs::Linux,
            &ServiceOptions {
                exe: "/usr/bin/zep",
                root: "/tmp/root",
                id: "evil\nExecStartPre=/bin/sh -c id",
                policy: None,
                audit_log: None,
            },
        )
        .is_err());

        let pct = render_service_spec(
            TargetOs::Linux,
            &ServiceOptions {
                exe: "/usr/bin/zep",
                root: "/tmp/100%safe",
                id: "node%n",
                policy: None,
                audit_log: None,
            },
        )
        .unwrap();
        assert!(pct.content.contains("Description=ZEP daemon (node%%n)"));
        assert!(pct.content.contains("100%%safe"));

        assert!(render_service_spec(
            TargetOs::Windows,
            &ServiceOptions {
                exe: r"C:\ZEP\zep.exe",
                root: r"C:\Work",
                id: "win\" & calc.exe & \"",
                policy: None,
                audit_log: None,
            },
        )
        .is_err());
    }
}
