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

fn systemd_quote(arg: &str) -> String {
    if arg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
        && !arg.is_empty()
    {
        arg.to_owned()
    } else {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

/// Render a hardened native service definition for Linux (`systemd`), macOS (`launchd`),
/// or Windows (SCM `sc.exe`).
pub fn render_service_spec(os: TargetOs, opts: &ServiceOptions<'_>) -> ServiceSpec {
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
                id = opts.id,
                exec = exec_parts.join(" "),
                rw = rw_paths.join(" "),
            );
            ServiceSpec {
                os,
                path,
                content,
                hint: "systemctl --user daemon-reload && systemctl --user enable --now zepd"
                    .to_owned(),
            }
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
            ServiceSpec {
                os,
                path,
                content,
                hint: "launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.zep.zepd.plist"
                    .to_owned(),
            }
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
            ServiceSpec {
                os,
                path,
                content,
                hint: "Run install-service.cmd from an elevated Command Prompt".to_owned(),
            }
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
        );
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
        );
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
        );
        assert_eq!(spec.os, TargetOs::Windows);
        assert!(spec.content.contains("sc.exe create ZEPDaemon"));
        assert!(spec.content.contains("sc.exe failure ZEPDaemon"));
        assert!(spec.content.contains("--policy"));
    }
}
