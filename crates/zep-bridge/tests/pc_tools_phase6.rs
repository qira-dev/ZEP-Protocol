#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zep_bridge::{
    PcEditArgs, PcGrepArgs, PcJobInputArgs, PcJobKillArgs, PcJobLogsArgs, PcJobStartArgs,
    PcJobStatusArgs, PcListArgs, PcNativeWorker, PcProjectsArgs, PcReadArgs, PcShellArgs,
    PcSysArgs, PcWriteArgs, CAP_PC_EDIT, CAP_PC_GREP, CAP_PC_JOB_INPUT, CAP_PC_JOB_KILL,
    CAP_PC_JOB_LOGS, CAP_PC_JOB_START, CAP_PC_JOB_STATUS, CAP_PC_LIST, CAP_PC_PROJECTS,
    CAP_PC_READ, CAP_PC_SHELL, CAP_PC_SYS, CAP_PC_WRITE, CAP_PING,
};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("zep_pc_tools_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn s(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

fn parse_job_id(started: &str) -> String {
    started
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("id="))
        .expect("missing id= in job start output")
        .to_owned()
}

#[test]
fn all_13_pc_tools_plus_ping_registered_with_blake3_pins() {
    let tmp = TempRoot::new("reg");
    let worker = PcNativeWorker::new(tmp.path());
    let idx = worker.registry().index_payload();
    assert_eq!(idx.entries.len(), 14);
    let names: Vec<&str> = idx.entries.iter().map(|e| e.name.as_str()).collect();
    for expected in [
        "ping",
        "pc_list",
        "pc_read",
        "pc_grep",
        "pc_sys",
        "pc_write",
        "pc_edit",
        "pc_shell",
        "pc_job_start",
        "pc_job_status",
        "pc_job_logs",
        "pc_job_input",
        "pc_job_kill",
        "pc_projects",
    ] {
        assert!(names.contains(&expected), "missing capability {expected}");
    }
    assert_eq!(s(worker.execute(CAP_PING, &[]).unwrap()), "pong");
}

#[test]
fn fs_tools_write_read_edit_list_grep_projects_sys_and_image_binary() {
    let tmp = TempRoot::new("fs");
    let worker = PcNativeWorker::new(tmp.path());

    // 1. pc_write (creates nested parent dirs)
    let w = s(worker
        .execute(
            CAP_PC_WRITE,
            &PcWriteArgs {
                path: "demo_proj/src/hello.txt".into(),
                content: "alpha\nbeta\ngamma\nbeta\n".into(),
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap());
    assert!(w.starts_with("WROTE "));

    // Create Cargo.toml so pc_projects detects demo_proj
    worker
        .execute(
            CAP_PC_WRITE,
            &PcWriteArgs {
                path: "demo_proj/Cargo.toml".into(),
                content: "[package]\nname = \"demo\"\n".into(),
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap();

    // 2. pc_read (rich offset/limit + legacy raw UTF-8)
    let r_rich = s(worker
        .execute(
            CAP_PC_READ,
            &PcReadArgs {
                path: "demo_proj/src/hello.txt".into(),
                cwd: String::new(),
                offset: Some(2),
                limit: Some(2),
                page: None,
                as_image: false,
            }
            .encode(),
        )
        .unwrap());
    assert_eq!(r_rich, "beta\ngamma");
    let r_legacy = s(worker
        .execute(CAP_PC_READ, b"demo_proj/src/hello.txt")
        .unwrap());
    assert!(r_legacy.contains("alpha"));

    // Raw binary PNG read (zero Base64)
    let png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    fs::write(tmp.path().join("demo_proj/icon.png"), &png_bytes).unwrap();
    let got_png = worker
        .execute(
            CAP_PC_READ,
            &PcReadArgs {
                path: "demo_proj/icon.png".into(),
                ..Default::default()
            }
            .encode(),
        )
        .unwrap();
    assert_eq!(got_png, png_bytes);

    // 3. pc_edit: non-unique match without replace_all MUST fail; with replace_all succeeds
    let err_non_unique = worker
        .execute(
            CAP_PC_EDIT,
            &PcEditArgs {
                path: "demo_proj/src/hello.txt".into(),
                old_text: "beta".into(),
                new_text: "BETA".into(),
                replace_all: false,
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap_err();
    assert!(err_non_unique.contains("matches 2 times"));

    let edited = s(worker
        .execute(
            CAP_PC_EDIT,
            &PcEditArgs {
                path: "demo_proj/src/hello.txt".into(),
                old_text: "beta".into(),
                new_text: "BETA".into(),
                replace_all: true,
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap());
    assert!(edited.contains("2 replacements"));

    // 4. pc_list (rich & legacy)
    let listed = s(worker
        .execute(
            CAP_PC_LIST,
            &PcListArgs {
                path: "demo_proj".into(),
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap());
    assert!(listed.contains("Cargo.toml") && listed.contains("src"));

    // 5. pc_grep (rich recursive regex + glob)
    let grepped = s(worker
        .execute(
            CAP_PC_GREP,
            &PcGrepArgs {
                pattern: "BETA".into(),
                path: "demo_proj".into(),
                glob: "**/*.txt".into(),
            }
            .encode(),
        )
        .unwrap());
    assert!(grepped.contains("hello.txt:2:BETA"));

    // 6. pc_projects
    let projects = s(worker
        .execute(CAP_PC_PROJECTS, &PcProjectsArgs::default().encode())
        .unwrap());
    assert!(projects.contains("demo_proj") && projects.contains("Cargo.toml"));

    // 7. pc_sys
    let sys_info = s(worker
        .execute(
            CAP_PC_SYS,
            &PcSysArgs {
                what: "info".into(),
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap());
    assert!(sys_info.contains("caps=14"));
    let guidelines = s(worker
        .execute(
            CAP_PC_SYS,
            &PcSysArgs {
                what: "guidelines".into(),
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap());
    assert!(guidelines.contains("BLAKE3"));
}

#[test]
fn shell_and_background_jobs_lifecycle_stdin_concurrency_and_kill() {
    let tmp = TempRoot::new("jobs");
    let worker = PcNativeWorker::new(tmp.path());

    // 1. pc_shell normal command
    let sh_ok = s(worker
        .execute(
            CAP_PC_SHELL,
            &PcShellArgs {
                command: "echo zep_shell_ok".into(),
                cwd: String::new(),
                timeout_ms: Some(5_000),
            }
            .encode(),
        )
        .unwrap());
    assert!(sh_ok.contains("[exit=0]") && sh_ok.contains("zep_shell_ok"));

    // 2. pc_shell timeout kills process group cleanly
    #[cfg(unix)]
    let sleep_cmd = "sleep 30";
    #[cfg(windows)]
    let sleep_cmd = "ping -n 30 127.0.0.1 >nul";

    let sh_timeout = worker
        .execute(
            CAP_PC_SHELL,
            &PcShellArgs {
                command: sleep_cmd.into(),
                cwd: String::new(),
                timeout_ms: Some(250),
            }
            .encode(),
        )
        .unwrap_err();
    assert!(sh_timeout.contains("SHELL_TIMEOUT"));

    // 3. Interactive job stdin + EOF round-trip + status + logs
    #[cfg(unix)]
    let echo_stdin_cmd = "read line && echo GOT:$line";
    #[cfg(windows)]
    let echo_stdin_cmd = "sort";

    let started = s(worker
        .execute(
            CAP_PC_JOB_START,
            &PcJobStartArgs {
                command: echo_stdin_cmd.into(),
                cwd: String::new(),
                timeout_sec: Some(30),
            }
            .encode(),
        )
        .unwrap());
    let jid = parse_job_id(&started);

    #[cfg(unix)]
    let stdin_line = "hello_zep_stdin\n";
    #[cfg(windows)]
    let stdin_line = "hello_zep_stdin\r\n";

    let inp = s(worker
        .execute(
            CAP_PC_JOB_INPUT,
            &PcJobInputArgs {
                id: jid.clone(),
                input: stdin_line.into(),
                close_stdin: true,
            }
            .encode(),
        )
        .unwrap());
    assert!(inp.contains("INPUT_OK"));

    // Poll until job exits (deterministic, up to 3s)
    let mut exited = false;
    for _ in 0..60 {
        let st = s(worker
            .execute(
                CAP_PC_JOB_STATUS,
                &PcJobStatusArgs { id: jid.clone() }.encode(),
            )
            .unwrap());
        if st.contains("status=exited(0)") {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(exited, "interactive job did not exit cleanly");

    let logs = s(worker
        .execute(
            CAP_PC_JOB_LOGS,
            &PcJobLogsArgs {
                id: jid,
                tail_bytes: Some(4096),
                offset: None,
            }
            .encode(),
        )
        .unwrap());
    assert!(logs.contains("hello_zep_stdin"), "logs were: {logs}");

    // 4. Concurrency cap: 5 running jobs succeed, 6th rejected, then kill all 5 cleanly
    let mut ids = Vec::new();
    for _ in 0..5 {
        let out = s(worker
            .execute(
                CAP_PC_JOB_START,
                &PcJobStartArgs {
                    command: sleep_cmd.into(),
                    cwd: String::new(),
                    timeout_sec: Some(60),
                }
                .encode(),
            )
            .unwrap());
        ids.push(parse_job_id(&out));
    }
    let sixth = worker
        .execute(
            CAP_PC_JOB_START,
            &PcJobStartArgs {
                command: sleep_cmd.into(),
                cwd: String::new(),
                timeout_sec: Some(60),
            }
            .encode(),
        )
        .unwrap_err();
    assert!(sixth.contains("JOB_LIMIT_REACHED"));

    // Status listing all jobs works
    let all_status = s(worker
        .execute(
            CAP_PC_JOB_STATUS,
            &PcJobStatusArgs { id: String::new() }.encode(),
        )
        .unwrap());
    assert!(all_status.contains(&ids[0]));

    for id in ids {
        let killed = s(worker
            .execute(CAP_PC_JOB_KILL, &PcJobKillArgs { id }.encode())
            .unwrap());
        assert!(killed.contains("KILLED"));
    }
}

#[test]
fn security_sandboxing_secret_blocking_root_denial_and_malformed_rkyv() {
    let tmp = TempRoot::new("sec");
    let outside = TempRoot::new("outside");
    fs::write(outside.path().join("secret_out.txt"), "outside").unwrap();
    fs::write(tmp.path().join(".env"), "API_KEY=supersecret").unwrap();
    fs::create_dir_all(tmp.path().join(".ssh")).unwrap();
    fs::write(tmp.path().join(".ssh/id_ed25519"), "PRIVATE").unwrap();

    let worker = PcNativeWorker::new(tmp.path());

    // 1. '..' traversal blocked
    assert!(worker.execute(CAP_PC_READ, b"../outside").is_err());

    // 2. Absolute path outside sandbox root blocked
    let out_file = outside.path().join("secret_out.txt");
    assert!(worker
        .execute(CAP_PC_READ, out_file.to_string_lossy().as_bytes())
        .is_err());

    // 3. Symlink escaping sandbox root blocked (Unix)
    #[cfg(unix)]
    {
        let link = tmp.path().join("escape_link.txt");
        std::os::unix::fs::symlink(&out_file, &link).unwrap();
        let err = worker.execute(CAP_PC_READ, b"escape_link.txt").unwrap_err();
        assert!(err.contains("escapes sandbox root"));
    }

    // 4. Secret files (.env, .ssh/id_ed25519) blocked on read AND write
    assert!(worker.execute(CAP_PC_READ, b".env").is_err());
    assert!(worker.execute(CAP_PC_READ, b".ssh/id_ed25519").is_err());
    assert!(worker
        .execute(
            CAP_PC_WRITE,
            &PcWriteArgs {
                path: ".env.local".into(),
                content: "X=1".into(),
                cwd: String::new(),
            }
            .encode()
        )
        .is_err());
    assert!(worker
        .execute(
            CAP_PC_WRITE,
            &PcWriteArgs {
                path: ".bashrc".into(),
                content: "evil".into(),
                cwd: String::new(),
            }
            .encode()
        )
        .is_err());

    // 5. sudo / obfuscated sudo blocked in pc_shell
    let err_sudo = worker
        .execute(
            CAP_PC_SHELL,
            &PcShellArgs {
                command: "sudo id".into(),
                cwd: String::new(),
                timeout_ms: None,
            }
            .encode(),
        )
        .unwrap_err();
    assert!(err_sudo.contains("ROOT_BLOCKED"));

    let err_obf = worker
        .execute(
            CAP_PC_SHELL,
            &PcShellArgs {
                command: "s'u'do ls".into(),
                cwd: String::new(),
                timeout_ms: None,
            }
            .encode(),
        )
        .unwrap_err();
    assert!(err_obf.contains("ROOT_BLOCKED"));

    // 6. Malformed / truncated rkyv args NEVER panic and return Err
    for cap in [
        CAP_PC_WRITE,
        CAP_PC_EDIT,
        CAP_PC_SHELL,
        CAP_PC_JOB_START,
        CAP_PC_JOB_STATUS,
        CAP_PC_JOB_LOGS,
        CAP_PC_JOB_INPUT,
        CAP_PC_JOB_KILL,
        CAP_PC_PROJECTS,
    ] {
        assert!(worker.execute(cap, &[]).is_err());
        assert!(worker
            .execute(cap, &[0xDE, 0xAD, 0xBE, 0xEF, 0x01])
            .is_err());
    }
    // Truncated tagged rich args for CAP_PC_READ also return Err
    assert!(worker
        .execute(CAP_PC_READ, &[0xFF, b'Z', b'P', b'1', 0x00, 0x01])
        .is_err());

    // 7. Audit regressions:
    // - `.ssh/rules.md` MUST stay blocked (no rules.md bypass inside secret dirs).
    fs::write(tmp.path().join(".ssh/rules.md"), "ssh-secret").unwrap();
    assert!(worker.execute(CAP_PC_READ, b".ssh/rules.md").is_err());
    // - `server.pem.bak` and `kubeconfig` MUST stay blocked.
    fs::write(tmp.path().join("server.pem.bak"), "PEM").unwrap();
    fs::write(tmp.path().join("kubeconfig"), "KUBE").unwrap();
    assert!(worker.execute(CAP_PC_READ, b"server.pem.bak").is_err());
    assert!(worker.execute(CAP_PC_READ, b"kubeconfig").is_err());
    // - Valid filename with `..` (`report..final.txt`) MUST succeed!
    worker
        .execute(
            CAP_PC_WRITE,
            &PcWriteArgs {
                path: "report..final.txt".into(),
                content: "ok-double-dot".into(),
                cwd: String::new(),
            }
            .encode(),
        )
        .unwrap();
    assert_eq!(
        s(worker.execute(CAP_PC_READ, b"report..final.txt").unwrap()),
        "ok-double-dot"
    );
    // - ANSI-C `$'s'udo` and `rm -rf //` blocked in pc_shell.
    assert!(worker
        .execute(
            CAP_PC_SHELL,
            &PcShellArgs {
                command: "$'s'udo id".into(),
                cwd: String::new(),
                timeout_ms: None,
            }
            .encode()
        )
        .is_err());
    assert!(worker
        .execute(
            CAP_PC_SHELL,
            &PcShellArgs {
                command: "rm -rf //".into(),
                cwd: String::new(),
                timeout_ms: None,
            }
            .encode()
        )
        .is_err());
    // - Per-session job isolation: owner B cannot read/kill owner A's job!
    #[cfg(unix)]
    let sleep_cmd = "sleep 10";
    #[cfg(windows)]
    let sleep_cmd = "ping -n 10 127.0.0.1 >nul";
    let started = s(worker
        .execute_for_owner(
            "session-a",
            CAP_PC_JOB_START,
            &PcJobStartArgs {
                command: sleep_cmd.into(),
                cwd: String::new(),
                timeout_sec: Some(30),
            }
            .encode(),
        )
        .unwrap());
    let jid = parse_job_id(&started);
    assert!(worker
        .execute_for_owner(
            "session-b",
            CAP_PC_JOB_STATUS,
            &PcJobStatusArgs { id: jid.clone() }.encode(),
        )
        .is_err());
    assert!(worker
        .execute_for_owner(
            "session-b",
            CAP_PC_JOB_KILL,
            &PcJobKillArgs { id: jid.clone() }.encode(),
        )
        .is_err());
    worker
        .execute_for_owner(
            "session-a",
            CAP_PC_JOB_KILL,
            &PcJobKillArgs { id: jid }.encode(),
        )
        .unwrap();
}
