//! rkyv-archived argument structs for the native PC-Control capabilities.
//!
//! Every struct has `encode()` (build request bytes for `PcNativeWorker::execute`) and
//! `decode()` (bytecheck-validated, never panics on hostile input).
//!
//! * Caps 6..=14 (`pc_write` .. `pc_projects`) take the bare rkyv archive.
//! * Caps 2..=5 (`pc_list`, `pc_read`, `pc_grep`, `pc_sys`) keep their legacy raw-bytes
//!   encodings. Their rich argument structs are distinguished by a 4-byte tag that starts with
//!   `0xFF` (never valid UTF-8, so it cannot collide with a legacy UTF-8 path / `dir|pattern`).

use rkyv::rancor::Error as RkError;

/// Marker prefixed to rich args of the legacy-compatible caps (2..=5).
pub const RICH_TAG: [u8; 4] = [0xFF, b'Z', b'P', b'1'];

/// Hard cap on an encoded argument buffer (defence in depth before rkyv validation).
pub const MAX_ARG_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn strip_rich_tag(arg: &[u8]) -> Option<&[u8]> {
    arg.strip_prefix(&RICH_TAG[..])
}

fn decode_bytes<T>(buf: &[u8]) -> Result<T, String>
where
    T: rkyv::Archive,
    T::Archived: rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<RkError>>
        + for<'b> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'b, RkError>>,
{
    if buf.len() > MAX_ARG_BYTES {
        return Err("rkyv args too large".to_owned());
    }
    rkyv::from_bytes::<T, RkError>(buf).map_err(|e| format!("malformed rkyv args: {e}"))
}

macro_rules! arg_struct {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? } tagged=$tagged:expr) => {
        $(#[$m])*
        #[derive(Debug, Clone, Default, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        pub struct $name {
            $($(#[$fm])* pub $f: $t,)*
        }

        impl $name {
            /// Serialise into the bytes expected by `PcNativeWorker::execute`.
            pub fn encode(&self) -> Vec<u8> {
                let body = rkyv::to_bytes::<RkError>(self)
                    .expect("rkyv serialization of bounded in-memory args cannot fail");
                if $tagged {
                    let mut v = Vec::with_capacity(RICH_TAG.len() + body.len());
                    v.extend_from_slice(&RICH_TAG);
                    v.extend_from_slice(&body);
                    v
                } else {
                    body.into_vec()
                }
            }

            /// Validate (bytecheck) and deserialise. Accepts the tagged form for the
            /// legacy-compatible caps.
            pub fn decode(buf: &[u8]) -> Result<Self, String> {
                let body = if $tagged {
                    strip_rich_tag(buf).ok_or_else(|| "missing rich-args tag".to_owned())?
                } else {
                    buf
                };
                decode_bytes::<Self>(body)
            }
        }
    };
}

arg_struct! {
    /// `pc_list` (cap 2) rich args. Empty `path` lists the sandbox root.
    PcListArgs { path: String, cwd: String } tagged=true
}

arg_struct! {
    /// `pc_read` (cap 3) rich args. `offset` is 1-based, `limit` defaults to 2000 (max 5000).
    PcReadArgs {
        path: String,
        cwd: String,
        limit: Option<u64>,
        offset: Option<u64>,
        /// 1-based PDF page.
        page: Option<u64>,
        /// Render a PDF page to PNG instead of extracting text.
        as_image: bool,
    } tagged=true
}

arg_struct! {
    /// `pc_grep` (cap 4) rich args: recursive regex search, optional glob filter.
    PcGrepArgs { pattern: String, path: String, glob: String } tagged=true
}

arg_struct! {
    /// `pc_sys` (cap 5) rich args. `what`: info|guidelines|rules|ps|disk|net (empty = info).
    PcSysArgs { what: String, cwd: String } tagged=true
}

arg_struct! {
    /// `pc_write` (cap 6): write/create a file (parents are created, max 2 MiB).
    PcWriteArgs { path: String, content: String, cwd: String } tagged=false
}

arg_struct! {
    /// `pc_edit` (cap 7): exact-match replace.
    PcEditArgs {
        path: String,
        old_text: String,
        new_text: String,
        replace_all: bool,
        cwd: String,
    } tagged=false
}

arg_struct! {
    /// `pc_shell` (cap 8): bash command, `timeout_ms` default 30000, max 120000.
    PcShellArgs { command: String, cwd: String, timeout_ms: Option<u64> } tagged=false
}

arg_struct! {
    /// `pc_job_start` (cap 9): `timeout_sec` default 3600, max 21600.
    PcJobStartArgs { command: String, cwd: String, timeout_sec: Option<u64> } tagged=false
}

arg_struct! {
    /// `pc_job_status` (cap 10): empty `id` = all jobs.
    PcJobStatusArgs { id: String } tagged=false
}

arg_struct! {
    /// `pc_job_logs` (cap 11): tail (default 20000, max 200000 bytes) or absolute `offset`.
    PcJobLogsArgs { id: String, tail_bytes: Option<u64>, offset: Option<u64> } tagged=false
}

arg_struct! {
    /// `pc_job_input` (cap 12): write to job stdin, optionally close it (EOF).
    PcJobInputArgs { id: String, input: String, close_stdin: bool } tagged=false
}

arg_struct! {
    /// `pc_job_kill` (cap 13): kill the whole process group.
    PcJobKillArgs { id: String } tagged=false
}

arg_struct! {
    /// `pc_projects` (cap 14): no arguments (kept as a struct so the wire form is extensible).
    PcProjectsArgs { cwd: String } tagged=false
}
