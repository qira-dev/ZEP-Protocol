//! C-ABI (`libzep`) FFI bindings enabling Python (`ctypes`), TypeScript/Node, Go (`cgo`),
//! Swift, and C/C++ callers to invoke the native Rust ZEP v7.0.1 wire engine, hardware CRC32C,
//! BLAKE3 schema pinning, and sandboxed `PcNativeWorker` directly via `ZEP-Canon` binary frames.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::Mutex;
use zep_bridge::PcNativeWorker;
use zep_core::DagRunner;
use zep_net::{NetError, ZepClient};
use zep_sec::AuthorityKeypair;
use zep_wire::{
    schema_hash, ContentPart, ErrorCode, ExecDagRequest, ExecRequest, FrameHeader, Lane, MediaType,
    Opcode, TypedResultPayload, HEADER_SIZE,
};

/// Opaque handle representing a native ZEP capability worker instance.
pub struct ZepWorkerHandle {
    worker: PcNativeWorker,
    dag: Mutex<DagRunner>,
}

/// Opaque handle representing an authenticated remote ZEP client (`zep+quic://`, `zep+wss://`, `zep+shm://`).
pub struct ZepClientHandle {
    rt: tokio::runtime::Runtime,
    client: Mutex<Option<ZepClient>>,
}

fn net_err_to_code(e: &NetError) -> i32 {
    match e {
        NetError::Wire(code) => *code as i32,
        NetError::Closed => ErrorCode::InvalidState as i32,
        NetError::Io(_) | NetError::Transport(_) => ErrorCode::ExecFailed as i32,
    }
}

fn body_to_typed_result(status: u32, body: Vec<u8>) -> TypedResultPayload {
    let media_type = if body.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        MediaType::ImagePng
    } else if body.starts_with(&[0xFF, 0xD8, 0xFF]) {
        MediaType::ImageJpeg
    } else if body.len() >= 12 && &body[0..4] == b"RIFF" && &body[8..12] == b"WEBP" {
        MediaType::ImageWebp
    } else if body.starts_with(b"%PDF-") {
        MediaType::Pdf
    } else if body.len() >= 12 && &body[0..4] == b"RIFF" && &body[8..12] == b"WAVE" {
        MediaType::AudioWav
    } else if std::str::from_utf8(&body).is_ok() {
        MediaType::Utf8Text
    } else {
        MediaType::OctetStream
    };
    TypedResultPayload {
        status,
        parts: vec![ContentPart::binary(media_type, body)],
    }
}

/// Transfers ownership of `data` across the C-ABI using `Box<[u8]>` so `len == capacity` is
/// guaranteed by the Rust allocator contract (unlike `Vec::shrink_to_fit()` + `from_raw_parts`).
fn write_owned_buf(data: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    if out_ptr.is_null() || out_len.is_null() {
        return ErrorCode::DecodeError as i32;
    }
    if data.is_empty() {
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        return 0;
    }
    let boxed: Box<[u8]> = data.into_boxed_slice();
    let len = boxed.len();
    let ptr = Box::into_raw(boxed) as *mut u8;
    unsafe {
        *out_ptr = ptr;
        *out_len = len;
    }
    0
}

#[no_mangle]
pub extern "C" fn zep_abi_version() -> u32 {
    4
}

/// Volatile-zeroizes a secret byte buffer before drop (prevents dead-store elimination).
#[inline]
fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Validates C pointer + length before constructing a Rust slice (rejects `len > isize::MAX`
/// and non-zero length with null pointer).
#[inline]
unsafe fn checked_slice<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if data.is_null() || len > isize::MAX as usize {
        return None;
    }
    Some(unsafe { slice::from_raw_parts(data, len) })
}

/// Generates a CSPRNG Ed25519 keypair into `out_secret32[0..32]` and `out_public32[0..32]`.
///
/// # Safety
/// `out_secret32` and `out_public32` must each be valid for 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn zep_generate_keypair(out_secret32: *mut u8, out_public32: *mut u8) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_secret32.is_null() || out_public32.is_null() {
            return ErrorCode::DecodeError as i32;
        }
        let kp = AuthorityKeypair::generate();
        let mut sec = kp.to_secret_bytes();
        let pubk = kp.public_bytes();
        unsafe {
            ptr::copy_nonoverlapping(sec.as_ptr(), out_secret32, 32);
            ptr::copy_nonoverlapping(pubk.as_ptr(), out_public32, 32);
        }
        wipe_bytes(&mut sec);
        0
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Computes the 32-byte `BLAKE3` schema digest of `[data..data+len]` into `out32`.
///
/// # Safety
/// `out32` must be valid for 32 writable bytes; `data` must be valid for `len` readable bytes
/// (or null when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn zep_blake3_hash(data: *const u8, len: usize, out32: *mut u8) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out32.is_null() {
            return ErrorCode::DecodeError as i32;
        }
        let Some(slice) = (unsafe { checked_slice(data, len) }) else {
            return ErrorCode::DecodeError as i32;
        };
        let h = schema_hash(slice);
        unsafe {
            ptr::copy_nonoverlapping(h.as_ptr(), out32, 32);
        }
        0
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Encodes a 32-byte ZEP wire header (with hardware CRC32C) into `out32`.
///
/// # Safety
/// `out32` must point to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn zep_frame_encode_header(
    opcode: u8,
    flags: u8,
    lane: u8,
    stream_id: u32,
    payload_len: u32,
    seq: u64,
    epoch: u32,
    out32: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out32.is_null() {
            return ErrorCode::DecodeError as i32;
        }
        let Some(op) = Opcode::from_u8(opcode) else {
            return ErrorCode::InvalidOpcode as i32;
        };
        let Some(ln) = Lane::from_u8(lane) else {
            return ErrorCode::InvalidLane as i32;
        };
        let hdr = FrameHeader::new(op, flags, ln, stream_id, payload_len, seq, epoch).encode();
        unsafe {
            ptr::copy_nonoverlapping(hdr.as_ptr(), out32, HEADER_SIZE);
        }
        0
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Decodes and validates a 32-byte ZEP wire header (magic + hardware CRC32C + bounds).
/// Returns `0` on success or a positive `ErrorCode` on failure.
///
/// # Safety
/// `in32` must point to 32 readable bytes; any non-null output pointer must be valid for writes.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zep_frame_decode_header(
    in32: *const u8,
    out_opcode: *mut u8,
    out_flags: *mut u8,
    out_lane: *mut u8,
    out_stream_id: *mut u32,
    out_payload_len: *mut u32,
    out_seq: *mut u64,
    out_epoch: *mut u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if in32.is_null() {
            return ErrorCode::DecodeError as i32;
        }
        let mut raw = [0u8; HEADER_SIZE];
        unsafe {
            ptr::copy_nonoverlapping(in32, raw.as_mut_ptr(), HEADER_SIZE);
        }
        match FrameHeader::decode(&raw) {
            Ok(h) => {
                unsafe {
                    if !out_opcode.is_null() {
                        *out_opcode = h.opcode as u8;
                    }
                    if !out_flags.is_null() {
                        *out_flags = h.flags;
                    }
                    if !out_lane.is_null() {
                        *out_lane = h.lane as u8;
                    }
                    if !out_stream_id.is_null() {
                        *out_stream_id = h.stream_id;
                    }
                    if !out_payload_len.is_null() {
                        *out_payload_len = h.payload_len;
                    }
                    if !out_seq.is_null() {
                        *out_seq = h.seq;
                    }
                    if !out_epoch.is_null() {
                        *out_epoch = h.epoch;
                    }
                }
                0
            }
            Err(code) => code as i32,
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Creates a sandboxed native ZEP PC-Control worker rooted at UTF-8 path `root_ptr[..root_len]`.
///
/// # Safety
/// `root_ptr` must be valid for `root_len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn zep_worker_new(
    root_ptr: *const u8,
    root_len: usize,
) -> *mut ZepWorkerHandle {
    catch_unwind(AssertUnwindSafe(|| {
        if root_ptr.is_null() || root_len == 0 {
            return ptr::null_mut();
        }
        let bytes = unsafe { slice::from_raw_parts(root_ptr, root_len) };
        let Ok(root_str) = std::str::from_utf8(bytes) else {
            return ptr::null_mut();
        };
        let handle = Box::new(ZepWorkerHandle {
            worker: PcNativeWorker::new(root_str),
            dag: std::sync::Mutex::new(DagRunner::default()),
        });
        Box::into_raw(handle)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Frees a worker handle previously created with [`zep_worker_new`].
///
/// # Safety
/// `handle` must be null or a pointer returned by [`zep_worker_new`] that has not been freed yet.
#[no_mangle]
pub unsafe extern "C" fn zep_worker_free(handle: *mut ZepWorkerHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            unsafe {
                drop(Box::from_raw(handle));
            }
        }
    }));
}

/// Returns the `ZEP-Canon` encoded `CapIndexPayload` for `handle`. Free with [`zep_buffer_free`].
///
/// # Safety
/// `handle` must be a valid non-null worker pointer; `out_ptr` and `out_len` must be valid writable pointers.
#[no_mangle]
pub unsafe extern "C" fn zep_worker_cap_index_canon(
    handle: *const ZepWorkerHandle,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_ptr.is_null() || out_len.is_null() {
            return ErrorCode::DecodeError as i32;
        }
        let h = unsafe { &*handle };
        match h.worker.registry().index_payload().try_encode_canon() {
            Ok(bytes) => write_owned_buf(bytes, out_ptr, out_len),
            Err(code) => code as i32,
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Executes a `ZEP-Canon` encoded [`ExecRequest`] with mandatory `BLAKE3` schema-pin check and
/// writes a `ZEP-Canon` encoded [`TypedResultPayload`] to `out_ptr`/`out_len`.
///
/// # Safety
/// `handle` must be valid; `req_ptr` must be valid for `req_len` bytes; `out_ptr`/`out_len` must be valid.
#[no_mangle]
pub unsafe extern "C" fn zep_worker_exec_canon(
    handle: *const ZepWorkerHandle,
    req_ptr: *const u8,
    req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        // Validate ALL pointers BEFORE any worker side effects execute!
        if handle.is_null()
            || out_ptr.is_null()
            || out_len.is_null()
            || (req_len > 0 && req_ptr.is_null())
        {
            return ErrorCode::DecodeError as i32;
        }
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        let h = unsafe { &*handle };
        let req_bytes = if req_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(req_ptr, req_len) }
        };
        let req = match ExecRequest::decode_canon(req_bytes) {
            Ok(r) => r,
            Err(code) => return code as i32,
        };
        if let Err(code) = h
            .worker
            .registry()
            .verify_pin(req.cap_id, &req.schema_blake3)
        {
            return code as i32;
        }
        match h.worker.execute_typed(req.cap_id, &req.arg) {
            Ok(typed) => write_owned_buf(typed.encode_canon(), out_ptr, out_len),
            Err(msg) => {
                let err = TypedResultPayload {
                    status: 1,
                    parts: vec![ContentPart::text(msg)],
                };
                let _ = write_owned_buf(err.encode_canon(), out_ptr, out_len);
                ErrorCode::ExecFailed as i32
            }
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Executes a `ZEP-Canon` encoded [`ExecDagRequest`] with mandatory per-step `BLAKE3` schema pins.
/// Preserves raw binary outputs (`MediaType::OctetStream`) without UTF-8 lossy corruption.
///
/// # Safety
/// `handle` must be valid; `req_ptr` must be valid for `req_len` bytes; `out_ptr`/`out_len` must be valid.
#[no_mangle]
pub unsafe extern "C" fn zep_worker_exec_dag_canon(
    handle: *const ZepWorkerHandle,
    req_ptr: *const u8,
    req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        // Validate ALL pointers BEFORE any DAG side effects execute!
        if handle.is_null()
            || out_ptr.is_null()
            || out_len.is_null()
            || (req_len > 0 && req_ptr.is_null())
        {
            return ErrorCode::DecodeError as i32;
        }
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        let h = unsafe { &*handle };
        let req_bytes = if req_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(req_ptr, req_len) }
        };
        let dag = match ExecDagRequest::decode_canon(req_bytes) {
            Ok(d) => d,
            Err(code) => return code as i32,
        };
        let mut runner = h.dag.lock().unwrap_or_else(|e| e.into_inner());
        match runner.execute(&dag, h.worker.registry(), |cid, arg| {
            h.worker.execute(cid, arg)
        }) {
            Ok(res) => {
                let media_type = if std::str::from_utf8(&res.body).is_ok() {
                    MediaType::Utf8Text
                } else {
                    MediaType::OctetStream
                };
                let typed = TypedResultPayload {
                    status: res.status,
                    parts: vec![ContentPart::binary(media_type, res.body)],
                };
                write_owned_buf(typed.encode_canon(), out_ptr, out_len)
            }
            Err((code, msg)) => {
                let err = TypedResultPayload {
                    status: code as u32,
                    parts: vec![ContentPart::text(msg)],
                };
                let _ = write_owned_buf(err.encode_canon(), out_ptr, out_len);
                code as i32
            }
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Connects an authenticated remote ZEP client (`Noise_IK` E2EE + `ZPOP` PoP) to `uri_ptr[..uri_len]`.
/// When `cert_der_ptr` is null or `cert_der_len == 0`, TLS 1.3 validates against Mozilla WebPKI roots.
///
/// # Safety
/// All non-null pointers must be valid for their declared lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn zep_client_connect(
    uri_ptr: *const u8,
    uri_len: usize,
    noise_pub32: *const u8,
    holder_secret32: *const u8,
    token_ptr: *const u8,
    token_len: usize,
    cert_der_ptr: *const u8,
    cert_der_len: usize,
) -> *mut ZepClientHandle {
    catch_unwind(AssertUnwindSafe(|| {
        if uri_ptr.is_null()
            || uri_len == 0
            || noise_pub32.is_null()
            || holder_secret32.is_null()
            || token_ptr.is_null()
            || token_len == 0
            || (cert_der_len > 0 && cert_der_ptr.is_null())
        {
            return ptr::null_mut();
        }
        let uri_bytes = unsafe { slice::from_raw_parts(uri_ptr, uri_len) };
        let Ok(uri_str) = std::str::from_utf8(uri_bytes) else {
            return ptr::null_mut();
        };
        let mut noise_pub = [0u8; 32];
        let mut holder_sec = [0u8; 32];
        unsafe {
            ptr::copy_nonoverlapping(noise_pub32, noise_pub.as_mut_ptr(), 32);
            ptr::copy_nonoverlapping(holder_secret32, holder_sec.as_mut_ptr(), 32);
        }
        let Some(token_bytes) = (unsafe { checked_slice(token_ptr, token_len) }) else {
            wipe_bytes(&mut holder_sec);
            return ptr::null_mut();
        };
        let cert_opt = if cert_der_len == 0 {
            None
        } else {
            let Some(s) = (unsafe { checked_slice(cert_der_ptr, cert_der_len) }) else {
                wipe_bytes(&mut holder_sec);
                return ptr::null_mut();
            };
            Some(s)
        };

        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        else {
            wipe_bytes(&mut holder_sec);
            return ptr::null_mut();
        };
        let holder = AuthorityKeypair::from_secret_bytes(holder_sec);
        wipe_bytes(&mut holder_sec);
        let client_res = rt.block_on(ZepClient::connect_uri(
            uri_str,
            noise_pub,
            &holder,
            token_bytes,
            cert_opt,
        ));
        match client_res {
            Ok(client) => Box::into_raw(Box::new(ZepClientHandle {
                rt,
                client: Mutex::new(Some(client)),
            })),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

/// Gracefully closes and frees a remote client created by [`zep_client_connect`].
///
/// # Safety
/// `handle` must be null or a valid unfreed pointer returned by [`zep_client_connect`].
#[no_mangle]
pub unsafe extern "C" fn zep_client_free(handle: *mut ZepClientHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            let boxed = unsafe { Box::from_raw(handle) };
            let maybe_cli = boxed
                .client
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(cli) = maybe_cli {
                let _ = boxed.rt.block_on(cli.close());
            }
            drop(boxed);
        }
    }));
}

/// Sends an encrypted `HEARTBEAT` frame on `handle` and returns the echoed bytes.
///
/// # Safety
/// `handle`, `out_ptr`, and `out_len` must be valid; `data_ptr` valid for `data_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn zep_client_heartbeat(
    handle: *const ZepClientHandle,
    data_ptr: *const u8,
    data_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null()
            || out_ptr.is_null()
            || out_len.is_null()
            || (data_len > 0 && data_ptr.is_null())
        {
            return ErrorCode::DecodeError as i32;
        }
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        let h = unsafe { &*handle };
        let data = if data_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(data_ptr, data_len) }
        };
        let mut guard = h.client.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cli) = guard.as_mut() else {
            return ErrorCode::InvalidState as i32;
        };
        match h.rt.block_on(cli.heartbeat(data)) {
            Ok(echo) => write_owned_buf(echo, out_ptr, out_len),
            Err(e) => net_err_to_code(&e),
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Fetches the remote daemon's token-scoped `ZEP-Canon` `CapIndexPayload`.
///
/// # Safety
/// `handle`, `out_ptr`, and `out_len` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn zep_client_cap_index_canon(
    handle: *const ZepClientHandle,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_ptr.is_null() || out_len.is_null() {
            return ErrorCode::DecodeError as i32;
        }
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        let h = unsafe { &*handle };
        let mut guard = h.client.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cli) = guard.as_mut() else {
            return ErrorCode::InvalidState as i32;
        };
        match h.rt.block_on(cli.cap_index()) {
            Ok(idx) => match idx.try_encode_canon() {
                Ok(bytes) => write_owned_buf(bytes, out_ptr, out_len),
                Err(code) => code as i32,
            },
            Err(e) => net_err_to_code(&e),
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Executes a `ZEP-Canon` [`ExecRequest`] on the remote daemon over `Noise_IK` E2EE and returns
/// a `ZEP-Canon` [`TypedResultPayload`].
///
/// # Safety
/// All pointers must be valid for their declared lengths.
#[no_mangle]
pub unsafe extern "C" fn zep_client_exec_canon(
    handle: *const ZepClientHandle,
    req_ptr: *const u8,
    req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null()
            || out_ptr.is_null()
            || out_len.is_null()
            || (req_len > 0 && req_ptr.is_null())
        {
            return ErrorCode::DecodeError as i32;
        }
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        let h = unsafe { &*handle };
        let req_bytes = if req_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(req_ptr, req_len) }
        };
        let req = match ExecRequest::decode_canon(req_bytes) {
            Ok(r) => r,
            Err(code) => return code as i32,
        };
        let mut guard = h.client.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cli) = guard.as_mut() else {
            return ErrorCode::InvalidState as i32;
        };
        match h
            .rt
            .block_on(cli.exec(req.cap_id, req.schema_blake3, req.arg, req.idempotency_key))
        {
            Ok(res) => {
                let typed = body_to_typed_result(res.status, res.body);
                write_owned_buf(typed.encode_canon(), out_ptr, out_len)
            }
            Err(e) => {
                let code = net_err_to_code(&e);
                let err = TypedResultPayload {
                    status: code as u32,
                    parts: vec![ContentPart::text(e.to_string())],
                };
                let _ = write_owned_buf(err.encode_canon(), out_ptr, out_len);
                code
            }
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Executes a `ZEP-Canon` [`ExecDagRequest`] on the remote daemon over `Noise_IK` E2EE and returns
/// a `ZEP-Canon` [`TypedResultPayload`].
///
/// # Safety
/// All pointers must be valid for their declared lengths.
#[no_mangle]
pub unsafe extern "C" fn zep_client_exec_dag_canon(
    handle: *const ZepClientHandle,
    req_ptr: *const u8,
    req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null()
            || out_ptr.is_null()
            || out_len.is_null()
            || (req_len > 0 && req_ptr.is_null())
        {
            return ErrorCode::DecodeError as i32;
        }
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        let h = unsafe { &*handle };
        let req_bytes = if req_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(req_ptr, req_len) }
        };
        let dag = match ExecDagRequest::decode_canon(req_bytes) {
            Ok(d) => d,
            Err(code) => return code as i32,
        };
        let mut guard = h.client.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cli) = guard.as_mut() else {
            return ErrorCode::InvalidState as i32;
        };
        match h.rt.block_on(cli.exec_dag(dag.steps, dag.idempotency_key)) {
            Ok(res) => {
                let typed = body_to_typed_result(res.status, res.body);
                write_owned_buf(typed.encode_canon(), out_ptr, out_len)
            }
            Err(e) => {
                let code = net_err_to_code(&e);
                let err = TypedResultPayload {
                    status: code as u32,
                    parts: vec![ContentPart::text(e.to_string())],
                };
                let _ = write_owned_buf(err.encode_canon(), out_ptr, out_len);
                code
            }
        }
    }))
    .unwrap_or(ErrorCode::ExecFailed as i32)
}

/// Frees a byte buffer allocated by any `zep_worker_*` or `zep_client_*` C-ABI call.
///
/// # Safety
/// `(ptr, len)` must have been returned by `zep_worker_*` and not freed previously.
#[no_mangle]
pub unsafe extern "C" fn zep_buffer_free(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() && len > 0 {
            unsafe {
                let raw_slice = ptr::slice_from_raw_parts_mut(ptr, len);
                drop(Box::from_raw(raw_slice));
            }
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use zep_wire::{CapIndexPayload, MediaType};

    #[test]
    fn c_abi_header_index_exec_and_schema_drift() {
        assert_eq!(zep_abi_version(), 4);

        let mut hdr = [0u8; 32];
        unsafe {
            assert_eq!(
                zep_frame_encode_header(
                    Opcode::Exec as u8,
                    0x44,
                    Lane::ToolCall as u8,
                    3,
                    128,
                    9,
                    1,
                    hdr.as_mut_ptr()
                ),
                0
            );
            let (mut op, mut fl, mut ln) = (0u8, 0u8, 0u8);
            let (mut sid, mut plen, mut ep) = (0u32, 0u32, 0u32);
            let mut seq = 0u64;
            assert_eq!(
                zep_frame_decode_header(
                    hdr.as_ptr(),
                    &mut op,
                    &mut fl,
                    &mut ln,
                    &mut sid,
                    &mut plen,
                    &mut seq,
                    &mut ep,
                ),
                0
            );
            assert_eq!(op, Opcode::Exec as u8);
            assert_eq!(sid, 3);
            assert_eq!(plen, 128);
            assert_eq!(seq, 9);

            // Corrupt 1 bit -> BadCrc (5)
            hdr[12] ^= 1;
            assert_eq!(
                zep_frame_decode_header(
                    hdr.as_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                ),
                ErrorCode::BadCrc as i32
            );

            // Worker round-trip via ZEP-Canon
            let root = std::env::temp_dir().to_string_lossy().into_owned();
            let w = zep_worker_new(root.as_ptr(), root.len());
            assert!(!w.is_null());

            let mut idx_ptr: *mut u8 = ptr::null_mut();
            let mut idx_len: usize = 0;
            assert_eq!(zep_worker_cap_index_canon(w, &mut idx_ptr, &mut idx_len), 0);
            let idx =
                CapIndexPayload::decode_canon(slice::from_raw_parts(idx_ptr, idx_len)).unwrap();
            zep_buffer_free(idx_ptr, idx_len);
            assert_eq!(idx.entries.len(), 14);

            let ping_pin = idx
                .entries
                .iter()
                .find(|e| e.name == "ping")
                .unwrap()
                .schema_blake3;
            let req = ExecRequest {
                cap_id: 1,
                schema_blake3: ping_pin,
                idempotency_key: 1,
                arg: vec![],
            }
            .encode_canon();

            // Null out_ptr must fail BEFORE execution with DecodeError
            assert_eq!(
                zep_worker_exec_canon(w, req.as_ptr(), req.len(), ptr::null_mut(), &mut idx_len),
                ErrorCode::DecodeError as i32
            );

            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len: usize = 0;
            assert_eq!(
                zep_worker_exec_canon(w, req.as_ptr(), req.len(), &mut out_ptr, &mut out_len),
                0
            );
            let res =
                TypedResultPayload::decode_canon(slice::from_raw_parts(out_ptr, out_len)).unwrap();
            zep_buffer_free(out_ptr, out_len);
            assert_eq!(res.parts[0].media_type, MediaType::Utf8Text);
            assert_eq!(res.parts[0].data, b"pong");

            // Tampered pin -> SchemaDrift (9)
            let bad_req = ExecRequest {
                cap_id: 1,
                schema_blake3: [0u8; 32],
                idempotency_key: 2,
                arg: vec![],
            }
            .encode_canon();
            assert_eq!(
                zep_worker_exec_canon(
                    w,
                    bad_req.as_ptr(),
                    bad_req.len(),
                    &mut out_ptr,
                    &mut out_len
                ),
                ErrorCode::SchemaDrift as i32
            );

            zep_worker_free(w);
        }
    }
}
