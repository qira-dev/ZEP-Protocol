//! C-ABI (`libzep`) FFI bindings enabling Python (`ctypes`), TypeScript/Node, Go (`cgo`),
//! Swift, and C/C++ callers to invoke the native Rust ZEP v4.0 wire engine, hardware CRC32C,
//! BLAKE3 schema pinning, and sandboxed `PcNativeWorker` directly via `ZEP-Canon` binary frames.

use std::ptr;
use std::slice;
use zep_bridge::PcNativeWorker;
use zep_core::DagRunner;
use zep_wire::{
    schema_hash, ErrorCode, ExecDagRequest, ExecRequest, FrameHeader, Lane, Opcode,
    TypedResultPayload, HEADER_SIZE,
};

/// Opaque handle representing a native ZEP capability worker instance.
pub struct ZepWorkerHandle {
    worker: PcNativeWorker,
    dag: std::sync::Mutex<DagRunner>,
}

fn write_owned_buf(mut data: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    if out_ptr.is_null() || out_len.is_null() {
        return ErrorCode::DecodeError as i32;
    }
    data.shrink_to_fit();
    let len = data.len();
    let ptr = data.as_mut_ptr();
    std::mem::forget(data);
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

/// Computes the 32-byte `BLAKE3` schema digest of `[data..data+len]` into `out32`.
///
/// # Safety
/// `out32` must be valid for 32 writable bytes; `data` must be valid for `len` readable bytes
/// (or null when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn zep_blake3_hash(data: *const u8, len: usize, out32: *mut u8) -> i32 {
    if out32.is_null() || (len > 0 && data.is_null()) {
        return ErrorCode::DecodeError as i32;
    }
    let slice = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let h = schema_hash(slice);
    unsafe {
        ptr::copy_nonoverlapping(h.as_ptr(), out32, 32);
    }
    0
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
}

/// Frees a worker handle previously created with [`zep_worker_new`].
///
/// # Safety
/// `handle` must be null or a pointer returned by [`zep_worker_new`] that has not been freed yet.
#[no_mangle]
pub unsafe extern "C" fn zep_worker_free(handle: *mut ZepWorkerHandle) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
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
    if handle.is_null() {
        return ErrorCode::DecodeError as i32;
    }
    let h = unsafe { &*handle };
    let bytes = h.worker.registry().index_payload().encode_canon();
    write_owned_buf(bytes, out_ptr, out_len)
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
    if handle.is_null() || (req_len > 0 && req_ptr.is_null()) {
        return ErrorCode::DecodeError as i32;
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
                parts: vec![zep_wire::ContentPart::text(msg)],
            };
            let _ = write_owned_buf(err.encode_canon(), out_ptr, out_len);
            ErrorCode::ExecFailed as i32
        }
    }
}

/// Executes a `ZEP-Canon` encoded [`ExecDagRequest`] with mandatory per-step `BLAKE3` schema pins.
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
    if handle.is_null() || (req_len > 0 && req_ptr.is_null()) {
        return ErrorCode::DecodeError as i32;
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
    let mut runner = h.dag.lock().unwrap();
    match runner.execute(&dag, h.worker.registry(), |cid, arg| {
        h.worker.execute(cid, arg)
    }) {
        Ok(res) => {
            let typed = TypedResultPayload {
                status: res.status,
                parts: vec![zep_wire::ContentPart::text(
                    String::from_utf8_lossy(&res.body).into_owned(),
                )],
            };
            write_owned_buf(typed.encode_canon(), out_ptr, out_len)
        }
        Err((code, msg)) => {
            let err = TypedResultPayload {
                status: code as u32,
                parts: vec![zep_wire::ContentPart::text(msg)],
            };
            let _ = write_owned_buf(err.encode_canon(), out_ptr, out_len);
            code as i32
        }
    }
}

/// Frees a byte buffer allocated by any `zep_worker_*` C-ABI call.
///
/// # Safety
/// `(ptr, len)` must have been returned by `zep_worker_*` and not freed previously.
#[no_mangle]
pub unsafe extern "C" fn zep_buffer_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            drop(Vec::from_raw_parts(ptr, len, len));
        }
    }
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
