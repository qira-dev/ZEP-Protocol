"""ctypes bindings for native `libzep` (`crates/zep-ffi`)."""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path
from typing import List, Optional

from .canon import (
    CapIndexPayload,
    DagStep,
    ErrorCode,
    ExecDagRequest,
    ExecRequest,
    TypedResultPayload,
)


class ZepFfiError(RuntimeError):
    def __init__(self, code: int, message: str = "") -> None:
        self.code = code
        try:
            name = ErrorCode(code).name
        except ValueError:
            name = f"CODE_{code}"
        super().__init__(f"libzep error {name} ({code}): {message}".rstrip(": "))


def _lib_filenames() -> List[str]:
    if sys.platform == "darwin":
        return ["libzep.dylib"]
    if sys.platform in ("win32", "cygwin"):
        return ["zep.dll", "libzep.dll"]
    return ["libzep.so"]


def find_libzep(explicit_path: Optional[str] = None) -> Optional[Path]:
    if explicit_path:
        p = Path(explicit_path)
        return p if p.exists() else None
    env_p = os.environ.get("ZEP_LIB_PATH")
    if env_p and Path(env_p).exists():
        return Path(env_p)

    # Search relative to this repo's target/{release,debug}
    repo_root = Path(__file__).resolve().parents[3]
    for profile in ("release", "debug"):
        for fname in _lib_filenames():
            cand = repo_root / "target" / profile / fname
            if cand.exists():
                return cand
    return None


class ZepLib:
    def __init__(self, path: Path) -> None:
        self.path = path
        lib = ctypes.CDLL(str(path))
        self._lib = lib

        lib.zep_abi_version.restype = ctypes.c_uint32
        lib.zep_abi_version.argtypes = []

        lib.zep_blake3_hash.restype = ctypes.c_int32
        lib.zep_blake3_hash.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]

        lib.zep_frame_encode_header.restype = ctypes.c_int32
        lib.zep_frame_encode_header.argtypes = [
            ctypes.c_uint8,
            ctypes.c_uint8,
            ctypes.c_uint8,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_char_p,
        ]

        lib.zep_frame_decode_header.restype = ctypes.c_int32
        lib.zep_frame_decode_header.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint32),
        ]

        lib.zep_worker_new.restype = ctypes.c_void_p
        lib.zep_worker_new.argtypes = [ctypes.c_char_p, ctypes.c_size_t]

        lib.zep_worker_free.restype = None
        lib.zep_worker_free.argtypes = [ctypes.c_void_p]

        lib.zep_worker_cap_index_canon.restype = ctypes.c_int32
        lib.zep_worker_cap_index_canon.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.zep_worker_exec_canon.restype = ctypes.c_int32
        lib.zep_worker_exec_canon.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.zep_worker_exec_dag_canon.restype = ctypes.c_int32
        lib.zep_worker_exec_dag_canon.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.zep_buffer_free.restype = None
        lib.zep_buffer_free.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
        ]

    def abi_version(self) -> int:
        return int(self._lib.zep_abi_version())

    def blake3(self, data: bytes) -> bytes:
        out = ctypes.create_string_buffer(32)
        rc = self._lib.zep_blake3_hash(data, len(data), out)
        if rc != 0:
            raise ZepFfiError(rc)
        return out.raw

    def read_and_free(self, ptr: ctypes.POINTER(ctypes.c_uint8), length: int) -> bytes:
        if not ptr or length == 0:
            return b""
        try:
            return ctypes.string_at(ptr, length)
        finally:
            self._lib.zep_buffer_free(ptr, length)


class ZepNativeWorker:
    """Context-managed native Rust ZEP worker accessed directly through `libzep`."""

    def __init__(self, root_dir: str, lib_path: Optional[str] = None) -> None:
        resolved = find_libzep(lib_path)
        if resolved is None:
            raise FileNotFoundError(
                "libzep shared library not found; build with `cargo build --release -p zep-ffi`"
            )
        self.lib = ZepLib(resolved)
        root_bytes = root_dir.encode("utf-8")
        handle = self.lib._lib.zep_worker_new(root_bytes, len(root_bytes))
        if not handle:
            raise ZepFfiError(int(ErrorCode.EXEC_FAILED), "failed to initialize ZepWorkerHandle")
        self._handle = handle

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self.lib._lib.zep_worker_free(self._handle)
            self._handle = None

    def __enter__(self) -> "ZepNativeWorker":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def cap_index(self) -> CapIndexPayload:
        out_ptr = ctypes.POINTER(ctypes.c_uint8)()
        out_len = ctypes.c_size_t(0)
        rc = self.lib._lib.zep_worker_cap_index_canon(
            self._handle, ctypes.byref(out_ptr), ctypes.byref(out_len)
        )
        raw = self.lib.read_and_free(out_ptr, out_len.value)
        if rc != 0:
            raise ZepFfiError(rc)
        return CapIndexPayload.decode_canon(raw)

    def exec(
        self,
        cap_id: int,
        schema_blake3: bytes,
        arg: bytes = b"",
        idempotency_key: int = 1,
    ) -> TypedResultPayload:
        req = ExecRequest(cap_id, schema_blake3, idempotency_key, arg).encode_canon()
        out_ptr = ctypes.POINTER(ctypes.c_uint8)()
        out_len = ctypes.c_size_t(0)
        rc = self.lib._lib.zep_worker_exec_canon(
            self._handle, req, len(req), ctypes.byref(out_ptr), ctypes.byref(out_len)
        )
        raw = self.lib.read_and_free(out_ptr, out_len.value)
        if rc != 0:
            msg = ""
            if raw:
                try:
                    decoded = TypedResultPayload.decode_canon(raw)
                    if decoded.parts:
                        msg = decoded.parts[0].text()
                except Exception:
                    pass
            raise ZepFfiError(rc, msg)
        return TypedResultPayload.decode_canon(raw)

    def exec_dag(
        self,
        steps: List[DagStep],
        idempotency_key: int = 1,
    ) -> TypedResultPayload:
        req = ExecDagRequest(idempotency_key, steps).encode_canon()
        out_ptr = ctypes.POINTER(ctypes.c_uint8)()
        out_len = ctypes.c_size_t(0)
        rc = self.lib._lib.zep_worker_exec_dag_canon(
            self._handle, req, len(req), ctypes.byref(out_ptr), ctypes.byref(out_len)
        )
        raw = self.lib.read_and_free(out_ptr, out_len.value)
        if rc != 0:
            msg = ""
            if raw:
                try:
                    decoded = TypedResultPayload.decode_canon(raw)
                    if decoded.parts:
                        msg = decoded.parts[0].text()
                except Exception:
                    pass
            raise ZepFfiError(rc, msg)
        return TypedResultPayload.decode_canon(raw)
