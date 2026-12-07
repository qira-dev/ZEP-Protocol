"""ctypes bindings for native `libzep` (`crates/zep-ffi`)."""

from __future__ import annotations

import ctypes
import os
import sys
import threading
from pathlib import Path
from typing import List, Optional, Tuple, Union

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

        lib.zep_generate_keypair.restype = ctypes.c_int32
        lib.zep_generate_keypair.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]

        lib.zep_client_connect.restype = ctypes.c_void_p
        lib.zep_client_connect.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]

        lib.zep_client_free.restype = None
        lib.zep_client_free.argtypes = [ctypes.c_void_p]

        lib.zep_client_heartbeat.restype = ctypes.c_int32
        lib.zep_client_heartbeat.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.zep_client_cap_index_canon.restype = ctypes.c_int32
        lib.zep_client_cap_index_canon.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.zep_client_exec_canon.restype = ctypes.c_int32
        lib.zep_client_exec_canon.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.zep_client_exec_dag_canon.restype = ctypes.c_int32
        lib.zep_client_exec_dag_canon.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]

    def abi_version(self) -> int:
        return int(self._lib.zep_abi_version())

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Generates a CSPRNG Ed25519 keypair as `(secret_32, public_32)`."""
        sec = ctypes.create_string_buffer(32)
        pub = ctypes.create_string_buffer(32)
        rc = self._lib.zep_generate_keypair(sec, pub)
        if rc != 0:
            raise ZepFfiError(rc)
        return (sec.raw, pub.raw)

    def blake3(self, data: Union[bytes, bytearray, memoryview]) -> bytes:
        raw = bytes(data)
        out = ctypes.create_string_buffer(32)
        rc = self._lib.zep_blake3_hash(raw, len(raw), out)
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
    """Thread-safe, context-managed native Rust ZEP worker accessed directly through `libzep`."""

    def __init__(self, root_dir: str, lib_path: Optional[str] = None) -> None:
        resolved = find_libzep(lib_path)
        if resolved is None:
            raise FileNotFoundError(
                "libzep shared library not found; build with `cargo build --release -p zep-ffi`"
            )
        self._lock = threading.Lock()
        self._idem_seq = 0
        self.lib = ZepLib(resolved)
        root_bytes = root_dir.encode("utf-8")
        handle = self.lib._lib.zep_worker_new(root_bytes, len(root_bytes))
        if not handle:
            raise ZepFfiError(int(ErrorCode.EXEC_FAILED), "failed to initialize ZepWorkerHandle")
        self._handle = handle

    def __copy__(self):
        raise TypeError("ZepNativeWorker cannot be copied (owns native handle)")

    def __deepcopy__(self, memo):
        raise TypeError("ZepNativeWorker cannot be deep-copied (owns native handle)")

    def _next_idem(self, explicit: Optional[int]) -> int:
        if explicit is not None:
            return explicit
        self._idem_seq += 1
        return self._idem_seq

    def close(self) -> None:
        lock = getattr(self, "_lock", None)
        if lock is None:
            return
        with lock:
            handle = getattr(self, "_handle", None)
            if handle:
                self._handle = None
                self.lib._lib.zep_worker_free(handle)

    def __enter__(self) -> "ZepNativeWorker":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def cap_index(self) -> CapIndexPayload:
        with self._lock:
            if not self._handle:
                raise ZepFfiError(int(ErrorCode.INVALID_STATE), "worker handle is closed")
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
        arg: Union[bytes, bytearray, memoryview] = b"",
        idempotency_key: Optional[int] = None,
    ) -> TypedResultPayload:
        arg_bytes = bytes(arg)
        with self._lock:
            if not self._handle:
                raise ZepFfiError(int(ErrorCode.INVALID_STATE), "worker handle is closed")
            idem = self._next_idem(idempotency_key)
            req = ExecRequest(cap_id, bytes(schema_blake3), idem, arg_bytes).encode_canon()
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
        idempotency_key: Optional[int] = None,
    ) -> TypedResultPayload:
        with self._lock:
            if not self._handle:
                raise ZepFfiError(int(ErrorCode.INVALID_STATE), "worker handle is closed")
            idem = self._next_idem(idempotency_key)
            req = ExecDagRequest(idem, steps).encode_canon()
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


class ZepRemoteClient:
    """Thread-safe, context-managed authenticated remote ZEP v4 client via `libzep`.

    Speaks `Noise_IK` E2EE + `ZPOP` Ed25519 Proof-of-Possession + `ZEP-Canon` over
    `zep+quic://`, `zep+wss://`, and (Linux) `zep+shm://`.
    """

    def __init__(
        self,
        uri: str,
        noise_static_pubkey: Union[bytes, bytearray, str],
        holder_secret_key: Union[bytes, bytearray, str],
        token: Union[bytes, bytearray, str],
        cert_der: Optional[Union[bytes, bytearray]] = None,
        lib_path: Optional[str] = None,
    ) -> None:
        resolved = find_libzep(lib_path)
        if resolved is None:
            raise FileNotFoundError(
                "libzep shared library not found; build with `cargo build --release -p zep-ffi`"
            )
        noise_pub = (
            bytes.fromhex(noise_static_pubkey)
            if isinstance(noise_static_pubkey, str)
            else bytes(noise_static_pubkey)
        )
        holder_sec = (
            bytes.fromhex(holder_secret_key)
            if isinstance(holder_secret_key, str)
            else bytes(holder_secret_key)
        )
        tok_bytes = bytes.fromhex(token) if isinstance(token, str) else bytes(token)
        if len(noise_pub) != 32:
            raise ValueError("noise_static_pubkey must be exactly 32 bytes (or 64 hex chars)")
        if len(holder_sec) != 32:
            raise ValueError("holder_secret_key must be exactly 32 bytes (or 64 hex chars)")
        if not tok_bytes:
            raise ValueError("token must not be empty")

        self._lock = threading.Lock()
        self._idem_seq = 0
        self.lib = ZepLib(resolved)

        uri_bytes = uri.encode("utf-8")
        cert_bytes = bytes(cert_der) if cert_der else None
        handle = self.lib._lib.zep_client_connect(
            uri_bytes,
            len(uri_bytes),
            noise_pub,
            holder_sec,
            tok_bytes,
            len(tok_bytes),
            cert_bytes,
            len(cert_bytes) if cert_bytes else 0,
        )
        if not handle:
            raise ZepFfiError(
                int(ErrorCode.AUTH_DENIED), f"failed to connect remote ZEP client to {uri}"
            )
        self._handle = handle

    def __copy__(self):
        raise TypeError("ZepRemoteClient cannot be copied (owns native handle)")

    def __deepcopy__(self, memo):
        raise TypeError("ZepRemoteClient cannot be deep-copied (owns native handle)")

    def _next_idem(self, explicit: Optional[int]) -> int:
        if explicit is not None:
            return explicit
        self._idem_seq += 1
        return self._idem_seq

    def close(self) -> None:
        lock = getattr(self, "_lock", None)
        if lock is None:
            return
        with lock:
            handle = getattr(self, "_handle", None)
            if handle:
                self._handle = None
                self.lib._lib.zep_client_free(handle)

    def __enter__(self) -> "ZepRemoteClient":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def heartbeat(self, data: Union[bytes, bytearray, memoryview] = b"ping") -> bytes:
        raw_in = bytes(data)
        with self._lock:
            if not self._handle:
                raise ZepFfiError(int(ErrorCode.INVALID_STATE), "remote client is closed")
            out_ptr = ctypes.POINTER(ctypes.c_uint8)()
            out_len = ctypes.c_size_t(0)
            rc = self.lib._lib.zep_client_heartbeat(
                self._handle, raw_in, len(raw_in), ctypes.byref(out_ptr), ctypes.byref(out_len)
            )
            raw = self.lib.read_and_free(out_ptr, out_len.value)
        if rc != 0:
            raise ZepFfiError(rc)
        return raw

    def cap_index(self) -> CapIndexPayload:
        with self._lock:
            if not self._handle:
                raise ZepFfiError(int(ErrorCode.INVALID_STATE), "remote client is closed")
            out_ptr = ctypes.POINTER(ctypes.c_uint8)()
            out_len = ctypes.c_size_t(0)
            rc = self.lib._lib.zep_client_cap_index_canon(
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
        arg: Union[bytes, bytearray, memoryview] = b"",
        idempotency_key: Optional[int] = None,
    ) -> TypedResultPayload:
        arg_bytes = bytes(arg)
        with self._lock:
            if not self._handle:
                raise ZepFfiError(int(ErrorCode.INVALID_STATE), "remote client is closed")
            idem = self._next_idem(idempotency_key)
            req = ExecRequest(cap_id, bytes(schema_blake3), idem, arg_bytes).encode_canon()
            out_ptr = ctypes.POINTER(ctypes.c_uint8)()
            out_len = ctypes.c_size_t(0)
            rc = self.lib._lib.zep_client_exec_canon(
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
        idempotency_key: Optional[int] = None,
    ) -> TypedResultPayload:
        with self._lock:
            if not self._handle:
                raise ZepFfiError(int(ErrorCode.INVALID_STATE), "remote client is closed")
            idem = self._next_idem(idempotency_key)
            req = ExecDagRequest(idem, steps).encode_canon()
            out_ptr = ctypes.POINTER(ctypes.c_uint8)()
            out_len = ctypes.c_size_t(0)
            rc = self.lib._lib.zep_client_exec_dag_canon(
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
