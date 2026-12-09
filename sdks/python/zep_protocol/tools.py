"""Ergonomic `@zep_tool` decorator and local tool registry for ZEP Python SDK."""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .canon import canonicalize_json_bytes

# Pure-Python BLAKE3 (official spec) fallback when libzep FFI is not loaded.
_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _g(state: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _compress(cv: List[int], block_words: List[int], counter: int, block_len: int, flags: int) -> List[int]:
    state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _IV[0], _IV[1], _IV[2], _IV[3],
        counter & _MASK32, (counter >> 32) & _MASK32, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        _g(state, 0, 4, 8, 12, m[0], m[1])
        _g(state, 1, 5, 9, 13, m[2], m[3])
        _g(state, 2, 6, 10, 14, m[4], m[5])
        _g(state, 3, 7, 11, 15, m[6], m[7])
        _g(state, 0, 5, 10, 15, m[8], m[9])
        _g(state, 1, 6, 11, 12, m[10], m[11])
        _g(state, 2, 7, 8, 13, m[12], m[13])
        _g(state, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _pure_blake3(data: bytes) -> bytes:
    """Computes the standard 32-byte BLAKE3 digest in pure Python."""
    cv_stack: List[List[int]] = []
    pos = 0
    total = len(data)
    chunk_counter = 0

    def push_cv(cv: List[int], total_chunks: int) -> None:
        while total_chunks & 1 == 0:
            left = cv_stack.pop()
            block = left + cv
            cv = _compress(list(_IV), block, 0, 64, _PARENT)[:8]
            total_chunks >>= 1
        cv_stack.append(cv)

    while True:
        chunk = data[pos : pos + 1024]
        pos += len(chunk)
        is_last_chunk = pos >= total
        cv = list(_IV)
        if not chunk:
            words = [0] * 16
            flags = _CHUNK_START | _CHUNK_END | (_ROOT if not cv_stack else 0)
            out = _compress(cv, words, chunk_counter, 0, flags)
            return struct.pack("<8I", *out[:8])
        blocks = [chunk[i : i + 64] for i in range(0, len(chunk), 64)]
        for bi, blk in enumerate(blocks):
            padded = blk + b"\x00" * (64 - len(blk))
            words = list(struct.unpack("<16I", padded))
            flags = 0
            if bi == 0:
                flags |= _CHUNK_START
            if bi == len(blocks) - 1:
                flags |= _CHUNK_END
                if is_last_chunk and not cv_stack:
                    flags |= _ROOT
                    out = _compress(cv, words, chunk_counter, len(blk), flags)
                    return struct.pack("<8I", *out[:8])
            cv = _compress(cv, words, chunk_counter, len(blk), flags)[:8]
        chunk_counter += 1
        if is_last_chunk:
            while len(cv_stack) > 1:
                left = cv_stack.pop()
                cv = _compress(list(_IV), left + cv, 0, 64, _PARENT)[:8]
            left = cv_stack.pop()
            out = _compress(list(_IV), left + cv, 0, 64, _PARENT | _ROOT)
            return struct.pack("<8I", *out[:8])
        push_cv(cv, chunk_counter)


def _schema_blake3(canon_schema: bytes) -> bytes:
    try:
        from .ffi import ZepLib

        return ZepLib().blake3(canon_schema)
    except Exception:
        return _pure_blake3(canon_schema)


@dataclass(frozen=True)
class ZepToolMeta:
    """Metadata attached to functions decorated with `@zep_tool`."""

    cap_id: int
    name: str
    tags: str
    schema_json: bytes
    schema_blake3: bytes


def zep_tool(
    cap_id: int,
    name: Optional[str] = None,
    *,
    tags: str = "",
    schema: Optional[Dict[str, Any]] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator marking a Python function as a ZEP capability with canonical JCS schema
    and BLAKE3 schema hash pinning (`schema_blake3`)."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        tool_name = name or fn.__name__
        raw_schema = schema if schema is not None else {"type": "object", "properties": {}}
        raw_bytes = (
            raw_schema
            if isinstance(raw_schema, (bytes, bytearray))
            else json.dumps(raw_schema).encode("utf-8")
        )
        canon_schema = canonicalize_json_bytes(raw_bytes)
        digest = _schema_blake3(canon_schema)
        meta = ZepToolMeta(
            cap_id=int(cap_id),
            name=tool_name,
            tags=tags,
            schema_json=canon_schema,
            schema_blake3=digest,
        )
        setattr(fn, "zep_meta", meta)
        return fn

    return decorator


class ZepToolRegistry:
    """In-process registry for functions decorated with `@zep_tool`."""

    def __init__(self) -> None:
        self._tools: Dict[int, Callable[..., Any]] = {}

    def register(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        meta: Optional[ZepToolMeta] = getattr(fn, "zep_meta", None)
        if meta is None:
            raise ValueError("function must be decorated with @zep_tool")
        self._tools[meta.cap_id] = fn
        return fn

    def get(self, cap_id: int) -> Optional[Callable[..., Any]]:
        return self._tools.get(cap_id)

    def invoke(self, cap_id: int, *args: Any, **kwargs: Any) -> Any:
        fn = self._tools.get(cap_id)
        if fn is None:
            raise KeyError(f"unknown ZEP tool cap_id={cap_id}")
        return fn(*args, **kwargs)
