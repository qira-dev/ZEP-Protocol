"""Ergonomic `@zep_tool` decorator and local tool registry for ZEP Python SDK."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from .canon import canonicalize_json_bytes


@dataclass(frozen=True)
class ZepToolMeta:
    """Metadata attached to functions decorated with `@zep_tool`."""

    cap_id: int
    name: str
    tags: str
    schema_json: bytes
    schema_sha256: bytes


def zep_tool(
    cap_id: int,
    name: Optional[str] = None,
    *,
    tags: str = "",
    schema: Optional[Dict[str, Any]] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator marking a Python function as a ZEP capability with canonical JCS schema."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        tool_name = name or fn.__name__
        raw_schema = schema if schema is not None else {"type": "object", "properties": {}}
        raw_bytes = (
            raw_schema
            if isinstance(raw_schema, (bytes, bytearray))
            else json.dumps(raw_schema).encode("utf-8")
        )
        canon_schema = canonicalize_json_bytes(raw_bytes)
        digest = hashlib.sha256(canon_schema).digest()
        meta = ZepToolMeta(
            cap_id=int(cap_id),
            name=tool_name,
            tags=tags,
            schema_json=canon_schema,
            schema_sha256=digest,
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
            raise KeyError(f"unknown ZEP cap_id: {cap_id}")
        return fn(*args, **kwargs)
