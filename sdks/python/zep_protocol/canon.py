"""Pure-Python ZEP v7.0.1 wire header (CRC32C) and ZEP-Canon binary codecs."""

from __future__ import annotations

import json
import struct
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from enum import IntEnum
from typing import List

MAGIC = b"ZEP\x00"
ZEP_VERSION = 0x01
HEADER_SIZE = 32
MAX_FRAME_PAYLOAD = 16 * 1024 * 1024
MAX_CONTENT_PARTS = 64
MAX_CAP_INDEX_ENTRIES = 4_096
MAX_CAP_INDEX_PAGE = 4_096
MAX_DAG_STEPS = 64
SLAB_DESCRIPTOR_LEN = 40
MAX_HTTP_DISCOVERY_BYTES = 1024 * 1024


class Flags:
    E2EE = 0x01
    COMPRESSED_ZSTD = 0x02
    END_STREAM = 0x04
    PRIORITY_HIGH = 0x08
    BATCH_DAG = 0x10
    SLAB = 0x20
    CODEC_CANON = 0x40
    TYPED_RESULT = 0x80


class Opcode(IntEnum):
    HELLO = 0x01
    AUTH = 0x02
    CAP_INDEX = 0x03
    CAP_SCHEMA = 0x04
    EXEC = 0x05
    EXEC_DAG = 0x06
    DATA = 0x07
    RESULT = 0x08
    CANCEL = 0x09
    WINDOW_UPDATE = 0x0A
    HEARTBEAT = 0x0B
    RESUME = 0x0C
    ERROR = 0x0D
    CLOSE = 0x0E
    PROGRESS = 0x0F
    SUBSCRIBE = 0x10
    EVENT = 0x11
    APPROVAL_REQ = 0x12
    APPROVAL_RESP = 0x13


class Lane(IntEnum):
    CONTROL = 0
    INTERACTIVE = 1
    TOOL_CALL = 2
    BULK_STREAM = 3


class ErrorCode(IntEnum):
    INVALID_MAGIC = 1
    UNSUPPORTED_VERSION = 2
    INVALID_OPCODE = 3
    INVALID_LANE = 4
    BAD_CRC = 5
    PAYLOAD_TOO_LARGE = 6
    INVALID_STATE = 7
    AUTH_DENIED = 8
    SCHEMA_DRIFT = 9
    CAP_NOT_FOUND = 10
    EXEC_FAILED = 11
    DECODE_ERROR = 12
    FLOW_CONTROL_VIOLATION = 13
    CRYPTO_ERROR = 14
    REPLAY_DETECTED = 15
    TOKEN_EXPIRED = 16
    SCOPE_DENIED = 17
    LEASE_EXPIRED = 18
    JOB_NOT_FOUND = 19
    APPROVAL_DENIED = 20
    APPROVAL_REQUIRED = 21


class MediaType(IntEnum):
    UTF8_TEXT = 1
    JSON = 2
    IMAGE_PNG = 3
    IMAGE_JPEG = 4
    IMAGE_WEBP = 5
    PDF = 6
    AUDIO_WAV = 7
    OCTET_STREAM = 8
    ARROW_IPC = 9
    MARKDOWN_SKILL = 10


class ZepWireError(ValueError):
    def __init__(self, code: ErrorCode, detail: str = "") -> None:
        self.code = code
        super().__init__(f"ZEP wire error {code.name} ({int(code)}): {detail}".rstrip(": "))


# Castagnoli CRC32C lookup table (reflected polynomial 0x82F63B78).
def _build_crc32c_table() -> List[int]:
    poly = 0x82F63B78
    table: List[int] = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
        table.append(crc)
    return table


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    table = _CRC32C_TABLE
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


@dataclass(frozen=True)
class FrameHeader:
    opcode: Opcode
    flags: int
    lane: Lane
    stream_id: int
    payload_len: int
    seq: int
    epoch: int
    version: int = ZEP_VERSION

    def encode(self) -> bytes:
        prefix = struct.pack(
            "<4sBBBBIIQI",
            MAGIC,
            self.version,
            int(self.opcode),
            self.flags & 0xFF,
            int(self.lane),
            self.stream_id,
            self.payload_len,
            self.seq,
            self.epoch,
        )
        return prefix + struct.pack("<I", crc32c(prefix))

    @classmethod
    def decode(cls, buf: bytes, max_payload: int = MAX_FRAME_PAYLOAD) -> "FrameHeader":
        if len(buf) < HEADER_SIZE:
            raise ZepWireError(ErrorCode.DECODE_ERROR, "short header")
        raw = buf[:HEADER_SIZE]
        if raw[:4] != MAGIC:
            raise ZepWireError(ErrorCode.INVALID_MAGIC)
        expected_crc = struct.unpack_from("<I", raw, 28)[0]
        if crc32c(raw[:28]) != expected_crc:
            raise ZepWireError(ErrorCode.BAD_CRC)
        version, op_raw, flags_val, lane_raw, stream_id, payload_len, seq, epoch = (
            struct.unpack_from("<BBBBIIQI", raw, 4)
        )
        if version != ZEP_VERSION:
            raise ZepWireError(ErrorCode.UNSUPPORTED_VERSION)
        try:
            opcode = Opcode(op_raw)
        except ValueError as exc:
            raise ZepWireError(ErrorCode.INVALID_OPCODE) from exc
        try:
            lane = Lane(lane_raw)
        except ValueError as exc:
            raise ZepWireError(ErrorCode.INVALID_LANE) from exc
        if payload_len > max_payload:
            raise ZepWireError(ErrorCode.PAYLOAD_TOO_LARGE)
        if (flags_val & Flags.SLAB) and (
            (flags_val & Flags.E2EE) or (flags_val & Flags.COMPRESSED_ZSTD)
        ):
            raise ZepWireError(ErrorCode.DECODE_ERROR, "conflicting SLAB flags")
        return cls(
            opcode=opcode,
            flags=flags_val,
            lane=lane,
            stream_id=stream_id,
            payload_len=payload_len,
            seq=seq,
            epoch=epoch,
            version=version,
        )


class _CanonReader:
    def __init__(self, buf: bytes) -> None:
        self._buf = buf
        self._pos = 0

    def take(self, n: int) -> bytes:
        end = self._pos + n
        if end > len(self._buf):
            raise ZepWireError(ErrorCode.DECODE_ERROR, "unexpected EOF")
        chunk = self._buf[self._pos : end]
        self._pos = end
        return chunk

    def read_u8(self) -> int:
        return self.take(1)[0]

    def read_u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def read_u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def read_u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def read_u128(self) -> int:
        return int.from_bytes(self.take(16), "little", signed=False)

    def read_hash(self) -> bytes:
        return self.take(32)

    def read_str(self) -> str:
        n = self.read_u16()
        raw = self.take(n)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ZepWireError(ErrorCode.DECODE_ERROR, "invalid UTF-8") from exc

    def read_bytes(self) -> bytes:
        n = self.read_u32()
        return self.take(n)

    def finish(self) -> None:
        if self._pos != len(self._buf):
            raise ZepWireError(ErrorCode.DECODE_ERROR, "trailing bytes")


def _push_str(out: bytearray, s: str) -> None:
    b = s.encode("utf-8")
    if len(b) > 0xFFFF:
        # q03: reject rather than silently truncating a UTF-8 string (which could change a
        # resource URI or split a codepoint). Peers must paginate instead.
        raise ZepWireError(
            ErrorCode.PAYLOAD_TOO_LARGE,
            f"string is {len(b)} UTF-8 bytes; ZEP-Canon limit is 65535",
        )
    out += struct.pack("<H", len(b))
    out += b


def _push_bytes(out: bytearray, b: bytes) -> None:
    out += struct.pack("<I", len(b))
    out += b


@dataclass(frozen=True)
class CapIndexEntry:
    cap_id: int
    name: str
    tags: str
    schema_blake3: bytes


@dataclass(frozen=True)
class CapIndexQuery:
    """Optional CAP_INDEX request: offset cursor + case-insensitive name/tags filter."""

    offset: int
    limit: int
    filter: str = ""

    def effective_limit(self) -> int:
        limit = 256 if self.limit == 0 else self.limit
        return min(limit, MAX_CAP_INDEX_PAGE)

    def encode_canon(self) -> bytes:
        if self.limit > MAX_CAP_INDEX_PAGE:
            raise ZepWireError(ErrorCode.PAYLOAD_TOO_LARGE, "CAP_INDEX limit too large")
        out = bytearray(struct.pack("<II", self.offset, self.limit))
        _push_str(out, self.filter)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "CapIndexQuery":
        r = _CanonReader(buf)
        offset = r.read_u32()
        limit = r.read_u32()
        if limit > MAX_CAP_INDEX_PAGE:
            raise ZepWireError(ErrorCode.DECODE_ERROR, "CAP_INDEX limit too large")
        filter_text = r.read_str()
        r.finish()
        return cls(offset, limit, filter_text)


@dataclass(frozen=True)
class CapIndexPayload:
    entries: List[CapIndexEntry]

    def encode_canon(self) -> bytes:
        out = bytearray(struct.pack("<I", len(self.entries)))
        for e in self.entries:
            if len(e.schema_blake3) != 32:
                raise ValueError("schema_blake3 must be 32 bytes")
            out += struct.pack("<I", e.cap_id)
            out += e.schema_blake3
            _push_str(out, e.name)
            _push_str(out, e.tags)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "CapIndexPayload":
        r = _CanonReader(buf)
        count = r.read_u32()
        if count > MAX_CAP_INDEX_ENTRIES:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        entries = []
        for _ in range(count):
            cap_id = r.read_u32()
            schema_blake3 = r.read_hash()
            name = r.read_str()
            tags = r.read_str()
            entries.append(CapIndexEntry(cap_id, name, tags, schema_blake3))
        r.finish()
        return cls(entries=entries)


@dataclass(frozen=True)
class CapSchemaResponse:
    cap_id: int
    schema_blake3: bytes
    schema_bytes: bytes

    def encode_canon(self) -> bytes:
        if len(self.schema_blake3) != 32:
            raise ValueError("schema_blake3 must be 32 bytes")
        out = bytearray(struct.pack("<I", self.cap_id))
        out += self.schema_blake3
        _push_bytes(out, self.schema_bytes)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "CapSchemaResponse":
        r = _CanonReader(buf)
        cap_id = r.read_u32()
        schema_blake3 = r.read_hash()
        schema_bytes = r.read_bytes()
        r.finish()
        return cls(cap_id, schema_blake3, schema_bytes)


@dataclass(frozen=True)
class ExecRequest:
    cap_id: int
    schema_blake3: bytes
    idempotency_key: int
    arg: bytes

    def encode_canon(self) -> bytes:
        if len(self.schema_blake3) != 32:
            raise ValueError("schema_blake3 must be 32 bytes")
        out = bytearray(struct.pack("<I", self.cap_id))
        out += self.schema_blake3
        out += self.idempotency_key.to_bytes(16, "little", signed=False)
        _push_bytes(out, self.arg)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "ExecRequest":
        r = _CanonReader(buf)
        cap_id = r.read_u32()
        schema_blake3 = r.read_hash()
        idempotency_key = r.read_u128()
        arg = r.read_bytes()
        r.finish()
        return cls(cap_id, schema_blake3, idempotency_key, arg)


@dataclass(frozen=True)
class DagStep:
    cap_id: int
    schema_blake3: bytes
    arg: bytes


@dataclass(frozen=True)
class ExecDagRequest:
    idempotency_key: int
    steps: List[DagStep]

    def encode_canon(self) -> bytes:
        out = bytearray(self.idempotency_key.to_bytes(16, "little", signed=False))
        out += struct.pack("<I", len(self.steps))
        for s in self.steps:
            if len(s.schema_blake3) != 32:
                raise ValueError("schema_blake3 must be 32 bytes")
            out += struct.pack("<I", s.cap_id)
            out += s.schema_blake3
            _push_bytes(out, s.arg)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "ExecDagRequest":
        r = _CanonReader(buf)
        idem = r.read_u128()
        count = r.read_u32()
        if count > MAX_DAG_STEPS:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        steps = []
        for _ in range(count):
            cap_id = r.read_u32()
            schema_blake3 = r.read_hash()
            arg = r.read_bytes()
            steps.append(DagStep(cap_id, schema_blake3, arg))
        r.finish()
        return cls(idem, steps)


@dataclass(frozen=True)
class ResultPayload:
    status: int
    body: bytes

    def encode_canon(self) -> bytes:
        out = bytearray(struct.pack("<I", self.status))
        _push_bytes(out, self.body)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "ResultPayload":
        r = _CanonReader(buf)
        status = r.read_u32()
        body = r.read_bytes()
        r.finish()
        return cls(status, body)


@dataclass(frozen=True)
class ContentPart:
    media_type: MediaType
    is_slab: bool
    data: bytes
    is_untrusted: bool = False

    def text(self) -> str:
        return self.data.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class TypedResultPayload:
    status: int
    parts: List[ContentPart]

    def encode_canon(self) -> bytes:
        out = bytearray(struct.pack("<IH", self.status, len(self.parts)))
        for p in self.parts:
            out += struct.pack(
                "<HBB",
                int(p.media_type),
                1 if p.is_slab else 0,
                1 if p.is_untrusted else 0,
            )
            _push_bytes(out, p.data)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "TypedResultPayload":
        r = _CanonReader(buf)
        status = r.read_u32()
        count = r.read_u16()
        if count > MAX_CONTENT_PARTS:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        parts = []
        for _ in range(count):
            try:
                mt = MediaType(r.read_u16())
            except ValueError as exc:
                raise ZepWireError(ErrorCode.DECODE_ERROR) from exc
            slab_flag = r.read_u8()
            if slab_flag > 1:
                raise ZepWireError(ErrorCode.DECODE_ERROR)
            reserved = r.read_u8()
            if reserved > 1:
                raise ZepWireError(ErrorCode.DECODE_ERROR, "invalid taint flag byte")
            data = r.read_bytes()
            if slab_flag == 1 and len(data) != SLAB_DESCRIPTOR_LEN:
                raise ZepWireError(ErrorCode.DECODE_ERROR)
            parts.append(ContentPart(mt, slab_flag == 1, data, reserved == 1))
        r.finish()
        return cls(status, parts)


@dataclass(frozen=True)
class ProgressPayload:
    stream_id: int
    completed: int
    total: int
    stage: str

    def encode_canon(self) -> bytes:
        out = bytearray(struct.pack("<IQQ", self.stream_id, self.completed, self.total))
        _push_str(out, self.stage)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "ProgressPayload":
        r = _CanonReader(buf)
        stream_id = r.read_u32()
        completed = r.read_u64()
        total = r.read_u64()
        stage = r.read_str()
        r.finish()
        return cls(stream_id, completed, total, stage)


@dataclass(frozen=True)
class SubscribePayload:
    sub_id: int
    unsubscribe: bool
    uri: str

    def encode_canon(self) -> bytes:
        out = bytearray(struct.pack("<IB", self.sub_id, 1 if self.unsubscribe else 0))
        _push_str(out, self.uri)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "SubscribePayload":
        r = _CanonReader(buf)
        sub_id = r.read_u32()
        unsub = r.read_u8()
        if unsub > 1:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        uri = r.read_str()
        r.finish()
        return cls(sub_id, unsub == 1, uri)


@dataclass(frozen=True)
class EventPayload:
    sub_id: int
    revision: int
    media_type: MediaType
    uri: str
    data: bytes

    def encode_canon(self) -> bytes:
        out = bytearray(struct.pack("<IQH", self.sub_id, self.revision, int(self.media_type)))
        _push_str(out, self.uri)
        _push_bytes(out, self.data)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "EventPayload":
        r = _CanonReader(buf)
        sub_id = r.read_u32()
        revision = r.read_u64()
        try:
            mt = MediaType(r.read_u16())
        except ValueError as exc:
            raise ZepWireError(ErrorCode.DECODE_ERROR) from exc
        uri = r.read_str()
        data = r.read_bytes()
        r.finish()
        return cls(sub_id, revision, mt, uri, data)


@dataclass(frozen=True)
class ApprovalReqPayload:
    approval_id: int
    cap_id: int
    args_blake3: bytes
    summary: str

    def encode_canon(self) -> bytes:
        if len(self.args_blake3) != 32:
            raise ValueError("args_blake3 must be 32 bytes")
        out = bytearray(struct.pack("<QI", self.approval_id, self.cap_id))
        out += self.args_blake3
        _push_str(out, self.summary)
        return bytes(out)

    @classmethod
    def decode_canon(cls, buf: bytes) -> "ApprovalReqPayload":
        r = _CanonReader(buf)
        approval_id = r.read_u64()
        cap_id = r.read_u32()
        args_blake3 = r.read_hash()
        summary = r.read_str()
        r.finish()
        return cls(approval_id, cap_id, args_blake3, summary)


@dataclass(frozen=True)
class ApprovalRespPayload:
    approval_id: int
    approved: bool
    expires_at_unix: int
    approver_pubkey: bytes
    signature: bytes

    ENCODED_LEN = 113

    def encode_canon(self) -> bytes:
        if len(self.approver_pubkey) != 32 or len(self.signature) != 64:
            raise ValueError("invalid pubkey or signature length")
        return (
            struct.pack("<QBQ", self.approval_id, 1 if self.approved else 0, self.expires_at_unix)
            + self.approver_pubkey
            + self.signature
        )

    @classmethod
    def decode_canon(cls, buf: bytes) -> "ApprovalRespPayload":
        if len(buf) != cls.ENCODED_LEN:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        approval_id, approved_b, expires = struct.unpack_from("<QBQ", buf, 0)
        if approved_b > 1:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        return cls(approval_id, approved_b == 1, expires, buf[17:49], buf[49:113])


@dataclass(frozen=True)
class ErrorPayload:
    code: ErrorCode
    message: str

    def encode(self) -> bytes:
        out = bytearray(struct.pack("<H", int(self.code)))
        _push_str(out, self.message)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "ErrorPayload":
        r = _CanonReader(buf)
        raw_code = r.read_u16()
        try:
            code = ErrorCode(raw_code)
        except ValueError as exc:
            raise ZepWireError(ErrorCode.DECODE_ERROR, "unknown error code") from exc
        msg = r.read_str()
        r.finish()
        return cls(code, msg)


@dataclass(frozen=True)
class WindowUpdatePayload:
    stream_id: int
    credit_delta: int

    def encode(self) -> bytes:
        return struct.pack("<II", self.stream_id, self.credit_delta)

    @classmethod
    def decode(cls, buf: bytes) -> "WindowUpdatePayload":
        if len(buf) != 8:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        sid, delta = struct.unpack_from("<II", buf, 0)
        return cls(sid, delta)


@dataclass(frozen=True)
class ResumePayload:
    job_id: int
    byte_offset: int

    def encode(self) -> bytes:
        return struct.pack("<QQ", self.job_id, self.byte_offset)

    @classmethod
    def decode(cls, buf: bytes) -> "ResumePayload":
        if len(buf) != 16:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        jid, off = struct.unpack_from("<QQ", buf, 0)
        return cls(jid, off)


@dataclass(frozen=True)
class SlabDescriptor:
    length: int
    blake3: bytes

    def encode(self) -> bytes:
        if len(self.blake3) != 32:
            raise ValueError("blake3 must be 32 bytes")
        return struct.pack("<Q", self.length) + self.blake3

    @classmethod
    def decode(cls, buf: bytes) -> "SlabDescriptor":
        if len(buf) != SLAB_DESCRIPTOR_LEN:
            raise ZepWireError(ErrorCode.DECODE_ERROR)
        length = struct.unpack_from("<Q", buf, 0)[0]
        return cls(length, buf[8:40])


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"unsupported or invalid HTTP URL scheme: {url!r}")
    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirects are disabled for ZEP discovery/token endpoints (got {code} -> {newurl})",
            headers,
            fp,
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _read_bounded_json(req_or_url, timeout: float) -> dict:
    with _NO_REDIRECT_OPENER.open(req_or_url, timeout=timeout) as resp:
        raw = resp.read(MAX_HTTP_DISCOVERY_BYTES + 1)
        if len(raw) > MAX_HTTP_DISCOVERY_BYTES:
            raise ValueError("HTTP response exceeded 1 MiB safety limit")
        return json.loads(raw.decode("utf-8"))


def discover_well_known(base_url: str, timeout: float = 5.0) -> dict:
    """Fetches `/.well-known/zep.json` from a running `zepd` HTTP discovery endpoint."""
    url = _validate_http_url(base_url.rstrip("/"))
    if not url.endswith("/.well-known/zep.json"):
        url = f"{url}/.well-known/zep.json"
    return _read_bounded_json(url, timeout=timeout)


def exchange_token(
    base_url: str,
    credential: str,
    subject_pubkey_hex: str,
    requested_caps: List[int],
    ttl_secs: int = 300,
    grant_type: str = "owner_grant",
    timeout: float = 5.0,
) -> dict:
    """Exchanges an owner/OAuth credential at `POST /zep/token` for an Ed25519 `zep-cap` token."""
    url = _validate_http_url(base_url.rstrip("/"))
    if not url.endswith("/zep/token"):
        url = f"{url}/zep/token"
    body = json.dumps(
        {
            "grant_type": grant_type,
            "credential": credential,
            "subject_pubkey_hex": subject_pubkey_hex,
            "requested_caps": requested_caps,
            "requested_prefixes": [],
            "ttl_secs": ttl_secs,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    return _read_bounded_json(req, timeout=timeout)


def _jcs_encode(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise ValueError("JCS helper rejects floating-point schema numbers")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_jcs_encode(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value, key=lambda k: k.encode("utf-16-be")):
            if not isinstance(key, str):
                raise ValueError("JCS object keys must be strings")
            parts.append(
                json.dumps(key, ensure_ascii=False) + ":" + _jcs_encode(value[key])
            )
        return "{" + ",".join(parts) + "}"
    raise ValueError(f"unsupported JSON type: {type(value)!r}")


def canonicalize_json_bytes(raw: bytes) -> bytes:
    """RFC 8785 (JCS) canonical bytes for a capability-schema JSON document.

    Supports integers, strings, arrays, objects, booleans and null. Floating-point numbers are
    rejected because the registry's capability schemas use integer constraints; the Rust
    producer uses a full RFC 8785 implementation.
    """

    def _no_float(text: str) -> None:
        raise ValueError(f"JCS helper rejects float {text!r}")

    value = json.loads(raw.decode("utf-8"), parse_float=_no_float)
    return _jcs_encode(value).encode("utf-8")
