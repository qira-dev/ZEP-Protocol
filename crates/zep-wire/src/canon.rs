#![forbid(unsafe_code)]

//! Language-neutral canonical binary wire codecs (`ZEP-Canon`), typed multimodal content parts
//! (`MediaType`, `ContentPart`, `TypedResultPayload`), and ZEP v4.0 protocol payloads
//! (`ProgressPayload`, `SubscribePayload`, `EventPayload`, `ApprovalReqPayload`,
//! `ApprovalRespPayload`).
//!
//! Unlike `rkyv` (which is an optional Rust-to-Rust zero-copy local fast path), `ZEP-Canon` uses
//! a simple deterministic little-endian binary encoding specified byte-for-byte in `spec/SPEC.md`
//! so Python, TypeScript, Go, C, C++, and Rust implementations interoperate without any shared
//! serialization crate.

use crate::{
    CapIndexEntry, CapIndexPayload, CapSchemaResponse, DagStep, ErrorCode, ExecDagRequest,
    ExecRequest, ResultPayload, SlabDescriptor, MAX_CAP_INDEX_ENTRIES, MAX_DAG_STEPS,
};

pub const MAX_CONTENT_PARTS: usize = 64;

/// Codec identifier negotiated in `HELLO` / signaled by `flags::CODEC_CANON`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CodecKind {
    /// Normative language-neutral little-endian binary wire codec.
    Canon = 0x01,
    /// Optional Rust-to-Rust zero-copy `rkyv` fast-path.
    Rkyv = 0x02,
}

impl CodecKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Canon),
            0x02 => Some(Self::Rkyv),
            _ => None,
        }
    }
}

/// Typed multimodal content classification carried inside `TypedResultPayload` and `EventPayload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MediaType {
    Utf8Text = 1,
    Json = 2,
    ImagePng = 3,
    ImageJpeg = 4,
    ImageWebp = 5,
    Pdf = 6,
    AudioWav = 7,
    OctetStream = 8,
    ArrowIpc = 9,
    MarkdownSkill = 10,
}

impl MediaType {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Utf8Text),
            2 => Some(Self::Json),
            3 => Some(Self::ImagePng),
            4 => Some(Self::ImageJpeg),
            5 => Some(Self::ImageWebp),
            6 => Some(Self::Pdf),
            7 => Some(Self::AudioWav),
            8 => Some(Self::OctetStream),
            9 => Some(Self::ArrowIpc),
            10 => Some(Self::MarkdownSkill),
            _ => None,
        }
    }

    pub fn mime_str(self) -> &'static str {
        match self {
            Self::Utf8Text => "text/plain",
            Self::Json => "application/json",
            Self::ImagePng => "image/png",
            Self::ImageJpeg => "image/jpeg",
            Self::ImageWebp => "image/webp",
            Self::Pdf => "application/pdf",
            Self::AudioWav => "audio/wav",
            Self::OctetStream => "application/octet-stream",
            Self::ArrowIpc => "application/vnd.apache.arrow.ipc",
            Self::MarkdownSkill => "text/markdown",
        }
    }
}

/// One typed payload part inside a `TypedResultPayload`.
/// When `is_slab == true`, `data` contains a 40-byte encoded [`SlabDescriptor`].
/// `is_untrusted` marks content originating from an untrusted external source (taint tracking);
/// it occupies the formerly-reserved byte, so it is wire-compatible with v4 peers (0 = trusted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentPart {
    pub media_type: MediaType,
    pub is_slab: bool,
    pub is_untrusted: bool,
    pub data: Vec<u8>,
}

impl ContentPart {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            media_type: MediaType::Utf8Text,
            is_slab: false,
            is_untrusted: false,
            data: s.into().into_bytes(),
        }
    }

    pub fn json_bytes(data: Vec<u8>) -> Self {
        Self {
            media_type: MediaType::Json,
            is_slab: false,
            is_untrusted: false,
            data,
        }
    }

    pub fn binary(media_type: MediaType, data: Vec<u8>) -> Self {
        Self {
            media_type,
            is_slab: false,
            is_untrusted: false,
            data,
        }
    }

    pub fn from_slab(media_type: MediaType, desc: &SlabDescriptor) -> Self {
        Self {
            media_type,
            is_slab: true,
            is_untrusted: false,
            data: desc.encode().to_vec(),
        }
    }

    /// Marks this part as originating from an untrusted source (prompt-injection taint tracking).
    pub fn untrusted(mut self) -> Self {
        self.is_untrusted = true;
        self
    }
}

/// Typed multimodal execution result (eliminates untyped byte guessing and JSON+Base64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedResultPayload {
    pub status: u32,
    pub parts: Vec<ContentPart>,
}

impl TypedResultPayload {
    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            status: 0,
            parts: vec![ContentPart::text(text)],
        }
    }

    pub fn ok_binary(media_type: MediaType, data: Vec<u8>) -> Self {
        Self {
            status: 0,
            parts: vec![ContentPart::binary(media_type, data)],
        }
    }

    pub fn encode_canon(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + self.parts.len() * 16);
        out.extend_from_slice(&self.status.to_le_bytes());
        out.extend_from_slice(&(self.parts.len() as u16).to_le_bytes());
        for p in &self.parts {
            out.extend_from_slice(&(p.media_type as u16).to_le_bytes());
            out.push(u8::from(p.is_slab));
            out.push(u8::from(p.is_untrusted)); // v4 reserved byte, now taint flag
            push_bytes(&mut out, &p.data);
        }
        out
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let status = r.read_u32()?;
        let count = r.read_u16()? as usize;
        if count > MAX_CONTENT_PARTS {
            return Err(ErrorCode::DecodeError);
        }
        // Minimum bytes per ContentPart: media_type(2) + slab_flag(1) + reserved(1) + len(4) = 8
        if count.checked_mul(8).is_none_or(|need| need > r.remaining()) {
            return Err(ErrorCode::DecodeError);
        }
        let mut parts = Vec::with_capacity(count);
        for _ in 0..count {
            let mt = MediaType::from_u16(r.read_u16()?).ok_or(ErrorCode::DecodeError)?;
            let slab_flag = r.read_u8()?;
            if slab_flag > 1 {
                return Err(ErrorCode::DecodeError);
            }
            let reserved = r.read_u8()?;
            if reserved > 1 {
                return Err(ErrorCode::DecodeError);
            }
            let data = r.read_bytes()?;
            if slab_flag == 1 && data.len() != SlabDescriptor::ENCODED_LEN {
                return Err(ErrorCode::DecodeError);
            }
            parts.push(ContentPart {
                media_type: mt,
                is_slab: slab_flag == 1,
                is_untrusted: reserved == 1,
                data,
            });
        }
        r.finish()?;
        Ok(Self { status, parts })
    }
}

/// Opcode `0x0F` (`PROGRESS`): structured progress updates for long-running capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressPayload {
    pub stream_id: u32,
    pub completed: u64,
    pub total: u64,
    pub stage: String,
}

impl ProgressPayload {
    /// Fallible canonical encoding: rejects `stage` strings above 65,535 UTF-8 bytes (`q03`).
    pub fn try_encode_canon(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::with_capacity(22 + self.stage.len());
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.extend_from_slice(&self.completed.to_le_bytes());
        out.extend_from_slice(&self.total.to_le_bytes());
        push_str(&mut out, &self.stage)?;
        Ok(out)
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let stream_id = r.read_u32()?;
        let completed = r.read_u64()?;
        let total = r.read_u64()?;
        let stage = r.read_str()?;
        r.finish()?;
        Ok(Self {
            stream_id,
            completed,
            total,
            stage,
        })
    }
}

/// Opcode `0x10` (`SUBSCRIBE`): subscribe or unsubscribe to a live resource URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribePayload {
    pub sub_id: u32,
    pub unsubscribe: bool,
    pub uri: String,
}

impl SubscribePayload {
    /// Fallible canonical encoding: rejects `uri` strings above 65,535 UTF-8 bytes (`q03`).
    pub fn try_encode_canon(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::with_capacity(7 + self.uri.len());
        out.extend_from_slice(&self.sub_id.to_le_bytes());
        out.push(u8::from(self.unsubscribe));
        push_str(&mut out, &self.uri)?;
        Ok(out)
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let sub_id = r.read_u32()?;
        let unsub = r.read_u8()?;
        if unsub > 1 {
            return Err(ErrorCode::DecodeError);
        }
        let uri = r.read_str()?;
        r.finish()?;
        Ok(Self {
            sub_id,
            unsubscribe: unsub == 1,
            uri,
        })
    }
}

/// Opcode `0x11` (`EVENT`): real-time push event for a subscribed resource URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPayload {
    pub sub_id: u32,
    pub revision: u64,
    pub media_type: MediaType,
    pub uri: String,
    pub data: Vec<u8>,
}

impl EventPayload {
    /// Fallible canonical encoding: rejects `uri` strings above 65,535 UTF-8 bytes (`q03`).
    pub fn try_encode_canon(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::with_capacity(20 + self.uri.len() + self.data.len());
        out.extend_from_slice(&self.sub_id.to_le_bytes());
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&(self.media_type as u16).to_le_bytes());
        push_str(&mut out, &self.uri)?;
        push_bytes(&mut out, &self.data);
        Ok(out)
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let sub_id = r.read_u32()?;
        let revision = r.read_u64()?;
        let media_type = MediaType::from_u16(r.read_u16()?).ok_or(ErrorCode::DecodeError)?;
        let uri = r.read_str()?;
        let data = r.read_bytes()?;
        r.finish()?;
        Ok(Self {
            sub_id,
            revision,
            media_type,
            uri,
            data,
        })
    }
}

/// Opcode `0x12` (`APPROVAL_REQ`): worker pauses a sensitive action and asks the owner to sign
/// an approval bound to `(approval_id, cap_id, args_blake3)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalReqPayload {
    pub approval_id: u64,
    pub cap_id: u32,
    pub args_blake3: [u8; 32],
    pub summary: String,
}

impl ApprovalReqPayload {
    /// Fallible canonical encoding: rejects `summary` strings above 65,535 UTF-8 bytes (`q03`).
    pub fn try_encode_canon(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::with_capacity(46 + self.summary.len());
        out.extend_from_slice(&self.approval_id.to_le_bytes());
        out.extend_from_slice(&self.cap_id.to_le_bytes());
        out.extend_from_slice(&self.args_blake3);
        push_str(&mut out, &self.summary)?;
        Ok(out)
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let approval_id = r.read_u64()?;
        let cap_id = r.read_u32()?;
        let args_blake3 = r.read_hash()?;
        let summary = r.read_str()?;
        r.finish()?;
        Ok(Self {
            approval_id,
            cap_id,
            args_blake3,
            summary,
        })
    }
}

/// Opcode `0x13` (`APPROVAL_RESP`): owner-signed Ed25519 approval/denial bound to the exact
/// `ApprovalReqPayload` arguments digest. Fixed 113-byte binary encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRespPayload {
    pub approval_id: u64,
    pub approved: bool,
    pub expires_at_unix: u64,
    pub approver_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl ApprovalRespPayload {
    pub const ENCODED_LEN: usize = 8 + 1 + 8 + 32 + 64;

    pub fn encode_canon(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..8].copy_from_slice(&self.approval_id.to_le_bytes());
        out[8] = u8::from(self.approved);
        out[9..17].copy_from_slice(&self.expires_at_unix.to_le_bytes());
        out[17..49].copy_from_slice(&self.approver_pubkey);
        out[49..113].copy_from_slice(&self.signature);
        out
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != Self::ENCODED_LEN {
            return Err(ErrorCode::DecodeError);
        }
        let approval_id = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        if buf[8] > 1 {
            return Err(ErrorCode::DecodeError);
        }
        let approved = buf[8] == 1;
        let expires_at_unix = u64::from_le_bytes(buf[9..17].try_into().unwrap());
        let mut approver_pubkey = [0u8; 32];
        approver_pubkey.copy_from_slice(&buf[17..49]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[49..113]);
        Ok(Self {
            approval_id,
            approved,
            expires_at_unix,
            approver_pubkey,
            signature,
        })
    }
}

// ---------- Canonical Encoders/Decoders for Core Payloads (Cross-Language Parity) ----------

/// Maximum entries a single `CAP_INDEX` page may return.
pub const MAX_CAP_INDEX_PAGE: u32 = 4096;

/// Optional `CAP_INDEX` request payload: offset-based cursor pagination plus a case-insensitive
/// substring filter over capability `name` and `tags`. An empty payload requests the full index
/// (legacy behavior).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapIndexQuery {
    pub offset: u32,
    pub limit: u32,
    pub filter: String,
}

impl CapIndexQuery {
    /// Requested page size, defaulting to 256 and clamped to [`MAX_CAP_INDEX_PAGE`].
    pub fn effective_limit(&self) -> usize {
        let limit = if self.limit == 0 { 256 } else { self.limit };
        limit.min(MAX_CAP_INDEX_PAGE) as usize
    }

    pub fn try_encode_canon(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::with_capacity(8 + self.filter.len());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&self.limit.to_le_bytes());
        push_str(&mut out, &self.filter)?;
        Ok(out)
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let offset = r.read_u32()?;
        let limit = r.read_u32()?;
        if limit > MAX_CAP_INDEX_PAGE {
            return Err(ErrorCode::DecodeError);
        }
        let filter = r.read_str()?;
        r.finish()?;
        Ok(Self {
            offset,
            limit,
            filter,
        })
    }
}

impl CapIndexPayload {
    /// Fallible language-neutral `ZEP-Canon` encoding (`q03`: rejects names/tags above
    /// 65,535 UTF-8 bytes instead of silently truncating them).
    pub fn try_encode_canon(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::with_capacity(4 + self.entries.len() * 64);
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.cap_id.to_le_bytes());
            out.extend_from_slice(&e.schema_blake3);
            push_str(&mut out, &e.name)?;
            push_str(&mut out, &e.tags)?;
        }
        Ok(out)
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let count = r.read_u32()? as usize;
        if count > MAX_CAP_INDEX_ENTRIES {
            return Err(ErrorCode::DecodeError);
        }
        // Minimum bytes per CapIndexEntry: cap_id(4) + blake3(32) + name_len(2) + tags_len(2) = 40
        if count
            .checked_mul(40)
            .is_none_or(|need| need > r.remaining())
        {
            return Err(ErrorCode::DecodeError);
        }
        let mut entries = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let cap_id = r.read_u32()?;
            let schema_blake3 = r.read_hash()?;
            let name = r.read_str()?;
            let tags = r.read_str()?;
            entries.push(CapIndexEntry {
                cap_id,
                name,
                tags,
                schema_blake3,
            });
        }
        r.finish()?;
        Ok(Self { entries })
    }
}

impl CapSchemaResponse {
    pub fn encode_canon(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40 + self.schema_bytes.len());
        out.extend_from_slice(&self.cap_id.to_le_bytes());
        out.extend_from_slice(&self.schema_blake3);
        push_bytes(&mut out, &self.schema_bytes);
        out
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let cap_id = r.read_u32()?;
        let schema_blake3 = r.read_hash()?;
        let schema_bytes = r.read_bytes()?;
        r.finish()?;
        Ok(Self {
            cap_id,
            schema_blake3,
            schema_bytes,
        })
    }
}

impl ExecRequest {
    pub fn encode_canon(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56 + self.arg.len());
        out.extend_from_slice(&self.cap_id.to_le_bytes());
        out.extend_from_slice(&self.schema_blake3);
        out.extend_from_slice(&self.idempotency_key.to_le_bytes());
        push_bytes(&mut out, &self.arg);
        out
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let cap_id = r.read_u32()?;
        let schema_blake3 = r.read_hash()?;
        let idempotency_key = r.read_u128()?;
        let arg = r.read_bytes()?;
        r.finish()?;
        Ok(Self {
            cap_id,
            schema_blake3,
            idempotency_key,
            arg,
        })
    }
}

impl ExecDagRequest {
    pub fn encode_canon(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.steps.len() * 64);
        out.extend_from_slice(&self.idempotency_key.to_le_bytes());
        out.extend_from_slice(&(self.steps.len() as u32).to_le_bytes());
        for s in &self.steps {
            out.extend_from_slice(&s.cap_id.to_le_bytes());
            out.extend_from_slice(&s.schema_blake3);
            push_bytes(&mut out, &s.arg);
        }
        out
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let idempotency_key = r.read_u128()?;
        let count = r.read_u32()? as usize;
        if count > MAX_DAG_STEPS {
            return Err(ErrorCode::DecodeError);
        }
        // Minimum bytes per DagStep: cap_id(4) + blake3(32) + arg_len(4) = 40
        if count
            .checked_mul(40)
            .is_none_or(|need| need > r.remaining())
        {
            return Err(ErrorCode::DecodeError);
        }
        let mut steps = Vec::with_capacity(count);
        for _ in 0..count {
            let cap_id = r.read_u32()?;
            let schema_blake3 = r.read_hash()?;
            let arg = r.read_bytes()?;
            steps.push(DagStep {
                cap_id,
                schema_blake3,
                arg,
            });
        }
        r.finish()?;
        Ok(Self {
            idempotency_key,
            steps,
        })
    }
}

impl ResultPayload {
    pub fn encode_canon(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.body.len());
        out.extend_from_slice(&self.status.to_le_bytes());
        push_bytes(&mut out, &self.body);
        out
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = CanonReader::new(buf);
        let status = r.read_u32()?;
        let body = r.read_bytes()?;
        r.finish()?;
        Ok(Self { status, body })
    }
}

// ---------- Canonical Byte Reader / Writer ----------

struct CanonReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CanonReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ErrorCode> {
        if self
            .pos
            .checked_add(n)
            .is_none_or(|end| end > self.buf.len())
        {
            return Err(ErrorCode::DecodeError);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, ErrorCode> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, ErrorCode> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, ErrorCode> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, ErrorCode> {
        let b = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(b);
        Ok(u64::from_le_bytes(arr))
    }

    fn read_u128(&mut self) -> Result<u128, ErrorCode> {
        let b = self.take(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(b);
        Ok(u128::from_le_bytes(arr))
    }

    fn read_hash(&mut self) -> Result<[u8; 32], ErrorCode> {
        let b = self.take(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(b);
        Ok(arr)
    }

    fn read_str(&mut self) -> Result<String, ErrorCode> {
        let len = self.read_u16()? as usize;
        let b = self.take(len)?;
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| ErrorCode::DecodeError)
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn finish(&self) -> Result<(), ErrorCode> {
        if self.pos != self.buf.len() {
            return Err(ErrorCode::DecodeError);
        }
        Ok(())
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), ErrorCode> {
    let bytes = s.as_bytes();
    // `q03`: strings are u16-length-prefixed on the wire. Reject instead of silently
    // truncating (which could split a UTF-8 sequence or change a resource URI).
    let len = u16::try_from(bytes.len()).map_err(|_| ErrorCode::PayloadTooLarge)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    let len = b.len().min(u32::MAX as usize) as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&b[..len as usize]);
}

// ---------- Forward-Compatible TLV Extension Block (v4.1+ Evolution) ----------

pub const MAX_TLV_EXTENSIONS: usize = 64;

/// Forward-compatible optional TLV extension entry (`u16 tag || u32 len || bytes`).
/// Unknown tags MUST be skipped safely by older peers when negotiated via `HELLO` capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvExtension {
    pub tag: u16,
    pub value: Vec<u8>,
}

pub fn encode_tlv_extensions(exts: &[TlvExtension]) -> Vec<u8> {
    let count = exts.len().min(MAX_TLV_EXTENSIONS) as u16;
    let mut out = Vec::with_capacity(2 + count as usize * 8);
    out.extend_from_slice(&count.to_le_bytes());
    for e in exts.iter().take(count as usize) {
        out.extend_from_slice(&e.tag.to_le_bytes());
        push_bytes(&mut out, &e.value);
    }
    out
}

pub fn decode_tlv_extensions(buf: &[u8]) -> Result<Vec<TlvExtension>, ErrorCode> {
    let mut r = CanonReader::new(buf);
    let count = r.read_u16()? as usize;
    if count > MAX_TLV_EXTENSIONS {
        return Err(ErrorCode::DecodeError);
    }
    if count.checked_mul(6).is_none_or(|need| need > r.remaining()) {
        return Err(ErrorCode::DecodeError);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = r.read_u16()?;
        let value = r.read_bytes()?;
        out.push(TlvExtension { tag, value });
    }
    r.finish()?;
    Ok(out)
}

/// Well-known TLV extension tags. Tags with bit 15 (`CRITICAL_MASK`) set MUST be rejected if
/// unrecognized; non-critical tags MUST be skipped safely for forward compatibility.
pub mod tlv_tags {
    pub const TRACEPARENT: u16 = 0x0001;
    pub const RETRYABLE: u16 = 0x0002;
    pub const RETRY_AFTER_MS: u16 = 0x0003;
    pub const FAILED_STEP: u16 = 0x0004;
    pub const CRITICAL_MASK: u16 = 0x8000;
}

/// Validates decoded TLV extensions against `supported_critical_tags`: rejects any unknown
/// critical tag (`tag & 0x8000 != 0`), while allowing unknown non-critical tags to be skipped.
pub fn validate_tlv_extensions(
    exts: &[TlvExtension],
    supported_critical_tags: &[u16],
) -> Result<(), ErrorCode> {
    for e in exts {
        if (e.tag & tlv_tags::CRITICAL_MASK) != 0 && !supported_critical_tags.contains(&e.tag) {
            return Err(ErrorCode::UnsupportedVersion);
        }
    }
    Ok(())
}

/// Capability bitmask negotiated in `HELLO` (`HelloCapabilitiesPayload`).
pub mod hello_caps {
    pub const TLV_EXTENSIONS: u64 = 1 << 0;
    pub const ZSTD_COMPRESSION: u64 = 1 << 1;
    pub const SEALED_SLABS: u64 = 1 << 2;
    pub const CAP_INDEX_PAGINATION: u64 = 1 << 3;
    pub const STREAM_FSM: u64 = 1 << 4;
    pub const GRACEFUL_DRAIN: u64 = 1 << 5;
    pub const PQ_HYBRID_READY: u64 = 1 << 6;
}

/// Cipher suite identifier negotiated in `HELLO` (including hybrid PQ suite in v6.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuite {
    NoiseIkX25519ChaChaPolyBlake3 = 1,
    NoiseXxX25519ChaChaPolyBlake3 = 2,
    HybridX25519MlKem768ChaChaPolyBlake3 = 3,
}

impl CipherSuite {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::NoiseIkX25519ChaChaPolyBlake3),
            2 => Some(Self::NoiseXxX25519ChaChaPolyBlake3),
            3 => Some(Self::HybridX25519MlKem768ChaChaPolyBlake3),
            _ => None,
        }
    }
}

/// Forward-extensible `HELLO` capability negotiation payload (`ZEP-Canon`).
/// Layout: `u8 wire_version || u8 codec_mask || u16 cipher_suite || u64 capabilities || tlv_block`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloCapabilitiesPayload {
    pub wire_version: u8,
    pub codec_mask: u8,
    pub cipher_suite: CipherSuite,
    pub capabilities: u64,
    pub extensions: Vec<TlvExtension>,
}

impl HelloCapabilitiesPayload {
    pub fn encode_canon(&self) -> Vec<u8> {
        let tlv = encode_tlv_extensions(&self.extensions);
        let mut out = Vec::with_capacity(12 + tlv.len());
        out.push(self.wire_version);
        out.push(self.codec_mask);
        out.extend_from_slice(&(self.cipher_suite as u16).to_le_bytes());
        out.extend_from_slice(&self.capabilities.to_le_bytes());
        out.extend_from_slice(&tlv);
        out
    }

    pub fn decode_canon(buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() < 14 {
            return Err(ErrorCode::DecodeError);
        }
        let wire_version = buf[0];
        let codec_mask = buf[1];
        let suite_raw = u16::from_le_bytes([buf[2], buf[3]]);
        let cipher_suite = CipherSuite::from_u16(suite_raw).ok_or(ErrorCode::DecodeError)?;
        let capabilities = u64::from_le_bytes([
            buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
        ]);
        let extensions = decode_tlv_extensions(&buf[12..])?;
        Ok(Self {
            wire_version,
            codec_mask,
            cipher_suite,
            capabilities,
            extensions,
        })
    }

    /// Computes the negotiated intersection of capabilities & codecs between two peers.
    pub fn negotiate(&self, peer: &Self) -> Result<(u8, u64), ErrorCode> {
        if self.wire_version != peer.wire_version || self.cipher_suite != peer.cipher_suite {
            return Err(ErrorCode::UnsupportedVersion);
        }
        let common_codecs = self.codec_mask & peer.codec_mask;
        if common_codecs == 0 {
            return Err(ErrorCode::DecodeError);
        }
        Ok((common_codecs, self.capabilities & peer.capabilities))
    }
}

#[cfg(test)]
mod hello_tlv_tests {
    use super::*;

    #[test]
    fn hello_capabilities_roundtrip_negotiate_and_critical_tlv() {
        let client = HelloCapabilitiesPayload {
            wire_version: crate::ZEP_VERSION,
            codec_mask: 0x03, // Canon + rkyv
            cipher_suite: CipherSuite::NoiseIkX25519ChaChaPolyBlake3,
            capabilities: hello_caps::TLV_EXTENSIONS
                | hello_caps::ZSTD_COMPRESSION
                | hello_caps::STREAM_FSM
                | hello_caps::GRACEFUL_DRAIN,
            extensions: vec![TlvExtension {
                tag: tlv_tags::TRACEPARENT,
                value: b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_vec(),
            }],
        };
        let raw = client.encode_canon();
        let decoded = HelloCapabilitiesPayload::decode_canon(&raw).unwrap();
        assert_eq!(decoded, client);

        let server = HelloCapabilitiesPayload {
            wire_version: crate::ZEP_VERSION,
            codec_mask: 0x01, // Canon only
            cipher_suite: CipherSuite::NoiseIkX25519ChaChaPolyBlake3,
            capabilities: hello_caps::TLV_EXTENSIONS | hello_caps::STREAM_FSM,
            extensions: vec![],
        };
        let (codecs, caps) = client.negotiate(&server).unwrap();
        assert_eq!(codecs, 0x01);
        assert_eq!(caps, hello_caps::TLV_EXTENSIONS | hello_caps::STREAM_FSM);

        // Unknown non-critical tag is allowed; unknown critical tag (bit 15) MUST be rejected
        let ok_ext = vec![TlvExtension {
            tag: 0x00FF,
            value: vec![1],
        }];
        assert!(validate_tlv_extensions(&ok_ext, &[]).is_ok());
        let crit_ext = vec![TlvExtension {
            tag: tlv_tags::CRITICAL_MASK | 0x0001,
            value: vec![1],
        }];
        assert_eq!(
            validate_tlv_extensions(&crit_ext, &[]),
            Err(ErrorCode::UnsupportedVersion)
        );
        assert!(validate_tlv_extensions(&crit_ext, &[tlv_tags::CRITICAL_MASK | 0x0001]).is_ok());

        // Mismatched cipher suite MUST fail negotiation with UnsupportedVersion
        let pq_server = HelloCapabilitiesPayload {
            cipher_suite: CipherSuite::HybridX25519MlKem768ChaChaPolyBlake3,
            ..server
        };
        assert_eq!(
            client.negotiate(&pq_server),
            Err(ErrorCode::UnsupportedVersion)
        );
    }
}
