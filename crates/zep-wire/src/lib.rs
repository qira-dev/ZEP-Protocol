#![forbid(unsafe_code)]

use std::fmt;

pub const ZEP_MAGIC: [u8; 4] = *b"ZEP\0";
pub const ZEP_VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 32;
pub const MAX_FRAME_PAYLOAD: u32 = 16 * 1024 * 1024;

pub mod flags {
    pub const NONE: u8 = 0x00;
    pub const E2EE: u8 = 0x01;
    pub const COMPRESSED_ZSTD: u8 = 0x02;
    pub const END_STREAM: u8 = 0x04;
    pub const PRIORITY_HIGH: u8 = 0x08;
    pub const BATCH_DAG: u8 = 0x10;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Lane {
    Control = 0,
    Interactive = 1,
    ToolCall = 2,
    BulkStream = 3,
}

impl Lane {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Control),
            1 => Some(Self::Interactive),
            2 => Some(Self::ToolCall),
            3 => Some(Self::BulkStream),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Opcode {
    Hello = 0x01,
    Auth = 0x02,
    CapIndex = 0x03,
    CapSchema = 0x04,
    Exec = 0x05,
    ExecDag = 0x06,
    Data = 0x07,
    Result = 0x08,
    Cancel = 0x09,
    WindowUpdate = 0x0A,
    Heartbeat = 0x0B,
    Resume = 0x0C,
    Error = 0x0D,
    Close = 0x0E,
}

impl Opcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Hello),
            0x02 => Some(Self::Auth),
            0x03 => Some(Self::CapIndex),
            0x04 => Some(Self::CapSchema),
            0x05 => Some(Self::Exec),
            0x06 => Some(Self::ExecDag),
            0x07 => Some(Self::Data),
            0x08 => Some(Self::Result),
            0x09 => Some(Self::Cancel),
            0x0A => Some(Self::WindowUpdate),
            0x0B => Some(Self::Heartbeat),
            0x0C => Some(Self::Resume),
            0x0D => Some(Self::Error),
            0x0E => Some(Self::Close),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ErrorCode {
    InvalidMagic = 1,
    UnsupportedVersion = 2,
    InvalidOpcode = 3,
    InvalidLane = 4,
    BadCrc = 5,
    PayloadTooLarge = 6,
    InvalidState = 7,
    AuthDenied = 8,
    SchemaDrift = 9,
    CapNotFound = 10,
    ExecFailed = 11,
    DecodeError = 12,
    FlowControlViolation = 13,
    CryptoError = 14,
    ReplayDetected = 15,
    TokenExpired = 16,
    ScopeDenied = 17,
    LeaseExpired = 18,
    JobNotFound = 19,
}

impl ErrorCode {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::InvalidMagic),
            2 => Some(Self::UnsupportedVersion),
            3 => Some(Self::InvalidOpcode),
            4 => Some(Self::InvalidLane),
            5 => Some(Self::BadCrc),
            6 => Some(Self::PayloadTooLarge),
            7 => Some(Self::InvalidState),
            8 => Some(Self::AuthDenied),
            9 => Some(Self::SchemaDrift),
            10 => Some(Self::CapNotFound),
            11 => Some(Self::ExecFailed),
            12 => Some(Self::DecodeError),
            13 => Some(Self::FlowControlViolation),
            14 => Some(Self::CryptoError),
            15 => Some(Self::ReplayDetected),
            16 => Some(Self::TokenExpired),
            17 => Some(Self::ScopeDenied),
            18 => Some(Self::LeaseExpired),
            19 => Some(Self::JobNotFound),
            _ => None,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}({})", self, *self as u16)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub opcode: Opcode,
    pub flags: u8,
    pub lane: Lane,
    pub stream_id: u32,
    pub payload_len: u32,
    pub seq: u64,
    pub epoch: u32,
    pub header_crc32c: u32,
}

impl FrameHeader {
    pub fn new(
        opcode: Opcode,
        flags: u8,
        lane: Lane,
        stream_id: u32,
        payload_len: u32,
        seq: u64,
        epoch: u32,
    ) -> Self {
        let mut h = Self {
            version: ZEP_VERSION,
            opcode,
            flags,
            lane,
            stream_id,
            payload_len,
            seq,
            epoch,
            header_crc32c: 0,
        };
        let mut buf = [0u8; HEADER_SIZE];
        h.write_prefix(&mut buf);
        h.header_crc32c = crc32c::crc32c(&buf[..28]);
        h
    }

    #[inline]
    fn write_prefix(&self, out: &mut [u8; HEADER_SIZE]) {
        out[0..4].copy_from_slice(&ZEP_MAGIC);
        out[4] = self.version;
        out[5] = self.opcode as u8;
        out[6] = self.flags;
        out[7] = self.lane as u8;
        out[8..12].copy_from_slice(&self.stream_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.seq.to_le_bytes());
        out[24..28].copy_from_slice(&self.epoch.to_le_bytes());
    }

    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        self.write_prefix(&mut out);
        let crc = crc32c::crc32c(&out[..28]);
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Returns the canonical 28-byte header prefix (bytes 0..28) used as AEAD Associated Data.
    pub fn ad_bytes(&self) -> [u8; 28] {
        let mut full = [0u8; HEADER_SIZE];
        self.write_prefix(&mut full);
        let mut ad = [0u8; 28];
        ad.copy_from_slice(&full[..28]);
        ad
    }

    pub fn decode(raw: &[u8; HEADER_SIZE]) -> Result<Self, ErrorCode> {
        if raw[0..4] != ZEP_MAGIC {
            return Err(ErrorCode::InvalidMagic);
        }
        let expected_crc = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let actual_crc = crc32c::crc32c(&raw[..28]);
        if expected_crc != actual_crc {
            return Err(ErrorCode::BadCrc);
        }
        let version = raw[4];
        if version != ZEP_VERSION {
            return Err(ErrorCode::UnsupportedVersion);
        }
        let opcode = Opcode::from_u8(raw[5]).ok_or(ErrorCode::InvalidOpcode)?;
        let flags = raw[6];
        let lane = Lane::from_u8(raw[7]).ok_or(ErrorCode::InvalidLane)?;
        let stream_id = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let payload_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(ErrorCode::PayloadTooLarge);
        }
        let seq = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let epoch = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);

        Ok(Self {
            version,
            opcode,
            flags,
            lane,
            stream_id,
            payload_len,
            seq,
            epoch,
            header_crc32c: expected_crc,
        })
    }
}

pub fn schema_hash(schema_bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(schema_bytes).as_bytes()
}

// ---------- Compact Binary Payload Codecs (zero JSON / zero Base64) ----------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ErrorCode> {
        if self
            .pos
            .checked_add(n)
            .is_none_or(|end| end > self.buf.len())
        {
            return Err(ErrorCode::DecodeError);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }
    fn read_u16(&mut self) -> Result<u16, ErrorCode> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn read_u32(&mut self) -> Result<u32, ErrorCode> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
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
            .map(|s| s.to_owned())
            .map_err(|_| ErrorCode::DecodeError)
    }
    fn read_bytes(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&bytes[..len as usize]);
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapIndexEntry {
    pub cap_id: u32,
    pub name: String,
    pub tags: String,
    pub schema_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapIndexPayload {
    pub entries: Vec<CapIndexEntry>,
}

impl CapIndexPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.entries.len() * 64);
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.cap_id.to_le_bytes());
            out.extend_from_slice(&e.schema_blake3);
            push_str(&mut out, &e.name);
            push_str(&mut out, &e.tags);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = Reader::new(buf);
        let count = r.read_u32()? as usize;
        if count > 4096 {
            return Err(ErrorCode::DecodeError);
        }
        let mut entries = Vec::with_capacity(count);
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
        Ok(Self { entries })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapSchemaResponse {
    pub cap_id: u32,
    pub schema_blake3: [u8; 32],
    pub schema_bytes: Vec<u8>,
}

impl CapSchemaResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40 + self.schema_bytes.len());
        out.extend_from_slice(&self.cap_id.to_le_bytes());
        out.extend_from_slice(&self.schema_blake3);
        push_bytes(&mut out, &self.schema_bytes);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = Reader::new(buf);
        let cap_id = r.read_u32()?;
        let schema_blake3 = r.read_hash()?;
        let schema_bytes = r.read_bytes()?;
        Ok(Self {
            cap_id,
            schema_blake3,
            schema_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    pub cap_id: u32,
    pub schema_blake3: [u8; 32],
    pub idempotency_key: u128,
    pub arg: Vec<u8>,
}

impl ExecRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56 + self.arg.len());
        out.extend_from_slice(&self.cap_id.to_le_bytes());
        out.extend_from_slice(&self.schema_blake3);
        out.extend_from_slice(&self.idempotency_key.to_le_bytes());
        push_bytes(&mut out, &self.arg);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = Reader::new(buf);
        let cap_id = r.read_u32()?;
        let schema_blake3 = r.read_hash()?;
        let idempotency_key = r.read_u128()?;
        let arg = r.read_bytes()?;
        Ok(Self {
            cap_id,
            schema_blake3,
            idempotency_key,
            arg,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagStep {
    pub cap_id: u32,
    pub schema_blake3: [u8; 32],
    pub arg: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecDagRequest {
    pub idempotency_key: u128,
    pub steps: Vec<DagStep>,
}

impl ExecDagRequest {
    pub fn encode(&self) -> Vec<u8> {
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

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = Reader::new(buf);
        let idempotency_key = r.read_u128()?;
        let count = r.read_u32()? as usize;
        if count > 64 {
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
        Ok(Self {
            idempotency_key,
            steps,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultPayload {
    pub status: u32,
    pub body: Vec<u8>,
}

impl ResultPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.body.len());
        out.extend_from_slice(&self.status.to_le_bytes());
        push_bytes(&mut out, &self.body);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = Reader::new(buf);
        let status = r.read_u32()?;
        let body = r.read_bytes()?;
        Ok(Self { status, body })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

impl ErrorPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.message.len());
        out.extend_from_slice(&(self.code as u16).to_le_bytes());
        push_str(&mut out, &self.message);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = Reader::new(buf);
        let code = ErrorCode::from_u16(r.read_u16()?).ok_or(ErrorCode::DecodeError)?;
        let message = r.read_str()?;
        Ok(Self { code, message })
    }
}

/// Credit replenishment payload for `Opcode::WindowUpdate`.
/// `stream_id == 0` replenishes the connection-level window; `stream_id > 0` replenishes that stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowUpdatePayload {
    pub stream_id: u32,
    pub credit_delta: u32,
}

impl WindowUpdatePayload {
    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.stream_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.credit_delta.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != 8 {
            return Err(ErrorCode::DecodeError);
        }
        let stream_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let credit_delta = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Ok(Self {
            stream_id,
            credit_delta,
        })
    }
}

/// Job reattachment payload for `Opcode::Resume`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumePayload {
    pub job_id: u64,
    pub byte_offset: u64,
}

impl ResumePayload {
    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.job_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.byte_offset.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != 16 {
            return Err(ErrorCode::DecodeError);
        }
        let job_id = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let byte_offset = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        Ok(Self {
            job_id,
            byte_offset,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_size() {
        let h = FrameHeader::new(
            Opcode::Exec,
            flags::END_STREAM,
            Lane::ToolCall,
            7,
            1024,
            42,
            3,
        );
        let bytes = h.encode();
        assert_eq!(bytes.len(), 32);
        assert_eq!(&bytes[0..4], b"ZEP\0");
        let decoded = FrameHeader::decode(&bytes).expect("valid header");
        assert_eq!(decoded, h);
    }

    #[test]
    fn corrupt_crc_rejected() {
        let h = FrameHeader::new(Opcode::Exec, flags::NONE, Lane::ToolCall, 1, 16, 1, 1);
        let mut bytes = h.encode();
        bytes[10] ^= 0x01; // flip 1 bit in stream_id
        assert_eq!(FrameHeader::decode(&bytes), Err(ErrorCode::BadCrc));
    }

    #[test]
    fn bad_magic_rejected() {
        let h = FrameHeader::new(Opcode::Hello, flags::NONE, Lane::Control, 0, 0, 0, 1);
        let mut bytes = h.encode();
        bytes[0] = b'X';
        assert_eq!(FrameHeader::decode(&bytes), Err(ErrorCode::InvalidMagic));
    }

    #[test]
    fn fuzz_random_headers_and_payloads_never_panic() {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let mut raw = [0u8; 32];
            for chunk in raw.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&next().to_le_bytes());
            }
            let _ = FrameHeader::decode(&raw);
            let _ = ExecRequest::decode(&raw);
            let _ = CapIndexPayload::decode(&raw);
            let _ = ExecDagRequest::decode(&raw);
            let _ = ResultPayload::decode(&raw);
            let _ = ErrorPayload::decode(&raw);
        }
    }
}
