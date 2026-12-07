#![forbid(unsafe_code)]

pub mod canon;
pub mod compression;

pub use canon::{
    decode_tlv_extensions, encode_tlv_extensions, hello_caps, tlv_tags, validate_tlv_extensions,
    ApprovalReqPayload, ApprovalRespPayload, CapIndexQuery, CipherSuite, CodecKind, ContentPart,
    EventPayload, HelloCapabilitiesPayload, MediaType, ProgressPayload, SubscribePayload,
    TlvExtension, TypedResultPayload, MAX_CAP_INDEX_PAGE, MAX_CONTENT_PARTS, MAX_TLV_EXTENSIONS,
};
pub use compression::{zstd_compress, zstd_decompress, MAX_DECOMPRESSED_BYTES};

use std::fmt;

pub const ZEP_MAGIC: [u8; 4] = *b"ZEP\0";
pub const ZEP_VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 32;
pub const MAX_FRAME_PAYLOAD: u32 = 16 * 1024 * 1024;
/// Capability tag advertising a side-effect-free, idempotent (safe-to-retry) operation.
pub const TAG_READ_ONLY: &str = "read-only";

pub mod flags {
    pub const NONE: u8 = 0x00;
    pub const E2EE: u8 = 0x01;
    pub const COMPRESSED_ZSTD: u8 = 0x02;
    pub const END_STREAM: u8 = 0x04;
    pub const PRIORITY_HIGH: u8 = 0x08;
    pub const BATCH_DAG: u8 = 0x10;
    /// Payload is a [`crate::SlabDescriptor`]; the bytes live in a sealed, immutable `memfd`
    /// slab passed out-of-band over the bootstrap Unix socket (`SCM_RIGHTS`). Local-only.
    pub const SLAB: u8 = 0x20;
    /// Payload uses the normative language-neutral `ZEP-Canon` binary encoding instead of `rkyv`.
    pub const CODEC_CANON: u8 = 0x40;
    /// On `Opcode::Result`, payload is a multimodal [`crate::TypedResultPayload`] instead of raw [`crate::ResultPayload`].
    pub const TYPED_RESULT: u8 = 0x80;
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
    Progress = 0x0F,
    Subscribe = 0x10,
    Event = 0x11,
    ApprovalReq = 0x12,
    ApprovalResp = 0x13,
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
            0x0F => Some(Self::Progress),
            0x10 => Some(Self::Subscribe),
            0x11 => Some(Self::Event),
            0x12 => Some(Self::ApprovalReq),
            0x13 => Some(Self::ApprovalResp),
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
    ApprovalDenied = 20,
    ApprovalRequired = 21,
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
            20 => Some(Self::ApprovalDenied),
            21 => Some(Self::ApprovalRequired),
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
        if (flags & flags::SLAB != 0) && (flags & (flags::E2EE | flags::COMPRESSED_ZSTD) != 0) {
            return Err(ErrorCode::DecodeError);
        }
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

// ---------- Binary Payload Codecs (zero JSON / zero Base64) ----------
//
// Structured payloads (`CAP_INDEX`, `CAP_SCHEMA`, `EXEC`, `EXEC_DAG`, `RESULT`) are `rkyv`
// archives. Every read goes through `bytecheck` validation (`view`) before a single field is
// dereferenced, so untrusted peer bytes can never trigger undefined behaviour. `view` is the
// zero-copy path (borrows straight from the frame buffer); `decode` additionally materialises
// owned values. The `unaligned` rkyv feature lets frames be validated at any buffer offset.

use rkyv::rancor::Error as RkError;

type RkSerializer<'a> = rkyv::api::high::HighSerializer<
    rkyv::util::AlignedVec,
    rkyv::ser::allocator::ArenaHandle<'a>,
    RkError,
>;

fn rk_encode<T>(value: &T) -> Vec<u8>
where
    T: for<'a> rkyv::Serialize<RkSerializer<'a>>,
{
    rkyv::to_bytes::<RkError>(value)
        .expect("rkyv serialization of bounded in-memory payload cannot fail")
        .into_vec()
}

fn rk_view<A>(buf: &[u8]) -> Result<&A, ErrorCode>
where
    A: rkyv::Portable
        + for<'b> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'b, RkError>>,
{
    rkyv::access::<A, RkError>(buf).map_err(|_| ErrorCode::DecodeError)
}

fn rk_owned<A, T>(archived: &A) -> Result<T, ErrorCode>
where
    A: rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<RkError>>,
{
    rkyv::deserialize::<T, RkError>(archived).map_err(|_| ErrorCode::DecodeError)
}

/// Upper bound on entries in a `CAP_INDEX` payload (locked by `q01`, aligned with SPEC.md and
/// the Python/TypeScript SDKs — pagination is required above this ceiling).
pub const MAX_CAP_INDEX_ENTRIES: usize = 4_096;
/// Upper bound on steps in an `EXEC_DAG` payload.
pub const MAX_DAG_STEPS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct CapIndexEntry {
    pub cap_id: u32,
    pub name: String,
    pub tags: String,
    pub schema_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct CapIndexPayload {
    pub entries: Vec<CapIndexEntry>,
}

impl CapIndexPayload {
    pub fn encode(&self) -> Vec<u8> {
        rk_encode(self)
    }

    /// Zero-copy, `bytecheck`-validated view borrowing from `buf`.
    pub fn view(buf: &[u8]) -> Result<&ArchivedCapIndexPayload, ErrorCode> {
        let v = rk_view::<ArchivedCapIndexPayload>(buf)?;
        if v.entries.len() > MAX_CAP_INDEX_ENTRIES {
            return Err(ErrorCode::DecodeError);
        }
        Ok(v)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        rk_owned(Self::view(buf)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct CapSchemaResponse {
    pub cap_id: u32,
    pub schema_blake3: [u8; 32],
    pub schema_bytes: Vec<u8>,
}

impl CapSchemaResponse {
    pub fn encode(&self) -> Vec<u8> {
        rk_encode(self)
    }

    pub fn view(buf: &[u8]) -> Result<&ArchivedCapSchemaResponse, ErrorCode> {
        rk_view::<ArchivedCapSchemaResponse>(buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        rk_owned(Self::view(buf)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct ExecRequest {
    pub cap_id: u32,
    pub schema_blake3: [u8; 32],
    pub idempotency_key: u128,
    pub arg: Vec<u8>,
}

impl ExecRequest {
    pub fn encode(&self) -> Vec<u8> {
        rk_encode(self)
    }

    pub fn view(buf: &[u8]) -> Result<&ArchivedExecRequest, ErrorCode> {
        rk_view::<ArchivedExecRequest>(buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        rk_owned(Self::view(buf)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct DagStep {
    pub cap_id: u32,
    pub schema_blake3: [u8; 32],
    pub arg: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct ExecDagRequest {
    pub idempotency_key: u128,
    pub steps: Vec<DagStep>,
}

impl ExecDagRequest {
    pub fn encode(&self) -> Vec<u8> {
        rk_encode(self)
    }

    pub fn view(buf: &[u8]) -> Result<&ArchivedExecDagRequest, ErrorCode> {
        let v = rk_view::<ArchivedExecDagRequest>(buf)?;
        if v.steps.len() > MAX_DAG_STEPS {
            return Err(ErrorCode::DecodeError);
        }
        Ok(v)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        rk_owned(Self::view(buf)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct ResultPayload {
    pub status: u32,
    pub body: Vec<u8>,
}

impl ResultPayload {
    pub fn encode(&self) -> Vec<u8> {
        rk_encode(self)
    }

    pub fn view(buf: &[u8]) -> Result<&ArchivedResultPayload, ErrorCode> {
        rk_view::<ArchivedResultPayload>(buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        rk_owned(Self::view(buf)?)
    }
}

// ---------- Minimal hand-rolled reader for the tiny `ERROR` payload ----------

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
    fn read_str(&mut self) -> Result<String, ErrorCode> {
        let len = self.read_u16()? as usize;
        let b = self.take(len)?;
        std::str::from_utf8(b)
            .map(|s| s.to_owned())
            .map_err(|_| ErrorCode::DecodeError)
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), ErrorCode> {
    let bytes = s.as_bytes();
    // `q03`: reject instead of silently truncating a >u16::MAX string.
    let len = u16::try_from(bytes.len()).map_err(|_| ErrorCode::PayloadTooLarge)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

impl ErrorPayload {
    /// Fallible encoding: rejects diagnostic messages above 65,535 UTF-8 bytes (`q03`).
    pub fn try_encode(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::with_capacity(4 + self.message.len());
        out.extend_from_slice(&(self.code as u16).to_le_bytes());
        push_str(&mut out, &self.message)?;
        Ok(out)
    }

    /// Infallible wire encoder used on error paths. An over-long diagnostic is replaced by an
    /// explicit `PayloadTooLarge` frame — never silently truncated.
    pub fn encode(&self) -> Vec<u8> {
        self.try_encode().unwrap_or_else(|_| {
            let fallback = ErrorPayload {
                code: ErrorCode::PayloadTooLarge,
                message: "error message exceeds 65535 UTF-8 bytes".to_owned(),
            };
            fallback
                .try_encode()
                .unwrap_or_else(|_| (ErrorCode::ExecFailed as u16).to_le_bytes().to_vec())
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        let mut r = Reader::new(buf);
        let code = ErrorCode::from_u16(r.read_u16()?).ok_or(ErrorCode::DecodeError)?;
        let message = r.read_str()?;
        if r.pos != buf.len() {
            return Err(ErrorCode::DecodeError);
        }
        Ok(Self { code, message })
    }
}

/// Descriptor carried in the payload of a frame flagged [`flags::SLAB`].
///
/// The bulk bytes are NOT in the ring: they sit in a `memfd` sealed with
/// `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` and are handed to the peer via
/// `SCM_RIGHTS`. Because a sealed slab is immutable for everyone (including the sender), a
/// receiver can parse it in place with no copy and no TOCTOU window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabDescriptor {
    pub len: u64,
    pub blake3: [u8; 32],
}

impl SlabDescriptor {
    pub const ENCODED_LEN: usize = 40;

    pub fn for_bytes(data: &[u8]) -> Self {
        Self {
            len: data.len() as u64,
            blake3: *blake3::hash(data).as_bytes(),
        }
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..8].copy_from_slice(&self.len.to_le_bytes());
        out[8..40].copy_from_slice(&self.blake3);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != Self::ENCODED_LEN {
            return Err(ErrorCode::DecodeError);
        }
        let mut len = [0u8; 8];
        len.copy_from_slice(&buf[0..8]);
        let mut blake3 = [0u8; 32];
        blake3.copy_from_slice(&buf[8..40]);
        Ok(Self {
            len: u64::from_le_bytes(len),
            blake3,
        })
    }

    /// Constant-time integrity check of slab contents against the announced digest.
    pub fn verify(&self, data: &[u8]) -> bool {
        data.len() as u64 == self.len && blake3::Hash::from(self.blake3) == blake3::hash(data)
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

    // ----- helpers -----

    struct Xorshift(u64);
    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn fill(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = (self.next() >> 24) as u8;
            }
        }
    }

    fn sample_exec() -> ExecRequest {
        ExecRequest {
            cap_id: 7,
            schema_blake3: [9u8; 32],
            idempotency_key: 0xDEAD_BEEF_0000_0000_1234_5678_9ABC_DEF0,
            arg: b"/home/user/file.txt".to_vec(),
        }
    }

    fn sample_index() -> CapIndexPayload {
        CapIndexPayload {
            entries: (0..5)
                .map(|i| CapIndexEntry {
                    cap_id: i,
                    name: format!("tool_{i}"),
                    tags: "fs,read".into(),
                    schema_blake3: [i as u8; 32],
                })
                .collect(),
        }
    }

    fn sample_dag() -> ExecDagRequest {
        ExecDagRequest {
            idempotency_key: 42,
            steps: (0..3)
                .map(|i| DagStep {
                    cap_id: i,
                    schema_blake3: [i as u8; 32],
                    arg: vec![i as u8; 10],
                })
                .collect(),
        }
    }

    fn all_valid_payloads() -> Vec<Vec<u8>> {
        vec![
            sample_exec().encode(),
            sample_index().encode(),
            sample_dag().encode(),
            CapSchemaResponse {
                cap_id: 3,
                schema_blake3: [1u8; 32],
                schema_bytes: br#"{"type":"object"}"#.to_vec(),
            }
            .encode(),
            ResultPayload {
                status: 0,
                body: vec![0xAB; 300],
            }
            .encode(),
            ErrorPayload {
                code: ErrorCode::SchemaDrift,
                message: "drift".into(),
            }
            .encode(),
        ]
    }

    fn feed_all_decoders(buf: &[u8]) {
        let _ = ExecRequest::decode(buf);
        let _ = ExecRequest::view(buf);
        let _ = CapIndexPayload::decode(buf);
        let _ = CapIndexPayload::view(buf);
        let _ = CapSchemaResponse::decode(buf);
        let _ = ExecDagRequest::decode(buf);
        let _ = ExecDagRequest::view(buf);
        let _ = ResultPayload::decode(buf);
        let _ = ErrorPayload::decode(buf);
        let _ = WindowUpdatePayload::decode(buf);
        let _ = ResumePayload::decode(buf);
        let _ = SlabDescriptor::decode(buf);
        let _ = CapIndexPayload::decode_canon(buf);
        let _ = CapSchemaResponse::decode_canon(buf);
        let _ = ExecRequest::decode_canon(buf);
        let _ = ExecDagRequest::decode_canon(buf);
        let _ = ResultPayload::decode_canon(buf);
        let _ = TypedResultPayload::decode_canon(buf);
        let _ = ProgressPayload::decode_canon(buf);
        let _ = SubscribePayload::decode_canon(buf);
        let _ = EventPayload::decode_canon(buf);
        let _ = ApprovalReqPayload::decode_canon(buf);
        let _ = ApprovalRespPayload::decode_canon(buf);
        if buf.len() >= HEADER_SIZE {
            let mut raw = [0u8; HEADER_SIZE];
            raw.copy_from_slice(&buf[..HEADER_SIZE]);
            let _ = FrameHeader::decode(&raw);
        }
    }

    // ----- header coverage -----

    #[test]
    fn header_rejects_unsupported_version_opcode_lane_and_oversize() {
        let good = FrameHeader::new(Opcode::Exec, flags::NONE, Lane::ToolCall, 1, 16, 1, 1);

        // Re-seal a mutated header with a *valid* CRC so the specific field check is reached.
        let reseal = |mutate: &dyn Fn(&mut [u8; HEADER_SIZE])| {
            let mut raw = good.encode();
            mutate(&mut raw);
            let crc = crc32c::crc32c(&raw[..28]);
            raw[28..32].copy_from_slice(&crc.to_le_bytes());
            FrameHeader::decode(&raw)
        };

        assert_eq!(reseal(&|r| r[4] = 99), Err(ErrorCode::UnsupportedVersion));
        assert_eq!(reseal(&|r| r[5] = 0xEE), Err(ErrorCode::InvalidOpcode));
        assert_eq!(reseal(&|r| r[7] = 9), Err(ErrorCode::InvalidLane));
        assert_eq!(
            reseal(&|r| r[12..16].copy_from_slice(&(MAX_FRAME_PAYLOAD + 1).to_le_bytes())),
            Err(ErrorCode::PayloadTooLarge)
        );
        // Boundary: exactly MAX_FRAME_PAYLOAD is accepted.
        assert!(reseal(&|r| r[12..16].copy_from_slice(&MAX_FRAME_PAYLOAD.to_le_bytes())).is_ok());
    }

    #[test]
    fn every_opcode_lane_and_error_code_roundtrips() {
        for v in 0u8..=255 {
            if let Some(op) = Opcode::from_u8(v) {
                assert_eq!(op as u8, v);
            }
            if let Some(l) = Lane::from_u8(v) {
                assert_eq!(l as u8, v);
            }
        }
        assert_eq!((1u8..=0x13).filter_map(Opcode::from_u8).count(), 19);
        assert_eq!((0u8..=3).filter_map(Lane::from_u8).count(), 4);
        let mut known = 0;
        for v in 0u16..=64 {
            if let Some(c) = ErrorCode::from_u16(v) {
                assert_eq!(c as u16, v);
                assert!(!c.to_string().is_empty());
                known += 1;
            }
        }
        assert_eq!(known, 21);
        assert_eq!(Opcode::from_u8(0), None);
        assert_eq!(Lane::from_u8(4), None);
        assert_eq!(ErrorCode::from_u16(0), None);
    }

    #[test]
    fn ad_bytes_cover_exactly_the_authenticated_header_prefix() {
        let h = FrameHeader::new(Opcode::Data, flags::E2EE, Lane::BulkStream, 5, 99, 7, 2);
        let enc = h.encode();
        assert_eq!(&h.ad_bytes()[..], &enc[..28]);
    }

    #[test]
    fn schema_hash_is_blake3_and_sensitive_to_one_bit() {
        let a = schema_hash(b"{\"a\":1}");
        let b = schema_hash(b"{\"a\":2}");
        assert_ne!(a, b);
        assert_eq!(a, *blake3::hash(b"{\"a\":1}").as_bytes());
    }

    // ----- rkyv payload codecs -----

    #[test]
    fn rkyv_payloads_roundtrip_exactly() {
        let e = sample_exec();
        assert_eq!(ExecRequest::decode(&e.encode()).unwrap(), e);
        let i = sample_index();
        assert_eq!(CapIndexPayload::decode(&i.encode()).unwrap(), i);
        let d = sample_dag();
        assert_eq!(ExecDagRequest::decode(&d.encode()).unwrap(), d);
        let s = CapSchemaResponse {
            cap_id: 3,
            schema_blake3: [1u8; 32],
            schema_bytes: vec![1, 2, 3],
        };
        assert_eq!(CapSchemaResponse::decode(&s.encode()).unwrap(), s);
        let r = ResultPayload {
            status: 5,
            body: vec![7; 4096],
        };
        assert_eq!(ResultPayload::decode(&r.encode()).unwrap(), r);
        let empty = ResultPayload {
            status: 0,
            body: vec![],
        };
        assert_eq!(ResultPayload::decode(&empty.encode()).unwrap(), empty);
    }

    #[test]
    fn rkyv_view_is_zero_copy_and_works_at_any_alignment() {
        let enc = ResultPayload {
            status: 1,
            body: vec![0x5A; 1024],
        }
        .encode();
        // Place the archive at an odd offset inside a larger buffer: `unaligned` must cope.
        let mut shifted = vec![0u8; 3];
        shifted.extend_from_slice(&enc);
        let view = ResultPayload::view(&shifted[3..]).expect("valid at odd alignment");
        assert_eq!(view.status.to_native(), 1);
        assert_eq!(view.body.len(), 1024);
        // Zero copy: the archived body must point *inside* the input buffer.
        let body_ptr = view.body.as_ptr() as usize;
        let buf_start = shifted.as_ptr() as usize;
        assert!(body_ptr >= buf_start && body_ptr < buf_start + shifted.len());
    }

    #[test]
    fn rkyv_truncation_and_bitflips_never_yield_garbage_or_panic() {
        for valid in all_valid_payloads() {
            // Every strict prefix is either rejected or (never) panics.
            for cut in 0..valid.len() {
                feed_all_decoders(&valid[..cut]);
            }
            // Flip every single byte: must not panic.
            for idx in 0..valid.len() {
                let mut m = valid.clone();
                m[idx] ^= 0xFF;
                feed_all_decoders(&m);
            }
        }
        assert!(ExecRequest::decode(&[]).is_err());
        assert!(ExecRequest::decode(&[0u8; 7]).is_err());
        let enc = sample_exec().encode();
        assert!(ExecRequest::decode(&enc[..enc.len() - 1]).is_err());
    }

    #[test]
    fn rkyv_enforces_entry_and_step_caps() {
        let too_many_entries = CapIndexPayload {
            entries: (0..(MAX_CAP_INDEX_ENTRIES as u32 + 1))
                .map(|i| CapIndexEntry {
                    cap_id: i,
                    name: String::new(),
                    tags: String::new(),
                    schema_blake3: [0u8; 32],
                })
                .collect(),
        };
        assert_eq!(
            CapIndexPayload::decode(&too_many_entries.encode()),
            Err(ErrorCode::DecodeError)
        );
        let at_cap = CapIndexPayload {
            entries: too_many_entries.entries[..MAX_CAP_INDEX_ENTRIES].to_vec(),
        };
        assert!(CapIndexPayload::decode(&at_cap.encode()).is_ok());

        let step = DagStep {
            cap_id: 1,
            schema_blake3: [0u8; 32],
            arg: vec![],
        };
        let too_many_steps = ExecDagRequest {
            idempotency_key: 1,
            steps: vec![step.clone(); MAX_DAG_STEPS + 1],
        };
        assert_eq!(
            ExecDagRequest::decode(&too_many_steps.encode()),
            Err(ErrorCode::DecodeError)
        );
        let at_cap = ExecDagRequest {
            idempotency_key: 1,
            steps: vec![step; MAX_DAG_STEPS],
        };
        assert!(ExecDagRequest::decode(&at_cap.encode()).is_ok());
    }

    #[test]
    fn small_payloads_roundtrip_and_reject_garbage() {
        let e = ErrorPayload {
            code: ErrorCode::ScopeDenied,
            message: "no".into(),
        };
        assert_eq!(ErrorPayload::decode(&e.encode()).unwrap(), e);
        // Unknown error code and invalid UTF-8 message are rejected.
        assert!(ErrorPayload::decode(&[0xFF, 0xFF, 0, 0]).is_err());
        assert!(ErrorPayload::decode(&[1, 0, 2, 0, 0xFF, 0xFE]).is_err());
        assert!(ErrorPayload::decode(&[1, 0, 9, 0, b'x']).is_err());

        let w = WindowUpdatePayload {
            stream_id: 4,
            credit_delta: 65_536,
        };
        assert_eq!(WindowUpdatePayload::decode(&w.encode()).unwrap(), w);
        assert!(WindowUpdatePayload::decode(&[0u8; 7]).is_err());

        let r = ResumePayload {
            job_id: 0xABCD,
            byte_offset: 1 << 40,
        };
        assert_eq!(ResumePayload::decode(&r.encode()).unwrap(), r);
        assert!(ResumePayload::decode(&[0u8; 15]).is_err());
    }

    #[test]
    fn slab_descriptor_roundtrip_verify_and_reject() {
        let data = vec![0x11u8; 5000];
        let d = SlabDescriptor::for_bytes(&data);
        assert_eq!(SlabDescriptor::decode(&d.encode()).unwrap(), d);
        assert!(d.verify(&data));
        let mut bad = data.clone();
        bad[4999] ^= 1;
        assert!(!d.verify(&bad));
        assert!(!d.verify(&data[..4999]));
        assert!(SlabDescriptor::decode(&[0u8; 39]).is_err());
        assert!(SlabDescriptor::decode(&[0u8; 41]).is_err());
        assert_eq!(
            flags::SLAB & (flags::E2EE | flags::END_STREAM | flags::BATCH_DAG),
            0
        );
    }

    #[test]
    fn zep_canon_and_v4_opcodes_roundtrip_and_reject_trailing_bytes() {
        let e = sample_exec();
        let ec = e.encode_canon();
        assert_eq!(ExecRequest::decode_canon(&ec).unwrap(), e);
        let mut with_trail = ec.clone();
        with_trail.push(0x00);
        assert_eq!(
            ExecRequest::decode_canon(&with_trail),
            Err(ErrorCode::DecodeError)
        );

        let idx = sample_index();
        assert_eq!(
            CapIndexPayload::decode_canon(&idx.try_encode_canon().unwrap()).unwrap(),
            idx
        );
        let dag = sample_dag();
        assert_eq!(
            ExecDagRequest::decode_canon(&dag.encode_canon()).unwrap(),
            dag
        );

        let schema = CapSchemaResponse {
            cap_id: 3,
            schema_blake3: [0x22; 32],
            schema_bytes: br#"{"type":"object"}"#.to_vec(),
        };
        assert_eq!(
            CapSchemaResponse::decode_canon(&schema.encode_canon()).unwrap(),
            schema
        );

        let raw_res = ResultPayload {
            status: 0,
            body: b"ok".to_vec(),
        };
        assert_eq!(
            ResultPayload::decode_canon(&raw_res.encode_canon()).unwrap(),
            raw_res
        );

        // Multimodal TypedResultPayload (text + PNG + sealed slab descriptor)
        let slab_desc = SlabDescriptor::for_bytes(b"big-image-bytes");
        let typed = TypedResultPayload {
            status: 0,
            parts: vec![
                ContentPart::text("caption"),
                ContentPart::binary(MediaType::ImagePng, vec![0x89, b'P', b'N', b'G']),
                ContentPart::from_slab(MediaType::Pdf, &slab_desc),
            ],
        };
        let typed_enc = typed.encode_canon();
        assert_eq!(TypedResultPayload::decode_canon(&typed_enc).unwrap(), typed);
        assert_eq!(MediaType::ImagePng.mime_str(), "image/png");
        assert_eq!(
            MediaType::ArrowIpc.mime_str(),
            "application/vnd.apache.arrow.ipc"
        );

        // New v4 opcodes: PROGRESS, SUBSCRIBE, EVENT, APPROVAL_REQ, APPROVAL_RESP
        let prog = ProgressPayload {
            stream_id: 9,
            completed: 42,
            total: 100,
            stage: "compiling".into(),
        };
        assert_eq!(
            ProgressPayload::decode_canon(&prog.try_encode_canon().unwrap()).unwrap(),
            prog
        );

        let sub = SubscribePayload {
            sub_id: 7,
            unsubscribe: false,
            uri: "file:///workspace/src".into(),
        };
        assert_eq!(
            SubscribePayload::decode_canon(&sub.try_encode_canon().unwrap()).unwrap(),
            sub
        );

        let ev = EventPayload {
            sub_id: 7,
            revision: 3,
            media_type: MediaType::Json,
            uri: "file:///workspace/src/main.rs".into(),
            data: br#"{"changed":true}"#.to_vec(),
        };
        assert_eq!(
            EventPayload::decode_canon(&ev.try_encode_canon().unwrap()).unwrap(),
            ev
        );

        let areq = ApprovalReqPayload {
            approval_id: 99,
            cap_id: 8,
            args_blake3: schema_hash(b"git push origin main"),
            summary: "Push commits to origin/main".into(),
        };
        assert_eq!(
            ApprovalReqPayload::decode_canon(&areq.try_encode_canon().unwrap()).unwrap(),
            areq
        );

        let aresp = ApprovalRespPayload {
            approval_id: 99,
            approved: true,
            expires_at_unix: 1_900_000_000,
            approver_pubkey: [0x33; 32],
            signature: [0x44; 64],
        };
        let aresp_enc = aresp.encode_canon();
        assert_eq!(aresp_enc.len(), ApprovalRespPayload::ENCODED_LEN);
        assert_eq!(
            ApprovalRespPayload::decode_canon(&aresp_enc).unwrap(),
            aresp
        );
        assert_eq!(CodecKind::from_u8(1), Some(CodecKind::Canon));
        assert_eq!(CodecKind::from_u8(2), Some(CodecKind::Rkyv));
        assert_eq!(CodecKind::from_u8(3), None);
    }

    // ----- fuzzing (>= 1M random inputs, zero panics) -----

    #[test]
    fn fuzz_one_million_random_inputs_never_panic() {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
        let mut buf = vec![0u8; 512];
        for i in 0..1_000_000u32 {
            let len = (rng.next() % 513) as usize;
            rng.fill(&mut buf[..len]);
            // Bias a slice of inputs towards plausible headers covering all 19 opcodes + flags.
            if i % 8 == 0 && len >= HEADER_SIZE {
                buf[0..4].copy_from_slice(&ZEP_MAGIC);
                buf[4] = ZEP_VERSION;
                buf[5] = (rng.next() % 22) as u8;
                buf[6] = (rng.next() & 0xFF) as u8;
                buf[7] = (rng.next() % 5) as u8;
                let plen = (len - HEADER_SIZE) as u32;
                buf[12..16].copy_from_slice(&plen.to_le_bytes());
                let crc = crc32c::crc32c(&buf[..28]);
                buf[28..32].copy_from_slice(&crc.to_le_bytes());
            }
            feed_all_decoders(&buf[..len]);
        }
    }

    #[test]
    fn audit_regression_wire_bounds_utf8_flags_and_trailing_bytes() {
        // 1. 4-byte CAP_INDEX claiming MAX_CAP_INDEX_ENTRIES + 1 entries must fail without a
        //    giant allocation.
        let bomb = (MAX_CAP_INDEX_ENTRIES as u32 + 1).to_le_bytes();
        assert_eq!(
            CapIndexPayload::decode_canon(&bomb),
            Err(ErrorCode::DecodeError)
        );

        // 2. 4,000-entry CAP_INDEX round-trips identically (parity with SPEC/Python/TS).
        let big = CapIndexPayload {
            entries: (1..=4_000u32)
                .map(|i| CapIndexEntry {
                    cap_id: i,
                    name: format!("c{i}"),
                    tags: "t".into(),
                    schema_blake3: [0x11; 32],
                })
                .collect(),
        };
        assert_eq!(
            CapIndexPayload::decode_canon(&big.try_encode_canon().unwrap())
                .unwrap()
                .entries
                .len(),
            4_000
        );

        // 2b. A CAP_INDEX above the unified 4,096-entry ceiling is rejected on decode.
        let oversize = CapIndexPayload {
            entries: (1..=(MAX_CAP_INDEX_ENTRIES as u32 + 1))
                .map(|i| CapIndexEntry {
                    cap_id: i,
                    name: format!("c{i}"),
                    tags: "t".into(),
                    schema_blake3: [0x11; 32],
                })
                .collect(),
        };
        assert_eq!(
            CapIndexPayload::decode_canon(&oversize.try_encode_canon().unwrap()),
            Err(ErrorCode::DecodeError)
        );

        // 3. q03: a >64 KiB UTF-8 string is rejected, never silently truncated or split.
        let long_utf8 = "€".repeat(25_000); // 75,000 bytes (3 bytes/char)
        let ep = ErrorPayload {
            code: ErrorCode::ExecFailed,
            message: long_utf8.clone(),
        };
        assert_eq!(ep.try_encode(), Err(ErrorCode::PayloadTooLarge));
        let dec_ep = ErrorPayload::decode(&ep.encode()).unwrap();
        assert_eq!(dec_ep.code, ErrorCode::PayloadTooLarge);
        assert!(dec_ep.message.len() <= u16::MAX as usize);

        let prog = ProgressPayload {
            stream_id: 1,
            completed: 1,
            total: 2,
            stage: long_utf8,
        };
        assert_eq!(
            prog.try_encode_canon(),
            Err(ErrorCode::PayloadTooLarge),
            "over-long stage must be rejected, not truncated"
        );

        // Exactly 65,535 UTF-8 bytes is the largest legal string and round-trips intact.
        let exact = ProgressPayload {
            stream_id: 1,
            completed: 1,
            total: 2,
            stage: "a".repeat(u16::MAX as usize),
        };
        let exact_bytes = exact.try_encode_canon().unwrap();
        assert_eq!(
            ProgressPayload::decode_canon(&exact_bytes)
                .unwrap()
                .stage
                .len(),
            u16::MAX as usize
        );

        // 3b. CAP_INDEX query pagination/filter round-trips and enforces the page ceiling.
        let query = CapIndexQuery {
            offset: 2,
            limit: 16,
            filter: "fs".into(),
        };
        assert_eq!(
            CapIndexQuery::decode_canon(&query.try_encode_canon().unwrap()),
            Ok(query.clone())
        );
        assert_eq!(query.effective_limit(), 16);
        assert_eq!(
            CapIndexQuery {
                offset: 0,
                limit: 0,
                filter: String::new()
            }
            .effective_limit(),
            256
        );
        let mut bad_limit = Vec::new();
        bad_limit.extend_from_slice(&0u32.to_le_bytes());
        bad_limit.extend_from_slice(&(MAX_CAP_INDEX_PAGE + 1).to_le_bytes());
        bad_limit.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            CapIndexQuery::decode_canon(&bad_limit),
            Err(ErrorCode::DecodeError)
        );

        // 4. ErrorPayload rejects trailing bytes.
        let mut padded = ErrorPayload {
            code: ErrorCode::BadCrc,
            message: "x".into(),
        }
        .encode();
        padded.push(0x99);
        assert_eq!(ErrorPayload::decode(&padded), Err(ErrorCode::DecodeError));

        // 5. Conflicting SLAB | E2EE and SLAB | COMPRESSED_ZSTD rejected.
        let bad_flag1 = FrameHeader::new(
            Opcode::Result,
            flags::SLAB | flags::E2EE,
            Lane::ToolCall,
            1,
            40,
            1,
            1,
        )
        .encode();
        assert_eq!(FrameHeader::decode(&bad_flag1), Err(ErrorCode::DecodeError));
        let bad_flag2 = FrameHeader::new(
            Opcode::Result,
            flags::SLAB | flags::COMPRESSED_ZSTD,
            Lane::ToolCall,
            1,
            40,
            1,
            1,
        )
        .encode();
        assert_eq!(FrameHeader::decode(&bad_flag2), Err(ErrorCode::DecodeError));

        // 6. TypedResultPayload: reserved byte is now the taint flag (0/1); 2+ is rejected.
        let mut typed_raw = TypedResultPayload::ok_text("hi").encode_canon();
        typed_raw[9] = 0x01; // untrusted taint flag
        let decoded = TypedResultPayload::decode_canon(&typed_raw).unwrap();
        assert!(decoded.parts[0].is_untrusted);
        typed_raw[9] = 0x02;
        assert_eq!(
            TypedResultPayload::decode_canon(&typed_raw),
            Err(ErrorCode::DecodeError)
        );
    }

    #[test]
    fn fuzz_mutated_valid_payloads_200k_never_panic() {
        let mut rng = Xorshift(0xC0FF_EE00_DEAD_BEEF);
        let seeds = all_valid_payloads();
        for _ in 0..200_000u32 {
            let mut m = seeds[(rng.next() as usize) % seeds.len()].clone();
            let mutations = 1 + (rng.next() % 4) as usize;
            for _ in 0..mutations {
                match rng.next() % 4 {
                    0 if !m.is_empty() => {
                        let at = (rng.next() as usize) % m.len();
                        m[at] = (rng.next() >> 16) as u8;
                    }
                    1 if !m.is_empty() => {
                        let keep = (rng.next() as usize) % m.len();
                        m.truncate(keep);
                    }
                    2 => m.push((rng.next() >> 8) as u8),
                    _ if m.len() >= 4 => {
                        let at = (rng.next() as usize) % (m.len() - 3);
                        m[at..at + 4].copy_from_slice(&(rng.next() as u32).to_le_bytes());
                    }
                    _ => {}
                }
            }
            feed_all_decoders(&m);
        }
    }
}
