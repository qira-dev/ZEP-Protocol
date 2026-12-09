//! Deterministic Zstd payload compression for `flags::COMPRESSED_ZSTD (0x02)`.
//!
//! The frame payload is compressed **before** AEAD encryption, so the receiver decrypts first and
//! only then inflates. Inflation is hard-capped at [`MAX_DECOMPRESSED_BYTES`] (16 MiB) so a
//! zip-bomb cannot exhaust memory, and a malformed stream is rejected as `DecodeError`.

use crate::ErrorCode;

/// Hard cap on the inflated size of a `COMPRESSED_ZSTD` payload (zip-bomb defense).
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Compresses `payload` with Zstd at `level` (1–19; 3 is the normal default).
pub fn zstd_compress(payload: &[u8], level: i32) -> Result<Vec<u8>, ErrorCode> {
    zstd::stream::encode_all(payload, level).map_err(|_| ErrorCode::ExecFailed)
}

/// Inflates a Zstd payload, rejecting streams that decode to more than
/// [`MAX_DECOMPRESSED_BYTES`] or that are structurally invalid.
pub fn zstd_decompress(payload: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    use std::io::Read;

    let mut decoder =
        zstd::stream::read::Decoder::new(payload).map_err(|_| ErrorCode::DecodeError)?;
    // Cap Zstd decompression window to 16 MiB (2^24) to prevent large-window memory DoS.
    decoder
        .window_log_max(24)
        .map_err(|_| ErrorCode::DecodeError)?;
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take((MAX_DECOMPRESSED_BYTES as u64) + 1)
        .read_to_end(&mut out)
        .map_err(|_| ErrorCode::DecodeError)?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(ErrorCode::PayloadTooLarge);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zstd_roundtrip_binary_payload() {
        let payload: Vec<u8> = (0..1024u32).flat_map(|v| v.to_le_bytes()).collect();
        let compressed = zstd_compress(&payload, 3).unwrap();
        assert!(compressed.len() < payload.len());
        assert_eq!(zstd_decompress(&compressed).unwrap(), payload);
    }

    #[test]
    fn zstd_rejects_zip_bomb_and_corrupt_stream() {
        // 17 MiB of zeros compresses to a tiny frame but inflates past the 16 MiB cap.
        let bomb = vec![0u8; MAX_DECOMPRESSED_BYTES + 1024 * 1024];
        let compressed = zstd_compress(&bomb, 3).unwrap();
        assert_eq!(
            zstd_decompress(&compressed),
            Err(ErrorCode::PayloadTooLarge)
        );

        assert_eq!(
            zstd_decompress(b"not a zstd frame"),
            Err(ErrorCode::DecodeError)
        );
    }
}
