#![forbid(unsafe_code)]

use crate::SecError;

/// Computes the canonical 32-byte BLAKE3 digest of a tool schema.
pub fn hash_schema(schema_bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(schema_bytes).as_bytes()
}

/// Constant-time comparison of expected vs. actual BLAKE3 schema hash.
/// Returns `Err(SecError::SchemaDrift)` if a single bit differs.
pub fn verify_schema_pin(expected: &[u8; 32], actual: &[u8; 32]) -> Result<(), SecError> {
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(actual.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(SecError::SchemaDrift)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_pin_detects_single_bit_drift() {
        let h1 = hash_schema(br#"{"type":"object","required":["path"]}"#);
        let h2 = hash_schema(br#"{"type":"object","required":["path"]}"#);
        assert!(verify_schema_pin(&h1, &h2).is_ok());

        let mut drifted = h1;
        drifted[31] ^= 0x01;
        assert_eq!(verify_schema_pin(&h1, &drifted), Err(SecError::SchemaDrift));
    }
}
