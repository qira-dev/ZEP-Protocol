#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() >= zep_wire::HEADER_SIZE {
        let mut raw = [0u8; zep_wire::HEADER_SIZE];
        raw.copy_from_slice(&data[..zep_wire::HEADER_SIZE]);
        let _ = zep_wire::FrameHeader::decode(&raw);
    }
});
