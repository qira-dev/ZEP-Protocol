#![no_main]

use libfuzzer_sys::fuzz_target;
use zep_wire::{
    CapIndexPayload, ErrorPayload, ExecDagRequest, ProgressPayload, SubscribePayload,
    TypedResultPayload,
};

fuzz_target!(|data: &[u8]| {
    // Every decoder must return an error instead of panicking or over-allocating.
    let _ = CapIndexPayload::decode_canon(data);
    let _ = ExecDagRequest::decode_canon(data);
    let _ = TypedResultPayload::decode_canon(data);
    let _ = ProgressPayload::decode_canon(data);
    let _ = SubscribePayload::decode_canon(data);
    let _ = ErrorPayload::decode(data);
});
