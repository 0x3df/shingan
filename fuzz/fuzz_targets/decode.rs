//! The decoders that add to the string pool: base64, XOR, reversed runs.

#![no_main]
use shingan::decode;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let found = decode::decode_pools(data);
    assert!(found.len() <= decode::MAX_OUTPUT);
    assert!(found.iter().all(|s| s.text.len() <= decode::MAX_LEN));
    // The bytes a string says it was decoded from are bytes of the input.
    assert!(
        found
            .iter()
            .all(|s| s.offset.checked_add(s.len).is_some_and(|end| end <= data.len()))
    );
});
