//! The decompressor for VBA module source.

#![no_main]
use shingan::ole;
use libfuzzer_sys::fuzz_target;

const LIMIT: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    assert!(ole::vba_decompress(data, LIMIT).len() <= LIMIT);
    assert!(ole::vba_decompress(data, 100).len() <= 100);
});
