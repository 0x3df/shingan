//! Mach-O structure, thin and universal.

#![no_main]
use shingan::finding::Out;
use shingan::macho;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut out = Out::default();
    macho::check(data, &mut out);
});
