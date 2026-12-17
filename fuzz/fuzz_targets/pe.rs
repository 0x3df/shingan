//! PE structure and resources, with the COFF string and symbol tables.

#![no_main]
use shingan::finding::Out;
use shingan::pe;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut out = Out::default();
    let _ = pe::check(data, true, &mut out);
    pe::check_resources(data, "sample.exe", &mut out);
});
