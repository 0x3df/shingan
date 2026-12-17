//! ELF structure.

#![no_main]
use shingan::elf;
use shingan::finding::Out;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut out = Out::default();
    elf::check(data, &mut out);
});
