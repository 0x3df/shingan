//! The metadata of a managed program: the streams, the tables and the heaps.

#![no_main]
use libfuzzer_sys::fuzz_target;
use shingan::dotnet;
use shingan::finding::Out;

fuzz_target!(|data: &[u8]| {
    let mut out = Out::default();
    dotnet::check(Ok(data), true, &mut out);
});
