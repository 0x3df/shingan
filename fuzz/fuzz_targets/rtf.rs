//! RTF documents: the hex of embedded objects and their OLE 1.0 headers.

#![no_main]
use shingan::finding::Out;
use shingan::formats::Cx;
use shingan::rtf;
use shingan::strings::Pool;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (mut pool, mut out) = (Pool::new(), Out::default());
    let mut cx = Cx::new(&mut pool, &mut out, true);
    cx.budget = 1 << 20;
    rtf::check(data, &mut cx);
});
