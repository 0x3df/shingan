//! gzip files: the header, and the content opened like an archive member.

#![no_main]
use shingan::archive;
use shingan::finding::Out;
use shingan::formats::Cx;
use shingan::strings::Pool;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (mut pool, mut out) = (Pool::new(), Out::default());
    let mut cx = Cx::new(&mut pool, &mut out, true);
    cx.budget = 1 << 20;
    archive::check_gzip(data, &mut cx);
});
