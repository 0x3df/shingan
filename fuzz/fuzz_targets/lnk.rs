//! Windows shortcuts.

#![no_main]
use shingan::finding::Out;
use shingan::formats::Cx;
use shingan::lnk;
use shingan::strings::Pool;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = lnk::parse(data);
    let (mut pool, mut out) = (Pool::new(), Out::default());
    let mut cx = Cx::new(&mut pool, &mut out, true);
    cx.budget = 1 << 20;
    lnk::check(data, &mut cx);
});
