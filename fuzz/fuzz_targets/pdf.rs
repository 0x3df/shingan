//! PDF documents: names, streams and their filters, hex strings.

#![no_main]
use shingan::finding::Out;
use shingan::formats::Cx;
use shingan::pdf;
use shingan::strings::Pool;
use libfuzzer_sys::fuzz_target;

const BUDGET: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    let (mut pool, mut out) = (Pool::new(), Out::default());
    let mut cx = Cx::new(&mut pool, &mut out, true);
    cx.budget = BUDGET;
    pdf::check(data, &mut cx);
    assert!(cx.budget <= BUDGET);
});
