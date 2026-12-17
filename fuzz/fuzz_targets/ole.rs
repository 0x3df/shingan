//! OLE compound files: the sector chains, the directory, and what the
//! check reads out of the streams (macros, packages, workbooks, messages).

#![no_main]
use shingan::finding::Out;
use shingan::formats::Cx;
use shingan::ole;
use shingan::strings::Pool;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (mut pool, mut out) = (Pool::new(), Out::default());
    let mut cx = Cx::new(&mut pool, &mut out, true);
    cx.budget = 1 << 20;
    ole::check(data, &mut cx);
    ole::check_classes(data, &mut cx);
});
