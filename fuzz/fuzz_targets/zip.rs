//! ZIP archives and the Office documents built on them: the reader, and
//! the check that lists and opens the members.

#![no_main]
use shingan::finding::Out;
use shingan::formats::Cx;
use shingan::strings::Pool;
use shingan::{archive, zip};
use libfuzzer_sys::fuzz_target;

const LIMIT: usize = 1 << 16;
const BUDGET: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    if let Some(parsed) = zip::Archive::parse(data) {
        for entry in parsed.entries.iter().take(64) {
            let _ = parsed.extent(entry);
            let _ = parsed.peek(entry, 4096);
            if let Ok(content) = parsed.read(entry, LIMIT, true) {
                assert!(content.len() <= LIMIT);
            }
        }
    }
    let _ = archive::kind(data);
    let (mut pool, mut out) = (Pool::new(), Out::default());
    let mut cx = Cx::new(&mut pool, &mut out, true);
    cx.budget = BUDGET;
    archive::check(data, "docx", &mut cx);
    assert!(cx.budget <= BUDGET);
});
