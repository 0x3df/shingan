//! Formats that carry other content: archives, Office documents, shortcuts.
//!
//! Each format has a module with one `check`. A check reports what the
//! structure shows, and adds to the string pool the text the format hides
//! from a plain strings pass: a compressed member, a macro's source, a
//! shortcut's arguments. Content found inside is checked in turn, a few
//! levels deep, and every read is capped.
//!
//! One budget covers everything read out of a file, at every level. It is
//! charged with the bytes a read produced, never with a size the file
//! declares: a declared size is the file's own claim, and it costs nothing
//! to make it small or large.

use crate::finding::Out;
use crate::severity::Severity;
use crate::strings::Pool;
use crate::{archive, lnk, ole, pdf, pe, rtf};

/// Levels of content-inside-content that are opened.
pub const MAX_DEPTH: u8 = 3;
/// Most bytes of inner content read from one file.
pub const INNER_BUDGET: usize = 64 << 20;
/// Largest single inner item read.
pub const MAX_ITEM: usize = 16 << 20;

/// File name extensions Windows runs, mounts or hands to a script host
/// when the file is opened.
pub const RUNS_WHEN_OPENED: [&str; 41] = [
    "exe",
    "dll",
    "scr",
    "com",
    "pif",
    "cpl",
    "msi",
    "msp",
    "lnk",
    "js",
    "jse",
    "vbs",
    "vbe",
    "wsf",
    "wsh",
    "hta",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "jar",
    "chm",
    "url",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "appx",
    "msix",
    "appinstaller",
    "reg",
    "sct",
    "xll",
    "wll",
    "one",
    "library-ms",
    "search-ms",
    "settingcontent-ms",
    "application",
    "msc",
    "diagcab",
];

/// The lowercase extension of a name: the text after its last dot.
pub fn extension_of(name: &str) -> String {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    file.rsplit_once('.')
        .map(|(_, e)| e.trim_end().to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn runs_when_opened(name: &str) -> bool {
    RUNS_WHEN_OPENED.contains(&extension_of(name).as_str())
}

/// A name from inside a file, safe to print: printable ASCII, cut to length.
pub fn shown(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect();
    if clean.chars().count() > 96 {
        format!("{}...", crate::util::truncate_chars(&clean, 96))
    } else {
        clean
    }
}

/// What a check works with.
pub struct Cx<'a> {
    pub pool: &'a mut Pool,
    pub out: &'a mut Out,
    /// False for the light profile: structure only, nothing decompressed
    /// into the pool.
    pub deep: bool,
    /// Bytes of inner content that may still be read.
    pub budget: usize,
    pub depth: u8,
}

impl<'a> Cx<'a> {
    pub fn new(pool: &'a mut Pool, out: &'a mut Out, deep: bool) -> Self {
        Cx {
            pool,
            out,
            deep,
            budget: INNER_BUDGET,
            depth: 0,
        }
    }

    /// The most bytes the next read may produce: `cap`, or what is left of
    /// the budget when that is less. Zero when the budget is spent.
    pub fn room(&self, cap: usize) -> usize {
        cap.min(self.budget)
    }

    /// Take from the budget the `n` bytes a read produced.
    pub fn charge(&mut self, n: usize) {
        self.budget = self.budget.saturating_sub(n);
    }

    pub fn add(
        &mut self,
        severity: Severity,
        category: &str,
        check: &str,
        text: impl Into<String>,
    ) {
        self.out.add(severity, category, check, text);
    }

    /// Content found inside the file: add its strings, say so if it is a
    /// program, and check it as its own format. Findings are reported
    /// under `label`.
    pub fn nested(&mut self, label: &str, bytes: &[u8]) {
        self.inner(label, bytes, true);
    }

    /// As [`Cx::nested`]. `named` says whether `label` is a file name the
    /// content came with, or only a description of where it was found.
    pub fn inner(&mut self, label: &str, bytes: &[u8], named: bool) {
        let label = shown(label);
        if self.deep {
            self.pool.inner(&label);
            self.pool.add_bytes(bytes);
        }
        if pe::is_pe(bytes) {
            let severity = if named && runs_when_opened(&label) {
                Severity::Med
            } else {
                Severity::High
            };
            self.out.add(
                severity,
                "inner-pe",
                "formats",
                format!(
                    "{label}: a Windows program (PE), {}{}",
                    crate::util::human_size(bytes.len() as u64),
                    if severity == Severity::High && named {
                        ", under a name that does not say so"
                    } else {
                        ""
                    }
                ),
            );
            self.out.field(
                "the first bytes of the content: an MZ header that points at a PE signature",
            );
            self.out
                .read_inner(&label, "the MZ header", bytes, 0, bytes.len().min(64));
            if let Some(pe_at) = bytes
                .get(0x3c..0x40)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                .filter(|&at| bytes.get(at..at.saturating_add(4)) == Some(b"PE\0\0"))
            {
                self.out
                    .read_inner(&label, "the PE signature and file header", bytes, pe_at, 24);
            }
            return;
        }
        if self.depth >= MAX_DEPTH {
            return;
        }
        let Some(kind) = sniff(bytes) else { return };
        let mut inner = Out::default();
        let mut cx = Cx {
            pool: &mut *self.pool,
            out: &mut inner,
            deep: self.deep,
            budget: self.budget,
            depth: self.depth + 1,
        };
        check(kind, bytes, &extension_of(&label), &mut cx);
        self.budget = cx.budget;
        for mut finding in inner.findings {
            // The summary line of the inner file adds nothing at this level.
            if finding.severity == Severity::Info {
                continue;
            }
            finding.description = format!("{label}: {}", finding.description);
            // What the finding read, it read in this content.
            if let Some(evidence) = finding.evidence.as_deref_mut() {
                evidence.inside(&label, bytes);
            }
            self.out.findings.push(finding);
        }
    }
}

/// The format of a file this module knows, from its first bytes.
pub fn sniff(data: &[u8]) -> Option<&'static str> {
    if ole::is_ole(data) {
        return Some("ole");
    }
    if lnk::is_lnk(data) {
        return Some("lnk");
    }
    if archive::is_gzip(data) {
        return Some("gzip");
    }
    if rtf::is_rtf(data) {
        return Some("rtf");
    }
    if pdf::is_pdf(data) {
        return Some("pdf");
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return Some(archive::kind(data));
    }
    None
}

/// Run the check for `kind`, a value [`sniff`] returned.
pub fn check(kind: &str, data: &[u8], extension: &str, cx: &mut Cx) {
    match kind {
        "zip" | "ooxml" => archive::check(data, extension, cx),
        "gzip" => archive::check_gzip(data, cx),
        "ole" => ole::check(data, cx),
        "lnk" => lnk::check(data, cx),
        "pdf" => pdf::check(data, cx),
        "rtf" => rtf::check(data, cx),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_and_names() {
        assert_eq!(extension_of("dir/Invoice.PDF.EXE"), "exe");
        assert_eq!(extension_of("a.b\\c"), "");
        assert_eq!(extension_of("padded.scr   "), "scr");
        assert!(runs_when_opened("x.Lnk") && !runs_when_opened("x.txt"));
        assert_eq!(shown("a\u{202e}b\n"), "a?b?");
        assert_eq!(shown(&"x".repeat(200)).len(), 99);
    }

    #[test]
    fn a_program_found_inside_shows_the_headers_that_say_so() {
        let program = crate::testutil::PeBuilder::default().build();
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.nested("docs/readme.txt", &program);
        let finding = out
            .findings
            .iter()
            .find(|f| f.category == "inner-pe")
            .expect("inner-pe");
        let evidence = finding.evidence.as_deref().expect("evidence");
        assert_eq!(evidence.facts.len(), 1);
        let parts: Vec<(&str, Option<u64>, &[u8])> = evidence
            .matches
            .iter()
            .map(|m| {
                let crate::evidence::Place::Inner { label, offset } = &m.place else {
                    panic!("{m:?}")
                };
                assert_eq!(label, "docs/readme.txt");
                assert!(m.read);
                (m.part.as_str(), *offset, m.bytes.as_slice())
            })
            .collect();
        let pe_at = u32::from_le_bytes(program[0x3c..0x40].try_into().unwrap()) as usize;
        assert_eq!(
            parts,
            [
                ("the MZ header", Some(0), &program[..64]),
                (
                    "the PE signature and file header",
                    Some(pe_at as u64),
                    &program[pe_at..pe_at + 24]
                ),
            ]
        );
    }

    #[test]
    fn the_budget_runs_out() {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        assert_eq!(cx.room(MAX_ITEM), MAX_ITEM);
        cx.charge(INNER_BUDGET - 10);
        assert_eq!(cx.room(MAX_ITEM), 10);
        cx.charge(MAX_ITEM);
        assert_eq!(cx.room(MAX_ITEM), 0);
    }
}
