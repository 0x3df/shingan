//! String pools: the text the pattern rules run over.
//!
//! A pool is a newline-separated buffer of printable ASCII strings pulled
//! from a file: ASCII runs, UTF-16LE runs, and (from the `default` profile
//! up) strings recovered by the decoders in [`crate::decode`].

use crate::util::is_printable;

/// Shortest ASCII run kept, the default of `strings(1)`.
pub const MIN_ASCII: usize = 4;
/// Shortest UTF-16LE run kept, in characters.
pub const MIN_UTF16: usize = 5;

#[derive(Default)]
pub struct Pool {
    buf: Vec<u8>,
    count: usize,
    /// Where each string came from. Kept only by a pool made with
    /// [`Pool::tracked`].
    marks: Option<Marks>,
}

/// Where the strings of a pool came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The file itself: a string has an offset in the file.
    File,
    /// Content found inside the file, under this name: a string has an
    /// offset in that content.
    Inner(String),
    /// Text with no offset of its own. The label says how it was obtained.
    Derived(String),
    /// Text a decoder rebuilt from `len` bytes at `offset` of the file.
    /// `how` names the decoder, in words that follow "text".
    Decoded { how: String, offset: u64, len: u64 },
}

/// Where one pool string came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin<'a> {
    pub source: &'a Source,
    /// Offset of the string's first byte in its source.
    pub offset: Option<u64>,
    /// True when the string is stored there as UTF-16LE, two bytes a character.
    pub wide: bool,
}

/// No offset is known for this string.
const NO_OFFSET: u64 = u64::MAX;
/// Set on an offset when the string is stored as UTF-16LE.
const WIDE: u64 = 1 << 63;

#[derive(Default)]
struct Marks {
    /// For each string in order: where it starts in the pool, and its
    /// offset in its source with [`WIDE`] set for UTF-16LE.
    lines: Vec<(usize, u64)>,
    /// The first string of each source, by index into `lines`.
    sources: Vec<(usize, Source)>,
}

impl Pool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the ASCII and UTF-16LE pools for a file.
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut pool = Pool {
            buf: Vec::with_capacity(data.len() / 4),
            count: 0,
            marks: None,
        };
        pool.add_bytes(data);
        pool
    }

    /// As [`Pool::from_bytes`], and the pool remembers where each string
    /// came from, for [`Pool::origin`].
    pub fn tracked(data: &[u8]) -> Self {
        let mut pool = Pool {
            buf: Vec::with_capacity(data.len() / 4),
            count: 0,
            marks: Some(Marks {
                lines: Vec::new(),
                sources: vec![(0, Source::File)],
            }),
        };
        pool.add_bytes(data);
        pool
    }

    /// The strings added from here on come from content found inside the
    /// file, under this name.
    pub fn inner(&mut self, label: &str) {
        self.source(|| Source::Inner(label.to_string()));
    }

    /// The strings added from here on have no offset in the file. `label`
    /// says how they were obtained.
    pub fn derived(&mut self, label: &str) {
        self.source(|| Source::Derived(label.to_string()));
    }

    /// The strings added from here on were rebuilt by a decoder from the
    /// `len` bytes at `offset` of the file. `how` names the decoder, in
    /// words that follow "text".
    pub fn decoded(&mut self, how: &str, offset: usize, len: usize) {
        self.source(|| Source::Decoded {
            how: how.to_string(),
            offset: offset as u64,
            len: len as u64,
        });
    }

    fn source(&mut self, source: impl FnOnce() -> Source) {
        if let Some(marks) = &mut self.marks {
            let next = marks.lines.len();
            match marks.sources.last_mut() {
                // Nothing was added under the last source: replace it.
                Some(last) if last.0 == next => last.1 = source(),
                _ => marks.sources.push((next, source())),
            }
        }
    }

    /// Where the pool string that starts at byte `at` of the pool came
    /// from. `None` when the pool does not track that, or no string starts
    /// there.
    pub fn origin(&self, at: usize) -> Option<Origin<'_>> {
        let marks = self.marks.as_ref()?;
        let line = marks.lines.binary_search_by_key(&at, |l| l.0).ok()?;
        let source = match marks.sources.partition_point(|s| s.0 <= line) {
            0 => return None,
            n => &marks.sources[n - 1].1,
        };
        let packed = marks.lines[line].1;
        let known = packed != NO_OFFSET && matches!(source, Source::File | Source::Inner(_));
        Some(Origin {
            source,
            offset: known.then_some(packed & !WIDE),
            wide: known && packed & WIDE != 0,
        })
    }

    /// The pool string that starts at byte `at` of the pool.
    pub fn line_at(&self, at: usize) -> &[u8] {
        let rest = self.buf.get(at..).unwrap_or_default();
        &rest[..memchr::memchr(b'\n', rest).unwrap_or(rest.len())]
    }

    /// Add one string. Line breaks split it; other non-printable bytes
    /// become `?` so every pool line stays printable ASCII.
    pub fn push(&mut self, s: &str) {
        for part in s.split(['\n', '\r']) {
            if part.is_empty() {
                continue;
            }
            let start = self.buf.len();
            self.buf.extend(part.bytes().map(|b| {
                if is_printable(b) || b == b'\t' {
                    b
                } else {
                    b'?'
                }
            }));
            if self.buf.len() > start {
                self.buf.push(b'\n');
                self.count += 1;
                if let Some(marks) = &mut self.marks {
                    marks.lines.push((start, NO_OFFSET));
                }
            }
        }
    }

    /// Add the ASCII and UTF-16LE strings of `data`: the file itself, or
    /// content found inside it (an archive member, a decompressed stream).
    pub fn add_bytes(&mut self, data: &[u8]) {
        let base = data.as_ptr() as usize;
        for run in ascii_runs(data, MIN_ASCII) {
            // A run is a part of `data`: its address says where.
            self.push_bytes(run, (run.as_ptr() as usize - base) as u64);
        }
        utf16le_runs_at(data, MIN_UTF16, |at, s| {
            self.push_bytes(s, at as u64 | WIDE)
        });
    }

    fn push_bytes(&mut self, s: &[u8], offset: u64) {
        if let Some(marks) = &mut self.marks {
            marks.lines.push((self.buf.len(), offset));
        }
        self.buf.extend_from_slice(s);
        self.buf.push(b'\n');
        self.count += 1;
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The whole pool: every string followed by a line feed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn lines(&self) -> impl Iterator<Item = &[u8]> {
        self.buf
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
    }

    /// Every string with the byte of the pool it starts at.
    pub fn lines_at(&self) -> impl Iterator<Item = (usize, &[u8])> {
        let mut at = 0;
        self.buf.split(|&b| b == b'\n').filter_map(move |line| {
            let start = at;
            at += line.len() + 1;
            (!line.is_empty()).then_some((start, line))
        })
    }
}

/// Runs of printable ASCII (and tab) at least `min` bytes long.
pub fn ascii_runs(data: &[u8], min: usize) -> impl Iterator<Item = &[u8]> {
    data.split(|&b| !(is_printable(b) || b == b'\t'))
        .filter(move |run| run.len() >= min)
}

/// Runs of printable ASCII (no tab) at least `min` bytes long: `[ -~]{min,}`.
pub fn printable_runs(data: &[u8], min: usize) -> impl Iterator<Item = &[u8]> {
    data.split(|&b| !is_printable(b))
        .filter(move |run| run.len() >= min)
}

/// Runs of `min` or more printable characters stored as UTF-16LE, passed to
/// `emit` with the zero bytes removed.
pub fn utf16le_runs(data: &[u8], min: usize, mut emit: impl FnMut(&[u8])) {
    utf16le_runs_at(data, min, |_, s| emit(s));
}

/// As [`utf16le_runs`]; `emit` also gets the offset of the run in `data`.
pub fn utf16le_runs_at(data: &[u8], min: usize, mut emit: impl FnMut(usize, &[u8])) {
    let mut scratch = Vec::new();
    let mut i = 0;
    while i + 1 < data.len() {
        if is_printable(data[i]) && data[i + 1] == 0 {
            scratch.clear();
            let mut j = i;
            while j + 1 < data.len() && is_printable(data[j]) && data[j + 1] == 0 {
                scratch.push(data[j]);
                j += 2;
            }
            if scratch.len() >= min {
                emit(i, &scratch);
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(pool: &Pool) -> Vec<String> {
        pool.lines()
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect()
    }

    #[test]
    fn ascii_and_utf16_pools() {
        let mut data = b"\x00\x01abc\x00hello world\x02".to_vec();
        data.extend("wide string".encode_utf16().flat_map(u16::to_le_bytes));
        data.extend([0xff, 0xfe]);
        let pool = Pool::from_bytes(&data);
        assert_eq!(lines(&pool), ["hello world", "wide string"]);
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn short_runs_are_dropped() {
        let mut data = b"abc\x01\x02".to_vec();
        data.extend("four".encode_utf16().flat_map(u16::to_le_bytes));
        assert!(Pool::from_bytes(&data).is_empty());
    }

    #[test]
    fn a_tracked_pool_says_where_each_string_came_from() {
        let mut data = b"\x00\x01abc\x00hello world\x02".to_vec();
        let wide_at = data.len();
        data.extend("wide string".encode_utf16().flat_map(u16::to_le_bytes));
        data.extend([0xff, 0xfe]);
        let mut pool = Pool::tracked(&data);
        pool.derived("a decoder");
        pool.push("decoded one\ndecoded two");
        pool.inner("member.txt");
        pool.add_bytes(b"\x01\x02inner text");
        pool.derived("never used");
        pool.derived("a note");
        pool.push("noted");
        pool.decoded("decoded from base64", 40, 12);
        pool.push("rebuilt");

        let got: Vec<(String, Source, Option<u64>, bool)> = pool
            .lines_at()
            .map(|(at, line)| {
                assert_eq!(pool.line_at(at), line);
                let o = pool.origin(at).expect("every string has an origin");
                (
                    String::from_utf8_lossy(line).into_owned(),
                    o.source.clone(),
                    o.offset,
                    o.wide,
                )
            })
            .collect();
        let derived = |l: &str| Source::Derived(l.to_string());
        assert_eq!(
            got,
            [
                ("hello world".to_string(), Source::File, Some(6), false),
                (
                    "wide string".to_string(),
                    Source::File,
                    Some(wide_at as u64),
                    true
                ),
                ("decoded one".to_string(), derived("a decoder"), None, false),
                ("decoded two".to_string(), derived("a decoder"), None, false),
                (
                    "inner text".to_string(),
                    Source::Inner("member.txt".to_string()),
                    Some(2),
                    false
                ),
                ("noted".to_string(), derived("a note"), None, false),
                (
                    "rebuilt".to_string(),
                    Source::Decoded {
                        how: "decoded from base64".to_string(),
                        offset: 40,
                        len: 12
                    },
                    None,
                    false
                ),
            ]
        );
        // The offsets point at the strings.
        assert_eq!(&data[6..17], b"hello world");
        assert_eq!(&data[wide_at..wide_at + 2], b"w\0");
        // Not the start of a string, and a pool that does not track.
        assert!(pool.origin(1).is_none());
        assert!(Pool::from_bytes(&data).origin(0).is_none());
        assert_eq!(
            lines(&Pool::from_bytes(&data)),
            lines(&Pool::tracked(&data))
        );
    }

    #[test]
    fn push_splits_lines_and_masks_control_bytes() {
        let mut pool = Pool::new();
        pool.push("one\ntwo\x01three\r\n");
        assert_eq!(lines(&pool), ["one", "two?three"]);
    }
}
