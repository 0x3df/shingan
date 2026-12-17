//! PDF documents.
//!
//! A PDF's risky parts are few and have names: JavaScript, actions that run
//! on open, a launch action, attachments. The names are counted wherever
//! they are, also when written with hex escapes and when inside compressed
//! object streams. Compressed streams and hex strings are decoded so the
//! text in them reaches the pattern rules.

use crate::formats::{Cx, MAX_ITEM};
use crate::severity::Severity::{High, Info, Low, Med};
use crate::util::{human_size, is_printable, offset_in};
use memchr::{memchr, memchr_iter, memmem};
use std::io::Read;
use std::ops::Range;

const CHECK: &str = "pdf";
/// Most streams decoded in one document.
const MAX_STREAMS: usize = 4096;
/// Largest output kept from one stream.
const MAX_STREAM_OUT: usize = 8 << 20;
/// The header is looked for in this many bytes at the start.
const HEADER_SPAN: usize = 1024;
/// A stream with this many filters or more is reported.
const LAYERED_FILTERS: usize = 3;
/// Bytes after the last `%%EOF` that are not white space: this many or more
/// are reported.
const TRAILING_MIN: usize = 512;
/// What the evidence calls the bytes a check was given, when they are
/// content found inside the file and not the file itself.
const INNER: &str = crate::evidence::HERE;

/// Note that the finding just added read `len` bytes at `offset` of `data`,
/// the bytes the check was given: the file's own when the check runs on the
/// file, content found inside it otherwise.
fn read_at(cx: &mut Cx, data: &[u8], part: &str, offset: usize, len: usize) {
    if cx.depth == 0 {
        cx.out.read(part, offset, len);
    } else {
        cx.out.read_inner(INNER, part, data, offset, len);
    }
}

const NAMES: [&str; 16] = [
    "JS",
    "JavaScript",
    "OpenAction",
    "AA",
    "Launch",
    "EmbeddedFile",
    "XFA",
    "RichMedia",
    "GoToE",
    "GoToR",
    "SubmitForm",
    "ImportData",
    "Encrypt",
    "ObjStm",
    "URI",
    "AcroForm",
];

pub fn is_pdf(data: &[u8]) -> bool {
    memmem::find(&data[..data.len().min(HEADER_SPAN)], b"%PDF-").is_some()
}

fn is_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0 || b"/[]<>(){}%".contains(&b)
}

/// Where a name is written.
#[derive(Clone, Copy)]
struct NameAt {
    /// The decoded stream it is in, as its number among the ones kept; or
    /// `None` for the bytes the check was given.
    kept: Option<usize>,
    offset: usize,
    len: usize,
}

/// How often each of [`NAMES`] appears, and the ones written with escapes.
#[derive(Default)]
struct Seen {
    counts: [usize; NAMES.len()],
    /// Where each name is first written.
    first: [Option<NameAt>; NAMES.len()],
    /// Names of interest as they were written, when hex escapes spelled
    /// ordinary letters.
    disguised: Vec<String>,
    /// For each of `disguised`: the name it spells, and where it is.
    disguised_at: Vec<(&'static str, Option<NameAt>)>,
}

impl Seen {
    fn of(&self, name: &str) -> usize {
        NAMES
            .iter()
            .position(|n| *n == name)
            .map_or(0, |i| self.counts[i])
    }

    /// Where `name` is first written.
    fn first_of(&self, name: &str) -> Option<NameAt> {
        NAMES
            .iter()
            .position(|n| *n == name)
            .and_then(|i| self.first[i])
    }

    /// True when a name's place is in the decoded stream that is, or would
    /// be, number `kept` of the ones kept.
    fn points_into(&self, kept: usize) -> bool {
        self.first
            .iter()
            .chain(self.disguised_at.iter().map(|(_, at)| at))
            .flatten()
            .any(|at| at.kept == Some(kept))
    }
}

/// Every name token (`/Name`) in `data`, with `#xx` escapes decoded.
/// `visit` gets the decoded name and whether an escape spelled a letter or
/// digit.
fn each_name(data: &[u8], mut visit: impl FnMut(&[u8], bool, &[u8])) {
    let mut name = Vec::with_capacity(64);
    for start in memchr_iter(b'/', data) {
        name.clear();
        let mut disguised = false;
        let mut i = start + 1;
        while i < data.len() && name.len() < 64 && !is_delimiter(data[i]) {
            let hex = |at: usize| data.get(at).and_then(|&b| (b as char).to_digit(16));
            if data[i] == b'#'
                && let (Some(hi), Some(lo)) = (hex(i + 1), hex(i + 2))
            {
                let byte = (hi * 16 + lo) as u8;
                disguised |= byte.is_ascii_alphanumeric();
                name.push(byte);
                i += 3;
            } else {
                name.push(data[i]);
                i += 1;
            }
        }
        if !name.is_empty() {
            visit(&name, disguised, &data[start..i]);
        }
    }
}

/// Count the names in `data`. `kept` says what `data` is: `None` for the
/// bytes the check was given, or the number a decoded stream gets if it is
/// kept.
fn count_names(data: &[u8], kept: Option<usize>, seen: &mut Seen) {
    each_name(data, |name, disguised, written| {
        if let Some(i) = NAMES.iter().position(|n| n.as_bytes() == name) {
            seen.counts[i] += 1;
            let at = offset_in(data, written).map(|offset| NameAt {
                kept,
                offset,
                len: written.len(),
            });
            if seen.first[i].is_none() {
                seen.first[i] = at;
            }
            if disguised && seen.disguised.len() < 8 {
                seen.disguised
                    .push(String::from_utf8_lossy(written).into_owned());
                seen.disguised_at.push((NAMES[i], at));
            }
        }
    });
}

/// The object number and generation in front of an `obj` keyword: `12 0`.
fn object_id(before: &[u8]) -> Option<String> {
    let digits = |bytes: &[u8]| {
        bytes
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let generation = digits(before);
    let rest = &before[..before.len() - generation];
    let gap = rest
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_whitespace())
        .count();
    let rest = &rest[..rest.len() - gap];
    let number = digits(rest);
    if generation == 0 || gap == 0 || number == 0 || generation > 5 || number > 10 {
        return None;
    }
    Some(format!(
        "{} {}",
        String::from_utf8_lossy(&rest[rest.len() - number..]),
        String::from_utf8_lossy(&before[before.len() - generation..])
    ))
}

/// What the byte at `at` belongs to: `object 12 0` when it is behind that
/// object's `obj` keyword with no `endobj` between, `trailer dictionary`
/// when it is behind the `trailer` keyword in the same way.
fn holder(data: &[u8], at: usize) -> Option<String> {
    let before = data.get(..at)?;
    let closed = memmem::rfind(before, b"endobj").map_or(0, |p| p + 6);
    let open = before.get(closed..)?;
    let trailer = memmem::rfind(open, b"trailer")
        .filter(|&t| open.get(t + 7).is_none_or(|&b| is_delimiter(b)));
    // The last ` obj` with an object number in front of it: text in a
    // string may spell the keyword too.
    let mut end = open.len();
    for _ in 0..8 {
        let Some(keyword) = memmem::rfind(&open[..end], b" obj") else {
            break;
        };
        end = keyword;
        if trailer.is_some_and(|t| t > keyword) {
            break;
        }
        let ends_there = open.get(keyword + 4).is_none_or(|&b| is_delimiter(b));
        if let Some(id) = object_id(&open[..keyword]).filter(|_| ends_there) {
            return Some(format!("object {id}"));
        }
    }
    trailer.map(|_| "trailer dictionary".to_string())
}

/// Where the string behind a name ends, `from` being the end of the name:
/// a literal string `( )` or a hex string `< >`, after white space. `None`
/// when something else follows, or the string has no end.
fn string_end(data: &[u8], from: usize) -> Option<usize> {
    let space = data
        .get(from..)?
        .iter()
        .take_while(|b| b.is_ascii_whitespace())
        .count();
    let start = from.checked_add(space)?;
    match *data.get(start)? {
        b'(' => {
            let mut depth = 0usize;
            let mut i = start;
            while let Some(&b) = data.get(i) {
                match b {
                    b'\\' => i += 1,
                    b'(' => depth += 1,
                    b')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        b'<' if data.get(start + 1) != Some(&b'<') => {
            memchr(b'>', data.get(start..)?).map(|p| start + p + 1)
        }
        _ => None,
    }
}

fn inflate(data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    // What was produced before an error is kept: a damaged or cut stream
    // still gives its beginning.
    let _ = flate2::read::ZlibDecoder::new(data)
        .take(limit as u64)
        .read_to_end(&mut out);
    out
}

fn hex_decode(data: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = data
        .iter()
        .take_while(|&&b| b != b'>')
        .filter_map(|&b| (b as char).to_digit(16).map(|d| d as u8))
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] * 16 + pair.get(1).copied().unwrap_or(0))
        .collect()
}

/// The first `limit` bytes, or a few more: one `z` is four bytes.
fn ascii85_decode(data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().min(limit));
    let mut group = [0u8; 5];
    let mut have = 0;
    let body = data.strip_prefix(b"<~").unwrap_or(data);
    for &b in body {
        if out.len() >= limit {
            return out;
        }
        match b {
            b'~' => break,
            b'z' if have == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group[have] = b - b'!';
                have += 1;
                if have == 5 {
                    let value = group
                        .iter()
                        .fold(0u32, |v, &d| v.wrapping_mul(85).wrapping_add(u32::from(d)));
                    out.extend_from_slice(&value.to_be_bytes());
                    have = 0;
                }
            }
            _ => {}
        }
    }
    if have > 1 {
        group[have..].fill(84);
        let value = group
            .iter()
            .fold(0u32, |v, &d| v.wrapping_mul(85).wrapping_add(u32::from(d)));
        out.extend_from_slice(&value.to_be_bytes()[..have - 1]);
    }
    out
}

/// The filters a stream's dictionary names, in order, in their long form.
fn filters_of(dictionary: &[u8]) -> Vec<&'static str> {
    let mut filters = Vec::new();
    each_name(dictionary, |name, _, _| {
        filters.extend(match name {
            b"FlateDecode" | b"Fl" => Some("FlateDecode"),
            b"ASCIIHexDecode" | b"AHx" => Some("ASCIIHexDecode"),
            b"ASCII85Decode" | b"A85" => Some("ASCII85Decode"),
            b"LZWDecode" | b"LZW" => Some("LZWDecode"),
            b"RunLengthDecode" | b"RL" => Some("RunLengthDecode"),
            b"DCTDecode" | b"DCT" => Some("DCTDecode"),
            b"JPXDecode" => Some("JPXDecode"),
            b"CCITTFaxDecode" | b"CCF" => Some("CCITTFaxDecode"),
            b"JBIG2Decode" => Some("JBIG2Decode"),
            _ => None,
        });
    });
    filters
}

/// One stream: where its bytes are and what its dictionary says.
struct Stream<'a> {
    offset: usize,
    body: &'a [u8],
    filters: Vec<&'static str>,
    /// The bytes read as its dictionary: what stands in front of the
    /// `stream` keyword.
    dictionary: Range<usize>,
}

impl Stream<'_> {
    /// What the evidence calls the stream: `object 12 0` when its object's
    /// number can be read.
    fn name(&self, data: &[u8]) -> String {
        holder(data, self.dictionary.end)
            .unwrap_or_else(|| format!("the stream at offset 0x{:X}", self.offset))
    }
}

fn streams(data: &[u8]) -> Vec<Stream<'_>> {
    let mut found = Vec::new();
    let mut from = 0;
    while found.len() < MAX_STREAMS {
        let Some(at) = memmem::find(&data[from..], b"stream").map(|p| p + from) else {
            break;
        };
        from = at + 6;
        if data[..at].ends_with(b"end") {
            continue;
        }
        let start = match data.get(at + 6..at + 8) {
            Some([b'\r', b'\n']) => at + 8,
            Some([b'\n', _]) | Some([b'\r', _]) => at + 7,
            _ => continue,
        };
        let end = memmem::find(&data[start..], b"endstream").map_or(data.len(), |p| p + start);
        // The dictionary is what stands between the previous object's end
        // and this keyword.
        let window = &data[at.saturating_sub(2048)..at];
        let window = match memmem::rfind(window, b"endobj") {
            Some(p) => &window[p + 6..],
            None => window,
        };
        let mut body = &data[start..end];
        body = body.strip_suffix(b"\n").unwrap_or(body);
        body = body.strip_suffix(b"\r").unwrap_or(body);
        found.push(Stream {
            offset: start,
            body,
            filters: filters_of(window),
            dictionary: at - window.len()..at,
        });
        from = end;
    }
    found
}

/// Undo the filters this module knows. `None` when the stream is an image,
/// or uses a filter that is not decoded. Every filter's output is cut to
/// what the budget has room for, and charged to it.
fn decode(stream: &Stream, cx: &mut Cx) -> Option<Vec<u8>> {
    if !stream
        .filters
        .iter()
        .all(|f| matches!(*f, "FlateDecode" | "ASCIIHexDecode" | "ASCII85Decode"))
    {
        return None;
    }
    let mut bytes: Option<Vec<u8>> = None;
    for filter in &stream.filters {
        let input = bytes.as_deref().unwrap_or(stream.body);
        let limit = cx.room(MAX_STREAM_OUT);
        let mut output = match *filter {
            "FlateDecode" => inflate(input, limit),
            "ASCIIHexDecode" => hex_decode(&input[..input.len().min(limit.saturating_mul(2))]),
            _ => ascii85_decode(input, limit),
        };
        output.truncate(limit);
        cx.charge(output.len());
        bytes = Some(output);
    }
    bytes
}

/// Hex strings (`<48656c6c6f>`) that decode to text, as that text.
/// `in_file` says that `data` is the scanned file itself: each string then
/// names the bytes of the file it was decoded from.
fn hex_strings(data: &[u8], in_file: bool, cx: &mut Cx) {
    for start in memchr_iter(b'<', data) {
        let rest = &data[start + 1..];
        if rest.first() == Some(&b'<') || data[..start].ends_with(b"<") {
            continue;
        }
        let Some(len) = rest.iter().take(1 << 20).position(|&b| b == b'>') else {
            continue;
        };
        if len < 16
            || !rest[..len]
                .iter()
                .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
        {
            continue;
        }
        let mut bytes = hex_decode(&rest[..len]);
        if bytes.starts_with(&[0xfe, 0xff]) {
            // UTF-16, big end first: keep the low byte of each unit.
            bytes = bytes[2..]
                .chunks(2)
                .filter_map(|c| c.get(1).copied())
                .collect();
        }
        let printable = bytes
            .iter()
            .filter(|&&b| is_printable(b) || b.is_ascii_whitespace())
            .count();
        if bytes.len() >= 8 && printable * 10 >= bytes.len() * 9 {
            if in_file {
                // From the opening bracket to the closing one.
                cx.pool
                    .decoded("decoded from a hex string of the PDF", start, len + 2);
            } else {
                cx.pool.derived("a hex string in the PDF, decoded");
            }
            cx.pool.add_bytes(&bytes);
        }
    }
}

/// What the evidence of a finding can show: the bytes the check was given,
/// and the decoded streams that findings point into, each with its name.
struct Shown<'a> {
    data: &'a [u8],
    kept: Vec<(String, Vec<u8>)>,
}

impl Shown<'_> {
    /// Note that the finding just added read `name` at `at`. With
    /// `with_string`, the string behind the name is shown with it.
    fn read_name(&self, cx: &mut Cx, name: &str, at: NameAt, with_string: bool) {
        let (label, content) = match at.kept {
            None => (None, self.data),
            Some(kept) => match self.kept.get(kept) {
                Some((label, bytes)) => (Some(label), bytes.as_slice()),
                None => return,
            },
        };
        let Some(name_end) = at.offset.checked_add(at.len) else {
            return;
        };
        let (what, len) = match string_end(content, name_end).filter(|_| with_string) {
            Some(end) => (format!("/{name} and its string"), end - at.offset),
            None => (format!("/{name}"), at.len),
        };
        match label {
            Some(label) => cx.out.read_inner(label, &what, content, at.offset, len),
            None => {
                let part = match holder(content, at.offset) {
                    Some(holder) => format!("{holder} ({what})"),
                    None => what,
                };
                read_at(cx, content, &part, at.offset, len);
            }
        }
    }

    /// Note where the finding just added first read each of `names`.
    fn read_names(&self, cx: &mut Cx, seen: &Seen, names: &[&str]) {
        for name in names {
            if let Some(at) = seen.first_of(name) {
                self.read_name(cx, name, at, *name == "JS");
            }
        }
    }
}

/// How often each of `names` is written, for a measured line.
fn written(seen: &Seen, names: &[&str]) -> String {
    let counts: Vec<String> = names
        .iter()
        .map(|name| format!("/{name} {}", seen.of(name)))
        .collect();
    format!(
        "times each name is written in the document and its decoded streams: {}",
        counts.join(", ")
    )
}

pub fn check(data: &[u8], cx: &mut Cx) {
    let header_found = memmem::find(&data[..data.len().min(HEADER_SPAN)], b"%PDF-");
    let header = header_found.unwrap_or(0);
    let version: String = data
        .get(header + 5..)
        .unwrap_or_default()
        .iter()
        .take(3)
        .map(|&b| b as char)
        .filter(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    // The header as it is shown: `%PDF-` and the three bytes read as the
    // version, or as many as the content has.
    let header_len = data.len().saturating_sub(header).min(8);
    let read_header = |cx: &mut Cx| match header_found {
        Some(at) => read_at(cx, data, "header", at, header_len),
        None => cx.out.field(format!(
            "the header %PDF-: not in the first {HEADER_SPAN} bytes"
        )),
    };
    let mut seen = Seen::default();
    count_names(data, None, &mut seen);
    if cx.deep {
        hex_strings(data, cx.depth == 0, cx);
    }

    let all = streams(data);
    // The stream of the first embedded file: the one whose dictionary has
    // the name.
    let attached = seen
        .first_of("EmbeddedFile")
        .filter(|at| at.kept.is_none())
        .and_then(|at| all.iter().position(|s| s.dictionary.contains(&at.offset)));
    let mut attached_kept = None;
    // Decoded streams are kept only when a finding will point into them,
    // and the budget has been charged for every byte of them.
    let mut shown = Shown {
        data,
        kept: Vec::new(),
    };
    let mut decoded = 0;
    let mut unread = 0usize;
    let mut layered: Vec<String> = Vec::new();
    let mut layered_in: Vec<usize> = Vec::new();
    for (index, stream) in all.iter().enumerate() {
        // Two filters are ordinary: older writers put ASCII85 over Flate.
        if stream.filters.len() >= LAYERED_FILTERS
            && !matches!(stream.filters.last(), Some(&"DCTDecode" | &"JPXDecode"))
            && layered.len() < 3
        {
            layered.push(stream.filters.join(" + "));
            layered_in.push(index);
        }
        if stream.filters.is_empty() || stream.body.len() > MAX_ITEM {
            continue;
        }
        if cx.budget == 0 {
            unread += 1;
            continue;
        }
        let Some(bytes) = decode(stream, cx) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        decoded += 1;
        let slot = shown.kept.len();
        count_names(&bytes, Some(slot), &mut seen);
        if cx.deep {
            hex_strings(&bytes, false, cx);
        }
        cx.inner(
            &format!("stream at offset 0x{:X}", stream.offset),
            &bytes,
            false,
        );
        if attached == Some(index) {
            attached_kept = Some(slot);
        }
        if attached == Some(index) || seen.points_into(slot) {
            shown.kept.push((
                format!(
                    "{}, decoded with {}",
                    stream.name(data),
                    stream.filters.join(" then ")
                ),
                bytes,
            ));
        }
    }

    if unread > 0 {
        cx.out.skip(
            CHECK,
            format!(
                "{unread} of {} streams were not decoded (past {} read in all)",
                all.len(),
                human_size(crate::formats::INNER_BUDGET as u64)
            ),
        );
    }

    let objects = memmem::find_iter(data, b" obj").count();
    cx.add(
        Info,
        "pdf-info",
        CHECK,
        format!(
            "PDF {version}: {objects} objects, {} streams ({decoded} decoded), {} links, {} object streams",
            all.len(),
            // A link's action names /URI twice: as its type and as its key.
            seen.of("URI").div_ceil(2),
            seen.of("ObjStm")
        ),
    );
    cx.out.measured(format!(
        "{objects} obj keyword(s); {} stream(s) (at most {MAX_STREAMS} are read), {decoded} of them decoded; /URI written {} time(s), two to a link; /ObjStm written {} time(s)",
        all.len(),
        seen.of("URI"),
        seen.of("ObjStm")
    ));
    read_header(cx);
    if header > 0 {
        cx.add(
            Low,
            "pdf-header",
            CHECK,
            format!(
                "{header} bytes in front of the PDF header (a file made to read as two types?)"
            ),
        );
        cx.out.measured(format!(
            "the header %PDF- is at offset {header}: it is looked for in the first {HEADER_SPAN} bytes, and any offset but 0 is reported"
        ));
        read_header(cx);
        read_at(cx, data, "bytes in front of the header", 0, header);
    }
    let script = seen.of("JS") + seen.of("JavaScript");
    let automatic = seen.of("OpenAction") + seen.of("AA");
    if script > 0 {
        cx.add(
            if automatic > 0 { High } else { Med },
            "pdf-javascript",
            CHECK,
            format!(
                "JavaScript in the document{} (/JS {}, /JavaScript {}, /OpenAction {}, /AA {})",
                if automatic > 0 {
                    ", with actions that run when it is opened"
                } else {
                    ""
                },
                seen.of("JS"),
                seen.of("JavaScript"),
                seen.of("OpenAction"),
                seen.of("AA")
            ),
        );
        cx.out.measured(format!(
            "{}; any /JS or /JavaScript is reported, and any /OpenAction or /AA with it makes it an action that runs when the document is opened",
            written(&seen, &["JS", "JavaScript", "OpenAction", "AA"])
        ));
        shown.read_names(cx, &seen, &["JS", "OpenAction", "AA", "JavaScript"]);
    }
    if seen.of("Launch") > 0 {
        cx.add(
            High,
            "pdf-launch",
            CHECK,
            "a /Launch action: the document asks the reader to start a program or open a file",
        );
        cx.out
            .measured(format!("{}; any is reported", written(&seen, &["Launch"])));
        shown.read_names(cx, &seen, &["Launch"]);
    }
    if seen.of("EmbeddedFile") > 0 {
        cx.add(
            Med,
            "pdf-embedded",
            CHECK,
            format!("{} embedded files (attachments)", seen.of("EmbeddedFile")),
        );
        cx.out.measured(format!(
            "{}; any is reported",
            written(&seen, &["EmbeddedFile"])
        ));
        shown.read_names(cx, &seen, &["EmbeddedFile"]);
        // The first embedded file itself: its stream as the file stores
        // it, and decoded when it was.
        if let Some(stream) = attached.and_then(|index| all.get(index)) {
            let name = stream.name(data);
            if let Some((label, bytes)) = attached_kept.and_then(|kept| shown.kept.get(kept)) {
                cx.out
                    .read_inner(label, "embedded file", bytes, 0, bytes.len());
            }
            if !stream.body.is_empty() {
                let part = if stream.filters.is_empty() {
                    format!("embedded file: stream data of {name}")
                } else {
                    format!("embedded file as stored: stream data of {name}")
                };
                read_at(cx, data, &part, stream.offset, stream.body.len());
            }
        }
    }
    if !seen.disguised.is_empty() {
        cx.add(
            High,
            "pdf-disguised",
            CHECK,
            format!(
                "names spelled with hex escapes, which hides them from a text search: {}",
                seen.disguised.join(" ")
            ),
        );
        for (written, (name, _)) in seen.disguised.iter().zip(&seen.disguised_at) {
            cx.out.field(format!("{written} spells /{name}"));
        }
        for (name, at) in &seen.disguised_at {
            if let Some(at) = at {
                shown.read_name(cx, &format!("{name} with hex escapes"), *at, false);
            }
        }
    }
    if !layered.is_empty() {
        cx.add(
            Med,
            "pdf-filters",
            CHECK,
            format!(
                "streams encoded three times over or more ({}): layering that hides content from simple scanners",
                layered.join("; ")
            ),
        );
        for stream in layered_in
            .iter()
            .filter_map(|&index| all.get(index))
            .take(crate::evidence::KEPT)
        {
            cx.out.measured(format!(
                "{} filters on the stream of {}; {LAYERED_FILTERS} or more are reported, unless the last is DCTDecode or JPXDecode",
                stream.filters.len(),
                stream.name(data)
            ));
        }
        for stream in layered_in
            .iter()
            .filter_map(|&index| all.get(index))
            .take(crate::evidence::KEPT)
        {
            // The dictionary, without the white space in front of it.
            let space = data
                .get(stream.dictionary.clone())
                .unwrap_or_default()
                .iter()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            if space < stream.dictionary.len() {
                read_at(
                    cx,
                    data,
                    &format!("{} up to its stream keyword", stream.name(data)),
                    stream.dictionary.start + space,
                    stream.dictionary.len() - space,
                );
            }
        }
    }
    const OTHER: [&str; 6] = [
        "XFA",
        "RichMedia",
        "GoToE",
        "GoToR",
        "SubmitForm",
        "ImportData",
    ];
    let other: Vec<String> = OTHER
        .iter()
        .filter(|name| seen.of(name) > 0)
        .map(|name| format!("/{name} {}", seen.of(name)))
        .collect();
    if !other.is_empty() {
        cx.add(
            Low,
            "pdf-actions",
            CHECK,
            format!(
                "forms, media or actions that reach outside the page: {}",
                other.join(", ")
            ),
        );
        cx.out
            .measured(format!("{}; any is reported", written(&seen, &OTHER)));
        shown.read_names(cx, &seen, &OTHER);
    }
    if seen.of("Encrypt") > 0 {
        cx.add(
            Low,
            "pdf-encrypted",
            CHECK,
            "encrypted: its strings and streams cannot be read without the key",
        );
        cx.out
            .measured(format!("{}; any is reported", written(&seen, &["Encrypt"])));
        shown.read_names(cx, &seen, &["Encrypt"]);
    }
    match memmem::rfind(data, b"%%EOF") {
        Some(end) => {
            let trailing = data[end + 5..]
                .iter()
                .filter(|b| !b.is_ascii_whitespace())
                .count();
            if trailing >= TRAILING_MIN {
                cx.add(
                    Low,
                    "pdf-trailing",
                    CHECK,
                    format!("{} after the last %%EOF", human_size(trailing as u64)),
                );
                cx.out.measured(format!(
                    "{trailing} bytes that are not white space after the last %%EOF; {TRAILING_MIN} or more are reported"
                ));
                read_at(cx, data, "the last %%EOF", end, 5);
                read_at(
                    cx,
                    data,
                    "bytes after the last %%EOF",
                    end + 5,
                    data.len() - (end + 5),
                );
            }
        }
        None => {
            cx.add(
                Low,
                "pdf-trailing",
                CHECK,
                "no %%EOF marker: the file is cut short, or not what it claims",
            );
            cx.out.field(format!(
                "%%EOF, the marker that ends a PDF: looked for in all {} bytes, and not there",
                data.len()
            ));
            let tail = data.len().min(32);
            if tail > 0 {
                read_at(cx, data, "the last bytes", data.len() - tail, tail);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Evidence, Fact, Place};
    use crate::finding::{Finding, Out};
    use crate::strings::Pool;
    use std::io::Write;

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn object(number: usize, dictionary: &str, stream: Option<&[u8]>) -> Vec<u8> {
        let mut out = format!("{number} 0 obj\n<< {dictionary} >>\n").into_bytes();
        if let Some(body) = stream {
            out.extend_from_slice(b"stream\r\n");
            out.extend_from_slice(body);
            out.extend_from_slice(b"\r\nendstream\n");
        }
        out.extend_from_slice(b"endobj\n");
        out
    }

    fn document(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
        for o in objects {
            out.extend_from_slice(o);
        }
        out.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n");
        out
    }

    fn run(data: &[u8]) -> (Vec<String>, Vec<String>) {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check(data, &mut Cx::new(&mut pool, &mut out, true));
        (
            out.findings
                .iter()
                .map(|f| format!("{} {} {}", f.severity.as_str(), f.category, f.description))
                .collect(),
            pool.lines()
                .map(|l| String::from_utf8_lossy(l).into_owned())
                .collect(),
        )
    }

    #[test]
    fn streams_are_charged_for_what_they_inflate_to() {
        // Forty streams of a few hundred bytes that each inflate to 100,000.
        // Charged by their own length, all forty are inflated.
        let zeros = deflate(&[0u8; 100_000]);
        assert!(zeros.len() < 400);
        let objects: Vec<Vec<u8>> = (1..=40)
            .map(|n| {
                object(
                    n,
                    &format!("/Length {} /Filter /FlateDecode", zeros.len()),
                    Some(&zeros),
                )
            })
            .collect();
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.budget = 1_000_000;
        check(&document(&objects), &mut cx);
        assert_eq!(cx.budget, 0);
        assert_eq!(
            out.findings[0].description,
            "PDF 1.7: 40 objects, 40 streams (10 decoded), 0 links, 0 object streams"
        );
        assert_eq!(
            out.skipped[0].reason,
            "30 of 40 streams were not decoded (past 64.0 MB read in all)"
        );
    }

    #[test]
    fn a_filter_that_makes_bytes_from_little_stops_at_the_limit() {
        // One `z` is four zero bytes.
        assert_eq!(ascii85_decode(&[b'z'; 1000], 10).len(), 12);
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.budget = 100;
        let stream = Stream {
            offset: 0,
            body: &[b'z'; 1000],
            filters: vec!["ASCII85Decode"],
            dictionary: 0..0,
        };
        assert_eq!(decode(&stream, &mut cx).map(|b| b.len()), Some(100));
        assert_eq!(cx.budget, 0);
    }

    #[test]
    fn a_plain_document_gets_one_line() {
        let page = deflate(b"BT /F1 12 Tf (Minutes of the meeting) Tj ET");
        let pdf = document(&[
            object(1, "/Type /Catalog /Pages 2 0 R", None),
            object(2, "/Type /Pages /Kids [3 0 R] /Count 1", None),
            object(3, "/Type /Page /Parent 2 0 R /Contents 4 0 R", None),
            object(
                4,
                &format!("/Length {} /Filter /FlateDecode", page.len()),
                Some(&page),
            ),
            object(5, "/S /URI /URI (http://docs.example.test/guide)", None),
        ]);
        assert!(is_pdf(&pdf));
        let (findings, pool) = run(&pdf);
        assert_eq!(
            findings,
            ["INFO pdf-info PDF 1.7: 5 objects, 1 streams (1 decoded), 1 links, 0 object streams"]
        );
        // Text from the compressed page reaches the pool.
        assert!(pool.iter().any(|l| l.contains("Minutes of the meeting")));
    }

    #[test]
    fn script_that_runs_on_open_hidden_three_ways() {
        // The action sits in a compressed object stream, its name is
        // spelled with an escape, and the script is a hex string.
        let script: String = b"app.launchURL('http://files.example.test/next', true);"
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let inner = format!("7 0 8 60 << /S /J#61vaScript /JS <{script}> >> << /Launch 9 0 R >>");
        let packed = deflate(inner.as_bytes());
        let pdf = document(&[
            object(1, "/Type /Catalog /OpenAction 7 0 R", None),
            object(
                6,
                &format!(
                    "/Type /ObjStm /N 2 /First 8 /Length {} /Filter /FlateDecode",
                    packed.len()
                ),
                Some(&packed),
            ),
        ]);
        let (findings, pool) = run(&pdf);
        for start in [
            "INFO pdf-info PDF 1.7: 2 objects, 1 streams (1 decoded), 0 links, 1 object streams",
            "HIGH pdf-javascript JavaScript in the document, with actions that run when it is opened (/JS 1, /JavaScript 1, /OpenAction 1, /AA 0)",
            "HIGH pdf-launch a /Launch action",
            "HIGH pdf-disguised names spelled with hex escapes, which hides them from a text search: /J#61vaScript",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
        assert!(
            pool.iter()
                .any(|l| l.contains("app.launchURL('http://files.example.test/next', true);")),
            "{pool:#?}"
        );
    }

    #[test]
    fn layered_filters_and_an_attached_program() {
        let pe = crate::testutil::PeBuilder::default().build();
        let hex: String = deflate(&pe).iter().map(|b| format!("{b:02x}")).collect();
        let text = deflate(b"reach http://files.example.test/a85 for more");
        let mut a85 = Vec::new();
        for chunk in text.chunks(4) {
            let mut word = [0u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            let mut value = u32::from_be_bytes(word);
            let mut digits = [0u8; 5];
            for d in digits.iter_mut().rev() {
                *d = (value % 85) as u8 + b'!';
                value /= 85;
            }
            a85.extend_from_slice(&digits[..chunk.len() + 1]);
        }
        a85.extend_from_slice(b"~>");
        let pdf = document(&[
            object(
                1,
                "/Type /EmbeddedFile /Filter [ /AHx /Fl ]",
                Some(format!("{hex}>").as_bytes()),
            ),
            object(2, "/Filter [/ASCII85Decode /FlateDecode]", Some(&a85)),
            object(3, "/Filter /DCTDecode", Some(b"\xff\xd8 not decoded")),
        ]);
        let (findings, pool) = run(&pdf);
        for start in [
            "INFO pdf-info PDF 1.7: 3 objects, 3 streams (2 decoded)",
            "MED pdf-embedded 1 embedded files (attachments)",
            "HIGH inner-pe stream at offset 0x",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
        assert!(
            pool.iter()
                .any(|l| l.contains("http://files.example.test/a85"))
        );
        // Two filters on a stream are ordinary; three are not.
        assert!(!findings.iter().any(|f| f.contains("pdf-filters")));
        let hex: String = deflate(b"some text")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let twice: String = hex.bytes().map(|b| format!("{b:02x}")).collect();
        let pdf = document(&[object(
            1,
            "/Filter [/ASCIIHexDecode /ASCIIHexDecode /FlateDecode]",
            Some(format!("{twice}>").as_bytes()),
        )]);
        let (findings, pool) = run(&pdf);
        assert!(
            findings.iter().any(|f| f.starts_with(
                "MED pdf-filters streams encoded three times over or more (ASCIIHexDecode + ASCIIHexDecode + FlateDecode)"
            )),
            "{findings:#?}"
        );
        assert!(pool.contains(&"some text".to_string()), "{pool:#?}");
    }

    #[test]
    fn header_offset_trailing_data_and_encryption() {
        let mut pdf = vec![b'#'; 100];
        pdf.extend_from_slice(&document(&[object(1, "/Encrypt 2 0 R /XFA 3 0 R", None)]));
        pdf.extend_from_slice(&[b'A'; 2000]);
        let (findings, _) = run(&pdf);
        for start in [
            "LOW pdf-header 100 bytes in front of the PDF header",
            "LOW pdf-actions forms, media or actions that reach outside the page: /XFA 1",
            "LOW pdf-encrypted",
            "LOW pdf-trailing 2.0 KB after the last %%EOF",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
        let (findings, _) = run(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        assert!(
            findings
                .iter()
                .any(|f| f.starts_with("LOW pdf-trailing no %%EOF"))
        );
    }

    #[test]
    fn decoders() {
        assert_eq!(hex_decode(b"48 65 6C6c 6f>ignored"), b"Hello");
        assert_eq!(hex_decode(b"7"), [0x70]);
        assert_eq!(
            ascii85_decode(b"<~87cURD]i,\"Ebo80~>", usize::MAX),
            b"Hello World!"
        );
        assert_eq!(ascii85_decode(b"z!!~>", usize::MAX), [0, 0, 0, 0, 0]);
        assert_eq!(ascii85_decode(b"s8W-!", usize::MAX), [0xff; 4]);
        let mut names = Vec::new();
        each_name(b"<</Type/Catalog /A#42 /#4a#53(x) / /Na#zz>>", |n, d, _| {
            names.push((String::from_utf8_lossy(n).into_owned(), d));
        });
        assert_eq!(
            names,
            [
                ("Type".to_string(), false),
                ("Catalog".to_string(), false),
                ("AB".to_string(), true),
                ("JS".to_string(), true),
                ("Na#zz".to_string(), false),
            ]
        );
    }

    #[test]
    fn damage_never_panics() {
        let packed = deflate(&b"<< /JS (x) >> ".repeat(50));
        let pdf = document(&[
            object(1, "/Filter /FlateDecode", Some(&packed)),
            object(2, "/Filter [/AHx /A85 /Fl]", Some(b"<~zzzz~>")),
        ]);
        for cut in 0..pdf.len() {
            run(&pdf[..cut]);
        }
        run(b"%PDF-");
        run(b"%PDF-1.7 stream\n");
        run(b"%PDF-1.7 <<>> stream\r\nendstream stream\nstream\n<");
    }

    /// The findings of the check on `data`, read as the file itself.
    fn found(data: &[u8]) -> Vec<Finding> {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check(data, &mut Cx::new(&mut pool, &mut out, true));
        out.findings
    }

    /// The evidence of the first finding of `category`.
    fn evidence_of<'a>(findings: &'a [Finding], category: &str) -> &'a Evidence {
        findings
            .iter()
            .find(|f| f.category == category)
            .and_then(|f| f.evidence.as_deref())
            .unwrap_or_else(|| panic!("no evidence for {category} in {findings:#?}"))
    }

    /// The file's bytes at the place a finding noted as `part`.
    fn place<'a>(file: &'a [u8], evidence: &Evidence, part: &str) -> &'a [u8] {
        let spot = evidence
            .spots
            .iter()
            .find(|s| s.part == part)
            .unwrap_or_else(|| panic!("no place {part:?} in {:#?}", evidence.spots));
        assert!(spot.read && !spot.wide, "{spot:?}");
        &file[spot.offset..spot.offset + spot.len]
    }

    fn measured(evidence: &Evidence) -> Vec<&str> {
        evidence
            .facts
            .iter()
            .filter(|(fact, _)| *fact == Fact::Measured)
            .map(|(_, text)| text.as_str())
            .collect()
    }

    /// The part, the bytes and the place of what a finding shows from
    /// content that is not the file's own.
    fn inner(evidence: &Evidence) -> Vec<(&str, &[u8], &str, u64)> {
        evidence
            .matches
            .iter()
            .map(|m| match &m.place {
                Place::Inner {
                    label,
                    offset: Some(offset),
                } if m.read => (m.part.as_str(), m.bytes.as_slice(), label.as_str(), *offset),
                _ => panic!("{m:#?}"),
            })
            .collect()
    }

    #[test]
    fn script_that_runs_on_open_shows_its_names_and_the_script_text() {
        let pdf = document(&[
            object(1, "/Type /Catalog /OpenAction 2 0 R", None),
            object(
                2,
                "/S /JavaScript /JS (app.alert\\('hello'\\); (nested) done)",
                None,
            ),
        ]);
        let findings = found(&pdf);
        let evidence = evidence_of(&findings, "pdf-javascript");
        assert_eq!(
            measured(evidence),
            [
                "times each name is written in the document and its decoded streams: /JS 1, /JavaScript 1, /OpenAction 1, /AA 0; any /JS or /JavaScript is reported, and any /OpenAction or /AA with it makes it an action that runs when the document is opened"
            ]
        );
        assert!(evidence.matches.is_empty(), "{evidence:#?}");
        // The key with the script behind it, to the end of the string.
        assert_eq!(
            place(&pdf, evidence, "object 2 0 (/JS and its string)"),
            b"/JS (app.alert\\('hello'\\); (nested) done)"
        );
        assert_eq!(
            place(&pdf, evidence, "object 1 0 (/OpenAction)"),
            b"/OpenAction"
        );
        assert_eq!(
            place(&pdf, evidence, "object 2 0 (/JavaScript)"),
            b"/JavaScript"
        );
        // The script is shown before the names that only say it is there.
        assert_eq!(evidence.spots[0].part, "object 2 0 (/JS and its string)");
    }

    #[test]
    fn names_in_a_compressed_object_stream_are_shown_in_the_decoded_stream() {
        let script: String = b"app.launchURL('http://files.example.test/next', true);"
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let inner_text =
            format!("7 0 8 60 << /S /J#61vaScript /JS <{script}> >> << /Launch 9 0 R >>");
        let packed = deflate(inner_text.as_bytes());
        let pdf = document(&[
            object(1, "/Type /Catalog /OpenAction 7 0 R", None),
            object(
                6,
                &format!(
                    "/Type /ObjStm /N 2 /First 8 /Length {} /Filter /FlateDecode",
                    packed.len()
                ),
                Some(&packed),
            ),
        ]);
        let findings = found(&pdf);
        let label = "object 6 0, decoded with FlateDecode";
        let at = |text: &str| inner_text.find(text).unwrap() as u64;

        let evidence = evidence_of(&findings, "pdf-javascript");
        let hex_string = format!("/JS <{script}>");
        assert_eq!(
            inner(evidence),
            [
                (
                    "/JS and its string",
                    &hex_string.as_bytes()[..crate::evidence::MATCH_MAX.min(hex_string.len())],
                    label,
                    at("/JS <")
                ),
                ("/JavaScript", &b"/J#61vaScript"[..], label, at("/J#61")),
            ]
        );
        assert_eq!(evidence.matches[0].len, hex_string.len());
        // The action that runs it is in the file itself.
        assert_eq!(
            place(&pdf, evidence, "object 1 0 (/OpenAction)"),
            b"/OpenAction"
        );

        let evidence = evidence_of(&findings, "pdf-launch");
        assert_eq!(
            measured(evidence),
            [
                "times each name is written in the document and its decoded streams: /Launch 1; any is reported"
            ]
        );
        assert_eq!(
            inner(evidence),
            [("/Launch", &b"/Launch"[..], label, at("/Launch"))]
        );

        let evidence = evidence_of(&findings, "pdf-disguised");
        assert_eq!(
            evidence.facts,
            [(Fact::Read, "/J#61vaScript spells /JavaScript".to_string())]
        );
        assert_eq!(
            inner(evidence),
            [(
                "/JavaScript with hex escapes",
                &b"/J#61vaScript"[..],
                label,
                at("/J#61")
            )]
        );
    }

    #[test]
    fn an_embedded_file_shows_its_dictionary_and_its_first_bytes() {
        let content = b"Dear customer, the statement you asked for is attached.";
        let stored = deflate(content);
        let pdf = document(&[
            object(1, "/Type /Catalog", None),
            object(
                2,
                &format!(
                    "/Type /EmbeddedFile /Length {} /Filter /FlateDecode",
                    stored.len()
                ),
                Some(&stored),
            ),
        ]);
        let findings = found(&pdf);
        let evidence = evidence_of(&findings, "pdf-embedded");
        assert_eq!(
            measured(evidence),
            [
                "times each name is written in the document and its decoded streams: /EmbeddedFile 1; any is reported"
            ]
        );
        assert_eq!(
            place(&pdf, evidence, "object 2 0 (/EmbeddedFile)"),
            b"/EmbeddedFile"
        );
        // The file as the stream stores it, and as it decodes.
        assert_eq!(
            place(
                &pdf,
                evidence,
                "embedded file as stored: stream data of object 2 0"
            ),
            stored
        );
        assert_eq!(
            inner(evidence),
            [(
                "embedded file",
                &content[..],
                "object 2 0, decoded with FlateDecode",
                0
            )]
        );

        // A stream with no filter is the embedded file as it is.
        let pdf = document(&[object(3, "/Type /EmbeddedFile", Some(content))]);
        let findings = found(&pdf);
        let evidence = evidence_of(&findings, "pdf-embedded");
        assert!(evidence.matches.is_empty());
        assert_eq!(
            place(&pdf, evidence, "embedded file: stream data of object 3 0"),
            content
        );
    }

    #[test]
    fn layered_filters_are_counted_and_the_stream_dictionary_is_shown() {
        let hex: String = deflate(b"some text")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let twice: String = hex.bytes().map(|b| format!("{b:02x}")).collect();
        let pdf = document(&[
            object(1, "/Type /Catalog", None),
            object(
                4,
                "/Filter [/ASCIIHexDecode /ASCIIHexDecode /FlateDecode]",
                Some(format!("{twice}>").as_bytes()),
            ),
        ]);
        let findings = found(&pdf);
        let evidence = evidence_of(&findings, "pdf-filters");
        assert_eq!(
            measured(evidence),
            [
                "3 filters on the stream of object 4 0; 3 or more are reported, unless the last is DCTDecode or JPXDecode"
            ]
        );
        assert_eq!(
            place(&pdf, evidence, "object 4 0 up to its stream keyword"),
            b"4 0 obj\n<< /Filter [/ASCIIHexDecode /ASCIIHexDecode /FlateDecode] >>\n"
        );
    }

    #[test]
    fn bytes_around_the_document_are_measured_and_shown() {
        let mut pdf = vec![b'#'; 100];
        pdf.extend_from_slice(&document(&[object(1, "/Type /Catalog /XFA 3 0 R", None)]));
        // The trailer names the encryption dictionary.
        let root = memmem::find(&pdf, b"/Root 1 0 R").unwrap();
        pdf.splice(root..root, b"/Encrypt 2 0 R ".iter().copied());
        pdf.extend_from_slice(&[b'A'; 2000]);
        let findings = found(&pdf);

        let evidence = evidence_of(&findings, "pdf-header");
        assert_eq!(
            measured(evidence),
            [
                "the header %PDF- is at offset 100: it is looked for in the first 1024 bytes, and any offset but 0 is reported"
            ]
        );
        assert_eq!(place(&pdf, evidence, "header"), b"%PDF-1.7");
        assert_eq!(
            place(&pdf, evidence, "bytes in front of the header"),
            [b'#'; 100]
        );

        let evidence = evidence_of(&findings, "pdf-trailing");
        assert_eq!(
            measured(evidence),
            ["2000 bytes that are not white space after the last %%EOF; 512 or more are reported"]
        );
        assert_eq!(place(&pdf, evidence, "the last %%EOF"), b"%%EOF");
        let after = place(&pdf, evidence, "bytes after the last %%EOF");
        assert_eq!(after.len(), 2001);
        assert!(after.ends_with(&[b'A'; 2000]));

        assert_eq!(
            place(
                &pdf,
                evidence_of(&findings, "pdf-encrypted"),
                "trailer dictionary (/Encrypt)"
            ),
            b"/Encrypt"
        );
        let evidence = evidence_of(&findings, "pdf-actions");
        assert_eq!(
            measured(evidence),
            [
                "times each name is written in the document and its decoded streams: /XFA 1, /RichMedia 0, /GoToE 0, /GoToR 0, /SubmitForm 0, /ImportData 0; any is reported"
            ]
        );
        assert_eq!(place(&pdf, evidence, "object 1 0 (/XFA)"), b"/XFA");

        // The summary shows the header it read the version from.
        let evidence = evidence_of(&findings, "pdf-info");
        assert_eq!(
            measured(evidence),
            [
                "1 obj keyword(s); 0 stream(s) (at most 4096 are read), 0 of them decoded; /URI written 0 time(s), two to a link; /ObjStm written 0 time(s)"
            ]
        );
        assert_eq!(place(&pdf, evidence, "header"), b"%PDF-1.7");
    }

    #[test]
    fn a_missing_end_marker_says_what_was_looked_for() {
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";
        let findings = found(pdf);
        let evidence = evidence_of(&findings, "pdf-trailing");
        assert_eq!(
            evidence.facts,
            [(
                Fact::Read,
                "%%EOF, the marker that ends a PDF: looked for in all 45 bytes, and not there"
                    .to_string()
            )]
        );
        let last = place(pdf, evidence, "the last bytes");
        assert_eq!(last, &pdf[pdf.len() - 32..]);
        assert!(last.ends_with(b">>\nendobj\n"));
    }

    #[test]
    fn a_name_is_placed_in_its_object_or_in_the_trailer() {
        let pdf = document(&[
            object(1, "/Type /Catalog", None),
            object(
                12,
                "/Note (the word obj and the word  obj in a string)",
                None,
            ),
        ]);
        let at = |text: &str| memmem::find(&pdf, text.as_bytes()).unwrap();
        assert_eq!(holder(&pdf, at("/Catalog")).as_deref(), Some("object 1 0"));
        // Text that spells the keyword has no object number in front of it.
        assert_eq!(
            holder(&pdf, at("in a string")).as_deref(),
            Some("object 12 0")
        );
        assert_eq!(
            holder(&pdf, at("/Root")).as_deref(),
            Some("trailer dictionary")
        );
        // Between objects, and in front of the first, nothing holds a byte.
        assert_eq!(holder(&pdf, at("12 0 obj")), None);
        assert_eq!(holder(&pdf, 3), None);
        assert_eq!(holder(&pdf, pdf.len() + 1), None);
        assert_eq!(object_id(b"x 12 0").as_deref(), Some("12 0"));
        assert_eq!(object_id(b"12 0 "), None);
        assert_eq!(object_id(b"0"), None);

        // A string ends at its own bracket, whatever it holds.
        assert_eq!(string_end(b"/JS (a\\)b(c)d) /X", 3), Some(14));
        assert_eq!(string_end(b"/JS<4142>", 3), Some(9));
        assert_eq!(string_end(b"/JS 7 0 R", 3), None);
        assert_eq!(string_end(b"/JS << >>", 3), None);
        assert_eq!(string_end(b"/JS (never closed", 3), None);
        assert_eq!(string_end(b"/JS", 3), None);
        assert_eq!(string_end(b"/JS", 9), None);
    }

    #[test]
    fn inside_another_file_every_place_is_an_offset_in_that_content() {
        // A PDF found inside the file under triage: its offsets are not
        // offsets of the file, and are not given as such.
        let pdf = document(&[
            object(1, "/Type /Catalog /OpenAction 2 0 R", None),
            object(2, "/S /JavaScript /JS (app.alert\\(1\\))", None),
        ]);
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.depth = 1;
        check(&pdf, &mut cx);
        for finding in &out.findings {
            let evidence = finding.evidence.as_deref().unwrap();
            assert!(evidence.spots.is_empty(), "{finding:#?}");
        }
        let evidence = evidence_of(&out.findings, "pdf-javascript");
        let shown = inner(evidence);
        let label = INNER;
        let at = |text: &str| memmem::find(&pdf, text.as_bytes()).unwrap() as u64;
        assert_eq!(
            shown[..2],
            [
                (
                    "object 2 0 (/JS and its string)",
                    &b"/JS (app.alert\\(1\\))"[..],
                    label,
                    at("/JS (")
                ),
                (
                    "object 1 0 (/OpenAction)",
                    &b"/OpenAction"[..],
                    label,
                    at("/OpenAction")
                ),
            ]
        );
    }

    #[test]
    fn every_finding_says_what_it_rests_on_and_every_place_is_in_the_file() {
        let packed = deflate(b"<< /S /J#61vaScript /JS (x) >> << /Launch 9 0 R >>");
        let attached = deflate(b"an attached note");
        let hex: String = deflate(b"some text")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let twice: String = hex.bytes().map(|b| format!("{b:02x}")).collect();
        let mut first = vec![b'#'; 10];
        first.extend_from_slice(&document(&[
            object(1, "/Type /Catalog /OpenAction 7 0 R /Encrypt 5 0 R", None),
            object(2, "/Filter /FlateDecode", Some(&packed)),
            object(3, "/Type /EmbeddedFile /Filter /Fl", Some(&attached)),
            object(
                4,
                "/Filter [/AHx /AHx /Fl]",
                Some(format!("{twice}>").as_bytes()),
            ),
            object(5, "/S /SubmitForm /AA 6 0 R /S /GoToR", None),
        ]));
        first.extend_from_slice(&[b'A'; 600]);
        let files = [
            first,
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec(),
            b"%PDF-".to_vec(),
        ];
        let mut categories = std::collections::BTreeSet::new();
        for file in &files {
            for finding in found(file) {
                assert_eq!(finding.source, "check:pdf");
                categories.insert(finding.category.clone());
                let evidence = finding
                    .evidence
                    .as_deref()
                    .unwrap_or_else(|| panic!("no evidence: {finding:#?}"));
                assert!(
                    !evidence.spots.is_empty() || !evidence.matches.is_empty(),
                    "{finding:#?}"
                );
                for spot in &evidence.spots {
                    assert!(
                        spot.len > 0 && spot.offset + spot.len <= file.len(),
                        "{spot:?} in {finding:#?}"
                    );
                }
            }
        }
        assert_eq!(
            categories.into_iter().collect::<Vec<_>>(),
            [
                "pdf-actions",
                "pdf-disguised",
                "pdf-embedded",
                "pdf-encrypted",
                "pdf-filters",
                "pdf-header",
                "pdf-info",
                "pdf-javascript",
                "pdf-launch",
                "pdf-trailing",
            ]
        );
    }
    #[test]
    fn a_hex_string_names_the_file_bytes_it_was_decoded_from() {
        use crate::strings::Source;
        let text = "http://hex.example.test/a.exe";
        let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
        let pdf = format!("%PDF-1.4\n1 0 obj\n<< /URI <{hex}> >>\nendobj\n%%EOF\n").into_bytes();
        let at = memmem::find(&pdf, hex.as_bytes()).unwrap() - 1;
        let source_of = |depth: u8| {
            let (mut pool, mut out) = (Pool::tracked(&pdf), Out::default());
            let mut cx = Cx::new(&mut pool, &mut out, true);
            cx.depth = depth;
            check(&pdf, &mut cx);
            let (line, _) = pool
                .lines_at()
                .find(|(_, line)| *line == text.as_bytes())
                .expect("the decoded string");
            pool.origin(line).expect("origin").source.clone()
        };
        // In the file: the decoder, and the string from bracket to bracket.
        assert_eq!(
            source_of(0),
            Source::Decoded {
                how: "decoded from a hex string of the PDF".into(),
                offset: at as u64,
                len: hex.len() as u64 + 2,
            }
        );
        assert_eq!(pdf[at], b'<');
        assert_eq!(pdf[at + hex.len() + 1], b'>');
        // In a PDF found inside the file the offset would not be the file's.
        assert_eq!(
            source_of(1),
            Source::Derived("a hex string in the PDF, decoded".into())
        );
    }
}
