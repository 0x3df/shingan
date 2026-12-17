//! RTF documents.
//!
//! RTF carries objects as hex text, which a strings pass reads as noise.
//! The hex is decoded (through the control words and groups that are put
//! in its way), each object's class is read, and the object itself is
//! checked as what it is: usually an OLE compound file.

use crate::evidence::KEPT;
use crate::formats::{Cx, MAX_ITEM, shown};
use crate::ole;
use crate::severity::Severity::{High, Info, Low, Med};
use crate::util::{human_size, offset_in};
use memchr::memmem;

const CHECK: &str = "rtf";
const MAX_OBJECTS: usize = 64;
/// What an RTF document found inside the scanned file is called where the
/// evidence shows its bytes.
const NESTED: &str = crate::evidence::HERE;

/// Note under the finding just added that it read `len` bytes at `offset`
/// of `data`, the document being checked. In the scanned file that is a
/// file offset. In a document found inside it the offset is one in that
/// document, so the bytes are copied here to be shown with it.
fn read(cx: &mut Cx, data: &[u8], part: &str, offset: usize, len: usize) {
    if cx.depth == 0 {
        cx.out.read(part, offset, len);
    } else {
        cx.out.read_inner(NESTED, part, data, offset, len);
    }
}

/// As [`read`], for text the check searched the document for.
fn matched(cx: &mut Cx, data: &[u8], part: &str, offset: usize, len: usize) {
    if cx.depth == 0 {
        cx.out.at(part, offset, len);
    } else {
        cx.out.read_inner(NESTED, part, data, offset, len);
    }
}

pub fn is_rtf(data: &[u8]) -> bool {
    let start = &data[..data.len().min(16)];
    let start = start.strip_prefix(b"\xef\xbb\xbf").unwrap_or(start);
    start.trim_ascii_start().starts_with(b"{\\rt")
}

/// The bytes an `\objdata` group spells in hex, starting right after the
/// control word. Control words between the digits are passed over, and so
/// are the groups Word ignores; `\binN` takes its N bytes as they are.
///
/// Returns the bytes, and how much of `data` was gone through. At most
/// `limit` bytes are made, from at most four times as much text: hex takes
/// two characters a byte, and line ends and control words take the rest.
fn object_bytes(data: &[u8], limit: usize) -> (Vec<u8>, usize) {
    let data = &data[..data.len().min(limit.saturating_mul(4))];
    let mut out = Vec::new();
    let mut half: Option<u8> = None;
    let mut depth = 0usize;
    let mut i = 0;
    while i < data.len() && out.len() < limit {
        match data[i] {
            // A group Word ignores (`{\*\word ...}`): so is its content.
            b'{' if data[i + 1..].starts_with(b"\\*") => {
                let mut inner = 0usize;
                while i < data.len() {
                    match data[i] {
                        b'{' => inner += 1,
                        b'}' => inner -= 1,
                        b'\\' => i += 1,
                        _ => {}
                    }
                    i += 1;
                    if inner == 0 {
                        break;
                    }
                }
                continue;
            }
            b'{' => depth += 1,
            b'}' if depth == 0 => break,
            b'}' => depth -= 1,
            b'\\' => {
                let word_start = i + 1;
                let mut j = word_start;
                while j < data.len() && data[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j == word_start {
                    // A control symbol; `\'hh` carries two more characters.
                    i += if data.get(j) == Some(&b'\'') { 4 } else { 2 };
                    continue;
                }
                let number_start = j;
                while j < data.len() && (data[j].is_ascii_digit() || data[j] == b'-') {
                    j += 1;
                }
                if &data[word_start..number_start] == b"bin" {
                    let count: usize = std::str::from_utf8(&data[number_start..j])
                        .ok()
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0);
                    let from = (j + usize::from(data.get(j) == Some(&b' '))).min(data.len());
                    let to = from.saturating_add(count).min(data.len());
                    out.extend_from_slice(&data[from..to]);
                    i = to;
                    continue;
                }
                i = j;
                continue;
            }
            b => {
                if let Some(digit) = (b as char).to_digit(16) {
                    match half.take() {
                        Some(high) => out.push(high * 16 + digit as u8),
                        None => half = Some(digit as u8),
                    }
                }
            }
        }
        i += 1;
    }
    out.truncate(limit);
    (out, i.min(data.len()))
}

/// An embedded or linked object, from its OLE 1.0 header.
#[derive(Debug, PartialEq, Eq)]
struct Object<'a> {
    linked: bool,
    class: String,
    /// The object's own data: for most classes an OLE compound file.
    data: &'a [u8],
}

fn object(bytes: &[u8]) -> Option<Object<'_>> {
    let u32_at = |at: usize| {
        Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
    };
    let format = u32_at(4)?;
    let mut pos = 8;
    let text = |pos: &mut usize| {
        let len = u32_at(*pos)?;
        let raw = bytes.get(*pos + 4..(*pos + 4).checked_add(len)?)?;
        *pos += 4 + len;
        Some(
            String::from_utf8_lossy(raw)
                .trim_end_matches('\0')
                .to_string(),
        )
    };
    let class = text(&mut pos)?;
    let _topic = text(&mut pos)?;
    let _item = text(&mut pos)?;
    let data = if format == 2 {
        let size = u32_at(pos)?;
        let rest = bytes.get(pos + 4..)?;
        &rest[..size.min(rest.len())]
    } else {
        bytes.get(pos..).unwrap_or_default()
    };
    Some(Object {
        linked: format == 1,
        class,
        data,
    })
}

/// Where the name of the file a packager object carries is in `stream`,
/// its `\x01Ole10Native` stream, and how long it is: the label, or the path
/// behind it when there is one. `None` when what is there is not `name`.
fn packaged_name(stream: &[u8], name: &str) -> Option<(usize, usize)> {
    let text = |at: usize| {
        let len = stream.get(at..)?.iter().take(1024).position(|&b| b == 0)?;
        Some((at, len))
    };
    let label = text(6)?;
    let path = text(label.0 + label.1 + 1)?;
    let (at, len) = if path.1 == 0 { label } else { path };
    let raw = stream.get(at..at.checked_add(len)?)?;
    (String::from_utf8_lossy(raw) == name).then_some((at, len))
}

pub fn check(data: &[u8], cx: &mut Cx) {
    let mut classes: Vec<String> = Vec::new();
    let mut objects = 0;
    // Where each `\objdata` control word is in the document.
    let mut groups: Vec<usize> = Vec::new();
    for at in memmem::find_iter(data, b"\\objdata").take(MAX_OBJECTS) {
        objects += 1;
        groups.push(at);
        let limit = cx.room(MAX_ITEM);
        if limit == 0 {
            cx.out.skip(
                CHECK,
                format!(
                    "objects from number {objects} on were not read (past {} read in all)",
                    human_size(crate::formats::INNER_BUDGET as u64)
                ),
            );
            break;
        }
        // An object is charged for the text gone through as well: one that
        // spells no bytes must not be free.
        let (bytes, gone_through) = object_bytes(&data[at + 8..], limit);
        cx.charge(bytes.len().max(gone_through / 4));
        // What the evidence calls the object's bytes, and the text of the
        // document they were spelled by.
        let decoded = format!("object {objects}, decoded from hex");
        let group = format!("\\objdata control word and the hex text of object {objects}");
        let group_len = gone_through.saturating_add(8);
        let first = cx.out.findings.len();
        ole::check_classes(&bytes, cx);
        if cx.out.findings.len() > first {
            // One finding for each notable class whose identifier the
            // object holds, in the order of the list: note under each
            // where its identifier is.
            let ids: Vec<usize> = ole::NOTABLE_CLASSES
                .iter()
                .filter_map(|(id, ..)| memmem::find(&bytes, id))
                .collect();
            let added = cx.out.findings.split_off(first);
            let known = added.len() == ids.len();
            for (i, finding) in added.into_iter().enumerate() {
                cx.out.findings.push(finding);
                if let Some(&id_at) = ids.get(i).filter(|_| known) {
                    read(cx, data, &group, at, group_len);
                    cx.out
                        .read_inner(&decoded, "class identifier (CLSID)", &bytes, id_at, 16);
                }
            }
        }
        let Some(found) = object(&bytes) else {
            // No readable header: check what the hex holds as it is.
            cx.inner(&format!("object {objects}"), &bytes, false);
            continue;
        };
        let class = found.class.to_ascii_lowercase();
        let label = format!("object {objects} ({})", shown(&found.class));
        // The header's ClassName: four bytes of length, then the name.
        let class_len = bytes
            .get(8..12)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
        if class.starts_with("equation") {
            cx.add(
                High,
                "ole-class",
                CHECK,
                format!("{label}: {}", ole::NOTABLE_CLASSES[0].2),
            );
            read(cx, data, &group, at, group_len);
            cx.out.read_inner(
                &decoded,
                "ClassName of the OLE 1.0 object header",
                &bytes,
                12,
                class_len,
            );
        } else if class == "ole2link" || found.linked {
            cx.add(
                High,
                "ole-class",
                CHECK,
                format!("{label}: {}", ole::NOTABLE_CLASSES[1].2),
            );
            read(cx, data, &group, at, group_len);
            if found.linked {
                cx.out
                    .field("FormatID of the OLE 1.0 object header is 1: a linked object");
                cx.out.read_inner(
                    &decoded,
                    "FormatID of the OLE 1.0 object header",
                    &bytes,
                    4,
                    4,
                );
            }
            cx.out.read_inner(
                &decoded,
                "ClassName of the OLE 1.0 object header",
                &bytes,
                12,
                class_len,
            );
        } else if class == "package" {
            // The packager's data is an Ole10Native stream without its
            // leading size.
            let mut stream = vec![0u8; 4];
            stream.extend_from_slice(found.data);
            if let Some((name, content)) = ole::packaged_file(&stream) {
                cx.add(
                    if crate::formats::runs_when_opened(&name) {
                        High
                    } else {
                        Med
                    },
                    "ole-package",
                    CHECK,
                    format!(
                        "embedded file, written to disk when the object is opened: {} ({})",
                        shown(&name),
                        human_size(content.len() as u64)
                    ),
                );
                cx.out.field(
                    "ClassName of the OLE 1.0 object header is Package, the object packager",
                );
                if crate::formats::runs_when_opened(&name) {
                    cx.out.field(format!(
                        "the file's name ends in .{}, which Windows runs when the file is opened",
                        crate::formats::extension_of(&name)
                    ));
                }
                read(cx, data, &group, at, group_len);
                // The stream is the object's data behind four more bytes,
                // and the data is a piece of the decoded bytes.
                let in_decoded = |in_stream: usize| {
                    offset_in(&bytes, found.data)?
                        .checked_add(in_stream)?
                        .checked_sub(4)
                };
                if let Some((name_at, len)) = packaged_name(&stream, &name)
                    && let Some(name_at) = in_decoded(name_at)
                {
                    cx.out.read_inner(
                        &decoded,
                        "name of the file, in the packager's data",
                        &bytes,
                        name_at,
                        len,
                    );
                }
                if let Some(content_at) = offset_in(&stream, content).and_then(in_decoded) {
                    cx.out.read_inner(
                        &decoded,
                        "the embedded file",
                        &bytes,
                        content_at,
                        content.len(),
                    );
                }
                cx.nested(&name, content);
            }
        }
        if class != "package" {
            cx.inner(&label, found.data, false);
        }
        classes.push(found.class);
    }
    // Findings about one class are the same for every object of it.
    cx.out
        .findings
        .dedup_by(|a, b| a.description == b.description);

    cx.add(
        Info,
        "rtf-info",
        CHECK,
        format!(
            "RTF document: {objects} objects{}",
            if classes.is_empty() {
                String::new()
            } else {
                format!(" ({})", shown(&classes.join(", ")))
            }
        ),
    );
    cx.out.measured(format!(
        "{objects} \\objdata control words in the document; no more than {MAX_OBJECTS} are read"
    ));
    for (n, &at) in groups.iter().enumerate().take(KEPT) {
        read(
            cx,
            data,
            &format!("\\objdata control word of object {}", n + 1),
            at,
            8,
        );
    }
    let head = &data[..data.len().min(32)];
    if memmem::find(head, b"{\\rtf1").is_none() {
        cx.add(
            Med,
            "rtf-header",
            CHECK,
            "the header is not the standard {\\rtf1: Word opens it, and tools that expect the standard one do not",
        );
        read(
            cx,
            data,
            "the start of the document, where the header {\\rtf1 was looked for",
            0,
            head.len(),
        );
    }
    if objects > 0
        && let Some(word) = memmem::find(data, b"\\objupdate")
    {
        cx.add(
            Med,
            "rtf-objupdate",
            CHECK,
            "\\objupdate: the objects are loaded as soon as the document opens, with no click",
        );
        matched(cx, data, "\\objupdate control word", word, 10);
        if let Some(&first) = groups.first() {
            read(cx, data, "\\objdata control word of object 1", first, 8);
        }
    }
    if let Some(word) = memmem::find(data, b"\\objocx") {
        cx.add(
            Low,
            "office-activex",
            CHECK,
            "ActiveX control in the document",
        );
        matched(cx, data, "\\objocx control word", word, 7);
    }
    if let Some(at) = memmem::find(data, b"\\*\\template") {
        let rest = &data[at + 11..];
        let end = rest
            .iter()
            .take(600)
            .position(|&b| b == b'}')
            .unwrap_or(rest.len().min(600));
        let target = String::from_utf8_lossy(&rest[..end]).trim().to_string();
        let lower = target.to_ascii_lowercase();
        let remote =
            lower.contains("http") || lower.contains("\\\\\\\\") || lower.starts_with("\\\\");
        cx.pool.derived("the template the RTF file names");
        cx.pool.push(&target);
        cx.add(
            if remote { High } else { Low },
            "office-remote",
            CHECK,
            format!(
                "{}: {}",
                if remote {
                    "remote template: the document loads another one, macros included, when opened"
                } else {
                    "the document names a template"
                },
                shown(&target)
            ),
        );
        if remote {
            cx.out.field(if lower.contains("http") {
                "the text of the group holds http, as a web address does"
            } else {
                "the text of the group holds the backslashes that start a network path"
            });
        }
        if end > 0 {
            read(cx, data, "text of the \\*\\template group", at + 11, end);
        }
        matched(cx, data, "\\*\\template control word", at, 11);
    }
    let lower_at = |needle: &[u8]| {
        data.windows(needle.len())
            .position(|w| w.eq_ignore_ascii_case(needle))
    };
    if let Some(field) = memmem::find(data, b"\\fldinst")
        && let Some(word) = lower_at(b"ddeauto")
    {
        cx.add(
            High,
            "office-dde",
            CHECK,
            "DDE field: the document asks to start a program when it opens",
        );
        matched(cx, data, "DDEAUTO", word, 7);
        matched(cx, data, "\\fldinst control word", field, 8);
    }
    if let Some(end) = data.iter().rposition(|&b| b == b'}') {
        let trailing = data[end + 1..]
            .iter()
            .filter(|b| !b.is_ascii_whitespace() && **b != 0)
            .count();
        if trailing >= 512 {
            cx.add(
                Low,
                "rtf-trailing",
                CHECK,
                format!(
                    "{} after the document's last closing brace",
                    human_size(trailing as u64)
                ),
            );
            cx.out.measured(format!(
                "{trailing} bytes after the last closing brace, at offset {end}, are neither white space nor zero; 512 or more are reported"
            ));
            read(
                cx,
                data,
                "what follows the document's last closing brace",
                end + 1,
                data.len() - end - 1,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Out;
    use crate::strings::Pool;
    use crate::testutil::{CfbBuilder, PeBuilder};

    fn ole1(class: &str, format: u32, data: &[u8]) -> Vec<u8> {
        let mut out = 0x501u32.to_le_bytes().to_vec();
        out.extend_from_slice(&format.to_le_bytes());
        out.extend_from_slice(&(class.len() as u32 + 1).to_le_bytes());
        out.extend_from_slice(class.as_bytes());
        out.push(0);
        out.extend_from_slice(&[0; 8]);
        if format == 2 {
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(data);
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    fn a_plain_document_gets_one_line() {
        let rtf = b"{\\rtf1\\ansi\\deff0 {\\fonttbl{\\f0 Helvetica;}}\\f0 Minutes of the meeting.\\par}\n";
        assert!(is_rtf(rtf));
        assert!(is_rtf(b"\xef\xbb\xbf \r\n{\\rtf1}"));
        assert!(!is_rtf(b"{ \"json\": 1 }"));
        let (findings, _) = run(rtf);
        assert_eq!(findings, ["INFO rtf-info RTF document: 0 objects"]);
    }

    #[test]
    fn hex_is_read_through_what_is_put_in_its_way() {
        let bytes = |data: &[u8], limit| object_bytes(data, limit).0;
        assert_eq!(bytes(b" 48 65\r\n6c6C 6f}ff", 100), b"Hello");
        assert_eq!(
            bytes(
                b"48{\\*\\junk 99 {deeper}}65\\par 6c\\'ab6c\\bin3 XYZ6f}",
                100
            ),
            b"HellXYZo"
        );
        assert_eq!(bytes(b"4865\\bin999999 ab", 100), b"Heab");
        assert_eq!(bytes(b"41414141", 2), b"AA");
        assert!(bytes(b"\\", 10).is_empty());
    }

    #[test]
    fn text_that_spells_no_bytes_is_gone_through_only_so_far() {
        // An object is charged for what was gone through, so this is what
        // keeps a file of many empty objects from costing a pass each.
        assert_eq!(object_bytes(&[b' '; 1000], 10), (Vec::new(), 40));
        assert_eq!(object_bytes(b"4142}rest", 10), (b"AB".to_vec(), 4));
        assert_eq!(object_bytes(b"41\\bin9 123456789", 4).0, b"A123");
    }

    #[test]
    fn an_equation_object_that_updates_on_open() {
        let native = CfbBuilder::default()
            .stream("Equation Native", &[0x1c, 0, 0, 0, 2, 0, 0xaa, 0xbb])
            .build();
        let object = hex(&ole1("Equation.3", 2, &native));
        // The hex is broken up the way evasive documents break it up.
        let broken: String = object
            .as_bytes()
            .chunks(64)
            .map(|c| format!("{}{{\\*\\x}}\r\n", String::from_utf8_lossy(c)))
            .collect();
        let rtf = format!(
            "{{\\rt{{\\object\\objemb\\objupdate{{\\*\\objclass Equation.3}}{{\\*\\objdata {broken}}}}}}}"
        );
        let (findings, _) = run(rtf.as_bytes());
        for start in [
            "INFO rtf-info RTF document: 1 objects (Equation.3)",
            "HIGH ole-class object 1 (Equation.3): Equation Editor 3.0 object",
            "MED rtf-header the header is not the standard {\\rtf1",
            "MED rtf-objupdate \\objupdate: the objects are loaded as soon as the document opens",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
    }

    #[test]
    fn a_packaged_program_a_link_and_a_remote_template() {
        let pe = PeBuilder::default().build();
        let mut package = vec![2, 0];
        package.extend_from_slice(b"update\0C:\\Users\\a\\update.pdf.exe\0");
        package.extend_from_slice(&[0, 0, 3, 0]);
        package.extend_from_slice(&6u32.to_le_bytes());
        package.extend_from_slice(b"C:\\t\\\0");
        package.extend_from_slice(&(pe.len() as u32).to_le_bytes());
        package.extend_from_slice(&pe);
        let mut link = vec![1, 0, 0, 2];
        link.extend_from_slice(&ole::NOTABLE_CLASSES[2].0);
        link.extend_from_slice(
            b"h\0t\0t\0p\0:\0/\0/\0f\0i\0l\0e\0s\0.\0e\0x\0a\0m\0p\0l\0e\0.\0t\0e\0s\0t\0/\0o\0",
        );
        let rtf = format!(
            "{{\\rtf1{{\\*\\template http://templates.example.test/t.dotm}}\
             {{\\object{{\\*\\objdata {}}}}}{{\\object\\objautlink{{\\*\\objdata {}}}}}}}",
            hex(&ole1("Package", 2, &package)),
            hex(&ole1("OLE2Link", 2, &link)),
        );
        let (findings, pool) = run(rtf.as_bytes());
        for start in [
            "INFO rtf-info RTF document: 2 objects (Package, OLE2Link)",
            "HIGH ole-package embedded file, written to disk when the object is opened: C:\\Users\\a\\update.pdf.exe",
            "MED inner-pe C:\\Users\\a\\update.pdf.exe: a Windows program (PE)",
            "HIGH ole-class object 2 (OLE2Link): OLE link object (StdOleLink)",
            "MED ole-class URL moniker: an object bound to a web address",
            "HIGH office-remote remote template: the document loads another one, macros included, when opened: http://templates.example.test/t.dotm",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
        // The link's address is UTF-16 inside hex text: only decoding shows it.
        assert!(
            pool.iter()
                .any(|l| l.contains("http://files.example.test/o")),
            "{pool:#?}"
        );
    }

    #[test]
    fn dde_trailing_data_and_damage() {
        let mut rtf = b"{\\rtf1{\\field{\\*\\fldinst DDEAUTO c:\\\\x \"a\"}}}".to_vec();
        rtf.extend_from_slice(&[b'Z'; 600]);
        let (findings, _) = run(&rtf);
        assert!(findings.iter().any(|f| f.starts_with("HIGH office-dde")));
        assert!(
            findings
                .iter()
                .any(|f| f.starts_with("LOW rtf-trailing 600 B after"))
        );

        let whole = format!(
            "{{\\rtf1{{\\object{{\\*\\objdata {}}}}}}}",
            hex(&ole1(
                "Package",
                2,
                &[
                    2, 0, b'a', 0, b'b', 0, 0, 0, 3, 0, 1, 0, 0, 0, 0, 9, 0, 0, 0, 1
                ]
            ))
        );
        for cut in 0..whole.len() {
            run(&whole.as_bytes()[..cut]);
        }
        run(b"{\\rtf1{\\*\\objdata ffffffffffffffffffffffffffffffffffffffff}}");
        run(b"{\\rtf1{\\*\\objdata 0105000002000000ffffffff}}");
    }

    use crate::evidence::{Fact, Match, Place};
    use crate::finding::Finding;

    /// The findings of the check, with what each one noted.
    fn found(data: &[u8]) -> Vec<Finding> {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check(data, &mut Cx::new(&mut pool, &mut out, true));
        out.findings
    }

    /// The finding of `category` whose description starts with `start`.
    fn of<'a>(findings: &'a [Finding], category: &str, start: &str) -> &'a Finding {
        findings
            .iter()
            .find(|f| f.category == category && f.description.starts_with(start))
            .unwrap_or_else(|| panic!("no {category} {start:?} in {findings:#?}"))
    }

    /// The lines of a finding's evidence that are not bytes.
    fn facts(finding: &Finding) -> Vec<(Fact, &str)> {
        let evidence = finding.evidence.as_deref().expect("evidence");
        evidence
            .facts
            .iter()
            .map(|(fact, text)| (*fact, text.as_str()))
            .collect()
    }

    /// The bytes of `data` at the place of the file a finding noted under
    /// the name `part`, and whether it noted them as read, not as matched.
    fn place<'a>(finding: &Finding, data: &'a [u8], part: &str) -> (&'a [u8], bool) {
        let evidence = finding.evidence.as_deref().expect("evidence");
        let spot = evidence
            .spots
            .iter()
            .find(|s| s.part == part)
            .unwrap_or_else(|| panic!("no place {part:?} in {:#?}", evidence.spots));
        assert!(!spot.wide, "{spot:?}");
        (&data[spot.offset..spot.offset + spot.len], spot.read)
    }

    /// What a finding copied from bytes that are not the file's own, under
    /// the name `part`: what the bytes are called, the offset, the copy.
    fn copied<'a>(finding: &'a Finding, part: &str) -> (&'a str, usize, &'a Match) {
        let evidence = finding.evidence.as_deref().expect("evidence");
        let m = evidence
            .matches
            .iter()
            .find(|m| m.part == part)
            .unwrap_or_else(|| panic!("no copy {part:?} in {:#?}", evidence.matches));
        assert!(m.read, "{m:?}");
        match &m.place {
            Place::Inner {
                label,
                offset: Some(offset),
            } => (label.as_str(), *offset as usize, m),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_object_shows_the_group_that_spells_it_and_its_decoded_header() {
        let native = CfbBuilder::default()
            .stream("Equation Native", &[0x1c, 0, 0, 0, 2, 0, 0xaa, 0xbb])
            .build();
        let decoded = ole1("Equation.3", 2, &native);
        let text = hex(&decoded);
        let rtf = format!(
            "{{\\rt{{\\object\\objemb\\objupdate{{\\*\\objclass Equation.3}}{{\\*\\objdata {text}}}}}}}"
        );
        let rtf = rtf.as_bytes();
        let findings = found(rtf);

        let class = of(
            &findings,
            "ole-class",
            "object 1 (Equation.3): Equation Editor",
        );
        // The group in the file: the control word, and the hex up to the
        // brace that closes it.
        let (group, read) = place(
            class,
            rtf,
            "\\objdata control word and the hex text of object 1",
        );
        assert!(read);
        assert_eq!(group, format!("\\objdata {text}").as_bytes());
        // The class is in the bytes the hex spells, not in the file.
        let (label, at, m) = copied(class, "ClassName of the OLE 1.0 object header");
        assert_eq!(label, "object 1, decoded from hex");
        assert_eq!(m.bytes, b"Equation.3\0");
        assert_eq!(&decoded[at..at + m.len], b"Equation.3\0");

        let info = of(&findings, "rtf-info", "RTF document: 1 objects");
        assert_eq!(
            facts(info),
            [(
                Fact::Measured,
                "1 \\objdata control words in the document; no more than 64 are read"
            )]
        );
        assert_eq!(
            place(info, rtf, "\\objdata control word of object 1"),
            (&b"\\objdata"[..], true)
        );

        let header = of(&findings, "rtf-header", "the header is not the standard");
        assert_eq!(
            place(
                header,
                rtf,
                "the start of the document, where the header {\\rtf1 was looked for"
            ),
            (&rtf[..32], true)
        );

        let update = of(&findings, "rtf-objupdate", "\\objupdate");
        assert_eq!(
            place(update, rtf, "\\objupdate control word"),
            (&b"\\objupdate"[..], false)
        );
        assert_eq!(
            place(update, rtf, "\\objdata control word of object 1"),
            (&b"\\objdata"[..], true)
        );
    }

    #[test]
    fn a_packaged_file_a_link_and_a_template_show_where_they_are() {
        let pe = PeBuilder::default().build();
        let mut package = vec![2, 0];
        package.extend_from_slice(b"update\0C:\\Users\\a\\update.pdf.exe\0");
        package.extend_from_slice(&[0, 0, 3, 0]);
        package.extend_from_slice(&6u32.to_le_bytes());
        package.extend_from_slice(b"C:\\t\\\0");
        package.extend_from_slice(&(pe.len() as u32).to_le_bytes());
        package.extend_from_slice(&pe);
        let mut link = vec![1, 0, 0, 2];
        link.extend_from_slice(&ole::NOTABLE_CLASSES[2].0);
        link.extend_from_slice(
            b"h\0t\0t\0p\0:\0/\0/\0f\0i\0l\0e\0s\0.\0e\0x\0a\0m\0p\0l\0e\0.\0t\0e\0s\0t\0/\0o\0",
        );
        let (packaged, linked) = (ole1("Package", 2, &package), ole1("OLE2Link", 1, &link));
        let rtf = format!(
            "{{\\rtf1{{\\*\\template http://templates.example.test/t.dotm}}\
             {{\\object{{\\*\\objdata {}}}}}{{\\object\\objautlink\\objocx{{\\*\\objdata {}}}}}}}",
            hex(&packaged),
            hex(&linked),
        );
        let rtf = rtf.as_bytes();
        let findings = found(rtf);

        let package = of(&findings, "ole-package", "embedded file, written to disk");
        assert_eq!(
            facts(package),
            [
                (
                    Fact::Read,
                    "ClassName of the OLE 1.0 object header is Package, the object packager"
                ),
                (
                    Fact::Read,
                    "the file's name ends in .exe, which Windows runs when the file is opened"
                ),
            ]
        );
        let (group, _) = place(
            package,
            rtf,
            "\\objdata control word and the hex text of object 1",
        );
        assert_eq!(group, format!("\\objdata {}", hex(&packaged)).as_bytes());
        let (label, at, m) = copied(package, "name of the file, in the packager's data");
        assert_eq!(label, "object 1, decoded from hex");
        assert_eq!(
            (m.bytes.as_slice(), &packaged[at..at + m.len]),
            (
                &b"C:\\Users\\a\\update.pdf.exe"[..],
                &b"C:\\Users\\a\\update.pdf.exe"[..]
            )
        );
        let (_, at, m) = copied(package, "the embedded file");
        assert_eq!(m.len, pe.len());
        assert_eq!(&packaged[at..at + m.len], pe);
        assert!(m.bytes.starts_with(b"MZ"));
        // The three places the report shows: the two above, and the group.
        let noted = package.evidence.as_deref().unwrap();
        assert_eq!(noted.matches.len() + noted.spots.len(), 3);

        // The second object is a link by its class and by its FormatID.
        let class = of(
            &findings,
            "ole-class",
            "object 2 (OLE2Link): OLE link object",
        );
        assert_eq!(
            facts(class),
            [(
                Fact::Read,
                "FormatID of the OLE 1.0 object header is 1: a linked object"
            )]
        );
        let (label, at, m) = copied(class, "FormatID of the OLE 1.0 object header");
        assert_eq!(label, "object 2, decoded from hex");
        assert_eq!((at, &linked[at..at + m.len]), (4, &[1u8, 0, 0, 0][..]));
        let (_, at, m) = copied(class, "ClassName of the OLE 1.0 object header");
        assert_eq!(&linked[at..at + m.len], b"OLE2Link\0");
        let (group, _) = place(
            class,
            rtf,
            "\\objdata control word and the hex text of object 2",
        );
        assert_eq!(group, format!("\\objdata {}", hex(&linked)).as_bytes());

        // A class found by its identifier shows the identifier.
        let moniker = of(&findings, "ole-class", "URL moniker");
        let (label, at, m) = copied(moniker, "class identifier (CLSID)");
        assert_eq!(label, "object 2, decoded from hex");
        assert_eq!(&linked[at..at + m.len], ole::NOTABLE_CLASSES[2].0);
        assert_eq!(m.bytes, ole::NOTABLE_CLASSES[2].0);
        assert!(
            place(
                moniker,
                rtf,
                "\\objdata control word and the hex text of object 2"
            )
            .0
            .starts_with(b"\\objdata 01050000")
        );

        let template = of(&findings, "office-remote", "remote template");
        assert_eq!(
            facts(template),
            [(
                Fact::Read,
                "the text of the group holds http, as a web address does"
            )]
        );
        assert_eq!(
            place(template, rtf, "text of the \\*\\template group"),
            (&b" http://templates.example.test/t.dotm"[..], true)
        );
        assert_eq!(
            place(template, rtf, "\\*\\template control word"),
            (&b"\\*\\template"[..], false)
        );

        let control = of(&findings, "office-activex", "ActiveX control");
        assert_eq!(
            place(control, rtf, "\\objocx control word"),
            (&b"\\objocx"[..], false)
        );
    }

    #[test]
    fn a_dde_field_and_trailing_data_show_where_they_are() {
        let mut rtf = b"{\\rtf1{\\field{\\*\\fldinst DdeAuto c:\\\\x \"a\"}}}".to_vec();
        let end = rtf.len() - 1;
        rtf.extend_from_slice(b" \r\n");
        rtf.extend_from_slice(&[b'Z'; 600]);
        let findings = found(&rtf);

        let dde = of(&findings, "office-dde", "DDE field");
        assert_eq!(place(dde, &rtf, "DDEAUTO"), (&b"DdeAuto"[..], false));
        assert_eq!(
            place(dde, &rtf, "\\fldinst control word"),
            (&b"\\fldinst"[..], false)
        );

        let trailing = of(&findings, "rtf-trailing", "600 B after");
        assert_eq!(
            facts(trailing),
            [(
                Fact::Measured,
                format!(
                    "600 bytes after the last closing brace, at offset {end}, are neither white space nor zero; \
                     512 or more are reported"
                )
                .as_str()
            )]
        );
        assert_eq!(rtf[end], b'}');
        let (after, read) = place(
            trailing,
            &rtf,
            "what follows the document's last closing brace",
        );
        assert!(read);
        assert_eq!(after.len(), 603);
        assert!(after.ends_with(&[b'Z'; 600]));
    }

    #[test]
    fn a_document_inside_another_file_shows_its_own_bytes_and_no_file_offset() {
        // Found inside another file, the document's offsets are not the
        // file's: nothing is noted as a place in the file.
        let rtf = b"{\\rt{\\*\\template \\\\\\\\host\\\\share\\\\t.dotm}{\\field{\\*\\fldinst DDEAUTO x}}}";
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.depth = 1;
        check(rtf, &mut cx);
        assert!(out.findings.len() >= 4, "{:#?}", out.findings);
        for finding in &out.findings {
            let evidence = finding.evidence.as_deref().expect("evidence");
            assert!(evidence.spots.is_empty(), "{finding:#?}");
        }
        let dde = of(&out.findings, "office-dde", "DDE field");
        let (label, at, m) = copied(dde, "DDEAUTO");
        assert_eq!(label, NESTED);
        assert_eq!(
            (m.bytes.as_slice(), &rtf[at..at + 7]),
            (&b"DDEAUTO"[..], &b"DDEAUTO"[..])
        );
        let template = of(&out.findings, "office-remote", "remote template");
        assert_eq!(
            facts(template),
            [(
                Fact::Read,
                "the text of the group holds the backslashes that start a network path"
            )]
        );
        let (_, at, m) = copied(template, "text of the \\*\\template group");
        assert_eq!(&rtf[at..at + m.len], b" \\\\\\\\host\\\\share\\\\t.dotm");
    }
}
