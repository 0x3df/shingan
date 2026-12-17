//! ZIP archives, and the Office documents built on them (OOXML).
//!
//! An archive is how most payloads arrive: a program under a document's
//! name, a member only a password opens, a document whose macro or remote
//! template does the work. The members are listed, the ones that can be
//! read are opened (within the caps in [`crate::formats`]) so their strings
//! reach the pattern rules, and what is inside is checked in turn.

use crate::evidence::{Evidence, KEPT};
use crate::finding::Out;
use crate::formats::{Cx, MAX_ITEM, extension_of, runs_when_opened, shown};
use crate::severity::Severity::{High, Info, Low, Med};
use crate::util::{human_size, offset_in, truncate_chars};
use crate::zip::{self, Archive, Entry, ReadError};
use memchr::memmem;

const CHECK: &str = "archive";
/// Names listed in one finding.
const SHOWN: usize = 5;
/// Members whose numbers are given in one line of a finding's evidence.
const MEASURED: usize = 3;
/// Characters of a member's name used to name a place in the evidence.
const NAME_SHOWN: usize = 64;
/// What an archive or a gzip file found inside the scanned file is called
/// where the evidence shows its bytes.
const ZIP: &str = crate::evidence::HERE;
const GZIP: &str = crate::evidence::HERE;
/// Extensions a disguised program borrows.
const DECOYS: [&str; 20] = [
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
    "zip", "mp3", "mp4", "htm", "html", "csv", "xml",
];
/// A member this many times larger than its compressed form, and large.
const BOMB_RATIO: u64 = 1000;
const BOMB_SIZE: u64 = 256 << 20;
/// Members opened in one archive. The budget bounds the bytes read; this
/// bounds the work on members that unpack to little or nothing.
const MAX_OPENED: usize = 10_000;

/// Note under the finding just added that it read `len` bytes at `offset`
/// of `data`, the content being checked. In the scanned file that is a file
/// offset. In content found inside it (`nested` says what) the offset is one
/// in that content, so the bytes are copied here to be shown with it.
fn read(cx: &mut Cx, data: &[u8], nested: &str, part: &str, offset: usize, len: usize) {
    if cx.depth == 0 {
        cx.out.read(part, offset, len);
    } else {
        cx.out.read_inner(nested, part, data, offset, len);
    }
}

/// A member's name as part of the name of a place: cut to length. The
/// report makes it safe to print.
fn brief(name: &str) -> String {
    let cut = truncate_chars(name, NAME_SHOWN);
    if cut.len() < name.len() {
        format!("{cut}...")
    } else {
        cut.to_string()
    }
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 18 && data[..3] == [0x1f, 0x8b, 0x08]
}

/// A gzip file: one compressed file, opened like an archive member.
pub fn check_gzip(data: &[u8], cx: &mut Cx) {
    use std::io::Read;
    if !is_gzip(data) {
        return;
    }
    // The original file name, when the header carries one.
    let flags = data[3];
    let mut at = 10;
    if flags & 4 != 0 {
        at += 2 + usize::from(u16::from_le_bytes([data[10], data[11]]));
    }
    // The name, and how many bytes of the header spell it.
    let (name, name_len) = if flags & 8 != 0 {
        let raw = data.get(at..).unwrap_or_default();
        let end = raw.iter().take(1024).position(|&b| b == 0).unwrap_or(0);
        (String::from_utf8_lossy(&raw[..end]).into_owned(), end)
    } else {
        (String::new(), 0)
    };
    let mut content = Vec::new();
    let limit = cx.room(MAX_ITEM);
    let complete = flate2::read::MultiGzDecoder::new(data)
        .take(limit as u64 + 1)
        .read_to_end(&mut content)
        .is_ok()
        && content.len() <= limit;
    content.truncate(limit);
    cx.charge(content.len());
    cx.add(
        Info,
        "gzip-info",
        CHECK,
        format!(
            "gzip file{}: {}{} unpacked",
            if name.is_empty() {
                String::new()
            } else {
                format!(" of {}", shown(&name))
            },
            if complete { "" } else { "the first " },
            human_size(content.len() as u64)
        ),
    );
    if !complete {
        cx.out.measured(format!(
            "{} bytes unpacked before the read stopped: no more than {limit} are read here, and damaged data ends the read sooner",
            content.len()
        ));
    }
    read(
        cx,
        data,
        GZIP,
        "gzip header: ID1, ID2, CM, FLG, MTIME, XFL and OS",
        0,
        10,
    );
    if !name.is_empty() {
        read(
            cx,
            data,
            GZIP,
            "FNAME, the original file name",
            at,
            name_len,
        );
    }
    if !complete {
        cx.out.skip(
            CHECK,
            format!(
                "the gzip content was read up to {} or to where it is damaged",
                human_size(limit as u64)
            ),
        );
    }
    if !name.is_empty() && is_disguised(&name) {
        cx.add(
            High,
            "zip-disguised",
            CHECK,
            format!(
                "holds a file named to look like a document, but Windows runs it: {}",
                shown(&name)
            ),
        );
        cx.out.field(format!("the name {}", disguise(&name)));
        read(
            cx,
            data,
            GZIP,
            "FNAME, the original file name",
            at,
            name_len,
        );
    }
    let label = if name.is_empty() { "content" } else { &name };
    cx.inner(label, &content, !name.is_empty());
}

/// `ooxml` for an Office document, `zip` for any other archive.
pub fn kind(data: &[u8]) -> &'static str {
    match Archive::parse(data) {
        Some(archive)
            if archive
                .entries
                .iter()
                .any(|e| e.name == b"[Content_Types].xml") =>
        {
            "ooxml"
        }
        _ => "zip",
    }
}

fn list(names: &[String]) -> String {
    format!(
        "{}{}",
        names
            .iter()
            .take(SHOWN)
            .map(|n| shown(n))
            .collect::<Vec<_>>()
            .join(", "),
        if names.len() > SHOWN {
            format!(", ... ({} in all)", names.len())
        } else {
            String::new()
        }
    )
}

/// `invoice.pdf.exe`: a name that shows a harmless type and runs.
fn is_disguised(name: &str) -> bool {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if !runs_when_opened(file) {
        return false;
    }
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    DECOYS.contains(&extension_of(stem.trim_end()).as_str())
        || file.contains("        ")
        // U+202E, right-to-left override: the name is shown reversed.
        || file.contains('\u{202e}')
}

/// What makes a name one that [`is_disguised`] holds for, in words.
fn disguise(name: &str) -> String {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let runs = extension_of(file);
    let decoy = extension_of(stem.trim_end());
    if DECOYS.contains(&decoy.as_str()) {
        format!("ends in .{runs}, which Windows runs, behind .{decoy}")
    } else if file.contains("        ") {
        format!("ends in .{runs}, which Windows runs, behind a run of eight spaces")
    } else {
        format!(
            "ends in .{runs}, which Windows runs, and holds U+202E (right-to-left override), which shows what follows it reversed"
        )
    }
}

fn leaves_the_folder(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || name.as_bytes().get(1) == Some(&b':')
        || name.split(['/', '\\']).any(|part| part == "..")
}

/// What makes a name one that [`leaves_the_folder`] holds for, in words.
fn way_out(name: &str) -> &'static str {
    if name.starts_with('/') || name.starts_with('\\') {
        "starts at the root"
    } else if name.as_bytes().get(1) == Some(&b':') {
        "starts with a drive letter"
    } else {
        "has a .. component"
    }
}

/// Where the records of an archive are, to note under a finding what it
/// read. A member is named by its place among the entries of the central
/// directory, counted from 0.
struct Places<'a> {
    data: &'a [u8],
    archive: &'a Archive<'a>,
}

impl Places<'_> {
    /// An entry of the central directory, and what the evidence calls it.
    fn entry(&self, e: usize) -> Option<(&Entry, String)> {
        let entry = self.archive.entries.get(e)?;
        let label = format!(
            "central directory entry {} ({})",
            e + 1,
            brief(&entry.name_lossy())
        );
        Some((entry, label))
    }

    /// Note the field `what` of entry `e`: `len` bytes, `at` bytes into it.
    fn field(&self, cx: &mut Cx, e: usize, what: &str, at: usize, len: usize) {
        if let Some((entry, label)) = self.entry(e) {
            read(
                cx,
                self.data,
                ZIP,
                &format!("{what} of {label}"),
                entry.dir_at.saturating_add(at),
                len,
            );
        }
    }

    fn name(&self, cx: &mut Cx, e: usize) {
        if let Some((entry, _)) = self.entry(e)
            && !entry.name.is_empty()
        {
            self.field(cx, e, "file name", 46, entry.name.len());
        }
    }

    /// Note the four-byte fields of entry `e` that start `at` bytes into
    /// it and were read as `values`. When they do not hold those values,
    /// the entry's ZIP64 extra field does, and the whole entry is noted.
    fn fixed(&self, cx: &mut Cx, e: usize, what: &str, at: usize, values: &[u64]) {
        let Some((entry, label)) = self.entry(e) else {
            return;
        };
        let first = entry.dir_at.saturating_add(at);
        let held = values.iter().enumerate().all(|(i, &value)| {
            u32_at(self.data, first.saturating_add(i * 4)).is_some_and(|v| u64::from(v) == value)
        });
        if held {
            self.field(cx, e, what, at, values.len() * 4);
        } else {
            read(
                cx,
                self.data,
                ZIP,
                &format!("{label}, with {what} in its ZIP64 extra field"),
                entry.dir_at,
                entry.dir_len,
            );
        }
    }

    fn local_header(&self, cx: &mut Cx, e: usize) {
        if let Some((entry, _)) = self.entry(e)
            && let Some((at, len)) = self.archive.local_header(entry)
        {
            read(
                cx,
                self.data,
                ZIP,
                &format!("local file header of {}", brief(&entry.name_lossy())),
                at,
                len,
            );
        }
    }

    /// Where the entries of the central directory that were read end.
    fn listed_end(&self) -> usize {
        self.archive
            .entries
            .last()
            .map_or(self.archive.directory, |e| {
                e.dir_at.saturating_add(e.dir_len)
            })
    }

    fn end_record(&self, cx: &mut Cx) {
        let at = self.archive.end_record;
        let comment = self
            .data
            .get(at.saturating_add(20)..at.saturating_add(22))
            .map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
        read(
            cx,
            self.data,
            ZIP,
            "end of central directory record",
            at,
            22 + comment,
        );
    }

    /// Note a field that the ZIP64 end record holds when the archive has
    /// one that was used, and the end record otherwise.
    fn end_field(&self, cx: &mut Cx, what: &str, in_zip64: usize, at: usize, len: usize) {
        match self.archive.zip64_record {
            Some(record) => read(
                cx,
                self.data,
                ZIP,
                &format!("{what}, in the ZIP64 end of central directory record"),
                record.saturating_add(in_zip64),
                8,
            ),
            None => read(
                cx,
                self.data,
                ZIP,
                &format!("{what}, in the end of central directory record"),
                self.archive.end_record.saturating_add(at),
                len,
            ),
        }
    }
}

/// What the `zip-damaged` finding just added rests on, for a file whose
/// central directory could not be read.
fn unreadable(data: &[u8], cx: &mut Cx) {
    let Some(at) = zip::end_record(data) else {
        cx.out.field(
            "no end of central directory record (signature PK 05 06, with a comment that fits behind it) was found at the end of the file",
        );
        if data.starts_with(b"PK") {
            read(
                cx,
                data,
                ZIP,
                "signature at the start of the file",
                0,
                data.len().min(4),
            );
        }
        return;
    };
    // The record was found, so the directory it leads to is larger than
    // what lies in front of it. A ZIP64 record can replace its numbers.
    let zip64 = at
        .checked_sub(20)
        .is_some_and(|locator| data.get(locator..locator + 4) == Some(b"PK\x06\x07"));
    match u32_at(data, at.saturating_add(12)) {
        Some(size) if !zip64 && u64::from(size) > at as u64 => cx.out.measured(format!(
            "size of the central directory is {size} bytes; the end of central directory record starts {at} bytes in, so the directory in front of it cannot be larger than that"
        )),
        _ => cx.out.field(
            "the end of central directory record was found; the central directory that it or the ZIP64 record describes is larger than what lies in front of it",
        ),
    }
    let comment = data
        .get(at.saturating_add(20)..at.saturating_add(22))
        .map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
    read(
        cx,
        data,
        ZIP,
        "end of central directory record",
        at,
        22 + comment,
    );
}

pub fn check(data: &[u8], extension: &str, cx: &mut Cx) {
    let Some(archive) = Archive::parse(data) else {
        cx.add(
            Low,
            "zip-damaged",
            CHECK,
            "starts like a ZIP archive, but its member list cannot be read (cut short, or damaged on purpose)",
        );
        unreadable(data, cx);
        return;
    };
    let places = Places {
        data,
        archive: &archive,
    };
    let files: Vec<&Entry> = archive.entries.iter().filter(|e| !e.is_dir()).collect();
    // Each file's place among the entries of the central directory.
    let entry_of: Vec<usize> = (0..archive.entries.len())
        .filter(|&e| !archive.entries[e].is_dir())
        .collect();
    let names: Vec<String> = files.iter().map(|e| e.name_lossy()).collect();
    let is_ooxml = files.iter().any(|e| e.name == b"[Content_Types].xml");
    let total: u64 = files.iter().map(|e| e.size).sum();
    let encrypted: Vec<String> = files
        .iter()
        .filter(|e| e.is_encrypted())
        .map(|e| e.name_lossy())
        .collect();

    // The line that describes the archive comes first. What it says about
    // sizes is known only once the members have been read.
    let info_at = cx.out.findings.len();
    cx.add(Info, "zip-info", CHECK, "");
    places.end_record(cx);
    let listed_end = places.listed_end();
    if listed_end > archive.directory {
        read(
            cx,
            data,
            ZIP,
            "central directory",
            archive.directory,
            listed_end - archive.directory,
        );
    }
    if !encrypted.is_empty() {
        cx.add(
            Med,
            "zip-encrypted",
            CHECK,
            format!(
                "password-protected members cannot be inspected, here or by a mail gateway: {}",
                list(&encrypted)
            ),
        );
        cx.out.field(format!(
            "bit 0 (encrypted) of the general purpose bit flag is set for {} of {} members",
            encrypted.len(),
            files.len()
        ));
        for i in (0..files.len())
            .filter(|&i| files[i].is_encrypted())
            .take(KEPT)
        {
            places.field(cx, entry_of[i], "general purpose bit flag", 8, 2);
        }
    }
    if archive.base() > 0 {
        cx.add(
            Low,
            "zip-prefix",
            CHECK,
            format!(
                "{} in front of the archive (a self-extractor stub, or a file made to read as two types)",
                human_size(archive.base())
            ),
        );
        let base = archive.base();
        cx.out.measured(format!(
            "the central directory starts at offset {} and is recorded as starting at offset {}: {base} bytes lie in front of the archive, and any are reported",
            archive.directory,
            (archive.directory as u64).saturating_sub(base)
        ));
        places.end_field(cx, "offset of start of central directory", 48, 16, 4);
        if let Ok(len) = usize::try_from(base) {
            read(cx, data, ZIP, "bytes in front of the archive", 0, len);
        }
    }
    if archive.announced != archive.entries.len() as u64 {
        cx.add(
            Low,
            "zip-damaged",
            CHECK,
            format!(
                "the archive announces {} members and lists {}",
                archive.announced,
                archive.entries.len()
            ),
        );
        cx.out.measured(format!(
            "{} entries are announced; {} central directory entries could be read (no more than {} are read)",
            archive.announced,
            archive.entries.len(),
            zip::MAX_ENTRIES
        ));
        places.end_field(
            cx,
            "total number of entries in the central directory",
            32,
            10,
            2,
        );
        // The directory ends where the record that describes it begins.
        let dir_end = archive.zip64_record.unwrap_or(archive.end_record);
        if dir_end > listed_end {
            read(
                cx,
                data,
                ZIP,
                "the rest of the central directory, after the last entry that could be read",
                listed_end,
                dir_end - listed_end,
            );
        }
    }

    let disguised: Vec<String> = names.iter().filter(|n| is_disguised(n)).cloned().collect();
    if !disguised.is_empty() {
        cx.add(
            High,
            "zip-disguised",
            CHECK,
            format!(
                "member named to look like a document, but Windows runs it: {}",
                list(&disguised)
            ),
        );
        let found = || (0..names.len()).filter(|&i| is_disguised(&names[i]));
        for i in found().take(MEASURED) {
            cx.out.field(format!(
                "{}: the name {}",
                brief(&names[i]),
                disguise(&names[i])
            ));
        }
        for i in found().take(KEPT) {
            places.name(cx, entry_of[i]);
        }
    }
    let runs: Vec<String> = names
        .iter()
        .filter(|n| runs_when_opened(n) && !is_disguised(n))
        .cloned()
        .collect();
    if !runs.is_empty() && !is_ooxml {
        cx.add(
            Med,
            "zip-runs",
            CHECK,
            format!("members Windows runs when opened: {}", list(&runs)),
        );
        let found = || {
            (0..names.len()).filter(|&i| runs_when_opened(&names[i]) && !is_disguised(&names[i]))
        };
        for i in found().take(MEASURED) {
            cx.out.field(format!(
                "{}: the name ends in .{}, which Windows runs when the file is opened",
                brief(&names[i]),
                extension_of(&names[i])
            ));
        }
        for i in found().take(KEPT) {
            places.name(cx, entry_of[i]);
        }
    }
    let escaping: Vec<String> = names
        .iter()
        .filter(|n| leaves_the_folder(n))
        .cloned()
        .collect();
    if !escaping.is_empty() {
        cx.add(
            High,
            "zip-path",
            CHECK,
            format!(
                "member paths that leave the folder the archive is unpacked into: {}",
                list(&escaping)
            ),
        );
        let found = || (0..names.len()).filter(|&i| leaves_the_folder(&names[i]));
        for i in found().take(MEASURED) {
            cx.out.field(format!(
                "{}: the name {}",
                brief(&names[i]),
                way_out(&names[i])
            ));
        }
        for i in found().take(KEPT) {
            places.name(cx, entry_of[i]);
        }
    }
    let links: Vec<String> = files
        .iter()
        .filter(|e| e.is_symlink())
        .map(|e| e.name_lossy())
        .collect();
    if !links.is_empty() {
        cx.add(
            Low,
            "zip-symlink",
            CHECK,
            format!("symbolic links among the members: {}", list(&links)),
        );
        cx.out.field(
            "version made by names Unix (3) as the host, and the file type in the upper half of external file attributes is 0120000, a symbolic link",
        );
        for i in (0..files.len())
            .filter(|&i| files[i].is_symlink())
            .take(KEPT)
        {
            places.field(cx, entry_of[i], "external file attributes", 38, 4);
        }
    }

    let shared_at = overlapping(&archive);
    let shared: Vec<String> = shared_at
        .iter()
        .map(|&e| archive.entries[e].name_lossy())
        .collect();
    if !shared.is_empty() {
        cx.add(
            Med,
            "zip-overlap",
            CHECK,
            format!(
                "members that share bytes of the file with another member, which no archiver writes (a decompression bomb, or an archive made to list one thing and unpack another): {}",
                list(&shared)
            ),
        );
        let extents: Vec<String> = shared_at
            .iter()
            .take(MEASURED)
            .filter_map(|&e| {
                let (start, end) = archive.extent(&archive.entries[e])?;
                Some(format!(
                    "{} from offset {start} up to offset {end}",
                    brief(&archive.entries[e].name_lossy())
                ))
            })
            .collect();
        cx.out.measured(format!(
            "the local file header and data of each member: {}; no two members of an archive share a byte",
            extents.join(", ")
        ));
        for &e in shared_at.iter().take(KEPT / 2) {
            places.fixed(
                cx,
                e,
                "relative offset of local header",
                42,
                &[archive.entries[e].offset],
            );
            places.local_header(cx, e);
        }
    }

    // The smallest first: a large member cannot use the budget up in front
    // of the small ones. The size a member declares decides nothing here.
    let mut order: Vec<usize> = (0..files.len())
        .filter(|&i| !files[i].is_encrypted() && !files[i].is_symlink())
        .collect();
    order.sort_by_key(|&i| files[i].compressed);
    let mut office = Office::default();
    let mut opened = 0usize;
    let mut read = 0u64;
    let mut unread = 0usize;
    let mut wrong_size: Vec<String> = Vec::new();
    // The same members: each one's place in `files`, and its two sizes.
    let mut wrong: Vec<(usize, String)> = Vec::new();
    // Members read to their end: what they unpack to is known.
    let mut whole = vec![false; files.len()];
    for &i in &order {
        let (entry, name) = (files[i], &names[i]);
        let limit = cx.room(MAX_ITEM);
        if opened == MAX_OPENED || limit == 0 {
            unread += 1;
            continue;
        }
        opened += 1;
        let mut produced = 0;
        let content = archive.read_metered(entry, limit, false, &mut produced);
        cx.charge(produced);
        read += produced as u64;
        match content {
            Ok(content) => {
                whole[i] = true;
                if content.len() as u64 != entry.size {
                    wrong_size.push(format!(
                        "{name} (declares {}, unpacks to {})",
                        human_size(entry.size),
                        human_size(content.len() as u64)
                    ));
                    wrong.push((
                        i,
                        format!(
                            "{}: uncompressed size is {} bytes, and the data unpacks to {}",
                            brief(name),
                            entry.size,
                            content.len()
                        ),
                    ));
                }
                if is_ooxml {
                    office.member(name, &content);
                }
                cx.nested(name, &content);
            }
            Err(error) => {
                unread += 1;
                if error == ReadError::TooLarge && entry.size <= limit as u64 {
                    wrong_size.push(format!(
                        "{name} (declares {}, unpacks to over {})",
                        human_size(entry.size),
                        human_size(limit as u64)
                    ));
                    wrong.push((
                        i,
                        format!(
                            "{}: uncompressed size is {} bytes, and the data unpacks to over {limit}, where the read stopped",
                            brief(name),
                            entry.size
                        ),
                    ));
                }
            }
        }
    }
    // Judged by the declared size, for the members too large to read: one
    // that was read to its end is as large as it turned out to be.
    let bombs_at: Vec<usize> = (0..files.len())
        .filter(|&i| {
            let e = files[i];
            !whole[i] && e.size >= BOMB_SIZE && e.size / e.compressed.max(1) >= BOMB_RATIO
        })
        .collect();
    let bombs: Vec<String> = bombs_at.iter().map(|&i| files[i].name_lossy()).collect();
    if !bombs.is_empty() {
        cx.add(
            Med,
            "zip-bomb",
            CHECK,
            format!(
                "members that unpack to over {BOMB_RATIO} times their size (a decompression bomb?): {}",
                list(&bombs)
            ),
        );
        let sizes: Vec<String> = bombs_at
            .iter()
            .take(MEASURED)
            .map(|&i| {
                let e = files[i];
                format!(
                    "{}: uncompressed size {} is {} times compressed size {}",
                    brief(&names[i]),
                    e.size,
                    e.size / e.compressed.max(1),
                    e.compressed
                )
            })
            .collect();
        cx.out.measured(format!(
            "{}; a member that was not read to its end is reported from {BOMB_RATIO} times and {BOMB_SIZE} bytes",
            sizes.join("; ")
        ));
        for &i in bombs_at.iter().take(KEPT / 2) {
            places.fixed(
                cx,
                entry_of[i],
                "compressed size and uncompressed size",
                20,
                &[files[i].compressed, files[i].size],
            );
            places.local_header(cx, entry_of[i]);
        }
    }
    if !wrong_size.is_empty() {
        cx.add(
            Med,
            "zip-size",
            CHECK,
            format!(
                "members that do not unpack to the size the archive declares for them (made to pass a size check, or to list one thing and unpack another): {}",
                list(&wrong_size)
            ),
        );
        let sizes: Vec<&str> = wrong
            .iter()
            .take(MEASURED)
            .map(|(_, sizes)| sizes.as_str())
            .collect();
        cx.out.measured(format!(
            "{}; the two are the same in an archive a program wrote",
            sizes.join("; ")
        ));
        for &(i, _) in wrong.iter().take(KEPT / 2) {
            places.fixed(cx, entry_of[i], "uncompressed size", 24, &[files[i].size]);
            places.local_header(cx, entry_of[i]);
        }
    }
    cx.out.findings[info_at].description = format!(
        "{}: {} members, {}{}",
        if is_ooxml {
            "Office document (OOXML)"
        } else {
            "ZIP archive"
        },
        files.len(),
        if wrong_size.is_empty() {
            format!("{} unpacked", human_size(total))
        } else {
            format!(
                "{} unpacked by its own account, {} read",
                human_size(total),
                human_size(read)
            )
        },
        if encrypted.is_empty() {
            String::new()
        } else {
            format!(", {} password-protected", encrypted.len())
        }
    );
    if unread > 0 {
        cx.out.skip(
            CHECK,
            format!(
                "{unread} of {} members were not opened (over {} each, past the first {MAX_OPENED}, past {} read in all, or unreadable)",
                files.len(),
                human_size(MAX_ITEM as u64),
                human_size(crate::formats::INNER_BUDGET as u64)
            ),
        );
    }
    if is_ooxml {
        office.report(&names, extension, &places, &entry_of, cx);
    }
}

/// The members whose bytes in the file are also another member's: two
/// directory entries for one local header, or a member inside another.
/// Each is given by its place among the entries of the central directory.
fn overlapping(archive: &Archive) -> Vec<usize> {
    let mut extents: Vec<(usize, usize, usize)> = archive
        .entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| archive.extent(e).map(|(start, end)| (start, end, i)))
        .collect();
    extents.sort_unstable();
    let mut shared = vec![false; archive.entries.len()];
    // The member that reaches furthest of those seen so far.
    let mut reach: Option<(usize, usize)> = None;
    for &(start, end, i) in &extents {
        if let Some((reach_end, holder)) = reach
            && start < reach_end
        {
            shared[i] = true;
            shared[holder] = true;
        }
        if reach.is_none_or(|(reach_end, _)| end > reach_end) {
            reach = Some((end, i));
        }
    }
    (0..shared.len()).filter(|&e| shared[e]).collect()
}

/// The bytes at `offset` of a member's content, copied while the content is
/// at hand: the finding that rests on them is added once every member has
/// been read, and [`give`] puts them under it.
fn kept(
    label: &str,
    part: &str,
    content: &[u8],
    offset: usize,
    len: usize,
) -> Option<Box<Evidence>> {
    let mut out = Out::default();
    out.add(Info, "", CHECK, "");
    out.read_inner(label, part, content, offset, len);
    out.findings.pop().and_then(|f| f.evidence)
}

/// Put under the finding just added what [`kept`] copied for it.
fn give(cx: &mut Cx, kept: &Option<Box<Evidence>>) {
    if let (Some(finding), Some(kept)) = (cx.out.findings.last_mut(), kept) {
        finding.evidence = Some(kept.clone());
    }
}

/// Where the text that makes a part a DDE one is in it, how long it is, and
/// what it is: the first of the tests in [`Office::member`] that holds.
fn dde_place(content: &[u8]) -> Option<(usize, usize, &'static str)> {
    if let Some(at) = memmem::find(content, b"DDEAUTO") {
        return Some((at, 7, "DDEAUTO"));
    }
    // The text between one `instrText` and the next is a field instruction.
    let marks: Vec<usize> = memmem::find_iter(content, b"instrText").collect();
    for pair in marks.chunks(2) {
        let from = pair[0] + 9;
        let to = pair.get(1).copied().unwrap_or(content.len());
        if let Some(at) = content
            .get(from..to)
            .and_then(|instruction| memmem::find(instruction, b"DDE "))
        {
            return Some((from + at, 4, "DDE in a field instruction (instrText)"));
        }
    }
    memmem::find(content, b"ddeService=\"").map(|at| (at, 12, "ddeService attribute"))
}

/// What the parts of an OOXML document add up to.
#[derive(Default)]
struct Office {
    /// (relationship type, target) of every link that points outside, and
    /// where in its part the link is.
    external: Vec<(String, String, Option<Box<Evidence>>)>,
    dde: bool,
    macro_enabled_type: bool,
    /// Where the first DDE field is, and where the content type that says
    /// macros are enabled is.
    dde_seen: Option<Box<Evidence>>,
    macro_type_seen: Option<Box<Evidence>>,
}

/// The value of `name="..."` in one XML element.
fn attr<'a>(element: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = element;
    while let Some(at) = rest.find(name) {
        let before = rest[..at].chars().next_back();
        let after = rest[at + name.len()..].trim_start();
        if before.is_none_or(char::is_whitespace)
            && let Some(value) = after.strip_prefix('=')
        {
            let value = value.trim_start();
            let quote = value.chars().next().filter(|q| matches!(q, '"' | '\''))?;
            let value = &value[1..];
            return value.find(quote).map(|end| &value[..end]);
        }
        rest = &rest[at + name.len()..];
    }
    None
}

impl Office {
    fn member(&mut self, name: &str, content: &[u8]) {
        let lower = name.to_ascii_lowercase();
        let text = String::from_utf8_lossy(content);
        if lower.ends_with(".rels") {
            // The same elements as bytes: `<` is one byte in the text and
            // in the content, so the two are cut at the same places.
            let raw = content.split(|&b| b == b'<');
            for (element, raw) in text
                .split('<')
                .zip(raw)
                .filter(|(e, _)| e.starts_with("Relationship"))
            {
                if attr(element, "TargetMode").is_some_and(|m| m.eq_ignore_ascii_case("External")) {
                    let kind = attr(element, "Type")
                        .and_then(|t| t.rsplit('/').next())
                        .unwrap_or("");
                    let target = attr(element, "Target").unwrap_or("");
                    // The target is a piece of the content when the
                    // content is UTF-8. When it is not, the element is.
                    let seen = match offset_in(content, target.as_bytes()) {
                        Some(at) if !target.is_empty() => kept(
                            name,
                            "Target of a Relationship element",
                            content,
                            at,
                            target.len(),
                        ),
                        _ => offset_in(content, raw).and_then(|at| {
                            kept(name, "Relationship element", content, at, raw.len())
                        }),
                    };
                    self.external
                        .push((kind.to_string(), target.to_string(), seen));
                }
            }
        } else if lower == "[content_types].xml" {
            self.macro_enabled_type = text.contains("macroEnabled");
            self.macro_type_seen = memmem::find(content, b"macroEnabled")
                .and_then(|at| kept(name, "content type", content, at, 12));
        } else if lower.ends_with(".xml") {
            // A DDE field: `DDEAUTO` or `DDE` as a field instruction.
            let fields = text.contains("DDEAUTO")
                || text
                    .split("instrText")
                    .skip(1)
                    .step_by(2)
                    .any(|field| field.contains("DDE "))
                || text.contains("ddeService=\"");
            self.dde |= fields;
            if fields && self.dde_seen.is_none() {
                self.dde_seen = dde_place(content)
                    .and_then(|(at, len, what)| kept(name, what, content, at, len));
            }
        }
    }

    /// `entry_of` gives, for each of `names`, its place among the entries
    /// of the central directory.
    fn report(
        &self,
        names: &[String],
        extension: &str,
        places: &Places,
        entry_of: &[usize],
        cx: &mut Cx,
    ) {
        let has = |fragment: &str| {
            names
                .iter()
                .any(|n| n.to_ascii_lowercase().contains(fragment))
        };
        // Note the names of the members that hold `fragment`.
        let named = |cx: &mut Cx, fragment: &str| {
            for (i, _) in names
                .iter()
                .enumerate()
                .filter(|(_, n)| n.to_ascii_lowercase().contains(fragment))
                .take(KEPT)
            {
                if let Some(&e) = entry_of.get(i) {
                    places.name(cx, e);
                }
            }
        };
        let has_vba = has("vbaproject.bin");
        if (has_vba || self.macro_enabled_type)
            && matches!(
                extension,
                "docx" | "xlsx" | "pptx" | "dotx" | "xltx" | "potx"
            )
        {
            cx.add(
                High,
                "office-disguised",
                CHECK,
                format!(
                    "macro-enabled content in a file named .{extension}, a type that cannot hold macros"
                ),
            );
            if self.macro_enabled_type {
                give(cx, &self.macro_type_seen);
            }
            named(cx, "vbaproject.bin");
        }
        if has("/macrosheets/") {
            cx.add(
                Med,
                "office-xlm",
                CHECK,
                "Excel 4.0 macro sheet: formulas that run commands, older than VBA and less inspected",
            );
            named(cx, "/macrosheets/");
        }
        if self.dde {
            cx.add(
                High,
                "office-dde",
                CHECK,
                "DDE field or link: the document asks to start a program when it opens",
            );
            give(cx, &self.dde_seen);
        }
        let embedded: Vec<String> = names
            .iter()
            .filter(|n| n.to_ascii_lowercase().contains("/embeddings/"))
            .cloned()
            .collect();
        if !embedded.is_empty() {
            cx.add(
                Low,
                "office-embedded",
                CHECK,
                format!("embedded objects: {}", list(&embedded)),
            );
            named(cx, "/embeddings/");
        }
        if has("/activex/") {
            cx.add(
                Low,
                "office-activex",
                CHECK,
                "ActiveX controls in the document",
            );
            named(cx, "/activex/");
        }

        for (kind, target, seen) in &self.external {
            let lower = target.to_ascii_lowercase();
            let scheme_runs = [
                "mhtml:",
                "ms-msdt:",
                "ms-officecmd:",
                "ms-search:",
                "search-ms:",
                "x-usc:",
                "script:",
                "javascript:",
                "vbscript:",
            ]
            .iter()
            .any(|s| lower.starts_with(s))
                || lower.contains("!x-usc:");
            let (severity, why) = match kind.as_str() {
                "attachedTemplate" => (
                    High,
                    "remote template: the document loads another one, macros included, when opened",
                ),
                "oleObject" => (
                    High,
                    "linked OLE object: content fetched and activated from outside the document",
                ),
                "frame" | "subDocument" | "externalLinkPath" | "externalLink" => {
                    (Med, "content loaded from outside the document")
                }
                _ if scheme_runs => (
                    High,
                    "link with a scheme that starts a Windows handler instead of a web page",
                ),
                "hyperlink" => continue,
                _ if lower.starts_with("\\\\") || lower.starts_with("file:") => (
                    Med,
                    "link to a network share: opening it sends the user's credentials hash",
                ),
                _ => (Low, "content loaded from outside the document"),
            };
            cx.pool
                .derived("a link target in the document's relationships");
            cx.pool.push(target);
            cx.add(
                severity,
                "office-remote",
                CHECK,
                format!("{why} ({kind}: {})", shown(target)),
            );
            give(cx, seen);
            cx.out.field(format!(
                "a Relationship element whose TargetMode is External and whose Type ends in {}",
                brief(kind)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Out;
    use crate::formats::INNER_BUDGET;
    use crate::strings::Pool;
    use crate::testutil::{PeBuilder, ZipBuilder};

    fn run(data: &[u8], extension: &str) -> (Vec<String>, Vec<String>) {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check(data, extension, &mut Cx::new(&mut pool, &mut out, true));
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

    fn has(findings: &[String], start: &str) -> bool {
        findings.iter().any(|f| f.starts_with(start))
    }

    /// As `run`, with `budget` bytes to read. Returns the findings, the
    /// pool, the notes on what was left out, and what is left of the budget.
    fn run_within(data: &[u8], budget: usize) -> (Vec<String>, Vec<String>, Vec<String>, usize) {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.budget = budget;
        check(data, "zip", &mut cx);
        let left = cx.budget;
        (
            out.findings
                .iter()
                .map(|f| format!("{} {} {}", f.severity.as_str(), f.category, f.description))
                .collect(),
            pool.lines()
                .map(|l| String::from_utf8_lossy(l).into_owned())
                .collect(),
            out.skipped.iter().map(|s| s.reason.clone()).collect(),
            left,
        )
    }

    #[test]
    fn the_budget_is_charged_with_what_a_member_unpacks_to() {
        // Fifty directory entries for one member of 300,000 zeros, each
        // declaring one byte. Charged by what they declare, all fifty are
        // unpacked: 50 bytes of a budget, 15 MB of work.
        let mut builder = ZipBuilder::default()
            .deflated("z.bin", &vec![0u8; 300_000])
            .declaring(1);
        for n in 1..50 {
            builder = builder.again(&format!("z{n:05}.bin"));
        }
        let zip = builder.build();
        assert!(zip.len() < 4096, "{}", zip.len());
        let (findings, _, skipped, left) = run_within(&zip, 1_000_000);
        // Three fit. The fourth is stopped at what is left, and the other
        // forty-six are not opened.
        assert_eq!(left, 0);
        assert_eq!(
            findings,
            [
                "INFO zip-info ZIP archive: 50 members, 50 B unpacked by its own account, 976.6 KB read",
                "MED zip-overlap members that share bytes of the file with another member, which no archiver writes (a decompression bomb, or an archive made to list one thing and unpack another): z.bin, z00001.bin, z00002.bin, z00003.bin, z00004.bin, ... (50 in all)",
                "MED zip-size members that do not unpack to the size the archive declares for them (made to pass a size check, or to list one thing and unpack another): z.bin (declares 1 B, unpacks to 293.0 KB), z00001.bin (declares 1 B, unpacks to 293.0 KB), z00002.bin (declares 1 B, unpacks to 293.0 KB), z00003.bin (declares 1 B, unpacks to over 97.7 KB)",
            ],
        );
        assert_eq!(skipped.len(), 1);
        assert!(
            skipped[0].starts_with("47 of 50 members were not opened"),
            "{skipped:?}"
        );
    }

    #[test]
    fn a_member_is_read_whatever_size_it_declares() {
        // Declaring a size over the limit must not get a member left
        // closed, and neither must declaring nothing.
        let text = b"fetch http://files.example.test/stage from the mirror";
        let zip = ZipBuilder::default()
            .deflated("large.txt", text)
            .declaring(u32::MAX - 1)
            .stored("empty.txt", b"stored http://files.example.test/other here")
            .declaring(0)
            .deflated("honest.txt", b"nothing to see in this one")
            .build();
        let (findings, pool, skipped, left) = run_within(&zip, INNER_BUDGET);
        assert_eq!(
            findings,
            [
                "INFO zip-info ZIP archive: 3 members, 4.0 GB unpacked by its own account, 122 B read",
                "MED zip-size members that do not unpack to the size the archive declares for them (made to pass a size check, or to list one thing and unpack another): empty.txt (declares 0 B, unpacks to 43 B), large.txt (declares 4.0 GB, unpacks to 53 B)",
            ],
        );
        assert_eq!(pool.len(), 3, "{pool:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(left, INNER_BUDGET - 122);
    }

    #[test]
    fn a_member_too_large_to_read_is_judged_by_what_it_declares() {
        let zip = ZipBuilder::default()
            .deflated("fill.bin", &vec![0u8; 50_000])
            .declaring(300 << 20)
            .build();
        let (findings, _, skipped, _) = run_within(&zip, 1000);
        assert_eq!(
            findings,
            [
                "INFO zip-info ZIP archive: 1 members, 300.0 MB unpacked",
                "MED zip-bomb members that unpack to over 1000 times their size (a decompression bomb?): fill.bin",
            ],
        );
        assert!(skipped[0].starts_with("1 of 1 members"), "{skipped:?}");
    }

    #[test]
    fn small_members_are_opened_before_large_ones() {
        // The large member is first in the archive and would take the
        // whole budget.
        let zip = ZipBuilder::default()
            .deflated("large.bin", &vec![0u8; 500_000])
            .deflated("note.txt", b"the small member's marker text")
            .build();
        let (findings, pool, skipped, _) = run_within(&zip, 100_000);
        assert!(pool.iter().any(|l| l.contains("marker text")), "{pool:?}");
        // A member too large for what is left is no lie about its size.
        assert!(!has(&findings, "MED zip-size"), "{findings:#?}");
        assert!(skipped[0].starts_with("1 of 2 members"), "{skipped:?}");
    }

    #[test]
    fn only_so_many_members_are_opened() {
        // Members that unpack to nothing cost no budget.
        let mut builder = ZipBuilder::default().stored("0.txt", b"");
        for n in 1..MAX_OPENED + 5 {
            builder = builder.again(&format!("{n}.txt"));
        }
        let (findings, _, skipped, left) = run_within(&builder.build(), INNER_BUDGET);
        assert_eq!(left, INNER_BUDGET);
        assert!(has(&findings, "MED zip-overlap"));
        assert!(
            skipped[0].starts_with("5 of 10005 members were not opened"),
            "{skipped:?}"
        );
    }

    #[test]
    fn a_gzip_file_is_charged_for_its_content() {
        let content = b"see http://files.example.test/notes for the notes";
        let data = gzip(None, content);
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        check_gzip(&data, &mut cx);
        assert_eq!(cx.budget, INNER_BUDGET - content.len());

        // With little left, the beginning is read and the report says so.
        let long = gzip(None, &b"some text ".repeat(100));
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.budget = 300;
        check_gzip(&long, &mut cx);
        assert_eq!(cx.budget, 0);
        assert_eq!(
            out.findings[0].description,
            "gzip file: the first 300 B unpacked"
        );
        assert_eq!(out.skipped.len(), 1);
    }

    #[test]
    fn a_plain_archive_is_described_and_its_text_reaches_the_pool() {
        let zip = ZipBuilder::default()
            .dir("notes/")
            .deflated(
                "notes/readme.txt",
                b"fetch http://files.example.test/update from the mirror",
            )
            .build();
        assert_eq!(kind(&zip), "zip");
        let (findings, pool) = run(&zip, "zip");
        assert_eq!(
            findings,
            ["INFO zip-info ZIP archive: 1 members, 54 B unpacked"]
        );
        assert_eq!(
            pool,
            ["fetch http://files.example.test/update from the mirror"]
        );
    }

    #[test]
    fn programs_disguises_and_escapes_are_named() {
        let pe = PeBuilder::default().build();
        let zip = ZipBuilder::default()
            .stored("setup.exe", &pe)
            .stored("Invoice.pdf.exe", b"MZ not really")
            .stored("photo.jpg", &pe)
            .stored("../../startup/run.bat", b"@echo off")
            .stored("report.pdf        .scr", b"x")
            .symlink("link", "/etc/hosts")
            .build();
        let (findings, _) = run(&zip, "zip");
        for start in [
            "HIGH zip-disguised member named to look like a document, but Windows runs it: Invoice.pdf.exe, report.pdf        .scr",
            "MED zip-runs members Windows runs when opened: setup.exe, ../../startup/run.bat",
            "HIGH zip-path member paths that leave the folder the archive is unpacked into: ../../startup/run.bat",
            "LOW zip-symlink symbolic links among the members: link",
            "MED inner-pe setup.exe: a Windows program (PE)",
            "HIGH inner-pe photo.jpg: a Windows program (PE)",
        ] {
            assert!(has(&findings, start), "missing {start:?} in {findings:#?}");
        }
        assert!(
            findings
                .iter()
                .any(|f| f.contains("under a name that does not say so"))
        );
    }

    #[test]
    fn password_protected_members_are_reported_and_left_closed() {
        let zip = ZipBuilder::default()
            .stored("open.txt", b"readable text here")
            .stored("locked.js", b"cannot be read without the password")
            .encrypted()
            .build();
        let (findings, pool) = run(&zip, "zip");
        assert!(has(
            &findings,
            "INFO zip-info ZIP archive: 2 members, 53 B unpacked, 1 password-protected"
        ));
        assert!(has(
            &findings,
            "MED zip-encrypted password-protected members cannot be inspected, here or by a mail gateway: locked.js"
        ));
        assert_eq!(pool, ["readable text here"]);
    }

    #[test]
    fn an_archive_inside_an_archive_is_opened_to_a_limit() {
        let mut inner = ZipBuilder::default()
            .deflated("deepest.txt", b"the innermost marker text")
            .build();
        for level in 0..5 {
            inner = ZipBuilder::default()
                .deflated(&format!("level{level}.zip"), &inner)
                .stored("payload.pdf.exe", b"x")
                .build();
        }
        let (findings, pool) = run(&inner, "zip");
        // The outer archive and three levels inside it are opened.
        let disguised = findings
            .iter()
            .filter(|f| f.contains("zip-disguised"))
            .count();
        assert_eq!(disguised, 4, "{findings:#?}");
        assert!(has(
            &findings,
            "HIGH zip-disguised level4.zip: member named to look like a document"
        ));
        assert!(!pool.iter().any(|l| l.contains("innermost marker")));
    }

    #[test]
    fn damage_and_junk_in_front_are_reported() {
        let zip = ZipBuilder::default().stored("a.txt", b"some text").build();
        let mut prefixed = vec![0x90u8; 2048];
        prefixed.extend_from_slice(&zip);
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check(&prefixed, "zip", &mut Cx::new(&mut pool, &mut out, true));
        assert!(out.findings.iter().any(|f| f.category == "zip-prefix"));

        let (findings, _) = run(&zip[..zip.len() - 30], "zip");
        assert!(has(&findings, "LOW zip-damaged"), "{findings:#?}");
        for cut in 0..zip.len() {
            run(&zip[..cut], "zip");
        }
    }

    const CONTENT_TYPES: &[u8] = br#"<?xml version="1.0"?><Types><Default Extension="xml" ContentType="application/xml"/></Types>"#;

    #[test]
    fn an_office_document_with_a_remote_template_and_dde() {
        let rels = br#"<?xml version="1.0"?><Relationships>
            <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://templates.example.test/normal.dotm" TargetMode="External"/>
            <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://www.example.test/" TargetMode="External"/>
            <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target='mhtml:https://files.example.test/x!x-usc:https://files.example.test/x' TargetMode = "External" />
            <Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="\\share.example.test\img\logo.png" TargetMode="External"/>
            <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
        </Relationships>"#;
        let document = br#"<w:document><w:instrText> DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc" </w:instrText></w:document>"#;
        let zip = ZipBuilder::default()
            .deflated("[Content_Types].xml", CONTENT_TYPES)
            .deflated("word/_rels/settings.xml.rels", rels)
            .deflated("word/document.xml", document)
            .stored("word/embeddings/oleObject1.bin", b"not an object")
            .stored("word/activeX/activeX1.xml", b"<ax/>")
            .build();
        assert_eq!(kind(&zip), "ooxml");
        let (findings, pool) = run(&zip, "docx");
        for start in [
            "INFO zip-info Office document (OOXML): 5 members",
            "HIGH office-remote remote template: the document loads another one, macros included, when opened (attachedTemplate: https://templates.example.test/normal.dotm)",
            "HIGH office-remote linked OLE object",
            "MED office-remote link to a network share: opening it sends the user's credentials hash (image: \\\\share.example.test\\img\\logo.png)",
            "HIGH office-dde DDE field or link",
            "LOW office-embedded embedded objects: word/embeddings/oleObject1.bin",
            "LOW office-activex",
        ] {
            assert!(has(&findings, start), "missing {start:?} in {findings:#?}");
        }
        // The ordinary hyperlink and the internal part are not reported.
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.contains("office-remote"))
                .count(),
            3
        );
        assert!(
            pool.iter()
                .any(|l| l.contains("templates.example.test/normal.dotm"))
        );
    }

    #[test]
    fn macro_content_under_a_macro_free_name() {
        let types = br#"<Types><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>"#;
        let zip = ZipBuilder::default()
            .deflated("[Content_Types].xml", types)
            .deflated("word/document.xml", b"<w:document/>")
            .deflated("xl/macrosheets/sheet1.xml", b"<xm:macrosheet/>")
            .build();
        let (findings, _) = run(&zip, "docx");
        assert!(has(
            &findings,
            "HIGH office-disguised macro-enabled content in a file named .docx"
        ));
        assert!(has(&findings, "MED office-xlm"));
        let (findings, _) = run(&zip, "docm");
        assert!(!has(&findings, "HIGH office-disguised"));
    }

    fn gzip(name: Option<&str>, content: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut builder = flate2::GzBuilder::new();
        if let Some(name) = name {
            builder = builder.filename(name);
        }
        let mut encoder = builder.write(Vec::new(), flate2::Compression::default());
        encoder.write_all(content).unwrap();
        encoder.finish().unwrap()
    }

    fn run_gzip(data: &[u8]) -> (Vec<String>, Vec<String>) {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check_gzip(data, &mut Cx::new(&mut pool, &mut out, true));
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
    fn a_gzip_file_is_unpacked_and_what_it_holds_is_checked() {
        let plain = gzip(None, b"see http://files.example.test/notes for the notes");
        assert!(is_gzip(&plain));
        let (findings, pool) = run_gzip(&plain);
        assert_eq!(findings, ["INFO gzip-info gzip file: 49 B unpacked"]);
        assert_eq!(pool, ["see http://files.example.test/notes for the notes"]);

        let pe = PeBuilder::default().build();
        let (findings, _) = run_gzip(&gzip(Some("scan.pdf.exe"), &pe));
        assert!(has(&findings, "INFO gzip-info gzip file of scan.pdf.exe:"));
        assert!(has(
            &findings,
            "HIGH zip-disguised holds a file named to look like a document"
        ));
        assert!(has(
            &findings,
            "MED inner-pe scan.pdf.exe: a Windows program (PE)"
        ));

        let inner = ZipBuilder::default().stored("a.pdf.scr", b"x").build();
        let (findings, _) = run_gzip(&gzip(None, &inner));
        assert!(has(
            &findings,
            "HIGH zip-disguised content: member named to look like a document"
        ));

        let whole = gzip(Some("notes.txt"), &b"some text ".repeat(100));
        for cut in 0..whole.len() {
            run_gzip(&whole[..cut]);
        }
    }

    use crate::evidence::{Fact, Match, Place};
    use crate::finding::Finding;

    /// The findings of the check, with what each one noted, given `budget`
    /// bytes to read.
    fn found_within(data: &[u8], extension: &str, budget: usize) -> Vec<Finding> {
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.budget = budget;
        check(data, extension, &mut cx);
        out.findings
    }

    fn found(data: &[u8], extension: &str) -> Vec<Finding> {
        found_within(data, extension, INNER_BUDGET)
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

    /// The bytes of `data` at the place of the file a finding read under
    /// the name `part`.
    fn place<'a>(finding: &Finding, data: &'a [u8], part: &str) -> &'a [u8] {
        let evidence = finding.evidence.as_deref().expect("evidence");
        let spot = evidence
            .spots
            .iter()
            .find(|s| s.part == part)
            .unwrap_or_else(|| panic!("no place {part:?} in {:#?}", evidence.spots));
        assert!(spot.read && !spot.wide, "{spot:?}");
        &data[spot.offset..spot.offset + spot.len]
    }

    /// What a finding copied from content that is not the file's own,
    /// under the name `part`: the content's name, the offset, the copy.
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
    fn a_member_that_expands_too_far_shows_its_sizes_and_its_header() {
        let zip = ZipBuilder::default()
            .stored("note.txt", b"a note")
            .deflated("fill.bin", &vec![0u8; 50_000])
            .declaring(300 << 20)
            .build();
        let packed = Archive::parse(&zip).unwrap().entries[1].compressed;
        let findings = found_within(&zip, "zip", 1000);
        let bomb = of(
            &findings,
            "zip-bomb",
            "members that unpack to over 1000 times",
        );
        assert_eq!(
            facts(bomb),
            [(
                Fact::Measured,
                format!(
                    "fill.bin: uncompressed size 314572800 is {} times compressed size {packed}; \
                     a member that was not read to its end is reported from 1000 times and 268435456 bytes",
                    314_572_800 / packed
                )
                .as_str()
            )]
        );
        let mut sizes = (packed as u32).to_le_bytes().to_vec();
        sizes.extend((300u32 << 20).to_le_bytes());
        assert_eq!(
            place(
                bomb,
                &zip,
                "compressed size and uncompressed size of central directory entry 2 (fill.bin)"
            ),
            sizes
        );
        let header = place(bomb, &zip, "local file header of fill.bin");
        assert_eq!(header.len(), 30 + "fill.bin".len());
        assert!(header.starts_with(b"PK\x03\x04") && header.ends_with(b"fill.bin"));
    }

    #[test]
    fn a_member_that_lies_about_its_size_shows_both_sizes_and_the_field() {
        let zip = ZipBuilder::default()
            .stored("empty.txt", b"abc")
            .declaring(0)
            .deflated("long.bin", &vec![7u8; 5000])
            .declaring(9)
            .build();
        // The second member is stopped at what is left to read.
        let findings = found_within(&zip, "zip", 1003);
        let size = of(&findings, "zip-size", "members that do not unpack");
        assert_eq!(
            facts(size),
            [(
                Fact::Measured,
                "empty.txt: uncompressed size is 0 bytes, and the data unpacks to 3; \
                 long.bin: uncompressed size is 9 bytes, and the data unpacks to over 1000, where the read stopped; \
                 the two are the same in an archive a program wrote"
            )]
        );
        assert_eq!(
            place(
                size,
                &zip,
                "uncompressed size of central directory entry 1 (empty.txt)"
            ),
            [0, 0, 0, 0]
        );
        assert_eq!(
            place(
                size,
                &zip,
                "uncompressed size of central directory entry 2 (long.bin)"
            ),
            [9, 0, 0, 0]
        );
        assert!(place(size, &zip, "local file header of empty.txt").ends_with(b"empty.txt"));
        assert!(place(size, &zip, "local file header of long.bin").starts_with(b"PK\x03\x04"));
    }

    #[test]
    fn names_that_disguise_run_or_escape_show_where_the_directory_holds_them() {
        let zip = ZipBuilder::default()
            .dir("docs/")
            .stored("setup.exe", b"x")
            .stored("Invoice.pdf.exe", b"MZ not really")
            .stored("../../startup/run.bat", b"@echo off")
            .stored("report.pdf        .scr", b"x")
            .stored("C:\\temp\\inv\u{202e}fdp.exe", b"x")
            .symlink("link", "/etc/hosts")
            .build();
        let findings = found(&zip, "zip");

        let disguised = of(&findings, "zip-disguised", "member named to look like");
        assert_eq!(
            facts(disguised),
            [
                (
                    Fact::Read,
                    "Invoice.pdf.exe: the name ends in .exe, which Windows runs, behind .pdf"
                ),
                (
                    Fact::Read,
                    "report.pdf        .scr: the name ends in .scr, which Windows runs, behind .pdf"
                ),
                (
                    Fact::Read,
                    "C:\\temp\\inv\u{202e}fdp.exe: the name ends in .exe, which Windows runs, and holds U+202E \
                     (right-to-left override), which shows what follows it reversed"
                ),
            ]
        );
        // The directory entry is counted among all entries, folders included.
        assert_eq!(
            place(
                disguised,
                &zip,
                "file name of central directory entry 3 (Invoice.pdf.exe)"
            ),
            b"Invoice.pdf.exe"
        );
        assert_eq!(
            place(
                disguised,
                &zip,
                "file name of central directory entry 5 (report.pdf        .scr)"
            ),
            b"report.pdf        .scr"
        );

        let runs = of(&findings, "zip-runs", "members Windows runs");
        assert_eq!(
            facts(runs)[0],
            (
                Fact::Read,
                "setup.exe: the name ends in .exe, which Windows runs when the file is opened"
            )
        );
        assert_eq!(
            place(
                runs,
                &zip,
                "file name of central directory entry 2 (setup.exe)"
            ),
            b"setup.exe"
        );

        let path = of(&findings, "zip-path", "member paths that leave");
        assert_eq!(
            facts(path),
            [
                (
                    Fact::Read,
                    "../../startup/run.bat: the name has a .. component"
                ),
                (
                    Fact::Read,
                    "C:\\temp\\inv\u{202e}fdp.exe: the name starts with a drive letter"
                ),
            ]
        );
        assert_eq!(
            place(
                path,
                &zip,
                "file name of central directory entry 4 (../../startup/run.bat)"
            ),
            b"../../startup/run.bat"
        );

        let link = of(&findings, "zip-symlink", "symbolic links");
        assert_eq!(
            place(
                link,
                &zip,
                "external file attributes of central directory entry 7 (link)"
            ),
            (0o120777u32 << 16).to_le_bytes()
        );
        assert!(facts(link)[0].1.contains("0120000, a symbolic link"));
    }

    #[test]
    fn a_password_protected_member_shows_the_flag_that_says_so() {
        let zip = ZipBuilder::default()
            .stored("open.txt", b"readable text here")
            .stored("locked.js", b"cannot be read without the password")
            .encrypted()
            .build();
        let findings = found(&zip, "zip");
        let locked = of(&findings, "zip-encrypted", "password-protected members");
        assert_eq!(
            facts(locked),
            [(
                Fact::Read,
                "bit 0 (encrypted) of the general purpose bit flag is set for 1 of 2 members"
            )]
        );
        assert_eq!(
            place(
                locked,
                &zip,
                "general purpose bit flag of central directory entry 2 (locked.js)"
            ),
            [1, 0]
        );
    }

    #[test]
    fn the_archive_line_shows_the_end_record_and_the_directory() {
        let zip = ZipBuilder::default()
            .stored("a.txt", b"some text")
            .stored("b.txt", b"more text")
            .build();
        let findings = found(&zip, "zip");
        let info = of(&findings, "zip-info", "ZIP archive: 2 members");
        let record = place(info, &zip, "end of central directory record");
        assert_eq!(record.len(), 22);
        assert!(record.starts_with(b"PK\x05\x06"));
        let directory = place(info, &zip, "central directory");
        assert!(directory.starts_with(b"PK\x01\x02") && directory.ends_with(b"b.txt"));
        assert_eq!(directory.len(), 2 * (46 + 5));
    }

    #[test]
    fn bytes_in_front_of_the_archive_show_the_offset_that_is_off() {
        let zip = ZipBuilder::default().stored("a.txt", b"some text").build();
        let mut prefixed = vec![0x90u8; 2048];
        prefixed.extend_from_slice(&zip);
        let findings = found(&prefixed, "zip");
        let prefix = of(&findings, "zip-prefix", "2.0 KB in front of the archive");
        let recorded = memmem::find(&zip, b"PK\x01\x02").unwrap();
        assert_eq!(
            facts(prefix),
            [(
                Fact::Measured,
                format!(
                    "the central directory starts at offset {} and is recorded as starting at offset {recorded}: \
                     2048 bytes lie in front of the archive, and any are reported",
                    recorded + 2048
                )
                .as_str()
            )]
        );
        assert_eq!(
            place(
                prefix,
                &prefixed,
                "offset of start of central directory, in the end of central directory record"
            ),
            (recorded as u32).to_le_bytes()
        );
        assert_eq!(
            place(prefix, &prefixed, "bytes in front of the archive"),
            [0x90u8; 2048]
        );
        // Every other place is where the bytes are in the file as it is.
        let info = of(&findings, "zip-info", "ZIP archive");
        assert!(place(info, &prefixed, "central directory").starts_with(b"PK\x01\x02"));
    }

    #[test]
    fn a_short_or_unreadable_member_list_shows_what_the_end_record_says() {
        let zip = ZipBuilder::default().stored("a.txt", b"some text").build();
        let end = zip.len() - 22;

        // The record announces five members; the directory lists one.
        let mut short = zip.clone();
        short[end + 10] = 5;
        let findings = found(&short, "zip");
        let damaged = of(&findings, "zip-damaged", "the archive announces 5 members");
        assert_eq!(
            facts(damaged),
            [(
                Fact::Measured,
                "5 entries are announced; 1 central directory entries could be read (no more than 100000 are read)"
            )]
        );
        assert_eq!(
            place(
                damaged,
                &short,
                "total number of entries in the central directory, in the end of central directory record"
            ),
            [5, 0]
        );

        // The directory is said to be larger than what is in front of the
        // record.
        let mut large = zip.clone();
        large[end + 12..end + 16].copy_from_slice(&70_000u32.to_le_bytes());
        let findings = found(&large, "zip");
        let damaged = of(&findings, "zip-damaged", "starts like a ZIP archive");
        assert_eq!(
            facts(damaged),
            [(
                Fact::Measured,
                format!(
                    "size of the central directory is 70000 bytes; the end of central directory record \
                     starts {end} bytes in, so the directory in front of it cannot be larger than that"
                )
                .as_str()
            )]
        );
        assert_eq!(
            place(damaged, &large, "end of central directory record"),
            &large[end..]
        );

        // No end record at all: there are no bytes of one to point at.
        let cut = &zip[..zip.len() - 30];
        let findings = found(cut, "zip");
        let damaged = of(&findings, "zip-damaged", "starts like a ZIP archive");
        assert_eq!(facts(damaged).len(), 1);
        assert!(
            facts(damaged)[0]
                .1
                .starts_with("no end of central directory record")
        );
        assert_eq!(
            place(damaged, cut, "signature at the start of the file"),
            b"PK\x03\x04"
        );
    }

    #[test]
    fn numbers_kept_in_zip64_records_show_the_records_that_hold_them() {
        // One stored member of four bytes. Its directory entry sends the
        // reader to the ZIP64 extra field for the unpacked size, which is
        // 9 there, and the ZIP64 end record announces three members.
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend([20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        zip.extend(4u32.to_le_bytes());
        zip.extend(4u32.to_le_bytes());
        zip.extend([7, 0, 0, 0]);
        zip.extend(b"big.bindata");
        let directory = zip.len();
        zip.extend(b"PK\x01\x02");
        zip.extend([20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        zip.extend(4u32.to_le_bytes());
        zip.extend(u32::MAX.to_le_bytes());
        zip.extend([7, 0, 12, 0, 0, 0, 0, 0, 0, 0]);
        zip.extend([0; 8]); // external file attributes, offset of the header
        zip.extend(b"big.bin");
        zip.extend([1, 0, 8, 0]);
        zip.extend(9u64.to_le_bytes());
        let record = zip.len();
        zip.extend(b"PK\x06\x06");
        zip.extend(44u64.to_le_bytes());
        zip.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        zip.extend(1u64.to_le_bytes());
        zip.extend(3u64.to_le_bytes());
        zip.extend(((record - directory) as u64).to_le_bytes());
        zip.extend((directory as u64).to_le_bytes());
        zip.extend(b"PK\x06\x07");
        zip.extend(0u32.to_le_bytes());
        zip.extend((record as u64).to_le_bytes());
        zip.extend(1u32.to_le_bytes());
        zip.extend(b"PK\x05\x06");
        zip.extend([0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        zip.extend([0xff; 8]);
        zip.extend([0, 0]);

        let findings = found(&zip, "zip");
        let size = of(&findings, "zip-size", "members that do not unpack");
        assert_eq!(
            facts(size)[0].1,
            "big.bin: uncompressed size is 9 bytes, and the data unpacks to 4; \
             the two are the same in an archive a program wrote"
        );
        // The fixed field holds only the mark, so the whole entry is shown.
        assert_eq!(
            place(
                size,
                &zip,
                "central directory entry 1 (big.bin), with uncompressed size in its ZIP64 extra field"
            ),
            &zip[directory..record]
        );
        let damaged = of(&findings, "zip-damaged", "the archive announces 3 members");
        assert_eq!(
            place(
                damaged,
                &zip,
                "total number of entries in the central directory, in the ZIP64 end of central directory record"
            ),
            3u64.to_le_bytes()
        );
    }

    #[test]
    fn members_that_share_bytes_show_their_offsets_and_their_header() {
        let zip = ZipBuilder::default()
            .stored("first.txt", b"in front")
            .stored("a.bin", b"the same bytes")
            .again("b.bin")
            .build();
        let findings = found(&zip, "zip");
        let overlap = of(&findings, "zip-overlap", "members that share bytes");
        // The last local file header is the one the two entries share.
        let header = memmem::rfind(&zip, b"PK\x03\x04").unwrap();
        let end = header + 30 + 5 + 14;
        assert_eq!(
            facts(overlap),
            [(
                Fact::Measured,
                format!(
                    "the local file header and data of each member: a.bin from offset {header} up to offset {end}, \
                     b.bin from offset {header} up to offset {end}; no two members of an archive share a byte"
                )
                .as_str()
            )]
        );
        for part in [
            "relative offset of local header of central directory entry 2 (a.bin)",
            "relative offset of local header of central directory entry 3 (b.bin)",
        ] {
            assert_eq!(place(overlap, &zip, part), (header as u32).to_le_bytes());
        }
        // Both entries lead to the one header, which carries the first name.
        for part in ["local file header of a.bin", "local file header of b.bin"] {
            let read = place(overlap, &zip, part);
            assert!(
                read.starts_with(b"PK\x03\x04") && read.ends_with(b"a.bin"),
                "{part}"
            );
        }
    }

    #[test]
    fn an_office_document_shows_the_part_and_the_text_behind_each_finding() {
        let rels = br#"<?xml version="1.0"?><Relationships>
            <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://templates.example.test/normal.dotm" TargetMode="External"/>
            <Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="\\share.example.test\img\logo.png" TargetMode="External"/>
        </Relationships>"#;
        let document = br#"<w:document><w:instrText> DDE c:\\windows\\system32\\cmd.exe "/k calc" </w:instrText></w:document>"#;
        let types = br#"<Types><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>"#;
        let zip = ZipBuilder::default()
            .deflated("[Content_Types].xml", types)
            .deflated("word/_rels/settings.xml.rels", rels)
            .deflated("word/document.xml", document)
            .stored("word/embeddings/oleObject1.bin", b"not an object")
            .stored("word/activeX/activeX1.xml", b"<ax/>")
            .deflated("xl/macrosheets/sheet1.xml", b"<xm:macrosheet/>")
            .build();
        let findings = found(&zip, "docx");

        // Text inside a member is copied from the member, with its offset
        // there: it has no offset in the file.
        let template = of(&findings, "office-remote", "remote template");
        let (label, at, m) = copied(template, "Target of a Relationship element");
        assert_eq!(label, "word/_rels/settings.xml.rels");
        assert_eq!(m.bytes, b"https://templates.example.test/normal.dotm");
        assert_eq!(&rels[at..at + m.len], m.bytes);
        assert_eq!(
            facts(template),
            [(
                Fact::Read,
                "a Relationship element whose TargetMode is External and whose Type ends in attachedTemplate"
            )]
        );
        let share = of(&findings, "office-remote", "link to a network share");
        let (_, at, m) = copied(share, "Target of a Relationship element");
        assert_eq!(&rels[at..at + m.len], br"\\share.example.test\img\logo.png");

        let dde = of(&findings, "office-dde", "DDE field or link");
        let (label, at, m) = copied(dde, "DDE in a field instruction (instrText)");
        assert_eq!(label, "word/document.xml");
        assert_eq!(
            (m.bytes.as_slice(), &document[at..at + 4]),
            (&b"DDE "[..], &b"DDE "[..])
        );
        assert_eq!(at, memmem::find(document, b"DDE c:").unwrap());

        let disguised = of(&findings, "office-disguised", "macro-enabled content");
        let (label, at, m) = copied(disguised, "content type");
        assert_eq!(label, "[Content_Types].xml");
        assert_eq!(m.bytes, b"macroEnabled");
        assert_eq!(at, memmem::find(types, b"macroEnabled").unwrap());

        // A finding about a member's name shows the name in the directory.
        for (category, part, name) in [
            (
                "office-embedded",
                "file name of central directory entry 4 (word/embeddings/oleObject1.bin)",
                &b"word/embeddings/oleObject1.bin"[..],
            ),
            (
                "office-activex",
                "file name of central directory entry 5 (word/activeX/activeX1.xml)",
                b"word/activeX/activeX1.xml",
            ),
            (
                "office-xlm",
                "file name of central directory entry 6 (xl/macrosheets/sheet1.xml)",
                b"xl/macrosheets/sheet1.xml",
            ),
        ] {
            assert_eq!(place(of(&findings, category, ""), &zip, part), name);
        }
    }

    #[test]
    fn the_other_marks_of_dde_and_a_macro_project_are_shown_too() {
        for (document, part, text) in [
            (
                &br#"<w:document><w:fldSimple w:instr="DDEAUTO cmd"/></w:document>"#[..],
                "DDEAUTO",
                &b"DDEAUTO"[..],
            ),
            (
                br#"<externalLink><ddeLink ddeService="cmd" ddeTopic="/c calc"/></externalLink>"#,
                "ddeService attribute",
                b"ddeService=\"",
            ),
        ] {
            let zip = ZipBuilder::default()
                .deflated("[Content_Types].xml", CONTENT_TYPES)
                .deflated("word/document.xml", document)
                .deflated("word/vbaProject.bin", b"not a project")
                .build();
            let findings = found(&zip, "docx");
            let (_, at, m) = copied(of(&findings, "office-dde", ""), part);
            assert_eq!(
                (m.bytes.as_slice(), &document[at..at + m.len]),
                (text, text)
            );
            assert_eq!(
                place(
                    of(&findings, "office-disguised", ""),
                    &zip,
                    "file name of central directory entry 3 (word/vbaProject.bin)"
                ),
                b"word/vbaProject.bin"
            );
        }
    }

    #[test]
    fn an_archive_inside_an_archive_shows_its_own_bytes_and_no_file_offset() {
        let inner = ZipBuilder::default()
            .stored("payload.pdf.exe", b"x")
            .build();
        let outer = ZipBuilder::default()
            .stored("padding.txt", &[b'p'; 300])
            .deflated("inner.zip", &inner)
            .build();
        let findings = found(&outer, "zip");
        let disguised = of(
            &findings,
            "zip-disguised",
            "inner.zip: member named to look like a document",
        );
        // An offset in the inner archive is not one in the file, so no
        // place in the file is noted: the bytes are copied with their
        // offset in the inner archive.
        assert!(disguised.evidence.as_deref().unwrap().spots.is_empty());
        let (label, at, m) = copied(
            disguised,
            "file name of central directory entry 1 (payload.pdf.exe)",
        );
        // And they are shown under the inner archive's name.
        assert_eq!(label, "inner.zip");
        assert_eq!(m.bytes, b"payload.pdf.exe");
        assert_eq!(&inner[at..at + m.len], b"payload.pdf.exe");
        assert_ne!(&outer[at..at + m.len], b"payload.pdf.exe");
    }

    #[test]
    fn a_gzip_file_shows_its_header_and_the_name_it_carries() {
        let pe = PeBuilder::default().build();
        let data = gzip(Some("scan.pdf.exe"), &pe);
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check_gzip(&data, &mut Cx::new(&mut pool, &mut out, true));
        let info = of(&out.findings, "gzip-info", "gzip file of scan.pdf.exe");
        assert!(facts(info).is_empty());
        assert_eq!(
            place(
                info,
                &data,
                "gzip header: ID1, ID2, CM, FLG, MTIME, XFL and OS"
            )[..4],
            [0x1f, 0x8b, 8, 8]
        );
        assert_eq!(
            place(info, &data, "FNAME, the original file name"),
            b"scan.pdf.exe"
        );
        let disguised = of(&out.findings, "zip-disguised", "holds a file named");
        assert_eq!(
            facts(disguised),
            [(
                Fact::Read,
                "the name ends in .exe, which Windows runs, behind .pdf"
            )]
        );
        assert_eq!(
            place(disguised, &data, "FNAME, the original file name"),
            b"scan.pdf.exe"
        );

        // Read only so far: the line says how far, against the limit.
        let long = gzip(None, &b"some text ".repeat(100));
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.budget = 300;
        check_gzip(&long, &mut cx);
        assert_eq!(
            facts(&out.findings[0]),
            [(
                Fact::Measured,
                "300 bytes unpacked before the read stopped: no more than 300 are read here, \
                 and damaged data ends the read sooner"
            )]
        );
    }

    #[test]
    fn attributes_are_read_with_either_quote_and_spacing() {
        let element =
            r#"Relationship Id="rId1" SubTarget="no" Target = 'a b' TargetMode="External"/>"#;
        assert_eq!(attr(element, "Target"), Some("a b"));
        assert_eq!(attr(element, "TargetMode"), Some("External"));
        assert_eq!(attr(element, "Id"), Some("rId1"));
        assert_eq!(attr(element, "Missing"), None);
        assert_eq!(attr("Relationship Target=", "Target"), None);
        assert_eq!(attr("Relationship Target=\"open", "Target"), None);
    }
}
