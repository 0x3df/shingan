//! A small ZIP reader.
//!
//! `setup` uses it to unpack the archives it fetches, and the archive and
//! document checks use it to look inside a file being scanned. That second
//! input is hostile, so nothing here trusts a length or an offset: every
//! read is bounds-checked, the number of entries is capped, and a member is
//! inflated only up to a limit the caller gives.
//!
//! It reads the central directory, stored and deflated members, and ZIP64
//! sizes and offsets. It does not decrypt, and it never writes a file: what
//! to do with a member's bytes is the caller's business.

use std::io::Read;

/// Entries read from one archive before the rest are ignored.
pub const MAX_ENTRIES: usize = 100_000;

const EOCD: &[u8; 4] = b"PK\x05\x06";
const EOCD64_LOCATOR: &[u8; 4] = b"PK\x06\x07";
const EOCD64: &[u8; 4] = b"PK\x06\x06";
const CENTRAL: &[u8; 4] = b"PK\x01\x02";
const LOCAL: &[u8; 4] = b"PK\x03\x04";
/// The end record can be followed by a comment of at most 65,535 bytes.
const EOCD_SEARCH: usize = 22 + 65_535;

pub const STORED: u16 = 0;
pub const DEFLATED: u16 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The name as stored: bytes, with `/` between directories.
    pub name: Vec<u8>,
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed: u64,
    pub size: u64,
    /// Offset of the local header, as the central directory gives it.
    pub offset: u64,
    /// Upper byte of "version made by": 3 is Unix, 0 is DOS.
    pub host: u8,
    pub external_attrs: u32,
    /// Offset in the file of this entry of the central directory, and the
    /// entry's length: its 46 fixed bytes, the name, the extra field and
    /// the comment.
    pub dir_at: usize,
    pub dir_len: usize,
}

impl Entry {
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn is_dir(&self) -> bool {
        self.name.ends_with(b"/")
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    /// A symbolic link, as Unix archivers record one.
    pub fn is_symlink(&self) -> bool {
        self.host == 3 && (self.external_attrs >> 16) & 0o170000 == 0o120000
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    Encrypted,
    /// A compression method other than stored or deflate.
    Method(u16),
    /// The member is larger than the caller's limit.
    TooLarge,
    /// The local header or the data is not where the directory says.
    Corrupt,
    /// The data does not match the checksum in the directory.
    Checksum,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Encrypted => f.write_str("the member is encrypted"),
            ReadError::Method(m) => write!(f, "compression method {m} is not supported"),
            ReadError::TooLarge => f.write_str("the member is larger than the limit"),
            ReadError::Corrupt => f.write_str("the archive is damaged"),
            ReadError::Checksum => f.write_str("the member does not match its checksum"),
        }
    }
}

pub struct Archive<'a> {
    data: &'a [u8],
    /// Bytes in front of the archive (a self-extractor's stub, for one).
    base: u64,
    pub entries: Vec<Entry>,
    /// Entries the directory announces. More than `entries.len()` when the
    /// directory is cut short or holds more than [`MAX_ENTRIES`].
    pub announced: u64,
    /// Offset of the end record: bytes after it and its comment are not
    /// part of the archive.
    pub end_record: usize,
    /// Offset of the first entry of the central directory, where it is in
    /// the file.
    pub directory: usize,
    /// Offset of the ZIP64 end record, when the member count and the
    /// directory's size and offset were taken from it.
    pub zip64_record: Option<usize>,
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off.checked_add(2)?)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off.checked_add(4)?)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off.checked_add(8)?).map(|b| {
        let mut v = [0u8; 8];
        v.copy_from_slice(b);
        u64::from_le_bytes(v)
    })
}

/// Sizes and offset from a ZIP64 extra field, for the values the fixed
/// fields mark as "see the extra field".
fn zip64_extra(extra: &[u8], entry: &mut Entry) {
    let mut at = 0usize;
    while let (Some(id), Some(len)) = (u16_at(extra, at), u16_at(extra, at + 2)) {
        let body = at + 4;
        let len = usize::from(len);
        if id == 1 {
            let mut field = body;
            let end = body.saturating_add(len);
            let mut next = |wanted: bool| -> Option<u64> {
                if !wanted || field + 8 > end {
                    return None;
                }
                let v = u64_at(extra, field);
                field += 8;
                v
            };
            if let Some(v) = next(entry.size == u64::from(u32::MAX)) {
                entry.size = v;
            }
            if let Some(v) = next(entry.compressed == u64::from(u32::MAX)) {
                entry.compressed = v;
            }
            if let Some(v) = next(entry.offset == u64::from(u32::MAX)) {
                entry.offset = v;
            }
            return;
        }
        at = body.saturating_add(len);
    }
}

/// Offset of the end record: the last one in `data` whose comment fits in
/// what follows it.
pub fn end_record(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let floor = data.len().saturating_sub(EOCD_SEARCH);
    memchr::memmem::rfind_iter(&data[floor..], EOCD)
        .map(|i| floor + i)
        .find(|&at| {
            // The comment must fit in what follows the record.
            u16_at(data, at + 20).is_some_and(|c| at + 22 + usize::from(c) <= data.len())
        })
}

impl<'a> Archive<'a> {
    /// Read the central directory. `None` when `data` holds no end record
    /// that leads to one.
    pub fn parse(data: &'a [u8]) -> Option<Archive<'a>> {
        let end_record = end_record(data)?;
        let mut announced = u64::from(u16_at(data, end_record + 10)?);
        let mut dir_size = u64::from(u32_at(data, end_record + 12)?);
        let mut dir_offset = u64::from(u32_at(data, end_record + 16)?);
        let mut dir_end = end_record as u64;
        let mut zip64_record = None;

        // ZIP64: a locator sits just before the end record and points at
        // the record that holds the real numbers.
        if let Some(locator) = end_record.checked_sub(20)
            && data.get(locator..locator + 4) == Some(EOCD64_LOCATOR)
            && let Some(record) = u64_at(data, locator + 8)
        {
            // The record's own offset is off by the same prefix as the rest,
            // so look for it where it should end: at the locator.
            let found = usize::try_from(record)
                .ok()
                .filter(|&r| data.get(r..r.saturating_add(4)) == Some(EOCD64))
                .or_else(|| {
                    memchr::memmem::rfind(&data[..locator], EOCD64)
                        .filter(|&r| locator - r <= 56 + 65_535)
                });
            if let Some(r) = found
                && let (Some(n), Some(size), Some(offset)) = (
                    u64_at(data, r + 32),
                    u64_at(data, r + 40),
                    u64_at(data, r + 48),
                )
            {
                announced = n;
                dir_size = size;
                dir_offset = offset;
                dir_end = r as u64;
                zip64_record = Some(r);
            }
        }

        // With bytes in front of the archive, the directory is not at the
        // offset it records. It always ends where the end record begins.
        let dir_start = dir_end.checked_sub(dir_size)?;
        let base = dir_start.saturating_sub(dir_offset);
        let mut at = usize::try_from(dir_start).ok()?;
        let directory = at;
        let dir_end = usize::try_from(dir_end).ok()?;

        let mut entries = Vec::new();
        while at + 46 <= dir_end && entries.len() < MAX_ENTRIES {
            if data.get(at..at + 4) != Some(CENTRAL) {
                break;
            }
            let name_len = usize::from(u16_at(data, at + 28)?);
            let extra_len = usize::from(u16_at(data, at + 30)?);
            let comment_len = usize::from(u16_at(data, at + 32)?);
            let name_at = at + 46;
            let extra_at = name_at + name_len;
            let next = extra_at + extra_len + comment_len;
            if next > dir_end {
                break;
            }
            let mut entry = Entry {
                name: data[name_at..extra_at].to_vec(),
                host: data[at + 5],
                flags: u16_at(data, at + 8)?,
                method: u16_at(data, at + 10)?,
                crc32: u32_at(data, at + 16)?,
                compressed: u64::from(u32_at(data, at + 20)?),
                size: u64::from(u32_at(data, at + 24)?),
                external_attrs: u32_at(data, at + 38)?,
                offset: u64::from(u32_at(data, at + 42)?),
                dir_at: at,
                dir_len: next - at,
            };
            zip64_extra(&data[extra_at..extra_at + extra_len], &mut entry);
            entries.push(entry);
            at = next;
        }
        Some(Archive {
            data,
            base,
            announced: announced.max(entries.len() as u64),
            entries,
            end_record,
            directory,
            zip64_record,
        })
    }

    /// Where the archive itself starts in the file: 0 unless something was
    /// put in front of it.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Where a member lies in the file: the offset of its local header and
    /// the offset its stored bytes end at. `None` when either is outside
    /// the file. Two members of an archive a program wrote never overlap.
    pub fn extent(&self, entry: &Entry) -> Option<(usize, usize)> {
        self.span(entry).ok().map(|(header, _, end)| (header, end))
    }

    /// Offset and length of a member's local file header: its 30 fixed
    /// bytes, the name and the extra field. `None` when the header or the
    /// data behind it is not where the directory says.
    pub fn local_header(&self, entry: &Entry) -> Option<(usize, usize)> {
        self.span(entry)
            .ok()
            .map(|(header, start, _)| (header, start - header))
    }

    /// The member's stored bytes, still compressed.
    fn raw(&self, entry: &Entry) -> Result<&'a [u8], ReadError> {
        let (_, start, end) = self.span(entry)?;
        Ok(&self.data[start..end])
    }

    /// Offsets of a member's local header, and of the first and the last
    /// of its stored bytes.
    fn span(&self, entry: &Entry) -> Result<(usize, usize, usize), ReadError> {
        let header = self
            .base
            .checked_add(entry.offset)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or(ReadError::Corrupt)?;
        if self.data.get(header..header.saturating_add(4)) != Some(LOCAL) {
            return Err(ReadError::Corrupt);
        }
        let name_len = usize::from(u16_at(self.data, header + 26).ok_or(ReadError::Corrupt)?);
        let extra_len = usize::from(u16_at(self.data, header + 28).ok_or(ReadError::Corrupt)?);
        let start = header + 30 + name_len + extra_len;
        let len = usize::try_from(entry.compressed).map_err(|_| ReadError::Corrupt)?;
        let end = start.checked_add(len).ok_or(ReadError::Corrupt)?;
        if end > self.data.len() {
            return Err(ReadError::Corrupt);
        }
        Ok((header, start, end))
    }

    /// A member's content, at most `limit` bytes of it. A member that
    /// inflates to more is an error, not a cut-off result. `check` compares
    /// the content with the directory's CRC-32.
    ///
    /// The size the directory declares plays no part: the content is as
    /// long as the stored bytes make it.
    pub fn read(&self, entry: &Entry, limit: usize, check: bool) -> Result<Vec<u8>, ReadError> {
        self.read_metered(entry, limit, check, &mut 0)
    }

    /// As [`Archive::read`]. `produced` is set to the bytes the read made,
    /// whether it succeeded or not: what it cost.
    pub fn read_metered(
        &self,
        entry: &Entry,
        limit: usize,
        check: bool,
        produced: &mut usize,
    ) -> Result<Vec<u8>, ReadError> {
        *produced = 0;
        if entry.is_encrypted() {
            return Err(ReadError::Encrypted);
        }
        let raw = self.raw(entry)?;
        let out = match entry.method {
            STORED => {
                if raw.len() > limit {
                    return Err(ReadError::TooLarge);
                }
                raw.to_vec()
            }
            DEFLATED => {
                let mut out = Vec::new();
                let read = flate2::read::DeflateDecoder::new(raw)
                    .take(limit as u64 + 1)
                    .read_to_end(&mut out);
                *produced = out.len();
                if read.is_err() {
                    return Err(ReadError::Corrupt);
                }
                if out.len() > limit {
                    return Err(ReadError::TooLarge);
                }
                out
            }
            other => return Err(ReadError::Method(other)),
        };
        *produced = out.len();
        if check {
            let mut crc = flate2::Crc::new();
            crc.update(&out);
            if crc.sum() != entry.crc32 {
                return Err(ReadError::Checksum);
            }
        }
        Ok(out)
    }

    /// The first `limit` bytes of a member's content, or fewer if it is
    /// shorter or damaged part-way. For a look at what a member is.
    pub fn peek(&self, entry: &Entry, limit: usize) -> Vec<u8> {
        if entry.is_encrypted() {
            return Vec::new();
        }
        let Ok(raw) = self.raw(entry) else {
            return Vec::new();
        };
        match entry.method {
            STORED => raw[..raw.len().min(limit)].to_vec(),
            DEFLATED => {
                let mut out = Vec::new();
                let _ = flate2::read::DeflateDecoder::new(raw)
                    .take(limit as u64)
                    .read_to_end(&mut out);
                out
            }
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::ZipBuilder;

    #[test]
    fn reads_stored_and_deflated_members() {
        let text = b"shingan zip test ".repeat(200);
        let bytes = ZipBuilder::default()
            .stored("plain.txt", b"stored as it is")
            .deflated("dir/packed.txt", &text)
            .dir("dir/")
            .build();
        let zip = Archive::parse(&bytes).unwrap();
        let names: Vec<String> = zip.entries.iter().map(Entry::name_lossy).collect();
        assert_eq!(names, ["plain.txt", "dir/packed.txt", "dir/"]);
        assert_eq!(zip.announced, 3);
        assert_eq!(zip.base(), 0);
        assert_eq!(
            zip.read(&zip.entries[0], 1 << 20, true).unwrap(),
            b"stored as it is"
        );
        assert_eq!(zip.read(&zip.entries[1], 1 << 20, true).unwrap(), text);
        assert!(zip.entries[1].compressed < zip.entries[1].size);
        assert!(zip.entries[2].is_dir());
        assert_eq!(zip.peek(&zip.entries[1], 7), b"shingan");
    }

    #[test]
    fn a_member_past_the_limit_is_an_error() {
        let big = vec![b'a'; 100_000];
        let bytes = ZipBuilder::default()
            .deflated("bomb", &big)
            .stored("s", &big)
            .build();
        let zip = Archive::parse(&bytes).unwrap();
        for entry in &zip.entries {
            assert_eq!(zip.read(entry, 99_999, false), Err(ReadError::TooLarge));
            assert_eq!(zip.read(entry, 100_000, true).unwrap().len(), 100_000);
        }
    }

    #[test]
    fn bytes_in_front_of_the_archive_shift_every_offset() {
        let inner = ZipBuilder::default()
            .deflated("a.txt", b"after a stub")
            .build();
        let mut bytes = vec![0x90u8; 777];
        bytes.extend(&inner);
        let zip = Archive::parse(&bytes).unwrap();
        assert_eq!(zip.base(), 777);
        assert_eq!(
            zip.read(&zip.entries[0], 100, true).unwrap(),
            b"after a stub"
        );
        // And bytes after the end record are not part of it.
        bytes.extend(b"trailing data");
        let zip = Archive::parse(&bytes).unwrap();
        assert_eq!(zip.end_record + 22, bytes.len() - 13);
        assert_eq!(zip.entries.len(), 1);
    }

    #[test]
    fn encrypted_and_unknown_methods_are_named() {
        let mut bytes = ZipBuilder::default()
            .stored("secret", b"0123456789")
            .stored("odd", b"0123456789")
            .build();
        let zip = Archive::parse(&bytes).unwrap();
        // Set the encrypted flag on the first entry and method 99 on the
        // second, in the central directory.
        let first = memchr::memmem::find(&bytes, CENTRAL).unwrap();
        let second = first + 46 + zip.entries[0].name.len();
        drop(zip);
        bytes[first + 8] |= 1;
        bytes[second + 10] = 99;
        let zip = Archive::parse(&bytes).unwrap();
        assert!(zip.entries[0].is_encrypted());
        assert_eq!(
            zip.read(&zip.entries[0], 100, false),
            Err(ReadError::Encrypted)
        );
        assert_eq!(
            zip.read(&zip.entries[1], 100, false),
            Err(ReadError::Method(99))
        );
        assert!(zip.peek(&zip.entries[0], 4).is_empty());
    }

    #[test]
    fn a_wrong_checksum_is_caught() {
        let mut bytes = ZipBuilder::default().stored("f", b"checksum me").build();
        let at = memchr::memmem::find(&bytes, b"checksum me").unwrap();
        bytes[at] ^= 1;
        let zip = Archive::parse(&bytes).unwrap();
        assert_eq!(
            zip.read(&zip.entries[0], 100, true),
            Err(ReadError::Checksum)
        );
        assert!(zip.read(&zip.entries[0], 100, false).is_ok());
    }

    #[test]
    fn damage_never_panics() {
        let good = ZipBuilder::default()
            .deflated("a/b.txt", &b"some text to pack ".repeat(50))
            .stored("c.bin", &[1, 2, 3, 4, 5, 6, 7, 8])
            .build();
        // Every prefix, and every single byte set to 0xff.
        for cut in 0..good.len() {
            if let Some(zip) = Archive::parse(&good[..cut]) {
                for e in &zip.entries {
                    let _ = zip.read(e, 1 << 16, true);
                    let _ = zip.peek(e, 16);
                }
            }
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] = 0xff;
            if let Some(zip) = Archive::parse(&bad) {
                for e in &zip.entries {
                    let _ = zip.read(e, 1 << 16, true);
                    let _ = zip.peek(e, 16);
                }
            }
        }
        assert!(Archive::parse(b"not a zip at all, just text").is_none());
        assert!(Archive::parse(b"").is_none());
    }

    #[test]
    fn symlinks_are_recognised() {
        let bytes = ZipBuilder::default()
            .symlink("link", "/etc/hosts")
            .stored("file", b"x")
            .build();
        let zip = Archive::parse(&bytes).unwrap();
        assert!(zip.entries[0].is_symlink());
        assert!(!zip.entries[1].is_symlink());
    }

    #[test]
    fn zip64_sizes_come_from_the_extra_field() {
        let mut entry = Entry {
            name: b"big".to_vec(),
            method: STORED,
            flags: 0,
            crc32: 0,
            compressed: u64::from(u32::MAX),
            size: u64::from(u32::MAX),
            offset: 7,
            host: 0,
            external_attrs: 0,
            dir_at: 0,
            dir_len: 0,
        };
        let mut extra = vec![0x55, 0x54, 1, 0, 0]; // another field first
        extra.extend([1, 0, 16, 0]);
        extra.extend(5_000_000_000u64.to_le_bytes());
        extra.extend(4_999_999_999u64.to_le_bytes());
        zip64_extra(&extra, &mut entry);
        assert_eq!(
            (entry.size, entry.compressed, entry.offset),
            (5_000_000_000, 4_999_999_999, 7)
        );
    }
}
