//! Helpers for tests: scratch directories, and synthetic files of each
//! format built in code. No sample files are stored in the repository.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A scratch directory removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "shingan-test-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch directory");
        TempDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn put16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn align(v: usize, to: usize) -> usize {
    v.div_ceil(to) * to
}

/// One imported function: by name, or by ordinal.
#[derive(Clone, Debug)]
pub enum Import {
    Name(&'static str),
    Ordinal(u16),
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: &'static str,
    pub data: Vec<u8>,
    pub characteristics: u32,
}

/// A leaf of the resource tree: `(type id, raw bytes)`.
pub type Resource = (u32, Vec<u8>);

/// Builds a small, structurally valid PE32+ image in memory.
///
/// The result is inert: its code section holds whatever bytes the test puts
/// there (by default a single `ret`), and it is only ever parsed.
#[derive(Clone, Debug)]
pub struct PeBuilder {
    pub dll: bool,
    pub timestamp: u32,
    pub sections: Vec<Section>,
    pub imports: Vec<(&'static str, Vec<Import>)>,
    pub pdb_path: Option<&'static str>,
    pub repro: bool,
    pub tls_callbacks: usize,
    pub resources: Vec<Resource>,
    pub resource_timestamp: u32,
    pub overlay: Vec<u8>,
    /// Section index holding the entry point.
    pub entry_section: usize,
    pub exports: bool,
    pub relocations: bool,
    /// The metadata of a managed program (see `dotnet::build`): a CLI
    /// header and these bytes in a section of their own.
    pub clr: Option<Vec<u8>>,
}

pub const TEXT: u32 = 0x6000_0020; // code, execute, read
pub const RDATA: u32 = 0x4000_0040; // initialized data, read
pub const RWX: u32 = 0xE000_0020;

impl Default for PeBuilder {
    fn default() -> Self {
        PeBuilder {
            dll: false,
            timestamp: 1_750_000_000, // 2025-06-15
            sections: vec![Section {
                name: ".text",
                data: vec![0xc3; 64],
                characteristics: TEXT,
            }],
            imports: Vec::new(),
            pdb_path: None,
            repro: false,
            tls_callbacks: 0,
            resources: Vec::new(),
            resource_timestamp: 0,
            overlay: Vec::new(),
            entry_section: 0,
            exports: false,
            relocations: true,
            clr: None,
        }
    }
}

const FILE_ALIGN: usize = 0x200;
const SECT_ALIGN: usize = 0x1000;
const IMAGE_BASE: u64 = 0x1_4000_0000;

impl PeBuilder {
    pub fn section(mut self, name: &'static str, data: Vec<u8>, characteristics: u32) -> Self {
        self.sections.push(Section {
            name,
            data,
            characteristics,
        });
        self
    }

    pub fn import(mut self, dll: &'static str, items: Vec<Import>) -> Self {
        self.imports.push((dll, items));
        self
    }

    pub fn import_names(self, dll: &'static str, names: &[&'static str]) -> Self {
        self.import(dll, names.iter().map(|n| Import::Name(n)).collect())
    }

    /// Lay out the metadata section (`.rdata`): imports, debug, TLS,
    /// exports. Returns its bytes and the data directories that point into it.
    fn build_rdata(&self, rva: u32) -> (Vec<u8>, [(u32, u32); 16]) {
        let mut dirs = [(0u32, 0u32); 16];
        let mut d: Vec<u8> = Vec::new();
        let here = |d: &Vec<u8>| rva + d.len() as u32;
        let pad = |d: &mut Vec<u8>, to: usize| d.resize(align(d.len(), to), 0);

        if !self.imports.is_empty() {
            // Descriptors first; thunk tables and names follow.
            let desc_off = d.len();
            d.resize(desc_off + (self.imports.len() + 1) * 20, 0);
            for (i, (dll, items)) in self.imports.iter().enumerate() {
                let mut thunks: Vec<u64> = Vec::new();
                for item in items {
                    match item {
                        Import::Ordinal(n) => thunks.push((1u64 << 63) | u64::from(*n)),
                        Import::Name(name) => {
                            pad(&mut d, 2);
                            thunks.push(u64::from(here(&d)));
                            d.extend([0, 0]); // hint
                            d.extend(name.bytes());
                            d.push(0);
                        }
                    }
                }
                thunks.push(0);
                pad(&mut d, 8);
                let ilt = here(&d);
                for t in &thunks {
                    d.extend(t.to_le_bytes());
                }
                let iat = here(&d);
                for t in &thunks {
                    d.extend(t.to_le_bytes());
                }
                let name_rva = here(&d);
                d.extend(dll.bytes());
                d.push(0);
                let o = desc_off + i * 20;
                put32(&mut d, o, ilt);
                put32(&mut d, o + 12, name_rva);
                put32(&mut d, o + 16, iat);
            }
            dirs[1] = (
                rva + desc_off as u32,
                ((self.imports.len() + 1) * 20) as u32,
            );
        }

        let mut debug_entries: Vec<(u32, Vec<u8>)> = Vec::new();
        if let Some(path) = self.pdb_path {
            let mut cv = b"RSDS".to_vec();
            cv.extend((0x10..0x20u8).collect::<Vec<u8>>()); // GUID bytes
            cv.extend(3u32.to_le_bytes()); // age
            cv.extend(path.bytes());
            cv.push(0);
            debug_entries.push((2, cv));
        }
        if self.repro {
            debug_entries.push((16, vec![0u8; 36]));
        }
        if !debug_entries.is_empty() {
            pad(&mut d, 4);
            let table = d.len();
            d.resize(table + debug_entries.len() * 28, 0);
            for (i, (kind, blob)) in debug_entries.iter().enumerate() {
                pad(&mut d, 4);
                let at = here(&d);
                d.extend(blob);
                let o = table + i * 28;
                put32(&mut d, o + 12, *kind);
                put32(&mut d, o + 16, blob.len() as u32);
                put32(&mut d, o + 20, at);
                // The pointer to raw data is patched once the section's file offset is known.
                put32(&mut d, o + 24, at);
            }
            dirs[6] = (rva + table as u32, (debug_entries.len() * 28) as u32);
        }

        if self.tls_callbacks > 0 {
            pad(&mut d, 8);
            let callbacks = here(&d);
            for i in 0..self.tls_callbacks {
                d.extend((IMAGE_BASE + 0x1000 + i as u64).to_le_bytes());
            }
            d.extend(0u64.to_le_bytes());
            let index = here(&d);
            d.extend(0u64.to_le_bytes());
            let dir = d.len();
            d.resize(dir + 40, 0);
            put64(&mut d, dir + 16, IMAGE_BASE + u64::from(index));
            put64(&mut d, dir + 24, IMAGE_BASE + u64::from(callbacks));
            dirs[9] = (rva + dir as u32, 40);
        }

        if self.exports {
            pad(&mut d, 4);
            let dir = d.len();
            d.resize(dir + 40, 0);
            dirs[0] = (rva + dir as u32, 40);
        }
        (d, dirs)
    }

    fn build_rsrc(&self, rva: u32) -> Vec<u8> {
        // Three levels: type -> name (1) -> language (0x409) -> data entry.
        let n = self.resources.len();
        let root = 16 + n * 8;
        let level = 16 + 8;
        let dirs_len = root + n * 2 * level;
        let entries = dirs_len;
        let mut data_at = entries + n * 16;
        let mut r = vec![0u8; data_at];
        put32(&mut r, 4, self.resource_timestamp);
        put16(&mut r, 14, n as u16);
        for (i, (kind, blob)) in self.resources.iter().enumerate() {
            let name_dir = root + i * 2 * level;
            let lang_dir = name_dir + level;
            put32(&mut r, 16 + i * 8, *kind);
            put32(&mut r, 16 + i * 8 + 4, 0x8000_0000 | name_dir as u32);
            put16(&mut r, name_dir + 14, 1);
            put32(&mut r, name_dir + 16, 1);
            put32(&mut r, name_dir + 20, 0x8000_0000 | lang_dir as u32);
            put16(&mut r, lang_dir + 14, 1);
            put32(&mut r, lang_dir + 16, 0x409);
            put32(&mut r, lang_dir + 20, (entries + i * 16) as u32);
            data_at = align(data_at, 4);
            r.resize(data_at, 0);
            put32(&mut r, entries + i * 16, rva + data_at as u32);
            put32(&mut r, entries + i * 16 + 4, blob.len() as u32);
            r.extend(blob);
            data_at = r.len();
        }
        r
    }

    pub fn build(&self) -> Vec<u8> {
        let mut sections = self.sections.clone();
        let base_rva = |index: usize, sections: &[Section]| -> u32 {
            let mut rva = SECT_ALIGN;
            for s in &sections[..index] {
                rva += align(s.data.len().max(1), SECT_ALIGN);
            }
            rva as u32
        };

        let rdata_index = sections.len();
        let rdata_rva = base_rva(rdata_index, &sections);
        let (rdata, mut dirs) = self.build_rdata(rdata_rva);
        let has_rdata = !rdata.is_empty();
        if has_rdata {
            sections.push(Section {
                name: ".rdata",
                data: rdata,
                characteristics: RDATA,
            });
        }
        if !self.resources.is_empty() {
            let rva = base_rva(sections.len(), &sections);
            let rsrc = self.build_rsrc(rva);
            dirs[2] = (rva, rsrc.len() as u32);
            sections.push(Section {
                name: ".rsrc",
                data: rsrc,
                characteristics: RDATA,
            });
        }
        if let Some(metadata) = &self.clr {
            const CLI_HEADER: u32 = 72;
            let rva = base_rva(sections.len(), &sections);
            dirs[14] = (rva, CLI_HEADER);
            let mut block = vec![0u8; CLI_HEADER as usize];
            put32(&mut block, 0, CLI_HEADER);
            put16(&mut block, 4, 2);
            put16(&mut block, 6, 5);
            put32(&mut block, 8, rva + CLI_HEADER);
            put32(&mut block, 12, metadata.len() as u32);
            put32(&mut block, 16, 1); // IL only
            block.extend(metadata);
            sections.push(Section {
                name: ".cormeta",
                data: block,
                characteristics: RDATA,
            });
        }
        if self.relocations {
            let rva = base_rva(sections.len(), &sections);
            dirs[5] = (rva, 12);
            let mut block = vec![0u8; 12];
            put32(&mut block, 0, 0x1000);
            put32(&mut block, 4, 12);
            sections.push(Section {
                name: ".reloc",
                data: block,
                characteristics: 0x4200_0040,
            });
        }

        const PE_OFF: usize = 0x80;
        const OPT_SIZE: usize = 240;
        let headers = align(PE_OFF + 24 + OPT_SIZE + sections.len() * 40, FILE_ALIGN);
        let mut image = vec![0u8; headers];
        image[..2].copy_from_slice(b"MZ");
        put32(&mut image, 0x3c, PE_OFF as u32);
        image[PE_OFF..PE_OFF + 4].copy_from_slice(b"PE\0\0");
        let coff = PE_OFF + 4;
        put16(&mut image, coff, 0x8664);
        put16(&mut image, coff + 2, sections.len() as u16);
        put32(&mut image, coff + 4, self.timestamp);
        put16(&mut image, coff + 16, OPT_SIZE as u16);
        put16(
            &mut image,
            coff + 18,
            0x0022 | if self.dll { 0x2000 } else { 0 },
        );
        let opt = coff + 20;
        put16(&mut image, opt, 0x20b);
        put32(
            &mut image,
            opt + 16,
            base_rva(self.entry_section, &sections),
        );
        put64(&mut image, opt + 24, IMAGE_BASE);
        put32(&mut image, opt + 32, SECT_ALIGN as u32);
        put32(&mut image, opt + 36, FILE_ALIGN as u32);
        put16(&mut image, opt + 40, 6); // OS version
        put16(&mut image, opt + 48, 6); // subsystem version
        put32(&mut image, opt + 60, headers as u32);
        put16(&mut image, opt + 68, 3); // console subsystem
        put32(&mut image, opt + 108, 16);
        for (i, (rva, size)) in dirs.iter().enumerate() {
            put32(&mut image, opt + 112 + i * 8, *rva);
            put32(&mut image, opt + 112 + i * 8 + 4, *size);
        }

        let table = opt + OPT_SIZE;
        let mut raw = headers;
        for (i, s) in sections.iter().enumerate() {
            let rva = base_rva(i, &sections);
            let o = table + i * 40;
            let name = s.name.as_bytes();
            image[o..o + name.len().min(8)].copy_from_slice(&name[..name.len().min(8)]);
            put32(&mut image, o + 8, s.data.len() as u32);
            put32(&mut image, o + 12, rva);
            put32(&mut image, o + 16, align(s.data.len(), FILE_ALIGN) as u32);
            put32(&mut image, o + 20, raw as u32);
            put32(&mut image, o + 36, s.characteristics);
            image.extend(&s.data);
            image.resize(raw + align(s.data.len(), FILE_ALIGN), 0);

            // Debug entries hold a file offset next to each RVA; fix it up.
            if has_rdata && i == rdata_index && dirs[6].1 != 0 {
                let table_off = raw + (dirs[6].0 - rva) as usize;
                for e in 0..(dirs[6].1 as usize / 28) {
                    let o = table_off + e * 28;
                    let at = u32::from_le_bytes(image[o + 20..o + 24].try_into().unwrap());
                    put32(&mut image, o + 24, raw as u32 + (at - rva));
                }
            }
            raw = image.len();
        }
        let size_of_image = base_rva(sections.len(), &sections);
        put32(&mut image, opt + 56, size_of_image);
        image.extend(&self.overlay);
        image
    }
}

/// A VERSIONINFO-like block: UTF-16LE key/value tokens separated by NULs.
pub fn version_block(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut text = String::from("VS_VERSION_INFO\0\0StringFileInfo\x00040904b0\x00");
    for (k, v) in pairs {
        text.push_str(k);
        text.push('\0');
        text.push_str(v);
        text.push_str("\0\0");
    }
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Builds a ZIP archive in memory.
#[derive(Default)]
pub struct ZipBuilder {
    members: Vec<ZipMember>,
}

struct ZipMember {
    name: Vec<u8>,
    method: u16,
    raw: Vec<u8>,
    size: u32,
    crc32: u32,
    host: u8,
    external_attrs: u32,
    /// No bytes of its own: the directory entry points at the member
    /// before it.
    shares: bool,
}

impl ZipBuilder {
    fn member(mut self, name: &str, method: u16, content: &[u8]) -> Self {
        let mut crc = flate2::Crc::new();
        crc.update(content);
        let raw = if method == 8 {
            use std::io::Write;
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(content).expect("deflate");
            encoder.finish().expect("deflate")
        } else {
            content.to_vec()
        };
        self.members.push(ZipMember {
            name: name.as_bytes().to_vec(),
            method,
            raw,
            size: content.len() as u32,
            crc32: crc.sum(),
            host: 0,
            external_attrs: 0,
            shares: false,
        });
        self
    }

    /// Make the last member declare `size` as its unpacked size, whatever
    /// its bytes unpack to.
    pub fn declaring(mut self, size: u32) -> Self {
        self.members.last_mut().expect("member").size = size;
        self
    }

    /// One more directory entry, under `name`, for the bytes of the last
    /// member. No archiver writes this.
    pub fn again(mut self, name: &str) -> Self {
        let last = self.members.last().expect("member");
        let same = ZipMember {
            name: name.as_bytes().to_vec(),
            method: last.method,
            raw: last.raw.clone(),
            size: last.size,
            crc32: last.crc32,
            host: last.host,
            external_attrs: last.external_attrs,
            shares: true,
        };
        self.members.push(same);
        self
    }

    pub fn stored(self, name: &str, content: &[u8]) -> Self {
        self.member(name, 0, content)
    }

    pub fn deflated(self, name: &str, content: &[u8]) -> Self {
        self.member(name, 8, content)
    }

    pub fn dir(self, name: &str) -> Self {
        self.member(name, 0, b"")
    }

    /// A symbolic link, as a Unix archiver stores one: the target is the
    /// content and the mode says it is a link.
    pub fn symlink(mut self, name: &str, target: &str) -> Self {
        self = self.member(name, 0, target.as_bytes());
        let last = self.members.last_mut().expect("member");
        last.host = 3;
        last.external_attrs = 0o120777 << 16;
        self
    }

    /// Mark the last member as encrypted, as a password-protected archive
    /// does. Its bytes are left as they are.
    pub fn encrypted(mut self) -> Self {
        self.members.last_mut().expect("member").method |= 0x8000;
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut directory = Vec::new();
        let mut offset = 0u32;
        for m in &self.members {
            let flags: u16 = if m.method & 0x8000 != 0 { 1 } else { 0 };
            let method = m.method & 0x7fff;
            if !m.shares {
                offset = out.len() as u32;
                out.extend(b"PK\x03\x04");
                out.extend(20u16.to_le_bytes());
                out.extend(flags.to_le_bytes());
                out.extend(method.to_le_bytes());
                out.extend([0u8; 4]); // time and date
                out.extend(m.crc32.to_le_bytes());
                out.extend((m.raw.len() as u32).to_le_bytes());
                out.extend(m.size.to_le_bytes());
                out.extend((m.name.len() as u16).to_le_bytes());
                out.extend(0u16.to_le_bytes());
                out.extend(&m.name);
                out.extend(&m.raw);
            }

            directory.extend(b"PK\x01\x02");
            directory.extend([20, m.host]);
            directory.extend(20u16.to_le_bytes());
            directory.extend(flags.to_le_bytes());
            directory.extend(method.to_le_bytes());
            directory.extend([0u8; 4]);
            directory.extend(m.crc32.to_le_bytes());
            directory.extend((m.raw.len() as u32).to_le_bytes());
            directory.extend(m.size.to_le_bytes());
            directory.extend((m.name.len() as u16).to_le_bytes());
            directory.extend([0u8; 8]); // extra, comment, disk, internal attributes
            directory.extend(m.external_attrs.to_le_bytes());
            directory.extend(offset.to_le_bytes());
            directory.extend(&m.name);
        }
        let dir_offset = out.len() as u32;
        out.extend(&directory);
        out.extend(b"PK\x05\x06");
        out.extend([0u8; 4]);
        out.extend((self.members.len() as u16).to_le_bytes());
        out.extend((self.members.len() as u16).to_le_bytes());
        out.extend((directory.len() as u32).to_le_bytes());
        out.extend(dir_offset.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }
}

/// Compress text the way VBA stores module source, using literal bytes
/// only: nothing to get wrong. A chunk holds 3640 bytes, the most that
/// fits its size field when every byte is a literal.
pub fn vba_compress(text: &[u8]) -> Vec<u8> {
    let mut out = vec![1u8];
    for chunk in text.chunks(3640) {
        let mut body = Vec::new();
        for group in chunk.chunks(8) {
            body.push(0);
            body.extend_from_slice(group);
        }
        let header = 0xb000u16 | (body.len() as u16 + 2 - 3);
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(&body);
    }
    out
}

/// Builds an OLE compound file (version 3, 512-byte sectors). Streams
/// under 4096 bytes go to the mini stream, as the format requires.
#[derive(Default)]
pub struct CfbBuilder {
    /// (path, content) in the order given.
    streams: Vec<(String, Vec<u8>)>,
}

impl CfbBuilder {
    /// Add a stream. `path` names its storages, joined with `/`.
    pub fn stream(mut self, path: &str, content: &[u8]) -> Self {
        self.streams.push((path.to_string(), content.to_vec()));
        self
    }

    pub fn build(&self) -> Vec<u8> {
        const END: u32 = 0xffff_fffe;
        const FREE: u32 = 0xffff_ffff;
        const FAT_SECTOR: u32 = 0xffff_fffd;
        struct Node {
            name: String,
            is_stream: bool,
            parent: usize,
            content: Vec<u8>,
            start: u32,
        }
        let mut nodes = vec![Node {
            name: "Root Entry".into(),
            is_stream: false,
            parent: 0,
            content: Vec::new(),
            start: END,
        }];
        for (path, content) in &self.streams {
            let mut parent = 0;
            let parts: Vec<&str> = path.split('/').collect();
            for (i, part) in parts.iter().enumerate() {
                let last = i + 1 == parts.len();
                let found = (1..nodes.len())
                    .find(|&n| nodes[n].parent == parent && nodes[n].name == *part && !last);
                parent = found.unwrap_or_else(|| {
                    nodes.push(Node {
                        name: part.to_string(),
                        is_stream: last,
                        parent,
                        content: if last { content.clone() } else { Vec::new() },
                        start: END,
                    });
                    nodes.len() - 1
                });
            }
        }

        // The mini stream and its table.
        let mut mini = Vec::new();
        let mut mini_fat: Vec<u32> = Vec::new();
        for node in nodes.iter_mut().filter(|n| n.is_stream) {
            if node.content.is_empty() || node.content.len() >= 4096 {
                continue;
            }
            node.start = mini_fat.len() as u32;
            let sectors = node.content.len().div_ceil(64);
            for i in 0..sectors {
                let next = if i + 1 == sectors {
                    END
                } else {
                    mini_fat.len() as u32 + 1
                };
                mini_fat.push(next);
            }
            mini.extend_from_slice(&node.content);
            mini.resize(mini_fat.len() * 64, 0);
        }

        // Sector layout: directory, mini FAT, mini stream, large streams, FAT.
        let mut body: Vec<u8> = Vec::new();
        let mut fat: Vec<u32> = Vec::new();
        let place = |bytes: &[u8], body: &mut Vec<u8>, fat: &mut Vec<u32>| -> u32 {
            if bytes.is_empty() {
                return END;
            }
            let first = fat.len() as u32;
            let sectors = bytes.len().div_ceil(512);
            for i in 0..sectors {
                let next = if i + 1 == sectors {
                    END
                } else {
                    fat.len() as u32 + 1
                };
                fat.push(next);
            }
            body.extend_from_slice(bytes);
            body.resize(fat.len() * 512, 0);
            first
        };
        let dir_sectors = nodes.len().div_ceil(4);
        let dir_start = place(&vec![0u8; dir_sectors * 512], &mut body, &mut fat);
        let mini_fat_bytes: Vec<u8> = mini_fat.iter().flat_map(|n| n.to_le_bytes()).collect();
        let mut mini_fat_padded = mini_fat_bytes.clone();
        mini_fat_padded.resize(mini_fat_bytes.len().div_ceil(512) * 512, 0xff);
        let mini_fat_start = place(&mini_fat_padded, &mut body, &mut fat);
        nodes[0].start = place(&mini, &mut body, &mut fat);
        let mini_len = mini.len();
        for node in nodes.iter_mut().filter(|n| n.is_stream) {
            if node.content.len() >= 4096 {
                node.start = place(&node.content, &mut body, &mut fat);
            }
        }
        let mut fat_sectors = 1;
        while fat_sectors * 128 < fat.len() + fat_sectors {
            fat_sectors += 1;
        }
        let fat_start = fat.len() as u32;
        fat.extend(std::iter::repeat_n(FAT_SECTOR, fat_sectors));
        fat.resize(fat_sectors * 128, FREE);

        // The directory: each storage's children form a chain to the right.
        let mut directory = vec![0u8; dir_sectors * 512];
        for (id, node) in nodes.iter().enumerate() {
            let raw = &mut directory[id * 128..(id + 1) * 128];
            let name: Vec<u8> = node
                .name
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            raw[..name.len()].copy_from_slice(&name);
            put16(raw, 0x40, name.len() as u16 + 2);
            raw[0x42] = match (id, node.is_stream) {
                (0, _) => 5,
                (_, true) => 2,
                (_, false) => 1,
            };
            raw[0x43] = 1;
            let sibling = (id + 1..nodes.len())
                .find(|&n| id != 0 && nodes[n].parent == node.parent)
                .map_or(FREE, |n| n as u32);
            let child = (1..nodes.len())
                .find(|&n| !node.is_stream && nodes[n].parent == id && n != id)
                .map_or(FREE, |n| n as u32);
            put32(raw, 0x44, FREE);
            put32(raw, 0x48, sibling);
            put32(raw, 0x4c, child);
            put32(raw, 0x74, node.start);
            let size = if id == 0 {
                mini_len
            } else {
                node.content.len()
            };
            put32(raw, 0x78, size as u32);
        }
        for raw in directory[nodes.len() * 128..].chunks_mut(128) {
            put32(raw, 0x44, FREE);
            put32(raw, 0x48, FREE);
            put32(raw, 0x4c, FREE);
        }
        let dir_at = dir_start as usize * 512;
        body[dir_at..dir_at + directory.len()].copy_from_slice(&directory);

        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        put16(&mut header, 0x18, 0x3e);
        put16(&mut header, 0x1a, 3);
        put16(&mut header, 0x1c, 0xfffe);
        put16(&mut header, 0x1e, 9);
        put16(&mut header, 0x20, 6);
        put32(&mut header, 0x2c, fat_sectors as u32);
        put32(&mut header, 0x30, dir_start);
        put32(&mut header, 0x38, 4096);
        put32(&mut header, 0x3c, mini_fat_start);
        put32(&mut header, 0x40, (mini_fat_padded.len() / 512) as u32);
        put32(&mut header, 0x44, END);
        for i in 0..109 {
            let value = if i < fat_sectors {
                fat_start + i as u32
            } else {
                FREE
            };
            put32(&mut header, 0x4c + i * 4, value);
        }
        header.extend_from_slice(&body);
        header.extend(fat.iter().flat_map(|n| n.to_le_bytes()));
        header
    }
}

/// Builds a Windows shortcut.
#[derive(Default)]
pub struct LnkBuilder {
    target: Option<String>,
    share: Option<(String, String)>,
    env_target: Option<String>,
    name: Option<String>,
    working_dir: Option<String>,
    arguments: Option<String>,
    icon: Option<String>,
    machine: Option<String>,
    show_command: u32,
    ansi: bool,
    overlay: Vec<u8>,
}

impl LnkBuilder {
    /// A local target, stored in the link information.
    pub fn target(mut self, path: &str) -> Self {
        self.target = Some(path.to_string());
        self
    }

    /// A target on a network share: the share, then the path under it.
    pub fn share(mut self, share: &str, path: &str) -> Self {
        self.share = Some((share.to_string(), path.to_string()));
        self
    }

    /// A target stored only in the environment-variable block.
    pub fn env_target(mut self, path: &str) -> Self {
        self.env_target = Some(path.to_string());
        self
    }

    pub fn name(mut self, text: &str) -> Self {
        self.name = Some(text.to_string());
        self
    }

    pub fn working_dir(mut self, text: &str) -> Self {
        self.working_dir = Some(text.to_string());
        self
    }

    pub fn arguments(mut self, text: &str) -> Self {
        self.arguments = Some(text.to_string());
        self
    }

    pub fn icon(mut self, text: &str) -> Self {
        self.icon = Some(text.to_string());
        self
    }

    /// Adds a tracker block naming the machine.
    pub fn machine(mut self, name: &str) -> Self {
        self.machine = Some(name.to_string());
        self
    }

    pub fn show_command(mut self, value: u32) -> Self {
        self.show_command = value;
        self
    }

    /// Strings as UTF-16 (the default) or as single bytes.
    pub fn unicode(mut self, wide: bool) -> Self {
        self.ansi = !wide;
        self
    }

    /// Bytes after the terminal block.
    pub fn overlay(mut self, bytes: &[u8]) -> Self {
        self.overlay = bytes.to_vec();
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = vec![0u8; 0x4c];
        put32(&mut out, 0, 0x4c);
        out[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ]);
        let mut flags = 0u32;
        put32(
            &mut out,
            0x3c,
            if self.show_command == 0 {
                1
            } else {
                self.show_command
            },
        );

        if self.target.is_some() || self.share.is_some() {
            flags |= 1 << 1;
            let mut info = vec![0u8; 0x1c];
            put32(&mut info, 4, 0x1c);
            if let Some(path) = &self.target {
                put32(&mut info, 8, 1);
                let len = info.len() as u32;
                put32(&mut info, 16, len);
                info.extend_from_slice(path.as_bytes());
                info.push(0);
                let len = info.len() as u32;
                put32(&mut info, 24, len);
                info.push(0);
            } else if let Some((share, path)) = &self.share {
                put32(&mut info, 8, 2);
                let net = info.len();
                put32(&mut info, 20, net as u32);
                let mut link = vec![0u8; 0x14];
                put32(&mut link, 8, 0x14);
                link.extend_from_slice(share.as_bytes());
                link.push(0);
                let len = link.len() as u32;
                put32(&mut link, 0, len);
                info.extend_from_slice(&link);
                let len = info.len() as u32;
                put32(&mut info, 24, len);
                info.extend_from_slice(path.as_bytes());
                info.push(0);
            }
            let len = info.len() as u32;
            put32(&mut info, 0, len);
            out.extend_from_slice(&info);
        }

        for (bit, text) in [
            (2, &self.name),
            (3, &None),
            (4, &self.working_dir),
            (5, &self.arguments),
            (6, &self.icon),
        ] {
            let Some(text) = text else { continue };
            flags |= 1 << bit;
            if self.ansi {
                out.extend_from_slice(&(text.len() as u16).to_le_bytes());
                out.extend_from_slice(text.as_bytes());
            } else {
                let units: Vec<u16> = text.encode_utf16().collect();
                out.extend_from_slice(&(units.len() as u16).to_le_bytes());
                out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
            }
        }
        if !self.ansi {
            flags |= 1 << 7;
        }

        if let Some(path) = &self.env_target {
            flags |= 1 << 9;
            let mut block = vec![0u8; 0x314];
            put32(&mut block, 0, 0x314);
            put32(&mut block, 4, 0xa000_0001);
            block[8..8 + path.len()].copy_from_slice(path.as_bytes());
            let wide: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
            block[268..268 + wide.len()].copy_from_slice(&wide);
            out.extend_from_slice(&block);
        }
        if let Some(machine) = &self.machine {
            let mut block = vec![0u8; 0x60];
            put32(&mut block, 0, 0x60);
            put32(&mut block, 4, 0xa000_0003);
            put32(&mut block, 8, 0x58);
            block[16..16 + machine.len()].copy_from_slice(machine.as_bytes());
            block[90..96].copy_from_slice(&[0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]);
            out.extend_from_slice(&block);
        }
        out.extend_from_slice(&[0; 4]);
        put32(&mut out, 0x14, flags);
        out.extend_from_slice(&self.overlay);
        out
    }
}

/// Builds a 64-bit x86-64 ELF: one loaded segment that holds the whole
/// file, so an address is a file offset.
#[derive(Default)]
pub struct ElfBuilder {
    code: Vec<u8>,
    interpreter: Option<String>,
    libraries: Vec<String>,
    runpath: Option<String>,
    imports: Vec<String>,
    writable_code: bool,
    executable_stack: bool,
    entry: Option<u64>,
    sections: bool,
}

impl ElfBuilder {
    pub fn code(mut self, bytes: &[u8]) -> Self {
        self.code = bytes.to_vec();
        self
    }

    /// Makes the file a dynamically linked, position-independent program.
    pub fn interpreter(mut self, path: &str) -> Self {
        self.interpreter = Some(path.to_string());
        self
    }

    pub fn library(mut self, name: &str) -> Self {
        self.libraries.push(name.to_string());
        self
    }

    pub fn runpath(mut self, paths: &str) -> Self {
        self.runpath = Some(paths.to_string());
        self
    }

    /// An imported function.
    pub fn import(mut self, name: &str) -> Self {
        self.imports.push(name.to_string());
        self
    }

    pub fn writable_code(mut self) -> Self {
        self.writable_code = true;
        self
    }

    pub fn executable_stack(mut self) -> Self {
        self.executable_stack = true;
        self
    }

    pub fn entry(mut self, address: u64) -> Self {
        self.entry = Some(address);
        self
    }

    /// Adds a section header table (one null section and its name table).
    pub fn sections(mut self) -> Self {
        self.sections = true;
        self
    }

    pub fn build(&self) -> Vec<u8> {
        const PHDR: usize = 56;
        let dynamic = self.interpreter.is_some();
        let mut phnum = 1 + usize::from(self.executable_stack);
        if dynamic {
            phnum += 2;
        }
        let mut out = vec![0u8; 64 + phnum * PHDR];
        out[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        put16(&mut out, 16, if dynamic { 3 } else { 2 });
        put16(&mut out, 18, 0x3e);
        put32(&mut out, 20, 1);
        put64(&mut out, 32, 64);
        put16(&mut out, 52, 64);
        put16(&mut out, 54, PHDR as u16);
        put16(&mut out, 56, phnum as u16);
        put16(&mut out, 58, 64);

        let code_at = out.len();
        out.extend_from_slice(if self.code.is_empty() {
            &[0xc3]
        } else {
            &self.code
        });
        put64(&mut out, 24, self.entry.unwrap_or(code_at as u64));

        let mut extra: Vec<(u32, u32, usize, usize)> = Vec::new();
        if let Some(interpreter) = &self.interpreter {
            let at = out.len();
            out.extend_from_slice(interpreter.as_bytes());
            out.push(0);
            extra.push((3, 4, at, out.len() - at));

            // The dynamic string table, symbols, hash table and entries.
            let mut strings = vec![0u8];
            let add = |s: &str, strings: &mut Vec<u8>| {
                let at = strings.len() as u64;
                strings.extend_from_slice(s.as_bytes());
                strings.push(0);
                at
            };
            let mut entries: Vec<(u64, u64)> = Vec::new();
            for library in &self.libraries {
                entries.push((1, add(library, &mut strings)));
            }
            if let Some(paths) = &self.runpath {
                entries.push((29, add(paths, &mut strings)));
            }
            let mut symbols = vec![0u8; 24];
            for name in &self.imports {
                let mut symbol = [0u8; 24];
                put32(&mut symbol, 0, add(name, &mut strings) as u32);
                symbol[4] = 0x12;
                symbols.extend_from_slice(&symbol);
            }
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            let strings_at = out.len();
            out.extend_from_slice(&strings);
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            let symbols_at = out.len();
            out.extend_from_slice(&symbols);
            let hash_at = out.len();
            let count = (symbols.len() / 24) as u32;
            for word in [1, count, 0]
                .into_iter()
                .chain(std::iter::repeat_n(0, count as usize))
            {
                out.extend_from_slice(&word.to_le_bytes());
            }
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            entries.extend([
                (4, hash_at as u64),
                (5, strings_at as u64),
                (6, symbols_at as u64),
                (10, strings.len() as u64),
                (11, 24),
                (0, 0),
            ]);
            let dynamic_at = out.len();
            for (tag, value) in &entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&value.to_le_bytes());
            }
            extra.push((2, 6, dynamic_at, out.len() - dynamic_at));
        }
        if self.executable_stack {
            extra.push((0x6474_e551, 7, 0, 0));
        }

        if self.sections {
            let names_at = out.len();
            out.extend_from_slice(b"\0.shstrtab\0");
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            let table_at = out.len();
            let mut table = vec![0u8; 128];
            put32(&mut table, 64, 1);
            put32(&mut table, 64 + 4, 3);
            put64(&mut table, 64 + 24, names_at as u64);
            put64(&mut table, 64 + 32, 11);
            out.extend_from_slice(&table);
            put64(&mut out, 40, table_at as u64);
            put16(&mut out, 60, 2);
            put16(&mut out, 62, 1);
        }

        let size = out.len() as u64;
        let mut headers = vec![(
            1u32,
            if self.writable_code { 7u32 } else { 5 },
            0usize,
            size as usize,
        )];
        headers.extend(extra);
        for (i, (kind, flags, offset, len)) in headers.iter().enumerate() {
            let at = 64 + i * PHDR;
            put32(&mut out, at, *kind);
            put32(&mut out, at + 4, *flags);
            put64(&mut out, at + 8, *offset as u64);
            put64(&mut out, at + 16, *offset as u64);
            put64(&mut out, at + 24, *offset as u64);
            put64(&mut out, at + 32, *len as u64);
            put64(&mut out, at + 40, *len as u64);
            put64(&mut out, at + 48, if *kind == 1 { 0x1000 } else { 8 });
        }
        out
    }
}

/// Builds a 64-bit arm64 Mach-O program.
#[derive(Default)]
pub struct MachoBuilder {
    code: Vec<u8>,
    libraries: Vec<String>,
    rpaths: Vec<String>,
    imports: Vec<String>,
    /// (identifier, team, entitlement keys)
    signature: Option<(String, Option<String>, Vec<String>)>,
    writable_code: bool,
    no_pagezero: bool,
}

impl MachoBuilder {
    pub fn code(mut self, bytes: &[u8]) -> Self {
        self.code = bytes.to_vec();
        self
    }

    pub fn library(mut self, path: &str) -> Self {
        self.libraries.push(path.to_string());
        self
    }

    pub fn rpath(mut self, path: &str) -> Self {
        self.rpaths.push(path.to_string());
        self
    }

    /// An imported function, with its leading underscore.
    pub fn import(mut self, name: &str) -> Self {
        self.imports.push(name.to_string());
        self
    }

    /// A code signature. With a team it carries a certificate signature;
    /// without one it is ad-hoc.
    pub fn signed(mut self, identifier: &str, team: Option<&str>, entitlements: &[&str]) -> Self {
        self.signature = Some((
            identifier.to_string(),
            team.map(str::to_string),
            entitlements.iter().map(|e| e.to_string()).collect(),
        ));
        self
    }

    pub fn writable_code(mut self) -> Self {
        self.writable_code = true;
        self
    }

    pub fn no_pagezero(mut self) -> Self {
        self.no_pagezero = true;
        self
    }

    fn signature_blob(&self) -> Vec<u8> {
        let Some((identifier, team, entitlements)) = &self.signature else {
            return Vec::new();
        };
        let be = |v: u32| v.to_be_bytes();
        let mut directory = vec![0u8; 88];
        directory[..4].copy_from_slice(&be(0xfade_0c02));
        directory[8..12].copy_from_slice(&be(0x2_0400));
        directory[12..16].copy_from_slice(&be(if team.is_some() { 0 } else { 2 }));
        directory[20..24].copy_from_slice(&be(88));
        directory.extend_from_slice(identifier.as_bytes());
        directory.push(0);
        if let Some(team) = team {
            let at = directory.len() as u32;
            directory[48..52].copy_from_slice(&be(at));
            directory.extend_from_slice(team.as_bytes());
            directory.push(0);
        }
        let length = directory.len() as u32;
        directory[4..8].copy_from_slice(&be(length));

        let mut blobs = vec![(0u32, directory)];
        if !entitlements.is_empty() {
            let mut text = String::from("<plist><dict>");
            for key in entitlements {
                text.push_str(&format!("<key>{key}</key><true/>"));
            }
            text.push_str("</dict></plist>");
            let mut blob = be(0xfade_7171).to_vec();
            blob.extend_from_slice(&be(text.len() as u32 + 8));
            blob.extend_from_slice(text.as_bytes());
            blobs.push((5, blob));
        }
        let mut cms = be(0xfade_0b01).to_vec();
        let body: &[u8] = if team.is_some() { &[0x30; 16] } else { &[] };
        cms.extend_from_slice(&be(body.len() as u32 + 8));
        cms.extend_from_slice(body);
        blobs.push((0x1_0000, cms));

        let mut out = be(0xfade_0cc0).to_vec();
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&be(blobs.len() as u32));
        let mut offset = 12 + blobs.len() as u32 * 8;
        for (kind, blob) in &blobs {
            out.extend_from_slice(&be(*kind));
            out.extend_from_slice(&be(offset));
            offset += blob.len() as u32;
        }
        for (_, blob) in &blobs {
            out.extend_from_slice(blob);
        }
        let length = out.len() as u32;
        out[4..8].copy_from_slice(&be(length));
        out
    }

    pub fn build(&self) -> Vec<u8> {
        fn segment(
            name: &str,
            vmaddr: u64,
            vmsize: u64,
            off: u64,
            size: u64,
            prot: u32,
        ) -> Vec<u8> {
            let mut c = vec![0u8; 72];
            put32(&mut c, 0, 0x19);
            put32(&mut c, 4, 72);
            c[8..8 + name.len()].copy_from_slice(name.as_bytes());
            put64(&mut c, 24, vmaddr);
            put64(&mut c, 32, vmsize);
            put64(&mut c, 40, off);
            put64(&mut c, 48, size);
            put32(&mut c, 56, 7);
            put32(&mut c, 60, prot);
            c
        }
        fn with_path(cmd: u32, header: usize, path: &str) -> Vec<u8> {
            let size = align(header + path.len() + 1, 8);
            let mut c = vec![0u8; size];
            put32(&mut c, 0, cmd);
            put32(&mut c, 4, size as u32);
            put32(&mut c, 8, header as u32);
            c[header..header + path.len()].copy_from_slice(path.as_bytes());
            c
        }
        let signature = self.signature_blob();
        let code: &[u8] = if self.code.is_empty() {
            &[0xc0, 0x03, 0x5f, 0xd6]
        } else {
            &self.code
        };
        let mut strings = vec![0u8];
        let mut symbols = Vec::new();
        for name in &self.imports {
            let mut nlist = [0u8; 16];
            put32(&mut nlist, 0, strings.len() as u32);
            nlist[4] = 1;
            symbols.extend_from_slice(&nlist);
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }

        // Sizes first: the commands hold offsets that depend on them.
        let paths: usize = self
            .libraries
            .iter()
            .map(|p| align(24 + p.len() + 1, 8))
            .chain(self.rpaths.iter().map(|p| align(12 + p.len() + 1, 8)))
            .sum();
        let commands_size = 72 * (3 - usize::from(self.no_pagezero))
            + paths
            + 24
            + if signature.is_empty() { 0 } else { 16 };
        let code_at = 32 + commands_size;
        let linkedit_at = align(code_at + code.len(), 16);
        let strings_at = linkedit_at + symbols.len();
        let signature_at = align(strings_at + strings.len(), 16);
        let end = signature_at + signature.len();

        let mut commands: Vec<Vec<u8>> = Vec::new();
        if !self.no_pagezero {
            commands.push(segment("__PAGEZERO", 0, 1 << 32, 0, 0, 0));
        }
        commands.push(segment(
            "__TEXT",
            1 << 32,
            linkedit_at as u64,
            0,
            linkedit_at as u64,
            if self.writable_code { 7 } else { 5 },
        ));
        commands.push(segment(
            "__LINKEDIT",
            (1 << 32) + linkedit_at as u64,
            (end - linkedit_at) as u64,
            linkedit_at as u64,
            (end - linkedit_at) as u64,
            1,
        ));
        for library in &self.libraries {
            commands.push(with_path(0xc, 24, library));
        }
        for path in &self.rpaths {
            commands.push(with_path(0x8000_001c, 12, path));
        }
        let mut symtab = vec![0u8; 24];
        put32(&mut symtab, 0, 2);
        put32(&mut symtab, 4, 24);
        put32(&mut symtab, 8, linkedit_at as u32);
        put32(&mut symtab, 12, self.imports.len() as u32);
        put32(&mut symtab, 16, strings_at as u32);
        put32(&mut symtab, 20, strings.len() as u32);
        commands.push(symtab);
        if !signature.is_empty() {
            let mut c = vec![0u8; 16];
            put32(&mut c, 0, 0x1d);
            put32(&mut c, 4, 16);
            put32(&mut c, 8, signature_at as u32);
            put32(&mut c, 12, signature.len() as u32);
            commands.push(c);
        }

        let mut out = vec![0u8; 32];
        put32(&mut out, 0, 0xfeed_facf);
        put32(&mut out, 4, 0x0100_000c);
        put32(&mut out, 12, 2);
        put32(&mut out, 16, commands.len() as u32);
        put32(&mut out, 20, commands_size as u32);
        for command in &commands {
            out.extend_from_slice(command);
        }
        assert_eq!(out.len(), code_at);
        out.extend_from_slice(code);
        out.resize(linkedit_at, 0);
        out.extend_from_slice(&symbols);
        out.extend_from_slice(&strings);
        out.resize(signature_at, 0);
        out.extend_from_slice(&signature);
        out
    }

    /// A universal file holding the given programs.
    pub fn universal(slices: &[&[u8]]) -> Vec<u8> {
        let mut out = 0xcafe_babeu32.to_be_bytes().to_vec();
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut offset = 0x4000usize;
        let mut body = Vec::new();
        for slice in slices {
            for value in [0x0100_000cu32, 0, offset as u32, slice.len() as u32, 14] {
                out.extend_from_slice(&value.to_be_bytes());
            }
            body.resize(offset - 0x4000, 0);
            body.extend_from_slice(slice);
            offset = align(offset + slice.len(), 0x4000);
        }
        out.resize(0x4000, 0);
        out.extend_from_slice(&body);
        out
    }
}
