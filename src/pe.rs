//! Structural checks for Windows PE files.
//!
//! Headers, sections, imports, debug and TLS data are parsed with `goblin`,
//! one directory at a time, so damage in one part of a file only costs the
//! checks that need that part. The resource tree is walked by hand with
//! bounds-checked reads. Nothing here executes or maps the file.

use crate::finding::Out;
use crate::severity::Severity::{Info, Low, Med};
use crate::strings::printable_runs;
use crate::util::{
    entropy, hex, offset_in, printable_lossy, truncate_chars, unix_now, utc_datetime,
};
use goblin::pe::data_directories::DataDirectory;
use goblin::pe::debug::DebugData;
use goblin::pe::header::Header;
use goblin::pe::import::{ImportData, SyntheticImportLookupTableEntry};
use goblin::pe::options::{ParseMode, ParseOptions};
use goblin::pe::section_table::SectionTable;
use goblin::pe::tls::TlsData;
use md5::{Digest, Md5};
use std::collections::BTreeMap;

const HEADERS: &str = "pe-headers";
const IMPORTS: &str = "pe-imports";
const RESOURCES: &str = "pe-resources";

const MAX_SECTIONS: usize = 96;
const SECTION_ENTROPY_SPAN: usize = 1 << 20;
const STRING_SCAN_SPAN: usize = 4 << 20;

const IMAGE_FILE_DLL: u16 = 0x2000;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_READ: u32 = 0x4000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

const RESOLVER_APIS: [&str; 3] = ["loadlibrarya", "loadlibraryw", "getprocaddress"];
const SENSITIVE_APIS: [&str; 6] = [
    "virtualalloc",
    "virtualallocex",
    "createremotethread",
    "writeprocessmemory",
    "ntwritevirtualmemory",
    "setthreadcontext",
];
const NET_DLLS: [&str; 5] = [
    "ws2_32.dll",
    "wininet.dll",
    "winhttp.dll",
    "urlmon.dll",
    "wsock32.dll",
];
const CRYPTO_DLLS: [&str; 4] = ["advapi32.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll"];
/// Section names without a leading dot that ordinary toolchains emit.
/// A symbol table is names and small numbers. Bytes denser than this past
/// the last section are reported as an overlay, whatever the header calls them.
const SYMBOLS_MAX_ENTROPY: f64 = 6.5;
const PLAIN_SECTION_NAMES: [&str; 6] = ["INIT", "CODE", "DATA", "BSS", "_RDATA", "PAGE"];

/// True when `data` starts with an MZ header that points at a PE signature.
pub fn is_pe(data: &[u8]) -> bool {
    pe_offset(data).is_some()
}

fn pe_offset(data: &[u8]) -> Option<usize> {
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let off = u32::from_le_bytes(data.get(0x3c..0x40)?.try_into().ok()?) as usize;
    (data.get(off..off.checked_add(4)?)? == b"PE\0\0").then_some(off)
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn section_name(s: &SectionTable) -> String {
    let end = s.name.iter().position(|&b| b == 0).unwrap_or(8);
    printable_lossy(&s.name[..end])
}

/// The COFF symbol table and the string table behind it, as file offsets.
/// An unstripped build (MinGW, Go) keeps them past the last section.
struct CoffSymbols {
    start: usize,
    strings: usize,
    end: usize,
    count: u32,
}

fn coff_symbols(view: &View) -> Option<CoffSymbols> {
    let coff = &view.header.coff_header;
    let (start, count) = (
        coff.pointer_to_symbol_table as usize,
        coff.number_of_symbol_table,
    );
    if start == 0 || count == 0 {
        return None;
    }
    let strings = start.checked_add((count as usize).checked_mul(18)?)?;
    let size = view.data.get(strings..strings.checked_add(4)?)?;
    let size = u32::from_le_bytes(size.try_into().ok()?) as usize;
    let end = strings.checked_add(size.max(4))?;
    (end <= view.data.len()).then_some(CoffSymbols {
        start,
        strings,
        end,
        count,
    })
}

/// A section's name in full. Eight bytes hold a short one; a longer one is
/// kept in the COFF string table and the header says `/` and its offset
/// there, as in `/4` for `.debug_info`.
fn full_section_name(view: &View, s: &SectionTable) -> String {
    let short = section_name(s);
    let Some(offset) = short
        .strip_prefix('/')
        .and_then(|digits| digits.parse::<usize>().ok())
    else {
        return short;
    };
    let name = coff_symbols(view).and_then(|symbols| {
        let bytes = view
            .data
            .get(symbols.strings.checked_add(offset)?..symbols.end)?;
        let end = bytes.iter().take(64).position(|&b| b == 0)?;
        (end > 0).then(|| printable_lossy(&bytes[..end]))
    });
    name.unwrap_or(short)
}

/// File offset for an RVA, by the section that maps it.
fn rva_to_offset(sections: &[SectionTable], rva: u32) -> Option<usize> {
    sections.iter().find_map(|s| {
        let span = s.virtual_size.max(s.size_of_raw_data);
        let end = s.virtual_address.checked_add(span)?;
        (s.virtual_address <= rva && rva < end)
            .then(|| s.pointer_to_raw_data as usize + (rva - s.virtual_address) as usize)
    })
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x14c => "x86".into(),
        0x8664 => "x64".into(),
        0xaa64 => "ARM64".into(),
        0x1c0 | 0x1c4 => "ARM".into(),
        0x200 => "IA64".into(),
        other => format!("0x{other:x}"),
    }
}

/// What the header pass learned, for the report line and later checks.
#[derive(Debug, Default, Clone)]
pub struct PeFacts {
    pub arch: String,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub sections: usize,
    pub imphash: Option<String>,
}

struct Imports {
    /// Lower-cased DLL names, in table order.
    dlls: Vec<String>,
    /// Lower-cased function names imported by name.
    names: Vec<String>,
    by_ordinal: usize,
    total: usize,
    imphash: Option<String>,
}

fn parse_imports(
    data: &[u8],
    dd: DataDirectory,
    sections: &[SectionTable],
    file_alignment: u32,
    is_64: bool,
    opts: &ParseOptions,
) -> Result<Imports, String> {
    let table = if is_64 {
        ImportData::parse_with_opts::<u64>(data, dd, sections, file_alignment, opts)
    } else {
        ImportData::parse_with_opts::<u32>(data, dd, sections, file_alignment, opts)
    }
    .map_err(|e| e.to_string())?;

    let mut out = Imports {
        dlls: Vec::new(),
        names: Vec::new(),
        by_ordinal: 0,
        total: 0,
        imphash: None,
    };
    let mut hash_parts: Vec<String> = Vec::new();
    for entry in &table.import_data {
        let dll = entry.name.to_ascii_lowercase();
        // imphash drops the extension of the three library kinds.
        let stem = [".dll", ".ocx", ".sys"]
            .iter()
            .find_map(|ext| dll.strip_suffix(ext))
            .unwrap_or(&dll)
            .to_string();
        out.dlls.push(dll);
        for item in entry.import_lookup_table.iter().flatten() {
            out.total += 1;
            match item {
                SyntheticImportLookupTableEntry::OrdinalNumber(n) => {
                    out.by_ordinal += 1;
                    hash_parts.push(format!("{stem}.ord{n}"));
                }
                SyntheticImportLookupTableEntry::HintNameTableRVA((_, hint)) => {
                    let name = hint.name.to_ascii_lowercase();
                    hash_parts.push(format!("{stem}.{name}"));
                    out.names.push(name);
                }
            }
        }
    }
    if !hash_parts.is_empty() {
        out.imphash = Some(hex(&Md5::digest(hash_parts.join(",").as_bytes())));
    }
    Ok(out)
}

/// The import hash of a PE, if it has a readable import table.
///
/// The algorithm is the usual one (`lib.function`, lower-cased, comma-joined,
/// MD5). Imports by ordinal are written `ordN`; they are not mapped back to
/// names, so a file that imports `ws2_32`, `wsock32` or `oleaut32` by ordinal
/// hashes differently here than in tools that carry those lookup tables.
pub fn imphash(data: &[u8]) -> Option<String> {
    let view = View::parse(data).ok()?;
    view.imports().and_then(Result::ok)?.imphash
}

struct View<'a> {
    data: &'a [u8],
    header: Header<'a>,
    /// Why the DOS stub or Rich header could not be read, when that happened.
    header_note: Option<String>,
    sections: Vec<SectionTable>,
    is_64: bool,
    file_alignment: u32,
    image_base: u64,
    entry: u32,
    opts: ParseOptions,
    /// File offset of the `PE\0\0` signature, and of the section table.
    pe_off: usize,
    section_table: usize,
}

/// Size of the PE signature with the COFF header behind it, of a section
/// header, and of one entry of the data directory.
const COFF_END: usize = 24;
const SECTION_HEADER: usize = 40;
const DIR_ENTRY: usize = 8;
/// The entries of the data directory, in the format's order.
const DIR_NAMES: [&str; 15] = [
    "export table",
    "import table",
    "resource table",
    "exception table",
    "certificate table",
    "base relocation table",
    "debug directory",
    "architecture data",
    "global pointer",
    "TLS table",
    "load configuration",
    "bound imports",
    "import address table",
    "delay imports",
    "CLI header",
];

impl<'a> View<'a> {
    /// Note that the finding just added read header `index` of the section
    /// table.
    fn read_section(&self, out: &mut Out, index: usize, name: &str) {
        out.read(
            &format!("section header {} ({name})", index + 1),
            self.section_table + index * SECTION_HEADER,
            SECTION_HEADER,
        );
    }

    /// Note that the finding just added read entry `index` of the data
    /// directory: an address and a size, four bytes each.
    fn read_dir(&self, out: &mut Out, index: usize) {
        let first = self.pe_off + COFF_END + if self.is_64 { 112 } else { 96 };
        out.read(
            &format!(
                "data directory entry {index} ({})",
                DIR_NAMES.get(index).copied().unwrap_or("unnamed")
            ),
            first + index * DIR_ENTRY,
            DIR_ENTRY,
        );
    }

    fn parse(data: &'a [u8]) -> Result<Self, String> {
        let pe_off = pe_offset(data).ok_or("no PE signature")?;
        let (header, header_note) = match Header::parse(data) {
            Ok(h) => (h, None),
            // A damaged DOS stub or Rich header should not hide the rest.
            Err(first) => (
                Header::parse_without_dos(&data[pe_off..]).map_err(|e| e.to_string())?,
                Some(first.to_string()),
            ),
        };
        let optional = header
            .optional_header
            .ok_or("no optional header (object file?)")?;
        let magic = optional.standard_fields.magic;
        let is_64 = match magic {
            0x20b => true,
            0x10b => false,
            other => return Err(format!("unknown optional-header magic 0x{other:x}")),
        };

        let mut offset = pe_off + 4 + 20 + header.coff_header.size_of_optional_header as usize;
        let section_table = offset;
        let mut sections = Vec::new();
        for _ in 0..(header.coff_header.number_of_sections as usize).min(MAX_SECTIONS) {
            match SectionTable::parse(data, &mut offset, 0) {
                Ok(s) => sections.push(s),
                Err(_) => break,
            }
        }

        let mut opts = ParseOptions::default();
        opts.parse_mode = ParseMode::Permissive;
        opts.parse_attribute_certificates = false;
        Ok(View {
            data,
            header,
            header_note,
            sections,
            is_64,
            file_alignment: optional.windows_fields.file_alignment,
            image_base: optional.windows_fields.image_base,
            entry: optional.standard_fields.address_of_entry_point,
            opts,
            pe_off,
            section_table,
        })
    }

    fn dir(&self, index: usize) -> Option<DataDirectory> {
        let dirs = &self.header.optional_header.as_ref()?.data_directories;
        let (_, dd) = dirs.data_directories.get(index)?.as_ref()?;
        (dd.virtual_address != 0 || dd.size != 0).then_some(*dd)
    }

    fn imports(&self) -> Option<Result<Imports, String>> {
        let dd = self.dir(1).filter(|dd| dd.virtual_address != 0)?;
        Some(parse_imports(
            self.data,
            dd,
            &self.sections,
            self.file_alignment,
            self.is_64,
            &self.opts,
        ))
    }
}

/// The Rich header's stored key is a checksum over the DOS header and the
/// tool records. Returns the recomputed value.
fn rich_checksum(data: &[u8], dans_offset: usize, records: &[(u32, u32)]) -> u32 {
    let mut sum = dans_offset as u32;
    for (i, &b) in data.iter().enumerate().take(dans_offset) {
        if (0x3c..0x40).contains(&i) {
            continue; // e_lfanew is excluded
        }
        sum = sum.wrapping_add(u32::from(b).rotate_left(i as u32 % 32));
    }
    for &(comp_id, count) in records {
        sum = sum.wrapping_add(comp_id.rotate_left(count % 32));
    }
    sum
}

/// The Rich header between the DOS stub and the PE signature.
struct Rich {
    /// File offset of the `DanS` marker.
    dans: usize,
    key: u32,
    /// Decoded `(tool id, count)` records.
    records: Vec<(u32, u32)>,
}

fn parse_rich(data: &[u8]) -> Option<Rich> {
    let pe_off = pe_offset(data)?;
    let stub = data.get(..pe_off)?;
    let rich = memchr::memmem::find(stub.get(0x40..)?, b"Rich")? + 0x40;
    let key = u32_at(stub, rich + 4)?;
    let dans = (0x40..rich)
        .rev()
        .step_by(4)
        .map(|off| off.saturating_sub(3))
        .find(|&off| u32_at(stub, off).is_some_and(|v| v ^ key == 0x536e_6144))?;
    let records = (dans + 16..rich)
        .step_by(8)
        .filter_map(|off| Some((u32_at(stub, off)? ^ key, u32_at(stub, off + 4)? ^ key)))
        .collect();
    Some(Rich { dans, key, records })
}

fn check_rich(view: &View, out: &mut Out) {
    let Some(Rich { dans, key, records }) = parse_rich(view.data) else {
        return;
    };
    out.add(
        Info,
        "pe-rich",
        HEADERS,
        format!(
            "Rich header present: {} tool record(s) (MSVC toolchain versions and object counts)",
            records.len()
        ),
    );
    out.read("Rich header", dans, 16 + records.len() * 8 + 8);
    let computed = rich_checksum(view.data, dans, &records);
    if computed != key {
        out.add(
            Low,
            "pe-rich",
            HEADERS,
            "Rich header checksum does not match its contents — header edited or copied from another file",
        );
        out.measured(format!(
            "the checksum stored in the header is 0x{key:08X}; the one computed from the DOS header and the records is 0x{computed:08X}"
        ));
        out.read("Rich header", dans, 16 + records.len() * 8 + 8);
    }
}

fn check_timestamp(view: &View, repro: bool, out: &mut Out) {
    let stamp = view.header.coff_header.time_date_stamp;
    if stamp == 0 {
        return;
    }
    let when = utc_datetime(i64::from(stamp));
    if repro {
        out.add(
            Info,
            "pe-timestamp",
            HEADERS,
            format!(
                "PE TimeDateStamp 0x{stamp:08X} is a reproducible-build hash, not a build time"
            ),
        );
        out.read("TimeDateStamp of the COFF header", view.pe_off + 8, 4);
    } else if i64::from(stamp) > unix_now() + 86_400 || stamp < 946_684_800 {
        out.add(
            Low,
            "pe-timestamp",
            HEADERS,
            format!("PE TimeDateStamp {when} UTC is not a plausible build time — zeroed, forged or a build hash"),
        );
        out.measured(format!(
            "TimeDateStamp {stamp} is {when} UTC; a build time is taken as plausible from 2000-01-01 to one day from now"
        ));
        out.read("TimeDateStamp of the COFF header", view.pe_off + 8, 4);
    } else {
        out.add(
            Info,
            "pe-timestamp",
            HEADERS,
            format!("PE TimeDateStamp — build time: {when} UTC"),
        );
        out.read("TimeDateStamp of the COFF header", view.pe_off + 8, 4);
    }
}

fn check_sections(view: &View, out: &mut Out) {
    let data = view.data;
    for (index, s) in view.sections.iter().enumerate() {
        let name = full_section_name(view, s);
        let base = name.split('$').next().unwrap_or_default();
        let plain_ok = PLAIN_SECTION_NAMES
            .iter()
            .any(|ok| base == *ok || (*ok == "PAGE" && base.starts_with("PAGE")));
        if !base.is_empty() && !base.starts_with('.') && !plain_ok {
            out.add(
                Low,
                "pe-section",
                HEADERS,
                format!("non-standard section name: '{name}'"),
            );
            view.read_section(out, index, &name);
        }
        let c = s.characteristics;
        if c & SCN_MEM_EXECUTE != 0 && c & SCN_MEM_READ != 0 && c & SCN_MEM_WRITE != 0 {
            out.add(
                Med,
                "pe-section",
                HEADERS,
                format!("section '{name}' is RWX (writable and executable) — self-modifying or unpacking code"),
            );
            out.field(format!(
                "Characteristics 0x{c:08X} of the section header: the read (0x40000000), write (0x80000000) and execute (0x20000000) bits are all set"
            ));
            view.read_section(out, index, &name);
        }
        if s.size_of_raw_data > 0 {
            let start = (s.pointer_to_raw_data as usize).min(data.len());
            let len = (s.size_of_raw_data as usize).min(SECTION_ENTROPY_SPAN);
            let end = start.saturating_add(len).min(data.len());
            let e = entropy(&data[start..end]);
            if e > 7.3 {
                out.add(
                    Med,
                    "pe-entropy",
                    HEADERS,
                    format!("section '{name}' entropy {e:.2} — packed or encrypted? (normal .text is ~6)"),
                );
                out.measured(format!(
                    "entropy {e:.2} bits a byte over the first {} bytes of the section's data; the limit is 7.30",
                    end - start
                ));
                view.read_section(out, index, &name);
                out.read(&format!("data of section {name}"), start, end - start);
            }
        }
    }

    if view.entry != 0 {
        let home = view.sections.iter().enumerate().find(|(_, s)| {
            let end = s.virtual_address.saturating_add(s.virtual_size.max(1));
            s.virtual_address <= view.entry && view.entry < end
        });
        if let Some((index, s)) = home {
            let name = section_name(s);
            if !name.starts_with(".text") && !plain_section_is_code(&name) {
                out.add(
                    Low,
                    "pe-entry",
                    HEADERS,
                    format!(
                        "entry point in '{name}' (0x{:X}), not .text — a relocated entry is a packer/loader trait",
                        view.entry
                    ),
                );
                out.read(
                    "AddressOfEntryPoint of the optional header",
                    view.pe_off + COFF_END + 16,
                    4,
                );
                view.read_section(out, index, &name);
                if let Some(code) = rva_to_offset(&view.sections, view.entry) {
                    out.read("code at the entry point", code, 16);
                }
            }
        }
    }
}

/// Code sections some toolchains name without `.text`: drivers (`INIT`,
/// `PAGE`) and Delphi (`CODE`).
fn plain_section_is_code(name: &str) -> bool {
    name == "INIT" || name == "CODE" || name.starts_with("PAGE")
}

fn check_overlay(view: &View, out: &mut Out) {
    let mut end = view
        .sections
        .iter()
        .map(|s| u64::from(s.pointer_to_raw_data) + u64::from(s.size_of_raw_data))
        .max()
        .unwrap_or(0);
    // An unstripped build keeps its symbol table right behind the last
    // section. That is part of the format, not appended data: as long as it
    // starts there and reads like tables, not like a packed payload.
    if let Some(symbols) = coff_symbols(view) {
        let gap = (symbols.start as u64).checked_sub(end);
        let slack = u64::from(view.file_alignment.clamp(512, 4096));
        let density = entropy(&view.data[symbols.start..symbols.end]);
        if gap.is_some_and(|gap| gap <= slack) && density < SYMBOLS_MAX_ENTROPY {
            end = symbols.end as u64;
            out.add(
                Info,
                "pe-symbols",
                HEADERS,
                format!(
                    "COFF symbol table past the last section ({} symbols, {} bytes): the build was not stripped",
                    symbols.count,
                    symbols.end - symbols.start
                ),
            );
            out.measured(format!(
                "entropy {density:.2} bits a byte; under {SYMBOLS_MAX_ENTROPY:.2} the bytes are read as a symbol table, not as appended data"
            ));
            out.read(
                "PointerToSymbolTable and NumberOfSymbols of the COFF header",
                view.pe_off + 12,
                8,
            );
            out.read(
                "COFF symbol table",
                symbols.start,
                symbols.end - symbols.start,
            );
        }
    }
    // The certificate table's "address" is a file offset; signatures sit
    // past the last section and are not an overlay.
    if let Some(cert) = view.dir(4).filter(|dd| dd.size != 0) {
        end = end.max(u64::from(cert.virtual_address) + u64::from(cert.size));
        out.add(
            Info,
            "pe-signature",
            HEADERS,
            format!(
                "Authenticode signature directory present ({} bytes) — not verified here",
                cert.size
            ),
        );
        view.read_dir(out, 4);
        out.read(
            "certificate table",
            cert.virtual_address as usize,
            cert.size as usize,
        );
    }
    let len = view.data.len() as u64;
    if len > end && len - end > 64 {
        out.add(
            Med,
            "pe-overlay",
            HEADERS,
            format!(
                "overlay: {} bytes appended past the last section (embedded data or an installer payload? carve with: dd skip={end} iflag=skip_bytes)",
                len - end
            ),
        );
        out.measured(format!(
            "{} bytes past offset {end}, where the last section, symbol table or signature ends; more than 64 is reported",
            len - end
        ));
        out.read("appended bytes", end as usize, (len - end) as usize);
    }
}

fn windows_guid(g: &[u8; 16]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{}-{}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        hex(&g[8..10]).to_ascii_uppercase(),
        hex(&g[10..16]).to_ascii_uppercase(),
    )
}

fn pdb_path_finding(data: &[u8], raw: &[u8], format: &str, out: &mut Out) {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let path = printable_lossy(&raw[..end]);
    if path.is_empty() {
        return;
    }
    let lower = path.to_ascii_lowercase();
    let absolute = lower.contains(":\\") || lower.starts_with("\\\\") || lower.starts_with('/');
    let personal = lower.contains("\\users\\")
        || lower.contains("\\documents and settings\\")
        || lower.contains("/home/")
        || lower.contains("/users/");
    // Where a program was built says who built it, not what it does.
    let (severity, note) = if personal {
        (Low, "names a user profile on the build machine")
    } else if absolute {
        (Info, "absolute build path")
    } else {
        (Info, "file name only")
    };
    out.add(
        severity,
        "pe-pdb",
        HEADERS,
        format!("PDB path in the debug directory ({format}, {note}): {path}"),
    );
    if let Some(offset) = offset_in(data, &raw[..end]) {
        out.read("path in the CodeView record", offset, end);
    }
}

/// Returns true when the debug directory marks the build as reproducible.
fn check_debug(view: &View, out: &mut Out) -> bool {
    let Some(dd) = view.dir(6).filter(|dd| dd.size != 0) else {
        return false;
    };
    let debug = match DebugData::parse_with_opts(
        view.data,
        dd,
        &view.sections,
        view.file_alignment,
        &view.opts,
    ) {
        Ok(d) => d,
        Err(err) => {
            out.skip("pe-debug", format!("debug directory unreadable: {err}"));
            return false;
        }
    };
    if let Some(cv) = &debug.codeview_pdb70_debug_info {
        out.add(
            Info,
            "pe-pdb",
            HEADERS,
            format!(
                "PDB GUID {} (age {}) — the key a symbol store files this build under",
                windows_guid(&cv.signature),
                cv.age
            ),
        );
        view.read_dir(out, 6);
        // The record is "RSDS", the GUID and the age, then the path.
        if let Some(path) = offset_in(view.data, cv.filename).filter(|&p| p >= 24) {
            out.read("CodeView record: RSDS, GUID and age", path - 24, 24);
        }
        pdb_path_finding(view.data, cv.filename, "RSDS", out);
    }
    if let Some(cv) = &debug.codeview_pdb20_debug_info {
        pdb_path_finding(view.data, cv.filename, "NB10", out);
    }
    debug.repro_info.is_some()
}

fn check_tls(view: &View, out: &mut Out) {
    let Some(dd) = view
        .dir(9)
        .filter(|dd| dd.virtual_address != 0 && dd.size != 0)
    else {
        return;
    };
    let callbacks = TlsData::parse_with_opts(
        view.data,
        view.image_base,
        &dd,
        &view.sections,
        view.file_alignment,
        &view.opts,
        view.is_64,
    )
    .ok()
    .flatten()
    .map(|t| t.callbacks.len());
    match callbacks {
        Some(0) => out.add(Info, "pe-tls", HEADERS, "TLS directory present, no callbacks"),
        Some(n) => out.add(
            Low,
            "pe-tls",
            HEADERS,
            format!("TLS directory with {n} callback(s) — code that runs before the entry point (common in anti-debug and unpacking stubs)"),
        ),
        None => out.add(
            Low,
            "pe-tls",
            HEADERS,
            "TLS directory present but unreadable (callbacks are common in anti-debug and unpacking stubs)",
        ),
    }
    if let Some(n) = callbacks {
        out.measured(format!(
            "{n} callback address(es) in the TLS directory's callback array; any is reported"
        ));
    }
    view.read_dir(out, 9);
    if let Some(table) = rva_to_offset(&view.sections, dd.virtual_address) {
        out.read(
            "TLS directory",
            table,
            (dd.size as usize).min(if view.is_64 { 40 } else { 24 }),
        );
    }
}

fn check_string_only_apis(view: &View, imports: Option<&Imports>, out: &mut Out) {
    let span = &view.data[..view.data.len().min(STRING_SCAN_SPAN)];
    // Where the first string that names each API is, and how long it is.
    let mut resolver_seen = [None; RESOLVER_APIS.len()];
    let mut sensitive_seen = [None; SENSITIVE_APIS.len()];
    for run in printable_runs(span, 6).filter(|r| r.len() < 40) {
        let s = run.to_ascii_lowercase();
        let Ok(s) = std::str::from_utf8(&s) else {
            continue;
        };
        let place = offset_in(span, run).map(|at| (at, run.len()));
        for (i, api) in RESOLVER_APIS.iter().enumerate() {
            if resolver_seen[i].is_none() && (s == *api || (s.len() < 32 && s.contains(api))) {
                resolver_seen[i] = place;
            }
        }
        for (i, api) in SENSITIVE_APIS.iter().enumerate() {
            if sensitive_seen[i].is_none() && s.contains(api) {
                sensitive_seen[i] = place;
            }
        }
    }
    let imported = |api: &str| {
        imports.is_some_and(|i| {
            i.names.iter().any(|n| n.contains(api)) || i.dlls.iter().any(|d| d.contains(api))
        })
    };
    for (i, api) in RESOLVER_APIS.iter().enumerate() {
        if let Some((at, len)) = resolver_seen[i].filter(|_| !imported(api)) {
            out.add(
                Med,
                "pe-dynres",
                HEADERS,
                format!("'{api}' referenced in strings but not in the import table — possible runtime API resolution"),
            );
            out.field(match imports {
                Some(i) => format!(
                    "the import table: {} function(s) from {} DLL(s), none with this name",
                    i.total,
                    i.dlls.len()
                ),
                None => "the import table: none could be read".to_string(),
            });
            out.at("the string", at, len);
        }
    }
    for (i, api) in SENSITIVE_APIS.iter().enumerate() {
        if let Some((at, len)) = sensitive_seen[i].filter(|_| !imported(api)) {
            out.add(
                Low,
                "pe-dynres",
                HEADERS,
                format!("'{api}' in strings but not imported — possible runtime API resolution"),
            );
            out.field(match imports {
                Some(i) => format!(
                    "the import table: {} function(s) from {} DLL(s), none with this name",
                    i.total,
                    i.dlls.len()
                ),
                None => "the import table: none could be read".to_string(),
            });
            out.at("the string", at, len);
        }
    }
}

fn check_import_shape(imports: &Imports, out: &mut Out) {
    if imports.total > 0 && imports.by_ordinal == imports.total {
        out.add(
            Low,
            "pe-imports",
            HEADERS,
            format!(
                "ordinal-only imports ({}) — proxy-DLL or hijack pattern",
                imports.total
            ),
        );
        out.measured(format!(
            "{} of {} imported functions are imported by number, not by name; all of them is reported",
            imports.by_ordinal, imports.total
        ));
    }
    let mut stack: Vec<&str> = imports
        .dlls
        .iter()
        .map(String::as_str)
        .filter(|d| NET_DLLS.contains(d) || CRYPTO_DLLS.contains(d))
        .collect();
    stack.sort_unstable();
    stack.dedup();
    if stack.iter().any(|d| NET_DLLS.contains(d)) && stack.iter().any(|d| CRYPTO_DLLS.contains(d)) {
        out.add(
            Info,
            "pe-imports",
            HEADERS,
            format!(
                "network + crypto import stack ({}) — possible remote-communications capability",
                stack.join(", ")
            ),
        );
        out.field(format!(
            "DLL names in the import table: {}",
            stack.join(", ")
        ));
    }
}

/// Imported API sets that add up to a capability (default profile and up).
fn check_import_capabilities(imports: &Imports, out: &mut Out) {
    let has = |needles: &[&str]| {
        imports
            .names
            .iter()
            .any(|n| needles.iter().any(|needle| n.contains(needle)))
    };
    // The imported names a finding rests on, as the import table has them.
    let named = |needles: &[&str]| {
        let names: Vec<&str> = imports
            .names
            .iter()
            .filter(|n| needles.iter().any(|needle| n.contains(needle)))
            .map(String::as_str)
            .take(8)
            .collect();
        format!("function names in the import table: {}", names.join(", "))
    };
    const INJECT: [&str; 7] = [
        "virtualalloc",
        "writeprocessmemory",
        "ntwritevirtualmemory",
        "createremotethread",
        "ntcreatethreadex",
        "setthreadcontext",
        "rtlcreateuserthread",
    ];
    let alloc = has(&["virtualalloc"]);
    let write = has(&["writeprocessmemory", "ntwritevirtualmemory"]);
    let thread = has(&[
        "createremotethread",
        "ntcreatethreadex",
        "setthreadcontext",
        "rtlcreateuserthread",
    ]);
    if alloc && write && thread {
        out.add(
            Med,
            "import-injection",
            IMPORTS,
            "process-injection API set imported (allocate + write + thread)",
        );
        out.field(named(&INJECT));
    } else if alloc && write {
        out.add(
            Low,
            "import-injection",
            IMPORTS,
            "memory allocation and write APIs imported",
        );
        out.field(named(&INJECT[..3]));
    }
    if has(&["setwindowshookex"]) {
        out.add(
            Low,
            "import-hook",
            IMPORTS,
            "SetWindowsHookEx imported (hook capability)",
        );
        out.field(named(&["setwindowshookex"]));
    }
    if has(&["getasynckeystate"]) {
        out.add(
            Low,
            "import-keylog",
            IMPORTS,
            "GetAsyncKeyState imported (keystroke capture)",
        );
        out.field(named(&["getasynckeystate"]));
    }
    if has(&["winexec", "shellexecute"]) {
        out.add(
            Info,
            "import-exec",
            IMPORTS,
            "WinExec/ShellExecute imported (process launch)",
        );
        out.field(named(&["winexec", "shellexecute"]));
    }
}

/// The metadata of a managed program: the file from the metadata root on.
/// `Err` says why the CLI header led nowhere.
fn clr_metadata<'a>(view: &View<'a>) -> Result<&'a [u8], &'static str> {
    let header = view
        .dir(14)
        .and_then(|dir| rva_to_offset(&view.sections, dir.virtual_address))
        .ok_or("the CLI header is outside every section")?;
    let rva = u32_at(view.data, header + 8).ok_or("the CLI header is cut short")?;
    rva_to_offset(&view.sections, rva)
        .and_then(|at| view.data.get(at..))
        .filter(|meta| !meta.is_empty())
        .ok_or("the CLI header points at metadata outside the file")
}

/// The metadata of a managed program, for a caller that has only the file.
pub fn managed_metadata(data: &[u8]) -> Option<&[u8]> {
    let view = View::parse(data).ok()?;
    clr_metadata(&view).ok()
}

/// Header, section, debug, TLS and import checks. `capabilities` adds the
/// imported-API-set checks of the default profile.
pub fn check(data: &[u8], capabilities: bool, out: &mut Out) -> Option<PeFacts> {
    let view = match View::parse(data) {
        Ok(v) => v,
        Err(err) => {
            out.skip(HEADERS, format!("PE parse error: {err}"));
            return None;
        }
    };
    let coff = &view.header.coff_header;
    let mut facts = PeFacts {
        arch: machine_name(coff.machine),
        is_dll: coff.characteristics & IMAGE_FILE_DLL != 0,
        is_dotnet: view.dir(14).is_some_and(|dd| dd.virtual_address != 0),
        sections: view.sections.len(),
        imphash: None,
    };
    out.add(
        Info,
        "pe-info",
        HEADERS,
        format!(
            "{} {}, {} sections",
            if view.is_64 { "PE32+" } else { "PE32" },
            facts.arch,
            facts.sections
        ),
    );
    out.read("PE signature and COFF header", view.pe_off, COFF_END);
    out.read("magic of the optional header", view.pe_off + COFF_END, 2);
    if let Some(note) = &view.header_note {
        out.add(
            Low,
            "pe-malformed",
            HEADERS,
            format!("DOS stub or Rich header is malformed ({note}) — header edited or built by an unusual tool"),
        );
        out.read("DOS header and stub", 0, view.pe_off);
    }
    if (coff.number_of_sections as usize) != view.sections.len() {
        out.add(
            Low,
            "pe-malformed",
            HEADERS,
            format!(
                "header declares {} sections but only {} could be read",
                coff.number_of_sections,
                view.sections.len()
            ),
        );
        out.measured(format!(
            "NumberOfSections is {}; {} section headers fit in the file (at most {MAX_SECTIONS} are read)",
            coff.number_of_sections,
            view.sections.len()
        ));
        out.read("NumberOfSections of the COFF header", view.pe_off + 6, 2);
    }
    if facts.is_dll && view.dir(5).is_none_or(|dd| dd.size == 0) {
        out.add(
            Info,
            "pe-reloc",
            HEADERS,
            "DLL without relocations — it cannot be rebased, so no ASLR for this module",
        );
        out.field(format!(
            "Characteristics 0x{:04X} of the COFF header has the DLL bit (0x2000)",
            coff.characteristics
        ));
        view.read_dir(out, 5);
    }

    let repro = check_debug(&view, out);
    check_timestamp(&view, repro, out);
    check_rich(&view, out);
    if facts.is_dotnet {
        out.add(
            Info,
            "pe-dotnet",
            HEADERS,
            ".NET assembly (managed) — CLI header present",
        );
        view.read_dir(out, 14);
        crate::dotnet::check(clr_metadata(&view), capabilities, out);
    }
    check_sections(&view, out);
    check_overlay(&view, out);
    check_tls(&view, out);
    if view
        .dir(0)
        .is_some_and(|dd| dd.virtual_address != 0 && dd.size != 0)
    {
        if facts.is_dll {
            out.add(Info, "pe-exports", HEADERS, "export table present");
            view.read_dir(out, 0);
        } else {
            out.add(
                Low,
                "pe-exports",
                HEADERS,
                "export table present in an EXE — unusual outside plug-in hosts and packers",
            );
            out.field(format!(
                "Characteristics 0x{:04X} of the COFF header has no DLL bit (0x2000)",
                coff.characteristics
            ));
            view.read_dir(out, 0);
        }
    }

    let imports = match view.imports() {
        Some(Ok(i)) => Some(i),
        Some(Err(err)) => {
            out.add(
                Low,
                "pe-malformed",
                HEADERS,
                format!("import table could not be read ({err}) — damaged, packed or deliberately malformed"),
            );
            view.read_dir(out, 1);
            None
        }
        None => None,
    };
    if let Some(i) = &imports {
        let first = out.findings.len();
        check_import_shape(i, out);
        if let Some(h) = &i.imphash {
            out.add(Info, "pe-imphash", HEADERS, format!("imphash {h}"));
            out.field(format!(
                "the import table in its own order: {} function(s) from {} DLL(s), hashed with MD5",
                i.total,
                i.dlls.len()
            ));
        }
        facts.imphash = i.imphash.clone();
        if capabilities {
            check_import_capabilities(i, out);
        }
        // Every finding above read the import table.
        let table = view.dir(1).and_then(|dd| {
            Some((
                rva_to_offset(&view.sections, dd.virtual_address)?,
                dd.size as usize,
            ))
        });
        if let Some((offset, len)) = table {
            out.read_since(first, "import directory table", offset, len);
        }
    }
    check_string_only_apis(&view, imports.as_ref(), out);
    Some(facts)
}

// ---------------------------------------------------------------- resources

const RT_ICON: u32 = 3;
const RT_STRING: u32 = 6;
const RT_RCDATA: u32 = 10;
const RT_GROUP_ICON: u32 = 14;
const RT_VERSION: u32 = 16;
const RT_MANIFEST: u32 = 24;
const MAX_LEAVES: usize = 512;

const VERSION_KEYS: [&str; 11] = [
    "CompanyName",
    "FileDescription",
    "FileVersion",
    "InternalName",
    "OriginalFilename",
    "ProductName",
    "ProductVersion",
    "LegalCopyright",
    "Comments",
    "PrivateBuild",
    "SpecialBuild",
];

fn resource_type_name(id: u32) -> String {
    match id {
        1 => "cursor".into(),
        2 => "bitmap".into(),
        3 => "icon".into(),
        4 => "menu".into(),
        5 => "dialog".into(),
        6 => "stringtable".into(),
        7 => "fontdir".into(),
        9 => "accelerator".into(),
        10 => "rcdata".into(),
        12 => "group_cursor".into(),
        14 => "group_icon".into(),
        16 => "version".into(),
        23 => "html".into(),
        24 => "manifest".into(),
        other => format!("type{other}"),
    }
}

struct Leaf {
    /// Numeric resource type; 0 for a named type.
    type_id: u32,
    offset: usize,
    size: usize,
}

struct ResourceWalk<'a> {
    data: &'a [u8],
    sections: &'a [SectionTable],
    base: usize,
    leaves: Vec<Leaf>,
    timestamp: u32,
}

impl ResourceWalk<'_> {
    fn walk(&mut self, off: usize, level: u8, type_id: u32) {
        if level > 3 || self.leaves.len() > MAX_LEAVES {
            return;
        }
        let (Some(stamp), Some(named), Some(ids)) = (
            u32_at(self.data, off + 4),
            u16_at(self.data, off + 12),
            u16_at(self.data, off + 14),
        ) else {
            return;
        };
        if level == 0 && stamp != 0 {
            self.timestamp = stamp;
        }
        for i in 0..(usize::from(named) + usize::from(ids)) {
            let entry = off + 16 + i * 8;
            let (Some(name_id), Some(target)) =
                (u32_at(self.data, entry), u32_at(self.data, entry + 4))
            else {
                return;
            };
            if target & 0x8000_0000 != 0 {
                let next = self.base + (target & 0x7fff_ffff) as usize;
                // A named type has the high bit set; it has no numeric id.
                let tid = if level == 0 {
                    if name_id & 0x8000_0000 != 0 {
                        0
                    } else {
                        name_id
                    }
                } else {
                    type_id
                };
                self.walk(next, level + 1, tid);
            } else {
                let leaf = self.base + target as usize;
                let (Some(rva), Some(size)) =
                    (u32_at(self.data, leaf), u32_at(self.data, leaf + 4))
                else {
                    continue;
                };
                if let Some(offset) = rva_to_offset(self.sections, rva) {
                    self.leaves.push(Leaf {
                        type_id,
                        offset,
                        size: size as usize,
                    });
                }
            }
        }
    }
}

fn utf16le_lossy(blob: &[u8]) -> String {
    let units: Vec<u16> = blob
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    char::decode_utf16(units).filter_map(Result::ok).collect()
}

/// VERSIONINFO string pairs, by scanning the block's NUL-separated tokens.
fn version_pairs(blob: &[u8]) -> BTreeMap<&'static str, String> {
    let text = utf16le_lossy(blob);
    let tokens: Vec<&str> = text.split('\0').map(str::trim).collect();
    let mut pairs = BTreeMap::new();
    for (i, token) in tokens.iter().enumerate() {
        if let Some(key) = VERSION_KEYS.iter().find(|k| *k == token) {
            // The value is the next non-empty token (padding leaves empty ones between).
            if let Some(value) = tokens[i + 1..]
                .iter()
                .take(3)
                .find(|t| !t.is_empty())
                .filter(|t| !VERSION_KEYS.contains(t))
            {
                pairs.insert(*key, (*value).to_string());
            }
        }
    }
    pairs
}

fn looks_like_hash_name(file_name: &str) -> bool {
    let stem = file_name.split('.').next().unwrap_or_default();
    matches!(stem.len(), 32 | 40 | 64) && stem.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Resource-tree checks: VERSIONINFO, manifest, embedded blobs, icons.
pub fn check_resources(data: &[u8], file_name: &str, out: &mut Out) {
    let view = match View::parse(data) {
        Ok(v) => v,
        Err(_) => return, // already reported by the header check
    };
    let Some(dd) = view.dir(2).filter(|dd| dd.virtual_address != 0) else {
        return;
    };
    let Some(base) = rva_to_offset(&view.sections, dd.virtual_address) else {
        out.skip(
            RESOURCES,
            "resource directory RVA is not mapped by any section",
        );
        return;
    };
    let mut walk = ResourceWalk {
        data,
        sections: &view.sections,
        base,
        leaves: Vec::new(),
        timestamp: 0,
    };
    walk.walk(base, 0, 0);
    let first = out.findings.len();

    if walk.timestamp != 0 {
        out.add(
            Info,
            "rsrc-timestamp",
            RESOURCES,
            format!(
                "resource directory TimeDateStamp set — {} UTC (resource compile time)",
                utc_datetime(i64::from(walk.timestamp))
            ),
        );
        out.read("TimeDateStamp of the resource directory", base + 4, 4);
    }

    let mut kinds: BTreeMap<u32, usize> = BTreeMap::new();
    for leaf in &walk.leaves {
        *kinds.entry(leaf.type_id).or_default() += 1;
        let start = leaf.offset.min(data.len());
        let end = start.saturating_add(leaf.size).min(data.len());
        let blob = &data[start..end];
        let type_name = resource_type_name(leaf.type_id);

        if leaf.type_id == RT_VERSION {
            let pairs = version_pairs(blob);
            if let Some(original) = pairs.get("OriginalFilename")
                && !original.eq_ignore_ascii_case(file_name)
            {
                if looks_like_hash_name(file_name) {
                    out.add(
                        Info,
                        "rsrc-version",
                        RESOURCES,
                        format!(
                            "OriginalFilename '{original}' (the file on disk is named by hash)"
                        ),
                    );
                    out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
                } else {
                    out.add(
                        Med,
                        "rsrc-version",
                        RESOURCES,
                        format!("OriginalFilename '{original}' != '{file_name}' — renamed file, or metadata copied from another product"),
                    );
                    out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
                }
            }
            let shown: Vec<String> = ["CompanyName", "FileDescription", "ProductName"]
                .iter()
                .filter_map(|k| pairs.get(k).map(|v| format!("{k}='{v}'")))
                .collect();
            if !shown.is_empty() {
                out.add(
                    Info,
                    "rsrc-version",
                    RESOURCES,
                    format!("version info: {}", shown.join(", ")),
                );
                out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
            }
            let all = pairs
                .values()
                .map(|v| v.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            if all.contains("msys2") || all.contains("mingw") {
                out.add(
                    Info,
                    "rsrc-version",
                    RESOURCES,
                    "default MinGW version info present",
                );
                out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
            }
        }

        if leaf.type_id == RT_MANIFEST {
            let manifest = String::from_utf8_lossy(blob).to_ascii_lowercase();
            if manifest.contains("requireadministrator") {
                out.add(
                    Med,
                    "rsrc-manifest",
                    RESOURCES,
                    "manifest: requireAdministrator — the program demands elevation at launch",
                );
                let word: &[u8] = if manifest.contains("requireadministrator") {
                    b"requireadministrator"
                } else {
                    b"highestavailable"
                };
                match memchr::memmem::find(manifest.as_bytes(), word)
                    .filter(|_| manifest.len() == blob.len())
                {
                    Some(at) => out.at(
                        "requestedExecutionLevel in the manifest",
                        start + at,
                        word.len(),
                    ),
                    None => out.read(&format!("{type_name} resource"), leaf.offset, leaf.size),
                }
            } else if manifest.contains("highestavailable") {
                out.add(
                    Low,
                    "rsrc-manifest",
                    RESOURCES,
                    "manifest: highestAvailable execution level",
                );
                let word: &[u8] = if manifest.contains("requireadministrator") {
                    b"requireadministrator"
                } else {
                    b"highestavailable"
                };
                match memchr::memmem::find(manifest.as_bytes(), word)
                    .filter(|_| manifest.len() == blob.len())
                {
                    Some(at) => out.at(
                        "requestedExecutionLevel in the manifest",
                        start + at,
                        word.len(),
                    ),
                    None => out.read(&format!("{type_name} resource"), leaf.offset, leaf.size),
                }
            }
        }

        if leaf.type_id == RT_RCDATA || leaf.size >= 512 {
            let archive = [
                (&b"PK\x03\x04"[..], "ZIP"),
                (&b"Rar!\x1a\x07"[..], "RAR"),
                (&b"7z\xbc\xaf\x27\x1c"[..], "7zip"),
                (&b"MSCF"[..], "CAB"),
            ]
            .into_iter()
            .find(|(magic, _)| blob.starts_with(magic));
            if let Some((_, name)) = archive {
                out.add(
                    Med,
                    "rsrc-embedded",
                    RESOURCES,
                    format!(
                        "embedded {name} inside {type_name} resource (file offset 0x{:X}, {} bytes)",
                        leaf.offset, leaf.size
                    ),
                );
                out.field(format!(
                    "the first bytes of the resource are the {name} signature"
                ));
                out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
            } else if blob.starts_with(b"MZ") && is_pe(blob) {
                out.add(
                    Med,
                    "rsrc-embedded",
                    RESOURCES,
                    format!(
                        "embedded PE inside {type_name} resource (file offset 0x{:X}, {} bytes)",
                        leaf.offset, leaf.size
                    ),
                );
                out.field("the resource starts with an MZ header that points at a PE signature");
                out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
            } else if leaf.size >= 1024 && leaf.type_id != RT_ICON {
                let e = entropy(blob);
                if e >= 7.2 {
                    out.add(
                        Low,
                        "rsrc-embedded",
                        RESOURCES,
                        format!(
                            "high-entropy {type_name} blob ({} bytes, entropy {e:.2}) — embedded encrypted or compressed data?",
                            leaf.size
                        ),
                    );
                    out.measured(format!(
                        "entropy {e:.2} bits a byte over {} bytes; the limit is 7.20, for a resource of 1024 bytes or more",
                        blob.len()
                    ));
                    out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
                }
            }
        }

        if leaf.type_id == RT_STRING {
            let text = utf16le_lossy(blob);
            if text.contains(":\\") || text.contains("\\\\") {
                let flat: String = text
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                out.add(
                    Low,
                    "rsrc-strings",
                    RESOURCES,
                    format!(
                        "path-like strings in string table: {}",
                        truncate_chars(flat.trim(), 60)
                    ),
                );
                out.read(&format!("{type_name} resource"), leaf.offset, leaf.size);
            }
        }
    }

    // Every finding above came by way of the resource directory.
    out.read_since(first, "root of the resource directory", base, 16);
    let icons =
        kinds.get(&RT_ICON).copied().unwrap_or(0) + kinds.get(&RT_GROUP_ICON).copied().unwrap_or(0);
    if icons > 0 {
        out.add(
            Info,
            "rsrc-icons",
            RESOURCES,
            format!("icon resources present ({icons}) — a reused icon links samples"),
        );
        out.measured(format!(
            "{icons} resource(s) of type icon or icon group in the resource directory"
        ));
        out.read("root of the resource directory", base, 16);
        view.read_dir(out, 2);
    }
    if !walk.leaves.is_empty() {
        let summary: Vec<String> = kinds
            .iter()
            .map(|(t, n)| format!("{}x{n}", resource_type_name(*t)))
            .collect();
        out.add(
            Info,
            "rsrc-summary",
            RESOURCES,
            format!(
                "resources: {} entries — {}",
                walk.leaves.len(),
                summary.join(", ")
            ),
        );
        out.measured(format!(
            "{} resource(s) reached from the resource directory (at most {MAX_LEAVES} are read)",
            walk.leaves.len()
        ));
        out.read("root of the resource directory", base, 16);
        view.read_dir(out, 2);
    }
}
