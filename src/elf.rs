//! ELF structure: Linux and other Unix programs, libraries and kernel
//! modules.

use crate::evidence::KEPT;
use crate::finding::Out;
use crate::formats::shown;
use crate::severity::Severity::{Info, Low, Med};
use crate::util::{entropy, offset_in};
use goblin::elf::Elf;
use goblin::elf::dynamic::{DT_RPATH, DT_RUNPATH};
use goblin::elf::header::{ET_CORE, ET_DYN, ET_EXEC, ET_REL};
use goblin::elf::program_header::{
    PF_W, PF_X, PT_DYNAMIC, PT_GNU_STACK, PT_INTERP, PT_LOAD, pt_to_str,
};
use memchr::memmem;

const CHECK: &str = "elf";
/// A loaded segment at or above this is packed or encrypted.
const PACKED_ENTROPY: f64 = 7.2;

/// Imported functions that say what a program can do. The flag marks the
/// ones that are rare outside tools made for it.
const IMPORTS: [(&str, &str, bool); 5] = [
    ("ptrace", "controls or detects a debugger", false),
    (
        "memfd_create",
        "runs code from memory, with no file on disk",
        true,
    ),
    ("process_vm_writev", "writes into another process", true),
    ("init_module", "loads a kernel module", true),
    ("finit_module", "loads a kernel module", true),
];

fn machine(e_machine: u16) -> String {
    match e_machine {
        0x03 => "x86".into(),
        0x08 => "MIPS".into(),
        0x14 => "PowerPC".into(),
        0x15 => "PowerPC64".into(),
        0x28 => "ARM".into(),
        0x3e => "x86-64".into(),
        0xb7 => "AArch64".into(),
        0xf3 => "RISC-V".into(),
        other => format!("machine {other}"),
    }
}

/// Sizes of the structures of the two ELF classes, and where the fields of
/// the ELF header are that the checks read: an offset and a length each.
struct Sizes {
    header: usize,
    program_header: usize,
    section_header: usize,
    symbol: usize,
    dynamic_entry: usize,
    e_entry: (usize, usize),
    e_shoff: (usize, usize),
    e_shnum: (usize, usize),
}

const ELF64: Sizes = Sizes {
    header: 64,
    program_header: 56,
    section_header: 64,
    symbol: 24,
    dynamic_entry: 16,
    e_entry: (24, 8),
    e_shoff: (40, 8),
    e_shnum: (60, 2),
};
const ELF32: Sizes = Sizes {
    header: 52,
    program_header: 32,
    section_header: 40,
    symbol: 16,
    dynamic_entry: 8,
    e_entry: (24, 4),
    e_shoff: (32, 4),
    e_shnum: (48, 2),
};
/// `e_type` is at the same place in both classes.
const E_TYPE: (usize, usize) = (16, 2);

fn sizes(is_64: bool) -> &'static Sizes {
    if is_64 { &ELF64 } else { &ELF32 }
}

/// Where entry `index` of a table is, when the table starts at `table` and
/// its entries are `size` bytes each.
fn entry_at(table: u64, index: usize, size: usize) -> Option<usize> {
    usize::try_from(table)
        .ok()?
        .checked_add(index.checked_mul(size)?)
}

/// Note that the finding just added read entry `index` of the program
/// header table.
fn read_program_header(elf: &Elf, out: &mut Out, index: usize) {
    let size = sizes(elf.is_64).program_header;
    if let Some(p) = elf.program_headers.get(index)
        && let Some(offset) = entry_at(elf.header.e_phoff, index, size)
    {
        out.read(
            &format!("program header {index} ({})", pt_to_str(p.p_type)),
            offset,
            size,
        );
    }
}

/// A library search path any user can plant a file in.
fn writable_by_anyone(path: &str) -> bool {
    path.is_empty()
        || (!path.starts_with('/')
            && !path.starts_with("$ORIGIN")
            && !path.starts_with("${ORIGIN}"))
        || ["/tmp", "/var/tmp", "/dev/shm", "/home/"]
            .iter()
            .any(|dir| path.starts_with(dir))
}

pub fn check(data: &[u8], out: &mut Out) {
    let elf = match Elf::parse(data) {
        Ok(elf) => elf,
        Err(error) => {
            out.add(
                Low,
                "elf-damaged",
                CHECK,
                "an ELF header, but the rest cannot be read (cut short, or built to break tools)",
            );
            out.field(format!("reading the file stopped with: {error}"));
            // EI_CLASS, the fifth byte, says which of the two headers it is.
            out.read("ELF header", 0, sizes(data.get(4) != Some(&1)).header);
            return;
        }
    };
    let header = &elf.header;
    let sizes = sizes(elf.is_64);
    let kind = match header.e_type {
        ET_EXEC => "program",
        ET_DYN if elf.interpreter.is_some() => "program (position-independent)",
        ET_DYN => "shared library",
        ET_REL => "object file",
        ET_CORE => "core dump",
        _ => "file",
    };
    let stripped = elf.syms.is_empty();
    out.add(
        Info,
        "elf-info",
        CHECK,
        format!(
            "ELF{} {} {kind}, {}, {}",
            if elf.is_64 { 64 } else { 32 },
            machine(header.e_machine),
            if elf.libraries.is_empty() && elf.interpreter.is_none() {
                "statically linked".to_string()
            } else {
                format!("{} libraries", elf.libraries.len())
            },
            if stripped { "stripped" } else { "with symbols" }
        ),
    );
    out.field(format!(
        "e_type {} and e_machine {} of the ELF header; {} DT_NEEDED entries in the dynamic section; {} symbols in the symbol table",
        header.e_type,
        header.e_machine,
        elf.libraries.len(),
        elf.syms.len()
    ));
    out.read("ELF header", 0, sizes.header);
    for kind in [PT_INTERP, PT_DYNAMIC] {
        if let Some(index) = elf.program_headers.iter().position(|p| p.p_type == kind) {
            read_program_header(&elf, out, index);
        }
    }

    // Each loaded segment with its place in the program header table.
    let loads: Vec<_> = elf
        .program_headers
        .iter()
        .enumerate()
        .filter(|(_, p)| p.p_type == PT_LOAD)
        .collect();
    if loads
        .iter()
        .any(|(_, p)| p.p_flags & PF_W != 0 && p.p_flags & PF_X != 0)
    {
        out.add(
            Med,
            "elf-segment",
            CHECK,
            "a loaded segment is writable and executable: code that rewrites or unpacks itself",
        );
        for (n, (index, p)) in loads
            .iter()
            .filter(|(_, p)| p.p_flags & PF_W != 0 && p.p_flags & PF_X != 0)
            .take(KEPT)
            .enumerate()
        {
            if n == 0 {
                out.field(format!(
                    "p_flags 0x{:x} of program header {index}: the PF_W (0x2) and PF_X (0x1) bits are both set",
                    p.p_flags
                ));
            }
            read_program_header(&elf, out, *index);
        }
    }
    if let Some((index, p)) = elf
        .program_headers
        .iter()
        .enumerate()
        .find(|(_, p)| p.p_type == PT_GNU_STACK && p.p_flags & PF_X != 0)
    {
        out.add(Med, "elf-stack", CHECK, "the stack is executable");
        out.field(format!(
            "p_flags 0x{:x} of the PT_GNU_STACK program header: the PF_X (0x1) bit is set",
            p.p_flags
        ));
        read_program_header(&elf, out, index);
    }
    if header.e_shnum == 0 && !loads.is_empty() && header.e_type != ET_CORE {
        out.add(
            Med,
            "elf-headers",
            CHECK,
            "no section headers: removed after linking, as packers and hand-made programs do",
        );
        out.measured(format!(
            "e_shnum of the ELF header is 0, in a file with {} PT_LOAD segment(s); a count of 0 is reported",
            loads.len()
        ));
        out.read(
            "e_shnum of the ELF header",
            sizes.e_shnum.0,
            sizes.e_shnum.1,
        );
        out.read(
            "e_shoff of the ELF header",
            sizes.e_shoff.0,
            sizes.e_shoff.1,
        );
    }
    let entry = header.e_entry;
    if matches!(header.e_type, ET_EXEC | ET_DYN)
        && entry != 0
        && !loads.is_empty()
        && !loads.iter().any(|(_, p)| {
            p.p_flags & PF_X != 0
                && entry >= p.p_vaddr
                && entry < p.p_vaddr.saturating_add(p.p_memsz)
        })
    {
        out.add(
            Med,
            "elf-entry",
            CHECK,
            format!("entry point 0x{entry:x} is outside every executable segment"),
        );
        let executable: Vec<_> = loads
            .iter()
            .filter(|(_, p)| p.p_flags & PF_X != 0)
            .collect();
        out.measured(if executable.is_empty() {
            format!("e_entry is 0x{entry:x}; no PT_LOAD segment has the PF_X bit")
        } else {
            format!(
                "e_entry is 0x{entry:x}; it is in none of the PT_LOAD segments with the PF_X bit: {}{}",
                executable
                    .iter()
                    .take(4)
                    .map(|(_, p)| format!(
                        "p_vaddr 0x{:x} with p_memsz 0x{:x}",
                        p.p_vaddr, p.p_memsz
                    ))
                    .collect::<Vec<_>>()
                    .join(", "),
                if executable.len() > 4 {
                    ", and more"
                } else {
                    ""
                }
            )
        });
        out.read(
            "e_entry of the ELF header",
            sizes.e_entry.0,
            sizes.e_entry.1,
        );
        for (index, _) in executable.iter().take(KEPT) {
            read_program_header(&elf, out, *index);
        }
    }
    if let Some(marker) = memmem::find(data, b"UPX!") {
        out.add(
            Med,
            "elf-packed",
            CHECK,
            "UPX marker: the program is packed",
        );
        out.at("UPX! marker", marker, 4);
    } else if let Some((index, p, start, len, value)) = loads
        .iter()
        .filter(|(_, p)| p.p_filesz >= 4096)
        .filter_map(|(index, p)| {
            let start = usize::try_from(p.p_offset).ok()?;
            let end = start.checked_add(usize::try_from(p.p_filesz).ok()?)?;
            Some((
                *index,
                p,
                start,
                end - start,
                entropy(data.get(start..end)?),
            ))
        })
        .find(|(_, _, _, _, value)| *value >= PACKED_ENTROPY)
    {
        out.add(
            Med,
            "elf-packed",
            CHECK,
            format!(
                "the segment at file offset 0x{:x} has entropy {value:.2}: packed or encrypted",
                p.p_offset
            ),
        );
        out.measured(format!(
            "entropy {value:.2} bits a byte over the {len} bytes the segment has in the file; the limit is {PACKED_ENTROPY:.2}, for a segment of 4096 bytes or more"
        ));
        read_program_header(&elf, out, index);
        out.read("data of the segment", start, len);
    }
    if let Some(interpreter) = elf.interpreter
        && ![
            "/lib",
            "/usr/lib",
            "/system/bin/linker",
            "/libexec/",
            "/usr/libexec/",
            "/nix/store/",
        ]
        .iter()
        .any(|usual| interpreter.starts_with(usual))
    {
        out.add(
            Med,
            "elf-interp",
            CHECK,
            format!("unusual program loader: {}", shown(interpreter)),
        );
        // The path is the content of a PT_INTERP segment.
        if let Some(path) = offset_in(data, interpreter.as_bytes()) {
            out.read("path in the PT_INTERP segment", path, interpreter.len());
            if let Some(index) = elf.program_headers.iter().rposition(|p| {
                p.p_type == PT_INTERP && usize::try_from(p.p_offset).is_ok_and(|at| at == path)
            }) {
                read_program_header(&elf, out, index);
            }
        }
    }
    let risky: Vec<String> = elf
        .rpaths
        .iter()
        .chain(&elf.runpaths)
        .flat_map(|paths| paths.split(':'))
        .filter(|path| writable_by_anyone(path))
        .map(|path| {
            if path.is_empty() {
                "(the current directory)".to_string()
            } else {
                shown(path)
            }
        })
        .collect();
    if !risky.is_empty() {
        out.add(
            Med,
            "elf-rpath",
            CHECK,
            format!(
                "libraries are searched for where any user can put one: {}",
                risky.join(", ")
            ),
        );
        read_search_paths(&elf, data, out);
    }
    let mut imported: Vec<&(&str, &str, bool)> = Vec::new();
    // Where each is: its place in the dynamic symbol table, and its name.
    let mut places: Vec<(usize, &str)> = Vec::new();
    for (index, symbol) in elf
        .dynsyms
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_import())
    {
        if let Some(name) = elf.dynstrtab.get_at(symbol.st_name)
            && let Some(known) = IMPORTS.iter().find(|(import, _, _)| *import == name)
            && !imported.contains(&known)
        {
            imported.push(known);
            places.push((index, name));
        }
    }
    if !imported.is_empty() {
        out.add(
            if imported.iter().any(|(_, _, rare)| *rare) {
                Med
            } else {
                Low
            },
            "elf-imports",
            CHECK,
            format!(
                "imports of note: {}",
                imported
                    .iter()
                    .map(|(name, what, _)| format!("{name} ({what})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        for (_, name) in &places {
            if let Some(at) = offset_in(data, name.as_bytes()) {
                out.at("name in the dynamic string table", at, name.len());
            }
        }
        // DT_SYMTAB says where the table is; the parser has it as a file offset.
        if let Some(dynamic) = &elf.dynamic {
            for (index, name) in &places {
                if let Some(at) = entry_at(dynamic.info.symtab as u64, *index, sizes.symbol) {
                    out.read(
                        &format!("entry {index} of the dynamic symbol table ({name})"),
                        at,
                        sizes.symbol,
                    );
                }
            }
        }
    }
    if header.e_type == ET_REL
        && let Some(index) = elf
            .section_headers
            .iter()
            .position(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(".modinfo"))
    {
        out.add(
            Med,
            "elf-kernel-module",
            CHECK,
            "a Linux kernel module: code that runs inside the kernel once loaded",
        );
        out.field(format!(
            "e_type {} (ET_REL) of the ELF header, and a section named .modinfo",
            header.e_type
        ));
        if let Some(at) = entry_at(header.e_shoff, index, sizes.section_header) {
            out.read(
                &format!("section header {index} (.modinfo)"),
                at,
                sizes.section_header,
            );
        }
        if let Some(section) = elf.section_headers.get(index)
            && let Ok(start) = usize::try_from(section.sh_offset)
            && let Ok(len) = usize::try_from(section.sh_size)
            && len > 0
            && start.checked_add(len).is_some_and(|end| end <= data.len())
        {
            out.read("data of section .modinfo", start, len);
        }
        out.read("e_type of the ELF header", E_TYPE.0, E_TYPE.1);
    }
}

/// Note where the finding just added read the library search paths: each
/// DT_RPATH or DT_RUNPATH string with a path any user can write to, those
/// paths in it, and its entry of the dynamic section.
fn read_search_paths(elf: &Elf, data: &[u8], out: &mut Out) {
    let Some(dynamic) = &elf.dynamic else { return };
    let size = sizes(elf.is_64).dynamic_entry;
    // The parser reads the first PT_DYNAMIC segment.
    let table = elf
        .program_headers
        .iter()
        .find(|p| p.p_type == PT_DYNAMIC)
        .map(|p| p.p_offset);
    let mut entries = Vec::new();
    for (index, entry) in dynamic.dyns.iter().enumerate() {
        let tag = match entry.d_tag {
            DT_RPATH => "DT_RPATH",
            DT_RUNPATH => "DT_RUNPATH",
            _ => continue,
        };
        let Some(paths) = usize::try_from(entry.d_val)
            .ok()
            .and_then(|at| elf.dynstrtab.get_at(at))
        else {
            continue;
        };
        if !paths.split(':').any(writable_by_anyone) {
            continue;
        }
        if paths.split(':').any(str::is_empty) {
            out.field(format!(
                "an empty path in the {tag} string stands for the current directory"
            ));
        }
        if !paths.is_empty()
            && let Some(at) = offset_in(data, paths.as_bytes())
        {
            out.read(
                &format!("{tag} string in the dynamic string table"),
                at,
                paths.len(),
            );
        }
        // A path that is the whole string is already noted.
        for path in paths
            .split(':')
            .filter(|path| !path.is_empty() && path.len() < paths.len() && writable_by_anyone(path))
        {
            if let Some(at) = offset_in(data, path.as_bytes()) {
                out.read(&format!("path in the {tag} string"), at, path.len());
            }
        }
        entries.push((index, tag));
    }
    for (index, tag) in entries {
        if let Some(at) = table.and_then(|table| entry_at(table, index, size)) {
            out.read(&format!("{tag} entry of the dynamic section"), at, size);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Evidence, Fact, Spot};
    use crate::testutil::ElfBuilder;

    fn run(data: &[u8]) -> Vec<String> {
        let mut out = Out::default();
        check(data, &mut out);
        out.findings
            .iter()
            .map(|f| format!("{} {} {}", f.severity.as_str(), f.category, f.description))
            .collect()
    }

    #[test]
    fn an_ordinary_program_gets_one_line() {
        let elf = ElfBuilder::default()
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .library("libc.so.6")
            .import("printf")
            .sections()
            .build();
        assert_eq!(
            run(&elf),
            ["INFO elf-info ELF64 x86-64 program (position-independent), 1 libraries, stripped"]
        );
    }

    #[test]
    fn a_packed_self_modifying_program() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let noise: Vec<u8> = (0..8192)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let elf = ElfBuilder::default()
            .code(&noise)
            .writable_code()
            .executable_stack()
            .entry(0x6000_0000)
            .build();
        let findings = run(&elf);
        for start in [
            "INFO elf-info ELF64 x86-64 program, statically linked, stripped",
            "MED elf-segment a loaded segment is writable and executable",
            "MED elf-stack the stack is executable",
            "MED elf-headers no section headers",
            "MED elf-entry entry point 0x60000000 is outside every executable segment",
            "MED elf-packed the segment at file offset 0x0 has entropy 7.",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
        let upx = ElfBuilder::default().code(b"....UPX!....").build();
        assert!(
            run(&upx)
                .iter()
                .any(|f| f == "MED elf-packed UPX marker: the program is packed")
        );
    }

    #[test]
    fn loader_search_path_and_imports() {
        let elf = ElfBuilder::default()
            .interpreter("/tmp/.x/ld.so")
            .library("libc.so.6")
            .library("libdl.so.2")
            .runpath("$ORIGIN/../lib:/tmp/lib::plugins")
            .import("ptrace")
            .import("memfd_create")
            .import("write")
            .sections()
            .build();
        let findings = run(&elf);
        for start in [
            "INFO elf-info ELF64 x86-64 program (position-independent), 2 libraries, stripped",
            "MED elf-interp unusual program loader: /tmp/.x/ld.so",
            "MED elf-rpath libraries are searched for where any user can put one: /tmp/lib, (the current directory), plugins",
            "MED elf-imports imports of note: ptrace (controls or detects a debugger), memfd_create (runs code from memory, with no file on disk)",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
        let only_ptrace = ElfBuilder::default()
            .interpreter("/lib/ld-musl-x86_64.so.1")
            .import("ptrace")
            .sections()
            .build();
        assert!(
            run(&only_ptrace)
                .iter()
                .any(|f| f.starts_with("LOW elf-imports"))
        );
    }

    /// The evidence under the first finding of a category.
    fn evidence(data: &[u8], category: &str) -> Evidence {
        let mut out = Out::default();
        check(data, &mut out);
        let finding = out
            .findings
            .iter()
            .find(|f| f.category == category)
            .unwrap_or_else(|| panic!("no {category} finding"));
        *finding.evidence.clone().expect("the finding has evidence")
    }

    /// The bytes of the file at the place noted under `part`.
    fn noted<'a>(data: &'a [u8], evidence: &Evidence, part: &str) -> &'a [u8] {
        let spot = spot(evidence, part);
        &data[spot.offset..spot.offset + spot.len]
    }

    fn spot<'a>(evidence: &'a Evidence, part: &str) -> &'a Spot {
        evidence
            .spots
            .iter()
            .find(|s| s.part == part)
            .unwrap_or_else(|| panic!("no place {part:?} in {:#?}", evidence.spots))
    }

    fn fact(evidence: &Evidence, kind: Fact) -> &str {
        evidence
            .facts
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, text)| text.as_str())
            .unwrap_or_else(|| panic!("no {kind:?} line in {:#?}", evidence.facts))
    }

    fn u32_at(data: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
    }

    fn u64_at(data: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
    }

    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn the_summary_line_shows_the_elf_header() {
        let elf = ElfBuilder::default()
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .library("libc.so.6")
            .sections()
            .build();
        let shown = evidence(&elf, "elf-info");
        assert_eq!(
            fact(&shown, Fact::Read),
            "e_type 3 and e_machine 62 of the ELF header; 1 DT_NEEDED entries in the dynamic section; 0 symbols in the symbol table"
        );
        let header = spot(&shown, "ELF header");
        assert_eq!((header.offset, header.len, header.read), (0, 64, true));
        assert!(noted(&elf, &shown, "ELF header").starts_with(b"\x7fELF"));
        // The program headers that say it is dynamically linked.
        assert_eq!(
            u32_at(noted(&elf, &shown, "program header 1 (PT_INTERP)"), 0),
            PT_INTERP
        );
        assert_eq!(
            u32_at(noted(&elf, &shown, "program header 2 (PT_DYNAMIC)"), 0),
            PT_DYNAMIC
        );
    }

    #[test]
    fn a_packed_segment_shows_its_entropy_its_header_and_its_bytes() {
        let code = noise(8192);
        let elf = ElfBuilder::default().code(&code).build();
        let shown = evidence(&elf, "elf-packed");
        let measured = fact(&shown, Fact::Measured);
        assert!(measured.starts_with("entropy 7."), "{measured}");
        assert!(
            measured.ends_with(&format!(
                "bits a byte over the {} bytes the segment has in the file; the limit is 7.20, for a segment of 4096 bytes or more",
                elf.len()
            )),
            "{measured}"
        );
        // The program header is the one that names the measured bytes.
        let header = noted(&elf, &shown, "program header 0 (PT_LOAD)");
        assert_eq!(header.len(), 56);
        assert_eq!(u32_at(header, 0), PT_LOAD);
        let data = spot(&shown, "data of the segment");
        assert_eq!(u64_at(header, 8), data.offset as u64);
        assert_eq!(u64_at(header, 32), data.len as u64);
        assert!(data.read);
        let at = memmem::find(&elf, &code).unwrap();
        assert!(data.offset <= at && at + code.len() <= data.offset + data.len);
    }

    #[test]
    fn the_upx_marker_shows_where_it_is() {
        let elf = ElfBuilder::default().code(b"....UPX!....").build();
        let shown = evidence(&elf, "elf-packed");
        assert_eq!(noted(&elf, &shown, "UPX! marker"), b"UPX!");
        assert!(!spot(&shown, "UPX! marker").read);
    }

    #[test]
    fn a_writable_code_segment_and_an_executable_stack_show_their_program_headers() {
        let elf = ElfBuilder::default()
            .writable_code()
            .executable_stack()
            .build();
        let shown = evidence(&elf, "elf-segment");
        assert_eq!(
            fact(&shown, Fact::Read),
            "p_flags 0x7 of program header 0: the PF_W (0x2) and PF_X (0x1) bits are both set"
        );
        let header = noted(&elf, &shown, "program header 0 (PT_LOAD)");
        assert_eq!((u32_at(header, 0), u32_at(header, 4)), (PT_LOAD, 7));

        let shown = evidence(&elf, "elf-stack");
        assert_eq!(
            fact(&shown, Fact::Read),
            "p_flags 0x7 of the PT_GNU_STACK program header: the PF_X (0x1) bit is set"
        );
        let header = noted(&elf, &shown, "program header 1 (PT_GNU_STACK)");
        assert_eq!((u32_at(header, 0), u32_at(header, 4)), (PT_GNU_STACK, 7));
    }

    #[test]
    fn missing_section_headers_and_a_stray_entry_point_show_the_header_fields() {
        let elf = ElfBuilder::default().entry(0x6000_0000).build();
        let shown = evidence(&elf, "elf-headers");
        assert_eq!(
            fact(&shown, Fact::Measured),
            "e_shnum of the ELF header is 0, in a file with 1 PT_LOAD segment(s); a count of 0 is reported"
        );
        assert_eq!(spot(&shown, "e_shnum of the ELF header").offset, 60);
        assert_eq!(noted(&elf, &shown, "e_shnum of the ELF header"), [0, 0]);
        assert_eq!(noted(&elf, &shown, "e_shoff of the ELF header"), [0; 8]);

        let shown = evidence(&elf, "elf-entry");
        assert_eq!(
            fact(&shown, Fact::Measured),
            format!(
                "e_entry is 0x60000000; it is in none of the PT_LOAD segments with the PF_X bit: p_vaddr 0x0 with p_memsz 0x{:x}",
                elf.len()
            )
        );
        assert_eq!(
            u64_at(noted(&elf, &shown, "e_entry of the ELF header"), 0),
            0x6000_0000
        );
        let header = noted(&elf, &shown, "program header 0 (PT_LOAD)");
        assert_eq!(u64_at(header, 40), elf.len() as u64);
    }

    #[test]
    fn the_loader_and_the_search_paths_show_their_strings() {
        let elf = ElfBuilder::default()
            .interpreter("/tmp/.x/ld.so")
            .library("libc.so.6")
            .runpath("$ORIGIN/../lib:/tmp/lib::plugins")
            .sections()
            .build();
        let shown = evidence(&elf, "elf-interp");
        let path = spot(&shown, "path in the PT_INTERP segment");
        assert_eq!(
            noted(&elf, &shown, "path in the PT_INTERP segment"),
            b"/tmp/.x/ld.so"
        );
        // The program header is the one that points at the path.
        let header = noted(&elf, &shown, "program header 1 (PT_INTERP)");
        assert_eq!(u32_at(header, 0), PT_INTERP);
        assert_eq!(u64_at(header, 8), path.offset as u64);

        let shown = evidence(&elf, "elf-rpath");
        assert_eq!(
            fact(&shown, Fact::Read),
            "an empty path in the DT_RUNPATH string stands for the current directory"
        );
        assert_eq!(
            noted(
                &elf,
                &shown,
                "DT_RUNPATH string in the dynamic string table"
            ),
            b"$ORIGIN/../lib:/tmp/lib::plugins"
        );
        let paths: Vec<&[u8]> = shown
            .spots
            .iter()
            .filter(|s| s.part == "path in the DT_RUNPATH string")
            .map(|s| &elf[s.offset..s.offset + s.len])
            .collect();
        assert_eq!(paths, [&b"/tmp/lib"[..], b"plugins"]);
        // The entry of the dynamic section: its tag, then where its string
        // is in the string table.
        let entry = noted(&elf, &shown, "DT_RUNPATH entry of the dynamic section");
        assert_eq!(entry.len(), 16);
        assert_eq!(u64_at(entry, 0), DT_RUNPATH);
        let string = spot(&shown, "DT_RUNPATH string in the dynamic string table").offset;
        let table = string - u64_at(entry, 8) as usize;
        assert_eq!(&elf[table..table + 11], b"\0libc.so.6\0");
    }

    #[test]
    fn imports_of_note_show_their_names_and_their_symbols() {
        let elf = ElfBuilder::default()
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .import("write")
            .import("ptrace")
            .import("memfd_create")
            .sections()
            .build();
        let shown = evidence(&elf, "elf-imports");
        let names: Vec<&Spot> = shown.spots.iter().filter(|s| !s.read).collect();
        assert_eq!(names.len(), 2);
        assert!(
            names
                .iter()
                .all(|s| s.part == "name in the dynamic string table")
        );
        assert_eq!(
            &elf[names[0].offset..names[0].offset + names[0].len],
            b"ptrace"
        );
        assert_eq!(
            &elf[names[1].offset..names[1].offset + names[1].len],
            b"memfd_create"
        );
        // Each symbol's st_name is where its name is in the string table.
        let first = noted(&elf, &shown, "entry 2 of the dynamic symbol table (ptrace)");
        let second = noted(
            &elf,
            &shown,
            "entry 3 of the dynamic symbol table (memfd_create)",
        );
        assert_eq!((first.len(), second.len()), (24, 24));
        assert_eq!((first[4], second[4]), (0x12, 0x12));
        let table = names[0].offset - u32_at(first, 0) as usize;
        assert_eq!(names[1].offset - u32_at(second, 0) as usize, table);
        assert_eq!(elf[table], 0);
    }

    /// A relocatable object with a `.modinfo` section, as a kernel module has.
    fn kernel_module() -> Vec<u8> {
        let put = |out: &mut Vec<u8>, at: usize, bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes)
        };
        let mut out = vec![0u8; 64];
        put(&mut out, 0, &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        put(&mut out, 16, &1u16.to_le_bytes());
        put(&mut out, 18, &0x3eu16.to_le_bytes());
        put(&mut out, 20, &1u32.to_le_bytes());
        put(&mut out, 52, &64u16.to_le_bytes());
        put(&mut out, 58, &64u16.to_le_bytes());
        put(&mut out, 60, &3u16.to_le_bytes());
        put(&mut out, 62, &2u16.to_le_bytes());
        let info_at = out.len();
        out.extend_from_slice(b"license=GPL\0");
        let names_at = out.len();
        out.extend_from_slice(b"\0.modinfo\0.shstrtab\0");
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let table_at = out.len();
        put(&mut out, 40, &(table_at as u64).to_le_bytes());
        let mut table = vec![0u8; 3 * 64];
        for (index, name, kind, at, len) in [
            (1usize, 1u32, 1u32, info_at, 12u64),
            (2, 10, 3, names_at, 20),
        ] {
            let base = index * 64;
            put(&mut table, base, &name.to_le_bytes());
            put(&mut table, base + 4, &kind.to_le_bytes());
            put(&mut table, base + 24, &(at as u64).to_le_bytes());
            put(&mut table, base + 32, &len.to_le_bytes());
        }
        out.extend_from_slice(&table);
        out
    }

    #[test]
    fn a_kernel_module_shows_its_modinfo_section() {
        let elf = kernel_module();
        let shown = evidence(&elf, "elf-kernel-module");
        assert_eq!(
            fact(&shown, Fact::Read),
            "e_type 1 (ET_REL) of the ELF header, and a section named .modinfo"
        );
        assert_eq!(noted(&elf, &shown, "e_type of the ELF header"), [1, 0]);
        let data = spot(&shown, "data of section .modinfo");
        assert_eq!(&elf[data.offset..data.offset + data.len], b"license=GPL\0");
        // The section header is the one that points at those bytes.
        let header = noted(&elf, &shown, "section header 1 (.modinfo)");
        assert_eq!(header.len(), 64);
        assert_eq!(u64_at(header, 24), data.offset as u64);
        assert_eq!(u64_at(header, 32), data.len as u64);
    }

    #[test]
    fn a_damaged_file_shows_its_header_and_why_reading_stopped() {
        let elf = ElfBuilder::default().sections().build();
        let shown = evidence(&elf[..40], "elf-damaged");
        assert!(
            fact(&shown, Fact::Read).starts_with("reading the file stopped with: "),
            "{:?}",
            shown.facts
        );
        let header = spot(&shown, "ELF header");
        assert_eq!((header.offset, header.len, header.read), (0, 64, true));
    }

    #[test]
    fn damage_never_panics() {
        let elf = ElfBuilder::default()
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .library("libc.so.6")
            .runpath("/opt/lib")
            .import("ptrace")
            .sections()
            .build();
        for cut in 0..elf.len() {
            run(&elf[..cut]);
        }
        assert!(
            run(&elf[..40])
                .iter()
                .any(|f| f.starts_with("LOW elf-damaged"))
        );
        for at in (16..elf.len().saturating_sub(8)).step_by(4) {
            let mut bad = elf.clone();
            bad[at..at + 8].copy_from_slice(&[0xff; 8]);
            run(&bad);
        }
    }
}
