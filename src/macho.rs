//! Mach-O structure: macOS programs and libraries.

use crate::evidence::KEPT;
use crate::finding::Out;
use crate::formats::shown;
use crate::severity::Severity::{Info, Low, Med};
use crate::util::{entropy, offset_in};
use goblin::mach::load_command::{CommandVariant, LoadCommand, cmd_to_str};
use goblin::mach::{Mach, MachO};
use memchr::memmem;

const CHECK: &str = "macho";
const PACKED_ENTROPY: f64 = 7.2;
/// Architectures of a universal file that are looked at.
const MAX_ARCHES: usize = 4;

/// Imported functions that say what a program can do. The flag marks the
/// ones that are rare outside tools made for it.
const IMPORTS: [(&str, &str, bool); 9] = [
    ("_ptrace", "controls or refuses a debugger", false),
    ("_task_for_pid", "takes control of another process", true),
    ("_mach_vm_write", "writes into another process", true),
    (
        "_thread_create_running",
        "starts a thread in another process",
        true,
    ),
    (
        "_NSCreateObjectFileImageFromMemory",
        "loads code from memory, with no file on disk",
        true,
    ),
    (
        "_NSLinkModule",
        "loads code from memory, with no file on disk",
        true,
    ),
    (
        "_AuthorizationExecuteWithPrivileges",
        "asks for the password to run as root",
        false,
    ),
    (
        "_CGEventTapCreate",
        "watches keystrokes and mouse events",
        false,
    ),
    (
        "_SecKeychainFindGenericPassword",
        "reads passwords from the keychain",
        false,
    ),
];

/// Entitlements that switch protections off.
const ENTITLEMENTS: [&str; 7] = [
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.debugger",
    "com.apple.security.get-task-allow",
    "task_for_pid-allow",
];

fn cpu(cputype: u32) -> String {
    match cputype {
        7 => "x86".into(),
        0x0100_0007 => "x86_64".into(),
        12 => "arm".into(),
        0x0100_000c => "arm64".into(),
        0x0200_000c => "arm64_32".into(),
        18 => "ppc".into(),
        other => format!("cpu {other:#x}"),
    }
}

/// Sizes of the structures of a 64-bit and of a 32-bit Mach-O.
struct Sizes {
    header: usize,
    segment_command: usize,
    section: usize,
    nlist: usize,
}

const MACHO64: Sizes = Sizes {
    header: 32,
    segment_command: 72,
    section: 80,
    nlist: 16,
};
const MACHO32: Sizes = Sizes {
    header: 28,
    segment_command: 56,
    section: 68,
    nlist: 12,
};
/// `filetype` is at the same place in both headers: an offset and a length.
const FILETYPE: (usize, usize) = (12, 4);
/// Size of the header of a universal file, and of each `fat_arch` behind it.
const FAT_HEADER: usize = 8;
const FAT_ARCH: usize = 20;

/// What the code signature says.
#[derive(Debug, Default, PartialEq, Eq)]
struct Signature {
    present: bool,
    /// Signed with a certificate, not only hashed.
    certificate: bool,
    identifier: String,
    team: String,
    entitlements: Vec<&'static str>,
    /// Where the identifier and the team were read, and each entitlement
    /// in the order of `entitlements`: an offset in the signature's bytes
    /// and a length.
    identifier_at: Option<(usize, usize)>,
    team_at: Option<(usize, usize)>,
    entitlements_at: Vec<(usize, usize)>,
    /// The entitlements blob the first of them was read from.
    entitlements_blob: Option<(usize, usize)>,
}

fn be32(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// The bytes of a string that ends at a zero byte within 256 bytes.
fn c_bytes(data: &[u8], at: usize) -> &[u8] {
    let bytes = data.get(at..).unwrap_or_default();
    let end = bytes.iter().take(256).position(|&b| b == 0).unwrap_or(0);
    &bytes[..end]
}

fn c_string(data: &[u8], at: usize) -> String {
    String::from_utf8_lossy(c_bytes(data, at)).into_owned()
}

/// Where the string `c_bytes` reads at `at` of a part is, when the part
/// starts at `part` of the signature's bytes: an offset and a length.
fn c_place(data: &[u8], part: usize, at: usize) -> Option<(usize, usize)> {
    let len = c_bytes(data, at).len();
    (len > 0).then_some((part.checked_add(at)?, len))
}

/// Read the signature's blobs: the code directory, the certificate
/// signature, the entitlements.
fn signature(blob: &[u8]) -> Signature {
    let mut sig = Signature::default();
    if be32(blob, 0) != Some(0xfade_0cc0) {
        return sig;
    }
    sig.present = true;
    let count = be32(blob, 8).unwrap_or(0).min(64);
    for i in 0..count {
        let Some((offset, part)) =
            be32(blob, 16 + i * 8).and_then(|offset| Some((offset, blob.get(offset..)?)))
        else {
            continue;
        };
        let length = be32(part, 4).unwrap_or(0).min(part.len());
        match be32(part, 0) {
            Some(0xfade_0c02) if sig.identifier.is_empty() => {
                let at = be32(part, 20).unwrap_or(usize::MAX);
                sig.identifier = c_string(part, at);
                sig.identifier_at = c_place(part, offset, at);
                if be32(part, 8).is_some_and(|version| version >= 0x2_0200)
                    && let Some(team) = be32(part, 48).filter(|&at| at != 0)
                {
                    sig.team = c_string(part, team);
                    sig.team_at = c_place(part, offset, team);
                }
            }
            Some(0xfade_0b01) => sig.certificate |= length > 8,
            Some(0xfade_7171) => {
                let text = &part[..length];
                for name in ENTITLEMENTS {
                    if let Some(at) = memmem::find(text, name.as_bytes())
                        && !sig.entitlements.contains(&name)
                    {
                        sig.entitlements.push(name);
                        sig.entitlements_at.push((offset + at, name.len()));
                        sig.entitlements_blob.get_or_insert((offset, length));
                    }
                }
            }
            _ => {}
        }
    }
    sig
}

/// A place a library is loaded from that any user can write to: a path
/// relative to the working directory, a temporary folder, or the folder
/// macOS shares between all users.
fn writable_by_anyone(path: &str) -> bool {
    if !path.starts_with('/') {
        return !path.starts_with('@');
    }
    // On macOS `/tmp` and `/var` are links into `/private`.
    let path = path
        .strip_prefix("/private")
        .filter(|rest| rest.starts_with('/'))
        .unwrap_or(path);
    let mut parts = path.split('/').skip(1);
    match (parts.next(), parts.next()) {
        (Some("tmp"), Some(_)) => true,
        (Some("var"), Some("tmp")) => parts.next().is_some(),
        (Some("Users"), Some("Shared")) => parts.next().is_some(),
        _ => false,
    }
}

/// Note that the finding just added read a load command. `base` is where
/// the program starts in the file, and `of` names what the command is for.
fn read_command(out: &mut Out, base: usize, command: &LoadCommand, of: &str) {
    let name = cmd_to_str(command.command.cmd());
    let part = if of.is_empty() {
        format!("{name} load command")
    } else {
        format!("{name} load command ({of})")
    };
    if let Some(at) = base.checked_add(command.offset) {
        out.read(&part, at, command.command.cmdsize());
    }
}

/// The load command that holds offset `at` of the program.
fn command_holding<'a>(macho: &'a MachO, at: usize) -> Option<&'a LoadCommand> {
    macho.load_commands.iter().find(|command| {
        at.checked_sub(command.offset)
            .is_some_and(|within| within < command.command.cmdsize())
    })
}

/// Check one program. `slice` holds it and starts at `base` of the file;
/// `fat` is the length of a universal file's header with its `fat_arch`
/// entries, or 0 when the file is the program.
fn check_one(macho: &MachO, slice: &[u8], base: usize, arches: &str, fat: usize, out: &mut Out) {
    let sizes = if macho.is_64 { &MACHO64 } else { &MACHO32 };
    // A place in the program as a place in the file.
    let in_file = |at: usize| base.checked_add(at);
    let mut sig = Signature::default();
    let mut encrypted = false;
    // The last LC_CODE_SIGNATURE, the one whose data was read with where
    // that data starts, and the first command that says "encrypted".
    let mut signature_command = None;
    let mut signed = None;
    let mut encryption = None;
    for command in &macho.load_commands {
        match &command.command {
            CommandVariant::CodeSignature(c) => {
                signature_command = Some(command);
                let start = c.dataoff as usize;
                if let Some(blob) = slice.get(start..start.saturating_add(c.datasize as usize)) {
                    sig = signature(blob);
                    signed = Some((command, start, blob.len()));
                }
            }
            CommandVariant::EncryptionInfo32(c) => {
                encrypted |= c.cryptid != 0;
                if c.cryptid != 0 {
                    encryption.get_or_insert((command, c.cryptid));
                }
            }
            CommandVariant::EncryptionInfo64(c) => {
                encrypted |= c.cryptid != 0;
                if c.cryptid != 0 {
                    encryption.get_or_insert((command, c.cryptid));
                }
            }
            _ => {}
        }
    }
    // A place in the signature's data as a place in the file.
    let in_signature = |at: usize| {
        let (_, start, _) = signed?;
        in_file(start.checked_add(at)?)
    };
    let kind = match macho.header.filetype {
        1 => "object file",
        2 => "program",
        6 => "library",
        8 => "bundle",
        11 => "kernel extension",
        _ => "file",
    };
    out.add(
        Info,
        "macho-info",
        CHECK,
        format!(
            "Mach-O {} {kind}, {} libraries, {}{}",
            if arches.is_empty() {
                cpu(macho.header.cputype)
            } else {
                arches.to_string()
            },
            macho.libs.len().saturating_sub(1),
            if !sig.present {
                "not code-signed".to_string()
            } else if !sig.certificate {
                format!(
                    "ad-hoc signed as {} (no developer named)",
                    shown(&sig.identifier)
                )
            } else if sig.team.is_empty() {
                format!("signed as {}", shown(&sig.identifier))
            } else {
                format!(
                    "signed as {} by team {}",
                    shown(&sig.identifier),
                    shown(&sig.team)
                )
            },
            if encrypted { ", encrypted" } else { "" }
        ),
    );
    out.field(format!(
        "cputype 0x{:x} and filetype {} of the Mach-O header; {} load commands",
        macho.header.cputype,
        macho.header.filetype,
        macho.load_commands.len()
    ));
    out.read("Mach-O header", base, sizes.header);
    match (signature_command, signed) {
        (None, _) => out.field("no load command is LC_CODE_SIGNATURE"),
        (Some(command), None) => {
            out.field(
                "the dataoff and datasize of LC_CODE_SIGNATURE give a range the program's bytes do not hold",
            );
            read_command(out, base, command, "");
        }
        (Some(_), Some((command, start, len))) => {
            read_command(out, base, command, "");
            if !sig.present {
                out.field(
                    "the data of LC_CODE_SIGNATURE does not start with 0xfade0cc0, the magic of an embedded signature",
                );
                if let Some(at) = in_file(start) {
                    out.read("data of LC_CODE_SIGNATURE", at, len);
                }
            } else if !sig.certificate {
                out.field(
                    "the signature has no CMS blob (magic 0xfade0b01) with content: no certificate signed it",
                );
            }
            if let Some((at, len)) = sig.identifier_at
                && let Some(at) = in_signature(at)
            {
                out.read("identifier in the CodeDirectory", at, len);
            }
            if let Some((at, len)) = sig.team_at
                && let Some(at) = in_signature(at)
            {
                out.read("team identifier in the CodeDirectory", at, len);
            }
        }
    }
    if let Some((command, cryptid)) = encryption {
        out.field(format!(
            "cryptid {cryptid} of the encryption load command: not 0, so its range is encrypted"
        ));
        read_command(out, base, command, "");
    }
    if fat > 0 {
        out.read("fat_header and its fat_arch entries", 0, fat);
    }
    if !sig.entitlements.is_empty() {
        out.add(
            Low,
            "macho-entitlements",
            CHECK,
            format!(
                "entitlements that switch protections off: {}",
                sig.entitlements.join(", ")
            ),
        );
        for (at, len) in &sig.entitlements_at {
            if let Some(at) = in_signature(*at) {
                out.at("key in the entitlements blob", at, *len);
            }
        }
        if let Some((at, len)) = sig.entitlements_blob
            && let Some(at) = in_signature(at)
        {
            out.read("entitlements blob of the code signature", at, len);
        }
        if let Some((command, _, _)) = signed {
            read_command(out, base, command, "");
        }
    }

    // The segments are kept in the order of their load commands.
    let segment_commands: Vec<&LoadCommand> = macho
        .load_commands
        .iter()
        .filter(|command| {
            matches!(
                command.command,
                CommandVariant::Segment32(_) | CommandVariant::Segment64(_)
            )
        })
        .collect();
    let mut has_pagezero = false;
    let mut packed = None;
    let mut names = Vec::new();
    for (index, segment) in macho.segments.iter().enumerate() {
        let name = segment.name().unwrap_or("?").to_string();
        has_pagezero |= name == "__PAGEZERO";
        if names.len() < KEPT {
            names.push(name.clone());
        }
        if segment.initprot & 2 != 0 && segment.initprot & 4 != 0 {
            out.add(
                Med,
                "macho-segment",
                CHECK,
                format!(
                    "segment {} is writable and executable: code that rewrites or unpacks itself",
                    shown(&name)
                ),
            );
            out.field(format!(
                "initprot 0x{:x} of the segment command: the VM_PROT_WRITE (0x2) and VM_PROT_EXECUTE (0x4) bits are both set",
                segment.initprot
            ));
            if let Some(command) = segment_commands.get(index) {
                read_command(out, base, command, &name);
            }
        }
        if name == "__TEXT" && packed.is_none() {
            // The code itself when the file says where it is: the segment
            // also holds tables and text, which can be dense in an ordinary
            // program. A packer leaves no sections, so then the whole segment.
            let code = segment.sections().ok().and_then(|sections| {
                sections
                    .into_iter()
                    .enumerate()
                    .find(|(_, (section, _))| section.name().is_ok_and(|n| n == "__text"))
                    .map(|(number, (section, _))| {
                        (section.offset as usize, section.size as usize, Some(number))
                    })
            });
            let (start, size, section) =
                code.unwrap_or((segment.fileoff as usize, segment.filesize as usize, None));
            let bytes = slice
                .get(start..start.saturating_add(size))
                .unwrap_or_default();
            packed = Some(entropy(bytes))
                .filter(|e| bytes.len() >= 4096 && *e >= PACKED_ENTROPY)
                .map(|e| (e, start, bytes.len(), section, index));
        }
    }
    if let Some(marker) = memmem::find(&slice[..slice.len().min(1 << 20)], b"UPX!") {
        out.add(
            Med,
            "macho-packed",
            CHECK,
            "UPX marker: the program is packed",
        );
        if let Some(at) = in_file(marker) {
            out.at("UPX! marker", at, 4);
        }
    } else if let Some((value, start, len, section, index)) = packed {
        out.add(
            Med,
            "macho-packed",
            CHECK,
            format!("the code segment has entropy {value:.2}: packed or encrypted"),
        );
        out.measured(format!(
            "entropy {value:.2} bits a byte over the {len} bytes of {}; the limit is {PACKED_ENTROPY:.2}, for 4096 bytes or more",
            if section.is_some() {
                "section __text"
            } else {
                "segment __TEXT, which lists no __text section"
            }
        ));
        let command = segment_commands.get(index);
        // The section headers follow the segment command, one after another.
        if let Some(command) = command
            && let Some(number) = section
            && let Some(at) = number
                .checked_mul(sizes.section)
                .and_then(|within| within.checked_add(sizes.segment_command))
                .and_then(|within| within.checked_add(command.offset))
                .and_then(in_file)
        {
            out.read(
                &format!("section header {number} of segment __TEXT (__text)"),
                at,
                sizes.section,
            );
        }
        if let Some(at) = in_file(start) {
            out.read(
                if section.is_some() {
                    "data of section __text"
                } else {
                    "data of segment __TEXT"
                },
                at,
                len,
            );
        }
        if let Some(command) = command {
            read_command(out, base, command, "__TEXT");
        }
    }
    if macho.header.filetype == 2 && macho.is_64 && !has_pagezero {
        out.add(
            Med,
            "macho-pagezero",
            CHECK,
            "a program with no __PAGEZERO segment: the guard against null-pointer use was removed",
        );
        out.field(format!(
            "the {} segment load command(s) are named: {}{}",
            macho.segments.len(),
            names.join(", "),
            if macho.segments.len() > names.len() {
                ", and more"
            } else {
                ""
            }
        ));
        out.field(format!(
            "filetype {} (MH_EXECUTE) of the Mach-O header",
            macho.header.filetype
        ));
        if let Some(at) = in_file(FILETYPE.0) {
            out.read("filetype of the Mach-O header", at, FILETYPE.1);
        }
    }
    let risky_paths: Vec<&str> = macho
        .libs
        .iter()
        .skip(1)
        .chain(&macho.rpaths)
        .copied()
        .filter(|path| writable_by_anyone(path))
        .collect();
    let risky: Vec<String> = risky_paths.iter().map(|path| shown(path)).collect();
    if !risky.is_empty() {
        out.add(
            Med,
            "macho-dylib",
            CHECK,
            format!(
                "libraries are loaded from where any user can put one: {}",
                risky.join(", ")
            ),
        );
        // Each path is in the load command that names it.
        let places: Vec<(usize, usize)> = risky_paths
            .iter()
            .filter(|path| !path.is_empty())
            .filter_map(|path| Some((offset_in(slice, path.as_bytes())?, path.len())))
            .collect();
        if places.len() < risky_paths.len() {
            out.field("a load command gives an empty path, which has no bytes to show");
        }
        for (at, len) in &places {
            if let Some(at) = in_file(*at) {
                out.read("path in the load command", at, *len);
            }
        }
        for (at, _) in &places {
            if let Some(command) = command_holding(macho, *at) {
                read_command(out, base, command, "");
            }
        }
    }
    let mut imported: Vec<&(&str, &str, bool)> = Vec::new();
    // Where each is: its place in the symbol table, and its name.
    let mut places: Vec<(usize, &str)> = Vec::new();
    for (index, (name, symbol)) in macho
        .symbols()
        .take(200_000)
        .enumerate()
        .filter_map(|(index, symbol)| Some((index, symbol.ok()?)))
    {
        if symbol.is_undefined()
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
            "macho-imports",
            CHECK,
            format!(
                "imports of note: {}",
                imported
                    .iter()
                    .map(|(name, what, _)| format!("{} ({what})", &name[1..]))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        for (_, name) in &places {
            if let Some(at) = offset_in(slice, name.as_bytes()).and_then(in_file) {
                out.at("name in the string table", at, name.len());
            }
        }
        // The parser reads the symbols the last LC_SYMTAB points at.
        let symtab = macho
            .load_commands
            .iter()
            .rev()
            .find_map(|command| match &command.command {
                CommandVariant::Symtab(c) => Some((command, c.symoff as usize)),
                _ => None,
            });
        if let Some((command, symoff)) = symtab {
            for (index, name) in &places {
                if let Some(at) = index
                    .checked_mul(sizes.nlist)
                    .and_then(|within| within.checked_add(symoff))
                    .and_then(in_file)
                {
                    out.read(
                        &format!("entry {index} of the symbol table ({name})"),
                        at,
                        sizes.nlist,
                    );
                }
            }
            read_command(out, base, command, "");
        }
    }
}

/// The header a damaged file starts with: its name and its length.
fn first_header(data: &[u8]) -> (&'static str, usize) {
    match data.get(..4) {
        Some([0xca, 0xfe, 0xba, 0xbe]) => ("fat_header", FAT_HEADER),
        Some([0xfe, 0xed, 0xfa, 0xce] | [0xce, 0xfa, 0xed, 0xfe]) => {
            ("Mach-O header", MACHO32.header)
        }
        _ => ("Mach-O header", MACHO64.header),
    }
}

pub fn check(data: &[u8], out: &mut Out) {
    let damaged = |out: &mut Out| {
        out.add(
            Low,
            "macho-damaged",
            CHECK,
            "a Mach-O header, but the rest cannot be read (cut short, or built to break tools)",
        );
    };
    match Mach::parse(data) {
        Ok(Mach::Binary(macho)) => check_one(&macho, data, 0, "", 0, out),
        Ok(Mach::Fat(fat)) => {
            // The count comes from the file: take it for no more than it can be.
            let arches: Vec<_> = fat
                .iter_arches()
                .take(MAX_ARCHES)
                .filter_map(Result::ok)
                .collect();
            let names = format!(
                "universal ({})",
                arches
                    .iter()
                    .map(|a| cpu(a.cputype))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let before = out.findings.len();
            let header = FAT_HEADER + arches.len() * FAT_ARCH;
            for (index, arch) in arches.iter().enumerate() {
                // A program that could be read is not empty, so it starts
                // where its fat_arch says.
                let base = arch.offset as usize;
                match MachO::parse(arch.slice(data), 0) {
                    Ok(macho) => check_one(&macho, arch.slice(data), base, &names, header, out),
                    Err(error) => {
                        damaged(out);
                        out.field(format!(
                            "reading the program of fat_arch {index} stopped with: {error}"
                        ));
                        out.read(
                            &format!("fat_arch {index}"),
                            FAT_HEADER + index * FAT_ARCH,
                            FAT_ARCH,
                        );
                        out.read(
                            &format!("start of the program of fat_arch {index}"),
                            base,
                            first_header(arch.slice(data)).1,
                        );
                    }
                }
            }
            if arches.is_empty() {
                damaged(out);
                out.measured(format!(
                    "nfat_arch of the fat_header is {}; no fat_arch could be read",
                    fat.narches
                ));
                out.read("fat_header", 0, FAT_HEADER);
            }
            // The architectures of one program mostly say the same thing.
            let mut seen = std::collections::HashSet::new();
            let mut index = 0;
            out.findings.retain(|f| {
                index += 1;
                index <= before || seen.insert((f.category.clone(), f.description.clone()))
            });
        }
        Err(error) => {
            damaged(out);
            out.field(format!("reading the file stopped with: {error}"));
            let (part, len) = first_header(data);
            out.read(part, 0, len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Evidence, Fact, Spot};
    use crate::testutil::MachoBuilder;

    fn run(data: &[u8]) -> Vec<String> {
        let mut out = Out::default();
        check(data, &mut out);
        out.findings
            .iter()
            .map(|f| format!("{} {} {}", f.severity.as_str(), f.category, f.description))
            .collect()
    }

    #[test]
    fn an_ordinary_signed_program_gets_one_line() {
        let macho = MachoBuilder::default()
            .library("/usr/lib/libSystem.B.dylib")
            .import("_printf")
            .signed("com.example.tool", Some("ABCDE12345"), &[])
            .build();
        assert_eq!(
            run(&macho),
            [
                "INFO macho-info Mach-O arm64 program, 1 libraries, signed as com.example.tool by team ABCDE12345"
            ]
        );
    }

    #[test]
    fn an_unsigned_program_that_loads_from_tmp_and_injects() {
        let macho = MachoBuilder::default()
            .library("/usr/lib/libSystem.B.dylib")
            .library("/tmp/helper.dylib")
            .library("@rpath/libfine.dylib")
            .rpath("build/lib")
            .import("_task_for_pid")
            .import("_ptrace")
            .writable_code()
            .no_pagezero()
            .build();
        let findings = run(&macho);
        for start in [
            "INFO macho-info Mach-O arm64 program, 3 libraries, not code-signed",
            "MED macho-segment segment __TEXT is writable and executable",
            "MED macho-pagezero a program with no __PAGEZERO segment",
            "MED macho-dylib libraries are loaded from where any user can put one: /tmp/helper.dylib, build/lib",
            "MED macho-imports imports of note: task_for_pid (takes control of another process), ptrace (controls or refuses a debugger)",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
    }

    #[test]
    fn ad_hoc_signature_entitlements_and_packing() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let noise: Vec<u8> = (0..16384)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let macho = MachoBuilder::default()
            .code(&noise)
            .signed(
                "tool-5555494412",
                None,
                &[
                    "com.apple.security.cs.disable-library-validation",
                    "com.apple.security.get-task-allow",
                    "com.apple.security.app-sandbox",
                ],
            )
            .build();
        let findings = run(&macho);
        for start in [
            "INFO macho-info Mach-O arm64 program, 0 libraries, ad-hoc signed as tool-5555494412 (no developer named)",
            "LOW macho-entitlements entitlements that switch protections off: com.apple.security.cs.disable-library-validation, com.apple.security.get-task-allow",
            "MED macho-packed the code segment has entropy 7.",
        ] {
            assert!(
                findings.iter().any(|f| f.starts_with(start)),
                "missing {start:?} in {findings:#?}"
            );
        }
    }

    #[test]
    fn a_universal_file_reports_each_thing_once() {
        let thin = MachoBuilder::default().library("/tmp/helper.dylib").build();
        let fat = MachoBuilder::universal(&[&thin, &thin]);
        let findings = run(&fat);
        assert_eq!(
            findings,
            [
                "INFO macho-info Mach-O universal (arm64, arm64) program, 1 libraries, not code-signed",
                "MED macho-dylib libraries are loaded from where any user can put one: /tmp/helper.dylib",
            ]
        );
    }

    #[test]
    fn folders_any_user_can_write_to() {
        let at = |parts: &[&str]| format!("/{}", parts.join("/"));
        for path in [
            at(&["tmp", "lib.dylib"]),
            at(&["private", "tmp", "lib.dylib"]),
            at(&["var", "tmp", "lib.dylib"]),
            at(&["private", "var", "tmp", "x", "lib.dylib"]),
            at(&["Users", "Shared", "lib.dylib"]),
            "lib.dylib".to_string(),
            "../lib/lib.dylib".to_string(),
        ] {
            assert!(writable_by_anyone(&path), "{path}");
        }
        for path in [
            at(&["usr", "lib", "libSystem.B.dylib"]),
            "@rpath/lib.dylib".to_string(),
            "@loader_path/../lib".to_string(),
            at(&["tmpfiles", "lib.dylib"]),
            at(&["privateer", "tmp", "lib.dylib"]),
            at(&["var", "db", "lib.dylib"]),
            at(&["Users", "someone", "lib.dylib"]),
            at(&["opt", "tmp", "lib.dylib"]),
        ] {
            assert!(!writable_by_anyone(&path), "{path}");
        }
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

    fn spot<'a>(evidence: &'a Evidence, part: &str) -> &'a Spot {
        evidence
            .spots
            .iter()
            .find(|s| s.part == part)
            .unwrap_or_else(|| panic!("no place {part:?} in {:#?}", evidence.spots))
    }

    /// The bytes of the file at the place noted under `part`.
    fn noted<'a>(data: &'a [u8], evidence: &Evidence, part: &str) -> &'a [u8] {
        let spot = spot(evidence, part);
        &data[spot.offset..spot.offset + spot.len]
    }

    /// The bytes at every place noted under `part`, in order.
    fn all_noted<'a>(data: &'a [u8], evidence: &Evidence, part: &str) -> Vec<&'a [u8]> {
        evidence
            .spots
            .iter()
            .filter(|s| s.part == part)
            .map(|s| &data[s.offset..s.offset + s.len])
            .collect()
    }

    fn facts(evidence: &Evidence, kind: Fact) -> Vec<&str> {
        evidence
            .facts
            .iter()
            .filter(|(k, _)| *k == kind)
            .map(|(_, text)| text.as_str())
            .collect()
    }

    fn u32_at(data: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
    }

    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// A program whose `__TEXT` segment lists one section, `__text`, that
    /// holds `code`.
    fn with_text_section(code: &[u8]) -> Vec<u8> {
        let put = |out: &mut Vec<u8>, at: usize, bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes)
        };
        let code_at = 32 + 72 + 80;
        let mut out = vec![0u8; code_at];
        put(&mut out, 0, &0xfeed_facfu32.to_le_bytes());
        put(&mut out, 4, &0x0100_000cu32.to_le_bytes());
        put(&mut out, 12, &2u32.to_le_bytes());
        put(&mut out, 16, &1u32.to_le_bytes());
        put(&mut out, 20, &152u32.to_le_bytes());
        // The segment command, then its one section header.
        put(&mut out, 32, &0x19u32.to_le_bytes());
        put(&mut out, 36, &152u32.to_le_bytes());
        put(&mut out, 40, b"__TEXT");
        put(
            &mut out,
            32 + 48,
            &((code_at + code.len()) as u64).to_le_bytes(),
        );
        put(&mut out, 32 + 56, &5u32.to_le_bytes());
        put(&mut out, 32 + 60, &5u32.to_le_bytes());
        put(&mut out, 32 + 64, &1u32.to_le_bytes());
        put(&mut out, 104, b"__text");
        put(&mut out, 104 + 16, b"__TEXT");
        put(&mut out, 104 + 40, &(code.len() as u64).to_le_bytes());
        put(&mut out, 104 + 48, &(code_at as u32).to_le_bytes());
        out.extend_from_slice(code);
        out
    }

    #[test]
    fn a_packed_text_section_shows_its_entropy_and_its_bytes() {
        let code = noise(8192);
        let macho = with_text_section(&code);
        let shown = evidence(&macho, "macho-packed");
        let measured = facts(&shown, Fact::Measured);
        assert_eq!(measured.len(), 1);
        assert!(measured[0].starts_with("entropy 7."), "{measured:?}");
        assert!(
            measured[0].ends_with(
                "bits a byte over the 8192 bytes of section __text; the limit is 7.20, for 4096 bytes or more"
            ),
            "{measured:?}"
        );
        assert_eq!(noted(&macho, &shown, "data of section __text"), code);
        assert!(spot(&shown, "data of section __text").read);
        // The section header is the one that points at those bytes.
        let header = noted(
            &macho,
            &shown,
            "section header 0 of segment __TEXT (__text)",
        );
        assert_eq!(header.len(), 80);
        assert!(header.starts_with(b"__text\0"));
        assert_eq!(
            u32_at(header, 48) as usize,
            spot(&shown, "data of section __text").offset
        );
        let command = noted(&macho, &shown, "LC_SEGMENT_64 load command (__TEXT)");
        assert_eq!(command.len(), 152);
        assert_eq!(u32_at(command, 0), 0x19);
        assert_eq!(&command[8..14], b"__TEXT");
    }

    #[test]
    fn a_packed_segment_with_no_sections_shows_the_whole_segment() {
        let code = noise(16384);
        let macho = MachoBuilder::default().code(&code).build();
        let shown = evidence(&macho, "macho-packed");
        let measured = facts(&shown, Fact::Measured);
        assert!(
            measured[0]
                .contains("of segment __TEXT, which lists no __text section; the limit is 7.20"),
            "{measured:?}"
        );
        let data = spot(&shown, "data of segment __TEXT");
        let command = noted(&macho, &shown, "LC_SEGMENT_64 load command (__TEXT)");
        // fileoff and filesize of the segment command name the same bytes.
        assert_eq!(u32_at(command, 40) as usize, data.offset);
        assert_eq!(u32_at(command, 48) as usize, data.len);
        let at = memmem::find(&macho, &code).unwrap();
        assert!(data.offset <= at && at + code.len() <= data.offset + data.len);

        let upx = MachoBuilder::default().code(b"....UPX!....").build();
        let shown = evidence(&upx, "macho-packed");
        assert_eq!(noted(&upx, &shown, "UPX! marker"), b"UPX!");
        assert!(!spot(&shown, "UPX! marker").read);
    }

    #[test]
    fn a_writable_code_segment_and_a_missing_pagezero_show_what_was_read() {
        let macho = MachoBuilder::default()
            .writable_code()
            .no_pagezero()
            .build();
        let shown = evidence(&macho, "macho-segment");
        assert_eq!(
            facts(&shown, Fact::Read),
            [
                "initprot 0x7 of the segment command: the VM_PROT_WRITE (0x2) and VM_PROT_EXECUTE (0x4) bits are both set"
            ]
        );
        let command = noted(&macho, &shown, "LC_SEGMENT_64 load command (__TEXT)");
        assert_eq!(command.len(), 72);
        assert_eq!(&command[8..14], b"__TEXT");
        assert_eq!(u32_at(command, 60), 7);

        // Nothing to point at for a segment that is not there: the names
        // of the ones that are, and the field that says it is a program.
        let shown = evidence(&macho, "macho-pagezero");
        assert_eq!(
            facts(&shown, Fact::Read),
            [
                "the 2 segment load command(s) are named: __TEXT, __LINKEDIT",
                "filetype 2 (MH_EXECUTE) of the Mach-O header"
            ]
        );
        let filetype = spot(&shown, "filetype of the Mach-O header");
        assert_eq!((filetype.offset, filetype.len), (12, 4));
        assert_eq!(u32_at(&macho, filetype.offset), 2);
    }

    #[test]
    fn library_paths_and_imports_show_their_strings_and_load_commands() {
        let macho = MachoBuilder::default()
            .library("/usr/lib/libSystem.B.dylib")
            .library("/tmp/helper.dylib")
            .rpath("build/lib")
            .import("_printf")
            .import("_task_for_pid")
            .build();
        let shown = evidence(&macho, "macho-dylib");
        assert_eq!(
            all_noted(&macho, &shown, "path in the load command"),
            [&b"/tmp/helper.dylib"[..], b"build/lib"]
        );
        // Each load command is the one that holds its path.
        let dylib = spot(&shown, "LC_LOAD_DYLIB load command");
        assert_eq!(u32_at(&macho, dylib.offset), 0xc);
        assert_eq!(u32_at(&macho, dylib.offset + 4) as usize, dylib.len);
        let name = dylib.offset + u32_at(&macho, dylib.offset + 8) as usize;
        assert!(macho[name..].starts_with(b"/tmp/helper.dylib\0"));
        let rpath = spot(&shown, "LC_RPATH load command");
        assert_eq!(u32_at(&macho, rpath.offset), 0x8000_001c);
        let name = rpath.offset + u32_at(&macho, rpath.offset + 8) as usize;
        assert!(macho[name..].starts_with(b"build/lib\0"));

        let shown = evidence(&macho, "macho-imports");
        let name = spot(&shown, "name in the string table");
        assert!(!name.read);
        assert_eq!(
            noted(&macho, &shown, "name in the string table"),
            b"_task_for_pid"
        );
        // The symbol's n_strx is where its name is in the string table.
        let command = noted(&macho, &shown, "LC_SYMTAB load command");
        assert_eq!(u32_at(command, 0), 2);
        let entry = spot(&shown, "entry 1 of the symbol table (_task_for_pid)");
        assert_eq!(entry.len, 16);
        assert_eq!(entry.offset, u32_at(command, 8) as usize + 16);
        assert_eq!(
            (u32_at(command, 16) + u32_at(&macho, entry.offset)) as usize,
            name.offset
        );
    }

    #[test]
    fn the_signature_shows_who_signed_and_the_entitlements() {
        let macho = MachoBuilder::default()
            .signed(
                "com.example.tool",
                Some("ABCDE12345"),
                &[
                    "com.apple.security.app-sandbox",
                    "com.apple.security.get-task-allow",
                    "com.apple.security.cs.debugger",
                ],
            )
            .build();
        let shown = evidence(&macho, "macho-info");
        assert_eq!(
            facts(&shown, Fact::Read),
            ["cputype 0x100000c and filetype 2 of the Mach-O header; 5 load commands"]
        );
        let header = spot(&shown, "Mach-O header");
        assert_eq!((header.offset, header.len), (0, 32));
        assert_eq!(u32_at(&macho, 0), 0xfeed_facf);
        assert_eq!(
            noted(&macho, &shown, "identifier in the CodeDirectory"),
            b"com.example.tool"
        );
        assert_eq!(
            noted(&macho, &shown, "team identifier in the CodeDirectory"),
            b"ABCDE12345"
        );
        // The load command points at the signature the strings are in.
        let command = noted(&macho, &shown, "LC_CODE_SIGNATURE load command");
        assert_eq!((u32_at(command, 0), command.len()), (0x1d, 16));
        let signature = u32_at(command, 8) as usize;
        assert_eq!(macho[signature..signature + 4], [0xfa, 0xde, 0x0c, 0xc0]);
        let identifier = spot(&shown, "identifier in the CodeDirectory").offset;
        assert!(signature < identifier && identifier < signature + u32_at(command, 12) as usize);

        let shown = evidence(&macho, "macho-entitlements");
        assert_eq!(
            all_noted(&macho, &shown, "key in the entitlements blob"),
            [
                &b"com.apple.security.cs.debugger"[..],
                b"com.apple.security.get-task-allow"
            ]
        );
        assert!(shown.spots.iter().take(2).all(|s| !s.read));
        let blob = noted(&macho, &shown, "entitlements blob of the code signature");
        assert!(blob.starts_with(&[0xfa, 0xde, 0x71, 0x71]));
        assert!(blob.ends_with(b"</dict></plist>"));
        assert_eq!(
            u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize,
            blob.len()
        );
    }

    #[test]
    fn an_unsigned_and_an_ad_hoc_signed_program_say_what_is_missing() {
        let unsigned = MachoBuilder::default().build();
        assert!(
            facts(&evidence(&unsigned, "macho-info"), Fact::Read)
                .contains(&"no load command is LC_CODE_SIGNATURE")
        );
        let ad_hoc = MachoBuilder::default().signed("tool", None, &[]).build();
        let shown = evidence(&ad_hoc, "macho-info");
        assert!(
            facts(&shown, Fact::Read).contains(
                &"the signature has no CMS blob (magic 0xfade0b01) with content: no certificate signed it"
            ),
            "{:?}",
            shown.facts
        );
        assert_eq!(
            noted(&ad_hoc, &shown, "identifier in the CodeDirectory"),
            b"tool"
        );
    }

    #[test]
    fn in_a_universal_file_the_places_are_offsets_in_the_whole_file() {
        let thin = MachoBuilder::default()
            .library("/tmp/helper.dylib")
            .import("_ptrace")
            .signed("com.example.tool", None, &["task_for_pid-allow"])
            .build();
        let mut other = thin.clone();
        other.extend_from_slice(&[0; 64]);
        let fat = MachoBuilder::universal(&[&other, &thin]);
        // The first program starts at 0x4000 of the file.
        let shown = evidence(&fat, "macho-info");
        let header = spot(&shown, "Mach-O header");
        assert_eq!((header.offset, header.len), (0x4000, 32));
        assert_eq!(u32_at(&fat, header.offset), 0xfeed_facf);
        let table = spot(&shown, "fat_header and its fat_arch entries");
        assert_eq!((table.offset, table.len), (0, 48));
        assert_eq!(fat[..4], [0xca, 0xfe, 0xba, 0xbe]);
        assert_eq!(
            noted(&fat, &shown, "identifier in the CodeDirectory"),
            b"com.example.tool"
        );
        assert_eq!(
            u32_at(noted(&fat, &shown, "LC_CODE_SIGNATURE load command"), 0),
            0x1d
        );

        let shown = evidence(&fat, "macho-dylib");
        assert_eq!(
            noted(&fat, &shown, "path in the load command"),
            b"/tmp/helper.dylib"
        );
        assert!(spot(&shown, "path in the load command").offset > 0x4000);
        assert_eq!(
            u32_at(noted(&fat, &shown, "LC_LOAD_DYLIB load command"), 0),
            0xc
        );
        let shown = evidence(&fat, "macho-entitlements");
        assert_eq!(
            noted(&fat, &shown, "key in the entitlements blob"),
            b"task_for_pid-allow"
        );
        let shown = evidence(&fat, "macho-imports");
        assert_eq!(noted(&fat, &shown, "name in the string table"), b"_ptrace");
        let entry = spot(&shown, "entry 0 of the symbol table (_ptrace)");
        let command = noted(&fat, &shown, "LC_SYMTAB load command");
        assert_eq!(entry.offset, 0x4000 + u32_at(command, 8) as usize);
    }

    #[test]
    fn a_damaged_file_shows_its_header_and_why_reading_stopped() {
        let macho = MachoBuilder::default()
            .library("/usr/lib/libSystem.B.dylib")
            .build();
        let shown = evidence(&macho[..64], "macho-damaged");
        assert!(
            facts(&shown, Fact::Read)[0].starts_with("reading the file stopped with: "),
            "{:?}",
            shown.facts
        );
        let header = spot(&shown, "Mach-O header");
        assert_eq!((header.offset, header.len, header.read), (0, 32, true));

        // One program of a universal file that cannot be read: its
        // fat_arch, and where that says the program starts.
        let mut fat = MachoBuilder::universal(&[&macho]);
        fat[0x4000 + 20..0x4000 + 24].copy_from_slice(&[0xff; 4]);
        let shown = evidence(&fat, "macho-damaged");
        assert!(
            facts(&shown, Fact::Read)[0]
                .starts_with("reading the program of fat_arch 0 stopped with: "),
            "{:?}",
            shown.facts
        );
        let arch = noted(&fat, &shown, "fat_arch 0");
        assert_eq!(arch.len(), 20);
        assert_eq!(u32::from_be_bytes(arch[8..12].try_into().unwrap()), 0x4000);
        assert_eq!(
            spot(&shown, "start of the program of fat_arch 0").offset,
            0x4000
        );

        // A universal file that names programs and is cut before them.
        let shown = evidence(&fat[..12], "macho-damaged");
        assert_eq!(
            facts(&shown, Fact::Measured),
            ["nfat_arch of the fat_header is 1; no fat_arch could be read"]
        );
        assert_eq!(noted(&fat, &shown, "fat_header"), &fat[..8]);
    }

    #[test]
    fn damage_never_panics() {
        let macho = MachoBuilder::default()
            .library("/usr/lib/libSystem.B.dylib")
            .rpath("@loader_path/../lib")
            .import("_ptrace")
            .signed(
                "com.example.tool",
                Some("ABCDE12345"),
                &["task_for_pid-allow"],
            )
            .build();
        let fat = MachoBuilder::universal(&[&macho]);
        for file in [&macho, &fat] {
            for cut in 0..file.len() {
                run(&file[..cut]);
            }
            for at in (4..file.len().saturating_sub(4)).step_by(4) {
                let mut bad = file.to_vec();
                bad[at..at + 4].copy_from_slice(&[0xff; 4]);
                run(&bad);
            }
        }
        assert!(
            run(&macho[..64])
                .iter()
                .any(|f| f.starts_with("LOW macho-damaged"))
        );
    }
}
