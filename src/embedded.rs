//! Byte-level checks for content hidden inside a file: nested PEs, archive
//! signatures, common shellcode stubs and a 4 KB entropy map.

use crate::finding::Out;
use crate::severity::Severity::{High, Low, Med};
use crate::util::{entropy, is_printable};
use memchr::memmem;

const CHECK: &str = "embedded";
const NESTED: &str = "nested-pe";
const BLOCK: usize = 4096;
const HOT_ENTROPY: f64 = 7.2;
/// Offsets listed per signature.
const SHOWN: usize = 3;

const ARCHIVES: [(&[u8], &str); 4] = [
    (b"PK\x03\x04", "ZIP"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7zip"),
    (b"MSCF", "CAB"),
];

/// Offsets beyond 0 where an MZ header points at a PE signature.
pub fn nested_pe_offsets(data: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    for off in memmem::find_iter(data, b"MZ") {
        if off == 0 {
            continue;
        }
        let Some(field) = data.get(off + 0x3c..off + 0x40) else {
            break;
        };
        let lfanew = u32::from_le_bytes([field[0], field[1], field[2], field[3]]) as usize;
        // Real DOS stubs are small; a huge e_lfanew is a coincidence.
        if !(0x40..=0x1000).contains(&lfanew) {
            continue;
        }
        if data.get(off + lfanew..off + lfanew + 4) == Some(b"PE\0\0") {
            found.push(off);
        }
    }
    found
}

pub fn check_nested_pe(data: &[u8], out: &mut Out) {
    let offsets = nested_pe_offsets(data);
    if offsets.is_empty() {
        return;
    }
    let shown: Vec<String> = offsets
        .iter()
        .take(SHOWN)
        .map(|o| format!("0x{o:X}"))
        .collect();
    out.add(
        Med,
        NESTED,
        NESTED,
        format!(
            "nested PE: {} embedded executable(s) beyond offset 0, at {}{} — carve: dd skip=<offset> bs=1",
            offsets.len(),
            shown.join(", "),
            if offsets.len() > SHOWN { ", ..." } else { "" }
        ),
    );
    for &off in offsets.iter().take(SHOWN) {
        out.at("MZ header", off, 2);
    }
}

/// x86 `cld; call +N` with a short forward displacement.
fn x86_stub_offsets(data: &[u8]) -> Vec<usize> {
    memmem::find_iter(data, b"\xfc\xe8")
        .filter(|&off| matches!(data.get(off + 2..off + 6), Some([0x80..=0x89, 0, 0, 0])))
        .take(SHOWN)
        .collect()
}

/// How a file starts when its format is dense by design: pictures, sound,
/// video, fonts, compressed streams, archives and certificate stores.
const DENSE: [(usize, &[u8]); 32] = [
    (0, b"\xff\xd8\xff"),      // JPEG
    (0, b"\x89PNG\r\n\x1a\n"), // PNG
    (0, b"GIF8"),              // GIF
    (0, b"RIFF"),              // WebP, AVI, WAV
    (4, b"ftyp"),              // MP4, MOV, HEIC, AVIF
    (0, b"\x1a\x45\xdf\xa3"),  // Matroska, WebM
    (0, b"\x30\x26\xb2\x75"),  // ASF, WMV, WMA
    (0, b"\x00\x00\x01\xba"),  // MPEG program stream
    (0, b"\x00\x00\x01\xb3"),  // MPEG video
    (0, b"FLV\x01"),           // Flash video
    (0, b"OggS"),              // Ogg
    (0, b"fLaC"),              // FLAC
    (0, b"ID3"),               // MP3 with a tag
    (0, b"\xff\xfb"),          // MP3 frames
    (0, b"\xff\xf3"),
    (0, b"\xff\xf2"),
    (0, b"wOFF"), // web fonts
    (0, b"wOF2"),
    (0, b"\x80\x01"),           // Type 1 font, binary form
    (0, b"PK\x03\x04"),         // ZIP
    (0, b"Rar!\x1a\x07"),       // RAR
    (0, b"7z\xbc\xaf\x27\x1c"), // 7-Zip
    (0, b"MSCF"),               // CAB
    (0, b"\x1f\x8b"),           // gzip
    (0, b"BZh"),                // bzip2
    (0, b"\xfd7zXZ\x00"),       // xz
    (0, b"\x28\xb5\x2f\xfd"),   // Zstandard
    (0, b"\x04\x22\x4d\x18"),   // LZ4
    (0, b"\x78\x01"),           // zlib
    (0, b"\x78\x9c"),
    (0, b"\x78\xda"),
    (0, b"0\x82"), // DER: certificates, PKCS#12 stores
];

/// A count of the file's own bytes in its first four, little-endian: the
/// size of the header in front of the counted bytes, 4 to 16.
fn own_length_header(data: &[u8]) -> Option<usize> {
    let first = data.first_chunk::<4>()?;
    let counted = u32::from_le_bytes(*first) as usize;
    let header = data.len().checked_sub(counted)?;
    (4..=16).contains(&header).then_some(header)
}

/// A file of no known format whose every 4 KB block is high-entropy: what
/// encrypted content looks like when it is kept in a file of its own, as a
/// payload is when another program decrypts it. True when it was reported;
/// the entropy map then has nothing to add.
pub fn check_opaque(data: &[u8], out: &mut Out) -> bool {
    let blocks = data.as_chunks::<BLOCK>().0;
    // A file that opens with a line of text has a format, known here or
    // not; eight bytes of noise read as text once in a few thousand files.
    let text_header = data
        .iter()
        .take(8)
        .all(|&b| is_printable(b) || matches!(b, b'\t' | b'\n' | b'\r'));
    if blocks.len() < 2
        || text_header
        || DENSE
            .iter()
            .any(|(at, magic)| data.get(*at..).is_some_and(|d| d.starts_with(magic)))
        || !blocks.iter().all(|b| entropy(&b[..]) >= HOT_ENTROPY)
    {
        return false;
    }
    let header = own_length_header(data);
    out.add(
        Med,
        "opaque-blob",
        CHECK,
        // No size here: the text identifies the finding in a baseline.
        format!(
            "the whole file is high-entropy and has no known format{} — encrypted content, \
             as a payload is when it is kept apart from the program that decrypts it?",
            if header.is_some() {
                ", and it starts with a count of its own bytes"
            } else {
                ""
            }
        ),
    );
    out.measured(format!(
        "all {} of the file's 4 KB blocks at or above {HOT_ENTROPY} bits per byte",
        blocks.len()
    ));
    if let Some(header) = header {
        out.measured(format!(
            "the first 4 bytes read as a number: {}, the bytes that follow a {header}-byte header",
            data.len() - header
        ));
        out.at("count of the bytes that follow", 0, 4);
    }
    out.at("high-entropy block", 0, BLOCK);
    true
}

/// `compressed`: the format is compressed by design (an archive), so high
/// entropy says nothing.
pub fn check_embedded(data: &[u8], compressed: bool, out: &mut Out) {
    if data.len() < 64 {
        return;
    }
    for off in memmem::find_iter(data, b"\xfc\x48\x83\xe4\xf0\xe8").take(SHOWN) {
        out.add(
            High,
            "shellcode-stub",
            CHECK,
            format!("x64 shellcode prologue at file offset 0x{off:X}"),
        );
        out.at("x64 prologue", off, 6);
    }
    for off in x86_stub_offsets(data) {
        out.add(
            High,
            "shellcode-stub",
            CHECK,
            format!("x86 shellcode prologue at file offset 0x{off:X}"),
        );
        out.at("x86 prologue", off, 6);
    }

    for (magic, name) in ARCHIVES {
        // A file that is itself this kind of archive has the signature at
        // every member; only a signature inside something else is embedded.
        if data.starts_with(magic) {
            continue;
        }
        for off in memmem::find_iter(data, magic).take(SHOWN) {
            out.add(
                Med,
                "embedded-archive",
                CHECK,
                format!("embedded {name} archive at 0x{off:X} — carve: dd skip={off} bs=1"),
            );
            out.at(&format!("{name} signature"), off, magic.len());
        }
    }

    if data.len() >= 2 * BLOCK && !compressed {
        let hot: Vec<usize> = data
            .as_chunks::<BLOCK>()
            .0
            .iter()
            .enumerate()
            .filter(|(_, block)| entropy(&block[..]) >= HOT_ENTROPY)
            .map(|(i, _)| i * BLOCK)
            .collect();
        if hot.len() >= 2 {
            let shown: Vec<String> = hot.iter().take(SHOWN).map(|o| format!("0x{o:X}")).collect();
            out.add(
                Low,
                "entropy-map",
                CHECK,
                format!(
                    "high-entropy regions ({} of {} 4 KB blocks) starting at {} — encrypted or compressed data? (normal code averages ~6)",
                    hot.len(),
                    data.len() / BLOCK,
                    shown.join(", ")
                ),
            );
            for &off in hot.iter().take(SHOWN) {
                out.at("high-entropy block", off, BLOCK);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cats(out: &Out) -> Vec<&str> {
        out.findings.iter().map(|f| f.category.as_str()).collect()
    }

    /// A deterministic high-entropy block (xorshift).
    pub fn noisy(len: usize) -> Vec<u8> {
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
    fn archive_signatures_inside_a_file() {
        let mut data = vec![0u8; 256];
        data.extend(b"PK\x03\x04");
        data.extend(vec![0u8; 64]);
        data.extend(b"MSCF");
        data.extend(vec![0u8; 64]);
        let mut out = Out::default();
        check_embedded(&data, false, &mut out);
        assert_eq!(cats(&out), ["embedded-archive", "embedded-archive"]);
        assert!(out.findings[0].description.contains("ZIP archive at 0x100"));
    }

    #[test]
    fn an_archive_is_not_embedded_in_itself() {
        let mut data = b"PK\x03\x04".to_vec();
        data.extend(vec![0u8; 128]);
        data.extend(b"PK\x03\x04");
        data.extend(vec![0u8; 128]);
        let mut out = Out::default();
        check_embedded(&data, false, &mut out);
        assert!(out.findings.is_empty());
    }

    #[test]
    fn shellcode_prologues() {
        let mut data = vec![0x90u8; 128];
        data.extend(b"\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00");
        data.extend(vec![0x90u8; 32]);
        data.extend(b"\xfc\xe8\x82\x00\x00\x00");
        data.extend(b"\xfc\xe8\x90\x00\x00\x00"); // displacement out of range
        let mut out = Out::default();
        check_embedded(&data, false, &mut out);
        assert_eq!(cats(&out), ["shellcode-stub", "shellcode-stub"]);
        assert!(out.findings[0].description.starts_with("x64"));
        assert!(out.findings[1].description.starts_with("x86"));
    }

    #[test]
    fn each_finding_notes_the_place_it_read() {
        let mut data = vec![0x90u8; 128];
        data.extend(b"\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00");
        data.extend(vec![0u8; 118]);
        data.extend(b"PK\x03\x04");
        data.extend(vec![0u8; 64]);
        let mut out = Out::default();
        check_embedded(&data, false, &mut out);
        let spots: Vec<(&str, &str, usize, usize)> = out
            .findings
            .iter()
            .flat_map(|f| {
                let evidence = f.evidence.as_deref().expect("a place");
                evidence
                    .spots
                    .iter()
                    .map(|s| (f.category.as_str(), s.part.as_str(), s.offset, s.len))
            })
            .collect();
        assert_eq!(
            spots,
            [
                ("shellcode-stub", "x64 prologue", 128, 6),
                ("embedded-archive", "ZIP signature", 256, 4),
            ]
        );
        // Filled from the file, the place holds the bytes that matched.
        let mut evidence = out.findings[0].evidence.clone().unwrap();
        evidence.fill(&data);
        assert_eq!(evidence.matches[0].bytes, b"\xfc\x48\x83\xe4\xf0\xe8");
    }

    #[test]
    fn entropy_map_needs_two_hot_blocks() {
        let mut one = vec![0u8; BLOCK];
        one.extend(noisy(BLOCK));
        one.extend(vec![0u8; BLOCK]);
        let mut out = Out::default();
        check_embedded(&one, false, &mut out);
        assert!(out.findings.is_empty());

        let mut two = vec![0u8; BLOCK];
        two.extend(noisy(2 * BLOCK));
        let mut out = Out::default();
        check_embedded(&two, false, &mut out);
        assert_eq!(cats(&out), ["entropy-map"]);
        assert!(out.findings[0].description.contains("0x1000, 0x2000"));
    }

    #[test]
    fn a_file_of_nothing_but_noise_is_an_opaque_blob() {
        let noise = noisy(6 * BLOCK + 100);
        let mut out = Out::default();
        assert!(check_opaque(&noise, &mut out));
        assert_eq!(cats(&out), ["opaque-blob"]);
        assert_eq!(out.findings[0].severity, Med);
        assert!(
            !out.findings[0]
                .description
                .contains("count of its own bytes")
        );

        // The same bytes behind a count of themselves and four more bytes.
        let mut counted = (noise.len() as u32).to_le_bytes().to_vec();
        counted.extend([0x03, 0x10, 0x36, 0xf7]);
        counted.extend(&noise);
        let mut out = Out::default();
        assert!(check_opaque(&counted, &mut out));
        assert!(
            out.findings[0]
                .description
                .contains("count of its own bytes")
        );
        let spots = &out.findings[0].evidence.as_deref().expect("a place").spots;
        assert_eq!((spots[0].offset, spots[0].len), (0, 4));
    }

    #[test]
    fn dense_formats_small_files_and_files_with_a_plain_block_are_not_opaque() {
        let noise = noisy(6 * BLOCK);
        for (at, magic) in DENSE {
            let mut file = noise.clone();
            file[at..at + magic.len()].copy_from_slice(magic);
            let mut out = Out::default();
            assert!(!check_opaque(&file, &mut out), "{magic:?}");
            assert!(out.findings.is_empty());
        }
        let mut out = Out::default();
        assert!(!check_opaque(&noisy(2 * BLOCK - 1), &mut out));
        // A line of text first: a format with a readable header.
        let mut headed = noise.clone();
        headed[..8].copy_from_slice(b"# index\n");
        assert!(!check_opaque(&headed, &mut out));
        // One block of plain bytes: the entropy map's business, not this check's.
        let mut mixed = noisy(3 * BLOCK);
        mixed[BLOCK..2 * BLOCK].fill(0);
        assert!(!check_opaque(&mixed, &mut out));
        assert!(out.findings.is_empty());
    }

    #[test]
    fn nested_pe_needs_a_valid_header_chain() {
        let mut data = vec![0u8; 0x200];
        // A bare "MZ" with nothing behind it is not a nested PE.
        data[0x10] = b'M';
        data[0x11] = b'Z';
        assert!(nested_pe_offsets(&data).is_empty());

        let at = 0x100;
        data[at] = b'M';
        data[at + 1] = b'Z';
        data[at + 0x3c] = 0x80;
        data[at + 0x80..at + 0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(nested_pe_offsets(&data), [at]);
        let mut out = Out::default();
        check_nested_pe(&data, &mut out);
        assert!(out.findings[0].description.contains("at 0x100"));
    }
}
