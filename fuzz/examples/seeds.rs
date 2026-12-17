//! Writes a starting corpus for every target into `corpus/<target>/`.
//!
//! Each file is built here, from the same builders the tests use: small,
//! well-formed, and harmless. The fuzzer gets further from a file that
//! parses than from nothing.

use shingan::testutil::{
    CfbBuilder, ElfBuilder, Import, LnkBuilder, MachoBuilder, PeBuilder, RWX, ZipBuilder,
    vba_compress, version_block,
};
use std::io::Write;
use std::path::Path;

const MACRO: &str = "Attribute VB_Name = \"ThisDocument\"\r\n\
    Sub AutoOpen()\r\n\
    Shell \"cmd.exe /c echo http://files.example.test/stage.bin\"\r\n\
    End Sub\r\n";

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("deflate");
    encoder.finish().expect("deflate")
}

fn gzip(name: Option<&str>, data: &[u8]) -> Vec<u8> {
    let mut builder = flate2::GzBuilder::new();
    if let Some(name) = name {
        builder = builder.filename(name);
    }
    let mut encoder = builder.write(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("gzip");
    encoder.finish().expect("gzip")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn module_stream(source: &str) -> Vec<u8> {
    let mut module = vec![0x01, 0x16, 0x03, 0x00];
    module.extend(std::iter::repeat_n(0x5a, 64));
    module.extend(vba_compress(source.as_bytes()));
    module
}

/// An `Ole10Native` stream: a file a document carries, with its name.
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

/// An OLE 1.0 object header, as `\objdata` spells in hex.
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

/// A BIFF record of a workbook stream: an id, a length, a body.
fn record(id: u16, body: &[u8]) -> Vec<u8> {
    let mut record = id.to_le_bytes().to_vec();
    record.extend_from_slice(&(body.len() as u16).to_le_bytes());
    record.extend_from_slice(body);
    record
}

/// A BOUNDSHEET record: one sheet of a workbook, by name.
fn sheet(name: &str, kind: u8, hidden: u8, wide: bool) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0, hidden, kind, name.len() as u8, u8::from(wide)];
    for byte in name.bytes() {
        body.push(byte);
        if wide {
            body.push(0);
        }
    }
    record(0x0085, &body)
}

/// An archive of one stored member whose sizes and offset are in a ZIP64
/// extra field, with the ZIP64 end records that go with it.
fn zip64(name: &str, content: &[u8]) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(content);
    let size = content.len() as u64;
    let escape = u32::MAX.to_le_bytes();
    let mut extra = vec![1, 0, 24, 0];
    for value in [size, size, 0] {
        extra.extend_from_slice(&value.to_le_bytes());
    }

    let mut file = b"PK\x03\x04\x2d\0\0\0\0\0\0\0\0\0".to_vec();
    file.extend_from_slice(&crc.sum().to_le_bytes());
    file.extend_from_slice(&(size as u32).to_le_bytes());
    file.extend_from_slice(&(size as u32).to_le_bytes());
    file.extend_from_slice(&(name.len() as u16).to_le_bytes());
    file.extend_from_slice(&[0, 0]);
    file.extend_from_slice(name.as_bytes());
    file.extend_from_slice(content);

    let directory = file.len() as u64;
    file.extend_from_slice(b"PK\x01\x02\x2d\0\x2d\0\0\0\0\0\0\0\0\0");
    file.extend_from_slice(&crc.sum().to_le_bytes());
    file.extend_from_slice(&escape);
    file.extend_from_slice(&escape);
    file.extend_from_slice(&(name.len() as u16).to_le_bytes());
    file.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    file.extend_from_slice(&[0; 10]);
    file.extend_from_slice(&escape);
    file.extend_from_slice(name.as_bytes());
    file.extend_from_slice(&extra);
    let directory_size = file.len() as u64 - directory;

    let end = file.len() as u64;
    file.extend_from_slice(b"PK\x06\x06");
    file.extend_from_slice(&44u64.to_le_bytes());
    file.extend_from_slice(&[0x2d, 0, 0x2d, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for value in [1, 1, directory_size, directory] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(b"PK\x06\x07\0\0\0\0");
    file.extend_from_slice(&end.to_le_bytes());
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(b"PK\x05\x06\0\0\0\0\xff\xff\xff\xff");
    file.extend_from_slice(&escape);
    file.extend_from_slice(&escape);
    file.extend_from_slice(&[0, 0]);
    file
}

fn pdf_object(number: usize, dictionary: &str, stream: Option<&[u8]>) -> Vec<u8> {
    let mut out = format!("{number} 0 obj\n<< {dictionary} >>\n").into_bytes();
    if let Some(body) = stream {
        out.extend_from_slice(b"stream\r\n");
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\nendstream\n");
    }
    out.extend_from_slice(b"endobj\n");
    out
}

fn pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    for object in objects {
        out.extend_from_slice(object);
    }
    out.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n");
    out
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let mut written = 0;
    let mut put = |target: &str, name: &str, bytes: &[u8]| {
        let dir = root.join(target);
        std::fs::create_dir_all(&dir).expect("corpus directory");
        std::fs::write(dir.join(name), bytes).expect("seed");
        written += 1;
    };

    // OLE compound files.
    let vba_project = CfbBuilder::default()
        .stream("VBA/ThisDocument", &module_stream(MACRO))
        .stream("VBA/dir", &vba_compress(b"\x01\x00\x04\x00\x00\x00"))
        .stream(
            "PROJECT",
            b"ID=\"{00000000-0000-0000-0000-000000000000}\"\r\n",
        )
        .build();
    let word = CfbBuilder::default()
        .stream("WordDocument", &[0u8; 5000])
        .stream("Macros/VBA/ThisDocument", &module_stream(MACRO))
        .stream(
            "Macros/VBA/_VBA_PROJECT",
            &[0xcc, 0x61, 0xff, 0xff, 0, 0, 0],
        )
        .stream("\u{1}CompObj", b"Microsoft Word 97-2003 Document\0")
        .build();
    let packaged = CfbBuilder::default()
        .stream(
            "\u{1}Ole10Native",
            &package("notes.txt", b"some text in a package"),
        )
        .stream("\u{1}CompObj", b"Package\0")
        .build();
    let message = CfbBuilder::default()
        .stream("__substg1.0_0037001F", b"s\0u\0b\0j\0e\0c\0t\0")
        .stream(
            "__attach_version1.0_#00000000/__substg1.0_3707001F",
            b"a\0.\0t\0x\0t\0",
        )
        .stream(
            "__attach_version1.0_#00000000/__substg1.0_37010102",
            b"attached text",
        )
        .build();
    let workbook = CfbBuilder::default()
        .stream(
            "Workbook",
            &[
                0x09, 0x08, 0x10, 0, 0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .build();
    put("ole", "vba-project", &vba_project);
    put("ole", "word-macros", &word);
    put("ole", "package", &packaged);
    put("ole", "message", &message);
    put("ole", "workbook", &workbook);
    // The parts of a workbook and of macro source that a fuzzer does not
    // come to by itself: records by id, and words in the source.
    let mut records = record(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    records.extend(sheet("Sheet1", 0, 0, false));
    records.extend(sheet("Macro1", 1, 2, false));
    records.extend(sheet("Wide", 1, 0, true));
    records.extend(record(0x002f, &[0, 0, 0, 0]));
    records.extend(record(0x000a, &[]));
    let sheets = CfbBuilder::default().stream("Workbook", &records).build();
    let loader = format!(
        "Attribute VB_Name = \"Module1\"\r\n\
         Private Declare PtrSafe Function VirtualAlloc Lib \"kernel32\" () As LongPtr\r\n\
         Sub Document_Open()\r\n\
         Set request = CreateObject(\"MSXML2.XMLHTTP\")\r\n\
         text = StrReverse(\"txet\") & {}\r\n\
         CallByName request, \"Open\", 1\r\n\
         End Sub\r\n",
        "Chr(104) & ".repeat(20) + "\"\""
    );
    let words = CfbBuilder::default()
        .stream("PowerPoint Document", &[0u8; 5000])
        .stream("VBA/Module1", &module_stream(&loader))
        .build();
    put("ole", "workbook-sheets", &sheets);
    put("ole", "macro-words", &words);

    // VBA compression: literals only, and a chunk with copy tokens.
    put("vba", "literals", &vba_compress(MACRO.as_bytes()));
    put(
        "vba",
        "long",
        &vba_compress(&b"Attribute VB_Name = \"M\"\r\n".repeat(400)),
    );
    put(
        "vba",
        "copy-tokens",
        &[
            0x01, 0x2f, 0xb0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66,
            0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6a, 0x01, 0x38, 0x08, 0x61, 0x6b, 0x6c, 0x00,
            0x30, 0x6d, 0x6e, 0x6f, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7a, 0x00, 0x3c,
        ],
    );
    put("vba", "stored", &{
        let mut chunk = vec![0x01, 0xff, 0x3f];
        chunk.extend(std::iter::repeat_n(b'A', 4096));
        chunk
    });

    // ZIP archives and OOXML documents.
    let plain = ZipBuilder::default()
        .dir("notes/")
        .deflated(
            "notes/readme.txt",
            b"fetch http://files.example.test/update",
        )
        .stored("notes/raw.bin", &[1, 2, 3, 4])
        .build();
    let odd = ZipBuilder::default()
        .deflated("a.txt", &[0u8; 2000])
        .declaring(1)
        .again("b.txt")
        .stored("docs/report.pdf.exe", b"x")
        .symlink("link", "../outside")
        .stored("secret.txt", b"sealed")
        .encrypted()
        .build();
    let document = ZipBuilder::default()
        .deflated(
            "[Content_Types].xml",
            br#"<Types><Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>"#,
        )
        .deflated(
            "word/_rels/settings.xml.rels",
            br#"<Relationships><Relationship Type="http://schemas.example.test/attachedTemplate" Target="http://files.example.test/t.dotm" TargetMode="External"/></Relationships>"#,
        )
        .deflated("word/document.xml", b"<w:document><w:instrText>DDEAUTO x</w:instrText></w:document>")
        .deflated("word/vbaProject.bin", &vba_project)
        .build();
    let nested = ZipBuilder::default()
        .deflated("inner.zip", &plain)
        .deflated(
            "inner.gz",
            &gzip(Some("inner.txt"), b"text in a gzip member"),
        )
        .build();
    let mut prefixed = b"MZ stub in front of the archive ".to_vec();
    prefixed.extend_from_slice(&plain);
    put("zip", "plain", &plain);
    put("zip", "odd", &odd);
    put("zip", "ooxml", &document);
    put("zip", "nested", &nested);
    put("zip", "prefixed", &prefixed);
    put("zip", "empty", &ZipBuilder::default().build());
    put(
        "zip",
        "zip64",
        &zip64("notes.txt", b"sizes in the extra field"),
    );

    put(
        "gzip",
        "plain",
        &gzip(None, b"see http://files.example.test/notes"),
    );
    put("gzip", "named", &gzip(Some("scan.pdf.exe"), b"MZ"));
    put("gzip", "archive", &gzip(Some("a.zip"), &plain));

    // Windows shortcuts.
    put(
        "lnk",
        "local",
        &LnkBuilder::default()
            .target("C:\\Windows\\System32\\cmd.exe")
            .name("Quarterly report")
            .working_dir("C:\\Users\\Public")
            .arguments("/c echo hello")
            .icon("C:\\Windows\\System32\\shell32.dll")
            .machine("desktop-example")
            .build(),
    );
    put(
        "lnk",
        "share",
        &LnkBuilder::default()
            .share("\\\\files.example.test\\share", "tool.exe")
            .env_target("%ComSpec%")
            .show_command(7)
            .unicode(false)
            .overlay(b"bytes after the last block")
            .build(),
    );

    // PDF documents.
    let page = zlib(b"BT /F1 12 Tf (Minutes of the meeting) Tj ET");
    let inner =
        zlib(b"7 0 8 60 << /S /J#61vaScript /JS <6170702e616c657274283129> >> << /Launch 9 0 R >>");
    put(
        "pdf",
        "plain",
        &pdf(&[
            pdf_object(1, "/Type /Catalog /Pages 2 0 R /OpenAction 6 0 R", None),
            pdf_object(2, "/Type /Pages /Kids [3 0 R] /Count 1", None),
            pdf_object(
                4,
                &format!("/Length {} /Filter /FlateDecode", page.len()),
                Some(&page),
            ),
            pdf_object(5, "/S /URI /URI (http://docs.example.test/guide)", None),
            pdf_object(
                6,
                &format!(
                    "/Type /ObjStm /N 2 /First 10 /Length {} /Filter /Fl",
                    inner.len()
                ),
                Some(&inner),
            ),
        ]),
    );
    put(
        "pdf",
        "filters",
        &pdf(&[
            pdf_object(
                1,
                "/Filter [/ASCIIHexDecode /ASCII85Decode]",
                Some(b"3c7e383763555244 5d692c224562 6f38307e3e>"),
            ),
            pdf_object(2, "/Filter /A85", Some(b"<~87cURD]i,\"Ebo80~>")),
            pdf_object(
                3,
                "/Filter [/AHx /A85 /Fl] /EmbeddedFile /Encrypt",
                Some(b"7a7a21217e3e>"),
            ),
            pdf_object(
                4,
                "/Filter /DCTDecode /AA << /O 5 0 R >>",
                Some(b"\xff\xd8\xff\xe0"),
            ),
            pdf_object(
                5,
                "/T <FEFF0048006900200074006800650072> /V <48656c6c6f20776f726c6421>",
                None,
            ),
        ]),
    );
    put(
        "pdf",
        "names",
        &pdf(&[
            pdf_object(1, "/Filter /LZWDecode /XFA 2 0 R", Some(b"\x80\x0b\x60")),
            pdf_object(2, "/Filter [/JBIG2Decode /JPXDecode /LZW]", Some(b"\0\0")),
            pdf_object(
                3,
                "/S /GoToE /F (other.pdf) /S /GoToR /S /SubmitForm /S /ImportData /RichMedia",
                None,
            ),
        ]),
    );

    // RTF documents.
    let rtf = |body: &str| format!("{{\\rtf1\\ansi {body}}}").into_bytes();
    put(
        "rtf",
        "package",
        &rtf(&format!(
            "{{\\object\\objemb{{\\*\\objclass Package}}{{\\*\\objdata {}}}}}",
            hex(&ole1("Package", 2, &package("notes.txt", b"text")[4..]))
        )),
    );
    put(
        "rtf",
        "compound",
        &rtf(&format!(
            "{{\\object\\objemb{{\\*\\objdata 01\\'ab05{{\\*\\junk 99}}\r\n{}\\bin4 abcd}}}}",
            &hex(&ole1("Word.Document.8", 2, &packaged))[4..]
        )),
    );
    put(
        "rtf",
        "linked",
        &rtf(&format!(
            "{{\\object\\objautlink{{\\*\\objdata {}}}}}{{\\*\\template http://files.example.test/t.dotm}}{{\\field{{\\*\\fldinst DDEAUTO x}}}}",
            hex(&ole1("Equation.3", 1, b""))
        )),
    );

    // Programs.
    put("elf", "plain", &ElfBuilder::default().build());
    put(
        "elf",
        "dynamic",
        &ElfBuilder::default()
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .library("libc.so.6")
            .runpath("$ORIGIN/../lib:/tmp")
            .import("ptrace")
            .import("execve")
            .sections()
            .build(),
    );
    put(
        "elf",
        "odd",
        &ElfBuilder::default()
            .code(&[0x90; 64])
            .writable_code()
            .executable_stack()
            .entry(0x10)
            .build(),
    );
    let thin = MachoBuilder::default()
        .library("/usr/lib/libSystem.B.dylib")
        .rpath("@executable_path/../Frameworks")
        .import("_ptrace")
        .signed(
            "com.example.tool",
            Some("ABCDE12345"),
            &["com.apple.security.get-task-allow"],
        )
        .build();
    let other = MachoBuilder::default()
        .code(&[0x1f, 0x20, 0x03, 0xd5])
        .writable_code()
        .no_pagezero()
        .build();
    put("macho", "signed", &thin);
    put("macho", "odd", &other);
    put(
        "macho",
        "universal",
        &MachoBuilder::universal(&[&thin, &other]),
    );

    put("pe", "plain", &PeBuilder::default().build());
    let mut rich = PeBuilder::default()
        .section("UPX0", vec![0x90; 512], RWX)
        .import(
            "kernel32.dll",
            vec![Import::Name("VirtualAllocEx"), Import::Ordinal(7)],
        )
        .import_names("ws2_32.dll", &["connect", "send"]);
    rich.pdb_path = Some("C:\\build\\tool\\release\\tool.pdb");
    rich.tls_callbacks = 1;
    rich.exports = true;
    rich.relocations = true;
    rich.overlay = b"bytes after the last section".to_vec();
    rich.resources = vec![
        (
            16,
            version_block(&[("CompanyName", "Example"), ("OriginalFilename", "tool.exe")]),
        ),
        (10, plain.clone()),
    ];
    put("pe", "rich", &rich.build());
    // A COFF symbol table after the last section, as an unstripped MinGW
    // or Go build has, and a section whose name is kept in its strings.
    let mut table = vec![0u8; 3 * 18];
    let strings = b".debug_info\0.debug_line\0";
    table.extend_from_slice(&(strings.len() as u32 + 4).to_le_bytes());
    table.extend_from_slice(strings);
    let mut unstripped = PeBuilder::default().section("/4", vec![0x41; 512], 0x4200_0040);
    unstripped.overlay = table.clone();
    let mut unstripped = unstripped.build();
    let coff =
        u32::from_le_bytes(unstripped[0x3c..0x40].try_into().expect("four bytes")) as usize + 4;
    let start = (unstripped.len() - table.len()) as u32;
    unstripped[coff + 8..coff + 12].copy_from_slice(&start.to_le_bytes());
    unstripped[coff + 12..coff + 16].copy_from_slice(&3u32.to_le_bytes());
    put("pe", "symbols", &unstripped);

    // A Rich header in the DOS stub: the marker, three words of padding and
    // two tool records, each word XORed with the key that follows `Rich`.
    let mut tools = PeBuilder::default().build();
    let key = 0x5a5a_a5a5u32;
    let words = [0x536e_6144, 0, 0, 0, 0x0104_7809, 12, 0x0101_7809, 3];
    for (i, word) in words.iter().enumerate() {
        tools[0x40 + i * 4..0x44 + i * 4].copy_from_slice(&(word ^ key).to_le_bytes());
    }
    tools[0x60..0x64].copy_from_slice(b"Rich");
    tools[0x64..0x68].copy_from_slice(&key.to_le_bytes());
    put("pe", "tool-records", &tools);

    let mut library = PeBuilder::default();
    library.dll = true;
    library.repro = true;
    put("pe", "library", &library.build());

    // The metadata of managed programs, alone and inside a PE.
    let mut manager = shingan::dotnet::build::Metadata::new();
    let mscorlib = manager.assembly("Updater");
    let base = manager.type_ref(mscorlib, "System", "AppDomainManager");
    let first = manager.type_def("Updater", "Init", base, false);
    manager.type_def("Updater", "Derived", first, true);
    let marshal = manager.type_ref(mscorlib, "System.Runtime.InteropServices", "Marshal");
    manager.member_ref(marshal, "GetDelegateForFunctionPointer", &[0, 2, 0x12, 5, 0x18]);
    let assembly = manager.type_ref(mscorlib, "System.Reflection", "Assembly");
    manager.member_ref(assembly, "Load", &[0, 1, 0x12, 9, 0x1d, 0x05]);
    put("dotnet", "manager", &manager.finish());
    let mut natives = shingan::dotnet::build::Metadata::new();
    natives.assembly("Tool");
    natives.native("kernel32.dll", "VirtualAllocEx");
    natives.native("kernel32.dll", "WriteProcessMemory");
    natives.native("kernel32.dll", "CreateRemoteThread");
    natives.decoy_stream = true;
    put("dotnet", "natives", &natives.finish());
    let managed = PeBuilder {
        dll: true,
        clr: Some(manager.finish()),
        ..PeBuilder::default()
    };
    put("pe", "managed", &managed.build());

    // Text for the decoders.
    put(
        "decode",
        "base64",
        b"\x80\x81ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/aHR0cDovL3Byb2JlLmV4YW1wbGUudGVzdC9zdGFnZTIvcGF5bG9hZC5iaW4=\x80",
    );
    put(
        "decode",
        "wide",
        b"SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
    );
    let xored: Vec<u8> =
        b"\0\0http://files.example.test/gate.php and C:\\Users\\Public\\run.exe\0\0"
            .iter()
            .map(|b| b ^ 0x5a)
            .collect();
    put("decode", "xor", &xored);
    put(
        "decode",
        "reversed",
        b"exe.nur\\cilbuP\\sresU\\:C  php.etag/tset.elpmaxe.selif//:ptth",
    );

    println!("{written} seed files written under {}", root.display());
}
