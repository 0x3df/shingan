//! PE checks, run against small PE images built in code. No sample files.

use shingan::finding::{Finding, Out};
use shingan::pe;
use shingan::scan::{Context, Profile, scan_bytes};
use shingan::testutil::{Import, PeBuilder, RDATA, RWX, TEXT, version_block};
use std::path::Path;

fn headers(image: &[u8]) -> (Out, Option<pe::PeFacts>) {
    let mut out = Out::default();
    let facts = pe::check(image, true, &mut out);
    (out, facts)
}

fn find<'a>(out: &'a Out, category: &str) -> Vec<&'a Finding> {
    out.findings
        .iter()
        .filter(|f| f.category == category)
        .collect()
}

fn has(out: &Out, severity: &str, category: &str, needle: &str) -> bool {
    out.findings.iter().any(|f| {
        f.severity.as_str() == severity && f.category == category && f.description.contains(needle)
    })
}

/// A deterministic high-entropy block.
fn noisy(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

#[test]
fn a_plain_image_is_quiet() {
    let image = PeBuilder::default()
        .import_names("kernel32.dll", &["ExitProcess", "GetLastError"])
        .build();
    assert!(pe::is_pe(&image));
    let (out, facts) = headers(&image);
    let facts = facts.expect("parsed");
    assert_eq!(
        (facts.arch.as_str(), facts.is_dll, facts.is_dotnet),
        ("x64", false, false)
    );
    assert!(out.skipped.is_empty(), "{:?}", out.skipped);
    let above_info: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.severity.as_str() != "INFO")
        .collect();
    assert!(above_info.is_empty(), "{above_info:?}");
    assert!(has(&out, "INFO", "pe-info", "PE32+ x64, 3 sections"));
    assert!(has(&out, "INFO", "pe-timestamp", "build time: 2025-06-15"));
    assert!(has(&out, "INFO", "pe-imphash", "imphash "));
}

#[test]
fn not_a_pe() {
    assert!(!pe::is_pe(b"MZ but nothing else"));
    assert!(!pe::is_pe(b""));
    let mut out = Out::default();
    assert!(pe::check(b"MZ\x00\x00 short", true, &mut out).is_none());
    assert_eq!(out.skipped.len(), 1);
}

#[test]
fn truncated_and_damaged_images_do_not_panic() {
    let image = PeBuilder {
        pdb_path: Some("C:\\build\\app.pdb"),
        tls_callbacks: 1,
        resources: vec![(16, version_block(&[("OriginalFilename", "app.exe")]))],
        ..PeBuilder::default()
    }
    .import_names("kernel32.dll", &["ExitProcess"])
    .build();
    for len in (0..image.len()).step_by(37) {
        let cut = &image[..len];
        let mut out = Out::default();
        pe::check(cut, true, &mut out);
        pe::check_resources(cut, "app.exe", &mut out);
    }
    // Flip bytes through the headers and directories.
    let ctx = Context::basic(Profile::Light);
    for i in (0x80..image.len().min(0x1400)).step_by(3) {
        let mut bad = image.clone();
        bad[i] ^= 0xff;
        let mut out = Out::default();
        pe::check(&bad, true, &mut out);
        pe::check_resources(&bad, "app.exe", &mut out);
        scan_bytes(&ctx, Path::new("bad.exe"), &bad, None);
    }
}

#[test]
fn imphash_follows_the_usual_algorithm() {
    use md5::{Digest, Md5};
    let image = PeBuilder::default()
        .import_names("KERNEL32.dll", &["ExitProcess", "GetLastError"])
        .import(
            "WS2_32.dll",
            vec![Import::Ordinal(115), Import::Name("connect")],
        )
        .import_names("driver.SYS", &["Entry"])
        .build();
    let expected = Md5::digest(
        b"kernel32.exitprocess,kernel32.getlasterror,ws2_32.ord115,ws2_32.connect,driver.entry",
    );
    let hex: String = expected.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(pe::imphash(&image).as_deref(), Some(hex.as_str()));

    // Import order is part of the hash; a file without imports has none.
    let reordered = PeBuilder::default()
        .import_names("KERNEL32.dll", &["GetLastError", "ExitProcess"])
        .build();
    assert_ne!(pe::imphash(&reordered), pe::imphash(&image));
    assert_eq!(pe::imphash(&PeBuilder::default().build()), None);
}

#[test]
fn sections_entropy_rwx_and_names() {
    let image = PeBuilder::default()
        .section("UPX1", noisy(8192), RWX)
        .section(".data", vec![0u8; 512], RDATA)
        .build();
    let (out, _) = headers(&image);
    assert!(has(
        &out,
        "LOW",
        "pe-section",
        "non-standard section name: 'UPX1'"
    ));
    assert!(has(&out, "MED", "pe-section", "'UPX1' is RWX"));
    assert!(has(&out, "MED", "pe-entropy", "section 'UPX1' entropy 7.9"));
    assert!(find(&out, "pe-entry").is_empty());
}

#[test]
fn entry_point_outside_text() {
    let mut builder = PeBuilder::default().section(".stub", vec![0xc3; 64], TEXT);
    builder.entry_section = 1;
    let (out, _) = headers(&builder.build());
    assert!(has(
        &out,
        "LOW",
        "pe-entry",
        "entry point in '.stub' (0x2000), not .text"
    ));
}

/// A symbol table of `count` empty records, then a string table holding `names`.
fn symbol_table(count: u32, names: &[&str]) -> Vec<u8> {
    let mut strings = Vec::new();
    for name in names {
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    let mut table = vec![0u8; count as usize * 18];
    table.extend_from_slice(&(strings.len() as u32 + 4).to_le_bytes());
    table.extend_from_slice(&strings);
    table
}

/// Point the COFF header at a symbol table that starts where the overlay does.
fn with_symbols(mut image: Vec<u8>, overlay_len: usize, count: u32) -> Vec<u8> {
    let coff = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize + 4;
    let start = (image.len() - overlay_len) as u32;
    image[coff + 8..coff + 12].copy_from_slice(&start.to_le_bytes());
    image[coff + 12..coff + 16].copy_from_slice(&count.to_le_bytes());
    image
}

#[test]
fn an_unstripped_build_is_not_an_overlay_and_its_long_section_names_are_read() {
    // `/4` is the name at offset 4 of the string table; `/400` is past its end.
    let table = symbol_table(40, &[".debug_info", "packed!"]);
    let builder = PeBuilder {
        overlay: table.clone(),
        ..PeBuilder::default()
            .section("/4", vec![0u8; 512], RDATA)
            .section("/16", vec![0u8; 512], RDATA)
            .section("/400", vec![0u8; 512], RDATA)
    };
    let image = with_symbols(builder.build(), table.len(), 40);
    let (out, _) = headers(&image);
    assert!(find(&out, "pe-overlay").is_empty(), "{:#?}", out.findings);
    assert!(has(
        &out,
        "INFO",
        "pe-symbols",
        &format!("(40 symbols, {} bytes)", table.len())
    ));
    let names: Vec<_> = find(&out, "pe-section")
        .iter()
        .map(|f| f.description.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "non-standard section name: 'packed!'",
            "non-standard section name: '/400'"
        ]
    );

    // Bytes behind the table are still an overlay.
    let mut longer = table.clone();
    longer.extend_from_slice(&[0x41; 5000]);
    let builder = PeBuilder {
        overlay: longer.clone(),
        ..PeBuilder::default()
    };
    let (out, _) = headers(&with_symbols(builder.build(), longer.len(), 40));
    assert!(has(&out, "INFO", "pe-symbols", "40 symbols"));
    assert!(has(&out, "MED", "pe-overlay", "overlay: 5000 bytes"));

    // A header that calls a packed payload the symbol table changes nothing.
    let mut payload = noisy(18 * 500);
    payload.extend_from_slice(&4u32.to_le_bytes());
    let builder = PeBuilder {
        overlay: payload.clone(),
        ..PeBuilder::default()
    };
    let (out, _) = headers(&with_symbols(builder.build(), payload.len(), 500));
    assert!(find(&out, "pe-symbols").is_empty());
    assert!(has(
        &out,
        "MED",
        "pe-overlay",
        &format!("overlay: {} bytes", payload.len())
    ));
}

#[test]
fn overlay_is_measured_from_the_last_section() {
    let quiet = PeBuilder {
        overlay: vec![0u8; 64],
        ..PeBuilder::default()
    };
    assert!(find(&headers(&quiet.build()).0, "pe-overlay").is_empty());

    let loud = PeBuilder {
        overlay: vec![0x41u8; 5000],
        ..PeBuilder::default()
    };
    let image = loud.build();
    let (out, _) = headers(&image);
    let end = image.len() - 5000;
    assert!(has(
        &out,
        "MED",
        "pe-overlay",
        "overlay: 5000 bytes appended past the last section"
    ));
    assert!(has(&out, "MED", "pe-overlay", &format!("dd skip={end} ")));
}

#[test]
fn tls_callbacks_are_counted() {
    let image = PeBuilder {
        tls_callbacks: 2,
        ..PeBuilder::default()
    }
    .build();
    assert!(has(
        &headers(&image).0,
        "LOW",
        "pe-tls",
        "TLS directory with 2 callback(s)"
    ));
}

#[test]
fn pdb_path_severity_depends_on_what_it_reveals() {
    let cases = [
        (
            "C:\\Users\\builder\\source\\repos\\app\\x64\\Release\\app.pdb",
            "LOW",
            "names a user profile",
        ),
        ("D:\\a\\1\\s\\out\\app.pdb", "INFO", "absolute build path"),
        ("app.pdb", "INFO", "file name only"),
    ];
    for (path, severity, note) in cases {
        let image = PeBuilder {
            pdb_path: Some(path),
            ..PeBuilder::default()
        }
        .build();
        let (out, _) = headers(&image);
        assert!(
            has(&out, severity, "pe-pdb", note),
            "{path}: {:?}",
            find(&out, "pe-pdb")
        );
        assert!(has(&out, severity, "pe-pdb", path));
        // The GUID is printed the way symbol stores and debuggers write it.
        assert!(has(
            &out,
            "INFO",
            "pe-pdb",
            "PDB GUID 13121110-1514-1716-1819-1A1B1C1D1E1F (age 3)"
        ));
    }
}

#[test]
fn timestamps_plausible_forged_and_reproducible() {
    let forged = PeBuilder {
        timestamp: 0x2A42_5E19, // 1992
        ..PeBuilder::default()
    };
    assert!(has(
        &headers(&forged.build()).0,
        "LOW",
        "pe-timestamp",
        "not a plausible build time"
    ));

    let future = PeBuilder {
        timestamp: 0xF000_0000,
        ..PeBuilder::default()
    };
    assert!(has(
        &headers(&future.build()).0,
        "LOW",
        "pe-timestamp",
        "not a plausible"
    ));

    let repro = PeBuilder {
        timestamp: 0xF000_0000,
        repro: true,
        ..PeBuilder::default()
    };
    assert!(has(
        &headers(&repro.build()).0,
        "INFO",
        "pe-timestamp",
        "reproducible-build hash"
    ));
}

#[test]
fn import_shape_and_capabilities() {
    let ordinal_only = PeBuilder::default()
        .import("version.dll", vec![Import::Ordinal(1), Import::Ordinal(2)])
        .build();
    assert!(has(
        &headers(&ordinal_only).0,
        "LOW",
        "pe-imports",
        "ordinal-only imports (2)"
    ));

    let image = PeBuilder::default()
        .import_names(
            "kernel32.dll",
            &[
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "WinExec",
            ],
        )
        .import_names("user32.dll", &["SetWindowsHookExW", "GetAsyncKeyState"])
        .import_names("WS2_32.dll", &["connect"])
        .import_names("ADVAPI32.dll", &["CryptAcquireContextW"])
        .build();
    let (out, _) = headers(&image);
    assert!(has(
        &out,
        "MED",
        "import-injection",
        "allocate + write + thread"
    ));
    assert!(has(&out, "LOW", "import-hook", "SetWindowsHookEx"));
    assert!(has(&out, "LOW", "import-keylog", "GetAsyncKeyState"));
    assert!(has(&out, "INFO", "import-exec", "WinExec/ShellExecute"));
    assert!(has(
        &out,
        "INFO",
        "pe-imports",
        "network + crypto import stack (advapi32.dll, ws2_32.dll)"
    ));
    // Imported names are not "strings but not imported".
    assert!(
        find(&out, "pe-dynres").is_empty(),
        "{:?}",
        find(&out, "pe-dynres")
    );

    // The capability checks belong to the default profile.
    let mut light = Out::default();
    pe::check(&image, false, &mut light);
    assert!(find(&light, "import-injection").is_empty());

    let partial = PeBuilder::default()
        .import_names("kernel32.dll", &["VirtualAlloc", "WriteProcessMemory"])
        .build();
    assert!(has(
        &headers(&partial).0,
        "LOW",
        "import-injection",
        "allocation and write"
    ));
}

#[test]
fn api_names_in_strings_but_not_imported() {
    let mut names = Vec::new();
    names.extend(b"GetProcAddress\0LoadLibraryA\0VirtualAlloc\0WriteProcessMemory\0");
    let image = PeBuilder::default()
        .section(".names", names, RDATA)
        .import_names("kernel32.dll", &["ExitProcess", "LoadLibraryA"])
        .build();
    let (out, _) = headers(&image);
    assert!(has(
        &out,
        "MED",
        "pe-dynres",
        "'getprocaddress' referenced in strings"
    ));
    assert!(!has(&out, "MED", "pe-dynres", "'loadlibrarya'"));
    assert!(has(
        &out,
        "LOW",
        "pe-dynres",
        "'virtualalloc' in strings but not imported"
    ));
    assert!(has(
        &out,
        "LOW",
        "pe-dynres",
        "'writeprocessmemory' in strings but not imported"
    ));
}

#[test]
fn dll_traits() {
    let dll = PeBuilder {
        dll: true,
        relocations: false,
        exports: true,
        ..PeBuilder::default()
    };
    let (out, facts) = headers(&dll.build());
    assert!(facts.unwrap().is_dll);
    assert!(has(&out, "INFO", "pe-reloc", "DLL without relocations"));
    assert!(has(&out, "INFO", "pe-exports", "export table present"));

    let exe = PeBuilder {
        exports: true,
        ..PeBuilder::default()
    };
    assert!(has(
        &headers(&exe.build()).0,
        "LOW",
        "pe-exports",
        "in an EXE"
    ));
}

#[test]
fn resources_version_info_manifest_and_blobs() {
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend(vec![0u8; 600]);
    let builder = PeBuilder {
        resources: vec![
            (3, vec![0u8; 64]),
            (
                16,
                version_block(&[
                    ("CompanyName", "Example Software Ltd"),
                    ("FileDescription", "Example Updater"),
                    ("OriginalFilename", "updater.exe"),
                    ("ProductName", "Example Suite"),
                ]),
            ),
            (
                24,
                b"<requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"/>"
                    .to_vec(),
            ),
            (10, zip),
            (10, noisy(4096)),
        ],
        resource_timestamp: 1_750_000_000,
        ..PeBuilder::default()
    };
    let image = builder.build();

    let mut out = Out::default();
    pe::check_resources(&image, "svchost.exe", &mut out);
    assert!(out.skipped.is_empty(), "{:?}", out.skipped);
    assert!(has(
        &out,
        "MED",
        "rsrc-version",
        "OriginalFilename 'updater.exe' != 'svchost.exe'"
    ));
    assert!(has(
        &out,
        "INFO",
        "rsrc-version",
        "version info: CompanyName='Example Software Ltd', FileDescription='Example Updater', ProductName='Example Suite'"
    ));
    assert!(has(&out, "MED", "rsrc-manifest", "requireAdministrator"));
    assert!(has(
        &out,
        "MED",
        "rsrc-embedded",
        "embedded ZIP inside rcdata resource"
    ));
    assert!(has(
        &out,
        "LOW",
        "rsrc-embedded",
        "high-entropy rcdata blob (4096 bytes"
    ));
    assert!(has(
        &out,
        "INFO",
        "rsrc-icons",
        "icon resources present (1)"
    ));
    assert!(has(&out, "INFO", "rsrc-timestamp", "2025-06-15"));
    assert!(has(
        &out,
        "INFO",
        "rsrc-summary",
        "resources: 5 entries — iconx1, rcdatax2, versionx1, manifestx1"
    ));

    // The same name on disk, in any case, is not a mismatch.
    let mut same = Out::default();
    pe::check_resources(&image, "UPDATER.EXE", &mut same);
    assert!(!has(&same, "MED", "rsrc-version", "OriginalFilename"));

    // A sample stored under its hash is expected to differ.
    let mut hashed = Out::default();
    pe::check_resources(&image, &format!("{}.exe", "ab".repeat(32)), &mut hashed);
    assert!(has(&hashed, "INFO", "rsrc-version", "named by hash"));
    assert!(!has(&hashed, "MED", "rsrc-version", "OriginalFilename"));
}

#[test]
fn nested_pe_in_a_resource_and_in_the_overlay() {
    let inner = PeBuilder::default().build();
    let in_resource = PeBuilder {
        resources: vec![(10, inner.clone())],
        ..PeBuilder::default()
    }
    .build();
    let mut out = Out::default();
    pe::check_resources(&in_resource, "host.exe", &mut out);
    assert!(has(
        &out,
        "MED",
        "rsrc-embedded",
        "embedded PE inside rcdata resource"
    ));

    let in_overlay = PeBuilder {
        overlay: inner,
        ..PeBuilder::default()
    }
    .build();
    let artifact = scan_bytes(
        &Context::basic(Profile::Light),
        Path::new("host.exe"),
        &in_overlay,
        None,
    );
    let nested: Vec<_> = artifact
        .findings
        .iter()
        .filter(|f| f.category == "nested-pe")
        .collect();
    assert_eq!(nested.len(), 1);
    assert!(
        nested[0]
            .description
            .starts_with("nested PE: 1 embedded executable(s)")
    );
    assert_eq!(artifact.kind, "pe");
    assert!(artifact.imphash.is_none());
}

#[test]
fn a_full_scan_carries_the_pe_facts() {
    let image = PeBuilder::default()
        .import_names("kernel32.dll", &["ExitProcess"])
        .build();
    let artifact = scan_bytes(
        &Context::basic(Profile::Default),
        Path::new("app.exe"),
        &image,
        None,
    );
    assert_eq!(artifact.kind, "pe");
    assert_eq!(artifact.imphash, pe::imphash(&image));
    assert_eq!(artifact.sha256.len(), 64);
    assert_eq!(artifact.counts.total() as usize, artifact.findings.len());
    // Sorted most severe first.
    assert!(
        artifact
            .findings
            .windows(2)
            .all(|w| w[0].severity >= w[1].severity)
    );
}

/// A managed program whose metadata defines an AppDomainManager and calls a
/// memory address as a function.
fn loader_library() -> Vec<u8> {
    let mut m = shingan::dotnet::build::Metadata::new();
    let mscorlib = m.assembly("Updater");
    let base = m.type_ref(mscorlib, "System", "AppDomainManager");
    m.type_def("Updater", "Init", base, false);
    let marshal = m.type_ref(mscorlib, "System.Runtime.InteropServices", "Marshal");
    m.member_ref(
        marshal,
        "GetDelegateForFunctionPointer",
        &[0, 2, 0x12, 5, 0x18],
    );
    PeBuilder {
        dll: true,
        clr: Some(m.finish()),
        ..PeBuilder::default()
    }
    .build()
}

#[test]
fn a_managed_program_is_read_through_its_cli_header() {
    let (out, facts) = headers(&loader_library());
    assert!(facts.expect("a PE").is_dotnet);
    assert!(has(
        &out,
        "INFO",
        "dotnet-info",
        ".NET metadata: Updater, referring to mscorlib"
    ));
    assert!(has(
        &out,
        "HIGH",
        "dotnet-loader",
        "defines an AppDomainManager (Updater.Init)"
    ));
    assert_eq!(out.ties.assembly.as_deref(), Some("Updater"));
    assert_eq!(out.ties.managers, ["Updater.Init"]);

    // A CLI header that points outside the file, and metadata that is noise.
    let mut image = loader_library();
    let at = image
        .windows(4)
        .position(|w| w == [0x42, 0x53, 0x4a, 0x42])
        .expect("the metadata");
    image[at] = 0;
    let (out, _) = headers(&image);
    assert!(has(
        &out,
        "LOW",
        "dotnet-damaged",
        "does not start with its signature"
    ));
    let header = at - 72;
    image[header + 8..header + 12].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    let (out, _) = headers(&image);
    assert!(has(
        &out,
        "LOW",
        "dotnet-damaged",
        "metadata outside the file"
    ));
    assert!(find(&out, "dotnet-loader").is_empty());
}

/// The files of a loader kit in one folder, and the same files apart.
#[test]
fn a_folder_is_read_together_and_each_file_is_written_once() {
    use shingan::scan::{Judging, scan_all};
    let tmp = shingan::testutil::TempDir::new("pe-folder");
    let kit = tmp.path().join("kit");
    let apart = tmp.path().join("apart");
    std::fs::create_dir_all(&kit).unwrap();
    std::fs::create_dir_all(&apart).unwrap();
    let config = br#"<configuration><runtime>
<appDomainManagerAssembly value="Updater, Version=1.0.0.0, Culture=neutral"/>
<appDomainManagerType value="Updater.Init"/>
</runtime></configuration>"#;
    let payload = noisy(3 * 4096);
    let host = PeBuilder::default().build();
    let mut paths = Vec::new();
    for (name, bytes) in [
        ("Host.exe", &host[..]),
        ("Host.exe.config", &config[..]),
        ("Updater.dll", &loader_library()[..]),
        ("cache.dat", &payload[..]),
    ] {
        std::fs::write(kit.join(name), bytes).unwrap();
        paths.push(kit.join(name));
    }
    std::fs::write(apart.join("cache.dat"), &payload).unwrap();
    paths.insert(2, apart.join("cache.dat"));

    let ctx = Context::basic(Profile::Default);
    let judging = Judging {
        threshold: shingan::severity::Severity::High,
        baseline: None,
        new_only: false,
    };
    let mut seen = Vec::new();
    let scanned = scan_all(&ctx, &paths, 2, &judging, |a| {
        seen.push((a.path.clone(), a.verdict));
    });
    // Input order, each file once, with the verdict it ends with.
    use shingan::finding::Verdict::{Clear, Flagged};
    let verdicts: Vec<_> = seen.iter().map(|(_, v)| *v).collect();
    assert_eq!(
        verdicts,
        [Flagged, Flagged, Clear, Flagged, Flagged],
        "{seen:?}"
    );
    let paths_seen: Vec<_> = seen.iter().map(|(p, _)| p.clone()).collect();
    let given: Vec<_> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    assert_eq!(paths_seen, given);
    assert_eq!(scanned.large_folders, 0);

    let added = |i: usize| -> Vec<&str> {
        scanned.artifacts[i]
            .findings
            .iter()
            .filter(|f| f.source == "check:folder")
            .map(|f| f.category.as_str())
            .collect()
    };
    assert_eq!(added(0), ["folder-host"]);
    assert!(added(1).is_empty());
    assert!(
        added(2).is_empty(),
        "the same bytes in a folder of their own"
    );
    assert_eq!(added(3), ["folder-loaded"]);
    assert_eq!(added(4), ["folder-payload"]);
    assert!(scanned.artifacts[3].findings.iter().any(|f| {
        f.description
            .ends_with("Updater.Init in it is the type named there")
    }));
}
