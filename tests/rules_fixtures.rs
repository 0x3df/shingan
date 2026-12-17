//! The rule fixtures: every expected category fires on the indicator
//! fixture, and the benign fixture produces no findings at all.

use shingan::rules::RuleSet;
use shingan::scan::{Context, Profile, scan_bytes};
use shingan::strings::Pool;
use std::collections::BTreeSet;
use std::path::Path;

const INDICATORS: &[u8] = include_bytes!("fixtures/indicators.txt");
const BENIGN: &[u8] = include_bytes!("fixtures/benign.txt");
const KNOWN_GOOD: &[u8] = include_bytes!("fixtures/known-good.txt");
const EXPECTED: &str = include_str!("fixtures/indicators.expected");

fn rules_only(profile: Profile) -> Context {
    let mut ctx = Context::basic(profile);
    ctx.checks = false; // the equivalent of --no-checks
    ctx
}

#[test]
fn ships_45_rules_in_5_files_and_one_file_of_known_good() {
    let set = RuleSet::builtin();
    assert_eq!(set.rules().len(), 45);
    let files: BTreeSet<&str> = set.rules().iter().map(|r| r.file.as_str()).collect();
    assert_eq!(files.len(), 5);
    assert!(set.bad_lines().is_empty());
    // Every built-in OK line is held to one category, and that category exists.
    assert!(!set.allows().is_empty());
    for allow in set.allows() {
        assert_eq!(allow.file, "90-known-good.rules");
        let only = allow.only.as_deref().expect("a category");
        assert!(
            set.rules().iter().any(|r| r.category == only),
            "{}: no rule has category {only}",
            allow.name
        );
    }
}

/// Text that is in clean files everywhere: paths, alphabet tables, long
/// names, hashes, certificate and namespace addresses, "compress", "local/".
#[test]
fn no_rule_fires_on_the_known_good_fixture() {
    for profile in [Profile::Light, Profile::Default] {
        let artifact = scan_bytes(
            &rules_only(profile),
            Path::new("known-good.txt"),
            KNOWN_GOOD,
            None,
        );
        assert!(
            artifact.findings.is_empty(),
            "{profile:?}: {:#?}",
            artifact.findings
        );
        assert_eq!(artifact.rules.suppressed, 3, "b64, url and ip");
    }
}

/// What the known-good lines must not hide.
#[test]
fn known_good_lines_keep_the_real_thing() {
    let text = "\
        TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA6AAAAA4fug4AtAnNIbgBTM0h\n\
        SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA\n\
        aGVsbG8vd29ybGQvdGhpcy9pcy9ub3QvYS9wYXRoL2J1dC9iYXNlNjQvb2YvdGV4dA==\n\
        ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/aHR0cDovL3Byb2JlLmV4YW1wbGUudGVzdC9zdGFnZTIvcGF5bG9hZC5iaW4=\n\
        4d5a90000300000004000000ffff0000b800000000000000400000000000000000000000000000000000000000\n\
        http://ocsp.apple.com.updates.example.test/a\n\
        http://www.w3.org.example.test/b\n\
        http://crl.example.test/c\n\
        Local\\session-mtx\n\
        listen 0.0.0.0\n\
        peer 1.0.0.1\n\
        .MPRESS1\n";
    let artifact = scan_bytes(
        &rules_only(Profile::Light),
        Path::new("kept.txt"),
        text.as_bytes(),
        None,
    );
    let hits = |category: &str| {
        artifact
            .findings
            .iter()
            .find(|f| f.category == category)
            .map_or(0, |f| f.hits)
    };
    // Three blobs, a blob behind an alphabet table, and hex that is not the
    // length of a digest.
    assert_eq!(hits("b64"), 5, "{:#?}", artifact.findings);
    assert_eq!(hits("url"), 3, "{:#?}", artifact.findings);
    assert_eq!(hits("mutex"), 1);
    assert_eq!(hits("packer"), 1);
    // Only x.0.0.0 with x above zero is taken for a version number.
    assert_eq!(hits("ip"), 2, "{:#?}", artifact.findings);

    // With the decoders on, the address in the blob behind the table is
    // read too.
    let decoded = scan_bytes(
        &rules_only(Profile::Default),
        Path::new("kept.txt"),
        text.as_bytes(),
        None,
    );
    let urls = decoded
        .findings
        .iter()
        .find(|f| f.category == "url")
        .map_or(0, |f| f.hits);
    assert_eq!(urls, 4, "{:#?}", decoded.findings);
}

#[test]
fn every_expected_category_fires_on_the_indicator_fixture() {
    let expected: BTreeSet<&str> = EXPECTED
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(expected.len(), 20);
    for profile in [Profile::Light, Profile::Default] {
        let artifact = scan_bytes(
            &rules_only(profile),
            Path::new("indicators.txt"),
            INDICATORS,
            None,
        );
        let fired: BTreeSet<&str> = artifact
            .findings
            .iter()
            .map(|f| f.category.as_str())
            .collect();
        let missing: Vec<&&str> = expected.difference(&fired).collect();
        assert!(
            missing.is_empty(),
            "{profile:?}: rules did not fire for {missing:?}"
        );
    }
}

#[test]
fn zero_findings_on_the_benign_fixture() {
    for profile in [Profile::Light, Profile::Default, Profile::Extensive] {
        let artifact = scan_bytes(&rules_only(profile), Path::new("benign.txt"), BENIGN, None);
        assert!(
            artifact.findings.is_empty(),
            "{profile:?}: false positives: {:?}",
            artifact
                .findings
                .iter()
                .map(|f| (&f.category, &f.description))
                .collect::<Vec<_>>()
        );
    }
    // With the structural checks on as well, plain prose still reports nothing.
    let artifact = scan_bytes(
        &Context::basic(Profile::Default),
        Path::new("benign.txt"),
        BENIGN,
        None,
    );
    assert!(artifact.findings.is_empty(), "{:?}", artifact.findings);
}

#[test]
fn every_rule_has_a_line_that_fires_it() {
    // One benign line per rule, in rule order: proof that each of the 45
    // patterns compiles to something that can match.
    let lines = [
        r"C:\projects\app\main.obj",
        r"c:\users\builder\",
        "app.pdb",
        "github.com/example/project",
        "Microsoft Visual C++ Runtime",
        "cmd.exe /c dir",
        "powershell -enc AAAA",
        "schtasks /query",
        "GetAsyncKeyState",
        "TODO: remove",
        "LoadLibraryA",
        "VirtualAllocEx",
        "Invoke-Expression $x",
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY3ODkwQUJD",
        "build.stage-internal",
        "http://files.example.test",
        "192.0.2.10",
        "analyst@example.test",
        r"Global\app-mutex",
        r"\\.\pipe\app",
        "rustc version 1.0",
        "{e2011457-1546-43c5-a5fe-008deee3d3f0}",
        "Nov  5 2026 14:03:22",
        "main.c:42",
        "output.map",
        r"CurrentVersion\Run",
        "__EventFilter",
        "OpenSCManagerW",
        "whoami /all",
        "sekurlsa::logonpasswords",
        "procdump",
        "IsDebuggerPresent",
        "VBoxService",
        "MsMpEng.exe",
        "UPX!",
        "%APPDATA%",
        "HKEY_LOCAL_MACHINE",
        "/gate.php",
        "User-Agent: Mozilla/5.0",
        "2001:0db8:0000:0000:0000:ff00:0042:8329",
        "00:1a:2b:3c:4d:5e",
        "Marshal.GetDelegateForFunctionPointer(p, typeof(Run))",
        "set COMPlus_ETWEnabled=0",
        r"Copy-Item C:\Windows\Microsoft.NET\Framework64\v4.0.30319\AppLaunch.exe app.exe",
        "csc.exe /nologo /target:library /out:lib.dll lib.cs",
    ];
    let set = RuleSet::builtin();
    assert_eq!(lines.len(), set.rules().len());
    for (rule, line) in set.rules().iter().zip(lines) {
        let mut pool = Pool::new();
        pool.push(line);
        let (findings, _) = set.apply(&pool);
        assert!(
            findings
                .iter()
                .any(|f| f.category == rule.category && f.description == rule.description),
            "rule [{}] {} did not fire on {line:?}",
            rule.category,
            rule.pattern
        );
    }
}

#[test]
fn decoded_pools_feed_the_rules() {
    // A URL that exists only XOR-encoded is invisible to the light profile
    // and found by the default one.
    let mut data = vec![0x90u8; 512];
    for (i, b) in b"https://files.example.test/stage2.bin".iter().enumerate() {
        data[100 + i] = b ^ 0x41;
    }
    let light = scan_bytes(
        &rules_only(Profile::Light),
        Path::new("blob.bin"),
        &data,
        None,
    );
    assert!(!light.findings.iter().any(|f| f.category == "url"));
    let default = scan_bytes(
        &rules_only(Profile::Default),
        Path::new("blob.bin"),
        &data,
        None,
    );
    let url = default
        .findings
        .iter()
        .find(|f| f.category == "url")
        .expect("url finding");
    assert_eq!(url.samples, ["https://files.example.test"]);
}
