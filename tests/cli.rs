//! The command line: exit codes, the JSON document, baselines, colour.

use serde_json::Value;
use shingan::testutil::{PeBuilder, TempDir};
use std::path::Path;
use std::process::{Command, Output};

fn shingan(cache: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shingan"));
    // A private, empty cache: no rule packs, so nothing depends on `setup`.
    cmd.env("SHINGAN_CACHE", cache)
        .env_remove("SHINGAN_CORPUS")
        .env_remove("NO_COLOR");
    cmd
}

fn run(cmd: &mut Command) -> (i32, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = cmd.output().expect("run shingan");
    (
        status.code().expect("exit code"),
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

const BENIGN: &[u8] = include_bytes!("fixtures/benign.txt");
const INDICATORS: &[u8] = include_bytes!("fixtures/indicators.txt");

#[test]
fn exit_codes() {
    let tmp = TempDir::new("cli-exit");
    let clean = write(tmp.path(), "clean.txt", BENIGN);
    let noisy = write(tmp.path(), "noisy.txt", INDICATORS);

    let (code, out, _) = run(shingan(tmp.path()).arg("scan").arg(&clean));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("CLEAR"));

    let (code, out, _) = run(shingan(tmp.path()).arg("scan").arg(&noisy));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("FLAGGED  1 finding at or above HIGH"), "{out}");

    // Nothing in the fixture is CRIT, so a CRIT threshold clears it.
    let (code, _, _) = run(shingan(tmp.path()).args(["scan", "-m", "CRIT"]).arg(&noisy));
    assert_eq!(code, 0);

    // Usage and tool errors are 2.
    let (code, _, err) = run(shingan(tmp.path()).args(["scan", "-m", "LOUD"]).arg(&clean));
    assert_eq!(code, 2, "{err}");
    let (code, _, err) = run(shingan(tmp.path())
        .arg("scan")
        .arg(tmp.path().join("absent")));
    assert_eq!(code, 2);
    assert!(err.contains("no files to scan"), "{err}");
    let (code, _, _) = run(shingan(tmp.path()).arg("scan"));
    assert_eq!(code, 2);
    let (code, _, _) = run(shingan(tmp.path()).arg("frobnicate"));
    assert_eq!(code, 2);
    let (code, _, err) = run(shingan(tmp.path())
        .args(["scan", "--rules"])
        .arg(tmp.path().join("no-rules"))
        .arg(&clean));
    assert_eq!(code, 2, "{err}");
}

#[test]
fn a_file_that_was_not_read_is_never_reported_clear() {
    let tmp = TempDir::new("cli-unread");
    let dir = tmp.path().join("in");
    std::fs::create_dir_all(&dir).unwrap();
    write(&dir, "a-clean.txt", BENIGN);
    write(&dir, "b-large.bin", &vec![0x41u8; (1 << 20) + 1]);

    // Over the size limit: named UNREAD, counted apart, and the closing
    // verdict says what it does not cover. Left out by choice, so no error.
    let (code, out, err) = run(shingan(tmp.path())
        .args(["scan", "--max-size", "1"])
        .arg(&dir));
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("UNREAD   "), "{out}");
    assert!(
        out.contains("2 files, 0 flagged, 1 clear, 1 not read"),
        "{out}"
    );
    assert!(
        out.contains("1 file not read: the verdict does not cover it"),
        "{out}"
    );
    assert!(!out.contains("2 clear"), "{out}");

    let (_, out, _) = run(shingan(tmp.path())
        .args(["scan", "-q", "--max-size", "1"])
        .arg(&dir));
    let line = out.lines().find(|l| l.contains("b-large.bin")).unwrap();
    assert!(
        line.starts_with("UNREAD ") && line.contains("larger than"),
        "{out}"
    );

    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "--json", "--max-size", "1"])
        .arg(&dir));
    assert_eq!(code, 0);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["overall_verdict"], "CLEAR");
    assert_eq!(doc["unread_count"], 1);
    let large = &doc["artifacts"][1];
    assert_eq!(large["verdict"], "UNREAD");
    assert_eq!(large["skipped"][0]["check"], "size");
    assert_eq!(large["size"], (1 << 20) + 1);
    assert_eq!(doc["artifacts"][0]["verdict"], "CLEAR");

    // A path that is not there is an error: the files that are there are
    // scanned, and the exit status says the scan was not whole.
    let (code, out, err) = run(shingan(tmp.path())
        .arg("scan")
        .arg(dir.join("a-clean.txt"))
        .arg(dir.join("absent.bin")));
    assert_eq!(code, 2, "{out}{err}");
    assert!(out.contains("1 file, 0 flagged, 1 clear"), "{out}");
    assert!(err.contains("1 input could not be scanned"), "{err}");

    // Findings still win: the status is 1 when something is flagged.
    write(&dir, "c-noisy.txt", INDICATORS);
    let (code, _, _) = run(shingan(tmp.path())
        .arg("scan")
        .arg(dir.join("c-noisy.txt"))
        .arg(dir.join("absent.bin")));
    assert_eq!(code, 1);
}

#[test]
fn a_file_that_was_not_read_keeps_its_baseline_record() {
    let tmp = TempDir::new("cli-unread-baseline");
    let dir = tmp.path().join("in");
    std::fs::create_dir_all(&dir).unwrap();
    let base = tmp.path().join("baseline.json");
    let mut noisy = INDICATORS.to_vec();
    noisy.resize(4096, b'\n');
    write(&dir, "noisy.txt", &noisy);
    let scan = |max: &str| {
        run(shingan(tmp.path())
            .args(["scan", "--json", "--max-size", max, "--baseline"])
            .arg(&base)
            .arg(&dir))
    };
    let (code, _, _) = scan("1");
    assert_eq!(code, 1);
    // Not read this time: the record of the first scan stays.
    let (code, out, err) = scan("0");
    assert_eq!(code, 0, "{out}{err}");
    assert!(err.contains("1 files tracked"), "{err}");
    let kept: Value = serde_json::from_slice(&std::fs::read(&base).unwrap()).unwrap();
    assert_eq!(kept["artifacts"][0]["verdict"], "FLAGGED");
    assert_eq!(kept["unread_count"], 0);
    // Read again and unchanged: nothing is new.
    let (code, out, _) = scan("1");
    assert_eq!(code, 0, "{out}");
}

#[test]
fn json_document_is_versioned_and_pipe_safe() {
    let tmp = TempDir::new("cli-json");
    let dir = tmp.path().join("in");
    std::fs::create_dir_all(&dir).unwrap();
    write(&dir, "a-noisy.txt", INDICATORS);
    write(&dir, "b-clean.txt", BENIGN);
    write(
        &dir,
        "c-app.exe",
        &PeBuilder::default()
            .import_names("kernel32.dll", &["ExitProcess"])
            .build(),
    );

    let (code, out, _) = run(shingan(tmp.path()).args(["scan", "--json"]).arg(&dir));
    assert_eq!(code, 1);
    let doc: Value = serde_json::from_str(&out).expect("stdout is exactly one JSON document");
    assert_eq!(doc["schema_version"], 1);
    assert_eq!(doc["tool"], "shingan");
    assert_eq!(doc["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(doc["profile"], "default");
    assert_eq!(doc["threshold"], "HIGH");
    assert_eq!(doc["overall_verdict"], "FLAGGED");
    assert_eq!(doc["artifact_count"], 3);
    assert!(doc["generated"].as_str().unwrap().ends_with('Z'));
    // No rule packs in the private cache: the YARA check reports a skip.
    assert!(
        doc["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["check"] == "yara")
    );

    let artifacts = doc["artifacts"].as_array().unwrap();
    let names: Vec<&str> = artifacts
        .iter()
        .map(|a| {
            Path::new(a["path"].as_str().unwrap())
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
        })
        .collect();
    assert_eq!(names, ["a-noisy.txt", "b-clean.txt", "c-app.exe"]);

    let noisy = &artifacts[0];
    for field in [
        "path",
        "sha256",
        "size",
        "verdict",
        "at_or_above_threshold",
        "new_since_baseline",
        "resolved_since_baseline",
        "counts",
        "findings",
    ] {
        assert!(!noisy[field].is_null(), "v4 field {field} is missing");
    }
    assert_eq!(noisy["verdict"], "FLAGGED");
    assert_eq!(noisy["at_or_above_threshold"], 1);
    assert_eq!(noisy["counts"]["HIGH"], 1);
    assert_eq!(noisy["size"], INDICATORS.len());
    let first = &noisy["findings"][0];
    for field in [
        "severity",
        "category",
        "description",
        "hits",
        "sample",
        "source",
    ] {
        assert!(
            !first[field].is_null(),
            "v4 finding field {field} is missing"
        );
    }
    assert_eq!(first["severity"], "HIGH");
    assert!(first["source"].as_str().unwrap().starts_with("rules:"));

    assert_eq!(artifacts[1]["verdict"], "CLEAR");
    assert_eq!(artifacts[1]["findings"].as_array().unwrap().len(), 0);
    assert_eq!(artifacts[2]["kind"], "pe");
    assert_eq!(artifacts[2]["imphash"].as_str().unwrap().len(), 32);

    // -o sends JSON to the file and keeps stdout empty.
    let report = tmp.path().join("report.json");
    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "--json", "-o"])
        .arg(&report)
        .arg(&dir));
    assert_eq!(code, 1);
    assert!(out.is_empty());
    let saved: Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    assert_eq!(saved["artifact_count"], 3);
}

#[test]
fn profiles_gate_the_checks() {
    let tmp = TempDir::new("cli-profile");
    let mut blob = vec![0x90u8; 512];
    for (i, b) in b"https://files.example.test/stage2.bin".iter().enumerate() {
        blob[64 + i] = b ^ 0x21;
    }
    let file = write(tmp.path(), "blob.bin", &blob);
    let categories = |profile: &str| -> Vec<String> {
        let (_, out, _) = run(shingan(tmp.path())
            .args(["scan", "--json", "-p", profile])
            .arg(&file));
        let doc: Value = serde_json::from_str(&out).unwrap();
        doc["artifacts"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["category"].as_str().unwrap().to_string())
            .collect()
    };
    assert!(!categories("light").contains(&"url".to_string()));
    assert!(categories("default").contains(&"url".to_string()));

    // The extensive profile names each optional tool it could not use.
    let (_, out, _) = run(shingan(tmp.path())
        .env("PATH", tmp.path())
        .args(["scan", "-p", "extensive"])
        .arg(&file));
    for line in [
        "SKIP  capa: capa is not installed; run `shingan setup --tool capa`, or put capa on PATH",
        "SKIP  floss: floss is not ",
        "SKIP  similarity: no corpus index",
    ] {
        assert!(out.contains(line), "missing {line:?} in:\n{out}");
    }
}

#[test]
fn baseline_marks_new_findings_and_applies_the_threshold_to_them_only() {
    let tmp = TempDir::new("cli-baseline");
    let dir = tmp.path().join("inbox");
    std::fs::create_dir_all(&dir).unwrap();
    let base = tmp.path().join("baseline.json");
    let sample = write(&dir, "sample.txt", INDICATORS);
    write(&dir, "clean.txt", BENIGN);
    let scan = |extra: &[&str]| {
        run(shingan(tmp.path())
            .args(["scan", "--json", "--baseline"])
            .arg(&base)
            .args(extra)
            .arg(&dir))
    };

    // First run: no baseline yet, so findings count as usual and are recorded.
    let (code, _, err) = scan(&[]);
    assert_eq!(code, 1);
    assert!(
        err.contains("baseline updated") && err.contains("2 files tracked"),
        "{err}"
    );

    // Second run, nothing changed: nothing is new, so nothing is flagged.
    let (code, out, _) = scan(&[]);
    assert_eq!(code, 0, "{out}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    let a = &doc["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"].as_str().unwrap().ends_with("sample.txt"))
        .unwrap()
        .clone();
    assert_eq!(a["in_baseline"], true);
    assert_eq!(a["new_since_baseline"], 0);
    assert_eq!(a["resolved_since_baseline"], 0);
    assert_eq!(a["counts"]["HIGH"], 1);
    assert_eq!(a["verdict"], "CLEAR");
    assert!(
        a["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["new"] == false)
    );

    // The sample changes: one finding goes away, and a rule that matched
    // before matches a string it did not. The rule's finding reads the
    // same as it did, but in content the baseline has not seen a match it
    // did not list is new.
    let mut changed = String::from_utf8(INDICATORS.to_vec())
        .unwrap()
        .replace("vmware detected\n", "");
    changed.push_str("lsadump::sam\n");
    assert!(!changed.contains("vmware"));
    std::fs::write(&sample, &changed).unwrap();
    let (code, out, _) = scan(&[]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    let a = doc["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"].as_str().unwrap().ends_with("sample.txt"))
        .unwrap()
        .clone();
    assert_eq!(a["resolved_since_baseline"], 1, "antivm went away");
    let new = |a: &Value| -> Vec<String> {
        a["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["new"] == true)
            .map(|f| f["category"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(new(&a), ["tool-strings"], "lsadump was not there: {a:#}");
    assert_eq!(a["new_since_baseline"], 1);
    assert_eq!(code, 1, "a new HIGH match flags the file");

    // Scanned again as it is, the file is what the baseline saw: quiet.
    let (code, out, _) = scan(&[]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert!(
        doc["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| new(a).is_empty())
    );
    assert_eq!(code, 0);

    // A new category at HIGH is new, and flags the file on its own.
    std::fs::write(&sample, format!("{changed}procdump -ma lsass\n")).unwrap();
    let (code, out, _) = scan(&["-m", "LOW"]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    let a = doc["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"].as_str().unwrap().ends_with("sample.txt"))
        .unwrap()
        .clone();
    assert_eq!(code, 1);
    assert_eq!(a["new_since_baseline"], 1);
    assert_eq!(a["at_or_above_threshold"], 1);
    let new: Vec<&str> = a["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["new"] == true)
        .map(|f| f["category"].as_str().unwrap())
        .collect();
    assert_eq!(new, ["tool-names"]);

    // The text report shows the same thing with a +NEW marker.
    std::fs::write(
        &sample,
        format!("{changed}procdump -ma lsass\nGetAsyncKeyState\n"),
    )
    .unwrap();
    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "-m", "LOW", "--baseline"])
        .arg(&base)
        .arg(&dir));
    assert_eq!(code, 1);
    assert!(out.contains("+NEW LOW   keylog"), "{out}");
    assert!(out.contains("     LOW   tool-names"), "{out}");
    assert!(out.contains("new 1 resolved 0"), "{out}");
    assert!(
        out.contains("FLAGGED  1 new finding at or above LOW"),
        "{out}"
    );

    // The baseline keeps files that a later scan does not touch.
    let (_, _, err) = run(shingan(tmp.path())
        .args(["scan", "--json", "--baseline"])
        .arg(&base)
        .arg(dir.join("clean.txt")));
    assert!(err.contains("2 files tracked"), "{err}");
}

#[test]
fn new_only_leaves_out_unchanged_files() {
    let tmp = TempDir::new("cli-new-only");
    let dir = tmp.path().join("inbox");
    std::fs::create_dir_all(&dir).unwrap();
    let base = tmp.path().join("baseline.json");
    write(&dir, "one.txt", BENIGN);
    run(shingan(tmp.path())
        .args(["scan", "--baseline"])
        .arg(&base)
        .arg(&dir));

    write(&dir, "two.txt", INDICATORS);
    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "--json", "--new-only", "--baseline"])
        .arg(&base)
        .arg(&dir));
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["artifact_count"], 1);
    assert!(
        doc["artifacts"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("two.txt")
    );
    // A file the baseline has never seen: all of its findings are new.
    assert_eq!(code, 1);
    assert_eq!(doc["artifacts"][0]["in_baseline"], false);
    assert!(doc["artifacts"][0]["new_since_baseline"].as_u64().unwrap() > 10);

    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "--new-only", "--baseline"])
        .arg(&base)
        .arg(&dir));
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("0 files, 0 flagged, 0 clear, 2 unchanged and left out"),
        "{out}"
    );
}

#[test]
fn colour_only_when_asked_or_on_a_terminal() {
    let tmp = TempDir::new("cli-colour");
    let noisy = write(tmp.path(), "noisy.txt", INDICATORS);

    // Piped output is never coloured by default.
    let (_, out, _) = run(shingan(tmp.path()).arg("scan").arg(&noisy));
    assert!(!out.contains('\x1b'));

    let (_, out, _) = run(shingan(tmp.path())
        .args(["scan", "--color", "always"])
        .arg(&noisy));
    assert!(out.contains("\x1b[31mHIGH\x1b[0m"), "{out:?}");

    // The copy written with -o is plain text even then.
    let report = tmp.path().join("report.txt");
    run(shingan(tmp.path())
        .args(["scan", "--color", "always", "-o"])
        .arg(&report)
        .arg(&noisy));
    let saved = std::fs::read_to_string(&report).unwrap();
    assert!(!saved.contains('\x1b'));
    assert!(saved.contains("FLAGGED  1 finding at or above HIGH"));

    // JSON is never coloured.
    let (_, out, _) = run(shingan(tmp.path())
        .args(["scan", "--json", "--color", "always"])
        .arg(&noisy));
    assert!(!out.contains('\x1b'));
}

#[test]
fn ndjson_is_a_line_per_file_and_a_last_line_for_the_run() {
    let tmp = TempDir::new("cli-ndjson");
    let dir = tmp.path().join("in");
    std::fs::create_dir_all(&dir).unwrap();
    write(&dir, "a.txt", INDICATORS);
    write(&dir, "b.txt", BENIGN);
    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "--format", "ndjson", "--color", "always"])
        .arg(&dir));
    assert_eq!(code, 1);
    assert!(!out.contains('\x1b'));
    let lines: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).expect(l))
        .collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert_eq!(lines[0]["type"], "artifact");
    assert!(lines[0]["path"].as_str().unwrap().ends_with("a.txt"));
    assert_eq!(lines[0]["verdict"], "FLAGGED");
    assert_eq!(lines[0]["schema_version"], 1);
    assert_eq!(lines[1]["verdict"], "CLEAR");
    assert_eq!(lines[2]["type"], "summary");
    assert_eq!(lines[2]["artifact_count"], 2);
    assert_eq!(lines[2]["overall_verdict"], "FLAGGED");

    // The same findings as the JSON document.
    let (_, json, _) = run(shingan(tmp.path()).args(["scan", "--json"]).arg(&dir));
    let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(lines[0]["findings"], doc["artifacts"][0]["findings"]);

    // With -o the lines go to the file and nowhere else.
    let report = tmp.path().join("report.ndjson");
    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "--format", "ndjson", "-o"])
        .arg(&report)
        .arg(&dir));
    assert_eq!(code, 1);
    assert!(out.is_empty(), "{out}");
    assert_eq!(std::fs::read_to_string(&report).unwrap().lines().count(), 3);

    // One format at a time.
    let (code, _, err) = run(shingan(tmp.path())
        .args(["scan", "--json", "--format", "ndjson"])
        .arg(&dir));
    assert_eq!(code, 2, "{err}");
}

#[test]
fn quiet_prints_one_line_per_file() {
    let tmp = TempDir::new("cli-quiet");
    let dir = tmp.path().join("in");
    std::fs::create_dir_all(&dir).unwrap();
    write(&dir, "a.txt", INDICATORS);
    write(&dir, "b.txt", BENIGN);
    let (code, out, _) = run(shingan(tmp.path()).args(["scan", "-q"]).arg(&dir));
    assert_eq!(code, 1);
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        lines[1].starts_with("FLAGGED  ") && lines[1].contains("a.txt"),
        "{out}"
    );
    assert!(
        lines[2].starts_with("CLEAR  ") && lines[2].contains("b.txt"),
        "{out}"
    );
    assert!(!out.contains("build-path"));
}

#[test]
fn extra_rules_and_suppressions() {
    let tmp = TempDir::new("cli-rules");
    let rules = tmp.path().join("rules.d");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("90-local.rules"),
        "CRIT@@campaign@@falcon-heavy-[0-9]{4}@@Internal campaign marker\n\
         OK@@lab-range@@^10\\.66\\.\n\
         MED@@broken@@(unclosed\n",
    )
    .unwrap();
    let file = write(
        tmp.path(),
        "note.txt",
        b"marker falcon-heavy-2026 seen from 10.66.1.5 and 192.0.2.9\n",
    );

    let (code, out, err) = run(shingan(tmp.path())
        .args(["scan", "--json", "--rules"])
        .arg(&rules)
        .arg(&file));
    assert_eq!(code, 1);
    assert!(err.contains("rule skipped, 90-local.rules:3"), "{err}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    let findings = doc["artifacts"][0]["findings"].as_array().unwrap();
    assert_eq!(findings[0]["severity"], "CRIT");
    assert_eq!(findings[0]["category"], "campaign");
    assert_eq!(findings[0]["source"], "rules:90-local.rules");
    let ip = findings.iter().find(|f| f["category"] == "ip").unwrap();
    assert_eq!(ip["sample"], "192.0.2.9", "the lab range is suppressed");

    let (code, out, _) = run(shingan(tmp.path()).args(["rules", "check"]).arg(&rules));
    assert_eq!(code, 1);
    assert!(
        out.contains("90-local.rules:3:")
            && out.contains("1 rules, 1 suppressions, 1 unusable lines"),
        "{out}"
    );

    let (code, out, _) = run(shingan(tmp.path()).args(["rules", "list"]));
    assert_eq!(code, 0);
    assert!(out.contains("45 rules, 7 suppressions"), "{out}");
    assert!(out.contains("(only url)") && out.contains("(only b64)"));
}

#[test]
fn corpus_index_then_similarity_in_the_extensive_profile() {
    let tmp = TempDir::new("cli-corpus");
    let refs = tmp.path().join("refs");
    std::fs::create_dir_all(&refs).unwrap();
    let strings = |range: std::ops::Range<usize>| -> Vec<u8> {
        range
            .flat_map(|i| format!("setting-name-{i:04}\0").into_bytes())
            .collect()
    };
    let build = |range| {
        PeBuilder::default()
            .section(".strs", strings(range), shingan::testutil::RDATA)
            .import_names("kernel32.dll", &["CreateFileW", "ReadFile"])
            .build()
    };
    write(&refs, "reference.bin", &build(0..150));

    let (code, out, _) = run(shingan(tmp.path()).args(["corpus", "index"]).arg(&refs));
    assert_eq!(code, 0);
    assert!(out.starts_with("indexed 1 PE files into "), "{out}");

    let sample = write(tmp.path(), "incoming.bin", &build(0..145));
    let (_, out, _) = run(shingan(tmp.path())
        .args(["scan", "--json", "-p", "extensive"])
        .arg(&sample));
    let doc: Value = serde_json::from_str(&out).unwrap();
    let cats: Vec<&str> = doc["artifacts"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["category"].as_str().unwrap())
        .collect();
    assert!(
        cats.contains(&"similar-imphash") && cats.contains(&"similar-strings"),
        "{cats:?}"
    );

    let (code, out, _) = run(shingan(tmp.path()).args(["corpus", "query"]).arg(&sample));
    assert_eq!(code, 0);
    assert!(
        out.contains("imphash  ") && out.contains("strings  0.9"),
        "{out}"
    );
}

#[test]
fn yara_rules_from_a_directory() {
    let tmp = TempDir::new("cli-yara");
    let rules = tmp.path().join("yara");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("local.yar"),
        "rule local_marker { meta: score = 80 strings: $a = \"shingan-cli-test-marker\" condition: $a }\n",
    )
    .unwrap();
    let hit = write(tmp.path(), "hit.bin", b"....shingan-cli-test-marker....");
    let miss = write(
        tmp.path(),
        "miss.bin",
        b"nothing of note in this file at all",
    );

    let (code, out, err) = run(shingan(tmp.path())
        .args(["scan", "--yara"])
        .arg(&rules)
        .arg(&hit)
        .arg(&miss));
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("compiling 1 YARA rule files"), "{err}");
    assert!(out.contains("HIGH  yara  YARA: local_marker ("), "{out}");
    assert!(out.contains("YARA: 0 matches (1 rules)"), "{out}");

    // The second run reuses the compiled rules.
    let (code, _, err) = run(shingan(tmp.path())
        .args(["scan", "--yara"])
        .arg(&rules)
        .arg(&hit));
    assert_eq!(code, 1);
    assert!(!err.contains("compiling"), "{err}");

    let (code, out, _) = run(shingan(tmp.path()).args(["scan", "--no-yara"]).arg(&hit));
    assert_eq!(code, 0);
    assert!(!out.contains("YARA:"), "{out}");
}

#[test]
fn doctor_setup_list_and_extract() {
    let tmp = TempDir::new("cli-misc");
    let (code, out, _) = run(shingan(tmp.path()).arg("doctor"));
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("built-in rules") && out.contains("45 rules"),
        "{out}"
    );
    assert!(
        out.contains("signature-base")
            && out.contains("not installed; run `shingan setup --pack signature-base`"),
        "{out}"
    );
    assert!(
        out.contains("MISS  capa") && out.contains("MISS  floss"),
        "{out}"
    );

    // Listing the packs touches neither the network nor the cache.
    let (code, out, _) = run(shingan(tmp.path()).args(["setup", "--list"]));
    assert_eq!(code, 0);
    for needle in [
        "signature-base",
        "Detection Rule License 1.1",
        "Elastic License 2.0",
        "GPL-2.0",
        "capa-rules",
    ] {
        assert!(out.contains(needle), "{out}");
    }
    // Every pinned file is listed with where it comes from and its hash.
    for needle in [
        "https://github.com/Neo23x0/signature-base/archive/",
        "https://github.com/mandiant/capa/releases/download/v",
        "https://github.com/mandiant/flare-floss/releases/download/v",
        "sha256   ",
        "shingan setup --from DIR",
    ] {
        assert!(out.contains(needle), "{out}");
    }
    assert!(!tmp.path().join("packs").exists());
    let (code, _, err) = run(shingan(tmp.path()).args(["setup", "--pack", "no-such-pack"]));
    assert_eq!(code, 2);
    assert!(err.contains("unknown pack"), "{err}");
    let (code, _, err) = run(shingan(tmp.path()).args(["setup", "--tool", "no-such-tool"]));
    assert_eq!(code, 2);
    assert!(err.contains("unknown tool"), "{err}");

    // From a directory that lacks the pinned file, nothing is installed
    // and the message says which file to save there and from where.
    let empty = tmp.path().join("saved");
    std::fs::create_dir_all(&empty).unwrap();
    let (code, out, err) = run(shingan(tmp.path())
        .args(["setup", "--pack", "atr", "--from"])
        .arg(&empty));
    assert_eq!(code, 2, "{out}{err}");
    assert!(
        out.contains("FAILED   atr") && out.contains("Download it from https://github.com/"),
        "{out}"
    );
    assert!(!tmp.path().join("packs").join("atr").exists());

    // A file that is not the pinned one is refused by its size or hash.
    std::fs::write(empty.join("atr-1919562a59f1.zip"), b"not the archive").unwrap();
    let (code, out, _) = run(shingan(tmp.path())
        .args(["setup", "--pack", "atr", "--from"])
        .arg(&empty));
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("Nothing was installed"), "{out}");
    assert!(!tmp.path().join("packs").join("atr").exists());

    let log = write(
        tmp.path(),
        "proxy.log",
        b"GET http://files.example.test/a from 192.0.2.44\n",
    );
    let (code, out, _) = run(shingan(tmp.path()).args(["extract", "--json"]).arg(&log));
    assert_eq!(code, 0);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["ips"][0], "192.0.2.44");
    assert_eq!(doc["urls"][0], "http://files.example.test/a");
}

#[test]
fn version_and_help() {
    let tmp = TempDir::new("cli-help");
    let (code, out, _) = run(shingan(tmp.path()).arg("--version"));
    assert_eq!(code, 0);
    assert_eq!(out.trim(), format!("shingan {}", env!("CARGO_PKG_VERSION")));
    let (code, out, _) = run(shingan(tmp.path()).args(["scan", "--help"]));
    assert_eq!(code, 0);
    for flag in [
        "--profile",
        "--min-severity",
        "--json",
        "--baseline",
        "--new-only",
        "--no-checks",
        "--jobs",
    ] {
        assert!(out.contains(flag), "{flag} missing from help");
    }
}

/// A report is safe to print when it holds no control character but the
/// line feed: no escape, no bell, no backspace, no C1 control.
fn no_control_characters(text: &str) -> bool {
    text.chars().all(|c| c == '\n' || !c.is_control())
}

/// The lines under findings: evidence is indented past the finding line.
fn evidence_lines(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|l| l.starts_with("        "))
        .collect()
}

/// Undo the escapes and the defanging of a match shown in a report.
fn as_in_the_file(shown: &str) -> String {
    shown
        .replace("[.]", ".")
        .replace("[:]", ":")
        .replace("hxxp", "http")
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
}

#[test]
fn evidence_on_the_benign_fixtures() {
    let tmp = TempDir::new("cli-evidence");
    let clean = write(tmp.path(), "clean.txt", BENIGN);
    let noisy = write(tmp.path(), "noisy.txt", INDICATORS);

    // Nothing found: the report says how evidence is written, and shows none.
    let (code, out, _) = run(shingan(tmp.path()).args(["scan", "--evidence"]).arg(&clean));
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("evidence: up to 3 matches or reads a finding"),
        "{out}"
    );
    assert!(
        out.contains("CLEAR") && !out.contains("matched by"),
        "{out}"
    );

    // The indicator fixture: every finding says what matched it, and every
    // match is where the report says it is.
    let saved = tmp.path().join("report.txt");
    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "--evidence", "-m", "INFO", "-o"])
        .arg(&saved)
        .arg(&noisy));
    assert_eq!(code, 1, "{out}");
    assert_eq!(std::fs::read_to_string(&saved).unwrap(), out);
    assert!(no_control_characters(&out), "{out}");
    let lines: Vec<&str> = out.lines().collect();
    let findings: Vec<usize> = (0..lines.len())
        .filter(|&i| {
            ["  CRIT  ", "  HIGH  ", "  MED   ", "  LOW   ", "  INFO  "]
                .iter()
                .any(|s| lines[i].starts_with(s))
        })
        .collect();
    assert!(findings.len() >= 15, "{out}");
    for &i in &findings {
        assert!(
            lines[i + 1].trim_start().starts_with("matched by  "),
            "{}\n{}",
            lines[i],
            lines[i + 1]
        );
    }
    assert!(
        out.contains("matched by  rule at 30-infrastructure.rules:3, pattern https?://"),
        "{out}"
    );
    let mut checked = 0;
    for (i, line) in lines.iter().enumerate() {
        let line = line.trim_start();
        if !(line.starts_with("match ") && line.contains(": \"")) {
            continue;
        }
        let text = &line[line.find('"').unwrap() + 1..line.rfind("\"  (").unwrap()];
        let size = &line[line.rfind('(').unwrap() + 1..];
        let len: usize = size.split(' ').next().unwrap().parse().unwrap();
        let place = lines[i + 1].trim_start();
        let Some(rest) = place.strip_prefix("at       file offset 0x") else {
            continue;
        };
        let offset = usize::from_str_radix(rest.split(' ').next().unwrap(), 16).unwrap();
        assert_eq!(
            as_in_the_file(text).as_bytes(),
            &INDICATORS[offset..offset + len],
            "{line}\n{place}"
        );
        checked += 1;
    }
    assert!(checked >= 15, "{checked} matches checked\n{out}");
    // Defanged where it is shown, and nowhere as it is in the file.
    assert!(out.contains("hxxps://stage[.]dev[.]local"), "{out}");
    assert!(out.contains("\"10[.]66[.]1[.]5\""), "{out}");
    assert!(out.contains("analyst@example[.]com"), "{out}");
    for live in ["https://", "stage.dev.local", "10.66.1.5", "example.com"] {
        assert!(!out.contains(live), "{live} is shown as it is\n{out}");
    }

    // Without the flag the report is as it was: no evidence lines.
    let (_, plain, _) = run(shingan(tmp.path()).args(["scan", "-m", "INFO"]).arg(&noisy));
    assert!(!plain.contains("matched by") && !plain.contains("evidence:"));
}

#[test]
fn evidence_of_hostile_bytes_is_safe_to_print() {
    let tmp = TempDir::new("cli-evidence-hostile");
    // Every byte value; escape sequences that colour, clear the screen, set
    // the title and open a link; a URL and an address; the same URL as
    // UTF-16LE; a run long enough to be cut; bytes that are not text.
    let mut data: Vec<u8> = (0..=255u8).collect();
    data.extend(
        b"\x1b[31m\x1b[2J\x1b]0;title\x07\x1b]8;;http://link.example.test\x1b\\x\x1b]8;;\x1b\\",
    );
    data.extend(b" fetch http://files.example.test/a from 192.0.2.7 \x9b0m\x08\x7f");
    data.extend([0u8; 40]);
    data.extend(
        "https://wide.example.test/p"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    data.extend([0u8; 40]);
    data.extend(std::iter::repeat_n(b"QUJ1", 150).flatten());
    data.extend([0u8; 40]);
    data.extend(b"\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00");
    data.extend([0x90u8; 64]);
    let sample = write(tmp.path(), "hostile.bin", &data);
    let saved = tmp.path().join("report.txt");

    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "-e", "-m", "INFO", "--color", "never", "-o"])
        .arg(&saved)
        .arg(&sample));
    assert_eq!(code, 1, "{out}");
    let report = std::fs::read_to_string(&saved).unwrap();
    assert_eq!(report, out);
    assert!(no_control_characters(&report), "{report}");
    let evidence = evidence_lines(&report);
    assert!(evidence.len() > 20, "{report}");
    for line in &evidence {
        assert!(
            line.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "not printable ASCII: {line}"
        );
    }

    // Escaped: the sequences are text, not sequences.
    assert!(report.contains("|?????????[31m?[2|"), "{report}");
    assert!(report.contains("|J?]0;title??]8;;|"), "{report}");
    // Defanged, in text and beside the hex.
    assert!(
        report.contains("\"hxxp://files[.]example[.]test\""),
        "{report}"
    );
    assert!(
        report.contains("\"hxxps://wide[.]example[.]test\""),
        "{report}"
    );
    assert!(report.contains("\"192[.]0[.]2[.]7\""), "{report}");
    for live in ["http://", "https://", ".example.test", "192.0.2.7"] {
        assert!(!report.contains(live), "{live} is shown as it is\n{report}");
    }
    // Hex beside the printable characters, the match's lines marked.
    assert!(
        report.contains("stored as UTF-16LE, two bytes a character"),
        "{report}"
    );
    assert!(
        evidence.iter().any(|l| l.contains("> ")
            && l.contains("68 00 74 00 74 00 70 00")
            && l.contains("|h?t?t?p?")),
        "{report}"
    );
    assert!(
        report.contains("match 1 x64 prologue: not text, 6 bytes; the lines marked > below"),
        "{report}"
    );
    assert!(
        evidence
            .iter()
            .any(|l| l.contains("> ") && l.contains("fc 48 83 e4 f0 e8")),
        "{report}"
    );
    // Cut, and it says so.
    assert!(
        report.contains("(600 bytes, cut: the first 128 shown)"),
        "{report}"
    );
    assert!(
        report.contains("... 472 bytes of the match not shown ..."),
        "{report}"
    );

    // With colour, the escapes on the terminal are shingan's own, and the
    // saved report has none.
    let (_, coloured, _) = run(shingan(tmp.path())
        .args(["scan", "-e", "-m", "INFO", "--color", "always", "-o"])
        .arg(&saved)
        .arg(&sample));
    assert!(coloured.contains("\x1b[2m"));
    // The same evidence, whatever the run took.
    let again = std::fs::read_to_string(&saved).unwrap();
    assert!(no_control_characters(&again), "{again}");
    assert_eq!(evidence_lines(&again), evidence);
    let mut rest = coloured.as_str();
    while let Some(at) = rest.find('\x1b') {
        let tail = &rest[at..];
        assert!(
            [
                "\x1b[0m",
                "\x1b[1m",
                "\x1b[2m",
                "\x1b[31m",
                "\x1b[32m",
                "\x1b[33m",
                "\x1b[36m",
                "\x1b[1;31m"
            ]
            .iter()
            .any(|own| tail.starts_with(own)),
            "an escape that is not a colour: {:?}",
            &tail[..tail.len().min(12)]
        );
        rest = &tail[1..];
    }
}

/// Every row of a hex view in `report`: its offset and its bytes.
fn hex_rows(report: &str) -> Vec<(usize, Vec<u8>)> {
    report
        .lines()
        .filter_map(|line| {
            let (left, _) = line.rsplit_once("  |")?;
            let mut words = left
                .split_whitespace()
                .skip_while(|w| *w == ">" || *w == "context");
            let offset = words.next().filter(|w| w.len() == 8)?;
            let offset = usize::from_str_radix(offset, 16).ok()?;
            let bytes: Option<Vec<u8>> = words.map(|w| u8::from_str_radix(w, 16).ok()).collect();
            Some((offset, bytes?))
        })
        .collect()
}

#[test]
fn evidence_of_a_structural_check_is_what_the_file_holds() {
    use shingan::testutil::{PeBuilder, RWX};
    let tmp = TempDir::new("cli-evidence-structure");
    // A program with one section that is writable, executable and packed.
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let packed: Vec<u8> = (0..4096)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    let image = PeBuilder::default().section("UPX1", packed, RWX).build();
    let sample = write(tmp.path(), "packed.bin", &image);

    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "-e", "-m", "INFO", "--no-yara", "--color", "never"])
        .arg(&sample));
    assert_eq!(code, 1, "{out}");
    assert!(no_control_characters(&out), "{out}");
    for line in evidence_lines(&out) {
        assert!(
            line.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "not printable ASCII: {line}"
        );
    }
    // The entropy finding: the value against its limit, the section header
    // it read, and the section's own bytes.
    assert!(
        out.contains(
            "        measured    entropy 7.96 bits a byte over the first 4096 bytes of the \
             section's data; the limit is 7.30"
        ),
        "{out}"
    );
    assert!(
        out.contains("read 1 section header 2 (UPX1): not text, 40 bytes"),
        "{out}"
    );
    assert!(
        out.contains("read 2 data of section UPX1: not text, 4096 bytes, cut: the first 128 shown"),
        "{out}"
    );
    assert!(
        out.contains("... 3968 bytes of what was read not shown ..."),
        "{out}"
    );
    // No structural finding is left without what it rests on.
    assert!(!out.contains("no bytes to show"), "{out}");
    // Every row of hex in the report is the file's bytes at that offset.
    let rows = hex_rows(&out);
    assert!(rows.len() > 20, "{out}");
    for (offset, bytes) in rows {
        assert_eq!(
            image.get(offset..offset + bytes.len()),
            Some(bytes.as_slice()),
            "offset 0x{offset:X}\n{out}"
        );
    }
}

#[test]
fn the_report_without_evidence_is_safe_to_print_too() {
    let tmp = TempDir::new("cli-default-safe");
    // The indicator fixture, and bytes that hold escape sequences beside a
    // URL, an address and a domain.
    let mut data = b"\x00\x01\x1b[2J\x1b]0;title\x07".to_vec();
    data.extend(b" fetch http://files.example.test/a from 192.0.2.7 \x9b0m\x08\x7f\x00");
    data.extend(b"mail ops@staging.internal or ftp://drop.example.test/x\x00");
    data.extend(
        "https://wide.example.test/p"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    data.extend([0u8; 16]);
    let sample = write(tmp.path(), "hostile.bin", &data);
    let indicators = write(tmp.path(), "indicators.txt", INDICATORS);
    let saved = tmp.path().join("report.txt");

    let (code, out, _) = run(shingan(tmp.path())
        .args(["scan", "-m", "INFO", "--color", "never", "-o"])
        .arg(&saved)
        .arg(&sample)
        .arg(&indicators));
    assert_eq!(code, 1, "{out}");
    assert_eq!(std::fs::read_to_string(&saved).unwrap(), out);
    assert!(no_control_characters(&out), "{out}");
    // The matches are there, defanged.
    for shown in [
        "hxxp://files[.]example[.]test",
        "hxxps://wide[.]example[.]test",
        "192[.]0[.]2[.]7",
        "hxxps://stage[.]dev[.]local",
        "10[.]66[.]1[.]5",
    ] {
        assert!(out.contains(shown), "{shown}\n{out}");
    }
    // And none is printed as the file has it.
    for live in [
        "http://",
        "https://",
        "ftp://",
        ".example.test",
        "192.0.2.7",
        "stage.dev",
        "10.66.1.5",
    ] {
        assert!(!out.contains(live), "{live} is shown as it is\n{out}");
    }
    // The JSON document keeps each match as the file has it.
    let (_, json, _) = run(shingan(tmp.path())
        .args(["scan", "-m", "INFO", "--json"])
        .arg(&sample));
    assert!(json.contains("http://files.example.test"), "{json}");
}

#[test]
fn evidence_is_for_the_text_report() {
    let tmp = TempDir::new("cli-evidence-format");
    let noisy = write(tmp.path(), "noisy.txt", INDICATORS);
    for format in [
        &["--json"][..],
        &["--format", "ndjson"],
        &["--format", "json"],
        &["--quiet"],
    ] {
        let (code, out, err) = run(shingan(tmp.path())
            .args(["scan", "--evidence"])
            .args(format)
            .arg(&noisy));
        assert_eq!(code, 2, "{format:?}: {out}{err}");
        assert!(out.is_empty(), "{format:?}: {out}");
    }
    let (_, _, err) = run(shingan(tmp.path())
        .args(["scan", "--evidence", "--format", "ndjson"])
        .arg(&noisy));
    assert!(
        err.contains("--evidence is shown in the text report"),
        "{err}"
    );
    // The JSON document is as it was.
    let (_, json, _) = run(shingan(tmp.path()).args(["scan", "--json"]).arg(&noisy));
    let doc: Value = serde_json::from_str(&json).unwrap();
    let findings = doc["artifacts"][0]["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    for finding in findings {
        assert!(finding.get("evidence").is_none(), "{finding}");
    }
}
