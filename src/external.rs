//! Optional external analysers: capa and FLOSS.
//!
//! Both are separate programs. shingan runs the pinned build `setup`
//! installed, or one the analyst has on `PATH`, and reports a `SKIP` line
//! when there is neither. Neither executes the sample: capa matches rules
//! statically and FLOSS emulates code inside its own interpreter.

use crate::finding::Out;
use crate::severity::Severity::{Info, Med};
use crate::tree;
use crate::util::human_size;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const TOOL_TIMEOUT: Duration = Duration::from_secs(300);
/// Most output read from a tool. capa's JSON for a large program is a few
/// megabytes.
pub const MAX_TOOL_OUTPUT: u64 = 64 << 20;
/// How long the output pipe may stay open after a tool's processes were
/// killed before a process that got away is reported.
const PIPE_GRACE: Duration = Duration::from_secs(2);
/// Most FLOSS strings added to a pool.
pub const FLOSS_MAX_STRINGS: usize = 4000;
/// capa rule names that mark behaviour worth an analyst's first look.
const NOTABLE: [&str; 21] = [
    "inject",
    "hook",
    "persist",
    "keylog",
    "credential",
    "escalate",
    "privilege",
    "packer",
    "encode",
    "encrypt",
    "obfuscate",
    "resolve function",
    "link function",
    "load library",
    "shared modules",
    "hash api",
    "anti-",
    "emulate",
    "monitor",
    "capture",
    "download",
];

/// Find a program on `PATH`.
///
/// Only the absolute directories of `PATH` are searched. An entry that is
/// empty or relative (`.`, `bin`) names a place under the current
/// directory, and an analyst's current directory is often a folder of
/// samples: a file there called `capa` must never be the one that is run.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    find_in(&std::env::var_os("PATH")?, name)
}

fn find_in(path: &std::ffi::OsStr, name: &str) -> Option<PathBuf> {
    let names: Vec<String> = if cfg!(windows) {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            name.to_string(),
        ]
    } else {
        vec![name.to_string()]
    };
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| names.iter().map(move |n| dir.join(n)).collect::<Vec<_>>())
        .find(|candidate| candidate.is_file())
}

/// Run a command and capture its stdout. At the deadline the command is
/// killed, and so is everything it started. Nothing it started is left
/// running when this returns, whichever way it ends.
pub fn run_with_timeout(command: &mut Command, timeout: Duration) -> Result<Vec<u8>, String> {
    run_limited(command, timeout, MAX_TOOL_OUTPUT)
}

/// As [`run_with_timeout`], reading at most `most` bytes of output. A
/// command that writes more is killed and is an error.
fn run_limited(command: &mut Command, timeout: Duration, most: u64) -> Result<Vec<u8>, String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, tree) = tree::spawn(command).map_err(|e| format!("cannot start: {e}"))?;
    let Some(stdout) = child.stdout.take() else {
        tree.kill(&mut child);
        return Err("no stdout".into());
    };
    let over = Arc::new(AtomicBool::new(false));
    let reader = {
        let over = Arc::clone(&over);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.take(most + 1).read_to_end(&mut buf);
            if buf.len() as u64 > most {
                over.store(true, Ordering::Relaxed);
            }
            buf
        })
    };
    let deadline = Instant::now() + timeout;
    // The output is whole when the pipe has closed: when the command and
    // whatever it started that could write to the pipe have ended. Waiting
    // for the first process alone would return with a second one, as a
    // one-file bundle starts, still at work.
    let in_time = loop {
        if over.load(Ordering::Relaxed) {
            break true;
        }
        if reader.is_finished() && tree.first_has_ended(&mut child).unwrap_or(true) {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    tree.kill(&mut child);
    if !in_time {
        // With every process of the tree gone the pipe closes. If it stays
        // open, something the command started left the tree and holds it.
        let closes_by = Instant::now() + PIPE_GRACE;
        while !reader.is_finished() && Instant::now() < closes_by {
            std::thread::sleep(Duration::from_millis(10));
        }
        return Err(format!(
            "timed out after {} s{}",
            timeout.as_secs(),
            if reader.is_finished() {
                ""
            } else {
                ", and a process it started is still running"
            }
        ));
    }
    let buf = reader
        .join()
        .map_err(|_| "reader thread failed".to_string())?;
    if buf.len() as u64 > most {
        return Err(format!("wrote more than {} of output", human_size(most)));
    }
    Ok(buf)
}

/// An absolute path cannot be mistaken for an option by the tool.
fn sample_arg(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Strings FLOSS rebuilt that a plain strings pass does not see.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Built on the stack, character by character.
    pub stack: usize,
    /// Built on the stack and decoded in a tight loop.
    pub tight: usize,
    /// Returned by a decoding function FLOSS emulated.
    pub decoded: usize,
    /// All of them, each once, in FLOSS's order.
    pub strings: Vec<String>,
}

/// Read FLOSS's JSON document. Some FLOSS builds print other lines around
/// it, so the document is the first line that parses as one.
pub fn floss_recovered(stdout: &[u8]) -> Result<Recovered, String> {
    let doc = stdout
        .split(|&b| b == b'\n')
        .filter(|line| line.first() == Some(&b'{'))
        .find_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .ok_or("floss produced no JSON document (unsupported file type, or an engine error)")?;
    let strings = doc
        .get("strings")
        .and_then(|s| s.as_object())
        .ok_or("floss output has no strings object")?;
    let mut recovered = Recovered::default();
    let mut seen = std::collections::HashSet::new();
    let mut take = |key: &str| {
        let list = strings.get(key).and_then(|l| l.as_array());
        let mut count = 0;
        for text in list
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("string").and_then(|s| s.as_str()))
        {
            count += 1;
            if recovered.strings.len() < FLOSS_MAX_STRINGS && seen.insert(text.to_string()) {
                recovered.strings.push(text.to_string());
            }
        }
        count
    };
    // Decoded strings first: when the cap cuts, they are the ones to keep.
    let decoded = take("decoded_strings");
    let tight = take("tight_strings");
    let stack = take("stack_strings");
    recovered.decoded = decoded;
    recovered.tight = tight;
    recovered.stack = stack;
    Ok(recovered)
}

/// Run FLOSS for the strings a program builds at run time. The static
/// strings are left out: shingan already has them.
pub fn floss_strings(floss: &Path, sample: &Path, timeout: Duration) -> Result<Recovered, String> {
    let stdout = run_with_timeout(
        Command::new(floss)
            .args(["-j", "--no", "static", "--"])
            .arg(sample_arg(sample)),
        timeout,
    )?;
    floss_recovered(&stdout)
}

/// Turn capa's JSON document into findings.
pub fn capa_findings(json: &[u8], out: &mut Out) -> Result<(), String> {
    let doc: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("unreadable capa output: {e}"))?;
    let rules = doc
        .get("rules")
        .and_then(|r| r.as_object())
        .ok_or("capa output has no rules object")?;
    let mut names: Vec<&String> = rules.keys().collect();
    names.sort();
    let mut notable = 0;
    for name in &names {
        let lower = name.to_lowercase();
        if let Some(word) = NOTABLE.iter().find(|k| lower.contains(*k)) {
            out.add(Med, "capa", "capa", format!("capa: {name}"));
            out.field(format!(
                "capa's output for this file: its rule \"{name}\" matched; the name holds \
                 \"{word}\", one of the words that mark a capability as notable"
            ));
            let rule = &rules[name.as_str()];
            if let Some(namespace) = rule
                .pointer("/meta/namespace")
                .and_then(serde_json::Value::as_str)
            {
                out.field(format!("capa files the rule under {namespace}"));
            }
            let places = capa_places(rule);
            if !places.is_empty() {
                let shown = places
                    .iter()
                    .take(CAPA_PLACES)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = match places.len().saturating_sub(CAPA_PLACES) {
                    0 => String::new(),
                    n => format!(" and {n} more"),
                };
                out.measured(format!(
                    "{} in the program where capa matched it: {shown}{more} \
                     (addresses as capa gives them, not file offsets)",
                    match places.len() {
                        1 => "1 place".to_string(),
                        n => format!("{n} places"),
                    }
                ));
            }
            notable += 1;
        }
    }
    out.add(
        Info,
        "capa",
        "capa",
        format!(
            "capa: {} capabilities matched ({notable} notable)",
            names.len()
        ),
    );
    out.measured(format!(
        "{} rules in capa's output for this file; {notable} have a notable word in their name",
        names.len()
    ));
    out.field(format!("the notable words: {}", NOTABLE.join(", ")));
    Ok(())
}

/// Places of a capa rule's matches that are named for a finding.
const CAPA_PLACES: usize = 3;

/// Where capa matched one rule, each place as capa gives it: an address
/// with its kind ("absolute 0x401000"), or the kind alone.
fn capa_places(rule: &serde_json::Value) -> Vec<String> {
    let place = |address: &serde_json::Value| -> Option<String> {
        let kind = address.get("type").and_then(serde_json::Value::as_str);
        let value = address.get("value");
        match (kind, value.and_then(serde_json::Value::as_u64)) {
            (Some(kind), Some(n)) => Some(format!("{kind} 0x{n:X}")),
            (None, Some(n)) => Some(format!("0x{n:X}")),
            (Some(kind), None) => Some(kind.to_string()),
            (None, None) => address.as_u64().map(|n| format!("0x{n:X}")),
        }
    };
    match rule.get("matches") {
        // Each match is a pair: the address, then what matched there.
        Some(serde_json::Value::Array(pairs)) => pairs
            .iter()
            .filter_map(|pair| place(pair.get(0)?))
            .collect(),
        // Older output: an object keyed by the address in decimal.
        Some(serde_json::Value::Object(by_address)) => by_address
            .keys()
            .map(|key| match key.parse::<u64>() {
                Ok(n) => format!("0x{n:X}"),
                Err(_) => key.clone(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub fn run_capa(
    capa: &Path,
    rules: Option<&Path>,
    sample: &Path,
    timeout: Duration,
    out: &mut Out,
) {
    let mut command = Command::new(capa);
    command.arg("-q").arg("--json");
    if let Some(dir) = rules {
        command.arg("-r").arg(dir);
    }
    command.arg(sample_arg(sample));
    match run_with_timeout(&mut command, timeout) {
        Ok(stdout) if stdout.iter().all(u8::is_ascii_whitespace) => out.skip(
            "capa",
            "capa produced no output (unsupported file type, or an engine error)",
        ),
        Ok(stdout) => {
            if let Err(err) = capa_findings(&stdout, out) {
                out.skip("capa", err);
            }
        }
        Err(err) => out.skip("capa", format!("capa {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capa_json_becomes_findings() {
        let json = br#"{"meta":{},"rules":{
            "inject thread":{}, "read file on Windows":{},
            "encode data using XOR":{}, "get hostname":{}}}"#;
        let mut out = Out::default();
        capa_findings(json, &mut out).unwrap();
        let text: Vec<&str> = out
            .findings
            .iter()
            .map(|f| f.description.as_str())
            .collect();
        assert_eq!(
            text,
            [
                "capa: encode data using XOR",
                "capa: inject thread",
                "capa: 4 capabilities matched (2 notable)"
            ]
        );
    }

    #[test]
    fn a_capa_finding_says_which_rule_matched_and_where() {
        let json = br#"{"meta":{},"rules":{
            "inject thread":{"meta":{"namespace":"host-interaction/process/inject"},
                "matches":[[{"type":"absolute","value":4198400},{}],
                           [{"type":"absolute","value":4202496},{}],
                           [{"type":"file","value":1024},{}],
                           [{"type":"no address"},{}],
                           [{"type":"absolute","value":4206592},{}]]},
            "encode data using XOR":{"matches":{"4210688":[{}]}},
            "hook routines":{},
            "get hostname":{}}}"#;
        let mut out = Out::default();
        capa_findings(json, &mut out).unwrap();
        let facts: Vec<Vec<String>> = out
            .findings
            .iter()
            .map(|f| {
                let e = f.evidence.as_deref().expect("evidence");
                e.facts.iter().map(|(_, text)| text.clone()).collect()
            })
            .collect();
        // Older output, keyed by address.
        assert_eq!(facts[0].len(), 2, "{facts:?}");
        assert!(facts[0][0].contains("its rule \"encode data using XOR\" matched"));
        assert!(facts[0][0].contains("holds \"encode\""));
        assert!(facts[0][1].starts_with("1 place in the program where capa matched it: 0x404000 "));
        // A rule with no matches listed says only that it matched.
        assert_eq!(facts[1].len(), 1, "{facts:?}");
        // Pairs of address and match, the first three named.
        assert_eq!(
            facts[2][1],
            "capa files the rule under host-interaction/process/inject"
        );
        assert_eq!(
            facts[2][2],
            "5 places in the program where capa matched it: absolute 0x401000, \
             absolute 0x402000, file 0x400 and 2 more (addresses as capa gives them, \
             not file offsets)"
        );
        // The count, and the words it was counted by.
        assert_eq!(
            facts[3][0],
            "4 rules in capa's output for this file; 3 have a notable word in their name"
        );
        assert!(facts[3][1].starts_with("the notable words: inject, hook, "));
    }

    #[test]
    fn capa_garbage_is_an_error() {
        let mut out = Out::default();
        assert!(capa_findings(b"not json", &mut out).is_err());
        assert!(capa_findings(b"{}", &mut out).is_err());
    }

    #[test]
    fn missing_tools_are_not_found() {
        assert!(find_on_path("shingan-no-such-tool-on-path").is_none());
    }

    #[test]
    fn the_current_directory_is_never_searched_for_a_tool() {
        // Tests run in the package's directory, which holds Cargo.toml.
        let here = std::env::current_dir().unwrap();
        assert!(here.join("Cargo.toml").is_file());
        for entry in ["", ".", "./", "src/.."] {
            let path = std::env::join_paths([Path::new(entry)]).unwrap();
            assert_eq!(find_in(&path, "Cargo.toml"), None, "PATH entry {entry:?}");
        }
        // The same directory by its absolute path is searched, and the
        // entries in front of it are passed over.
        let path = std::env::join_paths([Path::new("."), here.as_path()]).unwrap();
        assert_eq!(find_in(&path, "Cargo.toml"), Some(here.join("Cargo.toml")));
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_the_child() {
        let started = Instant::now();
        let err = run_with_timeout(Command::new("sleep").arg("30"), Duration::from_millis(200))
            .unwrap_err();
        assert_eq!(err, "timed out after 0 s");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// Run `script` with `sh`. `$0` in it is a file the script writes the
    /// id of the process it starts to; that id is returned with the result.
    #[cfg(unix)]
    fn run_sh(
        script: &str,
        timeout: Duration,
        most: u64,
    ) -> (Result<Vec<u8>, String>, rustix::process::Pid) {
        let tmp = crate::testutil::TempDir::new("tree");
        let noted = tmp.path().join("started");
        let result = run_limited(
            Command::new("sh").arg("-c").arg(script).arg(&noted),
            timeout,
            most,
        );
        let id: i32 = std::fs::read_to_string(&noted)
            .expect("the script notes what it started")
            .trim()
            .parse()
            .expect("a process id");
        (result, rustix::process::Pid::from_raw(id).expect("an id"))
    }

    /// Whether a process is gone, looking for up to five seconds: a killed
    /// process is there until its parent has collected it.
    #[cfg(unix)]
    fn is_gone(pid: rustix::process::Pid) -> bool {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            if rustix::process::test_kill_process(pid).is_err() {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(unix)]
    #[test]
    fn no_process_the_tool_started_survives_a_timeout() {
        // As a one-file bundle does: the first process starts a second,
        // which does the work, and waits for it.
        let started = Instant::now();
        let (result, second) = run_sh(
            "sleep 60 & echo $! > \"$0\"; wait",
            Duration::from_secs(1),
            1 << 20,
        );
        assert_eq!(result.unwrap_err(), "timed out after 1 s");
        assert!(is_gone(second), "the second process is still running");
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[cfg(unix)]
    #[test]
    fn a_tree_let_go_of_without_a_kill_is_killed() {
        // What a panic between the start and the kill would do.
        use std::os::unix::process::ExitStatusExt;
        let tmp = crate::testutil::TempDir::new("let-go");
        let noted = tmp.path().join("started");
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("sleep 60 & echo $! > \"$0\"; wait")
            .arg(&noted)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let (mut child, tree) = tree::spawn(&mut command).unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        let second = loop {
            let id = std::fs::read_to_string(&noted)
                .ok()
                .and_then(|text| text.trim().parse::<i32>().ok());
            if let Some(id) = id {
                break rustix::process::Pid::from_raw(id).expect("an id");
            }
            assert!(Instant::now() < until, "the script noted nothing");
            std::thread::sleep(Duration::from_millis(10));
        };
        drop(tree);
        assert_eq!(child.wait().unwrap().signal(), Some(9));
        assert!(is_gone(second), "the second process is still running");
    }

    #[cfg(unix)]
    #[test]
    fn a_process_left_holding_the_pipe_is_stopped_at_the_deadline() {
        // The first process ends at once and leaves a second one with the
        // output pipe open. Reading to the end of the pipe would wait for it.
        let started = Instant::now();
        let (result, second) = run_sh(
            "sleep 60 & echo $! > \"$0\"",
            Duration::from_secs(1),
            1 << 20,
        );
        assert_eq!(result.unwrap_err(), "timed out after 1 s");
        assert!(is_gone(second), "the second process is still running");
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[cfg(unix)]
    #[test]
    fn a_tool_that_ends_leaves_nothing_running() {
        // The second process does not hold the pipe, so the output is
        // whole when the first ends. It is killed on the way out all the same.
        let (result, second) = run_sh(
            "sleep 60 > /dev/null & echo $! > \"$0\"; echo done",
            Duration::from_secs(30),
            1 << 20,
        );
        assert_eq!(result.unwrap(), b"done\n");
        assert!(is_gone(second), "the second process is still running");
    }

    #[cfg(unix)]
    #[test]
    fn a_process_that_leaves_the_tree_is_reported() {
        // A process that makes a group of its own is out of reach. The
        // pipe it holds shows that it is there.
        let (result, second) = run_sh(
            "perl -e 'setpgrp(0, 0); exec \"sleep\", \"60\"' & echo $! > \"$0\"; wait",
            Duration::from_secs(1),
            1 << 20,
        );
        let _ = rustix::process::kill_process(second, rustix::process::Signal::KILL);
        assert_eq!(
            result.unwrap_err(),
            "timed out after 1 s, and a process it started is still running"
        );
    }

    #[cfg(unix)]
    #[test]
    fn output_past_the_limit_stops_the_tool() {
        let started = Instant::now();
        let (result, second) = run_sh(
            "yes & echo $! > \"$0\"; wait",
            Duration::from_secs(60),
            100_000,
        );
        assert_eq!(result.unwrap_err(), "wrote more than 97.7 KB of output");
        assert!(is_gone(second), "the second process is still running");
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    /// The same against a real one-file bundle: the capa or FLOSS that
    /// `setup` installed. Run it by hand, with the tool and any program
    /// for it to read:
    ///
    /// ```text
    /// SHINGAN_TEST_TOOL=<capa> SHINGAN_TEST_SAMPLE=<program> \
    ///     cargo test -- --ignored a_real_tool
    /// ```
    #[test]
    #[ignore = "needs an installed capa or FLOSS: set SHINGAN_TEST_TOOL and SHINGAN_TEST_SAMPLE"]
    fn a_real_tool_is_killed_with_the_process_it_started() {
        let tool = std::env::var_os("SHINGAN_TEST_TOOL").expect("SHINGAN_TEST_TOOL");
        let sample = std::env::var_os("SHINGAN_TEST_SAMPLE").expect("SHINGAN_TEST_SAMPLE");
        let started = Instant::now();
        let err = run_with_timeout(
            Command::new(tool).arg("-j").arg("--").arg(sample),
            Duration::from_secs(3),
        )
        .unwrap_err();
        // The pipe closed: no process that held it is left.
        assert_eq!(err, "timed out after 3 s");
        assert!(started.elapsed() < Duration::from_secs(6));
    }

    #[cfg(windows)]
    #[test]
    fn no_process_the_tool_started_survives_a_timeout() {
        // `cmd` starts `ping` and waits for it, and `ping` writes to the
        // pipe it inherits. Killing `cmd` alone leaves `ping` holding the
        // pipe open for a minute, which the error would say.
        let started = Instant::now();
        let err = run_with_timeout(
            Command::new("cmd").args(["/c", "ping", "-n", "60", "127.0.0.1"]),
            Duration::from_secs(3),
        )
        .unwrap_err();
        assert_eq!(err, "timed out after 3 s");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[cfg(windows)]
    #[test]
    fn a_tool_that_ends_gives_its_output() {
        let out = run_with_timeout(
            Command::new("cmd").args(["/c", "echo", "done"]),
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&out).trim(), "done");
    }

    #[test]
    fn floss_json_is_read_past_stray_lines() {
        let stdout = br#"floss: error: a line some builds print before the document
{"metadata":{"version":"v3"},"strings":{"static_strings":[{"string":"left out"}],
"x":1}}
{"metadata":{},"strings":{"stack_strings":[{"string":"on the stack"}],"tight_strings":[{"string":"http://decoded.example.test/a"}],"decoded_strings":[{"string":"http://decoded.example.test/a"},{"string":"key"}],"static_strings":[{"string":"left out"}]}}
floss: error: and after it
"#;
        let recovered = floss_recovered(stdout).unwrap();
        assert_eq!(
            recovered,
            Recovered {
                stack: 1,
                tight: 1,
                decoded: 2,
                strings: vec![
                    "http://decoded.example.test/a".into(),
                    "key".into(),
                    "on the stack".into()
                ],
            }
        );
        assert!(floss_recovered(b"ERROR: unsupported format\n").is_err());
        assert!(floss_recovered(b"{\"metadata\":{}}\n").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn floss_is_asked_for_json_without_static_strings() {
        let tmp = crate::testutil::TempDir::new("floss");
        let fake = tmp.path().join("fake-floss");
        // Prints its arguments as the one decoded string.
        std::fs::write(
            &fake,
            "#!/bin/sh\nprintf '{\"strings\":{\"decoded_strings\":[{\"string\":\"%s\"}]}}\\n' \"$1 $2 $3 $4\"\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let got = floss_strings(&fake, Path::new("sample.bin"), Duration::from_secs(10)).unwrap();
        assert_eq!(got.strings, ["-j --no static --"]);
        assert_eq!((got.decoded, got.tight, got.stack), (1, 0, 0));
    }
}
