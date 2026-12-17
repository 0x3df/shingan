//! Ctrl-C while a tool is at work.
//!
//! A tool runs in a process group of its own, so that a timeout can kill
//! everything it started. The terminal sends Ctrl-C to its foreground
//! group, and the tool is not in it: only shingan gets the signal. These
//! tests are the terminal. They run the real program with a stand-in for
//! capa on `PATH`, signal shingan's group, and look by process id for
//! anything left.
#![cfg(unix)]

use rustix::process::{Pid, Signal, kill_process_group, test_kill_process};
use shingan::testutil::{ElfBuilder, TempDir};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// As a one-file bundle does: the first process starts a second, which does
/// the work, and waits for it. It notes both process ids, whole or not at
/// all.
const STAND_IN: &str = "#!/bin/sh\n\
    sleep 120 &\n\
    echo \"$$ $!\" > \"$SHINGAN_TEST_PIDS.part\"\n\
    mv \"$SHINGAN_TEST_PIDS.part\" \"$SHINGAN_TEST_PIDS\"\n\
    wait\n";

/// A scan that starts the stand-in, in a process group of its own as a
/// shell would start it, and the two processes the stand-in is made of.
struct Scan {
    shingan: Child,
    tool: Pid,
    worker: Pid,
    _tmp: TempDir,
}

/// Start `shingan scan -p extensive` on a small ELF program. `wrapper` is
/// a shell line to run in front of it, ending in `exec "$@"`.
fn scan(tag: &str, wrapper: Option<&str>) -> Scan {
    let tmp = TempDir::new(tag);
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let capa = bin.join("capa");
    std::fs::write(&capa, STAND_IN).unwrap();
    std::fs::set_permissions(&capa, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sample = tmp.path().join("tool");
    std::fs::write(&sample, ElfBuilder::default().build()).unwrap();
    let pids = tmp.path().join("pids");

    let program = env!("CARGO_BIN_EXE_shingan");
    let mut command = match wrapper {
        Some(line) => {
            let mut sh = Command::new("/bin/sh");
            sh.args(["-c", line, "sh", program]);
            sh
        }
        None => Command::new(program),
    };
    let mut shingan = command
        .args(["scan", "-p", "extensive", "--no-yara"])
        .arg(&sample)
        // A private, empty cache: the stand-in on PATH is the only capa.
        .env("SHINGAN_CACHE", tmp.path().join("cache"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("SHINGAN_TEST_PIDS", &pids)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("start shingan");

    let (tool, worker) = match noted(&pids, &mut shingan) {
        Some(ids) => ids,
        None => {
            let _ = shingan.kill();
            let _ = shingan.wait();
            panic!("the stand-in for capa was not started");
        }
    };
    Scan {
        shingan,
        tool,
        worker,
        _tmp: tmp,
    }
}

/// The two ids the stand-in notes once it has started its worker.
fn noted(pids: &Path, shingan: &mut Child) -> Option<(Pid, Pid)> {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if let Ok(text) = std::fs::read_to_string(pids) {
            let mut ids = text
                .split_whitespace()
                .map(|id| Pid::from_raw(id.parse().expect("a process id")).expect("an id"));
            return Some((ids.next()?, ids.next()?));
        }
        if shingan.try_wait().ok()?.is_some() {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

impl Scan {
    /// What the terminal does: the signal goes to shingan's group.
    fn signal(&self, signal: Signal) {
        kill_process_group(Pid::from_child(&self.shingan), signal).expect("signal the group");
    }

    /// How shingan ended, if it did within ten seconds.
    fn ended(&mut self) -> Option<ExitStatus> {
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            if let Some(status) = self.shingan.try_wait().expect("wait for shingan") {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Scan {
    /// Whatever a failed test left behind.
    fn drop(&mut self) {
        let _ = self.shingan.kill();
        let _ = self.shingan.wait();
        for pid in [self.tool, self.worker] {
            if !is_gone(pid, Duration::ZERO) {
                let _ = rustix::process::kill_process(pid, Signal::KILL);
            }
        }
    }
}

/// Whether a process is gone, looking for up to `patience`. A killed process
/// is there until its parent has collected it; one that is only waiting to
/// be collected counts as gone.
fn is_gone(pid: Pid, patience: Duration) -> bool {
    let until = Instant::now() + patience;
    loop {
        if test_kill_process(pid).is_err() || is_zombie(pid) {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn is_zombie(pid: Pid) -> bool {
    Command::new("ps")
        .args(["-o", "stat=", "-p"])
        .arg(pid.as_raw_nonzero().to_string())
        .output()
        .is_ok_and(|ps| String::from_utf8_lossy(&ps.stdout).trim().starts_with('Z'))
}

/// Send `signal` during a scan: shingan ends by that signal, as a program
/// without a handler does, and nothing the tool started is left.
fn a_signal_ends_the_tool_too(tag: &str, signal: Signal) {
    let mut scan = scan(tag, None);
    scan.signal(signal);
    let status = scan.ended().expect("shingan did not end");
    assert_eq!(
        status.signal(),
        Some(signal.as_raw()),
        "shingan ended otherwise: {status:?}"
    );
    let patience = Duration::from_secs(5);
    assert!(
        is_gone(scan.tool, patience),
        "the tool's first process is still running"
    );
    assert!(
        is_gone(scan.worker, patience),
        "the process the tool started is still running"
    );
}

#[test]
fn ctrl_c_leaves_no_tool_running() {
    a_signal_ends_the_tool_too("sigint", Signal::INT);
}

#[test]
fn a_request_to_end_leaves_no_tool_running() {
    a_signal_ends_the_tool_too("sigterm", Signal::TERM);
}

#[test]
fn a_hangup_leaves_no_tool_running() {
    a_signal_ends_the_tool_too("sighup", Signal::HUP);
}

#[test]
fn a_signal_that_is_ignored_stays_ignored() {
    // As under `nohup`: the hangup is ignored before shingan starts, and a
    // scan goes on through one. The tool goes on with it.
    let mut scan = scan("nohup", Some("trap '' HUP; exec \"$@\""));
    scan.signal(Signal::HUP);
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        scan.shingan.try_wait().unwrap().is_none(),
        "a hangup ended shingan though it was ignored"
    );
    assert!(!is_gone(scan.tool, Duration::ZERO), "the tool was killed");
    assert!(
        !is_gone(scan.worker, Duration::ZERO),
        "the tool's worker was killed"
    );

    // A signal that is not ignored still ends all of it.
    scan.signal(Signal::INT);
    let status = scan.ended().expect("shingan did not end");
    assert_eq!(status.signal(), Some(Signal::INT.as_raw()));
    let patience = Duration::from_secs(5);
    assert!(is_gone(scan.tool, patience) && is_gone(scan.worker, patience));
}
