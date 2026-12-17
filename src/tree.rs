//! A started program together with everything it starts.
//!
//! capa and FLOSS ship as one-file bundles: the program that is started
//! unpacks itself and starts a second process, which does the work. Killing
//! the first leaves the second running, and holding the pipe its output goes
//! to. So a tool is started as the first process of a tree of its own (a
//! process group on Unix, a job object on Windows), and it is the tree that
//! is killed.
//!
//! A process that leaves the tree on purpose is not reached: on Unix one
//! that starts a session or a group of its own. Neither tool does.
//!
//! A group of its own has a cost on Unix. Ctrl-C goes to the terminal's
//! foreground group, and the tool is no longer in it: the signal reaches
//! shingan alone, which would end and leave the tool at work with no
//! parent. So the groups that are running are kept in a list, and a thread
//! waits for the signals that end a program (interrupt, terminate, hangup),
//! kills every group in the list, and then lets the signal end shingan as
//! it would have. On Windows the job is closed when shingan ends, however
//! it ends, and that kills what is in it.

use std::io;
use std::process::{Child, Command};

/// The processes a started program and its descendants make up.
pub struct Tree(imp::Tree);

/// Start `command` as the first process of a new tree.
pub fn spawn(command: &mut Command) -> io::Result<(Child, Tree)> {
    imp::spawn(command).map(|(child, tree)| (child, Tree(tree)))
}

impl Tree {
    /// Whether the first process has ended. What it started may still run.
    pub fn first_has_ended(&self, child: &mut Child) -> io::Result<bool> {
        self.0.first_has_ended(child)
    }

    /// Kill every process of the tree, and collect the first.
    pub fn kill(self, child: &mut Child) {
        self.0.kill(child);
    }
}

#[cfg(unix)]
mod imp {
    use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;
    use signal_hook::low_level::emulate_default_handler;
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};
    use std::sync::{Mutex, MutexGuard, Once, PoisonError, mpsc};

    /// The groups that are running. A group is in the list from before its
    /// first process can start anything until it has been killed, and it
    /// is killed before its first process is collected: so an id in the
    /// list is never one that another program has come to own.
    static LIVE: Mutex<Vec<Pid>> = Mutex::new(Vec::new());

    fn live() -> MutexGuard<'static, Vec<Pid>> {
        LIVE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub struct Tree {
        group: Pid,
        /// Killed, and out of the list.
        ended: bool,
    }

    pub fn spawn(command: &mut Command) -> io::Result<(Child, Tree)> {
        watch_signals();
        // The list is held from before the start until the group is in it.
        // A signal that arrives in between waits for the list, and then
        // finds the group there.
        let mut live = live();
        // Group 0: a new group, whose id is the child's own.
        let child = command.process_group(0).spawn()?;
        let group = Pid::from_child(&child);
        live.push(group);
        Ok((
            child,
            Tree {
                group,
                ended: false,
            },
        ))
    }

    impl Tree {
        pub fn first_has_ended(&self, _child: &mut Child) -> io::Result<bool> {
            // Looked at, not collected. Until the first process is
            // collected its id stays taken, and the group's id with it, so
            // `kill` cannot reach a group some other program has come to own.
            Ok(self.first()?.is_some())
        }

        fn first(&self) -> rustix::io::Result<Option<rustix::process::WaitIdStatus>> {
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            waitid(WaitId::Pid(self.group), options)
        }

        pub fn kill(mut self, child: &mut Child) {
            self.end();
            let _ = child.wait();
        }

        /// Take the group off the list and kill it, as one step: the thread
        /// that waits for signals sees it either listed and alive, or not
        /// at all.
        fn end(&mut self) {
            if self.ended {
                return;
            }
            self.ended = true;
            let mut live = live();
            live.retain(|group| *group != self.group);
            // No such group is the one error to expect: all of it has ended.
            let _ = kill_process_group(self.group, Signal::KILL);
        }
    }

    impl Drop for Tree {
        /// A tree let go of without `kill`, as a panic between the start
        /// and the kill would do, is killed here.
        fn drop(&mut self) {
            if self.ended {
                return;
            }
            if self.first().is_ok() {
                self.end();
            } else {
                // The first process has been collected by other means, so
                // the id may be another program's by now. Off the list,
                // and no signal.
                self.ended = true;
                live().retain(|group| *group != self.group);
            }
        }
    }

    /// Whether the signal is ignored, as `nohup` leaves a hangup and a
    /// shell leaves an interrupt for a command it runs in the background.
    fn ignored(signal: i32) -> bool {
        // SAFETY: with no new action the call changes nothing and writes
        // the present one to `old`, which is zeroed, as the C structure may
        // be, and lives through the call.
        unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(signal, std::ptr::null(), &raw mut old) == 0
                && old.sa_sigaction == libc::SIG_IGN
        }
    }

    /// Start, once, the thread that kills the running groups when a signal
    /// is about to end shingan. A signal that is ignored stays ignored.
    fn watch_signals() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let wanted: Vec<i32> = [SIGINT, SIGTERM, SIGHUP]
                .into_iter()
                .filter(|signal| !ignored(*signal))
                .collect();
            if wanted.is_empty() {
                return;
            }
            // The signals are taken over inside the thread: if the thread
            // cannot be started they are left as they were, and still end
            // shingan.
            let (ready, taken) = mpsc::channel();
            let thread = std::thread::Builder::new()
                .name("signals".into())
                .spawn(move || {
                    let signals = Signals::new(&wanted);
                    let _ = ready.send(());
                    let Ok(mut signals) = signals else { return };
                    let Some(signal) = signals.forever().next() else {
                        return;
                    };
                    // Held to the end: no group is started or collected
                    // from here on.
                    let live = live();
                    for group in live.iter() {
                        let _ = kill_process_group(*group, Signal::KILL);
                    }
                    // End as the signal would have ended shingan, so that
                    // a shell sees an interrupted command and stops its
                    // loop or script.
                    let _ = emulate_default_handler(signal);
                    std::process::exit(128 + signal);
                });
            if thread.is_ok() {
                // Not before the signals are taken over is a tool started.
                let _ = taken.recv();
            }
        });
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::{ChildExt, CommandExt};
    use std::process::{Child, Command};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{CREATE_SUSPENDED, ResumeThread};

    pub struct Tree {
        /// The job the tree runs in. Closing it kills what is left of the
        /// tree, so nothing outlives this value. `None` when Windows would
        /// not make one: then only the first process can be killed.
        job: Option<OwnedHandle>,
    }

    /// A job that kills its processes when its last handle is closed.
    fn new_job() -> Option<OwnedHandle> {
        // SAFETY: both arguments may be null: default security, no name.
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a handle the call above made, and nothing else
        // owns it.
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the pointer and the length describe `limits`, which
        // lives through the call.
        let set = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        (set != 0).then_some(job)
    }

    pub fn spawn(command: &mut Command) -> io::Result<(Child, Tree)> {
        let job = new_job();
        // Started suspended: it is in the job before it can start anything.
        let child = command.creation_flags(CREATE_SUSPENDED).spawn()?;
        let job = job.filter(|job| {
            // SAFETY: both handles are open, and owned by `job` and `child`.
            unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) != 0 }
        });
        // SAFETY: the handle is the child's main thread, open while `child`
        // lives.
        unsafe { ResumeThread(child.main_thread_handle().as_raw_handle()) };
        Ok((child, Tree { job }))
    }

    impl Tree {
        pub fn first_has_ended(&self, child: &mut Child) -> io::Result<bool> {
            // An open handle keeps the process id from being used again.
            Ok(child.try_wait()?.is_some())
        }

        pub fn kill(self, child: &mut Child) {
            if let Some(job) = &self.job {
                // SAFETY: the handle is open and owned by `job`.
                unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
