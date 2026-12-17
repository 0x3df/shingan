//! The scan itself: build the pools for a file, run the rules and the
//! checks its profile enables, and do that for many files in parallel.

use crate::baseline::{self, Baseline};
use crate::clr;
use crate::corpus;
use crate::decode;
use crate::elf;
use crate::embedded;
use crate::external;
use crate::finding::{Artifact, Counts, Out, Skip, Verdict};
use crate::folder;
use crate::formats;
use crate::macho;
use crate::pe;
use crate::rules::RuleSet;
use crate::script;
use crate::severity::Severity;
use crate::strings::Pool;
use crate::util::hex;
use crate::yara;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profile {
    Light,
    Default,
    Extensive,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Light => "light",
            Profile::Default => "default",
            Profile::Extensive => "extensive",
        }
    }
}

impl std::str::FromStr for Profile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "light" => Ok(Profile::Light),
            "default" => Ok(Profile::Default),
            "extensive" => Ok(Profile::Extensive),
            other => Err(format!(
                "bad profile '{other}' (light, default or extensive)"
            )),
        }
    }
}

/// Everything a scan needs that does not change from file to file.
pub struct Context {
    pub profile: Profile,
    pub rules: RuleSet,
    /// False for `--no-checks`: pools and pattern rules only.
    pub checks: bool,
    pub yara: Option<yara::Engine>,
    pub capa: Option<PathBuf>,
    pub capa_rules: Option<PathBuf>,
    pub floss: Option<PathBuf>,
    pub corpus: Option<corpus::Index>,
    /// Files larger than this are listed but not read.
    pub max_size: u64,
    pub tool_timeout: Duration,
    /// True for `--evidence`: every finding keeps what it matched.
    pub evidence: bool,
}

impl Context {
    /// A context with the built-in rules and no optional engines.
    pub fn basic(profile: Profile) -> Self {
        Context {
            profile,
            rules: RuleSet::builtin(),
            checks: true,
            yara: None,
            capa: None,
            capa_rules: None,
            floss: None,
            corpus: None,
            max_size: 256 << 20,
            tool_timeout: external::TOOL_TIMEOUT,
            evidence: false,
        }
    }
}

/// `pe`, `elf`, `macho`, a format [`formats::sniff`] knows, `script`,
/// `text` or `data`.
pub fn kind_of(data: &[u8], extension: &str) -> &'static str {
    if pe::is_pe(data) {
        return "pe";
    }
    match data.get(..4) {
        Some(b"\x7fELF") => return "elf",
        Some([0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe]) => return "macho",
        // Fat Mach-O shares its magic with Java classes; a small arch count tells them apart.
        Some([0xca, 0xfe, 0xba, 0xbe])
            if data
                .get(4..8)
                .is_some_and(|n| n[..3] == [0, 0, 0] && n[3] < 20) =>
        {
            return "macho";
        }
        _ => {}
    }
    if let Some(kind) = formats::sniff(data) {
        return kind;
    }
    if script::is_text(data) {
        if script::script_kind(extension) == "text" {
            "text"
        } else {
            "script"
        }
    } else {
        "data"
    }
}

fn empty_artifact(path: &Path) -> Artifact {
    Artifact {
        path: path.to_string_lossy().into_owned(),
        sha256: String::new(),
        size: 0,
        kind: String::new(),
        imphash: None,
        verdict: Verdict::Clear,
        at_or_above_threshold: 0,
        in_baseline: false,
        new_since_baseline: 0,
        resolved_since_baseline: 0,
        counts: Counts::default(),
        pool_strings: 0,
        rules: Default::default(),
        findings: Vec::new(),
        skipped: Vec::new(),
        elapsed_ms: 0,
        ties: Default::default(),
    }
}

/// Scan one file's bytes. The verdict fields are left for [`baseline::judge`].
pub fn scan_bytes(
    ctx: &Context,
    path: &Path,
    data: &[u8],
    scanner: Option<&mut yara_x::Scanner>,
) -> Artifact {
    let started = Instant::now();
    let mut artifact = empty_artifact(path);
    artifact.size = data.len() as u64;
    artifact.sha256 = hex(&Sha256::digest(data));
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let kind = kind_of(data, &extension);
    artifact.kind = kind.to_string();
    let is_pe = kind == "pe";
    let mut out = Out::default();

    let mut pool = if ctx.evidence {
        Pool::tracked(data)
    } else {
        Pool::from_bytes(data)
    };
    if ctx.profile >= Profile::Default {
        for found in decode::decode_pools(data) {
            pool.decoded(&found.how.words(), found.offset, found.len);
            pool.push(&found.text);
        }
    }
    // Formats that carry other content add what they hide to the pool
    // before the rules run.
    if formats::sniff(data) == Some(kind) {
        let mut found = Out::default();
        let checked = catch_unwind(AssertUnwindSafe(|| {
            let mut cx = formats::Cx::new(&mut pool, &mut found, ctx.profile >= Profile::Default);
            formats::check(kind, data, &extension.to_ascii_lowercase(), &mut cx);
        }));
        if checked.is_err() {
            found.findings.clear();
            found.skip(
                "formats",
                "the format check failed on this file; its other results stand",
            );
        }
        if ctx.checks {
            out.findings.append(&mut found.findings);
        }
        out.skipped.append(&mut found.skipped);
    }
    if ctx.profile >= Profile::Extensive
        && is_pe
        && let Some(floss) = &ctx.floss
    {
        match external::floss_strings(floss, path, ctx.tool_timeout) {
            Ok(recovered) => {
                pool.derived("FLOSS, which rebuilds strings the program hides");
                recovered.strings.iter().for_each(|s| pool.push(s));
                if !recovered.strings.is_empty() {
                    out.add(
                        Severity::Info,
                        "floss",
                        "floss",
                        format!(
                            "FLOSS rebuilt {} strings the program hides until it runs \
                             ({} decoded, {} tight, {} stack); the pattern rules ran over them",
                            recovered.strings.len(),
                            recovered.decoded,
                            recovered.tight,
                            recovered.stack
                        ),
                    );
                    out.measured(format!(
                        "{} strings kept of those FLOSS gave, {} at most",
                        recovered.strings.len(),
                        external::FLOSS_MAX_STRINGS
                    ));
                    out.field(
                        "the output of the FLOSS tool for this file. FLOSS runs the \
                         program's code in an emulator to rebuild these strings, so they \
                         have no offset in the file",
                    );
                }
            }
            Err(err) => out.skip("floss", format!("floss {err}")),
        }
    }
    artifact.pool_strings = pool.len() as u64;
    let (mut findings, stats) = if ctx.evidence {
        ctx.rules.apply_with_evidence(&pool, data)
    } else {
        ctx.rules.apply(&pool)
    };
    drop(pool);
    artifact.rules = stats;

    if ctx.checks {
        // The parsers are written not to panic on hostile input; if one
        // does anyway, the file still gets a report.
        let checked = catch_unwind(AssertUnwindSafe(|| {
            let mut imphash = None;
            if is_pe {
                if let Some(facts) = pe::check(data, ctx.profile >= Profile::Default, &mut out) {
                    imphash = facts.imphash;
                }
                pe::check_resources(data, &file_name, &mut out);
            }
            match kind {
                "elf" => elf::check(data, &mut out),
                "macho" => macho::check(data, &mut out),
                _ => {}
            }
            embedded::check_nested_pe(data, &mut out);
            // A file reported as one opaque block needs no entropy map.
            let opaque = kind == "data" && embedded::check_opaque(data, &mut out);
            embedded::check_embedded(
                data,
                opaque || matches!(kind, "zip" | "ooxml" | "pdf" | "gzip"),
                &mut out,
            );
            if matches!(kind, "text" | "script") {
                clr::check(data, &mut out);
            }
            if ctx.profile >= Profile::Default {
                if !is_pe {
                    script::check(data, &extension, &mut out);
                }
                if let (Some(engine), Some(scanner)) = (&ctx.yara, scanner) {
                    yara::scan(engine, scanner, data, path, ctx.evidence, &mut out);
                }
            }
            if ctx.profile >= Profile::Extensive {
                if let Some(capa) = ctx.capa.as_ref().filter(|_| is_pe || kind == "elf") {
                    external::run_capa(
                        capa,
                        ctx.capa_rules.as_deref(),
                        path,
                        ctx.tool_timeout,
                        &mut out,
                    );
                }
                if let Some(index) = ctx.corpus.as_ref().filter(|_| is_pe) {
                    corpus::check(index, data, path, &mut out);
                }
            }
            imphash
        }));
        match checked {
            Ok(imphash) => artifact.imphash = imphash,
            Err(_) => out.skip(
                "checks",
                "a structural check failed on this file; its other results stand",
            ),
        }
    }

    findings.append(&mut out.findings);
    for f in &mut findings {
        match &mut f.evidence {
            Some(evidence) if ctx.evidence => evidence.fill(data),
            _ => f.evidence = None,
        }
    }
    // Most severe first; within a severity, rules before checks, in order.
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for f in &findings {
        artifact.counts.add(f.severity);
    }
    artifact.findings = findings;
    artifact.skipped = out.skipped;
    artifact.ties = out.ties;
    artifact.elapsed_ms = started.elapsed().as_millis() as u64;
    artifact
}

/// The `check` of the skip note on a file over the size limit.
pub const SKIP_SIZE: &str = "size";
/// The `check` of the skip note on a file that could not be read.
pub const SKIP_READ: &str = "read";
/// The `check` of the skip note on a file whose scan failed as a whole.
pub const SKIP_SCAN: &str = "scan";

/// Read and scan one file. A file that is not read, or whose scan fails,
/// comes back with the verdict `UNREAD` and a skip note that says why.
pub fn scan_path(ctx: &Context, path: &Path, scanner: Option<&mut yara_x::Scanner>) -> Artifact {
    let unread = |check: &str, size: u64, reason: String| {
        let mut a = empty_artifact(path);
        a.verdict = Verdict::Unread;
        a.size = size;
        a.skipped.push(Skip::new(check, reason));
        a
    };
    let too_large = |size: u64| {
        unread(
            SKIP_SIZE,
            size,
            format!(
                "{} is larger than the {} limit (--max-size)",
                crate::util::human_size(size),
                crate::util::human_size(ctx.max_size)
            ),
        )
    };
    let declared = match std::fs::metadata(path) {
        Ok(meta) if meta.len() > ctx.max_size => return too_large(meta.len()),
        Ok(meta) => meta.len(),
        Err(err) => return unread(SKIP_READ, 0, format!("cannot stat: {err}")),
    };
    // The limit holds for the bytes read, not for the size measured a
    // moment before: a file that is still being written is cut off there.
    let mut data = Vec::with_capacity(declared as usize);
    let read = std::fs::File::open(path).and_then(|file| {
        file.take(ctx.max_size.saturating_add(1))
            .read_to_end(&mut data)
    });
    if let Err(err) = read {
        return unread(SKIP_READ, declared, format!("cannot read: {err}"));
    }
    if data.len() as u64 > ctx.max_size {
        return too_large(data.len() as u64);
    }
    // The checks contain their own failures. This contains one anywhere
    // else in the scan of a file, so the rest of the run still reports.
    match catch_unwind(AssertUnwindSafe(|| scan_bytes(ctx, path, &data, scanner))) {
        Ok(artifact) => artifact,
        Err(_) => unread(
            SKIP_SCAN,
            data.len() as u64,
            "the scan failed on this file, so nothing is known about it; \
             please report the file's type and size"
                .to_string(),
        ),
    }
}

/// Expand files and directories into a sorted list of files. Returns the
/// list and the arguments that were neither.
pub fn resolve_inputs(args: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut missing = Vec::new();
    for arg in args {
        if arg.is_dir() {
            files.extend(
                WalkDir::new(arg)
                    .follow_links(false)
                    .sort_by_file_name()
                    .into_iter()
                    .filter_entry(|e| e.file_name() != ".git")
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_file())
                    .map(|e| e.into_path()),
            );
        } else if arg.is_file() {
            files.push(arg.clone());
        } else {
            missing.push(arg.clone());
        }
    }
    (files, missing)
}

/// How to treat what the baseline already knows.
pub struct Judging<'a> {
    pub threshold: Severity,
    pub baseline: Option<&'a Baseline>,
    /// Leave out files whose content hash is already in the baseline.
    pub new_only: bool,
}

/// What a run of [`scan_all`] gives back.
pub struct Scanned {
    pub artifacts: Vec<Artifact>,
    /// Files left out by `new_only`.
    pub unchanged: usize,
    /// Folders with more than [`folder::MAX_FILES`] files: their files were
    /// not read together.
    pub large_folders: usize,
}

/// Scan `paths` on `jobs` threads. `on_done` sees each judged artifact in
/// input order, as soon as it, all earlier ones and every file of its
/// folder are finished: the files of one folder are read together before
/// any of them is judged.
pub fn scan_all(
    ctx: &Context,
    paths: &[PathBuf],
    jobs: usize,
    judging: &Judging,
    mut on_done: impl FnMut(&Artifact),
) -> Scanned {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs.max(1))
        .build()
        .expect("thread pool");
    let (tx, rx) = mpsc::channel::<(usize, Artifact)>();
    let mut done: Vec<Artifact> = Vec::with_capacity(paths.len());
    let mut unchanged = 0usize;

    // The files of each folder, by their place in `paths`. A folder of one
    // file has nothing beside it; a very large one is not held back.
    let mut folders: HashMap<Option<&Path>, Vec<usize>> = HashMap::new();
    for (i, path) in paths.iter().enumerate() {
        folders.entry(path.parent()).or_default().push(i);
    }
    let large_folders = folders
        .values()
        .filter(|files| files.len() > folder::MAX_FILES)
        .count();
    folders.retain(|_, files| (2..=folder::MAX_FILES).contains(&files.len()));

    // Largest files first, one task each: the run then ends when the work
    // does, not when a large file that was started last does. Reports still
    // come out in input order.
    let mut order: Vec<(u64, usize)> = paths
        .iter()
        .enumerate()
        .map(|(i, path)| (std::fs::metadata(path).map_or(0, |m| m.len()), i))
        .collect();
    order.sort_unstable_by_key(|&(size, i)| (std::cmp::Reverse(size), i));

    std::thread::scope(|scope| {
        scope.spawn(move || {
            pool.install(|| {
                order.par_iter().with_max_len(1).for_each_init(
                    || (tx.clone(), ctx.yara.as_ref().map(|e| e.scanner())),
                    |(tx, scanner), &(_, i)| {
                        let artifact = scan_path(ctx, &paths[i], scanner.as_mut());
                        if artifact.skipped.iter().any(|s| s.check == SKIP_SCAN) {
                            // The scanner may have been left half-way
                            // through a file: start the next with a new one.
                            *scanner = ctx.yara.as_ref().map(|e| e.scanner());
                        }
                        let _ = tx.send((i, artifact));
                    },
                );
            });
        });

        let mut waiting: BTreeMap<usize, Artifact> = BTreeMap::new();
        let mut next = 0usize;
        for (i, artifact) in rx {
            waiting.insert(i, artifact);
            while waiting.contains_key(&next) {
                // The first file of a folder waits for the rest of it; then
                // they are read together, once.
                if let Some(files) = folders.get(&paths[next].parent()) {
                    if !files.iter().all(|file| waiting.contains_key(file)) {
                        break;
                    }
                    let mut together: Vec<Artifact> = files
                        .iter()
                        .filter_map(|file| waiting.remove(file))
                        .collect();
                    folder::check(&mut together);
                    waiting.extend(files.iter().copied().zip(together));
                    folders.remove(&paths[next].parent());
                }
                let Some(mut artifact) = waiting.remove(&next) else {
                    break;
                };
                next += 1;
                if judging.new_only
                    && judging
                        .baseline
                        .is_some_and(|b| b.has_sha256(&artifact.sha256))
                {
                    unchanged += 1;
                    continue;
                }
                baseline::judge(&mut artifact, judging.threshold, judging.baseline);
                on_done(&artifact);
                done.push(artifact);
            }
        }
    });
    Scanned {
        artifacts: done,
        unchanged,
        large_folders,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(kind_of(b"\x7fELF\x02\x01\x01", ""), "elf");
        assert_eq!(kind_of(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1], ""), "macho");
        assert_eq!(kind_of(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2], ""), "macho");
        assert_eq!(
            kind_of(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34], "class"),
            "data"
        );
        assert_eq!(kind_of(b"Write-Host hello\n", "ps1"), "script");
        assert_eq!(kind_of(b"plain notes\n", "txt"), "text");
        assert_eq!(kind_of(&[0u8, 1, 2, 3, 250, 251, 252], "bin"), "data");
        assert_eq!(
            kind_of(&crate::testutil::PeBuilder::default().build(), "exe"),
            "pe"
        );
    }

    #[test]
    fn a_file_that_is_not_read_is_unread_and_says_why() {
        let tmp = crate::testutil::TempDir::new("scan-unread");
        let mut ctx = Context::basic(Profile::Light);
        ctx.max_size = 8;
        let small = tmp.path().join("small.txt");
        std::fs::write(&small, b"12345678").unwrap();
        let read = scan_path(&ctx, &small, None);
        assert_eq!((read.verdict, read.size), (Verdict::Clear, 8));
        assert!(!read.sha256.is_empty() && read.skipped.is_empty());

        let large = tmp.path().join("large.txt");
        std::fs::write(&large, b"123456789").unwrap();
        let unread = scan_path(&ctx, &large, None);
        assert_eq!((unread.verdict, unread.size), (Verdict::Unread, 9));
        assert_eq!(unread.skipped[0].check, SKIP_SIZE);
        assert!(unread.sha256.is_empty() && unread.findings.is_empty());

        let absent = scan_path(&ctx, &tmp.path().join("absent"), None);
        assert_eq!(absent.verdict, Verdict::Unread);
        assert_eq!(absent.skipped[0].check, SKIP_READ);

        // The verdict survives the judging that sets it for other files.
        let mut judged = unread.clone();
        baseline::judge(&mut judged, Severity::Info, None);
        assert_eq!(judged.verdict, Verdict::Unread);
    }

    #[test]
    fn profiles_order_and_parse() {
        assert!(Profile::Light < Profile::Default && Profile::Default < Profile::Extensive);
        assert_eq!("extensive".parse::<Profile>().unwrap(), Profile::Extensive);
        assert!("fast".parse::<Profile>().is_err());
    }
}
