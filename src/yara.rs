//! YARA scanning with `yara-x`.
//!
//! Rule files are compiled once, each in its own namespace so identifiers
//! from different packs cannot collide. A file that does not compile is
//! skipped and counted, not fatal. The compiled set is serialized into the
//! cache directory and reused until a rule file changes.
//!
//! The cached set holds the rules' compiled machine code, so loading it is
//! quick and nothing is compiled again. Loading it also means running that
//! code. On Unix a cached set is therefore used only when the file and its
//! directory belong to the current user and no one else can write them;
//! otherwise the rules are compiled again from their source.

use crate::evidence::{Evidence, KEPT, Match};
use crate::finding::Out;
use crate::severity::Severity;
use crate::util::hex;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;
use walkdir::WalkDir;
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

const CHECK: &str = "yara";
/// Matches listed per file before the rest are summarised.
const SHOWN: usize = 15;
const SCAN_TIMEOUT: Duration = Duration::from_secs(60);
/// External variables some public packs expect the scanner to define.
/// Suffix on the namespace of a context rule file.
const CONTEXT_MARK: &str = " [context]";
const GLOBALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];

/// A directory of rule files and the label its rules are reported under.
#[derive(Clone, Debug)]
pub struct RuleRoot {
    pub label: String,
    pub dir: PathBuf,
    /// Sub-directories to read; empty means the whole tree.
    pub include: Vec<String>,
    /// Path fragments (forward slashes) that exclude a file.
    pub exclude: Vec<String>,
    /// Path fragments of rule sets that describe a file (crypto constants,
    /// capabilities, packer names) instead of detecting a threat. Their
    /// matches are reported at LOW.
    pub context: Vec<String>,
}

impl RuleRoot {
    pub fn whole(label: &str, dir: &Path) -> Self {
        RuleRoot {
            label: label.to_string(),
            dir: dir.to_path_buf(),
            include: Vec::new(),
            exclude: Vec::new(),
            context: Vec::new(),
        }
    }
}

struct RuleFile {
    namespace: String,
    path: PathBuf,
    size: u64,
    mtime: u64,
}

fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
}

fn collect(roots: &[RuleRoot]) -> Vec<RuleFile> {
    let mut files = Vec::new();
    for root in roots {
        let starts: Vec<PathBuf> = if root.include.is_empty() {
            vec![root.dir.clone()]
        } else {
            root.include.iter().map(|sub| root.dir.join(sub)).collect()
        };
        for start in starts {
            for entry in WalkDir::new(&start)
                .follow_links(false)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|e| e.file_name() != ".git")
                .filter_map(Result::ok)
            {
                let path = entry.path();
                if !entry.file_type().is_file() || !is_rule_file(path) {
                    continue;
                }
                let rel = path
                    .strip_prefix(&root.dir)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                // Index files only `include` the others; reading both would
                // define every rule twice.
                let name = rel.rsplit('/').next().unwrap_or(&rel).to_ascii_lowercase();
                if name.starts_with("index") || name.ends_with("_index.yar") {
                    continue;
                }
                if root.exclude.iter().any(|x| rel.contains(x.as_str())) {
                    continue;
                }
                let meta = entry.metadata().ok();
                let context = root.context.iter().any(|x| rel.contains(x.as_str()));
                files.push(RuleFile {
                    // The marker travels in the namespace, so it survives the cache.
                    namespace: format!(
                        "{}/{}{}",
                        root.label,
                        rel,
                        if context { CONTEXT_MARK } else { "" }
                    ),
                    path: path.to_path_buf(),
                    size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    mtime: meta
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                });
            }
        }
    }
    files
}

fn cache_key(files: &[RuleFile]) -> String {
    let mut h = Sha256::new();
    h.update(concat!("shingan ", env!("CARGO_PKG_VERSION"), " yara-cache-2\n").as_bytes());
    // The cached set holds machine code for one platform.
    h.update(format!("{} {}\n", std::env::consts::ARCH, std::env::consts::OS).as_bytes());
    for f in files {
        h.update(f.namespace.as_bytes());
        h.update(format!("\0{}\0{}\n", f.size, f.mtime).as_bytes());
    }
    hex(&h.finalize()[..12])
}

/// True when no other user could have written the cached set: the file and
/// its directory belong to the current user and neither is writable by
/// group or others.
#[cfg(unix)]
fn private_to_user(file: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let me = rustix::process::geteuid().as_raw();
    let mine =
        |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.uid() == me && m.mode() & 0o022 == 0);
    mine(file) && file.parent().is_some_and(mine)
}

/// Not checked on Windows: the cache is under the user's profile, whose
/// permissions keep other users out. The README says so.
#[cfg(not(unix))]
fn private_to_user(_file: &Path) -> bool {
    true
}

/// Make a path readable and writable by its owner only, whatever the umask.
#[cfg(unix)]
fn make_private(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn make_private(_path: &Path, _mode: u32) {}

pub struct Engine {
    rules: Rules,
    pub rule_count: usize,
    pub files: usize,
    /// Rule files that did not compile and were left out.
    pub failed_files: usize,
    pub from_cache: bool,
}

impl Engine {
    /// Compile every rule file under `roots`, or reuse the cached build.
    /// Returns `Ok(None)` when there are no rule files at all.
    pub fn load(
        roots: &[RuleRoot],
        cache_dir: Option<&Path>,
        mut note: impl FnMut(&str),
    ) -> Result<Option<Engine>, String> {
        let files = collect(roots);
        if files.is_empty() {
            return Ok(None);
        }
        let cache_file = cache_dir.map(|d| d.join(format!("rules-{}.bin", cache_key(&files))));
        // Trailer: failed-file count as 4 little-endian bytes.
        if let Some(path) = &cache_file
            && path.is_file()
            && !private_to_user(path)
        {
            note(&format!(
                "not using the compiled YARA rules in {}: another user could have written that file or its directory",
                path.display()
            ));
        } else if let Some(path) = &cache_file
            && let Ok(bytes) = std::fs::read(path)
            && let Some((body, tail)) = bytes.split_last_chunk::<4>()
            && let Ok(rules) = Rules::deserialize(body)
        {
            return Ok(Some(Engine {
                rule_count: rules.iter().len(),
                rules,
                files: files.len(),
                failed_files: u32::from_le_bytes(*tail) as usize,
                from_cache: true,
            }));
        }

        note(&format!(
            "compiling {} YARA rule files (cached for later runs)",
            files.len()
        ));
        let mut compiler = Compiler::new();
        compiler
            .enable_includes(false)
            .relaxed_re_syntax(true)
            .switch_all_warnings(false);
        for global in GLOBALS {
            compiler
                .define_global(global, "")
                .map_err(|e| format!("cannot define YARA global '{global}': {e}"))?;
        }
        let mut failed = 0usize;
        for file in &files {
            let Ok(bytes) = std::fs::read(&file.path) else {
                failed += 1;
                continue;
            };
            compiler.new_namespace(&file.namespace);
            let source = SourceCode::from(bytes.as_slice()).with_origin(file.namespace.as_str());
            if compiler.add_source(source).is_err() {
                failed += 1;
            }
        }
        let rules = compiler.build();
        let engine = Engine {
            rule_count: rules.iter().len(),
            rules,
            files: files.len(),
            failed_files: failed,
            from_cache: false,
        };
        if let (Some(path), Some(dir)) = (&cache_file, cache_dir)
            && let Ok(mut bytes) = engine.rules.serialize()
        {
            bytes.extend_from_slice(&(failed as u32).to_le_bytes());
            // The directory is shingan's own: close it to other users. This
            // fails, and the next load compiles again, when it is not ours.
            let _ = std::fs::create_dir_all(dir);
            make_private(dir, 0o700);
            // Drop builds of older rule sets, then write this one atomically.
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.filter_map(Result::ok) {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if name.starts_with("rules-") && name.ends_with(".bin") {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                make_private(&tmp, 0o600);
                let _ = std::fs::rename(&tmp, path);
            }
        }
        Ok(Some(engine))
    }

    pub fn scanner(&self) -> Scanner<'_> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(SCAN_TIMEOUT);
        scanner
    }
}

/// Severity of a match: a rule's own `score` (0 to 100, the convention of
/// several public packs) when it has one; LOW for a context rule set; HIGH
/// otherwise.
fn severity_of(score: Option<i64>, context: bool) -> Severity {
    match score {
        Some(s) if s >= 75 => Severity::High,
        Some(s) if s >= 50 => Severity::Med,
        Some(_) => Severity::Low,
        None if context => Severity::Low,
        None => Severity::High,
    }
}

/// What a matching rule's patterns matched in `data`: the first match of
/// each pattern, with its bytes and the bytes around it.
fn evidence_of(rule: &yara_x::Rule, origin: &str, data: &[u8]) -> Evidence {
    let mut evidence = Evidence {
        by: Some(format!("YARA rule {} in {origin}", rule.identifier())),
        ..Evidence::default()
    };
    let (mut total, mut patterns) = (0usize, 0usize);
    for pattern in rule.patterns() {
        let mut first = true;
        for m in pattern.matches() {
            total += 1;
            if first {
                patterns += 1;
                if evidence.matches.len() < KEPT {
                    let range = m.range();
                    evidence.matches.push(Match::in_file(
                        data,
                        pattern.identifier(),
                        range.start,
                        range.len(),
                        false,
                    ));
                }
            }
            first = false;
        }
    }
    if total == 0 {
        evidence.note = Some(
            "the rule's condition holds without a pattern match: it reads the file's name, size or structure"
                .to_string(),
        );
    } else if total > evidence.matches.len() {
        evidence.note = Some(format!(
            "{total} matches of {patterns} patterns in all; the first match of a pattern is kept"
        ));
    }
    evidence
}

/// `evidence`: keep what each matching rule's patterns matched.
pub fn scan(
    engine: &Engine,
    scanner: &mut Scanner,
    data: &[u8],
    path: &Path,
    evidence: bool,
    out: &mut Out,
) {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let _ = scanner.set_global("filename", file_name.as_str());
    let _ = scanner.set_global("filepath", path.to_string_lossy().as_ref());
    let _ = scanner.set_global("extension", extension.as_str());

    let results = match scanner.scan(data) {
        Ok(r) => r,
        Err(err) => {
            out.skip(CHECK, format!("YARA scan failed: {err}"));
            return;
        }
    };
    let mut matches: Vec<(Severity, String, Option<Evidence>)> = results
        .matching_rules()
        .map(|rule| {
            let score = rule.metadata().find_map(|(key, value)| match value {
                MetaValue::Integer(n) if key.eq_ignore_ascii_case("score") => Some(n),
                _ => None,
            });
            let namespace = rule.namespace();
            let (origin, context) = match namespace.strip_suffix(CONTEXT_MARK) {
                Some(origin) => (origin, true),
                None => (namespace, false),
            };
            (
                severity_of(score, context),
                format!("YARA: {} ({origin})", rule.identifier()),
                evidence.then(|| evidence_of(&rule, origin, data)),
            )
        })
        .collect();
    matches.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    if matches.is_empty() {
        out.add(
            Severity::Info,
            CHECK,
            CHECK,
            format!("YARA: 0 matches ({} rules)", engine.rule_count),
        );
        return;
    }
    let total = matches.len();
    for (severity, text, evidence) in matches.into_iter().take(SHOWN) {
        out.add(severity, CHECK, CHECK, text);
        if let Some(finding) = out.findings.last_mut() {
            finding.evidence = evidence.map(Box::new);
        }
    }
    if total > SHOWN {
        out.add(
            Severity::Med,
            CHECK,
            CHECK,
            format!("YARA: {total} total matches — the {SHOWN} most severe are listed"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, rel: &str, text: &str) {
        let path = dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn rule(name: &str, needle: &str, meta: &str) -> String {
        format!("rule {name} {{ meta: {meta} strings: $a = \"{needle}\" condition: $a }}\n")
    }

    fn scan_bytes(engine: &Engine, data: &[u8]) -> Out {
        let mut out = Out::default();
        let mut scanner = engine.scanner();
        scan(
            engine,
            &mut scanner,
            data,
            Path::new("sample.bin"),
            true,
            &mut out,
        );
        out
    }

    #[test]
    fn compiles_scans_and_caches() {
        let tmp = crate::testutil::TempDir::new("yara");
        let rules = tmp.path().join("rules");
        let cache = tmp.path().join("cache");
        write(
            &rules,
            "a/one.yar",
            &rule("marker_one", "shingan-test-marker-one", "score = 80"),
        );
        write(
            &rules,
            "b/two.yara",
            &rule("marker_two", "shingan-test-marker-two", "score = 60"),
        );
        // Same identifier in another file: namespaces keep it legal.
        write(
            &rules,
            "b/dup.yar",
            &rule("marker_one", "shingan-test-marker-dup", "author = \"x\""),
        );
        write(
            &rules,
            "b/broken.yar",
            "rule broken { condition: nonsense( }",
        );
        write(&rules, "index.yar", "include \"a/one.yar\"\n");
        write(
            &rules,
            "b/uses_external.yar",
            "rule by_name { condition: filename == \"sample.bin\" and extension == \".bin\" }\n",
        );

        let roots = [RuleRoot::whole("test", &rules)];
        let mut notes = Vec::new();
        let engine = Engine::load(&roots, Some(&cache), |n| notes.push(n.to_string()))
            .unwrap()
            .unwrap();
        assert!(!engine.from_cache);
        assert_eq!(
            (engine.files, engine.failed_files, engine.rule_count),
            (5, 1, 4)
        );
        assert_eq!(notes.len(), 1);

        let out = scan_bytes(
            &engine,
            b"xx shingan-test-marker-one yy shingan-test-marker-two",
        );
        let got: Vec<(String, &str)> = out
            .findings
            .iter()
            .map(|f| (f.severity.to_string(), f.description.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "HIGH".to_string(),
                    "YARA: by_name (test/b/uses_external.yar)"
                ),
                ("HIGH".to_string(), "YARA: marker_one (test/a/one.yar)"),
                ("MED".to_string(), "YARA: marker_two (test/b/two.yara)"),
            ]
        );

        // Second load comes from the cache and behaves the same.
        let cached = Engine::load(&roots, Some(&cache), |_| panic!("should not compile"))
            .unwrap()
            .unwrap();
        assert!(cached.from_cache);
        assert_eq!((cached.failed_files, cached.rule_count), (1, 4));
        let again = scan_bytes(&cached, b"shingan-test-marker-dup");
        assert!(
            again
                .findings
                .iter()
                .any(|f| f.description.contains("test/b/dup.yar"))
        );

        // Changing a rule file invalidates the cache.
        write(
            &rules,
            "a/one.yar",
            &rule("marker_one", "a-different-needle-entirely", "score = 80"),
        );
        let rebuilt = Engine::load(&roots, Some(&cache), |_| {}).unwrap().unwrap();
        assert!(!rebuilt.from_cache);
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 1);
    }

    #[test]
    fn evidence_gives_the_first_match_of_each_pattern() {
        let tmp = crate::testutil::TempDir::new("yara-evidence");
        let rules = tmp.path().join("rules");
        write(
            &rules,
            "two.yar",
            "rule two_patterns { strings: $text = \"shingan-test-marker\" $hex = { DE AD ?? EF } \
             condition: any of them }\n\
             rule no_pattern { condition: filesize > 4 }\n",
        );
        let engine = Engine::load(&[RuleRoot::whole("test", &rules)], None, |_| {})
            .unwrap()
            .unwrap();
        let mut data = vec![0u8; 50];
        data.extend(b"shingan-test-marker");
        data.extend([0u8; 10]);
        data.extend([0xde, 0xad, 0x00, 0xef]);
        data.extend(b"shingan-test-marker");
        let out = scan_bytes(&engine, &data);
        let by_name = |name: &str| {
            out.findings
                .iter()
                .find(|f| f.description.contains(name))
                .and_then(|f| f.evidence.as_deref())
                .expect("evidence")
        };

        let two = by_name("two_patterns");
        assert_eq!(
            two.by.as_deref(),
            Some("YARA rule two_patterns in test/two.yar")
        );
        let got: Vec<(&str, &crate::evidence::Place, &[u8])> = two
            .matches
            .iter()
            .map(|m| (m.part.as_str(), &m.place, m.bytes.as_slice()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "$text",
                    &crate::evidence::Place::File { offset: 50 },
                    &b"shingan-test-marker"[..]
                ),
                (
                    "$hex",
                    &crate::evidence::Place::File { offset: 79 },
                    &[0xde, 0xad, 0x00, 0xef][..]
                ),
            ]
        );
        assert_eq!(
            two.note.as_deref(),
            Some("3 matches of 2 patterns in all; the first match of a pattern is kept")
        );

        let none = by_name("no_pattern");
        assert!(none.matches.is_empty());
        assert!(
            none.note
                .as_deref()
                .unwrap()
                .contains("without a pattern match")
        );

        // Asked for no evidence, the findings carry none.
        let mut plain = Out::default();
        let mut scanner = engine.scanner();
        scan(
            &engine,
            &mut scanner,
            &data,
            Path::new("sample.bin"),
            false,
            &mut plain,
        );
        assert_eq!(plain.findings.len(), out.findings.len());
        assert!(plain.findings.iter().all(|f| f.evidence.is_none()));
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_another_user_could_write_is_not_loaded() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = crate::testutil::TempDir::new("yara-private");
        let rules = tmp.path().join("rules");
        let cache = tmp.path().join("cache");
        write(
            &rules,
            "one.yar",
            &rule("marker", "shingan-test-marker", "score = 80"),
        );
        let roots = [RuleRoot::whole("test", &rules)];
        let load = || {
            let mut notes = Vec::new();
            let engine = Engine::load(&roots, Some(&cache), |n| notes.push(n.to_string()))
                .unwrap()
                .unwrap();
            (engine.from_cache, notes.join("\n"))
        };
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let cached_file = || {
            std::fs::read_dir(&cache)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path()
        };

        assert!(!load().0);
        // Written private, whatever the umask.
        assert_eq!((mode(&cache), mode(&cached_file())), (0o700, 0o600));
        assert!(load().0);

        // A file others can write is compiled again, and replaced.
        std::fs::set_permissions(cached_file(), std::fs::Permissions::from_mode(0o666)).unwrap();
        let (from_cache, notes) = load();
        assert!(!from_cache);
        assert!(notes.contains("another user could have written"), "{notes}");
        assert_eq!(mode(&cached_file()), 0o600);
        assert!(load().0);

        // So is a private file in a directory others can write.
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o777)).unwrap();
        let (from_cache, notes) = load();
        assert!(!from_cache);
        assert!(notes.contains("another user could have written"), "{notes}");
        // The directory is ours, so it was closed again.
        assert_eq!(mode(&cache), 0o700);
        assert!(load().0);
    }

    #[test]
    fn context_rule_sets_report_low() {
        let tmp = crate::testutil::TempDir::new("yara-context");
        write(
            tmp.path(),
            "crypto/consts.yar",
            &rule("aes_table", "shingan-test-crypto-const", "author = \"x\""),
        );
        write(
            tmp.path(),
            "crypto/scored.yar",
            &rule("scored", "shingan-test-crypto-const", "score = 90"),
        );
        write(
            tmp.path(),
            "malware/family.yar",
            &rule("family", "shingan-test-crypto-const", "author = \"x\""),
        );
        let mut root = RuleRoot::whole("pack", tmp.path());
        root.context = vec!["crypto/".into()];
        let engine = Engine::load(&[root], None, |_| {}).unwrap().unwrap();
        let out = scan_bytes(&engine, b"shingan-test-crypto-const");
        let got: Vec<(String, &str)> = out
            .findings
            .iter()
            .map(|f| (f.severity.to_string(), f.description.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("HIGH".to_string(), "YARA: family (pack/malware/family.yar)"),
                ("HIGH".to_string(), "YARA: scored (pack/crypto/scored.yar)"),
                (
                    "LOW".to_string(),
                    "YARA: aes_table (pack/crypto/consts.yar)"
                ),
            ]
        );
    }

    #[test]
    fn no_rule_files_is_not_an_error() {
        let tmp = crate::testutil::TempDir::new("yara-empty");
        let roots = [RuleRoot::whole("none", tmp.path())];
        assert!(Engine::load(&roots, None, |_| {}).unwrap().is_none());
    }

    #[test]
    fn clean_data_reports_zero_matches() {
        let tmp = crate::testutil::TempDir::new("yara-clean");
        write(
            tmp.path(),
            "r.yar",
            &rule("never", "shingan-test-absent-needle", "score = 90"),
        );
        let engine = Engine::load(&[RuleRoot::whole("t", tmp.path())], None, |_| {})
            .unwrap()
            .unwrap();
        let out = scan_bytes(&engine, b"nothing to see");
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].description, "YARA: 0 matches (1 rules)");
    }
}
