//! Similarity against a reference corpus: import hash and string overlap.
//!
//! `corpus index <dir>` fingerprints every PE under a directory of reference
//! samples the analyst has curated. A scan in the `extensive` profile then
//! compares each file with that index: an equal imphash means the same
//! import profile, and the Jaccard similarity of the two files' most common
//! strings finds rebuilt or lightly edited relatives.

use crate::finding::Out;
use crate::pe;
use crate::severity::Severity::{Info, Med};
use crate::strings::printable_runs;
use crate::util::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use walkdir::WalkDir;

const CHECK: &str = "similarity";
/// Strings are taken from the first 512 KB of a file.
const STRING_SPAN: usize = 512 * 1024;
const TOP_STRINGS: usize = 300;
const MIN_STRING: usize = 8;
pub const INDEX_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Fingerprint {
    pub sha256: String,
    pub imphash: Option<String>,
    pub strings: Vec<String>,
    pub size: u64,
    pub path: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Index {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub artifacts: Vec<Fingerprint>,
}

/// The `TOP_STRINGS` most frequent printable strings, ties in file order.
pub fn top_strings(data: &[u8]) -> Vec<String> {
    let span = &data[..data.len().min(STRING_SPAN)];
    let mut counts: HashMap<&[u8], (usize, usize)> = HashMap::new();
    for (order, run) in printable_runs(span, MIN_STRING).enumerate() {
        counts.entry(run).or_insert((0, order)).0 += 1;
    }
    let mut ranked: Vec<(&[u8], (usize, usize))> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.1.1.cmp(&b.1.1)));
    let mut top: Vec<String> = ranked
        .into_iter()
        .take(TOP_STRINGS)
        .map(|(s, _)| String::from_utf8_lossy(s).into_owned())
        .collect();
    top.sort();
    top
}

pub fn fingerprint(data: &[u8], path: &Path) -> Fingerprint {
    Fingerprint {
        sha256: hex(&Sha256::digest(data)),
        imphash: pe::imphash(data),
        strings: top_strings(data),
        size: data.len() as u64,
        path: std::path::absolute(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned(),
    }
}

pub fn jaccard(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let a: HashSet<&str> = a.iter().map(String::as_str).collect();
    let b: HashSet<&str> = b.iter().map(String::as_str).collect();
    let both = a.intersection(&b).count();
    both as f64 / (a.len() + b.len() - both) as f64
}

/// Fingerprint every PE under `dir`.
pub fn build_index(dir: &Path, max_size: u64) -> Index {
    let mut artifacts = Vec::new();
    for entry in WalkDir::new(dir)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
    {
        if entry.metadata().map(|m| m.len() > max_size).unwrap_or(true) {
            continue;
        }
        let Ok(data) = std::fs::read(entry.path()) else {
            continue;
        };
        if pe::is_pe(&data) {
            artifacts.push(fingerprint(&data, entry.path()));
        }
    }
    Index {
        schema_version: INDEX_VERSION,
        artifacts,
    }
}

pub fn load_index(path: &Path) -> Result<Index, String> {
    let text = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_slice(&text)
        .map_err(|e| format!("corpus index {} is not valid: {e}", path.display()))
}

pub fn save_index(index: &Index, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_vec(index).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// One relative found in the corpus.
#[derive(Debug, PartialEq)]
pub enum Relation {
    Imphash {
        imphash: String,
        path: String,
    },
    Strings {
        similarity: f64,
        path: String,
        /// How many strings the two files share, and how many each has.
        shared: usize,
        mine: usize,
        theirs: usize,
        /// The first of the shared strings, at most [`SHARED_SHOWN`].
        samples: Vec<String>,
    },
}

/// Shared strings kept for a relation, to show where they are in the file.
const SHARED_SHOWN: usize = 3;
/// The similarity from which a relative is reported, and the two limits
/// that name it moderate and high.
const SIMILAR: f64 = 0.5;
const MODERATE: f64 = 0.7;
const HIGH: f64 = 0.9;

/// The strings two fingerprints share, in order.
fn shared_strings<'a>(a: &'a [String], b: &[String]) -> Vec<&'a str> {
    let b: HashSet<&str> = b.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    a.iter()
        .map(String::as_str)
        .filter(|s| b.contains(s) && seen.insert(*s))
        .collect()
}

pub fn query(index: &Index, fp: &Fingerprint) -> Vec<Relation> {
    let mut found = Vec::new();
    for other in &index.artifacts {
        if other.sha256 == fp.sha256 || other.path == fp.path {
            continue; // the same sample, not a relative
        }
        if let (Some(mine), Some(theirs)) = (&fp.imphash, &other.imphash)
            && mine == theirs
        {
            found.push(Relation::Imphash {
                imphash: mine.clone(),
                path: other.path.clone(),
            });
        }
        let similarity = jaccard(&fp.strings, &other.strings);
        if similarity >= SIMILAR {
            let shared = shared_strings(&fp.strings, &other.strings);
            found.push(Relation::Strings {
                similarity,
                path: other.path.clone(),
                shared: shared.len(),
                mine: fp.strings.iter().collect::<HashSet<_>>().len(),
                theirs: other.strings.iter().collect::<HashSet<_>>().len(),
                samples: shared
                    .iter()
                    .take(SHARED_SHOWN)
                    .map(|s| s.to_string())
                    .collect(),
            });
        }
    }
    found
}

pub fn check(index: &Index, data: &[u8], path: &Path, out: &mut Out) {
    let fp = fingerprint(data, path);
    for relation in query(index, &fp) {
        match relation {
            Relation::Imphash { imphash, path } => {
                out.add(
                    Med,
                    "similar-imphash",
                    CHECK,
                    format!(
                        "imphash {imphash} matches corpus sample {path} — shared import profile"
                    ),
                );
                out.measured(format!(
                    "import hash {imphash} of this file; the corpus index holds the same \
                     hash for the sample"
                ));
                out.field(
                    "the import table: the hash is taken over each imported library and \
                     function name, in the table's order",
                );
            }
            Relation::Strings {
                similarity,
                path,
                shared,
                mine,
                theirs,
                samples,
            } => {
                let (severity, text, limit) = if similarity >= HIGH {
                    (
                        Med,
                        format!(
                            "high string similarity {similarity:.2} with corpus sample {path} — likely related"
                        ),
                        format!("{HIGH:.2} or more is reported as high"),
                    )
                } else if similarity >= MODERATE {
                    (
                        Info,
                        format!(
                            "moderate string similarity {similarity:.2} with corpus sample {path}"
                        ),
                        format!("{MODERATE:.2} or more is reported as moderate, {HIGH:.2} as high"),
                    )
                } else {
                    (
                        Info,
                        format!("string similarity {similarity:.2} with corpus sample {path}"),
                        format!("{SIMILAR:.2} or more is reported, {MODERATE:.2} as moderate"),
                    )
                };
                out.add(severity, "similar-strings", CHECK, text);
                out.measured(format!(
                    "similarity {similarity:.2}: {shared} shared of {} different strings \
                     ({mine} in this file, {theirs} in the sample); {limit}",
                    mine + theirs - shared
                ));
                out.field(format!(
                    "the {TOP_STRINGS} most frequent strings of {MIN_STRING} characters or \
                     more in the first {} KB of each file",
                    STRING_SPAN / 1024
                ));
                let span = &data[..data.len().min(STRING_SPAN)];
                for sample in &samples {
                    if let Some(at) = memchr::memmem::find(span, sample.as_bytes()) {
                        out.read("a shared string", at, sample.len());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{PeBuilder, RDATA, TempDir};

    fn strings_section(words: std::ops::Range<usize>) -> Vec<u8> {
        let mut data = Vec::new();
        for i in words {
            data.extend(format!("config-value-{i:04}\0").bytes());
        }
        data
    }

    fn sample(words: std::ops::Range<usize>, api: &'static str) -> Vec<u8> {
        PeBuilder::default()
            .section(".strs", strings_section(words), RDATA)
            .import_names("kernel32.dll", &["CreateFileW", api])
            .build()
    }

    #[test]
    fn jaccard_basics() {
        let a: Vec<String> = ["x", "y", "z"].iter().map(|s| s.to_string()).collect();
        let b: Vec<String> = ["y", "z", "w"].iter().map(|s| s.to_string()).collect();
        assert!((jaccard(&a, &b) - 0.5).abs() < 1e-9);
        assert_eq!(jaccard(&a, &[]), 0.0);
        assert_eq!(jaccard(&a, &a), 1.0);
    }

    #[test]
    fn top_strings_prefers_frequent_then_first() {
        let mut data = Vec::new();
        for i in 0..400 {
            data.extend(format!("unique-string-{i:04}\0").bytes());
        }
        data.extend(b"repeated-string\0repeated-string\0");
        let top = top_strings(&data);
        assert_eq!(top.len(), TOP_STRINGS);
        assert!(top.contains(&"repeated-string".to_string()));
        assert!(top.contains(&"unique-string-0000".to_string()));
        assert!(!top.contains(&"unique-string-0399".to_string()));
    }

    #[test]
    fn index_and_query_round_trip() {
        let tmp = TempDir::new("corpus");
        let refs = tmp.path().join("refs");
        std::fs::create_dir_all(&refs).unwrap();
        std::fs::write(refs.join("base.bin"), sample(0..200, "ReadFile")).unwrap();
        std::fs::write(refs.join("other.bin"), sample(1000..1200, "WriteFile")).unwrap();
        std::fs::write(refs.join("notes.txt"), b"not a PE").unwrap();

        let index = build_index(&refs, u64::MAX);
        assert_eq!(index.artifacts.len(), 2);
        let file = tmp.path().join("idx/index.json");
        save_index(&index, &file).unwrap();
        let index = load_index(&file).unwrap();
        assert_eq!(index.schema_version, INDEX_VERSION);

        // A rebuild that shares most strings and the whole import table.
        let relative = sample(0..190, "ReadFile");
        let mut out = Out::default();
        check(&index, &relative, &tmp.path().join("new.bin"), &mut out);
        let cats: Vec<&str> = out.findings.iter().map(|f| f.category.as_str()).collect();
        assert_eq!(cats, ["similar-imphash", "similar-strings"]);
        assert!(
            out.findings[1]
                .description
                .starts_with("high string similarity 0.9")
        );

        // What each finding rests on: the measure against its limit, what
        // was read, and for strings the first shared ones where they are.
        let facts = |f: &crate::finding::Finding| -> Vec<String> {
            let e = f.evidence.as_deref().expect("evidence");
            e.facts.iter().map(|(_, text)| text.clone()).collect()
        };
        let imphash = facts(&out.findings[0]);
        assert!(imphash[0].starts_with("import hash "), "{imphash:?}");
        assert!(imphash[1].starts_with("the import table"), "{imphash:?}");
        let strings = facts(&out.findings[1]);
        assert!(
            strings[0].starts_with("similarity 0.9")
                && strings[0].contains(" shared of ")
                && strings[0].ends_with("0.90 or more is reported as high"),
            "{strings:?}"
        );
        assert!(strings[1].starts_with("the 300 most frequent strings of 8 characters"));
        let mut evidence = out.findings[1].evidence.clone().expect("evidence");
        evidence.fill(&relative);
        assert_eq!(evidence.matches.len(), SHARED_SHOWN);
        for m in &evidence.matches {
            assert!(m.read && m.part == "a shared string", "{m:?}");
            let crate::evidence::Place::File { offset } = m.place else {
                panic!("{m:?}")
            };
            let at = offset as usize;
            assert_eq!(&relative[at..at + m.len], m.bytes.as_slice());
            // It is one of the strings both files have.
            let text = String::from_utf8(m.bytes.clone()).unwrap();
            assert!(index.artifacts.iter().any(|a| a.strings.contains(&text)));
        }

        // The sample itself is not its own relative.
        let mut out = Out::default();
        check(
            &index,
            &sample(0..200, "ReadFile"),
            &tmp.path().join("copy.bin"),
            &mut out,
        );
        assert!(out.findings.is_empty());
    }
}
