//! Incremental triage against a baseline.
//!
//! A baseline is the JSON document of an earlier scan. With one in hand a
//! scan marks each finding that the baseline does not hold as new, counts
//! what was resolved, and applies the severity threshold to new findings
//! only. After the scan the baseline is refreshed: artifacts scanned this
//! time replace their old records, and artifacts not scanned are kept.

use crate::finding::{Artifact, Finding, ScanDocument, Verdict};
use crate::severity::Severity;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// The few fields of an earlier scan the comparison needs. Lenient on
/// purpose, so that documents written by the v4 scanner still load.
#[derive(Deserialize)]
struct BaseFinding {
    #[serde(default)]
    category: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    hits: u64,
    #[serde(default)]
    sample: String,
    #[serde(default)]
    samples: Vec<String>,
}

/// What the baseline holds under one finding key.
#[derive(Default)]
struct Recorded {
    hits: u64,
    /// The matches it listed.
    samples: HashSet<String>,
    /// The matches as one line, which is all the v4 scanner wrote.
    joined: HashSet<String>,
}

impl Recorded {
    /// Whether `f`, found in content the baseline has not seen, holds more
    /// than this record of the same finding does: more strings matched, or
    /// a match that was not listed.
    fn is_outgrown_by(&self, f: &Finding) -> bool {
        if f.hits > self.hits {
            return true;
        }
        if self.samples.is_empty() {
            return !f.sample.is_empty() && !self.joined.contains(&f.sample);
        }
        f.samples.iter().any(|s| !self.samples.contains(s))
    }
}

/// The baseline's record of one artifact.
struct Earlier {
    /// Found by content hash: the bytes are the ones the baseline saw.
    /// False when it was found by path alone, and the content has changed.
    same_content: bool,
    findings: HashMap<String, Recorded>,
}

#[derive(Deserialize)]
struct BaseArtifact {
    #[serde(default)]
    path: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    findings: Vec<BaseFinding>,
}

#[derive(Deserialize)]
struct BaseDocument {
    #[serde(default)]
    artifacts: Vec<BaseArtifact>,
}

pub struct Baseline {
    artifacts: Vec<BaseArtifact>,
    /// The parsed document, kept whole for the merge.
    raw: Vec<serde_json::Value>,
}

impl Baseline {
    /// Load a baseline. `Ok(None)` when the file does not exist yet.
    pub fn load(path: &Path) -> Result<Option<Baseline>, String> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read baseline {}: {e}", path.display())),
        };
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("baseline {} is not valid JSON: {e}", path.display()))?;
        let doc: BaseDocument = serde_json::from_value(value.clone())
            .map_err(|e| format!("baseline {} is not a scan document: {e}", path.display()))?;
        let raw = value
            .get("artifacts")
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(Some(Baseline {
            artifacts: doc.artifacts,
            raw,
        }))
    }

    pub fn len(&self) -> usize {
        self.artifacts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.artifacts.is_empty()
    }

    pub fn has_sha256(&self, sha256: &str) -> bool {
        !sha256.is_empty() && self.artifacts.iter().any(|a| a.sha256 == sha256)
    }

    /// The earlier record of an artifact: by content hash first, then by path.
    fn earlier(&self, sha256: &str, path: &str) -> Option<Earlier> {
        let by_hash = self
            .artifacts
            .iter()
            .find(|a| !sha256.is_empty() && a.sha256 == sha256);
        let found = by_hash.or_else(|| self.artifacts.iter().find(|a| a.path == path))?;
        let mut findings: HashMap<String, Recorded> = HashMap::new();
        for f in &found.findings {
            let recorded = findings
                .entry(format!("{}|{}", f.category, f.description))
                .or_default();
            recorded.hits = recorded.hits.max(f.hits);
            recorded.samples.extend(f.samples.iter().cloned());
            if !f.sample.is_empty() {
                recorded.joined.insert(f.sample.clone());
            }
        }
        Some(Earlier {
            same_content: by_hash.is_some(),
            findings,
        })
    }
}

/// Set the verdict fields of an artifact from its findings, the threshold
/// and (when given) the baseline.
pub fn judge(artifact: &mut Artifact, threshold: Severity, baseline: Option<&Baseline>) {
    artifact.in_baseline = false;
    artifact.new_since_baseline = 0;
    artifact.resolved_since_baseline = 0;
    artifact.at_or_above_threshold = 0;
    if artifact.verdict == Verdict::Unread {
        // Nothing was read, so there is nothing to compare or to clear.
        return;
    }
    let earlier = baseline.and_then(|b| b.earlier(&artifact.sha256, &artifact.path));
    artifact.in_baseline = earlier.is_some();
    let mut failing = 0u32;

    match (baseline, &earlier) {
        (None, _) => {
            for f in &mut artifact.findings {
                f.new = false;
                failing += u32::from(f.severity >= threshold);
            }
        }
        (Some(_), earlier) => {
            let mut new_keys = HashSet::new();
            let mut current = HashSet::new();
            for f in &mut artifact.findings {
                let key = f.key();
                f.new = match earlier
                    .as_ref()
                    .and_then(|e| Some((e, e.findings.get(&key)?)))
                {
                    None => true,
                    // The same finding as before. In content the baseline
                    // has not seen it may still hold something it did not:
                    // a rule's description is the same for every match.
                    Some((e, recorded)) => !e.same_content && recorded.is_outgrown_by(f),
                };
                if f.new {
                    failing += u32::from(f.severity >= threshold);
                    new_keys.insert(key.clone());
                }
                current.insert(key);
            }
            artifact.new_since_baseline = new_keys.len() as u32;
            artifact.resolved_since_baseline = earlier.as_ref().map_or(0, |e| {
                e.findings.keys().filter(|k| !current.contains(*k)).count() as u32
            });
        }
    }
    artifact.at_or_above_threshold = failing;
    artifact.verdict = if failing > 0 {
        Verdict::Flagged
    } else {
        Verdict::Clear
    };
}

/// The refreshed baseline: this scan's document, plus the earlier records of
/// artifacts this scan did not touch.
pub fn merge(
    baseline: Option<&Baseline>,
    scan: &ScanDocument,
) -> Result<serde_json::Value, String> {
    let mut doc = serde_json::to_value(scan).map_err(|e| e.to_string())?;
    // A file that was not read this time keeps the record it had, and gets
    // none if it had none: there is nothing to compare the next scan with.
    let read = |a: &&Artifact| a.verdict != Verdict::Unread;
    let scanned: HashSet<&str> = scan
        .artifacts
        .iter()
        .filter(read)
        .map(|a| a.path.as_str())
        .collect();
    let mut merged: Vec<serde_json::Value> = baseline
        .map(|b| {
            b.raw
                .iter()
                .filter(|a| {
                    a.get("path")
                        .and_then(|p| p.as_str())
                        .is_none_or(|p| !scanned.contains(p))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if let Some(new) = doc.get("artifacts").and_then(|a| a.as_array()) {
        merged.extend(
            new.iter()
                .filter(|a| a.get("verdict").and_then(|v| v.as_str()) != Some("UNREAD"))
                .cloned(),
        );
    }
    doc["unread_count"] = serde_json::json!(0);
    doc["artifact_count"] = serde_json::json!(merged.len());
    doc["artifacts"] = serde_json::Value::Array(merged);
    Ok(doc)
}

/// Write the baseline through a temporary file, so an interrupted run
/// cannot leave half a document behind.
pub fn save(path: &Path, doc: &serde_json::Value) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(doc).map_err(|e| e.to_string())?;
    text.push('\n');
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Counts, Finding};

    fn url_finding(hits: u64, samples: &[&str]) -> Finding {
        Finding {
            severity: Severity::Med,
            category: "url".into(),
            description: "Embedded URL".into(),
            hits,
            sample: samples.join(" "),
            samples: samples.iter().map(|s| s.to_string()).collect(),
            source: "rules:30-infrastructure.rules".into(),
            new: false,
            evidence: None,
        }
    }

    fn artifact(path: &str, sha256: &str, findings: Vec<Finding>) -> Artifact {
        Artifact {
            path: path.into(),
            sha256: sha256.into(),
            size: 1,
            kind: "text".into(),
            imphash: None,
            verdict: Verdict::Clear,
            at_or_above_threshold: 0,
            in_baseline: false,
            new_since_baseline: 0,
            resolved_since_baseline: 0,
            counts: Counts::default(),
            pool_strings: 0,
            rules: Default::default(),
            findings,
            skipped: Vec::new(),
            elapsed_ms: 0,
            ties: Default::default(),
        }
    }

    fn baseline_of(artifacts: &[Artifact]) -> Baseline {
        let doc = serde_json::json!({ "artifacts": artifacts });
        let parsed: BaseDocument = serde_json::from_value(doc.clone()).unwrap();
        Baseline {
            artifacts: parsed.artifacts,
            raw: doc["artifacts"].as_array().cloned().unwrap(),
        }
    }

    fn judged(base: &Baseline, mut a: Artifact) -> Artifact {
        judge(&mut a, Severity::Med, Some(base));
        a
    }

    const ONE: &str = "http://one.example.test";
    const TWO: &str = "http://two.example.test";

    #[test]
    fn the_same_content_is_never_new() {
        let base = baseline_of(&[artifact("in/a.txt", "aa", vec![url_finding(1, &[ONE])])]);
        // The same bytes under another name, and a finding that lists more
        // than the record does (as a later version of a rule might).
        let a = judged(
            &base,
            artifact("in/b.txt", "aa", vec![url_finding(2, &[ONE, TWO])]),
        );
        assert!(a.in_baseline);
        assert_eq!((a.new_since_baseline, a.verdict), (0, Verdict::Clear));
    }

    #[test]
    fn changed_content_with_a_match_the_baseline_did_not_list_is_new() {
        let base = baseline_of(&[artifact("in/a.txt", "aa", vec![url_finding(1, &[ONE])])]);
        // One URL was replaced by another: as many strings match as before.
        let a = judged(
            &base,
            artifact("in/a.txt", "bb", vec![url_finding(1, &[TWO])]),
        );
        assert!(a.in_baseline && a.findings[0].new);
        assert_eq!((a.new_since_baseline, a.verdict), (1, Verdict::Flagged));
        assert_eq!(a.resolved_since_baseline, 0);
    }

    #[test]
    fn changed_content_with_more_matching_strings_is_new() {
        // Nine URLs where there were eight: the ninth is past the matches
        // a finding lists, and only the count shows it.
        let listed = [ONE; 1];
        let base = baseline_of(&[artifact("in/a.txt", "aa", vec![url_finding(8, &listed)])]);
        let a = judged(
            &base,
            artifact("in/a.txt", "bb", vec![url_finding(9, &listed)]),
        );
        assert_eq!((a.new_since_baseline, a.verdict), (1, Verdict::Flagged));
    }

    #[test]
    fn changed_content_with_the_same_matches_stays_quiet() {
        let base = baseline_of(&[artifact(
            "in/a.txt",
            "aa",
            vec![url_finding(2, &[ONE, TWO])],
        )]);
        // Fewer strings match, and each match was listed before.
        let a = judged(
            &base,
            artifact("in/a.txt", "bb", vec![url_finding(1, &[TWO])]),
        );
        assert_eq!((a.new_since_baseline, a.verdict), (0, Verdict::Clear));
    }

    #[test]
    fn a_baseline_without_a_list_of_matches_is_compared_by_its_sample_line() {
        // What the v4 scanner wrote: `sample`, and no `samples`.
        let doc = serde_json::json!({ "artifacts": [{
            "path": "in/a.txt", "sha256": "aa",
            "findings": [{ "category": "url", "description": "Embedded URL",
                           "hits": 1, "sample": ONE }]
        }]});
        let parsed: BaseDocument = serde_json::from_value(doc.clone()).unwrap();
        let base = Baseline {
            artifacts: parsed.artifacts,
            raw: doc["artifacts"].as_array().cloned().unwrap(),
        };
        let same = judged(
            &base,
            artifact("in/a.txt", "bb", vec![url_finding(1, &[ONE])]),
        );
        assert_eq!(same.new_since_baseline, 0);
        let other = judged(
            &base,
            artifact("in/a.txt", "bb", vec![url_finding(1, &[TWO])]),
        );
        assert_eq!(other.new_since_baseline, 1);
    }

    #[test]
    fn a_file_the_baseline_has_not_seen_is_all_new() {
        let base = baseline_of(&[artifact("in/a.txt", "aa", vec![url_finding(1, &[ONE])])]);
        let a = judged(
            &base,
            artifact("in/z.txt", "zz", vec![url_finding(1, &[ONE])]),
        );
        assert!(!a.in_baseline);
        assert_eq!((a.new_since_baseline, a.verdict), (1, Verdict::Flagged));
    }
}
