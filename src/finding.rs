//! The report model: findings, artifacts and the scan document.
//!
//! These types are the JSON schema. Field names that existed in the v4
//! scanner's JSON keep their names and meaning.

use crate::evidence::{Evidence, Fact, Match, Place, Spot};
use crate::severity::Severity;
use serde::{Deserialize, Serialize};

/// Version of the JSON document. Raised when a field changes meaning or goes
/// away. New fields, new `kind` values and new finding categories do not
/// raise it.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub severity: Severity,
    pub category: String,
    pub description: String,
    /// Pool strings that matched (pattern rules), or 1 for a structural check.
    #[serde(default)]
    pub hits: u64,
    /// The first matches joined with spaces, as in v4.
    #[serde(default)]
    pub sample: String,
    /// The same matches as a list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<String>,
    /// Where it came from: `rules:<file>` or `check:<name>`.
    #[serde(default)]
    pub source: String,
    /// True when a baseline was given and this finding is not in it.
    #[serde(default)]
    pub new: bool,
    /// What the finding matched, for the text report. Not part of the JSON.
    #[serde(skip)]
    pub evidence: Option<Box<Evidence>>,
}

impl Finding {
    /// A finding from a structural check. `category` says what was found,
    /// `check` names the check that found it.
    pub fn check(
        severity: Severity,
        category: &str,
        check: &str,
        description: impl Into<String>,
    ) -> Self {
        Finding {
            severity,
            category: category.to_string(),
            description: description.into(),
            hits: 1,
            sample: String::new(),
            samples: Vec::new(),
            source: format!("check:{check}"),
            new: false,
            evidence: None,
        }
    }

    /// Identity of a finding across scans, used by the baseline.
    pub fn key(&self) -> String {
        format!("{}|{}", self.category, self.description)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Skip {
    pub check: String,
    pub reason: String,
}

impl Skip {
    pub fn new(check: &str, reason: impl Into<String>) -> Self {
        Skip {
            check: check.to_string(),
            reason: reason.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub struct Counts {
    pub crit: u32,
    pub high: u32,
    pub med: u32,
    pub low: u32,
    pub info: u32,
}

impl Counts {
    pub fn add(&mut self, severity: Severity) {
        match severity {
            Severity::Crit => self.crit += 1,
            Severity::High => self.high += 1,
            Severity::Med => self.med += 1,
            Severity::Low => self.low += 1,
            Severity::Info => self.info += 1,
        }
    }

    pub fn merge(&mut self, other: &Counts) {
        self.crit += other.crit;
        self.high += other.high;
        self.med += other.med;
        self.low += other.low;
        self.info += other.info;
    }

    pub fn get(&self, severity: Severity) -> u32 {
        match severity {
            Severity::Crit => self.crit,
            Severity::High => self.high,
            Severity::Med => self.med,
            Severity::Low => self.low,
            Severity::Info => self.info,
        }
    }

    pub fn total(&self) -> u32 {
        self.crit + self.high + self.med + self.low + self.info
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Flagged,
    Clear,
    /// The file was not read: it is over the size limit, or reading or
    /// scanning it failed. Nothing is known about it, so it is not clear.
    Unread,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Flagged => "FLAGGED",
            Verdict::Clear => "CLEAR",
            Verdict::Unread => "UNREAD",
        }
    }
}

/// How the pattern rules fared on one artifact.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleStats {
    pub loaded: u32,
    pub hit: u32,
    /// Rules whose every match was suppressed by an `OK@@` line.
    pub suppressed: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Artifact {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// What the content is: `pe`, `elf`, `macho`, `zip`, `ooxml`, `ole`,
    /// `lnk`, `pdf`, `rtf`, `gzip`, `script`, `text` or `data`. New kinds are
    /// added without a new schema version.
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imphash: Option<String>,
    pub verdict: Verdict,
    pub at_or_above_threshold: u32,
    /// True when a baseline was given and already held this artifact.
    #[serde(default)]
    pub in_baseline: bool,
    #[serde(default)]
    pub new_since_baseline: u32,
    #[serde(default)]
    pub resolved_since_baseline: u32,
    #[serde(default)]
    pub counts: Counts,
    #[serde(default)]
    pub pool_strings: u64,
    #[serde(default)]
    pub rules: RuleStats,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<Skip>,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(skip)]
    pub ties: Ties,
}

impl Artifact {
    /// Add a finding made after the file's own scan, keeping the counts and
    /// the order: most severe first.
    pub fn add_finding(&mut self, finding: Finding) {
        self.counts.add(finding.severity);
        let at = self
            .findings
            .partition_point(|f| f.severity >= finding.severity);
        self.findings.insert(at, finding);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanDocument {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub generated: String,
    pub profile: String,
    pub threshold: Severity,
    pub overall_verdict: Verdict,
    pub artifact_count: usize,
    /// Artifacts whose verdict is `UNREAD`. `overall_verdict` speaks for
    /// the others only.
    #[serde(default)]
    pub unread_count: usize,
    #[serde(default)]
    pub counts: Counts,
    /// Whole-run capabilities that were unavailable (no YARA packs, capa not on PATH, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<Skip>,
    #[serde(default)]
    pub elapsed_ms: u64,
    pub artifacts: Vec<Artifact>,
}

/// What a file says that ties it to the files beside it, for the checks
/// across a folder. Not part of the JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ties {
    /// A .NET program: the name of the assembly.
    pub assembly: Option<String>,
    /// A .NET program: the AppDomainManager types it defines, by full name.
    pub managers: Vec<String>,
    /// A .NET configuration: the assembly it makes its program load at
    /// start, by simple name, and the type in it.
    pub loads_assembly: Option<String>,
    pub loads_type: Option<String>,
}

/// Where a check writes its findings and skip notes.
#[derive(Default)]
pub struct Out {
    pub findings: Vec<Finding>,
    pub skipped: Vec<Skip>,
    pub ties: Ties,
}

impl Out {
    pub fn add(
        &mut self,
        severity: Severity,
        category: &str,
        check: &str,
        text: impl Into<String>,
    ) {
        self.findings
            .push(Finding::check(severity, category, check, text));
    }

    pub fn skip(&mut self, check: &str, reason: impl Into<String>) {
        self.skipped.push(Skip::new(check, reason));
    }

    /// Say where in the file the finding just added was read: `len` bytes
    /// at `offset`. `part` names what was read there.
    pub fn at(&mut self, part: &str, offset: usize, len: usize) {
        self.at_spot(part, offset, len, false);
    }

    /// As [`Out::at`], for text stored as UTF-16LE.
    pub fn at_wide(&mut self, part: &str, offset: usize, len: usize) {
        self.at_spot(part, offset, len, true);
    }

    /// Say which field or structure of the file the finding just added
    /// read: `len` bytes at `offset`. `part` names it ("section header of
    /// .text"). The report shows those bytes.
    pub fn read(&mut self, part: &str, offset: usize, len: usize) {
        self.spot(part, offset, len, false, true);
    }

    /// As [`Out::read`], for every finding added since there were `first`
    /// of them: a structure that a group of findings all read.
    pub fn read_since(&mut self, first: usize, part: &str, offset: usize, len: usize) {
        for finding in self.findings.iter_mut().skip(first) {
            let evidence = finding.evidence.get_or_insert_default();
            if evidence.matches.len() + evidence.spots.len() < crate::evidence::KEPT {
                evidence.spots.push(Spot {
                    part: part.to_string(),
                    offset,
                    len,
                    wide: false,
                    read: true,
                });
            }
        }
    }

    /// As [`Out::read`], for content that is not the file's own bytes: a
    /// decompressed stream, an archive member. `label` names the content,
    /// and `offset` is an offset in it. The bytes are copied now.
    pub fn read_inner(
        &mut self,
        label: &str,
        part: &str,
        content: &[u8],
        offset: usize,
        len: usize,
    ) {
        if let Some(finding) = self.findings.last_mut() {
            let evidence = finding.evidence.get_or_insert_default();
            if evidence.matches.len() + evidence.spots.len() < crate::evidence::KEPT {
                let start = offset.min(content.len());
                let mut m = Match::in_text(
                    content,
                    start..start.saturating_add(len),
                    Place::Inner {
                        label: label.to_string(),
                        offset: Some(offset as u64),
                    },
                    false,
                );
                m.part = part.to_string();
                m.read = true;
                evidence.matches.push(m);
            }
        }
    }

    /// Say what the finding just added measured, and the limit it held the
    /// value against: "entropy 7.91 bits a byte; the limit is 7.30".
    pub fn measured(&mut self, text: impl Into<String>) {
        self.fact(Fact::Measured, text.into());
    }

    /// Say which field or structure the finding just added read, when
    /// there are no bytes of the file to point at, or to add to them.
    pub fn field(&mut self, text: impl Into<String>) {
        self.fact(Fact::Read, text.into());
    }

    fn fact(&mut self, fact: Fact, text: String) {
        if let Some(finding) = self.findings.last_mut() {
            let evidence = finding.evidence.get_or_insert_default();
            if evidence.facts.len() < crate::evidence::KEPT {
                evidence.facts.push((fact, text));
            }
        }
    }

    fn at_spot(&mut self, part: &str, offset: usize, len: usize, wide: bool) {
        self.spot(part, offset, len, wide, false);
    }

    fn spot(&mut self, part: &str, offset: usize, len: usize, wide: bool, read: bool) {
        if let Some(finding) = self.findings.last_mut() {
            let evidence = finding.evidence.get_or_insert_default();
            if evidence.matches.len() + evidence.spots.len() < crate::evidence::KEPT {
                evidence.spots.push(Spot {
                    part: part.to_string(),
                    offset,
                    len,
                    wide,
                    read,
                });
            }
        }
    }
}
