//! The text report, and the line-per-file form of the JSON. The JSON
//! document itself is the serialized [`ScanDocument`].

use crate::evidence;
use crate::finding::{Artifact, Counts, Finding, SCHEMA_VERSION, ScanDocument, Skip, Verdict};
use crate::severity::Severity;
use crate::util::{human_size, truncate_chars};
use serde::Serialize;
use std::fmt::Write;

/// Width of the line of matches under a finding. The JSON holds them all.
const SAMPLE_WIDTH: usize = 160;
/// The summary names every file up to this many, and past it the flagged ones.
const SUMMARY_LISTS_ALL: usize = 20;

/// The matches shown under a finding: as many as fit on one line, each
/// written by [`text`].
fn sample_line(f: &Finding) -> String {
    let cut = |s: &str| {
        let s = text(s);
        let short = truncate_chars(&s, SAMPLE_WIDTH);
        if short.len() < s.len() {
            format!("{short}…")
        } else {
            s
        }
    };
    if f.samples.is_empty() {
        return cut(&f.sample);
    }
    let (mut line, mut width, mut shown) = (String::new(), 0, 0);
    for sample in &f.samples {
        let sample = cut(sample);
        let more = sample.chars().count() + 2;
        if shown > 0 && width + more > SAMPLE_WIDTH {
            break;
        }
        if shown > 0 {
            line.push_str("  ");
        }
        line.push_str(&sample);
        width += more;
        shown += 1;
    }
    if shown < f.samples.len() {
        let _ = write!(line, "  (+{} more)", f.samples.len() - shown);
    }
    line
}

/// True for a character that is not drawn and changes how the text around
/// it is: a control character, a line or paragraph separator, or one that
/// sets the direction of text, has no width or is drawn as nothing. The
/// ranges after the first two lines are Unicode's Default_Ignorable_Code_Point
/// set.
fn unseen(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'..='\u{2029}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fff8}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// A file's path for the report. A name can hold any character, so each
/// control character in it is written as an escape and none reaches the
/// terminal. So is each character that would reorder or hide the text
/// beside it.
pub fn name(path: &str) -> String {
    if !path.chars().any(unseen) {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len() + 8);
    for c in path.chars() {
        match c {
            c if !unseen(c) => out.push(c),
            c if (c as u32) < 0x100 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    out
}

/// Text that comes from the file under triage, for the report: a finding's
/// description, its matches, the reason a check was skipped. Escaped as a
/// file's name is, and with URLs, domains and IP addresses defanged, as the
/// evidence view writes them.
fn text(from_file: &str) -> String {
    evidence::defang(&name(from_file))
}

/// ANSI styling, or nothing at all when colour is off.
#[derive(Copy, Clone)]
pub struct Style {
    pub color: bool,
}

impl Style {
    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn good(self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn bad(self, text: &str) -> String {
        self.paint("1;31", text)
    }

    pub fn severity(self, severity: Severity, text: &str) -> String {
        let code = match severity {
            Severity::Crit => "1;31",
            Severity::High => "31",
            Severity::Med => "33",
            Severity::Low => "36",
            Severity::Info => "2",
        };
        self.paint(code, text)
    }
}

fn counts_line(style: Style, counts: &Counts) -> String {
    Severity::ALL_DESC
        .iter()
        .map(|&s| {
            let text = format!("{} {}", s.as_str(), counts.get(s));
            if counts.get(s) > 0 {
                style.severity(s, &text)
            } else {
                style.dim(&text)
            }
        })
        .collect::<Vec<_>>()
        .join("  ")
}

fn seconds(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{:.2} s", ms as f64 / 1000.0)
    }
}

/// `with_evidence`: the report shows what each finding matched, and the
/// header says how that is written.
pub fn header(
    style: Style,
    doc: &ScanDocument,
    baseline: Option<&str>,
    with_evidence: bool,
) -> String {
    let mut out = format!(
        "{}  profile {}  threshold {}  {} file{}\n",
        style.bold(&format!("{} {}", doc.tool, doc.tool_version)),
        doc.profile,
        doc.threshold,
        doc.artifact_count,
        if doc.artifact_count == 1 { "" } else { "s" },
    );
    if let Some(note) = baseline {
        let _ = writeln!(out, "{}", style.dim(note));
    }
    if with_evidence {
        for line in evidence::legend().lines() {
            let _ = writeln!(out, "{}", style.dim(line));
        }
    }
    out
}

/// One artifact's section. `quiet` prints the verdict line only.
/// `with_evidence` puts under each finding what it matched, in place of the
/// line of samples.
pub fn artifact(
    style: Style,
    a: &Artifact,
    threshold: Severity,
    with_baseline: bool,
    quiet: bool,
    with_evidence: bool,
) -> String {
    let mut out = String::new();
    let verdict = match a.verdict {
        Verdict::Flagged => style.bad("FLAGGED"),
        Verdict::Clear => style.good("CLEAR  "),
        Verdict::Unread => style.bold("UNREAD "),
    };
    if quiet {
        let detail = match a.verdict {
            Verdict::Unread => a
                .skipped
                .iter()
                .map(|skip| text(&skip.reason))
                .collect::<Vec<_>>()
                .join("; "),
            _ => counts_line(style, &a.counts),
        };
        let _ = writeln!(out, "{verdict}  {}  {detail}", name(&a.path));
        return out;
    }

    let _ = writeln!(out, "\n{}", style.bold(&name(&a.path)));
    if a.verdict == Verdict::Unread {
        for skip in &a.skipped {
            let _ = writeln!(out, "  {}  {}", style.dim("SKIP"), text(&skip.reason));
        }
        let _ = writeln!(out, "  {verdict}  not read, so neither flagged nor clear");
        return out;
    }
    let _ = writeln!(
        out,
        "  {}",
        style.dim(&format!(
            "{}  {}  sha256 {}",
            a.kind,
            human_size(a.size),
            a.sha256
        ))
    );

    let width = a
        .findings
        .iter()
        .map(|f| f.category.len())
        .max()
        .unwrap_or(0)
        .min(20);
    for f in &a.findings {
        let marker = if !with_baseline {
            ""
        } else if f.new {
            "+NEW "
        } else {
            "     "
        };
        let hits = if f.hits > 1 {
            style.dim(&format!("  ({} strings)", f.hits))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  {}{}  {:width$}  {}{hits}",
            style.bad(marker),
            style.severity(f.severity, &format!("{:<4}", f.severity.as_str())),
            f.category,
            text(&f.description),
        );
        if with_evidence {
            out.push_str(&evidence::render(style, f, 2 + marker.len() + 4 + 2));
        } else if !f.sample.is_empty() {
            let indent = 2 + marker.len() + 4 + 2 + width + 2;
            let _ = writeln!(out, "{:indent$}{}", "", style.dim(&sample_line(f)));
        }
    }
    for skip in &a.skipped {
        let _ = writeln!(
            out,
            "  {}  {:width$}  {}",
            style.dim("SKIP"),
            skip.check,
            style.dim(&text(&skip.reason))
        );
    }

    let mut tail = format!(
        "  {}   {}",
        counts_line(style, &a.counts),
        style.dim(&format!(
            "{} strings, {} of {} rules hit, {}",
            a.pool_strings,
            a.rules.hit,
            a.rules.loaded,
            seconds(a.elapsed_ms)
        ))
    );
    if a.in_baseline {
        let _ = write!(
            tail,
            "{}",
            style.dim(&format!(
                ", new {} resolved {}",
                a.new_since_baseline, a.resolved_since_baseline
            ))
        );
    }
    let _ = writeln!(out, "{tail}");
    let scope = if with_baseline { " new" } else { "" };
    match a.verdict {
        Verdict::Flagged => {
            let _ = writeln!(
                out,
                "  {verdict}  {}{scope} finding{} at or above {threshold}",
                a.at_or_above_threshold,
                if a.at_or_above_threshold == 1 {
                    ""
                } else {
                    "s"
                },
            );
        }
        Verdict::Clear => {
            let _ = writeln!(
                out,
                "  {}  nothing{scope} at or above {threshold}",
                style.good("CLEAR")
            );
        }
        // Written above, where the file's section ends early.
        Verdict::Unread => {}
    }
    out
}

/// The closing section: the files, run-level skips, totals. A long scan
/// names only its flagged files here.
pub fn summary(style: Style, doc: &ScanDocument, unchanged: usize, quiet: bool) -> String {
    let mut out = String::new();
    if !quiet {
        let _ = writeln!(out, "\n{}", style.bold("Summary"));
        let all = doc.artifacts.len() <= SUMMARY_LISTS_ALL;
        let mut clear = 0;
        if doc.artifacts.len() > 1 {
            for a in &doc.artifacts {
                let verdict = match a.verdict {
                    Verdict::Flagged => style.bad("FLAGGED"),
                    // Always named: a file that was not read must not be
                    // taken for one that is clear.
                    Verdict::Unread => style.bold("UNREAD "),
                    Verdict::Clear if all => style.good("CLEAR  "),
                    Verdict::Clear => {
                        clear += 1;
                        continue;
                    }
                };
                let _ = writeln!(out, "  {verdict}  {}", name(&a.path));
            }
        }
        if clear > 0 {
            let _ = writeln!(
                out,
                "  {}  {}",
                style.good("CLEAR  "),
                style.dim(&format!("{clear} files, not listed"))
            );
        }
    }
    for skip in &doc.skipped {
        let _ = writeln!(
            out,
            "  {}  {}: {}",
            style.dim("SKIP"),
            skip.check,
            style.dim(&text(&skip.reason))
        );
    }
    let count = |verdict| {
        doc.artifacts
            .iter()
            .filter(|a| a.verdict == verdict)
            .count()
    };
    let (flagged, unread) = (count(Verdict::Flagged), count(Verdict::Unread));
    let mut line = format!(
        "  {} file{}, {} flagged, {} clear",
        doc.artifact_count,
        if doc.artifact_count == 1 { "" } else { "s" },
        flagged,
        doc.artifact_count - flagged - unread
    );
    if unread > 0 {
        let _ = write!(line, ", {unread} not read");
    }
    if unchanged > 0 {
        let _ = write!(line, ", {unchanged} unchanged and left out");
    }
    let _ = writeln!(
        out,
        "{line}   {}   {}",
        counts_line(style, &doc.counts),
        style.dim(&seconds(doc.elapsed_ms))
    );
    let overall = match doc.overall_verdict {
        Verdict::Flagged => style.bad("FLAGGED"),
        Verdict::Clear | Verdict::Unread => style.good("CLEAR"),
    };
    let _ = write!(out, "  {overall}  threshold {}", doc.threshold);
    if unread > 0 {
        let _ = write!(
            out,
            "   {}",
            style.bold(&format!(
                "{unread} file{} not read: the verdict does not cover {}",
                if unread == 1 { "" } else { "s" },
                if unread == 1 { "it" } else { "them" }
            ))
        );
    }
    out.push('\n');
    out
}

#[derive(Serialize)]
struct ArtifactLine<'a> {
    r#type: &'static str,
    schema_version: u32,
    #[serde(flatten)]
    artifact: &'a Artifact,
}

#[derive(Serialize)]
struct SummaryLine<'a> {
    r#type: &'static str,
    schema_version: u32,
    tool: &'a str,
    tool_version: &'a str,
    generated: &'a str,
    profile: &'a str,
    threshold: Severity,
    overall_verdict: Verdict,
    artifact_count: usize,
    unread_count: usize,
    counts: Counts,
    #[serde(skip_serializing_if = "<[Skip]>::is_empty")]
    skipped: &'a [Skip],
    elapsed_ms: u64,
}

/// One file as one line of JSON: the artifact object of the JSON document,
/// with `"type": "artifact"` and the schema version in front.
pub fn ndjson_artifact(artifact: &Artifact) -> String {
    let mut line = serde_json::to_string(&ArtifactLine {
        r#type: "artifact",
        schema_version: SCHEMA_VERSION,
        artifact,
    })
    .unwrap_or_default();
    line.push('\n');
    line
}

/// The last line: the JSON document's own fields, without the artifacts.
pub fn ndjson_summary(doc: &ScanDocument) -> String {
    let mut line = serde_json::to_string(&SummaryLine {
        r#type: "summary",
        schema_version: doc.schema_version,
        tool: &doc.tool,
        tool_version: &doc.tool_version,
        generated: &doc.generated,
        profile: &doc.profile,
        threshold: doc.threshold,
        overall_verdict: doc.overall_verdict,
        artifact_count: doc.artifact_count,
        unread_count: doc.unread_count,
        counts: doc.counts,
        skipped: &doc.skipped,
        elapsed_ms: doc.elapsed_ms,
    })
    .unwrap_or_default();
    line.push('\n');
    line
}

/// Remove ANSI colour sequences (for the copy written with `-o`).
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for d in chars.by_ref() {
                if d == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_only_escapes() {
        let s = Style { color: true };
        let painted = format!(
            "{} plain {}",
            s.bad("FLAGGED"),
            s.severity(Severity::Med, "MED")
        );
        assert!(painted.contains('\x1b'));
        assert_eq!(strip_ansi(&painted), "FLAGGED plain MED");
        let plain = Style { color: false };
        assert_eq!(plain.bad("FLAGGED"), "FLAGGED");
    }

    fn finding(samples: &[&str]) -> Finding {
        Finding {
            severity: Severity::Med,
            category: "url".into(),
            description: "URL".into(),
            hits: samples.len() as u64,
            sample: samples.join(" "),
            samples: samples.iter().map(|s| s.to_string()).collect(),
            source: "rules:t.rules".into(),
            new: false,
            evidence: None,
        }
    }

    fn artifact(path: &str, findings: Vec<Finding>) -> Artifact {
        let mut counts = Counts::default();
        for f in &findings {
            counts.add(f.severity);
        }
        Artifact {
            path: path.into(),
            sha256: "00".repeat(32),
            size: 10,
            kind: "text".into(),
            imphash: None,
            verdict: if findings.is_empty() {
                Verdict::Clear
            } else {
                Verdict::Flagged
            },
            at_or_above_threshold: findings.len() as u32,
            in_baseline: false,
            new_since_baseline: 0,
            resolved_since_baseline: 0,
            counts,
            pool_strings: 1,
            rules: Default::default(),
            findings,
            skipped: Vec::new(),
            elapsed_ms: 1,
            ties: Default::default(),
        }
    }

    fn document(artifacts: Vec<Artifact>) -> ScanDocument {
        ScanDocument {
            schema_version: SCHEMA_VERSION,
            tool: "shingan".into(),
            tool_version: "0.0.0".into(),
            generated: "2026-01-01T00:00:00Z".into(),
            profile: "default".into(),
            threshold: Severity::Med,
            overall_verdict: Verdict::Flagged,
            artifact_count: artifacts.len(),
            unread_count: 0,
            counts: Counts::default(),
            skipped: vec![Skip::new("yara", "no rules")],
            elapsed_ms: 5,
            artifacts,
        }
    }

    #[test]
    fn samples_fill_one_line_and_the_rest_are_counted() {
        assert_eq!(
            sample_line(&finding(&["GetProcAddress", "LoadLibraryA"])),
            "GetProcAddress  LoadLibraryA"
        );
        let long = "x".repeat(100);
        let line = sample_line(&finding(&[&long, &long, "short"]));
        assert_eq!(line, format!("{long}  (+2 more)"));
        // One match longer than the line is cut, and says so.
        let huge = "y".repeat(500);
        let line = sample_line(&finding(&[&huge]));
        assert_eq!(line.chars().count(), SAMPLE_WIDTH + 1);
        assert!(line.ends_with('…'));
        // A finding from a check has only the joined text.
        let mut check = finding(&[]);
        check.sample = "z".repeat(300);
        assert_eq!(sample_line(&check).chars().count(), SAMPLE_WIDTH + 1);
    }

    #[test]
    fn matches_in_the_report_are_defanged_and_escaped() {
        let plain = Style { color: false };
        assert_eq!(
            sample_line(&finding(&[
                "http://a.example.test/x",
                "192.0.2.7",
                "C:\\Users\\a\\run.exe"
            ])),
            "hxxp://a[.]example[.]test/x  192[.]0[.]2[.]7  C:\\Users\\a\\run.exe"
        );
        // A check's own text, and the reason a check gave for a skip.
        let mut check = finding(&[]);
        check.description =
            "loads https://t.example.test/a\x1b[2J \u{2014} see \u{202e}txt.exe".into();
        check.sample = "ftp://f.example.test \x07 2001:db8::1".into();
        let mut a = artifact("a.bin", vec![check]);
        a.skipped.push(Skip {
            check: "capa".into(),
            reason: "capa said \x1b]0;t\x07 at http://s.example.test".into(),
        });
        let text = super::artifact(plain, &a, Severity::Med, false, false, false);
        assert!(
            text.contains(
                "loads hxxps://t[.]example[.]test/a\\x1b[2J \u{2014} see \\u{202e}txt.exe"
            ),
            "{text}"
        );
        assert!(
            text.contains("fxp://f[.]example[.]test \\x07 2001[:]db8[:][:]1"),
            "{text}"
        );
        assert!(
            text.contains("capa said \\x1b]0;t\\x07 at hxxp://s[.]example[.]test"),
            "{text}"
        );
        assert!(text.chars().all(|c| c == '\n' || !unseen(c)), "{text}");
        for live in ["http://", "https://", "ftp://", ".example.test"] {
            assert!(!text.contains(live), "{live}\n{text}");
        }
        // With the evidence view the description and the skip are the same.
        let with = super::artifact(plain, &a, Severity::Med, false, false, true);
        assert!(
            with.contains("loads hxxps://t[.]example[.]test/a\\x1b[2J"),
            "{with}"
        );
        assert!(with.contains("at hxxp://s[.]example[.]test"), "{with}");
    }

    #[test]
    fn characters_that_reorder_or_hide_text_are_escaped() {
        assert_eq!(name("invoice\u{202e}fdp.exe"), "invoice\\u{202e}fdp.exe");
        assert_eq!(
            name("a\u{200b}b\u{feff}c\u{ad}d"),
            "a\\u{200b}b\\u{feff}c\\xadd"
        );
        // Fillers that are drawn as nothing, and variation selectors.
        assert_eq!(
            name("a\u{34f}b\u{3164}c\u{ffa0}d\u{fe0f}e\u{e0100}f\u{180e}g\u{115f}"),
            "a\\u{34f}b\\u{3164}c\\u{ffa0}d\\u{fe0f}e\\u{e0100}f\\u{180e}g\\u{115f}"
        );
        // Letters outside ASCII are text and stay.
        assert_eq!(
            name("r\u{e9}sum\u{e9} \u{65e5}\u{672c}.pdf"),
            "r\u{e9}sum\u{e9} \u{65e5}\u{672c}.pdf"
        );
    }

    #[test]
    fn control_characters_in_a_file_name_are_escaped() {
        let plain = Style { color: false };
        let hostile = "dir/a\x1b[2J\x07b\nc\u{9b}d.bin";
        let shown = "dir/a\\x1b[2J\\x07b\\x0ac\\x9bd.bin";
        assert_eq!(name(hostile), shown);
        assert_eq!(
            name("docs/r\u{e9}sum\u{e9} 1.pdf"),
            "docs/r\u{e9}sum\u{e9} 1.pdf"
        );
        let doc = document(vec![
            artifact(hostile, vec![finding(&["x"])]),
            artifact("b.bin", Vec::new()),
        ]);
        let texts = [
            artifact_text(plain, &doc.artifacts[0], false),
            artifact_text(plain, &doc.artifacts[0], true),
            summary(plain, &doc, 0, false),
        ];
        for text in texts {
            assert!(text.contains(shown), "{text}");
            assert!(text.chars().all(|c| c == '\n' || !c.is_control()), "{text}");
        }
    }

    fn artifact_text(style: Style, a: &Artifact, quiet: bool) -> String {
        super::artifact(style, a, Severity::Med, false, quiet, false)
    }

    #[test]
    fn a_long_scan_lists_only_its_flagged_files() {
        let plain = Style { color: false };
        let few = document(vec![
            artifact("a.bin", vec![finding(&["x"])]),
            artifact("b.bin", Vec::new()),
        ]);
        let text = summary(plain, &few, 0, false);
        assert!(text.contains("FLAGGED  a.bin") && text.contains("CLEAR    b.bin"));

        let mut many: Vec<Artifact> = (0..30)
            .map(|i| artifact(&format!("clear-{i}.bin"), Vec::new()))
            .collect();
        many.push(artifact("bad.bin", vec![finding(&["x"])]));
        let text = summary(plain, &document(many), 0, false);
        assert!(text.contains("FLAGGED  bad.bin"), "{text}");
        assert!(!text.contains("clear-3.bin"), "{text}");
        assert!(text.contains("CLEAR    30 files, not listed"), "{text}");
    }

    #[test]
    fn ndjson_is_one_object_per_line_with_a_type() {
        let doc = document(vec![artifact("a.bin", vec![finding(&["x"])])]);
        let line = ndjson_artifact(&doc.artifacts[0]);
        assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["type"], "artifact");
        assert_eq!(value["schema_version"], SCHEMA_VERSION);
        assert_eq!(value["path"], "a.bin");
        assert_eq!(value["findings"][0]["category"], "url");
        // The same fields as the artifact in the JSON document.
        let whole = serde_json::to_value(&doc.artifacts[0]).unwrap();
        for (key, field) in whole.as_object().unwrap() {
            assert_eq!(&value[key], field, "{key}");
        }

        let line = ndjson_summary(&doc);
        assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["type"], "summary");
        assert_eq!(value["artifact_count"], 1);
        assert_eq!(value["skipped"][0]["check"], "yara");
        assert!(value.get("artifacts").is_none());
        let whole = serde_json::to_value(&doc).unwrap();
        for (key, field) in whole.as_object().unwrap() {
            if key != "artifacts" {
                assert_eq!(&value[key], field, "{key}");
            }
        }
    }
}
