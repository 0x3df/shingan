//! Pattern rules: `rules.d/*.rules`.
//!
//! ```text
//! SEVERITY@@category@@pattern[@@description]   # CRIT HIGH MED LOW INFO
//! OK@@name@@pattern[@@category]                # suppress a known-benign match
//! ```
//!
//! Patterns are case-insensitive regular expressions matched against each
//! string in the pool. An `OK` line drops any match whose text it matches,
//! for every rule, or only for the rules of the category it names; a rule
//! whose every match is dropped reports nothing.
//!
//! A pool holds hundreds of thousands of short strings, and starting a
//! search on each one costs more than the search. So a rule first runs once
//! over the whole pool, with `^` and `$` meaning the start and end of a
//! string, to find the strings it could match. Only those are then matched
//! one at a time. See [`RuleSet::apply`].

use crate::evidence::{Evidence, KEPT, Match, Place};
use crate::finding::{Finding, RuleStats};
use crate::severity::Severity;
use crate::strings::{Origin, Pool, Source};
use regex::bytes::{Regex, RegexBuilder};
use std::path::Path;

/// The rule files compiled into the binary.
pub const BUILTIN: [(&str, &str); 6] = [
    (
        "10-attribution.rules",
        include_str!("../rules.d/10-attribution.rules"),
    ),
    (
        "20-behavior.rules",
        include_str!("../rules.d/20-behavior.rules"),
    ),
    (
        "30-infrastructure.rules",
        include_str!("../rules.d/30-infrastructure.rules"),
    ),
    (
        "40-identifiers.rules",
        include_str!("../rules.d/40-identifiers.rules"),
    ),
    (
        "50-technique.rules",
        include_str!("../rules.d/50-technique.rules"),
    ),
    (
        "90-known-good.rules",
        include_str!("../rules.d/90-known-good.rules"),
    ),
];

/// Pool strings sampled per finding, and the length each match is cut to.
const SAMPLE_LINES: usize = 3;
const SAMPLE_LEN: usize = 100;
/// Samples kept per finding, however many matches one string holds.
const SAMPLE_MOST: usize = 8;
/// Compiled-size ceiling per pattern; generous for the bounded repeats rules use.
const SIZE_LIMIT: usize = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub severity: Severity,
    pub category: String,
    pub pattern: String,
    pub description: String,
    /// File the rule came from, and its line there.
    pub file: String,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allow {
    pub name: String,
    pub pattern: String,
    /// The one rule category it applies to; `None` for all of them.
    pub only: Option<String>,
    pub file: String,
}

/// A line that could not be used, with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadLine {
    pub file: String,
    pub line: usize,
    pub reason: String,
}

#[derive(Default)]
struct Parsed {
    rules: Vec<Rule>,
    /// Each rule's compiled pattern, in step with `rules`.
    regexes: Vec<Regex>,
    allows: Vec<Allow>,
    allow_regexes: Vec<Regex>,
    bad: Vec<BadLine>,
}

fn compile(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .unicode(false)
        .size_limit(SIZE_LIMIT)
        .build()
}

/// The pattern for a search over the whole pool, where every string ends in
/// a line feed: `^` and `$` match at the start and end of each string.
///
/// `None` when such a search could miss a string the pattern matches alone:
/// it asserts the start or end of the text itself (`\A`, `\z`, or `^` and
/// `$` with multi-line mode switched off inside the pattern). Every other
/// assertion reads the same on a string alone and on that string inside the
/// pool, because the bytes next to it there are line feeds.
fn compile_for_pool(pattern: &str) -> Option<Regex> {
    use regex_syntax::hir::Look;
    let hir = regex_syntax::ParserBuilder::new()
        .case_insensitive(true)
        .unicode(false)
        .utf8(false)
        .multi_line(true)
        .build()
        .parse(pattern)
        .ok()?;
    let looks = hir.properties().look_set();
    if looks.contains(Look::Start) || looks.contains(Look::End) {
        return None;
    }
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .unicode(false)
        .multi_line(true)
        .size_limit(SIZE_LIMIT)
        .build()
        .ok()
}

/// What one rule has found so far in a pool.
#[derive(Default)]
struct Tally {
    hits: u64,
    suppressed: u64,
    sampled_lines: usize,
    samples: Vec<String>,
    /// Where each sample was found: the pool byte its string starts at, and
    /// the match's range in that string.
    spots: Vec<(usize, usize, usize)>,
}

fn parse_file(name: &str, text: &str, out: &mut Parsed) {
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut bad = |reason: String| {
            out.bad.push(BadLine {
                file: name.to_string(),
                line: idx + 1,
                reason,
            })
        };
        let mut parts = line.splitn(4, "@@");
        let head = parts.next().unwrap_or_default();
        let (Some(category), Some(pattern)) = (parts.next(), parts.next()) else {
            bad("expected SEVERITY@@category@@pattern[@@description]".into());
            continue;
        };
        if pattern.is_empty() {
            bad("empty pattern".into());
            continue;
        }
        let regex = match compile(pattern) {
            Ok(regex) => regex,
            Err(err) => {
                bad(format!("invalid pattern [{pattern}]: {err}"));
                continue;
            }
        };
        if head == "OK" {
            let only = parts.next().filter(|c| !c.is_empty());
            // A category is one word. Anything else here is a mistake, most
            // likely a description, and must not turn into an OK line that
            // matches no rule and so does nothing.
            if only.is_some_and(|c| c.bytes().any(|b| b.is_ascii_whitespace())) {
                bad(
                    "the fourth field of an OK line is the one category it applies to, \
                     as in OK@@name@@pattern@@url"
                        .into(),
                );
                continue;
            }
            out.allow_regexes.push(regex);
            out.allows.push(Allow {
                name: category.to_string(),
                pattern: pattern.to_string(),
                only: only.map(str::to_string),
                file: name.to_string(),
            });
            continue;
        }
        let severity = match head.parse::<Severity>() {
            Ok(s) => s,
            Err(err) => {
                bad(err);
                continue;
            }
        };
        out.regexes.push(regex);
        out.rules.push(Rule {
            severity,
            category: category.to_string(),
            pattern: pattern.to_string(),
            description: parts.next().unwrap_or(category).to_string(),
            file: name.to_string(),
            line: idx + 1,
        });
    }
}

pub struct RuleSet {
    rules: Vec<Rule>,
    regexes: Vec<Regex>,
    /// Each rule's pattern for a search over the whole pool; `None` for a
    /// rule that has to be matched one string at a time.
    pool_regexes: Vec<Option<Regex>>,
    allows: Vec<Allow>,
    allow_regexes: Vec<Regex>,
    /// For each rule, the `OK` lines that apply to it.
    rule_allows: Vec<Vec<usize>>,
    bad: Vec<BadLine>,
}

impl RuleSet {
    fn build(parsed: Parsed) -> Result<Self, String> {
        let pool_regexes = parsed
            .rules
            .iter()
            .map(|r| compile_for_pool(&r.pattern))
            .collect();
        let rule_allows = parsed
            .rules
            .iter()
            .map(|rule| {
                (0..parsed.allows.len())
                    .filter(|&i| {
                        parsed.allows[i]
                            .only
                            .as_ref()
                            .is_none_or(|only| *only == rule.category)
                    })
                    .collect()
            })
            .collect();
        Ok(RuleSet {
            rules: parsed.rules,
            regexes: parsed.regexes,
            pool_regexes,
            rule_allows,
            allows: parsed.allows,
            allow_regexes: parsed.allow_regexes,
            bad: parsed.bad,
        })
    }

    /// The rules compiled into the binary.
    pub fn builtin() -> Self {
        let mut parsed = Parsed::default();
        for (name, text) in BUILTIN {
            parse_file(name, text, &mut parsed);
        }
        Self::build(parsed).expect("built-in rules compile")
    }

    /// Built-in rules (unless `builtin` is false) plus every `*.rules` file in `dirs`.
    pub fn load(builtin: bool, dirs: &[impl AsRef<Path>]) -> Result<Self, String> {
        let mut parsed = Parsed::default();
        if builtin {
            for (name, text) in BUILTIN {
                parse_file(name, text, &mut parsed);
            }
        }
        for dir in dirs {
            let dir = dir.as_ref();
            let mut files: Vec<_> = std::fs::read_dir(dir)
                .map_err(|e| format!("cannot read rules directory {}: {e}", dir.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "rules"))
                .collect();
            files.sort();
            if files.is_empty() {
                return Err(format!("no *.rules files in {}", dir.display()));
            }
            for file in files {
                let text = std::fs::read_to_string(&file)
                    .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
                let name = file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                parse_file(&name, &text, &mut parsed);
            }
        }
        Self::build(parsed)
    }

    pub fn from_text(name: &str, text: &str) -> Result<Self, String> {
        let mut parsed = Parsed::default();
        parse_file(name, text, &mut parsed);
        Self::build(parsed)
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn allows(&self) -> &[Allow] {
        &self.allows
    }

    pub fn bad_lines(&self) -> &[BadLine] {
        &self.bad
    }

    fn allowed(&self, idx: usize, text: &[u8]) -> bool {
        self.rule_allows[idx]
            .iter()
            .any(|&i| self.allow_regexes[i].is_match(text))
    }

    /// Match one rule against one pool string, which starts at byte `at`
    /// of the pool.
    fn judge(&self, idx: usize, at: usize, line: &[u8], tally: &mut Tally) {
        let check_allows = !self.rule_allows[idx].is_empty();
        let want_sample = tally.sampled_lines < SAMPLE_LINES;
        if !check_allows && !want_sample {
            if self.regexes[idx].is_match(line) {
                tally.hits += 1;
            }
            return;
        }
        let (mut seen, mut kept, mut fresh) = (0usize, 0usize, false);
        for m in self.regexes[idx].find_iter(line) {
            seen += 1;
            if check_allows && self.allowed(idx, m.as_bytes()) {
                continue;
            }
            kept += 1;
            if !want_sample {
                break;
            }
            // The same text again says nothing new.
            let text = String::from_utf8_lossy(m.as_bytes());
            let text = crate::util::truncate_chars(&text, SAMPLE_LEN);
            if tally.samples.len() < SAMPLE_MOST && !tally.samples.iter().any(|s| s == text) {
                tally.samples.push(text.to_string());
                tally.spots.push((at, m.start(), m.end()));
                fresh = true;
            }
        }
        if kept > 0 {
            tally.hits += 1;
            if fresh {
                tally.sampled_lines += 1;
            }
        } else if seen > 0 {
            tally.suppressed += 1;
        }
    }

    /// Run one rule over the pool.
    ///
    /// The search over the whole pool only picks candidates: a match there
    /// can span two strings, which no rule may do. Every string a match
    /// touches is then matched alone, and that result is the one that
    /// counts. No string the rule matches alone is skipped: the same match
    /// exists in the pool at the same bytes, so the search finds it, or
    /// finds an earlier match that touches the same string.
    fn tally(&self, idx: usize, pool: &Pool) -> Tally {
        let mut tally = Tally::default();
        let Some(scan) = &self.pool_regexes[idx] else {
            for (at, line) in pool.lines_at() {
                self.judge(idx, at, line, &mut tally);
            }
            return tally;
        };
        let buf = pool.as_bytes();
        let mut pos = 0usize;
        while pos < buf.len() {
            let Some(m) = scan.find_at(buf, pos) else {
                break;
            };
            if m.start() >= buf.len() {
                break;
            }
            // From the start of the first string touched to the line feed
            // that ends the last one.
            let first = memchr::memrchr(b'\n', &buf[..m.start()]).map_or(0, |i| i + 1);
            let last = m.end().max(m.start() + 1) - 1;
            let end = memchr::memchr(b'\n', &buf[last..]).map_or(buf.len(), |i| last + i);
            let mut at = first;
            for line in buf[first..end].split(|&b| b == b'\n') {
                if !line.is_empty() {
                    self.judge(idx, at, line, &mut tally);
                }
                at += line.len() + 1;
            }
            pos = end + 1;
        }
        tally
    }

    /// What a rule's samples matched: each match with its place and the
    /// bytes around it. `data` is the file the pool was built from.
    fn evidence(&self, rule: &Rule, tally: &Tally, pool: &Pool, data: &[u8]) -> Evidence {
        let matches = tally
            .spots
            .iter()
            .take(KEPT)
            .map(|&(at, start, end)| {
                let line = pool.line_at(at);
                match pool.origin(at) {
                    Some(Origin {
                        source: Source::File,
                        offset: Some(offset),
                        wide,
                    }) => {
                        let width = if wide { 2 } else { 1 };
                        Match::in_file(
                            data,
                            "",
                            offset as usize + start * width,
                            (end - start) * width,
                            wide,
                        )
                    }
                    Some(Origin {
                        source: Source::Inner(label),
                        offset,
                        wide,
                    }) => {
                        let width = if wide { 2 } else { 1 };
                        let place = Place::Inner {
                            label: label.clone(),
                            offset: offset.map(|o| o + (start * width) as u64),
                        };
                        Match::in_text(line, start..end, place, wide)
                    }
                    Some(Origin {
                        source: Source::Derived(label),
                        ..
                    }) => {
                        let place = Place::Derived {
                            label: label.clone(),
                        };
                        Match::in_text(line, start..end, place, false)
                    }
                    Some(Origin {
                        source: Source::Decoded { how, offset, len },
                        ..
                    }) => {
                        let place = Place::decoded(data, how, *offset, *len);
                        Match::in_text(line, start..end, place, false)
                    }
                    _ => {
                        let place = Place::Derived {
                            label: "the file's strings".to_string(),
                        };
                        Match::in_text(line, start..end, place, false)
                    }
                }
            })
            .collect();
        Evidence {
            pattern: Some(rule.pattern.clone()),
            line: Some(rule.line),
            matches,
            ..Evidence::default()
        }
    }

    /// Run every rule over the pool. Findings come back in rule order.
    pub fn apply(&self, pool: &Pool) -> (Vec<Finding>, RuleStats) {
        self.apply_to(pool, None)
    }

    /// As [`RuleSet::apply`], and every finding carries what it matched.
    /// `pool` is a [`Pool::tracked`] pool of the file `data`.
    pub fn apply_with_evidence(&self, pool: &Pool, data: &[u8]) -> (Vec<Finding>, RuleStats) {
        self.apply_to(pool, Some(data))
    }

    fn apply_to(&self, pool: &Pool, data: Option<&[u8]>) -> (Vec<Finding>, RuleStats) {
        let mut stats = RuleStats {
            loaded: self.rules.len() as u32,
            ..RuleStats::default()
        };
        let mut findings = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            let tally = self.tally(idx, pool);
            if tally.hits == 0 {
                if tally.suppressed > 0 {
                    stats.suppressed += 1;
                }
                continue;
            }
            stats.hit += 1;
            let evidence = data.map(|data| Box::new(self.evidence(rule, &tally, pool, data)));
            findings.push(Finding {
                severity: rule.severity,
                category: rule.category.clone(),
                description: rule.description.clone(),
                hits: tally.hits,
                sample: tally.samples.join(" "),
                samples: tally.samples,
                source: format!("rules:{}", rule.file),
                new: false,
                evidence,
            });
        }
        (findings, stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(lines: &[&str]) -> Pool {
        let mut p = Pool::new();
        for l in lines {
            p.push(l);
        }
        p
    }

    #[test]
    fn builtin_rules_load() {
        let set = RuleSet::builtin();
        assert_eq!(set.rules().len(), 45);
        assert!(set.bad_lines().is_empty(), "{:?}", set.bad_lines());
        assert!(set.allows().iter().all(|a| a.only.is_some()));
    }

    #[test]
    fn parses_descriptions_and_defaults() {
        let set = RuleSet::from_text(
            "t.rules",
            "# comment\n\nHIGH@@a@@foo@@Has a description@@with separators\r\nLOW@@b@@bar\n",
        )
        .unwrap();
        assert_eq!(
            set.rules()[0].description,
            "Has a description@@with separators"
        );
        assert_eq!(set.rules()[1].description, "b");
        assert_eq!(set.rules()[1].severity, Severity::Low);
    }

    #[test]
    fn bad_lines_are_reported_not_fatal() {
        let set = RuleSet::from_text(
            "t.rules",
            "HIGH@@only-two\nLOUD@@a@@x\nMED@@b@@(unclosed\nMED@@c@@fine\n",
        )
        .unwrap();
        assert_eq!(set.rules().len(), 1);
        let lines: Vec<usize> = set.bad_lines().iter().map(|b| b.line).collect();
        assert_eq!(lines, [1, 2, 3]);
    }

    #[test]
    fn counts_strings_and_samples_three() {
        let set =
            RuleSet::from_text("t.rules", "MED@@url@@https?://[a-z0-9.-]{4,}@@URL\n").unwrap();
        let p = pool(&[
            "see http://a.example.test and HTTP://B.EXAMPLE.TEST",
            "nothing here",
            "https://c.example.test/x",
            "http://d.example.test",
            "http://e.example.test",
        ]);
        let (findings, stats) = set.apply(&p);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].hits, 4);
        assert_eq!(
            findings[0].samples,
            [
                "http://a.example.test",
                "HTTP://B.EXAMPLE.TEST",
                "https://c.example.test",
                "http://d.example.test"
            ]
        );
        assert_eq!(findings[0].source, "rules:t.rules");
        assert_eq!((stats.loaded, stats.hit, stats.suppressed), (1, 1, 0));
    }

    #[test]
    fn ok_lines_suppress_matches() {
        let text = "MED@@url@@https?://[a-z0-9.-]{4,}@@URL\n\
                    LOW@@word@@symbols\n\
                    OK@@ms-symbols@@msdl\\.microsoft\\.com\n";
        let set = RuleSet::from_text("t.rules", text).unwrap();

        // Every URL match is allow-listed: the URL rule reports nothing, but
        // other rules still see the string.
        let (findings, stats) = set.apply(&pool(&["http://msdl.microsoft.com/download/symbols"]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, "word");
        assert_eq!(stats.suppressed, 1);

        // One allow-listed and one other URL: only the other is counted and sampled.
        let (findings, _) = set.apply(&pool(&[
            "http://msdl.microsoft.com/download",
            "http://other.example.test/",
        ]));
        let url = findings.iter().find(|f| f.category == "url").unwrap();
        assert_eq!(url.hits, 1);
        assert_eq!(url.samples, ["http://other.example.test"]);
    }

    #[test]
    fn an_ok_line_with_a_category_applies_to_that_category_only() {
        let text = "MED@@url@@https?://[a-z0-9.-]{4,}@@URL\n\
                    LOW@@host@@[a-z]+\\.example\\.test\n\
                    OK@@ours@@files\\.example\\.test@@url\n";
        let set = RuleSet::from_text("t.rules", text).unwrap();
        assert_eq!(set.allows()[0].only.as_deref(), Some("url"));
        let (findings, stats) = set.apply(&pool(&["http://files.example.test/a"]));
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].category, "host");
        assert_eq!(stats.suppressed, 1);
    }

    #[test]
    fn a_description_on_an_ok_line_is_a_bad_line() {
        let text = "MED@@url@@https?://[a-z0-9.-]{4,}\n\
                    OK@@ours@@files\\.example\\.test@@our own file server\n";
        let set = RuleSet::from_text("t.rules", text).unwrap();
        assert!(set.allows().is_empty());
        assert_eq!(set.bad_lines().len(), 1);
        assert!(set.bad_lines()[0].reason.contains("OK@@name@@pattern@@url"));
    }

    #[test]
    fn a_sample_is_shown_once() {
        let set = RuleSet::from_text("t.rules", "MED@@url@@https?://[a-z0-9.-]{4,}\n").unwrap();
        let (findings, _) = set.apply(&pool(&[
            "http://one.example.test/a",
            "http://one.example.test/b",
            "http://one.example.test/c http://two.example.test",
            "http://one.example.test/d",
            "http://three.example.test",
            "http://four.example.test",
            "http://five.example.test",
        ]));
        assert_eq!(findings[0].hits, 7);
        assert_eq!(
            findings[0].samples,
            [
                "http://one.example.test",
                "http://two.example.test",
                "http://three.example.test"
            ]
        );
    }

    #[test]
    fn evidence_gives_each_match_its_place_in_the_file() {
        let set = RuleSet::from_text(
            "t.rules",
            "# a comment\nMED@@url@@https?://[a-z0-9.-]{4,}@@URL\n",
        )
        .unwrap();
        let mut data = b"\x00\x01\x02see http://a.example.test now\x00\x00".to_vec();
        let wide_at = data.len();
        data.extend(
            "to https://w.example.test"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        data.extend([0xff, 0xfe, 0xfd]);
        let mut pool = Pool::tracked(&data);
        pool.derived("a decoder");
        pool.push("decoded http://d.example.test/x");
        pool.inner("member.txt");
        pool.add_bytes(b"\x01\x02\x03\x04in http://i.example.test");

        let (findings, _) = set.apply_with_evidence(&pool, &data);
        assert_eq!(findings.len(), 1);
        let evidence = findings[0].evidence.as_deref().expect("evidence");
        assert_eq!(evidence.pattern.as_deref(), Some("https?://[a-z0-9.-]{4,}"));
        assert_eq!(evidence.line, Some(2));
        // Samples come from the first three strings that match.
        let got: Vec<(Place, bool, &[u8])> = evidence
            .matches
            .iter()
            .map(|m| (m.place.clone(), m.wide, m.bytes.as_slice()))
            .collect();
        let wide: Vec<u8> = "https://w.example.test"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            got,
            [
                (
                    Place::File { offset: 7 },
                    false,
                    &b"http://a.example.test"[..]
                ),
                (
                    Place::File {
                        offset: wide_at as u64 + 6
                    },
                    true,
                    &wide[..]
                ),
                (
                    Place::Derived {
                        label: "a decoder".into()
                    },
                    false,
                    &b"http://d.example.test"[..]
                ),
            ]
        );
        // The offsets are where the text is, and the context is the file's.
        assert_eq!(&data[7..28], b"http://a.example.test");
        assert_eq!(evidence.matches[0].before, b"\x00\x01\x02see ");
        assert_eq!(&data[wide_at + 6..wide_at + 8], b"h\0");
        assert_eq!(evidence.matches[2].before, b"decoded ");
        assert_eq!(evidence.matches[2].after, b"/x");
        // Without evidence the findings are the same, less the evidence.
        let (plain, _) = set.apply(&pool);
        assert!(plain[0].evidence.is_none());
        assert_eq!(
            (plain[0].hits, &plain[0].samples),
            (findings[0].hits, &findings[0].samples)
        );

        // Text a decoder rebuilt: the decoder, and the file's bytes it read.
        let mut pool = Pool::tracked(b"");
        pool.decoded("read backwards", 3, 9);
        pool.push("from http://r.example.test");
        let (findings, _) = set.apply_with_evidence(&pool, &data);
        let m = &findings[0].evidence.as_deref().unwrap().matches[0];
        assert_eq!(
            m.place,
            Place::Decoded {
                how: "read backwards".into(),
                offset: 3,
                len: 9,
                bytes: data[3..12].to_vec(),
            }
        );
        assert_eq!(m.bytes, b"http://r.example.test");

        // Content found inside the file: its name and the offset in it.
        let mut pool = Pool::tracked(b"");
        pool.inner("member.txt");
        pool.add_bytes(b"\x01\x02\x03\x04in http://i.example.test");
        let (findings, _) = set.apply_with_evidence(&pool, b"");
        let m = &findings[0].evidence.as_deref().unwrap().matches[0];
        assert_eq!(
            m.place,
            Place::Inner {
                label: "member.txt".into(),
                offset: Some(7)
            }
        );
        assert_eq!(
            (m.before.as_slice(), m.bytes.as_slice()),
            (&b"in "[..], &b"http://i.example.test"[..])
        );
    }

    #[test]
    fn patterns_do_not_cross_strings() {
        let set = RuleSet::from_text("t.rules", "MED@@x@@alpha[^\\x00]{0,10}beta\n").unwrap();
        let (findings, _) = set.apply(&pool(&["alpha", "beta"]));
        assert!(findings.is_empty());
    }

    /// The rules as first applied: every rule against every string, one at
    /// a time. Slow, and plainly right, so `apply` is held to it.
    fn apply_reference(set: &RuleSet, pool: &Pool) -> Vec<(String, u64, Vec<String>, u64)> {
        let mut got = Vec::new();
        for (idx, rule) in set.rules.iter().enumerate() {
            let mut tally = Tally::default();
            for (at, line) in pool.lines_at() {
                set.judge(idx, at, line, &mut tally);
            }
            if tally.hits > 0 || tally.suppressed > 0 {
                got.push((
                    rule.category.clone(),
                    tally.hits,
                    tally.samples,
                    tally.suppressed,
                ));
            }
        }
        got
    }

    fn applied(set: &RuleSet, pool: &Pool) -> Vec<(String, u64, Vec<String>, u64)> {
        (0..set.rules.len())
            .map(|idx| (idx, set.tally(idx, pool)))
            .filter(|(_, t)| t.hits > 0 || t.suppressed > 0)
            .map(|(idx, t)| {
                (
                    set.rules[idx].category.clone(),
                    t.hits,
                    t.samples,
                    t.suppressed,
                )
            })
            .collect()
    }

    const TRICKY: &str = "MED@@space@@alpha\\s+beta\n\
        MED@@any@@begin[^x]{0,20}finish\n\
        MED@@start@@^start here\n\
        MED@@end@@the end$\n\
        MED@@both@@^whole$\n\
        MED@@text-start@@\\Aonly first\n\
        MED@@text-end@@only last\\z\n\
        MED@@no-multi@@(?-m)^strict$\n\
        MED@@word@@\\bedge\\b\n\
        MED@@empty@@q*\n\
        MED@@url@@https?://[a-z0-9.-]{4,}\n\
        MED@@many@@a\n";

    fn tricky_lines() -> Vec<&'static str> {
        vec![
            "alpha",
            "beta",
            "alpha   beta",
            "begin",
            "finish",
            "begin and finish",
            "start here",
            "not a start here",
            "start here and more",
            "the end",
            "the end is not here",
            "whole",
            "whole lot",
            "only first",
            "it is only last",
            "strict",
            "edge",
            "hedge",
            "edge case",
            "edge",
            "http://a.example.test and http://b.example.test",
            "a a a a",
            "banana",
            "a",
            "http://msdl.example.test/symbols",
            "zzz",
            "whole",
        ]
    }

    #[test]
    fn pool_search_equals_matching_every_string_alone() {
        let lines = tricky_lines();
        for allows in ["", "OK@@sym@@msdl\\.example\\.test\nOK@@a@@^a$\n"] {
            let set = RuleSet::from_text("t.rules", &format!("{TRICKY}{allows}")).unwrap();
            assert!(set.bad_lines().is_empty(), "{:?}", set.bad_lines());
            // Rotate the strings, so each one is first, last and in between.
            for shift in 0..lines.len() {
                let mut rotated = lines.clone();
                rotated.rotate_left(shift);
                let p = pool(&rotated);
                assert_eq!(
                    applied(&set, &p),
                    apply_reference(&set, &p),
                    "shift {shift}, allows {allows:?}"
                );
            }
        }
    }

    #[test]
    fn rules_that_assert_the_text_itself_are_matched_one_string_at_a_time() {
        let set = RuleSet::from_text("t.rules", TRICKY).unwrap();
        let alone: Vec<&str> = set
            .rules
            .iter()
            .zip(&set.pool_regexes)
            .filter(|(_, re)| re.is_none())
            .map(|(r, _)| r.category.as_str())
            .collect();
        assert_eq!(alone, ["text-start", "text-end", "no-multi"]);
        // Each still matches a string in the middle of a pool.
        let (findings, _) = set.apply(&pool(&["zzz", "only first", "only last", "strict", "zzz"]));
        let cats: Vec<&str> = findings.iter().map(|f| f.category.as_str()).collect();
        for cat in alone {
            assert!(cats.contains(&cat), "{cat}: {cats:?}");
        }
    }

    #[test]
    fn every_built_in_rule_uses_the_pool_search() {
        let set = RuleSet::builtin();
        assert!(set.pool_regexes.iter().all(Option::is_some));
    }

    #[test]
    fn anchors_mean_the_string_not_the_pool() {
        let set = RuleSet::from_text("t.rules", "MED@@a@@^exact$\nMED@@b@@\\s\n").unwrap();
        let (findings, _) = set.apply(&pool(&["exact", "not exact", "exactly", "nospace"]));
        assert_eq!(findings.len(), 2);
        assert_eq!((findings[0].category.as_str(), findings[0].hits), ("a", 1));
        // The line feeds between pool strings are not white space in any of them.
        assert_eq!((findings[1].category.as_str(), findings[1].hits), ("b", 1));
    }
}
