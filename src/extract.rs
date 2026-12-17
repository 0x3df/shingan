//! Pull indicator lists out of logs, reports and text dumps.
//!
//! Where `scan` judges a file, `extract` just lists what is in it: IP
//! addresses, URLs, hashes, base64 blobs, named objects and email
//! addresses, deduplicated, with a frequency count for IPs.

use crate::strings::Pool;
use regex::bytes::{Regex, RegexBuilder};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Serialize)]
pub struct Indicators {
    pub ips: BTreeSet<String>,
    pub urls: BTreeSet<String>,
    pub hashes: BTreeSet<String>,
    pub base64: BTreeSet<String>,
    pub mutexes: BTreeSet<String>,
    pub emails: BTreeSet<String>,
    /// How many strings each IP address appears in.
    pub ip_frequency: BTreeMap<String, u64>,
}

pub struct Extractor {
    ip: Regex,
    url: Regex,
    hash: Regex,
    base64: Regex,
    mutex: Regex,
    email: Regex,
}

fn re(pattern: &str, case_insensitive: bool) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .unicode(false)
        .build()
        .expect("extract pattern")
}

impl Default for Extractor {
    fn default() -> Self {
        Extractor {
            ip: re(r"\b([0-9]{1,3}\.){3}[0-9]{1,3}\b", false),
            url: re(r#"https?://[^"' >)]+"#, true),
            hash: re(r"\b([a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", true),
            base64: re(r"[A-Za-z0-9+/]{30,}={0,2}", false),
            mutex: re(r"(Global|Local)\\[ -~]{3,}", false),
            email: re(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", true),
        }
    }
}

impl Extractor {
    /// Add the indicators found in one file's bytes.
    pub fn feed(&self, data: &[u8], into: &mut Indicators) {
        let pool = Pool::from_bytes(data);
        let text = |m: regex::bytes::Match| String::from_utf8_lossy(m.as_bytes()).into_owned();
        for line in pool.lines() {
            for m in self.ip.find_iter(line) {
                let ip = text(m);
                if ip.split('.').all(|octet| octet.parse::<u8>().is_ok()) {
                    *into.ip_frequency.entry(ip.clone()).or_default() += 1;
                    into.ips.insert(ip);
                }
            }
            into.urls.extend(self.url.find_iter(line).map(text));
            into.hashes.extend(
                self.hash
                    .find_iter(line)
                    .map(|m| text(m).to_ascii_lowercase()),
            );
            into.base64.extend(self.base64.find_iter(line).map(text));
            into.mutexes.extend(self.mutex.find_iter(line).map(text));
            into.emails.extend(self.email.find_iter(line).map(text));
        }
    }
}

pub fn render_text(ind: &Indicators) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let lists: [(&str, &BTreeSet<String>); 6] = [
        ("ips", &ind.ips),
        ("urls", &ind.urls),
        ("hashes", &ind.hashes),
        ("base64", &ind.base64),
        ("mutexes", &ind.mutexes),
        ("emails", &ind.emails),
    ];
    for (name, list) in lists {
        let _ = writeln!(out, "{name} ({})", list.len());
        for item in list {
            let _ = writeln!(out, "  {item}");
        }
    }
    let mut ranked: Vec<(&String, &u64)> = ind.ip_frequency.iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let _ = writeln!(out, "ip-frequency (top {})", ranked.len().min(15));
    for (ip, n) in ranked.into_iter().take(15) {
        let _ = writeln!(out, "  {n:>6}  {ip}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_deduplicates() {
        let log = b"GET http://files.example.test/a.bin from 10.20.30.40\n\
            again 10.20.30.40 and 999.1.1.1 and 192.0.2.7\n\
            md5 D41D8CD98F00B204E9800998ECF8427E\n\
            mutex Global\\sample-mtx-01\n\
            contact analyst@example.test\n";
        let mut ind = Indicators::default();
        Extractor::default().feed(log, &mut ind);
        assert_eq!(
            ind.ips.iter().collect::<Vec<_>>(),
            ["10.20.30.40", "192.0.2.7"]
        );
        assert_eq!(ind.ip_frequency["10.20.30.40"], 2);
        assert_eq!(ind.urls.len(), 1);
        assert!(ind.hashes.contains("d41d8cd98f00b204e9800998ecf8427e"));
        assert!(ind.mutexes.contains("Global\\sample-mtx-01"));
        assert!(ind.emails.contains("analyst@example.test"));
        let text = render_text(&ind);
        assert!(text.contains("ips (2)") && text.contains("     2  10.20.30.40"));
    }
}
