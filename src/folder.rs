//! Checks across the files of one folder.
//!
//! A loader often comes as a kit: a program, something that makes it load
//! code, and the code or a payload in files of their own. Each file is
//! scanned alone, and some of them say little alone: an encrypted file
//! says nothing of what it holds. Here the files of one folder are read
//! together, and a file is judged by what the file beside it does.

use crate::finding::{Artifact, Finding, Out};
use crate::severity::Severity::High;
use crate::util::{printable_lossy, truncate_chars};
use std::path::Path;

const CHECK: &str = "folder";
/// A folder with more files than this is not read together: its files are
/// reported as each is scanned.
pub const MAX_FILES: usize = 2000;
/// Encrypted files in one folder that are taken for payloads. A folder
/// with more of them holds something else: a cache, a store.
const MAX_PAYLOADS: usize = 3;

/// Findings that make a file the loader of a kit, most telling first, and
/// what to call the file.
const LOADERS: [(&str, &str); 3] = [
    ("dotnet-loader", "a .NET loader"),
    ("clr-loader-source", "the source of a .NET loader"),
    (
        "clr-appdomain-manager",
        "a configuration that loads code into a program at start",
    ),
];

fn file_name(artifact: &Artifact) -> String {
    let name = Path::new(&artifact.path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    truncate_chars(&printable_lossy(name.as_bytes()), 80).to_owned()
}

fn has(artifact: &Artifact, category: &str) -> bool {
    artifact.findings.iter().any(|f| f.category == category)
}

fn finding(category: &str, text: String, beside: &Artifact, because: &str) -> Finding {
    let mut out = Out::default();
    out.add(High, category, CHECK, text);
    out.field(format!(
        "the file {} in the same folder: {because}",
        file_name(beside)
    ));
    out.findings.remove(0)
}

/// Read the files of one folder together and add what they say of each other.
pub fn check(files: &mut [Artifact]) {
    let names: Vec<String> = files.iter().map(file_name).collect();
    let mut added: Vec<(usize, Finding)> = Vec::new();

    // A configuration names an assembly: the assembly, and the program the
    // configuration belongs to.
    for (c, config) in files.iter().enumerate() {
        let Some(assembly) = &config.ties.loads_assembly else {
            continue;
        };
        let because = format!("it names the assembly {assembly} to load at start");
        for (s, sibling) in files.iter().enumerate() {
            if s == c || sibling.kind != "pe" {
                continue;
            }
            let stem = names[s]
                .rsplit_once('.')
                .map_or(names[s].as_str(), |(stem, _)| stem);
            let is_it = sibling
                .ties
                .assembly
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(assembly))
                || stem.eq_ignore_ascii_case(assembly);
            if is_it {
                let named = config
                    .ties
                    .loads_type
                    .as_ref()
                    .filter(|t| sibling.ties.managers.iter().any(|m| m == *t));
                added.push((
                    s,
                    finding(
                        "folder-loaded",
                        format!(
                            "{} makes the program it configures load this assembly at start{}",
                            names[c],
                            named.map_or(String::new(), |t| format!(
                                ", and {t} in it is the type named there"
                            ))
                        ),
                        config,
                        &because,
                    ),
                ));
            }
            let host = names[c]
                .len()
                .checked_sub(".config".len())
                .and_then(|at| names[c].split_at_checked(at))
                .filter(|(_, ext)| ext.eq_ignore_ascii_case(".config"))
                .map(|(host, _)| host);
            if host.is_some_and(|host| host.eq_ignore_ascii_case(&names[s])) {
                added.push((
                    s,
                    finding(
                        "folder-host",
                        format!(
                            "{}, beside it, makes this program load {assembly} at start: \
                             started from this folder, it runs that assembly's code before its own",
                            names[c]
                        ),
                        config,
                        &because,
                    ),
                ));
            }
        }
    }

    // An encrypted file beside a loader.
    let loader = LOADERS.iter().find_map(|(category, what)| {
        files
            .iter()
            .position(|f| has(f, category))
            .map(|at| (at, *what))
    });
    let payloads: Vec<usize> = files
        .iter()
        .enumerate()
        .filter(|(_, f)| has(f, "opaque-blob"))
        .map(|(at, _)| at)
        .collect();
    if let Some((at, what)) = loader
        && (1..=MAX_PAYLOADS).contains(&payloads.len())
    {
        for p in payloads {
            added.push((
                p,
                finding(
                    "folder-payload",
                    format!(
                        "an encrypted file beside {}, {what} — the payload it decrypts?",
                        names[at]
                    ),
                    &files[at],
                    what,
                ),
            ));
        }
    }

    for (at, finding) in added {
        files[at].add_finding(finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Counts, Ties, Verdict};
    use crate::severity::Severity::{self, Med};

    fn file(path: &str, kind: &str, findings: &[(Severity, &str)], ties: Ties) -> Artifact {
        let mut artifact = Artifact {
            path: path.into(),
            sha256: String::new(),
            size: 1,
            kind: kind.into(),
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
            ties,
        };
        for (severity, category) in findings {
            artifact.add_finding(Finding::check(*severity, category, "test", "found"));
        }
        artifact
    }

    fn config() -> Artifact {
        file(
            "kit/Host.exe.config",
            "text",
            &[(High, "clr-appdomain-manager")],
            Ties {
                loads_assembly: Some("Updater".into()),
                loads_type: Some("Updater.Init".into()),
                ..Ties::default()
            },
        )
    }

    fn added(file: &Artifact) -> Vec<(&str, &str)> {
        file.findings
            .iter()
            .filter(|f| f.source == "check:folder")
            .map(|f| (f.category.as_str(), f.description.as_str()))
            .collect()
    }

    #[test]
    fn a_kit_is_read_together() {
        let library = file(
            "kit/upd.dll",
            "pe",
            &[],
            Ties {
                assembly: Some("updater".into()),
                managers: vec!["Updater.Init".into()],
                ..Ties::default()
            },
        );
        let mut files = [
            file("kit/HOST.EXE", "pe", &[], Ties::default()),
            config(),
            library,
            file(
                "kit/data.bin",
                "data",
                &[(Med, "opaque-blob")],
                Ties::default(),
            ),
            file("kit/readme.txt", "text", &[], Ties::default()),
        ];
        check(&mut files);
        assert_eq!(
            added(&files[0]),
            [(
                "folder-host",
                "Host.exe.config, beside it, makes this program load Updater at start: started \
                 from this folder, it runs that assembly's code before its own"
            )]
        );
        assert!(added(&files[1]).is_empty());
        assert_eq!(
            added(&files[2]),
            [(
                "folder-loaded",
                "Host.exe.config makes the program it configures load this assembly at start, \
                 and Updater.Init in it is the type named there"
            )]
        );
        assert_eq!(
            added(&files[3]),
            [(
                "folder-payload",
                "an encrypted file beside Host.exe.config, a configuration that loads code into \
                 a program at start — the payload it decrypts?"
            )]
        );
        assert!(added(&files[4]).is_empty());
        // The counts and the order follow: the new finding is HIGH and first.
        assert_eq!((files[3].counts.high, files[3].counts.med), (1, 1));
        assert_eq!(files[3].findings[0].category, "folder-payload");
        assert!(files[3].findings[0].evidence.is_some());
    }

    #[test]
    fn an_assembly_is_matched_by_its_file_name_when_it_has_no_metadata() {
        let mut files = [
            config(),
            file("kit/Updater.dll", "pe", &[], Ties::default()),
            file("kit/Other.dll", "pe", &[], Ties::default()),
            file("kit/Updater.txt", "text", &[], Ties::default()),
        ];
        check(&mut files);
        assert_eq!(added(&files[1]).len(), 1);
        assert!(!added(&files[1])[0].1.contains("type named there"));
        assert!(added(&files[2]).is_empty() && added(&files[3]).is_empty());
    }

    #[test]
    fn the_most_telling_loader_is_the_one_named() {
        let mut files = [
            config(),
            file(
                "kit/a.dll",
                "pe",
                &[(High, "dotnet-loader")],
                Ties::default(),
            ),
            file(
                "kit/p.dat",
                "data",
                &[(Med, "opaque-blob")],
                Ties::default(),
            ),
        ];
        check(&mut files);
        assert_eq!(
            added(&files[2])[0].1,
            "an encrypted file beside a.dll, a .NET loader — the payload it decrypts?"
        );
    }

    #[test]
    fn encrypted_files_alone_or_in_number_are_left_as_they_were() {
        // No loader in the folder.
        let mut files = [
            file("d/a.bin", "data", &[(Med, "opaque-blob")], Ties::default()),
            file("d/b.exe", "pe", &[(Med, "pe-entropy")], Ties::default()),
        ];
        check(&mut files);
        assert!(files.iter().all(|f| added(f).is_empty()));

        // A loader, and more encrypted files than a kit has.
        let mut files = vec![config()];
        for n in 0..=MAX_PAYLOADS {
            files.push(file(
                &format!("kit/{n}.bin"),
                "data",
                &[(Med, "opaque-blob")],
                Ties::default(),
            ));
        }
        check(&mut files);
        assert!(files.iter().all(|f| added(f).is_empty()));
    }
}
