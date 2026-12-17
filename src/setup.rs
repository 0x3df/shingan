//! `setup` and `doctor`: installing the optional parts and checking the
//! environment.
//!
//! shingan ships no rule pack and no external analyser. `setup` installs
//! them into the cache directory, and it is the only command that uses the
//! network. Everything it installs is pinned in this file: a rule pack to
//! one commit, a tool to one release, each with the size and SHA-256 of the
//! archive it comes in. Nothing is installed unless those match, nothing is
//! written outside the cache directory, and no installer or script from an
//! archive is run.

use crate::external::find_on_path;
use crate::fetch::{self, Download, Source};
use crate::paths;
use crate::rules::RuleSet;
use crate::util::{hex, human_size, unix_now, utc_iso};
use crate::yara::{Engine, RuleRoot};
use crate::zip::Archive;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// The file `setup` leaves in an installed pack to say what it is.
const MARKER: &str = ".shingan.json";
/// Largest single file taken from a pack archive.
const MAX_PACK_FILE: u64 = 16 << 20;
/// Most bytes taken from one pack archive.
const MAX_PACK_BYTES: u64 = 512 << 20;
/// Largest tool binary taken from a release archive.
const MAX_TOOL_BYTES: u64 = 512 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PackKind {
    Yara,
    Capa,
}

pub struct Pack {
    pub name: &'static str,
    /// The project's page.
    pub url: &'static str,
    /// The commit the archive holds.
    pub commit: &'static str,
    pub archive: Download,
    pub licence: &'static str,
    pub kind: PackKind,
    /// Sub-directories that hold the rules (empty: the whole repository).
    pub include: &'static [&'static str],
    /// Path fragments left out.
    pub exclude: &'static [&'static str],
    /// Path fragments of rule sets that describe a file instead of
    /// detecting a threat; their matches are reported at LOW.
    pub context: &'static [&'static str],
}

pub const PACKS: [Pack; 5] = [
    Pack {
        name: "signature-base",
        url: "https://github.com/Neo23x0/signature-base",
        commit: "a09dc48ba4078e10d725169e860ef6a7fa598d79",
        archive: Download {
            file: "signature-base-a09dc48ba407.zip",
            url: "https://github.com/Neo23x0/signature-base/archive/a09dc48ba4078e10d725169e860ef6a7fa598d79.zip",
            size: 2_284_553,
            sha256: "46ec409a4306b7f1ab142d315ac4bd3a0dcbe42b76f116e73c3a1f0e5948dff2",
        },
        licence: "Detection Rule License 1.1",
        kind: PackKind::Yara,
        include: &["yara"],
        exclude: &[],
        context: &[],
    },
    Pack {
        name: "elastic",
        url: "https://github.com/elastic/protections-artifacts",
        commit: "3da36660b7b5a43e8f6a75a3b5b6cb0a580d997c",
        archive: Download {
            file: "elastic-3da36660b7b5.zip",
            url: "https://github.com/elastic/protections-artifacts/archive/3da36660b7b5a43e8f6a75a3b5b6cb0a580d997c.zip",
            size: 3_506_673,
            sha256: "b4b6950696cc2f3bd4fb7f250e866c3fe907fe6cc978aeb9b76f0760bd292d66",
        },
        licence: "Elastic License 2.0",
        kind: PackKind::Yara,
        include: &["yara"],
        exclude: &[],
        context: &[],
    },
    Pack {
        name: "yara-rules-community",
        url: "https://github.com/Yara-Rules/rules",
        commit: "0f93570194a80d2f2032869055808b0ddcdfb360",
        archive: Download {
            file: "yara-rules-community-0f93570194a8.zip",
            url: "https://github.com/Yara-Rules/rules/archive/0f93570194a80d2f2032869055808b0ddcdfb360.zip",
            size: 1_717_904,
            sha256: "e8f856b3914044bd07b6053fe7c1976353df038894d2e35a8c965e42affa1f4d",
        },
        licence: "GPL-2.0",
        kind: PackKind::Yara,
        include: &[],
        // Retired rules, Android rules for a module YARA-X does not have,
        // and helper rules that match on file type alone (IsPE64, IsDLL, ...).
        // The last holds a pattern that matches at every letter and digit:
        // it takes ten seconds and more on a small file with long runs of
        // them, as a PDF's encoded streams are.
        exclude: &[
            "deprecated/",
            "mobile_malware/",
            "utils/",
            "packers/packer_compiler_signatures.yar",
            "packers/Javascript_exploit_and_obfuscation.yar",
        ],
        // The PDF set describes how a PDF is laid out (no `trailer`
        // keyword, more than one `%%EOF`), which fits most PDFs written
        // today: cross-reference streams and saved revisions. The
        // PowerPoint set holds two rules of one word each ("powershell",
        // "ppaction"), which match any file that says the word.
        context: &[
            "antidebug_antivm/",
            "capabilities/",
            "crypto/",
            "email/",
            "maldocs/Maldoc_PDF.yar",
            "maldocs/Maldoc_PowerPointMouse.yar",
            "packers/",
        ],
    },
    Pack {
        name: "atr",
        url: "https://github.com/advanced-threat-research/Yara-Rules",
        commit: "1919562a59f190bda60c982424f6a24c542ee3e0",
        archive: Download {
            file: "atr-1919562a59f1.zip",
            url: "https://github.com/advanced-threat-research/Yara-Rules/archive/1919562a59f190bda60c982424f6a24c542ee3e0.zip",
            size: 177_414,
            sha256: "e19c572d3cdf6ddf9c5be5a9bafaf198154594bc0d842ea6eeb3c6f65fc56d50",
        },
        licence: "Apache-2.0",
        kind: PackKind::Yara,
        include: &[],
        exclude: &[],
        context: &[],
    },
    Pack {
        name: "capa-rules",
        url: "https://github.com/mandiant/capa-rules",
        // Tag v10.0.0: the rules the pinned capa release was built with.
        commit: "805f9eaccfb6a4e1ddffc809d71d1e2b5ccc15e5",
        archive: Download {
            file: "capa-rules-805f9eaccfb6.zip",
            url: "https://github.com/mandiant/capa-rules/archive/805f9eaccfb6a4e1ddffc809d71d1e2b5ccc15e5.zip",
            size: 834_566,
            sha256: "f7c4e12eb05d55fbb3f9e3d72aa444d1c1a099ec5d9cc9c4ef047c969ab5bcd1",
        },
        licence: "Apache-2.0",
        kind: PackKind::Capa,
        include: &[],
        exclude: &[],
        context: &[],
    },
];

/// One published build of a tool.
pub struct Build {
    /// `std::env::consts::OS` and `ARCH` of the hosts it is installed on.
    pub os: &'static str,
    pub arch: &'static str,
    /// The release asset.
    pub archive: Download,
    /// The program's path inside the archive.
    pub member: &'static str,
    /// SHA-256 of the program itself. It is checked when the tool is
    /// installed and again before every scan that uses it.
    pub sha256: &'static str,
    pub note: &'static str,
}

/// An external analyser `setup` can install.
pub struct Tool {
    pub name: &'static str,
    pub version: &'static str,
    /// The project's page.
    pub url: &'static str,
    pub licence: &'static str,
    pub builds: &'static [Build],
}

pub const CAPA: Tool = Tool {
    name: "capa",
    version: "10.0.0",
    url: "https://github.com/mandiant/capa",
    licence: "Apache-2.0",
    builds: &[
        Build {
            os: "linux",
            arch: "x86_64",
            archive: Download {
                file: "capa-v10.0.0-linux.zip",
                url: "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-linux.zip",
                size: 47_594_454,
                sha256: "96cb5115f495024a478b0e9f9f77f9027058155589235fbd4c50e7382055fcca",
            },
            member: "capa",
            sha256: "a85d61a30c9323de628f0027c08665ca5fddc4b72cf0d094058653362ac22742",
            note: "",
        },
        Build {
            os: "linux",
            arch: "aarch64",
            archive: Download {
                file: "capa-v10.0.0-linux-arm64.zip",
                url: "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-linux-arm64.zip",
                size: 45_791_357,
                sha256: "1da5512f75220c79e2f9f59609673af7329828f91b1d020ada60b859221d9793",
            },
            member: "capa",
            sha256: "c0e7015050c1e5af5a74992ecca1cd4343be3bccaa991fb9bc0091b6f9d32699",
            note: "",
        },
        Build {
            os: "macos",
            arch: "aarch64",
            archive: Download {
                file: "capa-v10.0.0-macos-arm64.zip",
                url: "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-macos-arm64.zip",
                size: 35_952_584,
                sha256: "04a827aef9517da045403da6927721c6489263a4a7e3846cc7da05f745062b73",
            },
            member: "capa",
            sha256: "203ecddf9215b039f1d11150f6cb75c48a9967aab1e8d71f1b4dea95cb6db78e",
            note: "",
        },
        Build {
            os: "macos",
            arch: "x86_64",
            archive: Download {
                file: "capa-v10.0.0-macos.zip",
                url: "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-macos.zip",
                size: 37_210_818,
                sha256: "566617317a46a7c7c215a2004d55cf0175a0a9ec31419dfeb6a0b4c2aff8b5da",
            },
            member: "capa",
            sha256: "d19e0f61d9cdc36287bec4dc2743eec2989254e1dc450a4aed97fa51885656d1",
            note: "",
        },
        Build {
            os: "windows",
            arch: "x86_64",
            archive: Download {
                file: "capa-v10.0.0-windows.zip",
                url: "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-windows.zip",
                size: 36_108_928,
                sha256: "8712991044321dbb2a5b0d60f7a5327a50c9c30a295e7ddb5c1088cb17fb59df",
            },
            member: "capa.exe",
            sha256: "edda89c65a445ce45b35959459932880d78b9f886065336eb3d1e38152b6c01f",
            note: "",
        },
    ],
};

pub const FLOSS: Tool = Tool {
    name: "floss",
    version: "3.2.0",
    url: "https://github.com/mandiant/flare-floss",
    licence: "Apache-2.0",
    builds: &[
        Build {
            os: "linux",
            arch: "x86_64",
            archive: Download {
                file: "floss-v3.2.0-linux.zip",
                url: "https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-linux.zip",
                size: 44_286_277,
                sha256: "c449366960b688769b6510662cd6db6a3bf9edada4e8a8878056becd324df52c",
            },
            member: "floss",
            sha256: "87a07797df8d8d137b1ced0684c32061c8e696f8809ee998c8e5ab4ffbf3592b",
            note: "",
        },
        Build {
            os: "macos",
            arch: "aarch64",
            archive: Download {
                file: "floss-v3.2.0-macos.zip",
                url: "https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-macos.zip",
                size: 33_598_560,
                sha256: "dda11c1e07694b5eb9a9587f6c32dee01cc032376657e6d597f6f95cc0ed9c61",
            },
            member: "floss",
            sha256: "fd793035b774408f163f98f5c094bf7036197c3563e63e863d49a23a787b658d",
            note: "",
        },
        Build {
            os: "windows",
            arch: "x86_64",
            archive: Download {
                file: "floss-v3.2.0-windows.zip",
                url: "https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-windows.zip",
                size: 33_134_130,
                sha256: "c0c73bb99d043fedd8e913038b65d1591fd6308cd938d8a91df87b733b369af5",
            },
            member: "floss.exe",
            sha256: "944d876e3ce4b4190a58cce6a0c96a5cdc47db40b75d86d717ffe612bde88ca3",
            note: "",
        },
    ],
};

pub const TOOLS: [&Tool; 2] = [&CAPA, &FLOSS];

impl Tool {
    pub fn build_for(&self, os: &str, arch: &str) -> Option<&'static Build> {
        self.builds.iter().find(|b| b.os == os && b.arch == arch)
    }

    /// The build for the host shingan runs on.
    pub fn host_build(&self) -> Option<&'static Build> {
        self.build_for(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Where `setup` puts the program.
    pub fn installed_path(&self, cache: &Path) -> PathBuf {
        paths::tools_dir(cache)
            .join(self.name)
            .join(self.version)
            .join(format!("{}{}", self.name, std::env::consts::EXE_SUFFIX))
    }

    /// The command that installs it, for messages.
    pub fn setup_command(&self) -> String {
        format!("shingan setup --tool {}", self.name)
    }
}

/// The YARA packs present in the cache, as rule roots.
pub fn yara_roots(cache: &Path) -> Vec<RuleRoot> {
    let packs = paths::packs_dir(cache);
    PACKS
        .iter()
        .filter(|p| p.kind == PackKind::Yara)
        .map(|p| (p, packs.join(p.name)))
        .filter(|(_, dir)| dir.is_dir())
        .map(|(p, dir)| RuleRoot {
            label: p.name.to_string(),
            dir,
            include: p.include.iter().map(|s| s.to_string()).collect(),
            exclude: p.exclude.iter().map(|s| s.to_string()).collect(),
            context: p.context.iter().map(|s| s.to_string()).collect(),
        })
        .collect()
}

pub fn capa_rules_dir(cache: &Path) -> Option<PathBuf> {
    Some(paths::packs_dir(cache).join("capa-rules")).filter(|d| d.is_dir())
}

#[derive(Serialize, Deserialize)]
struct Marker {
    pack: String,
    commit: String,
    archive_sha256: String,
    installed: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PackState {
    Missing,
    /// Installed at the pinned commit.
    Pinned,
    /// Installed by `setup` at another commit: an older or newer shingan.
    OtherCommit(String),
    /// Present with no record of what it holds, as shingan 0.1.0 left it.
    Unpinned,
}

pub fn pack_state(cache: &Path, pack: &Pack) -> PackState {
    let dir = paths::packs_dir(cache).join(pack.name);
    if !dir.is_dir() {
        return PackState::Missing;
    }
    let marker = std::fs::read(dir.join(MARKER))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Marker>(&bytes).ok());
    match marker {
        Some(m) if m.commit == pack.commit => PackState::Pinned,
        Some(m) => PackState::OtherCommit(m.commit),
        None => PackState::Unpinned,
    }
}

fn short(commit: &str) -> &str {
    crate::util::truncate_chars(commit, 12)
}

/// The path a pack archive member is written to, or `None` to leave it out.
///
/// An archive of a repository has one top directory, which is dropped. What
/// is kept: the rule files, and the licence and readme at the top. A name
/// that could leave the pack directory is never kept.
fn pack_member_path(name: &[u8], kind: PackKind) -> Option<PathBuf> {
    let name = std::str::from_utf8(name).ok()?;
    let mut parts = name.split('/');
    parts.next()?;
    let parts: Vec<&str> = parts.collect();
    let file = *parts.last()?;
    let safe = |part: &&str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part.len() <= 200
            && !part.chars().any(|c| {
                c.is_control() || matches!(c, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
            })
    };
    if parts.len() > 16 || !parts.iter().all(safe) {
        return None;
    }
    let lower = file.to_ascii_lowercase();
    let is_notice = parts.len() == 1
        && ["licen", "notice", "copying", "readme"]
            .iter()
            .any(|word| lower.starts_with(word));
    (is_rule_file(file, kind) || is_notice).then(|| parts.iter().collect())
}

fn is_rule_file(name: &str, kind: PackKind) -> bool {
    let lower = name.to_ascii_lowercase();
    let extension = lower.rsplit_once('.').map_or("", |(_, e)| e);
    match kind {
        PackKind::Yara => matches!(extension, "yar" | "yara"),
        PackKind::Capa => matches!(extension, "yml" | "yaml"),
    }
}

fn io_err(what: &str, path: &Path, err: std::io::Error) -> String {
    format!("cannot {what} {}: {err}", path.display())
}

/// Put `fresh` where `dir` is, replacing what was there.
fn swap_in(fresh: &Path, dir: &Path) -> Result<(), String> {
    let old = dir.with_extension("old");
    let _ = std::fs::remove_dir_all(&old);
    if dir.exists() {
        std::fs::rename(dir, &old).map_err(|e| io_err("replace", dir, e))?;
    }
    std::fs::rename(fresh, dir).map_err(|e| io_err("move into", dir, e))?;
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

/// Install one pack from its pinned archive. Returns the number of rule
/// files written.
pub fn install_pack(source: &dyn Source, cache: &Path, pack: &Pack) -> Result<usize, String> {
    let bytes = fetch::verified(source, &pack.archive)?;
    let archive = Archive::parse(&bytes)
        .ok_or_else(|| format!("{} is not a readable ZIP archive", pack.archive.file))?;
    let packs = paths::packs_dir(cache);
    let dir = packs.join(pack.name);
    let partial = packs.join(format!("{}.partial", pack.name));
    let _ = std::fs::remove_dir_all(&partial);
    std::fs::create_dir_all(&partial).map_err(|e| io_err("create", &partial, e))?;

    let mut rule_files = 0;
    let mut total = 0u64;
    for entry in &archive.entries {
        if entry.is_dir() || entry.is_symlink() || entry.is_encrypted() {
            continue;
        }
        let Some(rel) = pack_member_path(&entry.name, pack.kind) else {
            continue;
        };
        total += entry.size;
        if entry.size > MAX_PACK_FILE || total > MAX_PACK_BYTES {
            return Err(format!(
                "{} holds more than a rule pack should ({}); nothing was installed",
                pack.archive.file,
                entry.name_lossy()
            ));
        }
        let content = archive
            .read(entry, MAX_PACK_FILE as usize, true)
            .map_err(|e| format!("{}: {}: {e}", pack.archive.file, entry.name_lossy()))?;
        let path = partial.join(&rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io_err("create", parent, e))?;
        }
        std::fs::write(&path, content).map_err(|e| io_err("write", &path, e))?;
        rule_files += usize::from(is_rule_file(&rel.to_string_lossy(), pack.kind));
    }
    if rule_files == 0 {
        let _ = std::fs::remove_dir_all(&partial);
        return Err(format!("{} holds no rule files", pack.archive.file));
    }
    let marker = Marker {
        pack: pack.name.to_string(),
        commit: pack.commit.to_string(),
        archive_sha256: pack.archive.sha256.to_string(),
        installed: utc_iso(unix_now()),
    };
    let marker_path = partial.join(MARKER);
    let json = serde_json::to_vec_pretty(&marker).map_err(|e| e.to_string())?;
    std::fs::write(&marker_path, json).map_err(|e| io_err("write", &marker_path, e))?;
    swap_in(&partial, &dir)?;
    Ok(rule_files)
}

fn file_sha256(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(&hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

#[cfg(unix)]
fn make_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Install one tool from its pinned release archive. Returns the program's
/// path.
pub fn install_tool(
    source: &dyn Source,
    cache: &Path,
    tool: &Tool,
    build: &Build,
) -> Result<PathBuf, String> {
    let bytes = fetch::verified(source, &build.archive)?;
    let archive = Archive::parse(&bytes)
        .ok_or_else(|| format!("{} is not a readable ZIP archive", build.archive.file))?;
    let entry = archive
        .entries
        .iter()
        .find(|e| e.name == build.member.as_bytes() && !e.is_symlink() && !e.is_encrypted())
        .ok_or_else(|| format!("{} holds no {}", build.archive.file, build.member))?;
    if entry.size > MAX_TOOL_BYTES {
        return Err(format!(
            "{} in {} is too large",
            build.member, build.archive.file
        ));
    }
    let program = archive
        .read(entry, MAX_TOOL_BYTES as usize, true)
        .map_err(|e| format!("{}: {}: {e}", build.archive.file, build.member))?;
    let got = hex(&Sha256::digest(&program));
    if got != build.sha256 {
        return Err(format!(
            "{} in {} has SHA-256 {got}; the pinned program has {}. Nothing was installed.",
            build.member, build.archive.file, build.sha256
        ));
    }

    let target = tool.installed_path(cache);
    let version_dir = target.parent().ok_or("no tool directory")?.to_path_buf();
    let tool_dir = version_dir
        .parent()
        .ok_or("no tool directory")?
        .to_path_buf();
    let partial = tool_dir.join(format!("{}.partial", tool.version));
    let _ = std::fs::remove_dir_all(&partial);
    std::fs::create_dir_all(&partial).map_err(|e| io_err("create", &partial, e))?;
    let file = partial.join(target.file_name().ok_or("no tool name")?);
    std::fs::write(&file, program).map_err(|e| io_err("write", &file, e))?;
    make_executable(&file).map_err(|e| io_err("mark as a program", &file, e))?;
    swap_in(&partial, &version_dir)?;
    // Releases an older shingan pinned are of no further use.
    if let Ok(entries) = std::fs::read_dir(&tool_dir) {
        for entry in entries.filter_map(Result::ok) {
            if entry.path() != version_dir {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    Ok(target)
}

/// Where a tool was found.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// Installed by `setup`, and its SHA-256 is the pinned one.
    Pinned(PathBuf),
    /// On `PATH`: the analyst's own install.
    OnPath(PathBuf),
    /// In the cache, but not the pinned program. It is not run.
    Altered(PathBuf),
    Missing,
}

/// Find a tool: the pinned install in the cache first, then `PATH`.
pub fn find_tool(cache: Option<&Path>, tool: &Tool) -> Found {
    if let (Some(cache), Some(build)) = (cache, tool.host_build()) {
        let path = tool.installed_path(cache);
        if path.is_file() {
            return match file_sha256(&path) {
                Ok(hash) if hash == build.sha256 => Found::Pinned(path),
                _ => Found::Altered(path),
            };
        }
    }
    match find_on_path(tool.name) {
        Some(path) => Found::OnPath(path),
        None => Found::Missing,
    }
}

/// Why a scan goes without a tool, and the exact command that installs it.
pub fn tool_skip_reason(tool: &Tool, found: &Found) -> Option<String> {
    match found {
        Found::Pinned(_) | Found::OnPath(_) => None,
        Found::Altered(path) => Some(format!(
            "{} is not the pinned {} {} and was not run; install it again with `{}`",
            path.display(),
            tool.name,
            tool.version,
            tool.setup_command()
        )),
        Found::Missing if tool.host_build().is_some() => Some(format!(
            "{} is not installed; run `{}`, or put {} on PATH",
            tool.name,
            tool.setup_command(),
            tool.name
        )),
        Found::Missing => Some(format!(
            "{} is not on PATH, and {} publishes no build for {}-{}",
            tool.name,
            tool.url,
            std::env::consts::OS,
            std::env::consts::ARCH
        )),
    }
}

pub struct SetupOptions<'a> {
    pub cache: &'a Path,
    /// Pack names to install.
    pub packs: &'a [String],
    /// Tool names to install. With no pack and no tool named, everything
    /// is installed.
    pub tools: &'a [String],
    /// Leave the tools out when nothing is named.
    pub no_tools: bool,
    /// Install again what is already present.
    pub update: bool,
    pub source: &'a dyn Source,
}

fn check_names(opts: &SetupOptions) -> Result<(), String> {
    for name in opts.packs {
        if !PACKS.iter().any(|p| p.name == name) {
            return Err(format!(
                "unknown pack '{name}' (packs: {})",
                PACKS.iter().map(|p| p.name).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    for name in opts.tools {
        if !TOOLS.iter().any(|t| t.name == name) {
            return Err(format!(
                "unknown tool '{name}' (tools: {})",
                TOOLS.iter().map(|t| t.name).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    Ok(())
}

/// Install the rule packs and tools, then compile the YARA cache.
pub fn run(opts: &SetupOptions) -> Result<(), String> {
    check_names(opts)?;
    let everything = opts.packs.is_empty() && opts.tools.is_empty();
    let packs_dir = paths::packs_dir(opts.cache);
    std::fs::create_dir_all(&packs_dir).map_err(|e| io_err("create", &packs_dir, e))?;
    println!("installing into {}", opts.cache.display());

    let mut failures = 0;
    for pack in PACKS
        .iter()
        .filter(|p| everything || opts.packs.iter().any(|n| n == p.name))
    {
        let state = pack_state(opts.cache, pack);
        let label = format!("{} @{}", pack.name, short(pack.commit));
        match state {
            PackState::Pinned if !opts.update => {
                println!("  present  {label:<36} {}", pack.licence);
                continue;
            }
            PackState::Unpinned if !opts.update => {
                println!(
                    "  kept     {:<36} fetched by an older shingan, commit unknown; \
                     `shingan setup --pack {} --update` replaces it with the pinned one",
                    pack.name, pack.name
                );
                continue;
            }
            _ => {}
        }
        match install_pack(opts.source, opts.cache, pack) {
            Ok(files) => println!(
                "  fetched  {label:<36} {}  ({files} rule files, {})",
                pack.licence,
                human_size(pack.archive.size)
            ),
            Err(err) => {
                failures += 1;
                println!("  FAILED   {label:<36} {err}");
            }
        }
    }

    for tool in TOOLS
        .iter()
        .filter(|t| (everything && !opts.no_tools) || opts.tools.iter().any(|n| n == t.name))
    {
        let label = format!("{} {}", tool.name, tool.version);
        let Some(build) = tool.host_build() else {
            println!(
                "  none     {label:<36} {} publishes no build for {}-{}; \
                 shingan uses a {} it finds on PATH",
                tool.url,
                std::env::consts::OS,
                std::env::consts::ARCH,
                tool.name
            );
            continue;
        };
        let installed = tool.installed_path(opts.cache);
        let pinned =
            installed.is_file() && file_sha256(&installed).is_ok_and(|hash| hash == build.sha256);
        if pinned && !opts.update {
            println!("  present  {label:<36} {}", tool.licence);
            continue;
        }
        match install_tool(opts.source, opts.cache, tool, build) {
            Ok(path) => {
                println!(
                    "  fetched  {label:<36} {}  ({})",
                    tool.licence,
                    human_size(build.archive.size)
                );
                println!("           sha256 {}", build.sha256);
                println!("           {}", path.display());
                if !build.note.is_empty() {
                    println!("           {}", build.note);
                }
            }
            Err(err) => {
                failures += 1;
                println!("  FAILED   {label:<36} {err}");
            }
        }
    }

    let roots = yara_roots(opts.cache);
    if !roots.is_empty() {
        let started = Instant::now();
        let cache = paths::yara_cache_dir(opts.cache);
        match Engine::load(&roots, Some(&cache), |_| {})? {
            Some(engine) => println!(
                "  yara     {} rules from {} of {} files{} ({:.1} s)",
                engine.rule_count,
                engine.files - engine.failed_files,
                engine.files,
                if engine.from_cache {
                    ", already compiled"
                } else {
                    ", compiled and cached"
                },
                started.elapsed().as_secs_f64()
            ),
            None => println!("  yara     no rule files found"),
        }
    }
    if failures > 0 {
        return Err(format!("{failures} item(s) could not be installed"));
    }
    println!(
        "each pack and tool keeps its own licence; read it before redistributing rules or matches"
    );
    Ok(())
}

/// What `setup` installs and from where: `setup --list`.
pub fn list() -> String {
    let mut out = String::new();
    let mut item = |title: String, licence: &str, d: &Download, note: &str| {
        out.push_str(&format!("{title}\n"));
        out.push_str(&format!("    licence  {licence}\n"));
        out.push_str(&format!(
            "    file     {}  ({})\n",
            d.file,
            human_size(d.size)
        ));
        out.push_str(&format!("    from     {}\n", d.url));
        out.push_str(&format!("    sha256   {}\n", d.sha256));
        if !note.is_empty() {
            out.push_str(&format!("    note     {note}\n"));
        }
    };
    for pack in &PACKS {
        item(
            format!("pack {}  commit {}", pack.name, pack.commit),
            pack.licence,
            &pack.archive,
            "",
        );
    }
    for tool in &TOOLS {
        for build in tool.builds {
            item(
                format!(
                    "tool {} {}  for {}-{}",
                    tool.name, tool.version, build.os, build.arch
                ),
                tool.licence,
                &build.archive,
                build.note,
            );
        }
    }
    out.push_str(
        "\nA host with no network: save the files above into one directory, under the \
         names shown, and run `shingan setup --from DIR`. The same checks apply.\n",
    );
    out
}

/// Environment report. Returns false when something shingan needs is broken.
pub fn doctor(cache: Option<&Path>, corpus: Option<&Path>) -> bool {
    let mut ok = true;
    let line = |state: &str, what: &str, detail: &str| println!("  {state:<5} {what:<22} {detail}");
    println!(
        "shingan {} ({}-{})",
        crate::VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let rules = RuleSet::builtin();
    if rules.bad_lines().is_empty() {
        line(
            "OK",
            "built-in rules",
            &format!("{} rules", rules.rules().len()),
        );
    } else {
        ok = false;
        line(
            "FAIL",
            "built-in rules",
            &format!("{} bad lines", rules.bad_lines().len()),
        );
    }

    match cache {
        None => line(
            "WARN",
            "cache directory",
            "no home or cache directory found; set SHINGAN_CACHE",
        ),
        Some(cache) => {
            line("OK", "cache directory", &cache.to_string_lossy());
            for pack in &PACKS {
                match pack_state(cache, pack) {
                    PackState::Pinned => line(
                        "OK",
                        pack.name,
                        &format!(
                            "{}  commit {}  archive sha256 {}",
                            pack.licence,
                            short(pack.commit),
                            pack.archive.sha256
                        ),
                    ),
                    PackState::OtherCommit(commit) => line(
                        "WARN",
                        pack.name,
                        &format!(
                            "commit {}, not the pinned {}; run `shingan setup --pack {}`",
                            short(&commit),
                            short(pack.commit),
                            pack.name
                        ),
                    ),
                    PackState::Unpinned => line(
                        "WARN",
                        pack.name,
                        &format!(
                            "fetched by an older shingan, commit unknown; \
                             run `shingan setup --pack {} --update`",
                            pack.name
                        ),
                    ),
                    PackState::Missing => line(
                        "MISS",
                        pack.name,
                        &format!("not installed; run `shingan setup --pack {}`", pack.name),
                    ),
                }
            }
            let compiled = std::fs::read_dir(paths::yara_cache_dir(cache))
                .map(|d| {
                    d.filter_map(Result::ok)
                        .any(|e| e.file_name().to_string_lossy().starts_with("rules-"))
                })
                .unwrap_or(false);
            if compiled {
                line("OK", "yara cache", "compiled rules present");
            } else if !yara_roots(cache).is_empty() {
                line(
                    "WARN",
                    "yara cache",
                    "not compiled yet; the next scan compiles it",
                );
            } else {
                line("MISS", "yara cache", "no packs; the YARA check will SKIP");
            }
        }
    }

    for tool in &TOOLS {
        let found = find_tool(cache, tool);
        match &found {
            Found::Pinned(path) => line(
                "OK",
                tool.name,
                &format!(
                    "{}  {}  sha256 {}  {}",
                    tool.version,
                    tool.licence,
                    tool.host_build().map_or("", |b| b.sha256),
                    path.display()
                ),
            ),
            Found::OnPath(path) => line(
                "OK",
                tool.name,
                &format!(
                    "on PATH, not installed by shingan: version not checked  sha256 {}  {}",
                    file_sha256(path).unwrap_or_else(|_| "unreadable".into()),
                    path.display()
                ),
            ),
            Found::Altered(_) => {
                ok = false;
                line(
                    "FAIL",
                    tool.name,
                    &tool_skip_reason(tool, &found).unwrap_or_default(),
                );
            }
            Found::Missing => line(
                "MISS",
                tool.name,
                &format!(
                    "{} (optional, extensive profile)",
                    tool_skip_reason(tool, &found).unwrap_or_default()
                ),
            ),
        }
    }

    match corpus {
        Some(path) if path.is_file() => match crate::corpus::load_index(path) {
            Ok(index) => line(
                "OK",
                "corpus index",
                &format!("{} samples, {}", index.artifacts.len(), path.display()),
            ),
            Err(err) => {
                ok = false;
                line("FAIL", "corpus index", &err);
            }
        },
        Some(path) => line(
            "MISS",
            "corpus index",
            &format!(
                "none at {}; build one with `shingan corpus index <dir>`",
                path.display()
            ),
        ),
        None => line("MISS", "corpus index", "no cache directory"),
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempDir, ZipBuilder};

    /// Serves one archive, whatever is asked for.
    struct Serves(Vec<u8>);

    impl Source for Serves {
        fn get(&self, _d: &Download) -> Result<Vec<u8>, String> {
            Ok(self.0.clone())
        }
        fn describe(&self, _d: &Download) -> String {
            "a test".into()
        }
    }

    fn leak(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    fn pinned(file: &'static str, bytes: &[u8]) -> Download {
        Download {
            file,
            url: "https://downloads.example.test/archive.zip",
            size: bytes.len() as u64,
            sha256: leak(hex(&Sha256::digest(bytes))),
        }
    }

    fn test_pack(archive: &[u8], kind: PackKind) -> Pack {
        Pack {
            name: "test-pack",
            url: "https://rules.example.test/pack",
            commit: "0123456789abcdef0123456789abcdef01234567",
            archive: pinned("test-pack.zip", archive),
            licence: "MIT",
            kind,
            include: &[],
            exclude: &[],
            context: &[],
        }
    }

    fn pack_archive() -> Vec<u8> {
        ZipBuilder::default()
            .dir("pack-0123456/")
            .stored("pack-0123456/LICENSE", b"licence text")
            .deflated("pack-0123456/yara/one.yar", b"rule one { condition: true }")
            .deflated(
                "pack-0123456/yara/deep/two.YARA",
                b"rule two { condition: true }",
            )
            .stored("pack-0123456/yara/notes.txt", b"not a rule")
            .stored("pack-0123456/.github/workflows/ci.yar", b"hidden directory")
            .stored("pack-0123456/../outside.yar", b"leaves the pack")
            .stored("pack-0123456/yara/..\\up.yar", b"backslash")
            .stored("pack-0123456/docs/README.md", b"not at the top")
            .symlink("pack-0123456/yara/link.yar", "/etc/hosts")
            .build()
    }

    fn tree(dir: &Path) -> Vec<String> {
        let mut files: Vec<String> = walkdir::WalkDir::new(dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| {
                e.path()
                    .strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        files.sort();
        files
    }

    #[test]
    fn only_rule_files_and_top_level_notices_leave_an_archive() {
        let keep = |name: &str, kind| pack_member_path(name.as_bytes(), kind);
        assert_eq!(
            keep("top/yara/a.yar", PackKind::Yara),
            Some(PathBuf::from("yara").join("a.yar"))
        );
        assert_eq!(
            keep("top/LICENSE.txt", PackKind::Yara),
            Some(PathBuf::from("LICENSE.txt"))
        );
        assert_eq!(
            keep("top/nursery/a.yml", PackKind::Capa),
            Some(PathBuf::from("nursery").join("a.yml"))
        );
        for name in [
            "a.yar",
            "top/a.yml",
            "top/../a.yar",
            "top/./a.yar",
            "top//a.yar",
            "top/.git/a.yar",
            "top/.hidden.yar",
            "top/c:\\a.yar",
            "top/a\\b.yar",
            "top/sub/LICENSE",
            "top/tool.exe",
            "top/a.yar/",
        ] {
            assert_eq!(keep(name, PackKind::Yara), None, "{name}");
        }
        assert_eq!(pack_member_path(b"top/\xff.yar", PackKind::Yara), None);
        assert_eq!(keep("top/a.yar", PackKind::Capa), None);
    }

    #[test]
    fn a_pack_installs_from_its_pinned_archive() {
        let tmp = TempDir::new("setup-pack");
        let archive = pack_archive();
        let pack = test_pack(&archive, PackKind::Yara);
        assert_eq!(pack_state(tmp.path(), &pack), PackState::Missing);
        let files = install_pack(&Serves(archive), tmp.path(), &pack).unwrap();
        assert_eq!(files, 2);
        let dir = paths::packs_dir(tmp.path()).join("test-pack");
        assert_eq!(
            tree(&dir),
            [
                ".shingan.json",
                "LICENSE",
                "yara/deep/two.YARA",
                "yara/one.yar"
            ]
        );
        // Nothing was written beside the pack either.
        assert_eq!(tree(tmp.path()).len(), 4);
        assert_eq!(pack_state(tmp.path(), &pack), PackState::Pinned);

        let newer = Pack {
            commit: "ffffffffffffffffffffffffffffffffffffffff",
            ..test_pack(&pack_archive(), PackKind::Yara)
        };
        assert_eq!(
            pack_state(tmp.path(), &newer),
            PackState::OtherCommit(pack.commit.to_string())
        );
    }

    #[test]
    fn a_changed_archive_installs_nothing_and_keeps_what_was_there() {
        let tmp = TempDir::new("setup-tamper");
        let archive = pack_archive();
        let pack = test_pack(&archive, PackKind::Yara);
        install_pack(&Serves(archive.clone()), tmp.path(), &pack).unwrap();
        let before = tree(tmp.path());

        let mut changed = archive;
        let at = changed.len() / 2;
        changed[at] ^= 1;
        let err = install_pack(&Serves(changed), tmp.path(), &pack).unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
        assert_eq!(tree(tmp.path()), before);
        assert_eq!(pack_state(tmp.path(), &pack), PackState::Pinned);
    }

    #[test]
    fn an_archive_with_no_rules_is_refused() {
        let tmp = TempDir::new("setup-empty");
        let archive = ZipBuilder::default()
            .stored("top/LICENSE", b"licence text")
            .build();
        let pack = test_pack(&archive, PackKind::Yara);
        let err = install_pack(&Serves(archive), tmp.path(), &pack).unwrap_err();
        assert!(err.contains("no rule files"), "{err}");
        assert_eq!(pack_state(tmp.path(), &pack), PackState::Missing);
        assert!(tree(tmp.path()).is_empty());
    }

    #[test]
    fn a_directory_with_no_record_is_unpinned() {
        let tmp = TempDir::new("setup-unpinned");
        let pack = test_pack(&pack_archive(), PackKind::Yara);
        let dir = paths::packs_dir(tmp.path()).join("test-pack");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.yar"), b"rule a { condition: true }").unwrap();
        assert_eq!(pack_state(tmp.path(), &pack), PackState::Unpinned);
    }

    fn test_tool(archive: &[u8], program: &[u8]) -> &'static Tool {
        let build = Build {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            archive: pinned("test-tool.zip", archive),
            member: "tool",
            sha256: leak(hex(&Sha256::digest(program))),
            note: "",
        };
        Box::leak(Box::new(Tool {
            name: "shingan-test-tool",
            version: "1.2.3",
            url: "https://tools.example.test/tool",
            licence: "MIT",
            builds: Box::leak(Box::new([build])),
        }))
    }

    #[test]
    fn a_tool_installs_and_is_checked_before_use() {
        let tmp = TempDir::new("setup-tool");
        let program = b"#!/bin/sh\necho benign\n";
        let archive = ZipBuilder::default()
            .deflated("tool", program)
            .stored("other", b"not wanted")
            .build();
        let tool = test_tool(&archive, program);
        let build = tool.host_build().unwrap();
        assert_eq!(find_tool(Some(tmp.path()), tool), Found::Missing);
        let reason = tool_skip_reason(tool, &Found::Missing).unwrap();
        assert!(
            reason.contains("`shingan setup --tool shingan-test-tool`"),
            "{reason}"
        );

        // A release an older shingan pinned is cleared away.
        let stale = paths::tools_dir(tmp.path()).join(tool.name).join("0.9.0");
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("tool"), b"old").unwrap();

        let path = install_tool(&Serves(archive), tmp.path(), tool, build).unwrap();
        assert_eq!(path, tool.installed_path(tmp.path()));
        assert_eq!(std::fs::read(&path).unwrap(), program);
        assert!(!stale.exists());
        assert_eq!(tree(tmp.path()).len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111);
        }
        assert_eq!(
            find_tool(Some(tmp.path()), tool),
            Found::Pinned(path.clone())
        );

        // One changed byte, and the program is no longer run.
        std::fs::write(&path, b"#!/bin/sh\necho changed\n").unwrap();
        let found = find_tool(Some(tmp.path()), tool);
        assert_eq!(found, Found::Altered(path));
        let reason = tool_skip_reason(tool, &found).unwrap();
        assert!(
            reason.contains("was not run") && reason.contains("install it again"),
            "{reason}"
        );
    }

    #[test]
    fn a_tool_archive_holding_another_program_is_refused() {
        let tmp = TempDir::new("setup-tool-swap");
        let archive = ZipBuilder::default()
            .deflated("tool", b"something else")
            .build();
        let tool = test_tool(&archive, b"the pinned program");
        let build = tool.host_build().unwrap();
        let err = install_tool(&Serves(archive), tmp.path(), tool, build).unwrap_err();
        assert!(err.contains("Nothing was installed"), "{err}");
        assert!(tree(tmp.path()).is_empty());

        let archive = ZipBuilder::default().deflated("renamed", b"x").build();
        let tool = test_tool(&archive, b"x");
        let build = tool.host_build().unwrap();
        let err = install_tool(&Serves(archive), tmp.path(), tool, build).unwrap_err();
        assert!(err.contains("holds no tool"), "{err}");
    }

    fn is_sha256(s: &str) -> bool {
        s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[test]
    fn every_pin_is_complete_and_comes_from_the_project_over_https() {
        let mut files = std::collections::BTreeSet::new();
        for pack in &PACKS {
            let d = &pack.archive;
            assert_eq!(
                d.url,
                format!("{}/archive/{}.zip", pack.url, pack.commit),
                "{}",
                pack.name
            );
            assert!(pack.url.starts_with("https://github.com/"), "{}", pack.name);
            assert_eq!(pack.commit.len(), 40, "{}", pack.name);
            assert!(is_sha256(d.sha256) && d.size > 0, "{}", pack.name);
            assert!(d.file.contains(short(pack.commit)), "{}", pack.name);
            files.insert(d.file);
        }
        for tool in &TOOLS {
            for build in tool.builds {
                let d = &build.archive;
                assert_eq!(
                    d.url,
                    format!(
                        "{}/releases/download/v{}/{}",
                        tool.url, tool.version, d.file
                    ),
                    "{}",
                    d.file
                );
                assert!(tool.url.starts_with("https://github.com/mandiant/"));
                assert!(is_sha256(d.sha256) && is_sha256(build.sha256) && d.size > 0);
                assert!(build.member.starts_with(tool.name), "{}", d.file);
                assert_eq!(build.member.ends_with(".exe"), build.os == "windows");
                files.insert(d.file);
            }
        }
        // `setup --from DIR` finds each file by its name.
        assert_eq!(files.len(), PACKS.len() + 8);
        assert_eq!(TOOLS.iter().map(|t| t.builds.len()).sum::<usize>(), 8);
    }

    #[test]
    fn the_list_names_every_pinned_file() {
        let text = list();
        for pack in &PACKS {
            assert!(text.contains(pack.archive.url) && text.contains(pack.archive.sha256));
            assert!(text.contains(pack.licence));
        }
        for tool in &TOOLS {
            for build in tool.builds {
                assert!(text.contains(build.archive.url) && text.contains(build.archive.sha256));
            }
        }
        assert!(text.contains("shingan setup --from DIR"));
    }

    #[test]
    fn unknown_names_are_refused_before_anything_is_fetched() {
        let tmp = TempDir::new("setup-names");
        let run_with = |packs: &[&str], tools: &[&str]| {
            let packs: Vec<String> = packs.iter().map(|s| s.to_string()).collect();
            let tools: Vec<String> = tools.iter().map(|s| s.to_string()).collect();
            run(&SetupOptions {
                cache: tmp.path(),
                packs: &packs,
                tools: &tools,
                no_tools: false,
                update: false,
                source: &Serves(Vec::new()),
            })
        };
        assert!(
            run_with(&["nope"], &[])
                .unwrap_err()
                .contains("unknown pack")
        );
        assert!(
            run_with(&[], &["nope"])
                .unwrap_err()
                .contains("unknown tool")
        );
        assert!(tree(tmp.path()).is_empty());
    }
}
