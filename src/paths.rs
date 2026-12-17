//! Where shingan keeps what it downloads and builds: one cache directory.

use std::path::PathBuf;

/// The cache directory: `SHINGAN_CACHE` if set, else the platform's
/// per-user cache location.
pub fn cache_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("SHINGAN_CACHE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        var("LOCALAPPDATA").map(|d| d.join("shingan"))
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| h.join("Library/Caches/shingan"))
    } else {
        var("XDG_CACHE_HOME")
            .or_else(|| var("HOME").map(|h| h.join(".cache")))
            .map(|d| d.join("shingan"))
    }
}

pub fn packs_dir(cache: &std::path::Path) -> PathBuf {
    cache.join("packs")
}

/// The external analysers `setup` installs: `tools/<name>/<version>/`.
pub fn tools_dir(cache: &std::path::Path) -> PathBuf {
    cache.join("tools")
}

pub fn yara_cache_dir(cache: &std::path::Path) -> PathBuf {
    cache.join("yara")
}

pub fn corpus_index(cache: &std::path::Path) -> PathBuf {
    cache.join("corpus").join("index.json")
}
