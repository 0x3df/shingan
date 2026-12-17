//! Properties of the source itself.

use std::path::Path;

fn sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<(String, String)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "rs"))
        .map(|path| {
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&path).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

/// Only `setup` uses the network: the HTTP client is named in one module,
/// and that module is used by `setup` alone.
#[test]
fn only_setup_can_reach_the_network() {
    let files = sources();
    assert!(files.len() > 20);
    for (name, text) in &files {
        if name != "fetch.rs" {
            assert!(!text.contains("ureq"), "{name} names the HTTP client");
        }
        if !["fetch.rs", "setup.rs", "main.rs", "lib.rs"].contains(&name.as_str()) {
            assert!(!text.contains("fetch::"), "{name} uses the download module");
        }
        for word in ["TcpStream", "UdpSocket", "std::net"] {
            assert!(!text.contains(word), "{name} opens a socket");
        }
    }
    // In the command itself, the download module appears only where `setup`
    // is handled.
    let main = &files.iter().find(|(name, _)| name == "main.rs").unwrap().1;
    let setup_start = main.find("fn cmd_setup").unwrap();
    let setup_end = setup_start + main[setup_start..].find("\n}\n").unwrap();
    for (at, _) in main.match_indices("fetch::") {
        assert!(
            (setup_start..setup_end).contains(&at),
            "main.rs uses the download module outside cmd_setup"
        );
    }
}
