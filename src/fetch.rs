//! Downloads for `setup`.
//!
//! Every file `setup` installs is pinned in the source: its address, its
//! size and its SHA-256. A file comes over HTTPS from the project that
//! publishes it, or from a directory the analyst filled by hand for a host
//! with no network (`setup --from DIR`). Either way the bytes are used only
//! when the size and the hash match the pin.
//!
//! Nothing outside `setup` calls this module.

use crate::util::{hex, human_size};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::Duration;

/// One pinned file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Download {
    /// The name it is saved or looked up under.
    pub file: &'static str,
    pub url: &'static str,
    pub size: u64,
    /// Lowercase hex.
    pub sha256: &'static str,
}

/// Where the bytes of a pinned file come from.
pub trait Source {
    /// The file's bytes. An implementation reads no more than `d.size + 1`.
    fn get(&self, d: &Download) -> Result<Vec<u8>, String>;
    /// For messages: "from <this>".
    fn describe(&self, d: &Download) -> String;
}

/// The file's bytes, checked against its pin.
pub fn verified(source: &dyn Source, d: &Download) -> Result<Vec<u8>, String> {
    let bytes = source.get(d)?;
    if bytes.len() as u64 != d.size {
        return Err(format!(
            "{} from {} is {} bytes; the pinned file is {} bytes. Nothing was installed.",
            d.file,
            source.describe(d),
            bytes.len(),
            d.size
        ));
    }
    let got = hex(&Sha256::digest(&bytes));
    if got != d.sha256 {
        return Err(format!(
            "{} from {} has SHA-256 {got}; the pinned file has {}. Nothing was installed.",
            d.file,
            source.describe(d),
            d.sha256
        ));
    }
    Ok(bytes)
}

/// HTTPS, and nothing else: a plain-HTTP address, or a redirect to one, is
/// refused.
pub struct Https;

fn agent(roots: ureq::tls::RootCerts) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .user_agent(concat!("shingan/", env!("CARGO_PKG_VERSION")))
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_global(Some(Duration::from_secs(900)))
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(roots).build())
        .build()
        .new_agent()
}

fn get_with(roots: ureq::tls::RootCerts, d: &Download) -> Result<Vec<u8>, ureq::Error> {
    agent(roots)
        .get(d.url)
        .call()?
        .body_mut()
        .with_config()
        .limit(d.size + 1)
        .read_to_vec()
}

impl Source for Https {
    fn get(&self, d: &Download) -> Result<Vec<u8>, String> {
        if !d.url.starts_with("https://") {
            return Err(format!("{} is not an HTTPS address", d.url));
        }
        // The system's certificate store first: it knows a company proxy's
        // certificate. If the system has no usable store, the roots built
        // into shingan. The pinned hash decides what is installed either way.
        let bytes = match get_with(ureq::tls::RootCerts::PlatformVerifier, d) {
            Err(ureq::Error::Rustls(_) | ureq::Error::Tls(_)) => {
                get_with(ureq::tls::RootCerts::WebPki, d)
            }
            other => other,
        };
        bytes.map_err(|err| match err {
            ureq::Error::BodyExceedsLimit(_) => format!(
                "{} is larger than the pinned {}. Nothing was installed.",
                d.url,
                human_size(d.size)
            ),
            err => format!("cannot fetch {}: {err}", d.url),
        })
    }

    fn describe(&self, d: &Download) -> String {
        d.url.to_string()
    }
}

/// A directory that already holds the pinned files, each under its
/// [`Download::file`] name.
pub struct Directory(pub PathBuf);

impl Source for Directory {
    fn get(&self, d: &Download) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let path = self.0.join(d.file);
        let file = std::fs::File::open(&path).map_err(|e| {
            format!(
                "cannot read {}: {e}. Download it from {} and save it under that name.",
                path.display(),
                d.url
            )
        })?;
        let mut bytes = Vec::new();
        file.take(d.size + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Ok(bytes)
    }

    fn describe(&self, _d: &Download) -> String {
        self.0.display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Vec<u8>);

    impl Source for Fixed {
        fn get(&self, _d: &Download) -> Result<Vec<u8>, String> {
            Ok(self.0.clone())
        }
        fn describe(&self, _d: &Download) -> String {
            "a test".into()
        }
    }

    const HELLO: Download = Download {
        file: "hello.txt",
        url: "https://downloads.example.test/hello.txt",
        size: 5,
        sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    };

    #[test]
    fn bytes_that_match_the_pin_are_returned() {
        assert_eq!(
            verified(&Fixed(b"hello".to_vec()), &HELLO).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn a_wrong_hash_or_size_is_refused() {
        let err = verified(&Fixed(b"hellp".to_vec()), &HELLO).unwrap_err();
        assert!(
            err.contains("SHA-256") && err.contains("Nothing was installed"),
            "{err}"
        );
        let err = verified(&Fixed(b"hello!".to_vec()), &HELLO).unwrap_err();
        assert!(err.contains("6 bytes"), "{err}");
        let err = verified(&Fixed(Vec::new()), &HELLO).unwrap_err();
        assert!(err.contains("0 bytes"), "{err}");
    }

    #[test]
    fn plain_http_is_refused_before_any_connection() {
        let plain = Download {
            url: "http://downloads.example.test/hello.txt",
            ..HELLO
        };
        let err = Https.get(&plain).unwrap_err();
        assert!(err.contains("not an HTTPS address"), "{err}");
    }

    #[test]
    fn a_directory_serves_files_by_name() {
        let tmp = crate::testutil::TempDir::new("fetch-dir");
        let source = Directory(tmp.path().to_path_buf());
        let err = verified(&source, &HELLO).unwrap_err();
        assert!(
            err.contains("Download it from https://downloads.example.test"),
            "{err}"
        );
        std::fs::write(tmp.path().join("hello.txt"), b"hello").unwrap();
        assert_eq!(verified(&source, &HELLO).unwrap(), b"hello");
        // A longer file is read only far enough to see that it is too long.
        std::fs::write(tmp.path().join("hello.txt"), vec![b'h'; 4096]).unwrap();
        let err = verified(&source, &HELLO).unwrap_err();
        assert!(err.contains("6 bytes"), "{err}");
    }
}
