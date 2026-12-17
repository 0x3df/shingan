//! shingan: static triage of untrusted files.
//!
//! The library behind the `shingan` command. It reads a file, never runs
//! it, and reports indicators, structure and rule matches for an analyst.

pub mod archive;
pub mod baseline;
pub mod clr;
pub mod corpus;
pub mod decode;
pub mod dotnet;
pub mod elf;
pub mod embedded;
pub mod evidence;
pub mod external;
pub mod extract;
pub mod fetch;
pub mod finding;
pub mod folder;
pub mod formats;
pub mod lnk;
pub mod macho;
pub mod ole;
pub mod paths;
pub mod pdf;
pub mod pe;
pub mod report;
pub mod rtf;
pub mod rules;
pub mod scan;
pub mod script;
pub mod setup;
pub mod severity;
pub mod strings;
#[doc(hidden)]
pub mod testutil;
pub mod tree;
pub mod util;
pub mod yara;
pub mod zip;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
