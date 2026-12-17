//! Text that sets a .NET program up to run code of someone else's: the
//! program's configuration file (`name.exe.config`), the source of a class
//! the runtime loads into it, and a script that stages both.
//!
//! The runtime reads this file before the program's own code runs. Two of
//! its settings matter to triage: one names an assembly for the runtime to
//! load into the program at start, and one turns off the runtime's event
//! tracing. Neither changes the program, so a signed one stays signed.

use crate::finding::Out;
use crate::script;
use crate::severity::Severity::{High, Med};
use crate::util::{printable_lossy, truncate_chars};
use memchr::memmem;
use regex::bytes::{Regex, RegexBuilder};
use std::sync::LazyLock;

const CHECK: &str = "clr-config";
/// Characters of a value shown in a finding.
const VALUE_MAX: usize = 120;

fn re(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .unicode(false)
        .build()
        .expect("configuration pattern")
}

static MANAGER: LazyLock<Regex> =
    LazyLock::new(|| re(r#"<\s*appDomainManager(Assembly|Type)\s+value\s*=\s*["']([^"']*)["']"#));
static ETW_OFF: LazyLock<Regex> =
    LazyLock::new(|| re(r#"<\s*etwEnable\s+enabled\s*=\s*["']\s*(false|0)\s*["']"#));
/// A class that derives from AppDomainManager, in C# or Visual Basic.
static MANAGER_CLASS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\bclass\s+\w+\s*:\s*(system\s*\.\s*)?appdomainmanager\b|\binherits\s+(system\.)?appdomainmanager\b",
    )
});
static ADDRESS_CALL: LazyLock<Regex> = LazyLock::new(|| re(r"\bGetDelegateForFunctionPointer\b"));
static NATIVE_MEMORY: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b(VirtualAlloc|VirtualProtect|NtAllocateVirtualMemory|NtProtectVirtualMemory)")
});
static DLL_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| re(r"\bDllImport\b|\bDeclare\s+(Function|Sub)\b"));
/// The two steps that set a signed .NET Framework program up as a host:
/// the same patterns as the `lolbin-copy` and `compile-on-host` rules.
static COPY_HOST: LazyLock<Regex> = LazyLock::new(|| {
    re(r"copy[^\n]{0,80}\\microsoft\.net\\framework(64)?\\v[0-9.]+\\[a-z0-9_.-]+\.exe")
});
static COMPILE: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"\bcsc(\.exe)?["' ][^\n]{0,200}/(t|target):(library|exe|winexe|module)"#)
});

/// True when `pos` is inside an XML comment.
fn in_comment(text: &[u8], pos: usize) -> bool {
    memmem::rfind(&text[..pos], b"<!--")
        .is_some_and(|open| memmem::find(&text[open..pos], b"-->").is_none())
}

fn shown(value: &[u8]) -> String {
    let text = printable_lossy(value);
    truncate_chars(text.trim(), VALUE_MAX).to_owned()
}

/// Note a place in the text: in a UTF-16 file, where its bytes are.
fn at(out: &mut Out, wide: bool, part: &str, start: usize, len: usize) {
    if wide {
        out.at_wide(part, 2 + 2 * start, 2 * len);
    } else {
        out.at(part, start, len);
    }
}

/// The checks of a text file: a configuration, the source of a loader, a
/// script that sets a host program up.
pub fn check(data: &[u8], out: &mut Out) {
    let Some((text, wide)) = script::as_text(data) else {
        return;
    };
    config(&text, wide, out);
    source(&text, wide, out);
    staging(&text, wide, out);
}

fn config(text: &[u8], wide: bool, out: &mut Out) {
    let (mut assembly, mut class) = (None, None);
    let mut places = Vec::new();
    for found in MANAGER.captures_iter(text) {
        let (Some(whole), Some(which), Some(value)) = (found.get(0), found.get(1), found.get(2))
        else {
            continue;
        };
        if in_comment(text, whole.start()) {
            continue;
        }
        let slot = if which.as_bytes().eq_ignore_ascii_case(b"assembly") {
            &mut assembly
        } else {
            &mut class
        };
        if slot.is_none() {
            *slot = Some(shown(value.as_bytes()));
            places.push((whole.start(), whole.len()));
        }
    }
    if !places.is_empty() {
        // "Name, Version=..., Culture=...": the simple name is the first part.
        out.ties.loads_assembly = assembly
            .as_deref()
            .map(|a| a.split(',').next().unwrap_or(a).trim().to_owned())
            .filter(|a| !a.is_empty());
        out.ties.loads_type = class.clone();
        let what = match (&class, &assembly) {
            (Some(class), Some(assembly)) => format!("the type {class} from {assembly}"),
            (Some(class), None) => format!("the type {class}"),
            (None, Some(assembly)) => format!("an AppDomainManager from {assembly}"),
            (None, None) => unreachable!("a place was noted"),
        };
        out.add(
            High,
            "clr-appdomain-manager",
            CHECK,
            format!(
                "the .NET configuration makes the runtime load {what} into the program at start, \
                 before the program's own code — AppDomainManager injection (ATT&CK T1574.014)"
            ),
        );
        for (start, len) in places {
            at(out, wide, "AppDomainManager setting", start, len);
        }
    }

    if let Some(found) = ETW_OFF
        .find_iter(text)
        .find(|m| !in_comment(text, m.start()))
    {
        out.add(
            Med,
            "clr-etw-off",
            CHECK,
            "the .NET configuration turns off the runtime's event tracing (etwEnable) for the \
             program: tools that watch which assemblies it loads are told nothing",
        );
        at(out, wide, "etwEnable setting", found.start(), found.len());
    }
}

/// The source of a class the runtime can be made to load into a program.
fn source(text: &[u8], wide: bool, out: &mut Out) {
    let Some(class) = MANAGER_CLASS.find(text) else {
        return;
    };
    const MANAGER: &str = "a class that derives from AppDomainManager, which the runtime can be \
                           made to load into another program at start";
    let runs = if let Some(call) = ADDRESS_CALL.find(text) {
        Some(("calls a memory address as a function", call))
    } else if DLL_IMPORT.is_match(text) {
        NATIVE_MEMORY.find(text).map(|native| {
            (
                "declares native functions that change what memory may run",
                native,
            )
        })
    } else {
        None
    };
    match runs {
        Some((what, place)) => {
            out.add(
                High,
                "clr-loader-source",
                CHECK,
                format!("source of a .NET loader: {MANAGER}, and code that {what}"),
            );
            at(
                out,
                wide,
                "AppDomainManager class",
                class.start(),
                class.len(),
            );
            at(out, wide, "native code", place.start(), place.len());
        }
        None => {
            out.add(
                Med,
                "clr-manager-source",
                CHECK,
                format!("source of {MANAGER}"),
            );
            at(
                out,
                wide,
                "AppDomainManager class",
                class.start(),
                class.len(),
            );
        }
    }
}

/// A script that copies a framework program out and compiles code beside it.
fn staging(text: &[u8], wide: bool, out: &mut Out) {
    let (Some(copy), Some(compile)) = (COPY_HOST.find(text), COMPILE.find(text)) else {
        return;
    };
    out.add(
        High,
        "script-clr-staging",
        CHECK,
        "the script copies a .NET Framework program out of its folder and compiles C# on the \
         host: it sets a signed program up to run code of its own",
    );
    at(
        out,
        wide,
        "copy of a framework program",
        copy.start(),
        copy.len(),
    );
    at(out, wide, "compile", compile.start(), compile.len());
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIJACK: &str = r#"<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater, Version=1.0.0.0, Culture=neutral" />
    <appDomainManagerType value="Updater.Init" />
    <etwEnable enabled="false"/>
  </runtime>
</configuration>
"#;

    fn found(text: &[u8]) -> Vec<(crate::severity::Severity, String, String)> {
        let mut out = Out::default();
        check(text, &mut out);
        out.findings
            .into_iter()
            .map(|f| (f.severity, f.category, f.description))
            .collect()
    }

    #[test]
    fn a_config_that_names_an_appdomain_manager_is_high_and_says_what_loads() {
        let got = found(HIJACK.as_bytes());
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(
            (got[0].0, got[0].1.as_str()),
            (High, "clr-appdomain-manager")
        );
        assert!(
            got[0]
                .2
                .contains("the type Updater.Init from Updater, Version=1.0.0.0, Culture=neutral"),
            "{}",
            got[0].2
        );
        assert_eq!((got[1].0, got[1].1.as_str()), (Med, "clr-etw-off"));
    }

    #[test]
    fn each_setting_is_reported_on_its_own() {
        let only_type = r#"<configuration><runtime><appDomainManagerType value='A.B'/></runtime></configuration>"#;
        let got = found(only_type.as_bytes());
        assert_eq!(got.len(), 1);
        assert!(got[0].2.contains("load the type A.B into"), "{}", got[0].2);

        let only_assembly = r#"<configuration><runtime><appDomainManagerAssembly value="Lib"/></runtime></configuration>"#;
        let got = found(only_assembly.as_bytes());
        assert!(
            got[0].2.contains("an AppDomainManager from Lib"),
            "{}",
            got[0].2
        );

        let only_etw =
            "<configuration><runtime><etwEnable enabled = \"0\" /></runtime></configuration>";
        let got = found(only_etw.as_bytes());
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1.as_str()), (Med, "clr-etw-off"));
    }

    #[test]
    fn an_ordinary_config_reports_nothing() {
        let plain = r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8"/></startup>
  <runtime>
    <etwEnable enabled="true"/>
    <gcServer enabled="false"/>
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="bin"/>
    </assemblyBinding>
  </runtime>
</configuration>
"#;
        assert!(found(plain.as_bytes()).is_empty());
        // Prose about the setting is not the setting.
        assert!(found(b"Set appDomainManagerType and etwEnable in the config file.\n").is_empty());
    }

    #[test]
    fn a_setting_inside_a_comment_is_not_reported() {
        let commented = r#"<configuration><runtime>
<!-- <appDomainManagerType value="Old.Init"/>
     <etwEnable enabled="false"/> -->
<gcServer enabled="true"/>
</runtime></configuration>"#;
        assert!(found(commented.as_bytes()).is_empty());
        // A comment that has closed hides nothing after it.
        let after = r#"<configuration><runtime><!-- note --><appDomainManagerType value="X.Y"/></runtime></configuration>"#;
        assert_eq!(found(after.as_bytes()).len(), 1);
    }

    #[test]
    fn a_utf16_config_is_read_and_its_place_is_in_the_file() {
        let mut wide = vec![0xff, 0xfe];
        wide.extend(HIJACK.encode_utf16().flat_map(u16::to_le_bytes));
        let mut out = Out::default();
        check(&wide, &mut out);
        assert_eq!(out.findings.len(), 2);
        let spot = &out.findings[0].evidence.as_deref().expect("a place").spots[0];
        let start = HIJACK.find("<appDomainManagerAssembly").unwrap();
        assert_eq!((spot.offset, spot.wide), (2 + 2 * start, true));
    }

    #[test]
    fn the_source_of_a_loader_is_high_and_of_a_manager_alone_med() {
        let class = "namespace Updater {\n  public class Init : AppDomainManager {\n";
        let call = "    var run = (Run)Marshal.GetDelegateForFunctionPointer(p, typeof(Run));\n";
        let got = found(format!("{class}{call}  }}\n}}\n").as_bytes());
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!((got[0].0, got[0].1.as_str()), (High, "clr-loader-source"));
        assert!(got[0].2.ends_with("calls a memory address as a function"));

        let native = "    [DllImport(\"kernel32\")] static extern bool VirtualProtect(IntPtr a, UIntPtr b, uint c, out uint d);\n";
        let got = found(format!("{class}{native}  }}\n}}\n").as_bytes());
        assert_eq!((got[0].0, got[0].1.as_str()), (High, "clr-loader-source"));

        let got = found(format!("{class}  }}\n}}\n").as_bytes());
        assert_eq!((got[0].0, got[0].1.as_str()), (Med, "clr-manager-source"));

        let basic = "Public Class Init\n  Inherits System.AppDomainManager\nEnd Class\n";
        assert_eq!(found(basic.as_bytes())[0].1, "clr-manager-source");

        // The call without the class, and a class of another base: nothing here.
        assert!(found(format!("class A : Form {{\n{call}}}\n").as_bytes()).is_empty());
        assert!(found(b"// see AppDomainManager in the documentation\n").is_empty());
    }

    #[test]
    fn a_script_that_copies_a_host_and_compiles_beside_it_is_high() {
        let copy = "Copy-Item C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\AppLaunch.exe \"$d\\app.exe\"\n";
        let compile = "& $csc\\csc.exe /nologo /target:library /out:\"$d\\lib.dll\" lib.cs\n";
        let got = found(format!("{copy}{compile}").as_bytes());
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!((got[0].0, got[0].1.as_str()), (High, "script-clr-staging"));
        assert!(found(copy.as_bytes()).is_empty());
        assert!(found(compile.as_bytes()).is_empty());
    }

    #[test]
    fn a_value_is_shown_in_printable_characters_and_cut_short() {
        let long = format!(
            "<configuration><runtime><appDomainManagerType value=\"A\u{1b}[31m{}\"/></runtime></configuration>",
            "b".repeat(400)
        );
        let got = found(long.as_bytes());
        assert_eq!(got.len(), 1);
        assert!(!got[0].2.contains('\u{1b}'));
        assert!(got[0].2.contains("A?[31m"));
        assert!(got[0].2.len() < 400, "{}", got[0].2.len());
    }
}
