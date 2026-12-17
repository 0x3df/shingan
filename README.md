<p align="center">
  <img src=".github/banner.png" alt="Shingan (真贋), static triage of untrusted files for analysts: one fast binary that reads a sample and never runs it, by 0x3df" width="100%">
</p>

<p align="center">
  <a href="https://github.com/0x3df/shingan/tags"><img alt="Release" src="https://img.shields.io/github/v/tag/0x3df/shingan?label=release&labelColor=0A0A0A&color=F3E9C6"></a>
  <a href="LICENSE"><img alt="Code: MIT" src="https://img.shields.io/badge/code-MIT-F3E9C6?labelColor=0A0A0A&color=F3E9C6"></a>
  <a href="#install"><img alt="Platforms: macOS, Linux, Windows" src="https://img.shields.io/badge/platform-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-F3E9C6?labelColor=0A0A0A&color=F3E9C6"></a>
  <a href="#checks"><img alt="Reads: programs, documents, archives, scripts" src="https://img.shields.io/badge/reads-programs%20%C2%B7%20documents%20%C2%B7%20archives%20%C2%B7%20scripts-F3E9C6?labelColor=0A0A0A&color=F3E9C6"></a>
  <a href="#output"><img alt="Output: text, JSON, NDJSON" src="https://img.shields.io/badge/output-text%20%C2%B7%20JSON%20%C2%B7%20NDJSON-F3E9C6?labelColor=0A0A0A&color=F3E9C6"></a>
  <a href="#setup"><img alt="Network: setup only" src="https://img.shields.io/badge/network-setup%20only-F3E9C6?labelColor=0A0A0A&color=F3E9C6"></a>
</p>

# Shingan: static triage of untrusted files in one fast binary

```sh
shingan scan suspicious.exe
```

That reads the file, never runs it, and prints what an analyst would look for
first: embedded indicators, decoded strings, how a program is built, what a
document or an archive carries, script cradles and YARA matches. It exits `1`
when anything is at or above the threshold.

Version 0.2.0: **45 built-in rules**, 3 profiles, structure checks for PE,
ELF, Mach-O, Office documents, PDF, RTF, shortcuts and archives, YARA built
in, reports as text, JSON or one line of JSON per file. 300 system binaries
in a tenth of a second on the light profile ([Speed](#speed)).

## Table of contents

- [Overview](#overview)
- [How it fits together](#how-it-fits-together)
- [Install](#install)
- [Use](#use)
- [Profiles](#profiles)
- [Checks](#checks)
- [Pattern rules](#pattern-rules)
- [Setup](#setup)
- [Rule packs](#rule-packs)
- [Corpus and similarity](#corpus-and-similarity)
- [Baselines](#baselines)
- [Output](#output)
- [Speed](#speed)
- [Rules](#rules)
- [Check and build](#check-and-build)
- [Contribute](#contribute)
- [Licence](#licence)

## Overview

A file lands in the inbox: an attachment, a binary pulled off a host, a script
from a ticket. Before a sandbox or a disassembler, the first questions are
plain ones. What is it, what does it reference, is anything hidden in it, and
does it look like something already seen? Shingan answers those from the
bytes alone and says which findings deserve a second look.

It is for:

- a first pass over an unknown binary, document, archive, shortcut or script
- pulling the indicators out of a sample: URLs, IPs, mutexes, paths, hashes,
  tool names
- sweeping a directory of samples for structure that stands out
- grouping related samples by imphash and shared strings
- machine-readable findings for a case note, a ticket or a pipeline

It is not an antivirus, a sandbox or a verdict. Its findings are leads for an
analyst.

Maintained by 0x3df. Code under [MIT](LICENSE).

## How it fits together

```text
  untrusted files  (read from disk, never run)
        |
        v
  +----------------------------+     +----------------------------------+
  |  string pools              |     |  structure                       |
  |  ASCII and UTF-16LE runs,  |     |  PE, ELF and Mach-O headers,     |
  |  the text inside archives  |     |  Office documents, PDF, RTF,     |
  |  and documents, then       |     |  shortcuts, archives, nested     |
  |  decoded: base64, XOR,     |     |  files, script triage            |
  |  reversed                  |     |                                  |
  +-------------+--------------+     +----------------+-----------------+
                |                                     |
                v                                     v
  +----------------------------+     +----------------------------------+
  |  pattern rules             |     |  YARA (built in)                 |
  |  45 built in, plus your    |     |  capa, FLOSS (optional tools)    |
  |  own *.rules files         |     |  corpus similarity               |
  +-------------+--------------+     +----------------+-----------------+
                |                                     |
                +------------------+------------------+
                                   |
                                   v
  findings   severity, category, description, sample
                                   |
                                   v
  baseline   marks what is new since the last run
                                   |
                                   v
  report     text, JSON or NDJSON, exit status 0, 1 or 2
```

Every file is scanned on its own worker thread. `shingan setup` is the only
command that touches the network. It downloads the rule packs, capa and
FLOSS, each pinned by SHA-256 in the source, and nothing else.

## Install

Releases carry one self-contained binary per platform:

| Platform | Asset |
|---|---|
| macOS, Apple silicon | `shingan-<version>-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `shingan-<version>-x86_64-apple-darwin.tar.gz` |
| Linux x86-64, static | `shingan-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Windows x86-64 | `shingan-<version>-x86_64-pc-windows-msvc.zip` |

Each release also has a `SHA256SUMS` file and a build attestation. Check a
download before running it:

```sh
shasum -a 256 --check --ignore-missing SHA256SUMS
```

On Linux `sha256sum --check --ignore-missing SHA256SUMS` does the same. In
PowerShell, compare the hash with the file's line in `SHA256SUMS`:

```powershell
(Get-FileHash .\shingan-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
```

```sh
gh attestation verify shingan-<version>-<target>.tar.gz --repo 0x3df/shingan
```

The binaries are not code-signed. The Linux build is static and the Windows
build needs no C runtime DLL, so either runs on a bare host.

To build from source, with [Rust](https://rustup.rs/) installed:

```sh
cargo install --locked --git https://github.com/0x3df/shingan shingan
```

Then, once, install the public rule packs, capa and FLOSS, and see what is in
place:

```sh
shingan setup
```

```sh
shingan doctor
```

`setup` needs HTTPS access to `github.com` and nothing else: no `git`, no
Python, no administrator rights. Without it everything else still works, and
a check that needs a pack or a tool reports `SKIP` with the command to run.
See [Setup](#setup).

## Use

```sh
shingan scan suspicious.exe                  # default triage
shingan scan -p light samples/               # fast pass over a directory
shingan scan -p extensive suspicious.exe     # + capa, FLOSS, corpus similarity
shingan scan -m MED -q samples/              # lower threshold, one line per file
shingan scan --evidence suspicious.exe       # show what each finding matched
shingan scan --json -o case-42.json samples/ # JSON report
shingan scan --format ndjson samples/        # one line of JSON per file
shingan scan --baseline inbox.json incoming/ # mark what is new since last run
```

| Command | Job |
|---|---|
| `shingan scan <path>...` | Scan files or directories |
| `shingan setup` | Install the pinned rule packs, capa and FLOSS into the cache; `--list` shows every file and its hash, `--from DIR` installs without a network |
| `shingan doctor` | Show what is installed, with each pack's commit and each tool's version and hash |
| `shingan corpus index <dir>` | Fingerprint a directory of reference samples |
| `shingan corpus query <file>` | Compare one file with the corpus |
| `shingan rules list` | List the pattern rules in use |
| `shingan rules check <dir>` | Validate your own `*.rules` files |
| `shingan extract <path>...` | List the IPs, URLs, hashes, mutexes and emails in logs and text dumps |

The threshold is `HIGH` unless `-m` says otherwise. `scan` exits `0` when
nothing reaches it, `1` when something does, and `2` on a usage or tool
error.

A file that was not read is `UNREAD`, never `CLEAR`: the report names it,
counts it apart from the clear files, and says that the closing verdict does
not cover it. Files over 256 MiB are left unread; `--max-size` moves the
limit. A file that cannot be read, or a path that is not there, is an error:
the other files are scanned, and when none of them is flagged the exit
status is `2`, not `0`.

`-j` sets the number of worker threads, one per CPU by default.

## Profiles

| Profile | What runs | Use |
|---|---|---|
| `light` | String pools, pattern rules, the structure of programs, documents, shortcuts and archives, nested PE, embedded content, resources | A fast first look, or a large directory |
| `default` | + decoded pools, the text inside archives and documents, import capabilities, YARA, script triage | Normal triage |
| `extensive` | + capa, FLOSS strings, corpus similarity | One sample, in depth |

A check whose tool or data is missing prints a `SKIP` line with the reason. It
does not fail the run:

```text
  SKIP  yara: no YARA rules found; run `shingan setup`, or pass --yara DIR
  SKIP  capa: capa is not installed; run `shingan setup --tool capa`, or put capa on PATH
```

A scan never downloads what is missing. It names the command, and you run it.

## Checks

| Check | Profile | Finds |
|---|---|---|
| Pattern rules | light | Build paths, user names, PDB paths, staging domains, URLs, IPs, LOLBin command lines, mutexes, base64 blobs, persistence and reconnaissance strings, known tool names, packer markers, what a .NET loader and its install script say (a memory address called as a function, a framework program copied out of its folder, C# compiled on the host) |
| PE headers | light | Malformed headers, timestamps, Rich header and its checksum, .NET, PDB path, sections with write and execute, section entropy, entry point outside the first section, overlay, TLS callbacks, exports in an EXE, missing relocations, signature presence |
| PE imports | light | Imphash, ordinal-only imports, network and crypto import stacks, API names present only as strings |
| Nested PE | light | Executables embedded beyond offset 0, with offsets |
| Embedded content | light | Common shellcode stubs, ZIP, RAR, 7-Zip and CAB signatures, a 4 KB entropy map, a file of no known format that is high-entropy from end to end |
| .NET metadata | light | For a managed program, from its metadata tables: its name and the assemblies it refers to, the native functions it declares, a type that derives from AppDomainManager, a call that turns a memory address into a function, an assembly loaded from bytes in memory. From the default profile, sets of native functions: memory and thread, or memory, write and thread |
| .NET hosts | light | A `.exe.config` that makes the runtime load an AppDomainManager into the program at start, or that turns off the runtime's event tracing. C# or Visual Basic source of an AppDomainManager, and whether it runs native code. A script that copies a framework program out of its folder and compiles code beside it |
| Folder | light | The files of one folder read together: the assembly a configuration loads, the program that configuration belongs to, an encrypted file beside a loader |
| PE resources | light | VERSIONINFO and file name mismatches, manifest execution level, executables, archives or high-entropy blobs in resources, resource timestamps, icon reuse |
| ELF | light | Segments that are writable and executable, an executable stack, an entry point outside the code, missing section headers, packed code, an unusual program loader, library paths anyone can write to, imports that reach into other processes, kernel modules |
| Mach-O | light | Who signed it (a team, ad-hoc or nobody), entitlements that switch a protection off, segments that are writable and executable, packed or encrypted code, a missing `__PAGEZERO`, library paths anyone can write to, imports that reach into other processes or the keychain. A universal file is read one architecture at a time |
| Archives | light | ZIP and gzip. Password-protected members, members Windows runs when opened, names made to look like documents, paths that leave the unpack folder, symbolic links, decompression bombs, members that share bytes of the file, members that do not unpack to the size the archive declares, bytes in front of the archive, a program under another name |
| Office documents | light | OOXML and the older OLE files. VBA macros and what they do (run on open, start programs, download, call into memory, hide their text), Excel 4.0 macro sheets, remote templates and linked objects, DDE, embedded and packaged files, ActiveX, notable OLE classes, encryption, macro content under a macro-free name, attachments in a saved Outlook message |
| Shortcuts | light | What a `.lnk` starts and with which arguments, a script host or LOLBin as the target, arguments pushed out of sight, a document's icon on a program, a minimised window, a network target, data after the shortcut, the machine it was made on |
| PDF | light | JavaScript, launch actions, embedded files, actions that run on open, names hidden behind hex escapes, three or more stacked filters, encryption, bytes in front of the header or after the end |
| RTF | light | Embedded OLE objects and their classes, packaged files, objects that update on open, remote templates, DDE, a non-standard header, data after the closing brace |
| Decoded pools | default | Strings that only appear after base64, single-byte XOR or reversal |
| Import capabilities | default | Process injection API sets, hooking, keystroke capture, process launch |
| YARA | default | Matches from the fetched packs or your own `--yara DIR`, at most 15 listed per file |
| Script triage | default | Download cradles, downloaders, persistence strings and obfuscation density in PowerShell, JavaScript, VBScript, VBA, HTA and batch files, UTF-16 included |
| capa | extensive | Capabilities, for PE and ELF files, from the capa that `setup` installed or one on `PATH` |
| FLOSS | extensive | Strings a program builds only when it runs (stack, tight and decoded), added to the pool, for PE files, from the FLOSS that `setup` installed or one on `PATH` |
| Similarity | extensive | Imphash matches and string overlap with the reference corpus |

Every file, whatever it is, gets the string pools, the pattern rules, the
nested-PE and embedded-content checks, and YARA.

A managed program imports one function from one library, so its import
table says nothing about it. Its metadata tables name what it uses, and
those are read: every type it defines and the type each derives from, the
methods of other assemblies it calls, the native functions it declares with
`DllImport`. A type that derives from `AppDomainManager` is `MED`; with a
way to run code from memory (a call to `GetDelegateForFunctionPointer`,
native functions that make memory executable and start a thread, an
assembly loaded from bytes) it is `HIGH`, `dotnet-loader`. Metadata that the
CLI header points at and that cannot be read is `LOW`.

### Folders

A loader often comes as a kit: a signed program, a configuration file or a
small library that makes it load something, and the payload encrypted in a
file of its own. Some of those files say little alone, so the files of one
folder are read together once each has been scanned:

| Finding | Grade | Says |
|---|---|---|
| `folder-loaded` | `HIGH` | A configuration in the folder makes its program load this assembly at start. Matched by the assembly's name in its metadata, or by the file's name |
| `folder-host` | `HIGH` | `name.exe.config` in the folder makes this program, `name.exe`, load an assembly at start. The program can be clean and signed; started from this folder it runs someone else's code first |
| `folder-payload` | `HIGH` | An encrypted file (`opaque-blob`, `MED` alone) beside a loader: a `dotnet-loader`, the source of one, or a configuration that names an AppDomainManager |

`opaque-blob` is a file whose every 4 KB block is high-entropy and that
starts like no picture, sound, video, font, archive, compressed stream or
certificate store. A compressed stream with no signature of its own (Brotli,
for one) reads the same way, and an encrypted file behind a picture's first
bytes is not reported at all.

What this does not do: files given from different folders are not read
together, a folder with more than three encrypted files has none of them
taken for a payload, and a folder with more than 2,000 files is not read
together at all; the summary then has a `SKIP` line that says so. Because a
folder is judged as a whole, a file's report is written when its folder is
done, not when the file is.

### Grades

A grade says how hostile a finding is, not how interesting it is.

| Grade | Means | Examples |
|---|---|---|
| `HIGH` | The file does something, or is built to do something, that a clean file has little reason for | A macro that starts a program, a command of a credential-theft tool, a shellcode stub, a configuration that loads code into another program, a .NET loader, an encrypted file beside a loader |
| `MED` | A capability or a construction that hostile files have and clean ones sometimes share | The native functions of process injection, a packed section, an embedded URL, an encrypted file of no known format |
| `LOW` | Unusual, or telling about where the file came from, and common in clean files | A build path, a user name in a path, an internal domain name, the names of anti-debugging functions |
| `INFO` | A description | Type, hashes, sections, the assemblies a program refers to |

What a file gives away about its author is never above `LOW`: a build
path, a user name, a PDB path that names a user profile, an internal or
staging domain, a repository address. A clean program carries these as often
as a hostile one. They are what to pivot on once a file is flagged for what
it does. To fail a scan on them all the same, as when checking what your own
builds give away, scan with `-m LOW`, or keep those rules at a higher grade
in a rules file of your own and scan with `--no-builtin-rules --rules DIR`.

An archive or a document is opened in memory, never unpacked to disk: each
member is read up to 16 MiB, a file up to 64 MiB in all, at most 10,000
members of one archive, and an archive inside an archive three levels deep.
The limits count the bytes a read produced. A size the file declares decides
nothing: a member that declares one byte is stopped at 16 MiB like any
other, and one that declares more than it holds is still opened. The
smallest members are opened first, and a `SKIP` line says how many were
left closed. From the default profile the text found inside
joins the string pool, so a URL in a compressed member or in a macro reaches
the same rules as a plain string. A program found inside is reported with its
name. Password-protected content is reported and left closed.

Macros are read, not run: the VBA source is decompressed and searched. capa
and FLOSS are separate programs. Shingan starts them with the file's path
and reads their output; it never loads or emulates a sample itself. A tool
gets five minutes for a file. One that takes longer is killed together with
every process it started (both tools ship as bundles that start a second
process), and so is one that writes more than 64 MiB of output. Either is a
`SKIP` line for that file. Ctrl-C during a scan ends the tools with Shingan,
and so does a hangup or a request to end; a signal that was ignored when
Shingan started, as under `nohup`, stays ignored.

### Decoded pools

Before the rules run, the string pool grows by what these decoders recover:

- **base64**, tried at every alignment, so a blob glued to other text still
  decodes. A blob that is not text as a whole is searched for the text in
  it, plain or UTF-16LE: a payload behind an alphabet table, or an encoded
  PowerShell command
- **single-byte XOR**, by dragging known fragments (`http://`, `C:\Users`,
  `cmd.exe` and others) across the file under every key, plus a full sweep of
  files up to 256 KB
- **reversed** printable runs that hold a URL, a path or a file extension

A URL, a path or a configuration value hidden that way reaches the same rules
as a plain string.

## Pattern rules

Rules are lines in `*.rules` files, the same format the built-in ones use:

```text
SEVERITY@@category@@pattern@@description     # CRIT HIGH MED LOW INFO
OK@@name@@pattern                            # suppress a known-good match
OK@@name@@pattern@@category                  # the same, for one category only
```

The pattern is a case-insensitive regular expression in the syntax of Rust's
[`regex`](https://docs.rs/regex/latest/regex/#syntax) crate, matched against
each pool string. An `OK` line drops matches whose text it matches: for every
rule, or with a fourth field only for the rules of that category.

[`90-known-good.rules`](rules.d/90-known-good.rules) holds the built-in `OK`
lines. They keep the `b64` rule off text that only looks like base64 (a path,
one long name, a hash, an alphabet table) and the `url` rule off addresses
that are in every signed program or XML document and that the file's author
does not control: certificate authorities and XML namespaces. Each matches
the whole text of a match, so `http://ocsp.apple.com.example.test` is still
reported. They never stop a decoder: what a base64 blob holds is decoded and
matched as before. To see everything, scan with `--no-builtin-rules` and your
own copy of the rule files.

The built-in rules live in [`rules.d/`](rules.d/) and are compiled into the
binary. Add your own with `--rules DIR`, and leave the built-in ones out with
`--no-builtin-rules`:

```sh
shingan rules check my-rules/
```

```sh
shingan scan --rules my-rules/ suspicious.exe
```

The tests in [`tests/rules_fixtures.rs`](tests/rules_fixtures.rs) hold the
built-in rules to three fixtures: every expected category fires on
[`indicators.txt`](tests/fixtures/indicators.txt), and nothing fires on
[`benign.txt`](tests/fixtures/benign.txt) or
[`known-good.txt`](tests/fixtures/known-good.txt).

## Setup

```sh
shingan setup
```

That installs everything optional into the cache directory: five rule packs,
capa and FLOSS. It asks for no password, installs nothing system-wide and
does not touch `PATH`.

Every file it downloads is pinned in the source
([`src/setup.rs`](src/setup.rs)): its address, its size and its SHA-256. A
rule pack is the ZIP archive of one commit, from the project's own
repository. capa and FLOSS are the archives their authors publish with a
release. A file is used only when its size and hash match the pin, and the
program inside a tool's archive is checked against a second pinned hash.
A new version of a pack or a tool arrives with a new version of Shingan.

| Tool | Version | Licence | Builds |
|---|---|---|---|
| [capa](https://github.com/mandiant/capa) | 10.0.0 | Apache-2.0 | Linux x86-64 and arm64, macOS x86-64 and arm64, Windows x86-64 |
| [FLOSS](https://github.com/mandiant/flare-floss) | 3.2.0 | Apache-2.0 | Linux x86-64, macOS arm64, Windows x86-64 |

The packs are in [Rule packs](#rule-packs).

| Command | Does |
|---|---|
| `shingan setup` | Install what is missing. What is already there is left alone |
| `shingan setup --pack NAME`, `--tool NAME` | Install only what you name |
| `shingan setup --no-tools` | The rule packs only: an 8 MB download in place of 75 to 95 MB, by platform |
| `shingan setup --update` | Install again what is already there |
| `shingan setup --list` | Print every pinned file with its licence, address, size and SHA-256, and install nothing |
| `shingan setup --from DIR` | Install from files you saved in `DIR` under the names `--list` shows. No network; the same checks |
| `shingan doctor` | Show each pack's commit and archive hash, and each tool's version and hash |

A rule pack's archive is one GitHub builds when it is asked for
(`archive/<commit>.zip`), and GitHub does not promise that the same commit
gives the same bytes for ever. If they change, the hash no longer matches
and `setup` installs nothing from that archive: it fails, and says which
file. Nothing unchecked is ever installed. Until a version of Shingan with
a new pin is out, `--from DIR` installs a copy of the archive saved while it
still matched, on the same checks. capa and FLOSS are files their authors
uploaded with a release, and do not change this way.

Before each scan on the extensive profile, the installed capa and FLOSS are
hashed again. A program that is not the pinned one is not run: the report
says so, `doctor` fails, and `shingan setup --tool NAME` puts the pinned one
back. Where a tool has no build for your platform, or you want another
version, put your own on `PATH`: Shingan uses it and `doctor` shows its hash
without vouching for it. Only the absolute directories of `PATH` are
searched. An entry such as `.` names the current directory, which may be a
folder of samples, so a file there called `capa` is never run.

The capa and FLOSS builds are their authors' own, unchanged. Each is a 30 to
45 MB download and takes seconds to start. The Linux builds link against
glibc, so they do not run on a musl-only system such as Alpine, where
Shingan's own static binary does. They parse the sample too, so the note
under [Rules](#rules) about an isolated host applies to them most of all.

| Platform | Cache directory |
|---|---|
| macOS | `~/Library/Caches/shingan` |
| Linux | `$XDG_CACHE_HOME/shingan`, or `~/.cache/shingan` |
| Windows | `%LOCALAPPDATA%\shingan` |

`--cache-dir` or `SHINGAN_CACHE` moves it. Whoever can write to the cache
directory decides which rules a scan loads, so keep it yours alone.

The compiled YARA rules in the cache are machine code, which a scan loads
and runs. On Linux and macOS Shingan loads them only when the file and its
directory belong to you and no one else can write to them, and compiles the
rules again otherwise. On Windows it makes no such check: it relies on the
permissions of your user profile, which let only you, administrators and
the system write under `%LOCALAPPDATA%`. If you move the cache on Windows,
move it to a directory with permissions as tight.

## Rule packs

Shingan ships no third-party rules. `shingan setup` installs these public
packs into the cache directory, where each stays under its own licence:

| Pack | Source | Licence | Used by |
|---|---|---|---|
| `signature-base` | [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | [Detection Rule License 1.1](https://github.com/Neo23x0/signature-base/blob/master/LICENSE) | YARA |
| `elastic` | [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts) | [Elastic License 2.0](https://github.com/elastic/protections-artifacts/blob/main/LICENSE.txt) | YARA |
| `yara-rules-community` | [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | [GPL-2.0](https://github.com/Yara-Rules/rules/blob/master/LICENSE) | YARA |
| `atr` | [advanced-threat-research/Yara-Rules](https://github.com/advanced-threat-research/Yara-Rules) | [Apache-2.0](https://github.com/advanced-threat-research/Yara-Rules/blob/master/LICENSE) | YARA |
| `capa-rules` | [mandiant/capa-rules](https://github.com/mandiant/capa-rules) | [Apache-2.0](https://github.com/mandiant/capa-rules/blob/master/LICENSE.txt) | capa |

Read a pack's licence before you use it at work: the Elastic License and the
Detection Rule License restrict some commercial and hosted uses.
`shingan setup --pack NAME` installs only the packs you name. Each pack is
pinned to one commit, which `shingan setup --list` and `shingan doctor`
show; only the rule files, the licence and the readme are kept from its
archive.

The first scan after `setup` compiles the YARA rules, about 21,900 of them in
a few seconds, and caches the result; later scans load the cache. A rule file
that does not compile under [yara-x](https://github.com/VirusTotal/yara-x) is
left out and counted. Severity follows a rule's `score` metadata: `HIGH` from
75, `MED` from 50, otherwise `LOW`. A rule without a score is `HIGH`, except
in the community pack's descriptive sets (packers, crypto constants,
capabilities, anti-debug, email, PDF layout, PowerPoint mouse-over), which
are `LOW`.

Three parts of the community pack are handled apart. Its PDF set
(`maldocs/Maldoc_PDF.yar`) describes how a PDF is laid out: no `trailer`
keyword, more than one `%%EOF`. Most PDFs written today are laid out that
way, so its matches are `LOW`; Shingan's own PDF check reports the content
that matters. Its PowerPoint set (`maldocs/Maldoc_PowerPointMouse.yar`)
holds two rules of one word each, `powershell` and `ppaction`, which match
any file that says the word; its matches are `LOW` too. One file,
`packers/Javascript_exploit_and_obfuscation.yar`, is
left out: a pattern in it matches at every letter and digit, and took 10 to
25 seconds on PDFs under 1 MB.

`--yara DIR` uses your own rules in place of the packs, and `--no-yara` skips
the check.

### False positives from the packs

The packs are written to catch malware, not tested against every clean file,
and community rules in particular can match system binaries. On the 300 macOS
system binaries in [Speed](#speed), two community rules flag one file each at
`HIGH`. A finding names its rule and the file the rule came from:

```text
  HIGH  yara              YARA: maldoc_getEIP_method_1 (yara-rules-community/maldocs/maldoc_somerules.yar)
```

When a rule misfires on your files:

- **Exclude it.** Delete the rule's file, or the rule inside it, from the pack
  in the cache directory: here
  `packs/yara-rules-community/maldocs/maldoc_somerules.yar`. The next scan
  recompiles without it. `shingan setup --update` restores a pack's files, so
  take the rule out again after an update.
- **Leave a pack out.** `shingan setup --pack NAME` installs only the packs
  you name, and deleting a pack's directory under `packs/` drops one you have.
- **Use your own set.** The packs are pinned, so they change only with a new
  version of Shingan. For rules you choose yourself, put them in a directory
  of your own and scan with `--yara DIR`.
- **Review it once.** With `--baseline`, a finding you have already seen stays
  out of the verdict on later runs.

## Corpus and similarity

A reference corpus tells you whether a new sample resembles one you have
already worked:

```sh
shingan corpus index /path/to/reference-samples
```

```sh
shingan scan -p extensive suspicious.exe
```

The index holds each reference file's hash, imphash and most frequent strings.
A scan on the extensive profile reports an imphash match as `MED`, and string
overlap as `MED` from 90% and `INFO` from 50%. The index describes your
samples, so read it before you share it.

## Baselines

```sh
shingan scan --baseline inbox.json incoming/
```

The first run records every finding in `inbox.json`. Later runs mark findings
the baseline does not have as `+NEW`, count what is new and what is resolved,
and apply the threshold to new findings only, so a file you have already
reviewed stays quiet until it changes. The baseline is refreshed after each
run. `--new-only` also leaves out files whose content the baseline has already
seen.

A file is known by its content, and failing that by its path. When the
content is what the baseline saw, nothing in it is new. When the path is
known but the content has changed, a finding is new if the baseline has none
of its category and description, if more strings match than did, or if it
lists a match the baseline's finding does not: a second URL in a file that
already had one is `+NEW`. A finding lists its first eight matches, so a
match that replaces another further down, with the count unchanged, is not
seen as new. A file that was not read keeps the record it had.

```text
in/drop.txt
  text  526 B  sha256 46f3d6f773399ae60eb9f069ec8f99e2c8b94f10429d500ca9d2d518653a7524
  +NEW HIGH  tool-strings          Credential-access tool command string
                                   sekurlsa
  +NEW MED   lolbin                cmd.exe /c invocation string
                                   cmd.exe /c
```

## Output

The text report, here for the test fixture in this repository
(`shingan scan --no-yara tests/fixtures/indicators.txt`, shortened):

```text
shingan 0.2.0  profile default  threshold HIGH  1 file

tests/fixtures/indicators.txt
  text  526 B  sha256 46f3d6f773399ae60eb9f069ec8f99e2c8b94f10429d500ca9d2d518653a7524
  HIGH  tool-strings          Credential-access tool command string
                              sekurlsa
  MED   lolbin                cmd.exe /c invocation string
                              cmd.exe /c
  MED   url                   Embedded URL — review each
                              hxxps://stage[.]dev[.]local
  MED   persistence-registry  Registry Run-key persistence string
                              CurrentVersion\Run
  LOW   build-path            Absolute build path embedded in the file
                              C:\Users\analyst\source\repos\sample\sample.pdb
  LOW   username              User name embedded in a path
                              C:\Users\analyst\
  LOW   antivm                Virtualization or sandbox product string
                              vmware
  INFO  guid                  GUID (may pin a build or type library)
                              {e2011457-1546-43c5-a5fe-008deee3d3f0}
  CRIT 0  HIGH 1  MED 10  LOW 7  INFO 4   22 strings, 21 of 45 rules hit, 4 ms
  FLAGGED  1 finding at or above HIGH

Summary
  1 file, 1 flagged, 0 clear   CRIT 0  HIGH 1  MED 10  LOW 7  INFO 4   35 ms
  FLAGGED  threshold HIGH
```

Findings are listed from the most severe down. The line under a finding
shows the first matches, as many as fit in 160 characters; the JSON lists up
to eight, and `hits` counts the strings that matched. `-q` prints one line per file. The summary of a scan of more than
20 files names the flagged files and counts the clear ones.

Colour is used only when standard output is a terminal, and never when
`NO_COLOR` is set. `--color always` or `--color never` overrides both.

### Evidence

`--evidence` (`-e`) shows the analyst the evidence behind each finding. Under
every finding the text report says which rule matched, what it matched, where
that is in the file, and what is around it. `-o FILE` saves the same report as
text. Here for the same fixture
(`shingan scan --evidence --no-yara tests/fixtures/indicators.txt`,
shortened):

```text
  HIGH  tool-strings          Credential-access tool command string
        matched by  rule at 50-technique.rules:18, pattern mimikatz|sekurlsa|lsadump|invoke-mimikatz|hashdump
        match 1: "sekurlsa"  (8 bytes)
          at       file offset 0x19D (413)
          context  ...soft\\Windows\\CurrentVersion\\Run\n>>sekurlsa<<::logonpasswords\nNov  5 2026 14:...
```

A match in bytes that are not text is shown as hex with the printable
characters beside it, and the lines that hold the match are marked `>`:

```text
  MED   shellcode-stub  x64 shellcode prologue at file offset 0x477
        matched by  check embedded
        match 1 x64 prologue: not text, 6 bytes; the lines marked > below
          at       file offset 0x477 (1143)
          context   ...
                    00000457  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |????????????????|
                    00000467  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |????????????????|
                  > 00000477  fc 48 83 e4 f0 e8 c0 00  00 00 90 90 90 90 90 90  |?H??????????????|
                    00000487  90 90 90 90 90 90 90 90  90 90 90 90 90 90 90 90  |????????????????|
                    00000497  90 90 90 90 90 90                                 |??????|
                    ...
```

A check that reads a file's structure shows what it measured against its
limit, the field or structure it read, and the bytes of that structure where
it has an offset in the file:

```text
  LOW   pe-tls        TLS directory with 3 callback(s) — code that runs before the entry point (common in anti-debug and unpacking stubs)
        matched by  check pe-headers
        measured    3 callback address(es) in the TLS directory's callback array; any is reported
        read 1 data directory entry 9 (TLS table): not text, 8 bytes; the lines marked > below
          at       file offset 0x150 (336)
          context   ...
                    00000130  00 40 01 00 50 00 00 00  00 00 00 00 00 00 00 00  |?@??P???????????|
                    00000140  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |????????????????|
                  > 00000150  40 b2 00 00 28 00 00 00  00 00 00 00 00 00 00 00  |@???(???????????|
                    ...
```

A string a decoder rebuilt says which decoder, and which bytes of the file
the decoder read:

```text
  MED   url             Embedded URL — review each  (2 strings)
        matched by  rule at 30-infrastructure.rules:3, pattern https?://[a-z0-9.-]{4,}
        match 1: "hxxp://stage[.]example[.]test"  (25 bytes)
          at       not in the file as it stands: text decoded from base64
          from     58 bytes at file offset 0x11 (17): "BLOBaHR0cDovL3N0YWdlLmV4YW1wbGUudGVzdC9wYW5lbC9nYXRlLnBocA"
          context  ???>>hxxp://stage[.]example[.]test<</panel/gate.php
        match 2: "hxxps://cdn[.]example[.]test"  (24 bytes)
          at       not in the file as it stands: text decoded with the one-byte XOR key 0x37
          from     40 bytes at file offset 0x4D (77), not text:
                     0000004D  00 00 00 5f 43 43 47 44  0d 18 18 54 53 59 19 52  |???_CCGD???TSY?R|
                     0000005D  4f 56 5a 47 5b 52 19 43  52 44 43 18 42 47 53 56  |OVZG[R?CRDC?BGSV|
                     0000006D  43 52 19 52 4f 52 00 00                           |CR?ROR??|
          context  777>>hxxps://cdn[.]example[.]test<</update.exe77
```

What each kind of finding shows:

| Finding from | Rule shown | What it rests on |
|---|---|---|
| A pattern rule | The rule's file and line, and its pattern | The offset in the file of each match, for ASCII and UTF-16LE strings alike |
| A pattern rule, on a string a decoder rebuilt | The same | The decoder (base64, XOR and its key, reversed text, a PDF hex string), and the offset, count and bytes of what it read in the file |
| A pattern rule, on other text that is not in the file as it stands | The same | Where the text came from: the name of the content inside the file and the offset in it, or the macro or field it was read from |
| YARA | The rule's name and its rule file | The first match of each of the rule's patterns, by the pattern's name (`$a`) |
| The `embedded` and `script` checks | The check's name | The bytes the check read: a signature, a prologue, a high-entropy block, the first of each script building block |
| The PE, ELF, Mach-O, archive, OLE, shortcut, PDF and RTF checks | The check's name | `measured`: the value and the limit it was held against (an entropy, a size, a count). `read`: the field or structure, with its offset and bytes where it has them (a section header, a data directory entry, a resource, an import, a macro stream, a PDF object). A structure inside a compressed stream, an archive member or a decoded object is shown under that content's name, with its offset in that content |
| Corpus similarity | The check's name | The similarity and its limits, the counts behind it, and the first shared strings where they are in the file |
| capa | `capa` | capa's rule, its namespace, and the first addresses capa matched it at. Those are capa's own addresses, not file offsets |

The report is written to be safe to print and to paste, because what it shows
comes from the file under triage:

- **Escaped.** Every byte outside printable ASCII is written as an escape
  (`\n`, `\x1b`) or, in the hex view, as `?`. No control character and no
  terminal escape sequence from the file reaches the terminal or the saved
  report, and neither does a character outside ASCII.
- **Defanged.** `http://`, `https://` and `ftp://` become `hxxp://`,
  `hxxps://` and `fxp://`. The full stops of a domain or an IPv4 address
  become `[.]`, and the colons of an IPv6 address `[:]`. shingan carries no
  list of top-level domains, so any dotted name that could be a domain is
  defanged, `System[.]Net[.]WebClient` included; a name that ends as a common
  file does (`kernel32.dll`, `notes.txt`) is left alone unless it is the host
  of a URL. A rule's own pattern is defanged the same way.
- **Cut.** At most three matches are shown for a finding, 128 bytes of a
  match, and 32 bytes of context on each side. A cut is marked every time:
  the size line says how much of a match is shown, `...` stands where context
  goes on, and the last line counts the matches that are not shown.

The report without `--evidence` is safe to print as well. A finding's
description, the matches under it and the reason a check was skipped are
defanged the same way, and each control character in them is written as an
escape. So is each character that reorders or hides the text beside it (a
right-to-left override, a zero-width space), in these and in a file's name.

`--evidence` is for the text report: it cannot be combined with `--json`,
`--format ndjson` or `-q`, and the JSON document does not change: it holds
each match as the file has it. `--evidence` reads nothing but the file being
scanned and sends nothing anywhere.

`--json`, short for `--format json`, writes one JSON document to standard
output and notes to standard error, so it is safe in a pipe:

```sh
shingan scan --json samples/ | jq -r '.artifacts[] | select(.verdict == "FLAGGED") | .path'
```

```json
{
  "schema_version": 1,
  "tool": "shingan",
  "tool_version": "0.2.0",
  "generated": "2026-12-04T05:27:37Z",
  "profile": "default",
  "threshold": "HIGH",
  "overall_verdict": "FLAGGED",
  "artifact_count": 1,
  "unread_count": 0,
  "counts": { "CRIT": 0, "HIGH": 1, "MED": 10, "LOW": 7, "INFO": 4 },
  "elapsed_ms": 23,
  "artifacts": [
    {
      "path": "tests/fixtures/indicators.txt",
      "sha256": "46f3d6f773399ae60eb9f069ec8f99e2c8b94f10429d500ca9d2d518653a7524",
      "size": 526,
      "kind": "text",
      "verdict": "FLAGGED",
      "at_or_above_threshold": 1,
      "in_baseline": false,
      "new_since_baseline": 0,
      "resolved_since_baseline": 0,
      "counts": { "CRIT": 0, "HIGH": 1, "MED": 10, "LOW": 7, "INFO": 4 },
      "pool_strings": 22,
      "rules": { "loaded": 45, "hit": 21, "suppressed": 0 },
      "findings": [
        {
          "severity": "HIGH",
          "category": "tool-strings",
          "description": "Credential-access tool command string",
          "hits": 1,
          "sample": "sekurlsa",
          "samples": ["sekurlsa"],
          "source": "rules:50-technique.rules",
          "new": false
        }
      ],
      "elapsed_ms": 4
    }
  ]
}
```

| Field | Holds |
|---|---|
| `schema_version` | `1`. It rises when a field is removed or changes meaning. New fields, new `kind` values and new finding categories do not raise it |
| `overall_verdict` | `FLAGGED` or `CLEAR`, against `threshold`, for the files that were read |
| `verdict` | `FLAGGED` or `CLEAR`, or `UNREAD` for a file that was not read: its `skipped[]` says why, with the check `size` (over `--max-size`), `read` or `scan` |
| `unread_count` | How many artifacts are `UNREAD` |
| `kind` | `pe`, `elf`, `macho`, `zip`, `ooxml`, `ole`, `lnk`, `pdf`, `rtf`, `gzip`, `script`, `text` or `data` |
| `imphash` | For PE files with imports |
| `findings[]` | `severity`, `category`, `description`, `hits`, `sample`, `samples`, `source`, `new` |
| `skipped[]` | Checks that did not run, each with its reason |
| `in_baseline`, `new_since_baseline`, `resolved_since_baseline` | Set when `--baseline` is used |

`--format ndjson` writes one line of JSON per file as each is scanned (the
files of one folder when the folder is done), then one line for the run. A file's line is the artifact object above with
`"type": "artifact"` and `schema_version` in front. The last line has
`"type": "summary"` and the document's own fields without `artifacts`. Use it
where results should arrive while a long scan runs, or where a log shipper
wants one event per line:

```sh
shingan scan --format ndjson samples/ | jq -r 'select(.type == "artifact" and .verdict == "FLAGGED") | .path'
```

| Exit status | Meaning |
|---|---|
| `0` | Clear: nothing at or above the threshold |
| `1` | Findings at or above the threshold |
| `2` | Usage or tool error. Also: nothing was flagged, but a path was not there, a file could not be read, or a file's scan failed |

## Speed

Measured on benign inputs only: the first 300 files of `/usr/bin` on macOS
26.6, 87.0 MiB of system binaries read in place, on an Apple M4 Pro with 14
cores. Both versions ran on the same machine, on the same files, one after
the other. Each figure is the wall-clock time of a whole run, seven runs:
the median, and the fastest and slowest in brackets.

| Run | Shingan 0.1.0 | Shingan 0.2.0 |
|---|---|---|
| `light` profile | 0.36 s (0.35 to 0.56) | 0.09 s (0.08 to 0.55) |
| `default` profile, with YARA | 2.33 s (2.14 to 2.47) | 0.58 s (0.54 to 0.66) |
| `default` profile, `--no-yara` | 0.99 s (0.92 to 1.07) | 0.17 s (0.16 to 0.18) |
| One small file, `default` with YARA | 0.99 s (0.98 to 1.00) | 0.07 s (0.07 to 0.07) |
| First scan after `setup`, which compiles the packs | 3.27 s (3.26 to 3.38, three runs) | 2.47 s (2.45 to 2.59, three runs) |

With YARA, 21,881 rules from the four packs (21,878 since one slow rule file
was left out, after these runs), both versions flag the same two of the 300
files, each on one community rule that matches a system binary.
Both call all 300 clear on the light profile. 0.2.0 does more work per file
in that time: it reads the Mach-O structure of each one.

What changed:

- The compiled YARA rules are kept in the form the machine runs, so loading
  them no longer costs the same on every run: a scan of one small file took
  0.99 s, nearly all of it that load, and now takes 0.07 s.
- A pattern rule runs once over a file's whole string pool to find the
  strings it could match, where it used to start a search on every string.
- The single-byte XOR sweep tries all 255 keys in one pass over the file.
- Files are scanned largest first, so the last worker is not left alone
  with the biggest one.

For scale: the shell and Python scripts that Shingan replaced took 248.1 s
on the light profile and 886.5 s with YARA. That was measured for 0.1.0 on
this machine, on the 300 files as they were then (81.8 MiB).

capa and FLOSS are not in the table: they run on the extensive profile
only, one file at a time, and take seconds each. On a 143 KB test program
capa took about 9 s and FLOSS about 13 s.

## Rules

- **Static only.** Shingan never executes, loads or emulates a sample.
  Findings describe file content, not behaviour.
- **No network outside `setup`.** A scan uploads nothing, queries no
  reputation service and downloads nothing, even when a pack or a tool is
  missing. `setup` downloads the pinned files over HTTPS and does nothing
  else. A test reads the source to hold the network code to `setup`.
- **Pinned downloads.** Every file `setup` installs has its version, size and
  SHA-256 in the source, comes from the project that publishes it, and is
  checked before use.
- **Analyst-side only.** It reports what is in a file. It gives no advice on
  changing a file and scores nothing but what it found.
- **No samples.** This repository holds no malware and links to none. The
  tests build their fixtures in code.
- **No vendored rule packs or tools.** Third-party rules, capa and FLOSS are
  installed by you, under their own licences.
- **Leads, not verdicts.** Heuristics and YARA rules produce false positives
  and miss things. A clear report does not make a file safe.
- **Untrusted input.** The parsers are written in a memory-safe language and
  a failing check is contained, but capa and FLOSS are separate programs that
  parse the sample too. Triage on an isolated host.

## Check and build

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml). CI
runs the first three on Linux, macOS and Windows.

The parsers that read hostile files have fuzz targets in [`fuzz/`](fuzz/):
ZIP, gzip, OLE and VBA decompression, shortcuts, PDF, RTF, ELF, Mach-O, PE,
.NET metadata and the decoders. They are a package of their own on a nightly toolchain,
so none of the commands above compile them. [`fuzz/README.md`](fuzz/README.md)
says how to run one. An input that breaks a parser becomes a test.

Releases: set the version in `Cargo.toml`, add its section to
[CHANGELOG.md](CHANGELOG.md) and push the tag `vX.Y.Z`. The
[release workflow](.github/workflows/release.yml) builds the four targets,
writes `SHA256SUMS`, attests the build and opens a draft release for a person
to read and publish. Run by hand, it does everything except the attestation
and the draft, as a dry run.

## Contribute

A false positive from a built-in rule, a file that a check misreads, a missing
indicator? Open an issue or a pull request. A change to
[`rules.d/`](rules.d/) needs the fixtures to keep passing, and a new check
needs a test that builds its own input. Do not attach samples: a hash and a
description are enough.

## Licence

| Path | Licence |
|---|---|
| Everything except the rows below | [MIT](LICENSE) |
| The rule packs, capa and FLOSS that `shingan setup` installs | Not part of this repository. Each has its own licence: see [Rule packs](#rule-packs) and [Setup](#setup). |

[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) lists the Rust crates the
binaries are built from, and what `setup` installs, with their licences.
