# Changelog

All notable changes to shingan are listed here. Versions follow
[Semantic Versioning](https://semver.org/); the JSON report carries its own
`schema_version`.

## 0.2.0

Faster, more formats, a `setup` that installs everything optional, and a
quieter report.

### Faster

The first 300 files of `/usr/bin` on macOS (87.0 MiB), Apple M4 Pro, median
of seven runs, both versions on the same machine and files:

| Run | 0.1.0 | 0.2.0 |
|---|---|---|
| `light` profile | 0.36 s | 0.09 s |
| `default` profile, with YARA | 2.33 s | 0.58 s |
| `default` profile, `--no-yara` | 0.99 s | 0.17 s |
| One small file, `default` with YARA | 0.99 s | 0.07 s |
| First scan after `setup` | 3.27 s | 2.47 s |

- Compiled YARA rules are cached as machine code. A cache from 0.1.0 is
  rebuilt once.
- A pattern rule runs once over the whole string pool to find the strings it
  could match, and each pattern is compiled once when the rules load.
- The single-byte XOR sweep tries every key in one pass.
- Files are scanned largest first.

### `setup` installs everything optional

- `shingan setup` installs the five rule packs, capa 10.0.0 and FLOSS 3.2.0
  into the cache directory. It needs no `git`, no Python and no administrator
  rights, and it changes nothing outside the cache.
- Every download is pinned in the source by address, size and SHA-256, comes
  over HTTPS from the project that publishes it, and is checked before use.
  The program inside a tool's archive has a second pinned hash, checked at
  install and again before every scan that would run it. A program that does
  not match is not run.
- `setup --list` prints every pinned file. `setup --from DIR` installs from
  files you saved by hand, for a host with no network. `--tool NAME` and
  `--no-tools` choose what is installed.
- `doctor` shows each pack's commit and archive hash, and each tool's version
  and hash.
- A scan still never uses the network. A missing pack or tool is a `SKIP`
  line that names the `setup` command to run.
- FLOSS is asked for JSON without the file's plain strings, so the strings it
  rebuilds (stack, tight, decoded) are the ones that reach the rules, and a
  finding says how many there were.
- capa and FLOSS have been run end to end, from `setup` to findings, on a
  benign test program built for the purpose.
- A tool that runs past its five minutes is killed with every process it
  started. Both tools are one-file bundles whose first process starts a
  second, and killing the first alone left the second running. A tool's
  output is read up to 64 MiB.
- Ctrl-C, a hangup or a request to end during a scan ends the tools along
  with shingan, which then ends by that signal as before. A signal that was
  ignored at the start stays ignored.

### Evidence

- `scan --evidence` (`-e`) shows the analyst the evidence behind each
  finding. Under every finding the text report, and the copy `-o` saves, say
  which rule matched (its file, line and pattern, or the YARA rule and its
  pattern's name), what it matched, the offset of the match in the file, and
  the bytes around it.
- What is shown is safe to print: bytes outside printable ASCII are escaped,
  content that is not text is shown as hex beside its printable characters,
  URLs, domains and IP addresses are defanged (`hxxp://`, `[.]`, `[:]`), and
  a match and its context are cut to a fixed length with every cut marked.
- A string a decoder rebuilt says which decoder (base64, XOR and its key,
  reversed text, a PDF hex string) and which bytes of the file the decoder
  read: their offset, their count and the bytes. Other text that is not in the file as it stands
  (an archive member, macro source) says where it came from.
- Checks that read a file's structure (PE, ELF, Mach-O, archive, OLE,
  shortcut, PDF, RTF, capa and corpus similarity) show what they flagged on:
  the value measured against its limit, the field or structure read, its
  offset where it has one, and the bytes there. What a check read inside an
  archive member or a decoded object is shown under that content's name.
- The report without `--evidence` defangs its matches, descriptions and skip
  reasons the same way, and escapes control characters in them. Characters
  that reorder or hide the text beside them are escaped too, in these and in
  a file's name. The JSON document is unchanged.

### New formats

Each is read in memory and never unpacked to disk or run. The tests build
their own files.

- **ELF**: segments, stack, entry point, section headers, packed code,
  program loader, library paths, imports, kernel modules.
- **Mach-O**, thin and universal: who signed it, entitlements, segments,
  packed or encrypted code, `__PAGEZERO`, library paths, imports.
- **ZIP and gzip**: members are listed and opened, three levels deep, and
  their text joins the string pool. Password-protected members, programs,
  disguised names, paths that leave the unpack folder, symbolic links and
  decompression bombs are reported, and so are members that share bytes of
  the file and members that do not unpack to the size the archive declares.
- What is read out of a file is limited by the bytes a read produced, never
  by a size the file declares: 16 MiB a member, 64 MiB a file, 10,000
  members an archive. Small members are opened first.
- **Office documents**, OOXML and OLE: VBA macros are decompressed and read,
  with what they do; Excel 4.0 macro sheets, remote templates, DDE, embedded
  and packaged files, ActiveX, encryption, macro content under a macro-free
  name, attachments in a saved Outlook message.
- **Windows shortcuts**: target, arguments, hidden arguments, icon, window,
  network targets, appended data, the machine it was made on.
- **PDF**: JavaScript, launch actions, embedded files, automatic actions,
  hidden names, stacked filters, encryption, bytes before the header or
  after the end. Streams are decoded so their text reaches the rules.
- **RTF**: embedded OLE objects and their classes, packaged files, remote
  templates, DDE, a non-standard header, trailing data.
- The parsers of these formats, and the decoders, have fuzz targets in
  `fuzz/`, a package of its own that a stable build does not compile.
- **PE**: section names kept in the COFF string table (`/4`) are read, and
  the symbol table of an unstripped MinGW or Go build is reported once as
  `INFO` in place of an overlay and a line per section.

### Output

- `--format ndjson`: one line of JSON per file as it is scanned, then one for
  the run. `--json` is short for `--format json`.
- The matches under a finding fill one line; the rest are counted. A finding
  no longer shows the same match twice.
- The summary of a scan of more than 20 files names the flagged files and
  counts the clear ones.
- A file that was not read is `UNREAD`, in the text report and in the JSON,
  where 0.1.0 called it `CLEAR`: a file over `--max-size`, one that cannot
  be read, or one whose scan failed as a whole. The summary names each one,
  counts them apart from the clear files, and says that the closing verdict
  does not cover them. The JSON document has `unread_count`.
- `scan` exits `2` when nothing is flagged but a path was not there, a file
  could not be read or a file's scan failed. 0.1.0 exited `0`. A file over
  the size limit is left out by choice and does not change the status.
- A failure anywhere in the scan of one file is contained to that file,
  which is reported `UNREAD`; the rest of the run goes on.
- `corpus query` and `extract` escape control characters in the file names
  they print, as `scan` does.

### Rules

- An `OK` line can name the one category it applies to:
  `OK@@name@@pattern@@category`.
- A built-in file of known-good matches, `90-known-good.rules`: the `b64`
  rule no longer reports paths, single long names, digests in hex and
  alphabet tables, and the `url` rule no longer reports certificate
  authorities' and XML namespace addresses. Each line must match the whole
  of what it drops: an alphabet table in front of a blob does not hide the
  blob.
- Base64 that does not decode to text as a whole is searched for the text in
  it, plain or UTF-16LE: a blob behind an alphabet table or a path, and an
  encoded PowerShell command. The last one or two bytes of a padded blob are
  no longer lost.
- `packer` matches the section name `.MPRESS1`, not `mpress` inside
  "compress". `mutex` wants a backslash after `Global` or `Local`.
- On 1,922 programs from a clean macOS install, `MED` findings from the
  pattern rules fell from 3,097 to 660.
- The community pack's PDF set (`maldocs/Maldoc_PDF.yar`) is reported at
  `LOW`, with the pack's other descriptive sets. Its rules describe a PDF's
  layout (no `trailer` keyword, more than one `%%EOF`) and matched most
  PDFs written today: on 112 ordinary PDFs, 101 were flagged at `HIGH`
  before and 4 after, none of those by YARA.
- One file of the community pack is left out,
  `packers/Javascript_exploit_and_obfuscation.yar`: a pattern in it matches
  at every letter and digit and took 10 to 25 seconds on PDFs under 1 MB.
  The packs now compile to 21,878 rules.

### .NET loaders, folders and grades

- A managed program's metadata tables are read: its name and references,
  the native functions it declares, the type each of its types derives
  from, the methods of other assemblies it calls. A type that derives from
  `AppDomainManager` is `MED`, and `HIGH` (`dotnet-loader`) with a way to
  run code from memory. Checked against a second reader on 452 managed
  libraries, 14,656 native function declarations among them: every field
  the same.
- A program's `.exe.config` is read: a named AppDomainManager is `HIGH`,
  the runtime's event tracing turned off is `MED`. So are the C# or Visual
  Basic source of a loader (`HIGH`) and a script that copies a framework
  program out of its folder and compiles code beside it (`HIGH`).
- The files of one folder are read together. The assembly a configuration
  loads, the program the configuration belongs to and an encrypted file
  beside a loader are `HIGH`: `folder-loaded`, `folder-host`,
  `folder-payload`. A file's report is written when its folder is done.
- A file of no known format that is high-entropy from end to end is `MED`
  (`opaque-blob`), not a `LOW` entropy map.
- Grades follow how hostile a finding is. What a file gives away about its
  author is `LOW` at most: `build-path`, `username` and `staging-domain`
  were `HIGH`, `pdb` and `repo` were `MED`, a PDB path that names a user
  profile was `HIGH` and an absolute one `MED` (now `INFO`). A shellcode
  stub is `HIGH`, from `MED`. On 29,463 files of a clean Linux system the
  files flagged at `HIGH` fell from 55 to 1, and on 448 clean .NET
  libraries from 59 to 23, all 23 by YARA packs.
- Four rules for what a .NET loader and its install script say, 45 in all.
  `x.0.0.0` is taken for a version number, not an IP address.
- The community pack's PowerPoint set (two rules of one word each) is `LOW`.

### Changed from 0.1.0

- **JSON.** `schema_version` stays `1`: no field changed meaning or went
  away. `kind` has new values (`zip`, `ooxml`, `ole`, `lnk`, `pdf`, `rtf`,
  `gzip`) for files that were `data` or `text`, and there are new finding
  categories. A consumer that lists the kinds or categories it knows needs
  the new ones.
- **Baselines.** Findings from the new checks are new once against a
  baseline written by 0.1.0, and the findings the rule changes removed show
  as resolved.
- **Baselines, changed files.** When a file's path is in the baseline but
  its content has changed, a finding the baseline already has is new again
  if more strings match than did, or if it lists a match the baseline's
  finding does not. 0.1.0 compared the category and the description alone,
  so a second URL added to a file that already had one was not new and did
  not flag the file. A file that was not read keeps its earlier record.
- **Tools on `PATH`.** capa and FLOSS are looked for in the absolute
  directories of `PATH` only. An empty or relative entry, such as `.`, is
  skipped: it names the current directory, which may hold samples.
- **Rule packs** fetched by 0.1.0 with `git` still work. `setup` keeps them
  and says so; `setup --update` replaces them with the pinned ones. A pack is
  now pinned to one commit and moves only with a new version of Shingan:
  `setup --update` no longer pulls the latest.
- **capa** from `setup` uses the rules built into it. A capa on `PATH` uses
  the `capa-rules` pack, as before.
- **`OK` lines.** A fourth field that is not one word is reported as a bad
  line. 0.1.0 ignored a fourth field.
- **Text report.** The sample line is capped and the long summary is
  shorter, as above. Anything that parses the text should read the JSON.

## 0.1.0

First release: one compiled binary in place of a set of shell and Python
static triage scripts.

### What it does

- **Strings.** ASCII and UTF-16LE pools from every byte of the file, plus
  decoded pools: base64 at each offset, single-byte XOR by crib-drag and by a
  full sweep of files up to 256 KB, and reversed runs.
- **Rules.** 41 pattern rules in five files, compiled into the binary, in the
  format `SEVERITY@@category@@pattern@@description` with `OK@@` suppressions.
  `--rules DIR` adds your own.
- **PE checks.** Headers, timestamps, Rich header and its checksum, sections
  and entropy, entry point, overlay, TLS callbacks, exports, relocations, PDB
  path, .NET, import stacks, ordinal-only imports, imphash, nested PE files,
  shellcode stubs, archive signatures, a 4 KB entropy map, resources and
  VERSIONINFO.
- **Scripts.** Download cradles, downloaders, persistence and obfuscation
  density in PowerShell, JavaScript, VBScript, HTA and batch files, including
  UTF-16 text.
- **YARA** through yara-x, built in. Compiled rules are cached.
- **capa and FLOSS** as optional external tools: used when on `PATH`, reported
  with a `SKIP` line when not.
- **Corpus similarity** by imphash and string-set overlap.
- **Baselines**: findings not in the baseline are marked `+NEW`, with new and
  resolved counts, and the threshold applies to new findings only.
- **`setup`** fetches the public rule packs into the cache directory. Nothing
  else uses the network.
- **Output**: a text report (colour on a terminal only, `NO_COLOR` honoured) or
  versioned JSON with `--json`. Exit status 0 clear, 1 findings at or above the
  threshold, 2 usage or tool error.

### Changed from the scripts

Baselines written by the scripts still load. What differs:

- String pools cover the whole file. The scripts used `strings`, which skips
  parts of some object files, so URL and base64 counts can be higher.
- An `OK@@` line suppresses the matched text, not the whole string it sits in.
- PE timestamps are reported as `INFO` (`LOW` when implausible) rather than
  `MED`; reproducible-build timestamps are named as such.
- PDB paths are graded by content: `HIGH` with a user profile, `MED` for
  another absolute path, `INFO` for a bare file name.
- The Rich header checksum is verified.
- An export table is `LOW` only in an EXE.
- The imphash writes ordinal imports as `ordN`. It equals pefile's except for
  ordinal imports from `ws2_32`, `wsock32` and `oleaut32`, which pefile maps to
  names.
- A nested PE counts only when its header chain is valid.
- An archive signature is not reported for a file that is itself that archive.
- `OriginalFilename` is compared without case, and is `INFO` when the file is
  named by its hash.
- Resource timestamps are `INFO`.
- Script triage reads UTF-16 scripts and reports persistence strings.
- YARA severity follows a rule's `score`: `HIGH` from 75, `MED` from 50,
  otherwise `LOW`. Rules without a score are `HIGH`, except in the community
  pack's descriptive rule sets (packers, crypto constants, capabilities,
  anti-debug, email), which are `LOW`.
- With a baseline, every finding of a file the baseline has not seen is new.
- Check categories have new names, so a baseline written by the scripts shows
  structural findings as new once.
- JSON adds `schema_version`, `kind`, `imphash`, `in_baseline`, `pool_strings`,
  `rules`, `skipped`, `elapsed_ms`, `samples`, `new` and top-level `counts`.
- `scan --new-only` replaces `scan-new.sh`, and `extract` replaces
  `triage.sh`. The file watcher and the changed-files helper are not carried
  over.
- capa runs on PE and ELF files only, FLOSS on PE files only.
