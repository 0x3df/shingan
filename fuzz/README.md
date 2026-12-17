# Fuzzing the parsers

Shingan reads files that are made to break the program that reads them.
These targets feed the hand-written parsers with random changes to
well-formed files and stop at a panic, a hang or a run on memory.

This directory is a package of its own. A stable build, `cargo test` and CI
do not compile it. It needs a nightly toolchain and
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).

| Target | Reads |
|---|---|
| `zip` | ZIP archives and OOXML documents: the reader, and the check that opens the members |
| `gzip` | gzip files |
| `ole` | OLE compound files: sector chains, the directory, macros, packages, workbooks, messages |
| `vba` | The decompressor for VBA module source |
| `lnk` | Windows shortcuts |
| `pdf` | PDF names, streams and their filters, hex strings |
| `rtf` | RTF objects and their OLE 1.0 headers |
| `elf` | ELF structure |
| `macho` | Mach-O structure, thin and universal |
| `pe` | PE structure and resources, with the COFF string and symbol tables |
| `dotnet` | The metadata of a managed program: streams, tables, heaps |
| `decode` | The base64, XOR and reversed-run decoders |

## Run

Write the starting corpus, then run a target:

```sh
cd fuzz
cargo +nightly run --example seeds
cargo +nightly fuzz run -O zip -- -max_len=65536 -timeout=10
```

On macOS, add `-s none`: with the address sanitizer the targets do not link
there (`yara-x`: "initializer pointer has no target").

Keep the `-O`. With it, [`Cargo.toml`](Cargo.toml) decides what is checked:
arithmetic checks and debug assertions everywhere but in goblin, the library
that reads PE, ELF and Mach-O headers. It adds values from the file
unchecked. The released build wraps there, as this one then does, so a
target goes on to what Shingan makes of the result.

The seeds are built by [`examples/seeds.rs`](examples/seeds.rs) from the
builders the tests use: small, well-formed and harmless. Add benign files of
your own to `corpus/<target>/` to start further in. Never add a sample.

`corpus/`, `artifacts/` and `coverage/` are not committed.

## What a run reached

A count of runs says little by itself. To see which lines of a parser the
corpus reaches, stop the target, then replay its corpus in a build that
counts lines (it needs the toolchain's `llvm-tools` component):

```sh
cargo +nightly fuzz coverage -O zip
```

`llvm-cov report` then reads `coverage/zip/coverage.profdata` against the
binary that the command built. Lines that no input reaches are mostly behind
a fixed value: a record id, a class id, a word in macro source. A fuzzer
does not guess those, so give it a seed that has them.

Never replay a corpus that a running target is still writing to. The replay
starts over at each file that has gone, and writes a profile of some 30 MB
each time.

## When a target stops

The input is in `artifacts/<target>/`. Make it small, fix the parser, and
keep the input as a test:

```sh
cargo +nightly fuzz tmin -O zip artifacts/zip/crash-<hash>
```

Every finding so far is a test in the module it broke, named for what the
input did.
