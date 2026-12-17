//! The `shingan` command.

use clap::{Args, Parser, Subcommand, ValueEnum};
use shingan::baseline::{self, Baseline};
use shingan::finding::{Counts, SCHEMA_VERSION, ScanDocument, Skip, Verdict};
use shingan::report::{self, Style};
use shingan::rules::RuleSet;
use shingan::scan::{self, Context, Judging, Profile};
use shingan::severity::Severity;
use shingan::yara::{Engine, RuleRoot};
use shingan::{corpus, extract, fetch, paths, setup, util};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

const EXIT_CLEAR: u8 = 0;
const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;

#[derive(Parser)]
#[command(
    name = "shingan",
    version,
    about = "Static triage for untrusted files: indicators, decoded strings, file structure, YARA.",
    long_about = "Static triage for untrusted files.\n\n\
        shingan reads programs (PE, ELF, Mach-O), documents, archives, shortcuts and scripts \
        without running them. It extracts indicators, decodes obfuscated strings, inspects \
        each format's structure, runs YARA, and compares samples with a reference corpus.\n\n\
        Exit status of `scan`: 0 clear, 1 findings at or above the threshold, 2 usage or tool \
        error, or nothing flagged but an input that could not be scanned.",
    arg_required_else_help = true
)]
struct Cli {
    /// Cache directory for rule packs, compiled rules and the corpus index
    #[arg(long, global = true, value_name = "DIR", env = "SHINGAN_CACHE")]
    cache_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files or directories
    Scan(ScanArgs),
    /// Install the rule packs, capa and FLOSS into the cache (the only command that uses the network)
    Setup(SetupArgs),
    /// Report what is installed: packs, compiled rules, tools, with versions and hashes
    Doctor,
    /// Build or query the reference corpus used for similarity
    Corpus {
        #[command(subcommand)]
        command: CorpusCommand,
    },
    /// List or validate pattern rules
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// List the indicators in logs and text dumps (IPs, URLs, hashes, ...)
    Extract(ExtractArgs),
}

#[derive(Copy, Clone, ValueEnum)]
enum ProfileArg {
    /// String pools, pattern rules, the structure of programs, documents, shortcuts and archives
    Light,
    /// + decoded pools, the text inside archives and documents, import capabilities, YARA, script triage
    Default,
    /// + capa, FLOSS, corpus similarity
    Extensive,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum FormatArg {
    /// The report for reading
    Text,
    /// One JSON document, when the scan is done
    Json,
    /// One line of JSON per file as it is scanned, then one for the run
    Ndjson,
}

#[derive(Copy, Clone, ValueEnum)]
enum ColorArg {
    Auto,
    Always,
    Never,
}

#[derive(Args)]
struct ScanArgs {
    /// Files or directories to scan
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// How deep to look
    #[arg(short, long, value_enum, default_value = "default")]
    profile: ProfileArg,

    /// Threshold: findings at or above it flag a file (CRIT, HIGH, MED, LOW, INFO)
    #[arg(short = 'm', long, value_name = "SEV", default_value = "HIGH")]
    min_severity: Severity,

    /// One line per file and the summary
    #[arg(short, long)]
    quiet: bool,

    /// How to write the report
    #[arg(long, value_enum, value_name = "FORMAT", default_value = "text")]
    format: FormatArg,

    /// Write the report as JSON: short for --format json
    #[arg(long, conflicts_with = "format")]
    json: bool,

    /// Also write the report to a file (JSON goes only to the file)
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Compare with an earlier scan's JSON, mark new findings, then refresh it
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// With --baseline: leave out files whose content is already in it
    #[arg(long, requires = "baseline")]
    new_only: bool,

    /// Pattern rules and string pools only; no structural checks
    #[arg(long)]
    no_checks: bool,

    /// Extra directory of *.rules files (repeatable)
    #[arg(long, value_name = "DIR")]
    rules: Vec<PathBuf>,

    /// Leave out the rules compiled into the binary
    #[arg(long, requires = "rules")]
    no_builtin_rules: bool,

    /// Directory of YARA rules to use instead of the fetched packs (repeatable)
    #[arg(long, value_name = "DIR")]
    yara: Vec<PathBuf>,

    /// Skip the YARA check
    #[arg(long, conflicts_with = "yara")]
    no_yara: bool,

    /// Corpus index for similarity (default: in the cache directory)
    #[arg(long, value_name = "FILE", env = "SHINGAN_CORPUS")]
    corpus: Option<PathBuf>,

    /// Worker threads (default: one per CPU)
    #[arg(short, long, value_name = "N")]
    jobs: Option<usize>,

    /// Largest file read, in MiB
    #[arg(long, value_name = "MIB", default_value_t = 256)]
    max_size: u64,

    /// Colour in the text report (NO_COLOR is honoured)
    #[arg(long, value_enum, default_value = "auto")]
    color: ColorArg,

    /// Under each finding, show what it matched: the rule, the place in the file and the bytes around it
    #[arg(short, long, conflicts_with_all = ["quiet", "json"])]
    evidence: bool,
}

#[derive(Args)]
struct SetupArgs {
    /// Install only this rule pack (repeatable)
    #[arg(long, value_name = "NAME")]
    pack: Vec<String>,

    /// Install only this tool: capa or floss (repeatable)
    #[arg(long, value_name = "NAME")]
    tool: Vec<String>,

    /// Install the rule packs and leave capa and FLOSS out
    #[arg(long, conflicts_with = "tool")]
    no_tools: bool,

    /// Install again what is already present
    #[arg(long)]
    update: bool,

    /// Use the pinned files saved in this directory; no network
    #[arg(long, value_name = "DIR")]
    from: Option<PathBuf>,

    /// List every pinned file, its licence, address, size and SHA-256; install nothing
    #[arg(long)]
    list: bool,
}

#[derive(Subcommand)]
enum CorpusCommand {
    /// Fingerprint every PE under a directory of reference samples
    Index {
        dir: PathBuf,
        /// Where to write the index (default: in the cache directory)
        #[arg(long, value_name = "FILE", env = "SHINGAN_CORPUS")]
        corpus: Option<PathBuf>,
    },
    /// Compare one file with the index
    Query {
        file: PathBuf,
        #[arg(long, value_name = "FILE", env = "SHINGAN_CORPUS")]
        corpus: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Print the loaded rules
    List {
        /// Extra directory of *.rules files (repeatable)
        #[arg(long, value_name = "DIR")]
        rules: Vec<PathBuf>,
    },
    /// Validate rule files; exit 1 if any line is unusable
    Check {
        #[arg(required = true, value_name = "DIR")]
        dirs: Vec<PathBuf>,
    },
}

#[derive(Args)]
struct ExtractArgs {
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,
    /// Write JSON
    #[arg(long)]
    json: bool,
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("shingan: {message}");
    ExitCode::from(EXIT_ERROR)
}

fn resolve_cache(cli_dir: &Option<PathBuf>) -> Option<PathBuf> {
    cli_dir.clone().or_else(paths::cache_dir)
}

fn use_color(choice: ColorArg) -> bool {
    match choice {
        ColorArg::Always => true,
        ColorArg::Never => false,
        ColorArg::Auto => {
            std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                && std::env::var_os("TERM").is_none_or(|t| t != "dumb")
        }
    }
}

fn cmd_scan(args: ScanArgs, cache: Option<PathBuf>) -> ExitCode {
    let started = Instant::now();
    let profile = match args.profile {
        ProfileArg::Light => Profile::Light,
        ProfileArg::Default => Profile::Default,
        ProfileArg::Extensive => Profile::Extensive,
    };
    let (files, missing) = scan::resolve_inputs(&args.paths);
    for path in &missing {
        eprintln!("shingan: not a file or directory: {}", path.display());
    }
    if files.is_empty() {
        return fail("no files to scan");
    }

    let rules = match RuleSet::load(!args.no_builtin_rules, &args.rules) {
        Ok(r) => r,
        Err(err) => return fail(err),
    };
    for bad in rules.bad_lines() {
        eprintln!(
            "shingan: rule skipped, {}:{}: {}",
            bad.file, bad.line, bad.reason
        );
    }

    let mut skipped: Vec<Skip> = Vec::new();
    let mut ctx = Context::basic(profile);
    ctx.rules = rules;
    ctx.checks = !args.no_checks;
    ctx.max_size = args.max_size.saturating_mul(1 << 20);

    if ctx.checks && profile >= Profile::Default && !args.no_yara {
        let (roots, yara_cache): (Vec<RuleRoot>, Option<PathBuf>) = if args.yara.is_empty() {
            (
                cache.as_deref().map(setup::yara_roots).unwrap_or_default(),
                cache.as_deref().map(paths::yara_cache_dir),
            )
        } else {
            (
                args.yara
                    .iter()
                    .map(|d| RuleRoot::whole(&d.to_string_lossy(), d))
                    .collect(),
                cache.as_deref().map(paths::yara_cache_dir),
            )
        };
        match Engine::load(&roots, yara_cache.as_deref(), |note| {
            eprintln!("shingan: {note}")
        }) {
            Ok(Some(engine)) => ctx.yara = Some(engine),
            Ok(None) => skipped.push(Skip::new(
                "yara",
                "no YARA rules found; run `shingan setup`, or pass --yara DIR",
            )),
            Err(err) => return fail(err),
        }
    }
    if ctx.checks && profile >= Profile::Extensive {
        let found = setup::find_tool(cache.as_deref(), &setup::CAPA);
        if let Some(reason) = setup::tool_skip_reason(&setup::CAPA, &found) {
            skipped.push(Skip::new("capa", reason));
        }
        match found {
            // The release build carries its own rules.
            setup::Found::Pinned(path) => ctx.capa = Some(path),
            setup::Found::OnPath(path) => {
                ctx.capa = Some(path);
                ctx.capa_rules = cache.as_deref().and_then(setup::capa_rules_dir);
            }
            setup::Found::Altered(_) | setup::Found::Missing => {}
        }
        let corpus_path = args
            .corpus
            .clone()
            .or_else(|| cache.as_deref().map(paths::corpus_index));
        match corpus_path {
            Some(path) if path.is_file() => match corpus::load_index(&path) {
                Ok(index) => ctx.corpus = Some(index),
                Err(err) => return fail(err),
            },
            Some(path) => skipped.push(Skip::new(
                "similarity",
                format!(
                    "no corpus index at {}; build one with `shingan corpus index <dir>`",
                    path.display()
                ),
            )),
            None => skipped.push(Skip::new("similarity", "no corpus index")),
        }
    }
    if profile >= Profile::Extensive {
        let found = setup::find_tool(cache.as_deref(), &setup::FLOSS);
        if let Some(reason) = setup::tool_skip_reason(&setup::FLOSS, &found) {
            skipped.push(Skip::new("floss", reason));
        }
        if let setup::Found::Pinned(path) | setup::Found::OnPath(path) = found {
            ctx.floss = Some(path);
        }
    }

    let base = match &args.baseline {
        Some(path) => match Baseline::load(path) {
            Ok(b) => b,
            Err(err) => return fail(err),
        },
        None => None,
    };
    let baseline_note = args.baseline.as_ref().map(|path| match &base {
        Some(b) => format!(
            "baseline {} ({} files tracked): findings not in it are marked +NEW",
            path.display(),
            b.len()
        ),
        None => format!(
            "baseline {} does not exist yet: this scan becomes the baseline",
            path.display()
        ),
    });

    let format = if args.json {
        FormatArg::Json
    } else {
        args.format
    };
    let text_mode = format == FormatArg::Text;
    if args.evidence && !text_mode {
        return fail(
            "--evidence is shown in the text report; leave out --format, or use --format text",
        );
    }
    ctx.evidence = args.evidence;
    // Lines of JSON go out as each file is done, unless they go to a file.
    let stream_lines = format == FormatArg::Ndjson && args.output.is_none();
    let style = Style {
        color: text_mode && use_color(args.color),
    };
    let mut stdout = anstream::AutoStream::new(
        std::io::stdout(),
        if style.color {
            anstream::ColorChoice::Always
        } else {
            anstream::ColorChoice::Never
        },
    );
    // What `-o` writes: the text as printed, or the lines of JSON.
    let mut text = String::new();
    let mut emit = |chunk: String, stdout: &mut dyn Write| {
        if text_mode {
            let _ = stdout.write_all(chunk.as_bytes());
            let _ = stdout.flush();
            text.push_str(&chunk);
        }
    };
    let mut lines = String::new();
    let mut emit_line = |line: String, stdout: &mut dyn Write| {
        if stream_lines {
            let _ = stdout.write_all(line.as_bytes());
            let _ = stdout.flush();
        } else if format == FormatArg::Ndjson {
            lines.push_str(&line);
        }
    };

    let mut doc = ScanDocument {
        schema_version: SCHEMA_VERSION,
        tool: "shingan".into(),
        tool_version: shingan::VERSION.into(),
        generated: util::utc_iso(util::unix_now()),
        profile: profile.as_str().into(),
        threshold: args.min_severity,
        overall_verdict: Verdict::Clear,
        artifact_count: files.len(),
        unread_count: 0,
        counts: Counts::default(),
        skipped,
        elapsed_ms: 0,
        artifacts: Vec::new(),
    };
    emit(
        report::header(style, &doc, baseline_note.as_deref(), args.evidence),
        &mut stdout,
    );

    let judging = Judging {
        threshold: args.min_severity,
        baseline: base.as_ref(),
        new_only: args.new_only,
    };
    let jobs = args
        .jobs
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    let with_baseline = base.is_some();
    let scanned = scan::scan_all(&ctx, &files, jobs, &judging, |a| {
        emit(
            report::artifact(
                style,
                a,
                args.min_severity,
                with_baseline,
                args.quiet,
                args.evidence,
            ),
            &mut stdout,
        );
        if format == FormatArg::Ndjson {
            emit_line(report::ndjson_artifact(a), &mut stdout);
        }
    });
    let (artifacts, unchanged) = (scanned.artifacts, scanned.unchanged);
    if scanned.large_folders > 0 {
        doc.skipped.push(Skip::new(
            "folder",
            format!(
                "{} with more than {} files: its files were each judged alone, not read together",
                if scanned.large_folders == 1 {
                    "1 folder".to_owned()
                } else {
                    format!("{} folders", scanned.large_folders)
                },
                shingan::folder::MAX_FILES
            ),
        ));
    }

    doc.artifact_count = artifacts.len();
    doc.unread_count = artifacts
        .iter()
        .filter(|a| a.verdict == Verdict::Unread)
        .count();
    // Inputs that could not be scanned for a reason that is an error: a
    // path that is not there, a file that cannot be read, a scan that
    // failed. A file over the size limit is left out by choice.
    let failed = missing.len()
        + artifacts
            .iter()
            .filter(|a| a.skipped.iter().any(|s| s.check != scan::SKIP_SIZE))
            .filter(|a| a.verdict == Verdict::Unread)
            .count();
    for a in &artifacts {
        doc.counts.merge(&a.counts);
    }
    if artifacts.iter().any(|a| a.verdict == Verdict::Flagged) {
        doc.overall_verdict = Verdict::Flagged;
    }
    doc.artifacts = artifacts;
    doc.elapsed_ms = started.elapsed().as_millis() as u64;
    emit(
        report::summary(style, &doc, unchanged, args.quiet),
        &mut stdout,
    );
    if format == FormatArg::Ndjson {
        emit_line(report::ndjson_summary(&doc), &mut stdout);
    }

    let json = match serde_json::to_string_pretty(&doc) {
        Ok(mut j) => {
            j.push('\n');
            j
        }
        Err(err) => return fail(err),
    };
    if let Some(path) = &args.output {
        let body = match format {
            FormatArg::Json => json.clone(),
            FormatArg::Ndjson => lines,
            FormatArg::Text => report::strip_ansi(&text),
        };
        if let Err(err) = std::fs::write(path, body) {
            return fail(format!("cannot write {}: {err}", path.display()));
        }
        eprintln!("shingan: report written to {}", path.display());
    } else if format == FormatArg::Json {
        let _ = stdout.write_all(json.as_bytes());
    }

    if let Some(path) = &args.baseline {
        let saved = baseline::merge(base.as_ref(), &doc).and_then(|merged| {
            let tracked = merged["artifacts"].as_array().map_or(0, Vec::len);
            baseline::save(path, &merged).map(|_| tracked)
        });
        match saved {
            Ok(tracked) => eprintln!(
                "shingan: baseline updated: {} ({tracked} files tracked)",
                path.display()
            ),
            Err(err) => return fail(err),
        }
    }

    ExitCode::from(match doc.overall_verdict {
        Verdict::Flagged => EXIT_FINDINGS,
        // Nothing is flagged, but not everything asked for was scanned.
        _ if failed > 0 => {
            eprintln!(
                "shingan: {failed} input{} could not be scanned; see above",
                if failed == 1 { "" } else { "s" }
            );
            EXIT_ERROR
        }
        _ => EXIT_CLEAR,
    })
}

fn cmd_setup(args: SetupArgs, cache: Option<PathBuf>) -> ExitCode {
    if args.list {
        print!("{}", setup::list());
        return ExitCode::SUCCESS;
    }
    let Some(cache) = cache else {
        return fail("no cache directory; set SHINGAN_CACHE or pass --cache-dir");
    };
    let source: Box<dyn fetch::Source> = match args.from {
        Some(dir) if dir.is_dir() => Box::new(fetch::Directory(dir)),
        Some(dir) => return fail(format!("not a directory: {}", dir.display())),
        None => Box::new(fetch::Https),
    };
    match setup::run(&setup::SetupOptions {
        cache: &cache,
        packs: &args.pack,
        tools: &args.tool,
        no_tools: args.no_tools,
        update: args.update,
        source: source.as_ref(),
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => fail(err),
    }
}

fn corpus_path(explicit: Option<PathBuf>, cache: &Option<PathBuf>) -> Result<PathBuf, String> {
    explicit
        .or_else(|| cache.as_deref().map(paths::corpus_index))
        .ok_or_else(|| "no cache directory; pass --corpus FILE".to_string())
}

fn cmd_corpus(command: CorpusCommand, cache: Option<PathBuf>) -> ExitCode {
    match command {
        CorpusCommand::Index { dir, corpus: file } => {
            if !dir.is_dir() {
                return fail(format!("not a directory: {}", dir.display()));
            }
            let path = match corpus_path(file, &cache) {
                Ok(p) => p,
                Err(err) => return fail(err),
            };
            let index = corpus::build_index(&dir, 256 << 20);
            if let Err(err) = corpus::save_index(&index, &path) {
                return fail(err);
            }
            println!(
                "indexed {} PE files into {}",
                index.artifacts.len(),
                path.display()
            );
            ExitCode::SUCCESS
        }
        CorpusCommand::Query {
            file,
            corpus: index_file,
        } => {
            let path = match corpus_path(index_file, &cache) {
                Ok(p) => p,
                Err(err) => return fail(err),
            };
            let index = match corpus::load_index(&path) {
                Ok(i) => i,
                Err(err) => return fail(err),
            };
            let data = match std::fs::read(&file) {
                Ok(d) => d,
                Err(err) => return fail(format!("cannot read {}: {err}", file.display())),
            };
            let fp = corpus::fingerprint(&data, &file);
            let relations = corpus::query(&index, &fp);
            if relations.is_empty() {
                println!(
                    "no relatives among {} corpus samples",
                    index.artifacts.len()
                );
            }
            for relation in relations {
                match relation {
                    // The paths are the names of the reference samples.
                    corpus::Relation::Imphash { imphash, path } => {
                        println!("imphash  {imphash}  {}", report::name(&path))
                    }
                    corpus::Relation::Strings {
                        similarity, path, ..
                    } => {
                        println!("strings  {similarity:.2}  {}", report::name(&path))
                    }
                }
            }
            ExitCode::SUCCESS
        }
    }
}

fn cmd_rules(command: RulesCommand) -> ExitCode {
    match command {
        RulesCommand::List { rules: dirs } => {
            let set = match RuleSet::load(true, &dirs) {
                Ok(s) => s,
                Err(err) => return fail(err),
            };
            for rule in set.rules() {
                println!(
                    "{:<4}  {:<22}  {:<26}  {}",
                    rule.severity.as_str(),
                    rule.category,
                    rule.file,
                    rule.description
                );
            }
            for allow in set.allows() {
                println!(
                    "OK    {:<22}  {:<26}  {}{}",
                    allow.name,
                    allow.file,
                    allow.pattern,
                    allow
                        .only
                        .as_ref()
                        .map(|c| format!("  (only {c})"))
                        .unwrap_or_default()
                );
            }
            println!(
                "{} rules, {} suppressions",
                set.rules().len(),
                set.allows().len()
            );
            ExitCode::SUCCESS
        }
        RulesCommand::Check { dirs } => {
            let set = match RuleSet::load(false, &dirs) {
                Ok(s) => s,
                Err(err) => return fail(err),
            };
            for bad in set.bad_lines() {
                println!("{}:{}: {}", bad.file, bad.line, bad.reason);
            }
            println!(
                "{} rules, {} suppressions, {} unusable lines",
                set.rules().len(),
                set.allows().len(),
                set.bad_lines().len()
            );
            if set.bad_lines().is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_FINDINGS)
            }
        }
    }
}

fn cmd_extract(args: ExtractArgs) -> ExitCode {
    let (files, missing) = scan::resolve_inputs(&args.paths);
    for path in &missing {
        eprintln!("shingan: not a file or directory: {}", path.display());
    }
    if files.is_empty() {
        return fail("no files to read");
    }
    let extractor = extract::Extractor::default();
    let mut indicators = extract::Indicators::default();
    for file in &files {
        match std::fs::read(file) {
            Ok(data) => extractor.feed(&data, &mut indicators),
            Err(err) => eprintln!(
                "shingan: cannot read {}: {err}",
                report::name(&file.to_string_lossy())
            ),
        }
    }
    if args.json {
        match serde_json::to_string_pretty(&indicators) {
            Ok(json) => println!("{json}"),
            Err(err) => return fail(err),
        }
    } else {
        print!("{}", extract::render_text(&indicators));
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cache = resolve_cache(&cli.cache_dir);
    match cli.command {
        Command::Scan(args) => cmd_scan(args, cache),
        Command::Setup(args) => cmd_setup(args, cache),
        Command::Doctor => {
            let corpus = cache.as_deref().map(paths::corpus_index);
            if setup::doctor(cache.as_deref(), corpus.as_deref()) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_ERROR)
            }
        }
        Command::Corpus { command } => cmd_corpus(command, cache),
        Command::Rules { command } => cmd_rules(command),
        Command::Extract(args) => cmd_extract(args),
    }
}
