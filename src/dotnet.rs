//! The metadata of a .NET program: the types it defines and what they
//! derive from, the methods of other assemblies it calls, and the native
//! functions it declares.
//!
//! A managed program imports one function from one library, so its import
//! table says nothing about what it does. Its metadata tables say it by
//! name. The layout read here is ECMA-335, partition II, chapters 22 to 24.

use crate::finding::Out;
use crate::severity::Severity::{High, Info, Low, Med};
use crate::util::printable_lossy;
use memchr::memmem;

const CHECK: &str = "dotnet";
/// Rows of one table that are read.
const ROW_LIMIT: u32 = 1 << 20;
/// Bytes of a name that are kept.
const NAME_MAX: usize = 256;
/// Names listed in one finding.
const LISTED: usize = 12;
/// How far a chain of base types is followed.
const DEPTH: usize = 8;

const MANAGER: &str = "System.AppDomainManager";

/// No table: a tag of a coded index that is not in use.
const NONE: u8 = 0xff;

/// One column of a metadata table.
#[derive(Clone, Copy)]
enum Col {
    U2,
    U4,
    /// An offset into the string heap, the GUID heap or the blob heap.
    Str,
    Guid,
    Blob,
    /// A row of one table.
    Row(u8),
    /// A row of one of several tables: the low bits say which.
    Coded(&'static [u8], u8),
}
use Col::{Blob, Coded, Guid, Row, Str, U2, U4};

const TYPE_DEF_OR_REF: Col = Coded(&[2, 1, 27], 2);
const HAS_CONSTANT: Col = Coded(&[4, 8, 23], 2);
const HAS_CUSTOM_ATTRIBUTE: Col = Coded(
    &[
        6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43,
    ],
    5,
);
const HAS_FIELD_MARSHAL: Col = Coded(&[4, 8], 1);
const HAS_DECL_SECURITY: Col = Coded(&[2, 6, 32], 2);
const MEMBER_REF_PARENT: Col = Coded(&[2, 1, 26, 6, 27], 3);
const HAS_SEMANTICS: Col = Coded(&[20, 23], 1);
const METHOD_DEF_OR_REF: Col = Coded(&[6, 10], 1);
const MEMBER_FORWARDED: Col = Coded(&[4, 6], 1);
const IMPLEMENTATION: Col = Coded(&[38, 35, 39], 2);
const CUSTOM_ATTRIBUTE_TYPE: Col = Coded(&[NONE, NONE, 6, 10, NONE], 3);
const RESOLUTION_SCOPE: Col = Coded(&[0, 26, 35, 1], 2);
const TYPE_OR_METHOD_DEF: Col = Coded(&[2, 6], 1);

const MODULE: usize = 0;
const TYPE_REF: usize = 1;
const TYPE_DEF: usize = 2;
const METHOD_DEF: usize = 6;
const MEMBER_REF: usize = 10;
const MODULE_REF: usize = 26;
const IMPL_MAP: usize = 28;
const ASSEMBLY: usize = 32;
const ASSEMBLY_REF: usize = 35;
const MANIFEST_RESOURCE: usize = 40;

/// The columns of tables 0 to 44, in the order of the standard.
const SCHEMA: [&[Col]; 45] = [
    &[U2, Str, Guid, Guid, Guid],                         // 0 Module
    &[RESOLUTION_SCOPE, Str, Str],                        // 1 TypeRef
    &[U4, Str, Str, TYPE_DEF_OR_REF, Row(4), Row(6)],     // 2 TypeDef
    &[Row(4)],                                            // 3 FieldPtr
    &[U2, Str, Blob],                                     // 4 Field
    &[Row(6)],                                            // 5 MethodPtr
    &[U4, U2, U2, Str, Blob, Row(8)],                     // 6 MethodDef
    &[Row(8)],                                            // 7 ParamPtr
    &[U2, U2, Str],                                       // 8 Param
    &[Row(2), TYPE_DEF_OR_REF],                           // 9 InterfaceImpl
    &[MEMBER_REF_PARENT, Str, Blob],                      // 10 MemberRef
    &[U2, HAS_CONSTANT, Blob],                            // 11 Constant
    &[HAS_CUSTOM_ATTRIBUTE, CUSTOM_ATTRIBUTE_TYPE, Blob], // 12 CustomAttribute
    &[HAS_FIELD_MARSHAL, Blob],                           // 13 FieldMarshal
    &[U2, HAS_DECL_SECURITY, Blob],                       // 14 DeclSecurity
    &[U2, U4, Row(2)],                                    // 15 ClassLayout
    &[U4, Row(4)],                                        // 16 FieldLayout
    &[Blob],                                              // 17 StandAloneSig
    &[Row(2), Row(20)],                                   // 18 EventMap
    &[Row(20)],                                           // 19 EventPtr
    &[U2, Str, TYPE_DEF_OR_REF],                          // 20 Event
    &[Row(2), Row(23)],                                   // 21 PropertyMap
    &[Row(23)],                                           // 22 PropertyPtr
    &[U2, Str, Blob],                                     // 23 Property
    &[U2, Row(6), HAS_SEMANTICS],                         // 24 MethodSemantics
    &[Row(2), METHOD_DEF_OR_REF, METHOD_DEF_OR_REF],      // 25 MethodImpl
    &[Str],                                               // 26 ModuleRef
    &[Blob],                                              // 27 TypeSpec
    &[U2, MEMBER_FORWARDED, Str, Row(26)],                // 28 ImplMap
    &[U4, Row(4)],                                        // 29 FieldRVA
    &[U4, U4],                                            // 30 EncLog
    &[U4],                                                // 31 EncMap
    &[U4, U2, U2, U2, U2, U4, Blob, Str, Str],            // 32 Assembly
    &[U4],                                                // 33 AssemblyProcessor
    &[U4, U4, U4],                                        // 34 AssemblyOS
    &[U2, U2, U2, U2, U4, Blob, Str, Str, Blob],          // 35 AssemblyRef
    &[U4, Row(35)],                                       // 36 AssemblyRefProcessor
    &[U4, U4, U4, Row(35)],                               // 37 AssemblyRefOS
    &[U4, Str, Blob],                                     // 38 File
    &[U4, U4, Str, Str, IMPLEMENTATION],                  // 39 ExportedType
    &[U4, U4, Str, IMPLEMENTATION],                       // 40 ManifestResource
    &[Row(2), Row(2)],                                    // 41 NestedClass
    &[U2, U2, TYPE_OR_METHOD_DEF, Str],                   // 42 GenericParam
    &[METHOD_DEF_OR_REF, Blob],                           // 43 MethodSpec
    &[Row(42), TYPE_DEF_OR_REF],                          // 44 GenericParamConstraint
];

/// Bytes a column takes, from the row counts and the heap sizes.
fn width(col: Col, rows: &[u32; 64], heaps: u8) -> usize {
    let wide = match col {
        U2 => false,
        U4 => true,
        Str => heaps & 1 != 0,
        Guid => heaps & 2 != 0,
        Blob => heaps & 4 != 0,
        Row(table) => rows[table as usize] > 0xffff,
        Coded(tables, bits) => tables
            .iter()
            .filter(|&&t| t != NONE)
            .any(|&t| rows[t as usize] >= 1 << (16 - bits)),
    };
    if wide { 4 } else { 2 }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*data.get(at..)?.first_chunk::<2>()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*data.get(at..)?.first_chunk::<4>()?))
}

/// The tables of one program, and the heaps their names are in.
struct Tables<'a> {
    rows: [u32; 64],
    /// For each table: where its rows start in `data`, the size of a row,
    /// and the offset and width of each column in a row.
    start: [usize; 45],
    size: [usize; 45],
    cols: [[(u8, u8); 9]; 45],
    data: &'a [u8],
    strings: &'a [u8],
    blobs: &'a [u8],
}

impl<'a> Tables<'a> {
    /// Read the metadata root, find the streams, and lay out the tables.
    fn parse(meta: &'a [u8]) -> Result<Self, &'static str> {
        const CUT: &str = "the metadata is cut short";
        if u32_at(meta, 0) != Some(0x424a_5342) {
            return Err("the metadata does not start with its signature (BSJB)");
        }
        let version = u32_at(meta, 12).ok_or(CUT)? as usize;
        if version > 255 {
            return Err("the metadata's version string is longer than 255 bytes");
        }
        let mut at = 16 + version.next_multiple_of(4);
        let streams = u16_at(meta, at + 2).ok_or(CUT)?;
        at += 4;
        let (mut tables, mut strings, mut blobs) = (None, None, None);
        for _ in 0..streams.min(64) {
            let offset = u32_at(meta, at).ok_or(CUT)? as usize;
            let size = u32_at(meta, at + 4).ok_or(CUT)? as usize;
            let name = meta.get(at + 8..).ok_or(CUT)?;
            let len = name
                .iter()
                .take(32)
                .position(|&b| b == 0)
                .ok_or("a stream's name does not end")?;
            // A stream that reaches past the end of the file is read as far
            // as the file goes. A name given twice: the last one counts.
            let body = meta.get(offset..).map(|rest| &rest[..size.min(rest.len())]);
            match &name[..len] {
                b"#~" | b"#-" => tables = body,
                b"#Strings" => strings = body,
                b"#Blob" => blobs = body,
                _ => {}
            }
            at += 8 + (len + 1).next_multiple_of(4);
        }
        let stream = tables.ok_or("the metadata has no table stream (#~)")?;
        let heaps = *stream.get(6).ok_or(CUT)?;
        let valid = u64::from_le_bytes(*stream.get(8..).and_then(<[u8]>::first_chunk).ok_or(CUT)?);
        let mut rows = [0u32; 64];
        let mut at = 24;
        for (table, count) in rows.iter_mut().enumerate() {
            if valid >> table & 1 != 0 {
                *count = u32_at(stream, at).ok_or(CUT)?;
                at += 4;
            }
        }
        if heaps & 0x40 != 0 {
            at += 4; // four more bytes that only an edited program has
        }
        let (mut start, mut size, mut cols) = ([0usize; 45], [0usize; 45], [[(0u8, 0u8); 9]; 45]);
        for (table, schema) in SCHEMA.iter().enumerate() {
            start[table] = at;
            let mut offset = 0usize;
            for (col, kind) in schema.iter().enumerate() {
                let w = width(*kind, &rows, heaps);
                cols[table][col] = (offset as u8, w as u8);
                offset += w;
            }
            size[table] = offset;
            at = at.saturating_add(offset.saturating_mul(rows[table] as usize));
        }
        Ok(Tables {
            rows,
            start,
            size,
            cols,
            data: stream,
            strings: strings.unwrap_or(&[]),
            blobs: blobs.unwrap_or(&[]),
        })
    }

    /// Rows of a table to walk: those the stream has room for, up to the
    /// limit. A count the file made up costs nothing.
    fn each(&self, table: usize) -> std::ops::Range<u32> {
        let room = self.data.len().saturating_sub(self.start[table]) / self.size[table].max(1);
        0..self.rows[table].min(ROW_LIMIT).min(room as u32)
    }

    /// One cell. `row` counts from 0.
    fn cell(&self, table: usize, row: u32, col: usize) -> Option<u32> {
        if row >= self.rows[table] {
            return None;
        }
        let (offset, w) = self.cols[table][col];
        let at = (row as usize)
            .checked_mul(self.size[table])?
            .checked_add(self.start[table])?
            .checked_add(offset as usize)?;
        if w == 2 {
            u16_at(self.data, at).map(u32::from)
        } else {
            u32_at(self.data, at)
        }
    }

    /// The table and the row (from 0) a coded index names.
    fn coded(&self, table: usize, row: u32, col: usize) -> Option<(usize, u32)> {
        let Coded(tables, bits) = SCHEMA[table][col] else {
            return None;
        };
        let value = self.cell(table, row, col)?;
        let target = *tables.get((value & ((1 << bits) - 1)) as usize)?;
        // Row 0 of a coded index is "none".
        (target != NONE).then_some((target as usize, (value >> bits).checked_sub(1)?))
    }

    /// A name from the string heap, in printable characters.
    fn text(&self, table: usize, row: u32, col: usize) -> String {
        let Some(heap) = self
            .cell(table, row, col)
            .and_then(|index| self.strings.get(index as usize..))
        else {
            return String::new();
        };
        let end = heap
            .iter()
            .take(NAME_MAX)
            .position(|&b| b == 0)
            .unwrap_or(heap.len().min(NAME_MAX));
        printable_lossy(&heap[..end])
    }

    /// A value from the blob heap: a length, then that many bytes.
    fn blob(&self, table: usize, row: u32, col: usize) -> &'a [u8] {
        let heap = self
            .cell(table, row, col)
            .and_then(|index| self.blobs.get(index as usize..))
            .unwrap_or(&[]);
        let (len, skip) = match heap {
            [a, ..] if a & 0x80 == 0 => (*a as usize, 1),
            [a, b, ..] if a & 0xc0 == 0x80 => ((*a as usize & 0x3f) << 8 | *b as usize, 2),
            [a, b, c, d, ..] if a & 0xe0 == 0xc0 => (
                (*a as usize & 0x1f) << 24 | (*b as usize) << 16 | (*c as usize) << 8 | *d as usize,
                4,
            ),
            _ => return &[],
        };
        let body = &heap[skip..];
        &body[..len.min(body.len())]
    }

    /// `Namespace.Name` of a row of TypeRef or TypeDef.
    fn type_name(&self, table: usize, row: u32) -> Option<String> {
        if !matches!(table, TYPE_REF | TYPE_DEF) {
            return None;
        }
        let (name, namespace) = (self.text(table, row, 1), self.text(table, row, 2));
        Some(if namespace.is_empty() {
            name
        } else {
            format!("{namespace}.{name}")
        })
    }

    /// True when a type defined here derives from `base`, directly or
    /// through other types defined here.
    fn derives_from(&self, mut row: u32, base: &str) -> bool {
        for _ in 0..DEPTH {
            match self.coded(TYPE_DEF, row, 3) {
                Some((TYPE_REF, parent)) => {
                    return self.type_name(TYPE_REF, parent).as_deref() == Some(base);
                }
                Some((TYPE_DEF, parent)) if parent != row => row = parent,
                _ => return false,
            }
        }
        false
    }
}

/// A place in the tables, for the evidence: table name and row from 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub table: &'static str,
    pub row: u32,
    pub what: String,
}

/// What the metadata of one program says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The assembly's own name; empty for a module that is not an assembly.
    pub assembly: String,
    pub module: String,
    /// The assemblies it refers to.
    pub references: Vec<String>,
    pub types: u32,
    pub methods: u32,
    pub resources: u32,
    /// Types defined here that derive from `System.AppDomainManager`.
    pub managers: Vec<Place>,
    /// Native functions it declares, as `library!function`, sorted.
    pub natives: Vec<String>,
    /// A call that turns a memory address into a function.
    pub calls_address: Option<Place>,
    /// A call that loads an assembly from bytes in memory.
    pub loads_bytes: Option<Place>,
}

/// Read the facts from a program's metadata: the bytes from the metadata
/// root on. `Err` says why the tables could not be read.
pub fn facts(meta: &[u8]) -> Result<Facts, &'static str> {
    let t = Tables::parse(meta)?;
    let mut facts = Facts {
        assembly: t.text(ASSEMBLY, 0, 7),
        module: t.text(MODULE, 0, 1),
        types: t.rows[TYPE_DEF],
        methods: t.rows[METHOD_DEF],
        resources: t.rows[MANIFEST_RESOURCE],
        ..Facts::default()
    };
    facts.references = t
        .each(ASSEMBLY_REF)
        .take(64)
        .map(|row| t.text(ASSEMBLY_REF, row, 6))
        .filter(|name| !name.is_empty())
        .collect();

    for row in t.each(TYPE_DEF) {
        if facts.managers.len() < LISTED && t.derives_from(row, MANAGER) {
            facts.managers.push(Place {
                table: "TypeDef",
                row: row + 1,
                what: t.type_name(TYPE_DEF, row).unwrap_or_default(),
            });
        }
    }

    for row in t.each(MEMBER_REF) {
        if facts.calls_address.is_some() && facts.loads_bytes.is_some() {
            break;
        }
        let Some((TYPE_REF, parent)) = t.coded(MEMBER_REF, row, 0) else {
            continue;
        };
        let name = t.text(MEMBER_REF, row, 1);
        // The cheap test first: most rows are neither name.
        let slot = match name.as_str() {
            "GetDelegateForFunctionPointer" => &mut facts.calls_address,
            "Load" => &mut facts.loads_bytes,
            _ => continue,
        };
        let owner = t.type_name(TYPE_REF, parent).unwrap_or_default();
        let wanted = match name.as_str() {
            "Load" => {
                // An array of bytes among the parameters: SZARRAY, then U1.
                matches!(
                    owner.as_str(),
                    "System.Reflection.Assembly" | "System.AppDomain"
                ) && memmem::find(t.blob(MEMBER_REF, row, 2), &[0x1d, 0x05]).is_some()
            }
            _ => owner == "System.Runtime.InteropServices.Marshal",
        };
        if wanted && slot.is_none() {
            *slot = Some(Place {
                table: "MemberRef",
                row: row + 1,
                what: format!("{owner}::{name}"),
            });
        }
    }

    for row in t.each(IMPL_MAP).take(4096) {
        let mut function = t.text(IMPL_MAP, row, 2);
        if function.is_empty()
            && let Some((METHOD_DEF, method)) = t.coded(IMPL_MAP, row, 1)
        {
            function = t.text(METHOD_DEF, method, 3);
        }
        let library = t
            .cell(IMPL_MAP, row, 3)
            .and_then(|scope| scope.checked_sub(1))
            .map(|scope| t.text(MODULE_REF, scope, 0))
            .unwrap_or_default();
        if !function.is_empty() {
            let library = library.to_ascii_lowercase();
            let library = library.strip_suffix(".dll").unwrap_or(&library);
            facts.natives.push(format!("{library}!{function}"));
        }
    }
    facts.natives.sort();
    facts.natives.dedup();
    Ok(facts)
}

fn listed(names: &[String]) -> String {
    let more = names.len().saturating_sub(LISTED);
    let shown = names
        .iter()
        .take(LISTED)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if more == 0 {
        shown
    } else {
        format!("{shown} and {more} more")
    }
}

fn read_place(out: &mut Out, place: &Place) {
    out.field(format!(
        "row {} of the {} table: {}",
        place.row, place.table, place.what
    ));
}

/// Report what a managed program's metadata says. `meta` is `Err` with the
/// reason when the CLI header led nowhere. `capabilities`: also judge the
/// sets of native functions it declares.
pub fn check(meta: Result<&[u8], &'static str>, capabilities: bool, out: &mut Out) {
    let facts = match meta.and_then(facts) {
        Ok(facts) => facts,
        Err(why) => {
            out.add(
                Low,
                "dotnet-damaged",
                CHECK,
                format!("the program is marked as .NET, but its metadata cannot be read: {why}"),
            );
            return;
        }
    };
    let name = if facts.assembly.is_empty() {
        &facts.module
    } else {
        &facts.assembly
    };
    out.add(
        Info,
        "dotnet-info",
        CHECK,
        format!(
            ".NET metadata: {name}, referring to {}",
            if facts.references.is_empty() {
                "no other assembly".to_owned()
            } else {
                listed(&facts.references)
            }
        ),
    );
    out.measured(format!(
        "{} types, {} methods, {} resources, {} native functions declared",
        facts.types,
        facts.methods,
        facts.resources,
        facts.natives.len()
    ));
    out.ties.assembly = Some(name.clone()).filter(|n| !n.is_empty());
    out.ties.managers = facts.managers.iter().map(|m| m.what.clone()).collect();

    if !facts.natives.is_empty() {
        out.add(
            Info,
            "dotnet-native",
            CHECK,
            format!(
                "declares native functions (P/Invoke): {}",
                listed(&facts.natives)
            ),
        );
        out.field("the ImplMap table: one row for each native function the program declares");
    }

    let has = |needles: &[&str]| {
        facts.natives.iter().any(|native| {
            let function = native.rsplit('!').next().unwrap_or("").to_ascii_lowercase();
            needles.iter().any(|needle| function.starts_with(needle))
        })
    };
    let memory = has(&[
        "virtualalloc",
        "virtualprotect",
        "ntallocatevirtualmemory",
        "ntprotectvirtualmemory",
    ]);
    let write = has(&["writeprocessmemory", "ntwritevirtualmemory"]);
    let thread = has(&[
        "createthread",
        "createremotethread",
        "ntcreatethreadex",
        "rtlcreateuserthread",
        "queueuserapc",
        "ntqueueapcthread",
        "setthreadcontext",
    ]);
    let native_code = memory && thread;
    if capabilities && memory && write && thread {
        out.add(
            Med,
            "dotnet-native-injection",
            CHECK,
            "declares the native functions of process injection (memory + write + thread)",
        );
        out.field(format!("the ImplMap table: {}", listed(&facts.natives)));
    } else if capabilities && native_code {
        out.add(
            Med,
            "dotnet-native-exec",
            CHECK,
            "declares native functions that make memory executable and start a thread in it",
        );
        out.field(format!("the ImplMap table: {}", listed(&facts.natives)));
    }

    if let Some(manager) = facts.managers.first() {
        let types = listed(&out.ties.managers);
        let runs = if facts.calls_address.is_some() {
            Some("calls a memory address as a function")
        } else if native_code {
            Some("declares native functions that run code from memory")
        } else if facts.loads_bytes.is_some() {
            Some("loads an assembly from bytes in memory")
        } else {
            None
        };
        match runs {
            Some(runs) => out.add(
                High,
                "dotnet-loader",
                CHECK,
                format!(
                    "defines an AppDomainManager ({types}), a class the runtime can be made to \
                     load into another program at start, and {runs} — a loader that runs inside \
                     a program it does not own"
                ),
            ),
            None => out.add(
                Med,
                "dotnet-appdomain-manager",
                CHECK,
                format!(
                    "defines an AppDomainManager ({types}), a class the runtime can be made to \
                     load into another program at start"
                ),
            ),
        }
        read_place(out, manager);
        for place in [&facts.calls_address, &facts.loads_bytes]
            .into_iter()
            .flatten()
        {
            read_place(out, place);
        }
    } else if let Some(place) = &facts.loads_bytes {
        out.add(
            Low,
            "dotnet-load-bytes",
            CHECK,
            "loads an assembly from bytes in memory: code that is never a file on disk",
        );
        read_place(out, place);
    }
}

/// Builds the metadata of a small program, for the tests here and in the
/// modules that read a folder.
#[doc(hidden)]
pub mod build {
    use super::{SCHEMA, width};
    use std::collections::BTreeMap;

    #[derive(Default)]
    pub struct Metadata {
        strings: Vec<u8>,
        blobs: Vec<u8>,
        rows: BTreeMap<usize, Vec<Vec<u32>>>,
        /// A second, empty `#Strings` stream in front of the real one.
        pub decoy_stream: bool,
    }

    /// A coded index: the tag of the table, and the row from 1.
    pub fn coded(tag: u32, bits: u32, row: u32) -> u32 {
        row << bits | tag
    }

    impl Metadata {
        pub fn new() -> Self {
            Metadata {
                strings: vec![0],
                blobs: vec![0],
                ..Metadata::default()
            }
        }

        pub fn string(&mut self, text: &str) -> u32 {
            let at = self.strings.len() as u32;
            self.strings.extend(text.as_bytes());
            self.strings.push(0);
            at
        }

        pub fn blob(&mut self, bytes: &[u8]) -> u32 {
            let at = self.blobs.len() as u32;
            self.blobs.push(bytes.len() as u8);
            self.blobs.extend(bytes);
            at
        }

        /// Add a row; the number of the row, from 1.
        pub fn row(&mut self, table: usize, cells: &[u32]) -> u32 {
            assert_eq!(cells.len(), SCHEMA[table].len(), "table {table}");
            let rows = self.rows.entry(table).or_default();
            rows.push(cells.to_vec());
            rows.len() as u32
        }

        /// Module, Assembly and a reference to mscorlib; the row of the reference.
        pub fn assembly(&mut self, name: &str) -> u32 {
            let module = self.string(&format!("{name}.dll"));
            self.row(0, &[0, module, 0, 0, 0]);
            let name = self.string(name);
            self.row(32, &[0x8004, 1, 0, 0, 0, 0, 0, name, 0]);
            let mscorlib = self.string("mscorlib");
            self.row(35, &[4, 0, 0, 0, 0, 0, mscorlib, 0, 0])
        }

        /// A type of another assembly; the row.
        pub fn type_ref(&mut self, assembly_ref: u32, namespace: &str, name: &str) -> u32 {
            let (name, namespace) = (self.string(name), self.string(namespace));
            self.row(1, &[coded(2, 2, assembly_ref), name, namespace])
        }

        /// A type defined here that derives from a TypeRef (`local` false)
        /// or from a TypeDef (`local` true); the row.
        pub fn type_def(&mut self, namespace: &str, name: &str, base: u32, local: bool) -> u32 {
            let (name, namespace) = (self.string(name), self.string(namespace));
            let extends = coded(u32::from(!local), 2, base);
            self.row(2, &[0x10_0001, name, namespace, extends, 1, 1])
        }

        /// A method of a TypeRef that the program calls.
        pub fn member_ref(&mut self, type_ref: u32, name: &str, signature: &[u8]) -> u32 {
            let (name, signature) = (self.string(name), self.blob(signature));
            self.row(10, &[coded(1, 3, type_ref), name, signature])
        }

        /// A native function declared with DllImport.
        pub fn native(&mut self, library: &str, function: &str) {
            let library = self.string(library);
            let scope = self.row(26, &[library]);
            let name = self.string(function);
            let method = self.row(6, &[0, 0, 0x2096, name, 0, 1]);
            self.row(28, &[0x100, coded(1, 1, method), name, scope]);
        }

        pub fn finish(&self) -> Vec<u8> {
            let mut counts = [0u32; 64];
            for (table, rows) in &self.rows {
                counts[*table] = rows.len() as u32;
            }
            let mut tables = vec![0, 0, 0, 0, 2, 0, 0, 1];
            let valid = self.rows.keys().fold(0u64, |v, table| v | 1 << table);
            tables.extend(valid.to_le_bytes());
            tables.extend(0u64.to_le_bytes());
            for rows in self.rows.values() {
                tables.extend((rows.len() as u32).to_le_bytes());
            }
            for (table, rows) in &self.rows {
                for row in rows {
                    for (cell, col) in row.iter().zip(SCHEMA[*table]) {
                        match width(*col, &counts, 0) {
                            2 => tables.extend((*cell as u16).to_le_bytes()),
                            _ => tables.extend(cell.to_le_bytes()),
                        }
                    }
                }
            }

            let mut streams: Vec<(&str, &[u8])> = Vec::new();
            if self.decoy_stream {
                streams.push(("#Strings", &[0]));
            }
            streams.push(("#~", &tables));
            streams.push(("#Strings", &self.strings));
            streams.push(("#Blob", &self.blobs));
            let mut meta = vec![0x42, 0x53, 0x4a, 0x42, 1, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0, 0];
            meta.extend(b"v4.0.30319\0\0");
            meta.extend([0, 0]);
            meta.extend((streams.len() as u16).to_le_bytes());
            let header: usize = streams
                .iter()
                .map(|(name, _)| 8 + (name.len() + 1).next_multiple_of(4))
                .sum();
            let mut offset = meta.len() + header;
            for (name, body) in &streams {
                meta.extend((offset as u32).to_le_bytes());
                meta.extend((body.len() as u32).to_le_bytes());
                meta.extend(name.as_bytes());
                meta.resize(
                    meta.len() + (name.len() + 1).next_multiple_of(4) - name.len(),
                    0,
                );
                offset += body.len();
            }
            for (_, body) in &streams {
                meta.extend(*body);
            }
            meta
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build::Metadata;
    use super::*;
    use crate::severity::Severity;

    const MARSHAL: (&str, &str) = ("System.Runtime.InteropServices", "Marshal");

    fn manager(m: &mut Metadata, mscorlib: u32) -> u32 {
        let base = m.type_ref(mscorlib, "System", "AppDomainManager");
        m.type_def("Updater", "Init", base, false)
    }

    fn found(meta: &[u8]) -> Vec<(Severity, String, String)> {
        let mut out = Out::default();
        check(Ok(meta), true, &mut out);
        out.findings
            .into_iter()
            .filter(|f| f.severity > Info)
            .map(|f| (f.severity, f.category, f.description))
            .collect()
    }

    #[test]
    fn the_tables_give_names_base_types_calls_and_native_functions() {
        let mut m = Metadata::new();
        let mscorlib = m.assembly("Updater");
        manager(&mut m, mscorlib);
        let marshal = m.type_ref(mscorlib, MARSHAL.0, MARSHAL.1);
        m.member_ref(
            marshal,
            "GetDelegateForFunctionPointer",
            &[0, 2, 0x12, 5, 0x18, 0x12, 9],
        );
        m.native("KERNEL32.DLL", "VirtualAlloc");
        m.native("kernel32", "CreateThread");
        let facts = facts(&m.finish()).expect("readable");
        assert_eq!(facts.assembly, "Updater");
        assert_eq!(facts.module, "Updater.dll");
        assert_eq!(facts.references, ["mscorlib"]);
        assert_eq!((facts.types, facts.methods), (1, 2));
        assert_eq!(
            facts.managers,
            [Place {
                table: "TypeDef",
                row: 1,
                what: "Updater.Init".into()
            }]
        );
        assert_eq!(
            facts.natives,
            ["kernel32!CreateThread", "kernel32!VirtualAlloc"]
        );
        assert_eq!(
            facts.calls_address.map(|p| p.what).as_deref(),
            Some("System.Runtime.InteropServices.Marshal::GetDelegateForFunctionPointer")
        );
        assert_eq!(facts.loads_bytes, None);
    }

    #[test]
    fn a_manager_that_can_run_native_code_is_a_loader_and_high() {
        // Each way of running code, with a manager beside it.
        type Add = fn(&mut Metadata, u32);
        let ways: [(&str, Add); 3] = [
            ("calls a memory address as a function", |m, lib| {
                let marshal = m.type_ref(lib, MARSHAL.0, MARSHAL.1);
                m.member_ref(
                    marshal,
                    "GetDelegateForFunctionPointer",
                    &[0, 2, 0x12, 5, 0x18],
                );
            }),
            (
                "declares native functions that run code from memory",
                |m, _| {
                    m.native("kernel32.dll", "VirtualProtect");
                    m.native("kernel32.dll", "CreateThread");
                },
            ),
            ("loads an assembly from bytes in memory", |m, lib| {
                let assembly = m.type_ref(lib, "System.Reflection", "Assembly");
                m.member_ref(assembly, "Load", &[0, 1, 0x12, 9, 0x1d, 0x05]);
            }),
        ];
        for (says, add) in ways {
            let mut m = Metadata::new();
            let mscorlib = m.assembly("Updater");
            manager(&mut m, mscorlib);
            add(&mut m, mscorlib);
            let got = found(&m.finish());
            let loader = got
                .iter()
                .find(|f| f.1 == "dotnet-loader")
                .unwrap_or_else(|| panic!("{says}: {got:?}"));
            assert_eq!(loader.0, High);
            assert!(
                loader.2.contains("(Updater.Init)") && loader.2.contains(says),
                "{}",
                loader.2
            );
        }
    }

    #[test]
    fn a_manager_alone_is_med_and_is_found_through_a_base_type_defined_here() {
        let mut m = Metadata::new();
        let mscorlib = m.assembly("Host");
        let base = manager(&mut m, mscorlib);
        m.type_def("Host", "Derived", base, true);
        let object = m.type_ref(mscorlib, "System", "Object");
        m.type_def("Host", "Plain", object, false);
        let got = found(&m.finish());
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            (got[0].0, got[0].1.as_str()),
            (Med, "dotnet-appdomain-manager")
        );
        assert!(
            got[0].2.contains("(Updater.Init, Host.Derived)"),
            "{}",
            got[0].2
        );

        // A type that is its own base ends the walk.
        let mut m = Metadata::new();
        m.assembly("Loop");
        m.type_def("Loop", "A", 1, true);
        assert!(found(&m.finish()).is_empty());
    }

    #[test]
    fn native_function_sets_are_med_and_only_with_capabilities() {
        let mut m = Metadata::new();
        m.assembly("Tool");
        m.native("kernel32.dll", "VirtualAllocEx");
        m.native("kernel32.dll", "CreateRemoteThread");
        let exec = m.finish();
        let got = found(&exec);
        assert_eq!((got[0].0, got[0].1.as_str()), (Med, "dotnet-native-exec"));
        m.native("kernel32.dll", "WriteProcessMemory");
        let got = found(&m.finish());
        assert_eq!(
            (got[0].0, got[0].1.as_str()),
            (Med, "dotnet-native-injection")
        );
        assert_eq!(got.len(), 1);

        let mut out = Out::default();
        check(Ok(&exec), false, &mut out);
        let cats: Vec<&str> = out.findings.iter().map(|f| f.category.as_str()).collect();
        assert_eq!(cats, ["dotnet-info", "dotnet-native"]);
        assert!(
            out.findings[1]
                .description
                .ends_with("(P/Invoke): kernel32!CreateRemoteThread, kernel32!VirtualAllocEx")
        );

        // Memory functions alone, or a thread alone, say too little.
        let mut m = Metadata::new();
        m.assembly("Tool");
        m.native("kernel32.dll", "VirtualAlloc");
        m.native("user32.dll", "MessageBoxW");
        assert!(found(&m.finish()).is_empty());
    }

    #[test]
    fn loading_from_bytes_is_low_and_loading_by_name_is_nothing() {
        let mut m = Metadata::new();
        let mscorlib = m.assembly("Plugin");
        let assembly = m.type_ref(mscorlib, "System.Reflection", "Assembly");
        m.member_ref(assembly, "Load", &[0, 1, 0x12, 9, 0x0e]); // a string
        assert!(found(&m.finish()).is_empty());
        m.member_ref(assembly, "Load", &[0, 1, 0x12, 9, 0x1d, 0x05]);
        let got = found(&m.finish());
        assert_eq!((got[0].0, got[0].1.as_str()), (Low, "dotnet-load-bytes"));

        // The same method name on another type is not it.
        let mut m = Metadata::new();
        let mscorlib = m.assembly("Plugin");
        let other = m.type_ref(mscorlib, "App", "Settings");
        m.member_ref(other, "Load", &[0, 1, 0x01, 0x1d, 0x05]);
        m.member_ref(other, "GetDelegateForFunctionPointer", &[0, 0, 0x01]);
        assert!(found(&m.finish()).is_empty());
    }

    #[test]
    fn a_table_past_65535_rows_is_read_with_wide_indexes() {
        let mut m = Metadata::new();
        let mscorlib = m.assembly("Big");
        manager(&mut m, mscorlib);
        m.native("kernel32.dll", "VirtualAlloc");
        // Params: the methods' last column grows to four bytes, and every
        // table behind MethodDef moves.
        for _ in 0..70_000 {
            m.row(8, &[0, 1, 0]);
        }
        let facts = facts(&m.finish()).expect("readable");
        assert_eq!(facts.managers.len(), 1);
        assert_eq!(facts.natives, ["kernel32!VirtualAlloc"]);
        assert_eq!(facts.assembly, "Big");
    }

    #[test]
    fn the_last_stream_of_a_name_is_the_one_read() {
        let mut m = Metadata::new();
        let mscorlib = m.assembly("Twice");
        manager(&mut m, mscorlib);
        m.decoy_stream = true;
        let facts = facts(&m.finish()).expect("readable");
        assert_eq!(facts.assembly, "Twice");
        assert_eq!(facts.managers[0].what, "Updater.Init");
    }

    #[test]
    fn metadata_that_cannot_be_read_is_reported_and_nothing_panics() {
        let mut m = Metadata::new();
        let mscorlib = m.assembly("Updater");
        manager(&mut m, mscorlib);
        let marshal = m.type_ref(mscorlib, MARSHAL.0, MARSHAL.1);
        m.member_ref(
            marshal,
            "GetDelegateForFunctionPointer",
            &[0, 2, 0x12, 5, 0x18],
        );
        m.native("kernel32.dll", "VirtualAlloc");
        let whole = m.finish();
        // Cut at every length, and with every byte in turn set to 0xff.
        for cut in 0..whole.len() {
            let _ = facts(&whole[..cut]);
        }
        for at in 0..whole.len() {
            let mut bent = whole.clone();
            bent[at] = 0xff;
            let _ = facts(&bent);
        }

        // A table said to hold four thousand million rows is walked only
        // as far as the file goes.
        let mut m = Metadata::new();
        m.assembly("Tall");
        let mut tall = m.finish();
        let counts = tall
            .windows(8)
            .position(|w| w == [0, 0, 0, 0, 2, 0, 0, 1])
            .unwrap()
            + 24;
        tall[counts..counts + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let started = std::time::Instant::now();
        let _ = facts(&tall);
        assert!(started.elapsed().as_millis() < 500);

        let mut out = Out::default();
        check(Ok(b"not metadata"), true, &mut out);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].category, "dotnet-damaged");
        assert!(out.findings[0].description.ends_with("signature (BSJB)"));
        let mut out = Out::default();
        check(
            Err("the CLI header is outside every section"),
            true,
            &mut out,
        );
        assert_eq!(out.findings[0].severity, Low);
    }
}
