// Copyright (C) 2026 Stacks Open Internet Foundation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Deploy validation: steps 1–4 of the pipeline (ABI 3.1, 3.2, 3.5).
//!
//! [`validate`] checks a module in these steps:
//!
//! 1. **Size**: the module is at most [`Limits::module_size`] bytes. This is
//!    checked before any parsing.
//! 2. **Validation**: the module is valid as the pinned wasmparser version
//!    defines it under [`crate::profile::FEATURES`]. This rejects SIMD,
//!    threads, reference types, exceptions, memory64, tail calls and every
//!    other proposal outside the profile (ABI 3.1), as well as anything that
//!    is not a core module. With floats off it rejects every float type and
//!    every instruction that produces or operates on a float, but accepts the
//!    ten conversions that only consume one (`i32/i64.trunc_f32/f64_s/u`,
//!    `i32.reinterpret_f32`, `i64.reinterpret_f64`) in unreachable code,
//!    where they can never execute.
//!    Without the multi-memory and reference-types proposals a module has at
//!    most one memory and at most one table, imported ones included, so a
//!    second memory or table is rejected here.
//! 3. **Profile** (ABI 3.1, 3.2): no `start` function; a table, if any, has
//!    at most [`Limits::table_entries`] initial entries; the module defines
//!    its memory (an imported memory does not count), with a maximum of at
//!    most [`Limits::instance_memory`] bytes, and exports it as `memory`.
//!    Then the bounds on compile cost. Judged early (see below): the type
//!    section has at most [`Limits::types`] entries, and each has at most
//!    [`Limits::type_params`] parameters and [`Limits::type_results`]
//!    results. Checked after validation: the module has at most
//!    [`Limits::functions`] functions, imported ones included; every body
//!    declares at most [`Limits::function_locals`] locals and nests at most
//!    [`Limits::block_depth`] blocks; and the control flow of all bodies,
//!    reachable code or not, moves at most [`Limits::control_values`] values,
//!    as that field defines them.
//! 4. **Imports** (ABI 3.2): every import is a function from
//!    [`IMPORT_MODULE`] whose name and Wasm type are those of a function of
//!    [`HOST_FUNCTIONS`](stacks_abi::host::HOST_FUNCTIONS).
//!
//! The steps run in this order, and each runs only if every earlier step
//! accepted the module. A module with several faults is therefore rejected
//! for the earliest step it fails, whatever the order of its sections: a
//! module that breaks a profile rule and an import rule is rejected for the
//! profile. The step decides the rejection reason, which is consensus data;
//! the detail inside a [`Rejection`] is diagnostic only.
//!
//! There is one exception: the type-count and type-arity rules are judged
//! on the type section as the parser reads it, before the module is
//! validated. The section's declared count is compared with the limit before
//! any entry is read, then each entry is checked in order as it is read. So a
//! module whose type section declares too many types, or has a type over the
//! arity limits before any malformed entry, is `profile` even if it is
//! otherwise invalid, including when the type section itself is invalid
//! (such as a float in another type's signature) or the module is truncated
//! after it. If the type section cannot be parsed up to the offending type,
//! the module is `invalid-wasm`. The reason: validating costs time and
//! memory in proportion to the number of types and the arity of the types
//! the bodies use, so the bounds must hold before anything is validated,
//! keeping the cost of a rejected deploy in proportion to its size. Every
//! other rule keeps the strict order.
//!
//! After validation the module is parsed again to collect what steps 3 and 4
//! check; that pass decodes each function body once more (its local
//! declarations, and its operators for the depth and the control values).

use std::fmt;

use stacks_abi::deploy::DeployRejection;
use stacks_abi::host::{IMPORT_MODULE, host_function};
use stacks_abi::limits::Limits;
use wasmparser::{
    BlockType, Encoding, Export, ExternalKind, FuncType, FunctionBody, MemoryType, Operator,
    Parser, Payload, TableType, TypeRef, Validator,
};

#[cfg(test)]
mod tests;

/// The size of a Wasm page when a memory does not declare a custom one.
const DEFAULT_PAGE_SIZE_LOG2: u32 = 16;

/// The name the module's memory is exported under (ABI 3.2).
pub const MEMORY_EXPORT: &str = "memory";

/// The most bytes of module-controlled text (an import's module or field
/// name, the validator's message) a [`Rejection`] copies. Longer text is cut
/// on a character boundary and marked with a trailing `…`.
///
/// The detail is diagnostic, not consensus data, so this bound can change
/// without affecting which modules are accepted or the rejection reason.
pub const DETAIL_MAX_BYTES: usize = 128;

/// `text`, cut to at most [`DETAIL_MAX_BYTES`] bytes (plus the `…` marker).
fn bounded(text: &str) -> String {
    if text.len() <= DETAIL_MAX_BYTES {
        return text.to_string();
    }
    let end = text.floor_char_boundary(DETAIL_MAX_BYTES);
    let head = text.get(..end).unwrap_or_default();
    format!("{head}…")
}

/// Why a module was rejected at deploy.
///
/// Each variant is one rejection reason. Its payload is diagnostic and not
/// consensus data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// Reason `module-size`: the module is larger than the module size limit.
    ModuleSize {
        /// The module's size in bytes.
        size: usize,
        /// The limit in bytes.
        limit: u32,
    },
    /// Reason `invalid-wasm`: the module is not a valid Wasm module under the
    /// profile's features. Carries the validator's message, cut to
    /// [`DETAIL_MAX_BYTES`].
    InvalidWasm(String),
    /// Reason `profile`: the module breaks a rule of the Wasm profile.
    Profile(ProfileError),
    /// Reason `imports`: the module has an import that is not a host function.
    Imports(ImportError),
}

impl Rejection {
    /// The rejection reason. Its name is the one a receipt carries.
    pub fn reason(&self) -> DeployRejection {
        match self {
            Rejection::ModuleSize { .. } => DeployRejection::ModuleSize,
            Rejection::InvalidWasm(_) => DeployRejection::InvalidWasm,
            Rejection::Profile(_) => DeployRejection::Profile,
            Rejection::Imports(_) => DeployRejection::Imports,
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.reason())?;
        match self {
            Rejection::ModuleSize { size, limit } => {
                write!(f, "module of {size} bytes exceeds the limit of {limit}")
            }
            Rejection::InvalidWasm(message) => f.write_str(message),
            Rejection::Profile(error) => error.fmt(f),
            Rejection::Imports(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Rejection {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Rejection::Profile(error) => Some(error),
            Rejection::Imports(error) => Some(error),
            Rejection::ModuleSize { .. } | Rejection::InvalidWasm(_) => None,
        }
    }
}

/// The kind of an import or export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternKind {
    /// A function.
    Func,
    /// A table.
    Table,
    /// A linear memory.
    Memory,
    /// A global.
    Global,
    /// An exception tag.
    Tag,
}

impl From<ExternalKind> for ExternKind {
    fn from(kind: ExternalKind) -> Self {
        match kind {
            ExternalKind::Func => ExternKind::Func,
            ExternalKind::Table => ExternKind::Table,
            ExternalKind::Memory => ExternKind::Memory,
            ExternalKind::Global => ExternKind::Global,
            ExternalKind::Tag => ExternKind::Tag,
        }
    }
}

impl From<&TypeRef> for ExternKind {
    fn from(ty: &TypeRef) -> Self {
        match ty {
            TypeRef::Func(_) => ExternKind::Func,
            TypeRef::Table(_) => ExternKind::Table,
            TypeRef::Memory(_) => ExternKind::Memory,
            TypeRef::Global(_) => ExternKind::Global,
            TypeRef::Tag(_) => ExternKind::Tag,
        }
    }
}

impl fmt::Display for ExternKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ExternKind::Func => "function",
            ExternKind::Table => "table",
            ExternKind::Memory => "memory",
            ExternKind::Global => "global",
            ExternKind::Tag => "tag",
        })
    }
}

/// A rule of the Wasm profile (ABI 3.1, 3.2) a module breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// The module has a `start` function.
    Start,
    /// The module has more than one table, counting imported ones.
    ///
    /// Unreachable under [`crate::profile::FEATURES`]: step 2 already rejects
    /// a second table as `invalid-wasm`. Kept as a check in case the features
    /// change.
    TableCount(usize),
    /// A table has more initial entries than the table limit.
    TableEntries {
        /// The table's initial entries.
        entries: u64,
        /// The limit.
        limit: u32,
    },
    /// The module does not define exactly one memory. Imported memories do
    /// not count.
    ///
    /// Only `defined: 0` is reachable under [`crate::profile::FEATURES`]:
    /// step 2 already rejects a second memory, imported or defined, as
    /// `invalid-wasm`.
    MemoryCount {
        /// Memories the module defines.
        defined: usize,
        /// Memories the module imports.
        imported: usize,
    },
    /// The module's memory does not declare a maximum.
    MemoryMaximumMissing,
    /// The module's memory declares a maximum larger than the instance memory
    /// limit.
    MemoryMaximum {
        /// The declared maximum, in pages.
        pages: u64,
        /// The limit in bytes.
        limit: u32,
    },
    /// The module's memory is not exported as `memory`.
    MemoryNotExported,
    /// The export named `memory` is not a memory.
    MemoryExportKind(ExternKind),
    /// The type section has more entries than the limit. Judged on the
    /// section's declared count before validation and before the arity of
    /// any type (see the module documentation).
    Types {
        /// The types in the type section.
        types: u32,
        /// The limit.
        limit: u32,
    },
    /// A function type has more parameters than the limit. Judged on the
    /// type section as the parser reads it, before validation (see the module
    /// documentation).
    TypeParams {
        /// The type's index in the type section.
        index: u32,
        /// The type's parameters.
        params: u32,
        /// The limit.
        limit: u32,
    },
    /// A function type has more results than the limit. Decided like
    /// [`ProfileError::TypeParams`].
    TypeResults {
        /// The type's index in the type section.
        index: u32,
        /// The type's results.
        results: u32,
        /// The limit.
        limit: u32,
    },
    /// The module has more functions, imported and defined, than the limit.
    Functions {
        /// The module's functions.
        functions: u64,
        /// The limit.
        limit: u32,
    },
    /// A function body declares more locals than the limit.
    FunctionLocals {
        /// The index of the first function with the most locals.
        function: u32,
        /// Its declared locals, parameters not included.
        locals: u64,
        /// The limit.
        limit: u32,
    },
    /// A function body nests blocks deeper than the limit.
    BlockDepth {
        /// The index of the first function with the deepest nesting.
        function: u32,
        /// Its nesting depth, as [`Limits::block_depth`] counts it.
        depth: u32,
        /// The limit.
        limit: u32,
    },
    /// The control flow of the module's bodies moves more values, as
    /// [`Limits::control_values`] counts them, than the limit.
    ControlValues {
        /// The module's control values.
        values: u64,
        /// The limit.
        limit: u32,
    },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileError::Start => f.write_str("the module has a start function"),
            ProfileError::TableCount(count) => {
                write!(f, "the module has {count} tables; at most one is allowed")
            }
            ProfileError::TableEntries { entries, limit } => write!(
                f,
                "a table has {entries} initial entries, more than the limit of {limit}"
            ),
            ProfileError::MemoryCount { defined, imported } => write!(
                f,
                "the module defines {defined} memories and imports {imported}; \
                 it must define exactly one"
            ),
            ProfileError::MemoryMaximumMissing => {
                f.write_str("the memory does not declare a maximum")
            }
            ProfileError::MemoryMaximum { pages, limit } => write!(
                f,
                "the memory's maximum of {pages} pages exceeds the limit of {limit} bytes"
            ),
            ProfileError::MemoryNotExported => {
                write!(f, "the memory is not exported as `{MEMORY_EXPORT}`")
            }
            ProfileError::MemoryExportKind(kind) => {
                write!(f, "the export `{MEMORY_EXPORT}` is a {kind}, not a memory")
            }
            ProfileError::Types { types, limit } => write!(
                f,
                "the module has {types} types, more than the limit of {limit}"
            ),
            ProfileError::TypeParams {
                index,
                params,
                limit,
            } => write!(
                f,
                "type {index} has {params} parameters, more than the limit of {limit}"
            ),
            ProfileError::TypeResults {
                index,
                results,
                limit,
            } => write!(
                f,
                "type {index} has {results} results, more than the limit of {limit}"
            ),
            ProfileError::Functions { functions, limit } => write!(
                f,
                "the module has {functions} functions, more than the limit of {limit}"
            ),
            ProfileError::FunctionLocals {
                function,
                locals,
                limit,
            } => write!(
                f,
                "function {function} declares {locals} locals, more than the limit of {limit}"
            ),
            ProfileError::BlockDepth {
                function,
                depth,
                limit,
            } => write!(
                f,
                "function {function} nests blocks {depth} deep, more than the limit of {limit}"
            ),
            ProfileError::ControlValues { values, limit } => write!(
                f,
                "the control flow moves {values} values, more than the limit of {limit}"
            ),
        }
    }
}

impl std::error::Error for ProfileError {}

/// An import (ABI 3.2) that is not a host function.
///
/// The import's module and field names are cut to [`DETAIL_MAX_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    /// The import is not a function.
    NotAFunction {
        /// The import's module name.
        module: String,
        /// The import's field name.
        name: String,
        /// What the import is.
        kind: ExternKind,
    },
    /// The import is not from the host's import module.
    Module {
        /// The import's module name.
        module: String,
        /// The import's field name.
        name: String,
    },
    /// No host function has the import's name.
    UnknownFunction(String),
    /// The import's Wasm type is not the host function's.
    Type {
        /// The import's field name.
        name: String,
        /// The host function's type, in the text format.
        expected: String,
        /// The import's type, in the text format, cut to
        /// [`DETAIL_MAX_BYTES`].
        found: String,
    },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::NotAFunction { module, name, kind } => {
                write!(f, "import `{module}` `{name}` is a {kind}, not a function")
            }
            ImportError::Module { module, name } => write!(
                f,
                "import `{module}` `{name}` is not from module `{IMPORT_MODULE}`"
            ),
            ImportError::UnknownFunction(name) => {
                write!(f, "import `{name}` is not a host function")
            }
            ImportError::Type {
                name,
                expected,
                found,
            } => write!(
                f,
                "import `{name}` has type {found}, but the host function has type {expected}"
            ),
        }
    }
}

impl std::error::Error for ImportError {}

/// Steps 1–4 of deploy validation.
///
/// Returns the rejection for the earliest step the module fails, or `Ok` if
/// it passes all four. The type rules of step 3 (type count and arity) are
/// the one exception to that order; see the module documentation.
pub fn validate(module: &[u8], limits: &Limits) -> Result<(), Rejection> {
    check_size(module, limits)?;
    check_types_early(module, limits)?;
    check_wasm(module)?;
    let info = ModuleInfo::parse(module)?;
    check_profile(&info, limits)?;
    check_imports(&info)?;
    Ok(())
}

/// Step 1: the module size limit.
fn check_size(module: &[u8], limits: &Limits) -> Result<(), Rejection> {
    let size = module.len();
    if u32::try_from(size).is_ok_and(|size| size <= limits.module_size) {
        Ok(())
    } else {
        Err(Rejection::ModuleSize {
            size,
            limit: limits.module_size,
        })
    }
}

/// The type rules of step 3, judged before validation on the type section
/// as the parser reads it (see the module documentation).
///
/// Reads payloads up to the type section and stops without a verdict as soon
/// as anything else decides the module: a parse error, a component, a
/// section other than a custom section before the type section, or the end.
/// On the type section, compares its declared count with the limit before
/// reading any entry, then checks each entry as it is read; an entry that
/// does not read as a function type ends the check without a verdict. It
/// rejects only for [`ProfileError::Types`], [`ProfileError::TypeParams`]
/// and [`ProfileError::TypeResults`], and allocates nothing in proportion
/// to the declared count.
fn check_types_early(module: &[u8], limits: &Limits) -> Result<(), Rejection> {
    let mut parser = Parser::new(0);
    parser.set_features(crate::profile::FEATURES);
    for payload in parser.parse_all(module) {
        match payload {
            Ok(Payload::Version {
                encoding: Encoding::Module,
                ..
            })
            | Ok(Payload::CustomSection(_)) => {}
            Ok(Payload::TypeSection(reader)) => {
                check_type_count(reader.count(), limits)?;
                for (index, ty) in (0u32..).zip(reader.into_iter_err_on_gc_types()) {
                    let Ok(ty) = ty else {
                        return Ok(());
                    };
                    check_type_arity(index, &ty, limits)?;
                }
                return Ok(());
            }
            _ => return Ok(()),
        }
    }
    Ok(())
}

/// The type-count rule of step 3.
fn check_type_count(types: u32, limits: &Limits) -> Result<(), Rejection> {
    if types > limits.types {
        return Err(Rejection::Profile(ProfileError::Types {
            types,
            limit: limits.types,
        }));
    }
    Ok(())
}

/// The type-arity rule of step 3, for the type at `index`.
fn check_type_arity(index: u32, ty: &FuncType, limits: &Limits) -> Result<(), Rejection> {
    // A length that does not fit in `u32` is over any `u32` limit.
    let count = |len: usize| u32::try_from(len).unwrap_or(u32::MAX);
    let params = count(ty.params().len());
    if params > limits.type_params {
        return Err(Rejection::Profile(ProfileError::TypeParams {
            index,
            params,
            limit: limits.type_params,
        }));
    }
    let results = count(ty.results().len());
    if results > limits.type_results {
        return Err(Rejection::Profile(ProfileError::TypeResults {
            index,
            results,
            limit: limits.type_results,
        }));
    }
    Ok(())
}

/// Step 2: Wasm validation under the profile's features.
fn check_wasm(module: &[u8]) -> Result<(), Rejection> {
    Validator::new_with_features(crate::profile::FEATURES)
        .validate_all(module)
        .map(drop)
        .map_err(invalid_wasm)
}

fn invalid_wasm(error: wasmparser::BinaryReaderError) -> Rejection {
    // The message can embed module-controlled names, such as a duplicate
    // export's.
    Rejection::InvalidWasm(bounded(&error.to_string()))
}

/// An import of a module.
struct Import<'a> {
    module: &'a str,
    name: &'a str,
    ty: TypeRef,
}

/// What steps 3 and 4 need from a valid module, collected in one parse.
#[derive(Default)]
struct ModuleInfo<'a> {
    /// The type section, one function type per index.
    types: Vec<FuncType>,
    imports: Vec<Import<'a>>,
    /// Tables the module defines.
    tables: Vec<TableType>,
    /// Memories the module defines.
    memories: Vec<MemoryType>,
    exports: Vec<Export<'a>>,
    has_start: bool,
    /// Functions the module imports.
    imported_functions: u32,
    /// The type index of each defined function, from the function section.
    function_types: Vec<u32>,
    /// The most locals a body declares, and the first function that does.
    max_locals: FunctionMax<u64>,
    /// The deepest block nesting of a body, and the first function with it.
    max_depth: FunctionMax<u32>,
    /// The control values of all bodies, as [`Limits::control_values`]
    /// counts them.
    control_values: u64,
}

/// The largest value of a per-function count, and the index of the first
/// function that reaches it.
#[derive(Default)]
struct FunctionMax<T> {
    function: u32,
    value: T,
}

impl<T: PartialOrd> FunctionMax<T> {
    fn record(&mut self, function: u32, value: T) {
        if value > self.value {
            self.function = function;
            self.value = value;
        }
    }
}

impl<'a> ModuleInfo<'a> {
    /// Parses a module the validator accepted and measures its function
    /// bodies. A parse error cannot occur on such a module, but is still
    /// reported as `invalid-wasm`.
    fn parse(module: &'a [u8]) -> Result<Self, Rejection> {
        let mut info = ModuleInfo::default();
        // Decode with the validator's features, so this parse cannot read the
        // module differently from the validator.
        let mut parser = Parser::new(0);
        parser.set_features(crate::profile::FEATURES);
        // The index of the next function body among the defined functions.
        let mut defined = 0usize;
        let mut labels = Vec::new();
        for payload in parser.parse_all(module) {
            match payload.map_err(invalid_wasm)? {
                Payload::TypeSection(reader) => {
                    for ty in reader.into_iter_err_on_gc_types() {
                        info.types.push(ty.map_err(invalid_wasm)?);
                    }
                }
                Payload::ImportSection(reader) => {
                    for import in reader {
                        let import = import.map_err(invalid_wasm)?;
                        if matches!(import.ty, TypeRef::Func(_)) {
                            info.imported_functions = info.imported_functions.saturating_add(1);
                        }
                        info.imports.push(Import {
                            module: import.module,
                            name: import.name,
                            ty: import.ty,
                        });
                    }
                }
                Payload::FunctionSection(reader) => {
                    for ty in reader {
                        info.function_types.push(ty.map_err(invalid_wasm)?);
                    }
                }
                Payload::TableSection(reader) => {
                    for table in reader {
                        info.tables.push(table.map_err(invalid_wasm)?.ty);
                    }
                }
                Payload::MemorySection(reader) => {
                    for memory in reader {
                        info.memories.push(memory.map_err(invalid_wasm)?);
                    }
                }
                Payload::ExportSection(reader) => {
                    for export in reader {
                        info.exports.push(export.map_err(invalid_wasm)?);
                    }
                }
                Payload::StartSection { .. } => info.has_start = true,
                Payload::CodeSectionEntry(body) => {
                    // Defined functions follow the imported ones.
                    let index = u32::try_from(defined)
                        .unwrap_or(u32::MAX)
                        .saturating_add(info.imported_functions);
                    let ty = info
                        .function_types
                        .get(defined)
                        .copied()
                        .unwrap_or(u32::MAX);
                    defined = defined.saturating_add(1);
                    info.max_locals.record(index, declared_locals(&body)?);
                    let control = control_flow(&body, ty, &info.types, &mut labels)?;
                    info.max_depth.record(index, control.depth);
                    info.control_values = info.control_values.saturating_add(control.values);
                }
                _ => {}
            }
        }
        Ok(info)
    }

    /// The function type at a type index.
    fn func_type(&self, index: u32) -> Result<&FuncType, Rejection> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.types.get(index))
            .ok_or_else(|| Rejection::InvalidWasm(format!("unknown type {index}")))
    }
}

/// The locals a function body declares: the sum of its run-length counts.
fn declared_locals(body: &FunctionBody) -> Result<u64, Rejection> {
    let mut locals = 0u64;
    for group in body.get_locals_reader().map_err(invalid_wasm)? {
        let (count, _) = group.map_err(invalid_wasm)?;
        // At most `u32::MAX` groups of at most `u32::MAX`: no overflow.
        locals = locals.saturating_add(u64::from(count));
    }
    Ok(locals)
}

/// What one pass over a body's control flow measures.
struct ControlFlow {
    /// The most `block`, `loop` and `if` instructions open at once, not
    /// counting the body's own block.
    depth: u32,
    /// The values the body's control flow moves, as
    /// [`Limits::control_values`] counts them.
    values: u64,
}

/// Measures a function body of type `ty` in one pass over its operators,
/// with `labels` as the stack of label arities (reused across bodies).
/// `block`, `loop` and `if` push a label, `end` pops one, `else` does
/// neither. The body was validated, so every type and label index is in
/// range; an index that is not counts as 0 rather than panicking.
fn control_flow(
    body: &FunctionBody,
    ty: u32,
    types: &[FuncType],
    labels: &mut Vec<u64>,
) -> Result<ControlFlow, Rejection> {
    let func_type = |index: u32| usize::try_from(index).ok().and_then(|i| types.get(i));
    let len = |types: &[wasmparser::ValType]| u64::try_from(types.len()).unwrap_or(u64::MAX);
    // The parameters and results of a block type.
    let arity = |block: BlockType| match block {
        BlockType::Empty => (0, 0),
        BlockType::Type(_) => (0, 1),
        BlockType::FuncType(index) => {
            func_type(index).map_or((0, 0), |ty| (len(ty.params()), len(ty.results())))
        }
    };
    // The arity of the label `depth` levels out, 0 if there is none.
    let label = |labels: &[u64], depth: u32| {
        usize::try_from(depth)
            .ok()
            .and_then(|depth| labels.len().checked_sub(depth)?.checked_sub(1))
            .and_then(|index| labels.get(index).copied())
            .unwrap_or(0)
    };

    // The blocks open, not counting the body's own label.
    let open = |labels: &[u64]| u32::try_from(labels.len().saturating_sub(1)).unwrap_or(u32::MAX);

    labels.clear();
    // The body's own label: a branch to it carries the function's results.
    labels.push(func_type(ty).map_or(0, |ty| len(ty.results())));
    let mut depth = 0u32;
    let mut values = 0u64;
    let mut operators = body.get_operators_reader().map_err(invalid_wasm)?;
    while !operators.eof() {
        match operators.read().map_err(invalid_wasm)? {
            Operator::Block { blockty } | Operator::If { blockty } => {
                let (params, results) = arity(blockty);
                values = values.saturating_add(params).saturating_add(results);
                labels.push(results);
                depth = depth.max(open(labels));
            }
            Operator::Loop { blockty } => {
                let (params, results) = arity(blockty);
                values = values.saturating_add(params).saturating_add(results);
                labels.push(params);
                depth = depth.max(open(labels));
            }
            Operator::End => {
                labels.pop();
            }
            Operator::Br { relative_depth } | Operator::BrIf { relative_depth } => {
                values = values.saturating_add(label(labels, relative_depth));
            }
            // A branch to the body's own label, the bottom of the stack.
            Operator::Return => {
                values = values.saturating_add(labels.first().copied().unwrap_or(0));
            }
            Operator::BrTable { targets } => {
                for target in targets.targets() {
                    let target = target.map_err(invalid_wasm)?;
                    values = values.saturating_add(label(labels, target));
                }
                values = values.saturating_add(label(labels, targets.default()));
            }
            _ => {}
        }
    }
    Ok(ControlFlow { depth, values })
}

/// Step 3: the Wasm profile (ABI 3.1, 3.2).
fn check_profile(info: &ModuleInfo, limits: &Limits) -> Result<(), Rejection> {
    let profile = |error| Err(Rejection::Profile(error));

    if info.has_start {
        return profile(ProfileError::Start);
    }

    // Tables, imported and defined. Wasm 1.0 gives a module no way to grow a
    // table, so only the initial entries are bounded. Step 2 already rejects
    // a second table; the count check costs nothing and holds if the
    // features change.
    let imported_tables = info.imports.iter().filter_map(|import| match import.ty {
        TypeRef::Table(table) => Some(table),
        _ => None,
    });
    let tables: Vec<TableType> = imported_tables.chain(info.tables.iter().copied()).collect();
    if tables.len() > 1 {
        return profile(ProfileError::TableCount(tables.len()));
    }
    for table in &tables {
        if table.initial > u64::from(limits.table_entries) {
            return profile(ProfileError::TableEntries {
                entries: table.initial,
                limit: limits.table_entries,
            });
        }
    }

    // Exactly one defined memory, with a bounded maximum. Step 2 already
    // rejects a second memory, so only "none defined" can fail here.
    let imported_memories = info
        .imports
        .iter()
        .filter(|import| matches!(import.ty, TypeRef::Memory(_)))
        .count();
    let memory = match info.memories.as_slice() {
        [memory] => memory,
        memories => {
            return profile(ProfileError::MemoryCount {
                defined: memories.len(),
                imported: imported_memories,
            });
        }
    };
    let Some(pages) = memory.maximum else {
        return profile(ProfileError::MemoryMaximumMissing);
    };
    let page_size_log2 = memory.page_size_log2.unwrap_or(DEFAULT_PAGE_SIZE_LOG2);
    // An overflow is larger than any `u32` limit.
    let bytes = 1u64
        .checked_shl(page_size_log2)
        .and_then(|page_size| pages.checked_mul(page_size));
    if !bytes.is_some_and(|bytes| bytes <= u64::from(limits.instance_memory)) {
        return profile(ProfileError::MemoryMaximum {
            pages,
            limit: limits.instance_memory,
        });
    }

    // The defined memory follows the imported ones in the index space. With
    // one memory in all, a memory export always names it; the index check
    // holds if the features change.
    let memory_index = u32::try_from(imported_memories).ok();
    match info
        .exports
        .iter()
        .find(|export| export.name == MEMORY_EXPORT)
    {
        None => profile(ProfileError::MemoryNotExported),
        Some(export) if export.kind != ExternalKind::Memory => {
            profile(ProfileError::MemoryExportKind(export.kind.into()))
        }
        Some(export) if Some(export.index) != memory_index => {
            profile(ProfileError::MemoryNotExported)
        }
        Some(_) => check_compile_bounds(info, limits),
    }
}

/// The part of step 3 that bounds compile cost: functions, locals, block
/// nesting and control values. The type rules are judged before step 2 and
/// re-checked here.
fn check_compile_bounds(info: &ModuleInfo, limits: &Limits) -> Result<(), Rejection> {
    let profile = |error| Err(Rejection::Profile(error));

    // The type rules again, on the validated module. Unreachable while the
    // early check and the validator read the type section alike: kept so the
    // limits hold even if the early check stops without a verdict where the
    // validator goes on.
    check_type_count(u32::try_from(info.types.len()).unwrap_or(u32::MAX), limits)?;
    for (index, ty) in (0u32..).zip(&info.types) {
        check_type_arity(index, ty, limits)?;
    }

    let defined = u64::try_from(info.function_types.len()).unwrap_or(u64::MAX);
    let functions = u64::from(info.imported_functions).saturating_add(defined);
    if functions > u64::from(limits.functions) {
        return profile(ProfileError::Functions {
            functions,
            limit: limits.functions,
        });
    }

    let FunctionMax { function, value } = info.max_locals;
    if value > u64::from(limits.function_locals) {
        return profile(ProfileError::FunctionLocals {
            function,
            locals: value,
            limit: limits.function_locals,
        });
    }

    let FunctionMax { function, value } = info.max_depth;
    if value > limits.block_depth {
        return profile(ProfileError::BlockDepth {
            function,
            depth: value,
            limit: limits.block_depth,
        });
    }

    if info.control_values > u64::from(limits.control_values) {
        return profile(ProfileError::ControlValues {
            values: info.control_values,
            limit: limits.control_values,
        });
    }
    Ok(())
}

/// Step 4: every import is a host function, with its exact type (ABI 3.2).
fn check_imports(info: &ModuleInfo) -> Result<(), Rejection> {
    for import in &info.imports {
        let imports = |error| Err(Rejection::Imports(error));
        let TypeRef::Func(type_index) = import.ty else {
            return imports(ImportError::NotAFunction {
                module: bounded(import.module),
                name: bounded(import.name),
                kind: (&import.ty).into(),
            });
        };
        if import.module != IMPORT_MODULE {
            return imports(ImportError::Module {
                module: bounded(import.module),
                name: bounded(import.name),
            });
        }
        let Some(function) = host_function(import.name) else {
            return imports(ImportError::UnknownFunction(bounded(import.name)));
        };
        let found = info.func_type(type_index)?;
        let params: Vec<wasmparser::ValType> = function
            .wasm_params()
            .into_iter()
            .map(wasm_val_type)
            .collect();
        let results: Vec<wasmparser::ValType> = function
            .result
            .wasm()
            .into_iter()
            .map(wasm_val_type)
            .collect();
        if found.params() != params.as_slice() || found.results() != results.as_slice() {
            // The name is a host function's, so already short; the import's
            // type can have up to 1,000 parameters.
            return imports(ImportError::Type {
                name: import.name.to_string(),
                expected: signature(&params, &results),
                found: bounded(&signature(found.params(), found.results())),
            });
        }
    }
    Ok(())
}

fn wasm_val_type(ty: stacks_abi::host::ValType) -> wasmparser::ValType {
    match ty {
        stacks_abi::host::ValType::I32 => wasmparser::ValType::I32,
        stacks_abi::host::ValType::I64 => wasmparser::ValType::I64,
    }
}

/// A function type in the text format, such as `(param i32 i32) (result i32)`.
fn signature(params: &[wasmparser::ValType], results: &[wasmparser::ValType]) -> String {
    let list = |keyword: &str, types: &[wasmparser::ValType]| {
        let types: Vec<String> = types.iter().map(ToString::to_string).collect();
        format!("({keyword} {})", types.join(" "))
    };
    match (params.is_empty(), results.is_empty()) {
        (true, true) => "(func)".to_string(),
        (false, true) => list("param", params),
        (true, false) => list("result", results),
        (false, false) => format!("{} {}", list("param", params), list("result", results)),
    }
}
