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

use stacks_abi::host::{HOST_FUNCTIONS, IMPORT_MODULE, ValType};
use stacks_abi::limits::Limits;
#[cfg(target_family = "wasm")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::*;

/// The memory every otherwise-valid test module defines: one page, at most
/// one page, exported as `memory`.
const MEMORY: &str = r#"(memory (export "memory") 1 1)"#;

fn module(wat: &str) -> Vec<u8> {
    wat::parse_str(wat).unwrap_or_else(|e| panic!("bad test module: {e}\n{wat}"))
}

/// Deploy-validates a module in the text format under `Limits::V1`.
fn deploy(wat: &str) -> Result<(), Rejection> {
    validate(&module(wat), &Limits::V1)
}

/// A module with the standard memory and the given fields.
fn with_memory(fields: &str) -> String {
    format!("(module {MEMORY} {fields})")
}

fn assert_invalid_wasm(wat: &str) {
    let result = deploy(wat);
    assert!(
        matches!(result, Err(Rejection::InvalidWasm(_))),
        "expected invalid-wasm, got {result:?} for {wat}"
    );
}

fn profile(error: ProfileError) -> Result<(), Rejection> {
    Err(Rejection::Profile(error))
}

fn imports(error: ImportError) -> Result<(), Rejection> {
    Err(Rejection::Imports(error))
}

/// The text-format import of a host function with its exact type.
fn host_import(function: &stacks_abi::host::HostFunction) -> String {
    let text = |ty: ValType| match ty {
        ValType::I32 => "i32",
        ValType::I64 => "i64",
    };
    let params: Vec<&str> = function.wasm_params().into_iter().map(text).collect();
    let result = function
        .result
        .wasm()
        .map(|ty| format!("(result {})", text(ty)))
        .unwrap_or_default();
    format!(
        r#"(import "{IMPORT_MODULE}" "{}" (func (param {}) {result}))"#,
        function.name,
        params.join(" ")
    )
}

// Accepted modules.

#[test]
fn accepts_minimal_module() {
    assert_eq!(deploy(&with_memory("")), Ok(()));
}

#[test]
fn accepts_every_host_function() {
    let imports: Vec<String> = HOST_FUNCTIONS.iter().map(host_import).collect();
    // Imports precede definitions in the text format.
    let wat = format!("(module {} {MEMORY})", imports.join("\n"));
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_bulk_memory() {
    let wat = with_memory(
        r#"(data "abc")
           (func
             (memory.init 0 (i32.const 0) (i32.const 0) (i32.const 3))
             (data.drop 0)
             (memory.copy (i32.const 8) (i32.const 0) (i32.const 3))
             (memory.fill (i32.const 16) (i32.const 0) (i32.const 4)))"#,
    );
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_multi_value() {
    let wat = with_memory(
        "(func (result i32 i64) (i32.const 1) (i64.const 2))
         (func (result i32)
           (block (result i32 i64) (call 0))
           (drop))",
    );
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_sign_extension() {
    let wat = with_memory("(func (result i64) (i64.extend32_s (i64.const 255)))");
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_mutable_global() {
    let wat = with_memory(
        r#"(global $g (export "counter") (mut i32) (i32.const 0))
           (func (global.set $g (i32.add (global.get $g) (i32.const 1))))"#,
    );
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_table_at_limit() {
    let wat = with_memory(&format!(
        "(table {} funcref) (func) (elem (i32.const 0) func 0)",
        Limits::V1.table_entries
    ));
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_memory_maximum_at_limit() {
    let pages = Limits::V1.instance_memory / 65536;
    let wat = format!(r#"(module (memory (export "memory") 1 {pages}))"#);
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_same_import_twice() {
    let wat = format!(
        r#"(module
             (import "{IMPORT_MODULE}" "args_size" (func (result i32)))
             (import "{IMPORT_MODULE}" "args_size" (func (result i32)))
             {MEMORY})"#
    );
    assert_eq!(deploy(&wat), Ok(()));
}

#[test]
fn accepts_correctly_typed_import() {
    let wat = format!(
        r#"(module
             (import "{IMPORT_MODULE}" "args_read" (func (param i32 i32 i32)))
             {MEMORY})"#
    );
    assert_eq!(deploy(&wat), Ok(()));
}

// Step 1: size.

/// Limits with the given module size limit.
fn size_limits(module_size: usize) -> Limits {
    Limits {
        module_size: u32::try_from(module_size).unwrap(),
        ..Limits::V1
    }
}

#[test]
fn accepts_module_size_at_limit() {
    let bytes = module(&with_memory(""));
    assert_eq!(validate(&bytes, &size_limits(bytes.len())), Ok(()));
}

#[test]
fn rejects_module_one_byte_over_limit() {
    let bytes = module(&with_memory(""));
    let limits = size_limits(bytes.len() - 1);
    assert_eq!(
        validate(&bytes, &limits),
        Err(Rejection::ModuleSize {
            size: bytes.len(),
            limit: limits.module_size,
        })
    );
}

#[test]
fn checks_size_before_parsing() {
    let garbage = vec![0xff; 101];
    assert_eq!(
        validate(&garbage, &size_limits(100)),
        Err(Rejection::ModuleSize {
            size: 101,
            limit: 100
        })
    );
    // Within the limit, the same bytes fail validation.
    assert!(matches!(
        validate(&garbage, &size_limits(101)),
        Err(Rejection::InvalidWasm(_))
    ));
}

// Step 2: validation.

#[test]
fn rejects_float_operator() {
    for body in [
        "(drop (f32.const 1))",
        "(drop (f64.add (f64.const 1) (f64.const 2)))",
        "(drop (f32.lt (f32.const 1) (f32.const 2)))",
        "(drop (f64.load (i32.const 0)))",
        "(f32.store (i32.const 0) (f32.convert_i32_s (i32.const 1)))",
        "(drop (i32.trunc_f64_s (f64.load (i32.const 0))))",
    ] {
        assert_invalid_wasm(&with_memory(&format!("(func {body})")));
    }
}

/// Every floating-point instruction of the text format, with the immediates
/// it needs.
const FLOAT_OPERATORS: &[&str] = &[
    "f32.load",
    "f64.load",
    "f32.store",
    "f64.store",
    "f32.const 0",
    "f64.const 0",
    "f32.eq",
    "f32.ne",
    "f32.lt",
    "f32.gt",
    "f32.le",
    "f32.ge",
    "f64.eq",
    "f64.ne",
    "f64.lt",
    "f64.gt",
    "f64.le",
    "f64.ge",
    "f32.abs",
    "f32.neg",
    "f32.ceil",
    "f32.floor",
    "f32.trunc",
    "f32.nearest",
    "f32.sqrt",
    "f32.add",
    "f32.sub",
    "f32.mul",
    "f32.div",
    "f32.min",
    "f32.max",
    "f32.copysign",
    "f64.abs",
    "f64.neg",
    "f64.ceil",
    "f64.floor",
    "f64.trunc",
    "f64.nearest",
    "f64.sqrt",
    "f64.add",
    "f64.sub",
    "f64.mul",
    "f64.div",
    "f64.min",
    "f64.max",
    "f64.copysign",
    "i32.trunc_f32_s",
    "i32.trunc_f32_u",
    "i32.trunc_f64_s",
    "i32.trunc_f64_u",
    "i64.trunc_f32_s",
    "i64.trunc_f32_u",
    "i64.trunc_f64_s",
    "i64.trunc_f64_u",
    "f32.convert_i32_s",
    "f32.convert_i32_u",
    "f32.convert_i64_s",
    "f32.convert_i64_u",
    "f32.demote_f64",
    "f64.convert_i32_s",
    "f64.convert_i32_u",
    "f64.convert_i64_s",
    "f64.convert_i64_u",
    "f64.promote_f32",
    "i32.reinterpret_f32",
    "i64.reinterpret_f64",
    "f32.reinterpret_i32",
    "f64.reinterpret_i64",
    "i32.trunc_sat_f32_s",
    "i32.trunc_sat_f32_u",
    "i32.trunc_sat_f64_s",
    "i32.trunc_sat_f64_u",
    "i64.trunc_sat_f32_s",
    "i64.trunc_sat_f32_u",
    "i64.trunc_sat_f64_s",
    "i64.trunc_sat_f64_u",
];

/// The floating-point instructions wasmparser 0.228.0 accepts in
/// unreachable code with floats disabled: they only consume a float, and
/// their validation does not check that floats are enabled.
const UNGUARDED_FLOAT_OPERATORS: &[&str] = &[
    "i32.trunc_f32_s",
    "i32.trunc_f32_u",
    "i32.trunc_f64_s",
    "i32.trunc_f64_u",
    "i64.trunc_f32_s",
    "i64.trunc_f32_u",
    "i64.trunc_f64_s",
    "i64.trunc_f64_u",
    "i32.reinterpret_f32",
    "i64.reinterpret_f64",
];

/// A module with `operator` in unreachable code. The operand stack is
/// polymorphic after `unreachable`, so the body type-checks whatever the
/// operator consumes or produces.
fn dead_code(operator: &str) -> String {
    with_memory(&format!("(func unreachable {operator} drop)"))
}

fn validator_accepts(wat: &str) -> bool {
    Validator::new_with_features(crate::profile::FEATURES)
        .validate_all(&module(wat))
        .is_ok()
}

/// Pins which floating-point instructions step 2 accepts in unreachable
/// code: exactly the unguarded ones, which can never execute there. Every
/// other one is `invalid-wasm`. A wasmparser upgrade that changes this fails
/// here.
#[test]
fn float_operators_in_dead_code() {
    for operator in FLOAT_OPERATORS {
        let result = validate(&module(&dead_code(operator)), &Limits::V1);
        if UNGUARDED_FLOAT_OPERATORS.contains(operator) {
            assert_eq!(result, Ok(()), "{operator}");
        } else {
            assert!(
                matches!(result, Err(Rejection::InvalidWasm(_))),
                "{operator}: {result:?}"
            );
        }
    }
}

#[test]
fn rejects_float_in_constant_expression() {
    assert_invalid_wasm(&with_memory(
        "(global i32 (i32.reinterpret_f32 (f32.const 0)))",
    ));
    assert_invalid_wasm(&with_memory(
        "(data (offset (i32.trunc_f32_s (f32.const 0))) \"a\")",
    ));
}

#[test]
fn rejects_float_in_signature() {
    assert_invalid_wasm(&with_memory("(func (param f64))"));
}

#[test]
fn rejects_float_global() {
    assert_invalid_wasm(&with_memory("(global f32 (f32.const 0))"));
}

#[test]
fn rejects_float_local() {
    assert_invalid_wasm(&with_memory("(func (local f64))"));
}

#[test]
fn rejects_externref() {
    assert_invalid_wasm(&with_memory("(func (param externref))"));
}

#[test]
fn rejects_table_get() {
    assert_invalid_wasm(&with_memory(
        "(table 1 funcref) (func (drop (table.get 0 (i32.const 0))))",
    ));
}

/// A typed `select` belongs to the reference-types proposal, so it is
/// rejected whatever its type, floats included.
#[test]
fn rejects_typed_select() {
    for ty in ["i32", "i64", "f32", "f64"] {
        assert_invalid_wasm(&dead_code(&format!("select (result {ty})")));
    }
}

#[test]
fn rejects_simd() {
    assert_invalid_wasm(&with_memory("(func (drop (v128.const i64x2 0 0)))"));
}

#[test]
fn rejects_shared_memory() {
    assert_invalid_wasm(r#"(module (memory (export "memory") 1 1 shared))"#);
}

#[test]
fn rejects_atomics() {
    assert_invalid_wasm(&with_memory(
        "(func (drop (i32.atomic.load (i32.const 0))))",
    ));
}

#[test]
fn rejects_tail_call() {
    assert_invalid_wasm(&with_memory("(func (return_call 0))"));
}

#[test]
fn rejects_memory64() {
    assert_invalid_wasm(r#"(module (memory (export "memory") i64 1 1))"#);
}

#[test]
fn rejects_exceptions() {
    assert_invalid_wasm(&with_memory("(tag) (func (throw 0))"));
}

#[test]
fn rejects_extended_const() {
    assert_invalid_wasm(&with_memory(
        "(global i32 (i32.add (i32.const 1) (i32.const 2)))",
    ));
}

#[test]
fn rejects_saturating_float_to_int() {
    // In dead code these consume no float an earlier instruction produced,
    // so the validator rejects them only because the saturating
    // float-to-int proposal is disabled.
    for operator in [
        "i32.trunc_sat_f32_s",
        "i32.trunc_sat_f32_u",
        "i32.trunc_sat_f64_s",
        "i32.trunc_sat_f64_u",
        "i64.trunc_sat_f32_s",
        "i64.trunc_sat_f32_u",
        "i64.trunc_sat_f64_s",
        "i64.trunc_sat_f64_u",
    ] {
        let wat = dead_code(operator);
        assert!(!validator_accepts(&wat), "{operator}");
        assert_invalid_wasm(&wat);
    }
}

#[test]
fn rejects_two_memories() {
    assert_invalid_wasm(r#"(module (memory (export "memory") 1 1) (memory 1 1))"#);
}

#[test]
fn rejects_two_tables() {
    assert_invalid_wasm(&with_memory("(table 1 funcref) (table 1 funcref)"));
}

#[test]
fn rejects_imported_and_defined_table() {
    assert_invalid_wasm(&format!(
        r#"(module (import "{IMPORT_MODULE}" "table" (table 1 funcref)) (table 1 funcref) {MEMORY})"#
    ));
}

#[test]
fn rejects_imported_and_defined_memory() {
    assert_invalid_wasm(&format!(
        r#"(module (import "{IMPORT_MODULE}" "memory" (memory 1 1)) {MEMORY})"#
    ));
}

#[test]
fn rejects_garbage() {
    assert!(matches!(
        validate(b"not a wasm module", &Limits::V1),
        Err(Rejection::InvalidWasm(_))
    ));
}

#[test]
fn rejects_empty_input() {
    assert!(matches!(
        validate(&[], &Limits::V1),
        Err(Rejection::InvalidWasm(_))
    ));
}

#[test]
fn rejects_truncated_module() {
    // A prefix that ends on a section boundary is a valid module that lacks
    // the memory or its export; any other prefix is not valid Wasm.
    let bytes = module(&with_memory("(func)"));
    for len in 0..bytes.len() {
        let result = validate(&bytes[..len], &Limits::V1);
        assert!(
            matches!(
                result,
                Err(Rejection::InvalidWasm(_) | Rejection::Profile(_))
            ),
            "prefix of {len} bytes: {result:?}"
        );
    }
}

#[test]
fn rejects_component() {
    assert_invalid_wasm("(component)");
}

#[test]
fn rejects_type_mismatch() {
    assert_invalid_wasm(&with_memory("(func (result i32) (i64.const 0))"));
}

// Step 3: profile.

#[test]
fn rejects_start() {
    assert_eq!(
        deploy(&with_memory("(func) (start 0)")),
        profile(ProfileError::Start)
    );
}

#[test]
fn rejects_table_over_limit() {
    let entries = Limits::V1.table_entries + 1;
    assert_eq!(
        deploy(&with_memory(&format!("(table {entries} funcref)"))),
        profile(ProfileError::TableEntries {
            entries: entries.into(),
            limit: Limits::V1.table_entries,
        })
    );
}

#[test]
fn rejects_imported_table_over_limit() {
    let entries = Limits::V1.table_entries + 1;
    let wat = format!(
        r#"(module (import "{IMPORT_MODULE}" "table" (table {entries} funcref)) {MEMORY})"#
    );
    assert_eq!(
        deploy(&wat),
        profile(ProfileError::TableEntries {
            entries: entries.into(),
            limit: Limits::V1.table_entries,
        })
    );
}

#[test]
fn rejects_no_memory() {
    assert_eq!(
        deploy("(module)"),
        profile(ProfileError::MemoryCount {
            defined: 0,
            imported: 0
        })
    );
}

#[test]
fn rejects_only_imported_memory() {
    let wat = format!(
        r#"(module
             (import "{IMPORT_MODULE}" "memory" (memory 1 1))
             (export "memory" (memory 0)))"#
    );
    assert_eq!(
        deploy(&wat),
        profile(ProfileError::MemoryCount {
            defined: 0,
            imported: 1
        })
    );
}

#[test]
fn rejects_memory_without_maximum() {
    assert_eq!(
        deploy(r#"(module (memory (export "memory") 1))"#),
        profile(ProfileError::MemoryMaximumMissing)
    );
}

#[test]
fn rejects_memory_maximum_over_limit() {
    let pages = Limits::V1.instance_memory / 65536 + 1;
    assert_eq!(
        deploy(&format!(r#"(module (memory (export "memory") 1 {pages}))"#)),
        profile(ProfileError::MemoryMaximum {
            pages: pages.into(),
            limit: Limits::V1.instance_memory,
        })
    );
}

#[test]
fn rejects_largest_memory_maximum() {
    assert_eq!(
        deploy(r#"(module (memory (export "memory") 1 65536))"#),
        profile(ProfileError::MemoryMaximum {
            pages: 65536,
            limit: Limits::V1.instance_memory,
        })
    );
}

#[test]
fn rejects_memory_not_exported() {
    assert_eq!(
        deploy("(module (memory 1 1))"),
        profile(ProfileError::MemoryNotExported)
    );
}

#[test]
fn rejects_memory_exported_under_another_name() {
    assert_eq!(
        deploy(r#"(module (memory (export "mem") 1 1))"#),
        profile(ProfileError::MemoryNotExported)
    );
}

#[test]
fn rejects_memory_export_that_is_a_function() {
    assert_eq!(
        deploy(r#"(module (memory 1 1) (func (export "memory")))"#),
        profile(ProfileError::MemoryExportKind(ExternKind::Func))
    );
}

#[test]
fn rejects_memory_export_that_is_a_global() {
    assert_eq!(
        deploy(r#"(module (memory 1 1) (global (export "memory") i32 (i32.const 0)))"#),
        profile(ProfileError::MemoryExportKind(ExternKind::Global))
    );
}

// Step 3: bounds on compile cost.

fn deploy_with(wat: &str, limits: &Limits) -> Result<(), Rejection> {
    validate(&module(wat), limits)
}

/// `n` copies of `item`, separated by spaces.
fn repeat(item: &str, n: usize) -> String {
    vec![item; n].join(" ")
}

const ARITY_LIMITS: Limits = Limits {
    type_params: 2,
    type_results: 2,
    ..Limits::V1
};

#[test]
fn type_params_at_and_over_limit() {
    let wat = |n| with_memory(&format!("(type (func (param {})))", repeat("i32", n)));
    assert_eq!(deploy_with(&wat(2), &ARITY_LIMITS), Ok(()));
    assert_eq!(
        deploy_with(&wat(3), &ARITY_LIMITS),
        profile(ProfileError::TypeParams {
            index: 0,
            params: 3,
            limit: 2
        })
    );
}

#[test]
fn type_results_at_and_over_limit() {
    let wat = |n| with_memory(&format!("(type (func (result {})))", repeat("i64", n)));
    assert_eq!(deploy_with(&wat(2), &ARITY_LIMITS), Ok(()));
    assert_eq!(
        deploy_with(&wat(3), &ARITY_LIMITS),
        profile(ProfileError::TypeResults {
            index: 0,
            results: 3,
            limit: 2
        })
    );
}

#[test]
fn type_arity_of_block_type() {
    // Type 1 is used only as a block type.
    let wat = |n| {
        let consts = repeat("(i32.const 0)", n);
        with_memory(&format!(
            "(type $f (func)) (type $b (func (result {})))
             (func (type $f) (block (type $b) {consts}) {})",
            repeat("i32", n),
            repeat("drop", n)
        ))
    };
    assert_eq!(deploy_with(&wat(2), &ARITY_LIMITS), Ok(()));
    assert_eq!(
        deploy_with(&wat(3), &ARITY_LIMITS),
        profile(ProfileError::TypeResults {
            index: 1,
            results: 3,
            limit: 2
        })
    );
}

#[test]
fn type_arity_of_block_params() {
    let wat = with_memory(
        "(type $f (func)) (type $b (func (param i32 i32 i32)))
         (func (type $f) (i32.const 0) (i32.const 0) (i32.const 0)
           (block (type $b) drop drop drop))",
    );
    assert_eq!(
        deploy_with(&wat, &ARITY_LIMITS),
        profile(ProfileError::TypeParams {
            index: 1,
            params: 3,
            limit: 2
        })
    );
}

#[test]
fn type_arity_of_import_type() {
    // The import is also not a host function, but the profile comes first.
    let wat = format!(r#"(module (import "env" "f" (func (param i32 i32 i32))) {MEMORY})"#);
    assert_eq!(
        deploy_with(&wat, &ARITY_LIMITS),
        profile(ProfileError::TypeParams {
            index: 0,
            params: 3,
            limit: 2
        })
    );
}

#[test]
fn type_arity_v1() {
    let limit = Limits::V1.type_params;
    let n = usize::try_from(limit).unwrap();
    let params = |n| with_memory(&format!("(type (func (param {})))", repeat("i32", n)));
    let results = |n| with_memory(&format!("(type (func (result {})))", repeat("i32", n)));
    assert_eq!(deploy(&params(n)), Ok(()));
    assert_eq!(deploy(&results(n)), Ok(()));
    assert_eq!(
        deploy(&params(n + 1)),
        profile(ProfileError::TypeParams {
            index: 0,
            params: limit + 1,
            limit
        })
    );
    assert_eq!(
        deploy(&results(n + 1)),
        profile(ProfileError::TypeResults {
            index: 0,
            results: limit + 1,
            limit: Limits::V1.type_results
        })
    );
}

/// A module with one imported host function and `defined` defined ones.
fn functions_module(defined: usize) -> String {
    format!(
        r#"(module (import "{IMPORT_MODULE}" "args_size" (func (result i32))) {MEMORY} {})"#,
        repeat("(func)", defined)
    )
}

#[test]
fn functions_at_and_over_limit() {
    let limits = Limits {
        functions: 3,
        ..Limits::V1
    };
    assert_eq!(deploy_with(&functions_module(2), &limits), Ok(()));
    assert_eq!(
        deploy_with(&functions_module(3), &limits),
        profile(ProfileError::Functions {
            functions: 4,
            limit: 3
        })
    );
}

#[test]
fn functions_v1() {
    let limit = Limits::V1.functions;
    let defined = usize::try_from(limit).unwrap() - 1;
    assert_eq!(deploy(&functions_module(defined)), Ok(()));
    assert_eq!(
        deploy(&functions_module(defined + 1)),
        profile(ProfileError::Functions {
            functions: u64::from(limit) + 1,
            limit
        })
    );
}

const LOCALS_LIMITS: Limits = Limits {
    function_locals: 4,
    ..Limits::V1
};

#[test]
fn function_locals_at_and_over_limit() {
    // Mixed types, in several run-length groups; parameters do not count.
    // Function 0 is the import, so the bodies are functions 1 and 2.
    let wat = |locals: &str| {
        format!(
            r#"(module (import "{IMPORT_MODULE}" "args_size" (func (result i32))) {MEMORY}
                 (func (param i32 i32) (local i32))
                 (func (param i64) {locals}))"#
        )
    };
    assert_eq!(
        deploy_with(&wat("(local i32 i64) (local i32 i32)"), &LOCALS_LIMITS),
        Ok(())
    );
    assert_eq!(
        deploy_with(&wat("(local i32 i64) (local i64 i32 i32)"), &LOCALS_LIMITS),
        profile(ProfileError::FunctionLocals {
            function: 2,
            locals: 5,
            limit: 4
        })
    );
}

#[test]
fn function_locals_reports_first_function_with_most() {
    let wat = with_memory(
        "(func (local i32 i32 i32 i32 i32))
         (func (local i32 i32 i32 i32 i32 i32))
         (func (local i64 i64 i64 i64 i64 i64))",
    );
    assert_eq!(
        deploy_with(&wat, &LOCALS_LIMITS),
        profile(ProfileError::FunctionLocals {
            function: 1,
            locals: 6,
            limit: 4
        })
    );
}

#[test]
fn function_locals_v1() {
    let limit = Limits::V1.function_locals;
    let n = usize::try_from(limit).unwrap();
    let wat = |i32s, i64s| {
        with_memory(&format!(
            "(func (local {}) (local {}))",
            repeat("i32", i32s),
            repeat("i64", i64s)
        ))
    };
    assert_eq!(deploy(&wat(n / 2, n - n / 2)), Ok(()));
    assert_eq!(
        deploy(&wat(n / 2, n - n / 2 + 1)),
        profile(ProfileError::FunctionLocals {
            function: 0,
            locals: u64::from(limit) + 1,
            limit
        })
    );
}

fn depth_limits(block_depth: u32) -> Limits {
    Limits {
        block_depth,
        ..Limits::V1
    }
}

fn block_depth_error(function: u32, depth: u32, limit: u32) -> Result<(), Rejection> {
    profile(ProfileError::BlockDepth {
        function,
        depth,
        limit,
    })
}

#[test]
fn block_depth_counts_open_blocks_only() {
    // No block: depth 0, within a limit of 0. One block: depth 1.
    assert_eq!(
        deploy_with(&with_memory("(func nop)"), &depth_limits(0)),
        Ok(())
    );
    assert_eq!(
        deploy_with(&with_memory("(func (block))"), &depth_limits(0)),
        block_depth_error(0, 1, 0)
    );
    // Blocks in sequence do not add up.
    assert_eq!(
        deploy_with(
            &with_memory("(func (block) (loop) (block) (if (i32.const 0) (then)))"),
            &depth_limits(1)
        ),
        Ok(())
    );
}

#[test]
fn block_depth_at_and_over_limit() {
    // `block`, `loop` and `if` each open a block; `else` does not.
    let at = "(func (block (loop (if (i32.const 0) (then nop) (else nop)))))";
    let over = "(func (block (loop (if (i32.const 0) (then nop) (else (block))))))";
    assert_eq!(deploy_with(&with_memory(at), &depth_limits(3)), Ok(()));
    assert_eq!(
        deploy_with(&with_memory(over), &depth_limits(3)),
        block_depth_error(0, 4, 3)
    );
}

#[test]
fn block_depth_in_unreachable_code() {
    let wat = with_memory("(func unreachable block block block block end end end end)");
    assert_eq!(
        deploy_with(&wat, &depth_limits(3)),
        block_depth_error(0, 4, 3)
    );
}

#[test]
fn block_depth_in_later_function() {
    // Function 0 is the import; function 1 is shallow; function 2 is deep.
    let wat = format!(
        r#"(module (import "{IMPORT_MODULE}" "args_size" (func (result i32))) {MEMORY}
             (func (block (block)))
             (func block block block block end end end end)
             (func block block block block end end end end))"#
    );
    assert_eq!(
        deploy_with(&wat, &depth_limits(3)),
        block_depth_error(2, 4, 3)
    );
}

#[test]
fn block_depth_v1() {
    let limit = Limits::V1.block_depth;
    let n = usize::try_from(limit).unwrap();
    let wat = |n| {
        with_memory(&format!(
            "(func {} {})",
            repeat("block", n),
            repeat("end", n)
        ))
    };
    assert_eq!(deploy(&wat(n)), Ok(()));
    assert_eq!(deploy(&wat(n + 1)), block_depth_error(0, limit + 1, limit));
}

#[test]
fn compile_bounds_after_other_profile_rules() {
    let wat = with_memory("(func (local i32 i32 i32 i32 i32)) (start 0)");
    assert_eq!(
        deploy_with(&wat, &LOCALS_LIMITS),
        profile(ProfileError::Start)
    );
}

#[test]
fn compile_bounds_before_imports() {
    let wat = format!(
        r#"(module (import "env" "f" (func)) {MEMORY} (func (local i32 i32 i32 i32 i32)))"#
    );
    assert_eq!(
        deploy_with(&wat, &LOCALS_LIMITS),
        profile(ProfileError::FunctionLocals {
            function: 1,
            locals: 5,
            limit: 4
        })
    );
}

// Type arity, decided as soon as the type section validates.

fn type_params_error(params: u32) -> Result<(), Rejection> {
    profile(ProfileError::TypeParams {
        index: 0,
        params,
        limit: 2,
    })
}

#[test]
fn type_arity_before_invalid_type_section() {
    // Type 1 has a float, which makes the type section invalid; the arity is
    // judged on the section as the parser reads it, before validation, in
    // either order.
    let wat = with_memory("(type (func (param i32 i32 i32))) (type (func (param f32)))");
    assert_eq!(deploy_with(&wat, &ARITY_LIMITS), type_params_error(3));
    let wat = with_memory("(type (func (param f32))) (type (func (param i32 i32 i32)))");
    assert_eq!(
        deploy_with(&wat, &ARITY_LIMITS),
        profile(ProfileError::TypeParams {
            index: 1,
            params: 3,
            limit: 2
        })
    );
}

#[test]
fn malformed_type_before_type_arity() {
    // A non-function type (GC is off) cannot be read as a function type, so
    // the early check stops there and validation decides.
    let wat = "(module (type (struct)) (type (func (param i32 i32 i32))))";
    assert!(matches!(
        deploy_with(wat, &ARITY_LIMITS),
        Err(Rejection::InvalidWasm(_))
    ));
}

#[test]
fn type_arity_before_malformed_type() {
    let wat = "(module (type (func (param i32 i32 i32))) (type (struct)))";
    assert_eq!(deploy_with(wat, &ARITY_LIMITS), type_params_error(3));
}

/// The header followed by `sections`, each given as its id and contents.
fn raw_module(sections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    for (id, contents) in sections {
        bytes.push(*id);
        bytes.push(u8::try_from(contents.len()).unwrap());
        bytes.extend_from_slice(contents);
    }
    bytes
}

/// A type section of one function type with three `i32` parameters.
const WIDE_TYPE_SECTION: &[u8] = &[0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x00];

#[test]
fn custom_section_does_not_hide_type_section() {
    let bytes = raw_module(&[(0, b"\x01a"), (1, WIDE_TYPE_SECTION)]);
    assert_eq!(validate(&bytes, &ARITY_LIMITS), type_params_error(3));
}

#[test]
fn type_arity_in_truncated_module() {
    // The module ends after the type section's first entry, which is over
    // the limit; the section's declared count is 2.
    let bytes = raw_module(&[(1, &[0x02, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x00])]);
    assert_eq!(validate(&bytes, &ARITY_LIMITS), type_params_error(3));
}

#[test]
fn no_type_section() {
    assert_eq!(deploy_with(&with_memory(""), &ARITY_LIMITS), Ok(()));
}

#[test]
fn type_arity_only_in_second_type_section() {
    // Only the first type section is judged early; the second is invalid.
    let bytes = raw_module(&[(1, &[0x00]), (1, WIDE_TYPE_SECTION)]);
    assert!(matches!(
        validate(&bytes, &ARITY_LIMITS),
        Err(Rejection::InvalidWasm(_))
    ));
}

#[test]
fn type_arity_before_invalid_body() {
    let wat = with_memory("(type (func (param i32 i32 i32))) (func (drop (f32.const 0)))");
    assert_eq!(deploy_with(&wat, &ARITY_LIMITS), type_params_error(3));
}

#[test]
fn type_arity_before_invalid_later_section() {
    let wat =
        with_memory(r#"(type (func (param i32 i32 i32))) (func (export "f")) (func (export "f"))"#);
    assert_eq!(deploy_with(&wat, &ARITY_LIMITS), type_params_error(3));
}

#[test]
fn type_arity_before_start() {
    let wat = with_memory("(type (func (param i32 i32 i32))) (func) (start 0)");
    assert_eq!(deploy_with(&wat, &ARITY_LIMITS), type_params_error(3));
}

#[test]
fn type_arity_v1_before_invalid_body() {
    let wat = with_memory(&format!(
        "(type (func (param {}))) (func (drop (f32.const 0)))",
        repeat("i32", 33)
    ));
    assert_eq!(
        deploy(&wat),
        profile(ProfileError::TypeParams {
            index: 0,
            params: 33,
            limit: 32
        })
    );
}

#[test]
fn rejects_second_type_section() {
    // One empty type section is valid Wasm (the module then fails the
    // profile for lacking a memory); a second is not.
    assert!(matches!(
        validate(&raw_module(&[(1, &[0x00])]), &Limits::V1),
        Err(Rejection::Profile(ProfileError::MemoryCount { .. }))
    ));
    assert!(matches!(
        validate(&raw_module(&[(1, &[0x00]), (1, &[0x00])]), &Limits::V1),
        Err(Rejection::InvalidWasm(_))
    ));
}

// Type count, decided early with the arity.

const TYPE_COUNT_LIMITS: Limits = Limits {
    types: 2,
    ..Limits::V1
};

fn types_error(types: u32, limit: u32) -> Result<(), Rejection> {
    profile(ProfileError::Types { types, limit })
}

#[test]
fn types_at_and_over_limit() {
    let wat = |n| with_memory(&repeat("(type (func (param i32)))", n));
    assert_eq!(deploy_with(&wat(2), &TYPE_COUNT_LIMITS), Ok(()));
    assert_eq!(deploy_with(&wat(3), &TYPE_COUNT_LIMITS), types_error(3, 2));
}

#[test]
fn types_v1() {
    let limit = Limits::V1.types;
    let n = usize::try_from(limit).unwrap();
    let wat = |n| with_memory(&repeat("(type (func))", n));
    assert_eq!(deploy(&wat(n)), Ok(()));
    assert_eq!(deploy(&wat(n + 1)), types_error(limit + 1, limit));
}

#[test]
fn types_before_invalid_body() {
    // The body's type `(func)` is the third type.
    let wat = with_memory(
        "(type (func (param i32))) (type (func (param i64))) (func (drop (f32.const 0)))",
    );
    assert_eq!(deploy_with(&wat, &TYPE_COUNT_LIMITS), types_error(3, 2));
}

#[test]
fn types_before_invalid_type_section() {
    let wat = with_memory("(type (func)) (type (func)) (type (func (param f32)))");
    assert_eq!(deploy_with(&wat, &TYPE_COUNT_LIMITS), types_error(3, 2));
}

#[test]
fn types_by_declared_count() {
    // A 13-byte module whose type section declares 65,536 entries and holds
    // none: judged on the count before any entry is read.
    let bytes = raw_module(&[(1, &[0x80, 0x80, 0x04])]);
    assert_eq!(bytes.len(), 13);
    assert_eq!(validate(&bytes, &Limits::V1), types_error(65_536, 4096));
}

#[test]
fn types_before_type_arity() {
    let limits = Limits {
        type_params: 2,
        ..TYPE_COUNT_LIMITS
    };
    let wat = with_memory("(type (func (param i32 i32 i32))) (type (func)) (type (func))");
    assert_eq!(deploy_with(&wat, &limits), types_error(3, 2));
}

// Control values.

/// Asserts that a module of the standard memory and `fields` has exactly
/// `values` control values: accepted at that limit, rejected one below.
fn assert_control_values(fields: &str, values: u32) {
    let wat = with_memory(fields);
    let limits = |control_values| Limits {
        control_values,
        ..Limits::V1
    };
    assert_eq!(deploy_with(&wat, &limits(values)), Ok(()), "{fields}");
    if let Some(below) = values.checked_sub(1) {
        assert_eq!(
            deploy_with(&wat, &limits(below)),
            profile(ProfileError::ControlValues {
                values: values.into(),
                limit: below,
            }),
            "{fields}"
        );
    }
}

/// `$t` is `[i32 i32] -> [i64]`, `$r2` is `[] -> [i32 i32]` and `$p2` is
/// `[i32 i32] -> []`.
const CONTROL_TYPES: &str = "(type $t (func (param i32 i32) (result i64)))
    (type $r2 (func (result i32 i32)))
    (type $p2 (func (param i32 i32)))";

fn with_control_types(fields: &str) -> String {
    format!("{CONTROL_TYPES} {fields}")
}

#[test]
fn control_values_of_block_types() {
    // An empty block type counts 0, a single value type 1, and a type index
    // its parameters plus results.
    assert_control_values("(func (block))", 0);
    assert_control_values("(func (block (result i32) (i32.const 0)) drop)", 1);
    let two_args = "i32.const 0 i32.const 0";
    assert_control_values(
        &with_control_types(&format!(
            "(func {two_args} block (type $t) drop drop i64.const 0 end drop)"
        )),
        3,
    );
    assert_control_values(
        &with_control_types(&format!(
            "(func {two_args} loop (type $t) drop drop i64.const 0 end drop)"
        )),
        3,
    );
    // `else` adds nothing.
    assert_control_values(
        &with_control_types(&format!(
            "(func {two_args} i32.const 1 if (type $t) drop drop i64.const 0
               else drop drop i64.const 0 end drop)"
        )),
        3,
    );
}

#[test]
fn control_values_of_branches() {
    // To a block: its results. Block 2 + `br` 2.
    assert_control_values(
        &with_control_types("(func block (type $r2) i32.const 0 i32.const 0 br 0 end drop drop)"),
        4,
    );
    // To a loop: its parameters. Loop 2 + `br_if` 2.
    assert_control_values(
        &with_control_types(
            "(func i32.const 0 i32.const 0
               loop (type $p2) i32.const 1 br_if 0 drop drop end)",
        ),
        4,
    );
    // To the body's own label: the function's results.
    assert_control_values(
        "(func (result i32 i32 i32) i32.const 0 i32.const 0 i32.const 0 br 0)",
        3,
    );
    assert_control_values(
        "(func (result i32) block i32.const 7 i32.const 1 br_if 1 drop end i32.const 0)",
        1,
    );
}

#[test]
fn control_values_of_br_table() {
    // Two blocks of 1, then targets 0, 1, 2 and the default 1, each of
    // arity 1.
    assert_control_values(
        "(func (result i32)
           block (result i32) block (result i32)
             i32.const 5 i32.const 0 br_table 0 1 2 1
           end end)",
        6,
    );
}

#[test]
fn control_values_of_nested_labels() {
    // Outer block 1, inner block 2, `br 1` to the outer block 1, `br_if 0`
    // to the inner block 2, `br 2` to the body's label 1.
    assert_control_values(
        &with_control_types(
            "(func (result i32)
               block (result i32)
                 block (type $r2)
                   i32.const 0 i32.const 0 i32.const 1 br_if 0
                   drop drop
                   i32.const 9 i32.const 1 br_if 1 drop
                   i32.const 3 br 2
                 end
                 drop drop i32.const 0
               end)",
        ),
        7,
    );
}

#[test]
fn control_values_in_unreachable_code() {
    // Block 2 + `br` 2: the `br` counts although it can never run.
    assert_control_values(
        &with_control_types("(func block (type $r2) unreachable br 0 end drop drop)"),
        4,
    );
}

#[test]
fn control_values_of_return() {
    // `return` counts as a branch to the body's own label: the function's
    // results.
    assert_control_values("(func (result i32 i32) i32.const 0 i32.const 0 return)", 2);
    // Inside a block it still targets the body's label: block 1 + return 1.
    assert_control_values(
        "(func (result i32) block (result i32) i32.const 0 return end)",
        2,
    );
    // In unreachable code too.
    assert_control_values("(func (result i32 i32 i32) unreachable return)", 3);
    // No results: 0.
    assert_control_values("(func return)", 0);
    // The implicit return at the final `end` counts nothing.
    assert_control_values("(func (result i32 i32) i32.const 0 i32.const 0)", 0);
}

#[test]
fn return_targets_the_body_label() {
    // Block 1 + `return` 2 (the function's results, not the block's).
    assert_control_values(
        "(func (result i32 i32)
           block (result i64) unreachable return end
           drop i32.const 0 i32.const 0)",
        3,
    );
}

#[test]
fn body_label_from_type_index() {
    // Function 1 has type 0 (32 results); the import, function 0, has a
    // later type. A body label taken from the function index would be wrong.
    let wat = format!(
        r#"(module
             (type $w (func (result {})))
             (import "{IMPORT_MODULE}" "args_size" (func (result i32)))
             {MEMORY}
             (func (type $w) unreachable br 0))"#,
        repeat("i32", 32)
    );
    let limits = |control_values| Limits {
        control_values,
        ..Limits::V1
    };
    assert_eq!(deploy_with(&wat, &limits(32)), Ok(()));
    assert_eq!(
        deploy_with(&wat, &limits(31)),
        profile(ProfileError::ControlValues {
            values: 32,
            limit: 31
        })
    );
}

#[test]
fn else_keeps_the_if_label() {
    // `if` 1 + `br 0` in the `else` arm, to the `if`'s label, 1.
    assert_control_values(
        "(func i32.const 0 if (result i32) i32.const 1 else i32.const 2 br 0 end drop)",
        2,
    );
}

#[test]
fn br_table_with_default_only() {
    // Block 1 + the default 1.
    assert_control_values(
        "(func block (result i32) i32.const 1 i32.const 0 br_table 0 end drop)",
        2,
    );
}

#[test]
fn block_depth_before_control_values() {
    let limits = Limits {
        block_depth: 0,
        control_values: 0,
        ..Limits::V1
    };
    assert_eq!(
        deploy_with(
            &with_memory("(func (block (result i32) (i32.const 0)) drop)"),
            &limits
        ),
        block_depth_error(0, 1, 0)
    );
}

#[test]
fn start_before_control_values() {
    let wat = with_memory("(func (block (result i32) (i32.const 0)) drop) (start 0)");
    assert_eq!(
        deploy_with(&wat, &CONTROL_LIMITS_ZERO),
        profile(ProfileError::Start)
    );
}

const CONTROL_LIMITS_ZERO: Limits = Limits {
    control_values: 0,
    ..Limits::V1
};

#[test]
fn control_values_across_functions() {
    assert_control_values(
        "(func block (result i32) i32.const 0 end drop)
         (func block (result i64) i64.const 0 end drop)
         (func block end br 0)",
        2,
    );
}

/// A function returning 32 `i32`s with a `br_table` of `targets` targets
/// plus the default, all to the body's own label: 32 control values each.
fn wide_br_table(targets: usize) -> String {
    with_memory(&format!(
        "(func (result {}) unreachable i32.const 0 br_table {} 0)",
        repeat("i32", 32),
        repeat("0", targets)
    ))
}

#[test]
fn control_values_v1() {
    let limit = Limits::V1.control_values;
    let entries = usize::try_from(limit / 32).unwrap();
    assert_eq!(limit % 32, 0);
    assert_eq!(deploy(&wide_br_table(entries - 1)), Ok(()));
    assert_eq!(
        deploy(&wide_br_table(entries)),
        profile(ProfileError::ControlValues {
            values: u64::from(limit) + 32,
            limit,
        })
    );
}

const CONTROL_LIMITS: Limits = Limits {
    control_values: 1,
    ..Limits::V1
};

#[test]
fn control_values_before_imports() {
    let wat = format!(
        r#"(module (import "env" "f" (func)) {MEMORY}
             (func block (result i32 i32) i32.const 0 i32.const 0 end drop drop))"#
    );
    assert_eq!(
        deploy_with(&wat, &CONTROL_LIMITS),
        profile(ProfileError::ControlValues {
            values: 2,
            limit: 1
        })
    );
}

#[test]
fn validation_before_control_values() {
    let wat = with_memory(
        "(func block (result i32 i32) i32.const 0 i32.const 0 end drop drop)
         (func (drop (f32.const 0)))",
    );
    assert!(matches!(
        deploy_with(&wat, &CONTROL_LIMITS),
        Err(Rejection::InvalidWasm(_))
    ));
}

// The early type check reads the type section as the validator does.

/// Modules that exercise every section and the operators of the profile.
fn corpus() -> Vec<Vec<u8>> {
    let host_imports: Vec<String> = HOST_FUNCTIONS.iter().take(8).map(host_import).collect();
    let mut wats = vec![
        with_memory(""),
        "(module)".to_string(),
        format!("(module {} {MEMORY})", host_imports.join(" ")),
        with_memory(
            r#"(type (func (param i32 i64) (result i64 i32)))
               (global $g (mut i32) (i32.const 0))
               (table 2 funcref)
               (func $a (type 0) local.get 1 local.get 0)
               (func $b (export "b") (param i32) (result i32)
                 (block (result i32)
                   (loop (result i32)
                     (br_if 1 (local.get 0) (local.get 0))
                     (br_table 0 1 (local.get 0) (local.get 0))))
                 (if (result i32) (then (i32.const 1)) (else (i32.const 2)))
                 (call_indirect (param i32) (result i32) (i32.const 0))
                 (global.set $g (i32.extend8_s (i32.const 255)))
                 (memory.fill (i32.const 0) (i32.const 0) (i32.const 1))
                 drop)
               (elem (i32.const 0) $a $b)
               (data (i32.const 0) "hello")
               (data "passive")
               (func (memory.init 1 (i32.const 0) (i32.const 0) (i32.const 1)) (data.drop 1))
               (start $c)
               (func $c)
               (@custom "abi.interface" "x")"#,
        ),
        with_memory("(func (result i32) (i64.const 0))"),
        with_memory("(func unreachable i32.trunc_f32_s drop)"),
        with_memory("(func (local i32 i64 i32) (local.set 2 (i32.const 0)))"),
    ];
    wats.extend(FLOAT_OPERATORS.iter().map(|operator| dead_code(operator)));
    let mut modules: Vec<Vec<u8>> = wats.iter().map(|wat| module(wat)).collect();
    modules.push(Vec::new());
    modules.push(raw_module(&[(1, &[0x00]), (1, &[0x00])]));
    modules.push(module("(component)"));
    modules
}

/// A small deterministic generator (xorshift64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }
}

/// `bytes` with one to three random edits: a changed, inserted or removed
/// byte, or a truncation.
fn mutate(bytes: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    for _ in 0..=rng.below(3) {
        let at = rng.below(bytes.len() + 1);
        let byte = u8::try_from(rng.next() & 0xff).unwrap();
        match rng.below(4) {
            0 if at < bytes.len() => bytes[at] = byte,
            1 => bytes.insert(at, byte),
            2 if at < bytes.len() => {
                bytes.remove(at);
            }
            _ => bytes.truncate(at),
        }
    }
    bytes
}

/// Limits small enough that the corpus's types break them.
const SMALL_TYPE_LIMITS: Limits = Limits {
    types: 3,
    type_params: 2,
    type_results: 2,
    ..Limits::V1
};

/// Over the corpus and mutants of it: the early check never panics and
/// rejects only for the type rules, and on every module the validator
/// accepts it gives the same verdict as the type rules applied to the
/// validated module's types (so the re-check after validation never fires).
#[test]
fn early_type_check_agrees_with_validated_types() {
    let check = |bytes: &[u8]| {
        let early = check_types_early(bytes, &SMALL_TYPE_LIMITS);
        assert!(
            matches!(
                early,
                Ok(())
                    | Err(Rejection::Profile(
                        ProfileError::Types { .. }
                            | ProfileError::TypeParams { .. }
                            | ProfileError::TypeResults { .. }
                    ))
            ),
            "{early:?}"
        );
        if check_wasm(bytes).is_ok() {
            let info = ModuleInfo::parse(bytes).unwrap();
            let after =
                check_type_count(u32::try_from(info.types.len()).unwrap(), &SMALL_TYPE_LIMITS)
                    .and_then(|()| {
                        (0u32..).zip(&info.types).try_for_each(|(index, ty)| {
                            check_type_arity(index, ty, &SMALL_TYPE_LIMITS)
                        })
                    });
            assert_eq!(early, after, "{bytes:02x?}");
            return true;
        }
        false
    };
    let mut rng = Rng(0x5eed_0f57_acc5);
    let mut valid = 0;
    for bytes in corpus() {
        check(&bytes);
        for _ in 0..100 {
            valid += usize::from(check(&mutate(&bytes, &mut rng)));
        }
    }
    assert!(valid > 50, "{valid} valid mutants");
}

// Step 4: imports.

#[test]
fn rejects_wrong_import_module() {
    let wat = format!(r#"(module (import "env" "args_size" (func (result i32))) {MEMORY})"#);
    assert_eq!(
        deploy(&wat),
        imports(ImportError::Module {
            module: "env".into(),
            name: "args_size".into(),
        })
    );
}

#[test]
fn rejects_unknown_function() {
    let wat = format!(r#"(module (import "{IMPORT_MODULE}" "no_such" (func)) {MEMORY})"#);
    assert_eq!(
        deploy(&wat),
        imports(ImportError::UnknownFunction("no_such".into()))
    );
}

/// Deploys a module importing `args_size`, whose type is `[] -> [i32]`, with
/// the given type.
fn import_args_size(ty: &str) -> Result<(), Rejection> {
    deploy(&format!(
        r#"(module (import "{IMPORT_MODULE}" "args_size" (func {ty})) {MEMORY})"#
    ))
}

fn args_size_type(found: &str) -> Result<(), Rejection> {
    imports(ImportError::Type {
        name: "args_size".into(),
        expected: "(result i32)".into(),
        found: found.into(),
    })
}

#[test]
fn rejects_import_with_wrong_result() {
    assert_eq!(
        import_args_size("(result i64)"),
        args_size_type("(result i64)")
    );
    assert_eq!(import_args_size(""), args_size_type("(func)"));
}

#[test]
fn rejects_import_with_extra_param() {
    assert_eq!(
        import_args_size("(param i32) (result i32)"),
        args_size_type("(param i32) (result i32)")
    );
}

#[test]
fn rejects_import_with_wrong_param() {
    let wat = format!(
        r#"(module (import "{IMPORT_MODULE}" "args_read" (func (param i32 i64 i32))) {MEMORY})"#
    );
    assert_eq!(
        deploy(&wat),
        imports(ImportError::Type {
            name: "args_read".into(),
            expected: "(param i32 i32 i32)".into(),
            found: "(param i32 i64 i32)".into(),
        })
    );
}

#[test]
fn rejects_imported_global() {
    let wat = format!(r#"(module (import "{IMPORT_MODULE}" "g" (global i32)) {MEMORY})"#);
    assert_eq!(
        deploy(&wat),
        imports(ImportError::NotAFunction {
            module: IMPORT_MODULE.into(),
            name: "g".into(),
            kind: ExternKind::Global,
        })
    );
}

#[test]
fn rejects_imported_table() {
    let wat = format!(r#"(module (import "{IMPORT_MODULE}" "table" (table 1 funcref)) {MEMORY})"#);
    assert_eq!(
        deploy(&wat),
        imports(ImportError::NotAFunction {
            module: IMPORT_MODULE.into(),
            name: "table".into(),
            kind: ExternKind::Table,
        })
    );
}

#[test]
fn rejects_bad_import_after_good_ones() {
    let wat = format!(
        r#"(module
             (import "{IMPORT_MODULE}" "args_size" (func (result i32)))
             (import "{IMPORT_MODULE}" "no_such" (func))
             {MEMORY})"#
    );
    assert_eq!(
        deploy(&wat),
        imports(ImportError::UnknownFunction("no_such".into()))
    );
}

// Bounded detail.

/// The longest name a module can hold (wasmparser's string limit).
const LONG_NAME_BYTES: usize = 100_000;

/// The rejection's text stays short whatever the module's names.
fn assert_short(rejection: &Rejection) {
    let text = rejection.to_string();
    assert!(text.len() < 1024, "{} bytes", text.len());
}

#[test]
fn bounds_long_import_module_name() {
    let long = "m".repeat(LONG_NAME_BYTES);
    let wat = format!(r#"(module (import "{long}" "args_size" (func (result i32))) {MEMORY})"#);
    let rejection = deploy(&wat).unwrap_err();
    assert_short(&rejection);
    let expected = format!("{}…", "m".repeat(DETAIL_MAX_BYTES));
    assert_eq!(
        rejection,
        Rejection::Imports(ImportError::Module {
            module: expected,
            name: "args_size".into(),
        })
    );
}

#[test]
fn bounds_long_import_field_name() {
    let long = "f".repeat(LONG_NAME_BYTES);
    let wat = format!(r#"(module (import "{IMPORT_MODULE}" "{long}" (func)) {MEMORY})"#);
    let rejection = deploy(&wat).unwrap_err();
    assert_short(&rejection);
    let expected = format!("{}…", "f".repeat(DETAIL_MAX_BYTES));
    assert_eq!(
        rejection,
        Rejection::Imports(ImportError::UnknownFunction(expected))
    );
}

#[test]
fn bounds_long_name_of_non_function_import() {
    let long = "g".repeat(LONG_NAME_BYTES);
    let wat = format!(r#"(module (import "{long}" "{long}" (global i32)) {MEMORY})"#);
    let rejection = deploy(&wat).unwrap_err();
    assert_short(&rejection);
    assert!(matches!(
        rejection,
        Rejection::Imports(ImportError::NotAFunction { .. })
    ));
}

#[test]
fn bounds_long_duplicate_export_name() {
    let long = "e".repeat(LONG_NAME_BYTES);
    let wat = with_memory(&format!(
        r#"(func (export "{long}")) (func (export "{long}"))"#
    ));
    let rejection = deploy(&wat).unwrap_err();
    assert_short(&rejection);
    let Rejection::InvalidWasm(message) = &rejection else {
        panic!("expected invalid-wasm, got {rejection:?}");
    };
    assert!(message.contains("duplicate export"), "{message}");
    assert!(message.ends_with('…'), "{message}");
}

#[test]
fn bounds_long_import_type() {
    // Arity limits high enough for the type to reach step 4.
    let limits = Limits {
        type_params: 1000,
        ..Limits::V1
    };
    let params = "i32 ".repeat(1000);
    let wat = format!(
        r#"(module (import "{IMPORT_MODULE}" "args_size" (func (param {params}) (result i32))) {MEMORY})"#
    );
    let rejection = validate(&module(&wat), &limits).unwrap_err();
    assert_short(&rejection);
    assert!(matches!(
        rejection,
        Rejection::Imports(ImportError::Type { .. })
    ));
}

#[test]
fn bounded_cuts_on_a_character_boundary() {
    // A two-byte character at bytes DETAIL_MAX_BYTES - 1 and DETAIL_MAX_BYTES.
    let text = format!("{}é{}", "a".repeat(DETAIL_MAX_BYTES - 1), "b".repeat(10));
    assert_eq!(
        bounded(&text),
        format!("{}…", "a".repeat(DETAIL_MAX_BYTES - 1))
    );
    // Through a rejection too.
    let wat = format!(r#"(module (import "{text}" "args_size" (func (result i32))) {MEMORY})"#);
    assert!(matches!(
        deploy(&wat),
        Err(Rejection::Imports(ImportError::Module { .. }))
    ));
    // Short and exact-length text is unchanged.
    assert_eq!(bounded("abc"), "abc");
    let exact = "x".repeat(DETAIL_MAX_BYTES);
    assert_eq!(bounded(&exact), exact);
    // Every cut of a string of four-byte characters is valid.
    let wide = "😀".repeat(DETAIL_MAX_BYTES);
    for len in 0..wide.len() {
        let Some(prefix) = wide.get(..len) else {
            continue;
        };
        assert!(bounded(prefix).len() <= DETAIL_MAX_BYTES + '…'.len_utf8());
    }
}

// Ordering.

#[test]
fn profile_before_imports() {
    // The import section precedes the start section in the binary, but the
    // profile is decided first.
    let wat = format!(r#"(module (import "env" "f" (func)) {MEMORY} (start 0))"#);
    assert_eq!(deploy(&wat), profile(ProfileError::Start));
}

#[test]
fn validation_before_profile() {
    assert_invalid_wasm(&with_memory("(func (drop (f32.const 1))) (start 0)"));
}

#[test]
fn reasons() {
    let cases = [
        (
            Rejection::ModuleSize { size: 2, limit: 1 },
            DeployRejection::ModuleSize,
        ),
        (
            Rejection::InvalidWasm(String::new()),
            DeployRejection::InvalidWasm,
        ),
        (
            Rejection::Profile(ProfileError::Start),
            DeployRejection::Profile,
        ),
        (
            Rejection::Imports(ImportError::UnknownFunction(String::new())),
            DeployRejection::Imports,
        ),
    ];
    for (rejection, reason) in cases {
        assert_eq!(rejection.reason(), reason);
        assert!(rejection.to_string().starts_with(reason.get_name_str()));
    }
}
