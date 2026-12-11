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

use stacks_abi::limits::Limits;
#[cfg(target_family = "wasm")]
use wasm_bindgen_test::wasm_bindgen_test as test;
use wasmparser::{Validator, WasmFeatures};

use super::{Engine, WasmiEngine};
use crate::{deploy, profile};

/// The memory deploy requires: a maximum, exported as `memory`.
const MEMORY: &str = r#"(memory (export "memory") 1 1)"#;

/// Assembles a module from the text format.
fn wasm(text: &str) -> Vec<u8> {
    wat::parse_str(text).unwrap_or_else(|e| panic!("bad test module: {e}\n{text}"))
}

/// Whether deploy validation's feature set accepts `bytes`.
fn profile_accepts(bytes: &[u8]) -> bool {
    Validator::new_with_features(profile::FEATURES)
        .validate_all(bytes)
        .is_ok()
}

/// The configuration of the engine a compiled module runs on, as wasmi
/// prints it.
fn config_debug() -> String {
    let module = WasmiEngine::new().compile(&wasm("(module)")).unwrap();
    let config = format!("{:?}", module.engine().config());
    assert_eq!(config, format!("{:?}", WasmiEngine::new().config));
    config
}

#[test]
fn config_features_are_the_profile() {
    let config = config_debug();
    let features = format!("features: {:?},", profile::FEATURES);
    assert!(config.contains(&features), "{config}");
}

#[test]
fn config_fuel_and_compilation_mode() {
    let config = config_debug();
    assert!(config.contains("consume_fuel: true,"), "{config}");
    assert!(config.contains("compilation_mode: Eager,"), "{config}");
}

#[test]
fn config_stack() {
    let config = config_debug();
    let stack = "stack: StackConfig { \
                 max_recursion_depth: 524288, \
                 min_stack_height: 4096, \
                 max_stack_height: 8388608, \
                 max_cached_stacks: 0 }";
    assert!(config.contains(stack), "{config}");
}

#[test]
fn config_start_and_custom_sections() {
    let config = config_debug();
    assert!(config.contains("allow_start_fn: false,"), "{config}");
    assert!(config.contains("ignore_custom_sections: true,"), "{config}");
}

#[test]
fn config_limits_and_costs() {
    let config = config_debug();
    let limits = "limits: EnforcedLimits { max_globals: None, max_functions: None, \
                  max_tables: None, max_element_segments: None, max_memories: None, \
                  max_data_segments: None, max_params: None, max_results: None, \
                  min_avg_bytes_per_function: None }";
    assert!(config.contains(limits), "{config}");
    let fuel_costs = "fuel_costs: FuelCostsProvider { bytes_copied_per_fuel: 64, \
                      fuel_per_bytes_translated: 7, fuel_per_bytes_validated: 2 }";
    assert!(config.contains(fuel_costs), "{config}");
    // A table, not wasmi's `Default` strategy.
    assert!(
        config.contains("operator_cost: Table(OperatorCost { unreachable: 0, nop: 0,"),
        "{config}"
    );
    assert!(config.contains(" i32_add: 1,"), "{config}");
}

#[test]
fn each_module_gets_its_own_engine() {
    let engine = WasmiEngine::new();
    let bytes = wasm("(module)");
    let a = engine.compile(&bytes).unwrap();
    let b = engine.compile(&bytes).unwrap();
    assert!(!wasmi::Engine::same(a.engine(), b.engine()));
    // Clones share the module, and so the engine.
    assert!(wasmi::Engine::same(a.engine(), a.clone().engine()));
}

/// The compiled module owns its engine: it stays usable, instantiation and
/// calls included, after the `WasmiEngine` that compiled it is gone.
#[test]
fn module_outlives_the_host_engine() {
    let module = WasmiEngine::new()
        .compile(&wasm(
            r#"(module (func (export "answer") (result i32) i32.const 42))"#,
        ))
        .unwrap();
    assert_eq!(module.exports().count(), 1);
    let mut store = wasmi::Store::new(module.engine(), ());
    store.set_fuel(1_000).unwrap();
    let instance = wasmi::Linker::new(module.engine())
        .instantiate_and_start(&mut store, &module)
        .unwrap();
    let answer = instance
        .get_typed_func::<(), i32>(&store, "answer")
        .unwrap();
    assert_eq!(answer.call(&mut store, ()).unwrap(), 42);
}

/// Dropping a compiled module frees its engine, and with it the compiled code,
/// function types and translation buffers wasmi keeps per engine. A store
/// keeps the engine alive until it is dropped too.
#[test]
fn dropping_the_module_frees_its_engine() {
    let module = WasmiEngine::new()
        .compile(&wasm("(module (func) (func) (func))"))
        .unwrap();
    let weak = module.engine().weak();
    let store = wasmi::Store::new(module.engine(), ());
    drop(module);
    assert!(weak.upgrade().is_some());
    drop(store);
    assert!(weak.upgrade().is_none());
}

#[test]
fn compiles_a_minimal_module() {
    let engine = WasmiEngine::new();
    assert!(engine.compile(&wasm("(module)")).is_ok());
    let module = wasm(
        r#"(module
             (memory (export "memory") 1)
             (func (export "f") (param i32) (result i32) local.get 0))"#,
    );
    assert!(engine.compile(&module).is_ok());
}

/// A saturating truncation in unreachable code, so no float operand is
/// needed: only the saturating float-to-int proposal decides it.
const SATURATING_TRUNCATION: &str = "(module (func unreachable i32.trunc_sat_f32_s drop))";

#[test]
fn saturating_truncation_case_depends_only_on_its_proposal() {
    let module = wasm(SATURATING_TRUNCATION);
    let with_proposal = profile::FEATURES.union(WasmFeatures::SATURATING_FLOAT_TO_INT);
    assert!(
        Validator::new_with_features(with_proposal)
            .validate_all(&module)
            .is_ok()
    );
    assert!(!profile_accepts(&module));
}

#[test]
fn rejects_what_the_profile_rejects() {
    let engine = WasmiEngine::new();
    let cases = [
        ("float operator", "(module (func (drop (f32.const 1))))"),
        ("float type", "(module (func (param f64)))"),
        (
            "reference types",
            "(module (table 1 externref) (func (drop (table.get 0 (i32.const 0)))))",
        ),
        ("tail call", "(module (func return_call 0))"),
        ("two memories", "(module (memory 1) (memory 1))"),
        ("saturating truncation", SATURATING_TRUNCATION),
        (
            "extended const",
            "(module (global i32 (i32.add (i32.const 1) (i32.const 2))))",
        ),
    ];
    for (name, text) in cases {
        let error = match engine.compile(&wasm(text)) {
            Ok(_) => panic!("{name}: compiled"),
            Err(error) => error,
        };
        assert!(!error.message().is_empty(), "{name}");
        assert_eq!(error.to_string(), error.message(), "{name}");
    }
}

#[test]
fn rejects_a_start_function() {
    let module = wasm("(module (func) (start 0))");
    // Valid under the feature set: the profile check, not validation,
    // rejects `start` at deploy.
    assert!(profile_accepts(&module));
    let error = match WasmiEngine::new().compile(&module) {
        Ok(_) => panic!("compiled a start function"),
        Err(error) => error,
    };
    assert!(error.message().contains("start"), "{error}");
}

/// A wasmi fact, not reachable from a deployed module: wasmi allows 30,000
/// locals in a function, wasmparser 50,000. Deploy rejects far fewer, as
/// `profile`, under [`Limits::function_locals`].
#[test]
fn rejects_too_many_locals() {
    let locals = |n: usize| {
        wasm(&format!(
            "(module {MEMORY} (func (local {})))",
            "i64 ".repeat(n)
        ))
    };
    let module = locals(33_000);
    assert!(profile_accepts(&module));
    assert!(matches!(
        deploy::validate(&module, &Limits::V1),
        Err(deploy::Rejection::Profile(_))
    ));
    let error = match WasmiEngine::new().compile(&module) {
        Ok(_) => panic!("compiled 33,000 locals"),
        Err(error) => error,
    };
    // wasmi 2.0.4 reports its local limit under a parameters message.
    assert!(error.message().contains("too many"), "{error}");
    // Just under wasmi's limit compiles.
    assert!(WasmiEngine::new().compile(&locals(30_000)).is_ok());
}

/// Reason `engine` is reachable from a module deploy accepts: wasmi holds a
/// function's frame size, `2 * locals + max operand height` cells, in a
/// `u16`. With [`Limits::function_locals`] `i64` locals, 63,487 pushes make
/// 65,535 cells and compile; 63,488 do not. The function is about 127 KB,
/// within wasmparser's function-size limit, and costs 1 + 1,024 + 63,488 ABI
/// stack units, within [`Limits::wasm_stack`].
#[test]
fn rejects_a_frame_over_u16_cells() {
    let locals = usize::try_from(Limits::V1.function_locals).unwrap();
    let module = |pushes: usize| {
        wasm(&format!(
            "(module {MEMORY} (func (local {}) {} unreachable))",
            "i64 ".repeat(locals),
            "local.get 0 ".repeat(pushes)
        ))
    };
    let fits = 65_535 - 2 * locals;

    let over = module(fits + 1);
    assert_eq!(deploy::validate(&over, &Limits::V1), Ok(()));
    let error = match WasmiEngine::new().compile(&over) {
        Ok(_) => panic!("compiled a 65,536-cell frame"),
        Err(error) => error,
    };
    assert!(error.message().contains("registers"), "{error}");

    let under = module(fits);
    assert_eq!(deploy::validate(&under, &Limits::V1), Ok(()));
    assert!(WasmiEngine::new().compile(&under).is_ok());
}

/// With floats off, wasmparser 0.228 (and so wasmi) accepts the ten
/// float-consuming conversions in unreachable code, where they never run.
/// Deploy step 2 accepts them too, by design.
#[test]
fn accepts_float_to_int_in_unreachable_code() {
    let engine = WasmiEngine::new();
    for op in [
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
    ] {
        let module = wasm(&format!("(module (func unreachable {op} drop))"));
        assert!(engine.compile(&module).is_ok(), "{op}");
    }
}

#[test]
fn does_not_keep_custom_sections() {
    let mut module = wasm("(module)");
    // A custom section: id 0, size 5, name "n" (length 1), data "abc".
    module.extend_from_slice(&[0, 5, 1, b'n', b'a', b'b', b'c']);
    assert!(profile_accepts(&module));
    let compiled = WasmiEngine::new().compile(&module).unwrap();
    assert_eq!(compiled.custom_sections().count(), 0);
}

/// Modules on both sides of every proposal, with whether the profile accepts
/// them.
const AGREEMENT: &[(&str, &str, bool)] = &[
    ("empty", "(module)", true),
    (
        "mvp",
        r#"(module
             (memory 1)
             (global $g (mut i32) (i32.const 0))
             (func (param i32) (result i32)
               (i32.store (i32.const 0) (local.get 0))
               (i64.load (i32.const 0))
               i32.wrap_i64))"#,
        true,
    ),
    (
        "mutable global export",
        r#"(module (global (export "g") (mut i32) (i32.const 0)))"#,
        true,
    ),
    (
        "mutable global import",
        r#"(module (import "m" "g" (global (mut i64))))"#,
        true,
    ),
    (
        "sign extension",
        "(module (func (param i32) (result i32) (i32.extend8_s (local.get 0))))",
        true,
    ),
    (
        "multi-value result",
        "(module (func (result i32 i64) (i32.const 1) (i64.const 2)))",
        true,
    ),
    (
        "multi-value block params",
        r#"(module (func (result i32)
             (i32.const 1) (i32.const 2)
             (block (param i32 i32) (result i32) i32.add)))"#,
        true,
    ),
    (
        "bulk memory",
        r#"(module
             (memory 1)
             (data $d "abc")
             (func
               (memory.init $d (i32.const 0) (i32.const 0) (i32.const 3))
               (data.drop $d)
               (memory.copy (i32.const 8) (i32.const 0) (i32.const 3))
               (memory.fill (i32.const 0) (i32.const 0) (i32.const 3))))"#,
        true,
    ),
    (
        "one funcref table",
        r#"(module
             (type $t (func))
             (table 2 funcref)
             (elem (i32.const 0) func $f)
             (func $f)
             (func (call_indirect (type $t) (i32.const 0))))"#,
        true,
    ),
    ("float const", "(module (func (drop (f64.const 1))))", false),
    ("float param", "(module (func (param f32)))", false),
    ("float global", "(module (global f32 (f32.const 0)))", false),
    (
        "float load",
        "(module (memory 1) (func (drop (f32.load (i32.const 0)))))",
        false,
    ),
    ("saturating truncation", SATURATING_TRUNCATION, false),
    (
        "saturating truncation i64",
        "(module (func unreachable i64.trunc_sat_f64_u drop))",
        false,
    ),
    ("two memories", "(module (memory 1) (memory 1))", false),
    (
        "externref param",
        "(module (func (param externref)))",
        false,
    ),
    (
        "table.get",
        "(module (table 1 funcref) (func (drop (table.get 0 (i32.const 0)))))",
        false,
    ),
    ("ref.null", "(module (func (drop (ref.null func))))", false),
    (
        "two tables",
        "(module (table 1 funcref) (table 1 funcref))",
        false,
    ),
    ("tail call", "(module (func return_call 0))", false),
    (
        "extended const",
        "(module (global i64 (i64.mul (i64.const 2) (i64.const 3))))",
        false,
    ),
    (
        "custom page size",
        "(module (memory 1 (pagesize 1)))",
        false,
    ),
    (
        "wide arithmetic",
        r#"(module (func (param i64 i64 i64 i64)
             (drop (drop (i64.add128 (local.get 0) (local.get 1) (local.get 2) (local.get 3))))))"#,
        false,
    ),
    (
        "simd",
        "(module (func (drop (v128.const i64x2 0 0))))",
        false,
    ),
    ("memory64", "(module (memory i64 1))", false),
    ("threads", "(module (memory 1 1 shared))", false),
    ("exceptions", "(module (tag))", false),
    ("gc", "(module (type (struct)))", false),
    ("type error", "(module (func (result i32)))", false),
];

#[test]
fn agrees_with_deploy_validation() {
    let engine = WasmiEngine::new();
    for (name, text, accepted) in AGREEMENT {
        let module = wasm(text);
        assert_eq!(profile_accepts(&module), *accepted, "{name}: profile");
        assert_eq!(
            engine.compile(&module).is_ok(),
            *accepted,
            "{name}: engine {:?}",
            engine.compile(&module).err()
        );
    }
}

#[test]
fn agrees_on_malformed_bytes() {
    let engine = WasmiEngine::new();
    let cases: [&[u8]; 4] = [
        b"",
        b"\0asm",
        b"\0asm\x02\0\0\0",
        b"\0asm\x01\0\0\0\x01\x05\x01\x60\x00",
    ];
    for bytes in cases {
        assert!(!profile_accepts(bytes), "{bytes:?}");
        assert!(engine.compile(bytes).is_err(), "{bytes:?}");
    }
}
