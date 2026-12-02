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

//! The engine: wasmi behind a small trait, with every option set explicitly.
//!
//! The rest of the host reaches the Wasm engine only through [`Engine`], so
//! replacing or upgrading the engine stays local to this module. At this stage
//! the trait only compiles modules that deploy validation has accepted.
//!
//! [`WasmiEngine`] implements it over a pinned wasmi. Its configuration is
//! consensus: the proposals decide which modules compile, the compilation mode
//! and the operator costs decide how much fuel a call is charged, and the stack
//! limits decide when a call traps. Every option wasmi's `Config` has is
//! therefore set explicitly, so a change of wasmi's defaults cannot change what
//! the chain accepts or charges.
//!
//! Each compiled module gets its own wasmi engine, so that dropping the module
//! frees what wasmi allocated for it (see [`WasmiEngine`]).

use std::error::Error;
use std::fmt;

use stacks_abi::limits::Limits;
use wasmi::{CompilationMode, Config, CustomFuelCosts, EnforcedLimits, OperatorCost};
use wasmparser::WasmFeatures;

use crate::profile::FEATURES;

#[cfg(test)]
mod tests;

/// A Wasm engine, as the host uses it.
///
/// Only the associated types name engine types, so a change of engine stays
/// local to the implementation.
pub trait Engine {
    /// A compiled module. It owns whatever engine state it needs, so dropping
    /// it releases its compiled code; see [`WasmiEngine`].
    type Module;

    /// Translates a module that deploy validation has accepted.
    ///
    /// Only give it such a module. It is not hardened as a validator: on bytes
    /// that are not valid Wasm, such as operators after a function's final
    /// `end`, wasmi 2.0.4 fails a `debug_assert` in its translator in builds
    /// with debug assertions.
    ///
    /// This is not the acceptance rule; deploy validation is, and an error
    /// here is deploy's rejection reason `engine`. The engine and deploy step
    /// 2 share one feature set and nothing more, so they differ both ways:
    ///
    /// - The engine accepts modules that deploy steps 3 and 4 reject, such as
    ///   a memory with no maximum or an import that is not a host function.
    /// - The engine may reject modules steps 1–4 accept, through its own
    ///   translation limits. wasmi 2.0.4 holds a function's frame size in a
    ///   `u16`: the frame is `2 * locals + max operand height` cells (see
    ///   `WASMI_CELLS_PER_UNIT`), and a function needing more than 65,535
    ///   cells fails to translate ("translation requires more registers for a
    ///   function than available"). Under [`Limits::V1`] this is reachable: a
    ///   function with [`Limits::function_locals`] (1,024) `i64` locals and
    ///   63,488 `local.get` pushes needs 65,536 cells. It is about 127 KB,
    ///   within wasmparser's function-size limit, and costs 1 + 1,024 + 63,488
    ///   ABI stack units, within [`Limits::wasm_stack`]; deploy steps 1–4
    ///   accept it. With 63,487 pushes it compiles.
    ///
    /// wasmi 2.0.4 also allows at most 30,000 locals in a function, where
    /// wasmparser allows 50,000; under [`Limits::V1`] step 3 rejects such a
    /// function first, so that limit is not reachable from here.
    fn compile(&self, module: &[u8]) -> Result<Self::Module, EngineError>;
}

/// An error from the engine, carrying the engine's own message.
///
/// The message is diagnostic only: it is not part of consensus, so callers
/// must not branch on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineError {
    message: String,
}

impl EngineError {
    fn new(message: impl fmt::Display) -> Self {
        Self {
            message: message.to_string(),
        }
    }

    /// The engine's message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for EngineError {}

/// The wasm stack of one contract frame, in the ABI's units (ABI 9.3).
///
/// The deploy-time stack pass charges a function frame 1 plus its locals plus
/// its maximum operand-stack height, so a contract frame holds at most this
/// many nested function frames and at most about this many values.
/// `u32` to `usize` is lossless on every target the host builds for.
const ABI_WASM_STACK: usize = Limits::V1.wasm_stack as usize;

/// The most wasmi value-stack cells one ABI stack unit can need.
///
/// wasmi gives a compiled function a frame of `max_offset + locals` cells,
/// where `max_offset` already counts the locals' cells plus the highest the
/// operand stack gets (one cell per operand, since without SIMD every value
/// fits one cell). Locals are thus counted twice, so a frame takes at most
/// `2 * locals + height` cells against the pass's `1 + locals + height`
/// units. A callee's frame starts at its parameters inside the caller's frame,
/// so frames only overlap, never add a gap.
const WASMI_CELLS_PER_UNIT: usize = 2;

/// The factor by which wasmi's stack limits exceed the most the stack pass
/// admits.
///
/// The pass is the rule; these limits are a safety net that a module the pass
/// accepted never reaches. The margin also absorbs what the ABI units do not
/// count: the instructions the pass itself injects, and host-call frames,
/// which take `max(params, results)` cells past the caller's frame.
const STACK_SAFETY_MARGIN: usize = 8;

/// The size of a wasmi value-stack cell in bytes: wasmi's `Cell` is a `u64`.
/// wasmi's stack heights are in bytes and it divides them by this, rounding
/// down.
const WASMI_CELL_BYTES: usize = 8;

/// wasmi's `max_recursion_depth`: the number of Wasm function frames one call
/// into the engine may hold. Each frame costs at least one ABI unit, so the
/// pass admits at most [`ABI_WASM_STACK`] of them.
///
/// 524,288 on every target. Constant arithmetic, so an overflow would be a
/// compile error rather than a wrapped value.
const MAX_RECURSION_DEPTH: usize = ABI_WASM_STACK * STACK_SAFETY_MARGIN;

/// wasmi's maximum value-stack height, in bytes: 8 MiB (1,048,576 cells),
/// against at most 1 MiB that a module the pass accepted can use.
///
/// The value stack grows on demand, so this bounds memory, it does not
/// allocate it.
const MAX_STACK_HEIGHT: usize =
    ABI_WASM_STACK * WASMI_CELLS_PER_UNIT * STACK_SAFETY_MARGIN * WASMI_CELL_BYTES;

/// wasmi's initial value-stack height, in bytes (512 cells), allocated when an
/// execution takes a fresh stack. Kept small; it only affects performance.
const MIN_STACK_HEIGHT: usize = 4 * 1024;

// `Config::set_min_stack_height` panics on a minimum above the maximum.
const _: () = assert!(MIN_STACK_HEIGHT <= MAX_STACK_HEIGHT);

/// How many execution stacks each wasmi engine keeps for reuse: none.
///
/// Every call into wasmi takes a stack from its engine's cache or allocates
/// one ([`MIN_STACK_HEIGHT`] bytes), and on return puts it back if the cache
/// has room. `Stack::reset` only clears the length, so a cached stack keeps
/// its high-water capacity, up to [`MAX_STACK_HEIGHT`] plus the frame list.
/// With one engine per compiled module, a cache would hold that much for as
/// long as the module stays cached in the node; with none, a call's stack is
/// freed when the call returns. Only performance depends on this: the stack
/// limits come from the configuration, not from the capacity, and no fuel is
/// charged for allocating a stack.
const MAX_CACHED_STACKS: usize = 0;

/// The host's engine: a pinned wasmi with every option set explicitly.
///
/// It holds only the configuration. [`Engine::compile`] builds a fresh
/// `wasmi::Engine` for every module, and the compiled `wasmi::Module` holds the
/// only strong reference to it (`wasmi::Module::engine`). Everything the
/// engine keeps for the module is therefore freed when the module and every
/// `Store` and `Linker` built on its engine are dropped (instances live in
/// their store; a resumable call also holds the engine until it is dropped).
/// A shared engine would keep it for good: in wasmi 2.0.4 an engine never
/// frees compiled code (its code map only grows, also for modules rejected
/// partway through translation), keeps every function type it has seen and
/// keeps translation buffers sized by the largest function it has translated,
/// and after 100,000,000 functions in all it panics on every further compile.
///
/// Consequence for running a module: its `Store` and `Linker` must be created
/// on the module's own engine, `module.engine()`; wasmi asserts that the
/// engines match on instantiation.
#[derive(Debug, Clone)]
pub struct WasmiEngine {
    config: Config,
}

impl WasmiEngine {
    /// Creates the engine with the consensus configuration.
    pub fn new() -> Self {
        Self { config: config() }
    }
}

impl Default for WasmiEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine for WasmiEngine {
    /// A wasmi module on its own engine, which `engine()` returns; build the
    /// module's `Store` and `Linker` on that engine.
    type Module = wasmi::Module;

    /// Compiles `module` on a fresh `wasmi::Engine` with the consensus
    /// configuration. Creating an engine costs two small allocations; when
    /// compilation fails, the engine and everything it allocated are dropped
    /// here.
    fn compile(&self, module: &[u8]) -> Result<Self::Module, EngineError> {
        let engine = wasmi::Engine::new(&self.config);
        // The `wat` feature is off, so this never parses the text format.
        wasmi::Module::new(&engine, module).map_err(EngineError::new)
    }
}

/// The consensus configuration of wasmi.
///
/// This calls every setter of wasmi 2.0.4's `Config` that exists under the
/// features this crate enables (`std`, `validate`, `auto-dispatch`); the list
/// is complete for 2.0.4 and must be rechecked on any wasmi upgrade. Three
/// setters do not exist here: `wasm_simd` and `wasm_relaxed_simd` need the
/// `simd` feature, `wasm_memory64` needs `memory64`; with those features off
/// the proposals are off in the default feature set this starts from.
fn config() -> Config {
    let mut config = Config::default();
    config
        // Fuel is how the chain bounds and prices execution.
        .consume_fuel(true)
        // Translate every function at compile time. The lazy modes translate
        // a function on its first call, charge that call for it, and share the
        // result with later calls, so fuel would depend on what the node ran
        // before.
        .compilation_mode(CompilationMode::Eager)
        // Proposals: all from the profile, so the engine validates with the
        // same feature set as deploy step 2 (see `Engine::compile` for how
        // their acceptance still differs).
        .wasm_mutable_global(FEATURES.contains(WasmFeatures::MUTABLE_GLOBAL))
        .wasm_sign_extension(FEATURES.contains(WasmFeatures::SIGN_EXTENSION))
        .wasm_multi_value(FEATURES.contains(WasmFeatures::MULTI_VALUE))
        .wasm_bulk_memory(FEATURES.contains(WasmFeatures::BULK_MEMORY))
        .wasm_saturating_float_to_int(FEATURES.contains(WasmFeatures::SATURATING_FLOAT_TO_INT))
        .wasm_multi_memory(FEATURES.contains(WasmFeatures::MULTI_MEMORY))
        // Also sets `GC_TYPES`, which wasmi ties to reference types.
        .wasm_reference_types(FEATURES.contains(WasmFeatures::REFERENCE_TYPES))
        .wasm_tail_call(FEATURES.contains(WasmFeatures::TAIL_CALL))
        .wasm_extended_const(FEATURES.contains(WasmFeatures::EXTENDED_CONST))
        .wasm_custom_page_sizes(FEATURES.contains(WasmFeatures::CUSTOM_PAGE_SIZES))
        .wasm_wide_arithmetic(FEATURES.contains(WasmFeatures::WIDE_ARITHMETIC))
        .floats(FEATURES.contains(WasmFeatures::FLOATS))
        // Stack limits: a safety net far above what the deploy-time stack pass
        // admits (see the constants). Maximum before minimum: wasmi panics if
        // a minimum exceeds the current maximum or a maximum falls below the
        // current minimum.
        .set_max_recursion_depth(MAX_RECURSION_DEPTH)
        .set_max_stack_height(MAX_STACK_HEIGHT)
        .set_min_stack_height(MIN_STACK_HEIGHT)
        .set_max_cached_stacks(MAX_CACHED_STACKS)
        // The profile rejects a `start` function at deploy. wasmi checks this
        // when it parses the start section, so `compile` rejects one too
        // instead of running it during instantiation.
        .allow_start_fn(false)
        // wasmi then returns from `process_custom_section` without keeping the
        // section; it makes no validator call for it either way. Only
        // wasmparser's parser decodes the section's name (a malformed name is
        // a parse error). The host reads custom sections from the module bytes
        // itself.
        .ignore_custom_sections(true)
        // No parse limits beyond the ABI's own, which deploy validation
        // enforces. `EnforcedLimits::strict()` would add limits the ABI does
        // not have.
        .enforced_limits(EnforcedLimits::default())
        // Placeholder: wasmi 2.0.4's built-in operator costs (1 per operator;
        // 0 for `nop`, `drop`, `block`, `loop`, `unreachable`, `return`,
        // `else` and `end`). The fuel schedule replaces this with its own
        // table.
        .operator_cost(OperatorCost::default())
        // Placeholder until the fuel schedule supplies the dynamic costs:
        // wasmi 2.0.4's defaults, spelled out. (Zeroing a call's
        // non-parameter locals costs one unit per 8 locals, rounded up; wasmi
        // does not make that configurable.)
        .fuel_cost(CustomFuelCosts {
            // `memory.copy`, `memory.fill`, `memory.init`, `memory.grow`,
            // `table.grow`, `table.copy`, `table.fill` and `table.init` add
            // one unit per this many bytes (4 bytes per table element). wasmi
            // charges nothing else by it; calls and returns pay only their
            // operator cost.
            bytes_copied_per_fuel: 64,
            // Charged only when a lazy mode translates or validates a function
            // on its first call, which `Eager` never does.
            fuel_per_bytes_translated: 7,
            fuel_per_bytes_validated: 2,
        });
    config
}
