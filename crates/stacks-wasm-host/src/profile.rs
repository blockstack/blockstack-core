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

//! The Wasm profile (ABI 3.1), as the validator's feature set.

use wasmparser::WasmFeatures;

/// The Wasm proposals a module may use: Wasm 1.0 plus mutable globals,
/// sign-extension operators, multi-value and bulk memory. Every other flag
/// is off, floating point and reference types included.
///
/// Deploy validation and the engine both take their feature set from this
/// one value. They need not accept the same modules: the engine can reject a
/// valid module for its own limits, which deploy reports as reason `engine`.
pub const FEATURES: WasmFeatures = WasmFeatures::MUTABLE_GLOBAL
    .union(WasmFeatures::SIGN_EXTENSION)
    .union(WasmFeatures::MULTI_VALUE)
    .union(WasmFeatures::BULK_MEMORY);
