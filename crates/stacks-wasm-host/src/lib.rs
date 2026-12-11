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

//! The runtime for Wasm contracts under the Stacks chain ABI.
//!
//! This crate is the host side of the chain ABI: it validates contract modules
//! at deploy and runs them on a pinned Wasm engine. The definition side (the
//! limits, codecs, status codes and the host-interface table) lives in
//! `stacks-abi`; this crate executes against it. It has no node dependency and
//! builds for the browser with the `wasm-web` feature.
//!
//! Section numbers in this crate's documentation ("ABI 3.1") refer to the
//! chain ABI specification.
//!
//! - [`profile`]: the Wasm profile, as the validator's feature set (ABI 3.1).
//! - [`engine`]: the Wasm engine (wasmi) behind a small trait, with every
//!   option set explicitly (ABI 3.2).
//! - [`deploy`]: deploy validation, steps 1–4 of the pipeline (ABI 3.1, 3.2,
//!   3.5).

pub mod deploy;
pub mod engine;
pub mod profile;
