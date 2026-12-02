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

use std::collections::HashSet;

use stacks_common::util::hash::Sha256Sum;
#[cfg(target_family = "wasm")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::Charge::*;
use super::{Group, HOST_FUNCTIONS, LEN_NONE, ParamKind, ResultKind, ValType, host_function};
use crate::limits::Limits;

/// Lowercase words of letters and digits joined by one `_` each, starting
/// with a letter.
fn is_name(name: &str) -> bool {
    let is_word = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    name.starts_with(|c: char| c.is_ascii_lowercase()) && name.split('_').all(is_word)
}

/// Every host function's Wasm type is within the arity limits of
/// `Limits::V1`, so deploy never rejects a module for importing one.
#[test]
fn wasm_types_fit_the_arity_limits() {
    let limits = Limits::V1;
    for function in HOST_FUNCTIONS {
        let params = function.wasm_params().len();
        let results = usize::from(function.result.wasm().is_some());
        assert!(
            u32::try_from(params).is_ok_and(|params| params <= limits.type_params),
            "{}",
            function.name
        );
        assert!(
            u32::try_from(results).is_ok_and(|results| results <= limits.type_results),
            "{}",
            function.name
        );
    }
}

/// The 66 functions of ABI 6.2, group by group, each with its own name.
#[test]
fn table_has_every_function() {
    let groups = [
        (Group::Boundary, 4),
        (Group::Context, 12),
        (Group::BlockData, 13),
        (Group::Storage, 4),
        (Group::Assets, 15),
        (Group::Frames, 2),
        (Group::Calls, 4),
        (Group::Events, 2),
        (Group::Crypto, 10),
    ];
    let expected = groups
        .iter()
        .flat_map(|(group, count)| std::iter::repeat_n(*group, *count));
    assert!(HOST_FUNCTIONS.iter().map(|f| f.group).eq(expected));
    assert_eq!(HOST_FUNCTIONS.len(), 66);

    let mut names = HashSet::new();
    for function in &HOST_FUNCTIONS {
        assert!(is_name(function.name), "{}", function.name);
        assert!(names.insert(function.name), "{}", function.name);
        assert_eq!(host_function(function.name), Some(function));
    }
    assert_eq!(host_function("kv_put"), None);
}

/// The kinds of ABI 6.1 expand to its Wasm types, and its example has the
/// type it gives.
#[test]
fn wasm_types_follow_the_conventions() {
    use ValType::{I32, I64};
    assert_eq!(ParamKind::I32.wasm(), [I32]);
    assert_eq!(ParamKind::U128.wasm(), [I64, I64]);
    assert_eq!(ParamKind::Principal.wasm(), [I32, I32]);
    assert_eq!(ParamKind::Bytes.wasm(), [I32, I32]);
    assert_eq!(ParamKind::FixedBytes(32).wasm(), [I32]);
    assert_eq!(ParamKind::Out(16).wasm(), [I32]);
    assert_eq!(ParamKind::Buf.wasm(), [I32, I32]);

    assert_eq!(ResultKind::None.wasm(), None);
    for result in [
        ResultKind::I32,
        ResultKind::Len,
        ResultKind::LenOrNone,
        ResultKind::Status(&[1]),
        ResultKind::Bool,
    ] {
        assert_eq!(result.wasm(), Some(I32));
    }

    // `(param i64 i64 i32 i32) (result i32)`
    let stx_burn = host_function("stx_burn").unwrap();
    assert_eq!(stx_burn.wasm_params(), [I64, I64, I32, I32]);
    assert_eq!(stx_burn.result.wasm(), Some(I32));

    let call = host_function("call").unwrap();
    assert_eq!(call.wasm_params(), [I32; 10]);
    assert_eq!(call.result, ResultKind::Len);
    assert_eq!(host_function("abort").unwrap().result.wasm(), None);
}

/// "None" is distinct from every negated length (ABI 6.1): no value a `len`
/// function writes is `2^31` bytes long.
#[test]
fn len_none_is_no_negated_length() {
    assert_eq!(i64::from(LEN_NONE), -(1 << 31));
    assert_eq!(LEN_NONE.checked_neg(), None);
}

/// The functions with a "none" result are those ABI 6.2 gives one, and each
/// writes a `buf`, as every `len` function does.
#[test]
fn len_functions_write_a_buf() {
    let mut with_none = Vec::new();
    for function in HOST_FUNCTIONS {
        let is_len = matches!(function.result, ResultKind::Len | ResultKind::LenOrNone);
        let has_buf = function.params.iter().any(|p| p.kind == ParamKind::Buf);
        assert_eq!(is_len, has_buf, "{}", function.name);
        if function.result == ResultKind::LenOrNone {
            with_none.push(function.name);
        }
    }
    assert_eq!(
        with_none,
        [
            "sponsor",
            "tenure_miner_address",
            "burn_block_pox_addr",
            "kv_get",
            "nft_owner",
        ]
    );
}

/// Parameters have their own valid names and sizes, and status codes
/// increase from 1.
#[test]
fn signatures_are_well_formed() {
    for function in &HOST_FUNCTIONS {
        let name = function.name;
        let mut names = HashSet::new();
        for param in function.params {
            assert!(is_name(param.name), "{name}");
            assert!(names.insert(param.name), "{name}");
            if let ParamKind::FixedBytes(size) | ParamKind::Out(size) = param.kind {
                assert!(size > 0, "{name}");
            }
        }
        if let ResultKind::Status(codes) = function.result {
            assert!(codes.first().is_some_and(|code| *code > 0), "{name}");
            assert!(codes.is_sorted_by(|a, b| a < b), "{name}");
        }
    }
}

/// Closing a frame is charged per entry it holds, whichever function closes
/// it: `frame_close` its own frame, `call` the callee's.
#[test]
fn closing_a_frame_is_charged_per_entry() {
    for function in &HOST_FUNCTIONS {
        let closes = matches!(function.name, "frame_close" | "call");
        assert_eq!(
            function.charges.contains(&FrameEntries),
            closes,
            "{}",
            function.name
        );
    }
}

/// Every charge formula keeps the rules of [`super::Charge`].
#[test]
fn charges_are_well_formed() {
    for function in &HOST_FUNCTIONS {
        let name = function.name;
        let charges = function.charges;
        let kind = |param: &str| function.param(param).map(|param| param.kind);

        assert_eq!(charges.first(), Some(&Base), "{name}");
        let reads = charges.iter().any(|c| matches!(c, Read(_)));
        let writes = charges.iter().any(|c| matches!(c, Write(_)));
        let mut terms = HashSet::new();
        for charge in charges {
            // A storage access has one term; no other term repeats.
            let term = match *charge {
                Read(_) => Read(0),
                Write(_) => Write(0),
                other => other,
            };
            assert!(terms.insert(term), "{name}");
            let valid = match *charge {
                Base => true,
                Input(param) => {
                    matches!(kind(param), Some(ParamKind::Bytes | ParamKind::Principal))
                }
                Output(param) => matches!(kind(param), Some(ParamKind::Buf | ParamKind::I32)),
                Read(count) | Write(count) => count > 0,
                ReadBytes(param) => reads && kind(param) == Some(ParamKind::Buf),
                WrittenBytes(param) => writes && kind(param) == Some(ParamKind::Bytes),
                // The two functions that close a frame.
                FrameEntries => matches!(name, "frame_close" | "call"),
            };
            assert!(valid, "{name}: {charge:?}");
        }

        // Every input and output of variable length is charged per byte.
        for param in function.params {
            let term = match param.kind {
                ParamKind::Bytes | ParamKind::Principal => Input(param.name),
                ParamKind::Buf => Output(param.name),
                _ => continue,
            };
            assert!(charges.contains(&term), "{name}: {}", param.name);
        }
    }
}

/// Storage is charged per byte read and per byte written at separate
/// prices.
#[test]
fn storage_charges_separate_reads_and_writes() {
    let charges = |name: &str| host_function(name).unwrap().charges;

    let get = charges("kv_get");
    assert!(get.contains(&ReadBytes("out")));
    assert!(!get.contains(&WrittenBytes("out")));

    let set = charges("kv_set");
    assert!(set.contains(&WrittenBytes("value")));
    assert!(!set.contains(&ReadBytes("value")));
    assert!(!set.iter().any(|c| matches!(c, Read(_))));

    // A storage key or an NFT identifier is charged only as input (ABI 8.1,
    // 9.2).
    for function in &HOST_FUNCTIONS {
        let per_byte = |c: &_| matches!(c, ReadBytes("key" | "id") | WrittenBytes("key" | "id"));
        assert!(!function.charges.iter().any(per_byte), "{}", function.name);
    }
}

/// The table is pinned, so that no change to it goes unnoticed. Once the ABI
/// version is frozen, its functions, signatures, and status codes never change
/// and a new function arrives in a new version (ABI 11). The prices its
/// charge formulas use belong to the fuel schedule, which may change only at
/// an epoch (ABI 9.2). From then on, a change to the table is a consensus
/// change: update the digest only for a change meant to be one. The digest is
/// over the table's derived `Debug` rendering, so a renamed Rust identifier or
/// a toolchain change in that format also trips it without being an ABI
/// change; then just update the digest.
#[test]
fn table_is_pinned() {
    let digest = Sha256Sum::from_data(format!("{HOST_FUNCTIONS:?}").as_bytes());
    assert_eq!(
        digest.to_hex(),
        "260f184a90d51706397efd67c053bcbeb925921feaad759e5b29256f6e8073b3",
        "HOST_FUNCTIONS changed: once the ABI version is frozen, this is a \
         consensus change; read the comment on `table_is_pinned` before \
         updating the digest"
    );
}
