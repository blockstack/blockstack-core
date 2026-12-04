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

//! From Epoch 4.2, `get-bitcoin-tx-output?` returns `(err u1)` for a
//! transaction that has no inputs, or that is 64 bytes long without its witness
//! data. Earlier epochs keep their outcomes, and other transactions parse as
//! before.

use clarity::types::StacksEpochId;
use clarity::vm::{ClarityVersion, Value};

use crate::chainstate::tests::consensus::contract_call_consensus_unit_test;

/// SegWit marker and flag followed by an empty input list and one output of
/// 1000 sats.
const ZERO_INPUT_SEGWIT_TX: &str = concat!(
    "0x",
    "01000000",                                     // version
    "0001",                                         // marker+flag
    "00",                                           // n_in
    "01",                                           // n_out
    "e803000000000000",                             // amount = 1000
    "16",                                           // script len = 22
    "0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // P2WPKH
    "00000000",                                     // locktime
);

/// 1-input, 1-output non-segwit tx of 1000 sats that is 64 bytes long.
const NON_WITNESS_64_BYTE_TX: &str = concat!(
    "0x",
    "01000000",                                                         // version
    "01",                                                               // n_in
    "0000000000000000000000000000000000000000000000000000000000000000", // prev txid
    "00000000",                                                         // prev vout
    "00",                                                               // scriptSig len
    "ffffffff",                                                         // sequence
    "01",                                                               // n_out
    "e803000000000000",                                                 // amount = 1000
    "04",                                                               // script len = 4
    "51515151",                                                         // script
    "00000000",                                                         // locktime
);

/// Same as [`NON_WITNESS_64_BYTE_TX`] with a 1-item witness, so only the
/// serialization without witness data is 64 bytes long.
const WITNESS_64_BYTE_TX: &str = concat!(
    "0x",
    "01000000",                                                         // version
    "0001",                                                             // marker+flag
    "01",                                                               // n_in
    "0000000000000000000000000000000000000000000000000000000000000000", // prev txid
    "00000000",                                                         // prev vout
    "00",                                                               // scriptSig len
    "ffffffff",                                                         // sequence
    "01",                                                               // n_out
    "e803000000000000",                                                 // amount = 1000
    "04",                                                               // script len = 4
    "51515151",                                                         // script
    "01",                                                               // 1 witness item
    "02",                                                               // 2-byte witness
    "abcd",                                                             // witness
    "00000000",                                                         // locktime
);

/// The Bitcoin genesis block coinbase tx (one P2PK output of 50 BTC).
const GENESIS_COINBASE_TX: &str = concat!(
    "0x",
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff",
    "001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e",
    "6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104",
    "678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51e",
    "c112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000",
);

/// A contract stored at 4.0 (Clarity 6) and at 4.1 (Clarity 7), called on both
/// sides of the 4.2 boundary. Each field of the result is the response of
/// `get-bitcoin-tx-output?` for output 0 of one transaction.
#[test]
fn test_epoch42_get_bitcoin_tx_output_tx_structure() {
    let contract_code = format!(
        "
        (define-public (parse-all)
          (ok {{
            zero-inputs: (get-bitcoin-tx-output? {ZERO_INPUT_SEGWIT_TX} u0),
            non-witness-64-bytes: (get-bitcoin-tx-output? {NON_WITNESS_64_BYTE_TX} u0),
            witness-64-bytes: (get-bitcoin-tx-output? {WITNESS_64_BYTE_TX} u0),
            genesis-coinbase: (get-bitcoin-tx-output? {GENESIS_COINBASE_TX} u0)
          }}))"
    );
    let report = contract_call_consensus_unit_test!(
        contract_name: "btc-tx-structure",
        contract_code: &contract_code,
        function_name: "parse-all",
        function_args: &[],
        deploy_epochs: &[StacksEpochId::Epoch40, StacksEpochId::Epoch41],
        call_epochs: &[StacksEpochId::Epoch41, StacksEpochId::Epoch42],
        clarity_versions: &[ClarityVersion::Clarity6, ClarityVersion::Clarity7],
    );
    assert!(report.all_blocks_accepted());

    // Clarity 6 at 4.0; 4.1 deploys always use Clarity 7.
    let deploys = report.contract_deploys();
    assert_eq!(deploys.len(), 2);
    for deploy in deploys {
        assert!(deploy.executed(), "{deploy:?}");
    }

    let calls = report.contract_calls();
    assert_eq!(calls.len(), 4);
    for call in calls {
        assert!(call.committed(), "{call:?}");
        let result = call
            .return_value()
            .clone()
            .expect_result_ok()
            .unwrap()
            .expect_tuple()
            .unwrap();
        // `(ok amount)` when the transaction parses, `(err code)` otherwise.
        let outcome = |name: &str| match result.get(name).unwrap().clone().expect_result() {
            Ok(Ok(output)) => {
                let amount = output.expect_tuple().unwrap().get_owned("amount").unwrap();
                Value::okay(amount).unwrap()
            }
            Ok(Err(code)) => Value::error(code).unwrap(),
            Err(e) => panic!("{name} is not a response: {e:?}"),
        };

        let expected = match call.block_epoch() {
            StacksEpochId::Epoch41 => Value::okay(Value::UInt(1000)).unwrap(),
            StacksEpochId::Epoch42 => Value::err_uint(1),
            other => panic!("unexpected call epoch {other}"),
        };
        for name in ["zero-inputs", "non-witness-64-bytes", "witness-64-bytes"] {
            assert_eq!(outcome(name), expected, "{name}: {call:?}");
        }
        assert_eq!(
            outcome("genesis-coinbase"),
            Value::okay(Value::UInt(5_000_000_000)).unwrap(),
            "{call:?}"
        );
    }
}
