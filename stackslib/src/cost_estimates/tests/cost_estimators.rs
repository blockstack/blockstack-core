// Copyright (C) 2021-2026 Stacks Open Internet Foundation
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

use std::env;

use clarity::vm::costs::ExecutionCost;
use clarity::vm::types::{PrincipalData, StandardPrincipalData};
use clarity::vm::{ClarityName, ContractName, Value};
use rand::Rng;
use stacks_common::types::chainstate::StacksAddress;
use stacks_common::util::hash::{to_hex, Hash160};

use crate::chainstate::stacks::events::StacksTransactionReceipt;
use crate::chainstate::stacks::{
    CoinbasePayload, StacksTransaction, TokenTransferMemo, TransactionAuth,
    TransactionContractCall, TransactionPayload, TransactionSpendingCondition, TransactionVersion,
};
use crate::core::{StacksEpochId, BLOCK_LIMIT_MAINNET_20};
use crate::cost_estimates::metrics::CostMetric;
use crate::cost_estimates::{CostEstimator, EstimatorError, PessimisticEstimator};

fn instantiate_test_db() -> PessimisticEstimator {
    let mut path = env::temp_dir();
    let random_bytes = rand::thread_rng().gen::<[u8; 32]>();
    path.push(format!("fee_db_{}.sqlite", &to_hex(&random_bytes)[0..8]));

    PessimisticEstimator::open(&path, true).expect("Test failure: could not open fee rate DB")
}

/// This struct implements a simple metric used for unit testing the
/// the fee rate estimator. It always returns a cost of 1, making the
/// fee rate of a transaction always equal to the paid fee.
struct TestCostMetric;

impl CostMetric for TestCostMetric {
    fn from_cost_and_len(
        &self,
        _cost: &ExecutionCost,
        _block_limit: &ExecutionCost,
        _tx_len: u64,
    ) -> u64 {
        1
    }

    fn from_len(&self, _tx_len: u64) -> u64 {
        1
    }

    fn change_per_byte(&self) -> f64 {
        0f64
    }
}

#[test]
fn test_empty_pessimistic_estimator() {
    let estimator = instantiate_test_db();
    assert_eq!(
        estimator
            .estimate_cost(&make_dummy_transfer_payload(), &StacksEpochId::Epoch20)
            .expect_err("Empty pessimistic estimator should error."),
        EstimatorError::NoEstimateAvailable
    );
}

fn make_dummy_coinbase_tx() -> StacksTransactionReceipt {
    StacksTransactionReceipt::from_coinbase(StacksTransaction::new(
        TransactionVersion::Mainnet,
        TransactionAuth::Standard(TransactionSpendingCondition::new_initial_sighash()),
        TransactionPayload::Coinbase(CoinbasePayload([0; 32]), None, None),
    ))
}

fn make_dummy_transfer_payload() -> TransactionPayload {
    TransactionPayload::TokenTransfer(
        PrincipalData::Standard(StandardPrincipalData::new(0, [0; 20]).unwrap()),
        1,
        TokenTransferMemo([0; 34]),
    )
}

fn make_dummy_transfer_tx() -> StacksTransactionReceipt {
    let tx = StacksTransaction::new(
        TransactionVersion::Mainnet,
        TransactionAuth::Standard(TransactionSpendingCondition::new_initial_sighash()),
        TransactionPayload::TokenTransfer(
            PrincipalData::Standard(StandardPrincipalData::new(0, [0; 20]).unwrap()),
            1,
            TokenTransferMemo([0; 34]),
        ),
    );

    StacksTransactionReceipt::from_stx_transfer(
        tx,
        vec![],
        Value::okay(Value::Bool(true)).unwrap(),
        ExecutionCost::ZERO,
    )
}

fn make_dummy_cc_tx(
    contract_name: &str,
    function_name: &str,
    execution_cost: ExecutionCost,
) -> StacksTransactionReceipt {
    let tx = StacksTransaction::new(
        TransactionVersion::Mainnet,
        TransactionAuth::Standard(TransactionSpendingCondition::new_initial_sighash()),
        make_dummy_cc_payload(contract_name, function_name),
    );

    StacksTransactionReceipt::from_contract_call(
        tx,
        vec![],
        Value::okay(Value::Bool(true)).unwrap(),
        0,
        execution_cost,
        None,
    )
}

fn make_dummy_cc_payload(contract_name: &str, function_name: &str) -> TransactionPayload {
    TransactionPayload::ContractCall(TransactionContractCall {
        address: StacksAddress::new(0, Hash160([0; 20])).unwrap(),
        contract_name: contract_name.try_into().unwrap(),
        function_name: function_name.try_into().unwrap(),
        function_args: vec![],
    })
}

#[test]
fn test_cost_estimator_notify_block() {
    let mut estimator = instantiate_test_db();
    let block = vec![
        make_dummy_coinbase_tx(),
        make_dummy_transfer_tx(),
        make_dummy_transfer_tx(),
        make_dummy_cc_tx(
            "contract-1",
            "func1",
            ExecutionCost {
                write_length: 10,
                write_count: 10,
                read_length: 10,
                read_count: 10,
                runtime: 10,
            },
        ),
    ];
    estimator.notify_block(&block, &BLOCK_LIMIT_MAINNET_20, &StacksEpochId::Epoch20);

    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 10,
            write_count: 10,
            read_length: 10,
            read_count: 10,
            runtime: 10,
        }
    );
}

#[test]
/// This tests the PessimisticEstimator as a unit (i.e., separate
/// from the trait auto-impl method) by providing payload inputs
/// to produce the expected pessimistic result (i.e., mean over a 10-sample
/// window, where the window only updates if the new entry would make a dimension
/// worse). This tests that the average can decline when the window is still
/// being filled
fn test_pessimistic_cost_estimator_declining_average() {
    let mut estimator = instantiate_test_db();
    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &ExecutionCost {
                write_length: 10,
                write_count: 10,
                read_length: 10,
                read_count: 10,
                runtime: 10,
            },
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 10,
            write_count: 10,
            read_length: 10,
            read_count: 10,
            runtime: 10,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &ExecutionCost {
                write_length: 1,
                write_count: 1,
                read_length: 1,
                read_count: 1,
                runtime: 1,
            },
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 5,
            write_count: 5,
            read_length: 5,
            read_count: 5,
            runtime: 5,
        }
    );
}

#[test]
/// This tests the PessimisticEstimator as a unit (i.e., separate
/// from the trait auto-impl method) by providing payload inputs
/// to produce the expected pessimistic result (i.e., mean over a 10-sample
/// window, where the window only updates if the new entry would make a dimension
/// worse).
fn pessimistic_estimator_contract_owner_separation() {
    let mut estimator = instantiate_test_db();
    let cc_payload_0 = TransactionPayload::ContractCall(TransactionContractCall {
        address: StacksAddress::new(0, Hash160([0; 20])).unwrap(),
        contract_name: ContractName::from_literal("contract-1"),
        function_name: ClarityName::from_literal("func1"),
        function_args: vec![],
    });
    let cc_payload_1 = TransactionPayload::ContractCall(TransactionContractCall {
        address: StacksAddress::new(0, Hash160([1; 20])).unwrap(),
        contract_name: ContractName::from_literal("contract-1"),
        function_name: ClarityName::from_literal("func1"),
        function_args: vec![],
    });

    estimator
        .notify_event(
            &cc_payload_0,
            &ExecutionCost {
                write_length: 1,
                write_count: 1,
                read_length: 1,
                read_count: 1,
                runtime: 1,
            },
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    assert_eq!(
        estimator.estimate_cost(&cc_payload_1, &StacksEpochId::Epoch20,),
        Err(EstimatorError::NoEstimateAvailable)
    );

    assert_eq!(
        estimator
            .estimate_cost(&cc_payload_0, &StacksEpochId::Epoch20,)
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 1,
            write_count: 1,
            read_length: 1,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &cc_payload_1,
            &ExecutionCost {
                write_length: 5,
                write_count: 5,
                read_length: 5,
                read_count: 5,
                runtime: 5,
            },
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // cc_payload_0 should not be affected
    assert_eq!(
        estimator
            .estimate_cost(&cc_payload_0, &StacksEpochId::Epoch20,)
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 1,
            write_count: 1,
            read_length: 1,
            read_count: 1,
            runtime: 1,
        }
    );

    // cc_payload_1 should be updated
    assert_eq!(
        estimator
            .estimate_cost(&cc_payload_1, &StacksEpochId::Epoch20,)
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 5,
            write_count: 5,
            read_length: 5,
            read_count: 5,
            runtime: 5,
        }
    );
}

#[test]
/// This tests the PessimisticEstimator as a unit (i.e., separate
/// from the trait auto-impl method) by providing payload inputs
/// to produce the expected pessimistic result (i.e., mean over a 10-sample
/// window, where the window only updates if the new entry would make a dimension
/// worse).
fn test_pessimistic_cost_estimator() {
    let mut estimator = instantiate_test_db();
    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &ExecutionCost {
                write_length: 1,
                write_count: 1,
                read_length: 1,
                read_count: 1,
                runtime: 1,
            },
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 1,
            write_count: 1,
            read_length: 1,
            read_count: 1,
            runtime: 1,
        }
    );

    let repeated_cost = ExecutionCost {
        write_length: 9,
        write_count: 5,
        read_length: 3,
        read_count: 1,
        runtime: 1,
    };

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 5,
            write_count: 3,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 2 + 1 = 19 / 3: rounds down to 6
    // 5 * 2 + 1 = 11 / 3: rounds down to 3
    // 3 * 2 + 1 = 7 / 3
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 6,
            write_count: 3,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 3 + 1 = 28 / 4
    // 5 * 3 + 1 = 16 / 4
    // 3 * 3 + 1 = 10 / 4
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 7,
            write_count: 4,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 4 + 1 = 37 / 5
    // 5 * 4 + 1 = 21 / 5
    // 3 * 4 + 1 = 13 / 5
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 7,
            write_count: 4,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 5 + 1 = 46 / 6
    // 5 * 5 + 1 = 26 / 6
    // 3 * 5 + 1 = 16 / 6
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 7,
            write_count: 4,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 6 + 1 = 51 / 7
    // 5 * 6 + 1 = 31 / 7
    // 3 * 6 + 1 = 19 / 7
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 7,
            write_count: 4,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 7 + 1 = 64 / 8
    // 5 * 7 + 1 = 36 / 8
    // 3 * 7 + 1 = 22 / 8
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 8,
            write_count: 4,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 8 + 1 = 73 / 9
    // 5 * 8 + 1 = 41 / 9
    // 3 * 8 + 1 = 25 / 9
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 8,
            write_count: 4,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // the updated dimension estimates should be:
    // 9 * 9 + 1 = 82 / 10
    // 5 * 9 + 1 = 41 / 10
    // 3 * 9 + 1 = 28 / 10
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 8,
            write_count: 4,
            read_length: 2,
            read_count: 1,
            runtime: 1,
        }
    );

    // Now, the pessimistic estimator should kick out the minimum measures from the
    // estimate

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &repeated_cost,
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // should just be equal to the repeated cost, because all of the costs in the window are equal
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 9,
            write_count: 5,
            read_length: 3,
            read_count: 1,
            runtime: 1,
        }
    );

    estimator
        .notify_event(
            &make_dummy_cc_payload("contract-1", "func1"),
            &ExecutionCost {
                write_length: 1,
                write_count: 1,
                read_length: 1,
                read_count: 1,
                runtime: 1,
            },
            &BLOCK_LIMIT_MAINNET_20,
            &StacksEpochId::Epoch20,
        )
        .expect("Should be able to process event");

    // should still be equal to the repeated cost, because the new event will be ignored
    //  by the pessimistic estimator
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20,
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 9,
            write_count: 5,
            read_length: 3,
            read_count: 1,
            runtime: 1,
        }
    );
}

/// Test that we forget the "learnings" from previous Stacks epoch on next epoch.
#[test]
fn test_cost_estimator_forget_previous() {
    // Setup: Do "notify" in Epoch20.
    let mut estimator = instantiate_test_db();
    let block = vec![make_dummy_cc_tx(
        "contract-1",
        "func1",
        ExecutionCost {
            write_length: 10,
            write_count: 10,
            read_length: 10,
            read_count: 10,
            runtime: 10,
        },
    )];
    estimator.notify_block(&block, &BLOCK_LIMIT_MAINNET_20, &StacksEpochId::Epoch20);

    // Test 1: We should get *non-zero* estimates back when we test in Epoch20.
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 10,
            write_count: 10,
            read_length: 10,
            read_count: 10,
            runtime: 10,
        }
    );

    // Test 2: We should get *zero* estimates back when we test in Epoch2_05.
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch2_05
            )
            .unwrap_err(),
        EstimatorError::NoEstimateAvailable
    );
}

/// Test that data from a later epoch doesn't affect an earlier one.
#[test]
fn test_cost_estimator_dont_affect_previous() {
    // Setup: Do "notify" in Epoch2_05.
    let mut estimator = instantiate_test_db();
    let block = vec![make_dummy_cc_tx(
        "contract-1",
        "func1",
        ExecutionCost {
            write_length: 10,
            write_count: 10,
            read_length: 10,
            read_count: 10,
            runtime: 10,
        },
    )];
    estimator.notify_block(&block, &BLOCK_LIMIT_MAINNET_20, &StacksEpochId::Epoch2_05);

    // Test 1: We should get *non-zero* estimates back when we test in Epoch2_05.
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch2_05
            )
            .expect("Should be able to provide cost estimate now"),
        ExecutionCost {
            write_length: 10,
            write_count: 10,
            read_length: 10,
            read_count: 10,
            runtime: 10,
        }
    );

    // Test 2: We should get *zero* estimates back when we test in Epoch20.
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20
            )
            .unwrap_err(),
        EstimatorError::NoEstimateAvailable
    );
}

/// Test that updates to Stacks 2.0 and Stacks 2.05 can be recorded and recovered independently.
#[test]
fn test_cost_estimator_epochs_independent() {
    let contract_name = "contract-1";
    let func_name = "func1";
    let cost_200 = ExecutionCost {
        write_length: 200,
        write_count: 200,
        read_length: 200,
        read_count: 200,
        runtime: 200,
    };
    let cost_205 = ExecutionCost {
        write_length: 205,
        write_count: 205,
        read_length: 205,
        read_count: 205,
        runtime: 205,
    };
    let mut estimator = instantiate_test_db();

    // Setup: "notify" cost_200 in Epoch20.
    estimator.notify_block(
        &[make_dummy_cc_tx(contract_name, func_name, cost_200.clone())],
        &BLOCK_LIMIT_MAINNET_20,
        &StacksEpochId::Epoch20,
    );

    // Setup: "notify" cost_205 in Epoch2_05.
    estimator.notify_block(
        &[
            make_dummy_coinbase_tx(),
            make_dummy_transfer_tx(),
            make_dummy_transfer_tx(),
            make_dummy_cc_tx(contract_name, func_name, cost_205.clone()),
        ],
        &BLOCK_LIMIT_MAINNET_20,
        &StacksEpochId::Epoch2_05,
    );

    // Check: We get back cost_200 for Epoch20.
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch20
            )
            .expect("Should be able to provide cost estimate now"),
        cost_200,
    );

    // Check: We get back cost_205 for Epoch2_05.
    assert_eq!(
        estimator
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch2_05
            )
            .expect("Should be able to provide cost estimate now"),
        cost_205,
    );
}

#[test]
fn test_estimators_open_readonly_under_write_lock() {
    use rusqlite::OpenFlags;
    use stacks_common::util::db::{sqlite_open, tx_begin_immediate};

    use crate::cost_estimates::fee_medians::WeightedMedianFeeRateEstimator;
    use crate::cost_estimates::fee_scalar::ScalarFeeRateEstimator;
    use crate::cost_estimates::metrics::UnitMetric;
    use crate::cost_estimates::{FeeEstimator, FeeRateEstimate};

    let dir = tempfile::tempdir().unwrap();

    // Missing files fail cleanly without creating files on disk.
    let missing = dir.path().join("missing.sqlite");
    assert!(PessimisticEstimator::open_readonly(&missing, false).is_err());
    assert!(WeightedMedianFeeRateEstimator::open_readonly(&missing, UnitMetric, 5).is_err());
    assert!(ScalarFeeRateEstimator::open_readonly(&missing, UnitMetric).is_err());
    assert!(
        !missing.exists(),
        "readonly open must not create missing estimator DB"
    );

    // 1. PessimisticEstimator
    let cost_db_path = dir.path().join("cost.sqlite");
    let mut cost_rw = PessimisticEstimator::open(&cost_db_path, false).unwrap();
    let expected_cost = ExecutionCost {
        write_length: 11,
        write_count: 12,
        read_length: 13,
        read_count: 14,
        runtime: 15,
    };
    cost_rw.notify_block(
        &[make_dummy_cc_tx(
            "contract-1",
            "func1",
            expected_cost.clone(),
        )],
        &BLOCK_LIMIT_MAINNET_20,
        &StacksEpochId::Epoch21,
    );

    let mut cost_lock_conn =
        sqlite_open(&cost_db_path, OpenFlags::SQLITE_OPEN_READ_WRITE, false).unwrap();
    let cost_write_tx = tx_begin_immediate(&mut cost_lock_conn).unwrap();
    let cost_ro = PessimisticEstimator::open_readonly(&cost_db_path, false).unwrap();
    assert_eq!(
        cost_ro
            .estimate_cost(
                &make_dummy_cc_payload("contract-1", "func1"),
                &StacksEpochId::Epoch21
            )
            .unwrap(),
        expected_cost
    );
    drop(cost_write_tx);

    // 2. WeightedMedianFeeRateEstimator & ScalarFeeRateEstimator
    let median_db_path = dir.path().join("median_fee.sqlite");
    let mut median_rw =
        WeightedMedianFeeRateEstimator::open(&median_db_path, UnitMetric, 5).unwrap();
    let block_receipt =
        crate::cost_estimates::tests::common::make_block_receipt(vec![make_dummy_cc_tx(
            "contract-1",
            "func1",
            ExecutionCost {
                write_length: 1,
                write_count: 1,
                read_length: 1,
                read_count: 1,
                runtime: 100,
            },
        )]);
    median_rw
        .notify_block(&block_receipt, &BLOCK_LIMIT_MAINNET_20)
        .unwrap();
    let expected_median = median_rw.get_rate_estimates().unwrap();

    let mut median_lock_conn =
        sqlite_open(&median_db_path, OpenFlags::SQLITE_OPEN_READ_WRITE, false).unwrap();
    let median_write_tx = tx_begin_immediate(&mut median_lock_conn).unwrap();
    let median_ro =
        WeightedMedianFeeRateEstimator::open_readonly(&median_db_path, UnitMetric, 5).unwrap();
    assert_eq!(median_ro.get_rate_estimates().unwrap(), expected_median);
    drop(median_write_tx);

    let scalar_db_path = dir.path().join("scalar_fee.sqlite");
    let mut scalar_rw = ScalarFeeRateEstimator::open(&scalar_db_path, UnitMetric).unwrap();
    scalar_rw
        .notify_block(&block_receipt, &BLOCK_LIMIT_MAINNET_20)
        .unwrap();
    let expected_scalar: FeeRateEstimate = scalar_rw.get_rate_estimates().unwrap();

    let mut scalar_lock_conn =
        sqlite_open(&scalar_db_path, OpenFlags::SQLITE_OPEN_READ_WRITE, false).unwrap();
    let scalar_write_tx = tx_begin_immediate(&mut scalar_lock_conn).unwrap();
    let scalar_ro = ScalarFeeRateEstimator::open_readonly(&scalar_db_path, UnitMetric).unwrap();
    assert_eq!(scalar_ro.get_rate_estimates().unwrap(), expected_scalar);
    drop(scalar_write_tx);
}

#[test]
fn test_config_readonly_estimator_factories_do_not_create_dirs() {
    use crate::config::{Config, CostEstimatorName, CostMetricName, FeeEstimatorName};

    let dir = tempfile::tempdir().unwrap();

    // 1. Missing working_dir: factories return None without creating the estimates directory.
    let missing_working_dir = dir.path().join("missing-working-dir");
    let mut config = Config::default();
    config.node.working_dir = missing_working_dir.to_str().unwrap().to_string();
    config.estimation.cost_estimator = Some(CostEstimatorName::NaivePessimistic);
    config.estimation.fee_estimator = Some(FeeEstimatorName::FuzzedWeightedMedianFeeRate);
    config.estimation.cost_metric = Some(CostMetricName::ProportionDotProduct);

    assert!(config.make_cost_estimator_readonly().is_none());
    assert!(config.make_fee_estimator_readonly().is_none());
    assert!(
        !missing_working_dir.exists(),
        "readonly estimator factories must not create missing working/estimates directories"
    );

    config.estimation.fee_estimator = Some(FeeEstimatorName::ScalarFeeRate);
    assert!(config.make_fee_estimator_readonly().is_none());
    assert!(
        !missing_working_dir.exists(),
        "readonly scalar fee estimator factory must not create missing directories"
    );

    // 2. Uncreatable parent path (regular file at working_dir): factories return None instead of panicking.
    let blocking_file = dir.path().join("not-a-directory");
    std::fs::write(&blocking_file, b"file").unwrap();
    config.node.working_dir = blocking_file.to_str().unwrap().to_string();

    assert!(config.make_cost_estimator_readonly().is_none());
    assert!(config.make_fee_estimator_readonly().is_none());
    config.estimation.fee_estimator = Some(FeeEstimatorName::FuzzedWeightedMedianFeeRate);
    assert!(config.make_fee_estimator_readonly().is_none());
}
