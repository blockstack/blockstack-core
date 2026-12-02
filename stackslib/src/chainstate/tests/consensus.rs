// Copyright (C) 2025 Stacks Open Internet Foundation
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
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use clarity::boot_util::boot_code_addr;
use clarity::codec::StacksMessageCodec;
use clarity::consts::{CHAIN_ID_TESTNET, STACKS_EPOCH_MAX};
use clarity::types::chainstate::{StacksAddress, StacksPrivateKey, StacksPublicKey, TrieHash};
use clarity::types::{EpochList, StacksEpoch, StacksEpochId, StacksEpochRangeTestExt as _};
use clarity::util::hash::Hash160;
use clarity::vm::costs::ExecutionCost;
use clarity::vm::types::{
    PrincipalData, QualifiedContractIdentifier, ResponseData, StandardPrincipalData,
};
use clarity::vm::{ClarityName, ClarityVersion, ContractName, Value as ClarityValue};
use serde::{Deserialize, Serialize, Serializer};
use stacks_common::types::chainstate::StacksBlockId;
use stacks_common::util::hash::{hex_bytes, to_hex};
use stacks_common::util::vrf::VRFProof;

use super::compute_tx_merkle_root;
use crate::burnchains::tests::TestBurnchainBlock;
use crate::burnchains::PoxConstants;
use crate::chainstate::burn::db::sortdb::SortitionDB;
use crate::chainstate::burn::operations::BlockstackOperationType;
use crate::chainstate::coordinator::OnChainRewardSetProvider;
use crate::chainstate::nakamoto::coordinator::load_nakamoto_reward_set;
use crate::chainstate::nakamoto::test_signers::TestSigners;
use crate::chainstate::nakamoto::tests::node::TestStacker;
use crate::chainstate::nakamoto::NakamotoChainState;
use crate::chainstate::stacks::address::{PoxAddress, PoxAddressType32};
use crate::chainstate::stacks::boot::{WaterfallCycleSet, POX_5_NAME};
use crate::chainstate::stacks::db::{StacksChainState, StacksEpochReceipt, StacksHeaderInfo};
use crate::chainstate::stacks::events::{BoundedErrorString, TransactionOrigin};
use crate::chainstate::stacks::miner::{BlockBuilder, TransactionResourceBudgets};
use crate::chainstate::stacks::sbtc::{
    sbtc_pox5_deposit_taproot_output_key, sbtc_pox5_v2_deposit_taproot_output_key, SbtcSignerKeySet,
};
use crate::chainstate::stacks::tests::{make_coinbase, TestStacksNode};
use crate::chainstate::stacks::{
    Error as ChainstateError, StacksBlock, StacksBlockBuilder, StacksTransaction,
    StacksTransactionSigner, TransactionAnchorMode, TransactionContractCall, TransactionPayload,
    TransactionPostCondition, TransactionPostConditionMode, TransactionSmartContract,
    TransactionVersion,
};
use crate::chainstate::tests::{
    TestChainstate, POX_5_SBTC_REGISTRY_STUB_AGGREGATE_PUBKEY,
    POX_5_SBTC_REGISTRY_STUB_SIGNATURE_THRESHOLD, POX_5_SBTC_REGISTRY_STUB_SIGNER_KEYS,
};
use crate::core::test_util::{
    make_contract_call, make_contract_call_tx, make_contract_publish_versioned,
    make_stacks_transfer_tx, make_unsigned_tx, to_addr,
};
use crate::core::{
    BLOCK_LIMIT_MAINNET_21, BLOCK_LIMIT_MAINNET_40, POX_5_SBTC_DEPOSIT_MAX_FEE_SATS,
};
use crate::net::tests::NakamotoBootPlan;
use crate::util_lib::boot::boot_code_id;

/// The epochs to test for consensus are the current and upcoming epochs.
/// This constant must be changed when new epochs are introduced.
/// Note that contract deploys MUST be done in each epoch >= 2.0.
///
/// TODO: Epoch 4.2 is defined but deliberately excluded. It is a placeholder for
/// future consensus-breaking changes with no activation height -- so today it
/// would only duplicate Epoch 4.1's results across every snapshot. Add it
/// when 4.2 stabilizes.
pub const EPOCHS_TO_TEST: &[StacksEpochId] = &[StacksEpochId::Epoch40, StacksEpochId::Epoch41];

/// The latest epoch exercised by the consensus snapshot tests, i.e. the maximum
/// of [`EPOCHS_TO_TEST`]. Epochs beyond this are intentionally excluded.
pub fn max_tested_epoch() -> StacksEpochId {
    *EPOCHS_TO_TEST
        .iter()
        .max()
        .expect("EPOCHS_TO_TEST must contain at least one epoch")
}

/// Like a `(start..)` range, but clamped to [`max_tested_epoch`].
///
/// Tests use this to build deploy/call epoch ranges so that excluded epochs are never used, which
/// otherwise would keep that epoch's results (marf hashes, costs) in the snapshots and reintroduce
/// the churn that excluding it is meant to avoid.
pub fn tested_epochs_since(start: StacksEpochId) -> Vec<StacksEpochId> {
    let max = max_tested_epoch();
    (start..)
        .iter()
        .copied()
        .filter(|epoch| *epoch <= max)
        .collect()
}

pub const SK_1: &str = "a1289f6438855da7decf9b61b852c882c398cff1446b2a0f823538aa2ebef92e01";
pub const SK_2: &str = "4ce9a8f7539ea93753a36405b16e8b57e15a552430410709c2b6d65dca5c02e201";
pub const SK_3: &str = "cb95ddd0fe18ec57f4f3533b95ae564b3f1ae063dbf75b46334bd86245aef78501";

/// The private key for the faucet account.
pub static FAUCET_PRIV_KEY: LazyLock<StacksPrivateKey> = LazyLock::new(|| {
    StacksPrivateKey::from_hex("510f96a8efd0b11e211733c1ac5e3fa6f3d3fcdd62869e376c47decb3e14fea101")
        .expect("Failed to parse private key")
});

// The address for the faucet account
pub static FAUCET_ADDRESS: LazyLock<StacksAddress> = LazyLock::new(|| to_addr(&FAUCET_PRIV_KEY));

/// Principal of a setup contract deployed by the faucet, for dynamic dispatch.
pub fn setup_contract_principal(name: &'static str) -> ClarityValue {
    ClarityValue::Principal(PrincipalData::Contract(QualifiedContractIdentifier::new(
        StandardPrincipalData::from(FAUCET_ADDRESS.clone()),
        ContractName::from_literal(name),
    )))
}

const FOO_CONTRACT: &str = "(define-public (foo) (ok 1))
                                    (define-public (bar (x uint)) (ok x))";

/// Whether a deploy in `epoch` may pin a Clarity version: the payload exists
/// from Epoch 2.1 and is rejected from Epoch 4.1.
pub fn deploys_can_pin_version(epoch: StacksEpochId) -> bool {
    epoch >= StacksEpochId::Epoch21 && !epoch.rejects_versioned_smart_contracts()
}

/// Returns the list of Clarity versions that can be used to deploy contracts in the given epoch.
pub const fn clarity_versions_for_epoch(epoch: StacksEpochId) -> &'static [ClarityVersion] {
    match epoch {
        StacksEpochId::Epoch10 => &[],
        StacksEpochId::Epoch20 | StacksEpochId::Epoch2_05 => &[ClarityVersion::Clarity1],
        StacksEpochId::Epoch21
        | StacksEpochId::Epoch22
        | StacksEpochId::Epoch23
        | StacksEpochId::Epoch24
        | StacksEpochId::Epoch25 => &[ClarityVersion::Clarity1, ClarityVersion::Clarity2],
        StacksEpochId::Epoch30 | StacksEpochId::Epoch31 | StacksEpochId::Epoch32 => &[
            ClarityVersion::Clarity1,
            ClarityVersion::Clarity2,
            ClarityVersion::Clarity3,
        ],
        StacksEpochId::Epoch33 => &[
            ClarityVersion::Clarity1,
            ClarityVersion::Clarity2,
            ClarityVersion::Clarity3,
            ClarityVersion::Clarity4,
        ],
        StacksEpochId::Epoch34 => &[
            ClarityVersion::Clarity1,
            ClarityVersion::Clarity2,
            ClarityVersion::Clarity3,
            ClarityVersion::Clarity4,
            ClarityVersion::Clarity5,
        ],
        StacksEpochId::Epoch40 => &[
            ClarityVersion::Clarity1,
            ClarityVersion::Clarity2,
            ClarityVersion::Clarity3,
            ClarityVersion::Clarity4,
            ClarityVersion::Clarity5,
            ClarityVersion::Clarity6,
        ],
        // From Epoch 4.1 deploys cannot pin a version; they run as the epoch default.
        StacksEpochId::Epoch41 | StacksEpochId::Epoch42 => &[ClarityVersion::Clarity7],
    }
}

/// Block execution limit the consensus tests use for the given epoch, mirroring the
/// production `STACKS_EPOCHS_MAINNET`/`STACKS_EPOCHS_TESTNET` tables.
pub fn block_limit_for_epoch(epoch_id: StacksEpochId) -> ExecutionCost {
    if epoch_id >= StacksEpochId::Epoch40 {
        BLOCK_LIMIT_MAINNET_40.clone()
    } else {
        BLOCK_LIMIT_MAINNET_21.clone()
    }
}

/// Custom serializer for `Option<TransactionPayload>` to improve snapshot readability.
/// This avoids large diffs in snapshots due to code body changes and focuses on key fields.
fn serialize_opt_tx_payload<S>(
    value: &Option<TransactionPayload>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let changed = match value {
        None => "BitcoinTx".to_string(),
        Some(TransactionPayload::TokenTransfer(sender, amount, memo)) => {
            format!("TokenTransfer(from: {sender}, amount: {amount}, memo: {memo})")
        }
        Some(TransactionPayload::SmartContract(
            TransactionSmartContract { name, code_body },
            clarity_version,
        )) => {
            format!("SmartContract(name: {name}, code_body: [..], clarity_version: {clarity_version:?})")
        }
        Some(TransactionPayload::ContractCall(TransactionContractCall {
            address,
            contract_name,
            function_name,
            function_args,
        })) => {
            format!("ContractCall(address: {address}, contract_name: {contract_name}, function_name: {function_name}, function_args: [{function_args:?}])")
        }
        Some(payload) => {
            format!("{payload:?}")
        }
    };
    serializer.serialize_str(&changed)
}

/// Serialize an optional string field appending a non-consensus breaking info message.
fn serialize_opt_string_ncb<S>(
    value: &Option<BoundedErrorString>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let original = match value.as_deref() {
        Some(str) => format!("Some({str})"),
        None => "None".to_string(),
    };
    let changed = format!("{original} [NON-CONSENSUS BREAKING]");
    serializer.serialize_str(&changed)
}

/// Represents the expected output of a transaction in a test.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ExpectedTransactionOutput {
    /// The transaction that was executed.
    /// `None` for bitcoin transactions.
    #[serde(serialize_with = "serialize_opt_tx_payload")]
    pub tx: Option<TransactionPayload>,
    /// The possible Clarity VM error message associated to the transaction (non-consensus breaking)
    #[serde(serialize_with = "serialize_opt_string_ncb")]
    pub vm_error: Option<BoundedErrorString>,
    /// The expected return value of the transaction.
    pub return_type: ClarityValue,
    /// The expected execution cost of the transaction.
    pub cost: ExecutionCost,
}

/// Represents the expected outputs for a block's execution.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ExpectedBlockOutput {
    /// The expected block marf
    pub marf_hash: TrieHash,
    /// The epoch in which the test block was expected to be evaluated
    pub evaluated_epoch: StacksEpochId,
    /// The expected outputs for each transaction, in input order.
    pub transactions: Vec<ExpectedTransactionOutput>,
    /// The total execution cost of the block.
    pub total_block_cost: ExecutionCost,
}

/// Represents the expected outputs for a block's failed execution.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ExpectedFailureOutput {
    /// The epoch in which the test block was expected to be evaluated
    pub evaluated_epoch: StacksEpochId,
    /// The test should fail with an error matching the specified string
    /// Cannot match on the exact Error directly as they do not implement
    /// Serialize/Deserialize or PartialEq
    pub error: String,
    /// List of the txs attempted to be included in the test block
    #[serde(skip)]
    pub attempted_txs: Vec<TransactionPayload>,
}

/// Represents the expected result of a consensus test.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum ExpectedResult {
    /// The test should succeed with the specified outputs.
    Success(ExpectedBlockOutput),
    /// The test should fail with the specified outputs.
    Failure(ExpectedFailureOutput),
}

impl ExpectedResult {
    fn create_from(
        result: Result<StacksEpochReceipt, ChainstateError>,
        marf_hash: TrieHash,
        evaluated_epoch: StacksEpochId,
        test_block: &TestBlock,
    ) -> Self {
        match result {
            Ok(epoch_receipt) => {
                let transactions: Vec<ExpectedTransactionOutput> = epoch_receipt
                    .tx_receipts
                    .into_iter()
                    .map(|r| {
                        let tx = match r.transaction {
                            TransactionOrigin::Stacks(tx) => Some(tx.payload),
                            TransactionOrigin::Burn(..) => None,
                        };
                        ExpectedTransactionOutput {
                            tx,
                            return_type: r.result,
                            cost: r.execution_cost,
                            vm_error: r.vm_error,
                        }
                    })
                    .collect();
                ExpectedResult::Success(ExpectedBlockOutput {
                    marf_hash,
                    evaluated_epoch: epoch_receipt.evaluated_epoch,
                    transactions,
                    total_block_cost: epoch_receipt.anchored_block_cost,
                })
            }
            Err(e) => {
                let attempted_txs: Vec<TransactionPayload> = test_block
                    .transactions
                    .iter()
                    .map(|t| t.payload.clone())
                    .collect();
                ExpectedResult::Failure(ExpectedFailureOutput {
                    error: e.to_string(),
                    evaluated_epoch,
                    attempted_txs,
                })
            }
        }
    }
}

/// Represents a block to be appended in a test and its expected result.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TestBlock {
    /// Transactions to include in the block
    pub transactions: Vec<StacksTransaction>,
}

/// Manages a `TestChainstate` tailored for consensus-rule verification.
///
/// Initialises the chain with enough burn-chain blocks per epoch to run
/// the requested number of Stacks blocks per epoch.
///
/// Provides high-level helpers for:
/// - Appending Nakamoto or pre-Nakamoto blocks
pub struct ConsensusChain<'a> {
    pub test_chainstate: TestChainstate<'a>,
}

impl ConsensusChain<'_> {
    /// Creates a new [`ConsensusChain`].
    ///
    /// # Arguments
    ///
    /// * `test_name` – identifier used for logging / snapshot names / database names
    /// * `initial_balances` – `(principal, amount)` pairs that receive an initial STX balance
    /// * `num_blocks_per_epoch` – how many **Stacks** blocks must fit into each epoch
    ///
    /// # Panics
    ///
    /// * If `Epoch10` is requested (unsupported)
    /// * If any requested epoch is given `0` blocks
    pub fn new(
        test_name: &str,
        initial_balances: Vec<(PrincipalData, u64)>,
        num_blocks_per_epoch: HashMap<StacksEpochId, u64>,
    ) -> Self {
        let boot_plan = Self::new_boot_plan(test_name, initial_balances);
        Self::from_boot_plan(boot_plan, num_blocks_per_epoch)
    }

    /// Creates a [`ConsensusChain`] and advances it into `epoch`. As its last epoch,
    /// `epoch` has room for any number of tenures.
    pub fn new_in_epoch(test_name: &str, epoch: StacksEpochId) -> Self {
        let mut chain = Self::new(test_name, vec![], HashMap::from([(epoch, 1)]));
        let miner_key = chain.test_chainstate.miner.nakamoto_miner_key();
        chain.test_chainstate.advance_into_epoch(&miner_key, epoch);
        chain
    }

    fn new_with_signing_set(
        test_name: &str,
        initial_balances: Vec<(PrincipalData, u64)>,
        num_blocks_per_epoch: HashMap<StacksEpochId, u64>,
        test_signers: TestSigners,
        test_stackers: Vec<TestStacker>,
    ) -> Self {
        let boot_plan = Self::new_boot_plan(test_name, initial_balances)
            .with_test_signers(test_signers)
            .with_test_stackers(test_stackers);
        Self::from_boot_plan(boot_plan, num_blocks_per_epoch)
    }

    fn new_boot_plan(
        test_name: &str,
        initial_balances: Vec<(PrincipalData, u64)>,
    ) -> NakamotoBootPlan {
        NakamotoBootPlan::new(test_name)
            .with_pox_constants(7, 3)
            .with_initial_balances(initial_balances)
            .with_private_key(FAUCET_PRIV_KEY.clone())
    }

    fn from_boot_plan(
        mut boot_plan: NakamotoBootPlan,
        num_blocks_per_epoch: HashMap<StacksEpochId, u64>,
    ) -> Self {
        // Validate blocks
        for (epoch_id, num_blocks) in &num_blocks_per_epoch {
            assert_ne!(
                *epoch_id,
                StacksEpochId::Epoch10,
                "Epoch10 is not supported"
            );
            assert!(
                *num_blocks > 0,
                "Each epoch must have at least one block. {epoch_id} is empty"
            );
        }

        let (epochs, first_burnchain_height) =
            Self::calculate_epochs(&boot_plan.pox_constants, num_blocks_per_epoch);
        boot_plan = boot_plan.with_epochs(epochs);
        let test_chainstate = boot_plan.to_chainstate(None, Some(first_burnchain_height));
        Self { test_chainstate }
    }

    /// Calculates a valid [`EpochList`] and starting burnchain height for the test harness.
    ///
    /// The resulting EpochList satisfies the following:
    /// - Each epoch has enough burnchain blocks to accommodate all test blocks.
    /// - Epoch 2.5 → 3.0 transition satisfies the following constraints:
    ///   - 2.5 and 3.0 are in **different reward cycles**.
    ///   - 2.5 starts **before** the prepare phase of the cycle prior to 3.0 activation.
    ///   - 3.0 does not start on a reward cycle boundary.
    /// - All epoch heights are contiguous and correctly ordered.
    ///
    /// The resulting [`EpochList`] is used to initialize the test chainstate with correct
    /// epoch boundaries, enabling accurate simulation of epoch transitions and consensus rules.
    ///
    /// # Arguments
    ///
    /// * `pox_constants` - PoX configuration (reward cycle length, prepare phase, etc.).
    /// * `num_blocks_per_epoch` - Map of epoch IDs to the number of test blocks to run in each.
    ///
    /// # Returns
    ///
    /// `(EpochList<ExecutionCost>, first_burnchain_height)` — the epoch list and the burnchain
    /// height at which the first Stacks block is mined.
    fn calculate_epochs(
        pox_constants: &PoxConstants,
        num_blocks_per_epoch: HashMap<StacksEpochId, u64>,
    ) -> (EpochList<ExecutionCost>, u64) {
        let reward_cycle_length = pox_constants.reward_cycle_length as u64;
        let prepare_length = pox_constants.prepare_length as u64;

        // Helper: is this burnchain height in a prepare phase?
        let is_in_prepare_phase = |height: u64| -> bool {
            let pos_in_cycle = height % reward_cycle_length;
            pos_in_cycle == 0 || pos_in_cycle >= (reward_cycle_length - prepare_length)
        };

        // Helper: is this burnchain height at a reward cycle boundary?
        let is_reward_cycle_boundary = |height: u64| -> bool { height % reward_cycle_length <= 1 };

        // Helper: place N blocks starting at `start`, skipping prepare phases (for pre-3.0)
        // this is necessary to prevent PoX anchor blocks getting messed with if any pre-naka
        // blocks fail to append
        let place_blocks_avoiding_prepare = |start: u64, n: u64| -> u64 {
            let mut height = start;
            let mut blocks_placed = 0;

            while blocks_placed < n {
                if is_in_prepare_phase(height) {
                    height += 1; // skip prepare phase
                } else {
                    blocks_placed += 1;
                    if blocks_placed < n {
                        height += 1; // move to next height only if more blocks are needed
                    }
                }
            }

            height
        };

        let first_burnchain_height =
            (pox_constants.pox_4_activation_height + pox_constants.reward_cycle_length + 1) as u64;
        info!("StacksEpoch calculate_epochs first_burn_height = {first_burnchain_height}");
        // The highest epoch this test actually exercises (the max key in
        // `num_blocks_per_epoch`). It is made open-ended below so the chain ends
        // in it and never drifts into a later, unexercised epoch -- which now
        // matters because block headers are version-gated per epoch (e.g. a test
        // that only runs through Epoch 3.4 must not let Epoch 4.0 activate and
        // then mine a wrong-versioned block there).
        let max_used_epoch = num_blocks_per_epoch
            .keys()
            .copied()
            .max()
            .unwrap_or(StacksEpochId::Epoch40);
        let mut epochs: Vec<StacksEpoch<ExecutionCost>> = vec![];
        let mut current_height = 0;
        for epoch_id in StacksEpochId::ALL.iter() {
            let start_height = current_height;
            // Each epoch's height range depends on where it sits relative to the
            // highest epoch this test uses:
            let mut end_height = if *epoch_id > max_used_epoch {
                // After it: zero-width, so this epoch never activates.
                start_height
            } else if *epoch_id == max_used_epoch {
                // The highest tested epoch is open-ended; the chain ends here.
                STACKS_EPOCH_MAX
            } else {
                // Before it: the epoch's normal block allocation.
                match *epoch_id {
                    StacksEpochId::Epoch10 => first_burnchain_height,
                    StacksEpochId::Epoch20
                    | StacksEpochId::Epoch2_05
                    | StacksEpochId::Epoch21
                    | StacksEpochId::Epoch22
                    | StacksEpochId::Epoch23
                    | StacksEpochId::Epoch24
                    | StacksEpochId::Epoch25 => {
                        // Use the test vector block count, +1 so we're fully into
                        // the epoch before running its test blocks.
                        let num_blocks =
                            num_blocks_per_epoch.get(epoch_id).copied().unwrap_or(0) + 1;
                        place_blocks_avoiding_prepare(start_height, num_blocks) + 1
                    }
                    // Nakamoto epochs use one burn block when exercised, none
                    // otherwise.
                    StacksEpochId::Epoch30
                    | StacksEpochId::Epoch31
                    | StacksEpochId::Epoch32
                    | StacksEpochId::Epoch33
                    | StacksEpochId::Epoch34
                    | StacksEpochId::Epoch41
                    | StacksEpochId::Epoch42 => {
                        if num_blocks_per_epoch.contains_key(epoch_id) {
                            start_height + 1
                        } else {
                            start_height
                        }
                    }
                    // Only reached when a later epoch is exercised (the max
                    // exercised epoch is handled above as open-ended), so
                    // Epoch 4.0 must activate even with no blocks of its own:
                    // any later epoch without it is an invalid schedule (PoX-5
                    // would never activate). Leave room for
                    // `configure_pox_5_transition` to shift the activation to
                    // a PoX-5-safe height - up to two reward cycles - and
                    // still mine a block before the next epoch.
                    StacksEpochId::Epoch40 => start_height + 2 * reward_cycle_length + 1,
                }
            };

            // Special case the Epoch 2.5 -> Epoch 3.0 transition
            if *epoch_id == StacksEpochId::Epoch25 {
                // Calculate Epoch 2.5 end height and Epoch 3.0 start height.
                // Epoch 2.5 must start before the prepare phase of the cycle prior to Epoch 3.0's activation.
                // Epoch 2.5 end must equal Epoch 3.0 start
                // Epoch 3.0 must not start at a cycle boundary
                // Epoch 2.5 and 3.0 cannot be in the same reward cycle.
                let num_blocks = num_blocks_per_epoch
                    .get(epoch_id)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1); // Add one block for pox lockups.

                let epoch_25_start = start_height;
                let mut epoch_30_start = end_height; // from block placement above

                let epoch_25_reward_cycle = epoch_25_start / reward_cycle_length;
                let mut epoch_30_reward_cycle = epoch_30_start / reward_cycle_length;
                // Ensure different reward cycles and Epoch 2.5 starts before prior cycle's prepare phase
                let mut prior_cycle = epoch_30_reward_cycle.saturating_sub(1);
                let mut prior_prepare_phase_start =
                    prior_cycle * reward_cycle_length + (reward_cycle_length - prepare_length);
                while epoch_25_start + num_blocks >= prior_prepare_phase_start
                    || epoch_25_reward_cycle >= epoch_30_reward_cycle
                    || is_reward_cycle_boundary(epoch_30_start)
                {
                    // Advance to 3.0 start so it is not in a reward cycle boundary and to ensure
                    // 2.5 starts prior to the prepare phase of epoch 30 reward cycle activation
                    epoch_30_start += 1;
                    epoch_30_reward_cycle = epoch_30_start / reward_cycle_length;
                    prior_cycle = epoch_30_reward_cycle.saturating_sub(1);
                    prior_prepare_phase_start =
                        prior_cycle * reward_cycle_length + (reward_cycle_length - prepare_length);
                }
                end_height = epoch_30_start; // Epoch 2.5 ends where Epoch 3.0 starts
            }
            // Create epoch
            let block_limit = block_limit_for_epoch(*epoch_id);
            let network_epoch = StacksEpochId::network_epoch(*epoch_id);
            epochs.push(StacksEpoch {
                epoch_id: *epoch_id,
                start_height,
                end_height,
                block_limit,
                network_epoch,
            });
            current_height = end_height;
        }
        // Validate test vector block counts
        for (epoch_id, num_blocks) in num_blocks_per_epoch {
            let epoch = epochs
                .iter()
                .find(|e| e.epoch_id == epoch_id)
                .expect("Epoch not found");
            let epoch_length = epoch.end_height - epoch.start_height;
            if epoch_id > StacksEpochId::Epoch25 {
                assert!(
                    epoch_length > 0,
                    "{epoch_id:?} must have at least 1 burn block."
                );
            } else {
                assert!(
                    epoch_length >= num_blocks,
                    "{epoch_id:?} must have at least {num_blocks} burn blocks, got {epoch_length}"
                );
            }
        }
        let epoch_list = EpochList::new(&epochs);
        info!("Calculated EpochList from pox constants with first burnchain height of {first_burnchain_height}.";
            "epochs" => ?epoch_list,
            "first_burnchain_height" => first_burnchain_height
        );
        (epoch_list, first_burnchain_height)
    }

    /// Appends a single block to the chain as a Nakamoto block and returns the result.
    ///
    /// This method takes a [`TestBlock`] containing a list of transactions, constructs
    /// a fully valid [`NakamotoBlock`], processes it against the current chainstate.
    ///
    /// # Arguments
    ///
    /// * `block` - The test block to be processed and appended to the chain.
    ///
    /// # Returns
    ///
    /// A [`ExpectedResult`] with the outcome of the block processing.
    fn append_nakamoto_block(&mut self, test_block: TestBlock) -> ExpectedResult {
        debug!("--------- Running block {test_block:?} ---------");
        let outcome = self
            .test_chainstate
            .append_nakamoto_block_with_txs(&test_block.transactions);

        ExpectedResult::create_from(
            outcome.execution,
            outcome.block.header.state_index_root,
            self.current_epoch(),
            &test_block,
        )
    }

    /// Starts a new tenure with a block of the [`TestBlock`]'s transactions and
    /// returns the result for those transactions only.
    pub fn append_tenure_start_block(&mut self, test_block: TestBlock) -> ExpectedResult {
        debug!("--------- Running tenure-start block {test_block:?} ---------");
        let outcome = self
            .test_chainstate
            .append_nakamoto_tenure_start_block_with_txs(&test_block.transactions);
        let txids: HashSet<_> = test_block.transactions.iter().map(|tx| tx.txid()).collect();
        let execution = outcome.execution.map(|mut receipt| {
            receipt.tx_receipts.retain(|tx_receipt| {
                matches!(
                    &tx_receipt.transaction,
                    TransactionOrigin::Stacks(tx) if txids.contains(&tx.txid())
                )
            });
            receipt
        });

        ExpectedResult::create_from(
            execution,
            outcome.block.header.state_index_root,
            self.current_epoch(),
            &test_block,
        )
    }

    fn current_epoch(&self) -> StacksEpochId {
        let burn_block_height = self.test_chainstate.get_burn_block_height();
        SortitionDB::get_stacks_epoch(self.test_chainstate.sortdb_ref().conn(), burn_block_height)
            .unwrap()
            .unwrap()
            .epoch_id
    }

    /// The canonical Stacks tip.
    pub fn tip(&self) -> StacksHeaderInfo {
        NakamotoChainState::get_canonical_block_header(
            self.test_chainstate.chainstate_ref().db(),
            self.test_chainstate.sortdb_ref(),
        )
        .unwrap()
        .unwrap()
    }

    /// Evaluates `code` in `contract` as a read-only call at the canonical tip.
    pub fn eval_read_only_at_tip(
        &mut self,
        contract: &QualifiedContractIdentifier,
        code: &str,
    ) -> ClarityValue {
        let tip = self.tip().index_block_hash();
        let sortdb = self.test_chainstate.sortdb.as_ref().unwrap();
        let chainstate = &mut self
            .test_chainstate
            .stacks_node
            .as_mut()
            .unwrap()
            .chainstate;
        chainstate
            .eval_read_only(&sortdb.index_handle_at_tip(), &tip, contract, code)
            .unwrap()
    }

    /// Appends a single block to the chain as a Pre-Nakamoto block and returns the result.
    ///
    /// This method takes a [`TestBlock`] containing a list of transactions, constructs
    /// a fully valid [`StacksBlock`], processes it against the current chainstate.
    ///
    /// # Arguments
    ///
    /// * `block` - The test block to be processed and appended to the chain.
    /// * `coinbase_nonce` - The coinbase nonce to use and increment
    ///
    /// # Returns
    ///
    /// A [`ExpectedResult`] with the outcome of the block processing.
    fn append_pre_nakamoto_block(&mut self, test_block: TestBlock) -> ExpectedResult {
        debug!("--------- Running Pre-Nakamoto block {test_block:?} ---------");
        let (pre_nakamoto_block, burn_ops) = self.construct_pre_nakamoto_block(&test_block);
        let (block_height, _, consensus_hash) = self.test_chainstate.next_burnchain_block(burn_ops);
        let mut stacks_node = self.test_chainstate.stacks_node.take().unwrap();
        let mut sortdb = self.test_chainstate.sortdb.take().unwrap();

        debug!(
            "--------- Processing Pre-Nakamoto block {} ---------", pre_nakamoto_block.block_hash();
        );
        let expected_marf = pre_nakamoto_block.header.state_index_root;
        let res = TestStacksNode::process_pre_nakamoto_next_ready_block(
            &mut stacks_node,
            &mut sortdb,
            &mut self.test_chainstate.miner,
            &mut self.test_chainstate.coord,
            &pre_nakamoto_block,
            &[],
        );

        debug!(
            "--------- Processed Pre-Nakamoto block {}---------", pre_nakamoto_block.block_hash();
        );

        // Restore chainstate for the next block
        self.test_chainstate.sortdb = Some(sortdb);
        self.test_chainstate.stacks_node = Some(stacks_node);

        let current_epoch = self.current_epoch();

        let remapped_result = res.map(|receipt| {
            let mut receipt = receipt.unwrap();
            let mut sanitized_receipts = vec![];
            for tx_receipt in &receipt.tx_receipts {
                // Remove any coinbase transactions from the output
                if tx_receipt.is_coinbase_tx() {
                    continue;
                }
                sanitized_receipts.push(tx_receipt.clone());
            }
            receipt.tx_receipts = sanitized_receipts;
            receipt
        });
        ExpectedResult::create_from(remapped_result, expected_marf, current_epoch, &test_block)
    }

    /// Appends a single block to the chain and returns the result.
    ///
    /// This method takes a [`TestBlock`] containing a list of transactions, whether the epoch [`is_naka_epoch`] ,
    /// constructing a fully valid [`StacksBlock`] or [`NakamotoBlock`] accordingly, processes it against the current chainstate.
    ///
    /// # Arguments
    ///
    /// * `block` - The test block to be processed and appended to the chain.
    /// * `coinbase_nonce` - The coinbase nonce to use and increment
    ///
    /// # Returns
    ///
    /// A [`ExpectedResult`] with the outcome of the block processing.
    pub fn append_block(&mut self, block: TestBlock, is_naka_epoch: bool) -> ExpectedResult {
        if is_naka_epoch {
            self.append_nakamoto_block(block)
        } else {
            let result = self.append_pre_nakamoto_block(block);
            if matches!(result, ExpectedResult::Failure(_)) {
                // We didn't successfully mine the coinbase tx. Revert the nonce of the miner.
                let old_nonce = self.test_chainstate.miner.get_nonce();
                self.test_chainstate
                    .miner
                    .set_nonce(old_nonce.saturating_sub(1));
            }
            result
        }
    }

    /// Constructs a pre-Nakamoto block with the given [`TestBlock`] configuration.
    fn construct_pre_nakamoto_block(
        &mut self,
        test_block: &TestBlock,
    ) -> (StacksBlock, Vec<BlockstackOperationType>) {
        let tip =
            SortitionDB::get_canonical_burn_chain_tip(self.test_chainstate.sortdb_ref().conn())
                .unwrap();
        let parent_sortition_opt = SortitionDB::get_block_snapshot(
            self.test_chainstate.sortdb_ref().conn(),
            &tip.parent_sortition_id,
        )
        .unwrap();

        let mut burn_block = TestBurnchainBlock::new(&tip, 0);

        let last_key = self
            .test_chainstate
            .stacks_node_ref()
            .get_last_key(&self.test_chainstate.miner);
        let vrf_proof = self
            .test_chainstate
            .miner
            .make_proof(
                &last_key.public_key,
                &burn_block.parent_snapshot.sortition_hash,
            )
            .unwrap_or_else(|| panic!("FATAL: no private key for {:?}", last_key.public_key));

        let coinbase_tx = make_coinbase(
            &mut self.test_chainstate.miner,
            tip.block_height.try_into().unwrap(),
        );

        let mut stacks_block =
            self.mine_pre_nakamoto_anchored_block(&vrf_proof, &coinbase_tx, test_block);

        // Just in case any of the transactions failed during above marf computation, just overwrite the merkle root again
        let mut txs = vec![coinbase_tx];
        txs.extend_from_slice(&test_block.transactions);
        stacks_block.txs = txs;
        stacks_block.header.tx_merkle_root = compute_tx_merkle_root(&stacks_block.txs);

        let block_ops = self.test_chainstate.calculate_block_ops(
            &tip,
            &mut burn_block,
            &last_key,
            &stacks_block,
            vec![],
            parent_sortition_opt.as_ref(),
        );

        (stacks_block, block_ops)
    }

    /// Mines an anchored pre-Nakamoto block with the block builder purely to
    /// derive a valid header. Its transaction Merkle root can omit invalid
    /// transactions that fail to mine, so the caller replaces the transaction
    /// list and recomputes that root. The builder-computed state index root is
    /// retained.
    fn mine_pre_nakamoto_anchored_block(
        &mut self,
        vrf_proof: &VRFProof,
        coinbase_tx: &StacksTransaction,
        test_block: &TestBlock,
    ) -> StacksBlock {
        let burnchain = self.test_chainstate.config.burnchain.clone();
        let microblock_privkey = self.test_chainstate.miner.next_microblock_privkey();
        let microblock_pubkeyhash =
            Hash160::from_node_public_key(&StacksPublicKey::from_private(&microblock_privkey));

        let genesis_header_info = StacksChainState::get_genesis_header_info(
            self.test_chainstate.stacks_node_ref().chainstate.db(),
        )
        .unwrap();
        let tip =
            SortitionDB::get_canonical_burn_chain_tip(self.test_chainstate.sortdb_ref().conn())
                .unwrap();
        let parent_tip = StacksChainState::get_anchored_block_header_info(
            self.test_chainstate.stacks_node_ref().chainstate.db(),
            &tip.canonical_stacks_tip_consensus_hash,
            &tip.canonical_stacks_tip_hash,
        )
        .unwrap()
        .unwrap_or(genesis_header_info);
        let mut builder = StacksBlockBuilder::make_regtest_block_builder(
            &burnchain,
            &parent_tip,
            vrf_proof,
            tip.total_burn,
            &microblock_pubkeyhash,
        )
        .unwrap();
        let burndb = self
            .test_chainstate
            .sortdb_ref()
            .index_handle(&tip.sortition_id);
        let (mut chainstate, _) = self
            .test_chainstate
            .stacks_node_ref()
            .chainstate
            .reopen()
            .unwrap();
        let mut miner_epoch_info = builder
            .pre_epoch_begin(&mut chainstate, &burndb, true)
            .unwrap();
        let (mut epoch_tx, _) = builder.epoch_begin(&burndb, &mut miner_epoch_info).unwrap();
        let mut total_receipt_size = 0;

        // First mine the coinbase transaction
        builder
            .try_mine_tx(
                &mut epoch_tx,
                coinbase_tx,
                &TransactionResourceBudgets::unlimited(),
                &mut total_receipt_size,
            )
            .unwrap();

        // We attempt to mine each transaction to build the hash
        for tx in &test_block.transactions {
            // NOTE: It is expected to fail when trying computing the marf for invalid block/transactions.
            let _ = builder.try_mine_tx(
                &mut epoch_tx,
                tx,
                &TransactionResourceBudgets::unlimited(),
                &mut total_receipt_size,
            );
        }

        let stacks_block = builder.mine_anchored_block(&mut epoch_tx);
        epoch_tx.rollback_block();
        stacks_block
    }

    /// Advance out of a pre-nakamoto prepare phase to prevent potentially messing with the PoX anchor block selection
    /// Is a no-op if already in Nakamoto epoch
    pub fn consume_pre_naka_prepare_phase(&mut self) {
        let mut block_height = self.test_chainstate.get_burn_block_height();
        let evaluating_epoch =
            SortitionDB::get_stacks_epoch(self.test_chainstate.sortdb().conn(), block_height + 1)
                .unwrap()
                .unwrap()
                .epoch_id;
        if !evaluating_epoch.uses_nakamoto_blocks() {
            block_height = self.test_chainstate.get_burn_block_height();
            while self
                .test_chainstate
                .config
                .burnchain
                .is_in_prepare_phase(block_height + 1)
            {
                // Cannot apply a pre nakamoto block in the prepare phase in case it fails and we do not calculate
                // our PoX anchor properly. Mine until we are out of the prepare phase
                self.test_chainstate.mine_pre_nakamoto_tenure_with_txs(&[]);
                block_height = self.test_chainstate.get_burn_block_height();
            }
        }
    }
}

/// A complete consensus test that drives a [`ConsensusChain`] through a series of epochs.
///
/// It stores the blocks to execute per epoch and runs them in chronological order,
/// producing a vector of [`ExpectedResult`] suitable for snapshot testing.
pub struct ConsensusTest<'a> {
    pub chain: ConsensusChain<'a>,
    epoch_blocks: HashMap<StacksEpochId, Vec<TestBlock>>,
}

impl ConsensusTest<'_> {
    /// Constructs a [`ConsensusTest`] from a map of **epoch → blocks**.
    ///
    /// The map is converted into `num_blocks_per_epoch` for chain initialisation.
    pub fn new(
        test_name: &str,
        initial_balances: Vec<(PrincipalData, u64)>,
        epoch_blocks: HashMap<StacksEpochId, Vec<TestBlock>>,
    ) -> Self {
        let mut num_blocks_per_epoch = HashMap::new();
        for (epoch, blocks) in &epoch_blocks {
            num_blocks_per_epoch.insert(*epoch, blocks.len() as u64);
        }
        Self {
            chain: ConsensusChain::new(test_name, initial_balances, num_blocks_per_epoch),
            epoch_blocks,
        }
    }

    /// Executes a full test plan by processing blocks across multiple epochs.
    ///
    /// This function serves as the primary test runner. It iterates through the
    /// provided epochs in chronological order, automatically advancing the
    /// chainstate to the start of each epoch. It then processes all [`TestBlock`]'s
    /// associated with that epoch and collects their results.
    ///
    ///  # Returns
    ///
    /// A Vec<['ExpectedResult`]> with the outcome of each block for snapshot testing.
    pub fn run(mut self) -> Vec<ExpectedResult> {
        let mut sorted_epochs: Vec<_> = self.epoch_blocks.clone().into_iter().collect();
        sorted_epochs.sort_by_key(|(epoch_id, _)| *epoch_id);

        let mut results = vec![];

        for (epoch, blocks) in sorted_epochs {
            debug!(
                "--------- Processing epoch {epoch:?} with {} blocks ---------",
                blocks.len()
            );
            // Use the miner key to prevent messing with FAUCET nonces.
            let miner_key = self.chain.test_chainstate.miner.nakamoto_miner_key();
            self.chain
                .test_chainstate
                .advance_into_epoch(&miner_key, epoch);

            let is_naka_epoch = epoch.uses_nakamoto_blocks();
            for block in blocks {
                self.chain.consume_pre_naka_prepare_phase();
                results.push(self.chain.append_block(block, is_naka_epoch));
            }
        }
        results
    }
}

/// A high-level test harness for running consensus-critical smart contract tests.
///
/// This struct enables end-to-end testing of Clarity smart contracts under varying epoch conditions,
/// including different Clarity language versions and block rule sets. It automates:
///
/// - Contract deployment in specified epochs (with epoch-appropriate Clarity versions)
/// - Function execution in subsequent or same epochs
/// - Block-by-block execution with precise control over transaction ordering and nonces
/// - Snapshot testing of execution outcomes via [`ExpectedResult`]
///
/// It integrates:
/// - [`ConsensusChain`] for chain simulation and block production
/// - [`TestTxFactory`] for deterministic transaction generation
///
/// NOTE: The **majority of logic and state computation occurs during construction to enable a deterministic TestChainstate** (`new()`):
/// - All contract names are generated and versioned
/// - Block counts per epoch are precomputed
/// - Epoch order is finalized
/// - Transaction sequencing is fully planned
pub struct ContractConsensusTest<'a> {
    /// Factory for generating signed, nonce-managed transactions.
    tx_factory: TestTxFactory,
    /// Underlying chainstate used for block execution and consensus checks.
    chain: ConsensusChain<'a>,
    /// Address of the contract deployer (the test faucet).
    contract_addr: StacksAddress,
    /// Mapping of epoch → list of prerequisite contracts to deploy.
    setup_contracts_per_epoch: HashMap<StacksEpochId, Vec<SetupContract>>,
    /// Mapping of epoch → list of `(contract_name, ClarityVersion)` deployed in that epoch.
    /// Multiple versions may exist per epoch (e.g., Clarity 1, 2, 3 in Epoch 3.0).
    contract_deploys_per_epoch: HashMap<StacksEpochId, Vec<(String, ClarityVersion)>>,
    /// Mapping of epoch → list of `contract_names` that should be called in that epoch.
    contract_calls_per_epoch: HashMap<StacksEpochId, Vec<String>>,
    /// Source code of the Clarity contract being deployed and called.
    contract_code: String,
    /// Name of the public function to invoke during the call phase.
    function_name: String,
    /// Arguments to pass to `function_name` on every call.
    function_args: Vec<ClarityValue>,
    /// Sorted, deduplicated set of all epochs involved.
    /// Used to iterate through test phases in chronological order.
    all_epochs: BTreeSet<StacksEpochId>,
}

impl ContractConsensusTest<'_> {
    /// Creates a new [`ContractConsensusTest`] instance.
    ///
    /// Initializes the test environment to:
    /// - Deploy `contract_code` under `contract_name` in each `deploy_epochs`
    /// - Call `function_name` with `function_args` in each `call_epochs`
    /// - Track all contract instances per epoch and Clarity version
    /// - Precompute block counts per epoch for stable chain simulation
    ///
    /// # Arguments
    ///
    /// * `test_name` - Unique identifier for the test run (used in logging and snapshots)
    /// * `initial_balances` - Initial STX balances for principals (e.g., faucet, users)
    /// * `deploy_epochs` - List of epochs where contract deployment should occur
    /// * `call_epochs` - List of epochs where function calls should be executed
    /// * `contract_name` - Base name for deployed contracts (versioned suffixes added automatically)
    /// * `contract_code` - Clarity source code of the contract
    /// * `function_name` - Contract function to test
    /// * `function_args` - Arguments passed to `function_name` on every call
    /// * `clarity_versions` - List of Clarity versions to include in testing. For each epoch to test, at least one clarity version must be available.
    /// * `setup_contracts` - Deployed before the deploy/call blocks: in the first epoch, or in the
    ///   epoch pinned with `with_epoch` (which may predate the deploy epochs).
    ///
    /// # Panics
    ///
    /// - If `deploy_epochs` is empty.
    /// - If any `call_epoch` is less than the minimum `deploy_epoch`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        test_name: &str,
        initial_balances: Vec<(PrincipalData, u64)>,
        deploy_epochs: &[StacksEpochId],
        call_epochs: &[StacksEpochId],
        contract_name: &str,
        contract_code: &str,
        function_name: &str,
        function_args: &[ClarityValue],
        mut clarity_versions: &[ClarityVersion],
        setup_contracts: &[SetupContract],
    ) -> Self {
        assert!(
            !deploy_epochs.is_empty(),
            "At least one deploy epoch is required"
        );

        // If not specified, enable all clarity versions.
        if clarity_versions.is_empty() {
            clarity_versions = ClarityVersion::ALL;
        }

        for epoch in deploy_epochs {
            let supported_versions = clarity_versions_for_epoch(*epoch);
            assert!(
                supported_versions
                    .iter()
                    .any(|version| clarity_versions.contains(version)),
                "Epoch {epoch} does not have any of the requested Clarity versions available. \
                 Requested: {:?}. Supported for this epoch: {:?}",
                clarity_versions,
                supported_versions,
            );
        }
        let min_deploy_epoch = deploy_epochs.iter().min().unwrap();
        assert!(
            call_epochs.iter().all(|e| e >= min_deploy_epoch),
            "All call epochs must be >= the minimum deploy epoch"
        );

        // Build epoch_blocks map based on deploy and call epochs
        let mut num_blocks_per_epoch: HashMap<StacksEpochId, u64> = HashMap::new();
        let mut contract_deploys_per_epoch: HashMap<StacksEpochId, Vec<(String, ClarityVersion)>> =
            HashMap::new();
        let mut contract_calls_per_epoch: HashMap<StacksEpochId, Vec<String>> = HashMap::new();
        let mut contract_names = vec![];
        let mut setup_contracts_per_epoch: HashMap<StacksEpochId, Vec<SetupContract>> =
            HashMap::new();

        let mut epoch_candidates: BTreeSet<StacksEpochId> = deploy_epochs.iter().copied().collect();
        epoch_candidates.extend(call_epochs.iter().copied());
        let default_setup_epoch = *epoch_candidates
            .iter()
            .next()
            .expect("deploy_epochs guarantees at least one epoch");

        for contract in setup_contracts {
            // Deploy the setup contracts in the first epoch if not specified.
            let deploy_epoch = contract.deploy_epoch.unwrap_or(default_setup_epoch);
            if let Some(version) = contract.clarity_version {
                // A pin where versioned deploys are rejected would fail the whole
                // block at precheck; fail fast with the reason instead.
                assert!(
                    !deploy_epoch.rejects_versioned_smart_contracts(),
                    "Setup contract {} pins {version} at {deploy_epoch}, which rejects versioned deploys",
                    contract.name
                );
            }
            // Get the default Clarity version for the epoch of the contract if not specified.
            let clarity_version = contract.clarity_version.or_else(|| {
                deploys_can_pin_version(deploy_epoch)
                    .then(|| ClarityVersion::default_for_epoch(deploy_epoch))
            });
            let mut contract = contract.clone();
            contract.deploy_epoch = Some(deploy_epoch);
            contract.clarity_version = clarity_version;
            setup_contracts_per_epoch
                .entry(deploy_epoch)
                .or_default()
                .push(contract);
        }

        // Combine and sort unique epochs
        let mut all_epochs: BTreeSet<StacksEpochId> = epoch_candidates;
        all_epochs.extend(setup_contracts_per_epoch.keys().copied());

        // Precompute contract names and block counts
        for epoch in &all_epochs {
            let mut num_blocks = 0;

            if let Some(contracts) = setup_contracts_per_epoch.get(epoch) {
                num_blocks += contracts.len() as u64;
            }

            if deploy_epochs.contains(epoch) {
                let clarity_versions_per_epoch = clarity_versions_for_epoch(*epoch);
                // Keep only the clarity versions that are in the clarity_versions include list.
                let versions_iter = clarity_versions_per_epoch
                    .iter()
                    .filter(|v| clarity_versions.contains(v));

                let epoch_name = format!("Epoch{}", epoch.to_string().replace('.', "_"));

                // Each deployment is a separate TestBlock
                for &version in versions_iter {
                    let version_tag = version.to_string().replace(' ', "");
                    let name = format!("{contract_name}-{epoch_name}-{version_tag}");
                    contract_deploys_per_epoch
                        .entry(*epoch)
                        .or_default()
                        .push((name.clone(), version));
                    contract_names.push(name.clone());
                    num_blocks += 1;
                }
            }

            if call_epochs.contains(epoch) {
                // Each call is a separate TestBlock
                for name in &contract_names {
                    // Each call is a separate TestBlock
                    contract_calls_per_epoch
                        .entry(*epoch)
                        .or_default()
                        .push(name.clone());
                    num_blocks += 1;
                }
            }
            if num_blocks > 0 {
                num_blocks_per_epoch.insert(*epoch, num_blocks);
            }
        }

        Self {
            tx_factory: TestTxFactory::new(CHAIN_ID_TESTNET),
            chain: ConsensusChain::new(test_name, initial_balances, num_blocks_per_epoch),
            contract_addr: to_addr(&FAUCET_PRIV_KEY),
            contract_deploys_per_epoch,
            contract_calls_per_epoch,
            contract_code: contract_code.to_string(),
            function_name: function_name.to_string(),
            function_args: function_args.to_vec(),
            setup_contracts_per_epoch,
            all_epochs,
        }
    }

    /// Generates a transaction, appends it to a new test block, and executes the block.
    ///
    /// If the transaction succeeds, this function automatically increments the sender's
    /// nonce for subsequent transactions.
    ///
    /// # Arguments
    ///
    /// - `tx_spec`: The transaction specification to generate and execute.
    /// - `is_naka_block`: Whether this block is mined under Nakamoto consensus rules.
    ///
    /// # Returns
    ///
    /// The [`ExpectedResult`] of block execution (success/failure with VM output)
    fn append_tx_block(&mut self, tx_spec: &TestTxSpec, is_naka_block: bool) -> ExpectedResult {
        let tx = self.tx_factory.generate_tx(tx_spec);
        let block = TestBlock {
            transactions: vec![tx],
        };

        let result = self.chain.append_block(block, is_naka_block);

        if let ExpectedResult::Success(_) = result {
            self.tx_factory.increase_nonce_for_tx(tx_spec);
        }

        result
    }

    /// Deploys prerequisite contracts scheduled for the given epoch.
    /// Panics if the deployment fails.
    fn deploy_setup_contracts(&mut self, epoch: StacksEpochId) {
        let Some(contracts) = self.setup_contracts_per_epoch.get(&epoch).cloned() else {
            return;
        };

        let is_naka_block = epoch.uses_nakamoto_blocks();
        contracts.into_iter().for_each(|contract| {
            self.chain.consume_pre_naka_prepare_phase();
            let result = self.append_tx_block(
                &TestTxSpec::ContractDeploy {
                    sender: &FAUCET_PRIV_KEY,
                    name: &contract.name,
                    code: &contract.code,
                    clarity_version: contract.clarity_version,
                },
                is_naka_block,
            );
            match result {
                ExpectedResult::Success(ref output) => {
                    assert_eq!(
                        output.transactions.len(),
                        1,
                        "Expected 1 transaction for setup contract {}, got {}",
                        contract.name,
                        output.transactions.len()
                    );
                    let tx_output = &output.transactions.first().unwrap();
                    assert_eq!(
                        tx_output.return_type,
                        ClarityValue::Response(ResponseData {
                            committed: true,
                            data: Box::new(ClarityValue::Bool(true)),
                        }),
                        "Setup contract {} failed to deploy: got {:?}",
                        contract.name,
                        tx_output
                    );
                    assert!(
                        tx_output.vm_error.is_none(),
                        "Expected no VM error for setup contract {}, got {:?}",
                        contract.name,
                        tx_output.vm_error
                    );
                }
                ExpectedResult::Failure(error) => {
                    panic!(
                        "Setup contract {} deployment failed: {error:?}",
                        contract.name
                    );
                }
            }
        });
    }

    /// Deploys all contract versions scheduled for the given epoch.
    ///
    /// For each Clarity version supported in the epoch:
    /// - Generates a unique contract name (e.g., `my-contract-Epoch30-Clarity3`)
    /// - Deploys in a **separate block**
    /// - Uses `None` for Clarity version in pre-2.1 epochs (behaviour defaults to Clarity 1)
    ///
    /// # Returns
    /// A vector of [`ExpectedResult`] values, one per deployment block.
    fn deploy_contracts(&mut self, epoch: StacksEpochId) -> Vec<ExpectedResult> {
        let Some(contract_names) = self.contract_deploys_per_epoch.get(&epoch) else {
            warn!("No contract deployments found for {epoch}.");
            return vec![];
        };

        let is_naka_block = epoch.uses_nakamoto_blocks();
        contract_names
            .clone()
            .iter()
            .map(|(name, version)| {
                // Epochs that reject versioned deploys (before 2.1, from 4.1)
                // deploy unversioned and run as the epoch default.
                let clarity_version = deploys_can_pin_version(epoch).then_some(*version);
                self.chain.consume_pre_naka_prepare_phase();
                self.append_tx_block(
                    &TestTxSpec::ContractDeploy {
                        sender: &FAUCET_PRIV_KEY,
                        name,
                        code: &self.contract_code.clone(),
                        clarity_version,
                    },
                    is_naka_block,
                )
            })
            .collect()
    }

    /// Executes the test function on **all** contracts deployed in the given epoch.
    ///
    /// Each call occurs in a **separate block** to isolate side effects and enable
    /// fine-grained snapshot assertions. All prior deployments (even from earlier epochs)
    /// are callable if they exist in the chain state.
    ///
    /// # Arguments
    ///
    /// - `epoch`: The epoch in which to perform contract calls.
    ///
    /// # Returns
    ///
    /// A Vec<['ExpectedResult`]> with one entry per function call
    fn call_contracts(&mut self, epoch: StacksEpochId) -> Vec<ExpectedResult> {
        let Some(contract_names) = self.contract_calls_per_epoch.get(&epoch) else {
            warn!("No contract calls found for {epoch}.");
            return vec![];
        };

        let is_naka_block = epoch.uses_nakamoto_blocks();
        contract_names
            .clone()
            .iter()
            .map(|contract_name| {
                self.chain.consume_pre_naka_prepare_phase();
                self.append_tx_block(
                    &TestTxSpec::ContractCall {
                        sender: &FAUCET_PRIV_KEY,
                        contract_addr: &self.contract_addr.clone(),
                        contract_name,
                        function_name: &self.function_name.clone(),
                        args: &self.function_args.clone(),
                    },
                    is_naka_block,
                )
            })
            .collect()
    }

    /// Executes the full consensus test: deploy in [`Self::contract_deploys_per_epoch`], call in [`Self::contract_calls_per_epoch`].
    ///
    /// Processes epochs in **sorted order** using [`Self::all_epochs`]. For each epoch:
    /// - Advances the chain into the target epoch
    /// - Deploys contracts (if scheduled)
    /// - Executes function calls (if scheduled)
    ///
    /// # Execution Order Example
    ///
    /// Given at test instantiation:
    /// ```rust,ignore
    /// deploy_epochs = [Epoch20, Epoch30]
    /// call_epochs   = [Epoch30, Epoch31]
    /// ```
    ///
    /// The sequence is:
    /// 1. Enter Epoch 2.0 → Deploy `contract-v1`
    /// 2. Enter Epoch 3.0 → Deploy `contract-v1`, `contract-v2`, `contract-v3`
    /// 3. Enter Epoch 3.0 → Call function on all 4 deployed contracts
    /// 4. Enter Epoch 3.1 → Call function on all 4 deployed contracts
    ///
    /// # Returns
    ///
    /// A Vec<['ExpectedResult`]> with the outcome of each block for snapshot testing.
    pub fn run(mut self) -> Vec<ExpectedResult> {
        let mut results = Vec::new();

        // Process epochs in order
        for epoch in self.all_epochs.clone() {
            // Use the miner as the sender to prevent messing with the block transaction nonces of the deployer/callers
            let private_key = self.chain.test_chainstate.miner.nakamoto_miner_key();

            // Advance the chain into the target epoch
            self.chain
                .test_chainstate
                .advance_into_epoch(&private_key, epoch);

            // Differently from the deploy_contracts and call_contracts functions, setup contracts are expected to succeed.
            // Their receipt is not relevant to the test.
            self.deploy_setup_contracts(epoch);
            results.extend(self.deploy_contracts(epoch));
            results.extend(self.call_contracts(epoch));
        }

        results
    }
}

/// The type of transaction to create.
pub enum TestTxSpec<'a> {
    Transfer {
        from: &'a StacksPrivateKey,
        to: &'a PrincipalData,
        amount: u64,
    },
    ContractDeploy {
        sender: &'a StacksPrivateKey,
        name: &'a str,
        code: &'a str,
        clarity_version: Option<ClarityVersion>,
    },
    ContractCall {
        sender: &'a StacksPrivateKey,
        contract_addr: &'a StacksAddress,
        contract_name: &'a str,
        function_name: &'a str,
        args: &'a [ClarityValue],
    },
}

/// A helper to create transactions with incrementing nonces for each account.
pub struct TestTxFactory {
    /// Map of address to next nonce
    nonce_counter: HashMap<StacksAddress, u64>,
    /// The default chain ID to use for transactions
    default_chain_id: u32,
}

impl TestTxFactory {
    /// Creates a new [`TransactionFactory`] with the specified default chain ID.
    pub fn new(default_chain_id: u32) -> Self {
        Self {
            nonce_counter: HashMap::new(),
            default_chain_id,
        }
    }

    /// Manually increments the nonce for the sender of the specified transaction.
    ///
    /// This method should be called *after* a transaction has been successfully
    /// processed to ensure the factory uses the correct next nonce for subsequent
    /// transactions from the same sender.
    ///
    /// # Arguments
    ///
    /// * `tx_spec` - The original specification of the transaction whose sender's
    ///   nonce should be incremented.
    ///
    /// # Panics
    ///
    /// Panics if the sender's address is not found in the nonce counter map.
    pub fn increase_nonce_for_tx(&mut self, tx_spec: &TestTxSpec) {
        let sender_privk = match tx_spec {
            TestTxSpec::Transfer { from, .. } => from,
            TestTxSpec::ContractDeploy { sender, .. } => sender,
            TestTxSpec::ContractCall { sender, .. } => sender,
        };
        let address = StacksAddress::p2pkh(false, &StacksPublicKey::from_private(sender_privk));
        let nonce = self
            .nonce_counter
            .get_mut(&address)
            .unwrap_or_else(|| panic!("Nonce not found for address {address}"));
        *nonce += 1;
    }

    /// Generates a new transaction of the specified type.
    ///
    /// Arguments:
    /// - `tx_type`: The type of transaction to create.
    ///
    /// Returns:
    /// A [`StacksTransaction`] representing the created transaction.
    pub fn generate_tx(&mut self, tx_spec: &TestTxSpec) -> StacksTransaction {
        match tx_spec {
            TestTxSpec::Transfer { from, to, amount } => self.transfer(from, to, *amount),
            TestTxSpec::ContractDeploy {
                sender,
                name,
                code,
                clarity_version,
            } => self.contract_deploy(sender, name, code, *clarity_version),
            TestTxSpec::ContractCall {
                sender,
                contract_addr,
                contract_name,
                function_name,
                args,
            } => self.contract_call(sender, contract_addr, contract_name, function_name, args),
        }
    }

    /// Create a STX transfer transaction.
    ///
    /// Arguments:
    /// - `from`: The sender's private key.
    /// - `to`: The recipient's principal data.
    /// - `amount`: The amount of STX to transfer.
    ///
    /// Returns:
    /// A [`StacksTransaction`] representing the transfer.
    ///
    /// Note: The transaction fee is set to 180 micro-STX.
    pub fn transfer(
        &mut self,
        from: &StacksPrivateKey,
        to: &PrincipalData,
        amount: u64,
    ) -> StacksTransaction {
        let address = StacksAddress::p2pkh(false, &StacksPublicKey::from_private(from));
        let nonce = self.nonce_counter.entry(address).or_insert(0);
        make_stacks_transfer_tx(from, *nonce, 180, self.default_chain_id, to, amount)
    }

    /// Create a contract deployment transaction.
    ///
    /// Arguments:
    /// `sender`: The sender's private key.
    /// `name`: The name of the contract.
    /// `code`: The contract code as a string.
    ///
    /// Returns:
    /// A [`StacksTransaction`] representing the contract deployment.
    ///
    /// Note: The transaction fee is set based on the contract code length.
    pub fn contract_deploy(
        &mut self,
        sender: &StacksPrivateKey,
        name: &str,
        code: &str,
        clarity_version: Option<ClarityVersion>,
    ) -> StacksTransaction {
        let address = StacksAddress::p2pkh(false, &StacksPublicKey::from_private(sender));
        let nonce = self.nonce_counter.entry(address).or_insert(0);
        let tx_bytes = make_contract_publish_versioned(
            sender,
            *nonce,
            (code.len() * 100) as u64,
            self.default_chain_id,
            name,
            code,
            clarity_version,
        );
        StacksTransaction::consensus_deserialize(&mut tx_bytes.as_slice()).unwrap()
    }

    /// Create a contract call transaction.
    ///
    /// Arguments:
    /// `sender`: The sender's private key.
    /// `contract_addr`: The address of the contract.
    /// `contract_name`: The name of the contract.
    /// `function_name`: The name of the function to call.
    /// `args`: The arguments to pass to the function.
    ///
    /// Returns:
    /// A [`StacksTransaction`] representing the contract call.
    ///
    /// Note: The transaction fee is set to 200 micro-STX.
    pub fn contract_call(
        &mut self,
        sender: &StacksPrivateKey,
        contract_addr: &StacksAddress,
        contract_name: &str,
        function_name: &str,
        args: &[ClarityValue],
    ) -> StacksTransaction {
        let address = StacksAddress::p2pkh(false, &StacksPublicKey::from_private(sender));
        let nonce = self.nonce_counter.entry(address).or_insert(0);
        let tx_bytes = make_contract_call(
            sender,
            *nonce,
            200,
            self.default_chain_id,
            contract_addr,
            contract_name,
            function_name,
            args,
        );
        StacksTransaction::consensus_deserialize(&mut tx_bytes.as_slice()).unwrap()
    }
}

/// Wrapper around a list of [`ExpectedResult`] for
/// helping in writing consensus unit-tests when using macros.
pub struct ConsensusMacroUnitReport {
    expected_results: Vec<ExpectedResult>,
}

/// Wrapper around a smart-contract based tx (deploy or call)
/// helping in writing consensus unit-tests
pub struct ContractTxReport {
    /// the block epoch where this tx was included
    block_epoch: StacksEpochId,
    /// the epoch in which the smart contract was deployed
    contract_epoch: StacksEpochId,
    /// the clarity version used for the smart contract.
    contract_clarity: ClarityVersion,
    /// the tx result
    outcome: TxOutcome,
}

/// Describe the tx result
pub enum TxOutcome {
    /// In case the tx included in an accepted block, it contains the relevant tx output
    BlockAccepted(ExpectedTransactionOutput),
    /// In case the tx evaluated in a rejected block, it contains the block-level error
    BlockRejected(String),
}

impl ContractTxReport {
    /// Whether this tx was executed successfully (no vm errors).
    /// Independent of whether the returned Response is ok or err.
    pub fn executed(&self) -> bool {
        matches!(&self.outcome, TxOutcome::BlockAccepted(t) if t.vm_error.is_none())
    }

    /// The tx has been executed and related state changes committed.
    pub fn committed(&self) -> bool {
        self.executed()
            && matches!(
                &self.outcome,
                TxOutcome::BlockAccepted(t)
                    if matches!(
                        &t.return_type,
                        ClarityValue::Response(r) if r.committed
                    )
            )
    }

    /// Whether this tx failed at the VM level in an accepted block.
    pub fn failed(&self) -> bool {
        matches!(&self.outcome, TxOutcome::BlockAccepted(t) if t.vm_error.is_some())
    }

    /// Return the tx result if included in an accepted block,
    /// panics otherwise
    pub fn return_value(&self) -> &ClarityValue {
        match &self.outcome {
            TxOutcome::BlockAccepted(t) => &t.return_type,
            TxOutcome::BlockRejected(err) => {
                panic!("block rejected tx has no result: {err}")
            }
        }
    }

    /// Return the tx execution cost if included in an accepted block,
    /// panics otherwise.
    pub fn cost(&self) -> &ExecutionCost {
        match &self.outcome {
            TxOutcome::BlockAccepted(t) => &t.cost,
            TxOutcome::BlockRejected(err) => {
                panic!("block rejected tx has no cost: {err}")
            }
        }
    }

    /// Return the `vm error` in case of block accepted tx,
    /// panics otherwise.
    pub fn vm_error(&self) -> Option<&str> {
        match &self.outcome {
            TxOutcome::BlockAccepted(t) => t.vm_error.as_deref(),
            TxOutcome::BlockRejected(_) => panic!("block has been rejected!"),
        }
    }

    /// Return the epoch in which the smart contract was deployed.
    pub fn contract_epoch(&self) -> &StacksEpochId {
        &self.contract_epoch
    }

    /// Return the clarity version used for the smart contract.
    pub fn contract_clarity(&self) -> &ClarityVersion {
        &self.contract_clarity
    }

    /// Return the epoch where the block containing this tx was executed.
    pub fn block_epoch(&self) -> &StacksEpochId {
        &self.block_epoch
    }

    /// Whether the block containing this tx was rejected.
    pub fn block_rejected(&self) -> bool {
        matches!(&self.outcome, TxOutcome::BlockRejected(_))
    }

    /// Return the block rejected error, panics otherwise.
    pub fn block_error(&self) -> &str {
        match &self.outcome {
            TxOutcome::BlockAccepted(_) => panic!("block has been accepted!"),
            TxOutcome::BlockRejected(err) => err,
        }
    }
}

impl std::fmt::Debug for ContractTxReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TxReport {{ block_epoch={}, contract_epoch={}, contract_clarity={:?}, payload: ",
            self.block_epoch, self.contract_epoch, self.contract_clarity
        )?;

        match &self.outcome {
            TxOutcome::BlockAccepted(t) => {
                match &t.tx {
                    Some(TransactionPayload::SmartContract(
                        TransactionSmartContract { name, code_body: _ },
                        clarity_version,
                    )) => {
                        write!(
                            f,
                            "SmartContract(name: {}, clarity_version: {:?})",
                            name, clarity_version
                        )?
                    }
                    Some(TransactionPayload::ContractCall(TransactionContractCall {
                        address,
                        contract_name,
                        function_name,
                        function_args,
                    })) => {
                        write!(
                            f,
                            "ContractCall(address: {}, contract_name: {}, function_name: {}, function_args: {:?})",
                            address, contract_name, function_name, function_args
                        )?
                    }
                    _ => panic!("Tx format not managed for {:?}", t.tx),
                }
            }
            TxOutcome::BlockRejected(err) => write!(f, "BlockRejected({})", err)?,
        }

        write!(f, " }}")
    }
}

/// Parses the epoch and Clarity version encoded in a mangled contract name.
///
/// Contract names in this format are generated by consensus test macros built
/// on top of [`ContractConsensusTest`]. The mangled name format is:
/// `<name>-Epoch<epoch>-Clarity<version>`
///
/// NOTE: This format dependency could be avoided, adding some kind of meta-data
/// to the TestBlock and/or attempted transactions.
fn inner_parse_epoch_clarity(contract_name: &str) -> Option<(StacksEpochId, ClarityVersion)> {
    let (_, rest) = contract_name.rsplit_once("-Epoch")?;
    let (epoch_raw, clarity_raw) = rest.split_once("-Clarity")?;
    let epoch: StacksEpochId = epoch_raw.replace('_', ".").parse().ok()?;
    let clarity: ClarityVersion = format!("Clarity{clarity_raw}").parse().ok()?;
    Some((epoch, clarity))
}

/// Convenient wrapper for [`inner_parse_epoch_clarity`].
fn parse_epoch_clarity_or_panic(contract_name: &str) -> (StacksEpochId, ClarityVersion) {
    inner_parse_epoch_clarity(contract_name).unwrap_or_else(|| {
        panic!(
            "Contract name `{contract_name}` does not match the \
            `-Epoch{{X_Y}}-Clarity{{N}}` naming convention"
        )
    })
}

impl ConsensusMacroUnitReport {
    /// Creates a new report from a non-empty set of expected results.
    pub fn new(expected_results: Vec<ExpectedResult>) -> Self {
        assert!(
            !expected_results.is_empty(),
            "expected result vec cannot be empty!"
        );
        Self { expected_results }
    }

    /// Returns the raw [`ExpectedResult`]s associated with this report.
    pub fn get_expected_results(&self) -> &[ExpectedResult] {
        &self.expected_results
    }

    /// Returns `true` if all evaluated blocks were accepted.
    pub fn all_blocks_accepted(&self) -> bool {
        self.expected_results
            .iter()
            .all(|r| matches!(r, ExpectedResult::Success(_)))
    }

    /// Collects reports for all transactions whose payload yields a
    /// [`ContractName`] via `get_contract_name`. The contract name is parsed to derive the
    /// target epoch and clarity version of the report.
    fn collect_tx_reports<F>(&self, get_contract_name: F) -> Vec<ContractTxReport>
    where
        F: Fn(&TransactionPayload) -> Option<&ContractName>,
    {
        let mut tx_reports = Vec::new();
        for result in &self.expected_results {
            match result {
                ExpectedResult::Success(block) => {
                    for tx in &block.transactions {
                        let Some(name) = tx.tx.as_ref().and_then(&get_contract_name) else {
                            continue;
                        };
                        let (target_epoch, target_clarity) =
                            parse_epoch_clarity_or_panic(&name.to_string());
                        tx_reports.push(ContractTxReport {
                            block_epoch: block.evaluated_epoch,
                            contract_epoch: target_epoch,
                            contract_clarity: target_clarity,
                            outcome: TxOutcome::BlockAccepted(tx.clone()),
                        });
                    }
                }
                ExpectedResult::Failure(failure) => {
                    for payload in &failure.attempted_txs {
                        let Some(name) = get_contract_name(payload) else {
                            continue;
                        };
                        let (target_epoch, target_clarity) =
                            parse_epoch_clarity_or_panic(&name.to_string());
                        tx_reports.push(ContractTxReport {
                            block_epoch: failure.evaluated_epoch,
                            contract_epoch: target_epoch,
                            contract_clarity: target_clarity,
                            outcome: TxOutcome::BlockRejected(failure.error.clone()),
                        });
                    }
                }
            }
        }
        assert!(!tx_reports.is_empty(), "tx reports cannot be empty!");
        tx_reports
    }

    /// Collects reports for all smart-contract deployment transactions.
    pub fn contract_deploys(&self) -> Vec<ContractTxReport> {
        self.collect_tx_reports(|p| match p {
            TransactionPayload::SmartContract(sc, _) => Some(&sc.name),
            _ => None,
        })
    }

    /// Collects reports for all smart-contract call transactions.
    pub fn contract_calls(&self) -> Vec<ContractTxReport> {
        self.collect_tx_reports(|p| match p {
            TransactionPayload::ContractCall(cc) => Some(&cc.contract_name),
            _ => None,
        })
    }

    /// Writes a snapshot file to the system temp directory with `file_name`,
    /// providing a full overview of the consensus test result for debugging purposes.
    pub fn dump_snapshot(&self, file_name: &str) {
        let mut settings = insta::Settings::clone_current();
        settings.set_snapshot_path(std::env::temp_dir());
        settings.set_prepend_module_to_snapshot(false);

        settings.bind(|| {
            // just in case the source is the `function_name!` macro
            let file_name = file_name.replace("::", "_");
            insta::assert_ron_snapshot!(file_name, self.get_expected_results());
        });
    }
}

macro_rules! contract_call_consensus_unit_test {
    (
        contract_name: $contract_name:expr,
        contract_code: $contract_code:expr,
        function_name: $function_name:expr,
        function_args: $function_args:expr,
        $(deploy_epochs: $deploy_epochs:expr,)?
        $(call_epochs: $call_epochs:expr,)?
        $(clarity_versions: $clarity_versions:expr,)?
        $(setup_contracts: $setup_contracts:expr,)?
    ) => {{
        // Handle deploy_epochs parameter (default to every epoch from 2.0 up to the
        // latest epoch under test if not provided, so excluded epochs such as 4.0 are
        // never deployed in; see `tested_epochs_since`).
        let __contract_call_default_deploy_epochs = $crate::chainstate::tests::consensus::tested_epochs_since(clarity::types::StacksEpochId::Epoch20);
        let __contract_call_deploy_epochs: &[clarity::types::StacksEpochId] = &__contract_call_default_deploy_epochs;
        $(let __contract_call_deploy_epochs: &[clarity::types::StacksEpochId] = $deploy_epochs;)?

        // Handle call_epochs parameter (default to EPOCHS_TO_TEST if not provided)
        let __contract_call_epochs = $crate::chainstate::tests::consensus::EPOCHS_TO_TEST;
        $(let __contract_call_epochs = $call_epochs;)?
        let __contract_call_setup_contracts: &[$crate::chainstate::tests::consensus::SetupContract] = &[];
        $(let __contract_call_setup_contracts = $setup_contracts;)?
        let __contract_call_clarity_versions: &[clarity::vm::ClarityVersion] =
            clarity::vm::ClarityVersion::ALL;
        $(let __contract_call_clarity_versions = $clarity_versions;)?
        let contract_test = $crate::chainstate::tests::consensus::ContractConsensusTest::new(
            function_name!(),
            vec![],
            __contract_call_deploy_epochs,
            __contract_call_epochs,
            $contract_name,
            $contract_code,
            $function_name,
            $function_args,
            __contract_call_clarity_versions,
            __contract_call_setup_contracts,
        );
        let result = contract_test.run();
        $crate::chainstate::tests::consensus::ConsensusMacroUnitReport::new(result)
    }};
}
pub(crate) use contract_call_consensus_unit_test;

/// Generates a consensus test body for executing a contract function across multiple Stacks epochs.
///
/// This macro automates both contract deployment and function invocation across different
/// epochs and Clarity versions.
/// It simplifies the setup of consensus-critical tests involving versioned smart contracts.
///
/// # Behavior
///
/// - **Deployment:** Deploys `contract_code` in each epoch specified in `deploy_epochs`
///   for every applicable [`ClarityVersion`].
/// - **Execution:** Calls `function_name` in each epoch from `call_epochs` on all previously
///   deployed contract instances.
/// - **Structure:** Each deployment and function call is executed in its own block, ensuring
///   clear separation between transactions.
///
/// # Arguments
///
/// * `contract_name` — The name of the contract.
/// * `contract_code` — The Clarity source code for the contract.
/// * `function_name` — The public function to call.
/// * `function_args` — Function arguments, provided as a slice of [`ClarityValue`].
/// * `deploy_epochs` — *(optional)* Epochs in which to deploy the contract. Defaults to every epoch from 2.0 up to the latest epoch under test (see [`tested_epochs_since`]).
/// * `call_epochs` — *(optional)* Epochs in which to call the function. Defaults to [`EPOCHS_TO_TEST`].
/// * `clarity_versions` — *(optional)* Clarity versions to include in testing. For each epoch to test, at least one clarity version must be available. Defaults to [`ClarityVersion::ALL`] (all versions tested).
/// * `setup_contracts` — *(optional)* Slice of [`SetupContract`] values to deploy once before the main contract logic.
///
/// # Example
///
/// ```rust,ignore
/// #[test]
/// fn test_my_contract_call_consensus() {
///     contract_call_consensus_snap_test!(
///         contract_name: "my-contract",
///         contract_code: "
///             (define-public (get-message)
///                 (contract-call? .dependency.foo))",
///         function_name: "get-message",
///         function_args: &[],
///         setup_contracts: &[SetupContract::new(
///             "dependency",
///             "(define-public (foo) (ok \"hello\"))",
///         )],
///     );
/// }
/// ```
macro_rules! contract_call_consensus_snap_test {
    ($($tt:tt)*) => {{
        let result = $crate::chainstate::tests::consensus::contract_call_consensus_unit_test! {
            $($tt)*
        };
        insta::assert_ron_snapshot!(result.get_expected_results());
    }};
}
pub(crate) use contract_call_consensus_snap_test;

macro_rules! contract_deploy_consensus_unit_test {
    (
        contract_name: $contract_name:expr,
        contract_code: $contract_code:expr,
        $(deploy_epochs: $deploy_epochs:expr,)?
        $(clarity_versions: $clarity_versions:expr,)?
        $(setup_contracts: $setup_contracts:expr,)?
    ) => {{
        // Deploy-only tests default to deploying in `EPOCHS_TO_TEST` (the current epoch
        // under test), unlike call tests which deploy across every epoch since 2.0.
        let __contract_deploy_epochs = $crate::chainstate::tests::consensus::EPOCHS_TO_TEST;
        $(let __contract_deploy_epochs = $deploy_epochs;)?
        $crate::chainstate::tests::consensus::contract_call_consensus_unit_test!(
            contract_name: $contract_name,
            contract_code: $contract_code,
            function_name: "",   // No function calls, just deploys
            function_args: &[],  // No function calls, just deploys
            deploy_epochs: __contract_deploy_epochs,
            call_epochs: &[],    // No function calls, just deploys
            $(clarity_versions: $clarity_versions,)?
            $(setup_contracts: $setup_contracts,)?
        )
    }};
}
pub(crate) use contract_deploy_consensus_unit_test;

/// Generates a consensus test body for contract deployment across multiple Stacks epochs.
///
/// This macro automates deploying a contract across different Stacks epochs and
/// Clarity versions. It is primarily used for consensus-critical testing of contract
/// deployment behavior.
///
/// # Behavior
///
/// - **Deployment:** Deploys `contract_code` in each epoch specified by `deploy_epochs`
///   for all applicable [`ClarityVersion`]s.
/// - **Structure:** Each deployment is executed in its own block, ensuring clear
///   separation between transactions.
///
/// # Arguments
///
/// * `contract_name` — Name of the contract being tested.
/// * `contract_code` — The Clarity source code of the contract.
/// * `deploy_epochs` — *(optional)* Epochs in which to deploy the contract. Defaults to [`EPOCHS_TO_TEST`].
/// * `clarity_versions` — *(optional)* Clarity versions to include in testing. For each epoch to test, at least one clarity version must be available. Defaults to [`ClarityVersion::ALL`] (all versions tested).
/// * `setup_contracts` — *(optional)* Slice of [`SetupContract`] values to deploy before the main contract.
///
/// # Example
///
/// ```rust,ignore
/// #[test]
/// fn test_my_contract_deploy_consensus() {
///     contract_deploy_consensus_snap_test!(
///         deploy_test,
///         contract_name: "my-contract",
///         contract_code: "(define-public (init) (ok true))",
///     );
/// }
/// ```
macro_rules! contract_deploy_consensus_snap_test {
    ($($tt:tt)*) => {{
        let result = $crate::chainstate::tests::consensus::contract_deploy_consensus_unit_test! {
            $($tt)*
        };
        insta::assert_ron_snapshot!(result.get_expected_results());
    }};
}
pub(crate) use contract_deploy_consensus_snap_test;

/// Contract deployment that must occur before `contract_call_consensus_snap_test!` or `contract_deploy_consensus_snap_test!` runs its own logic.
///
/// These setups are useful when the primary contract references other contracts (traits, functions, etc.)
/// that need to exist ahead of time with deterministic names and versions.
#[derive(Clone, Debug)]
pub struct SetupContract {
    /// Contract name that should be deployed (no macro suffixes applied).
    pub name: String,
    /// Source code for the supporting contract.
    pub code: String,
    /// Optional Clarity version for this contract.
    pub clarity_version: Option<ClarityVersion>,
    /// Optional epoch for this contract.
    pub deploy_epoch: Option<StacksEpochId>,
}

impl SetupContract {
    /// Creates a new SetupContract with default deployment settings.
    ///
    /// By default, the contract will deploy in the first epoch used by the test and with the
    /// default Clarity version for that epoch.
    pub fn new(name: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            code: code.into(),
            clarity_version: None,
            deploy_epoch: None,
        }
    }

    /// Override the epoch where this setup contract should deploy.
    pub fn with_epoch(mut self, epoch: StacksEpochId) -> Self {
        self.deploy_epoch = Some(epoch);
        self
    }

    /// Override the Clarity version used to deploy this setup contract.
    pub fn with_clarity_version(mut self, version: ClarityVersion) -> Self {
        self.clarity_version = Some(version);
        self
    }
}

// Just a namespace for utilities for writing consensus tests
pub struct ConsensusUtils;

impl ConsensusUtils {
    pub fn new_deploy_tx(
        nonce: u64,
        contract_name: &str,
        contract_code: &str,
        clarity_version: Option<ClarityVersion>,
    ) -> StacksTransaction {
        let deploy_tx = make_contract_publish_versioned(
            &FAUCET_PRIV_KEY,
            nonce,
            contract_code.len() as u64 * 100,
            CHAIN_ID_TESTNET,
            contract_name,
            contract_code,
            clarity_version,
        );
        StacksTransaction::consensus_deserialize(&mut deploy_tx.as_slice()).unwrap()
    }

    /// A 1 uSTX transfer from the faucet, for blocks that need any transaction.
    pub fn new_transfer_tx(nonce: u64) -> StacksTransaction {
        let recipient = StacksAddress::burn_address(false).into();
        make_stacks_transfer_tx(
            &FAUCET_PRIV_KEY,
            nonce,
            200,
            CHAIN_ID_TESTNET,
            &recipient,
            1,
        )
    }

    pub fn new_call_tx(nonce: u64, contract_name: &str, funct_name: &str) -> StacksTransaction {
        let call_tx = make_contract_call(
            &FAUCET_PRIV_KEY,
            nonce,
            200,
            CHAIN_ID_TESTNET,
            &to_addr(&FAUCET_PRIV_KEY),
            contract_name,
            funct_name,
            &[],
        );
        StacksTransaction::consensus_deserialize(&mut call_tx.as_slice()).unwrap()
    }

    /// Like `new_call_tx` but accepts function arguments.
    pub fn new_call_tx_with_args(
        nonce: u64,
        contract_name: &str,
        funct_name: &str,
        args: &[ClarityValue],
    ) -> StacksTransaction {
        make_contract_call_tx(
            &FAUCET_PRIV_KEY,
            nonce,
            200,
            CHAIN_ID_TESTNET,
            &to_addr(&FAUCET_PRIV_KEY),
            ContractName::try_from(contract_name.to_string()).unwrap(),
            ClarityName::try_from(funct_name.to_string()).unwrap(),
            args,
        )
    }

    /// Build a contract-call transaction with custom post-condition mode and
    /// post-conditions.
    pub fn new_call_tx_with_postconds(
        nonce: u64,
        contract_name: &str,
        funct_name: &str,
        args: &[ClarityValue],
        mode: TransactionPostConditionMode,
        postconds: Vec<TransactionPostCondition>,
    ) -> StacksTransaction {
        let payload = TransactionContractCall {
            address: FAUCET_ADDRESS.clone(),
            contract_name: ContractName::try_from(contract_name.to_string()).unwrap(),
            function_name: ClarityName::try_from(funct_name.to_string()).unwrap(),
            function_args: args.to_vec(),
        };

        let mut unsigned_tx = make_unsigned_tx(
            payload.into(),
            &FAUCET_PRIV_KEY,
            None,
            nonce,
            None,
            200,
            CHAIN_ID_TESTNET,
            TransactionAnchorMode::OnChainOnly,
            TransactionVersion::Testnet,
        );
        unsigned_tx.post_condition_mode = mode;
        unsigned_tx.post_conditions = postconds;

        let mut tx_signer = StacksTransactionSigner::new(&unsigned_tx);
        tx_signer.sign_origin(&FAUCET_PRIV_KEY).unwrap();
        tx_signer.get_tx().unwrap()
    }
}

#[test]
fn test_append_empty_blocks() {
    let empty_test_blocks = vec![TestBlock {
        transactions: vec![],
    }];
    let mut epoch_blocks = HashMap::new();
    for epoch in EPOCHS_TO_TEST {
        epoch_blocks.insert(*epoch, empty_test_blocks.clone());
    }

    let result = ConsensusTest::new(function_name!(), vec![], epoch_blocks).run();
    insta::assert_ron_snapshot!(result);
}

/// A block with one STX transfer from the faucet.
fn transfer_block(nonce: u64) -> TestBlock {
    TestBlock {
        transactions: vec![ConsensusUtils::new_transfer_tx(nonce)],
    }
}

/// Tenure-start blocks report only their own transactions, and extension blocks
/// and later tenures build on them, also across a reward cycle.
#[test]
fn test_append_tenure_start_blocks() {
    let mut chain = ConsensusChain::new_in_epoch(function_name!(), max_tested_epoch());
    let contract = QualifiedContractIdentifier::new(
        FAUCET_ADDRESS.clone().into(),
        ContractName::try_from("tenure".to_string()).unwrap(),
    );
    let deploy = ConsensusUtils::new_deploy_tx(
        0,
        &contract.name,
        "(define-read-only (height) tenure-height)",
        None,
    );
    let ExpectedResult::Success(start) = chain.append_tenure_start_block(TestBlock {
        transactions: vec![deploy],
    }) else {
        panic!("the first tenure-start block was rejected");
    };
    assert_eq!(start.transactions.len(), 1);
    let first_tenure = chain.eval_read_only_at_tip(&contract, "(height)");

    let reward_cycle_length = u64::from(
        chain
            .test_chainstate
            .config
            .burnchain
            .pox_constants
            .reward_cycle_length,
    );
    for tenure in 1..=reward_cycle_length {
        let start = chain.append_tenure_start_block(transfer_block(2 * tenure - 1));
        assert!(matches!(start, ExpectedResult::Success(_)), "{start:?}");
        let extension = chain.append_block(transfer_block(2 * tenure), true);
        assert!(
            matches!(extension, ExpectedResult::Success(_)),
            "{extension:?}"
        );
    }
    let last_tenure = chain.eval_read_only_at_tip(&contract, "(height)");
    assert_eq!(
        last_tenure.expect_u128().unwrap(),
        first_tenure.expect_u128().unwrap() + u128::from(reward_cycle_length)
    );
}

/// After a rejected tenure-start block, the next tenure builds on the last
/// accepted block.
#[test]
fn test_append_tenure_start_block_after_rejected_one() {
    let mut chain = ConsensusChain::new_in_epoch(function_name!(), max_tested_epoch());
    let height = chain.tip().stacks_block_height;

    // The faucet's next nonce is 0.
    let rejected = chain.append_tenure_start_block(transfer_block(1));
    assert!(
        matches!(rejected, ExpectedResult::Failure(_)),
        "{rejected:?}"
    );
    let start = chain.append_tenure_start_block(transfer_block(0));
    assert!(matches!(start, ExpectedResult::Success(_)), "{start:?}");
    assert_eq!(chain.tip().stacks_block_height, height + 1);
    let extension = chain.append_block(transfer_block(1), true);
    assert!(
        matches!(extension, ExpectedResult::Success(_)),
        "{extension:?}"
    );
}

#[test]
fn test_mine_into_first_pox_5_reward_cycle() {
    let mut num_blocks_per_epoch = HashMap::new();
    num_blocks_per_epoch.insert(StacksEpochId::Epoch40, 1);
    let mut chain = ConsensusChain::new(function_name!(), vec![], num_blocks_per_epoch);
    let miner_key = chain.test_chainstate.miner.nakamoto_miner_key();
    chain
        .test_chainstate
        .advance_into_epoch(&miner_key, StacksEpochId::Epoch40);

    let first_waterfall_height = chain.test_chainstate.advance_to_first_pox_5_waterfall();

    assert_first_pox_5_waterfall_signer_set(&mut chain, first_waterfall_height);
}

#[test]
fn test_mine_into_first_pox_5_reward_cycle_with_multiple_signer_keys() {
    let (test_signers, test_stackers) = TestStacker::multi_signing_set(&[0, 0, 1, 2, 2, 2]);
    let configured_signer_keys = test_stackers
        .iter()
        .map(|stacker| stacker.signer_public_key().to_bytes_compressed())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        configured_signer_keys.len(),
        3,
        "This fixture must exercise three independent PoX-5 signer-key groups"
    );
    let mut num_blocks_per_epoch = HashMap::new();
    num_blocks_per_epoch.insert(StacksEpochId::Epoch40, 1);
    let mut chain = ConsensusChain::new_with_signing_set(
        function_name!(),
        vec![],
        num_blocks_per_epoch,
        test_signers,
        test_stackers,
    );
    let miner_key = chain.test_chainstate.miner.nakamoto_miner_key();
    chain
        .test_chainstate
        .advance_into_epoch(&miner_key, StacksEpochId::Epoch40);

    let first_waterfall_height = chain.test_chainstate.advance_to_first_pox_5_waterfall();

    assert_first_pox_5_waterfall_signer_set(&mut chain, first_waterfall_height);
}

/// Reaching the Waterfall cycle only proves mining did not error. Also assert
/// that PoX-5 signer-set calculation produced a genuine Waterfall reward set
/// with each configured signing key and its aggregate stake, rather than a
/// silently-empty or classic-PoX set.
fn assert_first_pox_5_waterfall_signer_set(
    chain: &mut ConsensusChain,
    first_waterfall_height: u64,
) {
    let burnchain = chain.test_chainstate.config.burnchain.clone();
    let waterfall_reward_cycle = burnchain
        .block_height_to_reward_cycle(first_waterfall_height)
        .expect("waterfall height must map to a reward cycle");
    let sortdb = chain.test_chainstate.sortdb.as_ref().unwrap();
    let sort_tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
    let (stacks_tip_ch, stacks_tip_bh) =
        SortitionDB::get_canonical_stacks_chain_tip_hash(sortdb.conn()).unwrap();
    let stacks_tip = StacksBlockId::new(&stacks_tip_ch, &stacks_tip_bh);
    let stacks_node = chain.test_chainstate.stacks_node.as_mut().unwrap();
    let reward_cycle_info = load_nakamoto_reward_set(
        waterfall_reward_cycle,
        &sort_tip.sortition_id,
        &burnchain,
        &mut stacks_node.chainstate,
        &stacks_tip,
        sortdb,
        &OnChainRewardSetProvider::new(),
    )
    .expect("Failed to load PoX-5 reward set")
    .expect("First PoX-5 reward cycle must have a reward set")
    .0;
    let reward_set = reward_cycle_info
        .known_selected_anchor_block()
        .expect("First PoX-5 reward cycle must have a known reward set");
    let waterfall = reward_set
        .as_waterfall()
        .expect("First PoX-5 reward cycle must use a Waterfall reward set");
    let canonical_header =
        NakamotoChainState::get_canonical_block_header(stacks_node.chainstate.db(), sortdb)
            .unwrap()
            .unwrap();
    let canonical_nakamoto_header = canonical_header
        .anchored_header
        .as_stacks_nakamoto()
        .expect("The Waterfall chain tip must be a Nakamoto block");
    assert_eq!(
        canonical_nakamoto_header.pox_treatment.len(),
        1,
        "Waterfall blocks must retain the length-1 compatibility `pox_treatment`"
    );
    assert!(
        canonical_nakamoto_header
            .pox_treatment
            .iter()
            .all(|treated| treated),
        "Waterfall's compatibility treatment bit must default to rewarded"
    );

    let test_stackers = chain
        .test_chainstate
        .config
        .test_stackers
        .as_ref()
        .expect("PoX-5 consensus tests configure test stackers");
    let mut expected_signers = BTreeMap::<Vec<u8>, u128>::new();
    for stacker in test_stackers {
        *expected_signers
            .entry(stacker.signer_public_key().to_bytes_compressed())
            .or_default() += stacker.amount;
    }
    let actual_signers = waterfall
        .signers
        .iter()
        .map(|signer| (signer.signing_key.to_vec(), signer.stacked_amt))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        waterfall.signers.len(),
        expected_signers.len(),
        "PoX-5 signer set must contain exactly one entry per configured signing key"
    );
    assert_eq!(
        actual_signers, expected_signers,
        "PoX-5 signer set must aggregate stake independently for each configured signing key"
    );

    let actual_weight = waterfall
        .signers
        .iter()
        .map(|signer| signer.weight)
        .sum::<u32>();
    assert_eq!(
        actual_weight,
        burnchain.pox_constants.reward_slots(),
        "PoX-5 signer weights must allocate every reward slot"
    );

    // The first Waterfall reward set is computed in Epoch 4.0, so its sBTC
    // recipient is the v1 deposit locked by the registry stub's aggregate key.
    assert_eq!(
        waterfall.sbtc_address,
        expected_stub_sbtc_recipient_v1(),
        "First PoX-5 reward set must pay the v1 (aggregate-key) sBTC recipient"
    );
}

/// The Waterfall reward set of `reward_cycle`, loaded at the canonical tip.
fn load_waterfall_reward_set(chain: &mut ConsensusChain, reward_cycle: u64) -> WaterfallCycleSet {
    let burnchain = chain.test_chainstate.config.burnchain.clone();
    let sortdb = chain.test_chainstate.sortdb.as_ref().unwrap();
    let sort_tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
    let (stacks_tip_ch, stacks_tip_bh) =
        SortitionDB::get_canonical_stacks_chain_tip_hash(sortdb.conn()).unwrap();
    let stacks_tip = StacksBlockId::new(&stacks_tip_ch, &stacks_tip_bh);
    let stacks_node = chain.test_chainstate.stacks_node.as_mut().unwrap();
    load_nakamoto_reward_set(
        reward_cycle,
        &sort_tip.sortition_id,
        &burnchain,
        &mut stacks_node.chainstate,
        &stacks_tip,
        sortdb,
        &OnChainRewardSetProvider::new(),
    )
    .unwrap_or_else(|e| {
        panic!("Failed to load the PoX-5 reward set for cycle {reward_cycle}: {e:?}")
    })
    .unwrap_or_else(|| panic!("PoX-5 reward cycle {reward_cycle} must have a reward set"))
    .0
    .known_selected_anchor_block()
    .unwrap_or_else(|| panic!("PoX-5 reward cycle {reward_cycle} must have a known reward set"))
    .as_waterfall()
    .unwrap_or_else(|| panic!("PoX-5 reward cycle {reward_cycle} must use a Waterfall reward set"))
    .clone()
}

/// The sBTC recipient that Epoch 4.0 signer-set computation derives from the
/// chainstate test harness's registry stub: a v1 deposit locked by
/// `get-current-aggregate-pubkey`.
fn expected_stub_sbtc_recipient_v1() -> PoxAddress {
    let aggregate_pubkey: [u8; 33] = hex_bytes(POX_5_SBTC_REGISTRY_STUB_AGGREGATE_PUBKEY)
        .expect("stub aggregate pubkey is hex")
        .try_into()
        .expect("stub aggregate pubkey is 33 bytes");
    let recipient = PrincipalData::Contract(boot_code_id(POX_5_NAME, false));
    let output_key = sbtc_pox5_deposit_taproot_output_key(
        &aggregate_pubkey,
        &recipient,
        POX_5_SBTC_DEPOSIT_MAX_FEE_SATS,
    )
    .expect("v1 sBTC derivation succeeds for the stub key");
    PoxAddress::Addr32(false, PoxAddressType32::P2TR, output_key)
}

/// The sBTC recipient that Epoch 4.1+ signer-set computation derives from the
/// chainstate test harness's registry stub: a v2 Taproot multisig deposit
/// locked by the `get-current-signer-data` signer set.
fn expected_stub_sbtc_recipient_v2() -> PoxAddress {
    let signer_keys: Vec<[u8; 33]> = POX_5_SBTC_REGISTRY_STUB_SIGNER_KEYS
        .iter()
        .map(|key| {
            hex_bytes(key)
                .expect("stub signer key is hex")
                .try_into()
                .expect("stub signer key is 33 bytes")
        })
        .collect();
    let key_set =
        SbtcSignerKeySet::from_registry(&signer_keys, POX_5_SBTC_REGISTRY_STUB_SIGNATURE_THRESHOLD)
            .expect("stub signer set is a valid v2 key set");
    let recipient = PrincipalData::Contract(boot_code_id(POX_5_NAME, false));
    let output_key = sbtc_pox5_v2_deposit_taproot_output_key(
        &key_set,
        &recipient,
        POX_5_SBTC_DEPOSIT_MAX_FEE_SATS,
    )
    .expect("v2 sBTC derivation succeeds for the stub signer set");
    // Pinned from the `pox5_testnet_devenv_2of3` fixture in
    // `chainstate::stacks::sbtc`: the stub serves the sBTC devenv signer set
    // and the harness is non-mainnet.
    assert_eq!(
        to_hex(&output_key),
        "76b6c4b0119919c817d1b414e28b7e64033ae88a3d9e62795ff86086981f34bc",
        "stub v2 recipient drifted from the sbtc reference fixture"
    );
    PoxAddress::Addr32(false, PoxAddressType32::P2TR, output_key)
}

/// Boot a chain through Epoch 4.0 into Epoch 4.1 and return it, along with,
/// for every Waterfall cycle from the first one through two full cycles past
/// the Epoch 4.1 boundary, the epoch of the block that computed the cycle's
/// reward set and the sBTC recipient that reward set pays. The chain's tip is
/// at the start of the last of those cycles.
///
/// Each cycle's reward set is computed by the first block of the previous
/// cycle's prepare phase. `activate_at_prepare_start` moves the Epoch 4.1
/// boundary onto such a block. `registry_v2_stub` replaces the Epoch 4.1 part
/// of the genesis sBTC registry stub. `initial_balances` funds accounts at
/// genesis.
fn pox_5_sbtc_recipients_across_epoch_4_1(
    test_name: &str,
    activate_at_prepare_start: bool,
    registry_v2_stub: Option<&str>,
    initial_balances: Vec<(PrincipalData, u64)>,
) -> (
    ConsensusChain<'static>,
    Vec<(u64, StacksEpochId, PoxAddress)>,
) {
    let mut num_blocks_per_epoch = HashMap::new();
    num_blocks_per_epoch.insert(StacksEpochId::Epoch40, 1);
    num_blocks_per_epoch.insert(StacksEpochId::Epoch41, 1);
    let mut boot_plan = ConsensusChain::new_boot_plan(test_name, initial_balances);
    if let Some(registry_v2_stub) = registry_v2_stub {
        boot_plan = boot_plan.with_sbtc_registry_v2_stub(registry_v2_stub);
    }
    let (epochs, first_burnchain_height) =
        ConsensusChain::calculate_epochs(&boot_plan.pox_constants, num_blocks_per_epoch);
    let mut epochs: Vec<_> = epochs.iter().cloned().collect();
    if activate_at_prepare_start {
        let start = epochs
            .iter()
            .find(|epoch| epoch.epoch_id == StacksEpochId::Epoch41)
            .unwrap()
            .start_height;
        let cycle = start / u64::from(boot_plan.pox_constants.reward_cycle_length) + 1;
        let prepare_start = boot_plan.pox_constants.prepare_phase_start(0, cycle);
        for epoch in &mut epochs {
            match epoch.epoch_id {
                StacksEpochId::Epoch40 => epoch.end_height = prepare_start,
                StacksEpochId::Epoch41 => epoch.start_height = prepare_start,
                _ => {}
            }
        }
    }
    let mut chain = ConsensusChain {
        test_chainstate: boot_plan
            .with_epochs(EpochList::new(&epochs))
            .to_chainstate(None, Some(first_burnchain_height)),
    };
    let miner_key = chain.test_chainstate.miner.nakamoto_miner_key();
    chain
        .test_chainstate
        .advance_into_epoch(&miner_key, StacksEpochId::Epoch40);
    let first_waterfall_height = chain.test_chainstate.advance_to_first_pox_5_waterfall();
    chain
        .test_chainstate
        .advance_into_epoch(&miner_key, StacksEpochId::Epoch41);

    let burnchain = chain.test_chainstate.config.burnchain.clone();
    let pox_constants = &burnchain.pox_constants;
    let first_block_height = burnchain.first_block_height;
    let epoch_41_start = chain
        .test_chainstate
        .config
        .epochs
        .as_ref()
        .expect("epochs configured")
        .get(StacksEpochId::Epoch41)
        .expect("Epoch 4.1 configured")
        .start_height;
    assert!(
        first_waterfall_height < epoch_41_start,
        "Waterfall must begin before Epoch 4.1 so the v1 recipient is exercised"
    );

    let first_waterfall_cycle = burnchain
        .block_height_to_reward_cycle(first_waterfall_height)
        .expect("waterfall height maps to a reward cycle");
    let epoch_41_cycle = burnchain
        .block_height_to_reward_cycle(epoch_41_start)
        .expect("Epoch 4.1 start maps to a reward cycle");
    // Two cycles past the boundary: the last one's prepare phase lies entirely
    // in Epoch 4.1 whatever the boundary's offset within its cycle.
    let last_cycle = epoch_41_cycle + 2;
    let last_cycle_start = burnchain.reward_cycle_to_block_height(last_cycle);
    while chain.test_chainstate.get_burn_block_height() < last_cycle_start {
        chain.test_chainstate.mine_nakamoto_tenure();
    }

    let recipients = (first_waterfall_cycle..=last_cycle)
        .map(|cycle| {
            // The harness mines one tenure per burn block, so the block that
            // computed `cycle`'s reward set sits at the start of the previous
            // cycle's prepare phase.
            let computing_height = pox_constants.prepare_phase_start(first_block_height, cycle - 1);
            let computing_epoch = SortitionDB::get_stacks_epoch(
                chain.test_chainstate.sortdb().conn(),
                computing_height,
            )
            .unwrap()
            .expect("epoch configured at the computing height")
            .epoch_id;
            let waterfall = load_waterfall_reward_set(&mut chain, cycle);
            (cycle, computing_epoch, waterfall.sbtc_address)
        })
        .collect();
    (chain, recipients)
}

/// Check every cycle's sBTC recipient against the epoch of the block that
/// computed its reward set: `expected_v1` before Epoch 4.1 and
/// `expected_from_41` from it. Both must be observed.
fn assert_sbtc_recipients_switch_in_epoch_4_1(
    recipients: &[(u64, StacksEpochId, PoxAddress)],
    expected_v1: &PoxAddress,
    expected_from_41: &PoxAddress,
) {
    assert_ne!(expected_v1, expected_from_41);
    let mut observed_v1 = 0;
    let mut observed_from_41 = 0;
    for (cycle, computing_epoch, sbtc_address) in recipients {
        let expected = if *computing_epoch >= StacksEpochId::Epoch41 {
            observed_from_41 += 1;
            expected_from_41
        } else {
            observed_v1 += 1;
            expected_v1
        };
        assert_eq!(
            sbtc_address, expected,
            "cycle {cycle}: reward set computed in {computing_epoch} must pay the matching sBTC recipient"
        );
    }
    assert!(observed_v1 > 0, "no reward set computed in Epoch 4.0");
    assert!(observed_from_41 > 0, "no reward set computed in Epoch 4.1");
}

/// The PoX-5 sBTC recipient is derived from the registry's aggregate pubkey
/// (v1) while the reward set is computed in Epoch 4.0 and from the registry's
/// signer set as a Taproot multisig (v2) once it is computed in Epoch 4.1.
///
/// The switch lands on the first cycle whose prepare phase starts at or after
/// the Epoch 4.1 boundary.
#[rstest::rstest]
#[case::default_boundary(false)]
#[case::prepare_phase_boundary(true)]
fn test_pox_5_sbtc_recipient_switches_to_taproot_multisig_in_epoch_4_1(
    #[case] activate_at_prepare_start: bool,
) {
    let test_name = format!("{}-{activate_at_prepare_start}", function_name!());
    let (_, recipients) =
        pox_5_sbtc_recipients_across_epoch_4_1(&test_name, activate_at_prepare_start, None, vec![]);
    assert_sbtc_recipients_switch_in_epoch_4_1(
        &recipients,
        &expected_stub_sbtc_recipient_v1(),
        &expected_stub_sbtc_recipient_v2(),
    );
}

/// Registry stub whose `get-current-signer-data` returns the given signer
/// set and signature threshold.
fn registry_v2_stub_with(signer_set: &str, threshold: &str) -> String {
    format!(
        "(define-read-only (get-current-signer-data)
            {{ current-signer-set: {signer_set}, current-signature-threshold: {threshold} }})"
    )
}

/// From Epoch 4.1, a registry that cannot produce a usable v2 key set makes
/// the reward set pay the standard burn address instead of failing the block.
/// Reward sets computed in Epoch 4.0 still pay the v1 recipient, and the
/// chain keeps producing blocks across the cycles that burn.
#[rstest::rstest]
// The registry was not upgraded and has no `get-current-signer-data`.
#[case::missing_method("missing-method", String::new())]
#[case::not_a_tuple(
    "not-a-tuple",
    "(define-read-only (get-current-signer-data) u1)".to_string()
)]
#[case::missing_signer_set(
    "missing-signer-set",
    "(define-read-only (get-current-signer-data) { current-signature-threshold: u2 })".to_string()
)]
#[case::runtime_error(
    "runtime-error",
    "(define-read-only (get-current-signer-data) (begin (unwrap-panic (if true none (some u1))) { current-signer-set: (list), current-signature-threshold: u1 }))".to_string()
)]
#[case::empty_signer_set("empty-signer-set", registry_v2_stub_with("(list)", "u1"))]
// Two entries, but only one distinct key: below the threshold of 2.
#[case::duplicate_keys_below_threshold(
    "duplicate-keys-below-threshold",
    registry_v2_stub_with(
        "(list 0x035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46 0x035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46)",
        "u2"
    )
)]
#[case::zero_threshold(
    "zero-threshold",
    registry_v2_stub_with(
        "(list 0x035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46)",
        "u0"
    )
)]
#[case::threshold_above_signer_count(
    "threshold-above-signer-count",
    registry_v2_stub_with(
        "(list 0x035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46)",
        "u2"
    )
)]
#[case::short_signer_key(
    "short-signer-key",
    registry_v2_stub_with(
        "(list 0x5249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46)",
        "u1"
    )
)]
// 33 bytes with a valid prefix, but x = 2^256 - 1 is not a field element.
#[case::signer_key_not_on_curve(
    "signer-key-not-on-curve",
    registry_v2_stub_with(
        "(list 0x02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)",
        "u1"
    )
)]
fn test_pox_5_sbtc_recipient_falls_back_to_burn_address_in_epoch_4_1(
    #[case] case_name: &str,
    #[case] registry_v2_stub: String,
) {
    let test_name = format!("{}-{case_name}", function_name!());
    let (_, recipients) =
        pox_5_sbtc_recipients_across_epoch_4_1(&test_name, false, Some(&registry_v2_stub), vec![]);
    assert_sbtc_recipients_switch_in_epoch_4_1(
        &recipients,
        &expected_stub_sbtc_recipient_v1(),
        &PoxAddress::standard_burn_address(false),
    );
}

/// One Waterfall cycle's sBTC recipient, for snapshots.
#[derive(Serialize)]
struct SbtcRecipientCycle {
    /// The reward cycle.
    reward_cycle: u64,
    /// The epoch of the block that computed the cycle's reward set.
    computed_in: StacksEpochId,
    /// The Bitcoin address the cycle's block-commits pay.
    sbtc_recipient: String,
}

/// Snapshot of a chain whose sBTC registry cannot produce a v2 key set.
#[derive(Serialize)]
struct SbtcFallbackSnapshot {
    /// Every Waterfall cycle's recipient, through two cycles past Epoch 4.1.
    cycles: Vec<SbtcRecipientCycle>,
    /// A block with one STX transfer, mined in the last of those cycles,
    /// whose commits pay the burn address.
    fallback_cycle_block: ExpectedResult,
}

/// Pins the consensus outcome of the Epoch 4.1 burn-address fallback: the
/// registry was not upgraded and has no `get-current-signer-data`. The
/// snapshot records each Waterfall cycle's recipient (v1 while reward sets are
/// computed in Epoch 4.0, the standard burn address once they are computed in
/// Epoch 4.1), and the full output of a block mined in a cycle that burns.
#[test]
fn test_pox_5_sbtc_recipient_burn_address_fallback_snapshot() {
    let sender_privk = StacksPrivateKey::from_hex(SK_1).unwrap();
    let sender_addr: PrincipalData =
        StacksAddress::p2pkh(false, &StacksPublicKey::from_private(&sender_privk)).into();
    let (send_amount, tx_fee) = (1_000, 180);
    let (mut chain, recipients) = pox_5_sbtc_recipients_across_epoch_4_1(
        function_name!(),
        false,
        Some(""),
        vec![(sender_addr, send_amount + tx_fee)],
    );
    let burn_address = PoxAddress::standard_burn_address(false);
    assert_sbtc_recipients_switch_in_epoch_4_1(
        &recipients,
        &expected_stub_sbtc_recipient_v1(),
        &burn_address,
    );
    let (_, _, last_recipient) = recipients.last().expect("at least one Waterfall cycle");
    assert_eq!(
        last_recipient, &burn_address,
        "the tip's cycle must be a fallback cycle"
    );

    let transfer = make_stacks_transfer_tx(
        &sender_privk,
        0,
        tx_fee,
        CHAIN_ID_TESTNET,
        &boot_code_addr(false).into(),
        send_amount,
    );
    let fallback_cycle_block = chain.append_block(
        TestBlock {
            transactions: vec![transfer],
        },
        true,
    );
    assert!(
        matches!(fallback_cycle_block, ExpectedResult::Success(_)),
        "a block in a fallback cycle must be accepted: {fallback_cycle_block:?}"
    );

    let snapshot = SbtcFallbackSnapshot {
        cycles: recipients
            .into_iter()
            .map(
                |(reward_cycle, computed_in, sbtc_recipient)| SbtcRecipientCycle {
                    reward_cycle,
                    computed_in,
                    sbtc_recipient: sbtc_recipient.to_b58(),
                },
            )
            .collect(),
        fallback_cycle_block,
    };
    insta::assert_ron_snapshot!(snapshot);
}

#[test]
fn test_append_stx_transfers_success() {
    let sender_privks = [
        StacksPrivateKey::from_hex(SK_1).unwrap(),
        StacksPrivateKey::from_hex(SK_2).unwrap(),
        StacksPrivateKey::from_hex(SK_3).unwrap(),
    ];
    let total_epochs = 2;
    let send_amount = 1_000;
    let tx_fee = 180;
    // initialize balances
    let mut initial_balances = Vec::new();
    for sender_privk in &sender_privks {
        let sender_addr =
            StacksAddress::p2pkh(false, &StacksPublicKey::from_private(sender_privk)).into();
        // give them enough to cover all transfers across all epochs
        initial_balances.push((sender_addr, (send_amount + tx_fee) * total_epochs));
    }

    // build transactions per epoch, incrementing nonce per sender
    let mut epoch_blocks = HashMap::new();
    let mut nonces = vec![0u64; sender_privks.len()]; // track nonce per sender

    for epoch in EPOCHS_TO_TEST {
        let transactions: Vec<_> = sender_privks
            .iter()
            .enumerate()
            .map(|(i, sender_privk)| {
                let tx = make_stacks_transfer_tx(
                    sender_privk,
                    nonces[i], // use current nonce
                    tx_fee,
                    CHAIN_ID_TESTNET,
                    &boot_code_addr(false).into(),
                    send_amount,
                );
                nonces[i] += 1; // increment for next epoch
                tx
            })
            .collect();
        epoch_blocks.insert(*epoch, vec![TestBlock { transactions }]);
    }

    let result = ConsensusTest::new(function_name!(), initial_balances, epoch_blocks).run();
    insta::assert_ron_snapshot!(result);
}

/// Example of using the `contract_call_consensus_snap_test!` macro
/// Deploys a contract to each epoch, for each Clarity version,
/// then calls a function in that contract and snapshots the results.
#[test]
fn test_successfully_deploy_and_call() {
    contract_call_consensus_snap_test!(
        contract_name: "foo_contract",
        contract_code: FOO_CONTRACT,
        function_name: "bar",
        function_args: &[ClarityValue::UInt(1)],
    );
}

/// Example of using the `contract_deploy_consensus_snap_test!` macro
/// Deploys a contract to all epoch, for each Clarity version
#[test]
fn test_successfully_deploy() {
    contract_deploy_consensus_snap_test!(
        contract_name: "foo_contract",
        contract_code: FOO_CONTRACT,
    );
}

#[test]
/// Test that the supertype list is accepted in >= Epoch 2.4,
/// but is rejected in all earlier Epochs
fn problematic_supertype_list() {
    contract_deploy_consensus_snap_test!(
        contract_name: "problematic",
        contract_code: "(define-data-var my-list (list 10 { a: int }) (list { a: 1 }))
    (var-set my-list
    (unwrap! (as-max-len?
        (append (var-get my-list)
                { a: 2, b: 2 })
        u10)
    (err  1)))
    (print (var-get my-list))
    ",
    deploy_epochs: &tested_epochs_since(StacksEpochId::Epoch20),
    );
}

#[test]
/// Test that a read-only function call can be included in a block without issue.
/// The fn also shows that a non-response is handled without issue with the testing framework.
fn read_only_transaction_block() {
    contract_call_consensus_snap_test!(
        contract_name: "read-only-call",
        contract_code: "
            (define-read-only (trigger)
                (some u1)
            )
        ",
        function_name: "trigger",
        function_args: &[],
    );
}
