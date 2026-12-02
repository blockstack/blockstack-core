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
pub mod consensus;
mod consensus_unit_tests;
mod early_return_tests;
mod madhouse;
mod parse_tests;
mod runtime_analysis_tests;
mod runtime_tests;
mod static_analysis_tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;

use clarity::boot_util::boot_code_addr;
use clarity::codec::StacksMessageCodec;
use clarity::consts::{
    PEER_VERSION_EPOCH_1_0, PEER_VERSION_EPOCH_2_0, PEER_VERSION_EPOCH_2_05,
    PEER_VERSION_EPOCH_2_1, PEER_VERSION_EPOCH_2_2, PEER_VERSION_EPOCH_2_3, PEER_VERSION_EPOCH_2_4,
    PEER_VERSION_EPOCH_2_5, PEER_VERSION_EPOCH_3_0, PEER_VERSION_EPOCH_3_1, PEER_VERSION_EPOCH_3_2,
    PEER_VERSION_EPOCH_3_3, PEER_VERSION_EPOCH_3_4, PEER_VERSION_EPOCH_4_0, PEER_VERSION_EPOCH_4_1,
    PEER_VERSION_EPOCH_4_2, STACKS_EPOCH_MAX,
};
use clarity::types::chainstate::{
    BlockHeaderHash, BurnchainHeaderHash, StacksAddress, StacksBlockId, TrieHash,
};
use clarity::vm::ast::parser::v1::CONTRACT_MAX_NAME_LENGTH;
use clarity::vm::clarity::ClarityConnection as _;
use clarity::vm::costs::ExecutionCost;
use clarity::vm::database::STXBalance;
use clarity::vm::types::*;
use clarity::vm::{ClarityName, ContractName};
use rand::{self, thread_rng, Rng};
use stacks_common::address::*;
use stacks_common::bitvec::BitVec;
use stacks_common::deps_common::bitcoin::network::serialize::BitcoinHash;
use stacks_common::types::StacksEpochId;
use stacks_common::util::hash::*;
use stacks_common::util::secp256k1::MessageSignature;
use stacks_common::util::vrf::*;

use self::nakamoto::test_signers::TestSigners;
use super::*;
use crate::burnchains::bitcoin::indexer::BitcoinIndexer;
use crate::burnchains::bitcoin::spv::BITCOIN_GENESIS_BLOCK_HASH_REGTEST;
use crate::burnchains::db::{BurnchainDB, BurnchainHeaderReader};
use crate::burnchains::tests::*;
use crate::burnchains::*;
use crate::chainstate::burn::db::sortdb::*;
use crate::chainstate::burn::operations::leader_block_commit::RewardSetInfo;
use crate::chainstate::burn::operations::*;
use crate::chainstate::burn::*;
use crate::chainstate::coordinator::tests::*;
use crate::chainstate::coordinator::{Error as CoordinatorError, *};
use crate::chainstate::nakamoto::coordinator::{
    get_nakamoto_next_recipients, load_nakamoto_reward_set_for_tenure,
};
use crate::chainstate::nakamoto::miner::NakamotoBlockBuilder;
use crate::chainstate::nakamoto::signer_set::{
    set_pox_5_sbtc_contract, set_pox_5_sbtc_registry_contract,
};
use crate::chainstate::nakamoto::tests::get_account;
use crate::chainstate::nakamoto::tests::node::{get_nakamoto_parent, ProblematicTx, TestStacker};
use crate::chainstate::nakamoto::{NakamotoBlock, NakamotoBlockHeader, NakamotoChainState};
use crate::chainstate::stacks::address::PoxAddress;
use crate::chainstate::stacks::boot::test::{key_to_stacks_addr, make_pox_4_lockup_chain_id};
use crate::chainstate::stacks::boot::{
    RewardSet, POX_5_NAME, POX_5_SIGNER_MANAGER_TEST_CONTRACT_SOURCE, POX_5_SIGNER_SET_MIN_USTX,
};
use crate::chainstate::stacks::db::transactions::{TransactionProcessor, TxToProcess};
use crate::chainstate::stacks::db::{StacksChainState, *};
use crate::chainstate::stacks::tests::*;
use crate::chainstate::stacks::{Error as ChainstateError, StacksMicroblockHeader, *};
use crate::config::DEFAULT_MAX_TENURE_BYTES;
use crate::core::test_util::{make_contract_call_tx, make_contract_publish_versioned};
use crate::core::{
    EpochList, StacksEpoch, StacksEpochExtension, BLOCK_LIMIT_MAINNET_21, BOOT_BLOCK_HASH,
};
use crate::net::relay::Relayer;
use crate::net::test::TestEventObserver;
use crate::net::tests::NakamotoBootPlan;
use crate::util_lib::boot::{boot_code_id, boot_code_test_addr, boot_code_tx_auth};
use crate::util_lib::signed_structured_data::pox4::{
    make_pox_4_signer_key_signature, Pox4SignatureTopic,
};
use crate::util_lib::signed_structured_data::pox5::make_pox_5_signer_grant_signature;
use crate::util_lib::strings::*;

/// Minimal SIP-010 `sbtc-token` stub deployed at chainstate genesis from
/// the boot-code test address. pox-5 (deployed at the Epoch 4.0 boundary)
/// statically references an sBTC token contract via `(contract-call?
/// '<sbtc-token> ...)`; tests can't easily inject a real deploy between
/// epoch transitions, so the harness installs this stub up front.
const POX_5_SBTC_TOKEN_STUB_NAME: &str = "sbtc-token";
const POX_5_SBTC_TOKEN_STUB_BODY: &str = r#"
(define-fungible-token sbtc-token)

(define-public (transfer
        (amount uint)
        (sender principal)
        (recipient principal)
        (memo (optional (buff 34)))
    )
    (begin
        (try! (ft-transfer? sbtc-token amount sender recipient))
        (ok true)
    )
)

(define-read-only (get-balance (who principal))
    (ok (ft-get-balance sbtc-token who))
)

(define-public (mint (amount uint) (recipient principal))
    (ft-mint? sbtc-token amount recipient)
)
"#;

/// Genesis registry stub. Keep its source unchanged so pre-4.1 snapshot
/// state remains identical for tests whose schedules stop before Epoch 4.1.
const POX_5_SBTC_REGISTRY_STUB_NAME: &str = "sbtc-registry";
const POX_5_SBTC_REGISTRY_STUB_BODY: &str = r#"
(define-read-only (get-current-aggregate-pubkey)
    0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
)
"#;

/// Additional registry method for tests that explicitly enable Epoch 4.1.
/// These chains have different genesis state from pre-4.1 snapshot fixtures.
const POX_5_SBTC_REGISTRY_V2_STUB_BODY: &str = r#"
(define-read-only (get-current-signer-data)
    {
        current-signer-set: (list
            0x035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46
            0x031a4d9f4903da97498945a4e01a5023a1d53bc96ad670bfe03adf8a06c52e6380
            0x02007311430123d4cad97f4f7e86e023b28143130a18099ecf094d36fef0f6135c
        ),
        current-aggregate-pubkey: 0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
        current-signer-principal: 'ST000000000000000000002AMW42H,
        current-signature-threshold: u2,
    }
)
"#;

/// The compressed signer keys served by [`POX_5_SBTC_REGISTRY_V2_STUB_BODY`]'s
/// `get-current-signer-data` (the sBTC devenv signer set).
pub const POX_5_SBTC_REGISTRY_STUB_SIGNER_KEYS: [&str; 3] = [
    "035249137286c077ccee65ecc43e724b9b9e5a588e3d7f51e3b62f9624c2a49e46",
    "031a4d9f4903da97498945a4e01a5023a1d53bc96ad670bfe03adf8a06c52e6380",
    "02007311430123d4cad97f4f7e86e023b28143130a18099ecf094d36fef0f6135c",
];

/// The signature threshold served by [`POX_5_SBTC_REGISTRY_V2_STUB_BODY`]'s
/// `get-current-signer-data`.
pub const POX_5_SBTC_REGISTRY_STUB_SIGNATURE_THRESHOLD: u128 = 2;

/// The aggregate pubkey served by [`POX_5_SBTC_REGISTRY_STUB_BODY`]'s
/// `get-current-aggregate-pubkey`.
pub const POX_5_SBTC_REGISTRY_STUB_AGGREGATE_PUBKEY: &str =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// Match the harness's long-lived PoX-4 lock so test signers remain active
/// through the first PoX-5 Waterfall cycle.
const POX_5_STAKE_LOCK_CYCLES: u128 = 12;

/// One PoX-5 signing key and the stackers that share it, together with the
/// signer-manager contract deployed on their behalf.
struct Pox5SignerGroup {
    signer_key: Vec<u8>,
    stackers: Vec<TestStacker>,
    contract_name: ContractName,
}

impl Pox5SignerGroup {
    fn representative(&self) -> &TestStacker {
        self.stackers
            .first()
            .expect("A signer-key group must contain a stacker")
    }

    fn representative_address(&self) -> StacksAddress {
        key_to_stacks_addr(&self.representative().stacker_private_key)
    }

    fn contract_id(&self) -> QualifiedContractIdentifier {
        QualifiedContractIdentifier::new(
            self.representative_address().into(),
            self.contract_name.clone(),
        )
    }
}

/// Raw outcome from appending a Nakamoto block through the shared
/// test-chainstate pipeline.
pub struct TestNakamotoBlockOutcome {
    pub block: NakamotoBlock,
    pub execution: Result<StacksEpochReceipt, ChainstateError>,
}

/// Compute the transaction Merkle root used by test block constructors.
fn compute_tx_merkle_root(txs: &[StacksTransaction]) -> Sha512Trunc256Sum {
    let txids: Vec<_> = txs.iter().map(|tx| tx.txid().as_bytes().to_vec()).collect();
    MerkleTree::<Sha512Trunc256Sum>::new(&txids).root()
}

// describes a chainstate's initial configuration
#[derive(Debug, Clone)]
pub struct TestChainstateConfig {
    pub network_id: u32,
    pub current_block: u64,
    pub burnchain: Burnchain,
    pub test_name: String,
    pub initial_balances: Vec<(PrincipalData, u64)>,
    pub initial_lockups: Vec<ChainstateAccountLockup>,
    pub spending_account: TestMiner,
    pub setup_code: String,
    pub epochs: Option<EpochList>,
    pub test_stackers: Option<Vec<TestStacker>>,
    pub test_signers: Option<TestSigners>,
    /// aggregate public key to use
    /// (NOTE: will be used post-Nakamoto)
    pub aggregate_public_key: Option<Vec<u8>>,
    pub txindex: bool,
    /// Replaces [`POX_5_SBTC_REGISTRY_V2_STUB_BODY`] in the genesis registry
    /// stub of chains that enable Epoch 4.1, so tests can serve a missing or
    /// malformed `get-current-signer-data`.
    pub sbtc_registry_v2_stub_override: Option<String>,
}

impl Default for TestChainstateConfig {
    fn default() -> Self {
        let mut burnchain = Burnchain::default_unittest(
            0,
            &BurnchainHeaderHash::from_hex(BITCOIN_GENESIS_BLOCK_HASH_REGTEST).unwrap(),
        );

        burnchain.pox_constants = PoxConstants::test_20_no_sunset();
        let mut spending_account = TestMinerFactory::new().next_miner(
            burnchain.clone(),
            1,
            1,
            AddressHashMode::SerializeP2PKH,
        );
        spending_account.test_with_tx_fees = false; // manually set transaction fees

        Self {
            network_id: 0x80000000,
            current_block: (burnchain.consensus_hash_lifetime + 1) as u64,
            burnchain,
            test_name: "".into(),
            initial_balances: vec![],
            initial_lockups: vec![],
            spending_account,
            setup_code: "".into(),
            epochs: None,
            aggregate_public_key: None,
            test_stackers: None,
            test_signers: None,
            txindex: false,
            sbtc_registry_v2_stub_override: None,
        }
    }
}

impl TestChainstateConfig {
    pub fn new(test_name: &str) -> Self {
        Self {
            test_name: test_name.into(),
            ..Self::default()
        }
    }

    pub fn is_epoch_enabled(&self, epoch_id: StacksEpochId) -> bool {
        self.epochs
            .as_ref()
            .and_then(|epochs| epochs.get(epoch_id))
            .is_some_and(|epoch| epoch.start_height < epoch.end_height)
    }

    /// Test configurations follow the production convention that Epoch 4.0
    /// and PoX-5 activate together. If a compact fixture placed Epoch 4.0 on
    /// an unsafe reward-cycle boundary, extend Epoch 3.4 just enough to reach
    /// the next valid reward-phase height.
    fn configure_pox_5_transition(&mut self) {
        // Do not impose production Nakamoto-transition validation on older
        // fixtures. Many Epoch 3.x tests intentionally use synthetic schedules
        // that are sufficient for their local scenario.
        if !self.is_epoch_enabled(StacksEpochId::Epoch40) {
            // PoX-5 activates with Epoch 4.0; a schedule that enables a later
            // epoch without it would run that epoch under classic PoX while
            // claiming to test the PoX-5 era. Fail loudly instead.
            assert!(
                !self.is_epoch_enabled(StacksEpochId::Epoch41),
                "Epoch 4.1 requires an enabled Epoch 4.0: without it, PoX-5 never \
                 activates and the chain runs Epoch 4.1 under classic PoX"
            );
            return;
        }
        let configured_epochs = self
            .epochs
            .as_ref()
            .expect("Enabled Epoch 4.0 requires an epoch configuration");
        let epoch_40 = configured_epochs
            .get(StacksEpochId::Epoch40)
            .expect("Enabled Epoch 4.0 disappeared from its configuration");
        let epoch_30 = configured_epochs
            .get(StacksEpochId::Epoch30)
            .expect("Epoch 4.0 test configuration requires Epoch 3.0");

        let configured_epoch_40_start = epoch_40.start_height;
        let configured_pox_5_activation =
            u64::from(self.burnchain.pox_constants.pox_5_activation_height);
        let reward_cycle_length = u64::from(self.burnchain.pox_constants.reward_cycle_length);
        let epoch_30_cycle = epoch_30.start_height / reward_cycle_length;
        let first_block_height = self.burnchain.first_block_height;
        let mut activation_height = epoch_40.start_height;
        let search_limit = activation_height + 2 * reward_cycle_length;

        while !self.is_pox_5_safe_activation(activation_height, first_block_height, epoch_30_cycle)
        {
            activation_height += 1;
            assert!(
                activation_height <= search_limit,
                "No PoX-5-safe Epoch 4.0 activation height within two reward cycles; \
                 activation and signer-setup execution must both occur in a reward phase"
            );
            assert!(
                activation_height < epoch_40.end_height,
                "Cannot move Epoch 4.0 activation to a PoX-5-safe height without \
                 crossing its configured end"
            );
        }

        if self.is_epoch_enabled(StacksEpochId::Epoch41) {
            // A chain advancing through Epoch 4.0 toward 4.1 enrolls the
            // PoX-5 signers inside 4.0: the activation block plus the
            // enrollment's setup tenure need two burn blocks before the
            // Epoch 4.1 boundary.
            assert!(
                activation_height + 2 <= epoch_40.end_height,
                "Epoch 4.0 must retain at least two burn blocks after its PoX-5 \
                 activation ({activation_height}) when Epoch 4.1 is enabled; \
                 it ends at {}",
                epoch_40.end_height
            );
        }

        if activation_height != epoch_40.start_height {
            self.shift_epoch_40_activation(activation_height);
        }

        if activation_height != configured_epoch_40_start
            || activation_height != configured_pox_5_activation
        {
            info!(
                "Normalized test Epoch 4.0/PoX-5 activation for '{}': \
                 Epoch 4.0 {} -> {}, PoX-5 {} -> {}",
                self.test_name,
                configured_epoch_40_start,
                activation_height,
                configured_pox_5_activation,
                activation_height
            );
        }
        self.burnchain.pox_constants.pox_5_activation_height = activation_height
            .try_into()
            .expect("Epoch 4.0 activation height must fit in u32");
        StacksEpoch::validate_nakamoto_transition_schedule(
            self.epochs
                .as_ref()
                .expect("Epoch configuration disappeared"),
            &self.burnchain,
        );
    }

    /// Move the Epoch 4.0 boundary — and the end of its predecessor epoch —
    /// to `activation_height`.
    fn shift_epoch_40_activation(&mut self, activation_height: u64) {
        let mut epochs = self
            .epochs
            .as_ref()
            .expect("Epoch configuration disappeared")
            .clone()
            .to_vec();
        let epoch_40_index = epochs
            .iter()
            .position(|epoch| epoch.epoch_id == StacksEpochId::Epoch40)
            .expect("Epoch 4.0 disappeared from test configuration");
        assert!(
            epoch_40_index > 0,
            "Epoch 4.0 test configuration must have a predecessor"
        );
        epochs[epoch_40_index - 1].end_height = activation_height;
        epochs[epoch_40_index].start_height = activation_height;
        self.epochs = Some(EpochList::new(&epochs));
    }

    /// A PoX-5-safe Epoch 4.0 activation height:
    /// * keeps the activation block and the block after it out of the prepare
    ///   phase (the setup extension blocks see the following burn height from
    ///   Clarity),
    /// * sits past the first two blocks of its reward cycle, and
    /// * lands in a different reward cycle than Epoch 3.0.
    fn is_pox_5_safe_activation(
        &self,
        height: u64,
        first_block_height: u64,
        epoch_30_cycle: u64,
    ) -> bool {
        let reward_cycle_length = u64::from(self.burnchain.pox_constants.reward_cycle_length);
        // Keep this raw-height cycle comparison in lockstep with
        // `StacksEpoch::validate_nakamoto_transition_schedule`.
        let activation_cycle = height / reward_cycle_length;
        let cycle_offset = height
            .checked_sub(first_block_height)
            .expect("Epoch 4.0 cannot precede the first burn block")
            % reward_cycle_length;
        !self.burnchain.is_in_prepare_phase(height)
            && !self.burnchain.is_in_prepare_phase(height + 1)
            && cycle_offset > 1
            && activation_cycle != epoch_30_cycle
    }
}

pub struct TestChainstate<'a> {
    pub config: TestChainstateConfig,
    pub sortdb: Option<SortitionDB>,
    pub miner: TestMiner,
    pub stacks_node: Option<TestStacksNode>,
    pub indexer: Option<BitcoinIndexer>,
    pub coord: ChainsCoordinator<
        'a,
        TestEventObserver,
        (),
        OnChainRewardSetProvider<'a, TestEventObserver>,
        (),
        (),
    >,
    pub nakamoto_parent_tenure_opt: Option<Vec<NakamotoBlock>>,
    /// list of malleablized blocks produced when mining.
    pub malleablized_blocks: Vec<NakamotoBlock>,
    pub mine_malleablized_blocks: bool,
    pub test_path: String,
    pub chainstate_path: String,
    pox_5_signers_initialized: bool,
}

impl<'a> TestChainstate<'a> {
    pub fn new(config: TestChainstateConfig) -> TestChainstate<'a> {
        Self::new_with_observer(config, None)
    }

    pub fn test_path(config: &TestChainstateConfig) -> String {
        let random = thread_rng().gen::<u64>();
        let random_bytes = to_hex(&random.to_be_bytes());
        let cleaned_config_test_name = config.test_name.replace("::", "_");
        format!(
            "/tmp/stacks-node-tests/units-test-consensus/{cleaned_config_test_name}-{random_bytes}"
        )
    }

    pub fn make_test_path(config: &TestChainstateConfig) -> String {
        let test_path = Self::test_path(config);
        if fs::metadata(&test_path).is_ok() {
            fs::remove_dir_all(&test_path).unwrap();
        };

        fs::create_dir_all(&test_path).unwrap();
        test_path
    }

    pub fn new_with_observer(
        mut config: TestChainstateConfig,
        observer: Option<&'a TestEventObserver>,
    ) -> TestChainstate<'a> {
        config.configure_pox_5_transition();
        let test_path = Self::make_test_path(&config);
        let chainstate_path = get_chainstate_path_str(&test_path);
        let mut miner_factory = TestMinerFactory::new();
        miner_factory.chain_id = config.network_id;
        let mut miner = miner_factory.next_miner(
            config.burnchain.clone(),
            1,
            1,
            AddressHashMode::SerializeP2PKH,
        );
        // manually set fees
        miner.test_with_tx_fees = false;

        config.burnchain.working_dir = get_burnchain(&test_path, None).working_dir;

        let epochs = config.epochs.clone().unwrap_or_else(|| {
            StacksEpoch::unit_test_up_to(
                config.burnchain.first_block_height,
                StacksEpochId::Epoch20,
            )
        });

        let mut sortdb = SortitionDB::connect(
            &config.burnchain.get_db_path(),
            config.burnchain.first_block_height,
            &config.burnchain.first_block_hash,
            0,
            &epochs,
            config.burnchain.pox_constants.clone(),
            None,
            true,
            None,
        )
        .unwrap();

        let first_burnchain_block_height = config.burnchain.first_block_height;
        let first_burnchain_block_hash = config.burnchain.first_block_hash.clone();

        let _burnchain_blocks_db = BurnchainDB::connect(
            &config.burnchain.get_burnchaindb_path(),
            &config.burnchain,
            true,
        )
        .unwrap();

        let agg_pub_key_opt = config.aggregate_public_key.clone();

        // pox-5 (deployed at the Epoch 4.0 boundary) statically references
        // an sBTC token contract, and signer-set computation reads
        // `get-current-aggregate-pubkey` from a separate sBTC registry
        // contract. Point the global pointers at the boot-code test address
        // before chainstate boots; the post-flight callback below deploys
        // both matching stubs.
        let sbtc_token_stub_id = QualifiedContractIdentifier::new(
            boot_code_test_addr().into(),
            ContractName::try_from(POX_5_SBTC_TOKEN_STUB_NAME.to_string())
                .expect("FATAL: invalid sbtc-token stub contract name"),
        );
        set_pox_5_sbtc_contract(Some(sbtc_token_stub_id));
        let sbtc_registry_stub_id = QualifiedContractIdentifier::new(
            boot_code_test_addr().into(),
            ContractName::try_from(POX_5_SBTC_REGISTRY_STUB_NAME.to_string())
                .expect("FATAL: invalid sbtc-registry stub contract name"),
        );
        set_pox_5_sbtc_registry_contract(Some(sbtc_registry_stub_id));

        let conf = config.clone();
        let post_flight_callback = move |clarity_tx: &mut ClarityTx| {
            let mut receipts = vec![];

            if let Some(agg_pub_key) = agg_pub_key_opt {
                debug!("Setting aggregate public key to {}", &to_hex(&agg_pub_key));
                NakamotoChainState::aggregate_public_key_bootcode(clarity_tx, agg_pub_key);
            } else {
                debug!("Not setting aggregate public key");
            }
            // Deploy the sBTC token and registry stub contracts.
            let deploy_stub = |clarity_tx: &mut ClarityTx, name: &str, body: &str| {
                clarity_tx.connection().as_transaction(|clarity| {
                    let boot_code_addr = boot_code_test_addr();
                    let boot_code_account = StacksAccount {
                        principal: boot_code_addr.to_account_principal(),
                        nonce: 0,
                        stx_balance: STXBalance::zero(),
                    };
                    let boot_code_auth = boot_code_tx_auth(boot_code_addr.clone());
                    let smart_contract = TransactionPayload::SmartContract(
                        TransactionSmartContract {
                            name: ContractName::try_from(name.to_string())
                                .expect("FATAL: invalid sbtc stub contract name"),
                            code_body: StacksString::from_str(body)
                                .expect("FATAL: invalid sbtc stub body"),
                        },
                        None,
                    );
                    let smart_contract_tx = StacksTransaction::new(
                        TransactionVersion::Testnet,
                        boot_code_auth,
                        smart_contract,
                    );
                    TransactionProcessor::from(&smart_contract_tx)
                        .using_clarity_transaction(clarity, &boot_code_account)
                        .with_unlimited_resource_policy()
                        .process_payload()
                        .expect("FATAL: failed to deploy sbtc stub")
                })
            };
            receipts.push(deploy_stub(
                clarity_tx,
                POX_5_SBTC_TOKEN_STUB_NAME,
                POX_5_SBTC_TOKEN_STUB_BODY,
            ));
            let registry_body = if conf.is_epoch_enabled(StacksEpochId::Epoch41) {
                let v2_body = conf
                    .sbtc_registry_v2_stub_override
                    .as_deref()
                    .unwrap_or(POX_5_SBTC_REGISTRY_V2_STUB_BODY);
                format!("{POX_5_SBTC_REGISTRY_STUB_BODY}{v2_body}")
            } else {
                POX_5_SBTC_REGISTRY_STUB_BODY.to_string()
            };
            receipts.push(deploy_stub(
                clarity_tx,
                POX_5_SBTC_REGISTRY_STUB_NAME,
                &registry_body,
            ));
            // add test-specific boot code
            if !conf.setup_code.is_empty() {
                let receipt = clarity_tx.connection().as_transaction(|clarity| {
                    let boot_code_addr = boot_code_test_addr();
                    let boot_code_account = StacksAccount {
                        principal: boot_code_addr.to_account_principal(),
                        nonce: 0,
                        stx_balance: STXBalance::zero(),
                    };

                    let boot_code_auth = boot_code_tx_auth(boot_code_addr.clone());

                    debug!(
                        "Instantiate test-specific boot code contract '{}.{}' ({} bytes)...",
                        &boot_code_addr.to_string(),
                        &conf.test_name,
                        conf.setup_code.len()
                    );

                    let smart_contract = TransactionPayload::SmartContract(
                        TransactionSmartContract {
                            name: ContractName::try_from(
                                conf.test_name
                                    .replace("::", "-")
                                    .chars()
                                    .skip(
                                        conf.test_name
                                            .len()
                                            .saturating_sub(CONTRACT_MAX_NAME_LENGTH),
                                    )
                                    .collect::<String>()
                                    .trim_start_matches(|c: char| !c.is_alphabetic())
                                    .to_string(),
                            )
                            .expect("FATAL: invalid boot-code contract name"),
                            code_body: StacksString::from_str(&conf.setup_code)
                                .expect("FATAL: invalid boot code body"),
                        },
                        None,
                    );

                    let boot_code_smart_contract = StacksTransaction::new(
                        TransactionVersion::Testnet,
                        boot_code_auth,
                        smart_contract,
                    );
                    TransactionProcessor::from(&boot_code_smart_contract)
                        .using_clarity_transaction(clarity, &boot_code_account)
                        .with_unlimited_resource_policy()
                        .process_payload()
                        .unwrap()
                });
                receipts.push(receipt);
            }
            debug!("Bootup receipts: {receipts:?}");
        };

        let mut boot_data = ChainStateBootData::new(
            &config.burnchain,
            config.initial_balances.clone(),
            Some(Box::new(post_flight_callback)),
        );

        if !config.initial_lockups.is_empty() {
            let lockups = config.initial_lockups.clone();
            boot_data.get_bulk_initial_lockups =
                Some(Box::new(move || Box::new(lockups.into_iter())));
        }

        let (chainstate, _) = StacksChainState::open_and_exec(
            false,
            config.network_id,
            &chainstate_path,
            Some(&mut boot_data),
            None,
        )
        .unwrap();

        let indexer = BitcoinIndexer::new_unit_test(&config.burnchain.working_dir);
        let mut coord = ChainsCoordinator::test_new_full(
            &config.burnchain,
            config.network_id,
            &test_path,
            OnChainRewardSetProvider(observer),
            observer,
            None,
            config.txindex,
        );
        coord.handle_new_burnchain_block().unwrap();

        let mut stacks_node = TestStacksNode::from_chainstate(chainstate);

        {
            // pre-populate burnchain, if running on bitcoin
            let prev_snapshot = SortitionDB::get_first_block_snapshot(sortdb.conn()).unwrap();
            let mut fork = TestBurnchainFork::new(
                prev_snapshot.block_height,
                &prev_snapshot.burn_header_hash,
                &prev_snapshot.index_root,
                0,
            );
            for i in prev_snapshot.block_height..config.current_block {
                let burn_block = {
                    let ic = sortdb.index_conn();
                    let mut burn_block = fork.next_block(&ic);
                    stacks_node.add_key_register(&mut burn_block, &mut miner);
                    burn_block
                };
                fork.append_block(burn_block);

                fork.mine_pending_blocks_pox(&mut sortdb, &config.burnchain, &mut coord);
            }
        }

        TestChainstate {
            config,
            sortdb: Some(sortdb),
            miner,
            stacks_node: Some(stacks_node),
            test_path,
            chainstate_path,
            coord,
            indexer: Some(indexer),
            nakamoto_parent_tenure_opt: None,
            malleablized_blocks: vec![],
            mine_malleablized_blocks: true,
            pox_5_signers_initialized: false,
        }
    }

    /// Append a Nakamoto extension block containing exactly `transactions`.
    ///
    /// Unlike the normal miner path, this deliberately keeps invalid
    /// transactions in the constructed block so consensus tests can exercise
    /// block-validation failures. The raw epoch receipt stays at this shared
    /// layer; callers decide how to interpret or snapshot it.
    pub fn append_nakamoto_block_with_txs(
        &mut self,
        transactions: &[StacksTransaction],
    ) -> TestNakamotoBlockOutcome {
        let (nakamoto_block, reward_set) = self.construct_nakamoto_block_with_txs(transactions);
        let mut sortdb = self.sortdb.take().unwrap();
        let mut stacks_node = self.stacks_node.take().unwrap();

        let execution = TestStacksNode::process_pushed_next_ready_block(
            &mut stacks_node,
            &mut sortdb,
            &mut self.coord,
            nakamoto_block.clone(),
            &reward_set,
        )
        .map(|receipt| receipt.expect("Appended Nakamoto block produced no execution receipt"));
        if execution.is_ok() {
            stacks_node.add_nakamoto_extended_blocks(vec![nakamoto_block.clone()]);
        }

        self.sortdb = Some(sortdb);
        self.stacks_node = Some(stacks_node);

        TestNakamotoBlockOutcome {
            block: nakamoto_block,
            execution,
        }
    }

    /// Start a new tenure with a block containing its tenure change, its coinbase and
    /// exactly `transactions`.
    ///
    /// Like [`Self::append_nakamoto_block_with_txs`], this keeps invalid transactions
    /// in the block. If the block is rejected, the next tenure builds on the last
    /// accepted one.
    pub fn append_nakamoto_tenure_start_block_with_txs(
        &mut self,
        transactions: &[StacksTransaction],
    ) -> TestNakamotoBlockOutcome {
        let (tenure_change, coinbase) = self.begin_block_found_tenure();
        let (nakamoto_block, reward_set, dropped) = self
            .construct_nakamoto_tenure_start_block_with_txs(tenure_change, coinbase, transactions);
        let mut sortdb = self.sortdb.take().unwrap();
        let mut stacks_node = self.stacks_node.take().unwrap();

        let execution = TestStacksNode::process_pushed_next_ready_block(
            &mut stacks_node,
            &mut sortdb,
            &mut self.coord,
            nakamoto_block.clone(),
            &reward_set,
        )
        .map(|receipt| receipt.expect("Tenure-start Nakamoto block produced no execution receipt"));
        // A block fails on its state root only after all its transactions passed. So if the
        // miner dropped some, it did by mining policy, not consensus: the result would mislead.
        if let Err(ChainstateError::InvalidStacksBlock(msg)) = &execution {
            assert!(
                dropped.is_empty() || !msg.contains("state root mismatch"),
                "The miner dropped {dropped:?}, which consensus accepts: {msg}"
            );
        }
        if execution.is_ok() {
            stacks_node.add_nakamoto_tenure_blocks(vec![nakamoto_block.clone()]);
        } else {
            // The block-commit names a tenure that never started.
            let last_tenure_id = self.miner.last_block_commit().unwrap().last_tenure_id();
            stacks_node.extend_last_tenure_with_commit(last_tenure_id);
        }

        self.sortdb = Some(sortdb);
        self.stacks_node = Some(stacks_node);

        TestNakamotoBlockOutcome {
            block: nakamoto_block,
            execution,
        }
    }

    /// Mine the block with the miner to derive its header, then put back any
    /// transaction the miner dropped, so a failing one fails the block when it is
    /// processed. Like the pre-Nakamoto consensus-test blocks, this keeps the miner's
    /// state root. Also returns the dropped transactions.
    fn construct_nakamoto_tenure_start_block_with_txs(
        &mut self,
        tenure_change: StacksTransaction,
        coinbase: StacksTransaction,
        transactions: &[StacksTransaction],
    ) -> (NakamotoBlock, RewardSet, Vec<Txid>) {
        let sortdb = self.sortdb.as_ref().unwrap();
        let chainstate = &self.stacks_node.as_ref().unwrap().chainstate;
        let payload = tenure_change.try_as_tenure_change().unwrap();
        let parent =
            NakamotoChainState::get_block_header(chainstate.db(), &payload.previous_tenure_end)
                .unwrap()
                .unwrap();
        let burn_tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
        // `Some(0)` gives the block its parent's timestamp, so its MARF hash is
        // deterministic.
        let builder = NakamotoBlockBuilder::new(
            &parent,
            &payload.tenure_consensus_hash,
            burn_tip.total_burn,
            Some(&tenure_change),
            Some(&coinbase),
            1,
            None,
            None,
            Some(0),
            DEFAULT_MAX_TENURE_BYTES,
        )
        .unwrap();
        let tenure_txs = [tenure_change, coinbase];
        let (mut block, _, _, reward_set) = TestStacksNode::make_nakamoto_block_from_txs(
            builder,
            chainstate,
            &sortdb.index_handle_at_tip(),
            tenure_txs.iter().chain(transactions).cloned().collect(),
            |_| {},
            ProblematicTx::Drop,
        )
        .unwrap();
        assert!(
            block.txs.starts_with(&tenure_txs),
            "Failed to mine the tenure change or coinbase"
        );

        let mined: HashSet<_> = block.txs.iter().map(|tx| tx.txid()).collect();
        let dropped = transactions
            .iter()
            .map(|tx| tx.txid())
            .filter(|txid| !mined.contains(txid))
            .collect();

        block.txs = tenure_txs
            .into_iter()
            .chain(transactions.iter().cloned())
            .collect();
        block.header.tx_merkle_root = compute_tx_merkle_root(&block.txs);
        self.miner.sign_nakamoto_block(&mut block);
        let signers = self.config.test_signers.clone().unwrap_or_default();
        signers.sign_block_with_reward_set(&mut block, &reward_set);
        (block, reward_set, dropped)
    }

    fn construct_nakamoto_block_with_txs(
        &mut self,
        transactions: &[StacksTransaction],
    ) -> (NakamotoBlock, RewardSet) {
        let chain_tip = NakamotoChainState::get_canonical_block_header(
            self.stacks_node.as_ref().unwrap().chainstate.db(),
            self.sortdb.as_ref().unwrap(),
        )
        .unwrap()
        .unwrap();
        let tenure_snapshot = SortitionDB::get_block_snapshot_consensus(
            self.sortdb_ref().conn(),
            &chain_tip.consensus_hash,
        )
        .unwrap()
        .unwrap();
        let epoch_id =
            SortitionDB::get_stacks_epoch(self.sortdb_ref().conn(), tenure_snapshot.block_height)
                .unwrap()
                .expect("FATAL: no epoch defined for the current Nakamoto tenure")
                .epoch_id;
        let reward_set = load_nakamoto_reward_set_for_tenure(
            &tenure_snapshot,
            &self.config.burnchain,
            &mut self.stacks_node.as_mut().unwrap().chainstate,
            &chain_tip.index_block_hash(),
            self.sortdb.as_ref().unwrap(),
            &OnChainRewardSetProvider::new(),
        )
        .expect("Failed to load the active reward set for the current Nakamoto tenure")
        .expect("The active reward set is not known for the current Nakamoto tenure");
        let mut block = NakamotoBlock {
            header: NakamotoBlockHeader {
                version: NakamotoBlockHeader::expected_version_for_epoch(epoch_id),
                chain_length: chain_tip.stacks_block_height + 1,
                burn_spent: chain_tip.anchored_header.total_burns(),
                consensus_hash: chain_tip.consensus_hash.clone(),
                parent_block_id: chain_tip.index_block_hash(),
                tx_merkle_root: Sha512Trunc256Sum::from_data(&[]),
                state_index_root: TrieHash::EMPTY,
                timestamp: 1,
                miner_signature: MessageSignature::empty(),
                signer_signature: vec![],
                pox_treatment: BitVec::ones(reward_set.pox_treatment_bitvec_len())
                    .expect("Active reward set must produce a valid PoX treatment length"),
                problematic_txs: vec![],
            },
            txs: transactions.to_vec(),
        };

        block.header.tx_merkle_root = compute_tx_merkle_root(&block.txs);
        block.header.state_index_root = self
            .compute_nakamoto_marf_root(block.header.timestamp, &block.txs)
            .unwrap_or(TrieHash::ZERO);

        self.miner.sign_nakamoto_block(&mut block);
        let signers = self.config.test_signers.clone().unwrap_or_default();
        signers.sign_block_with_reward_set(&mut block, &reward_set);
        (block, reward_set)
    }

    fn compute_nakamoto_marf_root(
        &mut self,
        block_time: u64,
        block_txs: &[StacksTransaction],
    ) -> Result<TrieHash, String> {
        let node = self.stacks_node.as_mut().unwrap();
        let sortdb = self.sortdb.as_ref().unwrap();
        let chainstate = &mut node.chainstate;
        let chain_tip = NakamotoChainState::get_canonical_block_header(chainstate.db(), sortdb)
            .unwrap()
            .unwrap();
        let (chainstate_tx, clarity_instance) = chainstate.chainstate_tx_begin();
        let burndb_conn = sortdb.index_handle_at_tip();
        let mut clarity_tx = StacksChainState::chainstate_block_begin(
            &chainstate_tx,
            clarity_instance,
            &burndb_conn,
            &chain_tip.consensus_hash,
            &chain_tip.anchored_header.block_hash(),
            &MINER_BLOCK_CONSENSUS_HASH,
            &MINER_BLOCK_HEADER_HASH,
        );
        let result = Self::inner_compute_nakamoto_marf_root(
            &mut clarity_tx,
            block_time,
            block_txs,
            chain_tip.burn_header_height,
        );
        clarity_tx.rollback_block();
        result
    }

    fn inner_compute_nakamoto_marf_root(
        clarity_tx: &mut ClarityTx,
        block_time: u64,
        block_txs: &[StacksTransaction],
        burn_header_height: u32,
    ) -> Result<TrieHash, String> {
        clarity_tx
            .connection()
            .as_free_transaction(|clarity_tx_conn| {
                clarity_tx_conn.with_clarity_db(|db| {
                    db.setup_block_metadata(Some(block_time))?;
                    Ok(())
                })
            })
            .map_err(|e| e.to_string())?;

        StacksChainState::process_block_transactions(
            clarity_tx,
            TxToProcess::all_execute(block_txs),
            0,
        )
        .map_err(|e| e.to_string())?;
        NakamotoChainState::finish_block(clarity_tx, None, false, burn_header_height)
            .map_err(|e| e.to_string())?;

        Ok(clarity_tx.seal())
    }

    /// Set up all configured test stackers in PoX-5 once for this harness,
    /// then begin a fresh tenure.
    ///
    /// Setup is split across extension blocks so contract publication,
    /// signer registration, and staking each have an independently checked
    /// receipt. A fresh tenure follows so setup execution costs cannot reduce
    /// the budget available to the caller's first test block.
    fn setup_pox_5_signers(&mut self) {
        if self.pox_5_signers_initialized {
            return;
        }

        let burn_height = self.get_burn_block_height();
        let current_epoch = SortitionDB::get_stacks_epoch(self.sortdb().conn(), burn_height)
            .unwrap()
            .expect("No epoch configured at the current burn height")
            .epoch_id;
        assert!(
            current_epoch >= StacksEpochId::Epoch40,
            "PoX-5 signers cannot be initialized before Epoch 4.0"
        );
        assert!(
            !self.config.burnchain.is_in_prepare_phase(burn_height),
            "PoX-5 signers must be initialized before its first prepare phase"
        );

        let groups = self.plan_pox_5_signer_groups();
        let mut nonces = self.pox_5_account_nonces(&groups);
        self.publish_pox_5_signer_manager_contracts(&groups, &mut nonces);
        self.register_pox_5_signer_keys(&groups, &mut nonces);
        self.stake_pox_5_stackers(&groups, &mut nonces, burn_height);
        self.pox_5_signers_initialized = true;

        // The setup tenure is harness infrastructure, so do not expose its
        // malleablized sibling through the consumer-facing tracking list.
        let tracked_malleablized_blocks = self.malleablized_blocks.len();
        self.mine_nakamoto_tenure();
        self.malleablized_blocks
            .truncate(tracked_malleablized_blocks);
    }

    fn plan_pox_5_signer_groups(&self) -> Vec<Pox5SignerGroup> {
        let test_stackers = self.config.test_stackers.clone().unwrap_or_default();
        assert!(
            !test_stackers.is_empty(),
            "Epoch 4.0 test configuration requires at least one PoX-5 test stacker"
        );

        let mut stackers_by_signer_key: BTreeMap<Vec<u8>, Vec<TestStacker>> = BTreeMap::new();
        for stacker in test_stackers {
            stackers_by_signer_key
                .entry(stacker.signer_public_key().to_bytes_compressed())
                .or_default()
                .push(stacker);
        }

        let stacker_signer_keys: BTreeSet<_> = stackers_by_signer_key.keys().cloned().collect();
        let configured_signer_keys: BTreeSet<_> = self
            .config
            .test_signers
            .as_ref()
            .expect("Epoch 4.0 test configuration requires PoX-5 test signers")
            .signer_keys
            .iter()
            .map(|signer_key| {
                StacksPublicKey::from_private(signer_key)
                    .to_bytes_compressed()
                    .to_vec()
            })
            .collect();
        assert_eq!(
            stacker_signer_keys, configured_signer_keys,
            "Epoch 4.0 test stacker signer keys must exactly match the configured test signers"
        );

        stackers_by_signer_key
            .into_iter()
            .enumerate()
            .map(|(index, (signer_key, stackers))| Pox5SignerGroup {
                signer_key,
                stackers,
                contract_name: ContractName::try_from(format!("pox5-signer-manager-{index}"))
                    .expect("PoX-5 signer-manager contract name must be valid"),
            })
            .collect()
    }

    fn pox_5_account_nonces(&mut self, groups: &[Pox5SignerGroup]) -> HashMap<StacksAddress, u64> {
        let mut nonces = HashMap::new();
        for group in groups {
            for stacker in &group.stackers {
                let address = key_to_stacks_addr(&stacker.stacker_private_key);
                if !nonces.contains_key(&address) {
                    let sortdb = self.sortdb.as_ref().unwrap();
                    let stacks_node = self.stacks_node.as_mut().unwrap();
                    let nonce = get_account(&mut stacks_node.chainstate, sortdb, &address).nonce;
                    nonces.insert(address, nonce);
                }
            }
        }
        nonces
    }

    fn next_pox_5_nonce(nonces: &mut HashMap<StacksAddress, u64>, address: &StacksAddress) -> u64 {
        let nonce = nonces
            .get_mut(address)
            .expect("Missing PoX-5 setup account nonce");
        let next = *nonce;
        *nonce += 1;
        next
    }

    fn publish_pox_5_signer_manager_contracts(
        &mut self,
        groups: &[Pox5SignerGroup],
        nonces: &mut HashMap<StacksAddress, u64>,
    ) {
        let chain_id = self.config.network_id;
        let transactions = groups
            .iter()
            .map(|group| {
                let address = group.representative_address();
                let nonce = Self::next_pox_5_nonce(nonces, &address);
                let bytes = make_contract_publish_versioned(
                    &group.representative().stacker_private_key,
                    nonce,
                    0,
                    chain_id,
                    group.contract_name.as_str(),
                    POX_5_SIGNER_MANAGER_TEST_CONTRACT_SOURCE,
                    None,
                );
                StacksTransaction::consensus_deserialize(&mut bytes.as_slice()).unwrap()
            })
            .collect();
        self.append_pox_5_setup_block("signer-manager publishes", transactions);
    }

    fn register_pox_5_signer_keys(
        &mut self,
        groups: &[Pox5SignerGroup],
        nonces: &mut HashMap<StacksAddress, u64>,
    ) {
        let chain_id = self.config.network_id;
        let transactions = groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let auth_id = u128::try_from(index).unwrap();
                let contract = group.contract_id();
                let signature = make_pox_5_signer_grant_signature(
                    &PrincipalData::Contract(contract.clone()),
                    auth_id,
                    chain_id,
                    &group.representative().signer_private_key,
                )
                .expect("Failed to sign PoX-5 signer-key grant");
                let address = group.representative_address();
                let nonce = Self::next_pox_5_nonce(nonces, &address);
                make_contract_call_tx(
                    &group.representative().stacker_private_key,
                    nonce,
                    0,
                    chain_id,
                    &address,
                    group.contract_name.clone(),
                    ClarityName::from_literal("register-self"),
                    &[
                        Value::Principal(PrincipalData::Contract(contract)),
                        Value::buff_from(group.signer_key.clone()).unwrap(),
                        Value::UInt(auth_id),
                        Value::buff_from(signature.to_rsv()).unwrap(),
                    ],
                )
            })
            .collect();
        self.append_pox_5_setup_block("signer registrations", transactions);
    }

    fn stake_pox_5_stackers(
        &mut self,
        groups: &[Pox5SignerGroup],
        nonces: &mut HashMap<StacksAddress, u64>,
        burn_height: u64,
    ) {
        let chain_id = self.config.network_id;
        let pox_5_address: StacksAddress = boot_code_addr(false);
        let mut transactions = vec![];
        for group in groups {
            let manager_contract = group.contract_id();
            for stacker in &group.stackers {
                let stacker_address = key_to_stacks_addr(&stacker.stacker_private_key);
                let nonce = Self::next_pox_5_nonce(nonces, &stacker_address);
                transactions.push(make_contract_call_tx(
                    &stacker.stacker_private_key,
                    nonce,
                    0,
                    chain_id,
                    &pox_5_address,
                    ContractName::from_literal(POX_5_NAME),
                    ClarityName::from_literal("stake"),
                    &[
                        Value::Principal(PrincipalData::Contract(manager_contract.clone())),
                        Value::UInt(stacker.amount),
                        Value::UInt(POX_5_STAKE_LOCK_CYCLES),
                        Value::UInt(u128::from(burn_height)),
                        Value::none(),
                    ],
                ));
            }
        }
        self.append_pox_5_setup_block("stakes", transactions);
    }

    fn append_pox_5_setup_block(
        &mut self,
        description: &str,
        transactions: Vec<StacksTransaction>,
    ) {
        let outcome = self.append_nakamoto_block_with_txs(&transactions);
        let receipt = outcome
            .execution
            .unwrap_or_else(|error| panic!("PoX-5 {description} block failed: {error:?}"));

        for transaction in &transactions {
            let transaction_receipt = receipt
                .tx_receipts
                .iter()
                .find(|candidate| candidate.transaction.txid() == transaction.txid())
                .unwrap_or_else(|| {
                    panic!(
                        "PoX-5 {description} transaction {} had no receipt",
                        transaction.txid()
                    )
                });
            assert!(
                transaction_receipt.vm_error.is_none(),
                "PoX-5 {description} transaction failed with VM error: {:?}",
                transaction_receipt.vm_error
            );
            assert!(
                !transaction_receipt.post_condition_aborted,
                "PoX-5 {description} transaction was aborted by a post condition"
            );
            assert!(
                matches!(
                    transaction_receipt.result,
                    Value::Response(ResponseData {
                        committed: true,
                        ..
                    })
                ),
                "PoX-5 {description} transaction returned an error: {:?}",
                transaction_receipt.result
            );
        }
    }

    /// Advances the chainstate to the specified epoch boundary by creating a tenure change block per burn block height.
    /// Panics if already past the target epoch activation height.
    pub fn advance_to_epoch_boundary(
        &mut self,
        private_key: &StacksPrivateKey,
        target_epoch: StacksEpochId,
    ) {
        let mut burn_block_height = self.get_burn_block_height();
        let mut target_height = self
            .config
            .epochs
            .as_ref()
            .expect("Epoch configuration missing")
            .iter()
            .find(|e| e.epoch_id == target_epoch)
            .expect("Target epoch not found")
            .start_height;

        assert!(
            burn_block_height <= target_height,
            "Already advanced past target epoch ({target_epoch}) activation height ({target_height}). Current burn block height: {burn_block_height}."
        );
        target_height = target_height.saturating_sub(1);

        debug!("Advancing to epoch {target_epoch} boundary at {target_height}. Current burn block height: {burn_block_height}");

        let epoch_30_height = self.epoch_start_height(StacksEpochId::Epoch30);

        let mut mined_pox_4_lockup = false;
        while burn_block_height < target_height {
            if burn_block_height < epoch_30_height - 1 {
                let current_reward_cycle = self.get_reward_cycle();
                if self.should_mine_pox_4_lockup(
                    mined_pox_4_lockup,
                    burn_block_height,
                    current_reward_cycle,
                ) {
                    debug!("Mining pox-4 lockup");
                    self.mine_pox_4_lockup(private_key);
                    mined_pox_4_lockup = true;
                } else {
                    debug!("Mining pre-nakamoto tenure");
                    let stacks_block = self.mine_pre_nakamoto_tenure_with_txs(&[]);
                    let (stacks_tip_ch, stacks_tip_bh) =
                        SortitionDB::get_canonical_stacks_chain_tip_hash(self.sortdb().conn())
                            .expect("Failed to get canonical chain tip");
                    let stacks_tip = StacksBlockId::new(&stacks_tip_ch, &stacks_tip_bh);
                    assert_eq!(stacks_block, stacks_tip);
                }
            } else {
                debug!("Mining post-nakamoto tenure");
                self.mine_nakamoto_tenure();
            }
            burn_block_height = self.get_burn_block_height();
            // Crossing into Epoch 4.0 on the way to a later target: enroll
            // the PoX-5 signers immediately, before the first prepare phase
            // of the activation cycle computes an (otherwise empty) Waterfall
            // reward set and mining cannot continue.
            if !self.pox_5_signers_initialized
                && burn_block_height < target_height
                && burn_block_height >= self.epoch_start_height(StacksEpochId::Epoch40)
            {
                self.setup_pox_5_signers();
                burn_block_height = self.get_burn_block_height();
            }
        }
    }

    /// Start height of `epoch_id` in this configuration, or `u64::MAX` if the
    /// epoch is not configured.
    fn epoch_start_height(&self, epoch_id: StacksEpochId) -> u64 {
        self.config
            .epochs
            .as_ref()
            .expect("Epoch configuration missing")
            .iter()
            .find(|e| e.epoch_id == epoch_id)
            .map(|e| e.start_height)
            .unwrap_or(u64::MAX)
    }

    /// Whether the tenure about to be mined at `burn_block_height` should
    /// include the PoX-4 lockup: it has not been mined yet, we are past both
    /// the first block and the Epoch 2.5 boundary, and we are in the reward
    /// cycle directly before the Nakamoto-activated cycle. The lockup can
    /// only be mined once PoX-4 is active.
    fn should_mine_pox_4_lockup(
        &self,
        mined_pox_4_lockup: bool,
        burn_block_height: u64,
        current_reward_cycle: u64,
    ) -> bool {
        let epoch_25_height = self.epoch_start_height(StacksEpochId::Epoch25);
        let epoch_30_reward_cycle = self
            .config
            .burnchain
            .block_height_to_reward_cycle(self.epoch_start_height(StacksEpochId::Epoch30))
            .unwrap_or(u64::MAX);
        !mined_pox_4_lockup
            && burn_block_height > self.config.current_block
            && burn_block_height + 1 >= epoch_25_height
            && current_reward_cycle + 1 == epoch_30_reward_cycle
    }

    /// This must be called after pox 4 activation and at or past the Epoch 2.5 boundary
    fn mine_pox_4_lockup(&mut self, private_key: &StacksPrivateKey) {
        let sortition_height = self.get_burn_block_height();
        let epoch_25_height = self
            .config
            .epochs
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.epoch_id == StacksEpochId::Epoch25)
            .unwrap()
            .start_height;
        assert!(
            sortition_height + 1 >= epoch_25_height,
            "Cannot mine pox-4 lockups if not at or past Epoch 2.5 boundary"
        );

        let addr = StacksAddress::p2pkh(false, &StacksPublicKey::from_private(private_key));
        let default_pox_addr =
            PoxAddress::from_legacy(AddressHashMode::SerializeP2PKH, addr.bytes().clone());

        let reward_cycle = self
            .config
            .burnchain
            .block_height_to_reward_cycle(sortition_height)
            .unwrap();

        // Create PoX-4 lockup transactions
        let stack_txs: Vec<_> = self
            .config
            .test_stackers
            .clone()
            .unwrap_or_default()
            .iter()
            .map(|test_stacker| {
                let pox_addr = test_stacker
                    .pox_addr
                    .clone()
                    .unwrap_or(default_pox_addr.clone());
                let max_amount = test_stacker.max_amount.unwrap_or(u128::MAX);
                let signature = make_pox_4_signer_key_signature(
                    &pox_addr,
                    &test_stacker.signer_private_key,
                    reward_cycle.into(),
                    &Pox4SignatureTopic::StackStx,
                    self.config.network_id,
                    12,
                    max_amount,
                    1,
                )
                .unwrap()
                .to_rsv();
                make_pox_4_lockup_chain_id(
                    &test_stacker.stacker_private_key,
                    0,
                    test_stacker.amount,
                    &pox_addr,
                    12,
                    &StacksPublicKey::from_private(&test_stacker.signer_private_key),
                    sortition_height + 1,
                    Some(signature),
                    max_amount,
                    1,
                    self.config.network_id,
                )
            })
            .collect();

        let stacks_block = self.mine_pre_nakamoto_tenure_with_txs(&stack_txs);
        let (stacks_tip_ch, stacks_tip_bh) =
            SortitionDB::get_canonical_stacks_chain_tip_hash(self.sortdb().conn()).unwrap();
        let stacks_tip = StacksBlockId::new(&stacks_tip_ch, &stacks_tip_bh);
        assert_eq!(stacks_block, stacks_tip);
    }

    /// Mines a Bitcoin block whose block-commit wins a new tenure, and returns the
    /// tenure change and coinbase for the tenure's first block.
    fn begin_block_found_tenure(&mut self) -> (StacksTransaction, StacksTransaction) {
        let (burn_ops, mut tenure_change, miner_key) =
            self.begin_nakamoto_tenure(TenureChangeCause::BlockFound);
        let (_, _, consensus_hash) = self.next_burnchain_block(burn_ops);
        let vrf_proof = self.make_nakamoto_vrf_proof(miner_key);

        tenure_change.tenure_consensus_hash = consensus_hash.clone();
        tenure_change.burn_view_consensus_hash = consensus_hash;
        let tenure_change_tx = self.miner.make_nakamoto_tenure_change(tenure_change);
        let coinbase_tx = self.miner.make_nakamoto_coinbase(None, vrf_proof);
        (tenure_change_tx, coinbase_tx)
    }

    /// Mines a new bitcoin block with a new tenure block-commit, using it to mine the start of a new Stacks Nakmoto tenure,
    /// It will mine subsequently mine the coinbase and tenure change Stacks txs.
    /// NOTE: mines a total of one Bitcoin block and one Stacks block.
    pub fn mine_nakamoto_tenure(&mut self) {
        let (tenure_change_tx, coinbase_tx) = self.begin_block_found_tenure();
        let blocks_and_sizes = self
            .make_nakamoto_tenure(tenure_change_tx, coinbase_tx, Some(0))
            .unwrap();
        assert_eq!(
            blocks_and_sizes.len(),
            1,
            "Mined more than one Nakamoto block"
        );
    }

    /// Advance an Epoch 4.0 chain to the first PoX-5 Waterfall block.
    ///
    /// Returns the Waterfall activation height so callers can inspect the
    /// reward set selected there.
    pub fn advance_to_first_pox_5_waterfall(&mut self) -> u64 {
        let burn_height = self.get_burn_block_height();
        let current_epoch = SortitionDB::get_stacks_epoch(self.sortdb().conn(), burn_height)
            .unwrap()
            .expect("No epoch configured at the current burn height")
            .epoch_id;
        assert!(
            current_epoch >= StacksEpochId::Epoch40,
            "Cannot advance to the first PoX-5 Waterfall block before Epoch 4.0"
        );

        let waterfall_height = self
            .config
            .burnchain
            .pox_constants
            .first_pox_waterfall_block(self.config.burnchain.first_block_height)
            .expect("PoX-5 activation must map to a reward cycle");
        assert!(
            burn_height <= waterfall_height,
            "Already advanced past the first PoX-5 Waterfall block at height \
             {waterfall_height}; current burn height is {burn_height}"
        );

        while self.get_burn_block_height() < waterfall_height {
            self.mine_nakamoto_tenure();
        }
        assert_eq!(
            self.get_burn_block_height(),
            waterfall_height,
            "Failed to advance to the first PoX-5 Waterfall block"
        );

        waterfall_height
    }

    /// Advance a TestChainstate into the provided epoch.
    /// If already in the target epoch, completes any pending idempotent
    /// epoch setup (PoX-5 signer enrollment for Epoch 4.0+) and otherwise
    /// does nothing. Panics if the chainstate is past the target epoch.
    pub fn advance_into_epoch(
        &mut self,
        private_key: &StacksPrivateKey,
        target_epoch: StacksEpochId,
    ) {
        let burn_block_height = self.get_burn_block_height();
        let current_epoch = SortitionDB::get_stacks_epoch(self.sortdb().conn(), burn_block_height)
            .unwrap()
            .expect("No epoch configured at the current burn height")
            .epoch_id;
        let target_height = self
            .config
            .epochs
            .as_ref()
            .expect("Epoch configuration missing")
            .iter()
            .find(|e| e.epoch_id == target_epoch)
            .expect("Target epoch not found")
            .start_height;
        assert!(
            current_epoch <= target_epoch,
            "We cannot advance backwards. Examine your bootstrap setup. Current epoch: \
             {current_epoch}. Target epoch: {target_epoch}"
        );

        if current_epoch == target_epoch {
            if target_epoch >= StacksEpochId::Epoch40 {
                self.setup_pox_5_signers();
            }
            return;
        }

        // Don't bother advancing to the boundary if we are already at it.
        if burn_block_height < target_height {
            self.advance_to_epoch_boundary(private_key, target_epoch);
            if target_epoch < StacksEpochId::Epoch30 {
                self.mine_pre_nakamoto_tenure_with_txs(&[]);
            } else {
                self.mine_nakamoto_tenure();
            }
        }
        if target_epoch >= StacksEpochId::Epoch40 {
            self.setup_pox_5_signers();
        }
        let burn_block_height = self.get_burn_block_height();
        debug!(
            "Advanced into epoch {target_epoch}. Current burn block height: {burn_block_height}"
        );
    }

    pub fn get_burnchain_db(&self, readwrite: bool) -> BurnchainDB {
        BurnchainDB::open(&self.config.burnchain.get_burnchaindb_path(), readwrite).unwrap()
    }

    pub fn get_sortition_at_height(&self, height: u64) -> Option<BlockSnapshot> {
        let sortdb = self.sortdb.as_ref().unwrap();
        let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
        let sort_handle = sortdb.index_handle(&tip.sortition_id);
        sort_handle.get_block_snapshot_by_height(height).unwrap()
    }

    pub fn get_burnchain_block_ops(
        &self,
        burn_block_hash: &BurnchainHeaderHash,
    ) -> Vec<BlockstackOperationType> {
        let burnchain_db =
            BurnchainDB::open(&self.config.burnchain.get_burnchaindb_path(), false).unwrap();
        burnchain_db
            .get_burnchain_block_ops(burn_block_hash)
            .unwrap()
    }

    pub fn get_burnchain_block_ops_at_height(
        &self,
        height: u64,
    ) -> Option<Vec<BlockstackOperationType>> {
        let sortdb = self.sortdb.as_ref().unwrap();
        let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
        let sort_handle = sortdb.index_handle(&tip.sortition_id);
        let sn = sort_handle.get_block_snapshot_by_height(height).unwrap()?;
        Some(self.get_burnchain_block_ops(&sn.burn_header_hash))
    }

    pub fn next_burnchain_block(
        &mut self,
        blockstack_ops: Vec<BlockstackOperationType>,
    ) -> (u64, BurnchainHeaderHash, ConsensusHash) {
        let x = self.inner_next_burnchain_block(blockstack_ops, true, true, true, false);
        (x.0, x.1, x.2)
    }

    pub fn next_burnchain_block_diverge(
        &mut self,
        blockstack_ops: Vec<BlockstackOperationType>,
    ) -> (u64, BurnchainHeaderHash, ConsensusHash) {
        let x = self.inner_next_burnchain_block(blockstack_ops, true, true, true, true);
        (x.0, x.1, x.2)
    }

    pub fn next_burnchain_block_and_missing_pox_anchor(
        &mut self,
        blockstack_ops: Vec<BlockstackOperationType>,
    ) -> (
        u64,
        BurnchainHeaderHash,
        ConsensusHash,
        Option<BlockHeaderHash>,
    ) {
        self.inner_next_burnchain_block(blockstack_ops, true, true, true, false)
    }

    pub fn next_burnchain_block_raw(
        &mut self,
        blockstack_ops: Vec<BlockstackOperationType>,
    ) -> (u64, BurnchainHeaderHash, ConsensusHash) {
        let x = self.inner_next_burnchain_block(blockstack_ops, false, false, true, false);
        (x.0, x.1, x.2)
    }

    pub fn next_burnchain_block_raw_sortition_only(
        &mut self,
        blockstack_ops: Vec<BlockstackOperationType>,
    ) -> (u64, BurnchainHeaderHash, ConsensusHash) {
        let x = self.inner_next_burnchain_block(blockstack_ops, false, false, false, false);
        (x.0, x.1, x.2)
    }

    pub fn next_burnchain_block_raw_and_missing_pox_anchor(
        &mut self,
        blockstack_ops: Vec<BlockstackOperationType>,
    ) -> (
        u64,
        BurnchainHeaderHash,
        ConsensusHash,
        Option<BlockHeaderHash>,
    ) {
        self.inner_next_burnchain_block(blockstack_ops, false, false, true, false)
    }

    pub fn set_ops_consensus_hash(
        blockstack_ops: &mut [BlockstackOperationType],
        ch: &ConsensusHash,
    ) {
        for op in blockstack_ops.iter_mut() {
            if let BlockstackOperationType::LeaderKeyRegister(ref mut data) = op {
                data.consensus_hash = (*ch).clone();
            }
        }
    }

    pub fn set_ops_burn_header_hash(
        blockstack_ops: &mut [BlockstackOperationType],
        bhh: &BurnchainHeaderHash,
    ) {
        for op in blockstack_ops.iter_mut() {
            op.set_burn_header_hash(bhh.clone());
        }
    }

    pub fn make_next_burnchain_block(
        burnchain: &Burnchain,
        tip_block_height: u64,
        tip_block_hash: &BurnchainHeaderHash,
        num_ops: u64,
        ops_determine_block_header: bool,
    ) -> BurnchainBlockHeader {
        test_debug!(
                "make_next_burnchain_block: tip_block_height={tip_block_height} tip_block_hash={tip_block_hash} num_ops={num_ops}"
            );
        let indexer = BitcoinIndexer::new_unit_test(&burnchain.working_dir);
        let parent_hdr = indexer
            .read_burnchain_header(tip_block_height)
            .unwrap()
            .unwrap();

        test_debug!("parent hdr ({tip_block_height}): {parent_hdr:?}");
        assert_eq!(&parent_hdr.block_hash, tip_block_hash);

        let now = BURNCHAIN_TEST_BLOCK_TIME;
        let block_header_hash = BurnchainHeaderHash::from_bitcoin_hash(
            &BitcoinIndexer::mock_bitcoin_header(
                &parent_hdr.block_hash,
                (now as u32)
                    + if ops_determine_block_header {
                        num_ops as u32
                    } else {
                        0
                    },
            )
            .bitcoin_hash(),
        );
        test_debug!(
            "Block header hash at {} is {block_header_hash}",
            tip_block_height + 1
        );

        BurnchainBlockHeader {
            block_height: tip_block_height + 1,
            block_hash: block_header_hash.clone(),
            parent_block_hash: parent_hdr.block_hash.clone(),
            num_txs: num_ops,
            timestamp: now,
        }
    }

    pub fn add_burnchain_block(
        burnchain: &Burnchain,
        block_header: &BurnchainBlockHeader,
        blockstack_ops: Vec<BlockstackOperationType>,
    ) {
        let mut burnchain_db = BurnchainDB::open(&burnchain.get_burnchaindb_path(), true).unwrap();

        let mut indexer = BitcoinIndexer::new_unit_test(&burnchain.working_dir);

        test_debug!(
            "Store header and block ops for {}-{} ({})",
            &block_header.block_hash,
            &block_header.parent_block_hash,
            block_header.block_height
        );
        indexer.raw_store_header(block_header.clone()).unwrap();
        burnchain_db
            .raw_store_burnchain_block(burnchain, &indexer, block_header.clone(), blockstack_ops)
            .unwrap();
    }

    /// Generate and commit the next burnchain block with the given block operations.
    /// * if `set_consensus_hash` is true, then each op's consensus_hash field will be set to
    ///   that of the resulting block snapshot.
    /// * if `set_burn_hash` is true, then each op's burnchain header hash field will be set to
    ///   that of the resulting block snapshot.
    ///
    /// Returns (
    ///     burnchain tip block height,
    ///     burnchain tip block hash,
    ///     burnchain tip consensus hash,
    ///     Option<missing PoX anchor block hash>
    /// )
    fn inner_next_burnchain_block(
        &mut self,
        mut blockstack_ops: Vec<BlockstackOperationType>,
        set_consensus_hash: bool,
        set_burn_hash: bool,
        update_burnchain: bool,
        ops_determine_block_header: bool,
    ) -> (
        u64,
        BurnchainHeaderHash,
        ConsensusHash,
        Option<BlockHeaderHash>,
    ) {
        let sortdb = self.sortdb.take().unwrap();
        let (block_height, block_hash, epoch_id) = {
            let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
            let epoch_id = SortitionDB::get_stacks_epoch(sortdb.conn(), tip.block_height + 1)
                .unwrap()
                .unwrap()
                .epoch_id;

            if set_consensus_hash {
                Self::set_ops_consensus_hash(&mut blockstack_ops, &tip.consensus_hash);
            }

            let block_header = Self::make_next_burnchain_block(
                &self.config.burnchain,
                tip.block_height,
                &tip.burn_header_hash,
                blockstack_ops.len() as u64,
                ops_determine_block_header,
            );

            if set_burn_hash {
                Self::set_ops_burn_header_hash(&mut blockstack_ops, &block_header.block_hash);
            }

            if update_burnchain {
                Self::add_burnchain_block(
                    &self.config.burnchain,
                    &block_header,
                    blockstack_ops.clone(),
                );
            }
            (block_header.block_height, block_header.block_hash, epoch_id)
        };

        let missing_pox_anchor_block_hash_opt = if epoch_id < StacksEpochId::Epoch30 {
            self.coord
                .handle_new_burnchain_block()
                .unwrap()
                .into_missing_block_hash()
        } else if self.coord.handle_new_nakamoto_burnchain_block().unwrap() {
            None
        } else {
            Some(BlockHeaderHash([0x00; 32]))
        };

        let pox_id = {
            let ic = sortdb.index_conn();
            let tip_sort_id = SortitionDB::get_canonical_sortition_tip(sortdb.conn()).unwrap();
            let sortdb_reader = SortitionHandleConn::open_reader(&ic, &tip_sort_id).unwrap();
            sortdb_reader.get_pox_id().unwrap()
        };

        test_debug!("\n\nafter burn block {block_hash:?}, tip PoX ID is {pox_id:?}\n\n");

        let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
        self.sortdb = Some(sortdb);
        (
            block_height,
            block_hash,
            tip.consensus_hash,
            missing_pox_anchor_block_hash_opt,
        )
    }

    /// Pre-process an epoch 2.x Stacks block.
    /// Validate it and store it to staging.
    pub fn preprocess_stacks_block(&mut self, block: &StacksBlock) -> Result<bool, String> {
        let sortdb = self.sortdb.take().unwrap();
        let mut node = self.stacks_node.take().unwrap();
        let res = {
            let sn = {
                let ic = sortdb.index_conn();
                let tip = SortitionDB::get_canonical_burn_chain_tip(&ic).unwrap();
                let sn_opt = SortitionDB::get_block_snapshot_for_winning_stacks_block(
                    &ic,
                    &tip.sortition_id,
                    &block.block_hash(),
                )
                .unwrap();
                if sn_opt.is_none() {
                    return Err(format!(
                        "No such block in canonical burn fork: {}",
                        &block.block_hash()
                    ));
                }
                sn_opt.unwrap()
            };

            let parent_sn = {
                let db_handle = sortdb.index_handle(&sn.sortition_id);
                let parent_sn = db_handle
                    .get_block_snapshot(&sn.parent_burn_header_hash)
                    .unwrap();
                parent_sn.unwrap()
            };

            let ic = sortdb.index_conn();
            node.chainstate
                .preprocess_anchored_block(
                    &ic,
                    &sn.consensus_hash,
                    block,
                    &parent_sn.consensus_hash,
                    5,
                )
                .map_err(|e| format!("Failed to preprocess anchored block: {e:?}"))
        };
        if res.is_ok() {
            let pox_id = {
                let ic = sortdb.index_conn();
                let tip_sort_id = SortitionDB::get_canonical_sortition_tip(sortdb.conn()).unwrap();
                let sortdb_reader = SortitionHandleConn::open_reader(&ic, &tip_sort_id).unwrap();
                sortdb_reader.get_pox_id().unwrap()
            };
            test_debug!(
                "\n\n{:?}: after stacks block {:?}, tip PoX ID is {pox_id:?}\n\n",
                &block.block_hash(),
                &pox_id
            );
            self.coord.handle_new_stacks_block().unwrap();
        }

        self.sortdb = Some(sortdb);
        self.stacks_node = Some(node);
        res
    }

    /// Preprocess epoch 2.x microblocks.
    /// Validate them and store them to staging.
    pub fn preprocess_stacks_microblocks(
        &mut self,
        microblocks: &[StacksMicroblock],
    ) -> Result<bool, String> {
        assert!(!microblocks.is_empty());
        let sortdb = self.sortdb.take().unwrap();
        let mut node = self.stacks_node.take().unwrap();
        let res = {
            let anchor_block_hash = microblocks[0].header.prev_block.clone();
            let sn = {
                let ic = sortdb.index_conn();
                let tip = SortitionDB::get_canonical_burn_chain_tip(&ic).unwrap();
                let sn_opt = SortitionDB::get_block_snapshot_for_winning_stacks_block(
                    &ic,
                    &tip.sortition_id,
                    &anchor_block_hash,
                )
                .unwrap();
                if sn_opt.is_none() {
                    return Err(format!(
                        "No such block in canonical burn fork: {anchor_block_hash}"
                    ));
                }
                sn_opt.unwrap()
            };

            let mut res = Ok(true);
            for mblock in microblocks.iter() {
                res = node
                    .chainstate
                    .preprocess_streamed_microblock(&sn.consensus_hash, &anchor_block_hash, mblock)
                    .map_err(|e| format!("Failed to preprocess microblock: {e:?}"));

                if res.is_err() {
                    break;
                }
            }
            res
        };

        self.sortdb = Some(sortdb);
        self.stacks_node = Some(node);
        res
    }

    /// Store the given epoch 2.x Stacks block and microblock to staging, and then try and
    /// process them.
    pub fn process_stacks_epoch_at_tip(
        &mut self,
        block: &StacksBlock,
        microblocks: &[StacksMicroblock],
    ) {
        let sortdb = self.sortdb.take().unwrap();
        let mut node = self.stacks_node.take().unwrap();
        {
            let ic = sortdb.index_conn();
            let tip = SortitionDB::get_canonical_burn_chain_tip(&ic).unwrap();
            node.chainstate
                .preprocess_stacks_epoch(&ic, &tip, block, microblocks)
                .unwrap();
        }
        self.coord.handle_new_stacks_block().unwrap();

        let pox_id = {
            let ic = sortdb.index_conn();
            let tip_sort_id = SortitionDB::get_canonical_sortition_tip(sortdb.conn()).unwrap();
            let sortdb_reader = SortitionHandleConn::open_reader(&ic, &tip_sort_id).unwrap();
            sortdb_reader.get_pox_id().unwrap()
        };
        test_debug!(
            "\n\nafter stacks block {:?}, tip PoX ID is {pox_id:?}\n\n",
            &block.block_hash()
        );

        self.sortdb = Some(sortdb);
        self.stacks_node = Some(node);
    }

    /// Store the given epoch 2.x Stacks block and microblock to the given node's staging,
    /// using the given sortition DB as well, and then try and process them.
    fn inner_process_stacks_epoch_at_tip(
        &mut self,
        sortdb: &SortitionDB,
        node: &mut TestStacksNode,
        block: &StacksBlock,
        microblocks: &[StacksMicroblock],
    ) -> Result<(), CoordinatorError> {
        {
            let ic = sortdb.index_conn();
            let tip = SortitionDB::get_canonical_burn_chain_tip(&ic)?;
            node.chainstate
                .preprocess_stacks_epoch(&ic, &tip, block, microblocks)?;
        }
        self.coord.handle_new_stacks_block()?;

        let pox_id = {
            let ic = sortdb.index_conn();
            let tip_sort_id = SortitionDB::get_canonical_sortition_tip(sortdb.conn())?;
            let sortdb_reader = SortitionHandleConn::open_reader(&ic, &tip_sort_id)?;
            sortdb_reader.get_pox_id()?
        };
        test_debug!(
            "\n\nafter stacks block {:?}, tip PoX ID is {:?}\n\n",
            &block.block_hash(),
            &pox_id
        );
        Ok(())
    }

    /// Store the given epoch 2.x Stacks block and microblock to the given node's staging,
    /// and then try and process them.
    pub fn process_stacks_epoch_at_tip_checked(
        &mut self,
        block: &StacksBlock,
        microblocks: &[StacksMicroblock],
    ) -> Result<(), CoordinatorError> {
        let sortdb = self.sortdb.take().unwrap();
        let mut node = self.stacks_node.take().unwrap();
        let res = self.inner_process_stacks_epoch_at_tip(&sortdb, &mut node, block, microblocks);
        self.sortdb = Some(sortdb);
        self.stacks_node = Some(node);
        res
    }

    /// Accept a new Stacks block and microblocks via the relayer, and then try to process
    /// them.
    pub fn process_stacks_epoch(
        &mut self,
        block: &StacksBlock,
        consensus_hash: &ConsensusHash,
        microblocks: &[StacksMicroblock],
    ) {
        let sortdb = self.sortdb.take().unwrap();
        let mut node = self.stacks_node.take().unwrap();
        {
            let ic = sortdb.index_conn();
            Relayer::process_new_anchored_block(
                &ic,
                &mut node.chainstate,
                consensus_hash,
                block,
                0,
            )
            .unwrap();

            let block_hash = block.block_hash();
            for mblock in microblocks.iter() {
                node.chainstate
                    .preprocess_streamed_microblock(consensus_hash, &block_hash, mblock)
                    .unwrap();
            }
        }
        self.coord.handle_new_stacks_block().unwrap();

        let pox_id = {
            let ic = sortdb.index_conn();
            let tip_sort_id = SortitionDB::get_canonical_sortition_tip(sortdb.conn()).unwrap();
            let sortdb_reader = SortitionHandleConn::open_reader(&ic, &tip_sort_id).unwrap();
            sortdb_reader.get_pox_id().unwrap()
        };

        test_debug!(
            "\n\nafter stacks block {:?}, tip PoX ID is {:?}\n\n",
            &block.block_hash(),
            &pox_id
        );

        self.sortdb = Some(sortdb);
        self.stacks_node = Some(node);
    }

    pub fn add_empty_burnchain_block(&mut self) -> (u64, BurnchainHeaderHash, ConsensusHash) {
        self.next_burnchain_block(vec![])
    }

    pub fn mine_empty_tenure(&mut self) -> (u64, BurnchainHeaderHash, ConsensusHash) {
        let (burn_ops, ..) = self.begin_nakamoto_tenure(TenureChangeCause::BlockFound);
        let result = self.next_burnchain_block(burn_ops);
        // remove the last block commit so that the testpeer doesn't try to build off of this tenure
        self.miner.block_commits.pop();
        result
    }

    pub fn chainstate(&mut self) -> &mut StacksChainState {
        &mut self.stacks_node.as_mut().unwrap().chainstate
    }

    pub fn chainstate_ref(&self) -> &StacksChainState {
        &self.stacks_node.as_ref().unwrap().chainstate
    }

    pub fn sortdb(&mut self) -> &mut SortitionDB {
        self.sortdb.as_mut().unwrap()
    }

    pub fn sortdb_ref(&self) -> &SortitionDB {
        self.sortdb.as_ref().unwrap()
    }

    pub fn stacks_node(&mut self) -> &mut TestStacksNode {
        self.stacks_node.as_mut().unwrap()
    }

    pub fn stacks_node_ref(&self) -> &TestStacksNode {
        self.stacks_node.as_ref().unwrap()
    }

    /// Mines a pre-naka tenure with the given transactions. Creates a coinbase tx. Processes the tenure
    /// NOTE: mines one burnchain block and one Stacks block.
    fn mine_pre_nakamoto_tenure_with_txs(&mut self, txs: &[StacksTransaction]) -> StacksBlockId {
        let (burn_ops, stacks_block, microblocks) = self.make_pre_nakamoto_tenure_with_txs(txs);

        let (_, _, consensus_hash) = self.next_burnchain_block(burn_ops);

        self.process_stacks_epoch_at_tip(&stacks_block, &microblocks);

        StacksBlockId::new(&consensus_hash, &stacks_block.block_hash())
    }

    /// Make a pre-naka tenure with the given transactions
    pub fn make_pre_nakamoto_tenure_with_txs(
        &mut self,
        txs: &[StacksTransaction],
    ) -> (
        Vec<BlockstackOperationType>,
        StacksBlock,
        Vec<StacksMicroblock>,
    ) {
        let microblock_privkey = self.miner.next_microblock_privkey();
        let microblock_pubkeyhash =
            Hash160::from_node_public_key(&StacksPublicKey::from_private(&microblock_privkey));
        let burnchain = self.config.burnchain.clone();
        self.make_tenure(
            |ref mut miner,
             ref mut sortdb,
             ref mut chainstate,
             vrf_proof,
             ref parent_opt,
             ref parent_microblock_header_opt| {
                let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
                let parent_tip = StacksChainState::get_anchored_block_header_info(
                    chainstate.db(),
                    &tip.canonical_stacks_tip_consensus_hash,
                    &tip.canonical_stacks_tip_hash,
                )
                .unwrap()
                .unwrap_or_else(|| {
                    StacksChainState::get_genesis_header_info(chainstate.db()).unwrap()
                });

                let coinbase_tx = make_coinbase(miner, tip.block_height.try_into().unwrap());

                let mut block_txs = vec![coinbase_tx];
                block_txs.extend_from_slice(txs);

                let snapshot = sortdb
                    .index_handle_at_tip()
                    .get_block_snapshot(&parent_tip.burn_header_hash)
                    .unwrap()
                    .unwrap();

                let block_builder = StacksBlockBuilder::make_regtest_block_builder(
                    &burnchain,
                    &parent_tip,
                    vrf_proof,
                    snapshot.total_burn,
                    &microblock_pubkeyhash,
                )
                .unwrap();
                let (anchored_block, _size, _cost) =
                    StacksBlockBuilder::make_anchored_block_from_txs(
                        block_builder,
                        chainstate,
                        &sortdb.index_handle(&tip.sortition_id),
                        block_txs.clone(),
                    )
                    .unwrap();
                assert_eq!(anchored_block.txs.len(), block_txs.len());
                (anchored_block, vec![])
            },
        )
    }

    /// Calculate blockstack ops for the given stacks and burn blocks
    pub fn calculate_block_ops(
        &mut self,
        sortition_tip: &BlockSnapshot,
        burn_block: &mut TestBurnchainBlock,
        last_key: &LeaderKeyRegisterOp,
        stacks_block: &StacksBlock,
        microblocks: Vec<StacksMicroblock>,
        parent_block_snapshot_opt: Option<&BlockSnapshot>,
    ) -> Vec<BlockstackOperationType> {
        let mut sortdb = self.sortdb.take().unwrap();
        let mut stacks_node = self.stacks_node.take().unwrap();

        let mut block_commit_op = stacks_node.make_tenure_commitment(
            &sortdb,
            burn_block,
            &mut self.miner,
            stacks_block,
            microblocks,
            1000,
            last_key,
            parent_block_snapshot_opt,
        );

        // patch up block-commit -- these blocks all mine off of genesis
        if stacks_block.header.parent_block == BlockHeaderHash([0u8; 32]) {
            block_commit_op.parent_block_ptr = 0;
            block_commit_op.parent_vtxindex = 0;
        }

        let leader_key_op = stacks_node.add_key_register(burn_block, &mut self.miner);

        // patch in reward set info
        let recipients = get_next_recipients(
            sortition_tip,
            &mut stacks_node.chainstate,
            &mut sortdb,
            &self.config.burnchain,
            &OnChainRewardSetProvider::new(),
        )
        .unwrap_or_else(|e| panic!("Failure fetching recipient set: {e:?}"));
        block_commit_op.commit_outs = RewardSetInfo::commit_outs_for(
            recipients,
            self.config
                .burnchain
                .is_in_prepare_phase(burn_block.block_height),
            false,
        );
        // Put everything back
        self.stacks_node = Some(stacks_node);
        self.sortdb = Some(sortdb);

        debug!(
            "Block commit at height {} has {} recipients: {:?}",
            block_commit_op.block_height,
            block_commit_op.commit_outs.len(),
            &block_commit_op.commit_outs
        );
        vec![
            BlockstackOperationType::LeaderKeyRegister(leader_key_op),
            BlockstackOperationType::LeaderBlockCommit(block_commit_op),
        ]
    }
    /// Make a tenure, using `tenure_builder` to generate a Stacks block and a list of
    /// microblocks.
    pub fn make_tenure<F>(
        &mut self,
        mut tenure_builder: F,
    ) -> (
        Vec<BlockstackOperationType>,
        StacksBlock,
        Vec<StacksMicroblock>,
    )
    where
        F: FnMut(
            &mut TestMiner,
            &mut SortitionDB,
            &mut StacksChainState,
            &VRFProof,
            Option<&StacksBlock>,
            Option<&StacksMicroblockHeader>,
        ) -> (StacksBlock, Vec<StacksMicroblock>),
    {
        let mut sortdb = self.sortdb.take().unwrap();
        let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();

        let mut burn_block = TestBurnchainBlock::new(&tip, 0);
        let mut stacks_node = self.stacks_node.take().unwrap();

        let parent_block_opt = stacks_node
            .anchored_blocks
            .iter()
            .find(|block| block.block_hash() == tip.canonical_stacks_tip_hash);
        let parent_sortition_opt = parent_block_opt.and_then(|parent_block| {
            let ic = sortdb.index_conn();
            SortitionDB::get_block_snapshot_for_winning_stacks_block(
                &ic,
                &tip.sortition_id,
                &parent_block.block_hash(),
            )
            .unwrap()
        });

        let parent_microblock_header_opt =
            get_last_microblock_header(&stacks_node, &self.miner, parent_block_opt);
        let last_key = stacks_node.get_last_key(&self.miner);

        let network_id = self.config.network_id;
        let chainstate_path = get_chainstate_path_str(&self.config.test_name);
        let burn_block_height = burn_block.block_height;

        let proof = self
            .miner
            .make_proof(
                &last_key.public_key,
                &burn_block.parent_snapshot.sortition_hash,
            )
            .unwrap_or_else(|| panic!("FATAL: no private key for {:?}", last_key.public_key));

        let (stacks_block, microblocks) = tenure_builder(
            &mut self.miner,
            &mut sortdb,
            &mut stacks_node.chainstate,
            &proof,
            parent_block_opt,
            parent_microblock_header_opt.as_ref(),
        );

        self.stacks_node = Some(stacks_node);
        self.sortdb = Some(sortdb);
        let block_ops = self.calculate_block_ops(
            &tip,
            &mut burn_block,
            &last_key,
            &stacks_block,
            microblocks.clone(),
            parent_sortition_opt.as_ref(),
        );
        (block_ops, stacks_block, microblocks)
    }

    pub fn get_burn_block_height(&self) -> u64 {
        SortitionDB::get_canonical_burn_chain_tip(
            self.sortdb.as_ref().expect("Failed to get sortdb").conn(),
        )
        .expect("Failed to get canonical burn chain tip")
        .block_height
    }

    pub fn get_reward_cycle(&self) -> u64 {
        let block_height = self.get_burn_block_height();
        self.config
            .burnchain
            .block_height_to_reward_cycle(block_height)
            .unwrap_or_else(|| panic!("Failed to get reward cycle for block height {block_height}"))
    }

    /// Start the next Nakamoto tenure.
    /// This generates the VRF key and block-commit txs, as well as the TenureChange and
    /// leader key this commit references
    pub fn begin_nakamoto_tenure(
        &mut self,
        tenure_change_cause: TenureChangeCause,
    ) -> (
        Vec<BlockstackOperationType>,
        TenureChangePayload,
        LeaderKeyRegisterOp,
    ) {
        let mut sortdb = self.sortdb.take().unwrap();
        let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();

        let mut burn_block = TestBurnchainBlock::new(&tip, 0);
        let mut stacks_node = self.stacks_node.take().unwrap();

        let (last_tenure_id, parent_block_opt, parent_tenure_opt) =
            if let Some(nakamoto_parent_tenure) = self.nakamoto_parent_tenure_opt.as_ref() {
                (
                    nakamoto_parent_tenure.first().as_ref().unwrap().block_id(),
                    None,
                    Some(nakamoto_parent_tenure.clone()),
                )
            } else {
                get_nakamoto_parent(&self.miner, &stacks_node, &sortdb)
            };

        // find the VRF leader key register tx to use.
        // it's the one pointed to by the parent tenure
        let parent_consensus_hash_and_tenure_start_id_opt =
            if let Some(parent_tenure) = parent_tenure_opt.as_ref() {
                let tenure_start_block = parent_tenure.first().unwrap();
                Some((
                    tenure_start_block.header.consensus_hash.clone(),
                    tenure_start_block.block_id(),
                ))
            } else if let Some(parent_block) = parent_block_opt.as_ref() {
                let parent_header_info =
                    StacksChainState::get_stacks_block_header_info_by_index_block_hash(
                        stacks_node.chainstate.db(),
                        &last_tenure_id,
                    )
                    .unwrap()
                    .unwrap();
                Some((
                    parent_header_info.consensus_hash.clone(),
                    parent_header_info.index_block_hash(),
                ))
            } else {
                None
            };

        let (ch, parent_tenure_start_block_id) = parent_consensus_hash_and_tenure_start_id_opt
            .clone()
            .expect("No leader key");
        let tenure_sn = SortitionDB::get_block_snapshot_consensus(sortdb.conn(), &ch)
            .unwrap()
            .unwrap();
        let tenure_block_commit = get_block_commit_by_txid(
            sortdb.conn(),
            &tenure_sn.sortition_id,
            &tenure_sn.winning_block_txid,
        )
        .unwrap()
        .unwrap_or_else(|| {
            panic!(
                "Parent tenure start block ID {parent_tenure_start_block_id} has no block-commit"
            )
        });

        let last_key = SortitionDB::get_leader_key_at(
            &sortdb.index_conn(),
            tenure_block_commit.key_block_ptr.into(),
            tenure_block_commit.key_vtxindex.into(),
            &tenure_sn.sortition_id,
        )
        .unwrap()
        .unwrap();

        let network_id = self.config.network_id;
        let chainstate_path = self.chainstate_path.clone();
        let burn_block_height = burn_block.block_height;

        let (mut block_commit_op, tenure_change_payload) = stacks_node.begin_nakamoto_tenure(
            &sortdb,
            &mut self.miner,
            &mut burn_block,
            &last_key,
            parent_block_opt.as_ref(),
            parent_tenure_opt.as_deref(),
            1000,
            tenure_change_cause,
        );

        // patch up block-commit -- these blocks all mine off of genesis
        if last_tenure_id == StacksBlockId(BOOT_BLOCK_HASH.0) {
            block_commit_op.parent_block_ptr = 0;
            block_commit_op.parent_vtxindex = 0;
        }

        let mut burn_ops = vec![];
        if self.miner.last_VRF_public_key().is_none() {
            let leader_key_op = stacks_node.add_key_register(&mut burn_block, &mut self.miner);
            burn_ops.push(BlockstackOperationType::LeaderKeyRegister(leader_key_op));
        }

        // patch in reward set info
        let recipients = get_nakamoto_next_recipients(
            &tip,
            &mut sortdb,
            &mut stacks_node.chainstate,
            &tenure_change_payload.previous_tenure_end,
            &self.config.burnchain,
        )
        .unwrap_or_else(|e| panic!("Failure fetching recipient set: {e:?}"));
        block_commit_op.commit_outs = RewardSetInfo::commit_outs_for(
            recipients,
            self.config
                .burnchain
                .is_in_prepare_phase(burn_block.block_height),
            false,
        );
        test_debug!(
            "Block commit at height {} has {} recipients: {:?}",
            block_commit_op.block_height,
            block_commit_op.commit_outs.len(),
            &block_commit_op.commit_outs
        );

        burn_ops.push(BlockstackOperationType::LeaderBlockCommit(block_commit_op));

        // prepare to mine
        let miner_addr = self.miner.origin_address().unwrap();
        let miner_account = get_account(&mut stacks_node.chainstate, &sortdb, &miner_addr);
        self.miner.set_nonce(miner_account.nonce);

        self.stacks_node = Some(stacks_node);
        self.sortdb = Some(sortdb);
        (burn_ops, tenure_change_payload, last_key)
    }

    /// Make the VRF proof for this tenure.
    /// Call after processing the block-commit
    pub fn make_nakamoto_vrf_proof(&mut self, miner_key: LeaderKeyRegisterOp) -> VRFProof {
        let sortdb = self.sortdb.take().unwrap();
        let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
        let proof = self
            .miner
            .make_proof(&miner_key.public_key, &tip.sortition_hash)
            .unwrap_or_else(|| panic!("FATAL: no private key for {:?}", miner_key.public_key));
        self.sortdb = Some(sortdb);
        debug!(
            "VRF proof made from {:?} over {}: {proof:?}",
            miner_key.public_key, &tip.sortition_hash
        );
        proof
    }

    /// Produce and process a Nakamoto tenure, after processing the block-commit from
    /// begin_nakamoto_tenure().  You'd process the burnchain ops from begin_nakamoto_tenure(),
    /// take the consensus hash, and feed it in here.
    ///
    /// Returns the blocks, their sizes, and runtime costs
    pub fn make_nakamoto_tenure(
        &mut self,
        tenure_change: StacksTransaction,
        coinbase: StacksTransaction,
        timestamp: Option<u64>,
    ) -> Result<Vec<(NakamotoBlock, u64, ExecutionCost)>, ChainstateError> {
        let cycle = self.get_reward_cycle();
        let mut signers = self.config.test_signers.clone().unwrap_or_default();
        signers.generate_aggregate_key(cycle);

        let mut sortdb = self.sortdb.take().unwrap();
        let mut stacks_node = self.stacks_node.take().unwrap();
        let blocks = TestStacksNode::make_nakamoto_tenure_blocks(
            &mut stacks_node.chainstate,
            &mut sortdb,
            &mut self.miner,
            &mut signers,
            &tenure_change
                .try_as_tenure_change()
                .unwrap()
                .tenure_consensus_hash
                .clone(),
            Some(tenure_change),
            Some(coinbase),
            &mut self.coord,
            |_| {},
            |_, _, _, _| vec![],
            |_| true,
            self.mine_malleablized_blocks,
            self.nakamoto_parent_tenure_opt.is_none(),
            timestamp,
        )?;

        let just_blocks = blocks
            .clone()
            .into_iter()
            .map(|(block, _, _, _)| block)
            .collect();

        stacks_node.add_nakamoto_tenure_blocks(just_blocks);

        let mut malleablized_blocks: Vec<NakamotoBlock> = blocks
            .clone()
            .into_iter()
            .flat_map(|(_, _, _, malleablized)| malleablized)
            .collect();

        self.malleablized_blocks.append(&mut malleablized_blocks);

        let block_data = blocks
            .into_iter()
            .map(|(blk, sz, cost, _)| (blk, sz, cost))
            .collect();

        self.sortdb = Some(sortdb);
        self.stacks_node = Some(stacks_node);
        Ok(block_data)
    }

    /// Create an epoch list for testing Epoch 2.5 onwards
    pub fn epoch_2_5_onwards(first_burnchain_height: u64) -> EpochList {
        info!(
            "StacksEpoch 2.5 onwards unit test first_burnchain_height = {first_burnchain_height}"
        );
        EpochList::new(&[
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch10,
                start_height: 0,
                end_height: 0,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_1_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch20,
                start_height: 0,
                end_height: 0,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_2_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch2_05,
                start_height: 0,
                end_height: 0,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_2_05,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch21,
                start_height: 0,
                end_height: 0,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_2_1,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch22,
                start_height: 0,
                end_height: 0,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_2_2,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch23,
                start_height: 0,
                end_height: 0,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_2_3,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch24,
                start_height: 0,
                end_height: 0,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_2_4,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch25,
                start_height: 0,
                end_height: first_burnchain_height,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_5,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch30,
                start_height: first_burnchain_height,
                end_height: first_burnchain_height + 1,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch31,
                start_height: first_burnchain_height + 1,
                end_height: first_burnchain_height + 2,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_1,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch32,
                start_height: first_burnchain_height + 2,
                end_height: first_burnchain_height + 3,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_2,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch33,
                start_height: first_burnchain_height + 3,
                end_height: first_burnchain_height + 4,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_3,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch34,
                start_height: first_burnchain_height + 4,
                end_height: first_burnchain_height + 5,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_4,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch40,
                start_height: first_burnchain_height + 5,
                // Two 7-block reward cycles: `configure_pox_5_transition`
                // may shift the Epoch 4.0 start to the next PoX-5-safe
                // height, and the width absorbs that shift so the Epoch 4.1
                // boundary never has to move.
                end_height: first_burnchain_height + 19,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_4_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch41,
                start_height: first_burnchain_height + 19,
                end_height: first_burnchain_height + 20,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_4_1,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch42,
                start_height: first_burnchain_height + 20,
                end_height: STACKS_EPOCH_MAX,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_4_2,
            },
        ])
    }

    pub fn all_epochs(first_burnchain_height: u64) -> EpochList {
        info!("StacksEpoch all_epochs first_burn_height = {first_burnchain_height}");

        EpochList::new(&[
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch10,
                start_height: 0,
                end_height: first_burnchain_height,
                block_limit: ExecutionCost::max_value(),
                network_epoch: PEER_VERSION_EPOCH_1_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch20,
                start_height: first_burnchain_height,
                end_height: first_burnchain_height + 1,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch2_05,
                start_height: first_burnchain_height + 1,
                end_height: first_burnchain_height + 2,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_05,
            },
            StacksEpoch {
                // Give a few extra blocks for pre naka blocks
                // Since we may want to create multiple stacks blocks
                // per epoch (especially for clarity version testing)
                epoch_id: StacksEpochId::Epoch21,
                start_height: first_burnchain_height + 2,
                end_height: first_burnchain_height + 4,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_1,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch22,
                start_height: first_burnchain_height + 4,
                end_height: first_burnchain_height + 8,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_2,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch23,
                start_height: first_burnchain_height + 8,
                end_height: first_burnchain_height + 12,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_3,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch24,
                start_height: first_burnchain_height + 12,
                end_height: first_burnchain_height + 16,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_4,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch25,
                // Give an extra couple burn blocks for epoch 25 to activate pox-4
                start_height: first_burnchain_height + 16,
                end_height: first_burnchain_height + 28,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_2_5,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch30,
                start_height: first_burnchain_height + 28,
                end_height: first_burnchain_height + 29,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch31,
                start_height: first_burnchain_height + 29,
                end_height: first_burnchain_height + 30,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_1,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch32,
                start_height: first_burnchain_height + 30,
                end_height: first_burnchain_height + 31,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_2,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch33,
                start_height: first_burnchain_height + 31,
                end_height: first_burnchain_height + 32,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_3,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch34,
                start_height: first_burnchain_height + 32,
                end_height: first_burnchain_height + 33,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_3_4,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch40,
                start_height: first_burnchain_height + 33,
                // Two 7-block reward cycles: `configure_pox_5_transition`
                // may shift the Epoch 4.0 start to the next PoX-5-safe
                // height, and the width absorbs that shift so the Epoch 4.1
                // boundary never has to move.
                end_height: first_burnchain_height + 47,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_4_0,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch41,
                start_height: first_burnchain_height + 47,
                end_height: first_burnchain_height + 48,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_4_1,
            },
            StacksEpoch {
                epoch_id: StacksEpochId::Epoch42,
                start_height: first_burnchain_height + 48,
                end_height: STACKS_EPOCH_MAX,
                block_limit: BLOCK_LIMIT_MAINNET_21.clone(),
                network_epoch: PEER_VERSION_EPOCH_4_2,
            },
        ])
    }
}

#[test]
/// Tests that we can instantiate a chainstate from nothing and advance sequentially through every epoch
fn advance_through_all_epochs() {
    let privk = StacksPrivateKey::random();
    let mut boot_plan = NakamotoBootPlan::new(function_name!())
        .with_pox_constants(7, 3)
        .with_private_key(privk.clone());
    let first_burnchain_height = (boot_plan.pox_constants.pox_4_activation_height
        + boot_plan.pox_constants.reward_cycle_length
        + 1) as u64;

    let epochs = TestChainstate::all_epochs(first_burnchain_height);
    boot_plan = boot_plan.with_epochs(epochs);
    let mut chainstate = boot_plan.to_chainstate(None, Some(first_burnchain_height));
    let burn_block_height = chainstate.get_burn_block_height();
    let current_epoch =
        SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height)
            .unwrap()
            .unwrap()
            .epoch_id;
    assert_eq!(current_epoch, StacksEpochId::Epoch20);

    // Make sure we can advance through every single epoch.
    for target_epoch in [
        StacksEpochId::Epoch2_05,
        StacksEpochId::Epoch21,
        StacksEpochId::Epoch22,
        StacksEpochId::Epoch23,
        StacksEpochId::Epoch24,
        StacksEpochId::Epoch25,
        StacksEpochId::Epoch30,
        StacksEpochId::Epoch31,
        StacksEpochId::Epoch32,
        StacksEpochId::Epoch33,
        StacksEpochId::Epoch34,
        StacksEpochId::Epoch40,
        StacksEpochId::Epoch41,
        StacksEpochId::Epoch42,
    ] {
        chainstate.advance_to_epoch_boundary(&privk, target_epoch);
        let burn_block_height = chainstate.get_burn_block_height();
        let current_epoch =
            SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height)
                .unwrap()
                .unwrap()
                .epoch_id;
        assert!(current_epoch < target_epoch);
        let next_epoch =
            SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height + 1)
                .unwrap()
                .unwrap()
                .epoch_id;
        assert_eq!(next_epoch, target_epoch);
    }
}

#[test]
#[should_panic(expected = "Epoch 4.1 requires an enabled Epoch 4.0")]
/// A schedule that enables Epoch 4.1 without Epoch 4.0 must be rejected:
/// PoX-5 activates with Epoch 4.0, so such a chain would silently run
/// Epoch 4.1 under classic PoX.
fn reject_epoch_41_schedule_without_epoch_40() {
    let privk = StacksPrivateKey::random();
    let mut boot_plan = NakamotoBootPlan::new(function_name!())
        .with_pox_constants(7, 3)
        .with_private_key(privk);
    let first_burnchain_height = (boot_plan.pox_constants.pox_4_activation_height
        + boot_plan.pox_constants.reward_cycle_length
        + 1) as u64;
    let mut epochs = TestChainstate::all_epochs(first_burnchain_height).to_vec();
    // Collapse Epoch 4.0 to zero width so Epoch 4.1 is enabled without it.
    let epoch_40_index = epochs
        .iter()
        .position(|epoch| epoch.epoch_id == StacksEpochId::Epoch40)
        .expect("all_epochs must contain Epoch 4.0");
    let epoch_40_start = epochs[epoch_40_index].start_height;
    epochs[epoch_40_index].end_height = epoch_40_start;
    epochs[epoch_40_index + 1].start_height = epoch_40_start;
    boot_plan = boot_plan.with_epochs(EpochList::new(&epochs));

    let _ = boot_plan.to_chainstate(None, Some(first_burnchain_height));
}

#[test]
/// Cross the Epoch 4.0 -> 4.1 boundary for real.
///
/// `advance_through_all_epochs` stops one block *short* of each activation
/// height, so nothing else executes the 4.0 -> 4.1 transition arm.
fn advance_into_epoch_41_runs_the_epoch_transition() {
    assert_advance_into_epoch_runs_the_epoch_transition(function_name!(), StacksEpochId::Epoch41);
}

#[test]
/// Cross the Epoch 4.1 -> 4.2 boundary for real.
///
/// `advance_through_all_epochs` stops one block *short* of each activation
/// height, so nothing else executes the 4.1 -> 4.2 transition arm.
fn advance_into_epoch_42_runs_the_epoch_transition() {
    assert_advance_into_epoch_runs_the_epoch_transition(function_name!(), StacksEpochId::Epoch42);
}

/// Boot a chainstate on [`TestChainstate::all_epochs`], advance into
/// `target_epoch`, and check that its epoch initializer ran.
///
/// The initializers for the epochs this covers deploy nothing, so the
/// persisted Clarity epoch is their only observable effect.
fn assert_advance_into_epoch_runs_the_epoch_transition(
    test_name: &str,
    target_epoch: StacksEpochId,
) {
    let privk = StacksPrivateKey::random();
    let mut boot_plan = NakamotoBootPlan::new(test_name)
        .with_pox_constants(7, 3)
        .with_private_key(privk.clone());
    let first_burnchain_height = (boot_plan.pox_constants.pox_4_activation_height
        + boot_plan.pox_constants.reward_cycle_length
        + 1) as u64;
    let epochs = TestChainstate::all_epochs(first_burnchain_height);
    boot_plan = boot_plan.with_epochs(epochs);
    let mut chainstate = boot_plan.to_chainstate(None, Some(first_burnchain_height));

    chainstate.advance_into_epoch(&privk, target_epoch);

    let burn_block_height = chainstate.get_burn_block_height();
    let current_epoch =
        SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height)
            .unwrap()
            .unwrap()
            .epoch_id;
    assert_eq!(current_epoch, target_epoch);

    let sortdb = chainstate.sortdb.take().unwrap();
    let (consensus_hash, block_bhh) =
        SortitionDB::get_canonical_stacks_chain_tip_hash(sortdb.conn()).unwrap();
    let stacks_block_id = StacksBlockId::new(&consensus_hash, &block_bhh);
    let iconn = sortdb.index_handle_at_tip();
    let clarity_epoch = chainstate
        .chainstate()
        .with_read_only_clarity_tx(&iconn, &stacks_block_id, |conn| conn.get_epoch())
        .expect("failed to open a read-only Clarity connection at the tip");
    chainstate.sortdb = Some(sortdb);

    assert_eq!(
        clarity_epoch, target_epoch,
        "the {target_epoch} initializer must bump the Clarity DB epoch version"
    );
}

#[test]
/// Guard against drift between the Rust mirror constant
/// `POX_5_SIGNER_SET_MIN_USTX` and the Clarity `SIGNER_SET_MIN_USTX` baked
/// into `pox-5.clar`. Boot a chainstate into Epoch 4.0 (which deploys the
/// pox-5 boot contract), call its `get-pox-info` read-only function at the
/// chain tip, and assert the reported `min-amount-ustx` matches the Rust
/// constant.
fn pox_5_get_pox_info_min_amount_matches_rust_constant() {
    let privk = StacksPrivateKey::random();
    let mut boot_plan = NakamotoBootPlan::new(function_name!())
        .with_pox_constants(7, 3)
        .with_private_key(privk.clone());
    let first_burnchain_height = (boot_plan.pox_constants.pox_4_activation_height
        + boot_plan.pox_constants.reward_cycle_length
        + 1) as u64;
    let epochs = TestChainstate::all_epochs(first_burnchain_height);
    boot_plan = boot_plan.with_epochs(epochs);
    let mut chainstate = boot_plan.to_chainstate(None, Some(first_burnchain_height));

    // Boundary advancement must stop before Epoch 4.0 and must not try to
    // enroll signers before the pox-5 boot contract exists.
    let epoch_40_start = chainstate
        .config
        .epochs
        .as_ref()
        .unwrap()
        .get(StacksEpochId::Epoch40)
        .unwrap()
        .start_height;
    chainstate.advance_to_epoch_boundary(&privk, StacksEpochId::Epoch40);
    assert_eq!(chainstate.get_burn_block_height(), epoch_40_start - 1);
    assert!(
        !chainstate.pox_5_signers_initialized,
        "Boundary advancement must not initialize PoX-5 signers"
    );

    // Entering Epoch 4.0 deploys pox-5 and performs the shared signer setup.
    chainstate.advance_into_epoch(&privk, StacksEpochId::Epoch40);
    assert!(
        chainstate.pox_5_signers_initialized,
        "Entering Epoch 4.0 must initialize PoX-5 signers"
    );
    let burn_block_height = chainstate.get_burn_block_height();
    let current_epoch =
        SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height)
            .unwrap()
            .unwrap()
            .epoch_id;
    assert_eq!(current_epoch, StacksEpochId::Epoch40);

    // Re-entering the current epoch is a true no-op: signer setup is
    // idempotent and does not append duplicate setup blocks or tenures.
    let stacks_tip_before =
        SortitionDB::get_canonical_stacks_chain_tip_hash(chainstate.sortdb().conn()).unwrap();
    chainstate.advance_into_epoch(&privk, StacksEpochId::Epoch40);
    assert_eq!(chainstate.get_burn_block_height(), burn_block_height);
    assert_eq!(
        SortitionDB::get_canonical_stacks_chain_tip_hash(chainstate.sortdb().conn()).unwrap(),
        stacks_tip_before
    );

    // Call pox-5's `get-pox-info` read-only function at the chain tip.
    let sortdb = chainstate.sortdb.take().unwrap();
    let (consensus_hash, block_bhh) =
        SortitionDB::get_canonical_stacks_chain_tip_hash(sortdb.conn()).unwrap();
    let stacks_block_id = StacksBlockId::new(&consensus_hash, &block_bhh);
    let iconn = sortdb.index_handle_at_tip();
    let pox_info = chainstate.chainstate().clarity_eval_read_only(
        &iconn,
        &stacks_block_id,
        &boot_code_id(POX_5_NAME, false),
        "(get-pox-info)",
    );
    chainstate.sortdb = Some(sortdb);

    let min_amount_ustx = pox_info
        .expect_result_ok()
        .expect("pox-5 get-pox-info returned an (err ..) response")
        .expect_tuple()
        .unwrap()
        .get("min-amount-ustx")
        .unwrap()
        .to_owned()
        .expect_u128()
        .unwrap();

    assert_eq!(
        min_amount_ustx,
        u128::from(POX_5_SIGNER_SET_MIN_USTX),
        "pox-5 get-pox-info min-amount-ustx must match the POX_5_SIGNER_SET_MIN_USTX Rust constant",
    );
}

#[test]
/// Tests that we can instantiate a chainstate from nothing and
/// bootstrap to nakamoto
fn advance_to_nakamoto_bootstrapped() {
    let privk = StacksPrivateKey::random();
    let mut boot_plan = NakamotoBootPlan::new(function_name!())
        .with_pox_constants(7, 3)
        .with_private_key(privk.clone());
    let epochs = TestChainstate::epoch_2_5_onwards(
        (boot_plan.pox_constants.pox_4_activation_height
            + boot_plan.pox_constants.reward_cycle_length
            + 1) as u64,
    );
    boot_plan = boot_plan.with_epochs(epochs);
    let mut chainstate = boot_plan.to_chainstate(None, None);
    chainstate.advance_to_epoch_boundary(&privk, StacksEpochId::Epoch30);
    let burn_block_height = chainstate.get_burn_block_height();
    let current_epoch =
        SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height)
            .unwrap()
            .unwrap()
            .epoch_id;
    assert_eq!(current_epoch, StacksEpochId::Epoch25);
    let next_epoch =
        SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height + 1)
            .unwrap()
            .unwrap()
            .epoch_id;
    assert_eq!(next_epoch, StacksEpochId::Epoch30);
}

#[test]
/// Tests that we can instantiate a chainstate from nothing and
/// bootstrap directly from nakamoto and across it
fn advance_through_nakamoto_bootstrapped() {
    let privk = StacksPrivateKey::random();
    let mut boot_plan = NakamotoBootPlan::new(function_name!())
        .with_pox_constants(7, 3)
        .with_private_key(privk.clone());
    let epochs = TestChainstate::epoch_2_5_onwards(
        (boot_plan.pox_constants.pox_4_activation_height
            + boot_plan.pox_constants.reward_cycle_length
            + 1) as u64,
    );
    let epoch_vec = epochs.clone().to_vec();
    let final_epoch = epoch_vec.last().unwrap().epoch_id;
    let penultimate_epoch = epoch_vec.get(epoch_vec.len() - 2).unwrap().epoch_id;

    let activation_height = boot_plan.pox_constants.pox_4_activation_height;
    boot_plan = boot_plan.with_epochs(epochs);
    let mut chainstate = boot_plan.to_chainstate(None, Some(activation_height.into()));
    // Make sure we can advance through every single epoch.
    chainstate.advance_to_epoch_boundary(&privk, final_epoch);
    let burn_block_height = chainstate.get_burn_block_height();
    let current_epoch =
        SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height)
            .unwrap()
            .unwrap()
            .epoch_id;
    assert_eq!(current_epoch, penultimate_epoch);
    let next_epoch =
        SortitionDB::get_stacks_epoch(chainstate.sortdb().conn(), burn_block_height + 1)
            .unwrap()
            .unwrap()
            .epoch_id;
    assert_eq!(next_epoch, final_epoch);
}
