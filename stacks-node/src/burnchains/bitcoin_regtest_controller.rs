// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2024 Stacks Open Internet Foundation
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

use std::cmp;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use stacks::burnchains::bitcoin::address::{
    BitcoinAddress, Error as BitcoinAddressError, LegacyBitcoinAddress, LegacyBitcoinAddressType,
    SegwitBitcoinAddress,
};
use stacks::burnchains::bitcoin::indexer::{
    BitcoinIndexer, BitcoinIndexerConfig, BitcoinIndexerRuntime,
};
use stacks::burnchains::bitcoin::spv::SpvClient;
use stacks::burnchains::bitcoin::BitcoinNetworkType;
use stacks::burnchains::db::BurnchainDB;
use stacks::burnchains::indexer::BurnchainIndexer;
use stacks::burnchains::{
    Burnchain, BurnchainParameters, Error as burnchain_error, PublicKey, Txid,
};
use stacks::chainstate::burn::db::sortdb::SortitionDB;
use stacks::chainstate::burn::operations::{
    BlockstackOperationType, DelegateStxOp, LeaderBlockCommitOp, LeaderKeyRegisterOp, PreStxOp,
    StackStxOp, TransferStxOp, VoteForAggregateKeyOp,
};
use stacks::chainstate::burn::BlockSnapshot;
#[cfg(test)]
use stacks::chainstate::burn::Opcodes;
use stacks::chainstate::coordinator::comm::CoordinatorChannels;
#[cfg(test)]
use stacks::chainstate::stacks::address::PoxAddress;
use stacks::config::BurnchainConfig;
#[cfg(test)]
use stacks::config::{
    OP_TX_ANY_ESTIM_SIZE, OP_TX_DELEGATE_STACKS_ESTIM_SIZE, OP_TX_PRE_STACKS_ESTIM_SIZE,
    OP_TX_STACK_STX_ESTIM_SIZE, OP_TX_TRANSFER_STACKS_ESTIM_SIZE, OP_TX_VOTE_AGG_ESTIM_SIZE,
};
use stacks::core::{EpochList, StacksEpochId};
use stacks::monitoring::{increment_btc_blocks_received_counter, increment_btc_ops_sent_counter};
use stacks_common::codec::StacksMessageCodec;
use stacks_common::deps_common::bitcoin::blockdata::opcodes;
use stacks_common::deps_common::bitcoin::blockdata::script::{Builder, Script};
use stacks_common::deps_common::bitcoin::blockdata::transaction::{
    OutPoint, Transaction, TxIn, TxOut,
};
use stacks_common::deps_common::bitcoin::network::serialize::{serialize, serialize_hex};
use stacks_common::deps_common::bitcoin::util::hash::Sha256dHash;
use stacks_common::types::chainstate::BurnchainHeaderHash;
#[cfg(test)]
use stacks_common::util::hash::hex_bytes;
use stacks_common::util::hash::Hash160;
use stacks_common::util::secp256k1::Secp256k1PublicKey;
use stacks_common::util::sleep_ms;

use super::super::operations::BurnchainOpSigner;
use super::super::Config;
use super::Error as BurnchainControllerError;
use crate::burnchains::replacement_pricing::{
    self, bitcoin_amount, Conflict, PricingError, ReplacementPolicy,
};
use crate::burnchains::rpc::bitcoin_rpc_client::{
    BitcoinRpcClient, BitcoinRpcClientError, BitcoinRpcClientResult, ImportDescriptorsRequest,
    Timestamp,
};
use crate::burnchains::rpc::rpc_transport::RpcError;

/// The number of bitcoin blocks that can have
///  passed since the UTXO cache was last refreshed before
///  the cache is force-reset.
const UTXO_CACHE_STALENESS_LIMIT: u64 = 6;
const DUST_UTXO_LIMIT: u64 = 5500;
/// Minimum delay between retries of a pending block commit (managed fees only).
const BLOCK_COMMIT_RETRY_INTERVAL: Duration = Duration::from_secs(15);
/// Largest mempool descendant set of a pending commit that a replacement will evict.
const MAX_CONFLICT_DESCENDANTS: u64 = 100;

/// Hash-attempt allowance per requested block for custom-signet development/test mining.
///
/// The value 100M is about 20.7x the initial expected work (~4.84M hashes), versus Core's 1M
/// default.
///
/// This budget neither sets block cadence nor guarantees success after difficulty increases, but it
/// provides ample headroom against unlucky nonce searches at the initial difficulty.
#[cfg(test)]
const SIGNET_MINING_MAX_TRIES_PER_BLOCK: u64 = 100_000_000;

#[cfg(test)]
// Used to inject invalid block commits during testing.
pub static TEST_MAGIC_BYTES: std::sync::Mutex<Option<[u8; 2]>> = std::sync::Mutex::new(None);

pub struct BitcoinRegtestController {
    config: Config,
    indexer: BitcoinIndexer,
    db: Option<SortitionDB>,
    burnchain_db: Option<BurnchainDB>,
    chain_tip: Option<BlockSnapshot>,
    use_coordinator: Option<CoordinatorChannels>,
    burnchain_config: Option<Burnchain>,
    ongoing_block_commit: Option<OngoingBlockCommit>,
    should_keep_running: Option<Arc<AtomicBool>>,
    /// Optional Bitcoin RPC client used to interact with a `bitcoind` node.
    /// - For **miner** node this field must be always `Some`.
    /// - For **other** node (e.g. follower node), this field is `None`.
    rpc_client: Option<BitcoinRpcClient>,
}

#[derive(Clone)]
pub struct OngoingBlockCommit {
    pub payload: LeaderBlockCommitOp,
    utxos: UTXOSet,
    fees: LeaderBlockCommitFees,
    /// Actual input value minus every signed output, including change. This
    /// includes replacement surcharges, but excludes the PoX/sunset spend.
    miner_fee: u64,
    /// Last signed attempt, retained even after acknowledgement for exact fee/size bounds.
    signed_tx: Transaction,
    txids: Vec<Txid>,
    broadcast: CommitBroadcast,
    /// Earliest time a pending commit may be retried (managed fees only).
    retry_after: Instant,
}

/// What Bitcoin has told us about the last signed attempt.
#[derive(Clone, Debug)]
enum CommitBroadcast {
    /// Not yet acknowledged. A transport error does not establish that Bitcoin
    /// rejected the transaction, so these exact bytes are resent.
    Unacknowledged(Transaction),
    Acknowledged,
    /// Bitcoin refused these exact bytes, so reprice instead of resending.
    Rejected,
    /// Some attempt in the chain has confirmed; no further fee raises.
    Confirmed,
}

impl OngoingBlockCommit {
    /// Whether the signed attempt pays less than the current target for its own
    /// size. Always `false` unless block commit fees are managed.
    fn needs_fee_raise(&self, settings: &BurnchainConfig) -> bool {
        if !settings.block_commit_fee_management_enabled() {
            return false;
        }
        if let Some(rate) = settings.block_commit_fee_rate_sat_per_kvb {
            return BitcoinRegtestController::commit_vsize(&self.signed_tx, &self.utxos)
                .and_then(|size| replacement_pricing::rate_fee(rate, size))
                .is_ok_and(|target| self.miner_fee < target);
        }
        u128::from(self.miner_fee)
            < u128::from(settings.satoshis_per_byte) * u128::from(self.fees.min_tx_size())
    }
}

#[derive(Clone)]
struct LeaderBlockCommitFees {
    sunset_fee: u64,
    fee_rate: u64,
    sortition_fee: u64,
    outputs_len: u64,
    default_tx_size: u64,
    spent_in_attempts: u64,
    is_rbf_enabled: bool,
    final_size: u64,
}

// TODO: add tests from mutation testing results #4862
#[cfg_attr(test, mutants::skip)]
pub fn burnchain_params_from_config(config: &BurnchainConfig) -> BurnchainParameters {
    let (network, _) = config.get_bitcoin_network();
    let mut params = BurnchainParameters::from_params(&config.chain, &network)
        .expect("Bitcoin network unsupported");
    if let Some(first_burn_block_height) = config.first_burn_block_height {
        params.first_block_height = first_burn_block_height;
    }
    params
}

// TODO: add tests from mutation testing results #4863
#[cfg_attr(test, mutants::skip)]
/// Helper method to create a BitcoinIndexer
pub fn make_bitcoin_indexer(
    config: &Config,
    should_keep_running: Option<Arc<AtomicBool>>,
) -> BitcoinIndexer {
    let burnchain_params = burnchain_params_from_config(&config.burnchain);
    let indexer_config = {
        let burnchain_config = config.burnchain.clone();
        BitcoinIndexerConfig {
            peer_host: burnchain_config.peer_host,
            peer_port: burnchain_config.peer_port,
            rpc_port: burnchain_config.rpc_port,
            username: burnchain_config.username,
            password: burnchain_config.password,
            timeout: burnchain_config.timeout,
            socket_timeout: burnchain_config.socket_timeout,
            spv_headers_path: config.get_spv_headers_file_path(),
            first_block: burnchain_params.first_block_height,
            magic_bytes: burnchain_config.magic_bytes,
            epochs: burnchain_config.epochs,
            signet_challenge: burnchain_config.signet_challenge,
        }
    };

    let (_, network_type) = config.burnchain.get_bitcoin_network();
    let indexer_runtime = BitcoinIndexerRuntime::new(network_type, indexer_config.timeout);
    BitcoinIndexer {
        config: indexer_config,
        runtime: indexer_runtime,
        should_keep_running,
    }
}

pub fn get_satoshis_per_byte(config: &Config) -> u64 {
    config.get_burnchain_config().satoshis_per_byte
}

pub fn get_rbf_fee_increment(config: &Config) -> u64 {
    config.get_burnchain_config().rbf_fee_increment
}

pub fn get_max_rbf(config: &Config) -> u64 {
    config.get_burnchain_config().max_rbf
}

impl LeaderBlockCommitFees {
    pub fn fees_from_previous_tx(
        &self,
        payload: &LeaderBlockCommitOp,
        config: &Config,
    ) -> LeaderBlockCommitFees {
        let mut fees = LeaderBlockCommitFees::estimated_fees_from_payload(payload, config);
        fees.spent_in_attempts = cmp::max(1, self.spent_in_attempts);
        fees.final_size = self.final_size;
        let settings = config.get_burnchain_config();
        fees.fee_rate = if settings.block_commit_fee_management_enabled() {
            // Never price a replacement below the current target.
            cmp::max(
                self.fee_rate.saturating_add(settings.rbf_fee_increment),
                settings.satoshis_per_byte,
            )
        } else {
            self.fee_rate + settings.rbf_fee_increment
        };
        fees.is_rbf_enabled = true;
        fees
    }

    pub fn estimated_fees_from_payload(
        payload: &LeaderBlockCommitOp,
        config: &Config,
    ) -> LeaderBlockCommitFees {
        let sunset_fee = if payload.sunset_burn > 0 {
            cmp::max(payload.sunset_burn, DUST_UTXO_LIMIT)
        } else {
            0
        };

        let number_of_transfers = payload.commit_outs.len() as u64;
        let value_per_transfer = payload.burn_fee / number_of_transfers;
        let sortition_fee = value_per_transfer * number_of_transfers;
        let spent_in_attempts = 0;
        let fee_rate = get_satoshis_per_byte(config);
        let default_tx_size = config.burnchain.block_commit_tx_estimated_size;

        LeaderBlockCommitFees {
            sunset_fee,
            fee_rate,
            sortition_fee,
            outputs_len: number_of_transfers,
            default_tx_size,
            spent_in_attempts,
            is_rbf_enabled: false,
            final_size: 0,
        }
    }

    pub fn estimated_miner_fee(&self) -> u64 {
        self.fee_rate * self.default_tx_size
    }

    pub fn rbf_fee(&self) -> u64 {
        if self.is_rbf_enabled {
            self.spent_in_attempts + self.default_tx_size
        } else {
            0
        }
    }

    pub fn estimated_amount_required(&self) -> u64 {
        self.estimated_miner_fee() + self.rbf_fee() + self.sunset_fee + self.sortition_fee
    }

    pub fn total_spent(&self) -> u64 {
        self.fee_rate * self.final_size
            + self.spent_in_attempts
            + self.sunset_fee
            + self.sortition_fee
    }

    pub fn amount_per_output(&self) -> u64 {
        self.sortition_fee / self.outputs_len
    }

    pub fn total_spent_in_outputs(&self) -> u64 {
        self.sunset_fee + self.sortition_fee
    }

    pub fn min_tx_size(&self) -> u64 {
        cmp::max(self.final_size, self.default_tx_size)
    }

    pub fn register_replacement(&mut self, tx_size: u64) {
        let new_size = cmp::max(tx_size, self.final_size);
        if self.is_rbf_enabled {
            self.spent_in_attempts += new_size;
        }
        self.final_size = new_size;
    }
}

/// Extension methods for working with [`BitcoinRpcClient`] result
/// that log failures and panic.
#[cfg(test)]
trait BitcoinRpcClientResultExt<T> {
    /// Unwraps the result, returning the value if `Ok`.
    ///
    /// If the result is an `Err`, it logs the error with the given context
    /// using the [`error!`] macro and then panics.
    fn unwrap_or_log_panic(self, context: &str) -> T;
    /// Ensure the result is `Ok`, ignoring its value.
    ///
    /// If the result is an `Err`, it logs the error with the given context
    /// using the [`error!`] macro and then panics.
    fn ok_or_log_panic(self, context: &str);
}

#[cfg(test)]
impl<T> BitcoinRpcClientResultExt<T> for Result<T, BitcoinRpcClientError> {
    fn unwrap_or_log_panic(self, context: &str) -> T {
        match self {
            Ok(val) => val,
            Err(e) => {
                error!("Bitcoin RPC failure: {context} {e:?}");
                panic!();
            }
        }
    }

    fn ok_or_log_panic(self, context: &str) {
        _ = self.unwrap_or_log_panic(context);
    }
}

/// Represents errors that can occur when using [`BitcoinRegtestController`].
#[derive(Debug, thiserror::Error)]
pub enum BitcoinRegtestControllerError {
    /// Error related to Bitcoin RPC failures.
    #[error("Bitcoin RPC error: {0}")]
    Rpc(#[from] BitcoinRpcClientError),
    /// Error related to invalid or malformed [`Secp256k1PublicKey`].
    #[error("Invalid public key: {0}")]
    InvalidPublicKey(BitcoinAddressError),
    /// A descriptor import was rejected by the bitcoin node.
    #[error("Importing descriptor failed: {0}")]
    ImportDescriptors(String),
    /// The configured mining wallet does not exist in the bitcoin node's wallet directory.
    #[error("Configured bitcoin wallet `{0}` was not found; create or restore it before starting the miner")]
    WalletNotFound(String),
}

/// Alias for results returned from [`BitcoinRegtestController`] operations.
pub type BitcoinRegtestControllerResult<T> = Result<T, BitcoinRegtestControllerError>;

impl BitcoinRegtestControllerError {
    /// Whether retrying could plausibly succeed, i.e. bitcoind is not reachable
    /// yet. Only connection-level failures clear on their own: a rejection from
    /// bitcoind, or a serialization failure, will fail again identically.
    fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Rpc(BitcoinRpcClientError::Rpc(
                RpcError::NetworkIO(_)
                    | RpcError::NetworkStacksLib(_)
                    | RpcError::NetworkStacksCommon(_)
            ))
        )
    }
}

impl BitcoinRegtestController {
    // TODO: add tests from mutation testing results #4864
    #[cfg_attr(test, mutants::skip)]
    pub fn with_burnchain(
        config: Config,
        coordinator_channel: Option<CoordinatorChannels>,
        burnchain: Option<Burnchain>,
        should_keep_running: Option<Arc<AtomicBool>>,
    ) -> Self {
        std::fs::create_dir_all(config.get_burnchain_path_str()).expect("Unable to create workdir");
        let (_, network_id) = config.burnchain.get_bitcoin_network();

        let res = SpvClient::new(
            &config.get_spv_headers_file_path(),
            0,
            None,
            network_id,
            true,
            false,
        );
        if let Err(err) = res {
            error!("Unable to init block headers: {err}");
            panic!()
        }

        let burnchain_params = burnchain_params_from_config(&config.burnchain);

        if network_id == BitcoinNetworkType::Mainnet && config.burnchain.epochs.is_some() {
            panic!("It is an error to set custom epochs while running on Mainnet: network_id {network_id:?} config.burnchain {:#?}",
                   &config.burnchain);
        }

        let indexer_config = {
            let burnchain_config = config.burnchain.clone();
            BitcoinIndexerConfig {
                peer_host: burnchain_config.peer_host,
                peer_port: burnchain_config.peer_port,
                rpc_port: burnchain_config.rpc_port,
                username: burnchain_config.username,
                password: burnchain_config.password,
                timeout: burnchain_config.timeout,
                socket_timeout: burnchain_config.socket_timeout,
                spv_headers_path: config.get_spv_headers_file_path(),
                first_block: burnchain_params.first_block_height,
                magic_bytes: burnchain_config.magic_bytes,
                epochs: burnchain_config.epochs,
                signet_challenge: burnchain_config.signet_challenge,
            }
        };

        let (_, network_type) = config.burnchain.get_bitcoin_network();
        let indexer_runtime = BitcoinIndexerRuntime::new(network_type, config.burnchain.timeout);
        let burnchain_indexer = BitcoinIndexer {
            config: indexer_config,
            runtime: indexer_runtime,
            should_keep_running: should_keep_running.clone(),
        };

        let rpc_client = Self::create_rpc_client_unchecked(&config);

        Self {
            use_coordinator: coordinator_channel,
            config,
            indexer: burnchain_indexer,
            db: None,
            burnchain_db: None,
            chain_tip: None,
            burnchain_config: burnchain,
            ongoing_block_commit: None,
            should_keep_running,
            rpc_client,
        }
    }

    // TODO: add tests from mutation testing results #4864
    #[cfg_attr(test, mutants::skip)]
    /// create a dummy bitcoin regtest controller.
    ///   used just for submitting bitcoin ops.
    pub fn new_dummy(config: Config) -> Self {
        let burnchain_params = burnchain_params_from_config(&config.burnchain);

        let indexer_config = {
            let burnchain_config = config.burnchain.clone();
            BitcoinIndexerConfig {
                peer_host: burnchain_config.peer_host,
                peer_port: burnchain_config.peer_port,
                rpc_port: burnchain_config.rpc_port,
                username: burnchain_config.username,
                password: burnchain_config.password,
                timeout: burnchain_config.timeout,
                socket_timeout: burnchain_config.socket_timeout,
                spv_headers_path: config.get_spv_headers_file_path(),
                first_block: burnchain_params.first_block_height,
                magic_bytes: burnchain_config.magic_bytes,
                epochs: burnchain_config.epochs,
                signet_challenge: burnchain_config.signet_challenge,
            }
        };

        let (_, network_type) = config.burnchain.get_bitcoin_network();
        let indexer_runtime = BitcoinIndexerRuntime::new(network_type, config.burnchain.timeout);
        let burnchain_indexer = BitcoinIndexer {
            config: indexer_config,
            runtime: indexer_runtime,
            should_keep_running: None,
        };

        let rpc_client = Self::create_rpc_client_unchecked(&config);

        Self {
            use_coordinator: None,
            config,
            indexer: burnchain_indexer,
            db: None,
            burnchain_db: None,
            chain_tip: None,
            burnchain_config: None,
            ongoing_block_commit: None,
            should_keep_running: None,
            rpc_client,
        }
    }

    /// Creates a dummy bitcoin regtest controller, with the given ongoing block-commits
    pub fn new_ongoing_dummy(config: Config, ongoing: Option<OngoingBlockCommit>) -> Self {
        let mut ret = Self::new_dummy(config);
        ret.ongoing_block_commit = ongoing;
        ret
    }

    /// Get an owned copy of the ongoing block commit state
    pub fn get_ongoing_commit(&self) -> Option<OngoingBlockCommit> {
        self.ongoing_block_commit.clone()
    }

    /// Set the ongoing block commit state
    pub fn set_ongoing_commit(&mut self, ongoing: Option<OngoingBlockCommit>) {
        self.ongoing_block_commit = ongoing;
    }

    /// Get the default Burnchain instance from our config
    fn default_burnchain(&self) -> Burnchain {
        match &self.burnchain_config {
            Some(burnchain) => burnchain.clone(),
            None => self.config.get_burnchain(),
        }
    }

    /// Get the Burnchain in use
    pub fn get_burnchain(&self) -> Burnchain {
        match self.burnchain_config {
            Some(ref burnchain) => burnchain.clone(),
            None => self.default_burnchain(),
        }
    }

    /// Attempt to create a new [`BitcoinRpcClient`] from the given [`Config`].
    ///
    /// If the provided config indicates that the node is a **miner**,
    /// tries to instantiate it or **panics** otherwise.
    /// If the node is **not** a miner, returns None (e.g. follower node).
    fn create_rpc_client_unchecked(config: &Config) -> Option<BitcoinRpcClient> {
        config.node.miner.then(|| {
            BitcoinRpcClient::from_stx_config(config)
                .expect("unable to instantiate the RPC client for miner node!")
        })
    }

    /// Attempt to get a reference to the underlying [`BitcoinRpcClient`].
    ///
    /// This function will panic if the RPC client has not been configured
    /// (i.e. [`Self::create_rpc_client_unchecked`] returned `None` during initialization),
    /// but an attempt is made to use it anyway.
    ///
    /// In practice, this means the node is expected to act as a miner,
    /// yet no [`BitcoinRpcClient`] was created or properly configured.
    fn get_rpc_client(&self) -> &BitcoinRpcClient {
        self.rpc_client
            .as_ref()
            .expect("BUG: BitcoinRpcClient is required, but it has not been configured properly!")
    }

    fn receive_blocks(
        &mut self,
        block_for_sortitions: bool,
        target_block_height: u64,
    ) -> Result<(BlockSnapshot, u64), BurnchainControllerError> {
        // Only the run loop's controller syncs; the coordinator-less dummies just submit ops.
        let coordinator_comms = self
            .use_coordinator
            .clone()
            .expect("BUG: syncing the burnchain requires a coordinator");

        let mut burnchain = self.get_burnchain();
        let (burnchain_tip, burnchain_height) = loop {
            if !self.should_keep_running() {
                return Err(BurnchainControllerError::CoordinatorClosed);
            }

            match burnchain.sync_with_indexer(
                &mut self.indexer,
                coordinator_comms.clone(),
                Some(target_block_height),
                Some(burnchain.pox_constants.reward_cycle_length as u64),
                self.should_keep_running.clone(),
            ) {
                Ok(_) => {
                    increment_btc_blocks_received_counter();

                    // initialize the dbs...
                    self.sortdb_mut();

                    // wait for the chains coordinator to catch up with us.
                    if block_for_sortitions {
                        self.wait_for_sortitions(coordinator_comms, target_block_height)?;
                    }

                    // NOTE: This is the latest _sortition_ on the canonical sortition history, not the latest burnchain block!
                    let sort_tip =
                        SortitionDB::get_canonical_burn_chain_tip(self.sortdb_ref().conn())
                            .expect("Sortition DB error.");

                    let burnchain_height = self
                        .indexer
                        .get_highest_header_height()
                        .map_err(BurnchainControllerError::IndexerError)?;
                    break (sort_tip, burnchain_height);
                }
                Err(e) => {
                    // keep trying
                    error!("Unable to sync with burnchain: {e}");
                    match e {
                        burnchain_error::CoordinatorClosed => {
                            return Err(BurnchainControllerError::CoordinatorClosed)
                        }
                        burnchain_error::TrySyncAgain => {
                            // try again immediately
                            continue;
                        }
                        burnchain_error::BurnchainPeerBroken => {
                            // remote burnchain peer broke, and produced a shorter blockchain fork.
                            // just keep trying
                            sleep_ms(5000);
                            continue;
                        }
                        _ => {
                            // delay and try again
                            sleep_ms(5000);
                            continue;
                        }
                    }
                }
            }
        };

        let received = self
            .chain_tip
            .as_ref()
            .map(|tip| tip.block_height)
            .unwrap_or(0)
            == burnchain_tip.block_height;
        self.chain_tip = Some(burnchain_tip.clone());
        debug!("Done receiving blocks");

        if self.config.burnchain.fault_injection_burnchain_block_delay > 0 && received {
            info!(
                "Fault injection: delaying burnchain blocks by {} milliseconds",
                self.config.burnchain.fault_injection_burnchain_block_delay
            );
            sleep_ms(self.config.burnchain.fault_injection_burnchain_block_delay);
        }

        Ok((burnchain_tip, burnchain_height))
    }

    fn should_keep_running(&self) -> bool {
        match self.should_keep_running {
            Some(ref should_keep_running) => should_keep_running.load(Ordering::SeqCst),
            _ => true,
        }
    }

    /// Retrieve all loaded wallets.
    pub fn list_wallets(&self) -> BitcoinRegtestControllerResult<Vec<String>> {
        Ok(self.get_rpc_client().list_wallets()?)
    }

    /// Ensures the configured wallet exists and is loaded in the connected
    /// bitcoin node, loading it from disk when needed.
    ///
    /// Operators who want the wallet to survive a bitcoind restart set
    /// `wallet=<name>` in `bitcoin.conf`.
    pub fn ensure_wallet_loaded(&self) -> BitcoinRegtestControllerResult<()> {
        let wallet_name = self.get_wallet_name();

        if self.list_wallets()?.iter().any(|name| name == wallet_name) {
            return Ok(());
        }

        let on_disk_wallets = self.get_rpc_client().list_wallet_dir()?;
        if on_disk_wallets.iter().any(|name| name == wallet_name) {
            self.get_rpc_client().load_wallet(wallet_name)?;
        } else {
            return Err(BitcoinRegtestControllerError::WalletNotFound(
                wallet_name.to_string(),
            ));
        }
        Ok(())
    }

    /// Block until the miner's bitcoin wallet is loaded, retrying while
    /// bitcoind may still be starting up. Fatal on misconfiguration or timeout.
    pub fn ensure_miner_wallet_loaded(&self) {
        /// Milliseconds to wait between wallet load attempts during startup
        const WALLET_LOAD_INTERVAL_MS: u64 = 10_000;
        /// Total wallet load attempts before giving up on bitcoind
        const WALLET_LOAD_ATTEMPTS: u64 = 6;

        let mut last_error = String::from("none recorded");
        for attempt in 1..=WALLET_LOAD_ATTEMPTS {
            match self.ensure_wallet_loaded() {
                Ok(()) => return,
                Err(e) if e.is_transient() => {
                    warn!("Error ensuring bitcoin wallet is loaded, will retry: {e:?}");
                    last_error = e.to_string();
                }
                // misconfiguration or a bug: retrying cannot fix it
                Err(e) => panic!("FATAL: {e}"),
            }
            if attempt < WALLET_LOAD_ATTEMPTS {
                sleep_ms(WALLET_LOAD_INTERVAL_MS);
            }
        }
        panic!(
            "FATAL: unable to load a bitcoin wallet after {WALLET_LOAD_ATTEMPTS} attempts, \
             exiting. Last error: {last_error}"
        );
    }

    pub fn get_utxos(
        &self,
        epoch_id: StacksEpochId,
        public_key: &Secp256k1PublicKey,
        total_required: u64,
        utxos_to_exclude: Option<UTXOSet>,
        block_height: u64,
    ) -> Option<UTXOSet> {
        let pub_key_rev = self.to_epoch_aware_pubkey(epoch_id, public_key);

        // Configure UTXO filter
        let address = self.get_miner_address(epoch_id, &pub_key_rev);
        test_debug!("Get UTXOs for {} ({address})", pub_key_rev.to_hex());

        let mut utxos = loop {
            let result = self.retrieve_utxo_set(
                &address,
                false,
                total_required,
                &utxos_to_exclude,
                block_height,
            );

            // Perform request
            match result {
                Ok(utxos) => {
                    break utxos;
                }
                Err(e) => {
                    error!("Bitcoin RPC failure: error listing utxos {e:?}");
                    sleep_ms(5000);
                    continue;
                }
            };
        };

        let utxos = if utxos.is_empty() {
            let (_, network) = self.config.burnchain.get_bitcoin_network();
            loop {
                if let BitcoinNetworkType::Regtest = network {
                    // Performing this operation on Mainnet / Testnet is very expensive, and can be longer than bitcoin block time.
                    // Assuming that miners are in charge of correctly operating their bitcoind nodes sounds
                    // reasonable to me.
                    // $ bitcoin-cli importaddress mxVFsFW5N4mu1HPkxPttorvocvzeZ7KZyk
                    let result = self.import_public_key(&pub_key_rev);
                    if let Err(error) = result {
                        warn!(
                            "Import public key '{}' failed: {error:?}",
                            &pub_key_rev.to_hex()
                        );
                    }
                    sleep_ms(1000);
                }

                let result = self.retrieve_utxo_set(
                    &address,
                    false,
                    total_required,
                    &utxos_to_exclude,
                    block_height,
                );

                utxos = match result {
                    Ok(utxos) => utxos,
                    Err(e) => {
                        error!("Bitcoin RPC failure: error listing utxos {e:?}");
                        sleep_ms(5000);
                        continue;
                    }
                };

                test_debug!("Unspent for {address:?}: {utxos:?}");

                if utxos.is_empty() {
                    return None;
                } else {
                    break utxos;
                }
            }
        } else {
            debug!("Got {} UTXOs for {address:?}", utxos.utxos.len(),);
            utxos
        };

        let total_unspent = utxos.total_available();
        if total_unspent < total_required {
            warn!(
                "Total unspent {total_unspent} < {total_required} for {:?}",
                &pub_key_rev.to_hex()
            );
            return None;
        }

        Some(utxos)
    }

    fn build_leader_key_register_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: LeaderKeyRegisterOp,
        signer: &mut BurnchainOpSigner,
    ) -> Result<Transaction, BurnchainControllerError> {
        let public_key = signer.get_public_key();

        // reload the config to find satoshis_per_byte changes
        let btc_miner_fee = self.config.burnchain.leader_key_tx_estimated_size
            * get_satoshis_per_byte(&self.config);
        let budget_for_outputs = DUST_UTXO_LIMIT;
        let total_required = btc_miner_fee + budget_for_outputs;

        let (mut tx, mut utxos) =
            self.prepare_tx(epoch_id, &public_key, total_required, None, None, 0)?;

        // Serialize the payload
        let op_bytes = {
            let mut buffer = vec![];
            let mut magic_bytes = self.config.burnchain.magic_bytes.as_bytes().to_vec();
            buffer.append(&mut magic_bytes);
            payload
                .consensus_serialize(&mut buffer)
                .expect("FATAL: invalid operation");
            buffer
        };

        let consensus_output = TxOut {
            value: 0,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::All::OP_RETURN)
                .push_slice(&op_bytes)
                .into_script(),
        };

        tx.output = vec![consensus_output];

        let fee_rate = get_satoshis_per_byte(&self.config);

        self.finalize_tx(
            epoch_id,
            &mut tx,
            budget_for_outputs,
            0,
            self.config.burnchain.leader_key_tx_estimated_size,
            fee_rate,
            &mut utxos,
            signer,
            true, // key register op requires change output to exist
        );

        increment_btc_ops_sent_counter();

        info!(
            "Miner node: submitting leader_key_register op - {}, waiting for its inclusion in the next Bitcoin block",
            public_key.to_hex()
        );

        Ok(tx)
    }

    #[cfg(not(test))]
    fn build_transfer_stacks_tx(
        &mut self,
        _epoch_id: StacksEpochId,
        _payload: TransferStxOp,
        _signer: &mut BurnchainOpSigner,
        _utxo: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        unimplemented!()
    }

    #[cfg(not(test))]
    fn build_delegate_stacks_tx(
        &mut self,
        _epoch_id: StacksEpochId,
        _payload: DelegateStxOp,
        _signer: &mut BurnchainOpSigner,
        _utxo: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        unimplemented!()
    }

    #[cfg(not(test))]
    /// Build a vote-for-aggregate-key burn op tx
    fn build_vote_for_aggregate_key_tx(
        &mut self,
        _epoch_id: StacksEpochId,
        _payload: VoteForAggregateKeyOp,
        _signer: &mut BurnchainOpSigner,
        _utxo_to_use: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        unimplemented!()
    }

    #[cfg(not(test))]
    fn build_pre_stacks_tx(
        &mut self,
        _epoch_id: StacksEpochId,
        _payload: PreStxOp,
        _signer: &mut BurnchainOpSigner,
    ) -> Result<Transaction, BurnchainControllerError> {
        unimplemented!()
    }

    #[cfg_attr(test, mutants::skip)]
    #[cfg(not(test))]
    fn build_stack_stx_tx(
        &mut self,
        _epoch_id: StacksEpochId,
        _payload: StackStxOp,
        _signer: &mut BurnchainOpSigner,
        _utxo_to_use: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        unimplemented!()
    }

    fn magic_bytes(&self) -> Vec<u8> {
        #[cfg(test)]
        {
            if let Some(set_bytes) = *TEST_MAGIC_BYTES
                .lock()
                .expect("FATAL: test magic bytes mutex poisoned")
            {
                return set_bytes.to_vec();
            }
        }
        self.config.burnchain.magic_bytes.as_bytes().to_vec()
    }

    #[allow(clippy::too_many_arguments)]
    fn send_block_commit_operation(
        &mut self,
        epoch_id: StacksEpochId,
        payload: LeaderBlockCommitOp,
        signer: &mut BurnchainOpSigner,
        utxos_to_include: Option<UTXOSet>,
        utxos_to_exclude: Option<UTXOSet>,
        previous_fees: Option<LeaderBlockCommitFees>,
        previous_txids: &[Txid],
    ) -> Result<Transaction, BurnchainControllerError> {
        let _ = self.sortdb_mut();
        let burn_chain_tip = self
            .burnchain_db
            .as_ref()
            .ok_or(BurnchainControllerError::BurnchainError)?
            .get_canonical_chain_tip()
            .map_err(|_| BurnchainControllerError::BurnchainError)?;
        let estimated_fees = match previous_fees {
            Some(fees) => fees.fees_from_previous_tx(&payload, &self.config),
            None => LeaderBlockCommitFees::estimated_fees_from_payload(&payload, &self.config),
        };

        self.send_block_commit_operation_at_burnchain_height(
            epoch_id,
            payload,
            signer,
            utxos_to_include,
            utxos_to_exclude,
            estimated_fees,
            previous_txids,
            burn_chain_tip.block_height,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_block_commit_operation_at_burnchain_height(
        &mut self,
        epoch_id: StacksEpochId,
        payload: LeaderBlockCommitOp,
        signer: &mut BurnchainOpSigner,
        utxos_to_include: Option<UTXOSet>,
        utxos_to_exclude: Option<UTXOSet>,
        mut estimated_fees: LeaderBlockCommitFees,
        previous_txids: &[Txid],
        burnchain_block_height: u64,
    ) -> Result<Transaction, BurnchainControllerError> {
        let settings = self.config.get_burnchain_config();
        let managed = settings.block_commit_fee_management_enabled();
        let public_key = signer.get_public_key();
        let (mut tx, mut utxos) = self.prepare_tx(
            epoch_id,
            &public_key,
            estimated_fees.estimated_amount_required(),
            utxos_to_include,
            utxos_to_exclude,
            burnchain_block_height,
        )?;

        // Serialize the payload
        let op_bytes = {
            let mut buffer = vec![];
            let mut magic_bytes = self.magic_bytes();
            buffer.append(&mut magic_bytes);
            payload
                .consensus_serialize(&mut buffer)
                .expect("FATAL: invalid operation");
            buffer
        };

        let consensus_output = TxOut {
            value: estimated_fees.sunset_fee,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::All::OP_RETURN)
                .push_slice(&op_bytes)
                .into_script(),
        };

        tx.output = vec![consensus_output];

        for commit_to in payload.commit_outs.iter() {
            tx.output
                .push(commit_to.to_bitcoin_tx_out(estimated_fees.amount_per_output()));
        }

        let mut fee_rate = estimated_fees.fee_rate;
        let targeted = managed
            && (estimated_fees.is_rbf_enabled
                || settings.block_commit_fee_rate_sat_per_kvb.is_some());
        let complete = if targeted {
            fee_rate = self.finalize_targeted_replacement(
                epoch_id,
                &mut tx,
                &mut utxos,
                signer,
                &estimated_fees,
            )?;
            estimated_fees.fee_rate = fee_rate;
            true
        } else {
            self.finalize_tx(
                epoch_id,
                &mut tx,
                estimated_fees.total_spent_in_outputs(),
                estimated_fees.spent_in_attempts,
                estimated_fees.min_tx_size(),
                fee_rate,
                &mut utxos,
                signer,
                true, // block commit op requires change output to exist
            )
        };
        if managed && !complete {
            // Do not replace the tracked commit with an unsigned or underfunded
            // candidate. A fee-only replacement cannot add wallet inputs.
            return Err(BurnchainControllerError::NoUTXOs);
        }
        debug!("Transaction relying on UTXOs: {utxos:?}");

        let serialized_tx = serialize(&tx).expect("BUG: failed to serialize to a vec");
        let tx_size = serialized_tx.len() as u64;
        if targeted {
            estimated_fees.final_size = tx_size;
            estimated_fees.spent_in_attempts = 0;
        } else {
            estimated_fees.register_replacement(tx_size);
        }

        // Derive the actual fee from the signed spend, not the fee rate ladder:
        // register_replacement advances that ladder for the next attempt.
        let inputs: u128 = utxos.utxos.iter().map(|u| u128::from(u.amount)).sum();
        let outputs: u128 = tx.output.iter().map(|o| u128::from(o.value)).sum();
        let miner_fee = match inputs
            .checked_sub(outputs)
            .and_then(|fee| u64::try_from(fee).ok())
        {
            Some(fee) => fee,
            None if !managed => 0,
            None => return Err(BurnchainControllerError::BurnchainError),
        };
        if let Some(max_fee) = settings.block_commit_replacement_fee_max_sats {
            if miner_fee > max_fee {
                warn!("Block commit miner fee exceeds block_commit_replacement_fee_max_sats, not submitting";
                    "miner_fee_sats" => miner_fee, "max_fee_sats" => max_fee);
                return Err(BurnchainControllerError::MaxFeeRateExceeded);
            }
        }

        let txid = Txid::from_bitcoin_tx_hash(&tx.txid());
        let mut txids = previous_txids.to_vec();
        txids.push(txid.clone());
        let ongoing_block_commit = OngoingBlockCommit {
            payload,
            utxos,
            fees: estimated_fees,
            miner_fee,
            signed_tx: tx.clone(),
            txids,
            broadcast: CommitBroadcast::Unacknowledged(tx.clone()),
            retry_after: Instant::now() + BLOCK_COMMIT_RETRY_INTERVAL,
        };

        if targeted {
            info!("Target-aware leader_block_commit submitted";
                "txid" => txid.to_hex(), "miner_fee_sats" => miner_fee,
                "output_spend_sats" => ongoing_block_commit.fees.total_spent_in_outputs(),
                "target_level" => fee_rate, "serialized_size" => tx_size,
                "rbf" => ongoing_block_commit.fees.is_rbf_enabled,
                "target_sat_per_kvb" => settings.block_commit_fee_rate_sat_per_kvb);
        } else {
            info!(
                "Miner node: submitting leader_block_commit (txid: {}, rbf: {}, total spent: {}, size: {}, fee_rate: {fee_rate})",
                txid.to_hex(),
                ongoing_block_commit.fees.is_rbf_enabled,
                ongoing_block_commit.fees.total_spent(),
                ongoing_block_commit.fees.final_size
            );
        }

        self.ongoing_block_commit = Some(ongoing_block_commit);

        increment_btc_ops_sent_counter();

        Ok(tx)
    }

    fn build_leader_block_commit_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: LeaderBlockCommitOp,
        signer: &mut BurnchainOpSigner,
    ) -> Result<Transaction, BurnchainControllerError> {
        // Are we currently tracking an operation?
        if self.ongoing_block_commit.is_none() {
            // Good to go, let's build the transaction and send it.
            let res =
                self.send_block_commit_operation(epoch_id, payload, signer, None, None, None, &[]);
            return res;
        }

        if self
            .config
            .get_burnchain_config()
            .block_commit_fee_management_enabled()
        {
            return self.build_managed_block_commit_tx(epoch_id, payload, signer);
        }

        let ongoing_op = self.ongoing_block_commit.take().unwrap();

        if self.is_ongoing_commit_confirmed(&ongoing_op) {
            if ongoing_op.payload == payload {
                info!("Abort attempt to re-submit confirmed LeaderBlockCommit");
                self.ongoing_block_commit = Some(ongoing_op);
                return Err(BurnchainControllerError::IdenticalOperation);
            }
            return self.send_block_commit_operation(
                epoch_id,
                payload,
                signer,
                None,
                None,
                None,
                &[],
            );
        }

        // Did a re-org occur since we fetched our UTXOs, or are the UTXOs so stale that they should be abandoned?
        if !self.is_utxo_cache_current(&ongoing_op.utxos.bhh)? {
            info!(
                "Possible presence of fork or stale UTXO cache, invalidating cached set of UTXOs.";
                "cached_burn_block_hash" => %ongoing_op.utxos.bhh,
            );
            let res =
                self.send_block_commit_operation(epoch_id, payload, signer, None, None, None, &[]);
            return res;
        }

        // Stop as soon as the fee_rate is ${self.config.burnchain.max_rbf} percent higher, stop RBF
        if ongoing_op.fees.fee_rate
            > (get_satoshis_per_byte(&self.config) * get_max_rbf(&self.config) / 100)
        {
            warn!(
                "RBF'd block commits reached {}% satoshi per byte fee rate, not resubmitting",
                get_max_rbf(&self.config)
            );
            self.ongoing_block_commit = Some(ongoing_op);
            return Err(BurnchainControllerError::MaxFeeRateExceeded);
        }

        // An ongoing operation is in the mempool and we received a new block. The desired behaviour is the following:
        // (1) If the ongoing and the incoming operation are **strictly** identical, we will be idempotent and discard the incoming.
        // (2) If the 2 operations are different, attempt to RBF the outgoing transaction:

        // Let's start by early returning (1)
        if payload == ongoing_op.payload {
            info!("Abort attempt to re-submit identical LeaderBlockCommit");
            self.ongoing_block_commit = Some(ongoing_op);
            return Err(BurnchainControllerError::IdenticalOperation);
        }

        // If we reach this point, we are attempting to RBF the ongoing operation (2)
        info!(
            "Attempt to replace by fee an outdated leader block commit";
            "ongoing_txids" => ?ongoing_op.txids
        );
        let res = self.send_block_commit_operation(
            epoch_id,
            payload,
            signer,
            Some(ongoing_op.utxos.clone()),
            None,
            Some(ongoing_op.fees.clone()),
            &ongoing_op.txids,
        );

        if res.is_err() {
            self.ongoing_block_commit = Some(ongoing_op);
        }

        res
    }

    /// Managed-fee counterpart of the replacement path in
    /// [`Self::build_leader_block_commit_tx`]. Differences from stock:
    /// - the tracked commit (and its inputs) is kept on every early error,
    /// - an unchanged payload is resent as the same bytes if unacknowledged, or
    ///   replaced with the same inputs if its fee is below the current target,
    /// - replacements are capped by the absolute fee limit, not `max_rbf`.
    fn build_managed_block_commit_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: LeaderBlockCommitOp,
        signer: &mut BurnchainOpSigner,
    ) -> Result<Transaction, BurnchainControllerError> {
        let mut ongoing_op = self.ongoing_block_commit.clone().unwrap();
        ongoing_op.retry_after = Instant::now() + BLOCK_COMMIT_RETRY_INTERVAL;
        self.ongoing_block_commit = Some(ongoing_op.clone());
        let identical_payload = payload == ongoing_op.payload;

        if self.is_ongoing_commit_confirmed(&ongoing_op) {
            if identical_payload {
                info!("Abort attempt to re-submit confirmed LeaderBlockCommit");
                ongoing_op.broadcast = CommitBroadcast::Confirmed;
                self.ongoing_block_commit = Some(ongoing_op);
                return Err(BurnchainControllerError::IdenticalOperation);
            }
            return self.send_block_commit_operation(
                epoch_id,
                payload,
                signer,
                None,
                None,
                None,
                &[],
            );
        }

        if identical_payload
            && !matches!(ongoing_op.broadcast, CommitBroadcast::Rejected)
            && !ongoing_op.needs_fee_raise(&self.config.get_burnchain_config())
        {
            if let CommitBroadcast::Unacknowledged(tx) = &ongoing_op.broadcast {
                return Ok(tx.clone());
            }
            debug!("Pending block commit already pays the target fee";
                "miner_fee_sats" => ongoing_op.miner_fee);
            return Err(BurnchainControllerError::IdenticalOperation);
        }

        if !self.is_utxo_cache_current(&ongoing_op.utxos.bhh)? {
            if identical_payload {
                // A fee-only replacement must not fall back to fresh wallet inputs.
                return Err(BurnchainControllerError::BurnchainError);
            }
            info!(
                "Possible presence of fork or stale UTXO cache, invalidating cached set of UTXOs.";
                "cached_burn_block_hash" => %ongoing_op.utxos.bhh,
            );
            return self.send_block_commit_operation(
                epoch_id,
                payload,
                signer,
                None,
                None,
                None,
                &[],
            );
        }

        // Retargets and fee-only raises both reuse this attempt's exact inputs.
        info!(
            "Attempt to replace by fee an outdated leader block commit";
            "ongoing_txids" => ?ongoing_op.txids,
            "fee_only" => identical_payload
        );
        let res = self.send_block_commit_operation(
            epoch_id,
            payload,
            signer,
            Some(ongoing_op.utxos.clone()),
            None,
            Some(ongoing_op.fees.clone()),
            &ongoing_op.txids,
        );
        if res.is_err() {
            self.ongoing_block_commit = Some(ongoing_op);
        }
        res
    }

    /// Whether any attempt in the ongoing commit's chain has been confirmed,
    /// per the burnchain DB or the bitcoin RPC.
    fn is_ongoing_commit_confirmed(&mut self, ongoing_op: &OngoingBlockCommit) -> bool {
        let _ = self.sortdb_mut();
        let burnchain_db = self.burnchain_db.as_ref().expect("BurnchainDB not opened");
        ongoing_op.txids.iter().any(|txid| {
            let mined_op = burnchain_db.find_burnchain_op(&self.indexer, txid);
            let ongoing_tx_confirmed = mined_op.is_some() || self.is_transaction_confirmed(txid);
            test_debug!("Ongoing Tx confirmed: {ongoing_tx_confirmed} - TXID: {txid}");
            ongoing_tx_confirmed
        })
    }

    /// Whether `utxos_bhh` is within [`UTXO_CACHE_STALENESS_LIMIT`] blocks of
    /// the canonical burnchain tip.
    fn is_utxo_cache_current(
        &self,
        utxos_bhh: &BurnchainHeaderHash,
    ) -> Result<bool, BurnchainControllerError> {
        let burnchain_db = self.burnchain_db.as_ref().expect("BurnchainDB not opened");
        let mut burn_chain_tip = burnchain_db
            .get_canonical_chain_tip()
            .map_err(|_| BurnchainControllerError::BurnchainError)?;
        for _ in 0..UTXO_CACHE_STALENESS_LIMIT {
            if &burn_chain_tip.block_hash == utxos_bhh {
                return Ok(true);
            }
            burn_chain_tip = BurnchainDB::get_burnchain_block(
                burnchain_db.conn(),
                &burn_chain_tip.parent_block_hash,
            )
            .map_err(|_| BurnchainControllerError::BurnchainError)?
            .header;
        }
        Ok(false)
    }

    /// Whether the relayer should retry the pending block commit without a new
    /// burn view: it is unacknowledged or pays less than the current target.
    /// Always `false` unless block commit fees are managed.
    pub(crate) fn pending_commit_needs_retry(&self, burnchain_changed: bool) -> bool {
        let settings = self.config.get_burnchain_config();
        !burnchain_changed
            && settings.block_commit_fee_management_enabled()
            && self.ongoing_block_commit.as_ref().is_some_and(|op| {
                Instant::now() >= op.retry_after
                    && match op.broadcast {
                        CommitBroadcast::Unacknowledged(_) | CommitBroadcast::Rejected => true,
                        CommitBroadcast::Acknowledged => op.needs_fee_raise(&settings),
                        CommitBroadcast::Confirmed => false,
                    }
            })
    }

    pub(crate) fn get_miner_address(
        &self,
        epoch_id: StacksEpochId,
        public_key: &Secp256k1PublicKey,
    ) -> BitcoinAddress {
        let (_, network_id) = self.config.burnchain.get_bitcoin_network();

        if self.config.miner.segwit && epoch_id >= StacksEpochId::Epoch21 {
            let hash160 = Hash160::from_data(&public_key.to_bytes_compressed());
            BitcoinAddress::from_bytes_segwit_p2wpkh(network_id, &hash160.0)
                .expect("Public key incorrect")
        } else {
            let hash160 = Hash160::from_data(&public_key.to_bytes());
            BitcoinAddress::from_bytes_legacy(
                network_id,
                LegacyBitcoinAddressType::PublicKeyHash,
                &hash160.0,
            )
            .expect("Public key incorrect")
        }
    }

    // TODO: add tests from mutation testing results #4865
    #[cfg_attr(test, mutants::skip)]
    fn prepare_tx(
        &mut self,
        epoch_id: StacksEpochId,
        public_key: &Secp256k1PublicKey,
        total_required: u64,
        utxos_to_include: Option<UTXOSet>,
        utxos_to_exclude: Option<UTXOSet>,
        block_height: u64,
    ) -> Result<(Transaction, UTXOSet), BurnchainControllerError> {
        let utxos = if let Some(utxos) = utxos_to_include {
            // in RBF, you have to consume the same UTXOs
            utxos
        } else {
            // if mock mining, do not even bother requesting UTXOs
            if self.config.node.mock_mining {
                return Err(BurnchainControllerError::NoUTXOs);
            }

            // Fetch some UTXOs
            let addr = self.get_miner_address(epoch_id, public_key);
            match self.get_utxos(
                epoch_id,
                public_key,
                total_required,
                utxos_to_exclude,
                block_height,
            ) {
                Some(utxos) => utxos,
                None => {
                    warn!(
                        "No UTXOs for {} ({addr}) in epoch {epoch_id}",
                        &public_key.to_hex(),
                    );
                    return Err(BurnchainControllerError::NoUTXOs);
                }
            }
        };

        // Prepare a backbone for the tx
        let transaction = Transaction {
            input: vec![],
            output: vec![],
            version: 1,
            lock_time: 0,
        };

        Ok((transaction, utxos))
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_tx(
        &mut self,
        epoch_id: StacksEpochId,
        tx: &mut Transaction,
        spent_in_outputs: u64,
        spent_in_rbf: u64,
        min_tx_size: u64,
        fee_rate: u64,
        utxos_set: &mut UTXOSet,
        signer: &mut BurnchainOpSigner,
        force_change_output: bool,
    ) -> bool {
        // spend UTXOs in order by confirmations.  Spend the least-confirmed UTXO first, and in the
        // event of a tie, spend the smallest-value UTXO first.
        utxos_set.utxos.sort_by(|u1, u2| {
            if u1.confirmations != u2.confirmations {
                u1.confirmations.cmp(&u2.confirmations)
            } else {
                // for block-commits, the smaller value is likely the UTXO-chained value, so
                // continue to prioritize it as the first spend in order to avoid breaking the
                // miner commit chain.
                u1.amount.cmp(&u2.amount)
            }
        });

        let tx_size = {
            // We will be calling 2 times serialize_tx, the first time with an estimated size,
            // Second time with the actual size, computed thanks to the 1st attempt.
            let estimated_rbf = if spent_in_rbf == 0 {
                0
            } else {
                spent_in_rbf + min_tx_size // we're spending 1 sat / byte in RBF
            };
            let mut tx_cloned = tx.clone();
            let mut utxos_cloned = utxos_set.clone();
            if !self.serialize_tx(
                epoch_id,
                &mut tx_cloned,
                spent_in_outputs + min_tx_size * fee_rate + estimated_rbf,
                &mut utxos_cloned,
                signer,
                force_change_output,
            ) {
                signer.dispose();
                return false;
            }
            let serialized_tx = serialize(&tx_cloned).expect("BUG: failed to serialize to a vec");
            cmp::max(min_tx_size, serialized_tx.len() as u64)
        };

        let rbf_fee = if spent_in_rbf == 0 {
            0
        } else {
            spent_in_rbf + tx_size // we're spending 1 sat / byte in RBF
        };
        let complete = self.serialize_tx(
            epoch_id,
            tx,
            spent_in_outputs + tx_size * fee_rate + rbf_fee,
            utxos_set,
            signer,
            force_change_output,
        );
        signer.dispose();
        complete
    }

    /// Policy size for the standard input/output scripts this builder can produce.
    /// Unsupported scripts are not guessed; Bitcoin remains the admission authority.
    fn commit_vsize(tx: &Transaction, utxos: &UTXOSet) -> Result<u64, PricingError> {
        let mut sigops = 0_u64;
        for utxo in &utxos.utxos {
            if utxo.script_pub_key.is_v0_p2wpkh() {
                sigops += 1;
            } else if utxo.script_pub_key.is_p2pkh() {
                sigops += 4;
            } else {
                return Err(PricingError::InvalidEvidence);
            }
        }
        for output in &tx.output {
            let script = &output.script_pubkey;
            if script.is_p2pkh() {
                sigops += 4;
            } else if !(script.is_p2sh()
                || script.is_v0_p2wpkh()
                || script.is_v0_p2wsh()
                || script.is_op_return()
                || (script.len() == 34 && script.as_bytes()[..2] == [0x51, 0x20]))
            {
                return Err(PricingError::InvalidEvidence);
            }
        }
        Ok(tx.get_weight().max(sigops * 20).div_ceil(4))
    }

    /// Observe one mutually conflicting chain, including a possible ambiguous send.
    /// Descendant fees are aggregate modified fees from Bitcoin, never summed attempts.
    fn replacement_policy(
        &self,
        op: &OngoingBlockCommit,
    ) -> Result<ReplacementPolicy, PricingError> {
        let rpc = self
            .rpc_client
            .as_ref()
            .ok_or(PricingError::InvalidEvidence)?;
        let info = rpc
            .get_mempool_info()
            .map_err(|_| PricingError::RpcUnavailable)?;
        if info["loaded"].as_bool() != Some(true) {
            return Err(PricingError::MempoolLoading);
        }
        let mut policy = ReplacementPolicy {
            minimum_sat_per_kvb: bitcoin_amount(&info["mempoolminfee"])?
                .max(bitcoin_amount(&info["minrelaytxfee"])?),
            incremental_sat_per_kvb: bitcoin_amount(&info["incrementalrelayfee"])?,
            evicted_fee: op.miner_fee,
            conflicts: vec![Conflict {
                modified_fee: op.miner_fee,
                vsize: Self::commit_vsize(&op.signed_tx, &op.utxos)?,
            }],
        };
        // At most one known attempt with these exact inputs can be in the mempool.
        // Three bounded RPCs total, independent of the length of the attempt chain.
        let input = op
            .signed_tx
            .input
            .first()
            .ok_or(PricingError::InvalidEvidence)?;
        let parent = Txid::from_bitcoin_tx_hash(&input.previous_output.txid);
        if let Some(txid) = rpc
            .get_tx_spending_prevout(&parent, input.previous_output.vout)
            .map_err(|_| PricingError::InvalidEvidence)?
        {
            if !op.txids.contains(&txid) {
                return Err(PricingError::InvalidEvidence);
            }
            // Disappearing between reads is a race, not a usable empty observation.
            let entry = rpc
                .get_mempool_entry(&txid)
                .map_err(|_| PricingError::InvalidEvidence)?
                .ok_or(PricingError::InvalidEvidence)?;
            let base = bitcoin_amount(&entry["fees"]["base"])?;
            let modified = bitcoin_amount(&entry["fees"]["modified"])?;
            let descendants = bitcoin_amount(&entry["fees"]["descendant"])?;
            let count = entry["descendantcount"]
                .as_u64()
                .ok_or(PricingError::InvalidEvidence)?;
            // Do not transfer an old txid's prioritisation delta to our new txid.
            if base != modified
                || descendants < modified
                || !(1..=MAX_CONFLICT_DESCENDANTS).contains(&count)
            {
                return Err(PricingError::InvalidEvidence);
            }
            policy.evicted_fee = policy.evicted_fee.max(descendants);
            policy.conflicts.push(Conflict {
                modified_fee: modified,
                vsize: entry["vsize"]
                    .as_u64()
                    .ok_or(PricingError::InvalidEvidence)?,
            });
        }
        Ok(policy)
    }

    /// Conservative serialized and policy-size bounds without signing.
    fn pricing_bounds(
        &self,
        epoch: StacksEpochId,
        tx: &Transaction,
        utxos: &UTXOSet,
        public_key: &Secp256k1PublicKey,
    ) -> Result<(u64, u64), PricingError> {
        let mut upper = tx.clone();
        let mut key = public_key.clone();
        if self.config.miner.segwit && epoch >= StacksEpochId::Epoch21 {
            key.set_compressed(true);
            upper.output.push(SegwitBitcoinAddress::to_p2wpkh_tx_out(
                &Hash160::from_data(&key.to_bytes()).0,
                DUST_UTXO_LIMIT,
            ));
        } else {
            upper.output.push(LegacyBitcoinAddress::to_p2pkh_tx_out(
                &Hash160::from_data(&key.to_bytes()),
                DUST_UTXO_LIMIT,
            ));
        }
        for utxo in &utxos.utxos {
            let witness = utxo.script_pub_key.is_v0_p2wpkh();
            upper.input.push(TxIn {
                previous_output: OutPoint {
                    txid: utxo.txid.clone(),
                    vout: utxo.vout,
                },
                sequence: 0xFFFFFFFD,
                script_sig: if witness {
                    Script::new()
                } else {
                    Builder::new()
                        .push_slice(&[0; 73])
                        .push_slice(&[0; 65])
                        .into_script()
                },
                witness: if witness {
                    vec![vec![0; 73], vec![0; 33]]
                } else {
                    vec![]
                },
            });
        }
        let vsize = Self::commit_vsize(&upper, utxos)?;
        let serialized_bound = serialize(&upper)
            .map_err(|_| PricingError::InvalidEvidence)?
            .len() as u64;
        Ok((vsize, serialized_bound))
    }

    /// One calculator for fee-only raises and payload retargets. Sign once against
    /// an upper size bound, consume exactly the owned inputs, then verify the bound.
    fn finalize_targeted_replacement(
        &mut self,
        epoch: StacksEpochId,
        tx: &mut Transaction,
        utxos: &mut UTXOSet,
        signer: &mut BurnchainOpSigner,
        fees: &LeaderBlockCommitFees,
    ) -> Result<u64, BurnchainControllerError> {
        let result = (|| -> Result<u64, PricingError> {
            let settings = self.config.get_burnchain_config();
            let limit = settings
                .block_commit_replacement_fee_max_sats
                .ok_or(PricingError::InvalidEvidence)?;
            let op = if fees.is_rbf_enabled {
                Some(
                    self.ongoing_block_commit
                        .as_ref()
                        .ok_or(PricingError::InvalidEvidence)?
                        .clone(),
                )
            } else {
                None
            };
            if utxos.utxos.is_empty() || op.as_ref().is_some_and(|p| utxos.utxos != p.utxos.utxos) {
                return Err(PricingError::InvalidEvidence);
            }
            let policy = op
                .as_ref()
                .map(|p| self.replacement_policy(p))
                .transpose()?;
            let precise_rate = if op.is_none() {
                let configured = settings
                    .block_commit_fee_rate_sat_per_kvb
                    .filter(|rate| *rate > 0)
                    .ok_or(PricingError::InvalidEvidence)?;
                let observation = self
                    .rpc_client
                    .as_ref()
                    .ok_or(PricingError::RpcUnavailable)
                    .and_then(|rpc| {
                        rpc.get_mempool_info()
                            .map_err(|_| PricingError::RpcUnavailable)
                    });
                let (rate, failure) = replacement_pricing::fresh_rate(
                    configured,
                    observation
                        .as_ref()
                        .map_err(|_| PricingError::RpcUnavailable),
                );
                if let Some(error) = failure {
                    let kind = match error {
                        PricingError::RpcUnavailable => "rpc-unavailable",
                        PricingError::MempoolLoading => "mempool-loading",
                        _ => "invalid-evidence",
                    };
                    warn!("Fresh block commit policy unavailable; using configured rate";
                        "failure_kind" => kind, "target_sat_per_kvb" => configured,
                        "fallback_sat_per_kvb" => rate, "absolute_limit_sats" => limit);
                }
                Some(rate)
            } else {
                settings.block_commit_fee_rate_sat_per_kvb
            };
            if op.is_none() {
                // Match finalize_tx's fresh-coin preference: least-confirmed first,
                // then smallest value (likely the commit-chain change). Bitcoin's
                // listunspent order is not a coin-selection policy. Never reorder
                // replacements: their inputs belong to the existing attempt.
                utxos
                    .utxos
                    .sort_by_key(|coin| (coin.confirmations, coin.amount));
                // Select only the prefix needed for the precise fee and mandatory change.
                let pool = std::mem::take(&mut utxos.utxos);
                let outputs = tx
                    .output
                    .iter()
                    .try_fold(0_u64, |n, o| n.checked_add(o.value))
                    .ok_or(PricingError::Overflow)?;
                let rate = precise_rate.ok_or(PricingError::InvalidEvidence)?;
                let mut available = 0_u64;
                for coin in pool {
                    available = available
                        .checked_add(coin.amount)
                        .ok_or(PricingError::Overflow)?;
                    utxos.utxos.push(coin);
                    let (size, _) =
                        self.pricing_bounds(epoch, tx, utxos, &signer.get_public_key())?;
                    let needed = outputs
                        .checked_add(replacement_pricing::rate_fee(rate, size)?)
                        .and_then(|n| n.checked_add(DUST_UTXO_LIMIT))
                        .ok_or(PricingError::Overflow)?;
                    if available >= needed {
                        break;
                    }
                }
            }
            let (vsize, serialized_bound) =
                self.pricing_bounds(epoch, tx, utxos, &signer.get_public_key())?;
            let target = if let Some(rate) = precise_rate {
                if rate == 0 {
                    return Err(PricingError::InvalidEvidence);
                }
                replacement_pricing::rate_fee(rate, vsize)?
            } else {
                settings
                    .satoshis_per_byte
                    .checked_mul(fees.min_tx_size().max(serialized_bound))
                    .ok_or(PricingError::Overflow)?
            };
            let fee = if let Some(policy) = policy {
                policy.fee(target, vsize, limit)?
            } else if target <= limit {
                target
            } else {
                return Err(PricingError::Limit {
                    required: target,
                    limit,
                });
            };
            let outputs = tx
                .output
                .iter()
                .try_fold(0_u64, |sum, o| sum.checked_add(o.value))
                .ok_or(PricingError::Overflow)?;
            let cost = outputs.checked_add(fee).ok_or(PricingError::Overflow)?;
            let available = utxos
                .utxos
                .iter()
                .try_fold(0_u64, |sum, u| sum.checked_add(u.amount))
                .ok_or(PricingError::Overflow)?;
            if cost
                .checked_add(DUST_UTXO_LIMIT)
                .ok_or(PricingError::Overflow)?
                > available
            {
                return Err(PricingError::InvalidEvidence);
            }
            let before = tx.output.clone();
            if !self.serialize_tx_with_inputs(epoch, tx, cost, utxos, signer, true, true) {
                return Err(PricingError::InvalidEvidence);
            }
            let actual_vsize = Self::commit_vsize(tx, utxos)?;
            if actual_vsize > vsize
                || tx.output[..before.len()] != before
                || op.as_ref().is_some_and(|p| {
                    tx.input.iter().map(|i| &i.previous_output).ne(p
                        .signed_tx
                        .input
                        .iter()
                        .map(|i| &i.previous_output))
                })
            {
                return Err(PricingError::InvalidEvidence);
            }
            info!("Target-aware block commit pricing";
                "market_fee_sats" => target, "miner_fee_sats" => fee,
                "vsize_bound" => vsize, "vsize" => actual_vsize,
                "absolute_limit_sats" => limit, "replacement" => fees.is_rbf_enabled,
                "target_sat_per_kvb" => settings.block_commit_fee_rate_sat_per_kvb);
            Ok(settings.satoshis_per_byte)
        })();
        signer.dispose();
        result.map_err(|error| {
            let (kind, required, limit) = match &error {
                PricingError::Limit { required, limit } => ("absolute-cap", *required, *limit),
                PricingError::RpcUnavailable => ("rpc-unavailable", 0, 0),
                PricingError::MempoolLoading => ("mempool-loading", 0, 0),
                _ => ("invalid-evidence", 0, 0),
            };
            error!("Unable to price block commit replacement; retaining owned attempt";
                   "replacement" => fees.is_rbf_enabled,
                   "failure_kind" => kind, "required_fee_sats" => required,
                   "absolute_limit_sats" => limit, "reason" => %error);
            match error {
                PricingError::Limit { .. } => BurnchainControllerError::MaxFeeRateExceeded,
                _ => BurnchainControllerError::BurnchainError,
            }
        })
    }

    /// Sign and serialize a tx, consuming the UTXOs in utxo_set and spending total_to_spend
    /// satoshis.  Uses the key in signer.
    /// If self.config.miner.segwit is true, the transaction's change address will be a p2wpkh
    /// output. Otherwise, it will be a p2pkh output.
    fn serialize_tx(
        &mut self,
        epoch_id: StacksEpochId,
        tx: &mut Transaction,
        tx_cost: u64,
        utxos_set: &mut UTXOSet,
        signer: &mut BurnchainOpSigner,
        force_change_output: bool,
    ) -> bool {
        self.serialize_tx_with_inputs(
            epoch_id,
            tx,
            tx_cost,
            utxos_set,
            signer,
            force_change_output,
            false,
        )
    }

    /// Replacement mode consumes every previously selected input, even after a bid cut.
    #[allow(clippy::too_many_arguments)]
    fn serialize_tx_with_inputs(
        &mut self,
        epoch_id: StacksEpochId,
        tx: &mut Transaction,
        tx_cost: u64,
        utxos_set: &mut UTXOSet,
        signer: &mut BurnchainOpSigner,
        force_change_output: bool,
        all_inputs: bool,
    ) -> bool {
        let mut public_key = signer.get_public_key();

        let total_target = if force_change_output {
            tx_cost + DUST_UTXO_LIMIT
        } else {
            tx_cost
        };

        // select UTXOs until we have enough to cover the cost
        let mut total_consumed = 0;
        let mut available_utxos = vec![];
        available_utxos.append(&mut utxos_set.utxos);
        for utxo in available_utxos.into_iter() {
            total_consumed += utxo.amount;
            utxos_set.utxos.push(utxo);

            if !all_inputs && total_consumed >= total_target {
                break;
            }
        }

        if total_consumed < total_target {
            warn!("Consumed total {total_consumed} is less than intended spend: {total_target}");
            return false;
        }

        // Append the change output
        let value = total_consumed - tx_cost;
        debug!(
            "Payments value: {value:?}, total_consumed: {total_consumed:?}, total_spent: {total_target:?}"
        );
        if value >= DUST_UTXO_LIMIT {
            let change_output = if self.config.miner.segwit && epoch_id >= StacksEpochId::Epoch21 {
                // p2wpkh
                public_key.set_compressed(true);
                let change_address_hash = Hash160::from_data(&public_key.to_bytes());
                SegwitBitcoinAddress::to_p2wpkh_tx_out(&change_address_hash.0, value)
            } else {
                // p2pkh
                let change_address_hash = Hash160::from_data(&public_key.to_bytes());
                LegacyBitcoinAddress::to_p2pkh_tx_out(&change_address_hash, value)
            };
            tx.output.push(change_output);
        } else {
            // Instead of leaving that change to the BTC miner, we could / should bump the sortition fee
            debug!("Not enough change to clear dust limit. Not adding change address.");
        }

        for utxo in utxos_set.utxos.iter() {
            let input = TxIn {
                previous_output: OutPoint {
                    txid: utxo.txid.clone(),
                    vout: utxo.vout,
                },
                script_sig: Script::new(),
                sequence: 0xFFFFFFFD, // allow RBF
                witness: vec![],
            };
            tx.input.push(input);
        }
        for (i, utxo) in utxos_set.utxos.iter().enumerate() {
            let script_pub_key = utxo.script_pub_key.clone();
            let sig_hash_all = 0x01;

            let (sig_hash, is_segwit) = if script_pub_key.as_bytes().len() == 22
                && script_pub_key.as_bytes()[0..2] == [0x00, 0x14]
            {
                // p2wpkh
                (
                    tx.segwit_signature_hash(i, &script_pub_key, utxo.amount, sig_hash_all),
                    true,
                )
            } else {
                // p2pkh
                (tx.signature_hash(i, &script_pub_key, sig_hash_all), false)
            };

            let sig1_der = signer
                .sign_message(sig_hash.as_bytes())
                .expect("Unable to sign message")
                .to_der_signature()
                .expect("Unable to DER-encode signature");

            if is_segwit {
                // segwit
                public_key.set_compressed(true);
                tx.input[i].script_sig = Script::from(vec![]);
                tx.input[i].witness = vec![
                    [&*sig1_der, &[sig_hash_all as u8][..]].concat().to_vec(),
                    public_key.to_bytes(),
                ];
            } else {
                // legacy scriptSig
                tx.input[i].script_sig = Builder::new()
                    .push_slice(&[&*sig1_der, &[sig_hash_all as u8][..]].concat())
                    .push_slice(&public_key.to_bytes())
                    .into_script();
                tx.input[i].witness.clear();
            }
        }
        true
    }

    /// Broadcast a signed raw [`Transaction`] to the underlying Bitcoin node.
    ///
    /// The transaction is submitted with following parameters:
    /// - `max_fee_rate = 0.0` (uncapped, accept any fee rate),
    /// - `max_burn_amount = 1_000_000` (in sats).
    ///
    /// # Arguments
    /// * `transaction` - A fully signed raw [`Transaction`] to broadcast.
    ///
    /// # Returns
    /// On success, returns the [`Txid`] of the broadcasted transaction.
    pub fn send_transaction(&self, tx: &Transaction) -> Result<Txid, BurnchainControllerError> {
        self.broadcast_transaction(tx)
            .map_err(|e| BurnchainControllerError::TransactionSubmissionFailed(format!("{e:?}")))
    }

    /// Preserve the typed RPC result so commit recovery can distinguish a
    /// definitive validation rejection from an ambiguous transport failure.
    fn broadcast_transaction(&self, tx: &Transaction) -> BitcoinRpcClientResult<Txid> {
        debug!(
            "Sending raw transaction: {}",
            serialize_hex(tx).unwrap_or("SERIALIZATION FAILED".to_string())
        );

        const UNCAPPED_FEE: f64 = 0.0;
        const MAX_BURN_AMOUNT: u64 = 1_000_000;
        self.get_rpc_client()
            .send_raw_transaction(tx, Some(UNCAPPED_FEE), Some(MAX_BURN_AMOUNT))
            .map(|txid| {
                debug!("Transaction {txid} sent successfully");
                txid
            })
            .inspect_err(|e| {
                error!("Bitcoin RPC error: transaction submission failed - {e:?}");
            })
    }

    /// wait until the ChainsCoordinator has processed sortitions up to
    /// height_to_wait
    pub fn wait_for_sortitions(
        &self,
        coord_comms: CoordinatorChannels,
        height_to_wait: u64,
    ) -> Result<BlockSnapshot, BurnchainControllerError> {
        let mut debug_ctr = 0;
        loop {
            let canonical_sortition_tip =
                SortitionDB::get_canonical_burn_chain_tip(self.sortdb_ref().conn()).unwrap();

            if debug_ctr % 10 == 0 {
                debug!(
                    "Waiting until canonical sortition height reaches {height_to_wait} (currently {})",
                    canonical_sortition_tip.block_height
                );
            }
            debug_ctr += 1;

            if canonical_sortition_tip.block_height >= height_to_wait {
                return Ok(canonical_sortition_tip);
            }

            if !self.should_keep_running() {
                return Err(BurnchainControllerError::CoordinatorClosed);
            }

            // help the chains coordinator along
            coord_comms.announce_new_burn_block();
            coord_comms.announce_new_stacks_block();

            // yield some time
            sleep_ms(1000);
        }
    }

    // TODO: add tests from mutation testing results #4866
    #[cfg_attr(test, mutants::skip)]
    fn make_operation_tx(
        &mut self,
        epoch_id: StacksEpochId,
        operation: BlockstackOperationType,
        op_signer: &mut BurnchainOpSigner,
    ) -> Result<Transaction, BurnchainControllerError> {
        match operation {
            BlockstackOperationType::LeaderBlockCommit(payload) => {
                self.build_leader_block_commit_tx(epoch_id, payload, op_signer)
            }
            BlockstackOperationType::LeaderKeyRegister(payload) => {
                self.build_leader_key_register_tx(epoch_id, payload, op_signer)
            }
            BlockstackOperationType::PreStx(payload) => {
                self.build_pre_stacks_tx(epoch_id, payload, op_signer)
            }
            BlockstackOperationType::TransferStx(payload) => {
                self.build_transfer_stacks_tx(epoch_id, payload, op_signer, None)
            }
            BlockstackOperationType::StackStx(_payload) => {
                self.build_stack_stx_tx(epoch_id, _payload, op_signer, None)
            }
            BlockstackOperationType::DelegateStx(payload) => {
                self.build_delegate_stacks_tx(epoch_id, payload, op_signer, None)
            }
            BlockstackOperationType::VoteForAggregateKey(payload) => {
                self.build_vote_for_aggregate_key_tx(epoch_id, payload, op_signer, None)
            }
        }
    }

    /// Checks whether a transaction has been confirmed by the burnchain
    ///
    /// # Arguments
    ///
    /// * `txid` - The transaction ID to check (in big-endian order)
    ///
    /// # Returns
    ///
    /// * `true` if the transaction is confirmed (has at least one confirmation).
    /// * `false` if the transaction is unconfirmed or could not be found.
    pub fn is_transaction_confirmed(&self, txid: &Txid) -> bool {
        match self
            .get_rpc_client()
            .get_transaction(self.get_wallet_name(), txid)
        {
            Ok(info) => info.confirmations > 0,
            Err(e) => {
                error!("Bitcoin RPC failure: checking tx confirmation {e:?}");
                false
            }
        }
    }

    /// Returns the configured wallet name used for wallet RPC routing.
    ///
    /// Panics if no wallet is configured. Only miner paths route wallet RPCs, and
    /// [`Config::from_config_file`] rejects a miner without a wallet name, so an
    /// absent name here is a bug. Same as [`Self::get_rpc_client`].
    fn get_wallet_name(&self) -> &str {
        self.config.burnchain.wallet_name.as_deref().expect(
            "BUG: `burnchain.wallet_name` is required for miners, but it is not configured!",
        )
    }

    /// Imports a public key into configured wallet by registering its
    /// corresponding addresses as descriptors.
    ///
    /// This computes both **legacy (P2PKH)** and, if the miner is configured
    /// with `segwit` enabled, also **SegWit (P2WPKH)** addresses, then imports
    /// the related descriptors into the wallet.
    pub fn import_public_key(
        &self,
        public_key: &Secp256k1PublicKey,
    ) -> BitcoinRegtestControllerResult<()> {
        let pkh = Hash160::from_data(&public_key.to_bytes())
            .to_bytes()
            .to_vec();
        let (_, network_id) = self.config.burnchain.get_bitcoin_network();

        // import both the legacy and segwit variants of this public key
        let mut addresses = vec![BitcoinAddress::from_bytes_legacy(
            network_id,
            LegacyBitcoinAddressType::PublicKeyHash,
            &pkh,
        )
        .map_err(BitcoinRegtestControllerError::InvalidPublicKey)?];

        if self.config.miner.segwit {
            addresses.push(
                BitcoinAddress::from_bytes_segwit_p2wpkh(network_id, &pkh)
                    .map_err(BitcoinRegtestControllerError::InvalidPublicKey)?,
            );
        }

        for address in addresses.into_iter() {
            debug!(
                "Import address {address} for public key {}",
                public_key.to_hex()
            );

            let descriptor = format!("addr({address})");
            let info = self.get_rpc_client().get_descriptor_info(&descriptor)?;

            let descr_req = ImportDescriptorsRequest {
                descriptor: format!("addr({address})#{}", info.checksum),
                timestamp: Timestamp::Time(0),
                internal: Some(true),
            };

            let results = self
                .get_rpc_client()
                .import_descriptors(self.get_wallet_name(), &[&descr_req])?;
            // the RPC reports per-descriptor failures in the response body,
            // e.g. when the target wallet has private keys enabled
            for result in results {
                if !result.success {
                    return Err(BitcoinRegtestControllerError::ImportDescriptors(
                        result.error.map_or_else(
                            || format!("importing addr({address}) failed with no error message"),
                            |e| format!("importing addr({address}) failed: {}", e.message),
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Returns a copy of the given public key adjusted to the current epoch rules.
    ///
    /// In particular:
    /// - For epochs **before** [`StacksEpochId::Epoch21`], the public key is returned
    ///   unchanged.
    /// - Starting with [`StacksEpochId::Epoch21`], if **SegWit** is enabled in the miner
    ///   configuration, the key is forced into compressed form.
    ///
    /// # Arguments
    /// * `epoch_id` — The epoch identifier to check against protocol upgrade rules.
    /// * `public_key` — The original public key to adjust.
    ///
    /// # Returns
    /// A [`Secp256k1PublicKey`] that is either the same as the input or compressed,
    /// depending on the epoch and miner configuration.
    fn to_epoch_aware_pubkey(
        &self,
        epoch_id: StacksEpochId,
        public_key: &Secp256k1PublicKey,
    ) -> Secp256k1PublicKey {
        let mut reviewed = public_key.clone();
        if self.config.miner.segwit && epoch_id >= StacksEpochId::Epoch21 {
            reviewed.set_compressed(true);
        }
        reviewed
    }

    /// Retrieves the set of UTXOs for a given address at a specific block height.
    ///
    /// This method queries all unspent outputs belonging to the provided address:
    /// 1. Using a confirmation window of `0..=9_999_999` for the RPC call.
    /// 2. Filtering out UTXOs that:
    ///    - Are present in the optional exclusion set (matched by transaction ID).
    ///    - Have an amount below the specified `minimum_sum_amount`.
    ///
    /// Note: The `block_height` is only used to retrieve the corresponding block hash
    /// and does not affect which UTXOs are included in the result.
    ///
    /// # Arguments
    /// - `address`: The Bitcoin address whose UTXOs should be retrieved.
    /// - `include_unsafe`: Whether to include unsafe UTXOs.
    /// - `minimum_sum_amount`: Minimum amount (in satoshis) that a UTXO must have to be included in the final set.
    /// - `utxos_to_exclude`: Optional set of UTXOs to exclude from the final result.
    /// - `block_height`: The block height at which to resolve the block hash used in the result.
    ///
    /// # Returns
    /// A [`UTXOSet`] containing the filtered UTXOs and the block hash corresponding to `block_height`.
    fn retrieve_utxo_set(
        &self,
        address: &BitcoinAddress,
        include_unsafe: bool,
        minimum_sum_amount: u64,
        utxos_to_exclude: &Option<UTXOSet>,
        block_height: u64,
    ) -> BitcoinRpcClientResult<UTXOSet> {
        let bhh = self.get_rpc_client().get_block_hash(block_height)?;

        const MIN_CONFIRMATIONS: u64 = 0;
        const MAX_CONFIRMATIONS: u64 = 9_999_999;
        let unspents = self.get_rpc_client().list_unspent(
            self.get_wallet_name(),
            Some(MIN_CONFIRMATIONS),
            Some(MAX_CONFIRMATIONS),
            Some(&[address]),
            Some(include_unsafe),
            Some(minimum_sum_amount),
            self.config.burnchain.max_unspent_utxos,
        )?;

        let txids_to_exclude = utxos_to_exclude.as_ref().map_or_else(HashSet::new, |set| {
            set.utxos
                .iter()
                .map(|utxo| Txid::from_bitcoin_tx_hash(&utxo.txid))
                .collect()
        });

        let utxos = unspents
            .into_iter()
            .filter(|each| !txids_to_exclude.contains(&each.txid))
            .filter(|each| each.amount >= minimum_sum_amount)
            .map(|each| UTXO {
                txid: Txid::to_bitcoin_tx_hash(&each.txid),
                vout: each.vout,
                script_pub_key: each.script_pub_key,
                amount: each.amount,
                confirmations: each.confirmations,
            })
            .collect::<Vec<_>>();
        Ok(UTXOSet { bhh, utxos })
    }

    pub fn sortdb_ref(&self) -> &SortitionDB {
        self.db
            .as_ref()
            .expect("BUG: did not instantiate the burn DB")
    }

    pub fn sortdb_mut(&mut self) -> &mut SortitionDB {
        let burnchain = self.get_burnchain();

        let (db, burnchain_db) = burnchain.open_db(true).unwrap();
        self.db = Some(db);
        self.burnchain_db = Some(burnchain_db);

        match self.db {
            Some(ref mut sortdb) => sortdb,
            None => unreachable!(),
        }
    }

    pub fn get_headers_height(&self) -> u64 {
        let (_, network_id) = self.config.burnchain.get_bitcoin_network();
        let spv_client = SpvClient::new(
            &self.config.get_spv_headers_file_path(),
            0,
            None,
            network_id,
            false,
            false,
        )
        .expect("Unable to open burnchain headers DB");
        spv_client
            .get_headers_height()
            .expect("Unable to query number of burnchain headers")
    }

    /// Invoke connect() on underlying burnchain and sortition databases, to perform any migration
    ///  or instantiation before other callers may use open()
    pub fn connect_dbs(&mut self) -> Result<(), BurnchainControllerError> {
        let burnchain = self.get_burnchain();
        burnchain.connect_db(
            true,
            &self.indexer.get_first_block_header_hash()?,
            self.indexer.get_first_block_header_timestamp()?,
            self.indexer.get_stacks_epochs(),
        )?;
        Ok(())
    }

    pub fn get_stacks_epochs(&self) -> EpochList {
        self.indexer.get_stacks_epochs()
    }

    pub fn start(
        &mut self,
        target_block_height: u64,
    ) -> Result<(BlockSnapshot, u64), BurnchainControllerError> {
        self.receive_blocks(false, target_block_height)
    }

    pub fn sync(
        &mut self,
        target_block_height: u64,
    ) -> Result<(BlockSnapshot, u64), BurnchainControllerError> {
        let (burnchain_tip, burnchain_height) = self.receive_blocks(true, target_block_height)?;

        // Evaluate process_exit_at_block_height setting
        if let Some(cap) = self.config.burnchain.process_exit_at_block_height {
            if burnchain_tip.block_height >= cap {
                info!("Node succesfully reached the end of the ongoing {cap} blocks epoch!");
                info!("This process will automatically terminate in 30s, restart your node for participating in the next epoch.");
                sleep_ms(30000);
                std::process::exit(0);
            }
        }
        Ok((burnchain_tip, burnchain_height))
    }

    /// Build and send a burnchain operation transaction.
    /// Returns the [`Txid`] on success, [`BurnchainControllerError`] otherwise.
    /// On [`BitcoinRegtestController::send_transaction`] failure for block commits,
    /// clears `ongoing_block_commit` so the commit can be resubmitted, unless
    /// block commit fees are managed (see [`Self::handle_managed_commit_failure`]).
    pub fn submit_operation(
        &mut self,
        epoch_id: StacksEpochId,
        operation: BlockstackOperationType,
        op_signer: &mut BurnchainOpSigner,
    ) -> Result<Txid, BurnchainControllerError> {
        let is_block_commit = matches!(operation, BlockstackOperationType::LeaderBlockCommit(_));
        let previous = self.ongoing_block_commit.clone();
        let transaction = self.make_operation_tx(epoch_id, operation, op_signer)?;
        let result = self.broadcast_transaction(&transaction);
        if !is_block_commit {
            return result.map_err(|e| {
                BurnchainControllerError::TransactionSubmissionFailed(format!("{e:?}"))
            });
        }
        let error = match result {
            Ok(txid) => {
                if let Some(op) = self.ongoing_block_commit.as_mut() {
                    op.broadcast = CommitBroadcast::Acknowledged;
                }
                return Ok(txid);
            }
            Err(error) => error,
        };
        if self
            .config
            .get_burnchain_config()
            .block_commit_fee_management_enabled()
        {
            let txid = Txid::from_bitcoin_tx_hash(&transaction.txid());
            if self.handle_managed_commit_failure(&txid, &error, previous) {
                return Ok(txid);
            }
        } else {
            self.ongoing_block_commit = None;
        }
        Err(BurnchainControllerError::TransactionSubmissionFailed(
            format!("{error:?}"),
        ))
    }

    /// Update the tracked block commit after a failed broadcast, based on what
    /// Bitcoin said. Returns `true` if the transaction turned out to be confirmed.
    /// - `-27` (already in chain), independently confirmed: success.
    /// - `-25` (missing inputs): if a prior attempt confirmed, keep it as
    ///   confirmed; otherwise the tracked inputs are gone, so forget the
    ///   commit and let the next attempt use fresh coins.
    /// - `-22`/`-26` (rejected): restore the previous attempt, if any.
    /// - Anything else is ambiguous: keep the signed bytes to resend.
    fn handle_managed_commit_failure(
        &mut self,
        txid: &Txid,
        error: &BitcoinRpcClientError,
        previous: Option<OngoingBlockCommit>,
    ) -> bool {
        let BitcoinRpcClientError::Rpc(RpcError::Service(error)) = error else {
            return false;
        };
        match error.code() {
            -27 if self.is_transaction_confirmed(txid) => {
                if let Some(op) = self.ongoing_block_commit.as_mut() {
                    op.broadcast = CommitBroadcast::Confirmed;
                }
                return true;
            }
            -25 => {
                if let Some(mut prior) =
                    previous.filter(|prior| self.is_ongoing_commit_confirmed(prior))
                {
                    info!("Block commit replacement lost the race to a confirmed prior attempt";
                        "txid" => %txid);
                    prior.broadcast = CommitBroadcast::Confirmed;
                    self.ongoing_block_commit = Some(prior);
                } else {
                    warn!("Bitcoin rejected block commit for missing inputs; dropping tracked inputs";
                        "txid" => %txid);
                    self.ongoing_block_commit = None;
                }
            }
            -22 | -26 => {
                warn!("Bitcoin rejected block commit";
                    "txid" => %txid, "rpc_code" => error.code(),
                    "restoring_previous_attempt" => previous.is_some());
                self.ongoing_block_commit = previous.map(|mut prior| {
                    if Txid::from_bitcoin_tx_hash(&prior.signed_tx.txid()) == *txid {
                        prior.broadcast = CommitBroadcast::Rejected;
                    }
                    prior.retry_after = Instant::now() + BLOCK_COMMIT_RETRY_INTERVAL;
                    prior
                });
            }
            _ => {}
        }
        false
    }
}

#[cfg(test)]
impl BitcoinRegtestController {
    pub fn new(config: Config, coordinator_channel: Option<CoordinatorChannels>) -> Self {
        BitcoinRegtestController::with_burnchain(config, coordinator_channel, None, None)
    }

    /// Retrieves all UTXOs associated with the given public key.
    ///
    /// The address to query is computed from the public key,
    /// disregard the epoch we're in and currently set to [`StacksEpochId::Epoch21`].
    ///
    /// Automatically imports descriptors into the wallet for the public_key
    pub fn get_all_utxos(&self, public_key: &Secp256k1PublicKey) -> Vec<UTXO> {
        const EPOCH: StacksEpochId = StacksEpochId::Epoch21;
        let address = self.get_miner_address(EPOCH, public_key);
        let pub_key_rev = self.to_epoch_aware_pubkey(EPOCH, public_key);

        test_debug!("Import public key '{}'", &pub_key_rev.to_hex());
        self.import_public_key(&pub_key_rev)
            .unwrap_or_else(|error| {
                panic!(
                    "Import public key '{}' failed: {error:?}",
                    pub_key_rev.to_hex()
                )
            });

        sleep_ms(1000);

        self.retrieve_utxo_set(&address, true, 1, &None, 0)
            .unwrap_or_log_panic("retrieve all utxos")
            .utxos
    }

    /// Creates the configured test wallet when absent, then ensures it is
    /// loaded. Production miners must provision their wallet before startup.
    fn ensure_test_wallet_loaded(&self) -> BitcoinRegtestControllerResult<()> {
        match self.ensure_wallet_loaded() {
            Err(BitcoinRegtestControllerError::WalletNotFound(_)) => {
                self.get_rpc_client()
                    .create_wallet(self.get_wallet_name(), Some(true))?;
                Ok(())
            }
            result => result,
        }
    }

    pub fn submit_manual(
        &mut self,
        epoch_id: StacksEpochId,
        operation: BlockstackOperationType,
        op_signer: &mut BurnchainOpSigner,
        utxo: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        let transaction = match operation {
            BlockstackOperationType::LeaderBlockCommit(_)
            | BlockstackOperationType::LeaderKeyRegister(_)
            | BlockstackOperationType::StackStx(_)
            | BlockstackOperationType::DelegateStx(_)
            | BlockstackOperationType::VoteForAggregateKey(_) => {
                unimplemented!();
            }
            BlockstackOperationType::PreStx(payload) => {
                self.build_pre_stacks_tx(epoch_id, payload, op_signer)
            }
            BlockstackOperationType::TransferStx(payload) => {
                self.build_transfer_stacks_tx(epoch_id, payload, op_signer, utxo)
            }
        }?;
        self.send_transaction(&transaction).map(|_| transaction)
    }

    /// Build a transfer stacks tx.
    ///   this *only* works if the only existant UTXO is from a PreStx Op
    ///   this is okay for testing, but obviously not okay for actual use.
    ///   The reason for this constraint is that the bitcoin_regtest_controller's UTXO
    ///     and signing logic are fairly intertwined, and untangling the two seems excessive
    ///     for a functionality that won't be implemented for production via this controller.
    fn build_transfer_stacks_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: TransferStxOp,
        signer: &mut BurnchainOpSigner,
        utxo_to_use: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        let public_key = signer.get_public_key();
        let max_tx_size = OP_TX_TRANSFER_STACKS_ESTIM_SIZE;
        let (mut tx, mut utxos) = if let Some(utxo) = utxo_to_use {
            (
                Transaction {
                    input: vec![],
                    output: vec![],
                    version: 1,
                    lock_time: 0,
                },
                UTXOSet {
                    bhh: BurnchainHeaderHash::zero(),
                    utxos: vec![utxo],
                },
            )
        } else {
            self.prepare_tx(
                epoch_id,
                &public_key,
                DUST_UTXO_LIMIT + max_tx_size * get_satoshis_per_byte(&self.config),
                None,
                None,
                0,
            )?
        };

        // Serialize the payload
        let op_bytes = {
            let mut bytes = self.config.burnchain.magic_bytes.as_bytes().to_vec();
            payload
                .consensus_serialize(&mut bytes)
                .map_err(BurnchainControllerError::SerializerError)?;
            bytes
        };

        let consensus_output = TxOut {
            value: 0,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::All::OP_RETURN)
                .push_slice(&op_bytes)
                .into_script(),
        };

        tx.output = vec![consensus_output];
        tx.output
            .push(PoxAddress::Standard(payload.recipient, None).to_bitcoin_tx_out(DUST_UTXO_LIMIT));

        self.finalize_tx(
            epoch_id,
            &mut tx,
            DUST_UTXO_LIMIT,
            0,
            max_tx_size,
            get_satoshis_per_byte(&self.config),
            &mut utxos,
            signer,
            false,
        );

        increment_btc_ops_sent_counter();

        info!(
            "Miner node: submitting stacks transfer op - {}",
            public_key.to_hex()
        );

        Ok(tx)
    }

    /// Build a delegate stacks tx.
    ///   this *only* works if the only existant UTXO is from a PreStx Op
    ///   this is okay for testing, but obviously not okay for actual use.
    ///   The reason for this constraint is that the bitcoin_regtest_controller's UTXO
    ///     and signing logic are fairly intertwined, and untangling the two seems excessive
    ///     for a functionality that won't be implemented for production via this controller.
    fn build_delegate_stacks_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: DelegateStxOp,
        signer: &mut BurnchainOpSigner,
        utxo_to_use: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        let public_key = signer.get_public_key();
        let max_tx_size = OP_TX_DELEGATE_STACKS_ESTIM_SIZE;

        let (mut tx, mut utxos) = if let Some(utxo) = utxo_to_use {
            (
                Transaction {
                    input: vec![],
                    output: vec![],
                    version: 1,
                    lock_time: 0,
                },
                UTXOSet {
                    bhh: BurnchainHeaderHash::zero(),
                    utxos: vec![utxo],
                },
            )
        } else {
            self.prepare_tx(
                epoch_id,
                &public_key,
                DUST_UTXO_LIMIT + max_tx_size * get_satoshis_per_byte(&self.config),
                None,
                None,
                0,
            )?
        };

        // Serialize the payload
        let op_bytes = {
            let mut bytes = self.config.burnchain.magic_bytes.as_bytes().to_vec();
            payload
                .consensus_serialize(&mut bytes)
                .map_err(BurnchainControllerError::SerializerError)?;
            bytes
        };

        let consensus_output = TxOut {
            value: 0,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::All::OP_RETURN)
                .push_slice(&op_bytes)
                .into_script(),
        };

        tx.output = vec![consensus_output];
        tx.output.push(
            PoxAddress::Standard(payload.delegate_to, None).to_bitcoin_tx_out(DUST_UTXO_LIMIT),
        );

        self.finalize_tx(
            epoch_id,
            &mut tx,
            DUST_UTXO_LIMIT,
            0,
            max_tx_size,
            get_satoshis_per_byte(&self.config),
            &mut utxos,
            signer,
            false,
        );

        increment_btc_ops_sent_counter();

        info!(
            "Miner node: submitting stacks delegate op - {}",
            public_key.to_hex()
        );

        Ok(tx)
    }

    /// Build a vote-for-aggregate-key burn op tx
    fn build_vote_for_aggregate_key_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: VoteForAggregateKeyOp,
        signer: &mut BurnchainOpSigner,
        utxo_to_use: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        let public_key = signer.get_public_key();
        let max_tx_size = OP_TX_VOTE_AGG_ESTIM_SIZE;

        let (mut tx, mut utxos) = if let Some(utxo) = utxo_to_use {
            (
                Transaction {
                    input: vec![],
                    output: vec![],
                    version: 1,
                    lock_time: 0,
                },
                UTXOSet {
                    bhh: BurnchainHeaderHash::zero(),
                    utxos: vec![utxo],
                },
            )
        } else {
            self.prepare_tx(
                epoch_id,
                &public_key,
                DUST_UTXO_LIMIT + max_tx_size * get_satoshis_per_byte(&self.config),
                None,
                None,
                0,
            )?
        };

        // Serialize the payload
        let op_bytes = {
            let mut bytes = self.config.burnchain.magic_bytes.as_bytes().to_vec();
            payload
                .consensus_serialize(&mut bytes)
                .map_err(BurnchainControllerError::SerializerError)?;
            bytes
        };

        let consensus_output = TxOut {
            value: 0,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::All::OP_RETURN)
                .push_slice(&op_bytes)
                .into_script(),
        };

        tx.output = vec![consensus_output];

        self.finalize_tx(
            epoch_id,
            &mut tx,
            DUST_UTXO_LIMIT,
            0,
            max_tx_size,
            get_satoshis_per_byte(&self.config),
            &mut utxos,
            signer,
            false,
        );

        increment_btc_ops_sent_counter();

        info!(
            "Miner node: submitting vote for aggregate key op - {}",
            public_key.to_hex()
        );

        Ok(tx)
    }

    fn build_pre_stacks_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: PreStxOp,
        signer: &mut BurnchainOpSigner,
    ) -> Result<Transaction, BurnchainControllerError> {
        let public_key = signer.get_public_key();
        let max_tx_size = OP_TX_PRE_STACKS_ESTIM_SIZE;

        let max_tx_size_any_op = OP_TX_ANY_ESTIM_SIZE;
        let output_amt = DUST_UTXO_LIMIT + max_tx_size_any_op * get_satoshis_per_byte(&self.config);

        let (mut tx, mut utxos) =
            self.prepare_tx(epoch_id, &public_key, output_amt, None, None, 0)?;

        // Serialize the payload
        let op_bytes = {
            let mut bytes = self.config.burnchain.magic_bytes.as_bytes().to_vec();
            bytes.push(Opcodes::PreStx as u8);
            bytes
        };

        let consensus_output = TxOut {
            value: 0,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::All::OP_RETURN)
                .push_slice(&op_bytes)
                .into_script(),
        };

        tx.output = vec![consensus_output];
        tx.output
            .push(PoxAddress::Standard(payload.output, None).to_bitcoin_tx_out(output_amt));

        self.finalize_tx(
            epoch_id,
            &mut tx,
            output_amt,
            0,
            max_tx_size,
            get_satoshis_per_byte(&self.config),
            &mut utxos,
            signer,
            false,
        );

        increment_btc_ops_sent_counter();

        info!(
            "Miner node: submitting pre_stacks op - {}",
            public_key.to_hex()
        );

        Ok(tx)
    }

    fn build_stack_stx_tx(
        &mut self,
        epoch_id: StacksEpochId,
        payload: StackStxOp,
        signer: &mut BurnchainOpSigner,
        utxo_to_use: Option<UTXO>,
    ) -> Result<Transaction, BurnchainControllerError> {
        let public_key = signer.get_public_key();
        let max_tx_size = OP_TX_STACK_STX_ESTIM_SIZE;

        let (mut tx, mut utxos) = if let Some(utxo) = utxo_to_use {
            (
                Transaction {
                    input: vec![],
                    output: vec![],
                    version: 1,
                    lock_time: 0,
                },
                UTXOSet {
                    bhh: BurnchainHeaderHash::zero(),
                    utxos: vec![utxo],
                },
            )
        } else {
            self.prepare_tx(
                epoch_id,
                &public_key,
                DUST_UTXO_LIMIT + max_tx_size * get_satoshis_per_byte(&self.config),
                None,
                None,
                0,
            )?
        };

        // Serialize the payload
        let op_bytes = {
            let mut bytes = self.config.burnchain.magic_bytes.as_bytes().to_vec();
            payload
                .consensus_serialize(&mut bytes)
                .map_err(BurnchainControllerError::SerializerError)?;
            bytes
        };

        let consensus_output = TxOut {
            value: 0,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::All::OP_RETURN)
                .push_slice(&op_bytes)
                .into_script(),
        };

        tx.output = vec![consensus_output];
        tx.output
            .push(payload.reward_addr.to_bitcoin_tx_out(DUST_UTXO_LIMIT));

        self.finalize_tx(
            epoch_id,
            &mut tx,
            DUST_UTXO_LIMIT,
            0,
            max_tx_size,
            get_satoshis_per_byte(&self.config),
            &mut utxos,
            signer,
            false,
        );

        increment_btc_ops_sent_counter();

        info!(
            "Miner node: submitting stack-stx op - {}",
            public_key.to_hex()
        );

        Ok(tx)
    }

    /// Ask Bitcoin Core to generate blocks for development and tests.
    fn generate_blocks_to_address(
        &self,
        num_blocks: u64,
        address: &BitcoinAddress,
    ) -> Result<Vec<BurnchainHeaderHash>, BitcoinRpcClientError> {
        if self.config.burnchain.get_bitcoin_network().1 == BitcoinNetworkType::Signet {
            // Normal signet operation waits for externally mined blocks.
            // Core parses maxtries as a signed 32-bit JSON integer.
            let maxtries = num_blocks
                .saturating_mul(SIGNET_MINING_MAX_TRIES_PER_BLOCK)
                .min(i32::MAX as u64) as i32;
            let blocks = self
                .get_rpc_client()
                .generate_to_address_with_maxtries(num_blocks, address, maxtries)?;
            if blocks.len() as u64 != num_blocks {
                return Err(BitcoinRpcClientError::IncompleteGeneration {
                    requested: num_blocks,
                    actual: blocks.len(),
                });
            }
            Ok(blocks)
        } else {
            self.get_rpc_client()
                .generate_to_address(num_blocks, address)
        }
    }

    /// Instruct a regtest Bitcoin node to build the next block.
    pub fn build_next_block(&self, num_blocks: u64) {
        debug!("Generate {num_blocks} block(s)");
        let public_key_bytes = match &self.config.burnchain.local_mining_public_key {
            Some(public_key) => hex_bytes(public_key).expect("Invalid byte sequence"),
            None => panic!("Unable to make new block, mining public key"),
        };

        // NOTE: miner address is whatever the configured segwit setting is
        let public_key = Secp256k1PublicKey::from_slice(&public_key_bytes)
            .expect("FATAL: invalid public key bytes");
        let address = self.get_miner_address(StacksEpochId::Epoch21, &public_key);

        self.generate_blocks_to_address(num_blocks, &address)
            .ok_or_log_panic("error generating block");
    }

    /// Instruct a regtest Bitcoin node to build an empty block.
    pub fn build_empty_block(&self) {
        info!("Generate empty block");
        let public_key_bytes = match &self.config.burnchain.local_mining_public_key {
            Some(public_key) => hex_bytes(public_key).expect("Invalid byte sequence"),
            None => panic!("Unable to make new block, mining public key"),
        };

        // NOTE: miner address is whatever the configured segwit setting is
        let public_key = Secp256k1PublicKey::from_slice(&public_key_bytes)
            .expect("FATAL: invalid public key bytes");
        let address = self.get_miner_address(StacksEpochId::Epoch21, &public_key);

        self.get_rpc_client()
            .generate_block(&address, &[])
            .ok_or_log_panic("generating block")
    }

    /// Invalidate a block given its hash as a [`BurnchainHeaderHash`].
    pub fn invalidate_block(&self, block: &BurnchainHeaderHash) {
        info!("Invalidating block {block}");
        self.get_rpc_client()
            .invalidate_block(block)
            .ok_or_log_panic("invalidate block")
    }

    /// Retrieve the hash (as a [`BurnchainHeaderHash`]) of the block at the given height.
    pub fn get_block_hash(&self, height: u64) -> BurnchainHeaderHash {
        self.get_rpc_client()
            .get_block_hash(height)
            .unwrap_or_log_panic("retrieve block")
    }

    pub fn get_mining_pubkey(&self) -> Option<String> {
        self.config.burnchain.local_mining_public_key.clone()
    }

    pub fn set_mining_pubkey(&mut self, pubkey: String) -> Option<String> {
        let old_key = self.config.burnchain.local_mining_public_key.take();
        self.config.burnchain.local_mining_public_key = Some(pubkey);
        old_key
    }

    pub fn set_use_segwit(&mut self, segwit: bool) {
        self.config.miner.segwit = segwit;
    }

    /// Retrieves a raw [`Transaction`] by its [`Txid`]
    pub fn get_raw_transaction(&self, txid: &Txid) -> Transaction {
        self.get_rpc_client()
            .get_raw_transaction(txid)
            .unwrap_or_log_panic("retrieve raw tx")
    }

    /// Build, sign, and broadcast a regular Bitcoin payment from the
    /// miner address to `recipient`.
    ///
    /// Internally this is the same UTXO-selection + signing flow used
    /// by `build_leader_block_commit_tx` / `build_leader_key_register_tx`
    /// — `prepare_tx` picks miner UTXOs, then `finalize_tx` adds a
    /// change output, fills inputs, and signs each one with the keychain
    /// `BurnchainOpSigner` the caller supplies. The resulting tx is
    /// broadcast via `sendrawtransaction`; the next regtest block (e.g.
    /// `build_next_block(1)`) confirms it.
    ///
    /// Intended for tests that need the bondholder / a third party to
    /// receive BTC on regtest without relying on bitcoind's wallet to
    /// sign for the miner (the wallet is created with
    /// `disable_private_keys=true`, so it can't).
    pub fn send_btc(
        &mut self,
        epoch_id: StacksEpochId,
        op_signer: &mut BurnchainOpSigner,
        recipient: &BitcoinAddress,
        amount: u64,
    ) -> Result<Txid, BurnchainControllerError> {
        let public_key = op_signer.get_public_key();

        let fee_rate = get_satoshis_per_byte(&self.config);
        // Rough upper-bound for a 1-input, 2-output P2PKH/P2WPKH tx. The
        // `finalize_tx` flow re-serializes to compute the real size; this
        // is just for UTXO selection / change accounting.
        let min_tx_size: u64 = 250;
        let total_required = amount + min_tx_size * fee_rate;

        let (mut tx, mut utxos) =
            self.prepare_tx(epoch_id, &public_key, total_required, None, None, 0)?;

        let recipient_output = match recipient {
            BitcoinAddress::Legacy(legacy) => match legacy.addrtype {
                LegacyBitcoinAddressType::PublicKeyHash => {
                    LegacyBitcoinAddress::to_p2pkh_tx_out(&legacy.bytes, amount)
                }
                LegacyBitcoinAddressType::ScriptHash => {
                    LegacyBitcoinAddress::to_p2sh_tx_out(&legacy.bytes, amount)
                }
            },
            BitcoinAddress::Segwit(segwit) => match segwit {
                SegwitBitcoinAddress::P2WPKH(_, bytes) => {
                    SegwitBitcoinAddress::to_p2wpkh_tx_out(bytes, amount)
                }
                SegwitBitcoinAddress::P2WSH(_, bytes) => {
                    SegwitBitcoinAddress::to_p2wsh_tx_out(bytes, amount)
                }
                SegwitBitcoinAddress::P2TR(_, bytes) => {
                    SegwitBitcoinAddress::to_p2tr_tx_out(bytes, amount)
                }
            },
        };
        tx.output = vec![recipient_output];

        self.finalize_tx(
            epoch_id,
            &mut tx,
            amount,
            0,
            min_tx_size,
            fee_rate,
            &mut utxos,
            op_signer,
            true,
        );

        info!(
            "Test send_btc: paying {amount} sats to {recipient}";
            "fee_rate" => fee_rate,
        );

        self.send_transaction(&tx)
    }

    /// Produce `num_blocks` regtest bitcoin blocks, sending the bitcoin coinbase rewards
    ///  to the bitcoin single sig addresses corresponding to `pks` in a round robin fashion.
    pub fn bootstrap_chain_to_pks(&self, num_blocks: u64, pks: &[Secp256k1PublicKey]) {
        info!("Ensuring the test wallet is loaded, creating it if needed");
        if let Err(e) = self.ensure_test_wallet_loaded() {
            error!("Error ensuring wallet is loaded: {e:?}");
        }

        for pk in pks {
            debug!("Import public key '{}'", &pk.to_hex());
            if let Err(e) = self.import_public_key(pk) {
                warn!("Error when importing pubkey: {e:?}");
            }
        }

        if pks.len() == 1 {
            // if we only have one pubkey, just generate all the blocks at once
            let address = self.get_miner_address(StacksEpochId::Epoch21, &pks[0]);
            debug!(
                "Generate to address '{address}' for public key '{}'",
                &pks[0].to_hex()
            );
            self.generate_blocks_to_address(num_blocks, &address)
                .ok_or_log_panic("generating block");
            return;
        }

        // otherwise, round robin generate blocks
        let num_blocks = num_blocks as usize;
        for i in 0..num_blocks {
            let pk = &pks[i % pks.len()];
            let address = self.get_miner_address(StacksEpochId::Epoch21, pk);
            if i < pks.len() {
                debug!(
                    "Generate to address '{}' for public key '{}'",
                    address.to_string(),
                    &pk.to_hex(),
                );
            }
            self.generate_blocks_to_address(1, &address)
                .ok_or_log_panic("generating block");
        }
    }

    pub fn bootstrap_chain(&self, num_blocks: u64) {
        let Some(ref local_mining_pubkey) = &self.config.burnchain.local_mining_public_key else {
            warn!("No local mining pubkey while bootstrapping bitcoin regtest, will not generate bitcoin blocks");
            return;
        };

        // NOTE: miner address is whatever the miner's segwit setting says it is here
        let mut local_mining_pubkey = Secp256k1PublicKey::from_hex(local_mining_pubkey).unwrap();

        if self.config.miner.segwit {
            local_mining_pubkey.set_compressed(true);
        }

        self.bootstrap_chain_to_pks(num_blocks, &[local_mining_pubkey])
    }
}

#[derive(Debug, Clone)]
pub struct UTXOSet {
    bhh: BurnchainHeaderHash,
    utxos: Vec<UTXO>,
}

impl UTXOSet {
    pub fn is_empty(&self) -> bool {
        self.utxos.len() == 0
    }

    pub fn total_available(&self) -> u64 {
        self.utxos.iter().map(|o| o.amount).sum()
    }

    pub fn num_utxos(&self) -> usize {
        self.utxos.len()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UTXO {
    pub txid: Sha256dHash,
    pub vout: u32,
    pub script_pub_key: Script,
    pub amount: u64,
    pub confirmations: u32,
}

#[cfg(test)]
mod tests {
    use std::env::{self, temp_dir};
    use std::fs::File;
    use std::io::Write;
    use std::panic::{self, AssertUnwindSafe};

    use stacks::burnchains::BurnchainSigner;
    use stacks::config::DEFAULT_SATS_PER_VB;
    use stacks_common::deps_common::bitcoin::blockdata::script::Builder;
    use stacks_common::types::chainstate::{BlockHeaderHash, StacksAddress, VRFSeed};
    use stacks_common::util::hash::to_hex;
    use stacks_common::util::secp256k1::Secp256k1PrivateKey;

    use super::*;
    use crate::burnchains::bitcoin::core_controller::BitcoinCoreController;
    use crate::burnchains::bitcoin_regtest_controller::tests::utils::{
        create_follower_config, create_miner_config, to_address_legacy,
    };
    use crate::Keychain;

    mod pending_fees;

    mod utils {
        use std::net::TcpListener;

        use stacks::burnchains::MagicBytes;
        use stacks::chainstate::burn::ConsensusHash;
        use stacks::util::vrf::{VRFPrivateKey, VRFPublicKey};

        use super::*;
        use crate::burnchains::bitcoin::core_controller::BURNCHAIN_CONFIG_PEER_PORT_DISABLED;
        use crate::util::get_epoch_time_nanos;

        pub fn create_miner_config() -> Config {
            let mut config = Config::default();
            config.node.miner = true;
            config.burnchain.wallet_name = Some("test-miner".to_string());
            config.burnchain.magic_bytes = "T3".as_bytes().into();
            config.burnchain.username = Some(String::from("user"));
            config.burnchain.password = Some(String::from("12345"));
            // overriding default "0.0.0.0" because doesn't play nicely on Windows.
            config.burnchain.peer_host = String::from("127.0.0.1");
            // avoiding peer port biding to reduce the number of ports to bind to.
            config.burnchain.peer_port = BURNCHAIN_CONFIG_PEER_PORT_DISABLED;

            //Ask the OS for a free port. Not guaranteed to stay free,
            //after TcpListner is dropped, but good enough for testing
            //and starting bitcoind right after config is created
            let tmp_listener =
                TcpListener::bind("127.0.0.1:0").expect("Failed to bind to get a free port");
            let port = tmp_listener.local_addr().unwrap().port();

            config.burnchain.rpc_port = port;

            let now = get_epoch_time_nanos();
            let dir = format!("/tmp/regtest-ctrl-{port}-{now}");
            config.node.working_dir = dir;

            config
        }

        pub fn create_keychain() -> Keychain {
            create_keychain_with_seed(1)
        }

        pub fn create_keychain_with_seed(value: u8) -> Keychain {
            let seed = vec![value; 4];

            Keychain::default(seed)
        }

        pub fn create_miner1_pubkey() -> Secp256k1PublicKey {
            create_keychain_with_seed(1).get_pub_key()
        }

        pub fn create_miner2_pubkey() -> Secp256k1PublicKey {
            create_keychain_with_seed(2).get_pub_key()
        }

        pub fn to_address_legacy(pub_key: &Secp256k1PublicKey) -> BitcoinAddress {
            let hash160 = Hash160::from_data(&pub_key.to_bytes());
            BitcoinAddress::from_bytes_legacy(
                BitcoinNetworkType::Regtest,
                LegacyBitcoinAddressType::PublicKeyHash,
                &hash160.0,
            )
            .expect("Public key incorrect")
        }

        pub fn to_address_segwit_p2wpkh(pub_key: &Secp256k1PublicKey) -> BitcoinAddress {
            // pub_key.to_byte_compressed() equivalent to pub_key.set_compressed(true) + pub_key.to_bytes()
            let hash160 = Hash160::from_data(&pub_key.to_bytes_compressed());
            BitcoinAddress::from_bytes_segwit_p2wpkh(BitcoinNetworkType::Regtest, &hash160.0)
                .expect("Public key incorrect")
        }

        pub fn mine_tx(btc_controller: &BitcoinRegtestController, tx: &Transaction) {
            btc_controller
                .send_transaction(tx)
                .expect("Tx should be sent to the burnchain!");
            btc_controller.build_next_block(1); // Now tx is confirmed
        }

        /// Fetches a submitted tx from bitcoind, checking that its txid matches `txid`.
        pub fn get_submitted_tx(
            btc_controller: &BitcoinRegtestController,
            txid: &Txid,
        ) -> Transaction {
            let tx = btc_controller
                .get_rpc_client()
                .get_raw_transaction(txid)
                .expect("Submitted tx should be known to bitcoind");
            assert_eq!(txid.to_hex(), tx.txid().to_string());
            tx
        }

        pub fn create_templated_commit_op() -> LeaderBlockCommitOp {
            LeaderBlockCommitOp {
                block_header_hash: BlockHeaderHash::from_hex(
                    "e88c3d30cb59a142f83de3b27f897a43bbb0f13316911bb98a3229973dae32af",
                )
                .unwrap(),
                new_seed: VRFSeed::from_hex(
                    "d5b9f21bc1f40f24e2c101ecd13c55b8619e5e03dad81de2c62a1cc1d8c1b375",
                )
                .unwrap(),
                parent_block_ptr: 2211, // 0x000008a3
                parent_vtxindex: 1,     // 0x0001
                key_block_ptr: 1432,    // 0x00000598
                key_vtxindex: 1,        // 0x0001
                memo: vec![11],         // 0x5a >> 3

                burn_fee: 110_000, //relevant for fee calculation when sending the tx
                input: (Txid([0x00; 32]), 0),
                burn_parent_modulus: 2, // 0x5a & 0b111

                apparent_sender: BurnchainSigner("mgbpit8FvkVJ9kuXY8QSM5P7eibnhcEMBk".to_string()),
                commit_outs: vec![
                    PoxAddress::Standard(StacksAddress::burn_address(false), None),
                    PoxAddress::Standard(StacksAddress::burn_address(false), None),
                ],

                treatment: vec![],
                sunset_burn: 5_500, //relevant for fee calculation when sending the tx

                txid: Txid([0x00; 32]),
                vtxindex: 0,
                block_height: 2212,
                burn_header_hash: BurnchainHeaderHash([0x01; 32]),
            }
        }

        pub fn txout_opreturn<T: StacksMessageCodec>(
            op: &T,
            magic: &MagicBytes,
            value: u64,
        ) -> TxOut {
            let op_bytes = {
                let mut buffer = vec![];
                let mut magic_bytes = magic.as_bytes().to_vec();
                buffer.append(&mut magic_bytes);
                op.consensus_serialize(&mut buffer)
                    .expect("FATAL: invalid operation");
                buffer
            };

            TxOut {
                value,
                script_pubkey: Builder::new()
                    .push_opcode(opcodes::All::OP_RETURN)
                    .push_slice(&op_bytes)
                    .into_script(),
            }
        }

        pub fn txout_opdup_commit_to(addr: &PoxAddress, amount: u64) -> TxOut {
            addr.to_bitcoin_tx_out(amount)
        }

        pub fn txout_opdup_change_legacy(signer: &mut BurnchainOpSigner, amount: u64) -> TxOut {
            let public_key = signer.get_public_key();
            let change_address_hash = Hash160::from_data(&public_key.to_bytes());
            LegacyBitcoinAddress::to_p2pkh_tx_out(&change_address_hash, amount)
        }

        pub fn txin_at_index(
            complete_tx: &Transaction,
            signer: &BurnchainOpSigner,
            utxos: &[UTXO],
            index: usize,
        ) -> TxIn {
            //Refresh op signer
            let mut signer = signer.undisposed();
            let mut public_key = signer.get_public_key();

            let mut tx = Transaction {
                version: complete_tx.version,
                lock_time: complete_tx.lock_time,
                input: vec![],
                output: complete_tx.output.clone(),
            };

            for utxo in utxos.iter() {
                let input = TxIn {
                    previous_output: OutPoint {
                        txid: utxo.txid.clone(),
                        vout: utxo.vout,
                    },
                    script_sig: Script::new(),
                    sequence: 0xFFFFFFFD, // allow RBF
                    witness: vec![],
                };
                tx.input.push(input);
            }

            for (i, utxo) in utxos.iter().enumerate() {
                let script_pub_key = utxo.script_pub_key.clone();
                let sig_hash_all = 0x01;

                let (sig_hash, is_segwit) = if script_pub_key.as_bytes().len() == 22
                    && script_pub_key.as_bytes()[0..2] == [0x00, 0x14]
                {
                    // p2wpkh
                    (
                        tx.segwit_signature_hash(i, &script_pub_key, utxo.amount, sig_hash_all),
                        true,
                    )
                } else {
                    // p2pkh
                    (tx.signature_hash(i, &script_pub_key, sig_hash_all), false)
                };

                let sig1_der = signer
                    .sign_message(sig_hash.as_bytes())
                    .expect("Unable to sign message")
                    .to_der_signature()
                    .expect("Unable to DER-encode signature");

                if is_segwit {
                    // segwit
                    public_key.set_compressed(true);
                    tx.input[i].script_sig = Script::from(vec![]);
                    tx.input[i].witness = vec![
                        [&*sig1_der, &[sig_hash_all as u8][..]].concat().to_vec(),
                        public_key.to_bytes(),
                    ];
                } else {
                    // legacy scriptSig
                    tx.input[i].script_sig = Builder::new()
                        .push_slice(&[&*sig1_der, &[sig_hash_all as u8][..]].concat())
                        .push_slice(&public_key.to_bytes())
                        .into_script();
                    tx.input[i].witness.clear();
                }
            }

            tx.input[index].clone()
        }

        pub fn create_templated_leader_key_op() -> LeaderKeyRegisterOp {
            LeaderKeyRegisterOp {
                consensus_hash: ConsensusHash([0u8; 20]),
                public_key: VRFPublicKey::from_private(
                    &VRFPrivateKey::from_bytes(&[0u8; 32]).unwrap(),
                ),
                memo: vec![],
                txid: Txid([3u8; 32]),
                vtxindex: 0,
                block_height: 1,
                burn_header_hash: BurnchainHeaderHash([9u8; 32]),
            }
        }

        pub fn create_templated_pre_stx_op() -> PreStxOp {
            PreStxOp {
                output: StacksAddress::p2pkh_from_hash(false, Hash160::from_data(&[2u8; 20])),
                txid: Txid([0u8; 32]),
                vtxindex: 0,
                block_height: 0,
                burn_header_hash: BurnchainHeaderHash([0u8; 32]),
            }
        }

        pub fn create_follower_config() -> Config {
            let mut config = Config::default();
            config.node.miner = false;
            config.burnchain.magic_bytes = "T3".as_bytes().into();
            config.burnchain.username = None;
            config.burnchain.password = None;
            config.burnchain.peer_host = String::from("127.0.0.1");
            config.burnchain.peer_port = 8333;
            config.node.working_dir = "/tmp/follower".to_string();
            config
        }
    }

    #[test]
    fn test_get_satoshis_per_byte() {
        let dir = temp_dir();
        let file_path = dir.as_path().join("config.toml");

        let mut config = Config::default();

        let satoshis_per_byte = get_satoshis_per_byte(&config);
        assert_eq!(satoshis_per_byte, DEFAULT_SATS_PER_VB);

        let mut file = File::create(&file_path).unwrap();
        writeln!(file, "[burnchain]").unwrap();
        writeln!(file, "mode = \"krypton\"").unwrap();
        writeln!(file, "satoshis_per_byte = 51").unwrap();
        config.config_path = Some(file_path.to_str().unwrap().to_string());

        assert_eq!(get_satoshis_per_byte(&config), 51);
    }

    /// Verify that we can build a valid Bitcoin transaction with multiple UTXOs.
    /// Taken from production data.
    /// Tests `serialize_tx()` and `send_block_commit_operation_at_burnchain_height()`
    #[test]
    fn test_multiple_inputs() {
        let spend_utxos = vec![
            UTXO {
                txid: Sha256dHash::from_hex(
                    "d3eafb3aba3cec925473550ed2e4d00bcb0d00744bb3212e4a8e72878909daee",
                )
                .unwrap(),
                vout: 3,
                script_pub_key: Builder::from(
                    hex_bytes("76a9141dc27eba0247f8cc9575e7d45e50a0bc7e72427d88ac").unwrap(),
                )
                .into_script(),
                amount: 42051,
                confirmations: 1421,
            },
            UTXO {
                txid: Sha256dHash::from_hex(
                    "01132f2d4a98cc715624e033214c8d841098a1ee15b30188ab89589a320b3b24",
                )
                .unwrap(),
                vout: 0,
                script_pub_key: Builder::from(
                    hex_bytes("76a9141dc27eba0247f8cc9575e7d45e50a0bc7e72427d88ac").unwrap(),
                )
                .into_script(),
                amount: 326456,
                confirmations: 1421,
            },
        ];

        // test serialize_tx()
        let config = utils::create_miner_config();

        let mut btc_controller = BitcoinRegtestController::new(config, None);
        let mut utxo_set = UTXOSet {
            bhh: BurnchainHeaderHash([0x01; 32]),
            utxos: spend_utxos.clone(),
        };
        let mut transaction = Transaction {
            input: vec![],
            output: vec![
                TxOut {
                    value: 0,
                    script_pubkey: Builder::from(hex_bytes("6a4c5054335be88c3d30cb59a142f83de3b27f897a43bbb0f13316911bb98a3229973dae32afd5b9f21bc1f40f24e2c101ecd13c55b8619e5e03dad81de2c62a1cc1d8c1b375000008a300010000059800015a").unwrap()).into_script(),
                },
                TxOut {
                    value: 10000,
                    script_pubkey: Builder::from(hex_bytes("76a914000000000000000000000000000000000000000088ac").unwrap()).into_script(),
                },
                TxOut {
                    value: 10000,
                    script_pubkey: Builder::from(hex_bytes("76a914000000000000000000000000000000000000000088ac").unwrap()).into_script(),
                },
            ],
            version: 1,
            lock_time: 0,
        };

        let mut signer = BurnchainOpSigner::new(
            Secp256k1PrivateKey::from_hex(
                "9e446f6b0c6a96cf2190e54bcd5a8569c3e386f091605499464389b8d4e0bfc201",
            )
            .unwrap(),
        );
        assert!(btc_controller.serialize_tx(
            StacksEpochId::Epoch25,
            &mut transaction,
            44950,
            &mut utxo_set,
            &mut signer,
            true
        ));
        assert_eq!(transaction.output[3].value, 323557);

        // test send_block_commit_operation_at_burn_height()
        let utxo_set = UTXOSet {
            bhh: BurnchainHeaderHash([0x01; 32]),
            utxos: spend_utxos,
        };

        let commit_op = LeaderBlockCommitOp {
            block_header_hash: BlockHeaderHash::from_hex(
                "e88c3d30cb59a142f83de3b27f897a43bbb0f13316911bb98a3229973dae32af",
            )
            .unwrap(),
            new_seed: VRFSeed::from_hex(
                "d5b9f21bc1f40f24e2c101ecd13c55b8619e5e03dad81de2c62a1cc1d8c1b375",
            )
            .unwrap(),
            parent_block_ptr: 2211, // 0x000008a3
            parent_vtxindex: 1,     // 0x0001
            key_block_ptr: 1432,    // 0x00000598
            key_vtxindex: 1,        // 0x0001
            memo: vec![11],         // 0x5a >> 3

            burn_fee: 0,
            input: (Txid([0x00; 32]), 0),
            burn_parent_modulus: 2, // 0x5a & 0b111

            apparent_sender: BurnchainSigner("mgbpit8FvkVJ9kuXY8QSM5P7eibnhcEMBk".to_string()),
            commit_outs: vec![
                PoxAddress::Standard(StacksAddress::burn_address(false), None),
                PoxAddress::Standard(StacksAddress::burn_address(false), None),
            ],

            treatment: vec![],
            sunset_burn: 0,

            txid: Txid([0x00; 32]),
            vtxindex: 0,
            block_height: 2212,
            burn_header_hash: BurnchainHeaderHash([0x01; 32]),
        };

        assert_eq!(to_hex(&commit_op.serialize_to_vec()), "5be88c3d30cb59a142f83de3b27f897a43bbb0f13316911bb98a3229973dae32afd5b9f21bc1f40f24e2c101ecd13c55b8619e5e03dad81de2c62a1cc1d8c1b375000008a300010000059800015a".to_string());

        let leader_fees = LeaderBlockCommitFees {
            sunset_fee: 0,
            fee_rate: 50,
            sortition_fee: 20000,
            outputs_len: 2,
            default_tx_size: 380,
            spent_in_attempts: 0,
            is_rbf_enabled: false,
            final_size: 498,
        };

        assert_eq!(leader_fees.amount_per_output(), 10000);
        assert_eq!(leader_fees.total_spent(), 44900);

        let block_commit = btc_controller
            .send_block_commit_operation_at_burnchain_height(
                StacksEpochId::Epoch30,
                commit_op,
                &mut signer,
                Some(utxo_set),
                None,
                leader_fees,
                &[],
                2212,
            )
            .unwrap();

        debug!("send_block_commit_operation:\n{block_commit:#?}");
        assert_eq!(block_commit.output[3].value, 323507);
        assert_eq!(serialize_hex(&block_commit).unwrap(), "0100000002eeda098987728e4a2e21b34b74000dcb0bd0e4d20e55735492ec3cba3afbead3030000006a4730440220558286e20e10ce31537f0625dae5cc62fac7961b9d2cf272c990de96323d7e2502202255adbea3d2e0509b80c5d8a3a4fe6397a87bcf18da1852740d5267d89a0cb20121035379aa40c02890d253cfa577964116eb5295570ae9f7287cbae5f2585f5b2c7cfdffffff243b0b329a5889ab8801b315eea19810848d4c2133e0245671cc984a2d2f1301000000006a47304402206d9f8de107f9e1eb15aafac66c2bb34331a7523260b30e18779257e367048d34022013c7dabb32a5c281aa00d405e2ccbd00f34f03a65b2336553a4acd6c52c251ef0121035379aa40c02890d253cfa577964116eb5295570ae9f7287cbae5f2585f5b2c7cfdffffff040000000000000000536a4c5054335be88c3d30cb59a142f83de3b27f897a43bbb0f13316911bb98a3229973dae32afd5b9f21bc1f40f24e2c101ecd13c55b8619e5e03dad81de2c62a1cc1d8c1b375000008a300010000059800015a10270000000000001976a914000000000000000000000000000000000000000088ac10270000000000001976a914000000000000000000000000000000000000000088acb3ef0400000000001976a9141dc27eba0247f8cc9575e7d45e50a0bc7e72427d88ac00000000");
    }

    fn dummy_ongoing_commit(config: &Config, miner_fee: u64) -> OngoingBlockCommit {
        let payload = utils::create_templated_commit_op();
        let fees = LeaderBlockCommitFees::estimated_fees_from_payload(&payload, config);
        OngoingBlockCommit {
            payload,
            fees,
            miner_fee,
            signed_tx: Transaction {
                version: 1,
                lock_time: 0,
                input: vec![],
                output: vec![],
            },
            utxos: UTXOSet {
                bhh: BurnchainHeaderHash([0; 32]),
                utxos: vec![],
            },
            txids: vec![],
            broadcast: CommitBroadcast::Acknowledged,
            retry_after: Instant::now() - Duration::from_secs(1),
        }
    }

    #[test]
    fn test_replacement_fee_rate_floor_requires_managed_fees() {
        let mut config = utils::create_miner_config();
        config.burnchain.satoshis_per_byte = 1;
        config.burnchain.rbf_fee_increment = 0;
        let op = utils::create_templated_commit_op();
        let initial = LeaderBlockCommitFees::estimated_fees_from_payload(&op, &config);
        config.burnchain.satoshis_per_byte = 5;
        assert_eq!(
            initial.fees_from_previous_tx(&op, &config).fee_rate,
            1,
            "unmanaged replacements keep the stock fee rate ladder"
        );

        config.burnchain.block_commit_replacement_fee_max_sats = Some(10_000);
        let raised = initial.fees_from_previous_tx(&op, &config);
        assert_eq!(raised.fee_rate, 5);
        assert_eq!(raised.sortition_fee, initial.sortition_fee);
        assert_eq!(raised.sunset_fee, initial.sunset_fee);
        config.burnchain.satoshis_per_byte = 1;
        let lowered = raised.fees_from_previous_tx(&op, &config);
        assert_eq!(lowered.fee_rate, 5);
        config.burnchain.rbf_fee_increment = 1;
        assert_eq!(lowered.fees_from_previous_tx(&op, &config).fee_rate, 6);
    }

    #[test]
    fn test_pending_commit_retry_is_bounded_and_requires_managed_fees() {
        let mut config = utils::create_miner_config();
        config.burnchain.satoshis_per_byte = 1;
        config.burnchain.rbf_fee_increment = 0;
        let ongoing = dummy_ongoing_commit(&config, 380);
        let mut controller = BitcoinRegtestController::new_ongoing_dummy(config, Some(ongoing));
        controller.config.burnchain.satoshis_per_byte = 5;
        assert!(
            !controller.pending_commit_needs_retry(false),
            "unmanaged fees never retry a pending commit"
        );

        controller
            .config
            .burnchain
            .block_commit_replacement_fee_max_sats = Some(10_000);
        assert!(controller.pending_commit_needs_retry(false));
        assert!(
            !controller.pending_commit_needs_retry(true),
            "a new burn tip must not bypass the relayer delay"
        );
        let op = controller.ongoing_block_commit.as_mut().unwrap();
        op.miner_fee = 5 * 380;
        assert!(
            !controller.pending_commit_needs_retry(false),
            "a commit paying the target needs no retry"
        );
        let op = controller.ongoing_block_commit.as_mut().unwrap();
        op.miner_fee -= 1;
        assert!(controller.pending_commit_needs_retry(false));
        let op = controller.ongoing_block_commit.as_mut().unwrap();
        op.retry_after = Instant::now() + BLOCK_COMMIT_RETRY_INTERVAL;
        assert!(!controller.pending_commit_needs_retry(false));
        let op = controller.ongoing_block_commit.as_mut().unwrap();
        op.retry_after = Instant::now() - Duration::from_secs(1);
        op.broadcast = CommitBroadcast::Confirmed;
        assert!(!controller.pending_commit_needs_retry(false));

        controller.config.burnchain.satoshis_per_byte = 1;
        let op = controller.ongoing_block_commit.as_mut().unwrap();
        op.broadcast = CommitBroadcast::Unacknowledged(op.signed_tx.clone());
        assert!(controller.pending_commit_needs_retry(false));
        assert!(
            !controller.pending_commit_needs_retry(true),
            "lost acknowledgement must also respect a new burn view"
        );
    }

    #[test]
    fn test_rejected_resend_is_repriced() {
        let mut config = utils::create_miner_config();
        config.burnchain.rbf_fee_increment = 0;
        config.burnchain.block_commit_replacement_fee_max_sats = Some(10_000);
        let mut ongoing = dummy_ongoing_commit(&config, u64::MAX);
        ongoing.broadcast = CommitBroadcast::Unacknowledged(ongoing.signed_tx.clone());
        let txid = Txid::from_bitcoin_tx_hash(&ongoing.signed_tx.txid());
        let mut controller =
            BitcoinRegtestController::new_ongoing_dummy(config, Some(ongoing.clone()));
        let error = BitcoinRpcClientError::Rpc(RpcError::Service(
            serde_json::from_value(serde_json::json!({"code": -26, "message": "rejected"}))
                .unwrap(),
        ));

        assert!(!controller.handle_managed_commit_failure(&txid, &error, Some(ongoing)));
        let op = controller.ongoing_block_commit.as_mut().unwrap();
        assert!(matches!(op.broadcast, CommitBroadcast::Rejected));
        op.retry_after = Instant::now() - Duration::from_secs(1);
        assert!(controller.pending_commit_needs_retry(false));
    }

    #[test]
    fn test_pending_actual_fee_target_boundaries() {
        let mut config = utils::create_miner_config();
        config.burnchain.satoshis_per_byte = 2;
        config.burnchain.block_commit_tx_estimated_size = 370;
        let mut op = dummy_ongoing_commit(&config, 1109);
        config.burnchain.satoshis_per_byte = 3;
        assert!(
            !op.needs_fee_raise(&config.burnchain),
            "unmanaged fees never raise a pending commit"
        );

        config.burnchain.block_commit_replacement_fee_max_sats = Some(10_000);
        op.miner_fee = 1111;
        assert!(!op.needs_fee_raise(&config.burnchain));
        op.miner_fee = 1110;
        assert!(
            !op.needs_fee_raise(&config.burnchain),
            "equality is sufficient"
        );
        op.miner_fee = 1109;
        assert!(
            op.needs_fee_raise(&config.burnchain),
            "one sat below target needs a raise"
        );
        // Larger/multi-input commits use their own size. Do not count PoX spend
        // as miner fees.
        op.fees.final_size = 600;
        op.miner_fee = 1111;
        assert!(op.needs_fee_raise(&config.burnchain));
        op.miner_fee = 1800;
        assert!(!op.needs_fee_raise(&config.burnchain));
        assert_eq!(
            op.fees.fee_rate, 2,
            "do not advance the RBF ladder on a skip"
        );
        config.burnchain.satoshis_per_byte = u64::MAX;
        op.fees.final_size = u64::MAX;
        op.miner_fee = u64::MAX;
        assert!(
            op.needs_fee_raise(&config.burnchain),
            "target multiplication cannot overflow"
        );
    }

    #[test]
    fn test_to_epoch_aware_pubkey() {
        let mut config = utils::create_miner_config();
        let pubkey = utils::create_miner1_pubkey();

        config.miner.segwit = false;
        let btc_controller = BitcoinRegtestController::new(config.clone(), None);

        let reviewed = btc_controller.to_epoch_aware_pubkey(StacksEpochId::Epoch20, &pubkey);
        assert!(
            !reviewed.compressed(),
            "Segwit disabled with Epoch < 2.1: not compressed"
        );
        let reviewed = btc_controller.to_epoch_aware_pubkey(StacksEpochId::Epoch21, &pubkey);
        assert!(
            !reviewed.compressed(),
            "Segwit disabled with Epoch >= 2.1: not compressed"
        );

        config.miner.segwit = true;
        let btc_controller = BitcoinRegtestController::new(config.clone(), None);

        let reviewed = btc_controller.to_epoch_aware_pubkey(StacksEpochId::Epoch20, &pubkey);
        assert!(
            !reviewed.compressed(),
            "Segwit enabled with Epoch < 2.1: not compressed"
        );
        let reviewed = btc_controller.to_epoch_aware_pubkey(StacksEpochId::Epoch21, &pubkey);
        assert!(
            reviewed.compressed(),
            "Segwit enabled with Epoch >= 2.1: compressed"
        );
    }

    #[test]
    fn test_get_miner_address() {
        let mut config = utils::create_miner_config();
        let pub_key = utils::create_miner1_pubkey();

        config.miner.segwit = false;
        let btc_controller = BitcoinRegtestController::new(config.clone(), None);

        let expected = utils::to_address_legacy(&pub_key);
        let address = btc_controller.get_miner_address(StacksEpochId::Epoch20, &pub_key);
        assert_eq!(
            expected, address,
            "Segwit disabled with Epoch < 2.1: legacy addr"
        );

        let expected = utils::to_address_legacy(&pub_key);
        let address = btc_controller.get_miner_address(StacksEpochId::Epoch21, &pub_key);
        assert_eq!(
            expected, address,
            "Segwit disabled with Epoch >= 2.1: legacy addr"
        );

        config.miner.segwit = true;
        let btc_controller = BitcoinRegtestController::new(config.clone(), None);

        let expected = utils::to_address_legacy(&pub_key);
        let address = btc_controller.get_miner_address(StacksEpochId::Epoch20, &pub_key);
        assert_eq!(
            expected, address,
            "Segwit enabled with Epoch < 2.1: legacy addr"
        );

        let expected = utils::to_address_segwit_p2wpkh(&pub_key);
        let address = btc_controller.get_miner_address(StacksEpochId::Epoch21, &pub_key);
        assert_eq!(
            expected, address,
            "Segwit enabled with Epoch >= 2.1: segwit addr"
        );
    }

    #[test]
    fn test_instantiate_with_burnchain_on_follower_node_ok() {
        let config = create_follower_config();

        let btc_controller = BitcoinRegtestController::with_burnchain(config, None, None, None);

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            _ = btc_controller.get_rpc_client();
        }));
        assert!(
            result.is_err(),
            "Invoking any Bitcoin RPC related method should panic."
        );
    }

    #[test]
    fn test_instantiate_with_burnchain_on_miner_node_ok() {
        let config = create_miner_config();

        let btc_controller = BitcoinRegtestController::with_burnchain(config, None, None, None);

        // Accessing the RPC client must not panic for a miner.
        let _ = btc_controller.get_rpc_client();
    }

    #[test]
    fn test_instantiate_with_burnchain_on_miner_node_failure() {
        let mut config = create_miner_config();
        config.burnchain.username = None;
        config.burnchain.password = None;

        let result = panic::catch_unwind(|| {
            _ = BitcoinRegtestController::with_burnchain(config, None, None, None);
        });
        assert!(
            result.is_err(),
            "Bitcoin RPC credentials are mandatory for miner node."
        );
    }

    #[test]
    fn test_instantiate_new_dummy_on_follower_node_ok() {
        let config = create_follower_config();

        let btc_controller = BitcoinRegtestController::new_dummy(config);

        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            _ = btc_controller.get_rpc_client();
        }));
        assert!(
            result.is_err(),
            "Invoking any Bitcoin RPC related method should panic."
        );
    }

    #[test]
    fn test_instantiate_new_dummy_on_miner_node_ok() {
        let config = create_miner_config();

        let btc_controller = BitcoinRegtestController::new_dummy(config);

        // Accessing the RPC client must not panic for a miner.
        let _ = btc_controller.get_rpc_client();
    }

    #[test]
    fn test_instantiate_new_dummy_on_miner_node_failure() {
        let mut config = create_miner_config();
        config.burnchain.username = None;
        config.burnchain.password = None;

        let result = panic::catch_unwind(|| {
            _ = BitcoinRegtestController::new_dummy(config);
        });
        assert!(
            result.is_err(),
            "Bitcoin RPC credentials are mandatory for miner node."
        );
    }

    // `Config::from_config_file` rejects a miner without a wallet name, so
    // reaching a wallet RPC without one is a bug, not a recoverable error
    #[test]
    #[should_panic(expected = "burnchain.wallet_name")]
    fn test_ensure_wallet_loaded_panics_without_wallet_name() {
        let mut config = utils::create_miner_config();
        config.burnchain.wallet_name = None;

        let btc_controller = BitcoinRegtestController::new(config, None);

        _ = btc_controller.ensure_wallet_loaded();
    }

    #[test]
    #[ignore]
    fn test_ensure_wallet_loaded_reloads_unloaded_wallet() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let config = utils::create_miner_config();
        let wallet_name = config
            .burnchain
            .wallet_name
            .clone()
            .expect("miner config sets a wallet name");

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller
            .ensure_test_wallet_loaded()
            .expect("Test wallet should be created!");

        // simulate a bitcoind restart, after which no wallet is loaded
        btc_controller
            .get_rpc_client()
            .unload_wallet(&wallet_name)
            .expect("Wallet should be unloaded!");
        assert_eq!(0, btc_controller.list_wallets().unwrap().len());

        btc_controller
            .ensure_wallet_loaded()
            .expect("Wallet should be loaded from disk, not re-created!");

        let wallets = btc_controller.list_wallets().unwrap();
        assert_eq!(vec![wallet_name], wallets);
    }

    #[test]
    #[ignore]
    fn test_wallet_rpcs_route_to_configured_wallet() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let config = utils::create_miner_config();

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller
            .ensure_test_wallet_loaded()
            .expect("Test wallet should be created!");

        // A second loaded wallet breaks node-level routing. The miner's RPCs
        // must continue to use its configured wallet.
        btc_controller
            .get_rpc_client()
            .create_wallet("other_wallet", Some(true))
            .expect("other_wallet should be created!");

        btc_controller
            .import_public_key(&miner_pubkey)
            .expect("Import should succeed via explicit routing to the configured wallet!");
    }

    #[test]
    #[ignore]
    fn test_import_public_key_fails_on_wallet_with_private_keys() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.wallet_name = Some("keyed".to_string());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller
            .get_rpc_client()
            .create_wallet("keyed", Some(false))
            .expect("keyed wallet should be created!");

        btc_controller
            .ensure_wallet_loaded()
            .expect("Configured wallet should already be loaded!");

        let result = btc_controller.import_public_key(&miner_pubkey);
        assert!(
            matches!(
                result,
                Err(BitcoinRegtestControllerError::ImportDescriptors(_))
            ),
            "Watch-only import into a wallet with private keys should fail, got: {result:?}"
        );
    }

    #[test]
    #[ignore]
    fn test_ensure_wallet_loaded_fails_if_wallet_missing() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let mut config = utils::create_miner_config();
        config.burnchain.wallet_name = Some(String::from("mywallet"));

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);

        assert!(matches!(
            btc_controller.ensure_wallet_loaded(),
            Err(BitcoinRegtestControllerError::WalletNotFound(ref name)) if name == "mywallet"
        ));
        assert!(btc_controller.list_wallets().unwrap().is_empty());
    }

    #[test]
    #[ignore]
    fn test_retrieve_utxo_set_with_all_utxos() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("Failed starting bitcoind");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller.bootstrap_chain(150); //produces 50 spendable utxos

        let address = to_address_legacy(&miner_pubkey);
        let utxo_set = btc_controller
            .retrieve_utxo_set(&address, false, 0, &None, 0)
            .expect("Failed to get utxos");
        assert_eq!(btc_controller.get_block_hash(0), utxo_set.bhh);
        assert_eq!(50, utxo_set.num_utxos());
    }

    #[test]
    #[ignore]
    fn test_retrive_utxo_set_excluding_some_utxo() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("Failed starting bitcoind");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller.bootstrap_chain(150); //produces 50 spendable utxos

        let address = to_address_legacy(&miner_pubkey);
        let mut all_utxos = btc_controller
            .retrieve_utxo_set(&address, false, 0, &None, 0)
            .expect("Failed to get utxos (50)");

        let filtered_utxos = btc_controller
            .retrieve_utxo_set(&address, false, 0, &Some(all_utxos.clone()), 0)
            .expect("Failed to get utxos");
        assert_eq!(0, filtered_utxos.num_utxos(), "all utxos filtered out!");

        all_utxos.utxos.drain(0..10);
        let filtered_utxos = btc_controller
            .retrieve_utxo_set(&address, false, 0, &Some(all_utxos), 0)
            .expect("Failed to get utxos");
        assert_eq!(10, filtered_utxos.num_utxos(), "40 utxos filtered out!");
    }

    #[test]
    #[ignore]
    fn test_list_unspent_with_max_utxos_config() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
        config.burnchain.max_unspent_utxos = Some(10);

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("Failed starting bitcoind");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller.bootstrap_chain(150); //produces 50 spendable utxos

        let address = to_address_legacy(&miner_pubkey);
        let utxos = btc_controller
            .retrieve_utxo_set(&address, false, 1, &None, 0)
            .expect("Failed to get utxos");
        assert_eq!(10, utxos.num_utxos());
    }

    #[test]
    #[ignore]
    fn test_get_all_utxos_with_confirmation() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);

        btc_controller.bootstrap_chain(100);
        let utxos = btc_controller.get_all_utxos(&miner_pubkey);
        assert_eq!(0, utxos.len());

        btc_controller.build_next_block(1);
        let utxos = btc_controller.get_all_utxos(&miner_pubkey);
        assert_eq!(1, utxos.len());
        assert_eq!(101, utxos[0].confirmations);
        assert_eq!(5_000_000_000, utxos[0].amount);

        btc_controller.build_next_block(1);
        let mut utxos = btc_controller.get_all_utxos(&miner_pubkey);
        utxos.sort_by_key(|utxo| cmp::Reverse(utxo.confirmations));

        assert_eq!(2, utxos.len());
        assert_eq!(102, utxos[0].confirmations);
        assert_eq!(5_000_000_000, utxos[0].amount);
        assert_eq!(101, utxos[1].confirmations);
        assert_eq!(5_000_000_000, utxos[1].amount);
    }

    #[test]
    #[ignore]
    fn test_get_all_utxos_for_other_pubkey() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner1_pubkey = utils::create_miner1_pubkey();
        let miner2_pubkey = utils::create_miner2_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner1_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        // Miner RPC routing must survive another miner's wallet being loaded.
        let miner1_btc_controller = BitcoinRegtestController::new(config.clone(), None);
        miner1_btc_controller.bootstrap_chain(1); // one utxo for miner_pubkey related address

        config.burnchain.local_mining_public_key = Some(miner2_pubkey.to_hex());
        config.burnchain.wallet_name = Some("miner2_wallet".to_string());
        let miner2_btc_controller = BitcoinRegtestController::new(config, None);
        miner2_btc_controller.bootstrap_chain(102); // two utxo for other_pubkeys related address

        let utxos = miner1_btc_controller.get_all_utxos(&miner1_pubkey);
        assert_eq!(1, utxos.len(), "miner1 see its own utxos");

        let utxos = miner1_btc_controller.get_all_utxos(&miner2_pubkey);
        assert_eq!(2, utxos.len(), "miner1 see miner2 utxos");

        let utxos = miner2_btc_controller.get_all_utxos(&miner2_pubkey);
        assert_eq!(2, utxos.len(), "miner2 see its own utxos");

        let utxos = miner2_btc_controller.get_all_utxos(&miner1_pubkey);
        assert_eq!(1, utxos.len(), "miner2 see miner1 own utxos");
    }

    #[test]
    #[ignore]
    fn test_get_utxos_ok_with_confirmation() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller.bootstrap_chain(101);

        let utxos_opt =
            btc_controller.get_utxos(StacksEpochId::Epoch31, &miner_pubkey, 1, None, 101);
        let uxto_set = utxos_opt.expect("Shouldn't be None at height 101!");

        assert_eq!(btc_controller.get_block_hash(101), uxto_set.bhh);
        assert_eq!(1, uxto_set.num_utxos());
        assert_eq!(5_000_000_000, uxto_set.total_available());
        let utxos = uxto_set.utxos;
        assert_eq!(101, utxos[0].confirmations);
        assert_eq!(5_000_000_000, utxos[0].amount);

        btc_controller.build_next_block(1);

        let utxos_opt =
            btc_controller.get_utxos(StacksEpochId::Epoch31, &miner_pubkey, 1, None, 102);
        let uxto_set = utxos_opt.expect("Shouldn't be None at height 102!");

        assert_eq!(btc_controller.get_block_hash(102), uxto_set.bhh);
        assert_eq!(2, uxto_set.num_utxos());
        assert_eq!(10_000_000_000, uxto_set.total_available());
        let mut utxos = uxto_set.utxos;
        utxos.sort_by_key(|utxo| cmp::Reverse(utxo.confirmations));
        assert_eq!(102, utxos[0].confirmations);
        assert_eq!(5_000_000_000, utxos[0].amount);
        assert_eq!(101, utxos[1].confirmations);
        assert_eq!(5_000_000_000, utxos[1].amount);
    }

    #[test]
    #[ignore]
    fn test_get_utxos_none_due_to_filter_total_required() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller.bootstrap_chain(101); // one utxo exists

        let too_much_required = 10_000_000_000;
        let utxos = btc_controller.get_utxos(
            StacksEpochId::Epoch31,
            &miner_pubkey,
            too_much_required,
            None,
            0,
        );
        assert!(utxos.is_none(), "None because too much required");
    }

    #[test]
    #[ignore]
    fn test_get_utxos_none_due_to_filter_pubkey() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller.bootstrap_chain(101); // one utxo exists

        let other_pubkey = utils::create_miner2_pubkey();
        let utxos = btc_controller.get_utxos(StacksEpochId::Epoch31, &other_pubkey, 1, None, 0);
        assert!(
            utxos.is_none(),
            "None because utxos for other pubkey don't exist"
        );
    }

    #[test]
    #[ignore]
    fn test_get_utxos_none_due_to_filter_utxo_exclusion() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller.bootstrap_chain(101); // one utxo exists

        let existent_utxo = btc_controller
            .get_utxos(StacksEpochId::Epoch31, &miner_pubkey, 0, None, 0)
            .expect("utxo set should exist");
        let utxos = btc_controller.get_utxos(
            StacksEpochId::Epoch31,
            &miner_pubkey,
            0,
            Some(existent_utxo),
            0,
        );
        assert!(
            utxos.is_none(),
            "None because filtering exclude existent utxo set"
        );
    }

    #[test]
    #[ignore]
    fn test_tx_confirmed_from_utxo_ok() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);

        btc_controller.bootstrap_chain(101);
        let utxos = btc_controller.get_all_utxos(&miner_pubkey);
        assert_eq!(1, utxos.len(), "One UTXO should be confirmed!");

        let txid = Txid::from_bitcoin_tx_hash(&utxos[0].txid);
        assert!(
            btc_controller.is_transaction_confirmed(&txid),
            "UTXO tx should be confirmed!"
        );
    }

    #[test]
    #[ignore]
    fn test_import_public_key_ok() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let config = utils::create_miner_config();

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller
            .ensure_test_wallet_loaded()
            .expect("Test wallet should be created!");

        let result = btc_controller.import_public_key(&miner_pubkey);
        assert!(
            result.is_ok(),
            "Should be ok, got err instead: {:?}",
            result.unwrap_err()
        );
    }

    #[test]
    #[ignore]
    fn test_import_public_key_twice_ok() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let config = utils::create_miner_config();

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller
            .ensure_test_wallet_loaded()
            .expect("Test wallet should be created!");

        btc_controller
            .import_public_key(&miner_pubkey)
            .expect("Import should be ok: first time!");

        //ok, but it is basically a no-op
        let result = btc_controller.import_public_key(&miner_pubkey);
        assert!(
            result.is_ok(),
            "Should be ok, got err instead: {:?}",
            result.unwrap_err()
        );
    }

    #[test]
    #[ignore]
    fn test_import_public_key_segwit_ok() {
        if env::var("BITCOIND_TEST") != Ok("1".into()) {
            return;
        }

        let miner_pubkey = utils::create_miner1_pubkey();

        let mut config = utils::create_miner_config();
        config.miner.segwit = true;

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
        btcd_controller
            .start_bitcoind()
            .expect("bitcoind should be started!");

        let btc_controller = BitcoinRegtestController::new(config.clone(), None);
        btc_controller
            .ensure_test_wallet_loaded()
            .expect("Test wallet should be created!");

        let result = btc_controller.import_public_key(&miner_pubkey);
        assert!(
            result.is_ok(),
            "Should be ok, got err instead: {:?}",
            result.unwrap_err()
        );
    }

    /// Tests related to Leader Block Commit operation
    mod leader_commit_op {
        use super::*;

        #[test]
        #[ignore]
        fn test_build_leader_block_commit_tx_ok_with_new_commit_op() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            let tx = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut op_signer,
                )
                .expect("Build leader block commit should work");

            assert!(op_signer.is_disposed());

            assert_eq!(1, tx.version);
            assert_eq!(0, tx.lock_time);
            assert_eq!(1, tx.input.len());
            assert_eq!(4, tx.output.len());

            // utxos list contains the only existing utxo
            let used_utxos = btc_controller.get_all_utxos(&miner_pubkey);
            let input_0 = utils::txin_at_index(&tx, &op_signer, &used_utxos, 0);
            assert_eq!(input_0, tx.input[0]);

            let op_return = utils::txout_opreturn(&commit_op, &config.burnchain.magic_bytes, 5_500);
            let op_commit_1 = utils::txout_opdup_commit_to(&commit_op.commit_outs[0], 55_000);
            let op_commit_2 = utils::txout_opdup_commit_to(&commit_op.commit_outs[1], 55_000);
            let op_change = utils::txout_opdup_change_legacy(&mut op_signer, 4_999_865_300);
            assert_eq!(op_return, tx.output[0]);
            assert_eq!(op_commit_1, tx.output[1]);
            assert_eq!(op_commit_2, tx.output[2]);
            assert_eq!(op_change, tx.output[3]);
        }

        #[test]
        #[ignore]
        fn test_build_leader_block_commit_tx_fails_resub_same_commit_op_while_prev_not_confirmed() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config, None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let commit_op = utils::create_templated_commit_op();

            let _first_tx_ok = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut op_signer,
                )
                .expect("At first, building leader block commit should work");

            // re-submitting same commit while previous it is not confirmed by the burnchain
            let resubmit = btc_controller.build_leader_block_commit_tx(
                StacksEpochId::Epoch31,
                commit_op,
                &mut op_signer,
            );

            assert!(resubmit.is_err());
            assert_eq!(
                BurnchainControllerError::IdenticalOperation,
                resubmit.unwrap_err()
            );
        }

        #[test]
        #[ignore]
        fn test_build_leader_block_commit_tx_managed_caps_fresh_commit_fee() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);
            config.burnchain.rbf_fee_increment = 0;
            config.burnchain.block_commit_replacement_fee_max_sats = Some(10_000);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config, None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            let capped = btc_controller.build_leader_block_commit_tx(
                StacksEpochId::Epoch31,
                commit_op.clone(),
                &mut op_signer,
            );
            assert_eq!(
                BurnchainControllerError::MaxFeeRateExceeded,
                capped.unwrap_err()
            );
            assert!(btc_controller.ongoing_block_commit.is_none());

            btc_controller
                .config
                .burnchain
                .block_commit_replacement_fee_max_sats = Some(19_200);
            btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op,
                    &mut keychain.generate_op_signer(),
                )
                .expect("A fee at the cap should be allowed");
            assert_eq!(
                19_200,
                btc_controller
                    .ongoing_block_commit
                    .as_ref()
                    .unwrap()
                    .miner_fee
            );
        }

        #[test]
        #[ignore]
        fn test_build_leader_block_commit_tx_managed_resends_unacknowledged_bytes() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);
            config.burnchain.rbf_fee_increment = 0;
            config.burnchain.block_commit_replacement_fee_max_sats = Some(50_000);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config, None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let commit_op = utils::create_templated_commit_op();

            let first_tx = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut op_signer,
                )
                .expect("At first, building leader block commit should work");

            // A build is not a broadcast acknowledgement: resend the same bytes,
            // without another fee increment or another wallet input.
            let resubmit = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut op_signer,
                )
                .expect("An unacknowledged commit should be resent");
            assert_eq!(
                serialize_hex(&first_tx).unwrap(),
                serialize_hex(&resubmit).unwrap()
            );

            btc_controller
                .ongoing_block_commit
                .as_mut()
                .unwrap()
                .broadcast = CommitBroadcast::Acknowledged;
            let resubmit = btc_controller.build_leader_block_commit_tx(
                StacksEpochId::Epoch31,
                commit_op,
                &mut op_signer,
            );
            assert_eq!(
                BurnchainControllerError::IdenticalOperation,
                resubmit.unwrap_err()
            );
        }

        #[test]
        #[ignore]
        fn test_build_leader_block_commit_tx_fails_resub_same_commit_op_while_prev_is_confirmed() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config, None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let commit_op = utils::create_templated_commit_op();

            let first_tx_ok = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut op_signer,
                )
                .expect("At first, building leader block commit should work");

            utils::mine_tx(&btc_controller, &first_tx_ok); // Now tx is confirmed

            // re-submitting same commit while previous it is confirmed by the burnchain
            let resubmit = btc_controller.build_leader_block_commit_tx(
                StacksEpochId::Epoch31,
                commit_op,
                &mut op_signer,
            );

            assert!(resubmit.is_err());
            assert_eq!(
                BurnchainControllerError::IdenticalOperation,
                resubmit.unwrap_err()
            );
        }

        #[test]
        #[ignore]
        fn test_build_leader_block_commit_tx_ok_while_prev_is_confirmed() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            let first_tx_ok = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut op_signer,
                )
                .expect("At first, building leader block commit should work");

            let first_txid = first_tx_ok.txid();

            // Now tx is confirmed: prev utxo is updated and one more utxo is generated
            utils::mine_tx(&btc_controller, &first_tx_ok);

            // re-gen signer othewise fails because it will be disposed during previous commit tx.
            let mut signer = keychain.generate_op_signer();
            // Modify the commit operation payload slightly, so it no longer matches the confirmed version.
            commit_op.burn_fee += 10;

            let new_tx = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut signer,
                )
                .expect("Commit tx should be created!");

            assert!(op_signer.is_disposed());

            assert_eq!(1, new_tx.version);
            assert_eq!(0, new_tx.lock_time);
            assert_eq!(1, new_tx.input.len());
            assert_eq!(4, new_tx.output.len());

            // utxos list contains the sole utxo used by prev commit operation
            // because has enough amount to cover the new commit
            let used_utxos: Vec<UTXO> = btc_controller
                .get_all_utxos(&miner_pubkey)
                .into_iter()
                .filter(|utxo| utxo.txid == first_txid)
                .collect();

            let input_0 = utils::txin_at_index(&new_tx, &op_signer, &used_utxos, 0);
            assert_eq!(input_0, new_tx.input[0]);

            let op_return = utils::txout_opreturn(&commit_op, &config.burnchain.magic_bytes, 5_500);
            let op_commit_1 = utils::txout_opdup_commit_to(&commit_op.commit_outs[0], 55_005);
            let op_commit_2 = utils::txout_opdup_commit_to(&commit_op.commit_outs[1], 55_005);
            let op_change = utils::txout_opdup_change_legacy(&mut signer, new_tx.output[3].value);
            assert_eq!(op_return, new_tx.output[0]);
            assert_eq!(op_commit_1, new_tx.output[1]);
            assert_eq!(op_commit_2, new_tx.output[2]);
            assert_eq!(op_change, new_tx.output[3]);

            // The change amount can't be hardcoded: the fee depends on the signature length,
            // which depends on the funding coinbase txid, which differs across Bitcoin Core
            // versions. Check that the fee matches the serialized size instead, allowing for
            // `finalize_tx` sizing it from a trial signature that can be a byte off.
            let fee_rate = get_satoshis_per_byte(&config);
            let fee = used_utxos[0].amount - new_tx.output.iter().map(|o| o.value).sum::<u64>();
            let tx_size = serialize(&new_tx).unwrap().len() as u64;
            let min_tx_size = config.burnchain.block_commit_tx_estimated_size;
            let min_fee = cmp::max(min_tx_size, tx_size - 1) * fee_rate;
            let max_fee = cmp::max(min_tx_size, tx_size + 1) * fee_rate;
            assert_eq!(0, fee % fee_rate);
            assert!(
                (min_fee..=max_fee).contains(&fee),
                "fee {fee} not in [{min_fee}, {max_fee}]"
            );
        }

        #[test]
        #[ignore]
        fn test_build_leader_block_commit_tx_ok_rbf_while_prev_not_confirmed() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // Now, one utxo exists

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            let _first_tx_ok = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut op_signer,
                )
                .expect("At first, building leader block commit should work");

            //re-gen signer othewise fails because it will be disposed during previous commit tx.
            let mut signer = keychain.generate_op_signer();
            //small change to the commit op payload
            commit_op.burn_fee += 10;

            let rbf_tx = btc_controller
                .build_leader_block_commit_tx(
                    StacksEpochId::Epoch31,
                    commit_op.clone(),
                    &mut signer,
                )
                .expect("Commit tx should be rbf-ed");

            assert!(op_signer.is_disposed());

            assert_eq!(1, rbf_tx.version);
            assert_eq!(0, rbf_tx.lock_time);
            assert_eq!(1, rbf_tx.input.len());
            assert_eq!(4, rbf_tx.output.len());

            // utxos list contains the only existing utxo
            let used_utxos = btc_controller.get_all_utxos(&miner_pubkey);

            let input_0 = utils::txin_at_index(&rbf_tx, &op_signer, &used_utxos, 0);
            assert_eq!(input_0, rbf_tx.input[0]);

            let op_return = utils::txout_opreturn(&commit_op, &config.burnchain.magic_bytes, 5_500);
            let op_commit_1 = utils::txout_opdup_commit_to(&commit_op.commit_outs[0], 55_005);
            let op_commit_2 = utils::txout_opdup_commit_to(&commit_op.commit_outs[1], 55_005);
            let op_change = utils::txout_opdup_change_legacy(&mut signer, 4_999_862_985);
            assert_eq!(op_return, rbf_tx.output[0]);
            assert_eq!(op_commit_1, rbf_tx.output[1]);
            assert_eq!(op_commit_2, rbf_tx.output[2]);
            assert_eq!(op_change, rbf_tx.output[3]);
        }

        #[test]
        #[ignore]
        fn test_make_operation_leader_block_commit_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            let utxos = btc_controller.get_all_utxos(&miner_pubkey);

            let tx = btc_controller
                .make_operation_tx(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderBlockCommit(commit_op.clone()),
                    &mut op_signer,
                )
                .expect("Make op should work");

            assert!(op_signer.is_disposed());

            // Don't compare against a hardcoded txid: it depends on the funding coinbase
            // txid, which differs across Bitcoin Core versions.
            assert_eq!(1, tx.input.len());
            assert_eq!(
                utils::txin_at_index(&tx, &op_signer, &utxos, 0),
                tx.input[0]
            );
            let op_return = utils::txout_opreturn(&commit_op, &config.burnchain.magic_bytes, 5_500);
            assert_eq!(op_return, tx.output[0]);
        }

        #[test]
        #[ignore]
        fn test_submit_leader_block_commit_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            let utxos = btc_controller.get_all_utxos(&miner_pubkey);

            let tx_id = btc_controller
                .submit_operation(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderBlockCommit(commit_op.clone()),
                    &mut op_signer,
                )
                .expect("Submit op should work");

            assert!(op_signer.is_disposed());

            // Don't compare against a hardcoded txid: it depends on the funding coinbase
            // txid, which differs across Bitcoin Core versions.
            let tx = utils::get_submitted_tx(&btc_controller, &tx_id);
            assert_eq!(1, tx.input.len());
            assert_eq!(
                utils::txin_at_index(&tx, &op_signer, &utxos, 0),
                tx.input[0]
            );
            let op_return = utils::txout_opreturn(&commit_op, &config.burnchain.magic_bytes, 5_500);
            assert_eq!(op_return, tx.output[0]);
        }

        #[test]
        #[ignore]
        fn test_submit_operation_block_commit_clears_ongoing_on_send_failure() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101);

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            // First submit succeeds and sets ongoing_block_commit
            btc_controller
                .submit_operation(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderBlockCommit(commit_op.clone()),
                    &mut op_signer,
                )
                .expect("First submit should succeed");

            assert!(
                btc_controller.get_ongoing_commit().is_some(),
                "ongoing_block_commit should be set after successful submit"
            );

            // Corrupt the cached UTXOs so the RBF transaction references
            // non-existent inputs, causing send_transaction to be rejected
            // by bitcoind immediately.
            let mut ongoing = btc_controller.get_ongoing_commit().unwrap();
            for utxo in ongoing.utxos.utxos.iter_mut() {
                utxo.txid = Sha256dHash::default();
            }
            btc_controller.set_ongoing_commit(Some(ongoing));

            // Second submit with different payload triggers the RBF path.
            // make_operation_tx builds the tx using the corrupted UTXOs,
            // then send_transaction fails because the inputs don't exist.
            let mut op_signer = keychain.generate_op_signer();
            commit_op.burn_fee += 10;

            let err = btc_controller
                .submit_operation(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderBlockCommit(commit_op),
                    &mut op_signer,
                )
                .unwrap_err();

            assert!(
                matches!(
                    err,
                    BurnchainControllerError::TransactionSubmissionFailed(_)
                ),
                "Error should be TransactionSubmissionFailed, but was {err}"
            );
            assert!(
                btc_controller.get_ongoing_commit().is_none(),
                "ongoing_block_commit should be cleared after send failure"
            );
        }

        #[test]
        #[ignore]
        fn test_submit_operation_block_commit_managed_drops_missing_inputs() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);
            config.burnchain.satoshis_per_byte = 1;
            config.burnchain.rbf_fee_increment = 0;
            config.burnchain.block_commit_replacement_fee_max_sats = Some(10_000);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller
                .connect_dbs()
                .expect("Dbs initialization required!");
            btc_controller.bootstrap_chain(101);

            let mut commit_op = utils::create_templated_commit_op();
            commit_op.sunset_burn = 5_500;
            commit_op.burn_fee = 110_000;

            btc_controller
                .submit_operation(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderBlockCommit(commit_op.clone()),
                    &mut op_signer,
                )
                .expect("First submit should succeed");

            // Point the tracked inputs at non-existent outpoints, so the
            // replacement is rejected by bitcoind for missing inputs (-25).
            let mut ongoing = btc_controller.get_ongoing_commit().unwrap();
            for utxo in ongoing.utxos.utxos.iter_mut() {
                utxo.txid = Sha256dHash::default();
            }
            for input in ongoing.signed_tx.input.iter_mut() {
                input.previous_output.txid = Sha256dHash::default();
            }
            btc_controller.set_ongoing_commit(Some(ongoing));

            let mut op_signer = keychain.generate_op_signer();
            commit_op.burn_fee += 10;
            let err = btc_controller
                .submit_operation(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderBlockCommit(commit_op),
                    &mut op_signer,
                )
                .unwrap_err();

            assert!(
                matches!(
                    err,
                    BurnchainControllerError::TransactionSubmissionFailed(_)
                ),
                "Error should be TransactionSubmissionFailed, but was {err}"
            );
            // The tracked inputs are gone, so the next attempt must use fresh coins.
            assert!(
                btc_controller.get_ongoing_commit().is_none(),
                "ongoing_block_commit should be cleared after a missing-inputs rejection"
            );
        }
    }

    /// Tests related to Leader Key Register operation
    mod leader_key_op {
        use super::*;

        #[test]
        #[ignore]
        fn test_build_leader_key_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let leader_key_op = utils::create_templated_leader_key_op();

            let tx = btc_controller
                .build_leader_key_register_tx(
                    StacksEpochId::Epoch31,
                    leader_key_op.clone(),
                    &mut op_signer,
                )
                .expect("Build leader key should work");

            assert!(op_signer.is_disposed());

            assert_eq!(1, tx.version);
            assert_eq!(0, tx.lock_time);
            assert_eq!(1, tx.input.len());
            assert_eq!(2, tx.output.len());

            // utxos list contains the only existing utxo
            let used_utxos = btc_controller.get_all_utxos(&miner_pubkey);
            let input_0 = utils::txin_at_index(&tx, &op_signer, &used_utxos, 0);
            assert_eq!(input_0, tx.input[0]);

            let op_return = utils::txout_opreturn(&leader_key_op, &config.burnchain.magic_bytes, 0);
            let op_change = utils::txout_opdup_change_legacy(&mut op_signer, 4_999_980_000);
            assert_eq!(op_return, tx.output[0]);
            assert_eq!(op_change, tx.output[1]);
        }

        #[test]
        #[ignore]
        fn test_build_leader_key_tx_fails_due_to_no_utxos() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(100); // no utxos exist

            let leader_key_op = utils::create_templated_leader_key_op();

            let error = btc_controller
                .build_leader_key_register_tx(
                    StacksEpochId::Epoch31,
                    leader_key_op.clone(),
                    &mut op_signer,
                )
                .expect_err("Leader key build should fail!");

            assert!(!op_signer.is_disposed());
            assert_eq!(BurnchainControllerError::NoUTXOs, error);
        }

        #[test]
        #[ignore]
        fn test_make_operation_leader_key_register_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());
            config.burnchain.pox_reward_length = Some(11);

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let leader_key_op = utils::create_templated_leader_key_op();

            let utxos = btc_controller.get_all_utxos(&miner_pubkey);

            let tx = btc_controller
                .make_operation_tx(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderKeyRegister(leader_key_op.clone()),
                    &mut op_signer,
                )
                .expect("Make op should work");

            assert!(op_signer.is_disposed());

            // Don't compare against a hardcoded txid: it depends on the funding coinbase
            // txid, which differs across Bitcoin Core versions.
            assert_eq!(1, tx.input.len());
            assert_eq!(
                utils::txin_at_index(&tx, &op_signer, &utxos, 0),
                tx.input[0]
            );
            let op_return = utils::txout_opreturn(&leader_key_op, &config.burnchain.magic_bytes, 0);
            assert_eq!(op_return, tx.output[0]);
        }

        #[test]
        #[ignore]
        fn test_submit_operation_leader_key_register_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let leader_key_op = utils::create_templated_leader_key_op();

            let utxos = btc_controller.get_all_utxos(&miner_pubkey);

            let tx_id = btc_controller
                .submit_operation(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::LeaderKeyRegister(leader_key_op.clone()),
                    &mut op_signer,
                )
                .expect("Submit op should work");

            assert!(op_signer.is_disposed());

            // Don't compare against a hardcoded txid: it depends on the funding coinbase
            // txid, which differs across Bitcoin Core versions.
            let tx = utils::get_submitted_tx(&btc_controller, &tx_id);
            assert_eq!(1, tx.input.len());
            assert_eq!(
                utils::txin_at_index(&tx, &op_signer, &utxos, 0),
                tx.input[0]
            );
            let op_return = utils::txout_opreturn(&leader_key_op, &config.burnchain.magic_bytes, 0);
            assert_eq!(op_return, tx.output[0]);
        }
    }

    /// Tests related to Pre Stacks operation
    mod pre_stx_op {
        use super::*;

        #[test]
        #[ignore]
        fn test_build_pre_stx_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut pre_stx_op = utils::create_templated_pre_stx_op();
            pre_stx_op.output = keychain.get_address(false);

            let tx = btc_controller
                .build_pre_stacks_tx(StacksEpochId::Epoch31, pre_stx_op.clone(), &mut op_signer)
                .expect("Build leader key should work");

            assert!(op_signer.is_disposed());

            assert_eq!(1, tx.version);
            assert_eq!(0, tx.lock_time);
            assert_eq!(1, tx.input.len());
            assert_eq!(3, tx.output.len());

            // utxos list contains the only existing utxo
            let used_utxos = btc_controller.get_all_utxos(&miner_pubkey);
            let input_0 = utils::txin_at_index(&tx, &op_signer, &used_utxos, 0);
            assert_eq!(input_0, tx.input[0]);

            let op_return = utils::txout_opreturn(&pre_stx_op, &config.burnchain.magic_bytes, 0);
            let op_change = utils::txout_opdup_change_legacy(&mut op_signer, 24_500);
            assert_eq!(op_return, tx.output[0]);
            assert_eq!(op_change, tx.output[1]);
        }

        #[test]
        #[ignore]
        fn test_build_pre_stx_tx_fails_due_to_no_utxos() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(100); // no utxo exists

            let mut pre_stx_op = utils::create_templated_pre_stx_op();
            pre_stx_op.output = keychain.get_address(false);

            let error = btc_controller
                .build_pre_stacks_tx(StacksEpochId::Epoch31, pre_stx_op.clone(), &mut op_signer)
                .expect_err("Leader key build should fail!");

            assert!(!op_signer.is_disposed());
            assert_eq!(BurnchainControllerError::NoUTXOs, error);
        }

        #[test]
        #[ignore]
        fn test_make_operation_pre_stx_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut pre_stx_op = utils::create_templated_pre_stx_op();
            pre_stx_op.output = keychain.get_address(false);

            let utxos = btc_controller.get_all_utxos(&miner_pubkey);

            let tx = btc_controller
                .make_operation_tx(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::PreStx(pre_stx_op.clone()),
                    &mut op_signer,
                )
                .expect("Make op should work");

            assert!(op_signer.is_disposed());

            // Don't compare against a hardcoded txid: it depends on the funding coinbase
            // txid, which differs across Bitcoin Core versions.
            assert_eq!(1, tx.input.len());
            assert_eq!(
                utils::txin_at_index(&tx, &op_signer, &utxos, 0),
                tx.input[0]
            );
            let op_return = utils::txout_opreturn(&pre_stx_op, &config.burnchain.magic_bytes, 0);
            assert_eq!(op_return, tx.output[0]);
        }

        #[test]
        #[ignore]
        fn test_submit_operation_pre_stx_tx_ok() {
            if env::var("BITCOIND_TEST") != Ok("1".into()) {
                return;
            }

            let keychain = utils::create_keychain();
            let miner_pubkey = keychain.get_pub_key();
            let mut op_signer = keychain.generate_op_signer();

            let mut config = utils::create_miner_config();
            config.burnchain.local_mining_public_key = Some(miner_pubkey.to_hex());

            let mut btcd_controller = BitcoinCoreController::from_stx_config(&config);
            btcd_controller
                .start_bitcoind()
                .expect("bitcoind should be started!");

            let mut btc_controller = BitcoinRegtestController::new(config.clone(), None);
            btc_controller.bootstrap_chain(101); // now, one utxo exists

            let mut pre_stx_op = utils::create_templated_pre_stx_op();
            pre_stx_op.output = keychain.get_address(false);

            let utxos = btc_controller.get_all_utxos(&miner_pubkey);

            let tx_id = btc_controller
                .submit_operation(
                    StacksEpochId::Epoch31,
                    BlockstackOperationType::PreStx(pre_stx_op.clone()),
                    &mut op_signer,
                )
                .expect("submit op should work");

            assert!(op_signer.is_disposed());

            // Don't compare against a hardcoded txid: it depends on the funding coinbase
            // txid, which differs across Bitcoin Core versions.
            let tx = utils::get_submitted_tx(&btc_controller, &tx_id);
            assert_eq!(1, tx.input.len());
            assert_eq!(
                utils::txin_at_index(&tx, &op_signer, &utxos, 0),
                tx.input[0]
            );
            let op_return = utils::txout_opreturn(&pre_stx_op, &config.burnchain.magic_bytes, 0);
            assert_eq!(op_return, tx.output[0]);
        }
    }
}
