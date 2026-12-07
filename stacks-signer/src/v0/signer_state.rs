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

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blockstack_lib::chainstate::burn::ConsensusHashExtensions;
use blockstack_lib::util_lib::db::Error as DBError;
use libsigner::v0::messages::{
    MessageSlotID, SignerMessage, StateMachineUpdate as StateMachineUpdateMessage,
    StateMachineUpdateContent, StateMachineUpdateMinerState,
};
use libsigner::v0::signer_state::{GlobalStateEvaluator, MinerState, SignerStateMachine};
use serde::{Deserialize, Serialize};
use stacks_common::codec::Error as CodecError;
use stacks_common::types::chainstate::{ConsensusHash, StacksBlockId};
use stacks_common::util::hash::Hash160;
use stacks_common::{debug, info, warn};

use crate::chainstate::v1::{SortitionMinerStatus, SortitionsView};
use crate::chainstate::{
    ProposalEvalConfig, SignerChainstateError, SortitionData, SortitionState, SortitionStateVersion,
};
use crate::client::{ClientError, CurrentAndLastSortition, StackerDB, StacksClient};
use crate::signerdb::SignerDb;

/// This is the latest supported protocol version for this signer binary
pub static SUPPORTED_SIGNER_PROTOCOL_VERSION: u64 = 2;
/// The version at which global signer state activates
pub static GLOBAL_SIGNER_STATE_ACTIVATION_VERSION: u64 = 2;

/// The local signer state machine
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LocalStateMachine {
    /// The local state machine couldn't be instantiated
    Uninitialized,
    /// The local state machine is instantiated
    Initialized(SignerStateMachine),
    /// The local state machine has a pending update
    Pending {
        /// The pending update
        update: StateMachineUpdate,
        /// The local state machine before the pending update
        prior: SignerStateMachine,
    },
}

/// A pending update for a signer state machine
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum StateMachineUpdate {
    /// A new burn block is expected
    BurnBlock(NewBurnBlock),
}

/// Minimal struct for a new burn block
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewBurnBlock {
    /// The height of the new burn block
    pub burn_block_height: u64,
    /// The hash of the new burn block
    pub consensus_hash: ConsensusHash,
}

/// Delay before retrying a pending update after its first failed retry on a node error
const PENDING_RETRY_INITIAL_DELAY: Duration = Duration::from_secs(1);
/// Upper bound on the delay between retries of a pending update that keeps failing
const PENDING_RETRY_MAX_DELAY: Duration = Duration::from_secs(16);

/// Exponential backoff for `handle_pending_update` retries that fail on a node error, so an
/// unhealthy node doesn't block the event loop on RPC retries every pass.
///
/// A node that is merely behind is retried every pass, and so is the first retry of a failed
/// direct arrival (new burn block or startup); only repeated failures are delayed.
#[derive(Debug, Default)]
pub struct PendingRetryBackoff {
    /// Number of consecutive failed retries
    consecutive_failures: u32,
    /// The earliest time the next retry may run
    retry_at: Option<Instant>,
}

impl PendingRetryBackoff {
    /// Whether a retry may run at `now`
    pub fn is_ready(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|retry_at| now >= retry_at)
    }

    /// Record a failed retry at `now`, pushing the next retry further out
    pub fn record_failure(&mut self, now: Instant) {
        let delay = PENDING_RETRY_INITIAL_DELAY
            .saturating_mul(2u32.saturating_pow(self.consecutive_failures))
            .min(PENDING_RETRY_MAX_DELAY);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.retry_at = Some(now + delay);
    }

    /// Allow the next retry to run immediately
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

impl LocalStateMachine {
    /// Initialize a local state machine by querying the local stacks-node
    ///  and signerdb for the current sortition information.
    ///
    /// If the node cannot be queried, the machine is returned `Pending` rather than
    /// `Uninitialized`, so that `handle_pending_update` retries the initialization.
    pub fn new(
        db: &mut SignerDb,
        client: &StacksClient,
        proposal_config: &ProposalEvalConfig,
        eval: &GlobalStateEvaluator,
        active_signer_protocol_version: u64,
    ) -> Self {
        let mut instance = Self::Uninitialized;
        if let Err(e) = instance.bitcoin_block_arrival(
            db,
            client,
            proposal_config,
            None,
            eval,
            active_signer_protocol_version,
        ) {
            warn!("Signer State: Failed to initialize local state machine; will retry"; "err" => ?e);
        }
        instance
    }

    /// Convert the local state machine into update message with the specificed supported protocol version
    pub fn try_into_update_message_with_version(
        &self,
        local_supported_signer_protocol_version: u64,
    ) -> Result<StateMachineUpdateMessage, CodecError> {
        let LocalStateMachine::Initialized(state_machine) = self else {
            return Err(CodecError::SerializeError(
                "Local state machine is not ready to be serialized into an update message".into(),
            ));
        };

        let current_miner = match state_machine.current_miner.clone() {
            MinerState::ActiveMiner {
                current_miner_pkh,
                tenure_id,
                parent_tenure_id,
                parent_tenure_last_block,
                parent_tenure_last_block_height,
            } => StateMachineUpdateMinerState::ActiveMiner {
                current_miner_pkh,
                tenure_id,
                parent_tenure_id,
                parent_tenure_last_block,
                parent_tenure_last_block_height,
            },
            MinerState::NoValidMiner => StateMachineUpdateMinerState::NoValidMiner,
        };

        let active_signer_protocol_version = state_machine.active_signer_protocol_version;
        // Make sure we fall back to our local supported version in the case of the other signers being ahead of us
        // so we can still participate/inform the global state what our view point is
        let content_version = if active_signer_protocol_version
            > local_supported_signer_protocol_version
        {
            warn!(
                "Cannot create state machine update for future protocol version {active_signer_protocol_version}; falling back to supported version {local_supported_signer_protocol_version}"
            );
            local_supported_signer_protocol_version
        } else {
            active_signer_protocol_version
        };

        let content =
            StateMachineUpdateContent::new(content_version, current_miner, state_machine)?;

        StateMachineUpdateMessage::new(
            state_machine.active_signer_protocol_version,
            local_supported_signer_protocol_version,
            content,
        )
    }

    fn place_holder(version: u64) -> SignerStateMachine {
        SignerStateMachine {
            burn_block: ConsensusHash::empty(),
            burn_block_height: 0,
            current_miner: MinerState::NoValidMiner,
            active_signer_protocol_version: version,
        }
    }

    /// Return the version of the internal signer state machine
    pub fn get_version(&self) -> Option<u64> {
        match self {
            LocalStateMachine::Initialized(update)
            | LocalStateMachine::Pending { prior: update, .. } => {
                Some(update.active_signer_protocol_version)
            }
            LocalStateMachine::Uninitialized => None,
        }
    }

    /// Send the local state machine as a signer update message to stackerdb
    pub fn send_signer_update_message(
        &self,
        stackerdb: &mut StackerDB<MessageSlotID>,
        version: u64,
    ) {
        let update: Result<StateMachineUpdateMessage, _> =
            self.try_into_update_message_with_version(version);
        match update {
            Ok(update) => {
                debug!("Sending signer update message to stackerdb: {update:?}");
                if let Err(e) = stackerdb.send_message_with_retry::<SignerMessage>(update.into()) {
                    warn!("Failed to send signer update to stacker-db: {e:?}",);
                }
            }
            Err(e) => {
                warn!("Failed to convert local signer state to a signer message: {e:?}");
            }
        }
    }

    /// If this local state machine has pending updates, process them.
    ///
    /// A retry that failed on a node error is throttled by `backoff`; while it is not yet due,
    /// this returns `Ok(())` without contacting the node.
    pub fn handle_pending_update(
        &mut self,
        db: &mut SignerDb,
        client: &StacksClient,
        proposal_config: &ProposalEvalConfig,
        eval: &GlobalStateEvaluator,
        local_signer_protocol_version: u64,
        backoff: &mut PendingRetryBackoff,
    ) -> Result<(), SignerChainstateError> {
        let LocalStateMachine::Pending { update, .. } = self else {
            backoff.reset();
            return self.check_miner_inactivity(db, client, proposal_config, eval);
        };
        if !backoff.is_ready(Instant::now()) {
            return Ok(());
        }
        let result = match update.clone() {
            StateMachineUpdate::BurnBlock(expected_burn_height) => self.bitcoin_block_arrival(
                db,
                client,
                proposal_config,
                Some(expected_burn_height),
                eval,
                local_signer_protocol_version,
            ),
        };
        match result {
            Ok(()) | Err(SignerChainstateError::NodeBehindBurnBlock(_)) => backoff.reset(),
            Err(_) => backoff.record_failure(Instant::now()),
        }
        result
    }

    /// Check and update our local view of the current miner based on it's tenure's
    /// validity and the validity of the prior sortition
    pub fn check_miner_inactivity(
        &mut self,
        db: &mut SignerDb,
        client: &StacksClient,
        proposal_config: &ProposalEvalConfig,
        eval: &GlobalStateEvaluator,
    ) -> Result<(), SignerChainstateError> {
        let Self::Initialized(ref mut state_machine) = self else {
            // no inactivity if the state machine isn't initialized
            return Ok(());
        };

        let MinerState::ActiveMiner { ref tenure_id, .. } = state_machine.current_miner else {
            // no inactivity if there's no active miner
            return Ok(());
        };

        let version = SortitionStateVersion::from_protocol_version(
            state_machine.active_signer_protocol_version,
        );
        let is_timed_out = SortitionState::is_timed_out(
            &version,
            tenure_id,
            db,
            client.get_signer_address(),
            proposal_config,
            eval,
        )?;

        if !is_timed_out {
            return Ok(());
        }

        // the tenure timed out, try to see if we can use the prior tenure instead
        let CurrentAndLastSortition { last_sortition, .. } =
            client.get_current_and_last_sortition()?;
        let Some(last_sortition) = last_sortition
            .and_then(|val| SortitionData::try_from(val).ok())
            .map(|data| SortitionState::new(version, data))
        else {
            warn!("Signer State: Current miner timed out due to inactivity, but could not find a valid prior miner. Allowing current miner to continue");
            return Ok(());
        };

        let sortition_data = last_sortition.data();
        // If we already reverted to the last sortition miner, don't time it out as it means we have already timed out the current sorititon miner
        // as there is no other miner available.
        if &sortition_data.consensus_hash == tenure_id {
            warn!("Signer State: Last sortition miner has timed out, but no prior valid miner. Allowing last sortition miner to continue");
            return Ok(());
        }

        // Only revert to the prior miner if its tenure is the canonical Stacks tip's
        // tenure. A miner only continues (extends) a tenure it won, so if the canonical
        // tip is in some other tenure due to a Bitcoin reorg orphaning the prior
        // sortition's tenure, the prior miner's node has already stopped mining and
        // will never propose again.
        let stacks_tip_ch = client.get_peer_info()?.stacks_tip_consensus_hash;
        if sortition_data.consensus_hash != stacks_tip_ch {
            warn!(
                "Signer State: Current miner timed out due to inactivity, but the canonical stacks tip is not in the prior miner's tenure, so the prior miner cannot continue it. Allowing current miner to continue";
                "stacks_tip_consensus_hash" => %stacks_tip_ch,
                "prior_sortition_consensus_hash" => %sortition_data.consensus_hash,
            );
            return Ok(());
        }

        if !last_sortition.is_tenure_valid(db, client, proposal_config, eval)? {
            warn!("Signer State: Current miner timed out due to inactivity, but prior miner is not valid. Allowing current miner to continue");
            return Ok(());
        }
        let new_active_tenure_ch = &sortition_data.consensus_hash;
        let inactive_tenure_ch = tenure_id.clone();
        state_machine.current_miner = Self::make_miner_state(
            sortition_data.clone(),
            client,
            db,
            proposal_config.tenure_last_block_proposal_timeout,
        )?;
        info!(
            "Signer State: Current tenure timed out, setting the active miner to the prior tenure";
            "inactive_tenure_ch" => %inactive_tenure_ch,
            "new_active_tenure_ch" => %new_active_tenure_ch
        );

        crate::monitoring::actions::increment_signer_agreement_state_change_reason(
            crate::monitoring::SignerAgreementStateChangeReason::InactiveMiner,
        );

        Ok(())
    }

    /// Retrieves the last known block height and ID for a given parent tenure, querying
    /// both the connected stacks-node and local signer database to determine the most
    /// recent block associated with the specified `parent_tenure_id`.
    pub fn get_parent_tenure_last_block(
        client: &StacksClient,
        db: &SignerDb,
        tenure_last_block_proposal_timeout: Duration,
        parent_tenure_id: &ConsensusHash,
    ) -> Result<(u64, StacksBlockId), SignerChainstateError> {
        let stacks_node_last_block = client
            .get_tenure_tip(parent_tenure_id)
            .inspect_err(|e| {
                warn!(
                    "Signer State: Failed to fetch last block in parent tenure from stacks-node";
                    "parent_tenure_id" => %parent_tenure_id,
                    "err" => ?e,
                )
            })
            .ok()
            .map(|header| {
                (
                    header.anchored_header.height(),
                    StacksBlockId::new(parent_tenure_id, &header.anchored_header.block_hash()),
                )
            });
        let signerdb_last_block = SortitionData::get_tenure_last_block_info(
            parent_tenure_id,
            db,
            tenure_last_block_proposal_timeout,
            None,
        )?
        .map(|info| (info.block.header.chain_length, info.block.block_id()));

        let (parent_tenure_last_block_height, parent_tenure_last_block) =
            match (stacks_node_last_block, signerdb_last_block) {
                (Some(stacks_node_info), Some(signerdb_info)) => {
                    std::cmp::max_by_key(stacks_node_info, signerdb_info, |(chain_length, _)| {
                        *chain_length
                    })
                }
                (None, Some(signerdb_info)) => signerdb_info,
                (Some(stacks_node_info), None) => stacks_node_info,
                (None, None) => {
                    return Err(SignerChainstateError::NoParentTenureInfo(
                        parent_tenure_id.clone(),
                    ))
                }
            };
        Ok((parent_tenure_last_block_height, parent_tenure_last_block))
    }

    fn make_miner_state(
        sortition_to_set: SortitionData,
        client: &StacksClient,
        db: &SignerDb,
        tenure_last_block_proposal_timeout: Duration,
    ) -> Result<MinerState, SignerChainstateError> {
        let next_current_miner_pkh = sortition_to_set.miner_pkh;
        let next_parent_tenure_id = sortition_to_set.parent_tenure_id;

        let (parent_tenure_last_block_height, parent_tenure_last_block) =
            Self::get_parent_tenure_last_block(
                client,
                db,
                tenure_last_block_proposal_timeout,
                &next_parent_tenure_id,
            )?;
        let miner_state = MinerState::ActiveMiner {
            current_miner_pkh: next_current_miner_pkh,
            tenure_id: sortition_to_set.consensus_hash,
            parent_tenure_id: next_parent_tenure_id,
            parent_tenure_last_block,
            parent_tenure_last_block_height,
        };

        Ok(miner_state)
    }

    /// Handle a new stacks block arrival
    pub fn stacks_block_arrival(
        &mut self,
        ch: &ConsensusHash,
        height: u64,
        block_id: &StacksBlockId,
    ) -> Result<(), SignerChainstateError> {
        // set self to uninitialized so that if this function errors,
        //  self is left as uninitialized.
        let prior_state = std::mem::replace(self, Self::Uninitialized);
        let mut prior_state_machine = match prior_state {
            // if the local state machine was uninitialized, just initialize it
            LocalStateMachine::Initialized(signer_state_machine) => signer_state_machine,
            LocalStateMachine::Uninitialized => {
                // we don't need to update any state when we're uninitialized for new stacks block
                //  arrivals
                return Ok(());
            }
            LocalStateMachine::Pending { update, prior } => {
                // This works as long as the pending updates are only burn blocks,
                //  but if we have other kinds of pending updates, this logic will need
                //  to be changed.
                match &update {
                    StateMachineUpdate::BurnBlock(..) => {
                        *self = LocalStateMachine::Pending { update, prior };
                        return Ok(());
                    }
                }
            }
        };

        let MinerState::ActiveMiner {
            parent_tenure_id,
            parent_tenure_last_block,
            parent_tenure_last_block_height,
            ..
        } = &mut prior_state_machine.current_miner
        else {
            // if there's no valid miner, then we don't need to update any state for new stacks blocks
            *self = LocalStateMachine::Initialized(prior_state_machine);
            return Ok(());
        };

        if parent_tenure_id != ch {
            // if the new block isn't from the parent tenure, we don't need any updates
            *self = LocalStateMachine::Initialized(prior_state_machine);
            return Ok(());
        }

        if height <= *parent_tenure_last_block_height {
            // if the new block isn't higher than we already expected, we don't need any updates
            *self = LocalStateMachine::Initialized(prior_state_machine);
            return Ok(());
        }

        info!("Signer State: got a delayed parent tenure block. Updating miner parent tenure info";
            "old_parent_tenure_last_block" => %*parent_tenure_last_block,
            "old_parent_tenure_last_block_height" => *parent_tenure_last_block_height,
            "new_parent_tenure_last_block" => %*block_id,
            "new_parent_tenre_last_block_height" => height,
        );

        *parent_tenure_last_block = block_id.clone();
        *parent_tenure_last_block_height = height;
        *self = LocalStateMachine::Initialized(prior_state_machine);

        crate::monitoring::actions::increment_signer_agreement_state_change_reason(
            crate::monitoring::SignerAgreementStateChangeReason::StacksBlockArrival,
        );

        Ok(())
    }

    /// Handle a new bitcoin block arrival
    #[allow(clippy::too_many_arguments)]
    pub fn bitcoin_block_arrival(
        &mut self,
        db: &mut SignerDb,
        client: &StacksClient,
        proposal_config: &ProposalEvalConfig,
        mut expected_burn_block: Option<NewBurnBlock>,
        eval: &GlobalStateEvaluator,
        local_signer_protocol_version: u64,
    ) -> Result<(), SignerChainstateError> {
        // Take ownership of the prior state while we rebuild it. If anything below fails, we
        // must NOT be left `Uninitialized`: nothing re-runs this function for an uninitialized
        // machine until the *next* burn block event, so a transient node error (the node is
        // busy processing the very sortition we are reacting to) would silently drop this
        // signer out of the global state for a whole Bitcoin block. Instead, every error path
        // parks the machine as `Pending` so `handle_pending_update` retries on the next pass.
        let prior_state = std::mem::replace(self, Self::Uninitialized);
        let prior_state_machine = match prior_state.clone() {
            // if the local state machine was uninitialized, just initialize it
            LocalStateMachine::Uninitialized => Self::place_holder(local_signer_protocol_version),
            LocalStateMachine::Initialized(signer_state_machine) => signer_state_machine,
            LocalStateMachine::Pending { update, prior } => {
                // This works as long as the pending updates are only burn blocks,
                //  but if we have other kinds of pending updates, this logic will need
                //  to be changed.
                match update {
                    StateMachineUpdate::BurnBlock(pending_burn_block) => {
                        match expected_burn_block {
                            None => expected_burn_block = Some(pending_burn_block),
                            Some(ref expected) => {
                                if pending_burn_block.burn_block_height > expected.burn_block_height
                                {
                                    expected_burn_block = Some(pending_burn_block);
                                }
                            }
                        }
                    }
                }

                prior.clone()
            }
        };

        match Self::compute_bitcoin_block_arrival(
            db,
            client,
            proposal_config,
            expected_burn_block.as_ref(),
            eval,
            &prior_state_machine,
        ) {
            Ok(state_machine) => {
                *self = Self::Initialized(state_machine);
            }
            Err(e) => {
                // Park the machine so the next pass retries the same arrival instead of
                // waiting for another burn block. Without an expected burn block (startup),
                // retry against whatever the prior state knew; a placeholder prior (height
                // 0, empty hash) never makes the retry wait. A node that is merely behind
                // always has an expected burn block.
                let expected = expected_burn_block.unwrap_or_else(|| NewBurnBlock {
                    burn_block_height: prior_state_machine.burn_block_height,
                    consensus_hash: prior_state_machine.burn_block.clone(),
                });
                if !matches!(e, SignerChainstateError::NodeBehindBurnBlock(_)) {
                    warn!(
                        "Signer State: Failed to process bitcoin block arrival; will retry";
                        "expected_burn_block_height" => expected.burn_block_height,
                        "expected_consensus_hash" => %expected.consensus_hash,
                        "err" => ?e,
                    );
                }
                *self = Self::Pending {
                    update: StateMachineUpdate::BurnBlock(expected),
                    prior: prior_state_machine,
                };
                return Err(e);
            }
        }

        if prior_state != *self {
            crate::monitoring::actions::increment_signer_agreement_state_change_reason(
                crate::monitoring::SignerAgreementStateChangeReason::BurnBlockArrival,
            );
        }

        Ok(())
    }

    /// The fallible part of [`Self::bitcoin_block_arrival`].
    ///
    /// Returns the rebuilt state machine, or [`SignerChainstateError::NodeBehindBurnBlock`] when
    /// the node has not yet processed `expected_burn_block`.
    fn compute_bitcoin_block_arrival(
        db: &mut SignerDb,
        client: &StacksClient,
        proposal_config: &ProposalEvalConfig,
        expected_burn_block: Option<&NewBurnBlock>,
        eval: &GlobalStateEvaluator,
        prior_state_machine: &SignerStateMachine,
    ) -> Result<SignerStateMachine, SignerChainstateError> {
        let peer_info = client.get_peer_info()?;
        let next_burn_block_height = peer_info.burn_block_height;
        let next_burn_block_hash = peer_info.pox_consensus;

        if let Some(expected_burn_block) = expected_burn_block {
            // If the next height is less than the expected height, we need to wait.
            // OR if the next height is the same, but with a different hash, we need to wait.
            let node_behind_expected =
                next_burn_block_height < expected_burn_block.burn_block_height;
            let node_on_equal_fork = next_burn_block_height
                == expected_burn_block.burn_block_height
                && next_burn_block_hash != expected_burn_block.consensus_hash;
            if node_behind_expected || node_on_equal_fork {
                let err_msg = format!(
                    "Node has not processed the next burn block yet. Expected height = {}, Expected consensus hash = {}, Node height = {}, Node consensus hash = {}",
                    expected_burn_block.burn_block_height,
                    expected_burn_block.consensus_hash,
                    next_burn_block_height,
                    next_burn_block_hash,
                );
                return Err(SignerChainstateError::NodeBehindBurnBlock(err_msg));
            }
        }

        let CurrentAndLastSortition {
            current_sortition,
            last_sortition,
        } = client.get_current_and_last_sortition()?;

        let version = SortitionStateVersion::from_protocol_version(
            prior_state_machine.active_signer_protocol_version,
        );
        let cur_sortition = SortitionState::new(version.clone(), current_sortition.try_into()?);
        let is_current_valid = cur_sortition.is_tenure_valid(db, client, proposal_config, eval)?;

        let miner_state = if is_current_valid {
            Self::make_miner_state(
                cur_sortition.data().clone(),
                client,
                db,
                proposal_config.tenure_last_block_proposal_timeout,
            )?
        } else {
            let last_sortition_data = last_sortition
                .ok_or_else(|| {
                    ClientError::InvalidResponse(
                        "Fetching latest and last sortitions failed to return both sortitions"
                            .into(),
                    )
                })?
                .try_into()?;

            let last_sortition = SortitionState::new(version, last_sortition_data);
            let is_last_valid =
                last_sortition.is_tenure_valid(db, client, proposal_config, eval)?;

            if is_last_valid {
                Self::make_miner_state(
                    last_sortition.data().clone(),
                    client,
                    db,
                    proposal_config.tenure_last_block_proposal_timeout,
                )?
            } else {
                warn!("Signer State: Neither the current nor the prior sortition winner is considered a valid tenure");
                MinerState::NoValidMiner
            }
        };

        Ok(SignerStateMachine {
            burn_block: next_burn_block_hash,
            burn_block_height: next_burn_block_height,
            current_miner: miner_state,
            active_signer_protocol_version: prior_state_machine.active_signer_protocol_version,
        })
    }

    /// Check if our parent tenure last block does not match the node and has timed out.
    /// If so, update our local view to match the stacks-node's view
    fn update_parent_tenure_last_block(
        &mut self,
        stacks_client: &StacksClient,
        signerdb: &mut SignerDb,
        local_supported_signer_protocol_version: u64,
        tenure_last_block_proposal_timeout: Duration,
    ) -> bool {
        let Ok(local_update) =
            self.try_into_update_message_with_version(local_supported_signer_protocol_version)
        else {
            // No local state machine to update
            return false;
        };

        let StateMachineUpdateMinerState::ActiveMiner {
            current_miner_pkh,
            tenure_id,
            parent_tenure_id,
            parent_tenure_last_block,
            ..
        } = local_update.content.current_miner()
        else {
            // No active miner; nothing to update
            return false;
        };
        let Ok((new_parent_tenure_last_block_height, new_parent_tenure_last_block)) =
            Self::get_parent_tenure_last_block(
                stacks_client,
                signerdb,
                tenure_last_block_proposal_timeout,
                parent_tenure_id,
            )
        else {
            // Could not get parent tenure last block; do nothing.
            return false;
        };

        if &new_parent_tenure_last_block == parent_tenure_last_block {
            // No change
            return false;
        }
        // We have either timed out our local view of the parent tenure last block, or the node has a new block we didn't know about
        let (burn_block, burn_block_height) = local_update.content.burn_block_view();
        *self = Self::Initialized(SignerStateMachine {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: StateMachineUpdateMinerState::ActiveMiner {
                current_miner_pkh: current_miner_pkh.clone(),
                tenure_id: tenure_id.clone(),
                parent_tenure_id: parent_tenure_id.clone(),
                parent_tenure_last_block: new_parent_tenure_last_block,
                parent_tenure_last_block_height: new_parent_tenure_last_block_height,
            }
            .into(),
            active_signer_protocol_version: local_update.active_signer_protocol_version,
        });
        true
    }

    fn update_protocol_version(
        &mut self,
        stacks_client: &StacksClient,
        eval: &mut GlobalStateEvaluator,
        local_supported_signer_protocol_version: u64,
    ) {
        // Before we ever access eval...we should make sure to include our own local state machine update message in the evaluation
        let Ok(local_update) =
            self.try_into_update_message_with_version(local_supported_signer_protocol_version)
        else {
            return;
        };

        let old_protocol_version = local_update.active_signer_protocol_version;
        eval.insert_update(
            stacks_client.get_signer_address().clone(),
            local_update.clone(),
        );
        // Check if we should update our active protocol version
        let active_signer_protocol_version = eval
            .determine_latest_supported_signer_protocol_version()
            .unwrap_or(old_protocol_version);

        if active_signer_protocol_version != old_protocol_version {
            info!("Signer State: Updating active signer protocol version from {old_protocol_version} to {active_signer_protocol_version}");
            crate::monitoring::actions::increment_signer_agreement_state_change_reason(
                crate::monitoring::SignerAgreementStateChangeReason::ProtocolUpgrade,
            );
            let (burn_block, burn_block_height) = local_update.content.burn_block_view();
            let current_miner = local_update.content.current_miner();

            *self = Self::Initialized(SignerStateMachine {
                burn_block: burn_block.clone(),
                burn_block_height,
                current_miner: current_miner.clone().into(),
                active_signer_protocol_version,
            });
        }
    }

    // To avoid spamming the node with capitulate checks:
    // check if we have recently checked capitulation or signed a globally accepted block
    fn is_capitulation_check_ready(
        &mut self,
        signerdb: &mut SignerDb,
        local_supported_signer_protocol_version: u64,
        capitulate_miner_view_timeout: Duration,
        last_capitulate_miner_view: &mut SystemTime,
    ) -> bool {
        if last_capitulate_miner_view
            .elapsed()
            .map(|elapsed| elapsed < capitulate_miner_view_timeout)
            .unwrap_or_default()
        {
            // We already recently checked if we should capitulate. Don't bother checking globally accepted blocks
            return false;
        }

        let Ok(local_update) =
            self.try_into_update_message_with_version(local_supported_signer_protocol_version)
        else {
            return false;
        };

        let now = SystemTime::now();
        let current_miner = local_update.content.current_miner();
        let last_approved_block_time = match current_miner {
            StateMachineUpdateMinerState::ActiveMiner { tenure_id, .. } => {
                signerdb
                    .get_last_globally_accepted_approved_time(tenure_id)
                    .inspect_err(|e| {
                        warn!("Error retrieving last globally accepted block approved by this signer: {e}");
                    })
                    .unwrap_or(None)
            }
            _ => None,
        };

        // Fallback to UNIX_EPOCH if no approved block time exists
        let last_approved_block_time = last_approved_block_time.unwrap_or(UNIX_EPOCH);

        let time_since_last_approved = now
            .duration_since(last_approved_block_time)
            .unwrap_or_default();

        time_since_last_approved >= capitulate_miner_view_timeout
    }

    /// Updates the local state machine's viewpoint as necessary based on the global state
    #[allow(clippy::too_many_arguments)]
    pub fn capitulate_viewpoint(
        &mut self,
        stacks_client: &StacksClient,
        signerdb: &mut SignerDb,
        eval: &mut GlobalStateEvaluator,
        local_supported_signer_protocol_version: u64,
        sortition_state: &mut Option<SortitionsView>,
        capitulate_miner_view_timeout: Duration,
        tenure_last_block_proposal_timeout: Duration,
        last_capitulate_miner_view: &mut SystemTime,
    ) {
        // We should do this without waiting for capitulation checks, as protocol version updates are orthogonal to capitulation
        self.update_protocol_version(stacks_client, eval, local_supported_signer_protocol_version);

        if !self.is_capitulation_check_ready(
            signerdb,
            local_supported_signer_protocol_version,
            capitulate_miner_view_timeout,
            last_capitulate_miner_view,
        ) {
            return;
        }
        *last_capitulate_miner_view = SystemTime::now();
        // First, update our parent tenure last block if needed. We may have timed out our view of it.
        // This is a bit of an expensive call (due to call for node tip) so we don't want to do it if
        // the node is advancing with our participation.
        self.update_parent_tenure_last_block(
            stacks_client,
            signerdb,
            local_supported_signer_protocol_version,
            tenure_last_block_proposal_timeout,
        );
        let Ok(local_update) =
            self.try_into_update_message_with_version(local_supported_signer_protocol_version)
        else {
            return;
        };

        // Is there a miner view to which we should capitulate?
        let Some(new_miner) = self.capitulate_miner_view(
            stacks_client,
            eval,
            signerdb,
            &local_update,
            tenure_last_block_proposal_timeout,
        ) else {
            return;
        };

        let (burn_block, burn_block_height) = local_update.content.burn_block_view();
        let current_miner = local_update.content.current_miner();

        if current_miner != &new_miner {
            info!("Signer State: Capitulating local state machine's current miner viewpoint";
                "current_miner" => ?current_miner,
                "new_miner" => ?new_miner,
                "burn_block" => %burn_block,
                "burn_block_height" => burn_block_height,
            );
            crate::monitoring::actions::increment_signer_agreement_state_change_reason(
                crate::monitoring::SignerAgreementStateChangeReason::MinerViewUpdate,
            );
            Self::monitor_miner_parent_tenure_update(current_miner, &new_miner);

            *self = Self::Initialized(SignerStateMachine {
                burn_block: burn_block.clone(),
                burn_block_height,
                current_miner: new_miner.clone().into(),
                active_signer_protocol_version: local_update.active_signer_protocol_version,
            });

            match new_miner {
                StateMachineUpdateMinerState::ActiveMiner {
                    current_miner_pkh, ..
                } => {
                    if let Some(sortition_state) = sortition_state {
                        // if there is a mismatch between the new_miner ad the current sortition view, mark the current miner as invalid
                        if current_miner_pkh != sortition_state.cur_sortition.data.miner_pkh {
                            sortition_state.cur_sortition.miner_status =
                                SortitionMinerStatus::InvalidatedBeforeFirstBlock
                        }
                    }
                }
                StateMachineUpdateMinerState::NoValidMiner => (),
            }
        }
    }

    /// The sortitions whose tenure a signer may capitulate to: the current sortition, and the
    /// last sortition while the canonical Stacks tip is still in its tenure.
    fn get_capitulation_sortitions(
        client: &StacksClient,
    ) -> Result<Vec<SortitionData>, SignerChainstateError> {
        let CurrentAndLastSortition {
            current_sortition,
            last_sortition,
        } = client.get_current_and_last_sortition()?;
        let stacks_tip_ch = client.get_peer_info()?.stacks_tip_consensus_hash;
        let mut sortitions = vec![SortitionData::try_from(current_sortition)?];
        if let Some(last_sortition) = last_sortition
            .and_then(|val| SortitionData::try_from(val).ok())
            .filter(|data| data.consensus_hash == stacks_tip_ch)
        {
            sortitions.push(last_sortition);
        }
        Ok(sortitions)
    }

    /// Determines whether a signer with the `local_address` and `local_update` should capitulate
    /// its current miner view to a new state. This is not necessarily the same as the current global
    /// view of the miner as it is up to signers to capitulate before this becomes the finalized view.
    pub fn capitulate_miner_view(
        &mut self,
        stacks_client: &StacksClient,
        eval: &mut GlobalStateEvaluator,
        signerdb: &mut SignerDb,
        local_update: &StateMachineUpdateMessage,
        tenure_last_block_proposal_timeout: Duration,
    ) -> Option<StateMachineUpdateMinerState> {
        // First always make sure we consider our own viewpoint
        eval.insert_update(
            stacks_client.get_signer_address().clone(),
            local_update.clone(),
        );

        // Determine the current burn block from the local update
        let (current_burn_block, current_burn_block_height) =
            local_update.content.burn_block_view();

        // Determine the global burn view
        let (global_burn_block, global_burn_block_height) = eval.determine_global_burn_view()?;
        if current_burn_block != global_burn_block {
            debug!(
                "Signer State: Burn block mismatch. Cannot capitulate.";
                "current_burn_block" => %current_burn_block,
                "current_burn_block_height" => current_burn_block_height,
                "global_burn_block" => %global_burn_block,
                "global_burn_block_height" => global_burn_block_height,
            );
            // We don't have the majority's burn block yet...will have to wait
            crate::monitoring::actions::increment_signer_agreement_state_conflict(
                crate::monitoring::SignerAgreementStateConflict::BurnBlockDelay,
            );
            return None;
        }

        let capitulation_sortitions = match Self::get_capitulation_sortitions(stacks_client) {
            Ok(sortitions) => sortitions,
            Err(e) => {
                warn!("Signer State: Failed to fetch sortitions. Cannot capitulate."; "err" => ?e);
                return None;
            }
        };

        let mut miners = HashMap::new();
        let mut potential_matches = HashSet::new();

        for (address, update) in &eval.address_updates {
            let Some(weight) = eval.address_weights.get(address) else {
                continue;
            };
            let burn_block = update.content.burn_block_view().0;
            if burn_block != global_burn_block {
                continue;
            }
            let miner_state = update.content.current_miner();
            let StateMachineUpdateMinerState::ActiveMiner {
                current_miner_pkh,
                tenure_id,
                parent_tenure_last_block_height,
                parent_tenure_id,
                ..
            } = miner_state
            else {
                // Only consider potential active miners
                continue;
            };

            let entry = miners.entry(miner_state).or_insert(0);
            *entry += weight;
            if !eval.reached_disagreement(*entry) {
                // We don't even see a blocking minority threshold. Ignore.
                continue;
            }

            let nmb_blocks = signerdb
                .get_globally_accepted_block_count_in_tenure(tenure_id)
                .unwrap_or(0);
            if nmb_blocks == 0 && !eval.reached_agreement(*entry) {
                continue;
            }

            // Only capitulate to the current sortition, or to the last sortition while the
            // canonical tip is in its tenure, as our node describes them.
            if !capitulation_sortitions.iter().any(|sortition| {
                &sortition.consensus_hash == tenure_id
                    && &sortition.miner_pkh == current_miner_pkh
                    && &sortition.parent_tenure_id == parent_tenure_id
            }) {
                debug!(
                    "Signer State: A threshold number of signers have an active miner view of a tenure that cannot be extended. Ignoring.";
                    "tenure_id" => %tenure_id,
                );
                continue;
            }

            match signerdb.get_burn_block_by_ch(tenure_id) {
                Ok(block) => {
                    // Don't query the node or signer db every time if we don't have to...
                    let potential_match = (block.block_height, miner_state);
                    if potential_matches.contains(&potential_match) {
                        continue;
                    };
                    let Ok((local_parent_tenure_last_block_height, _)) =
                        Self::get_parent_tenure_last_block(
                            stacks_client,
                            signerdb,
                            tenure_last_block_proposal_timeout,
                            parent_tenure_id,
                        )
                        .inspect_err(|e| {
                            warn!(
                                "Signer State: Failed to fetch last block in parent tenure";
                                "parent_tenure_id" => %parent_tenure_id,
                                "err" => ?e,
                            )
                        })
                    else {
                        continue;
                    };
                    if local_parent_tenure_last_block_height < *parent_tenure_last_block_height {
                        // We haven't processed this stacks block yet.
                        debug!(
                            "Signer State: A threshold number of signers have a longer active miner parent tenure view. Signer may have an oudated view.";
                            "parent_tenure_id" => %parent_tenure_id,
                            "local_parent_tenure_last_block_height" => local_parent_tenure_last_block_height,
                            "parent_tenure_last_block_height" => parent_tenure_last_block_height,
                        );
                        continue;
                    }
                    potential_matches.insert(potential_match);
                }
                Err(DBError::NotFoundError) => {
                    // We haven't processed this burn block yet.
                    debug!(
                        "Signer State: A threshold number of signers have an active miner tenure id that we have not seen yet. Signer may have an outdated view.";
                        "tenure_id" => %tenure_id,
                    );
                }
                Err(e) => {
                    warn!("Signer State: Error retrieving burn block for consensus_hash {tenure_id} from signerdb: {e}");
                }
            }
        }

        // Rank the candidate views deterministically. `potential_matches` is a HashSet, so
        // sorting on the burn block height alone left ties (two blocking-minority views of the
        // same tenure that disagree on the parent tenure's last block) in random iteration
        // order: each capitulation check could flip between them, and every flip broadcasts a
        // fresh state update. Prefer, in order: the highest burn block, the tallest parent-tenure
        // last block, the heaviest view, and finally the view's contents so that every signer
        // ranks an identical candidate set identically.
        let mut potential_matches: Vec<_> = potential_matches.into_iter().collect();
        potential_matches.sort_by_key(|(block_height, miner)| {
            let weight = miners.get(miner).copied().unwrap_or(0);
            match miner {
                StateMachineUpdateMinerState::ActiveMiner {
                    current_miner_pkh,
                    tenure_id,
                    parent_tenure_id,
                    parent_tenure_last_block,
                    parent_tenure_last_block_height,
                } => (
                    *block_height,
                    *parent_tenure_last_block_height,
                    weight,
                    tenure_id.clone(),
                    parent_tenure_id.clone(),
                    parent_tenure_last_block.clone(),
                    current_miner_pkh.clone(),
                ),
                // Never actually reached: only active miners become potential matches.
                StateMachineUpdateMinerState::NoValidMiner => (
                    *block_height,
                    0,
                    weight,
                    ConsensusHash::empty(),
                    ConsensusHash::empty(),
                    StacksBlockId([0; 32]),
                    Hash160([0; 20]),
                ),
            }
        });

        let new_miner = potential_matches.last().map(|(_, miner)| (*miner).clone());
        if new_miner.is_none() {
            crate::monitoring::actions::increment_signer_agreement_state_conflict(
                crate::monitoring::SignerAgreementStateConflict::MinerView,
            );
        }
        new_miner
    }

    #[allow(unused_variables)]
    fn monitor_miner_parent_tenure_update(
        current_miner: &StateMachineUpdateMinerState,
        new_miner: &StateMachineUpdateMinerState,
    ) {
        #[cfg(feature = "monitoring_prom")]
        if let (
            StateMachineUpdateMinerState::ActiveMiner {
                parent_tenure_id: current_parent_tenure,
                ..
            },
            StateMachineUpdateMinerState::ActiveMiner {
                parent_tenure_id: new_parent_tenure,
                ..
            },
        ) = (&current_miner, &new_miner)
        {
            if current_parent_tenure != new_parent_tenure {
                crate::monitoring::actions::increment_signer_agreement_state_change_reason(
                    crate::monitoring::SignerAgreementStateChangeReason::MinerParentTenureUpdate,
                );
            }
        }
    }
}
