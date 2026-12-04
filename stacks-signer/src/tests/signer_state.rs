// Copyright (C) 2020-2025 Stacks Open Internet Foundation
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
use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use blockstack_lib::chainstate::nakamoto::NakamotoBlockHeader;
use blockstack_lib::chainstate::stacks::db::StacksBlockHeaderTypes;
use blockstack_lib::net::api::get_tenure_tip_meta::BlockHeaderWithMetadata;
use blockstack_lib::net::api::get_tenures_fork_info::TenureForkingInfo;
use blockstack_lib::net::api::getsortition::SortitionInfo;
use clarity::types::chainstate::{
    BurnchainHeaderHash, ConsensusHash, SortitionId, StacksAddress, StacksBlockId,
    StacksPrivateKey, StacksPublicKey, TrieHash,
};
use clarity::util::get_epoch_time_secs;
use clarity::util::hash::{Hash160, Sha512Trunc256Sum};
use clarity::util::secp256k1::MessageSignature;
use libsigner::v0::messages::{
    StateMachineUpdate as StateMachineUpdateMessage, StateMachineUpdateContent,
    StateMachineUpdateMinerState,
};
use libsigner::v0::signer_state::{GlobalStateEvaluator, MinerState, SignerStateMachine};
use stacks_common::bitvec::BitVec;
use stacks_common::function_name;

use crate::chainstate::{ProposalEvalConfig, SignerChainstateError, SortitionData};
use crate::client::tests::{
    build_get_peer_info_response, build_get_tenure_tip_response, mock_server_from_config,
    write_response, write_routed_responses_nonblocking, MockServerClient,
};
use crate::client::StacksClient;
use crate::config::GlobalConfig;
use crate::signerdb::tests::{create_block_override, tmp_db_path};
use crate::signerdb::SignerDb;
use crate::v0::signer_state::{
    LocalStateMachine, NewBurnBlock, PendingRetryBackoff, StateMachineUpdate,
};

mod delayed_burn_block_events;

/// A winning sortition as the node reports it for `view`'s tenure
fn sortition_info(view: &StateMachineUpdateMinerState) -> SortitionInfo {
    let StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh,
        tenure_id,
        parent_tenure_id,
        ..
    } = view
    else {
        panic!("Expected an active miner view");
    };
    SortitionInfo {
        canonical: Some(true),
        burn_block_hash: BurnchainHeaderHash([0; 32]),
        burn_block_height: 0,
        burn_header_timestamp: 0,
        sortition_id: SortitionId([0; 32]),
        parent_sortition_id: SortitionId([0; 32]),
        consensus_hash: tenure_id.clone(),
        was_sortition: true,
        miner_pk_hash160: Some(current_miner_pkh.clone()),
        last_sortition_ch: Some(ConsensusHash([0xee; 20])),
        committed_block_hash: None,
        vrf_seed: None,
        stacks_parent_ch: Some(parent_tenure_id.clone()),
    }
}

/// Serve the node RPCs `capitulate_miner_view` makes: `current` and `last` as the node's current
/// and last sortitions, a canonical stacks tip in `stacks_tip_ch`, and `tenure_tip` as every
/// tenure's tip. Stop the server by setting the returned flag.
fn serve_capitulation_rpcs(
    server: TcpListener,
    current: &StateMachineUpdateMinerState,
    last: &StateMachineUpdateMinerState,
    stacks_tip_ch: &ConsensusHash,
    tenure_tip: String,
) -> (Arc<AtomicBool>, JoinHandle<()>) {
    let sortitions =
        serde_json::to_string(&[sortition_info(current), sortition_info(last)]).unwrap();
    let (_, mut peer_info) = build_get_peer_info_response(None, None);
    peer_info.stacks_tip_consensus_hash = stacks_tip_ch.clone();
    let peer_info = serde_json::to_string(&peer_info).unwrap();
    let routes = vec![
        (
            "/v3/sortitions/latest_and_last",
            format!("HTTP/1.1 200 OK\n\n{sortitions}"),
        ),
        ("/v2/info", format!("HTTP/1.1 200 OK\n\n{peer_info}")),
        ("/v3/tenures/tip_metadata/", tenure_tip),
    ];
    let exit = Arc::new(AtomicBool::new(false));
    let exit_clone = exit.clone();
    let handle = std::thread::spawn(move || {
        write_routed_responses_nonblocking(&server, &routes, exit_clone)
    });
    (exit, handle)
}

#[test]
fn check_capitulate_miner_view() {
    let MockServerClient { server, client, .. } = MockServerClient::new();

    let mut address_weights = HashMap::new();
    address_weights.insert(client.get_signer_address().clone(), 10);
    for _ in 1..10 {
        let stacks_address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
        address_weights.insert(stacks_address, 10);
    }

    let active_signer_protocol_version = 0;
    let local_supported_signer_protocol_version = 0;
    let burn_block = ConsensusHash([0x55; 20]);
    let parent_tenure_id = ConsensusHash([0x22; 20]);
    let parent_tenure_last_block = StacksBlockId([0x33; 32]);
    let parent_tenure_last_block_height = 1;

    let old_miner_tenure_id = ConsensusHash([0x01; 20]);
    let new_miner_tenure_id = ConsensusHash([0x00; 20]);

    let burn_block_height = 100;

    let old_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0xab; 20]),
        tenure_id: old_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_last_block.clone(),
        parent_tenure_last_block_height,
    };
    // Make sure the old update still has the newer burn block height
    let old_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block,
            burn_block_height,
            current_miner: old_miner.clone(),
        },
    )
    .unwrap();

    let mut address_updates = HashMap::new();
    for address in address_weights.keys() {
        address_updates.insert(address.clone(), old_update.clone());
    }
    let mut global_eval = GlobalStateEvaluator::new(address_updates, address_weights);

    let addresses: Vec<_> = global_eval.address_weights.keys().cloned().collect();
    // Let's say we are the very first signer in the list
    let local_address = addresses[0].clone();
    let local_update = global_eval
        .address_updates
        .get(&local_address)
        .unwrap()
        .clone();
    let StateMachineUpdateMessage {
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        content:
            StateMachineUpdateContent::V0 {
                burn_block,
                burn_block_height,
                ..
            },
        ..
    } = local_update.clone()
    else {
        panic!("Unexpected state machine update message version");
    };
    // Let's create a new miner view
    let new_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x00; 20]),
        tenure_id: new_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_last_block.clone(),
        parent_tenure_last_block_height,
    };
    let new_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: new_miner.clone(),
        },
    )
    .unwrap();

    // Update the database to have both the burn blocks corresponding to the tenure ids
    // and both tenures have a locally accepted block
    let db_path = tmp_db_path();
    let mut db = SignerDb::new(db_path).expect("Failed to create signer db");
    // Make sure both burn block corresponding to the tenure id's exist in our DB.
    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &old_miner_tenure_id,
        burn_block_height.saturating_sub(1),
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();
    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &new_miner_tenure_id,
        burn_block_height,
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();
    let (mut block_info_1, _block_proposal) = create_block_override(|b| {
        b.block.header.consensus_hash = old_miner_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0x02; 65]);
        b.block.header.chain_length = 1;
        b.burn_height = burn_block_height.saturating_sub(1);
    });
    db.insert_block(&block_info_1).unwrap();

    let (mut block_info_2, _block_proposal) = create_block_override(|b| {
        b.block.header.consensus_hash = new_miner_tenure_id;
        b.block.header.miner_signature = MessageSignature([0x01; 65]);
        b.block.header.chain_length = 1;
        b.burn_height = burn_block_height;
    });
    db.insert_block(&block_info_2).unwrap();

    let signer_state_machine = SignerStateMachine {
        burn_block,
        burn_block_height,
        current_miner: new_miner.clone().into(),
        active_signer_protocol_version,
    };

    let mut local_state_machine = LocalStateMachine::Initialized(signer_state_machine.clone());

    // Let's update 40 percent of other signers to some new miner key.
    // Exclude the client's signer address so that `capitulate_miner_view`'s
    // re-insertion of `local_update` (old_update) for the local address is
    // always a no-op, keeping the split at exactly 4 new / 6 old regardless
    // of HashMap iteration order.
    let client_address = client.get_signer_address().clone();
    for address in addresses
        .into_iter()
        .filter(|a| *a != client_address)
        .take(4)
    {
        global_eval.insert_update(address, new_update.clone());
    }
    let anchored_header = StacksBlockHeaderTypes::Nakamoto(NakamotoBlockHeader {
        version: 1,
        chain_length: parent_tenure_last_block_height,
        burn_spent: 0,
        consensus_hash: parent_tenure_id.clone(),
        parent_block_id: parent_tenure_last_block,
        tx_merkle_root: Sha512Trunc256Sum([0u8; 32]),
        state_index_root: TrieHash([0u8; 32]),
        timestamp: 0,
        miner_signature: MessageSignature([0u8; 65]),
        signer_signature: vec![],
        pox_treatment: BitVec::ones(1).unwrap(),
        problematic_txs: vec![],
    });

    let expected_result = BlockHeaderWithMetadata {
        anchored_header,
        burn_view: Some(parent_tenure_id.clone()),
    };

    let to_send = build_get_tenure_tip_response(&expected_result);
    // The node's current sortition is the new miner's, and its tip is still in the old miner's
    let (exit, server_thread) = serve_capitulation_rpcs(
        server,
        &new_miner,
        &old_miner,
        &old_miner_tenure_id,
        to_send,
    );

    // Miner view should be None as we can't find consensus on a single miner
    assert!(
        local_state_machine
            .capitulate_miner_view(
                &client,
                &mut global_eval,
                &mut db,
                &new_update,
                Duration::from_secs(u64::MAX)
            )
            .is_none(),
        "Evaluator should have told me to capitulate to the old miner"
    );

    let h = std::thread::spawn(move || {
        // Mark the old miner's block as globally accepted
        block_info_1.mark_globally_accepted().unwrap();
        db.insert_block(&block_info_1).unwrap();

        // Miner view should stay as the old miner as it has a globally accepted block and 60% consider it valid.
        assert_eq!(
            local_state_machine
                .capitulate_miner_view(
                    &client,
                    &mut global_eval,
                    &mut db,
                    &new_update,
                    Duration::from_secs(u64::MAX)
                )
                .unwrap(),
            old_miner,
            "Evaluator should have told me to capitulate to the old miner"
        );

        // Now that we have a globally approved block for the new miner
        block_info_2.mark_globally_accepted().unwrap();
        db.insert_block(&block_info_2).unwrap();

        assert_eq!(
            local_state_machine
                .capitulate_miner_view(
                    &client,
                    &mut global_eval,
                    &mut db,
                    &new_update,
                    Duration::from_secs(u64::MAX)
                )
                .unwrap(),
            new_miner,
            "Evaluator should have told me to capitulate to the new miner"
        );
    });

    h.join().unwrap();
    exit.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

// This test demonstrates the scenario where:
// 1. Local signer has timed out a parent tenure block (dropped from height 36 to 35)
// 2. 80% of other signers still see the higher parent tenure block (still at height 36)
// 3. The local signer queries whether to capitulate and receives the node's view of the parent tenure tip
// 4. The local signer capitulates to the higher parent tenure block even though it has locally determined that block is invalid/timed out
#[test]
fn check_capitulate_with_local_timeout() {
    let MockServerClient { server, client, .. } = MockServerClient::new();

    let mut address_weights = HashMap::new();
    address_weights.insert(client.get_signer_address().clone(), 10);

    // Create 9 other signers (10 total)
    let mut other_addresses = Vec::new();
    for _ in 1..10 {
        let stacks_address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
        address_weights.insert(stacks_address.clone(), 10);
        other_addresses.push(stacks_address);
    }

    let active_signer_protocol_version = 0;
    let local_supported_signer_protocol_version = 0;
    let burn_block = ConsensusHash([0x55; 20]);
    let burn_block_height = 100;

    // Setup parent tenure that will have the timeout issue
    let parent_tenure_id = ConsensusHash([0x22; 20]);
    let timed_out_block_id = StacksBlockId([0x99; 32]);
    let timed_out_block_height = 36;
    let local_view_block_id = StacksBlockId([0x88; 32]);
    let local_view_height = 35; // After timeout, local signer sees height 35

    // Setup two different current miner tenure views
    let local_miner_tenure_id = ConsensusHash([0xaa; 20]);
    let other_signers_tenure_id = ConsensusHash([0xbb; 20]);

    // Local signer's view: parent tenure is at height 35 (after timing out block at 36)
    let local_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x11; 20]),
        tenure_id: local_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: local_view_block_id.clone(),
        parent_tenure_last_block_height: local_view_height,
    };

    let local_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: local_miner.clone(),
        },
    )
    .unwrap();

    // Other signers' view: parent tenure is at height 36 (not timed out for them)
    let other_signers_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x22; 20]),
        tenure_id: other_signers_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: timed_out_block_id.clone(),
        parent_tenure_last_block_height: timed_out_block_height,
    };

    let other_signers_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: other_signers_miner.clone(),
        },
    )
    .unwrap();

    // Setup database
    let db_path = tmp_db_path();
    let mut db = SignerDb::new(db_path).expect("Failed to create signer db");

    // Insert parent tenure burn block
    db.insert_burn_block(
        &BurnchainHeaderHash([0x10; 32]),
        &parent_tenure_id,
        burn_block_height.saturating_sub(2),
        &SystemTime::now(),
        &BurnchainHeaderHash([0x11; 32]),
    )
    .unwrap();

    // Insert local miner tenure burn block
    db.insert_burn_block(
        &BurnchainHeaderHash([0x20; 32]),
        &local_miner_tenure_id,
        burn_block_height,
        &SystemTime::now(),
        &BurnchainHeaderHash([0x21; 32]),
    )
    .unwrap();

    // Insert other signers' miner tenure burn block
    db.insert_burn_block(
        &BurnchainHeaderHash([0x30; 32]),
        &other_signers_tenure_id,
        burn_block_height,
        &SystemTime::now(),
        &BurnchainHeaderHash([0x31; 32]),
    )
    .unwrap();

    // Create the block at height 36 that will be timed out locally
    let (mut timed_out_block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = parent_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0x99; 65]);
        b.block.header.chain_length = timed_out_block_height;
        b.burn_height = burn_block_height.saturating_sub(2);
    });

    // Mark this block as signed very long ago so it times out
    timed_out_block_info.signed_self = Some(0); // Epoch 0 = very old
    db.insert_block(&timed_out_block_info).unwrap();

    // Create a block for the local miner's tenure
    let (local_tenure_block, _) = create_block_override(|b| {
        b.block.header.consensus_hash = local_miner_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0xaa; 65]);
        b.block.header.chain_length = 50;
        b.burn_height = burn_block_height;
    });
    db.insert_block(&local_tenure_block).unwrap();

    // Create a block for the other signers' tenure and mark it globally accepted
    let (mut other_tenure_block, _) = create_block_override(|b| {
        b.block.header.consensus_hash = other_signers_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0xbb; 65]);
        b.block.header.chain_length = 50;
        b.burn_height = burn_block_height;
    });
    other_tenure_block.mark_globally_accepted().unwrap();
    db.insert_block(&other_tenure_block).unwrap();

    // Setup global evaluator with 8 out of 10 signers (80%) on the non-timed-out view
    let mut address_updates = HashMap::new();
    address_updates.insert(client.get_signer_address().clone(), local_update.clone());

    // 8 other signers see the higher parent tenure block
    for address in other_addresses.iter().take(8) {
        address_updates.insert(address.clone(), other_signers_update.clone());
    }

    // 1 other signer has same view as local signer
    if let Some(address) = other_addresses.get(8) {
        address_updates.insert(address.clone(), local_update.clone());
    }

    let mut global_eval = GlobalStateEvaluator::new(address_updates, address_weights);

    let signer_state_machine = SignerStateMachine {
        burn_block: burn_block.clone(),
        burn_block_height,
        current_miner: local_miner.clone().into(),
        active_signer_protocol_version,
    };

    let mut local_state_machine = LocalStateMachine::Initialized(signer_state_machine);
    let other_signers_miner_view = other_signers_miner.clone();

    let h = std::thread::spawn(move || {
        // Call capitulate_miner_view with a short timeout (10 seconds)
        // This means the block signed at epoch 0 is definitely timed out
        let result = local_state_machine.capitulate_miner_view(
            &client,
            &mut global_eval,
            &mut db,
            &local_update,
            Duration::from_secs(10), // Short timeout
        );

        // The function will return Some(other_signers_miner) because:
        // 1. get_parent_tenure_last_block queries signerdb, which returns None (timed out)
        // 2. Falls back to node's view, which returns height 36
        // 3. Check: if 36 < 36 -> false, so doesn't skip
        // 4. Capitulates to the view with height 36
        println!("Capitulation result: {result:?}");
        assert_eq!(
            result,
            Some(other_signers_miner),
            "Local signer should have capitulated to other signers' miner view"
        );
    });

    // Mock the node's response for get_tenure_tip
    // The node still sees the block at height 36 (it hasn't timed out from the node's perspective)
    let node_parent_header = StacksBlockHeaderTypes::Nakamoto(NakamotoBlockHeader {
        version: 1,
        chain_length: timed_out_block_height, // Node still sees height 36
        burn_spent: 0,
        consensus_hash: parent_tenure_id.clone(),
        parent_block_id: StacksBlockId([0x77; 32]),
        tx_merkle_root: Sha512Trunc256Sum([0u8; 32]),
        state_index_root: TrieHash([0u8; 32]),
        timestamp: 0,
        miner_signature: MessageSignature([0u8; 65]),
        signer_signature: vec![],
        pox_treatment: BitVec::ones(1).unwrap(),
        problematic_txs: vec![],
    });

    let node_response = BlockHeaderWithMetadata {
        anchored_header: node_parent_header,
        burn_view: Some(parent_tenure_id),
    };

    let to_send = build_get_tenure_tip_response(&node_response);
    let (exit, server_thread) = serve_capitulation_rpcs(
        server,
        &other_signers_miner_view,
        &local_miner,
        &local_miner_tenure_id,
        to_send,
    );

    h.join().unwrap();
    exit.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

// This test demonstrates the scenario where:
// 1. 3 signers see parent_tenure_last_block at height N
// 2. 3 other signers see parent_tenure_last_block at height N+1 (including local signer)
// 3. The stacks node's view is at height N+1 (matching the local signer's view)
// 4. Neither view reaches 70% supermajority (50/50 split)
// 5. The local signer queries whether to capitulate
// 6. Since the node agrees with the local signer's view at N+1, and both miner views have
//    globally accepted blocks, no capitulation is needed (local view matches node)
#[test]
fn check_capitulate_split_view_node_at_lower_height() {
    let MockServerClient { server, client, .. } = MockServerClient::new();

    let active_signer_protocol_version = 0;
    let local_supported_signer_protocol_version = 0;
    let burn_block = ConsensusHash([0x55; 20]);
    let burn_block_height = 100;

    let parent_tenure_id = ConsensusHash([0x22; 20]);
    let parent_tenure_block_n = StacksBlockId([0x33; 32]);
    let parent_tenure_block_n_plus_one = StacksBlockId([0x34; 32]);
    let parent_tenure_height_n = 10;
    let parent_tenure_height_n_plus_one = 11;

    let local_miner_tenure_id = ConsensusHash([0xaa; 20]);
    let other_miner_tenure_id = ConsensusHash([0xbb; 20]);

    // Local signer sees N+1
    let local_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x11; 20]),
        tenure_id: local_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_block_n_plus_one.clone(),
        parent_tenure_last_block_height: parent_tenure_height_n_plus_one,
    };

    // Other signers see N
    let other_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x22; 20]),
        tenure_id: other_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_block_n.clone(),
        parent_tenure_last_block_height: parent_tenure_height_n,
    };

    let local_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: local_miner.clone(),
        },
    )
    .unwrap();

    let other_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: other_miner.clone(),
        },
    )
    .unwrap();

    let mut address_weights = HashMap::new();
    let local_address = client.get_signer_address().clone();
    address_weights.insert(local_address.clone(), 10);
    let mut other_addresses = Vec::new();
    for _ in 0..5 {
        let stacks_address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
        address_weights.insert(stacks_address.clone(), 10);
        other_addresses.push(stacks_address);
    }

    let mut address_updates = HashMap::new();
    address_updates.insert(local_address.clone(), local_update.clone());
    for address in other_addresses.iter().take(2) {
        address_updates.insert(address.clone(), local_update.clone());
    }
    for address in other_addresses.iter().skip(2) {
        address_updates.insert(address.clone(), other_update.clone());
    }

    let mut global_eval = GlobalStateEvaluator::new(address_updates, address_weights);

    let db_path = tmp_db_path();
    let mut db = SignerDb::new(db_path).expect("Failed to create signer db");

    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &local_miner_tenure_id,
        burn_block_height,
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();
    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &other_miner_tenure_id,
        burn_block_height.saturating_add(1),
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();

    let (mut local_block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = local_miner_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0x01; 65]);
        b.block.header.chain_length = 1;
        b.burn_height = burn_block_height;
    });
    local_block_info.mark_globally_accepted().unwrap();
    db.insert_block(&local_block_info).unwrap();

    let (mut other_block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = other_miner_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0x02; 65]);
        b.block.header.chain_length = 1;
        b.burn_height = burn_block_height.saturating_add(1);
    });
    other_block_info.mark_globally_accepted().unwrap();
    db.insert_block(&other_block_info).unwrap();

    let signer_state_machine = SignerStateMachine {
        burn_block: burn_block.clone(),
        burn_block_height,
        current_miner: local_miner.clone().into(),
        active_signer_protocol_version,
    };
    let mut local_state_machine = LocalStateMachine::Initialized(signer_state_machine);
    let other_miner_view = other_miner.clone();

    let h = std::thread::spawn(move || {
        let result = local_state_machine.capitulate_miner_view(
            &client,
            &mut global_eval,
            &mut db,
            &local_update,
            Duration::from_secs(10),
        );
        // Since the local signer's view matches the node's view, no capitulation is needed
        assert_eq!(
            result,
            Some(other_miner),
            "Should not capitulate when current view matches the majority consensus"
        );
    });

    let anchored_header = StacksBlockHeaderTypes::Nakamoto(NakamotoBlockHeader {
        version: 1,
        chain_length: parent_tenure_height_n_plus_one,
        burn_spent: 0,
        consensus_hash: parent_tenure_id.clone(),
        parent_block_id: parent_tenure_block_n_plus_one,
        tx_merkle_root: Sha512Trunc256Sum([0u8; 32]),
        state_index_root: TrieHash([0u8; 32]),
        timestamp: 0,
        miner_signature: MessageSignature([0u8; 65]),
        signer_signature: vec![],
        pox_treatment: BitVec::ones(1).unwrap(),
        problematic_txs: vec![],
    });

    let expected_result = BlockHeaderWithMetadata {
        anchored_header,
        burn_view: Some(parent_tenure_id),
    };

    let to_send = build_get_tenure_tip_response(&expected_result);
    let (exit, server_thread) = serve_capitulation_rpcs(
        server,
        &other_miner_view,
        &local_miner,
        &local_miner_tenure_id,
        to_send,
    );

    h.join().unwrap();
    exit.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

// This test demonstrates the scenario where:
// 1. 3 signers see parent_tenure_last_block at height N (including local signer)
// 2. 3 other signers see parent_tenure_last_block at height N+1
// 3. The stacks node's view is at height N+1 (matching the other signers' view)
// 4. Neither view reaches 70% supermajority (50/50 split)
// 5. The local signer queries whether to capitulate
// 6. The node returns height N+1 for the parent tenure tip, which is higher than the
//    local signer's view (height N)
// 7. Since local_parent_tenure_last_block_height (N+1 from node) is NOT less than
//    parent_tenure_last_block_height (N+1 from other signers' state), the other signers'
//    view is considered a valid capitulation target
// 8. The local signer capitulates to the other signers' miner view at height N+1
#[test]
fn check_capitulate_split_view_node_at_higher_height() {
    let MockServerClient { server, client, .. } = MockServerClient::new();

    let active_signer_protocol_version = 0;
    let local_supported_signer_protocol_version = 0;
    let burn_block = ConsensusHash([0x55; 20]);
    let burn_block_height = 100;

    let parent_tenure_id = ConsensusHash([0x22; 20]);
    let parent_tenure_block_n = StacksBlockId([0x33; 32]);
    let parent_tenure_block_n_plus_one = StacksBlockId([0x34; 32]);
    let parent_tenure_height_n = 10;
    let parent_tenure_height_n_plus_one = 11;

    let local_miner_tenure_id = ConsensusHash([0xaa; 20]);
    let other_miner_tenure_id = ConsensusHash([0xbb; 20]);

    let local_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x11; 20]),
        tenure_id: local_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_block_n.clone(),
        parent_tenure_last_block_height: parent_tenure_height_n,
    };

    let other_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x22; 20]),
        tenure_id: other_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_block_n_plus_one.clone(),
        parent_tenure_last_block_height: parent_tenure_height_n_plus_one,
    };

    let local_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: local_miner.clone(),
        },
    )
    .unwrap();

    let other_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: other_miner.clone(),
        },
    )
    .unwrap();

    let mut address_weights = HashMap::new();
    let local_address = client.get_signer_address().clone();
    address_weights.insert(local_address.clone(), 10);
    let mut other_addresses = Vec::new();
    for _ in 0..5 {
        let stacks_address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
        address_weights.insert(stacks_address.clone(), 10);
        other_addresses.push(stacks_address);
    }

    let mut address_updates = HashMap::new();
    address_updates.insert(local_address.clone(), local_update.clone());
    for address in other_addresses.iter().take(2) {
        address_updates.insert(address.clone(), local_update.clone());
    }
    for address in other_addresses.iter().skip(2) {
        address_updates.insert(address.clone(), other_update.clone());
    }

    let mut global_eval = GlobalStateEvaluator::new(address_updates, address_weights);

    let db_path = tmp_db_path();
    let mut db = SignerDb::new(db_path).expect("Failed to create signer db");

    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &local_miner_tenure_id,
        burn_block_height,
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();
    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &other_miner_tenure_id,
        burn_block_height.saturating_add(1),
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();

    let (mut local_block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = local_miner_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0x01; 65]);
        b.block.header.chain_length = 1;
        b.burn_height = burn_block_height;
    });
    local_block_info.mark_globally_accepted().unwrap();
    db.insert_block(&local_block_info).unwrap();

    let (mut other_block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = other_miner_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0x02; 65]);
        b.block.header.chain_length = 1;
        b.burn_height = burn_block_height.saturating_add(1);
    });
    other_block_info.mark_globally_accepted().unwrap();
    db.insert_block(&other_block_info).unwrap();

    let signer_state_machine = SignerStateMachine {
        burn_block: burn_block.clone(),
        burn_block_height,
        current_miner: local_miner.clone().into(),
        active_signer_protocol_version,
    };
    let mut local_state_machine = LocalStateMachine::Initialized(signer_state_machine);
    let other_miner_view = other_miner.clone();

    let h = std::thread::spawn(move || {
        let result = local_state_machine.capitulate_miner_view(
            &client,
            &mut global_eval,
            &mut db,
            &local_update,
            Duration::from_secs(10),
        );
        // we should capitulate to our local miner view at n+1
        assert_eq!(result, Some(other_miner));
    });

    let anchored_header = StacksBlockHeaderTypes::Nakamoto(NakamotoBlockHeader {
        version: 1,
        chain_length: parent_tenure_height_n_plus_one,
        burn_spent: 0,
        consensus_hash: parent_tenure_id.clone(),
        parent_block_id: parent_tenure_block_n_plus_one,
        tx_merkle_root: Sha512Trunc256Sum([0u8; 32]),
        state_index_root: TrieHash([0u8; 32]),
        timestamp: 0,
        miner_signature: MessageSignature([0u8; 65]),
        signer_signature: vec![],
        pox_treatment: BitVec::ones(1).unwrap(),
        problematic_txs: vec![],
    });

    let expected_result = BlockHeaderWithMetadata {
        anchored_header,
        burn_view: Some(parent_tenure_id),
    };

    let to_send = build_get_tenure_tip_response(&expected_result);
    let (exit, server_thread) = serve_capitulation_rpcs(
        server,
        &other_miner_view,
        &local_miner,
        &local_miner_tenure_id,
        to_send,
    );

    h.join().unwrap();
    exit.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
fn check_capitulate_viewpoint_time_guards() {
    let MockServerClient { client, .. } = MockServerClient::new();

    let active_signer_protocol_version = 0;
    let local_supported_signer_protocol_version = 0;
    let burn_block = ConsensusHash([0x55; 20]);
    let burn_block_height = 100;

    let parent_tenure_id = ConsensusHash([0x22; 20]);
    let parent_tenure_last_block = StacksBlockId([0x33; 32]);
    let parent_tenure_last_block_height = 1;

    let local_miner_tenure_id = ConsensusHash([0xaa; 20]);
    let other_miner_tenure_id = ConsensusHash([0xbb; 20]);

    let local_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x11; 20]),
        tenure_id: local_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_last_block.clone(),
        parent_tenure_last_block_height,
    };

    let other_miner = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0x22; 20]),
        tenure_id: other_miner_tenure_id.clone(),
        parent_tenure_id: parent_tenure_id.clone(),
        parent_tenure_last_block: parent_tenure_last_block.clone(),
        parent_tenure_last_block_height,
    };

    let local_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: local_miner.clone(),
        },
    )
    .unwrap();

    let other_update = StateMachineUpdateMessage::new(
        active_signer_protocol_version,
        local_supported_signer_protocol_version,
        StateMachineUpdateContent::V0 {
            burn_block: burn_block.clone(),
            burn_block_height,
            current_miner: other_miner.clone(),
        },
    )
    .unwrap();

    let mut address_weights = HashMap::new();
    let local_address = client.get_signer_address().clone();
    address_weights.insert(local_address.clone(), 10);
    let other_address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
    address_weights.insert(other_address.clone(), 10);

    let mut address_updates = HashMap::new();
    address_updates.insert(local_address.clone(), local_update.clone());
    address_updates.insert(other_address, other_update.clone());

    let mut global_eval = GlobalStateEvaluator::new(address_updates, address_weights);

    let signer_state_machine = SignerStateMachine {
        burn_block: burn_block.clone(),
        burn_block_height,
        current_miner: local_miner.clone().into(),
        active_signer_protocol_version,
    };

    // Guard 1: last_capitulate_miner_view is too recent.
    let mut local_state_machine = LocalStateMachine::Initialized(signer_state_machine.clone());
    let mut signerdb = SignerDb::new(tmp_db_path()).expect("Failed to create signer db");
    let mut last_capitulate_miner_view = SystemTime::now();
    let timeout = Duration::from_secs(60);

    local_state_machine.capitulate_viewpoint(
        &client,
        &mut signerdb,
        &mut global_eval,
        local_supported_signer_protocol_version,
        &mut None,
        timeout,
        Duration::from_secs(u64::MAX),
        &mut last_capitulate_miner_view,
    );

    assert_eq!(
        local_state_machine,
        LocalStateMachine::Initialized(signer_state_machine.clone()),
        "Recent capitulate check should prevent state changes"
    );

    // Guard 2: recently signed a globally accepted block.
    let mut local_state_machine = LocalStateMachine::Initialized(signer_state_machine);

    signerdb
        .insert_burn_block(
            &BurnchainHeaderHash([0u8; 32]),
            &local_miner_tenure_id,
            burn_block_height,
            &SystemTime::now(),
            &BurnchainHeaderHash([1u8; 32]),
        )
        .unwrap();

    let (mut block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = local_miner_tenure_id.clone();
        b.block.header.miner_signature = MessageSignature([0x01; 65]);
        b.block.header.chain_length = 1;
        b.burn_height = burn_block_height;
    });
    block_info.signed_self = Some(get_epoch_time_secs());
    block_info.mark_globally_accepted().unwrap();
    signerdb.insert_block(&block_info).unwrap();

    last_capitulate_miner_view = SystemTime::now()
        .checked_sub(Duration::from_secs(120))
        .unwrap();

    local_state_machine.capitulate_viewpoint(
        &client,
        &mut signerdb,
        &mut global_eval,
        local_supported_signer_protocol_version,
        &mut None,
        timeout,
        Duration::from_secs(u64::MAX),
        &mut last_capitulate_miner_view,
    );

    assert_eq!(
        local_state_machine,
        LocalStateMachine::Initialized(SignerStateMachine {
            burn_block,
            burn_block_height,
            current_miner: local_miner.into(),
            active_signer_protocol_version,
        }),
        "Recent globally accepted block should prevent capitulation"
    );
}

/// Proposal evaluation settings shared by signer-state tests.
fn test_proposal_eval_config() -> ProposalEvalConfig {
    ProposalEvalConfig {
        first_proposal_burn_block_timing: Duration::from_secs(30),
        block_proposal_timeout: Duration::from_secs(5),
        tenure_last_block_proposal_timeout: Duration::from_secs(30),
        pre_commit_exclusivity_timeout: Duration::ZERO,
        tenure_idle_timeout: Duration::from_secs(300),
        tenure_idle_timeout_buffer: Duration::from_secs(2),
        reorg_attempts_activity_timeout: Duration::from_secs(3),
        proposal_wait_for_parent_time: Duration::from_secs(0),
        read_count_idle_timeout: Duration::from_secs(12000),
    }
}

#[test]
fn check_miner_inactivity_timeout() {
    let config = GlobalConfig::load_from_file("./src/tests/conf/signer-0.toml").unwrap();
    let stacks_client = StacksClient::from(&config);

    let fn_name = function_name!();
    let signer_db_dir = "/tmp/stacks-node-tests/signer-units/";
    let signer_db_path = format!("{signer_db_dir}/{fn_name}.{}.sqlite", get_epoch_time_secs());
    fs::create_dir_all(signer_db_dir).unwrap();
    let mut signer_db = SignerDb::new(signer_db_path).unwrap();

    let mut proposal_config = test_proposal_eval_config();

    let block_sk = StacksPrivateKey::from_seed(&[0, 1]);
    let block_pk = StacksPublicKey::from_private(&block_sk);
    let block_pkh = Hash160::from_node_public_key(&block_pk);

    let cur_sortition = SortitionData {
        miner_pkh: block_pkh.clone(),
        miner_pubkey: None,
        prior_sortition: ConsensusHash([0; 20]),
        parent_tenure_id: ConsensusHash([0; 20]),
        consensus_hash: ConsensusHash([1; 20]),
        burn_header_timestamp: 2,
        burn_block_hash: BurnchainHeaderHash([1; 32]),
    };
    let last_sortition = SortitionData {
        miner_pkh: block_pkh.clone(),
        miner_pubkey: None,
        prior_sortition: ConsensusHash([128; 20]),
        parent_tenure_id: ConsensusHash([128; 20]),
        consensus_hash: ConsensusHash([0; 20]),
        burn_header_timestamp: 1,
        burn_block_hash: BurnchainHeaderHash([0; 32]),
    };

    // Ensure we have a burn height to compare against
    let burn_hash = cur_sortition.burn_block_hash.clone();
    let consensus_hash = cur_sortition.consensus_hash.clone();
    let burn_height = 1;
    let received_time = SystemTime::now();
    signer_db
        .insert_burn_block(
            &burn_hash,
            &consensus_hash,
            burn_height,
            &received_time,
            &BurnchainHeaderHash([0; 32]),
        )
        .unwrap();

    let cur = SortitionInfo {
        canonical: Some(true),
        burn_block_hash: cur_sortition.burn_block_hash.clone(),
        burn_block_height: burn_height,
        burn_header_timestamp: cur_sortition.burn_header_timestamp,
        sortition_id: SortitionId([1u8; 32]),
        parent_sortition_id: SortitionId([3u8; 32]),
        consensus_hash: cur_sortition.consensus_hash.clone(),
        was_sortition: true,
        miner_pk_hash160: Some(block_pkh.clone()),
        last_sortition_ch: Some(last_sortition.consensus_hash.clone()),
        committed_block_hash: None,
        vrf_seed: None,
        stacks_parent_ch: Some(last_sortition.parent_tenure_id.clone()),
    };
    let last = SortitionInfo {
        canonical: Some(true),
        burn_block_hash: last_sortition.burn_block_hash.clone(),
        burn_block_height: 0,
        burn_header_timestamp: last_sortition.burn_header_timestamp,
        sortition_id: SortitionId([0u8; 32]),
        parent_sortition_id: SortitionId([4u8; 32]),
        consensus_hash: last_sortition.consensus_hash.clone(),
        was_sortition: true,
        miner_pk_hash160: Some(block_pkh),
        last_sortition_ch: Some(ConsensusHash([9u8; 20])),
        committed_block_hash: None,
        vrf_seed: None,
        stacks_parent_ch: Some(cur_sortition.parent_tenure_id.clone()),
    };

    let active_miner = MinerState::ActiveMiner {
        current_miner_pkh: cur_sortition.miner_pkh,
        tenure_id: cur_sortition.consensus_hash.clone(),
        parent_tenure_id: cur_sortition.parent_tenure_id.clone(),
        parent_tenure_last_block: StacksBlockId([1; 32]),
        parent_tenure_last_block_height: 1,
    };

    let inactive_miner = MinerState::NoValidMiner;

    let genesis_block = NakamotoBlockHeader::genesis();
    let reassigned_miner = MinerState::ActiveMiner {
        current_miner_pkh: last_sortition.miner_pkh,
        tenure_id: last_sortition.consensus_hash.clone(),
        parent_tenure_id: genesis_block.consensus_hash.clone(),
        parent_tenure_last_block: genesis_block.block_id(),
        parent_tenure_last_block_height: 0,
    };

    let mut address_weights = HashMap::new();
    let address = stacks_client.get_signer_address();
    address_weights.insert(address.clone(), 10_u32);

    let eval = GlobalStateEvaluator::new(HashMap::new(), address_weights);
    // This local state machine should not change as an uninitialized local state cannot be modified
    let mut local_state_machine = LocalStateMachine::Uninitialized;
    local_state_machine
        .check_miner_inactivity(&mut signer_db, &stacks_client, &proposal_config, &eval)
        .unwrap();
    assert_eq!(local_state_machine, LocalStateMachine::Uninitialized);

    // Nothing should happen for a Inactive Miner
    let mut signer_state = SignerStateMachine {
        burn_block: cur_sortition.consensus_hash.clone(),
        burn_block_height: 1,
        current_miner: inactive_miner,
        active_signer_protocol_version: 0,
    };
    local_state_machine = LocalStateMachine::Initialized(signer_state.clone());
    local_state_machine
        .check_miner_inactivity(&mut signer_db, &stacks_client, &proposal_config, &eval)
        .unwrap();
    assert_eq!(
        local_state_machine,
        LocalStateMachine::Initialized(signer_state.clone())
    );

    // Nothing should happen for a pending state machine
    let update = StateMachineUpdate::BurnBlock(NewBurnBlock {
        burn_block_height: 3,
        consensus_hash: ConsensusHash([9u8; 20]),
    });
    local_state_machine = LocalStateMachine::Pending {
        prior: signer_state.clone(),
        update: update.clone(),
    };
    local_state_machine
        .check_miner_inactivity(&mut signer_db, &stacks_client, &proposal_config, &eval)
        .unwrap();
    assert_eq!(
        local_state_machine,
        LocalStateMachine::Pending {
            prior: signer_state.clone(),
            update
        }
    );

    // For a current miner it should actually start to do some checks, but since it has not timed out, nothing will change
    signer_state.current_miner = active_miner;
    local_state_machine = LocalStateMachine::Initialized(signer_state.clone());
    local_state_machine
        .check_miner_inactivity(&mut signer_db, &stacks_client, &proposal_config, &eval)
        .unwrap();
    assert_eq!(
        local_state_machine,
        LocalStateMachine::Initialized(signer_state.clone())
    );

    // lower the time out so forcibly time out the miner
    proposal_config.block_proposal_timeout = Duration::from_secs(0);
    // First the signer will see that the current miner has timed out,
    // so it will next query the node for the current and prior sortition
    // to determine if the prior sortition is valid and should take over
    let expected_result = vec![cur, last];
    let json_payload = serde_json::to_string(&expected_result).unwrap();
    let to_send_1 = format!("HTTP/1.1 200 OK\n\n{json_payload}");

    // If the canonical stacks tip is NOT in the prior sortition's tenure (e.g. a
    // Bitcoin reorg orphaned it), the prior miner's node has already stopped mining,
    // so the current miner must NOT be demoted.
    let (_, mut peer_info) = build_get_peer_info_response(None, None);
    peer_info.stacks_tip_consensus_hash = ConsensusHash([0x77; 20]);
    let json_payload = serde_json::to_string(&peer_info).unwrap();
    let to_send_tip_mismatch = format!("HTTP/1.1 200 OK\n\n{json_payload}");

    let MockServerClient {
        mut server,
        client,
        config,
    } = MockServerClient::new();
    let expected_state = local_state_machine.clone();
    let h = std::thread::spawn(move || {
        local_state_machine
            .check_miner_inactivity(&mut signer_db, &client, &proposal_config, &eval)
            .unwrap();
        // The timed out miner must remain the current miner: the prior miner cannot
        // continue a tenure it does not own.
        assert_eq!(local_state_machine, expected_state);
        (local_state_machine, signer_db, proposal_config, eval)
    });
    crate::client::tests::write_response(server, to_send_1.as_bytes());
    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, to_send_tip_mismatch.as_bytes());
    let (mut local_state_machine, mut signer_db, proposal_config, eval) = h.join().unwrap();

    // Now the canonical stacks tip IS in the prior sortition's tenure, so the prior
    // miner can continue it and the demotion should proceed.
    let (_, mut peer_info) = build_get_peer_info_response(None, None);
    peer_info.stacks_tip_consensus_hash = last_sortition.consensus_hash.clone();
    let json_payload = serde_json::to_string(&peer_info).unwrap();
    let to_send_tip_match = format!("HTTP/1.1 200 OK\n\n{json_payload}");

    // Next it will check if the prior sortition is both valid
    // and that it has chosen a good parent
    let expected_result = vec![
        TenureForkingInfo {
            burn_block_hash: last_sortition.burn_block_hash.clone(),
            burn_block_height: 2,
            sortition_id: SortitionId([2; 32]),
            parent_sortition_id: SortitionId([1; 32]),
            consensus_hash: last_sortition.consensus_hash.clone(),
            was_sortition: true,
            first_block_mined: Some(StacksBlockId([1; 32])),
            nakamoto_blocks: None,
        },
        TenureForkingInfo {
            burn_block_hash: BurnchainHeaderHash([128; 32]),
            burn_block_height: 1,
            sortition_id: SortitionId([1; 32]),
            parent_sortition_id: SortitionId([0; 32]),
            consensus_hash: cur_sortition.parent_tenure_id.clone(),
            was_sortition: true,
            first_block_mined: Some(StacksBlockId([2; 32])),
            nakamoto_blocks: None,
        },
    ];
    let json_payload = serde_json::to_string(&expected_result).unwrap();
    let to_send_2 = format!("HTTP/1.1 200 OK\n\n{json_payload}");

    // Then it will grab the tip of the prior sortition
    let expected_result = BlockHeaderWithMetadata {
        burn_view: Some(genesis_block.consensus_hash.clone()),
        anchored_header: StacksBlockHeaderTypes::Nakamoto(genesis_block),
    };
    let to_send_3 = build_get_tenure_tip_response(&expected_result);

    let MockServerClient {
        mut server,
        client,
        config,
    } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        local_state_machine
            .check_miner_inactivity(&mut signer_db, &client, &proposal_config, &eval)
            .unwrap();
        // The new miner will have the reassigned miner
        signer_state.current_miner = reassigned_miner;
        assert_eq!(
            local_state_machine,
            LocalStateMachine::Initialized(signer_state)
        );
    });

    crate::client::tests::write_response(server, to_send_1.as_bytes());

    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, to_send_tip_match.as_bytes());

    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, to_send_2.as_bytes());

    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, to_send_3.as_bytes());
    h.join().unwrap();
}

/// Two blocking-minority views of the same tenure that disagree only on the parent tenure's
/// last block must be ranked deterministically: the view with the more recent parent-tenure
/// knowledge wins every time. Before the fix the tie was left to HashSet iteration order, so
/// a signer could capitulate to the stale view, be corrected by its node on the next check,
/// and capitulate again, broadcasting a state update on every flip.
#[test]
fn capitulate_miner_view_tie_break_is_deterministic() {
    let MockServerClient { server, client, .. } = MockServerClient::new();

    let mut address_weights = HashMap::new();
    let local_address = client.get_signer_address().clone();
    address_weights.insert(local_address.clone(), 10);
    for _ in 1..10 {
        let stacks_address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
        address_weights.insert(stacks_address, 10);
    }

    let burn_block = ConsensusHash([0x55; 20]);
    let burn_block_height = 100;
    let tenure_id = ConsensusHash([0x01; 20]);
    let parent_tenure_id = ConsensusHash([0x22; 20]);
    let stale_parent_height = 35;
    let fresh_parent_height = 36;

    let make_view = |parent_last_block: StacksBlockId, parent_height: u64| {
        StateMachineUpdateMinerState::ActiveMiner {
            current_miner_pkh: Hash160([0xab; 20]),
            tenure_id: tenure_id.clone(),
            parent_tenure_id: parent_tenure_id.clone(),
            parent_tenure_last_block: parent_last_block,
            parent_tenure_last_block_height: parent_height,
        }
    };
    let make_update = |view: &StateMachineUpdateMinerState| {
        StateMachineUpdateMessage::new(
            0,
            0,
            StateMachineUpdateContent::V0 {
                burn_block: burn_block.clone(),
                burn_block_height,
                current_miner: view.clone(),
            },
        )
        .unwrap()
    };
    let stale_view = make_view(StacksBlockId([0x35; 32]), stale_parent_height);
    let fresh_view = make_view(StacksBlockId([0x36; 32]), fresh_parent_height);
    let stale_update = make_update(&stale_view);
    let fresh_update = make_update(&fresh_view);

    // 40% of the weight on each view (both past the >30% blocking minority, neither at 70%),
    // the local signer among the fresh ones, and the remaining 20% seeing no valid miner.
    let mut address_updates = HashMap::new();
    let others: Vec<_> = address_weights
        .keys()
        .filter(|a| **a != local_address)
        .cloned()
        .collect();
    address_updates.insert(local_address.clone(), fresh_update.clone());
    for (i, address) in others.into_iter().enumerate() {
        let update = match i {
            0..=3 => stale_update.clone(),
            4..=6 => fresh_update.clone(),
            _ => StateMachineUpdateMessage::new(
                0,
                0,
                StateMachineUpdateContent::V0 {
                    burn_block: burn_block.clone(),
                    burn_block_height,
                    current_miner: StateMachineUpdateMinerState::NoValidMiner,
                },
            )
            .unwrap(),
        };
        address_updates.insert(address, update);
    }
    let mut global_eval = GlobalStateEvaluator::new(address_updates, address_weights);

    // The tenure is known and has a globally accepted block, so both views qualify.
    let mut db = SignerDb::new(tmp_db_path()).expect("Failed to create signer db");
    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &tenure_id,
        burn_block_height,
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();
    let (mut block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = tenure_id.clone();
        b.block.header.chain_length = fresh_parent_height + 1;
        b.burn_height = burn_block_height;
    });
    block_info.mark_globally_accepted().unwrap();
    db.insert_block(&block_info).unwrap();

    // The node already knows the fresh parent block, so neither view is "ahead" of us.
    let anchored_header = StacksBlockHeaderTypes::Nakamoto(NakamotoBlockHeader {
        version: 1,
        chain_length: fresh_parent_height,
        burn_spent: 0,
        consensus_hash: parent_tenure_id.clone(),
        parent_block_id: StacksBlockId([0x35; 32]),
        tx_merkle_root: Sha512Trunc256Sum([0u8; 32]),
        state_index_root: TrieHash([0u8; 32]),
        timestamp: 0,
        miner_signature: MessageSignature([0u8; 65]),
        signer_signature: vec![],
        pox_treatment: BitVec::ones(1).unwrap(),
        problematic_txs: vec![],
    });
    let tenure_tip = build_get_tenure_tip_response(&BlockHeaderWithMetadata {
        anchored_header,
        burn_view: Some(parent_tenure_id.clone()),
    });
    let parent_view = StateMachineUpdateMinerState::ActiveMiner {
        current_miner_pkh: Hash160([0xcd; 20]),
        tenure_id: parent_tenure_id.clone(),
        parent_tenure_id: ConsensusHash([0x11; 20]),
        parent_tenure_last_block: StacksBlockId([0x11; 32]),
        parent_tenure_last_block_height: 1,
    };
    let (exit, server_thread) =
        serve_capitulation_rpcs(server, &fresh_view, &parent_view, &tenure_id, tenure_tip);

    let mut local_state_machine = LocalStateMachine::Initialized(SignerStateMachine {
        burn_block: burn_block.clone(),
        burn_block_height,
        current_miner: fresh_view.clone().into(),
        active_signer_protocol_version: 0,
    });
    for attempt in 0..25 {
        let chosen = local_state_machine
            .capitulate_miner_view(
                &client,
                &mut global_eval,
                &mut db,
                &fresh_update,
                Duration::from_secs(u64::MAX),
            )
            .expect("both views are blocking minorities of a tenure with an accepted block");
        assert_eq!(
            chosen, fresh_view,
            "attempt {attempt}: the view with the newer parent-tenure block must always win"
        );
    }
    exit.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

/// A blocking minority must not be able to move signers onto a tenure that cannot be extended:
/// only a view of the node's current sortition, or of its last sortition while the canonical
/// stacks tip is in that tenure, is a capitulation candidate, and only if the view's miner and
/// parent tenure match the node's sortition.
#[test]
fn capitulate_miner_view_requires_extendable_tenure() {
    let MockServerClient { client, config, .. } = MockServerClient::new();

    let burn_block = ConsensusHash([0x55; 20]);
    let burn_block_height = 100;
    let make_view =
        |tenure_id: u8, pkh: u8, parent_tenure_id: u8| StateMachineUpdateMinerState::ActiveMiner {
            current_miner_pkh: Hash160([pkh; 20]),
            tenure_id: ConsensusHash([tenure_id; 20]),
            parent_tenure_id: ConsensusHash([parent_tenure_id; 20]),
            parent_tenure_last_block: StacksBlockId([parent_tenure_id; 32]),
            parent_tenure_last_block_height: 5,
        };
    let make_update = |view: &StateMachineUpdateMinerState| {
        StateMachineUpdateMessage::new(
            0,
            0,
            StateMachineUpdateContent::V0 {
                burn_block: burn_block.clone(),
                burn_block_height,
                current_miner: view.clone(),
            },
        )
        .unwrap()
    };
    // The local view is the current sortition's (empty) tenure; 40% hold a view of an older
    // tenure T that has a globally accepted block.
    let current_view = make_view(0xc0, 0xc1, 0x10);
    let stale_view = make_view(0x70, 0x71, 0x72);
    let other_view = make_view(0x80, 0x81, 0x82);
    let local_update = make_update(&current_view);
    let stale_update = make_update(&stale_view);
    let stale_tenure_id = ConsensusHash([0x70; 20]);

    let local_address = client.get_signer_address().clone();
    let mut address_weights = HashMap::new();
    let mut address_updates = HashMap::new();
    address_weights.insert(local_address.clone(), 10);
    address_updates.insert(local_address, local_update.clone());
    for i in 0..9 {
        let address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
        address_weights.insert(address.clone(), 10);
        let update = if i < 4 { &stale_update } else { &local_update };
        address_updates.insert(address, update.clone());
    }
    let mut global_eval = GlobalStateEvaluator::new(address_updates, address_weights);

    let mut db = SignerDb::new(tmp_db_path()).expect("Failed to create signer db");
    db.insert_burn_block(
        &BurnchainHeaderHash([0u8; 32]),
        &stale_tenure_id,
        burn_block_height - 10,
        &SystemTime::now(),
        &BurnchainHeaderHash([1u8; 32]),
    )
    .unwrap();
    let (mut block_info, _) = create_block_override(|b| {
        b.block.header.consensus_hash = stale_tenure_id.clone();
        b.block.header.chain_length = 6;
        b.burn_height = burn_block_height - 10;
    });
    block_info.mark_globally_accepted().unwrap();
    db.insert_block(&block_info).unwrap();

    let tenure_tip = build_get_tenure_tip_response(&BlockHeaderWithMetadata {
        anchored_header: StacksBlockHeaderTypes::Nakamoto(NakamotoBlockHeader {
            version: 1,
            chain_length: 5,
            burn_spent: 0,
            consensus_hash: ConsensusHash([0x72; 20]),
            parent_block_id: StacksBlockId([0x72; 32]),
            tx_merkle_root: Sha512Trunc256Sum([0u8; 32]),
            state_index_root: TrieHash([0u8; 32]),
            timestamp: 0,
            miner_signature: MessageSignature([0u8; 65]),
            signer_signature: vec![],
            pox_treatment: BitVec::ones(1).unwrap(),
            problematic_txs: vec![],
        }),
        burn_view: Some(ConsensusHash([0x72; 20])),
    });

    let mut local_state_machine = LocalStateMachine::Initialized(SignerStateMachine {
        burn_block: burn_block.clone(),
        burn_block_height,
        current_miner: current_view.clone().into(),
        active_signer_protocol_version: 0,
    });
    // (node's last sortition, canonical stacks tip, expected capitulation)
    let cases = [
        // T is neither the current nor the last sortition
        (other_view.clone(), ConsensusHash([0x80; 20]), None),
        // T is the last sortition, but the canonical tip is in another tenure
        (stale_view.clone(), ConsensusHash([0x99; 20]), None),
        (
            stale_view.clone(),
            stale_tenure_id.clone(),
            Some(stale_view.clone()),
        ),
        // T's sortition has a different miner or parent tenure than the view claims
        (make_view(0x70, 0xff, 0x72), stale_tenure_id.clone(), None),
        (make_view(0x70, 0x71, 0xff), stale_tenure_id.clone(), None),
    ];
    for (i, (last_view, stacks_tip_ch, expected)) in cases.into_iter().enumerate() {
        let (exit, server_thread) = serve_capitulation_rpcs(
            mock_server_from_config(&config),
            &current_view,
            &last_view,
            &stacks_tip_ch,
            tenure_tip.clone(),
        );
        let result = local_state_machine.capitulate_miner_view(
            &client,
            &mut global_eval,
            &mut db,
            &local_update,
            Duration::from_secs(u64::MAX),
        );
        exit.store(true, Ordering::SeqCst);
        server_thread.join().unwrap();
        assert_eq!(result, expected, "case {i}");
    }
}

/// A transient node error while reacting to a burn block must not strand the local state
/// machine as `Uninitialized`: nothing re-runs `bitcoin_block_arrival` for an uninitialized
/// machine until the *next* burn block event, so the signer would drop out of the global
/// state for a whole Bitcoin block. The machine must instead be parked as `Pending` (keeping
/// the prior state) so that `handle_pending_update` retries the same arrival on the next pass.
#[test]
fn bitcoin_block_arrival_error_parks_pending_and_retries() {
    let config = GlobalConfig::load_from_file("./src/tests/conf/signer-0.toml").unwrap();
    let stacks_client = StacksClient::from(&config);

    let fn_name = function_name!();
    let signer_db_dir = "/tmp/stacks-node-tests/signer-units/";
    let signer_db_path = format!("{signer_db_dir}/{fn_name}.{}.sqlite", get_epoch_time_secs());
    fs::create_dir_all(signer_db_dir).unwrap();
    let mut signer_db = SignerDb::new(signer_db_path).unwrap();

    let proposal_config = ProposalEvalConfig {
        first_proposal_burn_block_timing: Duration::from_secs(30),
        block_proposal_timeout: Duration::from_secs(5),
        tenure_last_block_proposal_timeout: Duration::from_secs(30),
        pre_commit_exclusivity_timeout: Duration::ZERO,
        tenure_idle_timeout: Duration::from_secs(300),
        tenure_idle_timeout_buffer: Duration::from_secs(2),
        reorg_attempts_activity_timeout: Duration::from_secs(3),
        proposal_wait_for_parent_time: Duration::from_secs(0),
        read_count_idle_timeout: Duration::from_secs(12000),
    };

    let block_sk = StacksPrivateKey::from_seed(&[0, 1]);
    let block_pk = StacksPublicKey::from_private(&block_sk);
    let block_pkh = Hash160::from_node_public_key(&block_pk);

    // The current sortition builds directly off the prior one, so validating it needs no
    // fork-info round trip.
    let genesis_block = NakamotoBlockHeader::genesis();
    let cur_sortition = SortitionData {
        miner_pkh: block_pkh.clone(),
        miner_pubkey: None,
        prior_sortition: ConsensusHash([0; 20]),
        parent_tenure_id: ConsensusHash([0; 20]),
        consensus_hash: ConsensusHash([1; 20]),
        burn_header_timestamp: 2,
        burn_block_hash: BurnchainHeaderHash([1; 32]),
    };
    let burn_height = 6;
    let cur = SortitionInfo {
        canonical: Some(true),
        burn_block_hash: cur_sortition.burn_block_hash.clone(),
        burn_block_height: burn_height,
        burn_header_timestamp: cur_sortition.burn_header_timestamp,
        sortition_id: SortitionId([1u8; 32]),
        parent_sortition_id: SortitionId([3u8; 32]),
        consensus_hash: cur_sortition.consensus_hash.clone(),
        was_sortition: true,
        miner_pk_hash160: Some(block_pkh.clone()),
        last_sortition_ch: Some(ConsensusHash([0; 20])),
        committed_block_hash: None,
        vrf_seed: None,
        stacks_parent_ch: Some(cur_sortition.parent_tenure_id.clone()),
    };
    let last = SortitionInfo {
        canonical: Some(true),
        burn_block_hash: BurnchainHeaderHash([0; 32]),
        burn_block_height: 5,
        burn_header_timestamp: 1,
        sortition_id: SortitionId([0u8; 32]),
        parent_sortition_id: SortitionId([4u8; 32]),
        consensus_hash: ConsensusHash([0; 20]),
        was_sortition: true,
        miner_pk_hash160: Some(block_pkh.clone()),
        last_sortition_ch: Some(ConsensusHash([9u8; 20])),
        committed_block_hash: None,
        vrf_seed: None,
        stacks_parent_ch: Some(genesis_block.consensus_hash.clone()),
    };
    let sortitions_json = serde_json::to_string(&vec![cur, last]).unwrap();
    let sortitions_ok = format!("HTTP/1.1 200 OK\n\n{sortitions_json}");
    let node_error = "HTTP/1.1 500 Internal Server Error\n\n".to_string();

    // The node already reports the burn block the signer was told about.
    let (peer_info_ok, _) = build_get_peer_info_response(
        Some(burn_height),
        Some(cur_sortition.consensus_hash.clone()),
    );
    let tenure_tip_ok = build_get_tenure_tip_response(&BlockHeaderWithMetadata {
        burn_view: Some(genesis_block.consensus_hash.clone()),
        anchored_header: StacksBlockHeaderTypes::Nakamoto(genesis_block.clone()),
    });

    let mut address_weights = HashMap::new();
    address_weights.insert(stacks_client.get_signer_address().clone(), 10_u32);
    let eval = GlobalStateEvaluator::new(HashMap::new(), address_weights);

    let prior = SignerStateMachine {
        burn_block: ConsensusHash([0; 20]),
        burn_block_height: 5,
        current_miner: MinerState::NoValidMiner,
        active_signer_protocol_version: 0,
    };
    let expected_burn_block = NewBurnBlock {
        burn_block_height: burn_height,
        consensus_hash: cur_sortition.consensus_hash.clone(),
    };

    // 1. The sortition lookup fails: the arrival must error, but the machine must be parked
    //    as Pending with the prior state and the expected burn block, not Uninitialized.
    let mut local_state_machine = LocalStateMachine::Initialized(prior.clone());
    let MockServerClient {
        mut server,
        client,
        config,
    } = MockServerClient::new();
    let expected_pending = LocalStateMachine::Pending {
        update: StateMachineUpdate::BurnBlock(expected_burn_block.clone()),
        prior: prior.clone(),
    };
    let expected_burn_block_clone = expected_burn_block.clone();
    let h = std::thread::spawn(move || {
        let result = local_state_machine.bitcoin_block_arrival(
            &mut signer_db,
            &client,
            &proposal_config,
            Some(expected_burn_block_clone),
            &eval,
            0,
        );
        assert!(result.is_err(), "a node error must surface to the caller");
        assert_eq!(local_state_machine, expected_pending);
        (local_state_machine, signer_db, proposal_config, eval)
    });
    crate::client::tests::write_response(server, peer_info_ok.as_bytes());
    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, node_error.as_bytes());
    let (mut local_state_machine, mut signer_db, proposal_config, eval) = h.join().unwrap();

    // 2. Even at startup, the error must leave a retryable Pending state.
    let MockServerClient {
        mut server,
        client,
        config,
    } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        let from_uninitialized =
            LocalStateMachine::new(&mut signer_db, &client, &proposal_config, &eval, 0);
        assert!(
            matches!(
                from_uninitialized,
                LocalStateMachine::Pending {
                    update: StateMachineUpdate::BurnBlock(NewBurnBlock {
                        burn_block_height: 0,
                        ..
                    }),
                    ..
                }
            ),
            "unexpected state: {from_uninitialized:?}"
        );
        (signer_db, proposal_config, eval)
    });
    crate::client::tests::write_response(server, peer_info_ok.as_bytes());
    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, node_error.as_bytes());
    let (mut signer_db, proposal_config, eval) = h.join().unwrap();

    // 3. The next pass retries the pending arrival and, with a healthy node, initializes.
    let MockServerClient {
        mut server,
        client,
        config,
    } = MockServerClient::new();
    let expected_initialized = LocalStateMachine::Initialized(SignerStateMachine {
        burn_block: cur_sortition.consensus_hash.clone(),
        burn_block_height: burn_height,
        current_miner: MinerState::ActiveMiner {
            current_miner_pkh: cur_sortition.miner_pkh.clone(),
            tenure_id: cur_sortition.consensus_hash.clone(),
            parent_tenure_id: cur_sortition.parent_tenure_id.clone(),
            parent_tenure_last_block: genesis_block.block_id(),
            parent_tenure_last_block_height: 0,
        },
        active_signer_protocol_version: 0,
    });
    let h = std::thread::spawn(move || {
        let mut backoff = PendingRetryBackoff::default();
        local_state_machine
            .handle_pending_update(
                &mut signer_db,
                &client,
                &proposal_config,
                &eval,
                0,
                &mut backoff,
            )
            .unwrap();
        assert_eq!(local_state_machine, expected_initialized);
    });
    crate::client::tests::write_response(server, peer_info_ok.as_bytes());
    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, sortitions_ok.as_bytes());
    server = crate::client::tests::mock_server_from_config(&config);
    crate::client::tests::write_response(server, tenure_tip_ok.as_bytes());
    h.join().unwrap();
}

/// Retries after node errors back off exponentially, up to a cap, and reset once they stop failing.
#[test]
fn pending_retry_backoff_grows_and_resets() {
    let now = Instant::now();
    let mut backoff = PendingRetryBackoff::default();
    assert!(backoff.is_ready(now));

    let mut expected_delay = Duration::from_secs(1);
    for _ in 0..8 {
        backoff.record_failure(now);
        assert!(!backoff.is_ready(now + expected_delay - Duration::from_millis(1)));
        assert!(backoff.is_ready(now + expected_delay));
        expected_delay = (expected_delay * 2).min(Duration::from_secs(16));
    }

    backoff.reset();
    assert!(backoff.is_ready(now));
}

/// While a failed pending update is backing off, `handle_pending_update` must leave the
/// machine untouched without contacting the node.
#[test]
fn handle_pending_update_skips_retry_during_backoff() {
    let config = GlobalConfig::load_from_file("./src/tests/conf/signer-0.toml").unwrap();
    // During backoff the node must not be queried, so this client is never used.
    let stacks_client = StacksClient::from(&config);
    let mut signer_db = SignerDb::new(tmp_db_path()).unwrap();
    let proposal_config = ProposalEvalConfig {
        first_proposal_burn_block_timing: Duration::from_secs(30),
        block_proposal_timeout: Duration::from_secs(5),
        tenure_last_block_proposal_timeout: Duration::from_secs(30),
        pre_commit_exclusivity_timeout: Duration::ZERO,
        tenure_idle_timeout: Duration::from_secs(300),
        tenure_idle_timeout_buffer: Duration::from_secs(2),
        reorg_attempts_activity_timeout: Duration::from_secs(3),
        proposal_wait_for_parent_time: Duration::from_secs(0),
        read_count_idle_timeout: Duration::from_secs(12000),
    };
    let eval = GlobalStateEvaluator::new(HashMap::new(), HashMap::new());

    let pending = LocalStateMachine::Pending {
        update: StateMachineUpdate::BurnBlock(NewBurnBlock {
            burn_block_height: 6,
            consensus_hash: ConsensusHash([1; 20]),
        }),
        prior: SignerStateMachine {
            burn_block: ConsensusHash([0; 20]),
            burn_block_height: 5,
            current_miner: MinerState::NoValidMiner,
            active_signer_protocol_version: 0,
        },
    };
    let mut local_state_machine = pending.clone();
    let mut backoff = PendingRetryBackoff::default();
    backoff.record_failure(Instant::now());

    local_state_machine
        .handle_pending_update(
            &mut signer_db,
            &stacks_client,
            &proposal_config,
            &eval,
            0,
            &mut backoff,
        )
        .unwrap();
    assert_eq!(local_state_machine, pending);
    assert!(!backoff.is_ready(Instant::now()));
}

/// When the machine is already `Pending` on a burn block, a burn block event at a lower
/// height (i.e., a Bitcoin reorg to a shorter tip) must not replace the pending block: the
/// signer keeps waiting for the node to reach the pending height, treating the node as behind
/// in the meantime. This is transient, since the node only reports the lower tip while the
/// reorg is still being discovered. Once a block at (or above) the pending height arrives,
/// even on the new fork, the machine initializes from it.
#[test]
fn pending_burn_block_not_replaced_by_lower_event() {
    let mut signer_db = SignerDb::new(tmp_db_path()).unwrap();
    let proposal_config = ProposalEvalConfig {
        first_proposal_burn_block_timing: Duration::from_secs(30),
        block_proposal_timeout: Duration::from_secs(5),
        tenure_last_block_proposal_timeout: Duration::from_secs(30),
        pre_commit_exclusivity_timeout: Duration::ZERO,
        tenure_idle_timeout: Duration::from_secs(300),
        tenure_idle_timeout_buffer: Duration::from_secs(2),
        reorg_attempts_activity_timeout: Duration::from_secs(3),
        proposal_wait_for_parent_time: Duration::from_secs(0),
        read_count_idle_timeout: Duration::from_secs(12000),
    };
    // Protocol version 0 validates tenures without consulting the global state.
    let eval = GlobalStateEvaluator::new(HashMap::new(), HashMap::new());
    let miner_pkh = Hash160([0xaa; 20]);

    // An earlier arrival of block 7A failed with a node error and was parked.
    let pending_7a = NewBurnBlock {
        burn_block_height: 7,
        consensus_hash: ConsensusHash([0xa7; 20]),
    };
    // Bitcoin then reorgs to a lower tip, 6B, which the node reports.
    let event_6b = NewBurnBlock {
        burn_block_height: 6,
        consensus_hash: ConsensusHash([0xb6; 20]),
    };
    // Finally, the new fork grows to 7B.
    let event_7b = NewBurnBlock {
        burn_block_height: 7,
        consensus_hash: ConsensusHash([0xb7; 20]),
    };
    let expected_pending = LocalStateMachine::Pending {
        update: StateMachineUpdate::BurnBlock(pending_7a),
        prior: SignerStateMachine {
            burn_block: ConsensusHash([0; 20]),
            burn_block_height: 5,
            current_miner: MinerState::NoValidMiner,
            active_signer_protocol_version: 0,
        },
    };
    let mut local_state_machine = expected_pending.clone();
    let (peer_info_6b, _) = build_get_peer_info_response(
        Some(event_6b.burn_block_height),
        Some(event_6b.consensus_hash.clone()),
    );

    // 1. The lower 6B event arrives. The pending 7A is kept, and since the node is only at
    //    height 6, the arrival reports the node as behind and stays parked on 7A. Only the
    //    peer-info response is served: had 6B replaced 7A, the node check would pass and the
    //    arrival would go on to fetch sortitions, which would fail and park 6B instead.
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let response = peer_info_6b.clone();
    let h = std::thread::spawn(move || write_response(server, response.as_bytes()));
    let result = local_state_machine.bitcoin_block_arrival(
        &mut signer_db,
        &client,
        &proposal_config,
        Some(event_6b.clone()),
        &eval,
        0,
    );
    h.join().unwrap();
    assert_eq!(local_state_machine, expected_pending);
    assert!(
        matches!(result, Err(SignerChainstateError::NodeBehindBurnBlock(_))),
        "unexpected result: {result:?}"
    );

    // 2. The pending retry still targets 7A, so the node keeps being reported as behind.
    //    Being behind is not a node error, so the retry does not back off.
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || write_response(server, peer_info_6b.as_bytes()));
    let mut backoff = PendingRetryBackoff::default();
    let result = local_state_machine.handle_pending_update(
        &mut signer_db,
        &client,
        &proposal_config,
        &eval,
        0,
        &mut backoff,
    );
    h.join().unwrap();
    assert_eq!(local_state_machine, expected_pending);
    assert!(
        matches!(result, Err(SignerChainstateError::NodeBehindBurnBlock(_))),
        "unexpected result: {result:?}"
    );
    assert!(backoff.is_ready(Instant::now()));

    // 3. The 7B event reaches the pending height, so it replaces 7A and the machine
    //    initializes on the new fork. 7B builds directly off 6B, so validating it needs no
    //    fork-info round trip.
    let genesis_block = NakamotoBlockHeader::genesis();
    let cur = SortitionInfo {
        canonical: Some(true),
        burn_block_hash: BurnchainHeaderHash([0xb7; 32]),
        burn_block_height: event_7b.burn_block_height,
        burn_header_timestamp: 2,
        sortition_id: SortitionId([0xb7; 32]),
        parent_sortition_id: SortitionId([0xb6; 32]),
        consensus_hash: event_7b.consensus_hash.clone(),
        was_sortition: true,
        miner_pk_hash160: Some(miner_pkh.clone()),
        last_sortition_ch: Some(event_6b.consensus_hash.clone()),
        committed_block_hash: None,
        vrf_seed: None,
        stacks_parent_ch: Some(event_6b.consensus_hash.clone()),
    };
    let last = SortitionInfo {
        canonical: Some(true),
        burn_block_hash: BurnchainHeaderHash([0xb6; 32]),
        burn_block_height: event_6b.burn_block_height,
        burn_header_timestamp: 1,
        sortition_id: SortitionId([0xb6; 32]),
        parent_sortition_id: SortitionId([0u8; 32]),
        consensus_hash: event_6b.consensus_hash.clone(),
        was_sortition: true,
        miner_pk_hash160: Some(miner_pkh.clone()),
        last_sortition_ch: Some(ConsensusHash([0; 20])),
        committed_block_hash: None,
        vrf_seed: None,
        stacks_parent_ch: Some(genesis_block.consensus_hash.clone()),
    };
    let (peer_info_7b, _) = build_get_peer_info_response(
        Some(event_7b.burn_block_height),
        Some(event_7b.consensus_hash.clone()),
    );
    let sortitions_ok = format!(
        "HTTP/1.1 200 OK\n\n{}",
        serde_json::to_string(&vec![cur, last]).unwrap()
    );
    let tenure_tip_ok = build_get_tenure_tip_response(&BlockHeaderWithMetadata {
        burn_view: Some(genesis_block.consensus_hash.clone()),
        anchored_header: StacksBlockHeaderTypes::Nakamoto(genesis_block.clone()),
    });
    let expected_initialized = LocalStateMachine::Initialized(SignerStateMachine {
        burn_block: event_7b.consensus_hash.clone(),
        burn_block_height: event_7b.burn_block_height,
        current_miner: MinerState::ActiveMiner {
            current_miner_pkh: miner_pkh,
            tenure_id: event_7b.consensus_hash.clone(),
            parent_tenure_id: event_6b.consensus_hash.clone(),
            parent_tenure_last_block: StacksBlockId::new(
                &event_6b.consensus_hash,
                &genesis_block.block_hash(),
            ),
            parent_tenure_last_block_height: 0,
        },
        active_signer_protocol_version: 0,
    });

    let MockServerClient {
        server,
        client,
        config,
    } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        write_response(server, peer_info_7b.as_bytes());
        write_response(mock_server_from_config(&config), sortitions_ok.as_bytes());
        write_response(mock_server_from_config(&config), tenure_tip_ok.as_bytes());
    });
    local_state_machine
        .bitcoin_block_arrival(
            &mut signer_db,
            &client,
            &proposal_config,
            Some(event_7b),
            &eval,
            0,
        )
        .unwrap();
    h.join().unwrap();
    assert_eq!(local_state_machine, expected_initialized);
}
