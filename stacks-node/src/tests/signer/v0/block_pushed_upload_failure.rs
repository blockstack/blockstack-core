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
use std::env;

use clarity::vm::types::PrincipalData;
use libsigner::v0::messages::{BlockResponse, SignerMessage};
use stacks::core::test_util::{make_stacks_transfer_serialized, to_addr};
use stacks::types::chainstate::{StacksAddress, StacksPublicKey};
use stacks::util::secp256k1::Secp256k1PrivateKey;
use stacks_signer::v0::tests::TEST_SKIP_BLOCK_BROADCAST;
use stacks_signer::v0::SpawnedSigner;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, EnvFilter};

use super::SignerTest;
use crate::nakamoto_node::miner::TEST_BLOCK_PUSHED_UPLOAD_FAIL;
use crate::tests::neon_integrations::{get_chain_info, submit_tx};
use crate::tests::signer::v0::{
    get_stackerdb_signer_messages, wait_for_block_proposal_block, wait_for_block_pushed_and_tip,
};

#[test]
#[ignore]
/// Tests that a miner keeps building on its own block when the BlockPushed StackerDB upload
/// for that block fails after the block was stored.
///
/// Test Setup:
/// - 5 signers attached to one miner
///
/// Test Execution:
/// 1. Mine a tenure-start block and one more block in the same tenure.
/// 2. Make the miner's BlockPushed upload report a failure (the upload itself still happens),
///    and stop the signers from uploading signed blocks to the node, so that the miner is the
///    only one storing block N (as on mainnet, where the node may get the block from no one
///    else before the miner stores it). Submit a transfer and wait for block N to be mined.
/// 3. Submit another transfer and wait for the miner to propose block N+1, which can only
///    happen after it is done broadcasting N (so the injected failure has fired for N). Then
///    stop injecting the failure.
///
/// Test Assertions:
/// - Block N becomes the canonical tip.
/// - Block N+1 is built on N, becomes the canonical tip, and is in the same tenure, with no
///   new Bitcoin block mined.
/// - The miner proposed exactly one block at N's height, and no signer rejected a block at
///   that height.
fn miner_builds_on_block_after_block_pushed_upload_failure() {
    if env::var("BITCOIND_TEST") != Ok("1".into()) {
        return;
    }

    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env())
        .init();

    info!("------------------------- Test Setup -------------------------");
    let num_signers = 5;
    let sender_sk = Secp256k1PrivateKey::random();
    let sender_addr = to_addr(&sender_sk);
    let send_amt = 100;
    let send_fee = 180;
    let num_txs = 3;
    let recipient = PrincipalData::from(StacksAddress::burn_address(false));
    let signer_test: SignerTest<SpawnedSigner> = SignerTest::new(
        num_signers,
        vec![(sender_addr, (send_amt + send_fee) * num_txs)],
    );
    let http_origin = format!("http://{}", signer_test.running_nodes.conf.node.rpc_bind);
    let miner_pk = StacksPublicKey::from_private(
        &signer_test
            .running_nodes
            .conf
            .miner
            .mining_key
            .clone()
            .unwrap(),
    );
    let chain_id = signer_test.running_nodes.conf.burnchain.chain_id;
    let make_transfer = |nonce| {
        make_stacks_transfer_serialized(&sender_sk, nonce, send_fee, chain_id, &recipient, send_amt)
    };
    let get_tip = || signer_test.get_peer_info().stacks_tip;
    signer_test.boot_to_epoch_3();

    info!("------------------------- Mine a Tenure-Start Block -------------------------");
    let tenure_start_height = signer_test.get_peer_info().stacks_tip_height + 1;
    signer_test.mine_bitcoin_block();
    let tenure_start = wait_for_block_pushed_and_tip(30, tenure_start_height, &miner_pk, get_tip)
        .expect("Miner failed to mine the tenure-start block");

    info!("------------------------- Mine a Block Mid-Tenure -------------------------");
    submit_tx(&http_origin, &make_transfer(0));
    let block_n_minus_1 =
        wait_for_block_pushed_and_tip(30, tenure_start_height + 1, &miner_pk, get_tip)
            .expect("Miner failed to mine a block mid-tenure");
    let burn_height = get_chain_info(&signer_test.running_nodes.conf).burn_block_height;

    info!("------------------------- Fail the BlockPushed Upload for Block N -------------------------");
    TEST_BLOCK_PUSHED_UPLOAD_FAIL.set(true);
    // Otherwise a signer's upload of N can reach the node first, and the relayer announces N to
    // the chains coordinator itself, hiding a missed announcement by the miner.
    TEST_SKIP_BLOCK_BROADCAST.set(true);
    let height_n = block_n_minus_1.header.chain_length + 1;
    submit_tx(&http_origin, &make_transfer(1));
    // The miner stores and announces N before uploading BlockPushed, so N can be processed
    // before the upload fails. Without the fix, nothing announces N and it is never processed.
    let block_n = wait_for_block_pushed_and_tip(30, height_n, &miner_pk, get_tip)
        .expect("Block N was not mined and processed");
    assert_eq!(block_n.header.parent_block_id, block_n_minus_1.block_id());

    info!("------------------------- Mine Block N+1 -------------------------");
    submit_tx(&http_origin, &make_transfer(2));
    // The miner only proposes N+1 after `broadcast()` returns for N, i.e. after the injected
    // failure fired. Without the fix, the miner keeps proposing siblings of N instead, until the
    // next Bitcoin block (which this test never mines).
    let proposed_n_1 = wait_for_block_proposal_block(30, height_n + 1, &miner_pk)
        .expect("Miner did not propose block N+1");
    TEST_BLOCK_PUSHED_UPLOAD_FAIL.set(false);
    TEST_SKIP_BLOCK_BROADCAST.set(false);
    assert_eq!(
        proposed_n_1.header.parent_block_id,
        block_n.block_id(),
        "Block N+1 was not proposed on top of block N"
    );
    let block_n_1 = wait_for_block_pushed_and_tip(30, height_n + 1, &miner_pk, get_tip)
        .expect("Block N+1 was not mined and processed");

    info!("------------------------- Verify Results -------------------------");
    assert_eq!(block_n_1.header.parent_block_id, block_n.block_id());
    assert_eq!(
        block_n_1.header.consensus_hash, tenure_start.header.consensus_hash,
        "Block N+1 should be in the same tenure as the tenure-start block"
    );
    assert_eq!(
        get_chain_info(&signer_test.running_nodes.conf).burn_block_height,
        burn_height,
        "No Bitcoin block should have been mined between block N and block N+1"
    );

    // The miner proposed exactly one block at N's height, and no signer rejected it.
    let messages = get_stackerdb_signer_messages();
    let sighashes_at_n: HashSet<_> = messages
        .iter()
        .filter_map(|(_chunk, message)| {
            let SignerMessage::BlockProposal(proposal) = message else {
                return None;
            };
            (proposal.block.header.chain_length == height_n
                && proposal.block.header.recover_miner_pk().as_ref() == Some(&miner_pk))
            .then(|| proposal.block.header.signer_signature_hash())
        })
        .collect();
    assert_eq!(
        sighashes_at_n,
        HashSet::from([block_n.header.signer_signature_hash()]),
        "The miner should have proposed exactly one block at N's height"
    );
    let rejections_at_n = messages
        .iter()
        .filter(|(_chunk, message)| {
            matches!(
                message,
                SignerMessage::BlockResponse(BlockResponse::Rejected(rejection))
                    if sighashes_at_n.contains(&rejection.signer_signature_hash)
            )
        })
        .count();
    assert_eq!(
        rejections_at_n, 0,
        "No signer should have rejected a block at N's height"
    );

    signer_test.shutdown();
}
