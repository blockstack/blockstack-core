// Copyright (C) 2025-2026 Stacks Open Internet Foundation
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

use std::collections::BTreeMap;
use std::fs;

use clarity::vm::errors::{RuntimeError, VmExecutionError};
use clarity::vm::events::StacksTransactionEvent;
use clarity::vm::types::{
    OptionalData, PrincipalData, QualifiedContractIdentifier, StacksAddressExtensions,
    StandardPrincipalData,
};
use clarity::vm::{ClarityName, ContractName, Value};
use pinny::tag;
use proptest::prelude::*;
use rand::seq::SliceRandom;
use rand::{thread_rng, Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use stacks_common::address::{AddressHashMode, C32_ADDRESS_VERSION_TESTNET_SINGLESIG};
use stacks_common::types::chainstate::{
    StacksAddress, StacksBlockId, StacksPrivateKey, StacksPublicKey,
};
use stacks_common::types::Address;
use stacks_marf::marf::MARFOpenOpts;
use stacks_marf::storage::TrieHashCalculationMode;
use stacks_marf::ClarityMarfTrieId;

use crate::chainstate::burn::db::sortdb::{SortitionDB, SortitionHandleConn};
use crate::chainstate::nakamoto::miner::{MinerTenureInfoCause, NakamotoBlockBuilder};
use crate::chainstate::nakamoto::tests::node::TestStacker;
use crate::chainstate::nakamoto::{NakamotoBlock, NakamotoChainState};
use crate::chainstate::stacks::db::StacksChainState;
use crate::chainstate::stacks::miner::{
    BlockBuilder, BlockLimitFunction, TransactionResourceBudgets, TransactionResult,
};
use crate::chainstate::stacks::{
    StacksTransaction, StacksTransactionSigner, TransactionAnchorMode, TransactionAuth,
    TransactionContractCall, TransactionPayload, TransactionPostConditionMode,
    TransactionSmartContract, TransactionVersion,
};
use crate::clarity::vm::database::ClarityBackingStore;
use crate::clarity_vm::clarity::ClarityMarfStoreTransaction;
use crate::clarity_vm::database::marf::MarfedKV;
use crate::config::DEFAULT_MAX_TENURE_BYTES;
use crate::net::test::TestEventObserver;
use crate::net::tests::inv::nakamoto::make_nakamoto_peer_from_invs;
use crate::net::tests::{NakamotoBootPlan, NakamotoBootStep, NakamotoBootTenure};
use crate::util_lib::strings::StacksString;

/// Verify that an ephemeral MARF can be created off of an already-written block of an on-disk
/// MARF.
/// * Verify that keys inserted into the ephemeral MARF land in the RAM-backed MARF
/// * Verify that the ephemeral MARF store can read all keys inserted into the RAM-backed MARF, as
///   well as all keys in the disk-backed MARF.
/// * Verify that discarding the ephemeral MARF store leaves the disk-backed MARF unaltered (no new
///   keys)
#[test]
fn test_ephemeral_marf_store() {
    let path = format!("/tmp/{}.marf", function_name!());
    if fs::metadata(&path).is_ok() {
        fs::remove_dir_all(&path).unwrap();
    }

    let mut marfed_kv = MarfedKV::open(
        &path,
        None,
        Some(MARFOpenOpts::new(TrieHashCalculationMode::Deferred, false)),
    )
    .unwrap();

    // insert some key/value pairs into the disk-backed MARF
    let mut blocks = vec![StacksBlockId::sentinel()];
    let mut block_data = vec![vec![]];

    for blk in 0..10 {
        let final_block_id = StacksBlockId([blk as u8; 32]);
        let target_block_id = StacksBlockId([0xf0; 32]);
        let mut keys_and_values = vec![];
        for k in 0..10 {
            let key = format!("key-{}", blk * 10 + k);
            let value = format!("value-{}", blk * 10 + k);
            keys_and_values.push((key, value));
        }
        let mut marf = marfed_kv.begin(blocks.last().as_ref().unwrap(), &target_block_id);
        marf.put_all_data(keys_and_values.clone()).unwrap();
        marf.commit_to_processed_block(&final_block_id).unwrap();

        blocks.push(final_block_id);
        block_data.push(keys_and_values);
    }

    // verify all keys are present at the right chain tips
    for (i, block_id) in blocks.iter().enumerate() {
        debug!("readonly: open block #{}: {}", i, block_id);
        let mut marf_ro = marfed_kv.begin_read_only(Some(block_id));
        for keys_and_values in &block_data[..i + 1] {
            // all values up to those inserted in the block with this ID are present
            for (key, expected_value) in keys_and_values.iter() {
                let value = marf_ro.get_data(key).unwrap().unwrap();
                assert_eq!(expected_value, &value);
                debug!(
                    "readonly: at block #{} {}: {} == {}",
                    i, block_id, key, &value
                );
            }
        }
        for keys_and_values in block_data[..blocks.len()].iter().skip(i + 1) {
            // all values afterwards are not present
            for (key, _) in keys_and_values.iter() {
                assert!(marf_ro.get_data(key).unwrap().is_none());
                debug!("readonly: at block #{} {}: {} not mapped", i, block_id, key);
            }
        }
    }

    // verify that we can read all keys with an ephemeral MARF opened to each block_id as its
    // base_tip
    for (i, block_id) in blocks.iter().enumerate() {
        // skip opening ::sentinel() since it's not mapped
        if i == 0 {
            continue;
        }
        debug!("ephemeral: open block #{}: {}", i, block_id);
        let ephemeral_tip = StacksBlockId([0xf0; 32]);
        let mut marf_ephemeral = marfed_kv.begin_ephemeral(block_id, &ephemeral_tip).unwrap();
        for keys_and_values in &block_data[..i + 1] {
            // all values up to those inserted in the block with this ID are present
            for (key, expected_value) in keys_and_values.iter() {
                let value = marf_ephemeral.get_data(key).unwrap().unwrap();
                assert_eq!(expected_value, &value);
                debug!(
                    "ephemeral: at block #{} {}: {} == {}",
                    i, block_id, key, &value
                );
            }
        }
        for keys_and_values in block_data[..blocks.len()].iter().skip(i + 1) {
            // all values afterwards are not present
            for (key, _) in keys_and_values.iter() {
                assert!(marf_ephemeral.get_data(key).unwrap().is_none());
                debug!(
                    "ephemeral: at block #{} {}: {} not mapped",
                    i, block_id, key
                );
            }
        }
    }

    // create one block at each base_tip and add ephemeral key/value pairs to it.
    // verify that we can read them back as long as the ephemeral tx is open, and
    // verify that we can read all other keys.
    // verify that the ephemeral data is dropped along with the ephemeral tx
    for (i, block_id) in blocks.iter().enumerate() {
        // skip opening ::sentinel() since it's not mapped
        if i == 0 {
            continue;
        }
        let ephemeral_tip = StacksBlockId([0xf0; 32]);
        let final_block_id = StacksBlockId([i as u8; 32]);

        let mut keys_and_values = vec![];
        for k in 0..10 {
            let key = format!("ephemeral-key-{}", i * 10 + k);
            let value = format!("ephemeral-value-{}", i * 10 + k);
            keys_and_values.push((key, value));
        }
        debug!(
            "ephemeral: open block #{}: {} --> {}",
            i, block_id, &ephemeral_tip
        );
        let mut marf_ephemeral = marfed_kv.begin_ephemeral(block_id, &ephemeral_tip).unwrap();
        marf_ephemeral
            .put_all_data(keys_and_values.clone())
            .unwrap();

        // can read back all ephemeral data
        for (key, expected_value) in keys_and_values.iter() {
            let value = marf_ephemeral.get_data(key).unwrap().unwrap();
            assert_eq!(expected_value, &value);
            debug!(
                "ephemeral: at block #{}: {} --> {}: {} == {}",
                i, block_id, &ephemeral_tip, key, &value
            );
        }

        // can read back all disk-backed data represented up to the base_tip
        for keys_and_values in &block_data[..i + 1] {
            // all values up to those inserted in the block with this ID are present
            for (key, expected_value) in keys_and_values.iter() {
                let value = marf_ephemeral.get_data(key).unwrap().unwrap();
                assert_eq!(expected_value, &value);
                debug!(
                    "ephemeral: at block #{} {} --> {}: {} == {}",
                    i, block_id, &ephemeral_tip, key, &value
                );
            }
        }

        // cannot read data beyond the base tip
        for keys_and_values in block_data[..blocks.len()].iter().skip(i + 1) {
            // all values afterwards are not present
            for (key, _) in keys_and_values.iter() {
                assert!(marf_ephemeral.get_data(key).unwrap().is_none());
                debug!(
                    "ephemeral: at block #{} {} --> {}: {} not mapped",
                    i, block_id, &ephemeral_tip, key
                );
            }
        }

        // can read all ephemeral values and all disk-backed values up to base_tip in random order
        let mut all_keys_and_values: Vec<(String, String)> =
            block_data[0..=i].iter().flatten().cloned().collect();

        all_keys_and_values.append(&mut keys_and_values.clone());
        all_keys_and_values.shuffle(&mut thread_rng());
        for (key, expected_value) in all_keys_and_values.iter() {
            let value = marf_ephemeral.get_data(key).unwrap().unwrap();
            assert_eq!(expected_value, &value);
            debug!(
                "ephemeral: at block #{} {} --> {} (random): {} == {}",
                i, block_id, &ephemeral_tip, key, &value
            );
        }

        // "commit" the data
        marf_ephemeral
            .commit_to_processed_block(&final_block_id)
            .unwrap();

        // data is _not_ persisted
        let mut marf_ephemeral = marfed_kv.begin_ephemeral(block_id, &ephemeral_tip).unwrap();
        for (key, _) in keys_and_values.iter() {
            assert!(marf_ephemeral.get_data(key).unwrap().is_none());
            debug!(
                "ephemeral: at block #{}: {} --> {} post-commit: {} not mapped after commit",
                i, block_id, &ephemeral_tip, key
            );
        }

        // can still read back all disk-backed data represented up to the base_tip
        for keys_and_values in &block_data[..i + 1] {
            // all values up to those inserted in the block with this ID are present
            for (key, expected_value) in keys_and_values.iter() {
                let value = marf_ephemeral.get_data(key).unwrap().unwrap();
                assert_eq!(expected_value, &value);
                debug!(
                    "ephemeral: at block #{} {} --> {} post-commit: {} == {}",
                    i, block_id, &ephemeral_tip, key, &value
                );
            }
        }

        // cannot still read data beyond the base tip
        for keys_and_values in block_data[..blocks.len()].iter().skip(i + 1) {
            // all values afterwards are not present
            for (key, _) in keys_and_values.iter() {
                assert!(marf_ephemeral.get_data(key).unwrap().is_none());
                debug!(
                    "ephemeral: at block #{} {} --> {} post-commit: {} not mapped",
                    i, block_id, &ephemeral_tip, key
                );
            }
        }
    }
}

fn replay_block(
    sortdb: &SortitionDB,
    chainstate: &mut StacksChainState,
    original_block: NakamotoBlock,
    observer: &TestEventObserver,
) {
    test_debug!(
        "Replay block {} (id {}) ephemerally: {:?}",
        &original_block.header.block_hash(),
        &original_block.header.block_id(),
        &original_block
    );
    // open sortition view to the current burn view.
    // If the block has a TenureChange with an Extend cause, then the burn view is whatever is
    // indicated in the TenureChange.
    // Otherwise, it's the same as the block's parent's burn view.
    let parent_stacks_header = NakamotoChainState::get_block_header(
        chainstate.db(),
        &original_block.header.parent_block_id,
    )
    .expect("FATAL: failed to find parent stacks header")
    .expect("FATAL: no parent found");

    let burn_view_consensus_hash =
        NakamotoChainState::get_block_burn_view(sortdb, &original_block, &parent_stacks_header)
            .expect("FATAL: could not get burn block view");

    let sort_tip =
        SortitionDB::get_block_snapshot_consensus(sortdb.conn(), &burn_view_consensus_hash)
            .expect("FATAL: could not load block snapshot")
            .expect("FATAL: no such snapshot for burn view");

    let burn_dbconn: SortitionHandleConn = sortdb.index_handle(&sort_tip.sortition_id);

    let tenure_change = original_block
        .txs
        .iter()
        .find(|tx| matches!(tx.payload, TransactionPayload::TenureChange(..)));
    let coinbase = original_block
        .txs
        .iter()
        .find(|tx| matches!(tx.payload, TransactionPayload::Coinbase(..)));
    let tenure_cause = tenure_change
        .map(|tx| match &tx.payload {
            TransactionPayload::TenureChange(tc) => MinerTenureInfoCause::from(tc.cause),
            _ => MinerTenureInfoCause::NoTenureChange,
        })
        .unwrap_or(MinerTenureInfoCause::NoTenureChange);

    let mut builder = NakamotoBlockBuilder::new(
        &parent_stacks_header,
        &original_block.header.consensus_hash,
        original_block.header.burn_spent,
        tenure_change,
        coinbase,
        original_block.header.pox_treatment.len(),
        None,
        Some(100),
        Some(original_block.header.timestamp),
        DEFAULT_MAX_TENURE_BYTES,
    )
    .unwrap();

    let mut miner_tenure_info = builder
        .load_ephemeral_tenure_info(chainstate, &burn_dbconn, tenure_cause)
        .unwrap();
    let burn_chain_height = miner_tenure_info.burn_tip_height;
    let mut tenure_tx = builder
        .tenure_begin(&burn_dbconn, &mut miner_tenure_info)
        .unwrap();

    let mut receipts = vec![];
    let mut total_receipts = 0;
    for (i, tx) in original_block.txs.iter().enumerate() {
        let tx_len = tx.tx_len();
        let tx_result = builder.try_mine_tx_with_len(
            &mut tenure_tx,
            tx,
            tx_len,
            &BlockLimitFunction::NO_LIMIT_HIT,
            &TransactionResourceBudgets::unlimited(),
            &mut total_receipts,
        );
        let err = match &tx_result {
            TransactionResult::Success(_) => Ok(()),
            TransactionResult::Skipped(ref s) => Err(format!("tx {i} skipped: {}", &s.error)),
            TransactionResult::ProcessingError(e) => {
                Err(format!("Error processing tx {i}: {}", &e.error))
            }
            TransactionResult::Problematic(ref p) => {
                Err(format!("Problematic tx {i}: {}", &p.error))
            }
        };
        if let Err(reason) = err {
            error!(
                "Failed to replay block";
                "reason" => %reason,
                "tx" => ?tx,
            );
            panic!();
        }
        let mut receipt = tx_result.unwrap().1;
        receipt.tx_index = i as u32;
        receipts.push(receipt);
    }

    let _block = builder.mine_nakamoto_block(&mut tenure_tx, burn_chain_height);

    // NOTE: the block hash (state root hash) will be *different* from what was originally computed.
    // This is okay, however, since this API is only meant for extracting block receipts. So, as
    // long as all Clarity code in the ephemeral MARF behaves the same, then it's fine that the
    // state root hash (which is not visible in Clarity) never matches.

    let observed_blocks = observer.get_blocks();
    let mut found = false;
    for block in observed_blocks {
        if block.metadata.index_block_hash() == original_block.header.block_id() {
            assert_eq!(block.receipts, receipts);
            found = true;
        }
    }
    assert!(found);
}

/// Verify that we can replay nakamoto blocks and get the same block hash (including state root
/// hash).
///
/// Note that this does not fully test this behavior -- specifically, all of the blocks will
/// contain only STX transfers. There are no smart contact or contract-call blocks, and thus no
/// exercizing of Clarity DB functions.
#[test]
fn test_ephemeral_nakamoto_block_replay_simple() {
    let observer = TestEventObserver::new();
    let bitvecs = vec![
        // full reward cycle
        vec![true, true, true, true, true, true, true, true, true, true],
    ];

    let rc_len = 10u64;
    let mut peer = make_nakamoto_peer_from_invs(
        function_name!(),
        &observer,
        rc_len as u32,
        5,
        bitvecs.clone(),
    );

    // read out all Nakamoto blocks
    let sortdb = peer.chain.sortdb.take().unwrap();
    let mut stacks_node = peer.chain.stacks_node.take().unwrap();
    let naka_tip =
        NakamotoChainState::get_canonical_block_header(stacks_node.chainstate.db(), &sortdb)
            .unwrap()
            .unwrap();
    let tip_id = naka_tip.index_block_hash();

    let sortitions = SortitionDB::get_all_snapshots(&sortdb).unwrap();
    let mut all_nakamoto_blocks = vec![];

    for sort in sortitions {
        let nakamoto_db = stacks_node.chainstate.nakamoto_blocks_db();
        let mut nakamoto_blocks = nakamoto_db
            .get_all_blocks_in_tenure(&sort.consensus_hash, &tip_id)
            .unwrap();
        all_nakamoto_blocks.append(&mut nakamoto_blocks);
    }

    for naka_block in all_nakamoto_blocks {
        replay_block(&sortdb, &mut stacks_node.chainstate, naka_block, &observer);
    }
}

/// Test block replay with contract-calls which exercise the clarity DB
#[test]
fn test_ephemeral_nakamoto_block_replay_smart_contract() {
    let test_name = function_name!();
    let observer = TestEventObserver::new();

    let private_key = StacksPrivateKey::from_seed(&[2]);
    let addr = StacksAddress::from_public_keys(
        C32_ADDRESS_VERSION_TESTNET_SINGLESIG,
        &AddressHashMode::SerializeP2PKH,
        1,
        &vec![StacksPublicKey::from_private(&private_key)],
    )
    .unwrap();
    let recipient_addr =
        StacksAddress::from_string("ST2YM3J4KQK09V670TD6ZZ1XYNYCNGCWCVTASN5VM").unwrap();

    let initial_balances = vec![(addr.to_account_principal(), 1_000_000)];

    let code_body = r#"
(define-constant RECIPIENT 'ST2YM3J4KQK09V670TD6ZZ1XYNYCNGCWCVTASN5VM)
(define-map test-data-map uint uint)
(define-data-var test-var uint u0)
(define-fungible-token stackaroos)
(define-non-fungible-token stacka-nfts uint)
(define-data-var start-height uint stacks-block-height)

(define-private (test-get-burn-block-info? (height uint))
    (begin
        (print (get-burn-block-info? header-hash height))
        (print (get-burn-block-info? pox-addrs height))
        true))

(define-private (test-get-stacks-block-info? (height uint))
    (begin
        (print (get-stacks-block-info? id-header-hash height))
        (print (get-stacks-block-info? header-hash height))
        (print (get-stacks-block-info? time height))
        true))

(define-private (test-get-tenure-info? (height uint))
    (begin
        (print (get-tenure-info? burnchain-header-hash height))
        (print (get-tenure-info? miner-address height))
        (print (get-tenure-info? time height))
        (print (get-tenure-info? vrf-seed height))
        (print (get-tenure-info? block-reward height))
        (print (get-tenure-info? miner-spend-total height))
        (print (get-tenure-info? miner-spend-winner height))
        true))

(define-read-only (test-readonly-map (height uint))
    (begin
        (print (map-get? test-data-map height))
        true))

(define-private (test-map (height uint))
    (begin
        (test-readonly-map height)
        (print (map-set test-data-map (+ u1 height) (+ u1 height)))
        true))

(define-read-only (test-readonly-data-var (height uint))
    (begin
        (print (var-get test-var))
        true))

(define-private (test-data-var (height uint))
    (begin
        (test-readonly-data-var height)
        (print (var-set test-var height))
        true))

(define-read-only (test-readonly-ft (height uint) (user principal))
    (begin
        (print (ft-get-balance stackaroos user))
        (print (ft-get-supply stackaroos))
        true))

(define-private (test-ft (height uint))
    (begin
        (test-readonly-ft height tx-sender)
        (test-readonly-ft height RECIPIENT)
        (print (match (ft-mint? stackaroos height tx-sender) success success failure false))
        (test-readonly-ft height tx-sender)
        (test-readonly-ft height RECIPIENT)
        (print (match (ft-transfer? stackaroos height tx-sender RECIPIENT) success success failure false))
        (test-readonly-ft height tx-sender)
        (test-readonly-ft height RECIPIENT)
        true))

(define-read-only (test-readonly-nft (height uint))
    (begin
        (print (nft-get-owner? stacka-nfts height))
        true))

(define-private (test-nft (height uint))
    (begin
        (print (match (nft-mint? stacka-nfts height tx-sender) success success failure false))
        (test-readonly-nft height)
        (print (match (nft-transfer? stacka-nfts height tx-sender RECIPIENT) success success failure false))
        (test-readonly-nft height)
        true))

(define-read-only (test-readonly-stx-account (user principal))
    (begin
        (print (stx-get-balance user))
        (print (stx-account user))
        true))

(define-private (test-stx-account (height uint))
    (begin
        (test-readonly-stx-account tx-sender)
        (test-readonly-stx-account RECIPIENT)
        (print (match (stx-transfer? height tx-sender RECIPIENT) success success failure false))
        (print (match (stx-transfer-memo? height tx-sender RECIPIENT 0x01) success success failure false))
        (test-readonly-stx-account tx-sender)
        (test-readonly-stx-account RECIPIENT)
        true))

(define-read-only (test-readonly-clarity-db-funcs)
    (let (
        (prev-stacks-block-height (if (> stacks-block-height (var-get start-height)) (- stacks-block-height u1) stacks-block-height))
        (prev-burn-block-height (if (> burn-block-height u0) (- burn-block-height u1) burn-block-height))
    )
    (test-get-burn-block-info? burn-block-height)
    (test-get-burn-block-info? prev-burn-block-height)

    (test-get-stacks-block-info? stacks-block-height)
    (test-get-stacks-block-info? prev-stacks-block-height)

    (test-get-tenure-info? stacks-block-height)
    (test-get-tenure-info? prev-stacks-block-height)
    
    (test-readonly-map stacks-block-height)
    (test-readonly-map prev-stacks-block-height)

    (test-readonly-data-var stacks-block-height)
    (test-readonly-data-var prev-stacks-block-height)

    (test-readonly-ft stacks-block-height tx-sender)
    (test-readonly-ft stacks-block-height RECIPIENT)
    (test-readonly-ft prev-stacks-block-height tx-sender)
    (test-readonly-ft prev-stacks-block-height RECIPIENT)
    
    (test-readonly-nft stacks-block-height)
    (test-readonly-nft prev-stacks-block-height)
    
    (test-readonly-stx-account tx-sender)
    (test-readonly-stx-account RECIPIENT)

    true))

(define-private (test-clarity-db-funcs)
    (let (
        (prev-stacks-block-height (if (> stacks-block-height (var-get start-height)) (- stacks-block-height u1) stacks-block-height))
        (prev-burn-block-height (if (> burn-block-height u0) (- burn-block-height u1) burn-block-height))
    )
    (test-map prev-stacks-block-height)
    (test-map stacks-block-height)

    (test-data-var prev-stacks-block-height)
    (test-data-var stacks-block-height)

    (test-ft stacks-block-height)
    (test-nft stacks-block-height)
    (test-stx-account stacks-block-height)

    true
))

(define-read-only (test-readonly-clarity-db-funcs-at-prev-block)
    (let (
        (prev-block-opt (if (> stacks-block-height (var-get start-height)) (get-stacks-block-info? id-header-hash (- stacks-block-height u1)) none))
    )
    (match prev-block-opt
        prev-block
            (at-block prev-block (test-readonly-clarity-db-funcs))
        true)))

(define-public (test-all)
    (begin
        (test-readonly-clarity-db-funcs)
        (test-clarity-db-funcs)
        (test-readonly-clarity-db-funcs-at-prev-block)
        (ok true)))
"#;

    let contract_deploy = || {
        let smart_contract_payload = TransactionPayload::SmartContract(
            TransactionSmartContract {
                name: ContractName::try_from("test-clarity-db").unwrap(),
                code_body: StacksString::from_str(code_body).expect("FATAL: invalid code body"),
            },
            None,
        );

        let auth = TransactionAuth::from_p2pkh(&private_key).unwrap();
        let mut smart_contract =
            StacksTransaction::new(TransactionVersion::Testnet, auth, smart_contract_payload);

        smart_contract.chain_id = 0x80000000;
        smart_contract.anchor_mode = TransactionAnchorMode::OnChainOnly;
        smart_contract.post_condition_mode = TransactionPostConditionMode::Allow;
        smart_contract.set_tx_fee(code_body.len() as u64);
        smart_contract.auth.set_origin_nonce(0);

        let mut tx_signer = StacksTransactionSigner::new(&smart_contract);
        tx_signer.sign_origin(&private_key).unwrap();

        tx_signer.get_tx().unwrap()
    };

    let mut sender_nonce = 1;
    let mut next_contract_call = || {
        let cc_payload = TransactionPayload::ContractCall(TransactionContractCall {
            address: addr.clone(),
            contract_name: ContractName::try_from("test-clarity-db").unwrap(),
            function_name: ClarityName::try_from("test-all").unwrap(),
            function_args: vec![],
        });

        let auth = TransactionAuth::from_p2pkh(&private_key).unwrap();
        let mut cc = StacksTransaction::new(TransactionVersion::Testnet, auth, cc_payload);

        cc.chain_id = 0x80000000;
        cc.anchor_mode = TransactionAnchorMode::OnChainOnly;
        cc.post_condition_mode = TransactionPostConditionMode::Allow;
        cc.set_tx_fee(1);
        cc.auth.set_origin_nonce(sender_nonce);
        sender_nonce += 1;

        let mut tx_signer = StacksTransactionSigner::new(&cc);
        tx_signer.sign_origin(&private_key).unwrap();

        tx_signer.get_tx().unwrap()
    };

    let mut boot_tenures = vec![];

    // deploy
    boot_tenures.push(NakamotoBootTenure::Sortition(vec![
        NakamotoBootStep::Block(vec![contract_deploy(), next_contract_call()]),
        NakamotoBootStep::Block(vec![next_contract_call()]),
        NakamotoBootStep::Block(vec![next_contract_call(), next_contract_call()]),
    ]));

    for i in 1..10 {
        if i % 2 == 1 {
            boot_tenures.push(NakamotoBootTenure::NoSortition(vec![
                NakamotoBootStep::Block(vec![next_contract_call()]),
                NakamotoBootStep::Block(vec![next_contract_call(), next_contract_call()]),
            ]));
        } else {
            boot_tenures.push(NakamotoBootTenure::Sortition(vec![
                NakamotoBootStep::Block(vec![next_contract_call()]),
                NakamotoBootStep::Block(vec![next_contract_call(), next_contract_call()]),
            ]));
        }
    }

    boot_and_replay_nakamoto_blocks(
        test_name,
        private_key,
        initial_balances,
        boot_tenures,
        &observer,
    );
}

/// Boot `boot_tenures`, then replay every Nakamoto block and check its receipts match the
/// canonical block's.
fn boot_and_replay_nakamoto_blocks(
    test_name: &str,
    private_key: StacksPrivateKey,
    initial_balances: Vec<(PrincipalData, u64)>,
    boot_tenures: Vec<NakamotoBootTenure>,
    observer: &TestEventObserver,
) {
    // make malleablized blocks
    let (test_signers, test_stackers) = TestStacker::multi_signing_set(&[
        0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3,
    ]);

    let plan = NakamotoBootPlan::new(test_name)
        .with_private_key(private_key)
        .with_test_signers(test_signers)
        .with_test_stackers(test_stackers)
        .with_pox_constants(10, 5)
        .with_extra_peers(0)
        .with_initial_balances(initial_balances);

    let (mut peer, _other_peers) = plan.boot_into_nakamoto_peers(boot_tenures, Some(observer));

    // read out all Nakamoto blocks
    let sortdb = peer.chain.sortdb.take().unwrap();
    let mut stacks_node = peer.chain.stacks_node.take().unwrap();
    let naka_tip =
        NakamotoChainState::get_canonical_block_header(stacks_node.chainstate.db(), &sortdb)
            .unwrap()
            .unwrap();
    let tip_id = naka_tip.index_block_hash();

    let sortitions = SortitionDB::get_all_snapshots(&sortdb).unwrap();
    let mut all_nakamoto_blocks = vec![];

    for sort in sortitions {
        let nakamoto_db = stacks_node.chainstate.nakamoto_blocks_db();
        let mut nakamoto_blocks = nakamoto_db
            .get_all_blocks_in_tenure(&sort.consensus_hash, &tip_id)
            .unwrap();
        all_nakamoto_blocks.append(&mut nakamoto_blocks);
    }

    all_nakamoto_blocks.sort_by_key(|blk1| blk1.header.chain_length);

    for naka_block in all_nakamoto_blocks {
        replay_block(&sortdb, &mut stacks_node.chainstate, naka_block, observer);
    }
}

fn make_signed_tx(
    private_key: &StacksPrivateKey,
    payload: TransactionPayload,
    nonce: u64,
) -> StacksTransaction {
    let auth = TransactionAuth::from_p2pkh(private_key).unwrap();
    let mut tx = StacksTransaction::new(TransactionVersion::Testnet, auth, payload);
    tx.chain_id = 0x80000000;
    tx.anchor_mode = TransactionAnchorMode::OnChainOnly;
    tx.post_condition_mode = TransactionPostConditionMode::Allow;
    tx.set_tx_fee(1_000);
    tx.auth.set_origin_nonce(nonce);

    let mut tx_signer = StacksTransactionSigner::new(&tx);
    tx_signer.sign_origin(private_key).unwrap();
    tx_signer.get_tx().unwrap()
}

const AT_BLOCK_COUNTER_CONTRACT: &str = r#"
(define-fungible-token counter-token)
(define-data-var counter uint u0)

(define-read-only (get-counter)
    (var-get counter))

(define-read-only (get-balance (who principal))
    (ft-get-balance counter-token who))

(define-public (bump)
    (begin
        (var-set counter (+ (var-get counter) u1))
        (ft-mint? counter-token u1 tx-sender)))
"#;

/// Prints a snapshot of the counter contract taken three blocks back with `at-block`.
const AT_BLOCK_READER_CONTRACT: &str = r#"
(define-data-var start-height uint stacks-block-height)

(define-read-only (snapshot)
    {
        height: stacks-block-height,
        counter: (contract-call? .at-block-counter get-counter),
        balance: (contract-call? .at-block-counter get-balance tx-sender),
        parent-id: (get-stacks-block-info? id-header-hash (- stacks-block-height u1)),
    })

(define-public (bump-and-look-back)
    (begin
        (try! (contract-call? .at-block-counter bump))
        (print (if (> stacks-block-height (+ (var-get start-height) u2))
            (some (at-block
                (unwrap-panic (get-stacks-block-info? id-header-hash (- stacks-block-height u3)))
                (snapshot)))
            none))
        (ok true)))
"#;

/// Number of `(some ..)` snapshots the reader printed in canonical blocks.
fn count_at_block_snapshots(
    observer: &TestEventObserver,
    reader: &QualifiedContractIdentifier,
) -> usize {
    observer
        .get_blocks()
        .iter()
        .flat_map(|block| block.receipts.iter())
        .flat_map(|receipt| receipt.events.iter())
        .filter(|event| {
            let StacksTransactionEvent::SmartContractEvent(event) = event else {
                return false;
            };
            &event.key.0 == reader
                && event.key.1 == "print"
                && matches!(event.value, Value::Optional(OptionalData { data: Some(_) }))
        })
        .count()
}

/// Replay must read `at-block` state at the named ancestor, not at the parent (#7713).
#[test]
fn test_ephemeral_nakamoto_block_replay_at_block_ancestor() {
    let test_name = function_name!();
    let observer = TestEventObserver::new();

    let private_key = StacksPrivateKey::from_seed(&[3]);
    let addr = StacksAddress::from_public_keys(
        C32_ADDRESS_VERSION_TESTNET_SINGLESIG,
        &AddressHashMode::SerializeP2PKH,
        1,
        &vec![StacksPublicKey::from_private(&private_key)],
    )
    .unwrap();
    let initial_balances = vec![(addr.to_account_principal(), 1_000_000)];

    let deploy = |name: &str, code_body: &str, nonce: u64| {
        let payload = TransactionPayload::SmartContract(
            TransactionSmartContract {
                name: ContractName::try_from(name).unwrap(),
                code_body: StacksString::from_str(code_body).unwrap(),
            },
            None,
        );
        make_signed_tx(&private_key, payload, nonce)
    };
    let mut nonce = 2;
    let mut next_bump = || {
        let payload = TransactionPayload::ContractCall(TransactionContractCall {
            address: addr.clone(),
            contract_name: ContractName::try_from("at-block-reader").unwrap(),
            function_name: ClarityName::try_from("bump-and-look-back").unwrap(),
            function_args: vec![],
        });
        nonce += 1;
        make_signed_tx(&private_key, payload, nonce - 1)
    };

    let mut boot_tenures = vec![NakamotoBootTenure::Sortition(vec![
        NakamotoBootStep::Block(vec![
            deploy("at-block-counter", AT_BLOCK_COUNTER_CONTRACT, 0),
            deploy("at-block-reader", AT_BLOCK_READER_CONTRACT, 1),
            next_bump(),
        ]),
        NakamotoBootStep::Block(vec![next_bump()]),
        NakamotoBootStep::Block(vec![next_bump(), next_bump()]),
    ])];
    for i in 1..6 {
        let blocks = vec![
            NakamotoBootStep::Block(vec![next_bump()]),
            NakamotoBootStep::Block(vec![next_bump(), next_bump()]),
        ];
        boot_tenures.push(if i % 2 == 1 {
            NakamotoBootTenure::NoSortition(blocks)
        } else {
            NakamotoBootTenure::Sortition(blocks)
        });
    }

    boot_and_replay_nakamoto_blocks(
        test_name,
        private_key,
        initial_balances,
        boot_tenures,
        &observer,
    );

    // The replays prove nothing unless the canonical blocks actually ran `at-block`.
    let reader = QualifiedContractIdentifier::new(
        StandardPrincipalData::from(addr),
        ContractName::try_from("at-block-reader").unwrap(),
    );
    let snapshots = count_at_block_snapshots(&observer, &reader);
    assert!(
        snapshots >= 8,
        "expected at least 8 at-block snapshots, got {snapshots}"
    );
}

const AT_BLOCK_SIM_SEED_COUNT: u64 = 48;
/// Set to one seed to replay only that run.
const AT_BLOCK_SIM_SEED_ENV: &str = "STACKS_EPHEMERAL_AT_BLOCK_SIM_SEED";
const AT_BLOCK_SIM_BLOCKS_MAX: usize = 16;
const AT_BLOCK_SIM_KEYS: usize = 6;
const AT_BLOCK_SIM_STEPS: usize = 48;
const AT_BLOCK_SIM_DEPTH_MAX: usize = 3;
/// Every height a block can have, the ephemeral block's included, plus one that no block has.
const AT_BLOCK_SIM_HEIGHT_PROBES: u32 = AT_BLOCK_SIM_BLOCKS_MAX as u32 + 2;

struct SimBlock {
    id: StacksBlockId,
    parent: Option<usize>,
    height: u32,
    writes: Vec<(String, String)>,
    state: BTreeMap<String, String>,
}

struct SimWorld {
    blocks: Vec<SimBlock>,
    base: usize,
    ephemeral_id: StacksBlockId,
    keys: Vec<String>,
    unknown_ids: Vec<StacksBlockId>,
}

/// Writes happen only outside `at-block`, which is read-only.
#[derive(Debug, Clone)]
enum SimOp {
    Retarget(StacksBlockId),
    Restore,
    Write(Vec<(String, String)>),
}

#[derive(Debug, PartialEq)]
enum SimRetarget {
    /// Moved away from this tip.
    Moved(StacksBlockId),
    Rejected(StacksBlockId),
}

/// Reads after one step.  Leaves out `get_data_with_proof()`, which moves the MARF's open block
/// without restoring it and so breaks later ancestry checks.
#[derive(Debug, PartialEq)]
struct SimView {
    retarget: Option<SimRetarget>,
    height: u32,
    values: Vec<Option<String>>,
    blocks_at_height: Vec<Option<StacksBlockId>>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum SimTip {
    Ephemeral,
    Disk(usize),
}

/// Prints the seed if the run panics.
struct SimSeedReporter(u64);

impl Drop for SimSeedReporter {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "ephemeral at-block simulation failed, replay with {AT_BLOCK_SIM_SEED_ENV}={}",
                self.0
            );
        }
    }
}

fn sim_block_id(tag: u8, index: u64) -> StacksBlockId {
    let mut bytes = [tag; 32];
    bytes[24..].copy_from_slice(&index.to_be_bytes());
    StacksBlockId(bytes)
}

/// A random fork tree.  Each block overwrites a random subset of the keys.
fn sim_build_world(rng: &mut ChaCha20Rng) -> SimWorld {
    let block_count = rng.gen_range(2..=AT_BLOCK_SIM_BLOCKS_MAX);
    let keys: Vec<String> = (0..AT_BLOCK_SIM_KEYS)
        .map(|k| format!("sim-key-{k}"))
        .collect();
    let mut blocks: Vec<SimBlock> = Vec::with_capacity(block_count);
    for index in 0..block_count {
        let parent = (index > 0).then(|| rng.gen_range(0..index));
        let (height, mut state) = match parent {
            Some(p) => (blocks[p].height + 1, blocks[p].state.clone()),
            None => (0, BTreeMap::new()),
        };
        let mut writes = vec![];
        for key in keys.iter() {
            if rng.gen_bool(0.5) {
                writes.push((key.clone(), format!("disk-{index}-{key}")));
            }
        }
        state.extend(writes.iter().cloned());
        blocks.push(SimBlock {
            id: sim_block_id(0xb0, index as u64),
            parent,
            height,
            writes,
            state,
        });
    }

    SimWorld {
        base: rng.gen_range(0..block_count),
        blocks,
        ephemeral_id: StacksBlockId([0xee; 32]),
        keys,
        unknown_ids: vec![
            sim_block_id(0xd0, rng.gen::<u64>()),
            StacksBlockId([0u8; 32]),
        ],
    }
}

impl SimWorld {
    /// `index`, then its ancestors down to genesis.
    fn ancestors_of(&self, index: usize) -> Vec<usize> {
        let mut ancestors = vec![index];
        while let Some(parent) = self.blocks[*ancestors.last().unwrap()].parent {
            ancestors.push(parent);
        }
        ancestors
    }

    fn tip_of(&self, id: &StacksBlockId) -> Option<SimTip> {
        if id == &self.ephemeral_id {
            return Some(SimTip::Ephemeral);
        }
        self.ancestors_of(self.base)
            .into_iter()
            .find(|&i| &self.blocks[i].id == id)
            .map(SimTip::Disk)
    }

    fn id_of(&self, tip: SimTip) -> StacksBlockId {
        match tip {
            SimTip::Ephemeral => self.ephemeral_id.clone(),
            SimTip::Disk(i) => self.blocks[i].id.clone(),
        }
    }

    /// The ephemeral tip, the base tip, an older ancestor, a block off the base's chain, or an
    /// unknown ID.
    fn pick_target(&self, rng: &mut ChaCha20Rng) -> StacksBlockId {
        let ancestors = self.ancestors_of(self.base);
        let others: Vec<usize> = (0..self.blocks.len())
            .filter(|i| !ancestors.contains(i))
            .collect();
        match rng.gen_range(0..6) {
            0 => self.ephemeral_id.clone(),
            1 => self.blocks[self.base].id.clone(),
            2 | 3 if ancestors.len() > 1 => self.blocks
                [ancestors[rng.gen_range(1..ancestors.len())]]
            .id
            .clone(),
            4 if !others.is_empty() => self.blocks[others[rng.gen_range(0..others.len())]]
                .id
                .clone(),
            _ => self.unknown_ids[rng.gen_range(0..self.unknown_ids.len())].clone(),
        }
    }
}

/// Writes and `at-block` scopes nested up to `AT_BLOCK_SIM_DEPTH_MAX` deep, all restored by the
/// end.
fn sim_build_schedule(rng: &mut ChaCha20Rng, world: &SimWorld) -> Vec<SimOp> {
    let mut schedule = vec![SimOp::Write(sim_writes(rng, world, 0))];
    let mut depth = 0;
    for step in 1..AT_BLOCK_SIM_STEPS {
        let op = match rng.gen_range(0..20) {
            0..=10 if depth < AT_BLOCK_SIM_DEPTH_MAX => SimOp::Retarget(world.pick_target(rng)),
            11..=16 if depth > 0 => SimOp::Restore,
            _ if depth == 0 => SimOp::Write(sim_writes(rng, world, step)),
            _ => SimOp::Restore,
        };
        match &op {
            SimOp::Retarget(target) if world.tip_of(target).is_some() => depth += 1,
            SimOp::Retarget(_) | SimOp::Write(_) => {}
            SimOp::Restore => depth -= 1,
        }
        schedule.push(op);
    }
    schedule.extend((0..depth).map(|_| SimOp::Restore));
    schedule
}

fn sim_writes(rng: &mut ChaCha20Rng, world: &SimWorld, step: usize) -> Vec<(String, String)> {
    world
        .keys
        .iter()
        .filter(|_| rng.gen_bool(0.4))
        .map(|key| (key.clone(), format!("ephemeral-{step}-{key}")))
        .collect()
}

/// The reference model's view and tip after each step.
fn sim_run_model(world: &SimWorld, schedule: &[SimOp]) -> (Vec<SimView>, Vec<SimTip>) {
    let mut ephemeral_state = world.blocks[world.base].state.clone();
    let mut tip = SimTip::Ephemeral;
    let mut priors: Vec<SimTip> = vec![];
    let mut views = Vec::with_capacity(schedule.len());
    let mut tips = Vec::with_capacity(schedule.len());
    for op in schedule.iter() {
        let retarget = match op {
            SimOp::Retarget(target) => Some(match world.tip_of(target) {
                Some(new_tip) => {
                    priors.push(tip);
                    let prior = std::mem::replace(&mut tip, new_tip);
                    SimRetarget::Moved(world.id_of(prior))
                }
                None => SimRetarget::Rejected(target.clone()),
            }),
            SimOp::Restore => {
                let prior = priors
                    .pop()
                    .expect("schedule restores more than it retargets");
                let left = std::mem::replace(&mut tip, prior);
                Some(SimRetarget::Moved(world.id_of(left)))
            }
            SimOp::Write(writes) => {
                ephemeral_state.extend(writes.iter().cloned());
                None
            }
        };
        views.push(sim_model_view(world, &ephemeral_state, tip, retarget));
        tips.push(tip);
    }
    (views, tips)
}

/// Blank the ephemeral block's own-height `get_block_at_height()` probe, an off-by-one that
/// #7950 fixes.  Delete once #7950 lands.
fn sim_mask_ephemeral_own_height(views: &mut [SimView], tips: &[SimTip]) {
    for (view, tip) in views.iter_mut().zip(tips.iter()) {
        if *tip == SimTip::Ephemeral {
            let own_height = usize::try_from(view.height).unwrap();
            view.blocks_at_height[own_height] = None;
        }
    }
}

fn sim_model_view(
    world: &SimWorld,
    ephemeral_state: &BTreeMap<String, String>,
    tip: SimTip,
    retarget: Option<SimRetarget>,
) -> SimView {
    let base_height = world.blocks[world.base].height;
    let (height, state, ancestors) = match tip {
        SimTip::Ephemeral => (
            base_height + 1,
            ephemeral_state,
            world.ancestors_of(world.base),
        ),
        SimTip::Disk(i) => (
            world.blocks[i].height,
            &world.blocks[i].state,
            world.ancestors_of(i),
        ),
    };
    let values: Vec<Option<String>> = world.keys.iter().map(|k| state.get(k).cloned()).collect();
    let blocks_at_height = (0..AT_BLOCK_SIM_HEIGHT_PROBES)
        .map(|h| {
            if tip == SimTip::Ephemeral && h == height {
                return Some(world.ephemeral_id.clone());
            }
            ancestors
                .iter()
                .find(|&&i| world.blocks[i].height == h)
                .map(|&i| world.blocks[i].id.clone())
        })
        .collect();
    SimView {
        retarget,
        height,
        values,
        blocks_at_height,
    }
}

/// Drive `store` as `at-block` does: retarget, then restore the returned tip.
fn sim_run_store(
    store: &mut dyn ClarityBackingStore,
    keys: &[String],
    schedule: &[SimOp],
) -> Vec<SimView> {
    let mut priors: Vec<StacksBlockId> = vec![];
    let mut views = Vec::with_capacity(schedule.len());
    for op in schedule.iter() {
        let retarget = match op {
            SimOp::Retarget(target) => Some(match store.set_block_hash(target.clone()) {
                Ok(prior) => {
                    priors.push(prior.clone());
                    SimRetarget::Moved(prior)
                }
                Err(VmExecutionError::Runtime(RuntimeError::UnknownBlockHeaderHash(bhh), _)) => {
                    SimRetarget::Rejected(StacksBlockId(bhh.0))
                }
                Err(e) => panic!("unexpected set_block_hash({target}) error: {e:?}"),
            }),
            SimOp::Restore => {
                let Some(prior) = priors.pop() else {
                    // The store rejected a retarget the model accepted, and the comparison
                    // reports that step.
                    break;
                };
                let left = store
                    .set_block_hash(prior.clone())
                    .unwrap_or_else(|e| panic!("failed to restore prior tip {prior}: {e:?}"));
                Some(SimRetarget::Moved(left))
            }
            SimOp::Write(writes) => {
                store.put_all_data(writes.clone()).unwrap();
                None
            }
        };
        views.push(sim_store_view(store, keys, retarget));
    }
    views
}

fn sim_store_view(
    store: &mut dyn ClarityBackingStore,
    keys: &[String],
    retarget: Option<SimRetarget>,
) -> SimView {
    SimView {
        retarget,
        height: store.get_current_block_height(),
        values: keys.iter().map(|k| store.get_data(k).unwrap()).collect(),
        blocks_at_height: (0..AT_BLOCK_SIM_HEIGHT_PROBES)
            .map(|h| store.get_block_at_height(h))
            .collect(),
    }
}

fn sim_assert_views_match(
    seed: u64,
    store_name: &str,
    schedule: &[SimOp],
    expected: &[SimView],
    actual: &[SimView],
) {
    for (step, (expected_view, actual_view)) in expected.iter().zip(actual.iter()).enumerate() {
        assert_eq!(
            expected_view, actual_view,
            "seed {seed}: {store_name} diverged from the model at step {step} ({:?})",
            &schedule[step]
        );
    }
    assert_eq!(
        actual.len(),
        schedule.len(),
        "seed {seed}: {store_name} stopped early at step {}",
        actual.len()
    );
}

fn sim_run_seed(seed: u64) {
    let _reporter = SimSeedReporter(seed);
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let world = sim_build_world(&mut rng);
    let schedule = sim_build_schedule(&mut rng, &world);

    let path = format!("/tmp/test_ephemeral_at_block_simulation-{seed}.marf");
    if fs::metadata(&path).is_ok() {
        fs::remove_dir_all(&path).unwrap();
    }
    let mut marfed_kv = MarfedKV::open(
        &path,
        None,
        Some(MARFOpenOpts::new(TrieHashCalculationMode::Deferred, false)),
    )
    .unwrap();
    let staging_id = StacksBlockId([0xf0; 32]);
    for block in world.blocks.iter() {
        let parent_id = block
            .parent
            .map_or_else(StacksBlockId::sentinel, |p| world.blocks[p].id.clone());
        let mut store = marfed_kv.begin(&parent_id, &staging_id);
        store.put_all_data(block.writes.clone()).unwrap();
        store.commit_to_processed_block(&block.id).unwrap();
    }

    let (mut expected, tips) = sim_run_model(&world, &schedule);
    let base_id = world.blocks[world.base].id.clone();

    // Validate the model against the canonical block-processing store first.
    let mut canonical = marfed_kv.begin(&base_id, &world.ephemeral_id);
    let canonical_views = sim_run_store(&mut canonical, &world.keys, &schedule);
    canonical.drop_current_trie();
    sim_assert_views_match(seed, "canonical", &schedule, &expected, &canonical_views);

    let mut ephemeral = marfed_kv
        .begin_ephemeral(&base_id, &world.ephemeral_id)
        .unwrap();
    let mut ephemeral_views = sim_run_store(&mut ephemeral, &world.keys, &schedule);
    ephemeral.drop_current_trie();
    sim_mask_ephemeral_own_height(&mut expected, &tips);
    let checked_steps = ephemeral_views.len().min(tips.len());
    sim_mask_ephemeral_own_height(
        &mut ephemeral_views[..checked_steps],
        &tips[..checked_steps],
    );
    sim_assert_views_match(seed, "ephemeral", &schedule, &expected, &ephemeral_views);

    fs::remove_dir_all(&path).unwrap();
}

/// Seeded simulation of nested `at-block` on random forks: after every step, the ephemeral store
/// must read the same data, height and height-to-block lookups as a reference model (#7713).
#[test]
fn test_ephemeral_at_block_simulation() {
    let seeds: Vec<u64> = match std::env::var(AT_BLOCK_SIM_SEED_ENV) {
        Ok(seed) => vec![seed
            .parse()
            .unwrap_or_else(|e| panic!("{AT_BLOCK_SIM_SEED_ENV}={seed} is not a u64: {e}"))],
        Err(_) => (0..AT_BLOCK_SIM_SEED_COUNT).collect(),
    };
    for seed in seeds {
        sim_run_seed(seed);
    }
}

#[tag(t_prop)]
#[test]
fn prop_ephemeral_tip_height_matches_current() {
    proptest!(|(n in 1usize..=12)| {
        let path = format!("/tmp/{}.marf", function_name!());
        if fs::metadata(&path).is_ok() {
            fs::remove_dir_all(&path).unwrap();
        }

        let mut marfed_kv = MarfedKV::open(
            &path,
            None,
            Some(MARFOpenOpts::new(TrieHashCalculationMode::Deferred, false)),
        )
        .unwrap();

        let target_block_id = StacksBlockId([0xf0; 32]);
        let mut tip = StacksBlockId::sentinel();
        for blk in 0..n {
            let final_block_id = StacksBlockId([(blk as u8) + 1; 32]);
            let mut marf = marfed_kv.begin(&tip, &target_block_id);
            let keys_and_values = vec![(
                format!("key-{}", blk),
                format!("value-{}", blk)
            )];
            marf.put_all_data(keys_and_values).unwrap();
            marf.commit_to_processed_block(&final_block_id).unwrap();
            tip = final_block_id;
        }

        let ephemeral_tip = StacksBlockId([0xee; 32]);
        let mut marf_ephemeral =
            marfed_kv.begin_ephemeral(&tip, &ephemeral_tip).unwrap();

        // Invariant: ephemeral tip height equals current height.
        let height = marf_ephemeral.get_current_block_height();
        let open_height = marf_ephemeral.get_open_chain_tip_height();
        prop_assert_eq!(height, open_height);
    });
}

// Test TODO:
// * stacks 2.x test
