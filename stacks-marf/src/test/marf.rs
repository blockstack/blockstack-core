// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2026 Stacks Open Internet Foundation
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

use std::assert_matches;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use stacks_common::types::chainstate::{BlockHeaderHash, StacksBlockId, TrieHash};
use stacks_common::util::hash::to_hex;

use crate::blob_layout::READER_PREFIX_LEN;
use crate::marf::{
    MARFOpenOpts, MarfConnection, BLOCK_HASH_TO_HEIGHT_MAPPING_KEY,
    BLOCK_HEIGHT_TO_HASH_MAPPING_KEY, MARF, OWN_BLOCK_HEIGHT_KEY,
};
use crate::node::{TrieNodeID, TrieNodeType, TriePtr};
use crate::storage::{TrieFileStorage, TrieHashCalculationMode, TrieStorageConnection};
use crate::test::{
    make_node4_path, make_node_path, merkle_test_marf, merkle_test_marf_key_value, opts,
};
use crate::{trie_sql, ClarityMarfTrieId, Error, MARFValue, TrieLeaf};

#[test]
fn marf_insert_different_leaf_same_block_100() {
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        test_debug!("With {:?}", &marf_opts);
        let f = TrieFileStorage::new_memory(marf_opts).unwrap();

        let block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
        let mut marf = MARF::from_storage(f);
        marf.begin(&BlockHeaderHash::sentinel(), &block_header)
            .unwrap();

        let path_bytes = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let path = TrieHash::from_bytes(&path_bytes).unwrap();

        for i in 0..100 {
            let value = TrieLeaf::new(&[], &[i as u8; 40]);
            marf.insert_raw(path, value).unwrap();
        }

        debug!("---------");
        debug!("MARF gets");
        debug!("---------");

        let value = TrieLeaf::new(&[], &[99; 40]);
        let leaf = MARF::get_path(&mut marf.borrow_storage_backend(), &block_header, &path)
            .unwrap()
            .unwrap();

        assert_eq!(leaf.data.to_vec(), [99; 40].to_vec());
        assert_eq!(marf.borrow_storage_backend().get_cur_block(), block_header);

        if marf.borrow_storage_backend().hash_calculation_mode == TrieHashCalculationMode::Deferred
        {
            // materialize all hashes
            marf.commit().unwrap();
        }
        merkle_test_marf(
            &mut marf.borrow_storage_backend(),
            &block_header,
            &path_bytes,
            &[99; 40],
            None,
        );

        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

#[test]
fn marf_insert_different_leaf_different_path_different_block_100() {
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        test_debug!("With {:?}", &marf_opts);
        let f = TrieFileStorage::new_memory(marf_opts).unwrap();

        let block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
        let mut marf = MARF::from_storage(f);
        marf.begin(&BlockHeaderHash::sentinel(), &block_header)
            .unwrap();

        for i in 0..100 {
            debug!("insert {}", i);
            let block_header = BlockHeaderHash::from_bytes(&[i + 1; 32]).unwrap();
            let path_bytes = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, i,
            ];
            marf.commit().unwrap();
            marf.begin(&BlockHeaderHash::sentinel(), &block_header)
                .unwrap();
            let path = TrieHash::from_bytes(&path_bytes).unwrap();
            let value = TrieLeaf::new(&[], &[i; 40]);
            marf.insert_raw(path, value).unwrap();
        }

        let mut committed = false;
        if marf.borrow_storage_backend().hash_calculation_mode == TrieHashCalculationMode::Deferred
        {
            // materialize all hashes
            marf.commit().unwrap();
            committed = true;
        }

        debug!("---------");
        debug!("MARF gets");
        debug!("---------");

        for i in 0..100 {
            let block_header = BlockHeaderHash::from_bytes(&[i + 1; 32]).unwrap();
            let path_bytes = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, i,
            ];
            let path = TrieHash::from_bytes(&path_bytes).unwrap();

            let value = TrieLeaf::new(&[], &[i; 40]);
            let leaf = MARF::get_path(&mut marf.borrow_storage_backend(), &block_header, &path)
                .unwrap()
                .unwrap();

            assert_eq!(leaf.data.to_vec(), [i; 40].to_vec());
            assert_eq!(marf.borrow_storage_backend().get_cur_block(), block_header);

            merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &block_header,
                &path_bytes,
                &[i; 40],
                None,
            );
        }

        if !committed {
            marf.commit().unwrap();
        }

        // check root hashes are all the same
        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

#[test]
fn marf_insert_same_leaf_different_block_100() {
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        test_debug!("With {:?}", &marf_opts);
        let f = TrieFileStorage::new_memory(marf_opts).unwrap();
        let block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
        let mut marf = MARF::from_storage(f);
        marf.begin(&BlockHeaderHash::sentinel(), &block_header)
            .unwrap();

        let path_bytes = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let path = TrieHash::from_bytes(&path_bytes).unwrap();

        for i in 0..100 {
            let next_block_header = BlockHeaderHash::from_bytes(&[i + 1; 32]).unwrap();
            let value = TrieLeaf::new(&[], &[i; 40]);
            marf.commit().unwrap();
            marf.begin(&BlockHeaderHash::sentinel(), &next_block_header)
                .unwrap();
            let path = TrieHash::from_bytes(&path_bytes).unwrap();
            let value = TrieLeaf::new(&[], &[i; 40]);
            marf.insert_raw(path, value).unwrap();
        }

        let mut committed = false;
        if marf.borrow_storage_backend().hash_calculation_mode == TrieHashCalculationMode::Deferred
        {
            // materialize all hashes
            marf.commit().unwrap();
            committed = true;
        }

        debug!("---------");
        debug!("MARF gets");
        debug!("---------");

        for i in 0..100 {
            let next_block_header = BlockHeaderHash::from_bytes(&[i + 1; 32]).unwrap();
            let value = TrieLeaf::new(&[], &[i; 40]);
            let leaf = MARF::get_path(
                &mut marf.borrow_storage_backend(),
                &next_block_header,
                &path,
            )
            .unwrap()
            .unwrap();

            assert_eq!(leaf.data.to_vec(), [i; 40].to_vec());
            assert_eq!(
                marf.borrow_storage_backend().get_cur_block(),
                next_block_header
            );

            merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &next_block_header,
                &path_bytes,
                &[i; 40],
                None,
            );
        }

        if !committed {
            marf.commit().unwrap();
        }

        // check root hashes are all the same
        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

#[test]
fn marf_insert_leaf_sequence_2() {
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        test_debug!("With {:?}", &marf_opts);
        let f = TrieFileStorage::new_memory(marf_opts).unwrap();
        let block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
        let mut marf = MARF::from_storage(f);
        marf.begin(&BlockHeaderHash::sentinel(), &block_header)
            .unwrap();

        for i in 0..2 {
            let path_bytes = [
                i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ];
            let path = TrieHash::from_bytes(&path_bytes).unwrap();
            let prior_block_header = BlockHeaderHash::from_bytes(&[i; 32]).unwrap();
            let next_block_header = BlockHeaderHash::from_bytes(&[i + 1; 32]).unwrap();
            marf.commit().unwrap();
            marf.begin(&prior_block_header, &next_block_header).unwrap();

            let value = TrieLeaf::new(&[], &[i; 40]);
            marf.insert_raw(path, value).unwrap();
        }

        marf.commit().unwrap();
        let last_block_header = BlockHeaderHash::from_bytes(&[2; 32]).unwrap();

        debug!("---------");
        debug!("MARF gets");
        debug!("---------");

        for i in 0..2 {
            let next_block_header = BlockHeaderHash::from_bytes(&[i + 1; 32]).unwrap();
            let path_bytes = [
                i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ];
            let path = TrieHash::from_bytes(&path_bytes).unwrap();

            let value = TrieLeaf::new(&[], &[i; 40]);
            let leaf = MARF::get_path(
                &mut marf.borrow_storage_backend(),
                &last_block_header,
                &path,
            )
            .unwrap()
            .unwrap();

            assert_eq!(leaf.data.to_vec(), [i; 40].to_vec());
            assert_eq!(
                marf.borrow_storage_backend().get_cur_block(),
                next_block_header
            );

            merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &last_block_header,
                &path_bytes,
                &[i; 40],
                None,
            );
        }

        // check root hashes are all the same
        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

#[test]
fn marf_insert_leaf_sequence_100() {
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        test_debug!("With {:?}", &marf_opts);
        let f = TrieFileStorage::new_memory(marf_opts).unwrap();
        let block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
        let mut marf = MARF::from_storage(f);
        marf.begin(&BlockHeaderHash::sentinel(), &block_header)
            .unwrap();

        let mut last_block_header = block_header.clone();

        for i in 1..101 {
            let path_bytes = [
                i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ];
            let path = TrieHash::from_bytes(&path_bytes).unwrap();

            marf.commit().unwrap();
            let next_block_header = BlockHeaderHash::from_bytes(&[i; 32]).unwrap();
            marf.begin(&last_block_header, &next_block_header).unwrap();
            last_block_header = next_block_header;

            let value = TrieLeaf::new(&[], &[i; 40]);
            marf.insert_raw(path, value).unwrap();
        }
        marf.commit().unwrap();

        debug!("---------");
        debug!("MARF gets");
        debug!("---------");

        for i in 1..101 {
            let next_block_header = BlockHeaderHash::from_bytes(&[i; 32]).unwrap();
            let path_bytes = [
                i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ];
            let path = TrieHash::from_bytes(&path_bytes).unwrap();

            let value = TrieLeaf::new(&[], &[i; 40]);
            test_debug!("Finding value inserted at {}", &next_block_header);
            let leaf = MARF::get_path(
                &mut marf.borrow_storage_backend(),
                &last_block_header,
                &path,
            )
            .unwrap()
            .unwrap();

            assert_eq!(leaf.data.to_vec(), [i; 40].to_vec());

            merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &last_block_header,
                &path_bytes,
                &[i; 40],
                None,
            );
        }

        // check root hashes are all the same
        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

#[test]
#[ignore]
fn marf_walk_cow_node4_20() {
    marf_walk_cow_test(
        |s| {
            // make a deep path
            let path_segments = vec![
                (vec![], 0),
                (vec![], 1),
                (vec![], 2),
                (vec![], 3),
                (vec![], 4),
                (vec![], 5),
                (vec![], 6),
                (vec![], 7),
                (vec![], 8),
                (vec![], 9),
                (vec![], 10),
                (vec![], 11),
                (vec![], 12),
                (vec![], 13),
                (vec![], 14),
                (vec![], 15),
                (vec![], 16),
                (vec![], 17),
                (vec![], 18),
                (vec![], 19),
                (vec![], 20),
                (vec![], 21),
                (vec![], 22),
                (vec![], 23),
                (vec![], 24),
                (vec![], 25),
                (vec![], 26),
                (vec![], 27),
                (vec![], 28),
                (vec![], 29),
                (vec![], 30),
                (vec![], 31),
            ];
            make_node4_path(s, &path_segments, [31u8; 40].to_vec())
        },
        |i, mut p| {
            p[i as usize] = 32;
            p
        },
    );
}

#[test]
#[ignore]
fn marf_walk_cow_node4_20_reversed() {
    marf_walk_cow_test(
        |s| {
            // make a deep path
            let path_segments = vec![
                (vec![], 0),
                (vec![], 1),
                (vec![], 2),
                (vec![], 3),
                (vec![], 4),
                (vec![], 5),
                (vec![], 6),
                (vec![], 7),
                (vec![], 8),
                (vec![], 9),
                (vec![], 10),
                (vec![], 11),
                (vec![], 12),
                (vec![], 13),
                (vec![], 14),
                (vec![], 15),
                (vec![], 16),
                (vec![], 17),
                (vec![], 18),
                (vec![], 19),
                (vec![], 20),
                (vec![], 21),
                (vec![], 22),
                (vec![], 23),
                (vec![], 24),
                (vec![], 25),
                (vec![], 26),
                (vec![], 27),
                (vec![], 28),
                (vec![], 29),
                (vec![], 30),
                (vec![], 31),
            ];
            make_node4_path(s, &path_segments, [31u8; 40].to_vec())
        },
        |i, mut p| {
            p[31 - i as usize] = 32;
            p
        },
    );
}

fn marf_walk_cow_4_test<F>(filename: &str, path_gen: F)
where
    F: Fn(u32, [u8; 32]) -> [u8; 32],
{
    for node_id in [
        TrieNodeID::Node4,
        TrieNodeID::Node16,
        TrieNodeID::Node48,
        TrieNodeID::Node256,
    ]
    .iter()
    {
        let path_segments = vec![
            (vec![], 4),
            (vec![0, 1, 2, 3, 5, 6, 7, 8], 9),
            (vec![10, 11, 12, 13], 14),
            (vec![15, 16, 17, 18], 19),
            (vec![20, 21, 22, 23], 24),
            (vec![25, 26, 27, 28], 29),
            (vec![30], 31),
        ];

        marf_walk_cow_test(
            |s| make_node_path(s, node_id.to_u8(), &path_segments, [31u8; 40].to_vec()),
            &path_gen,
        );
    }
}

fn marf_walk_cow_test<F, G>(path_init: G, path_gen: F)
where
    F: Fn(u32, [u8; 32]) -> [u8; 32],
    G: Fn(
        &mut TrieStorageConnection<BlockHeaderHash>,
    ) -> (Vec<TrieNodeType>, Vec<TriePtr>, Vec<TrieHash>),
{
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        let mut f_store = TrieFileStorage::new_memory(marf_opts).unwrap();
        let path = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let mut last_block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();

        let (nodes, node_ptrs, hashes) = {
            let mut f = f_store.transaction().unwrap();
            MARF::format(&mut f, &last_block_header).unwrap();
            f.test_genesis_block.replace(last_block_header.clone());

            let r = path_init(&mut f);
            f.commit_tx();
            r
        };

        let mut marf = MARF::from_storage(f_store);

        for i in 1..31 {
            debug!("----------------");
            debug!("i = {}", i);
            debug!("----------------");

            // switch to the next block
            let next_block_header = BlockHeaderHash::from_bytes(&[i as u8; 32]).unwrap();
            marf.commit().unwrap();
            marf.begin(&last_block_header, &next_block_header).unwrap();
            last_block_header = next_block_header.clone();
            // add a leaf at the end of the path

            let next_path = path_gen(i, path);

            let triepath = TrieHash::from_bytes(&next_path[..]).unwrap();
            let value = TrieLeaf::new(&[], &[i as u8; 40]);

            debug!("----------------");
            debug!("insert");
            debug!("----------------");
            marf.insert_raw(triepath, value.clone()).unwrap();

            // verify that this leaf exists in _this_ Trie
            debug!("----------------");
            debug!("get");
            debug!("----------------");
            let read_value = MARF::get_path(
                &mut marf.borrow_storage_backend(),
                &next_block_header,
                &TrieHash::from_bytes(&next_path[..]).unwrap(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(read_value.data.to_vec(), [i as u8; 40].to_vec());
            assert_eq!(
                marf.borrow_storage_backend().get_cur_block(),
                next_block_header
            );

            // can get all previous leaves from _this_ Trie
            for j in 1..(i + 1) {
                debug!("----------------");
                debug!("get-prev {} of {}", j, i);
                debug!("----------------");

                let prev_path = path_gen(j, path);

                let read_value = MARF::get_path(
                    &mut marf.borrow_storage_backend(),
                    &next_block_header,
                    &TrieHash::from_bytes(&prev_path[..]).unwrap(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(read_value.data.to_vec(), [j as u8; 40].to_vec());

                // can only do this test if not in deferred mode, since the trie hashes won't
                // have been calculated until commit
                if marf.borrow_storage_backend().hash_calculation_mode
                    != TrieHashCalculationMode::Deferred
                {
                    debug!("---------------------------------------");
                    debug!(
                        "MARF verify {:?} {:?} from current block header (immediate) {:?}",
                        &prev_path, &[j as u8; 40], &next_block_header
                    );
                    debug!("----------------------------------------");
                    merkle_test_marf(
                        &mut marf.borrow_storage_backend(),
                        &next_block_header,
                        &prev_path,
                        &[j as u8; 40],
                        None,
                    );
                }
            }

            // now commit the marf, and test previous headers if we haven't already
            marf.commit().unwrap();
            if marf.borrow_storage_backend().hash_calculation_mode
                == TrieHashCalculationMode::Deferred
            {
                for j in 1..(i + 1) {
                    let prev_path = path_gen(j, path);
                    debug!("---------------------------------------");
                    debug!(
                        "MARF verify {:?} {:?} from current block header (deferred) {:?}",
                        &prev_path, &[j as u8; 40], &next_block_header
                    );
                    debug!("----------------------------------------");
                    merkle_test_marf(
                        &mut marf.borrow_storage_backend(),
                        &next_block_header,
                        &prev_path,
                        &[j as u8; 40],
                        None,
                    );
                }
            }

            marf.borrow_storage_backend()
                .open_block(&next_block_header)
                .unwrap();

            merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &next_block_header,
                &next_path,
                &[i as u8; 40],
                None,
            );
        }

        // all leaves are reachable from the last block
        for i in 1..31 {
            // add a leaf at the end of the path
            let next_path = path_gen(i, path);

            let triepath = TrieHash::from_bytes(&next_path[..]).unwrap();
            let value = MARFValue([i as u8; 40]);

            assert_eq!(
                MARF::get_path(
                    &mut marf.borrow_storage_backend(),
                    &last_block_header,
                    &triepath
                )
                .unwrap()
                .unwrap()
                .data,
                value
            );

            debug!("---------------------------------------");
            debug!(
                "MARF verify {:?} {:?} from last block header {:?}",
                &next_path, &[i as u8; 40], &last_block_header
            );
            debug!("----------------------------------------");
            merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &last_block_header,
                &next_path,
                &[i as u8; 40],
                None,
            );
        }

        if marf.borrow_storage_backend().hash_calculation_mode == TrieHashCalculationMode::Deferred
        {
            continue;
        }

        // check root hashes are all the same (only for Immediate mode executions)
        // NOTE: The walk tests are bootstrapped via `make_node_path()`, which seeds synthetic node hashes
        // directly into storage (instead of constructing them through the normal MARF
        // insert flow). This interacts differently with the hash modes, causing the
        // root hash computation to produce different results in Immediate vs. Deferred modes.
        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

#[test]
#[ignore]
fn marf_walk_cow_4() {
    marf_walk_cow_4_test("/tmp/rust_marf_walk_cow_node4_20", |i, mut p| {
        p[i as usize] = 32;
        p
    })
}

#[test]
#[ignore]
fn marf_walk_cow_4_reversed() {
    marf_walk_cow_4_test("/tmp/rust_marf_walk_cow_node4_20_reversed", |i, mut p| {
        p[31 - i as usize] = 32;
        p
    })
}

#[test]
fn marf_invalid_ancestor() {
    let marf_opts_1 = MARFOpenOpts::default();
    let marf_opts_2 = MARFOpenOpts::default();
    let f1 = TrieFileStorage::new_memory(marf_opts_1).unwrap();
    let f2 = TrieFileStorage::new_memory(marf_opts_2).unwrap();
    let mut m1 = MARF::from_storage(f1);
    let mut m2 = MARF::from_storage(f2);

    let mock_miner_hash = BlockHeaderHash([1; 32]);

    m1.begin(&BlockHeaderHash::sentinel(), &mock_miner_hash)
        .unwrap();
    m1.commit_to(&BlockHeaderHash([2; 32])).unwrap();
    m1.begin(&BlockHeaderHash([2; 32]), &mock_miner_hash)
        .unwrap();
    m1.commit_to(&BlockHeaderHash([3; 32])).unwrap();
    m1.begin(&BlockHeaderHash([3; 32]), &mock_miner_hash)
        .unwrap();
    m1.drop_current();

    // m1 should be dirty...

    m2.begin(&BlockHeaderHash::sentinel(), &mock_miner_hash)
        .unwrap();
    m2.commit_to(&BlockHeaderHash([2; 32])).unwrap();
    m2.begin(&BlockHeaderHash([2; 32]), &mock_miner_hash)
        .unwrap();
    m2.commit_to(&BlockHeaderHash([3; 32])).unwrap();
    m2.begin(&BlockHeaderHash([3; 32]), &mock_miner_hash)
        .unwrap();
    m2.commit_to(&BlockHeaderHash([4; 32])).unwrap();

    // m2 is clean...

    // now let's make a block whose parent is _2_ (not _3_)

    m1.begin(&BlockHeaderHash([2; 32]), &mock_miner_hash)
        .unwrap();
    m2.begin(&BlockHeaderHash([2; 32]), &mock_miner_hash)
        .unwrap();

    let hash_1 = m1.seal().unwrap();
    let hash_2 = m2.seal().unwrap();

    test_debug!("{} == {}", hash_1, hash_2);

    assert_eq!(hash_1, hash_2);
}

#[test]
fn marf_merkle_verify_backptrs() {
    for node_id in [
        TrieNodeID::Node4,
        TrieNodeID::Node16,
        TrieNodeID::Node48,
        TrieNodeID::Node256,
    ]
    .iter()
    {
        let mut last_root_hashes = None;
        for marf_opts in opts::ALL_OPTS.clone().into_iter() {
            let mut f_store = TrieFileStorage::new_memory(marf_opts.clone()).unwrap();

            let path_segments = vec![
                (vec![], 12),
                (
                    vec![
                        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21,
                        24,
                    ],
                    25,
                ),
                (vec![26, 27, 28, 29, 30], 31),
            ];

            let path = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ];

            let block_header_1 = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();

            let (nodes, node_ptrs, hashes) = {
                let mut f = f_store.transaction().unwrap();
                MARF::format(&mut f, &block_header_1).unwrap();
                f.test_genesis_block.replace(block_header_1.clone());

                let r =
                    make_node_path(&mut f, node_id.to_u8(), &path_segments, [31u8; 40].to_vec());
                f.commit_tx();

                r
            };

            let mut marf = MARF::from_storage(f_store);

            let block_header_2 = BlockHeaderHash::from_bytes(&[1u8; 32]).unwrap();
            let path_2 = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 32,
            ];

            debug!("----------------");
            debug!("Extend to {:?}", block_header_2);
            debug!("----------------");

            marf.commit().unwrap();
            marf.begin(&block_header_1, &block_header_2).unwrap();
            marf.insert_raw(
                TrieHash::from_bytes(&path_2[..]).unwrap(),
                TrieLeaf::new(&[], &[20; 40]),
            )
            .unwrap();

            let block_header_3 = BlockHeaderHash::from_bytes(&[2u8; 32]).unwrap();
            let path_3 = vec![
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 33,
            ];

            debug!("----------------");
            debug!("Extend to {:?}", block_header_3);
            debug!("----------------");

            marf.commit().unwrap();
            marf.begin(&block_header_2, &block_header_3).unwrap();
            marf.insert_raw(
                TrieHash::from_bytes(&path_3[..]).unwrap(),
                TrieLeaf::new(&[], &[21; 40]),
            )
            .unwrap();

            debug!("----------------");
            debug!(
                "Merkle verify {:?} from {:?}",
                &to_hex(&[21; 40]),
                block_header_3
            );
            debug!("----------------");

            // materialize all hashes
            marf.commit().unwrap();
            merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &block_header_3,
                &path_3,
                &[21; 40],
                None,
            );

            if marf.borrow_storage_backend().hash_calculation_mode
                == TrieHashCalculationMode::Deferred
            {
                continue;
            }

            // check root hashes are all the same (only for Immediate mode executions)
            // NOTE: This test uses `make_node_path()`, which seeds synthetic node hashes
            // directly into storage (instead of constructing them through the normal MARF
            // insert flow). This interacts differently with the hash modes, causing the
            // root hash computation to produce different results in Immediate vs. Deferred modes.
            let curr_root_hashes = marf
                .borrow_storage_backend()
                .read_root_to_block_table()
                .unwrap();
            if let Some(prev_root_hashes) = last_root_hashes.take() {
                assert_eq!(prev_root_hashes, curr_root_hashes);
            }
            last_root_hashes = Some(curr_root_hashes);
        }
    }
}

fn marf_insert<F>(mut path_gen: F, count: u32, check_merkle_proof: bool)
where
    F: FnMut(u32) -> ([u8; 32], Option<BlockHeaderHash>),
{
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        test_debug!("With {:?}", &marf_opts);
        let f = TrieFileStorage::new_memory(marf_opts).unwrap();
        let mut block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
        let mut marf = MARF::from_storage(f);
        marf.begin(&BlockHeaderHash::sentinel(), &block_header)
            .unwrap();

        let mut root_table_cache = None;

        let mut blocks = vec![block_header.clone()];

        for i in 0..count {
            let i0 = i / 256;
            let i1 = i % 256;

            let (path, next_block_header) = path_gen(i);

            let triepath = TrieHash::from_bytes(&path[..]).unwrap();
            let value = TrieLeaf::new(
                &[],
                &[
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i0 as u8, i1 as u8,
                ],
            );

            if let Some(next_block_header) = next_block_header {
                marf.commit().unwrap();
                marf.begin(&block_header, &next_block_header).unwrap();
                block_header = next_block_header;
                blocks.push(block_header.clone())
            }

            marf.insert_raw(triepath, value.clone()).unwrap();

            let read_value = MARF::get_path(
                &mut marf.borrow_storage_backend(),
                &block_header,
                &TrieHash::from_bytes(&path[..]).unwrap(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(read_value.data.to_vec(), value.data.to_vec());
            assert_eq!(marf.borrow_storage_backend().get_cur_block(), block_header);

            if check_merkle_proof
                && marf.borrow_storage_backend().hash_calculation_mode
                    != TrieHashCalculationMode::Deferred
            {
                // can only test if the hashes are materialized, which is not the case for
                // deferred mode
                root_table_cache = Some(merkle_test_marf(
                    &mut marf.borrow_storage_backend(),
                    &block_header,
                    &path,
                    &value.data.to_vec(),
                    root_table_cache,
                ));
            }
        }
        for (i, block) in blocks.iter().enumerate() {
            assert_eq!(
                MARF::get_block_height(&mut marf.borrow_storage_backend(), block, &block_header)
                    .unwrap(),
                Some(i as u32)
            );
            assert_eq!(
                MARF::get_block_at_height(
                    &mut marf.borrow_storage_backend(),
                    i as u32,
                    &block_header
                )
                .unwrap(),
                Some(block.clone())
            );
        }

        root_table_cache = None;
        let mut committed = false;

        if marf.borrow_storage_backend().hash_calculation_mode == TrieHashCalculationMode::Deferred
        {
            // materialize the hashes
            marf.commit().unwrap();
            committed = true;
        }

        for i in 0..count {
            let i0 = i / 256;
            let i1 = i % 256;
            let (path, _next_block_header) = path_gen(i);

            let triepath = TrieHash::from_bytes(&path[..]).unwrap();
            let value = TrieLeaf::new(
                &[],
                &[
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i0 as u8, i1 as u8,
                ],
            );

            let read_value = MARF::get_path(
                &mut marf.borrow_storage_backend(),
                &block_header,
                &TrieHash::from_bytes(&path[..]).unwrap(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(read_value.data.to_vec(), value.data.to_vec());

            // can make a merkle proof to each one
            if check_merkle_proof {
                root_table_cache = Some(merkle_test_marf(
                    &mut marf.borrow_storage_backend(),
                    &block_header,
                    &path,
                    &value.data.to_vec(),
                    root_table_cache,
                ));
            }
        }

        if !committed {
            marf.commit().unwrap();
        }

        // check root hashes are all the same
        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

// insert a range of 4096 consecutive keys (forcing node promotions) by varying the low-order bits.
// every 128 keys, make a new trie
#[test]
#[ignore]
fn marf_insert_4096_128_seq_low() {
    marf_insert(
        |i| {
            let path = [
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11,
                12,
                13,
                14,
                15,
                16,
                17,
                18,
                19,
                20,
                21,
                22,
                23,
                24,
                25,
                26,
                27,
                28,
                29,
                (i / 256) as u8,
                (i % 256) as u8,
            ];
            let block_header = if (i + 1) % 128 == 0 {
                // next block
                Some(BlockHeaderHash::from_bytes(&[((i + 1) / 128) as u8; 32]).unwrap())
            } else {
                None
            };
            (path, block_header)
        },
        4096,
        true,
    );
}

// insert a range of 4096 consecutive keys (forcing node promotions) by varying the high-order bits.
// every 128 keys, make a new trie
#[test]
#[ignore]
fn marf_insert_4096_128_seq_high() {
    marf_insert(
        |i| {
            let i0 = i / 256;
            let i1 = i % 256;
            let path = [
                i0 as u8, i1 as u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
            ];
            let block_header = if (i + 1) % 128 == 0 {
                // next block
                Some(BlockHeaderHash::from_bytes(&[((i + 1) / 128) as u8; 32]).unwrap())
            } else {
                None
            };
            (path, block_header)
        },
        4096,
        true,
    );
}

// insert a leaf, open a new block, and attempt to split the leaf
// TODO: try also when the leaf to split dangles from an intermediate node, not off of the root
// (since we have a different backptr copy routine there)
#[test]
fn marf_split_leaf_path() {
    let path = "/tmp/rust_marf_split_leaf_path";
    let marf_opts = MARFOpenOpts::default();
    let f = TrieFileStorage::new_memory(marf_opts).unwrap();

    let mut marf = MARF::from_storage(f);
    let block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();

    marf.begin(&BlockHeaderHash::sentinel(), &block_header)
        .unwrap();

    let path = [0u8; 32];
    let triepath = TrieHash::from_bytes(&path[..]).unwrap();
    let value = TrieLeaf::new(&[], &[0u8; 40]);

    debug!("----------------");
    debug!(
        "insert ({:?}, {:?}) in {:?}",
        &triepath, &value, &block_header
    );
    debug!("----------------");

    marf.insert_raw(triepath, value.clone()).unwrap();

    // insert a leaf along the same path but in a different block
    let block_header_2 = BlockHeaderHash::from_bytes(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1,
    ])
    .unwrap();
    let path_2 = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1,
    ];
    let triepath_2 = TrieHash::from_bytes(&path_2[..]).unwrap();
    let value_2 = TrieLeaf::new(&[], &[1u8; 40]);

    debug!("----------------");
    debug!(
        "insert ({:?}, {:?}) in {:?}",
        &triepath_2, &value_2, &block_header_2
    );
    debug!("----------------");

    marf.commit().unwrap();
    marf.begin(&block_header, &block_header_2).unwrap();
    marf.insert_raw(triepath_2, value_2.clone()).unwrap();

    debug!("----------------");
    debug!(
        "get ({:?}, {:?}) in {:?}",
        &triepath, &value, &block_header_2
    );
    debug!("----------------");

    let read_value = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &block_header_2,
        &triepath,
    )
    .unwrap()
    .unwrap();
    assert_eq!(read_value.data.to_vec(), value.data.to_vec());

    debug!("----------------");
    debug!(
        "get ({:?}, {:?}) in {:?}",
        &triepath_2, &value_2, &block_header_2
    );
    debug!("----------------");

    let read_value_2 = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &block_header_2,
        &triepath_2,
    )
    .unwrap()
    .unwrap();
    assert_eq!(read_value_2.data.to_vec(), value_2.data.to_vec());
}

// insert a random sequence of 65536 keys.  Every 2048 inserts, start a new block.
//   *these aren't forks* `insert_leaf` on a non-existent bhh creates a block extension in
//   walk_cow via `MARF::extend_trie`.

#[test]
#[ignore]
fn marf_insert_random_65536_2048() {
    let mut seed = TrieHash::EMPTY.as_bytes().to_vec();
    marf_insert(
        |i| {
            let mut path = [0; 32];
            path.copy_from_slice(
                &TrieHash::from_data(if i == 0 { &[] } else { seed.as_slice() }).as_bytes()[0..32],
            );
            seed = path.to_vec();

            let block_header = if (i + 1) % 2048 == 0 {
                // next block
                Some(
                    BlockHeaderHash::from_bytes(&[
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        ((i + 1) / 2048) as u8,
                        ((i + 1) % 2048) as u8,
                    ])
                    .unwrap(),
                )
            } else {
                None
            };
            (path, block_header)
        },
        65536,
        false,
    );
}

// insert a random sequence of 4096 keys.  Every 128 inserts, fork.  Use batching.
// Do merkle tests each key/value inserted -- both immediately after the batch containing them
// is inserted, and once all inserts complete.
#[test]
#[ignore]
fn marf_insert_random_4096_128_merkle_proof() {
    let mut last_root_hashes = None;
    for marf_opts in opts::ALL_OPTS.clone().into_iter() {
        let f = TrieFileStorage::new_memory(marf_opts).unwrap();

        let mut marf = MARF::from_storage(f);

        let mut block_header = BlockHeaderHash::sentinel();

        let mut seed = TrieHash::EMPTY.as_bytes().to_vec();
        let mut prev_block_header = block_header.clone();

        let mut i = 1;
        while i <= 4096 {
            let mut keys = vec![];
            let mut values = vec![];

            let i0 = (i & 0xff0000) >> 12;
            let i1 = (i & 0x00ff00) >> 8;
            let i2 = i & 0x0000ff;

            prev_block_header = block_header.clone();
            block_header = BlockHeaderHash::from_bytes(&[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, i0 as u8, i1 as u8, i2 as u8,
            ])
            .unwrap();

            for _ in 0..128 {
                let i0 = (i & 0xff0000) >> 12;
                let i1 = (i & 0x00ff00) >> 8;
                let i2 = i & 0x0000ff;

                let path = TrieHash::from_data(&seed[..]).as_bytes()[0..32].to_vec();
                seed = path.clone();

                let key = to_hex(&path);
                let raw_value = [
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i0 as u8, i1 as u8, i2 as u8,
                ]
                .to_vec();
                let value = to_hex(&raw_value);

                debug!("Insert ({:?}, {:?})", &key, &value);

                keys.push(key);
                values.push(value);
                i += 1;
            }

            marf.begin(&prev_block_header, &block_header).unwrap();

            let marf_values = values.iter().map(|x| MARFValue::from_value(x)).collect();

            marf.insert_batch(&keys, marf_values).unwrap();
            marf.commit().unwrap();

            let mut block_table_cache = None;
            for j in 0..128 {
                debug!("Prove {:?} == {:?}", &keys[j], &values[j]);
                block_table_cache = Some(merkle_test_marf_key_value(
                    &mut marf.borrow_storage_backend(),
                    &block_header,
                    &keys[j],
                    &values[j],
                    block_table_cache,
                ));
            }
        }

        i = 1;
        seed = TrieHash::EMPTY.as_bytes().to_vec();

        let mut block_table_cache = None;
        while i <= 4096 {
            let mut keys = vec![];
            let mut values = vec![];

            for _ in 0..128 {
                let i0 = (i & 0xff0000) >> 12;
                let i1 = (i & 0x00ff00) >> 8;
                let i2 = i & 0x0000ff;

                let path = TrieHash::from_data(&seed[..]).as_bytes()[0..32].to_vec();
                seed = path.clone();

                let key = to_hex(&path);
                let raw_value = [
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i0 as u8, i1 as u8, i2 as u8,
                ]
                .to_vec();
                let value = to_hex(&raw_value);

                keys.push(key);
                values.push(value);

                i += 1;
            }

            for j in 0..128 {
                debug!("Get {:?}, should be {:?}", &keys[j], &values[j]);

                let read_value = marf.get(&block_header, &keys[j]).unwrap().unwrap();
                assert_eq!(read_value, MARFValue::from_value(&values[j]));

                debug!("Get {:?}, should be {:?}", &keys[j], &values[j]);
                block_table_cache = Some(merkle_test_marf_key_value(
                    &mut marf.borrow_storage_backend(),
                    &block_header,
                    &keys[j],
                    &values[j],
                    block_table_cache,
                ));
            }
        }

        // check root hashes are all the same
        let curr_root_hashes = marf
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        if let Some(prev_root_hashes) = last_root_hashes.take() {
            assert_eq!(prev_root_hashes, curr_root_hashes);
        }
        last_root_hashes = Some(curr_root_hashes);
    }
}

// insert a range of 128 consecutive keys (forcing node promotions) by varying the low-order bits.
// every 32 keys, make a new trie.
#[test]
fn marf_insert_128_32() {
    marf_insert(
        |i| {
            let i0 = i / 256;
            let i1 = i % 256;
            let path = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, i0 as u8, i1 as u8,
            ];
            let block_header = if (i + 1) % 32 == 0 {
                // next block
                Some(BlockHeaderHash::from_bytes(&[((i + 1) / 32) as u8; 32]).unwrap())
            } else {
                None
            };
            (path, block_header)
        },
        128,
        true,
    );
}

// insert a range of 4096 consecutive keys (forcing node promotions) by varying the low-order bits.
// every 128 keys, make a new trie.
#[test]
#[ignore]
fn marf_insert_4096_128() {
    marf_insert(
        |i| {
            let i0 = i / 256;
            let i1 = i % 256;
            let path = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, i0 as u8, i1 as u8,
            ];
            let block_header = if (i + 1) % 128 == 0 {
                // next block
                Some(BlockHeaderHash::from_bytes(&[((i + 1) / 128) as u8; 32]).unwrap())
            } else {
                None
            };
            (path, block_header)
        },
        4096,
        true,
    );
}

// insert a range of 256 consecutive keys (forcing node promotions) by varying the low-order bits.
// every 16 keys, make a new trie.
#[test]
fn marf_insert_256_16() {
    marf_insert(
        |i| {
            let i0 = i / 256;
            let i1 = i % 256;
            let path = [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, i0 as u8, i1 as u8,
            ];
            let block_header = if (i + 1) % 16 == 0 {
                // next block
                Some(BlockHeaderHash::from_bytes(&[((i + 1) / 16) as u8; 32]).unwrap())
            } else {
                None
            };
            (path, block_header)
        },
        256,
        true,
    );
}

#[test]
#[ignore]
fn marf_insert_get_128_fork_256() {
    // create 256 forks organized as a binary tree, and insert 128 values into each one.
    // make sure we can read them all from each chain tip, and make sure we can generate merkle
    // proofs of each one's value.
    let path = ":memory:".to_string();

    let marf_opts = MARFOpenOpts::default();
    let mut m = MARF::from_path(&path, marf_opts).unwrap();
    let mut fork_headers = vec![];

    let mut pattern = 0u8;
    for c in 0..8 {
        let mut next_fork_row = vec![];
        for i in 0..(1 << c) {
            next_fork_row.push(BlockHeaderHash([pattern; 32]));
            pattern += 1;
        }
        fork_headers.push(next_fork_row);
    }

    m.begin(&BlockHeaderHash::sentinel(), &BlockHeaderHash([0u8; 32]))
        .unwrap();
    m.commit().unwrap();

    for i in 1..8 {
        let parent_row = &fork_headers[i - 1];
        for (j, parent_hash) in parent_row.iter().enumerate() {
            for (k, child_hash) in fork_headers[i][..(2 * j + 2)]
                .iter()
                .enumerate()
                .skip(2 * j)
            {
                debug!("Branch from {:?} to {:?}", parent_hash, child_hash);
                m.begin(parent_hash, child_hash).unwrap();

                let mut keys = vec![];
                let mut values = vec![];

                for l in 0..128 {
                    let raw_value = [
                        i as u8, j as u8, k as u8, l as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ]
                    .to_vec();
                    let value = to_hex(&raw_value);
                    let key = format!("{}-{}-{}-{}", i, j, k, l);

                    keys.push(key);
                    values.push(value);
                }

                let values = values
                    .into_iter()
                    .map(|x| MARFValue::from_value(&x))
                    .collect();

                m.insert_batch(&keys, values).unwrap();
                m.commit().unwrap();
            }
        }
    }

    for (height, fork_row) in fork_headers.iter().enumerate() {
        for block in fork_row.iter() {
            assert_eq!(
                MARF::get_block_height(&mut m.borrow_storage_backend(), block, block).unwrap(),
                Some(height as u32)
            );
            assert_eq!(
                MARF::get_block_at_height(&mut m.borrow_storage_backend(), height as u32, block)
                    .unwrap(),
                Some(block.clone())
            );
        }
    }

    let mut expected_chain_tips = fork_headers[fork_headers.len() - 1].clone();
    expected_chain_tips.sort();

    let mut block_table = None;

    for (k, expected_chain_tip) in expected_chain_tips.iter().enumerate() {
        for l in 0..128 {
            let raw_value = [
                7u8,
                (k / 2) as u8,
                k as u8,
                l as u8,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ]
            .to_vec();
            let expected_value = to_hex(&raw_value);
            let key = format!("{}-{}-{}-{}", 7, (k / 2), k, l);

            let marf_value = m.get(expected_chain_tip, &key).unwrap().unwrap();
            assert_eq!(marf_value, MARFValue::from_value(&expected_value));

            block_table = Some(merkle_test_marf_key_value(
                &mut m.borrow_storage_backend(),
                expected_chain_tip,
                &key,
                &expected_value,
                block_table,
            ));
        }
    }
}

#[test]
#[ignore]
fn marf_insert_flush_to_different_block() {
    let path = "/tmp/marf_insert_flush_to_different_block".to_string();
    let marf_opts = MARFOpenOpts::default();
    let f = TrieFileStorage::new_memory(marf_opts).unwrap();

    let target_block = BlockHeaderHash([1u8; 32]);

    let mut block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
    let mut marf = MARF::from_storage(f);
    marf.begin(&BlockHeaderHash::sentinel(), &target_block)
        .unwrap();

    let mut root_table_cache = None;

    let mut blocks = vec![];
    let num_blocks_created = 8;
    let count = 256 * num_blocks_created;

    for i in 0..count {
        let i0 = i / 256;
        let i1 = i % 256;
        let path = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, i0 as u8, i1 as u8,
        ];
        let next_block_header = if (i + 1) % 256 == 0 {
            // next block
            BlockHeaderHash::from_bytes(&[
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                2, 2, i0 as u8, i1 as u8,
            ])
        } else {
            None
        };

        let triepath = TrieHash::from_bytes(&path[..]).unwrap();
        let value = TrieLeaf::new(
            &[],
            &[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i0 as u8, i1 as u8,
            ],
        );

        if let Some(next_block_header) = next_block_header {
            marf.commit_to(&block_header).unwrap();
            marf.begin(&block_header, &target_block).unwrap();
            blocks.push(block_header.clone());
            block_header = next_block_header;
        }

        marf.insert_raw(triepath, value.clone()).unwrap();

        // all I/O happens off the target block
        let read_value = MARF::get_path(
            &mut marf.borrow_storage_backend(),
            &target_block,
            &TrieHash::from_bytes(&path[..]).unwrap(),
        )
        .unwrap()
        .unwrap();

        assert_eq!(read_value.data.to_vec(), value.data.to_vec());
        assert_eq!(marf.borrow_storage_backend().get_cur_block(), target_block);

        // can prove off of the target block (but only if we're not in deferred-hash mode,
        // since we haven't committed yet).
        if marf.borrow_storage_backend().hash_calculation_mode != TrieHashCalculationMode::Deferred
        {
            root_table_cache = Some(merkle_test_marf(
                &mut marf.borrow_storage_backend(),
                &target_block,
                &path,
                &value.data.to_vec(),
                root_table_cache,
            ));
        }
    }

    // would have been the next block
    let final_block_header = BlockHeaderHash::from_bytes(&[
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        2,
        (num_blocks_created - 1) as u8,
        0xff,
    ])
    .unwrap();
    marf.commit_to(&final_block_header).unwrap();

    let num_blocks = blocks.len();

    block_header = final_block_header.clone();
    blocks.push(block_header.clone());

    for (i, block) in blocks.iter().enumerate() {
        debug!("Verify block height and hash at {i} {block} from {block_header}");
        assert_eq!(
            MARF::get_block_height_miner_tip(
                &mut marf.borrow_storage_backend(),
                block,
                &block_header
            )
            .unwrap(),
            Some(i as u32)
        );

        // get_block_at_height should now always return the correct block_header
        assert_eq!(
            MARF::get_block_at_height(&mut marf.borrow_storage_backend(), i as u32, &block_header)
                .unwrap(),
            Some(block.clone())
        );
    }

    root_table_cache = None;

    for i in (0..count).rev() {
        let i0 = i / 256;
        let i1 = i % 256;
        let path = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, i0 as u8, i1 as u8,
        ];

        let triepath = TrieHash::from_bytes(&path[..]).unwrap();
        let value = TrieLeaf::new(
            &[],
            &[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i0 as u8, i1 as u8,
            ],
        );

        // all but the final value are dangling off of block_header.
        // the last value is dangling off of target_block.

        let read_from_block = final_block_header.clone();

        // all I/O happens off the final block header
        debug!("{i}: Get {triepath} off of {read_from_block}");
        let read_value = MARF::get_path(
            &mut marf.borrow_storage_backend(),
            &read_from_block,
            &TrieHash::from_bytes(&path[..]).unwrap(),
        )
        .unwrap()
        .unwrap();

        assert_eq!(read_value.data.to_vec(), value.data.to_vec());

        if i == 2046 {
            //    std::env::set_var("BLOCKSTACK_TRACE", "1");
        }
        // can make a merkle proof to each one using the final committed block header
        debug!("{i}: Check proof for {triepath} off of {read_from_block}");
        root_table_cache = Some(merkle_test_marf(
            &mut marf.borrow_storage_backend(),
            &read_from_block,
            &path,
            &value.data.to_vec(),
            root_table_cache,
        ));
    }
}

/// Discarding a trie commits other SQL writes and leaves its placeholder reusable.
#[test]
fn test_marf_discard_trie_and_commit() {
    let mut marf = MARF::from_path(":memory:", opts::OPTS_IMM.clone()).unwrap();
    let parent = BlockHeaderHash([2; 32]);
    marf.begin(&BlockHeaderHash::sentinel(), &parent).unwrap();
    marf.commit().unwrap();
    let parent_root = marf.get_root_hash_at(&parent).unwrap();
    let placeholder = BlockHeaderHash([1; 32]);
    marf.sqlite_conn()
        .execute_batch("CREATE TABLE test_writes(value INTEGER)")
        .unwrap();
    marf.begin(&parent, &placeholder).unwrap();
    marf.insert("key", MARFValue::from_value("discarded"))
        .unwrap();
    let tx = marf.begin_tx().unwrap();
    tx.sqlite_tx()
        .execute("INSERT INTO test_writes VALUES(42)", [])
        .unwrap();
    tx.discard_trie_and_commit().unwrap();
    assert_eq!(marf.get_root_hash_at(&parent).unwrap(), parent_root);
    assert_matches!(
        trie_sql::get_block_identifier(marf.sqlite_conn(), &placeholder),
        Err(Error::NotFoundError)
    );
    assert_eq!(
        marf.sqlite_conn()
            .query_row("SELECT value FROM test_writes", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        42
    );
    marf.begin(&parent, &placeholder).unwrap();
    marf.drop_current();
}

/// Transaction rollback releases the extension even when explicit lock deletion fails.
#[test]
fn test_marf_drop_current_without_cleanup_queries() {
    let mut marf = MARF::from_path(":memory:", opts::OPTS_IMM.clone()).unwrap();
    let placeholder = BlockHeaderHash([1; 32]);
    let mut tx = marf.begin_tx().unwrap();
    tx.begin(&BlockHeaderHash::sentinel(), &placeholder)
        .unwrap();
    tx.insert_batch(&["key".into()], vec![MARFValue::from_value("discarded")])
        .unwrap();
    tx.sqlite_tx()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_lock_delete BEFORE DELETE ON block_extension_locks
         BEGIN SELECT RAISE(ABORT, 'lock deletion rejected'); END;",
        )
        .unwrap();
    assert_matches!(
        trie_sql::drop_lock(tx.sqlite_tx(), &placeholder),
        Err(Error::SQLError(_))
    );
    tx.drop_current();
    assert_matches!(
        trie_sql::get_block_identifier(marf.sqlite_conn(), &placeholder),
        Err(Error::NotFoundError)
    );
    let mut retry = marf.begin_tx().unwrap();
    retry
        .begin(&BlockHeaderHash::sentinel(), &placeholder)
        .unwrap();
    retry.drop_current();
}

#[test]
fn test_marf_read_only() {
    let marf_opts = MARFOpenOpts::default();
    let f = TrieFileStorage::new_memory(marf_opts).unwrap();
    let block_header = BlockHeaderHash::from_bytes(&[0u8; 32]).unwrap();
    let marf = MARF::from_storage(f);
    let mut ro_marf = marf.reopen_readonly().unwrap();

    let path = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    let triepath = TrieHash::from_bytes(&path[..]).unwrap();
    let leaf = TrieLeaf::new(
        &[],
        &[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    );
    let value = MARFValue::from(0x1234u32);

    // functions that require a transaction _cannot_ be called on a readonly marf, because
    //   both the storage function for initiating a tx _and_ sqlite will have errored before
    //   you could call the function.
    assert_matches!(ro_marf.begin_tx().err(), Some(Error::ReadOnlyError));
    assert_matches!(
        ro_marf.insert("foo", value.clone()),
        Err(Error::ReadOnlyError)
    );
    assert_matches!(
        ro_marf.insert_raw(triepath, leaf),
        Err(Error::ReadOnlyError)
    );
    assert_matches!(
        ro_marf.insert_batch(&["foo".to_string()], vec![value.clone()]),
        Err(Error::ReadOnlyError)
    );
    assert_matches!(ro_marf.commit(), Err(Error::ReadOnlyError));
    assert_matches!(
        ro_marf.commit_to(&BlockHeaderHash([0x33; 32])),
        Err(Error::ReadOnlyError)
    );
    assert_matches!(
        ro_marf.begin(&BlockHeaderHash([0x22; 32]), &BlockHeaderHash([0x33; 32])),
        Err(Error::ReadOnlyError)
    );
}

#[test]
fn test_marf_from_path_readonly_under_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    let missing_path = dir.path().join("does-not-exist.sqlite");
    assert_matches!(
        MARF::<BlockHeaderHash>::from_path_readonly(
            missing_path.to_str().unwrap(),
            MARFOpenOpts::default(),
        )
        .err(),
        Some(Error::NotFoundError)
    );
    assert!(
        !missing_path.exists(),
        "readonly open must not create missing MARF file"
    );

    let db_path = dir.path().join("marf.sqlite");
    let db_path_str = db_path.to_str().unwrap();
    let mut marf =
        MARF::<BlockHeaderHash>::from_path(db_path_str, MARFOpenOpts::default()).unwrap();

    let block_1 = BlockHeaderHash([0x11; 32]);
    let mut tx = marf.begin_tx().unwrap();
    tx.begin(&BlockHeaderHash::sentinel(), &block_1).unwrap();
    tx.insert_batch(&["hello".to_string()], vec![MARFValue::from(42u32)])
        .unwrap();
    tx.commit().unwrap();

    // Hold an active SQLite write lock (BEGIN IMMEDIATE) on the MARF database.
    let write_tx = marf.storage_tx().unwrap();

    // Opening and reading via `from_path_readonly` must succeed immediately without blocking
    // on the active write lock.
    let mut ro_marf =
        MARF::<BlockHeaderHash>::from_path_readonly(db_path_str, MARFOpenOpts::default()).unwrap();
    assert_eq!(
        ro_marf.get(&block_1, "hello").unwrap(),
        Some(MARFValue::from(42u32))
    );
    let (val, proof) = ro_marf.get_with_proof(&block_1, "hello").unwrap().unwrap();
    assert_eq!(val, MARFValue::from(42u32));
    assert!(proof.verify(
        &TrieHash::from_key("hello"),
        &val,
        &ro_marf.get_root_hash_at(&block_1).unwrap(),
        &HashMap::new(),
    ));
    assert_matches!(ro_marf.begin_tx().err(), Some(Error::ReadOnlyError));

    drop(write_tx);
}

#[test]
fn test_marf_from_path_unconfirmed_readonly_under_write_lock() {
    for external_blobs in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("marf.sqlite");
        let db_path_str = db_path.to_str().unwrap();

        let make_opts = || {
            let mut opts = MARFOpenOpts::default();
            opts.external_blobs = external_blobs;
            opts
        };

        let mut marf = MARF::<BlockHeaderHash>::from_path(db_path_str, make_opts()).unwrap();
        let block_1 = BlockHeaderHash([0x21; 32]);
        {
            let mut tx = marf.begin_tx().unwrap();
            tx.begin(&BlockHeaderHash::sentinel(), &block_1).unwrap();
            tx.insert_batch(&["confirmed-k".to_string()], vec![MARFValue::from(7u32)])
                .unwrap();
            tx.commit().unwrap();
        }

        let mut unconfirmed_marf =
            MARF::<BlockHeaderHash>::from_path_unconfirmed(db_path_str, make_opts()).unwrap();
        let unconfirmed_tip = {
            let mut tx = unconfirmed_marf.begin_tx().unwrap();
            let tip = tx.begin_unconfirmed(&block_1).unwrap();
            tx.insert_batch(&["unconfirmed-k".to_string()], vec![MARFValue::from(99u32)])
                .unwrap();
            tx.commit().unwrap();
            tip
        };

        // Hold an active SQLite write lock while opening and reading unconfirmed state read-only.
        let write_tx = marf.storage_tx().unwrap();

        let mut ro_unconfirmed =
            MARF::<BlockHeaderHash>::from_path_unconfirmed_readonly(db_path_str, make_opts())
                .unwrap();
        assert_eq!(
            ro_unconfirmed.get(&unconfirmed_tip, "confirmed-k").unwrap(),
            Some(MARFValue::from(7u32))
        );
        assert_eq!(
            ro_unconfirmed
                .get(&unconfirmed_tip, "unconfirmed-k")
                .unwrap(),
            Some(MARFValue::from(99u32))
        );

        let mut root_to_block = ro_unconfirmed
            .borrow_storage_backend()
            .read_root_to_block_table()
            .unwrap();
        let unconfirmed_root = ro_unconfirmed.get_root_hash_at(&unconfirmed_tip).unwrap();
        root_to_block.insert(unconfirmed_root, unconfirmed_tip.clone());

        let (val, proof) = ro_unconfirmed
            .get_with_proof(&unconfirmed_tip, "unconfirmed-k")
            .unwrap()
            .unwrap();
        assert_eq!(val, MARFValue::from(99u32));
        assert!(proof.verify(
            &TrieHash::from_key("unconfirmed-k"),
            &val,
            &unconfirmed_root,
            &root_to_block,
        ));

        let (confirmed_val, confirmed_proof) = ro_unconfirmed
            .get_with_proof(&unconfirmed_tip, "confirmed-k")
            .unwrap()
            .unwrap();
        assert_eq!(confirmed_val, MARFValue::from(7u32));
        assert!(confirmed_proof.verify(
            &TrieHash::from_key("confirmed-k"),
            &confirmed_val,
            &unconfirmed_root,
            &root_to_block,
        ));

        assert_matches!(ro_unconfirmed.begin_tx().err(), Some(Error::ReadOnlyError));

        drop(write_tx);
    }
}

#[test]
fn test_marf_from_path_readonly_rejects_partial_migration() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("marf.sqlite");
    let db_path_str = db_path.to_str().unwrap();

    let mut opts = MARFOpenOpts::default();
    opts.external_blobs = true;
    let mut marf = MARF::<BlockHeaderHash>::from_path(db_path_str, opts).unwrap();

    let block_1 = BlockHeaderHash([0x31; 32]);
    let block_2 = BlockHeaderHash([0x32; 32]);
    {
        let mut tx = marf.begin_tx().unwrap();
        tx.begin(&BlockHeaderHash::sentinel(), &block_1).unwrap();
        tx.insert_batch(&["k1".to_string()], vec![MARFValue::from(1u32)])
            .unwrap();
        tx.commit().unwrap();
    }
    {
        let mut tx = marf.begin_tx().unwrap();
        tx.begin(&block_1, &block_2).unwrap();
        tx.insert_batch(&["k2".to_string()], vec![MARFValue::from(2u32)])
            .unwrap();
        tx.commit().unwrap();
    }

    // Simulate a partially-migrated DB: migrated_version lags schema_version and marf_data has
    // a mixture of internal (offset/length = 0) and external (offset/length != 0) rows.
    marf.sqlite_conn()
        .execute_batch(
            "UPDATE migrated_version SET version = 1;
             UPDATE marf_data SET external_offset = 0, external_length = 0 WHERE block_id = (SELECT MIN(block_id) FROM marf_data WHERE unconfirmed = 0);",
        )
        .unwrap();
    drop(marf);

    let mut ro_opts = MARFOpenOpts::default();
    ro_opts.external_blobs = true;
    assert_matches!(
        MARF::<BlockHeaderHash>::from_path_readonly(db_path_str, ro_opts).err(),
        Some(Error::CorruptionError(_))
    );
}

#[test]
fn test_marf_begin_from_sentinel_twice() {
    let marf_opts = MARFOpenOpts::default();
    let f = TrieFileStorage::new_memory(marf_opts).unwrap();
    let block_header_1 = BlockHeaderHash::from_bytes(&[1u8; 32]).unwrap();
    let block_header_2 = BlockHeaderHash::from_bytes(&[2u8; 32]).unwrap();
    let mut marf = MARF::from_storage(f);

    let path_1 = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    let triepath_1 = TrieHash::from_bytes(&path_1[..]).unwrap();

    let path_2 = [
        1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    let triepath_2 = TrieHash::from_bytes(&path_2[..]).unwrap();

    let value_1 = TrieLeaf::new(&[], &[1u8; 40]);
    let value_2 = TrieLeaf::new(&[], &[2u8; 40]);

    marf.begin(&BlockHeaderHash::sentinel(), &block_header_1)
        .unwrap();
    marf.insert_raw(triepath_1, value_1).unwrap();
    marf.commit_to(&block_header_1).unwrap();

    marf.begin(&BlockHeaderHash::sentinel(), &block_header_2)
        .unwrap();
    marf.insert_raw(triepath_2, value_2).unwrap();
    marf.commit_to(&block_header_2).unwrap();

    let read_value_1 = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &block_header_1,
        &triepath_1,
    )
    .unwrap()
    .unwrap();
    test_debug!("read_value_1 from {block_header_1:?} is {read_value_1:?}");

    let read_value_2 = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &block_header_2,
        &triepath_2,
    )
    .unwrap()
    .unwrap();
    test_debug!("read_value_2 from {block_header_2:?} is {read_value_2:?}");

    // should fail
    let read_value_1 = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &block_header_2,
        &triepath_1,
    )
    .unwrap_err();
    assert_matches!(read_value_1, Error::NotFoundError);
}

#[test]
fn test_marf_unconfirmed() {
    let marf_path = "/tmp/test_marf_unconfirmed";
    if std::fs::metadata(marf_path).is_ok() {
        std::fs::remove_file(marf_path).unwrap();
    }
    let marf_opts = MARFOpenOpts::default();
    let f = TrieFileStorage::<StacksBlockId>::open_unconfirmed(marf_path, marf_opts).unwrap();
    let mut marf = MARF::<StacksBlockId>::from_storage(f);

    let path_1 = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    let triepath_1 = TrieHash::from_bytes(&path_1[..]).unwrap();
    let value_1 = TrieLeaf::new(&[], &[1u8; 40]);

    let path_2 = [
        1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    let triepath_2 = TrieHash::from_bytes(&path_2[..]).unwrap();
    let value_2 = TrieLeaf::new(&[], &[2u8; 40]);

    let block_header = StacksBlockId([0x33u8; 32]);

    // set up a confirmed MARF
    {
        let marf_opts = MARFOpenOpts::default();
        let cf = TrieFileStorage::<StacksBlockId>::open(marf_path, marf_opts).unwrap();
        let mut confirmed_marf = MARF::<StacksBlockId>::from_storage(cf);
        confirmed_marf
            .begin(&StacksBlockId::sentinel(), &StacksBlockId([0x11; 32]))
            .unwrap();
        confirmed_marf.commit_to(&block_header).unwrap();
    }

    let unconfirmed_tip = marf.begin_unconfirmed(&block_header).unwrap();
    marf.insert_raw(triepath_1, value_1).unwrap();
    let mut tx = marf.begin_tx().unwrap();
    // Rejected serialized-trie operations leave the unconfirmed extension usable.
    assert_matches!(tx.serialize_and_discard(), Err(Error::UnconfirmedError));
    assert_matches!(
        tx.promote_from(
            &StacksBlockId([0x44; 32]),
            READER_PREFIX_LEN as u64,
            |_, _| panic!("unconfirmed promotion must not copy")
        ),
        Err(Error::UnconfirmedError)
    );
    tx.commit().unwrap();

    // read succeeds
    let read_value_1 = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &unconfirmed_tip,
        &triepath_1,
    )
    .unwrap()
    .unwrap();
    assert_eq!(read_value_1.data, MARFValue([1; 40]));
    test_debug!("read_value_1 from {unconfirmed_tip:?} is {read_value_1:?}");

    marf.begin_unconfirmed(&block_header).unwrap();
    marf.insert_raw(triepath_2, value_2).unwrap();
    marf.drop_current();

    // read still succeeds -- only current trie is dropped
    let read_value_1 = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &unconfirmed_tip,
        &triepath_1,
    )
    .unwrap()
    .unwrap();
    test_debug!("read_value_1 from {unconfirmed_tip:?} is {read_value_1:?}");

    // value 2 is dropped
    let e = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &unconfirmed_tip,
        &triepath_2,
    )
    .unwrap_err();
    assert_matches!(e, Error::NotFoundError);

    marf.begin_unconfirmed(&block_header).unwrap();
    marf.drop_unconfirmed();

    // value 1 is dropped
    let e = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &unconfirmed_tip,
        &triepath_1,
    )
    .unwrap_err();
    assert_matches!(e, Error::NotFoundError);

    // value 2 is dropped
    let e = MARF::get_path(
        &mut marf.borrow_storage_backend(),
        &unconfirmed_tip,
        &triepath_2,
    )
    .unwrap_err();
    assert_matches!(e, Error::NotFoundError);
}

#[test]
fn test_marf_commit_to_same_block_hash() {
    let sentinel: StacksBlockId = StacksBlockId::sentinel();
    let block_0 = StacksBlockId::from_bytes(&[0u8; 32]).unwrap();

    let marf_opts = MARFOpenOpts::default();
    let mut marf: MARF<StacksBlockId> = MARF::from_path(":memory:", marf_opts).unwrap();

    marf.begin(&sentinel, &block_0).unwrap();
    marf.insert("key1", MARFValue::from_value("value2"))
        .unwrap();
    marf.seal().unwrap();

    marf.with_conn(|conn| {
        let (cur_block, cur_opt_id) = conn.get_cur_block_and_id();
        // Before the commit the `TrieStorageConnection` knows just the next_chain_tip block
        assert_eq!(block_0, cur_block, "Current block before commit");
        assert_eq!(None, cur_opt_id, "Current id before commit");
    });

    // ensure that before a commit open chain tip is properly set
    assert_eq!(
        Some(&block_0),
        marf.get_open_chain_tip(),
        "Open tip block before commit"
    );
    assert_eq!(
        Some(0),
        marf.get_open_chain_tip_height(),
        "Open tip block height before commit"
    );

    // commit to the same block used in begin as next_chain_tip
    marf.commit_to(&block_0).unwrap();

    marf.with_conn(|conn| {
        let (cur_block, cur_opt_id) = conn.get_cur_block_and_id();
        // After the commit the `TrieStorageConnection` must knows both block and id (related to the block specified in `commit_to`)
        assert_eq!(block_0, cur_block, "Current block after commit");
        assert_eq!(Some(1), cur_opt_id, "Current id after commit");
    });

    // ensure that after a commit open chain tip gets reset
    assert_eq!(
        None,
        marf.get_open_chain_tip(),
        "Open tip block after commit"
    );
    assert_eq!(
        None,
        marf.get_open_chain_tip_height(),
        "Open tip block height after commit"
    );
}

#[test]
fn test_marf_commit_to_other_block_hash() {
    let sentinel: StacksBlockId = StacksBlockId::sentinel();
    let block_0 = StacksBlockId::from_bytes(&[0u8; 32]).unwrap();
    let block_1 = StacksBlockId::from_bytes(&[1u8; 32]).unwrap();

    let marf_opts = MARFOpenOpts::default();
    let mut marf: MARF<StacksBlockId> = MARF::from_path(":memory:", marf_opts).unwrap();

    marf.begin(&sentinel, &block_0).unwrap();
    marf.insert("key1", MARFValue::from_value("value2"))
        .unwrap();
    marf.seal().unwrap();

    marf.with_conn(|conn| {
        let (cur_block, cur_opt_id) = conn.get_cur_block_and_id();
        // Before the commit the `TrieStorageConnection` knows just the next_chain_tip block
        assert_eq!(block_0, cur_block, "Current block before commit");
        assert_eq!(None, cur_opt_id, "Current id before commit");
    });

    // ensure that before a commit open chain tip is properly set
    assert_eq!(
        Some(&block_0),
        marf.get_open_chain_tip(),
        "Open tip block before commit"
    );
    assert_eq!(
        Some(0),
        marf.get_open_chain_tip_height(),
        "Open tip block height before commit"
    );

    // commit to the same block used in begin as next_chain_tip
    marf.commit_to(&block_1).unwrap();

    marf.with_conn(|conn| {
        let (cur_block, cur_opt_id) = conn.get_cur_block_and_id();
        // After the commit the `TrieStorageConnection` must knows both block and id (related to the block specified in `commit_to`)
        assert_eq!(block_1, cur_block, "Current block after commit");
        assert_eq!(Some(1), cur_opt_id, "Current id after commit");
    });

    // ensure that after a commit open chain tip gets reset
    assert_eq!(
        None,
        marf.get_open_chain_tip(),
        "Open tip block after commit"
    );
    assert_eq!(
        None,
        marf.get_open_chain_tip_height(),
        "Open tip block height after commit"
    );
}

// ---------------------------------------------------------------------------
// for_each_leaf tests
// ---------------------------------------------------------------------------

/// Verify that the expected MARF metadata keys are present in the leaf set
/// for a MARF with blocks at heights 0..=`height`.
///
/// Expected metadata keys at height H with (H+1) blocks:
/// - `OWN_BLOCK_HEIGHT_KEY` (1 key)
/// - `BLOCK_HEIGHT_TO_HASH_MAPPING_KEY::<h>` for h in 0..=H (H+1 keys)
/// - `BLOCK_HASH_TO_HEIGHT_MAPPING_KEY::<block_hash>` for each block (H+1 keys)
///
/// Total metadata keys = 1 + (H+1) + (H+1) = 2H + 3
fn assert_metadata_keys_present(
    seen: &HashMap<TrieHash, MARFValue>,
    height: u32,
    blocks: &[StacksBlockId],
) {
    // OWN_BLOCK_HEIGHT_KEY
    let own_height_hash = TrieHash::from_key(OWN_BLOCK_HEIGHT_KEY);
    assert!(
        seen.contains_key(&own_height_hash),
        "missing metadata key: {OWN_BLOCK_HEIGHT_KEY}"
    );
    assert_eq!(
        seen[&own_height_hash],
        MARFValue::from(height),
        "OWN_BLOCK_HEIGHT_KEY should equal {height}"
    );

    // BLOCK_HEIGHT_TO_HASH_MAPPING_KEY::<h> for each height 0..=H
    for h in 0..=height {
        let key = format!("{BLOCK_HEIGHT_TO_HASH_MAPPING_KEY}::{h}");
        let hash = TrieHash::from_key(&key);
        assert!(seen.contains_key(&hash), "missing metadata key: {key}");
    }

    // BLOCK_HASH_TO_HEIGHT_MAPPING_KEY::<block_hash> for each block 0..=H
    for (i, bh) in blocks.iter().enumerate().take((height + 1) as usize) {
        let key = format!("{BLOCK_HASH_TO_HEIGHT_MAPPING_KEY}::{bh}");
        let hash = TrieHash::from_key(&key);
        assert!(
            seen.contains_key(&hash),
            "missing metadata key for block {i}: {key}"
        );
    }
}

/// Create a configurable multi-block MARF for tests.
///
/// `k1` is updated at every block (exercises backpointers at every depth).
/// For each block at height h > 0, inserts `keys_per_block` new keys.
/// Also creates:
/// - 10 common keys updated at every block
/// - 10 common keys updated only on some blocks
pub(super) fn setup_marf(
    path: &str,
    num_blocks: usize,
    keys_per_block: usize,
) -> (
    MARF<StacksBlockId>,
    Vec<StacksBlockId>,
    HashMap<String, String>,
) {
    let open_opts = MARFOpenOpts::new(TrieHashCalculationMode::Deferred, true);
    let mut marf = MARF::<StacksBlockId>::from_path(path, open_opts).unwrap();

    assert!(num_blocks > 0, "num_blocks must be > 0");
    let blocks: Vec<StacksBlockId> = (0..num_blocks)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[28..32].copy_from_slice(&((i as u32) + 1).to_be_bytes());
            StacksBlockId::from_bytes(&bytes).unwrap()
        })
        .collect();
    let mut expected_keys: HashMap<String, String> = HashMap::new();
    let common_always = 10;
    let common_sometimes = 10;

    // Block at height 0
    marf.begin(&StacksBlockId::sentinel(), &blocks[0]).unwrap();
    marf.insert("k1", MARFValue::from_value("v1_at_0")).unwrap();
    expected_keys.insert("k1".to_string(), "v1_at_0".to_string());
    for c in 0..common_always {
        let key = format!("common_all_{c}");
        let val = format!("common_all_{c}_at_0");
        marf.insert(&key, MARFValue::from_value(&val)).unwrap();
        expected_keys.insert(key, val);
    }
    for c in 0..common_sometimes {
        let key = format!("common_some_{c}");
        let val = format!("common_some_{c}_at_0");
        marf.insert(&key, MARFValue::from_value(&val)).unwrap();
        expected_keys.insert(key, val);
    }
    marf.seal().unwrap();
    marf.commit().unwrap();

    // Heights 1..(num_blocks-1)
    for i in 1..blocks.len() {
        marf.begin(&blocks[i - 1], &blocks[i]).unwrap();

        // Insert newly-introduced keys for this height.
        for j in 0..keys_per_block {
            let key_index = 2 + (i - 1) * keys_per_block + j;
            let key = format!("k{key_index}");
            let val = format!("v{key_index}_at_{i}");
            marf.insert(&key, MARFValue::from_value(&val)).unwrap();
            expected_keys.insert(key, val);
        }

        let k1_val = format!("v1_at_{i}");
        marf.insert("k1", MARFValue::from_value(&k1_val)).unwrap();
        expected_keys.insert("k1".to_string(), k1_val);
        for c in 0..common_always {
            let key = format!("common_all_{c}");
            let val = format!("common_all_{c}_at_{i}");
            marf.insert(&key, MARFValue::from_value(&val)).unwrap();
            expected_keys.insert(key, val);
        }
        for c in 0..common_sometimes {
            // each key updates on some heights, but not all heights
            if (i + c) % 3 == 0 {
                let key = format!("common_some_{c}");
                let val = format!("common_some_{c}_at_{i}");
                marf.insert(&key, MARFValue::from_value(&val)).unwrap();
                expected_keys.insert(key, val);
            }
        }
        marf.seal().unwrap();
        marf.commit().unwrap();
    }

    (marf, blocks, expected_keys)
}

#[test]
fn test_for_each_leaf_yields_all_keys() {
    let (mut marf, blocks, expected_keys) = setup_marf(":memory:", 2, 1);
    let b1 = blocks[0].clone();
    let b2 = blocks[1].clone();

    // b2 is the tip (last committed block = height 1).
    let seen: RefCell<HashMap<TrieHash, MARFValue>> = RefCell::new(HashMap::new());
    let leaf_count = marf
        .with_conn(|conn| {
            MARF::for_each_leaf(conn, &b2, |path, value| {
                seen.borrow_mut().insert(path, value);
                Ok(())
            })
        })
        .unwrap();
    let seen = seen.into_inner();

    assert_eq!(leaf_count, seen.len() as u64);

    // User keys: k1 and the first per-height key.
    assert_eq!(
        seen.get(&TrieHash::from_key("k1")).cloned().unwrap(),
        MARFValue::from_value("v1_at_1")
    );
    assert_eq!(
        seen.get(&TrieHash::from_key("k2")).cloned().unwrap(),
        MARFValue::from_value("v2_at_1")
    );
    for (key, val) in &expected_keys {
        let hash = TrieHash::from_key(key);
        assert!(seen.contains_key(&hash), "missing key {key} from walk");
        assert_eq!(
            seen[&hash],
            MARFValue::from_value(val),
            "value mismatch for key {key}"
        );
    }

    // Metadata keys: height 1 MARF with 2 blocks (b1, b2).
    // Expected: OWN_BLOCK_HEIGHT_KEY + 2 height-to-hash + 2 hash-to-height = 5 metadata.
    assert_metadata_keys_present(&seen, 1, &[b1, b2]);

    let expected_metadata = 1 + 2 * blocks.len();
    let expected_total = expected_keys.len() + expected_metadata;
    assert_eq!(
        leaf_count,
        expected_total as u64,
        "expected {expected_total} leaves ({} user + {expected_metadata} metadata)",
        expected_keys.len()
    );
}

#[test]
fn test_for_each_leaf_large_scale_resolves_backpointers_and_values() {
    let (mut marf, blocks, expected_keys) = setup_marf(":memory:", 300, 150);

    let block_at_tip = &blocks[299];

    let seen: RefCell<HashMap<TrieHash, MARFValue>> = RefCell::new(HashMap::new());
    let leaf_count = marf
        .with_conn(|conn| {
            MARF::for_each_leaf(conn, block_at_tip, |path, value| {
                seen.borrow_mut().insert(path, value);
                Ok(())
            })
        })
        .unwrap();
    let seen = seen.into_inner();

    assert_eq!(leaf_count, seen.len() as u64);

    // User keys: inserted keys + common keys.
    assert_eq!(
        seen.get(&TrieHash::from_key("k1")).cloned().unwrap(),
        MARFValue::from_value("v1_at_299"),
        "k1 should have latest value"
    );
    // Validate all inserted/common keys for both presence and value.
    for (key, val) in &expected_keys {
        let hash = TrieHash::from_key(key);
        assert!(seen.contains_key(&hash), "missing key {key} from walk");
        assert_eq!(
            seen[&hash],
            MARFValue::from_value(val),
            "value mismatch for key {key}"
        );
    }

    // Metadata keys: height 299 MARF with 300 blocks.
    assert_metadata_keys_present(&seen, 299, &blocks);

    // Total: all user keys + metadata (1 + 2 * num_blocks).
    let expected_metadata = 1 + 2 * 300;
    let expected_total = expected_keys.len() + expected_metadata;
    assert_eq!(
        leaf_count,
        expected_total as u64,
        "expected {expected_total} leaves ({} user + {expected_metadata} metadata)",
        expected_keys.len()
    );
}

#[test]
fn test_for_each_leaf_single_block() {
    let open_opts = MARFOpenOpts::new(TrieHashCalculationMode::Deferred, true);
    let mut marf = MARF::<StacksBlockId>::from_path(":memory:", open_opts).unwrap();

    let b1 = StacksBlockId::from_bytes(&[1u8; 32]).unwrap();
    marf.begin(&StacksBlockId::sentinel(), &b1).unwrap();
    marf.insert("alpha", MARFValue::from_value("a1")).unwrap();
    marf.insert("beta", MARFValue::from_value("b1")).unwrap();
    marf.insert("gamma", MARFValue::from_value("g1")).unwrap();
    marf.seal().unwrap();
    marf.commit().unwrap();

    let seen: RefCell<HashMap<TrieHash, MARFValue>> = RefCell::new(HashMap::new());
    let leaf_count = marf
        .with_conn(|conn| {
            MARF::for_each_leaf(conn, &b1, |path, value| {
                seen.borrow_mut().insert(path, value);
                Ok(())
            })
        })
        .unwrap();
    let seen = seen.into_inner();

    assert_eq!(leaf_count, seen.len() as u64);

    // User keys.
    assert_eq!(
        seen.get(&TrieHash::from_key("alpha")).cloned().unwrap(),
        MARFValue::from_value("a1")
    );
    assert_eq!(
        seen.get(&TrieHash::from_key("beta")).cloned().unwrap(),
        MARFValue::from_value("b1")
    );
    assert_eq!(
        seen.get(&TrieHash::from_key("gamma")).cloned().unwrap(),
        MARFValue::from_value("g1")
    );

    // Metadata keys: height 0, 1 block.
    // Expected: OWN_BLOCK_HEIGHT_KEY + 1 height-to-hash + 1 hash-to-height = 3 metadata.
    assert_metadata_keys_present(&seen, 0, &[b1]);

    // Total: 3 user + 3 metadata = 6.
    assert_eq!(leaf_count, 6, "expected 6 leaves (3 user + 3 metadata)");
}

#[test]
fn test_for_each_leaf_at_intermediate_height() {
    let (mut marf, blocks, _expected_keys) = setup_marf(":memory:", 300, 150);

    // Walk at height 4 (blocks[4]), NOT the tip.
    let block_at_4 = &blocks[4];

    let seen: RefCell<HashMap<TrieHash, MARFValue>> = RefCell::new(HashMap::new());
    let leaf_count = marf
        .with_conn(|conn| {
            MARF::for_each_leaf(conn, block_at_4, |path, value| {
                seen.borrow_mut().insert(path, value);
                Ok(())
            })
        })
        .unwrap();
    let seen = seen.into_inner();

    // k1 should have its height-4 value.
    assert_eq!(
        seen.get(&TrieHash::from_key("k1")).cloned().unwrap(),
        MARFValue::from_value("v1_at_4"),
        "k1 should have value from height 4"
    );
    for c in 0..10 {
        let key = format!("common_all_{c}");
        let val = format!("common_all_{c}_at_4");
        assert_eq!(
            seen.get(&TrieHash::from_key(&key)).cloned().unwrap(),
            MARFValue::from_value(&val),
            "{key} should have value from height 4"
        );
    }

    // k2..k601 should be present (150 inserted at each of heights 1-4).
    for i in 2..=601 {
        let key = format!("k{i}");
        assert!(
            seen.contains_key(&TrieHash::from_key(&key)),
            "expected key {key} at height 4"
        );
    }

    // k602+ should be absent at height 4.
    for i in 602..=610 {
        let key = format!("k{i}");
        assert!(
            !seen.contains_key(&TrieHash::from_key(&key)),
            "key {key} should NOT be visible at height 4"
        );
    }

    // Metadata keys: height 4, 5 blocks (blocks[0..=4]).
    // Expected: OWN_BLOCK_HEIGHT_KEY + 5 height-to-hash + 5 hash-to-height = 11 metadata.
    assert_metadata_keys_present(&seen, 4, &blocks[..5]);

    // Total: 621 user (k1 + 600 inserted + 20 common) + 11 metadata = 632.
    assert_eq!(leaf_count, seen.len() as u64);
    assert_eq!(
        leaf_count, 632,
        "expected 632 leaves (621 user + 11 metadata)"
    );
}

#[test]
fn test_for_each_leaf_callback_error_propagates() {
    let (mut marf, blocks, _expected_keys) = setup_marf(":memory:", 2, 1);
    let tip = &blocks[1];

    let call_count = Cell::new(0u64);
    let result = marf.with_conn(|conn| {
        MARF::for_each_leaf(conn, tip, |_path, _value| {
            call_count.set(call_count.get() + 1);
            if call_count.get() >= 1 {
                return Err(Error::CorruptionError(
                    "test error from callback".to_string(),
                ));
            }
            Ok(())
        })
    });

    assert!(result.is_err(), "expected error from callback");
    match result.unwrap_err() {
        Error::CorruptionError(msg) => {
            assert_eq!(msg, "test error from callback");
        }
        other => panic!("unexpected error type: {other:?}"),
    }
    assert_eq!(
        call_count.get(),
        1,
        "callback should have been called exactly once"
    );
}
