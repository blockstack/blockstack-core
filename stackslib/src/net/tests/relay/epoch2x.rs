// Copyright (C) 2024 Stacks Open Internet Foundation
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

use std::cell::RefCell;
use std::collections::HashMap;

use clarity::vm::ast::stack_depth_checker::StackDepthLimits;
use clarity::vm::costs::ExecutionCost;
use clarity::vm::types::{QualifiedContractIdentifier, StacksAddressExtensions};
use clarity::vm::ClarityVersion;
use pinny::tag;
use proptest::prelude::*;
use stacks_common::address::AddressHashMode;
use stacks_common::types::chainstate::{BlockHeaderHash, StacksBlockId};
use stacks_common::types::Address;
use stacks_common::util::hash::{Hash160, MerkleTree, Sha512Trunc256Sum};
use stacks_common::util::vrf::VRFProof;

use crate::burnchains::tests::TestMiner;
use crate::chainstate::stacks::db::blocks::MemPoolRejection;
use crate::chainstate::stacks::miner::{BlockBuilderSettings, StacksMicroblockBuilder};
use crate::chainstate::stacks::test::codec_all_transactions;
use crate::chainstate::stacks::tests::{
    make_coinbase, make_coinbase_with_nonce, make_smart_contract_with_version,
    make_user_stacks_transfer,
};
use crate::chainstate::stacks::{Error as ChainstateError, *};
use crate::core::*;
use crate::net::api::getinfo::RPCPeerInfoData;
use crate::net::asn::*;
use crate::net::chat::*;
use crate::net::db::PeerDB;
use crate::net::http::{HttpRequestContents, HttpRequestPreamble};
use crate::net::httpcore::StacksHttpMessage;
use crate::net::p2p::*;
use crate::net::relay::*;
use crate::net::test::*;
use crate::net::tests::download::epoch2x::run_get_blocks_and_microblocks;
use crate::net::{Error as net_error, *};
use crate::util_lib::test::*;

#[test]
fn test_sample_neighbors() {
    let neighbors: Vec<_> = (0..10)
        .map(|i| NeighborKey {
            peer_version: 12345,
            network_id: 0x80000000,
            addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
            port: i,
        })
        .collect();

    let neighbors_set: HashSet<_> = neighbors.clone().into_iter().collect();

    let empty_distribution: HashMap<NeighborKey, usize> = HashMap::new();

    assert_eq!(
        RelayerStats::sample_neighbors(empty_distribution.clone(), 0).len(),
        0
    );
    assert_eq!(
        RelayerStats::sample_neighbors(empty_distribution.clone(), 1).len(),
        0
    );
    assert_eq!(
        RelayerStats::sample_neighbors(empty_distribution.clone(), 5).len(),
        0
    );
    assert_eq!(
        RelayerStats::sample_neighbors(empty_distribution, 10).len(),
        0
    );

    let flat_distribution: HashMap<_, _> = neighbors.iter().map(|nk| (nk.clone(), 1)).collect();

    assert_eq!(
        RelayerStats::sample_neighbors(flat_distribution.clone(), 0).len(),
        0
    );
    assert_eq!(
        RelayerStats::sample_neighbors(flat_distribution.clone(), 1).len(),
        1
    );

    let flat_full_sample_set: HashSet<_> =
        RelayerStats::sample_neighbors(flat_distribution.clone(), 10)
            .into_iter()
            .collect();

    assert_eq!(flat_full_sample_set, neighbors_set);

    let flat_partial_sample_set: HashSet<_> =
        RelayerStats::sample_neighbors(flat_distribution.clone(), 5)
            .into_iter()
            .collect();

    assert_eq!(flat_partial_sample_set.len(), 5);

    let flat_unit_sample_set: HashSet<_> = RelayerStats::sample_neighbors(flat_distribution, 1)
        .into_iter()
        .collect();

    assert_eq!(flat_unit_sample_set.len(), 1);

    let biased_distribution: HashMap<_, _> = neighbors
        .iter()
        .enumerate()
        .map(|(i, nk)| (nk.clone(), if i == 0 { 10 } else { 1 }))
        .collect();

    assert_eq!(
        RelayerStats::sample_neighbors(biased_distribution.clone(), 0).len(),
        0
    );
    assert_eq!(
        RelayerStats::sample_neighbors(biased_distribution.clone(), 1).len(),
        1
    );

    let flat_full_sample_set: HashSet<_> =
        RelayerStats::sample_neighbors(biased_distribution.clone(), 10)
            .into_iter()
            .collect();

    assert_eq!(flat_full_sample_set, neighbors_set);

    let flat_partial_sample_set: HashSet<_> =
        RelayerStats::sample_neighbors(biased_distribution.clone(), 5)
            .into_iter()
            .collect();

    assert_eq!(flat_partial_sample_set.len(), 5);

    let flat_unit_sample_set: HashSet<_> = RelayerStats::sample_neighbors(biased_distribution, 1)
        .into_iter()
        .collect();

    assert_eq!(flat_unit_sample_set.len(), 1);
}

#[test]
fn test_relayer_stats_add_relyed_messages() {
    let mut relay_stats = RelayerStats::new();

    let all_transactions = codec_all_transactions(
        &TransactionVersion::Testnet,
        0x80000000,
        &TransactionAnchorMode::Any,
        &TransactionPostConditionMode::Allow,
        StacksEpochId::latest(),
    );
    assert!(all_transactions.len() > MAX_RECENT_MESSAGES);

    eprintln!("Test with {} transactions", all_transactions.len());

    let nk = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
        port: 54321,
    };

    // never overflow recent messages for a neighbor
    for (i, tx) in all_transactions.iter().enumerate() {
        relay_stats.add_relayed_message(nk.clone(), tx);

        assert_eq!(relay_stats.recent_messages.len(), 1);
        assert!(relay_stats.recent_messages.get(&nk).unwrap().len() <= MAX_RECENT_MESSAGES);

        assert_eq!(relay_stats.recent_updates.len(), 1);
    }

    assert_eq!(
        relay_stats.recent_messages.get(&nk).unwrap().len(),
        MAX_RECENT_MESSAGES
    );

    for transaction in all_transactions.iter().rev().take(MAX_RECENT_MESSAGES) {
        let digest = transaction.get_digest();
        let mut found = false;
        for (_, hash) in relay_stats.recent_messages.get(&nk).unwrap().iter() {
            found = found || (*hash == digest);
        }
        assert!(found);
    }

    // never overflow number of neighbors tracked
    for i in 0..(MAX_RELAYER_STATS + 1) {
        let mut new_nk = nk.clone();
        new_nk.peer_version += i as u32;

        relay_stats.add_relayed_message(new_nk, &all_transactions[0]);

        assert!(relay_stats.recent_updates.len() <= i + 1);
        assert!(relay_stats.recent_updates.len() <= MAX_RELAYER_STATS);
    }
}

#[test]
fn test_relayer_merge_stats() {
    let mut relayer_stats = RelayerStats::new();

    let na = NeighborAddress {
        addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
        port: 54321,
        public_key_hash: Hash160([0u8; 20]),
    };

    let relay_stats = RelayStats {
        num_messages: 1,
        num_bytes: 1,
        last_seen: 1,
    };

    let mut rs = HashMap::new();
    rs.insert(na.clone(), relay_stats);

    relayer_stats.merge_relay_stats(rs);
    assert_eq!(relayer_stats.relay_stats.len(), 1);
    assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_messages, 1);
    assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_bytes, 1);
    assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().last_seen, 1);
    assert_eq!(relayer_stats.relay_updates.len(), 1);

    let now = get_epoch_time_secs() + 60;

    let relay_stats_2 = RelayStats {
        num_messages: 2,
        num_bytes: 2,
        last_seen: now,
    };

    let mut rs = HashMap::new();
    rs.insert(na.clone(), relay_stats_2);

    relayer_stats.merge_relay_stats(rs);
    assert_eq!(relayer_stats.relay_stats.len(), 1);
    assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_messages, 3);
    assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_bytes, 3);
    assert!(
        relayer_stats.relay_stats.get(&na).unwrap().last_seen < now
            && relayer_stats.relay_stats.get(&na).unwrap().last_seen >= get_epoch_time_secs()
    );
    assert_eq!(relayer_stats.relay_updates.len(), 1);

    let relay_stats_3 = RelayStats {
        num_messages: 3,
        num_bytes: 3,
        last_seen: 0,
    };

    let mut rs = HashMap::new();
    rs.insert(na.clone(), relay_stats_3);

    relayer_stats.merge_relay_stats(rs);
    assert_eq!(relayer_stats.relay_stats.len(), 1);
    assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_messages, 3);
    assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_bytes, 3);
    assert!(
        relayer_stats.relay_stats.get(&na).unwrap().last_seen < now
            && relayer_stats.relay_stats.get(&na).unwrap().last_seen >= get_epoch_time_secs()
    );
    assert_eq!(relayer_stats.relay_updates.len(), 1);

    for i in 0..(MAX_RELAYER_STATS + 1) {
        let na = NeighborAddress {
            addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
            port: 14321 + (i as u16),
            public_key_hash: Hash160([0u8; 20]),
        };

        let now = get_epoch_time_secs() + (i as u64) + 1;

        let relay_stats = RelayStats {
            num_messages: 1,
            num_bytes: 1,
            last_seen: now,
        };

        let mut rs = HashMap::new();
        rs.insert(na.clone(), relay_stats.clone());

        relayer_stats.merge_relay_stats(rs);
        assert!(relayer_stats.relay_stats.len() <= MAX_RELAYER_STATS);
        assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_messages, 1);
        assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().num_bytes, 1);
        assert_eq!(relayer_stats.relay_stats.get(&na).unwrap().last_seen, now);
    }
}

#[test]
fn test_relay_inbound_peer_rankings() {
    let mut relay_stats = RelayerStats::new();

    let all_transactions = codec_all_transactions(
        &TransactionVersion::Testnet,
        0x80000000,
        &TransactionAnchorMode::Any,
        &TransactionPostConditionMode::Allow,
        StacksEpochId::latest(),
    );
    assert!(all_transactions.len() > MAX_RECENT_MESSAGES);

    let nk_1 = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
        port: 54321,
    };

    let nk_2 = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
        port: 54322,
    };

    let nk_3 = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
        port: 54323,
    };

    let dups = relay_stats.count_relay_dups(&all_transactions[0]);
    assert!(dups.is_empty());

    relay_stats.add_relayed_message(nk_1.clone(), &all_transactions[0]);
    relay_stats.add_relayed_message(nk_1.clone(), &all_transactions[0]);
    relay_stats.add_relayed_message(nk_1.clone(), &all_transactions[0]);

    let dups = relay_stats.count_relay_dups(&all_transactions[0]);
    assert_eq!(dups.len(), 1);
    assert_eq!(*dups.get(&nk_1).unwrap(), 3);

    relay_stats.add_relayed_message(nk_2.clone(), &all_transactions[0]);
    relay_stats.add_relayed_message(nk_2.clone(), &all_transactions[0]);
    relay_stats.add_relayed_message(nk_2.clone(), &all_transactions[0]);
    relay_stats.add_relayed_message(nk_2.clone(), &all_transactions[0]);

    let dups = relay_stats.count_relay_dups(&all_transactions[0]);
    assert_eq!(dups.len(), 2);
    assert_eq!(*dups.get(&nk_1).unwrap(), 3);
    assert_eq!(*dups.get(&nk_2).unwrap(), 4);

    // total dups == 7
    let dist = relay_stats.get_inbound_relay_rankings(
        &[nk_1.clone(), nk_2.clone(), nk_3.clone()],
        &all_transactions[0],
        0,
    );
    assert_eq!(*dist.get(&nk_1).unwrap(), 7 - 3 + 1);
    assert_eq!(*dist.get(&nk_2).unwrap(), 7 - 4 + 1);
    assert_eq!(*dist.get(&nk_3).unwrap(), 7 + 1);

    // high warmup period
    let dist = relay_stats.get_inbound_relay_rankings(
        &[nk_1.clone(), nk_2.clone(), nk_3.clone()],
        &all_transactions[0],
        100,
    );
    assert_eq!(*dist.get(&nk_1).unwrap(), 100 + 1);
    assert_eq!(*dist.get(&nk_2).unwrap(), 100 + 1);
    assert_eq!(*dist.get(&nk_3).unwrap(), 100 + 1);
}

#[test]
fn test_relay_outbound_peer_rankings() {
    let relay_stats = RelayerStats::new();

    let asn1 = ASEntry4 {
        prefix: 0x10000000,
        mask: 8,
        asn: 1,
        org: 1,
    };

    let asn2 = ASEntry4 {
        prefix: 0x20000000,
        mask: 8,
        asn: 2,
        org: 2,
    };

    let nk_1 = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x10, 0x11, 0x12, 0x13,
        ]),
        port: 54321,
    };

    let nk_2 = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x20, 0x21, 0x22, 0x23,
        ]),
        port: 54322,
    };

    let nk_3 = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x20, 0x21, 0x22, 0x24,
        ]),
        port: 54323,
    };

    let n1 = Neighbor {
        addr: nk_1.clone(),
        public_key: Secp256k1PublicKey::from_hex(
            "0260569384baa726f877d47045931e5310383f18d0b243a9b6c095cee6ef19abd6",
        )
        .unwrap(),
        expire_block: 4302,
        last_contact_time: 0,
        allowed: 0,
        denied: 0,
        asn: 1,
        org: 1,
        in_degree: 0,
        out_degree: 0,
    };

    let n2 = Neighbor {
        addr: nk_2.clone(),
        public_key: Secp256k1PublicKey::from_hex(
            "02465f9ff58dfa8e844fec86fa5fc3fd59c75ea807e20d469b0a9f885d2891fbd4",
        )
        .unwrap(),
        expire_block: 4302,
        last_contact_time: 0,
        allowed: 0,
        denied: 0,
        asn: 2,
        org: 2,
        in_degree: 0,
        out_degree: 0,
    };

    let n3 = Neighbor {
        addr: nk_3.clone(),
        public_key: Secp256k1PublicKey::from_hex(
            "032d8a1ea2282c1514fdc1a6f21019561569d02a225cf7c14b4f803b0393cef031",
        )
        .unwrap(),
        expire_block: 4302,
        last_contact_time: 0,
        allowed: 0,
        denied: 0,
        asn: 2,
        org: 2,
        in_degree: 0,
        out_degree: 0,
    };

    let peerdb = PeerDB::connect_memory(
        0x80000000,
        0,
        4032,
        UrlString::try_from("http://foo.com").unwrap(),
        &[asn1, asn2],
        &[n1, n2, n3],
    )
    .unwrap();

    let asn_count =
        RelayerStats::count_ASNs(peerdb.conn(), &[nk_1.clone(), nk_2.clone(), nk_3.clone()])
            .unwrap();
    assert_eq!(asn_count.len(), 3);
    assert_eq!(*asn_count.get(&nk_1).unwrap(), 1);
    assert_eq!(*asn_count.get(&nk_2).unwrap(), 2);
    assert_eq!(*asn_count.get(&nk_3).unwrap(), 2);

    let ranking = relay_stats
        .get_outbound_relay_rankings(&peerdb, &[nk_1.clone(), nk_2.clone(), nk_3.clone()])
        .unwrap();
    assert_eq!(ranking.len(), 3);
    assert_eq!(*ranking.get(&nk_1).unwrap(), 5 - 1 + 1);
    assert_eq!(*ranking.get(&nk_2).unwrap(), 5 - 2 + 1);
    assert_eq!(*ranking.get(&nk_3).unwrap(), 5 - 2 + 1);

    let ranking = relay_stats
        .get_outbound_relay_rankings(&peerdb, &[nk_2.clone(), nk_3.clone()])
        .unwrap();
    assert_eq!(ranking.len(), 2);
    assert_eq!(*ranking.get(&nk_2).unwrap(), 4 - 2 + 1);
    assert_eq!(*ranking.get(&nk_3).unwrap(), 4 - 2 + 1);
}

fn http_rpc(peer_http: u16, request: StacksHttpRequest) -> Result<StacksHttpResponse, net_error> {
    use std::net::TcpStream;

    let mut sock = TcpStream::connect(
        format!("127.0.0.1:{}", peer_http)
            .parse::<SocketAddr>()
            .unwrap(),
    )
    .unwrap();

    let request_bytes = request.try_serialize().unwrap();
    match sock.write_all(&request_bytes) {
        Ok(_) => {}
        Err(e) => {
            test_debug!("Client failed to write: {:?}", &e);
            return Err(net_error::WriteError(e));
        }
    }

    let mut resp = vec![];
    match sock.read_to_end(&mut resp) {
        Ok(_) => {
            if resp.is_empty() {
                test_debug!("Client did not receive any data");
                return Err(net_error::PermanentlyDrained);
            }
        }
        Err(e) => {
            test_debug!("Client failed to read: {:?}", &e);
            return Err(net_error::ReadError(e));
        }
    }

    test_debug!("Client received {} bytes", resp.len());
    let response = StacksHttp::parse_response(
        &request.preamble().verb,
        &request.preamble().path_and_query_str,
        &resp,
    )
    .unwrap();
    match response {
        StacksHttpMessage::Response(x) => Ok(x),
        _ => {
            panic!("Did not receive a Response");
        }
    }
}

fn http_get_info(http_port: u16) -> RPCPeerInfoData {
    let mut request = HttpRequestPreamble::new_for_peer(
        PeerHost::from_host_port("127.0.0.1".to_string(), http_port),
        "GET".to_string(),
        "/v2/info".to_string(),
    );
    request.keep_alive = false;
    let getinfo = StacksHttpRequest::new(request, HttpRequestContents::new());
    let response = http_rpc(http_port, getinfo).unwrap();

    response.decode_peer_info().unwrap()
}

fn http_post_block(http_port: u16, consensus_hash: &ConsensusHash, block: &StacksBlock) -> bool {
    test_debug!(
        "upload block {}/{} to localhost:{}",
        consensus_hash,
        block.block_hash(),
        http_port
    );
    let mut request = HttpRequestPreamble::new_for_peer(
        PeerHost::from_host_port("127.0.0.1".to_string(), http_port),
        "POST".to_string(),
        "/v2/blocks".to_string(),
    );
    request.keep_alive = false;
    let post_block =
        StacksHttpRequest::new(request, HttpRequestContents::new().payload_stacks(block));

    let response = http_rpc(http_port, post_block).unwrap();
    let accepted = response.decode_stacks_block_accepted().unwrap();
    accepted.accepted
}

fn http_post_microblock(
    http_port: u16,
    consensus_hash: &ConsensusHash,
    block_hash: &BlockHeaderHash,
    mblock: &StacksMicroblock,
) -> bool {
    test_debug!(
        "upload microblock {}/{}-{} to localhost:{}",
        consensus_hash,
        block_hash,
        mblock.block_hash(),
        http_port
    );
    let mut request = HttpRequestPreamble::new_for_peer(
        PeerHost::from_host_port("127.0.0.1".to_string(), http_port),
        "POST".to_string(),
        "/v2/microblocks".to_string(),
    );
    request.keep_alive = false;
    let tip = StacksBlockHeader::make_index_block_hash(consensus_hash, block_hash);
    let post_microblock = StacksHttpRequest::new(
        request,
        HttpRequestContents::new()
            .payload_stacks(mblock)
            .for_specific_tip(tip),
    );

    let response = http_rpc(http_port, post_microblock).unwrap();
    let payload = response.get_http_payload_ok().unwrap();
    let bhh: BlockHeaderHash = serde_json::from_value(payload.try_into().unwrap()).unwrap();
    true
}

#[test]
#[ignore]
fn test_get_blocks_and_microblocks_upload_blocks_http() {
    with_timeout(600, || {
        let (port_sx, port_rx) = std::sync::mpsc::sync_channel(1);
        let (block_sx, block_rx) = std::sync::mpsc::sync_channel(1);

        std::thread::spawn(move || loop {
            eprintln!("Get port");
            let remote_port: u16 = port_rx.recv().unwrap();
            eprintln!("Got port {}", remote_port);

            eprintln!("Send getinfo");
            let peer_info = http_get_info(remote_port);
            eprintln!("Got getinfo! {:?}", &peer_info);
            let idx = peer_info.stacks_tip_height as usize;

            eprintln!("Get blocks and microblocks");
            let blocks_and_microblocks: Vec<(
                ConsensusHash,
                Option<StacksBlock>,
                Option<Vec<StacksMicroblock>>,
            )> = block_rx.recv().unwrap();
            eprintln!("Got blocks and microblocks!");

            if idx >= blocks_and_microblocks.len() {
                eprintln!("Out of blocks to send!");
                return;
            }

            eprintln!(
                "Upload block {}",
                &blocks_and_microblocks[idx].1.as_ref().unwrap().block_hash()
            );
            http_post_block(
                remote_port,
                &blocks_and_microblocks[idx].0,
                blocks_and_microblocks[idx].1.as_ref().unwrap(),
            );
            for mblock in blocks_and_microblocks[idx].2.as_ref().unwrap().iter() {
                eprintln!("Upload microblock {}", mblock.block_hash());
                http_post_microblock(
                    remote_port,
                    &blocks_and_microblocks[idx].0,
                    &blocks_and_microblocks[idx].1.as_ref().unwrap().block_hash(),
                    mblock,
                );
            }
        });

        let original_blocks_and_microblocks = RefCell::new(vec![]);
        let port_sx_cell = RefCell::new(port_sx);
        let block_sx_cell = RefCell::new(block_sx);

        run_get_blocks_and_microblocks(
            "test_get_blocks_and_microblocks_upload_blocks_http",
            4250,
            2,
            |ref mut peer_configs| {
                // build initial network topology.
                assert_eq!(peer_configs.len(), 2);

                // peer 0 produces the blocks
                peer_configs[0].connection_opts.disable_chat_neighbors = true;

                // peer 0 sends them to peer 1
                peer_configs[1].connection_opts.disable_chat_neighbors = true;
                peer_configs[1].connection_opts.disable_inv_sync = true;

                // disable nat punches -- disconnect/reconnect
                // clears inv state
                peer_configs[0].connection_opts.disable_natpunch = true;
                peer_configs[1].connection_opts.disable_natpunch = true;

                // generous timeouts
                peer_configs[0].connection_opts.timeout = 180;
                peer_configs[1].connection_opts.timeout = 180;

                let peer_0 = peer_configs[0].to_neighbor();
                let peer_1 = peer_configs[1].to_neighbor();
            },
            |num_blocks, ref mut peers| {
                let tip = SortitionDB::get_canonical_burn_chain_tip(peers[0].sortdb_ref().conn())
                    .unwrap();
                let this_reward_cycle = peers[0]
                    .config
                    .chain_config
                    .burnchain
                    .block_height_to_reward_cycle(tip.block_height)
                    .unwrap();

                // build up block data to replicate
                let mut block_data = vec![];
                for _ in 0..num_blocks {
                    // only produce blocks for a single reward
                    // cycle, since pushing block/microblock
                    // announcements in reward cycles the remote
                    // peer doesn't know about won't work.
                    let tip =
                        SortitionDB::get_canonical_burn_chain_tip(peers[0].sortdb_ref().conn())
                            .unwrap();
                    if peers[0]
                        .config
                        .chain_config
                        .burnchain
                        .block_height_to_reward_cycle(tip.block_height)
                        .unwrap()
                        != this_reward_cycle
                    {
                        continue;
                    }

                    let (mut burn_ops, stacks_block, microblocks) = peers[0].make_default_tenure();

                    let (_, burn_header_hash, consensus_hash) =
                        peers[0].next_burnchain_block(burn_ops.clone());
                    peers[0].process_stacks_epoch_at_tip(&stacks_block, &microblocks);

                    TestPeer::set_ops_burn_header_hash(&mut burn_ops, &burn_header_hash);

                    for i in 1..peers.len() {
                        peers[i].next_burnchain_block_raw(burn_ops.clone());
                    }

                    let sn =
                        SortitionDB::get_canonical_burn_chain_tip(peers[0].sortdb_ref().conn())
                            .unwrap();
                    block_data.push((
                        sn.consensus_hash.clone(),
                        Some(stacks_block),
                        Some(microblocks),
                    ));
                }

                assert_eq!(block_data.len(), 5);

                *original_blocks_and_microblocks.borrow_mut() = block_data.clone();

                block_data
            },
            |ref mut peers| {
                let blocks_and_microblocks = original_blocks_and_microblocks.borrow().clone();
                let remote_port = peers[1].config.http_port;

                let port_sx = port_sx_cell.borrow_mut();
                let block_sx = block_sx_cell.borrow_mut();

                let _ = (*port_sx).try_send(remote_port);
                let _ = (*block_sx).try_send(blocks_and_microblocks);
            },
            |ref peer| {
                // check peer health
                // TODO
                true
            },
            |_| true,
        );
    })
}

/// Epoch 2.x block and microblock pushes, and announcements of them, are obsolete.  They do
/// not reach the relayer, both when first received (`buffer`) and when retried later.
#[rstest]
#[case::first_receipt(true)]
#[case::retry(false)]
fn test_legacy_block_pushes_are_dropped(#[case] buffer: bool) {
    let mut peer = TestPeer::new(TestPeerConfig::new(
        &format!("{}-{buffer}", function_name!()),
        0,
        0,
    ));
    let (burn_ops, block, microblocks) = peer.make_default_tenure();
    let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops);
    let tx = block.txs[0].clone();

    let nk = NeighborKey {
        peer_version: 12345,
        network_id: 0x80000000,
        addrbytes: PeerAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
        port: 12345,
    };
    let msgs: Vec<_> = [
        StacksMessageType::BlocksAvailable(BlocksAvailableData::new()),
        StacksMessageType::MicroblocksAvailable(BlocksAvailableData::new()),
        StacksMessageType::Blocks(BlocksData {
            blocks: vec![BlocksDatum(consensus_hash.clone(), block.clone())],
        }),
        StacksMessageType::Microblocks(MicroblocksData {
            index_anchor_block: StacksBlockHeader::make_index_block_hash(
                &consensus_hash,
                &block.block_hash(),
            ),
            microblocks,
        }),
        StacksMessageType::Transaction(tx.clone()),
    ]
    .into_iter()
    .map(|payload| {
        StacksMessage::from_chain_view(
            peer.network.bound_neighbor_key().peer_version,
            peer.network.bound_neighbor_key().network_id,
            peer.network.get_chain_view(),
            payload,
        )
    })
    .collect();
    let unsolicited: PendingMessages = HashMap::from([(
        (1, nk.clone()),
        PendingMessagesFrom::new(
            NeighborAddress::from_neighbor_key(nk, Hash160([0u8; 20])),
            msgs,
        ),
    )]);

    let sortdb = peer.chain.sortdb.take().unwrap();
    let stacks_node = peer.chain.stacks_node.take().unwrap();
    let unhandled = peer.network.handle_unsolicited_sortition_messages(
        &sortdb,
        &stacks_node.chainstate,
        unsolicited,
        buffer,
    );

    // nothing was buffered, and only the transaction is left for the relayer
    assert!(peer.network.pending_messages.is_empty());
    let payloads: Vec<_> = unhandled
        .into_values()
        .flat_map(|inbox| inbox.messages)
        .map(|msg| msg.payload)
        .collect();
    assert_eq!(payloads, vec![StacksMessageType::Transaction(tx)]);
}

pub fn make_contract_tx(
    sender: &StacksPrivateKey,
    cur_nonce: u64,
    tx_fee: u64,
    name: &str,
    contract: &str,
) -> StacksTransaction {
    let sender_spending_condition =
        TransactionSpendingCondition::new_singlesig_p2pkh(StacksPublicKey::from_private(sender))
            .expect("Failed to create p2pkh spending condition from public key.");

    let spending_auth = TransactionAuth::Standard(sender_spending_condition);

    let mut tx_contract = StacksTransaction::new(
        TransactionVersion::Testnet,
        spending_auth,
        TransactionPayload::new_smart_contract(name, contract, None).unwrap(),
    );

    tx_contract.chain_id = 0x80000000;
    tx_contract.auth.set_origin_nonce(cur_nonce);
    tx_contract.set_tx_fee(tx_fee);

    let mut tx_signer = StacksTransactionSigner::new(&tx_contract);
    tx_signer.sign_origin(sender).unwrap();

    tx_signer.get_tx().unwrap()
}

struct DeepTransactions {
    pub tx_high: StacksTransaction,
    pub tx_edge: StacksTransaction,
    pub tx_exceeds: StacksTransaction,
}

fn setup_deep_txs(epoch_id: StacksEpochId) -> DeepTransactions {
    let spender_sk_1 = StacksPrivateKey::random();
    let spender_sk_2 = StacksPrivateKey::random();
    let spender_sk_3 = StacksPrivateKey::random();

    let edge_repeat_factor = StackDepthLimits::for_epoch(epoch_id).max_nesting_depth() - 1;
    let tx_edge_body_start = "{ a : ".repeat(edge_repeat_factor as usize);
    let tx_edge_body_end = "} ".repeat(edge_repeat_factor as usize);
    let tx_edge_body = format!("{tx_edge_body_start}u1 {tx_edge_body_end}");

    let tx_edge = make_contract_tx(
        &spender_sk_1,
        0,
        (tx_edge_body.len() * 100) as u64,
        "test-edge",
        &tx_edge_body,
    );

    // something just over the limit of the expression depth
    let exceeds_repeat_factor = edge_repeat_factor + 1;
    let tx_exceeds_body_start = "{ a : ".repeat(exceeds_repeat_factor as usize);
    let tx_exceeds_body_end = "} ".repeat(exceeds_repeat_factor as usize);
    let tx_exceeds_body = format!("{tx_exceeds_body_start}u1 {tx_exceeds_body_end}");

    let tx_exceeds = make_contract_tx(
        &spender_sk_2,
        0,
        (tx_exceeds_body.len() * 100) as u64,
        "test-exceeds",
        &tx_exceeds_body,
    );

    // something stupidly high over the expression depth
    let high_repeat_factor = 128 * 1024;
    let tx_high_body_start = "{ a : ".repeat(high_repeat_factor as usize);
    let tx_high_body_end = "} ".repeat(high_repeat_factor as usize);
    let tx_high_body = format!("{tx_high_body_start}u1 {tx_high_body_end}");

    let tx_high = make_contract_tx(
        &spender_sk_3,
        0,
        (tx_high_body.len() * 100) as u64,
        "test-high",
        &tx_high_body,
    );
    DeepTransactions {
        tx_high,
        tx_edge,
        tx_exceeds,
    }
}

#[rstest]
#[case::epoch20(StacksEpochId::Epoch20)]
#[case::epoch2_05(StacksEpochId::Epoch2_05)]
fn static_problematic_txs_pre_epoch21(#[case] epoch_id: StacksEpochId) {
    let DeepTransactions {
        tx_high,
        tx_edge,
        tx_exceeds,
    } = setup_deep_txs(epoch_id);
    assert!(Relayer::static_check_problematic_relayed_tx(false, epoch_id, &tx_edge).is_ok());
    assert!(Relayer::static_check_problematic_relayed_tx(false, epoch_id, &tx_exceeds).is_err());
    assert!(Relayer::static_check_problematic_relayed_tx(false, epoch_id, &tx_high).is_err());
}

#[rstest]
#[case::epoch_21(StacksEpochId::Epoch21)]
#[case::epoch_22(StacksEpochId::Epoch22)]
#[case::epoch_23(StacksEpochId::Epoch23)]
#[case::epoch_24(StacksEpochId::Epoch24)]
#[case::epoch_25(StacksEpochId::Epoch25)]
#[case::epoch_30(StacksEpochId::Epoch30)]
#[case::epoch_31(StacksEpochId::Epoch31)]
#[case::epoch_32(StacksEpochId::Epoch32)]
#[case::epoch_33(StacksEpochId::Epoch33)]
#[case::epoch_34(StacksEpochId::Epoch34)]
fn static_problematic_txs_post_epoch21(#[case] epoch_id: StacksEpochId) {
    let DeepTransactions {
        tx_high,
        tx_edge,
        tx_exceeds,
    } = setup_deep_txs(epoch_id);
    let should_reject = epoch_id.rejects_parse_depth_errors();

    for (tx_name, tx) in [
        ("tx_edge", &tx_edge),
        ("tx_exceeds", &tx_exceeds),
        ("tx_high", &tx_high),
    ] {
        let is_rejected =
            Relayer::static_check_problematic_relayed_tx(false, epoch_id, tx).is_err();
        assert_eq!(
            is_rejected, should_reject,
            "unexpected static check result for {tx_name} in epoch {epoch_id:?}"
        );
    }
}

#[test]
fn process_new_blocks_rejects_problematic_asts() {
    let privk = StacksPrivateKey::from_hex(
        "42faca653724860da7a41bfcef7e6ba78db55146f6900de8cb2a9f760ffac70c01",
    )
    .unwrap();
    let addr = StacksAddress::from_public_keys(
        C32_ADDRESS_VERSION_TESTNET_SINGLESIG,
        &AddressHashMode::SerializeP2PKH,
        1,
        &vec![StacksPublicKey::from_private(&privk)],
    )
    .unwrap();

    let initial_balances = vec![(addr.to_account_principal(), 100000000000)];

    let mut peer_config = TestPeerConfig::new(function_name!(), 32019, 32020);
    peer_config.chain_config.initial_balances = initial_balances;
    peer_config.chain_config.epochs = Some(EpochList::new(&[
        StacksEpoch {
            epoch_id: StacksEpochId::Epoch20,
            start_height: 0,
            end_height: 1,
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_0,
        },
        StacksEpoch {
            epoch_id: StacksEpochId::Epoch2_05,
            start_height: 1,
            end_height: i64::MAX as u64,
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_05,
        },
    ]));
    let burnchain = peer_config.chain_config.burnchain.clone();

    // activate new AST rules right away
    let mut peer = TestPeer::new(peer_config);
    let sortdb = peer.chain.sortdb.take().unwrap();
    peer.chain.sortdb = Some(sortdb);

    let chainstate_path = peer.chain.chainstate_path.clone();

    let first_stacks_block_height = {
        let sn = SortitionDB::get_canonical_burn_chain_tip(peer.sortdb_ref().conn()).unwrap();
        sn.block_height
    };

    let recipient_addr_str = "ST1RFD5Q2QPK3E0F08HG9XDX7SSC7CNRS0QR0SGEV";
    let recipient = StacksAddress::from_string(recipient_addr_str).unwrap();

    let DeepTransactions { tx_high, .. } = setup_deep_txs(StacksEpochId::Epoch2_05);
    let tx_high_txid = tx_high.txid();
    let tx_high_len = {
        let mut bytes = vec![];
        tx_high.consensus_serialize(&mut bytes).unwrap();
        bytes.len() as u64
    };

    let tip = SortitionDB::get_canonical_burn_chain_tip(peer.sortdb_ref().conn()).unwrap();

    let mblock_privk = StacksPrivateKey::random();

    // make one tenure with a valid block, but problematic microblocks
    let (burn_ops, block, microblocks) = peer.make_tenure(
        |ref mut miner,
         ref mut sortdb,
         ref mut chainstate,
         vrf_proof,
         ref parent_opt,
         ref parent_microblock_header_opt| {
            let parent_tip = match parent_opt {
                None => StacksChainState::get_genesis_header_info(chainstate.db()).unwrap(),
                Some(block) => {
                    let ic = sortdb.index_conn();
                    let snapshot = SortitionDB::get_block_snapshot_for_winning_stacks_block(
                        &ic,
                        &tip.sortition_id,
                        &block.block_hash(),
                    )
                    .unwrap()
                    .unwrap(); // succeeds because we don't fork
                    StacksChainState::get_anchored_block_header_info(
                        chainstate.db(),
                        &snapshot.consensus_hash,
                        &snapshot.winning_stacks_block_hash,
                    )
                    .unwrap()
                    .unwrap()
                }
            };

            let parent_header_hash = parent_tip.anchored_header.block_hash();
            let parent_consensus_hash = parent_tip.consensus_hash.clone();
            let coinbase_tx = make_coinbase(miner, 0);

            let block_builder = StacksBlockBuilder::make_regtest_block_builder(
                &burnchain,
                &parent_tip,
                vrf_proof,
                tip.total_burn,
                &Hash160::from_node_public_key(&StacksPublicKey::from_private(&mblock_privk)),
            )
            .unwrap();

            let block = StacksBlockBuilder::make_anchored_block_from_txs(
                block_builder,
                chainstate,
                &sortdb.index_handle(&tip.sortition_id),
                vec![coinbase_tx],
            )
            .unwrap()
            .0;

            (block, vec![])
        },
    );

    let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops);
    peer.process_stacks_epoch(&block, &consensus_hash, &[]);

    let tip = SortitionDB::get_canonical_burn_chain_tip(peer.sortdb_ref().conn()).unwrap();

    let (burn_ops, bad_block, mut microblocks) = peer.make_tenure(
        |ref mut miner,
         ref mut sortdb,
         ref mut chainstate,
         vrf_proof,
         ref parent_opt,
         ref parent_microblock_header_opt| {
            let parent_tip = match parent_opt {
                None => StacksChainState::get_genesis_header_info(chainstate.db()).unwrap(),
                Some(block) => {
                    let ic = sortdb.index_conn();
                    let snapshot = SortitionDB::get_block_snapshot_for_winning_stacks_block(
                        &ic,
                        &tip.sortition_id,
                        &block.block_hash(),
                    )
                    .unwrap()
                    .unwrap(); // succeeds because we don't fork
                    StacksChainState::get_anchored_block_header_info(
                        chainstate.db(),
                        &snapshot.consensus_hash,
                        &snapshot.winning_stacks_block_hash,
                    )
                    .unwrap()
                    .unwrap()
                }
            };

            let parent_header_hash = parent_tip.anchored_header.block_hash();
            let parent_consensus_hash = parent_tip.consensus_hash.clone();
            let parent_index_hash = StacksBlockHeader::make_index_block_hash(
                &parent_consensus_hash,
                &parent_header_hash,
            );
            let coinbase_tx = make_coinbase(miner, 0);

            let mblock_privk = miner.next_microblock_privkey();
            let block_builder = StacksBlockBuilder::make_regtest_block_builder(
                &burnchain,
                &parent_tip,
                vrf_proof,
                tip.total_burn,
                &Hash160::from_node_public_key(&StacksPublicKey::from_private(&mblock_privk)),
            )
            .unwrap();

            // this tx would be problematic without our checks
            if let Err(ChainstateError::ProblematicTransaction(txid)) =
                StacksBlockBuilder::make_anchored_block_from_txs(
                    block_builder,
                    chainstate,
                    &sortdb.index_handle(&tip.sortition_id),
                    vec![coinbase_tx.clone(), tx_high.clone()],
                )
            {
                assert_eq!(txid, tx_high_txid);
            } else {
                panic!("Did not get Error::ProblematicTransaction");
            }

            // make a bad block anyway
            // don't worry about the state root
            let block_builder = StacksBlockBuilder::make_regtest_block_builder(
                &burnchain,
                &parent_tip,
                vrf_proof,
                tip.total_burn,
                &Hash160::from_node_public_key(&StacksPublicKey::from_private(&mblock_privk)),
            )
            .unwrap();
            let bad_block = StacksBlockBuilder::make_anchored_block_from_txs(
                block_builder,
                chainstate,
                &sortdb.index_handle(&tip.sortition_id),
                vec![coinbase_tx],
            )
            .unwrap();

            let mut bad_block = bad_block.0;
            bad_block.txs.push(tx_high.clone());

            let txid_vecs: Vec<_> = bad_block
                .txs
                .iter()
                .map(|tx| tx.txid().as_bytes().to_vec())
                .collect();

            let merkle_tree = MerkleTree::<Sha512Trunc256Sum>::new(&txid_vecs);
            bad_block.header.tx_merkle_root = merkle_tree.root();

            chainstate
                .reload_unconfirmed_state(
                    &sortdb.index_handle(&tip.sortition_id),
                    parent_index_hash.clone(),
                )
                .unwrap();

            // make a bad microblock
            let iconn = &sortdb.index_handle(&tip.sortition_id);
            let mut microblock_builder = StacksMicroblockBuilder::new(
                parent_header_hash.clone(),
                parent_consensus_hash.clone(),
                chainstate,
                iconn,
                BlockBuilderSettings::max_value(),
            )
            .unwrap();

            // miner should fail with just the bad tx, since it's problematic
            let mblock_err = microblock_builder
                .mine_next_microblock_from_txs(vec![(tx_high.clone(), tx_high_len)], &mblock_privk)
                .unwrap_err();
            if let ChainstateError::NoTransactionsToMine = mblock_err {
            } else {
                panic!("Did not get NoTransactionsToMine");
            }

            let token_transfer =
                make_user_stacks_transfer(&privk, 0, 200, &recipient.to_account_principal(), 123);
            let tt_len = {
                let mut bytes = vec![];
                token_transfer.consensus_serialize(&mut bytes).unwrap();
                bytes.len() as u64
            };

            let mut bad_mblock = microblock_builder
                .mine_next_microblock_from_txs(
                    vec![(token_transfer, tt_len), (tx_high.clone(), tx_high_len)],
                    &mblock_privk,
                )
                .unwrap();

            // miner shouldn't include the bad tx, since it's problematic
            assert_eq!(bad_mblock.txs.len(), 1);
            bad_mblock.txs.push(tx_high.clone());

            // force it in anyway
            let txid_vecs: Vec<_> = bad_mblock
                .txs
                .iter()
                .map(|tx| tx.txid().as_bytes().to_vec())
                .collect();

            let merkle_tree = MerkleTree::<Sha512Trunc256Sum>::new(&txid_vecs);
            bad_mblock.header.tx_merkle_root = merkle_tree.root();
            bad_mblock.sign(&mblock_privk).unwrap();

            (bad_block, vec![bad_mblock])
        },
    );

    let bad_mblock = microblocks.pop().unwrap();
    let (_, _, new_consensus_hash) = peer.next_burnchain_block(burn_ops);
    peer.process_stacks_epoch(&bad_block, &new_consensus_hash, &[]);

    // stuff them all into each possible field of NetworkResult
    // p2p messages
    let nk = NeighborKey {
        peer_version: 1,
        network_id: 2,
        addrbytes: PeerAddress([3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]),
        port: 19,
    };
    let preamble = Preamble {
        peer_version: 1,
        network_id: 2,
        seq: 3,
        burn_block_height: 4,
        burn_block_hash: BurnchainHeaderHash([5u8; 32]),
        burn_stable_block_height: 6,
        burn_stable_block_hash: BurnchainHeaderHash([7u8; 32]),
        additional_data: 8,
        signature: MessageSignature([9u8; 65]),
        payload_len: 10,
    };
    let bad_msgs = vec![
        StacksMessage {
            preamble: preamble.clone(),
            relayers: vec![],
            payload: StacksMessageType::Blocks(BlocksData {
                blocks: vec![BlocksDatum(new_consensus_hash.clone(), bad_block.clone())],
            }),
        },
        StacksMessage {
            preamble: preamble.clone(),
            relayers: vec![],
            payload: StacksMessageType::Microblocks(MicroblocksData {
                index_anchor_block: StacksBlockId::new(
                    &new_consensus_hash,
                    &bad_block.block_hash(),
                ),
                microblocks: vec![bad_mblock.clone()],
            }),
        },
        StacksMessage {
            preamble,
            relayers: vec![],
            payload: StacksMessageType::Transaction(tx_high.clone()),
        },
    ];
    let mut unsolicited = HashMap::new();
    unsolicited.insert(
        (1, nk.clone()),
        PendingMessagesFrom::new(
            NeighborAddress::from_neighbor_key(nk, Hash160([0u8; 20])),
            bad_msgs.clone(),
        ),
    );

    let mut network_result = NetworkResult::new(
        peer.network.stacks_tip.block_id(),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        ConsensusHash([0x01; 20]),
        HashMap::new(),
    );
    network_result.consume_unsolicited(unsolicited);

    assert!(network_result.has_blocks());
    assert!(network_result.has_microblocks());
    assert!(network_result.has_transactions());

    network_result.consume_http_uploads(
        bad_msgs
            .into_iter()
            .map(|msg| msg.payload)
            .collect::<Vec<_>>(),
    );

    assert!(network_result.has_blocks());
    assert!(network_result.has_microblocks());
    assert!(network_result.has_transactions());

    assert_eq!(network_result.uploaded_transactions.len(), 1);
    assert_eq!(network_result.uploaded_blocks.len(), 1);
    assert_eq!(network_result.uploaded_microblocks.len(), 1);
    assert_eq!(network_result.pushed_transactions.len(), 1);
    assert_eq!(network_result.pushed_blocks.len(), 1);
    assert_eq!(network_result.pushed_microblocks.len(), 1);

    network_result.blocks.push(Downloaded {
        consensus_hash: new_consensus_hash.clone(),
        data: bad_block.clone(),
        download_time_secs: 123,
    });
    network_result.confirmed_microblocks.push(Downloaded {
        consensus_hash: new_consensus_hash.clone(),
        data: vec![bad_mblock],
        download_time_secs: 234,
    });

    let mut sortdb = peer.chain.sortdb.take().unwrap();
    let ProcessedBlocks {
        blocks: processed_blocks,
        confirmed_microblocks: processed_mblocks,
        unconfirmed_microblocks: relay_mblocks,
        bad_neighbors,
    } = Relayer::process_new_blocks(
        &mut network_result,
        &mut sortdb,
        &mut peer.chain.stacks_node.as_mut().unwrap().chainstate,
        None,
    )
    .unwrap();

    // despite this data showing up in all aspects of the network result, none of it actually
    // gets relayed
    assert!(processed_blocks.is_empty());
    assert!(processed_mblocks.is_empty());
    assert!(relay_mblocks.is_empty());
    assert!(bad_neighbors.is_empty());

    let txs_relayed = Relayer::process_transactions(
        &mut network_result,
        &sortdb,
        &mut peer.chain.stacks_node.as_mut().unwrap().chainstate,
        peer.mempool.as_mut().unwrap(),
        None,
    )
    .unwrap();
    assert!(txs_relayed.is_empty());
}

#[test]
fn test_block_pay_to_contract_gated_at_v210() {
    let mut peer_config = TestPeerConfig::new(function_name!(), 4246, 4247);
    let epochs = EpochList::new(&[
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
            end_height: 28, // NOTE: the first 25 burnchain blocks have no sortition
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_05,
        },
        StacksEpoch {
            epoch_id: StacksEpochId::Epoch21,
            start_height: 28,
            end_height: STACKS_EPOCH_MAX,
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_1,
        },
    ]);
    peer_config.chain_config.epochs = Some(epochs);
    let burnchain = peer_config.chain_config.burnchain.clone();

    let mut peer = TestPeer::new(peer_config);

    let mut make_tenure =
        |miner: &mut TestMiner,
         sortdb: &mut SortitionDB,
         chainstate: &mut StacksChainState,
         vrfproof: &VRFProof,
         parent_opt: Option<&StacksBlock>,
         microblock_parent_opt: Option<&StacksMicroblockHeader>| {
            let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();

            let stacks_tip_opt =
                NakamotoChainState::get_canonical_block_header(chainstate.db(), sortdb).unwrap();
            let parent_tip = match stacks_tip_opt {
                None => StacksChainState::get_genesis_header_info(chainstate.db()).unwrap(),
                Some(header_tip) => {
                    let ic = sortdb.index_conn();
                    let snapshot = SortitionDB::get_block_snapshot_for_winning_stacks_block(
                        &ic,
                        &tip.sortition_id,
                        &header_tip.anchored_header.block_hash(),
                    )
                    .unwrap()
                    .unwrap(); // succeeds because we don't fork
                    StacksChainState::get_anchored_block_header_info(
                        chainstate.db(),
                        &snapshot.consensus_hash,
                        &snapshot.winning_stacks_block_hash,
                    )
                    .unwrap()
                    .unwrap()
                }
            };

            let parent_header_hash = parent_tip.anchored_header.block_hash();
            let parent_consensus_hash = parent_tip.consensus_hash.clone();
            let parent_index_hash = StacksBlockHeader::make_index_block_hash(
                &parent_consensus_hash,
                &parent_header_hash,
            );

            let coinbase_tx = make_coinbase_with_nonce(
                miner,
                parent_tip.stacks_block_height as usize,
                0,
                Some(PrincipalData::Contract(
                    QualifiedContractIdentifier::parse("ST000000000000000000002AMW42H.bns")
                        .unwrap(),
                )),
            );

            let mut mblock_pubkey_hash_bytes = [0u8; 20];
            mblock_pubkey_hash_bytes.copy_from_slice(&coinbase_tx.txid()[0..20]);

            let builder = StacksBlockBuilder::make_block_builder(
                &burnchain,
                chainstate.mainnet,
                &parent_tip,
                vrfproof,
                tip.total_burn,
                &Hash160(mblock_pubkey_hash_bytes),
            )
            .unwrap();

            let anchored_block = StacksBlockBuilder::make_anchored_block_from_txs(
                builder,
                chainstate,
                &sortdb.index_handle(&tip.sortition_id),
                vec![coinbase_tx],
            )
            .unwrap();

            (anchored_block.0, vec![])
        };

    // tenures 26 and 27 should fail, since the block is a pay-to-contract block
    // Pay-to-contract should only be supported if the block is in epoch 2.1, which
    // activates at tenure 27.
    for i in 0..2 {
        let (burn_ops, stacks_block, microblocks) = peer.make_tenure(&mut make_tenure);
        let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops.clone());

        let sortdb = peer.chain.sortdb.take().unwrap();
        let mut node = peer.chain.stacks_node.take().unwrap();
        match Relayer::process_new_anchored_block(
            &sortdb.index_conn(),
            &mut node.chainstate,
            &consensus_hash,
            &stacks_block,
            123,
        ) {
            Ok(x) => {
                panic!("Stored pay-to-contract stacks block before epoch 2.1");
            }
            Err(chainstate_error::InvalidStacksBlock(_)) => {}
            Err(e) => {
                panic!("Got unexpected error {e:?}");
            }
        };
        peer.chain.sortdb = Some(sortdb);
        peer.chain.stacks_node = Some(node);
    }

    // *now* it should succeed, since tenure 28 was in epoch 2.1
    let (burn_ops, stacks_block, microblocks) = peer.make_tenure(&mut make_tenure);

    let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops);

    let sortdb = peer.chain.sortdb.take().unwrap();
    let mut node = peer.chain.stacks_node.take().unwrap();
    match Relayer::process_new_anchored_block(
        &sortdb.index_conn(),
        &mut node.chainstate,
        &consensus_hash,
        &stacks_block,
        123,
    ) {
        Ok(x) => {
            assert_eq!(
                x,
                BlockAcceptResponse::Accepted,
                "Failed to process valid pay-to-contract block"
            );
        }
        Err(e) => {
            panic!("Got unexpected error {:?}", &e);
        }
    };
    peer.chain.sortdb = Some(sortdb);
    peer.chain.stacks_node = Some(node);
}

#[test]
fn test_block_versioned_smart_contract_gated_at_v210() {
    let mut peer_config = TestPeerConfig::new(function_name!(), 4248, 4249);

    let initial_balances = vec![(
        PrincipalData::from(
            peer_config
                .chain_config
                .spending_account
                .origin_address()
                .unwrap(),
        ),
        1000000,
    )];

    let epochs = EpochList::new(&[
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
            end_height: 28, // NOTE: the first 25 burnchain blocks have no sortition
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_05,
        },
        StacksEpoch {
            epoch_id: StacksEpochId::Epoch21,
            start_height: 28,
            end_height: STACKS_EPOCH_MAX,
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_1,
        },
    ]);

    peer_config.chain_config.epochs = Some(epochs);
    peer_config.chain_config.initial_balances = initial_balances;
    let burnchain = peer_config.chain_config.burnchain.clone();

    let mut peer = TestPeer::new(peer_config);

    let mut make_tenure =
        |miner: &mut TestMiner,
         sortdb: &mut SortitionDB,
         chainstate: &mut StacksChainState,
         vrfproof: &VRFProof,
         parent_opt: Option<&StacksBlock>,
         microblock_parent_opt: Option<&StacksMicroblockHeader>| {
            let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();

            let stacks_tip_opt =
                NakamotoChainState::get_canonical_block_header(chainstate.db(), sortdb).unwrap();
            let parent_tip = match stacks_tip_opt {
                None => StacksChainState::get_genesis_header_info(chainstate.db()).unwrap(),
                Some(header_tip) => {
                    let ic = sortdb.index_conn();
                    let snapshot = SortitionDB::get_block_snapshot_for_winning_stacks_block(
                        &ic,
                        &tip.sortition_id,
                        &header_tip.anchored_header.block_hash(),
                    )
                    .unwrap()
                    .unwrap(); // succeeds because we don't fork
                    StacksChainState::get_anchored_block_header_info(
                        chainstate.db(),
                        &snapshot.consensus_hash,
                        &snapshot.winning_stacks_block_hash,
                    )
                    .unwrap()
                    .unwrap()
                }
            };

            let parent_header_hash = parent_tip.anchored_header.block_hash();
            let parent_consensus_hash = parent_tip.consensus_hash.clone();
            let parent_index_hash = StacksBlockHeader::make_index_block_hash(
                &parent_consensus_hash,
                &parent_header_hash,
            );

            let coinbase_tx =
                make_coinbase_with_nonce(miner, parent_tip.stacks_block_height as usize, 0, None);

            let versioned_contract = make_smart_contract_with_version(
                miner,
                1,
                tip.block_height.try_into().unwrap(),
                0,
                Some(ClarityVersion::Clarity1),
                Some(1000),
            );

            let mut mblock_pubkey_hash_bytes = [0u8; 20];
            mblock_pubkey_hash_bytes.copy_from_slice(&coinbase_tx.txid()[0..20]);

            let builder = StacksBlockBuilder::make_block_builder(
                &burnchain,
                chainstate.mainnet,
                &parent_tip,
                vrfproof,
                tip.total_burn,
                &Hash160(mblock_pubkey_hash_bytes),
            )
            .unwrap();

            let anchored_block = StacksBlockBuilder::make_anchored_block_from_txs(
                builder,
                chainstate,
                &sortdb.index_handle(&tip.sortition_id),
                vec![coinbase_tx, versioned_contract],
            )
            .unwrap();

            eprintln!("{:?}", &anchored_block.0);
            (anchored_block.0, vec![])
        };

    // tenures 26 and 27 should fail, since the block contains a versioned smart contract.
    // Versioned smart contracts should only be supported if the block is in epoch 2.1, which
    // activates at tenure 27.
    for i in 0..2 {
        let (burn_ops, stacks_block, microblocks) = peer.make_tenure(&mut make_tenure);
        let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops.clone());

        let sortdb = peer.chain.sortdb.take().unwrap();
        let mut node = peer.chain.stacks_node.take().unwrap();
        match Relayer::process_new_anchored_block(
            &sortdb.index_conn(),
            &mut node.chainstate,
            &consensus_hash,
            &stacks_block,
            123,
        ) {
            Ok(x) => {
                eprintln!("{stacks_block:?}");
                panic!("Stored pay-to-contract stacks block before epoch 2.1");
            }
            Err(chainstate_error::InvalidStacksBlock(_)) => {}
            Err(e) => {
                panic!("Got unexpected error {e:?}");
            }
        };
        peer.chain.sortdb = Some(sortdb);
        peer.chain.stacks_node = Some(node);
    }

    // *now* it should succeed, since tenure 28 was in epoch 2.1
    let (burn_ops, stacks_block, microblocks) = peer.make_tenure(&mut make_tenure);

    let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops);

    let sortdb = peer.chain.sortdb.take().unwrap();
    let mut node = peer.chain.stacks_node.take().unwrap();
    let x = Relayer::process_new_anchored_block(
        &sortdb.index_conn(),
        &mut node.chainstate,
        &consensus_hash,
        &stacks_block,
        123,
    )
    .unwrap_or_else(|e| panic!("Got unexpected error {e:?}"));
    assert_eq!(
        x,
        BlockAcceptResponse::Accepted,
        "Failed to process valid versioned smart contract block"
    );
    peer.chain.sortdb = Some(sortdb);
    peer.chain.stacks_node = Some(node);
}

#[test]
fn test_block_versioned_smart_contract_mempool_rejection_until_v210() {
    let mut peer_config = TestPeerConfig::new(function_name!(), 4250, 4251);

    let initial_balances = vec![(
        PrincipalData::from(
            peer_config
                .chain_config
                .spending_account
                .origin_address()
                .unwrap(),
        ),
        1000000,
    )];

    let epochs = EpochList::new(&[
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
            end_height: 28, // NOTE: the first 25 burnchain blocks have no sortition
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_05,
        },
        StacksEpoch {
            epoch_id: StacksEpochId::Epoch21,
            start_height: 28,
            end_height: STACKS_EPOCH_MAX,
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_1,
        },
    ]);

    peer_config.chain_config.epochs = Some(epochs);
    peer_config.chain_config.initial_balances = initial_balances;
    let burnchain = peer_config.chain_config.burnchain.clone();

    let mut peer = TestPeer::new(peer_config);
    let versioned_contract_opt: RefCell<Option<StacksTransaction>> = RefCell::new(None);
    let nonce: RefCell<u64> = RefCell::new(0);

    let mut make_tenure =
        |miner: &mut TestMiner,
         sortdb: &mut SortitionDB,
         chainstate: &mut StacksChainState,
         vrfproof: &VRFProof,
         parent_opt: Option<&StacksBlock>,
         microblock_parent_opt: Option<&StacksMicroblockHeader>| {
            let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();

            let stacks_tip_opt =
                NakamotoChainState::get_canonical_block_header(chainstate.db(), sortdb).unwrap();
            let parent_tip = match stacks_tip_opt {
                None => StacksChainState::get_genesis_header_info(chainstate.db()).unwrap(),
                Some(header_tip) => {
                    let ic = sortdb.index_conn();
                    let snapshot = SortitionDB::get_block_snapshot_for_winning_stacks_block(
                        &ic,
                        &tip.sortition_id,
                        &header_tip.anchored_header.block_hash(),
                    )
                    .unwrap()
                    .unwrap(); // succeeds because we don't fork
                    StacksChainState::get_anchored_block_header_info(
                        chainstate.db(),
                        &snapshot.consensus_hash,
                        &snapshot.winning_stacks_block_hash,
                    )
                    .unwrap()
                    .unwrap()
                }
            };

            let parent_header_hash = parent_tip.anchored_header.block_hash();
            let parent_consensus_hash = parent_tip.consensus_hash.clone();
            let parent_index_hash = StacksBlockHeader::make_index_block_hash(
                &parent_consensus_hash,
                &parent_header_hash,
            );

            let next_nonce = *nonce.borrow();
            let coinbase_tx = make_coinbase_with_nonce(
                miner,
                parent_tip.stacks_block_height as usize,
                next_nonce,
                None,
            );

            let versioned_contract = make_smart_contract_with_version(
                miner,
                next_nonce + 1,
                tip.block_height.try_into().unwrap(),
                0,
                Some(ClarityVersion::Clarity1),
                Some(1000),
            );

            *versioned_contract_opt.borrow_mut() = Some(versioned_contract);
            *nonce.borrow_mut() = next_nonce + 1;

            let mut mblock_pubkey_hash_bytes = [0u8; 20];
            mblock_pubkey_hash_bytes.copy_from_slice(&coinbase_tx.txid()[0..20]);

            let builder = StacksBlockBuilder::make_block_builder(
                &burnchain,
                chainstate.mainnet,
                &parent_tip,
                vrfproof,
                tip.total_burn,
                &Hash160(mblock_pubkey_hash_bytes),
            )
            .unwrap();

            let anchored_block = StacksBlockBuilder::make_anchored_block_from_txs(
                builder,
                chainstate,
                &sortdb.index_handle(&tip.sortition_id),
                vec![coinbase_tx],
            )
            .unwrap();

            eprintln!("{:?}", &anchored_block.0);
            (anchored_block.0, vec![])
        };

    for i in 0..2 {
        let (burn_ops, stacks_block, microblocks) = peer.make_tenure(&mut make_tenure);
        let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops.clone());

        let sortdb = peer.chain.sortdb.take().unwrap();
        let mut node = peer.chain.stacks_node.take().unwrap();

        // the empty block should be accepted
        match Relayer::process_new_anchored_block(
            &sortdb.index_conn(),
            &mut node.chainstate,
            &consensus_hash,
            &stacks_block,
            123,
        ) {
            Ok(x) => {
                assert_eq!(
                    x,
                    BlockAcceptResponse::Accepted,
                    "Did not accept valid block"
                );
            }
            Err(e) => {
                panic!("Got unexpected error {:?}", &e);
            }
        };

        // process it
        peer.chain.coord.handle_new_stacks_block().unwrap();

        // the mempool would reject a versioned contract transaction, since we're not yet at
        // tenure 28
        let versioned_contract = (*versioned_contract_opt.borrow()).clone().unwrap();
        let versioned_contract_len = versioned_contract.serialize_to_vec().len();
        let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
        match node.chainstate.will_admit_mempool_tx(
            &sortdb.index_handle(&tip.sortition_id),
            &consensus_hash,
            &stacks_block.block_hash(),
            &versioned_contract,
            versioned_contract_len as u64,
        ) {
            Err(MemPoolRejection::Other(msg)) => {
                assert!(msg.find("not supported in this epoch").is_some());
            }
            Err(e) => {
                panic!("will_admit_mempool_tx {:?}", &e);
            }
            Ok(_) => {
                panic!("will_admit_mempool_tx succeeded");
            }
        };

        peer.chain.sortdb = Some(sortdb);
        peer.chain.stacks_node = Some(node);
    }

    // *now* it should succeed, since tenure 28 was in epoch 2.1
    let (burn_ops, stacks_block, microblocks) = peer.make_tenure(&mut make_tenure);
    let (_, _, consensus_hash) = peer.next_burnchain_block(burn_ops);

    let sortdb = peer.chain.sortdb.take().unwrap();
    let mut node = peer.chain.stacks_node.take().unwrap();

    let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
    match Relayer::process_new_anchored_block(
        &sortdb.index_conn(),
        &mut node.chainstate,
        &consensus_hash,
        &stacks_block,
        123,
    ) {
        Ok(x) => {
            assert_eq!(
                x,
                BlockAcceptResponse::Accepted,
                "Failed to process valid versioned smart contract block"
            );
        }
        Err(e) => {
            panic!("Got unexpected error {:?}", &e);
        }
    };

    // process it
    peer.chain.coord.handle_new_stacks_block().unwrap();

    // the mempool would accept a versioned contract transaction, since we're not yet at
    // tenure 28
    let versioned_contract = (*versioned_contract_opt.borrow()).clone().unwrap();
    let versioned_contract_len = versioned_contract.serialize_to_vec().len();
    if let Err(e) = node.chainstate.will_admit_mempool_tx(
        &sortdb.index_handle(&tip.sortition_id),
        &consensus_hash,
        &stacks_block.block_hash(),
        &versioned_contract,
        versioned_contract_len as u64,
    ) {
        panic!("will_admit_mempool_tx {:?}", &e);
    };

    peer.chain.sortdb = Some(sortdb);
    peer.chain.stacks_node = Some(node);
}

proptest! {
    // Epoch34 removes the relay depth filter. The same over-limit contract
    // must be rejected pre-Epoch34 but accepted in Epoch34. Depths 100+ avoid
    // parser-version boundary ambiguity.
    #[tag(t_prop)]
    #[test]
    fn prop_relay_depth_filter_removed_at_epoch34(
        depth in 100usize..300,
        pre_epoch in prop::sample::select(
            StacksEpochId::ALL
                .iter()
                .copied()
                .filter(|e| *e >= StacksEpochId::Epoch20
                    && *e < StacksEpochId::Epoch34)
                .collect::<Vec<_>>()
        )
    ) {
        let body = format!(
            "{} 1 {}",
            "(+ ".repeat(depth),
            ")".repeat(depth)
        );
        let tx = make_contract_tx(
            &StacksPrivateKey::random(),
            0,
            100,
            "proptest-depth",
            &body,
        );

        // Pre-Epoch34: rejected.
        let result_pre = Relayer::static_check_problematic_relayed_tx(
            false, pre_epoch, &tx,
        );
        prop_assert!(
            result_pre.is_err(),
            "{:?} should reject depth {} (limit {})",
            pre_epoch, depth,
            StackDepthLimits::for_epoch(pre_epoch).max_nesting_depth()
        );

        // Epoch34: accepted (filter removed).
        let result_34 = Relayer::static_check_problematic_relayed_tx(
            false, StacksEpochId::Epoch34, &tx,
        );
        prop_assert!(
            result_34.is_ok(),
            "Epoch34 should accept depth {}: {:?}",
            depth, result_34.err()
        );
    }
}

// TODO: process bans
// TODO: test sending invalid transactions (should result in a ban)
// TODO: test bandwidth limits (sending too much should result in a nack, and then a ban)
