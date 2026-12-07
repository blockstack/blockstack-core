// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2023 Stacks Open Internet Foundation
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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use clarity::vm::costs::ExecutionCost;
use stacks_common::util::{get_epoch_time_secs, sleep_ms};

use crate::core::{
    EpochList, StacksEpoch, StacksEpochId, PEER_VERSION_EPOCH_2_0, PEER_VERSION_EPOCH_2_05,
    STACKS_EPOCH_MAX,
};
use crate::net::connection::ReplyHandleP2P;
use crate::net::db::*;
use crate::net::neighbors::rpc::{NeighborRPC, NeighborRPCOwner};
use crate::net::neighbors::*;
use crate::net::test::*;
use crate::net::*;
use crate::util_lib::test::*;

#[test]
fn test_step_walk_1_neighbor_plain() {
    with_timeout(600, || {
        let peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;

        while (walk_1_count < 20 || walk_2_count < 20)
            || (!peer_1.network.public_ip_confirmed)
            || peer_1
                .network
                .get_neighbor_stats(&peer_2.to_neighbor().addr)
                .is_none()
        {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            i += 1;
        }

        debug!("Completed walk round {} step(s)", i);

        peer_1.dump_frontier();
        peer_2.dump_frontier();

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);

        let neighbor_2 = peer_2.to_neighbor();

        // peer 2 is in peer 1's frontier DB
        let peer_1_dbconn = peer_1.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer(
            peer_1_dbconn,
            neighbor_2.addr.network_id,
            &neighbor_2.addr.addrbytes,
            neighbor_2.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_2.public_key);
            assert_eq!(p.expire_block, neighbor_2.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_2.addr);
        }

        // peer 1 learned and confirmed its public IP address from peer 2
        assert!(peer_1.network.get_local_peer().public_ip_address.is_some());
        assert_eq!(
            peer_1
                .network
                .get_local_peer()
                .public_ip_address
                .clone()
                .unwrap(),
            (
                PeerAddress::from_socketaddr(&"127.0.0.1:1".parse::<SocketAddr>().unwrap()),
                peer_1.config.server_port,
            )
        );
        assert!(peer_1.network.public_ip_learned);
        assert!(peer_1.network.public_ip_confirmed);

        // peer 2 learned nothing, despite trying
        assert!(peer_2.network.get_local_peer().public_ip_address.is_none());
        assert!(peer_2.network.public_ip_learned);
        assert!(!peer_2.network.public_ip_confirmed);
    })
}

#[test]
fn test_step_walk_1_neighbor_plain_no_natpunch() {
    with_timeout(600, || {
        let peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        // simulate peer 2 not knowing how to handle a natpunch request
        peer_2_config.connection_opts.disable_natpunch = true;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;

        let mut stats_1 = None;

        while (walk_1_count < 20 || walk_2_count < 20) || stats_1.is_none() {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.dead_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.dead_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(s) = peer_1
                .network
                .get_neighbor_stats(&peer_2.to_neighbor().addr)
            {
                stats_1 = Some(s);
            }

            i += 1;
        }

        debug!("Completed walk round {} step(s)", i);

        peer_1.dump_frontier();
        peer_2.dump_frontier();

        // peer 1 contacted peer 2
        let stats_1 = stats_1.unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);

        let neighbor_2 = peer_2.to_neighbor();

        // peer 2 is in peer 1's frontier DB
        let peer_1_dbconn = peer_1.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer(
            peer_1_dbconn,
            neighbor_2.addr.network_id,
            &neighbor_2.addr.addrbytes,
            neighbor_2.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_2.public_key);
            assert_eq!(p.expire_block, neighbor_2.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_2.addr);
        }

        // peer 1 did not learn IP address
        assert!(peer_1.network.get_local_peer().public_ip_address.is_none());
        assert!(!peer_1.network.public_ip_confirmed);

        // peer 2 did not learn IP address
        assert!(peer_2.network.get_local_peer().public_ip_address.is_none());
        assert!(!peer_2.network.public_ip_confirmed);
    })
}

#[test]
fn test_step_walk_1_neighbor_denied() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.connection_opts.walk_retry_count = 10;
        peer_2_config.connection_opts.walk_retry_count = 10;
        peer_1_config.connection_opts.walk_interval = 1;
        peer_2_config.connection_opts.walk_interval = 1;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2, but peer 1 has denied peer 2
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        {
            let tx = peer_1.network.peerdb.tx_begin().unwrap();
            PeerDB::add_deny_cidr(&tx, &PeerAddress::from_ipv4(127, 0, 0, 1), 128).unwrap();
            tx.commit().unwrap();
        }

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;
        let mut walk_1_retries = 0;
        let mut walk_2_retries = 0;
        let mut walk_1_total = 0;
        let mut walk_2_total = 0;

        // walks just don't start.
        // neither peer learns their public IP addresses.
        while walk_1_retries < 20 && walk_2_retries < 20 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            walk_1_total = peer_1.network.walk_count;
            walk_2_total = peer_2.network.walk_count;

            assert_eq!(walk_1_total, 0);
            assert_eq!(walk_2_total, 0);

            walk_1_retries = peer_1.network.walk_retries;
            walk_2_retries = peer_2.network.walk_retries;

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            i += 1;
        }

        assert!(peer_1.network.public_ip_learned);
        assert!(!peer_1.network.public_ip_confirmed);
        assert!(peer_1.network.get_local_peer().public_ip_address.is_none());

        assert!(peer_2.network.public_ip_learned);
        assert!(!peer_2.network.public_ip_confirmed);
        assert!(peer_2.network.get_local_peer().public_ip_address.is_none());
    })
}

#[test]
fn test_step_walk_1_neighbor_bad_epoch() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.connection_opts.walk_retry_count = 10;
        peer_2_config.connection_opts.walk_retry_count = 10;
        peer_1_config.connection_opts.walk_interval = 1;
        peer_2_config.connection_opts.walk_interval = 1;

        // peer 1 thinks its always epoch 2.0
        peer_1_config.peer_version = 0x18000000;
        peer_1_config.chain_config.epochs = Some(EpochList::new(&[StacksEpoch {
            epoch_id: StacksEpochId::Epoch20,
            start_height: 0,
            end_height: STACKS_EPOCH_MAX,
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_0,
        }]));

        // peer 2 thinks its always epoch 2.05
        peer_2_config.peer_version = 0x18000005;
        peer_2_config.chain_config.epochs = Some(EpochList::new(&[StacksEpoch {
            epoch_id: StacksEpochId::Epoch2_05,
            start_height: 0,
            end_height: STACKS_EPOCH_MAX,
            block_limit: ExecutionCost::max_value(),
            network_epoch: PEER_VERSION_EPOCH_2_05,
        }]));

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peers know about each other, but peer 2 never talks to peer 1 since it believes that
        // it's in a wholly different epoch
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_2.add_neighbor(&mut peer_1.to_neighbor(), None, true);

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;
        let mut walk_1_retries = 0;
        let mut walk_2_retries = 0;
        let mut walk_1_total = 0;
        let mut walk_2_total = 0;

        // walks just don't start.
        // neither peer learns their public IP addresses.
        while walk_1_retries < 20 && walk_2_retries < 20 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            walk_1_total = peer_1.network.walk_count;
            walk_2_total = peer_2.network.walk_count;

            assert_eq!(walk_1_total, 0);
            assert_eq!(walk_2_total, 0);

            walk_1_retries = peer_1.network.walk_attempts;
            walk_2_retries = peer_2.network.walk_attempts;

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            i += 1;

            debug!("attempts: {},{}", walk_1_retries, walk_2_retries);
        }

        assert!(peer_1.network.public_ip_learned);
        assert!(!peer_1.network.public_ip_confirmed);
        assert!(peer_1.network.get_local_peer().public_ip_address.is_none());

        assert!(peer_2.network.public_ip_learned);
        assert!(!peer_2.network.public_ip_confirmed);
        assert!(peer_2.network.get_local_peer().public_ip_address.is_none());
    })
}

#[test]
fn test_step_walk_1_neighbor_heartbeat_ping() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.connection_opts.heartbeat = 10;
        peer_2_config.connection_opts.heartbeat = 10;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;

        while walk_1_count < 20 && walk_2_count < 20 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            i += 1;
        }

        info!("Completed walk round {} step(s)", i);

        peer_1.dump_frontier();
        peer_2.dump_frontier();

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);

        let neighbor_2 = peer_2.to_neighbor();

        // peer 2 is in peer 1's frontier DB
        let peer_1_dbconn = peer_1.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer(
            peer_1_dbconn,
            neighbor_2.addr.network_id,
            &neighbor_2.addr.addrbytes,
            neighbor_2.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_2.public_key);
            assert_eq!(p.expire_block, neighbor_2.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_2.addr);
        }

        assert!(peer_1.network.relay_handles.is_empty());
        assert!(peer_2.network.relay_handles.is_empty());

        info!("Wait 60 seconds for ping timeout");
        sleep_ms(60000);

        peer_1.network.queue_ping_heartbeats();
        peer_2.network.queue_ping_heartbeats();

        // pings queued
        assert_eq!(peer_1.network.relay_handles.len(), 1);
        assert_eq!(peer_2.network.relay_handles.len(), 1);
    })
}

#[test]
fn test_step_walk_1_neighbor_bootstrapping() {
    with_timeout(600, || {
        let peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2, but peer 1 doesn't add peer 2 to its frontier becuase peer 2 is
        // too far behind.
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // advance peer 1
        for i in 0..MAX_NEIGHBOR_BLOCK_DELAY + 1 {
            peer_1.add_empty_burnchain_block();
        }

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;

        let neighbor_2 = peer_2.to_neighbor();

        while walk_1_count < 20 && walk_2_count < 20 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());

                // peer 2 never gets added to peer 1's frontier
                assert!(!w.frontier.contains_key(&neighbor_2.addr));
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            i += 1;
        }

        debug!("Completed walk round {i} step(s)");

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);
    })
}

#[test]
fn test_step_walk_1_neighbor_behind() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.connection_opts.disable_natpunch = true;
        peer_2_config.connection_opts.disable_natpunch = true;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2, and peer 1 adds peer 2 to its frontier even though peer 2 does
        // not, because peer 2 is too far ahead
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // advance peer 2
        for i in 0..MAX_NEIGHBOR_BLOCK_DELAY + 1 {
            peer_2.add_empty_burnchain_block();
        }

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;

        let neighbor_1 = peer_1.to_neighbor();
        let neighbor_2 = peer_2.to_neighbor();

        while (walk_1_count < 20 && walk_2_count < 20)
            || peer_1
                .network
                .get_neighbor_stats(&peer_2.to_neighbor().addr)
                .is_none()
        {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());

                // peer 1 never gets added to peer 2's frontier
                assert!(!w.frontier.contains_key(&neighbor_1.addr));
            };

            i += 1;

            debug!("Peer 1 begin neighbor stats:");
            for (nk, _) in peer_1.network.events.iter() {
                match peer_1.network.get_neighbor_stats(nk) {
                    Some(ns) => {
                        debug!("   have stats for {:?}", &nk);
                    }
                    None => {
                        debug!("   (no stats for {:?})", &nk);
                    }
                }
            }
            debug!("Peer 1 end neighbor stats");
        }

        debug!("Completed walk round {} step(s)", i);

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);

        let neighbor_2 = peer_2.to_neighbor();

        // peer 2 was added to the peer DB of peer 1, even though peer 1 is very behind peer 2
        let peer_1_dbconn = peer_1.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer(
            peer_1_dbconn,
            neighbor_2.addr.network_id,
            &neighbor_2.addr.addrbytes,
            neighbor_2.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_2.public_key);
            assert_eq!(p.expire_block, neighbor_2.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_2.addr);
        }
    })
}

#[test]
fn test_step_walk_10_neighbors_of_neighbor_plain() {
    with_timeout(600, || {
        // peer 1 has peer 2 as its neighbor.
        // peer 2 has 10 other neighbors.
        // Goal: peer 1 learns about the 10 other neighbors.
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.connection_opts.disable_inv_sync = true;
        peer_1_config.connection_opts.disable_block_download = true;

        peer_2_config.connection_opts.disable_inv_sync = true;
        peer_2_config.connection_opts.disable_block_download = true;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        let mut peer_2_neighbors = vec![];
        for i in 0..10 {
            let mut n = TestPeerConfig::new(function_name!(), 0, 0);

            // turn off features we don't use
            n.connection_opts.disable_inv_sync = true;
            n.connection_opts.disable_block_download = true;

            let p = TestPeer::new(n);

            peer_2.add_neighbor(&mut p.to_neighbor(), None, false);
            peer_2_neighbors.push(p);
        }

        // peer 1 crawls peer 2
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // next, make peer 1 discover peer 2's neighbors and peer 2's in/out degree.
        // Do two full walks
        let mut i = 0;
        let mut did_connect = false;
        while !did_connect {
            let mut walk_1_count = 0;
            let mut walk_2_count = 0;
            while walk_1_count < 20 && walk_2_count < 20 {
                let _ = peer_1.step();
                let _ = peer_2.step();

                for peer_2_neighbor in &mut peer_2_neighbors[..10] {
                    let _ = peer_2_neighbor.step();
                }

                walk_1_count = peer_1.network.walk_total_step_count;
                walk_2_count = peer_2.network.walk_total_step_count;

                test_debug!(
                    "peer 1 took {} walk steps; peer 2 took {} walk steps",
                    walk_1_count,
                    walk_2_count
                );

                if let Some(ref w) = peer_1.network.walk {
                    assert!(w.result.broken_connections.is_empty());
                    assert!(w.result.replaced_neighbors.is_empty());
                };

                if let Some(ref w) = peer_2.network.walk {
                    assert!(w.result.broken_connections.is_empty());
                    assert!(w.result.replaced_neighbors.is_empty());
                };

                i += 1;
            }

            // peer 1 must have handshaked with all of peer 2's neighbors if this test will pass
            let peer_1_dbconn = peer_1.get_peerdb_conn();
            let mut num_handshakes = 0;
            for peer in &peer_2_neighbors {
                let n = peer.to_neighbor();
                let p_opt = PeerDB::get_peer(
                    peer_1_dbconn,
                    n.addr.network_id,
                    &n.addr.addrbytes,
                    n.addr.port,
                )
                .unwrap();
                match p_opt {
                    None => {
                        test_debug!("no such peer: {:?}", &n.addr);
                    }
                    Some(p) => {
                        assert_eq!(p.public_key, n.public_key);
                        assert_eq!(p.expire_block, n.expire_block);
                        test_debug!("confirmed handshake with peer {:?}", &n.addr);
                        num_handshakes += 1;
                    }
                }
            }

            if num_handshakes < 10 {
                continue;
            }

            // peer 1 learned that peer 2 has an out-degree of 10 (10 neighbors) and an in-degree of 1 if this test will pass
            let n2 = peer_2.to_neighbor();
            let p2_opt = PeerDB::get_peer(
                peer_1_dbconn,
                n2.addr.network_id,
                &n2.addr.addrbytes,
                n2.addr.port,
            )
            .unwrap();
            match p2_opt {
                None => {
                    test_debug!("no peer 2");
                }
                Some(p2) => {
                    test_debug!("p2 degrees = {}/{}", p2.in_degree, p2.out_degree);
                    if p2.out_degree >= 11 && p2.in_degree >= 1 {
                        assert_eq!(p2.out_degree, 11);
                        did_connect = true;
                    }
                }
            }
        }

        debug!("Completed walk round {} step(s)", i);

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);
    })
}

#[test]
fn test_step_walk_10_neighbors_of_neighbor_bootstrapping() {
    with_timeout(600, || {
        // peer 1 has peer 2 as its neighbor.
        // peer 2 has 10 other neighbors, 5 of which are too far behind peer 1.
        // Goal: peer 1 learns about the 5 fresher neighbors.
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.connection_opts.disable_inv_sync = true;
        peer_1_config.connection_opts.disable_block_download = true;

        peer_2_config.connection_opts.disable_inv_sync = true;
        peer_2_config.connection_opts.disable_block_download = true;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        let mut peer_2_neighbors = vec![];
        for i in 0..10 {
            let mut n = TestPeerConfig::new(function_name!(), 0, 0);

            // turn off features we don't use
            n.connection_opts.disable_inv_sync = true;
            n.connection_opts.disable_block_download = true;

            let p = TestPeer::new(n);
            peer_2.add_neighbor(&mut p.to_neighbor(), None, true);
            peer_2_neighbors.push(p);
        }

        // peer 1 crawls peer 2
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // advance peer 1 and peer 2, and some of peer 2's neighbors
        for i in 0..MAX_NEIGHBOR_BLOCK_DELAY + 1 {
            peer_1.add_empty_burnchain_block();
            peer_2.add_empty_burnchain_block();
            for peer_2_neighbor in &mut peer_2_neighbors[..5] {
                peer_2_neighbor.add_empty_burnchain_block();
            }
        }

        // next, make peer 1 discover peer 2's neighbors and peer 2's in/out degree.
        let mut steps = 0;
        let mut did_handshakes = false;
        while !did_handshakes {
            let mut walk_1_count = 0;
            let mut walk_2_count = 0;
            while walk_1_count < 20 && walk_2_count < 20 {
                let _ = peer_1.step();
                let _ = peer_2.step();

                for peer_2_neighbor in &mut peer_2_neighbors[..10] {
                    let _ = peer_2_neighbor.step();
                }

                walk_1_count = peer_1.network.walk_total_step_count;
                walk_2_count = peer_2.network.walk_total_step_count;

                test_debug!(
                    "peer 1 took {} walk steps; peer 2 took {} walk steps",
                    walk_1_count,
                    walk_2_count
                );

                if let Some(ref w) = peer_1.network.walk {
                    assert!(w.result.broken_connections.is_empty());
                    assert!(w.result.replaced_neighbors.is_empty());
                };

                if let Some(ref w) = peer_2.network.walk {
                    assert!(w.result.broken_connections.is_empty());
                    assert!(w.result.replaced_neighbors.is_empty());
                };

                steps += 1;
            }

            peer_1.dump_frontier();
            peer_2.dump_frontier();

            // check if peer 1 handshaked with all of peer 2's _fresh_ neighbors
            let peer_1_dbconn = peer_1.get_peerdb_conn();
            let mut num_contacted = 0; // should be 5 when test finishes
            for i in 0..5 {
                let peer = &peer_2_neighbors[i];
                let n = peer.to_neighbor();
                let p_opt = PeerDB::get_peer(
                    peer_1_dbconn,
                    n.addr.network_id,
                    &n.addr.addrbytes,
                    n.addr.port,
                )
                .unwrap();
                match p_opt {
                    None => {
                        test_debug!("no such peer: {:?}", &n.addr);
                    }
                    Some(p) => {
                        assert_eq!(p.public_key, n.public_key);
                        assert_eq!(p.expire_block, n.expire_block);
                        num_contacted += 1;
                    }
                }

                let stale_peer = &peer_2_neighbors[i + 5];
                let stale_n = stale_peer.to_neighbor();
                let stale_peer_opt = PeerDB::get_peer(
                    peer_1_dbconn,
                    stale_n.addr.network_id,
                    &stale_n.addr.addrbytes,
                    stale_n.addr.port,
                )
                .unwrap();
                if stale_peer_opt.is_some() {
                    panic!("stale peer contacted: {:?}", &stale_n.addr);
                }
            }

            test_debug!("Peer 1 has contactd {num_contacted} of Peer 2's neighbors");

            if num_contacted < 5 {
                continue;
            }

            // peer 1 learned that peer 2 has an out-degree of 6 (peer_1 + 5 fresh neighbors) and an in-degree of 1
            let n2 = peer_2.to_neighbor();
            let p2_opt = PeerDB::get_peer(
                peer_1_dbconn,
                n2.addr.network_id,
                &n2.addr.addrbytes,
                n2.addr.port,
            )
            .unwrap();
            match p2_opt {
                None => {
                    test_debug!("no peer 2");
                }
                Some(p2) => {
                    if p2.out_degree >= 6 && p2.in_degree >= 1 {
                        assert_eq!(p2.out_degree, 6);
                        did_handshakes = true;
                    }
                }
            }
        }

        debug!("Completed walk round {} step(s)", steps);

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);
    })
}

#[test]
fn test_step_walk_2_neighbors_plain() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.allowed = -1;
        peer_2_config.allowed = -1;

        // short-lived walks...
        peer_1_config.connection_opts.walk_max_duration = 10;
        peer_2_config.connection_opts.walk_max_duration = 10;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2, and peer 2 crawls peer 1
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_2.add_neighbor(&mut peer_1.to_neighbor(), None, true);

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;

        // NOTE: 2x the max walk duration
        while walk_1_count < 20 || walk_2_count < 20 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            i += 1;
        }

        debug!("Completed walk round {} step(s)", i);

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);

        // peer 2 contacted peer 1
        let stats_2 = peer_2
            .network
            .get_neighbor_stats(&peer_1.to_neighbor().addr)
            .unwrap();
        assert!(stats_2.last_contact_time > 0);
        assert!(stats_2.last_handshake_time > 0);
        assert!(stats_2.last_send_time > 0);
        assert!(stats_2.last_recv_time > 0);
        assert!(stats_2.bytes_rx > 0);
        assert!(stats_2.bytes_tx > 0);

        let neighbor_1 = peer_1.to_neighbor();
        let neighbor_2 = peer_2.to_neighbor();

        // peer 2 was added to the peer DB of peer 1
        let peer_1_dbconn = peer_1.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer(
            peer_1_dbconn,
            neighbor_2.addr.network_id,
            &neighbor_2.addr.addrbytes,
            neighbor_2.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_2.public_key);
            assert_eq!(p.expire_block, neighbor_2.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_2.addr);
        }

        // peer 1 was added to the peer DB of peer 2
        let peer_2_dbconn = peer_2.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer(
            peer_2_dbconn,
            neighbor_1.addr.network_id,
            &neighbor_1.addr.addrbytes,
            neighbor_1.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_1.public_key);
            assert_eq!(p.expire_block, neighbor_1.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_1.addr);
        }

        // walks were reset at least once
        assert!(peer_1.network.walk_count > 0);
        assert!(peer_2.network.walk_count > 0);
    })
}

#[test]
fn test_step_walk_2_neighbors_state_timeout() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.allowed = -1;
        peer_2_config.allowed = -1;

        // short-lived walks...
        peer_1_config.connection_opts.walk_max_duration = 10;
        peer_2_config.connection_opts.walk_max_duration = 10;

        peer_1_config.connection_opts.walk_state_timeout = 1;
        peer_2_config.connection_opts.walk_state_timeout = 1;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2, and peer 2 crawls peer 1
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_2.add_neighbor(&mut peer_1.to_neighbor(), None, true);

        for _i in 0..10 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            let walk_1_count = peer_1.network.walk_total_step_count;
            let walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            sleep_ms(3_000);
        }

        // state resets trigger walk resets
        assert!(peer_1.network.walk_resets > 0);
        assert!(peer_2.network.walk_resets > 0);
    })
}

#[test]
fn test_step_walk_2_neighbors_walk_timeout() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.allowed = -1;
        peer_2_config.allowed = -1;

        // short-lived walks...
        peer_1_config.connection_opts.walk_max_duration = 10;
        peer_2_config.connection_opts.walk_max_duration = 10;

        peer_1_config.connection_opts.walk_state_timeout = 20;
        peer_2_config.connection_opts.walk_state_timeout = 20;

        peer_1_config.connection_opts.walk_reset_interval = 10;
        peer_2_config.connection_opts.walk_reset_interval = 10;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2, and peer 2 crawls peer 1
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_2.add_neighbor(&mut peer_1.to_neighbor(), None, true);

        let mut i = 0;
        let mut walk_1_step_count = 0;
        let mut walk_2_step_count = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;

        while walk_1_step_count < 20 || walk_2_step_count < 20 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_step_count = peer_1.network.walk_total_step_count;
            walk_2_step_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_step_count,
                walk_2_step_count
            );

            if walk_1_count < peer_1.network.walk_count || walk_2_count < peer_2.network.walk_count
            {
                // force walk to time out
                sleep_ms(11_000);
            }

            walk_1_count = peer_1
                .network
                .walk
                .as_ref()
                .map(|w| w.walk_step_count)
                .unwrap_or(0);
            walk_2_count = peer_1
                .network
                .walk
                .as_ref()
                .map(|w| w.walk_step_count)
                .unwrap_or(0);

            i += 1;
        }

        // walk timeouts trigger walk resets
        assert!(peer_1.network.walk_resets > 0);
        assert!(peer_2.network.walk_resets > 0);
    })
}

#[test]
fn test_step_walk_3_neighbors_inbound() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_3_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.allowed = -1;
        peer_2_config.allowed = -1;
        peer_3_config.allowed = -1;

        peer_1_config.connection_opts.disable_pingbacks = true;
        peer_2_config.connection_opts.disable_pingbacks = true;
        peer_3_config.connection_opts.disable_pingbacks = true;

        peer_1_config.connection_opts.disable_inv_sync = true;
        peer_2_config.connection_opts.disable_inv_sync = true;
        peer_3_config.connection_opts.disable_inv_sync = true;

        peer_1_config.connection_opts.disable_block_download = true;
        peer_2_config.connection_opts.disable_block_download = true;
        peer_3_config.connection_opts.disable_block_download = true;

        peer_1_config.connection_opts.log_neighbors_freq = 1;
        peer_2_config.connection_opts.log_neighbors_freq = 1;
        peer_3_config.connection_opts.log_neighbors_freq = 1;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);
        let mut peer_3 = TestPeer::new(peer_3_config);

        // Peer 2 and peer 3 are public nodes that don't know about each other, but peer 1 lists
        // both of them as outbound neighbors.  Goal is for peer 2 to learn about peer 3, and vice
        // versa, by crawling peer 1 through an inbound neighbor walk.
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_1.add_neighbor(&mut peer_3.to_neighbor(), None, true);

        let mut i = 0;
        let mut walk_1_count = 0;
        let mut walk_2_count = 0;
        let mut walk_3_count = 0;
        let mut peer_1_frontier_size = 0;
        let mut peer_2_frontier_size = 0;
        let mut peer_3_frontier_size = 0;
        while peer_2_frontier_size < 2 || peer_3_frontier_size < 2 {
            let _ = peer_1.step();
            let _ = peer_2.step();
            let _ = peer_3.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;
            walk_3_count = peer_3.network.walk_total_step_count;

            test_debug!("========");
            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps; peer 3 took {} steps",
                walk_1_count,
                walk_2_count,
                walk_3_count
            );
            test_debug!(
                "peer 1 frontier size: {}, peer 2 frontier size: {}, peer 3 frontier size: {}",
                peer_1_frontier_size,
                peer_2_frontier_size,
                peer_3_frontier_size
            );
            test_debug!("========");

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_3.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            for (i, peer) in [&peer_1, &peer_2, &peer_3].iter().enumerate() {
                let db = peer.get_peerdb_conn();
                let neighbors = PeerDB::get_all_peers(db).unwrap();
                test_debug!("Begin neighbor dump from {:?}", &peer.to_neighbor().addr);
                for n in neighbors {
                    test_debug!("   {:?}", &n.addr);
                }
                test_debug!("End neighbor dump from {:?}", &peer.to_neighbor().addr);
            }

            peer_1_frontier_size = PeerDB::get_all_peers(peer_1.get_peerdb_conn())
                .unwrap()
                .len();
            peer_2_frontier_size = PeerDB::get_all_peers(peer_2.get_peerdb_conn())
                .unwrap()
                .len();
            peer_3_frontier_size = PeerDB::get_all_peers(peer_3.get_peerdb_conn())
                .unwrap()
                .len();

            i += 1;
        }

        debug!("Completed walk round {} step(s)", i);

        let neighbor_1 = peer_1.to_neighbor();
        let neighbor_2 = peer_2.to_neighbor();
        let neighbor_3 = peer_3.to_neighbor();

        // peer 2 was added to the peer DB of peer 1
        let peer_1_dbconn = peer_1.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer_by_port(
            peer_1_dbconn,
            neighbor_2.addr.network_id,
            neighbor_2.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_2.public_key);
            assert_eq!(p.expire_block, neighbor_2.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_2.addr);
        }

        // peer 3 was added to the peer DB of peer 1
        if let Some(p) = PeerDB::get_peer_by_port(
            peer_1_dbconn,
            neighbor_3.addr.network_id,
            neighbor_3.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_3.public_key);
            assert_eq!(p.expire_block, neighbor_3.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_3.addr);
        }

        // peer 2 was added to the peer DB of peer 3
        let peer_2_dbconn = peer_2.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer_by_port(
            peer_2_dbconn,
            neighbor_3.addr.network_id,
            neighbor_3.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_3.public_key);
            assert_eq!(p.expire_block, neighbor_3.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_3.addr);
        }

        // peer 3 was added to the peer DB of peer 2
        let peer_3_dbconn = peer_3.get_peerdb_conn();
        if let Some(p) = PeerDB::get_peer_by_port(
            peer_3_dbconn,
            neighbor_2.addr.network_id,
            neighbor_2.addr.port,
        )
        .unwrap()
        {
            assert_eq!(p.public_key, neighbor_2.public_key);
            assert_eq!(p.expire_block, neighbor_2.expire_block);
        } else {
            panic!("no such peer: {:?}", &neighbor_2.addr);
        }
    })
}

#[test]
fn test_step_walk_2_neighbors_rekey() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.allowed = -1;
        peer_2_config.allowed = -1;

        // turn off features we don't use
        peer_1_config.connection_opts.disable_inv_sync = true;
        peer_1_config.connection_opts.disable_block_download = true;

        peer_2_config.connection_opts.disable_inv_sync = true;
        peer_2_config.connection_opts.disable_block_download = true;

        let first_block_height = peer_1_config.chain_config.current_block + 1;

        // make keys expire soon
        peer_1_config.private_key_expire = first_block_height + 3;
        peer_2_config.private_key_expire = first_block_height + 4;

        peer_1_config.connection_opts.private_key_lifetime = 5;
        peer_2_config.connection_opts.private_key_lifetime = 5;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        // peer 1 crawls peer 2, and peer 2 crawls peer 1
        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_2.add_neighbor(&mut peer_1.to_neighbor(), None, true);

        let initial_public_key_1 = peer_1.get_public_key();
        let initial_public_key_2 = peer_2.get_public_key();

        // walk for a bit
        for i in 0..10 {
            for j in 0..5 {
                let _ = peer_1.step();
                let _ = peer_2.step();

                if let Some(ref w) = peer_1.network.walk {
                    assert!(w.result.broken_connections.is_empty());
                    assert!(w.result.replaced_neighbors.is_empty());
                };

                if let Some(ref w) = peer_2.network.walk {
                    assert!(w.result.broken_connections.is_empty());
                    assert!(w.result.replaced_neighbors.is_empty());
                };
            }

            peer_1.add_empty_burnchain_block();
            peer_2.add_empty_burnchain_block();
        }

        // peer 1 contacted peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .unwrap();
        assert!(stats_1.last_contact_time > 0);
        assert!(stats_1.last_handshake_time > 0);
        assert!(stats_1.last_send_time > 0);
        assert!(stats_1.last_recv_time > 0);
        assert!(stats_1.bytes_rx > 0);
        assert!(stats_1.bytes_tx > 0);

        // peer 2 contacted peer 1
        let stats_2 = peer_2
            .network
            .get_neighbor_stats(&peer_1.to_neighbor().addr)
            .unwrap();
        assert!(stats_2.last_contact_time > 0);
        assert!(stats_2.last_handshake_time > 0);
        assert!(stats_2.last_send_time > 0);
        assert!(stats_2.last_recv_time > 0);
        assert!(stats_2.bytes_rx > 0);
        assert!(stats_2.bytes_tx > 0);

        let neighbor_1 = peer_1.to_neighbor();
        let neighbor_2 = peer_2.to_neighbor();

        // peer 1 was added to the peer DB of peer 2
        assert!(PeerDB::get_peer(
            peer_1.network.peerdb.conn(),
            neighbor_2.addr.network_id,
            &neighbor_2.addr.addrbytes,
            neighbor_2.addr.port
        )
        .unwrap()
        .is_some());

        // peer 2 was added to the peer DB of peer 1
        assert!(PeerDB::get_peer(
            peer_2.network.peerdb.conn(),
            neighbor_1.addr.network_id,
            &neighbor_1.addr.addrbytes,
            neighbor_1.addr.port
        )
        .unwrap()
        .is_some());

        // new keys
        assert!(peer_1.get_public_key() != initial_public_key_1);
        assert!(peer_2.get_public_key() != initial_public_key_2);
    })
}

#[test]
fn test_step_walk_2_neighbors_different_networks() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        peer_1_config.chain_config.network_id = peer_2_config.chain_config.network_id + 1;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        let mut peer_1_neighbor = peer_1.to_neighbor();
        peer_1_neighbor.addr.network_id = peer_2.config.chain_config.network_id;

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_2.add_neighbor(&mut peer_1_neighbor, None, true);

        let mut walk_1_count = 0;
        let mut walk_2_count = 0;
        let mut i = 0;
        while walk_1_count < 20 && walk_2_count < 20 {
            let _ = peer_1.step();
            let _ = peer_2.step();

            walk_1_count = peer_1.network.walk_total_step_count;
            walk_2_count = peer_2.network.walk_total_step_count;

            test_debug!(
                "peer 1 took {} walk steps; peer 2 took {} walk steps",
                walk_1_count,
                walk_2_count
            );

            if let Some(ref w) = peer_1.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            if let Some(ref w) = peer_2.network.walk {
                assert!(w.result.broken_connections.is_empty());
                assert!(w.result.replaced_neighbors.is_empty());
            };

            i += 1;
        }

        debug!("Completed walk round {i} step(s)");

        // peer 1 did NOT contact peer 2
        let stats_1 = peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr);
        assert!(stats_1.is_none());

        // peer 2 did NOT contact peer 1
        let stats_2 = peer_2
            .network
            .get_neighbor_stats(&peer_1.to_neighbor().addr);
        assert!(stats_2.is_none());
    })
}

/// Start a peer stepping on its own thread, and complete a p2p handshake with it from a new
/// client peer, so the client can send it HTTP requests with `NeighborRPC`.
/// Returns the client, the peer's address and host, and a closure that stops the peer's thread.
fn connect_to_running_peer(
    test_name: &str,
) -> (TestPeer<'static>, NeighborAddress, PeerHost, impl FnOnce()) {
    let mut peer = TestPeer::new(TestPeerConfig::new(test_name, 0, 0));
    let peer_addr = NeighborAddress::from_neighbor(&peer.to_neighbor());
    let peer_host = peer.to_peer_host();

    let mut peer_client = TestPeer::new(TestPeerConfig::new(test_name, 0, 0));

    let run = Arc::new(AtomicBool::new(true));
    let run_thread = run.clone();

    let t = thread::spawn(move || {
        while run_thread.load(Ordering::SeqCst) {
            let _ = peer.step();
        }
    });

    // handshake with remote peer
    let mut comms = PeerNetworkComms::new();
    let mut connected = false;
    let now = get_epoch_time_secs();
    while !connected && get_epoch_time_secs() < now + 60 {
        if !comms.is_neighbor_connecting(&peer_client.network, &peer_addr)
            || !comms.has_neighbor_session(&peer_client.network, &peer_addr)
        {
            let _ = comms
                .neighbor_session_begin(&mut peer_client.network, &peer_addr)
                .unwrap();
        }
        let _ = peer_client.step();
        if let Some((_, reply)) = comms
            .collect_replies(&mut peer_client.network)
            .into_iter()
            .next()
        {
            match reply.payload {
                StacksMessageType::HandshakeAccept(..)
                | StacksMessageType::StackerDBHandshakeAccept(..) => {
                    connected = true;
                }
                _ => panic!("Did not get handshake accept, but got {reply:?}"),
            }
        }
    }
    assert!(connected, "Failed to connect -- timed out");

    let stop_peer = move || {
        run.store(false, Ordering::SeqCst);
        t.join().unwrap();
    };
    (peer_client, peer_addr, peer_host, stop_peer)
}

/// Verify that two state machines, each with its own `NeighborRPC`, can have requests in flight to
/// the same neighbor at once and each get its own reply. Each request opens its own HTTP
/// conversation here; `test_neighbor_rpc_does_not_take_other_http_users_reply` covers two users
/// sharing one conversation.
#[test]
fn test_issue_concurrent_requests_in_different_state_machines() {
    with_timeout(600, || {
        let (mut peer_client, peer_addr, peer_host, stop_peer) =
            connect_to_running_peer(function_name!());

        // carry out two separate RPCs with the neighbor
        let mut rpc_comms_1 = NeighborRPC::new();
        let mut rpc_comms_2 = NeighborRPC::new();

        rpc_comms_1
            .send_request(
                &mut peer_client.network,
                peer_addr.clone(),
                StacksHttpRequest::new_getinfo(peer_host.clone(), None),
                NeighborRPCOwner::Test(1),
            )
            .unwrap();
        rpc_comms_2
            .send_request(
                &mut peer_client.network,
                peer_addr.clone(),
                StacksHttpRequest::new_getpoxinfo(
                    peer_host.clone(),
                    TipRequest::UseLatestAnchoredTip,
                ),
                NeighborRPCOwner::Test(2),
            )
            .unwrap();

        let mut rpc_comms_1_reply = None;
        let mut rpc_comms_2_reply = None;

        let now = get_epoch_time_secs();
        while get_epoch_time_secs() < now + 60
            && (rpc_comms_1_reply.is_none() || rpc_comms_2_reply.is_none())
        {
            let _ = peer_client.step();
            for (_, reply) in
                rpc_comms_1.collect_replies(&mut peer_client.network, NeighborRPCOwner::Test(1))
            {
                if rpc_comms_1_reply.is_none() {
                    rpc_comms_1_reply = Some(reply);
                }
            }
            for (_, reply) in
                rpc_comms_2.collect_replies(&mut peer_client.network, NeighborRPCOwner::Test(2))
            {
                if rpc_comms_2_reply.is_none() {
                    rpc_comms_2_reply = Some(reply);
                }
            }
        }
        assert!(
            rpc_comms_1_reply.is_some() && rpc_comms_2_reply.is_some(),
            "timed out waiting for RPC replies"
        );

        debug!("comms 1 reply: {:?}", &rpc_comms_1_reply);
        debug!("comms 2 reply: {:?}", &rpc_comms_2_reply);

        // comms 1 should have gotten back /v2/info
        let _ = rpc_comms_1_reply.unwrap().decode_peer_info().unwrap();

        // comms 2 should have gotten back /v2/pox
        let _ = rpc_comms_2_reply
            .unwrap()
            .decode_rpc_get_pox_info()
            .unwrap();

        stop_peer();
    })
}

/// Verify that when two state machines share one `NeighborRPC`, a reply to a request sent by one
/// of them is never handed to the other. The Nakamoto downloader's confirmed-tenure and
/// unconfirmed-tenure state machines share one `NeighborRPC`, and handing one a reply meant for
/// the other made it reject valid peers.
#[test]
fn test_neighbor_rpc_reply_only_goes_to_request_owner() {
    with_timeout(600, || {
        let (mut peer_client, peer_addr, peer_host, stop_peer) =
            connect_to_running_peer(function_name!());

        let owner_1 = NeighborRPCOwner::Test(1);
        let owner_2 = NeighborRPCOwner::Test(2);
        let mut rpc_comms = NeighborRPC::new();

        // owner 1 sends a request, but only owner 2 collects replies. The reply must be dropped,
        // not handed to owner 2.
        rpc_comms
            .send_request(
                &mut peer_client.network,
                peer_addr.clone(),
                StacksHttpRequest::new_getinfo(peer_host.clone(), None),
                owner_1,
            )
            .unwrap();

        let now = get_epoch_time_secs();
        while get_epoch_time_secs() < now + 60 && rpc_comms.has_inflight(&peer_addr) {
            let _ = peer_client.step();
            let replies = rpc_comms.collect_replies(&mut peer_client.network, owner_2);
            assert!(
                replies.is_empty(),
                "owner 2 got a reply to owner 1's request: {replies:?}"
            );
        }
        assert!(
            !rpc_comms.has_inflight(&peer_addr),
            "timed out waiting for the reply to owner 1's request"
        );
        assert!(!rpc_comms.is_dead_or_broken(&peer_client.network, &peer_addr));

        // owner 2's own request still gets its reply
        rpc_comms
            .send_request(
                &mut peer_client.network,
                peer_addr.clone(),
                StacksHttpRequest::new_getpoxinfo(
                    peer_host.clone(),
                    TipRequest::UseLatestAnchoredTip,
                ),
                owner_2,
            )
            .unwrap();

        let mut reply = None;
        let now = get_epoch_time_secs();
        while get_epoch_time_secs() < now + 60 && reply.is_none() {
            let _ = peer_client.step();
            reply = rpc_comms
                .collect_replies(&mut peer_client.network, owner_2)
                .into_iter()
                .next();
        }
        let (naddr, reply) = reply.expect("timed out waiting for the reply to owner 2's request");
        assert_eq!(naddr, peer_addr);
        let _ = reply.decode_rpc_get_pox_info().unwrap();

        stop_peer();
    })
}

/// A peer that caps how many inbound messages it handles per pass still handles a burst of
/// messages from a neighbor on later passes, even when no more data arrives on that socket.
#[test]
fn test_step_max_inbound_messages_per_pass() {
    with_timeout(600, || {
        let mut peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        peer_1_config.connection_opts.max_inbound_messages_per_pass = 1;
        let peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // wait for the peers to handshake
        while peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .is_none_or(|stats| stats.last_handshake_time == 0)
            || peer_2.network.peers.is_empty()
        {
            let _ = peer_1.step();
            let _ = peer_2.step();
        }

        // peer 2 sends a burst of messages that peer 1 won't reply to (so peer 1's socket won't
        // become ready again on its own)
        let num_msgs = 8;
        let event_id_2 = *peer_2.network.peers.keys().next().unwrap();
        for _ in 0..num_msgs {
            let pong = peer_2
                .network
                .sign_for_p2p(
                    event_id_2,
                    StacksMessageType::Pong(PongData::from_ping(&PingData::new())),
                )
                .unwrap();
            let nk_1 = peer_2
                .network
                .get_p2p_convo(event_id_2)
                .unwrap()
                .to_neighbor_key();
            peer_2.network.relay_signed_message(&nk_1, pong).unwrap();
        }

        let inbox_len = |peer: &TestPeer| {
            peer.network
                .get_neighbor_convo(&peer_2.to_neighbor().addr)
                .map(|convo| convo.connection.inbox_len())
                .unwrap_or(0)
        };

        // peer 1 receives the burst, but only handles one message per pass
        let mut received = false;
        for _ in 0..100 {
            let _ = peer_1.step();
            if inbox_len(&peer_1) > 0 {
                received = true;
                break;
            }
        }
        assert!(received, "peer 1 never received the burst of messages");
        assert!(peer_1.network.has_pending_inbound_work());

        // peer 1 keeps handling the queued messages without peer 2 sending anything more.
        // The burst may arrive in several reads, and the socket isn't read again until the
        // queued messages are handled, so keep stepping while the conversation is pending.
        for _ in 0..(4 * num_msgs) {
            if inbox_len(&peer_1) == 0 && !peer_1.network.has_pending_inbound_work() {
                break;
            }
            let _ = peer_1.step();
        }
        assert_eq!(inbox_len(&peer_1), 0);
        assert!(!peer_1.network.has_pending_inbound_work());
    })
}

/// A peer that caps how many inbound messages it handles per pass stops reading from a
/// neighbor's socket while it still has a backlog, so a sustained burst from that neighbor
/// can't overflow its inbox and get the neighbor dropped.  Once the backlog drains, the rest of
/// the burst is read and handled.
#[test]
fn test_step_inbound_backlog_backpressure() {
    run_inbound_backlog_backpressure(function_name!(), false);
}

/// Like `test_step_inbound_backlog_backpressure`, but the per-pass message cap is disabled once
/// the backlog exists (as if `max_inbound_processing_ms` had left it queued): the neighbor's
/// socket must still not be read until the backlog drains.
#[test]
fn test_step_inbound_backlog_backpressure_without_message_cap() {
    run_inbound_backlog_backpressure(function_name!(), true);
}

fn run_inbound_backlog_backpressure(test_name: &'static str, disable_cap_after_backlog: bool) {
    with_timeout(600, move || {
        let mut peer_1_config = TestPeerConfig::new(test_name, 0, 0);
        peer_1_config.connection_opts.max_inbound_messages_per_pass = 1;
        peer_1_config.connection_opts.inbox_maxlen = 8;
        let peer_2_config = TestPeerConfig::new(test_name, 0, 0);

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // wait for the peers to handshake
        while peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .is_none_or(|stats| stats.last_handshake_time == 0)
            || peer_2.network.peers.is_empty()
        {
            let _ = peer_1.step();
            let _ = peer_2.step();
        }

        let nk_2 = peer_2.to_neighbor().addr;
        let event_id_2 = *peer_2.network.peers.keys().next().unwrap();
        let nk_1 = peer_2
            .network
            .get_p2p_convo(event_id_2)
            .unwrap()
            .to_neighbor_key();

        // messages peer 1 won't reply to, so its socket only becomes ready when peer 2 sends
        let send_burst = |peer_2: &mut TestPeer, num_msgs: usize| {
            for _ in 0..num_msgs {
                let pong = peer_2
                    .network
                    .sign_for_p2p(
                        event_id_2,
                        StacksMessageType::Pong(PongData::from_ping(&PingData::new())),
                    )
                    .unwrap();
                peer_2.network.relay_signed_message(&nk_1, pong).unwrap();
            }
        };

        let inbox_len = |peer: &TestPeer| {
            peer.network
                .get_neighbor_convo(&nk_2)
                .map(|convo| convo.connection.inbox_len())
                .unwrap_or(0)
        };

        // first burst: peer 1 reads it all, handles one message per pass, and keeps a backlog
        let burst_len = 6;
        send_burst(&mut peer_2, burst_len);

        let mut backlog = 0;
        for _ in 0..100 {
            let _ = peer_1.step();
            backlog = inbox_len(&peer_1);
            if backlog >= 3 {
                break;
            }
        }
        assert!(
            backlog >= 3,
            "peer 1 never built up a backlog from the burst"
        );

        if disable_cap_after_backlog {
            peer_1.network.connection_opts.max_inbound_messages_per_pass = 0;
            peer_1
                .network
                .get_neighbor_convo_mut(&nk_2)
                .unwrap()
                .connection
                .options
                .max_inbound_messages_per_pass = 0;
        }

        // second burst while the backlog is still queued: backlog + burst exceeds inbox_maxlen,
        // so reading it into the inbox right away would overflow it and drop peer 2.
        assert!(backlog + burst_len > peer_1.config.connection_opts.inbox_maxlen);
        send_burst(&mut peer_2, burst_len);

        // peer 1 drains its backlog before reading more, then reads and drains the second burst
        for _ in 0..(4 * burst_len) {
            if inbox_len(&peer_1) == 0 && !peer_1.network.has_pending_inbound_work() {
                break;
            }
            let _ = peer_1.step();
        }
        assert_eq!(inbox_len(&peer_1), 0);
        assert!(!peer_1.network.has_pending_inbound_work());

        // and peer 2 is still connected
        assert!(peer_1.network.get_neighbor_convo(&nk_2).is_some());
    })
}

/// A peer that runs out of `max_inbound_processing_ms` before it gets to every ready socket
/// handles the rest in later passes.  The sockets are edge-triggered, so a skipped neighbor that
/// sends nothing more is only handled because the pass carried it over.
#[test]
fn test_step_inbound_deadline_defers_conversations() {
    with_timeout(600, || {
        // only peer 1 opens connections, so peers 2 and 3 each have a single conversation with it
        let peer_1_config = TestPeerConfig::new(function_name!(), 0, 0);
        let mut peer_2_config = TestPeerConfig::new(function_name!(), 0, 0);
        peer_2_config.connection_opts.disable_neighbor_walk = true;
        peer_2_config.connection_opts.disable_inv_sync = true;
        let mut peer_3_config = TestPeerConfig::new(function_name!(), 0, 0);
        peer_3_config.connection_opts.disable_neighbor_walk = true;
        peer_3_config.connection_opts.disable_inv_sync = true;

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);
        let mut peer_3 = TestPeer::new(peer_3_config);

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        peer_1.add_neighbor(&mut peer_3.to_neighbor(), None, true);

        let nk_2 = peer_2.to_neighbor().addr;
        let nk_3 = peer_3.to_neighbor().addr;
        let handshaked = |peer_1: &TestPeer, nk: &NeighborKey| {
            peer_1
                .network
                .get_neighbor_stats(nk)
                .is_some_and(|stats| stats.last_handshake_time > 0)
        };

        // wait for the peers to handshake
        while !handshaked(&peer_1, &nk_2)
            || !handshaked(&peer_1, &nk_3)
            || peer_2.network.peers.is_empty()
            || peer_3.network.peers.is_empty()
        {
            let _ = peer_1.step();
            let _ = peer_2.step();
            let _ = peer_3.step();
        }

        // peers 2 and 3 only write to their sockets when they step.  Let peer 1 alone read
        // whatever they already sent, so from here on each of its sockets gets data (and a
        // readiness edge) only when they next step.
        for _ in 0..10 {
            let _ = peer_1.step();
        }
        assert!(!peer_1.network.has_pending_inbound_work());
        assert_eq!(peer_2.network.peers.len(), 1);
        assert_eq!(peer_3.network.peers.len(), 1);

        // from now on, each of peer 1's passes runs out of time after one conversation
        peer_1.network.test_inbound_deadline_passed = true;

        let bytes_rx = |peer_1: &TestPeer, nk: &NeighborKey| {
            peer_1.network.get_neighbor_stats(nk).unwrap().bytes_rx
        };
        let bytes_rx_2 = bytes_rx(&peer_1, &nk_2);
        let bytes_rx_3 = bytes_rx(&peer_1, &nk_3);
        let received = |peer_1: &TestPeer| {
            (
                bytes_rx(peer_1, &nk_2) > bytes_rx_2,
                bytes_rx(peer_1, &nk_3) > bytes_rx_3,
            )
        };

        // peers 2 and 3 each send peer 1 a message, and then never step again
        for peer in [&mut peer_2, &mut peer_3] {
            let event_id = *peer.network.peers.keys().next().unwrap();
            let nk_1 = peer
                .network
                .get_p2p_convo(event_id)
                .unwrap()
                .to_neighbor_key();
            let pong = peer
                .network
                .sign_for_p2p(
                    event_id,
                    StacksMessageType::Pong(PongData::from_ping(&PingData::new())),
                )
                .unwrap();
            peer.network.relay_signed_message(&nk_1, pong).unwrap();
            let _ = peer.step();
        }

        // make sure both messages have arrived before peer 1 polls its sockets, so both
        // sockets are ready in the same pass
        std::thread::sleep(std::time::Duration::from_millis(500));

        // peer 1 reads one of them, and carries the other over to the next pass
        let _ = peer_1.step();
        let (received_2, received_3) = received(&peer_1);
        assert!(
            received_2 != received_3,
            "expected exactly one conversation handled (peer 2: {received_2}, peer 3: {received_3})"
        );
        assert!(peer_1.network.has_pending_inbound_work());

        // and reads the other one on a later pass, though no more data arrives
        for _ in 0..10 {
            if !peer_1.network.has_pending_inbound_work() {
                break;
            }
            let _ = peer_1.step();
        }
        assert_eq!(received(&peer_1), (true, true));
        assert!(!peer_1.network.has_pending_inbound_work());
    })
}

/// When a neighbor's socket closes, every solicited reply it already sent is still delivered to
/// its waiting handle, even if there are more replies queued than a pass would normally handle.
#[test]
fn test_step_drain_inbox_on_disconnect() {
    run_drain_inbox_on_disconnect(function_name!(), false);
}

/// Like `test_step_drain_inbox_on_disconnect`, but the neighbor hangs up while its replies are
/// already queued in the inbox, so the socket is left unread and the hang-up is only noticed
/// when a send to the neighbor fails.  The queued replies must still be delivered.
#[test]
fn test_step_drain_inbox_on_send_failure() {
    run_drain_inbox_on_disconnect(function_name!(), true);
}

/// When a send to a neighbor fails in a pass that left its socket unread because of an inbox
/// backlog, the replies still unread on the socket are delivered along with the backlog.
#[test]
fn test_step_drain_socket_on_send_failure() {
    run_drain_socket_on_send_failure(function_name!(), false);
}

/// Like `test_step_drain_socket_on_send_failure`, but the send first fails while flushing relay
/// handles, after the pass is done with peer 1's sockets.  Peer 2 is kept until the next pass,
/// which delivers the backlog and the replies still unread on the socket before dropping it.
#[test]
fn test_step_drain_socket_on_relay_failure() {
    run_drain_socket_on_send_failure(function_name!(), true);
}

fn run_drain_socket_on_send_failure(test_name: &'static str, fail_in_relay_flush: bool) {
    with_timeout(600, move || {
        // every ping and every reply must fit in the socket buffers while the other peer isn't
        // reading, which the tiny test buffers don't allow on Linux
        std::env::set_var("STACKS_TEST_DISABLE_EDGE_TRIGGER_TEST", "1");
        let mut peer_1_config = TestPeerConfig::new(test_name, 0, 0);
        peer_1_config.connection_opts.max_inbound_messages_per_pass = 1;
        let peer_2_config = TestPeerConfig::new(test_name, 0, 0);

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // wait for the peers to handshake
        while peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .is_none_or(|stats| stats.last_handshake_time == 0)
            || peer_2.network.peers.is_empty()
        {
            let _ = peer_1.step();
            let _ = peer_2.step();
        }

        let nk_2 = peer_2.to_neighbor().addr;
        let event_id_2 = *peer_2.network.peers.keys().next().unwrap();
        let inbox_len = |peer_1: &TestPeer| {
            peer_1
                .network
                .get_neighbor_convo(&nk_2)
                .map(|convo| convo.connection.inbox_len())
                .unwrap_or(0)
        };

        // peer 1 sends a batch of pings, and peer 2 receives them all and replies
        let send_pings = |peer_1: &mut TestPeer, peer_2: &mut TestPeer, num_pings: u64| {
            let pings_rx = |peer_2: &TestPeer| {
                peer_2
                    .network
                    .get_p2p_convo(event_id_2)
                    .unwrap()
                    .stats
                    .get_message_recv_count(StacksMessageID::Ping)
            };
            let pings_rx_2 = pings_rx(peer_2);
            let mut reply_handles = vec![];
            for _ in 0..num_pings {
                let ping = peer_1
                    .network
                    .sign_for_neighbor(&nk_2, StacksMessageType::Ping(PingData::new()))
                    .unwrap();
                reply_handles.push(
                    peer_1
                        .network
                        .send_neighbor_message(&nk_2, ping, 60)
                        .unwrap(),
                );
            }
            for _ in 0..100 {
                let _ = peer_2.step();
                if pings_rx(peer_2) >= pings_rx_2 + num_pings {
                    break;
                }
            }
            assert_eq!(
                pings_rx(peer_2),
                pings_rx_2 + num_pings,
                "peer 2 never received all the pings"
            );
            reply_handles
        };

        // peer 1 reads the first batch of replies, handling one, so the rest stay queued and its
        // socket is left unread from now on
        let mut reply_handles = send_pings(&mut peer_1, &mut peer_2, 4);
        for _ in 0..100 {
            let _ = peer_1.step();
            if inbox_len(&peer_1) > 0 {
                break;
            }
        }
        assert!(inbox_len(&peer_1) > 0, "peer 1 never built up a backlog");

        // the second batch of replies stays on peer 1's socket
        reply_handles.extend(send_pings(&mut peer_1, &mut peer_2, 4));

        // peer 2 hangs up with a message from peer 1 still unread, so the connection is reset
        // and peer 1's next send to it fails
        let pong = peer_1
            .network
            .sign_for_neighbor(
                &nk_2,
                StacksMessageType::Pong(PongData::from_ping(&PingData::new())),
            )
            .unwrap();
        peer_1.network.relay_signed_message(&nk_2, pong).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(peer_2.network.transport.take_stream(event_id_2));
        std::thread::sleep(std::time::Duration::from_millis(100));

        let pong = peer_1
            .network
            .sign_for_neighbor(
                &nk_2,
                StacksMessageType::Pong(PongData::from_ping(&PingData::new())),
            )
            .unwrap();
        if fail_in_relay_flush {
            // the send is only queued, so it first fails when the relay handles are flushed, as
            // at the end of a pass.  Peer 2 must not be dropped yet.
            let event_id_1 = peer_1.network.get_event_id(&nk_2).unwrap();
            let relay_handle = peer_1
                .network
                .peers
                .get_mut(&event_id_1)
                .unwrap()
                .relay_signed_message(pong)
                .unwrap();
            peer_1.network.add_relay_handle(event_id_1, relay_handle);
            for peer in peer_1.network.flush_relay_handles() {
                peer_1.network.deregister_peer(peer);
            }
            assert!(
                peer_1.network.get_neighbor_convo(&nk_2).is_some(),
                "peer 1 dropped peer 2 before draining it"
            );
        } else {
            let _ = peer_1.network.relay_signed_message(&nk_2, pong);
        }

        // the next pass handles the rest of the backlog
        let _ = peer_1.step();
        assert!(
            peer_1.network.get_neighbor_convo(&nk_2).is_none(),
            "peer 1 never dropped the disconnected peer 2"
        );

        // every reply peer 2 sent was delivered, including the ones left on the socket
        for rh in reply_handles {
            match rh.try_send_recv() {
                Ok(reply) => assert!(matches!(reply.payload, StacksMessageType::Pong(..))),
                Err(Ok(_)) => panic!("reply handle still waiting on a reply"),
                Err(Err(e)) => panic!("reply handle failed: {e:?}"),
            }
        }
    })
}

fn run_drain_inbox_on_disconnect(test_name: &'static str, hang_up_with_backlog: bool) {
    with_timeout(600, move || {
        // every ping and every reply must fit in the socket buffers while the other peer isn't
        // reading, which the tiny test buffers don't allow on Linux
        std::env::set_var("STACKS_TEST_DISABLE_EDGE_TRIGGER_TEST", "1");
        let mut peer_1_config = TestPeerConfig::new(test_name, 0, 0);
        peer_1_config.connection_opts.max_inbound_messages_per_pass = 1;
        let peer_2_config = TestPeerConfig::new(test_name, 0, 0);

        let mut peer_1 = TestPeer::new(peer_1_config);
        let mut peer_2 = TestPeer::new(peer_2_config);

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);

        // wait for the peers to handshake
        while peer_1
            .network
            .get_neighbor_stats(&peer_2.to_neighbor().addr)
            .is_none_or(|stats| stats.last_handshake_time == 0)
            || peer_2.network.peers.is_empty()
        {
            let _ = peer_1.step();
            let _ = peer_2.step();
        }

        let nk_2 = peer_2.to_neighbor().addr;
        let event_id_2 = *peer_2.network.peers.keys().next().unwrap();
        // count pings alone: peer 1 also sends peer 2 other messages (e.g. for its neighbor walk)
        let pings_rx = |peer_2: &TestPeer| {
            peer_2
                .network
                .get_p2p_convo(event_id_2)
                .unwrap()
                .stats
                .get_message_recv_count(StacksMessageID::Ping)
        };
        let pings_rx_2 = pings_rx(&peer_2);

        // peer 1 sends a batch of pings and waits on their replies
        let num_pings = 8;
        let mut reply_handles = vec![];
        for _ in 0..num_pings {
            let ping = peer_1
                .network
                .sign_for_neighbor(&nk_2, StacksMessageType::Ping(PingData::new()))
                .unwrap();
            reply_handles.push(
                peer_1
                    .network
                    .send_neighbor_message(&nk_2, ping, 60)
                    .unwrap(),
            );
        }

        // peer 2 receives them all and replies, while peer 1 leaves the replies on its socket
        for _ in 0..100 {
            let _ = peer_2.step();
            if pings_rx(&peer_2) >= pings_rx_2 + num_pings {
                break;
            }
        }
        assert_eq!(
            pings_rx(&peer_2),
            pings_rx_2 + num_pings,
            "peer 2 never received all the pings"
        );

        let mut pongs = 0;
        let mut poll_replies = |peer_1: &mut TestPeer, reply_handles: &mut Vec<ReplyHandleP2P>| {
            for mut rh in std::mem::take(reply_handles) {
                let _ = peer_1
                    .network
                    .saturate_p2p_socket(rh.get_event_id(), &mut rh);
                match rh.try_send_recv() {
                    Ok(reply) => {
                        assert!(matches!(reply.payload, StacksMessageType::Pong(..)));
                        pongs += 1;
                    }
                    Err(Ok(rh)) => reply_handles.push(rh),
                    Err(Err(e)) => panic!("reply handle failed: {e:?}"),
                }
            }
        };

        if hang_up_with_backlog {
            // peer 1 reads the replies while peer 2 is still connected, handling one per pass,
            // so the rest stay queued and its socket is left unread
            let inbox_len = |peer: &TestPeer| {
                peer.network
                    .get_neighbor_convo(&nk_2)
                    .map(|convo| convo.connection.inbox_len())
                    .unwrap_or(0)
            };
            for _ in 0..100 {
                let _ = peer_1.step();
                poll_replies(&mut peer_1, &mut reply_handles);
                // every reply not yet delivered is queued in the inbox
                if inbox_len(&peer_1) >= reply_handles.len() {
                    break;
                }
            }
            assert!(
                inbox_len(&peer_1) > 2,
                "peer 1 never built up a backlog of replies"
            );
        }

        // peer 2 hangs up.  Without a backlog, peer 1 reads all the replies followed by EOF.
        // With one, peer 1 doesn't read its socket again until the backlog is handled, so keep
        // sending to peer 2 until a send fails.
        drop(peer_2.network.transport.take_stream(event_id_2));

        // step peer 1 until it drops peer 2; it handles one message per pass, but a closed
        // socket's inbox is drained in full
        for _ in 0..100 {
            if hang_up_with_backlog {
                if let Ok(pong) = peer_1.network.sign_for_neighbor(
                    &nk_2,
                    StacksMessageType::Pong(PongData::from_ping(&PingData::new())),
                ) {
                    let _ = peer_1.network.relay_signed_message(&nk_2, pong);
                }
            }
            let _ = peer_1.step();
            poll_replies(&mut peer_1, &mut reply_handles);
            if peer_1.network.get_neighbor_convo(&nk_2).is_none() {
                break;
            }
        }
        assert!(
            peer_1.network.get_neighbor_convo(&nk_2).is_none(),
            "peer 1 never dropped the disconnected peer 2"
        );
        poll_replies(&mut peer_1, &mut reply_handles);

        assert_eq!(pongs, num_pings);
        assert!(reply_handles.is_empty());
    })
}

/// Another HTTP user (e.g. mempool sync) claims the conversation that
/// `NeighborRPC::send_request` picked before our request is put on it. `NeighborRPC` must not
/// take that user's reply as its own.
#[test]
fn test_neighbor_rpc_does_not_take_other_http_users_reply() {
    with_timeout(600, || {
        let (mut peer_client, peer_addr, peer_host, stop_peer) =
            connect_to_running_peer(function_name!());

        let owner = NeighborRPCOwner::Test(1);
        let mut rpc = NeighborRPC::new();

        // warm up: open an HTTP conversation and complete one request on it
        rpc.send_request(
            &mut peer_client.network,
            peer_addr.clone(),
            StacksHttpRequest::new_getinfo(peer_host.clone(), None),
            owner,
        )
        .unwrap();
        let mut warm = None;
        let now = get_epoch_time_secs();
        while get_epoch_time_secs() < now + 60 && warm.is_none() {
            let _ = peer_client.step();
            warm = rpc
                .collect_replies(&mut peer_client.network, owner)
                .into_iter()
                .next();
        }
        warm.expect("warm-up timed out")
            .1
            .decode_peer_info()
            .unwrap();

        let nk = peer_addr.to_neighbor_key(&peer_client.network);
        let (data_url, data_ip) = {
            let convo = peer_client.network.get_neighbor_convo(&nk).unwrap();
            (convo.data_url.clone(), convo.data_ip.unwrap())
        };
        let free_before = peer_client
            .network
            .http
            .as_ref()
            .unwrap()
            .find_free_conversation(&data_url);
        assert!(free_before.is_some(), "no reusable HTTP conversation");

        // NeighborRPC picks the free conversation but defers the send
        rpc.send_request(
            &mut peer_client.network,
            peer_addr.clone(),
            StacksHttpRequest::new_getinfo(peer_host.clone(), None),
            owner,
        )
        .unwrap();

        // another HTTP user (as mempool sync does) claims the same conversation first
        let other_event = peer_client
            .network
            .connect_or_send_http_request(
                data_url,
                data_ip,
                StacksHttpRequest::new_getpoxinfo(
                    peer_host.clone(),
                    TipRequest::UseLatestAnchoredTip,
                ),
            )
            .unwrap();
        assert_eq!(
            Some(other_event),
            free_before,
            "conversation was not shared"
        );

        let mut reply = None;
        let mut other_reply = None;
        let now = get_epoch_time_secs();
        while get_epoch_time_secs() < now + 60 && reply.is_none() {
            let _ = peer_client.step();
            reply = rpc
                .collect_replies(&mut peer_client.network, owner)
                .into_iter()
                .next();
            // the other user polls its own event, as mempool sync does
            if other_reply.is_none() {
                other_reply = PeerNetwork::with_http(&mut peer_client.network, |_, http| {
                    http.get_conversation(other_event)
                        .and_then(|convo| convo.try_get_response())
                });
            }
        }
        other_reply
            .expect("other HTTP user never got its reply")
            .decode_rpc_get_pox_info()
            .unwrap();
        let (_, reply) = reply.expect("timed out waiting for NeighborRPC reply");
        assert!(
            reply.clone().decode_peer_info().is_ok(),
            "NeighborRPC took the other HTTP user's reply: {reply:?}"
        );

        stop_peer();
    })
}
