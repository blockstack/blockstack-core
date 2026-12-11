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

//! Tests in which a remote peer misbehaves on purpose.
//!
//! A [`ScriptedPeer`] speaks the p2p wire protocol to a [`TestPeer`] over a plain TCP socket and
//! sends whatever a test gives it, well-formed or not.  The `TestPeer` holds a real Nakamoto
//! chain; the tests check how it treats the scripted peer, and that it keeps serving others.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use stacks_common::codec::{read_next, StacksMessageCodec, PREAMBLE_ENCODED_SIZE};
use stacks_common::types::chainstate::{ConsensusHash, StacksBlockId, StacksPrivateKey};
use stacks_common::types::StacksEpochId;

use crate::chainstate::burn::db::sortdb::SortitionDB;
use crate::chainstate::nakamoto::{NakamotoBlock, NakamotoChainState};
use crate::net::chat::ConversationP2P;
use crate::net::db::LocalPeer;
use crate::net::test::TestPeer;
use crate::net::tests::NakamotoBootPlan;
use crate::net::{
    GetNakamotoInvData, HandshakeData, NackErrorCodes, NakamotoBlocksData, Preamble, StacksMessage,
    StacksMessageType,
};

/// How long a [`ScriptedPeer`] waits on the node under test before failing the test.
const SCRIPTED_PEER_TIMEOUT: Duration = Duration::from_secs(30);

/// A remote peer whose every message is chosen by the test.
///
/// It talks to a [`TestPeer`] over a non-blocking TCP socket from the test's own thread, and runs
/// the `TestPeer`'s network passes whenever it waits on it, so a test can check the node's state
/// between any two messages.
pub struct ScriptedPeer {
    privk: StacksPrivateKey,
    convo: ConversationP2P,
    local_peer: LocalPeer,
    socket: TcpStream,
    recv_buf: Vec<u8>,
}

impl ScriptedPeer {
    /// Open a connection to `peer`.  Nothing is sent yet.
    pub fn connect(peer: &TestPeer) -> Self {
        let privk = StacksPrivateKey::random();
        let socket = TcpStream::connect(peer.p2p_socketaddr()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            convo: peer.make_client_convo(),
            local_peer: peer.make_client_local_peer(privk.clone()),
            privk,
            socket,
            recv_buf: vec![],
        }
    }

    /// Sign `payload` with this peer's key, against `peer`'s current view of the burnchain.
    pub fn sign(&mut self, peer: &TestPeer, payload: StacksMessageType) -> StacksMessage {
        self.convo
            .sign_message(peer.network.get_chain_view(), &self.privk, payload)
            .unwrap()
    }

    /// A correctly signed handshake for this peer.
    pub fn handshake_message(&mut self, peer: &TestPeer) -> StacksMessage {
        let handshake = HandshakeData::from_local_peer(&self.local_peer);
        self.sign(peer, StacksMessageType::Handshake(handshake))
    }

    /// Write `msg` to the socket, running `peer` whenever the socket is full.
    pub fn send(&mut self, peer: &mut TestPeer, msg: &StacksMessage) {
        let bytes = msg.serialize_to_vec();
        let deadline = Instant::now() + SCRIPTED_PEER_TIMEOUT;
        let mut sent = 0;
        while sent < bytes.len() {
            match self.socket.write(&bytes[sent..]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "Timed out writing to the node under test"
                    );
                    run_peer(peer);
                }
                Err(e) => panic!("Failed to write to the node under test: {e:?}"),
            }
        }
    }

    /// Run `peer` until it sends a message on this connection, and return it.  Returns `None` if
    /// `peer` closes the connection first.
    pub fn recv(&mut self, peer: &mut TestPeer) -> Option<StacksMessage> {
        self.recv_before(peer, Instant::now() + SCRIPTED_PEER_TIMEOUT)
    }

    /// Like [`Self::recv`], but panics once `deadline` has passed.
    fn recv_before(&mut self, peer: &mut TestPeer, deadline: Instant) -> Option<StacksMessage> {
        loop {
            if let Some(msg) = self.take_message() {
                return Some(msg);
            }
            let mut buf = [0u8; 4096];
            match self.socket.read(&mut buf) {
                Ok(0) => return None,
                Ok(n) => {
                    self.recv_buf.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                    ) =>
                {
                    return None
                }
                Err(e) => panic!("Failed to read from the node under test: {e:?}"),
            }
            assert!(
                Instant::now() < deadline,
                "Timed out waiting for a message from the node under test"
            );
            run_peer(peer);
        }
    }

    /// Send `msg` and return `peer`'s reply to it, skipping any other message it sends meanwhile.
    pub fn send_and_recv_reply(
        &mut self,
        peer: &mut TestPeer,
        msg: &StacksMessage,
    ) -> StacksMessageType {
        self.send(peer, msg);
        let deadline = Instant::now() + SCRIPTED_PEER_TIMEOUT;
        loop {
            let reply = self
                .recv_before(peer, deadline)
                .expect("The node under test closed the connection instead of replying");
            if reply.preamble.seq == msg.preamble.seq {
                return reply.payload;
            }
            debug!("Scripted peer skips unrelated message {reply:?}");
        }
    }

    /// Sign and send `payload`, and return `peer`'s reply to it.
    pub fn request(
        &mut self,
        peer: &mut TestPeer,
        payload: StacksMessageType,
    ) -> StacksMessageType {
        let msg = self.sign(peer, payload);
        self.send_and_recv_reply(peer, &msg)
    }

    /// Handshake with `peer`, and panic unless it accepts.
    pub fn handshake(&mut self, peer: &mut TestPeer) {
        let msg = self.handshake_message(peer);
        match self.send_and_recv_reply(peer, &msg) {
            StacksMessageType::HandshakeAccept(..)
            | StacksMessageType::StackerDBHandshakeAccept(..) => {}
            reply => panic!("Expected a handshake accept, got {reply:?}"),
        }
    }

    /// Run `peer` until it closes this connection.  Messages it sends meanwhile are discarded.
    pub fn expect_disconnect(&mut self, peer: &mut TestPeer) {
        let deadline = Instant::now() + SCRIPTED_PEER_TIMEOUT;
        while let Some(msg) = self.recv_before(peer, deadline) {
            debug!("Scripted peer discards {msg:?} while waiting for a disconnect");
        }
    }

    /// Whether `peer` has a conversation open on this connection.
    pub fn is_connected(&self, peer: &TestPeer) -> bool {
        let port = self.socket.local_addr().unwrap().port();
        peer.network
            .iter_peer_convos()
            .any(|(_, convo)| convo.peer_port == port)
    }

    /// Remove and return the next complete message in the receive buffer, if there is one.
    fn take_message(&mut self) -> Option<StacksMessage> {
        let preamble_len = PREAMBLE_ENCODED_SIZE as usize;
        let preamble: Preamble = read_next(&mut self.recv_buf.get(..preamble_len)?).unwrap();
        let msg_len = preamble_len + preamble.payload_len as usize;
        let msg: StacksMessage = read_next(&mut self.recv_buf.get(..msg_len)?).unwrap();
        self.recv_buf.drain(..msg_len);
        Some(msg)
    }
}

/// Run one network pass of `peer`.
fn run_peer(peer: &mut TestPeer) {
    peer.step_with_ibd(false).unwrap();
}

/// Boot a peer with a Nakamoto chain in the Epoch 4.0 rules.
fn boot_peer(test_name: &str) -> TestPeer<'static> {
    NakamotoBootPlan::new(test_name)
        .with_pox_constants(10, 3)
        .with_epoch(StacksEpochId::Epoch40)
        .with_malleablized_blocks(false)
        .boot_into_nakamoto_peer(vec![], None)
}

fn canonical_tip(peer: &TestPeer) -> StacksBlockId {
    let sortdb = peer.chain.sortdb.as_ref().unwrap();
    let chainstate = &peer.chain.stacks_node.as_ref().unwrap().chainstate;
    NakamotoChainState::get_canonical_block_header(chainstate.db(), sortdb)
        .unwrap()
        .unwrap()
        .index_block_hash()
}

fn has_block(peer: &TestPeer, block_id: &StacksBlockId) -> bool {
    peer.chain
        .stacks_node
        .as_ref()
        .unwrap()
        .chainstate
        .nakamoto_blocks_db()
        .has_nakamoto_block_with_index_hash(block_id)
        .unwrap()
}

/// The consensus hash of the sortition that starts the reward cycle of `peer`'s burnchain tip.
fn reward_cycle_start_consensus_hash(peer: &TestPeer) -> ConsensusHash {
    let sortdb = peer.chain.sortdb.as_ref().unwrap();
    let tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
    let reward_cycle = sortdb
        .pox_constants
        .block_height_to_reward_cycle(sortdb.first_block_height, tip.block_height)
        .unwrap();
    let start_height = sortdb
        .pox_constants
        .reward_cycle_to_block_height(sortdb.first_block_height, reward_cycle);
    sortdb
        .index_handle_at_tip()
        .get_block_snapshot_by_height(start_height)
        .unwrap()
        .unwrap()
        .consensus_hash
}

/// Send `block` to `peer` as an unsolicited push, and run `peer` until its relayer has handled
/// it.
fn push_block(hostile: &mut ScriptedPeer, peer: &mut TestPeer, block: &NakamotoBlock) {
    let push = hostile.sign(
        peer,
        StacksMessageType::NakamotoBlocks(NakamotoBlocksData {
            blocks: vec![block.clone()],
        }),
    );
    hostile.send(peer, &push);

    // `run_with_ibd` relays the network result it returns, so once the push shows up in one,
    // the relayer has handled it.
    let deadline = Instant::now() + SCRIPTED_PEER_TIMEOUT;
    loop {
        let (net_result, _) = peer.run_with_ibd(false, None).unwrap();
        let relayed = net_result
            .pushed_nakamoto_blocks
            .values()
            .flatten()
            .flat_map(|(_, data)| data.blocks.iter())
            .any(|pushed| pushed.block_id() == block.block_id());
        if relayed {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "Timed out waiting for the pushed block to reach the relayer"
        );
    }
}

fn get_nakamoto_inv(consensus_hash: ConsensusHash) -> StacksMessageType {
    StacksMessageType::GetNakamotoInv(GetNakamotoInvData { consensus_hash })
}

fn assert_nack(reply: StacksMessageType, error_code: u32) {
    match reply {
        StacksMessageType::Nack(nack) => assert_eq!(nack.error_code, error_code),
        reply => panic!("Expected a NACK with error code {error_code}, got {reply:?}"),
    }
}

fn assert_nakamoto_inv(reply: StacksMessageType) {
    assert!(
        matches!(reply, StacksMessageType::NakamotoInv(..)),
        "Expected a NakamotoInv, got {reply:?}"
    );
}

/// A handshaked peer pushes a block that extends the tip but has no valid signer signatures:
/// once with none, and once with the signatures of another block.  The node must not store it,
/// and its tip must not move.  It does not ban the peer either: today a pushed block that fails
/// the signer-signature check is dropped without punishment
/// (`Relayer::process_pushed_nakamoto_blocks`), and a peer whose view of the reward set differs
/// from this node's could relay such a block honestly.  Finally
/// the same peer pushes the correctly signed block, which the node must accept, so the earlier
/// copies (which have the same block ID, since signer signatures are not part of it) do not
/// poison it.
#[test]
fn pushed_block_without_valid_signer_signatures_is_dropped() {
    let mut peer = boot_peer(function_name!());
    let sender_key = peer.config.private_key.clone();

    let tip_id = canonical_tip(&peer);
    let (tip_block, _) = peer
        .chain
        .stacks_node
        .as_ref()
        .unwrap()
        .chainstate
        .nakamoto_blocks_db()
        .get_nakamoto_block(&tip_id)
        .unwrap()
        .unwrap();
    assert!(!tip_block.header.signer_signature.is_empty());

    // A valid, signed block for a new tenure on top of the tip, which `peer` does not process.
    let (block, ..) = peer.single_block_tenure(&sender_key, |_| {}, |_| {}, |_| false);
    assert_eq!(block.header.parent_block_id, tip_id);
    assert!(!has_block(&peer, &block.block_id()));

    let mut unsigned = block.clone();
    unsigned.header.signer_signature.clear();
    let mut signed_for_other_block = block.clone();
    signed_for_other_block.header.signer_signature = tip_block.header.signer_signature.clone();

    let mut hostile = ScriptedPeer::connect(&peer);
    hostile.handshake(&mut peer);
    let rc_start = reward_cycle_start_consensus_hash(&peer);

    for bad_block in [&unsigned, &signed_for_other_block] {
        push_block(&mut hostile, &mut peer, bad_block);
        assert!(!has_block(&peer, &block.block_id()));
        assert_eq!(canonical_tip(&peer), tip_id);

        // A ban would take effect on the next network pass, so make two round trips.
        for _ in 0..2 {
            assert_nakamoto_inv(hostile.request(&mut peer, get_nakamoto_inv(rc_start.clone())));
        }
        assert!(hostile.is_connected(&peer));
    }

    push_block(&mut hostile, &mut peer, &block);
    assert!(has_block(&peer, &block.block_id()));
    assert_eq!(canonical_tip(&peer), block.block_id());
}

/// `GetNakamotoInv` for a consensus hash the node does not know, or for a sortition that does not
/// start a reward cycle, is NACKed (`ConversationP2P::validate_consensus_hash_reward_cycle_start`),
/// and the connection stays usable.
#[test]
fn getnakamotoinv_for_bad_consensus_hash_is_nacked() {
    let mut peer = boot_peer(function_name!());
    let rc_start = reward_cycle_start_consensus_hash(&peer);
    let not_rc_start = {
        let sortdb = peer.chain.sortdb.as_ref().unwrap();
        let rc_start_sn = SortitionDB::get_block_snapshot_consensus(sortdb.conn(), &rc_start)
            .unwrap()
            .unwrap();
        sortdb
            .index_handle_at_tip()
            .get_block_snapshot_by_height(rc_start_sn.block_height + 1)
            .unwrap()
            .expect("No sortition after the start of the reward cycle")
            .consensus_hash
    };

    let mut hostile = ScriptedPeer::connect(&peer);
    hostile.handshake(&mut peer);

    let reply = hostile.request(&mut peer, get_nakamoto_inv(ConsensusHash([0x11; 20])));
    assert_nack(reply, NackErrorCodes::NoSuchBurnchainBlock);
    let reply = hostile.request(&mut peer, get_nakamoto_inv(not_rc_start));
    assert_nack(reply, NackErrorCodes::InvalidPoxFork);

    assert_nakamoto_inv(hostile.request(&mut peer, get_nakamoto_inv(rc_start)));
    assert!(hostile.is_connected(&peer));
}

/// A request before a handshake is NACKed with `HandshakeRequired`
/// (`ConversationP2P::handle_unauthenticated_control_message`), and does not stop the peer from
/// handshaking afterwards on the same connection.
#[test]
fn request_before_handshake_is_nacked() {
    let mut peer = boot_peer(function_name!());
    let rc_start = reward_cycle_start_consensus_hash(&peer);

    let mut hostile = ScriptedPeer::connect(&peer);
    for _ in 0..2 {
        let reply = hostile.request(&mut peer, get_nakamoto_inv(rc_start.clone()));
        assert_nack(reply, NackErrorCodes::HandshakeRequired);
    }

    hostile.handshake(&mut peer);
    assert_nakamoto_inv(hostile.request(&mut peer, get_nakamoto_inv(rc_start)));
}

/// A first handshake that is not signed by the key it carries
/// (`ConversationP2P::validate_handshake`), or whose preamble names another network
/// (`ConversationP2P::is_preamble_valid`), is not accepted: the node drops the connection
/// without a reply.  It keeps accepting other peers.
#[test]
fn invalid_handshake_is_dropped() {
    let mut peer = boot_peer(function_name!());
    // The node also closes any connection that has not handshaked within `handshake_timeout`
    // (5 seconds by default).  Put that out of reach, so that only the rejection of the
    // handshake itself can close these connections.
    peer.network.connection_opts.handshake_timeout = 3600;

    let mut bad_signature = ScriptedPeer::connect(&peer);
    let mut msg = bad_signature.handshake_message(&peer);
    msg.preamble.signature.0[1] ^= 0x01;
    bad_signature.send(&mut peer, &msg);
    assert!(bad_signature.recv(&mut peer).is_none());
    assert!(!bad_signature.is_connected(&peer));

    let mut other_network = ScriptedPeer::connect(&peer);
    let mut msg = other_network.handshake_message(&peer);
    msg.preamble.network_id = msg.preamble.network_id.wrapping_add(1);
    msg.sign(msg.preamble.seq, &other_network.privk).unwrap();
    other_network.send(&mut peer, &msg);
    assert!(other_network.recv(&mut peer).is_none());
    assert!(!other_network.is_connected(&peer));

    let mut honest = ScriptedPeer::connect(&peer);
    honest.handshake(&mut peer);
    assert!(honest.is_connected(&peer));
}

/// A handshaked peer sends more requests at once than the conversation's inbox may hold
/// (`ConnectionOptions::inbox_maxlen`).  The read that finds them fails with `InboxOverflow`
/// (`ConnectionInbox::consume_messages`), and the node drops the conversation
/// (`PeerNetwork::process_p2p_conversation`).  A peer connected at the same time is still served.
#[test]
fn peer_that_floods_requests_is_dropped() {
    let mut peer = boot_peer(function_name!());
    // A small inbox, so that the flood fits in the socket's buffers on any host and the node
    // finds all of it in one read.  The default of 1,024 messages would need about 200 KB there.
    let inbox_maxlen = 16;
    peer.network.connection_opts.inbox_maxlen = inbox_maxlen;
    let rc_start = reward_cycle_start_consensus_hash(&peer);

    let mut honest = ScriptedPeer::connect(&peer);
    honest.handshake(&mut peer);
    let mut flooder = ScriptedPeer::connect(&peer);
    flooder.handshake(&mut peer);

    // `send` runs the node only when the socket is full, which these few kilobytes do not make it.
    let request = flooder.sign(&peer, get_nakamoto_inv(rc_start.clone()));
    for _ in 0..inbox_maxlen + 2 {
        flooder.send(&mut peer, &request);
    }
    flooder.expect_disconnect(&mut peer);
    assert!(!flooder.is_connected(&peer));

    assert_nakamoto_inv(honest.request(&mut peer, get_nakamoto_inv(rc_start)));
    assert!(honest.is_connected(&peer));
}
