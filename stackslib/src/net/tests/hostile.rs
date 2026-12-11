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

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use stacks_common::codec::{read_next, StacksMessageCodec, PREAMBLE_ENCODED_SIZE};
use stacks_common::types::chainstate::StacksPrivateKey;

use crate::net::chat::ConversationP2P;
use crate::net::db::LocalPeer;
use crate::net::test::TestPeer;
use crate::net::{HandshakeData, Preamble, StacksMessage, StacksMessageType};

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
        if let Err(e) = self.try_send(peer, msg) {
            panic!("Failed to write to the node under test: {e:?}");
        }
    }

    /// Like [`Self::send`], but returns the error if the connection fails, as it does once
    /// `peer` has closed it.
    pub fn try_send(&mut self, peer: &mut TestPeer, msg: &StacksMessage) -> io::Result<()> {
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
                Err(e) => return Err(e),
            }
        }
        Ok(())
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
