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

//! A byte stream from an inbound p2p peer, arriving in arbitrary pieces.
//! Feeds each piece to `ConversationP2P::recv`, as the peer network does when
//! the socket is readable, and takes the framed messages off the inbox after
//! each one. Checks that the messages framed, and whether the connection
//! fails, do not depend on how the stream was split, and that each message
//! took at least the smallest message's worth of bytes from the stream.
//! Covers both a peer that has not completed a handshake and one whose key
//! is known, so that payload signatures are checked before decoding. With a
//! known key every complete message is rejected at that check, since the
//! fuzzer cannot sign: payload decoding is reached only without one.

#![no_main]

use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::LazyLock;

use blockstack_lib::burnchains::Burnchain;
use blockstack_lib::core::{NETWORK_ID_MAINNET, PEER_VERSION_MAINNET, STACKS_EPOCHS_MAINNET};
use blockstack_lib::net::chat::ConversationP2P;
use blockstack_lib::net::connection::ConnectionOptions;
use blockstack_lib::net::{Error as NetError, StacksMessage};
use libfuzzer_sys::arbitrary::{Arbitrary, Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use stacks_common::codec::PREAMBLE_ENCODED_SIZE;
use stacks_common::types::chainstate::{StacksPrivateKey, StacksPublicKey};

/// The smallest encoded message: a preamble, an empty relayers vector (a
/// 4-byte length), and a payload type id.
const MIN_MESSAGE_LEN: usize = PREAMBLE_ENCODED_SIZE as usize + 4 + 1;

#[derive(Debug)]
struct Input<'a> {
    /// Whether the peer's public key is known, as after a handshake.
    authenticated: bool,
    /// Lengths of the pieces the stream arrives in; the last piece takes
    /// whatever is left.
    pieces: Vec<usize>,
    stream: &'a [u8],
}

impl<'a> Arbitrary<'a> for Input<'a> {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let authenticated = u.arbitrary()?;
        let num_pieces = u.int_in_range(0..=32)?;
        let mut pieces = Vec::with_capacity(num_pieces);
        for _ in 0..num_pieces {
            // A read never returns 0 bytes unless the peer closed the socket.
            pieces.push(usize::from(u.arbitrary::<u8>()?) + 1);
        }
        let stream = u.bytes(u.len())?;
        Ok(Self {
            authenticated,
            pieces,
            stream,
        })
    }
}

/// A socket with `data` ready to read, after which it would block.
struct Readable<'a>(&'a [u8]);

impl Read for Readable<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.0.read(buf)
    }
}

static BURNCHAIN: LazyLock<Burnchain> = LazyLock::new(|| Burnchain::regtest(""));

fn peer_public_key() -> StacksPublicKey {
    let sk = StacksPrivateKey::from_hex(
        "0101010101010101010101010101010101010101010101010101010101010101",
    )
    .unwrap();
    StacksPublicKey::from_private(&sk)
}

/// Receive `pieces` on a new inbound conversation, one socket read event per
/// piece. Returns the messages framed and the error that ended the
/// connection, if any.
fn receive<'a>(
    authenticated: bool,
    pieces: impl IntoIterator<Item = &'a [u8]>,
) -> (Vec<StacksMessage>, Option<NetError>) {
    let peer_addr: SocketAddr = "127.0.0.1:20444".parse().unwrap();
    let mut convo = ConversationP2P::new(
        NETWORK_ID_MAINNET,
        PEER_VERSION_MAINNET,
        &BURNCHAIN,
        &peer_addr,
        &ConnectionOptions::default(),
        false,
        0,
        STACKS_EPOCHS_MAINNET.clone(),
    );
    if authenticated {
        convo.set_public_key(Some(peer_public_key()));
    }

    let mut messages = vec![];
    for piece in pieces {
        let result = convo.recv(&mut Readable(piece));
        while let Some(msg) = convo.connection.next_inbox_message() {
            messages.push(msg);
        }
        if let Err(e) = result {
            return (messages, Some(e));
        }
    }
    (messages, None)
}

fuzz_target!(|input: Input| {
    let (whole_msgs, whole_err) = receive(input.authenticated, [input.stream]);
    if matches!(whole_err, Some(NetError::InboxOverflow)) {
        // The split run drains the inbox after each piece, so only the
        // single read can overflow it.
        return;
    }

    let mut rest = input.stream;
    let mut pieces = vec![];
    for len in input.pieces {
        let (piece, tail) = rest.split_at(len.min(rest.len()));
        if !piece.is_empty() {
            pieces.push(piece);
        }
        rest = tail;
    }
    if !rest.is_empty() {
        pieces.push(rest);
    }
    let (split_msgs, split_err) = receive(input.authenticated, pieces);

    assert_eq!(
        whole_msgs, split_msgs,
        "framed messages must not depend on how the stream was split"
    );
    assert_eq!(
        whole_err.is_some(),
        split_err.is_some(),
        "whether the connection fails must not depend on how the stream was split: {whole_err:?} vs {split_err:?}"
    );
    assert!(
        whole_msgs.len() <= input.stream.len() / MIN_MESSAGE_LEN,
        "{} messages framed from {} bytes",
        whole_msgs.len(),
        input.stream.len()
    );
});
