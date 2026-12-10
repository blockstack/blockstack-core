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

//! Bytes from a p2p peer. Decodes them as a `Preamble` and as a
//! `StacksMessage`, makes the calls the node makes on a message before it
//! trusts the sender (logging, and the handshake's signature check against
//! the key it carries), and checks that each decoded value re-encodes to
//! bytes that decode to the same value. The node itself decodes a message
//! in two steps, preamble then payload, which `p2p_inbound` covers; the
//! decoders for the message types are the same.

#![no_main]

use std::fmt::Debug;

use blockstack_lib::net::{Preamble, StacksMessage, StacksMessageType};
use libfuzzer_sys::fuzz_target;
use stacks_common::codec::StacksMessageCodec;

/// Re-encode `value` and check that the bytes decode to the same value.
/// The codec does not promise a canonical encoding, so only the decoded
/// value is compared, not the bytes.
fn round_trip<T: StacksMessageCodec + PartialEq + Debug>(value: &T) {
    let bytes = value.serialize_to_vec();
    let decoded = T::consensus_deserialize(&mut &bytes[..]).expect("re-encoded value must decode");
    assert_eq!(value, &decoded, "re-encoded value must decode to itself");
}

fuzz_target!(|data: &[u8]| {
    if let Ok(preamble) = Preamble::consensus_deserialize(&mut &data[..]) {
        round_trip(&preamble);
    }

    let Ok(msg) = StacksMessage::consensus_deserialize(&mut &data[..]) else {
        return;
    };
    let _ = format!("{msg:?}");
    let _ = msg.payload.get_message_description();
    if let StacksMessageType::Handshake(ref handshake) = msg.payload {
        let _ = msg.verify_secp256k1(&handshake.node_public_key);
    }
    round_trip(&msg);
});
