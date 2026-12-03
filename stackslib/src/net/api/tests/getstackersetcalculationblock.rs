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

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use stacks_common::types::net::PeerHost;

use crate::chainstate::burn::db::sortdb::SortitionDB;
use crate::chainstate::nakamoto::NakamotoChainState;
use crate::chainstate::stacks::db::StacksHeaderInfo;
use crate::net::api::getstackers::GetStackersErrors;
use crate::net::api::getstackersetcalculationblock;
use crate::net::api::tests::TestRPC;
use crate::net::connection::ConnectionOptions;
use crate::net::http::{Error as HttpError, HttpRequestPreamble, HttpVersion};
use crate::net::httpcore::{RPCRequestHandler, StacksHttp, StacksHttpRequest, StacksHttpResponse};
use crate::net::test::TestEventObserver;
use crate::net::{Error as NetError, TipRequest};

fn make_preamble(path: &str) -> HttpRequestPreamble {
    HttpRequestPreamble {
        version: HttpVersion::Http11,
        verb: "GET".into(),
        path_and_query_str: path.into(),
        host: PeerHost::DNS("localhost".into(), 0),
        content_type: None,
        content_length: Some(0),
        keep_alive: false,
        headers: BTreeMap::new(),
        set_cookie: Vec::new(),
    }
}

#[test]
fn test_try_parse_request() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 33333);
    let http = StacksHttp::new(addr, &ConnectionOptions::default());

    let mut handler =
        getstackersetcalculationblock::GetStackerSetCalculationBlockRequestHandler::default();
    let mut bad_content_length_preamble = make_preamble("/v3/stacker_set_calculation_block/12");
    bad_content_length_preamble.content_length = Some(1);
    let tests = vec![
        (
            make_preamble("/v3/stacker_set_calculation_block/12"),
            Ok(12),
        ),
        (
            make_preamble("/v3/stacker_set_calculation_block/12?tip=latest"),
            Ok(12),
        ),
        (
            make_preamble("/v3/stacker_set_calculation_block/foo"),
            Err(NetError::NotFoundError),
        ),
        (
            make_preamble("/v3/stacker_set_calculation_block/12/extra"),
            Err(NetError::NotFoundError),
        ),
        (
            bad_content_length_preamble,
            Err(
                HttpError::DecodeError("Invalid Http request: expected 0-length body".into())
                    .into(),
            ),
        ),
    ];

    for (inp, expected_result) in tests.into_iter() {
        handler.restart();
        let parsed_request = http.handle_try_parse_request(&mut handler, &inp, &[]);
        match expected_result {
            Ok(cycle) => {
                assert!(parsed_request.is_ok());
                assert_eq!(handler.cycle_number, Some(cycle));
            }
            Err(e) => {
                assert_eq!(e, parsed_request.unwrap_err());
            }
        }
    }

    handler.restart();
    assert!(handler.cycle_number.is_none());
}

/// Find the block which calculated the reward set of `cycle` without going through `.signers`:
/// it is the first block of the first tenure in the prepare phase for `cycle`.
fn find_calculation_block(rpc_test: &mut TestRPC, cycle: u64) -> StacksHeaderInfo {
    let canonical_tip = rpc_test.canonical_tip.clone();
    let burnchain = rpc_test.peer_1.config.chain_config.burnchain.clone();
    let cycle_start_height = burnchain.reward_cycle_to_block_height(cycle);
    let prepare_start_height =
        cycle_start_height - u64::from(burnchain.pox_constants.prepare_length);

    let sortdb = rpc_test.peer_1.chain.sortdb.take().unwrap();
    let burn_tip = SortitionDB::get_canonical_burn_chain_tip(sortdb.conn()).unwrap();
    let mut calculation_block = None;
    for burn_height in prepare_start_height..cycle_start_height {
        let Some(sn) = SortitionDB::get_ancestor_snapshot(
            &sortdb.index_conn(),
            burn_height,
            &burn_tip.sortition_id,
        )
        .unwrap() else {
            break;
        };
        if !sn.sortition {
            continue;
        }
        calculation_block = NakamotoChainState::get_tenure_start_block_header(
            &mut rpc_test.peer_1.chainstate().index_conn(),
            &canonical_tip,
            &sn.consensus_hash,
        )
        .unwrap();
        if calculation_block.is_some() {
            break;
        }
    }
    rpc_test.peer_1.chain.sortdb = Some(sortdb);
    calculation_block.expect("No tenure in the prepare phase")
}

/// Assert that `response` is a 400 error with the given `err_type`, and return its `err_msg`
fn assert_error(response: StacksHttpResponse, err_type: &str) -> String {
    let (preamble, body) = response.destruct();
    assert_eq!(preamble.status_code, 400);
    let body: serde_json::Value = body.try_into().unwrap();
    assert_eq!(
        body.get("err_type").and_then(|v| v.as_str()),
        Some(err_type)
    );
    body.get("err_msg")
        .and_then(|v| v.as_str())
        .expect("No err_msg in error response")
        .to_string()
}

#[test]
fn test_try_make_response() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 33333);

    let test_observer = TestEventObserver::new();
    let mut rpc_test = TestRPC::setup_nakamoto(function_name!(), &test_observer);

    let burnchain = rpc_test.peer_1.config.chain_config.burnchain.clone();
    let burn_tip =
        SortitionDB::get_canonical_burn_chain_tip(rpc_test.peer_1.sortdb().conn()).unwrap();
    let current_cycle = burnchain
        .block_height_to_reward_cycle(burn_tip.block_height)
        .unwrap();
    // The chain tip has not reached the prepare phase of the current cycle, so the reward set
    // of the next cycle has not been calculated yet.
    assert!(!burnchain.is_in_prepare_phase(burn_tip.block_height));

    // The current cycle's reward set was calculated by a Nakamoto block. The previous cycle is
    // the first Nakamoto reward cycle, so its reward set was calculated by an epoch 2.x block.
    let expected_block = find_calculation_block(&mut rpc_test, current_cycle);
    let epoch2_block = find_calculation_block(&mut rpc_test, current_cycle - 1);
    assert!(epoch2_block.anchored_header.as_stacks_nakamoto().is_none());
    for block in [&expected_block, &epoch2_block] {
        // the calculated reward set is stored against the block which calculated it
        assert!(NakamotoChainState::get_reward_set(
            rpc_test.peer_1.chainstate().db(),
            &block.index_block_hash()
        )
        .unwrap()
        .is_some());
    }

    // The parent of the block which calculated the current cycle's reward set. In the fork
    // which ends at this block, the current cycle's reward set has not been calculated yet.
    let parent_of_calculation_block = expected_block
        .anchored_header
        .as_stacks_nakamoto()
        .expect("Calculation block is not a Nakamoto block")
        .parent_block_id
        .clone();

    let requests = vec![
        StacksHttpRequest::new_get_stacker_set_calculation_block(
            addr.into(),
            current_cycle,
            TipRequest::UseLatestAnchoredTip,
        ),
        // the reward set of this cycle is not calculated until the next prepare phase
        StacksHttpRequest::new_get_stacker_set_calculation_block(
            addr.into(),
            current_cycle + 1,
            TipRequest::UseLatestAnchoredTip,
        ),
        // the answer depends on the requested tip
        StacksHttpRequest::new_get_stacker_set_calculation_block(
            addr.into(),
            current_cycle,
            TipRequest::SpecificTip(parent_of_calculation_block),
        ),
        // this cycle's reward set is available, but it was not calculated by a Nakamoto block
        StacksHttpRequest::new_getstackers(
            addr.into(),
            current_cycle - 1,
            TipRequest::UseLatestAnchoredTip,
        ),
        StacksHttpRequest::new_get_stacker_set_calculation_block(
            addr.into(),
            current_cycle - 1,
            TipRequest::UseLatestAnchoredTip,
        ),
        // this cycle predates PoX-4, so it has no signer set
        StacksHttpRequest::new_get_stacker_set_calculation_block(
            addr.into(),
            0,
            TipRequest::UseLatestAnchoredTip,
        ),
    ];

    let mut responses = rpc_test.run(requests);

    let response = responses
        .remove(0)
        .decode_stacker_set_calculation_block()
        .unwrap();
    assert_eq!(
        response,
        getstackersetcalculationblock::GetStackerSetCalculationBlockResponse {
            reward_cycle: current_cycle,
            block_id: expected_block.index_block_hash(),
            block_hash: expected_block.anchored_header.block_hash(),
            consensus_hash: expected_block.consensus_hash.clone(),
            block_height: expected_block.stacks_block_height,
            burn_block_hash: expected_block.burn_header_hash.to_hex(),
            burn_block_height: expected_block.burn_header_height.into(),
        }
    );
    // the block is in the prepare phase which precedes the cycle
    assert_eq!(
        burnchain.block_height_to_reward_cycle(response.burn_block_height),
        Some(current_cycle - 1)
    );
    assert!(burnchain.is_in_prepare_phase(response.burn_block_height));

    assert_error(
        responses.remove(0),
        GetStackersErrors::NOT_AVAILABLE_ERR_TYPE,
    );
    assert_error(
        responses.remove(0),
        GetStackersErrors::NOT_AVAILABLE_ERR_TYPE,
    );

    responses.remove(0).decode_stacker_set().unwrap();
    let not_nakamoto_msg = assert_error(responses.remove(0), GetStackersErrors::OTHER_ERR_TYPE);
    assert!(
        not_nakamoto_msg.contains("not calculated by a Nakamoto block"),
        "Unexpected error: {not_nakamoto_msg}"
    );

    let pre_pox_4_msg = assert_error(responses.remove(0), GetStackersErrors::OTHER_ERR_TYPE);
    assert!(
        pre_pox_4_msg.contains("pre-PoX-4"),
        "Unexpected error: {pre_pox_4_msg}"
    );
}
