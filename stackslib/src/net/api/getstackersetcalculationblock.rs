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

//! `GET /v3/stacker_set_calculation_block/{cycle_number}`: metadata of the Stacks block which
//! calculated the reward set of a given reward cycle.
//!
//! This answers with the block that `GET /v3/stacker_set/{cycle_number}` reads the reward set
//! from, and fails in the same way when the reward set is not available. It additionally fails
//! if that block is not a Nakamoto block, which is the case for the reward sets calculated
//! before the first Nakamoto reward cycle started.

use regex::{Captures, Regex};
use serde_json::json;
use stacks_common::types::chainstate::{BlockHeaderHash, ConsensusHash, StacksBlockId};
use stacks_common::types::net::PeerHost;

use crate::chainstate::stacks::db::StacksHeaderInfo;
use crate::net::api::getstackers::{load_reward_set_and_block, GetStackersErrors};
use crate::net::http::{
    parse_json, Error, HttpBadRequest, HttpRequest, HttpRequestContents, HttpRequestPreamble,
    HttpResponse, HttpResponseContents, HttpResponsePayload, HttpResponsePreamble,
};
use crate::net::httpcore::{
    HttpRequestContentsExtensions as _, RPCRequestHandler, StacksHttpRequest, StacksHttpResponse,
};
use crate::net::{Error as NetError, StacksNodeState, TipRequest};

#[derive(Clone, Default)]
pub struct GetStackerSetCalculationBlockRequestHandler {
    pub(crate) cycle_number: Option<u64>,
}

/// The Nakamoto block which calculated a reward cycle's reward set. This is the first Stacks
/// block, in the fork of the requested tip, of the prepare phase for the reward cycle: the
/// tenure-start block of the first tenure in that prepare phase.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetStackerSetCalculationBlockResponse {
    /// The reward cycle whose reward set this block calculated
    pub reward_cycle: u64,
    /// The index block hash of the block
    pub block_id: StacksBlockId,
    /// The header hash of the block
    pub block_hash: BlockHeaderHash,
    /// The consensus hash of the block's tenure
    pub consensus_hash: ConsensusHash,
    /// The Stacks height of the block
    pub block_height: u64,
    /// The hex-encoded hash of the burnchain block which selected the block's tenure.
    /// `BurnchainHeaderHash` serializes to JSON as an array of bytes, so this is a `String` to
    /// encode it the same way as the other hashes in this response.
    pub burn_block_hash: String,
    /// The height of the burnchain block which selected the block's tenure
    pub burn_block_height: u64,
}

impl GetStackerSetCalculationBlockResponse {
    /// Describe `reward_set_block`, the block which calculated the reward set of `reward_cycle`
    pub fn new(reward_cycle: u64, reward_set_block: &StacksHeaderInfo) -> Self {
        Self {
            reward_cycle,
            block_id: reward_set_block.index_block_hash(),
            block_hash: reward_set_block.anchored_header.block_hash(),
            consensus_hash: reward_set_block.consensus_hash.clone(),
            block_height: reward_set_block.stacks_block_height,
            burn_block_hash: reward_set_block.burn_header_hash.to_hex(),
            burn_block_height: reward_set_block.burn_header_height.into(),
        }
    }
}

/// Decode the HTTP request
impl HttpRequest for GetStackerSetCalculationBlockRequestHandler {
    fn verb() -> &'static str {
        "GET"
    }

    fn path_regex() -> Regex {
        Regex::new(r#"^/v3/stacker_set_calculation_block/(?P<cycle_num>[0-9]{1,10})$"#).unwrap()
    }

    fn metrics_identifier(&self) -> &str {
        "/v3/stacker_set_calculation_block/:cycle_num"
    }

    /// Try to decode this request.
    /// There's nothing to load here, so just make sure the request is well-formed.
    fn try_parse_request(
        &mut self,
        preamble: &HttpRequestPreamble,
        captures: &Captures,
        query: Option<&str>,
        _body: &[u8],
    ) -> Result<HttpRequestContents, Error> {
        if preamble.get_content_length() != 0 {
            return Err(Error::DecodeError(
                "Invalid Http request: expected 0-length body".into(),
            ));
        }

        let Some(cycle_num_str) = captures.name("cycle_num") else {
            return Err(Error::DecodeError(
                "Missing in request path: `cycle_num`".into(),
            ));
        };
        let cycle_num = cycle_num_str
            .as_str()
            .parse::<u64>()
            .map_err(|e| Error::DecodeError(format!("Failed to parse cycle number: {e}")))?;

        self.cycle_number = Some(cycle_num);

        Ok(HttpRequestContents::new().query_string(query))
    }
}

impl RPCRequestHandler for GetStackerSetCalculationBlockRequestHandler {
    /// Reset internal state
    fn restart(&mut self) {
        self.cycle_number = None;
    }

    /// Make the response
    fn try_handle_request(
        &mut self,
        preamble: HttpRequestPreamble,
        contents: HttpRequestContents,
        node: &mut StacksNodeState,
    ) -> Result<(HttpResponsePreamble, HttpResponseContents), NetError> {
        let tip = match node.load_stacks_chain_tip(&preamble, &contents) {
            Ok(tip) => tip,
            Err(error_resp) => {
                return error_resp.try_into_contents();
            }
        };
        let Some(cycle_number) = self.cycle_number.take() else {
            return StacksHttpResponse::new_error(
                &preamble,
                &HttpBadRequest::new_json(json!({
                    "response": "error",
                    "err_msg": "Failed to read cycle number in request"})),
            )
            .try_into_contents();
        };

        let load_result = node
            .with_node_state(|network, sortdb, chainstate, _mempool, _rpc_args| {
                load_reward_set_and_block(
                    sortdb,
                    chainstate,
                    &tip,
                    network.get_burnchain(),
                    cycle_number,
                )
            })
            .and_then(|(reward_set_block, _reward_set)| {
                // Reward sets up to and including the first Nakamoto reward cycle's were
                // calculated by epoch 2.x blocks. Those are not reported.
                if reward_set_block
                    .anchored_header
                    .as_stacks_nakamoto()
                    .is_none()
                {
                    return Err(GetStackersErrors::Other(
                        "The reward set of this cycle was not calculated by a Nakamoto block"
                            .into(),
                    ));
                }
                Ok(GetStackerSetCalculationBlockResponse::new(
                    cycle_number,
                    &reward_set_block,
                ))
            });

        let response = match load_result {
            Ok(response) => response,
            Err(error) => {
                return StacksHttpResponse::new_error(
                    &preamble,
                    &HttpBadRequest::new_json(json!({
                        "response": "error",
                        "err_type": error.error_type_string(),
                        "err_msg": error.to_string()})),
                )
                .try_into_contents()
            }
        };

        let preamble = HttpResponsePreamble::ok_json(&preamble);
        let body = HttpResponseContents::try_from_json(&response)?;
        Ok((preamble, body))
    }
}

impl HttpResponse for GetStackerSetCalculationBlockRequestHandler {
    fn try_parse_response(
        &self,
        preamble: &HttpResponsePreamble,
        body: &[u8],
    ) -> Result<HttpResponsePayload, Error> {
        let response: GetStackerSetCalculationBlockResponse = parse_json(preamble, body)?;
        HttpResponsePayload::try_from_json(response)
    }
}

impl StacksHttpRequest {
    /// Make a new request for the block which calculated the reward set of `cycle_num`
    pub fn new_get_stacker_set_calculation_block(
        host: PeerHost,
        cycle_num: u64,
        tip_req: TipRequest,
    ) -> StacksHttpRequest {
        StacksHttpRequest::new_for_peer(
            host,
            "GET".into(),
            format!("/v3/stacker_set_calculation_block/{cycle_num}"),
            HttpRequestContents::new().for_tip(tip_req),
        )
        .expect("FATAL: failed to construct request from infallible data")
    }
}

impl StacksHttpResponse {
    pub fn decode_stacker_set_calculation_block(
        self,
    ) -> Result<GetStackerSetCalculationBlockResponse, NetError> {
        let contents = self.get_http_payload_ok()?;
        let response_json: serde_json::Value = contents.try_into()?;
        let response: GetStackerSetCalculationBlockResponse = serde_json::from_value(response_json)
            .map_err(|_e| Error::DecodeError("Failed to decode JSON".to_string()))?;
        Ok(response)
    }
}
