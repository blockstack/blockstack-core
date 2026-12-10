// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2024 Stacks Open Internet Foundation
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

use regex::{Captures, Regex};
use stacks_common::codec::{StacksMessageCodec, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN};
use stacks_common::types::chainstate::{ConsensusHash, StacksBlockId};
use stacks_common::types::net::PeerHost;

use crate::chainstate::nakamoto::{NakamotoBlock, NakamotoChainState};
use crate::chainstate::stacks::db::StacksChainState;
use crate::chainstate::stacks::Error as ChainError;
use crate::net::api::getblock_v3::NakamotoBlockStream;
use crate::net::http::{
    parse_bytes, Error, HttpChunkGenerator, HttpContentType, HttpNotFound, HttpRequest,
    HttpRequestContents, HttpRequestPreamble, HttpResponse, HttpResponseContents,
    HttpResponsePayload, HttpResponsePreamble, HttpServerError,
};
use crate::net::httpcore::{RPCRequestHandler, StacksHttpRequest, StacksHttpResponse};
use crate::net::{Error as NetError, StacksNodeState};
use crate::util_lib::db::DBConn;

#[derive(Clone, Default)]
pub struct RPCNakamotoTenureRequestHandler {
    /// Block to start streaming from. It and its ancestors will be incrementally streamed until one of
    /// hte following happens:
    /// * we reach the first block in the tenure
    /// * we would exceed `max_tenure_response_bytes()` if we started sending the next block
    pub block_id: Option<StacksBlockId>,
    /// What's the final block ID to stream from?
    /// Passed as `stop=` query parameter
    pub last_block_id: Option<StacksBlockId>,
}

impl RPCNakamotoTenureRequestHandler {
    pub fn new() -> Self {
        Self {
            block_id: None,
            last_block_id: None,
        }
    }
}

/// The most block bytes that one `/v3/tenures` response may carry.
///
/// The response is chunk-encoded, and a client buffers at most `MAX_MESSAGE_LEN` bytes of the
/// encoded body, chunk framing included. A response of up to `MAX_PAYLOAD_LEN` block bytes can
/// exceed that, and such a client can then never read it. So leave room for the framing added
/// when the body is sent in chunks of `chunk_size` bytes.
pub fn max_tenure_response_bytes(chunk_size: u64) -> u64 {
    // Each chunk adds its length in hex and two CRLFs; the body ends with `0\r\n\r\n`.
    let chunk_framing = format!("{chunk_size:x}").len() as u64 + 4;
    let max_encoded_body = u64::from(MAX_MESSAGE_LEN) - 5;
    // `n` bytes are sent in at most `n / chunk_size + 1` chunks, so the encoded body is at most
    // `n + (n / chunk_size + 1) * chunk_framing` bytes.
    let max_bytes =
        max_encoded_body.saturating_sub(chunk_framing) * chunk_size / (chunk_size + chunk_framing);
    max_bytes.min(u64::from(MAX_PAYLOAD_LEN))
}

pub struct NakamotoTenureStream {
    /// stream for the current block
    pub block_stream: NakamotoBlockStream,
    /// connection to the headers DB
    pub headers_conn: DBConn,
    /// total bytess sent so far
    pub total_sent: u64,
    /// stop streaming if we reach this block
    pub last_block_id: Option<StacksBlockId>,
}

impl NakamotoTenureStream {
    pub fn new(
        chainstate: &StacksChainState,
        block_id: StacksBlockId,
        consensus_hash: ConsensusHash,
        parent_block_id: StacksBlockId,
        last_block_id: Option<StacksBlockId>,
    ) -> Result<Self, ChainError> {
        let block_stream =
            NakamotoBlockStream::new(chainstate, block_id, consensus_hash, parent_block_id)?;
        let headers_conn = chainstate.reopen_db_readonly()?;
        Ok(NakamotoTenureStream {
            block_stream,
            headers_conn,
            total_sent: 0,
            last_block_id,
        })
    }

    /// Start streaming the next block (i.e. the parent of the block we last streamed).
    /// Return Ok(true) if we can fit the block into the stream.
    /// Return Ok(false) if not. The caller will need to call this RPC method again with the block
    /// ID of the last block it received.
    /// Return Err(..) on DB error
    pub fn next_block(&mut self) -> Result<bool, ChainError> {
        let parent_header = NakamotoChainState::get_block_header(
            &self.headers_conn,
            &self.block_stream.parent_block_id,
        )?
        .ok_or(ChainError::NoSuchBlockError)?;

        // stop sending if the parent is an epoch2 block
        let Some(parent_nakamoto_header) = parent_header.anchored_header.as_stacks_nakamoto()
        else {
            return Ok(false);
        };

        if let Some(last_block_id) = self.last_block_id.as_ref() {
            if &parent_nakamoto_header.block_id() == last_block_id {
                // asked to stop
                return Ok(false);
            }
        }

        // stop sending if the parent is in a different tenure
        if parent_nakamoto_header.consensus_hash != self.block_stream.consensus_hash {
            return Ok(false);
        }

        let parent_size = self
            .block_stream
            .staging_db_conn
            .conn()
            .get_nakamoto_block_size(&self.block_stream.parent_block_id)?
            .ok_or(ChainError::NoSuchBlockError)?;

        self.total_sent = self
            .total_sent
            .saturating_add(self.block_stream.total_bytes);
        let max_bytes = max_tenure_response_bytes(self.hint_chunk_size() as u64);
        if self.total_sent.saturating_add(parent_size) > max_bytes {
            // out of space to send this
            return Ok(false);
        }

        self.block_stream.reset(
            parent_nakamoto_header.block_id(),
            parent_nakamoto_header.parent_block_id.clone(),
        )?;
        Ok(true)
    }
}

/// Decode the HTTP request
impl HttpRequest for RPCNakamotoTenureRequestHandler {
    fn verb() -> &'static str {
        "GET"
    }

    fn path_regex() -> Regex {
        Regex::new(r#"^/v3/tenures/(?P<block_id>[0-9a-f]{64})$"#).unwrap()
    }

    fn metrics_identifier(&self) -> &str {
        "/v3/tenures/:block_id"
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
                "Invalid Http request: expected 0-length body".to_string(),
            ));
        }

        let block_id_str = captures
            .name("block_id")
            .ok_or_else(|| {
                Error::DecodeError("Failed to match path to block ID group".to_string())
            })?
            .as_str();

        let block_id = StacksBlockId::from_hex(block_id_str).map_err(|_| {
            Error::DecodeError("Invalid path: unparseable consensus hash".to_string())
        })?;

        let req_contents = HttpRequestContents::new().query_string(query);
        let last_block_id = req_contents
            .get_query_arg("stop")
            .map(|last_block_id_hex| StacksBlockId::from_hex(last_block_id_hex))
            .transpose()
            .map_err(|e| {
                Error::DecodeError(format!("Failed to parse stop= query parameter: {e:?}"))
            })?;

        self.last_block_id = last_block_id;
        self.block_id = Some(block_id);

        Ok(req_contents)
    }
}

impl RPCRequestHandler for RPCNakamotoTenureRequestHandler {
    /// Reset internal state
    fn restart(&mut self) {
        self.block_id = None;
        self.last_block_id = None;
    }

    /// Make the response
    fn try_handle_request(
        &mut self,
        preamble: HttpRequestPreamble,
        _contents: HttpRequestContents,
        node: &mut StacksNodeState,
    ) -> Result<(HttpResponsePreamble, HttpResponseContents), NetError> {
        let block_id = self
            .block_id
            .take()
            .ok_or(NetError::SendError("Missing `block_id`".into()))?;

        let stream_res =
            node.with_node_state(|_network, _sortdb, chainstate, _mempool, _rpc_args| {
                let Some(header) =
                    NakamotoChainState::get_block_header_nakamoto(chainstate.db(), &block_id)?
                else {
                    return Err(ChainError::NoSuchBlockError);
                };
                let Some(nakamoto_header) = header.anchored_header.as_stacks_nakamoto() else {
                    return Err(ChainError::NoSuchBlockError);
                };
                NakamotoTenureStream::new(
                    chainstate,
                    block_id.clone(),
                    nakamoto_header.consensus_hash.clone(),
                    nakamoto_header.parent_block_id.clone(),
                    self.last_block_id.clone(),
                )
            });

        // start loading up the block
        let stream = match stream_res {
            Ok(stream) => stream,
            Err(ChainError::NoSuchBlockError) => {
                return StacksHttpResponse::new_error(
                    &preamble,
                    &HttpNotFound::new(format!("No such block {block_id:?}\n")),
                )
                .try_into_contents()
            }
            Err(e) => {
                // nope -- error trying to check
                let msg = format!("Failed to load block {block_id}: {e:?}\n");
                warn!("{msg}");
                return StacksHttpResponse::new_error(&preamble, &HttpServerError::new(msg))
                    .try_into_contents();
            }
        };

        let resp_preamble = HttpResponsePreamble::from_http_request_preamble(
            &preamble,
            200,
            "OK",
            None,
            HttpContentType::Bytes,
        );
        Ok((
            resp_preamble,
            HttpResponseContents::from_stream(Box::new(stream)),
        ))
    }
}

/// Decode the HTTP response
impl HttpResponse for RPCNakamotoTenureRequestHandler {
    /// Decode this response from a byte stream.  This is called by the client to decode this
    /// message
    fn try_parse_response(
        &self,
        preamble: &HttpResponsePreamble,
        body: &[u8],
    ) -> Result<HttpResponsePayload, Error> {
        let bytes = parse_bytes(preamble, body, MAX_PAYLOAD_LEN.into())?;
        Ok(HttpResponsePayload::Bytes(bytes))
    }
}

/// Stream implementation for a Nakamoto block
impl HttpChunkGenerator for NakamotoTenureStream {
    #[cfg(test)]
    fn hint_chunk_size(&self) -> usize {
        // make this hurt
        32
    }

    #[cfg(not(test))]
    fn hint_chunk_size(&self) -> usize {
        4096
    }

    fn generate_next_chunk(&mut self) -> Result<Vec<u8>, String> {
        let next_block_chunk = self.block_stream.generate_next_chunk()?;
        if !next_block_chunk.is_empty() {
            // have block data to send
            return Ok(next_block_chunk);
        }

        // load up next block
        let send_more = self.next_block().map_err(|e| {
            let msg = format!("Failed to load next block in this tenure: {:?}", &e);
            warn!("{}", &msg);
            msg
        })?;

        if !send_more {
            return Ok(vec![]);
        }

        self.block_stream.generate_next_chunk()
    }
}

impl StacksHttpRequest {
    pub fn new_get_nakamoto_tenure(
        host: PeerHost,
        block_id: StacksBlockId,
        last_block_id: Option<StacksBlockId>,
    ) -> StacksHttpRequest {
        let contents = match last_block_id {
            Some(last_block_id) => {
                HttpRequestContents::new().query_arg("stop".into(), last_block_id.to_string())
            }
            None => HttpRequestContents::new(),
        };
        StacksHttpRequest::new_for_peer(
            host,
            "GET".into(),
            format!("/v3/tenures/{block_id}"),
            contents,
        )
        .expect("FATAL: failed to construct request from infallible data")
    }
}

impl StacksHttpResponse {
    /// Decode an HTTP response into a tenure.
    /// The bytes are a concatenation of Nakamoto blocks, with no length prefix.
    /// If it fails, return Self::Error(..)
    pub fn decode_nakamoto_tenure(self) -> Result<Vec<NakamotoBlock>, NetError> {
        let contents = self.get_http_payload_ok()?;

        // contents will be raw bytes
        let tenure_bytes: Vec<u8> = contents.try_into()?;
        let ptr = &mut tenure_bytes.as_slice();

        let mut blocks = vec![];
        while !ptr.is_empty() {
            let block = NakamotoBlock::consensus_deserialize(ptr)?;
            blocks.push(block);
        }

        Ok(blocks)
    }
}
