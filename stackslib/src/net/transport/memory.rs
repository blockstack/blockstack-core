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

//! An in-memory transport for tests.
//!
//! Peers that share a [`MemoryNetwork`] connect to each other through in-memory pipes instead of
//! TCP sockets.  "Ports" are just labels in the `MemoryNetwork`, so tests don't need free ports or
//! file descriptors, connections are established immediately, and a test can break the links
//! between peers on purpose (see [`MemoryNetwork::set_link`] and [`MemoryNetwork::disconnect`]).
//!
//! Every peer is reachable at any IP address, as long as the port matches what it bound.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::{cmp, fmt};

use mio::Ready;

use crate::net::poll::{NetworkPollState, NetworkState};
use crate::net::transport::{LentStream, PeerTransport, TransportEvents};
use crate::net::Error as net_error;

/// The first port handed out to a peer that binds port 0.
const FIRST_LISTEN_PORT: u16 = 10_000;
/// The first port used for the dialing side of a connection.  Dialing ports never match a port
/// that a peer listens on, so a connection never looks like it comes from a listening peer.
const FIRST_EPHEMERAL_PORT: u16 = 50_000;

/// The state of the link between two peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// Bytes get through.  The default.
    Up,
    /// New connections are refused, and bytes written to existing connections are silently
    /// dropped, as if the network between the two peers went away.
    Down,
}

/// A set of peers that can reach each other in memory.  Clones share the same network.
#[derive(Clone, Default)]
pub struct MemoryNetwork {
    inner: Arc<Mutex<NetworkInner>>,
}

impl fmt::Debug for MemoryNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("MemoryNetwork")
            .field("listeners", &inner.listeners.keys().collect::<Vec<_>>())
            .field("down_links", &inner.down_links)
            .finish()
    }
}

#[derive(Default)]
struct NetworkInner {
    /// Bound peers, by port
    listeners: HashMap<u16, Arc<Endpoint>>,
    /// The pairs of ports (lowest first) whose link is `Link::Down`
    down_links: HashSet<(u16, u16)>,
    /// Every connection made so far, so `disconnect()` can find them
    pipes: Vec<Weak<Mutex<Pipe>>>,
    next_listen_port: u16,
    next_ephemeral_port: u16,
}

impl NetworkInner {
    /// Pick the port for the dialing side of a new connection, skipping the ports that peers
    /// listen on.  Returns `None` if there is none left.
    fn next_ephemeral_port(&mut self) -> Option<u16> {
        let mut candidate = cmp::max(self.next_ephemeral_port, FIRST_EPHEMERAL_PORT);
        for _ in FIRST_EPHEMERAL_PORT..=u16::MAX {
            let next = candidate.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
            if !self.listeners.contains_key(&candidate) {
                self.next_ephemeral_port = next;
                return Some(candidate);
            }
            candidate = next;
        }
        None
    }
}

impl MemoryNetwork {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, NetworkInner> {
        self.inner
            .lock()
            .expect("BUG: memory network lock poisoned")
    }

    fn link_key(a: u16, b: u16) -> (u16, u16) {
        (cmp::min(a, b), cmp::max(a, b))
    }

    /// Set the link between the peers bound to ports `a` and `b`, in both directions.
    pub fn set_link(&self, a: u16, b: u16, link: Link) {
        let mut inner = self.lock();
        let key = Self::link_key(a, b);
        match link {
            Link::Up => inner.down_links.remove(&key),
            Link::Down => inner.down_links.insert(key),
        };
    }

    /// The link between the peers bound to ports `a` and `b`.
    pub fn link(&self, a: u16, b: u16) -> Link {
        if self.lock().down_links.contains(&Self::link_key(a, b)) {
            Link::Down
        } else {
            Link::Up
        }
    }

    /// Close every open connection between the peers bound to ports `a` and `b`, as if each had
    /// been reset.  Both sides see the stream end.  Returns how many connections were closed.
    pub fn disconnect(&self, a: u16, b: u16) -> usize {
        let pipes: Vec<_> = {
            let mut inner = self.lock();
            inner.pipes.retain(|pipe| pipe.strong_count() > 0);
            inner.pipes.iter().filter_map(Weak::upgrade).collect()
        };
        let key = Self::link_key(a, b);
        let mut closed = 0;
        for pipe in pipes {
            let to_notify = {
                let mut guard = pipe.lock().expect("BUG: pipe lock poisoned");
                let pipe = &mut *guard;
                if Self::link_key(pipe.dialer.node, pipe.listener.node) != key
                    || (pipe.dialer.closed && pipe.listener.closed)
                {
                    continue;
                }
                closed += 1;
                [&mut pipe.dialer, &mut pipe.listener]
                    .into_iter()
                    .filter_map(|end| {
                        end.closed = true;
                        end.owner.take()
                    })
                    .collect::<Vec<_>>()
            };
            for (endpoint, id) in to_notify {
                Endpoint::notify(&endpoint, id);
            }
        }
        closed
    }

    fn bind(&self, port: u16, endpoint: &Arc<Endpoint>) -> Result<u16, net_error> {
        let mut inner = self.lock();
        let port = if port != 0 {
            port
        } else {
            let mut candidate = cmp::max(inner.next_listen_port, FIRST_LISTEN_PORT);
            while inner.listeners.contains_key(&candidate) {
                candidate = candidate.checked_add(1).ok_or(net_error::BindError)?;
            }
            inner.next_listen_port = candidate.saturating_add(1);
            candidate
        };
        if inner.listeners.contains_key(&port) {
            warn!("In-memory port {port} is already bound");
            return Err(net_error::BindError);
        }
        inner.listeners.insert(port, endpoint.clone());
        Ok(port)
    }

    fn unbind(&self, port: u16) {
        self.lock().listeners.remove(&port);
    }

    /// Open a connection from the peer bound to `from_port` to the one bound to `to_port`.
    /// Returns the pipe, or `None` if the connection is refused.
    fn connect(
        &self,
        from_port: u16,
        to_port: u16,
        dialer: (Weak<Endpoint>, usize),
    ) -> Option<Arc<Mutex<Pipe>>> {
        let (listener, remote_addr, pipe) = {
            let mut inner = self.lock();
            let listener = inner.listeners.get(&to_port)?.clone();
            if inner
                .down_links
                .contains(&Self::link_key(from_port, to_port))
            {
                return None;
            }

            let ephemeral_port = inner.next_ephemeral_port()?;
            let remote_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ephemeral_port);

            let pipe = Arc::new(Mutex::new(Pipe {
                dialer: PipeEnd::new(from_port, Some(dialer)),
                listener: PipeEnd::new(to_port, None),
            }));
            inner.pipes.push(Arc::downgrade(&pipe));
            (listener, remote_addr, pipe)
        };

        listener.push_incoming(Incoming {
            pipe: pipe.clone(),
            remote_addr,
        });
        Some(pipe)
    }
}

/// Which end of a pipe a stream holds
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The end of the peer that opened the connection
    Dialer,
    /// The end of the peer that accepted it
    Listener,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Dialer => Self::Listener,
            Self::Listener => Self::Dialer,
        }
    }
}

/// One side of a connection.
struct PipeEnd {
    /// Bytes written by the other side, not read yet
    inbox: VecDeque<u8>,
    /// Whether this side closed the connection
    closed: bool,
    /// The port of the peer this side belongs to
    node: u16,
    /// Who to wake up when this side has something to do: its transport and connection ID.
    /// `None` until an inbound connection is accepted, and after this side is closed.
    owner: Option<(Weak<Endpoint>, usize)>,
}

impl PipeEnd {
    fn new(node: u16, owner: Option<(Weak<Endpoint>, usize)>) -> Self {
        Self {
            inbox: VecDeque::new(),
            closed: false,
            node,
            owner,
        }
    }
}

struct Pipe {
    dialer: PipeEnd,
    listener: PipeEnd,
}

impl Pipe {
    fn end(&self, side: Side) -> &PipeEnd {
        match side {
            Side::Dialer => &self.dialer,
            Side::Listener => &self.listener,
        }
    }

    fn end_mut(&mut self, side: Side) -> &mut PipeEnd {
        match side {
            Side::Dialer => &mut self.dialer,
            Side::Listener => &mut self.listener,
        }
    }
}

/// An inbound connection waiting to be accepted
struct Incoming {
    pipe: Arc<Mutex<Pipe>>,
    remote_addr: SocketAddr,
}

/// The part of a transport that other peers reach: where they leave new connections and
/// readiness, and how they wake up its poller.
#[derive(Default)]
struct Endpoint {
    state: Mutex<EndpointState>,
}

#[derive(Default)]
struct EndpointState {
    readiness: Option<mio::SetReadiness>,
    incoming: Vec<Incoming>,
    ready: HashSet<usize>,
}

impl Drop for Endpoint {
    /// Refuse the connections that were never accepted, so their dialers see them close.
    fn drop(&mut self) {
        let incoming = match self.state.get_mut() {
            Ok(state) => std::mem::take(&mut state.incoming),
            Err(_) => return,
        };
        for Incoming { pipe, .. } in incoming {
            let dialer = {
                let mut pipe = pipe.lock().expect("BUG: pipe lock poisoned");
                pipe.listener.closed = true;
                pipe.dialer.owner.clone()
            };
            if let Some((endpoint, id)) = dialer {
                Endpoint::notify(&endpoint, id);
            }
        }
    }
}

impl Endpoint {
    fn lock(&self) -> MutexGuard<'_, EndpointState> {
        self.state.lock().expect("BUG: endpoint lock poisoned")
    }

    fn wake(state: &EndpointState) {
        if let Some(readiness) = state.readiness.as_ref() {
            if let Err(e) = readiness.set_readiness(Ready::readable()) {
                warn!("Failed to wake up in-memory transport: {e:?}");
            }
        }
    }

    fn push_incoming(&self, incoming: Incoming) {
        let mut state = self.lock();
        state.incoming.push(incoming);
        Self::wake(&state);
    }

    fn notify(endpoint: &Weak<Endpoint>, id: usize) {
        let Some(endpoint) = endpoint.upgrade() else {
            return;
        };
        let mut state = endpoint.lock();
        state.ready.insert(id);
        Self::wake(&state);
    }
}

/// A connection's stream, as handed to the p2p network.
pub struct MemoryStream {
    net: MemoryNetwork,
    /// `None` if the connection was refused
    pipe: Option<Arc<Mutex<Pipe>>>,
    /// Which end of the pipe is ours
    side: Side,
}

impl fmt::Debug for MemoryStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStream")
            .field("side", &self.side)
            .field("refused", &self.pipe.is_none())
            .finish()
    }
}

impl MemoryStream {
    fn pipe(&self) -> io::Result<MutexGuard<'_, Pipe>> {
        let pipe = self
            .pipe
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionRefused))?;
        Ok(pipe.lock().expect("BUG: pipe lock poisoned"))
    }
}

impl Read for MemoryStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let side = self.side;
        let mut pipe = self.pipe()?;
        let remote_closed = pipe.end(side.other()).closed;
        let inbox = &mut pipe.end_mut(side).inbox;
        if inbox.is_empty() {
            if remote_closed || buf.is_empty() {
                return Ok(0);
            }
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = cmp::min(buf.len(), inbox.len());
        for (dest, byte) in buf.iter_mut().zip(inbox.drain(..n)) {
            *dest = byte;
        }
        Ok(n)
    }
}

impl Write for MemoryStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let side = self.side;
        let (local_owner, remote_owner) = {
            let (local_node, remote_node) = {
                let pipe = self.pipe()?;
                (pipe.end(side).node, pipe.end(side.other()).node)
            };
            let link = self.net.link(local_node, remote_node);

            let mut pipe = self.pipe()?;
            if pipe.end(side.other()).closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            // Like a TCP socket whose send buffer drained, the writer becomes ready again.
            // Otherwise it would sit in `poll()` until the timeout before writing more.
            let local_owner = pipe.end(side).owner.clone();
            if link == Link::Down {
                // lost in the network
                (local_owner, None)
            } else {
                let remote = pipe.end_mut(side.other());
                remote.inbox.extend(buf);
                (local_owner, remote.owner.clone())
            }
        };
        for (endpoint, id) in local_owner.into_iter().chain(remote_owner) {
            Endpoint::notify(&endpoint, id);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for MemoryStream {
    fn drop(&mut self) {
        let Ok(mut pipe) = self.pipe() else {
            return;
        };
        let side = self.side;
        let local = pipe.end_mut(side);
        local.closed = true;
        local.owner = None;
        let remote_owner = pipe.end(side.other()).owner.clone();
        drop(pipe);
        if let Some((endpoint, id)) = remote_owner {
            Endpoint::notify(&endpoint, id);
        }
    }
}

/// A [`PeerTransport`] whose connections live in a [`MemoryNetwork`].
pub struct MemoryTransport {
    net: MemoryNetwork,
    endpoint: Arc<Endpoint>,
    /// The waker registered with the poller, once bound
    waker_event_id: Option<usize>,
    /// The port we bound in `net`
    port: Option<u16>,
    /// Open connections' streams, by connection ID.  Missing while lent out.
    streams: HashMap<usize, Box<MemoryStream>>,
    /// Connections whose stream is lent out, and whether `close()` was called on them since.
    lent: HashMap<usize, bool>,
    /// Connections closed while their stream was lent out, whose IDs to release on the next
    /// `process_poll()`.
    closing: Vec<usize>,
    /// Open connections' remote addresses, by connection ID
    addrs: HashMap<usize, SocketAddr>,
}

impl fmt::Debug for MemoryTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryTransport")
            .field("port", &self.port)
            .field("connections", &self.addrs.len())
            .finish()
    }
}

impl MemoryTransport {
    pub fn new(net: MemoryNetwork) -> Self {
        Self {
            net,
            endpoint: Arc::new(Endpoint::default()),
            waker_event_id: None,
            port: None,
            streams: HashMap::new(),
            lent: HashMap::new(),
            closing: vec![],
            addrs: HashMap::new(),
        }
    }

    /// Reserve a connection ID, and remember the connection.
    fn add_connection(
        &mut self,
        poller: &mut NetworkState,
        waker_event_id: usize,
        remote_addr: SocketAddr,
        stream: MemoryStream,
    ) -> Result<usize, net_error> {
        let id = poller.reserve_event_id(waker_event_id)?;
        self.streams.insert(id, Box::new(stream));
        self.addrs.insert(id, remote_addr);
        Ok(id)
    }
}

impl Drop for MemoryTransport {
    fn drop(&mut self) {
        if let Some(port) = self.port {
            self.net.unbind(port);
        }
    }
}

impl PeerTransport for MemoryTransport {
    fn bind(
        &mut self,
        poller: &mut NetworkState,
        addr: &SocketAddr,
    ) -> Result<SocketAddr, net_error> {
        let port = self.net.bind(addr.port(), &self.endpoint)?;
        let (waker_event_id, readiness) = match poller.register_waker() {
            Ok(waker) => waker,
            Err(e) => {
                self.net.unbind(port);
                return Err(e);
            }
        };
        self.endpoint.lock().readiness = Some(readiness);
        self.waker_event_id = Some(waker_event_id);
        self.port = Some(port);
        Ok(SocketAddr::new(addr.ip(), port))
    }

    fn connect(
        &mut self,
        poller: &mut NetworkState,
        addr: &SocketAddr,
    ) -> Result<usize, net_error> {
        let (Some(waker_event_id), Some(port)) = (self.waker_event_id, self.port) else {
            return Err(net_error::NotConnected);
        };
        let id = poller.reserve_event_id(waker_event_id)?;
        // only the port matters: every peer is reachable at any IP address
        let pipe = self
            .net
            .connect(port, addr.port(), (Arc::downgrade(&self.endpoint), id));
        // A refused connection is not an error here.  Like a non-blocking TCP connect, it is
        // reported ready, and the refusal shows up as an I/O error (`ConnectionRefused`) on its
        // stream, as `PeerTransport::connect` documents.  So the p2p network handles it the same
        // way as a TCP connection that fails.
        if pipe.is_none() {
            debug!("In-memory connection from port {port} to {addr} refused");
        }
        let stream = MemoryStream {
            net: self.net.clone(),
            pipe,
            side: Side::Dialer,
        };
        self.streams.insert(id, Box::new(stream));
        self.addrs.insert(id, *addr);

        // the connection is established (or refused) right away
        Endpoint::notify(&Arc::downgrade(&self.endpoint), id);
        Ok(id)
    }

    fn process_poll(
        &mut self,
        poller: &mut NetworkState,
        poll_states: &mut HashMap<usize, NetworkPollState>,
    ) -> TransportEvents {
        let waker_event_id = self
            .waker_event_id
            .expect("BUG: polled the p2p transport before binding it");
        poll_states.remove(&waker_event_id);

        // finish closing the connections that were closed while their stream was lent out
        for id in self.closing.drain(..) {
            poller.release_event_id(id);
        }

        let (incoming, ready) = {
            let mut state = self.endpoint.lock();
            // reset before taking the work, so anything that arrives later wakes us up again
            if let Some(readiness) = state.readiness.as_ref() {
                let _ = readiness.set_readiness(Ready::empty());
            }
            (
                std::mem::take(&mut state.incoming),
                std::mem::take(&mut state.ready),
            )
        };

        let mut events = TransportEvents::default();
        for Incoming { pipe, remote_addr } in incoming {
            let stream = MemoryStream {
                net: self.net.clone(),
                pipe: Some(pipe.clone()),
                side: Side::Listener,
            };
            let id = match self.add_connection(poller, waker_event_id, remote_addr, stream) {
                Ok(id) => id,
                Err(e) => {
                    // dropping the stream closes the connection
                    warn!("Failed to accept in-memory connection from {remote_addr}: {e:?}");
                    continue;
                }
            };
            let mut pipe = pipe.lock().expect("BUG: pipe lock poisoned");
            pipe.listener.owner = Some((Arc::downgrade(&self.endpoint), id));
            // Until now, nobody was notified when the dialer wrote to or closed the connection,
            // since it had no owner on our side.  So report it ready if either happened: it has
            // bytes to read, or a read returns end-of-stream (`Ok(0)`), which is how the p2p
            // network learns that the connection is gone and cleans it up.
            if !pipe.listener.inbox.is_empty() || pipe.dialer.closed {
                events.ready.push(id);
            }
            events.accepted.push(id);
        }

        for id in ready {
            if self.addrs.contains_key(&id) && !events.ready.contains(&id) {
                events.ready.push(id);
            }
        }
        events
    }

    fn peer_addr(&self, id: usize) -> Result<SocketAddr, net_error> {
        self.addrs
            .get(&id)
            .copied()
            .ok_or_else(|| net_error::PeerNotConnected(format!("No connection for event {id}")))
    }

    fn take_stream(&mut self, id: usize) -> Option<LentStream> {
        let stream = self.streams.remove(&id)?;
        self.lent.insert(id, false);
        Some(LentStream::new(id, stream))
    }

    fn restore_stream(&mut self, stream: LentStream) {
        let (id, stream) = stream.into_parts();
        let closed = self
            .lent
            .remove(&id)
            .expect("BUG: restored a stream that the in-memory transport did not lend out");
        let stream = stream
            .into_any()
            .downcast::<MemoryStream>()
            .expect("BUG: restored a stream that the in-memory transport did not create");
        if closed {
            // dropping the stream closes our end of the pipe
            drop(stream);
            self.closing.push(id);
        } else {
            self.streams.insert(id, stream);
        }
    }

    fn close(&mut self, poller: &mut NetworkState, id: usize) {
        if self.addrs.remove(&id).is_none() {
            return;
        }
        if let Some(closed) = self.lent.get_mut(&id) {
            *closed = true;
        } else {
            // dropping the stream closes our end of the pipe
            self.streams.remove(&id);
            poller.release_event_id(id);
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn bound_transport(net: &MemoryNetwork, port: u16) -> (NetworkState, MemoryTransport) {
        let mut poller = NetworkState::new(10).unwrap();
        let mut transport = MemoryTransport::new(net.clone());
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        transport.bind(&mut poller, &addr).unwrap();
        (poller, transport)
    }

    fn poll(poller: &mut NetworkState, transport: &mut MemoryTransport) -> TransportEvents {
        let mut poll_states = poller.poll(0).unwrap();
        transport.process_poll(poller, &mut poll_states)
    }

    #[test]
    fn test_connect_accept_send_close() {
        let net = MemoryNetwork::new();
        let (mut poller_a, mut a) = bound_transport(&net, 1000);
        let (mut poller_b, mut b) = bound_transport(&net, 0);
        let port_b = b.port.unwrap();
        assert!(port_b >= FIRST_LISTEN_PORT);

        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
        let outbound = a.connect(&mut poller_a, &addr_b).unwrap();
        assert_eq!(a.peer_addr(outbound).unwrap(), addr_b);
        assert_eq!(poll(&mut poller_a, &mut a).ready, vec![outbound]);

        let events = poll(&mut poller_b, &mut b);
        assert_eq!(events.accepted.len(), 1);
        let inbound = events.accepted[0];
        assert!(b.peer_addr(inbound).unwrap().port() >= FIRST_EPHEMERAL_PORT);

        // nothing to read yet
        let mut buf = [0u8; 16];
        let mut receiver = b.take_stream(inbound).unwrap();
        assert_eq!(
            receiver.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // bytes get through right away, and wake up the receiver
        let mut sender = a.take_stream(outbound).unwrap();
        sender.write_all(b"hello").unwrap();
        assert_eq!(receiver.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        b.restore_stream(receiver);
        a.restore_stream(sender);
        assert_eq!(poll(&mut poller_b, &mut b).ready, vec![inbound]);

        // closing one side ends the other side's stream
        a.close(&mut poller_a, outbound);
        assert!(a.peer_addr(outbound).is_err());
        assert_eq!(poll(&mut poller_b, &mut b).ready, vec![inbound]);
        let mut receiver = b.take_stream(inbound).unwrap();
        assert_eq!(receiver.read(&mut buf).unwrap(), 0);
        assert_eq!(
            receiver.write(b"bye").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn test_connect_refused() {
        let net = MemoryNetwork::new();
        let (mut poller_a, mut a) = bound_transport(&net, 1000);
        let (_poller_b, _b) = bound_transport(&net, 2000);

        // nobody listens on this port
        let nowhere = "127.0.0.1:3000".parse().unwrap();
        let id = a.connect(&mut poller_a, &nowhere).unwrap();
        assert_eq!(poll(&mut poller_a, &mut a).ready, vec![id]);
        let mut stream = a.take_stream(id).unwrap();
        assert_eq!(
            stream.write(b"hi").unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );

        // the link is down
        net.set_link(1000, 2000, Link::Down);
        let id = a
            .connect(&mut poller_a, &"127.0.0.1:2000".parse().unwrap())
            .unwrap();
        let mut stream = a.take_stream(id).unwrap();
        assert_eq!(
            stream.write(b"hi").unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
    }

    #[test]
    fn test_link_down_and_disconnect() {
        let net = MemoryNetwork::new();
        let (mut poller_a, mut a) = bound_transport(&net, 1000);
        let (mut poller_b, mut b) = bound_transport(&net, 2000);

        let outbound = a
            .connect(&mut poller_a, &"127.0.0.1:2000".parse().unwrap())
            .unwrap();
        let inbound = poll(&mut poller_b, &mut b).accepted[0];
        let mut sender = a.take_stream(outbound).unwrap();
        let mut receiver = b.take_stream(inbound).unwrap();
        let mut buf = [0u8; 16];

        // bytes written while the link is down are lost
        net.set_link(2000, 1000, Link::Down);
        assert_eq!(net.link(1000, 2000), Link::Down);
        sender.write_all(b"lost").unwrap();
        net.set_link(1000, 2000, Link::Up);
        sender.write_all(b"found").unwrap();
        assert_eq!(receiver.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"found");

        // a reset closes both sides
        assert_eq!(net.disconnect(2000, 1000), 1);
        assert_eq!(net.disconnect(2000, 1000), 0);
        assert_eq!(receiver.read(&mut buf).unwrap(), 0);
        assert_eq!(sender.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn test_close_while_lent() {
        let net = MemoryNetwork::new();
        let (mut poller_a, mut a) = bound_transport(&net, 1000);
        let (mut poller_b, mut b) = bound_transport(&net, 2000);
        let outbound = a
            .connect(&mut poller_a, &"127.0.0.1:2000".parse().unwrap())
            .unwrap();
        let inbound = poll(&mut poller_b, &mut b).accepted[0];
        assert_eq!(poller_a.num_events(), 2);

        // closing a connection whose stream is lent out doesn't close it yet
        let sender = a.take_stream(outbound).unwrap();
        assert_eq!(sender.id(), outbound);
        a.close(&mut poller_a, outbound);
        assert!(a.peer_addr(outbound).is_err());
        assert_eq!(poller_a.num_events(), 2);
        let mut receiver = b.take_stream(inbound).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            receiver.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // once the stream is handed back, the connection is gone, and its ID is released by the
        // next poll
        a.restore_stream(sender);
        assert!(a.take_stream(outbound).is_none());
        assert_eq!(receiver.read(&mut buf).unwrap(), 0);
        poll(&mut poller_a, &mut a);
        assert_eq!(poller_a.num_events(), 1);
    }

    #[test]
    fn test_dialing_ports_skip_listening_ports() {
        let net = MemoryNetwork::new();
        let (mut poller_a, mut a) = bound_transport(&net, 1000);
        let (mut poller_b, mut b) = bound_transport(&net, FIRST_EPHEMERAL_PORT);
        let (_poller_c, _c) = bound_transport(&net, FIRST_EPHEMERAL_PORT + 1);

        // the connection doesn't look like it comes from b itself, or from c
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), FIRST_EPHEMERAL_PORT);
        a.connect(&mut poller_a, &addr_b).unwrap();
        let inbound = poll(&mut poller_b, &mut b).accepted[0];
        assert_eq!(
            b.peer_addr(inbound).unwrap().port(),
            FIRST_EPHEMERAL_PORT + 2
        );
    }

    #[test]
    fn test_listener_dropped_before_accept() {
        let net = MemoryNetwork::new();
        let (mut poller_a, mut a) = bound_transport(&net, 1000);
        let (poller_b, b) = bound_transport(&net, 2000);
        let outbound = a
            .connect(&mut poller_a, &"127.0.0.1:2000".parse().unwrap())
            .unwrap();
        assert_eq!(poll(&mut poller_a, &mut a).ready, vec![outbound]);

        // b goes away without accepting the connection, so a sees it close
        drop(b);
        drop(poller_b);
        assert_eq!(poll(&mut poller_a, &mut a).ready, vec![outbound]);
        let mut stream = a.take_stream(outbound).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
        assert_eq!(
            stream.write(b"hi").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        a.restore_stream(stream);
    }

    #[test]
    fn test_dialer_closes_before_accept() {
        let net = MemoryNetwork::new();
        let (mut poller_a, mut a) = bound_transport(&net, 1000);
        let (mut poller_b, mut b) = bound_transport(&net, 2000);
        let outbound = a
            .connect(&mut poller_a, &"127.0.0.1:2000".parse().unwrap())
            .unwrap();
        a.close(&mut poller_a, outbound);

        // b accepts the connection with nothing to read, but reports it ready, so the p2p
        // network reads the end of the stream and cleans it up
        let events = poll(&mut poller_b, &mut b);
        let inbound = events.accepted[0];
        assert_eq!(events.ready, vec![inbound]);
        let mut stream = b.take_stream(inbound).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
        b.restore_stream(stream);
    }
}
