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

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{Shutdown, SocketAddr};
use std::time::Duration;
use std::{io, time};

use mio::{self, net as mio_net, PollOpt, Ready};
use rand::{self, RngCore};
use stacks_common::util::sleep_ms;

use crate::net::Error as net_error;

/// While `accept()` keeps failing on a server, how often to warn about it again
const ACCEPT_ERROR_WARN_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct NetworkPollState {
    pub new: HashMap<usize, mio_net::TcpStream>,
    pub ready: Vec<usize>,
}

impl NetworkPollState {
    pub fn new() -> NetworkPollState {
        NetworkPollState {
            new: HashMap::new(),
            ready: vec![],
        }
    }
}

// state for a single network server
#[derive(Debug)]
pub struct NetworkServerState {
    server_socket: mio_net::TcpListener,
    server_event: mio::Token,
}

// state for the entire network
#[derive(Debug)]
pub struct NetworkState {
    poll: mio::Poll,
    events: mio::Events,
    event_capacity: usize,
    servers: Vec<NetworkServerState>,
    count: usize,
    event_map: HashMap<usize, usize>, // map socket events to their registered server socket (including server sockets)
    /// readiness sources that aren't sockets, by event ID (see `register_waker()`)
    wakers: HashMap<usize, mio::Registration>,
    /// event IDs reserved with `reserve_event_id()`
    reserved: HashSet<usize>,
    /// server event IDs whose last `accept()` failed with connections possibly still queued,
    /// and when that failure was last logged as a warning (see `poll()`)
    accept_retry: HashMap<usize, time::Instant>,
}

impl NetworkState {
    pub fn new(event_capacity: usize) -> Result<NetworkState, net_error> {
        let poll = mio::Poll::new().map_err(|e| {
            error!("Failed to initialize poller: {:?}", e);
            net_error::BindError
        })?;

        let events = mio::Events::with_capacity(event_capacity);

        Ok(NetworkState {
            poll,
            events,
            event_capacity,
            servers: vec![],
            count: 1,
            event_map: HashMap::new(),
            wakers: HashMap::new(),
            reserved: HashSet::new(),
            accept_retry: HashMap::new(),
        })
    }

    #[cfg_attr(test, mutants::skip)]
    #[cfg(test)]
    pub fn num_events(&self) -> usize {
        self.event_map.len()
    }

    fn bind_address(addr: &SocketAddr) -> Result<mio_net::TcpListener, net_error> {
        if !cfg!(test) && !cfg!(feature = "testing") {
            mio_net::TcpListener::bind(addr).map_err(|e| {
                error!("Failed to bind to {:?}: {:?}", addr, e);
                net_error::BindError
            })
        } else {
            // Tests may bind a port that a previous listener is still releasing, so retry for a
            // while instead of failing at once.  Give up eventually: if something else holds the
            // port for good, the test should fail with this error rather than hang.
            const MAX_BACKOFF_MS: u64 = 5_000;
            const MAX_WAIT: Duration = Duration::from_secs(60);
            let start = time::Instant::now();
            let mut backoff = 1000;
            let mut rng = rand::thread_rng();
            let mut count = 1000;
            loop {
                match mio_net::TcpListener::bind(addr) {
                    Ok(server) => {
                        return Ok(server);
                    }
                    Err(e) => match e.kind() {
                        io::ErrorKind::AddrInUse => {
                            if start.elapsed() >= MAX_WAIT {
                                error!(
                                    "Failed to bind {addr:?}: still in use after {}s",
                                    MAX_WAIT.as_secs()
                                );
                                return Err(net_error::BindError);
                            }
                            warn!("{addr:?} is in use; waiting {backoff} millis to bind it again");
                            sleep_ms(backoff);
                            backoff = (count + (rng.next_u64() % count)).min(MAX_BACKOFF_MS);
                            count = (count + count).min(MAX_BACKOFF_MS);
                            continue;
                        }
                        _ => {
                            debug!("Failed to bind {:?}: {:?}", addr, &e);
                            return Err(net_error::BindError);
                        }
                    },
                }
            }
        }
    }

    /// Bind to the given socket address.
    /// Returns the handle to the poll state and the bound address, used to key network poll events.
    pub fn bind(&mut self, addr: &SocketAddr) -> Result<(usize, SocketAddr), net_error> {
        let server = NetworkState::bind_address(addr)?;
        let next_server_event = self.next_event_id()?;

        self.poll
            .register(
                &server,
                mio::Token(next_server_event),
                Ready::all(),
                PollOpt::edge(),
            )
            .map_err(|e| {
                error!("Failed to register server socket: {:?}", &e);
                net_error::BindError
            })?;

        // N.B. the port for `addr` might be 0, in which case, `local_addr` may not be equal to
        // `addr` since the port will be system-assigned.  Use `local_adddr`.
        let local_addr = server.local_addr().map_err(|e| {
            error!("Failed to get local address for server: {:?}", &e);
            net_error::BindError
        })?;

        let network_server = NetworkServerState {
            server_socket: server,
            server_event: mio::Token(next_server_event),
        };

        assert!(
            !self.event_map.contains_key(&next_server_event),
            "BUG: failed to generate an unused server event ID"
        );

        self.servers.push(network_server);
        self.event_map.insert(next_server_event, 0); // server events always mapped to 0

        Ok((next_server_event, local_addr))
    }

    /// Register a socket for read/write notifications with this poller.
    /// Try to use the given hint_event_id value, but generate a different event ID if it's been
    /// taken.
    /// Return the actual event ID used (it may be different than hint_event_id)
    pub fn register(
        &mut self,
        server_event_id: usize,
        hint_event_id: usize,
        sock: &mio_net::TcpStream,
    ) -> Result<usize, net_error> {
        let hint_event_id = hint_event_id % (self.event_capacity + self.servers.len());
        if let Some(x) = self.event_map.get(&server_event_id) {
            if !self.is_server_event_id(server_event_id) {
                // not a server event
                error!(
                    "Event ID {} is not a server event ID (mapped to {})",
                    &server_event_id, x
                );
                return Err(net_error::RegisterError);
            }
        } else {
            // not a server event
            panic!("Not a server event ID: {}", &server_event_id);
        }

        // if the event ID is in use, then find another one
        let event_id = if self.event_map.contains_key(&hint_event_id) {
            self.next_event_id()?
        } else {
            hint_event_id
        };

        assert!(
            self.event_map.len() <= self.event_capacity + self.servers.len(),
            "BUG: event map exceeded event capacity ({} > {} + {})",
            self.event_map.len(),
            self.event_capacity,
            self.servers.len()
        );

        self.poll
            .register(sock, mio::Token(event_id), Ready::all(), PollOpt::edge())
            .map_err(|e| {
                error!(
                    "Failed to register socket on server {} event ID {} ({}): {:?}",
                    server_event_id, event_id, hint_event_id, &e
                );
                net_error::RegisterError
            })?;

        self.event_map.insert(event_id, server_event_id);

        debug!(
            "Socket registered: {}, hint {}, {:?} on server {} (Events total: {}, max: {})",
            event_id,
            hint_event_id,
            sock,
            server_event_id,
            self.event_map.len(),
            self.event_capacity
        );
        Ok(event_id)
    }

    /// Deregister a socket event
    pub fn deregister(
        &mut self,
        event_id: usize,
        sock: &mio_net::TcpStream,
    ) -> Result<(), net_error> {
        assert!(
            self.event_map.contains_key(&event_id),
            "BUG: no such socket {}",
            event_id
        );
        self.event_map.remove(&event_id);

        if let Err(e) = self.poll.deregister(sock) {
            warn!("Failed to deregister socket {}: {:?}", event_id, &e);
        };

        debug!(
            "Socket deregistered: {}, {:?} (Events total: {}, max: {})",
            event_id,
            sock,
            self.event_map.len(),
            self.event_capacity
        );

        if let Err(e) = sock.shutdown(Shutdown::Both) {
            debug!("Failed to shut down socket {}: {:?}", event_id, &e);
        }

        Ok(())
    }

    /// Register a readiness source that isn't a socket, for something that does its I/O
    /// elsewhere (e.g. on its own thread).  Setting the returned `SetReadiness` to readable wakes
    /// up `poll()`; reset it to empty before checking for work, so the next change wakes it up
    /// again.
    /// Returns the waker's event ID, which also keys its (always empty) state in `poll()`'s
    /// results, and can be passed to `reserve_event_id()`.
    pub fn register_waker(&mut self) -> Result<(usize, mio::SetReadiness), net_error> {
        let event_id = self.next_event_id()?;
        let (registration, set_readiness) = mio::Registration::new2();
        self.poll
            .register(
                &registration,
                mio::Token(event_id),
                Ready::readable(),
                PollOpt::edge(),
            )
            .map_err(|e| {
                error!("Failed to register waker on event ID {event_id}: {e:?}");
                net_error::RegisterError
            })?;

        // wakers are mapped to themselves
        self.event_map.insert(event_id, event_id);
        self.wakers.insert(event_id, registration);
        Ok((event_id, set_readiness))
    }

    /// Reserve an event ID for a connection that isn't a socket registered with this poller,
    /// so it can't be handed out to anything else.  `owner_event_id` is the waker that reports
    /// the connection's readiness.  Release it with `release_event_id()`.
    pub fn reserve_event_id(&mut self, owner_event_id: usize) -> Result<usize, net_error> {
        assert!(
            self.wakers.contains_key(&owner_event_id),
            "BUG: not a waker event ID: {owner_event_id}"
        );
        let event_id = self.next_event_id()?;
        self.event_map.insert(event_id, owner_event_id);
        self.reserved.insert(event_id);
        Ok(event_id)
    }

    /// Release an event ID reserved with `reserve_event_id()`.  Any other event ID is left alone.
    pub fn release_event_id(&mut self, event_id: usize) {
        if self.reserved.remove(&event_id) {
            self.event_map.remove(&event_id);
        }
    }

    /// Is this the event ID of one of our server sockets?
    fn is_server_event_id(&self, event_id: usize) -> bool {
        self.servers
            .iter()
            .any(|server| usize::from(server.server_event) == event_id)
    }

    fn make_next_event_id(&self, cur_count: usize, in_use: &HashSet<usize>) -> Option<usize> {
        let mut ret = cur_count;

        let mut in_use_count = 0;
        let mut event_map_count = 0;

        for _ in 0..(self.event_capacity + self.servers.len()) {
            if self.event_map.contains_key(&ret) || in_use.contains(&ret) {
                ret = (ret + 1) % (self.event_capacity + self.servers.len());

                if in_use.contains(&ret) {
                    in_use_count += 1;
                } else {
                    event_map_count += 1;
                }
            } else {
                return Some(ret);
            }
        }

        debug!(
            "Too many peers (events: {}, in_use: {}, max: {})",
            event_map_count, in_use_count, self.event_capacity
        );
        None
    }

    /// next event ID
    pub fn next_event_id(&mut self) -> Result<usize, net_error> {
        let ret = self
            .make_next_event_id(self.count, &HashSet::new())
            .ok_or(net_error::TooManyPeers)?;
        self.count = (ret + 1) % (self.event_capacity + self.servers.len());
        Ok(ret)
    }

    /// Connect to a remote peer, but don't register it with the poll handle.
    /// The underlying connect(2) is _asynchronous_, so the caller will need to register it with a
    /// poll handle and wait for it to be connected.
    pub fn connect(
        addr: &SocketAddr,
        socket_send_buffer: u32,
        socket_recv_buffer: u32,
    ) -> Result<mio_net::TcpStream, net_error> {
        let stream = mio_net::TcpStream::connect(addr).map_err(|_e| {
            test_debug!("Failed to convert to mio stream: {:?}", &_e);
            net_error::ConnectionError
        })?;

        // set some helpful defaults
        // Disable Nagle algorithm
        stream.set_nodelay(true).map_err(|_e| {
            warn!("Failed to set TCP_NODELAY: {:?}", &_e);
            net_error::ConnectionError
        })?;

        // Make sure keep-alive is on, since at least in p2p messages, we keep sockets around
        // for a while.  Linux default is 7200 seconds, so make sure we keep it here.
        stream
            .set_keepalive(Some(time::Duration::from_millis(7200 * 1000)))
            .map_err(|e| {
                warn!("Failed to set TCP_KEEPALIVE and/or SO_KEEPALIVE: {:?}", &e);
                net_error::ConnectionError
            })?;

        if cfg!(test) {
            if std::env::var("STACKS_TEST_DISABLE_EDGE_TRIGGER_TEST") != Ok("1".to_string()) {
                // edge-trigger torture test
                stream.set_send_buffer_size(32).unwrap();
                stream.set_recv_buffer_size(32).unwrap();
            }
        } else {
            stream
                .set_send_buffer_size(socket_send_buffer as usize)
                .map_err(|e| {
                    warn!(
                        "Failed to set socket write buffer size to {}: {:?}",
                        socket_send_buffer, &e
                    );
                    net_error::ConnectionError
                })?;

            stream
                .set_recv_buffer_size(socket_recv_buffer as usize)
                .map_err(|e| {
                    warn!(
                        "Failed to set socket read buffer size to {}: {:?}",
                        socket_send_buffer, &e
                    );
                    net_error::ConnectionError
                })?;
        }

        test_debug!("New socket connected to {:?}: {:?}", addr, &stream);
        Ok(stream)
    }

    /// Poll all server sockets.
    /// Returns a map between network server handles (returned by bind()) and their new polling state.
    /// Failing to accept a connection does not fail the poll: the server is tried again on the
    /// next call.
    pub fn poll(&mut self, timeout: u64) -> Result<HashMap<usize, NetworkPollState>, net_error> {
        self.events.clear();
        self.poll
            .poll(&mut self.events, Some(Duration::from_millis(timeout)))
            .map_err(|e| {
                error!("Failed to poll: {:?}", &e);
                net_error::PollError
            })?;

        let mut poll_states = HashMap::new();
        for server in self.servers.iter() {
            // pre-populate with server tokens
            let server_event_id = usize::from(server.server_event);
            poll_states.insert(server_event_id, NetworkPollState::new());
        }
        for waker_event_id in self.wakers.keys() {
            poll_states.insert(*waker_event_id, NetworkPollState::new());
        }

        let mut new_events = HashSet::new();

        // Server sockets are edge-triggered, so a server whose last `accept()` failed gets no new
        // event for the connections still queued on it.  Accept on it again now, as if it had an
        // event (unless it has one).  Don't re-arm it or poll with a zero timeout instead: while
        // the error lasts, that would spin this thread.
        let accept_retry = std::mem::take(&mut self.accept_retry);
        let retry_tokens: Vec<_> = accept_retry
            .keys()
            .map(|event_id| mio::Token(*event_id))
            .filter(|token| !self.events.iter().any(|event| event.token() == *token))
            .collect();

        for token in retry_tokens
            .into_iter()
            .chain(self.events.iter().map(|event| event.token()))
        {
            if self.wakers.contains_key(&usize::from(token)) {
                // the waker's owner checks for its own work
                continue;
            }
            let mut is_server_event = false;

            for server in self.servers.iter() {
                // server token?
                if token == server.server_event {
                    // new inbound connection(s)
                    let poll_state =
                        poll_states.get_mut(&usize::from(token)).unwrap_or_else(|| {
                            panic!(
                                "BUG: FATAL: no poll state registered for server {}",
                                usize::from(token)
                            )
                        });

                    loop {
                        let (client_sock, client_addr) = match server.server_socket.accept() {
                            Ok((client_sock, client_addr)) => (client_sock, client_addr),
                            Err(e) => match e.kind() {
                                ErrorKind::WouldBlock => {
                                    break;
                                }
                                // The connection died while it was queued; the ones behind it are
                                // unaffected.
                                ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset => {
                                    debug!("Failed to accept a connection";
                                           "server" => ?server.server_socket, "err" => %e);
                                    continue;
                                }
                                // Anything else (e.g. a resource limit) would likely fail the
                                // next accept too.  Keep what this poll found, and try again on
                                // the next one.  It can last a while, so warn when it starts and
                                // then once per `ACCEPT_ERROR_WARN_INTERVAL`.
                                _ => {
                                    let event_id = usize::from(token);
                                    let now = time::Instant::now();
                                    let last_warned =
                                        accept_retry.get(&event_id).copied().filter(|warned| {
                                            now.saturating_duration_since(*warned)
                                                < ACCEPT_ERROR_WARN_INTERVAL
                                        });
                                    if last_warned.is_some() {
                                        debug!("Still failing to accept connections";
                                               "server" => ?server.server_socket, "err" => %e);
                                    } else {
                                        warn!("Failed to accept connections, will retry";
                                              "server" => ?server.server_socket, "err" => %e);
                                    }
                                    self.accept_retry
                                        .insert(event_id, last_warned.unwrap_or(now));
                                    break;
                                }
                            },
                        };

                        // this does the same thing as next_event_id(), but we can't borrow self
                        // mutably here (so we'll just do the increment-mod directly).
                        let next_event_id = match self.make_next_event_id(self.count, &new_events) {
                            Some(eid) => eid,
                            None => {
                                // no poll slots available. Close the socket and carry on.
                                info!("Too many peers on {:?}, closing {:?} (events: {}, in-flight: {}, capacity: {})", &server.server_socket, &client_sock, self.event_map.len(), new_events.len(), self.event_capacity);
                                let _ = client_sock.shutdown(Shutdown::Both);
                                continue;
                            }
                        };

                        self.count =
                            (next_event_id + 1) % (self.event_capacity + self.servers.len());

                        new_events.insert(next_event_id);

                        debug!(
                            "New socket event: {}, {:?} addr={:?} (Events total: {}, max: {}) on server {:?}",
                            next_event_id,
                            &client_sock,
                            &client_addr,
                            self.event_map.len(),
                            self.event_capacity,
                            &server.server_socket
                        );

                        poll_state.new.insert(next_event_id, client_sock);
                    }

                    is_server_event = true;
                    break;
                }
            }

            if is_server_event {
                continue;
            }

            // event for a client of one of our servers.  which one?
            let event_id = usize::from(token);
            match self.event_map.get(&event_id) {
                Some(server_event_id) => {
                    if let Some(poll_state) = poll_states.get_mut(server_event_id) {
                        test_debug!(
                            "Wakeup socket event {} on server {}",
                            event_id,
                            server_event_id
                        );
                        poll_state.ready.push(event_id);
                    } else {
                        warn!("Unknown server event ID {}", server_event_id);
                    }
                }
                None => {
                    warn!("Surreptitious readiness event {}", event_id);
                }
            }
        }

        Ok(poll_states)
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn test_bind() {
        let mut ns = NetworkState::new(100).unwrap();
        let mut server_events = HashSet::new();
        for _ in 0..10 {
            let addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
            let (event_id, _local_addr) = ns.bind(&addr).unwrap();
            assert!(!server_events.contains(&event_id));
            server_events.insert(event_id);
        }
    }

    #[test]
    fn test_register_deregister() {
        let mut ns = NetworkState::new(100).unwrap();
        let mut server_events = vec![];
        let mut event_ids = HashSet::new();
        let mut ports = vec![];
        for _ in 0..10 {
            let addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
            let (event_id, local_addr) = ns.bind(&addr).unwrap();
            server_events.push(event_id);
            event_ids.insert(event_id);

            ports.push(local_addr.port());
        }

        let mut client_events = vec![];
        for (i, port) in ports.iter().enumerate() {
            let addr = format!("127.0.0.1:{}", &port)
                .parse::<SocketAddr>()
                .unwrap();
            let sock = NetworkState::connect(&addr, 4096, 4096).unwrap();

            let event_id = ns.register(server_events[i], 1, &sock).unwrap();
            assert!(event_id != 0);
            assert!(!event_ids.contains(&event_id));
            ns.deregister(event_id, &sock).unwrap();

            let event_id = ns.register(server_events[i], 101, &sock).unwrap();
            assert!(event_id != 0);
            assert!(!event_ids.contains(&event_id));
            ns.deregister(event_id, &sock).unwrap();

            let event_id = ns
                .register(server_events[i], server_events[i], &sock)
                .unwrap();
            assert!(event_id != 0);
            assert!(!event_ids.contains(&event_id));
            ns.deregister(event_id, &sock).unwrap();

            let event_id = ns.register(server_events[i], 11, &sock).unwrap();
            assert!(!event_ids.contains(&event_id));

            event_ids.insert(event_id);
            client_events.push(event_id);
        }

        test_debug!("=====");
        for (i, port) in ports.iter().enumerate() {
            let addr = format!("127.0.0.1:{}", &port)
                .parse::<SocketAddr>()
                .unwrap();
            let sock = NetworkState::connect(&addr, 4096, 4096).unwrap();

            // can't use non-server events
            assert_eq!(
                Err(net_error::RegisterError),
                ns.register(client_events[i], i + 1, &sock)
            );
        }
    }

    #[test]
    fn test_register_too_many_peers() {
        let mut ns = NetworkState::new(10).unwrap();
        let mut event_ids = HashSet::new();
        let addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
        let (server_event_id, local_addr) = ns.bind(&addr).unwrap();
        let port = local_addr.port();
        for _ in 0..10 {
            let addr = format!("127.0.0.1:{}", &port)
                .parse::<SocketAddr>()
                .unwrap();
            event_ids.insert(server_event_id);

            let sock = NetworkState::connect(&addr, 4096, 4096).unwrap();

            // register 10 client events
            let event_id = ns.register(server_event_id, 11, &sock).unwrap();
            assert!(!event_ids.contains(&event_id));
        }

        // the 11th socket should fail
        let addr = format!("127.0.0.1:{}", port).parse::<SocketAddr>().unwrap();
        let sock = NetworkState::connect(&addr, 4096, 4096).unwrap();
        let res = ns.register(server_event_id, 11, &sock);
        assert_eq!(Err(net_error::TooManyPeers), res);
    }

    #[test]
    fn test_register_deregister_stress() {
        let mut ns = NetworkState::new(20).unwrap();
        let count = 0;
        let mut in_use = HashSet::new();
        let mut events_in = vec![];

        for _ in 0..20 {
            let next_eid = ns.make_next_event_id(count, &in_use).unwrap();
            ns.event_map.insert(next_eid, 0);
            events_in.push(next_eid);
        }

        assert_eq!(ns.event_map.len(), 20);

        for _ in 0..20 {
            assert!(ns.make_next_event_id(count, &in_use).is_none());
        }

        for eid in events_in.iter() {
            ns.event_map.remove(eid);
        }

        events_in.clear();

        for _ in 0..20 {
            let next_eid = ns.make_next_event_id(count, &in_use).unwrap();
            events_in.push(next_eid);
            in_use.insert(next_eid);
        }

        assert!(ns.event_map.is_empty());

        for _ in 0..20 {
            assert!(ns.make_next_event_id(count, &in_use).is_none());
        }
    }

    /// Whether the last `poll()` saw an event for `event_id`
    fn polled_event(ns: &NetworkState, event_id: usize) -> bool {
        ns.events
            .iter()
            .any(|event| usize::from(event.token()) == event_id)
    }

    #[test]
    fn test_waker() {
        let mut ns = NetworkState::new(100).unwrap();
        let (waker_event_id, readiness) = ns.register_waker().unwrap();
        assert_eq!(ns.num_events(), 1);

        // nothing to do: the waker's state is there, but empty
        let poll_states = ns.poll(0).unwrap();
        assert!(!polled_event(&ns, waker_event_id));
        assert!(poll_states.get(&waker_event_id).unwrap().ready.is_empty());

        // it can be woken up from another thread
        let readiness = std::thread::spawn(move || {
            readiness.set_readiness(Ready::readable()).unwrap();
            readiness
        })
        .join()
        .unwrap();
        let poll_states = ns.poll(0).unwrap();
        assert!(polled_event(&ns, waker_event_id));

        // the event wakes up `poll()`, but isn't reported as socket readiness
        let state = poll_states.get(&waker_event_id).unwrap();
        assert!(state.ready.is_empty());
        assert!(state.new.is_empty());

        // once reset, it doesn't fire again until it's woken up again
        readiness.set_readiness(Ready::empty()).unwrap();
        ns.poll(0).unwrap();
        assert!(!polled_event(&ns, waker_event_id));

        readiness.set_readiness(Ready::readable()).unwrap();
        ns.poll(0).unwrap();
        assert!(polled_event(&ns, waker_event_id));
    }

    #[test]
    fn test_reserve_release_event_id() {
        let mut ns = NetworkState::new(100).unwrap();
        let (waker_event_id, _readiness) = ns.register_waker().unwrap();

        let mut reserved = HashSet::new();
        for _ in 0..10 {
            let event_id = ns.reserve_event_id(waker_event_id).unwrap();
            assert_ne!(event_id, waker_event_id);
            assert!(reserved.insert(event_id));
        }
        assert_eq!(ns.num_events(), 11);

        // reserved IDs aren't handed out again
        let next = ns.next_event_id().unwrap();
        assert!(!reserved.contains(&next));
        assert_ne!(next, waker_event_id);

        for event_id in reserved {
            ns.release_event_id(event_id);
        }
        assert_eq!(ns.num_events(), 1);

        // the waker itself can't be released this way
        ns.release_event_id(waker_event_id);
        assert_eq!(ns.num_events(), 1);
    }

    #[test]
    fn test_release_event_id_with_waker_on_event_id_0() {
        // with a capacity of 2, the second waker wraps around to event ID 0
        let mut ns = NetworkState::new(2).unwrap();
        let (waker_1, _readiness_1) = ns.register_waker().unwrap();
        let (waker_0, _readiness_0) = ns.register_waker().unwrap();
        assert_eq!((waker_1, waker_0), (1, 0));

        // neither waker can be released
        ns.release_event_id(waker_1);
        ns.release_event_id(waker_0);
        assert_eq!(ns.num_events(), 2);
        assert!(ns.next_event_id().is_err());
    }

    #[test]
    fn test_register_on_waker_event_id() {
        let mut ns = NetworkState::new(100).unwrap();
        let (server_event_id, server_addr) = ns
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap();
        let (waker_event_id, _readiness) = ns.register_waker().unwrap();
        let reserved_event_id = ns.reserve_event_id(waker_event_id).unwrap();

        // sockets can only be registered on a server
        let sock = mio_net::TcpStream::connect(&server_addr).unwrap();
        assert!(ns.register(waker_event_id, 10, &sock).is_err());
        assert!(ns.register(reserved_event_id, 10, &sock).is_err());
        assert!(ns.register(server_event_id, 10, &sock).is_ok());
    }

    /// `setrlimit()` applies to the whole process, and `cargo test` runs tests on parallel
    /// threads, so lowering `RLIMIT_NOFILE` in a test would make other tests fail to open files.
    /// Instead, the test re-runs this test binary with only itself, in a child process, which
    /// works the same under `cargo nextest`.  Returns true in the child, which runs the test.
    #[cfg(unix)]
    fn in_child_process(test_name: &str) -> bool {
        const CHILD_ENV: &str = "STACKS_TEST_POLL_CHILD_PROCESS";
        if std::env::var_os(CHILD_ENV).is_some() {
            return true;
        }
        let (_crate_name, module) = module_path!().split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                &format!("{module}::{test_name}"),
                "--exact",
                "--test-threads",
                "1",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        // also fails if the test name matched nothing
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{test_name} failed in the child process:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    /// A server with `QUEUED` connections waiting to be accepted, one registered connection with
    /// data to read, and an open file limit that leaves no descriptor for `accept()`.
    #[cfg(unix)]
    struct AcceptBacklog {
        ns: NetworkState,
        server_event_id: usize,
        ready_event_id: usize,
        nofile_limits: (u64, u64),
        _sockets: (mio_net::TcpStream, Vec<std::net::TcpStream>),
    }

    #[cfg(unix)]
    impl AcceptBacklog {
        const QUEUED: usize = 3;

        fn new() -> Self {
            use std::io::Write;
            use std::os::fd::AsRawFd;

            let mut ns = NetworkState::new(100).unwrap();
            let (server_event_id, server_addr) = ns
                .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .unwrap();

            let mut client = std::net::TcpStream::connect(server_addr).unwrap();
            let (event_id, sock) = (0..50)
                .find_map(|_| {
                    let mut poll_states = ns.poll(100).unwrap();
                    let state = poll_states.remove(&server_event_id).unwrap();
                    state.new.into_iter().next()
                })
                .expect("server never accepted the connection");
            let ready_event_id = ns.register(server_event_id, event_id, &sock).unwrap();
            // take the registration's own readiness events
            ns.poll(100).unwrap();

            let mut clients: Vec<_> = (0..Self::QUEUED)
                .map(|_| std::net::TcpStream::connect(server_addr).unwrap())
                .collect();
            client.write_all(b"hello").unwrap();
            clients.push(client);

            // the lowest free descriptor is the next one `accept()` would get
            let nofile_limits = rlimit::getrlimit(rlimit::Resource::NOFILE).unwrap();
            let next_fd = std::fs::File::open("/dev/null").unwrap().as_raw_fd();
            rlimit::setrlimit(
                rlimit::Resource::NOFILE,
                u64::try_from(next_fd).unwrap(),
                nofile_limits.1,
            )
            .unwrap();

            AcceptBacklog {
                ns,
                server_event_id,
                ready_event_id,
                nofile_limits,
                _sockets: (sock, clients),
            }
        }

        fn restore_nofile_limit(&self) {
            let (soft, hard) = self.nofile_limits;
            rlimit::setrlimit(rlimit::Resource::NOFILE, soft, hard).unwrap();
        }
    }

    #[test]
    #[cfg(unix)]
    fn test_accept_error_keeps_poll_state() {
        if !in_child_process("test_accept_error_keeps_poll_state") {
            return;
        }
        let mut backlog = AcceptBacklog::new();
        let res = backlog.ns.poll(1000);
        backlog.restore_nofile_limit();

        // the failed accept doesn't fail the poll, and the other socket is still reported
        let poll_states = res.unwrap();
        let state = poll_states.get(&backlog.server_event_id).unwrap();
        assert!(state.new.is_empty());
        assert_eq!(state.ready, vec![backlog.ready_event_id]);
    }

    #[test]
    #[cfg(unix)]
    fn test_accept_error_retried_without_event() {
        if !in_child_process("test_accept_error_retried_without_event") {
            return;
        }
        let mut backlog = AcceptBacklog::new();
        let _ = backlog.ns.poll(1000);
        backlog.restore_nofile_limit();

        // no new connection arrives, so the server gets no new event, but the queued connections
        // are accepted anyway.  Linux leaves the connection whose `accept()` failed queued, but
        // macOS drops it, so expect at least the ones behind it.
        let poll_states = backlog.ns.poll(100).unwrap();
        let state = poll_states.get(&backlog.server_event_id).unwrap();
        assert!(state.new.len() >= AcceptBacklog::QUEUED - 1);
    }

    #[test]
    #[cfg(unix)]
    fn test_accept_error_warns_again_after_interval() {
        if !in_child_process("test_accept_error_warns_again_after_interval") {
            return;
        }
        // each poll fails one accept, which macOS drops, so make no more than `QUEUED` of them
        let mut backlog = AcceptBacklog::new();
        let start = time::Instant::now();
        let first = backlog.ns.poll(1000);
        let first_warned = backlog
            .ns
            .accept_retry
            .get(&backlog.server_event_id)
            .copied();

        // as if the last warning were an interval ago
        let backdated = start.checked_sub(ACCEPT_ERROR_WARN_INTERVAL).unwrap();
        backlog
            .ns
            .accept_retry
            .insert(backlog.server_event_id, backdated);
        let second = backlog.ns.poll(10);
        let second_warned = backlog
            .ns
            .accept_retry
            .get(&backlog.server_event_id)
            .copied();

        let third = backlog.ns.poll(10);
        let third_warned = backlog
            .ns
            .accept_retry
            .get(&backlog.server_event_id)
            .copied();
        backlog.restore_nofile_limit();

        assert!(first.is_ok() && second.is_ok() && third.is_ok());
        // warns when the failure starts, again once the interval has passed, and not in between
        assert!(first_warned.unwrap() >= start);
        assert!(second_warned.unwrap() >= start);
        assert_eq!(third_warned, second_warned);
    }

    #[test]
    #[cfg(unix)]
    fn test_accept_error_retry_does_not_spin() {
        if !in_child_process("test_accept_error_retry_does_not_spin") {
            return;
        }
        let mut backlog = AcceptBacklog::new();
        let first = backlog.ns.poll(1000);
        let start = time::Instant::now();
        let second = backlog.ns.poll(500);
        let elapsed = start.elapsed();
        backlog.restore_nofile_limit();

        // while accepting still fails, retrying doesn't make `poll()` return early
        assert!(first.is_ok() && second.is_ok());
        assert!(
            elapsed >= Duration::from_millis(400),
            "poll(500) returned after {elapsed:?}"
        );
    }
}
