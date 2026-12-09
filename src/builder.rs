use std::time::Duration;

use bitcoin::Network;

use super::{client::Client, node::Node};
use crate::chain::ChainState;
use crate::network::ConnectionType;
use crate::{BlockType, Config, FilterType, MIN_EVENT_QUEUE_SIZE};
use crate::{Socks5Proxy, TrustedPeer};

const MIN_PEERS: u8 = 1;
const MAX_PEERS: u8 = 15;

/// Build a [`Node`] in an additive way.
///
/// # Examples
///
/// Nodes may be built with minimal configuration.
///
/// ```no_run
/// use std::net::{IpAddr, Ipv4Addr};
/// use std::collections::HashSet;
/// use bip157::{Builder, Network};
///
/// let host = IpAddr::from(Ipv4Addr::new(0, 0, 0, 0));
/// let builder = Builder::new(Network::Regtest);
/// let (node, client) = builder
///     .add_peers(vec![host.into()])
///     .build();
/// ```
#[derive(Debug)]
pub struct Builder {
    config: Config,
    network: Network,
}

impl Builder {
    /// Create a new [`Builder`].
    pub fn new(network: Network) -> Self {
        Self {
            config: Config::default(),
            network,
        }
    }

    /// Fetch the [`Network`] for the builder.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Keep about `depth` headers below the tip in memory and drop older ones, so
    /// the header tree stays the same size however long the chain gets. Headers
    /// at or above `keep_unchecked_from` stay until their filters are checked
    /// (or assumed checked by a rescan start below them); pass the height the
    /// next filter sync will start from when it is known.
    ///
    /// A depth below one retarget period (2016 blocks) is raised to it, since the
    /// next retarget is computed from the first header of the period. Reorganizations
    /// deeper than `depth` can no longer be followed. Off by default: every header
    /// stays in memory.
    pub fn headers_in_memory(mut self, depth: u32, keep_unchecked_from: Option<u32>) -> Self {
        self.config.headers_in_memory = Some(depth);
        self.config.keep_unchecked_from = keep_unchecked_from;
        self
    }

    /// Bound the events waiting for the client by their estimated memory, as
    /// [`Builder::maximum_event_queue_size`] does, but without its 128 MiB floor,
    /// and set how many filters are asked for at a time. Header and filter
    /// requests wait while `max_bytes` or more are unread; with nothing unread a
    /// filter batch always goes out. A mainnet filter is about 20 kB, so a batch of
    /// 1000 (the default) is about 20 MB in flight. Overrides
    /// [`Builder::maximum_event_queue_size`].
    pub fn event_limits(mut self, max_bytes: usize, filter_batch: u32) -> Self {
        self.config.event_limits = Some((max_bytes, filter_batch));
        self
    }

    /// Only connect to peers in the whitelist. When enabled, the node will not discover
    /// new peers via DNS seeding or addr gossip. A whitelist peer that disconnects or
    /// cannot be reached is tried again after a short delay; the node keeps running
    /// while it waits. With no peer configured, the node exits with
    /// [`NodeError::NoReachablePeers`](crate::error::NodeError::NoReachablePeers).
    pub fn whitelist_only(mut self) -> Self {
        self.config.whitelist_only = true;
        self
    }

    /// Add preferred peers to try to connect to.
    pub fn add_peers(mut self, whitelist: impl IntoIterator<Item = TrustedPeer>) -> Self {
        self.config.white_list.extend(whitelist);
        self
    }

    /// Add a preferred peer to try to connect to.
    pub fn add_peer(mut self, trusted_peer: impl Into<TrustedPeer>) -> Self {
        self.config.white_list.push(trusted_peer.into());
        self
    }

    /// Add the minimum number of peer connections that should be maintained by the node.
    /// Adding more connections increases the node's anonymity, but requires waiting for more responses,
    /// higher bandwidth, and higher memory requirements. If none is provided, a single connection will be maintained.
    /// The number of connections will be clamped to a range of 1 to 15.
    pub fn required_peers(mut self, num_peers: u8) -> Self {
        self.config.required_peers = num_peers.clamp(MIN_PEERS, MAX_PEERS);
        self
    }

    /// How many peers must send the same filter header before it is used. Without this, every
    /// connection the node maintains ([`required_peers`](Self::required_peers)) must agree, so
    /// more connections means waiting for more answers; with it, the node can keep more
    /// connections than the agreement needs. Clamped to the connection count at most and 1 at
    /// least.
    pub fn filter_quorum(mut self, peers: u8) -> Self {
        self.config.filter_quorum = Some(peers.max(MIN_PEERS));
        self
    }

    /// Count the peers that agree on a filter header by network group (the /16 of an IPv4
    /// address, the /32 of an IPv6 address), so the requirement set by
    /// [`required_peers`](Self::required_peers) is not met by two addresses one operator holds.
    pub fn require_distinct_network_groups(mut self) -> Self {
        self.config.distinct_groups = true;
        self
    }

    /// Initialize the chain state of the node with previous information or a starting checkpoint.
    /// This information will be used to inform the client of any block reorganizations and to
    /// enforce consensus rules on proof of work.
    pub fn chain_state(mut self, state: ChainState) -> Self {
        self.config.chain_state = Some(state);
        self
    }

    /// Set the time a peer has to complete the initial TCP handshake. Even on unstable
    /// connections this may be fast.
    ///
    /// If none is provided, a timeout of two seconds will be used.
    pub fn handshake_timeout(mut self, handshake_timeout: impl Into<Duration>) -> Self {
        self.config.peer_timeout_config.handshake_timeout = handshake_timeout.into();
        self
    }

    /// Set the time duration a peer has to respond to a message from the local node.
    ///
    /// ## Note
    ///
    /// Both bandwidth and computing time should be considered when configuring this timeout.
    /// On test networks, this value may be quite short, however on the Bitcoin network,
    /// nodes may be slower to respond while processing blocks and transactions.
    ///
    /// If none is provided, a timeout of 5 seconds will be used.
    pub fn response_timeout(mut self, response_timeout: impl Into<Duration>) -> Self {
        self.config.peer_timeout_config.response_timeout = response_timeout.into();
        self
    }

    /// The maximum connection time that will be maintained with a remote peer, regardless of
    /// the quality of the peer.
    ///
    /// ## Note
    ///
    /// This value is configurable as some developers may be satisfied with a peer
    /// as long as the peer responds promptly. Other implementations may value finding
    /// new and reliable peers faster, so the maximum connection time may be shorter.
    ///
    /// If none is provided, a maximum connection time of two hours will be used.
    pub fn maximum_connection_time(mut self, max_connection_time: impl Into<Duration>) -> Self {
        self.config.peer_timeout_config.max_connection_time = max_connection_time.into();
        self
    }

    /// Skip filter header and filter downloads during the initial sync. Once the node is
    /// believed to be at the current chain tip, filters will be downloaded for newly mined
    /// blocks. This feature is intended for new wallets that have never received a payment.
    ///
    /// A subsequent call to
    /// [`Requester::rescan`](crate::Requester::rescan) or
    /// [`Requester::rescan_from`](crate::Requester::rescan_from) resumes normal filter syncing.
    pub fn headers_only_sync(mut self) -> Self {
        self.config.headers_only_sync = true;
        self
    }

    /// Route network traffic through a Tor daemon using a Socks5 proxy. Currently, proxies
    /// must be reachable by IP address.
    pub fn socks5_proxy(mut self, proxy: impl Into<Socks5Proxy>) -> Self {
        let ip_addr = proxy.into();
        let connection = ConnectionType::Socks5Proxy(ip_addr);
        self.config.connection_type = connection;
        self
    }

    /// Request a specific compact sketch type.
    pub fn filter_type(mut self, filter_type: FilterType) -> Self {
        self.config.filter_type = filter_type;
        self
    }

    /// Request witness data when requesting blocks.
    pub fn fetch_witness_data(mut self) -> Self {
        self.config.block_type = BlockType::Witness;
        self
    }

    /// Set the maximum estimated memory, in bytes, of events waiting to be received by the
    /// [`EventReceiver`](crate::EventReceiver). Filter downloads pause while this limit is
    /// exceeded and resume as events are consumed.
    ///
    /// The size will be clamped to a minimum of 128 MiB.
    pub fn maximum_event_queue_size(mut self, bytes: usize) -> Self {
        self.config.max_event_queue_size = bytes.max(MIN_EVENT_QUEUE_SIZE);
        self
    }

    /// Consume the node builder and receive a [`Node`] and [`Client`].
    pub fn build(mut self) -> (Node, Client) {
        Node::new(self.network, core::mem::take(&mut self.config))
    }
}
