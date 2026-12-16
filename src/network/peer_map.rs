use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use crate::network::addrman::Record;
use bitcoin::{
    key::rand,
    p2p::{address::AddrV2, ServiceFlags},
    FeeRate, Network, OutPoint, ScriptBuf, Transaction,
};
use rand::{rngs::StdRng, seq::IteratorRandom, SeedableRng};
use tokio::{
    sync::{
        mpsc::{self, error::TrySendError, Receiver, Sender},
        Mutex,
    },
    task::JoinHandle,
    time::Instant,
};

use crate::{
    broadcaster::BroadcastQueue,
    default_port_from_network,
    network::{
        dns::{bootstrap_dns, resolve_hostname_socks5},
        error::PeerError,
        gossip::GossipMonitor,
        peer::Peer,
        PeerId, PeerTimeoutConfig, RelayPolicy,
    },
    BlockType, Dialog, TrustedPeer, TrustedPeerInner,
};

use super::{AddressBook, ConnectionType, MainThreadMessage, PeerThreadMessage};

// Mean of the random delay before each peer is told about a transaction.
const ANNOUNCE_DELAY_MEAN: Duration = Duration::from_secs(2);
// How many addresses are drawn from the address book before giving up on finding a new peer.
const NEW_PEER_SELECT_ATTEMPTS: usize = 20;

fn deliver(
    main_thread_tx: &Sender<MainThreadMessage>,
    handle: &JoinHandle<Result<(), PeerError>>,
    message: MainThreadMessage,
) -> bool {
    match main_thread_tx.try_send(message) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            handle.abort();
            false
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

// Preferred peers to connect to based on the user configuration
type Whitelist = Vec<TrustedPeer>;

// `-mean * ln(u)` for `u` in (0, 1]: an exponential delay with the given mean, capped at ten
// means so an unlucky draw cannot hold an announcement for minutes.
fn exponential_delay(mean: Duration, u: f64) -> Duration {
    let u = u.clamp(f64::MIN_POSITIVE, 1.0);
    mean.mul_f64((-u.ln()).min(10.0))
}

// A peer that is or was connected to the node
#[derive(Debug)]
pub(crate) struct ManagedPeer {
    record: Record,
    broadcast_min: FeeRate,
    main_thread_tx: Sender<MainThreadMessage>,
    handle: JoinHandle<Result<(), PeerError>>,
}

/// A peer that is used solely for watching incoming transaction gossip.
#[derive(Debug)]
struct GossipPeer {
    id: PeerId,
    record: Record,
    main_thread_tx: Sender<MainThreadMessage>,
    handle: JoinHandle<Result<(), PeerError>>,
}

#[derive(Debug, Default)]
enum GossipSubscriptionStatus {
    Subscribed {
        monitor: Arc<Mutex<GossipMonitor>>,
        active_peer: Option<GossipPeer>,
    },
    #[default]
    Unsubscribed,
}

/// How long a disconnected or unreachable trusted peer waits before it is tried again.
pub(crate) const TRUSTED_RETRY: Duration = Duration::from_secs(5);

// The `PeerMap` manages connections with peers, adds and bans peers, and manages the peer database
#[derive(Debug)]
pub(crate) struct PeerMap {
    pub(crate) tx_queue: Arc<Mutex<BroadcastQueue>>,
    pub(crate) whitelist_only: bool,
    // Every trusted peer ever configured, for retries; the whitelist itself is consumed.
    trusted: Vec<TrustedPeer>,
    last_trusted_retry: Instant,
    current_id: PeerId,
    network: Network,
    block_type: BlockType,
    peer_thread_tx: Sender<PeerThreadMessage>,
    map: HashMap<PeerId, ManagedPeer>,
    gossip: GossipSubscriptionStatus,
    db: Arc<Mutex<AddressBook>>,
    connector: ConnectionType,
    whitelist: Whitelist,
    dialog: Arc<Dialog>,
    timeout_config: PeerTimeoutConfig,
}

impl PeerMap {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer_thread_tx: Sender<PeerThreadMessage>,
        network: Network,
        block_type: BlockType,
        whitelist: Whitelist,
        whitelist_only: bool,
        dialog: Arc<Dialog>,
        connection_type: ConnectionType,
        timeout_config: PeerTimeoutConfig,
    ) -> Self {
        Self {
            tx_queue: Arc::new(Mutex::new(BroadcastQueue::new())),
            whitelist_only,
            trusted: whitelist.clone(),
            last_trusted_retry: Instant::now(),
            current_id: PeerId(0),
            network,
            block_type,
            peer_thread_tx,
            map: HashMap::new(),
            gossip: GossipSubscriptionStatus::Unsubscribed,
            db: Arc::new(Mutex::new(AddressBook::new())),
            connector: connection_type,
            whitelist,
            dialog,
            timeout_config,
        }
    }

    // Remove any finished connections
    pub fn clean(&mut self) {
        self.map.retain(|_, peer| !peer.handle.is_finished());
    }

    // The number of peers with live connections
    pub fn live(&self) -> usize {
        self.map
            .values()
            .filter(|peer| !peer.handle.is_finished())
            .count()
    }

    // Add a new trusted peer to the whitelist
    pub fn add_trusted_peer(&mut self, peer: TrustedPeer) {
        self.trusted.push(peer.clone());
        self.whitelist.push(peer);
    }

    // Whether any peer was configured, at build time or since.
    pub fn has_trusted_peers(&self) -> bool {
        !self.trusted.is_empty()
    }

    // Trusted peers that are not connected go back on the whitelist every
    // `TRUSTED_RETRY`, so one that dropped or was unreachable is tried again
    // instead of being given up on after its first turn.
    fn requeue_trusted(&mut self) {
        if self.last_trusted_retry.elapsed() < TRUSTED_RETRY {
            return;
        }
        self.last_trusted_retry = Instant::now();
        let connected: Vec<(AddrV2, u16)> = self
            .map
            .values()
            .filter(|peer| !peer.handle.is_finished())
            .map(|peer| peer.record.network_addr())
            .collect();
        for t in &self.trusted {
            let port = t.port.unwrap_or(default_port_from_network(&self.network));
            let live = match &t.address {
                TrustedPeerInner::Addr(a) => connected.contains(&(a.clone(), port)),
                // A hostname is resolved at connection time; try it again.
                TrustedPeerInner::Hostname(_) => false,
            };
            if !live {
                self.whitelist.push(t.clone());
            }
        }
    }

    pub async fn dispatch(&mut self, loaded_peer: Record) -> Result<(), PeerError> {
        let (id, peer) = self
            .spawn_peer(loaded_peer, RelayPolicy::BlocksOnly)
            .await?;
        self.map.insert(id, peer);
        Ok(())
    }

    pub async fn dispatch_gossip(&mut self, loaded_peer: Record) -> Result<(), PeerError> {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Subscribed {
                monitor,
                active_peer: _,
            } => {
                let relay_policy = RelayPolicy::Transactions(Arc::clone(&monitor));
                // Assign first in case the connection fails. The user still wants to be subscribed.
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor: Arc::clone(&monitor),
                    active_peer: None,
                };
                let (
                    id,
                    ManagedPeer {
                        record,
                        main_thread_tx,
                        handle,
                        ..
                    },
                ) = self.spawn_peer(loaded_peer, relay_policy).await?;
                // The connection loop is live. If it fails, it will be overridden by this function
                // again.
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor,
                    active_peer: Some(GossipPeer {
                        id,
                        record,
                        main_thread_tx,
                        handle,
                    }),
                };
                Ok(())
            }
            GossipSubscriptionStatus::Unsubscribed => Ok(()),
        }
    }

    // Send out a TCP connection to a new peer and begin tracking the task
    async fn spawn_peer(
        &mut self,
        loaded_peer: Record,
        relay_policy: RelayPolicy,
    ) -> Result<(PeerId, ManagedPeer), PeerError> {
        let (main_thread_tx, main_thread_rx) = mpsc::channel::<MainThreadMessage>(32);
        let (addr, port) = loaded_peer.network_addr();
        if !self.connector.can_connect(&addr) {
            let mut db_lock = self.db.lock().await;
            db_lock.failed(&loaded_peer);
            return Err(PeerError::UnreachableSocketAddr);
        }
        crate::debug!(format!("Connecting to {:?}:{}", addr, port));
        self.current_id.increment();
        let mut peer = Peer::new(
            self.current_id,
            loaded_peer.clone(),
            self.network,
            self.block_type,
            relay_policy,
            self.peer_thread_tx.clone(),
            main_thread_rx,
            Arc::clone(&self.dialog),
            Arc::clone(&self.db),
            self.timeout_config,
            Arc::clone(&self.tx_queue),
        );
        let offer_v2 = self.connector.offers_bip324(&addr);
        let connection = self
            .connector
            .connect(addr, port, self.timeout_config.handshake_timeout)
            .await;
        let connection = match connection {
            Ok(conn) => conn,
            Err(e) => {
                let mut db_lock = self.db.lock().await;
                db_lock.failed(&loaded_peer);
                return Err(e);
            }
        };
        let handle = tokio::spawn(async move { peer.run(connection, offer_v2).await });
        Ok((
            self.current_id,
            ManagedPeer {
                record: loaded_peer,
                broadcast_min: FeeRate::BROADCAST_MIN,
                main_thread_tx,
                handle,
            },
        ))
    }

    // Set the minimum fee rate this peer will accept
    pub fn set_broadcast_min(&mut self, nonce: PeerId, fee_rate: FeeRate) {
        if let Some(peer) = self.map.get_mut(&nonce) {
            peer.broadcast_min = fee_rate;
        }
    }

    // Set the services of a peer
    pub fn set_services(&mut self, nonce: PeerId, flags: ServiceFlags) {
        if let Some(peer) = self.map.get_mut(&nonce) {
            peer.record.update_service_flags(flags);
        }
    }

    // The minimum fee rate to successfully broadcast a transaction to all peers
    pub fn broadcast_min(&self) -> FeeRate {
        self.map
            .values()
            .map(|peer| peer.broadcast_min)
            .max()
            .unwrap_or(FeeRate::BROADCAST_MIN)
    }

    pub fn peer_info(&self) -> Vec<(AddrV2, ServiceFlags)> {
        self.map
            .values()
            .map(|peer| (peer.record.network_addr().0, peer.record.service_flags()))
            .collect()
    }

    // A connected peer whose messages from the node arrive on the returned receiver.
    #[cfg(test)]
    pub(crate) fn add_test_peer(&mut self, nonce: PeerId) -> Receiver<MainThreadMessage> {
        let (main_thread_tx, main_thread_rx) = mpsc::channel(8);
        let address = AddrV2::Ipv4(std::net::Ipv4Addr::LOCALHOST);
        let record = Record::new_from_addrv2_source(
            address.clone(),
            default_port_from_network(&self.network),
            ServiceFlags::COMPACT_FILTERS,
            &address,
        );
        self.map.insert(
            nonce,
            ManagedPeer {
                record,
                broadcast_min: FeeRate::BROADCAST_MIN,
                main_thread_tx,
                handle: tokio::spawn(std::future::pending()),
            },
        );
        main_thread_rx
    }

    // Send a message to the specified peer
    pub fn send_message(&self, nonce: PeerId, message: MainThreadMessage) {
        if let Some(peer) = self.map.get(&nonce) {
            deliver(&peer.main_thread_tx, &peer.handle, message);
            return;
        }
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => {
                if let Some(peer) = active_peer {
                    if peer.id == nonce {
                        deliver(&peer.main_thread_tx, &peer.handle, message);
                    }
                }
            }
            GossipSubscriptionStatus::Unsubscribed => (),
        }
    }

    // Broadcast to all connected peers, returning if at least one peer received the message.
    pub fn broadcast(&self, message: MainThreadMessage) -> bool {
        let active = self.map.values().filter(|peer| !peer.handle.is_finished());
        let mut sends = Vec::new();
        for peer in active {
            sends.push(deliver(&peer.main_thread_tx, &peer.handle, message.clone()));
        }
        sends.into_iter().any(|res| res)
    }

    // Send to a random peer, returning true if the message was sent.
    pub fn send_random(&self, message: MainThreadMessage) -> bool {
        let mut rng = StdRng::from_entropy();
        if let Some((_, peer)) = self.map.iter().choose(&mut rng) {
            return deliver(&peer.main_thread_tx, &peer.handle, message);
        }
        false
    }

    // Schedule every connected peer to announce the pending transactions, each after a random
    // delay of its own (exponential, mean `ANNOUNCE_DELAY_MEAN`). A transaction leaves the
    // queue once a peer fetches it, so later peers announce only what nobody has fetched yet.
    // Returns whether any peer is there to tell.
    pub fn announce_to_all_after_delays(&self) -> bool {
        let mut any = false;
        for peer in self.map.values().filter(|p| !p.handle.is_finished()) {
            any = true;
            let main_thread_tx = peer.main_thread_tx.clone();
            let delay = exponential_delay(ANNOUNCE_DELAY_MEAN, rand::random::<f64>());
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = main_thread_tx
                    .send(MainThreadMessage::BroadcastPending)
                    .await;
            });
        }
        any
    }

    // Pull a peer from the configuration if we have one. If not, select a random peer from the database,
    // as long as it is not from the same netgroup. If there are no peers in the database, try DNS.
    // When `whitelist_only` is set, only whitelist peers are used.
    pub async fn next_peer(&mut self) -> Option<Record> {
        while let Some(peer) = self.whitelist.pop() {
            let port = peer
                .port
                .unwrap_or(default_port_from_network(&self.network));
            let addr = match peer.address {
                TrustedPeerInner::Addr(addr) => addr,
                TrustedPeerInner::Hostname(host) => {
                    crate::debug!(format!("Resolving hostname {host}:{port}"));
                    let lookup = match &self.connector {
                        ConnectionType::ClearNet => tokio::net::lookup_host((host.as_str(), port))
                            .await
                            .ok()
                            .map(|iter| iter.map(|sa| sa.ip()).collect::<Vec<IpAddr>>()),
                        ConnectionType::Socks5Proxy(proxy) => {
                            resolve_hostname_socks5(proxy.0, &host)
                                .await
                                .map(|ip| vec![ip])
                        }
                    };
                    match lookup {
                        Some(ips) => {
                            let resolved: Vec<AddrV2> = ips
                                .into_iter()
                                .map(|ip| match ip {
                                    IpAddr::V4(ip) => AddrV2::Ipv4(ip),
                                    IpAddr::V6(ip) => AddrV2::Ipv6(ip),
                                })
                                .collect();
                            if resolved.is_empty() {
                                crate::debug!(format!(
                                    "Hostname {host} resolved to no addresses, skipping"
                                ));
                                continue;
                            }
                            crate::debug!(format!(
                                "Resolved {host} to {} address(es)",
                                resolved.len()
                            ));
                            // Push every resolved address onto the whitelist so each is tried on
                            // a subsequent call. Reversed so the resolver's preferred order is
                            // preserved under LIFO pop.
                            for resolved_addr in resolved.into_iter().rev() {
                                self.whitelist.push(TrustedPeer {
                                    address: TrustedPeerInner::Addr(resolved_addr),
                                    port: Some(port),
                                    known_services: peer.known_services,
                                });
                            }
                            continue;
                        }
                        None => {
                            crate::debug!(format!("Failed to resolve hostname {host}"));
                            continue;
                        }
                    }
                }
            };
            crate::debug!("Using a configured peer");
            return Some(Record::new_configured(addr, port, peer.known_services));
        }
        if self.whitelist_only {
            self.requeue_trusted();
            return None;
        }
        let connected: Vec<(AddrV2, u16)> = self
            .map
            .values()
            .filter(|peer| !peer.handle.is_finished())
            .map(|peer| peer.record.network_addr())
            .collect();
        let mut db_lock = self.db.lock().await;
        if db_lock.is_empty() {
            crate::debug!("Bootstrapping peers with DNS");
            let new_peers = bootstrap_dns(self.network, &self.connector)
                .await
                .into_iter()
                .map(|ip| match ip {
                    IpAddr::V4(ip) => AddrV2::Ipv4(ip),
                    IpAddr::V6(ip) => AddrV2::Ipv6(ip),
                })
                .collect::<Vec<AddrV2>>();
            crate::debug!(format!("Adding {} sourced from DNS", new_peers.len()));
            db_lock.add_from_dns(
                new_peers.into_iter(),
                default_port_from_network(&self.network),
            );
        }
        // Select a peer to which we're not yet connected
        for _ in 0..NEW_PEER_SELECT_ATTEMPTS {
            if let Some(record) = db_lock.select() {
                if !connected.contains(&record.network_addr()) {
                    return Some(record);
                }
            }
        }
        None
    }

    // The peer for the gossip connection: the next one the configuration or the address book
    // offers, or, when the node is restricted to its configured peers and all of them are
    // connected already, one of those again. A second connection to a configured peer is what
    // such a node has; without this the gossip connection would wait forever.
    pub async fn gossip_peer(&mut self) -> Option<Record> {
        if let Some(record) = self.next_peer().await {
            return Some(record);
        }
        if !self.whitelist_only {
            return None;
        }
        let mut rng = StdRng::from_entropy();
        self.trusted
            .iter()
            .filter_map(|t| match &t.address {
                TrustedPeerInner::Addr(addr) => Some((addr.clone(), t)),
                TrustedPeerInner::Hostname(_) => None,
            })
            .choose(&mut rng)
            .map(|(addr, t)| {
                let port = t.port.unwrap_or(default_port_from_network(&self.network));
                Record::new_configured(addr, port, t.known_services)
            })
    }

    // We tried this peer and successfully connected.
    fn record(&self, nonce: PeerId) -> Option<&Record> {
        if let Some(peer) = self.map.get(&nonce) {
            return Some(&peer.record);
        }
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer: Some(peer),
            } if peer.id == nonce => Some(&peer.record),
            _ => None,
        }
    }

    pub async fn tried(&mut self, nonce: PeerId) {
        if let Some(record) = self.record(nonce) {
            let mut db = self.db.lock().await;
            db.tried(record);
        }
    }

    // This peer misbehaved in some way.
    pub async fn ban(&mut self, nonce: PeerId) {
        if let Some(record) = self.record(nonce) {
            let mut db = self.db.lock().await;
            db.ban(record);
        }
    }

    pub async fn subscribe_to_gossip(
        &mut self,
        scripts: HashSet<ScriptBuf>,
        txins: HashSet<OutPoint>,
        forward_all: bool,
    ) -> Option<Receiver<Transaction>> {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Unsubscribed => {
                let (tx, rx) = mpsc::channel(64);
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor: Arc::new(Mutex::new(GossipMonitor::new(
                        scripts,
                        txins,
                        forward_all,
                        tx,
                    ))),
                    active_peer: None,
                };
                Some(rx)
            }
            GossipSubscriptionStatus::Subscribed {
                monitor,
                active_peer,
            } => {
                monitor.lock().await.extend(scripts, txins, forward_all);
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor,
                    active_peer,
                };
                None
            }
        }
    }

    pub fn unsubscribe_from_gossip(&mut self) {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => {
                if let Some(peer) = active_peer {
                    deliver(
                        &peer.main_thread_tx,
                        &peer.handle,
                        MainThreadMessage::Disconnect,
                    );
                }
                self.gossip = GossipSubscriptionStatus::Unsubscribed;
            }
            GossipSubscriptionStatus::Unsubscribed => (),
        }
    }

    // Should a new connection be established to monitor transaction gossip.
    pub fn needs_gossip_listener(&self) -> bool {
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => active_peer
                .as_ref()
                .is_none_or(|peer| peer.handle.is_finished()),
            GossipSubscriptionStatus::Unsubscribed => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;

    use bitcoin::Network;
    use tokio::sync::mpsc;

    use super::*;
    use crate::network::{ConnectionType, PeerTimeoutConfig};
    use crate::{BlockType, Dialog, TrustedPeer};

    fn peer_map(trusted: Vec<TrustedPeer>, whitelist_only: bool) -> PeerMap {
        let (peer_thread_tx, _peer_thread_rx) = mpsc::channel(8);
        let (info_tx, _) = mpsc::channel(8);
        let (warn_tx, _) = mpsc::channel(8);
        let (event_tx, _) = mpsc::unbounded_channel();
        PeerMap::new(
            peer_thread_tx,
            Network::Regtest,
            BlockType::Legacy,
            trusted,
            whitelist_only,
            Arc::new(Dialog::new(info_tx, warn_tx, event_tx, usize::MAX)),
            ConnectionType::ClearNet,
            PeerTimeoutConfig::default(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn an_exhausted_whitelist_offers_its_peers_again_after_a_delay() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18444));
        let mut map = peer_map(vec![TrustedPeer::from_socket_addr(addr)], true);
        let first = map.next_peer().await.expect("the configured peer");
        assert_eq!(first.network_addr().1, 18444);
        // The list is consumed; nothing is offered until the retry delay passes.
        assert!(map.next_peer().await.is_none());
        tokio::time::advance(TRUSTED_RETRY + Duration::from_millis(1)).await;
        // The first call after the delay requeues, the next one offers it again.
        assert!(map.next_peer().await.is_none());
        let again = map.next_peer().await.expect("the trusted peer again");
        assert_eq!(again.network_addr(), first.network_addr());
    }

    #[tokio::test]
    async fn the_gossip_connection_reuses_a_configured_peer_when_restricted_to_them() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18444));
        let mut map = peer_map(vec![TrustedPeer::from_socket_addr(addr)], true);
        let first = map.next_peer().await.expect("the configured peer");
        assert!(map.next_peer().await.is_none(), "the list is consumed");
        let again = map.gossip_peer().await.expect("the configured peer again");
        assert_eq!(again.network_addr(), first.network_addr());
    }

    #[tokio::test]
    async fn a_peer_added_later_counts_as_trusted() {
        let mut map = peer_map(Vec::new(), true);
        assert!(map.next_peer().await.is_none());
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 8333));
        map.add_trusted_peer(TrustedPeer::from_socket_addr(addr));
        let record = map.next_peer().await.expect("the added peer");
        assert_eq!(record.network_addr().1, 8333);
        assert_eq!(map.trusted.len(), 1);
    }

    #[test]
    fn the_announcement_delay_is_exponential_with_the_given_mean_and_capped() {
        let mean = Duration::from_secs(2);
        assert_eq!(exponential_delay(mean, 1.0), Duration::ZERO);
        let at_mean = exponential_delay(mean, (-1.0f64).exp());
        assert!((at_mean.as_secs_f64() - 2.0).abs() < 1e-6, "{at_mean:?}");
        assert_eq!(exponential_delay(mean, 0.0), Duration::from_secs(20));
        assert_eq!(exponential_delay(mean, -3.0), Duration::from_secs(20));
    }

    #[tokio::test(start_paused = true)]
    async fn every_peer_is_told_about_pending_transactions_after_its_own_delay() {
        let mut map = peer_map(Vec::new(), false);
        let mut receivers = Vec::new();
        for i in 0..3u32 {
            let (main_thread_tx, main_thread_rx) = mpsc::channel(4);
            let addr = AddrV2::Ipv4(Ipv4Addr::new(10, 0, 0, i as u8 + 1));
            let record = Record::new_configured(addr, 8333, ServiceFlags::NONE);
            map.map.insert(
                PeerId(i),
                ManagedPeer {
                    record,
                    broadcast_min: FeeRate::BROADCAST_MIN,
                    main_thread_tx,
                    handle: tokio::spawn(std::future::pending()),
                },
            );
            receivers.push(main_thread_rx);
        }
        assert!(map.announce_to_all_after_delays());
        // Ten means is the longest any delay can be.
        let longest = ANNOUNCE_DELAY_MEAN * 10 + Duration::from_millis(1);
        for rx in &mut receivers {
            let told = tokio::time::timeout(longest, rx.recv()).await;
            assert!(matches!(
                told,
                Ok(Some(MainThreadMessage::BroadcastPending))
            ));
        }
        for (_, peer) in map.map.drain() {
            peer.handle.abort();
        }
        assert!(!map.announce_to_all_after_delays(), "nobody to tell");
    }
}
