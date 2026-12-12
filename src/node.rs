use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

use bitcoin::{
    bip158::BlockFilter,
    block::Header,
    hashes::{sha256d, Hash},
    p2p::{
        message_blockdata::GetHeadersMessage,
        message_filter::{CFHeaders, CFilter, GetCFilters},
        message_network::VersionMessage,
        ServiceFlags,
    },
    Block, BlockHash, FilterHash, Network, Wtxid,
};
use tokio::{
    select,
    sync::{mpsc, oneshot},
};
use tokio::{
    sync::mpsc::{Receiver, UnboundedReceiver},
    time::MissedTickBehavior,
};

use crate::{
    chain::{
        block_queue::{BlockQueue, ProcessBlockResponse},
        chain::Chain,
        error::{CFHeaderSyncError, CFilterSyncError},
        CFHeaderChanges, ChainState, Checkpoint, FilterCheck, HeaderSyncEffect, IndexedHeader,
    },
    error::FetchBlockError,
    messages::ClientRequest,
    network::{
        peer_map::PeerMap, LastBlockMonitor, MainThreadMessage, PeerId, PeerMessage,
        PeerThreadMessage,
    },
    Config, IndexedBlock, NodeState, Package, Snapshot,
};

use super::{
    client::{Client, EventReceiver},
    error::NodeError,
    messages::{
        ClientMessage, ConnectionFailure, Event, FilterCandidate, FilterDispute, Info, Misbehavior,
        SyncUpdate, Warning,
    },
    Dialog,
};

pub(crate) const WTXID_VERSION: u32 = 70016;
const LOOP_TIMEOUT: Duration = Duration::from_millis(10);
/// How long the client has to answer a [`Event::FilterDispute`] before the quorum rule decides.
const CLIENT_VERDICT_TIMEOUT: Duration = Duration::from_secs(20);
/// Blocks of recent disputes remembered, so a filter that answers a request of a dispute already
/// moved or settled is recognised as late evidence, not as an unrequested filter.
const RECENT_DISPUTES: usize = 8;

/// A filter-header disagreement being settled: the block at the first height the
/// candidates differ on, and each candidate's filter for it.
#[derive(Debug)]
struct Dispute {
    height: u32,
    block_hash: BlockHash,
    block: Option<Block>,
    filters: HashMap<PeerId, Vec<u8>>,
    /// When filters were last requested; the wait for answers counts from here.
    asked: Instant,
    phase: DisputePhase,
    // Keeps the block request's channel alive until the block is in.
    _block_rx: oneshot::Receiver<Result<IndexedBlock, FetchBlockError>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DisputePhase {
    /// Waiting for the block and one filter per candidate.
    Collecting,
    /// Every remaining candidate's filter holds the block's output scripts; the client was asked.
    AwaitingClient(Instant),
    /// No candidate has a quorum; waiting for more peers to answer.
    Standoff,
}

/// Does `filter` hold every spendable output script of `block`? A correct BIP 158 basic filter
/// does; one that leaves an output out is lying about this block.
fn filter_holds_outputs(block: &Block, block_hash: &BlockHash, filter: &[u8]) -> bool {
    let scripts: Vec<Vec<u8>> = block
        .txdata
        .iter()
        .flat_map(|tx| tx.output.iter())
        .filter(|out| !out.script_pubkey.is_empty() && !out.script_pubkey.is_op_return())
        .map(|out| out.script_pubkey.to_bytes())
        .collect();
    if scripts.is_empty() {
        return true;
    }
    crate::chain::element_count_fits(filter)
        && BlockFilter::new(filter)
            .match_all(block_hash, scripts.iter().map(|s| s.as_slice()))
            .unwrap_or(false)
}

type PeerRequirement = usize;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum FilterDownloads {
    #[default]
    Running,
    Paused,
}

/// A compact block filter node. Nodes download Bitcoin block headers, block filters, and blocks to send relevant events to a client.
#[derive(Debug)]
pub struct Node {
    state: NodeState,
    chain: Chain,
    peer_map: PeerMap,
    required_peers: PeerRequirement,
    dialog: Arc<Dialog>,
    block_queue: BlockQueue,
    client_recv: UnboundedReceiver<ClientMessage>,
    peer_recv: Receiver<PeerThreadMessage>,
    headers_only_sync: bool,
    filter_downloads: FilterDownloads,
    dispute: Option<Dispute>,
    recent_disputes: VecDeque<BlockHash>,
    held_header_request: Option<PeerId>,
}

impl Node {
    pub(crate) fn new(network: Network, config: Config) -> (Self, Client) {
        let Config {
            required_peers,
            white_list,
            whitelist_only,
            chain_state,
            connection_type,
            peer_timeout_config,
            filter_type,
            block_type,
            headers_only_sync,
            max_event_queue_size,
            distinct_groups,
            filter_quorum,
            headers_in_memory,
            keep_unchecked_from,
            event_limits,
        } = config;
        // Set up a communication channel between the node and client
        let (info_tx, info_rx) = mpsc::channel::<Info>(32);
        let (warn_tx, warn_rx) = mpsc::channel::<Warning>(512);
        let (event_tx, event_rx) = mpsc::unbounded_channel::<Event>();
        let (ctx, crx) = mpsc::unbounded_channel::<ClientMessage>();
        // A structured way to talk to the client
        let mut dialog = Dialog::new(info_tx, warn_tx, event_tx, max_event_queue_size);
        if let Some((max_bytes, filter_batch)) = event_limits {
            dialog = dialog.with_limits(max_bytes, filter_batch);
        }
        let dialog = Arc::new(dialog);
        let event_rx = EventReceiver::new(event_rx, Arc::clone(&dialog.pending_event_bytes));
        let client = Client::new(info_rx, warn_rx, event_rx, ctx);
        // We always assume we are behind
        let state = NodeState::Behind;
        // Configure the peer manager
        let (mtx, mrx) = mpsc::channel::<PeerThreadMessage>(32);
        let peer_map = PeerMap::new(
            mtx,
            network,
            block_type,
            white_list,
            whitelist_only,
            Arc::clone(&dialog),
            connection_type,
            peer_timeout_config,
        );
        // Build the chain
        let chain_state = chain_state.unwrap_or(ChainState::Snapshot(Snapshot::genesis(network)));
        // The agreement requirement cannot exceed the connections kept, or it would never be met.
        let quorum = filter_quorum
            .unwrap_or(required_peers)
            .min(required_peers)
            .max(1);
        let mut chain = Chain::new(
            network,
            chain_state,
            Arc::clone(&dialog),
            quorum,
            distinct_groups,
            filter_type,
        );
        if let Some(depth) = headers_in_memory {
            chain
                .header_chain
                .limit_headers_in_memory(depth, keep_unchecked_from);
        }
        (
            Self {
                state,
                chain,
                peer_map,
                required_peers: required_peers.into(),
                dialog,
                block_queue: BlockQueue::new(peer_timeout_config.response_timeout),
                client_recv: crx,
                peer_recv: mrx,
                headers_only_sync,
                filter_downloads: Default::default(),
                dispute: None,
                recent_disputes: VecDeque::new(),
                held_header_request: None,
            },
            client,
        )
    }

    /// Run the node continuously. Typically run on a separate thread than the underlying application.
    ///
    /// # Errors
    ///
    /// If the node has exhausted all options to find connections.
    pub async fn run(mut self) -> Result<(), NodeError> {
        crate::debug!("Starting node");
        crate::debug!(format!(
            "Configured connection requirement: {} peers",
            self.required_peers
        ));
        let mut last_block = LastBlockMonitor::new();
        last_block.reset();
        let mut interval = tokio::time::interval(LOOP_TIMEOUT);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            // Try to advance the state of the node
            self.advance_state(&mut last_block);
            self.advance_dispute().await;
            // Connect to more peers if we need them and remove old connections
            self.dispatch().await?;
            // If there are blocks we need in the queue, we should request them of a random peer
            self.get_blocks();
            // Either handle a message from a remote peer or from our client
            select! {
                peer = self.peer_recv.recv() => {
                    match peer {
                        Some(peer_thread) => {
                            match peer_thread.message {
                                PeerMessage::Version(version) => {
                                    self.peer_map.set_services(peer_thread.nonce, version.services);
                                    let response = self.handle_version(peer_thread.nonce, version).await?;
                                    self.peer_map.send_message(peer_thread.nonce, response);
                                    crate::debug!(format!("[{}]: version", peer_thread.nonce));
                                }
                                PeerMessage::Headers(headers) => {
                                    let previous_tip = self.chain.header_chain.tip_hash();
                                    crate::debug!(format!("[{}]: headers", peer_thread.nonce));
                                    let response = self.handle_headers(peer_thread.nonce, headers).await;
                                    if self.chain.header_chain.tip_hash() != previous_tip {
                                        last_block.reset();
                                    }
                                    match response {
                                        // Filter headers are agreed across the quorum, so
                                        // every filter peer is asked, not only the one whose
                                        // headers brought the chain to its tip.
                                        Some(response @ MainThreadMessage::GetFilterHeaders(_)) => {
                                            self.peer_map.broadcast(response);
                                        }
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::FilterHeaders(cf_headers) => {
                                    crate::debug!(format!("[{}]: filter headers", peer_thread.nonce));
                                    match self.handle_cf_headers(peer_thread.nonce, cf_headers).await {
                                        Some(response) => {
                                            self.peer_map.broadcast(response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::Filter(filter) => {
                                    match self.handle_filter(peer_thread.nonce, filter).await {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::Block(block) => match self.handle_block(peer_thread.nonce, block).await {
                                    Some(response) => {
                                        self.peer_map.send_message(peer_thread.nonce, response);
                                    }
                                    None => continue,
                                },
                                PeerMessage::NewBlocks(blocks) => {
                                    crate::debug!(format!("[{}]: inv", peer_thread.nonce));
                                    match self.handle_inventory_blocks(blocks) {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::FeeFilter(feerate) => {
                                    self.peer_map.set_broadcast_min(peer_thread.nonce, feerate);
                                }
                            }
                        },
                        _ => continue,
                    }
                },
                message = self.client_recv.recv() => {
                    if let Some(message) = message {
                        match message {
                            ClientMessage::Shutdown => return Ok(()),
                            ClientMessage::Broadcast(transaction) => {
                                self.broadcast_transaction(transaction).await;
                            },
                            ClientMessage::Rescan(height_opt) => {
                                if let Some(response) = self.rescan(height_opt) {
                                    self.peer_map.broadcast(response);
                                }
                            },
                            ClientMessage::GetBlock(request) => {
                                let (block_hash, _) = request.data();
                                let header_chain = &self.chain.header_chain;
                                let rejection = if header_chain.height_of_hash(block_hash).is_none() {
                                    Some(FetchBlockError::UnknownHash)
                                } else if header_chain.height_of_hash_canonical_only(block_hash).is_none() {
                                    Some(FetchBlockError::Reorged(block_hash))
                                } else {
                                    None
                                };
                                if let Some(err) = rejection {
                                    let (_, oneshot) = request.into_values();
                                    let err_reponse = oneshot.send(Err(err));
                                    if err_reponse.is_err() {
                                        self.dialog.send_warning(Warning::ChannelDropped);
                                    }
                                } else {
                                    crate::debug!(
                                        format!("Adding block {} to queue", block_hash)
                                    );
                                    self.block_queue.add(request);
                                }
                            },
                            ClientMessage::BestBlock(request) => {
                                let (_, oneshot) = request.into_values();
                                let block_tree = &self.chain.header_chain;
                                let hash = block_tree.tip_hash();
                                let height = block_tree.height();
                                let checkpoint = Checkpoint::new(height, hash);
                                let send_result = oneshot.send(checkpoint);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            },
                            ClientMessage::AddPeer(peer) => {
                                self.peer_map.add_trusted_peer(peer);
                            },
                            ClientMessage::GetBroadcastMinFeeRate(request) => {
                                let (_, oneshot) = request.into_values();
                                let fee_rate = self.peer_map.broadcast_min();
                                let send_result = oneshot.send(fee_rate);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetPeerInfo(request) => {
                                let (_, oneshot) = request.into_values();
                                let peers = self.peer_map.peer_info();
                                let send_result = oneshot.send(peers);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::SettleFilterDispute { block_hash, dishonest } => {
                                self.settle_from_client(block_hash, dishonest).await;
                            }
                            ClientMessage::GetHeader(request) => {
                                let (height, oneshot) = request.into_values();
                                let header = self
                                    .chain
                                    .header_chain
                                    .header_at_height(height)
                                    .map(|h| IndexedHeader::new(height, h));
                                if oneshot.send(header).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::HeightOfHash(request) => {
                                let (hash, oneshot) = request.into_values();
                                let height =
                                    self.chain.header_chain.height_of_hash_canonical_only(hash);
                                if oneshot.send(height).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::SubscribeGossip(request) => {
                                let (req, oneshot) = request.into_values();
                                let recv = self
                                    .peer_map
                                    .subscribe_to_gossip(req.scripts, req.txins, req.everything)
                                    .await;
                                if oneshot.send(recv).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::UnsubscribeGossip => {
                                self.peer_map.unsubscribe_from_gossip();
                            }
                            ClientMessage::NoOp => (),
                        }
                    }
                }
                _ = interval.tick() => (),
            }
        }
    }

    // Connect to a new peer if we are not connected to enough
    async fn dispatch(&mut self) -> Result<(), NodeError> {
        self.peer_map.clean();
        let live = self.peer_map.live();
        let required = self.next_required_peers();
        // Find more peers when lower than the desired threshold.
        if live < required {
            self.dialog.send_warning(Warning::NeedConnections {
                connected: live,
                required,
            });
            // With a whitelist only, an exhausted list is a wait, not an end:
            // the trusted peers are tried again after a delay. With nothing
            // configured there is nothing to wait for.
            let address = match self.peer_map.next_peer().await {
                Some(address) => address,
                None if self.peer_map.whitelist_only && self.peer_map.has_trusted_peers() => {
                    return Ok(())
                }
                None => return Err(NodeError::NoReachablePeers),
            };
            if self.peer_map.dispatch(address).await.is_err() {
                self.dialog.send_warning(Warning::ConnectionFailed(
                    ConnectionFailure::CouldNotConnect,
                ));
            }
        }
        if self.peer_map.needs_gossip_listener() {
            if let Some(peer) = self.peer_map.gossip_peer().await {
                if self.peer_map.dispatch_gossip(peer).await.is_err() {
                    self.dialog.send_warning(Warning::ConnectionFailed(
                        ConnectionFailure::CouldNotConnect,
                    ));
                }
            }
        }
        Ok(())
    }

    // If there are blocks in the queue, we should request them of a random peer
    fn get_blocks(&mut self) {
        if let Some(block_request) = self.pop_block_queue() {
            crate::debug!("Sending block request to random peer");
            self.peer_map.send_random(block_request);
        }
    }

    // Broadcast transactions according to the configured policy
    async fn broadcast_transaction(&self, broadcast: ClientRequest<Package, Wtxid>) {
        let mut queue = self.peer_map.tx_queue.lock().await;
        let (transaction, oneshot) = broadcast.into_values();
        queue.add_to_queue(transaction, oneshot);
        drop(queue);
        crate::debug!("Announcing the transaction to every peer, each after its own delay");
        self.peer_map.announce_to_all_after_delays();
    }

    // Try to continue with the syncing process
    fn advance_state(&mut self, last_block: &mut LastBlockMonitor) {
        match self.state {
            // This state is updated upon receiving new block headers, and by the
            // client reading enough events for a held header request to go out.
            NodeState::Behind => {
                if let Some(peer) = self.held_header_request {
                    if self.dialog.can_take_header_batch() {
                        self.held_header_request = None;
                        let headers = GetHeadersMessage {
                            version: WTXID_VERSION,
                            locator_hashes: self.chain.header_chain.locators(),
                            stop_hash: BlockHash::all_zeros(),
                        };
                        self.peer_map
                            .send_message(peer, MainThreadMessage::GetHeaders(headers));
                    }
                }
            }
            NodeState::HeadersSynced => {
                if self.headers_only_sync {
                    self.state = NodeState::FiltersSynced;
                    self.headers_only_sync = false;
                    let tip = self.chain.header_chain.height();
                    self.chain.header_chain.assume_checked_to(tip);
                    self.emit_sync_complete();
                } else if self.chain.is_cf_headers_synced() {
                    self.state = NodeState::FilterHeadersSynced;
                }
            }
            NodeState::FilterHeadersSynced => {
                if self.chain.is_filters_synced() {
                    self.state = NodeState::FiltersSynced;
                    self.emit_sync_complete();
                } else if self.filter_downloads == FilterDownloads::Paused {
                    if let Some(next_filters) = self.next_filter_request() {
                        self.peer_map.send_random(next_filters);
                    }
                }
            }
            NodeState::FiltersSynced => {
                if last_block.stale() {
                    self.dialog.send_warning(Warning::PotentialStaleTip);
                    crate::debug!("Disconnecting from remote nodes to find new connections");
                    self.peer_map.broadcast(MainThreadMessage::Disconnect);
                    last_block.reset();
                }
            }
        }
    }

    fn emit_sync_complete(&self) {
        let update = SyncUpdate::new(
            Checkpoint::new(
                self.chain.header_chain.height(),
                self.chain.header_chain.tip_hash(),
            ),
            self.chain.last_ten(),
        );
        self.dialog.send_event(Event::FiltersSynced(update));
    }

    // When syncing headers we are only interested in one peer to start
    fn next_required_peers(&self) -> PeerRequirement {
        match self.state {
            NodeState::Behind => 1,
            _ => self.required_peers,
        }
    }

    // After we receiving some chain-syncing message, we decide what chain of data needs to be
    // requested next.
    fn next_stateful_message(&mut self) -> Option<MainThreadMessage> {
        if self.state == NodeState::Behind {
            let headers = GetHeadersMessage {
                version: WTXID_VERSION,
                locator_hashes: self.chain.header_chain.locators(),
                stop_hash: BlockHash::all_zeros(),
            };
            return Some(MainThreadMessage::GetHeaders(headers));
        }
        if self.headers_only_sync {
            return None;
        }
        if !self.chain.is_cf_headers_synced() {
            return Some(MainThreadMessage::GetFilterHeaders(
                self.chain.next_cf_header_message(),
            ));
        } else if !self.chain.is_filters_synced() {
            return self.next_filter_request();
        }
        None
    }

    fn next_filter_request(&mut self) -> Option<MainThreadMessage> {
        if !self.dialog.can_fit_filter_batch() {
            self.filter_downloads = FilterDownloads::Paused;
            return None;
        }
        self.filter_downloads = FilterDownloads::Running;
        Some(MainThreadMessage::GetFilters(
            self.chain.next_filter_message(),
        ))
    }

    // We accepted a handshake with a peer but we may disconnect if they do not support CBF
    async fn handle_version(
        &mut self,
        nonce: PeerId,
        version_message: VersionMessage,
    ) -> Result<MainThreadMessage, NodeError> {
        if version_message.version < WTXID_VERSION {
            self.dialog.send_warning(Warning::ConnectionFailed(
                ConnectionFailure::UnsupportedVersion,
            ));
            self.peer_map.ban(nonce).await;
            return Ok(MainThreadMessage::Disconnect);
        }
        match self.state {
            NodeState::Behind => (),
            _ => {
                if !serves_filters(version_message.services) {
                    self.dialog.send_warning(Warning::ConnectionFailed(
                        ConnectionFailure::NoCompactFilters,
                    ));
                    self.peer_map.ban(nonce).await;
                    return Ok(MainThreadMessage::Disconnect);
                }
            }
        }
        self.peer_map.tried(nonce).await;
        // First we signal for ADDRV2 support
        self.peer_map
            .send_message(nonce, MainThreadMessage::SendAddrV2);
        // Then for BIP 339 witness transaction broadcast
        self.peer_map
            .send_message(nonce, MainThreadMessage::WtxidRelay);
        self.peer_map.send_message(nonce, MainThreadMessage::Verack);
        if self.state != NodeState::Behind {
            self.peer_map
                .send_message(nonce, MainThreadMessage::SendHeaders);
        }
        // Request peer addresses unless restricted to the whitelist only.
        if !self.peer_map.whitelist_only {
            crate::debug!("Requesting new addresses");
            self.peer_map
                .send_message(nonce, MainThreadMessage::GetAddr);
        }
        // Inform the user we are connected to all required peers
        if self.peer_map.live().eq(&self.required_peers) {
            self.dialog.send_info(Info::ConnectionsMet);
        }
        // Even if we start the node as caught up in terms of height, we need to check for reorgs. So we can send this unconditionally.
        let next_headers = GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        };
        Ok(MainThreadMessage::GetHeaders(next_headers))
    }

    // We always send headers to our peers, so our next message depends on our state
    async fn handle_headers(
        &mut self,
        peer_id: PeerId,
        headers: Vec<Header>,
    ) -> Option<MainThreadMessage> {
        // A full batch can only say the peer has more; when every header in
        // it is already known (another peer sent the same batch first) the
        // sync is not over.
        let full_batch = headers.len() >= crate::network::reader::MAX_HEADERS;
        let chain = &mut self.chain;
        match chain.sync_chain(headers) {
            Ok(effect) => match effect {
                HeaderSyncEffect::Added => {
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                }
                HeaderSyncEffect::Empty => {
                    if self.state == NodeState::Behind && !full_batch {
                        self.state = NodeState::HeadersSynced;
                        self.peer_map
                            .send_message(peer_id, MainThreadMessage::SendHeaders);
                    }
                }
                HeaderSyncEffect::Reorg(reorgs) => {
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                    self.block_queue.remove(&reorgs);
                    // The disputed request is gone with the chain it was about.
                    self.close_dispute();
                }
            },
            Err(_) => {
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(Misbehavior::InvalidHeaders));
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        }
        match self.next_stateful_message() {
            Some(MainThreadMessage::GetHeaders(_)) if !self.dialog.can_take_header_batch() => {
                self.held_header_request = Some(peer_id);
                None
            }
            next => next,
        }
    }

    // Compact filter headers may result in a number of outcomes, including the need to audit filters.
    async fn handle_cf_headers(
        &mut self,
        peer_id: PeerId,
        cf_headers: CFHeaders,
    ) -> Option<MainThreadMessage> {
        let group = self.peer_map.net_group(peer_id)?;
        match self.chain.sync_cf_headers(peer_id, group, cf_headers) {
            Ok(potential_message) => match potential_message {
                CFHeaderChanges::AddedToQueue => None,
                CFHeaderChanges::Extended => {
                    self.close_dispute();
                    self.next_stateful_message()
                }
                CFHeaderChanges::Disputed { height, block_hash } => {
                    self.open_dispute(height, block_hash);
                    None
                }
                CFHeaderChanges::DisagreedWithAgreed { height } => {
                    self.drop_peer(
                        peer_id,
                        height,
                        "disagreed with filter headers enough peers had already agreed on",
                        false,
                    )
                    .await;
                    None
                }
            },
            Err(e) => {
                let misbehavior = match e {
                    CFHeaderSyncError::UnrequestedStophash => Misbehavior::UnsolicitedMessage,
                    _ => Misbehavior::InvalidFilterHeaders,
                };
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(misbehavior));
                self.peer_map.ban(peer_id).await;
                self.peer_map
                    .send_message(peer_id, MainThreadMessage::Disconnect);
                None
            }
        }
    }

    // Handle a new compact block filter
    async fn handle_filter(
        &mut self,
        peer_id: PeerId,
        filter: CFilter,
    ) -> Option<MainThreadMessage> {
        // A filter for the disputed block is evidence, not part of the sync.
        if let Some(dispute) = self.dispute.as_mut() {
            if dispute.block_hash == filter.block_hash {
                dispute.filters.insert(peer_id, filter.filter);
                return None;
            }
        }
        // One answering a dispute that has since moved or settled is late
        // evidence; without this it would look unrequested and cost the peer
        // its connection.
        if self.recent_disputes.contains(&filter.block_hash)
            && !self.chain.has_filter_commitment(filter.block_hash)
        {
            return None;
        }
        match self.chain.sync_filter(filter) {
            Ok(potential_message) => {
                let FilterCheck { was_last_in_batch } = potential_message;
                if was_last_in_batch && !self.chain.is_filters_synced() {
                    return self.next_filter_request();
                }
                None
            }
            Err(e) => {
                let misbehavior = match e {
                    CFilterSyncError::UnrequestedStophash => Misbehavior::UnsolicitedMessage,
                    _ => Misbehavior::InvalidFilter,
                };
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(misbehavior));
                self.peer_map.ban(peer_id).await;
                Some(MainThreadMessage::Disconnect)
            }
        }
    }

    // Scan a block for transactions.
    async fn handle_block(&mut self, peer_id: PeerId, block: Block) -> Option<MainThreadMessage> {
        let block_hash = block.block_hash();
        let height = match self.chain.header_chain.height_of_hash(block_hash) {
            Some(height) => height,
            None => {
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(Misbehavior::UnknownBlock));
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        };
        if !block.check_merkle_root() {
            self.dialog
                .send_warning(Warning::PeerMisbehaved(Misbehavior::InvalidMerkleRoot));
            self.peer_map.ban(peer_id).await;
            return Some(MainThreadMessage::Disconnect);
        }
        if let Some(dispute) = self.dispute.as_mut() {
            if dispute.block_hash == block_hash && dispute.block.is_none() {
                dispute.block = Some(block.clone());
            }
        }
        let process_block_response = self.block_queue.process_block(&block_hash);
        match process_block_response {
            ProcessBlockResponse::Accepted { block_recipient } => {
                self.dialog
                    .send_info(Info::BlockReceived(block.block_hash()));
                let send_err = block_recipient
                    .send(Ok(IndexedBlock::new(height, block)))
                    .is_err();
                if send_err {
                    self.dialog.send_warning(Warning::ChannelDropped);
                };
            }
            ProcessBlockResponse::LateResponse => {
                crate::debug!(format!(
                    "Peer {} responded late to a request for hash {}",
                    peer_id, block_hash
                ));
            }
            ProcessBlockResponse::UnknownHash => {
                crate::debug!(format!(
                    "Peer {} responded with an irrelevant block",
                    peer_id
                ));
            }
        }
        None
    }

    // The block queue holds all the block hashes we may be interested in
    fn pop_block_queue(&mut self) -> Option<MainThreadMessage> {
        if matches!(
            self.state,
            NodeState::FilterHeadersSynced | NodeState::FiltersSynced
        ) || self.dispute.is_some()
        {
            let next_block = self.block_queue.pop();
            return next_block
                .map(|(hash, block_type)| MainThreadMessage::GetBlock(hash, block_type));
        }
        None
    }

    // A peer announced new blocks with an `inv` instead of `headers`. Bitcoin Core
    // falls back to inv-of-tip, even after BIP-130 `sendheaders`, when more than
    // eight blocks connect in a single announcement round or when a block queued
    // for announcement was reorganized away. Probe the announcing peer with
    // `getheaders` and let the response drive any state changes through the usual
    // `handle_headers` path. Deliberately no `NodeState` mutation, no filter queue
    // changes, no tip assumption, and no `LastBlockMonitor` reset on the inv itself.
    fn handle_inventory_blocks(&mut self, blocks: Vec<BlockHash>) -> Option<MainThreadMessage> {
        // A header sync is already in progress.
        if self.state == NodeState::Behind {
            return None;
        }
        if blocks
            .into_iter()
            .all(|block| self.chain.header_chain.contains(block))
        {
            return None;
        }
        let next_headers = GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        };
        Some(MainThreadMessage::GetHeaders(next_headers))
    }

    // Peers disagree on the filter header at `height`. Ask for the block and for each
    // candidate's filter of it; the block's output scripts then show who left something out.
    fn open_dispute(&mut self, height: u32, block_hash: BlockHash) {
        if self
            .dispute
            .as_ref()
            .is_some_and(|d| d.block_hash != block_hash)
        {
            self.close_dispute();
        }
        if self.dispute.is_none() {
            let (tx, rx) = oneshot::channel();
            self.block_queue
                .add(ClientRequest::new((block_hash, None), tx));
            self.dispute = Some(Dispute {
                height,
                block_hash,
                block: None,
                filters: HashMap::new(),
                asked: Instant::now(),
                phase: DisputePhase::Collecting,
                _block_rx: rx,
            });
            self.dialog.send_info(Info::FilterDisputeOpened(height));
        }
        let request = GetCFilters {
            filter_type: self.chain.filter_type_byte(),
            start_height: height,
            stop_hash: block_hash,
        };
        let Some(dispute) = self.dispute.as_mut() else {
            return;
        };
        // One filter per candidate is enough: every peer behind a candidate committed to the
        // same filter hash. Peers not yet asked get the request so a late answer is covered.
        let peers: Vec<PeerId> = self
            .chain
            .candidates()
            .iter()
            .filter_map(|c| c.peers.first().map(|(id, _)| *id))
            .collect();
        let mut sent = false;
        for id in peers {
            if !dispute.filters.contains_key(&id) {
                self.peer_map
                    .send_message(id, MainThreadMessage::GetFilters(request.clone()));
                sent = true;
            }
        }
        if sent {
            dispute.asked = Instant::now();
        }
    }

    // End the dispute and remember its block, so a filter still on its way for it is
    // recognised as late evidence rather than an unrequested message.
    fn close_dispute(&mut self) {
        if let Some(d) = self.dispute.take() {
            if self.recent_disputes.len() >= RECENT_DISPUTES {
                self.recent_disputes.pop_front();
            }
            self.recent_disputes.push_back(d.block_hash);
        }
    }

    // Move an open dispute along: judge the candidates once the block and their filters are in,
    // ask the client when the block cannot decide, fall back to the quorum rule.
    async fn advance_dispute(&mut self) {
        let Some(dispute) = self.dispute.as_ref() else {
            return;
        };
        if self.chain.candidates().is_empty() {
            // The request moved on (new tip) and took the candidates with it.
            self.close_dispute();
            return;
        }
        let timeout = self.block_queue.response_timeout() * 2;
        match dispute.phase {
            DisputePhase::Collecting => {
                let Some(block) = dispute.block.clone() else {
                    return;
                };
                let answered = self.chain.candidates().iter().all(|c| {
                    c.peers
                        .iter()
                        .any(|(id, _)| dispute.filters.contains_key(id))
                });
                if !answered && dispute.asked.elapsed() < timeout {
                    return;
                }
                self.judge_by_block(&block).await;
            }
            DisputePhase::AwaitingClient(since) => {
                if since.elapsed() >= CLIENT_VERDICT_TIMEOUT {
                    self.settle_by_quorum().await;
                }
            }
            DisputePhase::Standoff => {
                if self.chain.candidate_with_quorum().is_some() {
                    self.settle_by_quorum().await;
                }
            }
        }
    }

    // The block is in: a candidate whose filter does not hash to the header it sent, or leaves out
    // an output script of the block, lied; its peers are dropped and banned. A candidate whose
    // peers sent no filter in time is dropped without a ban.
    async fn judge_by_block(&mut self, block: &Block) {
        let Some(dispute) = self.dispute.as_ref() else {
            return;
        };
        let (height, block_hash) = (dispute.height, dispute.block_hash);
        let Some(start) = self.chain.request_start_height() else {
            self.close_dispute();
            return;
        };
        let index = (height - start) as usize;
        let mut verdicts: Vec<(usize, &'static str, bool)> = Vec::new();
        for (i, c) in self.chain.candidates().iter().enumerate() {
            let filter = c.peers.iter().find_map(|(id, _)| dispute.filters.get(id));
            let Some(filter) = filter else {
                verdicts.push((i, "sent no filter for the disputed block", false));
                continue;
            };
            let hash = FilterHash::from_raw_hash(sha256d::Hash::hash(filter));
            if c.batch.filter_hash_at(index) != Some(hash) {
                verdicts.push((i, "filter does not hash to the filter header it sent", true));
            } else if !filter_holds_outputs(block, &block_hash, filter) {
                verdicts.push((i, "filter leaves out an output script of the block", true));
            }
        }
        let indexes: Vec<usize> = verdicts.iter().map(|(i, _, _)| *i).collect();
        let reasons: Vec<(usize, &'static str, bool)> = verdicts;
        self.drop_candidates(&indexes, &reasons, height).await;
        self.after_candidates_changed().await;
    }

    // Remove candidates and disconnect their peers, each with its reason; banned when the block
    // proved the lie and the peer is not one the caller configured.
    async fn drop_candidates(
        &mut self,
        indexes: &[usize],
        reasons: &[(usize, &'static str, bool)],
        height: u32,
    ) {
        for (i, reason, ban) in reasons {
            let peers: Vec<PeerId> = self
                .chain
                .candidates()
                .get(*i)
                .map(|c| c.peers.iter().map(|(id, _)| *id).collect())
                .unwrap_or_default();
            for id in peers {
                self.drop_peer(id, height, reason, *ban).await;
            }
        }
        self.chain.remove_candidates(indexes);
    }

    async fn drop_peer(&mut self, id: PeerId, height: u32, reason: &str, ban: bool) {
        let Some((address, port)) = self.peer_map.addr(id) else {
            return;
        };
        let banned = ban && !self.peer_map.is_trusted(id);
        if banned {
            self.peer_map.ban(id).await;
        }
        self.peer_map
            .send_message(id, MainThreadMessage::Disconnect);
        self.dialog.send_warning(Warning::FilterPeerDropped {
            address,
            port,
            height,
            reason: reason.to_owned(),
            banned,
        });
    }

    // After candidates were removed: none left means ask again; one left is accepted when enough
    // peers stand behind it and waits otherwise; several left could not be told apart by the
    // block, so the client gets a look before the quorum rule decides.
    async fn after_candidates_changed(&mut self) {
        let Some(dispute) = self.dispute.as_ref() else {
            return;
        };
        let (height, block_hash) = (dispute.height, dispute.block_hash);
        match self.chain.candidates().len() {
            0 => {
                self.close_dispute();
                self.dialog.send_info(Info::FilterDisputeSettled(height));
                if let Some(message) = self.next_stateful_message() {
                    self.peer_map.broadcast(message);
                }
            }
            1 => {
                self.close_dispute();
                self.dialog.send_info(Info::FilterDisputeSettled(height));
                if let CFHeaderChanges::Extended = self.chain.evaluate_candidates() {
                    if let Some(message) = self.next_stateful_message() {
                        self.peer_map.broadcast(message);
                    }
                }
            }
            _ => {
                let Some(block) = dispute.block.clone() else {
                    self.close_dispute();
                    return;
                };
                let candidates: Vec<FilterCandidate> = self
                    .chain
                    .candidates()
                    .iter()
                    .map(|c| FilterCandidate {
                        peers: c
                            .peers
                            .iter()
                            .filter_map(|(id, _)| self.peer_map.addr(*id))
                            .collect(),
                        filter: c
                            .peers
                            .iter()
                            .find_map(|(id, _)| dispute.filters.get(id))
                            .cloned()
                            .unwrap_or_default(),
                    })
                    .collect();
                self.dialog.send_event(Event::FilterDispute(FilterDispute {
                    height,
                    block_hash,
                    block,
                    candidates,
                }));
                if let Some(d) = self.dispute.as_mut() {
                    d.phase = DisputePhase::AwaitingClient(Instant::now());
                }
            }
        }
    }

    // The client's verdict on the candidates the block could not tell apart.
    async fn settle_from_client(&mut self, block_hash: BlockHash, dishonest: Vec<usize>) {
        let Some(dispute) = self.dispute.as_ref() else {
            return;
        };
        if dispute.block_hash != block_hash
            || !matches!(dispute.phase, DisputePhase::AwaitingClient(_))
        {
            return;
        }
        let height = dispute.height;
        let reasons: Vec<(usize, &'static str, bool)> = dishonest
            .iter()
            .filter(|i| **i < self.chain.candidates().len())
            .map(|i| (*i, "filter leaves out an input script of the block", true))
            .collect();
        let indexes: Vec<usize> = reasons.iter().map(|(i, _, _)| *i).collect();
        self.drop_candidates(&indexes, &reasons, height).await;
        match self.chain.candidates().len() {
            0 | 1 => self.after_candidates_changed().await,
            _ => self.settle_by_quorum().await,
        }
    }

    // Candidates the block could not tell apart: the one enough peers (from distinct network
    // groups when required) stand behind wins and the others are disconnected, not banned. With
    // no such candidate the dispute stands until more peers answer.
    async fn settle_by_quorum(&mut self) {
        let Some(dispute) = self.dispute.as_ref() else {
            return;
        };
        let height = dispute.height;
        match self.chain.candidate_with_quorum() {
            Some(winner) => {
                let losers: Vec<usize> = (0..self.chain.candidates().len())
                    .filter(|i| *i != winner)
                    .collect();
                let reasons: Vec<(usize, &'static str, bool)> = losers
                    .iter()
                    .map(|i| {
                        (
                            *i,
                            "disagreed with the agreeing peers; could not be checked against the block",
                            false,
                        )
                    })
                    .collect();
                self.drop_candidates(&losers, &reasons, height).await;
                self.close_dispute();
                self.dialog.send_info(Info::FilterDisputeSettled(height));
                if let CFHeaderChanges::Extended = self.chain.evaluate_candidates() {
                    if let Some(message) = self.next_stateful_message() {
                        self.peer_map.broadcast(message);
                    }
                }
            }
            None => {
                if let Some(d) = self.dispute.as_mut() {
                    if d.phase != DisputePhase::Standoff {
                        d.phase = DisputePhase::Standoff;
                        self.dialog
                            .send_warning(Warning::FilterHeadersDisputed { height });
                    }
                }
            }
        }
    }

    // Clear the filter hash cache and redownload the filters.
    fn rescan(&mut self, height_opt: Option<u32>) -> Option<MainThreadMessage> {
        match self.state {
            NodeState::Behind => None,
            NodeState::HeadersSynced => None,
            _ => {
                self.headers_only_sync = false;
                self.chain.clear_filters();
                if let Some(height) = height_opt {
                    self.chain.header_chain.assume_checked_to(height);
                }
                if !self.chain.is_cf_headers_synced() {
                    self.state = NodeState::HeadersSynced;
                    Some(MainThreadMessage::GetFilterHeaders(
                        self.chain.next_cf_header_message(),
                    ))
                } else {
                    self.state = NodeState::FilterHeadersSynced;
                    self.next_filter_request()
                }
            }
        }
    }
}

// Whether a peer can serve this node after the first header sync: compact
// filters, and blocks either from the whole chain (NODE_NETWORK) or from the
// last 288 (NODE_NETWORK_LIMITED, a pruned node), which covers the blocks a
// synced node asks for.
fn serves_filters(services: ServiceFlags) -> bool {
    services.has(ServiceFlags::COMPACT_FILTERS)
        && (services.has(ServiceFlags::NETWORK) || services.has(ServiceFlags::NETWORK_LIMITED))
}

#[cfg(test)]
mod tests {
    use bitcoin::bip158::BlockFilterWriter;
    use bitcoin::constants::genesis_block;
    use bitcoin::Network;

    use super::filter_holds_outputs;

    #[test]
    fn a_pruned_node_serving_filters_is_kept() {
        use bitcoin::p2p::ServiceFlags;
        let cf = ServiceFlags::COMPACT_FILTERS;
        assert!(super::serves_filters(ServiceFlags::NETWORK | cf));
        assert!(super::serves_filters(ServiceFlags::NETWORK_LIMITED | cf));
        assert!(!super::serves_filters(ServiceFlags::NETWORK));
        assert!(!super::serves_filters(cf));
    }

    #[test]
    fn a_filter_whose_element_count_overflows_holds_no_output() {
        let block = genesis_block(Network::Regtest);
        let mut filter = vec![0xff; 9];
        filter.extend_from_slice(&[0xab; 8]);
        assert!(!filter_holds_outputs(&block, &block.block_hash(), &filter));
    }

    #[test]
    fn a_filter_that_leaves_an_output_out_is_caught_by_the_block() {
        let block = genesis_block(Network::Regtest);
        let hash = block.block_hash();
        let mut honest = Vec::new();
        {
            let mut writer = BlockFilterWriter::new(&mut honest, &block);
            writer.add_output_scripts();
            writer.finish().unwrap();
        }
        assert!(filter_holds_outputs(&block, &hash, &honest));
        // A filter of some other script set, keyed by the same block.
        let mut lying = Vec::new();
        {
            let mut writer = BlockFilterWriter::new(&mut lying, &block);
            writer.add_element(b"not the coinbase output");
            writer.finish().unwrap();
        }
        assert!(!filter_holds_outputs(&block, &hash, &lying));
        assert!(!filter_holds_outputs(&block, &hash, &[]));
    }

    #[tokio::test]
    async fn the_filter_quorum_is_separate_from_the_connection_count() {
        use crate::chain::NetGroup;
        use crate::Builder;
        use bitcoin::p2p::address::AddrV2;
        use std::net::Ipv4Addr;
        // Four connections, two must agree: one answer alone is not enough,
        // two agreeing answers are, so the node need not wait for all four.
        let (node, _client) = Builder::new(Network::Regtest)
            .required_peers(4)
            .filter_quorum(2)
            .build();
        let group = |n: u8| NetGroup::of(&AddrV2::Ipv4(Ipv4Addr::new(10, n, 0, 1)));
        assert_eq!(node.required_peers, 4);
        let one = [(crate::network::PeerId(1), group(1))];
        let two = [
            (crate::network::PeerId(1), group(1)),
            (crate::network::PeerId(2), group(2)),
        ];
        assert!(!node.chain.agreements().enough_agree(&one));
        assert!(node.chain.agreements().enough_agree(&two));
        // A quorum above the connection count is clamped to it.
        let (node, _client) = Builder::new(Network::Regtest)
            .required_peers(2)
            .filter_quorum(9)
            .build();
        assert!(node.chain.agreements().enough_agree(&two));
    }
}
