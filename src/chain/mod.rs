//! Structures and checkpoints related to the blockchain.
//!
//! Notably, [`Checkpoint`] and [`Snapshot`] describe a known chain state with significant work, so Kyoto nodes do not have to sync from genesis.
pub(crate) mod block_queue;
#[allow(clippy::module_inception)]
pub(crate) mod chain;
/// Errors associated with the blockchain representation.
#[allow(dead_code)]
pub(crate) mod error;
pub(crate) mod graph;

use std::collections::VecDeque;

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::constants::{genesis_block, SUBSIDY_HALVING_INTERVAL};
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::Amount;
use bitcoin::{
    bip158::BlockFilter, block::Header, p2p::message_filter::CFHeaders, params::Params, BlockHash,
    FilterHash, FilterHeader, Network, ScriptBuf, Target, Work,
};

use crate::error::SnapshotError;
use crate::network::PeerId;
use bitcoin::p2p::address::AddrV2;

const MAX_PREV_STOP_HASHES: usize = 3;

/// A block header with associated height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IndexedHeader {
    /// The height in the blockchain for this header.
    pub height: u32,
    /// The block header.
    pub header: Header,
}

impl IndexedHeader {
    pub(crate) fn new(height: u32, header: Header) -> Self {
        Self { height, header }
    }
}

impl IndexedHeader {
    /// The block hash associated with this header.
    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    /// The previous block hash.
    pub fn prev_blockhash(&self) -> BlockHash {
        self.header.prev_blockhash
    }
}

#[derive(Debug, Clone)]
pub(crate) enum HeaderSyncEffect {
    Added,
    Empty,
    Reorg(Vec<BlockHash>),
}

/// Changes applied to the chain of block headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockHeaderChanges {
    /// A block was connected to the tip of the chain.
    Connected(IndexedHeader),
    /// Blocks were reorganized and a new chain of most work was selected.
    Reorganized {
        /// Newly accepted blocks from the chain of most work.
        accepted: Vec<IndexedHeader>,
        /// Blocks that were removed from the chain.
        reorganized: Vec<IndexedHeader>,
    },
    /// A peer proposed a block that is not on the chain of most work.
    ForkAdded(IndexedHeader),
}

/// A previous chain state to start the sync from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainState {
    /// A contiguous chain of headers, starting from its first header.
    Snapshot(Snapshot),
    /// A single checkpoint to start the sync _strictly after_.
    ///
    /// Note that no reorganizations can be reported. Furthermore,
    /// the difficulty validity cannot be audited when using this
    /// option. It is preferable to use [`Self::Snapshot`] instead.
    Checkpoint(Checkpoint),
}

/// A known block hash in the chain of most work.
///
/// The node will be unable to validate the difficulty
/// of incoming blocks when using this type. Prefer [`Snapshot`]
/// whenever possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Checkpoint {
    /// The index of the block hash.
    height: u32,
    /// The Bitcoin block hash expected at this height
    hash: BlockHash,
}

impl Checkpoint {
    /// Create a new checkpoint from a known checkpoint of significant work.
    pub fn new(height: u32, hash: BlockHash) -> Self {
        Checkpoint { height, hash }
    }

    /// The index of the block hash.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The Bitcoin block hash expected at this height
    pub fn block_hash(&self) -> BlockHash {
        self.hash
    }
}

impl From<(u32, BlockHash)> for Checkpoint {
    fn from(value: (u32, BlockHash)) -> Self {
        Checkpoint::new(value.0, value.1)
    }
}

/// A contiguous chain of block headers to start the sync from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot(Vec<IndexedHeader>);

impl Snapshot {
    /// Build a snapshot from headers ordered by height.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError::Empty`] if `headers` is empty. Use [`Snapshot::genesis`] to
    /// start from the genesis block instead.
    ///
    /// Returns [`SnapshotError::NotContiguous`] if any header does not directly extend the one
    /// before it, either by height or by previous block hash.
    pub fn new(headers: impl IntoIterator<Item = IndexedHeader>) -> Result<Self, SnapshotError> {
        let headers: Vec<IndexedHeader> = headers.into_iter().collect();
        if headers.is_empty() {
            return Err(SnapshotError::Empty);
        }
        if let Some(pair) = headers.windows(2).find(|pair| {
            pair[0].height.checked_add(1) != Some(pair[1].height)
                || pair[1].header.prev_blockhash != pair[0].block_hash()
        }) {
            return Err(SnapshotError::NotContiguous {
                height: pair[1].height,
            });
        }
        Ok(Self(headers))
    }

    /// A single-header snapshot for the given network.
    pub fn genesis(network: Network) -> Self {
        let header = genesis_block(network).header;
        Self(vec![IndexedHeader { height: 0, header }])
    }

    /// Starting height of a contiguous chain of headers.
    pub fn start_height(&self) -> u32 {
        self.0[0].height
    }

    /// The headers of the snapshot, ordered by height.
    pub fn headers(&self) -> &[IndexedHeader] {
        &self.0
    }

    pub(crate) fn into_headers(self) -> Vec<IndexedHeader> {
        self.0
    }

    /// One block before the activation of the segwit softfork.
    ///
    /// # Note
    ///
    /// This snapshot is only available on the Bitcoin network (`main`, "mainnet").
    pub fn segwit_activation() -> Self {
        let header: Header = deserialize_hex("02000020ca03823ead70b2a2449e591c1c3bebd8eb0bbab788ec3b000000000000000000c923486e8a03e68504dd59c81a3b942a431eb0c6298592b0000986409f6722ff73319e59e0300118194e0e38").unwrap();
        Self(vec![IndexedHeader {
            height: 481_823,
            header,
        }])
    }

    /// One block before the activation of the taproot softfork.
    ///
    /// # Note
    ///
    /// This snapshot is only available on the Bitcoin network (`main`, "mainnet").
    pub fn taproot_activation() -> Self {
        let header: Header = deserialize_hex("0400002065599564ed457e14bfebfcc1cc10f2e379cdf2f903350400000000000000000067656e12001e5ca785a486868b0af7e5fbb561fbb091492fcad0ceda2db663872a979061cffe0c17b2d340ce").unwrap();
        Self(vec![IndexedHeader {
            height: 709_631,
            header,
        }])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FilterCommitment {
    pub header: FilterHeader,
    pub filter_hash: FilterHash,
}

/// The part of a peer's address that places it with its neighbours: the /16
/// of an IPv4 address, the /32 of an IPv6 address, one group for every onion
/// address, and the whole address for anything else. Onion addresses cost an
/// attacker nothing, so any number of them may be one operator. Two peers in
/// one group are likely one operator, so a quorum that must span groups is
/// not met by two addresses in one data centre.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NetGroup(Vec<u8>);

impl NetGroup {
    pub(crate) fn of(addr: &AddrV2) -> Self {
        match addr {
            AddrV2::Ipv4(ip) => NetGroup(ip.octets()[..2].to_vec()),
            AddrV2::Ipv6(ip) => NetGroup(ip.octets()[..4].to_vec()),
            AddrV2::TorV2(b) => NetGroup(b.to_vec()),
            AddrV2::TorV3(_) => NetGroup(vec![3]),
            AddrV2::I2p(b) => NetGroup(b.to_vec()),
            AddrV2::Cjdns(ip) => NetGroup(ip.octets().to_vec()),
            AddrV2::Unknown(id, b) => {
                let mut v = vec![*id];
                v.extend_from_slice(b);
                NetGroup(v)
            }
        }
    }
}

/// One distinct `cfheaders` answer to the current request and the peers that
/// sent it. Peers that agree share a candidate; a disagreement is two or more
/// candidates, settled by checking the block at the first height they differ.
#[derive(Debug, Clone)]
pub(crate) struct Candidate {
    pub peers: Vec<(PeerId, NetGroup)>,
    pub batch: CFHeaderBatch,
}

#[derive(Debug, Clone)]
pub(crate) struct FilterRequestState {
    pub last_filter_request: Option<FilterRequest>,
    pub last_filter_header_request: Option<FilterHeaderRequest>,
    pub candidates: Vec<Candidate>,
    pub agreement_state: FilterHeaderAgreements,
    prev_cf_header_stop_hashes: VecDeque<BlockHash>,
}

impl FilterRequestState {
    pub(crate) fn new(required: u8, distinct_groups: bool) -> Self {
        Self {
            last_filter_request: None,
            last_filter_header_request: None,
            candidates: Vec::new(),
            agreement_state: FilterHeaderAgreements::new(required, distinct_groups),
            prev_cf_header_stop_hashes: VecDeque::new(),
        }
    }

    pub(crate) fn push_stop_hash(&mut self, hash: BlockHash) {
        if self.prev_cf_header_stop_hashes.contains(&hash) {
            return;
        }
        if self.prev_cf_header_stop_hashes.len() >= MAX_PREV_STOP_HASHES {
            self.prev_cf_header_stop_hashes.pop_front();
        }
        self.prev_cf_header_stop_hashes.push_back(hash);
    }

    pub(crate) fn was_recently_requested(&self, hash: &BlockHash) -> bool {
        self.prev_cf_header_stop_hashes.contains(hash)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FilterRequest {
    pub next_height: u32,
    pub stop_height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FilterHeaderRequest {
    pub start_height: u32,
    pub stop_hash: BlockHash,
    pub expected_prev_filter_header: Option<FilterHeader>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FilterHeaderAgreements {
    required: u8,
    distinct_groups: bool,
}

impl FilterHeaderAgreements {
    pub(crate) fn new(required: u8, distinct_groups: bool) -> Self {
        Self {
            required,
            distinct_groups,
        }
    }

    /// Whether these peers are enough to agree a batch: `required` of them,
    /// counted by network group when groups must be distinct.
    pub(crate) fn enough_agree(&self, peers: &[(PeerId, NetGroup)]) -> bool {
        let count = if self.distinct_groups {
            peers
                .iter()
                .map(|(_, group)| group)
                .collect::<std::collections::HashSet<_>>()
                .len()
        } else {
            peers.len()
        };
        count >= self.required as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CFHeaderChanges {
    AddedToQueue,
    Extended,
    /// Peers sent different filter headers for the current request. `height`
    /// is the first height whose filter hash they disagree on; the block there
    /// decides who was wrong.
    Disputed {
        height: u32,
        block_hash: BlockHash,
    },
    /// A peer answered a request enough peers had already agreed, with a
    /// different filter hash at `height`.
    DisagreedWithAgreed {
        height: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CFHeaderBatch {
    inner: Vec<FilterCommitment>,
    prev_filter_header: FilterHeader,
    stop_hash: BlockHash,
}

impl CFHeaderBatch {
    pub(crate) fn new(batch: CFHeaders) -> Self {
        let mut headers: Vec<FilterCommitment> = vec![];
        let mut prev_header = batch.previous_filter_header;
        for hash in batch.filter_hashes {
            let next_header = hash.filter_header(&prev_header);
            headers.push(FilterCommitment {
                header: next_header,
                filter_hash: hash,
            });
            prev_header = next_header;
        }
        Self {
            inner: headers,
            prev_filter_header: batch.previous_filter_header,
            stop_hash: batch.stop_hash,
        }
    }

    fn prev_header(&self) -> &FilterHeader {
        &self.prev_filter_header
    }

    fn stop_hash(&self) -> BlockHash {
        self.stop_hash
    }

    fn len(&self) -> u32 {
        self.inner.len() as u32
    }

    /// The filter hash at `index` into the batch.
    pub(crate) fn filter_hash_at(&self, index: usize) -> Option<FilterHash> {
        self.inner.get(index).map(|c| c.filter_hash)
    }

    fn take_inner(&mut self) -> Vec<FilterCommitment> {
        core::mem::take(&mut self.inner)
    }
}

impl From<CFHeaders> for CFHeaderBatch {
    fn from(val: CFHeaders) -> Self {
        CFHeaderBatch::new(val)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FilterCheck {
    // This filter was for the `stop_hash`
    pub(crate) was_last_in_batch: bool,
}

/// Whether a basic filter's element count is below 2^32, as BIP 158 requires.
/// rust-bitcoin's matcher multiplies the count by M (784,931) unchecked, so a
/// larger count panics in a build with overflow checks and gives an arbitrary
/// answer without them; it must not reach the matcher.
pub(crate) fn element_count_fits(filter: &[u8]) -> bool {
    bitcoin::consensus::deserialize_partial::<bitcoin::VarInt>(filter)
        .map_or(true, |(n, _)| n.0 < 1 << 32)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Filter {
    filter_hash: FilterHash,
    block_hash: BlockHash,
    block_filter: BlockFilter,
}

#[allow(dead_code)]
impl Filter {
    pub fn new(contents: Vec<u8>, block_hash: BlockHash) -> Self {
        let hash = sha256d::Hash::hash(&contents);
        let filter_hash = FilterHash::from_raw_hash(hash);
        let block_filter = BlockFilter::new(&contents);
        Self {
            filter_hash,
            block_hash,
            block_filter,
        }
    }

    pub fn filter_hash(&self) -> &FilterHash {
        &self.filter_hash
    }

    pub fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    /// Whether the filter may hold any of `scripts`. A filter that cannot be
    /// read counts as a match, so the block is fetched and checked rather than
    /// skipped: a miss can hide a transaction, a false match costs one block.
    pub fn contains_any<'a>(&'a self, scripts: impl IntoIterator<Item = &'a ScriptBuf>) -> bool {
        !element_count_fits(&self.block_filter.content)
            || self
                .block_filter
                .match_any(
                    &self.block_hash,
                    scripts.into_iter().map(|script| script.to_bytes()),
                )
                .unwrap_or(true)
    }

    pub fn into_filter(self) -> BlockFilter {
        self.block_filter
    }

    pub fn contents(self) -> Vec<u8> {
        self.block_filter.content
    }
}

impl crate::EstimateMemoryExt for crate::IndexedFilter {
    fn estimate_size(&self) -> usize {
        std::mem::size_of::<Self>() + self.filter.block_filter.content.capacity()
    }
}

// Attributes of a height in the Bitcoin blockchain.
trait HeightExt: Clone + Copy + std::hash::Hash + PartialEq + Eq + PartialOrd + Ord {
    fn increment(&self) -> Self;

    fn from_u64_checked(height: u64) -> Option<Self>;

    fn is_adjustment_multiple(&self, params: impl AsRef<Params>) -> bool;
}

impl HeightExt for u32 {
    fn increment(&self) -> Self {
        self + 1
    }

    fn is_adjustment_multiple(&self, params: impl AsRef<Params>) -> bool {
        *self as u64 % params.as_ref().difficulty_adjustment_interval() == 0
    }

    fn from_u64_checked(height: u64) -> Option<Self> {
        height.try_into().ok()
    }
}

trait ZerolikeExt {
    fn zero() -> Self;
}

impl ZerolikeExt for Work {
    fn zero() -> Self {
        Self::from_be_bytes([0; 32])
    }
}

trait HeaderValidationExt {
    // Headers are logically connected.
    fn connected(&self) -> bool;
    // Each header passes its own work target.
    fn passes_own_pow(&self) -> bool;
    // Targets do not change out of the acceptable range.
    fn bits_adhere_transition_threshold(&self, params: impl AsRef<Params>) -> bool;
}

impl HeaderValidationExt for &[Header] {
    fn connected(&self) -> bool {
        self.iter()
            .zip(self.iter().skip(1))
            .all(|(first, second)| first.block_hash().eq(&second.prev_blockhash))
    }

    fn passes_own_pow(&self) -> bool {
        !self.iter().any(|header| {
            let target = header.target();
            let valid_pow = header.validate_pow(target);
            valid_pow.is_err()
        })
    }

    fn bits_adhere_transition_threshold(&self, params: impl AsRef<Params>) -> bool {
        let params = params.as_ref();
        if params.allow_min_difficulty_blocks {
            return true;
        }
        self.iter().zip(self.iter().skip(1)).all(|(first, second)| {
            let transition = Target::from_compact(first.bits).max_transition_threshold(params);
            Target::from_compact(second.bits).le(&transition)
        })
    }
}

// Emulation of `GetBlockSubsidy` in Bitcoin Core: https://github.com/bitcoin/bitcoin/blob/master/src/validation.cpp#L1944
pub(crate) fn block_subsidy(height: u32) -> Amount {
    let halvings = height / SUBSIDY_HALVING_INTERVAL;
    if halvings >= 64 {
        return Amount::ZERO;
    }
    let base = Amount::ONE_BTC.to_sat() * 50;
    let subsidy = base >> halvings;
    Amount::from_sat(subsidy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_subsidy_calculation() {
        let first_subsidy = block_subsidy(2);
        assert_eq!(first_subsidy, Amount::from_btc(50.0).unwrap());
        let first_subsidy = block_subsidy(209_999);
        assert_eq!(first_subsidy, Amount::from_btc(50.0).unwrap());
        let second_subsidy = block_subsidy(210_000);
        assert_eq!(second_subsidy, Amount::from_btc(25.0).unwrap());
        let fourth_subsidy = block_subsidy(630_000);
        assert_eq!(fourth_subsidy, Amount::from_btc(6.25).unwrap());
        let now = block_subsidy(902_000);
        assert_eq!(now, Amount::from_btc(3.125).unwrap());
    }

    #[test]
    fn a_filter_whose_element_count_is_out_of_range_matches() {
        let block = genesis_block(Network::Regtest);
        let script = block.txdata[0].output[0].script_pubkey.clone();
        // CompactSize counts of 2^32 (the first BIP 158 forbids) and 2^64 - 1, then a few bytes of set.
        for count in [&[0xff, 0, 0, 0, 0, 1, 0, 0, 0][..], &[0xff; 9]] {
            let mut contents = count.to_vec();
            contents.extend_from_slice(&[0xab; 8]);
            let filter = Filter::new(contents, block.block_hash());
            assert!(filter.contains_any([&script]));
        }
    }

    #[test]
    fn a_filter_cut_short_matches() {
        // Five elements claimed and no set.
        let block = genesis_block(Network::Regtest);
        let filter = Filter::new(vec![5], block.block_hash());
        let script = block.txdata[0].output[0].script_pubkey.clone();
        assert!(filter.contains_any([&script]));
    }
}
