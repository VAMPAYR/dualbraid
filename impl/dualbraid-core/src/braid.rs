//! Strictly isolated per-braid alternating-generator state machines, bounded RS ring buffers,
//! and Generator-owned `+2` parity-preserving idempotent resynchronization (`SPEC-Sec.4.1`, `4.3`).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use zeroize::{Zeroize, Zeroizing};

use crate::efrodo1344;
use crate::error::DualBraidError;
use crate::gf16::{decode_chunks_gf16, encode_chunk_gf16};
use crate::hqc256;
use crate::kdf::{
    TreeFrontier, derive_braid_tx_hash_f, derive_braid_tx_hash_s, derive_epoch_salt, derive_rk_f,
    derive_rk_s,
};
use crate::mlkem;
use crate::scheduler::{initial_adaptive_target, is_stalled, reactive_batch};
use crate::types::{
    AckStage, AckWatermark, AuthenticatedChunkHeader, BRAID_FIXED_STATE_BYTES, BRAID_SEED_SK_BYTES,
    BackupKemSeed, BraidId, CHUNK_SLOT_META_BYTES, ChunkPhase, GF16_MAX_CHUNKS, HeaderBudget,
    MAX_COMMITTED_EPOCHS_PER_BRAID, MAX_CONCURRENT_RECV_EPOCHS, MAX_RESYNC_ADVANCE, MlKem1024Seed,
    ValidatedSuiteId, ValidatedX25519PublicKey, X25519SecretKey,
};

/// Maximum byte size of one staged [`PendingCommit`] including depth-32 GGM frontier (`<= 1,356 B`).
pub const PENDING_COMMIT_BYTES: usize = 36 + 33 * crate::types::TREE_FRONTIER_NODE_BYTES;

/// Staged per-braid commit tuple held by a Responder during `SEND_CT` (`SPEC-Sec.4.1`, v2.0 Tree-KDF).
pub struct PendingCommit {
    /// Target committed root-key epoch `e_b + 1`.
    pub next_epoch: u32,
    /// Precomputed next independent per-braid root key `RK_b[e_b + 1]`.
    pub rk_next: [u8; 32],
    /// Depth-32 forward-secure GGM tree frontier positioned at `sibling_e`.
    pub frontier: TreeFrontier,
}

impl Drop for PendingCommit {
    fn drop(&mut self) {
        self.rk_next.zeroize();
    }
}

impl PendingCommit {
    /// Return the exact accounted size of this staged commit including active tree-frontier nodes.
    #[must_use]
    pub fn serialized_bytes(&self) -> usize {
        36 + self.frontier.nodes().len() * crate::types::TREE_FRONTIER_NODE_BYTES
    }
}

/// Active alternating-generator phase of a single braid (`SPEC-Sec.4.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BraidPhase {
    /// Generator transmitting RS chunks of its fresh epoch public key.
    SendPk = 0,
    /// Responder collecting RS chunks of the peer's epoch public key.
    RecvPk = 1,
    /// Responder transmitting RS chunks of its encapsulated epoch ciphertext.
    SendCt = 2,
    /// Generator collecting RS chunks of the peer's encapsulated epoch ciphertext.
    RecvCt = 3,
}

impl TryFrom<u8> for BraidPhase {
    type Error = DualBraidError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::SendPk),
            1 => Ok(Self::RecvPk),
            2 => Ok(Self::SendCt),
            3 => Ok(Self::RecvCt),
            _ => Err(DualBraidError::InvalidInput),
        }
    }
}

/// Distinguishes `Braid-F` (`ML-KEM-1024 + X25519`) from `Braid-S` (`HQC-256` or `eFrodoKEM-1344`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BraidKind {
    /// Fast structured-lattice braid (`wire braid_id = 0x01`).
    Fast,
    /// Slow backup post-quantum braid (`wire braid_id = 0x02`).
    Slow,
}

impl BraidKind {
    /// Return the wire [`BraidId`] corresponding to this braid.
    #[must_use]
    pub const fn braid_id(self) -> BraidId {
        match self {
            Self::Fast => BraidId::BraidF,
            Self::Slow => BraidId::BraidS,
        }
    }

    /// Return the `DualBraid-v1-Salt` braid tag (`0x01` for `Braid-F`, `0x02` for `Braid-S`).
    #[must_use]
    pub const fn salt_tag(self) -> u8 {
        match self {
            Self::Fast => 0x01,
            Self::Slow => 0x02,
        }
    }
}

/// Bounded inbound RS reconstruction buffer for one `(braid, wire_epoch, phase)` slot (`D2` / `D3`).
pub struct EpochRecvSlot {
    /// Wire KEM epoch identifier owning this slot.
    pub epoch_id: u32,
    /// Expected chunk phase (`ChunkPhase::Pk` or `ChunkPhase::Ct`).
    pub phase: ChunkPhase,
    /// Systematic RS reconstruction threshold `k`.
    pub k_required: u16,
    /// Exact serialized KEM object length in bytes.
    pub object_bytes: usize,
    /// Immutable pinned peer `X25519` public key for this epoch (`Braid-F` only, `SPEC-Sec.4.1`).
    pub pinned_peer_dh_pk: Option<ValidatedX25519PublicKey>,
    /// Deduplicated map `chunk_index -> chunk_payload` (at most `k_required` entries).
    pub chunks: BTreeMap<u16, Vec<u8>>,
}

impl Drop for EpochRecvSlot {
    fn drop(&mut self) {
        for buf in self.chunks.values_mut() {
            buf.zeroize();
        }
        self.chunks.clear();
    }
}

/// Outcome returned by [`BraidState::ingest_chunk`] to coordinate session-level key commits.
pub enum ChunkIngestOutcome {
    /// Chunk was accepted, silently deduplicated, or stale; no epoch commit occurred.
    BufferedOrIgnored,
    /// `RECV_PK` completed and the Responder encapsulated and staged `pending_commit_b`.
    ResponderStagedCt,
    /// `RECV_CT` completed and the Generator decapsulated `(RK_b_next, frontier)` for immediate commit.
    GeneratorReadyToCommit {
        /// Newly derived independent root key `RK_b[e_b + 1]`.
        rk_next: Zeroizing<[u8; 32]>,
        /// Depth-32 forward-secure GGM tree frontier positioned at `sibling_e`.
        frontier: TreeFrontier,
    },
}

/// Outcome returned by [`BraidState::handle_incoming_resync`] (`SPEC-Sec.4.1` item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncOutcome {
    /// Frame did not assert `resync_req` for this braid.
    NotResync,
    /// Valid Responder-only parity-preserving `+2k` resync executed cleanly.
    Resynced,
    /// Frame matched current `wire_epoch_b` (idempotent burst continuation, zero flush).
    IdempotentNoop,
    /// Local peer is the Generator for `wire_epoch_b` (Responder-only guard rejected resync).
    RejectedNotResponder,
    /// Stale `resync_req` with `frame.epoch_id < wire_epoch_b` ignored.
    IgnoredStale,
    /// Wrong sender parity rejected.
    RejectedWrongParity,
    /// Jump exceeded `2 * MAX_RESYNC_ADVANCE = 16` wire epochs.
    RejectedExceedsMaxAdvance,
}

/// Strictly isolated per-braid engine (`D2` or `D3`, `SPEC-Sec.4.1`, `SPEC-Sec.4.3`).
pub struct BraidState {
    /// Local peer role bit (`0` = Initiator, `1` = Responder).
    pub peer_id: u8,
    /// Fast (`Braid-F`) or Slow (`Braid-S`) braid identity.
    pub kind: BraidKind,
    /// Immutable session cipher suite.
    pub suite_id: ValidatedSuiteId,
    /// Immutable session header budget `B`.
    pub budget: HeaderBudget,
    /// Committed root-key epoch `e_b` (`0..=65_535`).
    pub e_b: u32,
    /// Layer 2 wire KEM epoch counter `wire_epoch_b`.
    pub wire_epoch_b: u32,
    /// Active alternating-generator phase.
    pub phase: BraidPhase,
    /// Active `64 B` `ML-KEM-1024` epoch seed (`Braid-F` Generator only).
    pub active_sk_seed_f: Option<MlKem1024Seed>,
    /// Active `32 B` backup KEM epoch seed (`Braid-S` Generator only).
    pub active_sk_seed_s: Option<BackupKemSeed>,
    /// Active `X25519` Generator secret key (`Braid-F` Generator only).
    pub sk_x25519_gen: Option<X25519SecretKey>,
    /// Active canonical `X25519` public key carried in Layer 1 `dh_ephemeral_pk` (`Braid-F` only).
    pub active_tx_dh_pk: Option<ValidatedX25519PublicKey>,
    /// Serialized outbound KEM object (`pk` in `SEND_PK`, `ct` in `SEND_CT`, empty otherwise).
    pub send_buf: Zeroizing<Vec<u8>>,
    /// Bounded inbound RS ring buffer (`<= MAX_CONCURRENT_RECV_EPOCHS = 2`).
    pub recv_ring: BTreeMap<u32, EpochRecvSlot>,
    /// Staged `68 B` Responder commit (`SEND_CT` only).
    pub pending_commit: Option<PendingCommit>,
    /// Highest local monotonic ACK watermark sent to peer.
    pub my_ack: AckWatermark,
    /// Highest monotonic peer ACK watermark received from peer.
    pub peer_ack: AckWatermark,
    /// Next RS chunk index (`0..=65_534`).
    pub next_chunk_idx: u16,
    /// Total chunks emitted in the current sending phase.
    pub chunks_sent_in_phase: u32,
    /// Adaptive proactive/reactive target chunk threshold.
    pub adaptive_target_chunks: u32,
    /// Peer message count recorded when this braid yielded awaiting ACK.
    pub yield_peer_msg_count: u64,
    /// `true` when proactive/reactive cushion completed and waiting for peer traffic/ACK.
    pub awaiting_ack: bool,
    /// Count of authenticated peer messages received since entering `RECV_CT` (for `4 * k_ct` resync).
    pub recv_ct_peer_msgs_since_enter: u32,
    /// `true` while Generator must assert `resync_req` on outbound `PHASE_PK` chunks (`SPEC-Sec.4.1`).
    pub resync_pending: bool,
    /// Telemetry: peak RAM observed inside this braid.
    pub peak_ram_bytes: usize,
    /// Telemetry: number of poisoned slots flushed inside this braid.
    pub poison_flushes: u64,
    /// Telemetry: number of `+2` resyncs initiated or accepted inside this braid.
    pub resync_count: u64,
    /// Telemetry: number of rejected/stale/duplicate chunks inside this braid.
    pub rejected_chunks: u64,
}

impl Drop for BraidState {
    fn drop(&mut self) {
        self.active_sk_seed_f = None;
        self.active_sk_seed_s = None;
        self.sk_x25519_gen = None;
        self.send_buf.zeroize();
        self.recv_ring.clear();
        self.pending_commit = None;
    }
}

/// Prepared outbound RS chunk tuple `(epoch_id, phase, chunk_idx, k, obj_bytes, resync_req, payload)`.
pub type PreparedChunk = (u32, ChunkPhase, u16, u16, u16, bool, Vec<u8>);

impl BraidState {
    /// Initialize a fresh `BraidState` at `(e_b = 0, wire_epoch_b = 0)` (`SPEC-Sec.4.1`).
    ///
    /// Initiator (`peer_id = 0`) generates fresh epoch `0` keys and enters `SEND_PK`.
    /// Responder (`peer_id = 1`) enters `RECV_PK` carrying `initial_dh_pk` on `Braid-F`.
    pub fn new(
        peer_id: u8,
        kind: BraidKind,
        suite_id: ValidatedSuiteId,
        budget: HeaderBudget,
        initial_dh_pk: Option<ValidatedX25519PublicKey>,
    ) -> Result<Self, DualBraidError> {
        let mut state = Self {
            peer_id,
            kind,
            suite_id,
            budget,
            e_b: 0,
            wire_epoch_b: 0,
            phase: if peer_id == 0 {
                BraidPhase::SendPk
            } else {
                BraidPhase::RecvPk
            },
            active_sk_seed_f: None,
            active_sk_seed_s: None,
            sk_x25519_gen: None,
            active_tx_dh_pk: initial_dh_pk,
            send_buf: Zeroizing::new(Vec::new()),
            recv_ring: BTreeMap::new(),
            pending_commit: None,
            my_ack: AckWatermark::NONE,
            peer_ack: AckWatermark::NONE,
            next_chunk_idx: 0,
            chunks_sent_in_phase: 0,
            adaptive_target_chunks: 0,
            yield_peer_msg_count: 0,
            awaiting_ack: false,
            recv_ct_peer_msgs_since_enter: 0,
            resync_pending: false,
            peak_ram_bytes: 0,
            poison_flushes: 0,
            resync_count: 0,
            rejected_chunks: 0,
        };

        if peer_id == 0 {
            state.start_generator_send_pk()?;
        }
        state.update_peak_ram();
        Ok(state)
    }

    /// Return the exact KEM public key byte length for this braid.
    #[must_use]
    pub const fn pk_bytes(&self) -> usize {
        match self.kind {
            BraidKind::Fast => self.suite_id.fast_pk_bytes(),
            BraidKind::Slow => self.suite_id.slow_pk_bytes(),
        }
    }

    /// Return the exact KEM ciphertext byte length for this braid.
    #[must_use]
    pub const fn ct_bytes(&self) -> usize {
        match self.kind {
            BraidKind::Fast => self.suite_id.fast_ct_bytes(),
            BraidKind::Slow => self.suite_id.slow_ct_bytes(),
        }
    }

    /// Return exact systematic RS threshold `k_pk`.
    #[must_use]
    pub const fn k_pk(&self) -> u16 {
        self.budget.k_for_object_bytes(self.pk_bytes())
    }

    /// Return exact systematic RS threshold `k_ct`.
    #[must_use]
    pub const fn k_ct(&self) -> u16 {
        self.budget.k_for_object_bytes(self.ct_bytes())
    }

    /// Return the exact hard per-braid RAM ceiling (`Cap_F` or `Cap_S`, `SPEC-Sec.2.2`).
    #[must_use]
    pub const fn ram_cap_bytes(&self) -> usize {
        match self.kind {
            BraidKind::Fast => self.suite_id.fast_braid_ram_cap_bytes(self.budget),
            BraidKind::Slow => self.suite_id.slow_braid_ram_cap_bytes(self.budget),
        }
    }

    /// Compute current accounted RAM bytes for this braid matching `SPEC-Sec.2.2` verbatim.
    #[must_use]
    pub fn current_ram_bytes(&self) -> usize {
        let sk_bytes = if self.active_sk_seed_f.is_some() || self.active_sk_seed_s.is_some() {
            BRAID_SEED_SK_BYTES
        } else {
            0
        };
        let chunk_cost = self.budget.payload_bytes() + CHUNK_SLOT_META_BYTES;
        let mut recv_bytes = 0usize;
        for slot in self.recv_ring.values() {
            recv_bytes = recv_bytes.saturating_add(slot.chunks.len().saturating_mul(chunk_cost));
        }
        BRAID_FIXED_STATE_BYTES
            .saturating_add(sk_bytes)
            .saturating_add(self.send_buf.len())
            .saturating_add(recv_bytes)
    }

    /// Update `peak_ram_bytes` watermark.
    pub fn update_peak_ram(&mut self) {
        let cur = self.current_ram_bytes();
        if cur > self.peak_ram_bytes {
            self.peak_ram_bytes = cur;
        }
    }

    /// Return `true` when this braid is actively transmitting `pk` or `ct` chunks.
    #[must_use]
    pub const fn is_sending(&self) -> bool {
        matches!(self.phase, BraidPhase::SendPk | BraidPhase::SendCt)
    }

    /// Return the active sending threshold `k` (`k_pk`, `k_ct`, or `0`).
    #[must_use]
    pub const fn current_send_k(&self) -> u16 {
        match self.phase {
            BraidPhase::SendPk => self.k_pk(),
            BraidPhase::SendCt => self.k_ct(),
            BraidPhase::RecvPk | BraidPhase::RecvCt => 0,
        }
    }

    /// Return `true` when this braid is ready to consume an outbound PQ header slot.
    #[must_use]
    pub const fn needs_slot(&self) -> bool {
        self.is_sending() && !self.awaiting_ack
    }

    /// Return `true` when this braid has hit the `3k` stall-isolation backoff threshold (`SPEC-Sec.4.2`).
    #[must_use]
    pub const fn is_stalled(&self) -> bool {
        is_stalled(
            self.is_sending(),
            self.chunks_sent_in_phase,
            self.current_send_k(),
        )
    }

    /// Return `true` iff local peer is the Generator for `self.wire_epoch_b`.
    #[must_use]
    pub const fn is_generator(&self) -> bool {
        (self.wire_epoch_b % 2) == (self.peer_id as u32)
    }

    /// Generate fresh epoch keys and enter `SEND_PK` (`SPEC-Sec.4.1`).
    pub fn start_generator_send_pk(&mut self) -> Result<(), DualBraidError> {
        self.send_buf.zeroize();
        self.send_buf.clear();
        match self.kind {
            BraidKind::Fast => {
                let ml_seed = MlKem1024Seed::generate()?;
                let pk_ml = mlkem::derive_public_key(&ml_seed);
                let x_sk = X25519SecretKey::generate()?;
                let x_pk = x_sk.public_key();
                self.active_sk_seed_f = Some(ml_seed);
                self.sk_x25519_gen = Some(x_sk);
                self.active_tx_dh_pk = Some(x_pk);
                self.send_buf = Zeroizing::new(pk_ml.to_vec());
            }
            BraidKind::Slow => {
                let bk_seed = BackupKemSeed::generate()?;
                let pk_bk = if self.suite_id.is_hqc256() {
                    hqc256::derive_public_key(&bk_seed).to_vec()
                } else {
                    efrodo1344::derive_public_key(&bk_seed).to_vec()
                };
                self.active_sk_seed_s = Some(bk_seed);
                self.send_buf = Zeroizing::new(pk_bk);
            }
        }
        self.phase = BraidPhase::SendPk;
        self.next_chunk_idx = 0;
        self.chunks_sent_in_phase = 0;
        self.adaptive_target_chunks = initial_adaptive_target(self.k_pk());
        self.awaiting_ack = false;
        self.recv_ct_peer_msgs_since_enter = 0;
        self.update_peak_ram();
        Ok(())
    }

    /// Evict all inbound receive ring slots strictly older than `self.wire_epoch_b`.
    pub fn evict_stale_recv_epochs(&mut self) {
        let cutoff = self.wire_epoch_b;
        self.recv_ring.retain(|&ep, _| ep >= cutoff);
        self.update_peak_ram();
    }

    /// Generator-only `+2` parity-preserving single-braid resynchronization (`SPEC-Sec.4.1` item 3).
    ///
    /// Strictly prohibited for Responders in `SEND_CT` (returns `Err(DualBraidError::InvalidInput)`).
    pub fn trigger_generator_resync(&mut self) -> Result<u32, DualBraidError> {
        if !self.is_generator() || self.phase == BraidPhase::SendCt {
            return Err(DualBraidError::InvalidInput);
        }
        let next_wire = self
            .wire_epoch_b
            .checked_add(2)
            .ok_or(DualBraidError::QuotaExceeded)?;
        if next_wire == crate::types::ACK_NONE_EPOCH_SENTINEL {
            return Err(DualBraidError::QuotaExceeded);
        }

        // Flush and zeroize strictly this braid's unconfirmed state; sibling braid and committed RK untouched.
        self.send_buf.zeroize();
        self.send_buf.clear();
        self.recv_ring.clear();
        self.active_sk_seed_f = None;
        self.active_sk_seed_s = None;
        self.sk_x25519_gen = None;
        self.pending_commit = None;

        self.wire_epoch_b = next_wire;
        self.resync_pending = true;
        self.resync_count = self.resync_count.saturating_add(1);
        self.start_generator_send_pk()?;
        Ok(self.wire_epoch_b)
    }

    /// Evaluate incoming `resync_req` strictly between Check 1 and Check 2 (`SPEC-Sec.4.1` item 3).
    pub fn handle_incoming_resync(
        &mut self,
        frame_epoch: u32,
        frame_resync: bool,
    ) -> ResyncOutcome {
        if !frame_resync {
            return ResyncOutcome::NotResync;
        }
        // Responder-only role guard: Generator MUST reject incoming resync.
        if self.is_generator() {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return ResyncOutcome::RejectedNotResponder;
        }
        if frame_epoch < self.wire_epoch_b {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return ResyncOutcome::IgnoredStale;
        }
        if (frame_epoch % 2) != (self.wire_epoch_b % 2) {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return ResyncOutcome::RejectedWrongParity;
        }
        if frame_epoch == self.wire_epoch_b {
            return ResyncOutcome::IdempotentNoop;
        }
        let max_allowed = self.wire_epoch_b.saturating_add(2 * MAX_RESYNC_ADVANCE);
        if frame_epoch > max_allowed {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return ResyncOutcome::RejectedExceedsMaxAdvance;
        }

        // Valid Responder transition: flush uncommitted RECV_PK / SEND_CT and staged pending_commit.
        self.send_buf.zeroize();
        self.send_buf.clear();
        self.recv_ring.clear();
        self.pending_commit = None;
        self.wire_epoch_b = frame_epoch;
        self.phase = BraidPhase::RecvPk;
        self.next_chunk_idx = 0;
        self.chunks_sent_in_phase = 0;
        self.awaiting_ack = false;
        self.resync_count = self.resync_count.saturating_add(1);
        self.update_peak_ram();
        ResyncOutcome::Resynced
    }

    /// Emit the next RS chunk `(chunk_header_fields, chunk_payload)` for this sending braid.
    ///
    /// Automatically checks the Generator `4 * k_pk` resync trigger before emitting.
    pub fn prepare_send_chunk(
        &mut self,
        peer_msgs_received: u64,
    ) -> Result<PreparedChunk, DualBraidError> {
        if !self.is_sending() {
            return Err(DualBraidError::InvalidInput);
        }

        // Generator SEND_PK stall trigger: `chunks_sent_in_phase >= 4 * k_pk` without ACK_PK_DONE.
        if self.phase == BraidPhase::SendPk
            && self.is_generator()
            && self.chunks_sent_in_phase >= 4u32.saturating_mul(u32::from(self.k_pk()))
            && self.peer_ack < AckWatermark::new(self.wire_epoch_b, AckStage::PkDone)
        {
            let _ = self.trigger_generator_resync()?;
        }

        let phase_code = match self.phase {
            BraidPhase::SendPk => ChunkPhase::Pk,
            BraidPhase::SendCt => ChunkPhase::Ct,
            BraidPhase::RecvPk | BraidPhase::RecvCt => return Err(DualBraidError::InvalidInput),
        };
        let obj_bytes = if phase_code == ChunkPhase::Pk {
            self.pk_bytes()
        } else {
            self.ct_bytes()
        };
        let idx = self.next_chunk_idx;
        let (k_chunks, payload) =
            encode_chunk_gf16(&self.send_buf, self.budget.payload_bytes(), idx)?;

        self.next_chunk_idx =
            ((u32::from(self.next_chunk_idx) + 1) % u32::from(GF16_MAX_CHUNKS)) as u16;
        self.chunks_sent_in_phase = self.chunks_sent_in_phase.saturating_add(1);

        if self.chunks_sent_in_phase >= self.adaptive_target_chunks {
            self.awaiting_ack = true;
            self.yield_peer_msg_count = peer_msgs_received;
        }

        let resync_flag = self.resync_pending && phase_code == ChunkPhase::Pk;
        self.update_peak_ram();

        Ok((
            self.wire_epoch_b,
            phase_code,
            idx,
            k_chunks,
            obj_bytes as u16,
            resync_flag,
            payload,
        ))
    }

    /// Process a monotonic peer ACK watermark and reactive NACK wake-up (`SPEC-Sec.4.1`, `4.2`).
    ///
    /// Returns `true` iff this braid was in `SEND_CT` and the peer ACK confirms `ACK_CT_DONE`
    /// for `self.wire_epoch_b` (signaling the owning session to commit `pending_commit`).
    pub fn on_peer_ack(&mut self, peer_msgs_received: u64, incoming_ack: AckWatermark) -> bool {
        if incoming_ack > self.peer_ack {
            self.peer_ack = incoming_ack;
        }

        // Clear Generator resync_pending once peer confirms wire_epoch_b or newer.
        if self.resync_pending
            && self.peer_ack.stage != AckStage::None
            && self.peer_ack.epoch >= self.wire_epoch_b
        {
            self.resync_pending = false;
        }

        // Transition 1: Generator SEND_PK -> RECV_CT upon ACK_PK_DONE.
        if self.phase == BraidPhase::SendPk
            && self.peer_ack >= AckWatermark::new(self.wire_epoch_b, AckStage::PkDone)
        {
            self.phase = BraidPhase::RecvCt;
            self.send_buf.zeroize();
            self.send_buf.clear();
            self.awaiting_ack = false;
            self.chunks_sent_in_phase = 0;
            self.next_chunk_idx = 0;
            self.recv_ct_peer_msgs_since_enter = 0;
            self.update_peak_ram();
            return false;
        }

        // Transition 2: Responder SEND_CT ready to commit upon ACK_CT_DONE.
        if self.phase == BraidPhase::SendCt
            && self.peer_ack >= AckWatermark::new(self.wire_epoch_b, AckStage::CtDone)
        {
            return true;
        }

        // Reactive NACK wake-up (`SPEC-Sec.4.2` item 3).
        if self.is_sending() && self.awaiting_ack && peer_msgs_received > self.yield_peer_msg_count
        {
            let k = self.current_send_k();
            let batch = reactive_batch(k);
            self.adaptive_target_chunks = self.chunks_sent_in_phase.saturating_add(batch);
            self.awaiting_ack = false;
        }

        false
    }

    /// Monitor Generator `RECV_CT` `4 * k_ct` exhaustion strictly after `ingest_chunk` (`SPEC-Sec.4.1`).
    ///
    /// Called only when the braid was already in `RECV_CT` prior to frame processing and remains
    /// in `RECV_CT` after `ingest_chunk`, ensuring a final `k_ct`-th chunk arriving on the exact
    /// `4 * k_ct`-th peer message completes reconstruction instead of being prematurely flushed.
    pub fn check_recv_ct_stall_resync(&mut self) {
        if self.phase == BraidPhase::RecvCt && self.is_generator() {
            self.recv_ct_peer_msgs_since_enter =
                self.recv_ct_peer_msgs_since_enter.saturating_add(1);
            if self.recv_ct_peer_msgs_since_enter >= 4u32.saturating_mul(u32::from(self.k_ct())) {
                let _ = self.trigger_generator_resync();
            }
        }
    }

    /// Complete a Responder `SEND_CT -> SEND_PK` transition after the session commits `pending_commit`.
    pub fn finish_responder_commit_and_rotate(&mut self) -> Result<(), DualBraidError> {
        self.pending_commit = None;
        self.send_buf.zeroize();
        self.send_buf.clear();
        self.e_b = self
            .e_b
            .checked_add(1)
            .ok_or(DualBraidError::QuotaExceeded)?;
        self.wire_epoch_b = self
            .wire_epoch_b
            .checked_add(1)
            .ok_or(DualBraidError::QuotaExceeded)?;
        self.evict_stale_recv_epochs();
        self.start_generator_send_pk()?;
        Ok(())
    }

    /// Pre-validate Layer 2 `dh_ephemeral_pk` pinning before committing session mutations (`API-04`).
    pub fn precheck_dh_pin(
        &self,
        hdr: &AuthenticatedChunkHeader,
        frame_dh_pk: ValidatedX25519PublicKey,
    ) -> Result<(), DualBraidError> {
        if self.kind != BraidKind::Fast || hdr.braid_id != BraidId::BraidF {
            return Ok(());
        }
        if let Some(slot) = self.recv_ring.get(&hdr.epoch_id)
            && let Some(pinned) = slot.pinned_peer_dh_pk
            && pinned != frame_dh_pk
        {
            return Err(DualBraidError::InvalidInput);
        }
        Ok(())
    }

    /// Non-mutating pre-validation of `SPEC-Sec.4.1` receiving resync admissibility and
    /// `SPEC-Sec.4.3` Checks 2..5 before `ConfirmedSession::recv` mutates any chain or skipped-key
    /// state (`API-04`).
    pub fn prevalidate_ingest_chunk(
        &self,
        hdr: &AuthenticatedChunkHeader,
        chunk_payload_len: usize,
        frame_dh_pk: ValidatedX25519PublicKey,
        will_commit_responder: bool,
        will_drop_send_buf_on_pk_ack: bool,
    ) -> Result<(), DualBraidError> {
        if hdr.braid_id != self.kind.braid_id() {
            return Err(DualBraidError::InvalidInput);
        }
        if chunk_payload_len != self.budget.payload_bytes() {
            return Err(DualBraidError::InvalidInput);
        }

        let (eff_e_b, mut eff_wire_epoch, mut eff_send_buf_len, eff_has_sk, mut eff_phase) =
            if will_commit_responder {
                if self.e_b >= MAX_COMMITTED_EPOCHS_PER_BRAID {
                    return Err(DualBraidError::QuotaExceeded);
                }
                let next_e = self
                    .e_b
                    .checked_add(1)
                    .ok_or(DualBraidError::QuotaExceeded)?;
                let next_wire = self
                    .wire_epoch_b
                    .checked_add(1)
                    .ok_or(DualBraidError::QuotaExceeded)?;
                (next_e, next_wire, self.pk_bytes(), true, BraidPhase::SendPk)
            } else {
                let send_len = if will_drop_send_buf_on_pk_ack {
                    0
                } else {
                    self.send_buf.len()
                };
                let has_sk = self.active_sk_seed_f.is_some() || self.active_sk_seed_s.is_some();
                let ph = if will_drop_send_buf_on_pk_ack {
                    BraidPhase::RecvCt
                } else {
                    self.phase
                };
                (self.e_b, self.wire_epoch_b, send_len, has_sk, ph)
            };
        let eff_is_generator = (eff_wire_epoch % 2) == u32::from(self.peer_id);
        let mut ring_cleared = false;

        // Between Check 1 and Check 2: evaluate Receiving Resync admissibility (`SPEC-Sec.4.1`).
        let resync_flag = match self.kind {
            BraidKind::Fast => hdr.resync_req_a,
            BraidKind::Slow => hdr.resync_req_b,
        };
        if resync_flag {
            if eff_is_generator {
                return Err(DualBraidError::InvalidInput);
            }
            if hdr.epoch_id < eff_wire_epoch {
                return Ok(());
            }
            if (hdr.epoch_id % 2) != (eff_wire_epoch % 2) {
                return Err(DualBraidError::InvalidInput);
            }
            if hdr.epoch_id > eff_wire_epoch {
                let max_allowed = eff_wire_epoch.saturating_add(2 * MAX_RESYNC_ADVANCE);
                if hdr.epoch_id > max_allowed {
                    return Err(DualBraidError::InvalidInput);
                }
                eff_wire_epoch = hdr.epoch_id;
                eff_send_buf_len = 0;
                eff_phase = BraidPhase::RecvPk;
                ring_cleared = true;
            }
        }

        // Check 2 (Bounded Epoch Window).
        if hdr.epoch_id < eff_wire_epoch {
            return Ok(());
        }
        if hdr.epoch_id >= eff_wire_epoch.saturating_add(MAX_CONCURRENT_RECV_EPOCHS as u32) {
            return Err(DualBraidError::InvalidInput);
        }
        if hdr.epoch_id == eff_wire_epoch {
            if hdr.phase == ChunkPhase::Pk
                && self.my_ack >= AckWatermark::new(eff_wire_epoch, AckStage::PkDone)
            {
                return Ok(());
            }
            if hdr.phase == ChunkPhase::Ct
                && self.my_ack >= AckWatermark::new(eff_wire_epoch, AckStage::CtDone)
            {
                return Ok(());
            }
        }

        // Check 3 (Role-Phase Consistency).
        let expected_phase = if (hdr.epoch_id % 2) != u32::from(self.peer_id) {
            ChunkPhase::Pk
        } else {
            ChunkPhase::Ct
        };
        if hdr.phase != expected_phase {
            return Err(DualBraidError::InvalidInput);
        }

        // Check 4 (Slot Count, Pinning, and Deduplication).
        let existing_slot = if ring_cleared {
            None
        } else {
            self.recv_ring.get(&hdr.epoch_id)
        };
        let existing_chunks_in_slot = match existing_slot {
            None => {
                let active_slots = if ring_cleared {
                    0
                } else {
                    self.recv_ring
                        .keys()
                        .filter(|&&ep| ep >= eff_wire_epoch)
                        .count()
                };
                if active_slots >= MAX_CONCURRENT_RECV_EPOCHS {
                    return Err(DualBraidError::QuotaExceeded);
                }
                0usize
            }
            Some(slot) => {
                if slot.phase != hdr.phase {
                    return Err(DualBraidError::InvalidInput);
                }
                if self.kind == BraidKind::Fast
                    && let Some(pinned) = slot.pinned_peer_dh_pk
                    && pinned != frame_dh_pk
                {
                    return Err(DualBraidError::InvalidInput);
                }
                if slot.chunks.contains_key(&hdr.chunk_index)
                    || slot.chunks.len() >= usize::from(slot.k_required)
                {
                    return Ok(());
                }
                slot.chunks.len()
            }
        };

        // Check 5 (Defense-in-Depth Hard Per-Braid RAM Ceiling).
        let sk_bytes = if eff_has_sk { BRAID_SEED_SK_BYTES } else { 0 };
        let chunk_cost = self.budget.payload_bytes() + CHUNK_SLOT_META_BYTES;
        let mut recv_bytes = 0usize;
        if !ring_cleared {
            for (&ep, slot) in &self.recv_ring {
                if ep >= eff_wire_epoch {
                    recv_bytes =
                        recv_bytes.saturating_add(slot.chunks.len().saturating_mul(chunk_cost));
                }
            }
        }
        let eff_ram = BRAID_FIXED_STATE_BYTES
            .saturating_add(sk_bytes)
            .saturating_add(eff_send_buf_len)
            .saturating_add(recv_bytes);
        let next_ram = eff_ram
            .checked_add(chunk_cost)
            .ok_or(DualBraidError::QuotaExceeded)?;
        if next_ram > self.ram_cap_bytes() {
            return Err(DualBraidError::QuotaExceeded);
        }

        // Pre-check epoch commit ceiling if this chunk completes reconstruction on eff_wire_epoch.
        let completes_now = hdr.epoch_id == eff_wire_epoch
            && existing_chunks_in_slot + 1 >= usize::from(hdr.k_chunks);
        if completes_now {
            let will_advance_epoch = (hdr.phase == ChunkPhase::Pk
                && eff_phase == BraidPhase::RecvPk)
                || (hdr.phase == ChunkPhase::Ct
                    && matches!(eff_phase, BraidPhase::RecvCt | BraidPhase::SendPk));
            if will_advance_epoch && eff_e_b >= MAX_COMMITTED_EPOCHS_PER_BRAID {
                return Err(DualBraidError::QuotaExceeded);
            }
        }

        Ok(())
    }

    /// Execute Checks 2..6 of `SPEC-Sec.4.3`, reconstruct KEM objects on `k` distinct chunks,
    /// and advance the braid state machine.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_chunk(
        &mut self,
        hdr: &AuthenticatedChunkHeader,
        chunk_payload: &[u8],
        frame_dh_pk: ValidatedX25519PublicKey,
        sid: &[u8; 32],
        session_salt_256: &[u8; 32],
        rk_b_cur: &[u8; 32],
        sibling_e: u32,
    ) -> Result<ChunkIngestOutcome, DualBraidError> {
        if hdr.braid_id != self.kind.braid_id() {
            return Err(DualBraidError::InvalidInput);
        }
        if chunk_payload.len() != self.budget.payload_bytes() {
            return Err(DualBraidError::InvalidInput);
        }

        // Between Check 1 and Check 2: evaluate Receiving Resync (`SPEC-Sec.4.1` item 3).
        let resync_flag = match self.kind {
            BraidKind::Fast => hdr.resync_req_a,
            BraidKind::Slow => hdr.resync_req_b,
        };
        let resync_outcome = self.handle_incoming_resync(hdr.epoch_id, resync_flag);
        match resync_outcome {
            ResyncOutcome::NotResync | ResyncOutcome::Resynced | ResyncOutcome::IdempotentNoop => {}
            ResyncOutcome::IgnoredStale => {
                // Stale delayed resync frame silently ignored without mutating state.
                return Ok(ChunkIngestOutcome::BufferedOrIgnored);
            }
            ResyncOutcome::RejectedNotResponder
            | ResyncOutcome::RejectedWrongParity
            | ResyncOutcome::RejectedExceedsMaxAdvance => {
                return Err(DualBraidError::InvalidInput);
            }
        }

        // Check 2 (Bounded Epoch Window): stale / already-acknowledged chunks silently ignored so
        // proactive FEC parity bursts never break user plaintext delivery.
        if hdr.epoch_id < self.wire_epoch_b {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return Ok(ChunkIngestOutcome::BufferedOrIgnored);
        }
        if hdr.epoch_id
            >= self
                .wire_epoch_b
                .saturating_add(MAX_CONCURRENT_RECV_EPOCHS as u32)
        {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return Err(DualBraidError::InvalidInput);
        }
        if hdr.epoch_id == self.wire_epoch_b {
            if hdr.phase == ChunkPhase::Pk
                && self.my_ack >= AckWatermark::new(self.wire_epoch_b, AckStage::PkDone)
            {
                self.rejected_chunks = self.rejected_chunks.saturating_add(1);
                return Ok(ChunkIngestOutcome::BufferedOrIgnored);
            }
            if hdr.phase == ChunkPhase::Ct
                && self.my_ack >= AckWatermark::new(self.wire_epoch_b, AckStage::CtDone)
            {
                self.rejected_chunks = self.rejected_chunks.saturating_add(1);
                return Ok(ChunkIngestOutcome::BufferedOrIgnored);
            }
        }

        // Check 3 (Role-Phase Consistency & Braid-F X25519 epoch pinning).
        let expected_phase = if (hdr.epoch_id % 2) != u32::from(self.peer_id) {
            ChunkPhase::Pk
        } else {
            ChunkPhase::Ct
        };
        if hdr.phase != expected_phase {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return Err(DualBraidError::InvalidInput);
        }

        // Check 4 (Slot Count, Pinning, and Deduplication).
        if !self.recv_ring.contains_key(&hdr.epoch_id) {
            if self.recv_ring.len() >= MAX_CONCURRENT_RECV_EPOCHS {
                self.rejected_chunks = self.rejected_chunks.saturating_add(1);
                return Err(DualBraidError::QuotaExceeded);
            }
            let pinned_dh = if self.kind == BraidKind::Fast {
                Some(frame_dh_pk)
            } else {
                None
            };
            self.recv_ring.insert(
                hdr.epoch_id,
                EpochRecvSlot {
                    epoch_id: hdr.epoch_id,
                    phase: hdr.phase,
                    k_required: hdr.k_chunks,
                    object_bytes: usize::from(hdr.object_bytes),
                    pinned_peer_dh_pk: pinned_dh,
                    chunks: BTreeMap::new(),
                },
            );
        }

        if let Some(slot) = self.recv_ring.get(&hdr.epoch_id) {
            if slot.phase != hdr.phase {
                self.rejected_chunks = self.rejected_chunks.saturating_add(1);
                return Err(DualBraidError::InvalidInput);
            }
            if self.kind == BraidKind::Fast
                && let Some(pinned) = slot.pinned_peer_dh_pk
                && pinned != frame_dh_pk
            {
                self.rejected_chunks = self.rejected_chunks.saturating_add(1);
                return Err(DualBraidError::InvalidInput);
            }
            if slot.chunks.contains_key(&hdr.chunk_index)
                || slot.chunks.len() >= usize::from(slot.k_required)
            {
                self.rejected_chunks = self.rejected_chunks.saturating_add(1);
                return Ok(ChunkIngestOutcome::BufferedOrIgnored);
            }
        }

        // Check 5 (Defense-in-Depth Hard Per-Braid RAM Ceiling).
        let chunk_cost = self.budget.payload_bytes() + CHUNK_SLOT_META_BYTES;
        let next_ram = self
            .current_ram_bytes()
            .checked_add(chunk_cost)
            .ok_or(DualBraidError::QuotaExceeded)?;
        if next_ram > self.ram_cap_bytes() {
            self.rejected_chunks = self.rejected_chunks.saturating_add(1);
            return Err(DualBraidError::QuotaExceeded);
        }

        if let Some(slot) = self.recv_ring.get_mut(&hdr.epoch_id) {
            slot.chunks.insert(hdr.chunk_index, chunk_payload.to_vec());
        }
        self.update_peak_ram();

        // Check reconstruction threshold solely for the current expected wire epoch.
        let ready = self
            .recv_ring
            .get(&hdr.epoch_id)
            .is_some_and(|s| s.chunks.len() >= usize::from(s.k_required));
        if !ready || hdr.epoch_id != self.wire_epoch_b {
            return Ok(ChunkIngestOutcome::BufferedOrIgnored);
        }

        let slot = match self.recv_ring.remove(&self.wire_epoch_b) {
            Some(s) => s,
            None => return Ok(ChunkIngestOutcome::BufferedOrIgnored),
        };
        let chunk_refs: Vec<(u16, &[u8])> = slot
            .chunks
            .iter()
            .map(|(&idx, buf)| (idx, buf.as_slice()))
            .collect();
        let reconstructed = Zeroizing::new(decode_chunks_gf16(
            &chunk_refs,
            slot.k_required,
            slot.object_bytes,
            self.budget.payload_bytes(),
        )?);
        let pinned_peer_dh = slot.pinned_peer_dh_pk;
        drop(slot);
        self.update_peak_ram();

        // Phase A: RECV_PK -> SEND_CT (Responder encapsulates and stages 68 B pending_commit).
        if hdr.phase == ChunkPhase::Pk && self.phase == BraidPhase::RecvPk {
            if self.e_b >= MAX_COMMITTED_EPOCHS_PER_BRAID {
                return Err(DualBraidError::QuotaExceeded);
            }
            match self.kind {
                BraidKind::Fast => {
                    if mlkem::validate_public_key(&reconstructed).is_err() {
                        self.poison_flushes = self.poison_flushes.saturating_add(1);
                        return Ok(ChunkIngestOutcome::BufferedOrIgnored);
                    }
                    let peer_gen_dh = pinned_peer_dh.ok_or(DualBraidError::InvalidInput)?;
                    let resp_dh_sk = X25519SecretKey::generate()?;
                    let resp_dh_pk = resp_dh_sk.public_key();
                    let ss_dh = resp_dh_sk.diffie_hellman(&peer_gen_dh)?;
                    let (ct_ml, ss_ml) = mlkem::encapsulate(&reconstructed)?;
                    drop(resp_dh_sk);

                    let esalt = derive_epoch_salt(
                        self.suite_id,
                        sid,
                        session_salt_256,
                        self.kind.salt_tag(),
                        self.wire_epoch_b,
                        &reconstructed,
                    );
                    let tx_hash = derive_braid_tx_hash_f(
                        self.suite_id,
                        sid,
                        self.e_b,
                        self.wire_epoch_b,
                        &ct_ml,
                        &reconstructed,
                        &peer_gen_dh,
                        &resp_dh_pk,
                    );
                    let (rk_next, cf_root) = derive_rk_f(
                        self.suite_id,
                        sid,
                        self.e_b,
                        rk_b_cur,
                        &esalt,
                        &ss_ml,
                        &ss_dh,
                        &tx_hash,
                    );
                    let next_e = self.e_b + 1;
                    let frontier = TreeFrontier::from_root_at(
                        self.suite_id,
                        sid,
                        self.kind.salt_tag(),
                        next_e,
                        &cf_root,
                        sibling_e,
                    );
                    self.pending_commit = Some(PendingCommit {
                        next_epoch: next_e,
                        rk_next: *rk_next,
                        frontier,
                    });
                    self.active_tx_dh_pk = Some(resp_dh_pk);
                    self.send_buf = Zeroizing::new(ct_ml.to_vec());
                }
                BraidKind::Slow => {
                    let (ct_bk, ss_bk) = if self.suite_id.is_hqc256() {
                        if hqc256::validate_public_key(&reconstructed).is_err() {
                            self.poison_flushes = self.poison_flushes.saturating_add(1);
                            return Ok(ChunkIngestOutcome::BufferedOrIgnored);
                        }
                        let (ct, ss) = hqc256::encapsulate(&reconstructed)?;
                        (ct.to_vec(), ss)
                    } else {
                        if efrodo1344::validate_public_key(&reconstructed).is_err() {
                            self.poison_flushes = self.poison_flushes.saturating_add(1);
                            return Ok(ChunkIngestOutcome::BufferedOrIgnored);
                        }
                        let (ct, ss) = efrodo1344::encapsulate(&reconstructed)?;
                        (ct.to_vec(), ss)
                    };

                    let esalt = derive_epoch_salt(
                        self.suite_id,
                        sid,
                        session_salt_256,
                        self.kind.salt_tag(),
                        self.wire_epoch_b,
                        &reconstructed,
                    );
                    let tx_hash = derive_braid_tx_hash_s(
                        self.suite_id,
                        sid,
                        self.e_b,
                        self.wire_epoch_b,
                        &ct_bk,
                        &reconstructed,
                    );
                    let (rk_next, cs_root) = derive_rk_s(
                        self.suite_id,
                        sid,
                        self.e_b,
                        rk_b_cur,
                        &esalt,
                        &ss_bk,
                        &tx_hash,
                    );
                    let next_e = self.e_b + 1;
                    let frontier = TreeFrontier::from_root_at(
                        self.suite_id,
                        sid,
                        self.kind.salt_tag(),
                        next_e,
                        &cs_root,
                        sibling_e,
                    );
                    self.pending_commit = Some(PendingCommit {
                        next_epoch: next_e,
                        rk_next: *rk_next,
                        frontier,
                    });
                    self.send_buf = Zeroizing::new(ct_bk);
                }
            }

            self.my_ack = AckWatermark::new(self.wire_epoch_b, AckStage::PkDone);
            self.phase = BraidPhase::SendCt;
            self.next_chunk_idx = 0;
            self.chunks_sent_in_phase = 0;
            self.adaptive_target_chunks = initial_adaptive_target(self.k_ct());
            self.awaiting_ack = false;
            self.update_peak_ram();
            return Ok(ChunkIngestOutcome::ResponderStagedCt);
        }

        // Phase B: RECV_CT (or SEND_PK on lost PK-ACK) -> Generator decapsulates and commits.
        if hdr.phase == ChunkPhase::Ct
            && matches!(self.phase, BraidPhase::RecvCt | BraidPhase::SendPk)
        {
            if self.e_b >= MAX_COMMITTED_EPOCHS_PER_BRAID {
                return Err(DualBraidError::QuotaExceeded);
            }
            let (rk_next, frontier) = match self.kind {
                BraidKind::Fast => {
                    let ml_seed = self
                        .active_sk_seed_f
                        .take()
                        .ok_or(DualBraidError::InvalidInput)?;
                    let x_sk = self
                        .sk_x25519_gen
                        .take()
                        .ok_or(DualBraidError::InvalidInput)?;
                    let gen_dh_pk = x_sk.public_key();
                    let resp_dh_pk = pinned_peer_dh.ok_or(DualBraidError::InvalidInput)?;

                    let pk_ml = mlkem::derive_public_key(&ml_seed);
                    let ss_ml = mlkem::decapsulate(&ml_seed, &reconstructed)?;
                    let ss_dh = x_sk.diffie_hellman(&resp_dh_pk)?;
                    drop(ml_seed);
                    drop(x_sk);

                    let esalt = derive_epoch_salt(
                        self.suite_id,
                        sid,
                        session_salt_256,
                        self.kind.salt_tag(),
                        self.wire_epoch_b,
                        &pk_ml,
                    );
                    let tx_hash = derive_braid_tx_hash_f(
                        self.suite_id,
                        sid,
                        self.e_b,
                        self.wire_epoch_b,
                        &reconstructed,
                        &pk_ml,
                        &gen_dh_pk,
                        &resp_dh_pk,
                    );
                    let (rk_next, cf_root) = derive_rk_f(
                        self.suite_id,
                        sid,
                        self.e_b,
                        rk_b_cur,
                        &esalt,
                        &ss_ml,
                        &ss_dh,
                        &tx_hash,
                    );
                    let next_e = self.e_b + 1;
                    let frontier = TreeFrontier::from_root_at(
                        self.suite_id,
                        sid,
                        self.kind.salt_tag(),
                        next_e,
                        &cf_root,
                        sibling_e,
                    );
                    // Retain gen_dh_pk as most recently established canonical X25519 key during RECV_PK.
                    self.active_tx_dh_pk = Some(gen_dh_pk);
                    (rk_next, frontier)
                }
                BraidKind::Slow => {
                    let bk_seed = self
                        .active_sk_seed_s
                        .take()
                        .ok_or(DualBraidError::InvalidInput)?;
                    let (pk_bk, ss_bk) = if self.suite_id.is_hqc256() {
                        let pk = hqc256::derive_public_key(&bk_seed);
                        let ss = hqc256::decapsulate(&bk_seed, &reconstructed)?;
                        (pk.to_vec(), ss)
                    } else {
                        let pk = efrodo1344::derive_public_key(&bk_seed);
                        let ss = efrodo1344::decapsulate(&bk_seed, &reconstructed)?;
                        (pk.to_vec(), ss)
                    };
                    drop(bk_seed);

                    let esalt = derive_epoch_salt(
                        self.suite_id,
                        sid,
                        session_salt_256,
                        self.kind.salt_tag(),
                        self.wire_epoch_b,
                        &pk_bk,
                    );
                    let tx_hash = derive_braid_tx_hash_s(
                        self.suite_id,
                        sid,
                        self.e_b,
                        self.wire_epoch_b,
                        &reconstructed,
                        &pk_bk,
                    );
                    let (rk_next, cs_root) = derive_rk_s(
                        self.suite_id,
                        sid,
                        self.e_b,
                        rk_b_cur,
                        &esalt,
                        &ss_bk,
                        &tx_hash,
                    );
                    let next_e = self.e_b + 1;
                    let frontier = TreeFrontier::from_root_at(
                        self.suite_id,
                        sid,
                        self.kind.salt_tag(),
                        next_e,
                        &cs_root,
                        sibling_e,
                    );
                    (rk_next, frontier)
                }
            };

            self.send_buf.zeroize();
            self.send_buf.clear();
            self.my_ack = AckWatermark::new(self.wire_epoch_b, AckStage::CtDone);
            self.e_b = self
                .e_b
                .checked_add(1)
                .ok_or(DualBraidError::QuotaExceeded)?;
            self.wire_epoch_b = self
                .wire_epoch_b
                .checked_add(1)
                .ok_or(DualBraidError::QuotaExceeded)?;
            self.phase = BraidPhase::RecvPk;
            self.awaiting_ack = false;
            self.chunks_sent_in_phase = 0;
            self.next_chunk_idx = 0;
            self.recv_ct_peer_msgs_since_enter = 0;
            self.resync_pending = false;
            self.evict_stale_recv_epochs();
            self.update_peak_ram();

            return Ok(ChunkIngestOutcome::GeneratorReadyToCommit { rk_next, frontier });
        }

        Ok(ChunkIngestOutcome::BufferedOrIgnored)
    }
}
