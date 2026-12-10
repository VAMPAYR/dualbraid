"""Deterministic discrete-event Reed-Solomon DualBraid ratchet simulator (EXP-001).

Models isolated fast (ML-KEM-1024 + X25519) and slow backup (HQC-256 / FrodoKEM-1344 /
eFrodoKEM-1344) erasure-coded braids over lossy, out-of-order, and adversarial channels,
tracking SCKA-compatible (ePrint 2025/2267) PCS healing metrics and exact bounded RAM.
"""

from __future__ import annotations

import heapq
import math
import random
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from .params import (
    BRAID_FIXED_STATE_BYTES,
    CHUNK_SLOT_META_BYTES,
    GF65536_MAX_CODEWORD_SYMBOLS,
    KEMSpec,
    MAX_CONCURRENT_RECV_EPOCHS,
    SCHEMES,
    SchemeConfig,
    SimulationConfig,
    X25519_SHARE_BYTES,
)

PHASE_NONE = 0
PHASE_PK = 1
PHASE_CT = 2

ACK_NONE = 0
ACK_PK_DONE = 1
ACK_CT_DONE = 2

STATE_SEND_PK = "SEND_PK"
STATE_RECV_PK = "RECV_PK"
STATE_SEND_CT = "SEND_CT"
STATE_RECV_CT = "RECV_CT"


@dataclass
class ChunkPacket:
    """One authenticated messaging header carrying at most one PQ RS chunk plus dual-braid ACKs."""

    msg_id: int
    sender: int
    receiver: int
    sent_at: int
    braid_id: Optional[int]  # 0 = Braid-A, 1 = Braid-B, None = ACK-only
    epoch_id: int
    phase: int  # PHASE_NONE | PHASE_PK | PHASE_CT
    chunk_index: int
    k_chunks: int
    object_bytes: int
    ack_a: Tuple[int, int]  # (epoch, ACK_STAGE)
    ack_b: Tuple[int, int]  # (epoch, ACK_STAGE)
    header_bytes: int
    corrupted: bool = False
    adversarial_flood: bool = False


@dataclass
class EpochRecvSlot:
    """Bounded inbound RS reconstruction buffer for one (braid, epoch, phase)."""

    epoch_id: int
    phase: int
    k_required: int
    chunks: Set[int] = field(default_factory=set)
    has_corrupted_chunk: bool = False


class BraidEndpointState:
    """Strictly isolated per-braid state machine and bounded ring buffer for one endpoint."""

    def __init__(
        self,
        peer_id: int,
        braid_id: int,
        kem: KEMSpec,
        payload_bytes: int,
        ram_cap_bytes: int,
        proactive_parity_ratio: float,
        stall_backoff_multiplier: float,
    ) -> None:
        self.peer_id = peer_id
        self.braid_id = braid_id
        self.kem = kem
        self.payload_bytes = payload_bytes
        self.ram_cap_bytes = ram_cap_bytes
        self.proactive_parity_ratio = proactive_parity_ratio
        self.stall_backoff_multiplier = stall_backoff_multiplier
        self._on_ram_changed: Optional[Callable[[], int]] = None

        self.k_pk, self.k_ct = kem.chunks_required(payload_bytes)
        self.epoch: int = 0
        self.phase: str = STATE_SEND_PK if peer_id == 0 else STATE_RECV_PK

        # Active cryptographic / send buffer RAM accounting.
        self.active_sk_bytes: int = kem.sk_seed_bytes if peer_id == 0 else 0
        self.send_buf_bytes: int = kem.pk_bytes if peer_id == 0 else 0

        # Bounded inbound ring buffer: epoch_id -> EpochRecvSlot (at most MAX_CONCURRENT_RECV_EPOCHS).
        self.recv_ring: Dict[int, EpochRecvSlot] = {}

        # Monotonic ACK watermarks: (epoch_id, ACK_STAGE).
        self.my_ack: Tuple[int, int] = (-1, ACK_NONE)
        self.peer_ack: Tuple[int, int] = (-1, ACK_NONE)

        # RS transmit cursor and adaptive idle-slot tracking.
        self.next_chunk_idx: int = 0
        self.chunks_sent_in_phase: int = 0
        self.adaptive_target_chunks: int = self._initial_adaptive_target(self.k_pk) if peer_id == 0 else 0
        self.yield_peer_msg_count: int = 0
        self.awaiting_ack: bool = False
        self.stall_probe_counter: int = 0

        # Telemetry & security counters.
        self.epoch_start_msg: int = 0
        self.peak_ram_bytes: int = self.current_ram_bytes()
        self.rejected_stale_or_oob: int = 0
        self.rejected_duplicate: int = 0
        self.rejected_invalid_meta: int = 0
        self.rejected_ram_cap: int = 0
        self.poison_flushes: int = 0
        self.completed_epochs: int = 0

    def _initial_adaptive_target(self, k: int) -> int:
        return k + max(1, math.ceil(k * self.proactive_parity_ratio))

    def current_ram_bytes(self) -> int:
        recv_bytes = 0
        for slot in self.recv_ring.values():
            recv_bytes += len(slot.chunks) * (self.payload_bytes + CHUNK_SLOT_META_BYTES)
        return BRAID_FIXED_STATE_BYTES + self.active_sk_bytes + self.send_buf_bytes + recv_bytes

    def update_peak_ram(self) -> int:
        cur = self.current_ram_bytes()
        if cur > self.peak_ram_bytes:
            self.peak_ram_bytes = cur
        if self._on_ram_changed is not None:
            self._on_ram_changed()
        return cur

    def is_sending(self) -> bool:
        return self.phase in (STATE_SEND_PK, STATE_SEND_CT)

    def current_send_k(self) -> int:
        if self.phase == STATE_SEND_PK:
            return self.k_pk
        if self.phase == STATE_SEND_CT:
            return self.k_ct
        return 0

    def is_stalled(self) -> bool:
        if not self.is_sending():
            return False
        k = self.current_send_k()
        return self.chunks_sent_in_phase >= int(math.ceil(k * self.stall_backoff_multiplier))

    def needs_adaptive_slot(self) -> bool:
        if not self.is_sending():
            return False
        return not self.awaiting_ack

    def on_peer_message_received(self, peer_msgs_received: int, peer_ack: Tuple[int, int], current_msg: int) -> None:
        """Process monotonic peer ACK and wake adaptive transmission on missing ACK."""
        if peer_ack > self.peer_ack:
            self.peer_ack = peer_ack

        # Transition 1: Generator learns Responder finished PK -> free PK send buffer, await CT.
        if self.phase == STATE_SEND_PK and self.peer_ack >= (self.epoch, ACK_PK_DONE):
            self.phase = STATE_RECV_CT
            self.send_buf_bytes = 0
            self.awaiting_ack = False
            self.chunks_sent_in_phase = 0
            self.next_chunk_idx = 0
            self.update_peak_ram()
            return

        # Transition 2: Responder learns Generator finished CT -> advance to next epoch as Generator.
        if self.phase == STATE_SEND_CT and self.peer_ack >= (self.epoch, ACK_CT_DONE):
            self.epoch += 1
            self.phase = STATE_SEND_PK
            self.active_sk_bytes = self.kem.sk_seed_bytes
            self.send_buf_bytes = self.kem.pk_bytes
            self.next_chunk_idx = 0
            self.chunks_sent_in_phase = 0
            self.adaptive_target_chunks = self._initial_adaptive_target(self.k_pk)
            self.awaiting_ack = False
            self.epoch_start_msg = current_msg
            self._evict_stale_recv_epochs()
            self.update_peak_ram()
            return

        # Adaptive NACK wake-up: if yielded awaiting ACK and a new peer message arrived without ACK.
        if self.is_sending() and self.awaiting_ack and peer_msgs_received > self.yield_peer_msg_count:
            k = self.current_send_k()
            reactive_batch = max(2, math.ceil(0.25 * k))
            self.adaptive_target_chunks = self.chunks_sent_in_phase + reactive_batch
            self.awaiting_ack = False

    def prepare_send_chunk(self, policy: str, peer_msgs_received: int) -> Optional[Tuple[int, int, int, int, int]]:
        """Emit next RS chunk `(epoch, phase_code, chunk_idx, k, obj_bytes)` if in a sending phase."""
        if not self.is_sending():
            return None
        phase_code = PHASE_PK if self.phase == STATE_SEND_PK else PHASE_CT
        k = self.k_pk if phase_code == PHASE_PK else self.k_ct
        obj_bytes = self.kem.pk_bytes if phase_code == PHASE_PK else self.kem.ct_bytes

        idx = self.next_chunk_idx
        self.next_chunk_idx = (self.next_chunk_idx + 1) % GF65536_MAX_CODEWORD_SYMBOLS
        self.chunks_sent_in_phase += 1

        if policy == "adaptive" and self.chunks_sent_in_phase >= self.adaptive_target_chunks:
            self.awaiting_ack = True
            self.yield_peer_msg_count = peer_msgs_received

        self.update_peak_ram()
        return self.epoch, phase_code, idx, k, obj_bytes

    def _evict_stale_recv_epochs(self) -> None:
        stale = [ep for ep in self.recv_ring if ep < self.epoch]
        for ep in stale:
            del self.recv_ring[ep]

    def ingest_chunk(
        self,
        packet: ChunkPacket,
        current_msg: int,
    ) -> Optional[Tuple[int, int, int]]:
        """Validate and buffer one RS chunk; return `(epoch, active_heal_msgs, cycle_heal_msgs)` on CT heal."""
        # 1. Validate phase and exact deterministic suite parameters.
        if packet.phase == PHASE_PK:
            expected_k = self.k_pk
            expected_obj = self.kem.pk_bytes
        elif packet.phase == PHASE_CT:
            expected_k = self.k_ct
            expected_obj = self.kem.ct_bytes
        else:
            self.rejected_invalid_meta += 1
            return None

        if packet.k_chunks != expected_k or packet.object_bytes != expected_obj:
            self.rejected_invalid_meta += 1
            return None

        if packet.chunk_index < 0 or packet.chunk_index >= GF65536_MAX_CODEWORD_SYMBOLS:
            self.rejected_invalid_meta += 1
            return None

        # 2. Enforce strict bounded-window epoch admission [self.epoch, self.epoch + MAX_CONCURRENT_RECV_EPOCHS).
        if packet.epoch_id < self.epoch or packet.epoch_id >= self.epoch + MAX_CONCURRENT_RECV_EPOCHS:
            self.rejected_stale_or_oob += 1
            return None

        # Ignore chunks for phases already completed in this epoch.
        if packet.epoch_id == self.epoch:
            if packet.phase == PHASE_PK and self.my_ack >= (self.epoch, ACK_PK_DONE):
                self.rejected_stale_or_oob += 1
                return None
            if packet.phase == PHASE_CT and self.my_ack >= (self.epoch, ACK_CT_DONE):
                self.rejected_stale_or_oob += 1
                return None

        # Reject wrong role/phase for both current epoch and lookahead epoch (e + 1).
        expected_recv_phase = PHASE_PK if (packet.epoch_id % 2 != self.peer_id) else PHASE_CT
        if packet.phase != expected_recv_phase:
            self.rejected_invalid_meta += 1
            return None

        slot = self.recv_ring.get(packet.epoch_id)
        if slot is None:
            # Never exceed MAX_CONCURRENT_RECV_EPOCHS active receive slots.
            if len(self.recv_ring) >= MAX_CONCURRENT_RECV_EPOCHS:
                self.rejected_ram_cap += 1
                return None
            slot = EpochRecvSlot(
                epoch_id=packet.epoch_id,
                phase=packet.phase,
                k_required=expected_k,
            )
            self.recv_ring[packet.epoch_id] = slot
        elif slot.phase != packet.phase:
            self.rejected_invalid_meta += 1
            return None

        if packet.chunk_index in slot.chunks or len(slot.chunks) >= slot.k_required:
            self.rejected_duplicate += 1
            return None

        # 3. Defense-in-depth hard per-braid RAM ceiling check before allocating chunk slot.
        chunk_cost = self.payload_bytes + CHUNK_SLOT_META_BYTES
        if self.current_ram_bytes() + chunk_cost > self.ram_cap_bytes:
            self.rejected_ram_cap += 1
            return None

        slot.chunks.add(packet.chunk_index)
        if packet.corrupted:
            slot.has_corrupted_chunk = True
        self.update_peak_ram()

        # 4. Check exact MDS Reed-Solomon threshold (len(unique_chunks) == k_required).
        if len(slot.chunks) < slot.k_required:
            return None

        # Reconstruct object and verify cryptographic object digest (modeled via corruption flag).
        if slot.has_corrupted_chunk:
            # Integrity verification failed: flush poisoned slot cleanly; zero leak into other braid.
            del self.recv_ring[packet.epoch_id]
            self.poison_flushes += 1
            self.update_peak_ram()
            return None

        # Only advance state machine when the current expected epoch completes.
        if packet.epoch_id != self.epoch:
            return None

        if slot.phase == PHASE_PK and self.phase == STATE_RECV_PK:
            del self.recv_ring[self.epoch]
            self.my_ack = (self.epoch, ACK_PK_DONE)
            self.phase = STATE_SEND_CT
            self.send_buf_bytes = self.kem.ct_bytes
            self.next_chunk_idx = 0
            self.chunks_sent_in_phase = 0
            self.adaptive_target_chunks = self._initial_adaptive_target(self.k_ct)
            self.awaiting_ack = False
            self.update_peak_ram()
            return None

        if slot.phase == PHASE_CT and self.phase in (STATE_RECV_CT, STATE_SEND_PK):
            # Bilateral PCS heal achieved for self.epoch!
            del self.recv_ring[self.epoch]
            healed_epoch = self.epoch
            active_heal_msgs = current_msg - self.epoch_start_msg
            self.completed_epochs += 1

            # Zeroize ephemeral secret key and send buffer; advance to epoch + 1 as Responder.
            self.active_sk_bytes = 0
            self.send_buf_bytes = 0
            self.my_ack = (healed_epoch, ACK_CT_DONE)
            self.epoch = healed_epoch + 1
            self.phase = STATE_RECV_PK
            self.awaiting_ack = False
            self.chunks_sent_in_phase = 0
            self.next_chunk_idx = 0
            self._evict_stale_recv_epochs()
            self.update_peak_ram()
            return healed_epoch, active_heal_msgs, current_msg

        return None


class Endpoint:
    """One messaging peer managing isolated Braid-A (fast) and optional Braid-B (slow)."""

    STATIC_SCHEDULES: Dict[str, Tuple[int, ...]] = {
        "single_braid": (0,),
        "static_75_25": (0, 0, 0, 1),
        "static_50_50": (0, 1),
        "static_25_75": (0, 1, 1, 1),
    }

    def __init__(self, peer_id: int, scheme: SchemeConfig, cfg: SimulationConfig) -> None:
        self.peer_id = peer_id
        self.scheme = scheme
        self.cfg = cfg
        self.payload_bytes = scheme.payload_bytes(cfg.header_budget)

        self.braid_a = BraidEndpointState(
            peer_id=peer_id,
            braid_id=0,
            kem=scheme.fast_kem,
            payload_bytes=self.payload_bytes,
            ram_cap_bytes=scheme.braid_ram_cap_bytes(scheme.fast_kem, cfg.header_budget),
            proactive_parity_ratio=cfg.proactive_parity_ratio,
            stall_backoff_multiplier=cfg.stall_backoff_multiplier,
        )
        self.braid_b: Optional[BraidEndpointState] = None
        if scheme.slow_kem is not None:
            self.braid_b = BraidEndpointState(
                peer_id=peer_id,
                braid_id=1,
                kem=scheme.slow_kem,
                payload_bytes=self.payload_bytes,
                ram_cap_bytes=scheme.braid_ram_cap_bytes(scheme.slow_kem, cfg.header_budget),
                proactive_parity_ratio=cfg.proactive_parity_ratio,
                stall_backoff_multiplier=cfg.stall_backoff_multiplier,
            )

        self.msgs_sent: int = 0
        self.peer_msgs_received: int = 0
        self.adaptive_contention_tick: int = 0
        self.peak_session_ram_bytes: int = self.session_ram_bytes()
        self.braid_a._on_ram_changed = self.update_peak_session_ram
        if self.braid_b is not None:
            self.braid_b._on_ram_changed = self.update_peak_session_ram

    def session_ram_bytes(self) -> int:
        total = self.braid_a.current_ram_bytes()
        if self.braid_b is not None:
            total += self.braid_b.current_ram_bytes()
        return total

    def update_peak_session_ram(self) -> int:
        cur = self.session_ram_bytes()
        if cur > self.peak_session_ram_bytes:
            self.peak_session_ram_bytes = cur
        return cur

    def _select_braid_id(self) -> Optional[int]:
        if self.braid_b is None:
            return 0 if self.braid_a.is_sending() else None

        policy = self.cfg.policy
        if policy in self.STATIC_SCHEDULES:
            sched = self.STATIC_SCHEDULES[policy]
            chosen = sched[self.msgs_sent % len(sched)]
            target = self.braid_a if chosen == 0 else self.braid_b
            return chosen if target.is_sending() else None

        if policy == "adaptive":
            need_a = self.braid_a.needs_adaptive_slot()
            need_b = self.braid_b.needs_adaptive_slot()
            if need_a and not need_b:
                return 0
            if need_b and not need_a:
                return 1
            if need_a and need_b:
                # Fair 50/50 contention floor prevents short-turn asymmetric starvation of Braid-B
                # while yielding 100% whenever either braid is idle; escalates to 87.5% on A-stall.
                tick = self.adaptive_contention_tick
                self.adaptive_contention_tick += 1
                if self.braid_a.is_stalled():
                    return 0 if (tick % 8 == 0) else 1
                return tick % 2
            return None

        raise ValueError(f"Unsupported scheduling policy: {policy}")

    def send_message(self, msg_id: int, current_msg: int) -> ChunkPacket:
        chosen = self._select_braid_id()
        ack_a = self.braid_a.my_ack
        ack_b = self.braid_b.my_ack if self.braid_b is not None else (-1, ACK_NONE)

        chunk_tuple: Optional[Tuple[int, int, int, int, int]] = None
        if chosen == 0:
            chunk_tuple = self.braid_a.prepare_send_chunk(self.cfg.policy, self.peer_msgs_received)
        elif chosen == 1 and self.braid_b is not None:
            chunk_tuple = self.braid_b.prepare_send_chunk(self.cfg.policy, self.peer_msgs_received)

        self.msgs_sent += 1
        self.update_peak_session_ram()

        if chunk_tuple is None:
            return ChunkPacket(
                msg_id=msg_id,
                sender=self.peer_id,
                receiver=1 - self.peer_id,
                sent_at=current_msg,
                braid_id=None,
                epoch_id=-1,
                phase=PHASE_NONE,
                chunk_index=-1,
                k_chunks=0,
                object_bytes=0,
                ack_a=ack_a,
                ack_b=ack_b,
                header_bytes=self.scheme.framing_bytes,
            )

        epoch_id, phase_code, chunk_idx, k_chunks, obj_bytes = chunk_tuple
        return ChunkPacket(
            msg_id=msg_id,
            sender=self.peer_id,
            receiver=1 - self.peer_id,
            sent_at=current_msg,
            braid_id=chosen,
            epoch_id=epoch_id,
            phase=phase_code,
            chunk_index=chunk_idx,
            k_chunks=k_chunks,
            object_bytes=obj_bytes,
            ack_a=ack_a,
            ack_b=ack_b,
            header_bytes=self.cfg.header_budget,
        )

    def receive_packet(
        self,
        packet: ChunkPacket,
        current_msg: int,
    ) -> Tuple[Optional[Tuple[int, int, int]], Optional[Tuple[int, int, int]]]:
        """Process incoming packet; return `(heal_event_a, heal_event_b)`."""
        if not packet.adversarial_flood:
            self.peer_msgs_received += 1
            self.braid_a.on_peer_message_received(self.peer_msgs_received, packet.ack_a, current_msg)
            if self.braid_b is not None:
                self.braid_b.on_peer_message_received(self.peer_msgs_received, packet.ack_b, current_msg)

        heal_a: Optional[Tuple[int, int, int]] = None
        heal_b: Optional[Tuple[int, int, int]] = None

        if packet.braid_id == 0:
            heal_a = self.braid_a.ingest_chunk(packet, current_msg)
        elif packet.braid_id == 1 and self.braid_b is not None:
            heal_b = self.braid_b.ingest_chunk(packet, current_msg)

        self.update_peak_session_ram()
        return heal_a, heal_b


def _percentile(values: List[int], pct: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    pos = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(ordered[lo])
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


@dataclass
class SimulationResult:
    """Structured SCKA-compatible summary metrics for one deterministic simulation run."""

    scheme_name: str
    header_budget: int
    framing_bytes: int
    payload_bytes: int
    policy: str
    loss_rate: float
    reorder_window: int
    traffic_profile: str
    seed: int
    flood_chunks: int
    poison_braid_a_at_msg: Optional[int]

    # RS threshold constants
    fast_k_pk: int
    fast_k_ct: int
    slow_k_pk: int
    slow_k_ct: int
    slow_requires_gf16: bool

    # Total traffic stats
    total_messages_sent: int
    total_packets_dropped: int
    total_pq_header_bytes: int
    total_x25519_dh_bytes: int
    mean_pq_header_bytes_per_msg: float

    # Fast braid (Braid-A: ML-KEM-1024) SCKA healing metrics
    fast_epochs_completed: int
    fast_epochs_post_poison: int
    fast_heal_active_median_msgs: float
    fast_heal_active_p95_msgs: float
    fast_heal_cycle_median_msgs: float
    fast_heal_cycle_p95_msgs: float
    fast_header_bytes_per_healed_epoch: float
    fast_slot_share: float

    # Slow braid (Braid-B: HQC-256 / FrodoKEM-1344 / eFrodoKEM-1344) SCKA healing metrics
    slow_epochs_completed: int
    slow_epochs_post_poison: int
    slow_heal_active_median_msgs: float
    slow_heal_active_p95_msgs: float
    slow_heal_cycle_median_msgs: float
    slow_heal_cycle_p95_msgs: float
    slow_header_bytes_per_healed_epoch: float
    slow_slot_share: float

    # Bounded RAM and adversarial fault invariants
    peak_ram_braid_a_bytes: int
    cap_ram_braid_a_bytes: int
    peak_ram_braid_b_bytes: int
    cap_ram_braid_b_bytes: int
    peak_ram_session_bytes: int
    cap_ram_session_bytes: int
    ram_invariant_holds: bool
    flood_chunks_rejected: int
    braid_a_poison_flushes: int
    braid_b_poison_flushes: int
    cross_braid_non_interference_holds: bool

    def to_dict(self) -> Dict[str, object]:
        return {
            "scheme_name": self.scheme_name,
            "header_budget": self.header_budget,
            "framing_bytes": self.framing_bytes,
            "payload_bytes": self.payload_bytes,
            "policy": self.policy,
            "loss_rate": self.loss_rate,
            "reorder_window": self.reorder_window,
            "traffic_profile": self.traffic_profile,
            "seed": self.seed,
            "flood_chunks": self.flood_chunks,
            "poison_braid_a_at_msg": self.poison_braid_a_at_msg,
            "fast_k_pk": self.fast_k_pk,
            "fast_k_ct": self.fast_k_ct,
            "slow_k_pk": self.slow_k_pk,
            "slow_k_ct": self.slow_k_ct,
            "slow_requires_gf16": self.slow_requires_gf16,
            "total_messages_sent": self.total_messages_sent,
            "total_packets_dropped": self.total_packets_dropped,
            "total_pq_header_bytes": self.total_pq_header_bytes,
            "total_x25519_dh_bytes": self.total_x25519_dh_bytes,
            "mean_pq_header_bytes_per_msg": round(self.mean_pq_header_bytes_per_msg, 3),
            "fast_epochs_completed": self.fast_epochs_completed,
            "fast_epochs_post_poison": self.fast_epochs_post_poison,
            "fast_heal_active_median_msgs": (
                None if math.isnan(self.fast_heal_active_median_msgs) else round(self.fast_heal_active_median_msgs, 2)
            ),
            "fast_heal_active_p95_msgs": (
                None if math.isnan(self.fast_heal_active_p95_msgs) else round(self.fast_heal_active_p95_msgs, 2)
            ),
            "fast_heal_cycle_median_msgs": (
                None if math.isnan(self.fast_heal_cycle_median_msgs) else round(self.fast_heal_cycle_median_msgs, 2)
            ),
            "fast_heal_cycle_p95_msgs": (
                None if math.isnan(self.fast_heal_cycle_p95_msgs) else round(self.fast_heal_cycle_p95_msgs, 2)
            ),
            "fast_header_bytes_per_healed_epoch": (
                None
                if math.isnan(self.fast_header_bytes_per_healed_epoch)
                else round(self.fast_header_bytes_per_healed_epoch, 2)
            ),
            "fast_slot_share": round(self.fast_slot_share, 4),
            "slow_epochs_completed": self.slow_epochs_completed,
            "slow_epochs_post_poison": self.slow_epochs_post_poison,
            "slow_heal_active_median_msgs": (
                None if math.isnan(self.slow_heal_active_median_msgs) else round(self.slow_heal_active_median_msgs, 2)
            ),
            "slow_heal_active_p95_msgs": (
                None if math.isnan(self.slow_heal_active_p95_msgs) else round(self.slow_heal_active_p95_msgs, 2)
            ),
            "slow_heal_cycle_median_msgs": (
                None if math.isnan(self.slow_heal_cycle_median_msgs) else round(self.slow_heal_cycle_median_msgs, 2)
            ),
            "slow_heal_cycle_p95_msgs": (
                None if math.isnan(self.slow_heal_cycle_p95_msgs) else round(self.slow_heal_cycle_p95_msgs, 2)
            ),
            "slow_header_bytes_per_healed_epoch": (
                None
                if math.isnan(self.slow_header_bytes_per_healed_epoch)
                else round(self.slow_header_bytes_per_healed_epoch, 2)
            ),
            "slow_slot_share": round(self.slow_slot_share, 4),
            "peak_ram_braid_a_bytes": self.peak_ram_braid_a_bytes,
            "cap_ram_braid_a_bytes": self.cap_ram_braid_a_bytes,
            "peak_ram_braid_b_bytes": self.peak_ram_braid_b_bytes,
            "cap_ram_braid_b_bytes": self.cap_ram_braid_b_bytes,
            "peak_ram_session_bytes": self.peak_ram_session_bytes,
            "cap_ram_session_bytes": self.cap_ram_session_bytes,
            "ram_invariant_holds": self.ram_invariant_holds,
            "flood_chunks_rejected": self.flood_chunks_rejected,
            "braid_a_poison_flushes": self.braid_a_poison_flushes,
            "braid_b_poison_flushes": self.braid_b_poison_flushes,
            "cross_braid_non_interference_holds": self.cross_braid_non_interference_holds,
        }


def _sample_turn_length(rng: random.Random, profile: str, speaker: int) -> int:
    """Sample deterministic conversational turn length."""
    if profile == "bidirectional_turns":
        # Interactive bidirectional chat: 3 to 12 messages per turn (mean ~6.5).
        return rng.randint(3, 12)
    if profile == "asymmetric_bursts":
        # Asymmetric bursty messaging: Alice sends 25-45 msg bursts; Bob replies with 4-10 msgs.
        return rng.randint(25, 45) if speaker == 0 else rng.randint(4, 10)
    raise ValueError(f"Unknown traffic profile: {profile}")


def _sample_reorder_delay(rng: random.Random, reorder_window: int) -> int:
    """Sample bursty reordering delay in [0, reorder_window] messages."""
    if reorder_window <= 0:
        return 0
    # 60% prompt delivery [0, max(1, W//5)], 40% burst-delayed [W//2, W] causing packet overtaking.
    if rng.random() < 0.60:
        return rng.randint(0, max(1, reorder_window // 5))
    return rng.randint(max(1, reorder_window // 2), reorder_window)


def _inject_adversarial_flood(
    endpoints: Tuple[Endpoint, Endpoint],
    rng: random.Random,
    flood_chunks: int,
    current_msg: int,
    header_budget: int,
) -> int:
    """Inject adversarial flood packets targeting both braids and bounded ring buffers.

    Returns total rejected flood attempts recorded across both endpoints.
    """
    if flood_chunks <= 0:
        return 0
    before = 0
    for ep in endpoints:
        before += (
            ep.braid_a.rejected_stale_or_oob
            + ep.braid_a.rejected_duplicate
            + ep.braid_a.rejected_invalid_meta
            + ep.braid_a.rejected_ram_cap
        )
        if ep.braid_b is not None:
            before += (
                ep.braid_b.rejected_stale_or_oob
                + ep.braid_b.rejected_duplicate
                + ep.braid_b.rejected_invalid_meta
                + ep.braid_b.rejected_ram_cap
            )

    for i in range(flood_chunks):
        target_id = i % 2
        target_ep = endpoints[target_id]
        braid_id = 0 if (target_ep.braid_b is None or (i % 3 != 0)) else 1
        braid = target_ep.braid_a if braid_id == 0 else target_ep.braid_b
        assert braid is not None

        attack_kind = i % 5
        if attack_kind == 0:
            # Far-future epoch flood trying to allocate unbounded epoch slots.
            f_epoch = braid.epoch + rng.randint(2, 10_000)
            f_phase = PHASE_PK
            f_k = braid.k_pk
            f_obj = braid.kem.pk_bytes
            f_idx = rng.randint(0, 60_000)
        elif attack_kind == 1:
            # Stale epoch replay flood.
            f_epoch = max(0, braid.epoch - rng.randint(1, 50)) if braid.epoch > 0 else braid.epoch + 50
            f_phase = PHASE_CT
            f_k = braid.k_ct
            f_obj = braid.kem.ct_bytes
            f_idx = rng.randint(0, 1000)
        elif attack_kind == 2:
            # Forged metadata (bogus k_chunks / object_bytes).
            f_epoch = braid.epoch
            f_phase = PHASE_PK
            f_k = braid.k_pk + 7
            f_obj = braid.kem.pk_bytes + 13
            f_idx = rng.randint(0, 500)
        elif attack_kind == 3:
            # Lookahead epoch e+1 slot saturation attack with corrupted payload.
            f_epoch = braid.epoch + 1
            f_phase = PHASE_PK if ((f_epoch % 2) != target_id) else PHASE_CT
            f_k = braid.k_pk if f_phase == PHASE_PK else braid.k_ct
            f_obj = braid.kem.pk_bytes if f_phase == PHASE_PK else braid.kem.ct_bytes
            f_idx = rng.randint(0, max(1, f_k * 2))
        else:
            # Duplicate / invalid phase flood against current epoch.
            f_epoch = braid.epoch
            f_phase = PHASE_CT if ((f_epoch % 2) != target_id) else PHASE_PK
            f_k = braid.k_ct if f_phase == PHASE_CT else braid.k_pk
            f_obj = braid.kem.ct_bytes if f_phase == PHASE_CT else braid.kem.pk_bytes
            f_idx = rng.randint(0, 500)

        pkt = ChunkPacket(
            msg_id=-1 - i,
            sender=1 - target_id,
            receiver=target_id,
            sent_at=current_msg,
            braid_id=braid_id,
            epoch_id=f_epoch,
            phase=f_phase,
            chunk_index=f_idx,
            k_chunks=f_k,
            object_bytes=f_obj,
            ack_a=(-1, ACK_NONE),
            ack_b=(-1, ACK_NONE),
            header_bytes=header_budget,
            corrupted=True,
            adversarial_flood=True,
        )
        target_ep.receive_packet(pkt, current_msg)

    after = 0
    for ep in endpoints:
        after += (
            ep.braid_a.rejected_stale_or_oob
            + ep.braid_a.rejected_duplicate
            + ep.braid_a.rejected_invalid_meta
            + ep.braid_a.rejected_ram_cap
        )
        if ep.braid_b is not None:
            after += (
                ep.braid_b.rejected_stale_or_oob
                + ep.braid_b.rejected_duplicate
                + ep.braid_b.rejected_invalid_meta
                + ep.braid_b.rejected_ram_cap
            )
    return max(0, after - before)


def run_simulation(cfg: SimulationConfig) -> SimulationResult:
    """Execute one deterministic DualBraid or SPQR discrete-event simulation."""
    if cfg.scheme_name not in SCHEMES:
        raise ValueError(f"Unknown scheme: {cfg.scheme_name}")
    scheme = SCHEMES[cfg.scheme_name]
    if not scheme.is_dual and cfg.policy != "single_braid":
        raise ValueError(f"Single-braid scheme {cfg.scheme_name} requires policy='single_braid'.")
    if scheme.is_dual and cfg.policy == "single_braid":
        raise ValueError(f"DualBraid scheme {cfg.scheme_name} cannot use policy='single_braid'.")
    if not (0.0 <= cfg.loss_rate < 1.0):
        raise ValueError(f"loss_rate must be in [0, 1), got {cfg.loss_rate}")

    rng = random.Random(cfg.seed)
    payload_bytes = scheme.payload_bytes(cfg.header_budget)
    alice = Endpoint(0, scheme, cfg)
    bob = Endpoint(1, scheme, cfg)
    endpoints = (alice, bob)

    # Min-heap of in-flight packets: (deliver_at_msg, tie_breaker, packet).
    in_flight: List[Tuple[int, int, ChunkPacket]] = []
    heap_seq = 0

    fast_active_heals: List[int] = []
    fast_cycle_heals: List[int] = []
    slow_active_heals: List[int] = []
    slow_cycle_heals: List[int] = []

    fast_epochs_post_poison = 0
    slow_epochs_post_poison = 0

    total_messages_sent = 0
    total_packets_dropped = 0
    total_pq_header_bytes = 0
    total_x25519_dh_bytes = 0
    fast_chunk_msgs = 0
    slow_chunk_msgs = 0
    fast_bytes_total = 0
    slow_bytes_total = 0

    # Track bytes per healed epoch and global inter-heal cycles across alternating generators.
    fast_bytes_at_last_heal = 0
    slow_bytes_at_last_heal = 0
    fast_last_heal_msg = 0
    slow_last_heal_msg = 0
    fast_epoch_bytes_list: List[int] = []
    slow_epoch_bytes_list: List[int] = []

    speaker = 0
    turn_remaining = _sample_turn_length(rng, cfg.traffic_profile, speaker)
    flood_injected = False
    flood_rejected = 0
    flood_trigger_msg = 60 if cfg.flood_chunks > 0 else -1

    def _record_heals(
        heal_a: Optional[Tuple[int, int, int]],
        heal_b: Optional[Tuple[int, int, int]],
        msg_clock: int,
    ) -> None:
        nonlocal fast_bytes_at_last_heal, slow_bytes_at_last_heal
        nonlocal fast_last_heal_msg, slow_last_heal_msg
        nonlocal fast_epochs_post_poison, slow_epochs_post_poison
        if heal_a is not None:
            _, active_m, _ = heal_a
            cycle_m = msg_clock - fast_last_heal_msg if fast_cycle_heals else msg_clock
            fast_last_heal_msg = msg_clock
            fast_active_heals.append(active_m)
            fast_cycle_heals.append(cycle_m)
            fast_epoch_bytes_list.append(fast_bytes_total - fast_bytes_at_last_heal)
            fast_bytes_at_last_heal = fast_bytes_total
            if cfg.poison_braid_a_at_msg is not None and msg_clock >= cfg.poison_braid_a_at_msg:
                fast_epochs_post_poison += 1
        if heal_b is not None:
            _, active_m, _ = heal_b
            cycle_m = msg_clock - slow_last_heal_msg if slow_cycle_heals else msg_clock
            slow_last_heal_msg = msg_clock
            slow_active_heals.append(active_m)
            slow_cycle_heals.append(cycle_m)
            slow_epoch_bytes_list.append(slow_bytes_total - slow_bytes_at_last_heal)
            slow_bytes_at_last_heal = slow_bytes_total
            if cfg.poison_braid_a_at_msg is not None and msg_clock >= cfg.poison_braid_a_at_msg:
                slow_epochs_post_poison += 1

    while total_messages_sent < cfg.max_messages:
        # Check completion criteria.
        if not scheme.is_dual:
            if len(fast_active_heals) >= cfg.target_fast_epochs:
                break
        elif cfg.poison_braid_a_at_msg is not None:
            # Under permanent Braid-A poison, terminate once target slow epochs complete post-poison.
            if slow_epochs_post_poison >= cfg.target_slow_epochs:
                break
        else:
            if len(slow_active_heals) >= cfg.target_slow_epochs and len(fast_active_heals) >= cfg.target_fast_epochs:
                break

        current_msg = total_messages_sent

        # 1. Deliver any in-flight packets scheduled for arrival at or before current_msg.
        while in_flight and in_flight[0][0] <= current_msg:
            _, _, pkt = heapq.heappop(in_flight)
            recv_ep = endpoints[pkt.receiver]
            heal_a, heal_b = recv_ep.receive_packet(pkt, current_msg)
            _record_heals(heal_a, heal_b, current_msg)

        # 2. Inject adversarial chunk flood once mid-session if configured.
        if cfg.flood_chunks > 0 and not flood_injected and current_msg >= flood_trigger_msg:
            flood_rejected += _inject_adversarial_flood(
                endpoints=endpoints,
                rng=rng,
                flood_chunks=cfg.flood_chunks,
                current_msg=current_msg,
                header_budget=cfg.header_budget,
            )
            flood_injected = True

        # 3. Current speaker transmits one message.
        sender_ep = endpoints[speaker]
        pkt = sender_ep.send_message(msg_id=current_msg, current_msg=current_msg)
        total_messages_sent += 1
        total_pq_header_bytes += pkt.header_bytes
        total_x25519_dh_bytes += X25519_SHARE_BYTES

        if pkt.braid_id == 0:
            fast_chunk_msgs += 1
            fast_bytes_total += pkt.header_bytes
        elif pkt.braid_id == 1:
            slow_chunk_msgs += 1
            slow_bytes_total += pkt.header_bytes

        # Adversarial Braid-A poisoning/corruption fault injection.
        if (
            cfg.poison_braid_a_at_msg is not None
            and current_msg >= cfg.poison_braid_a_at_msg
            and pkt.braid_id == 0
        ):
            pkt.corrupted = True

        # Channel packet loss and burst reordering.
        if cfg.loss_rate > 0.0 and rng.random() < cfg.loss_rate:
            total_packets_dropped += 1
        else:
            delay = _sample_reorder_delay(rng, cfg.reorder_window)
            deliver_at = current_msg + delay
            heap_seq += 1
            heapq.heappush(in_flight, (deliver_at, heap_seq, pkt))

        # Conversational turn management.
        turn_remaining -= 1
        if turn_remaining <= 0:
            speaker = 1 - speaker
            turn_remaining = _sample_turn_length(rng, cfg.traffic_profile, speaker)

    # Flush remaining in-flight packets at simulation horizon.
    final_msg = total_messages_sent
    while in_flight:
        _, _, pkt = heapq.heappop(in_flight)
        recv_ep = endpoints[pkt.receiver]
        heal_a, heal_b = recv_ep.receive_packet(pkt, final_msg)
        _record_heals(heal_a, heal_b, final_msg)

    # Aggregate peak bounded RAM across Alice and Bob.
    peak_a = max(alice.braid_a.peak_ram_bytes, bob.braid_a.peak_ram_bytes)
    cap_a = scheme.braid_ram_cap_bytes(scheme.fast_kem, cfg.header_budget)
    if scheme.slow_kem is not None:
        assert alice.braid_b is not None and bob.braid_b is not None
        peak_b = max(alice.braid_b.peak_ram_bytes, bob.braid_b.peak_ram_bytes)
        cap_b = scheme.braid_ram_cap_bytes(scheme.slow_kem, cfg.header_budget)
        slow_k_pk, slow_k_ct = scheme.slow_kem.chunks_required(payload_bytes)
        slow_gf16 = scheme.slow_kem.requires_gf16(payload_bytes)
        braid_b_flushes = alice.braid_b.poison_flushes + bob.braid_b.poison_flushes
    else:
        peak_b = 0
        cap_b = 0
        slow_k_pk, slow_k_ct = 0, 0
        slow_gf16 = False
        braid_b_flushes = 0

    peak_session = max(alice.peak_session_ram_bytes, bob.peak_session_ram_bytes)
    cap_session = scheme.session_ram_cap_bytes(cfg.header_budget)
    ram_ok = (
        (peak_a <= cap_a)
        and (peak_b <= cap_b)
        and (peak_session <= cap_session)
        and (peak_session >= max(peak_a, peak_b))
    )

    braid_a_flushes = alice.braid_a.poison_flushes + bob.braid_a.poison_flushes

    if cfg.poison_braid_a_at_msg is not None and scheme.is_dual:
        # Cross-braid non-interference holds iff Braid-B completed target slow epochs post-poison
        # with zero Braid-B poison flushes and strict bounded RAM while Braid-A stalled.
        non_interference_ok = (
            ram_ok
            and slow_epochs_post_poison >= cfg.target_slow_epochs
            and braid_b_flushes == 0
            and fast_epochs_post_poison == 0
        )
    else:
        non_interference_ok = ram_ok

    fast_k_pk, fast_k_ct = scheme.fast_kem.chunks_required(payload_bytes)

    return SimulationResult(
        scheme_name=scheme.name,
        header_budget=cfg.header_budget,
        framing_bytes=scheme.framing_bytes,
        payload_bytes=payload_bytes,
        policy=cfg.policy,
        loss_rate=cfg.loss_rate,
        reorder_window=cfg.reorder_window,
        traffic_profile=cfg.traffic_profile,
        seed=cfg.seed,
        flood_chunks=cfg.flood_chunks,
        poison_braid_a_at_msg=cfg.poison_braid_a_at_msg,
        fast_k_pk=fast_k_pk,
        fast_k_ct=fast_k_ct,
        slow_k_pk=slow_k_pk,
        slow_k_ct=slow_k_ct,
        slow_requires_gf16=slow_gf16,
        total_messages_sent=total_messages_sent,
        total_packets_dropped=total_packets_dropped,
        total_pq_header_bytes=total_pq_header_bytes,
        total_x25519_dh_bytes=total_x25519_dh_bytes,
        mean_pq_header_bytes_per_msg=(total_pq_header_bytes / total_messages_sent) if total_messages_sent else 0.0,
        fast_epochs_completed=len(fast_active_heals),
        fast_epochs_post_poison=fast_epochs_post_poison,
        fast_heal_active_median_msgs=_percentile(fast_active_heals, 50.0),
        fast_heal_active_p95_msgs=_percentile(fast_active_heals, 95.0),
        fast_heal_cycle_median_msgs=_percentile(fast_cycle_heals, 50.0),
        fast_heal_cycle_p95_msgs=_percentile(fast_cycle_heals, 95.0),
        fast_header_bytes_per_healed_epoch=(
            sum(fast_epoch_bytes_list) / len(fast_epoch_bytes_list) if fast_epoch_bytes_list else float("nan")
        ),
        fast_slot_share=(fast_chunk_msgs / total_messages_sent) if total_messages_sent else 0.0,
        slow_epochs_completed=len(slow_active_heals),
        slow_epochs_post_poison=slow_epochs_post_poison,
        slow_heal_active_median_msgs=_percentile(slow_active_heals, 50.0),
        slow_heal_active_p95_msgs=_percentile(slow_active_heals, 95.0),
        slow_heal_cycle_median_msgs=_percentile(slow_cycle_heals, 50.0),
        slow_heal_cycle_p95_msgs=_percentile(slow_cycle_heals, 95.0),
        slow_header_bytes_per_healed_epoch=(
            sum(slow_epoch_bytes_list) / len(slow_epoch_bytes_list) if slow_epoch_bytes_list else float("nan")
        ),
        slow_slot_share=(slow_chunk_msgs / total_messages_sent) if total_messages_sent else 0.0,
        peak_ram_braid_a_bytes=peak_a,
        cap_ram_braid_a_bytes=cap_a,
        peak_ram_braid_b_bytes=peak_b,
        cap_ram_braid_b_bytes=cap_b,
        peak_ram_session_bytes=peak_session,
        cap_ram_session_bytes=cap_session,
        ram_invariant_holds=ram_ok,
        flood_chunks_rejected=flood_rejected,
        braid_a_poison_flushes=braid_a_flushes,
        braid_b_poison_flushes=braid_b_flushes,
        cross_braid_non_interference_holds=non_interference_ok,
    )
