"""Exact NIST Level 5 KEM parameters, wire framing sizes, and bounded RAM caps for EXP-001."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Optional

# Verified NIST Level 5 KEM sizes and classical X25519 share size (bytes).
X25519_SHARE_BYTES: int = 32

# Authenticated PQ chunk header framing bytes (carried inside outer CMT-4 AEAD AD/header MAC):
# Single-braid SPQR (16 B):
#   version_flags(1) + epoch_id(4) + chunk_index(2) + k_chunks(2) + object_bytes(2)
#   + peer_ack_epoch_a(4) + ack_flags(1) = 16 B.
# DualBraid (20 B):
#   version_flags(1) + epoch_id(4) + chunk_index(2) + k_chunks(2) + object_bytes(2)
#   + peer_ack_epoch_a(4) + peer_ack_epoch_b(4) + ack_flags(1) = 20 B.
SPQR_FRAMING_BYTES: int = 16
DUALBRAID_FRAMING_BYTES: int = 20

# Per-braid memory accounting constants (bytes).
BRAID_FIXED_STATE_BYTES: int = 128
BRAID_SEED_SK_BYTES: int = 64  # Seed-only private key storage (ATK-03 / ePrint 2024/523).
CHUNK_SLOT_META_BYTES: int = 4  # uint16 chunk_index + uint16 flags/offset in ring buffer.
MAX_CONCURRENT_RECV_EPOCHS: int = 2  # Active expected epoch e and single lookahead epoch e+1.

# GF(2^8) Reed-Solomon maximum codeword length (triggers GF(2^16) requirement when exceeded).
GF256_MAX_CODEWORD_SYMBOLS: int = 255
GF65536_MAX_CODEWORD_SYMBOLS: int = 65535


@dataclass(frozen=True)
class KEMSpec:
    """Verified byte sizes and cryptographic family metadata for one KEM."""

    name: str
    family: str
    pk_bytes: int
    ct_bytes: int
    sk_seed_bytes: int = BRAID_SEED_SK_BYTES

    @property
    def round_trip_bytes(self) -> int:
        return self.pk_bytes + self.ct_bytes

    def chunks_required(self, payload_bytes: int) -> tuple[int, int]:
        """Return (k_pk, k_ct) exact MDS Reed-Solomon threshold chunk counts."""
        if payload_bytes <= 0:
            raise ValueError(f"payload_bytes must be positive, got {payload_bytes}")
        k_pk = math.ceil(self.pk_bytes / payload_bytes)
        k_ct = math.ceil(self.ct_bytes / payload_bytes)
        return k_pk, k_ct

    def requires_gf16(self, payload_bytes: int, parity_factor: float = 1.5) -> bool:
        """Check whether GF(2^8) (n <= 255) overflows for this KEM at the given chunk payload."""
        k_pk, k_ct = self.chunks_required(payload_bytes)
        max_k = max(k_pk, k_ct)
        return max_k > GF256_MAX_CODEWORD_SYMBOLS or math.ceil(max_k * parity_factor) > GF256_MAX_CODEWORD_SYMBOLS


KEMS: Dict[str, KEMSpec] = {
    "ML-KEM-1024": KEMSpec(
        name="ML-KEM-1024",
        family="structured_module_lwe",
        pk_bytes=1568,
        ct_bytes=1568,
    ),
    "HQC-256": KEMSpec(
        name="HQC-256",
        family="code_based_qcmdpc_hqc",
        pk_bytes=7237,
        ct_bytes=14421,
    ),
    "FrodoKEM-1344": KEMSpec(
        name="FrodoKEM-1344",
        family="unstructured_lwe_salted",
        pk_bytes=21520,
        ct_bytes=21696,
    ),
    "eFrodoKEM-1344": KEMSpec(
        name="eFrodoKEM-1344",
        family="unstructured_lwe_ephemeral",
        pk_bytes=21520,
        ct_bytes=21632,
    ),
}


@dataclass(frozen=True)
class SchemeConfig:
    """Protocol configuration pairing a fast PQ braid with an optional slow backup PQ braid."""

    name: str
    fast_kem: KEMSpec
    slow_kem: Optional[KEMSpec]
    framing_bytes: int

    @property
    def is_dual(self) -> bool:
        return self.slow_kem is not None

    def payload_bytes(self, header_budget: int) -> int:
        payload = header_budget - self.framing_bytes
        if payload <= 0 or payload % 2 != 0:
            raise ValueError(
                f"Header budget {header_budget} minus framing {self.framing_bytes} "
                f"must produce a positive even GF(2^16)-aligned payload, got {payload}."
            )
        return payload

    def braid_ram_cap_bytes(self, kem: KEMSpec, header_budget: int) -> int:
        """Exact deterministic per-braid hard RAM ceiling (bytes) for one endpoint.

        An endpoint holds at most:
          - fixed control state (128 B) + active seed secret key (64 B)
          - one active outbound object buffer: max(pk_bytes, ct_bytes)
          - MAX_CONCURRENT_RECV_EPOCHS (2) inbound receive epoch slots, each storing at most
            max(k_pk, k_ct) chunks of (payload_bytes + CHUNK_SLOT_META_BYTES) bytes.
        """
        payload = self.payload_bytes(header_budget)
        k_pk, k_ct = kem.chunks_required(payload)
        max_k = max(k_pk, k_ct)
        max_obj = max(kem.pk_bytes, kem.ct_bytes)
        recv_slot_max = max_k * (payload + CHUNK_SLOT_META_BYTES)
        return (
            BRAID_FIXED_STATE_BYTES
            + kem.sk_seed_bytes
            + max_obj
            + MAX_CONCURRENT_RECV_EPOCHS * recv_slot_max
        )

    def session_ram_cap_bytes(self, header_budget: int) -> int:
        """Total hard RAM ceiling per endpoint across all active braids."""
        total = self.braid_ram_cap_bytes(self.fast_kem, header_budget)
        if self.slow_kem is not None:
            total += self.braid_ram_cap_bytes(self.slow_kem, header_budget)
        return total


SCHEMES: Dict[str, SchemeConfig] = {
    "SPQR-MLKEM1024": SchemeConfig(
        name="SPQR-MLKEM1024",
        fast_kem=KEMS["ML-KEM-1024"],
        slow_kem=None,
        framing_bytes=SPQR_FRAMING_BYTES,
    ),
    "DualBraid-HQC256": SchemeConfig(
        name="DualBraid-HQC256",
        fast_kem=KEMS["ML-KEM-1024"],
        slow_kem=KEMS["HQC-256"],
        framing_bytes=DUALBRAID_FRAMING_BYTES,
    ),
    "DualBraid-Frodo1344": SchemeConfig(
        name="DualBraid-Frodo1344",
        fast_kem=KEMS["ML-KEM-1024"],
        slow_kem=KEMS["FrodoKEM-1344"],
        framing_bytes=DUALBRAID_FRAMING_BYTES,
    ),
    "DualBraid-eFrodo1344": SchemeConfig(
        name="DualBraid-eFrodo1344",
        fast_kem=KEMS["ML-KEM-1024"],
        slow_kem=KEMS["eFrodoKEM-1344"],
        framing_bytes=DUALBRAID_FRAMING_BYTES,
    ),
}


@dataclass(frozen=True)
class SimulationConfig:
    """Complete deterministic configuration for one discrete-event simulation run."""

    scheme_name: str
    header_budget: int = 128
    policy: str = "adaptive"  # single_braid | static_75_25 | static_50_50 | static_25_75 | adaptive
    loss_rate: float = 0.0
    reorder_window: int = 0
    traffic_profile: str = "bidirectional_turns"  # bidirectional_turns | asymmetric_bursts
    seed: int = 20261205
    target_slow_epochs: int = 25
    target_fast_epochs: int = 40
    max_messages: int = 450_000
    proactive_parity_ratio: float = 0.20  # Adaptive proactive FEC cushion before yielding slot.
    flood_chunks: int = 0  # Adversarial chunk flood count injected across both braids.
    poison_braid_a_at_msg: Optional[int] = None  # Permanently poison/corrupt Braid-A from this msg.
    stall_backoff_multiplier: float = 3.0  # Braid-A enters low-duty probe after 3*k unacked chunks.
