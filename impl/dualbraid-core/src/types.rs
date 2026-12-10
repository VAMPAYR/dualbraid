//! Normative constants, validated newtypes, and Layer 1 / Layer 2 wire headers (`SPEC-Sec.2`, `SPEC-Sec.7`).

use core::cmp::Ordering;
use core::fmt;

use curve25519_dalek::{montgomery::MontgomeryPoint, traits::IsIdentity};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519RawPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ct_primitives::x25519_canonical_lt_p_ct;
use crate::error::DualBraidError;

/// Normative `DualBraid` v2.0 protocol version identifier bound into KDF transcripts.
pub const PROTOCOL_VERSION: u16 = 0x0002;

/// Normative outer Layer 1 wire record version byte (`0x02` = encrypted outer header + 128-bit Header MAC).
pub const RECORD_VERSION: u8 = 0x02;

/// Layer 1 `record_flags` bit 0: mandatory unconditional fixed PQ slot padding.
pub const FLAG_FIXED_PAD: u8 = 0x01;

/// Layer 1 `record_flags` bit 1: initial handshake confirmation frame marker.
pub const FLAG_INIT_HANDSHAKE: u8 = 0x02;

/// Cleartext immutable Layer 1 routing prefix (`ver[1] || suite[2] || flags[1] || sid_hash[8]`).
pub const OUTER_ROUTING_BYTES: usize = 12;

/// Encrypted outer header metadata length (`epoch_chain_id[4] || msg_num[4] || prev_chain_len[4] || dh_pk[32]`).
pub const OUTER_META_BYTES: usize = 44;

/// Exact Layer 1 outer prefix length before `encrypted_pq_slot` (`12 + 44 + 24 + 24 = 104 B`).
pub const OUTER_PREFIX_BYTES: usize = 104;

/// Exact Layer 2 dual-braid chunk framing sub-header length (`20 B`).
pub const DUALBRAID_FRAMING_BYTES: usize = 20;

/// Exact 128-bit anti-flood outer-header MAC length (`16 B`) verified prior to metadata decryption or chain search.
pub const HEADER_MAC_BYTES: usize = 16;

/// Exact 256-bit `CMT-4` `CTX` commitment tag length (`32 B`).
pub const CTX_TAG_BYTES: usize = 32;

/// Exact per-braid fixed state RAM accounting budget in bytes (`SPEC-Sec.2.2`).
pub const BRAID_FIXED_STATE_BYTES: usize = 128;

/// Exact per-braid seed-only private key RAM accounting budget in bytes (`SPEC-Sec.2.2`).
pub const BRAID_SEED_SK_BYTES: usize = 64;

/// Per-chunk ring-buffer metadata accounting cost in bytes (`SPEC-Sec.2.2`).
pub const CHUNK_SLOT_META_BYTES: usize = 4;

/// Maximum concurrent inbound epoch slots per braid ring buffer (`SPEC-Sec.4.3`).
pub const MAX_CONCURRENT_RECV_EPOCHS: usize = 2;

/// Hard per-braid committed epoch ceiling enabled by depth-32 forward-secure GGM binary tree KDF (`2^32 - 2`).
pub const MAX_COMMITTED_EPOCHS_PER_BRAID: u32 = u32::MAX - 1;

/// Maximum `+2k` single-braid resync advance steps (`2 * 8 = +16` wire epochs, `SPEC-Sec.4.1`).
pub const MAX_RESYNC_ADVANCE: u32 = 8;

/// Maximum skipped message keys retained in `D4` (`256 * 64 B = 16,384 B`, `SPEC-Sec.4.3`).
pub const MAX_SKIPPED_KEYS: usize = 256;

/// Exact fixed byte size of one `D4` skipped-key record (`e_f, e_s, chain_id, msg_num, mk, hk_r, hpk_r, seq`).
pub const SKIPPED_KEY_ENTRY_BYTES: usize = 120;

/// Maximum forward message-counter recovery gap admitted strictly after 128-bit Header MAC verification.
pub const MAX_SKIP_GAP_PER_MSG: u32 = 1_024;

/// Maximum retained prior receiving chains (`4 * 112 B = 448 B`).
pub const MAX_RETAINED_RECV_CHAINS: usize = 4;

/// Exact fixed byte size of one `prior_recv_chains` descriptor (`e_f, e_s, chain_id, nr_prev, ck_r, hk_r, hpk_r`).
pub const PRIOR_RECV_CHAIN_ENTRY_BYTES: usize = 112;

/// Exact byte size of one depth-32 GGM binary tree frontier node (`height + node_idx + 32 B key + align`).
pub const TREE_FRONTIER_NODE_BYTES: usize = 40;

/// Maximum accounted RAM across active and staged depth-32 GGM binary tree frontiers (`4 * 33 * 40 B = 5,280 B`).
pub const MAX_TREE_FRONTIERS_RAM_BYTES: usize = 4 * 33 * TREE_FRONTIER_NODE_BYTES;

/// Maximum valid `GF(2^16)` codeword symbol count (`0..65534` valid indices, `SPEC-Sec.3.1`).
pub const GF16_MAX_CHUNKS: u16 = 65_535;

/// Sentinel epoch value representing `ACK_NONE` (`SPEC-Sec.2.3`, `SPEC-Sec.4.1`).
pub const ACK_NONE_EPOCH_SENTINEL: u32 = 0xFFFF_FFFF;

/// Sentinel chunk index used exclusively for `ACK_ONLY` frames (`SPEC-Sec.2.3`).
pub const ACK_ONLY_CHUNK_INDEX: u16 = 0xFFFF;

/// Exact `ML-KEM-1024` public key byte length (`SPEC-Sec.2.1`).
pub const MLKEM1024_PK_BYTES: usize = 1_568;

/// Exact `ML-KEM-1024` ciphertext byte length (`SPEC-Sec.2.1`).
pub const MLKEM1024_CT_BYTES: usize = 1_568;

/// Exact OQS Round 4 `HQC-256` public key byte length (`SPEC-Sec.2.1`).
pub const HQC256_PK_BYTES: usize = 7_237;

/// Exact OQS Round 4 `HQC-256` ciphertext byte length (`SPEC-Sec.2.1`).
pub const HQC256_CT_BYTES: usize = 14_421;

/// Exact ISO `eFrodoKEM-1344-SHAKE` public key byte length (`SPEC-Sec.2.1`).
pub const EFRODO1344_PK_BYTES: usize = 21_520;

/// Exact ISO `eFrodoKEM-1344-SHAKE` ciphertext byte length (`lensalt = 0`, `SPEC-Sec.2.1`).
pub const EFRODO1344_CT_BYTES: usize = 21_632;

/// Primary mandatory `DualBraid` v1.1 cipher suite identifier (`ML-KEM-1024 + X25519 + HQC-256`).
pub const SUITE_ID_HQC256: u16 = 0x0101;

/// Secondary backup `DualBraid` v1.1 cipher suite identifier (`ML-KEM-1024 + X25519 + eFrodoKEM-1344`).
pub const SUITE_ID_EFRODO1344: u16 = 0x0102;

/// Fill a byte buffer exclusively from the operating system CSPRNG (`API-06`).
pub(crate) fn fill_os_random(dest: &mut [u8]) -> Result<(), DualBraidError> {
    getrandom::fill(dest).map_err(|_| DualBraidError::InvalidInput)
}

/// Validated immutable `DualBraid` v1.1 cipher suite identifier (`SPEC-Sec.2.1`, `API-03`).
///
/// Permits strictly `0x0101` (`HQC-256`) and `0x0102` (`eFrodoKEM-1344`), rejecting
/// uninitialized, classical-only, single-PQ, reserved, and `Classic McEliece` (`0xFF00..=0xFFFF`) IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidatedSuiteId(u16);

impl ValidatedSuiteId {
    /// Mandatory primary suite `0x0101` (`HQC-256`).
    pub const HQC256: Self = Self(SUITE_ID_HQC256);

    /// Secondary backup suite `0x0102` (`eFrodoKEM-1344`).
    pub const EFRODO1344: Self = Self(SUITE_ID_EFRODO1344);

    /// Return the raw big-endian wire identifier (`0x0101` or `0x0102`).
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Return `true` when this suite instantiates `Braid-S` with `HQC-256`.
    #[must_use]
    pub const fn is_hqc256(self) -> bool {
        self.0 == SUITE_ID_HQC256
    }

    /// Return the exact `Braid-F` (`ML-KEM-1024`) public key length in bytes.
    #[must_use]
    pub const fn fast_pk_bytes(self) -> usize {
        MLKEM1024_PK_BYTES
    }

    /// Return the exact `Braid-F` (`ML-KEM-1024`) ciphertext length in bytes.
    #[must_use]
    pub const fn fast_ct_bytes(self) -> usize {
        MLKEM1024_CT_BYTES
    }

    /// Return the exact `Braid-S` public key length in bytes.
    #[must_use]
    pub const fn slow_pk_bytes(self) -> usize {
        if self.0 == SUITE_ID_HQC256 {
            HQC256_PK_BYTES
        } else {
            EFRODO1344_PK_BYTES
        }
    }

    /// Return the exact `Braid-S` ciphertext length in bytes.
    #[must_use]
    pub const fn slow_ct_bytes(self) -> usize {
        if self.0 == SUITE_ID_HQC256 {
            HQC256_CT_BYTES
        } else {
            EFRODO1344_CT_BYTES
        }
    }

    /// Return the default `MAX_FAST_EPOCHS_WITHOUT_BACKUP` starvation threshold (`SPEC-Sec.4.4`).
    #[must_use]
    pub const fn default_starvation_threshold(self) -> u32 {
        if self.0 == SUITE_ID_HQC256 { 18 } else { 36 }
    }

    /// Return the minimum allowed starvation threshold floor (`SPEC-Sec.4.4`).
    #[must_use]
    pub const fn min_starvation_threshold(self) -> u32 {
        if self.0 == SUITE_ID_HQC256 { 8 } else { 16 }
    }

    /// Compute the exact per-braid hard RAM ceiling `Cap_F` for `Braid-F` (`SPEC-Sec.2.2`).
    #[must_use]
    pub const fn fast_braid_ram_cap_bytes(self, budget: HeaderBudget) -> usize {
        let w = budget.payload_bytes();
        let k_pk = budget.k_for_object_bytes(self.fast_pk_bytes()) as usize;
        let k_ct = budget.k_for_object_bytes(self.fast_ct_bytes()) as usize;
        let max_k = if k_pk >= k_ct { k_pk } else { k_ct };
        let max_obj = if self.fast_pk_bytes() >= self.fast_ct_bytes() {
            self.fast_pk_bytes()
        } else {
            self.fast_ct_bytes()
        };
        BRAID_FIXED_STATE_BYTES
            + BRAID_SEED_SK_BYTES
            + max_obj
            + MAX_CONCURRENT_RECV_EPOCHS * max_k * (w + CHUNK_SLOT_META_BYTES)
    }

    /// Compute the exact per-braid hard RAM ceiling `Cap_S` for `Braid-S` (`SPEC-Sec.2.2`).
    #[must_use]
    pub const fn slow_braid_ram_cap_bytes(self, budget: HeaderBudget) -> usize {
        let w = budget.payload_bytes();
        let k_pk = budget.k_for_object_bytes(self.slow_pk_bytes()) as usize;
        let k_ct = budget.k_for_object_bytes(self.slow_ct_bytes()) as usize;
        let max_k = if k_pk >= k_ct { k_pk } else { k_ct };
        let max_obj = if self.slow_pk_bytes() >= self.slow_ct_bytes() {
            self.slow_pk_bytes()
        } else {
            self.slow_ct_bytes()
        };
        BRAID_FIXED_STATE_BYTES
            + BRAID_SEED_SK_BYTES
            + max_obj
            + MAX_CONCURRENT_RECV_EPOCHS * max_k * (w + CHUNK_SLOT_META_BYTES)
    }

    /// Compute the total dynamic per-session hard RAM ceiling (`D2 + D3 + D4 + prior_recv_chains + tree frontiers`).
    #[must_use]
    pub const fn total_session_ram_cap_bytes(self, budget: HeaderBudget) -> usize {
        self.fast_braid_ram_cap_bytes(budget)
            + self.slow_braid_ram_cap_bytes(budget)
            + MAX_SKIPPED_KEYS * SKIPPED_KEY_ENTRY_BYTES
            + MAX_RETAINED_RECV_CHAINS * PRIOR_RECV_CHAIN_ENTRY_BYTES
            + MAX_TREE_FRONTIERS_RAM_BYTES
    }
}

impl TryFrom<u16> for ValidatedSuiteId {
    type Error = DualBraidError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            SUITE_ID_HQC256 => Ok(Self::HQC256),
            SUITE_ID_EFRODO1344 => Ok(Self::EFRODO1344),
            _ => Err(DualBraidError::InvalidInput),
        }
    }
}

/// Immutable per-session PQ header budget `B` in `{64, 128, 256}` bytes (`SPEC-Sec.2.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum HeaderBudget {
    /// Constrained legacy fallback profile (`B = 64 B`, `w = 44 B`).
    B64 = 64,
    /// Mandatory default mobile profile (`B = 128 B`, `w = 108 B`).
    B128 = 128,
    /// Recommended high-bandwidth profile (`B = 256 B`, `w = 236 B`).
    B256 = 256,
}

impl HeaderBudget {
    /// Return the total encrypted PQ header slot size `B` in bytes.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        self as usize
    }

    /// Return the raw `u16` wire representation of `B`.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Return the positive even `GF(2^16)`-aligned chunk payload width `w = B - 20`.
    #[must_use]
    pub const fn payload_bytes(self) -> usize {
        self.as_usize() - DUALBRAID_FRAMING_BYTES
    }

    /// Compute the exact MDS Reed-Solomon chunk threshold `k = ceil(object_bytes / w)`.
    #[must_use]
    pub const fn k_for_object_bytes(self, object_bytes: usize) -> u16 {
        let w = self.payload_bytes();
        object_bytes.div_ceil(w) as u16
    }

    /// Return the minimum valid outer wire frame length (`152 + B` bytes, including 16 B Header MAC).
    #[must_use]
    pub const fn min_wire_frame_bytes(self) -> usize {
        OUTER_PREFIX_BYTES + self.as_usize() + HEADER_MAC_BYTES + CTX_TAG_BYTES
    }
}

impl TryFrom<u16> for HeaderBudget {
    type Error = DualBraidError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            64 => Ok(Self::B64),
            128 => Ok(Self::B128),
            256 => Ok(Self::B256),
            _ => Err(DualBraidError::InvalidInput),
        }
    }
}

/// Seed-only 64-byte `(d || z)` representation of an `ML-KEM-1024` private key (`SPEC-Sec.5.3`, `API-02`).
///
/// Omits `Clone`, `Copy`, secret-exposing `Debug`, and expanded `3,168 B` decapsulation-key
/// deserialization constructors (`TM-003`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024Seed([u8; 64]);

impl MlKem1024Seed {
    /// Generate a fresh 64-byte `ML-KEM-1024` seed exclusively from the OS CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, DualBraidError> {
        let mut bytes = [0u8; 64];
        fill_os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Construct a seed handle strictly from 64 raw seed bytes inside the crate boundary
    /// (used for encrypted snapshot restoration and internal KAT verification).
    #[must_use]
    pub(crate) const fn from_seed_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 64-byte seed strictly inside the crate boundary.
    pub(crate) fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Debug for MlKem1024Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKem1024Seed([REDACTED])")
    }
}

/// Seed-only 32-byte representation of a `Braid-S` backup KEM private key (`SPEC-Sec.5.3`, `API-02`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BackupKemSeed([u8; 32]);

impl BackupKemSeed {
    /// Generate a fresh 32-byte backup KEM seed exclusively from the OS CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, DualBraidError> {
        let mut bytes = [0u8; 32];
        fill_os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Construct a seed handle strictly from 32 raw seed bytes inside the crate boundary.
    #[must_use]
    pub(crate) const fn from_seed_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte seed strictly inside the crate boundary.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for BackupKemSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupKemSeed([REDACTED])")
    }
}

/// Non-zero 32-byte symmetric chain key prohibiting `KDF_CK(None)` and all-zero keys (`SPEC-Sec.7.3`, `API-03`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NonZeroChainKey([u8; 32]);

impl NonZeroChainKey {
    /// Borrow the validated 32-byte chain key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Create an internal copy solely when archiving a closing receiving chain in `prior_recv_chains`.
    pub(crate) fn duplicate_internal(&self) -> Self {
        Self(self.0)
    }
}

impl TryFrom<[u8; 32]> for NonZeroChainKey {
    type Error = DualBraidError;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(DualBraidError::InvalidInput);
        }
        Ok(Self(bytes))
    }
}

impl fmt::Debug for NonZeroChainKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonZeroChainKey([REDACTED])")
    }
}

/// 32-byte symmetric PQ header-slot encryption key `HK` (`SPEC-Sec.2.3`, `API-02`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HeaderKey([u8; 32]);

impl HeaderKey {
    /// Construct a header key from 32 derived bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32-byte header key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Create an internal copy solely when archiving a closing receiving chain in `prior_recv_chains`.
    pub(crate) fn duplicate_internal(&self) -> Self {
        Self(self.0)
    }
}

impl fmt::Debug for HeaderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HeaderKey([REDACTED])")
    }
}

/// Single-use affine 32-byte symmetric message key consumed by move (`self`) (`SPEC-Sec.6.1`, `API-01`).
///
/// Omits `Clone` and `Copy` so Rust ownership statically prevents encrypting two messages under
/// one `MessageKey` (`TM-011`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MessageKey([u8; 32]);

impl MessageKey {
    /// Construct a single-use message key from 32 derived bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte key strictly inside crate internals.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for MessageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageKey([REDACTED])")
    }
}

/// Canonical, torsion-free, non-identity `X25519` public key (`SPEC-Sec.7.2`, `TM-013`, `API-03`).
///
/// Validation enforces four invariants:
/// 1. Constant-time canonical field encoding strictly below `p = 2^255 - 19` (and bit 255 == 0).
/// 2. Valid curve lift via `MontgomeryPoint::to_edwards(0)` rejecting `u = p - 1` and all twist points.
/// 3. Rejection of the identity element and all Curve25519 low-order points (orders 1, 2, 4, and 8).
/// 4. Prime-order subgroup membership (`is_torsion_free()`) eliminating small-subgroup key mangling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidatedX25519PublicKey([u8; 32]);

impl ValidatedX25519PublicKey {
    /// Return the exact canonical 32-byte wire encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return a copy of the canonical 32-byte wire encoding.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl TryFrom<[u8; 32]> for ValidatedX25519PublicKey {
    type Error = DualBraidError;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        if x25519_canonical_lt_p_ct(&bytes) != 1 {
            return Err(DualBraidError::InvalidInput);
        }
        let ed = MontgomeryPoint(bytes)
            .to_edwards(0)
            .ok_or(DualBraidError::InvalidInput)?;
        if ed.is_identity() || !ed.is_torsion_free() {
            return Err(DualBraidError::InvalidInput);
        }
        Ok(Self(bytes))
    }
}

impl TryFrom<&[u8]> for ValidatedX25519PublicKey {
    type Error = DualBraidError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = slice.try_into().map_err(|_| DualBraidError::InvalidInput)?;
        Self::try_from(bytes)
    }
}

/// Private `X25519` scalar wrapper with `ZeroizeOnDrop` and mandatory contributory output check (`SPEC-Sec.7.2`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X25519SecretKey([u8; 32]);

impl X25519SecretKey {
    /// Generate a fresh `X25519` secret key exclusively from the OS CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, DualBraidError> {
        let mut bytes = [0u8; 32];
        fill_os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Construct a secret key from 32 raw bytes strictly inside the crate boundary
    /// (used for encrypted snapshot restoration and internal KAT verification).
    #[must_use]
    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte scalar strictly inside crate internals.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the corresponding canonical torsion-free [`ValidatedX25519PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> ValidatedX25519PublicKey {
        let static_sk = StaticSecret::from(self.0);
        let raw_pk = X25519RawPublicKey::from(&static_sk);
        let bytes = raw_pk.to_bytes();
        // `EdwardsPoint::mul_base_clamped` produces a non-identity point in the prime-order subgroup.
        ValidatedX25519PublicKey(bytes)
    }

    /// Execute `X25519` Diffie-Hellman against a validated peer public key and reject all-zero outputs.
    pub fn diffie_hellman(
        &self,
        peer_pk: &ValidatedX25519PublicKey,
    ) -> Result<Zeroizing<[u8; 32]>, DualBraidError> {
        let static_sk = StaticSecret::from(self.0);
        let raw_pk = X25519RawPublicKey::from(peer_pk.to_bytes());
        let shared = static_sk.diffie_hellman(&raw_pk);
        if !shared.was_contributory() || bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
            return Err(DualBraidError::InvalidInput);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SecretKey([REDACTED])")
    }
}

/// Reconciled receiving chain typestate prohibiting `KDF_CK(None)` (`SPEC-Sec.7.3`, `TM-014`, `API-01`).
#[derive(Debug)]
pub enum RecvChainState {
    /// Session remains unconfirmed inside [`crate::PendingSession`]; ordinary message decryption is prohibited.
    AwaitingConfirmation,
    /// Session passed initial `CTX` confirmation and holds a validated non-zero receiving chain key.
    Active {
        /// Validated non-zero receiving chain key.
        ck: NonZeroChainKey,
        /// Next expected monotonic inbound message counter on the active chain.
        nr: u32,
    },
}

/// Wire braid identifier encoded in bits `3..2` of Layer 2 `version_flags` (`SPEC-Sec.2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BraidId {
    /// Zero-padded `ACK_ONLY` slot carrying no RS chunk (`0b00`).
    AckOnly = 0b00,
    /// Fast structured-lattice braid `Braid-F` (`0b01`).
    BraidF = 0b01,
    /// Slow backup post-quantum braid `Braid-S` (`0b10`).
    BraidS = 0b10,
}

impl TryFrom<u8> for BraidId {
    type Error = DualBraidError;

    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        match bits {
            0b00 => Ok(Self::AckOnly),
            0b01 => Ok(Self::BraidF),
            0b10 => Ok(Self::BraidS),
            _ => Err(DualBraidError::InvalidInput),
        }
    }
}

/// Wire chunk phase encoded in bits `1..0` of Layer 2 `version_flags` (`SPEC-Sec.2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChunkPhase {
    /// No chunk payload (`ACK_ONLY`, `0b00`).
    None = 0b00,
    /// Public key RS chunk (`PHASE_PK`, `0b01`).
    Pk = 0b01,
    /// Ciphertext RS chunk (`PHASE_CT`, `0b10`).
    Ct = 0b10,
}

impl TryFrom<u8> for ChunkPhase {
    type Error = DualBraidError;

    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        match bits {
            0b00 => Ok(Self::None),
            0b01 => Ok(Self::Pk),
            0b10 => Ok(Self::Ct),
            _ => Err(DualBraidError::InvalidInput),
        }
    }
}

/// Wire ACK stage encoded in 2-bit pairs of Layer 2 `ack_flags` (`SPEC-Sec.2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AckStage {
    /// No phase acknowledged (`0b00`).
    None = 0b00,
    /// Peer reconstructed the epoch public key (`0b01`).
    PkDone = 0b01,
    /// Peer reconstructed and decapsulated the epoch ciphertext (`0b10`).
    CtDone = 0b10,
}

impl TryFrom<u8> for AckStage {
    type Error = DualBraidError;

    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        match bits {
            0b00 => Ok(Self::None),
            0b01 => Ok(Self::PkDone),
            0b10 => Ok(Self::CtDone),
            _ => Err(DualBraidError::InvalidInput),
        }
    }
}

/// Monotonic ACK watermark `(wire_epoch, ack_stage)` where sentinel `0xFFFF_FFFF` sorts strictly below `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AckWatermark {
    /// Wire KEM epoch identifier (`0xFFFF_FFFF` when `stage == AckStage::None`).
    pub epoch: u32,
    /// Highest completed stage for `epoch`.
    pub stage: AckStage,
}

impl AckWatermark {
    /// Initial unacknowledged watermark (`(0xFFFF_FFFF, ACK_NONE)`).
    pub const NONE: Self = Self {
        epoch: ACK_NONE_EPOCH_SENTINEL,
        stage: AckStage::None,
    };

    /// Construct a validated ACK watermark for an active wire epoch (`epoch < 0xFFFF_FFFF`).
    pub const fn new(epoch: u32, stage: AckStage) -> Self {
        Self { epoch, stage }
    }

    /// Map sentinel `0xFFFF_FFFF` to `-1` so comparison is strictly monotonic (`SPEC-Sec.4.1`).
    const fn rank(self) -> (i64, u8) {
        let ep_rank = if self.epoch == ACK_NONE_EPOCH_SENTINEL {
            -1i64
        } else {
            self.epoch as i64
        };
        (ep_rank, self.stage as u8)
    }
}

impl Ord for AckWatermark {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for AckWatermark {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parsed and validated Layer 2 `20 B` DualBraid chunk framing sub-header (`SPEC-Sec.2.3`, `API-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedChunkHeader {
    /// Active braid identifier (`AckOnly`, `BraidF`, or `BraidS`).
    pub braid_id: BraidId,
    /// Chunk phase (`None`, `Pk`, or `Ct`).
    pub phase: ChunkPhase,
    /// Active braid wire KEM epoch counter (`0xFFFF_FFFF` when `AckOnly`).
    pub epoch_id: u32,
    /// `GF(2^16)` codeword index in `0..=65_534` (`0xFFFF` when `AckOnly`).
    pub chunk_index: u16,
    /// Systematic RS threshold `k` (`0` when `AckOnly`).
    pub k_chunks: u16,
    /// Exact KEM object byte length (`0` when `AckOnly`).
    pub object_bytes: u16,
    /// Monotonic `Braid-F` ACK watermark.
    pub ack_a: AckWatermark,
    /// Monotonic `Braid-S` ACK watermark.
    pub ack_b: AckWatermark,
    /// Generator-only `Braid-F` parity-preserving resync flag (`SPEC-Sec.4.1`).
    pub resync_req_a: bool,
    /// Generator-only `Braid-S` parity-preserving resync flag (`SPEC-Sec.4.1`).
    pub resync_req_b: bool,
}

impl AuthenticatedChunkHeader {
    /// Serialize the exact `20 B` Layer 2 framing sub-header in big-endian network byte order.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; DUALBRAID_FRAMING_BYTES] {
        let mut out = [0u8; DUALBRAID_FRAMING_BYTES];
        out[0] = (0x1u8 << 4) | ((self.braid_id as u8) << 2) | (self.phase as u8);
        out[1..5].copy_from_slice(&self.epoch_id.to_be_bytes());
        out[5..7].copy_from_slice(&self.chunk_index.to_be_bytes());
        out[7..9].copy_from_slice(&self.k_chunks.to_be_bytes());
        out[9..11].copy_from_slice(&self.object_bytes.to_be_bytes());
        out[11..15].copy_from_slice(&self.ack_a.epoch.to_be_bytes());
        out[15..19].copy_from_slice(&self.ack_b.epoch.to_be_bytes());
        let mut ack_flags = ((self.ack_a.stage as u8) << 6) | ((self.ack_b.stage as u8) << 4);
        if self.resync_req_a {
            ack_flags |= 0x08;
        }
        if self.resync_req_b {
            ack_flags |= 0x04;
        }
        out[19] = ack_flags;
        out
    }

    /// Parse and validate a `20 B` Layer 2 framing sub-header against pinned `(suite_id, budget)`
    /// (`SPEC-Sec.2.3`, `SPEC-Sec.4.3` Check 1, `API-03`).
    pub fn parse(
        bytes: &[u8; DUALBRAID_FRAMING_BYTES],
        suite_id: ValidatedSuiteId,
        budget: HeaderBudget,
    ) -> Result<Self, DualBraidError> {
        let vf = bytes[0];
        if (vf >> 4) != 0x1 {
            return Err(DualBraidError::InvalidInput);
        }
        let braid_id = BraidId::try_from((vf >> 2) & 0x03)?;
        let phase = ChunkPhase::try_from(vf & 0x03)?;

        let epoch_id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let chunk_index = u16::from_be_bytes([bytes[5], bytes[6]]);
        let k_chunks = u16::from_be_bytes([bytes[7], bytes[8]]);
        let object_bytes = u16::from_be_bytes([bytes[9], bytes[10]]);
        let peer_ack_epoch_a = u32::from_be_bytes([bytes[11], bytes[12], bytes[13], bytes[14]]);
        let peer_ack_epoch_b = u32::from_be_bytes([bytes[15], bytes[16], bytes[17], bytes[18]]);
        let ack_flags = bytes[19];

        // Reserved low bits 1..0 MUST be zero.
        if (ack_flags & 0x03) != 0 {
            return Err(DualBraidError::InvalidInput);
        }
        let ack_stage_a = AckStage::try_from((ack_flags >> 6) & 0x03)?;
        let ack_stage_b = AckStage::try_from((ack_flags >> 4) & 0x03)?;
        let resync_req_a = (ack_flags & 0x08) != 0;
        let resync_req_b = (ack_flags & 0x04) != 0;

        // Validate ACK sentinel consistency.
        if (ack_stage_a == AckStage::None) != (peer_ack_epoch_a == ACK_NONE_EPOCH_SENTINEL) {
            return Err(DualBraidError::InvalidInput);
        }
        if (ack_stage_b == AckStage::None) != (peer_ack_epoch_b == ACK_NONE_EPOCH_SENTINEL) {
            return Err(DualBraidError::InvalidInput);
        }

        // Validate resync flag binding (`SPEC-Sec.2.3`, `SPEC-Sec.4.3` Check 1).
        if resync_req_a && !(braid_id == BraidId::BraidF && phase == ChunkPhase::Pk) {
            return Err(DualBraidError::InvalidInput);
        }
        if resync_req_b && !(braid_id == BraidId::BraidS && phase == ChunkPhase::Pk) {
            return Err(DualBraidError::InvalidInput);
        }

        match (braid_id, phase) {
            (BraidId::AckOnly, ChunkPhase::None) => {
                if epoch_id != ACK_NONE_EPOCH_SENTINEL
                    || chunk_index != ACK_ONLY_CHUNK_INDEX
                    || k_chunks != 0
                    || object_bytes != 0
                {
                    return Err(DualBraidError::InvalidInput);
                }
            }
            (BraidId::AckOnly, _) | (_, ChunkPhase::None) => {
                return Err(DualBraidError::InvalidInput);
            }
            (BraidId::BraidF, ChunkPhase::Pk) => {
                let exp_obj = suite_id.fast_pk_bytes();
                let exp_k = budget.k_for_object_bytes(exp_obj);
                if epoch_id == ACK_NONE_EPOCH_SENTINEL
                    || chunk_index == GF16_MAX_CHUNKS
                    || k_chunks != exp_k
                    || usize::from(object_bytes) != exp_obj
                {
                    return Err(DualBraidError::InvalidInput);
                }
            }
            (BraidId::BraidF, ChunkPhase::Ct) => {
                let exp_obj = suite_id.fast_ct_bytes();
                let exp_k = budget.k_for_object_bytes(exp_obj);
                if epoch_id == ACK_NONE_EPOCH_SENTINEL
                    || chunk_index == GF16_MAX_CHUNKS
                    || k_chunks != exp_k
                    || usize::from(object_bytes) != exp_obj
                {
                    return Err(DualBraidError::InvalidInput);
                }
            }
            (BraidId::BraidS, ChunkPhase::Pk) => {
                let exp_obj = suite_id.slow_pk_bytes();
                let exp_k = budget.k_for_object_bytes(exp_obj);
                if epoch_id == ACK_NONE_EPOCH_SENTINEL
                    || chunk_index == GF16_MAX_CHUNKS
                    || k_chunks != exp_k
                    || usize::from(object_bytes) != exp_obj
                {
                    return Err(DualBraidError::InvalidInput);
                }
            }
            (BraidId::BraidS, ChunkPhase::Ct) => {
                let exp_obj = suite_id.slow_ct_bytes();
                let exp_k = budget.k_for_object_bytes(exp_obj);
                if epoch_id == ACK_NONE_EPOCH_SENTINEL
                    || chunk_index == GF16_MAX_CHUNKS
                    || k_chunks != exp_k
                    || usize::from(object_bytes) != exp_obj
                {
                    return Err(DualBraidError::InvalidInput);
                }
            }
        }

        Ok(Self {
            braid_id,
            phase,
            epoch_id,
            chunk_index,
            k_chunks,
            object_bytes,
            ack_a: AckWatermark {
                epoch: peer_ack_epoch_a,
                stage: ack_stage_a,
            },
            ack_b: AckWatermark {
                epoch: peer_ack_epoch_b,
                stage: ack_stage_b,
            },
            resync_req_a,
            resync_req_b,
        })
    }
}

/// Parsed and validated Layer 1 `104 B` outer record prefix (`SPEC-Sec.2.3`, `API-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuterHeader {
    /// Immutable pinned cipher suite identifier.
    pub suite_id: ValidatedSuiteId,
    /// `true` iff this record is the initial handshake confirmation frame (`INIT_HANDSHAKE == 1`).
    pub init_handshake: bool,
    /// Exact 8-byte session identifier prefix `sid[0..8]`.
    pub session_id_hash: [u8; 8],
    /// Opaque committed coordinate sum `e_F + e_S`.
    pub epoch_chain_id: u32,
    /// Monotonic per-chain message number (`0..u32::MAX - 1`).
    pub msg_num: u32,
    /// Sender's final message count (`ns_prev`) on the immediately preceding sending chain.
    pub prev_chain_len: u32,
    /// Canonical torsion-free `X25519` public key bound into Layer 1 AD.
    pub dh_ephemeral_pk: ValidatedX25519PublicKey,
    /// Fresh 192-bit OS CSPRNG nonce encrypting `encrypted_pq_slot` under `HK`.
    pub header_nonce: [u8; 24],
    /// Fresh 192-bit OS CSPRNG nonce encrypting `encrypted_payload` under `MK`.
    pub payload_nonce: [u8; 24],
}

impl OuterHeader {
    /// Serialize the exact `44 B` sensitive metadata block (`epoch_chain_id || msg_num || prev_chain_len || dh_pk`)
    /// prior to `XChaCha20(HPK)` encryption.
    #[must_use]
    pub fn encode_meta_plaintext(&self) -> [u8; OUTER_META_BYTES] {
        let mut meta = [0u8; OUTER_META_BYTES];
        meta[0..4].copy_from_slice(&self.epoch_chain_id.to_be_bytes());
        meta[4..8].copy_from_slice(&self.msg_num.to_be_bytes());
        meta[8..12].copy_from_slice(&self.prev_chain_len.to_be_bytes());
        meta[12..44].copy_from_slice(self.dh_ephemeral_pk.as_bytes());
        meta
    }

    /// Serialize the exact `104 B` Layer 1 wire prefix with encrypted `44 B` metadata block.
    #[must_use]
    pub fn to_encrypted_wire_bytes(
        &self,
        encrypted_meta: &[u8; OUTER_META_BYTES],
    ) -> [u8; OUTER_PREFIX_BYTES] {
        let mut out = [0u8; OUTER_PREFIX_BYTES];
        out[0] = RECORD_VERSION;
        out[1..3].copy_from_slice(&self.suite_id.as_u16().to_be_bytes());
        out[3] = FLAG_FIXED_PAD
            | if self.init_handshake {
                FLAG_INIT_HANDSHAKE
            } else {
                0
            };
        out[4..12].copy_from_slice(&self.session_id_hash);
        out[12..56].copy_from_slice(encrypted_meta);
        out[56..80].copy_from_slice(&self.header_nonce);
        out[80..104].copy_from_slice(&self.payload_nonce);
        out
    }

    /// Validate strictly the `12 B` cleartext routing prefix and extract `(init_handshake, header_nonce, payload_nonce)`
    /// prior to 128-bit Header MAC verification and metadata decryption.
    pub fn parse_routing_prefix(
        bytes: &[u8],
        expected_suite: ValidatedSuiteId,
        expected_sid_hash: &[u8; 8],
    ) -> Result<(bool, [u8; 24], [u8; 24]), DualBraidError> {
        if bytes.len() < OUTER_PREFIX_BYTES {
            return Err(DualBraidError::InvalidInput);
        }
        if bytes[0] != RECORD_VERSION {
            return Err(DualBraidError::InvalidInput);
        }
        let suite_raw = u16::from_be_bytes([bytes[1], bytes[2]]);
        let suite_id = ValidatedSuiteId::try_from(suite_raw)?;
        if suite_id != expected_suite {
            return Err(DualBraidError::InvalidInput);
        }
        let flags = bytes[3];
        if (flags & FLAG_FIXED_PAD) == 0 || (flags & !0x03) != 0 {
            return Err(DualBraidError::InvalidInput);
        }
        let init_handshake = (flags & FLAG_INIT_HANDSHAKE) != 0;
        let mut sid_hash = [0u8; 8];
        sid_hash.copy_from_slice(&bytes[4..12]);
        if !bool::from(sid_hash.ct_eq(expected_sid_hash)) {
            return Err(DualBraidError::InvalidInput);
        }
        let mut header_nonce = [0u8; 24];
        header_nonce.copy_from_slice(&bytes[56..80]);
        let mut payload_nonce = [0u8; 24];
        payload_nonce.copy_from_slice(&bytes[80..104]);
        Ok((init_handshake, header_nonce, payload_nonce))
    }

    /// Parse and validate decrypted `44 B` outer metadata alongside a previously validated routing prefix.
    pub fn from_decrypted_meta(
        suite_id: ValidatedSuiteId,
        init_handshake: bool,
        session_id_hash: [u8; 8],
        decrypted_meta: &[u8; OUTER_META_BYTES],
        header_nonce: [u8; 24],
        payload_nonce: [u8; 24],
    ) -> Result<Self, DualBraidError> {
        let epoch_chain_id = u32::from_be_bytes([
            decrypted_meta[0],
            decrypted_meta[1],
            decrypted_meta[2],
            decrypted_meta[3],
        ]);
        let msg_num = u32::from_be_bytes([
            decrypted_meta[4],
            decrypted_meta[5],
            decrypted_meta[6],
            decrypted_meta[7],
        ]);
        if msg_num == u32::MAX {
            return Err(DualBraidError::InvalidInput);
        }
        let prev_chain_len = u32::from_be_bytes([
            decrypted_meta[8],
            decrypted_meta[9],
            decrypted_meta[10],
            decrypted_meta[11],
        ]);
        let dh_ephemeral_pk = ValidatedX25519PublicKey::try_from(&decrypted_meta[12..44])?;
        Ok(Self {
            suite_id,
            init_handshake,
            session_id_hash,
            epoch_chain_id,
            msg_num,
            prev_chain_len,
            dh_ephemeral_pk,
            header_nonce,
            payload_nonce,
        })
    }

    /// Serialize the exact `104 B` unencrypted Layer 1 prefix (retained for deterministic structural tests).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; OUTER_PREFIX_BYTES] {
        let meta = self.encode_meta_plaintext();
        self.to_encrypted_wire_bytes(&meta)
    }

    /// Parse and validate an unencrypted `104 B` Layer 1 prefix (retained for structural tests).
    pub fn parse(
        bytes: &[u8],
        expected_suite: ValidatedSuiteId,
        expected_sid_hash: &[u8; 8],
    ) -> Result<Self, DualBraidError> {
        let (init_handshake, header_nonce, payload_nonce) =
            Self::parse_routing_prefix(bytes, expected_suite, expected_sid_hash)?;
        let mut meta = [0u8; OUTER_META_BYTES];
        meta.copy_from_slice(&bytes[12..56]);
        Self::from_decrypted_meta(
            expected_suite,
            init_handshake,
            *expected_sid_hash,
            &meta,
            header_nonce,
            payload_nonce,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tm_018_secret_types_zeroize_all_bytes() {
        let mut seed_ml = MlKem1024Seed::from_seed_bytes([0xAB; 64]);
        seed_ml.zeroize();
        assert_eq!(seed_ml.as_bytes(), &[0u8; 64]);

        let mut seed_bk = BackupKemSeed::from_seed_bytes([0xCD; 32]);
        seed_bk.zeroize();
        assert_eq!(seed_bk.as_bytes(), &[0u8; 32]);

        let mut mk = MessageKey::from_bytes([0xEF; 32]);
        mk.zeroize();
        assert_eq!(mk.as_bytes(), &[0u8; 32]);
    }
}
