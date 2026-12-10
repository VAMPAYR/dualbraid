//! All 13 canonical `DualBraid` v1.1 `SHAKE256` key-derivation functions (`SPEC-Sec.5.1`, `5.2`, `5.3`, `6.1`, `6.2`).
//!
//! Every variable-length input uses big-endian length prefixing `LP(x) = u32_be(len(x)) || x`
//! over `SHAKE256` (`NIST FIPS 202`, 512-bit sponge capacity), matching `proofs/test_proverif_suite.py`
//! byte-for-byte.

extern crate alloc;

use alloc::vec::Vec;

use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::DualBraidError;
use crate::types::{
    HEADER_MAC_BYTES, HeaderKey, MessageKey, NonZeroChainKey, PROTOCOL_VERSION, ValidatedSuiteId,
    ValidatedX25519PublicKey,
};

/// Canonical domain label 1: 32-byte transcript digest (`context_tag` `0x00`, `0x01`, `0x02`).
pub const LABEL_TRANSCRIPT: &[u8] = b"DualBraid-v1-Transcript";
/// Canonical domain label 2: 32-byte session identifier `sid` (with 8-byte wire prefix `sid[0..8]`).
pub const LABEL_SID: &[u8] = b"DualBraid-v1-SID";
/// Canonical domain label 3: 32-byte loss-invariant per-epoch `epoch_salt_256`.
pub const LABEL_SALT: &[u8] = b"DualBraid-v1-Salt";
/// Canonical domain label 4: 128-byte initial handshake combiner `(RK_F[0], CF_root[0], RK_S[0], CS_root[0])`.
pub const LABEL_INIT: &[u8] = b"DualBraid-v1-Init";
/// Canonical domain label 5: 64-byte `Braid-F` root-key evolution `(RK_F_next, CF_root_next)`.
pub const LABEL_RK_F: &[u8] = b"DualBraid-v1-RK-F";
/// Canonical domain label 6: 64-byte `Braid-S` root-key evolution `(RK_S_next, CS_root_next)`.
pub const LABEL_RK_S: &[u8] = b"DualBraid-v1-RK-S";
/// Canonical domain label 7: one-way `Braid-F` combiner subkey advancement `CF[e_F, j + 1]`.
pub const LABEL_CF_STEP: &[u8] = b"DualBraid-v1-CF-Step";
/// Canonical domain label 8: single-use `Braid-F` combiner input extraction `MF[e_F, j]`.
pub const LABEL_CF_USE: &[u8] = b"DualBraid-v1-CF-Use";
/// Canonical domain label 9: one-way `Braid-S` combiner subkey advancement `CS[e_S, i + 1]`.
pub const LABEL_CS_STEP: &[u8] = b"DualBraid-v1-CS-Step";
/// Canonical domain label 10: single-use `Braid-S` combiner input extraction `MS[e_S, i]`.
pub const LABEL_CS_USE: &[u8] = b"DualBraid-v1-CS-Use";
/// Canonical domain label 11: 128-byte canonical epoch combiner `(CK_i2r, CK_r2i, HK_i2r, HK_r2i)`.
pub const LABEL_COMBINE: &[u8] = b"DualBraid-v1-Combine";
/// Canonical domain label 12: 64-byte symmetric chain ratchet `(CK_next, MK_raw)`.
pub const LABEL_CK: &[u8] = b"DualBraid-v1-CK";
/// Canonical domain label 13: 32-byte `CMT-4` `CTX` commitment tag.
pub const LABEL_CTX: &[u8] = b"DualBraid-v1-CTX";
/// Canonical domain label 14: depth-32 forward-secure GGM tree left-child expansion (`DualBraid` v2.0).
pub const LABEL_TREE_LEFT: &[u8] = b"DualBraid-v2-Tree-L";
/// Canonical domain label 15: depth-32 forward-secure GGM tree right-child expansion (`DualBraid` v2.0).
pub const LABEL_TREE_RIGHT: &[u8] = b"DualBraid-v2-Tree-R";
/// Canonical domain label 16: 128-bit anti-flood outer-header MAC (`DualBraid` v2.0).
pub const LABEL_HDR_MAC: &[u8] = b"DualBraid-v2-HdrMAC";

/// Depth of the forward-secure GGM binary tree KDF (`2^32` sibling epochs per braid).
pub const TREE_KDF_DEPTH: u8 = 32;

/// All 16 canonical domain labels in normative specification order.
pub const ALL_CANONICAL_DOMAIN_LABELS: [&[u8]; 16] = [
    LABEL_TRANSCRIPT,
    LABEL_SID,
    LABEL_SALT,
    LABEL_INIT,
    LABEL_RK_F,
    LABEL_RK_S,
    LABEL_CF_STEP,
    LABEL_CF_USE,
    LABEL_CS_STEP,
    LABEL_CS_USE,
    LABEL_COMBINE,
    LABEL_CK,
    LABEL_CTX,
    LABEL_TREE_LEFT,
    LABEL_TREE_RIGHT,
    LABEL_HDR_MAC,
];

/// Absorb `LP(data) = u32_be(len(data)) || data` into a `SHAKE256` sponge.
#[inline]
fn update_lp(hasher: &mut Shake256, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(data);
}

/// Absorb `LP(label) || u16_be(0x0001) || u16_be(suite_id)` into a `SHAKE256` sponge.
#[inline]
fn init_domain(label: &[u8], suite_id: ValidatedSuiteId) -> Shake256 {
    let mut h = Shake256::default();
    update_lp(&mut h, label);
    h.update(&PROTOCOL_VERSION.to_be_bytes());
    h.update(&suite_id.as_u16().to_be_bytes());
    h
}

/// Squeeze `N` bytes from a finalized `SHAKE256` sponge.
#[inline]
fn squeeze_array<const N: usize>(h: Shake256) -> [u8; N] {
    let mut reader = h.finalize_xof();
    let mut out = [0u8; N];
    reader.read(&mut out);
    out
}

/// Derive `handshake_transcript_hash` (`context_tag = 0x00`, `SPEC-Sec.5.1`).
#[must_use]
pub fn derive_handshake_transcript_hash(
    suite_id: ValidatedSuiteId,
    ik_pk_i: &ValidatedX25519PublicKey,
    ik_pk_r: &ValidatedX25519PublicKey,
    spk_pk_r: &ValidatedX25519PublicKey,
    offered_handshake_bytes: &[u8],
    selected_handshake_bytes: &[u8],
) -> [u8; 32] {
    let mut h = init_domain(LABEL_TRANSCRIPT, suite_id);
    h.update(&[0x00]);
    update_lp(&mut h, ik_pk_i.as_bytes());
    update_lp(&mut h, ik_pk_r.as_bytes());
    update_lp(&mut h, spk_pk_r.as_bytes());
    update_lp(&mut h, offered_handshake_bytes);
    update_lp(&mut h, selected_handshake_bytes);
    squeeze_array(h)
}

/// Derive canonical 32-byte session identifier `sid` (whose wire prefix is `sid[0..8]`, `SPEC-Sec.5.1`).
#[must_use]
pub fn derive_sid(suite_id: ValidatedSuiteId, handshake_transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = init_domain(LABEL_SID, suite_id);
    update_lp(&mut h, handshake_transcript_hash);
    squeeze_array(h)
}

/// Derive loss-invariant 32-byte per-epoch `epoch_salt_256` (`SPEC-Sec.5.3`).
///
/// `braid_tag` MUST be `0x01` for `Braid-F` (`pk_mlkem`) or `0x02` for `Braid-S` (`pk_backup`).
#[must_use]
pub fn derive_epoch_salt(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    session_salt_256: &[u8; 32],
    braid_tag: u8,
    wire_epoch_b: u32,
    pk_braid: &[u8],
) -> [u8; 32] {
    let mut h = init_domain(LABEL_SALT, suite_id);
    update_lp(&mut h, sid);
    update_lp(&mut h, session_salt_256);
    h.update(&[braid_tag]);
    h.update(&wire_epoch_b.to_be_bytes());
    update_lp(&mut h, pk_braid);
    squeeze_array(h)
}

/// Complete borrowed inputs for `DualBraid-v1-Init` (`SPEC-Sec.5.1`).
pub struct InitCombinerInputs<'a> {
    /// Immutable session cipher suite.
    pub suite_id: ValidatedSuiteId,
    /// Canonical 32-byte session identifier `sid`.
    pub sid: &'a [u8; 32],
    /// 32-byte `handshake_transcript_hash`.
    pub handshake_transcript_hash: &'a [u8; 32],
    /// Fresh 32-byte OS CSPRNG `session_salt_256`.
    pub session_salt_256: &'a [u8; 32],
    /// `DH1 = X25519(IK_sk_I, SPK_pk_R)`.
    pub dh1: &'a [u8; 32],
    /// Initiator static `X25519` public key `IK_pk_I`.
    pub ik_pk_i: &'a ValidatedX25519PublicKey,
    /// Responder signed pre-key `X25519` public key `SPK_pk_R`.
    pub spk_pk_r: &'a ValidatedX25519PublicKey,
    /// `DH2 = X25519(EK_sk_I, IK_pk_R)`.
    pub dh2: &'a [u8; 32],
    /// Initiator ephemeral `X25519` public key `EK_pk_I`.
    pub ek_pk_i: &'a ValidatedX25519PublicKey,
    /// Responder static `X25519` public key `IK_pk_R`.
    pub ik_pk_r: &'a ValidatedX25519PublicKey,
    /// `DH3 = X25519(EK_sk_I, SPK_pk_R)`.
    pub dh3: &'a [u8; 32],
    /// Initial `ML-KEM-1024` shared secret.
    pub ss_mlkem: &'a [u8; 32],
    /// Initial `ML-KEM-1024` ciphertext (`1,568 B`).
    pub ct_mlkem: &'a [u8],
    /// Responder initial `ML-KEM-1024` public key (`1,568 B`).
    pub pk_mlkem: &'a [u8],
    /// Initial backup KEM shared secret.
    pub ss_backup: &'a [u8; 32],
    /// Initial backup KEM ciphertext (`14,421 B` or `21,632 B`).
    pub ct_backup: &'a [u8],
    /// Responder initial backup KEM public key (`7,237 B` or `21,520 B`).
    pub pk_backup: &'a [u8],
}

/// Output tuple `(RK_F[0], CF_root[0], RK_S[0], CS_root[0])` from `DualBraid-v1-Init` (`SPEC-Sec.5.1`).
pub struct InitRootSchedule {
    /// Initial fast-braid root key `RK_F[0]`.
    pub rk_f0: Zeroizing<[u8; 32]>,
    /// Initial unstepped fast-braid combiner root `CF_root[0]` (MUST be zeroized immediately after epoch `(0, 0)`).
    pub cf_root0: Zeroizing<[u8; 32]>,
    /// Initial slow-braid root key `RK_S[0]`.
    pub rk_s0: Zeroizing<[u8; 32]>,
    /// Initial unstepped slow-braid combiner root `CS_root[0]` (MUST be zeroized immediately after epoch `(0, 0)`).
    pub cs_root0: Zeroizing<[u8; 32]>,
}

/// Execute `DualBraid-v1-Init` (`SPEC-Sec.5.1`) deriving `(RK_F[0], CF_root[0], RK_S[0], CS_root[0])`.
#[must_use]
pub fn derive_init(inputs: &InitCombinerInputs<'_>) -> InitRootSchedule {
    let mut h = init_domain(LABEL_INIT, inputs.suite_id);
    update_lp(&mut h, inputs.sid);
    update_lp(&mut h, inputs.handshake_transcript_hash);
    update_lp(&mut h, inputs.session_salt_256);

    // tuple_X25519_DH1 = LP(DH1) || LP(IK_pk_I) || LP(SPK_pk_R)
    update_lp(&mut h, inputs.dh1);
    update_lp(&mut h, inputs.ik_pk_i.as_bytes());
    update_lp(&mut h, inputs.spk_pk_r.as_bytes());

    // tuple_X25519_DH2 = LP(DH2) || LP(EK_pk_I) || LP(IK_pk_R)
    update_lp(&mut h, inputs.dh2);
    update_lp(&mut h, inputs.ek_pk_i.as_bytes());
    update_lp(&mut h, inputs.ik_pk_r.as_bytes());

    // tuple_X25519_DH3 = LP(DH3) || LP(EK_pk_I) || LP(SPK_pk_R)
    update_lp(&mut h, inputs.dh3);
    update_lp(&mut h, inputs.ek_pk_i.as_bytes());
    update_lp(&mut h, inputs.spk_pk_r.as_bytes());

    // tuple_MLKEM1024 = LP(ss_mlkem) || LP(ct_mlkem) || LP(pk_mlkem)
    update_lp(&mut h, inputs.ss_mlkem);
    update_lp(&mut h, inputs.ct_mlkem);
    update_lp(&mut h, inputs.pk_mlkem);

    // tuple_BackupKEM = LP(ss_backup) || LP(ct_backup) || LP(pk_backup)
    update_lp(&mut h, inputs.ss_backup);
    update_lp(&mut h, inputs.ct_backup);
    update_lp(&mut h, inputs.pk_backup);

    let mut raw = squeeze_array::<128>(h);
    let mut rk_f0 = [0u8; 32];
    let mut cf_root0 = [0u8; 32];
    let mut rk_s0 = [0u8; 32];
    let mut cs_root0 = [0u8; 32];
    rk_f0.copy_from_slice(&raw[0..32]);
    cf_root0.copy_from_slice(&raw[32..64]);
    rk_s0.copy_from_slice(&raw[64..96]);
    cs_root0.copy_from_slice(&raw[96..128]);
    raw.zeroize();

    InitRootSchedule {
        rk_f0: Zeroizing::new(rk_f0),
        cf_root0: Zeroizing::new(cf_root0),
        rk_s0: Zeroizing::new(rk_s0),
        cs_root0: Zeroizing::new(cs_root0),
    }
}

/// Derive `braid_tx_hash_F` (`context_tag = 0x01`, Generator `X25519` key first, `SPEC-Sec.5.2`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn derive_braid_tx_hash_f(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_f: u32,
    wire_epoch_f: u32,
    ct_mlkem: &[u8],
    pk_mlkem: &[u8],
    pk_x25519_gen: &ValidatedX25519PublicKey,
    pk_x25519_resp: &ValidatedX25519PublicKey,
) -> [u8; 32] {
    let mut h = init_domain(LABEL_TRANSCRIPT, suite_id);
    h.update(&[0x01]);
    update_lp(&mut h, sid);
    h.update(&e_f.to_be_bytes());
    h.update(&wire_epoch_f.to_be_bytes());
    update_lp(&mut h, ct_mlkem);
    update_lp(&mut h, pk_mlkem);
    update_lp(&mut h, pk_x25519_gen.as_bytes());
    update_lp(&mut h, pk_x25519_resp.as_bytes());
    squeeze_array(h)
}

/// Derive `braid_tx_hash_S` (`context_tag = 0x02`, full `ct_backup` and `pk_backup`, `SPEC-Sec.5.2`).
#[must_use]
pub fn derive_braid_tx_hash_s(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_s: u32,
    wire_epoch_s: u32,
    ct_backup: &[u8],
    pk_backup: &[u8],
) -> [u8; 32] {
    let mut h = init_domain(LABEL_TRANSCRIPT, suite_id);
    h.update(&[0x02]);
    update_lp(&mut h, sid);
    h.update(&e_s.to_be_bytes());
    h.update(&wire_epoch_s.to_be_bytes());
    update_lp(&mut h, ct_backup);
    update_lp(&mut h, pk_backup);
    squeeze_array(h)
}

/// Derive `(RK_F[e_F + 1], CF_root[e_F + 1])` strictly from `Braid-F` artifacts (`SPEC-Sec.5.2`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn derive_rk_f(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_f: u32,
    rk_f: &[u8; 32],
    epoch_salt_256_f: &[u8; 32],
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    braid_tx_hash_f: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = init_domain(LABEL_RK_F, suite_id);
    update_lp(&mut h, sid);
    h.update(&e_f.to_be_bytes());
    update_lp(&mut h, rk_f);
    update_lp(&mut h, epoch_salt_256_f);
    update_lp(&mut h, ss_mlkem);
    update_lp(&mut h, ss_x25519);
    update_lp(&mut h, braid_tx_hash_f);

    let mut raw = squeeze_array::<64>(h);
    let mut rk_next = [0u8; 32];
    let mut cf_root = [0u8; 32];
    rk_next.copy_from_slice(&raw[0..32]);
    cf_root.copy_from_slice(&raw[32..64]);
    raw.zeroize();
    (Zeroizing::new(rk_next), Zeroizing::new(cf_root))
}

/// Derive `(RK_S[e_S + 1], CS_root[e_S + 1])` strictly from `Braid-S` artifacts (`SPEC-Sec.5.2`).
#[must_use]
pub fn derive_rk_s(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_s: u32,
    rk_s: &[u8; 32],
    epoch_salt_256_s: &[u8; 32],
    ss_backup: &[u8; 32],
    braid_tx_hash_s: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = init_domain(LABEL_RK_S, suite_id);
    update_lp(&mut h, sid);
    h.update(&e_s.to_be_bytes());
    update_lp(&mut h, rk_s);
    update_lp(&mut h, epoch_salt_256_s);
    update_lp(&mut h, ss_backup);
    update_lp(&mut h, braid_tx_hash_s);

    let mut raw = squeeze_array::<64>(h);
    let mut rk_next = [0u8; 32];
    let mut cs_root = [0u8; 32];
    rk_next.copy_from_slice(&raw[0..32]);
    cs_root.copy_from_slice(&raw[32..64]);
    raw.zeroize();
    (Zeroizing::new(rk_next), Zeroizing::new(cs_root))
}

/// Step `CF[e_F, j]` forward to `CF[e_F, j + 1]` via `DualBraid-v1-CF-Step` (`SPEC-Sec.5.2`, `DEC-012`).
#[must_use]
pub fn derive_cf_step(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_f: u32,
    j: u32,
    cf_val: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = init_domain(LABEL_CF_STEP, suite_id);
    update_lp(&mut h, sid);
    h.update(&e_f.to_be_bytes());
    h.update(&j.to_be_bytes());
    update_lp(&mut h, cf_val);
    Zeroizing::new(squeeze_array(h))
}

/// Extract single-use `MF[e_F, j]` from `CF[e_F, j]` via `DualBraid-v1-CF-Use` (`SPEC-Sec.5.2`, `DEC-012`).
#[must_use]
pub fn derive_cf_use(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_f: u32,
    j: u32,
    cf_val: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = init_domain(LABEL_CF_USE, suite_id);
    update_lp(&mut h, sid);
    h.update(&e_f.to_be_bytes());
    h.update(&j.to_be_bytes());
    update_lp(&mut h, cf_val);
    Zeroizing::new(squeeze_array(h))
}

/// Step `CS[e_S, i]` forward to `CS[e_S, i + 1]` via `DualBraid-v1-CS-Step` (`SPEC-Sec.5.2`, `DEC-012`).
#[must_use]
pub fn derive_cs_step(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_s: u32,
    i: u32,
    cs_val: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = init_domain(LABEL_CS_STEP, suite_id);
    update_lp(&mut h, sid);
    h.update(&e_s.to_be_bytes());
    h.update(&i.to_be_bytes());
    update_lp(&mut h, cs_val);
    Zeroizing::new(squeeze_array(h))
}

/// Extract single-use `MS[e_S, i]` from `CS[e_S, i]` via `DualBraid-v1-CS-Use` (`SPEC-Sec.5.2`, `DEC-012`).
#[must_use]
pub fn derive_cs_use(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_s: u32,
    i: u32,
    cs_val: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = init_domain(LABEL_CS_USE, suite_id);
    update_lp(&mut h, sid);
    h.update(&e_s.to_be_bytes());
    h.update(&i.to_be_bytes());
    update_lp(&mut h, cs_val);
    Zeroizing::new(squeeze_array(h))
}

/// Directional symmetric session keys derived by `DualBraid-v1-Combine` (`6 x 32 B = 192 B`).
pub struct CombinedEpochKeys {
    /// Initiator-to-Responder chain key `CK_i2r`.
    pub ck_i2r: NonZeroChainKey,
    /// Responder-to-Initiator chain key `CK_r2i`.
    pub ck_r2i: NonZeroChainKey,
    /// Initiator-to-Responder PQ slot encryption key `HK_i2r`.
    pub hk_i2r: HeaderKey,
    /// Responder-to-Initiator PQ slot encryption key `HK_r2i`.
    pub hk_r2i: HeaderKey,
    /// Initiator-to-Responder outer-header protection and anti-flood MAC key `HPK_i2r`.
    pub hpk_i2r: HeaderKey,
    /// Responder-to-Initiator outer-header protection and anti-flood MAC key `HPK_r2i`.
    pub hpk_r2i: HeaderKey,
}

/// Derive directional `(CK_i2r, CK_r2i, HK_i2r, HK_r2i, HPK_i2r, HPK_r2i)` in canonical `Braid-F`-first order.
pub fn derive_combine(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    e_f: u32,
    e_s: u32,
    mf: &[u8; 32],
    ms: &[u8; 32],
) -> Result<CombinedEpochKeys, DualBraidError> {
    let mut h = init_domain(LABEL_COMBINE, suite_id);
    update_lp(&mut h, sid);
    h.update(&e_f.to_be_bytes());
    h.update(&e_s.to_be_bytes());
    update_lp(&mut h, mf);
    update_lp(&mut h, ms);

    let mut raw = squeeze_array::<192>(h);
    let mut ck_i2r = [0u8; 32];
    let mut ck_r2i = [0u8; 32];
    let mut hk_i2r = [0u8; 32];
    let mut hk_r2i = [0u8; 32];
    let mut hpk_i2r = [0u8; 32];
    let mut hpk_r2i = [0u8; 32];
    ck_i2r.copy_from_slice(&raw[0..32]);
    ck_r2i.copy_from_slice(&raw[32..64]);
    hk_i2r.copy_from_slice(&raw[64..96]);
    hk_r2i.copy_from_slice(&raw[96..128]);
    hpk_i2r.copy_from_slice(&raw[128..160]);
    hpk_r2i.copy_from_slice(&raw[160..192]);
    raw.zeroize();

    let res = CombinedEpochKeys {
        ck_i2r: NonZeroChainKey::try_from(ck_i2r)?,
        ck_r2i: NonZeroChainKey::try_from(ck_r2i)?,
        hk_i2r: HeaderKey::from_bytes(hk_i2r),
        hk_r2i: HeaderKey::from_bytes(hk_r2i),
        hpk_i2r: HeaderKey::from_bytes(hpk_i2r),
        hpk_r2i: HeaderKey::from_bytes(hpk_r2i),
    };
    ck_i2r.zeroize();
    ck_r2i.zeroize();
    hk_i2r.zeroize();
    hk_r2i.zeroize();
    hpk_i2r.zeroize();
    hpk_r2i.zeroize();
    Ok(res)
}

/// Compute the 128-bit anti-flood outer-header MAC over `wire_frame[..104 + B]`.
#[must_use]
pub fn derive_header_mac(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    hpk: &HeaderKey,
    header_and_slot: &[u8],
) -> [u8; HEADER_MAC_BYTES] {
    let mut h = init_domain(LABEL_HDR_MAC, suite_id);
    update_lp(&mut h, sid);
    update_lp(&mut h, hpk.as_bytes());
    update_lp(&mut h, header_and_slot);
    squeeze_array::<HEADER_MAC_BYTES>(h)
}

/// Verify a 128-bit anti-flood outer-header MAC in constant time.
#[must_use]
pub fn verify_header_mac(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    hpk: &HeaderKey,
    header_and_slot: &[u8],
    expected_mac: &[u8; HEADER_MAC_BYTES],
) -> bool {
    let computed = derive_header_mac(suite_id, sid, hpk, header_and_slot);
    bool::from(computed.ct_eq(expected_mac))
}

/// Expand one left or right child inside the depth-32 forward-secure GGM binary tree KDF.
#[inline]
#[allow(clippy::too_many_arguments)]
fn derive_tree_child(
    label: &[u8],
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    braid_tag: u8,
    own_e: u32,
    height: u8,
    node_idx: u32,
    parent_key: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = init_domain(label, suite_id);
    update_lp(&mut h, sid);
    h.update(&[braid_tag, height]);
    h.update(&own_e.to_be_bytes());
    h.update(&node_idx.to_be_bytes());
    update_lp(&mut h, parent_key);
    Zeroizing::new(squeeze_array(h))
}

/// One node in a forward-secure right-sibling GGM binary tree frontier (`37 B` serialized).
#[derive(Zeroize)]
pub struct TreeNode {
    /// Subtree height (`0` = leaf, `1..=31` = internal right-sibling subtree root).
    pub height: u8,
    /// Node index at `height` (`0 <= node_idx < 2^(32 - height)`).
    pub node_idx: u32,
    /// 32-byte secret subtree key (zeroized on drop).
    pub key: [u8; 32],
}

/// Depth-32 forward-secure GGM binary tree frontier replacing linear `O(e)` combiner stepping.
///
/// Guarantees `O(log j) <= 32` fast-forward from root to any sibling epoch `j in [0, 2^32 - 1]`,
/// amortized `O(1)` (`~2` hashes) per sequential step, exact algebraic commutativity with direct
/// root descent, immediate zeroization of all consumed leaves and left ancestors, and bounded
/// state (`<= 33` nodes = `<= 1,221 B`).
pub struct TreeFrontier {
    braid_tag: u8,
    own_e: u32,
    next_index: u32,
    stack: Vec<TreeNode>,
}

impl Drop for TreeFrontier {
    fn drop(&mut self) {
        for node in &mut self.stack {
            node.zeroize();
        }
        self.stack.clear();
    }
}

impl TreeFrontier {
    /// Zero-allocation empty placeholder used strictly for ownership moves out of `Drop` types.
    #[must_use]
    pub(crate) const fn empty_placeholder() -> Self {
        Self {
            braid_tag: 0,
            own_e: 0,
            next_index: 0,
            stack: Vec::new(),
        }
    }

    /// Construct the exact forward-secure frontier positioned at leaf `target_j` in `<= 32` levels
    /// directly from a fresh 32-byte `root_seed`, discarding all left ancestors `< target_j`.
    #[must_use]
    pub fn from_root_at(
        suite_id: ValidatedSuiteId,
        sid: &[u8; 32],
        braid_tag: u8,
        own_e: u32,
        root_seed: &[u8; 32],
        target_j: u32,
    ) -> Self {
        let mut stack = Vec::with_capacity(usize::from(TREE_KDF_DEPTH) + 1);
        let mut cur = Zeroizing::new(*root_seed);
        let mut node_idx = 0u32;

        let mut bit = TREE_KDF_DEPTH;
        while bit > 0 {
            let h = bit;
            bit -= 1;
            let go_right = ((target_j >> bit) & 1) == 1;
            if go_right {
                let next_key = derive_tree_child(
                    LABEL_TREE_RIGHT,
                    suite_id,
                    sid,
                    braid_tag,
                    own_e,
                    h,
                    node_idx,
                    &cur,
                );
                cur.zeroize();
                cur = next_key;
                node_idx = (node_idx << 1) | 1;
            } else {
                let right_key = derive_tree_child(
                    LABEL_TREE_RIGHT,
                    suite_id,
                    sid,
                    braid_tag,
                    own_e,
                    h,
                    node_idx,
                    &cur,
                );
                stack.push(TreeNode {
                    height: h - 1,
                    node_idx: (node_idx << 1) | 1,
                    key: *right_key,
                });
                let left_key = derive_tree_child(
                    LABEL_TREE_LEFT,
                    suite_id,
                    sid,
                    braid_tag,
                    own_e,
                    h,
                    node_idx,
                    &cur,
                );
                cur.zeroize();
                cur = left_key;
                node_idx <<= 1;
            }
        }

        stack.push(TreeNode {
            height: 0,
            node_idx: target_j,
            key: *cur,
        });
        cur.zeroize();

        Self {
            braid_tag,
            own_e,
            next_index: target_j,
            stack,
        }
    }

    /// Return the current leaf index (`next_index`).
    #[must_use]
    pub const fn next_index(&self) -> u32 {
        self.next_index
    }

    /// Return the braid tag (`0x01` = fast, `0x02` = slow) and own epoch `own_e`.
    #[must_use]
    pub const fn metadata(&self) -> (u8, u32) {
        (self.braid_tag, self.own_e)
    }

    /// Borrow the active stack nodes for authenticated snapshot serialization.
    #[must_use]
    pub fn nodes(&self) -> &[TreeNode] {
        &self.stack
    }

    /// Restore a validated frontier from snapshot deserialization.
    pub fn from_parts(
        braid_tag: u8,
        own_e: u32,
        next_index: u32,
        stack: Vec<TreeNode>,
    ) -> Result<Self, DualBraidError> {
        if stack.len() > usize::from(TREE_KDF_DEPTH) + 1 {
            return Err(DualBraidError::InvalidInput);
        }
        if let Some(top) = stack.last() {
            if top.height != 0 || top.node_idx != next_index {
                return Err(DualBraidError::InvalidInput);
            }
        } else {
            return Err(DualBraidError::InvalidInput);
        }
        Ok(Self {
            braid_tag,
            own_e,
            next_index,
            stack,
        })
    }

    /// Borrow the current 32-byte leaf subkey at `next_index` without modifying state.
    pub fn current_leaf(&self) -> Result<&[u8; 32], DualBraidError> {
        let top = self.stack.last().ok_or(DualBraidError::QuotaExceeded)?;
        if top.height != 0 || top.node_idx != self.next_index {
            return Err(DualBraidError::InvalidInput);
        }
        Ok(&top.key)
    }

    /// Non-mutating peek at leaf `next_index + 1` (used strictly for `delta == 2` lookahead).
    pub fn peek_next_leaf(
        &self,
        suite_id: ValidatedSuiteId,
        sid: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, DualBraidError> {
        if self.stack.len() < 2 {
            return Err(DualBraidError::QuotaExceeded);
        }
        let next_root = &self.stack[self.stack.len() - 2];
        let mut h = next_root.height;
        let mut node_idx = next_root.node_idx;
        let mut cur = Zeroizing::new(next_root.key);
        while h > 0 {
            let left_key = derive_tree_child(
                LABEL_TREE_LEFT,
                suite_id,
                sid,
                self.braid_tag,
                self.own_e,
                h,
                node_idx,
                &cur,
            );
            cur.zeroize();
            cur = left_key;
            h -= 1;
            node_idx <<= 1;
        }
        Ok(cur)
    }

    /// Consume and zeroize leaf `next_index`, advancing the frontier to `next_index + 1` in amortized `O(1)`.
    pub fn advance(
        &mut self,
        suite_id: ValidatedSuiteId,
        sid: &[u8; 32],
    ) -> Result<(), DualBraidError> {
        let mut consumed = self.stack.pop().ok_or(DualBraidError::QuotaExceeded)?;
        consumed.zeroize();
        let next_idx = self
            .next_index
            .checked_add(1)
            .ok_or(DualBraidError::QuotaExceeded)?;
        let mut top = self.stack.pop().ok_or(DualBraidError::QuotaExceeded)?;
        let mut h = top.height;
        let mut node_idx = top.node_idx;
        let mut cur = Zeroizing::new(top.key);
        top.zeroize();

        while h > 0 {
            let right_key = derive_tree_child(
                LABEL_TREE_RIGHT,
                suite_id,
                sid,
                self.braid_tag,
                self.own_e,
                h,
                node_idx,
                &cur,
            );
            self.stack.push(TreeNode {
                height: h - 1,
                node_idx: (node_idx << 1) | 1,
                key: *right_key,
            });
            let left_key = derive_tree_child(
                LABEL_TREE_LEFT,
                suite_id,
                sid,
                self.braid_tag,
                self.own_e,
                h,
                node_idx,
                &cur,
            );
            cur.zeroize();
            cur = left_key;
            h -= 1;
            node_idx <<= 1;
        }

        self.stack.push(TreeNode {
            height: 0,
            node_idx: next_idx,
            key: *cur,
        });
        cur.zeroize();
        self.next_index = next_idx;
        Ok(())
    }
}

/// Non-optional symmetric chain ratchet `KDF_CK` (`SPEC-Sec.6.1`, `SPEC-Sec.7.3`, `TM-014`).
///
/// Accepts strictly `&NonZeroChainKey` and never accepts `Option`, making `KDF_CK(None)`
/// unrepresentable at compile time (`API-03`).
///
/// `dir` MUST be `0x00` (Initiator-to-Responder) or `0x01` (Responder-to-Initiator).
pub fn kdf_ck(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    dir: u8,
    e_f: u32,
    e_s: u32,
    msg_num: u32,
    ck_cur: &NonZeroChainKey,
) -> Result<(NonZeroChainKey, MessageKey), DualBraidError> {
    if dir > 1 {
        return Err(DualBraidError::InvalidInput);
    }
    let mut h = init_domain(LABEL_CK, suite_id);
    update_lp(&mut h, sid);
    h.update(&[dir]);
    h.update(&e_f.to_be_bytes());
    h.update(&e_s.to_be_bytes());
    h.update(&msg_num.to_be_bytes());
    update_lp(&mut h, ck_cur.as_bytes());

    let mut raw = squeeze_array::<64>(h);
    let mut ck_next_bytes = [0u8; 32];
    let mut mk_bytes = [0u8; 32];
    ck_next_bytes.copy_from_slice(&raw[0..32]);
    mk_bytes.copy_from_slice(&raw[32..64]);
    raw.zeroize();

    let ck_next = NonZeroChainKey::try_from(ck_next_bytes)?;
    let mk = MessageKey::from_bytes(mk_bytes);
    ck_next_bytes.zeroize();
    mk_bytes.zeroize();
    Ok((ck_next, mk))
}

/// Derive the 256-bit `CMT-4` `CTX` commitment tag (`SPEC-Sec.6.2`, `TM-001`, `TM-002`).
#[must_use]
pub fn derive_ctx_tag(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    mk: &[u8; 32],
    payload_nonce: &[u8; 24],
    ad: &[u8],
    poly1305_tag: &[u8; 16],
) -> [u8; 32] {
    let mut h = init_domain(LABEL_CTX, suite_id);
    update_lp(&mut h, sid);
    update_lp(&mut h, mk);
    update_lp(&mut h, payload_nonce);
    update_lp(&mut h, ad);
    update_lp(&mut h, poly1305_tag);
    squeeze_array(h)
}
