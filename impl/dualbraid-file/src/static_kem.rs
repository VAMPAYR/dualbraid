//! Suite policy and zero-`unsafe` volatile-zeroizing static recipient KEM wrappers (`SPEC-Sec.5.3`, `DEC-005`, `DEC-016`).
//!
//! Static at-rest recipient keys are locked strictly to cipher suite `0x0101`
//! (`X25519 + ML-KEM-1024 + HQC-256`). Suite `0x0102` (`eFrodoKEM-1344`, `lensalt = 0`) is
//! hard-rejected per `SPEC-Sec.5.3` because unsalted ephemeral `eFrodoKEM-1344` is prohibited for
//! long-term static recipient keys. Deprecated range `0xFF00..=0xFFFF` (`Classic McEliece`) is
//! hard-rejected per `DEC-005`.
//!
//! Encapsulation always executes through unmodified `dualbraid-core` entry points
//! (`ValidatedX25519PublicKey`, `X25519SecretKey`, `dualbraid_core::mlkem::encapsulate`, and
//! `dualbraid_core::hqc256::encapsulate`). Persistent seed-only key expansion and constant-time
//! decapsulation reuse `libcrux-ml-kem`, `x25519-dalek`, `dualbraid_core::hqc256`, and
//! `dualbraid_core::ct_primitives::fo_verify_and_select_ct` with volatile `ZeroizeOnDrop` cleanup.

use core::fmt;
use core::hint::black_box;
use core::ops::{Deref, DerefMut};

use dualbraid_core::ct_primitives::{
    ct_eq_u16, ct_eq_u32, ct_gt_u16, ct_is_nonzero_u16, ct_is_zero_u16, ct_lt_u16, ct_lt_u32,
    ct_select_u16, ct_select_u32, fo_verify_and_select_ct,
};
use dualbraid_core::hqc256::{
    HQC256_DELTA, HQC256_K, HQC256_N, HQC256_N_BYTES, HQC256_N1, HQC256_N1N2_BYTES,
    HQC256_RM_MULTIPLICITY, HQC256_SEED_BYTES, HQC256_VEC_N_SIZE_64, HQC256_VEC_N1N2_SIZE_64,
    HQC256_W, HQC256_WE, RmCodewordHqc256, gf256_inv_ct, gf256_mul_ct, hqc_rm_decode_ct,
    rm_encode_hqc256, validate_public_key as validate_hqc256_public_key,
};
use dualbraid_core::types::{
    HQC256_CT_BYTES, HQC256_PK_BYTES, MLKEM1024_CT_BYTES, MLKEM1024_PK_BYTES, SUITE_ID_EFRODO1344,
    SUITE_ID_HQC256, ValidatedSuiteId, ValidatedX25519PublicKey,
};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PrivateKey};
use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519RawPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::FileCliError;

/// Sole permitted at-rest cipher suite identifier (`0x0101`: `X25519 + ML-KEM-1024 + HQC-256`).
pub const SUITE_ID_AT_REST: u16 = SUITE_ID_HQC256;

/// Human-readable canonical name for suite `0x0101`.
pub const SUITE_NAME_AT_REST: &str = "DUALBRAID_V1_MLKEM1024_X25519_HQC256_XCHACHA20_CTX";

/// Exact `X25519` secret key byte length.
pub const X25519_SEED_BYTES: usize = 32;

/// Exact `ML-KEM-1024` FIPS 203 `(d || z)` seed byte length.
pub const MLKEM1024_SEED_BYTES: usize = 64;

/// Reduction mask for the top `u64` word of `HQC-256` (`57637 mod 64 = 37` valid bits).
const HQC_RED_MASK: u64 = (1u64 << 37) - 1;

/// Barrett reciprocal `floor(2^32 / 57637) = 74,517` eliminating runtime division (`CT-REQ-05`).
const HQC_BARRETT_RECIP: u32 = 74_517;

/// Domain separation byte for `HQC` `G` (`SHA3-512`).
const HQC_DOMAIN_G: u8 = 0x00;

/// Domain separation byte for `HQC` `H` (`SHA3-256`) and `SHAKE256` seed expander.
const HQC_DOMAIN_H_XOF: u8 = 0x01;

/// Domain separation byte for `HQC` `I` (`SHA3-512`).
const HQC_DOMAIN_I: u8 = 0x02;

/// Domain separation byte for `HQC` `J` (`SHA3-256`).
const HQC_DOMAIN_J: u8 = 0x03;

/// Multiplicative inverse of generator `alpha = 2` in `GF(2^8)` modulo `0x11D`.
const GF256_ALPHA_INV: u16 = 0x8E;

/// Monic `RS(90, 32)` generator polynomial coefficients for `HQC-256` in ascending degree order.
const RS_POLY_256: [u8; 59] = [
    49, 167, 49, 39, 200, 121, 124, 91, 240, 63, 148, 71, 150, 123, 87, 101, 32, 215, 159, 71, 201,
    115, 97, 210, 186, 183, 141, 217, 123, 12, 31, 243, 180, 219, 152, 239, 99, 141, 4, 246, 191,
    144, 8, 232, 47, 27, 141, 178, 130, 64, 124, 47, 39, 188, 216, 48, 199, 187, 1,
];

/// Fill a byte buffer exclusively from the operating system CSPRNG (`API-06`).
pub fn fill_os_random(dest: &mut [u8]) -> Result<(), FileCliError> {
    getrandom::fill(dest)
        .map_err(|err| FileCliError::invalid_input(format!("OS CSPRNG entropy failure: {err}")))
}

/// Validate a raw big-endian `suite_id` against at-rest policy (`SPEC-Sec.5.3`, `DEC-005`, `DEC-016`).
///
/// Accepts strictly `0x0101` (`X25519 + ML-KEM-1024 + HQC-256`).
/// Rejects `0x0102` with an explicit `SPEC-Sec.5.3` explanation and rejects `0xFF00..=0xFFFF`
/// with an explicit `DEC-005` `Classic McEliece` exclusion error.
pub fn validate_at_rest_suite(suite_id: u16) -> Result<ValidatedSuiteId, FileCliError> {
    match suite_id {
        SUITE_ID_HQC256 => Ok(ValidatedSuiteId::HQC256),
        SUITE_ID_EFRODO1344 => Err(FileCliError::invalid_input(
            "suite 0x0102 (eFrodoKEM-1344, lensalt = 0) is rejected per SPEC-Sec.5.3: unsalted ephemeral eFrodoKEM-1344 is prohibited for long-term static at-rest recipient keys; use suite 0x0101 (X25519 + ML-KEM-1024 + HQC-256)",
        )),
        0xFF00..=0xFFFF => Err(FileCliError::invalid_input(format!(
            "suite 0x{suite_id:04X} is permanently forbidden per DEC-005: Classic McEliece is excluded from DualBraid v1.1; use suite 0x0101"
        ))),
        _ => Err(FileCliError::invalid_input(format!(
            "suite 0x{suite_id:04X} is unsupported or forbidden for DualBraid at-rest encryption; sole permitted suite is 0x0101 (X25519 + ML-KEM-1024 + HQC-256)"
        ))),
    }
}

/// Parse a CLI `--suite` argument string (`0x0101`) and enforce at-rest suite policy.
pub fn parse_at_rest_suite_arg(raw: &str) -> Result<ValidatedSuiteId, FileCliError> {
    let trimmed = raw.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| {
            FileCliError::invalid_input(format!(
                "invalid suite argument '{raw}': expected hexadecimal suite identifier such as 0x0101"
            ))
        })?;
    let val = u16::from_str_radix(hex_body, 16).map_err(|_| {
        FileCliError::invalid_input(format!("invalid hexadecimal suite identifier '{raw}'"))
    })?;
    validate_at_rest_suite(val)
}

// =============================================================================
// Static X25519 Recipient Secret Wrapper
// =============================================================================

/// Persistent `X25519` recipient secret key loaded strictly from an authenticated `.dbid` file.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StaticX25519Secret([u8; X25519_SEED_BYTES]);

impl StaticX25519Secret {
    /// Generate a fresh `X25519` secret key from the operating system CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, FileCliError> {
        let mut bytes = [0u8; X25519_SEED_BYTES];
        fill_os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Construct from authenticated 32-byte seed material.
    #[must_use]
    pub const fn from_seed_bytes(bytes: [u8; X25519_SEED_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32-byte raw scalar solely for authenticated `.dbid` sealing.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; X25519_SEED_BYTES] {
        &self.0
    }

    /// Derive the canonical torsion-free [`ValidatedX25519PublicKey`] (`SPEC-Sec.7.2`).
    pub fn public_key(&self) -> Result<ValidatedX25519PublicKey, FileCliError> {
        let static_sk = StaticSecret::from(self.0);
        let raw_pk = X25519RawPublicKey::from(&static_sk);
        ValidatedX25519PublicKey::try_from(raw_pk.to_bytes())
            .map_err(|err| FileCliError::from_core("derived X25519 public key invalid", err))
    }

    /// Execute constant-time `X25519` Diffie-Hellman and reject non-contributory or all-zero outputs.
    pub fn diffie_hellman(
        &self,
        peer_pk: &ValidatedX25519PublicKey,
    ) -> Result<Zeroizing<[u8; 32]>, FileCliError> {
        let static_sk = StaticSecret::from(self.0);
        let raw_pk = X25519RawPublicKey::from(peer_pk.to_bytes());
        let shared = static_sk.diffie_hellman(&raw_pk);
        if !shared.was_contributory() || bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
            return Err(FileCliError::auth_failed(
                "file recipient unwrap authentication failed",
            ));
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }
}

impl fmt::Debug for StaticX25519Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticX25519Secret([REDACTED])")
    }
}

// =============================================================================
// Static ML-KEM-1024 Seed Wrapper (libcrux-ml-kem + ZeroizeOnDrop)
// =============================================================================

/// Volatile drop guard wiping all `3,168 B` of an expanded `MlKem1024PrivateKey` on drop (`API-02`).
struct VolatileMlKem1024PrivateKey(MlKem1024PrivateKey);

impl Drop for VolatileMlKem1024PrivateKey {
    fn drop(&mut self) {
        self.0[0..].zeroize();
    }
}

impl ZeroizeOnDrop for VolatileMlKem1024PrivateKey {}

/// Seed-only 64-byte `(d || z)` static `ML-KEM-1024` recipient key (`SPEC-Sec.5.3`, `TM-003`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StaticMlKem1024Seed([u8; MLKEM1024_SEED_BYTES]);

impl StaticMlKem1024Seed {
    /// Generate a fresh 64-byte FIPS 203 seed from the operating system CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, FileCliError> {
        let mut bytes = [0u8; MLKEM1024_SEED_BYTES];
        fill_os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Construct from authenticated 64-byte seed material.
    #[must_use]
    pub const fn from_seed_bytes(bytes: [u8; MLKEM1024_SEED_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrow the 64-byte seed solely for authenticated `.dbid` sealing.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MLKEM1024_SEED_BYTES] {
        &self.0
    }

    /// Deterministically derive the `1,568 B` `ML-KEM-1024` public key and wipe volatile `dk` immediately.
    #[must_use]
    pub fn derive_public_key(&self) -> [u8; MLKEM1024_PK_BYTES] {
        let kp = mlkem1024::generate_key_pair(self.0);
        let (sk, pk) = kp.into_parts();
        let _guard = VolatileMlKem1024PrivateKey(sk);
        *pk.as_slice()
    }

    /// Re-expand volatile `dk` from the 64-byte seed, execute constant-time FIPS 203 FO
    /// decapsulation with implicit rejection, and wipe `dk` immediately.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, FileCliError> {
        let ct_arr: [u8; MLKEM1024_CT_BYTES] = ct_bytes
            .try_into()
            .map_err(|_| FileCliError::invalid_input("invalid ML-KEM-1024 ciphertext length"))?;
        let kp = mlkem1024::generate_key_pair(self.0);
        let (sk, _pk) = kp.into_parts();
        let guard = VolatileMlKem1024PrivateKey(sk);
        let ct = MlKem1024Ciphertext::from(ct_arr);
        let ss = mlkem1024::decapsulate(&guard.0, &ct);
        drop(guard);
        Ok(Zeroizing::new(ss))
    }
}

impl fmt::Debug for StaticMlKem1024Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticMlKem1024Seed([REDACTED])")
    }
}

// =============================================================================
// Static HQC-256 Seed Wrapper (Zero-Unsafe, Table-Free CT, Reusing dualbraid-core)
// =============================================================================

/// Heap-allocated fixed array zeroized element-by-element on drop.
struct ZeroizingBox<T: Zeroize, const N: usize>(Box<[T; N]>);

impl<T: Zeroize + Copy, const N: usize> ZeroizingBox<T, N> {
    fn new(fill: T) -> Self {
        Self(Box::new([fill; N]))
    }
}

impl<T: Zeroize, const N: usize> Drop for ZeroizingBox<T, N> {
    fn drop(&mut self) {
        for elem in &mut *self.0 {
            elem.zeroize();
        }
    }
}

impl<T: Zeroize, const N: usize> Deref for ZeroizingBox<T, N> {
    type Target = [T; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Zeroize, const N: usize> DerefMut for ZeroizingBox<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Volatile expanded `HQC-256` decapsulation material zeroized automatically on drop (`API-02`).
#[derive(Zeroize, ZeroizeOnDrop)]
struct VolatileHqc256Secret {
    ek: Box<[u8; HQC256_PK_BYTES]>,
    dk_pke: [u8; HQC256_SEED_BYTES],
    sigma: [u8; HQC256_K],
}

/// Seed-only 32-byte static `HQC-256` recipient key (`SPEC-Sec.5.3`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StaticHqc256Seed([u8; HQC256_SEED_BYTES]);

impl StaticHqc256Seed {
    /// Generate a fresh 32-byte `HQC-256` seed from the operating system CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, FileCliError> {
        let mut bytes = [0u8; HQC256_SEED_BYTES];
        fill_os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Construct from authenticated 32-byte seed material.
    #[must_use]
    pub const fn from_seed_bytes(bytes: [u8; HQC256_SEED_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32-byte seed solely for authenticated `.dbid` sealing.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HQC256_SEED_BYTES] {
        &self.0
    }

    /// Deterministically derive and validate the `7,237 B` `HQC-256` public key, wiping volatile
    /// secret material immediately.
    pub fn derive_public_key(&self) -> Result<Box<[u8; HQC256_PK_BYTES]>, FileCliError> {
        let secret = expand_volatile_hqc_secret(&self.0);
        let pk = validate_hqc256_public_key(&*secret.ek)
            .map_err(|err| FileCliError::from_core("derived HQC-256 public key invalid", err))?;
        drop(secret);
        Ok(pk)
    }

    /// Re-expand volatile `HQC-256` secret material from the 32-byte seed, execute full
    /// `14,421`-byte constant-time FO decapsulation with implicit rejection, and wipe all secrets
    /// immediately (`SPEC-Sec.5.3`, `CT-REQ-04`).
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, FileCliError> {
        if ct_bytes.len() != HQC256_CT_BYTES {
            return Err(FileCliError::invalid_input(
                "invalid HQC-256 ciphertext length",
            ));
        }
        let secret = expand_volatile_hqc_secret(&self.0);

        let c_pke_len = HQC256_N_BYTES + HQC256_N1N2_BYTES;
        let mut c_pke = Box::new([0u8; HQC256_N_BYTES + HQC256_N1N2_BYTES]);
        c_pke.copy_from_slice(&ct_bytes[..c_pke_len]);
        let salt = &ct_bytes[c_pke_len..HQC256_CT_BYTES];

        let m_prime = hqc_pke_decrypt(&secret.dk_pke, &c_pke);
        let tmp_h = hqc_hash_h(&*secret.ek);
        let tmp_g = hqc_hash_g(&[&tmp_h, &*m_prime, salt]);

        let mut kk_prime = Zeroizing::new([0u8; 32]);
        kk_prime.copy_from_slice(&tmp_g[..32]);
        let mut theta_prime = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
        theta_prime.copy_from_slice(&tmp_g[32..64]);

        let c_pke_prime = hqc_pke_encrypt(&secret.ek, &m_prime, &theta_prime);
        let mut ct_reenc = Zeroizing::new(vec![0u8; HQC256_CT_BYTES]);
        ct_reenc[..c_pke_len].copy_from_slice(&*c_pke_prime);
        ct_reenc[c_pke_len..].copy_from_slice(salt);

        let k_rej = hqc_hash_j(&[&tmp_h, &secret.sigma, ct_bytes]);
        let ss = fo_verify_and_select_ct(ct_bytes, &ct_reenc[..], &kk_prime, &k_rej);
        drop(secret);
        Ok(Zeroizing::new(ss))
    }
}

impl fmt::Debug for StaticHqc256Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticHqc256Seed([REDACTED])")
    }
}

// =============================================================================
// Constant-Time Table-Free HQC-256 Seed Expansion & Decapsulation Internals
// =============================================================================

struct HqcSeedExpander {
    reader: <Shake256 as ExtendableOutput>::Reader,
}

impl HqcSeedExpander {
    fn new(seed: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(seed);
        h.update(&[HQC_DOMAIN_H_XOF]);
        Self {
            reader: h.finalize_xof(),
        }
    }

    fn get_bytes(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }
}

fn hqc_hash_g(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha3_512::default();
    for part in parts {
        Digest::update(&mut h, part);
    }
    Digest::update(&mut h, [HQC_DOMAIN_G]);
    let res = h.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&res);
    out
}

fn hqc_hash_h(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::default();
    Digest::update(&mut h, data);
    Digest::update(&mut h, [HQC_DOMAIN_H_XOF]);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn hqc_hash_i(data: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha3_512::default();
    Digest::update(&mut h, data);
    Digest::update(&mut h, [HQC_DOMAIN_I]);
    let res = h.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&res);
    out
}

fn hqc_hash_j(parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::default();
    for part in parts {
        Digest::update(&mut h, part);
    }
    Digest::update(&mut h, [HQC_DOMAIN_J]);
    let res = h.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&res);
    out
}

fn hqc_reed_muller_encode(cdw: &mut [u64; HQC256_VEC_N1N2_SIZE_64], msg: &[u8; HQC256_N1]) {
    let mut i = 0usize;
    while i < HQC256_N1 {
        let encoded = rm_encode_hqc256(msg[i]);
        let base = i * (2 * HQC256_RM_MULTIPLICITY);
        let mut rep = 0usize;
        while rep < HQC256_RM_MULTIPLICITY {
            cdw[base + 2 * rep] = encoded.blocks[rep][0];
            cdw[base + 2 * rep + 1] = encoded.blocks[rep][1];
            rep += 1;
        }
        i += 1;
    }
}

fn hqc_reed_muller_decode(msg: &mut [u8; HQC256_N1], cdw: &[u64; HQC256_VEC_N1N2_SIZE_64]) {
    let mut i = 0usize;
    while i < HQC256_N1 {
        let base = i * (2 * HQC256_RM_MULTIPLICITY);
        let cw = RmCodewordHqc256 {
            blocks: [
                [cdw[base], cdw[base + 1]],
                [cdw[base + 2], cdw[base + 3]],
                [cdw[base + 4], cdw[base + 5]],
                [cdw[base + 6], cdw[base + 7]],
                [cdw[base + 8], cdw[base + 9]],
            ],
        };
        msg[i] = hqc_rm_decode_ct(&cw);
        i += 1;
    }
}

fn hqc_reed_solomon_encode(cdw: &mut [u8; HQC256_N1], msg: &[u8; HQC256_K]) {
    const PARITY_LEN: usize = HQC256_N1 - HQC256_K;
    cdw.fill(0);

    let mut i = 0usize;
    while i < HQC256_K {
        let gate_value = u16::from(msg[HQC256_K - 1 - i] ^ cdw[PARITY_LEN - 1]);
        let mut k_idx = PARITY_LEN - 1;
        while k_idx >= 1 {
            cdw[k_idx] =
                cdw[k_idx - 1] ^ (gf256_mul_ct(gate_value, u16::from(RS_POLY_256[k_idx])) as u8);
            k_idx -= 1;
        }
        cdw[0] = gf256_mul_ct(gate_value, u16::from(RS_POLY_256[0])) as u8;
        i += 1;
    }

    cdw[PARITY_LEN..HQC256_N1].copy_from_slice(msg);
}

fn hqc_compute_syndromes_ct(syndromes: &mut [u16; 2 * HQC256_DELTA], cdw: &[u8; HQC256_N1]) {
    let mut alpha_i = 1u16;
    let mut i = 0usize;
    while i < 2 * HQC256_DELTA {
        alpha_i = gf256_mul_ct(alpha_i, 2);
        let mut acc = 0u16;
        let mut j = HQC256_N1;
        while j > 0 {
            j -= 1;
            acc = gf256_mul_ct(acc, alpha_i) ^ u16::from(cdw[j]);
        }
        syndromes[i] = acc;
        i += 1;
    }
}

fn hqc_compute_elp_ct(
    sigma: &mut [u16; HQC256_DELTA + 1],
    syn_pad: &[u16; 3 * HQC256_DELTA],
) -> u16 {
    let mut deg_sigma: u16 = 0;
    let mut deg_sigma_p: u16 = 0;
    let mut sigma_copy = [0u16; HQC256_DELTA + 1];
    let mut x_sigma_p = [0u16; HQC256_DELTA + 1];
    x_sigma_p[1] = 1;

    let mut pp: u16 = 0u16.wrapping_sub(1);
    let mut d_p: u16 = 1;
    let mut d: u16 = syn_pad[HQC256_DELTA];

    let mut z_idx = 0usize;
    while z_idx <= HQC256_DELTA {
        sigma[z_idx] = 0;
        z_idx += 1;
    }
    sigma[0] = 1;

    let mut mu = 0usize;
    while mu < 2 * HQC256_DELTA - 1 {
        let deg_sigma_copy_val = deg_sigma;
        let mut c = 0usize;
        while c < HQC256_DELTA {
            sigma_copy[c] = sigma[c];
            c += 1;
        }

        let dd = gf256_mul_ct(d, gf256_inv_ct(d_p));
        let mut i = 1usize;
        while i <= HQC256_DELTA {
            sigma[i] ^= gf256_mul_ct(dd, x_sigma_p[i]);
            i += 1;
        }

        let deg_x = (mu as u16).wrapping_sub(pp);
        let deg_x_sigma_p = deg_x.wrapping_add(deg_sigma_p);

        let mask1 = ct_is_nonzero_u16(d);
        let mask2 = ct_gt_u16(deg_x_sigma_p, deg_sigma);
        let mask12 = black_box(mask1 & mask2);

        deg_sigma = ct_select_u16(mask12, deg_x_sigma_p, deg_sigma);
        pp = ct_select_u16(mask12, mu as u16, pp);
        d_p = ct_select_u16(mask12, d, d_p);

        let mut idx = HQC256_DELTA;
        while idx >= 1 {
            x_sigma_p[idx] = ct_select_u16(mask12, sigma_copy[idx - 1], x_sigma_p[idx - 1]);
            idx -= 1;
        }
        x_sigma_p[0] = 0;

        deg_sigma_p = ct_select_u16(mask12, deg_sigma_copy_val, deg_sigma_p);

        d = syn_pad[HQC256_DELTA + mu + 1];
        let mut t = 0usize;
        while t < HQC256_DELTA {
            let k = t + 1;
            let syn_idx = mu + (HQC256_DELTA - t);
            d ^= gf256_mul_ct(sigma[k], syn_pad[syn_idx]);
            t += 1;
        }
        mu += 1;
    }

    let dd = gf256_mul_ct(d, gf256_inv_ct(d_p));
    let mut i = 1usize;
    while i <= HQC256_DELTA {
        sigma[i] ^= gf256_mul_ct(dd, x_sigma_p[i]);
        i += 1;
    }
    let deg_x = ((2 * HQC256_DELTA - 1) as u16).wrapping_sub(pp);
    let deg_x_sigma_p = deg_x.wrapping_add(deg_sigma_p);
    let mask1 = ct_is_nonzero_u16(d);
    let mask2 = ct_gt_u16(deg_x_sigma_p, deg_sigma);
    let mask12 = black_box(mask1 & mask2);
    deg_sigma = ct_select_u16(mask12, deg_x_sigma_p, deg_sigma);

    deg_sigma
}

fn hqc_find_roots_chien_ct(error: &mut [u8; HQC256_N1], sigma: &[u16; HQC256_DELTA + 1]) {
    let mut x = 1u16;
    let mut pos = 0usize;
    while pos < HQC256_N1 {
        let mut acc = sigma[HQC256_DELTA];
        let mut deg = HQC256_DELTA;
        while deg > 0 {
            deg -= 1;
            acc = gf256_mul_ct(acc, x) ^ sigma[deg];
        }
        let is_root = (ct_is_zero_u16(acc) & 1) as u8;
        error[pos] = is_root;
        x = gf256_mul_ct(x, GF256_ALPHA_INV);
        pos += 1;
    }
    error[0] ^= (ct_is_zero_u16(sigma[0]) & 1) as u8;
}

fn hqc_compute_z_poly_ct(
    z: &mut [u16; HQC256_DELTA + 1],
    sigma: &[u16; HQC256_DELTA + 1],
    degree: u16,
    syn_pad: &[u16; 3 * HQC256_DELTA],
) {
    let mut z_idx = 0usize;
    while z_idx <= HQC256_DELTA {
        z[z_idx] = 0;
        z_idx += 1;
    }
    z[0] = 1;

    let deg_plus_1 = degree.wrapping_add(1);
    let mut i = 1usize;
    while i <= HQC256_DELTA {
        let mask = ct_lt_u16(i as u16, deg_plus_1);
        z[i] = black_box(mask) & sigma[i];
        i += 1;
    }

    z[1] ^= syn_pad[HQC256_DELTA];

    let mut i = 2usize;
    while i <= HQC256_DELTA {
        let mask = black_box(ct_lt_u16(i as u16, deg_plus_1));
        z[i] ^= mask & syn_pad[HQC256_DELTA + i - 1];
        let mut j = 1usize;
        while j < HQC256_DELTA {
            let syn_idx = i + (HQC256_DELTA - 1 - j);
            z[i] ^= mask & gf256_mul_ct(sigma[j], syn_pad[syn_idx]);
            j += 1;
        }
        i += 1;
    }
}

fn hqc_compute_error_values_ct(
    error_values: &mut [u16; HQC256_N1],
    z: &[u16; HQC256_DELTA + 1],
    error: &[u8; HQC256_N1],
) {
    let mut beta_j = [0u16; HQC256_DELTA];
    let mut e_j = [0u16; HQC256_DELTA];

    let mut delta_counter: u16 = 0;
    let mut alpha_i: u16 = 1;
    let mut i = 0usize;
    while i < HQC256_N1 {
        let found_mask = ct_is_nonzero_u16(u16::from(error[i]));
        let mut local_found: u16 = 0;

        let mut j = 0usize;
        while j < HQC256_DELTA {
            let eq_mask = ct_eq_u16(j as u16, delta_counter);
            let combined = black_box(found_mask & eq_mask);
            beta_j[j] ^= combined & alpha_i;
            local_found = local_found.wrapping_add(combined & 1);
            j += 1;
        }
        delta_counter = delta_counter.wrapping_add(local_found);
        alpha_i = gf256_mul_ct(alpha_i, 2);
        i += 1;
    }
    let delta_real_value = delta_counter;

    let mut i = 0usize;
    while i < HQC256_DELTA {
        let mut tmp1: u16 = 1;
        let mut tmp2: u16 = 1;
        let inverse = gf256_inv_ct(beta_j[i]);
        let mut inverse_power_j: u16 = 1;

        let mut j = 1usize;
        while j <= HQC256_DELTA {
            inverse_power_j = gf256_mul_ct(inverse_power_j, inverse);
            tmp1 ^= gf256_mul_ct(inverse_power_j, z[j]);
            j += 1;
        }

        let mut k = 0usize;
        while k < HQC256_DELTA {
            let term = 1 ^ gf256_mul_ct(inverse, beta_j[k]);
            let is_self = ct_eq_u16(k as u16, i as u16);
            let factor = ct_select_u16(is_self, 1, term);
            tmp2 = gf256_mul_ct(tmp2, factor);
            k += 1;
        }

        let mask1 = black_box(ct_lt_u16(i as u16, delta_real_value));
        e_j[i] = mask1 & gf256_mul_ct(tmp1, gf256_inv_ct(tmp2));
        i += 1;
    }

    delta_counter = 0;
    let mut i = 0usize;
    while i < HQC256_N1 {
        error_values[i] = 0;
        let found_mask = ct_is_nonzero_u16(u16::from(error[i]));
        let mut local_found: u16 = 0;

        let mut j = 0usize;
        while j < HQC256_DELTA {
            let eq_mask = ct_eq_u16(j as u16, delta_counter);
            let combined = black_box(found_mask & eq_mask);
            error_values[i] ^= combined & e_j[j];
            local_found = local_found.wrapping_add(combined & 1);
            j += 1;
        }
        delta_counter = delta_counter.wrapping_add(local_found);
        i += 1;
    }
}

fn hqc_reed_solomon_decode(msg: &mut [u8; HQC256_K], cdw: &mut [u8; HQC256_N1]) {
    let mut syndromes = [0u16; 2 * HQC256_DELTA];
    let mut syn_pad = [0u16; 3 * HQC256_DELTA];
    let mut sigma = [0u16; HQC256_DELTA + 1];
    let mut error = [0u8; HQC256_N1];
    let mut z = [0u16; HQC256_DELTA + 1];
    let mut error_values = [0u16; HQC256_N1];

    hqc_compute_syndromes_ct(&mut syndromes, cdw);
    let mut t = 0usize;
    while t < 2 * HQC256_DELTA {
        syn_pad[HQC256_DELTA + t] = syndromes[t];
        t += 1;
    }

    let deg = hqc_compute_elp_ct(&mut sigma, &syn_pad);
    hqc_find_roots_chien_ct(&mut error, &sigma);
    hqc_compute_z_poly_ct(&mut z, &sigma, deg, &syn_pad);
    hqc_compute_error_values_ct(&mut error_values, &z, &error);

    let mut i = 0usize;
    while i < HQC256_N1 {
        cdw[i] ^= error_values[i] as u8;
        i += 1;
    }

    let parity_len = 2 * HQC256_DELTA;
    let mut m_idx = 0usize;
    while m_idx < HQC256_K {
        msg[m_idx] = cdw[parity_len + m_idx];
        m_idx += 1;
    }

    syndromes.zeroize();
    syn_pad.zeroize();
    sigma.zeroize();
    error.zeroize();
    z.zeroize();
    error_values.zeroize();
}

#[inline(always)]
fn clmul32_ct(x: u32, y: u32) -> u64 {
    const M: u64 = 0x1111_1111_1111_1111;
    let xv = u64::from(x);
    let yv = u64::from(y);

    let x0 = xv & 0x1111_1111;
    let x1 = (xv >> 1) & 0x1111_1111;
    let x2 = (xv >> 2) & 0x1111_1111;
    let x3 = (xv >> 3) & 0x1111_1111;

    let y0 = yv & 0x1111_1111;
    let y1 = (yv >> 1) & 0x1111_1111;
    let y2 = (yv >> 2) & 0x1111_1111;
    let y3 = (yv >> 3) & 0x1111_1111;

    let z0 = x0.wrapping_mul(y0) & M;
    let z1 = (x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0)) & M;
    let z2 = (x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0)) & M;
    let z3 =
        (x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0)) & M;
    let z4 = (x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1)) & M;
    let z5 = (x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2)) & M;
    let z6 = x3.wrapping_mul(y3) & M;

    z0 ^ (z1 << 1) ^ (z2 << 2) ^ (z3 << 3) ^ (z4 << 4) ^ (z5 << 5) ^ (z6 << 6)
}

#[inline(always)]
fn clmul64_acc_ct(c: &mut [u64], a: u64, b: u64) {
    let a_lo = a as u32;
    let a_hi = (a >> 32) as u32;
    let b_lo = b as u32;
    let b_hi = (b >> 32) as u32;

    let p_lo = clmul32_ct(a_lo, b_lo);
    let p_hi = clmul32_ct(a_hi, b_hi);
    let p_mid = clmul32_ct(a_lo ^ a_hi, b_lo ^ b_hi) ^ p_lo ^ p_hi;

    c[0] ^= p_lo ^ (p_mid << 32);
    c[1] ^= p_hi ^ (p_mid >> 32);
}

#[inline]
fn overlapping_xor(value: &mut [u64], dst: usize, src: usize, len: usize) {
    if dst <= src {
        for i in 0..len {
            value[dst + i] ^= value[src + i];
        }
    } else {
        for i in (0..len).rev() {
            value[dst + i] ^= value[src + i];
        }
    }
}

#[inline]
fn xor_into(b: &mut [u64], a: &[u64]) {
    for (bi, ai) in b.iter_mut().zip(a) {
        *bi ^= *ai;
    }
}

fn karatsuba_acc_ct(c: &mut [u64], a: &mut [u64], b: &mut [u64]) {
    if a.len() == 1 {
        clmul64_acc_ct(c, a[0], b[0]);
        return;
    }

    let split = a.len().div_ceil(2);
    let c_len = c.len();

    overlapping_xor(c, split, 0, split);
    overlapping_xor(c, 2 * split, split, split);
    overlapping_xor(c, 3 * split, 2 * split, c_len - 3 * split);

    let (a0, a1) = a.split_at_mut(split);
    let (b0, b1) = b.split_at_mut(split);

    let l0 = a0.len() + b0.len();
    let l1 = a1.len() + b1.len();
    karatsuba_acc_ct(&mut c[..l0], a0, b0);
    karatsuba_acc_ct(&mut c[split..split + l1], a1, b1);

    overlapping_xor(c, 3 * split, 2 * split, c_len - 3 * split);
    overlapping_xor(c, 2 * split, split, split);
    overlapping_xor(c, split, 0, split);

    xor_into(a0, a1);
    xor_into(b0, b1);

    let lm = a0.len() + b0.len();
    karatsuba_acc_ct(&mut c[split..split + lm], a0, b0);

    xor_into(a0, a1);
    xor_into(b0, b1);
}

fn poly_mul_mod_ct(
    out: &mut [u64; HQC256_VEC_N_SIZE_64],
    v1: &[u64; HQC256_VEC_N_SIZE_64],
    v2: &[u64; HQC256_VEC_N_SIZE_64],
) {
    let mut prod = Zeroizing::new(vec![0u64; 2 * HQC256_VEC_N_SIZE_64]);
    let mut c1 = Zeroizing::new(v1.to_vec());
    let mut c2 = Zeroizing::new(v2.to_vec());

    karatsuba_acc_ct(&mut prod, &mut c1, &mut c2);

    let shift = HQC256_N & 0x3F;
    let mut i = 0usize;
    while i < HQC256_VEC_N_SIZE_64 {
        let r = prod[i + HQC256_VEC_N_SIZE_64 - 1] >> shift;
        let carry = if i + HQC256_VEC_N_SIZE_64 < prod.len() {
            prod[i + HQC256_VEC_N_SIZE_64] << (64 - shift)
        } else {
            0
        };
        out[i] = prod[i] ^ r ^ carry;
        i += 1;
    }
    out[HQC256_VEC_N_SIZE_64 - 1] &= HQC_RED_MASK;
}

fn load_le_u64(out: &mut [u64], inp: &[u8]) {
    out.fill(0);
    let full = (inp.len() / 8).min(out.len());
    for i in 0..full {
        out[i] = u64::from_le_bytes([
            inp[i * 8],
            inp[i * 8 + 1],
            inp[i * 8 + 2],
            inp[i * 8 + 3],
            inp[i * 8 + 4],
            inp[i * 8 + 5],
            inp[i * 8 + 6],
            inp[i * 8 + 7],
        ]);
    }
    let rem = inp.len() - full * 8;
    if rem > 0 && full < out.len() {
        let mut buf = [0u8; 8];
        buf[..rem].copy_from_slice(&inp[full * 8..]);
        out[full] = u64::from_le_bytes(buf);
    }
}

fn store_le_u64(out: &mut [u8], inp: &[u64]) {
    let full = (out.len() / 8).min(inp.len());
    for i in 0..full {
        out[i * 8..(i + 1) * 8].copy_from_slice(&inp[i].to_le_bytes());
    }
    let rem = out.len() - full * 8;
    if rem > 0 && full < inp.len() {
        let bytes = inp[full].to_le_bytes();
        out[full * 8..].copy_from_slice(&bytes[..rem]);
    }
}

fn sample_vect(xof: &mut HqcSeedExpander, v: &mut [u64; HQC256_VEC_N_SIZE_64]) {
    let mut rand_bytes = vec![0u8; HQC256_N_BYTES];
    xof.get_bytes(&mut rand_bytes);
    load_le_u64(v, &rand_bytes);
    v[HQC256_VEC_N_SIZE_64 - 1] &= HQC_RED_MASK;
}

#[inline]
fn scatter_bit_ct(v: &mut [u64; HQC256_VEC_N_SIZE_64], pos: u32) -> u64 {
    let target_word = pos >> 6;
    let bit_idx = pos & 0x3F;
    let bit_mask = 1u64 << bit_idx;
    let mut already_set = 0u64;

    let mut w_idx = 0usize;
    while w_idx < HQC256_VEC_N_SIZE_64 {
        let eq32 = ct_eq_u32(w_idx as u32, target_word);
        let eq64 = (u64::from(eq32) << 32) | u64::from(eq32);
        let cur = v[w_idx];
        already_set |= ((cur >> bit_idx) & 1) & eq64;
        v[w_idx] = cur | (bit_mask & eq64);
        w_idx += 1;
    }
    already_set
}

fn sample_fixed_wt_mod_ct(xof: &mut HqcSeedExpander, v: &mut [u64; HQC256_VEC_N_SIZE_64]) {
    let mut rand_bytes = Zeroizing::new([0u8; 4 * HQC256_WE]);
    xof.get_bytes(&mut *rand_bytes);

    let mut pos = Zeroizing::new([0u32; HQC256_WE]);
    let mut i = 0usize;
    while i < HQC256_WE {
        let u = u32::from_le_bytes([
            rand_bytes[4 * i],
            rand_bytes[4 * i + 1],
            rand_bytes[4 * i + 2],
            rand_bytes[4 * i + 3],
        ]);
        let n_minus_i = (HQC256_N - i) as u64;
        pos[i] = (((u64::from(u) * n_minus_i) >> 32) + (i as u64)) as u32;
        i += 1;
    }

    let mut i = HQC256_WE - 1;
    while i > 0 {
        i -= 1;
        let mut found_mask = 0u32;
        let mut j = i + 1;
        while j < HQC256_WE {
            found_mask |= ct_eq_u32(pos[j], pos[i]);
            j += 1;
        }
        pos[i] = ct_select_u32(found_mask, i as u32, pos[i]);
    }

    v.fill(0);
    let mut idx = 0usize;
    while idx < HQC256_WE {
        let _ = scatter_bit_ct(v, pos[idx]);
        idx += 1;
    }
}

#[inline(always)]
fn barrett_reduce_n_ct(val: u32) -> u32 {
    const N_U32: u32 = HQC256_N as u32;
    let q = ((u64::from(val) * u64::from(HQC_BARRETT_RECIP)) >> 32) as u32;
    let r = val.wrapping_sub(q.wrapping_mul(N_U32));
    let lt_mask = ct_lt_u32(r, N_U32);
    r.wrapping_sub(ct_select_u32(lt_mask, 0, N_U32))
}

fn sample_fixed_wt_rej_ct(xof: &mut HqcSeedExpander, v: &mut [u64; HQC256_VEC_N_SIZE_64]) {
    const N_U32: u32 = HQC256_N as u32;
    const N_REJ: u32 = ((1u32 << 24) / N_U32) * N_U32;
    const MAX_ITERS: usize = 16 * HQC256_W;

    v.fill(0);
    let mut count = 0usize;
    let mut iters = 0usize;
    let mut rand_bytes = Zeroizing::new([0u8; 3]);

    while count < HQC256_W && iters < MAX_ITERS {
        xof.get_bytes(&mut *rand_bytes);
        iters += 1;

        let val = u32::from(rand_bytes[0])
            | (u32::from(rand_bytes[1]) << 8)
            | (u32::from(rand_bytes[2]) << 16);
        if val < N_REJ {
            let pos = barrett_reduce_n_ct(val);
            let already_set = scatter_bit_ct(v, pos);
            let is_new = 1u64.wrapping_sub(already_set);
            count += is_new as usize;
        }
    }
}

fn hqc_pke_keygen(
    seed_pke: &[u8; HQC256_SEED_BYTES],
) -> (
    Box<[u8; HQC256_PK_BYTES]>,
    Zeroizing<[u8; HQC256_SEED_BYTES]>,
) {
    let i_res = hqc_hash_i(seed_pke);
    let mut dk_pke = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
    dk_pke.copy_from_slice(&i_res[..HQC256_SEED_BYTES]);
    let seed_pke_ek = &i_res[HQC256_SEED_BYTES..2 * HQC256_SEED_BYTES];

    let mut ctx_dk = HqcSeedExpander::new(&*dk_pke);
    let mut y = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    let mut x = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    sample_fixed_wt_rej_ct(&mut ctx_dk, &mut y);
    sample_fixed_wt_rej_ct(&mut ctx_dk, &mut x);

    let mut ctx_ek = HqcSeedExpander::new(seed_pke_ek);
    let mut h = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    sample_vect(&mut ctx_ek, &mut h);

    let mut tmp = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    poly_mul_mod_ct(&mut tmp, &y, &h);

    let mut s = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    let mut i = 0usize;
    while i < HQC256_VEC_N_SIZE_64 {
        s[i] = x[i] ^ tmp[i];
        i += 1;
    }

    let mut ek_pke = Box::new([0u8; HQC256_PK_BYTES]);
    ek_pke[..HQC256_SEED_BYTES].copy_from_slice(seed_pke_ek);
    store_le_u64(&mut ek_pke[HQC256_SEED_BYTES..], &*s);

    (ek_pke, dk_pke)
}

fn hqc_pke_encrypt(
    ek_pke: &[u8; HQC256_PK_BYTES],
    m: &[u8; HQC256_K],
    theta: &[u8; HQC256_SEED_BYTES],
) -> Box<[u8; HQC256_N_BYTES + HQC256_N1N2_BYTES]> {
    let seed_pke_ek = &ek_pke[..HQC256_SEED_BYTES];
    let mut ctx_ek = HqcSeedExpander::new(seed_pke_ek);
    let mut h = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    sample_vect(&mut ctx_ek, &mut h);

    let mut s = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    load_le_u64(&mut *s, &ek_pke[HQC256_SEED_BYTES..]);

    let mut ctx_th = HqcSeedExpander::new(theta);
    let mut r2 = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    let mut e = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    let mut r1 = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    sample_fixed_wt_mod_ct(&mut ctx_th, &mut r2);
    sample_fixed_wt_mod_ct(&mut ctx_th, &mut e);
    sample_fixed_wt_mod_ct(&mut ctx_th, &mut r1);

    let mut tmp = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    poly_mul_mod_ct(&mut tmp, &r2, &h);
    let mut u = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    let mut i = 0usize;
    while i < HQC256_VEC_N_SIZE_64 {
        u[i] = r1[i] ^ tmp[i];
        i += 1;
    }

    let mut rs_cdw = Zeroizing::new([0u8; HQC256_N1]);
    hqc_reed_solomon_encode(&mut rs_cdw, m);
    let mut cm = ZeroizingBox::<u64, HQC256_VEC_N1N2_SIZE_64>::new(0);
    hqc_reed_muller_encode(&mut cm, &rs_cdw);

    let mut sr2 = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    poly_mul_mod_ct(&mut sr2, &r2, &s);

    let mut v = Box::new([0u64; HQC256_VEC_N1N2_SIZE_64]);
    let mut i = 0usize;
    while i < HQC256_VEC_N1N2_SIZE_64 {
        v[i] = cm[i] ^ sr2[i] ^ e[i];
        i += 1;
    }

    let mut c_pke = Box::new([0u8; HQC256_N_BYTES + HQC256_N1N2_BYTES]);
    store_le_u64(&mut c_pke[..HQC256_N_BYTES], &*u);
    store_le_u64(&mut c_pke[HQC256_N_BYTES..], &*v);
    c_pke
}

fn hqc_pke_decrypt(
    dk_pke: &[u8; HQC256_SEED_BYTES],
    c_pke: &[u8; HQC256_N_BYTES + HQC256_N1N2_BYTES],
) -> Zeroizing<[u8; HQC256_K]> {
    let mut ctx_dk = HqcSeedExpander::new(dk_pke);
    let mut y = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    sample_fixed_wt_rej_ct(&mut ctx_dk, &mut y);

    let mut u = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    let mut v = Box::new([0u64; HQC256_VEC_N1N2_SIZE_64]);
    load_le_u64(&mut *u, &c_pke[..HQC256_N_BYTES]);
    load_le_u64(&mut *v, &c_pke[HQC256_N_BYTES..]);

    let mut uy = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    poly_mul_mod_ct(&mut uy, &y, &u);

    let mut cm = ZeroizingBox::<u64, HQC256_VEC_N1N2_SIZE_64>::new(0);
    let mut i = 0usize;
    while i < HQC256_VEC_N1N2_SIZE_64 {
        cm[i] = v[i] ^ uy[i];
        i += 1;
    }

    let mut rm_out = Zeroizing::new([0u8; HQC256_N1]);
    hqc_reed_muller_decode(&mut rm_out, &cm);

    let mut m = Zeroizing::new([0u8; HQC256_K]);
    hqc_reed_solomon_decode(&mut m, &mut rm_out);
    m
}

fn expand_volatile_hqc_secret(seed_bytes: &[u8; HQC256_SEED_BYTES]) -> VolatileHqc256Secret {
    let mut ctx_kem = HqcSeedExpander::new(seed_bytes);
    let mut seed_pke = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
    let mut sigma = Zeroizing::new([0u8; HQC256_K]);
    ctx_kem.get_bytes(&mut *seed_pke);
    ctx_kem.get_bytes(&mut *sigma);

    let (ek, dk_pke) = hqc_pke_keygen(&seed_pke);
    VolatileHqc256Secret {
        ek,
        dk_pke: *dk_pke,
        sigma: *sigma,
    }
}
