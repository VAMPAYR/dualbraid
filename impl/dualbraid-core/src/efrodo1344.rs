//! Hardened constant-time pure-Rust `eFrodoKEM-1344-SHAKE` (`ISO/IEC` & `ePrint 2025/1861`, `SPEC-Sec.2.1`, `DEC-014`).
//!
//! Parameters: `n = 1344`, `n_bar = 8`, `q = 2^16`, `B = 4`, `lensalt = 0`,
//! `PK = 21,520 B`, `CT = 21,632 B`, `SS = 32 B`, `KEY_SEED_SIZE = 80 B` (`s || seedSE || z`).
//!
//! Constant-time hardening (`CT-REQ-01`..`CT-REQ-07`):
//! - Zero `unsafe` code, zero `std` dependency (`alloc`-only), and zero floating-point operations.
//! - `core::hint::black_box`-fenced 7-entry CDT noise sampler (`efrodo_sample_ct`).
//! - Row-streaming `SHAKE128` matrix `A` expansion avoiding any `3.6 MB` full-matrix allocation.
//! - Full `21,632`-byte constant-time FO ciphertext comparison and opaque implicit rejection (`CT-REQ-04`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ct_primitives::fo_verify_and_select_ct;
use crate::error::DualBraidError;
use crate::types::{BackupKemSeed, EFRODO1344_CT_BYTES, EFRODO1344_PK_BYTES, fill_os_random};

/// Ring dimension `n` for `eFrodoKEM-1344`.
pub const EFRODO1344_N: usize = 1_344;
/// Matrix batch width `n_bar`.
pub const EFRODO1344_N_BAR: usize = 8;
/// Extracted bits per matrix entry (`B = 4`).
const EXTRACTED_BITS: usize = 4;
/// Bit shift (`log2(q) - B = 16 - 4 = 12`).
const SHIFT: usize = 12;
/// `seedA` length in bytes.
const BYTES_SEED_A: usize = 16;
/// Message `mu` length in bytes.
pub const EFRODO1344_MU_BYTES: usize = 32;
/// `seedSE` length in bytes for ephemeral `eFrodoKEM-1344`.
const BYTES_SEED_SE: usize = 32;
/// Public key hash length in bytes.
const BYTES_PK_HASH: usize = 32;
/// Shared secret length in bytes.
const SHARED_SECRET_BYTES: usize = 32;
/// Native ISO `eFrodoKEM-1344` keygen seed length (`32 B s + 32 B seedSE + 16 B z = 80 B`).
pub const EFRODO1344_NATIVE_SEED_BYTES: usize = 80;

const N_X_N_BAR: usize = EFRODO1344_N * EFRODO1344_N_BAR; // 10,752
const N_BAR_X_N_BAR: usize = EFRODO1344_N_BAR * EFRODO1344_N_BAR; // 64
const C1_BYTES: usize = N_X_N_BAR * 2; // 21,504
const C2_BYTES: usize = N_BAR_X_N_BAR * 2; // 128

/// Exact ISO `Frodo-1344` 7-entry symmetric discrete Gaussian CDF thresholds.
const CDF_TABLE_1344: [u16; 7] = [9_142, 23_462, 30_338, 32_361, 32_725, 32_765, 32_767];

/// Volatile expanded `eFrodoKEM-1344` secret material zeroized automatically on drop (`API-02`).
#[derive(Zeroize, ZeroizeOnDrop)]
struct VolatileEfrodoSecret {
    random_s: [u8; SHARED_SECRET_BYTES],
    pk: Box<[u8; EFRODO1344_PK_BYTES]>,
    matrix_s: Vec<u16>,
    hpk: [u8; BYTES_PK_HASH],
}

/// Hardened constant-time single-element `eFrodoKEM-1344` CDT noise sampler (`CT-REQ-01`, `CT-REQ-02`).
///
/// Unrolls all 7 CDF comparisons using immediate constants and `core::hint::black_box` barriers
/// so LLVM emits zero `select i1`, zero `jcc`, zero `cmov`, and zero lookup-table loads.
#[inline(always)]
pub fn efrodo_sample_one_ct(raw: u16) -> u16 {
    let r = black_box(raw);
    let prnd = r >> 1;
    let sign = r & 1;

    let mut sample = 0u16;
    sample = sample.wrapping_add(black_box(CDF_TABLE_1344[0].wrapping_sub(prnd) >> 15));
    sample = sample.wrapping_add(black_box(CDF_TABLE_1344[1].wrapping_sub(prnd) >> 15));
    sample = sample.wrapping_add(black_box(CDF_TABLE_1344[2].wrapping_sub(prnd) >> 15));
    sample = sample.wrapping_add(black_box(CDF_TABLE_1344[3].wrapping_sub(prnd) >> 15));
    sample = sample.wrapping_add(black_box(CDF_TABLE_1344[4].wrapping_sub(prnd) >> 15));
    sample = sample.wrapping_add(black_box(CDF_TABLE_1344[5].wrapping_sub(prnd) >> 15));
    sample = sample.wrapping_add(black_box(CDF_TABLE_1344[6].wrapping_sub(prnd) >> 15));

    let neg_mask = black_box(sign).wrapping_neg();
    (neg_mask ^ sample).wrapping_add(sign)
}

/// Apply constant-time `eFrodoKEM-1344` CDT noise sampling in place over a `u16` slice.
pub fn efrodo_sample_slice_ct(buf: &mut [u16]) {
    let mut i = 0usize;
    while i < buf.len() {
        buf[i] = efrodo_sample_one_ct(buf[i]);
        i += 1;
    }
}

fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut reader = h.finalize_xof();
    reader.read(out);
}

/// Stream row `row_idx` (`0..1344`) of matrix `A` via `SHAKE128(le16(row_idx) || seedA)` with zero `unsafe`.
fn expand_a_row(seed_a: &[u8; BYTES_SEED_A], row_idx: u16, row_out: &mut [u16; EFRODO1344_N]) {
    let mut input = [0u8; 2 + BYTES_SEED_A];
    input[..2].copy_from_slice(&row_idx.to_le_bytes());
    input[2..].copy_from_slice(seed_a);

    let mut h = Shake128::default();
    h.update(&input);
    let mut reader = h.finalize_xof();

    let mut raw_bytes = [0u8; EFRODO1344_N * 2];
    reader.read(&mut raw_bytes);
    for (dst, pair) in row_out.iter_mut().zip(raw_bytes.as_chunks::<2>().0) {
        *dst = u16::from_le_bytes(*pair);
    }
}

/// Compute `B = A * S + E` (`1344 x 8`) row-streaming `A` from `seed_a`.
fn mul_add_as_plus_e_streaming(
    seed_a: &[u8; BYTES_SEED_A],
    s_t: &[u16],
    e: &[u16],
    b_out: &mut [u16],
) {
    let mut row = [0u16; EFRODO1344_N];
    for i in 0..EFRODO1344_N {
        expand_a_row(seed_a, i as u16, &mut row);
        let i_bar = i * EFRODO1344_N_BAR;
        let mut sum = [
            e[i_bar],
            e[i_bar + 1],
            e[i_bar + 2],
            e[i_bar + 3],
            e[i_bar + 4],
            e[i_bar + 5],
            e[i_bar + 6],
            e[i_bar + 7],
        ];
        for (j, &aij) in row.iter().enumerate() {
            sum[0] = sum[0].wrapping_add(aij.wrapping_mul(s_t[j]));
            sum[1] = sum[1].wrapping_add(aij.wrapping_mul(s_t[EFRODO1344_N + j]));
            sum[2] = sum[2].wrapping_add(aij.wrapping_mul(s_t[2 * EFRODO1344_N + j]));
            sum[3] = sum[3].wrapping_add(aij.wrapping_mul(s_t[3 * EFRODO1344_N + j]));
            sum[4] = sum[4].wrapping_add(aij.wrapping_mul(s_t[4 * EFRODO1344_N + j]));
            sum[5] = sum[5].wrapping_add(aij.wrapping_mul(s_t[5 * EFRODO1344_N + j]));
            sum[6] = sum[6].wrapping_add(aij.wrapping_mul(s_t[6 * EFRODO1344_N + j]));
            sum[7] = sum[7].wrapping_add(aij.wrapping_mul(s_t[7 * EFRODO1344_N + j]));
        }
        b_out[i_bar..i_bar + EFRODO1344_N_BAR].copy_from_slice(&sum);
    }
}

/// Compute `B' = S' * A + E'` (`8 x 1344`) row-streaming `A` from `seed_a`.
fn mul_add_sa_plus_e_streaming(
    seed_a: &[u8; BYTES_SEED_A],
    s_p: &[u16],
    e_p: &[u16],
    out: &mut [u16],
) {
    out.copy_from_slice(e_p);
    let mut row = [0u16; EFRODO1344_N];
    for j in 0..EFRODO1344_N {
        expand_a_row(seed_a, j as u16, &mut row);
        for k in 0..EFRODO1344_N_BAR {
            let sp = s_p[k * EFRODO1344_N + j];
            let out_row = &mut out[k * EFRODO1344_N..(k + 1) * EFRODO1344_N];
            for (o, &aji) in out_row.iter_mut().zip(row.iter()) {
                *o = o.wrapping_add(aji.wrapping_mul(sp));
            }
        }
    }
}

/// Compute `V = S' * B + E''` (`8 x 8`).
fn mul_add_sb_plus_e(s_p: &[u16], b: &[u16], e_pp: &[u16], out: &mut [u16; N_BAR_X_N_BAR]) {
    for k in 0..EFRODO1344_N_BAR {
        let k_n = k * EFRODO1344_N;
        let k_bar = k * EFRODO1344_N_BAR;
        let mut sum = [
            e_pp[k_bar],
            e_pp[k_bar + 1],
            e_pp[k_bar + 2],
            e_pp[k_bar + 3],
            e_pp[k_bar + 4],
            e_pp[k_bar + 5],
            e_pp[k_bar + 6],
            e_pp[k_bar + 7],
        ];
        for j in 0..EFRODO1344_N {
            let sp = s_p[k_n + j];
            let bj = j * EFRODO1344_N_BAR;
            sum[0] = sum[0].wrapping_add(sp.wrapping_mul(b[bj]));
            sum[1] = sum[1].wrapping_add(sp.wrapping_mul(b[bj + 1]));
            sum[2] = sum[2].wrapping_add(sp.wrapping_mul(b[bj + 2]));
            sum[3] = sum[3].wrapping_add(sp.wrapping_mul(b[bj + 3]));
            sum[4] = sum[4].wrapping_add(sp.wrapping_mul(b[bj + 4]));
            sum[5] = sum[5].wrapping_add(sp.wrapping_mul(b[bj + 5]));
            sum[6] = sum[6].wrapping_add(sp.wrapping_mul(b[bj + 6]));
            sum[7] = sum[7].wrapping_add(sp.wrapping_mul(b[bj + 7]));
        }
        out[k_bar..k_bar + EFRODO1344_N_BAR].copy_from_slice(&sum);
    }
}

/// Compute `B' * S` (`8 x 8`) where `s_t` stores `S^T` (`8 x 1344`).
fn mul_bs(b_p: &[u16], s_t: &[u16], out: &mut [u16; N_BAR_X_N_BAR]) {
    for i in 0..EFRODO1344_N_BAR {
        let i_n = i * EFRODO1344_N;
        let i_bar = i * EFRODO1344_N_BAR;
        let mut sum = [0u16; EFRODO1344_N_BAR];
        for k in 0..EFRODO1344_N {
            let bik = b_p[i_n + k];
            sum[0] = sum[0].wrapping_add(bik.wrapping_mul(s_t[k]));
            sum[1] = sum[1].wrapping_add(bik.wrapping_mul(s_t[EFRODO1344_N + k]));
            sum[2] = sum[2].wrapping_add(bik.wrapping_mul(s_t[2 * EFRODO1344_N + k]));
            sum[3] = sum[3].wrapping_add(bik.wrapping_mul(s_t[3 * EFRODO1344_N + k]));
            sum[4] = sum[4].wrapping_add(bik.wrapping_mul(s_t[4 * EFRODO1344_N + k]));
            sum[5] = sum[5].wrapping_add(bik.wrapping_mul(s_t[5 * EFRODO1344_N + k]));
            sum[6] = sum[6].wrapping_add(bik.wrapping_mul(s_t[6 * EFRODO1344_N + k]));
            sum[7] = sum[7].wrapping_add(bik.wrapping_mul(s_t[7 * EFRODO1344_N + k]));
        }
        out[i_bar..i_bar + EFRODO1344_N_BAR].copy_from_slice(&sum);
    }
}

/// Encode 32-byte message `mu` into `8 x 8` matrix entries (`B = 4`, `SHIFT = 12`).
fn encode_message(mu: &[u8; EFRODO1344_MU_BYTES], out: &mut [u16; N_BAR_X_N_BAR]) {
    let mut pos = 0usize;
    for i in 0..(N_BAR_X_N_BAR / 8) {
        let ii = i * EXTRACTED_BITS;
        let mut temp = u64::from(mu[ii])
            | (u64::from(mu[ii + 1]) << 8)
            | (u64::from(mu[ii + 2]) << 16)
            | (u64::from(mu[ii + 3]) << 24);
        for _ in 0..8 {
            out[pos] = ((temp & 0x0F) << SHIFT) as u16;
            temp >>= EXTRACTED_BITS;
            pos += 1;
        }
    }
}

/// Decode `8 x 8` noisy matrix `W` into 32-byte message `mu'`.
pub(crate) fn decode_message(input: &[u16; N_BAR_X_N_BAR], out: &mut [u8; EFRODO1344_MU_BYTES]) {
    const ADD: u16 = 1u16 << (SHIFT - 1);
    let mut idx = 0usize;
    for i in 0..(N_BAR_X_N_BAR / 8) {
        let mut temp = 0u64;
        for j in 0..8 {
            let t = input[idx].wrapping_add(ADD) >> SHIFT;
            temp |= u64::from(t & 0x0F) << (EXTRACTED_BITS * j);
            idx += 1;
        }
        let ii = i * EXTRACTED_BITS;
        out[ii] = temp as u8;
        out[ii + 1] = (temp >> 8) as u8;
        out[ii + 2] = (temp >> 16) as u8;
        out[ii + 3] = (temp >> 24) as u8;
    }
}

/// Pack `u16` matrix into big-endian bytes (`LOG_Q = 16`).
fn pack_be16(input: &[u16], output: &mut [u8]) {
    for (&word, pair) in input.iter().zip(output.as_chunks_mut::<2>().0) {
        *pair = word.to_be_bytes();
    }
}

/// Unpack big-endian bytes into `u16` matrix (`LOG_Q = 16`).
fn unpack_be16(input: &[u8], output: &mut [u16]) {
    for (pair, dst) in input.as_chunks::<2>().0.iter().zip(output.iter_mut()) {
        *dst = u16::from_be_bytes(*pair);
    }
}

/// Derive the native 80-byte `eFrodoKEM-1344` `(s || seedSE || z)` seed deterministically from a
/// 32-byte [`BackupKemSeed`] (`SPEC-Sec.5.3` `32 B` epoch seed storage discipline).
fn expand_32b_to_80b_seed(seed: &BackupKemSeed) -> Zeroizing<[u8; EFRODO1344_NATIVE_SEED_BYTES]> {
    let mut out = Zeroizing::new([0u8; EFRODO1344_NATIVE_SEED_BYTES]);
    shake256_into(
        &[b"DualBraid-v1-eFrodo1344-Seed", seed.as_bytes()],
        &mut *out,
    );
    out
}

fn expand_volatile_from_80b(seed80: &[u8; EFRODO1344_NATIVE_SEED_BYTES]) -> VolatileEfrodoSecret {
    let mut random_s = [0u8; SHARED_SECRET_BYTES];
    random_s.copy_from_slice(&seed80[0..32]);
    let seed_se = &seed80[32..64];
    let z = &seed80[64..80];

    let mut seed_a = [0u8; BYTES_SEED_A];
    shake256_into(&[z], &mut seed_a);

    let mut raw_se = Zeroizing::new(vec![0u8; 2 * N_X_N_BAR * 2]);
    shake256_into(&[&[0x5F], seed_se], &mut raw_se);

    let mut se = Zeroizing::new(vec![0u16; 2 * N_X_N_BAR]);
    for (dst, pair) in se.iter_mut().zip(raw_se.as_chunks::<2>().0) {
        *dst = u16::from_le_bytes(*pair);
    }
    drop(raw_se);
    efrodo_sample_slice_ct(&mut se);

    let mut matrix_b = vec![0u16; N_X_N_BAR];
    mul_add_as_plus_e_streaming(&seed_a, &se[..N_X_N_BAR], &se[N_X_N_BAR..], &mut matrix_b);

    let mut pk = Box::new([0u8; EFRODO1344_PK_BYTES]);
    pk[..BYTES_SEED_A].copy_from_slice(&seed_a);
    pack_be16(&matrix_b, &mut pk[BYTES_SEED_A..]);

    let mut hpk = [0u8; BYTES_PK_HASH];
    shake256_into(&[&pk[..]], &mut hpk);

    let matrix_s = se[..N_X_N_BAR].to_vec();
    VolatileEfrodoSecret {
        random_s,
        pk,
        matrix_s,
        hpk,
    }
}

fn derive_public_key_from_80b_internal(
    seed80: &[u8; EFRODO1344_NATIVE_SEED_BYTES],
) -> Box<[u8; EFRODO1344_PK_BYTES]> {
    let sec = expand_volatile_from_80b(seed80);
    let pk = sec.pk.clone();
    drop(sec);
    pk
}

/// Deterministically derive the `21,520 B` `eFrodoKEM-1344-SHAKE` public key from a native 80-byte
/// ISO `(s || seedSE || z)` seed, restricted strictly to crate unit tests (`API-02`).
#[cfg(test)]
#[must_use]
pub(crate) fn derive_public_key_from_80b_seed(
    seed80: &[u8; EFRODO1344_NATIVE_SEED_BYTES],
) -> Box<[u8; EFRODO1344_PK_BYTES]> {
    derive_public_key_from_80b_internal(seed80)
}

/// Deterministically derive the `21,520 B` `eFrodoKEM-1344-SHAKE` public key from a 32-byte
/// [`BackupKemSeed`], zeroizing all expanded secret material immediately (`SPEC-Sec.5.3`, `API-02`).
#[must_use]
pub fn derive_public_key(seed: &BackupKemSeed) -> Box<[u8; EFRODO1344_PK_BYTES]> {
    let seed80 = expand_32b_to_80b_seed(seed);
    derive_public_key_from_80b_internal(&seed80)
}

/// Validate a `21,520 B` `eFrodoKEM-1344-SHAKE` encapsulation key length.
pub fn validate_public_key(
    pk_bytes: &[u8],
) -> Result<Box<[u8; EFRODO1344_PK_BYTES]>, DualBraidError> {
    if pk_bytes.len() != EFRODO1344_PK_BYTES {
        return Err(DualBraidError::InvalidInput);
    }
    let mut pk = Box::new([0u8; EFRODO1344_PK_BYTES]);
    pk.copy_from_slice(pk_bytes);
    Ok(pk)
}

/// Encapsulated `eFrodoKEM-1344-SHAKE` ciphertext and zeroizing 32-byte shared secret.
pub type Efrodo1344Encapsulation = (Box<[u8; EFRODO1344_CT_BYTES]>, Zeroizing<[u8; 32]>);

/// Encapsulate to a validated `21,520 B` `eFrodoKEM-1344` public key using fresh OS CSPRNG `mu`
/// (`API-06`), returning `(ciphertext, shared_secret)`.
pub fn encapsulate(pk_bytes: &[u8]) -> Result<Efrodo1344Encapsulation, DualBraidError> {
    let mut mu = Zeroizing::new([0u8; EFRODO1344_MU_BYTES]);
    fill_os_random(&mut *mu)?;
    encapsulate_internal(pk_bytes, &mu)
}

/// Deterministic `eFrodoKEM-1344-SHAKE` encapsulation restricted strictly to crate unit tests (`API-06`).
#[cfg(test)]
pub(crate) fn encapsulate_deterministic(
    pk_bytes: &[u8],
    mu: &[u8; EFRODO1344_MU_BYTES],
) -> Result<Efrodo1344Encapsulation, DualBraidError> {
    encapsulate_internal(pk_bytes, mu)
}

fn encapsulate_internal(
    pk_bytes: &[u8],
    mu: &[u8; EFRODO1344_MU_BYTES],
) -> Result<Efrodo1344Encapsulation, DualBraidError> {
    let pk = validate_public_key(pk_bytes)?;
    let mut seed_a = [0u8; BYTES_SEED_A];
    seed_a.copy_from_slice(&pk[..BYTES_SEED_A]);

    let mut hpk = [0u8; BYTES_PK_HASH];
    shake256_into(&[&pk[..]], &mut hpk);

    let mut g2_out = Zeroizing::new([0u8; BYTES_SEED_SE + SHARED_SECRET_BYTES]);
    shake256_into(&[&hpk, mu], &mut *g2_out);

    let sp_elems = (2 * EFRODO1344_N + EFRODO1344_N_BAR) * EFRODO1344_N_BAR;
    let mut raw_sp = Zeroizing::new(vec![0u8; sp_elems * 2]);
    shake256_into(&[&[0x96], &g2_out[..BYTES_SEED_SE]], &mut raw_sp);

    let mut sp = Zeroizing::new(vec![0u16; sp_elems]);
    for (dst, pair) in sp.iter_mut().zip(raw_sp.as_chunks::<2>().0) {
        *dst = u16::from_le_bytes(*pair);
    }
    drop(raw_sp);
    efrodo_sample_slice_ct(&mut sp);

    let s_p = &sp[..N_X_N_BAR];
    let e_p = &sp[N_X_N_BAR..2 * N_X_N_BAR];
    let e_pp = &sp[2 * N_X_N_BAR..];

    let mut b_p = vec![0u16; N_X_N_BAR];
    mul_add_sa_plus_e_streaming(&seed_a, s_p, e_p, &mut b_p);

    let mut pk_b = vec![0u16; N_X_N_BAR];
    unpack_be16(&pk[BYTES_SEED_A..], &mut pk_b);

    let mut v = Zeroizing::new([0u16; N_BAR_X_N_BAR]);
    mul_add_sb_plus_e(s_p, &pk_b, e_pp, &mut v);

    let mut c = [0u16; N_BAR_X_N_BAR];
    encode_message(mu, &mut c);
    for i in 0..N_BAR_X_N_BAR {
        c[i] = c[i].wrapping_add(v[i]);
    }

    let mut ct = Box::new([0u8; EFRODO1344_CT_BYTES]);
    pack_be16(&b_p, &mut ct[..C1_BYTES]);
    pack_be16(&c, &mut ct[C1_BYTES..C1_BYTES + C2_BYTES]);

    let mut ss = Zeroizing::new([0u8; SHARED_SECRET_BYTES]);
    shake256_into(&[&ct[..], &g2_out[BYTES_SEED_SE..]], &mut *ss);

    Ok((ct, ss))
}

fn decapsulate_from_80b_internal(
    seed80: &[u8; EFRODO1344_NATIVE_SEED_BYTES],
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DualBraidError> {
    if ct_bytes.len() != EFRODO1344_CT_BYTES {
        return Err(DualBraidError::InvalidInput);
    }
    let secret = expand_volatile_from_80b(seed80);
    let mut seed_a = [0u8; BYTES_SEED_A];
    seed_a.copy_from_slice(&secret.pk[..BYTES_SEED_A]);

    let mut b_p = vec![0u16; N_X_N_BAR];
    unpack_be16(&ct_bytes[..C1_BYTES], &mut b_p);
    let mut c = [0u16; N_BAR_X_N_BAR];
    unpack_be16(&ct_bytes[C1_BYTES..], &mut c);

    // W = C - B' * S
    let mut w = Zeroizing::new([0u16; N_BAR_X_N_BAR]);
    mul_bs(&b_p, &secret.matrix_s, &mut w);
    for i in 0..N_BAR_X_N_BAR {
        w[i] = c[i].wrapping_sub(w[i]);
    }

    let mut mu_prime = Zeroizing::new([0u8; EFRODO1344_MU_BYTES]);
    decode_message(&w, &mut mu_prime);

    let mut g2_out = Zeroizing::new([0u8; BYTES_SEED_SE + SHARED_SECRET_BYTES]);
    shake256_into(&[&secret.hpk, &*mu_prime], &mut *g2_out);

    let sp_elems = (2 * EFRODO1344_N + EFRODO1344_N_BAR) * EFRODO1344_N_BAR;
    let mut raw_sp = Zeroizing::new(vec![0u8; sp_elems * 2]);
    shake256_into(&[&[0x96], &g2_out[..BYTES_SEED_SE]], &mut raw_sp);

    let mut sp = Zeroizing::new(vec![0u16; sp_elems]);
    for (dst, pair) in sp.iter_mut().zip(raw_sp.as_chunks::<2>().0) {
        *dst = u16::from_le_bytes(*pair);
    }
    drop(raw_sp);
    efrodo_sample_slice_ct(&mut sp);

    let s_p = &sp[..N_X_N_BAR];
    let e_p = &sp[N_X_N_BAR..2 * N_X_N_BAR];
    let e_pp = &sp[2 * N_X_N_BAR..];

    let mut b_pp = Zeroizing::new(vec![0u16; N_X_N_BAR]);
    mul_add_sa_plus_e_streaming(&seed_a, s_p, e_p, &mut b_pp);

    let mut pk_b = vec![0u16; N_X_N_BAR];
    unpack_be16(&secret.pk[BYTES_SEED_A..], &mut pk_b);

    mul_add_sb_plus_e(s_p, &pk_b, e_pp, &mut w);

    let mut cc = Zeroizing::new([0u16; N_BAR_X_N_BAR]);
    encode_message(&mu_prime, &mut cc);
    for i in 0..N_BAR_X_N_BAR {
        cc[i] = cc[i].wrapping_add(w[i]);
    }

    let mut ct_reenc = Zeroizing::new(vec![0u8; EFRODO1344_CT_BYTES]);
    pack_be16(&b_pp, &mut ct_reenc[..C1_BYTES]);
    pack_be16(&*cc, &mut ct_reenc[C1_BYTES..C1_BYTES + C2_BYTES]);

    let mut k_prime = Zeroizing::new([0u8; SHARED_SECRET_BYTES]);
    k_prime.copy_from_slice(&g2_out[BYTES_SEED_SE..]);

    let fin_k = Zeroizing::new(fo_verify_and_select_ct(
        ct_bytes,
        &ct_reenc[..],
        &k_prime,
        &secret.random_s,
    ));

    let mut ss = Zeroizing::new([0u8; SHARED_SECRET_BYTES]);
    shake256_into(&[ct_bytes, &*fin_k], &mut *ss);
    drop(secret);
    Ok(ss)
}

/// Decapsulate an `eFrodoKEM-1344-SHAKE` ciphertext from a native 80-byte ISO seed, restricted
/// strictly to crate unit tests (`API-02`, `CT-REQ-04`).
#[cfg(test)]
pub(crate) fn decapsulate_from_80b_seed(
    seed80: &[u8; EFRODO1344_NATIVE_SEED_BYTES],
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DualBraidError> {
    decapsulate_from_80b_internal(seed80, ct_bytes)
}

/// Re-expand volatile `eFrodoKEM-1344` secret material from a 32-byte [`BackupKemSeed`], execute
/// full `21,632`-byte constant-time FO decapsulation with implicit rejection, and zeroize all
/// secrets immediately (`SPEC-Sec.5.3`, `CT-REQ-04`).
pub fn decapsulate(
    seed: &BackupKemSeed,
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DualBraidError> {
    let seed80 = expand_32b_to_80b_seed(seed);
    decapsulate_from_80b_internal(&seed80, ct_bytes)
}
