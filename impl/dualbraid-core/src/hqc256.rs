//! Hardened constant-time pure-Rust `HQC-256` (`OQS Round 4` / `HQC v5.0.0`, `SPEC-Sec.2.1`, `DEC-014`).
//!
//! Parameters: `n = 57,637`, `n1 = 90`, `n2 = 640`, `k = 32`, `delta = 29`, `w = 131`,
//! `w_r = w_e = 149`, `PK = 7,237 B`, `CT = 14,421 B`, `seed = 32 B`, `salt = 16 B`, `SS = 32 B`.
//!
//! Constant-time hardening (`CT-REQ-01`..`CT-REQ-07`):
//! - Zero `unsafe` code and zero floating-point operations.
//! - Zero `GF_EXP` or `GF_LOG` lookup tables (`gf256_mul_ct`, `gf256_inv_ct`, Horner syndrome/root evaluation).
//! - Verified `EXP-003` single-pass `black_box`-fenced `RM(1,7)x5` Reed-Muller decoder (`CT-REQ-03`).
//! - `black_box`-fenced `RS(90, 32)` Berlekamp-Massey and Forney error-value computation.
//! - Table-free BearSSL-style pure-integer constant-time carryless multiply (`clmul64_ct`) in Karatsuba.
//! - Constant-time masked fixed-weight scatter over all `901` words (zero secret-indexed loads/stores).
//! - Full `14,421`-byte constant-time FO verification and opaque implicit rejection (`CT-REQ-04`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use core::hint::black_box;

use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ct_primitives::{
    ct_abs_i16, ct_eq_u16, ct_eq_u32, ct_gt_u16, ct_is_nonzero_u16, ct_is_zero_u16, ct_lt_u16,
    ct_lt_u32, ct_select_u16, ct_select_u32, fo_verify_and_select_ct,
};
use crate::error::DualBraidError;
use crate::types::{BackupKemSeed, HQC256_CT_BYTES, HQC256_PK_BYTES, fill_os_random};

/// Ring dimension `n` for `HQC-256`.
pub const HQC256_N: usize = 57_637;
/// Outer Reed-Solomon codeword length `n1`.
pub const HQC256_N1: usize = 90;
/// Inner duplicated Reed-Muller codeword length `n2 = 5 * 128`.
pub const HQC256_N2: usize = 640;
/// Concatenated codeword bit length `n1 * n2`.
pub const HQC256_N1N2: usize = 57_600;
/// Message length `k` in bytes (`256` bits).
pub const HQC256_K: usize = 32;
/// Reed-Solomon error-correction radius `delta = (n1 - k) / 2`.
pub const HQC256_DELTA: usize = 29;
/// Secret key Hamming weight `w`.
pub const HQC256_W: usize = 131;
/// Encryption error and randomness Hamming weight `w_r = w_e`.
pub const HQC256_WE: usize = 149;
/// Serialized byte length of an `n`-bit vector (`ceil(57637 / 8)`).
pub const HQC256_N_BYTES: usize = 7_205;
/// Serialized byte length of an `n1 * n2`-bit vector (`57600 / 8`).
pub const HQC256_N1N2_BYTES: usize = 7_200;
/// Number of 64-bit words for an `n`-bit vector (`ceil(57637 / 64)`).
pub const HQC256_VEC_N_SIZE_64: usize = 901;
/// Number of 64-bit words for an `n1 * n2`-bit vector (`57600 / 64`).
pub const HQC256_VEC_N1N2_SIZE_64: usize = 900;
/// Internal HQC v5.0.0 FO salt length in bytes.
pub const HQC256_SALT_BYTES: usize = 16;
/// HQC-256 seed length in bytes.
pub const HQC256_SEED_BYTES: usize = 32;
/// Reduction mask for the top `u64` word (`57637 mod 64 = 37` valid bits).
const RED_MASK: u64 = (1u64 << 37) - 1;
/// Barrett reciprocal `floor(2^32 / 57637) = 74,517` eliminating division (`CT-REQ-05`).
const BARRETT_RECIP: u32 = 74_517;
/// `RM(1,7)` repetition multiplicity for `HQC-256`.
pub const HQC256_RM_MULTIPLICITY: usize = 5;
/// `RM(1,7)` base codeword bit length.
pub const RM_BASE_BITS: usize = 128;

/// Domain separation byte for `G` (`SHA3-512`).
const DOMAIN_G: u8 = 0x00;
/// Domain separation byte for `H` (`SHA3-256`) and `SHAKE256` seed expander.
const DOMAIN_H_XOF: u8 = 0x01;
/// Domain separation byte for `I` (`SHA3-512`).
const DOMAIN_I: u8 = 0x02;
/// Domain separation byte for `J` (`SHA3-256`).
const DOMAIN_J: u8 = 0x03;

/// `GF(2^8)` irreducible primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
const GF256_POLY: u16 = 0x11D;
/// Multiplicative inverse of generator `alpha = 2` in `GF(2^8)` modulo `0x11D` (`2 * 0x8E = 1`).
const GF256_ALPHA_INV: u16 = 0x8E;

/// Monic `RS(90, 32)` generator polynomial coefficients in ascending degree order (`HQC-256`).
const RS_POLY_256: [u8; 59] = [
    49, 167, 49, 39, 200, 121, 124, 91, 240, 63, 148, 71, 150, 123, 87, 101, 32, 215, 159, 71, 201,
    115, 97, 210, 186, 183, 141, 217, 123, 12, 31, 243, 180, 219, 152, 239, 99, 141, 4, 246, 191,
    144, 8, 232, 47, 27, 141, 178, 130, 64, 124, 47, 39, 188, 216, 48, 199, 187, 1,
];

/// Expanded `HQC-256` inner `RM(1,7)x5` codeword (`5 x 128 = 640` bits).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmCodewordHqc256 {
    /// Five consecutive 128-bit repeated codewords stored as `[lo64, hi64]`.
    pub blocks: [[u64; 2]; HQC256_RM_MULTIPLICITY],
}

/// 128-element signed Hadamard transform vector for `RM(1,7)` peak search.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmTransform128 {
    /// Signed correlation scores produced by `expand_and_sum_ct` and `hadamard_ct`.
    pub coeffs: [i16; RM_BASE_BITS],
}

/// Volatile expanded `HQC-256` decapsulation material zeroized automatically on drop (`API-02`).
#[derive(Zeroize, ZeroizeOnDrop)]
struct VolatileHqc256Secret {
    ek: Box<[u8; HQC256_PK_BYTES]>,
    dk_pke: [u8; HQC256_SEED_BYTES],
    sigma: [u8; HQC256_K],
}

// =============================================================================
// Constant-Time Table-Free GF(2^8) Arithmetic (Zero GF_EXP / GF_LOG Tables)
// =============================================================================

/// Constant-time table-free multiplication in `GF(2^8)` modulo `0x11D` (`CT-REQ-06`).
#[inline(always)]
pub fn gf256_mul_ct(a: u16, b: u16) -> u16 {
    let mut aa = u32::from(black_box(a) & 0xFF);
    let mut bb = u32::from(black_box(b) & 0xFF);
    let mut acc = 0u32;

    let mut bit = 0u32;
    while bit < 8 {
        let bit_mask = black_box(bb & 1).wrapping_neg();
        acc ^= aa & bit_mask;
        aa <<= 1;
        let carry_mask = black_box((aa >> 8) & 1).wrapping_neg();
        aa ^= u32::from(GF256_POLY) & carry_mask;
        bb >>= 1;
        bit += 1;
    }
    (acc & 0xFF) as u16
}

/// Constant-time table-free multiplicative inverse in `GF(2^8)` (`a^254`, mapping `0 -> 0`).
#[inline(always)]
pub fn gf256_inv_ct(a: u16) -> u16 {
    let sq = gf256_mul_ct(a, a); // a^2
    let t1 = gf256_mul_ct(sq, a); // a^3
    let sq4 = gf256_mul_ct(sq, sq); // a^4
    let t2 = gf256_mul_ct(sq4, t1); // a^7
    let t3 = gf256_mul_ct(sq4, t2); // a^11
    let mut inv = gf256_mul_ct(t3, sq4); // a^15
    inv = gf256_mul_ct(inv, inv); // a^30
    inv = gf256_mul_ct(inv, inv); // a^60
    inv = gf256_mul_ct(inv, inv); // a^120
    inv = gf256_mul_ct(inv, t2); // a^127
    gf256_mul_ct(inv, inv) // a^254
}

// =============================================================================
// Hardened Constant-Time RM(1,7)x5 Codec (EXP-003 Verified, CT-REQ-03)
// =============================================================================

#[inline(always)]
fn bit0mask_u32(x: u32) -> u32 {
    black_box(x & 1).wrapping_neg()
}

/// Constant-time `RM(1,7)` encoder producing a 128-bit `[lo64, hi64]` codeword.
#[inline(always)]
pub fn rm_encode_single_ct(msg: u8) -> [u64; 2] {
    let m = u32::from(msg);
    let mut first_word = bit0mask_u32(m >> 7);
    first_word ^= bit0mask_u32(m) & 0xAAAA_AAAA;
    first_word ^= bit0mask_u32(m >> 1) & 0xCCCC_CCCC;
    first_word ^= bit0mask_u32(m >> 2) & 0xF0F0_F0F0;
    first_word ^= bit0mask_u32(m >> 3) & 0xFF00_FF00;
    first_word ^= bit0mask_u32(m >> 4) & 0xFFFF_0000;

    let mut cword = [0u64; 2];
    cword[0] = u64::from(first_word);

    first_word ^= bit0mask_u32(m >> 5);
    cword[0] |= u64::from(first_word) << 32;

    first_word ^= bit0mask_u32(m >> 6);
    cword[1] = u64::from(first_word) << 32;

    first_word ^= bit0mask_u32(m >> 5);
    cword[1] |= u64::from(first_word);

    cword
}

/// Deterministic `RM(1,7)x5` encoder returning a 5x repeated 640-bit codeword.
#[must_use]
pub fn rm_encode_hqc256(msg: u8) -> RmCodewordHqc256 {
    let single = rm_encode_single_ct(msg);
    RmCodewordHqc256 {
        blocks: [single; HQC256_RM_MULTIPLICITY],
    }
}

#[inline(always)]
fn expand_and_sum_ct(cw: &RmCodewordHqc256) -> [i16; RM_BASE_BITS] {
    let mut dest = [0i16; RM_BASE_BITS];
    let mut rep = 0usize;
    while rep < HQC256_RM_MULTIPLICITY {
        let lo = cw.blocks[rep][0];
        let hi = cw.blocks[rep][1];
        let mut bit = 0usize;
        while bit < 64 {
            dest[bit] = dest[bit].wrapping_add(((lo >> bit) & 1) as i16);
            dest[bit + 64] = dest[bit + 64].wrapping_add(((hi >> bit) & 1) as i16);
            bit += 1;
        }
        rep += 1;
    }
    dest
}

#[inline(always)]
fn hadamard_ct(mut src: [i16; RM_BASE_BITS]) -> [i16; RM_BASE_BITS] {
    let mut dst = [0i16; RM_BASE_BITS];
    let mut pass = 0usize;
    while pass < 7 {
        let mut i = 0usize;
        while i < 64 {
            let a = src[2 * i];
            let b = src[2 * i + 1];
            dst[i] = a.wrapping_add(b);
            dst[i + 64] = a.wrapping_sub(b);
            i += 1;
        }
        src = dst;
        pass += 1;
    }
    src[0] = src[0].wrapping_sub((64 * HQC256_RM_MULTIPLICITY) as i16);
    src
}

/// Hardened single-pass `black_box`-fenced `RM(1,7)` peak search (`CT-REQ-03`, `EXP-003`).
#[inline(always)]
pub fn hqc_find_peaks_ct(transform: &RmTransform128) -> u8 {
    let mut peak_abs: u16 = 0;
    let mut peak_pos: u16 = 0;
    let mut peak_raw: u16 = 0;

    let mut i: usize = 0;
    while i < RM_BASE_BITS {
        let val = transform.coeffs[i];
        let abs_val = ct_abs_i16(val);
        let gt_mask = ct_gt_u16(abs_val, peak_abs);
        peak_abs = ct_select_u16(gt_mask, abs_val, peak_abs);
        peak_pos = ct_select_u16(gt_mask, i as u16, peak_pos);
        peak_raw = ct_select_u16(gt_mask, val as u16, peak_raw);
        i += 1;
    }

    let sign_bit = (0x8000u16 & !peak_raw) >> 8;
    (peak_pos | sign_bit) as u8
}

/// Hardened constant-time `HQC-256` `RM(1,7)x5` decoder (`CT-REQ-03`, `TM-007`).
#[inline(always)]
pub fn hqc_rm_decode_ct(cw: &RmCodewordHqc256) -> u8 {
    let expanded = expand_and_sum_ct(cw);
    let transformed = RmTransform128 {
        coeffs: hadamard_ct(expanded),
    };
    hqc_find_peaks_ct(&transformed)
}

fn reed_muller_encode(cdw: &mut [u64; HQC256_VEC_N1N2_SIZE_64], msg: &[u8; HQC256_N1]) {
    let mut i = 0usize;
    while i < HQC256_N1 {
        let single = rm_encode_single_ct(msg[i]);
        let base = i * 10; // 2 * HQC256_RM_MULTIPLICITY = 10 u64 words per symbol
        let mut copy = 0usize;
        while copy < HQC256_RM_MULTIPLICITY {
            cdw[base + 2 * copy] = single[0];
            cdw[base + 2 * copy + 1] = single[1];
            copy += 1;
        }
        i += 1;
    }
}

fn reed_muller_decode(msg: &mut [u8; HQC256_N1], cdw: &[u64; HQC256_VEC_N1N2_SIZE_64]) {
    let mut i = 0usize;
    while i < HQC256_N1 {
        let base = i * 10;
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

// =============================================================================
// Hardened Constant-Time Table-Free RS(90, 32) Codec over GF(2^8)
// =============================================================================

fn reed_solomon_encode(cdw: &mut [u8; HQC256_N1], msg: &[u8; HQC256_K]) {
    const PARITY_LEN: usize = HQC256_N1 - HQC256_K; // 58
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

/// Table-free Horner syndrome computation: `S_i = sum_{j=0}^{89} cdw[j] * (alpha^(i+1))^j`.
#[inline(always)]
fn compute_syndromes_ct(syndromes: &mut [u16; 2 * HQC256_DELTA], cdw: &[u8; HQC256_N1]) {
    let mut alpha_i = 1u16;
    let mut i = 0usize;
    while i < 2 * HQC256_DELTA {
        alpha_i = gf256_mul_ct(alpha_i, 2); // alpha^(i+1)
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

/// Constant-time `black_box`-fenced Berlekamp-Massey error locator polynomial solver.
#[inline(always)]
fn compute_elp_ct(sigma: &mut [u16; HQC256_DELTA + 1], syn_pad: &[u16; 3 * HQC256_DELTA]) -> u16 {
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

    // Final iteration `mu = 2 * HQC256_DELTA - 1` without an in-loop branch.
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

/// Table-free constant-time Chien root search evaluating `sigma(alpha^(-pos)) == 0` for `pos in 0..90`.
///
/// Exact algebraic equivalent of `fft` + `fft_retrieve_error_poly` with zero `GF_LOG` lookup tables.
#[inline(always)]
fn find_roots_chien_ct(error: &mut [u8; HQC256_N1], sigma: &[u16; HQC256_DELTA + 1]) {
    let mut x = 1u16; // alpha^0 = 1, then alpha^(-1), alpha^(-2), ...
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
    // Preserve exact HQC reference edge case where error[0] also XORs (sigma(0) == 0).
    error[0] ^= (ct_is_zero_u16(sigma[0]) & 1) as u8;
}

/// Constant-time `black_box`-fenced `z(x)` error evaluator polynomial computation.
#[inline(always)]
fn compute_z_poly_ct(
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

/// Constant-time table-free Forney error value computation (`0` `GF_EXP` lookups, `0` divisions).
#[inline(always)]
fn compute_error_values_ct(
    error_values: &mut [u16; HQC256_N1],
    z: &[u16; HQC256_DELTA + 1],
    error: &[u8; HQC256_N1],
) {
    let mut beta_j = [0u16; HQC256_DELTA];
    let mut e_j = [0u16; HQC256_DELTA];

    let mut delta_counter: u16 = 0;
    let mut alpha_i: u16 = 1; // alpha^i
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

/// Constant-time table-free `HQC-256` `RS(90, 32)` decoder (`CT-REQ-01`, `CT-REQ-02`, `CT-REQ-06`).
#[inline(always)]
pub(crate) fn reed_solomon_decode(msg: &mut [u8; HQC256_K], cdw: &mut [u8; HQC256_N1]) {
    let mut syndromes = [0u16; 2 * HQC256_DELTA];
    let mut syn_pad = [0u16; 3 * HQC256_DELTA];
    let mut sigma = [0u16; HQC256_DELTA + 1];
    let mut error = [0u8; HQC256_N1];
    let mut z = [0u16; HQC256_DELTA + 1];
    let mut error_values = [0u16; HQC256_N1];

    compute_syndromes_ct(&mut syndromes, cdw);
    let mut t = 0usize;
    while t < 2 * HQC256_DELTA {
        syn_pad[HQC256_DELTA + t] = syndromes[t];
        t += 1;
    }

    let deg = compute_elp_ct(&mut sigma, &syn_pad);
    find_roots_chien_ct(&mut error, &sigma);
    compute_z_poly_ct(&mut z, &sigma, deg, &syn_pad);
    compute_error_values_ct(&mut error_values, &z, &error);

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

// =============================================================================
// Constant-Time Table-Free Carryless Polynomial Multiplication in GF(2)[X]/(X^n - 1)
// =============================================================================

/// Pure-integer constant-time 32x32 -> 64-bit carryless multiplication (`GF(2)[X]`).
///
/// Splits operands into 4 stride-4 bit lanes (`8` bits per lane), uses hardware constant-time
/// integer multiplication where every column sum is bounded by `8 < 16` (zero cross-nibble carry),
/// masks with `0x1111_1111_1111_1111`, and combines lanes via XOR. Zero tables, zero branches, zero `unsafe`.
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

/// Pure-integer constant-time 64x64 -> 128-bit carryless multiply-accumulate (`c[0..2] ^= a * b`).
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

/// In-place accumulated Karatsuba multiplication over `GF(2)[X]` (`c ^= a * b`).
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

pub(crate) fn poly_mul_mod_ct(
    out: &mut [u64; HQC256_VEC_N_SIZE_64],
    v1: &[u64; HQC256_VEC_N_SIZE_64],
    v2: &[u64; HQC256_VEC_N_SIZE_64],
) {
    let mut prod = Zeroizing::new(vec![0u64; 2 * HQC256_VEC_N_SIZE_64]);
    let mut c1 = Zeroizing::new(v1.to_vec());
    let mut c2 = Zeroizing::new(v2.to_vec());

    karatsuba_acc_ct(&mut prod, &mut c1, &mut c2);

    // Reduce modulo X^57637 - 1 (57637 & 63 = 37).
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
    out[HQC256_VEC_N_SIZE_64 - 1] &= RED_MASK;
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

// =============================================================================
// HQC v5.0.0 Domain-Separated SHA3 / SHAKE256 Helpers & Constant-Time Samplers
// =============================================================================

pub(crate) struct SeedExpander {
    reader: <Shake256 as ExtendableOutput>::Reader,
}

impl SeedExpander {
    pub(crate) fn new(seed: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(seed);
        h.update(&[DOMAIN_H_XOF]);
        Self {
            reader: h.finalize_xof(),
        }
    }

    fn get_bytes(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }
}

fn hash_g(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha3_512::default();
    for p in parts {
        Digest::update(&mut h, p);
    }
    Digest::update(&mut h, [DOMAIN_G]);
    let res = h.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&res);
    out
}

fn hash_h(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::default();
    Digest::update(&mut h, data);
    Digest::update(&mut h, [DOMAIN_H_XOF]);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn hash_i(data: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha3_512::default();
    Digest::update(&mut h, data);
    Digest::update(&mut h, [DOMAIN_I]);
    let res = h.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&res);
    out
}

fn hash_j(parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::default();
    for p in parts {
        Digest::update(&mut h, p);
    }
    Digest::update(&mut h, [DOMAIN_J]);
    let res = h.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&res);
    out
}

fn sample_vect(xof: &mut SeedExpander, v: &mut [u64; HQC256_VEC_N_SIZE_64]) {
    let mut rand_bytes = vec![0u8; HQC256_N_BYTES];
    xof.get_bytes(&mut rand_bytes);
    load_le_u64(v, &rand_bytes);
    v[HQC256_VEC_N_SIZE_64 - 1] &= RED_MASK;
}

/// Constant-time masked fixed-weight scatter setting `v[pos >> 6] |= 1 << (pos & 63)`
/// conditionally under `write_enable` (`0xFFFF_FFFF` = write, `0` = no-op) across all `901` words
/// without secret-indexed array writes or secret branches.
#[inline]
pub(crate) fn scatter_bit_masked_ct(
    v: &mut [u64; HQC256_VEC_N_SIZE_64],
    pos: u32,
    write_enable: u32,
) -> u64 {
    let target_word = pos >> 6;
    let bit_idx = pos & 0x3F;
    let bit_mask = 1u64 << bit_idx;
    let enable64 = (u64::from(write_enable) << 32) | u64::from(write_enable);
    let mut already_set = 0u64;

    let mut w_idx = 0usize;
    while w_idx < HQC256_VEC_N_SIZE_64 {
        let eq32 = ct_eq_u32(w_idx as u32, target_word);
        let eq64 = ((u64::from(eq32) << 32) | u64::from(eq32)) & enable64;
        let cur = v[w_idx];
        already_set |= ((cur >> bit_idx) & 1) & eq64;
        v[w_idx] = cur | (bit_mask & eq64);
        w_idx += 1;
    }
    already_set
}

#[inline]
pub(crate) fn scatter_bit_ct(v: &mut [u64; HQC256_VEC_N_SIZE_64], pos: u32) -> u64 {
    scatter_bit_masked_ct(v, pos, u32::MAX)
}

/// Pure constant-time modular fixed-weight kernel operating on pre-expanded XOF bytes.
pub(crate) fn sample_fixed_wt_mod_from_bytes_ct(
    rand_bytes: &[u8; 4 * HQC256_WE],
    v: &mut [u64; HQC256_VEC_N_SIZE_64],
) {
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

    // Keep-last constant-time deduplication matching reference `vect_generate_random_support2`.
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

/// Constant-time modular fixed-weight sampler (encrypt path `r2, e, r1`) with masked scatter.
pub(crate) fn sample_fixed_wt_mod_ct(xof: &mut SeedExpander, v: &mut [u64; HQC256_VEC_N_SIZE_64]) {
    let mut rand_bytes = Zeroizing::new([0u8; 4 * HQC256_WE]);
    xof.get_bytes(&mut *rand_bytes);
    sample_fixed_wt_mod_from_bytes_ct(&rand_bytes, v);
}

/// Division-free constant-time Barrett reduction `val mod 57637` (`CT-REQ-05`).
#[inline(always)]
fn barrett_reduce_n_ct(val: u32) -> u32 {
    const N_U32: u32 = HQC256_N as u32;
    let q = ((u64::from(val) * u64::from(BARRETT_RECIP)) >> 32) as u32;
    let r = val.wrapping_sub(q.wrapping_mul(N_U32));
    let lt_mask = ct_lt_u32(r, N_U32);
    r.wrapping_sub(ct_select_u32(lt_mask, 0, N_U32))
}

/// Fixed-iteration, zero-branch secret-vector sampler for `pke_decrypt` (`y` only).
///
/// Executes exactly `2 * HQC256_W = 262` masked XOF draws with zero secret-dependent control flow.
/// Because each draw succeeds with probability `> 0.9974`, failing to collect `131` distinct bits
/// in `262` draws occurs with probability `< 2^(-871)`, yielding bit-identical NIST HQC-256 `y`.
pub(crate) fn sample_fixed_wt_rej_fixed_ct(
    dk_pke: &[u8; HQC256_SEED_BYTES],
    v: &mut [u64; HQC256_VEC_N_SIZE_64],
) {
    const N_U32: u32 = HQC256_N as u32;
    const N_REJ: u32 = ((1u32 << 24) / N_U32) * N_U32;
    const FIXED_ITERS: usize = 2 * HQC256_W;

    let mut xof = SeedExpander::new(dk_pke);
    v.fill(0);
    let mut count: u32 = 0;
    let mut rand_bytes = Zeroizing::new([0u8; 3]);

    let mut iter = 0usize;
    while iter < FIXED_ITERS {
        xof.get_bytes(&mut *rand_bytes);
        let val = u32::from(rand_bytes[0])
            | (u32::from(rand_bytes[1]) << 8)
            | (u32::from(rand_bytes[2]) << 16);
        let in_range_mask = ct_lt_u32(val, N_REJ);
        let need_more_mask = ct_lt_u32(count, HQC256_W as u32);
        let active_mask = in_range_mask & need_more_mask;
        let pos = barrett_reduce_n_ct(val & active_mask);
        let already_set = scatter_bit_masked_ct(v, pos, active_mask);
        let is_new = (active_mask & 1) & (1u32.wrapping_sub(already_set as u32));
        count = count.wrapping_add(is_new);
        iter += 1;
    }
}

/// Masked fixed-weight rejection sampler for keygen secret vectors (`y, x`) preserving exact
/// NIST HQC v5.0.0 XOF stream position between `y` and `x`, with branchless range masking.
fn sample_fixed_wt_rej_ct(xof: &mut SeedExpander, v: &mut [u64; HQC256_VEC_N_SIZE_64]) {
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
        let in_range_mask = ct_lt_u32(val, N_REJ);
        let pos = barrett_reduce_n_ct(val & in_range_mask);
        let already_set = scatter_bit_masked_ct(v, pos, in_range_mask);
        let is_new = (in_range_mask & 1) & (1u32.wrapping_sub(already_set as u32));
        count += is_new as usize;
    }
}

// =============================================================================
// HQC-256 PKE and FO-KEM Public API
// =============================================================================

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

impl<T: Zeroize, const N: usize> core::ops::Deref for ZeroizingBox<T, N> {
    type Target = [T; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Zeroize, const N: usize> core::ops::DerefMut for ZeroizingBox<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

fn pke_keygen(
    seed_pke: &[u8; HQC256_SEED_BYTES],
) -> (
    Box<[u8; HQC256_PK_BYTES]>,
    Zeroizing<[u8; HQC256_SEED_BYTES]>,
) {
    let i_res = hash_i(seed_pke);
    let mut dk_pke = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
    dk_pke.copy_from_slice(&i_res[..HQC256_SEED_BYTES]);
    let seed_pke_ek = &i_res[HQC256_SEED_BYTES..2 * HQC256_SEED_BYTES];

    let mut ctx_dk = SeedExpander::new(&*dk_pke);
    let mut y = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    let mut x = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    sample_fixed_wt_rej_ct(&mut ctx_dk, &mut y);
    sample_fixed_wt_rej_ct(&mut ctx_dk, &mut x);

    let mut ctx_ek = SeedExpander::new(seed_pke_ek);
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

fn pke_encrypt(
    ek_pke: &[u8; HQC256_PK_BYTES],
    m: &[u8; HQC256_K],
    theta: &[u8; HQC256_SEED_BYTES],
) -> Box<[u8; HQC256_N_BYTES + HQC256_N1N2_BYTES]> {
    let seed_pke_ek = &ek_pke[..HQC256_SEED_BYTES];
    let mut ctx_ek = SeedExpander::new(seed_pke_ek);
    let mut h = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    sample_vect(&mut ctx_ek, &mut h);

    let mut s = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    load_le_u64(&mut *s, &ek_pke[HQC256_SEED_BYTES..]);

    let mut ctx_th = SeedExpander::new(theta);
    let mut r2 = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    let mut e = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    let mut r1 = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    sample_fixed_wt_mod_ct(&mut ctx_th, &mut r2);
    sample_fixed_wt_mod_ct(&mut ctx_th, &mut e);
    sample_fixed_wt_mod_ct(&mut ctx_th, &mut r1);

    // u = r1 + h * r2
    let mut tmp = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    poly_mul_mod_ct(&mut tmp, &r2, &h);
    let mut u = Box::new([0u64; HQC256_VEC_N_SIZE_64]);
    let mut i = 0usize;
    while i < HQC256_VEC_N_SIZE_64 {
        u[i] = r1[i] ^ tmp[i];
        i += 1;
    }

    // cm = encode(m) (RS then RM)
    let mut rs_cdw = Zeroizing::new([0u8; HQC256_N1]);
    reed_solomon_encode(&mut rs_cdw, m);
    let mut cm = ZeroizingBox::<u64, HQC256_VEC_N1N2_SIZE_64>::new(0);
    reed_muller_encode(&mut cm, &rs_cdw);

    // v_full = cm + s * r2 + e (truncated to n1n2 bits = 900 u64 words)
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

fn pke_decrypt(
    dk_pke: &[u8; HQC256_SEED_BYTES],
    c_pke: &[u8; HQC256_N_BYTES + HQC256_N1N2_BYTES],
) -> Zeroizing<[u8; HQC256_K]> {
    let mut y = ZeroizingBox::<u64, HQC256_VEC_N_SIZE_64>::new(0);
    sample_fixed_wt_rej_fixed_ct(dk_pke, &mut y);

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
    reed_muller_decode(&mut rm_out, &cm);

    let mut m = Zeroizing::new([0u8; HQC256_K]);
    reed_solomon_decode(&mut m, &mut rm_out);
    m
}

fn expand_volatile_secret(seed: &BackupKemSeed) -> VolatileHqc256Secret {
    let mut ctx_kem = SeedExpander::new(seed.as_bytes());
    let mut seed_pke = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
    let mut sigma = Zeroizing::new([0u8; HQC256_K]);
    ctx_kem.get_bytes(&mut *seed_pke);
    ctx_kem.get_bytes(&mut *sigma);

    let (ek, dk_pke) = pke_keygen(&seed_pke);
    VolatileHqc256Secret {
        ek,
        dk_pke: *dk_pke,
        sigma: *sigma,
    }
}

/// Deterministically derive the `7,237 B` `HQC-256` public key from a 32-byte [`BackupKemSeed`],
/// zeroizing all volatile secret material immediately (`SPEC-Sec.5.3`, `API-02`).
#[must_use]
pub fn derive_public_key(seed: &BackupKemSeed) -> Box<[u8; HQC256_PK_BYTES]> {
    let secret = expand_volatile_secret(seed);
    let pk = secret.ek.clone();
    drop(secret);
    pk
}

/// Validate a `7,237 B` `HQC-256` encapsulation key (exact length and canonical unused high bits == 0).
pub fn validate_public_key(pk_bytes: &[u8]) -> Result<Box<[u8; HQC256_PK_BYTES]>, DualBraidError> {
    if pk_bytes.len() != HQC256_PK_BYTES {
        return Err(DualBraidError::InvalidInput);
    }
    // Unused bits 5..7 of the final byte (`57637 mod 8 = 5`) MUST be zero.
    if (pk_bytes[HQC256_PK_BYTES - 1] & 0xE0) != 0 {
        return Err(DualBraidError::InvalidInput);
    }
    let mut pk = Box::new([0u8; HQC256_PK_BYTES]);
    pk.copy_from_slice(pk_bytes);
    Ok(pk)
}

/// Encapsulated `HQC-256` ciphertext and zeroizing 32-byte shared secret.
pub type Hqc256Encapsulation = (Box<[u8; HQC256_CT_BYTES]>, Zeroizing<[u8; 32]>);

/// Encapsulate to a validated `7,237 B` `HQC-256` public key using fresh OS CSPRNG `(m, salt)`
/// (`API-06`), returning `(ciphertext, shared_secret)`.
pub fn encapsulate(pk_bytes: &[u8]) -> Result<Hqc256Encapsulation, DualBraidError> {
    let mut m = Zeroizing::new([0u8; HQC256_K]);
    let mut salt = Zeroizing::new([0u8; HQC256_SALT_BYTES]);
    fill_os_random(&mut *m)?;
    fill_os_random(&mut *salt)?;
    encapsulate_internal(pk_bytes, &m, &salt)
}

/// Deterministic `HQC-256` encapsulation restricted strictly to crate unit tests (`API-06`).
#[cfg(test)]
pub(crate) fn encapsulate_deterministic(
    pk_bytes: &[u8],
    m: &[u8; HQC256_K],
    salt: &[u8; HQC256_SALT_BYTES],
) -> Result<Hqc256Encapsulation, DualBraidError> {
    encapsulate_internal(pk_bytes, m, salt)
}

fn encapsulate_internal(
    pk_bytes: &[u8],
    m: &[u8; HQC256_K],
    salt: &[u8; HQC256_SALT_BYTES],
) -> Result<Hqc256Encapsulation, DualBraidError> {
    let ek = validate_public_key(pk_bytes)?;
    let tmp_h = hash_h(&*ek);
    let tmp_g = hash_g(&[&tmp_h, m, salt]);

    let mut kk = Zeroizing::new([0u8; 32]);
    kk.copy_from_slice(&tmp_g[..32]);
    let mut theta = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
    theta.copy_from_slice(&tmp_g[32..64]);

    let c_pke = pke_encrypt(&ek, m, &theta);

    let mut ct = Box::new([0u8; HQC256_CT_BYTES]);
    ct[..HQC256_N_BYTES + HQC256_N1N2_BYTES].copy_from_slice(&*c_pke);
    ct[HQC256_N_BYTES + HQC256_N1N2_BYTES..].copy_from_slice(salt);
    Ok((ct, kk))
}

/// Re-expand volatile `HQC-256` secret material from [`BackupKemSeed`], execute full `14,421`-byte
/// constant-time FO decapsulation with implicit rejection, and zeroize all secrets immediately
/// (`SPEC-Sec.5.3`, `CT-REQ-04`).
pub fn decapsulate(
    seed: &BackupKemSeed,
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DualBraidError> {
    if ct_bytes.len() != HQC256_CT_BYTES {
        return Err(DualBraidError::InvalidInput);
    }
    let secret = expand_volatile_secret(seed);

    let c_pke_len = HQC256_N_BYTES + HQC256_N1N2_BYTES;
    let mut c_pke = Box::new([0u8; HQC256_N_BYTES + HQC256_N1N2_BYTES]);
    c_pke.copy_from_slice(&ct_bytes[..c_pke_len]);
    let salt = &ct_bytes[c_pke_len..HQC256_CT_BYTES];

    let m_prime = pke_decrypt(&secret.dk_pke, &c_pke);
    let tmp_h = hash_h(&*secret.ek);
    let tmp_g = hash_g(&[&tmp_h, &*m_prime, salt]);

    let mut kk_prime = Zeroizing::new([0u8; 32]);
    kk_prime.copy_from_slice(&tmp_g[..32]);
    let mut theta_prime = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
    theta_prime.copy_from_slice(&tmp_g[32..64]);

    let c_pke_prime = pke_encrypt(&secret.ek, &m_prime, &theta_prime);
    let mut ct_reenc = Zeroizing::new(vec![0u8; HQC256_CT_BYTES]);
    ct_reenc[..c_pke_len].copy_from_slice(&*c_pke_prime);
    ct_reenc[c_pke_len..].copy_from_slice(salt);

    let k_rej = hash_j(&[&tmp_h, &secret.sigma, ct_bytes]);
    let ss = fo_verify_and_select_ct(ct_bytes, &ct_reenc[..], &kk_prime, &k_rej);
    drop(secret);
    Ok(Zeroizing::new(ss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hqc256_rs_decode_corrects_up_to_29_byte_errors_without_panic() {
        let mut msg = [0u8; HQC256_K];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(37)).wrapping_add(11);
        }
        let mut encoded = [0u8; HQC256_N1];
        reed_solomon_encode(&mut encoded, &msg);

        // Verify exact recovery for 0, 1, 15, and 29 (`HQC256_DELTA`) corrupted symbols.
        for err_count in [0usize, 1, 15, HQC256_DELTA] {
            let mut cw = encoded;
            for e in 0..err_count {
                let pos = (e * 3 + 1) % HQC256_N1;
                cw[pos] ^= (e as u8).wrapping_mul(17).wrapping_add(1);
            }
            let mut decoded = [0u8; HQC256_K];
            reed_solomon_decode(&mut decoded, &mut cw);
            assert_eq!(
                decoded, msg,
                "RS(90, 32) failed to correct {err_count} byte errors"
            );
        }

        // Verify uncorrectable 30-symbol corruption executes cleanly with zero panic.
        let mut over = encoded;
        for e in 0..(HQC256_DELTA + 1) {
            over[e * 3] ^= 0xA5;
        }
        let mut decoded_over = [0u8; HQC256_K];
        reed_solomon_decode(&mut decoded_over, &mut over);
    }
}
