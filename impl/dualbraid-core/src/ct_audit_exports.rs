//! `#[unsafe(no_mangle)] pub extern "C" fn` constant-time audit exports and negative controls
//! gated strictly behind `#[cfg(feature = "ct-audit-exports")]` (`SPEC-Sec.8.3`).
//!
//! Contains zero unsafe code blocks; `#[allow(unsafe_code)]` is scoped strictly to the
//! Rust 2024 `#[unsafe(no_mangle)]` linker symbol attribute for dual-profile LLVM IR and
//! Intel x86_64 assembly inspection (`tests/ct_scanner.py`).

use core::hint::black_box;

use crate::ct_primitives::{
    ct_eq_bytes_32, ct_nonzero_u32_to_u8_mask, ct_select_bytes_32, x25519_canonical_lt_p_ct,
};
use crate::efrodo1344::{decode_message as efrodo_decode_message_ct, efrodo_sample_one_ct};
use crate::gf16::{gf16_inv_ct, gf16_mul_ct};
use crate::hqc256::{
    RmCodewordHqc256, RmTransform128, gf256_inv_ct, gf256_mul_ct, hqc_find_peaks_ct,
    hqc_rm_decode_ct, poly_mul_mod_ct, reed_solomon_decode, sample_fixed_wt_mod_from_bytes_ct,
    sample_fixed_wt_rej_fixed_ct, scatter_bit_ct,
};

// =============================================================================
// Hardened Production Constant-Time Kernel Exports (11 Symbols)
// =============================================================================

/// Exported hardened `GF(2^16)` multiplication modulo `0x1100B` (`CT-REQ-06`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_gf16_mul_ct(a: u16, b: u16) -> u16 {
    gf16_mul_ct(a, b)
}

/// Exported hardened `GF(2^16)` Fermat inversion modulo `0x1100B` (`CT-REQ-06`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_gf16_inv_ct(a: u16) -> u16 {
    gf16_inv_ct(a)
}

/// Exported hardened single-pass `HQC-256` `RM(1,7)` peak search (`CT-REQ-03`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_find_peaks_ct(transform: &RmTransform128) -> u8 {
    hqc_find_peaks_ct(transform)
}

/// Exported hardened `HQC-256` `RM(1,7)x5` Reed-Muller decoder (`CT-REQ-03`, `TM-007`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_rm_decode_ct(cw: &RmCodewordHqc256) -> u8 {
    hqc_rm_decode_ct(cw)
}

/// Exported hardened table-free `HQC-256` `RS(90, 32)` Reed-Solomon decoder (`CT-REQ-01`, `CT-REQ-02`, `CT-REQ-06`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_rs_decode_ct(out_msg: &mut [u8; 32], cw: &[u8; 90]) {
    let mut local_cw = *cw;
    reed_solomon_decode(out_msg, &mut local_cw);
}

/// Exported hardened table-free `GF(2^8)` multiplication modulo `0x11D` (`CT-REQ-06`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_gf256_mul_ct(a: u16, b: u16) -> u16 {
    gf256_mul_ct(a, b)
}

/// Exported hardened table-free `GF(2^8)` Fermat inversion modulo `0x11D` (`CT-REQ-06`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_gf256_inv_ct(a: u16) -> u16 {
    gf256_inv_ct(a)
}

/// Exported hardened `eFrodoKEM-1344` 7-entry CDT noise sampler (`CT-REQ-01`, `CT-REQ-02`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_efrodo_sample_ct(raw: u16) -> u16 {
    efrodo_sample_one_ct(raw)
}

/// Exported hardened full 1,568-byte FO ciphertext comparison and 32-byte key selection (`CT-REQ-04`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_fo_verify_select_32_ct(
    ct_received: &[u8; 1568],
    ct_reenc: &[u8; 1568],
    k_prime: &[u8; 32],
    k_reject: &[u8; 32],
    out: &mut [u8; 32],
) {
    let mut diff: u32 = 0;
    let mut i = 0usize;
    while i < 1568 {
        let a = black_box(ct_received[i]);
        let b = black_box(ct_reenc[i]);
        diff |= u32::from(a ^ b);
        i += 1;
    }
    let reject_mask = ct_nonzero_u32_to_u8_mask(diff);
    *out = ct_select_bytes_32(reject_mask, k_reject, k_prime);
}

/// Exported hardened constant-time 32-byte equality predicate (`API-08`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    ct_eq_bytes_32(a, b)
}

/// Exported hardened constant-time Curve25519 canonical `< 2^255 - 19` check (`SPEC-Sec.7.2`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_x25519_canonical_lt_p_ct(bytes: &[u8; 32]) -> u8 {
    x25519_canonical_lt_p_ct(bytes)
}

/// Exported hardened masked fixed-weight bit scatter across all `901` HQC-256 words.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_scatter_bit_ct(v: &mut [u64; 901], pos: u32) -> u64 {
    scatter_bit_ct(v, pos)
}

/// Exported hardened fixed-iteration zero-branch HQC-256 decrypt secret-vector sampler (`y`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_sample_rej_fixed_ct(dk_pke: &[u8; 32], out: &mut [u64; 901]) {
    sample_fixed_wt_rej_fixed_ct(dk_pke, out);
}

/// Exported hardened HQC-256 modular fixed-weight encrypt sampler kernel (`r1, r2, e`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_sample_mod_ct(rand_bytes: &[u8; 596], out: &mut [u64; 901]) {
    sample_fixed_wt_mod_from_bytes_ct(rand_bytes, out);
}

/// Exported hardened HQC-256 Karatsuba polynomial multiplication modulo `X^57637 - 1`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_poly_mul_mod_ct(
    out: &mut [u64; 901],
    v1: &[u64; 901],
    v2: &[u64; 901],
) {
    poly_mul_mod_ct(out, v1, v2);
}

/// Exported hardened eFrodoKEM-1344 noisy-matrix message decoder (`8 x 8` to 32 B).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_efrodo_decode_ct(input: &[u16; 64], out: &mut [u8; 32]) {
    efrodo_decode_message_ct(input, out);
}

/// Exported hardened full 14,421-byte HQC-256 FO ciphertext comparison and 32-byte key selection.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dualbraid_hqc_fo_verify_select_32_ct(
    ct_received: &[u8; 14_421],
    ct_reenc: &[u8; 14_421],
    k_prime: &[u8; 32],
    k_reject: &[u8; 32],
    out: &mut [u8; 32],
) {
    let mut diff: u32 = 0;
    let mut i = 0usize;
    while i < 14_421 {
        let a = black_box(ct_received[i]);
        let b = black_box(ct_reenc[i]);
        diff |= u32::from(a ^ b);
        i += 1;
    }
    let reject_mask = ct_nonzero_u32_to_u8_mask(diff);
    *out = ct_select_bytes_32(reject_mask, k_reject, k_prime);
}

// =============================================================================
// Explicit Negative Controls Proving SPEC-Sec.8.3 Scanner Non-Vacuity (6 Symbols)
// =============================================================================

/// Negative control 1: unshielded `ePrint 2026/693` Listing 1 peak search demonstrating
/// compiler-reintroduced `select i1` / `@llvm.smax` / secret x86_64 `jcc`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn neg_ctrl_rm_naive_leaky(transform: &RmTransform128) -> u8 {
    let mut peak_abs: i32 = 0;
    let mut message: u32 = 0;
    let mut peak_chunk = [0i16; 16];

    let mut chunk_idx: u32 = 0;
    while chunk_idx < 8 {
        let base = (chunk_idx as usize) * 16;
        let mut chunk_improved: i32 = 0;
        let mut lane: u32 = 0;
        while lane < 16 {
            let val = transform.coeffs[base + (lane as usize)];
            let sign = val >> 15;
            let abs_val = i32::from((val ^ sign).wrapping_sub(sign) as u16);
            let gt_mask: i32 = -((abs_val > peak_abs) as i32);
            peak_abs = (abs_val & gt_mask) | (peak_abs & !gt_mask);
            let pos = (chunk_idx << 4) | lane;
            message = (pos & (gt_mask as u32)) | (message & !(gt_mask as u32));
            chunk_improved |= gt_mask;
            lane += 1;
        }
        let mut k = 0usize;
        while k < 16 {
            let src_val = transform.coeffs[base + k] as u16;
            let cur_val = peak_chunk[k] as u16;
            let cmask = chunk_improved as u16;
            peak_chunk[k] = ((src_val & cmask) | (cur_val & !cmask)) as i16;
            k += 1;
        }
        chunk_idx += 1;
    }

    let mut result: u16 = 0;
    let mut i: u32 = 0;
    while i < 16 {
        let message_mask: i32 = (-((i == (message & 15)) as i32)) >> 31;
        result |= (message_mask as u16) & (peak_chunk[i as usize] as u16);
        i += 1;
    }
    message |= u32::from((0x8000u16 & !result) >> 8);
    message as u8
}

/// Negative control 2: runtime integer division (`KyberSlash` class, `CT-REQ-05`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn neg_ctrl_div(x: u16, d: u8, q: u32) -> u16 {
    let shift = u32::from(d & 0x0F);
    let denom = black_box(q) | 1;
    let scaled = (u32::from(black_box(x)) << shift).wrapping_add(denom >> 1);
    let quotient = scaled / denom;
    let mask = (1u32 << shift).wrapping_sub(1);
    (quotient & mask) as u16
}

/// Negative control 3: secret/variable-stride loop back-edge (`SPEC-Sec.8.3` Rule 3 `phi` check).
///
/// Even though the loop header compares against a constant bound `128`, the induction variable
/// increments by a non-constant stride (`step | 1`), so Rule 3 MUST classify `br i1` as
/// `secret_or_data_br_i1`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn neg_ctrl_var_step_phi_loop(buf: &[u8; 128], secret_step: usize) -> u8 {
    let step = (black_box(secret_step) & 7) | 1;
    let mut i = 0usize;
    let mut acc = 0u8;
    while i < 128 {
        acc ^= black_box(buf[i]);
        i = i.wrapping_add(step);
    }
    acc
}

/// Negative control 4: unscaled `[base + reg]` 256-byte lookup table load (`SPEC-Sec.8.3` Rule 2).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn neg_ctrl_unscaled_table_load(table: &[u8; 256], secret_idx: u8) -> u8 {
    let idx = usize::from(black_box(secret_idx));
    black_box(table[idx])
}

/// Negative control 5: autovectorized conditional blend (`SPEC-Sec.8.3` Rule 1 `select <N x i1>`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn neg_ctrl_vector_select(
    a: &[u16; 16],
    b: &[u16; 16],
    threshold: &[u16; 16],
    out: &mut [u16; 16],
) {
    let mut i = 0usize;
    while i < 16 {
        out[i] = if a[i] > threshold[i] { a[i] } else { b[i] };
        i += 1;
    }
}

/// Static 256-entry `u16` table guaranteeing `.rdata` materialization (`lea [rip + ...]`) and
/// scaled `[base + 2*idx]` indexed loads in [`neg_ctrl_scaled_u16_lut`].
static NEG_CTRL_U16_LUT: [u16; 256] = {
    let mut tbl = [0u16; 256];
    let mut state: u32 = 0x9E37_79B9;
    let mut i = 0usize;
    while i < 256 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        tbl[i] = (state & 0xFFFF) as u16;
        i += 1;
    }
    tbl
};

/// Negative control 6: static `u16` lookup table triggering both `lea [rip + ...]` non-const-pool
/// address materialization and Intel-syntax scaled `[base + 2*reg]` memory loads (`SPEC-Sec.8.3` Rule 2).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn neg_ctrl_scaled_u16_lut(secret_idx: u8) -> u16 {
    let idx = usize::from(black_box(secret_idx));
    black_box(NEG_CTRL_U16_LUT[idx])
}
