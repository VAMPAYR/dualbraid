//! Shared `core::hint::black_box`-fenced constant-time arithmetic primitives (`SPEC-Sec.8.2`, `API-08`).
//!
//! Every mask helper in this module applies explicit `core::hint::black_box` barriers so
//! LLVM `23.1.1` at `-C opt-level=3` cannot lower arithmetic masks into scalar `select i1`,
//! vector `select <N x i1>`, `@llvm.smax`/`@llvm.umax`, `cmov`, or conditional jump instructions.

use core::hint::black_box;

/// Constant-time absolute value of `i16` returning `u16` without branches, `cmov`, or panics.
#[inline(always)]
pub fn ct_abs_i16(x: i16) -> u16 {
    let sign = black_box(x >> 15);
    (x ^ sign).wrapping_sub(sign) as u16
}

/// Constant-time strict unsigned greater-than mask: returns `0xFFFF` iff `a > b`, else `0x0000`.
#[inline(always)]
pub fn ct_gt_u16(a: u16, b: u16) -> u16 {
    let borrow = u32::from(b).wrapping_sub(u32::from(a)) >> 31;
    black_box(borrow).wrapping_neg() as u16
}

/// Constant-time strict unsigned less-than mask: returns `0xFFFF` iff `a < b`, else `0x0000`.
#[inline(always)]
pub fn ct_lt_u16(a: u16, b: u16) -> u16 {
    let borrow = u32::from(a).wrapping_sub(u32::from(b)) >> 31;
    black_box(borrow).wrapping_neg() as u16
}

/// Constant-time strict unsigned less-than mask for `u32`: returns `0xFFFF_FFFF` iff `a < b`, else `0`.
#[inline(always)]
pub fn ct_lt_u32(a: u32, b: u32) -> u32 {
    let borrow = (u64::from(a).wrapping_sub(u64::from(b)) >> 63) as u32;
    black_box(borrow).wrapping_neg()
}

/// Constant-time non-zero mask for `u16`: returns `0xFFFF` iff `x != 0`, else `0x0000`.
#[inline(always)]
pub fn ct_is_nonzero_u16(x: u16) -> u16 {
    let v = u32::from(black_box(x));
    let nz = (v | v.wrapping_neg()) >> 31;
    black_box(nz).wrapping_neg() as u16
}

/// Constant-time zero mask for `u16`: returns `0xFFFF` iff `x == 0`, else `0x0000`.
#[inline(always)]
pub fn ct_is_zero_u16(x: u16) -> u16 {
    !ct_is_nonzero_u16(x)
}

/// Constant-time equality mask for `u8`: returns `0xFF` iff `a == b`, else `0x00`.
#[inline(always)]
pub fn ct_eq_u8(a: u8, b: u8) -> u8 {
    let d = u32::from(black_box(a ^ b));
    let nz = (d | d.wrapping_neg()) >> 31;
    let eq = 1u32.wrapping_sub(nz);
    black_box(eq).wrapping_neg() as u8
}

/// Constant-time equality mask for `u16`: returns `0xFFFF` iff `a == b`, else `0x0000`.
#[inline(always)]
pub fn ct_eq_u16(a: u16, b: u16) -> u16 {
    ct_is_zero_u16(a ^ b)
}

/// Constant-time equality mask for `u32`: returns `0xFFFF_FFFF` iff `a == b`, else `0`.
#[inline(always)]
pub fn ct_eq_u32(a: u32, b: u32) -> u32 {
    let d = u64::from(black_box(a ^ b));
    let nz = ((d | d.wrapping_neg()) >> 63) as u32;
    let eq = 1u32.wrapping_sub(nz);
    black_box(eq).wrapping_neg()
}

/// Constant-time non-zero collapse for `u32`: returns `0xFF` iff `diff != 0`, else `0x00`.
#[inline(always)]
pub fn ct_nonzero_u32_to_u8_mask(diff: u32) -> u8 {
    let opaque = black_box(diff);
    let nz = (opaque | opaque.wrapping_neg()) >> 31;
    black_box(nz).wrapping_neg() as u8
}

/// Constant-time 8-bit conditional select using an opaque all-zeros or all-ones mask.
#[inline(always)]
pub fn ct_select_u8(mask: u8, when_true: u8, when_false: u8) -> u8 {
    let m = black_box(mask);
    (when_true & m) | (when_false & !m)
}

/// Constant-time 16-bit conditional select using an opaque all-zeros or all-ones mask.
#[inline(always)]
pub fn ct_select_u16(mask: u16, when_true: u16, when_false: u16) -> u16 {
    let m = black_box(mask);
    (when_true & m) | (when_false & !m)
}

/// Constant-time 32-bit conditional select using an opaque all-zeros or all-ones mask.
#[inline(always)]
pub fn ct_select_u32(mask: u32, when_true: u32, when_false: u32) -> u32 {
    let m = black_box(mask);
    (when_true & m) | (when_false & !m)
}

/// Constant-time 64-bit conditional select using an opaque all-zeros or all-ones mask.
#[inline(always)]
pub fn ct_select_u64(mask: u64, when_true: u64, when_false: u64) -> u64 {
    let m = black_box(mask);
    (when_true & m) | (when_false & !m)
}

/// Constant-time 32-byte key selection: selects `when_mask_ff` if `mask == 0xFF`, else `when_mask_00`.
#[inline(always)]
pub fn ct_select_bytes_32(mask: u8, when_mask_ff: &[u8; 32], when_mask_00: &[u8; 32]) -> [u8; 32] {
    let m = black_box(mask);
    let nm = !m;
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        out[i] = (when_mask_ff[i] & m) | (when_mask_00[i] & nm);
        i += 1;
    }
    out
}

/// Constant-time equality predicate over two 32-byte arrays: returns `1` iff equal, else `0`.
///
/// Unrolls four fixed-offset `u64` comparisons with `core::hint::black_box` barriers so x86_64
/// emits zero conditional branches, zero `cmov`, and zero indexed memory loads (`API-08`).
#[inline(always)]
pub fn ct_eq_bytes_32(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    let a0 = u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
    let b0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let a1 = u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]]);
    let b1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let a2 = u64::from_le_bytes([a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23]]);
    let b2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
    let a3 = u64::from_le_bytes([a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]]);
    let b3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);

    let diff = black_box(a0 ^ b0) | black_box(a1 ^ b1) | black_box(a2 ^ b2) | black_box(a3 ^ b3);
    let opaque = black_box(diff);
    let nz = (opaque | opaque.wrapping_neg()) >> 63;
    (1u64.wrapping_sub(nz)) as u8
}

/// Constant-time full-length ciphertext verification and 32-byte implicit-rejection selection.
///
/// Compares every byte of `ct_received` and `ct_reenc` with zero early exit (`CT-REQ-04`, `API-08`),
/// returning `k_prime` iff lengths and every byte match, and `k_reject` otherwise.
#[inline(always)]
pub fn fo_verify_and_select_ct(
    ct_received: &[u8],
    ct_reenc: &[u8],
    k_prime: &[u8; 32],
    k_reject: &[u8; 32],
) -> [u8; 32] {
    if ct_received.len() != ct_reenc.len() {
        return *k_reject;
    }
    let mut diff = 0u32;
    let mut i = 0usize;
    let len = ct_received.len();
    while i < len {
        let a = black_box(ct_received[i]);
        let b = black_box(ct_reenc[i]);
        diff |= u32::from(a ^ b);
        i += 1;
    }
    let reject_mask = ct_nonzero_u32_to_u8_mask(diff);
    ct_select_bytes_32(reject_mask, k_reject, k_prime)
}

/// Constant-time check verifying a 32-byte little-endian Curve25519 encoding is strictly less than
/// `p = 2^255 - 19` (`SPEC-Sec.7.2`). Returns `1` if canonical (`< p` and bit 255 == 0), else `0`.
#[inline(always)]
pub fn x25519_canonical_lt_p_ct(bytes: &[u8; 32]) -> u8 {
    const P0: u128 = 0xFFFF_FFFF_FFFF_FFED;
    const P1: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    const P2: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    const P3: u128 = 0x7FFF_FFFF_FFFF_FFFF;

    let l0 = u128::from(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]));
    let l1 = u128::from(u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]));
    let l2 = u128::from(u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]));
    let l3 = u128::from(u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]));

    let d0 = black_box(l0).wrapping_sub(P0);
    let b0 = black_box((d0 >> 64) & 1);
    let d1 = black_box(l1).wrapping_sub(P1).wrapping_sub(b0);
    let b1 = black_box((d1 >> 64) & 1);
    let d2 = black_box(l2).wrapping_sub(P2).wrapping_sub(b1);
    let b2 = black_box((d2 >> 64) & 1);
    let d3 = black_box(l3).wrapping_sub(P3).wrapping_sub(b2);
    let b3 = black_box((d3 >> 64) & 1);
    b3 as u8
}
