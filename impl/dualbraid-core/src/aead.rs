//! `XChaCha20-Poly1305` + 256-bit `CMT-4` `CTX` committing AEAD (`SPEC-Sec.6.2`, `API-01`, `API-04`).
//!
//! Uses detached `chacha20` + `poly1305` execution so the receiver verifies the full 32-byte
//! `CTX` commitment tag in constant time (`subtle::ConstantTimeEq`) strictly before decrypting
//! a single byte of payload ciphertext or encrypted PQ header slot (`API-04`).

extern crate alloc;

use alloc::vec::Vec;

use chacha20::{
    XChaCha20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};
use poly1305::{
    Poly1305,
    universal_hash::{KeyInit, UniversalHash},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::DualBraidError;
use crate::kdf::derive_ctx_tag;
use crate::types::{CTX_TAG_BYTES, HeaderKey, MessageKey, OUTER_META_BYTES, ValidatedSuiteId};

/// ChaCha20 block length in bytes (`RFC 8439`).
const CHACHA_BLOCK_BYTES: usize = 64;

/// Maximum plaintext/ciphertext blocks permitted before 32-bit IETF ChaCha20 counter overflow.
const MAX_CHACHA_BLOCKS: usize = u32::MAX as usize;

/// Apply `XChaCha20(HK, header_nonce)` stream XOR to encrypt or decrypt a `B`-byte PQ header slot.
pub fn apply_header_slot_cipher(hk: &HeaderKey, header_nonce: &[u8; 24], slot_buf: &mut [u8]) {
    let mut cipher = XChaCha20::new(hk.as_bytes().into(), header_nonce.into());
    cipher.apply_keystream(slot_buf);
}

/// Apply `XChaCha20(HPK, header_nonce ^ 0xA5)` stream XOR to encrypt or decrypt the `44 B`
/// sensitive Layer 1 outer metadata block (`epoch_chain_id || msg_num || prev_chain_len || dh_pk`).
pub fn apply_outer_meta_cipher(
    hpk: &HeaderKey,
    header_nonce: &[u8; 24],
    meta_buf: &mut [u8; OUTER_META_BYTES],
) {
    let mut meta_nonce = *header_nonce;
    for b in &mut meta_nonce {
        *b ^= 0xA5;
    }
    let mut cipher = XChaCha20::new(hpk.as_bytes().into(), (&meta_nonce).into());
    cipher.apply_keystream(meta_buf);
}

/// Compute the RFC 8439 / `draft-irtf-cfrg-xchacha` Poly1305 one-time authenticator tag
/// over `(ad, ciphertext)` using block 0 of `XChaCha20(mk, payload_nonce)` as the 32-byte OTK,
/// returning both the 16-byte tag and the stream cipher without seeking to block counter 1.
fn init_xchacha_and_compute_poly1305(
    mk_bytes: &[u8; 32],
    payload_nonce: &[u8; 24],
    ad: &[u8],
    ciphertext: &[u8],
) -> Result<(XChaCha20, [u8; 16]), DualBraidError> {
    if ciphertext.len() / CHACHA_BLOCK_BYTES >= MAX_CHACHA_BLOCKS || ad.len() > u32::MAX as usize {
        return Err(DualBraidError::InvalidInput);
    }

    let mut cipher = XChaCha20::new(mk_bytes.into(), payload_nonce.into());

    // Derive 32-byte Poly1305 one-time key from ChaCha20 block 0.
    let mut otk = poly1305::Key::default();
    cipher.apply_keystream(&mut otk);
    let mut mac = Poly1305::new(&otk);
    otk.zeroize();

    // Authenticate AD || pad16 || CT || pad16 || le64(len(AD)) || le64(len(CT)) per RFC 8439.
    mac.update_padded(ad);
    mac.update_padded(ciphertext);

    let ad_len = u64::try_from(ad.len()).map_err(|_| DualBraidError::InvalidInput)?;
    let ct_len = u64::try_from(ciphertext.len()).map_err(|_| DualBraidError::InvalidInput)?;
    let mut len_block = poly1305::Block::default();
    len_block[..8].copy_from_slice(&ad_len.to_le_bytes());
    len_block[8..].copy_from_slice(&ct_len.to_le_bytes());
    mac.update(&[len_block]);

    let tag_block = mac.finalize();
    let mut poly_tag = [0u8; 16];
    poly_tag.copy_from_slice(tag_block.as_slice());
    Ok((cipher, poly_tag))
}

/// Seal `plaintext` under single-use `MessageKey` (consumed by move `self`, `API-01`), returning
/// `(encrypted_payload, ctx_tag)` (`SPEC-Sec.6.2`).
///
/// The raw 16-byte `Poly1305` tag is zeroized immediately after computing the 32-byte `CTX` tag.
pub fn seal_ctx(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    mk: MessageKey,
    payload_nonce: &[u8; 24],
    ad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; CTX_TAG_BYTES]), DualBraidError> {
    if plaintext.len() / CHACHA_BLOCK_BYTES >= MAX_CHACHA_BLOCKS || ad.len() > u32::MAX as usize {
        return Err(DualBraidError::InvalidInput);
    }

    let mut cipher = XChaCha20::new(mk.as_bytes().into(), payload_nonce.into());

    // Derive 32-byte Poly1305 one-time key from ChaCha20 block 0.
    let mut otk = poly1305::Key::default();
    cipher.apply_keystream(&mut otk);
    let mut mac = Poly1305::new(&otk);
    otk.zeroize();

    // Advance ChaCha20 counter to block 1 and encrypt plaintext.
    cipher.seek(CHACHA_BLOCK_BYTES as u64);
    let mut ciphertext = plaintext.to_vec();
    cipher.apply_keystream(&mut ciphertext);

    // Compute inner Poly1305 tag over (AD, ciphertext).
    mac.update_padded(ad);
    mac.update_padded(&ciphertext);
    let ad_len = u64::try_from(ad.len()).map_err(|_| DualBraidError::InvalidInput)?;
    let ct_len = u64::try_from(ciphertext.len()).map_err(|_| DualBraidError::InvalidInput)?;
    let mut len_block = poly1305::Block::default();
    len_block[..8].copy_from_slice(&ad_len.to_le_bytes());
    len_block[8..].copy_from_slice(&ct_len.to_le_bytes());
    mac.update(&[len_block]);

    let tag_block = mac.finalize();
    let mut poly_tag = [0u8; 16];
    poly_tag.copy_from_slice(tag_block.as_slice());

    // Compute full 256-bit CMT-4 CTX commitment tag and zeroize poly_tag immediately.
    let ctx_tag = derive_ctx_tag(suite_id, sid, mk.as_bytes(), payload_nonce, ad, &poly_tag);
    poly_tag.zeroize();
    // `mk` drops and zeroizes here by ownership move (`API-01`).
    drop(mk);

    Ok((ciphertext, ctx_tag))
}

/// Authenticate-before-decrypt under single-use `MessageKey` (consumed by move `self`, `API-01`, `API-04`).
///
/// Recomputes the detached `Poly1305` tag and 256-bit `CTX` commitment tag and compares all 32
/// bytes via `subtle::ConstantTimeEq` strictly before decrypting any plaintext byte.
pub fn open_ctx(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    mk: MessageKey,
    payload_nonce: &[u8; 24],
    ad: &[u8],
    ciphertext: &[u8],
    expected_ctx_tag: &[u8; CTX_TAG_BYTES],
) -> Result<Vec<u8>, DualBraidError> {
    let (mut cipher, mut poly_tag) =
        init_xchacha_and_compute_poly1305(mk.as_bytes(), payload_nonce, ad, ciphertext)?;
    let mut computed_ctx =
        derive_ctx_tag(suite_id, sid, mk.as_bytes(), payload_nonce, ad, &poly_tag);
    poly_tag.zeroize();

    let matches = bool::from(computed_ctx.ct_eq(expected_ctx_tag));
    computed_ctx.zeroize();
    // Consume and zeroize `mk` regardless of outcome (`API-01`, `API-02`).
    drop(mk);

    if !matches {
        return Err(DualBraidError::AuthenticationFailed);
    }

    // Advance ChaCha20 to block counter 1 and decrypt strictly after constant-time 256-bit CTX
    // verification passed (`API-04`).
    cipher.seek(CHACHA_BLOCK_BYTES as u64);
    let mut plaintext = ciphertext.to_vec();
    cipher.apply_keystream(&mut plaintext);
    Ok(plaintext)
}

/// Non-mutating detached verification helper used during bounded lookahead candidate selection (`SPEC-Sec.4.1`).
///
/// Recomputes `Poly1305` and 256-bit `CTX` without decrypting a single payload byte, returning
/// `true` iff `ctx_tag` matches in constant time.
pub(crate) fn verify_ctx_detached(
    suite_id: ValidatedSuiteId,
    sid: &[u8; 32],
    mk_bytes: &[u8; 32],
    payload_nonce: &[u8; 24],
    ad: &[u8],
    ciphertext: &[u8],
    expected_ctx_tag: &[u8; CTX_TAG_BYTES],
) -> Result<bool, DualBraidError> {
    let (_cipher, mut poly_tag) =
        init_xchacha_and_compute_poly1305(mk_bytes, payload_nonce, ad, ciphertext)?;
    let mut computed_ctx = derive_ctx_tag(suite_id, sid, mk_bytes, payload_nonce, ad, &poly_tag);
    poly_tag.zeroize();
    let ok = bool::from(computed_ctx.ct_eq(expected_ctx_tag));
    computed_ctx.zeroize();
    Ok(ok)
}

/// Compute raw inner `XChaCha20-Poly1305` `(ciphertext, poly1305_tag)` for cross-crate KAT verification.
#[cfg(test)]
fn raw_xchacha20_poly1305_seal_for_test(
    mk: &[u8; 32],
    nonce: &[u8; 24],
    ad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), DualBraidError> {
    let mut cipher = XChaCha20::new(mk.into(), nonce.into());
    let mut otk = poly1305::Key::default();
    cipher.apply_keystream(&mut otk);
    let mut mac = Poly1305::new(&otk);
    otk.zeroize();
    cipher.seek(CHACHA_BLOCK_BYTES as u64);
    let mut ciphertext = plaintext.to_vec();
    cipher.apply_keystream(&mut ciphertext);
    mac.update_padded(ad);
    mac.update_padded(&ciphertext);
    let mut len_block = poly1305::Block::default();
    len_block[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    len_block[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&[len_block]);
    let tag_block = mac.finalize();
    let mut poly_tag = [0u8; 16];
    poly_tag.copy_from_slice(tag_block.as_slice());
    Ok((ciphertext, poly_tag))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

    #[test]
    fn detached_xchacha20_poly1305_matches_rustcrypto_oracle() {
        let mk = [0xA5u8; 32];
        let nonce = [0x3Cu8; 24];
        for (ad, pt) in [
            (&b""[..], &b""[..]),
            (&b"dualbraid-ad"[..], &b"hello post-quantum world"[..]),
            (&[0x11u8; 73][..], &[0x22u8; 137][..]),
            (&[0xABu8; 64][..], &[0xCDu8; 256][..]),
        ] {
            let (ct_ours, tag_ours) =
                raw_xchacha20_poly1305_seal_for_test(&mk, &nonce, ad, pt).expect("seal");
            let oracle = XChaCha20Poly1305::new(&Key::from(mk));
            let combined = oracle
                .encrypt(&XNonce::from(nonce), Payload { msg: pt, aad: ad })
                .expect("oracle encrypt");
            let (ct_ref, tag_ref) = combined.split_at(pt.len());
            assert_eq!(ct_ours.as_slice(), ct_ref);
            assert_eq!(tag_ours.as_slice(), tag_ref);
        }
    }
}
