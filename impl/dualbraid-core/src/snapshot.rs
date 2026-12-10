//! `Argon2id` (`RFC 9106`) + 256-bit `CMT-4` `CTX` encrypted snapshot envelope (`SPEC-Sec.7.4`, `TM-012`, `TM-018`).
//!
//! Exposed strictly through [`crate::ConfirmedSession::export_encrypted_snapshot`] and
//! [`crate::ConfirmedSession::import_encrypted_snapshot`]; [`crate::PendingSession`] has zero
//! serialization or snapshot entry points (`API-01`).

extern crate alloc;

use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::aead::{open_ctx, seal_ctx};
use crate::error::DualBraidError;
use crate::types::{CTX_TAG_BYTES, HeaderBudget, MessageKey, ValidatedSuiteId, fill_os_random};

/// 8-byte snapshot magic header identifying `DualBraid` v1.1 encrypted snapshots.
const SNAPSHOT_MAGIC: &[u8; 8] = b"DBSNP01\0";
/// Minimum `Argon2id` memory cost (`m = 65536 KiB` per `SPEC-Sec.7.4`).
pub const ARGON2_MIN_M_KIB: u32 = 65_536;
/// Maximum `Argon2id` memory cost (`m = 262144 KiB = 256 MiB`) bounding untrusted snapshot RAM DoS.
pub const ARGON2_MAX_M_KIB: u32 = 262_144;
/// Minimum `Argon2id` iteration cost (`t = 3` per `SPEC-Sec.7.4`).
pub const ARGON2_MIN_T_COST: u32 = 3;
/// Maximum `Argon2id` iteration cost (`t = 16`) bounding untrusted snapshot CPU DoS.
pub const ARGON2_MAX_T_COST: u32 = 16;
/// Minimum `Argon2id` parallelism (`p = 1` per `SPEC-Sec.7.4`).
pub const ARGON2_MIN_P_COST: u32 = 1;
/// Maximum `Argon2id` parallelism (`p = 4`) bounding untrusted snapshot lane DoS.
pub const ARGON2_MAX_P_COST: u32 = 4;
/// Fresh OS CSPRNG salt length (`128` bits = `16 B` per `SPEC-Sec.7.4`).
const SNAPSHOT_SALT_BYTES: usize = 16;
/// Fresh OS CSPRNG `XChaCha20` nonce length (`192` bits = `24 B`).
const SNAPSHOT_NONCE_BYTES: usize = 24;
/// Exact fixed snapshot AD header length: `8 + 2 + 2 + 4 + 4 + 4 + 16 + 24 + 32 = 96 B`.
const SNAPSHOT_HEADER_BYTES: usize = 96;

/// Derive a 32-byte wrapping key from `(passphrase, salt)` using `Argon2id` (`RFC 9106`).
fn derive_wrapping_key(
    passphrase: &[u8],
    salt: &[u8; SNAPSHOT_SALT_BYTES],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<MessageKey, DualBraidError> {
    if !(ARGON2_MIN_M_KIB..=ARGON2_MAX_M_KIB).contains(&m_kib)
        || !(ARGON2_MIN_T_COST..=ARGON2_MAX_T_COST).contains(&t_cost)
        || !(ARGON2_MIN_P_COST..=ARGON2_MAX_P_COST).contains(&p_cost)
    {
        return Err(DualBraidError::InvalidInput);
    }
    let params =
        Params::new(m_kib, t_cost, p_cost, Some(32)).map_err(|_| DualBraidError::InvalidInput)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key_bytes)
        .map_err(|_| DualBraidError::AuthenticationFailed)?;
    Ok(MessageKey::from_bytes(*key_bytes))
}

/// Seal a serialized `ConfirmedSession` byte payload into an authenticated `Argon2id` + 256-bit
/// `CMT-4` `CTX` snapshot blob (`SPEC-Sec.7.4`).
pub(crate) fn seal_snapshot(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    sid: &[u8; 32],
    passphrase: &[u8],
    plaintext_state: &[u8],
) -> Result<Vec<u8>, DualBraidError> {
    let mut salt = [0u8; SNAPSHOT_SALT_BYTES];
    let mut nonce = [0u8; SNAPSHOT_NONCE_BYTES];
    fill_os_random(&mut salt)?;
    fill_os_random(&mut nonce)?;

    let mut header = [0u8; SNAPSHOT_HEADER_BYTES];
    header[0..8].copy_from_slice(SNAPSHOT_MAGIC);
    header[8..10].copy_from_slice(&suite_id.as_u16().to_be_bytes());
    header[10..12].copy_from_slice(&budget.as_u16().to_be_bytes());
    header[12..16].copy_from_slice(&ARGON2_MIN_M_KIB.to_be_bytes());
    header[16..20].copy_from_slice(&ARGON2_MIN_T_COST.to_be_bytes());
    header[20..24].copy_from_slice(&ARGON2_MIN_P_COST.to_be_bytes());
    header[24..40].copy_from_slice(&salt);
    header[40..64].copy_from_slice(&nonce);
    header[64..96].copy_from_slice(sid);

    let key = derive_wrapping_key(
        passphrase,
        &salt,
        ARGON2_MIN_M_KIB,
        ARGON2_MIN_T_COST,
        ARGON2_MIN_P_COST,
    )?;
    let (ciphertext, ctx_tag) = seal_ctx(suite_id, sid, key, &nonce, &header, plaintext_state)?;

    let mut blob = Vec::with_capacity(SNAPSHOT_HEADER_BYTES + ciphertext.len() + CTX_TAG_BYTES);
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(&ctx_tag);
    Ok(blob)
}

/// Authenticated decrypted snapshot metadata and zeroizing serialized state payload.
pub(crate) type OpenedSnapshot = (ValidatedSuiteId, HeaderBudget, [u8; 32], Zeroizing<Vec<u8>>);

/// Authenticate and decrypt an `Argon2id` + 256-bit `CMT-4` `CTX` snapshot blob (`SPEC-Sec.7.4`).
pub(crate) fn open_snapshot(
    blob: &[u8],
    passphrase: &[u8],
) -> Result<OpenedSnapshot, DualBraidError> {
    if blob.len() < SNAPSHOT_HEADER_BYTES + CTX_TAG_BYTES {
        return Err(DualBraidError::InvalidInput);
    }
    let header = &blob[..SNAPSHOT_HEADER_BYTES];
    if &header[0..8] != SNAPSHOT_MAGIC {
        return Err(DualBraidError::InvalidInput);
    }
    let suite_id = ValidatedSuiteId::try_from(u16::from_be_bytes([header[8], header[9]]))?;
    let budget = HeaderBudget::try_from(u16::from_be_bytes([header[10], header[11]]))?;
    let m_kib = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    let t_cost = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let p_cost = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);

    let mut salt = [0u8; SNAPSHOT_SALT_BYTES];
    salt.copy_from_slice(&header[24..40]);
    let mut nonce = [0u8; SNAPSHOT_NONCE_BYTES];
    nonce.copy_from_slice(&header[40..64]);
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&header[64..96]);

    let ct_end = blob.len() - CTX_TAG_BYTES;
    let ciphertext = &blob[SNAPSHOT_HEADER_BYTES..ct_end];
    let mut ctx_tag = [0u8; CTX_TAG_BYTES];
    ctx_tag.copy_from_slice(&blob[ct_end..]);

    let key = derive_wrapping_key(passphrase, &salt, m_kib, t_cost, p_cost)?;
    let plaintext = open_ctx(suite_id, &sid, key, &nonce, header, ciphertext, &ctx_tag)?;
    Ok((suite_id, budget, sid, Zeroizing::new(plaintext)))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn snapshot_rejects_oversized_argon2id_dos_parameters_immediately() {
        let salt = [0x11u8; SNAPSHOT_SALT_BYTES];
        // Oversized m_kib (> 262,144 KiB), t_cost (> 16), and p_cost (> 4) reject without hashing.
        assert_eq!(
            derive_wrapping_key(
                b"pass",
                &salt,
                ARGON2_MAX_M_KIB + 1,
                ARGON2_MIN_T_COST,
                ARGON2_MIN_P_COST
            )
            .expect_err("oversized m_kib rejected"),
            DualBraidError::InvalidInput
        );
        assert_eq!(
            derive_wrapping_key(
                b"pass",
                &salt,
                u32::MAX,
                ARGON2_MIN_T_COST,
                ARGON2_MIN_P_COST
            )
            .expect_err("max m_kib rejected"),
            DualBraidError::InvalidInput
        );
        assert_eq!(
            derive_wrapping_key(
                b"pass",
                &salt,
                ARGON2_MIN_M_KIB,
                ARGON2_MAX_T_COST + 1,
                ARGON2_MIN_P_COST
            )
            .expect_err("oversized t_cost rejected"),
            DualBraidError::InvalidInput
        );
        assert_eq!(
            derive_wrapping_key(
                b"pass",
                &salt,
                ARGON2_MIN_M_KIB,
                ARGON2_MIN_T_COST,
                ARGON2_MAX_P_COST + 1
            )
            .expect_err("oversized p_cost rejected"),
            DualBraidError::InvalidInput
        );

        // Construct a synthetic snapshot envelope with untrusted huge Argon2id header fields.
        let mut fake_blob = vec![0u8; SNAPSHOT_HEADER_BYTES + CTX_TAG_BYTES];
        fake_blob[0..8].copy_from_slice(SNAPSHOT_MAGIC);
        fake_blob[8..10].copy_from_slice(&ValidatedSuiteId::HQC256.as_u16().to_be_bytes());
        fake_blob[10..12].copy_from_slice(&HeaderBudget::B128.as_u16().to_be_bytes());
        fake_blob[12..16].copy_from_slice(&(ARGON2_MAX_M_KIB + 1).to_be_bytes());
        fake_blob[16..20].copy_from_slice(&ARGON2_MIN_T_COST.to_be_bytes());
        fake_blob[20..24].copy_from_slice(&ARGON2_MIN_P_COST.to_be_bytes());
        assert_eq!(
            open_snapshot(&fake_blob, b"pass").expect_err("open_snapshot rejects oversized m_kib"),
            DualBraidError::InvalidInput
        );

        fake_blob[12..16].copy_from_slice(&ARGON2_MIN_M_KIB.to_be_bytes());
        fake_blob[16..20].copy_from_slice(&(ARGON2_MAX_T_COST + 1).to_be_bytes());
        assert_eq!(
            open_snapshot(&fake_blob, b"pass").expect_err("open_snapshot rejects oversized t_cost"),
            DualBraidError::InvalidInput
        );

        fake_blob[16..20].copy_from_slice(&ARGON2_MIN_T_COST.to_be_bytes());
        fake_blob[20..24].copy_from_slice(&(ARGON2_MAX_P_COST + 1).to_be_bytes());
        assert_eq!(
            open_snapshot(&fake_blob, b"pass").expect_err("open_snapshot rejects oversized p_cost"),
            DualBraidError::InvalidInput
        );
    }
}
