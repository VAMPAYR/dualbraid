//! `ML-KEM-1024` (`NIST FIPS 203`) wrapper over formally verified `libcrux-ml-kem 0.0.12`
//! (`SPEC-Sec.5.3`, `API-02`, `DEC-014`).
//!
//! Enforces seed-only storage via [`MlKem1024Seed`], wraps expanded `MlKem1024PrivateKey` in a
//! private [`ZeroizeOnDrop`] guard zeroizing `sk[0..]` on drop (`API-02`), and validates every
//! untrusted peer encapsulation key before encapsulation.

use libcrux_ml_kem::mlkem1024::{
    self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::DualBraidError;
use crate::types::{MLKEM1024_CT_BYTES, MLKEM1024_PK_BYTES, MlKem1024Seed, fill_os_random};

/// Volatile wrapper around `libcrux-ml-kem`'s expanded `MlKem1024PrivateKey` guaranteeing
/// volatile zeroization of all `3,168 B` upon drop (`API-02`, `DEC-014`).
struct VolatileMlKem1024PrivateKey(MlKem1024PrivateKey);

impl Drop for VolatileMlKem1024PrivateKey {
    fn drop(&mut self) {
        self.0[0..].zeroize();
    }
}

impl ZeroizeOnDrop for VolatileMlKem1024PrivateKey {}

/// Deterministically derive the `1,568 B` `ML-KEM-1024` public key from a 64-byte [`MlKem1024Seed`],
/// zeroizing the expanded decapsulation key immediately before returning (`API-02`).
#[must_use]
pub fn derive_public_key(seed: &MlKem1024Seed) -> [u8; MLKEM1024_PK_BYTES] {
    let kp = mlkem1024::generate_key_pair(*seed.as_bytes());
    let (sk, pk) = kp.into_parts();
    let _guard = VolatileMlKem1024PrivateKey(sk);
    *pk.as_slice()
}

/// Validate a `1,568 B` `ML-KEM-1024` encapsulation key per FIPS 203 Section 7.2 modulus check.
pub fn validate_public_key(pk_bytes: &[u8]) -> Result<[u8; MLKEM1024_PK_BYTES], DualBraidError> {
    let arr: [u8; MLKEM1024_PK_BYTES] = pk_bytes
        .try_into()
        .map_err(|_| DualBraidError::InvalidInput)?;
    let pk = MlKem1024PublicKey::from(arr);
    if !mlkem1024::validate_public_key(&pk) {
        return Err(DualBraidError::InvalidInput);
    }
    Ok(arr)
}

/// Encapsulate to a validated `1,568 B` `ML-KEM-1024` public key using fresh 32-byte OS CSPRNG
/// coins (`API-06`), returning `(ciphertext, shared_secret)`.
pub fn encapsulate(
    pk_bytes: &[u8],
) -> Result<([u8; MLKEM1024_CT_BYTES], Zeroizing<[u8; 32]>), DualBraidError> {
    let mut coins = Zeroizing::new([0u8; 32]);
    fill_os_random(&mut *coins)?;
    encapsulate_internal(pk_bytes, &coins)
}

fn encapsulate_internal(
    pk_bytes: &[u8],
    coins: &[u8; 32],
) -> Result<([u8; MLKEM1024_CT_BYTES], Zeroizing<[u8; 32]>), DualBraidError> {
    let valid_pk = validate_public_key(pk_bytes)?;
    let pk = MlKem1024PublicKey::from(valid_pk);
    let (ct, ss) = mlkem1024::encapsulate(&pk, *coins);
    Ok((*ct.as_slice(), Zeroizing::new(ss)))
}

/// Deterministic FIPS 203 `ML-KEM-1024` encapsulation restricted strictly to crate unit tests (`API-06`).
#[cfg(test)]
pub(crate) fn encapsulate_deterministic(
    pk_bytes: &[u8],
    coins: &[u8; 32],
) -> Result<([u8; MLKEM1024_CT_BYTES], Zeroizing<[u8; 32]>), DualBraidError> {
    encapsulate_internal(pk_bytes, coins)
}

/// Re-expand the volatile decapsulation key deterministically from [`MlKem1024Seed`], execute
/// constant-time FIPS 203 FO decapsulation with implicit rejection, and zeroize `dk` immediately
/// (`SPEC-Sec.5.3`, `API-02`, `CT-REQ-04`).
pub fn decapsulate(
    seed: &MlKem1024Seed,
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DualBraidError> {
    let ct_arr: [u8; MLKEM1024_CT_BYTES] = ct_bytes
        .try_into()
        .map_err(|_| DualBraidError::InvalidInput)?;
    let kp = mlkem1024::generate_key_pair(*seed.as_bytes());
    let (sk, _pk) = kp.into_parts();
    let guard = VolatileMlKem1024PrivateKey(sk);
    let ct = MlKem1024Ciphertext::from(ct_arr);
    let ss = mlkem1024::decapsulate(&guard.0, &ct);
    drop(guard);
    Ok(Zeroizing::new(ss))
}
