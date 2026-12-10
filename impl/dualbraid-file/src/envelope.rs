//! Normative `SPEC-Sec.6.3` `FLOE` `64 KiB` two-pass per-chunk SIV + 256-bit `CMT-4` `.dbf` envelope (`DEC-016`).
//!
//! Security properties:
//! - Immutable `48 B` body descriptor (`body_aad`):
//!   `b"DBFILE01" (8 B) || version u16_be(1) || suite_id u16_be(0x0101) || chunk_size u32_be(65536) || file_salt (32 B)`.
//! - Mutable `16,141 B` recipient key-wrap section (`wrap_section`) combining unmodified
//!   `dualbraid-core` encapsulation (`X25519 + ML-KEM-1024 + HQC-256`) into a full-transcript
//!   `SHAKE256` `KEK` wrapping a fresh 256-bit OS CSPRNG per-file `DEK` under `seal_ctx`/`open_ctx`.
//! - Buffered `64 KiB` (`65,536 B`) two-pass per-chunk SIV (`FLOE` pattern) over 256-bit `CMT-4`
//!   `dualbraid_core::aead::{seal_ctx, open_ctx}` (`61 B` overhead per chunk).
//! - Authenticate-before-write atomic staging: `--out` receives zero bytes until every chunk passes
//!   `open_ctx`, constant-time SIV verification, final-chunk framing, and exact EOF (`0` trailing bytes).
//! - `O(1)` header-only `rewrap` rotating the recipient key-wrap section while copying the encrypted
//!   bulk ciphertext body verbatim byte-for-byte with an explicit pre-harvest-only confidentiality warning.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::hqc256::encapsulate as hqc256_encapsulate;
use dualbraid_core::mlkem::encapsulate as mlkem1024_encapsulate;
use dualbraid_core::types::{
    CTX_TAG_BYTES, HQC256_CT_BYTES, MLKEM1024_CT_BYTES, MessageKey, PROTOCOL_VERSION,
    ValidatedSuiteId, ValidatedX25519PublicKey, X25519SecretKey,
};
use sha3::{Digest, Sha3_256};
use shake::{Shake256, Update};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::FileCliError;
use crate::identity::{RecipientPublicKey, UnlockedIdentity, squeeze_array, update_lp};
use crate::static_kem::{SUITE_ID_AT_REST, fill_os_random, validate_at_rest_suite};

/// 8-byte magic header identifying a `DualBraid` at-rest `.dbf` encrypted file envelope.
pub const DBF_MAGIC: &[u8; 8] = b"DBFILE01";

/// Normative `.dbf` wire format version (`1`).
pub const DBF_FORMAT_VERSION: u16 = 1;

/// Normative fixed chunk size (`64 KiB` = `65,536 B`, `SPEC-Sec.6.3`).
pub const DBF_CHUNK_SIZE: u32 = 65_536;

/// Exact immutable body descriptor length: `8 + 2 + 2 + 4 + 32 = 48 B`.
pub const BODY_AAD_BYTES: usize = 48;

/// Exact mutable recipient key-wrap section length:
/// `32 (fp) + 32 (ek_x25519) + 1,568 (ct_mlkem) + 14,421 (ct_hqc) + 24 (nonce) + 32 (ct) + 32 (tag) = 16,141 B`.
pub const WRAP_SECTION_BYTES: usize =
    32 + 32 + MLKEM1024_CT_BYTES + HQC256_CT_BYTES + 24 + 32 + CTX_TAG_BYTES;

/// Exact fixed `.dbf` header size (`body_aad + wrap_section = 16,189 B`).
pub const DBF_HEADER_BYTES: usize = BODY_AAD_BYTES + WRAP_SECTION_BYTES;

/// Exact wire associated-data size for DEK wrapping (`48 + 32 + 32 + 1,568 + 14,421 = 16,101 B`).
pub const WRAP_AD_BYTES: usize = BODY_AAD_BYTES + 32 + 32 + MLKEM1024_CT_BYTES + HQC256_CT_BYTES;

/// Exact per-chunk wire overhead (`4 B pt_len + 1 B is_final + 24 B siv_nonce + 32 B ctx_tag = 61 B`).
pub const CHUNK_OVERHEAD_BYTES: usize = 4 + 1 + 24 + CTX_TAG_BYTES;

/// Domain label for deriving immutable `32 B` `body_id`.
pub const LABEL_BODY_ID: &[u8] = b"DualBraid-File-v1-BodyID";

/// Domain label for deriving hybrid `32 B` `KEK` across `X25519 + ML-KEM-1024 + HQC-256`.
pub const LABEL_KEM_WRAP: &[u8] = b"DualBraid-File-v1-KEM-Wrap";

/// Domain label for deriving per-chunk `32 B` `K_chunk`.
pub const LABEL_CHUNK_KEY: &[u8] = b"DualBraid-File-v1-Chunk-Key";

/// Domain label prefixing per-chunk associated data `chunk_ad`.
pub const LABEL_CHUNK_AD: &[u8] = b"DualBraid-File-v1-Chunk-AD";

/// Domain label for deriving deterministic per-chunk `24 B` Synthetic IV `siv_nonce_24`.
pub const LABEL_CHUNK_SIV: &[u8] = b"DualBraid-File-v1-Chunk-SIV";

/// Mandatory `SPEC-Sec.6.3` pre-harvest-only confidentiality notice emitted on every `rewrap`.
pub const PRE_HARVEST_ONLY_WARNING: &str = "PRE-HARVEST ONLY WARNING (SPEC-Sec.6.3): Header-only DEK re-wrapping secures pre-harvest recipient key rotation strictly against future compromise and confers zero retroactive confidentiality against an adversary who already harvested the bulk ciphertext.";

/// RAII staging file guard guaranteeing that uncommitted temp files are deleted on error.
pub struct StagingFileGuard {
    tmp_path: PathBuf,
    committed: bool,
}

impl StagingFileGuard {
    /// Create a fresh sibling temporary file in the target output directory.
    pub fn create_sibling(target_path: &Path) -> Result<(Self, File), FileCliError> {
        let parent = match target_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let mut rnd = [0u8; 16];
        fill_os_random(&mut rnd)?;
        let tmp_name = format!(".dualbraid-stage-{}.tmp", hex::encode(rnd));
        let tmp_path = parent.join(tmp_name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| FileCliError::from_io("failed to create atomic staging file", err))?;
        Ok((
            Self {
                tmp_path,
                committed: false,
            },
            file,
        ))
    }

    /// Atomically move the completed staging file onto `target_path`.
    ///
    /// Callers MUST flush and drop the staging `File` handle before invoking `commit`.
    pub fn commit(mut self, target_path: &Path) -> Result<(), FileCliError> {
        fs::rename(&self.tmp_path, target_path)
            .map_err(|err| FileCliError::from_io("failed to commit output file atomically", err))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Write raw bytes atomically to `target_path` via a sibling staging file.
pub fn write_atomic_bytes(target_path: &Path, data: &[u8]) -> Result<(), FileCliError> {
    let (guard, mut file) = StagingFileGuard::create_sibling(target_path)?;
    file.write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|err| FileCliError::from_io("failed to write staging output", err))?;
    drop(file);
    guard.commit(target_path)
}

/// Compute `body_id = SHAKE256_32(LP("DualBraid-File-v1-BodyID") || body_aad)`.
#[must_use]
pub fn compute_body_id(body_aad: &[u8; BODY_AAD_BYTES]) -> [u8; 32] {
    let mut h = Shake256::default();
    update_lp(&mut h, LABEL_BODY_ID);
    h.update(body_aad);
    squeeze_array(h)
}

/// Assemble a canonical `48 B` immutable `body_aad` descriptor.
#[must_use]
pub fn encode_body_aad(file_salt: &[u8; 32]) -> [u8; BODY_AAD_BYTES] {
    let mut out = [0u8; BODY_AAD_BYTES];
    out[0..8].copy_from_slice(DBF_MAGIC);
    out[8..10].copy_from_slice(&DBF_FORMAT_VERSION.to_be_bytes());
    out[10..12].copy_from_slice(&SUITE_ID_AT_REST.to_be_bytes());
    out[12..16].copy_from_slice(&DBF_CHUNK_SIZE.to_be_bytes());
    out[16..48].copy_from_slice(file_salt);
    out
}

/// Parsed immutable body descriptor fields from `body_aad` (`48 B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyDescriptor {
    /// Raw `48 B` `body_aad`.
    pub raw: [u8; BODY_AAD_BYTES],
    /// Wire format version (`1`).
    pub version: u16,
    /// Validated suite (`0x0101`).
    pub suite_id: ValidatedSuiteId,
    /// Fixed chunk size (`65,536 B`).
    pub chunk_size: u32,
    /// Per-file 32-byte salt.
    pub file_salt: [u8; 32],
    /// Derived 32-byte immutable `body_id`.
    pub body_id: [u8; 32],
}

/// Parse and validate a `48 B` `body_aad` buffer (`SPEC-Sec.5.3`, `SPEC-Sec.6.3`, `DEC-005`).
pub fn parse_body_aad(bytes: &[u8]) -> Result<BodyDescriptor, FileCliError> {
    if bytes.len() < 16 {
        return Err(FileCliError::invalid_input(
            "truncated .dbf header: expected at least 16 bytes for body descriptor prefix",
        ));
    }
    if &bytes[0..8] != DBF_MAGIC {
        return Err(FileCliError::invalid_input(
            "invalid .dbf magic header: expected DBFILE01",
        ));
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != DBF_FORMAT_VERSION {
        return Err(FileCliError::invalid_input(format!(
            "unsupported .dbf format version {version}: expected {DBF_FORMAT_VERSION}"
        )));
    }
    let raw_suite = u16::from_be_bytes([bytes[10], bytes[11]]);
    let suite_id = validate_at_rest_suite(raw_suite)?;
    let chunk_size = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if chunk_size != DBF_CHUNK_SIZE {
        return Err(FileCliError::invalid_input(format!(
            "unsupported .dbf chunk_size {chunk_size}: expected {DBF_CHUNK_SIZE} bytes (64 KiB)"
        )));
    }
    if bytes.len() < BODY_AAD_BYTES {
        return Err(FileCliError::invalid_input(
            "truncated .dbf body descriptor: expected 48 bytes",
        ));
    }
    let mut raw = [0u8; BODY_AAD_BYTES];
    raw.copy_from_slice(&bytes[..BODY_AAD_BYTES]);
    let mut file_salt = [0u8; 32];
    file_salt.copy_from_slice(&raw[16..48]);
    let body_id = compute_body_id(&raw);
    Ok(BodyDescriptor {
        raw,
        version,
        suite_id,
        chunk_size,
        file_salt,
        body_id,
    })
}

/// Derive hybrid `KEK` combining `X25519 + ML-KEM-1024 + HQC-256` bound to `body_id` and full public keys/ciphertexts.
#[allow(clippy::too_many_arguments)]
fn derive_kem_wrap_kek(
    body_id: &[u8; 32],
    pk_x25519: &ValidatedX25519PublicKey,
    ek_x25519: &ValidatedX25519PublicKey,
    ss_x25519: &[u8; 32],
    pk_mlkem: &[u8],
    ct_mlkem: &[u8],
    ss_mlkem: &[u8; 32],
    pk_hqc: &[u8],
    ct_hqc: &[u8],
    ss_hqc: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = Shake256::default();
    update_lp(&mut h, LABEL_KEM_WRAP);
    h.update(&PROTOCOL_VERSION.to_be_bytes());
    h.update(&SUITE_ID_AT_REST.to_be_bytes());
    update_lp(&mut h, body_id);
    update_lp(&mut h, pk_x25519.as_bytes());
    update_lp(&mut h, ek_x25519.as_bytes());
    update_lp(&mut h, ss_x25519);
    update_lp(&mut h, pk_mlkem);
    update_lp(&mut h, ct_mlkem);
    update_lp(&mut h, ss_mlkem);
    update_lp(&mut h, pk_hqc);
    update_lp(&mut h, ct_hqc);
    update_lp(&mut h, ss_hqc);
    Zeroizing::new(squeeze_array(h))
}

fn build_wrap_ad(
    body_aad: &[u8; BODY_AAD_BYTES],
    recipient_fp: &[u8; 32],
    ek_x25519: &[u8; 32],
    ct_mlkem: &[u8; MLKEM1024_CT_BYTES],
    ct_hqc: &[u8; HQC256_CT_BYTES],
) -> Vec<u8> {
    let mut ad = Vec::with_capacity(WRAP_AD_BYTES);
    ad.extend_from_slice(body_aad);
    ad.extend_from_slice(recipient_fp);
    ad.extend_from_slice(ek_x25519);
    ad.extend_from_slice(ct_mlkem);
    ad.extend_from_slice(ct_hqc);
    ad
}

/// Wrap a 32-byte `DEK` to a validated recipient using unmodified `dualbraid-core` encapsulation.
pub fn wrap_dek_for_recipient(
    body_desc: &BodyDescriptor,
    recipient: &RecipientPublicKey,
    dek: &[u8; 32],
) -> Result<Vec<u8>, FileCliError> {
    let eph_sk = X25519SecretKey::generate()
        .map_err(|err| FileCliError::from_core("failed to generate ephemeral X25519 key", err))?;
    let ek_x25519 = eph_sk.public_key();
    let ss_x25519 = eph_sk
        .diffie_hellman(&recipient.pk_x25519)
        .map_err(|err| FileCliError::from_core("ephemeral X25519 DH failed", err))?;

    let (ct_mlkem, ss_mlkem) = mlkem1024_encapsulate(&*recipient.pk_mlkem)
        .map_err(|err| FileCliError::from_core("ML-KEM-1024 encapsulation failed", err))?;
    let (ct_hqc, ss_hqc) = hqc256_encapsulate(&*recipient.pk_hqc)
        .map_err(|err| FileCliError::from_core("HQC-256 encapsulation failed", err))?;

    let kek = derive_kem_wrap_kek(
        &body_desc.body_id,
        &recipient.pk_x25519,
        &ek_x25519,
        &ss_x25519,
        &*recipient.pk_mlkem,
        &ct_mlkem,
        &ss_mlkem,
        &*recipient.pk_hqc,
        &*ct_hqc,
        &ss_hqc,
    );

    let mut wrap_nonce = [0u8; 24];
    fill_os_random(&mut wrap_nonce)?;

    let wrap_ad = build_wrap_ad(
        &body_desc.raw,
        &recipient.fingerprint,
        ek_x25519.as_bytes(),
        &ct_mlkem,
        &ct_hqc,
    );

    let (wrapped_dek_ct, wrapped_dek_ctx_tag) = seal_ctx(
        body_desc.suite_id,
        &body_desc.body_id,
        MessageKey::from_bytes(*kek),
        &wrap_nonce,
        &wrap_ad,
        dek,
    )
    .map_err(|err| FileCliError::from_core("failed to seal DEK wrap section", err))?;

    let mut wrap_section = Vec::with_capacity(WRAP_SECTION_BYTES);
    wrap_section.extend_from_slice(&recipient.fingerprint);
    wrap_section.extend_from_slice(ek_x25519.as_bytes());
    wrap_section.extend_from_slice(&ct_mlkem);
    wrap_section.extend_from_slice(&*ct_hqc);
    wrap_section.extend_from_slice(&wrap_nonce);
    wrap_section.extend_from_slice(&wrapped_dek_ct);
    wrap_section.extend_from_slice(&wrapped_dek_ctx_tag);
    Ok(wrap_section)
}

/// Unwrap the 32-byte `DEK` from a `.dbf` `wrap_section` using an unlocked recipient identity.
///
/// All cryptographic unwrap failures collapse into one opaque `AuthenticationFailed` error (`TM-008`).
pub fn unwrap_dek_for_identity(
    body_desc: &BodyDescriptor,
    wrap_section: &[u8],
    identity: &UnlockedIdentity,
) -> Result<Zeroizing<[u8; 32]>, FileCliError> {
    if wrap_section.len() != WRAP_SECTION_BYTES {
        return Err(FileCliError::auth_failed(
            "file unwrap authentication failed: truncated recipient wrap section",
        ));
    }

    let off_fp = 0;
    let off_ek = off_fp + 32;
    let off_ml = off_ek + 32;
    let off_hqc = off_ml + MLKEM1024_CT_BYTES;
    let off_nonce = off_hqc + HQC256_CT_BYTES;
    let off_ct = off_nonce + 24;
    let off_tag = off_ct + 32;

    let mut recipient_fp = [0u8; 32];
    recipient_fp.copy_from_slice(&wrap_section[off_fp..off_ek]);
    if !bool::from(recipient_fp.ct_eq(&identity.public_key.fingerprint)) {
        return Err(FileCliError::auth_failed(
            "file authentication failed: recipient identity mismatch or tampered wrap section",
        ));
    }

    let ek_x25519 =
        ValidatedX25519PublicKey::try_from(&wrap_section[off_ek..off_ml]).map_err(|_| {
            FileCliError::auth_failed("file authentication failed: tampered key wrap section")
        })?;
    let ss_x25519 = identity.x25519_sk.diffie_hellman(&ek_x25519)?;

    let mut ct_mlkem = [0u8; MLKEM1024_CT_BYTES];
    ct_mlkem.copy_from_slice(&wrap_section[off_ml..off_hqc]);
    let ss_mlkem = identity
        .mlkem_seed
        .decapsulate(&ct_mlkem)
        .map_err(|_| FileCliError::auth_failed("file authentication failed"))?;

    let mut ct_hqc = Box::new([0u8; HQC256_CT_BYTES]);
    ct_hqc.copy_from_slice(&wrap_section[off_hqc..off_nonce]);
    let ss_hqc = identity
        .hqc_seed
        .decapsulate(&*ct_hqc)
        .map_err(|_| FileCliError::auth_failed("file authentication failed"))?;

    let mut wrap_nonce = [0u8; 24];
    wrap_nonce.copy_from_slice(&wrap_section[off_nonce..off_ct]);
    let wrapped_dek_ct = &wrap_section[off_ct..off_tag];
    let mut wrapped_dek_ctx_tag = [0u8; CTX_TAG_BYTES];
    wrapped_dek_ctx_tag.copy_from_slice(&wrap_section[off_tag..WRAP_SECTION_BYTES]);

    let kek = derive_kem_wrap_kek(
        &body_desc.body_id,
        &identity.public_key.pk_x25519,
        &ek_x25519,
        &ss_x25519,
        &*identity.public_key.pk_mlkem,
        &ct_mlkem,
        &ss_mlkem,
        &*identity.public_key.pk_hqc,
        &*ct_hqc,
        &ss_hqc,
    );

    let wrap_ad = build_wrap_ad(
        &body_desc.raw,
        &recipient_fp,
        ek_x25519.as_bytes(),
        &ct_mlkem,
        &ct_hqc,
    );

    let opened = open_ctx(
        body_desc.suite_id,
        &body_desc.body_id,
        MessageKey::from_bytes(*kek),
        &wrap_nonce,
        &wrap_ad,
        wrapped_dek_ct,
        &wrapped_dek_ctx_tag,
    )
    .map_err(|_| {
        FileCliError::auth_failed(
            "file authentication failed: DEK unwrap commitment verification rejected",
        )
    })?;
    let opened_z = Zeroizing::new(opened);
    if opened_z.len() != 32 {
        return Err(FileCliError::auth_failed(
            "file authentication failed: unexpected DEK length",
        ));
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&opened_z);
    Ok(dek)
}

// =============================================================================
// Per-Chunk Two-Pass SIV + 256-Bit CMT-4 Primitives (SPEC-Sec.6.3 FLOE Pattern)
// =============================================================================

/// Derive per-chunk key `K_chunk = SHAKE256_32(LP("DualBraid-File-v1-Chunk-Key") || LP(DEK) || LP(body_id) || u64_be(i) || u8(is_final))`.
#[must_use]
pub fn derive_chunk_key(
    dek: &[u8; 32],
    body_id: &[u8; 32],
    chunk_index: u64,
    is_final: u8,
) -> Zeroizing<[u8; 32]> {
    let mut h = Shake256::default();
    update_lp(&mut h, LABEL_CHUNK_KEY);
    update_lp(&mut h, dek);
    update_lp(&mut h, body_id);
    h.update(&chunk_index.to_be_bytes());
    h.update(&[is_final]);
    Zeroizing::new(squeeze_array(h))
}

/// Build per-chunk AD: `LP("DualBraid-File-v1-Chunk-AD") || body_aad || u64_be(i) || u8(is_final) || u32_be(pt_len)`.
#[must_use]
pub fn build_chunk_ad(
    body_aad: &[u8; BODY_AAD_BYTES],
    chunk_index: u64,
    is_final: u8,
    pt_len: u32,
) -> Vec<u8> {
    let mut ad = Vec::with_capacity(4 + LABEL_CHUNK_AD.len() + BODY_AAD_BYTES + 8 + 1 + 4);
    ad.extend_from_slice(&(LABEL_CHUNK_AD.len() as u32).to_be_bytes());
    ad.extend_from_slice(LABEL_CHUNK_AD);
    ad.extend_from_slice(body_aad);
    ad.extend_from_slice(&chunk_index.to_be_bytes());
    ad.push(is_final);
    ad.extend_from_slice(&pt_len.to_be_bytes());
    ad
}

/// Compute deterministic per-chunk `siv_nonce_24` (Pass 1 of two-pass SIV).
#[must_use]
pub fn derive_chunk_siv_nonce(
    k_chunk: &[u8; 32],
    chunk_ad: &[u8],
    chunk_plaintext: &[u8],
) -> [u8; 24] {
    let mut h = Shake256::default();
    update_lp(&mut h, LABEL_CHUNK_SIV);
    update_lp(&mut h, k_chunk);
    update_lp(&mut h, chunk_ad);
    update_lp(&mut h, chunk_plaintext);
    squeeze_array(h)
}

/// Sealed chunk tuple `(siv_nonce_24, chunk_ct, chunk_ctx_tag)`.
pub type SealedChunk = ([u8; 24], Vec<u8>, [u8; CTX_TAG_BYTES]);

/// Seal a single chunk (`<= 65,536 B`) via two-pass SIV and 256-bit `CMT-4` `seal_ctx`.
pub fn seal_chunk(
    body_desc: &BodyDescriptor,
    dek: &[u8; 32],
    chunk_index: u64,
    is_final: u8,
    chunk_plaintext: &[u8],
) -> Result<SealedChunk, FileCliError> {
    if is_final > 1 {
        return Err(FileCliError::invalid_input("invalid chunk is_final flag"));
    }
    let pt_len = u32::try_from(chunk_plaintext.len())
        .map_err(|_| FileCliError::invalid_input("chunk length exceeds u32"))?;
    if pt_len > body_desc.chunk_size {
        return Err(FileCliError::invalid_input(
            "chunk plaintext exceeds configured 64 KiB chunk size",
        ));
    }
    if is_final == 0 && pt_len == 0 {
        return Err(FileCliError::invalid_input(
            "non-final empty chunks are prohibited",
        ));
    }

    let k_chunk = derive_chunk_key(dek, &body_desc.body_id, chunk_index, is_final);
    let chunk_ad = build_chunk_ad(&body_desc.raw, chunk_index, is_final, pt_len);
    let siv_nonce_24 = derive_chunk_siv_nonce(&k_chunk, &chunk_ad, chunk_plaintext);
    let (chunk_ct, chunk_ctx_tag) = seal_ctx(
        body_desc.suite_id,
        &body_desc.body_id,
        MessageKey::from_bytes(*k_chunk),
        &siv_nonce_24,
        &chunk_ad,
        chunk_plaintext,
    )
    .map_err(|err| FileCliError::from_core("chunk seal_ctx failed", err))?;

    Ok((siv_nonce_24, chunk_ct, chunk_ctx_tag))
}

/// Open and authenticate a single chunk via `open_ctx` plus constant-time SIV verification.
pub fn open_chunk(
    body_desc: &BodyDescriptor,
    dek: &[u8; 32],
    chunk_index: u64,
    is_final: u8,
    siv_nonce_24: &[u8; 24],
    chunk_ct: &[u8],
    chunk_ctx_tag: &[u8; CTX_TAG_BYTES],
) -> Result<Zeroizing<Vec<u8>>, FileCliError> {
    if is_final > 1 {
        return Err(FileCliError::auth_failed(
            "chunk authentication failed: invalid final flag",
        ));
    }
    let pt_len = u32::try_from(chunk_ct.len()).map_err(|_| {
        FileCliError::auth_failed("chunk authentication failed: invalid chunk length")
    })?;
    if pt_len > body_desc.chunk_size || (is_final == 0 && pt_len == 0) {
        return Err(FileCliError::auth_failed(
            "chunk authentication failed: out-of-bounds chunk framing",
        ));
    }

    let k_chunk = derive_chunk_key(dek, &body_desc.body_id, chunk_index, is_final);
    let chunk_ad = build_chunk_ad(&body_desc.raw, chunk_index, is_final, pt_len);
    let plaintext = open_ctx(
        body_desc.suite_id,
        &body_desc.body_id,
        MessageKey::from_bytes(*k_chunk),
        siv_nonce_24,
        &chunk_ad,
        chunk_ct,
        chunk_ctx_tag,
    )
    .map_err(|_| {
        FileCliError::auth_failed("chunk authentication failed: 256-bit CTX tag mismatch")
    })?;
    let plaintext_z = Zeroizing::new(plaintext);

    let expected_siv = derive_chunk_siv_nonce(&k_chunk, &chunk_ad, &plaintext_z);
    if !bool::from(siv_nonce_24.ct_eq(&expected_siv)) {
        return Err(FileCliError::auth_failed(
            "chunk authentication failed: synthetic IV mismatch",
        ));
    }
    Ok(plaintext_z)
}

// =============================================================================
// Streaming File Operations: Encrypt, Decrypt (Atomic), Inspect, and O(1) Rewrap
// =============================================================================

/// Result summary for a completed `encrypt` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptSummary {
    /// Immutable 32-byte `body_id`.
    pub body_id: [u8; 32],
    /// Recipient 32-byte fingerprint.
    pub recipient_pk_fingerprint: [u8; 32],
    /// Exact plaintext input byte length.
    pub plaintext_bytes: u64,
    /// Exact `.dbf` ciphertext output byte length.
    pub ciphertext_bytes: u64,
    /// Number of emitted chunks (`>= 1`).
    pub chunk_count: u64,
    /// Fixed chunk size (`65,536 B`).
    pub chunk_size: u32,
}

/// Result summary for a completed `decrypt` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptSummary {
    /// Immutable 32-byte `body_id`.
    pub body_id: [u8; 32],
    /// Authenticated recipient 32-byte fingerprint.
    pub recipient_pk_fingerprint: [u8; 32],
    /// Exact verified plaintext output byte length.
    pub plaintext_bytes: u64,
    /// Exact `.dbf` input byte length.
    pub ciphertext_bytes: u64,
    /// Number of verified chunks (`>= 1`).
    pub chunk_count: u64,
    /// Fixed chunk size (`65,536 B`).
    pub chunk_size: u32,
}

/// Structural summary for a non-decrypting `inspect` of a `.dbf` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbfInspectSummary {
    /// Format version (`1`).
    pub version: u16,
    /// Validated suite (`0x0101`).
    pub suite_id: ValidatedSuiteId,
    /// Fixed chunk size (`65,536 B`).
    pub chunk_size: u32,
    /// Immutable 32-byte `body_id`.
    pub body_id: [u8; 32],
    /// Recipient 32-byte fingerprint from `wrap_section`.
    pub recipient_pk_fingerprint: [u8; 32],
    /// Ephemeral `X25519` public key (`32 B`, validated torsion-free).
    pub ek_x25519: [u8; 32],
    /// Total `.dbf` file length in bytes.
    pub total_file_bytes: u64,
    /// Fixed header size (`16,189 B`).
    pub header_bytes: usize,
    /// Bulk encrypted chunk-body byte length (`total_file_bytes - 16,189`).
    pub bulk_body_bytes: u64,
    /// Number of framed chunks discovered before EOF.
    pub chunk_count: u64,
    /// Sum of declared chunk payload lengths (`pt_len`).
    pub declared_plaintext_bytes: u64,
    /// `SHA3-256` digest of the bulk encrypted chunk body (`offset 16,189..EOF`).
    pub bulk_body_sha3_256: [u8; 32],
}

/// Result summary for an `O(1)` header-only `rewrap` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrapSummary {
    /// Preserved immutable 32-byte `body_id`.
    pub body_id: [u8; 32],
    /// Previous recipient 32-byte fingerprint.
    pub old_recipient_pk_fingerprint: [u8; 32],
    /// New recipient 32-byte fingerprint.
    pub new_recipient_pk_fingerprint: [u8; 32],
    /// Exact bulk encrypted chunk-body byte count copied verbatim.
    pub bulk_body_bytes: u64,
    /// `SHA3-256` digest of the verbatim copied bulk encrypted chunk body.
    pub bulk_body_sha3_256: [u8; 32],
    /// Exact output `.dbf` total byte count.
    pub output_file_bytes: u64,
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

/// Encrypt a streaming reader into an output writer as a normative `.dbf` envelope.
pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    recipient: &RecipientPublicKey,
) -> Result<EncryptSummary, FileCliError> {
    let mut file_salt = [0u8; 32];
    let mut dek = Zeroizing::new([0u8; 32]);
    fill_os_random(&mut file_salt)?;
    fill_os_random(&mut *dek)?;

    let body_aad = encode_body_aad(&file_salt);
    let body_desc = parse_body_aad(&body_aad)?;
    let wrap_section = wrap_dek_for_recipient(&body_desc, recipient, &dek)?;

    writer
        .write_all(&body_desc.raw)
        .and_then(|()| writer.write_all(&wrap_section))
        .map_err(|err| FileCliError::from_io("failed to write .dbf header", err))?;

    let chunk_cap = body_desc.chunk_size as usize;
    let mut buf = Zeroizing::new(vec![0u8; chunk_cap]);
    let mut carry_byte: Option<u8> = None;
    let mut chunk_index: u64 = 0;
    let mut plaintext_bytes: u64 = 0;
    let mut ciphertext_bytes: u64 = DBF_HEADER_BYTES as u64;

    loop {
        let mut filled = 0usize;
        if let Some(b) = carry_byte.take() {
            buf[0] = b;
            filled = 1;
        }
        let n = read_up_to(reader, &mut buf[filled..])
            .map_err(|err| FileCliError::from_io("failed to read plaintext input", err))?;
        filled += n;

        let is_final: u8 = if filled < chunk_cap {
            1
        } else {
            let mut peek = [0u8; 1];
            let p = read_up_to(reader, &mut peek)
                .map_err(|err| FileCliError::from_io("failed to peek next plaintext byte", err))?;
            if p == 0 {
                1
            } else {
                carry_byte = Some(peek[0]);
                0
            }
        };

        let (siv_nonce_24, chunk_ct, chunk_ctx_tag) =
            seal_chunk(&body_desc, &dek, chunk_index, is_final, &buf[..filled])?;
        let pt_len_u32 = filled as u32;

        writer
            .write_all(&pt_len_u32.to_be_bytes())
            .and_then(|()| writer.write_all(&[is_final]))
            .and_then(|()| writer.write_all(&siv_nonce_24))
            .and_then(|()| writer.write_all(&chunk_ct))
            .and_then(|()| writer.write_all(&chunk_ctx_tag))
            .map_err(|err| FileCliError::from_io("failed to write encrypted chunk", err))?;

        plaintext_bytes = plaintext_bytes
            .checked_add(filled as u64)
            .ok_or_else(|| FileCliError::invalid_input("plaintext byte counter overflow"))?;
        ciphertext_bytes = ciphertext_bytes
            .checked_add((CHUNK_OVERHEAD_BYTES + filled) as u64)
            .ok_or_else(|| FileCliError::invalid_input("ciphertext byte counter overflow"))?;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| FileCliError::invalid_input("chunk index overflow"))?;

        if is_final == 1 {
            break;
        }
    }

    Ok(EncryptSummary {
        body_id: body_desc.body_id,
        recipient_pk_fingerprint: recipient.fingerprint,
        plaintext_bytes,
        ciphertext_bytes,
        chunk_count: chunk_index,
        chunk_size: body_desc.chunk_size,
    })
}

/// Encrypt a file on disk to `out_path` atomically.
pub fn encrypt_file(
    in_path: &Path,
    out_path: &Path,
    recipient: &RecipientPublicKey,
) -> Result<EncryptSummary, FileCliError> {
    let in_file = File::open(in_path)
        .map_err(|err| FileCliError::from_io("failed to open input file", err))?;
    let mut reader = BufReader::new(in_file);

    let (guard, stage_file) = StagingFileGuard::create_sibling(out_path)?;
    let mut writer = BufWriter::new(stage_file);
    let summary = encrypt_stream(&mut reader, &mut writer, recipient)?;

    let stage_file = writer.into_inner().map_err(|err| {
        FileCliError::from_io("failed to flush encrypted staging file", err.into_error())
    })?;
    stage_file
        .sync_all()
        .map_err(|err| FileCliError::from_io("failed to sync encrypted staging file", err))?;
    drop(stage_file);
    drop(reader);
    guard.commit(out_path)?;
    Ok(summary)
}

/// Authenticate and decrypt a `.dbf` stream into a writer (caller MUST stage output atomically).
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    identity: &UnlockedIdentity,
) -> Result<DecryptSummary, FileCliError> {
    let mut body_aad_buf = [0u8; BODY_AAD_BYTES];
    let body_read = read_up_to(reader, &mut body_aad_buf)
        .map_err(|err| FileCliError::from_io("failed to read .dbf body descriptor", err))?;
    let body_desc = parse_body_aad(&body_aad_buf[..body_read])?;

    let mut wrap_section = vec![0u8; WRAP_SECTION_BYTES];
    let wrap_read = read_up_to(reader, &mut wrap_section)
        .map_err(|err| FileCliError::from_io("failed to read .dbf wrap section", err))?;
    if wrap_read != WRAP_SECTION_BYTES {
        return Err(FileCliError::auth_failed(
            "file authentication failed: truncated recipient wrap section",
        ));
    }

    let dek = unwrap_dek_for_identity(&body_desc, &wrap_section, identity)?;

    let mut chunk_index: u64 = 0;
    let mut plaintext_bytes: u64 = 0;
    let mut ciphertext_bytes: u64 = DBF_HEADER_BYTES as u64;
    let mut ct_buf = vec![0u8; body_desc.chunk_size as usize];

    loop {
        let mut prefix = [0u8; 4 + 1 + 24];
        let p_read = read_up_to(reader, &mut prefix)
            .map_err(|err| FileCliError::from_io("failed to read chunk header", err))?;
        if p_read != prefix.len() {
            return Err(FileCliError::auth_failed(
                "file authentication failed: truncated chunk stream before final chunk",
            ));
        }

        let pt_len = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
        let is_final = prefix[4];
        if is_final > 1 || pt_len > body_desc.chunk_size || (is_final == 0 && pt_len == 0) {
            return Err(FileCliError::auth_failed(
                "file authentication failed: invalid chunk framing",
            ));
        }

        let mut siv_nonce_24 = [0u8; 24];
        siv_nonce_24.copy_from_slice(&prefix[5..29]);

        let pt_len_usize = pt_len as usize;
        let ct_read = read_up_to(reader, &mut ct_buf[..pt_len_usize])
            .map_err(|err| FileCliError::from_io("failed to read chunk ciphertext", err))?;
        if ct_read != pt_len_usize {
            return Err(FileCliError::auth_failed(
                "file authentication failed: truncated chunk ciphertext",
            ));
        }

        let mut chunk_ctx_tag = [0u8; CTX_TAG_BYTES];
        let tag_read = read_up_to(reader, &mut chunk_ctx_tag)
            .map_err(|err| FileCliError::from_io("failed to read chunk CTX tag", err))?;
        if tag_read != CTX_TAG_BYTES {
            return Err(FileCliError::auth_failed(
                "file authentication failed: truncated chunk CTX tag",
            ));
        }

        let pt = open_chunk(
            &body_desc,
            &dek,
            chunk_index,
            is_final,
            &siv_nonce_24,
            &ct_buf[..pt_len_usize],
            &chunk_ctx_tag,
        )?;

        writer
            .write_all(&pt)
            .map_err(|err| FileCliError::from_io("failed to write staged plaintext chunk", err))?;
        drop(pt);

        plaintext_bytes = plaintext_bytes
            .checked_add(pt_len_usize as u64)
            .ok_or_else(|| FileCliError::auth_failed("plaintext length overflow"))?;
        ciphertext_bytes = ciphertext_bytes
            .checked_add((CHUNK_OVERHEAD_BYTES + pt_len_usize) as u64)
            .ok_or_else(|| FileCliError::auth_failed("ciphertext length overflow"))?;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| FileCliError::auth_failed("chunk counter overflow"))?;

        if is_final == 1 {
            let mut trailing = [0u8; 1];
            let extra = read_up_to(reader, &mut trailing)
                .map_err(|err| FileCliError::from_io("failed to verify exact EOF", err))?;
            if extra != 0 {
                return Err(FileCliError::auth_failed(
                    "file authentication failed: unexpected trailing bytes after final chunk",
                ));
            }
            break;
        }
    }

    Ok(DecryptSummary {
        body_id: body_desc.body_id,
        recipient_pk_fingerprint: identity.public_key.fingerprint,
        plaintext_bytes,
        ciphertext_bytes,
        chunk_count: chunk_index,
        chunk_size: body_desc.chunk_size,
    })
}

/// Authenticate-before-write atomic file decryption: `--out` receives zero bytes on any error.
pub fn decrypt_file(
    in_path: &Path,
    out_path: &Path,
    identity: &UnlockedIdentity,
) -> Result<DecryptSummary, FileCliError> {
    let in_file = File::open(in_path)
        .map_err(|err| FileCliError::from_io("failed to open encrypted .dbf file", err))?;
    let mut reader = BufReader::new(in_file);

    let (guard, stage_file) = StagingFileGuard::create_sibling(out_path)?;
    let mut writer = BufWriter::new(stage_file);

    let summary = decrypt_stream(&mut reader, &mut writer, identity)?;

    let stage_file = writer.into_inner().map_err(|err| {
        FileCliError::from_io("failed to flush decrypted staging file", err.into_error())
    })?;
    stage_file
        .sync_all()
        .map_err(|err| FileCliError::from_io("failed to sync decrypted staging file", err))?;
    drop(stage_file);
    drop(reader);
    guard.commit(out_path)?;
    Ok(summary)
}

/// Inspect a `.dbf` file's unauthenticated header and chunk framing structure without secrets.
pub fn inspect_dbf_file(in_path: &Path) -> Result<DbfInspectSummary, FileCliError> {
    let in_file = File::open(in_path)
        .map_err(|err| FileCliError::from_io("failed to open .dbf file for inspection", err))?;
    let mut reader = BufReader::new(in_file);

    let mut body_aad_buf = [0u8; BODY_AAD_BYTES];
    let body_read = read_up_to(&mut reader, &mut body_aad_buf)
        .map_err(|err| FileCliError::from_io("failed to read .dbf body descriptor", err))?;
    let body_desc = parse_body_aad(&body_aad_buf[..body_read])?;

    let mut wrap_section = vec![0u8; WRAP_SECTION_BYTES];
    let wrap_read = read_up_to(&mut reader, &mut wrap_section)
        .map_err(|err| FileCliError::from_io("failed to read .dbf wrap section", err))?;
    if wrap_read != WRAP_SECTION_BYTES {
        return Err(FileCliError::invalid_input(
            "truncated .dbf recipient wrap section",
        ));
    }

    let mut recipient_pk_fingerprint = [0u8; 32];
    recipient_pk_fingerprint.copy_from_slice(&wrap_section[0..32]);
    let ek_x25519 = ValidatedX25519PublicKey::try_from(&wrap_section[32..64]).map_err(|err| {
        FileCliError::from_core("invalid ephemeral X25519 key in .dbf header", err)
    })?;

    let mut body_hasher = Sha3_256::default();
    let mut bulk_body_bytes: u64 = 0;
    let mut chunk_count: u64 = 0;
    let mut declared_plaintext_bytes: u64 = 0;
    let mut skip_buf = vec![0u8; body_desc.chunk_size as usize + CTX_TAG_BYTES];

    loop {
        let mut prefix = [0u8; 29];
        let p_read = read_up_to(&mut reader, &mut prefix)
            .map_err(|err| FileCliError::from_io("failed to read chunk framing header", err))?;
        if p_read != prefix.len() {
            return Err(FileCliError::invalid_input(
                "truncated .dbf chunk framing before final chunk",
            ));
        }
        Digest::update(&mut body_hasher, prefix);

        let pt_len = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
        let is_final = prefix[4];
        if is_final > 1 || pt_len > body_desc.chunk_size || (is_final == 0 && pt_len == 0) {
            return Err(FileCliError::invalid_input(
                "invalid .dbf chunk framing parameters",
            ));
        }

        let rem_len = pt_len as usize + CTX_TAG_BYTES;
        let r_read = read_up_to(&mut reader, &mut skip_buf[..rem_len]).map_err(|err| {
            FileCliError::from_io("failed to read chunk body during inspect", err)
        })?;
        if r_read != rem_len {
            return Err(FileCliError::invalid_input(
                "truncated .dbf chunk body or CTX tag",
            ));
        }
        Digest::update(&mut body_hasher, &skip_buf[..rem_len]);

        bulk_body_bytes = bulk_body_bytes
            .checked_add((29 + rem_len) as u64)
            .ok_or_else(|| FileCliError::invalid_input("bulk body byte overflow"))?;
        declared_plaintext_bytes = declared_plaintext_bytes
            .checked_add(pt_len as u64)
            .ok_or_else(|| FileCliError::invalid_input("plaintext byte count overflow"))?;
        chunk_count = chunk_count
            .checked_add(1)
            .ok_or_else(|| FileCliError::invalid_input("chunk count overflow"))?;

        if is_final == 1 {
            let mut trailing = [0u8; 1];
            let extra = read_up_to(&mut reader, &mut trailing)
                .map_err(|err| FileCliError::from_io("failed to inspect trailing EOF", err))?;
            if extra != 0 {
                return Err(FileCliError::invalid_input(
                    "unexpected trailing bytes after final .dbf chunk",
                ));
            }
            break;
        }
    }

    let digest = body_hasher.finalize();
    let mut bulk_body_sha3_256 = [0u8; 32];
    bulk_body_sha3_256.copy_from_slice(&digest);

    Ok(DbfInspectSummary {
        version: body_desc.version,
        suite_id: body_desc.suite_id,
        chunk_size: body_desc.chunk_size,
        body_id: body_desc.body_id,
        recipient_pk_fingerprint,
        ek_x25519: ek_x25519.to_bytes(),
        total_file_bytes: DBF_HEADER_BYTES as u64 + bulk_body_bytes,
        header_bytes: DBF_HEADER_BYTES,
        bulk_body_bytes,
        chunk_count,
        declared_plaintext_bytes,
        bulk_body_sha3_256,
    })
}

/// Execute `O(1)` header-only `rewrap` over arbitrary `Read`/`Write` streams (`SPEC-Sec.6.3`).
pub fn rewrap_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    old_identity: &UnlockedIdentity,
    new_recipient: &RecipientPublicKey,
) -> Result<RewrapSummary, FileCliError> {
    let mut body_aad_buf = [0u8; BODY_AAD_BYTES];
    let body_read = read_up_to(reader, &mut body_aad_buf)
        .map_err(|err| FileCliError::from_io("failed to read .dbf body descriptor", err))?;
    let body_desc = parse_body_aad(&body_aad_buf[..body_read])?;

    let mut old_wrap = vec![0u8; WRAP_SECTION_BYTES];
    let wrap_read = read_up_to(reader, &mut old_wrap)
        .map_err(|err| FileCliError::from_io("failed to read .dbf wrap section", err))?;
    if wrap_read != WRAP_SECTION_BYTES {
        return Err(FileCliError::auth_failed(
            "rewrap authentication failed: truncated recipient wrap section",
        ));
    }

    let dek = unwrap_dek_for_identity(&body_desc, &old_wrap, old_identity)?;
    let new_wrap = wrap_dek_for_recipient(&body_desc, new_recipient, &dek)?;
    drop(dek);

    writer
        .write_all(&body_desc.raw)
        .and_then(|()| writer.write_all(&new_wrap))
        .map_err(|err| FileCliError::from_io("failed to write re-wrapped .dbf header", err))?;

    let mut copy_buf = vec![0u8; DBF_CHUNK_SIZE as usize];
    let mut bulk_body_bytes: u64 = 0;
    let mut body_hasher = Sha3_256::default();

    loop {
        let n = read_up_to(reader, &mut copy_buf)
            .map_err(|err| FileCliError::from_io("failed to copy encrypted bulk body", err))?;
        if n == 0 {
            break;
        }
        Digest::update(&mut body_hasher, &copy_buf[..n]);
        writer
            .write_all(&copy_buf[..n])
            .map_err(|err| FileCliError::from_io("failed to write copied bulk body", err))?;
        bulk_body_bytes = bulk_body_bytes
            .checked_add(n as u64)
            .ok_or_else(|| FileCliError::invalid_input("bulk body byte count overflow"))?;
    }

    if bulk_body_bytes < CHUNK_OVERHEAD_BYTES as u64 {
        return Err(FileCliError::auth_failed(
            "rewrap rejected: source .dbf lacks a valid encrypted chunk body",
        ));
    }

    let digest = body_hasher.finalize();
    let mut bulk_body_sha3_256 = [0u8; 32];
    bulk_body_sha3_256.copy_from_slice(&digest);

    Ok(RewrapSummary {
        body_id: body_desc.body_id,
        old_recipient_pk_fingerprint: old_identity.public_key.fingerprint,
        new_recipient_pk_fingerprint: new_recipient.fingerprint,
        bulk_body_bytes,
        bulk_body_sha3_256,
        output_file_bytes: DBF_HEADER_BYTES as u64 + bulk_body_bytes,
    })
}

/// Execute `O(1)` header-only `rewrap` (`SPEC-Sec.6.3`) copying bulk encrypted chunks verbatim on disk.
pub fn rewrap_file(
    in_path: &Path,
    out_path: &Path,
    old_identity: &UnlockedIdentity,
    new_recipient: &RecipientPublicKey,
) -> Result<RewrapSummary, FileCliError> {
    let in_file = File::open(in_path)
        .map_err(|err| FileCliError::from_io("failed to open source .dbf file for rewrap", err))?;
    let mut reader = BufReader::new(in_file);

    let (guard, stage_file) = StagingFileGuard::create_sibling(out_path)?;
    let mut writer = BufWriter::new(stage_file);
    let summary = rewrap_stream(&mut reader, &mut writer, old_identity, new_recipient)?;

    let stage_file = writer.into_inner().map_err(|err| {
        FileCliError::from_io("failed to flush re-wrapped staging file", err.into_error())
    })?;
    stage_file
        .sync_all()
        .map_err(|err| FileCliError::from_io("failed to sync re-wrapped staging file", err))?;
    drop(stage_file);
    drop(reader);
    guard.commit(out_path)?;
    Ok(summary)
}
