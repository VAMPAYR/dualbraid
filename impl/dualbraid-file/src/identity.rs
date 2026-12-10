//! Persistent encrypted seed-only `.dbid` identity and `.dbpub` recipient key files (`SPEC-Sec.5.3`, `DEC-016`).
//!
//! `.dbid` stores strictly the `128 B` concatenated seed tuple
//! `x25519_sk (32 B) || mlkem_seed (64 B) || hqc_seed (32 B)` sealed under `Argon2id`
//! (`RFC 9106`, `m = 65,536 KiB`, `t = 3`, `p = 1`, DoS-bounded by `m <= 262,144 KiB`, `t <= 16`,
//! `p <= 4`) and `dualbraid_core::aead::{seal_ctx, open_ctx}` (`256`-bit `CMT-4` `CTX`).
//! `.dbpub` stores the validated public recipient tuple
//! `pk_x25519 (32 B) || pk_mlkem (1,568 B) || pk_hqc (7,237 B)` plus its `32 B` `SHAKE256`
//! fingerprint (`8,881 B` total).

use std::env;
use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::hqc256::validate_public_key as validate_hqc_pk;
use dualbraid_core::mlkem::validate_public_key as validate_mlkem_pk;
use dualbraid_core::snapshot::{
    ARGON2_MAX_M_KIB, ARGON2_MAX_P_COST, ARGON2_MAX_T_COST, ARGON2_MIN_M_KIB, ARGON2_MIN_P_COST,
    ARGON2_MIN_T_COST,
};
use dualbraid_core::types::{
    CTX_TAG_BYTES, HQC256_PK_BYTES, MLKEM1024_PK_BYTES, MessageKey, PROTOCOL_VERSION,
    ValidatedSuiteId, ValidatedX25519PublicKey,
};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::FileCliError;
use crate::static_kem::{
    MLKEM1024_SEED_BYTES, SUITE_ID_AT_REST, StaticHqc256Seed, StaticMlKem1024Seed,
    StaticX25519Secret, X25519_SEED_BYTES, fill_os_random, validate_at_rest_suite,
};

/// 8-byte magic prefix identifying an encrypted `.dbid` recipient identity file.
pub const DBID_MAGIC: &[u8; 8] = b"DBID0001";

/// 8-byte magic prefix identifying a `.dbpub` public recipient key file.
pub const DBPUB_MAGIC: &[u8; 8] = b"DBPUB001";

/// Wire format version for `.dbid` and `.dbpub` files.
pub const IDENTITY_FORMAT_VERSION: u16 = 1;

/// `Argon2id` salt length in bytes (`128` bits per `SPEC-Sec.7.4`).
pub const DBID_SALT_BYTES: usize = 16;

/// `XChaCha20` nonce length in bytes (`192` bits).
pub const DBID_NONCE_BYTES: usize = 24;

/// Exact fixed `.dbid` header length: `8 + 2 + 2 + 4 + 4 + 4 + 16 + 24 + 32 = 96 B`.
pub const DBID_HEADER_BYTES: usize = 96;

/// Exact plaintext seed payload length inside `.dbid`: `32 + 64 + 32 = 128 B`.
pub const DBID_SEED_PLAINTEXT_BYTES: usize =
    X25519_SEED_BYTES + MLKEM1024_SEED_BYTES + dualbraid_core::hqc256::HQC256_SEED_BYTES;

/// Exact total `.dbid` file size in bytes: `96 + 128 + 32 = 256 B`.
pub const DBID_TOTAL_BYTES: usize = DBID_HEADER_BYTES + DBID_SEED_PLAINTEXT_BYTES + CTX_TAG_BYTES;

/// Exact total `.dbpub` file size in bytes: `8 + 2 + 2 + 32 + 1,568 + 7,237 + 32 = 8,881 B`.
pub const DBPUB_TOTAL_BYTES: usize = 8 + 2 + 2 + 32 + MLKEM1024_PK_BYTES + HQC256_PK_BYTES + 32;

/// Domain label for the 32-byte `SHAKE256` recipient public-key fingerprint.
pub const LABEL_RECIPIENT_FP: &[u8] = b"DualBraid-File-v1-Recipient-FP";

/// Domain label for the 32-byte `.dbid` `CTX` commitment domain identifier.
pub const LABEL_IDENTITY_WRAP: &[u8] = b"DualBraid-File-v1-Identity-Wrap";

/// Absorb `LP(data) = u32_be(len(data)) || data` into a `SHAKE256` sponge.
pub(crate) fn update_lp(hasher: &mut Shake256, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(data);
}

/// Squeeze a fixed-size byte array from a finalized `SHAKE256` sponge.
pub(crate) fn squeeze_array<const N: usize>(hasher: Shake256) -> [u8; N] {
    let mut reader = hasher.finalize_xof();
    let mut out = [0u8; N];
    reader.read(&mut out);
    out
}

/// Compute the canonical 32-byte `SHAKE256` fingerprint over validated suite `0x0101` public keys.
#[must_use]
pub fn compute_recipient_fingerprint(
    pk_x25519: &ValidatedX25519PublicKey,
    pk_mlkem: &[u8; MLKEM1024_PK_BYTES],
    pk_hqc: &[u8; HQC256_PK_BYTES],
) -> [u8; 32] {
    let mut h = Shake256::default();
    update_lp(&mut h, LABEL_RECIPIENT_FP);
    h.update(&PROTOCOL_VERSION.to_be_bytes());
    h.update(&SUITE_ID_AT_REST.to_be_bytes());
    update_lp(&mut h, pk_x25519.as_bytes());
    update_lp(&mut h, pk_mlkem);
    update_lp(&mut h, pk_hqc);
    squeeze_array(h)
}

fn derive_dbid_domain_id(recipient_fp: &[u8; 32]) -> [u8; 32] {
    let mut h = Shake256::default();
    update_lp(&mut h, LABEL_IDENTITY_WRAP);
    h.update(&PROTOCOL_VERSION.to_be_bytes());
    h.update(&SUITE_ID_AT_REST.to_be_bytes());
    update_lp(&mut h, recipient_fp);
    squeeze_array(h)
}

/// Validated `.dbpub` public recipient key bundle for suite `0x0101`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientPublicKey {
    /// Immutable validated suite (`0x0101`).
    pub suite_id: ValidatedSuiteId,
    /// Canonical torsion-free `X25519` public key (`32 B`).
    pub pk_x25519: ValidatedX25519PublicKey,
    /// Validated FIPS 203 `ML-KEM-1024` public key (`1,568 B`).
    pub pk_mlkem: Box<[u8; MLKEM1024_PK_BYTES]>,
    /// Validated OQS Round 4 `HQC-256` public key (`7,237 B`).
    pub pk_hqc: Box<[u8; HQC256_PK_BYTES]>,
    /// Canonical 32-byte `SHAKE256` fingerprint.
    pub fingerprint: [u8; 32],
}

impl RecipientPublicKey {
    /// Serialize the validated recipient bundle to exact `8,881 B` `.dbpub` bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DBPUB_TOTAL_BYTES);
        out.extend_from_slice(DBPUB_MAGIC);
        out.extend_from_slice(&IDENTITY_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&self.suite_id.as_u16().to_be_bytes());
        out.extend_from_slice(self.pk_x25519.as_bytes());
        out.extend_from_slice(&*self.pk_mlkem);
        out.extend_from_slice(&*self.pk_hqc);
        out.extend_from_slice(&self.fingerprint);
        out
    }

    /// Parse and cryptographically validate a `.dbpub` recipient key blob (`8,881 B`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FileCliError> {
        if bytes.len() < 12 {
            return Err(FileCliError::invalid_input(
                "truncated .dbpub recipient file: header requires at least 12 bytes",
            ));
        }
        if &bytes[0..8] != DBPUB_MAGIC {
            return Err(FileCliError::invalid_input(
                "invalid .dbpub magic header: expected DBPUB001",
            ));
        }
        let version = u16::from_be_bytes([bytes[8], bytes[9]]);
        if version != IDENTITY_FORMAT_VERSION {
            return Err(FileCliError::invalid_input(format!(
                "unsupported .dbpub format version {version}: expected {IDENTITY_FORMAT_VERSION}"
            )));
        }
        let raw_suite = u16::from_be_bytes([bytes[10], bytes[11]]);
        let suite_id = validate_at_rest_suite(raw_suite)?;

        if bytes.len() != DBPUB_TOTAL_BYTES {
            return Err(FileCliError::invalid_input(format!(
                "invalid .dbpub length {}: expected exact {DBPUB_TOTAL_BYTES} bytes",
                bytes.len()
            )));
        }

        let off_x = 12;
        let off_ml = off_x + 32;
        let off_hqc = off_ml + MLKEM1024_PK_BYTES;
        let off_fp = off_hqc + HQC256_PK_BYTES;

        let pk_x25519 = ValidatedX25519PublicKey::try_from(&bytes[off_x..off_ml])
            .map_err(|err| FileCliError::from_core("invalid X25519 public key in .dbpub", err))?;
        let mlkem_arr = validate_mlkem_pk(&bytes[off_ml..off_hqc]).map_err(|err| {
            FileCliError::from_core("invalid ML-KEM-1024 public key in .dbpub", err)
        })?;
        let pk_hqc = validate_hqc_pk(&bytes[off_hqc..off_fp])
            .map_err(|err| FileCliError::from_core("invalid HQC-256 public key in .dbpub", err))?;

        let mut stored_fp = [0u8; 32];
        stored_fp.copy_from_slice(&bytes[off_fp..DBPUB_TOTAL_BYTES]);
        let expected_fp = compute_recipient_fingerprint(&pk_x25519, &mlkem_arr, &pk_hqc);
        if !bool::from(stored_fp.ct_eq(&expected_fp)) {
            return Err(FileCliError::invalid_input(
                "recipient .dbpub SHAKE256 fingerprint mismatch",
            ));
        }

        Ok(Self {
            suite_id,
            pk_x25519,
            pk_mlkem: Box::new(mlkem_arr),
            pk_hqc,
            fingerprint: stored_fp,
        })
    }
}

/// Unauthenticated structural metadata extracted from a `.dbid` header for `inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbidHeaderInfo {
    /// Format version (`1`).
    pub version: u16,
    /// Validated at-rest suite (`0x0101`).
    pub suite_id: ValidatedSuiteId,
    /// `Argon2id` memory cost in `KiB`.
    pub argon2_m_kib: u32,
    /// `Argon2id` iteration cost.
    pub argon2_t_cost: u32,
    /// `Argon2id` parallelism lanes.
    pub argon2_p_cost: u32,
    /// Bound 32-byte recipient public-key fingerprint.
    pub recipient_pk_fingerprint: [u8; 32],
}

/// Unlocked persistent seed-only recipient identity for suite `0x0101`.
///
/// All secret seeds zeroize automatically on drop via `ZeroizeOnDrop`.
pub struct UnlockedIdentity {
    /// Static `X25519` secret scalar (`32 B`).
    pub x25519_sk: StaticX25519Secret,
    /// Seed-only `ML-KEM-1024` secret seed (`64 B`).
    pub mlkem_seed: StaticMlKem1024Seed,
    /// Seed-only `HQC-256` secret seed (`32 B`).
    pub hqc_seed: StaticHqc256Seed,
    /// Derived and validated public recipient key bundle.
    pub public_key: RecipientPublicKey,
}

impl UnlockedIdentity {
    /// Generate a fresh suite `0x0101` recipient identity exclusively from the OS CSPRNG.
    pub fn generate() -> Result<Self, FileCliError> {
        let x25519_sk = StaticX25519Secret::generate()?;
        let mlkem_seed = StaticMlKem1024Seed::generate()?;
        let hqc_seed = StaticHqc256Seed::generate()?;
        Self::from_seeds(x25519_sk, mlkem_seed, hqc_seed)
    }

    /// Reconstruct an unlocked identity from seed components, deriving and validating all public keys.
    pub fn from_seeds(
        x25519_sk: StaticX25519Secret,
        mlkem_seed: StaticMlKem1024Seed,
        hqc_seed: StaticHqc256Seed,
    ) -> Result<Self, FileCliError> {
        let pk_x25519 = x25519_sk.public_key()?;
        let pk_mlkem_arr = mlkem_seed.derive_public_key();
        let pk_mlkem_valid = validate_mlkem_pk(&pk_mlkem_arr).map_err(|err| {
            FileCliError::from_core("derived ML-KEM-1024 public key failed validation", err)
        })?;
        let pk_hqc = hqc_seed.derive_public_key()?;
        let fingerprint = compute_recipient_fingerprint(&pk_x25519, &pk_mlkem_valid, &pk_hqc);

        let public_key = RecipientPublicKey {
            suite_id: ValidatedSuiteId::HQC256,
            pk_x25519,
            pk_mlkem: Box::new(pk_mlkem_valid),
            pk_hqc,
            fingerprint,
        };
        Ok(Self {
            x25519_sk,
            mlkem_seed,
            hqc_seed,
            public_key,
        })
    }

    /// Seal the `128 B` seed tuple into an `Argon2id` + 256-bit `CMT-4` `CTX` `.dbid` file (`256 B`).
    pub fn seal_dbid(&self, passphrase: &[u8]) -> Result<Vec<u8>, FileCliError> {
        if passphrase.is_empty() {
            return Err(FileCliError::invalid_input("passphrase must not be empty"));
        }
        let mut salt = [0u8; DBID_SALT_BYTES];
        let mut nonce = [0u8; DBID_NONCE_BYTES];
        fill_os_random(&mut salt)?;
        fill_os_random(&mut nonce)?;

        let mut header = [0u8; DBID_HEADER_BYTES];
        header[0..8].copy_from_slice(DBID_MAGIC);
        header[8..10].copy_from_slice(&IDENTITY_FORMAT_VERSION.to_be_bytes());
        header[10..12].copy_from_slice(&SUITE_ID_AT_REST.to_be_bytes());
        header[12..16].copy_from_slice(&ARGON2_MIN_M_KIB.to_be_bytes());
        header[16..20].copy_from_slice(&ARGON2_MIN_T_COST.to_be_bytes());
        header[20..24].copy_from_slice(&ARGON2_MIN_P_COST.to_be_bytes());
        header[24..40].copy_from_slice(&salt);
        header[40..64].copy_from_slice(&nonce);
        header[64..96].copy_from_slice(&self.public_key.fingerprint);

        let mut plaintext_seeds = Zeroizing::new([0u8; DBID_SEED_PLAINTEXT_BYTES]);
        plaintext_seeds[0..32].copy_from_slice(self.x25519_sk.as_bytes());
        plaintext_seeds[32..96].copy_from_slice(self.mlkem_seed.as_bytes());
        plaintext_seeds[96..128].copy_from_slice(self.hqc_seed.as_bytes());

        let key = derive_dbid_wrapping_key(
            passphrase,
            &salt,
            ARGON2_MIN_M_KIB,
            ARGON2_MIN_T_COST,
            ARGON2_MIN_P_COST,
        )?;
        let domain_id = derive_dbid_domain_id(&self.public_key.fingerprint);
        let (ciphertext, ctx_tag) = seal_ctx(
            ValidatedSuiteId::HQC256,
            &domain_id,
            key,
            &nonce,
            &header,
            &*plaintext_seeds,
        )
        .map_err(|err| FileCliError::from_core("failed to seal .dbid identity", err))?;

        let mut blob = Vec::with_capacity(DBID_TOTAL_BYTES);
        blob.extend_from_slice(&header);
        blob.extend_from_slice(&ciphertext);
        blob.extend_from_slice(&ctx_tag);
        Ok(blob)
    }

    /// Authenticate and decrypt a `.dbid` file using the supplied passphrase, enforcing strict
    /// suite policy and `Argon2id` DoS bounds prior to key derivation.
    pub fn open_dbid(blob: &[u8], passphrase: &[u8]) -> Result<Self, FileCliError> {
        if passphrase.is_empty() {
            return Err(FileCliError::invalid_input("passphrase must not be empty"));
        }
        let info = inspect_dbid_header(blob)?;

        let header = &blob[..DBID_HEADER_BYTES];
        let mut salt = [0u8; DBID_SALT_BYTES];
        salt.copy_from_slice(&header[24..40]);
        let mut nonce = [0u8; DBID_NONCE_BYTES];
        nonce.copy_from_slice(&header[40..64]);

        let ct_end = DBID_HEADER_BYTES + DBID_SEED_PLAINTEXT_BYTES;
        let ciphertext = &blob[DBID_HEADER_BYTES..ct_end];
        let mut ctx_tag = [0u8; CTX_TAG_BYTES];
        ctx_tag.copy_from_slice(&blob[ct_end..DBID_TOTAL_BYTES]);

        let key = derive_dbid_wrapping_key(
            passphrase,
            &salt,
            info.argon2_m_kib,
            info.argon2_t_cost,
            info.argon2_p_cost,
        )?;
        let domain_id = derive_dbid_domain_id(&info.recipient_pk_fingerprint);
        let opened = open_ctx(
            info.suite_id,
            &domain_id,
            key,
            &nonce,
            header,
            ciphertext,
            &ctx_tag,
        )
        .map_err(|_| {
            FileCliError::auth_failed(
                "failed to unlock .dbid identity: wrong passphrase or tampered identity file",
            )
        })?;
        let plaintext = Zeroizing::new(opened);

        if plaintext.len() != DBID_SEED_PLAINTEXT_BYTES {
            return Err(FileCliError::auth_failed(
                "decrypted .dbid seed payload length mismatch",
            ));
        }

        let mut x_bytes = [0u8; 32];
        let mut ml_bytes = [0u8; 64];
        let mut hqc_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&plaintext[0..32]);
        ml_bytes.copy_from_slice(&plaintext[32..96]);
        hqc_bytes.copy_from_slice(&plaintext[96..128]);

        let x25519_sk = StaticX25519Secret::from_seed_bytes(x_bytes);
        let mlkem_seed = StaticMlKem1024Seed::from_seed_bytes(ml_bytes);
        let hqc_seed = StaticHqc256Seed::from_seed_bytes(hqc_bytes);
        x_bytes.zeroize();
        ml_bytes.zeroize();
        hqc_bytes.zeroize();

        let unlocked = Self::from_seeds(x25519_sk, mlkem_seed, hqc_seed)?;
        if !bool::from(
            unlocked
                .public_key
                .fingerprint
                .ct_eq(&info.recipient_pk_fingerprint),
        ) {
            return Err(FileCliError::auth_failed(
                "decrypted .dbid seed tuple does not match bound recipient fingerprint",
            ));
        }
        Ok(unlocked)
    }
}

/// Validate `.dbid` header framing, suite policy, and `Argon2id` DoS bounds without touching secrets.
pub fn inspect_dbid_header(blob: &[u8]) -> Result<DbidHeaderInfo, FileCliError> {
    if blob.len() < 12 {
        return Err(FileCliError::invalid_input(
            "truncated .dbid identity file: header requires at least 12 bytes",
        ));
    }
    if &blob[0..8] != DBID_MAGIC {
        return Err(FileCliError::invalid_input(
            "invalid .dbid magic header: expected DBID0001",
        ));
    }
    let version = u16::from_be_bytes([blob[8], blob[9]]);
    if version != IDENTITY_FORMAT_VERSION {
        return Err(FileCliError::invalid_input(format!(
            "unsupported .dbid format version {version}: expected {IDENTITY_FORMAT_VERSION}"
        )));
    }
    let raw_suite = u16::from_be_bytes([blob[10], blob[11]]);
    let suite_id = validate_at_rest_suite(raw_suite)?;

    if blob.len() != DBID_TOTAL_BYTES {
        return Err(FileCliError::invalid_input(format!(
            "invalid .dbid length {}: expected exact {DBID_TOTAL_BYTES} bytes",
            blob.len()
        )));
    }

    let argon2_m_kib = u32::from_be_bytes([blob[12], blob[13], blob[14], blob[15]]);
    let argon2_t_cost = u32::from_be_bytes([blob[16], blob[17], blob[18], blob[19]]);
    let argon2_p_cost = u32::from_be_bytes([blob[20], blob[21], blob[22], blob[23]]);
    validate_argon2_params(argon2_m_kib, argon2_t_cost, argon2_p_cost)?;

    let mut recipient_pk_fingerprint = [0u8; 32];
    recipient_pk_fingerprint.copy_from_slice(&blob[64..96]);

    Ok(DbidHeaderInfo {
        version,
        suite_id,
        argon2_m_kib,
        argon2_t_cost,
        argon2_p_cost,
        recipient_pk_fingerprint,
    })
}

/// Enforce `SPEC-Sec.7.4` minimum work factors and upper DoS ceilings before allocating `Argon2id`.
pub fn validate_argon2_params(m_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), FileCliError> {
    if !(ARGON2_MIN_M_KIB..=ARGON2_MAX_M_KIB).contains(&m_kib) {
        return Err(FileCliError::invalid_input(format!(
            "Argon2id memory cost m={m_kib} KiB violates bounds [{ARGON2_MIN_M_KIB}, {ARGON2_MAX_M_KIB}] KiB"
        )));
    }
    if !(ARGON2_MIN_T_COST..=ARGON2_MAX_T_COST).contains(&t_cost) {
        return Err(FileCliError::invalid_input(format!(
            "Argon2id iteration cost t={t_cost} violates bounds [{ARGON2_MIN_T_COST}, {ARGON2_MAX_T_COST}]"
        )));
    }
    if !(ARGON2_MIN_P_COST..=ARGON2_MAX_P_COST).contains(&p_cost) {
        return Err(FileCliError::invalid_input(format!(
            "Argon2id parallelism p={p_cost} violates bounds [{ARGON2_MIN_P_COST}, {ARGON2_MAX_P_COST}]"
        )));
    }
    Ok(())
}

/// Derive a single-use 32-byte wrapping key from `(passphrase, salt)` using `Argon2id` (`RFC 9106`).
pub fn derive_dbid_wrapping_key(
    passphrase: &[u8],
    salt: &[u8; DBID_SALT_BYTES],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<MessageKey, FileCliError> {
    validate_argon2_params(m_kib, t_cost, p_cost)?;
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|_| FileCliError::invalid_input("invalid Argon2id parameter combination"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key_bytes)
        .map_err(|_| FileCliError::auth_failed("Argon2id key derivation failed"))?;
    Ok(MessageKey::from_bytes(*key_bytes))
}

/// Load a non-empty passphrase from either `--passphrase-file` or `--passphrase-env`.
///
/// For `--passphrase-file`, strips at most one trailing `\r\n` or `\n` line terminator so standard
/// UTF-8 passphrase files behave predictably across Windows and POSIX hosts.
pub fn load_passphrase(
    passphrase_file: Option<&Path>,
    passphrase_env: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, FileCliError> {
    match (passphrase_file, passphrase_env) {
        (Some(path), None) => {
            let mut raw = fs::read(path)
                .map_err(|err| FileCliError::from_io("failed to read passphrase file", err))?;
            if raw.ends_with(b"\n") {
                raw.pop();
                if raw.ends_with(b"\r") {
                    raw.pop();
                }
            }
            let secret = Zeroizing::new(raw);
            if secret.is_empty() {
                return Err(FileCliError::invalid_input(
                    "passphrase file contains an empty passphrase",
                ));
            }
            Ok(secret)
        }
        (None, Some(var_name)) => {
            let val = env::var(var_name).map_err(|_| {
                FileCliError::invalid_input(format!(
                    "passphrase environment variable '{var_name}' is not set or not valid UTF-8"
                ))
            })?;
            let secret = Zeroizing::new(val.into_bytes());
            if secret.is_empty() {
                return Err(FileCliError::invalid_input(format!(
                    "passphrase environment variable '{var_name}' is empty"
                )));
            }
            Ok(secret)
        }
        _ => Err(FileCliError::new(
            crate::error::ExitCode::Usage,
            "provide exactly one of --passphrase-file or --passphrase-env",
        )),
    }
}
