//! Command handlers, `dualbraid-file-v1` JSON schemas, and live cryptographic self-tests (`DEC-016`).

use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::Path;

use dualbraid_core::hqc256::encapsulate as hqc256_encapsulate;
use dualbraid_core::mlkem::encapsulate as mlkem1024_encapsulate;
use dualbraid_core::snapshot::{
    ARGON2_MAX_M_KIB, ARGON2_MAX_P_COST, ARGON2_MAX_T_COST, ARGON2_MIN_M_KIB, ARGON2_MIN_P_COST,
    ARGON2_MIN_T_COST,
};
use dualbraid_core::types::{HQC256_PK_BYTES, MLKEM1024_PK_BYTES, ValidatedX25519PublicKey};
use serde::Serialize;

use crate::envelope::{
    BODY_AAD_BYTES, CHUNK_OVERHEAD_BYTES, DBF_CHUNK_SIZE, DBF_HEADER_BYTES, DBF_MAGIC,
    PRE_HARVEST_ONLY_WARNING, decrypt_file, decrypt_stream, encode_body_aad, encrypt_file,
    encrypt_stream, inspect_dbf_file, open_chunk, parse_body_aad, rewrap_file, rewrap_stream,
    seal_chunk, write_atomic_bytes,
};
use crate::error::{ExitCode, FileCliError};
use crate::identity::{
    DBID_MAGIC, DBID_TOTAL_BYTES, DBPUB_MAGIC, DBPUB_TOTAL_BYTES, RecipientPublicKey,
    UnlockedIdentity, inspect_dbid_header, load_passphrase,
};
use crate::static_kem::{
    SUITE_ID_AT_REST, SUITE_NAME_AT_REST, StaticHqc256Seed, StaticMlKem1024Seed,
    parse_at_rest_suite_arg, validate_at_rest_suite,
};

/// Machine-readable JSON schema identifier for all `dualbraid-file` subcommands.
pub const FILE_CLI_SCHEMA_VERSION: &str = "dualbraid-file-v1";

/// Explicit non-novel engineering utility and research prototype warning (`DIR-003`, `DEC-006`).
pub const UTILITY_RESEARCH_PROTOTYPE_NOTICE: &str = "NON-NOVEL ENGINEERING UTILITY & RESEARCH PROTOTYPE WARNING (DIR-003, DEC-006): dualbraid-file is a non-novel engineering utility composing peer-reviewed post-quantum at-rest primitives (X25519, ML-KEM-1024, HQC-256, SHAKE256, FLOE two-pass SIV, 256-bit CMT-4 CTX, Argon2id) under DualBraid v1.1 SPEC-Sec.5.3 and SPEC-Sec.6.3. It is a research prototype and is prohibited for production secrets prior to independent external cryptographic audit.";

/// Format an exact byte count as a binary `KiB` string rounded half-to-even to 2 decimal places
/// using strictly integer arithmetic (`0` floating-point types).
#[must_use]
pub fn format_kib_integer(bytes: u64) -> String {
    let num = u128::from(bytes) * 100u128;
    let q = num / 1024u128;
    let r = num % 1024u128;
    let rounded = if r > 512 || (r == 512 && (q & 1) == 1) {
        q + 1
    } else {
        q
    };
    let whole = rounded / 100u128;
    let frac = rounded % 100u128;
    format!("{whole}.{frac:02}")
}

fn to_pretty_json<T: Serialize>(value: &T) -> Result<String, FileCliError> {
    serde_json::to_string_pretty(value)
        .map_err(|err| FileCliError::invalid_input(format!("JSON serialization failed: {err}")))
}

#[derive(Debug, Serialize)]
struct KeygenOutput {
    schema_version: &'static str,
    command: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    suite_id_hex: String,
    suite_name: &'static str,
    recipient_pk_fingerprint_hex: String,
    identity_bytes: usize,
    identity_kib: String,
    public_key_bytes: usize,
    public_key_kib: String,
    argon2_m_kib: u32,
    argon2_t_cost: u32,
    argon2_p_cost: u32,
}

#[derive(Debug, Serialize)]
struct EncryptOutput {
    schema_version: &'static str,
    command: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    suite_id_hex: String,
    body_id_hex: String,
    recipient_pk_fingerprint_hex: String,
    plaintext_bytes: u64,
    ciphertext_bytes: u64,
    ciphertext_kib: String,
    header_bytes: usize,
    chunk_size: u32,
    chunk_count: u64,
}

#[derive(Debug, Serialize)]
struct DecryptOutput {
    schema_version: &'static str,
    command: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    suite_id_hex: String,
    body_id_hex: String,
    recipient_pk_fingerprint_hex: String,
    plaintext_bytes: u64,
    ciphertext_bytes: u64,
    chunk_size: u32,
    chunk_count: u64,
    authenticated: bool,
}

#[derive(Debug, Serialize)]
struct InspectDbfOutput {
    schema_version: &'static str,
    command: &'static str,
    artifact_type: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    version: u16,
    suite_id_hex: String,
    chunk_size: u32,
    body_id_hex: String,
    recipient_pk_fingerprint_hex: String,
    ek_x25519_hex: String,
    total_file_bytes: u64,
    total_file_kib: String,
    header_bytes: usize,
    bulk_body_bytes: u64,
    bulk_body_sha3_256_hex: String,
    chunk_count: u64,
    declared_plaintext_bytes: u64,
}

#[derive(Debug, Serialize)]
struct InspectDbpubOutput {
    schema_version: &'static str,
    command: &'static str,
    artifact_type: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    version: u16,
    suite_id_hex: String,
    recipient_pk_fingerprint_hex: String,
    pk_x25519_hex: String,
    pk_mlkem_bytes: usize,
    pk_hqc_bytes: usize,
    total_file_bytes: usize,
    total_file_kib: String,
}

#[derive(Debug, Serialize)]
struct InspectDbidOutput {
    schema_version: &'static str,
    command: &'static str,
    artifact_type: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    version: u16,
    suite_id_hex: String,
    recipient_pk_fingerprint_hex: String,
    argon2_m_kib: u32,
    argon2_t_cost: u32,
    argon2_p_cost: u32,
    total_file_bytes: usize,
    total_file_kib: String,
}

#[derive(Debug, Serialize)]
struct RewrapOutput {
    schema_version: &'static str,
    command: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    suite_id_hex: String,
    body_id_hex: String,
    old_recipient_pk_fingerprint_hex: String,
    new_recipient_pk_fingerprint_hex: String,
    header_only_rewrap: bool,
    bulk_body_bytes: u64,
    bulk_body_sha3_256_hex: String,
    output_file_bytes: u64,
    output_file_kib: String,
    pre_harvest_only_warning: &'static str,
}

#[derive(Debug, Serialize)]
struct SelfTestCheckResult {
    name: &'static str,
    passed: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct SelfTestOutput {
    schema_version: &'static str,
    command: &'static str,
    research_prototype: bool,
    non_novel_engineering_utility: bool,
    notice: &'static str,
    all_passed: bool,
    passed_checks: usize,
    total_checks: usize,
    checks: Vec<SelfTestCheckResult>,
}

/// Execute `dualbraid-file keygen`.
pub fn run_keygen(
    suite_raw: &str,
    identity_out: &Path,
    public_out: &Path,
    passphrase_file: Option<&Path>,
    passphrase_env: Option<&str>,
    json_mode: bool,
) -> Result<String, FileCliError> {
    let suite_id = parse_at_rest_suite_arg(suite_raw)?;
    let passphrase = load_passphrase(passphrase_file, passphrase_env)?;

    let identity = UnlockedIdentity::generate()?;
    let dbid_bytes = identity.seal_dbid(&passphrase)?;
    let dbpub_bytes = identity.public_key.to_bytes();

    write_atomic_bytes(identity_out, &dbid_bytes)?;
    write_atomic_bytes(public_out, &dbpub_bytes)?;

    let out = KeygenOutput {
        schema_version: FILE_CLI_SCHEMA_VERSION,
        command: "keygen",
        research_prototype: true,
        non_novel_engineering_utility: true,
        notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
        suite_id_hex: format!("0x{:04X}", suite_id.as_u16()),
        suite_name: SUITE_NAME_AT_REST,
        recipient_pk_fingerprint_hex: hex::encode(identity.public_key.fingerprint),
        identity_bytes: dbid_bytes.len(),
        identity_kib: format_kib_integer(dbid_bytes.len() as u64),
        public_key_bytes: dbpub_bytes.len(),
        public_key_kib: format_kib_integer(dbpub_bytes.len() as u64),
        argon2_m_kib: ARGON2_MIN_M_KIB,
        argon2_t_cost: ARGON2_MIN_T_COST,
        argon2_p_cost: ARGON2_MIN_P_COST,
    };

    if json_mode {
        to_pretty_json(&out)
    } else {
        Ok(format!(
            "{UTILITY_RESEARCH_PROTOTYPE_NOTICE}\nsuite={} ({})\nrecipient_pk_fingerprint={}\nidentity_bytes={} ({} KiB)\npublic_key_bytes={} ({} KiB)\nargon2id=m:{}KiB,t:{},p:{}",
            out.suite_id_hex,
            out.suite_name,
            out.recipient_pk_fingerprint_hex,
            out.identity_bytes,
            out.identity_kib,
            out.public_key_bytes,
            out.public_key_kib,
            out.argon2_m_kib,
            out.argon2_t_cost,
            out.argon2_p_cost,
        ))
    }
}

/// Execute `dualbraid-file encrypt`.
pub fn run_encrypt(
    recipient_path: &Path,
    in_path: &Path,
    out_path: &Path,
    json_mode: bool,
) -> Result<String, FileCliError> {
    let dbpub_bytes = fs::read(recipient_path)
        .map_err(|err| FileCliError::from_io("failed to read .dbpub recipient file", err))?;
    let recipient = RecipientPublicKey::from_bytes(&dbpub_bytes)?;
    let summary = encrypt_file(in_path, out_path, &recipient)?;

    let out = EncryptOutput {
        schema_version: FILE_CLI_SCHEMA_VERSION,
        command: "encrypt",
        research_prototype: true,
        non_novel_engineering_utility: true,
        notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
        suite_id_hex: format!("0x{:04X}", SUITE_ID_AT_REST),
        body_id_hex: hex::encode(summary.body_id),
        recipient_pk_fingerprint_hex: hex::encode(summary.recipient_pk_fingerprint),
        plaintext_bytes: summary.plaintext_bytes,
        ciphertext_bytes: summary.ciphertext_bytes,
        ciphertext_kib: format_kib_integer(summary.ciphertext_bytes),
        header_bytes: DBF_HEADER_BYTES,
        chunk_size: summary.chunk_size,
        chunk_count: summary.chunk_count,
    };

    if json_mode {
        to_pretty_json(&out)
    } else {
        Ok(format!(
            "{UTILITY_RESEARCH_PROTOTYPE_NOTICE}\nsuite={}\nbody_id={}\nrecipient_pk_fingerprint={}\nplaintext_bytes={}\nciphertext_bytes={} ({} KiB)\nchunk_count={} chunk_size={}",
            out.suite_id_hex,
            out.body_id_hex,
            out.recipient_pk_fingerprint_hex,
            out.plaintext_bytes,
            out.ciphertext_bytes,
            out.ciphertext_kib,
            out.chunk_count,
            out.chunk_size,
        ))
    }
}

/// Execute `dualbraid-file decrypt`.
pub fn run_decrypt(
    identity_path: &Path,
    in_path: &Path,
    out_path: &Path,
    passphrase_file: Option<&Path>,
    passphrase_env: Option<&str>,
    json_mode: bool,
) -> Result<String, FileCliError> {
    let passphrase = load_passphrase(passphrase_file, passphrase_env)?;
    let dbid_bytes = fs::read(identity_path)
        .map_err(|err| FileCliError::from_io("failed to read .dbid identity file", err))?;
    let identity = UnlockedIdentity::open_dbid(&dbid_bytes, &passphrase)?;
    let summary = decrypt_file(in_path, out_path, &identity)?;

    let out = DecryptOutput {
        schema_version: FILE_CLI_SCHEMA_VERSION,
        command: "decrypt",
        research_prototype: true,
        non_novel_engineering_utility: true,
        notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
        suite_id_hex: format!("0x{:04X}", SUITE_ID_AT_REST),
        body_id_hex: hex::encode(summary.body_id),
        recipient_pk_fingerprint_hex: hex::encode(summary.recipient_pk_fingerprint),
        plaintext_bytes: summary.plaintext_bytes,
        ciphertext_bytes: summary.ciphertext_bytes,
        chunk_size: summary.chunk_size,
        chunk_count: summary.chunk_count,
        authenticated: true,
    };

    if json_mode {
        to_pretty_json(&out)
    } else {
        Ok(format!(
            "{UTILITY_RESEARCH_PROTOTYPE_NOTICE}\nsuite={}\nbody_id={}\nrecipient_pk_fingerprint={}\nplaintext_bytes={}\nciphertext_bytes={}\nchunk_count={} authenticated=true",
            out.suite_id_hex,
            out.body_id_hex,
            out.recipient_pk_fingerprint_hex,
            out.plaintext_bytes,
            out.ciphertext_bytes,
            out.chunk_count,
        ))
    }
}

/// Execute `dualbraid-file inspect` over `.dbf`, `.dbpub`, or `.dbid` files without secrets.
pub fn run_inspect(in_path: &Path, json_mode: bool) -> Result<String, FileCliError> {
    let mut file = File::open(in_path)
        .map_err(|err| FileCliError::from_io("failed to open file for inspection", err))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).map_err(|_| {
        FileCliError::invalid_input("file is shorter than 8-byte DualBraid magic header")
    })?;
    drop(file);

    if &magic == DBF_MAGIC {
        let info = inspect_dbf_file(in_path)?;
        let out = InspectDbfOutput {
            schema_version: FILE_CLI_SCHEMA_VERSION,
            command: "inspect",
            artifact_type: "dbf",
            research_prototype: true,
            non_novel_engineering_utility: true,
            notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
            version: info.version,
            suite_id_hex: format!("0x{:04X}", info.suite_id.as_u16()),
            chunk_size: info.chunk_size,
            body_id_hex: hex::encode(info.body_id),
            recipient_pk_fingerprint_hex: hex::encode(info.recipient_pk_fingerprint),
            ek_x25519_hex: hex::encode(info.ek_x25519),
            total_file_bytes: info.total_file_bytes,
            total_file_kib: format_kib_integer(info.total_file_bytes),
            header_bytes: info.header_bytes,
            bulk_body_bytes: info.bulk_body_bytes,
            bulk_body_sha3_256_hex: hex::encode(info.bulk_body_sha3_256),
            chunk_count: info.chunk_count,
            declared_plaintext_bytes: info.declared_plaintext_bytes,
        };
        if json_mode {
            to_pretty_json(&out)
        } else {
            Ok(format!(
                "{UTILITY_RESEARCH_PROTOTYPE_NOTICE}\nartifact_type=dbf version={} suite={}\nbody_id={}\nrecipient_pk_fingerprint={}\nchunk_count={} chunk_size={} declared_plaintext_bytes={}\ntotal_file_bytes={} ({} KiB) bulk_body_bytes={}\nbulk_body_sha3_256={}",
                out.version,
                out.suite_id_hex,
                out.body_id_hex,
                out.recipient_pk_fingerprint_hex,
                out.chunk_count,
                out.chunk_size,
                out.declared_plaintext_bytes,
                out.total_file_bytes,
                out.total_file_kib,
                out.bulk_body_bytes,
                out.bulk_body_sha3_256_hex,
            ))
        }
    } else if &magic == DBPUB_MAGIC {
        let bytes = fs::read(in_path)
            .map_err(|err| FileCliError::from_io("failed to read .dbpub file", err))?;
        let pk = RecipientPublicKey::from_bytes(&bytes)?;
        let out = InspectDbpubOutput {
            schema_version: FILE_CLI_SCHEMA_VERSION,
            command: "inspect",
            artifact_type: "dbpub",
            research_prototype: true,
            non_novel_engineering_utility: true,
            notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
            version: crate::identity::IDENTITY_FORMAT_VERSION,
            suite_id_hex: format!("0x{:04X}", pk.suite_id.as_u16()),
            recipient_pk_fingerprint_hex: hex::encode(pk.fingerprint),
            pk_x25519_hex: hex::encode(pk.pk_x25519.as_bytes()),
            pk_mlkem_bytes: MLKEM1024_PK_BYTES,
            pk_hqc_bytes: HQC256_PK_BYTES,
            total_file_bytes: DBPUB_TOTAL_BYTES,
            total_file_kib: format_kib_integer(DBPUB_TOTAL_BYTES as u64),
        };
        if json_mode {
            to_pretty_json(&out)
        } else {
            Ok(format!(
                "{UTILITY_RESEARCH_PROTOTYPE_NOTICE}\nartifact_type=dbpub version={} suite={}\nrecipient_pk_fingerprint={}\npk_x25519={}\ntotal_file_bytes={} ({} KiB)",
                out.version,
                out.suite_id_hex,
                out.recipient_pk_fingerprint_hex,
                out.pk_x25519_hex,
                out.total_file_bytes,
                out.total_file_kib,
            ))
        }
    } else if &magic == DBID_MAGIC {
        let bytes = fs::read(in_path)
            .map_err(|err| FileCliError::from_io("failed to read .dbid file", err))?;
        let info = inspect_dbid_header(&bytes)?;
        let out = InspectDbidOutput {
            schema_version: FILE_CLI_SCHEMA_VERSION,
            command: "inspect",
            artifact_type: "dbid",
            research_prototype: true,
            non_novel_engineering_utility: true,
            notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
            version: info.version,
            suite_id_hex: format!("0x{:04X}", info.suite_id.as_u16()),
            recipient_pk_fingerprint_hex: hex::encode(info.recipient_pk_fingerprint),
            argon2_m_kib: info.argon2_m_kib,
            argon2_t_cost: info.argon2_t_cost,
            argon2_p_cost: info.argon2_p_cost,
            total_file_bytes: DBID_TOTAL_BYTES,
            total_file_kib: format_kib_integer(DBID_TOTAL_BYTES as u64),
        };
        if json_mode {
            to_pretty_json(&out)
        } else {
            Ok(format!(
                "{UTILITY_RESEARCH_PROTOTYPE_NOTICE}\nartifact_type=dbid version={} suite={}\nrecipient_pk_fingerprint={}\nargon2id=m:{}KiB,t:{},p:{}\ntotal_file_bytes={} ({} KiB)",
                out.version,
                out.suite_id_hex,
                out.recipient_pk_fingerprint_hex,
                out.argon2_m_kib,
                out.argon2_t_cost,
                out.argon2_p_cost,
                out.total_file_bytes,
                out.total_file_kib,
            ))
        }
    } else {
        Err(FileCliError::invalid_input(
            "unrecognized DualBraid file magic: expected DBFILE01, DBPUB001, or DBID0001",
        ))
    }
}

/// Execute `dualbraid-file rewrap` (`O(1)` header-only recipient rotation).
pub fn run_rewrap(
    in_path: &Path,
    identity_path: &Path,
    to_recipient_path: &Path,
    out_path: &Path,
    passphrase_file: Option<&Path>,
    passphrase_env: Option<&str>,
    json_mode: bool,
) -> Result<String, FileCliError> {
    let passphrase = load_passphrase(passphrase_file, passphrase_env)?;
    let dbid_bytes = fs::read(identity_path)
        .map_err(|err| FileCliError::from_io("failed to read old .dbid identity file", err))?;
    let old_identity = UnlockedIdentity::open_dbid(&dbid_bytes, &passphrase)?;

    let new_dbpub_bytes = fs::read(to_recipient_path)
        .map_err(|err| FileCliError::from_io("failed to read new .dbpub recipient file", err))?;
    let new_recipient = RecipientPublicKey::from_bytes(&new_dbpub_bytes)?;

    let summary = rewrap_file(in_path, out_path, &old_identity, &new_recipient)?;
    let out = RewrapOutput {
        schema_version: FILE_CLI_SCHEMA_VERSION,
        command: "rewrap",
        research_prototype: true,
        non_novel_engineering_utility: true,
        notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
        suite_id_hex: format!("0x{:04X}", SUITE_ID_AT_REST),
        body_id_hex: hex::encode(summary.body_id),
        old_recipient_pk_fingerprint_hex: hex::encode(summary.old_recipient_pk_fingerprint),
        new_recipient_pk_fingerprint_hex: hex::encode(summary.new_recipient_pk_fingerprint),
        header_only_rewrap: true,
        bulk_body_bytes: summary.bulk_body_bytes,
        bulk_body_sha3_256_hex: hex::encode(summary.bulk_body_sha3_256),
        output_file_bytes: summary.output_file_bytes,
        output_file_kib: format_kib_integer(summary.output_file_bytes),
        pre_harvest_only_warning: PRE_HARVEST_ONLY_WARNING,
    };

    if json_mode {
        to_pretty_json(&out)
    } else {
        Ok(format!(
            "{UTILITY_RESEARCH_PROTOTYPE_NOTICE}\n{PRE_HARVEST_ONLY_WARNING}\nsuite={}\nbody_id={}\nold_recipient_pk_fingerprint={}\nnew_recipient_pk_fingerprint={}\nbulk_body_bytes={} bulk_body_sha3_256={}\noutput_file_bytes={} ({} KiB)",
            out.suite_id_hex,
            out.body_id_hex,
            out.old_recipient_pk_fingerprint_hex,
            out.new_recipient_pk_fingerprint_hex,
            out.bulk_body_bytes,
            out.bulk_body_sha3_256_hex,
            out.output_file_bytes,
            out.output_file_kib,
        ))
    }
}

fn check_suite_policy() -> Result<String, String> {
    validate_at_rest_suite(0x0101).map_err(|e| e.message)?;
    let err_102 = validate_at_rest_suite(0x0102)
        .err()
        .ok_or_else(|| "0x0102 was unexpectedly accepted".to_string())?;
    if !err_102.message.contains("SPEC-Sec.5.3") || err_102.code != ExitCode::InvalidInput {
        return Err("0x0102 rejection lacked SPEC-Sec.5.3 diagnostic".to_string());
    }
    for forbidden in [0x0000u16, 0x0001, 0x0100, 0x0103, 0xFF00, 0xFF01, 0xFFFF] {
        let err = validate_at_rest_suite(forbidden)
            .err()
            .ok_or_else(|| format!("0x{forbidden:04X} was unexpectedly accepted"))?;
        if err.code != ExitCode::InvalidInput {
            return Err(format!("0x{forbidden:04X} returned wrong exit code"));
        }
        if forbidden >= 0xFF00 && !err.message.contains("DEC-005") {
            return Err(format!("0x{forbidden:04X} lacked DEC-005 diagnostic"));
        }
    }
    Ok("0x0101 accepted; 0x0102 (SPEC-Sec.5.3), 0xFF00..=0xFFFF (DEC-005), and reserved suites rejected".to_string())
}

fn check_mlkem_cross_compat_and_implicit_reject() -> Result<String, String> {
    let seed = StaticMlKem1024Seed::generate().map_err(|e| e.message)?;
    let pk = seed.derive_public_key();
    let (ct, ss_enc) = mlkem1024_encapsulate(&pk).map_err(|e| e.to_string())?;
    let ss_dec = seed.decapsulate(&ct).map_err(|e| e.message)?;
    if *ss_dec != *ss_enc {
        return Err(
            "ML-KEM-1024 decapsulation mismatched dualbraid-core encapsulation".to_string(),
        );
    }
    let mut bad_ct = ct;
    bad_ct[777] ^= 0x01;
    let ss_rej = seed.decapsulate(&bad_ct).map_err(|e| e.message)?;
    if *ss_rej == *ss_enc {
        return Err(
            "ML-KEM-1024 corrupted ciphertext failed to trigger distinct implicit rejection"
                .to_string(),
        );
    }
    Ok(
        "ML-KEM-1024 matches dualbraid-core encapsulate and triggers distinct implicit rejection"
            .to_string(),
    )
}

fn check_hqc256_cross_compat_and_implicit_reject() -> Result<String, String> {
    let seed = StaticHqc256Seed::generate().map_err(|e| e.message)?;
    let pk = seed.derive_public_key().map_err(|e| e.message)?;
    let (ct, ss_enc) = hqc256_encapsulate(&*pk).map_err(|e| e.to_string())?;
    let ss_dec = seed.decapsulate(&*ct).map_err(|e| e.message)?;
    if *ss_dec != *ss_enc {
        return Err("HQC-256 decapsulation mismatched dualbraid-core encapsulation".to_string());
    }
    let mut bad_ct = ct;
    bad_ct[10_000] ^= 0x80;
    let ss_rej = seed.decapsulate(&*bad_ct).map_err(|e| e.message)?;
    if *ss_rej == *ss_enc {
        return Err(
            "HQC-256 corrupted ciphertext failed to trigger distinct implicit rejection"
                .to_string(),
        );
    }
    Ok(
        "HQC-256 matches dualbraid-core encapsulate and triggers distinct FO implicit rejection"
            .to_string(),
    )
}

fn check_x25519_validation() -> Result<String, String> {
    let zero_pt = [0u8; 32];
    let mut non_canon_p = [0xFFu8; 32];
    non_canon_p[0] = 0xED;
    non_canon_p[31] = 0x7F;
    let mut twist_u2 = [0u8; 32];
    twist_u2[0] = 2;
    for bad in [zero_pt, non_canon_p, twist_u2] {
        if ValidatedX25519PublicKey::try_from(bad).is_ok() {
            return Err("invalid X25519 key unexpectedly passed validation".to_string());
        }
    }
    Ok("all-zero, non-canonical u=p, and twist u=2 X25519 keys rejected".to_string())
}

fn check_dbid_argon2_and_dos_bounds() -> Result<String, String> {
    let id = UnlockedIdentity::generate().map_err(|e| e.message)?;
    let pass = b"dualbraid-selftest-passphrase-v1";
    let blob = id.seal_dbid(pass).map_err(|e| e.message)?;
    if blob.len() != DBID_TOTAL_BYTES {
        return Err("unexpected .dbid byte length".to_string());
    }
    let reopened = UnlockedIdentity::open_dbid(&blob, pass).map_err(|e| e.message)?;
    if reopened.public_key.fingerprint != id.public_key.fingerprint {
        return Err("reopened .dbid fingerprint mismatch".to_string());
    }
    if UnlockedIdentity::open_dbid(&blob, b"wrong-passphrase").is_ok() {
        return Err("wrong passphrase unexpectedly unlocked .dbid".to_string());
    }
    let mut bad_m = blob.clone();
    bad_m[12..16].copy_from_slice(&(ARGON2_MAX_M_KIB + 1).to_be_bytes());
    if UnlockedIdentity::open_dbid(&bad_m, pass).is_ok() || inspect_dbid_header(&bad_m).is_ok() {
        return Err("oversized Argon2id m_kib unexpectedly accepted".to_string());
    }
    let mut bad_t = blob.clone();
    bad_t[16..20].copy_from_slice(&(ARGON2_MAX_T_COST + 1).to_be_bytes());
    if UnlockedIdentity::open_dbid(&bad_t, pass).is_ok() || inspect_dbid_header(&bad_t).is_ok() {
        return Err("oversized Argon2id t_cost unexpectedly accepted".to_string());
    }
    let mut bad_p = blob;
    bad_p[20..24].copy_from_slice(&(ARGON2_MAX_P_COST + 1).to_be_bytes());
    if UnlockedIdentity::open_dbid(&bad_p, pass).is_ok() || inspect_dbid_header(&bad_p).is_ok() {
        return Err("oversized Argon2id p_cost unexpectedly accepted".to_string());
    }
    Ok("Argon2id .dbid roundtrip, wrong-passphrase rejection, and DoS bounds verified".to_string())
}

fn check_floe_siv_and_chunk_tamper() -> Result<String, String> {
    let id = UnlockedIdentity::generate().map_err(|e| e.message)?;
    let payloads: [Vec<u8>; 3] = [
        Vec::new(),
        vec![0x5Au8; DBF_CHUNK_SIZE as usize],
        (0..153_600usize)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect(),
    ];

    for pt in &payloads {
        let mut enc_buf = Vec::new();
        let mut r = Cursor::new(pt.as_slice());
        let es = encrypt_stream(&mut r, &mut enc_buf, &id.public_key).map_err(|e| e.message)?;
        let expected_chunks = if pt.is_empty() {
            1
        } else {
            (pt.len() as u64).div_ceil(u64::from(DBF_CHUNK_SIZE))
        };
        if es.chunk_count != expected_chunks {
            return Err("chunk count mismatch".to_string());
        }
        let mut dec_buf = Vec::new();
        let mut er = Cursor::new(enc_buf.as_slice());
        decrypt_stream(&mut er, &mut dec_buf, &id).map_err(|e| e.message)?;
        if dec_buf != *pt {
            return Err("decrypted payload mismatch".to_string());
        }

        // Verify trailing-byte rejection and truncation rejection.
        let mut extended = enc_buf.clone();
        extended.push(0x00);
        let mut sink = Vec::new();
        if decrypt_stream(&mut Cursor::new(extended.as_slice()), &mut sink, &id).is_ok() {
            return Err("trailing byte after final chunk was unexpectedly accepted".to_string());
        }
        let truncated = &enc_buf[..enc_buf.len() - 1];
        sink.clear();
        if decrypt_stream(&mut Cursor::new(truncated), &mut sink, &id).is_ok() {
            return Err("truncated .dbf was unexpectedly accepted".to_string());
        }
    }

    // Verify deterministic SIV misuse resistance directly on chunk layer.
    let body_aad = encode_body_aad(&[0x33u8; 32]);
    let desc = parse_body_aad(&body_aad).map_err(|e| e.message)?;
    let dek = [0x44u8; 32];
    let (siv_a1, ct_a1, tag_a1) =
        seal_chunk(&desc, &dek, 0, 1, b"common-prefix-alpha").map_err(|e| e.message)?;
    let (siv_a2, ct_a2, tag_a2) =
        seal_chunk(&desc, &dek, 0, 1, b"common-prefix-alpha").map_err(|e| e.message)?;
    let (siv_b, ct_b, _tag_b) =
        seal_chunk(&desc, &dek, 0, 1, b"common-prefix-bravo").map_err(|e| e.message)?;
    if siv_a1 != siv_a2 || ct_a1 != ct_a2 || tag_a1 != tag_a2 {
        return Err("SIV chunk encryption was not deterministic for identical inputs".to_string());
    }
    if siv_a1 == siv_b || ct_a1[..14] == ct_b[..14] {
        return Err("two-pass SIV leaked common plaintext prefix".to_string());
    }
    Ok("0 B, 64 KiB, and 150 KiB roundtrips, truncation/extension rejection, and SIV prefix hiding verified".to_string())
}

fn check_invisible_salamander_commitment() -> Result<String, String> {
    let body_aad = encode_body_aad(&[0x77u8; 32]);
    let desc = parse_body_aad(&body_aad).map_err(|e| e.message)?;
    let dek_1 = [0x11u8; 32];
    let dek_2 = [0x22u8; 32];
    let (siv, ct, tag) =
        seal_chunk(&desc, &dek_1, 0, 1, b"salamander-test-payload").map_err(|e| e.message)?;
    let opened = open_chunk(&desc, &dek_1, 0, 1, &siv, &ct, &tag).map_err(|e| e.message)?;
    if opened.as_slice() != b"salamander-test-payload" {
        return Err("valid key failed to open chunk".to_string());
    }
    if open_chunk(&desc, &dek_2, 0, 1, &siv, &ct, &tag).is_ok() {
        return Err("distinct DEK unexpectedly opened 256-bit CMT-4 committed chunk".to_string());
    }
    Ok(
        "256-bit CMT-4 CTX chunk commitment rejects cross-key invisible-salamander opening"
            .to_string(),
    )
}

fn check_o1_header_only_rewrap() -> Result<String, String> {
    let old_id = UnlockedIdentity::generate().map_err(|e| e.message)?;
    let new_id = UnlockedIdentity::generate().map_err(|e| e.message)?;
    let pt: Vec<u8> = (0..80_000usize)
        .map(|i| ((i * 19 + 3) & 0xFF) as u8)
        .collect();

    let mut dbf_old = Vec::new();
    encrypt_stream(
        &mut Cursor::new(pt.as_slice()),
        &mut dbf_old,
        &old_id.public_key,
    )
    .map_err(|e| e.message)?;

    let mut dbf_new = Vec::new();
    let summary = rewrap_stream(
        &mut Cursor::new(dbf_old.as_slice()),
        &mut dbf_new,
        &old_id,
        &new_id.public_key,
    )
    .map_err(|e| e.message)?;

    if dbf_old[..BODY_AAD_BYTES] != dbf_new[..BODY_AAD_BYTES] {
        return Err("rewrap modified immutable body_aad".to_string());
    }
    if dbf_old[BODY_AAD_BYTES..DBF_HEADER_BYTES] == dbf_new[BODY_AAD_BYTES..DBF_HEADER_BYTES] {
        return Err("rewrap failed to rotate wrap_section".to_string());
    }
    if dbf_old[DBF_HEADER_BYTES..] != dbf_new[DBF_HEADER_BYTES..] {
        return Err("rewrap altered encrypted bulk ciphertext body bytes".to_string());
    }
    if summary.bulk_body_bytes < CHUNK_OVERHEAD_BYTES as u64 {
        return Err("unexpected bulk_body_bytes count".to_string());
    }

    let mut dec_new = Vec::new();
    decrypt_stream(&mut Cursor::new(dbf_new.as_slice()), &mut dec_new, &new_id)
        .map_err(|e| e.message)?;
    if dec_new != pt {
        return Err("new recipient failed to decrypt re-wrapped file".to_string());
    }

    let mut dec_old = Vec::new();
    if decrypt_stream(&mut Cursor::new(dbf_new.as_slice()), &mut dec_old, &old_id).is_ok() {
        return Err("old identity unexpectedly decrypted re-wrapped file".to_string());
    }

    Ok("O(1) header-only rewrap preserves byte-identical bulk ciphertext and transfers access cleanly".to_string())
}

type SelfTestRunner = fn() -> Result<String, String>;

/// Execute `dualbraid-file self-test`.
pub fn run_self_test(json_mode: bool) -> Result<String, FileCliError> {
    let runners: [(&'static str, SelfTestRunner); 8] = [
        ("suite_policy_0x0101_lock", check_suite_policy),
        (
            "mlkem1024_cross_compat_and_implicit_reject",
            check_mlkem_cross_compat_and_implicit_reject,
        ),
        (
            "hqc256_cross_compat_and_implicit_reject",
            check_hqc256_cross_compat_and_implicit_reject,
        ),
        (
            "x25519_canonical_torsion_validation",
            check_x25519_validation,
        ),
        (
            "dbid_argon2id_roundtrip_and_dos_bounds",
            check_dbid_argon2_and_dos_bounds,
        ),
        (
            "floe_siv_multichunk_and_tamper_rejection",
            check_floe_siv_and_chunk_tamper,
        ),
        (
            "cmt4_invisible_salamander_commitment",
            check_invisible_salamander_commitment,
        ),
        (
            "o1_header_only_rewrap_bulk_identity",
            check_o1_header_only_rewrap,
        ),
    ];

    let mut checks = Vec::with_capacity(runners.len());
    let mut passed_checks = 0usize;
    for (name, func) in runners {
        match func() {
            Ok(detail) => {
                passed_checks += 1;
                checks.push(SelfTestCheckResult {
                    name,
                    passed: true,
                    detail,
                });
            }
            Err(detail) => {
                checks.push(SelfTestCheckResult {
                    name,
                    passed: false,
                    detail,
                });
            }
        }
    }

    let total_checks = checks.len();
    let all_passed = passed_checks == total_checks;

    let out = SelfTestOutput {
        schema_version: FILE_CLI_SCHEMA_VERSION,
        command: "self-test",
        research_prototype: true,
        non_novel_engineering_utility: true,
        notice: UTILITY_RESEARCH_PROTOTYPE_NOTICE,
        all_passed,
        passed_checks,
        total_checks,
        checks,
    };

    if !all_passed {
        return Err(FileCliError::self_test_failed(format!(
            "self-test failed ({passed_checks}/{total_checks} checks passed)"
        )));
    }

    if json_mode {
        to_pretty_json(&out)
    } else {
        let mut lines = vec![
            UTILITY_RESEARCH_PROTOTYPE_NOTICE.to_string(),
            format!("self-test: {passed_checks}/{total_checks} passed"),
        ];
        for c in &out.checks {
            lines.push(format!("  [PASS] {}: {}", c.name, c.detail));
        }
        Ok(lines.join("\n"))
    }
}
