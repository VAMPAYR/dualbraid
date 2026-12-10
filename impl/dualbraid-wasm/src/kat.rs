//! Deterministic `DualBraid` v1.1 Known Answer Test (KAT) generator for `dualbraid-wasm`.
//!
//! Produces output byte-for-byte identical to `tests/kat_vectors_v1_1.json` and
//! `dualbraid-cli kat --json` using strictly `dualbraid-core` pure public APIs
//! (`SPEC-Sec.2..7`, `DEC-012`, `DEC-014`).

#![forbid(unsafe_code)]

use serde::Serialize;

use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::gf16::{
    GF16_POLY, decode_chunks_gf16, encode_chunk_gf16, gf16_inv_ct, gf16_mul_ct,
};
use dualbraid_core::kdf::{
    ALL_CANONICAL_DOMAIN_LABELS, InitCombinerInputs, derive_braid_tx_hash_f,
    derive_braid_tx_hash_s, derive_cf_step, derive_cf_use, derive_combine, derive_cs_step,
    derive_cs_use, derive_ctx_tag, derive_epoch_salt, derive_handshake_transcript_hash,
    derive_init, derive_rk_f, derive_rk_s, derive_sid, kdf_ck,
};
use dualbraid_core::session::encode_selected_handshake_bytes;
use dualbraid_core::types::{
    ACK_NONE_EPOCH_SENTINEL, ACK_ONLY_CHUNK_INDEX, AckStage, AckWatermark,
    AuthenticatedChunkHeader, BraidId, ChunkPhase, DUALBRAID_FRAMING_BYTES, HeaderBudget,
    MAX_RETAINED_RECV_CHAINS, MAX_SKIPPED_KEYS, MessageKey, NonZeroChainKey, OUTER_PREFIX_BYTES,
    OuterHeader, PRIOR_RECV_CHAIN_ENTRY_BYTES, PROTOCOL_VERSION, SKIPPED_KEY_ENTRY_BYTES,
    ValidatedSuiteId, ValidatedX25519PublicKey,
};

/// RFC 7748 Section 6.1 canonical Alice public key (`8 * k_A * G`, prime-order subgroup).
pub const RFC7748_ALICE_PK: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];

/// RFC 7748 Section 6.1 canonical Bob public key (`8 * k_B * G`, prime-order subgroup).
pub const RFC7748_BOB_PK: [u8; 32] = [
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
];

/// Curve25519 canonical prime-order basepoint `u = 9`.
pub const CURVE25519_BASEPOINT_U9: [u8; 32] = [
    0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// All eight Curve25519 low-order points (`TM-013`, `SPEC-Sec.7.2`).
pub const CURVE25519_LOW_ORDER_POINTS: [[u8; 32]; 8] = [
    [0u8; 32],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xcd, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x80,
    ],
];

/// Complete deterministic `DualBraid` v1.1 KAT vector document matching `tests/kat_vectors_v1_1.json`.
#[derive(Debug, Serialize)]
pub struct KatDocument {
    /// Machine-readable output schema version matching `tests/kat_vectors_v1_1.json`.
    pub schema_version: String,
    /// Subcommand identifier.
    pub command: String,
    /// Protocol label.
    pub protocol: String,
    /// Protocol version integer (`0x0001`).
    pub protocol_version: u16,
    /// All 13 canonical `SHAKE256` domain labels (`SPEC-Sec.5.1`).
    pub canonical_domain_labels: Vec<String>,
    /// Deterministic 13-label `SHAKE256` KDF and combiner vectors.
    pub kdf_vectors: KdfKatVectors,
    /// Deterministic `XChaCha20-Poly1305` + 256-bit `CMT-4` `CTX` AEAD vectors.
    pub aead_ctx_vectors: AeadCtxKatVectors,
    /// Deterministic `GF(2^16)` (`0x1100B`) field and Cauchy MDS Reed-Solomon vectors.
    pub gf16_vectors: Gf16KatVectors,
    /// Deterministic suite registry acceptance and rejection vectors.
    pub suite_registry_vectors: SuiteRegistryKatVectors,
    /// Deterministic canonical torsion-free `X25519` validation vectors.
    pub x25519_validation_vectors: X25519ValidationKatVectors,
    /// Deterministic Layer 1 (`104 B`) and Layer 2 (`20 B`) wire header vectors.
    pub wire_header_vectors: WireHeaderKatVectors,
    /// Exact `SPEC-Sec.2.2` and `SPEC-Sec.4.3` chunk counts and RAM ceilings.
    pub ram_caps: Vec<RamCapKatEntry>,
}

/// All 13 canonical `SHAKE256` domain-label KAT vectors.
#[derive(Debug, Serialize)]
pub struct KdfKatVectors {
    /// Primary suite identifier used for golden vectors (`0x0101`).
    pub suite_id_hex: String,
    /// Canonical fixture `IK_pk_I` hex (`32 B`).
    pub ik_pk_i_hex: String,
    /// Canonical fixture `IK_pk_R` hex (`32 B`).
    pub ik_pk_r_hex: String,
    /// Canonical fixture `SPK_pk_R` hex (`32 B`).
    pub spk_pk_r_hex: String,
    /// Offered handshake bytes hex.
    pub offered_handshake_hex: String,
    /// Selected handshake bytes hex (`0x0001 || 0x0101 || 0x0080`).
    pub selected_handshake_hex: String,
    /// Label 1 (`context_tag = 0x00`): `handshake_transcript_hash`.
    pub handshake_transcript_hash_hex: String,
    /// Label 2: `DualBraid-v1-SID` derived from `handshake_transcript_hash`.
    pub derived_sid_hex: String,
    /// Fixed golden `sid` (`0x11 * 32`).
    pub fixed_sid_hex: String,
    /// Fixed `session_salt_256` (`0x42 * 32`).
    pub fixed_session_salt_hex: String,
    /// Fixed sample public key bytes (`0x7E * 64`) for `epoch_salt_fast_0x01`.
    pub sample_pk_fast_hex: String,
    /// Fixed sample public key bytes (`0x6D * 64`) for `epoch_salt_slow_0x02`.
    pub sample_pk_slow_hex: String,
    /// Label 3 (`braid_tag = 0x01`, `wire_epoch = 2`): `DualBraid-v1-Salt`.
    pub epoch_salt_fast_hex: String,
    /// Label 3 (`braid_tag = 0x02`, `wire_epoch = 1`): `DualBraid-v1-Salt`.
    pub epoch_salt_slow_hex: String,
    /// Label 4: `DualBraid-v1-Init` output tuple.
    pub init_outputs: InitOutputsKat,
    /// Label 1 (`context_tag = 0x01`): `braid_tx_hash_F`.
    pub braid_tx_hash_f_hex: String,
    /// Label 1 (`context_tag = 0x02`): `braid_tx_hash_S`.
    pub braid_tx_hash_s_hex: String,
    /// Label 5: `DualBraid-v1-RK-F`.
    pub rk_f_next_hex: String,
    /// Label 5 companion output: `CF_root_next`.
    pub cf_root_next_hex: String,
    /// Label 6: `DualBraid-v1-RK-S`.
    pub rk_s_next_hex: String,
    /// Label 6 companion output: `CS_root_next`.
    pub cs_root_next_hex: String,
    /// Label 7: `DualBraid-v1-CF-Step`.
    pub cf_step_hex: String,
    /// Label 8: `DualBraid-v1-CF-Use`.
    pub cf_use_hex: String,
    /// Label 9: `DualBraid-v1-CS-Step`.
    pub cs_step_hex: String,
    /// Label 10: `DualBraid-v1-CS-Use`.
    pub cs_use_hex: String,
    /// Label 11: `DualBraid-v1-Combine`.
    pub combine_outputs: CombineOutputsKat,
    /// Label 12: `DualBraid-v1-CK`.
    pub kdf_ck_outputs: KdfCkOutputsKat,
    /// Label 13: direct `DualBraid-v1-CTX` digest vector.
    pub ctx_tag_direct_hex: String,
}

/// Output fields for `DualBraid-v1-Init` KAT vector.
#[derive(Debug, Serialize)]
pub struct InitOutputsKat {
    /// Initial `Braid-F` root key `RK_F[0]`.
    pub rk_f0_hex: String,
    /// Initial `Braid-F` combiner root `CF_root[0]`.
    pub cf_root0_hex: String,
    /// Initial `Braid-S` root key `RK_S[0]`.
    pub rk_s0_hex: String,
    /// Initial `Braid-S` combiner root `CS_root[0]`.
    pub cs_root0_hex: String,
}

/// Output fields for `DualBraid-v1-Combine` KAT vector.
#[derive(Debug, Serialize)]
pub struct CombineOutputsKat {
    /// Initiator-to-Responder chain key `CK_i2r`.
    pub ck_i2r_hex: String,
    /// Responder-to-Initiator chain key `CK_r2i`.
    pub ck_r2i_hex: String,
    /// Initiator-to-Responder header key `HK_i2r`.
    pub hk_i2r_hex: String,
    /// Responder-to-Initiator header key `HK_r2i`.
    pub hk_r2i_hex: String,
}

/// Output fields for `DualBraid-v1-CK` KAT vector.
#[derive(Debug, Serialize)]
pub struct KdfCkOutputsKat {
    /// Next chain key `CK_next`.
    pub ck_next_hex: String,
    /// Probe nonce hex (`24 B`).
    pub probe_nonce_hex: String,
    /// Probe associated data hex.
    pub probe_ad_hex: String,
    /// Probe plaintext hex.
    pub probe_plaintext_hex: String,
    /// Probe `XChaCha20` ciphertext hex sealed with derived `MessageKey`.
    pub probe_ciphertext_hex: String,
    /// Probe 256-bit `CTX` tag hex sealed with derived `MessageKey`.
    pub probe_ctx_tag_hex: String,
}

/// Deterministic `seal_ctx` and `open_ctx` AEAD KAT vector.
#[derive(Debug, Serialize)]
pub struct AeadCtxKatVectors {
    /// Primary suite hex (`0x0101`).
    pub suite_id_hex: String,
    /// Secondary suite hex (`0x0102`) for suite-separation check.
    pub secondary_suite_id_hex: String,
    /// Session identifier hex (`32 B`).
    pub sid_hex: String,
    /// Message key hex (`32 B`).
    pub mk_hex: String,
    /// Payload nonce hex (`24 B`).
    pub nonce_hex: String,
    /// Associated data hex.
    pub ad_hex: String,
    /// Plaintext hex.
    pub plaintext_hex: String,
    /// Sealed ciphertext hex under `0x0101`.
    pub ciphertext_hex: String,
    /// Sealed 256-bit `CTX` tag hex under `0x0101`.
    pub ctx_tag_hex: String,
    /// Sealed 256-bit `CTX` tag hex under `0x0102`.
    pub secondary_suite_ctx_tag_hex: String,
    /// Confirms `open_ctx` recovered exact plaintext.
    pub open_roundtrip_verified: bool,
    /// Confirms 1-bit tag tamper returned `AuthenticationFailed`.
    pub tamper_rejected: bool,
}

/// One `GF(2^16)` multiplication test vector.
#[derive(Debug, Serialize)]
pub struct Gf16MulVector {
    /// Left operand `a`.
    pub a: u16,
    /// Right operand `b`.
    pub b: u16,
    /// Product `a * b mod 0x1100B`.
    pub product: u16,
}

/// One `GF(2^16)` multiplicative inverse test vector.
#[derive(Debug, Serialize)]
pub struct Gf16InvVector {
    /// Operand `a`.
    pub a: u16,
    /// Inverse `a^(-1) mod 0x1100B` (maps `0 -> 0`).
    pub inverse: u16,
    /// Verification product `a * a^(-1)`.
    pub check_product: u16,
}

/// One encoded Reed-Solomon chunk entry.
#[derive(Debug, Serialize)]
pub struct Gf16ChunkEntry {
    /// Codeword index (`0..k` systematic, `>= k` Cauchy parity).
    pub chunk_index: u16,
    /// Encoded big-endian chunk payload hex.
    pub payload_hex: String,
}

/// One Cauchy MDS Reed-Solomon encode/decode KAT case.
#[derive(Debug, Serialize)]
pub struct Gf16CauchyMdsVector {
    /// Case label.
    pub name: String,
    /// Original input byte length.
    pub original_len: usize,
    /// Chunk payload width `w` in bytes.
    pub chunk_payload_bytes: usize,
    /// Systematic threshold `k`.
    pub k_chunks: u16,
    /// Original input bytes hex.
    pub data_hex: String,
    /// Encoded systematic and Cauchy parity chunks.
    pub chunks: Vec<Gf16ChunkEntry>,
    /// Confirms parity-only reconstruction recovered exact original bytes.
    pub parity_only_decode_verified: bool,
}

/// Complete `GF(2^16)` KAT section.
#[derive(Debug, Serialize)]
pub struct Gf16KatVectors {
    /// Primitive polynomial hex (`0x1100b`).
    pub poly_hex: String,
    /// Multiplication vectors.
    pub mul_vectors: Vec<Gf16MulVector>,
    /// Inversion vectors.
    pub inv_vectors: Vec<Gf16InvVector>,
    /// Cauchy MDS encode/decode vectors.
    pub cauchy_mds_vectors: Vec<Gf16CauchyMdsVector>,
}

/// Suite registry acceptance and exclusion KAT vectors.
#[derive(Debug, Serialize)]
pub struct SuiteRegistryKatVectors {
    /// Accepted suites (`0x0101`, `0x0102`).
    pub accepted_suites_hex: Vec<String>,
    /// Rejected suites (including `Classic McEliece` `0xFF01`).
    pub rejected_suites_hex: Vec<String>,
    /// Confirms all rejected suite IDs returned `InvalidInput`.
    pub all_rejected_verified: bool,
}

/// Canonical torsion-free `X25519` validation KAT vectors.
#[derive(Debug, Serialize)]
pub struct X25519ValidationKatVectors {
    /// Accepted canonical torsion-free keys (`32 B` hex each).
    pub accepted_canonical_hex: Vec<String>,
    /// All eight Curve25519 low-order points (`32 B` hex each).
    pub rejected_low_order_hex: Vec<String>,
    /// Non-canonical `>= p`, bit-255-set, and twist points (`32 B` hex each).
    pub rejected_non_canonical_and_twist_hex: Vec<String>,
    /// Confirms every negative vector returned `InvalidInput`.
    pub all_negative_rejected_verified: bool,
}

/// Layer 1 `OuterHeader` (`104 B`) KAT vector.
#[derive(Debug, Serialize)]
pub struct OuterHeaderKatVector {
    /// Pinned suite hex (`0x0101`).
    pub suite_id_hex: String,
    /// `INIT_HANDSHAKE` flag value.
    pub init_handshake: bool,
    /// 8-byte `sid[0..8]` prefix hex.
    pub session_id_hash_hex: String,
    /// Opaque `epoch_chain_id`.
    pub epoch_chain_id: u32,
    /// Message counter `msg_num`.
    pub msg_num: u32,
    /// Previous chain length `prev_chain_len`.
    pub prev_chain_len: u32,
    /// Canonical `X25519` ephemeral public key hex (`32 B`).
    pub dh_ephemeral_pk_hex: String,
    /// Header nonce hex (`24 B`).
    pub header_nonce_hex: String,
    /// Payload nonce hex (`24 B`).
    pub payload_nonce_hex: String,
    /// Exact serialized `104 B` wire encoding hex.
    pub encoded_hex: String,
    /// Confirms `OuterHeader::parse` roundtrip matched fields identically.
    pub roundtrip_verified: bool,
    /// Confirms negative checks rejected.
    pub negative_checks_rejected: bool,
}

/// One Layer 2 `AuthenticatedChunkHeader` (`20 B`) KAT entry.
#[derive(Debug, Serialize)]
pub struct ChunkHeaderKatEntry {
    /// Entry label.
    pub name: String,
    /// Suite hex used for validation.
    pub suite_id_hex: String,
    /// Header budget `B` in bytes.
    pub budget_bytes: u16,
    /// Exact `20 B` serialized hex.
    pub encoded_hex: String,
    /// Confirms `AuthenticatedChunkHeader::parse` roundtrip matched identically.
    pub roundtrip_verified: bool,
}

/// Combined Layer 1 and Layer 2 wire header KAT vectors.
#[derive(Debug, Serialize)]
pub struct WireHeaderKatVectors {
    /// Fixed Layer 1 outer prefix length (`104 B`).
    pub outer_prefix_bytes: usize,
    /// Fixed Layer 2 chunk framing length (`20 B`).
    pub dualbraid_framing_bytes: usize,
    /// Layer 1 `OuterHeader` vector.
    pub outer_header_104b: OuterHeaderKatVector,
    /// Layer 2 `AuthenticatedChunkHeader` vectors.
    pub authenticated_chunk_headers_20b: Vec<ChunkHeaderKatEntry>,
    /// Confirms negative Layer 2 checks rejected.
    pub chunk_negative_checks_rejected: bool,
}

/// Exact `SPEC-Sec.2.2` and `SPEC-Sec.4.3` chunk counts and RAM caps for one `(suite, budget)`.
#[derive(Debug, Serialize)]
pub struct RamCapKatEntry {
    /// Suite identifier hex (`0x0101` or `0x0102`).
    pub suite_id_hex: String,
    /// Suite descriptive label.
    pub suite_name: String,
    /// Header budget `B` in bytes (`64`, `128`, or `256`).
    pub budget_bytes: u16,
    /// Chunk payload width `w = B - 20` in bytes.
    pub payload_bytes: usize,
    /// `Braid-F` public key size (`1,568 B`).
    pub fast_pk_bytes: usize,
    /// `Braid-F` ciphertext size (`1,568 B`).
    pub fast_ct_bytes: usize,
    /// `Braid-S` public key size (`7,237 B` or `21,520 B`).
    pub slow_pk_bytes: usize,
    /// `Braid-S` ciphertext size (`14,421 B` or `21,632 B`).
    pub slow_ct_bytes: usize,
    /// `Braid-F` PK RS threshold `k_fast_pk`.
    pub k_fast_pk: u16,
    /// `Braid-F` CT RS threshold `k_fast_ct`.
    pub k_fast_ct: u16,
    /// `Braid-S` PK RS threshold `k_slow_pk`.
    pub k_slow_pk: u16,
    /// `Braid-S` CT RS threshold `k_slow_ct`.
    pub k_slow_ct: u16,
    /// Exact `Braid-F` hard RAM ceiling `Cap_F` in bytes.
    pub fast_braid_ram_cap_bytes: usize,
    /// Exact `Braid-S` hard RAM ceiling `Cap_S` in bytes.
    pub slow_braid_ram_cap_bytes: usize,
    /// Exact `D4` skipped-key cache ceiling (`16,384 B`).
    pub d4_skipped_keys_cap_bytes: usize,
    /// Exact `prior_recv_chains` ceiling (`320 B`).
    pub prior_recv_chains_cap_bytes: usize,
    /// Exact total per-session dynamic RAM ceiling in bytes.
    pub total_session_ram_cap_bytes: usize,
    /// Exact minimum outer wire frame length (`136 + B` bytes).
    pub min_wire_frame_bytes: usize,
}

/// Build the complete deterministic `DualBraid` v1.1 KAT vector document.
pub fn build_kat_document() -> Result<KatDocument, String> {
    let suite = ValidatedSuiteId::HQC256;
    let ik_pk_i = ValidatedX25519PublicKey::try_from(RFC7748_ALICE_PK)
        .map_err(|e| format!("failed to validate RFC7748 Alice PK: {e}"))?;
    let ik_pk_r = ValidatedX25519PublicKey::try_from(RFC7748_BOB_PK)
        .map_err(|e| format!("failed to validate RFC7748 Bob PK: {e}"))?;
    let spk_pk_r = ValidatedX25519PublicKey::try_from(CURVE25519_BASEPOINT_U9)
        .map_err(|e| format!("failed to validate Curve25519 basepoint u=9: {e}"))?;

    let offered = b"dualbraid-v1.1-offer:0x0101,0x0102";
    let selected = encode_selected_handshake_bytes(suite, HeaderBudget::B128);
    let handshake_tx_hash =
        derive_handshake_transcript_hash(suite, &ik_pk_i, &ik_pk_r, &spk_pk_r, offered, &selected);
    let derived_sid = derive_sid(suite, &handshake_tx_hash);

    let fixed_sid = [0x11u8; 32];
    let es = [0x22u8; 32];
    let ss1 = [0x33u8; 32];
    let ss2 = [0x44u8; 32];
    let tx = [0x55u8; 32];
    let rk0 = [0x66u8; 32];
    let cf = [0x77u8; 32];
    let cs = [0x88u8; 32];
    let ck = NonZeroChainKey::try_from([0x99u8; 32])
        .map_err(|e| format!("failed to build NonZeroChainKey: {e}"))?;
    let mk = [0xAAu8; 32];
    let nonce = [0xBBu8; 24];

    let fixed_session_salt = [0x42u8; 32];
    let sample_pk_fast = [0x7Eu8; 64];
    let sample_pk_slow = [0x6Du8; 64];
    let epoch_salt_fast = derive_epoch_salt(
        suite,
        &fixed_sid,
        &fixed_session_salt,
        0x01,
        2,
        &sample_pk_fast,
    );
    let epoch_salt_slow = derive_epoch_salt(
        suite,
        &fixed_sid,
        &fixed_session_salt,
        0x02,
        1,
        &sample_pk_slow,
    );

    let init_sched = derive_init(&InitCombinerInputs {
        suite_id: suite,
        sid: &derived_sid,
        handshake_transcript_hash: &handshake_tx_hash,
        session_salt_256: &fixed_session_salt,
        dh1: &[0x10u8; 32],
        ik_pk_i: &ik_pk_i,
        spk_pk_r: &spk_pk_r,
        dh2: &[0x20u8; 32],
        ek_pk_i: &ik_pk_i,
        ik_pk_r: &ik_pk_r,
        dh3: &[0x30u8; 32],
        ss_mlkem: &[0x40u8; 32],
        ct_mlkem: &[0x41u8; 64],
        pk_mlkem: &[0x42u8; 64],
        ss_backup: &[0x50u8; 32],
        ct_backup: &[0x51u8; 64],
        pk_backup: &[0x52u8; 64],
    });

    let braid_tx_hash_f = derive_braid_tx_hash_f(
        suite,
        &fixed_sid,
        3,
        4,
        &[0xA1u8; 64],
        &sample_pk_fast,
        &ik_pk_i,
        &ik_pk_r,
    );
    let braid_tx_hash_s =
        derive_braid_tx_hash_s(suite, &fixed_sid, 2, 2, &[0xB2u8; 64], &sample_pk_slow);

    let (rk_f_next, cf_root_next) = derive_rk_f(suite, &fixed_sid, 3, &rk0, &es, &ss1, &ss2, &tx);
    let (rk_s_next, cs_root_next) = derive_rk_s(suite, &fixed_sid, 2, &rk0, &es, &ss1, &tx);
    let cf_step = derive_cf_step(suite, &fixed_sid, 3, 2, &cf);
    let cf_use = derive_cf_use(suite, &fixed_sid, 3, 2, &cf);
    let cs_step = derive_cs_step(suite, &fixed_sid, 2, 3, &cs);
    let cs_use = derive_cs_use(suite, &fixed_sid, 2, 3, &cs);
    let comb = derive_combine(suite, &fixed_sid, 3, 2, &cf, &cs)
        .map_err(|e| format!("derive_combine failed: {e}"))?;

    let (ck_next, mk_out) =
        kdf_ck(suite, &fixed_sid, 1, 3, 2, 7, &ck).map_err(|e| format!("kdf_ck failed: {e}"))?;
    let probe_ad = b"dualbraid-kdf-ck-mk-probe-ad";
    let probe_pt = b"dualbraid-kdf-ck-mk-probe-plaintext";
    let (probe_ct, probe_ctx_tag) = seal_ctx(suite, &fixed_sid, mk_out, &nonce, probe_ad, probe_pt)
        .map_err(|e| format!("kdf_ck probe seal_ctx failed: {e}"))?;

    let ctx_tag_direct =
        derive_ctx_tag(suite, &fixed_sid, &mk, &nonce, b"ad-sample", &[0xCCu8; 16]);

    let aead_ad = b"dualbraid-v1.1-aead-kat-ad";
    let aead_pt = b"dualbraid-v1.1-cmt4-ctx-kat-plaintext-payload";
    let (aead_ct, aead_tag) = seal_ctx(
        suite,
        &fixed_sid,
        MessageKey::from_bytes(mk),
        &nonce,
        aead_ad,
        aead_pt,
    )
    .map_err(|e| format!("aead seal_ctx failed: {e}"))?;
    let opened = open_ctx(
        suite,
        &fixed_sid,
        MessageKey::from_bytes(mk),
        &nonce,
        aead_ad,
        &aead_ct,
        &aead_tag,
    )
    .map_err(|e| format!("aead open_ctx failed: {e}"))?;
    let mut bad_tag = aead_tag;
    bad_tag[0] ^= 0x01;
    let tamper_rejected = open_ctx(
        suite,
        &fixed_sid,
        MessageKey::from_bytes(mk),
        &nonce,
        aead_ad,
        &aead_ct,
        &bad_tag,
    )
    .is_err();
    let (_, secondary_aead_tag) = seal_ctx(
        ValidatedSuiteId::EFRODO1344,
        &fixed_sid,
        MessageKey::from_bytes(mk),
        &nonce,
        aead_ad,
        aead_pt,
    )
    .map_err(|e| format!("secondary suite seal_ctx failed: {e}"))?;

    let mul_pairs = [
        (0x0000u16, 0xACE1u16),
        (0x0001u16, 0xFFFFu16),
        (0x0002u16, 0x8000u16),
        (0x00FFu16, 0x100Bu16),
        (0x53A9u16, 0xC117u16),
        (0x53A9u16, 0x9F04u16),
        (0x8000u16, 0x8000u16),
        (0xFFFFu16, 0xFFFFu16),
    ];
    let mul_vectors: Vec<Gf16MulVector> = mul_pairs
        .iter()
        .map(|&(a, b)| Gf16MulVector {
            a,
            b,
            product: gf16_mul_ct(a, b),
        })
        .collect();

    let inv_inputs = [
        0x0000u16, 0x0001u16, 0x0002u16, 0x0003u16, 0x00FFu16, 0x100Bu16, 0x8000u16, 0xACE1u16,
        0xFFFFu16,
    ];
    let inv_vectors: Vec<Gf16InvVector> = inv_inputs
        .iter()
        .map(|&a| {
            let inv = gf16_inv_ct(a);
            Gf16InvVector {
                a,
                inverse: inv,
                check_product: gf16_mul_ct(a, inv),
            }
        })
        .collect();

    let cauchy_cases = [
        ("budget_64_w44_len160", 160usize, 44usize),
        ("budget_128_w108_len300", 300usize, 108usize),
    ];
    let mut cauchy_mds_vectors = Vec::with_capacity(cauchy_cases.len());
    for (name, len, w) in cauchy_cases {
        let data: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(131)) ^ (i >> 3) ^ 0x5A) as u8)
            .collect();
        let expected_k = len.div_ceil(w) as u16;
        let mut chunks = Vec::new();
        let mut parity_only_owned: Vec<(u16, Vec<u8>)> = Vec::new();
        for idx in 0..(expected_k + 3) {
            let (k_out, payload) =
                encode_chunk_gf16(&data, w, idx).map_err(|e| format!("gf16 encode failed: {e}"))?;
            if k_out != expected_k {
                return Err(format!("unexpected k_chunks {k_out} != {expected_k}"));
            }
            chunks.push(Gf16ChunkEntry {
                chunk_index: idx,
                payload_hex: hex::encode(&payload),
            });
        }
        for offset in 0..expected_k {
            let idx = expected_k + offset;
            let (_, payload) = encode_chunk_gf16(&data, w, idx)
                .map_err(|e| format!("gf16 parity encode failed: {e}"))?;
            parity_only_owned.push((idx, payload));
        }
        let parity_refs: Vec<(u16, &[u8])> = parity_only_owned
            .iter()
            .map(|(i, p)| (*i, p.as_slice()))
            .collect();
        let decoded = decode_chunks_gf16(&parity_refs, expected_k, len, w)
            .map_err(|e| format!("gf16 parity decode failed: {e}"))?;
        cauchy_mds_vectors.push(Gf16CauchyMdsVector {
            name: name.to_string(),
            original_len: len,
            chunk_payload_bytes: w,
            k_chunks: expected_k,
            data_hex: hex::encode(&data),
            chunks,
            parity_only_decode_verified: decoded == data,
        });
    }

    let rejected_suites: [u16; 7] = [0x0000, 0x0001, 0x0100, 0x0103, 0xFF00, 0xFF01, 0xFFFF];
    let all_rejected_verified = rejected_suites
        .iter()
        .all(|&s| ValidatedSuiteId::try_from(s).is_err());

    let mut p_val = [0xFFu8; 32];
    p_val[0] = 0xED;
    p_val[31] = 0x7F;
    let mut p_plus_1 = [0xFFu8; 32];
    p_plus_1[0] = 0xEE;
    p_plus_1[31] = 0x7F;
    let mut high_bit_alice = RFC7748_ALICE_PK;
    high_bit_alice[31] |= 0x80;
    let mut twist_u2 = [0u8; 32];
    twist_u2[0] = 0x02;
    let non_canon_and_twist = [p_val, p_plus_1, high_bit_alice, twist_u2];

    let all_low_order_rejected = CURVE25519_LOW_ORDER_POINTS
        .iter()
        .all(|pt| ValidatedX25519PublicKey::try_from(*pt).is_err());
    let all_non_canon_rejected = non_canon_and_twist
        .iter()
        .all(|pt| ValidatedX25519PublicKey::try_from(*pt).is_err());

    let mut sid_hash = [0u8; 8];
    sid_hash.copy_from_slice(&derived_sid[..8]);
    let header_nonce = [0x24u8; 24];
    let payload_nonce = [0x48u8; 24];
    let outer = OuterHeader {
        suite_id: suite,
        init_handshake: true,
        session_id_hash: sid_hash,
        epoch_chain_id: 5,
        msg_num: 17,
        prev_chain_len: 12,
        dh_ephemeral_pk: ik_pk_i,
        header_nonce,
        payload_nonce,
    };
    let outer_bytes = outer.to_bytes();
    let parsed_outer = OuterHeader::parse(&outer_bytes, suite, &sid_hash)
        .map_err(|e| format!("OuterHeader::parse roundtrip failed: {e}"))?;
    let mut bad_no_fixed_pad = outer_bytes;
    bad_no_fixed_pad[3] &= !0x01;
    let mut bad_reserved_flag = outer_bytes;
    bad_reserved_flag[3] |= 0x04;
    let mut bad_msg_max = outer_bytes;
    bad_msg_max[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
    let outer_negative_rejected = OuterHeader::parse(&bad_no_fixed_pad, suite, &sid_hash).is_err()
        && OuterHeader::parse(&bad_reserved_flag, suite, &sid_hash).is_err()
        && OuterHeader::parse(&bad_msg_max, suite, &sid_hash).is_err()
        && OuterHeader::parse(&outer_bytes, ValidatedSuiteId::EFRODO1344, &sid_hash).is_err();

    let chunk_hdr_f_pk = AuthenticatedChunkHeader {
        braid_id: BraidId::BraidF,
        phase: ChunkPhase::Pk,
        epoch_id: 2,
        chunk_index: 4,
        k_chunks: HeaderBudget::B128.k_for_object_bytes(suite.fast_pk_bytes()),
        object_bytes: suite.fast_pk_bytes() as u16,
        ack_a: AckWatermark::new(1, AckStage::CtDone),
        ack_b: AckWatermark::NONE,
        resync_req_a: false,
        resync_req_b: false,
    };
    let chunk_hdr_s_ct = AuthenticatedChunkHeader {
        braid_id: BraidId::BraidS,
        phase: ChunkPhase::Ct,
        epoch_id: 1,
        chunk_index: 12,
        k_chunks: HeaderBudget::B128.k_for_object_bytes(suite.slow_ct_bytes()),
        object_bytes: suite.slow_ct_bytes() as u16,
        ack_a: AckWatermark::new(2, AckStage::PkDone),
        ack_b: AckWatermark::new(1, AckStage::PkDone),
        resync_req_a: false,
        resync_req_b: false,
    };
    let chunk_hdr_ack_only = AuthenticatedChunkHeader {
        braid_id: BraidId::AckOnly,
        phase: ChunkPhase::None,
        epoch_id: ACK_NONE_EPOCH_SENTINEL,
        chunk_index: ACK_ONLY_CHUNK_INDEX,
        k_chunks: 0,
        object_bytes: 0,
        ack_a: AckWatermark::new(3, AckStage::CtDone),
        ack_b: AckWatermark::new(1, AckStage::CtDone),
        resync_req_a: false,
        resync_req_b: false,
    };

    let mut chunk_entries = Vec::new();
    for (name, hdr) in [
        ("braid_f_pk_b128", chunk_hdr_f_pk),
        ("braid_s_ct_b128", chunk_hdr_s_ct),
        ("ack_only_b128", chunk_hdr_ack_only),
    ] {
        let raw = hdr.to_bytes();
        let parsed = AuthenticatedChunkHeader::parse(&raw, suite, HeaderBudget::B128)
            .map_err(|e| format!("AuthenticatedChunkHeader::parse failed for {name}: {e}"))?;
        chunk_entries.push(ChunkHeaderKatEntry {
            name: name.to_string(),
            suite_id_hex: format!("0x{:04x}", suite.as_u16()),
            budget_bytes: HeaderBudget::B128.as_u16(),
            encoded_hex: hex::encode(raw),
            roundtrip_verified: parsed == hdr,
        });
    }

    let mut bad_chunk_ver = chunk_hdr_f_pk.to_bytes();
    bad_chunk_ver[0] = (0x2u8 << 4) | (bad_chunk_ver[0] & 0x0F);
    let mut bad_chunk_reserved = chunk_hdr_f_pk.to_bytes();
    bad_chunk_reserved[19] |= 0x01;
    let mut bad_chunk_resync_on_ct = chunk_hdr_s_ct.to_bytes();
    bad_chunk_resync_on_ct[19] |= 0x04;
    let chunk_negative_rejected =
        AuthenticatedChunkHeader::parse(&bad_chunk_ver, suite, HeaderBudget::B128).is_err()
            && AuthenticatedChunkHeader::parse(&bad_chunk_reserved, suite, HeaderBudget::B128)
                .is_err()
            && AuthenticatedChunkHeader::parse(&bad_chunk_resync_on_ct, suite, HeaderBudget::B128)
                .is_err();

    let mut ram_caps = Vec::with_capacity(6);
    for (s, s_name) in [
        (ValidatedSuiteId::HQC256, "ML-KEM-1024 + X25519 + HQC-256"),
        (
            ValidatedSuiteId::EFRODO1344,
            "ML-KEM-1024 + X25519 + eFrodoKEM-1344",
        ),
    ] {
        for b in [HeaderBudget::B64, HeaderBudget::B128, HeaderBudget::B256] {
            ram_caps.push(RamCapKatEntry {
                suite_id_hex: format!("0x{:04x}", s.as_u16()),
                suite_name: s_name.to_string(),
                budget_bytes: b.as_u16(),
                payload_bytes: b.payload_bytes(),
                fast_pk_bytes: s.fast_pk_bytes(),
                fast_ct_bytes: s.fast_ct_bytes(),
                slow_pk_bytes: s.slow_pk_bytes(),
                slow_ct_bytes: s.slow_ct_bytes(),
                k_fast_pk: b.k_for_object_bytes(s.fast_pk_bytes()),
                k_fast_ct: b.k_for_object_bytes(s.fast_ct_bytes()),
                k_slow_pk: b.k_for_object_bytes(s.slow_pk_bytes()),
                k_slow_ct: b.k_for_object_bytes(s.slow_ct_bytes()),
                fast_braid_ram_cap_bytes: s.fast_braid_ram_cap_bytes(b),
                slow_braid_ram_cap_bytes: s.slow_braid_ram_cap_bytes(b),
                d4_skipped_keys_cap_bytes: MAX_SKIPPED_KEYS * SKIPPED_KEY_ENTRY_BYTES,
                prior_recv_chains_cap_bytes: MAX_RETAINED_RECV_CHAINS
                    * PRIOR_RECV_CHAIN_ENTRY_BYTES,
                total_session_ram_cap_bytes: s.total_session_ram_cap_bytes(b),
                min_wire_frame_bytes: b.min_wire_frame_bytes(),
            });
        }
    }

    let labels: Vec<String> = ALL_CANONICAL_DOMAIN_LABELS
        .iter()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();

    Ok(KatDocument {
        schema_version: "dualbraid-cli-v1".to_string(),
        command: "kat".to_string(),
        protocol: "DualBraid v1.1".to_string(),
        protocol_version: PROTOCOL_VERSION,
        canonical_domain_labels: labels,
        kdf_vectors: KdfKatVectors {
            suite_id_hex: format!("0x{:04x}", suite.as_u16()),
            ik_pk_i_hex: hex::encode(ik_pk_i.as_bytes()),
            ik_pk_r_hex: hex::encode(ik_pk_r.as_bytes()),
            spk_pk_r_hex: hex::encode(spk_pk_r.as_bytes()),
            offered_handshake_hex: hex::encode(offered),
            selected_handshake_hex: hex::encode(&selected),
            handshake_transcript_hash_hex: hex::encode(handshake_tx_hash),
            derived_sid_hex: hex::encode(derived_sid),
            fixed_sid_hex: hex::encode(fixed_sid),
            fixed_session_salt_hex: hex::encode(fixed_session_salt),
            sample_pk_fast_hex: hex::encode(sample_pk_fast),
            sample_pk_slow_hex: hex::encode(sample_pk_slow),
            epoch_salt_fast_hex: hex::encode(epoch_salt_fast),
            epoch_salt_slow_hex: hex::encode(epoch_salt_slow),
            init_outputs: InitOutputsKat {
                rk_f0_hex: hex::encode(*init_sched.rk_f0),
                cf_root0_hex: hex::encode(*init_sched.cf_root0),
                rk_s0_hex: hex::encode(*init_sched.rk_s0),
                cs_root0_hex: hex::encode(*init_sched.cs_root0),
            },
            braid_tx_hash_f_hex: hex::encode(braid_tx_hash_f),
            braid_tx_hash_s_hex: hex::encode(braid_tx_hash_s),
            rk_f_next_hex: hex::encode(*rk_f_next),
            cf_root_next_hex: hex::encode(*cf_root_next),
            rk_s_next_hex: hex::encode(*rk_s_next),
            cs_root_next_hex: hex::encode(*cs_root_next),
            cf_step_hex: hex::encode(*cf_step),
            cf_use_hex: hex::encode(*cf_use),
            cs_step_hex: hex::encode(*cs_step),
            cs_use_hex: hex::encode(*cs_use),
            combine_outputs: CombineOutputsKat {
                ck_i2r_hex: hex::encode(comb.ck_i2r.as_bytes()),
                ck_r2i_hex: hex::encode(comb.ck_r2i.as_bytes()),
                hk_i2r_hex: hex::encode(comb.hk_i2r.as_bytes()),
                hk_r2i_hex: hex::encode(comb.hk_r2i.as_bytes()),
            },
            kdf_ck_outputs: KdfCkOutputsKat {
                ck_next_hex: hex::encode(ck_next.as_bytes()),
                probe_nonce_hex: hex::encode(nonce),
                probe_ad_hex: hex::encode(probe_ad),
                probe_plaintext_hex: hex::encode(probe_pt),
                probe_ciphertext_hex: hex::encode(probe_ct),
                probe_ctx_tag_hex: hex::encode(probe_ctx_tag),
            },
            ctx_tag_direct_hex: hex::encode(ctx_tag_direct),
        },
        aead_ctx_vectors: AeadCtxKatVectors {
            suite_id_hex: format!("0x{:04x}", suite.as_u16()),
            secondary_suite_id_hex: format!("0x{:04x}", ValidatedSuiteId::EFRODO1344.as_u16()),
            sid_hex: hex::encode(fixed_sid),
            mk_hex: hex::encode(mk),
            nonce_hex: hex::encode(nonce),
            ad_hex: hex::encode(aead_ad),
            plaintext_hex: hex::encode(aead_pt),
            ciphertext_hex: hex::encode(aead_ct),
            ctx_tag_hex: hex::encode(aead_tag),
            secondary_suite_ctx_tag_hex: hex::encode(secondary_aead_tag),
            open_roundtrip_verified: opened.as_slice() == aead_pt,
            tamper_rejected,
        },
        gf16_vectors: Gf16KatVectors {
            poly_hex: format!("0x{GF16_POLY:05x}"),
            mul_vectors,
            inv_vectors,
            cauchy_mds_vectors,
        },
        suite_registry_vectors: SuiteRegistryKatVectors {
            accepted_suites_hex: vec!["0x0101".to_string(), "0x0102".to_string()],
            rejected_suites_hex: rejected_suites
                .iter()
                .map(|s| format!("0x{s:04x}"))
                .collect(),
            all_rejected_verified,
        },
        x25519_validation_vectors: X25519ValidationKatVectors {
            accepted_canonical_hex: vec![
                hex::encode(RFC7748_ALICE_PK),
                hex::encode(RFC7748_BOB_PK),
                hex::encode(CURVE25519_BASEPOINT_U9),
            ],
            rejected_low_order_hex: CURVE25519_LOW_ORDER_POINTS
                .iter()
                .map(hex::encode)
                .collect(),
            rejected_non_canonical_and_twist_hex: non_canon_and_twist
                .iter()
                .map(hex::encode)
                .collect(),
            all_negative_rejected_verified: all_low_order_rejected && all_non_canon_rejected,
        },
        wire_header_vectors: WireHeaderKatVectors {
            outer_prefix_bytes: OUTER_PREFIX_BYTES,
            dualbraid_framing_bytes: DUALBRAID_FRAMING_BYTES,
            outer_header_104b: OuterHeaderKatVector {
                suite_id_hex: format!("0x{:04x}", suite.as_u16()),
                init_handshake: outer.init_handshake,
                session_id_hash_hex: hex::encode(outer.session_id_hash),
                epoch_chain_id: outer.epoch_chain_id,
                msg_num: outer.msg_num,
                prev_chain_len: outer.prev_chain_len,
                dh_ephemeral_pk_hex: hex::encode(outer.dh_ephemeral_pk.as_bytes()),
                header_nonce_hex: hex::encode(outer.header_nonce),
                payload_nonce_hex: hex::encode(outer.payload_nonce),
                encoded_hex: hex::encode(outer_bytes),
                roundtrip_verified: parsed_outer == outer,
                negative_checks_rejected: outer_negative_rejected,
            },
            authenticated_chunk_headers_20b: chunk_entries,
            chunk_negative_checks_rejected: chunk_negative_rejected,
        },
        ram_caps,
    })
}

/// Build the exact pretty-printed UTF-8 LF KAT JSON payload matching `tests/kat_vectors_v1_1.json`.
pub fn build_kat_json_payload() -> Result<String, String> {
    let doc = build_kat_document()?;
    if !doc.aead_ctx_vectors.open_roundtrip_verified
        || !doc.aead_ctx_vectors.tamper_rejected
        || !doc.suite_registry_vectors.all_rejected_verified
        || !doc.x25519_validation_vectors.all_negative_rejected_verified
        || !doc.wire_header_vectors.outer_header_104b.roundtrip_verified
        || !doc
            .wire_header_vectors
            .outer_header_104b
            .negative_checks_rejected
        || !doc.wire_header_vectors.chunk_negative_checks_rejected
        || !doc
            .gf16_vectors
            .cauchy_mds_vectors
            .iter()
            .all(|v| v.parity_only_decode_verified)
    {
        return Err("internal deterministic KAT verification failed".to_string());
    }
    let mut json =
        serde_json::to_string_pretty(&doc).map_err(|e| format!("kat serialization failed: {e}"))?;
    json.push('\n');
    Ok(json)
}
