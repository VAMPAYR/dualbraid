//! Safe zero-floating-point WebAssembly command dispatcher and benchmark harness.
//!
//! Enforces `#![forbid(unsafe_code)]`, zero floating-point types or operations, panic-free
//! parsing of untrusted JSON requests, and exact semantic parity with `dualbraid-cli`
//! (`SPEC-Sec.2..7`, `DEC-012`, `DEC-014`, `DEC-015`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::{Mutex, OnceLock};

use serde::Serialize;

use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::efrodo1344;
use dualbraid_core::error::DualBraidError;
use dualbraid_core::gf16::{decode_chunks_gf16, encode_chunk_gf16};
use dualbraid_core::hqc256;
use dualbraid_core::mlkem;
use dualbraid_core::session::{
    ConfirmedSession, IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyBundle,
    ResponderPreKeyPrivate, SignedPreKeyPair, accept_handshake, initiate_handshake,
};
use dualbraid_core::types::{
    BackupKemSeed, EFRODO1344_CT_BYTES, HQC256_CT_BYTES, HeaderBudget, MAX_RETAINED_RECV_CHAINS,
    MAX_SKIPPED_KEYS, MLKEM1024_CT_BYTES, MessageKey, MlKem1024Seed, NonZeroChainKey,
    OUTER_PREFIX_BYTES, OuterHeader, PRIOR_RECV_CHAIN_ENTRY_BYTES, PROTOCOL_VERSION,
    SKIPPED_KEY_ENTRY_BYTES, ValidatedSuiteId, ValidatedX25519PublicKey, X25519SecretKey,
};

use crate::kat::{CURVE25519_LOW_ORDER_POINTS, build_kat_document, build_kat_json_payload};

/// Machine-readable JSON schema identifier for `dualbraid-wasm` responses.
pub const WASM_SCHEMA_VERSION: &str = "dualbraid-wasm-v1";

/// Explicit research-prototype warning mandated by Tier 3 Definition of Done.
pub const RESEARCH_PROTOTYPE_NOTICE: &str = "RESEARCH PROTOTYPE WARNING: DualBraid v1.1 is an academic research and engineering prototype. Do not deploy for production secrets prior to independent external cryptographic audit. WebAssembly host JIT runtimes lie outside rustc constant-time assembly guarantees (RR-05).";

/// Ephemeral synthetic demo passphrase used strictly for `demo_session` snapshot checks.
pub const DEMO_SNAPSHOT_PASSPHRASE: &str = "dualbraid-wasm-demo-ephemeral-passphrase-v1.1";

/// Upper bound on `demo_session` message burst iterations.
pub const MAX_DEMO_MESSAGES: u32 = 50_000;

/// Upper bound on `bench_op` or `db_bench_run` batch iteration count.
pub const MAX_BENCH_ITERS: u32 = 100_000;

/// Documented status codes mirroring `dualbraid-cli` exit-code semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum WasmStatus {
    /// Operation succeeded.
    Success = 0,
    /// Invalid request syntax or invalid protocol input (`DualBraidError::InvalidInput`).
    InvalidInput = 2,
    /// Cryptographic authentication failure (`DualBraidError::AuthenticationFailed`).
    AuthenticationFailed = 3,
    /// Protocol quota or capacity exceeded (`DualBraidError::QuotaExceeded`).
    QuotaExceeded = 4,
    /// Self-test, KAT, or benchmark verification failure.
    VerificationFailed = 5,
}

impl WasmStatus {
    /// Convert status to raw `u32` ABI code.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Map a [`DualBraidError`] to its documented status code.
    #[must_use]
    pub const fn from_protocol_error(err: DualBraidError) -> Self {
        match err {
            DualBraidError::InvalidInput => Self::InvalidInput,
            DualBraidError::AuthenticationFailed => Self::AuthenticationFailed,
            DualBraidError::QuotaExceeded => Self::QuotaExceeded,
            DualBraidError::BraidStarvationWarning => Self::VerificationFailed,
        }
    }
}

/// Structured error envelope emitted on nonzero status.
#[derive(Debug, Serialize)]
struct ErrorResponse {
    schema_version: String,
    ok: bool,
    status: u32,
    error: String,
}

fn error_response(status: WasmStatus, msg: impl Into<String>) -> (u32, Vec<u8>) {
    let body = ErrorResponse {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        ok: false,
        status: status.as_u32(),
        error: msg.into(),
    };
    let mut out = serde_json::to_string(&body).unwrap_or_else(|_| {
        "{\"schema_version\":\"dualbraid-wasm-v1\",\"ok\":false,\"status\":5,\"error\":\"serialization failure\"}".to_string()
    });
    out.push('\n');
    (status.as_u32(), out.into_bytes())
}

fn ok_json_response<T: Serialize>(value: &T) -> (u32, Vec<u8>) {
    match serde_json::to_string_pretty(value) {
        Ok(mut s) => {
            s.push('\n');
            (WasmStatus::Success.as_u32(), s.into_bytes())
        }
        Err(e) => error_response(
            WasmStatus::VerificationFailed,
            format!("json serialization error: {e}"),
        ),
    }
}

/// Format an exact byte count as a rounded 2-decimal binary `KiB` string using strictly integer math.
fn format_kib_integer(bytes: usize) -> String {
    let scaled_hundredths = (bytes * 100 + 512) / 1024;
    let whole = scaled_hundredths / 100;
    let frac = scaled_hundredths % 100;
    format!("{whole}.{frac:02}")
}

/// Parse a suite identifier string (`"0x0101"` or `"0x0102"`) via [`ValidatedSuiteId`].
fn parse_suite(raw: &str) -> Result<ValidatedSuiteId, (WasmStatus, String)> {
    let trimmed = raw.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| {
            (
                WasmStatus::InvalidInput,
                format!("invalid suite '{raw}': expected 0x0101 or 0x0102"),
            )
        })?;
    let val = u16::from_str_radix(hex_body, 16).map_err(|_| {
        (
            WasmStatus::InvalidInput,
            format!("invalid hexadecimal suite identifier '{raw}'"),
        )
    })?;
    ValidatedSuiteId::try_from(val).map_err(|err| {
        (
            WasmStatus::from_protocol_error(err),
            format!("unsupported or forbidden suite identifier '{raw}': {err}"),
        )
    })
}

/// Parse a header slot budget (`64`, `128`, or `256`) via [`HeaderBudget`].
fn parse_budget(budget: u64) -> Result<HeaderBudget, (WasmStatus, String)> {
    let b16 = u16::try_from(budget).map_err(|_| {
        (
            WasmStatus::InvalidInput,
            format!("invalid header budget {budget}: expected 64, 128, or 256"),
        )
    })?;
    HeaderBudget::try_from(b16).map_err(|err| {
        (
            WasmStatus::from_protocol_error(err),
            format!("invalid header budget {budget}: {err}"),
        )
    })
}

// =============================================================================
// Zero-Float Strict JSON Object Parser for Flat WasmRequest Payloads
// =============================================================================

/// Parsed JSON primitive value (zero floating-point support by construction).
#[derive(Debug)]
enum JsonVal {
    Str(String),
    Uint(u64),
    Bool,
    Null,
}

/// Minimal zero-float strict JSON flat-object parser preventing `serde_json` float codegen.
struct FlatJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> FlatJsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected byte 0x{expected:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated unicode escape".to_string());
        }
        let s = core::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid unicode escape bytes".to_string())?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| "invalid hex in unicode escape".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(u32::from(code))
                            .ok_or_else(|| "invalid unicode scalar escape".to_string())?;
                        out.push(ch);
                    }
                    _ => return Err("unsupported JSON string escape".to_string()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            } else {
                let rest = core::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected end of string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        let first = self.peek().ok_or_else(|| "expected integer".to_string())?;
        if first == b'0' {
            self.pos += 1;
            if let Some(next) = self.peek()
                && (next.is_ascii_digit() || next == b'.' || next == b'e' || next == b'E')
            {
                return Err("floating-point or leading-zero numbers are forbidden".to_string());
            }
            return Ok(0);
        }
        if !first.is_ascii_digit() {
            return Err("expected unsigned integer".to_string());
        }
        let mut acc: u64 = 0;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                acc = acc
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(b - b'0')))
                    .ok_or_else(|| "integer overflow in JSON request".to_string())?;
                self.pos += 1;
            } else if b == b'.' || b == b'e' || b == b'E' {
                return Err("floating-point numbers are forbidden in request".to_string());
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("empty integer literal".to_string());
        }
        Ok(acc)
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'0'..=b'9') => self.parse_uint().map(JsonVal::Uint),
            Some(b't') => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool)
                } else {
                    Err("invalid boolean literal".to_string())
                }
            }
            Some(b'f') => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool)
                } else {
                    Err("invalid boolean literal".to_string())
                }
            }
            Some(b'n') => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("invalid null literal".to_string())
                }
            }
            _ => Err(format!("unsupported JSON value at offset {}", self.pos)),
        }
    }

    fn parse_object(&mut self) -> Result<BTreeMap<String, JsonVal>, String> {
        self.skip_ws();
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.skip_ws();
            if self.pos != self.bytes.len() {
                return Err("trailing tokens after JSON object".to_string());
            }
            return Ok(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing tokens after JSON object".to_string());
        }
        Ok(map)
    }
}

fn get_opt_str<'a>(
    fields: &'a BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<&'a str>, String> {
    match fields.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s.as_str())),
        _ => Err(format!("field '{key}' must be a string")),
    }
}

fn get_req_str<'a>(fields: &'a BTreeMap<String, JsonVal>, key: &str) -> Result<&'a str, String> {
    get_opt_str(fields, key)?.ok_or_else(|| format!("missing required string field '{key}'"))
}

fn get_opt_u64(fields: &BTreeMap<String, JsonVal>, key: &str) -> Result<Option<u64>, String> {
    match fields.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Uint(n)) => Ok(Some(*n)),
        _ => Err(format!("field '{key}' must be an unsigned integer")),
    }
}

// =============================================================================
// Info Command
// =============================================================================

#[derive(Debug, Serialize)]
struct InfoBudgetSpec {
    budget_bytes: u16,
    payload_bytes: usize,
    k_fast_pk: u16,
    k_fast_ct: u16,
    k_slow_pk: u16,
    k_slow_ct: u16,
    fast_braid_ram_cap_bytes: usize,
    slow_braid_ram_cap_bytes: usize,
    total_session_ram_cap_bytes: usize,
    total_session_ram_cap_kib: String,
    min_wire_frame_bytes: usize,
}

#[derive(Debug, Serialize)]
struct InfoSuiteSpec {
    suite_id_hex: String,
    suite_id: u16,
    name: String,
    fast_pk_bytes: usize,
    fast_ct_bytes: usize,
    slow_pk_bytes: usize,
    slow_ct_bytes: usize,
    default_starvation_threshold: u32,
    min_starvation_threshold: u32,
    budgets: Vec<InfoBudgetSpec>,
}

#[derive(Debug, Serialize)]
struct InfoOutput {
    schema_version: String,
    command: String,
    protocol: String,
    protocol_version: u16,
    wasm_version: String,
    target_arch: String,
    research_prototype: bool,
    research_prototype_notice: String,
    excluded_primitives: Vec<String>,
    supported_budgets: Vec<u16>,
    d4_skipped_keys_cap_bytes: usize,
    prior_recv_chains_cap_bytes: usize,
    suites: Vec<InfoSuiteSpec>,
}

fn handle_info() -> (u32, Vec<u8>) {
    let mut suites = Vec::new();
    for (s, name) in [
        (ValidatedSuiteId::HQC256, "ML-KEM-1024 + X25519 + HQC-256"),
        (
            ValidatedSuiteId::EFRODO1344,
            "ML-KEM-1024 + X25519 + eFrodoKEM-1344",
        ),
    ] {
        let mut budgets = Vec::new();
        for b in [HeaderBudget::B64, HeaderBudget::B128, HeaderBudget::B256] {
            let total = s.total_session_ram_cap_bytes(b);
            budgets.push(InfoBudgetSpec {
                budget_bytes: b.as_u16(),
                payload_bytes: b.payload_bytes(),
                k_fast_pk: b.k_for_object_bytes(s.fast_pk_bytes()),
                k_fast_ct: b.k_for_object_bytes(s.fast_ct_bytes()),
                k_slow_pk: b.k_for_object_bytes(s.slow_pk_bytes()),
                k_slow_ct: b.k_for_object_bytes(s.slow_ct_bytes()),
                fast_braid_ram_cap_bytes: s.fast_braid_ram_cap_bytes(b),
                slow_braid_ram_cap_bytes: s.slow_braid_ram_cap_bytes(b),
                total_session_ram_cap_bytes: total,
                total_session_ram_cap_kib: format_kib_integer(total),
                min_wire_frame_bytes: b.min_wire_frame_bytes(),
            });
        }
        suites.push(InfoSuiteSpec {
            suite_id_hex: format!("0x{:04x}", s.as_u16()),
            suite_id: s.as_u16(),
            name: name.to_string(),
            fast_pk_bytes: s.fast_pk_bytes(),
            fast_ct_bytes: s.fast_ct_bytes(),
            slow_pk_bytes: s.slow_pk_bytes(),
            slow_ct_bytes: s.slow_ct_bytes(),
            default_starvation_threshold: s.default_starvation_threshold(),
            min_starvation_threshold: s.min_starvation_threshold(),
            budgets,
        });
    }

    let out = InfoOutput {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        command: "info".to_string(),
        protocol: "DualBraid v1.1".to_string(),
        protocol_version: PROTOCOL_VERSION,
        wasm_version: env!("CARGO_PKG_VERSION").to_string(),
        target_arch: std::env::consts::ARCH.to_string(),
        research_prototype: true,
        research_prototype_notice: RESEARCH_PROTOTYPE_NOTICE.to_string(),
        excluded_primitives: vec!["Classic McEliece (DEC-005)".to_string()],
        supported_budgets: vec![64, 128, 256],
        d4_skipped_keys_cap_bytes: MAX_SKIPPED_KEYS * SKIPPED_KEY_ENTRY_BYTES,
        prior_recv_chains_cap_bytes: MAX_RETAINED_RECV_CHAINS * PRIOR_RECV_CHAIN_ENTRY_BYTES,
        suites,
    };
    ok_json_response(&out)
}

// =============================================================================
// KAT Command
// =============================================================================

fn handle_kat() -> (u32, Vec<u8>) {
    match build_kat_json_payload() {
        Ok(json_str) => (WasmStatus::Success.as_u32(), json_str.into_bytes()),
        Err(err) => error_response(WasmStatus::VerificationFailed, err),
    }
}

// =============================================================================
// Self-Test Command
// =============================================================================

#[derive(Debug, Serialize)]
struct SelfTestCaseResult {
    name: String,
    passed: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct SelfTestOutput {
    schema_version: String,
    command: String,
    protocol: String,
    target_arch: String,
    research_prototype: bool,
    total_checks: usize,
    passed_checks: usize,
    all_passed: bool,
    checks: Vec<SelfTestCaseResult>,
}

fn run_live_handshake(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Result<(ConfirmedSession, ConfirmedSession, RespSeenEkRegistry), String> {
    let ik_i = IdentityKeyPair::generate().map_err(|e| format!("ik_i: {e}"))?;
    let ik_r = IdentityKeyPair::generate().map_err(|e| format!("ik_r: {e}"))?;
    let spk_r = SignedPreKeyPair::generate().map_err(|e| format!("spk_r: {e}"))?;
    let (bundle, priv_r) = ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r)
        .map_err(|e| format!("bundle: {e}"))?;
    let (pending_i, init_msg) = initiate_handshake(&ik_i, &bundle, b"wasm-self-test", b"st-m0")
        .map_err(|e| format!("initiate: {e}"))?;
    let pending_r = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg)
        .map_err(|e| format!("accept: {e}"))?;
    let mut reg = RespSeenEkRegistry::new();
    let (mut bob, pt0) = pending_r
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)
        .map_err(|e| format!("bob confirm: {e}"))?;
    if pt0.as_slice() != b"st-m0" {
        return Err("initial handshake plaintext mismatch".to_string());
    }
    let (reply, _) = bob.send(b"st-r0").map_err(|e| format!("bob reply: {e}"))?;
    let (mut alice, rpt0) = pending_i
        .confirm(&reply)
        .map_err(|e| format!("alice confirm: {e}"))?;
    if rpt0.as_slice() != b"st-r0" {
        return Err("confirm reply plaintext mismatch".to_string());
    }
    let (f_ab, _) = alice.send(b"st-ping").map_err(|e| format!("send: {e}"))?;
    let (p_ab, _) = bob.recv(&f_ab).map_err(|e| format!("recv: {e}"))?;
    if p_ab.as_slice() != b"st-ping" {
        return Err("bidirectional ping mismatch".to_string());
    }
    Ok((alice, bob, reg))
}

fn handle_self_test() -> (u32, Vec<u8>) {
    let mut checks = Vec::new();

    // 1. 16 canonical KDF labels and complete deterministic KAT roundtrip.
    let kat_res = build_kat_document();
    let kat_ok = kat_res.as_ref().is_ok_and(|d| {
        d.canonical_domain_labels.len() == 16
            && d.aead_ctx_vectors.open_roundtrip_verified
            && d.aead_ctx_vectors.tamper_rejected
            && d.suite_registry_vectors.all_rejected_verified
            && d.x25519_validation_vectors.all_negative_rejected_verified
            && d.wire_header_vectors.outer_header_104b.roundtrip_verified
            && d.wire_header_vectors
                .outer_header_104b
                .negative_checks_rejected
            && d.wire_header_vectors.chunk_negative_checks_rejected
            && d.gf16_vectors
                .cauchy_mds_vectors
                .iter()
                .all(|c| c.parity_only_decode_verified)
    });
    checks.push(SelfTestCaseResult {
        name: "kdf_13_labels_and_deterministic_kat".to_string(),
        passed: kat_ok,
        detail: if kat_ok {
            "all 13 SHAKE256 labels, CTX AEAD, GF(2^16) Cauchy MDS, and header KATs passed"
                .to_string()
        } else {
            "deterministic KAT check failed".to_string()
        },
    });

    // 2. CTX AEAD roundtrip, suite separation, and 1-bit tamper rejection.
    let aead_ok = (|| -> Result<(), DualBraidError> {
        let sid = [0x31u8; 32];
        let mk = [0x5Au8; 32];
        let nonce = [0x7Cu8; 24];
        let ad = b"wasm-ctx-aead-ad";
        let pt = b"wasm-ctx-aead-plaintext-payload";
        let (ct, tag1) = seal_ctx(
            ValidatedSuiteId::HQC256,
            &sid,
            MessageKey::from_bytes(mk),
            &nonce,
            ad,
            pt,
        )?;
        let opened = open_ctx(
            ValidatedSuiteId::HQC256,
            &sid,
            MessageKey::from_bytes(mk),
            &nonce,
            ad,
            &ct,
            &tag1,
        )?;
        let (_, tag2) = seal_ctx(
            ValidatedSuiteId::EFRODO1344,
            &sid,
            MessageKey::from_bytes(mk),
            &nonce,
            ad,
            pt,
        )?;
        let mut flipped = tag1;
        flipped[31] ^= 0x01;
        let tamp = open_ctx(
            ValidatedSuiteId::HQC256,
            &sid,
            MessageKey::from_bytes(mk),
            &nonce,
            ad,
            &ct,
            &flipped,
        );
        if opened.as_slice() == pt
            && tag1 != tag2
            && tamp == Err(DualBraidError::AuthenticationFailed)
        {
            Ok(())
        } else {
            Err(DualBraidError::InvalidInput)
        }
    })()
    .is_ok();
    checks.push(SelfTestCaseResult {
        name: "ctx_aead_roundtrip_suite_separation_and_tamper".to_string(),
        passed: aead_ok,
        detail: "XChaCha20-Poly1305 + 256-bit CTX passed roundtrip, 0x0101/0x0102 separation, and tamper check".to_string(),
    });

    // 3. GF(2^16) Cauchy MDS parity-only reconstruction across w=44, w=108, w=236.
    let gf16_ok = (|| -> Result<(), DualBraidError> {
        for (len, w) in [(160usize, 44usize), (400, 108), (800, 236)] {
            let data: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(97)) ^ (i >> 2) ^ 0x3C) as u8)
                .collect();
            let k = len.div_ceil(w) as u16;
            let mut parity_chunks = Vec::with_capacity(usize::from(k));
            for offset in 0..k {
                let idx = k + offset;
                let (k_out, payload) = encode_chunk_gf16(&data, w, idx)?;
                if k_out != k {
                    return Err(DualBraidError::InvalidInput);
                }
                parity_chunks.push((idx, payload));
            }
            let refs: Vec<(u16, &[u8])> = parity_chunks
                .iter()
                .map(|(i, p)| (*i, p.as_slice()))
                .collect();
            let decoded = decode_chunks_gf16(&refs, k, len, w)?;
            if decoded != data {
                return Err(DualBraidError::InvalidInput);
            }
        }
        Ok(())
    })()
    .is_ok();
    checks.push(SelfTestCaseResult {
        name: "gf16_cauchy_mds_parity_only_recovery".to_string(),
        passed: gf16_ok,
        detail: "GF(2^16) 0x1100B Cauchy MDS parity-only decode passed for w=44, w=108, w=236"
            .to_string(),
    });

    // 4. X25519 low-order, non-canonical, twist, and zero ChainKey rejection.
    let mut p_val = [0xFFu8; 32];
    p_val[0] = 0xED;
    p_val[31] = 0x7F;
    let mut twist_u2 = [0u8; 32];
    twist_u2[0] = 2;
    let x25519_ok = CURVE25519_LOW_ORDER_POINTS
        .iter()
        .all(|pt| ValidatedX25519PublicKey::try_from(*pt) == Err(DualBraidError::InvalidInput))
        && ValidatedX25519PublicKey::try_from(p_val) == Err(DualBraidError::InvalidInput)
        && ValidatedX25519PublicKey::try_from(twist_u2) == Err(DualBraidError::InvalidInput)
        && matches!(
            NonZeroChainKey::try_from([0u8; 32]),
            Err(DualBraidError::InvalidInput)
        );
    checks.push(SelfTestCaseResult {
        name: "x25519_low_order_twist_and_zero_ck_rejected".to_string(),
        passed: x25519_ok,
        detail: "all 8 low-order points, u=p, twist u=2, and zero NonZeroChainKey rejected"
            .to_string(),
    });

    // 5. Forbidden suite 0xFF01 (Classic McEliece), invalid budget, and FIXED_PAD == 0 rejection.
    let mut outer_zero_pad = [0u8; OUTER_PREFIX_BYTES];
    outer_zero_pad[0] = 0x01;
    outer_zero_pad[1] = 0x01;
    outer_zero_pad[2] = 0x01;
    outer_zero_pad[3] = 0x00; // FIXED_PAD == 0
    let policy_ok = ValidatedSuiteId::try_from(0xFF01) == Err(DualBraidError::InvalidInput)
        && ValidatedSuiteId::try_from(0x0000) == Err(DualBraidError::InvalidInput)
        && HeaderBudget::try_from(96) == Err(DualBraidError::InvalidInput)
        && OuterHeader::parse(&outer_zero_pad, ValidatedSuiteId::HQC256, &[0u8; 8])
            == Err(DualBraidError::InvalidInput);
    checks.push(SelfTestCaseResult {
        name: "forbidden_suite_0xff01_and_fixed_pad_zero_rejected".to_string(),
        passed: policy_ok,
        detail: "Classic McEliece (0xFF01), budget 96, and FIXED_PAD==0 rejected with InvalidInput"
            .to_string(),
    });

    // 6. Live CSPRNG KEM roundtrips and FO implicit-rejection checks (ML-KEM-1024, HQC-256, eFrodoKEM-1344).
    let kem_res: Result<(), String> = (|| {
        let ml_seed = MlKem1024Seed::generate().map_err(|e| format!("mlkem seed: {e}"))?;
        let ml_pk = mlkem::derive_public_key(&ml_seed);
        let (mut ml_ct, ml_ss_enc) =
            mlkem::encapsulate(&ml_pk).map_err(|e| format!("mlkem enc: {e}"))?;
        let ml_ss_dec =
            mlkem::decapsulate(&ml_seed, &ml_ct).map_err(|e| format!("mlkem dec: {e}"))?;
        if *ml_ss_enc != *ml_ss_dec {
            return Err("ML-KEM-1024 shared secret mismatch".to_string());
        }
        ml_ct[MLKEM1024_CT_BYTES - 1] ^= 0x01;
        let ml_ss_rej =
            mlkem::decapsulate(&ml_seed, &ml_ct).map_err(|e| format!("mlkem rej: {e}"))?;
        if *ml_ss_rej == *ml_ss_enc || *ml_ss_rej == [0u8; 32] {
            return Err("ML-KEM-1024 FO implicit rejection failed".to_string());
        }

        let hqc_seed = BackupKemSeed::generate().map_err(|e| format!("hqc seed: {e}"))?;
        let hqc_pk = hqc256::derive_public_key(&hqc_seed);
        let (mut hqc_ct, hqc_ss_enc) =
            hqc256::encapsulate(&hqc_pk[..]).map_err(|e| format!("hqc enc: {e}"))?;
        let hqc_ss_dec =
            hqc256::decapsulate(&hqc_seed, &hqc_ct[..]).map_err(|e| format!("hqc dec: {e}"))?;
        if *hqc_ss_enc != *hqc_ss_dec {
            return Err("HQC-256 shared secret mismatch".to_string());
        }
        hqc_ct[HQC256_CT_BYTES - 1] ^= 0x01;
        let hqc_ss_rej =
            hqc256::decapsulate(&hqc_seed, &hqc_ct[..]).map_err(|e| format!("hqc rej: {e}"))?;
        if *hqc_ss_rej == *hqc_ss_enc || *hqc_ss_rej == [0u8; 32] {
            return Err("HQC-256 FO implicit rejection failed".to_string());
        }

        let frodo_seed = BackupKemSeed::generate().map_err(|e| format!("frodo seed: {e}"))?;
        let frodo_pk = efrodo1344::derive_public_key(&frodo_seed);
        let (mut frodo_ct, frodo_ss_enc) =
            efrodo1344::encapsulate(&frodo_pk[..]).map_err(|e| format!("frodo enc: {e}"))?;
        let frodo_ss_dec = efrodo1344::decapsulate(&frodo_seed, &frodo_ct[..])
            .map_err(|e| format!("frodo dec: {e}"))?;
        if *frodo_ss_enc != *frodo_ss_dec {
            return Err("eFrodoKEM-1344 shared secret mismatch".to_string());
        }
        frodo_ct[EFRODO1344_CT_BYTES - 1] ^= 0x01;
        let frodo_ss_rej = efrodo1344::decapsulate(&frodo_seed, &frodo_ct[..])
            .map_err(|e| format!("frodo rej: {e}"))?;
        if *frodo_ss_rej == *frodo_ss_enc || *frodo_ss_rej == [0u8; 32] {
            return Err("eFrodoKEM-1344 FO implicit rejection failed".to_string());
        }

        Ok(())
    })();
    checks.push(SelfTestCaseResult {
        name: "live_csprng_kem_roundtrips_and_fo_implicit_rejection".to_string(),
        passed: kem_res.is_ok(),
        detail: kem_res.err().unwrap_or_else(|| {
            "ML-KEM-1024, HQC-256, and eFrodoKEM-1344 live keygen/encaps/decaps and FO rejection passed".to_string()
        }),
    });

    // 7. Live 0x0101 handshake, replay registry, and 1-bit CTX tamper rejection.
    let mut hqc_session: Option<ConfirmedSession> = None;
    let s101_res: Result<(), String> =
        match run_live_handshake(ValidatedSuiteId::HQC256, HeaderBudget::B128) {
            Ok((mut alice, mut bob, reg)) => {
                if reg.len() != 1 {
                    Err("unexpected replay registry size".to_string())
                } else {
                    match alice.send(b"tamper-check") {
                        Ok((mut frame, _)) => {
                            let last = frame.len().saturating_sub(1);
                            frame[last] ^= 0x80;
                            if !matches!(
                                bob.recv(&frame),
                                Err(DualBraidError::AuthenticationFailed)
                            ) {
                                Err("1-bit tampered CTX tag was not rejected".to_string())
                            } else {
                                hqc_session = Some(alice);
                                Ok(())
                            }
                        }
                        Err(e) => Err(format!("{e}")),
                    }
                }
            }
            Err(e) => Err(e),
        };
    checks.push(SelfTestCaseResult {
        name: "suite_0x0101_live_handshake_and_ctx_tamper_rejection".to_string(),
        passed: s101_res.is_ok(),
        detail: s101_res.err().unwrap_or_else(|| {
            "0x0101 B=128 handshake, messaging, and 1-bit tamper rejection passed".to_string()
        }),
    });

    // 8. Live 0x0102 handshake and messaging.
    let s102_res = run_live_handshake(ValidatedSuiteId::EFRODO1344, HeaderBudget::B256);
    checks.push(SelfTestCaseResult {
        name: "suite_0x0102_live_handshake_and_messaging".to_string(),
        passed: s102_res.is_ok(),
        detail: s102_res.err().unwrap_or_else(|| {
            "0x0102 B=256 handshake and bidirectional messaging passed".to_string()
        }),
    });

    // 9. Argon2id encrypted snapshot roundtrip, wrong passphrase, tamper, and downgrade rejection.
    let snap_res: Result<usize, String> = if let Some(ref alice) = hqc_session {
        (|| {
            let pass = b"wasm-self-test-argon2id-pass";
            let blob = alice
                .export_encrypted_snapshot(pass)
                .map_err(|e| format!("export failed: {e}"))?;
            if !matches!(
                ConfirmedSession::import_encrypted_snapshot(&blob, b"wrong-pass"),
                Err(DualBraidError::AuthenticationFailed)
            ) {
                return Err("wrong passphrase check failed".to_string());
            }
            let mut tampered = blob.clone();
            let last = tampered.len().saturating_sub(1);
            tampered[last] ^= 0x01;
            if !matches!(
                ConfirmedSession::import_encrypted_snapshot(&tampered, pass),
                Err(DualBraidError::AuthenticationFailed)
            ) {
                return Err("1-bit tampered snapshot check failed".to_string());
            }
            let mut weak = blob.clone();
            weak[12..16].copy_from_slice(&1024u32.to_be_bytes());
            if !matches!(
                ConfirmedSession::import_encrypted_snapshot(&weak, pass),
                Err(DualBraidError::InvalidInput)
            ) {
                return Err("downgraded Argon2id parameter check failed".to_string());
            }
            let restored = ConfirmedSession::import_encrypted_snapshot(&blob, pass)
                .map_err(|e| format!("import failed: {e}"))?;
            if restored.session_id() != alice.session_id() {
                return Err("restored session_id mismatch".to_string());
            }
            Ok(blob.len())
        })()
    } else {
        Err("prerequisite 0x0101 session unavailable".to_string())
    };
    checks.push(SelfTestCaseResult {
        name: "argon2id_snapshot_roundtrip_tamper_and_downgrade_rejection".to_string(),
        passed: snap_res.is_ok(),
        detail: match snap_res {
            Ok(len) => format!(
                "snapshot ({len} B) restored cleanly; wrong passphrase, 1-bit tamper, and downgraded Argon2id rejected"
            ),
            Err(e) => e,
        },
    });

    let total_checks = checks.len();
    let passed_checks = checks.iter().filter(|c| c.passed).count();
    let all_passed = passed_checks == total_checks;

    let out = SelfTestOutput {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        command: "self_test".to_string(),
        protocol: "DualBraid v1.1".to_string(),
        target_arch: std::env::consts::ARCH.to_string(),
        research_prototype: true,
        total_checks,
        passed_checks,
        all_passed,
        checks,
    };

    if !all_passed {
        return error_response(
            WasmStatus::VerificationFailed,
            format!("self_test failed: {passed_checks}/{total_checks} checks passed"),
        );
    }
    ok_json_response(&out)
}

// =============================================================================
// Demo Session Command
// =============================================================================

#[derive(Debug, Serialize)]
struct DemoSessionOutput {
    schema_version: String,
    command: String,
    protocol: String,
    target_arch: String,
    research_prototype: bool,
    suite_id_hex: String,
    budget_bytes: u16,
    messages_requested: u32,
    loss_percent: u8,
    session_id_hex: String,
    frames_sent: u64,
    frames_delivered: u64,
    frames_dropped: u64,
    frames_reordered: u64,
    initiator_coordinates: [u32; 2],
    responder_coordinates: [u32; 2],
    initiator_wire_epochs: [u32; 2],
    responder_wire_epochs: [u32; 2],
    peak_ram_usage_bytes: usize,
    ram_cap_bytes: usize,
    replay_registry_entries: usize,
    snapshot_roundtrip_verified: bool,
    negative_snapshot_checks_passed: bool,
    snapshot_bytes: usize,
    demo_snapshot_passphrase: String,
    demo_snapshot_hex: String,
}

#[inline]
const fn next_lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

fn handle_demo_session(fields: &BTreeMap<String, JsonVal>) -> (u32, Vec<u8>) {
    let suite_raw = match get_opt_str(fields, "suite") {
        Ok(Some(s)) => s,
        Ok(None) => "0x0101",
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let suite_id = match parse_suite(suite_raw) {
        Ok(s) => s,
        Err((st, m)) => return error_response(st, m),
    };
    let budget_u64 = match get_opt_u64(fields, "budget") {
        Ok(Some(b)) => b,
        Ok(None) => 128,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let budget = match parse_budget(budget_u64) {
        Ok(b) => b,
        Err((st, m)) => return error_response(st, m),
    };
    let messages_u64 = match get_opt_u64(fields, "messages") {
        Ok(Some(m)) => m,
        Ok(None) => 160,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let messages = match u32::try_from(messages_u64) {
        Ok(m) if (1..=MAX_DEMO_MESSAGES).contains(&m) => m,
        _ => {
            return error_response(
                WasmStatus::InvalidInput,
                format!("invalid messages {messages_u64}: expected 1..={MAX_DEMO_MESSAGES}"),
            );
        }
    };
    let loss_u64 = match get_opt_u64(fields, "loss_percent") {
        Ok(Some(l)) => l,
        Ok(None) => 5,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let loss_percent = match u8::try_from(loss_u64) {
        Ok(l) if l <= 30 => l,
        _ => {
            return error_response(
                WasmStatus::InvalidInput,
                format!("invalid loss_percent {loss_u64}: expected 0..=30"),
            );
        }
    };

    let res: Result<DemoSessionOutput, (WasmStatus, String)> = (|| {
        let ik_i = IdentityKeyPair::generate()
            .map_err(|e| (WasmStatus::from_protocol_error(e), format!("ik_i: {e}")))?;
        let ik_r = IdentityKeyPair::generate()
            .map_err(|e| (WasmStatus::from_protocol_error(e), format!("ik_r: {e}")))?;
        let spk_r = SignedPreKeyPair::generate()
            .map_err(|e| (WasmStatus::from_protocol_error(e), format!("spk_r: {e}")))?;
        let (bundle, prekey_priv) = ResponderPreKeyPrivate::generate_bundle(
            suite_id, budget, &ik_r, &spk_r,
        )
        .map_err(|e| {
            (
                WasmStatus::from_protocol_error(e),
                format!("generate_bundle: {e}"),
            )
        })?;

        let offered = b"dualbraid-v1.1-wasm-demo-offer:0x0101,0x0102";
        let (pending_i, init_msg) = initiate_handshake(&ik_i, &bundle, offered, b"wasm-demo-init")
            .map_err(|e| {
                (
                    WasmStatus::from_protocol_error(e),
                    format!("initiate_handshake: {e}"),
                )
            })?;
        let pending_r =
            accept_handshake(&ik_r, &spk_r, &prekey_priv, &bundle, &init_msg).map_err(|e| {
                (
                    WasmStatus::from_protocol_error(e),
                    format!("accept_handshake: {e}"),
                )
            })?;

        let mut replay_registry = RespSeenEkRegistry::new();
        let (mut bob, init_pt) = pending_r
            .confirm_with_replay_registry(&init_msg.initial_frame, &mut replay_registry)
            .map_err(|e| {
                (
                    WasmStatus::from_protocol_error(e),
                    format!("responder confirm: {e}"),
                )
            })?;
        if init_pt.as_slice() != b"wasm-demo-init" {
            return Err((
                WasmStatus::VerificationFailed,
                "initial handshake plaintext mismatch".to_string(),
            ));
        }

        let (bob_confirm, _) = bob.send(b"wasm-demo-confirm").map_err(|e| {
            (
                WasmStatus::from_protocol_error(e),
                format!("responder confirm reply: {e}"),
            )
        })?;
        let (mut alice, conf_pt) = pending_i.confirm(&bob_confirm).map_err(|e| {
            (
                WasmStatus::from_protocol_error(e),
                format!("initiator confirm: {e}"),
            )
        })?;
        if conf_pt.as_slice() != b"wasm-demo-confirm" {
            return Err((
                WasmStatus::VerificationFailed,
                "confirmation reply plaintext mismatch".to_string(),
            ));
        }

        let cap = alice.ram_cap_bytes();
        let mut peak_ram = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
        let mut frames_sent: u64 = 0;
        let mut frames_delivered: u64 = 0;
        let mut frames_dropped: u64 = 0;
        let mut frames_reordered: u64 = 0;
        let mut rng_state: u64 = 0xD0A1_B8A1_0001_0101u64
            ^ (u64::from(suite_id.as_u16()) << 32)
            ^ u64::from(budget.as_u16());

        let mut deliver_burst = |sender: &mut ConfirmedSession,
                                 receiver: &mut ConfirmedSession,
                                 prefix: &str,
                                 step: u32,
                                 rng: &mut u64|
         -> Result<(), (WasmStatus, String)> {
            let p1 = format!("{prefix}-{step}-0");
            let p2 = format!("{prefix}-{step}-1");
            let (f1, _) = sender
                .send(p1.as_bytes())
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("send 0: {e}")))?;
            let (f2, _) = sender
                .send(p2.as_bytes())
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("send 1: {e}")))?;
            frames_sent += 2;

            let roll1 = ((next_lcg(rng) >> 32) % 100) as u8;
            let roll2 = ((next_lcg(rng) >> 32) % 100) as u8;
            let drop1 = loss_percent > 0 && roll1 < loss_percent;
            let drop2 = loss_percent > 0 && !drop1 && roll2 < loss_percent;
            let reorder = !drop1 && !drop2 && step.is_multiple_of(5);

            if reorder {
                let (out2, _) = receiver.recv(&f2).map_err(|e| {
                    (
                        WasmStatus::from_protocol_error(e),
                        format!("recv reordered 1: {e}"),
                    )
                })?;
                if out2.as_slice() != p2.as_bytes() {
                    return Err((
                        WasmStatus::VerificationFailed,
                        "reordered plaintext 1 mismatch".to_string(),
                    ));
                }
                let (out1, _) = receiver.recv(&f1).map_err(|e| {
                    (
                        WasmStatus::from_protocol_error(e),
                        format!("recv reordered 0: {e}"),
                    )
                })?;
                if out1.as_slice() != p1.as_bytes() {
                    return Err((
                        WasmStatus::VerificationFailed,
                        "reordered plaintext 0 mismatch".to_string(),
                    ));
                }
                frames_delivered += 2;
                frames_reordered += 2;
            } else {
                if drop1 {
                    frames_dropped += 1;
                } else {
                    let (out1, _) = receiver.recv(&f1).map_err(|e| {
                        (WasmStatus::from_protocol_error(e), format!("recv 0: {e}"))
                    })?;
                    if out1.as_slice() != p1.as_bytes() {
                        return Err((
                            WasmStatus::VerificationFailed,
                            "plaintext 0 mismatch".to_string(),
                        ));
                    }
                    frames_delivered += 1;
                }
                if drop2 {
                    frames_dropped += 1;
                } else {
                    let (out2, _) = receiver.recv(&f2).map_err(|e| {
                        (WasmStatus::from_protocol_error(e), format!("recv 1: {e}"))
                    })?;
                    if out2.as_slice() != p2.as_bytes() {
                        return Err((
                            WasmStatus::VerificationFailed,
                            "plaintext 1 mismatch".to_string(),
                        ));
                    }
                    frames_delivered += 1;
                }
            }

            let cur_ram = sender.ram_usage_bytes().max(receiver.ram_usage_bytes());
            if cur_ram > cap {
                return Err((
                    WasmStatus::QuotaExceeded,
                    format!("RAM ceiling exceeded: {cur_ram} > {cap}"),
                ));
            }
            if cur_ram > peak_ram {
                peak_ram = cur_ram;
            }
            Ok(())
        };

        for step in 0..messages {
            deliver_burst(&mut alice, &mut bob, "alice", step, &mut rng_state)?;
            deliver_burst(&mut bob, &mut alice, "bob", step, &mut rng_state)?;
        }

        let snapshot_blob = alice
            .export_encrypted_snapshot(DEMO_SNAPSHOT_PASSPHRASE.as_bytes())
            .map_err(|e| {
                (
                    WasmStatus::from_protocol_error(e),
                    format!("export_encrypted_snapshot: {e}"),
                )
            })?;

        // Negative snapshot checks inside WASM: wrong passphrase, 1-bit tamper, downgraded Argon2id.
        let wrong_pass_rejected = matches!(
            ConfirmedSession::import_encrypted_snapshot(&snapshot_blob, b"wrong-passphrase"),
            Err(DualBraidError::AuthenticationFailed)
        );
        let mut tampered_blob = snapshot_blob.clone();
        if let Some(last) = tampered_blob.last_mut() {
            *last ^= 0x01;
        }
        let tamper_rejected = matches!(
            ConfirmedSession::import_encrypted_snapshot(
                &tampered_blob,
                DEMO_SNAPSHOT_PASSPHRASE.as_bytes(),
            ),
            Err(DualBraidError::AuthenticationFailed)
        );
        let mut weak_blob = snapshot_blob.clone();
        if weak_blob.len() >= 16 {
            weak_blob[12..16].copy_from_slice(&1024u32.to_be_bytes());
        }
        let weak_rejected = matches!(
            ConfirmedSession::import_encrypted_snapshot(
                &weak_blob,
                DEMO_SNAPSHOT_PASSPHRASE.as_bytes(),
            ),
            Err(DualBraidError::InvalidInput)
        );
        let negative_checks_ok = wrong_pass_rejected && tamper_rejected && weak_rejected;
        if !negative_checks_ok {
            return Err((
                WasmStatus::VerificationFailed,
                "snapshot negative security checks failed".to_string(),
            ));
        }

        let mut restored_alice = ConfirmedSession::import_encrypted_snapshot(
            &snapshot_blob,
            DEMO_SNAPSHOT_PASSPHRASE.as_bytes(),
        )
        .map_err(|e| {
            (
                WasmStatus::from_protocol_error(e),
                format!("import_encrypted_snapshot: {e}"),
            )
        })?;

        let post_msg = b"wasm-demo-post-snapshot-verification";
        let (post_frame, _) = restored_alice.send(post_msg).map_err(|e| {
            (
                WasmStatus::from_protocol_error(e),
                format!("post-restore send: {e}"),
            )
        })?;
        let (post_pt, _) = bob.recv(&post_frame).map_err(|e| {
            (
                WasmStatus::from_protocol_error(e),
                format!("post-restore recv: {e}"),
            )
        })?;
        let snapshot_ok = restored_alice.session_id() == alice.session_id()
            && post_pt.as_slice() == post_msg.as_slice();
        if !snapshot_ok {
            return Err((
                WasmStatus::VerificationFailed,
                "snapshot roundtrip verification failed".to_string(),
            ));
        }
        frames_sent += 1;
        frames_delivered += 1;

        let (af, as_e) = restored_alice.coordinates();
        let (bf, bs_e) = bob.coordinates();
        let (awf, aws) = restored_alice.wire_epochs();
        let (bwf, bws) = bob.wire_epochs();

        Ok(DemoSessionOutput {
            schema_version: WASM_SCHEMA_VERSION.to_string(),
            command: "demo_session".to_string(),
            protocol: "DualBraid v1.1".to_string(),
            target_arch: std::env::consts::ARCH.to_string(),
            research_prototype: true,
            suite_id_hex: format!("0x{:04x}", suite_id.as_u16()),
            budget_bytes: budget.as_u16(),
            messages_requested: messages,
            loss_percent,
            session_id_hex: hex::encode(restored_alice.session_id()),
            frames_sent,
            frames_delivered,
            frames_dropped,
            frames_reordered,
            initiator_coordinates: [af, as_e],
            responder_coordinates: [bf, bs_e],
            initiator_wire_epochs: [awf, aws],
            responder_wire_epochs: [bwf, bws],
            peak_ram_usage_bytes: peak_ram,
            ram_cap_bytes: cap,
            replay_registry_entries: replay_registry.len(),
            snapshot_roundtrip_verified: snapshot_ok,
            negative_snapshot_checks_passed: negative_checks_ok,
            snapshot_bytes: snapshot_blob.len(),
            demo_snapshot_passphrase: DEMO_SNAPSHOT_PASSPHRASE.to_string(),
            demo_snapshot_hex: hex::encode(&snapshot_blob),
        })
    })();

    match res {
        Ok(out) => ok_json_response(&out),
        Err((st, msg)) => error_response(st, msg),
    }
}

// =============================================================================
// Verify Snapshot Command
// =============================================================================

#[derive(Debug, Serialize)]
struct VerifySnapshotOutput {
    schema_version: String,
    command: String,
    verified: bool,
    snapshot_bytes: usize,
    suite_id_hex: String,
    budget_bytes: u16,
    session_id_hex: String,
    coordinates: [u32; 2],
    wire_epochs: [u32; 2],
    ram_usage_bytes: usize,
    ram_cap_bytes: usize,
}

fn handle_verify_snapshot(fields: &BTreeMap<String, JsonVal>) -> (u32, Vec<u8>) {
    let passphrase = match get_req_str(fields, "passphrase") {
        Ok(p) => p,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let hex_str = match get_req_str(fields, "snapshot_hex") {
        Ok(h) => h.trim(),
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    if hex_str.is_empty() {
        return error_response(WasmStatus::InvalidInput, "snapshot_hex must be non-empty");
    }
    let blob = match hex::decode(hex_str) {
        Ok(b) => b,
        Err(e) => {
            return error_response(
                WasmStatus::InvalidInput,
                format!("invalid hexadecimal snapshot input: {e}"),
            );
        }
    };
    let session = match ConfirmedSession::import_encrypted_snapshot(&blob, passphrase.as_bytes()) {
        Ok(s) => s,
        Err(e) => {
            return error_response(
                WasmStatus::from_protocol_error(e),
                format!("encrypted snapshot verification failed: {e}"),
            );
        }
    };
    let (e_f, e_s) = session.coordinates();
    let (wf, ws) = session.wire_epochs();
    let out = VerifySnapshotOutput {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        command: "verify_snapshot".to_string(),
        verified: true,
        snapshot_bytes: blob.len(),
        suite_id_hex: format!("0x{:04x}", session.suite_id().as_u16()),
        budget_bytes: session.budget().as_u16(),
        session_id_hex: hex::encode(session.session_id()),
        coordinates: [e_f, e_s],
        wire_epochs: [wf, ws],
        ram_usage_bytes: session.ram_usage_bytes(),
        ram_cap_bytes: session.ram_cap_bytes(),
    };
    ok_json_response(&out)
}

// =============================================================================
// Validate Frame Command
// =============================================================================

#[derive(Debug, Serialize)]
struct ValidateFrameOutput {
    schema_version: String,
    command: String,
    valid: bool,
    input_bytes: usize,
    frame_scope: String,
    suite_id_hex: String,
    budget_bytes: u16,
    init_handshake: bool,
    session_id_hash_hex: String,
    epoch_chain_id: u32,
    msg_num: u32,
    prev_chain_len: u32,
    dh_ephemeral_pk_hex: String,
}

fn handle_validate_frame(fields: &BTreeMap<String, JsonVal>) -> (u32, Vec<u8>) {
    let suite_raw = match get_req_str(fields, "suite") {
        Ok(s) => s,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let suite_id = match parse_suite(suite_raw) {
        Ok(s) => s,
        Err((st, m)) => return error_response(st, m),
    };
    let budget_u64 = match get_opt_u64(fields, "budget") {
        Ok(Some(b)) => b,
        Ok(None) => return error_response(WasmStatus::InvalidInput, "missing budget field"),
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let budget = match parse_budget(budget_u64) {
        Ok(b) => b,
        Err((st, m)) => return error_response(st, m),
    };
    let frame_hex = match get_req_str(fields, "frame_hex") {
        Ok(h) => h.trim(),
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let bytes = match hex::decode(frame_hex) {
        Ok(b) => b,
        Err(e) => {
            return error_response(
                WasmStatus::InvalidInput,
                format!("invalid hexadecimal frame input: {e}"),
            );
        }
    };
    let min_full = budget.min_wire_frame_bytes();
    let frame_scope = if bytes.len() == OUTER_PREFIX_BYTES {
        "outer_header_104b"
    } else if bytes.len() >= min_full {
        "full_wire_frame"
    } else {
        return error_response(
            WasmStatus::InvalidInput,
            format!(
                "invalid frame length {} B: expected {} B outer header or >= {} B full frame",
                bytes.len(),
                OUTER_PREFIX_BYTES,
                min_full
            ),
        );
    };

    let sid_hash: [u8; 8] = match get_opt_str(fields, "sid_hash_hex") {
        Ok(Some(sid_hex)) => {
            let decoded = match hex::decode(sid_hex.trim()) {
                Ok(d) => d,
                Err(e) => {
                    return error_response(
                        WasmStatus::InvalidInput,
                        format!("invalid sid_hash_hex: {e}"),
                    );
                }
            };
            match decoded.try_into() {
                Ok(arr) => arr,
                Err(_) => {
                    return error_response(
                        WasmStatus::InvalidInput,
                        "sid_hash_hex must decode to exactly 8 bytes",
                    );
                }
            }
        }
        Ok(None) => {
            let mut h = [0u8; 8];
            h.copy_from_slice(&bytes[4..12]);
            h
        }
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };

    let outer = match OuterHeader::parse(&bytes[..OUTER_PREFIX_BYTES], suite_id, &sid_hash) {
        Ok(o) => o,
        Err(e) => {
            return error_response(
                WasmStatus::from_protocol_error(e),
                format!("Layer 1 OuterHeader validation failed: {e}"),
            );
        }
    };

    let out = ValidateFrameOutput {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        command: "validate_frame".to_string(),
        valid: true,
        input_bytes: bytes.len(),
        frame_scope: frame_scope.to_string(),
        suite_id_hex: format!("0x{:04x}", outer.suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        init_handshake: outer.init_handshake,
        session_id_hash_hex: hex::encode(outer.session_id_hash),
        epoch_chain_id: outer.epoch_chain_id,
        msg_num: outer.msg_num,
        prev_chain_len: outer.prev_chain_len,
        dh_ephemeral_pk_hex: hex::encode(outer.dh_ephemeral_pk.as_bytes()),
    };
    ok_json_response(&out)
}

// =============================================================================
// Benchmark Fixture State Machine (`bench_prepare`, `db_bench_run`, `bench_clear`, `bench_op`)
// =============================================================================

enum BenchFixture {
    X25519KeygenDh {
        peer_pk: ValidatedX25519PublicKey,
    },
    Mlkem1024Keygen,
    Mlkem1024Encaps {
        pk: Box<[u8; 1_568]>,
    },
    Mlkem1024Decaps {
        seed: MlKem1024Seed,
        ct: Box<[u8; MLKEM1024_CT_BYTES]>,
    },
    Hqc256Keygen,
    Hqc256Encaps {
        pk: Box<[u8; 7_237]>,
    },
    Hqc256Decaps {
        seed: BackupKemSeed,
        ct: Box<[u8; HQC256_CT_BYTES]>,
    },
    Efrodo1344Keygen,
    Efrodo1344Encaps {
        pk: Box<[u8; 21_520]>,
    },
    Efrodo1344Decaps {
        seed: BackupKemSeed,
        ct: Box<[u8; EFRODO1344_CT_BYTES]>,
    },
    Gf16Cauchy {
        data: Vec<u8>,
        w: usize,
        k: u16,
        sys_count: u16,
    },
    CtxAead {
        plaintext: Vec<u8>,
        ad: [u8; 104],
        sid: [u8; 32],
        mk: [u8; 32],
        nonce: [u8; 24],
    },
    Argon2idSnapshot {
        session: Box<ConfirmedSession>,
        passphrase: Vec<u8>,
        last_snapshot_bytes: usize,
    },
    SessionHandshake {
        ik_i: IdentityKeyPair,
        ik_r: IdentityKeyPair,
        spk_r: SignedPreKeyPair,
        bundle: Box<ResponderPreKeyBundle>,
        prekey_priv: Box<ResponderPreKeyPrivate>,
    },
    Session100Msg {
        alice: Box<ConfirmedSession>,
        bob: Box<ConfirmedSession>,
        payload: [u8; 64],
        ram_cap_bytes: usize,
        peak_ram_bytes: usize,
        last_frame_bytes: usize,
        min_wire_frame_bytes: usize,
    },
}

static ACTIVE_BENCH: OnceLock<Mutex<Option<BenchFixture>>> = OnceLock::new();

fn bench_slot() -> &'static Mutex<Option<BenchFixture>> {
    ACTIVE_BENCH.get_or_init(|| Mutex::new(None))
}

fn build_gf16_fixture(len: usize, w: usize, parity_count: u16) -> Result<BenchFixture, String> {
    let data: Vec<u8> = (0..len)
        .map(|i| ((i.wrapping_mul(131)) ^ (i >> 3) ^ 0x5A) as u8)
        .collect();
    let k = len.div_ceil(w) as u16;
    if parity_count > k {
        return Err("parity_count exceeds k".to_string());
    }
    Ok(BenchFixture::Gf16Cauchy {
        data,
        w,
        k,
        sys_count: k - parity_count,
    })
}

fn build_bench_fixture(
    op: &str,
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Result<BenchFixture, (WasmStatus, String)> {
    match op {
        "x25519_keygen_dh" => {
            let peer_sk = X25519SecretKey::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            Ok(BenchFixture::X25519KeygenDh {
                peer_pk: peer_sk.public_key(),
            })
        }
        "mlkem1024_keygen" => Ok(BenchFixture::Mlkem1024Keygen),
        "mlkem1024_encaps" => {
            let seed = MlKem1024Seed::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let pk = Box::new(mlkem::derive_public_key(&seed));
            Ok(BenchFixture::Mlkem1024Encaps { pk })
        }
        "mlkem1024_decaps" => {
            let seed = MlKem1024Seed::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let pk = mlkem::derive_public_key(&seed);
            let (ct, _) = mlkem::encapsulate(&pk)
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            Ok(BenchFixture::Mlkem1024Decaps {
                seed,
                ct: Box::new(ct),
            })
        }
        "hqc256_keygen" => Ok(BenchFixture::Hqc256Keygen),
        "hqc256_encaps" => {
            let seed = BackupKemSeed::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let pk = hqc256::derive_public_key(&seed);
            Ok(BenchFixture::Hqc256Encaps { pk })
        }
        "hqc256_decaps" => {
            let seed = BackupKemSeed::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let pk = hqc256::derive_public_key(&seed);
            let (ct, _) = hqc256::encapsulate(&pk[..])
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            Ok(BenchFixture::Hqc256Decaps { seed, ct })
        }
        "efrodo1344_keygen" => Ok(BenchFixture::Efrodo1344Keygen),
        "efrodo1344_encaps" => {
            let seed = BackupKemSeed::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let pk = efrodo1344::derive_public_key(&seed);
            Ok(BenchFixture::Efrodo1344Encaps { pk })
        }
        "efrodo1344_decaps" => {
            let seed = BackupKemSeed::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let pk = efrodo1344::derive_public_key(&seed);
            let (ct, _) = efrodo1344::encapsulate(&pk[..])
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            Ok(BenchFixture::Efrodo1344Decaps { seed, ct })
        }
        "gf16_cauchy_mlkem_b128_encode_decode" => {
            build_gf16_fixture(1_568, 108, 3).map_err(|e| (WasmStatus::InvalidInput, e))
        }
        "gf16_cauchy_hqc_b128_encode_decode" => {
            build_gf16_fixture(14_421, 108, 14).map_err(|e| (WasmStatus::InvalidInput, e))
        }
        "gf16_cauchy_hqc_b256_encode_decode" => {
            build_gf16_fixture(14_421, 236, 7).map_err(|e| (WasmStatus::InvalidInput, e))
        }
        "ctx_aead_seal_open_256b" => Ok(BenchFixture::CtxAead {
            plaintext: vec![0xA5u8; 256],
            ad: [0x11u8; 104],
            sid: [0x22u8; 32],
            mk: [0x33u8; 32],
            nonce: [0x44u8; 24],
        }),
        "ctx_aead_seal_open_4096b" => Ok(BenchFixture::CtxAead {
            plaintext: vec![0x5Au8; 4_096],
            ad: [0x11u8; 104],
            sid: [0x22u8; 32],
            mk: [0x33u8; 32],
            nonce: [0x44u8; 24],
        }),
        "argon2id_snapshot_export_import" => {
            let (alice, _, _) = run_live_handshake(ValidatedSuiteId::HQC256, HeaderBudget::B128)
                .map_err(|e| (WasmStatus::VerificationFailed, e))?;
            Ok(BenchFixture::Argon2idSnapshot {
                session: Box::new(alice),
                passphrase: b"bench-argon2id-passphrase-v1.1".to_vec(),
                last_snapshot_bytes: 0,
            })
        }
        "session_handshake" => {
            let ik_i = IdentityKeyPair::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let ik_r = IdentityKeyPair::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let spk_r = SignedPreKeyPair::generate()
                .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            let (bundle, prekey_priv) =
                ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r)
                    .map_err(|e| (WasmStatus::from_protocol_error(e), format!("{e}")))?;
            Ok(BenchFixture::SessionHandshake {
                ik_i,
                ik_r,
                spk_r,
                bundle: Box::new(bundle),
                prekey_priv: Box::new(prekey_priv),
            })
        }
        "session_100msg" => {
            let (alice, bob, _) = run_live_handshake(suite_id, budget)
                .map_err(|e| (WasmStatus::VerificationFailed, e))?;
            let cap = alice.ram_cap_bytes();
            let cur = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
            Ok(BenchFixture::Session100Msg {
                alice: Box::new(alice),
                bob: Box::new(bob),
                payload: [0x5Au8; 64],
                ram_cap_bytes: cap,
                peak_ram_bytes: cur,
                last_frame_bytes: 0,
                min_wire_frame_bytes: budget.min_wire_frame_bytes(),
            })
        }
        _ => Err((
            WasmStatus::InvalidInput,
            format!("unknown benchmark op '{op}'"),
        )),
    }
}

fn execute_bench_step(fixture: &mut BenchFixture) -> Result<(), DualBraidError> {
    match fixture {
        BenchFixture::X25519KeygenDh { peer_pk } => {
            let sk = X25519SecretKey::generate()?;
            let pk = sk.public_key();
            let ss = sk.diffie_hellman(peer_pk)?;
            black_box((pk, *ss));
            Ok(())
        }
        BenchFixture::Mlkem1024Keygen => {
            let seed = MlKem1024Seed::generate()?;
            let pk = mlkem::derive_public_key(&seed);
            black_box(pk[0]);
            Ok(())
        }
        BenchFixture::Mlkem1024Encaps { pk } => {
            let (ct, ss) = mlkem::encapsulate(black_box(&pk[..]))?;
            black_box((ct[0], ss[0]));
            Ok(())
        }
        BenchFixture::Mlkem1024Decaps { seed, ct } => {
            let ss = mlkem::decapsulate(seed, black_box(&ct[..]))?;
            black_box(ss[0]);
            Ok(())
        }
        BenchFixture::Hqc256Keygen => {
            let seed = BackupKemSeed::generate()?;
            let pk = hqc256::derive_public_key(&seed);
            black_box(pk[0]);
            Ok(())
        }
        BenchFixture::Hqc256Encaps { pk } => {
            let (ct, ss) = hqc256::encapsulate(black_box(&pk[..]))?;
            black_box((ct[0], ss[0]));
            Ok(())
        }
        BenchFixture::Hqc256Decaps { seed, ct } => {
            let ss = hqc256::decapsulate(seed, black_box(&ct[..]))?;
            black_box(ss[0]);
            Ok(())
        }
        BenchFixture::Efrodo1344Keygen => {
            let seed = BackupKemSeed::generate()?;
            let pk = efrodo1344::derive_public_key(&seed);
            black_box(pk[0]);
            Ok(())
        }
        BenchFixture::Efrodo1344Encaps { pk } => {
            let (ct, ss) = efrodo1344::encapsulate(black_box(&pk[..]))?;
            black_box((ct[0], ss[0]));
            Ok(())
        }
        BenchFixture::Efrodo1344Decaps { seed, ct } => {
            let ss = efrodo1344::decapsulate(seed, black_box(&ct[..]))?;
            black_box(ss[0]);
            Ok(())
        }
        BenchFixture::Gf16Cauchy {
            data,
            w,
            k,
            sys_count,
        } => {
            let mut chunks: Vec<(u16, Vec<u8>)> = Vec::with_capacity(usize::from(*k));
            for idx in 0..*sys_count {
                let (_, payload) = encode_chunk_gf16(data, *w, idx)?;
                chunks.push((idx, payload));
            }
            let parity_count = *k - *sys_count;
            for offset in 0..parity_count {
                let idx = *k + offset;
                let (_, payload) = encode_chunk_gf16(data, *w, idx)?;
                chunks.push((idx, payload));
            }
            let refs: Vec<(u16, &[u8])> = chunks.iter().map(|(i, p)| (*i, p.as_slice())).collect();
            let decoded = decode_chunks_gf16(&refs, *k, data.len(), *w)?;
            if decoded.len() != data.len() {
                return Err(DualBraidError::InvalidInput);
            }
            black_box(decoded[0]);
            Ok(())
        }
        BenchFixture::CtxAead {
            plaintext,
            ad,
            sid,
            mk,
            nonce,
        } => {
            let (ct, tag) = seal_ctx(
                ValidatedSuiteId::HQC256,
                sid,
                MessageKey::from_bytes(*mk),
                nonce,
                ad,
                black_box(plaintext.as_slice()),
            )?;
            let pt = open_ctx(
                ValidatedSuiteId::HQC256,
                sid,
                MessageKey::from_bytes(*mk),
                nonce,
                ad,
                &ct,
                &tag,
            )?;
            black_box(pt[0]);
            Ok(())
        }
        BenchFixture::Argon2idSnapshot {
            session,
            passphrase,
            last_snapshot_bytes,
        } => {
            let blob = session.export_encrypted_snapshot(passphrase)?;
            *last_snapshot_bytes = blob.len();
            let restored = ConfirmedSession::import_encrypted_snapshot(&blob, passphrase)?;
            black_box(restored.session_id()[0]);
            Ok(())
        }
        BenchFixture::SessionHandshake {
            ik_i,
            ik_r,
            spk_r,
            bundle,
            prekey_priv,
        } => {
            let (pending_i, init_msg) =
                initiate_handshake(ik_i, bundle, b"bench-offer", b"bench-init")?;
            let pending_r = accept_handshake(ik_r, spk_r, prekey_priv, bundle, &init_msg)?;
            let mut reg = RespSeenEkRegistry::new();
            let (mut bob, _) =
                pending_r.confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)?;
            let (reply, _) = bob.send(b"bench-confirm")?;
            let (alice, _) = pending_i.confirm(&reply)?;
            black_box((alice.session_id()[0], bob.session_id()[0]));
            Ok(())
        }
        BenchFixture::Session100Msg {
            alice,
            bob,
            payload,
            ram_cap_bytes,
            peak_ram_bytes,
            last_frame_bytes,
            min_wire_frame_bytes,
        } => {
            for _ in 0..50 {
                let (f_ab, _) = alice.send(black_box(payload.as_slice()))?;
                *last_frame_bytes = f_ab.len();
                let (pt_ab, _) = bob.recv(&f_ab)?;
                black_box(pt_ab[0]);

                let (f_ba, _) = bob.send(black_box(payload.as_slice()))?;
                let (pt_ba, _) = alice.recv(&f_ba)?;
                black_box(pt_ba[0]);

                let cur = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
                if cur > *ram_cap_bytes {
                    return Err(DualBraidError::QuotaExceeded);
                }
                if cur > *peak_ram_bytes {
                    *peak_ram_bytes = cur;
                }
            }
            if *last_frame_bytes != *min_wire_frame_bytes + payload.len() {
                return Err(DualBraidError::InvalidInput);
            }
            Ok(())
        }
    }
}

/// Execute `batch_iters` iterations of the currently prepared benchmark fixture.
///
/// Called directly from [`crate::ffi::db_bench_run`] with zero JSON parsing overhead inside the
/// timed loop.
pub fn run_prepared_bench_batch(batch_iters: u32) -> u32 {
    if batch_iters == 0 || batch_iters > MAX_BENCH_ITERS {
        return WasmStatus::InvalidInput.as_u32();
    }
    let mut guard = match bench_slot().lock() {
        Ok(g) => g,
        Err(_) => return WasmStatus::VerificationFailed.as_u32(),
    };
    let Some(fixture) = guard.as_mut() else {
        return WasmStatus::InvalidInput.as_u32();
    };
    for _ in 0..batch_iters {
        if let Err(err) = execute_bench_step(fixture) {
            return WasmStatus::from_protocol_error(err).as_u32();
        }
    }
    WasmStatus::Success.as_u32()
}

#[derive(Debug, Serialize)]
struct BenchPrepareOutput {
    schema_version: String,
    command: String,
    op: String,
    suite_id_hex: String,
    budget_bytes: u16,
    ready: bool,
}

fn handle_bench_prepare(fields: &BTreeMap<String, JsonVal>) -> (u32, Vec<u8>) {
    let op = match get_req_str(fields, "op") {
        Ok(s) => s,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let suite_raw = match get_opt_str(fields, "suite") {
        Ok(Some(s)) => s,
        Ok(None) => "0x0101",
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let suite_id = match parse_suite(suite_raw) {
        Ok(s) => s,
        Err((st, m)) => return error_response(st, m),
    };
    let budget_u64 = match get_opt_u64(fields, "budget") {
        Ok(Some(b)) => b,
        Ok(None) => 128,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let budget = match parse_budget(budget_u64) {
        Ok(b) => b,
        Err((st, m)) => return error_response(st, m),
    };

    let fixture = match build_bench_fixture(op, suite_id, budget) {
        Ok(f) => f,
        Err((st, m)) => return error_response(st, m),
    };
    let mut guard = match bench_slot().lock() {
        Ok(g) => g,
        Err(_) => {
            return error_response(WasmStatus::VerificationFailed, "benchmark mutex poisoned");
        }
    };
    *guard = Some(fixture);
    drop(guard);

    ok_json_response(&BenchPrepareOutput {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        command: "bench_prepare".to_string(),
        op: op.to_string(),
        suite_id_hex: format!("0x{:04x}", suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        ready: true,
    })
}

#[derive(Debug, Serialize)]
struct BenchClearOutput {
    schema_version: String,
    command: String,
    cleared: bool,
    peak_ram_bytes: Option<usize>,
    ram_cap_bytes: Option<usize>,
    last_frame_bytes: Option<usize>,
    min_wire_frame_bytes: Option<usize>,
    last_snapshot_bytes: Option<usize>,
}

fn handle_bench_clear() -> (u32, Vec<u8>) {
    let mut guard = match bench_slot().lock() {
        Ok(g) => g,
        Err(_) => {
            return error_response(WasmStatus::VerificationFailed, "benchmark mutex poisoned");
        }
    };
    let (peak_ram, ram_cap, last_frame, min_wire, last_snap) = match guard.as_ref() {
        Some(BenchFixture::Session100Msg {
            peak_ram_bytes,
            ram_cap_bytes,
            last_frame_bytes,
            min_wire_frame_bytes,
            ..
        }) => (
            Some(*peak_ram_bytes),
            Some(*ram_cap_bytes),
            Some(*last_frame_bytes),
            Some(*min_wire_frame_bytes),
            None,
        ),
        Some(BenchFixture::Argon2idSnapshot {
            last_snapshot_bytes,
            ..
        }) => (None, None, None, None, Some(*last_snapshot_bytes)),
        _ => (None, None, None, None, None),
    };
    *guard = None;
    drop(guard);

    ok_json_response(&BenchClearOutput {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        command: "bench_clear".to_string(),
        cleared: true,
        peak_ram_bytes: peak_ram,
        ram_cap_bytes: ram_cap,
        last_frame_bytes: last_frame,
        min_wire_frame_bytes: min_wire,
        last_snapshot_bytes: last_snap,
    })
}

#[derive(Debug, Serialize)]
struct BenchOpOutput {
    schema_version: String,
    command: String,
    op: String,
    iterations: u32,
    suite_id_hex: String,
    budget_bytes: u16,
    completed: bool,
    peak_ram_bytes: Option<usize>,
    ram_cap_bytes: Option<usize>,
    last_frame_bytes: Option<usize>,
    min_wire_frame_bytes: Option<usize>,
    last_snapshot_bytes: Option<usize>,
}

fn handle_bench_op(fields: &BTreeMap<String, JsonVal>) -> (u32, Vec<u8>) {
    let op = match get_req_str(fields, "op") {
        Ok(s) => s,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let iters_u64 = match get_opt_u64(fields, "iterations") {
        Ok(Some(n)) => n,
        Ok(None) => 1,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let iterations = match u32::try_from(iters_u64) {
        Ok(n) if (1..=MAX_BENCH_ITERS).contains(&n) => n,
        _ => {
            return error_response(
                WasmStatus::InvalidInput,
                format!("invalid iterations {iters_u64}: expected 1..={MAX_BENCH_ITERS}"),
            );
        }
    };
    let suite_raw = match get_opt_str(fields, "suite") {
        Ok(Some(s)) => s,
        Ok(None) => "0x0101",
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let suite_id = match parse_suite(suite_raw) {
        Ok(s) => s,
        Err((st, m)) => return error_response(st, m),
    };
    let budget_u64 = match get_opt_u64(fields, "budget") {
        Ok(Some(b)) => b,
        Ok(None) => 128,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    let budget = match parse_budget(budget_u64) {
        Ok(b) => b,
        Err((st, m)) => return error_response(st, m),
    };

    let mut fixture = match build_bench_fixture(op, suite_id, budget) {
        Ok(f) => f,
        Err((st, m)) => return error_response(st, m),
    };
    for _ in 0..iterations {
        if let Err(err) = execute_bench_step(&mut fixture) {
            return error_response(
                WasmStatus::from_protocol_error(err),
                format!("bench_op '{op}' failed: {err}"),
            );
        }
    }

    let (peak_ram, ram_cap, last_frame, min_wire, last_snap) = match &fixture {
        BenchFixture::Session100Msg {
            peak_ram_bytes,
            ram_cap_bytes,
            last_frame_bytes,
            min_wire_frame_bytes,
            ..
        } => (
            Some(*peak_ram_bytes),
            Some(*ram_cap_bytes),
            Some(*last_frame_bytes),
            Some(*min_wire_frame_bytes),
            None,
        ),
        BenchFixture::Argon2idSnapshot {
            last_snapshot_bytes,
            ..
        } => (None, None, None, None, Some(*last_snapshot_bytes)),
        _ => (None, None, None, None, None),
    };

    ok_json_response(&BenchOpOutput {
        schema_version: WASM_SCHEMA_VERSION.to_string(),
        command: "bench_op".to_string(),
        op: op.to_string(),
        iterations,
        suite_id_hex: format!("0x{:04x}", suite_id.as_u16()),
        budget_bytes: budget.as_u16(),
        completed: true,
        peak_ram_bytes: peak_ram,
        ram_cap_bytes: ram_cap,
        last_frame_bytes: last_frame,
        min_wire_frame_bytes: min_wire,
        last_snapshot_bytes: last_snap,
    })
}

// =============================================================================
// Top-Level Safe Dispatcher
// =============================================================================

/// Parse a UTF-8 JSON request object and dispatch to the requested `dualbraid-wasm` handler.
///
/// Returns `(status_code, response_utf8_bytes)` using strictly panic-free zero-float code.
pub fn dispatch_request(req_json: &str) -> (u32, Vec<u8>) {
    let mut parser = FlatJsonParser::new(req_json);
    let fields = match parser.parse_object() {
        Ok(m) => m,
        Err(e) => return error_response(WasmStatus::InvalidInput, format!("invalid JSON: {e}")),
    };
    let command = match get_req_str(&fields, "command") {
        Ok(c) => c,
        Err(e) => return error_response(WasmStatus::InvalidInput, e),
    };
    match command {
        "info" => handle_info(),
        "kat" => handle_kat(),
        "self_test" => handle_self_test(),
        "demo_session" => handle_demo_session(&fields),
        "verify_snapshot" => handle_verify_snapshot(&fields),
        "validate_frame" => handle_validate_frame(&fields),
        "bench_prepare" => handle_bench_prepare(&fields),
        "bench_clear" => handle_bench_clear(),
        "bench_op" => handle_bench_op(&fields),
        other => error_response(
            WasmStatus::InvalidInput,
            format!("unsupported command '{other}'"),
        ),
    }
}
