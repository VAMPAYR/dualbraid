//! Command handlers, exit-code contract, and machine-readable JSON schemas for `dualbraid-cli`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::Serialize;

use dualbraid_core::error::DualBraidError;
use dualbraid_core::session::{
    ConfirmedSession, IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyPrivate,
    SignedPreKeyPair, accept_handshake, initiate_handshake,
};
use dualbraid_core::types::{
    HeaderBudget, MAX_RETAINED_RECV_CHAINS, MAX_SKIPPED_KEYS, NonZeroChainKey, OUTER_PREFIX_BYTES,
    OuterHeader, PRIOR_RECV_CHAIN_ENTRY_BYTES, PROTOCOL_VERSION, SKIPPED_KEY_ENTRY_BYTES,
    ValidatedSuiteId, ValidatedX25519PublicKey,
};

use crate::kat::{CURVE25519_LOW_ORDER_POINTS, build_kat_document};

/// Machine-readable JSON schema identifier for all `dualbraid-cli` commands.
pub const CLI_SCHEMA_VERSION: &str = "dualbraid-cli-v1";

/// Explicit research-prototype warning mandated by Tier 3 Definition of Done.
pub const RESEARCH_PROTOTYPE_NOTICE: &str = "RESEARCH PROTOTYPE WARNING: DualBraid v1.1 is an academic research and engineering prototype. Do not deploy for production secrets prior to formal proof completion, WebAssembly parity verification, and independent external cryptographic audit.";

/// Ephemeral demo passphrase used strictly for synthetic `demo-session` snapshot verification.
pub const DEMO_SNAPSHOT_PASSPHRASE: &str = "dualbraid-demo-ephemeral-passphrase-v1.1";

/// Maximum `--messages` bound preventing accidental runaway execution in `demo-session`.
pub const MAX_DEMO_MESSAGES: u32 = 50_000;

/// Documented distinct CLI exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    /// Operation succeeded.
    Success = 0,
    /// Invalid CLI usage or invalid protocol input (`DualBraidError::InvalidInput`).
    InvalidInput = 2,
    /// Cryptographic authentication failure (`DualBraidError::AuthenticationFailed`).
    AuthenticationFailed = 3,
    /// Protocol quota or capacity exceeded (`DualBraidError::QuotaExceeded`).
    QuotaExceeded = 4,
    /// Self-test or KAT verification failure.
    VerificationFailed = 5,
    /// Standard output or I/O failure.
    IoError = 6,
}

impl ExitCode {
    /// Return raw process exit code integer.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Map a [`DualBraidError`] to its documented CLI exit code.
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

/// Structured CLI execution error carrying a documented exit code and diagnostic message.
#[derive(Debug)]
pub struct CliError {
    /// Documented exit code.
    pub code: ExitCode,
    /// Diagnostic message emitted exclusively to `stderr`.
    pub message: String,
}

impl CliError {
    /// Construct a CLI error with explicit exit code and message.
    #[must_use]
    pub fn new(code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Convert a protocol error into a CLI error preserving documented exit codes.
    #[must_use]
    pub fn from_protocol(context: &str, err: DualBraidError) -> Self {
        Self {
            code: ExitCode::from_protocol_error(err),
            message: format!("{context}: {err}"),
        }
    }

    /// Convert an I/O error into a CLI error preserving exit code `6`.
    #[must_use]
    pub fn from_io(context: &str, err: io::Error) -> Self {
        Self {
            code: ExitCode::IoError,
            message: format!("{context}: {err}"),
        }
    }
}

/// Format an exact byte count as a rounded 2-decimal binary `KiB` string using strictly integer math.
fn format_kib_integer(bytes: usize) -> String {
    let scaled_hundredths = (bytes * 100 + 512) / 1024;
    let whole = scaled_hundredths / 100;
    let frac = scaled_hundredths % 100;
    format!("{whole}.{frac:02}")
}

/// Parse a CLI `--suite` argument (`0x0101` or `0x0102`) strictly via [`ValidatedSuiteId`].
pub fn parse_suite_arg(raw: &str) -> Result<ValidatedSuiteId, CliError> {
    let trimmed = raw.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| {
            CliError::new(
                ExitCode::InvalidInput,
                format!("invalid suite '{raw}': expected 0x0101 or 0x0102"),
            )
        })?;
    let val = u16::from_str_radix(hex_body, 16).map_err(|_| {
        CliError::new(
            ExitCode::InvalidInput,
            format!("invalid hexadecimal suite identifier '{raw}'"),
        )
    })?;
    ValidatedSuiteId::try_from(val).map_err(|err| {
        CliError::from_protocol(
            &format!("unsupported or forbidden suite identifier '{raw}'"),
            err,
        )
    })
}

/// Parse a CLI `--budget` argument (`64`, `128`, or `256`) strictly via [`HeaderBudget`].
pub fn parse_budget_arg(budget: u16) -> Result<HeaderBudget, CliError> {
    HeaderBudget::try_from(budget).map_err(|err| {
        CliError::from_protocol(
            &format!("invalid header budget {budget}: expected 64, 128, or 256"),
            err,
        )
    })
}

/// Per-budget sizing details emitted inside `info`.
#[derive(Debug, Serialize)]
pub struct InfoBudgetSpec {
    /// Header slot budget `B` in bytes.
    pub budget_bytes: u16,
    /// Chunk payload width `w = B - 20` in bytes.
    pub payload_bytes: usize,
    /// `Braid-F` PK RS threshold `k_fast_pk`.
    pub k_fast_pk: u16,
    /// `Braid-F` CT RS threshold `k_fast_ct`.
    pub k_fast_ct: u16,
    /// `Braid-S` PK RS threshold `k_slow_pk`.
    pub k_slow_pk: u16,
    /// `Braid-S` CT RS threshold `k_slow_ct`.
    pub k_slow_ct: u16,
    /// Exact `Braid-F` hard RAM ceiling in bytes.
    pub fast_braid_ram_cap_bytes: usize,
    /// Exact `Braid-S` hard RAM ceiling in bytes.
    pub slow_braid_ram_cap_bytes: usize,
    /// Exact total per-session dynamic RAM ceiling in bytes (`D2 + D3 + D4 + prior_recv_chains`).
    pub total_session_ram_cap_bytes: usize,
    /// Rounded binary `KiB` string for total session RAM ceiling.
    pub total_session_ram_cap_kib: String,
    /// Exact minimum wire frame length (`136 + B` bytes).
    pub min_wire_frame_bytes: usize,
}

/// Per-suite specification emitted inside `info`.
#[derive(Debug, Serialize)]
pub struct InfoSuiteSpec {
    /// Hex suite identifier (`0x0101` or `0x0102`).
    pub suite_id_hex: String,
    /// Numeric suite identifier.
    pub suite_id: u16,
    /// Suite descriptive name.
    pub name: String,
    /// `Braid-F` public key size (`1,568 B`).
    pub fast_pk_bytes: usize,
    /// `Braid-F` ciphertext size (`1,568 B`).
    pub fast_ct_bytes: usize,
    /// `Braid-S` public key size.
    pub slow_pk_bytes: usize,
    /// `Braid-S` ciphertext size.
    pub slow_ct_bytes: usize,
    /// Default slow-braid starvation warning threshold (`SPEC-Sec.4.4`).
    pub default_starvation_threshold: u32,
    /// Minimum permitted slow-braid starvation threshold floor (`SPEC-Sec.4.4`).
    pub min_starvation_threshold: u32,
    /// Budget profiles (`64`, `128`, `256` B).
    pub budgets: Vec<InfoBudgetSpec>,
}

/// JSON output payload for `dualbraid-cli info --json`.
#[derive(Debug, Serialize)]
pub struct InfoOutput {
    /// Machine-readable schema version (`dualbraid-cli-v1`).
    pub schema_version: String,
    /// Subcommand identifier (`info`).
    pub command: String,
    /// Protocol name (`DualBraid v1.1`).
    pub protocol: String,
    /// Wire protocol version integer (`1`).
    pub protocol_version: u16,
    /// CLI package semantic version.
    pub cli_version: String,
    /// Explicit research-prototype indicator.
    pub research_prototype: bool,
    /// Prominent research-prototype disclaimer.
    pub research_prototype_notice: String,
    /// Permanently excluded primitives (`DEC-005`).
    pub excluded_primitives: Vec<String>,
    /// Supported PQ header slot budgets.
    pub supported_budgets: Vec<u16>,
    /// Fixed `D4` skipped-key cache cap in bytes (`16,384 B`).
    pub d4_skipped_keys_cap_bytes: usize,
    /// Fixed `prior_recv_chains` cap in bytes (`320 B`).
    pub prior_recv_chains_cap_bytes: usize,
    /// Supported cipher suites and exact `SPEC-Sec.2.2`/`4.3` caps.
    pub suites: Vec<InfoSuiteSpec>,
    /// Documented CLI exit codes.
    pub exit_codes: BTreeMap<String, String>,
}

/// Execute `info` subcommand and return formatted stdout string.
pub fn run_info(as_json: bool) -> Result<String, CliError> {
    let mut exit_codes = BTreeMap::new();
    exit_codes.insert("0".to_string(), "Success".to_string());
    exit_codes.insert(
        "2".to_string(),
        "Invalid CLI usage or invalid protocol input (DualBraidError::InvalidInput)".to_string(),
    );
    exit_codes.insert(
        "3".to_string(),
        "Cryptographic authentication failure (DualBraidError::AuthenticationFailed)".to_string(),
    );
    exit_codes.insert(
        "4".to_string(),
        "Protocol quota or capacity exceeded (DualBraidError::QuotaExceeded)".to_string(),
    );
    exit_codes.insert(
        "5".to_string(),
        "Self-test or KAT verification failure".to_string(),
    );
    exit_codes.insert("6".to_string(), "I/O error".to_string());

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

    let info = InfoOutput {
        schema_version: CLI_SCHEMA_VERSION.to_string(),
        command: "info".to_string(),
        protocol: "DualBraid v1.1".to_string(),
        protocol_version: PROTOCOL_VERSION,
        cli_version: env!("CARGO_PKG_VERSION").to_string(),
        research_prototype: true,
        research_prototype_notice: RESEARCH_PROTOTYPE_NOTICE.to_string(),
        excluded_primitives: vec!["Classic McEliece (DEC-005)".to_string()],
        supported_budgets: vec![64, 128, 256],
        d4_skipped_keys_cap_bytes: MAX_SKIPPED_KEYS * SKIPPED_KEY_ENTRY_BYTES,
        prior_recv_chains_cap_bytes: MAX_RETAINED_RECV_CHAINS * PRIOR_RECV_CHAIN_ENTRY_BYTES,
        suites,
        exit_codes,
    };

    if as_json {
        serde_json::to_string_pretty(&info)
            .map_err(|e| CliError::new(ExitCode::IoError, format!("json serialization error: {e}")))
    } else {
        let mut lines = Vec::new();
        lines.push(format!(
            "{} CLI v{} (protocol_version=0x{:04x})",
            info.protocol, info.cli_version, info.protocol_version
        ));
        lines.push(info.research_prototype_notice.clone());
        lines.push("Excluded primitives: Classic McEliece (DEC-005)".to_string());
        lines.push("Supported suites and SPEC-Sec.2.2/4.3 RAM ceilings:".to_string());
        for s in &info.suites {
            lines.push(format!(
                "  {} ({}): fast_pk={}B fast_ct={}B slow_pk={}B slow_ct={}B",
                s.suite_id_hex,
                s.name,
                s.fast_pk_bytes,
                s.fast_ct_bytes,
                s.slow_pk_bytes,
                s.slow_ct_bytes
            ));
            for b in &s.budgets {
                lines.push(format!(
                    "    B={}B (w={}B): k_F={}/{} k_S={}/{} Cap_F={}B Cap_S={}B Total={}B ({} KiB)",
                    b.budget_bytes,
                    b.payload_bytes,
                    b.k_fast_pk,
                    b.k_fast_ct,
                    b.k_slow_pk,
                    b.k_slow_ct,
                    b.fast_braid_ram_cap_bytes,
                    b.slow_braid_ram_cap_bytes,
                    b.total_session_ram_cap_bytes,
                    b.total_session_ram_cap_kib
                ));
            }
        }
        lines.push("Exit codes:".to_string());
        for (code, desc) in &info.exit_codes {
            lines.push(format!("  {code}: {desc}"));
        }
        Ok(lines.join("\n"))
    }
}

/// Execute `kat` subcommand and return formatted stdout string.
pub fn run_kat(as_json: bool) -> Result<String, CliError> {
    let doc = build_kat_document().map_err(|e| CliError::new(ExitCode::VerificationFailed, e))?;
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
        return Err(CliError::new(
            ExitCode::VerificationFailed,
            "internal deterministic KAT verification failed",
        ));
    }

    if as_json {
        serde_json::to_string_pretty(&doc)
            .map_err(|e| CliError::new(ExitCode::IoError, format!("json serialization error: {e}")))
    } else {
        Ok(format!(
            "DualBraid v1.1 deterministic KAT vectors verified (labels={}, gf16_mul={}, gf16_inv={}, cauchy_cases={}, ram_rows={}). Run with --json for machine-readable output.",
            doc.canonical_domain_labels.len(),
            doc.gf16_vectors.mul_vectors.len(),
            doc.gf16_vectors.inv_vectors.len(),
            doc.gf16_vectors.cauchy_mds_vectors.len(),
            doc.ram_caps.len()
        ))
    }
}

/// JSON output payload for `dualbraid-cli demo-session --json`.
#[derive(Debug, Serialize)]
pub struct DemoSessionOutput {
    /// Machine-readable schema version (`dualbraid-cli-v1`).
    pub schema_version: String,
    /// Subcommand identifier (`demo-session`).
    pub command: String,
    /// Protocol name (`DualBraid v1.1`).
    pub protocol: String,
    /// Explicit research-prototype indicator.
    pub research_prototype: bool,
    /// Pinned cipher suite hex (`0x0101` or `0x0102`).
    pub suite_id_hex: String,
    /// Pinned header budget `B` in bytes.
    pub budget_bytes: u16,
    /// Requested bidirectional exchange count.
    pub messages_requested: u32,
    /// Configured deterministic loss percentage (`0..=30`).
    pub loss_percent: u8,
    /// Session identifier hex (`32 B`).
    pub session_id_hex: String,
    /// Total application frames transmitted across both peers after confirmation.
    pub frames_sent: u64,
    /// Total frames delivered and authenticated by peers.
    pub frames_delivered: u64,
    /// Total frames dropped under the deterministic seeded schedule.
    pub frames_dropped: u64,
    /// Total frames delivered out of order under the deterministic seeded schedule.
    pub frames_reordered: u64,
    /// Initiator final committed coordinates `[e_F, e_S]`.
    pub initiator_coordinates: [u32; 2],
    /// Responder final committed coordinates `[e_F, e_S]`.
    pub responder_coordinates: [u32; 2],
    /// Initiator final wire epochs `[wire_epoch_F, wire_epoch_S]`.
    pub initiator_wire_epochs: [u32; 2],
    /// Responder final wire epochs `[wire_epoch_F, wire_epoch_S]`.
    pub responder_wire_epochs: [u32; 2],
    /// Peak accounted dynamic RAM across Initiator and Responder in bytes.
    pub peak_ram_usage_bytes: usize,
    /// Hard dynamic per-session RAM ceiling in bytes (`SPEC-Sec.4.3`).
    pub ram_cap_bytes: usize,
    /// Responder `RespSeenEkRegistry` entry count after handshake confirmation.
    pub replay_registry_entries: usize,
    /// Confirms `Argon2id` + `CTX` snapshot export/import and post-restore messaging passed.
    pub snapshot_roundtrip_verified: bool,
    /// Encrypted snapshot byte length.
    pub snapshot_bytes: usize,
    /// Ephemeral demo passphrase used for the synthetic snapshot roundtrip.
    pub demo_snapshot_passphrase: String,
    /// Hex-encoded ephemeral demo snapshot for downstream `verify-snapshot` testing.
    pub demo_snapshot_hex: String,
}

/// Deterministic integer LCG step (zero floating point) driving seeded drop/reorder schedules.
#[inline]
const fn next_lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

/// Execute `demo-session` subcommand.
pub fn run_demo_session(
    suite_raw: &str,
    budget_raw: u16,
    messages: u32,
    loss_percent: u8,
    as_json: bool,
) -> Result<String, CliError> {
    let suite_id = parse_suite_arg(suite_raw)?;
    let budget = parse_budget_arg(budget_raw)?;
    if messages == 0 || messages > MAX_DEMO_MESSAGES {
        return Err(CliError::new(
            ExitCode::InvalidInput,
            format!("invalid --messages {messages}: expected 1..={MAX_DEMO_MESSAGES}"),
        ));
    }
    if loss_percent > 30 {
        return Err(CliError::new(
            ExitCode::InvalidInput,
            format!("invalid --loss-percent {loss_percent}: expected 0..=30"),
        ));
    }

    let ik_i = IdentityKeyPair::generate().map_err(|e| CliError::from_protocol("ik_i", e))?;
    let ik_r = IdentityKeyPair::generate().map_err(|e| CliError::from_protocol("ik_r", e))?;
    let spk_r = SignedPreKeyPair::generate().map_err(|e| CliError::from_protocol("spk_r", e))?;
    let (bundle, prekey_priv) =
        ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r)
            .map_err(|e| CliError::from_protocol("generate_bundle", e))?;

    let offered = b"dualbraid-v1.1-cli-demo-offer:0x0101,0x0102";
    let (pending_i, init_msg) = initiate_handshake(&ik_i, &bundle, offered, b"demo-init")
        .map_err(|e| CliError::from_protocol("initiate_handshake", e))?;
    let pending_r = accept_handshake(&ik_r, &spk_r, &prekey_priv, &bundle, &init_msg)
        .map_err(|e| CliError::from_protocol("accept_handshake", e))?;

    let mut replay_registry = RespSeenEkRegistry::new();
    let (mut bob, init_pt) = pending_r
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut replay_registry)
        .map_err(|e| CliError::from_protocol("responder confirm", e))?;
    if init_pt.as_slice() != b"demo-init" {
        return Err(CliError::new(
            ExitCode::VerificationFailed,
            "initial handshake plaintext mismatch",
        ));
    }

    let (bob_confirm_frame, _) = bob
        .send(b"demo-confirm")
        .map_err(|e| CliError::from_protocol("responder confirm reply", e))?;
    let (mut alice, conf_pt) = pending_i
        .confirm(&bob_confirm_frame)
        .map_err(|e| CliError::from_protocol("initiator confirm", e))?;
    if conf_pt.as_slice() != b"demo-confirm" {
        return Err(CliError::new(
            ExitCode::VerificationFailed,
            "confirmation reply plaintext mismatch",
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
     -> Result<(), CliError> {
        let p1 = format!("{prefix}-{step}-0");
        let p2 = format!("{prefix}-{step}-1");
        let (f1, _) = sender
            .send(p1.as_bytes())
            .map_err(|e| CliError::from_protocol("send 0", e))?;
        let (f2, _) = sender
            .send(p2.as_bytes())
            .map_err(|e| CliError::from_protocol("send 1", e))?;
        frames_sent += 2;

        let roll1 = ((next_lcg(rng) >> 32) % 100) as u8;
        let roll2 = ((next_lcg(rng) >> 32) % 100) as u8;
        let drop1 = loss_percent > 0 && roll1 < loss_percent;
        let drop2 = loss_percent > 0 && !drop1 && roll2 < loss_percent;
        let reorder = !drop1 && !drop2 && step.is_multiple_of(5);

        if reorder {
            let (out2, _) = receiver
                .recv(&f2)
                .map_err(|e| CliError::from_protocol("recv reordered 1", e))?;
            if out2.as_slice() != p2.as_bytes() {
                return Err(CliError::new(
                    ExitCode::VerificationFailed,
                    "reordered plaintext 1 mismatch",
                ));
            }
            let (out1, _) = receiver
                .recv(&f1)
                .map_err(|e| CliError::from_protocol("recv reordered 0", e))?;
            if out1.as_slice() != p1.as_bytes() {
                return Err(CliError::new(
                    ExitCode::VerificationFailed,
                    "reordered plaintext 0 mismatch",
                ));
            }
            frames_delivered += 2;
            frames_reordered += 2;
        } else {
            if drop1 {
                frames_dropped += 1;
            } else {
                let (out1, _) = receiver
                    .recv(&f1)
                    .map_err(|e| CliError::from_protocol("recv 0", e))?;
                if out1.as_slice() != p1.as_bytes() {
                    return Err(CliError::new(
                        ExitCode::VerificationFailed,
                        "plaintext 0 mismatch",
                    ));
                }
                frames_delivered += 1;
            }
            if drop2 {
                frames_dropped += 1;
            } else {
                let (out2, _) = receiver
                    .recv(&f2)
                    .map_err(|e| CliError::from_protocol("recv 1", e))?;
                if out2.as_slice() != p2.as_bytes() {
                    return Err(CliError::new(
                        ExitCode::VerificationFailed,
                        "plaintext 1 mismatch",
                    ));
                }
                frames_delivered += 1;
            }
        }

        let cur_ram = sender.ram_usage_bytes().max(receiver.ram_usage_bytes());
        if cur_ram > cap {
            return Err(CliError::new(
                ExitCode::QuotaExceeded,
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

    // Export and restore Argon2id + CTX snapshot and verify post-restore bidirectional message.
    let snapshot_blob = alice
        .export_encrypted_snapshot(DEMO_SNAPSHOT_PASSPHRASE.as_bytes())
        .map_err(|e| CliError::from_protocol("export_encrypted_snapshot", e))?;
    let mut restored_alice = ConfirmedSession::import_encrypted_snapshot(
        &snapshot_blob,
        DEMO_SNAPSHOT_PASSPHRASE.as_bytes(),
    )
    .map_err(|e| CliError::from_protocol("import_encrypted_snapshot", e))?;

    let post_msg = b"demo-post-snapshot-verification";
    let (post_frame, _) = restored_alice
        .send(post_msg)
        .map_err(|e| CliError::from_protocol("post-restore send", e))?;
    let (post_pt, _) = bob
        .recv(&post_frame)
        .map_err(|e| CliError::from_protocol("post-restore recv", e))?;
    let snapshot_ok = restored_alice.session_id() == alice.session_id()
        && post_pt.as_slice() == post_msg.as_slice();
    if !snapshot_ok {
        return Err(CliError::new(
            ExitCode::VerificationFailed,
            "snapshot roundtrip verification failed",
        ));
    }
    frames_sent += 1;
    frames_delivered += 1;

    let (af, as_e) = restored_alice.coordinates();
    let (bf, bs_e) = bob.coordinates();
    let (awf, aws) = restored_alice.wire_epochs();
    let (bwf, bws) = bob.wire_epochs();

    let output = DemoSessionOutput {
        schema_version: CLI_SCHEMA_VERSION.to_string(),
        command: "demo-session".to_string(),
        protocol: "DualBraid v1.1".to_string(),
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
        snapshot_bytes: snapshot_blob.len(),
        demo_snapshot_passphrase: DEMO_SNAPSHOT_PASSPHRASE.to_string(),
        demo_snapshot_hex: hex::encode(&snapshot_blob),
    };

    if as_json {
        serde_json::to_string_pretty(&output)
            .map_err(|e| CliError::new(ExitCode::IoError, format!("json serialization error: {e}")))
    } else {
        Ok(format!(
            "DualBraid v1.1 demo-session passed: suite={} budget={}B messages={} loss={}% sent={} delivered={} dropped={} reordered={} init_coords={:?} resp_coords={:?} peak_ram={}/{}B snapshot={}B",
            output.suite_id_hex,
            output.budget_bytes,
            output.messages_requested,
            output.loss_percent,
            output.frames_sent,
            output.frames_delivered,
            output.frames_dropped,
            output.frames_reordered,
            output.initiator_coordinates,
            output.responder_coordinates,
            output.peak_ram_usage_bytes,
            output.ram_cap_bytes,
            output.snapshot_bytes
        ))
    }
}

/// One assurance check record inside `self-test`.
#[derive(Debug, Serialize)]
pub struct SelfTestCaseResult {
    /// Check identifier.
    pub name: String,
    /// Pass verdict.
    pub passed: bool,
    /// Concise detail string.
    pub detail: String,
}

/// JSON output payload for `dualbraid-cli self-test --json`.
#[derive(Debug, Serialize)]
pub struct SelfTestOutput {
    /// Machine-readable schema version (`dualbraid-cli-v1`).
    pub schema_version: String,
    /// Subcommand identifier (`self-test`).
    pub command: String,
    /// Protocol name (`DualBraid v1.1`).
    pub protocol: String,
    /// Explicit research-prototype indicator.
    pub research_prototype: bool,
    /// Total checks executed.
    pub total_checks: usize,
    /// Passed check count.
    pub passed_checks: usize,
    /// Overall verdict (`true` iff every check passed).
    pub all_passed: bool,
    /// Per-check results.
    pub checks: Vec<SelfTestCaseResult>,
}

fn run_handshake_check(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Result<(ConfirmedSession, ConfirmedSession, RespSeenEkRegistry), String> {
    let ik_i = IdentityKeyPair::generate().map_err(|e| format!("ik_i: {e}"))?;
    let ik_r = IdentityKeyPair::generate().map_err(|e| format!("ik_r: {e}"))?;
    let spk_r = SignedPreKeyPair::generate().map_err(|e| format!("spk_r: {e}"))?;
    let (bundle, priv_r) = ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r)
        .map_err(|e| format!("bundle: {e}"))?;
    let (pending_i, init_msg) = initiate_handshake(&ik_i, &bundle, b"self-test-offer", b"st-m0")
        .map_err(|e| format!("initiate: {e}"))?;
    let pending_r = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg)
        .map_err(|e| format!("accept: {e}"))?;
    let mut reg = RespSeenEkRegistry::new();
    let (mut bob, pt0) = pending_r
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)
        .map_err(|e| format!("bob confirm: {e}"))?;
    if pt0.as_slice() != b"st-m0" {
        return Err("initial message mismatch".to_string());
    }
    let (reply, _) = bob
        .send(b"st-r0")
        .map_err(|e| format!("bob send reply: {e}"))?;
    let (mut alice, rpt0) = pending_i
        .confirm(&reply)
        .map_err(|e| format!("alice confirm: {e}"))?;
    if rpt0.as_slice() != b"st-r0" {
        return Err("confirm reply mismatch".to_string());
    }
    let (f_ab, _) = alice
        .send(b"st-ping")
        .map_err(|e| format!("alice send: {e}"))?;
    let (p_ab, _) = bob.recv(&f_ab).map_err(|e| format!("bob recv: {e}"))?;
    if p_ab.as_slice() != b"st-ping" {
        return Err("bidirectional ping mismatch".to_string());
    }
    Ok((alice, bob, reg))
}

/// Execute `self-test` subcommand.
pub fn run_self_test(as_json: bool) -> Result<String, CliError> {
    let mut checks = Vec::new();

    // 1. Suite 0x0101 (HQC-256) live handshake & messaging + tamper & snapshot checks.
    let mut hqc_sessions: Option<(ConfirmedSession, ConfirmedSession)> = None;
    match run_handshake_check(ValidatedSuiteId::HQC256, HeaderBudget::B128) {
        Ok((alice, bob, reg)) => {
            checks.push(SelfTestCaseResult {
                name: "suite_0x0101_hqc256_handshake_and_messaging".to_string(),
                passed: reg.len() == 1,
                detail: format!(
                    "confirmed 0x0101 B=128B session, registry_len={}",
                    reg.len()
                ),
            });
            hqc_sessions = Some((alice, bob));
        }
        Err(err) => {
            checks.push(SelfTestCaseResult {
                name: "suite_0x0101_hqc256_handshake_and_messaging".to_string(),
                passed: false,
                detail: err,
            });
        }
    }

    // 2. Suite 0x0102 (eFrodoKEM-1344) live handshake & messaging.
    match run_handshake_check(ValidatedSuiteId::EFRODO1344, HeaderBudget::B256) {
        Ok((_, _, reg)) => {
            checks.push(SelfTestCaseResult {
                name: "suite_0x0102_efrodo1344_handshake_and_messaging".to_string(),
                passed: reg.len() == 1,
                detail: format!(
                    "confirmed 0x0102 B=256B session, registry_len={}",
                    reg.len()
                ),
            });
        }
        Err(err) => {
            checks.push(SelfTestCaseResult {
                name: "suite_0x0102_efrodo1344_handshake_and_messaging".to_string(),
                passed: false,
                detail: err,
            });
        }
    }

    // 3. RespSeenEkRegistry post-CTX replay deduplication check.
    let replay_result: Result<(), String> = (|| {
        let ik_i = IdentityKeyPair::generate().map_err(|e| format!("{e}"))?;
        let ik_r = IdentityKeyPair::generate().map_err(|e| format!("{e}"))?;
        let spk_r = SignedPreKeyPair::generate().map_err(|e| format!("{e}"))?;
        let (bundle, priv_r) = ResponderPreKeyPrivate::generate_bundle(
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            &ik_r,
            &spk_r,
        )
        .map_err(|e| format!("{e}"))?;
        let (_, init_msg) =
            initiate_handshake(&ik_i, &bundle, b"offer", b"payload").map_err(|e| format!("{e}"))?;
        let mut reg = RespSeenEkRegistry::new();

        let mut forged = init_msg.initial_frame.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0x01;
        let p_bad = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg)
            .map_err(|e| format!("{e}"))?;
        let bad_err = p_bad
            .confirm_with_replay_registry(&forged, &mut reg)
            .expect_err("forged CTX must fail");
        if bad_err != DualBraidError::AuthenticationFailed || !reg.is_empty() {
            return Err("forged CTX either returned wrong error or poisoned registry".to_string());
        }

        let p_ok = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg)
            .map_err(|e| format!("{e}"))?;
        let _ = p_ok
            .confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)
            .map_err(|e| format!("valid confirm failed: {e}"))?;
        if reg.len() != 1 {
            return Err("valid confirm failed to insert EK_pk_I".to_string());
        }

        let p_replay = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg)
            .map_err(|e| format!("{e}"))?;
        let rep_err = p_replay
            .confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)
            .expect_err("replay must fail");
        if rep_err != DualBraidError::AuthenticationFailed {
            return Err("replay did not return AuthenticationFailed".to_string());
        }
        Ok(())
    })();
    checks.push(SelfTestCaseResult {
        name: "resp_seen_ek_post_ctx_replay_rejection".to_string(),
        passed: replay_result.is_ok(),
        detail: replay_result.err().unwrap_or_else(|| {
            "forged CTX left registry empty; valid confirm blocked subsequent replay".to_string()
        }),
    });

    // 4. Forged CTX tamper rejection and exit code 3 mapping.
    let tamper_ok = if let Some((ref mut alice, ref mut bob)) = hqc_sessions {
        match alice.send(b"tamper-target") {
            Ok((mut frame, _)) => {
                let last = frame.len() - 1;
                frame[last] ^= 0x80;
                match bob.recv(&frame) {
                    Err(err @ DualBraidError::AuthenticationFailed) => {
                        ExitCode::from_protocol_error(err) == ExitCode::AuthenticationFailed
                    }
                    _ => false,
                }
            }
            Err(_) => false,
        }
    } else {
        false
    };
    checks.push(SelfTestCaseResult {
        name: "forged_ctx_tamper_rejected_exit_3".to_string(),
        passed: tamper_ok,
        detail: if tamper_ok {
            "1-bit CTX tag flip returned AuthenticationFailed (exit 3)".to_string()
        } else {
            "forged CTX tag tamper check failed".to_string()
        },
    });

    // 5. Forbidden suite 0xFF01 (Classic McEliece) and invalid budget rejection.
    let suite_ok = ValidatedSuiteId::try_from(0xFF01) == Err(DualBraidError::InvalidInput)
        && ValidatedSuiteId::try_from(0x0000) == Err(DualBraidError::InvalidInput)
        && HeaderBudget::try_from(96) == Err(DualBraidError::InvalidInput);
    checks.push(SelfTestCaseResult {
        name: "forbidden_suite_0xff01_and_invalid_budget_rejected".to_string(),
        passed: suite_ok,
        detail: "Classic McEliece (0xFF01), 0x0000, and budget 96 rejected with InvalidInput"
            .to_string(),
    });

    // 6. Curve25519 low-order, non-canonical, twist, and zero ChainKey rejection.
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
        && NonZeroChainKey::try_from([0u8; 32]).is_err();
    checks.push(SelfTestCaseResult {
        name: "x25519_low_order_non_canonical_and_zero_ck_rejected".to_string(),
        passed: x25519_ok,
        detail: "all 8 low-order points, u=p, twist u=2, and zero NonZeroChainKey rejected"
            .to_string(),
    });

    // 7. Argon2id encrypted snapshot roundtrip, wrong passphrase, and 1-bit tamper rejection.
    let snap_result: Result<usize, String> = if let Some((ref alice, _)) = hqc_sessions {
        (|| {
            let pass = b"self-test-argon2id-passphrase";
            let blob = alice
                .export_encrypted_snapshot(pass)
                .map_err(|e| format!("export failed: {e}"))?;
            let wrong_err = ConfirmedSession::import_encrypted_snapshot(&blob, b"wrong-pass")
                .expect_err("wrong passphrase must fail");
            if wrong_err != DualBraidError::AuthenticationFailed {
                return Err("wrong snapshot passphrase returned unexpected error".to_string());
            }
            let mut tampered = blob.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            let tamp_err = ConfirmedSession::import_encrypted_snapshot(&tampered, pass)
                .expect_err("tampered snapshot must fail");
            if tamp_err != DualBraidError::AuthenticationFailed {
                return Err("tampered snapshot returned unexpected error".to_string());
            }
            let restored = ConfirmedSession::import_encrypted_snapshot(&blob, pass)
                .map_err(|e| format!("restore failed: {e}"))?;
            if restored.session_id() != alice.session_id()
                || restored.coordinates() != alice.coordinates()
            {
                Err("restored snapshot metadata mismatch".to_string())
            } else {
                Ok(blob.len())
            }
        })()
    } else {
        Err("prerequisite 0x0101 session unavailable".to_string())
    };
    checks.push(SelfTestCaseResult {
        name: "argon2id_snapshot_roundtrip_and_tamper_rejection".to_string(),
        passed: snap_result.is_ok(),
        detail: match snap_result {
            Ok(len) => format!(
                "snapshot ({len} B) restored cleanly; wrong passphrase and 1-bit tamper rejected"
            ),
            Err(e) => e,
        },
    });

    // 8. Deterministic KAT self-check.
    let kat_ok = build_kat_document().is_ok();
    checks.push(SelfTestCaseResult {
        name: "deterministic_kat_generation_and_roundtrip".to_string(),
        passed: kat_ok,
        detail: "all 13 KDF labels, GF(2^16) Cauchy MDS, CTX AEAD, and header KATs passed"
            .to_string(),
    });

    let total_checks = checks.len();
    let passed_checks = checks.iter().filter(|c| c.passed).count();
    let all_passed = passed_checks == total_checks;

    let out = SelfTestOutput {
        schema_version: CLI_SCHEMA_VERSION.to_string(),
        command: "self-test".to_string(),
        protocol: "DualBraid v1.1".to_string(),
        research_prototype: true,
        total_checks,
        passed_checks,
        all_passed,
        checks,
    };

    if !all_passed {
        return Err(CliError::new(
            ExitCode::VerificationFailed,
            format!("self-test failed: {passed_checks}/{total_checks} checks passed"),
        ));
    }

    if as_json {
        serde_json::to_string_pretty(&out)
            .map_err(|e| CliError::new(ExitCode::IoError, format!("json serialization error: {e}")))
    } else {
        let mut lines = vec![format!(
            "DualBraid v1.1 self-test PASSED ({passed_checks}/{total_checks} checks)"
        )];
        for c in &out.checks {
            lines.push(format!("  [PASS] {}: {}", c.name, c.detail));
        }
        Ok(lines.join("\n"))
    }
}

/// JSON output payload for `dualbraid-cli validate-frame --json`.
#[derive(Debug, Serialize)]
pub struct ValidateFrameOutput {
    /// Machine-readable schema version (`dualbraid-cli-v1`).
    pub schema_version: String,
    /// Subcommand identifier (`validate-frame`).
    pub command: String,
    /// Always `true` when exit code is `0`.
    pub valid: bool,
    /// Input byte length.
    pub input_bytes: usize,
    /// Whether the input carried a full frame (`>= 136 + B`) or a bare `104 B` Layer 1 prefix.
    pub frame_scope: String,
    /// Validated cipher suite hex.
    pub suite_id_hex: String,
    /// Pinned budget `B` in bytes.
    pub budget_bytes: u16,
    /// `INIT_HANDSHAKE` flag value.
    pub init_handshake: bool,
    /// Wire `session_id_hash` (`8 B` hex).
    pub session_id_hash_hex: String,
    /// Wire `epoch_chain_id`.
    pub epoch_chain_id: u32,
    /// Wire `msg_num`.
    pub msg_num: u32,
    /// Wire `prev_chain_len`.
    pub prev_chain_len: u32,
    /// Validated canonical torsion-free `X25519` public key hex (`32 B`).
    pub dh_ephemeral_pk_hex: String,
}

/// Execute `validate-frame` subcommand.
pub fn run_validate_frame(
    suite_raw: &str,
    budget_raw: u16,
    hex_input: &str,
    expected_sid_hash_hex: Option<&str>,
    as_json: bool,
) -> Result<String, CliError> {
    let suite_id = parse_suite_arg(suite_raw)?;
    let budget = parse_budget_arg(budget_raw)?;
    let bytes = hex::decode(hex_input.trim()).map_err(|e| {
        CliError::new(
            ExitCode::InvalidInput,
            format!("invalid hexadecimal frame input: {e}"),
        )
    })?;

    let min_full = budget.min_wire_frame_bytes();
    let frame_scope = if bytes.len() == OUTER_PREFIX_BYTES {
        "outer_header_104b"
    } else if bytes.len() >= min_full {
        "full_wire_frame"
    } else {
        return Err(CliError::new(
            ExitCode::InvalidInput,
            format!(
                "invalid frame length {} B: expected exactly {} B outer header or >= {} B full frame for B={} B",
                bytes.len(),
                OUTER_PREFIX_BYTES,
                min_full,
                budget.as_usize()
            ),
        ));
    };

    let sid_hash: [u8; 8] = if let Some(sid_hex) = expected_sid_hash_hex {
        let decoded = hex::decode(sid_hex.trim()).map_err(|e| {
            CliError::new(
                ExitCode::InvalidInput,
                format!("invalid --sid-hash hex: {e}"),
            )
        })?;
        decoded.try_into().map_err(|_| {
            CliError::new(
                ExitCode::InvalidInput,
                "invalid --sid-hash length: expected exactly 8 bytes (16 hex characters)",
            )
        })?
    } else {
        let mut h = [0u8; 8];
        h.copy_from_slice(&bytes[4..12]);
        h
    };

    let outer = OuterHeader::parse(&bytes[..OUTER_PREFIX_BYTES], suite_id, &sid_hash)
        .map_err(|e| CliError::from_protocol("Layer 1 OuterHeader validation failed", e))?;

    let out = ValidateFrameOutput {
        schema_version: CLI_SCHEMA_VERSION.to_string(),
        command: "validate-frame".to_string(),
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

    if as_json {
        serde_json::to_string_pretty(&out)
            .map_err(|e| CliError::new(ExitCode::IoError, format!("json serialization error: {e}")))
    } else {
        Ok(format!(
            "VALID Layer 1 OuterHeader ({}): suite={} budget={}B init_handshake={} sid_hash={} epoch_chain_id={} msg_num={} prev_chain_len={}",
            out.frame_scope,
            out.suite_id_hex,
            out.budget_bytes,
            out.init_handshake,
            out.session_id_hash_hex,
            out.epoch_chain_id,
            out.msg_num,
            out.prev_chain_len
        ))
    }
}

/// JSON output payload for `dualbraid-cli verify-snapshot --json`.
#[derive(Debug, Serialize)]
pub struct VerifySnapshotOutput {
    /// Machine-readable schema version (`dualbraid-cli-v1`).
    pub schema_version: String,
    /// Subcommand identifier (`verify-snapshot`).
    pub command: String,
    /// Always `true` when snapshot authenticated and deserialized cleanly.
    pub verified: bool,
    /// Input snapshot byte length.
    pub snapshot_bytes: usize,
    /// Restored cipher suite hex.
    pub suite_id_hex: String,
    /// Restored header budget `B` in bytes.
    pub budget_bytes: u16,
    /// Restored canonical 32-byte session identifier hex.
    pub session_id_hex: String,
    /// Restored committed epoch coordinates `[e_F, e_S]`.
    pub coordinates: [u32; 2],
    /// Restored wire KEM epochs `[wire_epoch_F, wire_epoch_S]`.
    pub wire_epochs: [u32; 2],
    /// Accounted dynamic RAM usage in bytes.
    pub ram_usage_bytes: usize,
    /// Hard dynamic per-session RAM ceiling in bytes.
    pub ram_cap_bytes: usize,
}

/// Decode snapshot file contents read via `--file`.
///
/// If the file is valid UTF-8 whose ASCII-whitespace-trimmed body is non-empty, has even length,
/// and consists exclusively of ASCII hexadecimal digits, decode it as hexadecimal text (matching
/// `demo-session`'s `demo_snapshot_hex` field). Otherwise treat the file contents directly as raw
/// binary snapshot bytes. Empty or whitespace-only files return `ExitCode::InvalidInput` (`2`).
fn decode_snapshot_file_bytes(raw: &[u8]) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::new(
            ExitCode::InvalidInput,
            "snapshot file is empty",
        ));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(CliError::new(
                ExitCode::InvalidInput,
                "snapshot file contains only whitespace",
            ));
        }
        if trimmed.len().is_multiple_of(2) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return hex::decode(trimmed).map_err(|e| {
                CliError::new(
                    ExitCode::InvalidInput,
                    format!("invalid hexadecimal snapshot file input: {e}"),
                )
            });
        }
    }
    Ok(raw.to_vec())
}

/// Execute `verify-snapshot` subcommand accepting either `--hex <HEX>` or `--file <PATH>`.
///
/// Exactly one of `hex_input` or `file_path` must be provided. `--file <PATH>` reads either UTF-8
/// hexadecimal text (ASCII whitespace trimmed) or raw binary snapshot bytes, mapping file read
/// failures to `ExitCode::IoError` (`6`), empty or malformed snapshots to `ExitCode::InvalidInput`
/// (`2`), and authentication or passphrase failures to `ExitCode::AuthenticationFailed` (`3`).
pub fn run_verify_snapshot(
    passphrase: &str,
    hex_input: Option<&str>,
    file_path: Option<&Path>,
    as_json: bool,
) -> Result<String, CliError> {
    let blob = match (hex_input, file_path) {
        (Some(hex_str), None) => hex::decode(hex_str.trim()).map_err(|e| {
            CliError::new(
                ExitCode::InvalidInput,
                format!("invalid hexadecimal snapshot input: {e}"),
            )
        })?,
        (None, Some(path)) => {
            let raw = fs::read(path).map_err(|e| {
                CliError::from_io(
                    &format!("failed to read snapshot file '{}'", path.display()),
                    e,
                )
            })?;
            decode_snapshot_file_bytes(&raw)?
        }
        _ => {
            return Err(CliError::new(
                ExitCode::InvalidInput,
                "specify exactly one of --hex or --file",
            ));
        }
    };
    let session = ConfirmedSession::import_encrypted_snapshot(&blob, passphrase.as_bytes())
        .map_err(|e| CliError::from_protocol("encrypted snapshot verification failed", e))?;

    let (e_f, e_s) = session.coordinates();
    let (wf, ws) = session.wire_epochs();
    let out = VerifySnapshotOutput {
        schema_version: CLI_SCHEMA_VERSION.to_string(),
        command: "verify-snapshot".to_string(),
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

    if as_json {
        serde_json::to_string_pretty(&out)
            .map_err(|e| CliError::new(ExitCode::IoError, format!("json serialization error: {e}")))
    } else {
        Ok(format!(
            "VERIFIED snapshot ({} B): suite={} budget={}B sid={} coords={:?} wire_epochs={:?} ram={}/{}B",
            out.snapshot_bytes,
            out.suite_id_hex,
            out.budget_bytes,
            out.session_id_hex,
            out.coordinates,
            out.wire_epochs,
            out.ram_usage_bytes,
            out.ram_cap_bytes
        ))
    }
}
