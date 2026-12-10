//! `DualBraid` v1.1 research-prototype command-line interface (`PBI-006B`, `DEC-014`).
//!
//! RESEARCH PROTOTYPE WARNING: `DualBraid` v1.1 is an academic research and engineering prototype.
//! Do not deploy for production secrets prior to formal proof completion, WebAssembly parity
//! verification, and independent external cryptographic audit.
//!
//! All primary output writes strictly to `stdout`; all diagnostics and errors write strictly to
//! `stderr`. Execution completes non-interactively without reading `stdin` or prompting on a TTY.

#![deny(warnings, unsafe_code, missing_docs)]

mod commands;
mod kat;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand, error::ErrorKind};

use crate::commands::{
    CliError, ExitCode, RESEARCH_PROTOTYPE_NOTICE, run_demo_session, run_info, run_kat,
    run_self_test, run_validate_frame, run_verify_snapshot,
};

const EXIT_CODE_HELP: &str = "\
EXIT CODES:
  0  Success
  2  Invalid CLI usage or invalid protocol input (DualBraidError::InvalidInput)
  3  Cryptographic authentication failure (DualBraidError::AuthenticationFailed)
  4  Protocol quota or capacity exceeded (DualBraidError::QuotaExceeded)
  5  Self-test or KAT verification failure
  6  I/O error

JSON SCHEMA:
  Every subcommand accepts --json and emits schema_version = \"dualbraid-cli-v1\" on stdout.";

/// Root command-line parser for `dualbraid-cli`.
#[derive(Debug, Parser)]
#[command(
    name = "dualbraid-cli",
    version,
    about = RESEARCH_PROTOTYPE_NOTICE,
    long_about = RESEARCH_PROTOTYPE_NOTICE,
    after_long_help = EXIT_CODE_HELP
)]
struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    command: Commands,
}

/// Supported `dualbraid-cli` subcommands.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Display DualBraid v1.1 protocol parameters, suite budgets, RAM ceilings, and exit codes.
    #[command(after_help = RESEARCH_PROTOTYPE_NOTICE)]
    Info {
        /// Emit machine-readable JSON (`schema_version = "dualbraid-cli-v1"`) to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Compute and emit complete deterministic DualBraid v1.1 Known Answer Test (KAT) vectors.
    #[command(after_help = RESEARCH_PROTOTYPE_NOTICE)]
    Kat {
        /// Emit machine-readable JSON (`schema_version = "dualbraid-cli-v1"`) matching `tests/kat_vectors_v1_1.json`.
        #[arg(long)]
        json: bool,
    },
    /// Run a live OS-CSPRNG two-party Initiator and Responder session with seeded loss/reordering and Argon2id snapshot roundtrip.
    #[command(after_help = RESEARCH_PROTOTYPE_NOTICE)]
    DemoSession {
        /// Cipher suite identifier (`0x0101` for HQC-256 or `0x0102` for eFrodoKEM-1344).
        #[arg(long)]
        suite: String,
        /// PQ header slot budget in bytes (`64`, `128`, or `256`).
        #[arg(long)]
        budget: u16,
        /// Number of bidirectional burst exchanges (`1..=50000`).
        #[arg(long)]
        messages: u32,
        /// Deterministic packet drop percentage (`0..=30`, default `0`).
        #[arg(long, default_value_t = 0)]
        loss_percent: u8,
        /// Emit machine-readable JSON (`schema_version = "dualbraid-cli-v1"`) to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Run live OS-CSPRNG end-to-end cryptographic assurance self-tests.
    #[command(after_help = RESEARCH_PROTOTYPE_NOTICE)]
    SelfTest {
        /// Emit machine-readable JSON (`schema_version = "dualbraid-cli-v1"`) to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Parse and validate an untrusted Layer 1 OuterHeader (`104 B` prefix or full frame).
    #[command(after_help = RESEARCH_PROTOTYPE_NOTICE)]
    ValidateFrame {
        /// Pinned cipher suite identifier (`0x0101` or `0x0102`).
        #[arg(long)]
        suite: String,
        /// Pinned PQ header slot budget in bytes (`64`, `128`, or `256`).
        #[arg(long)]
        budget: u16,
        /// Hex-encoded Layer 1 OuterHeader (`104 B`) or full wire frame (`>= 136 + B` bytes).
        #[arg(long)]
        hex: String,
        /// Optional expected 8-byte `session_id_hash` (`16` hex characters) to pin against the header.
        #[arg(long)]
        sid_hash: Option<String>,
        /// Emit machine-readable JSON (`schema_version = "dualbraid-cli-v1"`) to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Authenticate and decrypt an Argon2id + 256-bit CMT-4 CTX encrypted session snapshot.
    #[command(after_help = RESEARCH_PROTOTYPE_NOTICE)]
    VerifySnapshot {
        /// Passphrase used to derive the Argon2id snapshot wrapping key.
        #[arg(long)]
        passphrase: String,
        /// Hex-encoded encrypted snapshot blob produced by `ConfirmedSession::export_encrypted_snapshot`.
        #[arg(long, conflicts_with = "file", required_unless_present = "file")]
        hex: Option<String>,
        /// Path to a snapshot file containing either UTF-8 hex text (ASCII whitespace trimmed) or raw binary snapshot bytes.
        #[arg(long, conflicts_with = "hex", required_unless_present = "hex")]
        file: Option<PathBuf>,
        /// Emit machine-readable JSON (`schema_version = "dualbraid-cli-v1"`) to stdout.
        #[arg(long)]
        json: bool,
    },
}

fn dispatch(cli: Cli) -> Result<String, CliError> {
    match cli.command {
        Commands::Info { json } => run_info(json),
        Commands::Kat { json } => run_kat(json),
        Commands::DemoSession {
            suite,
            budget,
            messages,
            loss_percent,
            json,
        } => run_demo_session(&suite, budget, messages, loss_percent, json),
        Commands::SelfTest { json } => run_self_test(json),
        Commands::ValidateFrame {
            suite,
            budget,
            hex,
            sid_hash,
            json,
        } => run_validate_frame(&suite, budget, &hex, sid_hash.as_deref(), json),
        Commands::VerifySnapshot {
            passphrase,
            hex,
            file,
            json,
        } => run_verify_snapshot(&passphrase, hex.as_deref(), file.as_deref(), json),
    }
}

fn write_stdout_line(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| CliError::new(ExitCode::IoError, format!("stdout write failed: {e}")))
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let kind = err.kind();
            if kind == ErrorKind::DisplayHelp || kind == ErrorKind::DisplayVersion {
                if err.print().is_err() {
                    let _ = writeln!(io::stderr(), "error: failed to write help/version output");
                    process::exit(ExitCode::IoError.as_i32());
                }
                process::exit(ExitCode::Success.as_i32());
            }
            let _ = err.print();
            process::exit(ExitCode::InvalidInput.as_i32());
        }
    };

    match dispatch(cli) {
        Ok(output) => {
            if let Err(io_err) = write_stdout_line(&output) {
                let _ = writeln!(io::stderr(), "error: {}", io_err.message);
                process::exit(io_err.code.as_i32());
            }
            process::exit(ExitCode::Success.as_i32());
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {}", err.message);
            process::exit(err.code.as_i32());
        }
    }
}
