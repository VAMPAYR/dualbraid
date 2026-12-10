//! `dualbraid-file` command-line binary (`PBI-008`, `DEC-016`, `SPEC-Sec.5.3`, `SPEC-Sec.6.3`).
//!
//! NON-NOVEL ENGINEERING UTILITY & RESEARCH PROTOTYPE WARNING (`DIR-003`, `DEC-006`):
//! `dualbraid-file` is a non-novel engineering utility composing peer-reviewed post-quantum
//! at-rest primitives (`X25519`, `ML-KEM-1024`, `HQC-256`, `SHAKE256`, `FLOE` `64 KiB` two-pass
//! SIV, 256-bit `CMT-4` `CTX`, and `Argon2id`) under `DualBraid` v1.1 `SPEC-Sec.5.3` and
//! `SPEC-Sec.6.3`. It is a research prototype and is prohibited for production secrets prior to
//! independent external cryptographic audit.
//!
//! All primary output writes strictly to `stdout`; all diagnostics and errors write strictly to
//! `stderr`. Execution completes non-interactively without reading `stdin` or prompting on a TTY.

#![deny(warnings, unsafe_code, missing_docs)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand, error::ErrorKind};

use dualbraid_file::cli_api::{
    UTILITY_RESEARCH_PROTOTYPE_NOTICE, run_decrypt, run_encrypt, run_inspect, run_keygen,
    run_rewrap, run_self_test,
};
use dualbraid_file::error::{ExitCode, FileCliError};

const EXIT_CODE_HELP: &str = "\
EXIT CODES:
  0  Success
  2  Invalid CLI usage or missing/conflicting flags
  3  Invalid input, forbidden suite (0x0102 per SPEC-Sec.5.3 or 0xFF00..=0xFFFF per DEC-005), malformed key, or Argon2id DoS bound violation
  4  Cryptographic authentication, tamper, SIV mismatch, wrong identity, or passphrase failure
  5  I/O error
  6  Self-test failure

JSON SCHEMA:
  Every subcommand accepts --json and emits schema_version = \"dualbraid-file-v1\" on stdout.";

/// Root command-line parser for `dualbraid-file`.
#[derive(Debug, Parser)]
#[command(
    name = "dualbraid-file",
    version,
    about = UTILITY_RESEARCH_PROTOTYPE_NOTICE,
    long_about = UTILITY_RESEARCH_PROTOTYPE_NOTICE,
    after_long_help = EXIT_CODE_HELP
)]
struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    command: Commands,
}

/// Supported `dualbraid-file` subcommands.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a persistent suite 0x0101 Argon2id-encrypted seed identity (.dbid) and public key (.dbpub).
    #[command(after_help = UTILITY_RESEARCH_PROTOTYPE_NOTICE)]
    Keygen {
        /// Cipher suite identifier (locked strictly to 0x0101 per SPEC-Sec.5.3 and DEC-005).
        #[arg(long, default_value = "0x0101")]
        suite: String,
        /// Output path for the encrypted 256 B .dbid seed identity file.
        #[arg(long)]
        identity_out: PathBuf,
        /// Output path for the validated 8,881 B .dbpub public recipient file.
        #[arg(long)]
        public_out: PathBuf,
        /// Path to a UTF-8 passphrase file (mutually exclusive with --passphrase-env).
        #[arg(
            long,
            conflicts_with = "passphrase_env",
            required_unless_present = "passphrase_env"
        )]
        passphrase_file: Option<PathBuf>,
        /// Environment variable holding the passphrase (mutually exclusive with --passphrase-file).
        #[arg(
            long,
            conflicts_with = "passphrase_file",
            required_unless_present = "passphrase_file"
        )]
        passphrase_env: Option<String>,
        /// Emit machine-readable JSON (schema_version = "dualbraid-file-v1") to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Encrypt an input file under a validated .dbpub recipient using FLOE 64 KiB two-pass SIV + 256-bit CMT-4 CTX.
    #[command(after_help = UTILITY_RESEARCH_PROTOTYPE_NOTICE)]
    Encrypt {
        /// Path to the validated .dbpub recipient public key file.
        #[arg(long)]
        recipient: PathBuf,
        /// Path to the plaintext input file.
        #[arg(long = "in")]
        input: PathBuf,
        /// Path to the output .dbf encrypted file.
        #[arg(long)]
        out: PathBuf,
        /// Emit machine-readable JSON (schema_version = "dualbraid-file-v1") to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Authenticate-before-write atomic decryption of a .dbf file using an encrypted .dbid identity.
    #[command(after_help = UTILITY_RESEARCH_PROTOTYPE_NOTICE)]
    Decrypt {
        /// Path to the encrypted .dbid identity file.
        #[arg(long)]
        identity: PathBuf,
        /// Path to the input .dbf encrypted file.
        #[arg(long = "in")]
        input: PathBuf,
        /// Path to the output plaintext file (written atomically only after 100% authentication).
        #[arg(long)]
        out: PathBuf,
        /// Path to a UTF-8 passphrase file (mutually exclusive with --passphrase-env).
        #[arg(
            long,
            conflicts_with = "passphrase_env",
            required_unless_present = "passphrase_env"
        )]
        passphrase_file: Option<PathBuf>,
        /// Environment variable holding the passphrase (mutually exclusive with --passphrase-file).
        #[arg(
            long,
            conflicts_with = "passphrase_file",
            required_unless_present = "passphrase_file"
        )]
        passphrase_env: Option<String>,
        /// Emit machine-readable JSON (schema_version = "dualbraid-file-v1") to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Inspect unauthenticated header and framing metadata of a .dbf, .dbpub, or .dbid file without secrets.
    #[command(after_help = UTILITY_RESEARCH_PROTOTYPE_NOTICE)]
    Inspect {
        /// Path to the .dbf, .dbpub, or .dbid file to inspect.
        #[arg(long = "in")]
        input: PathBuf,
        /// Emit machine-readable JSON (schema_version = "dualbraid-file-v1") to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Execute O(1) header-only DEK re-wrapping to a new .dbpub recipient without decrypting bulk ciphertext.
    #[command(after_help = UTILITY_RESEARCH_PROTOTYPE_NOTICE)]
    Rewrap {
        /// Path to the existing .dbf encrypted file.
        #[arg(long = "in")]
        input: PathBuf,
        /// Path to the current encrypted .dbid identity file.
        #[arg(long)]
        identity: PathBuf,
        /// Path to the target new .dbpub recipient file.
        #[arg(long)]
        to_recipient: PathBuf,
        /// Path to the re-wrapped .dbf output file.
        #[arg(long)]
        out: PathBuf,
        /// Path to a UTF-8 passphrase file (mutually exclusive with --passphrase-env).
        #[arg(
            long,
            conflicts_with = "passphrase_env",
            required_unless_present = "passphrase_env"
        )]
        passphrase_file: Option<PathBuf>,
        /// Environment variable holding the passphrase (mutually exclusive with --passphrase-file).
        #[arg(
            long,
            conflicts_with = "passphrase_file",
            required_unless_present = "passphrase_file"
        )]
        passphrase_env: Option<String>,
        /// Emit machine-readable JSON (schema_version = "dualbraid-file-v1") to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Run live in-memory cryptographic self-tests covering suite locks, cross-compat, SIV, CMT-4, and rewrap.
    #[command(after_help = UTILITY_RESEARCH_PROTOTYPE_NOTICE)]
    SelfTest {
        /// Emit machine-readable JSON (schema_version = "dualbraid-file-v1") to stdout.
        #[arg(long)]
        json: bool,
    },
}

fn dispatch(cli: Cli) -> Result<String, FileCliError> {
    match cli.command {
        Commands::Keygen {
            suite,
            identity_out,
            public_out,
            passphrase_file,
            passphrase_env,
            json,
        } => run_keygen(
            &suite,
            &identity_out,
            &public_out,
            passphrase_file.as_deref(),
            passphrase_env.as_deref(),
            json,
        ),
        Commands::Encrypt {
            recipient,
            input,
            out,
            json,
        } => run_encrypt(&recipient, &input, &out, json),
        Commands::Decrypt {
            identity,
            input,
            out,
            passphrase_file,
            passphrase_env,
            json,
        } => run_decrypt(
            &identity,
            &input,
            &out,
            passphrase_file.as_deref(),
            passphrase_env.as_deref(),
            json,
        ),
        Commands::Inspect { input, json } => run_inspect(&input, json),
        Commands::Rewrap {
            input,
            identity,
            to_recipient,
            out,
            passphrase_file,
            passphrase_env,
            json,
        } => run_rewrap(
            &input,
            &identity,
            &to_recipient,
            &out,
            passphrase_file.as_deref(),
            passphrase_env.as_deref(),
            json,
        ),
        Commands::SelfTest { json } => run_self_test(json),
    }
}

fn write_stdout_line(text: &str) -> Result<(), FileCliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|err| FileCliError::from_io("stdout write failed", err))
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
            process::exit(ExitCode::Usage.as_i32());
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
