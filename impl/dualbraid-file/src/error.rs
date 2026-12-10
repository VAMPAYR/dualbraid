//! Documented exit codes and flat error surface for `dualbraid-file` (`DEC-016`, `API-05`).
//!
//! Cryptographic decryption failures remain strictly opaque so callers and observers receive zero
//! indication of which constituent KEM executed Fujisaki-Okamoto implicit rejection (`TM-008`).

use core::fmt;
use std::io;

use dualbraid_core::error::DualBraidError;

/// Documented non-overlapping process exit codes for `dualbraid-file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    /// Command succeeded.
    Success = 0,
    /// Invalid CLI usage, missing flags, or conflicting arguments.
    Usage = 2,
    /// Invalid file format, forbidden cipher suite, invalid public key, or out-of-bounds KDF cost.
    InvalidInput = 3,
    /// Cryptographic authentication, tampering, SIV mismatch, wrong identity, or passphrase failure.
    AuthenticationFailed = 4,
    /// Filesystem or standard stream I/O error.
    IoError = 5,
    /// Internal self-test assurance check failed.
    SelfTestFailed = 6,
}

impl ExitCode {
    /// Return the integer process exit status.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Structured error returned by all `dualbraid-file` library and CLI operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCliError {
    /// Documented exit code mapped to `stderr` reporting.
    pub code: ExitCode,
    /// Clinical diagnostic text written exclusively to `stderr`.
    pub message: String,
}

impl FileCliError {
    /// Construct an error with an explicit exit code and message.
    #[must_use]
    pub fn new(code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Construct an invalid-input error (`exit 3`).
    #[must_use]
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ExitCode::InvalidInput, message)
    }

    /// Construct an opaque cryptographic authentication failure (`exit 4`).
    #[must_use]
    pub fn auth_failed(message: impl Into<String>) -> Self {
        Self::new(ExitCode::AuthenticationFailed, message)
    }

    /// Construct an I/O error (`exit 5`).
    #[must_use]
    pub fn from_io(context: &str, err: io::Error) -> Self {
        Self::new(ExitCode::IoError, format!("{context}: {err}"))
    }

    /// Construct a self-test failure (`exit 6`).
    #[must_use]
    pub fn self_test_failed(message: impl Into<String>) -> Self {
        Self::new(ExitCode::SelfTestFailed, message)
    }

    /// Map a `dualbraid-core` protocol error into the corresponding `dualbraid-file` exit code.
    #[must_use]
    pub fn from_core(context: &str, err: DualBraidError) -> Self {
        let code = match err {
            DualBraidError::InvalidInput => ExitCode::InvalidInput,
            DualBraidError::AuthenticationFailed => ExitCode::AuthenticationFailed,
            DualBraidError::QuotaExceeded => ExitCode::InvalidInput,
            DualBraidError::BraidStarvationWarning => ExitCode::SelfTestFailed,
        };
        Self::new(code, format!("{context}: {err}"))
    }
}

impl fmt::Display for FileCliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FileCliError {}
