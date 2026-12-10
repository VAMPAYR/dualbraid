//! Flat opaque error surface for `DualBraid` v1.1 (`SPEC-Sec.7.4`, `API-05`).

use core::fmt;

/// Flat opaque error and telemetry enum exposed across `TB-1` (`API-05`).
///
/// This type never reveals which constituent KEM executed Fujisaki-Okamoto
/// implicit rejection or encountered a decryption failure (`TM-005`, `TM-008`, `TM-015`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualBraidError {
    /// Constant-time 256-bit `CMT-4` `CTX` verification failed or snapshot authentication failed.
    AuthenticationFailed,
    /// Caller or wire input failed canonical length, suite, version, flag, epoch, or curve checks.
    InvalidInput,
    /// Bounded RAM quota, epoch limit, skip gap, or slot capacity was reached.
    QuotaExceeded,
    /// Slow backup PQ braid (`Braid-S`) exceeded the configured fast-epoch healing threshold (`SPEC-Sec.4.4`).
    BraidStarvationWarning,
}

impl fmt::Display for DualBraidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => f.write_str("dualbraid authentication failed"),
            Self::InvalidInput => f.write_str("dualbraid invalid input"),
            Self::QuotaExceeded => f.write_str("dualbraid bounded quota exceeded"),
            Self::BraidStarvationWarning => {
                f.write_str("dualbraid slow backup braid starvation warning")
            }
        }
    }
}

impl core::error::Error for DualBraidError {}
