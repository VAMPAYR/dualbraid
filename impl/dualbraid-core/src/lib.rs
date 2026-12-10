//! `DualBraid` v1.1 constant-time zero-floating-point post-quantum dual-cadence ratchet core.
//!
//! This crate implements the normative protocol defined in `spec/SPEC_V1.md` (`DEC-012`, `DEC-014`):
//! - Immutable cipher suites `0x0101` (`ML-KEM-1024 + X25519 + HQC-256`) and `0x0102`
//!   (`ML-KEM-1024 + X25519 + eFrodoKEM-1344`) with permanent exclusion of `Classic McEliece` (`DEC-005`).
//! - Table-free constant-time `GF(2^16)` (`0x1100B`) Cauchy MDS Reed-Solomon erasure coding (`SPEC-Sec.3`).
//! - Fair `50/50` active-contention, `100%` idle-slot absorption, and `3k`-threshold `1/8` stall-isolation
//!   integer scheduler with zero floating-point types (`SPEC-Sec.4.2`, `CT-REQ-07`).
//! - Forward-ratcheted per-braid combiner subkeys `(CF, CS)` and `PQXDH`-aligned mutual `X25519`
//!   handshake authentication (`SPEC-Sec.5.1`, `SPEC-Sec.5.2`, `DEC-012`).
//! - 256-bit `CMT-4` `CTX` committing AEAD over `XChaCha20-Poly1305` with detached authenticate-before-decrypt
//!   (`SPEC-Sec.6.2`, `API-04`).
//! - Compile-time Rust typestate contracts separating [`PendingSession`] from [`ConfirmedSession`],
//!   single-use affine [`MessageKey`], seed-only [`MlKem1024Seed`], and non-optional [`NonZeroChainKey`]
//!   (`SPEC-Sec.7`, `API-01`..`API-08`).
//!
//! # Compile-Time Misuse-Resistance Guarantees (`API-01`, `API-02`, `API-03`)
//!
//! ## 1. Single-Use Affine `MessageKey` Cannot Encrypt Twice (`TM-011`, `API-01`)
//!
//! ```compile_fail
//! use dualbraid_core::aead::seal_ctx;
//! use dualbraid_core::types::{MessageKey, ValidatedSuiteId};
//!
//! let mk = MessageKey::from_bytes([0x42; 32]);
//! let sid = [0x11; 32];
//! let nonce = [0x22; 24];
//! let _ = seal_ctx(ValidatedSuiteId::HQC256, &sid, mk, &nonce, b"ad", b"m1");
//! // Compile error: `mk` was consumed by move (`self`) in the first `seal_ctx` call.
//! let _ = seal_ctx(ValidatedSuiteId::HQC256, &sid, mk, &nonce, b"ad", b"m2");
//! ```
//!
//! ## 2. Unconfirmed `PendingSession` Exposes Zero Snapshot Persistence (`TM-012`, `API-01`)
//!
//! ```compile_fail
//! use dualbraid_core::PendingSession;
//!
//! fn try_persist(p: &PendingSession) {
//!     // Compile error: `export_encrypted_snapshot` exists strictly on `ConfirmedSession`.
//!     let _ = p.export_encrypted_snapshot(b"passphrase");
//! }
//! ```
//!
//! ## 3. Unconfirmed `PendingSession` Cannot Be Cloned (`TM-012`, `API-01`)
//!
//! ```compile_fail
//! use dualbraid_core::PendingSession;
//!
//! fn try_clone(p: PendingSession) {
//!     // Compile error: `PendingSession` omits `Clone` and `Copy`.
//!     let _ = p.clone();
//! }
//! ```
//!
//! ## 4. Seed-Only `MlKem1024Seed` Cannot Be Cloned (`TM-003`, `API-02`)
//!
//! ```compile_fail
//! use dualbraid_core::types::MlKem1024Seed;
//!
//! let seed = MlKem1024Seed::generate().unwrap();
//! // Compile error: `MlKem1024Seed` omits `Clone` and `Copy`.
//! let _dup = seed.clone();
//! ```
//!
//! ## 5. `kdf_ck` Rejects `Option<NonZeroChainKey>` (`TM-014`, `API-03`)
//!
//! ```compile_fail
//! use dualbraid_core::kdf::kdf_ck;
//! use dualbraid_core::types::{NonZeroChainKey, ValidatedSuiteId};
//!
//! let none_ck: Option<NonZeroChainKey> = None;
//! // Compile error: `kdf_ck` accepts strictly `&NonZeroChainKey`, never `Option`.
//! let _ = kdf_ck(ValidatedSuiteId::HQC256, &[0u8; 32], 0, 0, 0, 0, &none_ck);
//! ```
//!
//! ## 6. Raw Secret Key Constructors Are Inaccessible Outside Crate (`API-02`, `API-06`)
//!
//! ```compile_fail
//! use dualbraid_core::types::MlKem1024Seed;
//!
//! // Compile error: `from_seed_bytes` is strictly `pub(crate)`; callers use OS CSPRNG `generate()`.
//! let _seed = MlKem1024Seed::from_seed_bytes([0x55; 64]);
//! ```
//!
//! ## 7. Deterministic Encapsulation Is Unavailable Outside `#[cfg(test)]` (`API-06`)
//!
//! ```compile_fail
//! use dualbraid_core::mlkem;
//!
//! // Compile error: `encapsulate_deterministic` is strictly `#[cfg(test)] pub(crate)`.
//! let _ = mlkem::encapsulate_deterministic(&[0u8; 1568], &[0x11; 32]);
//! ```

#![deny(warnings, unsafe_code, missing_docs)]

pub mod aead;
pub mod braid;
#[cfg(feature = "ct-audit-exports")]
pub mod ct_audit_exports;
pub mod ct_primitives;
pub mod efrodo1344;
pub mod error;
pub mod gf16;
pub mod hqc256;
pub mod kdf;
pub mod mlkem;
#[cfg(test)]
mod oracle_unit_tests;
pub mod scheduler;
pub mod session;
pub mod snapshot;
pub mod types;

pub use error::DualBraidError;
pub use kdf::{TREE_KDF_DEPTH, TreeFrontier, TreeNode};
pub use session::{
    ConfirmedSession, HandshakeInitMessage, IdentityKeyPair, PendingSession, RespSeenEkRegistry,
    ResponderPreKeyBundle, ResponderPreKeyPrivate, SignedPreKeyPair, accept_handshake,
    encode_selected_handshake_bytes, initiate_handshake,
};
pub use types::{
    AckStage, AckWatermark, AuthenticatedChunkHeader, BackupKemSeed, BraidId, ChunkPhase,
    HEADER_MAC_BYTES, HeaderBudget, HeaderKey, MessageKey, MlKem1024Seed, NonZeroChainKey,
    OUTER_META_BYTES, OUTER_ROUTING_BYTES, OuterHeader, RecvChainState, ValidatedSuiteId,
    ValidatedX25519PublicKey, X25519SecretKey,
};
