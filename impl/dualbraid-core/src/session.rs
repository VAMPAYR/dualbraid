//! `DualBraid` v1.1 session lifecycle, `PQXDH`-aligned mutual `X25519` handshake, affine
//! `PendingSession` / `ConfirmedSession` typestate gate, `D4` skipped-key cache, and
//! `prior_recv_chains` bounded lookahead (`SPEC-Sec.4.1`, `5.1`, `5.2`, `6.1`, `6.2`, `7.1`..`7.4`).

extern crate alloc;

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{
    apply_header_slot_cipher, apply_outer_meta_cipher, open_ctx, seal_ctx, verify_ctx_detached,
};
use crate::braid::{
    BraidKind, BraidPhase, BraidState, ChunkIngestOutcome, EpochRecvSlot, PendingCommit,
};
use crate::efrodo1344;
use crate::error::DualBraidError;
use crate::hqc256;
use crate::kdf::{
    InitCombinerInputs, TreeFrontier, TreeNode, derive_cf_use, derive_combine, derive_cs_use,
    derive_handshake_transcript_hash, derive_header_mac, derive_init, derive_sid, kdf_ck,
    verify_header_mac,
};
use crate::mlkem;
use crate::scheduler::select_braid;
use crate::snapshot::{open_snapshot, seal_snapshot};
use crate::types::{
    ACK_NONE_EPOCH_SENTINEL, ACK_ONLY_CHUNK_INDEX, AckStage, AckWatermark,
    AuthenticatedChunkHeader, BackupKemSeed, BraidId, CTX_TAG_BYTES, ChunkPhase,
    DUALBRAID_FRAMING_BYTES, HEADER_MAC_BYTES, HeaderBudget, HeaderKey,
    MAX_COMMITTED_EPOCHS_PER_BRAID, MAX_CONCURRENT_RECV_EPOCHS, MAX_RETAINED_RECV_CHAINS,
    MAX_SKIP_GAP_PER_MSG, MAX_SKIPPED_KEYS, MLKEM1024_CT_BYTES, MLKEM1024_PK_BYTES, MessageKey,
    MlKem1024Seed, NonZeroChainKey, OUTER_META_BYTES, OUTER_PREFIX_BYTES, OuterHeader,
    PRIOR_RECV_CHAIN_ENTRY_BYTES, PROTOCOL_VERSION, RecvChainState, SKIPPED_KEY_ENTRY_BYTES,
    TREE_FRONTIER_NODE_BYTES, ValidatedSuiteId, ValidatedX25519PublicKey, X25519SecretKey,
    fill_os_random,
};

/// Maximum entries retained in [`RespSeenEkRegistry`] before deterministic FIFO eviction.
const MAX_SEEN_EK_ENTRIES: usize = 4_096;

/// Long-term `X25519` static identity keypair (`IK_sk`, `IK_pk`) (`SPEC-Sec.5.1`).
#[derive(ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    secret: X25519SecretKey,
    #[zeroize(skip)]
    public: ValidatedX25519PublicKey,
}

impl IdentityKeyPair {
    /// Generate a fresh canonical `X25519` identity keypair exclusively from OS CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, DualBraidError> {
        let secret = X25519SecretKey::generate()?;
        let public = secret.public_key();
        Ok(Self { secret, public })
    }

    /// Return the canonical torsion-free public identity key.
    #[must_use]
    pub const fn public_key(&self) -> ValidatedX25519PublicKey {
        self.public
    }
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Medium-term Responder `X25519` signed pre-key pair (`SPK_sk_R`, `SPK_pk_R`) (`SPEC-Sec.5.1`).
#[derive(ZeroizeOnDrop)]
pub struct SignedPreKeyPair {
    secret: X25519SecretKey,
    #[zeroize(skip)]
    public: ValidatedX25519PublicKey,
}

impl SignedPreKeyPair {
    /// Generate a fresh canonical `X25519` signed pre-key pair exclusively from OS CSPRNG (`API-06`).
    pub fn generate() -> Result<Self, DualBraidError> {
        let secret = X25519SecretKey::generate()?;
        let public = secret.public_key();
        Ok(Self { secret, public })
    }

    /// Return the canonical torsion-free signed pre-key public key.
    #[must_use]
    pub const fn public_key(&self) -> ValidatedX25519PublicKey {
        self.public
    }
}

impl fmt::Debug for SignedPreKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedPreKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Responder's published pre-key bundle for asynchronous `DualBraid` v1.1 session initiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponderPreKeyBundle {
    /// Pinned immutable cipher suite (`0x0101` or `0x0102`).
    pub suite_id: ValidatedSuiteId,
    /// Pinned immutable PQ header slot budget (`64`, `128`, or `256` bytes).
    pub budget: HeaderBudget,
    /// Responder static `X25519` public identity key `IK_pk_R`.
    pub ik_pk_r: ValidatedX25519PublicKey,
    /// Responder medium-term `X25519` signed pre-key `SPK_pk_R`.
    pub spk_pk_r: ValidatedX25519PublicKey,
    /// Responder `ML-KEM-1024` pre-key public key (`1,568 B`).
    pub mlkem_pk_r: [u8; MLKEM1024_PK_BYTES],
    /// Responder backup KEM pre-key public key (`7,237 B` for `0x0101` or `21,520 B` for `0x0102`).
    pub backup_pk_r: Vec<u8>,
}

/// Responder's seed-only private pre-key material (`API-02`, `TM-003`).
#[derive(ZeroizeOnDrop)]
pub struct ResponderPreKeyPrivate {
    mlkem_seed_r: MlKem1024Seed,
    backup_seed_r: BackupKemSeed,
}

impl ResponderPreKeyPrivate {
    /// Generate a fresh Responder pre-key bundle and matching seed-only private pre-keys (`API-02`, `API-06`).
    pub fn generate_bundle(
        suite_id: ValidatedSuiteId,
        budget: HeaderBudget,
        ik_r: &IdentityKeyPair,
        spk_r: &SignedPreKeyPair,
    ) -> Result<(ResponderPreKeyBundle, Self), DualBraidError> {
        let mlkem_seed_r = MlKem1024Seed::generate()?;
        let mlkem_pk_r = mlkem::derive_public_key(&mlkem_seed_r);
        let backup_seed_r = BackupKemSeed::generate()?;
        let backup_pk_r = if suite_id.is_hqc256() {
            hqc256::derive_public_key(&backup_seed_r).to_vec()
        } else {
            efrodo1344::derive_public_key(&backup_seed_r).to_vec()
        };

        let bundle = ResponderPreKeyBundle {
            suite_id,
            budget,
            ik_pk_r: ik_r.public_key(),
            spk_pk_r: spk_r.public_key(),
            mlkem_pk_r,
            backup_pk_r,
        };
        let priv_keys = Self {
            mlkem_seed_r,
            backup_seed_r,
        };
        Ok((bundle, priv_keys))
    }
}

impl fmt::Debug for ResponderPreKeyPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponderPreKeyPrivate([REDACTED])")
    }
}

/// Initial handshake message transmitted from Initiator to Responder (`SPEC-Sec.5.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInitMessage {
    /// Immutable pinned cipher suite.
    pub suite_id: ValidatedSuiteId,
    /// Immutable pinned PQ header slot budget.
    pub budget: HeaderBudget,
    /// Initiator static `X25519` public identity key `IK_pk_I`.
    pub ik_pk_i: ValidatedX25519PublicKey,
    /// Initiator ephemeral `X25519` public key `EK_pk_I`.
    pub ek_pk_i: ValidatedX25519PublicKey,
    /// Fresh 256-bit OS CSPRNG `session_salt_256`.
    pub session_salt_256: [u8; 32],
    /// `ML-KEM-1024` encapsulation ciphertext (`1,568 B`).
    pub ct_mlkem: [u8; MLKEM1024_CT_BYTES],
    /// Backup KEM encapsulation ciphertext (`14,421 B` or `21,632 B`).
    pub ct_backup: Vec<u8>,
    /// Offered handshake capability bytes bound into `DualBraid-v1-Transcript`.
    pub offered_handshake_bytes: Vec<u8>,
    /// Canonical selected handshake parameters (`PROTOCOL_VERSION || suite_id || budget`).
    pub selected_handshake_bytes: Vec<u8>,
    /// Initial authenticated `INIT_HANDSHAKE == 1` wire record carrying Initiator's message 0.
    pub initial_frame: Vec<u8>,
}

/// Canonical `selected_handshake_bytes` encoding (`SPEC-Sec.2.2`, `SPEC-Sec.5.1`).
#[must_use]
pub fn encode_selected_handshake_bytes(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(6);
    out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&suite_id.as_u16().to_be_bytes());
    out.extend_from_slice(&budget.as_u16().to_be_bytes());
    out
}

/// Bounded Responder-side canonical `EK_pk_I` replay deduplication registry (`SPEC-Sec.7.1`, `TM-013`).
///
/// Entries are committed strictly AFTER `PendingSession::confirm_with_replay_registry` passes
/// constant-time 256-bit `CTX` verification so unauthenticated forged handshakes cannot
/// pre-consume a legitimate `EK_pk_I` slot.
#[derive(Debug, Default)]
pub struct RespSeenEkRegistry {
    order: VecDeque<[u8; 32]>,
    set: BTreeSet<[u8; 32]>,
}

impl RespSeenEkRegistry {
    /// Construct an empty bounded replay registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return `true` iff canonical `ek_pk` was previously committed after valid `CTX` confirmation.
    #[must_use]
    pub fn contains(&self, ek_pk: &ValidatedX25519PublicKey) -> bool {
        self.set.contains(ek_pk.as_bytes())
    }

    /// Return the number of recorded canonical `EK_pk_I` entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Return `true` when zero entries are recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Record a canonical `ek_pk` strictly after `CTX` confirmation succeeds.
    fn insert_confirmed(&mut self, ek_pk: &ValidatedX25519PublicKey) {
        let bytes = ek_pk.to_bytes();
        if self.set.insert(bytes) {
            self.order.push_back(bytes);
            while self.order.len() > MAX_SEEN_EK_ENTRIES {
                if let Some(evicted) = self.order.pop_front() {
                    self.set.remove(&evicted);
                }
            }
        }
    }
}

/// Decrypt and validate the `44 B` encrypted outer metadata using a verified `HPK`.
fn decrypt_outer_header(
    suite_id: ValidatedSuiteId,
    init_handshake: bool,
    sid_hash: [u8; 8],
    hpk: &HeaderKey,
    enc_meta: &[u8; OUTER_META_BYTES],
    header_nonce: [u8; 24],
    payload_nonce: [u8; 24],
) -> Result<OuterHeader, DualBraidError> {
    let mut meta = Zeroizing::new(*enc_meta);
    apply_outer_meta_cipher(hpk, &header_nonce, &mut meta);
    OuterHeader::from_decrypted_meta(
        suite_id,
        init_handshake,
        sid_hash,
        &meta,
        header_nonce,
        payload_nonce,
    )
}

/// One retained receiving chain descriptor inside `prior_recv_chains` (`112 B` accounting).
#[derive(ZeroizeOnDrop)]
struct PriorRecvChain {
    e_f: u32,
    e_s: u32,
    epoch_chain_id: u32,
    nr_prev: u32,
    ck_r: NonZeroChainKey,
    hk_r: HeaderKey,
    hpk_r: HeaderKey,
}

/// One single-use skipped message key entry inside `D4` (`120 B` accounting).
#[derive(ZeroizeOnDrop)]
struct SkippedKeyEntry {
    epoch_chain_id: u32,
    e_f: u32,
    e_s: u32,
    msg_num: u32,
    mk: MessageKey,
    hk_r: HeaderKey,
    hpk_r: HeaderKey,
    insert_seq: u64,
}

/// Volatile unconfirmed session state (`SPEC-Sec.7.1`, `SPEC-Sec.7.3`, `API-01`, `TM-012`).
///
/// Omits `Clone`, `Copy`, `Serialize`, `to_bytes`, and `export_encrypted_snapshot`.
/// Resides strictly in volatile RAM in [`RecvChainState::AwaitingConfirmation`] until consumed
/// by move in [`PendingSession::confirm`].
#[derive(ZeroizeOnDrop)]
pub struct PendingSession {
    #[zeroize(skip)]
    peer_id: u8,
    #[zeroize(skip)]
    suite_id: ValidatedSuiteId,
    #[zeroize(skip)]
    budget: HeaderBudget,
    sid: [u8; 32],
    session_salt_256: [u8; 32],
    #[zeroize(skip)]
    ek_pk_i: ValidatedX25519PublicKey,
    rk_f: [u8; 32],
    #[zeroize(skip)]
    cf_frontier: TreeFrontier,
    rk_s: [u8; 32],
    #[zeroize(skip)]
    cs_frontier: TreeFrontier,
    ck_s: NonZeroChainKey,
    hk_s: HeaderKey,
    hpk_s: HeaderKey,
    #[zeroize(skip)]
    ns: u32,
    #[zeroize(skip)]
    recv_state: RecvChainState,
    prospective_ck_r: NonZeroChainKey,
    prospective_hk_r: HeaderKey,
    prospective_hpk_r: HeaderKey,
    #[zeroize(skip)]
    braid_f: BraidState,
    #[zeroize(skip)]
    braid_s: BraidState,
    #[zeroize(skip)]
    sent_first_frame: bool,
}

impl fmt::Debug for PendingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSession")
            .field("suite_id", &self.suite_id)
            .field("budget", &self.budget)
            .field("recv_state", &self.recv_state)
            .finish_non_exhaustive()
    }
}

impl PendingSession {
    /// Inspect the current receiving chain typestate (always `RecvChainState::AwaitingConfirmation`).
    #[must_use]
    pub const fn recv_chain_state(&self) -> &RecvChainState {
        &self.recv_state
    }

    /// Return the pinned cipher suite of this unconfirmed session.
    #[must_use]
    pub const fn suite_id(&self) -> ValidatedSuiteId {
        self.suite_id
    }

    /// Return the pinned header budget of this unconfirmed session.
    #[must_use]
    pub const fn budget(&self) -> HeaderBudget {
        self.budget
    }

    /// Atomically confirm this volatile `PendingSession` upon authenticating `initial_frame`
    /// (`SPEC-Sec.7.1`, `SPEC-Sec.7.4`, `API-01`, `API-04`).
    ///
    /// Consumes `self` by move. On authentication or validation failure, drops and zeroizes all
    /// handshake secrets cleanly without persisting any state.
    pub fn confirm(
        self,
        initial_frame: &[u8],
    ) -> Result<(ConfirmedSession, Vec<u8>), DualBraidError> {
        self.confirm_internal(initial_frame, None)
    }

    /// Atomically confirm this volatile `PendingSession` with Responder-side post-`CTX` canonical
    /// `EK_pk_I` replay deduplication (`SPEC-Sec.7.1`, `TM-013`).
    pub fn confirm_with_replay_registry(
        self,
        initial_frame: &[u8],
        registry: &mut RespSeenEkRegistry,
    ) -> Result<(ConfirmedSession, Vec<u8>), DualBraidError> {
        self.confirm_internal(initial_frame, Some(registry))
    }

    fn confirm_internal(
        mut self,
        initial_frame: &[u8],
        registry: Option<&mut RespSeenEkRegistry>,
    ) -> Result<(ConfirmedSession, Vec<u8>), DualBraidError> {
        // 1. Validate minimum length and 12 B cleartext routing prefix strictly prior to MAC/decryption.
        let min_len = self.budget.min_wire_frame_bytes();
        if initial_frame.len() < min_len {
            return Err(DualBraidError::InvalidInput);
        }
        let mut sid_hash = [0u8; 8];
        sid_hash.copy_from_slice(&self.sid[..8]);
        let (init_handshake, header_nonce, payload_nonce) = OuterHeader::parse_routing_prefix(
            &initial_frame[..OUTER_PREFIX_BYTES],
            self.suite_id,
            &sid_hash,
        )?;
        if !init_handshake {
            return Err(DualBraidError::InvalidInput);
        }

        // Reject already-confirmed canonical EK_pk_I replay without inserting prior to CTX.
        if let Some(reg) = registry.as_ref()
            && reg.contains(&self.ek_pk_i)
        {
            return Err(DualBraidError::AuthenticationFailed);
        }

        let b_len = self.budget.as_usize();
        let hdr_and_slot_len = OUTER_PREFIX_BYTES + b_len;
        let ad_len = hdr_and_slot_len + HEADER_MAC_BYTES;
        let header_and_slot = &initial_frame[..hdr_and_slot_len];
        let mut hdr_mac = [0u8; HEADER_MAC_BYTES];
        hdr_mac.copy_from_slice(&initial_frame[hdr_and_slot_len..ad_len]);
        let ad = &initial_frame[..ad_len];
        let encrypted_pq_slot = &initial_frame[OUTER_PREFIX_BYTES..hdr_and_slot_len];
        let ct_end = initial_frame.len() - CTX_TAG_BYTES;
        let ciphertext = &initial_frame[ad_len..ct_end];
        let mut ctx_tag = [0u8; CTX_TAG_BYTES];
        ctx_tag.copy_from_slice(&initial_frame[ct_end..]);

        // 2. Verify 128-bit anti-flood outer-header MAC BEFORE decrypting metadata or deriving MK.
        if !verify_header_mac(
            self.suite_id,
            &self.sid,
            &self.prospective_hpk_r,
            header_and_slot,
            &hdr_mac,
        ) {
            return Err(DualBraidError::AuthenticationFailed);
        }

        let mut enc_meta = [0u8; OUTER_META_BYTES];
        enc_meta.copy_from_slice(&initial_frame[12..56]);

        let outer = decrypt_outer_header(
            self.suite_id,
            init_handshake,
            sid_hash,
            &self.prospective_hpk_r,
            &enc_meta,
            header_nonce,
            payload_nonce,
        )?;
        if outer.epoch_chain_id != 0 || outer.msg_num != 0 {
            return Err(DualBraidError::InvalidInput);
        }

        // Inbound direction: Responder (peer_id=1) receives dir=0 (i2r); Initiator (peer_id=0) receives dir=1 (r2i).
        let recv_dir = if self.peer_id == 1 { 0u8 } else { 1u8 };
        let (ck_r_next, mk_0) = kdf_ck(
            self.suite_id,
            &self.sid,
            recv_dir,
            0,
            0,
            0,
            &self.prospective_ck_r,
        )?;

        // 3. Authenticate-before-decrypt under constant-time 256-bit CTX (`API-04`).
        let plaintext = open_ctx(
            self.suite_id,
            &self.sid,
            mk_0,
            &outer.payload_nonce,
            ad,
            ciphertext,
            &ctx_tag,
        )?;

        // 4. Decrypt Layer 2 PQ slot strictly after CTX verification succeeded (`API-04`).
        let mut slot = Zeroizing::new(encrypted_pq_slot.to_vec());
        apply_header_slot_cipher(&self.prospective_hk_r, &outer.header_nonce, &mut slot);
        let mut framing = [0u8; DUALBRAID_FRAMING_BYTES];
        framing.copy_from_slice(&slot[..DUALBRAID_FRAMING_BYTES]);
        let chunk_hdr = AuthenticatedChunkHeader::parse(&framing, self.suite_id, self.budget)?;
        let chunk_payload = &slot[DUALBRAID_FRAMING_BYTES..];
        if chunk_hdr.braid_id == BraidId::AckOnly && chunk_payload.iter().any(|&b| b != 0) {
            return Err(DualBraidError::InvalidInput);
        }

        // 5. Commit EK_pk_I replay entry strictly AFTER CTX and framing verification passed (`SPEC-Sec.7.1`).
        if let Some(reg) = registry {
            reg.insert_confirmed(&self.ek_pk_i);
        }

        // 6. Move validated state into ConfirmedSession with Active receiving chain (`nr = 1`).
        let confirmed_hk_r = self.prospective_hk_r.duplicate_internal();
        let confirmed_hpk_r = self.prospective_hpk_r.duplicate_internal();
        let confirmed_ck_s = self.ck_s.duplicate_internal();
        let confirmed_hk_s = self.hk_s.duplicate_internal();
        let confirmed_hpk_s = self.hpk_s.duplicate_internal();
        let sid = self.sid;
        let session_salt_256 = self.session_salt_256;
        let rk_f = self.rk_f;
        let rk_s = self.rk_s;
        let peer_id = self.peer_id;
        let suite_id = self.suite_id;
        let budget = self.budget;
        let ns = self.ns;
        let sent_first_frame = self.sent_first_frame;

        let cf_frontier =
            core::mem::replace(&mut self.cf_frontier, TreeFrontier::empty_placeholder());
        let cs_frontier =
            core::mem::replace(&mut self.cs_frontier, TreeFrontier::empty_placeholder());
        let dummy_f = BraidState::new(1, BraidKind::Fast, suite_id, budget, None)?;
        let dummy_s = BraidState::new(1, BraidKind::Slow, suite_id, budget, None)?;
        let braid_f = core::mem::replace(&mut self.braid_f, dummy_f);
        let braid_s = core::mem::replace(&mut self.braid_s, dummy_s);
        drop(self); // Volatile zeroization of PendingSession secrets (`API-02`).

        let mut session = ConfirmedSession {
            peer_id,
            suite_id,
            budget,
            sid,
            session_salt_256,
            e_f: 0,
            e_s: 0,
            rk_f,
            cf_frontier,
            rk_s,
            cs_frontier,
            ck_s: confirmed_ck_s,
            hk_s: confirmed_hk_s,
            hpk_s: confirmed_hpk_s,
            ns,
            pn: 0,
            recv_state: RecvChainState::Active {
                ck: ck_r_next,
                nr: 1,
            },
            hk_r: confirmed_hk_r,
            hpk_r: confirmed_hpk_r,
            braid_f,
            braid_s,
            prior_recv_chains: VecDeque::with_capacity(MAX_RETAINED_RECV_CHAINS),
            skipped_keys: VecDeque::with_capacity(MAX_SKIPPED_KEYS),
            next_skip_insert_seq: 0,
            peer_msgs_received: 1,
            adaptive_contention_tick: 0,
            fast_epochs_since_backup_heal: 0,
            starvation_threshold: suite_id.default_starvation_threshold(),
            sent_first_frame,
        };

        // Process initial frame's ACKs and piggybacked PQ chunk inside ConfirmedSession.
        session.process_verified_layer2(&chunk_hdr, chunk_payload, outer.dh_ephemeral_pk)?;
        Ok((session, plaintext))
    }
}

/// Initiate a `DualBraid` v1.1 session as Initiator (`peer_id = 0`, `SPEC-Sec.5.1`, `7.1`).
///
/// Produces a volatile [`PendingSession`] in `RecvChainState::AwaitingConfirmation` and a
/// [`HandshakeInitMessage`] carrying the initial authenticated `INIT_HANDSHAKE == 1` frame.
pub fn initiate_handshake(
    ik_i: &IdentityKeyPair,
    bundle: &ResponderPreKeyBundle,
    offered_handshake_bytes: &[u8],
    initial_plaintext: &[u8],
) -> Result<(PendingSession, HandshakeInitMessage), DualBraidError> {
    // Validate Responder public keys (`SPEC-Sec.5.1`, `SPEC-Sec.7.2`, `API-03`).
    let _ = mlkem::validate_public_key(&bundle.mlkem_pk_r)?;
    if bundle.suite_id.is_hqc256() {
        let _ = hqc256::validate_public_key(&bundle.backup_pk_r)?;
    } else {
        let _ = efrodo1344::validate_public_key(&bundle.backup_pk_r)?;
    }

    // Generate fresh ephemeral X25519 keypair and 256-bit session salt exclusively from OS CSPRNG.
    let ek_sk_i = X25519SecretKey::generate()?;
    let ek_pk_i = ek_sk_i.public_key();
    let mut session_salt_256 = [0u8; 32];
    fill_os_random(&mut session_salt_256)?;

    // PQXDH-aligned mutual X25519 DH1, DH2, DH3 (`DEC-012`, `SPEC-Sec.5.1`).
    let dh1 = ik_i.secret.diffie_hellman(&bundle.spk_pk_r)?;
    let dh2 = ek_sk_i.diffie_hellman(&bundle.ik_pk_r)?;
    let dh3 = ek_sk_i.diffie_hellman(&bundle.spk_pk_r)?;
    drop(ek_sk_i);

    // Dual-PQ initial encapsulations (`ML-KEM-1024` + `HQC-256` or `eFrodoKEM-1344`).
    let (ct_mlkem, ss_mlkem) = mlkem::encapsulate(&bundle.mlkem_pk_r)?;
    let (ct_backup, ss_backup) = if bundle.suite_id.is_hqc256() {
        let (ct, ss) = hqc256::encapsulate(&bundle.backup_pk_r)?;
        (ct.to_vec(), ss)
    } else {
        let (ct, ss) = efrodo1344::encapsulate(&bundle.backup_pk_r)?;
        (ct.to_vec(), ss)
    };

    let selected_handshake_bytes = encode_selected_handshake_bytes(bundle.suite_id, bundle.budget);
    let handshake_transcript_hash = derive_handshake_transcript_hash(
        bundle.suite_id,
        &ik_i.public,
        &bundle.ik_pk_r,
        &bundle.spk_pk_r,
        offered_handshake_bytes,
        &selected_handshake_bytes,
    );
    let sid = derive_sid(bundle.suite_id, &handshake_transcript_hash);

    let init_sched = derive_init(&InitCombinerInputs {
        suite_id: bundle.suite_id,
        sid: &sid,
        handshake_transcript_hash: &handshake_transcript_hash,
        session_salt_256: &session_salt_256,
        dh1: &dh1,
        ik_pk_i: &ik_i.public,
        spk_pk_r: &bundle.spk_pk_r,
        dh2: &dh2,
        ek_pk_i: &ek_pk_i,
        ik_pk_r: &bundle.ik_pk_r,
        dh3: &dh3,
        ss_mlkem: &ss_mlkem,
        ct_mlkem: &ct_mlkem,
        pk_mlkem: &bundle.mlkem_pk_r,
        ss_backup: &ss_backup,
        ct_backup: &ct_backup,
        pk_backup: &bundle.backup_pk_r,
    });

    // Build depth-32 forward-secure GGM frontiers, derive epoch (0, 0) keys, and advance to leaf 1.
    let mut cf_frontier = TreeFrontier::from_root_at(
        bundle.suite_id,
        &sid,
        0x01,
        0,
        &init_sched.cf_root0,
        0,
    );
    let mut cs_frontier = TreeFrontier::from_root_at(
        bundle.suite_id,
        &sid,
        0x02,
        0,
        &init_sched.cs_root0,
        0,
    );
    let mf00 = derive_cf_use(bundle.suite_id, &sid, 0, 0, cf_frontier.current_leaf()?);
    let ms00 = derive_cs_use(bundle.suite_id, &sid, 0, 0, cs_frontier.current_leaf()?);
    cf_frontier.advance(bundle.suite_id, &sid)?;
    cs_frontier.advance(bundle.suite_id, &sid)?;
    let keys0 = derive_combine(bundle.suite_id, &sid, 0, 0, &mf00, &ms00)?;

    // Initialize both braids as Initiator (`peer_id = 0` -> `SEND_PK` at wire_epoch = 0).
    let mut braid_f = BraidState::new(
        0,
        BraidKind::Fast,
        bundle.suite_id,
        bundle.budget,
        Some(ek_pk_i),
    )?;
    let braid_s = BraidState::new(0, BraidKind::Slow, bundle.suite_id, bundle.budget, None)?;

    // Build initial INIT_HANDSHAKE == 1 frame at (0, 0), msg_num = 0 carrying first Braid-F PK chunk.
    let (ck_s_next, mk_0) = kdf_ck(bundle.suite_id, &sid, 0, 0, 0, 0, &keys0.ck_i2r)?;
    let (ep, phase, idx, k_chunks, obj_bytes, resync_a, payload) = braid_f.prepare_send_chunk(0)?;
    let chunk_hdr = AuthenticatedChunkHeader {
        braid_id: BraidId::BraidF,
        phase,
        epoch_id: ep,
        chunk_index: idx,
        k_chunks,
        object_bytes: obj_bytes,
        ack_a: braid_f.my_ack,
        ack_b: braid_s.my_ack,
        resync_req_a: resync_a,
        resync_req_b: false,
    };

    let mut pq_slot = Zeroizing::new(vec![0u8; bundle.budget.as_usize()]);
    pq_slot[..DUALBRAID_FRAMING_BYTES].copy_from_slice(&chunk_hdr.to_bytes());
    pq_slot[DUALBRAID_FRAMING_BYTES..].copy_from_slice(&payload);

    let mut header_nonce = [0u8; 24];
    let mut payload_nonce = [0u8; 24];
    fill_os_random(&mut header_nonce)?;
    fill_os_random(&mut payload_nonce)?;
    apply_header_slot_cipher(&keys0.hk_i2r, &header_nonce, &mut pq_slot);

    let mut sid_hash = [0u8; 8];
    sid_hash.copy_from_slice(&sid[..8]);
    let dh_pk = braid_f.active_tx_dh_pk.unwrap_or(ek_pk_i);
    let outer = OuterHeader {
        suite_id: bundle.suite_id,
        init_handshake: true,
        session_id_hash: sid_hash,
        epoch_chain_id: 0,
        msg_num: 0,
        prev_chain_len: 0,
        dh_ephemeral_pk: dh_pk,
        header_nonce,
        payload_nonce,
    };
    let mut enc_meta = outer.encode_meta_plaintext();
    apply_outer_meta_cipher(&keys0.hpk_i2r, &header_nonce, &mut enc_meta);
    let outer_wire = outer.to_encrypted_wire_bytes(&enc_meta);
    let mut ad =
        Vec::with_capacity(OUTER_PREFIX_BYTES + bundle.budget.as_usize() + HEADER_MAC_BYTES);
    ad.extend_from_slice(&outer_wire);
    ad.extend_from_slice(&pq_slot);
    let hdr_mac = derive_header_mac(bundle.suite_id, &sid, &keys0.hpk_i2r, &ad);
    ad.extend_from_slice(&hdr_mac);

    let (ct_payload, ctx_tag) = seal_ctx(
        bundle.suite_id,
        &sid,
        mk_0,
        &payload_nonce,
        &ad,
        initial_plaintext,
    )?;

    let mut initial_frame = Vec::with_capacity(ad.len() + ct_payload.len() + CTX_TAG_BYTES);
    initial_frame.extend_from_slice(&ad);
    initial_frame.extend_from_slice(&ct_payload);
    initial_frame.extend_from_slice(&ctx_tag);

    let pending = PendingSession {
        peer_id: 0,
        suite_id: bundle.suite_id,
        budget: bundle.budget,
        sid,
        session_salt_256,
        ek_pk_i,
        rk_f: *init_sched.rk_f0,
        cf_frontier,
        rk_s: *init_sched.rk_s0,
        cs_frontier,
        ck_s: ck_s_next,
        hk_s: keys0.hk_i2r,
        hpk_s: keys0.hpk_i2r,
        ns: 1,
        recv_state: RecvChainState::AwaitingConfirmation,
        prospective_ck_r: keys0.ck_r2i,
        prospective_hk_r: keys0.hk_r2i,
        prospective_hpk_r: keys0.hpk_r2i,
        braid_f,
        braid_s,
        sent_first_frame: true,
    };

    let init_msg = HandshakeInitMessage {
        suite_id: bundle.suite_id,
        budget: bundle.budget,
        ik_pk_i: ik_i.public,
        ek_pk_i,
        session_salt_256,
        ct_mlkem,
        ct_backup,
        offered_handshake_bytes: offered_handshake_bytes.to_vec(),
        selected_handshake_bytes,
        initial_frame,
    };

    Ok((pending, init_msg))
}

/// Accept a [`HandshakeInitMessage`] as Responder (`peer_id = 1`, `SPEC-Sec.5.1`, `7.1`),
/// returning a volatile [`PendingSession`] that MUST pass [`PendingSession::confirm`] before
/// any persistence or ordinary messaging occurs (`API-01`, `TM-012`).
pub fn accept_handshake(
    ik_r: &IdentityKeyPair,
    spk_r: &SignedPreKeyPair,
    prekey_priv: &ResponderPreKeyPrivate,
    bundle: &ResponderPreKeyBundle,
    init_msg: &HandshakeInitMessage,
) -> Result<PendingSession, DualBraidError> {
    if init_msg.suite_id != bundle.suite_id || init_msg.budget != bundle.budget {
        return Err(DualBraidError::InvalidInput);
    }
    let expected_selected = encode_selected_handshake_bytes(bundle.suite_id, bundle.budget);
    if init_msg.selected_handshake_bytes != expected_selected {
        return Err(DualBraidError::InvalidInput);
    }
    if init_msg.ct_backup.len() != bundle.suite_id.slow_ct_bytes() {
        return Err(DualBraidError::InvalidInput);
    }

    // Re-validate peer X25519 keys defensively (`SPEC-Sec.7.2`).
    let ik_pk_i = ValidatedX25519PublicKey::try_from(init_msg.ik_pk_i.to_bytes())?;
    let ek_pk_i = ValidatedX25519PublicKey::try_from(init_msg.ek_pk_i.to_bytes())?;

    // PQXDH-aligned mutual X25519 DH1, DH2, DH3 (`DEC-012`).
    let dh1 = spk_r.secret.diffie_hellman(&ik_pk_i)?;
    let dh2 = ik_r.secret.diffie_hellman(&ek_pk_i)?;
    let dh3 = spk_r.secret.diffie_hellman(&ek_pk_i)?;

    // Volatile seed re-expansion and constant-time FO decapsulation (`API-02`, `CT-REQ-04`).
    let ss_mlkem = mlkem::decapsulate(&prekey_priv.mlkem_seed_r, &init_msg.ct_mlkem)?;
    let ss_backup = if bundle.suite_id.is_hqc256() {
        hqc256::decapsulate(&prekey_priv.backup_seed_r, &init_msg.ct_backup)?
    } else {
        efrodo1344::decapsulate(&prekey_priv.backup_seed_r, &init_msg.ct_backup)?
    };

    let handshake_transcript_hash = derive_handshake_transcript_hash(
        bundle.suite_id,
        &ik_pk_i,
        &bundle.ik_pk_r,
        &bundle.spk_pk_r,
        &init_msg.offered_handshake_bytes,
        &init_msg.selected_handshake_bytes,
    );
    let sid = derive_sid(bundle.suite_id, &handshake_transcript_hash);

    let init_sched = derive_init(&InitCombinerInputs {
        suite_id: bundle.suite_id,
        sid: &sid,
        handshake_transcript_hash: &handshake_transcript_hash,
        session_salt_256: &init_msg.session_salt_256,
        dh1: &dh1,
        ik_pk_i: &ik_pk_i,
        spk_pk_r: &bundle.spk_pk_r,
        dh2: &dh2,
        ek_pk_i: &ek_pk_i,
        ik_pk_r: &bundle.ik_pk_r,
        dh3: &dh3,
        ss_mlkem: &ss_mlkem,
        ct_mlkem: &init_msg.ct_mlkem,
        pk_mlkem: &bundle.mlkem_pk_r,
        ss_backup: &ss_backup,
        ct_backup: &init_msg.ct_backup,
        pk_backup: &bundle.backup_pk_r,
    });

    let mut cf_frontier = TreeFrontier::from_root_at(
        bundle.suite_id,
        &sid,
        0x01,
        0,
        &init_sched.cf_root0,
        0,
    );
    let mut cs_frontier = TreeFrontier::from_root_at(
        bundle.suite_id,
        &sid,
        0x02,
        0,
        &init_sched.cs_root0,
        0,
    );
    let mf00 = derive_cf_use(bundle.suite_id, &sid, 0, 0, cf_frontier.current_leaf()?);
    let ms00 = derive_cs_use(bundle.suite_id, &sid, 0, 0, cs_frontier.current_leaf()?);
    cf_frontier.advance(bundle.suite_id, &sid)?;
    cs_frontier.advance(bundle.suite_id, &sid)?;
    let keys0 = derive_combine(bundle.suite_id, &sid, 0, 0, &mf00, &ms00)?;

    // Responder (`peer_id = 1`) enters `RECV_PK` carrying `spk_pk_r` as initial canonical X25519 key.
    let braid_f = BraidState::new(
        1,
        BraidKind::Fast,
        bundle.suite_id,
        bundle.budget,
        Some(bundle.spk_pk_r),
    )?;
    let braid_s = BraidState::new(1, BraidKind::Slow, bundle.suite_id, bundle.budget, None)?;

    Ok(PendingSession {
        peer_id: 1,
        suite_id: bundle.suite_id,
        budget: bundle.budget,
        sid,
        session_salt_256: init_msg.session_salt_256,
        ek_pk_i,
        rk_f: *init_sched.rk_f0,
        cf_frontier,
        rk_s: *init_sched.rk_s0,
        cs_frontier,
        ck_s: keys0.ck_r2i,
        hk_s: keys0.hk_r2i,
        hpk_s: keys0.hpk_r2i,
        ns: 0,
        recv_state: RecvChainState::AwaitingConfirmation,
        prospective_ck_r: keys0.ck_i2r,
        prospective_hk_r: keys0.hk_i2r,
        prospective_hpk_r: keys0.hpk_i2r,
        braid_f,
        braid_s,
        sent_first_frame: false,
    })
}

/// Confirmed `DualBraid` v1.1 asynchronous dual-cadence ratchet session (`SPEC-Sec.7.1`, `7.4`).
///
/// Owns strictly bounded `D1..D4` and `prior_recv_chains`, derives `ZeroizeOnDrop`, and is the
/// exclusive owner of [`ConfirmedSession::export_encrypted_snapshot`] (`API-01`).
#[derive(ZeroizeOnDrop)]
pub struct ConfirmedSession {
    #[zeroize(skip)]
    peer_id: u8,
    #[zeroize(skip)]
    suite_id: ValidatedSuiteId,
    #[zeroize(skip)]
    budget: HeaderBudget,
    sid: [u8; 32],
    session_salt_256: [u8; 32],
    #[zeroize(skip)]
    e_f: u32,
    #[zeroize(skip)]
    e_s: u32,
    rk_f: [u8; 32],
    #[zeroize(skip)]
    cf_frontier: TreeFrontier,
    rk_s: [u8; 32],
    #[zeroize(skip)]
    cs_frontier: TreeFrontier,
    ck_s: NonZeroChainKey,
    hk_s: HeaderKey,
    hpk_s: HeaderKey,
    #[zeroize(skip)]
    ns: u32,
    #[zeroize(skip)]
    pn: u32,
    #[zeroize(skip)]
    recv_state: RecvChainState,
    hk_r: HeaderKey,
    hpk_r: HeaderKey,
    #[zeroize(skip)]
    braid_f: BraidState,
    #[zeroize(skip)]
    braid_s: BraidState,
    #[zeroize(skip)]
    prior_recv_chains: VecDeque<PriorRecvChain>,
    #[zeroize(skip)]
    skipped_keys: VecDeque<SkippedKeyEntry>,
    #[zeroize(skip)]
    next_skip_insert_seq: u64,
    #[zeroize(skip)]
    peer_msgs_received: u64,
    #[zeroize(skip)]
    adaptive_contention_tick: u64,
    #[zeroize(skip)]
    fast_epochs_since_backup_heal: u32,
    #[zeroize(skip)]
    starvation_threshold: u32,
    #[zeroize(skip)]
    sent_first_frame: bool,
}

impl fmt::Debug for ConfirmedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmedSession")
            .field("peer_id", &self.peer_id)
            .field("suite_id", &self.suite_id)
            .field("budget", &self.budget)
            .field("coordinates", &(self.e_f, self.e_s))
            .field("ns", &self.ns)
            .field(
                "fast_epochs_since_backup_heal",
                &self.fast_epochs_since_backup_heal,
            )
            .finish_non_exhaustive()
    }
}

/// Matched receiving-chain advancement result `(next_ck, new_nr, skipped_keys, message_key)`.
type ChainStepMatch = (
    NonZeroChainKey,
    u32,
    VecDeque<(u32, MessageKey)>,
    MessageKey,
);

/// Internal classification of which receiving chain authenticated an inbound wire frame.
enum MatchedRecvCandidate {
    /// Matched a single-use `D4` skipped message key at index `pos`.
    SkippedKey {
        pos: usize,
        hk_r: HeaderKey,
        mk: MessageKey,
    },
    /// Matched active `(self.e_f, self.e_s)` receiving chain.
    ActiveChain {
        next_ck: NonZeroChainKey,
        new_nr: u32,
        skipped: VecDeque<(u32, MessageKey)>,
        hk_r: HeaderKey,
        hpk_r: HeaderKey,
        mk: MessageKey,
    },
    /// Matched retained `prior_recv_chains[idx]` (possibly cross-coordinate at `delta == 0`).
    PriorChain {
        idx: usize,
        next_ck: NonZeroChainKey,
        new_nr: u32,
        skipped: VecDeque<(u32, MessageKey)>,
        hk_r: HeaderKey,
        hpk_r: HeaderKey,
        mk: MessageKey,
        commit_f_on_ack: bool,
        commit_s_on_ack: bool,
    },
    /// Matched `delta == 1` or `delta == 2` lookahead over staged `pending_commit_b`.
    Lookahead {
        commit_f: bool,
        commit_s: bool,
        next_ck: NonZeroChainKey,
        new_nr: u32,
        skipped: VecDeque<(u32, MessageKey)>,
        hk_r: HeaderKey,
        hpk_r: HeaderKey,
        mk: MessageKey,
    },
}

impl ConfirmedSession {
    /// Return the active committed epoch coordinate pair `(e_F, e_S)`.
    #[must_use]
    pub const fn coordinates(&self) -> (u32, u32) {
        (self.e_f, self.e_s)
    }

    /// Return the wire KEM epoch pair `(wire_epoch_F, wire_epoch_S)`.
    #[must_use]
    pub const fn wire_epochs(&self) -> (u32, u32) {
        (self.braid_f.wire_epoch_b, self.braid_s.wire_epoch_b)
    }

    /// Return the canonical 32-byte session identifier `sid`.
    #[must_use]
    pub const fn session_id(&self) -> &[u8; 32] {
        &self.sid
    }

    /// Return the immutable pinned cipher suite.
    #[must_use]
    pub const fn suite_id(&self) -> ValidatedSuiteId {
        self.suite_id
    }

    /// Return the immutable pinned header budget `B`.
    #[must_use]
    pub const fn budget(&self) -> HeaderBudget {
        self.budget
    }

    /// Inspect the receiving chain typestate (`RecvChainState::Active`).
    #[must_use]
    pub const fn recv_chain_state(&self) -> &RecvChainState {
        &self.recv_state
    }

    /// Return the monotonic count of completed `Braid-F` epochs since the last `Braid-S` heal (`SPEC-Sec.4.4`).
    #[must_use]
    pub const fn fast_epochs_since_backup_heal(&self) -> u32 {
        self.fast_epochs_since_backup_heal
    }

    /// Configure `MAX_FAST_EPOCHS_WITHOUT_BACKUP` down to the suite floor (`8` for `0x0101`, `16` for `0x0102`);
    /// disabling starvation telemetry is prohibited (`SPEC-Sec.4.4`).
    pub fn set_starvation_threshold(&mut self, threshold: u32) -> Result<(), DualBraidError> {
        let floor = self.suite_id.min_starvation_threshold();
        if threshold < floor || threshold == u32::MAX {
            return Err(DualBraidError::InvalidInput);
        }
        self.starvation_threshold = threshold;
        Ok(())
    }

    /// Return total accounted dynamic session RAM across `D2 + D3 + D4 + prior_recv_chains + tree frontiers`.
    #[must_use]
    pub fn ram_usage_bytes(&self) -> usize {
        let mut tree_nodes = self.cf_frontier.nodes().len() + self.cs_frontier.nodes().len();
        if let Some(pc_f) = self.braid_f.pending_commit.as_ref() {
            tree_nodes += pc_f.frontier.nodes().len();
        }
        if let Some(pc_s) = self.braid_s.pending_commit.as_ref() {
            tree_nodes += pc_s.frontier.nodes().len();
        }
        self.braid_f.current_ram_bytes()
            + self.braid_s.current_ram_bytes()
            + self.skipped_keys.len() * SKIPPED_KEY_ENTRY_BYTES
            + self.prior_recv_chains.len() * PRIOR_RECV_CHAIN_ENTRY_BYTES
            + tree_nodes * TREE_FRONTIER_NODE_BYTES
    }

    /// Return the hard total per-session RAM ceiling (`SPEC-Sec.4.3`).
    #[must_use]
    pub const fn ram_cap_bytes(&self) -> usize {
        self.suite_id.total_session_ram_cap_bytes(self.budget)
    }

    /// Return the number of currently buffered `D4` skipped message keys (`<= 256`).
    #[must_use]
    pub fn skipped_key_count(&self) -> usize {
        self.skipped_keys.len()
    }

    /// Return the number of currently retained `prior_recv_chains` entries (`<= 4`).
    #[must_use]
    pub fn prior_recv_chain_count(&self) -> usize {
        self.prior_recv_chains.len()
    }

    /// Return poison flush counts `(braid_f_flushes, braid_s_flushes)`.
    #[must_use]
    pub const fn poison_flushes(&self) -> (u64, u64) {
        (self.braid_f.poison_flushes, self.braid_s.poison_flushes)
    }

    /// Return resync counts `(braid_f_resyncs, braid_s_resyncs)`.
    #[must_use]
    pub const fn resync_counts(&self) -> (u64, u64) {
        (self.braid_f.resync_count, self.braid_s.resync_count)
    }

    /// Outbound direction byte: `0x00` for Initiator (`i2r`), `0x01` for Responder (`r2i`).
    const fn send_dir(&self) -> u8 {
        if self.peer_id == 0 { 0 } else { 1 }
    }

    /// Inbound direction byte: `0x01` for Initiator (`r2i`), `0x00` for Responder (`i2r`).
    const fn recv_dir(&self) -> u8 {
        if self.peer_id == 0 { 1 } else { 0 }
    }

    /// Current starvation telemetry event if threshold reached (`SPEC-Sec.4.4`).
    const fn starvation_warning(&self) -> Option<DualBraidError> {
        if self.fast_epochs_since_backup_heal >= self.starvation_threshold {
            Some(DualBraidError::BraidStarvationWarning)
        } else {
            None
        }
    }

    /// Encrypt and authenticate `plaintext` with one multiplexed PQ RS chunk (`SPEC-Sec.2.3`, `4.2`, `6.2`, `7.4`).
    pub fn send(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Option<DualBraidError>), DualBraidError> {
        if self.ns == u32::MAX {
            return Err(DualBraidError::QuotaExceeded);
        }

        // 1. Select active braid slot using pure integer fair 50/50 + 100% idle + 3k 1/8 backoff scheduler.
        let chosen = select_braid(
            self.braid_f.needs_slot(),
            self.braid_s.needs_slot(),
            self.braid_f.is_stalled(),
            self.braid_s.is_stalled(),
            &mut self.adaptive_contention_tick,
        );

        let w = self.budget.payload_bytes();
        let (chunk_hdr, chunk_payload) = match chosen {
            BraidId::BraidF => {
                let (ep, phase, idx, k_chunks, obj_bytes, resync_a, payload) =
                    self.braid_f.prepare_send_chunk(self.peer_msgs_received)?;
                (
                    AuthenticatedChunkHeader {
                        braid_id: BraidId::BraidF,
                        phase,
                        epoch_id: ep,
                        chunk_index: idx,
                        k_chunks,
                        object_bytes: obj_bytes,
                        ack_a: self.braid_f.my_ack,
                        ack_b: self.braid_s.my_ack,
                        resync_req_a: resync_a,
                        resync_req_b: false,
                    },
                    payload,
                )
            }
            BraidId::BraidS => {
                let (ep, phase, idx, k_chunks, obj_bytes, resync_b, payload) =
                    self.braid_s.prepare_send_chunk(self.peer_msgs_received)?;
                (
                    AuthenticatedChunkHeader {
                        braid_id: BraidId::BraidS,
                        phase,
                        epoch_id: ep,
                        chunk_index: idx,
                        k_chunks,
                        object_bytes: obj_bytes,
                        ack_a: self.braid_f.my_ack,
                        ack_b: self.braid_s.my_ack,
                        resync_req_a: false,
                        resync_req_b: resync_b,
                    },
                    payload,
                )
            }
            BraidId::AckOnly => (
                AuthenticatedChunkHeader {
                    braid_id: BraidId::AckOnly,
                    phase: ChunkPhase::None,
                    epoch_id: ACK_NONE_EPOCH_SENTINEL,
                    chunk_index: ACK_ONLY_CHUNK_INDEX,
                    k_chunks: 0,
                    object_bytes: 0,
                    ack_a: self.braid_f.my_ack,
                    ack_b: self.braid_s.my_ack,
                    resync_req_a: false,
                    resync_req_b: false,
                },
                vec![0u8; w],
            ),
        };

        // 2. Ratchet sending chain `CK_s` -> `(CK_s_next, MK)` (zeroizing old `CK_s` on overwrite).
        let msg_num = self.ns;
        let (ck_s_next, mk) = kdf_ck(
            self.suite_id,
            &self.sid,
            self.send_dir(),
            self.e_f,
            self.e_s,
            msg_num,
            &self.ck_s,
        )?;
        self.ck_s = ck_s_next;
        self.ns = msg_num
            .checked_add(1)
            .ok_or(DualBraidError::QuotaExceeded)?;

        // 3. Encrypt exact `B`-byte PQ header slot under `HK_s` with fresh 192-bit OS nonce (`API-06`).
        let mut header_nonce = [0u8; 24];
        let mut payload_nonce = [0u8; 24];
        fill_os_random(&mut header_nonce)?;
        fill_os_random(&mut payload_nonce)?;

        let mut pq_slot = Zeroizing::new(vec![0u8; self.budget.as_usize()]);
        pq_slot[..DUALBRAID_FRAMING_BYTES].copy_from_slice(&chunk_hdr.to_bytes());
        pq_slot[DUALBRAID_FRAMING_BYTES..].copy_from_slice(&chunk_payload);
        apply_header_slot_cipher(&self.hk_s, &header_nonce, &mut pq_slot);

        // Responder's very first frame at (0, 0), msg_num = 0 carries INIT_HANDSHAKE == 1 so
        // Initiator's PendingSession::confirm can confirm mutual handshake cleanly.
        let init_handshake =
            !self.sent_first_frame && self.e_f == 0 && self.e_s == 0 && msg_num == 0;
        self.sent_first_frame = true;

        let mut sid_hash = [0u8; 8];
        sid_hash.copy_from_slice(&self.sid[..8]);
        let dh_pk = self
            .braid_f
            .active_tx_dh_pk
            .ok_or(DualBraidError::InvalidInput)?;
        let outer = OuterHeader {
            suite_id: self.suite_id,
            init_handshake,
            session_id_hash: sid_hash,
            epoch_chain_id: self.e_f.saturating_add(self.e_s),
            msg_num,
            prev_chain_len: self.pn,
            dh_ephemeral_pk: dh_pk,
            header_nonce,
            payload_nonce,
        };

        let mut enc_meta = outer.encode_meta_plaintext();
        apply_outer_meta_cipher(&self.hpk_s, &header_nonce, &mut enc_meta);
        let outer_wire = outer.to_encrypted_wire_bytes(&enc_meta);
        let mut ad =
            Vec::with_capacity(OUTER_PREFIX_BYTES + self.budget.as_usize() + HEADER_MAC_BYTES);
        ad.extend_from_slice(&outer_wire);
        ad.extend_from_slice(&pq_slot);
        let hdr_mac = derive_header_mac(self.suite_id, &self.sid, &self.hpk_s, &ad);
        ad.extend_from_slice(&hdr_mac);

        let (ct_payload, ctx_tag) =
            seal_ctx(self.suite_id, &self.sid, mk, &payload_nonce, &ad, plaintext)?;

        let mut wire_frame = Vec::with_capacity(ad.len() + ct_payload.len() + CTX_TAG_BYTES);
        wire_frame.extend_from_slice(&ad);
        wire_frame.extend_from_slice(&ct_payload);
        wire_frame.extend_from_slice(&ctx_tag);

        Ok((wire_frame, self.starvation_warning()))
    }

    /// Authenticate-before-decrypt one inbound `DualBraid` v2.0 wire record.
    pub fn recv(
        &mut self,
        wire_frame: &[u8],
    ) -> Result<(Vec<u8>, Option<DualBraidError>), DualBraidError> {
        let min_len = self.budget.min_wire_frame_bytes();
        if wire_frame.len() < min_len {
            return Err(DualBraidError::InvalidInput);
        }

        let mut sid_hash = [0u8; 8];
        sid_hash.copy_from_slice(&self.sid[..8]);
        let (init_handshake, header_nonce, payload_nonce) = OuterHeader::parse_routing_prefix(
            &wire_frame[..OUTER_PREFIX_BYTES],
            self.suite_id,
            &sid_hash,
        )?;

        // Confirmed sessions strictly reject initial handshake confirmation records (`SPEC-Sec.7.1`).
        if init_handshake {
            return Err(DualBraidError::InvalidInput);
        }

        let b_len = self.budget.as_usize();
        let hdr_and_slot_len = OUTER_PREFIX_BYTES + b_len;
        let ad_len = hdr_and_slot_len + HEADER_MAC_BYTES;
        let header_and_slot = &wire_frame[..hdr_and_slot_len];
        let mut hdr_mac = [0u8; HEADER_MAC_BYTES];
        hdr_mac.copy_from_slice(&wire_frame[hdr_and_slot_len..ad_len]);
        let ad = &wire_frame[..ad_len];
        let encrypted_pq_slot = &wire_frame[OUTER_PREFIX_BYTES..hdr_and_slot_len];
        let ct_end = wire_frame.len() - CTX_TAG_BYTES;
        let ciphertext = &wire_frame[ad_len..ct_end];
        let mut ctx_tag = [0u8; CTX_TAG_BYTES];
        ctx_tag.copy_from_slice(&wire_frame[ct_end..]);

        let mut enc_meta = [0u8; OUTER_META_BYTES];
        enc_meta.copy_from_slice(&wire_frame[12..56]);

        // 1. Verify 128-bit anti-flood outer-header MAC across bounded HPK candidates BEFORE
        //    decrypting outer metadata or invoking any per-message KDF chain search.
        let (outer, candidate) = self.find_authenticating_candidate(
            sid_hash,
            &enc_meta,
            header_nonce,
            payload_nonce,
            header_and_slot,
            &hdr_mac,
            ad,
            ciphertext,
            &ctx_tag,
        )?;

        // 2. Decrypt and structurally validate Layer 2 PQ header BEFORE mutating any session state (`API-04`).
        let hk_r_ref = match &candidate {
            MatchedRecvCandidate::SkippedKey { hk_r, .. }
            | MatchedRecvCandidate::ActiveChain { hk_r, .. }
            | MatchedRecvCandidate::PriorChain { hk_r, .. }
            | MatchedRecvCandidate::Lookahead { hk_r, .. } => hk_r.duplicate_internal(),
        };

        let mut slot = Zeroizing::new(encrypted_pq_slot.to_vec());
        apply_header_slot_cipher(&hk_r_ref, &outer.header_nonce, &mut slot);
        let mut framing = [0u8; DUALBRAID_FRAMING_BYTES];
        framing.copy_from_slice(&slot[..DUALBRAID_FRAMING_BYTES]);
        let chunk_hdr = AuthenticatedChunkHeader::parse(&framing, self.suite_id, self.budget)?;
        let chunk_payload = &slot[DUALBRAID_FRAMING_BYTES..];
        if chunk_hdr.braid_id == BraidId::AckOnly && chunk_payload.iter().any(|&b| b != 0) {
            return Err(DualBraidError::InvalidInput);
        }
        // Pre-validate lookahead ACK confirmation, resync admissibility, and SPEC-Sec.4.3
        // Checks 2..5 strictly BEFORE mutating recv_state, skipped_keys, or braid state (`API-04`).
        if let MatchedRecvCandidate::Lookahead {
            commit_f, commit_s, ..
        } = &candidate
        {
            if *commit_f
                && chunk_hdr.ack_a < AckWatermark::new(self.braid_f.wire_epoch_b, AckStage::CtDone)
            {
                return Err(DualBraidError::AuthenticationFailed);
            }
            if *commit_s
                && chunk_hdr.ack_b < AckWatermark::new(self.braid_s.wire_epoch_b, AckStage::CtDone)
            {
                return Err(DualBraidError::AuthenticationFailed);
            }
        }
        self.prevalidate_verified_layer2(
            &candidate,
            &chunk_hdr,
            chunk_payload.len(),
            outer.dh_ephemeral_pk,
        )?;

        // 3. Decrypt user payload consuming single-use MessageKey by move (`API-01`, `API-04`).
        let plaintext = match candidate {
            MatchedRecvCandidate::SkippedKey { pos, mk, .. } => {
                let pt = open_ctx(
                    self.suite_id,
                    &self.sid,
                    mk,
                    &outer.payload_nonce,
                    ad,
                    ciphertext,
                    &ctx_tag,
                )?;
                // Single-use MKSKIPPED_del: remove and zeroize consumed key immediately.
                let _ = self.skipped_keys.remove(pos);
                pt
            }
            MatchedRecvCandidate::ActiveChain {
                next_ck,
                new_nr,
                skipped,
                hk_r,
                hpk_r,
                mk,
            } => {
                let pt = open_ctx(
                    self.suite_id,
                    &self.sid,
                    mk,
                    &outer.payload_nonce,
                    ad,
                    ciphertext,
                    &ctx_tag,
                )?;
                for (skipped_num, skipped_mk) in skipped {
                    self.insert_skipped_key(
                        self.e_f,
                        self.e_s,
                        skipped_num,
                        skipped_mk,
                        hk_r.duplicate_internal(),
                        hpk_r.duplicate_internal(),
                    );
                }
                self.recv_state = RecvChainState::Active {
                    ck: next_ck,
                    nr: new_nr,
                };
                pt
            }
            MatchedRecvCandidate::PriorChain {
                idx,
                next_ck,
                new_nr,
                skipped,
                hk_r,
                hpk_r,
                mk,
                commit_f_on_ack,
                commit_s_on_ack,
            } => {
                let pt = open_ctx(
                    self.suite_id,
                    &self.sid,
                    mk,
                    &outer.payload_nonce,
                    ad,
                    ciphertext,
                    &ctx_tag,
                )?;
                if let Some(entry) = self.prior_recv_chains.get_mut(idx) {
                    let pe_f = entry.e_f;
                    let pe_s = entry.e_s;
                    entry.ck_r = next_ck;
                    entry.nr_prev = new_nr;
                    for (skipped_num, skipped_mk) in skipped {
                        self.insert_skipped_key(
                            pe_f,
                            pe_s,
                            skipped_num,
                            skipped_mk,
                            hk_r.duplicate_internal(),
                            hpk_r.duplicate_internal(),
                        );
                    }
                }
                // Cross-coordinate convergence (`SPEC-Sec.4.1` item 2): commit pending sibling if ACKed.
                if commit_f_on_ack
                    && self.braid_f.pending_commit.is_some()
                    && chunk_hdr.ack_a
                        >= AckWatermark::new(self.braid_f.wire_epoch_b, AckStage::CtDone)
                {
                    self.commit_staged_pending_f()?;
                }
                if commit_s_on_ack
                    && self.braid_s.pending_commit.is_some()
                    && chunk_hdr.ack_b
                        >= AckWatermark::new(self.braid_s.wire_epoch_b, AckStage::CtDone)
                {
                    self.commit_staged_pending_s()?;
                }
                pt
            }
            MatchedRecvCandidate::Lookahead {
                commit_f,
                commit_s,
                next_ck,
                new_nr,
                skipped,
                hk_r,
                hpk_r,
                mk,
            } => {
                let pt = open_ctx(
                    self.suite_id,
                    &self.sid,
                    mk,
                    &outer.payload_nonce,
                    ad,
                    ciphertext,
                    &ctx_tag,
                )?;

                // Bound closing-chain skipped keys cleanly while retaining at most 256 newest entries.
                self.skip_closing_chain_bounded(outer.prev_chain_len)?;

                if commit_f {
                    self.commit_staged_pending_f()?;
                }
                if commit_s {
                    self.commit_staged_pending_s()?;
                }
                for (skipped_num, skipped_mk) in skipped {
                    self.insert_skipped_key(
                        self.e_f,
                        self.e_s,
                        skipped_num,
                        skipped_mk,
                        hk_r.duplicate_internal(),
                        hpk_r.duplicate_internal(),
                    );
                }
                self.recv_state = RecvChainState::Active {
                    ck: next_ck,
                    nr: new_nr,
                };
                pt
            }
        };

        // 4. Advance ACKs and ingest verified Layer 2 PQ RS chunk into owning braid.
        self.peer_msgs_received = self.peer_msgs_received.saturating_add(1);
        self.process_verified_layer2(&chunk_hdr, chunk_payload, outer.dh_ephemeral_pk)?;

        Ok((plaintext, self.starvation_warning()))
    }

    /// Step `ck_start` forward from `nr_start` to `target_msg_num` (bounded by `MAX_SKIP_GAP_PER_MSG = 1_024`
    /// reachable strictly after 128-bit Header MAC verification), retaining at most the newest
    /// `MAX_SKIPPED_KEYS = 256` skipped keys in transient RAM and testing detached 256-bit `CTX`.
    #[allow(clippy::too_many_arguments)]
    fn try_chain_candidate(
        &self,
        e_f: u32,
        e_s: u32,
        ck_start: &NonZeroChainKey,
        nr_start: u32,
        target_msg_num: u32,
        payload_nonce: &[u8; 24],
        ad: &[u8],
        ciphertext: &[u8],
        ctx_tag: &[u8; CTX_TAG_BYTES],
    ) -> Result<Option<ChainStepMatch>, DualBraidError> {
        if target_msg_num < nr_start {
            return Ok(None);
        }
        let gap = target_msg_num - nr_start;
        if gap > MAX_SKIP_GAP_PER_MSG {
            return Ok(None);
        }

        let mut ck_cur = ck_start.duplicate_internal();
        let cap = (gap as usize).min(MAX_SKIPPED_KEYS);
        let mut skipped = VecDeque::with_capacity(cap);
        let dir = self.recv_dir();

        for n in nr_start..target_msg_num {
            let (ck_next, mk_skip) = kdf_ck(self.suite_id, &self.sid, dir, e_f, e_s, n, &ck_cur)?;
            ck_cur = ck_next;
            if skipped.len() == MAX_SKIPPED_KEYS {
                let _ = skipped.pop_front(); // ZeroizeOnDrop wipes evicted oldest key immediately.
            }
            skipped.push_back((n, mk_skip));
        }

        let (ck_after, mk_target) = kdf_ck(
            self.suite_id,
            &self.sid,
            dir,
            e_f,
            e_s,
            target_msg_num,
            &ck_cur,
        )?;
        let ok = verify_ctx_detached(
            self.suite_id,
            &self.sid,
            mk_target.as_bytes(),
            payload_nonce,
            ad,
            ciphertext,
            ctx_tag,
        )?;
        if ok {
            Ok(Some((ck_after, target_msg_num + 1, skipped, mk_target)))
        } else {
            Ok(None)
        }
    }

    /// Check `D4` skipped keys for an already Header-MAC-verified `(e_f, e_s, msg_num)` tuple.
    #[allow(clippy::too_many_arguments)]
    fn try_skipped_key_for_epoch(
        &self,
        e_f: u32,
        e_s: u32,
        msg_num: u32,
        payload_nonce: &[u8; 24],
        ad: &[u8],
        ciphertext: &[u8],
        ctx_tag: &[u8; CTX_TAG_BYTES],
    ) -> Result<Option<MatchedRecvCandidate>, DualBraidError> {
        for (pos, entry) in self.skipped_keys.iter().enumerate() {
            if entry.e_f == e_f && entry.e_s == e_s && entry.msg_num == msg_num {
                let ok = verify_ctx_detached(
                    self.suite_id,
                    &self.sid,
                    entry.mk.as_bytes(),
                    payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )?;
                if ok {
                    return Ok(Some(MatchedRecvCandidate::SkippedKey {
                        pos,
                        hk_r: entry.hk_r.duplicate_internal(),
                        mk: MessageKey::from_bytes(*entry.mk.as_bytes()),
                    }));
                }
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn find_authenticating_candidate(
        &self,
        sid_hash: [u8; 8],
        enc_meta: &[u8; OUTER_META_BYTES],
        header_nonce: [u8; 24],
        payload_nonce: [u8; 24],
        header_and_slot: &[u8],
        hdr_mac: &[u8; HEADER_MAC_BYTES],
        ad: &[u8],
        ciphertext: &[u8],
        ctx_tag: &[u8; CTX_TAG_BYTES],
    ) -> Result<(OuterHeader, MatchedRecvCandidate), DualBraidError> {
        // (A) Active receiving epoch `(self.e_f, self.e_s)` checked first in O(1) via 128-bit Header MAC.
        if verify_header_mac(
            self.suite_id,
            &self.sid,
            &self.hpk_r,
            header_and_slot,
            hdr_mac,
        ) {
            let outer = decrypt_outer_header(
                self.suite_id,
                false,
                sid_hash,
                &self.hpk_r,
                enc_meta,
                header_nonce,
                payload_nonce,
            )?;
            if outer.epoch_chain_id != self.e_f.saturating_add(self.e_s) {
                return Err(DualBraidError::InvalidInput);
            }
            if let Some(m) = self.try_skipped_key_for_epoch(
                self.e_f,
                self.e_s,
                outer.msg_num,
                &payload_nonce,
                ad,
                ciphertext,
                ctx_tag,
            )? {
                return Ok((outer, m));
            }
            if let RecvChainState::Active { ck, nr } = &self.recv_state
                && let Some((next_ck, new_nr, skipped, mk)) = self.try_chain_candidate(
                    self.e_f,
                    self.e_s,
                    ck,
                    *nr,
                    outer.msg_num,
                    &payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )?
            {
                return Ok((
                    outer,
                    MatchedRecvCandidate::ActiveChain {
                        next_ck,
                        new_nr,
                        skipped,
                        hk_r: self.hk_r.duplicate_internal(),
                        hpk_r: self.hpk_r.duplicate_internal(),
                        mk,
                    },
                ));
            }
        }

        // (B) Retained `prior_recv_chains` (<= 4 entries, newest first, including cross-coordinate epochs).
        for (idx, entry) in self.prior_recv_chains.iter().enumerate().rev() {
            if verify_header_mac(
                self.suite_id,
                &self.sid,
                &entry.hpk_r,
                header_and_slot,
                hdr_mac,
            ) {
                let outer = decrypt_outer_header(
                    self.suite_id,
                    false,
                    sid_hash,
                    &entry.hpk_r,
                    enc_meta,
                    header_nonce,
                    payload_nonce,
                )?;
                if outer.epoch_chain_id != entry.epoch_chain_id {
                    return Err(DualBraidError::InvalidInput);
                }
                if let Some(m) = self.try_skipped_key_for_epoch(
                    entry.e_f,
                    entry.e_s,
                    outer.msg_num,
                    &payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )? {
                    return Ok((outer, m));
                }
                if let Some((next_ck, new_nr, skipped, mk)) = self.try_chain_candidate(
                    entry.e_f,
                    entry.e_s,
                    &entry.ck_r,
                    entry.nr_prev,
                    outer.msg_num,
                    &payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )? {
                    return Ok((
                        outer,
                        MatchedRecvCandidate::PriorChain {
                            idx,
                            next_ck,
                            new_nr,
                            skipped,
                            hk_r: entry.hk_r.duplicate_internal(),
                            hpk_r: entry.hpk_r.duplicate_internal(),
                            mk,
                            commit_f_on_ack: Some(entry.e_f) == self.e_f.checked_add(1)
                                && Some(entry.e_s) == self.e_s.checked_sub(1),
                            commit_s_on_ack: Some(entry.e_s) == self.e_s.checked_add(1)
                                && Some(entry.e_f) == self.e_f.checked_sub(1),
                        },
                    ));
                }
            }
        }

        // (C) Aged `D4` skipped keys belonging to epochs already evicted from `prior_recv_chains`.
        let mut tested_epochs: Vec<(u32, u32)> = Vec::new();
        for entry in &self.skipped_keys {
            let coord = (entry.e_f, entry.e_s);
            if coord == (self.e_f, self.e_s)
                || self
                    .prior_recv_chains
                    .iter()
                    .any(|p| p.e_f == entry.e_f && p.e_s == entry.e_s)
                || tested_epochs.contains(&coord)
            {
                continue;
            }
            tested_epochs.push(coord);
            if verify_header_mac(
                self.suite_id,
                &self.sid,
                &entry.hpk_r,
                header_and_slot,
                hdr_mac,
            ) {
                let outer = decrypt_outer_header(
                    self.suite_id,
                    false,
                    sid_hash,
                    &entry.hpk_r,
                    enc_meta,
                    header_nonce,
                    payload_nonce,
                )?;
                if outer.epoch_chain_id != entry.epoch_chain_id {
                    return Err(DualBraidError::InvalidInput);
                }
                if let Some(m) = self.try_skipped_key_for_epoch(
                    entry.e_f,
                    entry.e_s,
                    outer.msg_num,
                    &payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )? {
                    return Ok((outer, m));
                }
            }
        }

        // (D) Bounded lookahead over staged `pending_commit_F`, `pending_commit_S`, and `F + S`.
        if let Some(pc_f) = self.braid_f.pending_commit.as_ref() {
            let mf = derive_cf_use(
                self.suite_id,
                &self.sid,
                self.e_f + 1,
                self.e_s,
                pc_f.frontier.current_leaf()?,
            );
            let ms = derive_cs_use(
                self.suite_id,
                &self.sid,
                self.e_s,
                self.e_f + 1,
                self.cs_frontier.current_leaf()?,
            );
            let keys =
                derive_combine(self.suite_id, &self.sid, self.e_f + 1, self.e_s, &mf, &ms)?;
            let (ck_r, hk_r, hpk_r) = if self.peer_id == 0 {
                (keys.ck_r2i, keys.hk_r2i, keys.hpk_r2i)
            } else {
                (keys.ck_i2r, keys.hk_i2r, keys.hpk_i2r)
            };
            if verify_header_mac(self.suite_id, &self.sid, &hpk_r, header_and_slot, hdr_mac) {
                let outer = decrypt_outer_header(
                    self.suite_id,
                    false,
                    sid_hash,
                    &hpk_r,
                    enc_meta,
                    header_nonce,
                    payload_nonce,
                )?;
                if outer.epoch_chain_id != (self.e_f + 1).saturating_add(self.e_s) {
                    return Err(DualBraidError::InvalidInput);
                }
                if let Some((next_ck, new_nr, skipped, mk)) = self.try_chain_candidate(
                    self.e_f + 1,
                    self.e_s,
                    &ck_r,
                    0,
                    outer.msg_num,
                    &payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )? {
                    return Ok((
                        outer,
                        MatchedRecvCandidate::Lookahead {
                            commit_f: true,
                            commit_s: false,
                            next_ck,
                            new_nr,
                            skipped,
                            hk_r,
                            hpk_r,
                            mk,
                        },
                    ));
                }
            }
        }

        if let Some(pc_s) = self.braid_s.pending_commit.as_ref() {
            let mf = derive_cf_use(
                self.suite_id,
                &self.sid,
                self.e_f,
                self.e_s + 1,
                self.cf_frontier.current_leaf()?,
            );
            let ms = derive_cs_use(
                self.suite_id,
                &self.sid,
                self.e_s + 1,
                self.e_f,
                pc_s.frontier.current_leaf()?,
            );
            let keys =
                derive_combine(self.suite_id, &self.sid, self.e_f, self.e_s + 1, &mf, &ms)?;
            let (ck_r, hk_r, hpk_r) = if self.peer_id == 0 {
                (keys.ck_r2i, keys.hk_r2i, keys.hpk_r2i)
            } else {
                (keys.ck_i2r, keys.hk_i2r, keys.hpk_i2r)
            };
            if verify_header_mac(self.suite_id, &self.sid, &hpk_r, header_and_slot, hdr_mac) {
                let outer = decrypt_outer_header(
                    self.suite_id,
                    false,
                    sid_hash,
                    &hpk_r,
                    enc_meta,
                    header_nonce,
                    payload_nonce,
                )?;
                if outer.epoch_chain_id != self.e_f.saturating_add(self.e_s + 1) {
                    return Err(DualBraidError::InvalidInput);
                }
                if let Some((next_ck, new_nr, skipped, mk)) = self.try_chain_candidate(
                    self.e_f,
                    self.e_s + 1,
                    &ck_r,
                    0,
                    outer.msg_num,
                    &payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )? {
                    return Ok((
                        outer,
                        MatchedRecvCandidate::Lookahead {
                            commit_f: false,
                            commit_s: true,
                            next_ck,
                            new_nr,
                            skipped,
                            hk_r,
                            hpk_r,
                            mk,
                        },
                    ));
                }
            }
        }

        if let (Some(pc_f), Some(pc_s)) = (
            self.braid_f.pending_commit.as_ref(),
            self.braid_s.pending_commit.as_ref(),
        ) {
            let cand_cf = pc_f.frontier.peek_next_leaf(self.suite_id, &self.sid)?;
            let cand_cs = pc_s.frontier.peek_next_leaf(self.suite_id, &self.sid)?;
            let mf = derive_cf_use(self.suite_id, &self.sid, self.e_f + 1, self.e_s + 1, &cand_cf);
            let ms = derive_cs_use(self.suite_id, &self.sid, self.e_s + 1, self.e_f + 1, &cand_cs);
            let keys = derive_combine(
                self.suite_id,
                &self.sid,
                self.e_f + 1,
                self.e_s + 1,
                &mf,
                &ms,
            )?;
            let (ck_r, hk_r, hpk_r) = if self.peer_id == 0 {
                (keys.ck_r2i, keys.hk_r2i, keys.hpk_r2i)
            } else {
                (keys.ck_i2r, keys.hk_i2r, keys.hpk_i2r)
            };
            if verify_header_mac(self.suite_id, &self.sid, &hpk_r, header_and_slot, hdr_mac) {
                let outer = decrypt_outer_header(
                    self.suite_id,
                    false,
                    sid_hash,
                    &hpk_r,
                    enc_meta,
                    header_nonce,
                    payload_nonce,
                )?;
                if outer.epoch_chain_id != (self.e_f + 1).saturating_add(self.e_s + 1) {
                    return Err(DualBraidError::InvalidInput);
                }
                if let Some((next_ck, new_nr, skipped, mk)) = self.try_chain_candidate(
                    self.e_f + 1,
                    self.e_s + 1,
                    &ck_r,
                    0,
                    outer.msg_num,
                    &payload_nonce,
                    ad,
                    ciphertext,
                    ctx_tag,
                )? {
                    return Ok((
                        outer,
                        MatchedRecvCandidate::Lookahead {
                            commit_f: true,
                            commit_s: true,
                            next_ck,
                            new_nr,
                            skipped,
                            hk_r,
                            hpk_r,
                            mk,
                        },
                    ));
                }
            }
        }

        Err(DualBraidError::AuthenticationFailed)
    }

    fn insert_skipped_key(
        &mut self,
        e_f: u32,
        e_s: u32,
        msg_num: u32,
        mk: MessageKey,
        hk_r: HeaderKey,
        hpk_r: HeaderKey,
    ) {
        let epoch_chain_id = e_f.saturating_add(e_s);
        // Never insert a duplicate skipped key for the same (e_f, e_s, msg_num).
        if self
            .skipped_keys
            .iter()
            .any(|e| e.e_f == e_f && e.e_s == e_s && e.msg_num == msg_num)
        {
            return;
        }
        let seq = self.next_skip_insert_seq;
        self.next_skip_insert_seq = seq.wrapping_add(1);
        self.skipped_keys.push_back(SkippedKeyEntry {
            epoch_chain_id,
            e_f,
            e_s,
            msg_num,
            mk,
            hk_r,
            hpk_r,
            insert_seq: seq,
        });
        while self.skipped_keys.len() > MAX_SKIPPED_KEYS {
            let _ = self.skipped_keys.pop_front(); // ZeroizeOnDrop wipes evicted entry.
        }
    }

    /// Derive bounded skipped keys on the closing receiving chain (`<= MAX_SKIP_GAP_PER_MSG`),
    /// retaining strictly the newest `MAX_SKIPPED_KEYS = 256` entries in `D4`.
    fn skip_closing_chain_bounded(&mut self, prev_chain_len: u32) -> Result<(), DualBraidError> {
        let (mut ck_cur, nr_cur) = match &self.recv_state {
            RecvChainState::Active { ck, nr } => (ck.duplicate_internal(), *nr),
            RecvChainState::AwaitingConfirmation => return Ok(()),
        };
        let to_skip = prev_chain_len
            .saturating_sub(nr_cur)
            .min(MAX_SKIP_GAP_PER_MSG);
        if to_skip == 0 {
            return Ok(());
        }
        let dir = self.recv_dir();
        for offset in 0..to_skip {
            let n = nr_cur + offset;
            let (ck_next, mk_skip) = kdf_ck(
                self.suite_id,
                &self.sid,
                dir,
                self.e_f,
                self.e_s,
                n,
                &ck_cur,
            )?;
            ck_cur = ck_next;
            self.insert_skipped_key(
                self.e_f,
                self.e_s,
                n,
                mk_skip,
                self.hk_r.duplicate_internal(),
                self.hpk_r.duplicate_internal(),
            );
        }
        self.recv_state = RecvChainState::Active {
            ck: ck_cur,
            nr: nr_cur + to_skip,
        };
        Ok(())
    }

    fn record_prior_recv_chain(
        &mut self,
        e_f: u32,
        e_s: u32,
        nr_prev: u32,
        ck_r: NonZeroChainKey,
        hk_r: HeaderKey,
        hpk_r: HeaderKey,
    ) {
        let epoch_chain_id = e_f.saturating_add(e_s);
        // Replace existing entry for identical coordinate or append.
        if let Some(pos) = self
            .prior_recv_chains
            .iter()
            .position(|e| e.e_f == e_f && e.e_s == e_s)
        {
            let _ = self.prior_recv_chains.remove(pos);
        }
        self.prior_recv_chains.push_back(PriorRecvChain {
            e_f,
            e_s,
            epoch_chain_id,
            nr_prev,
            ck_r,
            hk_r,
            hpk_r,
        });
        while self.prior_recv_chains.len() > MAX_RETAINED_RECV_CHAINS {
            let _ = self.prior_recv_chains.pop_front(); // ZeroizeOnDrop wipes evicted entry.
        }
    }

    /// Evict `prior_recv_chains` entries that have fallen strictly outside slack `-2` (`SPEC-Sec.4.1`).
    fn evict_out_of_slack_prior_chains(&mut self) {
        let cur = i64::from(self.e_f.saturating_add(self.e_s));
        self.prior_recv_chains
            .retain(|e| (i64::from(e.epoch_chain_id) - cur) >= -2);
    }

    /// Apply a `Braid-F` commit (`e_F -> e_F + 1`) with cross-coordinate pre-derivation (`SPEC-Sec.4.1`, `5.2`).
    fn apply_commit_f(
        &mut self,
        rk_f_next: [u8; 32],
        mut cf_frontier_at_es: TreeFrontier,
    ) -> Result<(), DualBraidError> {
        if self.e_f >= MAX_COMMITTED_EPOCHS_PER_BRAID {
            return Err(DualBraidError::QuotaExceeded);
        }
        // 1. Archive closing active receiving chain `(e_F, e_S)`.
        if let RecvChainState::Active { ck, nr } = &self.recv_state {
            self.record_prior_recv_chain(
                self.e_f,
                self.e_s,
                *nr,
                ck.duplicate_internal(),
                self.hk_r.duplicate_internal(),
                self.hpk_r.duplicate_internal(),
            );
        }
        // 2. If sibling `pending_commit_S` is staged, pre-derive cross-coordinate `(e_F, e_S + 1)`
        //    and advance `pending_commit_S.frontier` from `CS[e_S + 1, e_F]` to `CS[e_S + 1, e_F + 1]`.
        if let Some(pc_s) = self.braid_s.pending_commit.as_mut() {
            let mf_cross = derive_cf_use(
                self.suite_id,
                &self.sid,
                self.e_f,
                self.e_s + 1,
                self.cf_frontier.current_leaf()?,
            );
            let ms_cross = derive_cs_use(
                self.suite_id,
                &self.sid,
                self.e_s + 1,
                self.e_f,
                pc_s.frontier.current_leaf()?,
            );
            let cross_keys = derive_combine(
                self.suite_id,
                &self.sid,
                self.e_f,
                self.e_s + 1,
                &mf_cross,
                &ms_cross,
            )?;
            pc_s.frontier.advance(self.suite_id, &self.sid)?;

            let (cross_ck_r, cross_hk_r, cross_hpk_r) = if self.peer_id == 0 {
                (cross_keys.ck_r2i, cross_keys.hk_r2i, cross_keys.hpk_r2i)
            } else {
                (cross_keys.ck_i2r, cross_keys.hk_i2r, cross_keys.hpk_i2r)
            };
            self.record_prior_recv_chain(
                self.e_f,
                self.e_s + 1,
                0,
                cross_ck_r,
                cross_hk_r,
                cross_hpk_r,
            );
        }

        // 3. Derive `(e_F + 1, e_S)` directional keys, step live frontiers, zeroize old root/subkeys.
        let new_e_f = self.e_f + 1;
        let mf = derive_cf_use(
            self.suite_id,
            &self.sid,
            new_e_f,
            self.e_s,
            cf_frontier_at_es.current_leaf()?,
        );
        cf_frontier_at_es.advance(self.suite_id, &self.sid)?;
        let ms = derive_cs_use(
            self.suite_id,
            &self.sid,
            self.e_s,
            new_e_f,
            self.cs_frontier.current_leaf()?,
        );
        self.cs_frontier.advance(self.suite_id, &self.sid)?;
        let keys = derive_combine(self.suite_id, &self.sid, new_e_f, self.e_s, &mf, &ms)?;

        self.rk_f.zeroize();
        self.e_f = new_e_f;
        self.rk_f = rk_f_next;
        self.cf_frontier = cf_frontier_at_es;

        self.pn = self.ns;
        self.ns = 0;
        if self.peer_id == 0 {
            self.ck_s = keys.ck_i2r;
            self.hk_s = keys.hk_i2r;
            self.hpk_s = keys.hpk_i2r;
            self.recv_state = RecvChainState::Active {
                ck: keys.ck_r2i,
                nr: 0,
            };
            self.hk_r = keys.hk_r2i;
            self.hpk_r = keys.hpk_r2i;
        } else {
            self.ck_s = keys.ck_r2i;
            self.hk_s = keys.hk_r2i;
            self.hpk_s = keys.hpk_r2i;
            self.recv_state = RecvChainState::Active {
                ck: keys.ck_i2r,
                nr: 0,
            };
            self.hk_r = keys.hk_i2r;
            self.hpk_r = keys.hpk_i2r;
        }

        self.fast_epochs_since_backup_heal = self.fast_epochs_since_backup_heal.saturating_add(1);
        self.evict_out_of_slack_prior_chains();
        Ok(())
    }

    /// Apply a `Braid-S` commit (`e_S -> e_S + 1`) with cross-coordinate pre-derivation (`SPEC-Sec.4.1`, `5.2`).
    fn apply_commit_s(
        &mut self,
        rk_s_next: [u8; 32],
        mut cs_frontier_at_ef: TreeFrontier,
    ) -> Result<(), DualBraidError> {
        if self.e_s >= MAX_COMMITTED_EPOCHS_PER_BRAID {
            return Err(DualBraidError::QuotaExceeded);
        }
        if let RecvChainState::Active { ck, nr } = &self.recv_state {
            self.record_prior_recv_chain(
                self.e_f,
                self.e_s,
                *nr,
                ck.duplicate_internal(),
                self.hk_r.duplicate_internal(),
                self.hpk_r.duplicate_internal(),
            );
        }
        if let Some(pc_f) = self.braid_f.pending_commit.as_mut() {
            let mf_cross = derive_cf_use(
                self.suite_id,
                &self.sid,
                self.e_f + 1,
                self.e_s,
                pc_f.frontier.current_leaf()?,
            );
            let ms_cross = derive_cs_use(
                self.suite_id,
                &self.sid,
                self.e_s,
                self.e_f + 1,
                self.cs_frontier.current_leaf()?,
            );
            let cross_keys = derive_combine(
                self.suite_id,
                &self.sid,
                self.e_f + 1,
                self.e_s,
                &mf_cross,
                &ms_cross,
            )?;
            pc_f.frontier.advance(self.suite_id, &self.sid)?;

            let (cross_ck_r, cross_hk_r, cross_hpk_r) = if self.peer_id == 0 {
                (cross_keys.ck_r2i, cross_keys.hk_r2i, cross_keys.hpk_r2i)
            } else {
                (cross_keys.ck_i2r, cross_keys.hk_i2r, cross_keys.hpk_i2r)
            };
            self.record_prior_recv_chain(
                self.e_f + 1,
                self.e_s,
                0,
                cross_ck_r,
                cross_hk_r,
                cross_hpk_r,
            );
        }

        let new_e_s = self.e_s + 1;
        let mf = derive_cf_use(
            self.suite_id,
            &self.sid,
            self.e_f,
            new_e_s,
            self.cf_frontier.current_leaf()?,
        );
        self.cf_frontier.advance(self.suite_id, &self.sid)?;
        let ms = derive_cs_use(
            self.suite_id,
            &self.sid,
            new_e_s,
            self.e_f,
            cs_frontier_at_ef.current_leaf()?,
        );
        cs_frontier_at_ef.advance(self.suite_id, &self.sid)?;
        let keys = derive_combine(self.suite_id, &self.sid, self.e_f, new_e_s, &mf, &ms)?;

        self.rk_s.zeroize();
        self.e_s = new_e_s;
        self.rk_s = rk_s_next;
        self.cs_frontier = cs_frontier_at_ef;

        self.pn = self.ns;
        self.ns = 0;
        if self.peer_id == 0 {
            self.ck_s = keys.ck_i2r;
            self.hk_s = keys.hk_i2r;
            self.hpk_s = keys.hpk_i2r;
            self.recv_state = RecvChainState::Active {
                ck: keys.ck_r2i,
                nr: 0,
            };
            self.hk_r = keys.hk_r2i;
            self.hpk_r = keys.hpk_r2i;
        } else {
            self.ck_s = keys.ck_r2i;
            self.hk_s = keys.hk_r2i;
            self.hpk_s = keys.hpk_r2i;
            self.recv_state = RecvChainState::Active {
                ck: keys.ck_i2r,
                nr: 0,
            };
            self.hk_r = keys.hk_i2r;
            self.hpk_r = keys.hpk_i2r;
        }

        // Reset starvation counter immediately upon completed Braid-S epoch (`SPEC-Sec.4.4`).
        self.fast_epochs_since_backup_heal = 0;
        self.evict_out_of_slack_prior_chains();
        Ok(())
    }

    fn commit_staged_pending_f(&mut self) -> Result<(), DualBraidError> {
        let mut pc = self
            .braid_f
            .pending_commit
            .take()
            .ok_or(DualBraidError::InvalidInput)?;
        let rk = pc.rk_next;
        let frontier = core::mem::replace(&mut pc.frontier, TreeFrontier::empty_placeholder());
        drop(pc);
        self.apply_commit_f(rk, frontier)?;
        self.braid_f.finish_responder_commit_and_rotate()
    }

    fn commit_staged_pending_s(&mut self) -> Result<(), DualBraidError> {
        let mut pc = self
            .braid_s
            .pending_commit
            .take()
            .ok_or(DualBraidError::InvalidInput)?;
        let rk = pc.rk_next;
        let frontier = core::mem::replace(&mut pc.frontier, TreeFrontier::empty_placeholder());
        drop(pc);
        self.apply_commit_s(rk, frontier)?;
        self.braid_s.finish_responder_commit_and_rotate()
    }

    fn prevalidate_verified_layer2(
        &self,
        candidate: &MatchedRecvCandidate,
        hdr: &AuthenticatedChunkHeader,
        chunk_payload_len: usize,
        frame_dh_pk: ValidatedX25519PublicKey,
    ) -> Result<(), DualBraidError> {
        let eff_peer_ack_f = hdr.ack_a.max(self.braid_f.peer_ack);
        let eff_peer_ack_s = hdr.ack_b.max(self.braid_s.peer_ack);

        let will_commit_f = match candidate {
            MatchedRecvCandidate::Lookahead { commit_f: true, .. } => {
                self.braid_f.pending_commit.is_some()
            }
            MatchedRecvCandidate::PriorChain {
                commit_f_on_ack: true,
                ..
            } => {
                self.braid_f.pending_commit.is_some()
                    && hdr.ack_a >= AckWatermark::new(self.braid_f.wire_epoch_b, AckStage::CtDone)
            }
            _ => {
                self.braid_f.phase == BraidPhase::SendCt
                    && self.braid_f.pending_commit.is_some()
                    && eff_peer_ack_f
                        >= AckWatermark::new(self.braid_f.wire_epoch_b, AckStage::CtDone)
            }
        };
        let will_commit_s = match candidate {
            MatchedRecvCandidate::Lookahead { commit_s: true, .. } => {
                self.braid_s.pending_commit.is_some()
            }
            MatchedRecvCandidate::PriorChain {
                commit_s_on_ack: true,
                ..
            } => {
                self.braid_s.pending_commit.is_some()
                    && hdr.ack_b >= AckWatermark::new(self.braid_s.wire_epoch_b, AckStage::CtDone)
            }
            _ => {
                self.braid_s.phase == BraidPhase::SendCt
                    && self.braid_s.pending_commit.is_some()
                    && eff_peer_ack_s
                        >= AckWatermark::new(self.braid_s.wire_epoch_b, AckStage::CtDone)
            }
        };

        if will_commit_f && self.e_f >= MAX_COMMITTED_EPOCHS_PER_BRAID {
            return Err(DualBraidError::QuotaExceeded);
        }
        if will_commit_s && self.e_s >= MAX_COMMITTED_EPOCHS_PER_BRAID {
            return Err(DualBraidError::QuotaExceeded);
        }

        let will_drop_send_buf_f = !will_commit_f
            && self.braid_f.phase == BraidPhase::SendPk
            && eff_peer_ack_f >= AckWatermark::new(self.braid_f.wire_epoch_b, AckStage::PkDone);
        let will_drop_send_buf_s = !will_commit_s
            && self.braid_s.phase == BraidPhase::SendPk
            && eff_peer_ack_s >= AckWatermark::new(self.braid_s.wire_epoch_b, AckStage::PkDone);

        match hdr.braid_id {
            BraidId::AckOnly => Ok(()),
            BraidId::BraidF => self.braid_f.prevalidate_ingest_chunk(
                hdr,
                chunk_payload_len,
                frame_dh_pk,
                will_commit_f,
                will_drop_send_buf_f,
            ),
            BraidId::BraidS => self.braid_s.prevalidate_ingest_chunk(
                hdr,
                chunk_payload_len,
                frame_dh_pk,
                will_commit_s,
                will_drop_send_buf_s,
            ),
        }
    }

    fn process_verified_layer2(
        &mut self,
        hdr: &AuthenticatedChunkHeader,
        chunk_payload: &[u8],
        frame_dh_pk: ValidatedX25519PublicKey,
    ) -> Result<(), DualBraidError> {
        let was_recv_ct_f = self.braid_f.phase == BraidPhase::RecvCt;
        let was_recv_ct_s = self.braid_s.phase == BraidPhase::RecvCt;

        // 1. Deliver ACKs to both isolated braids (commits Responder SEND_CT if not already committed).
        let commit_f_from_ack = self.braid_f.on_peer_ack(self.peer_msgs_received, hdr.ack_a);
        if commit_f_from_ack && self.braid_f.pending_commit.is_some() {
            self.commit_staged_pending_f()?;
        }
        let commit_s_from_ack = self.braid_s.on_peer_ack(self.peer_msgs_received, hdr.ack_b);
        if commit_s_from_ack && self.braid_s.pending_commit.is_some() {
            self.commit_staged_pending_s()?;
        }

        // 2. Route verified chunk strictly to its owning braid (`TM-015` isolation) BEFORE checking
        //    Generator `RECV_CT` `4 * k_ct` exhaustion so a final `k_ct`-th chunk completes cleanly.
        match hdr.braid_id {
            BraidId::AckOnly => {}
            BraidId::BraidF => {
                let outcome = self.braid_f.ingest_chunk(
                    hdr,
                    chunk_payload,
                    frame_dh_pk,
                    &self.sid,
                    &self.session_salt_256,
                    &self.rk_f,
                    self.e_s,
                )?;
                if let ChunkIngestOutcome::GeneratorReadyToCommit { rk_next, frontier } = outcome {
                    self.apply_commit_f(*rk_next, frontier)?;
                }
            }
            BraidId::BraidS => {
                let outcome = self.braid_s.ingest_chunk(
                    hdr,
                    chunk_payload,
                    frame_dh_pk,
                    &self.sid,
                    &self.session_salt_256,
                    &self.rk_s,
                    self.e_f,
                )?;
                if let ChunkIngestOutcome::GeneratorReadyToCommit { rk_next, frontier } = outcome {
                    self.apply_commit_s(*rk_next, frontier)?;
                }
            }
        }

        // 3. Check Generator `RECV_CT` `4 * k_ct` resync exhaustion strictly after `ingest_chunk`.
        if was_recv_ct_f {
            self.braid_f.check_recv_ct_stall_resync();
        }
        if was_recv_ct_s {
            self.braid_s.check_recv_ct_stall_resync();
        }
        Ok(())
    }

    /// Export this confirmed session as an `Argon2id` (`RFC 9106`) + 256-bit `CMT-4` `CTX`
    /// encrypted snapshot (`SPEC-Sec.7.4`, `API-01`, `TM-012`, `TM-018`).
    ///
    /// Stores strictly seed-only KEM keys (`64 B` `MlKem1024Seed`, `32 B` `BackupKemSeed`) and
    /// zeroizes intermediate serialized bytes immediately after sealing.
    pub fn export_encrypted_snapshot(&self, passphrase: &[u8]) -> Result<Vec<u8>, DualBraidError> {
        let state_bytes = Zeroizing::new(self.serialize_internal()?);
        seal_snapshot(
            self.suite_id,
            self.budget,
            &self.sid,
            passphrase,
            &state_bytes,
        )
    }

    /// Authenticate, decrypt, and restore a [`ConfirmedSession`] from an `Argon2id` + `CTX`
    /// snapshot produced by [`ConfirmedSession::export_encrypted_snapshot`].
    pub fn import_encrypted_snapshot(
        blob: &[u8],
        passphrase: &[u8],
    ) -> Result<Self, DualBraidError> {
        let (suite_id, budget, sid, state_bytes) = open_snapshot(blob, passphrase)?;
        Self::deserialize_internal(&state_bytes, suite_id, budget, sid)
    }

    fn serialize_internal(&self) -> Result<Vec<u8>, DualBraidError> {
        let mut out = Vec::with_capacity(4096);
        out.push(self.peer_id);
        out.extend_from_slice(&self.suite_id.as_u16().to_be_bytes());
        out.extend_from_slice(&self.budget.as_u16().to_be_bytes());
        out.extend_from_slice(&self.sid);
        out.extend_from_slice(&self.session_salt_256);
        out.extend_from_slice(&self.e_f.to_be_bytes());
        out.extend_from_slice(&self.e_s.to_be_bytes());
        out.extend_from_slice(&self.rk_f);
        serialize_frontier(&self.cf_frontier, &mut out);
        out.extend_from_slice(&self.rk_s);
        serialize_frontier(&self.cs_frontier, &mut out);
        out.extend_from_slice(self.ck_s.as_bytes());
        out.extend_from_slice(self.hk_s.as_bytes());
        out.extend_from_slice(self.hpk_s.as_bytes());
        out.extend_from_slice(&self.ns.to_be_bytes());
        out.extend_from_slice(&self.pn.to_be_bytes());

        let (recv_ck, recv_nr) = match &self.recv_state {
            RecvChainState::Active { ck, nr } => (ck.as_bytes(), *nr),
            RecvChainState::AwaitingConfirmation => return Err(DualBraidError::InvalidInput),
        };
        out.extend_from_slice(recv_ck);
        out.extend_from_slice(&recv_nr.to_be_bytes());
        out.extend_from_slice(self.hk_r.as_bytes());
        out.extend_from_slice(self.hpk_r.as_bytes());

        out.extend_from_slice(&self.peer_msgs_received.to_be_bytes());
        out.extend_from_slice(&self.adaptive_contention_tick.to_be_bytes());
        out.extend_from_slice(&self.fast_epochs_since_backup_heal.to_be_bytes());
        out.extend_from_slice(&self.starvation_threshold.to_be_bytes());
        out.extend_from_slice(&self.next_skip_insert_seq.to_be_bytes());
        out.push(u8::from(self.sent_first_frame));

        serialize_braid(&self.braid_f, &mut out)?;
        serialize_braid(&self.braid_s, &mut out)?;

        out.push(self.prior_recv_chains.len() as u8);
        for p in &self.prior_recv_chains {
            out.extend_from_slice(&p.e_f.to_be_bytes());
            out.extend_from_slice(&p.e_s.to_be_bytes());
            out.extend_from_slice(&p.nr_prev.to_be_bytes());
            out.extend_from_slice(p.ck_r.as_bytes());
            out.extend_from_slice(p.hk_r.as_bytes());
            out.extend_from_slice(p.hpk_r.as_bytes());
        }

        out.extend_from_slice(&(self.skipped_keys.len() as u16).to_be_bytes());
        for s in &self.skipped_keys {
            out.extend_from_slice(&s.e_f.to_be_bytes());
            out.extend_from_slice(&s.e_s.to_be_bytes());
            out.extend_from_slice(&s.msg_num.to_be_bytes());
            out.extend_from_slice(s.mk.as_bytes());
            out.extend_from_slice(s.hk_r.as_bytes());
            out.extend_from_slice(s.hpk_r.as_bytes());
            out.extend_from_slice(&s.insert_seq.to_be_bytes());
        }

        Ok(out)
    }

    fn deserialize_internal(
        bytes: &[u8],
        expected_suite: ValidatedSuiteId,
        expected_budget: HeaderBudget,
        expected_sid: [u8; 32],
    ) -> Result<Self, DualBraidError> {
        let mut cur = ByteCursor::new(bytes);
        let peer_id = cur.read_u8()?;
        if peer_id > 1 {
            return Err(DualBraidError::InvalidInput);
        }
        let suite_id = ValidatedSuiteId::try_from(cur.read_u16()?)?;
        let budget = HeaderBudget::try_from(cur.read_u16()?)?;
        if suite_id != expected_suite || budget != expected_budget {
            return Err(DualBraidError::InvalidInput);
        }
        let sid = cur.read_arr32()?;
        if sid != expected_sid {
            return Err(DualBraidError::InvalidInput);
        }
        let session_salt_256 = cur.read_arr32()?;
        let e_f = cur.read_u32()?;
        let e_s = cur.read_u32()?;
        if e_f > MAX_COMMITTED_EPOCHS_PER_BRAID || e_s > MAX_COMMITTED_EPOCHS_PER_BRAID {
            return Err(DualBraidError::InvalidInput);
        }
        let rk_f = cur.read_arr32()?;
        let cf_frontier = deserialize_frontier(&mut cur)?;
        let rk_s = cur.read_arr32()?;
        let cs_frontier = deserialize_frontier(&mut cur)?;
        let ck_s = NonZeroChainKey::try_from(cur.read_arr32()?)?;
        let hk_s = HeaderKey::from_bytes(cur.read_arr32()?);
        let hpk_s = HeaderKey::from_bytes(cur.read_arr32()?);
        let ns = cur.read_u32()?;
        let pn = cur.read_u32()?;

        let recv_ck = NonZeroChainKey::try_from(cur.read_arr32()?)?;
        let recv_nr = cur.read_u32()?;
        let hk_r = HeaderKey::from_bytes(cur.read_arr32()?);
        let hpk_r = HeaderKey::from_bytes(cur.read_arr32()?);

        let peer_msgs_received = cur.read_u64()?;
        let adaptive_contention_tick = cur.read_u64()?;
        let fast_epochs_since_backup_heal = cur.read_u32()?;
        let starvation_threshold = cur.read_u32()?;
        if starvation_threshold < suite_id.min_starvation_threshold()
            || starvation_threshold == u32::MAX
        {
            return Err(DualBraidError::InvalidInput);
        }
        let next_skip_insert_seq = cur.read_u64()?;
        let sent_first_frame = cur.read_u8()? != 0;

        let braid_f = deserialize_braid(&mut cur, peer_id, BraidKind::Fast, suite_id, budget)?;
        let braid_s = deserialize_braid(&mut cur, peer_id, BraidKind::Slow, suite_id, budget)?;

        let prior_count = usize::from(cur.read_u8()?);
        if prior_count > MAX_RETAINED_RECV_CHAINS {
            return Err(DualBraidError::InvalidInput);
        }
        let mut prior_recv_chains = VecDeque::with_capacity(MAX_RETAINED_RECV_CHAINS);
        for _ in 0..prior_count {
            let pe_f = cur.read_u32()?;
            let pe_s = cur.read_u32()?;
            let nr_prev = cur.read_u32()?;
            let ck_r = NonZeroChainKey::try_from(cur.read_arr32()?)?;
            let p_hk_r = HeaderKey::from_bytes(cur.read_arr32()?);
            let p_hpk_r = HeaderKey::from_bytes(cur.read_arr32()?);
            prior_recv_chains.push_back(PriorRecvChain {
                e_f: pe_f,
                e_s: pe_s,
                epoch_chain_id: pe_f.saturating_add(pe_s),
                nr_prev,
                ck_r,
                hk_r: p_hk_r,
                hpk_r: p_hpk_r,
            });
        }

        let skip_count = usize::from(cur.read_u16()?);
        if skip_count > MAX_SKIPPED_KEYS {
            return Err(DualBraidError::InvalidInput);
        }
        let mut skipped_keys = VecDeque::with_capacity(MAX_SKIPPED_KEYS);
        for _ in 0..skip_count {
            let se_f = cur.read_u32()?;
            let se_s = cur.read_u32()?;
            let msg_num = cur.read_u32()?;
            let mk = MessageKey::from_bytes(cur.read_arr32()?);
            let s_hk_r = HeaderKey::from_bytes(cur.read_arr32()?);
            let s_hpk_r = HeaderKey::from_bytes(cur.read_arr32()?);
            let insert_seq = cur.read_u64()?;
            skipped_keys.push_back(SkippedKeyEntry {
                epoch_chain_id: se_f.saturating_add(se_s),
                e_f: se_f,
                e_s: se_s,
                msg_num,
                mk,
                hk_r: s_hk_r,
                hpk_r: s_hpk_r,
                insert_seq,
            });
        }

        if cur.remaining() != 0 {
            return Err(DualBraidError::InvalidInput);
        }

        Ok(Self {
            peer_id,
            suite_id,
            budget,
            sid,
            session_salt_256,
            e_f,
            e_s,
            rk_f,
            cf_frontier,
            rk_s,
            cs_frontier,
            ck_s,
            hk_s,
            hpk_s,
            ns,
            pn,
            recv_state: RecvChainState::Active {
                ck: recv_ck,
                nr: recv_nr,
            },
            hk_r,
            hpk_r,
            braid_f,
            braid_s,
            prior_recv_chains,
            skipped_keys,
            next_skip_insert_seq,
            peer_msgs_received,
            adaptive_contention_tick,
            fast_epochs_since_backup_heal,
            starvation_threshold,
            sent_first_frame,
        })
    }
}

/// Checked cursor helper with zero `unwrap`/`expect` (`API-07`).
struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DualBraidError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DualBraidError::InvalidInput)?;
        if end > self.data.len() {
            return Err(DualBraidError::InvalidInput);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, DualBraidError> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, DualBraidError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, DualBraidError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, DualBraidError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_arr32(&mut self) -> Result<[u8; 32], DualBraidError> {
        let s = self.read_slice(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(s);
        Ok(arr)
    }

    fn read_arr64(&mut self) -> Result<[u8; 64], DualBraidError> {
        let s = self.read_slice(64)?;
        let mut arr = [0u8; 64];
        arr.copy_from_slice(s);
        Ok(arr)
    }
}

fn serialize_frontier(f: &TreeFrontier, out: &mut Vec<u8>) {
    let (braid_tag, own_e) = f.metadata();
    out.push(braid_tag);
    out.extend_from_slice(&own_e.to_be_bytes());
    out.extend_from_slice(&f.next_index().to_be_bytes());
    let nodes = f.nodes();
    out.push(nodes.len() as u8);
    for node in nodes {
        out.push(node.height);
        out.extend_from_slice(&node.node_idx.to_be_bytes());
        out.extend_from_slice(&node.key);
    }
}

fn deserialize_frontier(cur: &mut ByteCursor<'_>) -> Result<TreeFrontier, DualBraidError> {
    let braid_tag = cur.read_u8()?;
    let own_e = cur.read_u32()?;
    let next_index = cur.read_u32()?;
    let count = usize::from(cur.read_u8()?);
    if count == 0 || count > usize::from(crate::kdf::TREE_KDF_DEPTH) + 1 {
        return Err(DualBraidError::InvalidInput);
    }
    let mut stack = Vec::with_capacity(count);
    for _ in 0..count {
        let height = cur.read_u8()?;
        let node_idx = cur.read_u32()?;
        let key = cur.read_arr32()?;
        stack.push(TreeNode {
            height,
            node_idx,
            key,
        });
    }
    TreeFrontier::from_parts(braid_tag, own_e, next_index, stack)
}

fn serialize_braid(b: &BraidState, out: &mut Vec<u8>) -> Result<(), DualBraidError> {
    out.extend_from_slice(&b.e_b.to_be_bytes());
    out.extend_from_slice(&b.wire_epoch_b.to_be_bytes());
    out.push(b.phase as u8);

    match &b.active_sk_seed_f {
        Some(seed) => {
            out.push(1);
            out.extend_from_slice(seed.as_bytes());
        }
        None => out.push(0),
    }
    match &b.active_sk_seed_s {
        Some(seed) => {
            out.push(1);
            out.extend_from_slice(seed.as_bytes());
        }
        None => out.push(0),
    }
    match &b.sk_x25519_gen {
        Some(sk) => {
            out.push(1);
            out.extend_from_slice(sk.as_bytes());
        }
        None => out.push(0),
    }
    match &b.active_tx_dh_pk {
        Some(pk) => {
            out.push(1);
            out.extend_from_slice(pk.as_bytes());
        }
        None => out.push(0),
    }

    let send_len = u32::try_from(b.send_buf.len()).map_err(|_| DualBraidError::InvalidInput)?;
    out.extend_from_slice(&send_len.to_be_bytes());
    out.extend_from_slice(&b.send_buf);

    out.push(b.recv_ring.len() as u8);
    for slot in b.recv_ring.values() {
        out.extend_from_slice(&slot.epoch_id.to_be_bytes());
        out.push(slot.phase as u8);
        out.extend_from_slice(&slot.k_required.to_be_bytes());
        out.extend_from_slice(&(slot.object_bytes as u16).to_be_bytes());
        match &slot.pinned_peer_dh_pk {
            Some(pk) => {
                out.push(1);
                out.extend_from_slice(pk.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(slot.chunks.len() as u16).to_be_bytes());
        for (&idx, chunk) in &slot.chunks {
            out.extend_from_slice(&idx.to_be_bytes());
            out.extend_from_slice(chunk);
        }
    }

    match &b.pending_commit {
        Some(pc) => {
            out.push(1);
            out.extend_from_slice(&pc.next_epoch.to_be_bytes());
            out.extend_from_slice(&pc.rk_next);
            serialize_frontier(&pc.frontier, out);
        }
        None => out.push(0),
    }

    out.extend_from_slice(&b.my_ack.epoch.to_be_bytes());
    out.push(b.my_ack.stage as u8);
    out.extend_from_slice(&b.peer_ack.epoch.to_be_bytes());
    out.push(b.peer_ack.stage as u8);
    out.extend_from_slice(&b.next_chunk_idx.to_be_bytes());
    out.extend_from_slice(&b.chunks_sent_in_phase.to_be_bytes());
    out.extend_from_slice(&b.adaptive_target_chunks.to_be_bytes());
    out.extend_from_slice(&b.yield_peer_msg_count.to_be_bytes());
    out.push(u8::from(b.awaiting_ack));
    out.extend_from_slice(&b.recv_ct_peer_msgs_since_enter.to_be_bytes());
    out.push(u8::from(b.resync_pending));
    Ok(())
}

fn deserialize_braid(
    cur: &mut ByteCursor<'_>,
    peer_id: u8,
    kind: BraidKind,
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Result<BraidState, DualBraidError> {
    let e_b = cur.read_u32()?;
    let wire_epoch_b = cur.read_u32()?;
    let phase = BraidPhase::try_from(cur.read_u8()?)?;

    let active_sk_seed_f = if cur.read_u8()? != 0 {
        Some(MlKem1024Seed::from_seed_bytes(cur.read_arr64()?))
    } else {
        None
    };
    let active_sk_seed_s = if cur.read_u8()? != 0 {
        Some(BackupKemSeed::from_seed_bytes(cur.read_arr32()?))
    } else {
        None
    };
    let sk_x25519_gen = if cur.read_u8()? != 0 {
        Some(X25519SecretKey::from_bytes(cur.read_arr32()?))
    } else {
        None
    };
    let active_tx_dh_pk = if cur.read_u8()? != 0 {
        Some(ValidatedX25519PublicKey::try_from(cur.read_arr32()?)?)
    } else {
        None
    };

    let send_len = cur.read_u32()? as usize;
    let max_obj = match kind {
        BraidKind::Fast => suite_id.fast_pk_bytes().max(suite_id.fast_ct_bytes()),
        BraidKind::Slow => suite_id.slow_pk_bytes().max(suite_id.slow_ct_bytes()),
    };
    if send_len > max_obj {
        return Err(DualBraidError::InvalidInput);
    }
    let send_buf = Zeroizing::new(cur.read_slice(send_len)?.to_vec());

    let slot_count = usize::from(cur.read_u8()?);
    if slot_count > MAX_CONCURRENT_RECV_EPOCHS {
        return Err(DualBraidError::InvalidInput);
    }
    let mut recv_ring = alloc::collections::BTreeMap::new();
    let w = budget.payload_bytes();
    for _ in 0..slot_count {
        let epoch_id = cur.read_u32()?;
        let slot_phase = ChunkPhase::try_from(cur.read_u8()?)?;
        let k_required = cur.read_u16()?;
        let object_bytes = usize::from(cur.read_u16()?);
        if object_bytes > max_obj {
            return Err(DualBraidError::InvalidInput);
        }
        let pinned_peer_dh_pk = if cur.read_u8()? != 0 {
            Some(ValidatedX25519PublicKey::try_from(cur.read_arr32()?)?)
        } else {
            None
        };
        let chunk_count = usize::from(cur.read_u16()?);
        if chunk_count > usize::from(k_required) {
            return Err(DualBraidError::InvalidInput);
        }
        let mut chunks = alloc::collections::BTreeMap::new();
        for _ in 0..chunk_count {
            let idx = cur.read_u16()?;
            let data = cur.read_slice(w)?.to_vec();
            chunks.insert(idx, data);
        }
        recv_ring.insert(
            epoch_id,
            EpochRecvSlot {
                epoch_id,
                phase: slot_phase,
                k_required,
                object_bytes,
                pinned_peer_dh_pk,
                chunks,
            },
        );
    }

    let pending_commit = if cur.read_u8()? != 0 {
        let next_epoch = cur.read_u32()?;
        let rk_next = cur.read_arr32()?;
        let frontier = deserialize_frontier(cur)?;
        Some(PendingCommit {
            next_epoch,
            rk_next,
            frontier,
        })
    } else {
        None
    };

    let my_ack_ep = cur.read_u32()?;
    let my_ack_stage = AckStage::try_from(cur.read_u8()?)?;
    let peer_ack_ep = cur.read_u32()?;
    let peer_ack_stage = AckStage::try_from(cur.read_u8()?)?;
    let next_chunk_idx = cur.read_u16()?;
    let chunks_sent_in_phase = cur.read_u32()?;
    let adaptive_target_chunks = cur.read_u32()?;
    let yield_peer_msg_count = cur.read_u64()?;
    let awaiting_ack = cur.read_u8()? != 0;
    let recv_ct_peer_msgs_since_enter = cur.read_u32()?;
    let resync_pending = cur.read_u8()? != 0;

    let mut state = BraidState {
        peer_id,
        kind,
        suite_id,
        budget,
        e_b,
        wire_epoch_b,
        phase,
        active_sk_seed_f,
        active_sk_seed_s,
        sk_x25519_gen,
        active_tx_dh_pk,
        send_buf,
        recv_ring,
        pending_commit,
        my_ack: AckWatermark {
            epoch: my_ack_ep,
            stage: my_ack_stage,
        },
        peer_ack: AckWatermark {
            epoch: peer_ack_ep,
            stage: peer_ack_stage,
        },
        next_chunk_idx,
        chunks_sent_in_phase,
        adaptive_target_chunks,
        yield_peer_msg_count,
        awaiting_ack,
        recv_ct_peer_msgs_since_enter,
        resync_pending,
        peak_ram_bytes: 0,
        poison_flushes: 0,
        resync_count: 0,
        rejected_chunks: 0,
    };
    state.update_peak_ram();
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::DUALBRAID_FRAMING_BYTES;

    fn make_confirmed_pair() -> (ConfirmedSession, ConfirmedSession) {
        let ik_i = IdentityKeyPair::generate().expect("ik_i");
        let ik_r = IdentityKeyPair::generate().expect("ik_r");
        let spk_r = SignedPreKeyPair::generate().expect("spk_r");
        let (bundle, priv_r) = ResponderPreKeyPrivate::generate_bundle(
            ValidatedSuiteId::HQC256,
            HeaderBudget::B128,
            &ik_r,
            &spk_r,
        )
        .expect("bundle");
        let (pending_i, init_msg) =
            initiate_handshake(&ik_i, &bundle, b"offer-v1.1", b"hello-i").expect("init");
        let pending_r =
            accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
        let (mut bob, _) = pending_r
            .confirm(&init_msg.initial_frame)
            .expect("bob confirm");
        let (f0, _) = bob.send(b"hello-r").expect("bob send");
        let (alice, _) = pending_i.confirm(&f0).expect("alice confirm");
        (alice, bob)
    }

    #[test]
    fn obs_02_recv_is_strictly_transactional_on_authenticated_malformed_layer2() {
        let (mut alice, mut bob) = make_confirmed_pair();

        // Snapshot Bob's active receiving counter before feeding an authenticated malformed frame.
        let nr_before = match bob.recv_chain_state() {
            RecvChainState::Active { nr, .. } => *nr,
            RecvChainState::AwaitingConfirmation => panic!("expected active recv state"),
        };
        let skips_before = bob.skipped_key_count();
        let peer_msgs_before = bob.peer_msgs_received;

        // Forge an authenticated frame from Alice carrying a Check 2 violation (`epoch_id = 5`
        // outside `[wire_epoch_b, wire_epoch_b + 2)`) at `msg_num = alice.ns + 2` (which would
        // insert 2 skipped keys and advance `nr` if recv were non-transactional).
        let mut ck_tmp = alice.ck_s.duplicate_internal();
        let target_num = alice.ns + 2;
        for n in alice.ns..target_num {
            let (next_ck, _) = kdf_ck(
                alice.suite_id,
                &alice.sid,
                alice.send_dir(),
                alice.e_f,
                alice.e_s,
                n,
                &ck_tmp,
            )
            .expect("kdf_ck step");
            ck_tmp = next_ck;
        }
        let (_, mk_forged) = kdf_ck(
            alice.suite_id,
            &alice.sid,
            alice.send_dir(),
            alice.e_f,
            alice.e_s,
            target_num,
            &ck_tmp,
        )
        .expect("kdf_ck target");

        let bad_hdr = AuthenticatedChunkHeader {
            braid_id: BraidId::BraidF,
            phase: ChunkPhase::Pk,
            epoch_id: 6, // Violates Check 2 (`6 >= 0 + 2`)
            chunk_index: 0,
            k_chunks: alice.braid_f.k_pk(),
            object_bytes: alice.braid_f.pk_bytes() as u16,
            ack_a: alice.braid_f.my_ack,
            ack_b: alice.braid_s.my_ack,
            resync_req_a: false,
            resync_req_b: false,
        };
        let mut pq_slot = vec![0u8; alice.budget.as_usize()];
        pq_slot[..DUALBRAID_FRAMING_BYTES].copy_from_slice(&bad_hdr.to_bytes());
        let header_nonce = [0x12u8; 24];
        let payload_nonce = [0x34u8; 24];
        apply_header_slot_cipher(&alice.hk_s, &header_nonce, &mut pq_slot);

        let mut sid_hash = [0u8; 8];
        sid_hash.copy_from_slice(&alice.sid[..8]);
        let outer = OuterHeader {
            suite_id: alice.suite_id,
            init_handshake: false,
            session_id_hash: sid_hash,
            epoch_chain_id: alice.e_f + alice.e_s,
            msg_num: target_num,
            prev_chain_len: alice.pn,
            dh_ephemeral_pk: alice.braid_f.active_tx_dh_pk.expect("dh pk"),
            header_nonce,
            payload_nonce,
        };
        let mut enc_meta = outer.encode_meta_plaintext();
        apply_outer_meta_cipher(&alice.hpk_s, &header_nonce, &mut enc_meta);
        let outer_wire = outer.to_encrypted_wire_bytes(&enc_meta);
        let mut ad =
            Vec::with_capacity(OUTER_PREFIX_BYTES + alice.budget.as_usize() + HEADER_MAC_BYTES);
        ad.extend_from_slice(&outer_wire);
        ad.extend_from_slice(&pq_slot);
        let hdr_mac = derive_header_mac(alice.suite_id, &alice.sid, &alice.hpk_s, &ad);
        ad.extend_from_slice(&hdr_mac);
        let (ct, tag) = seal_ctx(
            alice.suite_id,
            &alice.sid,
            mk_forged,
            &payload_nonce,
            &ad,
            b"bad-layer2-payload",
        )
        .expect("seal forged");
        let mut forged_frame = Vec::with_capacity(ad.len() + ct.len() + CTX_TAG_BYTES);
        forged_frame.extend_from_slice(&ad);
        forged_frame.extend_from_slice(&ct);
        forged_frame.extend_from_slice(&tag);

        // Bob MUST reject with InvalidInput and leave recv_state, skipped_keys, and counters untouched.
        assert_eq!(bob.recv(&forged_frame), Err(DualBraidError::InvalidInput));
        let nr_after = match bob.recv_chain_state() {
            RecvChainState::Active { nr, .. } => *nr,
            RecvChainState::AwaitingConfirmation => panic!("expected active recv state"),
        };
        assert_eq!(nr_after, nr_before);
        assert_eq!(bob.skipped_key_count(), skips_before);
        assert_eq!(bob.peer_msgs_received, peer_msgs_before);

        // Honest subsequent message from Alice MUST still decrypt cleanly.
        let (honest_frame, _) = alice.send(b"honest-after-bad").expect("alice send");
        let (pt, _) = bob.recv(&honest_frame).expect("bob recv honest");
        assert_eq!(pt.as_slice(), b"honest-after-bad");
    }

    #[test]
    fn obs_06_deserialize_rejects_u32_max_starvation_threshold() {
        let (alice, _) = make_confirmed_pair();
        let mut raw = alice.serialize_internal().expect("serialize");
        // Locate `starvation_threshold` dynamically past variable-length TreeFrontier fields:
        // Fixed prefix up to rk_f: 1+2+2+32+32+4+4 = 77 B, rk_f (32 B), cf_frontier (10 + 37*n_f),
        // rk_s (32 B), cs_frontier (10 + 37*n_s), ck_s/hk_s/hpk_s (96 B), ns/pn (8 B),
        // recv_ck (32 B), recv_nr (4 B), hk_r/hpk_r (64 B), peer_msgs/tick/fast_since (20 B).
        let cf_bytes = 10 + 37 * alice.cf_frontier.nodes().len();
        let cs_bytes = 10 + 37 * alice.cs_frontier.nodes().len();
        let starvation_offset = 77 + 32 + cf_bytes + 32 + cs_bytes + 96 + 8 + 32 + 4 + 64 + 20;
        assert_eq!(
            u32::from_be_bytes([
                raw[starvation_offset],
                raw[starvation_offset + 1],
                raw[starvation_offset + 2],
                raw[starvation_offset + 3],
            ]),
            alice.starvation_threshold
        );
        raw[starvation_offset..starvation_offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            ConfirmedSession::deserialize_internal(&raw, alice.suite_id, alice.budget, alice.sid)
                .expect_err("u32::MAX starvation_threshold rejected"),
            DualBraidError::InvalidInput
        );
    }

    #[test]
    fn v2_tree_frontier_exact_equivalence_and_billion_epoch_fast_forward() {
        let sid = [0xA7u8; 32];
        let root = [0x5Cu8; 32];
        let mut seq = TreeFrontier::from_root_at(ValidatedSuiteId::HQC256, &sid, 0x01, 7, &root, 0);
        for j in 0u32..150 {
            let direct =
                TreeFrontier::from_root_at(ValidatedSuiteId::HQC256, &sid, 0x01, 7, &root, j);
            assert_eq!(
                seq.current_leaf().expect("seq leaf"),
                direct.current_leaf().expect("direct leaf"),
                "leaf mismatch at j={j}"
            );
            assert_eq!(
                seq.peek_next_leaf(ValidatedSuiteId::HQC256, &sid)
                    .expect("peek")
                    .as_slice(),
                TreeFrontier::from_root_at(ValidatedSuiteId::HQC256, &sid, 0x01, 7, &root, j + 1)
                    .current_leaf()
                    .expect("j+1 leaf")
                    .as_slice(),
                "peek mismatch at j={j}"
            );
            seq.advance(ValidatedSuiteId::HQC256, &sid).expect("advance");
        }
        // Jump straight to sibling epoch 1,000,000,000 in <= 32 hash levels.
        let mut far = TreeFrontier::from_root_at(
            ValidatedSuiteId::HQC256,
            &sid,
            0x02,
            1,
            &root,
            1_000_000_000,
        );
        let far_plus_1 = TreeFrontier::from_root_at(
            ValidatedSuiteId::HQC256,
            &sid,
            0x02,
            1,
            &root,
            1_000_000_001,
        );
        far.advance(ValidatedSuiteId::HQC256, &sid)
            .expect("far advance");
        assert_eq!(
            far.current_leaf().expect("far leaf"),
            far_plus_1.current_leaf().expect("far+1 leaf")
        );
    }

    #[test]
    fn v2_bidirectional_500_drop_outage_recovers_with_bounded_d4() {
        let (mut alice, mut bob) = make_confirmed_pair();
        // Both peers send 500 messages during a simultaneous full network partition (all dropped).
        for _ in 0..500 {
            let _ = alice.send(b"dropped-a").expect("a send");
            let _ = bob.send(b"dropped-b").expect("b send");
        }
        // Network heals: both peers send message 501 and both MUST recover cleanly!
        let (fa, _) = alice.send(b"recovered-a").expect("a send 501");
        let (fb, _) = bob.send(b"recovered-b").expect("b send 501");
        let (pt_a, _) = bob.recv(&fa).expect("bob recovers after 500-drop outage");
        let (pt_b, _) = alice.recv(&fb).expect("alice recovers after 500-drop outage");
        assert_eq!(pt_a.as_slice(), b"recovered-a");
        assert_eq!(pt_b.as_slice(), b"recovered-b");
        assert!(bob.skipped_key_count() <= MAX_SKIPPED_KEYS);
        assert!(alice.skipped_key_count() <= MAX_SKIPPED_KEYS);
        assert!(bob.ram_usage_bytes() <= bob.ram_cap_bytes());
        assert!(alice.ram_usage_bytes() <= alice.ram_cap_bytes());
    }
}
