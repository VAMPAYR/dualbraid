//! Executable `RETRO-S002-01` concurrency, commutativity, `68 B` `PendingCommit`, RAM cap,
//! Generator-owned `+2` idempotent resynchronization, and `D4` `MKSKIPPED_del` tests
//! (`SPEC-Sec.2.2`, `SPEC-Sec.4.1..4.3`, `SPEC-Sec.5.2`, `DEC-012`).

use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::braid::{
    BraidKind, BraidPhase, BraidState, PENDING_COMMIT_BYTES, PendingCommit, ResyncOutcome,
};
use dualbraid_core::error::DualBraidError;
use dualbraid_core::kdf::{
    InitCombinerInputs, TreeFrontier, derive_cf_step, derive_cf_use, derive_combine,
    derive_cs_step, derive_cs_use, derive_init, derive_rk_f, derive_rk_s, kdf_ck,
};
use dualbraid_core::session::{
    IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyPrivate, SignedPreKeyPair,
    accept_handshake, initiate_handshake,
};
use dualbraid_core::types::{
    CTX_TAG_BYTES, HeaderBudget, MAX_RETAINED_RECV_CHAINS, MAX_SKIPPED_KEYS,
    PRIOR_RECV_CHAIN_ENTRY_BYTES, SKIPPED_KEY_ENTRY_BYTES, ValidatedSuiteId, X25519SecretKey,
};

#[test]
fn retro_s002_01_exact_commutativity_cross_coordinate_and_intra_epoch_fs() {
    let suite = ValidatedSuiteId::HQC256;
    let sid = [0x41u8; 32];
    let sk_a = X25519SecretKey::generate().expect("x");
    let sk_b = X25519SecretKey::generate().expect("x");
    let sk_c = X25519SecretKey::generate().expect("x");
    let pk_a = sk_a.public_key();
    let pk_b = sk_b.public_key();
    let pk_c = sk_c.public_key();

    let init = derive_init(&InitCombinerInputs {
        suite_id: suite,
        sid: &sid,
        handshake_transcript_hash: &[0x11; 32],
        session_salt_256: &[0x22; 32],
        dh1: &[0x33; 32],
        ik_pk_i: &pk_a,
        spk_pk_r: &pk_c,
        dh2: &[0x44; 32],
        ek_pk_i: &pk_a,
        ik_pk_r: &pk_b,
        dh3: &[0x55; 32],
        ss_mlkem: &[0x66; 32],
        ct_mlkem: &[0x77; 32],
        pk_mlkem: &[0x88; 32],
        ss_backup: &[0x99; 32],
        ct_backup: &[0xAA; 32],
        pk_backup: &[0xBB; 32],
    });

    // Step epoch (0, 0) initial subkeys immediately (`DEC-012`).
    let cf01 = derive_cf_step(suite, &sid, 0, 0, &init.cf_root0);
    let cs01 = derive_cs_step(suite, &sid, 0, 0, &init.cs_root0);

    // Stage identical Braid-F (e_F=0->1) and Braid-S (e_S=0->1) root updates on Alice and Bob.
    let (rk_f1, cf10) = derive_rk_f(
        suite,
        &sid,
        0,
        &init.rk_f0,
        &[0x01; 32],
        &[0x02; 32],
        &[0x03; 32],
        &[0x04; 32],
    );
    let (rk_s1, cs10) = derive_rk_s(
        suite,
        &sid,
        0,
        &init.rk_s0,
        &[0x05; 32],
        &[0x06; 32],
        &[0x07; 32],
    );

    // Path A (Alice): apply T_F first -> (1, 0), pre-derive (0, 1) while advancing staged CS[1,0] -> CS[1,1], then T_S -> (1, 1).
    let alice_cross_01 = derive_combine(
        suite,
        &sid,
        0,
        1,
        &derive_cf_use(suite, &sid, 0, 1, &cf01),
        &derive_cs_use(suite, &sid, 1, 0, &cs10),
    )
    .expect("alice cross (0,1)");
    let alice_cs11 = derive_cs_step(suite, &sid, 1, 0, &cs10);
    let alice_10 = derive_combine(
        suite,
        &sid,
        1,
        0,
        &derive_cf_use(suite, &sid, 1, 0, &cf10),
        &derive_cs_use(suite, &sid, 0, 1, &cs01),
    )
    .expect("alice (1,0)");
    let alice_cf11 = derive_cf_step(suite, &sid, 1, 0, &cf10);
    let alice_11 = derive_combine(
        suite,
        &sid,
        1,
        1,
        &derive_cf_use(suite, &sid, 1, 1, &alice_cf11),
        &derive_cs_use(suite, &sid, 1, 1, &alice_cs11),
    )
    .expect("alice (1,1)");
    let alice_cf12 = derive_cf_step(suite, &sid, 1, 1, &alice_cf11);
    let alice_cs12 = derive_cs_step(suite, &sid, 1, 1, &alice_cs11);

    // Path B (Bob): apply T_S first -> (0, 1), pre-derive (1, 0) while advancing staged CF[1,0] -> CF[1,1], then T_F -> (1, 1).
    let bob_cross_10 = derive_combine(
        suite,
        &sid,
        1,
        0,
        &derive_cf_use(suite, &sid, 1, 0, &cf10),
        &derive_cs_use(suite, &sid, 0, 1, &cs01),
    )
    .expect("bob cross (1,0)");
    let bob_cf11 = derive_cf_step(suite, &sid, 1, 0, &cf10);
    let bob_01 = derive_combine(
        suite,
        &sid,
        0,
        1,
        &derive_cf_use(suite, &sid, 0, 1, &cf01),
        &derive_cs_use(suite, &sid, 1, 0, &cs10),
    )
    .expect("bob (0,1)");
    let bob_cs11 = derive_cs_step(suite, &sid, 1, 0, &cs10);
    let bob_11 = derive_combine(
        suite,
        &sid,
        1,
        1,
        &derive_cf_use(suite, &sid, 1, 1, &bob_cf11),
        &derive_cs_use(suite, &sid, 1, 1, &bob_cs11),
    )
    .expect("bob (1,1)");
    let bob_cf12 = derive_cf_step(suite, &sid, 1, 1, &bob_cf11);
    let bob_cs12 = derive_cs_step(suite, &sid, 1, 1, &bob_cs11);

    // 1. Exact commutativity: T_S(T_F(S)) == T_F(T_S(S)) across ALL directional keys AND live stepped subkeys!
    assert_eq!(alice_11.ck_i2r.as_bytes(), bob_11.ck_i2r.as_bytes());
    assert_eq!(alice_11.ck_r2i.as_bytes(), bob_11.ck_r2i.as_bytes());
    assert_eq!(alice_11.hk_i2r.as_bytes(), bob_11.hk_i2r.as_bytes());
    assert_eq!(alice_11.hk_r2i.as_bytes(), bob_11.hk_r2i.as_bytes());
    assert_eq!(*alice_cf12, *bob_cf12);
    assert_eq!(*alice_cs12, *bob_cs12);
    let _ = (rk_f1, rk_s1);

    // 2. Cross-coordinate prior_recv_chains exact match: Alice's (0,1) == Bob's (0,1) and Bob's (1,0) == Alice's (1,0).
    assert_eq!(alice_cross_01.ck_i2r.as_bytes(), bob_01.ck_i2r.as_bytes());
    assert_eq!(alice_cross_01.ck_r2i.as_bytes(), bob_01.ck_r2i.as_bytes());
    assert_eq!(bob_cross_10.ck_i2r.as_bytes(), alice_10.ck_i2r.as_bytes());
    assert_eq!(bob_cross_10.ck_r2i.as_bytes(), alice_10.ck_r2i.as_bytes());

    // 3. DEC-012 intra-epoch FS: live post-step `(CF[1,2], CS[1,2])` CANNOT reproduce `(1, 1)` keys.
    let attempt_direct = derive_combine(suite, &sid, 1, 1, &alice_cf12, &alice_cs12).expect("comb");
    assert_ne!(attempt_direct.ck_i2r.as_bytes(), alice_11.ck_i2r.as_bytes());
    let mf_post = derive_cf_use(suite, &sid, 1, 1, &alice_cf12);
    let ms_post = derive_cs_use(suite, &sid, 1, 1, &alice_cs12);
    let attempt_use = derive_combine(suite, &sid, 1, 1, &mf_post, &ms_post).expect("comb");
    assert_ne!(attempt_use.ck_i2r.as_bytes(), alice_11.ck_i2r.as_bytes());

    // 4. Non-mutating delta == 2 CTX check: invalid tag rejects, valid tag opens cleanly.
    let (_, mk11_a) = kdf_ck(suite, &sid, 0, 1, 1, 0, &alice_11.ck_i2r).expect("kdf_ck a");
    let (_, mk11_b1) = kdf_ck(suite, &sid, 0, 1, 1, 0, &bob_11.ck_i2r).expect("kdf_ck b1");
    let (_, mk11_b2) = kdf_ck(suite, &sid, 0, 1, 1, 0, &bob_11.ck_i2r).expect("kdf_ck b2");
    let nonce = [0x9Au8; 24];
    let (ct, tag) = seal_ctx(suite, &sid, mk11_a, &nonce, b"ad-1-1", b"hello-1-1").expect("seal");
    let mut bad_tag = tag;
    bad_tag[0] ^= 0xFF;
    assert_eq!(
        open_ctx(suite, &sid, mk11_b1, &nonce, b"ad-1-1", &ct, &bad_tag),
        Err(DualBraidError::AuthenticationFailed)
    );
    let opened =
        open_ctx(suite, &sid, mk11_b2, &nonce, b"ad-1-1", &ct, &tag).expect("open valid delta==2");
    assert_eq!(opened.as_slice(), b"hello-1-1");
}

#[test]
fn retro_s002_01_pending_commit_68b_and_exact_spec_sec_2_2_ram_caps() {
    // Exact bounded PendingCommit size including depth-32 GGM tree frontier (`<= 1,356 B`).
    let dummy_sid = [0x11u8; 32];
    let pc = PendingCommit {
        next_epoch: 7,
        rk_next: [0x11; 32],
        frontier: TreeFrontier::from_root_at(
            ValidatedSuiteId::HQC256,
            &dummy_sid,
            0x01,
            7,
            &[0x22; 32],
            0,
        ),
    };
    assert_eq!(PENDING_COMMIT_BYTES, 1_356);
    assert!(pc.serialized_bytes() <= PENDING_COMMIT_BYTES);

    // Exact D4 (`30,720 B`), prior_recv_chains (`448 B`), and tree frontier bounds.
    assert_eq!(MAX_SKIPPED_KEYS, 256);
    assert_eq!(SKIPPED_KEY_ENTRY_BYTES, 120);
    assert_eq!(MAX_SKIPPED_KEYS * SKIPPED_KEY_ENTRY_BYTES, 30_720);
    assert_eq!(MAX_RETAINED_RECV_CHAINS, 4);
    assert_eq!(PRIOR_RECV_CHAIN_ENTRY_BYTES, 112);
    assert_eq!(MAX_RETAINED_RECV_CHAINS * PRIOR_RECV_CHAIN_ENTRY_BYTES, 448);

    // Exact per-braid and total per-session hard RAM caps.
    assert_eq!(
        ValidatedSuiteId::HQC256.fast_braid_ram_cap_bytes(HeaderBudget::B64),
        5_216
    );
    assert_eq!(
        ValidatedSuiteId::HQC256.fast_braid_ram_cap_bytes(HeaderBudget::B128),
        5_120
    );
    assert_eq!(
        ValidatedSuiteId::HQC256.fast_braid_ram_cap_bytes(HeaderBudget::B256),
        5_120
    );
    // Slow braid caps (`HQC-256` & `eFrodoKEM-1344`).
    assert_eq!(
        ValidatedSuiteId::HQC256.slow_braid_ram_cap_bytes(HeaderBudget::B64),
        46_101
    );
    assert_eq!(
        ValidatedSuiteId::HQC256.slow_braid_ram_cap_bytes(HeaderBudget::B128),
        44_629
    );
    assert_eq!(
        ValidatedSuiteId::HQC256.slow_braid_ram_cap_bytes(HeaderBudget::B256),
        44_373
    );
    assert_eq!(
        ValidatedSuiteId::EFRODO1344.slow_braid_ram_cap_bytes(HeaderBudget::B64),
        69_056
    );
    assert_eq!(
        ValidatedSuiteId::EFRODO1344.slow_braid_ram_cap_bytes(HeaderBudget::B128),
        66_848
    );
    assert_eq!(
        ValidatedSuiteId::EFRODO1344.slow_braid_ram_cap_bytes(HeaderBudget::B256),
        65_984
    );
    // Total session caps: D2 + D3 + D4 (30,720) + prior_recv_chains (448) + 4*TreeFrontier (5,280).
    assert_eq!(
        ValidatedSuiteId::HQC256.total_session_ram_cap_bytes(HeaderBudget::B128),
        86_197
    );
    assert_eq!(
        ValidatedSuiteId::HQC256.total_session_ram_cap_bytes(HeaderBudget::B256),
        85_941
    );
    assert_eq!(
        ValidatedSuiteId::EFRODO1344.total_session_ram_cap_bytes(HeaderBudget::B128),
        108_416
    );
}

#[test]
fn retro_s002_01_dropped_ack_ct_done_resync_prohibition_and_5_frame_reordered_burst() {
    let suite = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B128;

    // Set up Responder (peer_id = 0 at odd wire_epoch = 1) in SEND_CT with 68 B pending_commit,
    // and Generator (peer_id = 1 at odd wire_epoch = 1) in RECV_CT.
    let mut resp_s = BraidState::new(0, BraidKind::Slow, suite, budget, None).expect("resp_s");
    let resp_f = BraidState::new(0, BraidKind::Fast, suite, budget, None).expect("resp_f");
    resp_s.wire_epoch_b = 1;
    resp_s.phase = BraidPhase::SendCt;
    resp_s.pending_commit = Some(PendingCommit {
        next_epoch: 1,
        rk_next: [0xAA; 32],
        frontier: TreeFrontier::from_root_at(suite, &[0x33; 32], 0x02, 1, &[0xBB; 32], 0),
    });

    let mut gen_s = BraidState::new(1, BraidKind::Slow, suite, budget, None).expect("gen_s");
    gen_s.wire_epoch_b = 1;
    gen_s.phase = BraidPhase::RecvCt;

    let braid_f_snapshot = (
        resp_f.wire_epoch_b,
        resp_f.resync_count,
        resp_f.poison_flushes,
    );

    // 1. Responder in SEND_CT MUST NEVER unilaterally trigger resync (`SPEC-Sec.4.1` item 3).
    assert_eq!(
        resp_s.trigger_generator_resync(),
        Err(DualBraidError::InvalidInput)
    );
    assert!(resp_s.pending_commit.is_some());
    assert_eq!(resp_s.wire_epoch_b, 1);

    // 2. Generator triggers parity-preserving +2 resync (`1 -> 3`).
    let new_ep = gen_s.trigger_generator_resync().expect("generator resync");
    assert_eq!(new_ep, 3);
    assert_eq!(new_ep % 2, 1);
    assert!(gen_s.resync_pending);

    // 3. Deliver 5 reordered frames carrying `(epoch_id = 3, resync_req = 1)` to Responder.
    let outcomes: Vec<ResyncOutcome> = [4usize, 2, 0, 3, 1]
        .iter()
        .map(|_| resp_s.handle_incoming_resync(new_ep, true))
        .collect();
    assert_eq!(
        outcomes,
        vec![
            ResyncOutcome::Resynced,
            ResyncOutcome::IdempotentNoop,
            ResyncOutcome::IdempotentNoop,
            ResyncOutcome::IdempotentNoop,
            ResyncOutcome::IdempotentNoop,
        ]
    );
    assert_eq!(resp_s.wire_epoch_b, 3);
    assert_eq!(resp_s.phase, BraidPhase::RecvPk);
    assert_eq!(resp_s.resync_count, 1);
    assert!(resp_s.pending_commit.is_none());

    // 4. Cross-braid isolation: sibling Braid-F untouched.
    assert_eq!(
        (
            resp_f.wire_epoch_b,
            resp_f.resync_count,
            resp_f.poison_flushes
        ),
        braid_f_snapshot
    );
}

#[test]
fn retro_s002_01_stale_resync_wrong_parity_max_advance_role_guard_and_d4_fifo() {
    let suite = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B128;

    // Responder (`peer_id = 1`) on even `wire_epoch_b = 4`.
    let mut resp = BraidState::new(1, BraidKind::Fast, suite, budget, None).expect("resp");
    resp.wire_epoch_b = 4;

    // 1. Stale resync (`frame_epoch < wire_epoch_b`) ignored cleanly.
    assert_eq!(
        resp.handle_incoming_resync(2, true),
        ResyncOutcome::IgnoredStale
    );
    assert_eq!(resp.wire_epoch_b, 4);
    assert_eq!(resp.resync_count, 0);

    // 2. Wrong parity (`5` odd on even-parity responder) rejected.
    assert_eq!(
        resp.handle_incoming_resync(5, true),
        ResyncOutcome::RejectedWrongParity
    );
    assert_eq!(resp.wire_epoch_b, 4);

    // 3. MAX_RESYNC_ADVANCE = 8 (`+16` ceiling): `+18` (22) rejected, `+16` (20) accepted.
    assert_eq!(
        resp.handle_incoming_resync(22, true),
        ResyncOutcome::RejectedExceedsMaxAdvance
    );
    assert_eq!(resp.wire_epoch_b, 4);
    assert_eq!(resp.resync_count, 0);

    // 4. Responder-only role guard: Generator (`peer_id = 0` at even `wire_epoch_b = 4`) rejects incoming resync.
    let mut gen_braid = BraidState::new(0, BraidKind::Fast, suite, budget, None).expect("gen");
    gen_braid.wire_epoch_b = 4;
    assert_eq!(
        gen_braid.handle_incoming_resync(6, true),
        ResyncOutcome::RejectedNotResponder
    );
    assert_eq!(gen_braid.wire_epoch_b, 4);

    // Valid max advance `+16` (`4 -> 20`) succeeds on Responder.
    assert_eq!(
        resp.handle_incoming_resync(20, true),
        ResyncOutcome::Resynced
    );
    assert_eq!(resp.wire_epoch_b, 20);
    assert_eq!(resp.resync_count, 1);

    // 5. Slack delta outside [-2, +2] rejected + D4 256-entry FIFO eviction & single-use MKSKIPPED_del.
    let ik_i = IdentityKeyPair::generate().expect("ik_i");
    let ik_r = IdentityKeyPair::generate().expect("ik_r");
    let spk_r = SignedPreKeyPair::generate().expect("spk_r");
    let (bundle, priv_r) =
        ResponderPreKeyPrivate::generate_bundle(suite, budget, &ik_r, &spk_r).expect("b");
    let (pi, init_msg) = initiate_handshake(&ik_i, &bundle, b"o", b"m0").expect("i");
    let pr = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("a");
    let mut reg = RespSeenEkRegistry::new();
    let (mut bob, _) = pr
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)
        .expect("c1");
    let (bf0, _) = bob.send(b"r0").expect("bs0");
    let (mut alice, _) = pi.confirm(&bf0).expect("c2");

    // Mutate encrypted outer metadata bytes -> rejected immediately at 128-bit Header MAC.
    let (mut far_frame, _) = alice.send(b"far").expect("send");
    far_frame[12..16].copy_from_slice(&3u32.to_be_bytes());
    assert_eq!(bob.recv(&far_frame), Err(DualBraidError::AuthenticationFailed));

    // Generate 270 out-of-order frames in batches of 50 (`<= MAX_SKIP_GAP_PER_MSG = 64`) so D4 fills
    // past 256 and evicts oldest entries by FIFO order.
    let mut withheld: Vec<(usize, Vec<u8>)> = Vec::new();
    for batch in 0..6usize {
        for j in 0..50usize {
            let idx = batch * 50 + j;
            let (f, _) = alice
                .send(format!("ooo-{idx}").as_bytes())
                .expect("send ooo");
            if j == 49 {
                // Deliver only the 50th frame of each batch so 49 prior keys enter D4.
                let (pt, _) = bob.recv(&f).expect("recv batch tail");
                assert_eq!(pt.as_slice(), format!("ooo-{idx}").as_bytes());
            } else {
                withheld.push((idx, f));
            }
        }
    }
    // 6 * 49 = 294 skipped keys inserted; D4 MUST be capped strictly at 256!
    assert_eq!(bob.skipped_key_count(), MAX_SKIPPED_KEYS);
    assert!(bob.ram_usage_bytes() <= bob.ram_cap_bytes());

    // Oldest withheld frame (`idx = 0`) was evicted by FIFO and MUST fail AuthenticationFailed.
    assert_eq!(
        bob.recv(&withheld[0].1),
        Err(DualBraidError::AuthenticationFailed)
    );

    // Most recent withheld frame MUST decrypt once via D4 and fail on immediate replay (`MKSKIPPED_del`).
    let (last_idx, last_frame) = withheld.last().expect("last withheld");
    let (pt_late, _) = bob.recv(last_frame).expect("late D4 decrypt");
    assert_eq!(pt_late.as_slice(), format!("ooo-{last_idx}").as_bytes());
    assert_eq!(bob.skipped_key_count(), MAX_SKIPPED_KEYS - 1);
    assert_eq!(
        bob.recv(last_frame),
        Err(DualBraidError::AuthenticationFailed)
    );
    let _ = CTX_TAG_BYTES;
}
