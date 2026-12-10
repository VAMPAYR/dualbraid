//! Adversarial threat-model security tests covering `ATK-01`..`ATK-09` and `TM-001`..`TM-018`
//! for the DualBraid protocol.

use std::time::Instant;

use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::ct_primitives::fo_verify_and_select_ct;
use dualbraid_core::error::DualBraidError;
use dualbraid_core::gf16::gf16_mul_ct;
use dualbraid_core::hqc256::{RmCodewordHqc256, hqc_rm_decode_ct};
use dualbraid_core::kdf::{InitCombinerInputs, derive_init};
use dualbraid_core::mlkem;
use dualbraid_core::session::{
    ConfirmedSession, IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyPrivate,
    SignedPreKeyPair, accept_handshake, initiate_handshake,
};
use dualbraid_core::types::{
    CTX_TAG_BYTES, HEADER_MAC_BYTES, HeaderBudget, MessageKey, MlKem1024Seed, NonZeroChainKey,
    OUTER_PREFIX_BYTES, ValidatedSuiteId, ValidatedX25519PublicKey, X25519SecretKey,
};

fn establish_pair(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> (ConfirmedSession, ConfirmedSession, RespSeenEkRegistry) {
    let ik_i = IdentityKeyPair::generate().expect("ik_i");
    let ik_r = IdentityKeyPair::generate().expect("ik_r");
    let spk_r = SignedPreKeyPair::generate().expect("spk_r");
    let (bundle, priv_r) =
        ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r).expect("bundle");
    let (pending_i, init_msg) =
        initiate_handshake(&ik_i, &bundle, b"offer-v1.1", b"init-payload").expect("init");
    let pending_r = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
    let mut seen_ek = RespSeenEkRegistry::new();
    let (mut bob, _) = pending_r
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut seen_ek)
        .expect("bob confirm");
    let (f_reply, _) = bob.send(b"confirm-reply").expect("bob send");
    let (alice, _) = pending_i.confirm(&f_reply).expect("alice confirm");
    (alice, bob, seen_ek)
}

#[test]
fn atk_01_and_atk_02_ctx_cmt4_committing_aead_and_zero_plaintext_leak() {
    let suite = ValidatedSuiteId::HQC256;
    let sid = [0x42u8; 32];
    let mk1 = [0x11u8; 32];
    let mk2 = [0x22u8; 32];
    let nonce = [0x33u8; 24];
    let ad = b"outer-header-and-encrypted-pq-slot";
    let pt = b"confidential-dualbraid-payload";

    let (ct, tag) =
        seal_ctx(suite, &sid, MessageKey::from_bytes(mk1), &nonce, ad, pt).expect("seal");
    assert_eq!(tag.len(), CTX_TAG_BYTES);

    // Different key (invisible salamander / multi-key opening) MUST fail with AuthenticationFailed.
    assert_eq!(
        open_ctx(
            suite,
            &sid,
            MessageKey::from_bytes(mk2),
            &nonce,
            ad,
            &ct,
            &tag
        ),
        Err(DualBraidError::AuthenticationFailed)
    );

    // 1-bit mutation in nonce, AD, ciphertext, tag, or sid MUST fail with AuthenticationFailed.
    let mut bad_nonce = nonce;
    bad_nonce[0] ^= 0x01;
    assert_eq!(
        open_ctx(
            suite,
            &sid,
            MessageKey::from_bytes(mk1),
            &bad_nonce,
            ad,
            &ct,
            &tag
        ),
        Err(DualBraidError::AuthenticationFailed)
    );

    let mut bad_ad = ad.to_vec();
    bad_ad[0] ^= 0x01;
    assert_eq!(
        open_ctx(
            suite,
            &sid,
            MessageKey::from_bytes(mk1),
            &nonce,
            &bad_ad,
            &ct,
            &tag
        ),
        Err(DualBraidError::AuthenticationFailed)
    );

    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    assert_eq!(
        open_ctx(
            suite,
            &sid,
            MessageKey::from_bytes(mk1),
            &nonce,
            ad,
            &bad_ct,
            &tag
        ),
        Err(DualBraidError::AuthenticationFailed)
    );

    let mut bad_tag = tag;
    bad_tag[31] ^= 0x80;
    assert_eq!(
        open_ctx(
            suite,
            &sid,
            MessageKey::from_bytes(mk1),
            &nonce,
            ad,
            &ct,
            &bad_tag
        ),
        Err(DualBraidError::AuthenticationFailed)
    );

    let mut bad_sid = sid;
    bad_sid[0] ^= 0x01;
    assert_eq!(
        open_ctx(
            suite,
            &bad_sid,
            MessageKey::from_bytes(mk1),
            &nonce,
            ad,
            &ct,
            &tag
        ),
        Err(DualBraidError::AuthenticationFailed)
    );

    // Valid opening recovers exact plaintext.
    let ok = open_ctx(
        suite,
        &sid,
        MessageKey::from_bytes(mk1),
        &nonce,
        ad,
        &ct,
        &tag,
    )
    .expect("valid open");
    assert_eq!(ok.as_slice(), pt);
}

#[test]
fn atk_03_seed_only_mlkem_and_mal_bind_full_transcript_binding() {
    // Seed-only ML-KEM-1024 roundtrip (`TM-003`).
    let seed = MlKem1024Seed::generate().expect("seed");
    let pk = mlkem::derive_public_key(&seed);
    let (ct, ss1) = mlkem::encapsulate(&pk).expect("encaps");
    let ss2 = mlkem::decapsulate(&seed, &ct).expect("decaps");
    assert_eq!(ss1.as_slice(), ss2.as_slice());

    // `MAL-BIND` (`TM-004`): mutating any single byte of pk/ct/dh/transcript alters derived keys.
    let sk_i = X25519SecretKey::generate().expect("x");
    let sk_r = X25519SecretKey::generate().expect("x");
    let sk_s = X25519SecretKey::generate().expect("x");
    let pk_i = sk_i.public_key();
    let pk_r = sk_r.public_key();
    let pk_s = sk_s.public_key();

    let base_inputs = InitCombinerInputs {
        suite_id: ValidatedSuiteId::HQC256,
        sid: &[0x11; 32],
        handshake_transcript_hash: &[0x22; 32],
        session_salt_256: &[0x33; 32],
        dh1: &[0x44; 32],
        ik_pk_i: &pk_i,
        spk_pk_r: &pk_s,
        dh2: &[0x55; 32],
        ek_pk_i: &pk_i,
        ik_pk_r: &pk_r,
        dh3: &[0x66; 32],
        ss_mlkem: &[0x77; 32],
        ct_mlkem: &[0x88; 64],
        pk_mlkem: &[0x99; 64],
        ss_backup: &[0xAA; 32],
        ct_backup: &[0xBB; 64],
        pk_backup: &[0xCC; 64],
    };
    let base = derive_init(&base_inputs);

    let mut mut_ct_mlkem = [0x88u8; 64];
    mut_ct_mlkem[0] ^= 0x01;
    let mut alt_inputs = InitCombinerInputs {
        ct_mlkem: &mut_ct_mlkem,
        ..base_inputs
    };
    let alt1 = derive_init(&alt_inputs);
    assert_ne!(*base.rk_f0, *alt1.rk_f0);
    assert_ne!(*base.rk_s0, *alt1.rk_s0);

    let mut mut_pk_backup = [0xCCu8; 64];
    mut_pk_backup[63] ^= 0x01;
    alt_inputs.ct_mlkem = &[0x88; 64];
    alt_inputs.pk_backup = &mut_pk_backup;
    let alt2 = derive_init(&alt_inputs);
    assert_ne!(*base.rk_f0, *alt2.rk_f0);
    assert_ne!(*base.rk_s0, *alt2.rk_s0);
}

#[test]
fn atk_05_opaque_authentication_error_surface_on_kem_tampering() {
    let suite_id = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B128;
    let ik_i = IdentityKeyPair::generate().expect("ik_i");
    let ik_r = IdentityKeyPair::generate().expect("ik_r");
    let spk_r = SignedPreKeyPair::generate().expect("spk_r");
    let (bundle, priv_r) =
        ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r).expect("bundle");

    let (_, init_msg) = initiate_handshake(&ik_i, &bundle, b"offer", b"hello").expect("init");

    // Tamper ML-KEM ciphertext only.
    let mut msg_bad_ml = init_msg.clone();
    msg_bad_ml.ct_mlkem[10] ^= 0x01;
    let pend_ml = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &msg_bad_ml).expect("accept");
    let err_ml = pend_ml
        .confirm(&msg_bad_ml.initial_frame)
        .expect_err("must reject");

    // Tamper HQC-256 backup ciphertext only.
    let mut msg_bad_bk = init_msg.clone();
    msg_bad_bk.ct_backup[10] ^= 0x01;
    let pend_bk = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &msg_bad_bk).expect("accept");
    let err_bk = pend_bk
        .confirm(&msg_bad_bk.initial_frame)
        .expect_err("must reject");

    // Tamper payload CTX tag only.
    let mut msg_bad_tag = init_msg.clone();
    let last = msg_bad_tag.initial_frame.len() - 1;
    msg_bad_tag.initial_frame[last] ^= 0x01;
    let pend_tag = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &msg_bad_tag).expect("accept");
    let err_tag = pend_tag
        .confirm(&msg_bad_tag.initial_frame)
        .expect_err("must reject");

    // All three failure modes collapse strictly into identical flat `AuthenticationFailed` (`API-05`).
    assert_eq!(err_ml, DualBraidError::AuthenticationFailed);
    assert_eq!(err_bk, DualBraidError::AuthenticationFailed);
    assert_eq!(err_tag, DualBraidError::AuthenticationFailed);
}

#[test]
fn atk_06_fresh_os_csprng_session_salts_and_nonces() {
    let ik_i = IdentityKeyPair::generate().expect("ik_i");
    let ik_r = IdentityKeyPair::generate().expect("ik_r");
    let spk_r = SignedPreKeyPair::generate().expect("spk_r");
    let (bundle, _) = ResponderPreKeyPrivate::generate_bundle(
        ValidatedSuiteId::HQC256,
        HeaderBudget::B128,
        &ik_r,
        &spk_r,
    )
    .expect("bundle");

    let (_, m1) = initiate_handshake(&ik_i, &bundle, b"offer", b"p1").expect("i1");
    let (_, m2) = initiate_handshake(&ik_i, &bundle, b"offer", b"p2").expect("i2");
    assert_ne!(m1.session_salt_256, m2.session_salt_256);
    assert_ne!(m1.ek_pk_i, m2.ek_pk_i);
    assert_ne!(m1.ct_mlkem, m2.ct_mlkem);
    assert_ne!(m1.ct_backup, m2.ct_backup);
}

#[test]
fn atk_07_suite_id_strict_registry_and_mitm_downgrade_rejection() {
    // Only 0x0101 and 0x0102 are valid; all other 65,534 u16 values MUST fail (`SPEC-Sec.2.1`, `DEC-005`).
    assert_eq!(
        ValidatedSuiteId::try_from(0x0101),
        Ok(ValidatedSuiteId::HQC256)
    );
    assert_eq!(
        ValidatedSuiteId::try_from(0x0102),
        Ok(ValidatedSuiteId::EFRODO1344)
    );
    for forbidden in [
        0x0000u16, 0x0001, 0x00FF, 0x0100, 0x0103, 0x01FF, 0x1234, 0xFF00, 0xFF01, 0xFFFF,
    ] {
        assert_eq!(
            ValidatedSuiteId::try_from(forbidden),
            Err(DualBraidError::InvalidInput),
            "forbidden suite {forbidden:#06x} accepted"
        );
    }

    // Invalid header budgets rejected.
    for bad_b in [0u16, 32, 63, 65, 100, 127, 129, 255, 257, 512, 1024] {
        assert_eq!(
            HeaderBudget::try_from(bad_b),
            Err(DualBraidError::InvalidInput)
        );
    }

    // MITM offered_handshake_bytes downgrade mutation breaks transcript hash & fails confirm.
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

    let (_, mut init_msg) =
        initiate_handshake(&ik_i, &bundle, b"offer:0x0101,0x0102", b"hello").expect("init");
    init_msg.offered_handshake_bytes[0] ^= 0xFF;
    let pend1 = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
    assert_eq!(
        pend1
            .confirm(&init_msg.initial_frame)
            .expect_err("downgrade rejected via sid mismatch"),
        DualBraidError::InvalidInput
    );

    // Even if MITM rewrites cleartext Layer 1 session_id_hash[4..12] to match the forged transcript,
    // 256-bit CTX verification MUST reject with flat AuthenticationFailed.
    let forged_tx = dualbraid_core::kdf::derive_handshake_transcript_hash(
        ValidatedSuiteId::HQC256,
        &init_msg.ik_pk_i,
        &bundle.ik_pk_r,
        &bundle.spk_pk_r,
        &init_msg.offered_handshake_bytes,
        &init_msg.selected_handshake_bytes,
    );
    let forged_sid = dualbraid_core::kdf::derive_sid(ValidatedSuiteId::HQC256, &forged_tx);
    init_msg.initial_frame[4..12].copy_from_slice(&forged_sid[..8]);
    let pend2 = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
    assert_eq!(
        pend2
            .confirm(&init_msg.initial_frame)
            .expect_err("smart MITM downgrade rejected by CTX"),
        DualBraidError::AuthenticationFailed
    );
}

#[test]
fn atk_08_encrypted_outer_meta_and_distinct_nonces() {
    let (mut alice, mut bob, _) = establish_pair(ValidatedSuiteId::HQC256, HeaderBudget::B128);
    let (f1, _) = alice.send(b"msg-1").expect("s1");
    let (f2, _) = alice.send(b"msg-2").expect("s2");

    // Outer 44 B metadata (12..56) is encrypted under HPK, and header/payload nonces are distinct.
    assert_ne!(&f1[12..56], &f2[12..56]);
    assert_ne!(&f1[56..80], &f2[56..80]);
    assert_ne!(&f1[80..104], &f2[80..104]);

    let (p1, _) = bob.recv(&f1).expect("r1");
    let (p2, _) = bob.recv(&f2).expect("r2");
    assert_eq!(p1.as_slice(), b"msg-1");
    assert_eq!(p2.as_slice(), b"msg-2");

    // Replaying f1 fails AuthenticationFailed (`API-01` single-use MK).
    assert_eq!(bob.recv(&f1), Err(DualBraidError::AuthenticationFailed));
}

#[test]
fn atk_09_x25519_torsion_free_validation_replay_cache_and_snapshot_hardening() {
    // 1. All 8 Curve25519 low-order points (`TM-013`, `SPEC-Sec.7.2`) MUST be rejected.
    let low_order_points: [[u8; 32]; 8] = [
        [0u8; 32],
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xcd, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x80,
        ],
    ];
    for (idx, pt) in low_order_points.iter().enumerate() {
        assert_eq!(
            ValidatedX25519PublicKey::try_from(*pt),
            Err(DualBraidError::InvalidInput),
            "low-order point {idx} accepted"
        );
    }

    // Non-canonical u >= p (`2^255 - 19`) and bit-255-set copies of honest key MUST be rejected.
    let honest = X25519SecretKey::generate().expect("x").public_key();
    let mut high_bit = honest.to_bytes();
    high_bit[31] |= 0x80;
    assert_eq!(
        ValidatedX25519PublicKey::try_from(high_bit),
        Err(DualBraidError::InvalidInput)
    );
    let mut p_val = [0xFFu8; 32];
    p_val[0] = 0xED;
    p_val[31] = 0x7F;
    assert_eq!(
        ValidatedX25519PublicKey::try_from(p_val),
        Err(DualBraidError::InvalidInput)
    );

    // Twist point (u = 2 lies on quadratic twist of Curve25519) MUST be rejected.
    let mut twist = [0u8; 32];
    twist[0] = 2;
    assert_eq!(
        ValidatedX25519PublicKey::try_from(twist),
        Err(DualBraidError::InvalidInput)
    );

    // Torsion-mangled point `P + T` (prime-order + order-2 Edwards torsion) MUST be rejected.
    let honest_ed = curve25519_dalek::montgomery::MontgomeryPoint(honest.to_bytes())
        .to_edwards(0)
        .expect("honest to edwards");
    let order2_torsion = curve25519_dalek::edwards::CompressedEdwardsY([
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ])
    .decompress()
    .expect("order2 torsion");
    let mangled_u = (honest_ed + order2_torsion).to_montgomery().to_bytes();
    assert_eq!(
        ValidatedX25519PublicKey::try_from(mangled_u),
        Err(DualBraidError::InvalidInput)
    );

    // 2. NonZeroChainKey rejects all-zero 32 bytes (`TM-014`).
    assert_eq!(
        NonZeroChainKey::try_from([0u8; 32]).expect_err("zero ck rejected"),
        DualBraidError::InvalidInput
    );

    // 3. RespSeenEkRegistry: forged MAC MUST NOT pre-consume EK_pk_I; valid confirm MUST block replay (`TM-013`).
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
    let (_, init_msg) = initiate_handshake(&ik_i, &bundle, b"offer", b"real-msg").expect("init");
    let mut seen_ek = RespSeenEkRegistry::new();

    let mut forged_frame = init_msg.initial_frame.clone();
    let end = forged_frame.len() - 1;
    forged_frame[end] ^= 0x01;
    let p_forged = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
    assert_eq!(
        p_forged
            .confirm_with_replay_registry(&forged_frame, &mut seen_ek)
            .expect_err("forged rejected"),
        DualBraidError::AuthenticationFailed
    );
    assert_eq!(
        seen_ek.len(),
        0,
        "forged MAC must NOT poison RespSeenEkRegistry"
    );

    let p_valid = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
    let (confirmed_bob, pt) = p_valid
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut seen_ek)
        .expect("valid confirm after forged attempt");
    assert_eq!(pt.as_slice(), b"real-msg");
    assert_eq!(seen_ek.len(), 1);

    // Replaying exact same valid initial frame MUST be rejected (`TM-013`).
    let p_replay = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
    assert_eq!(
        p_replay
            .confirm_with_replay_registry(&init_msg.initial_frame, &mut seen_ek)
            .expect_err("replay rejected"),
        DualBraidError::AuthenticationFailed
    );

    // 4. Argon2id + CTX snapshot roundtrip, wrong passphrase, 1-bit tamper, weak-param downgrade (`TM-012`).
    let blob = confirmed_bob
        .export_encrypted_snapshot(b"strong-passphrase-12345")
        .expect("export snapshot");
    assert_eq!(
        ConfirmedSession::import_encrypted_snapshot(&blob, b"wrong-passphrase")
            .expect_err("wrong passphrase"),
        DualBraidError::AuthenticationFailed
    );

    let mut tampered = blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        ConfirmedSession::import_encrypted_snapshot(&tampered, b"strong-passphrase-12345")
            .expect_err("tampered snapshot"),
        DualBraidError::AuthenticationFailed
    );

    // Downgrade Argon2id m_cost below 65,536 KiB floor (bytes 12..16).
    let mut weak_params = blob.clone();
    weak_params[12..16].copy_from_slice(&1024u32.to_be_bytes());
    assert_eq!(
        ConfirmedSession::import_encrypted_snapshot(&weak_params, b"strong-passphrase-12345")
            .expect_err("weak argon2id params"),
        DualBraidError::InvalidInput
    );

    let restored = ConfirmedSession::import_encrypted_snapshot(&blob, b"strong-passphrase-12345")
        .expect("restore snapshot");
    assert_eq!(restored.coordinates(), confirmed_bob.coordinates());
    assert_eq!(restored.session_id(), confirmed_bob.session_id());
}

#[test]
fn def_04_confirmed_session_rejects_init_handshake_frames_without_state_mutation() {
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
        initiate_handshake(&ik_i, &bundle, b"offer-v1.1", b"init-payload").expect("init");
    let pending_r = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");
    let mut seen_ek = RespSeenEkRegistry::new();
    let (mut bob, _) = pending_r
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut seen_ek)
        .expect("bob confirm");
    let (bob_first, _) = bob.send(b"confirm-reply").expect("bob send");
    let (mut alice, _) = pending_i.confirm(&bob_first).expect("alice confirm");

    // ConfirmedSession::recv MUST reject replayed INIT_HANDSHAKE == 1 frames immediately.
    assert_eq!(
        bob.recv(&init_msg.initial_frame),
        Err(DualBraidError::InvalidInput)
    );
    assert_eq!(alice.recv(&bob_first), Err(DualBraidError::InvalidInput));

    // Mutating FLAG_INIT_HANDSHAKE (0x02) on an otherwise valid frame MUST reject without mutating
    // Bob's receiving state so the unmutated frame still decrypts cleanly.
    let (mut probe_frame, _) = alice.send(b"post-init-probe").expect("alice send");
    probe_frame[3] |= 0x02;
    let skips_before = bob.skipped_key_count();
    let coords_before = bob.coordinates();
    assert_eq!(bob.recv(&probe_frame), Err(DualBraidError::InvalidInput));
    assert_eq!(bob.skipped_key_count(), skips_before);
    assert_eq!(bob.coordinates(), coords_before);

    probe_frame[3] &= !0x02;
    let (pt, _) = bob.recv(&probe_frame).expect("bob recv valid frame");
    assert_eq!(pt.as_slice(), b"post-init-probe");
}

#[test]
fn tm_016_outer_header_constant_length_and_starvation_floor_policy() {
    let (mut alice_len, _, _) = establish_pair(ValidatedSuiteId::HQC256, HeaderBudget::B128);

    // Starvation threshold floor enforcement (`SPEC-Sec.4.4`): < 8 rejected for HQC-256, 0 rejected,
    // and u32::MAX (disabling telemetry) rejected.
    assert_eq!(
        alice_len.set_starvation_threshold(0),
        Err(DualBraidError::InvalidInput)
    );
    assert_eq!(
        alice_len.set_starvation_threshold(7),
        Err(DualBraidError::InvalidInput)
    );
    assert_eq!(
        alice_len.set_starvation_threshold(u32::MAX),
        Err(DualBraidError::InvalidInput)
    );
    assert_eq!(alice_len.set_starvation_threshold(8), Ok(()));

    // Equal-length plaintexts produce strictly identical wire frame lengths regardless of braid slot.
    let expected_len =
        OUTER_PREFIX_BYTES + HeaderBudget::B128.as_usize() + HEADER_MAC_BYTES + 16 + CTX_TAG_BYTES;
    for i in 0u8..40 {
        let pt = [i; 16];
        let (frame, _) = alice_len.send(&pt).expect("send");
        assert_eq!(frame.len(), expected_len);
    }

    // OBS-07: drive >= 8 completed Braid-F epochs while suppressing Braid-S completion by dropping
    // odd-indexed Alice -> Bob contention slots (`tick % 2 == 1` carries Braid-S PK chunks while
    // `tick % 2 == 0` carries Braid-F chunks), and assert live `BraidStarvationWarning` emission.
    let (mut alice, mut bob, _) = establish_pair(ValidatedSuiteId::HQC256, HeaderBudget::B256);
    alice.set_starvation_threshold(8).expect("floor 8");
    bob.set_starvation_threshold(8).expect("floor 8");

    let mut saw_warning_alice = false;
    let mut saw_warning_bob = false;
    let mut alice_sent_idx = 0usize;
    for round in 0..160usize {
        // Alice sends 2 frames per round; drop odd-indexed frames while Braid-F < 8 so Braid-S PK
        // (`k_pk = 31`) never reaches reconstruction while Braid-F (`k = 7`) completes >= 8 epochs.
        for _ in 0..2 {
            let (frame, warn_s) = alice.send(b"a-starve").expect("alice send");
            if warn_s == Some(DualBraidError::BraidStarvationWarning) {
                saw_warning_alice = true;
            }
            let deliver = alice_sent_idx.is_multiple_of(2);
            alice_sent_idx += 1;
            if deliver {
                let (_, warn_r) = bob.recv(&frame).expect("bob recv");
                if warn_r == Some(DualBraidError::BraidStarvationWarning) {
                    saw_warning_bob = true;
                }
            }
        }
        // Bob replies with 2 frames per round (all delivered so Braid-F completes smoothly).
        for _ in 0..2 {
            let (frame, warn_s) = bob.send(b"b-starve").expect("bob send");
            if warn_s == Some(DualBraidError::BraidStarvationWarning) {
                saw_warning_bob = true;
            }
            let (_, warn_r) = alice.recv(&frame).expect("alice recv");
            if warn_r == Some(DualBraidError::BraidStarvationWarning) {
                saw_warning_alice = true;
            }
        }
        if saw_warning_alice && saw_warning_bob {
            break;
        }
        let _ = round;
    }

    assert!(
        alice.coordinates().0 >= 8 && bob.coordinates().0 >= 8,
        "expected >= 8 Braid-F epochs under Braid-S suppression, got A={:?} B={:?}",
        alice.coordinates(),
        bob.coordinates()
    );
    assert_eq!(alice.coordinates().1, 0);
    assert_eq!(bob.coordinates().1, 0);
    assert!(alice.fast_epochs_since_backup_heal() >= 8);
    assert!(bob.fast_epochs_since_backup_heal() >= 8);
    assert!(
        saw_warning_alice,
        "expected live BraidStarvationWarning on Alice"
    );
    assert!(
        saw_warning_bob,
        "expected live BraidStarvationWarning on Bob"
    );

    // Release suppression and verify Braid-S heals (`e_S >= 1`) and clears the starvation warning.
    for _ in 0..300usize {
        let (fa, _) = alice.send(b"a-heal").expect("alice heal");
        let _ = bob.recv(&fa).expect("bob recv heal");
        let (fb, _) = bob.send(b"b-heal").expect("bob heal");
        let _ = alice.recv(&fb).expect("alice recv heal");
        if alice.coordinates().1 >= 1 && bob.coordinates().1 >= 1 {
            break;
        }
    }
    assert!(alice.coordinates().1 >= 1 && bob.coordinates().1 >= 1);
    assert!(alice.fast_epochs_since_backup_heal() < 8);
    assert!(bob.fast_epochs_since_backup_heal() < 8);
    let (_, post_warn_a) = alice.send(b"post-heal-a").expect("send");
    let (_, post_warn_b) = bob.send(b"post-heal-b").expect("send");
    assert_eq!(post_warn_a, None);
    assert_eq!(post_warn_b, None);
}

#[test]
fn tm_017_adversarial_5000_frame_flood_zero_panics_and_bounded_ram() {
    let (alice, mut bob, _) = establish_pair(ValidatedSuiteId::HQC256, HeaderBudget::B128);
    let _ = alice;
    let cap = bob.ram_cap_bytes();
    let flood_dh_pk = X25519SecretKey::generate().expect("x").public_key();

    // Feed 5,000 adversarial garbage, truncated, oversized, extreme-epoch, and bit-flipped frames.
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    for i in 0..5_000usize {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let len = match i % 5 {
            0 => (state as usize) % 24,
            1 => OUTER_PREFIX_BYTES + 128 + CTX_TAG_BYTES,
            2 => OUTER_PREFIX_BYTES + 128 + CTX_TAG_BYTES + 64,
            3 => 0,
            _ => ((state >> 16) as usize) % 512,
        };
        let mut frame = vec![0u8; len];
        for (j, b) in frame.iter_mut().enumerate() {
            *b = ((state >> ((j % 8) * 8)) as u8).wrapping_add(j as u8);
        }
        // Inject valid RECORD_VERSION, suite_id, FLAG_FIXED_PAD, and session_id_hash so
        // epoch_chain_id, delta, msg_num, ValidatedX25519PublicKey, and CTX candidate checks run.
        if frame.len() >= OUTER_PREFIX_BYTES {
            frame[0] = 0x01;
            frame[1..3].copy_from_slice(&0x0101u16.to_be_bytes());
            frame[3] = 0x01;
            frame[4..12].copy_from_slice(&bob.session_id()[..8]);
            if i % 3 == 0 {
                frame[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
                frame[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
                frame[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
            } else if i % 3 == 1 {
                frame[12..16].copy_from_slice(&0u32.to_be_bytes());
                frame[16..20].copy_from_slice(&(u32::MAX - 1).to_be_bytes());
            } else {
                frame[12..16].copy_from_slice(&0u32.to_be_bytes());
                frame[16..20].copy_from_slice(&(((i as u32) % 4) + 1).to_be_bytes());
                frame[24..56].copy_from_slice(flood_dh_pk.as_bytes());
            }
        }
        let res = bob.recv(&frame);
        assert!(res.is_err());
        assert!(bob.ram_usage_bytes() <= cap);
    }
}

#[test]
fn tm_018_dudect_welch_timing_sanity() {
    // Welch's t-test timing sanity across interleaved fixed vs varied inputs on CT kernels
    // (using outer batching to keep overhead above OS timer resolution on Windows).
    const SAMPLES: usize = 200;
    const ITERS_PER_SAMPLE: usize = 256;

    // Kernel A: hqc_rm_decode_ct (all-zero vs high-Hamming-weight codeword).
    let cw_a = RmCodewordHqc256 {
        blocks: [[0u64, 0u64]; 5],
    };
    let cw_b = RmCodewordHqc256 {
        blocks: [[0xA55A_3CC3_F00F_9669u64, 0x5AA5_C33C_0FF0_6996u64]; 5],
    };
    let mut t_a = Vec::with_capacity(SAMPLES);
    let mut t_b = Vec::with_capacity(SAMPLES);
    let mut sink = 0u8;
    for s in 0..SAMPLES {
        let start_a = Instant::now();
        for _ in 0..ITERS_PER_SAMPLE {
            sink ^= hqc_rm_decode_ct(core::hint::black_box(&cw_a));
        }
        t_a.push(start_a.elapsed().as_nanos() as f64);

        let start_b = Instant::now();
        for _ in 0..ITERS_PER_SAMPLE {
            sink ^= hqc_rm_decode_ct(core::hint::black_box(&cw_b));
        }
        t_b.push(start_b.elapsed().as_nanos() as f64);
        let _ = s;
    }
    core::hint::black_box(sink);

    // Trim top 5% OS scheduler jitter spikes before Welch's t-statistic computation.
    let welch_t = |mut xs: Vec<f64>, mut ys: Vec<f64>| -> f64 {
        xs.sort_by(|a, b| a.total_cmp(b));
        ys.sort_by(|a, b| a.total_cmp(b));
        let keep = (xs.len() * 90) / 100;
        let xs = &xs[..keep];
        let ys = &ys[..keep];
        let n = keep as f64;
        let mean_x = xs.iter().sum::<f64>() / n;
        let mean_y = ys.iter().sum::<f64>() / n;
        let var_x = xs.iter().map(|v| (v - mean_x).powi(2)).sum::<f64>() / (n - 1.0);
        let var_y = ys.iter().map(|v| (v - mean_y).powi(2)).sum::<f64>() / (n - 1.0);
        let denom = ((var_x / n) + (var_y / n)).sqrt();
        if denom == 0.0 {
            0.0
        } else {
            (mean_x - mean_y).abs() / denom
        }
    };

    let t_rm = welch_t(t_a, t_b);
    // On shared desktop Windows OS, allow generous threshold 10.0 to avoid spurious CI flakes
    // while immediately flagging any real branch-dependent timing discrepancy (t >> 50).
    assert!(
        t_rm < 10.0,
        "hqc_rm_decode_single_ct timing anomaly: Welch |t| = {t_rm:.2}"
    );

    // Kernel B: gf16_mul_ct (0x0000 vs 0xFFFF) and fo_verify_and_select_ct (equal vs first-byte mismatch).
    let ct_orig = [0x5Au8; 1568];
    let mut ct_diff0 = ct_orig;
    ct_diff0[0] ^= 0x01;
    let k1 = [0x11u8; 32];
    let k2 = [0x22u8; 32];
    let mut f_a = Vec::with_capacity(SAMPLES);
    let mut f_b = Vec::with_capacity(SAMPLES);
    let mut sink2 = 0u16;
    for _ in 0..SAMPLES {
        let s1 = Instant::now();
        for _ in 0..ITERS_PER_SAMPLE {
            sink2 ^= gf16_mul_ct(core::hint::black_box(0x0000), core::hint::black_box(0x0000));
            let r = fo_verify_and_select_ct(
                core::hint::black_box(&ct_orig),
                core::hint::black_box(&ct_orig),
                &k1,
                &k2,
            );
            sink2 ^= u16::from(r[0]);
        }
        f_a.push(s1.elapsed().as_nanos() as f64);

        let s2 = Instant::now();
        for _ in 0..ITERS_PER_SAMPLE {
            sink2 ^= gf16_mul_ct(core::hint::black_box(0xFFFF), core::hint::black_box(0xFFFF));
            let r = fo_verify_and_select_ct(
                core::hint::black_box(&ct_orig),
                core::hint::black_box(&ct_diff0),
                &k1,
                &k2,
            );
            sink2 ^= u16::from(r[0]);
        }
        f_b.push(s2.elapsed().as_nanos() as f64);
    }
    core::hint::black_box(sink2);
    let t_fo = welch_t(f_a, f_b);
    assert!(t_fo < 10.0, "gf16/FO timing anomaly: Welch |t| = {t_fo:.2}");
}
