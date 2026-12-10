//! Cross-crate Known Answer Tests (KATs), GF(2^16) Cauchy MDS verification, 13-label KDF golden
//! vectors matching `proofs/test_proverif_suite.py`, and full end-to-end multi-epoch `DualBraid`
//! v1.1 sessions under simulated packet loss and burst reordering (`DEC-014`, `SPEC-Sec.1..11`).

use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::efrodo1344;
use dualbraid_core::gf16::{decode_chunks_gf16, encode_chunk_gf16, gf16_inv_ct, gf16_mul_ct};
use dualbraid_core::hqc256;
use dualbraid_core::kdf::{
    InitCombinerInputs, derive_cf_step, derive_cf_use, derive_combine, derive_cs_step,
    derive_cs_use, derive_ctx_tag, derive_epoch_salt, derive_handshake_transcript_hash,
    derive_init, derive_rk_f, derive_rk_s, derive_sid, kdf_ck,
};
use dualbraid_core::mlkem;
use dualbraid_core::session::{
    IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyPrivate, SignedPreKeyPair,
    accept_handshake, initiate_handshake,
};
use dualbraid_core::types::{
    BackupKemSeed, EFRODO1344_CT_BYTES, EFRODO1344_PK_BYTES, HQC256_CT_BYTES, HQC256_PK_BYTES,
    HeaderBudget, MLKEM1024_CT_BYTES, MLKEM1024_PK_BYTES, MessageKey, MlKem1024Seed,
    NonZeroChainKey, ValidatedSuiteId, ValidatedX25519PublicKey, X25519SecretKey,
};

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("valid hex");
    assert_eq!(bytes.len(), 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn public_api_os_csprng_kem_roundtrip_all_three_kems() {
    // Verify production OS-CSPRNG public APIs for ML-KEM-1024, HQC-256, and eFrodoKEM-1344.
    let ml_seed = MlKem1024Seed::generate().expect("mlkem seed");
    let ml_pk = mlkem::derive_public_key(&ml_seed);
    assert_eq!(ml_pk.len(), MLKEM1024_PK_BYTES);
    let (ml_ct, ml_ss_enc) = mlkem::encapsulate(&ml_pk).expect("mlkem encaps");
    assert_eq!(ml_ct.len(), MLKEM1024_CT_BYTES);
    let ml_ss_dec = mlkem::decapsulate(&ml_seed, &ml_ct).expect("mlkem decaps");
    assert_eq!(ml_ss_enc.as_slice(), ml_ss_dec.as_slice());

    let hqc_seed = BackupKemSeed::generate().expect("hqc seed");
    let hqc_pk = hqc256::derive_public_key(&hqc_seed);
    assert_eq!(hqc_pk.len(), HQC256_PK_BYTES);
    let (hqc_ct, hqc_ss_enc) = hqc256::encapsulate(&*hqc_pk).expect("hqc encaps");
    assert_eq!(hqc_ct.len(), HQC256_CT_BYTES);
    let hqc_ss_dec = hqc256::decapsulate(&hqc_seed, &*hqc_ct).expect("hqc decaps");
    assert_eq!(hqc_ss_enc.as_slice(), hqc_ss_dec.as_slice());

    let frodo_seed = BackupKemSeed::generate().expect("efrodo seed");
    let frodo_pk = efrodo1344::derive_public_key(&frodo_seed);
    assert_eq!(frodo_pk.len(), EFRODO1344_PK_BYTES);
    let (frodo_ct, frodo_ss_enc) = efrodo1344::encapsulate(&*frodo_pk).expect("efrodo encaps");
    assert_eq!(frodo_ct.len(), EFRODO1344_CT_BYTES);
    let frodo_ss_dec = efrodo1344::decapsulate(&frodo_seed, &*frodo_ct).expect("efrodo decaps");
    assert_eq!(frodo_ss_enc.as_slice(), frodo_ss_dec.as_slice());
}

#[test]
fn gf16_field_axioms_and_cauchy_mds_roundtrip_all_budgets_including_max_k() {
    // Field axioms on boundary and sampled elements.
    assert_eq!(gf16_inv_ct(0), 0);
    assert_eq!(gf16_inv_ct(1), 1);
    for a in [1u16, 2, 3, 0x00FF, 0x100B, 0x8000, 0xACE1, 0xFFFF] {
        let inv = gf16_inv_ct(a);
        assert_eq!(gf16_mul_ct(a, inv), 1, "inverse axiom failed for {a:#06x}");
        assert_eq!(gf16_mul_ct(inv, a), 1);
        assert_eq!(gf16_mul_ct(a, 0), 0);
        assert_eq!(gf16_mul_ct(0, a), 0);
    }
    let (a, b, c) = (0x53A9u16, 0xC117u16, 0x9F04u16);
    assert_eq!(gf16_mul_ct(a, b ^ c), gf16_mul_ct(a, b) ^ gf16_mul_ct(a, c));

    // Exhaustive roundtrip across systematic, pure-parity, and mixed subsets.
    for (obj_len, budget) in [
        (MLKEM1024_PK_BYTES, HeaderBudget::B64),
        (MLKEM1024_PK_BYTES, HeaderBudget::B128),
        (MLKEM1024_PK_BYTES, HeaderBudget::B256),
        (HQC256_CT_BYTES, HeaderBudget::B128),
        (HQC256_CT_BYTES, HeaderBudget::B256),
        (HQC256_CT_BYTES, HeaderBudget::B64), // k = 328 > 255
        (EFRODO1344_CT_BYTES, HeaderBudget::B256),
        (EFRODO1344_CT_BYTES, HeaderBudget::B64), // k = 492 > 255
    ] {
        let w = budget.payload_bytes();
        let data: Vec<u8> = (0..obj_len)
            .map(|i| ((i.wrapping_mul(131)) ^ (i >> 3)) as u8)
            .collect();
        let expected_k = budget.k_for_object_bytes(obj_len);

        // Mixed subset: drop every 3rd systematic chunk and replace with Cauchy parity chunks.
        let mut owned: Vec<(u16, Vec<u8>)> = Vec::with_capacity(usize::from(expected_k));
        let mut next_parity = expected_k;
        for idx in 0..expected_k {
            let chosen = if idx % 3 == 0 {
                let p = next_parity;
                next_parity += 1;
                p
            } else {
                idx
            };
            let (k_out, payload) = encode_chunk_gf16(&data, w, chosen).expect("encode");
            assert_eq!(k_out, expected_k);
            owned.push((chosen, payload));
        }
        let refs: Vec<(u16, &[u8])> = owned.iter().map(|(i, b)| (*i, b.as_slice())).collect();
        let recovered = decode_chunks_gf16(&refs, expected_k, obj_len, w).expect("decode");
        assert_eq!(recovered, data);
    }

    // Pure-parity subset (zero systematic chunks!) for ML-KEM-1024 at 128 B (k = 15).
    let w = HeaderBudget::B128.payload_bytes();
    let data: Vec<u8> = (0..MLKEM1024_PK_BYTES).map(|i| (i * 7 + 3) as u8).collect();
    let k = HeaderBudget::B128.k_for_object_bytes(MLKEM1024_PK_BYTES);
    let mut parity_only = Vec::new();
    for offset in 0..k {
        let idx = k + offset * 2 + 5;
        let (_, payload) = encode_chunk_gf16(&data, w, idx).expect("parity encode");
        parity_only.push((idx, payload));
    }
    let refs: Vec<(u16, &[u8])> = parity_only
        .iter()
        .map(|(i, b)| (*i, b.as_slice()))
        .collect();
    let recovered = decode_chunks_gf16(&refs, k, data.len(), w).expect("pure-parity decode");
    assert_eq!(recovered, data);
}

#[test]
fn kdf_13_labels_match_python_proverif_reference_golden_vectors() {
    let suite = ValidatedSuiteId::HQC256;
    let sid = [0x11u8; 32];
    let es = [0x22u8; 32];
    let ss1 = [0x33u8; 32];
    let ss2 = [0x44u8; 32];
    let tx = [0x55u8; 32];
    let rk0 = [0x66u8; 32];
    let cf = [0x77u8; 32];
    let cs = [0x88u8; 32];
    let ck = NonZeroChainKey::try_from([0x99u8; 32]).expect("non-zero ck");
    let mk = [0xAAu8; 32];
    let nonce = [0xBBu8; 24];

    let (rk_f_next, cf_root_next) = derive_rk_f(suite, &sid, 3, &rk0, &es, &ss1, &ss2, &tx);
    assert_eq!(
        *rk_f_next,
        decode_hex_32("3dfbcaa43f8457880ad9cdc52549f45a9044a67bb5cdea58ad63925899f605fe")
    );
    assert_eq!(
        *cf_root_next,
        decode_hex_32("908d6b757c19ec572af035ab54b1de98e9ba25b991e4bbf40d54e0a09eca247e")
    );

    let (rk_s_next, cs_root_next) = derive_rk_s(suite, &sid, 2, &rk0, &es, &ss1, &tx);
    assert_eq!(
        *rk_s_next,
        decode_hex_32("5e2e5b2e9b7ead7a9fe701274f43631525b4495e90a10be4dca2726aaff986de")
    );
    assert_eq!(
        *cs_root_next,
        decode_hex_32("1fa11bb91a29d9098182edb1f05e7aa720a2e8550de882dd12e302c229eb4555")
    );

    assert_eq!(
        *derive_cf_use(suite, &sid, 3, 2, &cf),
        decode_hex_32("71b10561c7bee46a32bddd52af2d667bb5e1602d8ecb072dc2f39b6cd7ba77f4")
    );
    assert_eq!(
        *derive_cf_step(suite, &sid, 3, 2, &cf),
        decode_hex_32("83d8ea7787f2651a76070cc89a7687861c5047f4ccc1c308d989999b587f96b8")
    );
    assert_eq!(
        *derive_cs_use(suite, &sid, 2, 3, &cs),
        decode_hex_32("ecdb54ac436e6ba057a017079a452a277a64b6a17c5c74f97f2879b3cd42f8ae")
    );
    assert_eq!(
        *derive_cs_step(suite, &sid, 2, 3, &cs),
        decode_hex_32("674c43414d2b72fa3b3dfab469e042ddde76c3034daafccfc81ecf76b6ed85cb")
    );

    let comb = derive_combine(suite, &sid, 3, 2, &cf, &cs).expect("combine");
    assert_eq!(
        *comb.ck_i2r.as_bytes(),
        decode_hex_32("11ef90ade71ac7d6ab97690ebc9a756ef930bc93c6ebbd4d58702fa3be101833")
    );
    assert_eq!(
        *comb.ck_r2i.as_bytes(),
        decode_hex_32("616a2f0f2491aa311923573e23840d3d35f2f8eb0907b9c7cb9d6c883cb3fa1e")
    );
    assert_eq!(
        *comb.hk_i2r.as_bytes(),
        decode_hex_32("4e44ecb7ab3b59b78282dc4d2793f4314d07c7156b54970c5d2ee9b61a3806e8")
    );
    assert_eq!(
        *comb.hk_r2i.as_bytes(),
        decode_hex_32("16f69a618baf7f0b20faec6f8a6a5e712c8d59992b4a1517187afd5aa7a92f1f")
    );
    assert_eq!(
        *comb.hpk_i2r.as_bytes(),
        decode_hex_32("2e5433875fedbc62976d3c225675d8449923189d9ce7b6bd706ad0ecf8eded4d")
    );
    assert_eq!(
        *comb.hpk_r2i.as_bytes(),
        decode_hex_32("748d4cd770f113f05284c50343e3505c8caa4c8aeae105f73c33eea52a5c0aef")
    );

    let (ck_next, mk_out) = kdf_ck(suite, &sid, 1, 3, 2, 7, &ck).expect("kdf_ck");
    assert_eq!(
        *ck_next.as_bytes(),
        decode_hex_32("dfde35336c227668b29ca4157e70e7b30c1ba1665668763700f81c9c4e0da4bd")
    );
    let expected_mk =
        decode_hex_32("99725d122047ec991e726ef35d7393fbefca1611f49edfe7119f638454aba50e");
    let (ct_from_kdf, tag_from_kdf) =
        seal_ctx(suite, &sid, mk_out, &nonce, b"mk-check", b"payload").expect("seal mk_out");
    let (ct_from_exp, tag_from_exp) = seal_ctx(
        suite,
        &sid,
        MessageKey::from_bytes(expected_mk),
        &nonce,
        b"mk-check",
        b"payload",
    )
    .expect("seal expected_mk");
    assert_eq!(ct_from_kdf, ct_from_exp);
    assert_eq!(tag_from_kdf, tag_from_exp);

    assert_eq!(
        derive_ctx_tag(suite, &sid, &mk, &nonce, b"ad-sample", &[0xCC; 16]),
        decode_hex_32("0ee3b7078bc4fd3dfe612a5f9a000cef0390545770adfc3a0faffd73ae254301")
    );

    // Exercise remaining domain labels (Transcript, SID, Salt, Init) and AEAD CTX seal/open.
    let sk_a = X25519SecretKey::generate().expect("x25519");
    let sk_b = X25519SecretKey::generate().expect("x25519");
    let sk_c = X25519SecretKey::generate().expect("x25519");
    let pk_a: ValidatedX25519PublicKey = sk_a.public_key();
    let pk_b: ValidatedX25519PublicKey = sk_b.public_key();
    let pk_c: ValidatedX25519PublicKey = sk_c.public_key();
    let tx_h = derive_handshake_transcript_hash(suite, &pk_a, &pk_b, &pk_c, b"offer", b"select");
    let sid_new = derive_sid(suite, &tx_h);
    let esalt = derive_epoch_salt(suite, &sid_new, &[0x42; 32], 0x01, 0, &[0x7E; 64]);
    let init = derive_init(&InitCombinerInputs {
        suite_id: suite,
        sid: &sid_new,
        handshake_transcript_hash: &tx_h,
        session_salt_256: &esalt,
        dh1: &[0x10; 32],
        ik_pk_i: &pk_a,
        spk_pk_r: &pk_c,
        dh2: &[0x20; 32],
        ek_pk_i: &pk_a,
        ik_pk_r: &pk_b,
        dh3: &[0x30; 32],
        ss_mlkem: &[0x40; 32],
        ct_mlkem: &[0x41; 64],
        pk_mlkem: &[0x42; 64],
        ss_backup: &[0x50; 32],
        ct_backup: &[0x51; 64],
        pk_backup: &[0x52; 64],
    });
    assert_ne!(*init.rk_f0, *init.rk_s0);
    assert_ne!(*init.cf_root0, *init.cs_root0);

    let (ct, tag) = seal_ctx(
        suite,
        &sid,
        MessageKey::from_bytes(mk),
        &nonce,
        b"ctx-ad",
        b"ctx-pt",
    )
    .expect("seal_ctx");
    let pt = open_ctx(
        suite,
        &sid,
        MessageKey::from_bytes(mk),
        &nonce,
        b"ctx-ad",
        &ct,
        &tag,
    )
    .expect("open_ctx");
    assert_eq!(pt.as_slice(), b"ctx-pt");
}

fn run_multi_epoch_session_test(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
    max_rounds: usize,
) {
    let ik_i = IdentityKeyPair::generate().expect("ik_i");
    let ik_r = IdentityKeyPair::generate().expect("ik_r");
    let spk_r = SignedPreKeyPair::generate().expect("spk_r");
    let (bundle, priv_r) =
        ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r).expect("bundle");

    let offered = b"dualbraid-v1.1-offer:0x0101,0x0102";
    let (pending_i, init_msg) =
        initiate_handshake(&ik_i, &bundle, offered, b"hello-init").expect("initiate");
    let pending_r = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg).expect("accept");

    let mut seen_ek = RespSeenEkRegistry::new();
    let (mut bob, init_pt) = pending_r
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut seen_ek)
        .expect("bob confirm");
    assert_eq!(init_pt.as_slice(), b"hello-init");

    // Responder sends first reply to confirm Initiator.
    let (bob_first, _) = bob.send(b"hello-confirm").expect("bob send confirm");
    let (mut alice, conf_pt) = pending_i.confirm(&bob_first).expect("alice confirm");
    assert_eq!(conf_pt.as_slice(), b"hello-confirm");

    // Drive bidirectional traffic with deterministic 10% packet drop + burst reordering.
    let mut step = 0usize;
    while step < max_rounds {
        let (af, as_e) = alice.coordinates();
        let (bf, bs_e) = bob.coordinates();
        if af >= 2 && bf >= 2 && as_e >= 1 && bs_e >= 1 {
            break;
        }

        // Alice sends a 2-message burst (reordered on every 5th round, 10% drop on 10th round).
        let msg_a1 = format!("alice-{step}-a");
        let msg_a2 = format!("alice-{step}-b");
        let (f_a1, _) = alice.send(msg_a1.as_bytes()).expect("alice send 1");
        let (f_a2, _) = alice.send(msg_a2.as_bytes()).expect("alice send 2");

        if step % 10 != 3 {
            if step.is_multiple_of(5) {
                let (pt2, _) = bob.recv(&f_a2).expect("bob recv reordered 2");
                assert_eq!(pt2.as_slice(), msg_a2.as_bytes());
                let (pt1, _) = bob.recv(&f_a1).expect("bob recv reordered 1");
                assert_eq!(pt1.as_slice(), msg_a1.as_bytes());
            } else {
                let (pt1, _) = bob.recv(&f_a1).expect("bob recv 1");
                assert_eq!(pt1.as_slice(), msg_a1.as_bytes());
                let (pt2, _) = bob.recv(&f_a2).expect("bob recv 2");
                assert_eq!(pt2.as_slice(), msg_a2.as_bytes());
            }
        } else {
            // Drop f_a1 (10% packet loss), deliver only f_a2!
            let (pt2, _) = bob.recv(&f_a2).expect("bob recv after drop");
            assert_eq!(pt2.as_slice(), msg_a2.as_bytes());
        }

        // Bob replies with a 2-message burst (with symmetric loss/reordering).
        let msg_b1 = format!("bob-{step}-a");
        let msg_b2 = format!("bob-{step}-b");
        let (f_b1, _) = bob.send(msg_b1.as_bytes()).expect("bob send 1");
        let (f_b2, _) = bob.send(msg_b2.as_bytes()).expect("bob send 2");

        if step % 11 != 4 {
            if step.is_multiple_of(6) {
                let (pt2, _) = alice.recv(&f_b2).expect("alice recv reordered 2");
                assert_eq!(pt2.as_slice(), msg_b2.as_bytes());
                let (pt1, _) = alice.recv(&f_b1).expect("alice recv reordered 1");
                assert_eq!(pt1.as_slice(), msg_b1.as_bytes());
            } else {
                let (pt1, _) = alice.recv(&f_b1).expect("alice recv 1");
                assert_eq!(pt1.as_slice(), msg_b1.as_bytes());
                let (pt2, _) = alice.recv(&f_b2).expect("alice recv 2");
                assert_eq!(pt2.as_slice(), msg_b2.as_bytes());
            }
        } else {
            let (pt2, _) = alice.recv(&f_b2).expect("alice recv after drop");
            assert_eq!(pt2.as_slice(), msg_b2.as_bytes());
        }

        assert!(alice.ram_usage_bytes() <= alice.ram_cap_bytes());
        assert!(bob.ram_usage_bytes() <= bob.ram_cap_bytes());
        step += 1;
    }

    let (af, as_e) = alice.coordinates();
    let (bf, bs_e) = bob.coordinates();
    assert!(
        af >= 2 && bf >= 2,
        "expected Braid-F >= 2, got A={af} B={bf}"
    );
    assert!(
        as_e >= 1 && bs_e >= 1,
        "expected Braid-S >= 1, got A={as_e} B={bs_e}"
    );
}

#[test]
fn end_to_end_multi_epoch_hqc256_b128_and_b256_with_loss_and_reordering() {
    run_multi_epoch_session_test(ValidatedSuiteId::HQC256, HeaderBudget::B256, 300);
    run_multi_epoch_session_test(ValidatedSuiteId::HQC256, HeaderBudget::B128, 600);
}

#[test]
fn end_to_end_multi_epoch_efrodo1344_b256_with_loss_and_reordering() {
    run_multi_epoch_session_test(ValidatedSuiteId::EFRODO1344, HeaderBudget::B256, 500);
}
