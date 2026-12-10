//! Crate-internal deterministic oracle Known Answer Tests (`#[cfg(test)]` only) and `BraidState`
//! `RECV_CT` boundary verification (`DEF-02`, `OBS-03`).
//!
//! Keeps deterministic encapsulation (`encapsulate_deterministic`), raw 80-byte Frodo seed hooks,
//! and raw secret seed constructors (`from_seed_bytes`) strictly inside `#[cfg(test)]` /
//! `pub(crate)` while maintaining 100% byte-for-byte parity verification against independent
//! community crates (`ml-kem 0.3.4`, `hqc-kem 0.1.0-rc.0`, and `frodo-kem-rs 0.10.0`).

extern crate alloc;

use alloc::vec::Vec;

use frodo_kem_rs::hazmat::{EphemeralFrodoKem1344Shake, Kem as FrodoKemTrait};
use ml_kem::kem::{Decapsulate as MlKemDecapsulate, KeyExport as MlKemKeyExport};

use crate::braid::{BraidKind, BraidPhase, BraidState, ChunkIngestOutcome};
use crate::efrodo1344;
use crate::gf16::encode_chunk_gf16;
use crate::hqc256;
use crate::mlkem;
use crate::types::{
    AckWatermark, AuthenticatedChunkHeader, BackupKemSeed, BraidId, ChunkPhase,
    EFRODO1344_CT_BYTES, EFRODO1344_PK_BYTES, HQC256_CT_BYTES, HQC256_PK_BYTES, HeaderBudget,
    MLKEM1024_CT_BYTES, MLKEM1024_PK_BYTES, MlKem1024Seed, ValidatedSuiteId, X25519SecretKey,
};

#[test]
fn ml_kem_1024_matches_rustcrypto_ml_kem_oracle_byte_for_byte() {
    for round in 0u8..3 {
        let mut seed_bytes = [0u8; 64];
        for (i, b) in seed_bytes.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(17)).wrapping_add(round.wrapping_mul(31));
        }
        let mut encaps_rand = [0u8; 32];
        for (i, b) in encaps_rand.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(29)).wrapping_add(round.wrapping_mul(13));
        }

        let seed = MlKem1024Seed::from_seed_bytes(seed_bytes);
        let pk_ours = mlkem::derive_public_key(&seed);
        assert_eq!(pk_ours.len(), MLKEM1024_PK_BYTES);

        let oracle_dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(seed_bytes.into());
        let oracle_ek = oracle_dk.encapsulation_key();
        let pk_oracle = oracle_ek.to_bytes();
        assert_eq!(pk_ours.as_slice(), pk_oracle.as_slice());

        let (ct_ours, ss_ours) =
            mlkem::encapsulate_deterministic(&pk_ours, &encaps_rand).expect("ours encaps");
        let (ct_oracle, ss_oracle) = oracle_ek.encapsulate_deterministic(&encaps_rand.into());
        assert_eq!(ct_ours.len(), MLKEM1024_CT_BYTES);
        assert_eq!(ct_ours.as_slice(), ct_oracle.as_slice());
        assert_eq!(ss_ours.as_slice(), ss_oracle.as_slice());

        let ss_dec_ours = mlkem::decapsulate(&seed, &ct_ours).expect("ours decaps");
        let ss_dec_oracle = oracle_dk.decapsulate(&ct_oracle);
        assert_eq!(ss_dec_ours.as_slice(), ss_ours.as_slice());
        assert_eq!(ss_dec_ours.as_slice(), ss_dec_oracle.as_slice());

        let mut ct_bad = ct_ours;
        ct_bad[round as usize * 313] ^= 0x01;
        let ss_rej_ours = mlkem::decapsulate(&seed, &ct_bad).expect("ours implicit reject");
        let ss_rej_oracle = oracle_dk.decapsulate(&ct_bad.into());
        assert_ne!(ss_rej_ours.as_slice(), ss_ours.as_slice());
        assert_eq!(ss_rej_ours.as_slice(), ss_rej_oracle.as_slice());
    }
}

#[test]
fn hqc256_matches_hqc_kem_oracle_byte_for_byte() {
    for round in 0u8..3 {
        let mut seed_bytes = [0u8; 32];
        for (i, b) in seed_bytes.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(23)).wrapping_add(round.wrapping_mul(41));
        }
        let mut msg = [0u8; 32];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(11)).wrapping_add(round.wrapping_mul(7) + 1);
        }
        let mut salt = [0u8; 16];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(19)).wrapping_add(round.wrapping_mul(5) + 3);
        }

        let seed = BackupKemSeed::from_seed_bytes(seed_bytes);
        let pk_ours = hqc256::derive_public_key(&seed);
        assert_eq!(pk_ours.len(), HQC256_PK_BYTES);

        let (ek_oracle, dk_oracle) = hqc_kem::Hqc256::generate_key_deterministic(&seed_bytes);
        assert_eq!(pk_ours.as_slice(), ek_oracle.as_ref());

        let (ct_ours, ss_ours) =
            hqc256::encapsulate_deterministic(&*pk_ours, &msg, &salt).expect("ours hqc encaps");
        let (ct_oracle, ss_oracle) = ek_oracle
            .encapsulate_deterministic(&msg, &salt)
            .expect("oracle hqc encaps");
        assert_eq!(ct_ours.len(), HQC256_CT_BYTES);
        assert_eq!(ct_ours.as_slice(), ct_oracle.as_ref());
        assert_eq!(ss_ours.as_slice(), ss_oracle.as_ref());

        let ss_dec_ours = hqc256::decapsulate(&seed, &*ct_ours).expect("ours hqc decaps");
        let ss_dec_oracle = dk_oracle.decapsulate(&ct_oracle);
        assert_eq!(ss_dec_ours.as_slice(), ss_ours.as_slice());
        assert_eq!(ss_dec_ours.as_slice(), ss_dec_oracle.as_ref());

        for offset in [0usize, 7204, 7205, 14404, 14405, 14420] {
            let mut ct_bad = ct_ours.clone();
            ct_bad[offset] ^= 0x01;
            let ss_rej_ours = hqc256::decapsulate(&seed, &*ct_bad).expect("ours hqc rej");
            let ct_bad_oracle =
                hqc_kem::hqc256::Ciphertext::try_from(ct_bad.as_slice()).expect("oracle ct");
            let ss_rej_oracle = dk_oracle.decapsulate(&ct_bad_oracle);
            assert_ne!(ss_rej_ours.as_slice(), ss_ours.as_slice());
            assert_eq!(ss_rej_ours.as_slice(), ss_rej_oracle.as_ref());
        }
    }
}

#[test]
fn efrodo1344_matches_frodo_kem_rs_oracle_byte_for_byte() {
    let oracle = EphemeralFrodoKem1344Shake::default();
    for round in 0u8..2 {
        let mut seed80 = [0u8; efrodo1344::EFRODO1344_NATIVE_SEED_BYTES];
        for (i, b) in seed80.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(37)).wrapping_add(round.wrapping_mul(53));
        }
        let mut mu = [0u8; efrodo1344::EFRODO1344_MU_BYTES];
        for (i, b) in mu.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(13)).wrapping_add(round.wrapping_mul(17) + 9);
        }

        let pk_ours = efrodo1344::derive_public_key_from_80b_seed(&seed80);
        assert_eq!(pk_ours.len(), EFRODO1344_PK_BYTES);

        let mut oracle_seed_copy = seed80;
        let (ek_oracle, dk_oracle) = oracle.generate_keypair_from_seed(&mut oracle_seed_copy);
        assert_eq!(pk_ours.as_slice(), ek_oracle.as_ref());

        let (ct_ours, ss_ours) =
            efrodo1344::encapsulate_deterministic(&*pk_ours, &mu).expect("ours efrodo encaps");
        let (ct_oracle, ss_oracle) = oracle.encapsulate(&ek_oracle, &mu, &[]);
        assert_eq!(ct_ours.len(), EFRODO1344_CT_BYTES);
        assert_eq!(ct_ours.as_slice(), ct_oracle.as_ref());
        assert_eq!(ss_ours.as_slice(), ss_oracle.as_ref());

        let ss_dec_ours =
            efrodo1344::decapsulate_from_80b_seed(&seed80, &*ct_ours).expect("ours efrodo decaps");
        let (ss_dec_oracle, _) = oracle.decapsulate(&dk_oracle, &ct_oracle);
        assert_eq!(ss_dec_ours.as_slice(), ss_ours.as_slice());
        assert_eq!(ss_dec_ours.as_slice(), ss_dec_oracle.as_ref());

        for offset in [0usize, 10_751, 21_503, 21_504, 21_631] {
            let mut ct_bad = ct_ours.clone();
            ct_bad[offset] ^= 0x01;
            let ss_rej_ours =
                efrodo1344::decapsulate_from_80b_seed(&seed80, &*ct_bad).expect("ours efrodo rej");
            let ct_bad_ref =
                frodo_kem_rs::hazmat::CiphertextRef::<EphemeralFrodoKem1344Shake>::from_slice(
                    ct_bad.as_slice(),
                )
                .expect("oracle ct ref");
            let (ss_rej_oracle, _) = oracle.decapsulate(&dk_oracle, ct_bad_ref);
            assert_ne!(ss_rej_ours.as_slice(), ss_ours.as_slice());
            assert_eq!(ss_rej_ours.as_slice(), ss_rej_oracle.as_ref());
        }
    }

    let seed32 = BackupKemSeed::from_seed_bytes([0x4Bu8; 32]);
    let pk32 = efrodo1344::derive_public_key(&seed32);
    let (ct32, ss32_enc) = efrodo1344::encapsulate(&*pk32).expect("encaps");
    let ss32_dec = efrodo1344::decapsulate(&seed32, &*ct32).expect("decaps");
    assert_eq!(ss32_enc.as_slice(), ss32_dec.as_slice());
}

#[test]
fn obs_03_recv_ct_final_chunk_on_4k_message_completes_and_stall_after_4k_resyncs() {
    let suite = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B256;
    let peer_dh = X25519SecretKey::generate().expect("x").public_key();
    let sid = [0x11u8; 32];
    let salt = [0x22u8; 32];
    let rk_f = [0x33u8; 32];

    // Generator (`peer_id = 0`) at `wire_epoch_b = 0` in `RECV_CT` (`k_ct = 7` at `B256`).
    let mut braid = BraidState::new(0, BraidKind::Fast, suite, budget, Some(peer_dh)).expect("b");
    let ml_pk = mlkem::derive_public_key(braid.active_sk_seed_f.as_ref().expect("seed"));
    let (ct_ml, _) = mlkem::encapsulate(&ml_pk).expect("encaps");
    braid.phase = BraidPhase::RecvCt;
    braid.send_buf.clear();

    let k_ct = braid.k_ct();
    let max_msgs = 4u32 * u32::from(k_ct);
    let w = budget.payload_bytes();

    // Pre-encode all `k_ct` systematic chunks of `ct_ml`.
    let chunks: Vec<(u16, Vec<u8>)> = (0..k_ct)
        .map(|idx| {
            let (_, payload) = encode_chunk_gf16(&ct_ml, w, idx).expect("encode");
            (idx, payload)
        })
        .collect();

    // Deliver first `k_ct - 1` chunks and advance `recv_ct_peer_msgs_since_enter` to `4 * k_ct - 1`.
    for &(idx, ref payload) in &chunks[..(usize::from(k_ct) - 1)] {
        let hdr = AuthenticatedChunkHeader {
            braid_id: BraidId::BraidF,
            phase: ChunkPhase::Ct,
            epoch_id: 0,
            chunk_index: idx,
            k_chunks: k_ct,
            object_bytes: MLKEM1024_CT_BYTES as u16,
            ack_a: AckWatermark::NONE,
            ack_b: AckWatermark::NONE,
            resync_req_a: false,
            resync_req_b: false,
        };
        let out = braid
            .ingest_chunk(&hdr, payload, peer_dh, &sid, &salt, &rk_f, 0)
            .expect("ingest");
        assert!(matches!(out, ChunkIngestOutcome::BufferedOrIgnored));
        braid.check_recv_ct_stall_resync();
    }
    while braid.recv_ct_peer_msgs_since_enter < max_msgs - 1 {
        braid.check_recv_ct_stall_resync();
    }
    assert_eq!(braid.phase, BraidPhase::RecvCt);
    assert_eq!(braid.resync_count, 0);

    // Exact `4 * k_ct`-th message carries the final `k_ct`-th chunk: ingest runs BEFORE stall check
    // and completes reconstruction without flushing!
    let (last_idx, ref last_payload) = chunks[usize::from(k_ct) - 1];
    let last_hdr = AuthenticatedChunkHeader {
        braid_id: BraidId::BraidF,
        phase: ChunkPhase::Ct,
        epoch_id: 0,
        chunk_index: last_idx,
        k_chunks: k_ct,
        object_bytes: MLKEM1024_CT_BYTES as u16,
        ack_a: AckWatermark::NONE,
        ack_b: AckWatermark::NONE,
        resync_req_a: false,
        resync_req_b: false,
    };
    let final_out = braid
        .ingest_chunk(&last_hdr, last_payload, peer_dh, &sid, &salt, &rk_f, 0)
        .expect("final ingest");
    assert!(matches!(
        final_out,
        ChunkIngestOutcome::GeneratorReadyToCommit { .. }
    ));
    braid.check_recv_ct_stall_resync();
    assert_eq!(braid.phase, BraidPhase::RecvPk);
    assert_eq!(braid.e_b, 1);
    assert_eq!(braid.resync_count, 0);

    // Contrast: if the `4 * k_ct`-th message fails to reconstruct, stall check triggers `+2` resync.
    let mut stalled = BraidState::new(0, BraidKind::Fast, suite, budget, Some(peer_dh)).expect("b");
    stalled.phase = BraidPhase::RecvCt;
    stalled.send_buf.clear();
    for _ in 0..max_msgs {
        stalled.check_recv_ct_stall_resync();
    }
    assert_eq!(stalled.wire_epoch_b, 2);
    assert_eq!(stalled.phase, BraidPhase::SendPk);
    assert_eq!(stalled.resync_count, 1);
}
