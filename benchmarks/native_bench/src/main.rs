//! Native `DualBraid` v1.1 release benchmark binary paired with `benchmarks/wasm_bench.mjs`.
//!
//! Compiles under `#![deny(warnings, unsafe_code, missing_docs)]` with zero floating-point types
//! and executes the exact same primitive and 6-cell `(suite, budget)` protocol session workloads
//! as `impl/dualbraid-wasm`, emitting raw nanosecond sample arrays as JSON on `stdout`.

#![deny(warnings, unsafe_code, missing_docs)]

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use serde::Serialize;

use dualbraid_core::aead::{open_ctx, seal_ctx};
use dualbraid_core::efrodo1344;
use dualbraid_core::error::DualBraidError;
use dualbraid_core::gf16::{decode_chunks_gf16, encode_chunk_gf16};
use dualbraid_core::hqc256;
use dualbraid_core::mlkem;
use dualbraid_core::session::{
    ConfirmedSession, IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyBundle,
    ResponderPreKeyPrivate, SignedPreKeyPair, accept_handshake, initiate_handshake,
};
use dualbraid_core::types::{
    BackupKemSeed, EFRODO1344_CT_BYTES, HQC256_CT_BYTES, HeaderBudget, MLKEM1024_CT_BYTES,
    MessageKey, MlKem1024Seed, ValidatedSuiteId, ValidatedX25519PublicKey, X25519SecretKey,
};

#[derive(Debug, Serialize)]
struct NativeBenchCase {
    id: String,
    category: String,
    op: String,
    suite_id_hex: Option<String>,
    budget_bytes: Option<u16>,
    warmup_batches: u32,
    sample_batches: u32,
    batch_iters: u32,
    unit_divisor: u32,
    samples_batch_ns: Vec<u64>,
    peak_ram_usage_bytes: Option<usize>,
    ram_cap_bytes: Option<usize>,
    wire_frame_bytes_64b_pt: Option<usize>,
    wire_overhead_bytes: Option<usize>,
    snapshot_bytes: Option<usize>,
}

#[derive(Debug, Serialize)]
struct NativeBenchOutput {
    schema_version: String,
    target_arch: String,
    target_os: String,
    cases: Vec<NativeBenchCase>,
}

fn run_live_handshake(
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Result<(ConfirmedSession, ConfirmedSession), DualBraidError> {
    let ik_i = IdentityKeyPair::generate()?;
    let ik_r = IdentityKeyPair::generate()?;
    let spk_r = SignedPreKeyPair::generate()?;
    let (bundle, priv_r) =
        ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r)?;
    let (pending_i, init_msg) = initiate_handshake(&ik_i, &bundle, b"bench-offer", b"bench-init")?;
    let pending_r = accept_handshake(&ik_r, &spk_r, &priv_r, &bundle, &init_msg)?;
    let mut reg = RespSeenEkRegistry::new();
    let (mut bob, _) = pending_r.confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)?;
    let (reply, _) = bob.send(b"bench-confirm")?;
    let (alice, _) = pending_i.confirm(&reply)?;
    Ok((alice, bob))
}

enum Fixture {
    X25519KeygenDh {
        peer_pk: ValidatedX25519PublicKey,
    },
    Mlkem1024Keygen,
    Mlkem1024Encaps {
        pk: Box<[u8; 1_568]>,
    },
    Mlkem1024Decaps {
        seed: MlKem1024Seed,
        ct: Box<[u8; MLKEM1024_CT_BYTES]>,
    },
    Hqc256Keygen,
    Hqc256Encaps {
        pk: Box<[u8; 7_237]>,
    },
    Hqc256Decaps {
        seed: BackupKemSeed,
        ct: Box<[u8; HQC256_CT_BYTES]>,
    },
    Efrodo1344Keygen,
    Efrodo1344Encaps {
        pk: Box<[u8; 21_520]>,
    },
    Efrodo1344Decaps {
        seed: BackupKemSeed,
        ct: Box<[u8; EFRODO1344_CT_BYTES]>,
    },
    Gf16Cauchy {
        data: Vec<u8>,
        w: usize,
        k: u16,
        sys_count: u16,
    },
    CtxAead {
        plaintext: Vec<u8>,
        ad: [u8; 104],
        sid: [u8; 32],
        mk: [u8; 32],
        nonce: [u8; 24],
    },
    Argon2idSnapshot {
        session: Box<ConfirmedSession>,
        passphrase: Vec<u8>,
        last_snapshot_bytes: usize,
    },
    SessionHandshake {
        ik_i: IdentityKeyPair,
        ik_r: IdentityKeyPair,
        spk_r: SignedPreKeyPair,
        bundle: Box<ResponderPreKeyBundle>,
        prekey_priv: Box<ResponderPreKeyPrivate>,
    },
    Session100Msg {
        alice: Box<ConfirmedSession>,
        bob: Box<ConfirmedSession>,
        payload: [u8; 64],
        ram_cap_bytes: usize,
        peak_ram_bytes: usize,
        last_frame_bytes: usize,
        min_wire_frame_bytes: usize,
    },
}

fn make_gf16_fixture(len: usize, w: usize, parity_count: u16) -> Fixture {
    let data: Vec<u8> = (0..len)
        .map(|i| ((i.wrapping_mul(131)) ^ (i >> 3) ^ 0x5A) as u8)
        .collect();
    let k = len.div_ceil(w) as u16;
    Fixture::Gf16Cauchy {
        data,
        w,
        k,
        sys_count: k - parity_count,
    }
}

fn prepare_fixture(
    op: &str,
    suite_id: ValidatedSuiteId,
    budget: HeaderBudget,
) -> Result<Fixture, DualBraidError> {
    match op {
        "x25519_keygen_dh" => {
            let peer_sk = X25519SecretKey::generate()?;
            Ok(Fixture::X25519KeygenDh {
                peer_pk: peer_sk.public_key(),
            })
        }
        "mlkem1024_keygen" => Ok(Fixture::Mlkem1024Keygen),
        "mlkem1024_encaps" => {
            let seed = MlKem1024Seed::generate()?;
            Ok(Fixture::Mlkem1024Encaps {
                pk: Box::new(mlkem::derive_public_key(&seed)),
            })
        }
        "mlkem1024_decaps" => {
            let seed = MlKem1024Seed::generate()?;
            let pk = mlkem::derive_public_key(&seed);
            let (ct, _) = mlkem::encapsulate(&pk)?;
            Ok(Fixture::Mlkem1024Decaps {
                seed,
                ct: Box::new(ct),
            })
        }
        "hqc256_keygen" => Ok(Fixture::Hqc256Keygen),
        "hqc256_encaps" => {
            let seed = BackupKemSeed::generate()?;
            Ok(Fixture::Hqc256Encaps {
                pk: hqc256::derive_public_key(&seed),
            })
        }
        "hqc256_decaps" => {
            let seed = BackupKemSeed::generate()?;
            let pk = hqc256::derive_public_key(&seed);
            let (ct, _) = hqc256::encapsulate(&pk[..])?;
            Ok(Fixture::Hqc256Decaps { seed, ct })
        }
        "efrodo1344_keygen" => Ok(Fixture::Efrodo1344Keygen),
        "efrodo1344_encaps" => {
            let seed = BackupKemSeed::generate()?;
            Ok(Fixture::Efrodo1344Encaps {
                pk: efrodo1344::derive_public_key(&seed),
            })
        }
        "efrodo1344_decaps" => {
            let seed = BackupKemSeed::generate()?;
            let pk = efrodo1344::derive_public_key(&seed);
            let (ct, _) = efrodo1344::encapsulate(&pk[..])?;
            Ok(Fixture::Efrodo1344Decaps { seed, ct })
        }
        "gf16_cauchy_mlkem_b128_encode_decode" => Ok(make_gf16_fixture(1_568, 108, 3)),
        "gf16_cauchy_hqc_b128_encode_decode" => Ok(make_gf16_fixture(14_421, 108, 14)),
        "gf16_cauchy_hqc_b256_encode_decode" => Ok(make_gf16_fixture(14_421, 236, 7)),
        "ctx_aead_seal_open_256b" => Ok(Fixture::CtxAead {
            plaintext: vec![0xA5u8; 256],
            ad: [0x11u8; 104],
            sid: [0x22u8; 32],
            mk: [0x33u8; 32],
            nonce: [0x44u8; 24],
        }),
        "ctx_aead_seal_open_4096b" => Ok(Fixture::CtxAead {
            plaintext: vec![0x5Au8; 4_096],
            ad: [0x11u8; 104],
            sid: [0x22u8; 32],
            mk: [0x33u8; 32],
            nonce: [0x44u8; 24],
        }),
        "argon2id_snapshot_export_import" => {
            let (alice, _) = run_live_handshake(ValidatedSuiteId::HQC256, HeaderBudget::B128)?;
            Ok(Fixture::Argon2idSnapshot {
                session: Box::new(alice),
                passphrase: b"bench-argon2id-passphrase-v1.1".to_vec(),
                last_snapshot_bytes: 0,
            })
        }
        "session_handshake" => {
            let ik_i = IdentityKeyPair::generate()?;
            let ik_r = IdentityKeyPair::generate()?;
            let spk_r = SignedPreKeyPair::generate()?;
            let (bundle, prekey_priv) =
                ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_r, &spk_r)?;
            Ok(Fixture::SessionHandshake {
                ik_i,
                ik_r,
                spk_r,
                bundle: Box::new(bundle),
                prekey_priv: Box::new(prekey_priv),
            })
        }
        "session_100msg" => {
            let (alice, bob) = run_live_handshake(suite_id, budget)?;
            let cap = alice.ram_cap_bytes();
            let cur = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
            Ok(Fixture::Session100Msg {
                alice: Box::new(alice),
                bob: Box::new(bob),
                payload: [0x5Au8; 64],
                ram_cap_bytes: cap,
                peak_ram_bytes: cur,
                last_frame_bytes: 0,
                min_wire_frame_bytes: budget.min_wire_frame_bytes(),
            })
        }
        _ => Err(DualBraidError::InvalidInput),
    }
}

fn step_fixture(fixture: &mut Fixture) -> Result<(), DualBraidError> {
    match fixture {
        Fixture::X25519KeygenDh { peer_pk } => {
            let sk = X25519SecretKey::generate()?;
            let pk = sk.public_key();
            let ss = sk.diffie_hellman(peer_pk)?;
            black_box((pk, *ss));
            Ok(())
        }
        Fixture::Mlkem1024Keygen => {
            let seed = MlKem1024Seed::generate()?;
            let pk = mlkem::derive_public_key(&seed);
            black_box(pk[0]);
            Ok(())
        }
        Fixture::Mlkem1024Encaps { pk } => {
            let (ct, ss) = mlkem::encapsulate(black_box(&pk[..]))?;
            black_box((ct[0], ss[0]));
            Ok(())
        }
        Fixture::Mlkem1024Decaps { seed, ct } => {
            let ss = mlkem::decapsulate(seed, black_box(&ct[..]))?;
            black_box(ss[0]);
            Ok(())
        }
        Fixture::Hqc256Keygen => {
            let seed = BackupKemSeed::generate()?;
            let pk = hqc256::derive_public_key(&seed);
            black_box(pk[0]);
            Ok(())
        }
        Fixture::Hqc256Encaps { pk } => {
            let (ct, ss) = hqc256::encapsulate(black_box(&pk[..]))?;
            black_box((ct[0], ss[0]));
            Ok(())
        }
        Fixture::Hqc256Decaps { seed, ct } => {
            let ss = hqc256::decapsulate(seed, black_box(&ct[..]))?;
            black_box(ss[0]);
            Ok(())
        }
        Fixture::Efrodo1344Keygen => {
            let seed = BackupKemSeed::generate()?;
            let pk = efrodo1344::derive_public_key(&seed);
            black_box(pk[0]);
            Ok(())
        }
        Fixture::Efrodo1344Encaps { pk } => {
            let (ct, ss) = efrodo1344::encapsulate(black_box(&pk[..]))?;
            black_box((ct[0], ss[0]));
            Ok(())
        }
        Fixture::Efrodo1344Decaps { seed, ct } => {
            let ss = efrodo1344::decapsulate(seed, black_box(&ct[..]))?;
            black_box(ss[0]);
            Ok(())
        }
        Fixture::Gf16Cauchy {
            data,
            w,
            k,
            sys_count,
        } => {
            let mut chunks: Vec<(u16, Vec<u8>)> = Vec::with_capacity(usize::from(*k));
            for idx in 0..*sys_count {
                let (_, payload) = encode_chunk_gf16(data, *w, idx)?;
                chunks.push((idx, payload));
            }
            let parity_count = *k - *sys_count;
            for offset in 0..parity_count {
                let idx = *k + offset;
                let (_, payload) = encode_chunk_gf16(data, *w, idx)?;
                chunks.push((idx, payload));
            }
            let refs: Vec<(u16, &[u8])> = chunks.iter().map(|(i, p)| (*i, p.as_slice())).collect();
            let decoded = decode_chunks_gf16(&refs, *k, data.len(), *w)?;
            if decoded.len() != data.len() {
                return Err(DualBraidError::InvalidInput);
            }
            black_box(decoded[0]);
            Ok(())
        }
        Fixture::CtxAead {
            plaintext,
            ad,
            sid,
            mk,
            nonce,
        } => {
            let (ct, tag) = seal_ctx(
                ValidatedSuiteId::HQC256,
                sid,
                MessageKey::from_bytes(*mk),
                nonce,
                ad,
                black_box(plaintext.as_slice()),
            )?;
            let pt = open_ctx(
                ValidatedSuiteId::HQC256,
                sid,
                MessageKey::from_bytes(*mk),
                nonce,
                ad,
                &ct,
                &tag,
            )?;
            black_box(pt[0]);
            Ok(())
        }
        Fixture::Argon2idSnapshot {
            session,
            passphrase,
            last_snapshot_bytes,
        } => {
            let blob = session.export_encrypted_snapshot(passphrase)?;
            *last_snapshot_bytes = blob.len();
            let restored = ConfirmedSession::import_encrypted_snapshot(&blob, passphrase)?;
            black_box(restored.session_id()[0]);
            Ok(())
        }
        Fixture::SessionHandshake {
            ik_i,
            ik_r,
            spk_r,
            bundle,
            prekey_priv,
        } => {
            let (pending_i, init_msg) =
                initiate_handshake(ik_i, bundle, b"bench-offer", b"bench-init")?;
            let pending_r = accept_handshake(ik_r, spk_r, prekey_priv, bundle, &init_msg)?;
            let mut reg = RespSeenEkRegistry::new();
            let (mut bob, _) =
                pending_r.confirm_with_replay_registry(&init_msg.initial_frame, &mut reg)?;
            let (reply, _) = bob.send(b"bench-confirm")?;
            let (alice, _) = pending_i.confirm(&reply)?;
            black_box((alice.session_id()[0], bob.session_id()[0]));
            Ok(())
        }
        Fixture::Session100Msg {
            alice,
            bob,
            payload,
            ram_cap_bytes,
            peak_ram_bytes,
            last_frame_bytes,
            min_wire_frame_bytes,
        } => {
            for _ in 0..50 {
                let (f_ab, _) = alice.send(black_box(payload.as_slice()))?;
                *last_frame_bytes = f_ab.len();
                let (pt_ab, _) = bob.recv(&f_ab)?;
                black_box(pt_ab[0]);

                let (f_ba, _) = bob.send(black_box(payload.as_slice()))?;
                let (pt_ba, _) = alice.recv(&f_ba)?;
                black_box(pt_ba[0]);

                let cur = alice.ram_usage_bytes().max(bob.ram_usage_bytes());
                if cur > *ram_cap_bytes {
                    return Err(DualBraidError::QuotaExceeded);
                }
                if cur > *peak_ram_bytes {
                    *peak_ram_bytes = cur;
                }
            }
            if *last_frame_bytes != *min_wire_frame_bytes + payload.len() {
                return Err(DualBraidError::InvalidInput);
            }
            Ok(())
        }
    }
}

struct BenchSpec {
    id: String,
    category: &'static str,
    op: &'static str,
    suite: Option<ValidatedSuiteId>,
    budget: Option<HeaderBudget>,
    warmup_batches: u32,
    sample_batches: u32,
    batch_iters: u32,
    unit_divisor: u32,
}

fn run_case(spec: &BenchSpec) -> Result<NativeBenchCase, DualBraidError> {
    let suite_eff = spec.suite.unwrap_or(ValidatedSuiteId::HQC256);
    let budget_eff = spec.budget.unwrap_or(HeaderBudget::B128);
    let mut fixture = prepare_fixture(spec.op, suite_eff, budget_eff)?;

    for _ in 0..spec.warmup_batches {
        for _ in 0..spec.batch_iters {
            step_fixture(&mut fixture)?;
        }
    }

    let mut samples_batch_ns = Vec::with_capacity(spec.sample_batches as usize);
    for _ in 0..spec.sample_batches {
        let start = Instant::now();
        for _ in 0..spec.batch_iters {
            step_fixture(&mut fixture)?;
        }
        let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        samples_batch_ns.push(elapsed_ns);
    }

    let (peak_ram, ram_cap, frame_bytes, overhead_bytes, snap_bytes) = match &fixture {
        Fixture::Session100Msg {
            peak_ram_bytes,
            ram_cap_bytes,
            last_frame_bytes,
            min_wire_frame_bytes,
            ..
        } => (
            Some(*peak_ram_bytes),
            Some(*ram_cap_bytes),
            Some(*last_frame_bytes),
            Some(*min_wire_frame_bytes),
            None,
        ),
        Fixture::Argon2idSnapshot {
            last_snapshot_bytes,
            ..
        } => (None, None, None, None, Some(*last_snapshot_bytes)),
        _ => (None, None, None, None, None),
    };

    Ok(NativeBenchCase {
        id: spec.id.clone(),
        category: spec.category.to_string(),
        op: spec.op.to_string(),
        suite_id_hex: spec.suite.map(|s| format!("0x{:04x}", s.as_u16())),
        budget_bytes: spec.budget.map(HeaderBudget::as_u16),
        warmup_batches: spec.warmup_batches,
        sample_batches: spec.sample_batches,
        batch_iters: spec.batch_iters,
        unit_divisor: spec.unit_divisor,
        samples_batch_ns,
        peak_ram_usage_bytes: peak_ram,
        ram_cap_bytes: ram_cap,
        wire_frame_bytes_64b_pt: frame_bytes,
        wire_overhead_bytes: overhead_bytes,
        snapshot_bytes: snap_bytes,
    })
}

fn build_schedule() -> Vec<BenchSpec> {
    let mut specs = vec![
        BenchSpec {
            id: "x25519_keygen_dh".to_string(),
            category: "primitive",
            op: "x25519_keygen_dh",
            suite: None,
            budget: None,
            warmup_batches: 5,
            sample_batches: 25,
            batch_iters: 20,
            unit_divisor: 20,
        },
        BenchSpec {
            id: "mlkem1024_keygen".to_string(),
            category: "primitive",
            op: "mlkem1024_keygen",
            suite: None,
            budget: None,
            warmup_batches: 5,
            sample_batches: 25,
            batch_iters: 20,
            unit_divisor: 20,
        },
        BenchSpec {
            id: "mlkem1024_encaps".to_string(),
            category: "primitive",
            op: "mlkem1024_encaps",
            suite: None,
            budget: None,
            warmup_batches: 5,
            sample_batches: 25,
            batch_iters: 20,
            unit_divisor: 20,
        },
        BenchSpec {
            id: "mlkem1024_decaps".to_string(),
            category: "primitive",
            op: "mlkem1024_decaps",
            suite: None,
            budget: None,
            warmup_batches: 5,
            sample_batches: 25,
            batch_iters: 20,
            unit_divisor: 20,
        },
        BenchSpec {
            id: "hqc256_keygen".to_string(),
            category: "primitive",
            op: "hqc256_keygen",
            suite: None,
            budget: None,
            warmup_batches: 3,
            sample_batches: 15,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "hqc256_encaps".to_string(),
            category: "primitive",
            op: "hqc256_encaps",
            suite: None,
            budget: None,
            warmup_batches: 3,
            sample_batches: 15,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "hqc256_decaps".to_string(),
            category: "primitive",
            op: "hqc256_decaps",
            suite: None,
            budget: None,
            warmup_batches: 3,
            sample_batches: 15,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "efrodo1344_keygen".to_string(),
            category: "primitive",
            op: "efrodo1344_keygen",
            suite: None,
            budget: None,
            warmup_batches: 2,
            sample_batches: 11,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "efrodo1344_encaps".to_string(),
            category: "primitive",
            op: "efrodo1344_encaps",
            suite: None,
            budget: None,
            warmup_batches: 2,
            sample_batches: 11,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "efrodo1344_decaps".to_string(),
            category: "primitive",
            op: "efrodo1344_decaps",
            suite: None,
            budget: None,
            warmup_batches: 2,
            sample_batches: 11,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "gf16_cauchy_mlkem_b128_encode_decode".to_string(),
            category: "primitive",
            op: "gf16_cauchy_mlkem_b128_encode_decode",
            suite: None,
            budget: None,
            warmup_batches: 5,
            sample_batches: 25,
            batch_iters: 5,
            unit_divisor: 5,
        },
        BenchSpec {
            id: "gf16_cauchy_hqc_b128_encode_decode".to_string(),
            category: "primitive",
            op: "gf16_cauchy_hqc_b128_encode_decode",
            suite: None,
            budget: None,
            warmup_batches: 2,
            sample_batches: 11,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "gf16_cauchy_hqc_b256_encode_decode".to_string(),
            category: "primitive",
            op: "gf16_cauchy_hqc_b256_encode_decode",
            suite: None,
            budget: None,
            warmup_batches: 3,
            sample_batches: 15,
            batch_iters: 1,
            unit_divisor: 1,
        },
        BenchSpec {
            id: "ctx_aead_seal_open_256b".to_string(),
            category: "primitive",
            op: "ctx_aead_seal_open_256b",
            suite: None,
            budget: None,
            warmup_batches: 5,
            sample_batches: 25,
            batch_iters: 50,
            unit_divisor: 50,
        },
        BenchSpec {
            id: "ctx_aead_seal_open_4096b".to_string(),
            category: "primitive",
            op: "ctx_aead_seal_open_4096b",
            suite: None,
            budget: None,
            warmup_batches: 5,
            sample_batches: 25,
            batch_iters: 20,
            unit_divisor: 20,
        },
        BenchSpec {
            id: "argon2id_snapshot_export_import".to_string(),
            category: "primitive",
            op: "argon2id_snapshot_export_import",
            suite: None,
            budget: None,
            warmup_batches: 1,
            sample_batches: 5,
            batch_iters: 1,
            unit_divisor: 1,
        },
    ];

    for (suite, s_tag, hs_samples) in [
        (ValidatedSuiteId::HQC256, "0x0101", 11u32),
        (ValidatedSuiteId::EFRODO1344, "0x0102", 9u32),
    ] {
        for budget in [HeaderBudget::B64, HeaderBudget::B128, HeaderBudget::B256] {
            let b_val = budget.as_u16();
            specs.push(BenchSpec {
                id: format!("session_handshake_{s_tag}_b{b_val}"),
                category: "session_handshake",
                op: "session_handshake",
                suite: Some(suite),
                budget: Some(budget),
                warmup_batches: 2,
                sample_batches: hs_samples,
                batch_iters: 1,
                unit_divisor: 1,
            });
            specs.push(BenchSpec {
                id: format!("session_100msg_{s_tag}_b{b_val}"),
                category: "session_100msg",
                op: "session_100msg",
                suite: Some(suite),
                budget: Some(budget),
                warmup_batches: 1,
                sample_batches: 9,
                batch_iters: 1,
                unit_divisor: 100,
            });
        }
    }

    specs
}

fn main() -> ExitCode {
    let schedule = build_schedule();
    let mut cases = Vec::with_capacity(schedule.len());
    for spec in &schedule {
        match run_case(spec) {
            Ok(c) => cases.push(c),
            Err(err) => {
                eprintln!("benchmark case '{}' failed: {err}", spec.id);
                return ExitCode::from(1);
            }
        }
    }

    let out = NativeBenchOutput {
        schema_version: "dualbraid-native-bench-v1".to_string(),
        target_arch: std::env::consts::ARCH.to_string(),
        target_os: std::env::consts::OS.to_string(),
        cases,
    };

    match serde_json::to_string_pretty(&out) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("failed to serialize benchmark JSON: {err}");
            ExitCode::from(1)
        }
    }
}
