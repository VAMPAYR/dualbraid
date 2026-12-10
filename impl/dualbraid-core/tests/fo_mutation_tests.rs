//! Exhaustive `CT-REQ-04` per-byte Fujisaki-Okamoto ciphertext mutation tests covering every byte
//! offset of `ML-KEM-1024` (`1,568` offsets), `HQC-256` (`14,421` offsets), and `eFrodoKEM-1344`
//! (`21,632` offsets) strictly through the production OS-CSPRNG `pub` APIs (`API-02`, `API-06`).

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use dualbraid_core::efrodo1344;
use dualbraid_core::hqc256;
use dualbraid_core::mlkem;
use dualbraid_core::types::{
    BackupKemSeed, EFRODO1344_CT_BYTES, HQC256_CT_BYTES, MLKEM1024_CT_BYTES, MlKem1024Seed,
};

fn num_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

#[test]
fn ct_req_04_exhaustive_per_byte_mlkem1024_fo_mutation() {
    let seed = MlKem1024Seed::generate().expect("os csprng mlkem seed");
    let pk = mlkem::derive_public_key(&seed);
    let (ct, valid_ss) = mlkem::encapsulate(&pk).expect("os csprng mlkem encaps");
    let valid_dec = mlkem::decapsulate(&seed, &ct).expect("mlkem valid decaps");
    assert_eq!(valid_dec.as_slice(), valid_ss.as_slice());

    let workers = num_workers();
    let chunk_size = MLKEM1024_CT_BYTES.div_ceil(workers);
    let checked = AtomicUsize::new(0);

    let per_worker_keys: Vec<Vec<[u8; 32]>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for w in 0..workers {
            let start = w * chunk_size;
            let end = (start + chunk_size).min(MLKEM1024_CT_BYTES);
            if start >= end {
                continue;
            }
            let seed_ref = &seed;
            let ct_ref = &ct;
            let valid_ref = &valid_ss;
            let checked_ref = &checked;
            handles.push(scope.spawn(move || {
                let mut mutated = *ct_ref;
                let mut local_keys = Vec::with_capacity(end - start);
                for offset in start..end {
                    mutated[offset] ^= 0x01;
                    let ss_ours =
                        mlkem::decapsulate(seed_ref, &mutated).expect("mlkem implicit reject");
                    assert_ne!(
                        ss_ours.as_slice(),
                        valid_ref.as_slice(),
                        "ML-KEM-1024 failed to reject mutation at byte {offset}"
                    );
                    assert_ne!(
                        ss_ours.as_slice(),
                        &[0u8; 32],
                        "ML-KEM-1024 produced all-zero rejection key at byte {offset}"
                    );
                    local_keys.push(*ss_ours);
                    mutated[offset] ^= 0x01;
                    checked_ref.fetch_add(1, Ordering::Relaxed);
                }
                local_keys
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("worker join"))
            .collect()
    });

    assert_eq!(checked.load(Ordering::Relaxed), MLKEM1024_CT_BYTES);
    let unique: HashSet<[u8; 32]> = per_worker_keys.into_iter().flatten().collect();
    assert_eq!(
        unique.len(),
        MLKEM1024_CT_BYTES,
        "ML-KEM-1024 implicit-rejection keys must bind every ciphertext byte offset distinctly"
    );
}

#[test]
fn ct_req_04_exhaustive_per_byte_hqc256_fo_mutation() {
    let seed = BackupKemSeed::generate().expect("os csprng hqc seed");
    let pk = hqc256::derive_public_key(&seed);
    let (ct, valid_ss) = hqc256::encapsulate(&*pk).expect("os csprng hqc encaps");
    let valid_dec = hqc256::decapsulate(&seed, &*ct).expect("hqc valid decaps");
    assert_eq!(valid_dec.as_slice(), valid_ss.as_slice());

    let workers = num_workers();
    let chunk_size = HQC256_CT_BYTES.div_ceil(workers);
    let checked = AtomicUsize::new(0);

    let per_worker_keys: Vec<Vec<[u8; 32]>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for w in 0..workers {
            let start = w * chunk_size;
            let end = (start + chunk_size).min(HQC256_CT_BYTES);
            if start >= end {
                continue;
            }
            let seed_ref = &seed;
            let ct_ref = &*ct;
            let valid_ref = &valid_ss;
            let checked_ref = &checked;
            handles.push(scope.spawn(move || {
                let mut mutated = ct_ref.to_vec();
                let mut local_keys = Vec::with_capacity(end - start);
                for offset in start..end {
                    mutated[offset] ^= 0x01;
                    let ss_ours =
                        hqc256::decapsulate(seed_ref, &mutated).expect("hqc implicit reject");
                    assert_ne!(
                        ss_ours.as_slice(),
                        valid_ref.as_slice(),
                        "HQC-256 failed to reject mutation at byte {offset}"
                    );
                    assert_ne!(
                        ss_ours.as_slice(),
                        &[0u8; 32],
                        "HQC-256 produced all-zero rejection key at byte {offset}"
                    );
                    local_keys.push(*ss_ours);
                    mutated[offset] ^= 0x01;
                    checked_ref.fetch_add(1, Ordering::Relaxed);
                }
                local_keys
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("worker join"))
            .collect()
    });

    assert_eq!(checked.load(Ordering::Relaxed), HQC256_CT_BYTES);
    let unique: HashSet<[u8; 32]> = per_worker_keys.into_iter().flatten().collect();
    assert_eq!(
        unique.len(),
        HQC256_CT_BYTES,
        "HQC-256 implicit-rejection keys must bind every ciphertext byte offset distinctly"
    );
}

#[test]
fn ct_req_04_exhaustive_per_byte_efrodo1344_fo_mutation() {
    let seed = BackupKemSeed::generate().expect("os csprng efrodo seed");
    let pk = efrodo1344::derive_public_key(&seed);
    let (ct, valid_ss) = efrodo1344::encapsulate(&*pk).expect("os csprng efrodo encaps");
    let valid_dec = efrodo1344::decapsulate(&seed, &*ct).expect("efrodo valid decaps");
    assert_eq!(valid_dec.as_slice(), valid_ss.as_slice());

    let workers = num_workers();
    let chunk_size = EFRODO1344_CT_BYTES.div_ceil(workers);
    let checked = AtomicUsize::new(0);

    let per_worker_keys: Vec<Vec<[u8; 32]>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for w in 0..workers {
            let start = w * chunk_size;
            let end = (start + chunk_size).min(EFRODO1344_CT_BYTES);
            if start >= end {
                continue;
            }
            let seed_ref = &seed;
            let ct_ref = &*ct;
            let valid_ref = &valid_ss;
            let checked_ref = &checked;
            handles.push(scope.spawn(move || {
                let mut mutated = ct_ref.to_vec();
                let mut local_keys = Vec::with_capacity(end - start);
                for offset in start..end {
                    mutated[offset] ^= 0x01;
                    let ss_ours = efrodo1344::decapsulate(seed_ref, &mutated)
                        .expect("efrodo implicit reject");
                    assert_ne!(
                        ss_ours.as_slice(),
                        valid_ref.as_slice(),
                        "eFrodoKEM-1344 failed to reject mutation at byte {offset}"
                    );
                    assert_ne!(
                        ss_ours.as_slice(),
                        &[0u8; 32],
                        "eFrodoKEM-1344 produced all-zero rejection key at byte {offset}"
                    );
                    local_keys.push(*ss_ours);
                    mutated[offset] ^= 0x01;
                    checked_ref.fetch_add(1, Ordering::Relaxed);
                }
                local_keys
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("worker join"))
            .collect()
    });

    assert_eq!(checked.load(Ordering::Relaxed), EFRODO1344_CT_BYTES);
    let unique: HashSet<[u8; 32]> = per_worker_keys.into_iter().flatten().collect();
    assert_eq!(
        unique.len(),
        EFRODO1344_CT_BYTES,
        "eFrodoKEM-1344 implicit-rejection keys must bind every ciphertext byte offset distinctly"
    );
}
