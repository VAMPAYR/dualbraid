//! `dualbraid-file`: non-novel engineering utility for post-quantum at-rest file encryption
//! (`SPEC-Sec.5.3`, `SPEC-Sec.6.3`, `DEC-005`, `DEC-016`).
//!
//! NON-NOVEL ENGINEERING UTILITY & RESEARCH PROTOTYPE WARNING (`DIR-003`, `DEC-006`):
//! This crate composes peer-reviewed post-quantum at-rest primitives (`X25519`, `ML-KEM-1024`,
//! `HQC-256`, `SHAKE256`, `FLOE` `64 KiB` two-pass per-chunk SIV, 256-bit `CMT-4` `CTX`, and
//! `Argon2id`) using unmodified `dualbraid-core` encapsulation and AEAD primitives. It is a
//! research prototype prohibited for production secrets prior to external cryptographic audit.

#![deny(warnings, unsafe_code, missing_docs)]

pub mod cli_api;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod static_kem;

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use dualbraid_core::aead::{open_ctx, seal_ctx};
    use dualbraid_core::hqc256::{
        encapsulate as core_hqc_encapsulate, validate_public_key as core_hqc_validate_pk,
    };
    use dualbraid_core::mlkem::{
        encapsulate as core_mlkem_encapsulate, validate_public_key as core_mlkem_validate_pk,
    };
    use dualbraid_core::snapshot::{
        ARGON2_MAX_M_KIB, ARGON2_MAX_P_COST, ARGON2_MAX_T_COST, ARGON2_MIN_M_KIB,
        ARGON2_MIN_P_COST, ARGON2_MIN_T_COST,
    };
    use dualbraid_core::types::{MessageKey, ValidatedSuiteId, X25519SecretKey};

    use crate::cli_api::format_kib_integer;
    use crate::envelope::{
        BODY_AAD_BYTES, CHUNK_OVERHEAD_BYTES, DBF_CHUNK_SIZE, DBF_HEADER_BYTES, WRAP_SECTION_BYTES,
        decrypt_stream, encode_body_aad, encrypt_stream, open_chunk, parse_body_aad, rewrap_stream,
        seal_chunk,
    };
    use crate::error::ExitCode;
    use crate::identity::{
        DBID_TOTAL_BYTES, DBPUB_TOTAL_BYTES, RecipientPublicKey, UnlockedIdentity,
        inspect_dbid_header,
    };
    use crate::static_kem::{
        StaticHqc256Seed, StaticMlKem1024Seed, StaticX25519Secret, parse_at_rest_suite_arg,
        validate_at_rest_suite,
    };

    #[test]
    fn suite_policy_enforces_0x0101_and_rejects_0x0102_and_classic_mceliece() {
        assert_eq!(
            validate_at_rest_suite(0x0101).unwrap(),
            ValidatedSuiteId::HQC256
        );
        assert_eq!(
            parse_at_rest_suite_arg("0x0101").unwrap(),
            ValidatedSuiteId::HQC256
        );

        let err_102 = validate_at_rest_suite(0x0102).unwrap_err();
        assert_eq!(err_102.code, ExitCode::InvalidInput);
        assert!(err_102.message.contains("SPEC-Sec.5.3"));
        assert!(err_102.message.contains("eFrodoKEM-1344"));

        for mceliece_id in [0xFF00u16, 0xFF01, 0xFFAA, 0xFFFF] {
            let err = validate_at_rest_suite(mceliece_id).unwrap_err();
            assert_eq!(err.code, ExitCode::InvalidInput);
            assert!(err.message.contains("DEC-005"));
            assert!(err.message.contains("Classic McEliece"));
        }

        for other in [0x0000u16, 0x0001, 0x00FF, 0x0100, 0x0103, 0x1234] {
            assert_eq!(
                validate_at_rest_suite(other).unwrap_err().code,
                ExitCode::InvalidInput
            );
        }
    }

    #[test]
    fn mlkem1024_static_wrapper_cross_compat_and_opaque_implicit_rejection() {
        for _ in 0..3 {
            let seed = StaticMlKem1024Seed::generate().expect("generate ML-KEM seed");
            let pk = seed.derive_public_key();
            assert!(core_mlkem_validate_pk(&pk).is_ok());

            let (ct, ss_enc) = core_mlkem_encapsulate(&pk).expect("core ML-KEM encapsulate");
            let ss_dec = seed.decapsulate(&ct).expect("static ML-KEM decapsulate");
            assert_eq!(&*ss_dec, &*ss_enc);

            for offset in [0usize, 512, ct.len() - 1] {
                let mut mutated = ct;
                mutated[offset] ^= 0x01;
                let ss_rej = seed
                    .decapsulate(&mutated)
                    .expect("implicit rejection must not error");
                assert_ne!(&*ss_rej, &*ss_enc);
            }
        }
    }

    #[test]
    fn hqc256_static_wrapper_cross_compat_and_opaque_implicit_rejection() {
        for _ in 0..2 {
            let seed = StaticHqc256Seed::generate().expect("generate HQC seed");
            let pk = seed.derive_public_key().expect("derive HQC pk");
            assert!(core_hqc_validate_pk(&*pk).is_ok());

            let (ct, ss_enc) = core_hqc_encapsulate(&*pk).expect("core HQC encapsulate");
            let ss_dec = seed.decapsulate(&*ct).expect("static HQC decapsulate");
            assert_eq!(&*ss_dec, &*ss_enc);

            // Corrupt u, v, and salt regions and confirm distinct opaque implicit rejection.
            for offset in [0usize, 7_205, ct.len() - 1] {
                let mut mutated = ct.clone();
                mutated[offset] ^= 0x01;
                let ss_rej = seed
                    .decapsulate(&*mutated)
                    .expect("HQC implicit rejection must not error");
                assert_ne!(&*ss_rej, &*ss_enc);
            }
        }
    }

    #[test]
    fn x25519_static_wrapper_matches_core_ephemeral_dh() {
        let static_sk = StaticX25519Secret::generate().expect("static X25519");
        let static_pk = static_sk.public_key().expect("static pk");
        let eph_sk = X25519SecretKey::generate().expect("core X25519");
        let eph_pk = eph_sk.public_key();

        let ss_enc = eph_sk.diffie_hellman(&static_pk).expect("core DH");
        let ss_dec = static_sk.diffie_hellman(&eph_pk).expect("static DH");
        assert_eq!(&*ss_enc, &*ss_dec);
    }

    #[test]
    fn dbid_argon2id_roundtrip_tamper_and_dos_ceiling_rejection() {
        let id = UnlockedIdentity::generate().expect("identity");
        let dbpub = id.public_key.to_bytes();
        assert_eq!(dbpub.len(), DBPUB_TOTAL_BYTES);
        let parsed_pub = RecipientPublicKey::from_bytes(&dbpub).expect("parse dbpub");
        assert_eq!(parsed_pub, id.public_key);

        let pass = b"strong-test-passphrase";
        let dbid = id.seal_dbid(pass).expect("seal dbid");
        assert_eq!(dbid.len(), DBID_TOTAL_BYTES);

        let unlocked = UnlockedIdentity::open_dbid(&dbid, pass).expect("open dbid");
        assert_eq!(unlocked.public_key.fingerprint, id.public_key.fingerprint);

        assert_eq!(
            UnlockedIdentity::open_dbid(&dbid, b"wrong-pass")
                .err()
                .unwrap()
                .code,
            ExitCode::AuthenticationFailed
        );

        let mut tampered_tag = dbid.clone();
        tampered_tag[DBID_TOTAL_BYTES - 1] ^= 0x01;
        assert_eq!(
            UnlockedIdentity::open_dbid(&tampered_tag, pass)
                .err()
                .unwrap()
                .code,
            ExitCode::AuthenticationFailed
        );

        // DoS ceilings and below-minimum work factors must reject instantaneously with exit 3.
        let bad_cases: [(usize, u32); 6] = [
            (12, ARGON2_MIN_M_KIB - 1),
            (12, ARGON2_MAX_M_KIB + 1),
            (16, ARGON2_MIN_T_COST - 1),
            (16, ARGON2_MAX_T_COST + 1),
            (20, ARGON2_MIN_P_COST - 1),
            (20, ARGON2_MAX_P_COST + 1),
        ];
        for (offset, val) in bad_cases {
            let mut bad_blob = dbid.clone();
            bad_blob[offset..offset + 4].copy_from_slice(&val.to_be_bytes());
            assert_eq!(
                inspect_dbid_header(&bad_blob).unwrap_err().code,
                ExitCode::InvalidInput
            );
            assert_eq!(
                UnlockedIdentity::open_dbid(&bad_blob, pass)
                    .err()
                    .unwrap()
                    .code,
                ExitCode::InvalidInput
            );
        }

        // Suite 0x0102 and 0xFF01 inside .dbid / .dbpub reject with SPEC-Sec.5.3 / DEC-005.
        let mut dbid_102 = dbid.clone();
        dbid_102[10..12].copy_from_slice(&0x0102u16.to_be_bytes());
        assert!(
            inspect_dbid_header(&dbid_102)
                .unwrap_err()
                .message
                .contains("SPEC-Sec.5.3")
        );

        let mut dbpub_ff01 = dbpub;
        dbpub_ff01[10..12].copy_from_slice(&0xFF01u16.to_be_bytes());
        assert!(
            RecipientPublicKey::from_bytes(&dbpub_ff01)
                .unwrap_err()
                .message
                .contains("DEC-005")
        );
    }

    #[test]
    fn floe_siv_empty_64kib_150kib_roundtrips_and_deterministic_misuse_resistance() {
        let id = UnlockedIdentity::generate().expect("identity");
        for size in [0usize, 1, 65_535, 65_536, 65_537, 153_600] {
            let pt: Vec<u8> = (0..size).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
            let mut dbf = Vec::new();
            let enc = encrypt_stream(&mut Cursor::new(pt.as_slice()), &mut dbf, &id.public_key)
                .expect("encrypt");
            let expected_chunks = if size == 0 {
                1
            } else {
                (size as u64).div_ceil(u64::from(DBF_CHUNK_SIZE))
            };
            assert_eq!(enc.chunk_count, expected_chunks);
            assert_eq!(
                dbf.len(),
                DBF_HEADER_BYTES + (expected_chunks as usize) * CHUNK_OVERHEAD_BYTES + size
            );

            let mut out = Vec::new();
            let dec =
                decrypt_stream(&mut Cursor::new(dbf.as_slice()), &mut out, &id).expect("decrypt");
            assert_eq!(dec.plaintext_bytes, size as u64);
            assert_eq!(out, pt);
        }

        // Two-pass SIV nonce-misuse resistance: identical inputs produce identical output;
        // differing suffix with shared prefix changes the entire ciphertext from byte 0.
        let body_aad = encode_body_aad(&[0x99u8; 32]);
        let desc = parse_body_aad(&body_aad).unwrap();
        let dek = [0xABu8; 32];
        let (siv1, ct1, tag1) = seal_chunk(&desc, &dek, 0, 1, b"AAAA-shared-prefix-1").unwrap();
        let (siv1_dup, ct1_dup, tag1_dup) =
            seal_chunk(&desc, &dek, 0, 1, b"AAAA-shared-prefix-1").unwrap();
        let (siv2, ct2, _tag2) = seal_chunk(&desc, &dek, 0, 1, b"AAAA-shared-prefix-2").unwrap();
        assert_eq!((siv1, ct1.clone(), tag1), (siv1_dup, ct1_dup, tag1_dup));
        assert_ne!(siv1, siv2);
        assert_ne!(&ct1[..18], &ct2[..18]);
    }

    #[test]
    fn chunk_swap_duplicate_truncate_extend_and_siv_tamper_fail_closed() {
        let id = UnlockedIdentity::generate().expect("identity");
        let pt: Vec<u8> = (0..153_600usize)
            .map(|i| ((i * 29 + 5) & 0xFF) as u8)
            .collect();
        let mut dbf = Vec::new();
        encrypt_stream(&mut Cursor::new(pt.as_slice()), &mut dbf, &id.public_key).unwrap();

        let full_chunk_wire_len = CHUNK_OVERHEAD_BYTES + DBF_CHUNK_SIZE as usize;
        let c0_start = DBF_HEADER_BYTES;
        let c1_start = c0_start + full_chunk_wire_len;
        let c2_start = c1_start + full_chunk_wire_len;

        // 1. Swap chunk 0 and chunk 1.
        let mut swapped = dbf[..DBF_HEADER_BYTES].to_vec();
        swapped.extend_from_slice(&dbf[c1_start..c2_start]);
        swapped.extend_from_slice(&dbf[c0_start..c1_start]);
        swapped.extend_from_slice(&dbf[c2_start..]);
        let mut sink = Vec::new();
        assert_eq!(
            decrypt_stream(&mut Cursor::new(swapped.as_slice()), &mut sink, &id)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );

        // 2. Duplicate chunk 0 as chunk 1.
        let mut duplicated = dbf[..DBF_HEADER_BYTES].to_vec();
        duplicated.extend_from_slice(&dbf[c0_start..c1_start]);
        duplicated.extend_from_slice(&dbf[c0_start..c1_start]);
        duplicated.extend_from_slice(&dbf[c2_start..]);
        sink.clear();
        assert_eq!(
            decrypt_stream(&mut Cursor::new(duplicated.as_slice()), &mut sink, &id)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );

        // 3. Truncate final chunk completely (drops chunk 2).
        let truncated_chunk = &dbf[..c2_start];
        sink.clear();
        assert_eq!(
            decrypt_stream(&mut Cursor::new(truncated_chunk), &mut sink, &id)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );

        // 4. Truncate 1 byte off final CTX tag.
        let truncated_byte = &dbf[..dbf.len() - 1];
        sink.clear();
        assert_eq!(
            decrypt_stream(&mut Cursor::new(truncated_byte), &mut sink, &id)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );

        // 5. Append 1 trailing byte after final chunk.
        let mut extended = dbf.clone();
        extended.push(0x42);
        sink.clear();
        assert_eq!(
            decrypt_stream(&mut Cursor::new(extended.as_slice()), &mut sink, &id)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );

        // 6. Flip 1 bit in chunk 0 SIV nonce.
        let mut bad_siv = dbf.clone();
        bad_siv[c0_start + 5] ^= 0x01;
        sink.clear();
        assert_eq!(
            decrypt_stream(&mut Cursor::new(bad_siv.as_slice()), &mut sink, &id)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );
    }

    #[test]
    fn invisible_salamander_256bit_cmt4_key_commitment_rejects_second_key() {
        let body_aad = encode_body_aad(&[0x55u8; 32]);
        let desc = parse_body_aad(&body_aad).unwrap();
        let dek_a = [0x10u8; 32];
        let dek_b = [0x20u8; 32];

        let (siv, ct, tag) = seal_chunk(&desc, &dek_a, 0, 1, b"dualbraid-cmt4-test").unwrap();
        assert_eq!(
            open_chunk(&desc, &dek_b, 0, 1, &siv, &ct, &tag)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );

        // Also test raw `dualbraid_core::aead::{seal_ctx, open_ctx}` key commitment directly.
        let nonce = [0x33u8; 24];
        let (raw_ct, raw_tag) = seal_ctx(
            ValidatedSuiteId::HQC256,
            &desc.body_id,
            MessageKey::from_bytes(dek_a),
            &nonce,
            b"ad",
            b"secret-message",
        )
        .unwrap();
        assert!(
            open_ctx(
                ValidatedSuiteId::HQC256,
                &desc.body_id,
                MessageKey::from_bytes(dek_b),
                &nonce,
                b"ad",
                &raw_ct,
                &raw_tag,
            )
            .is_err()
        );
    }

    #[test]
    fn rewrap_preserves_byte_identical_bulk_body_and_rotates_recipient() {
        assert_eq!(BODY_AAD_BYTES, 48);
        assert_eq!(WRAP_SECTION_BYTES, 16_141);
        assert_eq!(DBF_HEADER_BYTES, 16_189);

        let alice = UnlockedIdentity::generate().unwrap();
        let bob = UnlockedIdentity::generate().unwrap();
        let pt: Vec<u8> = (0..153_600usize)
            .map(|i| ((i * 13 + 7) & 0xFF) as u8)
            .collect();

        let mut dbf_alice = Vec::new();
        encrypt_stream(
            &mut Cursor::new(pt.as_slice()),
            &mut dbf_alice,
            &alice.public_key,
        )
        .unwrap();

        let mut dbf_bob = Vec::new();
        let summary = rewrap_stream(
            &mut Cursor::new(dbf_alice.as_slice()),
            &mut dbf_bob,
            &alice,
            &bob.public_key,
        )
        .unwrap();

        assert_eq!(dbf_alice[..BODY_AAD_BYTES], dbf_bob[..BODY_AAD_BYTES]);
        assert_ne!(
            dbf_alice[BODY_AAD_BYTES..DBF_HEADER_BYTES],
            dbf_bob[BODY_AAD_BYTES..DBF_HEADER_BYTES]
        );
        assert_eq!(dbf_alice[DBF_HEADER_BYTES..], dbf_bob[DBF_HEADER_BYTES..]);
        assert_eq!(
            summary.bulk_body_bytes as usize,
            dbf_alice.len() - DBF_HEADER_BYTES
        );

        let mut dec_bob = Vec::new();
        decrypt_stream(&mut Cursor::new(dbf_bob.as_slice()), &mut dec_bob, &bob).unwrap();
        assert_eq!(dec_bob, pt);

        let mut dec_alice = Vec::new();
        assert_eq!(
            decrypt_stream(&mut Cursor::new(dbf_bob.as_slice()), &mut dec_alice, &alice)
                .unwrap_err()
                .code,
            ExitCode::AuthenticationFailed
        );
    }

    #[test]
    fn integer_kib_rounding_matches_half_to_even_without_floats() {
        assert_eq!(format_kib_integer(0), "0.00");
        assert_eq!(format_kib_integer(128), "0.12");
        assert_eq!(format_kib_integer(256), "0.25");
        assert_eq!(format_kib_integer(384), "0.38");
        assert_eq!(format_kib_integer(8_881), "8.67");
        assert_eq!(format_kib_integer(16_189), "15.81");
        assert_eq!(format_kib_integer(65_536), "64.00");
    }

    #[test]
    fn atomic_decrypt_leaves_zero_output_and_zero_temp_files_on_final_chunk_tamper() {
        use crate::envelope::{decrypt_file, encrypt_file};
        use crate::static_kem::fill_os_random;
        use std::env;
        use std::fs;

        let mut rnd = [0u8; 8];
        fill_os_random(&mut rnd).unwrap();
        let dir = env::temp_dir().join(format!("dualbraid_file_unit_{}", hex::encode(rnd)));
        fs::create_dir_all(&dir).unwrap();

        let id = UnlockedIdentity::generate().unwrap();
        let pt_path = dir.join("plain.bin");
        let dbf_path = dir.join("cipher.dbf");
        let bad_dbf_path = dir.join("tampered.dbf");
        let out_path = dir.join("out.bin");

        let pt: Vec<u8> = (0..153_600usize)
            .map(|i| ((i * 41 + 9) & 0xFF) as u8)
            .collect();
        fs::write(&pt_path, &pt).unwrap();
        encrypt_file(&pt_path, &dbf_path, &id.public_key).unwrap();

        // Corrupt the final byte (chunk 2 CTX tag) so chunks 0 and 1 authenticate before chunk 2 fails.
        let mut bad = fs::read(&dbf_path).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        fs::write(&bad_dbf_path, &bad).unwrap();

        let err = decrypt_file(&bad_dbf_path, &out_path, &id).unwrap_err();
        assert_eq!(err.code, ExitCode::AuthenticationFailed);
        assert!(
            !out_path.exists(),
            "output file must not exist after failed decrypt"
        );

        // Confirm zero leftover staging temp files remain in the target directory.
        let leftover_temps: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".dualbraid-stage-")
            })
            .collect();
        assert!(leftover_temps.is_empty(), "leftover staging files found");

        let _ = fs::remove_dir_all(&dir);
    }
}
