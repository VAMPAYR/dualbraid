//! `DualBraid` v1.1 zero-C, zero-floating-point WebAssembly target and parity harness (`PBI-007A`).
//!
//! Compiles `dualbraid-core` cleanly to `wasm32-unknown-unknown` with `getrandom_backend="custom"`
//! bridged fail-closed to a host CSPRNG (`env.host_getrandom`). All `unsafe` ABI code is strictly
//! isolated inside [`ffi`]; [`api`] and [`kat`] enforce `#![forbid(unsafe_code)]`.

#![deny(warnings, missing_docs)]

pub mod api;
pub mod ffi;
pub mod kat;

#[cfg(test)]
mod tests {
    use super::api::{WasmStatus, dispatch_request, run_prepared_bench_batch};
    use super::kat::build_kat_json_payload;

    #[test]
    fn kat_json_matches_frozen_kat_vectors_byte_for_byte() {
        let (status, bytes) = dispatch_request(r#"{"command":"kat"}"#);
        assert_eq!(status, WasmStatus::Success.as_u32());
        let direct = build_kat_json_payload().expect("kat generation must succeed");
        assert_eq!(bytes, direct.as_bytes());
        let disk_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/kat_vectors_v2_0.json"
        );
        let disk_bytes = std::fs::read(disk_path).expect("v2.0 kat_vectors_v2_0.json must exist");
        assert_eq!(bytes, disk_bytes);
    }

    #[test]
    fn info_and_self_test_succeed_and_reject_invalid_requests() {
        let (info_st, info_bytes) = dispatch_request(r#"{"command":"info"}"#);
        assert_eq!(info_st, WasmStatus::Success.as_u32());
        let info_str = String::from_utf8(info_bytes).expect("utf8");
        assert!(info_str.contains("\"dualbraid-wasm-v1\""));
        assert!(info_str.contains("\"0x0101\""));
        assert!(info_str.contains("\"0x0102\""));

        let (st_code, st_bytes) = dispatch_request(r#"{"command":"self_test"}"#);
        assert_eq!(st_code, WasmStatus::Success.as_u32());
        let st_str = String::from_utf8(st_bytes).expect("utf8");
        assert!(st_str.contains("\"all_passed\": true"));

        let (bad_cmd, _) = dispatch_request(r#"{"command":"nonexistent"}"#);
        assert_eq!(bad_cmd, WasmStatus::InvalidInput.as_u32());

        let (float_req, _) = dispatch_request(r#"{"command":"demo_session","budget":128.5}"#);
        assert_eq!(float_req, WasmStatus::InvalidInput.as_u32());
    }

    #[test]
    fn demo_session_and_verify_snapshot_roundtrip_and_negatives() {
        let (st101, b101) = dispatch_request(
            r#"{"command":"demo_session","suite":"0x0101","budget":128,"messages":30,"loss_percent":5}"#,
        );
        assert_eq!(st101, WasmStatus::Success.as_u32());
        let j101: serde_json::Value = serde_json::from_slice(&b101).expect("valid json");
        assert_eq!(j101["snapshot_roundtrip_verified"], true);
        assert_eq!(j101["negative_snapshot_checks_passed"], true);
        let snap_hex = j101["demo_snapshot_hex"].as_str().expect("hex");
        let snap_pass = j101["demo_snapshot_passphrase"].as_str().expect("pass");

        let ok_req = format!(
            r#"{{"command":"verify_snapshot","passphrase":"{snap_pass}","snapshot_hex":"{snap_hex}"}}"#
        );
        let (ok_st, _) = dispatch_request(&ok_req);
        assert_eq!(ok_st, WasmStatus::Success.as_u32());

        let wrong_req = format!(
            r#"{{"command":"verify_snapshot","passphrase":"wrong-pass","snapshot_hex":"{snap_hex}"}}"#
        );
        let (wrong_st, _) = dispatch_request(&wrong_req);
        assert_eq!(wrong_st, WasmStatus::AuthenticationFailed.as_u32());

        let mut weak_bytes = hex::decode(snap_hex).expect("hex decode");
        weak_bytes[12..16].copy_from_slice(&1024u32.to_be_bytes());
        let weak_hex = hex::encode(&weak_bytes);
        let weak_req = format!(
            r#"{{"command":"verify_snapshot","passphrase":"{snap_pass}","snapshot_hex":"{weak_hex}"}}"#
        );
        let (weak_st, _) = dispatch_request(&weak_req);
        assert_eq!(weak_st, WasmStatus::InvalidInput.as_u32());

        let (st102, b102) = dispatch_request(
            r#"{"command":"demo_session","suite":"0x0102","budget":256,"messages":10,"loss_percent":0}"#,
        );
        assert_eq!(st102, WasmStatus::Success.as_u32());
        let j102: serde_json::Value = serde_json::from_slice(&b102).expect("valid json");
        assert_eq!(j102["snapshot_roundtrip_verified"], true);
        assert_eq!(j102["negative_snapshot_checks_passed"], true);
    }

    #[test]
    fn validate_frame_accepts_valid_and_rejects_hostile_inputs() {
        let kat_str = build_kat_json_payload().expect("kat");
        let kat_val: serde_json::Value = serde_json::from_str(&kat_str).expect("json");
        let outer_hex = kat_val["wire_header_vectors"]["outer_header_104b"]["encoded_hex"]
            .as_str()
            .expect("outer_hex");

        let ok_req = format!(
            r#"{{"command":"validate_frame","suite":"0x0101","budget":128,"frame_hex":"{outer_hex}"}}"#
        );
        let (ok_st, _) = dispatch_request(&ok_req);
        assert_eq!(ok_st, WasmStatus::Success.as_u32());

        let mut no_pad = hex::decode(outer_hex).expect("hex");
        no_pad[3] &= !0x01;
        let bad_pad_req = format!(
            r#"{{"command":"validate_frame","suite":"0x0101","budget":128,"frame_hex":"{}"}}"#,
            hex::encode(&no_pad)
        );
        assert_eq!(
            dispatch_request(&bad_pad_req).0,
            WasmStatus::InvalidInput.as_u32()
        );

        let bad_suite_req = format!(
            r#"{{"command":"validate_frame","suite":"0xFF01","budget":128,"frame_hex":"{outer_hex}"}}"#
        );
        assert_eq!(
            dispatch_request(&bad_suite_req).0,
            WasmStatus::InvalidInput.as_u32()
        );
    }

    #[test]
    fn bench_prepare_run_and_clear_work_cleanly() {
        let (p_st, _) =
            dispatch_request(r#"{"command":"bench_prepare","op":"ctx_aead_seal_open_256b"}"#);
        assert_eq!(p_st, WasmStatus::Success.as_u32());
        assert_eq!(run_prepared_bench_batch(5), WasmStatus::Success.as_u32());
        let (c_st, _) = dispatch_request(r#"{"command":"bench_clear"}"#);
        assert_eq!(c_st, WasmStatus::Success.as_u32());

        let (op_st, op_bytes) = dispatch_request(
            r#"{"command":"bench_op","op":"session_100msg","iterations":1,"suite":"0x0101","budget":128}"#,
        );
        assert_eq!(op_st, WasmStatus::Success.as_u32());
        let op_j: serde_json::Value = serde_json::from_slice(&op_bytes).expect("json");
        assert_eq!(op_j["completed"], true);
        assert_eq!(op_j["last_frame_bytes"], 344);
    }
}
