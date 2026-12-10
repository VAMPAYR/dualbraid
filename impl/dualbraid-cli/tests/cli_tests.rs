//! Integration tests invoking the compiled `dualbraid-cli` binary directly to verify
//! Tier 2 CLI contracts, Tier 3 research-prototype labeling, JSON schema parity,
//! stdin/stdout/stderr separation, and exact documented exit codes (`0`, `2`, `3`, `6`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn write_bytes(label: &str, data: &[u8]) -> Self {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("dualbraid_cli_test_{pid}_{seq}_{label}"));
        fs::write(&path, data).expect("write temp snapshot file");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn path_str(&self) -> &str {
        self.path.to_str().expect("utf8 temp path")
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dualbraid-cli"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("failed to execute dualbraid-cli binary")
}

#[test]
fn cli_help_root_and_all_subcommands_exit_0_non_interactive() {
    let root = run_cli(&["--help"]);
    assert_eq!(root.status.code(), Some(0));
    assert!(root.stderr.is_empty(), "root --help must keep stderr empty");
    let root_stdout = String::from_utf8(root.stdout).expect("utf8 stdout");
    assert!(
        root_stdout.contains("RESEARCH PROTOTYPE WARNING"),
        "root --help missing research-prototype warning"
    );
    assert!(root_stdout.contains("EXIT CODES:"));
    assert!(root_stdout.contains("dualbraid-cli-v1"));

    for sub in [
        "info",
        "kat",
        "demo-session",
        "self-test",
        "validate-frame",
        "verify-snapshot",
    ] {
        let out = run_cli(&[sub, "--help"]);
        assert_eq!(out.status.code(), Some(0), "{sub} --help exit code");
        assert!(
            out.stderr.is_empty(),
            "{sub} --help must keep stderr empty: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        assert!(
            stdout.contains("--json"),
            "{sub} --help must document --json option"
        );
        assert!(
            stdout.contains("RESEARCH PROTOTYPE WARNING"),
            "{sub} --help must display Tier 3 research-prototype notice"
        );
        if sub == "verify-snapshot" {
            assert!(
                stdout.contains("--file"),
                "verify-snapshot --help must document --file option"
            );
            assert!(
                stdout.contains("--hex"),
                "verify-snapshot --help must document --hex option"
            );
            assert!(
                !stdout.contains("-f,"),
                "verify-snapshot --help must not define short flag -f"
            );
        }
    }
}

#[test]
fn cli_info_and_kat_json_contracts_and_determinism() {
    let info_out = run_cli(&["info", "--json"]);
    assert_eq!(info_out.status.code(), Some(0));
    assert!(info_out.stderr.is_empty());
    let info_json: Value = serde_json::from_slice(&info_out.stdout).expect("valid info JSON");
    assert_eq!(info_json["schema_version"], "dualbraid-cli-v1");
    assert_eq!(info_json["command"], "info");
    assert_eq!(info_json["protocol"], "DualBraid v1.1");
    assert_eq!(info_json["research_prototype"], true);
    assert!(
        info_json["research_prototype_notice"]
            .as_str()
            .expect("notice string")
            .contains("RESEARCH PROTOTYPE WARNING")
    );
    assert_eq!(info_json["suites"].as_array().expect("suites").len(), 2);
    for code in ["0", "2", "3", "4", "5", "6"] {
        assert!(
            info_json["exit_codes"][code].is_string(),
            "missing exit code {code}"
        );
    }

    let kat_out_1 = run_cli(&["kat", "--json"]);
    let kat_out_2 = run_cli(&["kat", "--json"]);
    assert_eq!(kat_out_1.status.code(), Some(0));
    assert_eq!(kat_out_2.status.code(), Some(0));
    assert!(kat_out_1.stderr.is_empty());
    assert!(kat_out_2.stderr.is_empty());
    assert_eq!(
        kat_out_1.stdout, kat_out_2.stdout,
        "kat --json output must be byte-for-byte deterministic"
    );
    let kat_json: Value = serde_json::from_slice(&kat_out_1.stdout).expect("valid kat JSON");
    assert_eq!(kat_json["schema_version"], "dualbraid-cli-v1");
    assert_eq!(kat_json["command"], "kat");
    assert_eq!(
        kat_json["canonical_domain_labels"]
            .as_array()
            .expect("labels")
            .len(),
        16
    );
    assert_eq!(
        kat_json["x25519_validation_vectors"]["rejected_low_order_hex"]
            .as_array()
            .expect("8 low-order points")
            .len(),
        8
    );
    assert_eq!(
        kat_json["x25519_validation_vectors"]["all_negative_rejected_verified"],
        true
    );
    assert_eq!(
        kat_json["suite_registry_vectors"]["all_rejected_verified"],
        true
    );
    assert_eq!(kat_json["ram_caps"].as_array().expect("ram_caps").len(), 6);
}

#[test]
fn cli_self_test_json_passes_exit_0() {
    let out = run_cli(&["self-test", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "self-test failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid self-test JSON");
    assert_eq!(json["schema_version"], "dualbraid-cli-v1");
    assert_eq!(json["command"], "self-test");
    assert_eq!(json["all_passed"], true);
    assert_eq!(json["passed_checks"], json["total_checks"]);
}

#[test]
fn cli_demo_session_and_verify_snapshot_exit_0_2_and_3() {
    let out = run_cli(&[
        "demo-session",
        "--suite",
        "0x0101",
        "--budget",
        "128",
        "--messages",
        "140",
        "--loss-percent",
        "5",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "demo-session failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid demo-session JSON");
    assert_eq!(json["schema_version"], "dualbraid-cli-v1");
    assert_eq!(json["command"], "demo-session");
    assert_eq!(json["suite_id_hex"], "0x0101");
    assert_eq!(json["budget_bytes"], 128);
    assert_eq!(json["snapshot_roundtrip_verified"], true);
    assert!(json["frames_dropped"].as_u64().expect("dropped") > 0);
    assert!(json["frames_reordered"].as_u64().expect("reordered") > 0);
    assert!(
        json["peak_ram_usage_bytes"].as_u64().expect("peak_ram")
            <= json["ram_cap_bytes"].as_u64().expect("ram_cap")
    );
    let init_coords = json["initiator_coordinates"]
        .as_array()
        .expect("init_coords");
    let resp_coords = json["responder_coordinates"]
        .as_array()
        .expect("resp_coords");
    assert!(
        init_coords[0].as_u64().expect("init e_f") >= 2
            && resp_coords[0].as_u64().expect("resp e_f") >= 2,
        "expected Braid-F healing >= 2, got init={init_coords:?} resp={resp_coords:?}"
    );

    // Verify full dual-braid (Braid-F and Braid-S) epoch healing under 5% loss at B=128B (`220` rounds).
    let dual_heal_out = run_cli(&[
        "demo-session",
        "--suite",
        "0x0101",
        "--budget",
        "128",
        "--messages",
        "220",
        "--loss-percent",
        "5",
        "--json",
    ]);
    assert_eq!(dual_heal_out.status.code(), Some(0));
    assert!(dual_heal_out.stderr.is_empty());
    let dual_json: Value =
        serde_json::from_slice(&dual_heal_out.stdout).expect("valid dual-heal JSON");
    let dh_init = dual_json["initiator_coordinates"]
        .as_array()
        .expect("dh_init");
    let dh_resp = dual_json["responder_coordinates"]
        .as_array()
        .expect("dh_resp");
    assert!(
        dh_init[0].as_u64().expect("dh init e_f") >= 2
            && dh_resp[0].as_u64().expect("dh resp e_f") >= 2,
        "expected Braid-F healing >= 2, got init={dh_init:?} resp={dh_resp:?}"
    );
    assert!(
        dh_init[1].as_u64().expect("dh init e_s") >= 1
            && dh_resp[1].as_u64().expect("dh resp e_s") >= 1,
        "expected Braid-S healing >= 1, got init={dh_init:?} resp={dh_resp:?}"
    );

    let snapshot_hex = json["demo_snapshot_hex"]
        .as_str()
        .expect("demo_snapshot_hex");
    let passphrase = json["demo_snapshot_passphrase"]
        .as_str()
        .expect("demo_snapshot_passphrase");
    let snap_raw = hex::decode(snapshot_hex).expect("decode snapshot");
    let ok_file = TempFileGuard::write_bytes("demo_ok.snap", &snap_raw);

    // Valid snapshot + valid passphrase -> exit 0 (passed via --file to support full v2.0 snapshots).
    let ok_snap = run_cli(&[
        "verify-snapshot",
        "--passphrase",
        passphrase,
        "--file",
        ok_file.path_str(),
        "--json",
    ]);
    assert_eq!(ok_snap.status.code(), Some(0));
    assert!(ok_snap.stderr.is_empty());
    let snap_json: Value = serde_json::from_slice(&ok_snap.stdout).expect("valid snapshot JSON");
    assert_eq!(snap_json["schema_version"], "dualbraid-cli-v1");
    assert_eq!(snap_json["command"], "verify-snapshot");
    assert_eq!(snap_json["verified"], true);
    assert_eq!(snap_json["session_id_hex"], json["session_id_hex"]);

    // Wrong passphrase -> strictly exit 3, non-empty stderr, empty stdout.
    let wrong_pass = run_cli(&[
        "verify-snapshot",
        "--passphrase",
        "wrong-passphrase-for-exit-3",
        "--file",
        ok_file.path_str(),
        "--json",
    ]);
    assert_eq!(wrong_pass.status.code(), Some(3));
    assert!(wrong_pass.stdout.is_empty());
    assert!(!wrong_pass.stderr.is_empty());

    // 1-bit tampered CTX tag -> strictly exit 3, non-empty stderr, empty stdout.
    let mut snap_bytes = snap_raw.clone();
    let last = snap_bytes.len() - 1;
    snap_bytes[last] ^= 0x01;
    let tampered_file = TempFileGuard::write_bytes("demo_tampered.snap", &snap_bytes);
    let tampered_out = run_cli(&[
        "verify-snapshot",
        "--passphrase",
        passphrase,
        "--file",
        tampered_file.path_str(),
        "--json",
    ]);
    assert_eq!(tampered_out.status.code(), Some(3));
    assert!(tampered_out.stdout.is_empty());
    assert!(!tampered_out.stderr.is_empty());

    // Downgraded Argon2id m_cost (< 65,536 KiB) -> strictly exit 2, non-empty stderr, empty stdout.
    let mut weak_bytes = snap_raw;
    weak_bytes[12..16].copy_from_slice(&1024u32.to_be_bytes());
    let weak_file = TempFileGuard::write_bytes("demo_weak.snap", &weak_bytes);
    let weak_out = run_cli(&[
        "verify-snapshot",
        "--passphrase",
        passphrase,
        "--file",
        weak_file.path_str(),
        "--json",
    ]);
    assert_eq!(weak_out.status.code(), Some(2));
    assert!(weak_out.stdout.is_empty());
    assert!(!weak_out.stderr.is_empty());
}

#[test]
fn cli_invalid_inputs_and_malformed_frames_exit_2_with_stderr_only() {
    let kat_out = run_cli(&["kat", "--json"]);
    assert_eq!(kat_out.status.code(), Some(0));
    let kat_json: Value = serde_json::from_slice(&kat_out.stdout).expect("valid kat JSON");
    let valid_outer_hex = kat_json["wire_header_vectors"]["outer_header_104b"]["encoded_hex"]
        .as_str()
        .expect("outer header hex");

    // Valid 104 B Layer 1 OuterHeader -> exit 0.
    let valid_out = run_cli(&[
        "validate-frame",
        "--suite",
        "0x0101",
        "--budget",
        "128",
        "--hex",
        valid_outer_hex,
        "--json",
    ]);
    assert_eq!(valid_out.status.code(), Some(0));
    assert!(valid_out.stderr.is_empty());
    let valid_json: Value = serde_json::from_slice(&valid_out.stdout).expect("valid frame JSON");
    assert_eq!(valid_json["schema_version"], "dualbraid-cli-v1");
    assert_eq!(valid_json["valid"], true);
    assert_eq!(valid_json["input_bytes"], 104);

    // Mutated FIXED_PAD == 0 -> exit 2.
    let mut no_fixed_pad = hex::decode(valid_outer_hex).expect("hex decode");
    no_fixed_pad[3] &= !0x01;
    let no_fixed_pad_hex = hex::encode(&no_fixed_pad);

    // Mutated low-order X25519 key (all zeros) -> exit 2.
    let mut low_order_x = hex::decode(valid_outer_hex).expect("hex decode");
    low_order_x[24..56].fill(0u8);
    let low_order_x_hex = hex::encode(&low_order_x);

    let bad_invocations: Vec<Vec<&str>> = vec![
        vec![
            "demo-session",
            "--suite",
            "0xFF01",
            "--budget",
            "128",
            "--messages",
            "10",
            "--json",
        ],
        vec![
            "demo-session",
            "--suite",
            "0x0101",
            "--budget",
            "96",
            "--messages",
            "10",
            "--json",
        ],
        vec![
            "demo-session",
            "--suite",
            "0x0101",
            "--budget",
            "128",
            "--messages",
            "10",
            "--loss-percent",
            "31",
            "--json",
        ],
        vec![
            "validate-frame",
            "--suite",
            "0x0101",
            "--budget",
            "128",
            "--hex",
            "not-valid-hex!!",
        ],
        vec![
            "validate-frame",
            "--suite",
            "0x0101",
            "--budget",
            "128",
            "--hex",
            &no_fixed_pad_hex,
        ],
        vec![
            "validate-frame",
            "--suite",
            "0x0101",
            "--budget",
            "128",
            "--hex",
            &low_order_x_hex,
        ],
        vec![
            "validate-frame",
            "--suite",
            "0xFF01",
            "--budget",
            "128",
            "--hex",
            valid_outer_hex,
        ],
        vec![
            "validate-frame",
            "--suite",
            "0x0101",
            "--budget",
            "96",
            "--hex",
            valid_outer_hex,
        ],
    ];

    for args in bad_invocations {
        let out = run_cli(&args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}",
            out.status.code()
        );
        assert!(
            out.stdout.is_empty(),
            "expected empty stdout on exit 2 for {args:?}"
        );
        assert!(
            !out.stderr.is_empty(),
            "expected non-empty stderr on exit 2 for {args:?}"
        );
    }
}

#[test]
fn cli_verify_snapshot_file_large_snapshots_and_exit_0_2_3_6() {
    // Generate 18,089 B (17.67 KiB) snapshot for 0x0101 (B=128B, 160 rounds, 5% loss) and
    // 23,863 B (23.30 KiB) snapshot for 0x0102 (B=128B, 10 rounds, 0% loss). Both exceed
    // Windows 32,767-char CLI arg limits when hex-encoded, exercising --file cleanly.
    for (suite, messages, loss, min_bytes) in [
        ("0x0101", "160", "5", 16_384usize),
        ("0x0102", "10", "0", 20_000usize),
    ] {
        let demo_out = run_cli(&[
            "demo-session",
            "--suite",
            suite,
            "--budget",
            "128",
            "--messages",
            messages,
            "--loss-percent",
            loss,
            "--json",
        ]);
        assert_eq!(
            demo_out.status.code(),
            Some(0),
            "demo-session {suite} failed: {}",
            String::from_utf8_lossy(&demo_out.stderr)
        );
        assert!(demo_out.stderr.is_empty());
        let demo_json: Value = serde_json::from_slice(&demo_out.stdout).expect("valid demo JSON");
        let snapshot_bytes = demo_json["snapshot_bytes"]
            .as_u64()
            .expect("snapshot_bytes") as usize;
        let snapshot_hex = demo_json["demo_snapshot_hex"]
            .as_str()
            .expect("demo_snapshot_hex");
        let passphrase = demo_json["demo_snapshot_passphrase"]
            .as_str()
            .expect("demo_snapshot_passphrase");
        assert!(
            snapshot_bytes >= min_bytes,
            "expected {suite} snapshot >= {min_bytes} B, got {snapshot_bytes} B"
        );
        assert!(
            snapshot_hex.len() > 32_767,
            "expected {suite} hex length > 32,767 chars to exercise large --file path, got {}",
            snapshot_hex.len()
        );

        // 1a. Valid UTF-8 hex snapshot file (with trailing newline) -> exit 0, valid JSON, empty stderr.
        let hex_payload = format!("{snapshot_hex}\n");
        let hex_file =
            TempFileGuard::write_bytes(&format!("{suite}_valid.hex"), hex_payload.as_bytes());
        let ok_hex_out = run_cli(&[
            "verify-snapshot",
            "--passphrase",
            passphrase,
            "--file",
            hex_file.path_str(),
            "--json",
        ]);
        assert_eq!(
            ok_hex_out.status.code(),
            Some(0),
            "verify-snapshot --file (hex, {suite}) failed: {}",
            String::from_utf8_lossy(&ok_hex_out.stderr)
        );
        assert!(ok_hex_out.stderr.is_empty());
        let ok_hex_json: Value =
            serde_json::from_slice(&ok_hex_out.stdout).expect("valid verify-snapshot JSON");
        assert_eq!(ok_hex_json["schema_version"], "dualbraid-cli-v1");
        assert_eq!(ok_hex_json["command"], "verify-snapshot");
        assert_eq!(ok_hex_json["verified"], true);
        assert_eq!(ok_hex_json["snapshot_bytes"], snapshot_bytes);
        assert_eq!(ok_hex_json["suite_id_hex"], suite);
        assert_eq!(ok_hex_json["session_id_hex"], demo_json["session_id_hex"]);

        // 1b. Valid raw binary snapshot file -> exit 0, valid JSON, empty stderr.
        let raw_bytes = hex::decode(snapshot_hex).expect("decode snapshot hex");
        let bin_file = TempFileGuard::write_bytes(&format!("{suite}_valid.bin"), &raw_bytes);
        let ok_bin_out = run_cli(&[
            "verify-snapshot",
            "--passphrase",
            passphrase,
            "--file",
            bin_file.path_str(),
            "--json",
        ]);
        assert_eq!(ok_bin_out.status.code(), Some(0));
        assert!(ok_bin_out.stderr.is_empty());
        let ok_bin_json: Value =
            serde_json::from_slice(&ok_bin_out.stdout).expect("valid binary verify-snapshot JSON");
        assert_eq!(ok_bin_json["verified"], true);
        assert_eq!(ok_bin_json["snapshot_bytes"], snapshot_bytes);
        assert_eq!(ok_bin_json["session_id_hex"], demo_json["session_id_hex"]);

        // 2. 1-bit tampered snapshot file -> exit 3, empty stdout, non-empty stderr.
        let mut tampered_bytes = raw_bytes.clone();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] ^= 0x01;
        let tampered_hex_file = TempFileGuard::write_bytes(
            &format!("{suite}_tampered.hex"),
            hex::encode(&tampered_bytes).as_bytes(),
        );
        let tampered_out = run_cli(&[
            "verify-snapshot",
            "--passphrase",
            passphrase,
            "--file",
            tampered_hex_file.path_str(),
            "--json",
        ]);
        assert_eq!(tampered_out.status.code(), Some(3));
        assert!(tampered_out.stdout.is_empty());
        assert!(!tampered_out.stderr.is_empty());

        // 3. Wrong passphrase -> exit 3, empty stdout, non-empty stderr.
        let wrong_pass_out = run_cli(&[
            "verify-snapshot",
            "--passphrase",
            "wrong-passphrase-for-file-exit-3",
            "--file",
            hex_file.path_str(),
            "--json",
        ]);
        assert_eq!(wrong_pass_out.status.code(), Some(3));
        assert!(wrong_pass_out.stdout.is_empty());
        assert!(!wrong_pass_out.stderr.is_empty());

        // 4. Weak Argon2id header (m_cost < 65,536 KiB) -> exit 2, empty stdout, non-empty stderr.
        let mut weak_bytes = raw_bytes;
        weak_bytes[12..16].copy_from_slice(&1024u32.to_be_bytes());
        let weak_file = TempFileGuard::write_bytes(
            &format!("{suite}_weak.hex"),
            hex::encode(&weak_bytes).as_bytes(),
        );
        let weak_out = run_cli(&[
            "verify-snapshot",
            "--passphrase",
            passphrase,
            "--file",
            weak_file.path_str(),
            "--json",
        ]);
        assert_eq!(weak_out.status.code(), Some(2));
        assert!(weak_out.stdout.is_empty());
        assert!(!weak_out.stderr.is_empty());
    }

    // 5. Missing file path -> exit 6 (IoError), empty stdout, non-empty stderr.
    let missing_path = std::env::temp_dir().join(format!(
        "dualbraid_cli_nonexistent_{}_{}.snap",
        std::process::id(),
        TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&missing_path);
    assert!(!missing_path.exists());
    let missing_out = run_cli(&[
        "verify-snapshot",
        "--passphrase",
        "unused",
        "--file",
        missing_path.to_str().expect("utf8 missing path"),
        "--json",
    ]);
    assert_eq!(missing_out.status.code(), Some(6));
    assert!(missing_out.stdout.is_empty());
    assert!(!missing_out.stderr.is_empty());

    // 6. Empty file, corrupt text file, and mutual-exclusion misuse -> exit 2.
    let empty_file = TempFileGuard::write_bytes("empty.snap", b"");
    let corrupt_file = TempFileGuard::write_bytes("corrupt.snap", b"not-valid-hex-or-snapshot!!");
    assert!(empty_file.path().is_file());
    for bad_args in [
        vec![
            "verify-snapshot",
            "--passphrase",
            "unused",
            "--file",
            empty_file.path_str(),
        ],
        vec![
            "verify-snapshot",
            "--passphrase",
            "unused",
            "--file",
            corrupt_file.path_str(),
        ],
        vec![
            "verify-snapshot",
            "--passphrase",
            "unused",
            "--hex",
            "deadbeef",
            "--file",
            empty_file.path_str(),
        ],
        vec!["verify-snapshot", "--passphrase", "unused"],
    ] {
        let out = run_cli(&bad_args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}, got {:?}",
            out.status.code()
        );
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
}
