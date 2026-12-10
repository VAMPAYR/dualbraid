/**
 * Reproducible Node.js v24 WebAssembly parity and security verification runner.
 *
 * Verifies:
 * 1. 100% byte-for-byte identity between WASM `kat` output and `tests/kat_vectors_v2_0.json`.
 * 2. Live WASM `self_test` (16 KDF labels, CTX AEAD, GF16 Cauchy MDS, X25519 low-order/twist,
 *    forbidden suite 0xFF01, FIXED_PAD == 0, live KEM roundtrips, handshakes, Argon2id snapshots).
 * 3. Live WASM `demo_session` for `0x0101` (B=128, 240 messages, 5% loss) and `0x0102`
 *    (B=256, 210 messages, 5% loss) confirming both Braid-F and Braid-S heal within RAM caps.
 * 4. Full-size `verify_snapshot` across the WASM linear-memory boundary for both `0x0101` and
 *    `0x0102` snapshots (valid, wrong passphrase, 1-bit tamper, downgraded Argon2id).
 * 5. `validate_frame` valid and negative rejection paths (`FIXED_PAD == 0`, `0xFF01`, bad budget).
 * 6. Fail-closed host entropy rejection (`failEntropy: true`).
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { loadDualBraidWasm } from "./dualbraid_wasm.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const KAT_JSON_PATH = path.join(REPO_ROOT, "tests", "kat_vectors_v2_0.json");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function flipLastByteBit0(hexStr) {
  const buf = Buffer.from(hexStr, "hex");
  buf[buf.length - 1] ^= 0x01;
  return buf.toString("hex");
}

function downgradeArgon2Memory(hexStr, mKib = 1024) {
  const buf = Buffer.from(hexStr, "hex");
  buf.writeUInt32BE(mKib, 12);
  return buf.toString("hex");
}

async function main() {
  const wasm = await loadDualBraidWasm();
  const initialMem = wasm.memoryStats();

  // 0. Info check
  const infoRes = wasm.invokeJson({ command: "info" });
  assert.equal(infoRes.status, 0, "info command failed");
  assert.equal(infoRes.data.schema_version, "dualbraid-wasm-v1");
  assert.equal(infoRes.data.target_arch, "wasm32");
  assert.equal(infoRes.data.research_prototype, true);

  // 1. Byte-for-byte KAT identity vs tests/kat_vectors_v2_0.json
  const diskKatBytes = readFileSync(KAT_JSON_PATH);
  const katRaw = wasm.invokeRaw({ command: "kat" });
  assert.equal(katRaw.status, 0, "WASM kat command failed");
  assert.equal(
    Buffer.compare(katRaw.bytes, diskKatBytes),
    0,
    "WASM kat output diverged from tests/kat_vectors_v2_0.json",
  );
  const wasmKatSha256 = sha256Hex(katRaw.bytes);
  const diskKatSha256 = sha256Hex(diskKatBytes);
  assert.equal(wasmKatSha256, diskKatSha256, "WASM/Disk KAT digest mismatch");
  const katDoc = JSON.parse(katRaw.bytes.toString("utf8"));

  // 2. Live WASM self_test
  const selfTestRes = wasm.invokeJson({ command: "self_test" });
  assert.equal(selfTestRes.status, 0, "WASM self_test failed");
  assert.equal(selfTestRes.data.all_passed, true, "self_test all_passed must be true");
  assert.equal(selfTestRes.data.passed_checks, selfTestRes.data.total_checks);
  assert.equal(selfTestRes.data.target_arch, "wasm32");

  // 3. Live WASM demo_session for 0x0101 (B=128, 240 msgs, 5% loss) and 0x0102 (B=256, 210 msgs, 5% loss)
  const demo101 = wasm.invokeJson({
    command: "demo_session",
    suite: "0x0101",
    budget: 128,
    messages: 240,
    loss_percent: 5,
  });
  assert.equal(demo101.status, 0, "WASM demo_session 0x0101 failed");
  assert.equal(demo101.data.snapshot_roundtrip_verified, true);
  assert.equal(demo101.data.negative_snapshot_checks_passed, true);
  assert.ok(demo101.data.frames_dropped > 0, "0x0101 must exercise packet drops");
  assert.ok(demo101.data.frames_reordered > 0, "0x0101 must exercise reordering");
  assert.ok(demo101.data.initiator_coordinates[0] >= 1, "0x0101 Braid-F initiator must heal");
  assert.ok(demo101.data.initiator_coordinates[1] >= 1, "0x0101 Braid-S initiator must heal");
  assert.ok(demo101.data.responder_coordinates[0] >= 1, "0x0101 Braid-F responder must heal");
  assert.ok(demo101.data.responder_coordinates[1] >= 1, "0x0101 Braid-S responder must heal");
  assert.ok(
    demo101.data.peak_ram_usage_bytes <= 86197,
    `0x0101 peak RAM ${demo101.data.peak_ram_usage_bytes} exceeded cap 86197`,
  );
  assert.equal(demo101.data.ram_cap_bytes, 86197);
  assert.ok(
    demo101.data.snapshot_bytes >= 16384,
    `0x0101 snapshot ${demo101.data.snapshot_bytes} B below 16,384 B`,
  );

  const demo102 = wasm.invokeJson({
    command: "demo_session",
    suite: "0x0102",
    budget: 256,
    messages: 210,
    loss_percent: 5,
  });
  assert.equal(demo102.status, 0, "WASM demo_session 0x0102 failed");
  assert.equal(demo102.data.snapshot_roundtrip_verified, true);
  assert.equal(demo102.data.negative_snapshot_checks_passed, true);
  assert.ok(demo102.data.frames_dropped > 0, "0x0102 must exercise packet drops");
  assert.ok(demo102.data.frames_reordered > 0, "0x0102 must exercise reordering");
  assert.ok(demo102.data.initiator_coordinates[0] >= 1, "0x0102 Braid-F initiator must heal");
  assert.ok(demo102.data.initiator_coordinates[1] >= 1, "0x0102 Braid-S initiator must heal");
  assert.ok(demo102.data.responder_coordinates[0] >= 1, "0x0102 Braid-F responder must heal");
  assert.ok(demo102.data.responder_coordinates[1] >= 1, "0x0102 Braid-S responder must heal");
  assert.ok(
    demo102.data.peak_ram_usage_bytes <= 107552,
    `0x0102 peak RAM ${demo102.data.peak_ram_usage_bytes} exceeded cap 107552`,
  );
  assert.equal(demo102.data.ram_cap_bytes, 107552);
  assert.ok(
    demo102.data.snapshot_bytes >= 20000,
    `0x0102 snapshot ${demo102.data.snapshot_bytes} B below 20,000 B`,
  );

  // 4. Full-size verify_snapshot across WASM linear-memory boundary for BOTH 0x0101 and 0x0102
  const snapshotChecks = {};
  for (const [label, demo] of [
    ["0x0101", demo101.data],
    ["0x0102", demo102.data],
  ]) {
    const snapHex = demo.demo_snapshot_hex;
    const pass = demo.demo_snapshot_passphrase;

    const validRes = wasm.invokeJson({
      command: "verify_snapshot",
      passphrase: pass,
      snapshot_hex: snapHex,
    });
    assert.equal(validRes.status, 0, `verify_snapshot valid (${label}) failed`);
    assert.equal(validRes.data.verified, true);
    assert.equal(validRes.data.snapshot_bytes, demo.snapshot_bytes);
    assert.equal(validRes.data.session_id_hex, demo.session_id_hex);

    const wrongRes = wasm.invokeJson({
      command: "verify_snapshot",
      passphrase: "wrong-passphrase-wasm-test",
      snapshot_hex: snapHex,
    });
    assert.equal(wrongRes.status, 3, `verify_snapshot wrong pass (${label}) must return 3`);

    const tamperRes = wasm.invokeJson({
      command: "verify_snapshot",
      passphrase: pass,
      snapshot_hex: flipLastByteBit0(snapHex),
    });
    assert.equal(tamperRes.status, 3, `verify_snapshot 1-bit tamper (${label}) must return 3`);

    const weakRes = wasm.invokeJson({
      command: "verify_snapshot",
      passphrase: pass,
      snapshot_hex: downgradeArgon2Memory(snapHex, 1024),
    });
    assert.equal(weakRes.status, 2, `verify_snapshot downgraded Argon2id (${label}) must return 2`);

    snapshotChecks[label] = {
      snapshot_bytes: demo.snapshot_bytes,
      valid_status: validRes.status,
      wrong_passphrase_status: wrongRes.status,
      tamper_1bit_status: tamperRes.status,
      downgraded_argon2id_status: weakRes.status,
    };
  }

  // 5. validate_frame valid and hostile negative checks
  const outerHex = katDoc.wire_header_vectors.outer_header_104b.encoded_hex;
  const vfOk = wasm.invokeJson({
    command: "validate_frame",
    suite: "0x0101",
    budget: 128,
    frame_hex: outerHex,
  });
  assert.equal(vfOk.status, 0);
  assert.equal(vfOk.data.valid, true);

  const badPadBuf = Buffer.from(outerHex, "hex");
  badPadBuf[3] &= ~0x01;
  const vfBadPad = wasm.invokeJson({
    command: "validate_frame",
    suite: "0x0101",
    budget: 128,
    frame_hex: badPadBuf.toString("hex"),
  });
  assert.equal(vfBadPad.status, 2, "FIXED_PAD == 0 must return status 2");

  const vfForbiddenSuite = wasm.invokeJson({
    command: "validate_frame",
    suite: "0xFF01",
    budget: 128,
    frame_hex: outerHex,
  });
  assert.equal(vfForbiddenSuite.status, 2, "0xFF01 must return status 2");

  const vfBadBudget = wasm.invokeJson({
    command: "validate_frame",
    suite: "0x0101",
    budget: 96,
    frame_hex: outerHex,
  });
  assert.equal(vfBadBudget.status, 2, "budget 96 must return status 2");

  const vfBadHex = wasm.invokeJson({
    command: "validate_frame",
    suite: "0x0101",
    budget: 128,
    frame_hex: "zzzz",
  });
  assert.equal(vfBadHex.status, 2, "invalid hex must return status 2");

  // 6. Fail-closed entropy failure test (failEntropy: true)
  const badEntropyWasm = await loadDualBraidWasm({ failEntropy: true });
  const detKatUnderBadRng = badEntropyWasm.invokeRaw({ command: "kat" });
  assert.equal(detKatUnderBadRng.status, 0, "pure deterministic kat must not require CSPRNG");
  assert.equal(Buffer.compare(detKatUnderBadRng.bytes, diskKatBytes), 0);

  const demoUnderBadRng = badEntropyWasm.invokeJson({
    command: "demo_session",
    suite: "0x0101",
    budget: 128,
    messages: 1,
    loss_percent: 0,
  });
  assert.equal(
    demoUnderBadRng.status,
    2,
    "demo_session must fail closed with InvalidInput (2) when host_getrandom fails",
  );
  assert.equal(demoUnderBadRng.data.ok, false);

  const selfTestUnderBadRng = badEntropyWasm.invokeJson({ command: "self_test" });
  assert.notEqual(
    selfTestUnderBadRng.status,
    0,
    "self_test must fail closed when host_getrandom fails",
  );

  const peakMem = wasm.memoryStats();

  const summary = {
    schema_version: "dualbraid-wasm-verify-v1",
    node_version: process.version,
    target_arch: infoRes.data.target_arch,
    wasm_binary_bytes: wasm.wasmBytesLength,
    wasm_initial_memory: initialMem,
    wasm_peak_memory: peakMem,
    kat_byte_identical: true,
    kat_bytes: katRaw.bytes.length,
    kat_sha256: wasmKatSha256,
    self_test: {
      passed_checks: selfTestRes.data.passed_checks,
      total_checks: selfTestRes.data.total_checks,
      all_passed: selfTestRes.data.all_passed,
    },
    demo_sessions: {
      "0x0101": {
        budget_bytes: demo101.data.budget_bytes,
        messages_requested: demo101.data.messages_requested,
        loss_percent: demo101.data.loss_percent,
        frames_sent: demo101.data.frames_sent,
        frames_delivered: demo101.data.frames_delivered,
        frames_dropped: demo101.data.frames_dropped,
        frames_reordered: demo101.data.frames_reordered,
        initiator_coordinates: demo101.data.initiator_coordinates,
        responder_coordinates: demo101.data.responder_coordinates,
        peak_ram_usage_bytes: demo101.data.peak_ram_usage_bytes,
        ram_cap_bytes: demo101.data.ram_cap_bytes,
        snapshot_bytes: demo101.data.snapshot_bytes,
        snapshot_roundtrip_verified: demo101.data.snapshot_roundtrip_verified,
        negative_snapshot_checks_passed: demo101.data.negative_snapshot_checks_passed,
      },
      "0x0102": {
        budget_bytes: demo102.data.budget_bytes,
        messages_requested: demo102.data.messages_requested,
        loss_percent: demo102.data.loss_percent,
        frames_sent: demo102.data.frames_sent,
        frames_delivered: demo102.data.frames_delivered,
        frames_dropped: demo102.data.frames_dropped,
        frames_reordered: demo102.data.frames_reordered,
        initiator_coordinates: demo102.data.initiator_coordinates,
        responder_coordinates: demo102.data.responder_coordinates,
        peak_ram_usage_bytes: demo102.data.peak_ram_usage_bytes,
        ram_cap_bytes: demo102.data.ram_cap_bytes,
        snapshot_bytes: demo102.data.snapshot_bytes,
        snapshot_roundtrip_verified: demo102.data.snapshot_roundtrip_verified,
        negative_snapshot_checks_passed: demo102.data.negative_snapshot_checks_passed,
      },
    },
    verify_snapshot_boundary: snapshotChecks,
    validate_frame: {
      valid_status: vfOk.status,
      fixed_pad_zero_status: vfBadPad.status,
      forbidden_suite_0xff01_status: vfForbiddenSuite.status,
      bad_budget_96_status: vfBadBudget.status,
      bad_hex_status: vfBadHex.status,
    },
    fail_closed_entropy: {
      deterministic_kat_status: detKatUnderBadRng.status,
      demo_session_rejected_status: demoUnderBadRng.status,
      self_test_rejected_status: selfTestUnderBadRng.status,
    },
    all_passed: true,
  };

  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.stack : String(err)}\n`);
  process.exit(1);
});
