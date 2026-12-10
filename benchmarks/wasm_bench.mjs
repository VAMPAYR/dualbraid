/**
 * WebAssembly release benchmark runner paired identically with `benchmarks/native_bench`.
 *
 * Uses Node.js built-in `process.hrtime.bigint()` around direct `db_bench_run(batch_iters)`
 * calls so zero JSON serialization or host-copy overhead enters the timed region.
 * Reports both steady-state protocol-only linear memory and peak linear memory including
 * `Argon2id` (`m = 65536 KiB`, `t = 3`, `p = 1`).
 */

import { loadDualBraidWasm } from "../impl/dualbraid-wasm/js/dualbraid_wasm.mjs";

function buildSchedule() {
  const cases = [
    {
      id: "x25519_keygen_dh",
      category: "primitive",
      op: "x25519_keygen_dh",
      suite: null,
      budget: null,
      warmup_batches: 5,
      sample_batches: 25,
      batch_iters: 20,
      unit_divisor: 20,
    },
    {
      id: "mlkem1024_keygen",
      category: "primitive",
      op: "mlkem1024_keygen",
      suite: null,
      budget: null,
      warmup_batches: 5,
      sample_batches: 25,
      batch_iters: 20,
      unit_divisor: 20,
    },
    {
      id: "mlkem1024_encaps",
      category: "primitive",
      op: "mlkem1024_encaps",
      suite: null,
      budget: null,
      warmup_batches: 5,
      sample_batches: 25,
      batch_iters: 20,
      unit_divisor: 20,
    },
    {
      id: "mlkem1024_decaps",
      category: "primitive",
      op: "mlkem1024_decaps",
      suite: null,
      budget: null,
      warmup_batches: 5,
      sample_batches: 25,
      batch_iters: 20,
      unit_divisor: 20,
    },
    {
      id: "hqc256_keygen",
      category: "primitive",
      op: "hqc256_keygen",
      suite: null,
      budget: null,
      warmup_batches: 3,
      sample_batches: 15,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "hqc256_encaps",
      category: "primitive",
      op: "hqc256_encaps",
      suite: null,
      budget: null,
      warmup_batches: 3,
      sample_batches: 15,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "hqc256_decaps",
      category: "primitive",
      op: "hqc256_decaps",
      suite: null,
      budget: null,
      warmup_batches: 3,
      sample_batches: 15,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "efrodo1344_keygen",
      category: "primitive",
      op: "efrodo1344_keygen",
      suite: null,
      budget: null,
      warmup_batches: 2,
      sample_batches: 11,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "efrodo1344_encaps",
      category: "primitive",
      op: "efrodo1344_encaps",
      suite: null,
      budget: null,
      warmup_batches: 2,
      sample_batches: 11,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "efrodo1344_decaps",
      category: "primitive",
      op: "efrodo1344_decaps",
      suite: null,
      budget: null,
      warmup_batches: 2,
      sample_batches: 11,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "gf16_cauchy_mlkem_b128_encode_decode",
      category: "primitive",
      op: "gf16_cauchy_mlkem_b128_encode_decode",
      suite: null,
      budget: null,
      warmup_batches: 5,
      sample_batches: 25,
      batch_iters: 5,
      unit_divisor: 5,
    },
    {
      id: "gf16_cauchy_hqc_b128_encode_decode",
      category: "primitive",
      op: "gf16_cauchy_hqc_b128_encode_decode",
      suite: null,
      budget: null,
      warmup_batches: 2,
      sample_batches: 11,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "gf16_cauchy_hqc_b256_encode_decode",
      category: "primitive",
      op: "gf16_cauchy_hqc_b256_encode_decode",
      suite: null,
      budget: null,
      warmup_batches: 3,
      sample_batches: 15,
      batch_iters: 1,
      unit_divisor: 1,
    },
    {
      id: "ctx_aead_seal_open_256b",
      category: "primitive",
      op: "ctx_aead_seal_open_256b",
      suite: null,
      budget: null,
      warmup_batches: 5,
      sample_batches: 25,
      batch_iters: 50,
      unit_divisor: 50,
    },
    {
      id: "ctx_aead_seal_open_4096b",
      category: "primitive",
      op: "ctx_aead_seal_open_4096b",
      suite: null,
      budget: null,
      warmup_batches: 5,
      sample_batches: 25,
      batch_iters: 20,
      unit_divisor: 20,
    },
  ];

  for (const [suite, hsSamples] of [
    ["0x0101", 11],
    ["0x0102", 9],
  ]) {
    for (const budget of [64, 128, 256]) {
      cases.push({
        id: `session_handshake_${suite}_b${budget}`,
        category: "session_handshake",
        op: "session_handshake",
        suite,
        budget,
        warmup_batches: 2,
        sample_batches: hsSamples,
        batch_iters: 1,
        unit_divisor: 1,
      });
      cases.push({
        id: `session_100msg_${suite}_b${budget}`,
        category: "session_100msg",
        op: "session_100msg",
        suite,
        budget,
        warmup_batches: 1,
        sample_batches: 9,
        batch_iters: 1,
        unit_divisor: 100,
      });
    }
  }

  // Run Argon2id last so protocol-only WASM linear memory peak is observed cleanly beforehand.
  cases.push({
    id: "argon2id_snapshot_export_import",
    category: "primitive",
    op: "argon2id_snapshot_export_import",
    suite: null,
    budget: null,
    warmup_batches: 1,
    sample_batches: 5,
    batch_iters: 1,
    unit_divisor: 1,
  });

  return cases;
}

function runOneCase(wasm, spec) {
  wasm.benchPrepare(spec.op, spec.suite ?? "0x0101", spec.budget ?? 128);

  for (let w = 0; w < spec.warmup_batches; w += 1) {
    const rc = wasm.benchRunBatch(spec.batch_iters);
    if (rc !== 0) {
      throw new Error(`warmup failed for ${spec.id}: status=${rc}`);
    }
  }

  const samplesBatchNs = [];
  for (let s = 0; s < spec.sample_batches; s += 1) {
    const t0 = process.hrtime.bigint();
    const rc = wasm.benchRunBatch(spec.batch_iters);
    const t1 = process.hrtime.bigint();
    if (rc !== 0) {
      throw new Error(`benchmark failed for ${spec.id}: status=${rc}`);
    }
    samplesBatchNs.push(Number(t1 - t0));
  }

  const cleared = wasm.benchClear();
  return {
    id: spec.id,
    category: spec.category,
    op: spec.op,
    suite_id_hex: spec.suite,
    budget_bytes: spec.budget,
    warmup_batches: spec.warmup_batches,
    sample_batches: spec.sample_batches,
    batch_iters: spec.batch_iters,
    unit_divisor: spec.unit_divisor,
    samples_batch_ns: samplesBatchNs,
    peak_ram_usage_bytes: cleared.peak_ram_bytes ?? null,
    ram_cap_bytes: cleared.ram_cap_bytes ?? null,
    wire_frame_bytes_64b_pt: cleared.last_frame_bytes ?? null,
    wire_overhead_bytes: cleared.min_wire_frame_bytes ?? null,
    snapshot_bytes: cleared.last_snapshot_bytes ?? null,
  };
}

async function main() {
  const wasm = await loadDualBraidWasm();
  const initialMemory = wasm.memoryStats();
  const schedule = buildSchedule();
  const results = [];
  let protocolOnlyMemory = initialMemory;

  for (const spec of schedule) {
    if (spec.id === "argon2id_snapshot_export_import") {
      protocolOnlyMemory = wasm.memoryStats();
    }
    results.push(runOneCase(wasm, spec));
  }

  const peakMemoryWithArgon2id = wasm.memoryStats();

  // Sort results into canonical order matching native_bench (primitives first, then sessions).
  const canonicalOrder = [
    "x25519_keygen_dh",
    "mlkem1024_keygen",
    "mlkem1024_encaps",
    "mlkem1024_decaps",
    "hqc256_keygen",
    "hqc256_encaps",
    "hqc256_decaps",
    "efrodo1344_keygen",
    "efrodo1344_encaps",
    "efrodo1344_decaps",
    "gf16_cauchy_mlkem_b128_encode_decode",
    "gf16_cauchy_hqc_b128_encode_decode",
    "gf16_cauchy_hqc_b256_encode_decode",
    "ctx_aead_seal_open_256b",
    "ctx_aead_seal_open_4096b",
    "argon2id_snapshot_export_import",
  ];
  for (const suite of ["0x0101", "0x0102"]) {
    for (const budget of [64, 128, 256]) {
      canonicalOrder.push(`session_handshake_${suite}_b${budget}`);
      canonicalOrder.push(`session_100msg_${suite}_b${budget}`);
    }
  }
  const byId = new Map(results.map((r) => [r.id, r]));
  const ordered = canonicalOrder.map((id) => byId.get(id));

  const out = {
    schema_version: "dualbraid-wasm-bench-v1",
    node_version: process.version,
    target_arch: "wasm32",
    wasm_binary_bytes: wasm.wasmBytesLength,
    wasm_memory: {
      initial: initialMemory,
      protocol_only_peak: protocolOnlyMemory,
      with_argon2id_peak: peakMemoryWithArgon2id,
    },
    cases: ordered,
  };

  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.stack : String(err)}\n`);
  process.exit(1);
});
