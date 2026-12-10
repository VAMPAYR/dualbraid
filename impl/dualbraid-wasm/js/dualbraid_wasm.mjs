/**
 * Zero-dependency Node.js ES-module loader for `dualbraid_wasm.wasm`.
 *
 * Bridges `env.host_getrandom` to `node:crypto` `webcrypto.getRandomValues` in chunks
 * of at most 65,536 bytes per WebCrypto specification, supports fail-closed entropy fault
 * injection (`failEntropy: true`), and zeros/frees guest buffers after every invocation.
 */

import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WASM_PATH = path.resolve(
  __dirname,
  "../target/wasm32-unknown-unknown/release/dualbraid_wasm.wasm",
);

const WEBCRYPTO_MAX_CHUNK_BYTES = 65536;
const WASM_PAGE_BYTES = 65536;

/**
 * Instantiate `dualbraid_wasm.wasm` with a fail-closed WebCrypto CSPRNG import.
 *
 * @param {object} [options]
 * @param {string} [options.wasmPath] Path to compiled `dualbraid_wasm.wasm`.
 * @param {boolean} [options.failEntropy=false] Force `env.host_getrandom` to return error code `1`.
 */
export async function loadDualBraidWasm({
  wasmPath = DEFAULT_WASM_PATH,
  failEntropy = false,
} = {}) {
  const resolvedPath = path.resolve(wasmPath);
  const wasmBytes = readFileSync(resolvedPath);
  let memory = null;

  const imports = {
    env: {
      host_getrandom(ptr, len) {
        if (failEntropy || !memory) {
          return 1;
        }
        const uPtr = ptr >>> 0;
        const uLen = len >>> 0;
        if (uLen === 0) {
          return 0;
        }
        if (uPtr === 0 || uPtr + uLen > memory.buffer.byteLength) {
          return 1;
        }
        try {
          let offset = 0;
          while (offset < uLen) {
            const chunk = Math.min(WEBCRYPTO_MAX_CHUNK_BYTES, uLen - offset);
            const view = new Uint8Array(memory.buffer, uPtr + offset, chunk);
            webcrypto.getRandomValues(view);
            offset += chunk;
          }
          return 0;
        } catch {
          return 1;
        }
      },
    },
  };

  const { instance } = await WebAssembly.instantiate(wasmBytes, imports);
  const exports = instance.exports;
  memory = exports.memory;

  const requiredExports = [
    "memory",
    "db_alloc",
    "db_free",
    "db_invoke",
    "db_last_len",
    "db_last_status",
    "db_bench_run",
  ];
  for (const sym of requiredExports) {
    if (!(sym in exports)) {
      throw new Error(`Missing required WASM export: ${sym}`);
    }
  }

  /**
   * Return current WASM linear memory byte length and 64 KiB page count.
   */
  function memoryStats() {
    const bytes = memory.buffer.byteLength;
    return {
      linear_memory_bytes: bytes,
      linear_memory_pages: bytes / WASM_PAGE_BYTES,
    };
  }

  /**
   * Invoke `db_invoke` with a JSON-serializable request object and return raw bytes and status.
   * Guest request and response buffers are explicitly zeroized and freed on every call.
   */
  function invokeRaw(requestObj) {
    const reqBuf = Buffer.from(JSON.stringify(requestObj), "utf8");
    const reqLen = reqBuf.length;
    const reqPtr = exports.db_alloc(reqLen) >>> 0;
    if (reqPtr === 0) {
      reqBuf.fill(0);
      throw new Error(`db_alloc(${reqLen}) returned null`);
    }

    let respPtr = 0;
    let respLen = 0;
    let status = 5;
    let respCopy = Buffer.alloc(0);

    try {
      new Uint8Array(memory.buffer, reqPtr, reqLen).set(reqBuf);
      respPtr = exports.db_invoke(reqPtr, reqLen) >>> 0;
      status = exports.db_last_status() >>> 0;
      respLen = exports.db_last_len() >>> 0;

      if (respPtr !== 0 && respLen > 0) {
        respCopy = Buffer.from(new Uint8Array(memory.buffer, respPtr, respLen));
      }
    } finally {
      reqBuf.fill(0);
      new Uint8Array(memory.buffer, reqPtr, reqLen).fill(0);
      exports.db_free(reqPtr, reqLen);
      if (respPtr !== 0 && respLen > 0) {
        exports.db_free(respPtr, respLen);
      }
    }

    return { status, bytes: respCopy };
  }

  /**
   * Invoke `db_invoke` and parse the UTF-8 JSON response body.
   */
  function invokeJson(requestObj) {
    const { status, bytes } = invokeRaw(requestObj);
    const data = JSON.parse(bytes.toString("utf8"));
    return { status, data, rawBytes: bytes };
  }

  /**
   * Prepare an in-WASM benchmark fixture for zero-overhead `benchRunBatch` execution.
   */
  function benchPrepare(op, suite = "0x0101", budget = 128) {
    const res = invokeJson({ command: "bench_prepare", op, suite, budget });
    if (res.status !== 0 || !res.data.ready) {
      throw new Error(`bench_prepare(${op}) failed: status=${res.status} body=${JSON.stringify(res.data)}`);
    }
    return res.data;
  }

  /**
   * Execute `batchIters` iterations of the prepared benchmark fixture directly inside WASM.
   */
  function benchRunBatch(batchIters) {
    return exports.db_bench_run(batchIters >>> 0) >>> 0;
  }

  /**
   * Retrieve benchmark metrics and zeroize/drop the active in-WASM fixture.
   */
  function benchClear() {
    const res = invokeJson({ command: "bench_clear" });
    if (res.status !== 0 || !res.data.cleared) {
      throw new Error(`bench_clear failed: status=${res.status}`);
    }
    return res.data;
  }

  return {
    wasmBytesLength: wasmBytes.length,
    exports,
    memoryStats,
    invokeRaw,
    invokeJson,
    benchPrepare,
    benchRunBatch,
    benchClear,
  };
}
