# DualBraid

**DualBraid: Heterogeneous Dual-Cadence Multi-Post-Quantum Sparse Ratcheting Under Bounded Memory**

Author: **Albaraa Mesawi** ([github.com/VAMPAYR](https://github.com/VAMPAYR))  
Paper: [`paper/dualbraid_paper.pdf`](paper/dualbraid_paper.pdf)  
License: Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)

> **Research Prototype Warning:** DualBraid is an open-source research prototype. Do not use this implementation to protect production user secrets prior to an independent third-party cryptographic audit, isolated bare-metal hardware timing verification (`RDTSC`), and post-quantum handshake signature integration.

## Overview

Single-family post-quantum messaging protocols rely exclusively on structured lattices (ML-KEM). Pairing ML-KEM-1024 with an independent NIST Level 5 backup KEM such as HQC-256 (`21.7 KiB` round trip) or eFrodoKEM-1344 (`43.2 KiB` round trip) inside a monolithic ratchet stalls fast post-compromise healing by `3.92x` to `8.58x` at mobile header budgets (`64` to `256 B`).

**DualBraid** decouples two algebraically independent braids over fixed-size encrypted header slots:

- **Fast Braid (`Braid-F`):** `ML-KEM-1024 + X25519` heals every few dozen messages.
- **Slow Backup Braid (`Braid-S`):** `HQC-256` (suite `0x0101`) or `eFrodoKEM-1344` (suite `0x0102`) heals continuously in the background under bounded memory. Classic McEliece (`0xFF00..=0xFFFF`) is unconditionally rejected.
- **Closed-Form $O(s^2)$ Table-Free $\mathrm{GF}(2^{16})$ Cauchy Erasure Coding:** Eliminates $\mathrm{GF}(2^8)$ field exhaustion and cache-timing lookup tables while keeping transient decode heap strictly below `0.57x` of the session RAM ceiling (`19.4x` to `29.1x` lower than dense Gauss-Jordan elimination).
- **Integer Fair-Contention and Stall-Isolation Scheduler:** Splits active contention `50/50`, absorbs `100%` of idle slots, isolates stalled or poisoned braids to `1/8` probe duty (`5/7` amortized healthy share across resynchronization cycles), and recovers via Generator-owned `+2` parity-preserving resynchronization.
- **Depth-32 Forward-Secure GGM Binary Tree Combiner:** Commutes bit-for-bit across arbitrary two-dimensional `(e_F, e_S)` commit orderings for up to $2^{32} - 2$ epochs per braid with $O(\log e) \le 32$ fast-forward (`21.3 us` median to epoch $10^9$).
- **Encrypted Outer Metadata, 128-Bit Anti-Flood MAC, and 256-Bit CMT-4 CTX AEAD:** Encrypts the 44-byte outer ratchet metadata under a ratcheted header-protection key (`HPK`), rejects forged frames prior to metadata decryption or chain search, enables authenticated bidirectional outage recovery up to `1,024` consecutive dropped messages with a 256-entry FIFO skipped-key cap, and commits full framing context via length-prefixed `SHAKE256`.

## Repository Layout

| Path | Description |
| :--- | :--- |
| `paper/` | IEEEtran LaTeX source (`dualbraid_paper.tex`), BibTeX (`references.bib`), compiled PDF (`dualbraid_paper.pdf`), and offline builder (`build_paper.py`). |
| `impl/dualbraid-core/` | Zero-unsafe, zero-float pure-Rust core library (`ML-KEM-1024` via `libcrux`, hardened `HQC-256`, `eFrodoKEM-1344`, `X25519`, `GF(2^16)` Schechter Cauchy codec, depth-32 GGM tree combiner, CTX AEAD, and RFC 9106 Argon2id snapshots). |
| `impl/dualbraid-cli/` | Pure-Rust CLI (`info`, `kat`, `demo-session`, `self-test`, `validate-frame`, `verify-snapshot`). |
| `impl/dualbraid-wasm/` | Zero-C `wasm32-unknown-unknown` build target and zero-dependency Node.js loader and parity verifier (`js/verify_wasm.mjs`). |
| `impl/dualbraid-file/` | Standalone multi-PQ at-rest file-encryption CLI utility (FLOE-style buffered 64 KiB CMT-4 chunking). |
| `proofs_lean/` | Standalone Lean 4 (`v4.28.0`) formalization (`DualBraidProofs.lean`, 11 theorems, zero external dependencies, zero `sorry`). |
| `proofs/` | Modular ProVerif `2.05` Dolev-Yao symbolic models (7 hardened goals, 8 negative controls, 80 queries), `Dockerfile`, runner (`run_proverif.py`), and verified output (`results_pbi005.json`). |
| `tests/` | Dual-profile LLVM IR and Intel `x86_64` constant-time assembly verifier (`ct_scanner.py`, 17 hardened kernels + 6 live negative controls), verified audit output (`results_v2_ct.json`), and v2.0 Known Answer Tests (`kat_vectors_v2_0.json`). |
| `benchmarks/` | Matched baseline ablation (`run_ablation.py`), live-cryptography adversarial stress harness (`stress_suite/`), paired native (`native_bench/`) and WebAssembly (`wasm_bench.mjs`) benchmarks, and measured JSON receipts. |
| `experiments/exp001_dualbraid_sim/` | Discrete-event channel simulator powering the matched baseline ablation. |

## Reproducing All Results

Prerequisites: Rust (`rustc` / `cargo` with `wasm32-unknown-unknown` target), Python 3.12+, Node.js 22+, Lean 4 (`v4.28.0`), Docker (for ProVerif `2.05`), and `pdflatex` + `bibtex` (optional, to rebuild the PDF).

### 1. Pure-Rust Core, CLI, Compile-Fail Typestates, and File Utility

```bash
cargo test --manifest-path impl/Cargo.toml --all-targets
cargo test --manifest-path impl/Cargo.toml --doc
cargo clippy --manifest-path impl/Cargo.toml --all-targets --all-features -- -D warnings
cargo test --manifest-path impl/dualbraid-file/Cargo.toml
```

### 2. WebAssembly Build and Byte-Identical Node.js Parity

```bash
cargo build --manifest-path impl/dualbraid-wasm/Cargo.toml \
  --config impl/dualbraid-wasm/.cargo/config.toml \
  --target wasm32-unknown-unknown --release
cargo test --manifest-path impl/dualbraid-wasm/Cargo.toml
node impl/dualbraid-wasm/js/verify_wasm.mjs
```

### 3. Machine-Checked Lean 4 Proofs (Zero `sorry`)

```bash
lean proofs_lean/DualBraidProofs.lean
```

### 4. Dual-Profile LLVM IR and `x86_64` Constant-Time Audit

```bash
python tests/ct_scanner.py
```

### 5. ProVerif 2.05 Symbolic Models (Requires Docker)

```bash
docker build -t dualbraid-proverif:2.05 proofs
python proofs/run_proverif.py
```

### 6. Baseline Ablations, Live Adversarial Stress Suite, and Benchmarks

```bash
python benchmarks/run_ablation.py
cargo run --manifest-path benchmarks/stress_suite/Cargo.toml --release
cargo run --manifest-path benchmarks/native_bench/Cargo.toml --release
node benchmarks/wasm_bench.mjs
```

### 7. Rebuild the Paper PDF

```bash
python paper/build_paper.py
```

## AI-Use Disclosure

The author conceived the research direction, defined the architectural constraints and evidence-gated Scrum verification workflow, directed all design iterations and revisions, reviewed all outputs, and accepts sole responsibility for this repository and paper. Generative AI coding and research assistants (Claude Opus 4.6 and Gemini-class models within an agentic workflow) were used under the author's direction to assist with Rust/WebAssembly implementation, Lean 4 and ProVerif formalization, simulation and benchmark harnesses, and technical editing. Every formal theorem, compiler-output audit, Known Answer Test, and benchmark metric is verified deterministically by standalone mechanical checkers.

## Citation

```bibtex
@misc{mesawi2026dualbraid,
  author       = {Albaraa Mesawi},
  title        = {DualBraid: Heterogeneous Dual-Cadence Multi-Post-Quantum Sparse Ratcheting Under Bounded Memory},
  year         = {2026},
  howpublished = {\url{https://github.com/VAMPAYR/dualbraid}}
}
```
