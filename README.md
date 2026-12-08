# A NIST SP 800-90B-Audited User-Space Physical Seeder for Mersenne Twister and Modern PRNGs (v2.6)

**Author:** Andrés Sebastián Pirolo (ORCID: [0009-0004-3899-1222](https://orcid.org/0009-0004-3899-1222))  
**Concept DOI (Zenodo):** `10.5281/zenodo.19622897`  
**Date:** December 7, 2026 (Revision v2.6 — supersedes April 2026 Draft v2.2)

## Dual Licensing Disclosure

* **Manuscript (`.pdf` and `.tex`):** Licensed under **Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0)**.
* **Source Code, Audit Scripts, and Repository Artifacts (`.cpp`, `.py`, `.ipynb`, logs, binary dumps):** Licensed under **PolyForm Noncommercial License 1.0.0**.

---

## Executive Summary & Key Empirical Findings

Evaluated on a **Qualcomm Snapdragon 8 Gen 2** (ARM64 `big.LITTLE`, 8 hardware threads, `cntfrq_el0 = 19.20 MHz` / `52.08 ns/tick`) using the official **NIST SP 800-90B** C++ suite (`usnistgov/SP800-90B_EntropyAssessment`, `ea_non_iid` and `ea_restart -n`):

1. **Causal Falsification of MESI Entropy Amplification on Mobile ARM:** Forcing deliberate MESI cache-line contention across 8 threads (`Shared B`, 64-byte shared line) **reduces** conservative min-entropy by **2.41× per sample** and **~4.8× per unit time** compared to an identical 8-thread control using private `alignas(64)` cache lines (`Priv B`):
   * `Priv B` (no MESI contention): **`0.098006` bits / 8-bit sample** (limiting estimator: literal Lag Prediction; `~0.85 Mbit/s`).
   * `Shared B` (active MESI contention): **`0.040598` bits / 8-bit sample** (limiting estimator: literal t-Tuple, `t = 359`; `~0.18 Mbit/s`).
   * **Root Cause:** Android Energy-Aware Scheduling (EAS) pauses contender threads during quiet bursts (`r = 394` repeated deltas), collapsing worst-case non-IID estimators despite higher global MCV (`0.865` vs `0.515`).
2. **Official NIST Restart Validation (`ea_restart -n`, §3.1.4):**
   * `Shared B` (`H_I = 0.040598`): **PASSED** (`X_max = 807 <= X_cutoff = 992`; `H_r = 0.116395`, `H_c = 1.075613`, `Validation Test Passed`).
   * `Shared C7` (XOR of 7 neighbor counters, `H_I = 7.100738`): **FAILED** (`X_max = 608 > X_cutoff = 26`, `Restart Sanity Check Failed`). Demonstrates empirically why sequential 90B estimators alone are insufficient without restart validation; `C7`/`D7` receive **zero entropy credit**.
3. **Corrected User-Space Seeding Budget (Mode 1 -> FIPS 180-4 SHA-256 -> 256-bit Seed):**
   * Target: 320 bits minimum (SP 800-90B full-entropy threshold for 256-bit SHA-256 output) / **640 bits conservative 2× safety margin**:
     * **`Priv B` (`0.098006` bits/sample, recommended on mobile ARM):** `~6,531` samples (`~0.75 ms`, `~1,330 seeds/s`).
     * **`Shared B` (`0.040598` bits/sample, restart-validated):** `~15,765` samples (`~3.58 ms`, `~279 seeds/s`).
   * **Recommended Architecture:** Use Mode 1 (`Priv B` + RCT/APT health gate + FIPS 180-4 SHA-256) strictly as a **one-shot user-space physical seeder** to initialize high-speed PRNGs (`xoshiro256++`, `PCG64`, or `std::mt19937_64`) or CSPRNGs (`ChaCha20`). Earlier v2.2/v2.5 seeding throughput figures (`125–143 us`, `~7,000–8,000 seeds/s`) are formally retracted.
4. **Mode 2 PRNG Benchmark Ablation (31 interleaved reps, exact 97.1% non-parametric CI):**
   * Inline MESI reseeding (`Pirolo v2.3`) performs comparably to `std::mt19937_64` (`1.49×` on Core 0 A510, `1.05×` on Core 4 A715, `1.02×` on Core 7 X3, and **`0.96×` at 8 threads** — no statistically significant 8-thread advantage) and is strictly dominated by `xoshiro256++` (`21,208.9 MB/s`), `SplitMix64` (`21,605.4 MB/s`), and `PCG64` (`14,183.8 MB/s`). Retained solely as an ablation baseline.
5. **Prior-Art Disclosure:** Cross-core cache-coherence contention (`memory_order_relaxed` atomic ping-pong + RCT/APT online health tests + FIPS 180-4 SHA-256 conditioning) is formally disclosed as **prior art** for dedicated coherent hardware architectures (multi-socket servers, FPGA fabrics, custom ASICs), explicitly noting that validation on non-mobile coherent silicon remains open future work.

---

## Repository Manifest

This repository accompanies the manuscript PDF on Zenodo (`10.5281/zenodo.19622897`) and GitHub:

| File | Description | License |
|---|---|---|
| `pirolo_engine_v26.pdf` | Compiled v2.6 manuscript *(add to archive alongside this bundle)* | CC BY-NC-ND 4.0 |
| `pirolo_engine_v26.tex` | Full LaTeX source of the v2.6 manuscript | CC BY-NC-ND 4.0 |
| `mesi_90b_harvester_v26.cpp` | C++17 causal-control harvester, FIPS 180-4 SHA-256, RCT/APT gate, restart generator | PolyForm NC 1.0.0 |
| `mesi_prng_bench_v26.cpp` | C++17 per-cluster + 8-thread PRNG benchmark with exact 97.1% CI | PolyForm NC 1.0.0 |
| `nist_90b_pydroid.py` | On-device NumPy/Pydroid diagnostic script (mutual information & window MCV) | PolyForm NC 1.0.0 |
| `colab_nist_sp800_90b_audit.ipynb` | Google Colab notebook compiling and running official NIST `ea_non_iid` and `ea_restart -n` | PolyForm NC 1.0.0 |
| `results_v26.txt` | Raw Snapdragon 8 Gen 2 logs (harvester, PRNG benchmark, Pydroid diagnostics) | PolyForm NC 1.0.0 |
| `nist_official_90b_report.txt` | Official NIST SP 800-90B Colab logs (`ea_non_iid` + `ea_restart -n`) | PolyForm NC 1.0.0 |
| `mesi_srcB_priv_1M.bin` | 1,000,000-byte binary dump (`Priv B`, SHA-256 `7a599424...`) *(add separately)* | PolyForm NC 1.0.0 |
| `mesi_srcB_shared_1M.bin` | 1,000,000-byte binary dump (`Shared B`, SHA-256 `7862d88e...`) *(add separately)* | PolyForm NC 1.0.0 |
| `mesi_srcC7_shared_1M.bin` | 1,000,000-byte binary dump (`Shared C7`, SHA-256 `e0a0fcad...`) *(add separately)* | PolyForm NC 1.0.0 |
| `mesi_srcB_restart_1M.bin` | 1000×1000 restart binary (`Restart B`, SHA-256 `4dcb685b...`) *(add separately)* | PolyForm NC 1.0.0 |
| `mesi_srcC7_restart_1M.bin` | 1000×1000 restart binary (`Restart C7`, SHA-256 `8342e631...`) *(add separately)* | PolyForm NC 1.0.0 |
| `README.md` | This documentation file | PolyForm NC 1.0.0 |

---

## Quick Reproduction

### 1. Compile and Run on ARM64 Linux / Android (Cxxdroid / Termux)
```bash
g++ -O3 -std=c++17 -pthread mesi_90b_harvester_v26.cpp -o harvester_v26
./harvester_v26

g++ -O3 -std=c++17 -pthread mesi_prng_bench_v26.cpp -o bench_v26
./bench_v26
```

### 2. On-Device Diagnostic Audit (Python / Pydroid)
```bash
python3 nist_90b_pydroid.py
```

### 3. Official NIST SP 800-90B Validation (Linux or Google Colab)
Open `colab_nist_sp800_90b_audit.ipynb` in Google Colab, or run locally:
```bash
git clone --depth 1 https://github.com/usnistgov/SP800-90B_EntropyAssessment.git
make -C SP800-90B_EntropyAssessment/cpp -j4 non_iid restart

./SP800-90B_EntropyAssessment/cpp/ea_non_iid -i -a -v mesi_srcB_priv_1M.bin 8
./SP800-90B_EntropyAssessment/cpp/ea_non_iid -i -a -v mesi_srcB_shared_1M.bin 8
./SP800-90B_EntropyAssessment/cpp/ea_non_iid -i -a -v mesi_srcC7_shared_1M.bin 8
./SP800-90B_EntropyAssessment/cpp/ea_restart -n -v mesi_srcB_restart_1M.bin 8 0.040598
./SP800-90B_EntropyAssessment/cpp/ea_restart -n -v mesi_srcC7_restart_1M.bin 8 7.100738
```

## AI Assistance Disclosure
Google Gemini was used solely to assist with academic English drafting and editing of the manuscript and documentation. All experimental hypotheses, C++/Python software execution on physical hardware, NIST SP 800-90B runs, and scientific interpretations are the responsibility of the author.
