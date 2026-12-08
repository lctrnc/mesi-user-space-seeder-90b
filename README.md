# A NIST SP 800-90B-Audited User-Space Physical Seeder for Mersenne Twister and Modern PRNGs (v2.8)

**Author:** Andrés Sebastián Pirolo (ORCID: [0009-0004-3899-1222](https://orcid.org/0009-0004-3899-1222))  
**Concept DOI (Zenodo — Full Manuscript PDF & LaTeX):** `10.5281/zenodo.19622897`  
**Date:** December 7, 2026 (Revision v2.8 — supersedes April 2026 Draft v2.2)

## Dual Licensing Disclosure

* **Manuscript (`.pdf` and `.tex`, archived on Zenodo):** Licensed under **Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0)**.
* **Source Code, Audit Scripts, Logs, and Binary Artifacts (this repository):** Licensed under **PolyForm Noncommercial License 1.0.0** *(commercial licensing available upon request from the author)*.

---

## Executive Summary & Key Empirical Findings (v2.8)

Evaluated on physical **Qualcomm Snapdragon 8 Gen 2** silicon (ARM64 `big.LITTLE`, 8 hardware threads, `cntfrq_el0 = 19.20 MHz` / `52.08 ns/tick`) using the official **NIST SP 800-90B** C++ suite (`usnistgov/SP800-90B_EntropyAssessment`, `ea_non_iid` and `ea_restart -n`):

1. **Causal Falsification of MESI Entropy Amplification on Mobile ARM64:** Forcing deliberate MESI cache-line contention across 8 threads (`Shared B`, 64-byte shared line) **reduces** conservative min-entropy by **2.41× per sample** and **4.78× per second** compared to an identical 8-thread control using private `alignas(64)` cache lines (`Priv B`, full loop):
   * `Priv B` (full loop, `~115 ns/sample`): **`0.098006` bits/sample** ($H_I$, `~0.854 Mbit/s`).
   * `Shared B` (active MESI, `~227 ns/sample`): **`0.040598` bits/sample** (`ea_restart -n` **PASS**, `~0.179 Mbit/s`).
   * **Root Cause:** Android Energy-Aware Scheduling (EAS) pauses contender threads during quiet bursts (`r = 394` repeated deltas), collapsing worst-case non-IID estimators despite higher global MCV.
2. **Official NIST Restart Validation (`ea_restart -n`, §3.1.4) & Clock-Quantization Finding:**
   * **`Priv B Fast`** (streamlined private loop, `~51 ns/sample`): `ea_non_iid` $H_I = 0.034390$ → **`ea_restart -n` PASSED** (`X_max = 895 <= X_cutoff = 994`, $H_r = 0.017521$, $H_c = 0.067502$, **final certified credit = `0.017521` bits/sample**, `~0.344 Mbit/s`). Sampling near the `52.08 ns` timer period induces modal tick quantization (`73.7%–83.2%`), proving why spacing beyond 2 ticks (`~115 ns`) boosts per-sample entropy by `5.6×`.
   * **`Shared B`** (`H_I = 0.040598`): **`ea_restart -n` PASSED** (`X_max = 807 <= X_cutoff = 992`, $H_r = 0.116395$, $H_c = 1.075613$).
   * **`Shared C7`** (7-neighbor XOR, `H_I = 7.100738`): **`ea_restart -n` FAILED** (`X_max = 608 > X_cutoff = 26`). Receives **zero entropy credit**.
3. **Certified User-Space Seeding Budgets (Mode 1 -> RCT/APT -> FIPS 180-4 SHA-256 -> 256-bit Seed):**
   * **`Priv B Fast` (Certified post-restart, `0.017521` b/s):** `18,264` samples (320-bit min, `~0.93 ms`) / **`36,528` samples (640-bit 2× safety margin, `~1.86 ms`, `~537 seeds/s`)**.
   * **`Priv B` (Full loop, `0.098006` b/s $H_I$):** `3,266` samples (320-bit) / `6,531` samples (640-bit 2×, `~0.75 ms`, `~1,330 seeds/s`).
   * **`Shared B` (Certified post-restart, `0.040598` b/s):** `7,883` samples (320-bit) / `15,765` samples (640-bit 2×, `~3.58 ms`, `~279 seeds/s`).
4. **RFC 8439 ChaCha20 (NEON 128-bit) & Bounded Physical Reseeding (`mesi_chacha20_bench_v27.cpp`):**
   * **Self-Tests:** FIPS 180-4 SHA-256 **PASS (4/4 NIST vectors)**; RFC 8439 §2.3.2 ChaCha20 **PASS (Scalar + ARM64 NEON 4-block bit-exact)**.
   * **End-to-End Reseeding Latency (6,531 fast samples):** `332.1 µs` per-event ChaCha20 (`3,011 events/s`, 0 retries); `337.2 µs` bounded `std::mt19937_64` ($k = 256 < 312$, breaking 312-output state recovery); scales to **`~1.86 ms`** at the certified 36,528-sample 2× budget (negligible for gaming spins, lotteries, or financial transaction nonces).
   * **Throughput (31 interleaved reps, exact 97.1% CI):**
     * **Core 7 (Cortex-X3, 1T):** `ChaCha20 NEON 4x` = **`1,003.0 MB/s`**; `ChaCha20 + 1 MiB Phys` = **`772.0 MB/s`**.
     * **8-Thread Aggregate:** `ChaCha20 NEON 4x` = **`3,944.8 MB/s`**; **`ChaCha20 + 1 MiB Phys` = `3,128.6 MB/s`** (`>3.1 GB/s` with continuous physical rekeying every 1 MiB), alongside `xoshiro256++` (`20,784.6 MB/s`), `PCG64` (`14,709.9 MB/s`), and `std::mt19937_64` (`8,645.9 MB/s`).
5. **Hardware- and Software-Agnostic Prior-Art Disclosure:** Formally discloses the physical harvesting, RCT/APT gating, SHA-256 conditioning, and bounded/per-event/periodic physical reseeding architecture across ARM64, x86-64 (`lfence; rdtsc`), RISC-V, low-throttling legacy hosts, multi-socket servers, FPGAs, and custom ASICs (empirical validation outside mobile ARM64 remains future work).

---

## Repository Manifest (v2.8)

> **Note:** The compiled manuscript (`pirolo_engine_v28.pdf`) and LaTeX source (`pirolo_engine_v28.tex`) are archived exclusively on **Zenodo** (`https://doi.org/10.5281/zenodo.19622897`) under CC BY-NC-ND 4.0. This GitHub companion repository hosts all source code, audit scripts, logs, and raw 1 MB NIST binary dumps under PolyForm Noncommercial 1.0.0.

| File | Description |
|---|---|
| `mesi_90b_harvester_v26.cpp` | C++17 causal-control harvester (`Priv B` vs `Shared B`/`C7`), FIPS 180-4 SHA-256, RCT/APT gate, restart generator |
| `mesi_prng_bench_v26.cpp` | C++17 Mode 2 PRNG ablation benchmark (per-cluster Cores 0/4/7 + 8T, exact 97.1% CI) |
| `mesi_chacha20_bench_v27.cpp` | C++17 RFC 8439 ChaCha20 (Scalar + ARM64 NEON 4-block), per-event/bounded reseeding & 1 MiB physical rekeying benchmark |
| `dump_privB_fast_v27.cpp` | C++17 dumper for `Priv B Fast` 1M sequential and 1000×1000 restart binary datasets |
| `nist_90b_pydroid.py` | On-device NumPy/Pydroid diagnostic script (mutual information & window MCV) |
| `colab_nist_sp800_90b_audit.ipynb` | Google Colab notebook compiling and running official NIST `ea_non_iid` and `ea_restart -n` |
| `results_v26.txt` | Raw Snapdragon 8 Gen 2 logs (v2.6 harvester, PRNG ablation, Pydroid diagnostics) |
| `results_chacha20_v27.txt` | Raw Snapdragon 8 Gen 2 logs (v2.7/v2.8 ChaCha20 NEON + bounded/1 MiB physical reseeding) |
| `nist_official_90b_report.txt` | Official NIST SP 800-90B Colab logs (`ea_non_iid` + `ea_restart -n`) |
| `mesi_srcB_priv_1M.bin` | 1M sequential dump (`Priv B` full, SHA-256 `7a599424...`) |
| `mesi_srcB_priv_fast_1M.bin` | 1M sequential dump (`Priv B Fast`, SHA-256 `1b746ec9...`) |
| `mesi_srcB_priv_fast_restart_1M.bin` | 1000×1000 restart dump (`Restart Priv B Fast`, SHA-256 `b57fafe7...`) |
| `mesi_srcB_shared_1M.bin` | 1M sequential dump (`Shared B`, SHA-256 `7862d88e...`) |
| `mesi_srcC7_shared_1M.bin` | 1M sequential dump (`Shared C7`, SHA-256 `e0a0fcad...`) |
| `mesi_srcB_restart_1M.bin` | 1000×1000 restart dump (`Restart Shared B`, SHA-256 `4dcb685b...`) |
| `mesi_srcC7_restart_1M.bin` | 1000×1000 restart dump (`Restart Shared C7`, SHA-256 `8342e631...`) |
| `README.md` | This documentation file |

---

## Quick Reproduction

### 1. Compile and Run on ARM64 Linux / Android (Cxxdroid / Termux)
```bash
g++ -O3 -std=c++17 -pthread mesi_90b_harvester_v26.cpp -o harvester_v26 && ./harvester_v26
g++ -O3 -std=c++17 -pthread mesi_prng_bench_v26.cpp -o bench_v26 && ./bench_v26
g++ -O3 -std=c++17 -pthread mesi_chacha20_bench_v27.cpp -o chacha_v27 && ./chacha_v27
g++ -O3 -std=c++17 -pthread dump_privB_fast_v27.cpp -o dump_privB_v27 && ./dump_privB_v27
```

### 2. Official NIST SP 800-90B Validation (Linux or Google Colab)
```bash
git clone --depth 1 https://github.com/usnistgov/SP800-90B_EntropyAssessment.git
make -C SP800-90B_EntropyAssessment/cpp -j4 non_iid restart

./SP800-90B_EntropyAssessment/cpp/ea_non_iid -i -a -v mesi_srcB_priv_1M.bin 8
./SP800-90B_EntropyAssessment/cpp/ea_non_iid -i -a -v mesi_srcB_priv_fast_1M.bin 8
./SP800-90B_EntropyAssessment/cpp/ea_restart -n -v mesi_srcB_priv_fast_restart_1M.bin 8 0.034390
./SP800-90B_EntropyAssessment/cpp/ea_non_iid -i -a -v mesi_srcB_shared_1M.bin 8
./SP800-90B_EntropyAssessment/cpp/ea_restart -n -v mesi_srcB_restart_1M.bin 8 0.040598
./SP800-90B_EntropyAssessment/cpp/ea_non_iid -i -a -v mesi_srcC7_shared_1M.bin 8
./SP800-90B_EntropyAssessment/cpp/ea_restart -n -v mesi_srcC7_restart_1M.bin 8 7.100738
```

## AI Assistance Disclosure
Google Gemini was used solely to assist with academic English drafting and editorial refinement of the manuscript and documentation. All experimental hypotheses, C++/Python software execution on physical hardware, NIST SP 800-90B validations, and scientific conclusions are the sole responsibility of the author.
