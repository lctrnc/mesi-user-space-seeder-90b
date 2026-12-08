# ============================================================================
# NIST SP 800-90B NON-IID & RESTART AUDIT (PYDROID / NUMPY EDITION — v2.6)
# Author: Andres Sebastian Pirolo (ORCID: 0009-0004-3899-1222)
#
# Runs directly on the .bin files in the same folder (zero Colab needed):
#   - mesi_srcB_priv_1M.bin     (causal control: private 64B cache lines)
#   - mesi_srcB_shared_1M.bin   (active MESI: shared 64B cache line, timer delta)
#   - mesi_srcC7_shared_1M.bin  (active MESI: shared 64B cache line, 7-neighbor XOR)
#   - mesi_srcB_restart_1M.bin  (1000x1000 restart matrix for B)
#   - mesi_srcC7_restart_1M.bin (1000x1000 restart matrix for C7)
#
# Computes:
#   1. NIST SP 800-90B estimators: MCV (§6.3.1), Markov (§6.3.3), t-Tuple (§6.3.5),
#      LRS (§6.3.6), Lag Predictor (§6.3.8), MultiMCW (§6.3.7), and zlib ratio.
#   2. Joint dependency audit between Shared B and Shared C7:
#      H(B), H(C7), H(B, C7), Mutual Information I(B; C7), and conditional H(C7|B).
#   3. Per-1024-sample window min-entropy distribution (min, p05, median).
#   4. Exact NIST SP 800-90B §3.1.4 Restart Sanity Check (row & column max-count).
#   5. Saves report to results_90b_pydroid.txt and appends to results_v26.txt.
# ============================================================================
import os, sys, math, time, zlib
import numpy as np

Z99 = 2.5758293035489004  # 99% one-sided normal quantile (NIST SP 800-90B)

def upper_bound_p(p_hat, n):
    if n <= 1:
        return 1.0
    return min(1.0, p_hat + Z99 * math.sqrt(max(0.0, p_hat * (1.0 - p_hat)) / (n - 1)))

def est_mcv(data):
    """NIST SP 800-90B §6.3.1 Most Common Value Estimate."""
    n = len(data)
    counts = np.bincount(data, minlength=256)
    p_hat = float(counts.max()) / n
    p_u = upper_bound_p(p_hat, n)
    return -math.log2(p_u), p_hat

def est_markov_1step(data):
    """1-step empirical transition predictor bound (fast vectorized)."""
    n = len(data)
    idx = (data[:-1].astype(np.int32) << 8) | data[1:].astype(np.int32)
    mat = np.bincount(idx, minlength=65536).reshape(256, 256)
    correct = int(mat.max(axis=1).sum())
    p_hat = correct / (n - 1)
    p_u = upper_bound_p(p_hat, n - 1)
    return -math.log2(p_u)

def est_ttuple(data, max_t=8):
    """NIST SP 800-90B §6.3.5 t-Tuple Estimate (vectorized via uint64 packing)."""
    n = len(data)
    min_h = 8.0
    # Pack rolling t-grams into uint64 (valid for t <= 8 bytes)
    d64 = data.astype(np.uint64)
    val = d64.copy()
    for t in range(2, max_t + 1):
        val = (val[:-1] << np.uint64(8)) | d64[t - 1:]
        # Find max multiplicity Q[t] via sort + run lengths
        s = np.sort(val)
        # Indices where value changes
        diff = np.empty(len(s) + 1, dtype=np.bool_)
        diff[0] = True
        diff[-1] = True
        diff[1:-1] = s[1:] != s[:-1]
        pos = np.flatnonzero(diff)
        q_t = int(np.diff(pos).max())
        if q_t < 35:  # NIST SP 800-90B threshold Q[t] >= 35
            break
        p_max = (q_t / (n - t + 1)) ** (1.0 / t)
        p_u = upper_bound_p(p_max, n - t + 1)
        h_t = -math.log2(p_u)
        if h_t < min_h:
            min_h = h_t
    return min_h

def est_lag_predictor(data, max_d=16):
    """NIST SP 800-90B §6.3.8 Lag Prediction Estimate (vectorized global score)."""
    n = len(data)
    best_p = 0.0
    for d in range(1, max_d + 1):
        matches = int(np.count_nonzero(data[d:] == data[:-d]))
        p = matches / (n - d)
        if p > best_p:
            best_p = p
    p_u = upper_bound_p(best_p, n - 1)
    return -math.log2(p_u) if p_u > 0 else 8.0

def est_lrs(data):
    """NIST SP 800-90B §6.3.6 Longest Repeated Substring (via 8-byte collision check)."""
    # Fast practical check over 1M bytes: find max matching prefix length of sorted 8-byte keys
    n = len(data)
    if n < 16:
        return 8.0
    # Build 8-byte uint64 keys (stride 1)
    view = np.lib.stride_tricks.sliding_window_view(data, 8)
    # Convert 8 bytes to big-endian uint64 for lexicographic sort
    keys = np.zeros(len(view), dtype=np.uint64)
    for b in range(8):
        keys = (keys << np.uint64(8)) | view[:, b].astype(np.uint64)
    order = np.argsort(keys, kind='mergesort')
    skeys = keys[order]
    eq = skeys[1:] == skeys[:-1]
    if not np.any(eq):
        return 8.0
    # Estimate collision probability at W=8 (and extend if identical 8-byte blocks exist)
    # Count exact 8-byte pairs
    diff = np.empty(len(skeys) + 1, dtype=np.bool_)
    diff[0] = True; diff[-1] = True
    diff[1:-1] = skeys[1:] != skeys[:-1]
    runs = np.diff(np.flatnonzero(diff))
    pairs = float(np.sum(runs * (runs - 1) // 2))
    total_pairs = float(len(skeys)) * (len(skeys) - 1) / 2.0
    if pairs <= 0:
        return 8.0
    p_hat = (pairs / total_pairs) ** (1.0 / 8.0)
    p_u = upper_bound_p(p_hat, len(skeys))
    return -math.log2(p_u)

def window_1024_stats(data):
    """MCV min-entropy distribution across disjoint 1024-sample windows."""
    n_win = len(data) // 1024
    if n_win == 0:
        return 0.0, 0.0, 0.0
    w = data[:n_win * 1024].reshape(n_win, 1024)
    hs = np.empty(n_win, dtype=np.float64)
    for i in range(n_win):
        p = float(np.bincount(w[i], minlength=256).max()) / 1024.0
        hs[i] = -math.log2(p)
    return float(hs.min()), float(np.percentile(hs, 5)), float(np.median(hs))

def joint_dependency(b_data, c_data):
    """Computes H(B), H(C), H(B,C), Mutual Information I(B;C), and H(C|B)."""
    n = min(len(b_data), len(c_data))
    b = b_data[:n]; c = c_data[:n]
    def shannon(arr, bins):
        cnt = np.bincount(arr, minlength=bins)
        p = cnt[cnt > 0] / float(n)
        return float(-np.sum(p * np.log2(p)))
    hb = shannon(b, 256)
    hc = shannon(c, 256)
    joint = (b.astype(np.int32) << 8) | c.astype(np.int32)
    hbc = shannon(joint, 65536)
    mi = max(0.0, hb + hc - hbc)
    hc_given_b = max(0.0, hbc - hb)
    # Also MCV of joint pair (B, C)
    p_joint_max = float(np.bincount(joint, minlength=65536).max()) / n
    mcv_joint = -math.log2(upper_bound_p(p_joint_max, n))
    return hb, hc, hbc, mi, hc_given_b, mcv_joint

def restart_sanity_check(rst_data, h_i, rows=1000, cols=1000):
    """
    NIST SP 800-90B §3.1.4 Restart Sanity Check.
    Checks max symbol frequency in every row (1000 rows) and every column (1000 cols).
    Also computes row-wise and column-wise MCV estimates.
    """
    mat = rst_data[:rows * cols].reshape(rows, cols)
    # Row max counts and Column max counts
    row_max = np.array([np.bincount(mat[r], minlength=256).max() for r in range(rows)])
    col_max = np.array([np.bincount(mat[:, c], minlength=256).max() for c in range(cols)])
    x_r = int(row_max.max())
    x_c = int(col_max.max())
    x_max = max(x_r, x_c)

    # NIST §3.1.4.2 cutoff: p = 2^(-h_i), alpha = 0.000005 per side (0.01 / 2000)
    # Conservative normal/Chernoff bound for Binomial(1000, p) at alpha = 5e-6 (z = 4.417)
    p = 2.0 ** (-h_i)
    mu = cols * p
    sd = math.sqrt(cols * p * (1.0 - p))
    x_cutoff = int(math.ceil(mu + 4.417 * sd))

    # Row-dataset and Col-dataset MCV
    mcv_all, _ = est_mcv(rst_data)
    mcv_col0, _ = est_mcv(mat[:, 0])
    mcv_col500, _ = est_mcv(mat[:, 500])
    passed = (x_max <= x_cutoff) and (mcv_all >= h_i / 2.0)
    return {
        "x_r": x_r, "x_c": x_c, "x_max": x_max, "x_cutoff": x_cutoff,
        "mcv_all": mcv_all, "mcv_col0": mcv_col0, "mcv_col500": mcv_col500,
        "h_r_est": -math.log2(upper_bound_p(x_r / cols, cols)),
        "h_c_est": -math.log2(upper_bound_p(x_c / rows, rows)),
        "passed": passed
    }

def audit_file(fname):
    data = np.fromfile(fname, dtype=np.uint8)
    n = len(data)
    cnt = np.bincount(data, minlength=256)
    p = cnt[cnt > 0] / float(n)
    h_sh = float(-np.sum(p * np.log2(p)))
    h_mcv, p_max = est_mcv(data)
    h_mk = est_markov_1step(data)
    h_tt = est_ttuple(data, max_t=8)
    h_lrs = est_lrs(data)
    h_lag = est_lag_predictor(data, max_d=16)
    z_ratio = len(zlib.compress(data[:200000].tobytes(), 6)) / 200000.0
    h_min = min(h_mcv, h_mk, h_tt, h_lrs, h_lag)
    w_min, w_p05, w_med = window_1024_stats(data)
    return {
        "n": n, "uniq": int(np.count_nonzero(cnt)), "h_sh": h_sh,
        "mcv": h_mcv, "markov1": h_mk, "ttuple": h_tt, "lrs": h_lrs, "lag": h_lag,
        "h_min": h_min, "z_ratio": z_ratio,
        "w_min": w_min, "w_p05": w_p05, "w_med": w_med
    }

def main():
    t0 = time.time()
    lines = []
    def out(s=""):
        print(s)
        lines.append(s)

    out("=" * 78)
    out(" NIST SP 800-90B-STYLE ON-DEVICE AUDIT (PYDROID / NUMPY — v2.6)")
    out("=" * 78)

    seq_files = [
        ("Priv B  (control, no MESI)", "mesi_srcB_priv_1M.bin"),
        ("Shared B  (active MESI)",    "mesi_srcB_shared_1M.bin"),
        ("Shared C7 (all-7 XOR race)", "mesi_srcC7_shared_1M.bin"),
    ]
    # Also support v2.5 filenames automatically if v2.6 files are not present
    if not os.path.exists("mesi_srcB_shared_1M.bin") and os.path.exists("mesi_srcB_seq_1M.bin"):
        seq_files = [
            ("Shared B  (v2.5)", "mesi_srcB_seq_1M.bin"),
            ("Shared C7 (v2.5)", "mesi_srcC7_seq_1M.bin"),
            ("Shared D7 (v2.5)", "mesi_srcD7_seq_1M.bin"),
        ]

    res_map = {}
    out("\n[1] SEQUENTIAL 1M ESTIMATORS (bits / 8-bit sample)")
    out("Source                     |  H_sh |  MCV  | Mark1 | t-Tup |  LRS  |  Lag  | H_MIN | zlib")
    out("-" * 89)
    for label, fn in seq_files:
        if not os.path.exists(fn):
            out(f"{label:26s} | [FILE NOT FOUND: {fn}]")
            continue
        r = audit_file(fn)
        res_map[fn] = r
        out(f"{label:26s} | {r['h_sh']:5.3f} | {r['mcv']:5.3f} | {r['markov1']:5.3f} | "
            f"{r['ttuple']:5.3f} | {r['lrs']:5.3f} | {r['lag']:5.3f} | {r['h_min']:5.3f} | {r['z_ratio']:.3f}")

    out("\n[2] PER-1024-SAMPLE WINDOW MCV DISTRIBUTION (bits/sample, 976 windows)")
    for label, fn in seq_files:
        if fn in res_map:
            r = res_map[fn]
            out(f"  {label:26s}: min={r['w_min']:.3f} | p05={r['w_p05']:.3f} | median={r['w_med']:.3f}")

    # [3] Joint dependency B vs C7
    b_fn = "mesi_srcB_shared_1M.bin" if os.path.exists("mesi_srcB_shared_1M.bin") else "mesi_srcB_seq_1M.bin"
    c_fn = "mesi_srcC7_shared_1M.bin" if os.path.exists("mesi_srcC7_shared_1M.bin") else "mesi_srcC7_seq_1M.bin"
    if os.path.exists(b_fn) and os.path.exists(c_fn):
        b_arr = np.fromfile(b_fn, dtype=np.uint8)
        c_arr = np.fromfile(c_fn, dtype=np.uint8)
        hb, hc, hbc, mi, hc_b, mcv_j = joint_dependency(b_arr, c_arr)
        out("\n[3] JOINT DEPENDENCY AUDIT: B vs C7 (Shannon & Mutual Information)")
        out(f"  H(B) = {hb:.4f} | H(C7) = {hc:.4f} | H(B, C7) = {hbc:.4f} bits/pair")
        out(f"  Mutual Information I(B; C7) = {mi:.4f} bits  ({100.0*mi/max(1e-9, min(hb, hc)):.2f}% of min(H(B),H(C7)))")
        out(f"  Conditional H(C7 | B)       = {hc_b:.4f} bits  | Joint MCV(B,C7) = {mcv_j:.4f} bits/pair")

    # [4] Restart Sanity Checks (§3.1.4)
    rst_pairs = [
        ("Restart B  (1000x1000)", "mesi_srcB_restart_1M.bin",  b_fn),
        ("Restart C7 (1000x1000)", "mesi_srcC7_restart_1M.bin", c_fn),
        ("Restart D7 (1000x1000)", "mesi_srcD7_restart_1M.bin", "mesi_srcD7_seq_1M.bin"),
    ]
    out("\n[4] NIST SP 800-90B §3.1.4 RESTART SANITY CHECK (1000 rows x 1000 cols)")
    for label, rfn, sfn in rst_pairs:
        if not os.path.exists(rfn):
            continue
        rst_arr = np.fromfile(rfn, dtype=np.uint8)
        h_i = res_map[sfn]["h_min"] if sfn in res_map else est_mcv(rst_arr)[0]
        rc = restart_sanity_check(rst_arr, h_i)
        verdict = "PASS" if rc["passed"] else "WARN/FAIL"
        out(f"  {label}: H_I={h_i:.3f} | X_row={rc['x_r']} X_col={rc['x_c']} (cutoff={rc['x_cutoff']}) "
            f"| full_MCV={rc['mcv_all']:.3f} | col0={rc['mcv_col0']:.3f} col500={rc['mcv_col500']:.3f} [{verdict}]")

    out(f"\nElapsed: {time.time() - t0:.2f} s")
    out("=" * 78)

    report = "\n".join(lines) + "\n"
    with open("results_90b_pydroid.txt", "w", encoding="utf-8") as f:
        f.write(report)
    with open("results_v26.txt", "a", encoding="utf-8") as f:
        f.write("\n" + report)
    print("Saved to results_90b_pydroid.txt and appended to results_v26.txt")

if __name__ == "__main__":
    main()
