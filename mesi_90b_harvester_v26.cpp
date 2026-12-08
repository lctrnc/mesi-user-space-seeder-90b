// ============================================================================
// MESI CACHE-COHERENCE ENTROPY HARVESTER — NIST SP 800-90B AUDIT SUITE (v2.6)
// Author: Andres Sebastian Pirolo (ORCID: 0009-0004-3899-1222)
// License: PolyForm Noncommercial 1.0.0
//
// Upgrades in v2.6 (addresses every audit item):
//  1. Causal Control: SHARED 64B cache line (MESI ping-pong) vs PRIVATE 64B
//     cache lines per thread (same 8 threads, zero false sharing).
//  2. Concatenation B || C7 (2048 bytes -> FIPS 180-4 SHA-256) instead of XOR,
//     avoiding theoretical XOR cancellation while evaluating B and C7 separately.
//  3. Synchronized Restart Matrix (1000x1000) with thread-ready barrier to
//     eliminate thread-spawn transient, plus column-0 vs column-500 diagnostics.
//  4. Both Mode 1 latencies measured with 31 reps (Median, 97.1% CI, IQR):
//     - Warm-pool seeder (contender threads already spinning)
//     - Cold-start seeder (spawns threads + collects 1024 pairs + SHA-256 + joins)
//  5. Health Gate (NIST SP 800-90B §4.4 RCT & APT) calibrated to H_min = 1.0 bit
//     (RCT cutoff = 21, APT cutoff = 310/512) checked independently on B and C7.
//  6. Auto-dumps 1M sequential & restart binaries for NIST ea_non_iid / ea_restart
//     and logs everything to results_harvester_v26.txt + results_v26.txt.
//
// Compile in Cxxdroid: g++ -O3 -std=c++17 -pthread mesi_90b_harvester_v26.cpp -o harvester_v26
// ============================================================================
#include <iostream>
#include <vector>
#include <thread>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <string>
#include <algorithm>
#include <ctime>
#ifdef __linux__
#include <sched.h>
#endif

using namespace std;
using namespace chrono;

static constexpr int NUM_THREADS = 8;
static constexpr size_t SEQ_SAMPLES = 1'000'000;   // NIST SP 800-90B sequential requirement
static constexpr size_t CLUSTER_SAMPLES = 200'000; // Per-cluster quick probe
static constexpr size_t RESTART_ROWS = 1000;       // NIST SP 800-90B restart matrix (1000x1000)
static constexpr size_t RESTART_COLS = 1000;
static constexpr size_t SEED_RAW_SAMPLES = 1024;   // 1024 (B, C7) pairs = 2048 bytes -> SHA-256
static constexpr bool AUTO_DUMP_BINS = true;

struct DualLog {
    ostringstream buf;
    template <typename T>
    DualLog& operator<<(const T& x) { cout << x; buf << x; return *this; }
    DualLog& operator<<(ostream& (*pf)(ostream&)) { cout << pf; buf << pf; return *this; }
    void flush_to_files(const string& dedicated_file, const string& unified_file) const {
        ofstream f1(dedicated_file, ios::out | ios::trunc); f1 << buf.str();
        ofstream f2(unified_file, ios::out | ios::app);     f2 << buf.str() << "\n";
    }
};

static string now_timestamp() {
    time_t t = time(nullptr);
    char tmp[64];
    strftime(tmp, sizeof(tmp), "%Y-%m-%d %H:%M:%S", localtime(&t));
    return string(tmp);
}

static inline uint64_t hw_cycle() noexcept {
#if defined(__aarch64__)
    uint64_t v;
    asm volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v) :: "memory");
    return v;
#elif defined(__x86_64__)
    unsigned lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
#else
    return (uint64_t)high_resolution_clock::now().time_since_epoch().count();
#endif
}

static inline uint64_t hw_freq() noexcept {
#if defined(__aarch64__)
    uint64_t f; asm volatile("mrs %0, cntfrq_el0" : "=r"(f)); return f;
#else
    return 0;
#endif
}

static bool pin_current_thread(int core_id) {
#ifdef __linux__
    if (core_id < 0) return false;
    cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(core_id, &cs);
    return sched_setaffinity(0, sizeof(cs), &cs) == 0;
#else
    (void)core_id; return false;
#endif
}

static void unpin_current_thread(int max_cores) {
#ifdef __linux__
    cpu_set_t cs; CPU_ZERO(&cs);
    for (int c = 0; c < max_cores; ++c) CPU_SET(c, &cs);
    sched_setaffinity(0, sizeof(cs), &cs);
#else
    (void)max_cores;
#endif
}

// ============================================================================
// FULL FIPS 180-4 SHA-256 (WITH MERKLE-DAMGARD PADDING)
// ============================================================================
class Sha256 {
    uint32_t h[8];
    uint8_t buf[64];
    size_t buf_len;
    uint64_t total_bits;

    static inline uint32_t rotr(uint32_t x, int n) noexcept { return (x >> n) | (x << (32 - n)); }

    void compress(const uint8_t blk[64]) noexcept {
        static constexpr uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = ((uint32_t)blk[4*i]<<24)|((uint32_t)blk[4*i+1]<<16)|((uint32_t)blk[4*i+2]<<8)|blk[4*i+3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1 = rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e,6)^rotr(e,11)^rotr(e,25);
            uint32_t ch = (e&f)^((~e)&g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a,2)^rotr(a,13)^rotr(a,22);
            uint32_t maj = (a&b)^(a&c)^(b&c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

public:
    Sha256() { reset(); }
    void reset() noexcept {
        h[0]=0x6a09e667; h[1]=0xbb67ae85; h[2]=0x3c6ef372; h[3]=0xa54ff53a;
        h[4]=0x510e527f; h[5]=0x9b05688c; h[6]=0x1f83d9ab; h[7]=0x5be0cd19;
        buf_len = 0; total_bits = 0;
    }
    void update(const uint8_t* data, size_t len) noexcept {
        total_bits += (uint64_t)len * 8ULL;
        size_t i = 0;
        if (buf_len > 0) {
            while (i < len && buf_len < 64) buf[buf_len++] = data[i++];
            if (buf_len == 64) { compress(buf); buf_len = 0; }
        }
        while (i + 64 <= len) { compress(data + i); i += 64; }
        if (i < len) { size_t rem = len - i; memcpy(buf + buf_len, data + i, rem); buf_len += rem; }
    }
    void finalize(uint8_t out[32]) noexcept {
        buf[buf_len++] = 0x80;
        if (buf_len > 56) {
            while (buf_len < 64) buf[buf_len++] = 0x00;
            compress(buf);
            buf_len = 0;
        }
        while (buf_len < 56) buf[buf_len++] = 0x00;
        for (int i = 7; i >= 0; --i) buf[buf_len++] = (uint8_t)((total_bits >> (i * 8)) & 0xFF);
        compress(buf);
        for (int i = 0; i < 8; ++i) {
            out[4*i+0] = (uint8_t)(h[i] >> 24);
            out[4*i+1] = (uint8_t)(h[i] >> 16);
            out[4*i+2] = (uint8_t)(h[i] >> 8);
            out[4*i+3] = (uint8_t)(h[i]);
        }
    }
    static string to_hex(const uint8_t d[32]) {
        static const char* hex = "0123456789abcdef";
        string s; s.reserve(64);
        for (int i = 0; i < 32; ++i) { s.push_back(hex[d[i]>>4]); s.push_back(hex[d[i]&0xF]); }
        return s;
    }
};

static bool verify_sha256_nist_vectors() {
    auto hash_str = [](const string& s) {
        Sha256 sha; uint8_t out[32];
        sha.update(reinterpret_cast<const uint8_t*>(s.data()), s.size());
        sha.finalize(out);
        return Sha256::to_hex(out);
    };
    bool ok1 = (hash_str("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    bool ok2 = (hash_str("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    bool ok3 = (hash_str("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
                == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    vector<uint8_t> z1024(1024, 0);
    Sha256 sha; uint8_t out[32]; sha.update(z1024.data(), z1024.size()); sha.finalize(out);
    bool ok4 = (Sha256::to_hex(out) == "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef");
    return ok1 && ok2 && ok3 && ok4;
}

// ============================================================================
// NIST SP 800-90B §4.4 ONLINE HEALTH TESTS (RCT & APT) — CALIBRATED TO H_MIN
// ============================================================================
struct HealthMonitor {
    int rct_cutoff;
    int apt_window;
    int apt_cutoff;
    uint8_t rct_last = 0; int rct_count = 0; bool rct_init = false;
    uint8_t apt_ref = 0;  int apt_pos = 0;   int apt_hits = 0;
    size_t rct_fails = 0, apt_fails = 0;

    explicit HealthMonitor(double h_min_credited = 1.0) {
        // alpha = 2^-20: RCT C = 1 + ceil(20 / H)
        rct_cutoff = 1 + (int)ceil(20.0 / max(0.05, h_min_credited));
        apt_window = 512;
        double p = pow(2.0, -max(0.05, h_min_credited));
        double mu = (apt_window - 1) * p;
        double sd = sqrt((apt_window - 1) * p * (1.0 - p));
        apt_cutoff = min(apt_window, (int)ceil(mu + 4.76 * sd) + 1);
    }
    bool feed(uint8_t s) noexcept {
        bool ok = true;
        if (!rct_init) { rct_last = s; rct_count = 1; rct_init = true; }
        else if (s == rct_last) {
            if (++rct_count >= rct_cutoff) { rct_fails++; ok = false; }
        } else { rct_last = s; rct_count = 1; }

        if (apt_pos == 0) { apt_ref = s; apt_hits = 1; apt_pos = 1; }
        else {
            if (s == apt_ref) {
                if (++apt_hits >= apt_cutoff) { apt_fails++; ok = false; }
            }
            if (++apt_pos >= apt_window) apt_pos = 0;
        }
        return ok;
    }
};

struct QuickEst { double shannon, h_mcv, h_cond, p_max; uint64_t uniq; };
static QuickEst quick_analyze(const vector<uint8_t>& data) {
    const size_t N = data.size();
    size_t cnt[256] = {};
    for (uint8_t x : data) cnt[x]++;
    size_t max_c = 0; uint64_t uniq = 0; double sh = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (cnt[i]) {
            uniq++; if (cnt[i] > max_c) max_c = cnt[i];
            double p = (double)cnt[i] / N; sh -= p * log2(p);
        }
    }
    double p_hat = (double)max_c / N;
    double p_u = min(1.0, p_hat + 2.576 * sqrt(p_hat * (1.0 - p_hat) / (double)(N - 1)));
    double h_mcv = -log2(p_u);

    static size_t trans[256][256];
    memset(trans, 0, sizeof(trans));
    for (size_t i = 0; i + 1 < N; ++i) trans[data[i]][data[i+1]]++;
    size_t ok1 = 0;
    for (int i = 0; i < 256; ++i) {
        size_t m = 0;
        for (int j = 0; j < 256; ++j) if (trans[i][j] > m) m = trans[i][j];
        ok1 += m;
    }
    double p1 = (double)ok1 / (double)(N - 1);
    double p1u = min(1.0, p1 + 2.576 * sqrt(p1 * (1.0 - p1) / (double)(N - 2)));
    return {sh, h_mcv, -log2(p1u), p_hat, uniq};
}

// 1) SHARED 64-byte cache line (deliberate MESI invalidation ping-pong)
struct alignas(64) SharedLine { atomic<uint64_t> slots[8]; };
static SharedLine mesi_shared;

// 2) PRIVATE 64-byte cache line per thread (causal control: zero false sharing)
struct alignas(64) PrivateSlot { atomic<uint64_t> val; uint8_t pad[56]; };
static PrivateSlot mesi_private[8];

static inline uint64_t read_shared_all7() noexcept {
    return mesi_shared.slots[1].load(memory_order_relaxed)
         ^ mesi_shared.slots[2].load(memory_order_relaxed)
         ^ mesi_shared.slots[3].load(memory_order_relaxed)
         ^ mesi_shared.slots[4].load(memory_order_relaxed)
         ^ mesi_shared.slots[5].load(memory_order_relaxed)
         ^ mesi_shared.slots[6].load(memory_order_relaxed)
         ^ mesi_shared.slots[7].load(memory_order_relaxed);
}

static inline uint64_t read_private_all7() noexcept {
    return mesi_private[1].val.load(memory_order_relaxed)
         ^ mesi_private[2].val.load(memory_order_relaxed)
         ^ mesi_private[3].val.load(memory_order_relaxed)
         ^ mesi_private[4].val.load(memory_order_relaxed)
         ^ mesi_private[5].val.load(memory_order_relaxed)
         ^ mesi_private[6].val.load(memory_order_relaxed)
         ^ mesi_private[7].val.load(memory_order_relaxed);
}

int main() {
    DualLog log;
    int hw_cores = (int)thread::hardware_concurrency();
    if (hw_cores <= 0) hw_cores = 8;

    log << "============================================================================\n";
    log << " MESI ENTROPY HARVESTER — NIST SP 800-90B AUDIT SUITE (v2.6)\n";
    log << " Timestamp: " << now_timestamp() << " | HW threads: " << hw_cores << "\n";
    log << "============================================================================\n";
    log << " SHA-256 FIPS 180-4 NIST Self-Test : "
        << (verify_sha256_nist_vectors() ? "PASS (4/4 vectors)" : "FAIL") << "\n";
    uint64_t freq = hw_freq();
    if (freq > 0)
        log << " ARM cntfrq_el0                    : " << freq << " Hz (" << fixed << setprecision(2)
            << freq/1e6 << " MHz, " << 1e9/freq << " ns/tick)\n";
    else
        log << " Platform                          : x86-64 / generic (lfence+rdtsc)\n";

    HealthMonitor cal_info(1.0);
    log << " Health Gate calibration (H=1.0)   : RCT_cutoff=" << cal_info.rct_cutoff
        << ", APT_cutoff=" << cal_info.apt_cutoff << "/" << cal_info.apt_window << "\n";

    auto print_src = [&](const string& lbl, const QuickEst& e, const HealthMonitor& hm) {
        log << "  " << left << setw(30) << lbl
            << " | uniq=" << setw(3) << right << e.uniq
            << " | H_sh=" << fixed << setprecision(3) << e.shannon
            << " | MCV=" << e.h_mcv << " | Cond1=" << e.h_cond
            << " | RCT=" << hm.rct_fails << " APT=" << hm.apt_fails << "\n";
    };

    // ------------------------------------------------------------------------
    // [1] CAUSAL CONTROL: PRIVATE CACHE LINES (8 threads, ZERO false sharing)
    // ------------------------------------------------------------------------
    for (int i = 0; i < 8; ++i) mesi_private[i].val.store(0, memory_order_relaxed);
    atomic<bool> pstop{false};
    atomic<int> pready{0};
    vector<thread> pcontenders;
    for (int t = 1; t < NUM_THREADS; ++t) {
        pcontenders.emplace_back([&, t]() {
            uint64_t c = (uint64_t)t * 1337ULL;
            pready.fetch_add(1, memory_order_release);
            while (!pstop.load(memory_order_relaxed)) {
                c++;
                mesi_private[t].val.store(c, memory_order_relaxed);
            }
        });
    }
    while (pready.load(memory_order_acquire) < NUM_THREADS - 1) {}
    this_thread::sleep_for(milliseconds(10));

    vector<uint8_t> priv_b(SEQ_SAMPLES), priv_c7(SEQ_SAMPLES);
    HealthMonitor hm_pb(1.0), hm_pc7(1.0);
    uint64_t c0 = 0, pt = hw_cycle(), pr7 = read_private_all7();
    auto pt0 = high_resolution_clock::now();
    for (size_t i = 0; i < SEQ_SAMPLES; ++i) {
        c0++;
        mesi_private[0].val.store(c0, memory_order_relaxed);
        uint64_t r7 = read_private_all7();
        uint64_t now = hw_cycle();
        uint8_t db  = (uint8_t)((now - pt) & 0xFF);
        uint8_t dc7 = (uint8_t)((r7 - pr7) & 0xFF);
        pt = now; pr7 = r7;
        priv_b[i] = db; priv_c7[i] = dc7;
        hm_pb.feed(db); hm_pc7.feed(dc7);
    }
    double priv_ms = duration<double, milli>(high_resolution_clock::now() - pt0).count();
    pstop.store(true, memory_order_release);
    for (auto& th : pcontenders) th.join();

    log << "\n[1] CAUSAL CONTROL: PRIVATE 64B LINES (8 threads, NO false sharing, "
        << fixed << setprecision(1) << priv_ms << " ms)\n";
    print_src("Priv B  (cntvct delta)",   quick_analyze(priv_b),  hm_pb);
    print_src("Priv C7 (all-7 private)",  quick_analyze(priv_c7), hm_pc7);

    // ------------------------------------------------------------------------
    // [2] ACTIVE MESI: SHARED 64B CACHE LINE (1,000,000 sequential samples)
    // ------------------------------------------------------------------------
    for (int i = 0; i < 8; ++i) mesi_shared.slots[i].store(0, memory_order_relaxed);
    atomic<bool> stop{false};
    atomic<int> ready{0};
    vector<thread> contenders;
    for (int t = 1; t < NUM_THREADS; ++t) {
        contenders.emplace_back([&, t]() {
            uint64_t c = (uint64_t)t * 1337ULL;
            int nb = (t + 1) & 7;
            ready.fetch_add(1, memory_order_release);
            while (!stop.load(memory_order_relaxed)) {
                c++;
                mesi_shared.slots[t].store(c, memory_order_relaxed);
                c += (mesi_shared.slots[nb].load(memory_order_relaxed) & 1ULL);
            }
        });
    }
    while (ready.load(memory_order_acquire) < NUM_THREADS - 1) {}
    this_thread::sleep_for(milliseconds(10));

    vector<uint8_t> src_b(SEQ_SAMPLES), src_c1(SEQ_SAMPLES), src_c7(SEQ_SAMPLES);
    HealthMonitor hm_b(1.0), hm_c1(1.0), hm_c7(1.0);
    c0 = 0; pt = hw_cycle(); uint64_t pr1 = 0; pr7 = read_shared_all7();
    auto t0 = high_resolution_clock::now();
    for (size_t i = 0; i < SEQ_SAMPLES; ++i) {
        c0++;
        mesi_shared.slots[0].store(c0, memory_order_relaxed);
        uint64_t r1 = mesi_shared.slots[1].load(memory_order_relaxed);
        uint64_t r7 = read_shared_all7();
        uint64_t now = hw_cycle();
        uint8_t db  = (uint8_t)((now - pt) & 0xFF);
        uint8_t dc1 = (uint8_t)((r1 - pr1) & 0xFF);
        uint8_t dc7 = (uint8_t)((r7 - pr7) & 0xFF);
        pt = now; pr1 = r1; pr7 = r7;
        src_b[i] = db; src_c1[i] = dc1; src_c7[i] = dc7;
        hm_b.feed(db); hm_c1.feed(dc1); hm_c7.feed(dc7);
    }
    double seq_ms = duration<double, milli>(high_resolution_clock::now() - t0).count();

    log << "\n[2] ACTIVE MESI: SHARED 64B LINE (1,000,000 sequential samples, "
        << fixed << setprecision(1) << seq_ms << " ms)\n";
    print_src("Shared B  (cntvct delta)",   quick_analyze(src_b),  hm_b);
    print_src("Shared C1 (slot[1] race)",    quick_analyze(src_c1), hm_c1);
    print_src("Shared C7 (all-7 XOR race)",  quick_analyze(src_c7), hm_c7);

    HealthMonitor hm_stuck(1.0);
    for (int i = 0; i < 2000; ++i) hm_stuck.feed(0x01);
    log << "  [Health Negative Control H=1.0] 2000x 0x01 -> RCT=" << hm_stuck.rct_fails
        << " APT=" << hm_stuck.apt_fails
        << " [" << (hm_stuck.rct_fails > 0 && hm_stuck.apt_fails > 0 ? "PASS" : "FAIL") << "]\n";

    // ------------------------------------------------------------------------
    // [3] PER-CORE AFFINITY PROBE (Source B and C7 separately, 200k/core)
    // ------------------------------------------------------------------------
    log << "\n[3] PER-CORE AFFINITY PROBE (Shared B and C7 separately, " << CLUSTER_SAMPLES << " samples/core)\n";
    for (int cid : {0, 4, 7}) {
        if (cid >= hw_cores) continue;
        bool pinned = pin_current_thread(cid);
        vector<uint8_t> cb(CLUSTER_SAMPLES), cc7(CLUSTER_SAMPLES);
        HealthMonitor hmb(1.0), hmc(1.0);
        uint64_t lpt = hw_cycle(), lpr7 = read_shared_all7(), lc = 0;
        auto ct0 = high_resolution_clock::now();
        for (size_t i = 0; i < CLUSTER_SAMPLES; ++i) {
            lc++;
            mesi_shared.slots[0].store(lc, memory_order_relaxed);
            uint64_t r7 = read_shared_all7();
            uint64_t now = hw_cycle();
            uint8_t db = (uint8_t)((now - lpt) & 0xFF);
            uint8_t dc = (uint8_t)((r7 - lpr7) & 0xFF);
            lpt = now; lpr7 = r7;
            cb[i] = db; cc7[i] = dc; hmb.feed(db); hmc.feed(dc);
        }
        double cms = duration<double, milli>(high_resolution_clock::now() - ct0).count();
        auto qb = quick_analyze(cb), qc = quick_analyze(cc7);
        log << "  Core " << cid << (pinned ? " (pinned) " : " (unpin)  ") << setw(5) << fixed << setprecision(1) << cms << " ms"
            << " | B: MCV=" << setprecision(3) << qb.h_mcv << " RCT=" << hmb.rct_fails
            << " | C7: MCV=" << qc.h_mcv << " RCT=" << hmc.rct_fails << "\n";
    }
    unpin_current_thread(hw_cores);

    // ------------------------------------------------------------------------
    // [4] MODE 1 SEEDER (B || C7 CONCATENATION -> 2048B -> SHA-256)
    //     4A: Warm-pool latency (threads spinning) | 4B: Cold-start (spawn+join)
    // ------------------------------------------------------------------------
    vector<double> warm_us;
    uint8_t raw2048[SEED_RAW_SAMPLES * 2], digest[32];
    uint8_t xor_chk = 0;
    size_t rej_b = 0, rej_c7 = 0;

    for (int rep = 0; rep < 31; ++rep) {
        auto s0 = high_resolution_clock::now();
        for (int s = 0; s < 50; ++s) {
            bool ok = false; int guard = 0;
            while (!ok && guard < 10) {
                guard++;
                HealthMonitor hmb(0.8), hmc(0.8); // Conservative H=0.8 gate
                bool ok_b = true, ok_c = true;
                for (size_t i = 0; i < SEED_RAW_SAMPLES; ++i) {
                    c0++;
                    mesi_shared.slots[0].store(c0, memory_order_relaxed);
                    uint64_t r7 = read_shared_all7();
                    uint64_t now = hw_cycle();
                    uint8_t db = (uint8_t)((now - pt) & 0xFF);
                    uint8_t dc = (uint8_t)((r7 - pr7) & 0xFF);
                    pt = now; pr7 = r7;
                    raw2048[2*i]     = db;
                    raw2048[2*i + 1] = dc;
                    if (!hmb.feed(db)) ok_b = false;
                    if (!hmc.feed(dc)) ok_c = false;
                }
                if (ok_b && ok_c) ok = true;
                else { if (!ok_b) rej_b++; if (!ok_c) rej_c7++; }
            }
            Sha256 sha; sha.update(raw2048, sizeof(raw2048)); sha.finalize(digest);
            xor_chk ^= digest[0];
        }
        warm_us.push_back(duration<double, micro>(high_resolution_clock::now() - s0).count() / 50.0);
    }
    sort(warm_us.begin(), warm_us.end());

    // Stop warm contenders before measuring Cold-Start latency
    stop.store(true, memory_order_release);
    for (auto& th : contenders) th.join();

    vector<double> cold_us;
    for (int rep = 0; rep < 31; ++rep) {
        auto s0 = high_resolution_clock::now();
        atomic<bool> cstop{false};
        atomic<int> cready{0};
        vector<thread> cth;
        for (int t = 1; t < NUM_THREADS; ++t) {
            cth.emplace_back([&, t, rep]() {
                uint64_t c = (uint64_t)(t + rep) * 1337ULL;
                int nb = (t + 1) & 7;
                cready.fetch_add(1, memory_order_release);
                while (!cstop.load(memory_order_relaxed)) {
                    c++; mesi_shared.slots[t].store(c, memory_order_relaxed);
                    c += (mesi_shared.slots[nb].load(memory_order_relaxed) & 1ULL);
                }
            });
        }
        while (cready.load(memory_order_acquire) < NUM_THREADS - 1) {}
        uint64_t lpt = hw_cycle(), lpr7 = read_shared_all7(), lc = 0;
        for (size_t i = 0; i < SEED_RAW_SAMPLES; ++i) {
            lc++; mesi_shared.slots[0].store(lc, memory_order_relaxed);
            uint64_t r7 = read_shared_all7();
            uint64_t now = hw_cycle();
            raw2048[2*i]     = (uint8_t)((now - lpt) & 0xFF);
            raw2048[2*i + 1] = (uint8_t)((r7 - lpr7) & 0xFF);
            lpt = now; lpr7 = r7;
        }
        Sha256 sha; sha.update(raw2048, sizeof(raw2048)); sha.finalize(digest);
        xor_chk ^= digest[0];
        cstop.store(true, memory_order_release);
        for (auto& th : cth) th.join();
        cold_us.push_back(duration<double, micro>(high_resolution_clock::now() - s0).count());
    }
    sort(cold_us.begin(), cold_us.end());

    log << "\n[4] MODE 1 SEEDER (1024 pairs B || C7 = 2048B -> FIPS 180-4 SHA-256 -> 256-bit seed)\n";
    log << "  Warm-pool latency (31 reps) : Med=" << fixed << setprecision(1) << warm_us[15]
        << " us | 97%CI=[" << warm_us[9] << ", " << warm_us[21] << "] | IQR=" << (warm_us[23]-warm_us[7]) << " us\n";
    log << "  Cold-start latency (31 reps): Med=" << cold_us[15]
        << " us | 97%CI=[" << cold_us[9] << ", " << cold_us[21] << "] | IQR=" << (cold_us[23]-cold_us[7]) << " us\n";
    log << "  Warm health-gate rejects    : B_rej=" << rej_b << ", C7_rej=" << rej_c7
        << " / 1550 windows (chk=" << hex << (int)xor_chk << dec << ")\n";

    // ------------------------------------------------------------------------
    // [5] SYNCHRONIZED 1000x1000 RESTART MATRICES (B and C7 separately) + DUMPS
    // ------------------------------------------------------------------------
    if (AUTO_DUMP_BINS) {
        auto rt0 = high_resolution_clock::now();
        vector<uint8_t> rst_b(RESTART_ROWS * RESTART_COLS), rst_c7(RESTART_ROWS * RESTART_COLS);
        for (size_t r = 0; r < RESTART_ROWS; ++r) {
            atomic<bool> rstop{false};
            atomic<int> rready{0};
            vector<thread> rth;
            for (int t = 1; t < NUM_THREADS; ++t) {
                rth.emplace_back([&, t, r]() {
                    uint64_t c = (uint64_t)(t + r) * 1337ULL;
                    int nb = (t + 1) & 7;
                    rready.fetch_add(1, memory_order_release);
                    while (!rstop.load(memory_order_relaxed)) {
                        c++; mesi_shared.slots[t].store(c, memory_order_relaxed);
                        c += (mesi_shared.slots[nb].load(memory_order_relaxed) & 1ULL);
                    }
                });
            }
            // Wait until ALL 7 contenders are live + fixed 32-step spin-up (eliminates col-0 zero atom)
            while (rready.load(memory_order_acquire) < NUM_THREADS - 1) {}
            uint64_t lpt = hw_cycle(), lpr7 = read_shared_all7(), lc = 0;
            for (int w = 0; w < 32; ++w) {
                lc++; mesi_shared.slots[0].store(lc, memory_order_relaxed);
                lpr7 = read_shared_all7(); lpt = hw_cycle();
            }
            for (size_t j = 0; j < RESTART_COLS; ++j) {
                lc++; mesi_shared.slots[0].store(lc, memory_order_relaxed);
                uint64_t r7 = read_shared_all7();
                uint64_t now = hw_cycle();
                rst_b[r * RESTART_COLS + j]  = (uint8_t)((now - lpt) & 0xFF);
                rst_c7[r * RESTART_COLS + j] = (uint8_t)((r7 - lpr7) & 0xFF);
                lpt = now; lpr7 = r7;
            }
            rstop.store(true, memory_order_release);
            for (auto& th : rth) th.join();
        }
        double rms = duration<double, milli>(high_resolution_clock::now() - rt0).count();

        // Column-0 vs Column-500 sanity check on restart matrix
        vector<uint8_t> col0_b(RESTART_ROWS), col500_b(RESTART_ROWS);
        vector<uint8_t> col0_c(RESTART_ROWS), col500_c(RESTART_ROWS);
        for (size_t r = 0; r < RESTART_ROWS; ++r) {
            col0_b[r]   = rst_b[r * RESTART_COLS + 0];
            col500_b[r] = rst_b[r * RESTART_COLS + 500];
            col0_c[r]   = rst_c7[r * RESTART_COLS + 0];
            col500_c[r] = rst_c7[r * RESTART_COLS + 500];
        }
        auto rb_all = quick_analyze(rst_b), rc_all = quick_analyze(rst_c7);
        auto rb0 = quick_analyze(col0_b), rb500 = quick_analyze(col500_b);
        auto rc0 = quick_analyze(col0_c), rc500 = quick_analyze(col500_c);

        ofstream("mesi_srcB_priv_1M.bin",    ios::binary).write((const char*)priv_b.data(), priv_b.size());
        ofstream("mesi_srcB_shared_1M.bin",  ios::binary).write((const char*)src_b.data(),  src_b.size());
        ofstream("mesi_srcC7_shared_1M.bin", ios::binary).write((const char*)src_c7.data(), src_c7.size());
        ofstream("mesi_srcB_restart_1M.bin", ios::binary).write((const char*)rst_b.data(),  rst_b.size());
        ofstream("mesi_srcC7_restart_1M.bin",ios::binary).write((const char*)rst_c7.data(), rst_c7.size());

        log << "\n[5] SYNCHRONIZED 1000x1000 RESTART MATRICES (" << fixed << setprecision(1) << rms << " ms)\n";
        log << "  Restart B  : full MCV=" << setprecision(3) << rb_all.h_mcv
            << " | col0 MCV=" << rb0.h_mcv << " | col500 MCV=" << rb500.h_mcv << "\n";
        log << "  Restart C7 : full MCV=" << rc_all.h_mcv
            << " | col0 MCV=" << rc0.h_mcv << " | col500 MCV=" << rc500.h_mcv << "\n";
        log << "  Files saved: mesi_srcB_priv_1M.bin, mesi_srcB_shared_1M.bin,\n";
        log << "               mesi_srcC7_shared_1M.bin, mesi_srcB_restart_1M.bin, mesi_srcC7_restart_1M.bin\n";
    }

    log << "============================================================================\n";
    log << " Saved logs to: results_harvester_v26.txt and results_v26.txt\n";
    log.flush_to_files("results_harvester_v26.txt", "results_v26.txt");
    return 0;
}
