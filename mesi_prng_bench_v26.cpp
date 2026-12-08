// ============================================================================
// MESI / PRNG RIGOROUS BENCHMARK SUITE (v2.6)
// Author: Andres Sebastian Pirolo (ORCID: 0009-0004-3899-1222)
// License: PolyForm Noncommercial 1.0.0
//
// Upgrades in v2.6:
//  1. Fixed xoshiro256++ multi-thread seeding (stride 4*GOLDEN_RATIO per thread,
//     zero state overlap between threads).
//  2. Reports exact non-parametric 97.1% CI for the median (order stats [9, 21]
//     over 31 interleaved reps), IQR, AND [Min, Max] to expose DVFS bimodality.
//  3. Prints direct ratios vs std::mt19937_64 and vs xoshiro256++.
//  4. Automatic per-cluster 1-thread sweep (cores 0, 4, 7) + 8-thread aggregate.
//  5. Saves logs to results_prng_v26.txt AND appends to results_v26.txt.
//
// Compile in Cxxdroid: g++ -O3 -std=c++17 -pthread mesi_prng_bench_v26.cpp -o bench_v26
// ============================================================================
#include <iostream>
#include <vector>
#include <thread>
#include <atomic>
#include <chrono>
#include <random>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <string>
#include <ctime>
#ifdef __linux__
#include <sched.h>
#endif

using namespace std;
using namespace chrono;

static constexpr int NUM_THREADS = 8;
static constexpr size_t WORDS_PER_THREAD = 2'000'000; // 16 MB/thread -> 128 MB per 8T rep
static constexpr int REPS = 31;                       // Exact median [15], 97.1% CI [9, 21]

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
    uint64_t v; asm volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v) :: "memory"); return v;
#elif defined(__x86_64__)
    unsigned lo, hi; __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
#else
    return (uint64_t)high_resolution_clock::now().time_since_epoch().count();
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

static inline uint64_t mix64(uint64_t z) noexcept {
    z ^= z >> 30;
    z *= 0xbf58476d1ce4e5b9ULL;
    z ^= z >> 27;
    z *= 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline uint64_t rotl(uint64_t x, int k) noexcept { return (x << k) | (x >> (64 - k)); }
static inline uint64_t rotr(uint64_t x, int k) noexcept { return (x >> k) | (x << (64 - k)); }

struct alignas(64) MesiPool { atomic<uint64_t> slot[NUM_THREADS]; };
static MesiPool cross_pool;

// 1. Pirolo v2.3 (Permuted LCG + optional MESI reseed every 64 steps)
void run_pirolo_v23(int tid, uint64_t* out, size_t n, int nt, uint64_t seed) {
    uint64_t state = mix64(seed ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL));
    const int nb = (tid + 1) % nt;
    for (size_t i = 0; i < n; ++i) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        if ((i & 63) == 0) {
            state ^= hw_cycle();
            if (nt > 1) {
                cross_pool.slot[tid].store(state, memory_order_relaxed);
                state ^= cross_pool.slot[nb].load(memory_order_relaxed);
            }
        }
        out[i] = mix64(state);
    }
}

// 2. xoshiro256++ (Blackman & Vigna, arXiv 2018 / ACM TOMS 2021) — FIXED disjoint seeding
void run_xoshiro(int tid, uint64_t* out, size_t n, int, uint64_t seed) {
    // Disjoint 4-word SplitMix64 blocks per thread (zero overlap between tid and tid+1)
    uint64_t sm = seed + ((uint64_t)tid * 4ULL) * 0x9E3779B97F4A7C15ULL;
    auto next_sm = [&]() { sm += 0x9E3779B97F4A7C15ULL; return mix64(sm); };
    uint64_t s[4] = { next_sm(), next_sm(), next_sm(), next_sm() };
    for (size_t i = 0; i < n; ++i) {
        const uint64_t res = rotl(s[0] + s[3], 23) + s[0];
        const uint64_t t = s[1] << 17;
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
        s[2] ^= t; s[3] = rotl(s[3], 45);
        out[i] = res;
    }
}

// 3. SplitMix64 (Steele, Lea, Flood 2014)
void run_splitmix(int tid, uint64_t* out, size_t n, int, uint64_t seed) {
    uint64_t x = mix64(seed ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL));
    for (size_t i = 0; i < n; ++i) {
        x += 0x9E3779B97F4A7C15ULL;
        out[i] = mix64(x);
    }
}

// 4. PCG64 (XSL-RR-128/64, O'Neill 2014)
void run_pcg64(int tid, uint64_t* out, size_t n, int, uint64_t seed) {
    static constexpr __uint128_t MULT = ((__uint128_t)2549297995355413924ULL << 64) | 4865540595714422341ULL;
    __uint128_t inc = (((__uint128_t)(tid * 2 + 1) << 64) | 0xda3e39cb94b95bdbULL) | 1ULL;
    __uint128_t st = ((__uint128_t)mix64(seed + tid) << 64) | mix64(seed ^ (tid + 77));
    for (size_t i = 0; i < n; ++i) {
        st = st * MULT + inc;
        uint64_t xored = (uint64_t)(st >> 64) ^ (uint64_t)st;
        int rot = (int)(st >> 122);
        out[i] = rotr(xored, rot);
    }
}

// 5. std::mt19937_64 (Matsumoto & Nishimura 1998)
void run_mt(int tid, uint64_t* out, size_t n, int, uint64_t seed) {
    mt19937_64 mt(seed + (uint64_t)tid * 1000003ULL);
    for (size_t i = 0; i < n; ++i) out[i] = mt();
}

using EngineFn = void(*)(int, uint64_t*, size_t, int, uint64_t);
struct EngineDef { string name; EngineFn fn; };

static void run_suite(DualLog& log, int nt, int pin_core, const string& label) {
    vector<EngineDef> engines = {
        {"Pirolo v2.3 (MESI)", run_pirolo_v23},
        {"xoshiro256++",       run_xoshiro},
        {"SplitMix64",         run_splitmix},
        {"PCG64 (128-bit)",    run_pcg64},
        {"std::mt19937_64",    run_mt}
    };
    const int E = (int)engines.size();
    vector<vector<uint64_t>> bufs(nt, vector<uint64_t>(WORDS_PER_THREAD));
    vector<vector<double>> speeds(E);

    // Warmup pass
    for (int e = 0; e < E; ++e) {
        vector<thread> tv;
        for (int t = 0; t < nt; ++t)
            tv.emplace_back([&, t, e]() {
                if (nt == 1 && pin_core >= 0) pin_current_thread(pin_core);
                engines[e].fn(t, bufs[t].data(), WORDS_PER_THREAD / 4, nt, 42ULL);
            });
        for (auto& th : tv) th.join();
    }

    mt19937 order_rng(20261207 + (unsigned)(pin_core + 10) * 31U + (unsigned)nt);
    vector<int> order(E);
    for (int i = 0; i < E; ++i) order[i] = i;

    for (int rep = 0; rep < REPS; ++rep) {
        shuffle(order.begin(), order.end(), order_rng);
        for (int e : order) {
            atomic<int> ready{0};
            atomic<bool> go{false};
            vector<thread> tv;
            uint64_t seed = 0x123456789ABCDEF0ULL + (uint64_t)rep * 997ULL;
            for (int t = 0; t < nt; ++t) {
                tv.emplace_back([&, t, e, seed]() {
                    if (nt == 1 && pin_core >= 0) pin_current_thread(pin_core);
                    ready.fetch_add(1, memory_order_release);
                    while (!go.load(memory_order_acquire)) {}
                    engines[e].fn(t, bufs[t].data(), WORDS_PER_THREAD, nt, seed);
                });
            }
            while (ready.load(memory_order_acquire) < nt) {}
            auto t0 = high_resolution_clock::now();
            go.store(true, memory_order_release);
            for (auto& th : tv) th.join();
            double secs = duration<double>(high_resolution_clock::now() - t0).count();
            double mb = (double)nt * WORDS_PER_THREAD * 8.0 / (1024.0 * 1024.0);
            speeds[e].push_back(mb / secs);
        }
    }

    vector<double> meds(E);
    for (int e = 0; e < E; ++e) {
        sort(speeds[e].begin(), speeds[e].end());
        meds[e] = speeds[e][REPS / 2];
    }
    double mt_med = meds[4], xo_med = meds[1];

    log << "\n--- " << label << " (" << REPS << " interleaved reps, "
        << (nt * WORDS_PER_THREAD * 8 / (1024*1024)) << " MB/rep) ---\n";
    log << "Engine              | Median  |   97.1% CI (Med)   |   IQR  | [Min, Max]         | vs MT | vs Xo\n";
    log << "--------------------|---------|--------------------|--------|--------------------|-------|------\n";
    for (int e = 0; e < E; ++e) {
        double med = meds[e];
        double ci_lo = speeds[e][9], ci_hi = speeds[e][21];
        double iqr = speeds[e][23] - speeds[e][7];
        double mn = speeds[e].front(), mx = speeds[e].back();
        log << left << setw(20) << engines[e].name
            << "| " << right << setw(7) << fixed << setprecision(1) << med
            << " | [" << setw(7) << ci_lo << ", " << setw(7) << ci_hi << "]"
            << " | " << setw(6) << iqr
            << " | [" << setw(7) << mn << ", " << setw(7) << mx << "]"
            << " | " << setw(4) << setprecision(2) << (med / mt_med) << "x"
            << " | " << setw(4) << (med / xo_med) << "x\n";
    }
}

int main() {
    DualLog log;
    int hw_cores = (int)thread::hardware_concurrency();
    if (hw_cores <= 0) hw_cores = 8;

    log << "====================================================================================================\n";
    log << " MESI / PRNG RIGOROUS BENCHMARK SUITE (v2.6 — Per-Cluster + 97.1% CI + Min/Max)\n";
    log << " Timestamp: " << now_timestamp() << " | HW threads: " << hw_cores << "\n";
    log << "====================================================================================================\n";

    vector<pair<int, string>> clusters = {
        {0, "1-THREAD PINNED CORE 0 (LITTLE / A510)"},
        {4, "1-THREAD PINNED CORE 4 (Mid / A715)"},
        {7, "1-THREAD PINNED CORE 7 (Prime / Cortex-X3)"}
    };
    for (auto& kv : clusters) {
        if (kv.first < hw_cores) run_suite(log, 1, kv.first, kv.second);
    }
    run_suite(log, NUM_THREADS, -1, "8-THREAD AGGREGATE (All Cores)");

    log << "====================================================================================================\n";
    log << " Saved logs to: results_prng_v26.txt and results_v26.txt\n";
    log.flush_to_files("results_prng_v26.txt", "results_v26.txt");
    return 0;
}
