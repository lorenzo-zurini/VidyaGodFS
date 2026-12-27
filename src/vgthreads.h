#ifndef VGTHREADS_H
#define VGTHREADS_H

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <thread>

// One limit on how many threads any one pool of the process starts (the builder's --threads): the hashers, the unit
// writer, the matcher, the reader's pools and the proof all asked the machine for its cores each, so a build told to use
// six threads ran fifty, and four builds side by side put the machine at load 100 (23 December). 0: the machine's.
namespace vgthreads
{
inline std::atomic<unsigned> &Slot() { static std::atomic<unsigned> V{ 0 }; return V; }
inline void SetLimit(unsigned N) { Slot() = N; }
inline unsigned Limit()
{
    const unsigned Hw = std::max(1u, std::thread::hardware_concurrency()), N = Slot().load();
    return N ? std::min(N, Hw) : Hw;
}

// THREADS TO SPARE (26 December). A piece of work inside a pool's job (a read over many parts of a file) may use more
// threads only while the process stays within its limit: the pools' jobs say when they are at work (Working), and
// the extra threads taken are counted with them (Borrow, given back with Return). When every job thread is busy
// nothing is to spare, and the work goes on its caller's thread as before; when one large job is all that is left,
// it gets the others.
// (asked for by a tool that reads whole files, the proof: a launch's reads stay on the thread that asks, as they were)
inline std::atomic<bool> &WideReads() { static std::atomic<bool> V{ false }; return V; }
inline std::atomic<int> &Busy() { static std::atomic<int> V{ 0 }; return V; }
inline std::atomic<uint64_t> &Lent() { static std::atomic<uint64_t> V{ 0 }; return V; }   // (threads lent since the process began)
inline std::atomic<uint64_t> &Helped() { static std::atomic<uint64_t> V{ 0 }; return V; } // (pieces of work a lent thread did)
struct Working { Working() { ++Busy(); } ~Working() { --Busy(); } Working(const Working &) = delete; };
inline unsigned Borrow(unsigned Want)
{
    const int Lim = static_cast<int>(Limit());
    for (int B = Busy().load();;)
    {
        const int K = std::min<int>(static_cast<int>(Want), Lim - std::max(B, 1));   // (the caller's own thread is one, said or not)
        if (K <= 0) return 0;
        if (Busy().compare_exchange_weak(B, B + K)) { Lent() += static_cast<uint64_t>(K); return static_cast<unsigned>(K); }
    }
}
inline void Return(unsigned K) { Busy() -= static_cast<int>(K); }
}

#endif // VGTHREADS_H
