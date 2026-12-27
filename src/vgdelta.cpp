#include "vgthreads.h"
#include <mutex>
#include <cstdlib>
#include <thread>
#include <condition_variable>
#include "vgdelta.h"
#include "memlimit.h"
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif

#include <zstd.h>

#include <algorithm>
#include <map>
#include <list>
#include <cerrno>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <memory>
#include <unordered_map>

#ifndef _WIN32
#include <fcntl.h>      // SpillFile: open/posix_fadvise
#include <unistd.h>     //   … write/fdatasync/close, and getpid for the scratch-name salt
#else
#include <process.h>    // _getpid — unistd.h does not exist here
#include <windows.h>
#endif

namespace vgdelta {

// ---- gentle spill file --------------------------------------------------------------------------
// A sequential scratch writer that FORCES its own writeback in small increments. Naively streaming
// gigabytes through the page cache lets dirty pages pile up to vm.dirty_ratio (~20% of RAM), at which
// point the kernel stalls the WHOLE machine in synchronous flushing — that froze a desktop while this
// generator spilled its literal stream. Every FLUSH_EVERY bytes we fdatasync the window and then drop
// it from the cache (POSIX_FADV_DONTNEED), so at any instant only ~one window of dirty data exists and
// the rest of the system never feels the spill. Windows: plain buffered writes (its conversions are
// small; no equivalent stall mechanism in play).
class SpillFile {
    static constexpr uint64_t FLUSH_EVERY = 64ull << 20;   // 64 MB windows
public:
    bool Open(const std::filesystem::path &p) {
#ifndef _WIN32
        fd_ = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        return fd_ >= 0;
#else
        f_.open(p, std::ios::binary | std::ios::trunc);
        return (bool)f_;
#endif
    }
    bool Write(const void *b, size_t n) {
#ifndef _WIN32
        const uint8_t *q = (const uint8_t *)b;
        while (n) {
            ssize_t w = ::write(fd_, q, n);
            if (w < 0) { if (errno == EINTR) continue; return false; }  // retry signal-interrupted writes
            if (w == 0) return false;
            q += w; n -= (size_t)w; off_ += (uint64_t)w;
        }
        if (off_ - synced_ >= FLUSH_EVERY) Drain();
        return true;
#else
        f_.write((const char *)b, (std::streamsize)n); off_ += n; return (bool)f_;
#endif
    }
    bool Close() {   // final drain + close; returns false on any write error
#ifndef _WIN32
        if (fd_ < 0) return false;
        Drain();
        return ::close(fd_) == 0 ? (fd_ = -1, true) : (fd_ = -1, false);
#else
        f_.flush(); bool ok = (bool)f_; f_.close(); return ok;
#endif
    }
    uint64_t Size() const { return off_; }
    ~SpillFile() {
#ifndef _WIN32
        if (fd_ >= 0) ::close(fd_);
#endif
    }
private:
#ifndef _WIN32
    void Drain() {
        ::fdatasync(fd_);
        ::posix_fadvise(fd_, 0, (off_t)off_, POSIX_FADV_DONTNEED);
        synced_ = off_;
    }
    int fd_ = -1;
    uint64_t synced_ = 0;
#else
    std::ofstream f_;
#endif
    uint64_t off_ = 0;
};

// ---- little-endian (de)serialization ------------------------------------------------------------

static void put32(std::vector<uint8_t> &v, uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back((x >> (8 * i)) & 0xff); }
static void put64(std::vector<uint8_t> &v, uint64_t x) { for (int i = 0; i < 8; ++i) v.push_back((x >> (8 * i)) & 0xff); }
static uint32_t rd32(const uint8_t *p) { uint32_t x = 0; for (int i = 0; i < 4; ++i) x |= (uint32_t)p[i] << (8 * i); return x; }
static uint64_t rd64(const uint8_t *p) { uint64_t x = 0; for (int i = 0; i < 8; ++i) x |= (uint64_t)p[i] << (8 * i); return x; }

uint64_t Fnv1a64(const uint8_t *p, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}

// ---- zstd helpers -------------------------------------------------------------------------------

static std::vector<uint8_t> ZCompress(const uint8_t *p, size_t n, int level = 19) {
    std::vector<uint8_t> out(ZSTD_compressBound(n));
    size_t r = ZSTD_compress(out.data(), out.size(), p, n, level);
    if (ZSTD_isError(r)) return {};
    out.resize(r);
    return out;
}

// Decompresses exactly `ulen` bytes. Empty on error.
static std::vector<uint8_t> ZDecompress(const uint8_t *p, size_t clen, size_t ulen) {
    std::vector<uint8_t> out(ulen);
    size_t r = ZSTD_decompress(out.data(), ulen, p, clen);
    if (ZSTD_isError(r) || r != ulen) return {};
    return out;
}

// =================================================================================================
// DeltaByteSource — parse + read
// =================================================================================================

static constexpr uint64_t HEADER_SIZE = 4 + 4 + 4 + 8 + 8 + 8 + 4 + 4;   // 44

namespace {
struct RawSeg { uint8_t kind; uint64_t len; uint64_t srcOff; };
struct Parsed {
    uint64_t targetSize = 0, baseSize = 0, baseHash = 0;
    std::vector<RawSeg>        segs;       // this delta's segments, over its IMMEDIATE base
    std::shared_ptr<AddSource> add;        // this file's ADD-block store
};

// A compressed table's sizes from the file, against the file: its frame inside it, and no more than 2 GiB unpacked. A
// corrupt or hostile delta named sizes that allocated tens of GB, and the mount helper aborted.
static bool TableFits(uint64_t clen, uint64_t ulen, uint64_t at, uint64_t fileSize)
{
    //No ratio bound: the writer can make a table of millions of identical records (a long run of one byte), which
    //compresses past any ratio a reader could pick — a minted delta would not mount.
    if (at > fileSize || clen > fileSize - at) return false;
    return ulen <= (2ull << 30);
}

// Parse one .vgdelta file (header + segment table + block index). ADD blocks stay on disk (read on demand).
bool ParseDelta(const std::shared_ptr<ByteSource> &delta, Parsed &P, std::string &err) {
    uint8_t hdr[HEADER_SIZE];
    if (!delta->preadAll(hdr, HEADER_SIZE, 0)) { err = "vgdelta: short header"; return false; }
    if (std::memcmp(hdr, MAGIC, 4) != 0)       { err = "vgdelta: bad magic";    return false; }
    if (rd32(hdr + 4) != VERSION)              { err = "vgdelta: unsupported version"; return false; }
    uint32_t blockSize = rd32(hdr + 8);
    P.targetSize = rd64(hdr + 12);
    P.baseSize   = rd64(hdr + 20);
    P.baseHash   = rd64(hdr + 28);
    uint32_t numSeg = rd32(hdr + 36), numBlk = rd32(hdr + 40);
    if (blockSize == 0) { err = "vgdelta: zero block size"; return false; }
    //The writer's blocks are 256 KiB: a header naming more than 64 MiB is no delta of ours (the per-block bounds below
    //are measured against it).
    if (blockSize > (64u << 20)) { err = "vgdelta: block size past 64 MiB"; return false; }
    uint64_t off = HEADER_SIZE;

    {   // segment table (clen/ulen u64 — a pathologically fragmented delta can't overflow)
        uint8_t lens[16];
        if (!delta->preadAll(lens, 16, off)) { err = "vgdelta: short seg lens"; return false; }
        uint64_t clen = rd64(lens), ulen = rd64(lens + 8);
        if (ulen != (uint64_t)numSeg * 17) { err = "vgdelta: seg table size mismatch"; return false; }
        if (!TableFits(clen, ulen, off + 16, delta->size())) { err = "vgdelta: seg table larger than the file can hold"; return false; }
        std::vector<uint8_t> comp(clen);
        if (clen && !delta->preadAll(comp.data(), clen, off + 16)) { err = "vgdelta: short seg table"; return false; }
        std::vector<uint8_t> raw = ZDecompress(comp.data(), clen, ulen);
        if (raw.size() != ulen) { err = "vgdelta: seg table corrupt"; return false; }
        P.segs.reserve(numSeg); uint64_t tpos = 0;
        for (uint32_t i = 0; i < numSeg; ++i) {
            const uint8_t *r = raw.data() + (size_t)i * 17;
            RawSeg s{ r[0], rd64(r + 1), rd64(r + 9) };
            tpos += s.len; P.segs.push_back(s);
        }
        if (tpos != P.targetSize) { err = "vgdelta: segments do not cover target"; return false; }
        off += 16 + clen;
    }

    P.add = std::make_shared<AddSource>(); P.add->file = delta; P.add->blockSize = blockSize;
    {   // block index
        uint8_t lens[16];
        if (!delta->preadAll(lens, 16, off)) { err = "vgdelta: short blk lens"; return false; }
        uint64_t clen = rd64(lens), ulen = rd64(lens + 8);
        if (ulen != (uint64_t)numBlk * 16) { err = "vgdelta: blk index size mismatch"; return false; }
        if (!TableFits(clen, ulen, off + 16, delta->size())) { err = "vgdelta: blk index larger than the file can hold"; return false; }
        std::vector<uint8_t> comp(clen);
        if (clen && !delta->preadAll(comp.data(), clen, off + 16)) { err = "vgdelta: short blk index"; return false; }
        std::vector<uint8_t> raw = ZDecompress(comp.data(), clen, ulen);
        if (raw.size() != ulen) { err = "vgdelta: blk index corrupt"; return false; }
        P.add->blocks.reserve(numBlk);
        for (uint32_t i = 0; i < numBlk; ++i) {
            const uint8_t *r = raw.data() + (size_t)i * 16;
            const BlockRec B{ rd64(r), rd32(r + 8), rd32(r + 12) };
            //A block holds at most a block, and its frame lies in the file (checked with the ADD region's start,
            //below): read on demand, a lie here allocated up to 4 GiB per read.
            if (B.uncompLen > blockSize || B.compLen > (uint64_t)blockSize + blockSize / 8 + 1024)
            { err = "vgdelta: a block larger than the block size"; return false; }
            P.add->blocks.push_back(B);
        }
        off += 16 + clen;
    }
    P.add->regionOff = off;   // ADD block frames follow the block index
    for (const BlockRec &B : P.add->blocks)
        if (B.compOff > delta->size() || B.compLen > delta->size() - B.compOff || off > delta->size() - B.compOff - B.compLen)
        { err = "vgdelta: a block's frame lies past the end of the file"; return false; }
    return true;
}

// Largest flat segment with targetOff <= o.
size_t SegAt(std::span<const FlatSeg> segs, uint64_t o) {
    size_t i = (size_t)(std::upper_bound(segs.begin(), segs.end(), o,
                   [](uint64_t v, const FlatSeg &s) { return v < s.targetOff; }) - segs.begin());
    return i ? i - 1 : 0;
}
} // namespace

std::shared_ptr<DeltaByteSource> DeltaByteSource::Create(std::shared_ptr<ByteSource> delta,
                                                         std::shared_ptr<ByteSource> base,
                                                         std::string &err, bool verifyBase) {
    Parsed P;
    if (!ParseDelta(delta, P, err)) return nullptr;
    if (!base) { err = "vgdelta: null base"; return nullptr; }
    if (base->size() != P.baseSize) { err = "vgdelta: base size mismatch"; return nullptr; }

    auto D = std::shared_ptr<DeltaByteSource>(new DeltaByteSource());
    D->TargetSize = P.targetSize;
    std::vector<FlatSeg> V;

    if (auto *bd = dynamic_cast<DeltaByteSource *>(base.get())) {
        // COMPOSE: rewrite this delta's COPY-from-M ranges through the base's flat map (M over the ultimate
        // base). A chain of N deltas thus collapses to ONE flat map — reads never walk the chain.
        D->BaseSrc    = bd->BaseSrc;
        D->AddSources = bd->AddSources;                 // indices preserved; this file appended
        uint32_t thisAdd = (uint32_t)D->AddSources.size();
        D->AddSources.push_back(P.add);
        const std::span<const FlatSeg> B = bd->Segs;
        V.reserve(P.segs.size());
        for (const RawSeg &s : P.segs) {
            if (s.kind == KIND_ADD) { V.push_back({ 0, s.len, s.srcOff, thisAdd, KIND_ADD }); continue; }
            uint64_t m = s.srcOff, rem = s.len; size_t bi = SegAt(B, m);
            while (rem > 0 && bi < B.size()) {
                const FlatSeg &bs = B[bi];
                uint64_t bsEnd = bs.targetOff + bs.len;
                if (m < bs.targetOff || m >= bsEnd) { err = "vgdelta: compose gap"; return nullptr; }
                uint64_t take = std::min(bsEnd, m + rem) - m;
                V.push_back({ 0, take, bs.srcOff + (m - bs.targetOff), bs.addSrc, bs.kind });
                m += take; rem -= take; ++bi;
            }
            if (rem > 0) { err = "vgdelta: compose out of range"; return nullptr; }
        }
    } else {
        // Base is the ultimate (non-delta) source: this delta's segments map directly onto it.
        if (verifyBase) {
            std::vector<uint8_t> b(P.baseSize);
            if (!base->preadAll(b.data(), P.baseSize, 0) || Fnv1a64(b.data(), b.size()) != P.baseHash)
            { err = "vgdelta: base hash mismatch"; return nullptr; }
        }
        D->BaseSrc = std::move(base);
        D->AddSources.push_back(P.add);
        V.reserve(P.segs.size());
        for (const RawSeg &s : P.segs) V.push_back({ 0, s.len, s.srcOff, 0, s.kind });
    }

    //Runs that continue each other (the same kind, from where the last one ended, of the same file) are one run: a
    //chain's composition splits a run at every boundary of the level below, and the map only grew with its depth —
    //and a read issues a pread per run.
    {
        size_t W = 0;
        for (size_t R = 0; R < V.size(); ++R)
        {
            const FlatSeg &s = V[R];
            if (s.len == 0) continue;
            if (W > 0)
            {
                FlatSeg &p = V[W - 1];
                if (p.kind == s.kind && p.srcOff + p.len == s.srcOff && (s.kind == KIND_COPY || p.addSrc == s.addSrc))
                { p.len += s.len; continue; }
            }
            V[W++] = s;
        }
        V.resize(W);
        V.shrink_to_fit();
    }
    uint64_t t = 0; for (FlatSeg &s : V) { s.targetOff = t; t += s.len; }
    if (t != D->TargetSize) { err = "vgdelta: flat segments do not cover target"; return nullptr; }
    D->Settle(std::move(V));
    return D;
}

std::string ScratchDir()
{
    std::string D;
    if (const char *E = std::getenv("VIDYAGODFS_SCRATCH"); E && *E) D = E;
    else if (const char *X = std::getenv("XDG_CACHE_HOME"); X && *X) D = std::string(X) + "/vidyagodfs";
    else if (const char *H = std::getenv("HOME"); H && *H) D = std::string(H) + "/.cache/vidyagodfs";
    else D = "/tmp/vidyagodfs";
    std::error_code Ec; std::filesystem::create_directories(D, Ec);
    return D;
}

namespace {
std::atomic<size_t> g_SegHeld{ 0 }, g_SegBudget{ 0 };
} // namespace
size_t HeldSegBytes() { return g_SegHeld.load(); }
size_t SegMemoryBudget()
{
    if (const size_t B = g_SegBudget.load()) return B;
    if (const char *E = std::getenv("VGFS_SEG_MEMORY_MB"); E && *E)
        if (const long long Mb = std::atoll(E); Mb > 0) return (size_t)Mb << 20;
    return 64u << 20;
}
void SetSegMemoryBudget(size_t Bytes) { g_SegBudget.store(Bytes); }

DeltaByteSource::~DeltaByteSource() { g_SegHeld -= OwnSegs.capacity() * sizeof(FlatSeg); }

void DeltaByteSource::release()
{
#ifndef _WIN32
    //A shared mapping of a file: the pages leave this process, the file keeps the bytes (a read after pages them in again)
    if (SegKeep && !Segs.empty()) ::madvise(const_cast<FlatSeg *>(Segs.data()), Segs.size() * sizeof(FlatSeg), MADV_DONTNEED);
#endif
}

//A flat map past VGFS_SPILL_SEG_BYTES (default 4 MiB) goes to an unlinked scratch file on the SSD and is mapped: what a
//read touches is paged in, the rest stays on disk. So does every map once the ones in memory pass their budget (a chain
//of hundreds of versions, each a map of its own): memory holds a budget's worth, whatever the depth. Smaller ones (and
//Windows) stay in memory.
void DeltaByteSource::Settle(std::vector<FlatSeg> V)
{
#ifndef _WIN32
    const char *E = std::getenv("VGFS_SPILL_SEG_BYTES"); const long long EB = E ? std::atoll(E) : 0;
    const uint64_t Spill = EB > 0 ? (uint64_t)EB : (4ull << 20);
    const uint64_t Bytes = (uint64_t)V.size() * sizeof(FlatSeg);
    if (Bytes > Spill || g_SegHeld.load() + Bytes > SegMemoryBudget())
    {
        std::string T = ScratchDir() + "/vgdelta-segs-XXXXXX";
        const int Fd = ::mkstemp(T.data());
        if (Fd >= 0)
        {
            ::unlink(T.c_str());
            bool Ok = true;
            const char *P = reinterpret_cast<const char *>(V.data());
            for (uint64_t At = 0; Ok && At < Bytes;)
            {
                const ssize_t W = ::pwrite(Fd, P + At, (size_t)std::min<uint64_t>(Bytes - At, 64u << 20), (off_t)At);
                if (W <= 0) Ok = false; else At += (uint64_t)W;
            }
            void *M = Ok ? ::mmap(nullptr, (size_t)Bytes, PROT_READ, MAP_SHARED, Fd, 0) : MAP_FAILED;
            ::close(Fd);
            if (M != MAP_FAILED)
            {
                SegKeep = std::shared_ptr<void>(M, [Bytes](void *X) { ::munmap(X, (size_t)Bytes); });
                Segs = std::span<const FlatSeg>(static_cast<const FlatSeg *>(M), V.size());
                return;                                              // (V freed: the map lives on the SSD now)
            }
        }
    }
#endif
    V.shrink_to_fit();
    OwnSegs = std::move(V);
    g_SegHeld += OwnSegs.capacity() * sizeof(FlatSeg);
    Segs = std::span<const FlatSeg>(OwnSegs.data(), OwnSegs.size());
}

namespace {
// The decompressed ADD blocks of every delta view in the process, least recently used dropped first once their bytes
// pass the budget. One budget for all views: a chain's views come and go as it is built, and a mount holds a few dozen.
// A FIFO of 64 blocks per view thrashed: reading wine's 293 MB of DLLs decompressed 5.4 GB, the same 3.7 k blocks over
// and over (each block holds bits of many files, every file bits of many blocks).
class BlockLru {
public:
    using Block = std::shared_ptr<std::vector<uint8_t>>;
    Block Get(uint64_t Owner, uint64_t Key) {
        std::lock_guard<std::mutex> G(Mu);
        const auto It = Blocks.find({ Owner, Key });
        if (It == Blocks.end()) return nullptr;
        Order.splice(Order.begin(), Order, It->second.second);
        return It->second.first;
    }
    bool Has(uint64_t Owner, uint64_t Key) {
        std::lock_guard<std::mutex> G(Mu);
        return Blocks.count({ Owner, Key }) != 0;
    }
    void Put(uint64_t Owner, uint64_t Key, const Block &B) {
        std::lock_guard<std::mutex> G(Mu);
        if (Blocks.count({ Owner, Key })) return;
        Order.push_front({ Owner, Key });
        Blocks.emplace(Order.front(), std::make_pair(B, Order.begin()));
        Bytes += B->size();
        while (Bytes > CachedBlockBudget() && Order.size() > 1) {
            const auto Last = Blocks.find(Order.back());
            Bytes -= Last->second.first->size();
            Blocks.erase(Last);
            Order.pop_back();
        }
    }
    size_t Held() {
        std::lock_guard<std::mutex> G(Mu);
        return Bytes;
    }
    void Drop(uint64_t Owner) {
        std::lock_guard<std::mutex> G(Mu);
        for (auto It = Blocks.lower_bound({ Owner, 0 }); It != Blocks.end() && It->first.first == Owner;) {
            Bytes -= It->second.first->size();
            Order.erase(It->second.second);
            It = Blocks.erase(It);
        }
    }
private:
    using Id = std::pair<uint64_t, uint64_t>;
    std::mutex Mu;
    std::list<Id> Order;                                              // most recently used first
    std::map<Id, std::pair<Block, std::list<Id>::iterator>> Blocks;   // ordered: a view's blocks are one range
    size_t Bytes = 0;
};
//Never destroyed: the views that drop their blocks into it can outlive any static (the mount's state is one, and it
//is destroyed at exit after a cache made later would be — a use after free on every unmount).
BlockLru &Blocks() { static BlockLru &L = *new BlockLru; return L; }
std::atomic<uint64_t> g_NextCacheId{ 1 };
} // namespace

size_t CachedBlockBytes() { return Blocks().Held(); }

namespace {
std::atomic<size_t> g_Budget{ 0 };
std::atomic<long long> g_Decompressions{ 0 }, g_PrefetchScans{ 0 };
std::atomic<int> g_SlowDecompressMs{ 0 };

//A 32nd of the memory this process may use (UsableMemory: the machine's, or its cgroup's), between 128 MiB and 1 GiB
//(VGFS_BLOCK_CACHE_MB overrides): a fixed 128 MiB was too small for a large game's update (its patch blocks
//decompressed again and again once they passed it) on a machine with memory to spare, and the same on a Deck and on a
//64 GB desktop; a 32nd of the machine's took 1 GiB of a storage job's 8 GB scope.
size_t DefaultBudget()
{
    if (const char *E = std::getenv("VGFS_BLOCK_CACHE_MB"); E && *E)
        if (const long long Mb = std::atoll(E); Mb > 0) return (size_t)Mb << 20;
    return (size_t)std::clamp<uint64_t>(UsableMemory() / 32, 128ull << 20, 1ull << 30);
}

//A block being decompressed: every other reader of it waits for this one, instead of decompressing it again.
struct Flight { std::mutex Mu; std::condition_variable Cv; bool Done = false; std::shared_ptr<std::vector<uint8_t>> Raw; };
std::mutex g_FlightMu;
std::map<std::pair<uint64_t, uint64_t>, std::shared_ptr<Flight>> g_Flights;
}

size_t CachedBlockBudget()
{
    if (const size_t B = g_Budget.load()) return B;
    const size_t B = DefaultBudget();
    g_Budget.store(B);
    return B;
}
size_t DefaultCachedBlockBudget() { return DefaultBudget(); }
void SetCachedBlockBudget(size_t Bytes) { g_Budget.store(Bytes); }
void ShareCachedBlockBudget(int Mounts)
{
    if (const char *E = std::getenv("VGFS_BLOCK_CACHE_MB"); E && *E) return;
    g_Budget.store(std::max<size_t>(DefaultBudget() / (size_t)std::max(1, Mounts), 64u << 20));
}
long long DebugDecompressions() { return g_Decompressions.load(); }
long long DebugPrefetchScans() { return g_PrefetchScans.load(); }
void DebugSlowDecompress(int Ms) { g_SlowDecompressMs.store(Ms); }

AddSource::AddSource() : cacheId(g_NextCacheId++) {}
AddSource::~AddSource() { Blocks().Drop(cacheId); }

std::shared_ptr<std::vector<uint8_t>> DeltaByteSource::GetAddBlock(uint32_t addSrc, const AddSource &A, uint64_t blk) {
    (void)addSrc;
    if (auto held = Blocks().Get(A.cacheId, blk)) return held;
    //One reader decompresses a block; the others reading it meanwhile (FUSE serves several reads at once, and a file's
    //neighbours share its blocks) wait for that one: each decompressed the same 256 KiB again.
    const std::pair<uint64_t, uint64_t> Key{ A.cacheId, blk };
    std::shared_ptr<Flight> F;
    bool Mine = false;
    {
        std::lock_guard<std::mutex> G(g_FlightMu);
        auto &Slot = g_Flights[Key];
        if (!Slot) { Slot = std::make_shared<Flight>(); Mine = true; }
        F = Slot;
    }
    if (!Mine)
    {
        std::unique_lock<std::mutex> L(F->Mu);
        F->Cv.wait(L, [&] { return F->Done; });
        return F->Raw;                                           // null when that read failed: this one fails too
    }
    std::shared_ptr<std::vector<uint8_t>> raw = Blocks().Get(A.cacheId, blk);   // landed between the look and the flight
    if (!raw)
    {
        const BlockRec &b = A.blocks[blk];                      // decompress outside every lock
        std::vector<uint8_t> comp(b.compLen);
        if (!b.compLen || A.file->preadAll(comp.data(), b.compLen, A.regionOff + b.compOff))
        {
            ++g_Decompressions;
            if (const int Ms = g_SlowDecompressMs.load()) std::this_thread::sleep_for(std::chrono::milliseconds(Ms));
            auto r = std::make_shared<std::vector<uint8_t>>(ZDecompress(comp.data(), b.compLen, b.uncompLen));
            if (r->size() == b.uncompLen) { Blocks().Put(A.cacheId, blk, r); raw = std::move(r); }
        }
    }
    {
        std::lock_guard<std::mutex> G(g_FlightMu);
        g_Flights.erase(Key);
    }
    {
        std::lock_guard<std::mutex> L(F->Mu);
        F->Raw = raw;
        F->Done = true;
    }
    F->Cv.notify_all();
    return raw;
}

int DeltaByteSource::readAdd(uint32_t addSrc, const AddSource &A, uint8_t *buf, size_t n, uint64_t addOff) {
    while (n > 0) {
        uint64_t b = addOff / A.blockSize;
        uint32_t intra = (uint32_t)(addOff % A.blockSize);
        if (b >= A.blocks.size()) return -EIO;
        auto raw = GetAddBlock(addSrc, A, b);
        if (!raw || intra > raw->size()) return -EIO;
        size_t avail = raw->size() - intra;
        size_t take  = n < avail ? n : avail;
        std::memcpy(buf, raw->data() + intra, take);
        buf += take; n -= take; addOff += take;
    }
    return 0;
}

void DeltaByteSource::prefetch(uint64_t off, uint64_t n) {
    if (off >= TargetSize || Segs.empty() || n == 0) return;
    const uint64_t end = n < TargetSize - off ? off + n : TargetSize;
    //Inside a range asked for a moment ago (a file prefetched whole when it was opened, then read piece by piece): asked
    //for already. Each read went over every run again, a hint to the kernel per run and a look in the cache per block.
    {
        std::lock_guard<std::mutex> G(PrefMu);
        for (const auto &[A, B] : Prefetched) if (off >= A && end <= B) return;
        Prefetched[PrefNext++ % Prefetched.size()] = { off, end };
    }
    ++g_PrefetchScans;
    //Runs that follow each other in the base are one range; an ADD block is asked for once.
    uint64_t runOff = 0, runLen = 0;
    const auto flush = [&] { if (runLen) BaseSrc->prefetch(runOff, runLen); runLen = 0; };
    uint64_t lastKey = UINT64_MAX;
    for (size_t idx = SegAt(Segs, off); idx < Segs.size() && Segs[idx].targetOff < end; ++idx) {
        const FlatSeg &s = Segs[idx];
        const uint64_t a = off > s.targetOff ? off - s.targetOff : 0;
        const uint64_t b = std::min<uint64_t>(s.len, end - s.targetOff);
        if (s.kind == KIND_COPY) {
            const uint64_t at = s.srcOff + a;
            if (runLen && runOff + runLen == at) runLen += b - a;
            else { flush(); runOff = at; runLen = b - a; }
            continue;
        }
        const AddSource &A = *AddSources[s.addSrc];
        for (uint64_t blk = (s.srcOff + a) / A.blockSize; blk <= (s.srcOff + b - 1) / A.blockSize && blk < A.blocks.size(); ++blk) {
            const uint64_t key = ((uint64_t)s.addSrc << 40) ^ blk;
            if (key == lastKey) continue;
            lastKey = key;
            if (Blocks().Has(A.cacheId, blk)) continue;
            A.file->prefetch(A.regionOff + A.blocks[blk].compOff, A.blocks[blk].compLen);
        }
    }
    flush();
}

bool DeltaByteSource::describe(uint64_t off, uint64_t len, std::string &Out) const {
    if (off > TargetSize || len > TargetSize - off) return false;
    if (len == 0) return true;
    const uint64_t end = off + len;
    for (size_t idx = SegAt(Segs, off); idx < Segs.size() && Segs[idx].targetOff < end; ++idx) {
        const FlatSeg &s = Segs[idx];
        const uint64_t a = off > s.targetOff ? off - s.targetOff : 0;
        const uint64_t b = std::min<uint64_t>(s.len, end - s.targetOff);
        if (s.kind == KIND_COPY) { if (!BaseSrc || !BaseSrc->describe(s.srcOff + a, b - a, Out)) return false; continue; }
        if (s.addSrc >= AddSources.size() || !AddSources[s.addSrc] || !AddSources[s.addSrc]->file) return false;
        const AddSource &A = *AddSources[s.addSrc];
        Out += "A{";
        if (!A.file->describe(0, A.file->size(), Out)) return false;
        Out += "}" + std::to_string(s.srcOff + a) + "+" + std::to_string(b - a) + ";";
    }
    return true;
}

ssize_t DeltaByteSource::pread(void *buf, size_t n, uint64_t off) {
    if (off >= TargetSize || Segs.empty()) return 0;
    size_t want = n < (size_t)(TargetSize - off) ? n : (size_t)(TargetSize - off);
    size_t idx = SegAt(Segs, off);
    //A read across runs from all over the base: every one of them asked for first, then read.
    if (idx + 1 < Segs.size() && Segs[idx + 1].targetOff < off + want) prefetch(off, want);

    uint8_t *out = (uint8_t *)buf;
    size_t done = 0;
    uint64_t pos = off;
    while (done < want && idx < Segs.size()) {
        const FlatSeg &s = Segs[idx];
        uint64_t segEnd = s.targetOff + s.len;
        if (pos < s.targetOff || pos >= segEnd) return -EIO;      // gap/ordering guard
        uint64_t reqEnd = off + want;
        size_t chunk = (size_t)((segEnd < reqEnd ? segEnd : reqEnd) - pos);

        if (s.kind == KIND_COPY) {
            uint64_t bsrc = s.srcOff + (pos - s.targetOff);
            size_t got = 0;
            while (got < chunk) {
                ssize_t r = BaseSrc->pread(out + done + got, chunk - got, bsrc + got);
                if (r < 0) return r;
                if (r == 0) return -EIO;
                got += (size_t)r;
            }
        } else {
            uint64_t asrc = s.srcOff + (pos - s.targetOff);
            if (int e = readAdd(s.addSrc, *AddSources[s.addSrc], out + done, chunk, asrc)) return e;
        }
        done += chunk; pos += chunk; ++idx;
    }
    return (ssize_t)done;
}

// =================================================================================================
// GenerateDelta — rolling-hash + greedy-extend matcher
// =================================================================================================

static constexpr uint32_t ANCHOR = kWindow;    // min match seed; runs >= ~2*ANCHOR are reliably found. 256 (not 1024)
                                           // so the matcher recovers the sub-KB scattered COPYs that per-version
                                           // reobfuscation churn produces — the dominant delta-size lever (~27%).
static constexpr uint64_t RK_R    = 131;

static uint64_t PowR(uint64_t exp) { uint64_t r = 1, b = RK_R; while (exp) { if (exp & 1) r *= b; b *= b; exp >>= 1; } return r; }
static uint64_t HashWin(const uint8_t *p) { uint64_t h = 0; for (uint32_t i = 0; i < ANCHOR; ++i) h = h * RK_R + p[i]; return h; }

// The base index: one entry per ANCHOR-aligned window, the first offset winning per hash — open addressing at ~2/3
// load, 8 bytes a slot: the hash's high half as a check, and the window's number + 1 (0 = empty). An unordered_map
// node per window was ~40 bytes plus its bucket: a 57 GB base's 222 M windows took ~9 GB and OOM-killed the desktop
// on a big jump; this is ~2.7 GB. A check collision drops a window from the index (a match not found: a bigger
// delta, never a wrong one — every candidate is byte-compared before it is used).
// The base as the matcher reads it: one or more mapped files, back to back (a delta over several sources), NEVER joined
// in memory (a whole-build delta over 6 GB of bases used to copy them all into one buffer first).
struct BaseParts {
    std::vector<const uint8_t *> p; std::vector<uint64_t> start, len; uint64_t total = 0;
    void add(const uint8_t *P, uint64_t N) { p.push_back(P); start.push_back(total); len.push_back(N); total += N; }
    size_t partOf(uint64_t o) const { return (size_t)(std::upper_bound(start.begin(), start.end(), o) - start.begin()) - 1; }
    // a pointer to n bytes at o when they lie in one part, else nullptr
    const uint8_t *span(uint64_t o, uint64_t n) const { const size_t k = partOf(o); return o - start[k] + n <= len[k] ? p[k] + (o - start[k]) : nullptr; }
    void copy(uint64_t o, uint8_t *out, uint64_t n) const {
        for (size_t k = partOf(o); n; ++k) { const uint64_t a = o - start[k], m = std::min(n, len[k] - a); memcpy(out, p[k] + a, m); out += m; o += m; n -= m; }
    }
    // how many bytes from o match t forward (at most max)
    size_t fwd(uint64_t o, const uint8_t *t, size_t max) const {
        size_t n = 0;
        for (size_t k = partOf(o); n < max && k < p.size(); ++k) {
            const uint64_t a = o + n - start[k]; const uint8_t *b = p[k] + a; const size_t lim = (size_t)std::min<uint64_t>(max - n, len[k] - a);
            size_t i = 0; while (i < lim && b[i] == t[n + i]) ++i;
            n += i; if (i < lim) break;
        }
        return n;
    }
    // how many bytes before o match the bytes before t (at most max)
    size_t back(uint64_t o, const uint8_t *t, size_t max) const {
        size_t n = 0;
        while (n < max && o > n) {
            const size_t k = partOf(o - n - 1); const uint64_t a = o - n - start[k];   // bytes of part k before o - n
            const size_t lim = (size_t)std::min<uint64_t>(max - n, a);
            size_t i = 0; while (i < lim && p[k][a - 1 - i] == t[-(ptrdiff_t)(n + i) - 1]) ++i;
            n += i; if (i < lim) break;
        }
        return n;
    }
    uint64_t fnv() const { uint64_t h = 1469598103934665603ULL; for (size_t k = 0; k < p.size(); ++k) for (uint64_t i = 0; i < len[k]; ++i) { h ^= p[k][i]; h *= 1099511628211ULL; } return h; }
};

class BaseIndex {
public:
    bool Build(const BaseParts &B, unsigned threads = 0) {
        const uint64_t len = B.total;
        const uint64_t n = len >= ANCHOR ? (uint64_t)(len - ANCHOR) / ANCHOR + 1 : 0;
        if (n >= UINT32_MAX) return false;                      // > 1 TiB of base: windows no longer fit 32 bits
        Cap = std::max<uint64_t>(16, n + n / 2);
        Slots.assign(Cap, 0);
        // Every window hashed on every core (reading the base is the cost: the whole of it, once), then put in the
        // table in window order by one thread, so the first offset still wins per hash whatever the thread count.
        std::vector<uint64_t> H(n);
        const unsigned T = (unsigned)std::max<uint64_t>(1, std::min<uint64_t>({ (uint64_t)(threads ? threads : vgthreads::Limit()), n / 4096 + 1, 64 }));
        auto Work = [&](unsigned k) {
            uint8_t tmp[ANCHOR];
            size_t at = 0;                                             // (the part the last window began in: a base of a million parts is not searched a window at a time)
            for (uint64_t w = n * k / T, e = n * (k + 1) / T; w < e; ++w) {
                const uint64_t o = w * ANCHOR;
                if (o - B.start[at] >= B.len[at]) { if (at + 1 < B.p.size() && o - B.start[at + 1] < B.len[at + 1]) ++at; else at = B.partOf(o); }
                const uint8_t *s = o - B.start[at] + ANCHOR <= B.len[at] ? B.p[at] + (o - B.start[at]) : nullptr;
                if (!s) { B.copy(o, tmp, ANCHOR); s = tmp; }           // a window across two parts
                H[w] = HashWin(s);
            }
        };
        {
            std::vector<std::thread> Pool;
            for (unsigned k = 1; k < T; ++k) Pool.emplace_back(Work, k);
            Work(0);
            for (std::thread &t : Pool) t.join();
        }
        for (uint64_t w = 0; w < n; ++w) Insert(H[w], (uint32_t)w);
        return true;
    }
    // The base offset of the first window hashing to h, or -1. A candidate: the caller compares the bytes.
    int64_t Find(uint64_t h) const {
        if (!Cap) return -1;
        const uint32_t Check = (uint32_t)(h >> 32);
        for (uint64_t i = Home(h);; i = i + 1 == Cap ? 0 : i + 1) {
            const uint64_t S = Slots[i];
            if (!S) return -1;
            if ((uint32_t)(S >> 32) == Check) return (int64_t)((S & 0xffffffffu) - 1) * ANCHOR;
        }
    }
private:
    uint64_t Home(uint64_t h) const {
        h ^= h >> 33; h *= 0xff51afd7ed558ccdULL; h ^= h >> 33;  // spread the rolling hash over the table
        return (uint64_t)(((unsigned __int128)h * Cap) >> 64);
    }
    void Insert(uint64_t h, uint32_t w) {
        const uint32_t Check = (uint32_t)(h >> 32);
        for (uint64_t i = Home(h);; i = i + 1 == Cap ? 0 : i + 1) {
            uint64_t &S = Slots[i];
            if (!S) { S = ((uint64_t)Check << 32) | ((uint64_t)w + 1); return; }
            if ((uint32_t)(S >> 32) == Check) return;           // first wins
        }
    }
    std::vector<uint64_t> Slots;
    uint64_t Cap = 0;
};

// One scratch file, removed on every exit path.
struct Scratch {
    std::filesystem::path path;
    ~Scratch() { std::error_code e; if (!path.empty()) std::filesystem::remove(path, e); }
};

// Copies `n` bytes of the file at `from` onto `out`, a buffer at a time.
static bool Append(SpillFile &out, const std::filesystem::path &from, uint64_t n) {
    std::ifstream in(from, std::ios::binary);
    if (!in) return false;
    std::vector<char> buf(size_t(4) << 20);
    while (n) {
        const size_t k = (size_t)std::min<uint64_t>(n, buf.size());
        in.read(buf.data(), (std::streamsize)k);
        if ((size_t)in.gcount() != k || !out.Write(buf.data(), k)) return false;
        n -= k;
    }
    return true;
}

// Compresses the file at `from` (`n` bytes) into `to` as ONE zstd frame (the reader decompresses a table in one
// call), streaming: a block of input and its output resident at a time. Returns the compressed size, or -1.
static int64_t CompressFile(const std::filesystem::path &from, uint64_t n, const std::filesystem::path &to, int level) {
    std::unique_ptr<ZSTD_CCtx, size_t (*)(ZSTD_CCtx *)> c(ZSTD_createCCtx(), ZSTD_freeCCtx);
    if (!c || ZSTD_isError(ZSTD_CCtx_setParameter(c.get(), ZSTD_c_compressionLevel, level))
           || ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(c.get(), n))) return -1;
    std::ifstream in(from, std::ios::binary);
    SpillFile out;
    if (!in || !out.Open(to)) return -1;
    std::vector<char> ib(ZSTD_CStreamInSize()), ob(ZSTD_CStreamOutSize());
    uint64_t left = n;
    for (;;) {
        const size_t k = (size_t)std::min<uint64_t>(left, ib.size());
        in.read(ib.data(), (std::streamsize)k);
        if ((size_t)in.gcount() != k) return -1;
        left -= k;
        const ZSTD_EndDirective mode = left ? ZSTD_e_continue : ZSTD_e_end;
        ZSTD_inBuffer I{ ib.data(), k, 0 };
        for (bool more = true; more;) {
            ZSTD_outBuffer O{ ob.data(), ob.size(), 0 };
            const size_t r = ZSTD_compressStream2(c.get(), &O, &I, mode);
            if (ZSTD_isError(r) || !out.Write(ob.data(), O.pos)) return -1;
            more = mode == ZSTD_e_end ? r != 0 : I.pos < I.size;
        }
        if (!left) break;
    }
    const uint64_t size = out.Size();
    return out.Close() ? (int64_t)size : -1;
}

std::atomic<uint64_t> &IndexMax() { static std::atomic<uint64_t> V{ 1ull << 28 }; return V; }

// The index MatchSegments reads: one entry per window of ANCHOR bytes, the windows of each stretch counted from that
// stretch's own start (so a stretch's windows are its own whatever lies before it: their hashes can be kept with its
// bytes and given back, `Span::h`, and a base whose stretches all come with theirs is never read to be indexed). The
// first window wins per hash, in the order of the stretches; a stretch shorter than a window has none.
class PartIndex {
public:
    // hs[k]: the hashes of stretch k's windows, or null: worked out here (into fill[k] when given, else a buffer of
    // this index's own).
    bool Build(const BaseParts &B, const std::vector<const uint64_t *> &hs, const std::vector<uint64_t *> &fill, unsigned threads) {
        const size_t K = B.p.size();
        first.assign(K + 1, 0);
        for (size_t k = 0; k < K; ++k) first[k + 1] = first[k] + B.len[k] / ANCHOR;
        const uint64_t n = first[K];
        // (a base of any size: past IndexMax windows, every second window is indexed, then every fourth, and so on, so
        // the table stays within a few GiB of memory whatever is matched. A copy at least Step windows and one long
        // is still always found; what is found depends on the bytes and how many there are, never on the machine.
        // There was a bound instead, 48 GiB of anchor, past which a version's children were not matched at all.)
        Step = 1;
        while (n / Step > IndexMax().load()) Step *= 2;
        start = &B.start;
        std::vector<const uint64_t *> src(hs);
        src.resize(K, nullptr);
        // the stretches without hashes. One with a place to keep them (fill): worked out on every core now, into it.
        // One with none: hashed as it is indexed, a million windows at a time, only the windows that are indexed, and
        // nothing of it kept (every window's hash of every such stretch was held until the index was built: 8 bytes
        // a window, 3% of a base that came without hashes, whatever the Step. Review of 27 December)
        std::vector<size_t> todo;
        std::vector<char> lazy(K, 0);
        for (size_t k = 0; k < K; ++k)
            if (!src[k] && B.len[k] >= ANCHOR) { if (k < fill.size() && fill[k]) todo.push_back(k); else lazy[k] = 1; }
        const unsigned TN = (unsigned)std::max<size_t>(1, std::min<size_t>((size_t)(threads ? threads : vgthreads::Limit()), (size_t)64));
        // (N things on up to TN threads, cut by number)
        auto Par = [&](uint64_t N, uint64_t grain, const std::function<void(uint64_t, uint64_t)> &fn) {
            std::atomic<uint64_t> next{ 0 };
            auto Work = [&] { for (uint64_t a; (a = next.fetch_add(grain)) < N;) fn(a, std::min<uint64_t>(N, a + grain)); };
            const unsigned T = (unsigned)std::max<uint64_t>(1, std::min<uint64_t>(TN, (N + grain - 1) / grain));
            std::vector<std::thread> Pool;
            for (unsigned t = 1; t < T; ++t) Pool.emplace_back(Work);
            Work();
            for (std::thread &t : Pool) t.join();
        };
        {
            // (cut by bytes, not by stretches: one stretch may be most of the base)
            std::vector<std::pair<size_t, uint64_t>> jobs;               // (a stretch of todo, the first of 4096 windows of it)
            for (size_t j = 0; j < todo.size(); ++j) for (uint64_t w = 0, N = B.len[todo[j]] / ANCHOR; w < N; w += 4096) jobs.emplace_back(j, w);
            Par(jobs.size(), 1, [&](uint64_t a, uint64_t z) {
                for (uint64_t i = a; i < z; ++i) {
                    const size_t k = todo[jobs[i].first];
                    const uint64_t N = B.len[k] / ANCHOR, e = std::min<uint64_t>(N, jobs[i].second + 4096);
                    for (uint64_t w = jobs[i].second; w < e; ++w) fill[k][w] = HashWin(B.p[k] + w * ANCHOR);
                }
            });
            for (size_t k : todo) src[k] = fill[k];
        }
        const uint64_t m = (n + Step - 1) / Step;                        // the windows indexed: those whose number is a multiple of Step
        Cap = std::max<uint64_t>(16, m + m / 2);
        Slots.assign(Cap, 0);
        std::vector<uint64_t> batch;
        for (size_t k = 0; k < K; ++k) {
            const uint64_t N = B.len[k] / ANCHOR;
            const uint64_t w0 = (Step - first[k] % Step) % Step;
            // (the slot of the window sixteen on is asked of memory now: a table of gigabytes answers each first touch
            // from RAM, not from the cache, and sixteen such waits overlap where one after another they add up)
            if (!lazy[k]) {
                for (uint64_t w = w0; w < N; w += Step) {
                    if (w + 16 * Step < N) Prefetch(src[k][w + 16 * Step]);
                    Insert(src[k][w], (uint32_t)((first[k] + w) / Step));
                }
                continue;
            }
            for (uint64_t w = w0; w < N;) {
                const uint64_t cnt = std::min<uint64_t>(1u << 20, (N - w + Step - 1) / Step);
                batch.resize((size_t)cnt);
                Par(cnt, 4096, [&](uint64_t a, uint64_t z) { for (uint64_t i = a; i < z; ++i) batch[(size_t)i] = HashWin(B.p[k] + (w + i * Step) * ANCHOR); });
                for (uint64_t i = 0; i < cnt; ++i) {
                    if (i + 16 < cnt) Prefetch(batch[(size_t)(i + 16)]);
                    Insert(batch[(size_t)i], (uint32_t)((first[k] + w + i * Step) / Step));
                }
                w += cnt * Step;
            }
        }
        return true;
    }
    // (the slot a hash will be looked for in, asked of memory ahead of the look)
    void Prefetch(uint64_t h) const { if (Cap) __builtin_prefetch(&Slots[Home(h)]); }
    // Where the first window hashing to h lies in the base, or -1. A candidate: the caller compares the bytes.
    int64_t Find(uint64_t h) const {
        if (!Cap) return -1;
        const uint32_t Check = (uint32_t)(h >> 32);
        for (uint64_t i = Home(h);; i = i + 1 == Cap ? 0 : i + 1) {
            const uint64_t S = Slots[i];
            if (!S) return -1;
            if ((uint32_t)(S >> 32) != Check) continue;
            const uint64_t w = ((S & 0xffffffffu) - 1) * Step;
            const size_t k = (size_t)(std::upper_bound(first.begin(), first.end(), w) - first.begin()) - 1;
            return (int64_t)((*start)[k] + (w - first[k]) * ANCHOR);
        }
    }
private:
    uint64_t Home(uint64_t h) const {
        h ^= h >> 33; h *= 0xff51afd7ed558ccdULL; h ^= h >> 33;
        return (uint64_t)(((unsigned __int128)h * Cap) >> 64);
    }
    void Insert(uint64_t h, uint32_t w) {
        const uint32_t Check = (uint32_t)(h >> 32);
        for (uint64_t i = Home(h);; i = i + 1 == Cap ? 0 : i + 1) {
            uint64_t &S = Slots[i];
            if (!S) { S = ((uint64_t)Check << 32) | ((uint64_t)w + 1); return; }
            if ((uint32_t)(S >> 32) == Check) return;           // first wins
        }
    }
    std::vector<uint64_t> Slots, first;
    const std::vector<uint64_t> *start = nullptr;
    uint64_t Cap = 0, Step = 1;
};

// How many bytes of A from a on are the bytes of T from t on (at most max): both read where they lie, stretch by stretch.
static size_t Fwd2(const BaseParts &A, uint64_t a, const BaseParts &T, uint64_t t, size_t max) {
    if (!max || a >= A.total || t >= T.total) return 0;
    size_t n = 0, ka = A.partOf(a), kt = T.partOf(t);
    while (n < max) {
        while (ka < A.p.size() && a + n - A.start[ka] >= A.len[ka]) ++ka;
        while (kt < T.p.size() && t + n - T.start[kt] >= T.len[kt]) ++kt;
        if (ka == A.p.size() || kt == T.p.size()) break;
        const uint64_t oa = a + n - A.start[ka], ot = t + n - T.start[kt];
        const size_t lim = (size_t)std::min<uint64_t>({ (uint64_t)(max - n), A.len[ka] - oa, T.len[kt] - ot });
        const uint8_t *x = A.p[ka] + oa, *y = T.p[kt] + ot;
        size_t i = 0; while (i < lim && x[i] == y[i]) ++i;
        n += i; if (i < lim) break;
    }
    return n;
}
// How many bytes of A before a are the bytes of T before t (at most max).
static size_t Back2(const BaseParts &A, uint64_t a, const BaseParts &T, uint64_t t, size_t max) {
    size_t n = 0;
    if (!max || !a || !t) return 0;
    size_t ka = A.partOf(a - 1), kt = T.partOf(t - 1);
    while (n < max && a > n && t > n) {
        while (A.start[ka] > a - n - 1) --ka;                 // (the stretch holding the byte before a - n)
        while (T.start[kt] > t - n - 1) --kt;
        const uint64_t ea = a - n - A.start[ka], et = t - n - T.start[kt];   // bytes of each stretch before the place
        const size_t lim = (size_t)std::min<uint64_t>({ (uint64_t)(max - n), ea, et });
        const uint8_t *x = A.p[ka] + ea, *y = T.p[kt] + et;
        size_t i = 0; while (i < lim && x[-(ptrdiff_t)i - 1] == y[-(ptrdiff_t)i - 1]) ++i;
        n += i; if (i < lim) break;
    }
    return n;
}
// A place in a sequence of stretches, read a byte at a time mostly in order: the stretch it was last in is tried first.
struct SeqAt {
    const BaseParts &S; size_t k = 0;
    explicit SeqAt(const BaseParts &s) : S(s) {}
    uint8_t operator()(uint64_t o) {
        if (o - S.start[k] >= S.len[k]) { if (k + 1 < S.p.size() && o - S.start[k + 1] < S.len[k + 1]) ++k; else k = S.partOf(o); }
        return S.p[k][o - S.start[k]];
    }
};
static uint64_t HashAt(const BaseParts &S, uint64_t o) {
    if (const uint8_t *s = S.span(o, ANCHOR)) return HashWin(s);
    uint8_t tmp[ANCHOR]; S.copy(o, tmp, ANCHOR); return HashWin(tmp);
}

// The matcher alone: the copies and new runs that make the target's bytes [from, to) from the base, in order. A copy
// never reaches outside [from, to): spans of a target are matched apart, each as if it were the whole.
// With `self` (the offsets where the target's files begin, in order, the first 0), the target itself lies after the
// base (B's last stretches, from selfBase on) and a file may copy from the target's files BEFORE it: a source never
// reaches the file being made (so no file is made of itself, and what is found depends on the bytes alone: the index
// is whole before any span is matched, and the first place of a window wins).
// The target is read where it lies (Tg: stretches back to back, never joined): what is found is what it would be were
// it one buffer.
static void ScanSpan(const PartIndex &index, const BaseParts &B, const BaseParts &Tg, size_t from, size_t to, std::vector<Match> &out,
                     const std::vector<uint64_t> *self = nullptr, uint64_t selfBase = 0) {
    const uint64_t Rhi = PowR(ANCHOR - 1);
    size_t p = from, litStart = from;
    size_t fileK = 0;                                                    // the file p is in (self only)
    auto fileStart = [&](size_t at) -> uint64_t {
        if (fileK >= self->size() || (*self)[fileK] > at) fileK = (size_t)(std::upper_bound(self->begin(), self->end(), (uint64_t)at) - self->begin()) - 1;
        while (fileK + 1 < self->size() && (*self)[fileK + 1] <= at) ++fileK;
        return (*self)[fileK];
    };
    auto add = [&](size_t a, size_t b) { if (b > a) out.push_back({ false, (uint64_t)(b - a), 0 }); };
    if (to - from >= ANCHOR) {
        // The hash of the window at every place is looked up in the index: one look per byte of the target, into a
        // table as large as the base (gigabytes), so nearly every look waits for RAM. The hashes are therefore
        // worked out AHEAD of the place being looked at (they roll from one place to the next whatever is found), and
        // the slot each will be looked for in is asked of memory then: by the time the place is reached, it is there.
        // What is found is the same: the same hash at the same place. (Bloodborne's first version, 55 GB matched
        // against itself: half an hour of waiting for memory, 26 December.)
        constexpr size_t AHEAD = 32;                                     // (a power of two)
        uint64_t ring[AHEAD];
        SeqAt lo(Tg), hi(Tg);
        size_t fq = p;                                                   // the hashes of [p, fq) are in the ring
        uint64_t hlast = 0;                                              // the hash at fq - 1
        auto start = [&](size_t at) { hlast = HashAt(Tg, at); ring[at & (AHEAD - 1)] = hlast; index.Prefetch(hlast); fq = at + 1; };
        start(p);
        while (p + ANCHOR <= to) {
            while (fq < p + AHEAD && fq + ANCHOR <= to) {
                hlast = (hlast - (uint64_t)lo(fq - 1) * Rhi) * RK_R + hi(fq - 1 + ANCHOR);
                ring[fq & (AHEAD - 1)] = hlast;
                index.Prefetch(hlast);
                ++fq;
            }
            const uint64_t h = ring[p & (AHEAD - 1)];
            bool matched = false;
            if (const int64_t at = index.Find(h); at >= 0) {
                const uint64_t o = (uint64_t)at;
                const uint64_t fs0 = self ? fileStart(p) : 0;
                const uint64_t baseLen = self ? selfBase + fs0 : B.total;                    // what a source may reach
                if (o + ANCHOR <= baseLen && Fwd2(B, o, Tg, p, ANCHOR) == ANCHOR) {
                    const size_t len = ANCHOR + Fwd2(B, o + ANCHOR, Tg, p + ANCHOR, (size_t)std::min<uint64_t>(baseLen - o - ANCHOR, to - p - ANCHOR));
                    // (backwards, a copy stays inside the file p is in: the file before it has its own, earlier limit)
                    const size_t back = Back2(B, o, Tg, p, p - (self ? (size_t)std::max<uint64_t>(litStart, fs0) : litStart));
                    add(litStart, p - back);
                    out.push_back({ true, (uint64_t)(len + back), (uint64_t)(o - back) });
                    p += len; litStart = p;
                    matched = true;
                    if (p + ANCHOR <= to) start(p);
                }
            }
            if (!matched) ++p;
        }
    }
    add(litStart, to);
}

bool MatchSegments(const std::vector<Span> &base, const std::vector<Span> &target,
                   const std::vector<uint64_t> &cuts, unsigned threads, std::vector<Match> &out, std::string &Err,
                   const std::vector<uint64_t> *self, const std::vector<uint64_t *> *keep) {
    if (self && (self->empty() || self->front() != 0 || !std::is_sorted(self->begin(), self->end()))) { Err = "the target's files do not begin at 0, in order"; return false; }
    if (keep && keep->size() != target.size()) { Err = "a place for each stretch's hashes, or for none"; return false; }
    BaseParts B, Tg;
    std::vector<const uint64_t *> hs;
    std::vector<uint64_t *> fill;
    for (const Span &X : base) if (X.n) { B.add(X.p, X.n); hs.push_back(X.h); fill.push_back(nullptr); }
    const uint64_t baseLen = B.total;
    for (size_t k = 0; k < target.size(); ++k) {
        const Span &X = target[k];
        if (!X.n) continue;
        Tg.add(X.p, X.n);
        if (self) { B.add(X.p, X.n); hs.push_back(X.h); fill.push_back(keep ? (*keep)[k] : nullptr); }
    }
    const size_t targetLen = (size_t)Tg.total;
    PartIndex index;
    if (!index.Build(B, hs, fill, threads)) { Err = "the base is over 1 TiB"; return false; }
    if (keep && !self)                                                   // (hashes wanted of a target that is no base of its own: worked out all the same)
        for (size_t k = 0; k < target.size(); ++k)
            if ((*keep)[k]) for (uint64_t w = 0, N = target[k].n / ANCHOR; w < N; ++w) (*keep)[k][w] = HashWin(target[k].p + w * ANCHOR);
    std::vector<std::pair<size_t, size_t>> spans;
    size_t at = 0;
    for (const uint64_t c : cuts) if (c > at && c < targetLen) { spans.emplace_back(at, (size_t)c); at = (size_t)c; }
    if (targetLen > at) spans.emplace_back(at, targetLen);
    std::vector<std::vector<Match>> found(spans.size());
    const unsigned T = (unsigned)std::max<size_t>(1, std::min<size_t>(threads ? threads : vgthreads::Limit(), spans.size()));
    std::atomic<size_t> next{ 0 };
    auto Work = [&] { for (size_t k; (k = next.fetch_add(1)) < spans.size();) ScanSpan(index, B, Tg, spans[k].first, spans[k].second, found[k], self, baseLen); };
    {
        std::vector<std::thread> Pool;
        for (unsigned k = 1; k < T; ++k) Pool.emplace_back(Work);
        Work();
        for (std::thread &t : Pool) t.join();
    }
    out.clear();
    for (const auto &f : found) out.insert(out.end(), f.begin(), f.end());
    return true;
}

bool MatchSegments(const uint8_t *base, size_t baseLen, const uint8_t *target, size_t targetLen,
                   const std::vector<uint64_t> &cuts, unsigned threads, std::vector<Match> &out, std::string &Err,
                   const std::vector<uint64_t> *self) {
    return MatchSegments(std::vector<Span>{ { base, baseLen } }, std::vector<Span>{ { target, targetLen } }, cuts, threads, out, Err, self);
}

bool GenerateDeltaToFile(const uint8_t *base, size_t baseLen, const uint8_t *target, size_t targetLen,
                         const std::string &outPath, std::string &Err, uint32_t blockSize,
                         const std::string &scratchDir, const ProgressFn &progress) {
    return GenerateDeltaToFile(std::vector<std::pair<const uint8_t *, size_t>>{ { base, baseLen } }, target, targetLen, outPath, Err, blockSize, scratchDir, progress);
}

bool GenerateDeltaToFile(const std::vector<std::pair<const uint8_t *, size_t>> &bases, const uint8_t *target, size_t targetLen,
                         const std::string &outPath, std::string &Err, uint32_t blockSize,
                         const std::string &scratchDir, const ProgressFn &progress) {
    BaseParts B; for (const auto &[P, N] : bases) if (N) B.add(P, N);
    const uint64_t baseLen = B.total;
    if (blockSize == 0) blockSize = DEFAULT_BLOCK;
    //What the reader refuses is not made: a delta that would not mount is no delta.
    if (blockSize > (64u << 20)) { Err = "vgdelta: block size past 64 MiB (" + std::to_string(blockSize) + ")"; return false; }
    //outPath is removed on a failure only once this call opened it: a file already there (the delta it would replace,
    //or a base or target named by mistake) is never taken by a generation that failed before writing.
    bool Opened = false;
    const auto Fail = [&](const std::string &why) { Err = why; std::error_code e; if (Opened) std::filesystem::remove(outPath, e); return false; };

    // Scratch files (see the header): the literal stream, the segment records, then their compressed forms — each
    // written as it is produced, so none is ever resident.
    std::error_code sec;
    const std::filesystem::path scratch =
        scratchDir.empty() ? std::filesystem::temp_directory_path(sec) : std::filesystem::path(scratchDir);
    // Clock alone is not unique: two concurrent generations landing in the same tick shared these files and
    // corrupted each other, and whichever finished first deleted the other's scratch. Mix in the pid and a
    // process-wide counter so concurrent callers cannot collide.
    static std::atomic<uint64_t> ScratchSeq{0};
#ifdef _WIN32
    const uint64_t pid = (uint64_t)::_getpid();
#else
    const uint64_t pid = (uint64_t)::getpid();
#endif
    const auto uniq = std::to_string((uint64_t)std::chrono::steady_clock::now().time_since_epoch().count())
                    + "_" + std::to_string(pid)
                    + "_" + std::to_string(ScratchSeq.fetch_add(1));
    Scratch litPath{ scratch / ("vgdelta_lit_" + uniq + ".tmp") }, cmpPath{ scratch / ("vgdelta_cmp_" + uniq + ".tmp") },
            segPath{ scratch / ("vgdelta_seg_" + uniq + ".tmp") }, segcPath{ scratch / ("vgdelta_segc_" + uniq + ".tmp") };

    SpillFile lit, seg;
    if (!lit.Open(litPath.path) || !seg.Open(segPath.path)) return Fail("cannot write scratch files in " + scratch.string());
    bool spillOk = true;
    uint64_t numSegs = 0;
    // Segment records: kind(1) len(8) srcOff(8) = 17 bytes each.
    auto emitSeg = [&](uint8_t kind, uint64_t len, uint64_t srcOff) {
        uint8_t r[17] = { kind };
        for (int i = 0; i < 8; ++i) { r[1 + i] = (uint8_t)(len >> (8 * i)); r[9 + i] = (uint8_t)(srcOff >> (8 * i)); }
        spillOk = seg.Write(r, sizeof r) && spillOk;
        ++numSegs;
    };
    auto emitAdd = [&](size_t from, size_t to) {
        if (to <= from) return;
        emitSeg(KIND_ADD, (uint64_t)(to - from), lit.Size());
        spillOk = lit.Write(target + from, to - from) && spillOk;
    };

    BaseIndex index;
    if (!index.Build(B)) return Fail("the base is over 1 TiB");

    const uint64_t Rhi = PowR(ANCHOR - 1);
    size_t p = 0, litStart = 0;
    // Poll sparsely: `p` advances one byte per miss, so a callback per iteration would cost more than the
    // matching itself. Track the NEXT threshold rather than testing p's alignment — on a near-identical
    // archive p leaps over whole boundaries on every COPY, so an alignment test fires once and never again,
    // freezing the bar and making Cancel unreachable for the entire scan.
    constexpr size_t kPollEvery = 4u << 20;
    size_t nextPoll = 0;
    if (targetLen >= ANCHOR) {
        uint64_t h = HashWin(target);
        while (p + ANCHOR <= targetLen) {
            if (progress && p >= nextPoll) {
                if (!progress(0, (uint64_t)p, (uint64_t)targetLen)) return Fail("cancelled");
                nextPoll = p + kPollEvery;
            }
            bool matched = false;
            if (const int64_t at = index.Find(h); at >= 0) {
                const uint64_t o = (uint64_t)at;
                if (o + ANCHOR <= baseLen && B.fwd(o, target + p, ANCHOR) == ANCHOR) {
                    const size_t len = ANCHOR + B.fwd(o + ANCHOR, target + p + ANCHOR, (size_t)std::min<uint64_t>(baseLen - o - ANCHOR, targetLen - p - ANCHOR));
                    const size_t back = B.back(o, target + p, p - litStart);
                    emitAdd(litStart, p - back);
                    emitSeg(KIND_COPY, (uint64_t)(len + back), (uint64_t)(o - back));
                    p += len; litStart = p;
                    matched = true;
                    if (p + ANCHOR <= targetLen) h = HashWin(target + p);
                }
            }
            if (!matched) {
                if (p + ANCHOR < targetLen) h = (h - (uint64_t)target[p] * Rhi) * RK_R + target[p + ANCHOR];
                ++p;
            }
        }
    }
    emitAdd(litStart, targetLen);   // tail literals
    { BaseIndex done; std::swap(index, done); }   // the index is the encoder's one big allocation: free it now

    // ---- serialize ----
    // ADD region: stream the literal file back in blockSize chunks, zstd each, and write the compressed bytes
    // straight to the second scratch file. Only ONE uncompressed block (blockSize) and its compressed form are
    // resident at a time, so this scales to any archive size.
    const uint64_t addTotal = lit.Size(), segBytes = seg.Size();
    if (!lit.Close() || !seg.Close() || !spillOk) return Fail("writing the scratch files failed (disk full?)");
    if (numSegs > UINT32_MAX) return Fail("too many segments");
    std::vector<BlockRec> blocks;
    uint64_t addRegionSize = 0;
    {
        std::ifstream in(litPath.path, std::ios::binary);
        SpillFile out;
        if (!in || !out.Open(cmpPath.path)) return Fail("cannot write scratch files in " + scratch.string());
        std::vector<uint8_t> buf(blockSize);
        for (uint64_t o = 0; o < addTotal; o += blockSize) {
            if (progress && !progress(1, o, addTotal)) return Fail("cancelled");
            const uint32_t ul = (uint32_t)std::min<uint64_t>(blockSize, addTotal - o);
            in.read(reinterpret_cast<char *>(buf.data()), (std::streamsize)ul);
            if ((uint64_t)in.gcount() != ul) return Fail("reading the literals back failed");
            std::vector<uint8_t> c = ZCompress(buf.data(), ul, 19);   // ADD blocks + tables both at 19 (decode
                                                                     // cost is level-independent, so max the ratio)
            if (c.empty()) return Fail("zstd failed");
            blocks.push_back({ addRegionSize, (uint32_t)c.size(), ul });
            if (!out.Write(c.data(), c.size())) return Fail("writing the scratch files failed (disk full?)");
            addRegionSize += c.size();
        }
        if (!out.Close()) return Fail("writing the scratch files failed (disk full?)");
    }
    std::filesystem::remove(litPath.path, sec);   // literals no longer needed — free the space before the output

    const int64_t segComp = CompressFile(segPath.path, segBytes, segcPath.path, 19);
    if (segComp < 0) return Fail("compressing the segment table failed");
    std::filesystem::remove(segPath.path, sec);

    // Block records: compOff(8) compLen(4) uncompLen(4) = 16 bytes each — 16 bytes per 256K of new content.
    std::vector<uint8_t> blkRaw;
    blkRaw.reserve(blocks.size() * 16);
    for (const BlockRec &b : blocks) { put64(blkRaw, b.compOff); put32(blkRaw, b.compLen); put32(blkRaw, b.uncompLen); }
    std::vector<uint8_t> blkComp = ZCompress(blkRaw.data(), blkRaw.size());

    SpillFile out;
    if (!out.Open(outPath)) return Fail("cannot write " + outPath);
    Opened = true;
    std::vector<uint8_t> head;
    head.insert(head.end(), MAGIC, MAGIC + 4);
    put32(head, VERSION);
    put32(head, blockSize);
    put64(head, targetLen);
    put64(head, baseLen);
    put64(head, B.fnv());
    put32(head, (uint32_t)numSegs);
    put32(head, (uint32_t)blocks.size());
    put64(head, (uint64_t)segComp); put64(head, segBytes);
    bool ok = out.Write(head.data(), head.size()) && Append(out, segcPath.path, (uint64_t)segComp);
    head.clear();
    put64(head, blkComp.size()); put64(head, blkRaw.size());
    ok = ok && out.Write(head.data(), head.size()) && out.Write(blkComp.data(), blkComp.size())
            && Append(out, cmpPath.path, addRegionSize);   // the compressed ADD region, straight from its scratch file
    if (!out.Close() || !ok) return Fail("writing " + outPath + " failed (disk full?)");
    return true;
}

std::vector<uint8_t> GenerateDelta(const uint8_t *base, size_t baseLen,
                                   const uint8_t *target, size_t targetLen,
                                   uint32_t blockSize, const std::string &scratchDir,
                                   const ProgressFn &progress) {
    std::error_code sec;
    const std::filesystem::path scratch =
        scratchDir.empty() ? std::filesystem::temp_directory_path(sec) : std::filesystem::path(scratchDir);
    static std::atomic<uint64_t> OutSeq{0};
    Scratch outPath{ scratch / ("vgdelta_out_" + std::to_string((uint64_t)std::chrono::steady_clock::now().time_since_epoch().count())
                                + "_" + std::to_string(OutSeq.fetch_add(1)) + ".tmp") };
    std::string err;
    if (!GenerateDeltaToFile(base, baseLen, target, targetLen, outPath.path.string(), err, blockSize, scratchDir, progress)) return {};
    std::ifstream in(outPath.path, std::ios::binary | std::ios::ate);
    if (!in) return {};
    std::vector<uint8_t> out((size_t)in.tellg());
    in.seekg(0);
    in.read(reinterpret_cast<char *>(out.data()), (std::streamsize)out.size());
    if ((size_t)in.gcount() != out.size()) return {};
    return out;
}

} // namespace vgdelta

bool vgdelta::VerifyDelta(const std::vector<uint8_t> &delta, const std::shared_ptr<ByteSource> &base,
                          ByteSource &target, std::string &Err, const ProgressFn &progress)
{
    return VerifyDelta(std::make_shared<MemByteSource>(delta), base, target, Err, progress);
}

bool vgdelta::VerifyDelta(const std::shared_ptr<ByteSource> &delta, const std::shared_ptr<ByteSource> &base,
                          ByteSource &target, std::string &Err, const ProgressFn &progress)
{
    std::string derr;
    auto ds = DeltaByteSource::Create(delta, base, derr, false);
    if (!ds) { Err = "compose failed: " + derr; return false; }
    const uint64_t N = target.size();
    if (ds->size() != N)
    {
        Err = "size mismatch: reconstructed " + std::to_string(ds->size()) + " vs target " + std::to_string(N);
        return false;
    }
    constexpr size_t CH = size_t(8) << 20;
    std::vector<uint8_t> a(CH), b(CH);
    for (uint64_t off = 0; off < N;)
    {
        //Every 8MiB chunk is already a coarse enough tick for a progress bar, so no threshold bookkeeping here.
        if (progress && !progress(2, off, N)) { Err = "cancelled"; return false; }
        const size_t want = (size_t)std::min<uint64_t>(CH, N - off);
        if (!ds->preadAll(a.data(), want, off))     { Err = "reconstruction read failed at " + std::to_string(off); return false; }
        if (!target.preadAll(b.data(), want, off))  { Err = "target read failed at " + std::to_string(off); return false; }
        if (std::memcmp(a.data(), b.data(), want) != 0) { Err = "byte mismatch in chunk at " + std::to_string(off); return false; }
        off += want;
    }
    //Report the finish. Polling only at the TOP of the loop meant the bar stopped one chunk short of 100%
    //and simply vanished — the operation looked stalled at the moment it succeeded.
    if (progress) (void)progress(2, N, N);
    return true;
}
