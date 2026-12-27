#ifndef VIDYAGODFS_VGDELTA_H
#define VIDYAGODFS_VGDELTA_H

#include <array>
#include "bytesource.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <span>

// ---------------------------------------------------------------------------
// .vgdelta — a random-access, layerable, compressed binary delta of one whole (zip) byte-stream against a
// "base" byte-stream (the reconstructed view of the layer below). It reconstructs a target T from a base B
// as a gap-free sequence of segments covering [0, target_size): COPY(base_off, len) — served by a pure
// pread on B — or ADD(add_off, len) — literal new bytes kept as independently-decompressible zstd blocks.
// No file is ever materialized: reads touch only the byte ranges they need. Deltas compose (a COPY's base
// may itself be a DeltaByteSource), so stacking deltas chains versions (v1.zip -> d2 -> d3).
//
// On-disk layout (all little-endian):
//   Header:  magic "VGD1"(4) | u32 version | u32 block_size | u64 target_size | u64 base_size |
//            u64 base_hash(FNV-1a-64 of B) | u32 num_segments | u32 num_blocks
//   Segments (compressed): u32 clen | u32 ulen | zstd(segment records)
//            each record: u8 kind | u64 len | u64 src_off   (target_off is the running prefix sum)
//   Blocks index (compressed): u32 clen | u32 ulen | zstd(block records)
//            each record: u64 comp_off (rel. to add-region start) | u32 comp_len | u32 uncomp_len
//   ADD region: the concatenated per-block zstd frames (read + decompressed on demand)
// ---------------------------------------------------------------------------

namespace vgdelta {

constexpr char     MAGIC[4]         = { 'V', 'G', 'D', '1' };
constexpr uint32_t VERSION          = 1;
constexpr uint32_t DEFAULT_BLOCK    = 262144;   // 256K: bigger ADD frames compress ~3% better than 64K while keeping
                                                // per-read decompression bounded (the reader decompresses one block per read)
constexpr uint8_t  KIND_COPY        = 0;
constexpr uint8_t  KIND_ADD         = 1;

// FNV-1a-64 over a buffer — the base-identity hash stored in the header (cheap "is this the right base?").
uint64_t Fnv1a64(const uint8_t *p, size_t n);

struct BlockRec {
    uint64_t compOff   = 0;   // offset of this block's zstd frame, relative to the add-region start
    uint32_t compLen   = 0;
    uint32_t uncompLen = 0;
};

// Where VidyaGodFS keeps scratch files (decoded zpatch files, a delta chain's flat maps): VIDYAGODFS_SCRATCH, else
// $XDG_CACHE_HOME/vidyagodfs, else ~/.cache/vidyagodfs (the SSD on every machine we have); made if missing.
std::string ScratchDir();

// One .vgdelta file's ADD-block store — the literal bytes it introduced. A flattened DeltaByteSource keeps one
// per delta file in the collapsed chain, so its ADD segments read straight from the original file (no copy).
// Its decompressed blocks are kept in the process's one cache under its own id, so every view of a chain that holds
// this file shares them, and they go with it.
struct AddSource {
    std::shared_ptr<ByteSource> file;       // the .vgdelta file
    uint64_t                    regionOff = 0;
    uint32_t                    blockSize = DEFAULT_BLOCK;
    std::vector<BlockRec>       blocks;
    const uint64_t              cacheId;    // its blocks in the cache (never another's, whatever address it lands at)
    AddSource();
    ~AddSource();
    AddSource(const AddSource &) = delete;
    AddSource &operator=(const AddSource &) = delete;
};

// A resolved segment in the FLAT map: COPY reads the ultimate base; ADD reads addSources[addSrc].
struct FlatSeg {
    uint64_t targetOff = 0;   // prefix sum (in-memory)
    uint64_t len       = 0;
    uint64_t srcOff    = 0;   // COPY: byte offset into the ultimate base; ADD: logical offset into that AddSource
    uint32_t addSrc    = 0;   // ADD only: index into addSources
    uint8_t  kind      = KIND_COPY;
};

// A ByteSource that reconstructs T on the fly. CRUCIAL: it is ALWAYS FLAT — its segments reference the
// ULTIMATE non-delta base directly (COPY) or a specific delta file's ADD blocks (ADD). When Create()'s base
// is itself a DeltaByteSource, the two are COMPOSED (segment-map merge, no re-diffing) so a chain of N deltas
// collapses to ONE flat map: reads stay O(log n) no matter how deep the chain (hundreds of versions). The
// on-disk incremental deltas are unchanged — they are the summands; flattening forms their "sum" at build time.
class DeltaByteSource : public ByteSource {
public:
    // Parses the .vgdelta from `delta` and applies it over `base`. If `base` is itself a DeltaByteSource, the
    // result is the composition (a single flat map over base's ultimate base). nullptr on bad magic/format.
    // verifyBase (single-level authoring check only) hashes the whole base against the header's base_hash.
    static std::shared_ptr<DeltaByteSource> Create(std::shared_ptr<ByteSource> delta,
                                                   std::shared_ptr<ByteSource> base,
                                                   std::string &err, bool verifyBase = false);

    ssize_t  pread(void *buf, size_t n, uint64_t off) override;
    // Every base run and every ADD block not already held that [off, off+n) is made of, queued at once.
    void     prefetch(uint64_t off, uint64_t n) override;
    bool     scattered() const override { return true; }
    // Its runs over [off, off+len): a COPY run as the ultimate base describes that range, an ADD run as its delta file
    // and where in the file's ADD stream it reads.
    bool     describe(uint64_t off, uint64_t len, std::string &Out) const override;
    uint64_t size() const override { return TargetSize; }
    size_t   runs() const { return Segs.size(); }   // the flat map's runs (tests)
    std::span<const FlatSeg> flatRuns() const { return Segs; }
    // Whether its flat map lies in a scratch file on the SSD, mapped, rather than in memory (tests).
    bool     runsOnDisk() const { return SegKeep != nullptr; }
    // Its flat map's pages a read touched, given back (a mapped one; one in memory holds on): they page in again from the
    // scratch file when a read needs them.
    void     release() override;
    ~DeltaByteSource() override;
    //Whether a run continues the one before it (the same kind, from where it ended, of the same file): never, once
    //Create has joined them (tests).
    bool     runsLeftUnjoined() const {
        for (size_t I = 1; I < Segs.size(); ++I)
        {
            const FlatSeg &p = Segs[I - 1], &s = Segs[I];
            if (p.kind == s.kind && p.srcOff + p.len == s.srcOff && (s.kind == KIND_COPY || p.addSrc == s.addSrc)) return true;
        }
        return false;
    }

private:
    int readAdd(uint32_t addSrc, const AddSource &A, uint8_t *buf, size_t n, uint64_t addOff);
    // Decompressed ADD block, kept in the process's one cache of them (least recently used goes first, within a
    // budget of bytes): a file's bytes come from blocks of every delta in the chain, each block holding bits of many
    // files, so reading a folder of them returns to the same blocks again and again. Kept under its AddSource.
    std::shared_ptr<std::vector<uint8_t>> GetAddBlock(uint32_t addSrc, const AddSource &A, uint64_t blk);

    std::shared_ptr<ByteSource>              BaseSrc;    // the ULTIMATE (non-delta) base — for COPY
    std::vector<std::shared_ptr<AddSource>>  AddSources; // one per delta file surviving in the flattened chain
    //flat, sorted by targetOff, gap-free over [0,TargetSize): in OwnSegs, or (over VGFS_SPILL_SEG_BYTES, or once the
    //maps in memory pass VGFS_SEG_MEMORY_MB) in an unlinked scratch file on the SSD, mapped (SegKeep), so a mount of a
    //long chain holds no map in memory (KCD1's 131 layers held 5.8 GB, a map of the whole chain each; Minecraft's 874
    //held 1.3 GB in maps of under 4 MiB each)
    std::span<const FlatSeg>                 Segs;
    std::vector<FlatSeg>                     OwnSegs;
    std::shared_ptr<void>                    SegKeep;
    void Settle(std::vector<FlatSeg> V);
    uint64_t                                 TargetSize = 0;
    std::mutex                               PrefMu;     // the last ranges prefetched: one inside them is not again
    std::array<std::pair<uint64_t, uint64_t>, 16> Prefetched{};
    size_t                                   PrefNext = 0;

};

// The bytes of flat maps the process holds in memory now (not those mapped from scratch files), and how much it keeps
// so before every further map goes to the SSD: VGFS_SEG_MEMORY_MB, else 64 MiB (a game's few deltas stay in memory).
size_t HeldSegBytes();
size_t SegMemoryBudget();
void   SetSegMemoryBudget(size_t Bytes);   // tests (0: the default again)

// The bytes of decompressed ADD blocks the process holds now (all delta views together), and the most it keeps.
size_t CachedBlockBytes();
size_t CachedBlockBudget();
size_t DefaultCachedBlockBudget();      // what the budget is unless set: a 32nd of memory, 128 MiB to 1 GiB
void   SetCachedBlockBudget(size_t Bytes);   // tests, and a mount told how much to keep (0: the default again)
//This mount's share of its launch's budget: the default split between the launch's mounts, never under 64 MiB
//(VGFS_BLOCK_CACHE_MB, when set, is this mount's own and is kept whole).
void   ShareCachedBlockBudget(int Mounts);
long long DebugDecompressions();        // TEST ONLY: ADD blocks decompressed
long long DebugPrefetchScans();         // TEST ONLY: prefetches that went over their runs
void   DebugSlowDecompress(int Ms);     // TEST ONLY: each decompression takes this much longer

// Generates a .vgdelta reconstructing `target` from `base` (both addressable as flat memory — mmap them; the target is
// read once, sequentially). Uses a rolling-hash + greedy-extend matcher; literal runs are stored as per-block zstd.
//
// Memory is bounded whatever the target or delta size: the base index (~12 bytes per 256 bytes of base: a 57 GB base
// is ~2.7 GB) plus O(block). The literal stream, the segment records and the compressed ADD region are SPILLED to
// scratch files as they are produced, and the delta is streamed into `outPath` — never resident. `scratchDir` says
// where the scratch goes; empty = the system temp dir — pass a real on-disk directory when that is a tmpfs (spilling
// to RAM-backed /tmp would defeat the whole point). It needs about the delta's size plus the new literals, free.
// Progress + cancellation. Called periodically while the delta is built; return FALSE to ABORT: the generation then
// fails with Err "cancelled" (its scratch files and `outPath` are removed on that path like any other).
// `stage` is 0 while scanning the target for matches and 1 while compressing the literal stream — two passes
// with independent totals, so a caller renders them as two halves of one bar rather than a number that jumps.
// Multi-GB archives are the normal case here (a 3.7GB Minecraft chain), which is why this is not optional
// decoration: without it a conversion cannot be interrupted and shows nothing for minutes.
using ProgressFn = std::function<bool(int stage, uint64_t done, uint64_t total)>;

// False (outPath removed) on any failure or a cancel; Err says why.
// The matcher alone, on every core (threads 0: all of them): what makes the target from the base, as copies of the base
// (src: where) and new runs, in the target's order. The target is matched in spans cut at `cuts` (offsets a caller's
// own boundaries give it, its files' say: the result then depends on the bytes alone, never on the thread count); a
// copy never crosses a cut. Nothing is written or compressed. With `self` (where the target's files begin, the first at
// 0), a file may also copy from the target's files before it: such a copy's src is baseLen + its offset in the target
// (a copy may run from the base's end into the target's start: the caller cuts it at baseLen).
struct Match { bool copy = false; uint64_t len = 0, src = 0; };
// The most windows the matcher's index holds one by one (2^28: 64 GiB of base and target, a table of 3.2 GiB); past
// it every second window is indexed, then every fourth... Settable so a test can see the stride on a small base.
std::atomic<uint64_t> &IndexMax();

bool MatchSegments(const uint8_t *base, size_t baseLen, const uint8_t *target, size_t targetLen,
                   const std::vector<uint64_t> &cuts, unsigned threads, std::vector<Match> &out, std::string &Err,
                   const std::vector<uint64_t> *self = nullptr);
// The same over a base and a target each given as stretches of bytes back to back, read where they lie and never
// joined (a builder's: the base is what its versions stored, each stretch a stored file in the file its version left
// it in; the target the files to store). The index is of windows of kWindow bytes counted from each stretch's own
// start, so a stretch's window hashes are its own: `h`, when given, is them (n / kWindow of them, as an earlier call
// gave them through `keep`), and a base whose stretches all come with theirs is not read to be indexed, only where a
// window of the target hashes to one of its own. keep (one per stretch of the target, or null): where each stretch's
// hashes are written for a later call.
constexpr uint32_t kWindow = 256;
struct Span { const uint8_t *p = nullptr; uint64_t n = 0; const uint64_t *h = nullptr; };
bool MatchSegments(const std::vector<Span> &base, const std::vector<Span> &target,
                   const std::vector<uint64_t> &cuts, unsigned threads, std::vector<Match> &out, std::string &Err,
                   const std::vector<uint64_t> *self = nullptr, const std::vector<uint64_t *> *keep = nullptr);
bool GenerateDeltaToFile(const uint8_t *base, size_t baseLen, const uint8_t *target, size_t targetLen,
                         const std::string &outPath, std::string &Err, uint32_t blockSize = DEFAULT_BLOCK,
                         const std::string &scratchDir = std::string(), const ProgressFn &progress = {});
// The same over a base of several files back to back (a delta over several sources): each is read where it is mapped,
// never joined in memory.
bool GenerateDeltaToFile(const std::vector<std::pair<const uint8_t *, size_t>> &bases, const uint8_t *target, size_t targetLen,
                         const std::string &outPath, std::string &Err, uint32_t blockSize = DEFAULT_BLOCK,
                         const std::string &scratchDir = std::string(), const ProgressFn &progress = {});
// The same delta, returned in memory — for small ones (the tests, a fixture, the editor's single archive). Empty on
// failure or a cancel. A delta of gigabytes goes to a file.
std::vector<uint8_t> GenerateDelta(const uint8_t *base, size_t baseLen,
                                   const uint8_t *target, size_t targetLen,
                                   uint32_t blockSize = DEFAULT_BLOCK,
                                   const std::string &scratchDir = std::string(),
                                   const ProgressFn &progress = {});

// Byte-verifies a delta: composes it over `base`, then streams the reconstruction and compares it against
// `target` chunk-by-chunk. True only on an exact byte-for-byte match; on failure Err says what diverged
// (create/size/read/mismatch). THE one verify used by both the app's --convert-delta-chain and the tests —
// production converts and the test suite must never hand-roll (and drift) their own reconstruct-compare.
//
// `progress` is the SAME contract as GenerateDelta's, with stage 2 ("verifying"): this pass streams the whole
// reconstruction a second time, so on a multi-GB archive it is minutes during which the caller would otherwise
// show a finished bar and a Cancel button that does nothing. Return false to abort (VerifyDelta then returns
// false with Err "cancelled").
// `delta` is read through a ByteSource (mmap the file): only the tables and one ADD block at a time are resident.
bool VerifyDelta(const std::shared_ptr<ByteSource> &delta, const std::shared_ptr<ByteSource> &base,
                 ByteSource &target, std::string &Err, const ProgressFn &progress = {});
bool VerifyDelta(const std::vector<uint8_t> &delta, const std::shared_ptr<ByteSource> &base,
                 ByteSource &target, std::string &Err, const ProgressFn &progress = {});

} // namespace vgdelta

#endif // VIDYAGODFS_VGDELTA_H
