#include "ziplayer.h"
#include "layerspec.h"   // NormalizeVPath, SafeMemberName
#include <cstdio>
#include "zipscan.h"     // CentralDirOffsets / LocalDataOffset (the shared ZIP64 CD walker)

#include <zip.h>
#include <cstring>
#include <cerrno>
#include <algorithm>
#include <atomic>
#include <sys/stat.h>
#include <chrono>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX         // (std::max, std::clamp below)
#endif
#include <windows.h>     // GlobalMemoryStatusEx: the index budget
#else
#include <unistd.h>      // sysconf: the index budget
#endif
#include <iostream>
#ifdef __GLIBC__
#include <malloc.h>      // malloc_trim
#endif

// ---- libzip custom source over a ByteSource -------------------------------
// Lets libzip enumerate entries of an archive whose bytes are not a plain file (a delta view). Read-only,
// seekable; the actual STORED data reads still bypass libzip via the manual CD offsets above.

namespace {
struct ZipSrcUD {
    std::shared_ptr<ByteSource> src;
    uint64_t   pos = 0;
    zip_error_t err;
};

zip_int64_t ZipSrcCb(void *ud0, void *data, zip_uint64_t len, zip_source_cmd_t cmd)
{
    auto *ud = static_cast<ZipSrcUD *>(ud0);
    switch (cmd)
    {
        case ZIP_SOURCE_OPEN:  ud->pos = 0; return 0;
        case ZIP_SOURCE_CLOSE: return 0;
        case ZIP_SOURCE_READ: {
            ssize_t r = ud->src->pread(data, (size_t)len, ud->pos);
            if (r < 0) { zip_error_set(&ud->err, ZIP_ER_READ, EIO); return -1; }
            ud->pos += (uint64_t)r;
            return r;
        }
        case ZIP_SOURCE_SEEK: {
            zip_int64_t off = zip_source_seek_compute_offset(ud->pos, ud->src->size(), data, len, &ud->err);
            if (off < 0) return -1;
            ud->pos = (uint64_t)off;
            return 0;
        }
        case ZIP_SOURCE_TELL: return (zip_int64_t)ud->pos;
        case ZIP_SOURCE_STAT: {
            auto *st = static_cast<zip_stat_t *>(data);
            if (len < sizeof(zip_stat_t)) return -1;
            zip_stat_init(st);
            st->size        = ud->src->size();
            st->comp_size   = ud->src->size();
            st->comp_method = ZIP_CM_STORE;
            st->valid       = ZIP_STAT_SIZE | ZIP_STAT_COMP_SIZE | ZIP_STAT_COMP_METHOD;
            return sizeof(zip_stat_t);
        }
        case ZIP_SOURCE_ERROR:    return zip_error_to_data(&ud->err, data, len);
        case ZIP_SOURCE_SUPPORTS: return zip_source_make_command_bitmap(
            ZIP_SOURCE_OPEN, ZIP_SOURCE_READ, ZIP_SOURCE_CLOSE, ZIP_SOURCE_STAT, ZIP_SOURCE_SEEK,
            ZIP_SOURCE_TELL, ZIP_SOURCE_SUPPORTS, ZIP_SOURCE_ERROR, ZIP_SOURCE_FREE, -1);
        case ZIP_SOURCE_FREE:     delete ud; return 0;
        default:                  zip_error_set(&ud->err, ZIP_ER_OPNOTSUPP, 0); return -1;
    }
}
} // namespace

// ---- index ---------------------------------------------------------------

static void RegisterParents(ZipIndex &Z, const std::string &vrel)
{
    std::string cur = vrel;
    while (true)
    {
        size_t slash = cur.find_last_of('/');
        std::string parent = (slash == std::string::npos) ? std::string() : cur.substr(0, slash);
        std::string child  = (slash == std::string::npos) ? cur : cur.substr(slash + 1);
        if (child.empty()) break;
        Z.dirChildren[parent].insert(child);
        if (parent.empty()) break;
        cur = parent;
    }
}

//The index from one walk of the central directory (zipscan::WalkCentralDirFull): what libzip's open read one member at
//a time (two small reads each — through a delta's view a lookup of its runs each), then the offsets walked again. Null
//when the directory cannot be walked: libzip has its go at it then.
static std::shared_ptr<ZipIndex> IndexFromDirectory(std::shared_ptr<ByteSource> Src, const std::string &Name)
{
    auto Z = std::make_shared<ZipIndex>();
    Z->archivePath = Name;
    Z->src = Src;
    const bool Walked = zipscan::WalkCentralDirFull(*Src, [&](const zipscan::CdEntry &C) {
        const std::string &raw = C.utf8Name;
        const bool isDir = !raw.empty() && (raw.back() == '/' || raw.back() == '\\');   // a Windows-made folder ends in '\\'
        const std::string vrel = CleanMemberName(raw);
        if (vrel.empty())                                   // a root entry, or one naming outside the archive
        {
            if (raw.find("..") != std::string::npos && !NormalizeVPath(raw).empty())
                std::fprintf(stderr, "[vidyagodfs] %s: member '%s' left out (a '..' part)\n", Name.c_str(), raw.c_str());
            return true;
        }
        ZipEntry e; e.name = vrel; e.index = C.index; e.isDir = isDir; e.mtime = C.mtime;
        if (isDir)
        {
            Z->byName[vrel] = e;
            Z->dirChildren.try_emplace(vrel);
        }
        else
        {
            e.size = C.uncompSize;
            // Unix symlink: S_IFLNK in the high 16 bits of the external attributes, made on Unix (3).
            e.symlink = (C.madeBy >> 8) == 3 && (((C.extAttr >> 16) & 0170000u) == 0120000u);
            // STORED + unencrypted (no encryption bit, not AES) → served zero-copy from its local header on.
            if (C.method == 0 && !(C.flags & 0x1))
            { e.stored = true; e.localHeader = C.lhOffset; }
            Z->byName[vrel] = e;
        }
        RegisterParents(*Z, vrel);
        return true;
    });
    if (!Walked) return nullptr;
    return Z;
}

std::shared_ptr<ZipIndex> BuildZipIndex(std::shared_ptr<ByteSource> Src, const std::string &Name)
{
    if (!Src) return nullptr;
    if (auto Z = IndexFromDirectory(Src, Name)) return Z;
    return BuildZipIndexLibzip(std::move(Src), Name);
}

std::shared_ptr<ZipIndex> BuildZipIndexLibzip(std::shared_ptr<ByteSource> Src, const std::string &Name)
{
    if (!Src) return nullptr;

    zip_error_t ze; zip_error_init(&ze);
    auto *ud = new ZipSrcUD{ Src, 0, {} };
    zip_error_init(&ud->err);
    zip_source_t *zs = zip_source_function_create(ZipSrcCb, ud, &ze);
    if (!zs) { delete ud; std::cerr << "[vidyagodfs] zip_source_create failed for " << Name << "\n"; return nullptr; }

    zip_t *za = zip_open_from_source(zs, ZIP_RDONLY, &ze);
    if (!za)
    {
        std::cerr << "[vidyagodfs] zip_open failed for " << Name << " (" << zip_error_strerror(&ze) << ")\n";
        zip_error_fini(&ze);   // its message was made for the line above
        zip_source_free(zs);   // invokes ZIP_SOURCE_FREE → deletes ud
        return nullptr;
    }
    zip_error_fini(&ze);

    auto Z = std::make_shared<ZipIndex>();
    Z->archivePath = Name;
    Z->src = Src;

    // Local-header offsets for STORED zero-copy (empty if the CD parse is unavailable).
    auto lhOffsets = zipscan::CentralDirOffsets(*Src);

    zip_int64_t n = zip_get_num_entries(za, 0);
    for (zip_int64_t i = 0; i < n; ++i)
    {
        zip_stat_t st;
        zip_stat_init(&st);
        if (zip_stat_index(za, i, 0, &st) != 0) continue;
        if (!(st.valid & ZIP_STAT_NAME) || st.name == nullptr) continue;

        std::string raw = st.name;
        bool isDir = (!raw.empty() && (raw.back() == '/' || raw.back() == '\\'));   // a Windows-made folder ends in '\\'
        std::string vrel = CleanMemberName(raw);
        if (vrel.empty())   // a root entry, or one naming outside the archive
        {
            if (raw.find("..") != std::string::npos && !NormalizeVPath(raw).empty())
                std::fprintf(stderr, "[vidyagodfs] member '%s' left out (a '..' part)\n", raw.c_str());
            continue;
        }

        ZipEntry e; e.name = vrel; e.index = (uint64_t)i; e.isDir = isDir;
        if (st.valid & ZIP_STAT_MTIME) e.mtime = st.mtime;

        if (isDir)
        {
            Z->byName[vrel] = e;
            Z->dirChildren.try_emplace(vrel);
        }
        else
        {
            if (st.valid & ZIP_STAT_SIZE) e.size = st.size;

            // Unix symlink? The mode lives in the high 16 bits of the central-dir external attributes.
            // Check the S_IFLNK bits directly (0170000 mask, 0120000 = symlink) — no POSIX S_ISLNK macro,
            // which doesn't exist on the MinGW/Windows toolchain.
            zip_uint8_t opsys = 0; zip_uint32_t extAttr = 0;
            if (zip_file_get_external_attributes(za, i, 0, &opsys, &extAttr) == 0 &&
                opsys == ZIP_OPSYS_UNIX && (((extAttr >> 16) & 0170000u) == 0120000u))
                e.symlink = true;

            // STORED + unencrypted → resolve the data offset for zero-copy pread.
            bool storeMethod = (st.valid & ZIP_STAT_COMP_METHOD) && st.comp_method == ZIP_CM_STORE;
            bool encrypted   = (st.valid & ZIP_STAT_ENCRYPTION_METHOD) && st.encryption_method != ZIP_EM_NONE;
            if (storeMethod && !encrypted)
            {
                auto it = lhOffsets.find(vrel);
                if (it != lhOffsets.end()) { e.stored = true; e.localHeader = it->second; }
            }
            Z->byName[vrel] = e;
        }
        RegisterParents(*Z, vrel);
    }

    zip_close(za);   // frees the source → ZIP_SOURCE_FREE → deletes ud (Z->src keeps the ByteSource alive)
    return Z;
}

// ---- the indexes held in memory ---------------------------------------------

size_t ZipIndexBytes(const ZipIndex &Z)
{
    //a string's own allocation (past the 15 bytes it keeps inline), with malloc's header, rounded as malloc rounds
    const auto Heap = [](const std::string &S) -> size_t { return S.size() > 15 ? ((S.size() + 1 + 8 + 15) & ~size_t(15)) : 0; };
    size_t N = sizeof(ZipIndex) + Z.byName.bucket_count() * sizeof(void *) + Z.dirChildren.bucket_count() * sizeof(void *);
    constexpr size_t NameNode = sizeof(std::pair<const std::string, ZipEntry>) + 2 * sizeof(void *) + 16;
    for (const auto &[K, E] : Z.byName) N += NameNode + Heap(K) + Heap(E.name);
    constexpr size_t DirNode = sizeof(std::pair<const std::string, std::set<std::string>>) + 2 * sizeof(void *) + 16;
    constexpr size_t KidNode = sizeof(std::string) + 4 * sizeof(void *) + 16;
    for (const auto &[D, Kids] : Z.dirChildren)
    {
        N += DirNode + Heap(D);
        for (const std::string &K : Kids) N += KidNode + Heap(K);
    }
    return N;
}

namespace {
std::atomic<size_t> g_IndexBudget{ 0 };
std::atomic<long long> g_IndexGraceMs{ -1 }, g_IndexBuilds{ 0 }, g_IndexDrops{ 0 };
std::atomic<uint64_t> g_IndexClock{ 0 };

int64_t NowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
long long GraceMs()
{
    const long long G = g_IndexGraceMs.load();
    if (G >= 0) return G;
    if (const char *E = std::getenv("VGFS_INDEX_GRACE_MS"); E && *E) return std::max(0LL, std::atoll(E));
    return 2000;
}

//The indexes held for their handles (each by its one strong pointer here), least recently used dropped first once their
//bytes pass the budget — never one used within the grace. A handle's lock is never taken under this one.
class IndexCache
{
public:
    void Put(ZipIndexHandle *H, std::shared_ptr<ZipIndex> Z)
    {
        std::vector<std::shared_ptr<ZipIndex>> Gone;          // freed after the lock: an index of 28,000 members takes a while
        {
            std::lock_guard<std::mutex> G(Mu);
            auto [It, New] = Held.try_emplace(H, std::move(Z));
            if (!New) return;
            H->inCache = true;
            Bytes += H->bytes;
            Trim(Gone);
        }
        if (Gone.empty()) return;
        const bool Freed = std::any_of(Gone.begin(), Gone.end(), [](const auto &X) { return X.use_count() == 1; });
        Gone.clear();
#ifdef __GLIBC__
        //An index is tens of thousands of small allocations, made in whichever thread's heap the lookup ran in: freed,
        //they stay that heap's until given back. Given back once per index dropped (an index is made in a tenth of a
        //second or more; this takes a few milliseconds).
        if (Freed) malloc_trim(0);
#else
        (void)Freed;
#endif
    }
    void Drop(ZipIndexHandle *H)
    {
        std::shared_ptr<ZipIndex> Gone;
        std::lock_guard<std::mutex> G(Mu);
        const auto It = Held.find(H);
        if (It == Held.end()) return;
        Gone = std::move(It->second);
        Bytes -= H->bytes;
        H->inCache = false;
        Held.erase(It);
    }
    size_t HeldBytes() { std::lock_guard<std::mutex> G(Mu); return Bytes; }
private:
    void Trim(std::vector<std::shared_ptr<ZipIndex>> &Gone)
    {
        const size_t Budget = ZipIndexBudget();
        const int64_t Since = NowMs() - GraceMs();
        while (Bytes > Budget && Held.size() > 1)
        {
            auto Oldest = Held.end();
            for (auto It = Held.begin(); It != Held.end(); ++It)
            {
                if (It->first->lastUse.load() != 0 && It->first->lastUseMs.load() > Since) continue;   // in use lately
                if (Oldest == Held.end() || It->first->lastUse.load() < Oldest->first->lastUse.load()) Oldest = It;
            }
            if (Oldest == Held.end()) return;               // all in use: held, whatever the budget
            ZipIndexHandle *H = Oldest->first;
            Bytes -= H->bytes;
            H->inCache = false;
            //its bytes give back what reading them kept (a delta's flat map), unless the index is still held elsewhere
            if (Oldest->second.use_count() == 1 && Oldest->second->src) Oldest->second->src->release();
            Gone.push_back(std::move(Oldest->second));
            Held.erase(Oldest);
            ++g_IndexDrops;
        }
    }
    std::mutex Mu;
    std::unordered_map<ZipIndexHandle *, std::shared_ptr<ZipIndex>> Held;
    size_t Bytes = 0;
};
//Never destroyed: handles can outlive any static (the mount's state is one).
IndexCache &Cache() { static IndexCache &C = *new IndexCache; return C; }
} // namespace

size_t ZipIndexBudget()
{
    if (const size_t B = g_IndexBudget.load()) return B;
    if (const char *E = std::getenv("VGFS_INDEX_CACHE_MB"); E && *E)
        if (const long long Mb = std::atoll(E); Mb > 0) return (size_t)Mb << 20;
    uint64_t Ram = 0;
#ifdef _WIN32
    MEMORYSTATUSEX M{}; M.dwLength = sizeof M;
    if (GlobalMemoryStatusEx(&M)) Ram = M.ullTotalPhys;
#else
    const long Pages = sysconf(_SC_PHYS_PAGES), Page = sysconf(_SC_PAGE_SIZE);
    if (Pages > 0 && Page > 0) Ram = (uint64_t)Pages * (uint64_t)Page;
#endif
    return (size_t)std::clamp<uint64_t>(Ram / 128, 64ull << 20, 256ull << 20);
}
void SetZipIndexBudget(size_t Bytes) { g_IndexBudget.store(Bytes); }
void SetZipIndexGraceMs(long long Ms) { g_IndexGraceMs.store(Ms < 0 ? -1 : Ms); }
size_t ZipIndexCachedBytes() { return Cache().HeldBytes(); }
long long DebugZipIndexBuilds() { return g_IndexBuilds.load(); }
long long DebugZipIndexDrops() { return g_IndexDrops.load(); }

std::shared_ptr<ZipIndexHandle> ZipIndexHandle::Kept(std::shared_ptr<ZipIndex> Z)
{
    std::shared_ptr<ZipIndexHandle> H(new ZipIndexHandle());
    H->Strong = std::move(Z);
    return H;
}

std::shared_ptr<ZipIndexHandle> ZipIndexHandle::Lazy(std::shared_ptr<ZipIndex> Z, Builder Rebuild)
{
    std::shared_ptr<ZipIndexHandle> H(new ZipIndexHandle());
    H->Rebuild = std::move(Rebuild);
    if (Z)
    {
        H->Weak = Z;
        H->bytes = ZipIndexBytes(*Z);
        Cache().Put(H.get(), std::move(Z));                 // made, not used: the first to go when the budget is passed
    }
    return H;
}

ZipIndexHandle::~ZipIndexHandle() { if (Rebuild) Cache().Drop(this); }

std::shared_ptr<ZipIndex> ZipIndexHandle::Get()
{
    if (!Rebuild) return Strong;
    lastUse.store(++g_IndexClock);
    lastUseMs.store(NowMs());
    std::lock_guard<std::mutex> G(Mu);
    if (auto Z = Weak.lock())
    {
        if (!inCache.load()) Cache().Put(this, Z);          // dropped while it was held: in the cache again
        return Z;
    }
    auto Z = Rebuild();
    if (!Z) return nullptr;
    ++g_IndexBuilds;
    Weak = Z;
    bytes = ZipIndexBytes(*Z);
    Cache().Put(this, Z);
    return Z;
}

bool ZipIndexHandle::Resident() const
{
    if (!Rebuild) return Strong != nullptr;
    std::lock_guard<std::mutex> G(Mu);
    return !Weak.expired();
}

// ---- open / read ---------------------------------------------------------

static constexpr uint64_t kPrefetchOnOpen = 16ull << 20;
const ZipEntry kNoZipTarget{};

uint64_t ZipDataOffset(const ZipIndex &Z, const ZipEntry &E)
{
    if (!E.stored) return UINT64_MAX;
    std::atomic_ref<uint64_t> Known(E.dataOffset);
    if (const uint64_t K = Known.load(std::memory_order_relaxed); K != UINT64_MAX) return K;
    const uint64_t D = zipscan::LocalDataOffset(*Z.src, E.localHeader);
    if (D != UINT64_MAX) Known.store(D, std::memory_order_relaxed);   // a header that did not read is read again
    return D;
}

int OpenZipEntry(const std::shared_ptr<ZipIndex> &ZP, const ZipEntry &E, ZipReader &Out)
{
    ZipIndex &Z = *ZP;
    Out.keep = ZP;
    Out.size = E.size;
    if (E.own) { Out.stored = true; Out.src = E.own.get(); Out.dataOffset = 0; return 0; }   // a VIEW's file of several extents

    // Only STORED entries are servable — zero-copy through the ByteSource (no materialization).
    if (E.stored)
    {
        const uint64_t D = ZipDataOffset(Z, E);
        if (D == UINT64_MAX)
        {
            std::cerr << "[vidyagodfs] the local header of '" << E.name << "' in " << Z.archivePath << " does not read\n";
            return -EIO;
        }
        Out.stored = true;
        Out.src = Z.src.get();
        Out.dataOffset = D;
        //A file opened is read whole as a rule (a DLL mapped, a config parsed): a small one whose bytes lie in runs all
        //over the disk (a delta's view) is asked for whole now, so its runs are read in one sweep rather than each as
        //the reads reach it. A plain archive's file is one run, which the host's own readahead follows.
        if (E.size <= kPrefetchOnOpen && Z.src->scattered()) Z.src->prefetch(D, E.size);
        return 0;
    }

    // Compressed entry: unsupported. The app blocks non-STORE zips before mounting (with a re-zip dialog);
    // this only fires if one slips through.
    std::cerr << "[vidyagodfs] refusing compressed zip entry '" << E.name << "' in " << Z.archivePath
              << " — re-zip the package with 'zip -0' (STORE)\n";
    return -EIO;
}

int ReadZipEntry(ZipReader &R, char *Buf, size_t Size, off_t Off)
{
    if (Off < 0) return -EINVAL;
    if (!R.stored || !R.src) return -EIO;
    if ((uint64_t)Off >= R.size) return 0;
    size_t avail = (size_t)(R.size - (uint64_t)Off);
    size_t want = Size < avail ? Size : avail;

    ssize_t got = R.src->pread(Buf, want, R.dataOffset + (uint64_t)Off);
    return (int)got;   // >=0 bytes, or a negative -errno propagated from the ByteSource
}

// ---- symlink flattening --------------------------------------------------

// Joins `base` (a directory path, internal zip name) with a relative `target`, normalizing "." / "..".
// Returns false when the walk escapes the archive root (more ".." than segments).
static bool JoinNormalized(const std::string &base, const std::string &target, std::string &out)
{
    std::vector<std::string> segs;
    auto push = [&](const std::string &p) {
        size_t s = 0;
        while (s <= p.size())
        {
            size_t e = p.find('/', s);
            std::string seg = p.substr(s, e == std::string::npos ? std::string::npos : e - s);
            if (seg == "..") { if (segs.empty()) return false; segs.pop_back(); }
            else if (!seg.empty() && seg != ".") segs.push_back(seg);
            if (e == std::string::npos) break;
            s = e + 1;
        }
        return true;
    };
    if (!push(base) || !push(target)) return false;
    out.clear();
    for (const std::string &s : segs) { if (!out.empty()) out += '/'; out += s; }
    return true;
}

const ZipEntry *ResolveZipSymlink(ZipIndex &Z, const ZipEntry &E)
{
    std::atomic_ref<const ZipEntry *> Known(E.linkTo);
    if (const ZipEntry *K = Known.load(std::memory_order_acquire)) return K == &kNoZipTarget ? nullptr : K;
    bool Unread = false;
    const ZipEntry *Found = [&]() -> const ZipEntry * {
        const ZipEntry *cur = &E;
        for (int hop = 0; hop < 8 && cur->symlink; ++hop)
        {
            // The link target IS the entry content (STORE archives keep it contiguous — plain pread).
            if (!cur->stored || cur->size == 0 || cur->size > 4096) return nullptr;
            std::string tgt(cur->size, '\0');
            if (cur->own)                                              // its bytes its own (a tree's link): not the archive's
            { if (cur->own->pread(tgt.data(), tgt.size(), 0) != (ssize_t)tgt.size()) { Unread = true; return nullptr; } }
            else
            {
                const uint64_t D = ZipDataOffset(Z, *cur);
                if (D == UINT64_MAX || Z.src->pread(tgt.data(), tgt.size(), D) != (ssize_t)tgt.size()) { Unread = true; return nullptr; }
            }
            if (!tgt.empty() && tgt[0] == '/') return nullptr;      // absolute → leaves the archive

            std::string dir = cur->name.substr(0, cur->name.find_last_of('/') == std::string::npos
                                                      ? 0 : cur->name.find_last_of('/'));
            std::string resolved;
            if (!JoinNormalized(dir, tgt, resolved)) return nullptr; // escapes the archive root
            auto it = Z.byName.find(resolved);
            if (it == Z.byName.end()) return nullptr;                // dangling
            cur = &it->second;
        }
        if (cur->symlink || cur->isDir) return nullptr;              // loop guard hit, or a directory target
        return cur;
    }();
    if (!Unread) Known.store(Found ? Found : &kNoZipTarget, std::memory_order_release);
    return Found;
}
