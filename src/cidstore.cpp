// cidstore.cpp - GEN 10: files by CID, made from their recipes (see cidstore.h).
#include "cidstore.h"
#include "keptheap.h"
#include "vgdelta.h"
#include "coding.h"
#include "pluginsource.h"
#include "hostio.h"
#include "treelayer.h"
#include "viewmode.h"
#include "ziplayer.h"

#include <algorithm>
#include <cstring>
#include <cstdio>
#include <atomic>
#include <cerrno>
#include <zstd.h>
#include <zstd_errors.h>
#include <list>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <tuple>
#include <cstdlib>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace cidstore {
namespace {
using nlohmann::json;

//n zero bytes
struct ZeroByteSource : ByteSource {
    explicit ZeroByteSource(uint64_t N) : n(N) {}
    ssize_t pread(void *Buf, size_t N, uint64_t Off) override {
        if (Off >= n) return 0;
        const size_t K = static_cast<size_t>(std::min<uint64_t>(N, n - Off));
        std::memset(Buf, 0, K); return static_cast<ssize_t>(K);
    }
    uint64_t size() const override { return n; }
    uint64_t n;
};

std::shared_ptr<ByteSource> OpenFile(const std::string &Path, std::string &Err)
{
    HostIO::Fd Fd = HostIO::Open(Path, O_RDONLY);
    if (Fd < 0) { Err = "cannot open " + Path; return nullptr; }
    HostIO::Stat St;
    if (HostIO::Fstat(Fd, St) != 0) { HostIO::Close(Fd); Err = "cannot stat " + Path; return nullptr; }
    return std::make_shared<FdByteSource>(Fd, St.size, true);
}

bool U64(const json &J, const char *K, uint64_t &V) { if (!J.contains(K) || !J[K].is_number_unsigned()) return false; V = J[K].get<uint64_t>(); return true; }
std::string Str(const json &J, const char *K) { return J.contains(K) && J[K].is_string() ? J[K].get<std::string>() : std::string(); }
}

bool ParseRecipe(const json &J, Recipe &O, std::string &Err)
{
    if (!J.is_object()) { Err = "a recipe is an object"; return false; }
    const std::string K = Str(J, "kind");
    if (!U64(J, "size", O.size)) { Err = "a recipe without its size"; return false; }
    O.file = Str(J, "file"); O.member = Str(J, "member"); O.src = Str(J, "src");
    if (K == "plain") { O.kind = Recipe::Plain; if (O.file.empty()) { Err = "a plain file without its path"; return false; } return true; }
    if (K == "zipmember") { O.kind = Recipe::ZipMember; if (O.src.empty() || O.member.empty()) { Err = "a zip member without its zip or its path"; return false; } return true; }
    if (K == "new") { O.kind = Recipe::New; if (O.size && (O.file.empty() || O.member.empty())) { Err = "new bytes without their tree or member"; return false; } return true; }
    if (K == "range") {
        O.kind = Recipe::Range;
        if (O.src.empty() || !U64(J, "a", O.a) || !U64(J, "b", O.b) || O.b < O.a || O.b - O.a != O.size) { Err = "a range that does not add up"; return false; }
        return true;
    }
    if (K == "patch") { O.kind = Recipe::Patch; if (O.src.empty() || O.file.empty() || O.member.empty()) { Err = "a patch without its base, tree or member"; return false; } return true; }
    if (K == "zpatch") {
        O.kind = Recipe::ZPatch;
        //its base: one file (src), or several joined in order as one prefix (srcs: a file merged from parts, renamed)
        if (J.contains("srcs") && J["srcs"].is_array()) for (const auto &S : J["srcs"]) { if (!S.is_string() || S.get<std::string>().empty()) { Err = "a zpatch's joined bases are CIDs"; return false; } O.srcs.push_back(S.get<std::string>()); }
        if (!O.srcs.empty() && (!O.src.empty() || O.srcs.size() < 2)) { Err = "a zpatch names one base (src) or two or more joined (srcs)"; return false; }
        if ((O.src.empty() && O.srcs.empty()) || O.file.empty() || O.member.empty()) { Err = "a zpatch without its base, tree or member"; return false; }

        return true;
    }
    if (K == "join") {   // a node's anchor (DECISION 27): its files' CIDs in order, joined
        O.kind = Recipe::Join;
        if (!J.contains("srcs") || !J["srcs"].is_array() || J["srcs"].empty()) { Err = "a join without its sources"; return false; }
        for (const auto &S : J["srcs"]) { if (!S.is_string() || S.get<std::string>().empty()) { Err = "a join's sources are CIDs"; return false; } O.srcs.push_back(S.get<std::string>()); }
        return true;
    }
    if (K == "pieces") {
        O.kind = Recipe::Pieces; O.add = Str(J, "add");
        if (!J.contains("pieces") || !J["pieces"].is_array()) { Err = "pieces without their list"; return false; }
        uint64_t Sum = 0;
        for (const auto &P : J["pieces"]) {
            Piece X;
            if (!P.is_array() || P.empty() || !P[0].is_string()) { Err = "a malformed piece"; return false; }
            const std::string H = P[0].get<std::string>();
            if ((H == "new" || H == "zero") && P.size() == 2 && P[1].is_number_unsigned()) { X.kind = H == "new" ? Piece::New : Piece::Zero; X.n = P[1].get<uint64_t>(); }
            else if (P.size() == 3 && P[1].is_number_unsigned() && P[2].is_number_unsigned()) { X.kind = Piece::Src; X.cid = H; X.a = P[1].get<uint64_t>(); X.b = P[2].get<uint64_t>(); if (X.b < X.a) { Err = "a piece backwards"; return false; } X.n = X.b - X.a; }
            else { Err = "a malformed piece"; return false; }
            if (X.n == 0) { Err = "an empty piece"; return false; }
            if (X.kind == Piece::New && O.add.empty()) { Err = "a new piece with no add member"; return false; }
            Sum += X.n; O.pieces.push_back(std::move(X));
        }
        if (Sum != O.size) { Err = "pieces that do not add up to the size"; return false; }
        if (O.file.empty() && !O.add.empty()) { Err = "pieces with an add member but no tree"; return false; }
        return true;
    }
    if (K == "coded") {
        O.kind = Recipe::Coded; O.plugin = Str(J, "plugin"); O.rec = Str(J, "rec");
        if (!O.rec.empty() && !O.member.empty()) { Err = "a coded file names its record as a member and as a CID"; return false; }
        uint64_t V = 0; U64(J, "version", V); O.version = static_cast<uint32_t>(V);
        if (O.plugin != "vmdesc" || O.version != 1)
        {   //a native plugin (src/plugins): built into this build, or the recipe is not this build's to make
            if (!plugins::Find(O.plugin, O.version)) { Err = "a coded file by plugin " + O.plugin + " " + std::to_string(V) + ", which this build does not have"; return false; }
            if (O.src.empty() || O.file.empty() || (O.member.empty() && O.rec.empty())) { Err = "a coded file without its content, tree or record"; return false; }
            if (J.contains("sides") && J["sides"].is_array()) for (const auto &S : J["sides"]) if (S.is_string()) O.sides.push_back(S.get<std::string>());
            if (O.sides.size() != plugins::Find(O.plugin, O.version)->nsides) { Err = "a coded file by " + O.plugin + " names " + std::to_string(O.sides.size()) + " side input(s); it reads " + std::to_string(plugins::Find(O.plugin, O.version)->nsides); return false; }
            return true;
        }
        if (J.contains("description")) O.description = J["description"].is_string() ? J["description"].get<std::string>() : J["description"].dump();
        else if (J.contains("desc") && J["desc"].is_string() && !J["desc"].get<std::string>().empty()) O.descMember = J["desc"].get<std::string>();
        else { Err = "a vmdesc coded file without its description"; return false; }
        if (O.src.empty() || O.file.empty() || (O.member.empty() && O.rec.empty())) { Err = "a coded file without its content, tree or record"; return false; }
        if (J.contains("sides") && J["sides"].is_array()) for (const auto &S : J["sides"]) if (S.is_string()) O.sides.push_back(S.get<std::string>());
        return true;
    }
    if (K == "view") {
        O.kind = Recipe::View;
        O.path = Str(J, "path");
        if (J.contains("description")) O.description = J["description"].is_string() ? J["description"].get<std::string>() : J["description"].dump();
        else if (J.contains("desc") && J["desc"].is_string() && !J["desc"].get<std::string>().empty()) O.descMember = J["desc"].get<std::string>();
        else { Err = "a view member without its description"; return false; }
        if (J.contains("srcs") && J["srcs"].is_array()) for (const auto &S : J["srcs"]) { if (!S.is_string() || S.get<std::string>().empty()) { Err = "a view member's joined sources are CIDs"; return false; } O.srcs.push_back(S.get<std::string>()); }
        if (!O.srcs.empty() && !O.src.empty()) { Err = "a view member names src or srcs, not both"; return false; }
        if ((O.src.empty() && O.srcs.empty()) || O.path.empty() || (!O.descMember.empty() && O.file.empty())) { Err = "a view member without what it views, its path or its tree"; return false; }
        if (J.contains("sides") && J["sides"].is_array()) for (const auto &S : J["sides"]) if (S.is_string()) O.sides.push_back(S.get<std::string>());
        return true;
    }
    Err = "a recipe of unknown kind '" + K + "'"; return false;
}

// ---- a store's recipes
uint64_t Table::lay(std::string_view Cid)
{
    if (const Range *X = range(Cid)) return X->cid;
    if (last != ~0ull && at(last) == Cid) return last;       // (a container's members name it one after another)
    if (used + 1 + Cid.size() > kBlock) { KeptHere Kept; text.emplace_back(new char[kBlock]); used = 0; }
    last = (text.size() - 1) * kBlock + used;
    char *P = text.back().get() + used;
    P[0] = static_cast<char>(static_cast<unsigned char>(Cid.size()));
    std::memcpy(P + 1, Cid.data(), Cid.size());
    used += 1 + Cid.size();
    return last;
}

const Table::Range *Table::range(std::string_view Cid) const
{
    if (find_.empty()) return nullptr;
    for (size_t K = std::hash<std::string_view>{}(Cid) & (find_.size() - 1); find_[K]; K = (K + 1) & (find_.size() - 1))
        if (const Range &X = rec(find_[K] - 1); at(X.cid) == Cid) return X.a > X.b ? nullptr : &X;
    return nullptr;
}

void Table::grow()
{
    std::vector<uint32_t> F(find_.empty() ? 1024 : find_.size() * 2, 0);
    for (size_t I = 0; I < n; ++I)
    {
        size_t K = std::hash<std::string_view>{}(at(rec(I).cid)) & (F.size() - 1);
        while (F[K]) K = (K + 1) & (F.size() - 1);
        F[K] = static_cast<uint32_t>(I + 1);
    }
    find_ = std::move(F);
}

void Table::put(const std::string &Cid, Recipe X)
{
    drop(Cid);
    // (a CID too long for its length's byte, or more ranges than a number holds: kept as any other recipe)
    if (X.kind != Recipe::Range || Cid.size() > 255 || X.src.size() > 255 || n >= 0xFFFFFFF0u)
    {
        KeptHere Kept;                                       // (added once, read from then on)
        Held H;
        bool Small = true;
        for (const Piece &P : X.pieces) if (P.cid.size() > 255) Small = false;
        if (Small)
        {
            H.parts.reserve(X.pieces.size());
            for (const Piece &P : X.pieces) H.parts.push_back({ P.kind == Piece::Src ? lay(P.cid) : 0, P.a, P.n, static_cast<uint8_t>(P.kind) });
            std::vector<Piece>().swap(X.pieces);
        }
        H.r = X;                                             // (copied: its strings from the same heap)
        rest.insert_or_assign(Cid, std::move(H));
        return;
    }
    if ((n + 1) * 2 > find_.size()) grow();
    size_t K = std::hash<std::string_view>{}(Cid) & (find_.size() - 1);
    for (; find_[K]; K = (K + 1) & (find_.size() - 1))
        if (Range &Was = rec(find_[K] - 1); at(Was.cid) == Cid) { Was.src = lay(X.src); Was.a = X.a; Was.b = X.b; ++live; return; }   // (one taken back, given again)
    Range R;
    R.src = lay(X.src);
    const uint64_t Src = last;
    R.cid = lay(Cid);
    last = Src;                                              // (the next member's container is this one's, not this member)
    R.a = X.a; R.b = X.b;
    if (n / kRanges == ranges.size()) { KeptHere Kept; ranges.emplace_back(new Range[kRanges]); }
    rec(n++) = R;
    find_[K] = static_cast<uint32_t>(n);
    ++live;
}

void Table::drop(const std::string &Cid)
{
    if (const Range *X = range(Cid)) { Range &W = const_cast<Range &>(*X); W.a = 1; W.b = 0; --live; }
    rest.erase(Cid);
}

uint64_t Store::sizeOf(const std::string &Cid) const
{
    if (const auto *X = R.range(Cid)) return X->b - X->a;
    const auto *H = R.held(Cid);
    return H ? H->r.size : 0;
}

std::shared_ptr<ZipIndex> Store::zip(const std::string &Key, std::shared_ptr<ByteSource> Src, std::string &Err)
{
    if (auto It = zips.find(Key); It != zips.end()) return It->second;
    auto Z = BuildZipIndex(std::move(Src), Key);
    if (!Z) { Err = Key + " is not a zip"; return nullptr; }
    zips[Key] = Z;
    return Z;
}

std::shared_ptr<ByteSource> Store::member(const std::string &Tree, const std::string &M, std::string &Err)
{
    auto Z = zips.count(Tree) ? zips[Tree] : nullptr;
    if (!Z) { auto F = OpenFile(Tree, Err); if (!F) return nullptr; Z = zip(Tree, F, Err); if (!Z) return nullptr; }
    const auto It = Z->byName.find(M);
    if (It == Z->byName.end() || It->second.isDir) { Err = Tree + " has no member " + M; return nullptr; }
    if (!It->second.stored) { Err = Tree + "'s " + M + " is compressed (a tree is a STORE zip)"; return nullptr; }
    const uint64_t D = ZipDataOffset(*Z, It->second);
    if (D == UINT64_MAX) { Err = Tree + "'s " + M + ": its local header does not read"; return nullptr; }
    return std::make_shared<SliceByteSource>(Z->src, D, It->second.size);
}

//The decoded zpatch files of a store, up to kZDisk bytes of scratch in all: the least recently read dropped first (its
//mapping let go: its space freed once no read holds it). Kept by RECIPE (its tree, member, base and size), never by the
//CID it claims: two recipes of one CID (a tree's wrong line among them) never serve each other's bytes. (A base put
//together for a decoder is kept by its CIDs: a store holds one recipe for a CID, and forgets all of this when it is given another.) Each file decoded
//once, under its own lock, so different files decode at the same time; a zpatch's base may be a zpatch file itself (a
//release chain: mono 8.1.0 over 7.4.0, 9.0 over 8.1.0): reading the base decodes it, on the same thread, under the
//base's own lock (a ring of recipes is refused before any decode).
struct Store::ZCache {
    struct Decoded { std::shared_ptr<void> keep; const uint8_t *p = nullptr; uint64_t n = 0; };
    std::mutex mu;
    std::map<std::string, std::shared_ptr<std::mutex>> locks;
    std::list<std::pair<std::string, std::shared_ptr<const Decoded>>> order;   // most recently read first
    std::map<std::string, decltype(order)::iterator> at;
    uint64_t bytes = 0;
    std::shared_ptr<std::mutex> lockFor(const std::string &K) {
        std::lock_guard<std::mutex> G(mu);
        auto &L = locks[K];
        if (!L) L = std::make_shared<std::mutex>();
        return L;
    }
    std::shared_ptr<const Decoded> find(const std::string &K) {
        std::lock_guard<std::mutex> G(mu);
        const auto It = at.find(K);
        if (It == at.end()) return nullptr;
        order.splice(order.begin(), order, It->second);
        return It->second->second;
    }
    uint64_t decodes = 0;                                                      // (Store::decodedFiles)
    uint64_t most = kZDisk;                                                    // (Store::keepDecoded)
    void keep(const std::string &K, std::shared_ptr<const Decoded> V) {
        { std::lock_guard<std::mutex> G(mu); ++decodes; }
        put(K, std::move(V));
    }
    void put(const std::string &K, std::shared_ptr<const Decoded> V) {
        std::lock_guard<std::mutex> G(mu);
        if (at.count(K)) return;
        bytes += V->n;
        order.emplace_front(K, std::move(V)); at[K] = order.begin();
        trim();
    }
    void trim() {                                                              // (mu held)
        while (bytes > most && order.size() > 1) { bytes -= order.back().second->n; at.erase(order.back().first); order.pop_back(); }
    }
};

namespace {
//Where decoded zpatch files go: VIDYAGODFS_SCRATCH, else $XDG_CACHE_HOME/vidyagodfs, else ~/.cache/vidyagodfs (the SSD
//on every machine we have). Each file is unlinked as soon as it is made: its space lives only while it is mapped.
std::string ScratchDir() { return vgdelta::ScratchDir(); }

//Bytes made into a sink: an unlinked scratch file, mapped when done (POSIX), else memory (Windows: no map path here).
struct Sink {
#ifndef _WIN32
    int fd = -1; uint64_t n = 0;
    bool open(std::string &Why) {
        const std::string Dir = ScratchDir();
        std::string T = Dir + "/zpatch-XXXXXX";
        fd = ::mkstemp(T.data());
        if (fd < 0) { Why = "no scratch file can be made in " + Dir + ": " + std::strerror(errno); return false; }
        ::unlink(T.c_str());
        return true;
    }
    bool write(const void *P, size_t K, std::string &Why) {
        for (size_t At = 0; At < K;)
        {
            const ssize_t W = ::pwrite(fd, static_cast<const uint8_t *>(P) + At, K - At, static_cast<off_t>(n + At));
            if (W <= 0) { Why = std::string("its scratch file cannot be written: ") + std::strerror(errno); return false; }
            At += static_cast<size_t>(W);
        }
        n += K; return true;
    }
    std::shared_ptr<const Store::ZCache::Decoded> done(std::string &Why) {
        auto V = std::make_shared<Store::ZCache::Decoded>();
        if (n == 0) { ::close(fd); fd = -1; return V; }
        void *M = ::mmap(nullptr, static_cast<size_t>(n), PROT_READ, MAP_SHARED, fd, 0);
        ::close(fd); fd = -1;
        if (M == MAP_FAILED) { Why = std::string("its scratch file does not map: ") + std::strerror(errno); return nullptr; }
        const uint64_t N = n;
        V->keep = std::shared_ptr<void>(M, [N](void *X) { ::munmap(X, static_cast<size_t>(N)); });
        V->p = static_cast<const uint8_t *>(M); V->n = n;
        return V;
    }
    ~Sink() { if (fd >= 0) ::close(fd); }
#else
    std::shared_ptr<std::vector<uint8_t>> d = std::make_shared<std::vector<uint8_t>>(); uint64_t n = 0;
    bool open(std::string &) { return true; }
    bool write(const void *P, size_t K, std::string &) { const auto *B = static_cast<const uint8_t *>(P); d->insert(d->end(), B, B + K); n += K; return true; }
    std::shared_ptr<const Store::ZCache::Decoded> done(std::string &) { auto V = std::make_shared<Store::ZCache::Decoded>(); V->keep = d; V->p = d->data(); V->n = n; return V; }
#endif
};

std::atomic<uint64_t> DecodedB{ 0 }, FlattenedB{ 0 };     // (Store::decodedBytes, flattenedBytes)

struct ZPatchSource;
//A decoder wants what it reads flat. Where a source is not (made of pieces, or of a container's parts), its bytes are put
//together for it: in memory up to kFlatInMemory, for as long as the decode takes; a larger one in a scratch file, kept in
//the store's cache under its name, for the next file patched over the same. (2 January 2027: every one was written to a
//scratch file of its own at each decode, and let go after it.)
constexpr uint64_t kFlatInMemory = 32ull << 20, kFlatAll = 256ull << 20;   // (one; all of the process at once: a chain read cold holds one a link)
std::atomic<uint64_t> FlatHeld{ 0 };
const uint8_t *FlatOf(const std::shared_ptr<ByteSource> &S, std::shared_ptr<void> &Keep, const std::shared_ptr<Store::ZCache> &Cache, const std::string &Name);

//A zpatch file: one zstd frame over its base's whole bytes as prefix, streamed into a scratch file when first read (and
//again after the cache let it go), its base read where it is mapped (or spilled once). Refused unless the member is
//exactly one frame that decodes to exactly the file's size.
//A patched text file (unified, its base and patch at most 16 MiB each): made when it is first read, into a scratch file
//of the same cache as the zpatch files, and again after the cache let it go. (2 January 2027: it was made when it was
//opened and kept as long as its store: a store of a whole package's versions would hold every version of every such file.)
struct PatchSource : ByteSource {
    std::string key; uint64_t sz; std::shared_ptr<ByteSource> base, patch; std::shared_ptr<Store::ZCache> cache;
    // (wrong: its recipe makes no such file, whoever reads it and whenever: refused from then on. A read or a scratch
    // file that failed, a full disk, is no such thing: tried again at the next read. told: said once)
    std::atomic<bool> wrong{ false }, told{ false };
    std::string why;                                         // (why it is wrong: set before wrong is)
    PatchSource(std::string K, uint64_t S, std::shared_ptr<ByteSource> B, std::shared_ptr<ByteSource> P, std::shared_ptr<Store::ZCache> Z)
        : key(std::move(K)), sz(S), base(std::move(B)), patch(std::move(P)), cache(std::move(Z)) {}
    uint64_t size() const override { return sz; }
    std::shared_ptr<const Store::ZCache::Decoded> bytes() {
        if (wrong) return nullptr;
        if (auto V = cache->find(key)) return V;
        const auto L = cache->lockFor(key);
        std::lock_guard<std::mutex> G(*L);
        if (wrong) return nullptr;
        if (auto V = cache->find(key)) return V;
        std::string Why;
        bool Forever = false;
        auto V = decode(Why, Forever);
        if (!V)
        {
            if (Forever) { why = Why; wrong = true; }
            if (!told.exchange(true)) fprintf(stderr, "vidyagodfs: a patched file (%s) does not read: %s\n", key.c_str(), Why.c_str());
            return nullptr;
        }
        DecodedB += sz;
        cache->keep(key, V);
        return V;
    }
    std::shared_ptr<const Store::ZCache::Decoded> decode(std::string &Why, bool &Forever) {
        std::string Old(static_cast<size_t>(base->size()), '\0'), P(static_cast<size_t>(patch->size()), '\0'), New;
        if ((!Old.empty() && !base->preadAll(Old.data(), Old.size(), 0)) || (!P.empty() && !patch->preadAll(P.data(), P.size(), 0))) { Why = "a patch or its base does not read"; return nullptr; }
        if (!vgtree::ApplyPatch(Old, P, New, Why)) { Forever = true; return nullptr; }
        if (New.size() != sz) { Forever = true; Why = "it is made " + std::to_string(New.size()) + " bytes, its recipe says " + std::to_string(sz); return nullptr; }
        Sink Out;
        if (!Out.open(Why) || !Out.write(New.data(), New.size(), Why)) return nullptr;
        return Out.done(Why);
    }
    ssize_t pread(void *Buf, size_t N, uint64_t Off) override {
        if (Off >= sz || N == 0) return 0;
        const auto V = bytes();
        if (!V) return -EIO;
        const size_t K = static_cast<size_t>(std::min<uint64_t>(N, sz - Off));
        std::memcpy(Buf, V->p + Off, K);
        return static_cast<ssize_t>(K);
    }
};

struct ZPatchSource : ByteSource {
    std::string key, bases; uint64_t sz; std::shared_ptr<ByteSource> base, patch; std::shared_ptr<Store::ZCache> cache;   // (bases: their CIDs)
    // (wrong: its recipe makes no such file, whoever reads it and whenever: refused from then on. A read or a scratch
    // file that failed, a full disk, is no such thing: tried again at the next read. told: said once)
    std::atomic<bool> wrong{ false }, told{ false };
    std::string why;                                         // (why it is wrong: set before wrong is)
    ZPatchSource(std::string K, std::string Bs, uint64_t S, std::shared_ptr<ByteSource> B, std::shared_ptr<ByteSource> P, std::shared_ptr<Store::ZCache> Z)
        : key(std::move(K)), bases(std::move(Bs)), sz(S), base(std::move(B)), patch(std::move(P)), cache(std::move(Z)) {}
    uint64_t size() const override { return sz; }
    std::shared_ptr<const Store::ZCache::Decoded> bytes() {
        if (wrong) return nullptr;
        if (auto V = cache->find(key)) return V;
        const auto L = cache->lockFor(key);
        std::lock_guard<std::mutex> G(*L);
        if (wrong) return nullptr;
        if (auto V = cache->find(key)) return V;
        std::string Why;
        bool Forever = false;
        auto V = decode(Why, Forever);
        if (!V)
        {
            if (Forever) { why = Why; wrong = true; }
            if (!told.exchange(true)) fprintf(stderr, "vidyagodfs: a zpatch file (%s) does not decode: %s\n", key.c_str(), Why.c_str());
            return nullptr;
        }
        DecodedB += sz;
        cache->keep(key, V);
        return V;
    }
    //decoded straight into its scratch file, sized to the file and mapped writable
    std::shared_ptr<const Store::ZCache::Decoded> decode(std::string &Why, bool &Forever) {
        std::shared_ptr<void> KeepBase;
        const uint8_t *B = base->size() ? FlatOf(base, KeepBase, cache, "base" + bases) : nullptr;
        if (base->size() && !B) { Why = "its base does not read"; return nullptr; }
        auto V = std::make_shared<Store::ZCache::Decoded>();
        uint8_t *Dst = nullptr;
#ifndef _WIN32
        const std::string Dir = ScratchDir();
        std::string T = Dir + "/zpatch-XXXXXX";
        const int Fd = ::mkstemp(T.data());
        if (Fd < 0) { Why = "no scratch file can be made in " + Dir + ": " + std::strerror(errno); return nullptr; }
        ::unlink(T.c_str());
        struct Close { int fd; ~Close() { ::close(fd); } } Cl{ Fd };
        if (sz)
        {
            if (::ftruncate(Fd, static_cast<off_t>(sz)) != 0) { Why = std::string("its scratch file cannot grow: ") + std::strerror(errno); return nullptr; }
            void *M = ::mmap(nullptr, static_cast<size_t>(sz), PROT_READ | PROT_WRITE, MAP_SHARED, Fd, 0);
            if (M == MAP_FAILED) { Why = std::string("its scratch file does not map: ") + std::strerror(errno); return nullptr; }
            const uint64_t N = sz;
            V->keep = std::shared_ptr<void>(M, [N](void *X) { ::munmap(X, static_cast<size_t>(N)); });
            Dst = static_cast<uint8_t *>(M);
        }
#else
        auto Mem = std::make_shared<std::vector<uint8_t>>(static_cast<size_t>(sz));
        V->keep = Mem; Dst = Mem->data();
#endif
        V->p = Dst; V->n = sz;
        //one shot, its member flat too (where the tree is mapped, else spilled once): the whole file is the output buffer,
        //so the decoder keeps no window of its own (streaming would hold up to the whole file in memory)
        std::shared_ptr<void> KeepPatch;
        const uint8_t *P = patch->size() ? FlatOf(patch, KeepPatch, cache, "member" + key) : nullptr;
        if (!P) { Why = "its member does not read"; return nullptr; }
        const size_t Frame = ZSTD_findFrameCompressedSize(P, static_cast<size_t>(patch->size()));
        if (ZSTD_isError(Frame) || Frame != patch->size()) { Forever = true; Why = ZSTD_isError(Frame) ? ZSTD_getErrorName(Frame) : "bytes after its frame"; return nullptr; }
        ZSTD_DCtx *D = ZSTD_createDCtx();
        if (!D) { Why = "no zstd context"; return nullptr; }
        struct Free { ZSTD_DCtx *d; ~Free() { ZSTD_freeDCtx(d); } } F{ D };
        if (ZSTD_isError(ZSTD_DCtx_setParameter(D, ZSTD_d_windowLogMax, 31)) || ZSTD_isError(ZSTD_DCtx_refPrefix(D, B, static_cast<size_t>(base->size()))))
        { Why = "its base cannot be its prefix"; return nullptr; }
        uint8_t Spare = 0;                                    // (a file of no bytes: somewhere to point the output)
        const size_t N = ZSTD_decompressDCtx(D, Dst ? Dst : &Spare, static_cast<size_t>(sz), P, static_cast<size_t>(patch->size()));
        if (ZSTD_isError(N)) { Forever = ZSTD_getErrorCode(N) != ZSTD_error_memory_allocation; Why = ZSTD_getErrorName(N); return nullptr; }                   // (longer than its file: no room)
        if (N != sz) { Forever = true; Why = "it decodes to " + std::to_string(N) + " bytes, its file is " + std::to_string(sz); return nullptr; }
#ifndef _WIN32
        if (sz) ::mprotect(Dst, static_cast<size_t>(sz), PROT_READ);
#endif
        return V;
    }
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        if (off >= sz || n == 0) return 0;
        const auto V = bytes();
        if (!V) return -EIO;
        const size_t K = static_cast<size_t>(std::min<uint64_t>(n, sz - off));
        std::memcpy(buf, V->p + off, K);
        return static_cast<ssize_t>(K);
    }
};

//A source's bytes flat: where they are mapped already (a mapped file, a slice of one, a decoded zpatch file), else
//spilled once to a scratch file and mapped. nullptr when they do not read.
const uint8_t *FlatOf(const std::shared_ptr<ByteSource> &S, std::shared_ptr<void> &Keep, const std::shared_ptr<Store::ZCache> &Cache, const std::string &Name)
{
    if (auto M = std::dynamic_pointer_cast<MmapByteSource>(S); M && M->p && M->n == S->size()) { Keep = M; return M->p; }
    if (auto Sl = std::dynamic_pointer_cast<SliceByteSource>(S))
        if (auto M = std::dynamic_pointer_cast<MmapByteSource>(Sl->src); M && M->p && Sl->off + Sl->len <= M->n) { Keep = M; return M->p + Sl->off; }
    if (auto Z = std::dynamic_pointer_cast<PatchSource>(S)) { auto V = Z->bytes(); if (!V) return nullptr; Keep = std::const_pointer_cast<Store::ZCache::Decoded>(V); return V->p; }
    if (auto Z = std::dynamic_pointer_cast<ZPatchSource>(S)) { auto V = Z->bytes(); if (!V) return nullptr; Keep = std::const_pointer_cast<Store::ZCache::Decoded>(V); return V->p; }
    if (const uint64_t N = S->size(); N <= kFlatInMemory)
    {
        if (FlatHeld.fetch_add(N) + N <= kFlatAll)
        {
            const auto M = std::shared_ptr<std::vector<uint8_t>>(new std::vector<uint8_t>, [N](std::vector<uint8_t> *X) { delete X; FlatHeld -= N; });
            M->resize(static_cast<size_t>(N));
            if (!M->empty() && !S->preadAll(M->data(), M->size(), 0)) return nullptr;
            Keep = M;
            return M->data();
        }
        FlatHeld -= N;
    }
    const auto L = Cache->lockFor(Name);
    std::lock_guard<std::mutex> G(*L);
    if (auto V = Cache->find(Name)) { Keep = std::const_pointer_cast<Store::ZCache::Decoded>(V); return V->p; }
    Sink Out; std::string Why;
    if (!Out.open(Why)) return nullptr;
    std::vector<uint8_t> B(8u << 20);
    for (uint64_t At = 0; At < S->size();)
    {
        const size_t K = static_cast<size_t>(std::min<uint64_t>(B.size(), S->size() - At));
        if (!S->preadAll(B.data(), K, At) || !Out.write(B.data(), K, Why)) return nullptr;
        At += K;
    }
    auto V = Out.done(Why);
    if (!V) return nullptr;
    FlattenedB += V->n;
#ifndef _WIN32
    Cache->put(Name, V);                                     // (Windows: a sink there is memory, let go after the decode)
#endif
    Keep = std::const_pointer_cast<Store::ZCache::Decoded>(V);
    return V->p;
}
} // namespace

bool Store::coded(const std::string &Cid, std::string &Plugin, uint32_t &Version, std::vector<std::string> &Sides,
                  std::shared_ptr<ByteSource> &Content, std::shared_ptr<ByteSource> &Record, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    const auto *H = R.held(Cid);
    if (!H || H->r.kind != Recipe::Coded || H->r.plugin == "vmdesc") return false;
    const Recipe X = H->r;
    Content = get(X.src, Err);
    if (!Content) return false;
    Record = X.rec.empty() ? member(X.file, X.member, Err) : get(X.rec, Err);
    if (!Record) return false;
    Plugin = X.plugin; Version = X.version; Sides = X.sides;
    return true;
}

std::shared_ptr<ByteSource> Store::get(const std::string &Cid, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    if (auto It = made.find(Cid); It != made.end()) return It->second;
    if (making.count(Cid)) { Err = "the recipes of " + Cid + " go round in a ring"; return nullptr; }
    if (making.size() >= static_cast<size_t>(kMaxDepth)) { Err = Cid + " is made through more than " + std::to_string(kMaxDepth) + " recipes"; return nullptr; }
    making.insert(Cid);
    auto S = make(Cid, Err);
    making.erase(Cid);
    if (S && S->size() != sizeOf(Cid)) { Err = Cid + " is made " + std::to_string(S->size()) + " bytes, its recipe says " + std::to_string(sizeOf(Cid)); S = nullptr; }
    // (a range is as cheap to make as to keep: a package's archives are millions of them, each asked for once)
    if (S && !R.range(Cid)) made[Cid] = S;
    return S;
}

std::shared_ptr<Store::ZCache> Store::decoded()
{
    if (!zcache) { zcache = std::make_shared<ZCache>(); zcache->most = zmost; }
    return zcache;
}

bool Store::refused(const std::string &Cid, std::string &Why)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    const auto It = made.find(Cid);
    const auto *P = It == made.end() ? nullptr : dynamic_cast<const PatchSource *>(It->second.get());
    if (!P || !P->wrong) return false;
    Why = P->why;
    return true;
}

uint64_t Store::decodedBytes() { return DecodedB.load(); }
uint64_t Store::flattenedBytes() { return FlattenedB.load(); }
uint64_t Store::decodedFiles()
{
    std::lock_guard<std::recursive_mutex> G(mu);
    if (!zcache) return 0;
    std::lock_guard<std::mutex> Z(zcache->mu);
    return zcache->decodes;
}

void Store::keepDecoded(uint64_t Most)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    zmost = Most;
    if (!zcache) return;
    std::lock_guard<std::mutex> Z(zcache->mu);
    zcache->most = Most; zcache->trim();
}

void Store::drop(const std::string &Cid)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    R.drop(Cid);
    made.erase(Cid);
}


namespace {
//A file made of parts of other files (pieces, a range, a join of an anchor), composed down to the files that really hold
//bytes (DECISION 27, PLAN_REBUILD 4d): a part whose source is itself composed, a slice or a join is replaced by that
//source's own parts for the bytes it covers, so a file a thousand versions deep is one list of leaves. A read is a binary
//search and the leaves' reads: depth costs nothing.
struct Composed : ByteSource {
    struct Part { std::shared_ptr<ByteSource> leaf; uint64_t at = 0, len = 0, out = 0; };
    std::vector<Part> parts;
    uint64_t total = 0;
    void push(const std::shared_ptr<ByteSource> &L, uint64_t At, uint64_t N) {
        if (!N) return;
        if (!parts.empty() && parts.back().leaf == L && parts.back().at + parts.back().len == At) { parts.back().len += N; total += N; return; }
        parts.push_back({ L, At, N, total });
        total += N;
    }
    void add(const std::shared_ptr<ByteSource> &S, uint64_t A, uint64_t N) {
        if (!N) return;
        if (auto *F = dynamic_cast<Composed *>(S.get())) {
            size_t K = static_cast<size_t>(std::upper_bound(F->parts.begin(), F->parts.end(), A, [](uint64_t V, const Part &P) { return V < P.out; }) - F->parts.begin());
            if (K) --K;
            while (N && K < F->parts.size()) {
                const Part &P = F->parts[K];
                const uint64_t In = A - P.out, Take = std::min<uint64_t>(N, P.len - In);
                push(P.leaf, P.at + In, Take);
                A += Take; N -= Take; ++K;
            }
            return;
        }
        if (auto *Sl = dynamic_cast<SliceByteSource *>(S.get())) { add(Sl->src, Sl->off + A, N); return; }
        if (auto *Cc = dynamic_cast<ConcatByteSource *>(S.get())) {
            size_t K = static_cast<size_t>(std::upper_bound(Cc->parts.begin(), Cc->parts.end(), A, [](uint64_t V, const ConcatByteSource::Part &P) { return V < P.start; }) - Cc->parts.begin());
            if (K) --K;
            while (N && K < Cc->parts.size()) {
                const auto &P = Cc->parts[K];
                if (A < P.start || A >= P.start + P.len) { ++K; continue; }
                const uint64_t In = A - P.start, Take = std::min<uint64_t>(N, P.len - In);
                add(P.src, In, Take);
                A += Take; N -= Take; ++K;
            }
            return;
        }
        push(S, A, N);
    }
    ssize_t pread(void *buf, size_t n, uint64_t off) override {
        if (off >= total) return 0;
        size_t done = 0;
        size_t K = static_cast<size_t>(std::upper_bound(parts.begin(), parts.end(), off, [](uint64_t V, const Part &P) { return V < P.out; }) - parts.begin());
        if (K) --K;
        while (done < n && K < parts.size() && off + done < total) {
            const Part &P = parts[K];
            const uint64_t In = off + done - P.out;
            if (In >= P.len) { ++K; continue; }
            const size_t Want = static_cast<size_t>(std::min<uint64_t>(n - done, P.len - In));
            const ssize_t R = P.leaf->pread(static_cast<uint8_t *>(buf) + done, Want, P.at + In);
            if (R <= 0) return done ? static_cast<ssize_t>(done) : R;
            done += static_cast<size_t>(R);
            if (static_cast<size_t>(R) < Want) break;
        }
        return static_cast<ssize_t>(done);
    }
    uint64_t size() const override { return total; }
};
} // namespace

size_t Store::PartsOf(const std::string &Cid, std::string &Err)
{
    auto S = get(Cid, Err);
    const auto *C = dynamic_cast<const Composed *>(S.get());
    return C ? C->parts.size() : 0;
}

std::shared_ptr<ByteSource> Store::make(const std::string &Cid, std::string &Err)
{
    if (const auto *Rg = R.range(Cid))
    {
        const std::string Src = R.cid(Rg->src);
        const uint64_t A = Rg->a, B = Rg->b;
        auto S = get(Src, Err); if (!S) return nullptr;
        if (B > S->size()) { Err = "a range past the end of " + Src; return nullptr; }
        auto C = std::make_shared<Composed>();
        C->add(S, A, B - A);
        return C;
    }
    const auto *H = R.held(Cid);
    if (!H) { Err = "no recipe makes " + Cid; return nullptr; }
    const Recipe &X = H->r;
    switch (X.kind) {
    case Recipe::Plain: return OpenFile(X.file, Err);
    case Recipe::ZipMember: {
        auto C = get(X.src, Err); if (!C) return nullptr;
        auto Z = zip("cid:" + X.src, C, Err); if (!Z) return nullptr;
        const auto E = Z->byName.find(X.member);
        if (E == Z->byName.end() || E->second.isDir) { Err = "the zip " + X.src + " has no member " + X.member; return nullptr; }
        if (!E->second.stored) { Err = "the zip " + X.src + "'s " + X.member + " is deflated: make its zip a tree first"; return nullptr; }
        const uint64_t D = ZipDataOffset(*Z, E->second);
        if (D == UINT64_MAX) { Err = "the zip " + X.src + "'s " + X.member + ": its local header does not read"; return nullptr; }
        return std::make_shared<SliceByteSource>(Z->src, D, E->second.size);
    }
    case Recipe::New: {
        if (X.size == 0) return std::make_shared<MemByteSource>(std::vector<uint8_t>());
        auto M = member(X.file, X.member, Err); if (!M) return nullptr;
        return vgtree::SeekableZstdSource(M, Err);
    }
    case Recipe::Range: {
        auto S = get(X.src, Err); if (!S) return nullptr;
        if (X.b > S->size()) { Err = "a range past the end of " + X.src; return nullptr; }
        auto C = std::make_shared<Composed>();
        C->add(S, X.a, X.b - X.a);
        return C;
    }
    case Recipe::Join: {   // a node's anchor: its files one after another (kept lazy: a piece takes only what it covers)
        std::vector<std::shared_ptr<ByteSource>> Parts;
        for (const std::string &C2 : X.srcs) { auto S = get(C2, Err); if (!S) return nullptr; Parts.push_back(std::move(S)); }
        return std::make_shared<ConcatByteSource>(Parts);
    }
    case Recipe::Pieces: {
        std::shared_ptr<ByteSource> Add;
        if (!X.add.empty()) { auto M = member(X.file, X.add, Err); if (!M) return nullptr; Add = vgtree::SeekableZstdSource(M, Err); if (!Add) return nullptr; }
        auto C = std::make_shared<Composed>();
        uint64_t AddAt = 0;
        const auto Take = [&](uint8_t Kind, const std::string &Src, uint64_t A, uint64_t N) {
            if (Kind == Piece::Zero) { C->push(std::make_shared<ZeroByteSource>(N), 0, N); return true; }
            if (Kind == Piece::New)
            {
                if (!Add || N > Add->size() || AddAt > Add->size() - N) { Err = "pieces read past their add member"; return false; }
                C->add(Add, AddAt, N); AddAt += N;
                return true;
            }
            auto S = get(Src, Err);
            if (!S) return false;
            if (N > S->size() || A > S->size() - N) { Err = "a piece past the end of " + Src; return false; }
            C->add(S, A, N);
            return true;
        };
        for (const Table::Part &P : H->parts) if (!Take(P.kind, P.kind == Piece::Src ? R.cid(P.cid) : std::string(), P.a, P.n)) return nullptr;
        for (const Piece &P : X.pieces) if (!Take(P.kind, P.cid, P.a, P.n)) return nullptr;   // (one with a name too long to lay: kept as it was read)
        if (Add && AddAt != Add->size()) { Err = "pieces that leave bytes of their add member unread"; return nullptr; }
        return C;
    }
    case Recipe::Patch: {
        auto B = get(X.src, Err); if (!B) return nullptr;
        auto M = member(X.file, X.member, Err); if (!M) return nullptr;
        if (B->size() > (16u << 20) || M->size() > (16u << 20)) { Err = "a patch or its base over 16 MiB"; return nullptr; }
        const std::string Key = "patch" + std::string(1, '\0') + X.file + std::string(1, '\0') + X.member + std::string(1, '\0') + X.src + std::string(1, '\0') + std::to_string(X.size);
        return std::make_shared<PatchSource>(Key, X.size, std::move(B), std::move(M), decoded());
    }
    case Recipe::Coded: {
        auto C = get(X.src, Err); if (!C) return nullptr;
        auto Rec = X.rec.empty() ? member(X.file, X.member, Err) : get(X.rec, Err); if (!Rec) return nullptr;
        if (X.plugin != "vmdesc")                                       // a native plugin rebuilds it from content + record
        {
            const vg_plugin *P = plugins::Find(X.plugin, X.version);
            if (!P) { Err = "no plugin " + X.plugin + " " + std::to_string(X.version) + " in this build"; return nullptr; }
            std::vector<std::shared_ptr<ByteSource>> Sides;
            for (const std::string &S : X.sides) { auto V = get(S, Err); if (!V) return nullptr; Sides.push_back(std::move(V)); }
            return plugins::CodedSource(*P, C, Rec, Err, std::move(Sides));
        }
        std::vector<std::shared_ptr<ByteSource>> Sides;
        for (const std::string &S : X.sides) { auto V = get(S, Err); if (!V) return nullptr; Sides.push_back(std::move(V)); }
        std::string Text;
        if (!descText(X, Text, Err)) return nullptr;
        coding::Description D;
        if (!coding::Read(Text, D, Err)) { Err = "its description does not read: " + Err; return nullptr; }
        const auto Bytes = coding::Serialize(D);
        auto Desc = std::make_shared<MemByteSource>(Bytes);
        return coding::CodedByteSource::Create(Desc, Rec, C, X.size, Err, Sides);
    }
    case Recipe::View: return viewMember(X, Err);
    case Recipe::ZPatch: {
        std::shared_ptr<ByteSource> B;
        if (X.srcs.empty()) { B = get(X.src, Err); if (!B) return nullptr; }
        else
        {   //several bases joined in order: one prefix the frame was compressed over
            std::vector<std::shared_ptr<ByteSource>> Parts;
            for (const std::string &S : X.srcs) { auto P = get(S, Err); if (!P) return nullptr; Parts.push_back(std::move(P)); }
            B = std::make_shared<ConcatByteSource>(Parts);
        }
        auto M = member(X.file, X.member, Err); if (!M) return nullptr;
        if (vgtree::IsSeekZPatch(*M)) return vgtree::SeekZPatchSource(std::move(B), std::move(M), X.size, Err);   // (gen 10: frame by frame)
        if (B->size() > kZPatchBaseMax) { Err = "a zpatch over a base of more than 2 GiB (zstd's window)"; return nullptr; }
        if (M->size() > ZSTD_compressBound(static_cast<size_t>(X.size))) { Err = "a zpatch member bigger than its file could need"; return nullptr; }
        {   //its frame's header reads, and a size it states is the file's (a wrong line refused before it is ever decoded);
            //a frame that states none (a streaming compressor's) is held to the file's size when decoded
            uint8_t H[18] = {};                                          // (ZSTD_FRAMEHEADERSIZE_MAX: a frame header is at most 18 bytes)
            const size_t Hn = static_cast<size_t>(std::min<uint64_t>(sizeof H, M->size()));
            if (!M->preadAll(H, Hn, 0)) { Err = "its zpatch member does not read"; return nullptr; }
            const unsigned long long Fs = ZSTD_getFrameContentSize(H, Hn);
            if (Fs == ZSTD_CONTENTSIZE_ERROR) { Err = "a zpatch member that is no zstd frame"; return nullptr; }
            if (Fs != ZSTD_CONTENTSIZE_UNKNOWN && Fs != X.size) { Err = "a zpatch frame that says another size than its file's"; return nullptr; }
        }
        std::string Bases = X.src; for (const std::string &S : X.srcs) Bases += "+" + S;
        const std::string Key = X.file + std::string(1, '\0') + X.member + std::string(1, '\0') + Bases + std::string(1, '\0') + std::to_string(X.size);
        return std::make_shared<ZPatchSource>(Key, Bases, X.size, std::move(B), std::move(M), decoded());
    }
    }
    Err = "an unknown recipe"; return nullptr;
}

bool Store::descText(const Recipe &X, std::string &Text, std::string &Err)
{
    Text = X.description;
    if (!Text.empty() || X.descMember.empty()) return true;
    const std::string K = X.file + std::string(1, '\0') + X.descMember;
    if (auto It = descs.find(K); It != descs.end()) { Text = It->second; return true; }
    auto Dm = member(X.file, X.descMember, Err); if (!Dm) return false;
    if (Dm->size() > (64u << 20)) { Err = "a description over 64 MiB"; return false; }
    Text.assign(static_cast<size_t>(Dm->size()), '\0');
    if (!Text.empty() && !Dm->preadAll(Text.data(), Text.size(), 0)) { Err = "its description does not read"; return false; }
    descs[K] = Text;
    return true;
}

struct Store::Viewed { std::shared_ptr<ByteSource> src; std::map<std::string, coding::ViewEntry> byPath; };

std::shared_ptr<ByteSource> Store::viewMember(const Recipe &X, std::string &Err)
{
    std::string Text;
    if (!descText(X, Text, Err)) return nullptr;
    std::string Key = X.src;
    for (const std::string &S : X.srcs) Key += "+" + S;
    for (const std::string &S : X.sides) Key += "," + S;
    Key += std::string(1, '\0') + Text;
    std::shared_ptr<Viewed> V;
    if (auto It = views.find(Key); It != views.end()) V = It->second;
    else
    {
        std::shared_ptr<ByteSource> C;
        if (X.srcs.empty()) { C = get(X.src, Err); if (!C) return nullptr; }
        else
        {   //several files joined in order (a disc's tracks: the view's content is all of them)
            std::vector<std::shared_ptr<ByteSource>> Parts;
            for (const std::string &S : X.srcs) { auto B = get(S, Err); if (!B) return nullptr; Parts.push_back(std::move(B)); }
            C = Parts.size() == 1 ? Parts[0] : std::make_shared<ConcatByteSource>(Parts);
        }
        std::vector<std::shared_ptr<ByteSource>> Sides;
        for (const std::string &S : X.sides) { auto B = get(S, Err); if (!B) return nullptr; Sides.push_back(std::move(B)); }
        coding::Description D;
        if (!coding::Read(Text, D, Err)) { Err = "its description does not read: " + Err; return nullptr; }
        if (!D.view) { Err = "its description is no VIEW"; return nullptr; }
        const size_t Reads = D.sides ? D.sides - 1u : 0u;   // (side 0 is the viewed file itself)
        if (Sides.size() != Reads) { Err = "its description reads " + std::to_string(Reads) + " side input(s), the recipe names " + std::to_string(Sides.size()); return nullptr; }
        std::vector<coding::ViewEntry> Es;
        if (!coding::RunView(D, *C, Es, Err, 1ull << 32, Sides)) { if (Err.empty()) Err = "its view does not run"; return nullptr; }
        V = std::make_shared<Viewed>();
        V->src = std::move(C);
        //only the members it writes bytes into are kept (the others are ranges of the viewed file: the cache makes them so)
        for (auto &E : Es)
            if (!E.dir && std::any_of(E.fromData.begin(), E.fromData.end(), [](bool B) { return B; })) { const std::string P = E.path; V->byPath.emplace(P, std::move(E)); }
        views[Key] = V;
    }
    const auto E = V->byPath.find(X.path);
    if (E == V->byPath.end()) { Err = "its view writes no " + X.path; return nullptr; }
    return coding::ViewFileBytes(E->second, V->src);
}

} // namespace cidstore
