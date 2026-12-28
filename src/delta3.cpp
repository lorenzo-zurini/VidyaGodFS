// delta3.cpp - the gen 10 delta, version 3 (delta3.h)
#include "vgthreads.h"
#include "delta3.h"
#include "keptheap.h"
#include <functional>
#include <condition_variable>
#include <chrono>
#include <deque>
#include <string_view>
#include "plugins/sha256.h"
#include <thread>
#include <atomic>

#include "hostio.h"
#include "pluginsource.h"
#include "treelayer.h"
#include "ziplayer.h"

#include <zstd.h>

#ifndef _WIN32
#include <pthread.h>
#include <sys/resource.h>
#endif

#include <algorithm>
#include <cstring>
#include <set>
#include <unordered_map>

namespace delta3 {
namespace {

// ---------------------------------------------------------------------------------------------------------- text
bool Num(const std::string &S, uint64_t &V)
{
    if (S.empty() || S.size() > 19) return false;
    V = 0;
    for (char C : S) { if (C < '0' || C > '9') return false; V = V * 10 + static_cast<uint64_t>(C - '0'); }
    return true;
}
bool Num32(const std::string &S, uint32_t &V) { uint64_t X = 0; if (!Num(S, X) || X > 0xffffffffull) return false; V = static_cast<uint32_t>(X); return true; }
// a file of the package folder: one name, no folder
bool FolderName(const std::string &N)
{
    if (N.empty() || N == "." || N == ".." || N.size() > kMaxPath) return false;
    for (unsigned char C : N) if (C < 0x20 || C == '/' || C == '\\' || C == 0x7f) return false;
    return true;
}
// an anchor path: relative, no empty, "." or ".." part, no '\\', tab or control byte
bool AnchorPath(const std::string &P)
{
    if (P.empty() || P.size() > kMaxPath || P.front() == '/' || P.back() == '/') return false;
    for (unsigned char C : P) if (C < 0x20 || C == '\\' || C == 0x7f) return false;
    for (size_t A = 0, B; A <= P.size(); A = B + 1)
    {
        B = P.find('/', A); if (B == std::string::npos) B = P.size();
        if (B == A || (B - A == 1 && P[A] == '.') || (B - A == 2 && P[A] == '.' && P[A + 1] == '.')) return false;
    }
    return true;
}
bool CidText(const std::string &C)
{
    if (C.empty() || C.size() > 128) return false;
    for (unsigned char X : C) if (!((X >= '0' && X <= '9') || (X >= 'a' && X <= 'z') || (X >= 'A' && X <= 'Z'))) return false;
    return true;
}
// a capability (decision 33): what a record is, "<ENC>/<layout>": an encoding's name ([A-Z0-9_]+, starting with a
// letter) and its record's layout number. Never a piece's source: those are "new", "zero", a number, or start with / or .
bool Capability(const std::string &E)
{
    const size_t S = E.find('/');
    uint32_t L = 0;
    if (S == std::string::npos || S == 0 || S > 64 || !(E[0] >= 'A' && E[0] <= 'Z') || !Num32(E.substr(S + 1), L) || L == 0) return false;
    for (size_t I = 0; I < S; ++I) { const unsigned char X = static_cast<unsigned char>(E[I]); if (!((X >= '0' && X <= '9') || (X >= 'A' && X <= 'Z') || X == '_')) return false; }
    return true;
}
std::vector<std::string> Fields(const std::string &T, size_t A, size_t B)
{
    std::vector<std::string> F;
    for (size_t P = A;; )
    {
        size_t Q = T.find('\t', P);
        if (Q == std::string::npos || Q > B) Q = B;
        F.push_back(T.substr(P, Q - P));
        if (Q >= B) break;
        P = Q + 1;
    }
    return F;
}
bool Range(const std::string &S, uint64_t &A, uint64_t &B)
{
    const size_t D = S.find("..");
    return D != std::string::npos && Num(S.substr(0, D), A) && Num(S.substr(D + 2), B) && B > A;
}
bool NI(const std::string &S, uint32_t &N, uint64_t &I)
{
    const size_t C = S.find(':');
    return C != std::string::npos && Num32(S.substr(0, C), N) && Num(S.substr(C + 1), I);
}

void PutPieces(std::string &T, const Made &M, bool Where)
{
    if (!M.enc.empty())
    {
        T += '\t'; T += M.enc;
        if (!Where) { T += '\t'; T += std::to_string(M.encSize); }               // (a record says how big the container is)
        for (const Ref &R : M.args) { T += '\t'; T += Where ? std::to_string(R.n) + ":" + std::to_string(R.i) : R.path; }
        return;
    }
    for (const Piece &P : M.pieces)
    {
        T += '\t';
        switch (P.k)
        {
        case Piece::New: T += "new"; break;
        case Piece::Zero: T += "zero"; break;
        case Piece::Base: T += '/'; T += P.path; break;
        case Piece::Own: T += "./"; T += P.path; break;
        case Piece::Source: T += std::to_string(P.n); break;
        case Piece::Entry: T += std::to_string(P.n) + ":" + std::to_string(P.i); break;
        }
        T += '\t'; T += std::to_string(P.a); T += ".."; T += std::to_string(P.b);
    }
}
// What follows "=" (F from At on): pieces, or a plugin and its inputs. The pieces' lengths must add up to Size.
bool GetMade(const std::vector<std::string> &F, size_t At, bool Where, uint64_t Size, bool CheckSize, Made &M, std::string &Err)
{
    if (At == F.size()) { if (CheckSize && Size != 0) { Err = "no piece for a file that is not empty"; return false; } return true; }
    const std::string &S0 = F[At];
    const bool IsPiece = S0 == "zero" || (Where ? (S0[0] >= '0' && S0[0] <= '9') : (S0 == "new" || S0[0] == '/' || S0.rfind("./", 0) == 0));
    if (S0.empty()) { Err = "an empty field"; return false; }
    if (!IsPiece)
    {
        if (!Capability(S0) || F.size() - At < (Where ? 3u : 4u)) { Err = "a closing line without its capability, content and record"; return false; }
        M.enc = S0;
        if (!Where && !Num(F[At + 1], M.encSize)) { Err = "a closing line without the container's size"; return false; }
        for (size_t I = At + (Where ? 1 : 2); I < F.size(); ++I)
        {
            Ref R;
            if (Where ? !NI(F[I], R.n, R.i) : !AnchorPath(R.path = F[I])) { Err = "a plugin input that does not read: " + F[I]; return false; }
            M.args.push_back(std::move(R));
        }
        return true;
    }
    if ((F.size() - At) % 2 != 0 || (F.size() - At) / 2 > kMaxPieces) { Err = "pieces that do not pair up, or more of them than a file has"; return false; }
    uint64_t Sum = 0;
    for (size_t I = At; I < F.size(); I += 2)
    {
        Piece P;
        const std::string &S = F[I];
        if (!Range(F[I + 1], P.a, P.b)) { Err = "a range that does not read: " + F[I + 1]; return false; }
        if (S == "zero") { P.k = Piece::Zero; if (P.a != 0) { Err = "zero bytes not counted from 0"; return false; } }
        else if (Where)
        {
            if (S.find(':') != std::string::npos) { P.k = Piece::Entry; if (!NI(S, P.n, P.i)) { Err = "a source that does not read: " + S; return false; } }
            else { P.k = Piece::Source; if (!Num32(S, P.n)) { Err = "a source that does not read: " + S; return false; } }
        }
        else if (S == "new") P.k = Piece::New;
        else if (S.rfind("./", 0) == 0) { P.k = Piece::Own; P.path = S.substr(2); if (!AnchorPath(P.path)) { Err = "a path that does not read: " + S; return false; } }
        else if (!S.empty() && S[0] == '/') { P.k = Piece::Base; P.path = S.substr(1); if (!P.path.empty() && !AnchorPath(P.path)) { Err = "a path that does not read: " + S; return false; } }   // ("/" alone: the file the delta starts from, whole)
        else { Err = "a source that does not read: " + S; return false; }
        if (P.b - P.a > UINT64_MAX - Sum) { Err = "pieces past any size"; return false; }
        Sum += P.b - P.a;
        M.pieces.push_back(std::move(P));
    }
    if (CheckSize && Sum != Size) { Err = "pieces of " + std::to_string(Sum) + " bytes for a file of " + std::to_string(Size); return false; }
    return true;
}
// One entry line. Where: a listed file is "<size>\t=…", any other "<path>\t<size>\t<cid>\t=…". Record: a listed file is
// "<path>\t=…" (its size is the node's: the pieces are not summed against it here), any other the same three fields.
bool GetEntry(const std::vector<std::string> &F, bool Where, Entry &E, std::string &Err)
{
    size_t Eq = 0;
    while (Eq < F.size() && F[Eq] != "=") ++Eq;
    if (Eq == F.size() || (Eq != 1 && Eq != 3)) { Err = "an entry without its '='"; return false; }
    E.listed = Eq == 1;
    bool Sized = true;
    if (Eq == 3)
    {
        E.path = F[0];
        if (!AnchorPath(E.path) || !Num(F[1], E.size) || !CidText(F[2])) { Err = "an entry whose path, size or CID does not read"; return false; }
        E.cid = F[2];
    }
    else if (Where) { if (!Num(F[0], E.size)) { Err = "an entry whose size does not read"; return false; } }
    else { E.path = F[0]; Sized = false; if (!AnchorPath(E.path)) { Err = "an entry whose path does not read"; return false; } }
    return GetMade(F, Eq + 1, Where, E.size, Sized, E.m, Err);
}

// ---------------------------------------------------------------------------------------------------------- zstd
bool Unzstd(const unsigned char *P, size_t N, std::string &Out, std::string &Err, uint64_t Max = kMaxText)
{
    const unsigned long long Sz = ZSTD_getFrameContentSize(P, N);
    if (Sz == ZSTD_CONTENTSIZE_ERROR || Sz == ZSTD_CONTENTSIZE_UNKNOWN || Sz > Max) { Err = "a frame without its size, or over " + std::to_string(Max >> 20) + " MiB"; return false; }
    Out.assign(static_cast<size_t>(Sz), '\0');
    const size_t R = ZSTD_decompress(Out.data(), Out.size(), P, N);
    if (ZSTD_isError(R) || R != Sz) { Err = "a frame that does not decompress"; return false; }
    return true;
}
void Le32(std::string &O, uint32_t V) { for (int I = 0; I < 4; ++I) O += static_cast<char>(V >> (8 * I)); }
uint32_t Rd32(const unsigned char *P) { return static_cast<uint32_t>(P[0]) | static_cast<uint32_t>(P[1]) << 8 | static_cast<uint32_t>(P[2]) << 16 | static_cast<uint32_t>(P[3]) << 24; }
constexpr uint32_t kSkippable = 0x184D2A5E, kSeekMagic = 0x8F92EAB1;

// A seekable member read frame by frame (the text members: a frame is a header, 512 entries, or 16 leaves)
struct Frames
{
    std::shared_ptr<ByteSource> z;
    std::vector<uint64_t> cOff;
    std::vector<uint32_t> dLen;
    // Cap: the most a frame of this member may decompress to (a peer's few KB of zstd can say 256 MiB of zeros)
    bool open(std::shared_ptr<ByteSource> Z, std::string &Err, uint32_t Cap = 256u << 20)
    {
        const uint64_t N = Z->size();
        unsigned char F[9];
        if (N < 17 || !Z->preadAll(F, 9, N - 9)) { Err = "not seekable zstd"; return false; }
        const uint32_t Count = Rd32(F), Magic = Rd32(F + 5);
        if (Magic != kSeekMagic || F[4] != 0 || Count == 0 || Count > (1u << 24) || static_cast<uint64_t>(Count) * 8 + 17 > N) { Err = "not seekable zstd (its seek table)"; return false; }
        const uint64_t TableAt = N - 9 - static_cast<uint64_t>(Count) * 8;
        unsigned char H[8];
        if (!Z->preadAll(H, 8, TableAt - 8) || Rd32(H) != kSkippable || Rd32(H + 4) != Count * 8 + 9) { Err = "not seekable zstd (its skippable frame)"; return false; }
        std::string T(static_cast<size_t>(Count) * 8, '\0');
        if (!Z->preadAll(T.data(), T.size(), TableAt)) { Err = "a seek table that does not read"; return false; }
        uint64_t C = 0;
        for (uint32_t K = 0; K < Count; ++K)
        {
            const auto *P = reinterpret_cast<const unsigned char *>(T.data()) + K * 8;
            const uint32_t Cl = Rd32(P), Dl = Rd32(P + 4);
            if (Cl == 0 || Cl > (64u << 20) || Dl > Cap) { Err = "a seekable frame over its size"; return false; }
            cOff.push_back(C); dLen.push_back(Dl); C += Cl;
        }
        if (C != TableAt - 8) { Err = "a seek table that does not cover its frames"; return false; }
        cOff.push_back(C);
        z = std::move(Z);
        return true;
    }
    size_t count() const { return dLen.size(); }
    bool frame(size_t K, std::string &Out, std::string &Err) const
    {
        if (K >= count()) { Err = "a frame past the last"; return false; }
        std::string C(static_cast<size_t>(cOff[K + 1] - cOff[K]), '\0');
        if (!z->preadAll(C.data(), C.size(), cOff[K]) || !Unzstd(reinterpret_cast<const unsigned char *>(C.data()), C.size(), Out, Err, dLen[K])) { if (Err.empty()) Err = "a frame that does not read"; return false; }
        if (Out.size() != dLen[K]) { Err = "a frame that is not the size its table says"; return false; }
        return true;
    }
};

std::shared_ptr<ByteSource> OpenPath(const std::string &Path, std::string &Err)
{
    HostIO::Fd Fd = HostIO::Open(Path, O_RDONLY);
    if (Fd < 0) { Err = "cannot open " + Path; return nullptr; }
    HostIO::Stat St;
    if (HostIO::Fstat(Fd, St) != 0) { HostIO::Close(Fd); Err = "cannot stat " + Path; return nullptr; }
    return std::make_shared<FdByteSource>(Fd, St.size, true);
}
std::string Dir(const std::string &P) { const size_t S = P.find_last_of('/'); return S == std::string::npos ? std::string(".") : P.substr(0, S); }

// A file made of parts of files that hold bytes: a part whose source is itself composed is replaced by that source's
// parts for the bytes it covers, so whatever the depth a read is one search and one read.
struct Composed : ByteSource
{
    struct Part { std::shared_ptr<ByteSource> s; uint64_t off = 0, at = 0, len = 0; };   // (s null: zero bytes)
    std::vector<Part> parts;
    uint64_t n = 0;
    // (returns the parts of S it went through: what the cut cost)
    size_t add(const std::shared_ptr<ByteSource> &S, uint64_t Off, uint64_t Len)
    {
        size_t Went = 1;
        if (!Len) return Went;
        if (const auto *C = dynamic_cast<const Composed *>(S.get()))
        {
            auto It = std::upper_bound(C->parts.begin(), C->parts.end(), Off, [](uint64_t V, const Part &P) { return V < P.at; });
            if (It != C->parts.begin()) --It;
            for (uint64_t Left = Len, At = Off; Left && It != C->parts.end(); ++It)
            {
                if (At >= It->at + It->len) continue;
                const uint64_t In = At - It->at, Take = std::min(Left, It->len - In);
                push(It->s, It->off + In, Take);
                At += Take; Left -= Take;
                ++Went;
            }
            return Went;
        }
        push(S, Off, Len);
        return Went;
    }
    void push(const std::shared_ptr<ByteSource> &S, uint64_t Off, uint64_t Len)
    {
        if (!parts.empty() && parts.back().s == S && (!S || parts.back().off + parts.back().len == Off)) { parts.back().len += Len; n += Len; return; }
        parts.push_back({ S, Off, n, Len }); n += Len;
    }
    ssize_t pread(void *Buf, size_t Len, uint64_t Off) override
    {
        size_t Done = 0;
        auto It = std::upper_bound(parts.begin(), parts.end(), Off, [](uint64_t V, const Part &P) { return V < P.at; });
        if (It != parts.begin()) --It;
        for (; Done < Len && It != parts.end(); ++It)
        {
            const uint64_t Pos = Off + Done;
            if (Pos >= It->at + It->len) continue;
            const uint64_t In = Pos - It->at;
            const size_t Take = static_cast<size_t>(std::min<uint64_t>(Len - Done, It->len - In));
            if (!It->s) std::memset(static_cast<char *>(Buf) + Done, 0, Take);
            else if (!It->s->preadAll(static_cast<char *>(Buf) + Done, Take, It->off + In)) return Done ? static_cast<ssize_t>(Done) : -EIO;
            Done += Take;
        }
        return static_cast<ssize_t>(Done);
    }
    uint64_t size() const override { return n; }
};

} // namespace

// ---------------------------------------------------------------------------------------------------------- writing
std::string Compress(const std::string &Text)
{
    ZSTD_CCtx *C = ZSTD_createCCtx();
    ZSTD_CCtx_setParameter(C, ZSTD_c_compressionLevel, 19);
    ZSTD_CCtx_setParameter(C, ZSTD_c_checksumFlag, 1);
    ZSTD_CCtx_setParameter(C, ZSTD_c_contentSizeFlag, 1);
    std::string Z(ZSTD_compressBound(Text.size()), '\0');
    const size_t N = ZSTD_compress2(C, Z.data(), Z.size(), Text.data(), Text.size());
    ZSTD_freeCCtx(C);
    if (ZSTD_isError(N)) return std::string();
    Z.resize(N);
    return Z;
}

std::string Seekable(const std::vector<std::string> &Frames)
{
    // (the frames compressed on every core, each alone as before: the member's bytes are the same)
    std::vector<std::string> Zs(Frames.size());
    {
        std::atomic<size_t> Next{ 0 };
        auto Work = [&] { for (size_t K; (K = Next.fetch_add(1)) < Frames.size();) Zs[K] = Compress(Frames[K]); };
        std::vector<std::thread> Pool;
        for (size_t K = 1, N = std::min<size_t>(Frames.size(), std::max(1u, vgthreads::Limit())); K < N; ++K) Pool.emplace_back(Work);
        Work();
        for (std::thread &Th : Pool) Th.join();
    }
    std::string O, T;
    for (size_t K = 0; K < Frames.size(); ++K)
    {
        O += Zs[K];
        Le32(T, static_cast<uint32_t>(Zs[K].size())); Le32(T, static_cast<uint32_t>(Frames[K].size()));
    }
    Le32(O, kSkippable); Le32(O, static_cast<uint32_t>(T.size() + 9));
    O += T;
    Le32(O, static_cast<uint32_t>(Frames.size())); O += '\0'; Le32(O, kSeekMagic);
    return O;
}

std::string EncodePieces(const std::string &FileCid, uint64_t Size, const std::vector<std::array<unsigned char, 32>> &Digests)
{
    std::vector<std::string> Fr{ "VGPIECES 3\nfile\t" + FileCid + "\t" + std::to_string(Size) + "\n" };
    static const char *Hex = "0123456789abcdef";
    for (size_t I = 0; I < Digests.size(); ++I)
    {
        if (I % kPiecesPerFrame == 0) Fr.emplace_back();
        for (const unsigned char C : Digests[I]) { Fr.back() += Hex[C >> 4]; Fr.back() += Hex[C & 15]; }
        Fr.back() += '\n';
    }
    return Seekable(Fr);
}

namespace {
// The record's text, handed on in stretches of about 1 MiB (a record of millions of entries is hundreds of MiB as one
// string, and the builder's largest single block. 25 December)
template <class Sink> void EmitRecord(const Record &R, Sink &&Put)
{
    std::string T = RecordHead(R);
    for (const Entry &E : R.entries)
    {
        if (T.size() >= (size_t(1) << 20)) { Put(T); T.clear(); }
        AppendEntry(T, E);
    }
    Put(T);
}
}

std::string RecordHead(const Record &R)
{
    std::string T = "VGDELTA 3\nnode\t" + R.node + "\n";
    // (a base is named by what it is, never by a file that holds it: a node by its CID, a file by its CID and size.
    // Decision 30: the record names only its parent node; a node may have several storages, decision 32)
    if (R.base == 'n') T += "base\tnode\t" + R.baseCid + "\n";
    else if (R.base == 'f') T += "base\tfile\t" + R.baseCid + "\t" + std::to_string(R.baseSize) + "\n";
    if (R.plain) T += "plain\n";
    for (const std::string &Rt : R.roots) T += Rt.empty() ? std::string("root\n") : "root\t" + Rt + "\n";
    T += '\n';                                                               // (an empty line ends the head)
    return T;
}

void AppendEntry(std::string &T, const Entry &E)
{
    if (E.kind == 1) { T += E.path; T += "/\n"; return; }
    if (E.kind == 2) { T += E.path; T += "\t->\t"; T += E.target; T += '\n'; return; }
    if (E.kind == 3) { T += E.path; T += "\t-\n"; return; }
    T += E.path;
    if (!E.listed) { T += '\t'; T += std::to_string(E.size); T += '\t'; T += E.cid; }
    T += "\t=";
    PutPieces(T, E.m, false);
    T += '\n';
}

std::string RecordText(const Record &R)
{
    std::string All;
    EmitRecord(R, [&](const std::string &T) { All += T; });
    return All;
}

namespace {
// The head lines both text members share: the magic, the node, then lines by keyword until the first line that is none
template <class F> bool Lines(const std::string &T, F &&Fn)
{
    for (size_t A = 0; A < T.size();)
    {
        size_t B = T.find('\n', A);
        if (B == std::string::npos) return false;                            // (a last line without its end)
        if (!Fn(A, B)) return false;
        A = B + 1;
    }
    return true;
}
}

namespace { bool HeadLine(const std::string &T, size_t &At, std::vector<std::string> &F); }

bool ParseHead(const std::string &T, Record &Out, size_t &Body, std::string &Err)
{
    size_t At = 0;
    std::vector<std::string> F;
    if (!HeadLine(T, At, F) || F.size() != 1 || F[0] != "VGDELTA 3") { Err = "not a version 3 record"; return false; }
    if (!HeadLine(T, At, F) || F.size() != 2 || F[0] != "node" || !CidText(F[1])) { Err = "its node line does not read"; return false; }
    Out.node = F[1];
    for (;;)
    {
        if (At >= T.size()) { Err = "a head without its end"; return false; }
        if (T[At] == '\n') { Body = At + 1; return true; }
        if (!HeadLine(T, At, F)) { Err = "a head without its end"; return false; }
        if (F[0] == "base")
        {
            if (Out.base) { Err = "two bases"; return false; }
            if (F.size() == 3 && F[1] == "node" && CidText(F[2])) { Out.base = 'n'; Out.baseCid = F[2]; }
            else if (F.size() == 4 && F[1] == "file" && CidText(F[2]) && Num(F[3], Out.baseSize)) { Out.base = 'f'; Out.baseCid = F[2]; }
            else { Err = "its base line does not read"; return false; }
        }
        else if (F[0] == "plain" && F.size() == 1) Out.plain = true;
        else if (F[0] == "root" && F.size() <= 2) { Out.roots.push_back(F.size() == 2 ? F[1] : std::string()); if (Out.roots.size() > 4096) { Err = "more roots than a version has"; return false; } }
        else { Err = "a head line that does not read"; return false; }
    }
}

bool ParseRecord(const std::string &T, Record &Out, std::string &Err)
{
    size_t Body = 0;
    if (!ParseHead(T, Out, Body, Err)) return false;
    std::string Prev;
    size_t LineNo = 0;
    for (size_t A = Body; A < T.size();)
    {
        const size_t B = T.find('\n', A);
        if (B == std::string::npos) { Err = "a last line without its end"; return false; }
        ++LineNo;
        const std::vector<std::string> F = Fields(T, A, B);
        A = B + 1;
        Entry E;
        std::string Why;
        if (F.size() == 1 && F[0].size() > 1 && F[0].back() == '/') { E.kind = 1; E.path = F[0].substr(0, F[0].size() - 1); if (!AnchorPath(E.path)) { Err = "entry " + std::to_string(LineNo) + ": a folder whose path does not read"; return false; } }
        else if (F.size() == 2 && F[1] == "-") { E.kind = 3; E.path = F[0]; if (!AnchorPath(E.path)) { Err = "entry " + std::to_string(LineNo) + ": a removal whose path does not read"; return false; } }
        else if (F.size() == 3 && F[1] == "->") { E.kind = 2; E.path = F[0]; E.target = F[2]; if (!AnchorPath(E.path) || E.target.empty() || E.target.size() > kMaxPath) { Err = "entry " + std::to_string(LineNo) + ": a link that does not read"; return false; } }
        else if (!GetEntry(F, false, E, Why)) { Err = "entry " + std::to_string(LineNo) + ": " + Why; return false; }
        if (!Prev.empty() && !(Prev < E.path)) { Err = "entry " + std::to_string(LineNo) + ": entries out of path order"; return false; }
        Prev = E.path;
        if (Out.entries.size() >= kMaxEntries) { Err = "over the entries a record may hold"; return false; }
        // (copied, not moved: what the record keeps is taken from the heap as kept, apart from what reading a line
        // took and gives back)
        { KeptHere Kept; Out.entries.push_back(E); }
    }
    return true;
}





// ---------------------------------------------------------------------------------------------------------- reading
struct Reader::Opened
{
    std::string path, node;
    uint64_t used = 0;           // (the reader's clock when it was last asked for)
    bool known = false;          // (told to the reader's folders: which node this delta is a storage of)
    size_t weight = 4096;        // (roughly what its tables hold: its record, its leaves, the containers it closed)
    std::shared_ptr<ByteSource> file;
    std::shared_ptr<ZipIndex> zip;
    std::map<std::string, std::shared_ptr<ByteSource>> files;               // the plain files its sources name, opened once
    // PIECES (a delta over a file)
    bool havePieces = false;
    Frames pieces;
    std::string pieceCid;
    uint64_t pieceSize = 0;
    std::mutex pmu;                                                           // (guards pieceFrames: a checked file reads them outside the reader's lock)
    std::map<size_t, std::shared_ptr<const std::string>> pieceFrames;         // a frame's digests, 32 bytes each
    std::shared_ptr<ByteSource> file0;                                        // the file found and known by them
    bool digest(uint64_t I, unsigned char Out[32], std::string &Err)
    {
        std::shared_ptr<const std::string> Fp;
        const size_t K = static_cast<size_t>(I / kPiecesPerFrame);
        {
            std::lock_guard<std::mutex> G(pmu);
            if (const auto It = pieceFrames.find(K); It != pieceFrames.end()) Fp = It->second;
        }
        if (!Fp)
        {
            std::string T;
            if (!pieces.frame(1 + K, T, Err)) { Err = path + ": a frame of its pieces does not read: " + Err; return false; }
            if (T.size() % 65 != 0) { Err = path + ": a frame of its pieces is not lines of 64 hex digits"; return false; }
            auto B = std::make_shared<std::string>(T.size() / 65 * 32, '\0');
            auto Hex = [](char C) { return C >= '0' && C <= '9' ? C - '0' : C >= 'a' && C <= 'f' ? C - 'a' + 10 : -1; };
            for (size_t L = 0; L < T.size() / 65; ++L)
            {
                if (T[L * 65 + 64] != '\n') { Err = path + ": a piece line without its end"; return false; }
                for (size_t J = 0; J < 32; ++J)
                {
                    const int Hi = Hex(T[L * 65 + J * 2]), Lo = Hex(T[L * 65 + J * 2 + 1]);
                    if (Hi < 0 || Lo < 0) { Err = path + ": a piece that is not hex"; return false; }
                    (*B)[L * 32 + J] = static_cast<char>(Hi << 4 | Lo);
                }
            }
            Fp = B;
            std::lock_guard<std::mutex> G(pmu);
            if (pieceFrames.size() >= 16) pieceFrames.clear();                // (a few frames: half a megabyte)
            pieceFrames[K] = Fp;
        }
        const size_t At = static_cast<size_t>(I % kPiecesPerFrame) * 32;
        if (At + 32 > Fp->size()) { Err = path + ": no piece " + std::to_string(I); return false; }
        std::memcpy(Out, Fp->data() + At, 32);
        return true;
    }
    // the rest, when asked for
    std::shared_ptr<ByteSource> newBytes;
    bool triedNew = false;
    std::shared_ptr<const Record> rec;
    uint64_t recWeight = 0;      // (the part of weight that is its parsed record)
    std::map<uint64_t, std::shared_ptr<ByteSource>> coded;                    // entries a plugin closes, made once
    // (by record) every path made lately: a file is pieces of base files, each of which is pieces of its own base's, so
    // the same base file is asked for by many pieces of many files; without this a read costs the product of them all
    std::unordered_map<std::string, std::shared_ptr<ByteSource>> codedByPath;
    // (the lazy walk) an entry's pieces' ends, added up (the bytes of the entry before each piece ends), made when a
    // read first looks into it; and the containers its record closes, by entry
    std::unordered_map<size_t, std::shared_ptr<const std::vector<uint64_t>>> ends;
    std::unordered_map<size_t, std::shared_ptr<ByteSource>> closedRec;

    std::shared_ptr<ByteSource> member(const std::string &M, std::string &Err) const
    {
        const auto It = zip->byName.find(M);
        if (It == zip->byName.end() || It->second.isDir || !It->second.stored) { Err = path + " has no stored member " + M; return nullptr; }
        const uint64_t D = ZipDataOffset(*zip, It->second);
        if (D == UINT64_MAX) { Err = path + "'s " + M + ": its local header does not read"; return nullptr; }
        return std::make_shared<SliceByteSource>(zip->src, D, It->second.size);
    }
    bool has(const std::string &M) const { const auto It = zip->byName.find(M); return It != zip->byName.end() && !It->second.isDir && It->second.stored; }
    std::string beside(const std::string &Name) const { return Dir(path) + "/" + Name; }
    std::shared_ptr<ByteSource> news(std::string &Err)
    {
        if (!triedNew)
        {
            triedNew = true;
            if (auto M = member(kNew, Err)) newBytes = vgtree::SeekableZstdSource(M, Err, true);
        }
        if (!newBytes && Err.empty()) Err = path + " has no new bytes";
        return newBytes;
    }
};

namespace {
bool HeadLine(const std::string &T, size_t &At, std::vector<std::string> &F)
{
    const size_t B = T.find('\n', At);
    if (B == std::string::npos) return false;
    F = Fields(T, At, B);
    At = B + 1;
    return true;
}

bool RecordHead(ByteSource &M, std::string &Head, std::string &Err);

std::shared_ptr<Reader::Opened> OpenDelta(const std::string &Path, std::string &Err)
{
    auto D = std::make_shared<Reader::Opened>();
    D->path = Path;
    D->file = OpenPath(Path, Err);
    if (!D->file) return nullptr;
    D->zip = BuildZipIndex(D->file, Path);
    if (!D->zip) { Err = Path + " is not a zip"; return nullptr; }
    std::string Why;
    {   // which node it is of: its record's head (its first block: nothing more is decompressed). Any other member a
        // delta may carry is not looked at (decision 38: a delta is its record and its new bytes)
        std::string H, E2;
        Record Rh;
        size_t Body = 0;
        auto M = D->member(kRecord, E2);
        if (!M) { Err = Path + " has no record"; return nullptr; }
        if (!RecordHead(*M, H, E2)) { Err = Path + ": its record " + E2; return nullptr; }
        if (!ParseHead(H, Rh, Body, E2)) { Err = Path + ": " + E2; return nullptr; }
        D->node = Rh.node;
    }
    if (D->has(kPieces))
    {
        auto M = D->member(kPieces, Err);
        std::string H;
        if (!M || !D->pieces.open(M, Why, 1u << 20) || !D->pieces.frame(0, H, Why)) { Err = Path + ": its pieces do not read: " + (Why.empty() ? Err : Why); return nullptr; }
        size_t At = 0;
        std::vector<std::string> F;
        if (!HeadLine(H, At, F) || F.size() != 1 || F[0] != "VGPIECES 3") { Err = Path + ": not version 3 pieces"; return nullptr; }
        if (!HeadLine(H, At, F) || F.size() != 3 || F[0] != "file" || !CidText(F[1]) || !Num(F[2], D->pieceSize) || At != H.size()) { Err = Path + ": its pieces name no file"; return nullptr; }
        D->pieceCid = F[1];
        // (as many pieces as the file's size makes: a frame short or long is a delta that does not read)
        const uint64_t Want = (D->pieceSize + kPieceBytes - 1) / kPieceBytes, Frames_ = D->pieces.count() - 1;
        if (Frames_ != (Want + kPiecesPerFrame - 1) / kPiecesPerFrame) { Err = Path + ": its pieces are not as many as its file's size makes"; return nullptr; }
        for (uint64_t K = 0; K < Frames_; ++K)
            if (D->pieces.dLen[1 + K] != 65 * (K + 1 < Frames_ ? kPiecesPerFrame : Want - K * kPiecesPerFrame)) { Err = Path + ": its pieces are not as many as its file's size makes"; return nullptr; }
        D->havePieces = true;
    }
    D->weight += 64 * D->zip->byName.size();
    return D;
}


std::shared_ptr<Reader::Opened> Get(std::map<std::string, std::shared_ptr<Reader::Opened>> &Cache, const std::string &Path, const std::string &NodeCid, std::string &Err)
{
    std::shared_ptr<Reader::Opened> D;
    if (const auto It = Cache.find(Path); It != Cache.end()) D = It->second;
    else { D = OpenDelta(Path, Err); if (D) Cache[Path] = D; }
    if (D && !NodeCid.empty() && !D->node.empty() && D->node != NodeCid) { Err = Path + " is not a delta of node " + NodeCid + " (it is " + D->node + "'s)"; return nullptr; }
    return D;
}

} // namespace

bool List(const std::string &Delta, const std::string &NodeCid, std::vector<Listed> &Out, std::string &Err)
{
    // (decision 38: a version's listing is what its records add up to down its chain)
    Reader R;
    const auto Fm = R.flatten(Delta, Err, NodeCid);
    if (!Fm || !R.flatList(Fm, Out, Err)) return false;
    Record Hd;
    if (!R.head(Delta, Hd, Err)) return false;
    for (Listed &L : Out) if (L.kind == 0) { L.delta = Delta; L.node = Hd.node; }
    return true;
}

bool HasMap(const std::string &Delta, std::string *NodeCid, bool *Plain)
{
    // (whether its record was written with its node's whole state known: it then names its roots, or says plain)
    Reader R;
    Record Hd;
    std::string Err;
    if (!R.head(Delta, Hd, Err)) return false;
    if (NodeCid) *NodeCid = Hd.node;
    if (Plain) *Plain = Hd.plain;
    return Hd.plain || !Hd.roots.empty();
}

namespace {
}


bool Complete(const std::string &Delta, const std::string &NodeCid, std::string &Why)
{
    Reader R;
    std::vector<std::string> Chain;
    return R.chain(Delta, NodeCid, Chain, Why);
}

bool Readable(const std::string &Delta, const std::string &NodeCid, std::string &Why)
{
    Reader R;
    std::vector<std::string> Chain;
    return R.chain(Delta, NodeCid, Chain, Why);
}

bool Complete(Reader &R, const std::string &Delta, const std::string &NodeCid, std::string &Why)
{
    std::vector<std::string> Chain;
    return R.chain(Delta, NodeCid, Chain, Why);
}

bool IsDelta(const std::string &Path)
{   // (a zip holding a record: one whose other members do not read is still a delta, and is refused as one)
    std::string Err;
    const auto F = OpenPath(Path, Err);
    const auto Z = F ? BuildZipIndex(F, Path) : nullptr;
    if (!Z) return false;
    const auto It = Z->byName.find(kRecord);
    return It != Z->byName.end() && !It->second.isDir && It->second.stored;
}

namespace {
bool IsVarChar(char C) { return (C >= 'a' && C <= 'z') || (C >= 'A' && C <= 'Z') || (C >= '0' && C <= '9') || C == '_'; }
// Length of a %name% or %name:format% variable starting at I (0: none there); an escape starts with a digit, a name never
size_t VarAt(const std::string &S, size_t I)
{
    if (S[I] != '%') return 0;
    if (I + 1 >= S.size() || (S[I + 1] >= '0' && S[I + 1] <= '9')) return 0;
    size_t J = I + 1;
    while (J < S.size() && IsVarChar(S[J])) ++J;
    if (J == I + 1 || J >= S.size()) return 0;
    if (S[J] == ':')
    {
        const size_t F = ++J;
        while (J < S.size() && IsVarChar(S[J])) ++J;
        if (J == F || J >= S.size()) return 0;
    }
    return S[J] == '%' ? J - I + 1 : 0;
}
}

bool ServedPath(const std::string &Address, std::string &Root, std::string &Rel)
{
    std::string P;                                                          // escapes undone, a literal '%' doubled
    for (size_t I = 0; I < Address.size(); ++I)
    {
        if (Address[I] != '%') { P.push_back(Address[I]); continue; }
        if (const size_t V = VarAt(Address, I)) { P.append(Address, I, V); I += V - 1; continue; }
        if (I + 2 >= Address.size()) return false;
        const std::string E = Address.substr(I + 1, 2);
        if (E == "23") P.push_back('#');
        else if (E == "3A") P.push_back(':');
        else if (E == "25") P.append("%%");
        else return false;
        I += 2;
    }
    size_t Cut = 0;                                                         // the end of the last part holding a variable
    for (size_t A = 0, B; A < P.size(); A = B + 1)
    {
        B = P.find('/', A);
        if (B == std::string::npos) break;                                  // (a file name is never a place)
        bool Var = false;
        for (size_t I = A; I < B && !Var; ++I) Var = VarAt(P, I) != 0 && I + VarAt(P, I) <= B;
        if (Var) Cut = B;
    }
    const std::string X = Cut == 0 ? P : P.substr(Cut + 1);
    Root = Cut == 0 ? std::string() : P.substr(0, Cut);
    Rel.clear();
    for (size_t I = 0; I < X.size(); ++I) { Rel.push_back(X[I]); if (X[I] == '%' && I + 1 < X.size() && X[I + 1] == '%') ++I; }
    return true;
}

std::vector<std::string> Roots(const std::vector<Listed> &L)
{
    std::vector<std::string> Out;
    std::set<std::string> Seen;
    for (const Listed &E : L)
    {
        std::string R, Rel;
        if (ServedPath(E.path, R, Rel) && Seen.insert(R).second) Out.push_back(R);
    }
    return Out;
}

Reader::Reader()
{
#ifndef _WIN32
    // A deep chain's files come from hundreds of deltas, each an open file for as long as a file made of it is: the
    // process takes all the open files it is allowed (the soft limit is 1024 where the hard one is half a million).
    struct rlimit L;
    if (getrlimit(RLIMIT_NOFILE, &L) == 0 && L.rlim_cur < L.rlim_max) { L.rlim_cur = L.rlim_max; setrlimit(RLIMIT_NOFILE, &L); }
#endif
}
Reader::~Reader()
{   // (a delta holds the containers it closed and the file it starts from, and they hold it: let go here, or every
    // reader that closed one would leave its files open for good)
    std::lock_guard<std::recursive_mutex> G(mu);
    for (auto &[P, O] : opened) { O->closedRec.clear(); O->file0.reset(); O->rec.reset(); }
    opened.clear();
}

std::shared_ptr<Reader::Opened> Reader::delta(const std::string &Path, std::string &Err, const std::string &NodeCid)
{
    auto D = Get(opened, Path, NodeCid, Err);
    if (D)
    {
        D->used = ++clock;
        // (a delta opened is a storage known: the node it is of is then found without looking through its folder)
        if (!D->node.empty() && !D->known)
        {
            D->known = true;
            Folder &F = folders[Dir(Path)];
            if (F.seen.insert(Path.substr(Path.find_last_of('/') + 1)).second) { F.byNode[D->node].push_back(Path); if (D->havePieces) F.byFile[D->pieceCid].push_back(Path); }
        }
    }
    return D;
}

// A storage of a node among the deltas of a folder. No name is kept anywhere canonical (decision 30) and no index is
// kept on disk (decision 29): the deltas this reader has opened are known already; failing them the folder's deltas it
// has not seen are opened, each saying in its head which node it is of.
std::string Reader::storageOf(const std::string &Folder_, const std::string &NodeCid, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    Folder &F = folders[Folder_];
    for (int Pass = 0; Pass < 2; ++Pass)
    {
        if (const auto It = F.byNode.find(NodeCid); It != F.byNode.end())
            for (const std::string &P : It->second) { HostIO::Stat St; if (HostIO::StatFollow(P, St) == 0) return P; }
        if (Pass) break;
        std::vector<std::string> New;
        HostIO::ReadDir(Folder_, [&](const std::string &Nm) { if (Nm.size() > 5 && Nm.compare(Nm.size() - 5, 5, ".vgtz") == 0 && !F.seen.count(Nm)) New.push_back(Nm); });
        std::sort(New.begin(), New.end());
        // (the deltas not seen yet opened on every core, each read no further than its head: which node it is of)
        std::vector<std::shared_ptr<Opened>> Got(New.size());
        {
            std::atomic<size_t> Next{ 0 };
            auto Work = [&] {
                for (size_t K; (K = Next.fetch_add(1)) < New.size();)
                {
                    const std::string P = Folder_ + "/" + New[K];
                    if (opened.count(P)) continue;                             // (the map is not changed while these run)
                    std::string E2;
                    auto D = OpenDelta(P, E2);
                    if (!D) continue;
                    if (D->node.empty())
                    {
                        std::string H, E3;
                        if (auto M = D->member(kRecord, E3); M && RecordHead(*M, H, E3))
                        {
                            Record Rh;
                            size_t Bd = 0;
                            std::string E4;
                            if (ParseHead(H, Rh, Bd, E4)) D->node = Rh.node;
                        }
                    }
                    Got[K] = std::move(D);
                }
            };
            std::vector<std::thread> Pool;
            const size_t Th = std::min<size_t>({ New.size(), std::max(1u, vgthreads::Limit()), size_t(16) });
            for (size_t K = 1; K < Th; ++K) Pool.emplace_back(Work);
            Work();
            for (std::thread &Tt : Pool) Tt.join();
        }
        for (size_t K = 0; K < New.size(); ++K)
        {
            const std::string P = Folder_ + "/" + New[K];
            std::shared_ptr<Opened> D = Got[K];
            if (D) { const auto [It, Ins] = opened.emplace(P, D); D = It->second; }
            else if (const auto It = opened.find(P); It != opened.end()) D = It->second;
            if (D && !D->node.empty() && !D->known) { D->known = true; D->used = ++clock; F.byNode[D->node].push_back(P); if (D->havePieces) F.byFile[D->pieceCid].push_back(P); }
            if (D) F.seen.insert(New[K]);                    // (one that did not open, out of descriptors say, is tried again next time)
        }
    }
    Err = "no storage of node " + NodeCid + " in " + Folder_;
    return std::string();
}

// Between reads, never inside one: the deltas asked for longest ago are let go, with everything read of them, once the
// reader holds more of them than kOpenKeep or their tables weigh over kTableKeep. A reader's memory is then bounded
// whatever a package's size; a delta let go is opened again when next asked for.
void Reader::trim(bool Now, bool Everything)
{
    if (!Now && (++reads & 63)) return;
    uint64_t W = 0;
    for (const auto &[P, O] : opened) W += O->weight;
    if (!Everything && opened.size() <= kOpenKeep && W <= tableKeep) return;
    std::vector<std::pair<uint64_t, std::string>> By;
    for (const auto &[P, O] : opened) By.emplace_back(O->used, P);
    std::sort(By.begin(), By.end());
    for (const auto &[U, P] : By)
    {
        if (!Everything && opened.size() <= kOpenKeep * 3 / 4 && W <= tableKeep / 4 * 3) break;
        if (!Everything && U == By.back().first) break;   // (never the one asked for last: a record heavier than the bound alone would be parsed again at every read)
        const auto It = opened.find(P);
        W -= It->second->weight;
        // (a map made earlier may still read this delta's new bytes and so hold it: its parsed record goes all the same,
        // or a long chain's maps would keep every record of the chain. Whoever is reading it holds it by its own pointer)
        It->second->weight -= std::min<uint64_t>(It->second->weight, It->second->recWeight);
        It->second->recWeight = 0;
        It->second->rec.reset();
        It->second->closedRec.clear();                 // (the containers it closed: made again by whoever still reads it)
        It->second->ends.clear();
        It->second->file0.reset();
        opened.erase(It);
    }
}






namespace {
// A file known by its pieces: each 256 KiB piece a read touches is hashed once and held against the delta's digest of
// it; a piece that is not what the delta says fails the read (-EIO), whatever the file is called.
struct CheckedFile : ByteSource
{
    std::shared_ptr<ByteSource> f;
    std::weak_ptr<Reader::Opened> d;                                          // (its delta holds this file: no ring of the two)
    std::unique_ptr<std::atomic<uint8_t>[]> ok;                               // 0 not looked at, 1 right, 2 wrong
    uint64_t n = 0;
    CheckedFile(std::shared_ptr<ByteSource> F, std::shared_ptr<Reader::Opened> D) : f(std::move(F)), d(std::move(D)), n(f->size())
    {
        const size_t N = static_cast<size_t>((n + kPieceBytes - 1) / kPieceBytes);
        ok.reset(new std::atomic<uint8_t>[N ? N : 1]);
        for (size_t I = 0; I < (N ? N : 1); ++I) ok[I].store(0);
    }
    bool piece(uint64_t I)
    {
        const uint8_t Was = ok[I].load();
        if (Was) return Was == 1;
        const uint64_t At = I * kPieceBytes;
        std::string B(static_cast<size_t>(std::min<uint64_t>(kPieceBytes, n - At)), '\0'), Err;
        unsigned char Is[32], Want[32];
        // (wrong only when its hash is not the delta's: a read that failed, or a delta let go meanwhile, is tried again)
        const auto Dl = d.lock();
        if (!Dl || !f->preadAll(B.data(), B.size(), At) || !Dl->digest(I, Want, Err)) return false;
        vg_sha256_of(B.data(), B.size(), Is);
        const bool Right = std::memcmp(Is, Want, 32) == 0;
        ok[I].store(Right ? 1 : 2);
        return Right;
    }
    ssize_t pread(void *Buf, size_t Len, uint64_t Off) override
    {
        if (Off >= n || !Len) return 0;
        Len = static_cast<size_t>(std::min<uint64_t>(Len, n - Off));
        for (uint64_t I = Off / kPieceBytes; I <= (Off + Len - 1) / kPieceBytes; ++I) if (!piece(I)) return -EIO;
        return f->pread(Buf, Len, Off);
    }
    uint64_t size() const override { return n; }
};
}

// The file of a CID and size among the files of a delta's folder: the delta holding its pieces is D itself or one this
// reader knows (or finds) in the folder; the file is the one named (a hint: WHERE's) or any of that size, taken when its
// first, middle and last pieces are the delta's. Every other piece is checked when it is first read.
std::shared_ptr<ByteSource> Reader::fileOf(const std::shared_ptr<Opened> &D, const std::string &Cid, uint64_t Size, const std::string &Hint, std::string &Err)
{
    std::shared_ptr<Opened> H = D->havePieces && D->pieceCid == Cid ? D : nullptr;
    const std::string Fo = Dir(D->path);
    for (int Pass = 0; !H && Pass < 2; ++Pass)
    {
        if (const auto It = folders[Fo].byFile.find(Cid); It != folders[Fo].byFile.end())
            for (const std::string &P : It->second) { std::string E2; if (auto X = delta(P, E2, std::string()); X && X->havePieces && X->pieceCid == Cid) { H = X; break; } }
        if (!H && Pass == 0) { std::string E2; storageOf(Fo, std::string(), E2); }   // (opens the folder's deltas not seen yet)
    }
    if (!H) { Err = D->path + ": no delta here holds the pieces of file " + Cid; return nullptr; }
    if (H->pieceSize != Size) { Err = H->path + ": its pieces are of a file of " + std::to_string(H->pieceSize) + " bytes, not " + std::to_string(Size); return nullptr; }
    if (H->file0) return H->file0;
    std::vector<std::string> Of;
    if (!Hint.empty()) Of.push_back(Hint);
    {
        std::vector<std::string> More;
        HostIO::ReadDir(Fo, [&](const std::string &Nm) { if (Nm != Hint) More.push_back(Nm); });
        std::sort(More.begin(), More.end());
        Of.insert(Of.end(), More.begin(), More.end());
    }
    for (const std::string &Nm : Of)
    {
        HostIO::Stat St;
        if (HostIO::StatFollow(Fo + "/" + Nm, St) != 0 || St.isDir || St.size != Size) continue;
        std::string E2;
        auto F = OpenPath(Fo + "/" + Nm, E2);
        if (!F || F->size() != Size) continue;
        auto C = std::make_shared<CheckedFile>(F, H);
        const uint64_t N = (Size + kPieceBytes - 1) / kPieceBytes;
        if (N && (!C->piece(0) || !C->piece(N / 2) || !C->piece(N - 1))) continue;   // (of that size, but another file)
        H->file0 = C;
        return C;
    }
    Err = D->path + ": the file it reads (" + Cid + ", " + std::to_string(Size) + " bytes) is not beside it";
    return nullptr;
}

std::shared_ptr<ByteSource> Reader::baseFile(const std::string &Delta, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    const auto D = delta(Delta, Err, std::string());
    if (!D) return nullptr;
    const auto R = record(Delta, Err);
    if (!R) return nullptr;
    if (R->base != 'f') { Err = Delta + " does not start from a file"; return nullptr; }
    return fileOf(D, R->baseCid, R->baseSize, std::string(), Err);
}

bool Reader::pieces(const std::string &Delta, std::string &FileCid, uint64_t &Size, std::vector<std::array<unsigned char, 32>> &Out, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    const auto D = delta(Delta, Err, std::string());
    if (!D) return false;
    if (!D->havePieces) { Err = Delta + " holds no pieces"; return false; }
    FileCid = D->pieceCid; Size = D->pieceSize;
    const uint64_t N = (Size + kPieceBytes - 1) / kPieceBytes;
    Out.resize(static_cast<size_t>(N));
    for (uint64_t I = 0; I < N; ++I) if (!D->digest(I, Out[static_cast<size_t>(I)].data(), Err)) return false;
    return true;
}




// The record of THIS object, parsed from its own file when it holds none (an object the reader let go, read on by a
// source that holds it, has its own record, never that of whatever now stands at its path).
std::shared_ptr<const Record> Reader::recordOf(const std::shared_ptr<Opened> &D, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    if (D->rec) return D->rec;
    auto M = D->member(kRecord, Err);
    if (!M) return nullptr;
    if (M->size() > (256u << 20)) { Err = D->path + ": its record is over 256 MiB"; return nullptr; }
    std::string Z(static_cast<size_t>(M->size()), '\0'), T, Why;
    if (!M->preadAll(Z.data(), Z.size(), 0) || !Unzstd(reinterpret_cast<const unsigned char *>(Z.data()), Z.size(), T, Why)) { Err = D->path + ": its record does not read" + (Why.empty() ? std::string() : ": " + Why); return nullptr; }
    auto R = std::make_shared<Record>();
    if (!ParseRecord(T, *R, Why)) { Err = D->path + ": its record: " + Why; return nullptr; }
    if (!D->node.empty() && R->node != D->node) { Err = D->path + ": its record is of another node than its map"; return nullptr; }
    if (D->node.empty()) D->node = R->node;
    for (size_t I = 0; I < R->entries.size(); ++I) R->at.emplace(R->entries[I].path, I);
    D->rec = R;
    D->recWeight = 3 * T.size();
    D->weight += D->recWeight;
    return R;
}

std::shared_ptr<const Record> Reader::record(const std::string &Delta, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    const auto D = delta(Delta, Err, std::string());
    return D ? recordOf(D, Err) : nullptr;
}


constexpr size_t kWideRead = 1u << 20;                       // a read this long may be made on several threads (vgthreads::WideReads)

// ---- THE WALK (decision 38: the records are the read path). A read of bytes [Off, Off+Len) of a path at a version is
// resolved range by range: the version that last wrote the path is found by stepping over the versions that did not
// touch it (one look-up each); the pieces of its line the range falls in are found by bisection; a piece of new bytes
// is read, a piece of the base (or of the node's own anchor) becomes a read of that path's bytes one level down. Only
// the bytes asked for are followed, nothing is made whole on the way, and nothing is kept after the read: what gen 9's
// deltas did over one flat space, here over paths. A container closed by a plugin is closed from its content and
// record, themselves read this way.
namespace {
struct RecSource : ByteSource
{
    Reader *r = nullptr;
    // (a source openByRecord gave: the reader it reads through, held when a shared_ptr owns it (delta3.h). Not one a
    // closed container reads (closedByRecord): the reader keeps those, and they would keep it)
    std::shared_ptr<Reader> keep;
    std::shared_ptr<Reader::Opened> d;
    std::string path;
    uint64_t n = 0;
    std::mutex em;
    std::string err;                                         // (em) why its last failed read failed
    ssize_t pread(void *Buf, size_t Len, uint64_t Off) override
    {
        if (Off >= n || !Len) return 0;
        Len = static_cast<size_t>(std::min<uint64_t>(Len, n - Off));
        std::string Err;
        if (r->readByRecord(d, path, Off, Len, static_cast<char *>(Buf), Err)) return static_cast<ssize_t>(Len);
        { std::lock_guard<std::mutex> G(em); err = Err; }
        return -EIO;
    }
    uint64_t size() const override { return n; }
};
}

// The version that last wrote Path, from D down its bases (D itself when its record lists it, or when it has no node
// under it); its record in *Rec.
std::shared_ptr<Reader::Opened> Reader::owner(const std::shared_ptr<Opened> &D, const std::string &Path, std::shared_ptr<const Record> &Rec, uint64_t &Steps, std::string &Err)
{
    std::shared_ptr<Opened> At = D;
    for (;;)
    {
        Rec = recordOf(At, Err);
        if (!Rec) return nullptr;
        if (Rec->at.count(Path) || Rec->base != 'n') return At;
        if (++Steps > kMaxWork) { Err = D->path + ": " + Path + ": reading it takes more steps than any file's read (a delta that does not read)"; return nullptr; }
        const std::string Bp = storageOf(Dir(At->path), Rec->baseCid, Err);
        if (Bp.empty()) return nullptr;
        const auto B = delta(Bp, Err, Rec->baseCid);
        if (!B || !record(B->path, Err)) return nullptr;
        if (B->node != Rec->baseCid) { Err = B->path + " is not a delta of node " + Rec->baseCid; return nullptr; }
        if (B == At) { Err = At->path + ": " + Path + " is made of itself"; return nullptr; }
        At = B;
    }
}

// How many bytes Path is at D (its line's pieces added up; a closed container's size from its content and record)
bool Reader::sizeByRecord(const std::shared_ptr<Opened> &D, const std::string &Path, uint64_t &N, std::string &Err)
{
    std::shared_ptr<const Record> Rec;
    std::shared_ptr<Opened> At;
    size_t Ix = 0;
    {
        std::lock_guard<std::recursive_mutex> G(mu);
        uint64_t Steps = 0;
        At = owner(D, Path, Rec, Steps, Err);
        if (!At) return false;
        const auto It = Rec->at.find(Path);
        if (It == Rec->at.end())
        {
            if (Rec->base == 'f' && Path.empty()) { N = Rec->baseSize; return true; }
            Err = D->path + ": nothing makes " + Path;
            return false;
        }
        const Entry &E = Rec->entries[It->second];
        if (E.kind != 0) { Err = D->path + ": " + Path + " is no file of it (gone, a folder or a link)"; return false; }
        if (E.m.enc.empty())
        {
            N = 0;
            for (const Piece &P : E.m.pieces) N += P.b - P.a;
            return true;
        }
        Ix = It->second;
    }
    // (a closed container's size is its plugin's to say, and the plugin may read its content to say it: asked with the
    // reader's lock FREE. A plugin's source is locked while it reads, and reads through this reader: held here, the
    // reader's lock and a source's were taken in both orders by two walks at once. Review of 27 December.)
    const auto S = closedByRecord(At, Ix, Err);
    if (!S) return false;
    N = S->size();
    return true;
}

std::shared_ptr<ByteSource> Reader::closedByRecord(const std::shared_ptr<Opened> &At, size_t I, std::string &Err)
{
    {   // (under the reader's lock: reads on several threads close containers of one delta, and trim empties this)
        std::lock_guard<std::recursive_mutex> G(mu);
        if (const auto It = At->closedRec.find(I); It != At->closedRec.end()) return It->second;
    }
    // (held here by its own pointer: a delta let go between reads drops its parsed record, and another thread may be
    // let go of this one while this read is under way. 23 December: World of Goo's proof read a dropped record)
    const std::shared_ptr<const Record> Rec = recordOf(At, Err);
    if (!Rec || I >= Rec->entries.size()) { if (Err.empty()) Err = At->path + ": its record does not read"; return nullptr; }
    const Entry &E = Rec->entries[I];
    const vg_plugin *P = plugins::Provider(E.m.enc);
    if (!P) { Err = At->path + ": nothing in this build closes " + E.m.enc; return nullptr; }
    if (E.m.args.size() < 2 || E.m.args.size() > kMaxInputs) { Err = At->path + ": " + E.path + " is closed from inputs no container has"; return nullptr; }
    std::vector<std::shared_ptr<ByteSource>> In;
    for (const Ref &A : E.m.args)
    {
        if (A.path == E.path) { Err = At->path + ": " + E.path + " is closed from itself"; return nullptr; }
        auto S = std::make_shared<RecSource>();
        S->r = this; S->d = At; S->path = A.path;
        if (!sizeByRecord(At, A.path, S->n, Err)) return nullptr;
        In.push_back(std::move(S));
    }
    std::vector<std::shared_ptr<ByteSource>> Sides(In.begin() + 2, In.end());
    auto S = plugins::CodedSource(*P, In[0], In[1], Err, std::move(Sides));
    if (S)
    {   // (kept only on the object the reader still holds: one let go, read on by a source that holds it, would keep
        // the container, and the container it, with nobody left to let either go)
        std::lock_guard<std::recursive_mutex> G(mu);
        // (two reads may have made it at once, the lock being free while a plugin's source is opened: the first kept is
        // the one both read, so that its encoder goes on from one to the other)
        if (const auto Io = opened.find(At->path); Io != opened.end() && Io->second == At)
        {
            const auto [Ic, New] = At->closedRec.emplace(I, S);
            if (New) At->weight += 65536; else return Ic->second;
        }
    }
    return S;
}

std::string Reader::lastReadError(ByteSource *Of)
{
    // (of one source openByRecord gave: its own last failure, whatever other reads the reader served meanwhile)
    if (auto *S = dynamic_cast<RecSource *>(Of)) { std::lock_guard<std::mutex> G(S->em); return S->err; }
    std::lock_guard<std::recursive_mutex> G(mu);
    return lastErr;
}

bool Reader::readByRecord(const std::shared_ptr<Opened> &D0, const std::string &Path0, uint64_t Off0, size_t Len0, char *Buf0, std::string &Err)
{
    // The reader's lock is held while the records are looked into (which version wrote the path, which pieces the
    // range falls in), and NOT while bytes are read: new bytes decompressed, a container closed by its plugin, a file
    // read. Held throughout, as it was until 26 December, every walk of the process ran one at a time: a deep proof
    // made its files on one thread however many it had (World of Goo 2: hours; each image of a 900 MB archive closed
    // again by its plugin, in turn). What is read outside the lock is held by pointers of this read's own.
    //
    // A wide read (kWideRead and up, where a tool asked for wide reads) whose range falls in several pieces is worked
    // on by the threads the process has to spare as well: the ranges still to read are one list, under the lock, and
    // each thread takes one, looks it up under the lock and reads it outside. A helper only ever TRIES the lock: when
    // the caller came in holding it already (a container's size asked while a file is opened), the helpers get
    // nothing and the caller reads it all, as before.
    struct Job { std::shared_ptr<Opened> d; std::string path; uint64_t off; size_t len; char *buf; };
    // (the ranges still to read, taken in the order they were found: a plugin's source read at rising offsets goes on
    // from where it was, read backwards it starts over. Taken last-found-first, as they were, a member in several
    // ranges of one closed container closed it again for each)
    struct Shared { std::deque<Job> St; size_t InFlight = 0; bool Failed = false; std::string Err; uint64_t Steps = 0; } Sh;
    // (called with G held, returns with it held: until nothing is left to read and nobody is reading, or one failed)
    auto Work = [&](std::unique_lock<std::recursive_mutex> &G, const std::function<void()> &AfterEach, bool Helper) {
        auto Unlocked = [&](const std::function<bool()> &Read) { G.unlock(); const bool Ok = Read(); G.lock(); return Ok; };
        auto Fail = [&](const std::string &Why) { if (!Sh.Failed) { Sh.Failed = true; Sh.Err = Why; } };
        while (!Sh.Failed)
        {
            if (Sh.St.empty())
            {
                if (!Sh.InFlight) break;
                G.unlock(); std::this_thread::sleep_for(std::chrono::microseconds(200)); G.lock();   // (another thread's read may add ranges)
                continue;
            }
            Job J = std::move(Sh.St.front());
            Sh.St.pop_front();
            ++Sh.InFlight;
            if (Helper) ++vgthreads::Helped();
            struct Out_ { size_t &N; ~Out_() { --N; } } Leaving{ Sh.InFlight };
            std::string LErr;
            std::shared_ptr<const Record> Rec;
            const auto At = owner(J.d, J.path, Rec, Sh.Steps, LErr);
            if (!At) { Fail(LErr); break; }
            const auto It = Rec->at.find(J.path);
            if (It == Rec->at.end())
            {
                if (Rec->base == 'f' && J.path.empty())
                {   // (the file it starts from, known and checked by its pieces)
                    const auto F = fileOf(At, Rec->baseCid, Rec->baseSize, std::string(), LErr);
                    if (!F) { Fail(LErr); break; }
                    if (J.off + J.len > F->size() || !Unlocked([&] { return F->preadAll(J.buf, J.len, J.off); })) { Fail(At->path + ": the file it starts from does not read (or is not the file its pieces say)"); break; }
                    if (AfterEach) AfterEach();
                    continue;
                }
                Fail(D0->path + ": nothing makes " + J.path);
                break;
            }
            const Entry &E = Rec->entries[It->second];
            if (!E.m.enc.empty())
            {
                // (made with the lock free: opening a plugin's source may read its content, through this reader)
                const size_t Ix = It->second;
                G.unlock();
                const auto S = closedByRecord(At, Ix, LErr);
                G.lock();
                if (!S) { Fail(LErr); break; }
                if (J.off + J.len > S->size() || !Unlocked([&] { return S->preadAll(J.buf, J.len, J.off); })) { Fail(At->path + ": " + J.path + " does not close"); break; }
                if (AfterEach) AfterEach();
                continue;
            }
            std::shared_ptr<const std::vector<uint64_t>> Ends;
            if (const auto Ie = At->ends.find(It->second); Ie != At->ends.end()) Ends = Ie->second;
            else
            {
                auto V = std::make_shared<std::vector<uint64_t>>();
                V->reserve(E.m.pieces.size());
                uint64_t Sum = 0;
                for (const Piece &P : E.m.pieces) { Sum += P.b - P.a; V->push_back(Sum); }
                Ends = V;
                if (E.m.pieces.size() > 8) { At->ends[It->second] = Ends; At->weight += 8 * V->size(); }   // (a short line is added up each time)
            }
            if (Ends->empty() || J.off + J.len > Ends->back()) { Fail(At->path + ": a read past the end of " + J.path); break; }
            size_t K = static_cast<size_t>(std::upper_bound(Ends->begin(), Ends->end(), J.off) - Ends->begin());
            uint64_t Pos = J.off;
            size_t Left = J.len;
            char *Out = J.buf;
            std::shared_ptr<Opened> BaseD;
            bool Bad = false;
            for (; Left && !Bad && !Sh.Failed; ++K)
            {
                if (++Sh.Steps > kMaxWork) { Fail(D0->path + ": " + Path0 + ": reading it takes more steps than any file's read (a delta that does not read)"); Bad = true; break; }
                const Piece &P = E.m.pieces[K];
                const uint64_t In = Pos - (K ? (*Ends)[K - 1] : 0);
                const size_t Take = static_cast<size_t>(std::min<uint64_t>(Left, (P.b - P.a) - In));
                if (P.k == Piece::Zero) std::memset(Out, 0, Take);
                else if (P.k == Piece::New)
                {
                    const auto Nw = At->news(LErr);
                    if (!Nw) { Fail(LErr); Bad = true; break; }
                    if (P.a + In + Take > Nw->size() || !Unlocked([&] { return Nw->preadAll(Out, Take, P.a + In); })) { Fail(At->path + ": " + J.path + " reads past the end of its new bytes"); Bad = true; break; }
                }
                else if (P.k == Piece::Own)
                {
                    if (P.path == J.path) { Fail(At->path + ": " + J.path + " is a piece of itself"); Bad = true; break; }
                    Sh.St.push_back({ At, P.path, P.a + In, Take, Out });
                }
                else if (P.k == Piece::Base)
                {
                    if (Rec->base == 'n')
                    {
                        if (!BaseD)
                        {
                            const std::string Bp = storageOf(Dir(At->path), Rec->baseCid, LErr);
                            if (Bp.empty()) { Fail(LErr); Bad = true; break; }
                            BaseD = delta(Bp, LErr, Rec->baseCid);
                            if (!BaseD) { Fail(LErr); Bad = true; break; }
                        }
                        Sh.St.push_back({ BaseD, P.path, P.a + In, Take, Out });
                    }
                    else if (Rec->base == 'f' && P.path.empty()) Sh.St.push_back({ At, std::string(), P.a + In, Take, Out });
                    else { Fail(At->path + ": " + J.path + " copies from " + P.path + ", and it has no such base"); Bad = true; break; }
                }
                else { Fail(At->path + ": a piece a record may not hold"); Bad = true; break; }
                Pos += Take; Out += Take; Left -= Take;
            }
            if (Bad) break;
            if (AfterEach) AfterEach();
        }
    };
    std::unique_lock<std::recursive_mutex> G(mu);
    struct Say { std::string &E, &L; ~Say() { if (!E.empty()) L = E; } } Say_{ Err, lastErr };
    Sh.St.push_back({ D0, Path0, Off0, Len0, Buf0 });
    std::vector<std::thread> Pool;
    std::atomic<bool> Done{ false };
    unsigned Extra = 0;
    const bool Wide = Len0 >= kWideRead && vgthreads::WideReads().load(std::memory_order_relaxed);
    // (helpers are asked for once, when a range has turned into several: G is held here)
    bool Asked = false;
    const std::function<void()> Ask = [&] {
        if (Extra || Asked || Sh.St.size() < 2) return;
        const unsigned Lent = vgthreads::Borrow(static_cast<unsigned>(std::min<size_t>(Sh.St.size() - 1, 31)));
        try
        {
            for (; Extra < Lent; ++Extra)
                Pool.emplace_back([&] {
                    std::unique_lock<std::recursive_mutex> Gh(mu, std::defer_lock);
                    while (!Done.load())
                    {
                        if (!Gh.try_lock()) { std::this_thread::sleep_for(std::chrono::microseconds(200)); continue; }
                        Work(Gh, nullptr, true);
                        Gh.unlock();
                        break;
                    }
                });
        }
        catch (const std::system_error &) {}                 // (no more threads to be had: the ones started help)
        vgthreads::Return(Lent - Extra);
        if (Lent && !Extra) Asked = true;
    };
    Work(G, Wide ? Ask : std::function<void()>(), false);
    if (Extra)
    {   // (the helpers are let finish with the lock free; a caller that holds it from outside has done all the reading itself)
        Done.store(true);
        G.unlock();
        for (std::thread &T : Pool) T.join();
        G.lock();
        vgthreads::Return(Extra);
    }
    if (Sh.Failed) { Err = Sh.Err; return false; }
    return true;
}

std::shared_ptr<ByteSource> Reader::openByRecord(const std::string &Delta, const std::string &Path, std::string &Err, const std::string &NodeCid)
{
    auto S = std::make_shared<RecSource>();
    {
        std::lock_guard<std::recursive_mutex> G(mu);
        const auto D = delta(Delta, Err, std::string());
        if (!D || !record(Delta, Err)) return nullptr;
        if (!NodeCid.empty() && D->node != NodeCid) { Err = Delta + " is not a delta of node " + NodeCid + " (it is " + D->node + "'s)"; return nullptr; }
        trim();
        S->r = this; S->keep = weak_from_this().lock(); S->d = D; S->path = Path;
    }
    // (its size with the lock free: a closed container's is asked of its plugin)
    if (!sizeByRecord(S->d, Path, S->n, Err)) return nullptr;
    return S;
}


// ============================================================================================================
// THE MAP (decision 39)
// ============================================================================================================
struct Reader::Flat
{
    // A part of an entry, 16 bytes: where it ends in the entry (48 bits), where it starts in its source (48 bits), and
    // the source (32 bits). An entry or a source past 256 TiB is refused when the map is made.
    struct Part
    {
        uint64_t a = 0, b = 0;
        static constexpr uint64_t M48 = (1ull << 48) - 1;
        Part() = default;
        Part(uint64_t End, uint64_t Off, uint32_t Src) : a(End | (static_cast<uint64_t>(Src & 0xffff) << 48)), b(Off | (static_cast<uint64_t>(Src >> 16) << 48)) {}
        uint64_t end() const { return a & M48; }
        uint64_t off() const { return b & M48; }
        uint32_t src() const { return static_cast<uint32_t>(a >> 48) | (static_cast<uint32_t>(b >> 48) << 16); }
        void grow(uint64_t By) { a += By; }
    };
    static constexpr uint64_t kWhole = Part::M48;                             // (a closed container: its size is its plugin's to say)
    using List = std::vector<Part>;
    struct Closed { std::string enc; std::vector<std::shared_ptr<const List>> args; };
    struct Src
    {
        char kind = 'z';                                                      // 'z' zeros, 'n' a delta's new bytes, 'f' the file the chain starts from, 'c' a closed container
        std::string delta, cid;                                               // ('n') the delta; ('f') the delta naming the file, its CID
        uint64_t size = 0;
        std::shared_ptr<Closed> closed;
        std::shared_ptr<ByteSource> open;                                     // (made when first read)
    };
    Reader *r = nullptr;                                                      // (not held: a map is read through the reader's own calls, or a source openFlat or openFlatAt gave, which holds it; the reader may hold a map, openListed)
    std::deque<Src> srcs;                                                     // 0: zeros
    std::mutex mu;                                                            // (guards the sources' opening)
    struct Hash { using is_transparent = void; size_t operator()(std::string_view S) const { return std::hash<std::string_view>()(S); } };
    std::unordered_map<std::string, std::shared_ptr<const List>, Hash, std::equal_to<>> at;
    std::set<std::string> folders;                                            // (the version's folders that a record names: the empty ones)
    std::map<std::string, std::string> links;                                 // (its links, each its target)
    std::unordered_map<std::string, std::vector<std::shared_ptr<const List>>> snap;   // (a delta: its node's wanted entries, in the order asked)
    std::vector<std::string> chain;                                           // (the deltas folded, top first)

    static void push(List &L, uint32_t Src, uint64_t Off, uint64_t Len)
    {
        if (!Len) return;
        if (!L.empty())
        {
            Part &P = L.back();
            const uint64_t Start = L.size() > 1 ? L[L.size() - 2].end() : 0;
            if (P.src() == Src && (Src == 0 || P.off() + (P.end() - Start) == Off)) { P.grow(Len); return; }
            L.emplace_back(P.end() + Len, Off, Src);
            return;
        }
        L.emplace_back(Len, Off, Src);
    }
    // bytes [A, B) of From, onto L
    static bool slice(List &L, const List &From, uint64_t A, uint64_t B)
    {
        if (A == B) return true;
        if (From.size() == 1 && From[0].end() == kWhole) { push(L, From[0].src(), From[0].off() + A, B - A); return true; }
        if (From.empty() || B > From.back().end()) return false;
        size_t K = From.size() <= 4 ? 0 : static_cast<size_t>(std::upper_bound(From.begin(), From.end(), A, [](uint64_t V, const Part &P) { return V < P.end(); }) - From.begin());
        while (From[K].end() <= A) ++K;
        for (uint64_t Pos = A; Pos < B; ++K)
        {
            const uint64_t Start = K ? From[K - 1].end() : 0, Take = std::min(B, From[K].end()) - Pos;
            const uint32_t S = From[K].src();
            push(L, S, S ? From[K].off() + (Pos - Start) : 0, Take);
            Pos += Take;
        }
        return true;
    }
    std::shared_ptr<ByteSource> source(uint32_t I, std::string &Err);
};

namespace {
struct FlatSource : ByteSource
{
    std::atomic<bool> told{ false };
    std::shared_ptr<Reader::Flat> f;
    // (a source openFlat or openFlatAt gave: the reader its map reads through (Flat::source, by a plain pointer), held
    // when a shared_ptr owns it (delta3.h). Not a closed container's input (Flat::source): its map holds that one, and a
    // reader may hold the map (openListed), so it would hold itself)
    std::shared_ptr<Reader> reader;
    std::shared_ptr<const Reader::Flat::List> l;
    uint64_t n = 0;
    ssize_t pread(void *Buf, size_t Len, uint64_t Off) override
    {
        if (Off >= n || !Len) return 0;
        Len = static_cast<size_t>(std::min<uint64_t>(Len, n - Off));
        const auto &L = *l;
        size_t K = L.size() == 1 ? 0 : static_cast<size_t>(std::upper_bound(L.begin(), L.end(), Off, [](uint64_t V, const Reader::Flat::Part &P) { return V < P.end(); }) - L.begin());
        char *Out = static_cast<char *>(Buf);
        // one part of the list into its place in the caller's buffer
        auto One = [&](size_t Kp, uint64_t Pos, uint64_t Take) {
            const uint64_t Start = Kp ? L[Kp - 1].end() : 0;
            char *To = Out + (Pos - Off);
            if (L[Kp].src() == 0) { std::memset(To, 0, static_cast<size_t>(Take)); return true; }
            std::string Err;
            const auto S = f->source(L[Kp].src(), Err);
            if (S && S->preadAll(To, static_cast<size_t>(Take), L[Kp].off() + (Pos - Start))) return true;
            // (said once a file: a game's read error far from here names nothing)
            if (!told.exchange(true)) std::fprintf(stderr, "vidyagodfs: a file of a version does not read through its map (%s)\n", Err.empty() ? "a source's bytes do not read" : Err.c_str());
            return false;
        };
        // (a wide read over several parts: the parts made on the threads the process has to spare, each straight into
        // its place. An archive of a thousand members, each closed again by its plugin, was made one member at a time
        // however many threads stood idle.)
        struct Bit { size_t K; uint64_t Pos, Take; };
        std::vector<Bit> Bits;
        if (Len >= kWideRead && vgthreads::WideReads().load(std::memory_order_relaxed))
        {
            size_t Kq = K;
            for (uint64_t Pos = Off, Left = Len; Left; ++Kq)
            {
                if (Kq >= L.size()) return -EIO;
                const uint64_t Take = std::min<uint64_t>(Left, (L[Kq].end() == Reader::Flat::kWhole ? n : L[Kq].end()) - Pos);
                Bits.push_back({ Kq, Pos, Take });
                Pos += Take; Left -= Take;
            }
            // (what one thread takes at a time: the parts of one closed container, all of them, in order (its plugin's
            // source goes on from where it was when read at rising offsets, and starts over when read backwards: two
            // threads on one source would each make it start over); of anything else, four parts)
            std::vector<std::vector<uint32_t>> Units;
            {
                std::unordered_map<uint32_t, size_t> ByClosed;
                size_t Open = SIZE_MAX;
                for (size_t I = 0; I < Bits.size(); ++I)
                {
                    const uint32_t Sid = L[Bits[I].K].src();
                    if (Sid && Sid < f->srcs.size() && f->srcs[Sid].kind == 'c')
                    {
                        const auto [It, New] = ByClosed.emplace(Sid, Units.size());
                        if (New) Units.emplace_back();
                        Units[It->second].push_back(static_cast<uint32_t>(I));
                        continue;
                    }
                    if (Open == SIZE_MAX || Units[Open].size() >= 4) { Open = Units.size(); Units.emplace_back(); }
                    Units[Open].push_back(static_cast<uint32_t>(I));
                }
            }
            if (const unsigned Lent = Units.size() >= 2 ? vgthreads::Borrow(static_cast<unsigned>(std::min<size_t>(Units.size() - 1, 31))) : 0)
            {
                std::atomic<size_t> Next{ 0 };
                std::atomic<bool> Bad{ false };
                auto Work = [&](bool Helper) {
                    for (size_t U; !Bad.load() && (U = Next.fetch_add(1)) < Units.size();)
                    {
                        if (Helper) ++vgthreads::Helped();
                        for (uint32_t J : Units[U])
                            if (!One(Bits[J].K, Bits[J].Pos, Bits[J].Take)) { Bad.store(true); break; }
                    }
                };
                std::vector<std::thread> Pool;
                unsigned Extra = 0;
                try { for (; Extra < Lent; ++Extra) Pool.emplace_back(Work, true); }
                catch (const std::system_error &) {}         // (no more threads to be had: the ones started help)
                Work(false);
                for (std::thread &T : Pool) T.join();
                vgthreads::Return(Lent);
                return Bad.load() ? -EIO : static_cast<ssize_t>(Len);
            }
            for (const Bit &B : Bits) if (!One(B.K, B.Pos, B.Take)) return -EIO;
            return static_cast<ssize_t>(Len);
        }
        for (uint64_t Pos = Off, Left = Len; Left; ++K)
        {
            if (K >= L.size()) return -EIO;
            const uint64_t Take = std::min<uint64_t>(Left, (L[K].end() == Reader::Flat::kWhole ? n : L[K].end()) - Pos);
            if (!One(K, Pos, Take)) return -EIO;
            Pos += Take; Left -= Take;
        }
        return static_cast<ssize_t>(Len);
    }
    uint64_t size() const override { return n; }
};
uint64_t ListBytes(Reader::Flat &F, const Reader::Flat::List &L, std::string &Err, bool &Ok)
{
    Ok = true;
    if (L.size() == 1 && L[0].end() == Reader::Flat::kWhole) { const auto Inner = F.source(L[0].src(), Err); if (!Inner) { Ok = false; return 0; } return Inner->size(); }
    return L.empty() ? 0 : L.back().end();
}
}

std::shared_ptr<ByteSource> Reader::Flat::source(uint32_t I, std::string &Err)
{
    Src &X = srcs[I];
    {
        std::lock_guard<std::mutex> G(mu);
        if (X.open) return X.open;
    }
    std::shared_ptr<ByteSource> S;
    if (X.kind == 'n') S = r->newsOf(X.delta, Err);
    else if (X.kind == 'f') S = r->fileFor(X.delta, X.cid, X.size, Err);
    else if (X.kind == 'c')
    {
        const vg_plugin *P = plugins::Provider(X.closed->enc);
        if (!P) { Err = "nothing in this build closes " + X.closed->enc; return nullptr; }
        std::vector<std::shared_ptr<ByteSource>> In;
        for (const auto &A : X.closed->args)
        {
            auto F = std::make_shared<FlatSource>();
            // (the map is held by whoever reads: a source of it does not hold it, or it would hold itself)
            F->f = std::shared_ptr<Reader::Flat>(std::shared_ptr<Reader::Flat>(), this);
            F->l = A;
            bool Ok = true;
            F->n = ListBytes(*this, *A, Err, Ok);
            if (!Ok) return nullptr;
            In.push_back(std::move(F));
        }
        std::vector<std::shared_ptr<ByteSource>> Sides(In.begin() + 2, In.end());
        S = plugins::CodedSource(*P, In[0], In[1], Err, std::move(Sides));
    }
    if (!S) return nullptr;
    std::lock_guard<std::mutex> G(mu);
    if (!X.open) X.open = S;
    return X.open;
}

std::shared_ptr<ByteSource> Reader::newsOf(const std::string &Delta, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    const auto D = delta(Delta, Err, std::string());
    return D ? D->news(Err) : nullptr;
}

std::shared_ptr<ByteSource> Reader::fileFor(const std::string &Delta, const std::string &Cid, uint64_t Size, std::string &Err)
{
    std::lock_guard<std::recursive_mutex> G(mu);
    const auto D = delta(Delta, Err, std::string());
    return D ? fileOf(D, Cid, Size, std::string(), Err) : nullptr;
}

std::shared_ptr<ByteSource> Reader::openFlat(const std::shared_ptr<Flat> &F, const std::string &Path, std::string &Err)
{
    const auto It = F->at.find(std::string_view(Path));
    if (It == F->at.end()) { Err = "the version has no " + Path; return nullptr; }
    auto S = std::make_shared<FlatSource>();
    S->f = F; S->reader = weak_from_this().lock(); S->l = It->second;
    bool Ok = true;
    S->n = ListBytes(*F, *S->l, Err, Ok);
    return Ok ? S : nullptr;
}

std::shared_ptr<ByteSource> Reader::openFlatAt(const std::shared_ptr<Flat> &F, const std::string &Delta, size_t K, std::string &Err)
{
    const auto It = F->snap.find(Delta);
    if (It == F->snap.end() || K >= It->second.size() || !It->second[K]) { Err = Delta + ": its node has no such entry"; return nullptr; }
    auto S = std::make_shared<FlatSource>();
    S->f = F; S->reader = weak_from_this().lock(); S->l = It->second[K];
    bool Ok = true;
    S->n = ListBytes(*F, *S->l, Err, Ok);
    return Ok ? S : nullptr;
}

std::vector<std::string> Reader::flatChain(const std::shared_ptr<Flat> &F) { return F->chain; }

bool Reader::head(const std::string &Delta, Record &Out, std::string &Err)
{
    std::shared_ptr<ByteSource> M;
    {
        std::lock_guard<std::recursive_mutex> G(mu);
        const auto D = delta(Delta, Err, std::string());
        if (!D) return false;
        M = D->member(kRecord, Err);
    }
    std::string H, Why;
    size_t Body = 0;
    if (!M || !RecordHead(*M, H, Why)) { if (Err.empty()) Err = Delta + ": its record " + Why; return false; }
    if (!ParseHead(H, Out, Body, Why)) { Err = Delta + ": " + Why; return false; }
    return true;
}

bool Reader::headOf(const std::string &Delta, std::string &Node, std::string &BaseNode, std::string &Err)
{
    Record R;
    if (!head(Delta, R, Err)) return false;
    Node = R.node;
    BaseNode = R.base == 'n' ? R.baseCid : std::string();
    return true;
}

void Reader::flatKeep(const std::shared_ptr<Flat> &F, const std::vector<std::string> &Paths)
{
    decltype(F->at) Kept;
    Kept.reserve(Paths.size() * 2);
    for (const std::string &P : Paths) if (const auto It = F->at.find(std::string_view(P)); It != F->at.end()) Kept.emplace(It->first, It->second);
    F->at.swap(Kept);
}

bool Reader::flatList(const std::shared_ptr<Flat> &F, std::vector<Listed> &Out, std::string &Err)
{
    Out.clear();
    for (const auto &[P, Lp] : F->at)
    {
        if (P.find('#') != std::string::npos || P.compare(0, 5, "%WHEN") == 0) continue;   // (a part of a container; a file under a condition)
        Listed L;
        L.path = P; L.kind = 0;
        bool Ok = true;
        L.size = ListBytes(*F, *Lp, Err, Ok);
        if (!Ok) return false;
        Out.push_back(std::move(L));
    }
    for (const std::string &P : F->folders) { Listed L; L.path = P; L.kind = 1; Out.push_back(std::move(L)); }
    for (const auto &[P, T] : F->links) { Listed L; L.path = P; L.kind = 2; L.target = T; Out.push_back(std::move(L)); }
    std::sort(Out.begin(), Out.end(), [](const Listed &A, const Listed &B) { return A.path < B.path; });
    return true;
}

bool Reader::chain(const std::string &Delta, const std::string &NodeCid, std::vector<std::string> &Out, std::string &Err)
{
    Out.clear();
    std::set<std::string> Seen;
    std::string P = Delta, Want = NodeCid;
    for (;;)
    {
        Record R;
        if (!head(P, R, Err)) return false;
        if (!Want.empty() && R.node != Want) { Err = P + " is not a delta of node " + Want + " (it is " + R.node + "'s)"; return false; }
        if (!Seen.insert(P).second || Out.size() > kMaxRecordDepth) { Err = Delta + ": its bases go round in a ring"; return false; }
        Out.push_back(P);
        if (R.base == 'f') { std::lock_guard<std::recursive_mutex> G(mu); const auto D = delta(P, Err, std::string()); return D && fileOf(D, R.baseCid, R.baseSize, std::string(), Err) != nullptr; }
        if (R.base != 'n') return true;
        {
            std::lock_guard<std::recursive_mutex> G(mu);
            P = storageOf(Dir(P), R.baseCid, Err);
        }
        if (P.empty()) return false;
        Want = R.baseCid;
    }
}

std::shared_ptr<ByteSource> Reader::openListed(const Listed &L, std::string &Err)
{
    std::shared_ptr<Flat> Fm;
    {
        std::lock_guard<std::recursive_mutex> G(mu);
        for (const auto &[D, F] : listedFlats) if (D == L.delta) Fm = F;
    }
    if (!Fm)
    {
        Fm = flatten(L.delta, Err, L.node);
        if (!Fm) return nullptr;
        std::lock_guard<std::recursive_mutex> G(mu);
        listedFlats.emplace_back(L.delta, Fm);
        if (listedFlats.size() > 2) listedFlats.erase(listedFlats.begin());
    }
    return openFlat(Fm, L.path, Err);
}

bool Reader::flatParts(const std::shared_ptr<Flat> &F, const std::string &Path, std::vector<FlatPartInfo> &Out)
{
    Out.clear();
    const auto It = F->at.find(std::string_view(Path));
    if (It == F->at.end()) return false;
    uint64_t Was = 0;
    for (const Flat::Part &P : *It->second)
    {
        const Flat::Src &X = F->srcs[P.src()];
        FlatPartInfo I;
        I.kind = X.kind; I.delta = X.delta; I.cid = X.kind == 'c' ? X.closed->enc : X.cid;
        I.off = P.off(); I.len = P.end() == Flat::kWhole ? 0 : P.end() - Was;
        Was = P.end();
        Out.push_back(std::move(I));
    }
    return true;
}

void Reader::flatSize(const std::shared_ptr<Flat> &F, uint64_t &Paths, uint64_t &Fragments, uint64_t &Bytes)
{
    Paths = F->at.size(); Fragments = 0; Bytes = 0;
    std::set<const Flat::List *> Seen;                                        // (a list two paths share is counted once)
    for (const auto &[P, Lp] : F->at) { Bytes += P.size() + 16; if (Seen.insert(Lp.get()).second) { Fragments += Lp->size(); Bytes += Lp->size() * sizeof(Flat::Part); } }
}

namespace {
// A record's text as the fold wants it: made by any thread, in any order (nothing here looks at the map)
struct FlatRec
{
    std::string text, err;
    uint64_t zBytes = 0;
    enum : uint8_t { New, Zero, Own, Base, Arg };
    struct Piece { std::string_view path; uint64_t a = 0, b = 0; uint32_t own = UINT32_MAX; uint8_t k = New; };   // own: the entry of this record an Own or Arg piece names (found by the thread that took the record apart)
    struct Entry { std::string_view path, enc, target; uint64_t encSize = 0; uint32_t first = 0, count = 0; uint8_t kind = 0; bool own = false; };   // own: it names entries of its own record or anchor; kind: 0 made, 1 a folder, 2 a link, 3 gone
    std::vector<Entry> entries;
    std::vector<Piece> pieces;
    bool anyOwn = false, anyKind = false;
    double unzS = 0, parseS = 0;
};
bool SvNum(std::string_view S, uint64_t &V)
{
    if (S.empty() || S.size() > 19) return false;
    V = 0;
    for (const char C : S) { if (C < '0' || C > '9') return false; V = V * 10 + static_cast<uint64_t>(C - '0'); }
    return true;
}
bool SvRange(std::string_view S, uint64_t &A, uint64_t &B)
{
    const size_t D = S.find("..");
    return D != std::string_view::npos && SvNum(S.substr(0, D), A) && SvNum(S.substr(D + 2), B) && B > A && B <= Reader::Flat::Part::M48;
}
// (as AnchorPath: no empty, "." or ".." part, no leading or trailing '/', no control byte or backslash)
bool SvAnchorPath(std::string_view P)
{
    if (P.empty() || P.size() > kMaxPath || P.front() == '/' || P.back() == '/') return false;
    size_t Part = 0;
    for (size_t I = 0; I <= P.size(); ++I)
    {
        if (I == P.size() || P[I] == '/')
        {
            const size_t N = I - Part;
            if (N == 0 || (N == 1 && P[Part] == '.') || (N == 2 && P[Part] == '.' && P[Part + 1] == '.')) return false;
            Part = I + 1;
            continue;
        }
        const unsigned char C = static_cast<unsigned char>(P[I]);
        if (C < 0x20 || C == '\\' || C == 0x7f) return false;
    }
    return true;
}
bool SvCapability(std::string_view S)
{
    const size_t Sl = S.find('/');
    if (Sl == std::string_view::npos || Sl == 0 || Sl + 1 >= S.size() || S.size() > 64) return false;
    for (size_t I = 0; I < S.size(); ++I)
    {
        const char C = S[I];
        if (I == Sl) continue;
        if (!((C >= 'A' && C <= 'Z') || (C >= '0' && C <= '9') || C == '_')) return false;
    }
    return true;
}
// The body of a record (from Body on) into entries and pieces. False with R.err.
bool ParseFlat(FlatRec &R, size_t Body, const std::string &Name)
{
    const std::string &T = R.text;
    R.entries.reserve(T.size() / 96 + 1);
    R.pieces.reserve(T.size() / 48 + 1);
    for (size_t A = Body; A < T.size();)
    {
        const size_t End = T.find('\n', A);
        if (End == std::string::npos) { R.err = Name + ": a last line without its end"; return false; }
        const size_t T1 = T.find('\t', A);
        FlatRec::Entry E;
        E.first = static_cast<uint32_t>(R.pieces.size());
        if ((T1 == std::string::npos || T1 >= End) && End > A + 1 && T[End - 1] == '/')
        {   // "<path>/": a folder
            E.kind = 1; E.path = std::string_view(T).substr(A, End - 1 - A);
            if (!SvAnchorPath(E.path)) { R.err = Name + ": a folder whose path does not read"; return false; }
            R.entries.push_back(E); R.anyKind = true;
            A = End + 1;
            continue;
        }
        if (T1 == std::string::npos || T1 >= End) { R.err = Name + ": an entry without its '='"; return false; }
        E.path = std::string_view(T).substr(A, T1 - A);
        if (!SvAnchorPath(E.path)) { R.err = Name + ": an entry whose path does not read"; return false; }
        if (T1 + 2 == End && T[T1 + 1] == '-')
        {   // "<path> -": gone
            E.kind = 3;
            R.entries.push_back(E); R.anyKind = true;
            A = End + 1;
            continue;
        }
        if (T1 + 4 < End && T[T1 + 1] == '-' && T[T1 + 2] == '>' && T[T1 + 3] == '\t')
        {   // "<path> -> <target>": a link
            E.kind = 2; E.target = std::string_view(T).substr(T1 + 4, End - T1 - 4);
            if (E.target.size() > kMaxPath) { R.err = Name + ": a link whose target does not read"; return false; }
            R.entries.push_back(E); R.anyKind = true;
            A = End + 1;
            continue;
        }
        size_t Eq = T1 + 1;
        if (!(Eq < End && T[Eq] == '=' && (Eq + 1 == End || T[Eq + 1] == '\t')))
        {   // (an entry no node lists: path, size, CID, then '=')
            const size_t T2 = T.find('\t', Eq), T3 = T2 == std::string::npos || T2 >= End ? std::string::npos : T.find('\t', T2 + 1);
            if (T3 == std::string::npos || T3 + 1 >= End || T[T3 + 1] != '=' || !(T3 + 2 == End || T[T3 + 2] == '\t')) { R.err = Name + ": an entry without its '='"; return false; }
            uint64_t Sz = 0;
            if (!SvNum(std::string_view(T).substr(Eq, T2 - Eq), Sz) || !CidText(T.substr(T2 + 1, T3 - T2 - 1))) { R.err = Name + ": an entry whose size or CID does not read (" + std::string(E.path) + ")"; return false; }
            Eq = T3 + 1;
        }
        size_t F = Eq + 1 < End ? Eq + 2 : End;
        bool Closing = false, FirstField = true;
        while (F < End)
        {
            size_t F2 = T.find('\t', F);
            if (F2 == std::string::npos || F2 > End) F2 = End;
            const std::string_view S = std::string_view(T).substr(F, F2 - F);
            if (FirstField)
            {
                FirstField = false;
                Closing = !(S == "zero" || S == "new" || (!S.empty() && S[0] == '/') || S.substr(0, 2) == "./");
                if (Closing)
                {
                    if (!SvCapability(S)) { R.err = Name + ": a closing line that does not read (" + std::string(E.path) + ")"; return false; }
                    E.enc = S; E.own = true; R.anyOwn = true;
                    // (then the container's size)
                    size_t F3 = F2 >= End ? End : T.find('\t', F2 + 1);
                    if (F3 == std::string::npos || F3 > End) F3 = End;
                    if (F2 >= End || !SvNum(std::string_view(T).substr(F2 + 1, F3 - F2 - 1), E.encSize) || E.encSize > Reader::Flat::Part::M48 - 1) { R.err = Name + ": a closing line without the container's size (" + std::string(E.path) + ")"; return false; }
                    F = F3 + 1;
                    continue;
                }
            }
            FlatRec::Piece P;
            if (Closing) { P.k = FlatRec::Arg; P.path = S; F = F2 + 1; }
            else
            {
                if (F2 >= End) { R.err = Name + ": pieces that do not pair up (" + std::string(E.path) + ")"; return false; }
                size_t F3 = T.find('\t', F2 + 1);
                if (F3 == std::string::npos || F3 > End) F3 = End;
                if (!SvRange(std::string_view(T).substr(F2 + 1, F3 - F2 - 1), P.a, P.b)) { R.err = Name + ": a range that does not read in " + std::string(E.path); return false; }
                if (S == "new") P.k = FlatRec::New;
                else if (S == "zero") P.k = FlatRec::Zero;
                else if (S.substr(0, 2) == "./") { P.k = FlatRec::Own; P.path = S.substr(2); E.own = true; R.anyOwn = true; }
                else if (!S.empty() && S[0] == '/') { P.k = FlatRec::Base; P.path = S.substr(1); }
                else { R.err = Name + ": a source that does not read in " + std::string(E.path); return false; }
                F = F3 + 1;
            }
            R.pieces.push_back(P);
        }
        E.count = static_cast<uint32_t>(R.pieces.size()) - E.first;
        if (Closing && (E.count < 2 || E.count > kMaxInputs)) { R.err = Name + ": " + std::string(E.path) + " is closed from inputs no container has"; return false; }
        if (E.count > kMaxPieces) { R.err = Name + ": more pieces than a file has"; return false; }
        R.entries.push_back(E);
        if (R.entries.size() > kMaxEntries) { R.err = Name + ": over the entries a record may hold"; return false; }
        A = End + 1;
    }
    if (R.anyOwn)
    {   // (the entries of this record that others of it name, found here: the fold then looks nothing up for them)
        std::unordered_map<std::string_view, uint32_t> Ix;
        Ix.reserve(R.entries.size() * 2);
        for (size_t I = 0; I < R.entries.size(); ++I) Ix.emplace(R.entries[I].path, static_cast<uint32_t>(I));
        for (const FlatRec::Entry &E : R.entries)
            if (E.own)
                for (uint32_t J = 0; J < E.count; ++J)
                {
                    FlatRec::Piece &P = R.pieces[E.first + J];
                    if (P.k == FlatRec::Own || P.k == FlatRec::Arg) if (const auto It = Ix.find(P.path); It != Ix.end()) P.own = It->second;
                }
    }
    return true;
}
// The first bytes of a record (its head lines) without decompressing the rest
bool RecordHead(ByteSource &M, std::string &Head, std::string &Err)
{
    // (a block is decoded whole: input is fed until the head's end, an empty line, has come out, or the member ends)
    Head.assign(65536, '\0');
    ZSTD_DCtx *D = ZSTD_createDCtx();
    ZSTD_outBuffer Out{ Head.data(), Head.size(), 0 };
    std::string Z;
    bool Bad = false, Ended = false;
    for (uint64_t At = 0; At < M.size() && !Ended && !Bad && Out.pos < Out.size;)
    {
        const size_t N = static_cast<size_t>(std::min<uint64_t>(M.size() - At, At == 0 ? 16384 : 131072));
        Z.resize(N);
        if (!M.preadAll(Z.data(), N, At)) { Bad = true; Err = "does not read"; break; }
        ZSTD_inBuffer In{ Z.data(), N, 0 };
        while (In.pos < In.size && Out.pos < Out.size)
        {
            const size_t Rc = ZSTD_decompressStream(D, &Out, &In);
            if (ZSTD_isError(Rc)) { Bad = true; Err = "is not zstd"; break; }
            if (std::string_view(Head.data(), Out.pos).find("\n\n") != std::string_view::npos) { Ended = true; break; }
            if (Rc == 0) break;
        }
        At += N;
    }
    ZSTD_freeDCtx(D);
    if (Bad) return false;
    Head.resize(Out.pos);
    return true;
}
}

std::shared_ptr<Reader::Flat> Reader::flatten(const std::string &Delta, std::string &Err, const std::string &NodeCid, FlatStats *Stats, const FlatWanted *Wanted, const std::shared_ptr<Flat> &Onto)
{
    auto Clk = [] { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); };
    const double Tc0 = Clk();
    // 1. THE CHAIN, top to bottom: each record's head (its first bytes, nothing more decompressed) says its node and
    //    what it starts from
    struct Link { std::string path, node, baseCid; char base = 0; uint64_t baseSize = 0; std::shared_ptr<ByteSource> member; };
    std::vector<Link> Chain;
    auto HeadOf = [&](const std::string &T, Link &L, size_t &Body, bool) -> bool {
        Record Rh;
        std::string Why;
        if (!ParseHead(T, Rh, Body, Why)) { Err = L.path + ": " + Why; return false; }
        L.node = Rh.node; L.base = Rh.base; L.baseCid = Rh.baseCid; L.baseSize = Rh.baseSize;
        return true;
    };
    {
        std::string P = Delta, Want = NodeCid;
        std::set<std::string> Seen;
        for (;;)
        {
            Link L;
            L.path = P;
            {
                std::lock_guard<std::recursive_mutex> G(mu);
                const auto D = delta(P, Err, std::string());
                if (!D) return nullptr;
                L.member = D->member(kRecord, Err);
            }
            if (!L.member) return nullptr;
            if (L.member->size() > (256u << 20)) { Err = P + ": its record is over 256 MiB"; return nullptr; }
            std::string H, Why;
            size_t Body = 0;
            if (!RecordHead(*L.member, H, Why)) { Err = P + ": its record " + Why; return nullptr; }
            if (!HeadOf(H, L, Body, false)) return nullptr;
            if (!Want.empty() && L.node != Want) { Err = P + " is not a delta of node " + Want + " (it is " + L.node + "'s)"; return nullptr; }
            if (!Seen.insert(P).second) { Err = Delta + ": its bases go round in a ring"; return nullptr; }
            Chain.push_back(L);
            if (L.base != 'n' || Onto) break;                                 // (onto a base's map: this record alone)
            if (Chain.size() > kMaxRecordDepth) { Err = Delta + ": bases past any chain"; return nullptr; }
            std::string Bp;
            {
                std::lock_guard<std::recursive_mutex> G(mu);
                Bp = storageOf(Dir(P), L.baseCid, Err);
            }
            if (Bp.empty()) return nullptr;
            Want = L.baseCid;
            P = Bp;
        }
        if (Stats) Stats->chainS = Clk() - Tc0;
    }
    // 2. THE RECORDS, read ahead on every core, bottom first: decompressed and taken apart into entries and pieces.
    //    Nothing there looks at the map, so any thread may do any record; at most kAhead of them wait to be folded.
    const size_t N = Chain.size();
    constexpr size_t kAhead = 32;
    std::vector<std::unique_ptr<FlatRec>> Ready(N);
    std::mutex Qm;
    std::condition_variable Qc;
    size_t Next = 0, Folded = 0;                                              // (counted from the bottom: record K is Chain[N - 1 - K])
    bool Stop = false;
    auto Work = [&] {
        for (;;)
        {
            size_t K;
            {
                std::unique_lock<std::mutex> Lk(Qm);
                Qc.wait(Lk, [&] { return Stop || (Next < N && Next < Folded + kAhead); });
                if (Stop || Next >= N) return;
                K = Next++;
            }
            const Link &L = Chain[N - 1 - K];
            auto R = std::make_unique<FlatRec>();
            const double T0 = Clk();
            std::string Z(static_cast<size_t>(L.member->size()), '\0'), Why;
            if (!L.member->preadAll(Z.data(), Z.size(), 0) || !Unzstd(reinterpret_cast<const unsigned char *>(Z.data()), Z.size(), R->text, Why)) R->err = L.path + ": its record does not read" + (Why.empty() ? std::string() : ": " + Why);
            R->zBytes = Z.size();
            const double T1 = Clk();
            if (R->err.empty())
            {
                size_t Body = 0;
                std::string HErr;
                {   // (the head again, from the whole text: where the entries start)
                    Record Rh;
                    std::string Why2;
                    if (!ParseHead(R->text, Rh, Body, Why2)) HErr = L.path + ": " + Why2;
                }
                if (!HErr.empty()) R->err = HErr;
                else ParseFlat(*R, Body, L.path);
            }
            R->unzS = T1 - T0; R->parseS = Clk() - T1;
            {
                std::lock_guard<std::mutex> Lk(Qm);
                Ready[K] = std::move(R);
            }
            Qc.notify_all();
        }
    };
    std::vector<std::thread> Pool;
    const unsigned Th = static_cast<unsigned>(std::min<size_t>({ N, std::max(1u, vgthreads::Limit()), size_t(16) }));
    for (unsigned I = 0; I < Th; ++I) Pool.emplace_back(Work);
    struct Join { std::vector<std::thread> &P; std::mutex &M; std::condition_variable &C; bool &S; ~Join() { { std::lock_guard<std::mutex> G(M); S = true; } C.notify_all(); for (auto &T : P) T.join(); } } Join_{ Pool, Qm, Qc, Stop };

    // 3. THE FOLD, bottom to top, one record at a time: every entry's line becomes its list of parts (new bytes of this
    //    delta; zeros; a cut of the map's list for a base path, as the map stands before this record; a cut of another
    //    entry of the same record), then the record's lists go into the map and the record is let go. Within a record
    //    the entries do not depend on one another (but for the few made of other entries of the same record), and the
    //    map is only read until all of them are made: so a record's entries are made on every core.
    auto F = std::make_shared<Flat>();
    F->r = this;
    if (Onto)
    {   // (lists shared, never changed. A closed container opened there reads through that map: it is opened again here,
        // so nothing of this map leans on the one it was copied from)
        std::lock_guard<std::mutex> G(Onto->mu);
        F->srcs = Onto->srcs; F->at = Onto->at; F->folders = Onto->folders; F->links = Onto->links;
        for (Flat::Src &X : F->srcs) if (X.kind == 'c') X.open.reset();
    }
    else F->srcs.emplace_back();                                              // 0: zeros
    using List = Flat::List;
    // (a pool for the fold's loops: Run(N, Fn) calls Fn(first, last, thread) over [0, N) in runs, and returns when done)
    struct Par
    {
        std::vector<std::thread> T;
        std::mutex M; std::condition_variable C, D;
        std::function<void(size_t, size_t, unsigned)> Fn;
        size_t N = 0, At = 0, Step = 1, Busy = 0; uint64_t Gen = 0; bool End = false;
        explicit Par(unsigned K) { for (unsigned I = 1; I < K; ++I) T.emplace_back([this, I] { Loop(I); }); }
        ~Par() { { std::lock_guard<std::mutex> G(M); End = true; } C.notify_all(); for (auto &X : T) X.join(); }
        void Take(unsigned Me)
        {
            for (;;)
            {
                size_t A, B;
                { std::lock_guard<std::mutex> G(M); if (At >= N) return; A = At; B = std::min(N, At + Step); At = B; }
                Fn(A, B, Me);
            }
        }
        void Loop(unsigned Me)
        {
            uint64_t Seen = 0;
            for (;;)
            {
                { std::unique_lock<std::mutex> L(M); C.wait(L, [&] { return End || Gen != Seen; }); if (End) return; Seen = Gen; ++Busy; }
                Take(Me);
                { std::lock_guard<std::mutex> G(M); --Busy; }
                D.notify_all();
            }
        }
        void Run(size_t Count, std::function<void(size_t, size_t, unsigned)> F2, bool Coarse = false)
        {
            if ((!Coarse && Count < 384) || Count < 2 || T.empty()) { F2(0, Count, 0); return; }
            { std::lock_guard<std::mutex> G(M); Fn = std::move(F2); N = Count; At = 0; Step = Coarse ? 1 : std::max<size_t>(64, Count / ((T.size() + 1) * 8)); ++Gen; }
            C.notify_all();
            Take(0);
            std::unique_lock<std::mutex> L(M);
            D.wait(L, [&] { return Busy == 0 && At >= N; });
        }
    } Pool2(std::min<unsigned>(std::max(1u, vgthreads::Limit()), 16));
    const unsigned Tn = static_cast<unsigned>(Pool2.T.size() + 1);
    std::vector<List> Scratches(Tn);
    std::vector<std::string> Errs(Tn);
    std::vector<std::shared_ptr<const List>> Fresh;
    std::vector<std::shared_ptr<const List> *> Slot;
    std::vector<uint8_t> State;
    std::vector<size_t> Stack, Later;
    for (size_t K = 0; K < N; ++K)
    {
        const Link &L = Chain[N - 1 - K];
        std::unique_ptr<FlatRec> Rp;
        {
            std::unique_lock<std::mutex> Lk(Qm);
            Qc.wait(Lk, [&] { return Ready[K] != nullptr; });
            Rp = std::move(Ready[K]);
        }
        FlatRec &R = *Rp;
        if (!R.err.empty()) { Err = R.err; return nullptr; }
        const double Ts = Clk();
        if (Stats) { ++Stats->records; Stats->recordBytes += R.zBytes; Stats->textBytes += R.text.size(); Stats->unzS += R.unzS; Stats->indexS += R.parseS; Stats->entries += R.entries.size(); Stats->pieces += R.pieces.size(); }
        F->srcs.emplace_back();
        F->srcs.back().kind = 'n'; F->srcs.back().delta = L.path;
        const uint32_t NewSrc = static_cast<uint32_t>(F->srcs.size() - 1);
        uint32_t FileSrc = 0;
        if (L.base == 'f') { F->srcs.emplace_back(); Flat::Src &Y = F->srcs.back(); Y.kind = 'f'; Y.delta = L.path; Y.cid = L.baseCid; Y.size = L.baseSize; FileSrc = static_cast<uint32_t>(F->srcs.size() - 1); }
        const size_t Ne = R.entries.size();
        Fresh.assign(Ne, nullptr);
        Slot.assign(Ne, nullptr);
        if (R.anyOwn) State.assign(Ne, 0);
        // one entry made (the map only read); false with E2; *Wait: an entry of this record it needs first. Serial
        // only: an entry that names its own record's entries (closed containers, "./" pieces).
        auto Make = [&](size_t I, size_t *Wait, List &Scratch, std::string &E2, bool Serial) -> bool {
            const FlatRec::Entry &E = R.entries[I];
            *Wait = SIZE_MAX;
            if (!E.enc.empty())
            {   // a container closed from entries of this node's anchor: their lists as they are now
                auto Cl = std::make_shared<Flat::Closed>();
                Cl->enc = std::string(E.enc);
                for (uint32_t J = 0; J < E.count; ++J)
                {
                    const std::string_view P = R.pieces[E.first + J].path;
                    const uint32_t Oi = R.pieces[E.first + J].own;
                    if (P == E.path) { E2 = L.path + ": " + std::string(E.path) + " is closed from itself"; return false; }
                    if (Oi != UINT32_MAX)
                    {
                        if (!Fresh[Oi]) { if (State[Oi] == 1) { E2 = L.path + ": " + std::string(P) + " is made of itself"; return false; } *Wait = Oi; return true; }
                        Cl->args.push_back(Fresh[Oi]);
                        continue;
                    }
                    const auto It2 = F->at.find(P);
                    if (It2 == F->at.end()) { E2 = L.path + ": " + std::string(E.path) + " is closed from " + std::string(P) + ", which nothing makes"; return false; }
                    Cl->args.push_back(It2->second);
                }
                F->srcs.emplace_back();
                F->srcs.back().kind = 'c'; F->srcs.back().closed = std::move(Cl);
                Fresh[I] = std::make_shared<List>(1, Flat::Part(E.encSize ? E.encSize : Flat::kWhole, 0, static_cast<uint32_t>(F->srcs.size() - 1)));
                return true;
            }
            // (the last base path looked up: a file's pieces mostly come from one file of the base, most often its own
            // path, whose place in the map is then kept for when this entry's list goes in)
            std::string_view LastPath;
            const List *LastList = nullptr;
            Scratch.clear();
            for (uint32_t J = 0; J < E.count; ++J)
            {
                const FlatRec::Piece &P = R.pieces[E.first + J];
                // (lists that double at every step, a line made of itself twice over: refused before they take the memory)
                if (Scratch.size() > kMaxFlatParts) { E2 = L.path + ": " + std::string(E.path) + " is in more parts than any file (a delta that does not read)"; return false; }
                if (P.k == FlatRec::New) Flat::push(Scratch, NewSrc, P.a, P.b - P.a);
                else if (P.k == FlatRec::Zero) Flat::push(Scratch, 0, 0, P.b - P.a);
                else if (P.k == FlatRec::Base)
                {
                    if (P.path.empty() && L.base == 'f')
                    {   // "/" alone: the file the chain starts from
                        if (P.b > L.baseSize) { E2 = L.path + ": " + std::string(E.path) + " reads past the end of the file it starts from"; return false; }
                        Flat::push(Scratch, FileSrc, P.a, P.b - P.a);
                        continue;
                    }
                    if (L.base != 'n') { E2 = L.path + ": " + std::string(E.path) + " copies from " + std::string(P.path) + ", and it has no such base"; return false; }
                    if (!LastList || P.path != LastPath)
                    {
                        const auto It = F->at.find(P.path);
                        if (It == F->at.end()) { E2 = L.path + ": " + std::string(E.path) + " copies from " + std::string(P.path) + ", which its base does not have"; return false; }
                        LastPath = P.path; LastList = It->second.get();
                        if (P.path == E.path) Slot[I] = &It->second;
                        // (one whole entry of the base, under this name or another: the same list, not a copy)
                        if (E.count == 1 && P.a == 0 && !LastList->empty() && LastList->back().end() == P.b && LastList->back().end() != Flat::kWhole) { Fresh[I] = It->second; return true; }
                    }
                    if (!Flat::slice(Scratch, *LastList, P.a, P.b)) { E2 = L.path + ": " + std::string(E.path) + " reads past the end of its base's " + std::string(P.path); return false; }
                }
                else
                {   // "./path": another entry of this node's anchor (of this record, or unchanged from the base)
                    if (!Serial) { E2 = L.path + ": an entry of its own record read out of turn"; return false; }
                    if (P.path == E.path) { E2 = L.path + ": " + std::string(E.path) + " is a piece of itself"; return false; }
                    const List *From = nullptr;
                    if (P.own != UINT32_MAX)
                    {
                        if (!Fresh[P.own]) { if (State[P.own] == 1) { E2 = L.path + ": " + std::string(P.path) + " is made of itself"; return false; } *Wait = P.own; return true; }
                        From = Fresh[P.own].get();
                    }
                    else if (const auto It2 = F->at.find(P.path); It2 != F->at.end()) From = It2->second.get();
                    if (!From) { E2 = L.path + ": " + std::string(E.path) + " is made of " + std::string(P.path) + ", which nothing makes"; return false; }
                    if (!Flat::slice(Scratch, *From, P.a, P.b)) { E2 = L.path + ": " + std::string(E.path) + " reads past the end of " + std::string(P.path); return false; }
                }
            }
            Fresh[I] = std::make_shared<List>(Scratch.begin(), Scratch.end());
            return true;
        };
        // the entries that name nothing of their own record: on every core
        for (auto &X : Errs) X.clear();
        Pool2.Run(Ne, [&](size_t A, size_t B, unsigned Me) {
            for (size_t I = A; I < B && Errs[Me].empty(); ++I)
            {
                if (R.entries[I].own || R.entries[I].kind) continue;
                size_t W = 0;
                Make(I, &W, Scratches[Me], Errs[Me], false);
            }
        });
        for (const std::string &X : Errs) if (!X.empty()) { Err = X; return nullptr; }
        // a big entry made of entries already made (an archive's content: every member and the bytes between them, tens
        // of thousands of pieces): its pieces cut on every core, run by run, and the runs joined in order
        if (R.anyOwn)
            for (size_t I = 0; I < Ne; ++I)
            {
                const FlatRec::Entry &E = R.entries[I];
                if (Fresh[I] || !E.own || !E.enc.empty() || E.count < 4096) continue;
                bool Ready2 = true;
                for (uint32_t J = 0; J < E.count && Ready2; ++J)
                {
                    const FlatRec::Piece &P = R.pieces[E.first + J];
                    if (P.k == FlatRec::Own && P.own != UINT32_MAX && (!Fresh[P.own] || P.own == I)) Ready2 = false;   // (an entry of this record not made yet: in turn, below)
                    if (P.k == FlatRec::Base && !(L.base == 'n')) Ready2 = false;
                }
                if (!Ready2) continue;
                const size_t Runs = std::min<size_t>(Tn * 4, E.count / 512);
                std::vector<List> Part2(Runs);
                std::vector<std::string> RunErr(Runs);
                Pool2.Run(Runs, [&](size_t A, size_t B, unsigned) {
                    for (size_t Rn = A; Rn < B; ++Rn)
                    {
                        List &Out = Part2[Rn];
                        const uint32_t J0 = static_cast<uint32_t>(uint64_t(E.count) * Rn / Runs), J1 = static_cast<uint32_t>(uint64_t(E.count) * (Rn + 1) / Runs);
                        std::string_view LastPath;
                        const List *LastList = nullptr;
                        for (uint32_t J = J0; J < J1; ++J)
                        {
                            const FlatRec::Piece &P = R.pieces[E.first + J];
                            if (Out.size() > kMaxFlatParts) { RunErr[Rn] = L.path + ": " + std::string(E.path) + " is in more parts than any file (a delta that does not read)"; return; }
                            if (P.k == FlatRec::New) Flat::push(Out, NewSrc, P.a, P.b - P.a);
                            else if (P.k == FlatRec::Zero) Flat::push(Out, 0, 0, P.b - P.a);
                            else if (P.k == FlatRec::Own)
                            {   // (another entry of this node's anchor: of this record, or unchanged from the base and so the map's)
                                const List *From = nullptr;
                                if (P.own != UINT32_MAX) From = Fresh[P.own].get();
                                else if (const auto It = F->at.find(P.path); It != F->at.end()) From = It->second.get();
                                if (!From) { RunErr[Rn] = L.path + ": " + std::string(E.path) + " is made of " + std::string(P.path) + ", which nothing makes"; return; }
                                if (!Flat::slice(Out, *From, P.a, P.b)) { RunErr[Rn] = L.path + ": " + std::string(E.path) + " reads past the end of " + std::string(P.path); return; }
                            }
                            else
                            {
                                if (!LastList || P.path != LastPath)
                                {
                                    const auto It = F->at.find(P.path);
                                    if (It == F->at.end()) { RunErr[Rn] = L.path + ": " + std::string(E.path) + " copies from " + std::string(P.path) + ", which its base does not have"; return; }
                                    LastPath = P.path; LastList = It->second.get();
                                }
                                if (!Flat::slice(Out, *LastList, P.a, P.b)) { RunErr[Rn] = L.path + ": " + std::string(E.path) + " reads past the end of its base's " + std::string(P.path); return; }
                            }
                        }
                    }
                }, true);
                for (const std::string &X : RunErr) if (!X.empty()) { Err = X; return nullptr; }
                size_t Total = 0;
                for (const List &X : Part2) Total += X.size();
                auto Out = std::make_shared<List>();
                Out->reserve(Total);
                for (const List &X : Part2)
                {   // (a run's parts end where they end in the run: moved to where the run starts; its first part joins
                    // the last of the run before when it goes on from it)
                    uint64_t Was = 0;
                    for (const Flat::Part &Pp : X) { const uint32_t Sc = Pp.src(); Flat::push(*Out, Sc, Sc ? Pp.off() : 0, Pp.end() - Was); Was = Pp.end(); }
                }
                if (Out->size() > kMaxFlatParts) { Err = L.path + ": " + std::string(E.path) + " is in more parts than any file (a delta that does not read)"; return nullptr; }
                Fresh[I] = std::move(Out);
            }
        // the rest, in turn (an entry made of other entries of the same record: those first, without recursion)
        if (R.anyOwn)
            for (size_t I = 0; I < Ne; ++I)
            {
                if (Fresh[I] || !R.entries[I].own || R.entries[I].kind) continue;
                Stack.clear();
                Stack.push_back(I);
                while (!Stack.empty())
                {
                    const size_t J = Stack.back();
                    if (Fresh[J]) { Stack.pop_back(); continue; }
                    State[J] = 1;
                    size_t W = SIZE_MAX;
                    if (!Make(J, &W, Scratches[0], Err, true)) return nullptr;
                    if (W != SIZE_MAX) { if (Stack.size() > Ne) { Err = L.path + ": entries made of one another in a ring"; return nullptr; } Stack.push_back(W); continue; }
                    State[J] = 2;
                    Stack.pop_back();
                }
            }
        const double Tf = Clk();
        // into the map. A path the map has keeps its place: those are put on every core (each its own place, the map's
        // shape untouched); the paths new to the map are added after, in turn.
        Later.clear();
        std::vector<std::vector<size_t>> Miss(Tn);
        Pool2.Run(Ne, [&](size_t A, size_t B, unsigned Me) {
            for (size_t I = A; I < B; ++I)
            {
                if (R.entries[I].kind) { Miss[Me].push_back(I); continue; }      // (a folder, a link, a removal: in turn, below)
                std::shared_ptr<const List> *Sl = Slot[I];
                if (!Sl) { const auto It = F->at.find(R.entries[I].path); if (It == F->at.end()) { Miss[Me].push_back(I); continue; } Sl = &It->second; }
                *Sl = std::move(Fresh[I]);
            }
        });
        const bool Kinds = R.anyKind || !F->folders.empty() || !F->links.empty();
        for (const auto &V : Miss)
            for (const size_t I : V)
            {
                const FlatRec::Entry &E = R.entries[I];
                if (Kinds)
                {   // (whatever the path was before, it is this now)
                    const std::string P(E.path);
                    if (E.kind != 1) F->folders.erase(P);
                    if (E.kind != 2) F->links.erase(P);
                    if (E.kind) { if (const auto It = F->at.find(E.path); It != F->at.end()) F->at.erase(It); }
                    if (E.kind == 1) F->folders.insert(P);
                    else if (E.kind == 2) F->links[P] = std::string(E.target);
                    if (E.kind) continue;
                }
                F->at.emplace(std::string(E.path), std::move(Fresh[I]));
            }
        if (!F->folders.empty() || !F->links.empty())
            for (size_t I = 0; I < Ne; ++I) if (!R.entries[I].kind) { const std::string P(R.entries[I].path); F->folders.erase(P); F->links.erase(P); }   // (a file where a folder or a link was)
        if (Wanted)
            if (const auto Wi = Wanted->find(L.path); Wi != Wanted->end())
            {   // (this node's own entries, as the map stands now that its record is in: kept for a mount that reads them)
                auto &V = F->snap[L.path];
                V.resize(Wi->second.size());
                for (size_t I = 0; I < V.size(); ++I) if (const auto It = F->at.find(std::string_view(Wi->second[I])); It != F->at.end()) V[I] = It->second;
            }
        if (Stats) { const double Tn2 = Clk(); Stats->foldS += Tf - Ts; Stats->commitS += Tn2 - Tf; }
        {
            std::lock_guard<std::mutex> Lk(Qm);
            Folded = K + 1;
        }
        Qc.notify_all();
    }
    for (const Link &X : Chain) F->chain.push_back(X.path);
    if (Stats)
    {
        Stats->paths = F->at.size();
        for (const auto &[P, Lp] : F->at) { Stats->fragments += Lp->size(); Stats->mapBytes += P.size() + 16 + Lp->size() * sizeof(Flat::Part); }
    }
    return F;
}

} // namespace delta3
