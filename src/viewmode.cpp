// VIEW mode (ISA 10): a description listing the files in a content. viewmode.h says what it is; MetaPackageFormat
// chapter 22.17 is the contract. The runner is its own small machine: 64-bit values (a disc image passes 4 GiB), no
// coder. It shares the description format and its validation with the codecs (coding.cpp Validate).
#include "viewmode.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <unordered_set>

#ifdef _WIN32
#include <windows.h>
#else
#include <iconv.h>
#endif

namespace coding {
namespace {

// The content read in blocks, a few kept: a file table's reads cluster (a directory's records, then the next one's).
struct Reader {
    explicit Reader(ByteSource &S) : src(S), size(S.size()) {}
    ByteSource &src;
    uint64_t size;
    static constexpr uint64_t kBlock = 64ull * 1024;
    static constexpr size_t kKept = 16;
    struct Blk { uint64_t at = UINT64_MAX; std::vector<uint8_t> b; uint64_t used = 0; };
    Blk blk[kKept];
    uint64_t clock = 0;
    bool failed = false;
    const Blk *get(uint64_t At) {
        const uint64_t B = At / kBlock * kBlock;
        Blk *Free = &blk[0];
        for (Blk &k : blk) {
            if (k.at == B) { k.used = ++clock; return &k; }
            if (k.used < Free->used) Free = &k;
        }
        const uint64_t N = std::min<uint64_t>(kBlock, size - B);
        Free->b.resize((size_t)N);
        size_t Got = 0;
        while (Got < N) {
            const ssize_t R = src.pread(Free->b.data() + Got, (size_t)(N - Got), B + Got);
            if (R <= 0) { failed = true; Free->at = UINT64_MAX; return nullptr; }
            Got += (size_t)R;
        }
        Free->at = B; Free->used = ++clock;
        return Free;
    }
    // byte At (0 outside the content, as EX_BYTE)
    uint8_t byte(uint64_t At) {
        if (At >= size) return 0;
        const Blk *K = get(At);
        return K ? K->b[(size_t)(At - K->at)] : 0;
    }
    uint64_t le(uint64_t At, int N) { uint64_t v = 0; for (int i = N - 1; i >= 0; --i) v = (v << 8) | (At + (uint64_t)i < At ? 0 : byte(At + (uint64_t)i)); return v; }
    uint64_t be(uint64_t At, int N) { uint64_t v = 0; for (int i = 0; i < N; ++i) v = (v << 8) | (At + (uint64_t)i < At ? 0 : byte(At + (uint64_t)i)); return v; }
    bool bytes(uint64_t At, uint64_t N, std::string &Out) {
        while (N) {
            const Blk *K = get(At);
            if (!K) return false;
            const uint64_t In = At - K->at, Take = std::min<uint64_t>(N, K->b.size() - In);
            Out.append(reinterpret_cast<const char *>(K->b.data() + In), (size_t)Take);
            At += Take; N -= Take;
        }
        return true;
    }
};

bool Utf8Append(uint32_t C, std::string &O) {
    if (C == 0 || (C >= 0xD800 && C < 0xE000) || C > 0x10FFFF) return false;
    if (C < 0x80) O += (char)C;
    else if (C < 0x800) { O += (char)(0xC0 | (C >> 6)); O += (char)(0x80 | (C & 0x3F)); }
    else if (C < 0x10000) { O += (char)(0xE0 | (C >> 12)); O += (char)(0x80 | ((C >> 6) & 0x3F)); O += (char)(0x80 | (C & 0x3F)); }
    else { O += (char)(0xF0 | (C >> 18)); O += (char)(0x80 | ((C >> 12) & 0x3F)); O += (char)(0x80 | ((C >> 6) & 0x3F)); O += (char)(0x80 | (C & 0x3F)); }
    return true;
}

} // namespace
bool ValidUtf8Text(const std::string &S) {
    for (size_t i = 0; i < S.size();) {
        const uint8_t c = (uint8_t)S[i];
        size_t n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        if (!n || i + n > S.size() || c == 0) return false;
        uint32_t C = n == 1 ? c : n == 2 ? (c & 0x1F) : n == 3 ? (c & 0x0F) : (c & 0x07);
        for (size_t k = 1; k < n; ++k) { const uint8_t d = (uint8_t)S[i + k]; if ((d >> 6) != 2) return false; C = (C << 6) | (d & 0x3F); }
        if ((n == 2 && C < 0x80) || (n == 3 && C < 0x800) || (n == 4 && C < 0x10000) || C > 0x10FFFF || (C >= 0xD800 && C < 0xE000)) return false;
        i += n;
    }
    return true;
}
namespace {

// CP437 0x80..0xFF (the IBM PC's OEM code page: what DOS-era archives and CABs without the UTF flag write)
const uint16_t kCp437[128] = {
    0x00C7,0x00FC,0x00E9,0x00E2,0x00E4,0x00E0,0x00E5,0x00E7,0x00EA,0x00EB,0x00E8,0x00EF,0x00EE,0x00EC,0x00C4,0x00C5,
    0x00C9,0x00E6,0x00C6,0x00F4,0x00F6,0x00F2,0x00FB,0x00F9,0x00FF,0x00D6,0x00DC,0x00A2,0x00A3,0x00A5,0x20A7,0x0192,
    0x00E1,0x00ED,0x00F3,0x00FA,0x00F1,0x00D1,0x00AA,0x00BA,0x00BF,0x2310,0x00AC,0x00BD,0x00BC,0x00A1,0x00AB,0x00BB,
    0x2591,0x2592,0x2593,0x2502,0x2524,0x2561,0x2562,0x2556,0x2555,0x2563,0x2551,0x2557,0x255D,0x255C,0x255B,0x2510,
    0x2514,0x2534,0x252C,0x251C,0x2500,0x253C,0x255E,0x255F,0x255A,0x2554,0x2569,0x2566,0x2560,0x2550,0x256C,0x2567,
    0x2568,0x2564,0x2565,0x2559,0x2558,0x2552,0x2553,0x256B,0x256A,0x2518,0x250C,0x2588,0x2584,0x258C,0x2590,0x2580,
    0x03B1,0x00DF,0x0393,0x03C0,0x03A3,0x03C3,0x00B5,0x03C4,0x03A6,0x0398,0x03A9,0x03B4,0x221E,0x03C6,0x03B5,0x2229,
    0x2261,0x00B1,0x2265,0x2264,0x2320,0x2321,0x00F7,0x2248,0x00B0,0x2219,0x00B7,0x221A,0x207F,0x00B2,0x25A0,0x00A0 };

bool ShiftJis(const std::string &Raw, std::string &O) {
#ifdef _WIN32
    if (Raw.empty()) { O.clear(); return true; }
    const int W = MultiByteToWideChar(932, MB_ERR_INVALID_CHARS, Raw.data(), (int)Raw.size(), nullptr, 0);
    if (W <= 0) return false;
    std::wstring Ws((size_t)W, L'\0');
    MultiByteToWideChar(932, MB_ERR_INVALID_CHARS, Raw.data(), (int)Raw.size(), Ws.data(), W);
    const int U = WideCharToMultiByte(CP_UTF8, 0, Ws.data(), W, nullptr, 0, nullptr, nullptr);
    if (U <= 0) return false;
    O.assign((size_t)U, '\0');
    WideCharToMultiByte(CP_UTF8, 0, Ws.data(), W, O.data(), U, nullptr, nullptr);
    return true;
#else
    iconv_t Cd = iconv_open("UTF-8", "CP932");                        // Windows-31J: Shift JIS as discs carry it, on every
    if (Cd == (iconv_t)-1) return false;                              // host alike (SHIFT_JIS reads 5C as a yen: another listing)
    std::string In = Raw;
    O.assign(Raw.size() * 4 + 4, '\0');
    char *Ip = In.data(), *Op = O.data();
    size_t Il = In.size(), Ol = O.size();
    const size_t R = iconv(Cd, &Ip, &Il, &Op, &Ol);
    iconv_close(Cd);
    if (R == (size_t)-1 || Il) return false;
    O.resize(O.size() - Ol);
    return true;
#endif
}

// A path as a VIEW may list it: parts between '/', none empty, ".", ".." or holding a NUL, '\', tab or newline (a
// listing's own separators).
} // namespace
std::string PrintablePath(const std::string &P) {
    std::string O;
    for (const char c : P) O += ((uint8_t)c < 0x20 || c == 0x7F) ? '?' : c;
    return O.size() > 200 ? O.substr(0, 200) + "…" : O;
}
bool GoodViewPath(const std::string &P) {
    if (P.empty()) return false;
    size_t B = 0;
    for (;;) {
        const size_t E = P.find('/', B);
        const std::string Part = P.substr(B, E == std::string::npos ? std::string::npos : E - B);
        if (Part.empty() || Part == "." || Part == "..") return false;
        if (E == std::string::npos) break;
        B = E + 1;
    }
    for (const char c : P) if ((uint8_t)c < 0x20 || c == 0x7F || c == '\\') return false;   // no control byte (a log, a terminal), no '\\'
    return true;
}
namespace {

std::string Dec(uint64_t V) { return std::to_string(V); }

} // namespace

bool DecodeViewName(uint8_t Names, const std::string &Raw, std::string &O, std::string &Err) {
    O.clear();
    bool ok = true;
    switch (Names) {
        case kNamesUtf8: ok = ValidUtf8Text(Raw); if (ok) O = Raw; break;
        case kNamesAscii: for (const char c : Raw) { if ((uint8_t)c >= 0x80 || c == 0) { ok = false; break; } O += c; } break;
        case kNamesLatin1: for (const char c : Raw) if (!Utf8Append((uint8_t)c, O)) { ok = false; break; } break;
        case kNamesUtf16be:
            if (Raw.size() % 2) { ok = false; break; }
            for (size_t i = 0; i < Raw.size() && ok; i += 2) {
                uint32_t C = ((uint32_t)(uint8_t)Raw[i] << 8) | (uint8_t)Raw[i + 1];
                if (C >= 0xD800 && C < 0xDC00) {                       // a surrogate pair
                    if (i + 4 > Raw.size()) { ok = false; break; }
                    const uint32_t L = ((uint32_t)(uint8_t)Raw[i + 2] << 8) | (uint8_t)Raw[i + 3];
                    if (L < 0xDC00 || L >= 0xE000) { ok = false; break; }
                    C = 0x10000 + ((C - 0xD800) << 10) + (L - 0xDC00); i += 2;
                }
                ok = Utf8Append(C, O);
            }
            break;
        case kNamesCp932: ok = ShiftJis(Raw, O) && ValidUtf8Text(O); break;
        case kNamesCp437:                                       // a fixed table, the same on every host
            for (const char c : Raw) { const uint8_t b = (uint8_t)c; if (!Utf8Append(b < 0x80 ? b : kCp437[b - 0x80], O)) { ok = false; break; } }
            break;
        default: Err = "a view's NAMES encoding is unknown"; return false;
    }
    if (!ok) { Err = "a name that is not text in the view's NAMES encoding"; return false; }
    return true;
}

bool RunView(const Description &D, ByteSource &Content, std::vector<ViewEntry> &Out, std::string &Err, uint64_t Fuel,
             const std::vector<std::shared_ptr<ByteSource>> &Sides) {
    Out.clear();
    if (!Validate(D, Err)) return false;
    if (!D.view) { Err = "not a VIEW (a codec lists no files)"; return false; }
    const size_t nex = D.ex.size();
    //Expressions refer only to earlier ones: their depth, bounded so evaluation can recurse.
    std::vector<uint16_t> depth(nex, 1);
    for (size_t i = 0; i < nex; ++i) {
        const Ex &e = D.ex[i];
        const bool bin = (e.op >= EX_ADD && e.op <= EX_GE) || e.op == EX_DIV || e.op == EX_MOD || e.op == EX_SAR;
        const bool un = e.op == EX_BYTE || e.op == EX_TABLE || e.op == EX_ARR || e.op == EX_LOG2SLOT || (e.op >= EX_U16 && e.op <= EX_U32BE) || (e.op >= EX_SBYTE && e.op <= EX_SU32);
        uint32_t d = 1;
        if (bin) d = 1 + std::max(depth[e.a], depth[e.b]);
        else if (un) d = 1 + depth[e.a];
        if (d > 512) { Err = "a view's expression nests too deep"; return false; }
        depth[i] = (uint16_t)d;
    }
    Reader C(Content);
    if (D.sides > 1 && Sides.size() < (size_t)D.sides - 1u) { Err = "the view reads " + std::to_string(D.sides - 1) + " side input(s) the layer does not give"; return false; }
    std::vector<std::unique_ptr<Reader>> SideR;                        // ISA 10: side 0 the content, then the layer's SIDES
    for (const auto &Sd : Sides) { if (!Sd) { Err = "a side input that is not there"; return false; } SideR.push_back(std::make_unique<Reader>(*Sd)); }
    uint64_t R[kRegs] = {0};
    std::vector<std::vector<uint64_t>> A(D.arrays.size());
    for (size_t i = 0; i < D.arrays.size(); ++i) A[i].assign(D.arrays[i].begin(), D.arrays[i].end());
    bool bad = false;
    std::string why;
    auto refuse = [&](const std::string &m) { if (!bad) { bad = true; why = m; } return (uint64_t)0; };
    //Each op's values once (an expression shared by others is evaluated once per op: no blow-up), every node evaluated
    //paid for in fuel; recursive, depth ≤ 512.
    std::vector<uint64_t> Val(nex);
    std::vector<uint32_t> Stamp(nex, 0);
    uint32_t Gen = 0;
    std::function<uint64_t(uint16_t)> ev0;
    const auto ev = [&](uint16_t i) -> uint64_t {
        if (Stamp[i] == Gen) return Val[i];
        if (Fuel == 0) return refuse("a view that runs too long");
        --Fuel;
        Val[i] = ev0(i); Stamp[i] = Gen;
        return Val[i];
    };
    ev0 = [&](uint16_t i) -> uint64_t {
        const Ex &e = D.ex[i];
        switch (e.op) {
            case EX_CONST: return e.imm;
            case EX_REG: return R[e.imm];
            case EX_ADD: return ev(e.a) + ev(e.b);
            case EX_SUB: return ev(e.a) - ev(e.b);
            case EX_MUL: return ev(e.a) * ev(e.b);
            case EX_SHL: { const uint64_t a = ev(e.a), b = ev(e.b); return b >= 64 ? 0 : a << b; }
            case EX_SHR: { const uint64_t a = ev(e.a), b = ev(e.b); return b >= 64 ? 0 : a >> b; }
            case EX_AND: return ev(e.a) & ev(e.b);
            case EX_OR: return ev(e.a) | ev(e.b);
            case EX_XOR: return ev(e.a) ^ ev(e.b);
            case EX_LT: return ev(e.a) < ev(e.b);
            case EX_EQ: return ev(e.a) == ev(e.b);
            case EX_NE: return ev(e.a) != ev(e.b);
            case EX_GE: return ev(e.a) >= ev(e.b);
            case EX_DIV: { const uint64_t a = ev(e.a), b = ev(e.b); return b ? a / b : refuse("a division by zero"); }
            case EX_MOD: { const uint64_t a = ev(e.a), b = ev(e.b); return b ? a % b : refuse("a division by zero"); }
            case EX_SAR: { const int64_t a = (int64_t)ev(e.a); const uint64_t b = ev(e.b); return (uint64_t)(b >= 64 ? (a >> 63) : (a >> b)); }   // (a view: 64 bits)
            case EX_BYTE: return C.byte(ev(e.a));
            case EX_U16: return C.le(ev(e.a), 2);
            case EX_U32: return C.le(ev(e.a), 4);
            case EX_U16BE: return C.be(ev(e.a), 2);
            case EX_U32BE: return C.be(ev(e.a), 4);
            case EX_TABLE: { const uint64_t k = ev(e.a); const auto &T = D.tables[e.imm]; return k < T.size() ? T[(size_t)k] : refuse("a table read past its end"); }
            case EX_ARR: { const uint64_t k = ev(e.a); const auto &T = A[e.imm]; return k < T.size() ? T[(size_t)k] : refuse("an array read past its end"); }
            case EX_LOG2SLOT: { const uint64_t a = ev(e.a); if (a < 4) return a; const int n = 63 - __builtin_clzll(a); return 2 * (uint64_t)n + ((a >> (n - 1)) & 1); }
            case EX_XLEFT: return C.size > R[kRegPlace] ? C.size - R[kRegPlace] : 0;
            case EX_SBYTE: case EX_SU16: case EX_SU32: case EX_SLEN: {
                Reader &S = e.imm == 0 ? C : *SideR[e.imm - 1];         // (Validate: imm < SIDES; given: checked above)
                if (e.op == EX_SLEN) return S.size;
                const uint64_t a = ev(e.a), w = e.op == EX_SBYTE ? 1 : e.op == EX_SU16 ? 2 : 4;
                if (a > S.size || w > S.size - a) return refuse("a side read past its end");
                const uint64_t v = S.le(a, (int)w);
                return S.failed ? refuse("a side input that does not read") : v; }
            default: return refuse("an expression a view cannot evaluate");
        }
    };
    struct Raw { std::string name; bool dir; std::vector<std::pair<uint64_t, uint64_t>> ext; std::string data; std::vector<bool> w; };
    std::vector<Raw> Got;
    std::string Name;
    std::vector<std::pair<uint64_t, uint64_t>> Parts;        // the file being built: content extents and written runs
    std::vector<bool> PartsW;                                 // (per part: written)
    std::string Data;                                         // its written bytes
    uint64_t Written = 0;                                     // every file's written bytes together (kViewMaxWrittenBytes)
    size_t Extents = 0;
    std::vector<uint32_t> Stack;
    const auto inside = [&](uint64_t O, uint64_t N) { return O <= C.size && N <= C.size - O; };
    const auto addExt = [&](std::vector<std::pair<uint64_t, uint64_t>> &V, uint64_t O, uint64_t N) {
        if (!N) return true;
        if (!inside(O, N)) { refuse("an extent outside the content"); return false; }
        if (!V.empty() && V.back().first + V.back().second == O) { V.back().second += N; return true; }   // touching: one run
        if (++Extents > kViewMaxExtents) { refuse("a view of too many extents"); return false; }
        V.push_back({O, N});
        return true;
    };
    const auto entry = [&](bool Dir, std::vector<std::pair<uint64_t, uint64_t>> Ext, std::string Dat = {}, std::vector<bool> W = {}) {
        if (Got.size() >= kViewMaxEntries) { refuse("a view of too many entries"); return; }
        Got.push_back({Name, Dir, std::move(Ext), std::move(Dat), std::move(W)});
        Name.clear();
    };
    //a content extent of the file being built: one with the part before when they touch (both of the content)
    const auto addPart = [&](uint64_t O, uint64_t N) {
        if (!N) return;
        if (!inside(O, N)) { refuse("an extent outside the content"); return; }
        if (!Parts.empty() && !PartsW.back() && Parts.back().first + Parts.back().second == O) { Parts.back().second += N; return; }
        if (++Extents > kViewMaxExtents) { refuse("a view of too many extents"); return; }
        Parts.push_back({O, N}); PartsW.push_back(false);
    };
    //written bytes of the file being built: one run with the written part before it
    const auto write = [&](const uint32_t *B, size_t N) {
        if (!N) return;
        if (Data.size() + N > kViewMaxWritten) { refuse("a file whose written bytes pass 16 MiB"); return; }
        if (Written + N > kViewMaxWrittenBytes) { refuse("a view whose written bytes pass 64 MiB"); return; }
        if (Fuel < N) { refuse("a view that runs too long"); return; }
        Fuel -= N; Written += N;
        if (!Parts.empty() && PartsW.back()) Parts.back().second += N;
        else { if (++Extents > kViewMaxExtents) { refuse("a view of too many extents"); return; } Parts.push_back({Data.size(), N}); PartsW.push_back(true); }
        for (size_t i = 0; i < N; ++i) Data += (char)B[i];
    };
    uint64_t NameBytes = 0;                                  // every name's together (kViewMaxNameBytes)
    const auto nameAdd = [&](uint64_t N) {
        if (Name.size() + N > kViewMaxName) { refuse("a name over 4096 bytes"); return false; }
        if (NameBytes + N > kViewMaxNameBytes) { refuse("a view whose names pass 64 MiB"); return false; }
        if (Fuel < N) { refuse("a view that runs too long"); return false; }
        Fuel -= N; NameBytes += N;                           // a name byte is paid for, however it is added
        return true;
    };
    uint32_t pc = D.entryStream;
    for (;;) {
        if (bad) break;
        if (Fuel-- == 0) { refuse("a view that runs too long"); break; }
        if (pc >= D.ops.size()) { refuse("a view that runs past its last op"); break; }
        if (++Gen == 0) { std::fill(Stamp.begin(), Stamp.end(), 0); Gen = 1; }
        const Op &p = D.ops[pc++];
        switch (p.op) {
            case OP_SET: R[p.tgt] = ev(p.v); break;
            case OP_STA: { const uint64_t k = ev(p.x), v = ev(p.v); if (k >= A[p.nb].size()) refuse("an array write past its end"); else A[p.nb][(size_t)k] = v; break; }
            case OP_JZ: if (ev(p.v) == 0) pc = p.target; break;
            case OP_JMP: pc = p.target; break;
            case OP_CALL: if (Stack.size() >= kViewMaxCalls) refuse("a view's calls nest too deep"); else { Stack.push_back(pc); pc = p.target; } break;
            case OP_RET: if (Stack.empty()) refuse("a return with no call"); else { pc = Stack.back(); Stack.pop_back(); } break;
            case OP_ASSERT: if (ev(p.v) == 0) refuse("the view's assert at op " + Dec(pc - 1) + " failed (" + Dec(Got.size()) + " entries listed)"); break;
            case OP_END: goto done;
            case OP_ENAME: {
                const uint64_t o = ev(p.x), n = ev(p.v);
                if (bad) break;
                if (!inside(o, n)) { refuse("a name outside the content"); break; }
                if (!nameAdd(n)) break;
                if (!C.bytes(o, n, Name)) refuse("the content could not be read");
                break;
            }
            case OP_ECHAR: { const uint64_t c = ev(p.v); if (c > 255) refuse("a name byte over 255"); else if (nameAdd(1)) Name += (char)c; break; }
            case OP_ETAB: {
                const auto &T = D.tables[p.imm];
                if (!nameAdd(T.size())) break;
                for (const uint32_t c : T) Name += (char)c;          // (Validate: a name table's values are bytes)
                break;
            }
            case OP_EDIR: entry(true, {}); break;
            case OP_EFINISH: { const uint64_t o = ev(p.x), n = ev(p.v); std::vector<std::pair<uint64_t, uint64_t>> E; if (!bad && addExt(E, o, n)) entry(false, std::move(E)); break; }
            case OP_ESTRIDE: {
                uint64_t o = ev(p.x), n = ev(p.v); const uint64_t ch = p.imm, st = ev(p.m);
                if (bad) break;
                if (ch == 0 || st < ch) { refuse("a stride shorter than its runs"); break; }
                std::vector<std::pair<uint64_t, uint64_t>> E;
                while (n && !bad) {
                    const uint64_t k = std::min(ch, n);
                    if (Fuel-- == 0) { refuse("a view that runs too long"); break; }
                    if (!addExt(E, o, k)) break;
                    n -= k;
                    if (n && o > UINT64_MAX - st) { refuse("an extent outside the content"); break; }
                    o += st;
                }
                if (!bad) entry(false, std::move(E));
                break;
            }
            case OP_EPART: { const uint64_t o = ev(p.x), n = ev(p.v); if (!bad) addPart(o, n); break; }
            case OP_WBYTE: { const uint64_t c = ev(p.v); if (bad) break; if (c > 255) { refuse("a written byte over 255"); break; } const uint32_t b = (uint32_t)c; write(&b, 1); break; }
            case OP_WTAB: { const auto &T = D.tables[p.imm]; write(T.data(), T.size()); break; }   // (Validate: its values are bytes)
            case OP_EFIN: {
                const bool Any = std::find(PartsW.begin(), PartsW.end(), true) != PartsW.end();
                entry(false, std::move(Parts), std::move(Data), Any ? std::move(PartsW) : std::vector<bool>{});
                Parts.clear(); PartsW.clear(); Data.clear();
                break;
            }
            default: refuse("an op a view cannot run"); break;
        }
    }
done:
    if (!bad && C.failed) refuse("the content could not be read");
    if (bad) { Err = why; return false; }
    if (!Name.empty() || !Parts.empty()) { Err = "a view that ends with an entry unfinished"; return false; }
    //Names read as text, paths checked; a folder for every ancestor; one entry a path.
    std::map<std::string, size_t> At;
    std::vector<ViewEntry> All;
    uint64_t PathBytes = 0;                                   // every path kept (twice: the table and its index), together
    const auto keep = [&](const std::string &P) { PathBytes += 2 * (P.size() + 32); return PathBytes <= kViewMaxPathBytes; };
    for (Raw &G : Got) {
        ViewEntry E;
        if (!DecodeViewName(D.names, G.name, E.path, Err)) return false;
        if (!GoodViewPath(E.path)) { Err = "a path a view may not list: '" + PrintablePath(E.path) + "'"; return false; }
        if (!keep(E.path)) { Err = "a view whose paths pass 256 MiB"; return false; }
        E.dir = G.dir;
        E.extents = std::move(G.ext); E.data = std::move(G.data); E.fromData = std::move(G.w);
        const auto It = At.find(E.path);
        if (It != At.end()) {
            if (E.dir && All[It->second].dir) continue;                         // a folder named twice is one folder
            Err = "a path listed twice: '" + E.path + "'"; return false;
        }
        At.emplace(E.path, All.size());
        All.push_back(std::move(E));
    }
    //each path's ancestors, walked up from its parent until one is already there (whose own are, or will be, walked):
    //every ancestor once, every one counted against the entries' limit as it is made
    const size_t Listed = All.size();
    for (size_t k = 0; k < Listed; ++k) {
        std::string P = All[k].path;
        for (size_t S = P.rfind('/'); S != std::string::npos; S = P.rfind('/')) {
            P.resize(S);
            const auto It = At.find(P);
            if (It != At.end()) { if (!All[It->second].dir) { Err = "a file that is also a folder: '" + P + "'"; return false; } break; }
            if (All.size() >= kViewMaxEntries) { Err = "a view of too many entries"; return false; }
            if (!keep(P)) { Err = "a view whose paths pass 256 MiB"; return false; }
            ViewEntry E; E.path = P; E.dir = true; At.emplace(P, All.size()); All.push_back(std::move(E));
        }
    }
    std::sort(All.begin(), All.end(), [](const ViewEntry &a, const ViewEntry &b) { return a.path < b.path; });
    Out = std::move(All);
    return true;
}

std::shared_ptr<ByteSource> ViewFileBytes(const ViewEntry &E, const std::shared_ptr<ByteSource> &Content) {
    std::shared_ptr<MemByteSource> Mine;                      // its written bytes, shared by its written parts
    if (!E.data.empty()) Mine = std::make_shared<MemByteSource>(std::vector<uint8_t>(E.data.begin(), E.data.end()));
    std::vector<std::shared_ptr<ByteSource>> Parts;
    for (size_t i = 0; i < E.extents.size(); ++i)
        Parts.push_back(std::make_shared<SliceByteSource>(E.written(i) ? std::shared_ptr<ByteSource>(Mine) : Content, E.extents[i].first, E.extents[i].second));
    if (Parts.size() == 1) return Parts[0];
    return std::make_shared<ConcatByteSource>(Parts);
}

std::string ViewListing(const std::vector<ViewEntry> &Entries) {
    std::string O = "VGVIEW 1\n";
    for (const ViewEntry &E : Entries) {
        if (E.dir) { O += "d\t" + E.path + "\n"; continue; }
        O += "f\t" + E.path + "\t" + Dec(E.size()) + "\t";
        if (E.extents.empty()) O += '-';
        for (size_t i = 0; i < E.extents.size(); ++i) O += (i ? "," : "") + std::string(E.written(i) ? "w" : "") + Dec(E.extents[i].first) + "+" + Dec(E.extents[i].second);
        if (!E.data.empty()) {
            static const char *Hx = "0123456789abcdef";
            O += '\t';
            for (const unsigned char c : E.data) { O += Hx[c >> 4]; O += Hx[c & 15]; }
        }
        O += "\n";
    }
    return O;
}

bool ReadViewListing(const std::string &T, std::vector<ViewEntry> &Out, std::string &Err, uint64_t ContentSize) {
    Out.clear();
    static const std::string Head = "VGVIEW 1\n";
    if (T.compare(0, Head.size(), Head) != 0) { Err = "not a view listing (VGVIEW 1)"; return false; }
    const auto num = [](const std::string &S, uint64_t &V) {
        if (S.empty() || S.size() > 20 || (S.size() > 1 && S[0] == '0')) return false;
        V = 0;
        for (const char c : S) { if (c < '0' || c > '9') return false; const uint64_t d = (uint64_t)(c - '0'); if (V > (UINT64_MAX - d) / 10) return false; V = V * 10 + d; }
        return true;
    };
    size_t Extents = 0;
    uint64_t Written = 0;
    std::unordered_set<std::string> Dirs;
    for (size_t B = Head.size(); B < T.size();) {
        const size_t E = T.find('\n', B);
        if (E == std::string::npos) { Err = "a view listing's last line is unfinished"; return false; }
        const std::string L = T.substr(B, E - B);
        B = E + 1;
        std::vector<std::string> F;
        for (size_t s = 0;;) { const size_t t = L.find('\t', s); F.push_back(L.substr(s, t == std::string::npos ? std::string::npos : t - s)); if (t == std::string::npos) break; s = t + 1; }
        ViewEntry V;
        if (F.size() == 2 && F[0] == "d") V.dir = true;
        else if ((F.size() == 4 || F.size() == 5) && F[0] == "f") {
            uint64_t Size = 0, Sum = 0;
            if (!num(F[2], Size)) { Err = "a view listing's size is not a number"; return false; }
            //its written bytes (a fifth field: lowercase hex, never empty)
            if (F.size() == 5) {
                const std::string &H = F[4];
                if (H.empty() || H.size() % 2 || H.size() / 2 > kViewMaxWritten) { Err = "a view listing's written bytes are malformed"; return false; }
                if ((Written += H.size() / 2) > kViewMaxWrittenBytes) { Err = "a view listing whose written bytes pass 64 MiB"; return false; }
                const auto hv = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
                V.data.resize(H.size() / 2);
                for (size_t i = 0; i < V.data.size(); ++i) {
                    const int h = hv(H[2 * i]), l = hv(H[2 * i + 1]);
                    if (h < 0 || l < 0) { Err = "a view listing's written bytes are malformed"; return false; }
                    V.data[i] = (char)(h << 4 | l);
                }
            }
            uint64_t Next = 0;                                      // the written bytes the parts have used, in order
            if (F[3] != "-")
                for (size_t s = 0;;) {
                    const size_t t = F[3].find(',', s);
                    std::string X = F[3].substr(s, t == std::string::npos ? std::string::npos : t - s);
                    const bool W = !X.empty() && X[0] == 'w';
                    if (W) X.erase(0, 1);
                    const size_t Pl = X.find('+');
                    uint64_t O = 0, N = 0;
                    if (Pl == std::string::npos || !num(X.substr(0, Pl), O) || !num(X.substr(Pl + 1), N) || N == 0) { Err = "a view listing's extent is malformed"; return false; }
                    const bool Prev = !V.extents.empty(), PrevW = Prev && V.written(V.extents.size() - 1);
                    if (W) {
                        //the next of its written bytes, in order, a run with no written part just before it
                        if (O != Next || N > V.data.size() - Next) { Err = "a view listing's written part is not its next written bytes"; return false; }
                        if (PrevW) { Err = "a view listing's touching written parts are not one"; return false; }
                        Next += N;
                    } else {
                        if (O > ContentSize || N > ContentSize - O) { Err = "a view listing's extent lies outside its content"; return false; }
                        if (Prev && !PrevW && V.extents.back().first + V.extents.back().second == O) { Err = "a view listing's touching extents are not one"; return false; }
                    }
                    if (++Extents > kViewMaxExtents || N > UINT64_MAX - Sum) { Err = "a view listing of too many extents"; return false; }
                    Sum += N;
                    if (W || !V.fromData.empty()) V.fromData.resize(V.extents.size(), false);
                    V.extents.push_back({O, N});
                    if (W || !V.fromData.empty()) V.fromData.push_back(W);
                    if (t == std::string::npos) break;
                    s = t + 1;
                }
            if (Next != V.data.size()) { Err = "a view listing's written bytes are not all its parts'"; return false; }
            if (Sum != Size) { Err = "a view listing's size is not its extents'"; return false; }
        }
        else { Err = "a view listing's line is malformed"; return false; }
        V.path = F[1];
        if (V.path.size() > kViewMaxPath || !GoodViewPath(V.path) || !ValidUtf8Text(V.path)) { Err = "a view listing's path is malformed"; return false; }
        if (!Out.empty() && !(Out.back().path < V.path)) { Err = "a view listing out of order (or a path twice)"; return false; }
        if (Out.size() >= kViewMaxEntries) { Err = "a view listing of too many entries"; return false; }
        //its parent a folder already read (sorted, a parent comes before its children: by induction every ancestor is)
        if (const size_t S = V.path.rfind('/'); S != std::string::npos && !Dirs.count(V.path.substr(0, S)))
        { Err = "a view listing missing the folder '" + V.path.substr(0, S) + "'"; return false; }
        if (V.dir) Dirs.insert(V.path);
        Out.push_back(std::move(V));
    }
    return true;
}

} // namespace coding
