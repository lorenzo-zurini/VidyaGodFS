#include "coding.h"
#include "lz4family.h"
#include "zfamily.h"
#include "lzxmakecab.h"
#include "lzmaenc.h"
#include "flacx.h"

#include <zstd.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <condition_variable>
#include <deque>
#include <functional>
#include <array>
#include <list>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <map>
#include <unordered_map>
#include <mutex>
#include <queue>
#include <set>
#include <thread>
#include <chrono>
#include <tuple>

namespace coding {

namespace {

// ================================================================================================ varints
void PutVar(std::vector<uint8_t> &o, uint64_t v) { while (v >= 0x80) { o.push_back((uint8_t)(v | 0x80)); v >>= 7; } o.push_back((uint8_t)v); }
struct Rd {
    const uint8_t *p; size_t n, at = 0; bool bad = false;
    uint64_t var() {
        uint64_t v = 0;
        for (int sh = 0; sh < 64; sh += 7) {
            if (at >= n) { bad = true; return 0; }
            const uint8_t x = p[at++]; v |= (uint64_t)(x & 0x7F) << sh;
            if (!(x & 0x80)) return v;
        }
        bad = true; return 0;
    }
    uint8_t u8() { if (at >= n) { bad = true; return 0; } return p[at++]; }
};

// ================================================================================================ limits
constexpr size_t kMaxEx = 65535, kMaxOps = 65535, kMaxTable = 1u << 20, kMaxTables = 256, kMaxArrays = 16, kMaxSlots = 1u << 22,
                 kMaxHuff = 4, kMaxSym = 1024, kMaxStack = 64;   // (LZX's main code: 256 + 8 x position slots, 656 at a 2 MiB window)
bool BinaryEx(uint8_t op) { return (op >= EX_ADD && op <= EX_GE) || op == EX_DIV || op == EX_MOD || op == EX_SAR; }
bool DivEx(uint8_t op) { return op == EX_DIV || op == EX_MOD; }
bool UsesE8(const Description &D) { for (const Op &o : D.ops) if (o.op == OP_E8FRAME) return true; return false; }
bool UsesRcSegments(const Description &D) { for (const Op &o : D.ops) if (o.op == OP_RCSTART || o.op == OP_RCEND) return true; return false; }
bool UsesLzma(const Description &D) { for (const Op &o : D.ops) if (o.op == OP_LZMAOPEN) return true; return false; }
bool UsesFlac(const Description &D) { for (const Op &o : D.ops) if (o.op == OP_FLACOPEN) return true; return false; }
//a FLAC family's settings from its knob and format (FlacKnob, FlacFormat: coding.h)
bool FlacCfg(uint32_t K, uint64_t F, FlacStepCfg &C) {
    C.level = K & 15; C.min_po = (K >> 12) & 1 ? (int)((K >> 4) & 15) : -1; C.max_po = (K >> 12) & 1 ? (int)((K >> 8) & 15) : -1;
    C.blocksize = (K >> 13) & 0xFFFF; C.rate = (unsigned)(F & 0xFFFFF); C.channels = (unsigned)((F >> 20) & 7) + 1; C.bps = (unsigned)((F >> 23) & 31) + 1;
    return (K >> 29) == 0 && (F >> 28) == 0 && FlacStepValid(&C);
}

bool UsesLzx(const Description &D) { for (const Op &o : D.ops) if (o.op == OP_LZXFOLDER) return true; return false; }
bool LzxKnob(uint32_t k) { const uint32_t w = k & 0xFF, sp = (k >> 8) & 0xFF; return w >= 15 && w <= 21 && sp >= 1 && sp <= 32 && (k >> 16) == 0; }
bool UnaryEx(uint8_t op) { return op == EX_BYTE || op == EX_TABLE || op == EX_ARR || op == EX_LOG2SLOT || (op >= EX_U16 && op <= EX_U32BE) || (op >= EX_SBYTE && op <= EX_SU32); }
bool CodingOp(uint8_t op) { return op <= OP_HUFF || op == OP_RAWBYTES; }

} // namespace

// ================================================================================================ the description format
bool Validate(const Description &D, std::string &Err) {
    if (D.isa == 0 || D.isa > kIsa) { Err = "a description for a newer instruction set"; return false; }
    if (D.coder > kBits8M || D.shift < 1 || D.shift > 15 || (D.coder == kBits16M && D.isa < 7) || (D.coder == kBits8M && D.isa < 10)) { Err = "a description with an unknown coder"; return false; }
    if (D.name.size() > 256) { Err = "a malformed description name"; return false; }
    if (D.nslots > kMaxSlots || D.nhuff > kMaxHuff || D.histbase + D.histlen > kRegs || D.tokK >= kRegs || D.tokL >= kRegs || D.tokSL >= kRegs || D.tokD >= kRegs)
    { Err = "a description whose header is out of range"; return false; }
    const size_t nex = D.ex.size(); if (nex == 0 || nex > kMaxEx) { Err = "a description without expressions"; return false; }
    for (size_t i = 0; i < nex; ++i) {
        const Ex &e = D.ex[i];
        if (e.op >= EX_COUNT) { Err = "a malformed expression"; return false; }
        // an expression refers only to EARLIER expressions: no cycles, evaluation in index order
        if (((BinaryEx(e.op) || e.op == EX_CRC) && (e.a >= i || e.b >= i)) || (UnaryEx(e.op) && e.a >= i)) { Err = "an expression that refers forward"; return false; }
        if (e.op == EX_CRC && (D.isa < 10 || e.imm > 3)) { Err = D.isa < 10 ? "an expression newer than the instruction set it names" : "a CRC of no such kind (0..3)"; return false; }
        if (e.op == EX_REG && e.imm >= (uint32_t)kRegs) { Err = "an expression naming no register"; return false; }
    }
    const size_t nops = D.ops.size(); if (nops == 0 || nops > kMaxOps) { Err = "a description without ops"; return false; }
    for (const Op &p : D.ops)
        if (p.op >= OP_COUNT || p.modes > kAll || p.flags > (kFree | kBounded) || ((p.flags & kFree) && !CodingOp(p.op)) ||
            ((p.flags & kBounded) && p.op != OP_HUFFRUN) || p.tgt >= kRegs ||
            p.x >= nex || p.v >= nex || p.m >= nex || p.target >= nops) { Err = "a malformed op"; return false; }
    if (D.entryStream >= nops || D.entryToken < -1 || D.entryToken >= (int32_t)nops) { Err = "an entry past the ops"; return false; }
    const size_t nt = D.tables.size(), na = D.arrays.size();
    if (nt > kMaxTables) { Err = "too many tables"; return false; }
    for (const auto &t : D.tables) if (t.size() > kMaxTable) { Err = "a table too large"; return false; }
    if (na > kMaxArrays) { Err = "too many arrays"; return false; }
    for (const auto &a : D.arrays) if (a.size() > kMaxTable) { Err = "an array too large"; return false; }
    {   bool fam = false, e8 = false, near = false; for (const Op &p : D.ops) { fam |= p.op == OP_PREDICT; e8 |= p.op == OP_E8FRAME; near |= p.op == OP_NEAREST; }
        if (fam && e8) { Err = "a family predicting through an E8 view (not yet: families parse the real bytes)"; return false; }
        if ((e8 || near) && D.window > (1u << 25)) { Err = "a WINDOW over 32 MiB with E8 frames or NEAREST"; return false; } }
    for (const Op &p : D.ops)
        if ((((p.flags & kBounded) || p.op == OP_RAWBYTES) && D.isa < 7) || ((p.op == OP_E8FRAME || p.op == OP_E8END || p.op == OP_NEAREST) && D.isa < 8) || (p.op >= OP_LZXFOLDER && p.op <= OP_LZXEMIT && D.isa < 9)) { Err = "an op newer than the instruction set it names"; return false; }
    for (const Op &p : D.ops) if (p.op == OP_LZXFOLDER && !LzxKnob(p.imm)) { Err = "an LZX folder's knob is window bits 15..21 | second partition (1..32 x 32 KiB) << 8"; return false; }
    { size_t tt = 0, ta = 0; for (const auto &t : D.tables) tt += t.size(); for (const auto &a : D.arrays) ta += a.size();
      if (tt > (16u << 20) || ta > (4u << 20)) { Err = "a description too large"; return false; } }
    // what the ops name must exist
    for (const Op &p : D.ops) {
        const bool bad =
            ((p.op == OP_TREE || p.op == OP_RTREE) && p.nb > 24) ||
            ((p.op == OP_HUFF || p.op == OP_BUILD) && p.imm >= D.nhuff) ||
            ((p.op == OP_BUILD || p.op == OP_STA) && p.nb >= na) ||
            ((p.op == OP_HMTF || p.op == OP_HPUSH) && (p.nb == 0 || p.tgt + p.nb > kRegs)) ||
            (p.op >= OP_HUFFRUN && D.isa < 3) ||
            (p.op == OP_HUFFRUN && (p.imm >= D.nhuff || p.nb >= kRegs)) ||
            (p.op == OP_HUFFRUN && !(p.flags & kBounded) && !(D.ex[p.v].op == EX_CONST && D.ex[p.v].imm == 0)) ||   // (v: the bound's)
            (p.op == OP_RAWBYTES && D.isa < 7) ||
            (p.op == OP_PREDICT && (D.isa < 5 || p.tgt + 3 > kRegs ||
                                    !((p.nb == kFamilyLz4hc && p.imm != 0 && p.imm <= kLz4hcMaxAttempts) || (p.nb == kFamilyZlib && ZlibParser::ValidKnob(p.imm)))));
        if (bad) { Err = "an op naming something the description lacks"; return false; }
    }
    // ISA 10: VIEW mode lists the files in a content (viewmode.h): control flow, registers, arrays and the entry ops only
    for (const Op &p : D.ops) if (p.op >= OP_ENAME && p.op <= OP_WTAB && (D.isa < 10 || !D.view)) { Err = D.isa < 10 ? "an op newer than the instruction set it names" : "a file-table op in a codec (VIEW mode only)"; return false; }
    for (const Op &p : D.ops) if (p.op > OP_WTAB && (D.isa < 10 || D.view)) { Err = D.isa < 10 ? "an op newer than the instruction set it names" : "a view runs no coder"; return false; }
    if (UsesE8(D) && UsesLzma(D)) { Err = "an LZMA stream through an E8 view (the family encodes the real bytes)"; return false; }
    if (UsesE8(D) && UsesFlac(D)) { Err = "a FLAC stream through an E8 view"; return false; }
    for (const Op &p : D.ops) if (p.op == OP_FLACOPEN && !FlacKnob(p.imm)) { Err = "a FLAC stream's knob (level 0 2 3 5 6 7 8, partition orders 0..15 in order, block size 16..65535, encoder 0)"; return false; }
    for (const Op &p : D.ops) if (p.op == OP_LZMAOPEN && !LzmaKnob(p.imm)) { Err = "an LZMA stream's knob (dictionary property 0..30, lc + lp at most 4, pb 0..4, fast bytes 5..273, hash bytes 2..4, SDK 0)"; return false; }
    if (D.view) {
        if (D.isa < 10) { Err = "VIEW mode is ISA 10"; return false; }
        if (D.names > kNamesLast) { Err = "a view's NAMES encoding is unknown"; return false; }
        if (D.nslots || D.window || D.maxlen || D.shift != 5 || D.nhuff || D.histbase || D.histlen || D.tokK || D.tokL || D.tokSL || D.tokD ||
            D.entryToken != -1 || D.len1slot != -1 || D.coder != kRange)
        { Err = "a view has no coder: SHIFT SLOTS WINDOW MAXLEN LEN1SLOT HISTORY TOKEN HUFFS TOKEN_ENTRY mean nothing in it"; return false; }
        for (const Op &p : D.ops) {
            const bool ok = p.op == OP_SET || p.op == OP_STA || p.op == OP_JZ || p.op == OP_JMP || p.op == OP_CALL || p.op == OP_RET ||
                            p.op == OP_ASSERT || p.op == OP_END || (p.op >= OP_ENAME && p.op <= OP_WTAB);
            if (!ok || p.modes || p.flags) { Err = "a view runs no coder: only set sta jz jmp call ret assert end and the entry ops"; return false; }
            if ((p.op == OP_STA && p.nb >= na) || ((p.op == OP_ETAB || p.op == OP_WTAB) && p.imm >= nt)) { Err = "an op naming something the description lacks"; return false; }
            if (p.op == OP_ETAB || p.op == OP_WTAB) for (const uint32_t c : D.tables[p.imm]) if (c > 255) { Err = "a table a view writes from holds bytes (0..255)"; return false; }
        }
        for (const Ex &e : D.ex)
            if (e.op == EX_BITPOS || e.op == EX_DLEFT || e.op == EX_INLEFT || e.op == EX_INBYTES || e.op == EX_STREAMPOS) { Err = "a view has no stream: bitpos dleft inleft streampos mean nothing in it"; return false; }
    }
    if (!D.swap16.empty()) {
        if (D.isa < 10 || D.view) { Err = D.view ? "a view has no stream to swap (SWAP16)" : "SWAP16 is ISA 10"; return false; }
        if (D.swap16.size() > 16) { Err = "SWAP16 names at most 16 regions"; return false; }
        for (size_t k = 0; k < D.swap16.size(); ++k) {
            const auto [a, n] = D.swap16[k];
            if (n == 0) { Err = "a SWAP16 region of no bytes"; return false; }
            if (k + 1 < D.swap16.size() && (n == 0xFFFFFFFFu || (uint64_t)a + n > D.swap16[k + 1].first)) { Err = "SWAP16 regions in order and apart"; return false; }
        }
    }
    if ((D.width != 32 && D.width != 64) || (D.width == 64 && (D.isa < 10 || D.view))) { Err = D.width != 32 && D.width != 64 ? "WIDTH is 32 or 64" : D.view ? "a view's registers are 64 bits already (WIDTH is a codec's)" : "WIDTH is ISA 10"; return false; }
    if (D.sides > kMaxSides || (D.sides && D.isa < 10)) { Err = D.sides > kMaxSides ? "a description reads at most 16 side inputs" : "SIDES is ISA 10"; return false; }
    for (const Ex &e : D.ex) {
        if ((e.op == EX_TABLE && e.imm >= nt) || (e.op == EX_ARR && e.imm >= na)) { Err = "an expression naming something the description lacks"; return false; }
        if (e.op >= EX_SBYTE && e.op <= EX_SLEN && (D.isa < 10 || e.imm >= D.sides)) { Err = D.isa < 10 ? "an expression newer than the instruction set it names" : "a side read of a side the description does not declare (SIDES)"; return false; }
        if ((e.op == EX_STREAMPOS && D.isa < 4) || (e.op >= EX_U16 && e.op <= EX_U32BE && D.isa < 6) || (DivEx(e.op) && D.isa < 7) || ((e.op == EX_SAR || e.op == EX_INBYTES) && D.isa < 10)) { Err = "an expression newer than the instruction set it names"; return false; }
    }
    return true;
}

// ================================================================================================ the machine
uint64_t WorkPerByte(uint8_t Family, uint32_t Knob);
uint64_t MaxContent(const Description &D);
uint64_t MaxWorkPerByte(const Description &D);
namespace {

uint32_t gPrice[128];
struct PriceInit { PriceInit() { for (uint32_t i = 8; i < 2048; i += 16) { uint32_t w = i, bc = 0; for (int j = 0; j < 4; ++j) { w = w * w; bc <<= 1; while (w >= (1u << 16)) { w >>= 1; bc++; } } gPrice[i >> 4] = (11u << 4) - 15 - bc; } } } gPriceInit;

// Each expression an op uses, compiled once into three-address micro-ops (axiom 9: specialise at mount): constants
// folded, register and constant operands read in place, evaluation in index order. No recursion, no cycles.
enum : uint8_t { M_ADD, M_ADDI, M_SUB, M_SUBI, M_RSUBI, M_MUL, M_MULI, M_SHL, M_SHLI, M_SHR, M_SHRI, M_AND, M_ANDI, M_OR, M_ORI, M_XOR, M_XORI,
                 M_LT, M_LTI, M_EQ, M_EQI, M_NE, M_NEI, M_GE, M_GEI, M_LDI, M_COPY,
                 M_BYTE, M_TABLE, M_ARR, M_LOG2, M_BITPOS, M_DLEFT, M_XLEFT, M_INLEFT, M_SPOS, M_U16, M_U32, M_U16BE, M_U32BE,
                 M_DIV, M_DIVI, M_MOD, M_MODI, M_SBYTE, M_SU16, M_SU32, M_SLEN, M_SAR, M_SARI, M_INBYTES, M_CRC };
//A register's or an expression's value: 64 bits, kept within the description's WIDTH (22.15: 32 unless it says 64) by a mask
//on every result, so a 32-bit description computes exactly as on 32-bit registers (arithmetic mod 2^32)
using Val = uint64_t;
inline Val WidthMask(const Description &D) { return D.width == 64 ? ~Val(0) : Val(0xFFFFFFFFu); }
//an arithmetic shift of a WIDTH-bit two's-complement value (the result kept within the width)
inline Val Sar(Val a, Val b, unsigned bits) {
    if (bits == 32) { const int32_t s = (int32_t)(uint32_t)a; return (Val)(uint32_t)(b >= 32 ? (s >> 31) : (s >> b)); }
    const int64_t s = (int64_t)a; return (Val)(b >= 64 ? (s >> 63) : (s >> b));
}
inline Val Log2Slot(Val a) { if (a < 4) return a; const unsigned z = 63u - (unsigned)__builtin_clzll(a); return 2 * (Val)z + ((a >> (z - 1)) & 1); }
struct Mu { uint8_t c; uint16_t d, a, b; Val imm; };
// An operand resolved once: a constant, a register, an AFFINE form (a constant plus up to four terms, each
// ((src >> rs) & mask) << ls times mul, src a register or the content byte at a register + offset: what nearly every
// slot index and length of a description is), or a run of micro-ops whose value ends in v[r].
struct Term { uint8_t byte = 0, rs = 0, ls = 0; uint16_t reg = 0; Val off = 0, mask = ~Val(0), mul = 1; };   // byte: 0 register, 1 content byte at register + off, 2 table off [register]
struct Affine { Val c0 = 0; uint8_t n = 0; Term t[4]; };
struct Opnd { uint8_t k = 0; uint16_t r = 0; Val a = 0; uint32_t n = 0; };   // k: 0 constant a, 1 register r, 2 micro-ops, 3 affine a,
                                                                           // 4 register r compared (n: EX_EQ/NE/LT/GE) with a, 5 table a [register r]
// Fused instructions (a mode's program only; checkpoints keep original op numbers, so records never see them).
enum : uint8_t { F_BITJZ = OP_COUNT, F_SETBITJZ, F_DECN, F_OFFEND };
struct Ins { uint8_t op = 0, flags = 0, nb = 0, tgt = 0; Opnd x, v, m; uint32_t target = 0, orig = 0, imm = 0, skip = 0, fall = 0; uint8_t regs[8] = {0}; };   // fall: the next instruction, JMPs followed
// A mode's program: only the ops that run in it, targets remapped, operands resolved, common patterns fused.
struct Prog { std::vector<Ins> ins; std::vector<uint32_t> from; };   // from: original op -> the first instruction at or after it
struct Spec {
    std::vector<Mu> mu; std::vector<uint32_t> start, len; std::vector<uint16_t> res; std::vector<uint8_t> isConst; std::vector<Val> cval;
    Val wm; unsigned wbits;                            // the description's WIDTH: its mask, its bits
    std::vector<uint16_t> skip[8];                     // per mode: the first op at or after pc that runs in it
    bool ok = true;                                    // false: the compiled form would be too large (a hostile description)
    explicit Spec(const Description &D) : wm(WidthMask(D)), wbits(D.width == 64 ? 64u : 32u) {
        const size_t n = D.ex.size();
        start.assign(n, 0); len.assign(n, 0); res.assign(n, 0); isConst.assign(n, 0); cval.assign(n, 0);
        // fold: a node is constant when its children are (and it reads nothing but them)
        for (size_t i = 0; i < n; ++i) {
            const Ex &e = D.ex[i];
            if (e.op == EX_CONST) { isConst[i] = 1; cval[i] = e.imm; continue; }
            if (BinaryEx(e.op) && isConst[e.a] && isConst[e.b] && !(DivEx(e.op) && cval[e.b] == 0)) {   // (÷0: refused when it runs)
                const Val a = cval[e.a], b = cval[e.b]; Val r = 0;
                switch (e.op) { case EX_ADD: r = a + b; break; case EX_SUB: r = a - b; break; case EX_MUL: r = a * b; break; case EX_SHL: r = b >= wbits ? 0 : a << b; break;
                case EX_SHR: r = b >= wbits ? 0 : a >> b; break; case EX_AND: r = a & b; break; case EX_OR: r = a | b; break; case EX_XOR: r = a ^ b; break;
                case EX_LT: r = a < b; break; case EX_EQ: r = a == b; break; case EX_NE: r = a != b; break; case EX_GE: r = a >= b; break;
                case EX_DIV: r = a / b; break; case EX_MOD: r = a % b; break; case EX_SAR: r = Sar(a, b, wbits); break; }
                isConst[i] = 1; cval[i] = r & wm; continue;
            }
            if (e.op == EX_LOG2SLOT && isConst[e.a]) { isConst[i] = 1; cval[i] = Log2Slot(cval[e.a]); continue; }
        }
        // where a node's value lives: a register (for EX_REG) or its own slot
        auto loc = [&](size_t i) -> uint16_t { return D.ex[i].op == EX_REG ? (uint16_t)D.ex[i].imm : (uint16_t)(kRegs + i); };
        std::vector<uint8_t> used(n); std::vector<uint32_t> seen(n, 0); std::vector<uint16_t> stack, nodes; uint32_t epoch = 0; size_t work = 0;
        for (const Op &p : D.ops) used[p.x] = used[p.v] = used[p.m] = 1;
        for (size_t r = 0; r < n; ++r) {
            if (!used[r]) continue;
            if (isConst[r]) continue;
            if (D.ex[r].op == EX_REG) { res[r] = (uint16_t)D.ex[r].imm; continue; }
            ++epoch; nodes.clear(); stack.assign(1, (uint16_t)r); seen[r] = epoch;
            while (!stack.empty()) {                                     // only what this expression needs
                const uint16_t i = stack.back(); stack.pop_back(); nodes.push_back(i);
                if (++work > (4u << 20)) { ok = false; return; }
                const Ex &e = D.ex[i]; if (isConst[i] || e.op == EX_REG) continue;
                auto visit = [&](uint16_t c) { if (seen[c] != epoch) { seen[c] = epoch; stack.push_back(c); } };
                if (BinaryEx(e.op) || e.op == EX_CRC) { visit(e.a); visit(e.b); } else if (UnaryEx(e.op)) visit(e.a);
            }
            std::sort(nodes.begin(), nodes.end());
            start[r] = (uint32_t)mu.size(); res[r] = loc(r);
            for (const uint16_t i : nodes) {
                if (isConst[i] || D.ex[i].op == EX_REG) continue;
                const Ex &e = D.ex[i]; const uint16_t d = (uint16_t)(kRegs + i);
                if (e.op == EX_CRC) { mu.push_back({M_CRC, d, loc(e.a), loc(e.b), e.imm}); continue; }   // (constants' own slots hold them)
                if (UnaryEx(e.op) || e.op == EX_BITPOS || e.op == EX_DLEFT || e.op == EX_XLEFT || e.op == EX_INLEFT || e.op == EX_INBYTES || e.op == EX_STREAMPOS || e.op == EX_SLEN) {
                    uint16_t a = 0;
                    if (UnaryEx(e.op)) { if (isConst[e.a]) { mu.push_back({M_LDI, d, 0, 0, cval[e.a]}); a = d; } else a = loc(e.a); }
                    const uint8_t c = e.op == EX_BYTE ? M_BYTE : e.op == EX_TABLE ? M_TABLE : e.op == EX_ARR ? M_ARR : e.op == EX_LOG2SLOT ? M_LOG2 :
                                      e.op == EX_BITPOS ? M_BITPOS : e.op == EX_DLEFT ? M_DLEFT : e.op == EX_XLEFT ? M_XLEFT : e.op == EX_INLEFT ? M_INLEFT : e.op == EX_INBYTES ? M_INBYTES :
                                      e.op == EX_U16 ? M_U16 : e.op == EX_U32 ? M_U32 : e.op == EX_U16BE ? M_U16BE : e.op == EX_U32BE ? M_U32BE :
                                      e.op == EX_SBYTE ? M_SBYTE : e.op == EX_SU16 ? M_SU16 : e.op == EX_SU32 ? M_SU32 : e.op == EX_SLEN ? M_SLEN : M_SPOS;
                    mu.push_back({c, d, a, 0, e.imm}); continue;
                }
                static const uint8_t RR0[] = {0, 0, M_ADD, M_SUB, M_MUL, M_SHL, M_SHR, M_AND, M_OR, M_XOR, M_LT, M_EQ, M_NE, M_GE};
                static const uint8_t RI0[] = {0, 0, M_ADDI, M_SUBI, M_MULI, M_SHLI, M_SHRI, M_ANDI, M_ORI, M_XORI, M_LTI, M_EQI, M_NEI, M_GEI};
                const auto RR = [](uint8_t o) -> uint8_t { return o == EX_DIV ? (uint8_t)M_DIV : o == EX_MOD ? (uint8_t)M_MOD : o == EX_SAR ? (uint8_t)M_SAR : RR0[o]; };
                const auto RI = [](uint8_t o) -> uint8_t { return o == EX_DIV ? (uint8_t)M_DIVI : o == EX_MOD ? (uint8_t)M_MODI : o == EX_SAR ? (uint8_t)M_SARI : RI0[o]; };
                const bool ca = isConst[e.a], cb = isConst[e.b];
                if (!ca && !cb) mu.push_back({RR(e.op), d, loc(e.a), loc(e.b), 0});
                else if (cb) mu.push_back({RI(e.op), d, loc(e.a), 0, cval[e.b]});
                else if (e.op == EX_ADD || e.op == EX_MUL || e.op == EX_AND || e.op == EX_OR || e.op == EX_XOR || e.op == EX_EQ || e.op == EX_NE) mu.push_back({RI(e.op), d, loc(e.b), 0, cval[e.a]});
                else if (e.op == EX_SUB) mu.push_back({M_RSUBI, d, loc(e.b), 0, cval[e.a]});
                else { mu.push_back({M_LDI, d, 0, 0, cval[e.a]}); mu.push_back({RR(e.op), d, d, loc(e.b), 0}); }
            }
            len[r] = (uint32_t)(mu.size() - start[r]);
        }
        // per mode, the next op that runs in it, and the mode's compiled program
        const size_t nops = D.ops.size();
        for (int m : {kCode, kDecode, kPrice}) {
            auto &k = skip[m]; k.assign(nops + 1, (uint16_t)nops);
            for (size_t pc = nops; pc-- > 0;) { const Op &o = D.ops[pc]; k[pc] = (!o.modes || (o.modes & m)) ? (uint16_t)pc : k[pc + 1]; }
            compile(D, m);
        }
    }
    Prog prog[8];
    std::vector<Affine> aff;
    // the affine form of expression i, if it has one
    bool affine(const Description &D, uint16_t i, Affine &f, int depth = 0) const {
        if (depth > 32) return false;
        if (isConst[i]) { f = Affine(); f.c0 = cval[i]; return true; }
        const Ex &e = D.ex[i]; Affine a, b;
        auto single = [](const Affine &x) { return x.n == 1 && x.c0 == 0; };
        switch (e.op) {
        case EX_REG: f = Affine(); f.n = 1; f.t[0].reg = (uint16_t)e.imm; return true;
        case EX_ADD:
            if (!affine(D, e.a, a, depth + 1) || !affine(D, e.b, b, depth + 1) || a.n + b.n > 4) return false;
            f = a; f.c0 += b.c0; for (int k = 0; k < b.n; ++k) f.t[f.n++] = b.t[k]; return true;
        case EX_SUB:
            if (!affine(D, e.a, a, depth + 1) || !affine(D, e.b, b, depth + 1) || a.n + b.n > 4) return false;
            f = a; f.c0 -= b.c0; for (int k = 0; k < b.n; ++k) { Term t = b.t[k]; t.mul = Val(0) - t.mul; f.t[f.n++] = t; } return true;
        case EX_MUL: case EX_SHL: {
            uint16_t x = e.a, c = e.b; if (e.op == EX_MUL && isConst[e.a] && !isConst[e.b]) { x = e.b; c = e.a; }
            if (!isConst[c] || !affine(D, x, f, depth + 1)) return false;
            const Val k = e.op == EX_MUL ? cval[c] : (cval[c] >= wbits ? 0 : Val(1) << cval[c]);
            f.c0 *= k; for (int q = 0; q < f.n; ++q) f.t[q].mul *= k; return true; }
        case EX_AND:
            if (!isConst[e.b] || !affine(D, e.a, f, depth + 1) || !single(f) || f.t[0].ls || f.t[0].mul != 1) return false;
            f.t[0].mask &= cval[e.b]; return true;
        case EX_SHR:
            if (!isConst[e.b] || cval[e.b] >= wbits || !affine(D, e.a, f, depth + 1) || !single(f) || f.t[0].ls || f.t[0].mul != 1 || f.t[0].rs + cval[e.b] >= wbits) return false;
            f.t[0].rs = (uint8_t)(f.t[0].rs + cval[e.b]); f.t[0].mask >>= cval[e.b]; return true;
        case EX_BYTE:
            if (!affine(D, e.a, a, depth + 1) || a.n != 1 || a.t[0].byte || a.t[0].rs || a.t[0].ls || a.t[0].mask != ~Val(0) || a.t[0].mul != 1) return false;
            f = Affine(); f.n = 1; f.t[0].byte = 1; f.t[0].reg = a.t[0].reg; f.t[0].off = a.c0; return true;
        case EX_TABLE:
            if (D.ex[e.a].op != EX_REG) return false;
            f = Affine(); f.n = 1; f.t[0].byte = 2; f.t[0].reg = (uint16_t)D.ex[e.a].imm; f.t[0].off = e.imm; return true;
        default: return false;
        }
    }
    Opnd operand(const Description &D, uint16_t i) {
        Opnd q; if (isConst[i]) { q.k = 0; q.a = cval[i]; return q; }
        if (D.ex[i].op == EX_REG) { q.k = 1; q.r = (uint16_t)D.ex[i].imm; return q; }
        const Ex &e = D.ex[i];
        if ((e.op == EX_EQ || e.op == EX_NE || e.op == EX_LT || e.op == EX_GE) && D.ex[e.a].op == EX_REG && isConst[e.b]) { q.k = 4; q.r = (uint16_t)D.ex[e.a].imm; q.a = cval[e.b]; q.n = e.op; return q; }
        if (e.op == EX_TABLE && D.ex[e.a].op == EX_REG) { q.k = 5; q.r = (uint16_t)D.ex[e.a].imm; q.a = e.imm; return q; }
        Affine f; if (affine(D, i, f) && f.n >= 1) { q.k = 3; q.a = (uint32_t)aff.size(); aff.push_back(f); return q; }
        q.k = 2; q.r = res[i]; q.a = start[i]; q.n = len[i]; return q;
    }
    void compile(const Description &D, int m) {
        Prog &P = prog[m]; const size_t nops = D.ops.size();
        std::vector<uint32_t> idx(nops + 1, 0);
        for (size_t i = 0; i < nops; ++i) { const Op &o = D.ops[i]; if (!o.modes || (o.modes & m)) { idx[i] = (uint32_t)P.ins.size(); Ins in; in.orig = (uint32_t)i; P.ins.push_back(in); } }
        P.from.assign(nops + 1, (uint32_t)P.ins.size());
        for (size_t i = nops; i-- > 0;) P.from[i] = (!D.ops[i].modes || (D.ops[i].modes & m)) ? idx[i] : P.from[i + 1];
        for (Ins &in : P.ins) {
            const Op &o = D.ops[in.orig];
            in.op = o.op; in.flags = o.flags; in.nb = o.nb; in.tgt = o.tgt; in.imm = o.imm;
            in.x = operand(D, o.x); in.v = operand(D, o.v); in.m = operand(D, o.m);
            in.target = (o.op == OP_JZ || o.op == OP_JMP || o.op == OP_CALL) ? P.from[o.target] : 0;
        }
        { Ins end; end.op = F_OFFEND; end.orig = (uint32_t)nops; P.ins.push_back(end); }      // running off the end refuses
        // fuse: the fused form replaces only the FIRST instruction of its pattern and the rest stay in place, so a jump,
        // a return or a resumed read that lands inside a pattern runs the originals from there
        const size_t n = P.ins.size() - 1;
        auto isReg = [](const Opnd &q, uint8_t r) { return q.k == 1 && q.r == r; };
        for (size_t c = 0; c < n; ++c) {
            Ins &a = P.ins[c];
            if (a.op == OP_SET && c + 2 < n) {          // compute a bit, code it, branch on it
                const Ins &b = P.ins[c + 1], &j = P.ins[c + 2];
                if (b.op == OP_BIT && !b.flags && b.tgt == a.tgt && isReg(b.v, a.tgt) && j.op == OP_JZ && isReg(j.v, a.tgt)) {
                    Ins f = a; f.op = F_SETBITJZ; f.x = b.x; f.target = j.target; f.skip = 3; a = f; continue; }
            }
            if (a.op == OP_BIT && !a.flags && c + 1 < n) {                  // code a bit, branch on it
                const Ins &j = P.ins[c + 1];
                if (j.op == OP_JZ && isReg(j.v, a.tgt)) { a.op = F_BITJZ; a.target = j.target; a.skip = 2; continue; }
            }
            if (a.op == OP_DEC) {                                                             // a run of decisions
                size_t k = 1; while (k < 8 && c + k < n && P.ins[c + k].op == OP_DEC) ++k;
                if (k > 1) { Ins f = a; f.op = F_DECN; f.nb = (uint8_t)k; for (size_t q = 0; q < k; ++q) f.regs[q] = P.ins[c + q].tgt; f.skip = (uint32_t)k; a = f; }
            }
        }
        // jump threading: where an instruction falls through or branches to a JMP, it goes where the JMP goes (a chain is
        // followed a bounded number of hops; a JMP to itself stays)
        auto thread = [&](uint32_t t) { for (int h = 0; h < 64 && t < P.ins.size() && P.ins[t].op == OP_JMP && P.ins[t].target != t; ++h) t = P.ins[t].target; return t; };
        for (size_t c = 0; c < P.ins.size(); ++c) {
            Ins &a = P.ins[c];
            a.fall = thread((uint32_t)(c + (a.skip ? a.skip : 1)));
            if (a.op == OP_JZ || a.op == OP_JMP || a.op == OP_CALL || a.op == F_BITJZ || a.op == F_SETBITJZ) a.target = thread(a.target);
        }
    }
};

struct Huff { uint16_t code[kMaxSym], mcode[kMaxSym]; uint8_t len[kMaxSym]; int16_t count[17], sym[kMaxSym]; int nsym = 0; };   // code: bit-reversed (LSB-first coders); mcode: as is (BITS16M)

// Content as the machine sees it: DECODE writes it; CODE reads it through a window over a ByteSource.
// E8 (x86 CALL) translation of one frame (LZX's; not BCJ's, which also handles E9 and carries state): the encoder's forward transform (relative call targets made
// absolute) and the decoder's inverse, over a frame of n bytes whose first byte is at stream position `cur`; the last 10
// bytes are left as they are, and the 4 bytes after an E8 are skipped whether or not they changed. A bijection: the E8
// positions are the same either way, and each operand maps [-cur, fs) onto itself.
void E8Forward(uint8_t *b, uint32_t n, uint32_t cur, uint32_t fs) {     // (fs below 2^31: E8FRAME refuses more)
    if (n <= 10) return;
    for (uint32_t i = 0; i < n - 10; ++i) {
        if (b[i] != 0xE8) continue;
        const int64_t pos = (int64_t)cur + i, F = fs, rel = (int32_t)(b[i + 1] | b[i + 2] << 8 | b[i + 3] << 16 | (uint32_t)b[i + 4] << 24);
        if (rel >= -pos && rel < F) {
            const uint32_t abs = (uint32_t)(rel < F - pos ? rel + pos : rel - F);
            b[i + 1] = (uint8_t)abs; b[i + 2] = (uint8_t)(abs >> 8); b[i + 3] = (uint8_t)(abs >> 16); b[i + 4] = (uint8_t)(abs >> 24);
        }
        i += 4;
    }
}
void E8Inverse(uint8_t *b, uint32_t n, uint32_t cur, uint32_t fs) {
    if (n <= 10) return;
    for (uint32_t i = 0; i < n - 10; ++i) {
        if (b[i] != 0xE8) continue;
        const int64_t pos = (int64_t)cur + i, F = fs, abs = (int32_t)(b[i + 1] | b[i + 2] << 8 | b[i + 3] << 16 | (uint32_t)b[i + 4] << 24);
        if (abs >= -pos && abs < F) {
            const uint32_t rel = (uint32_t)(abs >= 0 ? abs - pos : abs + F);
            b[i + 1] = (uint8_t)rel; b[i + 2] = (uint8_t)(rel >> 8); b[i + 3] = (uint8_t)(rel >> 16); b[i + 4] = (uint8_t)(rel >> 24);
        }
        i += 4;
    }
}
struct ViewFrame { uint32_t n = 0, cur = 0, fs = 0; };

// What lies behind the place of one coded stream's CODE runs, read where the format reads it (an LZMA literal's match byte,
// anywhere in its dictionary): aligned blocks of the content, shared by the stream's segments (each restored mid-stream
// reads behind from nothing, and a reader going front to back has every next segment read about what the last ones
// did), the least recently used going past the format's WINDOW (at least 4 MiB, at most 64 MiB a stream).
struct BehindCache {
    static constexpr uint32_t kBlock = 64u << 10;
    using Block = std::shared_ptr<const std::vector<uint8_t>>;
    explicit BehindCache(uint64_t Window) : cap(std::min<uint64_t>(64u << 20, std::max<uint64_t>(4u << 20, Window)) + kBlock) {}
    // the block at At: kept, or read by Fetch, once (a machine asking for a block another is reading waits for it: the
    // stream's segments decode in parallel and reach the same blocks together); nullptr when Fetch fails
    template <class F> Block get(uint64_t At, F &&Fetch) {
        std::unique_lock<std::mutex> l(m);
        for (;;) {
            auto it = blocks.find(At);
            if (it != blocks.end()) { it->second.second = ++clock; return it->second.first; }
            if (!reading.count(At)) break;
            cv.wait(l);
        }
        reading.insert(At);
        l.unlock();
        Block B = Fetch();
        l.lock();
        reading.erase(At);
        if (B) {
            bytes += B->size();
            while (bytes > cap && !blocks.empty()) {                    // the least recently read go
                auto old = blocks.begin(); for (auto j = blocks.begin(); j != blocks.end(); ++j) if (j->second.second < old->second.second) old = j;
                bytes -= old->second.first->size(); blocks.erase(old);
            }
            blocks.emplace(At, std::make_pair(B, ++clock));
        }
        cv.notify_all();
        return B;
    }
private:
    std::mutex m; std::condition_variable cv; const uint64_t cap; uint64_t bytes = 0, clock = 0;
    std::unordered_map<uint64_t, std::pair<Block, uint64_t>> blocks;    // a block's start: its bytes, when last read
    std::set<uint64_t> reading;                                         // blocks a machine is reading now
};

struct Content {
    uint8_t *w = nullptr; size_t cap = 0;            // DECODE: the buffer written
    const uint8_t *mem = nullptr; uint64_t size = 0; // CODE: all in memory ...
    ByteSource *src = nullptr; std::vector<uint8_t> buf; uint64_t lo = 0, hi = 0; uint32_t window = 0, grow = 16u << 10; bool err = false;   // ... or windowed
    //CODE (ISA 8): frames the format's code sees TRANSLATED (E8): what it reads there is the encoder's bytes, made from
    //the content's frame by the forward transform (one frame cached); the content itself is the real bytes
    std::map<uint64_t, ViewFrame> vframes; uint64_t wAt = UINT64_MAX, wEnd = 0; std::vector<uint8_t> *wcur = nullptr;
    std::map<uint64_t, std::pair<uint64_t, std::vector<uint8_t>>> wcache;   // translated frames (start -> last use, bytes)
    uint64_t wbytes = 0, wclock = 0, work = 0, workMark = 0;           // work: bytes translated (the machine's progress guard counts
                                                                         // it; past 64 MiB between two of its checks, reads stop)
    const ViewFrame *viewOf(uint64_t i, uint64_t &start) const {
        auto it = vframes.upper_bound(i);
        if (it == vframes.begin()) return nullptr;
        --it;
        if (i >= it->first + it->second.n) return nullptr;
        start = it->first; return &it->second;
    }
    uint8_t at(uint64_t i) {
        if (__builtin_expect(!vframes.empty(), 0)) {
            if (i >= wAt && i < wEnd) return (*wcur)[(size_t)(i - wAt)];   // the frame at hand (nearly every read)
            uint64_t s0; const ViewFrame *f = viewOf(i, s0);
            if (f) {
                auto it = wcache.find(s0);
                if (it == wcache.end() || it->second.second.size() != f->n) {
                    if (it != wcache.end()) { wbytes -= it->second.second.size(); wcache.erase(it); }
                    while (!wcache.empty() && wbytes + f->n > (8u << 20)) {   // 8 MiB of frames: an LZX window and more
                        auto old = wcache.begin(); for (auto j = wcache.begin(); j != wcache.end(); ++j) if (j->second.first < old->second.first) old = j;
                        wbytes -= old->second.second.size(); wcache.erase(old);
                    }
                    if (work - workMark > (64u << 20)) { err = true; return 0; }   // (a burst no check has seen: refused)
                    std::vector<uint8_t> b(f->n); for (uint32_t k = 0; k < f->n; ++k) b[k] = rawAt(s0 + k); E8Forward(b.data(), f->n, f->cur, f->fs);
                    work += f->n; wbytes += f->n; it = wcache.emplace(s0, std::make_pair(0, std::move(b))).first;
                }
                it->second.first = ++wclock; wcur = &it->second.second; wAt = s0; wEnd = s0 + f->n;
                return (*wcur)[(size_t)(i - s0)];
            }
        }
        return rawAt(i);
    }
    bool viewed(uint64_t i, uint64_t n) const {                       // does [i, i+n) touch a translated frame?
        if (vframes.empty() || !n) return false;
        auto it = vframes.upper_bound(i + n - 1);
        if (it == vframes.begin()) return false;
        --it;
        return it->first + it->second.n > i;
    }
    uint8_t rawAt(uint64_t i) {
        if (mem) return i < size ? mem[i] : 0;
        if (i >= size) return 0;
        if (i >= lo && i < hi) return buf[(size_t)(i - lo)];
        if (i < lo && hi > lo) return behindAt(i);                       // behind the window: never moves it
        refill(i); if (err || i < lo || i >= hi) return 0;
        return buf[(size_t)(i - lo)];
    }
    // BEHIND the window (an LZMA literal's match byte, up to the dictionary behind the place: BG2's INNO description has a
    // 64 MiB WINDOW): aligned blocks of the content from the stream's BehindCache, which its segments share, and the few
    // this machine read last. Such reads used to move the window itself back (a prepend the next step forward trimmed
    // again) or throw it away for a fresh one there (and the next read at the place threw that away again): reading 64 MiB
    // of BG2's joined slices asked the content for 181 GB (12-01).
    BehindCache *behind = nullptr;                                      // the stream's (none: this machine's own, below)
    std::shared_ptr<BehindCache> behindOwn;
    struct BehindHeld { uint64_t at = UINT64_MAX, used = 0; BehindCache::Block b; };
    std::array<BehindHeld, 16> held{}; size_t heldLast = 0; uint64_t heldClock = 0;
    uint8_t behindAt(uint64_t i) {
        const uint64_t a = i & ~(uint64_t)(BehindCache::kBlock - 1);
        if (held[heldLast].at == a) return (*held[heldLast].b)[(size_t)(i - a)];
        size_t v = 0;
        for (size_t k = 0; k < held.size(); ++k) {
            if (held[k].at == a) { held[k].used = ++heldClock; heldLast = k; return (*held[k].b)[(size_t)(i - a)]; }
            if (held[k].used < held[v].used) v = k;
        }
        if (!behind) { if (!behindOwn) behindOwn = std::make_shared<BehindCache>(window); behind = behindOwn.get(); }
        BehindCache::Block b = behind->get(a, [&]() -> BehindCache::Block {
            auto n = std::make_shared<std::vector<uint8_t>>((size_t)std::min<uint64_t>(BehindCache::kBlock, size - a));
            return src->preadAll(n->data(), n->size(), a) ? n : nullptr; });
        if (!b) { err = true; return 0; }
        held[v].at = a; held[v].b = std::move(b); held[v].used = ++heldClock; heldLast = v;
        return (*held[v].b)[(size_t)(i - a)];
    }
    // The window SLIDES: reading forward fetches only the new bytes from the layer below and drops what falls out of the
    // format's window in batches, so a layer reads each byte of the one below about once, however deep the stack.
    // It GROWS with demand (16 KiB, doubling to 1 MiB while reads are contiguous): a segment that needs a little of the layer below asks for a
    // little, so the layers under it are not made to decode far ahead of what is read (that serialises the pipeline).
    // What lies BEHIND the window is fetched only when it is read, in blocks of its own (behindAt): a format whose code
    // never looks back (LZ4, deflate: copies do not read their source to be coded) asks the layer below for nothing
    // before its segment, and one that does (LZMA's match byte) never moves the window it reads forward through.
    void refill(uint64_t i, uint32_t need = 1) {
        const uint64_t back = std::min<uint64_t>(window, 8u << 20) + 4096;
        if (hi > lo && i >= hi && i - hi <= (64u << 10)) {               // forward, contiguous (or a small gap): append
            grow = std::min<uint32_t>(grow * 2, 1u << 20);
            const uint64_t to2 = std::min<uint64_t>(size, std::max<uint64_t>(i + need, hi + grow));
            const size_t o = buf.size(); buf.resize(o + (size_t)(to2 - hi));
            if (!src->preadAll(buf.data() + o, (size_t)(to2 - hi), hi)) { err = true; buf.resize(o); return; }
            hi = to2; ahead();
            const uint64_t keep = i > back ? i - back : 0;
            if (keep > lo + (4u << 20)) { buf.erase(buf.begin(), buf.begin() + (long)(keep - lo)); lo = keep; }
            return;
        }
        // anywhere else: a fresh window. After a JUMP forward the format reads sparsely here (the bytes between were copy
        // runs, handed down, or matches, never read), so the window starts small instead of fetching what it skips.
        grow = 16u << 10;
        const uint64_t from = i, to3 = std::min<uint64_t>(size, i + std::max<uint32_t>(grow, need));
        buf.resize((size_t)(to3 - from));
        if (!src->preadAll(buf.data(), buf.size(), from)) { err = true; lo = hi = 0; buf.clear(); return; }
        lo = from; hi = to3; ahead();
    }
    void ahead() { if (hi < size) src->prefetch(hi, std::min<uint64_t>(size - hi, grow)); }   // the next window, decoding below while this one is used
    // n content bytes from i appended to `out` in one go: a copy run passes straight through to the layer below (a delta
    // underneath composes its own chain into one map), never byte by byte
    bool copyTo(std::vector<uint8_t> &out, uint64_t i, uint32_t n) {
        if (i > size || n > size - i) return false;
        if (mem) { out.insert(out.end(), mem + i, mem + i + n); return true; }
        //a short run ahead slides the window (one read below, not one per run); one behind it is served from the blocks
        //behind (the window stays where the place is)
        if (i < lo && hi > lo && n <= (32u << 10)) {
            for (uint32_t k = 0; k < n; ++k) { const uint8_t c = behindAt(i + k); if (err) return false; out.push_back(c); }
            return true;
        }
        if ((i < lo || i + n > hi) && n <= (32u << 10)) { refill(i, n); if (err) return false; }
        if (i >= lo && i + n <= hi) { out.insert(out.end(), buf.data() + (i - lo), buf.data() + (i - lo) + n); return true; }
        const size_t o = out.size(); out.resize(o + n);
        if (!src->preadAll(out.data() + o, n, i)) { err = true; return false; }
        return true;
    }
};

// The decisions a CODE run consumes, chunk by chunk (a chunk per checkpoint segment).
struct Decisions {
    std::vector<uint32_t> chunk;                                     // a record's current chunk (the storage)
    const uint32_t *b = nullptr, *p = nullptr, *e = nullptr;         // what is being read: the chunk, or all in memory (mint)
    uint64_t base = 0, total = 0;
    std::function<bool(std::vector<uint32_t> &, uint64_t &)> next;   // loads the following chunk
    void setMem(const uint32_t *m, size_t n) { b = p = m; e = m + n; base = 0; }
    void setChunk() { b = p = chunk.data(); e = b + chunk.size(); }
    uint64_t consumed() const { return base + (uint64_t)(p - b); }
    __attribute__((always_inline)) bool get(uint32_t &v) { if (__builtin_expect(p < e, 1)) { v = *p++; return true; } return refill(v); }
    bool refill(uint32_t &v) { while (p >= e) { if (!next || !next(chunk, base)) return false; setChunk(); } v = *p++; return true; }
};

// DEMAND (22.15 axiom 10): a CODE run's output is GENERATED bytes (the pool) and COPY runs - content bytes passed through
// as they are (a byte run of the bit coder: LZ4 literals, stored blocks, container members). A copy run is kept as a range
// of the content, never materialised: a read hands it to the layer below, which hands ITS copy runs further down, so
// a byte copied through any number of layers is written once, by the layer that holds it, straight into the reader's buffer.
struct CopyRun { uint64_t at = 0, from = 0, pool = 0; uint32_t n = 0; };

// PREDICT's parses (22.15.4): one per block, shared by every machine of a stream (the segments of one block, decoding in
// parallel, wait for the one parse instead of each running it), the least recently used going first.
using Seqs = std::shared_ptr<const std::vector<Lz4Seq>>;
struct PredictCache {
    struct E { Seqs seqs; bool ready = false; uint64_t used = 0; };
    std::mutex mu; std::condition_variable cv; std::map<std::tuple<uint64_t, uint64_t, uint32_t>, E> m; uint64_t clock = 0;
    //the whole stream's parse work, every segment's together (a record of many tiny segments gets no allowance per
    //segment): 128 steps a byte of the stream and its content, plus two of the largest blocks. Each DISTINCT block is
    //charged once, by its first parse: parsing it again (its parse evicted, a segment decoded again) is reading, which
    //a mount does for as long as it lives, never a reason to refuse it
    std::atomic<uint64_t> steps{0}; uint64_t streamBudget = UINT64_MAX;
    //zlib-family parses are each machine's own (a reader's segments decode in parallel: one shared incremental parse,
    //which keeps only a window of tokens behind it, was dragged back and forth between them and re-parsed from the
    //stream's start over and over). Shared: how far each stream has been parsed, so only NEW ground is charged to the
    //stream's account (a million streams remembered at most; past that, parses are charged again)
    std::map<std::tuple<uint64_t, uint64_t, uint32_t>, uint64_t> zfurthest;   // (guarded by mu)
    //the LZX family (ISA 9): one compressor for the stream's folders, in order, fed 32 KiB at a time and only as far as a
    //frame asked for; the frames it made: past lzxKept bytes the oldest a CODE run has written go (segments decode out of
    //order: a frame no run has written yet is kept, up to 8 x lzxKept); one asked for again is made again from the
    //stream's start, paid once. Shared by a stream's segments; a mint carries it from its second decode to its coding.
    struct LzxFolder { uint64_t at = 0, n = 0, fed = 0, base = 0, steps0 = 0; uint32_t e8 = 0, knob = 0; bool started = false, flushed = false;
                       struct Fr { std::vector<uint8_t> b; bool used = false; };
                       std::deque<Fr> frames; };   // (frames: [base, base + size) of the folder's)
    struct LzxFamily { std::mutex m; LzxMakecab *ctx = nullptr; uint32_t ctxKnob = 0; bool dead = false; std::atomic<bool> over{false};
                       std::deque<LzxFolder> folders; uint64_t kept = 0, total = 0, paid = 0, rework = 0;   // frame bytes held; steps this build, ever paid, made again
                       ~LzxFamily() { LzxMakecabFree(ctx); } };
    //the LZMA family (ISA 10): one encoder per stream (its content range and knob), run forward chunk by chunk as far as a
    //chunk is asked for; its chunks kept to 64 MiB (the oldest go); one asked for again after it went is made again
    //from the stream's start. Shared by a stream's segments; a mint carries it from its second decode to its coding.
    //Bounds (a peer's description and record): an encoder's memory is charged to the process (EncoderBudget: 3 GiB) and
    //freed at its stream's end (or when evicted: the least recently used one with no reader in it, for the two-live rule
    //and for the budget); every stream's chunks together 64 MiB, up to 256 MiB while readers hold their places in them
    //(a chunk at or past a reader's place is kept for it); the bytes encoded, made again included, at most 8 x the
    //streams' first encodings (and 64 MiB): past that the family refuses (the stream reads through its plain twin or is
    //refused)
    struct LzmaStream { std::mutex sm; uint64_t at = 0, n = 0, base = 0, used = 0, mem = 0; uint32_t knob = 0; Lzma2Step *enc = nullptr;
                        std::map<const void *, uint64_t> pins;               // its readers (machines) -> the chunk each is at: kept
                        uint64_t pinned() const { uint64_t m = UINT64_MAX; for (const auto &[R, K] : pins) m = std::min(m, K); return m; }
                        std::deque<std::vector<uint8_t>> chunks; uint64_t kept = 0; bool ended = false, dead = false, paid = false;
                        std::function<size_t(uint64_t, uint8_t *, size_t)> read;
                        std::atomic<uint64_t> *encoded = nullptr;          // its family's work counter (the family owns the stream)
                        void drop();                                        // its encoder freed, its memory given back
                        ~LzmaStream() { drop(); } };
    struct LzmaFamily { std::mutex m; std::map<std::tuple<uint64_t, uint64_t, uint32_t>, std::shared_ptr<LzmaStream>> streams;
                        std::atomic<uint64_t> encoded{0}, paid{0}, kept{0}, clock{0}, content{0}; };   // content: the stream's content size (credit's bound)
    std::shared_ptr<LzmaFamily> lzma; uint64_t lzmaKept = 64ull << 20;   // (chunk bytes a family's streams keep; tests lower it)
    //the FLAC family (ISA 10): frames made from their blocks alone (flacx.h), kept to 64 MiB counting each entry's
    //own cost, 65,536 frames at most (the least recently used go, in constant time; one asked for again is made again).
    //Its work: every encoding charged its block (at least) and an encoder's setup; at most 8 x what it has read and served
    //(the content, and every frame given to a reader) and 64 MiB: a reader that loops over a soundtrack keeps its credit
    struct FlacFamily {
        using Key = std::tuple<uint64_t, uint64_t, uint32_t, uint64_t, uint64_t>;
        struct Entry { std::list<Key>::iterator at; std::vector<uint8_t> bytes; };
        std::mutex m; std::map<Key, Entry> frames; std::list<Key> order;            // order: least recently used first
        uint64_t kept = 0, encoded = 0, content = 0, served = 0;
        static constexpr uint64_t kEntryCost = 192;                                 // a map node, its key, a list node, a vector
    };
    std::shared_ptr<FlacFamily> flac; uint64_t flacKept = 64ull << 20;
    std::shared_ptr<FlacFamily> flacFamily() { std::lock_guard<std::mutex> l(mu); if (!flac) flac = std::make_shared<FlacFamily>(); return flac; }
    std::shared_ptr<LzmaFamily> lzmaFamily() { std::lock_guard<std::mutex> l(mu); if (!lzma) lzma = std::make_shared<LzmaFamily>(); return lzma; }
    std::shared_ptr<LzxFamily> lzx; uint64_t lzxKept = 64ull << 20;   // (frame bytes a family keeps; tests lower it)                                      // (made under mu)
    std::shared_ptr<LzxFamily> lzxFamily() { std::lock_guard<std::mutex> l(mu); if (!lzx) lzx = std::make_shared<LzxFamily>(); return lzx; }
    uint64_t zFurthest(uint64_t Lo, uint64_t Hi, uint32_t K) { std::lock_guard<std::mutex> l(mu); auto it = zfurthest.find({Lo, Hi, K}); return it == zfurthest.end() ? 0 : it->second; }
    void zReached(uint64_t Lo, uint64_t Hi, uint32_t K, uint64_t R) {
        std::lock_guard<std::mutex> l(mu);
        auto it = zfurthest.find({Lo, Hi, K});
        if (it != zfurthest.end()) it->second = std::max(it->second, R); else if (zfurthest.size() < (1u << 20)) zfurthest[{Lo, Hi, K}] = R;
    }
    std::set<std::tuple<uint64_t, uint64_t, uint32_t>> charged;     // (guarded by mu)
    bool isCharged(uint64_t Lo, uint64_t Hi, uint32_t Att) { std::lock_guard<std::mutex> l(mu); return charged.count({Lo, Hi, Att}) > 0; }
    //(a million blocks at most are remembered: a real stream has thousands; past that every parse is charged again)
    void charge(uint64_t Lo, uint64_t Hi, uint32_t Att, uint64_t S) {
        std::lock_guard<std::mutex> l(mu);
        if (charged.count({Lo, Hi, Att})) return;
        steps += S;
        if (charged.size() < (1u << 20)) charged.insert({Lo, Hi, Att});
    }
    // the block [Lo, Hi)'s parse, made by `Make` here if no machine has it or is making it
    template <class F> Seqs get(uint64_t Lo, uint64_t Hi, uint32_t Att, F &&Make) {
        const auto k = std::make_tuple(Lo, Hi, Att);
        std::unique_lock<std::mutex> l(mu);
        for (;;) {
            auto it = m.find(k);
            if (it == m.end()) break;
            if (it->second.ready) { it->second.used = ++clock; return it->second.seqs; }
            cv.wait(l);                                                  // another machine is parsing it
        }
        m[k] = E{}; l.unlock();
        auto v = std::make_shared<std::vector<Lz4Seq>>(); const bool ok = Make(*v);
        l.lock();
        if (!ok) { m.erase(k); cv.notify_all(); return nullptr; }
        E &e = m[k]; e.seqs = v; e.ready = true; e.used = ++clock;
        auto held = [&] { size_t b = 0; for (const auto &x : m) if (x.second.seqs) b += x.second.seqs->size() * sizeof(Lz4Seq); return b; };
        while (m.size() > 64 || (m.size() > 1 && held() > (64u << 20))) { // a few blocks per decoding thread, 64 MiB at most
            auto victim = m.end(); for (auto j = m.begin(); j != m.end(); ++j) if (j->second.ready && j->first != k && (victim == m.end() || j->second.used < victim->second.used)) victim = j;
            if (victim == m.end()) break;
            m.erase(victim);
        }
        cv.notify_all(); return v;
    }
};   // segment offset, content offset, pool bytes before it, length
constexpr uint32_t kRunMin = 256;                                          // shorter runs are copied into the pool (a hand-down costs more)

bool EncoderBudget(uint64_t Need, uint64_t Release = 0);

// The decisions a mint's decode records. In memory; or, once a scratch folder is set (SetMintScratch: a disk), a sparse
// file there mapped shared, so a stream of a billion decisions (a solid 3 GB installer) fills disk, not memory, and what a
// family's stream drops gives its disk back; or DISCARDED, counted only (a first pass a second one makes again).
thread_local std::string gScratch;                                       // (this thread's mints: SetMintScratch)
thread_local size_t gDecFirst = (size_t)1 << 26;                          // (tests lower it: the file's first size, in decisions)
thread_local bool gDecUsedFile = false;                                   // (tests: the last mint's decisions were in a file)
class DecList {
public:
    DecList() = default;
    DecList(const DecList &) = delete; DecList &operator=(const DecList &) = delete;
    ~DecList() { unmap(); }
    //(before anything is pushed) a file in the scratch folder, if one is set and takes it; else memory, as without one
    void toFile() {
        gDecUsedFile = false;
        const std::string Dir = gScratch;
        if (Dir.empty()) return;
        std::string T = Dir + "/.vgmint-decisions-XXXXXX";
        fd = ::mkstemp(T.data());
        if (fd < 0) return;
        ::unlink(T.c_str());                                               // (gone with the process, however it ends)
        file = true;
        if (!grow()) { unmap(); why.clear(); return; }
        gDecUsedFile = true;
    }
    void setDiscard(bool d) { discard = d; }
    __attribute__((always_inline)) void push_back(uint32_t v) {
        if (discard) { ++n; return; }
        if (__builtin_expect(n == lim, 0) && (full || !grow())) { full = true; return; }
        p[n++] = v; if (n > high) high = n;
    }
    uint32_t &operator[](size_t i) { return discard || i >= n ? dummy : p[i]; }
    size_t size() const { return n; }
    const uint32_t *data() const { return p; }
    bool overflowed() const { return full; }
    const std::string &fullWhy() const { return why; }
    void clear() { resize(0); }
    void resize(size_t k) {
        if (k >= n) { while (n < k) push_back(0); return; }
        n = k;
        if (file && high > n + std::min<size_t>((size_t)16 << 20, gDecFirst * 4)) {   // give dropped decisions' disk back
            const off_t a = (off_t)(((n * 4) + 4095) & ~(uint64_t)4095), b = (off_t)(high * 4);
            if (b > a && ::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, a, b - a) == 0)
                lim = std::max<size_t>(n, (size_t)a / 4);                    // (the holes: reserved again as they fill)
            high = n;
        }
    }
private:
    static constexpr uint64_t kFileCap = 1ull << 34;                        // 16 G decisions (64 GiB of file, sparse)
    //the file twice as big, its blocks RESERVED (posix_fallocate: a full disk fails here, cleanly, never as SIGBUS in a write
    //through the mapping, which takes the whole process), mapped again (it may move); memory: the vector twice as big
    bool grow() {
        if (file && n < cap) {                                               // punched holes refilling: reserve them again
            const size_t e = std::min(cap, n + std::max<size_t>(gDecFirst, 1024));
            if (const int E = ::posix_fallocate(fd, (off_t)n * 4, (off_t)(e - n) * 4); E != 0) { why = std::string("no room for the mint's decisions on disk (") + strerror(E) + ")"; return false; }
            lim = e; return true;
        }
        if (file) {                                                          // (doubling to 1 GiB of file, then 1 GiB a step)
            const size_t c = cap ? cap + std::min<size_t>(cap, (size_t)1 << 28) : std::max<size_t>(gDecFirst, 1024);
            if (c > kFileCap) { why = "more than 16 G decisions"; return false; }
            if (const int E = ::posix_fallocate(fd, (off_t)cap * 4, (off_t)(c - cap) * 4); E != 0) { why = std::string("no room for the mint's decisions on disk (") + strerror(E) + ")"; return false; }
            void *m = p ? ::mremap(p, cap * 4, c * 4, MREMAP_MAYMOVE) : ::mmap(nullptr, c * 4, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (m == MAP_FAILED) { why = std::string("no room to map the mint's decisions (") + strerror(errno) + ")"; return false; }
            p = static_cast<uint32_t *>(m); cap = c; lim = c; return true;
        }
        const size_t c = std::max<size_t>(cap * 2, 1u << 20);
        try { mem.resize(c); } catch (...) { why = "no room for the mint's decisions in memory"; return false; }
        p = mem.data(); cap = c; lim = c; return true;
    }
    void unmap() { if (file && p) ::munmap(p, cap * 4); if (fd >= 0) ::close(fd); fd = -1; p = nullptr; cap = 0; lim = 0; file = false; }
    //lim: reserved up to (cap, or a punched hole's start)
    uint32_t *p = nullptr; size_t n = 0, cap = 0, lim = 0, high = 0; std::vector<uint32_t> mem; int fd = -1;
    bool file = false, discard = false, full = false; uint32_t dummy = 0; std::string why;
};
void PredictCache::LzmaStream::drop() { if (enc) { Lzma2StepFree(enc); enc = nullptr; } if (mem) { EncoderBudget(0, mem); mem = 0; } }

struct Machine {
    const Description &D; const Spec &S; int mode;
    const char *why = nullptr;
    int failOp = -1;                               // the description's op that refused (an assert), for the message
    std::vector<Val> v;                            // registers, then one value per expression (within the WIDTH: wm)
    std::vector<uint16_t> slot;
    std::vector<std::vector<Val>> arr;
    Val wm = 0xFFFFFFFFu;
    Huff hf[kMaxHuff];
    std::vector<uint8_t> hlens[kMaxHuff];           // the lengths each code was built from (checkpoints keep them)
    // range coder
    uint64_t low = 0; uint32_t range = 0xFFFFFFFFu; uint8_t cache = 0; uint64_t cacheSize = 1; uint32_t code = 0;
    // bit coder
    uint64_t acc = 0; int bn = 0; uint64_t bipos = 0;
    //DECODE, BITS16M: words are counted from where bits begin (a container's bitstream starts wherever its block does): wb
    //is that bit position; after bytes (byterun, rawbytes) the next bits start a new run of words where they stand
    uint64_t wb = 0; bool bytesMode = true;
    // bytes in (DECODE) / out (CODE)
    const uint8_t *in = nullptr; size_t inn = 0, ip = 0;
    const std::vector<Side> *sides = nullptr;     // ISA 10: the side inputs 1.. (side 0 is `in`, DECODE only)
    const uint8_t *side0 = nullptr;                // ...as shipped, when `in` is the stream SWAP16 swapped
    std::vector<uint8_t> *out = nullptr;
    std::vector<CopyRun> *runs = nullptr; uint64_t copied = 0;   // CODE on the read side: copy runs kept as ranges
    uint64_t outBase = 0;                                         // CODE: where this run's output starts in the stream (a segment's checkpoint)
    Content X; Decisions Dc; DecList *decOut = nullptr;
    uint32_t price = 0;
    int pc = 0; std::vector<int> stk;
    uint64_t fuel = 0, fuelBase = 0;
    uint64_t prog0 = 0;                            // progress at the start or the restore: budgets count what this run does
    bool zCatchUp = false; uint64_t zCaught = 0;   // the one zlib catch-up this run (since its start or restore) was granted
    //DECODE (ISA 8): the frame opened by E8FRAME (its decision's slot, filled at E8END), and the translated frames, converted
    //to the real bytes when the run ends (until then the buffer holds what the encoder's window held: copies read that)
    struct E8Open { uint64_t at = 0; ViewFrame f; size_t slot = 0; bool open = false; } e8open;
    //the LZX family (ISA 9): the folders this stream has opened, in order (CODE: a checkpoint carries them, so a restored
    //reader can bring the compressor to the open one); the open one; DECODE: its decision's slot; CODE: the family's?
    struct LzxRef { uint64_t at = 0, n = 0; uint32_t e8 = 0, knob = 0; };
    std::vector<LzxRef> lzxList; int lzxCur = -1; size_t lzxSlot = 0; bool lzxOpen = false, lzxAvail = false, lzxBad = false; uint32_t lzxUse = 0;
    //ISA 10: range-coder segments (a RANGE description starts inside one); the LZMA family's streams, as the LZX folders
    bool rcGuard = false, rcOpen = false;
    struct LzmaRef { uint64_t at = 0, n = 0; uint32_t knob = 0; };
    struct FlacRef { uint64_t at = 0, n = 0; uint32_t knob = 0; uint64_t fmt = 0; };
    const char *flacWhy = "the FLAC family no longer makes this stream";
    std::vector<FlacRef> flacList; int flacCur = -1; size_t flacSlot = 0; bool flacOpen = false, flacAvail = false, flacBad = false; uint32_t flacUse = 0;
    std::vector<std::weak_ptr<PredictCache::LzmaStream>> lzmaPinned;   // the family streams this machine holds a place in
    void lzmaUnpin() { for (auto &W : lzmaPinned) if (auto Sp = W.lock()) { std::lock_guard<std::mutex> g(Sp->sm); Sp->pins.erase(this); } lzmaPinned.clear(); }
    std::vector<LzmaRef> lzmaList; int lzmaCur = -1; size_t lzmaSlot = 0; bool lzmaOpen = false, lzmaAvail = false, lzmaBad = false; uint32_t lzmaUse = 0;
    const std::vector<std::pair<uint64_t, ViewFrame>> *e8prev = nullptr;   // DECODE, a mint's second pass: the first's frames
    //the real bytes [a, b) of folder [fa, fb): CODE reads the content; DECODE has what the encoder saw, made real again
    //with the first pass's translated frames (each undone whole: a frame may reach past the piece asked for)
    bool lzxReal(uint64_t a, uint64_t b, uint64_t fa, uint64_t fb, uint8_t *o) {
        if (mode != kDecode) {
            if (b > X.size) return fail("an LZX folder past the content"), false;
            if (X.mem) { memcpy(o, X.mem + a, (size_t)(b - a)); return true; }
            if (!X.src || !X.src->preadAll(o, (size_t)(b - a), a)) return fail("the content does not read"), false;
            return true;
        }
        if (b > X.cap) return fail("an LZX folder past the content"), false;
        if (!e8prev) { memcpy(o, X.w + a, (size_t)(b - a)); return true; }
        const auto &V = *e8prev;
        auto it = std::partition_point(V.begin(), V.end(), [&](const auto &f) { return f.first + f.second.n <= a; });
        uint64_t lo = a, hi = b; auto e = it;
        for (; e != V.end() && e->first < b; ++e) {
            if (e->first < fa || e->first + e->second.n > fb) return fail("an E8 frame across an LZX folder's edge"), false;
            lo = std::min<uint64_t>(lo, e->first); hi = std::max<uint64_t>(hi, e->first + e->second.n);
        }
        if (it == e) { memcpy(o, X.w + a, (size_t)(b - a)); return true; }
        std::vector<uint8_t> t(X.w + lo, X.w + hi);
        for (auto f = it; f != e; ++f) E8Inverse(t.data() + (f->first - lo), f->second.n, f->second.cur, f->second.fs);
        memcpy(o, t.data() + (a - lo), (size_t)(b - a)); return true;
    }
    //one step of the family toward folder `idx`: the first folder not yet flushed is started, fed 32 KiB, or flushed.
    //Its work is the stream's account (new ground only: a build made again after frames were dropped is paid already),
    //and at most 64 steps a folder byte (real data: 7-35)
    bool lzxStep(PredictCache::LzxFamily &f, size_t want, uint64_t wantK) {
        size_t j = 0; while (j < f.folders.size() && f.folders[j].flushed) ++j;
        if (j == f.folders.size()) return false;
        auto &T = f.folders[j];
        if (!T.started) {
            const uint32_t wbits = T.knob & 0xFF, second = ((T.knob >> 8) & 0xFF) << 15;
            const int r0 = !f.ctx ? ((f.ctx = LzxMakecabNew(wbits, second)) ? LZXMK_OK : LZXMK_ERROR)
                         : f.ctxKnob == T.knob ? LzxMakecabNextFolder(f.ctx) : LzxMakecabNextFolderWindow(f.ctx, wbits, second);   // (another window: MAKECAB's new compressor)
            f.ctxKnob = T.knob;
            if (r0 != LZXMK_OK) { f.dead = true; return false; }
            T.started = true; T.steps0 = f.total;
        }
        struct Sink { static int put(void *a, const uint8_t *p, uint32_t n, uint32_t) {
            auto *x = static_cast<std::pair<PredictCache::LzxFolder *, uint64_t *> *>(a); x->first->frames.push_back({std::vector<uint8_t>(p, p + n), false}); *x->second += n; return 0; } };
        std::pair<PredictCache::LzxFolder *, uint64_t *> arg{&T, &f.kept};
        const uint64_t had = LzxMakecabSteps(f.ctx), spent = pcache->steps.load();
        //(ground made again after its frames were dropped is paid, but not free: 8 x the stream's account at most, so
        //readers far apart, or a description asking back and forth, cannot rebuild without end)
        const uint64_t budget = pcache->streamBudget, reworkCap = budget > UINT64_MAX / 8 ? UINT64_MAX : budget * 8;
        const uint64_t paidLeft = std::min(f.paid - std::min(f.paid, f.total), reworkCap - std::min(reworkCap, f.rework));
        const uint64_t room = paidLeft + (budget > spent ? budget - spent : 0);
        const uint64_t cap = T.steps0 + 64 * T.n + (1u << 20);
        LzxMakecabLimit(f.ctx, had + std::min(room, cap > f.total ? cap - f.total : 0));
        int r;
        if (T.fed < T.n) {
            const uint32_t len = (uint32_t)std::min<uint64_t>(0x8000, T.n - T.fed);
            uint8_t buf[0x8000];
            if (!lzxReal(T.at + T.fed, T.at + T.fed + len, T.at, T.at + T.n, buf)) return false;
            r = LzxMakecabCompress(f.ctx, buf, len, T.e8, 1, &Sink::put, &arg); T.fed += len;
        } else { r = LzxMakecabFlush(f.ctx, &Sink::put, &arg); T.flushed = true; }
        const uint64_t did = LzxMakecabSteps(f.ctx) - had;
        f.rework += std::min(did, f.paid - std::min(f.paid, f.total));   // (the part on ground already paid)
        f.total += did;
        if (f.total > f.paid) { pcache->steps += f.total - f.paid; f.paid = f.total; }
        if (r != LZXMK_OK) { f.dead = true; if (r == LZXMK_OVER) f.over = true; return false; }
        //(past the bound the oldest written frames go, past 8 x the bound any; the frame asked for, and its folder's after
        //it, stay)
        const uint64_t keep = pcache->lzxKept, hard = keep * 8;
        for (size_t q = 0; q < f.folders.size() && f.kept > keep; ++q)
            while (f.kept > keep && !f.folders[q].frames.empty() && !(q == want && f.folders[q].base >= wantK)
                   && (f.folders[q].frames.front().used || f.kept > hard)) {
                f.kept -= f.folders[q].frames.front().b.size(); f.folders[q].frames.pop_front(); ++f.folders[q].base; }
        return true;
    }
    //frame k of folder idx, handed to `use` under the family's lock: 1 done, 0 the folder has no frame k, -1 the family
    //does not make it (not this encoder, or past the account), -2 refused (`why` says)
    //chunk k of LZMA stream idx (1 made or held, 0 no such chunk: past the stream's end, -1 the family cannot, -2 refused).
    //The family's table under its lock only; each stream's encoder under its own (others' encoders and chunks are let go
    //only when idle: try_lock, so the order family-then-stream never waits)
    //frame k of FLAC stream idx (1 made or held, 0 no such frame, -1 the family cannot, -2 refused): made from its block of
    //the content alone; the family's table under its lock, the encoding outside it (two readers may make one frame: the same)
    template <class U> int flacFrame(int idx, uint64_t k, U &&use, bool Emit = false) {   // Emit: CODE writes it (the reader's credit)
        if (idx < 0 || idx >= (int)flacList.size()) return -1;
        if (!pcache) pcache = std::make_shared<PredictCache>();
        auto fam = pcache->flacFamily();
        const FlacRef L = flacList[(size_t)idx];
        FlacStepCfg C; if (!FlacCfg(L.knob, L.fmt, C)) { flacWhy = "the FLAC family does not take this stream's settings"; return -1; }
        if (!FlacStepMachine()) { flacWhy = "this build does not make the FLAC family's frames (its pinned self-test differs)"; return -1; }
        const uint64_t Have = mode == kDecode ? X.cap : X.size;
        if (!L.n || L.at > Have || L.n > Have - L.at) return fail("a FLAC stream past the content"), -2;
        const uint64_t ss = (uint64_t)C.channels * ((C.bps + 7) / 8), total = L.n / ss;
        if (L.n % ss) return fail("a FLAC stream's content is not whole samples"), -2;
        if (k > 0x7FFFFFFFu || k * C.blocksize >= total) return 0;
        const uint64_t first = k * C.blocksize; const unsigned cnt = (unsigned)std::min<uint64_t>(C.blocksize, total - first);
        const auto Key = std::make_tuple(L.at, L.n, L.knob, L.fmt, k);
        {   std::lock_guard<std::mutex> g(fam->m);
            auto It = fam->frames.find(Key);
            if (It != fam->frames.end()) {
                fam->order.splice(fam->order.end(), fam->order, It->second.at);
                if (Emit) fam->served += It->second.bytes.size();
                use(It->second.bytes); predictedAny = true; return 1; }
            fam->content = std::max(fam->content, Have);
            fam->encoded += (uint64_t)C.blocksize * ss + (64u << 10);              // (a block's worth and an encoder, whatever its size)
            if (fam->encoded > 8 * (fam->content + fam->served) + (64ull << 20)) return fail("a FLAC family asked to make its frames again and again"), -2;
        }
        //its block: the content's samples, little-endian, signed
        const size_t B = (C.bps + 7) / 8, bytes = (size_t)cnt * (size_t)ss;
        std::vector<uint8_t> raw(bytes);
        const uint64_t from = L.at + first * ss;
        if (mode == kDecode) memcpy(raw.data(), X.w + from, bytes);
        else if (X.mem) memcpy(raw.data(), X.mem + from, bytes);
        else if (!X.src || !X.src->preadAll(raw.data(), bytes, from)) return fail("the content does not read"), -2;
        std::vector<int32_t> pcm((size_t)cnt * C.channels);
        for (size_t i = 0; i < pcm.size(); ++i) {
            uint32_t u = 0; for (size_t b = 0; b < B; ++b) u |= (uint32_t)raw[i * B + b] << (8 * b);
            const unsigned sh = 32u - 8u * (unsigned)B; pcm[i] = sh ? (int32_t)(u << sh) >> sh : (int32_t)u;
        }
        uint8_t *fr = nullptr; size_t fn = 0;
        if (FlacStepFrame(&C, pcm.data(), cnt, (uint32_t)k, &fr, &fn) != 0) { flacWhy = "the FLAC family could not make a frame (out of memory)"; return -1; }
        std::vector<uint8_t> F(fr, fr + fn); free(fr);
        std::lock_guard<std::mutex> g(fam->m);
        auto It = fam->frames.find(Key);
        if (It == fam->frames.end()) {                                            // (another reader may have made it meanwhile)
            const uint64_t Keep = pcache->flacKept, Cost = F.size() + PredictCache::FlacFamily::kEntryCost;
            while (!fam->order.empty() && (fam->kept + Cost > Keep || fam->frames.size() >= (1u << 16))) {   // the least recently used go
                auto Old = fam->frames.find(fam->order.front());
                fam->kept -= Old->second.bytes.size() + PredictCache::FlacFamily::kEntryCost;
                fam->frames.erase(Old); fam->order.pop_front();
            }
            fam->order.push_back(Key);
            It = fam->frames.emplace(Key, PredictCache::FlacFamily::Entry{std::prev(fam->order.end()), std::move(F)}).first;
            fam->kept += Cost;
        } else fam->order.splice(fam->order.end(), fam->order, It->second.at);
        if (Emit) fam->served += It->second.bytes.size();               // (only what CODE writes: a size or a compare earns nothing)
        use(It->second.bytes); predictedAny = true;
        return 1;
    }
    template <class U> int lzmaChunk(int idx, uint64_t k, U &&use) {
        if (idx < 0 || idx >= (int)lzmaList.size()) return -1;
        if (!pcache) pcache = std::make_shared<PredictCache>();
        auto fam = pcache->lzmaFamily();
        const LzmaRef &L = lzmaList[(size_t)idx];
        const uint64_t Have = mode == kDecode ? X.cap : X.size;
        if (!L.n || L.at + L.n > Have) return fail("an LZMA stream past the content"), -2;   // (a checkpoint's too: restored, never trusted)
        { uint64_t c = fam->content.load(); while (c < Have && !fam->content.compare_exchange_weak(c, Have)) {} }
        const auto Key = std::make_tuple(L.at, L.n, L.knob);
        std::shared_ptr<PredictCache::LzmaStream> Sp;
        {   std::lock_guard<std::mutex> g(fam->m);
            auto It = fam->streams.find(Key);
            if (It == fam->streams.end()) {
                while (fam->streams.size() >= 4096) {                         // (the least recently used idle stream goes)
                    auto Victim = fam->streams.end();
                    for (auto J = fam->streams.begin(); J != fam->streams.end(); ++J)
                        if (J->second.use_count() == 1 && (Victim == fam->streams.end() || J->second->used < Victim->second->used)) Victim = J;
                    if (Victim == fam->streams.end()) break;
                    { std::unique_lock<std::mutex> v(Victim->second->sm, std::try_to_lock); if (!v) break; fam->kept -= Victim->second->kept; }
                    fam->streams.erase(Victim);
                }
                auto St = std::make_shared<PredictCache::LzmaStream>(); St->at = L.at; St->n = L.n; St->knob = L.knob; St->encoded = &fam->encoded;
                //its content, as this machine reads it (a mint's buffer, a coded stream's content: both outlive the family)
                if (mode == kDecode) { const uint8_t *w = X.w; const uint64_t cap = X.cap; St->read = [w, cap](uint64_t o, uint8_t *b, size_t n) { if (o >= cap) return (size_t)0; n = (size_t)std::min<uint64_t>(n, cap - o); memcpy(b, w + o, n); return n; }; }
                else if (X.mem) { const uint8_t *w = X.mem; const uint64_t cap = X.size; St->read = [w, cap](uint64_t o, uint8_t *b, size_t n) { if (o >= cap) return (size_t)0; n = (size_t)std::min<uint64_t>(n, cap - o); memcpy(b, w + o, n); return n; }; }
                else if (X.src) { ByteSource *src = X.src; St->read = [src](uint64_t o, uint8_t *b, size_t n) {
                    size_t got = 0; while (got < n) { const ssize_t r = src->pread(b + got, n - got, o + got); if (r <= 0) break; got += (size_t)r; } return got; }; }
                else return -1;
                It = fam->streams.emplace(Key, std::move(St)).first;
            }
            Sp = It->second;
            Sp->used = ++fam->clock;
        }
        PredictCache::LzmaStream &T = *Sp;
        std::unique_lock<std::mutex> sg(T.sm);
        PredictCache::LzmaFamily &F = *fam;
        //this reader is at chunk k: the stream keeps what is from k on for it (parallel segments of one stream read it at
        //several places; trimming below one reader's place for another's made it start again and again)
        if (T.pins.emplace(this, k).second) lzmaPinned.push_back(Sp); else T.pins[this] = k;
        const uint64_t Keep = pcache->lzmaKept;
        for (;;) {
            if (k < T.base) { T.drop(); F.kept -= T.kept; T.chunks.clear(); T.base = 0; T.kept = 0; T.ended = false; T.dead = false; }   // went: made again
            if (k < T.base + T.chunks.size()) { use(T.chunks[(size_t)(k - T.base)]); predictedAny = true; return 1; }
            if (T.ended) return 0;
            if (T.dead) return -1;
            if (!T.enc) {
                const uint32_t K = T.knob, dp = K & 63;
                const uint32_t dict = (2u | (dp & 1)) << (dp / 2 + 11);
                //the least recently used IDLE encoder of the family goes (one no reader is in: try_lock; a busy one is skipped,
                //never waited on): its encoder, and with it every chunk it has not made yet: that stream starts again when
                //asked (its chunks made so far could not be continued by a fresh encoder)
                //(a stream with readers in it, pinned, is not idle however its lock looks between two of their chunks:
                //evicting it made two read streams evict each other until the rework guard refused both)
                const auto EvictIdle = [&]() {
                    std::lock_guard<std::mutex> g(F.m);
                    std::vector<PredictCache::LzmaStream *> C;
                    for (auto &[Kx, St] : F.streams) if (St.get() != &T && St->enc) C.push_back(St.get());
                    std::sort(C.begin(), C.end(), [](const auto *a, const auto *b) { return a->used < b->used; });
                    for (auto *V : C) {
                        std::unique_lock<std::mutex> v(V->sm, std::try_to_lock);
                        if (!v || !V->pins.empty()) continue;
                        V->drop(); F.kept -= V->kept; V->chunks.clear(); V->kept = 0; V->base = 0; V->ended = false; V->dead = false;
                        return true;
                    }
                    return false;
                };
                //at most two live encoders a family (the least recently used idle ones go)
                for (;;) {
                    size_t live = 0; { std::lock_guard<std::mutex> g(F.m); for (auto &[Kx, St] : F.streams) live += St.get() != &T && St->enc; }
                    if (live < 2 || !EvictIdle()) break;
                }
                const uint64_t Mem = (uint64_t)dict * 10 + (32u << 20);
                //room for it in the process: other readers' encoders go idle as their segments end (one is evicted then),
                //so wait for room as long as ten minutes; then refuse this run (never marked failed: the next tries again)
                //(this stream's lock is let go while it waits: its other readers, and a reader leaving it, are not held up;
                //what they did meanwhile is looked at again)
                bool Room = EncoderBudget(Mem), Moved = false;
                for (int w = 0; !Room && w < 6000; ++w) {
                    if (!EvictIdle()) { sg.unlock(); std::this_thread::sleep_for(std::chrono::milliseconds(100)); sg.lock(); }
                    if (T.enc || T.ended || T.dead || k < T.base || k < T.base + T.chunks.size()) { Moved = true; break; }
                    Room = EncoderBudget(Mem);
                }
                if (Moved) continue;                                         // (another reader made it, or the stream changed)
                if (!Room) return fail("no room for another LZMA encoder in this process now (try again)"), -2;
                T.mem = Mem;
                if (!T.paid) { T.paid = true; F.paid += T.n; }
                T.enc = Lzma2StepNew(dict, (int)((K >> 6) & 15), (int)((K >> 10) & 7), (int)((K >> 13) & 7), (int)((K >> 16) & 511), (int)((K >> 25) & 1),
                                     (int)((K >> 26) & 1), (int)(((K >> 27) & 3) + 2),
                                     [](void *a, uint64_t o, uint8_t *b, size_t n) -> size_t {
                                         auto *Q = static_cast<PredictCache::LzmaStream *>(a);
                                         const size_t got = Q->read(Q->at + o, b, n); *Q->encoded += got; return got; },
                                     &T, T.n);
                if (!T.enc) { T.drop(); T.dead = true; return -1; }
            }
            const uint8_t *o = nullptr; size_t n = 0; int end = 0;
            if (Lzma2StepNext(T.enc, &o, &n, &end) != 0) { T.drop(); T.dead = true; return -1; }
            //the work: what it encodes, made again included, at most 8 x the streams' first encodings
            if (F.encoded > 8 * std::min(F.paid.load(), std::max<uint64_t>(F.content.load(), T.n)) + (64ull << 20)) { T.drop(); T.dead = true; return fail("an LZMA family asked to make its streams again and again"), -2; }
            //one sub-block: its LZMA2 chunks, each one by its header
            for (size_t i = 0; i < n;) {
                const uint8_t c = o[i]; size_t len = 0;
                if (c == 0) len = 1;
                else if (c == 1 || c == 2) { if (i + 3 > n) { T.drop(); T.dead = true; return -1; } len = 3 + (((size_t)o[i + 1] << 8) | o[i + 2]) + 1; }
                else if (c >= 0x80) { if (i + 5 > n) { T.drop(); T.dead = true; return -1; } len = (c >= 0xC0 ? 6 : 5) + (((size_t)o[i + 3] << 8) | o[i + 4]) + 1; }
                else { T.drop(); T.dead = true; return -1; }
                if (i + len > n) { T.drop(); T.dead = true; return -1; }
                T.chunks.emplace_back(o + i, o + i + len); T.kept += len; F.kept += len; i += len;
            }
            if (end) { T.ended = true; T.drop(); }                            // its encoder is done: freed
            //64 MiB of chunks the family's streams keep together: this one's oldest first, then idle others', each only below
            //the chunk its readers are at (past 4 x that, below anything: a stalled reader does not hold memory without end)
            const bool Hard = F.kept > 4 * Keep;
            const uint64_t Low = Hard ? k : std::min(k, T.pinned());
            while (F.kept > Keep && T.chunks.size() > 1 && T.base + 1 <= Low) { F.kept -= T.chunks.front().size(); T.kept -= T.chunks.front().size(); T.chunks.pop_front(); ++T.base; }
            if (F.kept > Keep) {
                std::lock_guard<std::mutex> g(F.m);
                for (auto &[Kx, St] : F.streams) {
                    if (F.kept <= Keep) break;
                    if (St.get() == &T || St->chunks.empty()) continue;
                    std::unique_lock<std::mutex> v(St->sm, std::try_to_lock);
                    if (!v) continue;
                    const uint64_t L2 = F.kept > 4 * Keep ? UINT64_MAX : St->pinned();
                    while (!St->chunks.empty() && St->base < L2 && F.kept > Keep) { F.kept -= St->chunks.front().size(); St->kept -= St->chunks.front().size(); St->chunks.pop_front(); ++St->base; }
                }
            }
        }
    }
    template <class U> int lzxFrame(int idx, uint64_t k, U &&use, bool written = false) {
        if (idx < 0 || idx >= (int)lzxList.size()) return -1;
        if (!pcache) pcache = std::make_shared<PredictCache>();
        auto fam = pcache->lzxFamily();
        std::lock_guard<std::mutex> g(fam->m);
        PredictCache::LzxFamily &f = *fam;
        for (int i = 0; i <= idx; ++i) {                                  // the folders as this stream opens them
            const LzxRef &L = lzxList[(size_t)i];
            if (i < (int)f.folders.size()) {
                const auto &F = f.folders[(size_t)i];
                if (F.at != L.at || F.n != L.n || F.e8 != L.e8 || F.knob != L.knob) { fail("LZX folders out of step with the family's"); return -2; }
            } else { PredictCache::LzxFolder F; F.at = L.at; F.n = L.n; F.e8 = L.e8; F.knob = L.knob; f.folders.push_back(std::move(F)); }
        }
        auto *T = &f.folders[(size_t)idx];
        if (k < T->base) {                                                // dropped: made again from the stream's start
            LzxMakecabFree(f.ctx); f.ctx = nullptr; f.dead = false; f.over = false; f.kept = 0; f.total = 0;
            for (auto &F : f.folders) { F.fed = 0; F.base = 0; F.started = false; F.flushed = false; F.frames.clear(); }   // (written or not)
        }
        for (;;) {
            if (k < T->base + T->frames.size()) { auto &F = T->frames[(size_t)(k - T->base)]; use(F.b); F.used |= written; predictedAny = true; return 1; }
            if (T->flushed) return 0;
            if (f.dead) return -1;
            if (!lzxStep(f, (size_t)idx, k)) return why ? -2 : -1;
        }
    }
    //NEAREST's index: hash chains (3-byte and 2-byte keys, newest first) over the content from `lo` up to `upto`, the
    //machine's own; positions the window no longer reaches are dropped by the ring
    struct NIdx { uint64_t lo = UINT64_MAX, upto = 0; uint32_t mask = 0; std::vector<uint32_t> h3, h2, p3, p2; } nidx;
    uint8_t cbyte(uint64_t i) { return mode == kDecode ? (i < X.cap ? X.w[i] : 0) : X.at(i); }
    bool overBudget() const { return fuel + X.work > fuelBase + (1u << 22) + 512 * (progress() - std::min(prog0, progress())); }
    uint32_t nearest(uint64_t at, uint32_t len, uint64_t lo, uint32_t maxd) {
        if (len < 2 || at <= lo || maxd == 0) return kNoPrediction;
        const uint64_t have = mode == kDecode ? X.cap : X.size;
        if (at > have || len > have - at) return kNoPrediction;
        uint64_t ring64 = 1; while (ring64 < (uint64_t)maxd + 1) ring64 <<= 1;   // (maxd <= WINDOW <= 2^25: Validate)
        if (ring64 > (1u << 26)) return kNoPrediction;
        const uint32_t ring = (uint32_t)ring64;
        NIdx &n = nidx;
        if (n.lo != lo || n.mask != ring - 1 || at < n.upto) {           // another stream, window or a step back: anew
            if (n.mask != ring - 1 || n.p3.empty()) { n.p3.assign(ring, UINT32_MAX); n.p2.assign(ring, UINT32_MAX); n.h3.assign(1u << 16, UINT32_MAX); n.h2.assign(1u << 16, UINT32_MAX); }
            else { std::fill(n.p3.begin(), n.p3.end(), UINT32_MAX); std::fill(n.p2.begin(), n.p2.end(), UINT32_MAX); std::fill(n.h3.begin(), n.h3.end(), UINT32_MAX); std::fill(n.h2.begin(), n.h2.end(), UINT32_MAX); }
            fuel += 2ull * ring + (1u << 17);                             // (making the index is work too)
            if (overBudget()) { fail("a description that works without making progress"); return kNoPrediction; }
            n.lo = lo; n.mask = ring - 1;
            n.upto = at - std::min<uint64_t>(at - lo, maxd);
        }
        if (at - n.upto > maxd) n.upto = at - maxd;                       // (what the window cannot reach is not indexed)
        fuel += at - n.upto;                                              // (the indexing is work: the progress guard sees it)
        if (overBudget()) { fail("a description that works without making progress"); return kNoPrediction; }
        for (; n.upto < at; ++n.upto) {
            const uint64_t q = n.upto; const uint8_t b0 = cbyte(q), b1 = cbyte(q + 1), b2 = cbyte(q + 2);
            const uint32_t k2 = (uint32_t)b0 << 8 | b1, k3 = ((uint32_t)b0 << 16 | (uint32_t)b1 << 8 | b2) * 2654435761u >> 16;
            n.p2[q & n.mask] = n.h2[k2]; n.h2[k2] = (uint32_t)(q - lo);
            n.p3[q & n.mask] = n.h3[k3]; n.h3[k3] = (uint32_t)(q - lo);
        }
        const uint8_t a0 = cbyte(at), a1 = cbyte(at + 1), a2 = len >= 3 ? cbyte(at + 2) : 0;
        const bool three = len >= 3;
        uint32_t c = three ? n.h3[((uint32_t)a0 << 16 | (uint32_t)a1 << 8 | a2) * 2654435761u >> 16] : n.h2[(uint32_t)a0 << 8 | a1];
        fuel += 128;
        for (int steps = 0; c != UINT32_MAX && steps < 128; ++steps) {
            const uint64_t cand = lo + c;
            if (cand >= at || at - cand > maxd) break;
            uint32_t k = 0; while (k < len && cbyte(cand + k) == cbyte(at + k)) ++k;
            if (k == len) return (uint32_t)(at - cand);
            c = three ? n.p3[cand & n.mask] : n.p2[cand & n.mask];
            if (c != UINT32_MAX && lo + c >= cand) break;                // (a ring slot reused: older than the window)
        }
        return kNoPrediction;
    }
    std::vector<std::pair<uint64_t, ViewFrame>> e8done;
    void e8finish() { for (const auto &[at, f] : e8done) if (at + f.n <= X.cap) E8Inverse(X.w + at, f.n, f.cur, f.fs); e8done.clear(); }
    // CODE: what a reader restored here needs of the frame table (the frames its window can still read)
    void e8prune() {
        const uint64_t keep = place() > D.window ? place() - D.window : 0;
        for (auto it = X.vframes.begin(); it != X.vframes.end();) { if (it->first + it->second.n <= keep) it = X.vframes.erase(it); else ++it; }
        X.wAt = UINT64_MAX; X.wEnd = 0; X.wcur = nullptr; X.wcache.clear(); X.wbytes = 0;
    }
    std::map<std::tuple<uint64_t, uint64_t, uint32_t>, std::unique_ptr<ZlibParser>> zown;   // this machine's zlib parses (2 at most)
    //(a side input read further than before is progress too: a CHD's map, read from the stream's end before its hunks;
    //read again where it was read, it is not)
    uint64_t sideHigh = 0; uint64_t sideHi[kMaxSides + 1] = {0};
    uint64_t progress() const { return sideHigh + (uint64_t)(out ? out->size() + copied : 0) + std::min<uint64_t>(place(), mode == kDecode ? X.cap : X.size) + std::min<uint64_t>(ip, inn) + std::min<uint64_t>(bipos >> 3, inn); }   // (reads past the stream's end are no progress)
    uint64_t stopAt = UINT64_MAX;                   // CODE: pause at a MARK once this much output exists
    uint64_t markPlace = 0;                         // DECODE: the place at the last MARK (opoke and ocut act only past it)
    uint64_t stopPlace = UINT64_MAX;                // DECODE (a DECODED layer's segment): pause at a MARK once place reaches it
    uint64_t peakPlace = 0;                         // DECODE: the furthest place written (OCUT takes place back from it)
    bool decodedLayer = false;                      // a DECODED layer's machine: the only one opoke and ocut run in
    uint64_t maxCache = UINT64_MAX;                 // a restored range coder may hold back at most this many bytes
    // PREDICT (ISA 5): off in a PLAIN run (its record never takes a prediction) and in PRICE; DECODE predicts only once
    // the whole content is there (a mint's second pass: the parse of a block reads all of it)
    bool noPredict = false, wholeContent = false;
    std::shared_ptr<PredictCache> pcache; Seqs pseqs; uint64_t plo = 0, phi = 0; uint32_t patt = 0; uint64_t psteps = 0;
    bool predictedAny = false;                     // a token was predicted (a mint whose family never predicts mints plain)

    ~Machine() { lzmaUnpin(); }                    // (its places in the LZMA family's streams)
    Machine(const Description &d, const Spec &s, int m) : D(d), S(s), mode(m) {
        v.assign(kRegs + D.ex.size(), 0); slot.assign(D.nslots, 1024);
        for (size_t i = 0; i < D.ex.size(); ++i) if (S.isConst[i]) v[kRegs + i] = S.cval[i];   // (an operand may name a constant's slot)
        rcGuard = UsesRcSegments(D); rcOpen = D.coder == kRange;
        wm = WidthMask(D);
        arr.resize(D.arrays.size()); for (size_t k = 0; k < D.arrays.size(); ++k) arr[k].assign(D.arrays[k].begin(), D.arrays[k].end());
        for (auto &h : hf) h.nsym = 0;
    }
    bool fail(const char *m) { if (!why) why = m; return false; }

    //an operand an op takes as 32 bits (a slot, a count, a bit number, a length, a distance): a WIDTH 64 value past 32 bits
    //REFUSES the run (and reads as 0xFFFFFFFF, which every range check refuses too: never a wrapped value that passes one)
    uint32_t c32(Val x) { if (__builtin_expect(x > 0xFFFFFFFFu, 0)) { fail("a value over 32 bits where its op takes 32"); return 0xFFFFFFFFu; } return (uint32_t)x; }
    Val &reg(int i) { return v[(size_t)i]; }
    Val place() const { return v[kRegPlace]; }

    // ---- expressions: the compiled micro-ops
    template <int M> __attribute__((always_inline)) Val term(const Term &t) {
        Val x = v[t.reg];
        if (t.byte == 1) { const Val a = (x + t.off) & wm; x = M == kDecode ? (a < place() && a < X.cap ? X.w[a] : 0) : X.at(a); }
        else if (t.byte == 2) { const auto &tb = D.tables[t.off]; if (__builtin_expect(x >= tb.size(), 0)) { fail("a table read out of range"); return 0; } x = tb[x]; }
        return (((x >> t.rs) & t.mask) << t.ls) * t.mul;
    }
    template <int M> __attribute__((always_inline)) Val opnd(const Opnd &q) {
        switch (q.k) {
        case 0: return q.a;
        case 1: return v[q.r];
        case 3: { const Affine &f = S.aff[(size_t)q.a]; Val r = f.c0 + term<M>(f.t[0]);
            if (f.n > 1) { r += term<M>(f.t[1]); for (int k = 2; k < f.n; ++k) r += term<M>(f.t[k]); }
            return r & wm; }
        case 4: { const Val x = v[q.r]; return q.n == EX_EQ ? x == q.a : q.n == EX_NE ? x != q.a : q.n == EX_LT ? x < q.a : x >= q.a; }
        case 5: { const auto &t = D.tables[(size_t)q.a]; const Val i = v[q.r]; if (__builtin_expect(i >= t.size(), 0)) { fail("a table read out of range"); return 0; } return t[i]; }
        default: return evRange<M>((uint32_t)q.a, q.n, q.r);
        }
    }
    template <int M> __attribute__((always_inline)) Val evT(uint16_t r) {
        if (S.isConst[r]) return S.cval[r];
        return evRange<M>(S.start[r], S.len[r], S.res[r]);
    }
    template <int M> Val evRange(uint32_t start, uint32_t len, uint16_t res) {
        const Mu *m = S.mu.data() + start, *e = m + len;
        Val *x = v.data(); const Val W = wm; const Val B = S.wbits;
        for (; m < e; ++m) {
            Val &o = x[m->d];
            switch (m->c) {
            case M_ADD: o = (x[m->a] + x[m->b]) & W; break;    case M_ADDI: o = (x[m->a] + m->imm) & W; break;
            case M_SUB: o = (x[m->a] - x[m->b]) & W; break;    case M_SUBI: o = (x[m->a] - m->imm) & W; break; case M_RSUBI: o = (m->imm - x[m->a]) & W; break;
            case M_MUL: o = (x[m->a] * x[m->b]) & W; break;    case M_MULI: o = (x[m->a] * m->imm) & W; break;
            case M_SHL: { const Val s = x[m->b]; o = s >= B ? 0 : (x[m->a] << s) & W; break; } case M_SHLI: o = m->imm >= B ? 0 : (x[m->a] << m->imm) & W; break;
            case M_SHR: { const Val s = x[m->b]; o = s >= B ? 0 : x[m->a] >> s; break; } case M_SHRI: o = m->imm >= B ? 0 : x[m->a] >> m->imm; break;
            case M_AND: o = x[m->a] & x[m->b]; break;    case M_ANDI: o = x[m->a] & m->imm; break;
            case M_OR: o = x[m->a] | x[m->b]; break;     case M_ORI: o = x[m->a] | m->imm; break;
            case M_XOR: o = x[m->a] ^ x[m->b]; break;    case M_XORI: o = x[m->a] ^ m->imm; break;
            case M_LT: o = x[m->a] < x[m->b]; break;     case M_LTI: o = x[m->a] < m->imm; break;
            case M_EQ: o = x[m->a] == x[m->b]; break;    case M_EQI: o = x[m->a] == m->imm; break;
            case M_NE: o = x[m->a] != x[m->b]; break;    case M_NEI: o = x[m->a] != m->imm; break;
            case M_GE: o = x[m->a] >= x[m->b]; break;    case M_GEI: o = x[m->a] >= m->imm; break;
            case M_LDI: o = m->imm; break;
            case M_DIV: case M_MOD: { const Val b = x[m->b]; if (!b) { fail("a division by zero"); o = 0; } else o = m->c == M_DIV ? x[m->a] / b : x[m->a] % b; break; }
            case M_DIVI: case M_MODI: if (!m->imm) { fail("a division by zero"); o = 0; } else o = m->c == M_DIVI ? x[m->a] / m->imm : x[m->a] % m->imm; break;
            case M_COPY: o = x[m->a]; break;
            case M_SAR: o = Sar(x[m->a], x[m->b], (unsigned)B) & W; break;   case M_SARI: o = Sar(x[m->a], m->imm, (unsigned)B) & W; break;
            case M_BYTE: { const Val a = x[m->a]; o = M == kDecode ? (a < place() && a < X.cap ? X.w[a] : 0) : X.at(a); break; }
            case M_U16: case M_U32: case M_U16BE: case M_U32BE: {        // (each byte read as M_BYTE reads one)
                const Val a = x[m->a]; const int n = m->c == M_U16 || m->c == M_U16BE ? 2 : 4; const bool be = m->c == M_U16BE || m->c == M_U32BE;
                Val r = 0;
                for (int k = 0; k < n; ++k) {
                    const Val q = a + (Val)k; Val b = 0;
                    if (q <= W && q >= a) b = M == kDecode ? (q < place() && q < X.cap ? X.w[q] : 0) : X.at(q);
                    r |= b << (be ? 8 * (n - 1 - k) : 8 * k);
                }
                o = r;
                break; }
            case M_TABLE: { const Val a = x[m->a]; const auto &t = D.tables[m->imm]; if (a >= t.size()) { fail("a table read out of range"); o = 0; } else o = t[a]; break; }
            case M_ARR: { const Val a = x[m->a]; const auto &t = arr[m->imm]; if (a >= t.size()) { fail("an array read out of range"); o = 0; } else o = t[a]; break; }
            case M_LOG2: o = Log2Slot(x[m->a]); break;
            case M_BITPOS: o = D.coder == kBits16M ? (M == kDecode ? (bytesMode ? 0u : (uint32_t)((bipos - wb) & 15)) : (uint32_t)(bn & 15)) : M == kDecode ? (uint32_t)(bipos & 7) : (uint32_t)(bn & 7); break;
            case M_DLEFT: o = std::min<uint64_t>(W, Dc.total > Dc.consumed() ? Dc.total - Dc.consumed() : 0); break;
            case M_XLEFT: { const uint64_t sz = M == kDecode ? X.cap : X.size; o = sz > place() ? std::min<uint64_t>(W, sz - place()) : 0; break; }
            case M_INLEFT: o = M == kDecode ? std::min<uint64_t>(W, inn * 8 > bipos ? inn * 8 - bipos : 0) : 0; break;
            case M_CRC: { const Val at = x[m->a], n = x[m->b];
                o = 0;
                if (n > (16u << 20)) { fail("a CRC over more than 16 MiB"); break; }
                const uint64_t have = M == kDecode ? std::min<uint64_t>(place(), X.cap) : X.size;
                if (at > have || n > have - at) { fail("a CRC of bytes past the content"); break; }
                fuel += n;                                                   // (paid a byte, before: a burst of CRCs in one expression stops at once)
                if (overBudget()) { fail("a description that works without making progress"); break; }
                const auto Byte = [&](uint64_t i) -> uint8_t { return M == kDecode ? X.w[i] : X.at(i); };
                uint32_t c;
                switch (m->imm) {
                case 0: c = 0xFFFFFFFFu; for (uint64_t i = at; i < at + n; ++i) { c ^= Byte(i); for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1))); } c ^= 0xFFFFFFFFu; break;
                case 1: c = 0xFFFF; for (uint64_t i = at; i < at + n; ++i) { c ^= (uint32_t)Byte(i) << 8; for (int k = 0; k < 8; ++k) c = (c & 0x8000) ? ((c << 1) ^ 0x1021) & 0xFFFF : (c << 1) & 0xFFFF; } break;
                case 2: c = 0; for (uint64_t i = at; i < at + n; ++i) { c ^= Byte(i); for (int k = 0; k < 8; ++k) c = (c & 0x80) ? ((c << 1) ^ 0x07) & 0xFF : (c << 1) & 0xFF; } break;
                default: c = 0; for (uint64_t i = at; i < at + n; ++i) { c ^= (uint32_t)Byte(i) << 8; for (int k = 0; k < 8; ++k) c = (c & 0x8000) ? ((c << 1) ^ 0x8005) & 0xFFFF : (c << 1) & 0xFFFF; } break;
                }
                o = c; break; }
            case M_INBYTES: { const uint64_t at = (rcGuard ? !rcOpen : D.coder != kRange) ? (bipos + 7) >> 3 : ip;   // (a byte begun is read)
                o = M == kDecode ? std::min<uint64_t>(W, inn > at ? inn - at : 0) : 0; break; }
            case M_SPOS: o = std::min<uint64_t>(W, M == kDecode ? (rcGuard ? (rcOpen ? ip : bipos >> 3) : D.coder != kRange ? bipos >> 3 : ip) : M == kCode && out ? outBase + out->size() + copied + (uint64_t)(bn >> 3) : 0); break;
            case M_SBYTE: case M_SU16: case M_SU32: case M_SLEN: {      // ISA 10: a side input
                const Val a = m->c == M_SLEN ? 0 : x[m->a];               // (read before o is written: a constant offset sits in o's own register)
                o = 0;
                Side Sd;
                if (m->imm == 0) { if (M != kDecode) { fail("side 0 (the stream) is read only when decoding"); break; } Sd.p = side0 ? side0 : in; Sd.n = inn; }
                else if (!sides || m->imm - 1 >= sides->size()) { fail("a side input the layer does not give"); break; }
                else Sd = (*sides)[m->imm - 1];
                if (m->c == M_SLEN) { o = std::min<uint64_t>(W, Sd.n); break; }
                const unsigned w = m->c == M_SBYTE ? 1 : m->c == M_SU16 ? 2 : 4;
                if (a > Sd.n || w > Sd.n - a) { fail("a side read past its end"); break; }
                if (m->imm <= kMaxSides && a + w > sideHi[m->imm]) { sideHigh += a + w - sideHi[m->imm]; sideHi[m->imm] = a + w; }
                for (unsigned k = 0; k < w; ++k) o |= (Val)Sd.p[a + k] << (8 * k);
                break; }
            }
        }
        return x[res];
    }

    Val ev(uint16_t r) { return mode == kDecode ? evT<kDecode>(r) : mode == kPrice ? evT<kPrice>(r) : evT<kCode>(r); }

    // ---- the range coder
    void rcShift() {
        if ((uint32_t)low < 0xFF000000u || (int)(low >> 32) != 0) {
            uint8_t t = cache; do { out->push_back((uint8_t)(t + (uint8_t)(low >> 32))); t = 0xFF; } while (--cacheSize != 0);
            cache = (uint8_t)((uint32_t)low >> 24);
        }
        cacheSize++; low = (uint32_t)low << 8;
    }
    uint8_t inByte() { return ip < inn ? in[ip++] : (ip++, 0); }
    template <int M> __attribute__((always_inline)) uint32_t rbitT(uint16_t &p, uint32_t b) {
        const int sh = D.shift;
        if (M == kPrice) { price += gPrice[((p ^ ((0u - b) & 2047u)) & 2047u) >> 4]; return b; }
        const uint32_t bound = (range >> 11) * p;
        if (M == kDecode) {
            if (code < bound) { range = bound; p += (uint16_t)((2048 - p) >> sh); b = 0; } else { range -= bound; code -= bound; p -= (uint16_t)(p >> sh); b = 1; }
            if (range < (1u << 24)) { range <<= 8; code = (code << 8) | inByte(); }
            return b;
        }
        if (!b) { range = bound; p += (uint16_t)((2048 - p) >> sh); } else { low += bound; range -= bound; p -= (uint16_t)(p >> sh); }
        while (range < (1u << 24)) { range <<= 8; rcShift(); }
        return b;
    }
    // ---- the bit coder
    void bput(uint32_t val, int n) {
        if (!n) return;
        if (D.coder == kBits16M) {                                       // MSB-first into 16-bit words, each written low byte first
            acc = (acc << n) | (val & (n >= 32 ? 0xFFFFFFFFu : ((1u << n) - 1))); bn += n;
            while (bn >= 16) { const uint32_t w = (uint32_t)(acc >> (bn - 16)) & 0xFFFF; out->push_back((uint8_t)w); out->push_back((uint8_t)(w >> 8)); bn -= 16; }
            acc &= bn ? ((1ull << bn) - 1) : 0; return;
        }
        if (D.coder == kBits8M) {                                        // MSB-first within bytes
            acc = (acc << n) | (val & (n >= 32 ? 0xFFFFFFFFu : ((1u << n) - 1))); bn += n;
            while (bn >= 8) { out->push_back((uint8_t)(acc >> (bn - 8))); bn -= 8; }
            acc &= bn ? ((1ull << bn) - 1) : 0; return;
        }
        acc |= (uint64_t)(val & (n >= 32 ? 0xFFFFFFFFu : ((1u << n) - 1))) << bn; bn += n;
        while (bn >= 8) { out->push_back((uint8_t)acc); acc >>= 8; bn -= 8; }
    }
    uint32_t bget(int n) {
        uint32_t r = 0;
        if (D.coder == kBits16M) {                                       // MSB-first from 16-bit little-endian words
            if (bytesMode) { wb = bipos; bytesMode = false; }               // (bytes leave the position byte-aligned)
            for (int i = 0; i < n; ++i) {
                const uint64_t rel = bipos - wb, b = rel & 15, q = (wb >> 3) + (rel >> 4) * 2 + (b < 8 ? 1 : 0);
                if (q >= inn) { fail("the stream ends early"); return 0; }
                r = (r << 1) | ((in[q] >> (b < 8 ? 7 - b : 15 - b)) & 1); ++bipos;
            }
            return r;
        }
        if (D.coder == kBits8M) {                                        // MSB-first within bytes
            for (int i = 0; i < n; ++i) { const uint64_t q = bipos >> 3; if (q >= inn) { fail("the stream ends early"); return 0; } r = (r << 1) | ((in[q] >> (7 - (bipos & 7))) & 1); ++bipos; }
            return r;
        }
        for (int i = 0; i < n; ++i) { const uint64_t q = bipos >> 3; if (q >= inn) { fail("the stream ends early"); return 0; } r |= (uint32_t)((in[q] >> (bipos & 7)) & 1) << i; ++bipos; }
        return r;
    }
    template <class L> bool build(int t, const L *len, uint32_t n) {
        Huff &h = hf[t];
        if (n > kMaxSym || (D.isa < 7 && n > 320)) return fail("a code with too many symbols");
        memset(h.count, 0, sizeof h.count); h.nsym = (int)n; hlens[t].assign(n, 0);
        //lengths to 15 (16 from ISA 7: LZX's pretree adds mod 17)
        for (uint32_t s = 0; s < n; ++s) { if (len[s] > (D.isa < 7 ? 15u : 16u)) return fail("a code length over its instruction set's"); h.count[len[s]]++; h.len[s] = (uint8_t)len[s]; hlens[t][s] = (uint8_t)len[s]; }
        h.count[0] = 0; int left = 1;
        for (int l = 1; l < 17; ++l) { left <<= 1; left -= h.count[l]; if (left < 0) return fail("an over-subscribed code"); }   // (lengths to 16: LZX's)
        int16_t offs[17] = {0}; for (int l = 1; l < 16; ++l) offs[l + 1] = (int16_t)(offs[l] + h.count[l]);
        for (uint32_t s = 0; s < n; ++s) if (len[s]) h.sym[offs[len[s]]++] = (int16_t)s;
        int next[17] = {0}, c = 0; for (int l = 1; l < 17; ++l) { c = (c + h.count[l - 1]) << 1; next[l] = c; }
        for (uint32_t s = 0; s < n; ++s) { if (!len[s]) continue; int cc = next[len[s]]++, rv = 0; h.mcode[s] = (uint16_t)cc; for (uint32_t i = 0; i < len[s]; ++i) { rv = (rv << 1) | (cc & 1); cc >>= 1; } h.code[s] = (uint16_t)rv; }
        return true;
    }
    uint32_t huff(int t, uint32_t sym) {
        Huff &h = hf[t];
        if (mode == kDecode) {
            int c = 0, first = 0, index = 0;
            for (int l = 1; l < 17; ++l) { c |= (int)bget(1); if (why) return 0; const int k = h.count[l];
                if (c - k < first) return (uint32_t)h.sym[index + (c - first)];
                index += k; first += k; first <<= 1; c <<= 1; }
            fail("a code its table does not have"); return 0;
        }
        if ((int)sym >= h.nsym || !h.len[sym]) { fail("a symbol its code cannot say"); return sym; }
        if (mode == kPrice) { price += (uint32_t)h.len[sym] << 4; return sym; }
        bput(D.coder == kBits16M || D.coder == kBits8M ? h.mcode[sym] : h.code[sym], h.len[sym]); return sym;
    }
    bool slots(uint32_t at, uint32_t n) { if ((uint64_t)at + n > slot.size()) return fail("a slot out of range"); return true; }
    // the family's token anchored at At, from its parse of the block [Lo, Hi): false refuses (a block the content does not
    // have, or too big)
    bool predict(uint64_t At, uint64_t Lo, uint64_t Hi, uint32_t Att, uint32_t *T) {
        T[0] = 0; T[1] = kNoPrediction; T[2] = 0;
        if (Hi < Lo || Hi - Lo > kLz4hcMaxBlock) return fail("a predicted block too big");
        const uint64_t have = mode == kDecode ? X.cap : X.size;
        if (Hi > have) return fail("a predicted block past the content");
        if (!pseqs || Lo != plo || Hi != phi || Att != patt) {
            // parses have their own budget, in WORK (chain steps, ~12 ns each at worst) since this run started or was restored:
            // 128 a byte of its progress, plus one largest block's (real archives take about 4 a byte, 73 in Skyrim SE's
            // worst block). A description asking for parse after parse, or content built to make a parse crawl (393 a byte),
            // is refused within seconds a block; a real one never.
            const uint64_t budget = WorkPerByte(kFamilyLz4hc, Att) * (progress() - std::min(prog0, progress()) + kLz4hcMaxBlock);
            bool over = false;
            auto make = [&](std::vector<Lz4Seq> &V) {
                static thread_local std::unique_ptr<Lz4hcParser> P; if (!P) P = std::make_unique<Lz4hcParser>();
                const uint8_t *b = nullptr; std::vector<uint8_t> tmp;
                if (mode == kDecode) b = X.w + Lo;
                else if (X.mem) b = X.mem + Lo;
                else { tmp.resize(Hi - Lo); if (!X.src->preadAll(tmp.data(), tmp.size(), Lo)) return false; b = tmp.data(); }
                const uint64_t before = psteps, shared = pcache->steps.load();
                const bool again = pcache->isCharged(Lo, Hi, Att);             // parsed before: its work is paid
                const uint64_t room = again ? UINT64_MAX : pcache->streamBudget > shared ? pcache->streamBudget - shared : 0;
                const bool ok = P->parse(b, Hi - Lo, Att, V, psteps, room == UINT64_MAX ? budget : std::min(budget, before + room));
                if (!ok) { over = true; return false; }
                pcache->charge(Lo, Hi, Att, psteps - before);
                return true;
            };
            if (!pcache) pcache = std::make_shared<PredictCache>();
            pseqs = pcache->get(Lo, Hi, Att, make); plo = Lo; phi = Hi; patt = Att;
            if (!pseqs) return fail(over ? "a description that parses without making progress" : "the content does not read");
        }
        if (At < Lo || At > Hi) return true;
        const uint32_t a = (uint32_t)(At - Lo); const auto &V = *pseqs;   // (a block at most 4 MiB)
        auto it = std::lower_bound(V.begin(), V.end(), a, [](const Lz4Seq &q, uint32_t x) { return q.anchor < x; });
        if (it != V.end() && it->anchor == a) { T[0] = it->lit; T[1] = it->ml; T[2] = it->off; predictedAny = true; }
        return true;
    }
    // zlib's token at At (the literals left to its copy, the copy; copy 0: the stream's last literals), from the stream's
    // incremental parse of [Lo, Hi). Its work: WorkPerByte a byte of this run's progress and of the stream up to At (a
    // run restored deep in a stream parses it from its start), and the stream's account for new ground only.
    bool predictZ(uint64_t At, uint64_t Lo, uint64_t Hi, uint32_t Knob, uint32_t *T) {
        T[0] = 0; T[1] = kNoPrediction; T[2] = 0;
        const uint64_t have = mode == kDecode ? X.cap : X.size;
        if (Hi < Lo || Hi > have) return fail("a predicted stream past the content");
        if (At < Lo || At >= Hi) return true;
        if (!pcache) pcache = std::make_shared<PredictCache>();
        const auto key = std::make_tuple(Lo, Hi, Knob);
        auto zit = zown.find(key);
        if (zit == zown.end()) {
            if (zown.size() >= 2) zown.erase(zown.begin());                // (a stream at a time, and one more)
            zit = zown.emplace(key, nullptr).first;
        }
        std::unique_ptr<ZlibParser> &zp = zit->second;
        uint32_t run = 0, len = 0, dist = 0;
        if (zp && zp->at(At, run, len, dist)) { T[0] = run; T[1] = len; T[2] = dist; predictedAny = true; return true; }
        if (!zp || At < zp->kept()) {                                      // none yet, or At behind what it keeps: from the start
            const uint8_t *mem = mode == kDecode ? X.w : X.mem; ByteSource *src = X.src;
            zp = std::make_unique<ZlibParser>(Knob, Lo, Hi, [mem, src](uint64_t P, uint8_t *B, size_t N) {
                if (mem) { memcpy(B, mem + P, N); return true; }
                return src && src->preadAll(B, N, P); });
        }
        const uint64_t from = zp->reached(), before = psteps;
        //what this run may spend: its own progress, plus ONE catch-up from the stream's start (a reader restored mid-stream
        //parses up to where it stands, once; any other parse is paid by progress or, on new ground, by the stream's account)
        if (!zCatchUp) { zCatchUp = true; zCaught = At - Lo; }           // granted once, and kept for the rest of the run
        const uint64_t budget = WorkPerByte(kFamilyZlib, Knob) * (progress() - std::min(prog0, progress()) + zCaught + kLz4hcMaxBlock);
        const bool fresh = from >= pcache->zFurthest(Lo, Hi, Knob);       // new ground: the stream's account pays
        const uint64_t shared = pcache->steps.load();
        const uint64_t room = fresh ? (pcache->streamBudget > shared ? pcache->streamBudget - shared : 0) : UINT64_MAX;
        const bool ok = zp->ensure(At, psteps, room == UINT64_MAX ? budget : std::min(budget, before + room));
        if (fresh) pcache->steps += psteps - before;
        pcache->zReached(Lo, Hi, Knob, zp->reached());
        if (!ok) { zp.reset(); return fail("a description that parses without making progress"); }
        if (zp->at(At, run, len, dist)) { T[0] = run; T[1] = len; T[2] = dist; predictedAny = true; }
        return true;
    }
    void record(uint32_t val) { decOut->push_back(val); }
    //a register's value as decisions (DEC): WIDTH 64 takes two, its low 32 bits then its high 32
    void recordVal(Val x) { decOut->push_back((uint32_t)x); if (wm != 0xFFFFFFFFu) decOut->push_back((uint32_t)(x >> 32)); }
    bool getVal(Val &x) {
        uint32_t lo = 0, hi = 0;
        if (!Dc.get(lo)) return false;
        if (wm == 0xFFFFFFFFu) { x = lo; return true; }
        if (!Dc.get(hi)) return false;
        x = (Val)hi << 32 | lo; return true;
    }

    // ---- run: 1 done (RET at the entry's depth, or END), 2 paused at a MARK (stopAt reached), 0 refused
    template <int M> int runT(int entry, bool resume) {
        // pc and the call stack are kept as ORIGINAL op numbers outside a run (checkpoints store those); inside, as this
        // mode's instruction numbers
        const Prog &P = S.prog[M]; const Ins *I0 = P.ins.data(); const uint32_t nins = (uint32_t)P.ins.size();
        if (!resume) { pc = entry; stk.clear(); }
        const size_t depth0 = resume ? 0 : stk.size();
        uint32_t ip_ = P.from[(size_t)std::min<size_t>((size_t)pc, D.ops.size())];
        for (int &s2 : stk) s2 = (int)P.from[(size_t)std::min<size_t>((size_t)s2, D.ops.size())];
        auto leave = [&](int r) { pc = ip_ < nins ? (int)I0[ip_].orig : (int)D.ops.size();   // (the sentinel's orig is the end)
            for (int &s2 : stk) s2 = (uint32_t)s2 < nins ? (int)I0[s2].orig : (int)D.ops.size();
            return r; };
        uint32_t tick = 0, val = 0; const Ins *op_ = nullptr;
        // DIRECT THREADING: every handler ends with its own jump to the next one (computed goto), so the branch predictor
        // learns per-instruction patterns instead of one shared switch. Table order = OpCode order, then the fused ones.
        static const void *const J[] = { &&L_OP_BIT, &&L_OP_TREE, &&L_OP_RTREE, &&L_OP_DIRECT, &&L_OP_MLIT, &&L_OP_RAW, &&L_OP_HUFF, &&L_OP_BUILD, &&L_OP_STA, &&L_OP_SET, &&L_OP_DEC, &&L_OP_OUTLIT, &&L_OP_OUTCOPY, &&L_OP_HMTF, &&L_OP_HPUSH, &&L_OP_JZ, &&L_OP_JMP, &&L_OP_CALL, &&L_OP_RET, &&L_OP_ASSERT, &&L_OP_FLUSH, &&L_OP_MARK, &&L_OP_END, &&L_OP_HUFFRUN, &&L_OP_BYTERUN, &&L_OP_PREDICT, &&L_OP_RAWBYTES, &&L_OP_E8FRAME, &&L_OP_E8END, &&L_OP_NEAREST, &&L_OP_LZXFOLDER, &&L_OP_LZXEND, &&L_OP_LZXSIZE, &&L_OP_LZXEMIT, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_VIEW, &&L_OP_RCSTART, &&L_OP_RCEND, &&L_OP_SLOTRESET, &&L_OP_LZMAOPEN, &&L_OP_LZMAEND, &&L_OP_LZMASIZE, &&L_OP_LZMAEMIT, &&L_OP_FLACOPEN, &&L_OP_FLACEND, &&L_OP_FLACSIZE, &&L_OP_FLACEMIT, &&L_OP_OPOKE, &&L_OP_OCUT, &&L_F_BITJZ, &&L_F_SETBITJZ, &&L_F_DECN, &&L_F_OFFEND };
        static_assert(sizeof(J) / sizeof(J[0]) == F_OFFEND + 1, "dispatch table out of step with the opcodes");
        #define NEXT() do { if (__builtin_expect(!(++tick & 0xFFFF), 0)) { fuel += 0x10000; \
                if (overBudget() || X.err || (decOut && decOut->overflowed())) { fail(X.err ? "the content does not read" : decOut && decOut->overflowed() ? "no room for the mint's decisions" : "a description that works without making progress"); return 0; } X.workMark = X.work; } \
            op_ = &I0[ip_]; ip_ = op_->fall; val = 0; goto *J[op_->op]; } while (0)
        #define CHECK_NEXT() do { if (why) return 0; NEXT(); } while (0)
        // a coding op's value: the decision (CODE, FREE), else its expression; DECODE learns it from the stream
        #define VALUE() do { if (M != kDecode) { if ((op_->flags & kFree) && M == kCode) { if (!Dc.get(val)) { fail("out of decisions"); return 0; } } else val = (uint32_t)opnd<M>(op_->v); } } while (0)   /* (a coded value: its low bits) */
        #define GIVE() do { v[op_->tgt] = val; if ((op_->flags & kFree) && M == kDecode) record(val); } while (0)
        NEXT();
            L_F_SETBITJZ: { if (rcGuard && !rcOpen) { fail("a range op outside a range-coded segment"); return 0; } const uint32_t b0 = (uint32_t)(opnd<M>(op_->v) & 1), sl = c32(opnd<M>(op_->x)); if (why || !slots(sl, 1)) return 0;
                const uint32_t b = rbitT<M>(slot[sl], b0); v[op_->tgt] = b; if (!b) ip_ = op_->target; NEXT(); }
            L_F_BITJZ: { if (rcGuard && !rcOpen) { fail("a range op outside a range-coded segment"); return 0; } const uint32_t b0 = M == kDecode ? 0 : (uint32_t)(opnd<M>(op_->v) & 1), sl = c32(opnd<M>(op_->x)); if (why || !slots(sl, 1)) return 0;
                const uint32_t b = rbitT<M>(slot[sl], b0); v[op_->tgt] = b; if (!b) ip_ = op_->target; NEXT(); }
            L_F_DECN:
                if (M == kCode) { for (uint32_t q = 0; q < op_->nb; ++q) { Val x; if (!getVal(x)) { fail("out of decisions"); return 0; } v[op_->regs[q]] = x; } }
                else if (M == kDecode) for (uint32_t q = 0; q < op_->nb; ++q) recordVal(v[op_->regs[q]]);
                NEXT();
            L_F_OFFEND: fail("the program runs off its end"); return 0;
            L_OP_BIT: { if (rcGuard && !rcOpen) { fail("a range op outside a range-coded segment"); return 0; } VALUE(); const uint32_t s = c32(opnd<M>(op_->x)); if (!slots(s, 1)) return 0; val = rbitT<M>(slot[s], val & 1); GIVE(); NEXT(); }
            L_OP_TREE: L_OP_RTREE: { if (rcGuard && !rcOpen) { fail("a range op outside a range-coded segment"); return 0; } VALUE();
                const uint32_t s = c32(opnd<M>(op_->x)); const int nb = op_->nb ? op_->nb : (int)std::min<Val>(opnd<M>(op_->m), 255);
                if (nb > 24 || !slots(s, 1u << nb)) { fail("a tree out of range"); return 0; }
                uint32_t m = 1, r = 0;
                if (op_->op == OP_TREE) { for (int i = nb - 1; i >= 0; --i) { const uint32_t b = rbitT<M>(slot[s + m], (val >> i) & 1); m = (m << 1) | b; } r = m - (1u << nb); }
                else { for (int i = 0; i < nb; ++i) { const uint32_t b = rbitT<M>(slot[s + m], (val >> i) & 1); m = (m << 1) | b; r |= b << i; } }
                val = r; GIVE(); NEXT(); }
            L_OP_DIRECT: { if (rcGuard && !rcOpen) { fail("a range op outside a range-coded segment"); return 0; } VALUE();
                const uint32_t n = c32(opnd<M>(op_->x)); if (n > 32) { fail("too many direct bits"); return 0; }
                if (M == kPrice) { price += n << 4; GIVE(); NEXT(); }
                if (M == kDecode) { uint32_t r = 0; for (uint32_t k = 0; k < n; ++k) { range >>= 1; code -= range; const uint32_t t = 0u - (code >> 31); code += range & t;
                        if (range < (1u << 24)) { range <<= 8; code = (code << 8) | inByte(); } r = (r << 1) + t + 1; } val = r; GIVE(); NEXT(); }
                for (uint32_t k = n; k-- > 0;) { range >>= 1; low += range & (0u - ((val >> k) & 1)); if (range < (1u << 24)) { range <<= 8; rcShift(); } }
                GIVE(); NEXT(); }
            L_OP_MLIT: { if (rcGuard && !rcOpen) { fail("a range op outside a range-coded segment"); return 0; } VALUE();
                const uint32_t s = c32(opnd<M>(op_->x)); if (!slots(s, 0x300)) return 0;
                uint32_t mb = (uint32_t)opnd<M>(op_->m), offs = 0x100, ds = 1;   // (the match byte: its low bits)
                for (int i = 7; i >= 0; --i) { mb <<= 1; const uint32_t idx = offs + (mb & offs) + ds; const uint32_t b = rbitT<M>(slot[s + (idx & 0x3FF)], (val >> i) & 1); ds = (ds << 1) | b; offs &= ~(mb ^ (ds << 8)); }
                val = ds & 0xFF; GIVE(); NEXT(); }
            L_OP_RAW: { if (rcGuard && rcOpen) { fail("bits inside a range-coded segment"); return 0; } VALUE();
                const uint32_t n = c32(opnd<M>(op_->x)); if (n > 32) { fail("too many raw bits"); return 0; }
                if (M == kDecode) val = bget((int)n);
                else if (M == kPrice) price += n << 4;
                else bput(val, (int)n);
                if (why) return 0;
                GIVE(); NEXT(); }
            L_OP_HUFF: if (rcGuard && rcOpen) { fail("bits inside a range-coded segment"); return 0; } VALUE(); val = huff((int)op_->imm, val); if (why) return 0; GIVE(); NEXT();
            L_OP_HUFFRUN: { if (rcGuard && rcOpen) { fail("bits inside a range-coded segment"); return 0; } }
            {
                Huff &h = hf[op_->imm]; Val p = place(); uint32_t n = 0;
                const bool bounded = (op_->flags & kBounded) != 0; const uint32_t most = bounded ? c32(opnd<M>(op_->v)) : 0;   // ISA 7
                if (M == kDecode) {
                    const uint32_t lim = c32(opnd<M>(op_->m));
                    for (;;) { if (bounded && n >= most) { v[op_->nb] = 0xFFFFFFFFu; break; }
                        const uint32_t sym = huff((int)op_->imm, 0); if (why) return 0;
                        if (sym >= lim || sym > 255) { v[op_->nb] = sym; break; }
                        if (p >= X.cap) { fail("more content than expected"); return 0; }
                        X.w[p++] = (uint8_t)sym; ++n; }
                } else {
                    n = c32(opnd<M>(op_->x)); if (why) return 0;
                    for (uint32_t i = 0; i < n; ++i) { const uint8_t c = X.at((uint64_t)p + i);
                        if (c >= h.nsym || !h.len[c]) { fail("a symbol its code cannot say"); return 0; }
                        if (M == kPrice) price += (uint32_t)h.len[c] << 4; else bput(D.coder == kBits16M || D.coder == kBits8M ? h.mcode[c] : h.code[c], h.len[c]); }
                    p += n; if (!(bounded && n == most)) huff((int)op_->imm, c32(v[op_->nb])); if (why) return 0;   // (ran out: no end symbol)
                }
                v[op_->tgt] = n; v[kRegPlace] = p & wm; CHECK_NEXT(); }
            L_OP_BYTERUN: {
                if (D.coder == kRange && !rcGuard) { fail("a byte run outside the bit coder"); return 0; }
                if (rcGuard && rcOpen) { fail("bytes inside a range-coded segment"); return 0; }
                const uint32_t n = c32(opnd<M>(op_->x)); const Val p = place();
                if (why) return 0;
                if (M == kCode && (p > X.size || n > X.size - p)) { fail("a copy run past the content"); return 0; }
                if (D.coder == kBits16M && ((M == kDecode && !bytesMode && ((bipos - wb) & 15)) || (M == kCode && bn))) { fail("a byte run off a word boundary"); return 0; }
                if (M == kDecode) {
                    if (p > X.cap || n > X.cap - p) { fail("more content than expected"); return 0; }
                    if (!(bipos & 7)) { const uint64_t q = bipos >> 3; if (q + n > inn) { fail("the stream ends early"); return 0; } if (n) memcpy(X.w + p, in + q, n); bipos += 8ull * n; }
                    else for (uint32_t i = 0; i < n; ++i) { X.w[p + i] = (uint8_t)bget(8); if (why) return 0; }
                    if (D.coder == kBits16M) bytesMode = true;
                } else if (M == kPrice) price += n << 7;
                else if (!bn && X.viewed(p, n)) {                               // through a translated frame: the encoder's
                    for (uint32_t i = 0; i < n; ++i) out->push_back(X.at((uint64_t)p + i));   // bytes, as they are (either coder)
                }
                else if (!bn) {
                    if (runs && n >= kRunMin) {
                        if (p > X.size || n > X.size - p) { fail("a copy run past the content"); return 0; }
                        runs->push_back({out->size() + copied, p, out->size(), n}); copied += n;
                    } else if (!X.copyTo(*out, p, n)) { fail("a copy run past the content"); return 0; }
                }
                else for (uint32_t i = 0; i < n; ++i) bput(X.at((uint64_t)p + i), 8);
                v[kRegPlace] = (p + n) & wm; CHECK_NEXT(); }
            L_OP_RAWBYTES: { VALUE();
                const uint32_t n = c32(opnd<M>(op_->x));
                if (n < 1 || n > 4) { fail("rawbytes takes 1 to 4 bytes"); return 0; }
                if (D.coder == kRange && !rcGuard) { fail("bytes outside the bit coder"); return 0; }
                if (rcGuard && rcOpen) { fail("bytes inside a range-coded segment"); return 0; }
                if (M == kDecode) {
                    if (D.coder == kBits16M ? (!bytesMode && ((bipos - wb) & 15)) : (bipos & 7) != 0) { fail("bytes off a byte boundary"); return 0; }
                    const uint64_t q = bipos >> 3; if (q + n > inn) { fail("the stream ends early"); return 0; }
                    val = 0; for (uint32_t k = 0; k < n; ++k) val |= (uint32_t)in[q + k] << (8 * k);
                    bipos += 8ull * n; if (D.coder == kBits16M) bytesMode = true;
                } else if (M == kPrice) price += n << 7;
                else { if (bn) { fail("bytes off a byte boundary"); return 0; } for (uint32_t k = 0; k < n; ++k) out->push_back((uint8_t)(val >> (8 * k))); }
                GIVE(); NEXT(); }
            L_OP_E8FRAME: {                                              // ISA 8: frame [x, x+v), first byte at stream position m, filesize in tgt
                const Val at = opnd<M>(op_->x); const uint32_t n = c32(opnd<M>(op_->v)), cur = c32(opnd<M>(op_->m)), fs = c32(v[op_->tgt]);
                if (!n || n > (1u << 20)) { fail("an E8 frame of no size, or over 1 MiB"); return 0; }
                if (at > MaxContent(D) || (uint64_t)cur + n > (1ull << 32) || fs > 0x7FFFFFFFu) { fail("an E8 frame out of range"); return 0; }
                if (M == kDecode) {
                    if (e8open.open) { fail("an E8 frame opened inside another"); return 0; }
                    if (lzmaOpen || flacOpen) { fail("an E8 frame opened inside an LZMA or FLAC stream"); return 0; }
                    if (!e8done.empty() && at < e8done.back().first + e8done.back().second.n) { fail("E8 frames out of order"); return 0; }
                    if (at > X.cap || n > X.cap - at) { fail("an E8 frame past the content"); return 0; }
                    e8open.at = at; e8open.f = {n, cur, fs}; e8open.slot = decOut->size(); e8open.open = true; record(0);   // its decision: filled at E8END
                } else if (M == kCode) {
                    uint32_t t; if (!Dc.get(t)) { fail("out of decisions"); return 0; }
                    if (t > 1) { fail("an E8 frame's decision is 0 or 1"); return 0; }
                    if (t) {
                        if (!X.vframes.empty() && at < X.vframes.rbegin()->first + X.vframes.rbegin()->second.n) { fail("E8 frames out of order"); return 0; }
                        //what the window no longer reaches goes (the rule a checkpoint keeps), and at most 4096 frames stay
                        const uint64_t keep = place() > D.window ? place() - D.window : 0;
                        while (!X.vframes.empty() && X.vframes.begin()->first + X.vframes.begin()->second.n <= keep) {
                            X.wcache.erase(X.vframes.begin()->first); X.vframes.erase(X.vframes.begin()); }
                        X.wbytes = 0; for (const auto &kv : X.wcache) X.wbytes += kv.second.second.size();
                        X.wAt = UINT64_MAX; X.wEnd = 0; X.wcur = nullptr;             // (the frame at hand may have gone)
                        if (X.vframes.size() >= 4096) { fail("more than 4096 E8 frames in the window"); return 0; }
                        X.vframes[at] = {n, cur, fs};                         // (frames never overlap: the cache stands)
                    }
                }
                CHECK_NEXT(); }
            L_OP_E8END: {                                                // ISA 8: the frame opened is translated or not (v)
                if (M == kDecode) {
                    if (!e8open.open) { fail("an E8 frame ended that was not opened"); return 0; }
                    const uint32_t t = opnd<M>(op_->v) ? 1 : 0;
                    (*decOut)[e8open.slot] = t; e8open.open = false;
                    if (t) e8done.push_back({e8open.at, e8open.f});
                }
                CHECK_NEXT(); }
            L_OP_NEAREST: {                                              // ISA 8
                uint32_t d = kNoPrediction;
                if (M != kPrice && !noPredict && (M != kDecode || wholeContent)) {
                    const uint32_t maxd = c32(opnd<M>(op_->m));
                    if (maxd > D.window) { fail("NEAREST reaching past the description's WINDOW"); return 0; }
                    d = nearest(place(), c32(opnd<M>(op_->x)), opnd<M>(op_->v), maxd);
                    if (d != kNoPrediction) predictedAny = true;
                }
                v[op_->tgt] = d; CHECK_NEXT(); }
            L_OP_LZXFOLDER: {                                            // ISA 9
                const Val at = opnd<M>(op_->x), n = opnd<M>(op_->v); const uint32_t e8 = c32(opnd<M>(op_->m));
                const uint64_t have = M == kDecode ? X.cap : X.size;
                if (!n || at > have || n > have - at) { fail("an LZX folder past the content"); return 0; }
                if (n > 0xFFFFFFFFu) { fail("an LZX folder over 4 GiB (CAB's own bound)"); return 0; }
                if (!lzxList.empty() && at < lzxList.back().at + lzxList.back().n) { fail("LZX folders out of order"); return 0; }
                if (lzmaOpen || flacOpen) { fail("an LZX folder opened inside an LZMA or FLAC stream"); return 0; }
                if (lzxList.size() >= 4096) { fail("more than 4096 LZX folders"); return 0; }
                lzxList.push_back({at, n, e8, op_->imm}); lzxCur = (int)lzxList.size() - 1;
                uint32_t r = kNoPrediction;
                if (M == kDecode) {
                    if (lzxOpen) { fail("an LZX folder opened inside another"); return 0; }
                    lzxSlot = decOut->size(); lzxOpen = true; record(0);       // its decision: filled at LZXEND
                    lzxAvail = !noPredict && wholeContent; lzxBad = false;
                    if (lzxAvail) r = 1;
                } else if (M == kCode) {
                    uint32_t t; if (!Dc.get(t)) { fail("out of decisions"); return 0; }
                    if (t > 1) { fail("an LZX folder's decision is 0 or 1"); return 0; }
                    if (t && noPredict) { fail("a plain record takes no family's frames"); return 0; }
                    lzxUse = t; if (t) r = 1;
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_LZXEND: {
                if (M == kDecode) {
                    if (!lzxOpen) { fail("an LZX folder ended that was not opened"); return 0; }
                    if (lzmaOpen) { fail("an LZX folder ended inside an LZMA stream"); return 0; }
                    if (e8open.open) { fail("an E8 frame open at LZXEND"); return 0; }
                    //the family's only when the description says so AND the family made every frame it was asked for
                    const uint32_t t = opnd<M>(op_->v) && lzxAvail && !lzxBad ? 1 : 0;
                    (*decOut)[lzxSlot] = t; lzxOpen = false;
                    if (t) decOut->resize(lzxSlot + 1);                  // the folder is the family's: nothing else of it is kept
                } else if (M == kCode) lzxUse = 0;
                CHECK_NEXT(); }
            L_OP_LZXSIZE: {
                uint32_t r = kNoPrediction; const uint32_t k = c32(opnd<M>(op_->x));
                if ((M == kDecode && lzxOpen && lzxAvail) || (M == kCode && lzxUse)) {
                    const int q = lzxFrame(lzxCur, k, [&](const std::vector<uint8_t> &fr) { r = (uint32_t)fr.size(); });
                    if (q == -2) return 0;
                    if (q == -1) { if (M == kDecode) lzxBad = true;
                                   else { fail(pcache->lzxFamily()->over ? "a description that parses without making progress" : "the LZX family no longer makes this folder"); return 0; } }
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_VIEW: { fail("a file-table op in a codec (VIEW mode only)"); return 0; }   // (ISA 10: Validate refuses them first)
            L_OP_LZXEMIT: {
                const uint32_t k = c32(opnd<M>(op_->x)); uint32_t r = 0;
                if (M == kCode) {
                    if (!lzxUse) { fail("LZXEMIT in a folder that is not the family's"); return 0; }
                    if (rcGuard && rcOpen) { fail("LZXEMIT inside a range-coded segment"); return 0; }
                    if (bn) { fail("LZXEMIT off a byte boundary"); return 0; }
                    const int q = lzxFrame(lzxCur, k, [&](const std::vector<uint8_t> &fr) { out->insert(out->end(), fr.begin(), fr.end()); }, true);
                    if (q == -2) return 0;
                    if (q == 0) { fail("no such LZX frame"); return 0; }
                    if (q == -1) { fail(pcache->lzxFamily()->over ? "a description that parses without making progress" : "the LZX family no longer makes this folder"); return 0; }
                    r = 1;
                } else if (M == kDecode && lzxOpen && lzxAvail && !(bipos & 7)) {
                    const uint64_t q0 = bipos >> 3;
                    const int q = lzxFrame(lzxCur, k, [&](const std::vector<uint8_t> &fr) {
                        r = q0 <= inn && fr.size() <= inn - q0 && memcmp(in + q0, fr.data(), fr.size()) == 0 ? 1 : 0; });
                    if (q == -2) return 0;
                    if (q == -1) lzxBad = true;
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_RCSTART: {                                              // ISA 10: a range-coded segment
                if (rcOpen) { fail("a range-coded segment opened inside another"); return 0; }
                if (M == kDecode) {
                    if (D.coder == kBits16M ? (!bytesMode && ((bipos - wb) & 15)) : (bipos & 7) != 0) { fail("a range-coded segment off a byte boundary"); return 0; }
                    const uint64_t q = bipos >> 3;
                    if (q + 5 > inn) { fail("the stream ends early"); return 0; }
                    ip = (size_t)q + 1; code = 0; for (int i = 0; i < 4; ++i) code = (code << 8) | inByte(); range = 0xFFFFFFFFu;
                } else if (M == kCode) {
                    if (bn) { fail("a range-coded segment off a byte boundary"); return 0; }
                    low = 0; range = 0xFFFFFFFFu; cache = 0; cacheSize = 1;
                }
                rcOpen = true; CHECK_NEXT(); }
            L_OP_RCEND: {
                if (!rcOpen) { fail("a range-coded segment ended that was not opened"); return 0; }
                if (M == kCode) for (int i = 0; i < 5; ++i) rcShift();
                else if (M == kDecode) { bipos = (uint64_t)ip * 8; if (D.coder == kBits16M) bytesMode = true; }
                rcOpen = false; CHECK_NEXT(); }
            L_OP_SLOTRESET: {
                const uint32_t at = c32(opnd<M>(op_->x)), n = c32(opnd<M>(op_->v));
                if (!slots(at, n)) return 0;
                std::fill(slot.begin() + at, slot.begin() + at + n, (uint16_t)1024);
                fuel += n;                                                   // (paid per slot)
                CHECK_NEXT(); }
            L_OP_LZMAOPEN: {                                             // ISA 10: the LZMA family
                const Val at = opnd<M>(op_->x), n = opnd<M>(op_->v);
                const uint64_t have = M == kDecode ? X.cap : X.size;
                if (!n || at > have || n > have - at) { fail("an LZMA stream past the content"); return 0; }
                if (!lzmaList.empty() && at < lzmaList.back().at + lzmaList.back().n) { fail("LZMA streams out of order"); return 0; }
                if (lzxOpen || e8open.open || flacOpen) { fail("an LZMA stream opened inside an LZX folder, an E8 frame or a FLAC stream"); return 0; }
                if (lzmaList.size() >= (1u << 20)) { fail("more than a million LZMA streams"); return 0; }
                lzmaList.push_back({at, n, op_->imm}); lzmaCur = (int)lzmaList.size() - 1;
                uint32_t r = kNoPrediction;
                if (M == kDecode) {
                    if (lzmaOpen) { fail("an LZMA stream opened inside another"); return 0; }
                    lzmaSlot = decOut->size(); lzmaOpen = true; record(0);     // its decision: filled at LZMAEND
                    lzmaAvail = !noPredict && wholeContent; lzmaBad = false;
                    if (lzmaAvail) r = 1;
                } else if (M == kCode) {
                    uint32_t t; if (!Dc.get(t)) { fail("out of decisions"); return 0; }
                    if (t > 1) { fail("an LZMA stream's decision is 0 or 1"); return 0; }
                    if (t && noPredict) { fail("a plain record takes no family's chunks"); return 0; }
                    lzmaUse = t; if (t) r = 1;
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_LZMAEND: {
                if (M == kDecode) {
                    if (!lzmaOpen) { fail("an LZMA stream ended that was not opened"); return 0; }
                    if (lzxOpen || e8open.open) { fail("an LZMA stream ended inside an LZX folder or an E8 frame"); return 0; }
                    const uint32_t t = opnd<M>(op_->v) && lzmaAvail && !lzmaBad ? 1 : 0;
                    (*decOut)[lzmaSlot] = t; lzmaOpen = false;
                    if (t) decOut->resize(lzmaSlot + 1);                 // the stream is the family's: nothing else of it is kept
                } else if (M == kCode) lzmaUse = 0;
                lzmaUnpin();                                             // (its streams so far need nothing more of this reader)
                CHECK_NEXT(); }
            L_OP_LZMASIZE: {
                uint32_t r = kNoPrediction; const uint32_t k = c32(opnd<M>(op_->x));
                if ((M == kDecode && lzmaOpen && lzmaAvail) || (M == kCode && lzmaUse)) {
                    const int q = lzmaChunk(lzmaCur, k, [&](const std::vector<uint8_t> &c) { r = (uint32_t)c.size(); });
                    if (q == -2) return 0;
                    if (q == -1) { if (M == kDecode) lzmaBad = true; else { fail("the LZMA family no longer makes this stream"); return 0; } }
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_LZMAEMIT: {
                const uint32_t k = c32(opnd<M>(op_->x)); uint32_t r = 0;
                if (M == kCode) {
                    if (!lzmaUse) { fail("LZMAEMIT in a stream that is not the family's"); return 0; }
                    if (bn || rcOpen) { fail("LZMAEMIT off a byte boundary, or inside a range-coded segment"); return 0; }
                    const int q = lzmaChunk(lzmaCur, k, [&](const std::vector<uint8_t> &c) { out->insert(out->end(), c.begin(), c.end()); });
                    if (q == -2) return 0;
                    if (q == 0) { fail("no such LZMA chunk"); return 0; }
                    if (q == -1) { fail("the LZMA family no longer makes this stream"); return 0; }
                    r = 1;
                } else if (M == kDecode && lzmaOpen && lzmaAvail && !(bipos & 7) && !rcOpen) {
                    const uint64_t q0 = bipos >> 3;
                    const int q = lzmaChunk(lzmaCur, k, [&](const std::vector<uint8_t> &c) {
                        r = q0 <= inn && c.size() <= inn - q0 && memcmp(in + q0, c.data(), c.size()) == 0 ? 1 : 0; });
                    if (q == -2) return 0;
                    if (q == -1) lzmaBad = true;
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_FLACOPEN: {                                             // ISA 10: the FLAC family
                const Val at = opnd<M>(op_->x), n = opnd<M>(op_->v), fmt = opnd<M>(op_->m);
                const uint64_t have = M == kDecode ? X.cap : X.size;
                if (why) return 0;
                if (!n || at > have || n > have - at) { fail("a FLAC stream past the content"); return 0; }
                { FlacStepCfg C; if (!FlacCfg(op_->imm, fmt, C)) { fail("a FLAC stream's format (rate, channels, bits) the family does not take"); return 0; } }
                if (!flacList.empty() && at < flacList.back().at + flacList.back().n) { fail("FLAC streams out of order"); return 0; }
                if (lzxOpen || e8open.open || lzmaOpen) { fail("a FLAC stream opened inside an LZX folder, an E8 frame or an LZMA stream"); return 0; }
                if (flacList.size() >= (1u << 20)) { fail("more than a million FLAC streams"); return 0; }
                flacList.push_back({at, n, op_->imm, fmt}); flacCur = (int)flacList.size() - 1;
                uint32_t r = kNoPrediction;
                if (M == kDecode) {
                    if (flacOpen) { fail("a FLAC stream opened inside another"); return 0; }
                    flacSlot = decOut->size(); flacOpen = true; record(0);     // its decision: filled at FLACEND
                    flacAvail = !noPredict && wholeContent; flacBad = false;
                    if (flacAvail) r = 1;
                } else if (M == kCode) {
                    uint32_t t; if (!Dc.get(t)) { fail("out of decisions"); return 0; }
                    if (t > 1) { fail("a FLAC stream's decision is 0 or 1"); return 0; }
                    if (t && noPredict) { fail("a plain record takes no family's frames"); return 0; }
                    flacUse = t; if (t) r = 1;
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_FLACEND: {
                if (M == kDecode) {
                    if (!flacOpen) { fail("a FLAC stream ended that was not opened"); return 0; }
                    const uint32_t t = opnd<M>(op_->v) && flacAvail && !flacBad ? 1 : 0;
                    (*decOut)[flacSlot] = t; flacOpen = false;
                    if (t) decOut->resize(flacSlot + 1);                 // the stream is the family's: nothing else of it is kept
                } else if (M == kCode) flacUse = 0;
                CHECK_NEXT(); }
            L_OP_FLACSIZE: {
                uint32_t r = kNoPrediction; const uint32_t k = c32(opnd<M>(op_->x));
                if (why) return 0;
                if ((M == kDecode && flacOpen && flacAvail && !flacBad) || (M == kCode && flacUse)) {
                    const int q = flacFrame(flacCur, k, [&](const std::vector<uint8_t> &c) { r = (uint32_t)c.size(); });
                    if (q == -2) return 0;
                    if (q == -1) { if (M == kDecode) flacBad = true; else { fail(flacWhy); return 0; } }
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_FLACEMIT: {
                const uint32_t k = c32(opnd<M>(op_->x)); uint32_t r = 0;
                if (why) return 0;
                if (M == kCode) {
                    if (!flacUse) { fail("FLACEMIT in a stream that is not the family's"); return 0; }
                    if (bn || rcOpen) { fail("FLACEMIT off a byte boundary, or inside a range-coded segment"); return 0; }
                    const int q = flacFrame(flacCur, k, [&](const std::vector<uint8_t> &c) { out->insert(out->end(), c.begin(), c.end()); }, true);
                    if (q == -2) return 0;
                    if (q == 0) { fail("no such FLAC frame"); return 0; }
                    if (q == -1) { fail(flacWhy); return 0; }
                    r = 1;
                } else if (M == kDecode && flacOpen && flacAvail && !flacBad && !(bipos & 7) && !rcOpen) {
                    const uint64_t q0 = bipos >> 3;
                    const int q = flacFrame(flacCur, k, [&](const std::vector<uint8_t> &c) {
                        r = q0 <= inn && c.size() <= inn - q0 && memcmp(in + q0, c.data(), c.size()) == 0 ? 1 : 0; });
                    if (q == -2) return 0;
                    if (q == -1) flacBad = true;
                }
                v[op_->tgt] = r; CHECK_NEXT(); }
            L_OP_OPOKE: {                                                // ISA 10, DECODE: a fixup of what was written
                const Val at = opnd<M>(op_->x), b = opnd<M>(op_->v);
                if (M != kDecode || !decodedLayer) { fail("opoke outside a DECODED layer's decode"); return 0; }
                if (at < markPlace || at >= place() || at >= X.cap) { fail("an opoke outside the bytes written since the last mark"); return 0; }
                X.w[at] = (uint8_t)b;
                CHECK_NEXT(); }
            L_OP_OCUT: {                                                 // ISA 10, DECODE: bytes written taken out again
                const Val at = opnd<M>(op_->x), n = opnd<M>(op_->v), p = place();
                if (M != kDecode || !decodedLayer) { fail("ocut outside a DECODED layer's decode"); return 0; }
                if (at < markPlace || at > p || n > p - at || p > X.cap) { fail("an ocut outside the bytes written since the last mark"); return 0; }
                fuel += p - at - n;                                      // (paid before it is done: a burst of cuts is refused at once)
                if (overBudget()) { fail("a description that works without making progress"); return 0; }
                peakPlace = std::max(peakPlace, p);
                memmove(X.w + at, X.w + at + n, (size_t)(p - at - n)); v[kRegPlace] = (p - n) & wm;
                CHECK_NEXT(); }
            L_OP_PREDICT: {
                uint32_t t[3] = {0, kNoPrediction, 0};
                if (M != kPrice && !noPredict && (M != kDecode || wholeContent)) {
                    if (op_->nb == kFamilyZlib) { if (!predictZ(opnd<M>(op_->x), opnd<M>(op_->v), opnd<M>(op_->m), op_->imm, t)) return 0; }
                    else if (!predict(opnd<M>(op_->x), opnd<M>(op_->v), opnd<M>(op_->m), op_->imm, t)) return 0;   // (positions)
                }
                v[op_->tgt] = t[0]; v[op_->tgt + 1u] = t[1]; v[op_->tgt + 2u] = t[2]; CHECK_NEXT(); }
            L_OP_BUILD: {
                const uint32_t a = c32(opnd<M>(op_->x)), n = c32(opnd<M>(op_->v)); const auto &t = arr[op_->nb];
                if ((uint64_t)a + n > t.size()) { fail("a code past its array"); return 0; }
                if (!build((int)op_->imm, t.data() + a, n)) return 0;
                CHECK_NEXT(); }
            L_OP_STA: { const Val i = opnd<M>(op_->x); auto &t = arr[op_->nb]; if (i >= t.size()) { fail("an array write out of range"); return 0; } t[i] = opnd<M>(op_->v); CHECK_NEXT(); }
            L_OP_SET: v[op_->tgt] = opnd<M>(op_->v); NEXT();
            L_OP_DEC:
                if (M == kCode) { Val x; if (!getVal(x)) { fail("out of decisions"); return 0; } v[op_->tgt] = x; }
                else if (M == kDecode) recordVal(v[op_->tgt]);
                NEXT();
            L_OP_OUTLIT: {
                const Val p = place();
                if (M == kDecode) { if (p >= X.cap) { fail("more content than expected"); return 0; } X.w[p] = (uint8_t)opnd<M>(op_->v); }
                v[kRegPlace] = (p + 1) & wm; NEXT(); }
            L_OP_OUTCOPY: {
                const Val p = place(); const uint32_t len = c32(opnd<M>(op_->x)), dist = c32(opnd<M>(op_->v));
                if (why) return 0;
                if (M == kDecode) {
                    if (!dist || dist > p) { fail("a copy from before the start"); return 0; }
                    if (p > X.cap || len > X.cap - p) { fail("more content than expected"); return 0; }
                    for (uint32_t i = 0; i < len; ++i) X.w[p + i] = X.w[p + i - dist];
                }
                v[kRegPlace] = (p + len) & wm; NEXT(); }
            L_OP_HMTF: { const Val s = opnd<M>(op_->v); if (s >= op_->nb) { fail("no such history slot"); return 0; } const Val h = v[op_->tgt + s];
                for (uint32_t j = (uint32_t)s; j > 0; --j) v[op_->tgt + j] = v[op_->tgt + j - 1];   // (s < its history: 255 at most)
                v[op_->tgt] = h; NEXT(); }
            L_OP_HPUSH: { const Val x = opnd<M>(op_->v); for (int j = op_->nb - 1; j > 0; --j) v[(size_t)(op_->tgt + j)] = v[(size_t)(op_->tgt + j - 1)]; v[op_->tgt] = x; NEXT(); }
            L_OP_JZ: if (!opnd<M>(op_->v)) ip_ = op_->target; if (why) return 0; NEXT();
            L_OP_JMP: if (why) return 0; ip_ = op_->target; NEXT();
            L_OP_CALL: if (why) return 0; if (stk.size() >= kMaxStack) { fail("calls too deep"); return 0; } stk.push_back((int)ip_); ip_ = op_->target; NEXT();
            L_OP_RET: if (why) return 0; if (stk.size() == depth0) return leave(1); ip_ = (uint32_t)stk.back(); stk.pop_back(); NEXT();
            L_OP_ASSERT: if (!opnd<M>(op_->v)) { failOp = (int)op_->orig; fail("the stream breaks a rule of its format"); return 0; } CHECK_NEXT();
            L_OP_FLUSH: if (rcGuard && rcOpen && D.coder != kRange) { fail("flush inside a range-coded segment (rcend closes one)"); return 0; }
                if (M == kCode) { if (D.coder == kRange) for (int i = 0; i < 5; ++i) rcShift(); else if (bn) bput(0, (D.coder == kBits16M ? 16 : 8) - bn); } CHECK_NEXT();
            L_OP_MARK: {
                if (why) return 0;
                if (M == kDecode) { markPlace = place(); if (place() >= stopPlace) return leave(2); }
                if (M == kCode && out && out->size() + copied >= stopAt) return leave(2);
            } NEXT();
            L_OP_END: if (why) return 0; return leave(1);
        #undef NEXT
        #undef CHECK_NEXT
        #undef VALUE
        #undef GIVE
    }

    int run(int entry, bool resume = false) { return mode == kDecode ? runT<kDecode>(entry, resume) : mode == kPrice ? runT<kPrice>(entry, resume) : runT<kCode>(entry, resume); }

    // ---- checkpoints: everything a CODE run needs to resume at a MARK
    std::vector<uint8_t> snapshot() const {
        std::vector<uint8_t> o;
        PutVar(o, (uint64_t)pc); PutVar(o, stk.size()); for (int s : stk) PutVar(o, (uint64_t)s);
        for (int i = 0; i < kRegs; ++i) PutVar(o, v[(size_t)i]);
        PutVar(o, low); PutVar(o, range); o.push_back(cache); PutVar(o, cacheSize); PutVar(o, acc); PutVar(o, (uint64_t)bn);
        for (uint16_t s : slot) PutVar(o, s);
        for (const auto &a : arr) for (const Val x : a) PutVar(o, x);
        for (int t = 0; t < D.nhuff; ++t) { PutVar(o, hlens[t].size()); o.insert(o.end(), hlens[t].begin(), hlens[t].end()); }
        if (UsesE8(D)) {                                                  // (ISA 8 only: other descriptions' records are unchanged)
            //as RUNS: frames back to back, each as long as the first (the last may be shorter), stream positions advancing
            //with them, one filesize — LZX's frames are, so a checkpoint carries a few numbers, not a table
            std::vector<std::array<uint64_t, 6>> runs;                    // at, n, cur, fs, count, the last frame's n
            for (const auto &[at, f] : X.vframes) {
                if (!runs.empty()) {
                    auto &r = runs.back(); const uint64_t end = r[0] + r[1] * (r[4] - 1) + r[5];
                    if (r[5] == r[1] && at == end && f.cur == r[2] + (end - r[0]) && f.fs == r[3] && f.n <= r[1]) { ++r[4]; r[5] = f.n; continue; }
                }
                runs.push_back({at, f.n, f.cur, f.fs, 1, f.n});
            }
            PutVar(o, runs.size());
            for (const auto &r : runs) for (uint64_t x : r) PutVar(o, x);
        }
        if (UsesLzx(D)) {                                                 // (ISA 9 only)
            PutVar(o, lzxList.size()); for (const auto &L : lzxList) { PutVar(o, L.at); PutVar(o, L.n); PutVar(o, L.e8); PutVar(o, L.knob); }
            PutVar(o, (uint64_t)(lzxCur + 1)); PutVar(o, lzxUse);
        }
        if (UsesRcSegments(D)) PutVar(o, rcOpen ? 1 : 0);                 // (ISA 10 only)
        if (UsesLzma(D)) {                                                // the stream at hand only: streams are apart
            const bool Has = lzmaCur >= 0;
            PutVar(o, Has ? 1 : 0);
            if (Has) { const LzmaRef &L = lzmaList[(size_t)lzmaCur]; PutVar(o, L.at); PutVar(o, L.n); PutVar(o, L.knob); }
            PutVar(o, lzmaUse);
        }
        if (UsesFlac(D)) {                                                // the stream at hand only: streams are apart
            const bool Has = flacCur >= 0;
            PutVar(o, Has ? 1 : 0);
            if (Has) { const FlacRef &L = flacList[(size_t)flacCur]; PutVar(o, L.at); PutVar(o, L.n); PutVar(o, L.knob); PutVar(o, L.fmt); }
            PutVar(o, flacUse);
        }
        return o;
    }
    //a DECODE machine's state (a DECODED layer's checkpoint): its snapshot and where its decoder stands in the stream
    std::vector<uint8_t> decodeSnapshot() const {
        const auto sn = snapshot();
        std::vector<uint8_t> o; PutVar(o, sn.size()); o.insert(o.end(), sn.begin(), sn.end());
        PutVar(o, bipos); PutVar(o, ip); PutVar(o, code); PutVar(o, wb); PutVar(o, bytesMode ? 1 : 0); PutVar(o, markPlace);
        return o;
    }
    bool decodeRestore(const uint8_t *p, size_t n) {
        Rd r{p, n}; const uint64_t sn = r.var();
        if (r.bad || sn > n - r.at) return fail("a malformed checkpoint");
        const size_t at = r.at;
        if (!restore(p + at, (size_t)sn)) return false;
        Rd q{p + at + sn, n - at - (size_t)sn};
        bipos = q.var(); ip = (size_t)q.var(); const uint64_t c = q.var(); wb = q.var(); const uint64_t bm = q.var(); markPlace = q.var();
        //(a checkpoint is at a MARK: markPlace is place; a range decoder may have read a few bytes past the stream's end)
        if (q.bad || q.at != q.n || c > 0xFFFFFFFFu || bm > 1 || ip > inn + 16 || bipos > ((uint64_t)inn + 16) * 8 || wb > bipos || markPlace != place()) return fail("a malformed checkpoint");
        code = (uint32_t)c; bytesMode = bm == 1;
        return true;
    }
    bool restore(const uint8_t *p, size_t n) {
        Rd r{p, n};
        pc = (int)r.var(); const uint64_t ns = r.var(); if (r.bad || ns > kMaxStack || (uint64_t)pc >= D.ops.size()) return fail("a malformed checkpoint");
        stk.resize((size_t)ns); for (auto &s : stk) { s = (int)r.var(); if ((uint64_t)s >= D.ops.size()) return fail("a malformed checkpoint"); }
        for (int i = 0; i < kRegs; ++i) { const uint64_t x = r.var(); if (x > wm) return fail("a malformed checkpoint"); v[(size_t)i] = x; }
        low = r.var(); range = (uint32_t)r.var(); cache = r.u8(); cacheSize = r.var(); acc = r.var(); bn = (int)r.var();
        for (auto &s : slot) { const uint64_t x = r.var(); if (!x || x >= 2048) return fail("a malformed checkpoint"); s = (uint16_t)x; }
        for (auto &a : arr) for (auto &x : a) { x = r.var(); if (x > wm) return fail("a malformed checkpoint"); }
        for (int t = 0; t < D.nhuff; ++t) {
            const uint64_t k = r.var(); if (r.bad || k > kMaxSym || r.at + k > n) return fail("a malformed checkpoint");
            std::vector<uint32_t> l(p + r.at, p + r.at + k); r.at += (size_t)k;
            if (k && !build(t, l.data(), (uint32_t)k)) return false;
            if (!k) hf[t].nsym = 0;
        }
        X.vframes.clear(); X.wAt = UINT64_MAX; X.wEnd = 0; X.wcur = nullptr; X.wcache.clear(); X.wbytes = 0;
        if (UsesE8(D)) {
            const uint64_t nr = r.var(); if (r.bad || nr > 4096) return fail("a malformed checkpoint");
            uint64_t end = 0, frames = 0;
            for (uint64_t k = 0; k < nr; ++k) {
                const uint64_t at = r.var(), fn = r.var(), cur = r.var(), fs = r.var(), count = r.var(), last = r.var();
                if (r.bad || !fn || fn > (1u << 20) || !last || last > fn || !count || (frames += count) > 4096 || at < end ||
                    at > MaxContent(D) || at + fn * (count - 1) + last > MaxContent(D) || cur + fn * (count - 1) + last > (1ull << 32) || fs > 0x7FFFFFFFu) return fail("a malformed checkpoint");
                for (uint64_t j = 0; j < count; ++j)
                    X.vframes[at + j * fn] = {(uint32_t)(j + 1 == count ? last : fn), (uint32_t)(cur + j * fn), (uint32_t)fs};
                end = at + fn * (count - 1) + last;
            }
        }
        lzxList.clear(); lzxCur = -1; lzxUse = 0;
        if (UsesLzx(D)) {
            const uint64_t nl = r.var(); if (r.bad || nl > 4096) return fail("a malformed checkpoint");
            uint64_t end = 0;
            for (uint64_t k = 0; k < nl; ++k) {
                const uint64_t at = r.var(), ln = r.var(), e8 = r.var(), kn = r.var();
                if (r.bad || !ln || ln > 0xFFFFFFFFu || at > MaxContent(D) || at < end || at + ln > MaxContent(D) || e8 > 0xFFFFFFFFu || kn > 0xFFFFFFFFu || !LzxKnob((uint32_t)kn)) return fail("a malformed checkpoint");
                lzxList.push_back({at, ln, (uint32_t)e8, (uint32_t)kn}); end = at + ln;
            }
            const uint64_t cur = r.var(), use = r.var();
            if (r.bad || cur > nl || use > 1) return fail("a malformed checkpoint");
            lzxCur = (int)cur - 1; lzxUse = (uint32_t)use;
        }
        if (UsesRcSegments(D)) { const uint64_t o = r.var(); if (r.bad || o > 1) return fail("a malformed checkpoint"); rcOpen = o == 1; }
        if (UsesLzma(D)) {
            lzmaList.clear(); lzmaCur = -1;
            const uint64_t has = r.var(); if (r.bad || has > 1) return fail("a malformed checkpoint");
            if (has) {
                const uint64_t at = r.var(), ln = r.var(), kn = r.var();
                if (r.bad || !ln || at > MaxContent(D) || ln > MaxContent(D) - at || kn > 0xFFFFFFFFu || !LzmaKnob((uint32_t)kn)) return fail("a malformed checkpoint");
                lzmaList.push_back({at, ln, (uint32_t)kn}); lzmaCur = 0;
            }
            const uint64_t use = r.var(); if (r.bad || use > 1) return fail("a malformed checkpoint");
            lzmaUse = (uint32_t)use;
        }
        if (UsesFlac(D)) {
            flacList.clear(); flacCur = -1;
            const uint64_t has = r.var(); if (r.bad || has > 1) return fail("a malformed checkpoint");
            if (has) {
                const uint64_t at = r.var(), ln = r.var(), kn = r.var(), fm = r.var();
                FlacStepCfg C;
                if (r.bad || !ln || at > MaxContent(D) || ln > MaxContent(D) - at || kn > 0xFFFFFFFFu || !FlacCfg((uint32_t)kn, fm, C)) return fail("a malformed checkpoint");
                flacList.push_back({at, ln, (uint32_t)kn, fm}); flacCur = 0;
            }
            const uint64_t use = r.var(); if (r.bad || use > 1) return fail("a malformed checkpoint");
            flacUse = (uint32_t)use;
        }
        if (r.bad || r.at != n || bn < 0 || bn > (D.coder == kBits16M ? 15 : 7) || cacheSize > maxCache) return fail("a malformed checkpoint");
        return true;
    }
};

bool Unzstd(const std::vector<uint8_t> &z, std::vector<uint8_t> &o) {
    const unsigned long long n = ZSTD_getFrameContentSize(z.data(), z.size());
    if (n == ZSTD_CONTENTSIZE_ERROR || n == ZSTD_CONTENTSIZE_UNKNOWN || n > (256ull << 20)) return false;
    o.resize((size_t)n); return ZSTD_decompress(o.data(), o.size(), z.data(), z.size()) == n;
}
std::vector<uint8_t> Zstd(const std::vector<uint8_t> &x) {
    std::vector<uint8_t> z(ZSTD_compressBound(x.size())); z.resize(ZSTD_compress(z.data(), z.size(), x.data(), x.size(), 9)); return z;
}

} // namespace

// ================================================================================================ mint
uint64_t SuggestedSpacing(const Description &D, uint64_t Shipped, bool Plain) {
    // a PREDICTED record is for keeping and sending, not reading (a machine reads its plain twin): a checkpoint every 8 MiB
    // shipped, so each segment is about one family block (segments decode in parallel, one parse per block) and the
    // record is decisions, not snapshots
    if (!Plain && UsesPrediction(D)) return 8u << 20;
    // SPEED FIRST (USER 2026-11-26): segments decode in parallel and a random read starts at most one segment back, so
    // adaptive coders checkpoint every 512 KiB shipped (a snapshot is ~10 KB of slots: ~2% of a big record) and a small
    // stream still splits into ~32 segments, down to 64 KiB
    const uint64_t most = D.nslots ? (512u << 10) : (64u << 10), least = D.nslots ? (64u << 10) : (16u << 10);
    if (!Shipped) return most;
    return std::max<uint64_t>(least, std::min<uint64_t>(most, Shipped / 32));     // ~32 segments, within the class's bounds
}

// Record: "VGCR" (plain) or "VGCQ" (it takes predictions: a run needs the description's families) | varint shipped size |
// varint total decisions | varint checkpoints | (ISA 10, a description reading side inputs: varint SIDES - 1, then per
// side input its varint length and varint FNV-1a 64: read against other sides, the record is refused) | per checkpoint: varint shipped offset, varint decisions before it, varint
// payload length (VGCQ: then a varint, the FNV-1a 64 of the segment's shipped bytes: a family that predicts otherwise
// than at the mint, another reader's or a hostile record's, is refused per segment, never served) | payloads. A payload
// is one zstd frame: varint snapshot length, snapshot, varint decision count, the segment's decisions as varints.
bool UsesPrediction(const Description &D) { for (const Op &o : D.ops) if (o.op == OP_PREDICT || o.op == OP_NEAREST || o.op == OP_LZXFOLDER || o.op == OP_LZMAOPEN || o.op == OP_FLACOPEN) return true; return false; }
bool FlacKnob(uint32_t K) { FlacStepCfg C; return FlacCfg(K, 44100u | (1ull << 20) | (15ull << 23), C); }        // (its settings, under CD audio's format)
bool UsesFlacFamily(const Description &D) { return UsesFlac(D); }
bool FlacFamilyHere() { return FlacStepMachine() != 0; }
bool FlacFormat(uint64_t F) { FlacStepCfg C; return FlacCfg(5u | (4096u << 13), F, C); }
bool LzmaKnob(uint32_t K) {
    const uint32_t dp = K & 63, lc = (K >> 6) & 15, lp = (K >> 10) & 7, pb = (K >> 13) & 7, fb = (K >> 16) & 511, hb = ((K >> 27) & 3) + 2, sdk = K >> 29;
    //(dictionary property at most 30: 128 MiB, an encoder of ~1.3 GiB; LZMA2 takes lc + lp <= 4)
    return dp <= 30 && lc + lp <= 4 && pb <= 4 && fb >= 5 && fb <= 273 && hb <= 4 && sdk == 0;
}
// The work a family's parse may take a byte: LZ4HC 128 (real archives take 4, 73 at worst); zlib twice its chain length and
// a little (zlib itself walks up to its chain at a search, about twice a byte: level 9 takes thousands on degenerate data)
uint64_t WorkPerByte(uint8_t Family, uint32_t Knob) {
    static const uint32_t kChain[10] = {0, 4, 8, 32, 16, 32, 128, 256, 1024, 4096};
    if (Family == kFamilyZlib) return 2ull * kChain[(Knob & 0xFF) < 10 ? (Knob & 0xFF) : 9] + 64;
    return 128;
}
uint64_t MaxWorkPerByte(const Description &D) { uint64_t w = 128; for (const Op &o : D.ops) if (o.op == OP_PREDICT) w = std::max(w, WorkPerByte(o.nb, o.imm)); return w; }
namespace {
// Side inputs held by every coded stream of the process, together: at most 1 GiB (Need: charge it; Release: give it back).
bool SideBudget(uint64_t Need, uint64_t Release = 0) {
    static std::atomic<uint64_t> Held{ 0 };
    if (Release) { Held -= Release; return true; }
    uint64_t H = Held.load();
    do { if (Need > (1ull << 30) - std::min<uint64_t>(H, 1ull << 30)) return false; } while (!Held.compare_exchange_weak(H, H + Need));
    return true;
}
}
namespace {
// Encoders the LZMA family keeps live in the process, together: at most 3 GiB (an estimate: ~10 bytes a dictionary byte)
bool EncoderBudget(uint64_t Need, uint64_t Release) {
    static std::atomic<uint64_t> Held{ 0 };
    if (Release) { Held -= Release; return true; }
    uint64_t H = Held.load();
    do { if (Need > (3ull << 30) - std::min<uint64_t>(H, 3ull << 30)) return false; } while (!Held.compare_exchange_weak(H, H + Need));
    return true;
}
}
namespace { uint64_t SegmentHash(const uint8_t *p, size_t n, uint64_t h = 1469598103934665603ull) { for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; } return h; } }

//The content a codec's description may make: 4 GiB at WIDTH 32 (its registers), 1 TiB at WIDTH 64
uint64_t MaxContent(const Description &D) { return D.width == 64 ? (1ull << 40) : 0xFFFFFFFFull; }
void SetMintScratch(const std::string &Dir) { gScratch = Dir; }
void DebugMintDecisionsFirst(size_t N) { gDecFirst = N ? N : (size_t)1 << 26; }
bool DebugMintUsedFile() { return gDecUsedFile; }
std::string MintScratch() { return gScratch; }

bool MintInto(const Description &D, const uint8_t *Shipped, size_t N, size_t ContentSize, uint8_t *Buf, size_t ContentCap, uint64_t Spacing,
              size_t &ContentLen, std::vector<uint8_t> &Record, std::string &Err, bool Predict, const std::vector<Side> &Sides) {
    if (D.view) { Err = "a VIEW lists files; it codes no stream"; return false; }
    if (D.sides > 1 && Sides.size() < (size_t)D.sides - 1u) { Err = "the description reads " + std::to_string(D.sides - 1) + " side input(s) the mint was not given"; return false; }
    //SWAP16: the machine works on the stream as its coder reads it; side 0 stays the shipped bytes
    const uint8_t *const Original = Shipped;
    std::vector<uint8_t> Swapped;
    if (!D.swap16.empty()) { Swapped.assign(Shipped, Shipped + N); SwapPairs(D, Swapped.data(), 0, N, N); Shipped = Swapped.data(); }
    if (ContentCap > MaxContent(D) || ContentSize > ContentCap) { Err = D.width == 64 ? "content over 1 TiB is not supported" : "content over 4 GiB needs WIDTH 64"; return false; }
    Spec S(D);
    if (!S.ok) { Err = "a description too complex to run"; return false; }
    bool predicted = Predict && UsesPrediction(D);
    DecList dec;
    dec.toFile();
    std::vector<std::pair<uint64_t, ViewFrame>> e8first;                 // the first pass's translated frames (LZX family input)
    std::shared_ptr<PredictCache::LzxFamily> lzx2;
    std::shared_ptr<PredictCache::LzmaFamily> lzma2;
    std::shared_ptr<PredictCache::FlacFamily> flac2;
    // DECODE, plain: the content, and the decisions as the stream has them
    // (predicted: DECODE again over the whole content, every token checked against the family's)
    for (int pass = 0; pass < (predicted ? 2 : 1); ++pass) {
        dec.clear(); dec.setDiscard(predicted && pass == 0);          // (a first pass a second remakes keeps nothing)
        Machine m(D, S, kDecode); m.in = Shipped; m.inn = N; m.X.w = Buf; m.decOut = &dec; m.e8prev = pass ? &e8first : nullptr; m.sides = &Sides; m.side0 = Original;
        m.X.cap = pass ? ContentLen : ContentSize ? ContentSize : ContentCap; m.noPredict = !pass; m.wholeContent = pass == 1;
        if (pass) { m.pcache = std::make_shared<PredictCache>(); m.pcache->streamBudget = MaxWorkPerByte(D) * ((uint64_t)N + ContentLen + 2 * kLz4hcMaxBlock); }
        if (D.coder == kRange) { m.ip = 1; for (int i = 0; i < 4; ++i) m.code = (m.code << 8) | m.inByte(); }
        const int Ran = m.run(D.entryStream);
        if (Ran != 1 && dec.overflowed()) { Err = dec.fullWhy().empty() ? std::string("no room for the mint's decisions") : dec.fullWhy(); return false; }   // (this machine's room: tried again)
        if (Ran != 1) { Err = std::string("decode: ") + (m.why ? m.why : "refused") + (m.failOp >= 0 ? " (op " + std::to_string(m.failOp) + ", content place " + std::to_string(m.place()) + ")" : std::string()); return false; }
        if (m.e8open.open) { Err = "decode: an E8 frame left open"; return false; }
        //(the LZX family's work so far: the coding goes on from it, when it read what a reader will: the second decode's E8
        //frames are the first's, so the real bytes it compressed are the content's)
        if (pass && m.pcache) {
            bool same = m.e8done.size() == e8first.size();
            for (size_t q = 0; same && q < e8first.size(); ++q) {
                const auto &a = e8first[q], &b = m.e8done[q];
                same = a.first == b.first && a.second.n == b.second.n && a.second.cur == b.second.cur && a.second.fs == b.second.fs; }
            if (same) lzx2 = m.pcache->lzx;
            lzma2 = m.pcache->lzma; flac2 = m.pcache->flac;                                       // (the LZMA family encodes the real bytes: no E8 with it)
        }
        if (pass + 1 == (predicted ? 2 : 1)) m.e8finish();               // after the LAST decode only (a second one reads
        else { e8first = std::move(m.e8done); m.e8done.clear(); }        // ahead what the encoder saw): the real bytes
        if (ContentSize && m.place() != ContentSize) { Err = "decode: the content is not the size expected"; return false; }
        if (pass && m.place() != ContentLen) { Err = "decode: the content is not the size expected"; return false; }
        if (m.place() > ContentCap) { Err = "decode: content past its buffer"; return false; }
        ContentLen = m.place();
        if (dec.overflowed()) { Err = dec.fullWhy().empty() ? std::string("no room for the mint's decisions") : dec.fullWhy(); return false; }
        if (pass && !m.predictedAny) predicted = false;   // nothing the family made (an archive of stored members): a plain record
    }
    // code it back, taking checkpoints at MARKs every Spacing shipped bytes; what it codes is compared and dropped segment by
    // segment (`copied` counts what is out and gone), so a stream of gigabytes needs no second copy of itself
    std::vector<uint8_t> out; out.reserve((size_t)std::min<uint64_t>(N + 64, Spacing * 2 + (1u << 20)));
    struct C { uint64_t out, dec; std::vector<uint8_t> snap; };
    std::vector<C> cks;
    Machine m(D, S, kCode); m.out = &out; m.X.mem = Buf; m.X.size = ContentLen; m.Dc.setMem(dec.data(), dec.size()); m.Dc.total = dec.size(); m.sides = &Sides;
    m.noPredict = !predicted; m.pc = D.entryStream;
    const uint64_t streamBudget = MaxWorkPerByte(D) * ((uint64_t)N + ContentLen + 2 * kLz4hcMaxBlock);   // what a reader will allow the stream
    m.pcache = std::make_shared<PredictCache>(); m.pcache->streamBudget = streamBudget;
    if (predicted && lzx2) { m.pcache->lzx = lzx2; m.pcache->steps = lzx2->paid; }   // (its work paid as the decode paid it)
    if (predicted && lzma2) m.pcache->lzma = lzma2;                       // (its streams made once: the coding reads them)
    if (predicted && flac2) m.pcache->flac = flac2;                       // (its frames made once)
    cks.push_back({0, 0, m.snapshot()});
    for (bool first = true;; first = false) {
        m.stopAt = cks.back().out + Spacing;                 // from the LAST checkpoint: a long run (one token) does not leave a burst of tiny segments behind it
        const int r = m.run(D.entryStream, !first);
        if (r == 0) { Err = std::string("code: ") + (m.why ? m.why : "refused"); return false; }
        if (m.copied + out.size() > N || (!out.empty() && memcmp(out.data(), Shipped + m.copied, out.size()) != 0)) {
            //where: the first byte that differs (or the stream's end), and what was coded there, for the description's author
            size_t i = 0; const size_t lim = (size_t)std::min<uint64_t>(out.size(), N - std::min<uint64_t>(N, m.copied));
            while (i < lim && out[i] == Shipped[m.copied + i]) ++i;
            Err = "the stream does not code back to its own bytes (first at byte " + std::to_string(m.copied + i) + (i < lim ? ": coded " + std::to_string(out[i]) + ", shipped " + std::to_string(Shipped[m.copied + i]) : std::string(": past the stream's end")) + ")";
            return false; }
        m.copied += out.size(); out.clear();
        if (r == 1) break;
        m.e8prune();                                                      // (as a reader restored here: what the checkpoint carries)
        cks.push_back({m.copied, m.Dc.consumed(), m.snapshot()});
        //from here on, as a reader restored at this checkpoint runs: its own parse budget and no parse at hand (a record
        //no reader could read is refused here, never minted)
        m.prog0 = m.progress(); m.fuelBase = m.fuel + m.X.work; m.psteps = 0; m.pseqs.reset(); m.zCatchUp = false; m.zCaught = 0; m.zown.clear();
        m.nidx = Machine::NIdx();                                         // (a reader restored here builds its own NEAREST index)
        {   //a fresh parse cache (a reader there has none at hand), the stream's account carried over
            auto fresh = std::make_shared<PredictCache>(); fresh->steps = m.pcache->steps.load(); fresh->streamBudget = streamBudget;
            { std::lock_guard<std::mutex> l(m.pcache->mu); fresh->charged = m.pcache->charged; fresh->zfurthest = m.pcache->zfurthest; fresh->lzx = m.pcache->lzx; fresh->lzma = m.pcache->lzma; fresh->flac = m.pcache->flac; }
            m.pcache = std::move(fresh); }
    }
    if (m.copied != N) { Err = "the stream does not code back to its own bytes"; return false; }
    if (m.Dc.consumed() != dec.size()) { Err = "decisions left over"; return false; }
    // the record
    std::vector<std::vector<uint8_t>> pay;
    for (size_t k = 0; k < cks.size(); ++k) {
        std::vector<uint8_t> p; PutVar(p, cks[k].snap.size()); p.insert(p.end(), cks[k].snap.begin(), cks[k].snap.end());
        const uint64_t e = k + 1 < cks.size() ? cks[k + 1].dec : dec.size();
        PutVar(p, e - cks[k].dec); for (uint64_t i = cks[k].dec; i < e; ++i) PutVar(p, dec[(size_t)i]);
        pay.push_back(Zstd(p));
    }
    Record = {'V', 'G', 'C', (uint8_t)(predicted ? 'Q' : 'R')}; PutVar(Record, N); PutVar(Record, dec.size()); PutVar(Record, cks.size());
    if (D.sides > 1) {                                    // the side inputs it was minted with: a record reads against those only
        PutVar(Record, (uint64_t)D.sides - 1u);
        for (size_t k = 0; k + 1 < D.sides; ++k) { PutVar(Record, Sides[k].n); PutVar(Record, SegmentHash(Sides[k].p, (size_t)Sides[k].n)); }
    }
    for (size_t k = 0; k < cks.size(); ++k) {
        PutVar(Record, cks[k].out); PutVar(Record, cks[k].dec); PutVar(Record, pay[k].size());
        if (predicted) { const uint64_t e = k + 1 < cks.size() ? cks[k + 1].out : N; PutVar(Record, SegmentHash(Shipped + cks[k].out, (size_t)(e - cks[k].out))); }
    }
    for (const auto &p : pay) Record.insert(Record.end(), p.begin(), p.end());
    return true;
}

bool Mint(const Description &D, const uint8_t *Shipped, size_t N, size_t ContentSize, size_t ContentCap, uint64_t Spacing,
          std::vector<uint8_t> &Content, std::vector<uint8_t> &Record, std::string &Err, bool Predict, const std::vector<Side> &Sides) {
    if (ContentCap > MaxContent(D) || ContentSize > ContentCap) { Err = D.width == 64 ? "content over 1 TiB is not supported" : "content over 4 GiB needs WIDTH 64"; return false; }
    Content.assign(ContentCap, 0); size_t len = 0;
    if (!MintInto(D, Shipped, N, ContentSize, Content.data(), ContentCap, Spacing, len, Record, Err, Predict, Sides)) return false;
    Content.resize(len); return true;
}

// ================================================================================================ the read side
namespace {
// A paused CODE run and what it produced since `base`: the next read that continues where this one stopped continues
// the run instead of replaying from a checkpoint. RAM only, one per source.
// A decoded segment: its generated bytes and its copy runs (axiom 10), `len` output bytes in all.
struct Seg { std::vector<uint8_t> pool; std::vector<CopyRun> runs; uint64_t len = 0; };
// One part of a read: `n` bytes for `dst`, from the pool (`mem`) or handed down to the content at `from`.
struct Piece { uint8_t *dst; const uint8_t *mem; uint64_t from; size_t n; };

struct Cursor { std::vector<uint8_t> out; uint64_t base = 0; size_t seg = 0; bool done = false; std::unique_ptr<Machine> m; };

// One pool of decoding threads for every coded stream of the process (a mount serves many): jobs hold their stream
// weakly, so a stream that goes away drops its queued segments.
class Pool {
public:
    // never destroyed: workers outlive static teardown. Made again in a process forked from the one that made it (fuse's
    // daemonize forks after the mount's tree was built, which reads coded layers): a fork keeps no thread but its own
    static Pool &Get() {
        static std::mutex GM; static Pool *P = nullptr; static pid_t Owner = 0;
        std::lock_guard<std::mutex> g(GM);
        if (!P || Owner != getpid()) { P = new Pool(); Owner = getpid(); }
        return *P;
    }
    size_t size() const { return W; }
    // Before a fork: the jobs not started are dropped (their segments stay asked for, so a reader decodes them itself),
    // and the ones underway are let finish, so the fork inherits no segment marked as being decoded by a thread it will
    // not have, and no lock a worker holds.
    // (a job underway may ask for more while it finishes: emptied again until none is underway, checked under Mu, which
    // is where a worker takes one)
    void Quiesce() {
        for (;;) {
            { std::lock_guard<std::mutex> g(Mu); std::priority_queue<Job>().swap(Q); if (Active.load() == 0) return; }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    // LOWER LAYERS FIRST: a segment of a layer waits on segments of the layer below it, so a worker that takes an upper
    // job before the lower ones it needs only blocks; jobs run by depth (0: over plain content), then in the order asked
    void Post(uint32_t Depth, std::function<void()> F) { { std::lock_guard<std::mutex> g(Mu); Q.push(Job{Depth, ++Seq, std::move(F)}); } Cv.notify_one(); }
private:
    // half the machine's threads, 2 to 8 (a game is running too); VGFS_CODING_THREADS overrides (benchmarks, a Deck's 4)
    static size_t Workers() { if (const char *e = std::getenv("VGFS_CODING_THREADS")) { const long n = std::atol(e); if (n >= 1 && n <= 64) return (size_t)n; }
        return std::max<size_t>(2, std::min<size_t>(8, std::thread::hardware_concurrency() / 2)); }
    Pool() : W(Workers()) {
        for (size_t i = 0; i < W; ++i) std::thread([this] { for (;;) { std::function<void()> F;
            { std::unique_lock<std::mutex> l(Mu); Cv.wait(l, [this] { return !Q.empty(); }); F = std::move(const_cast<Job &>(Q.top()).F); Q.pop(); ++Active; }
            F(); --Active; } }).detach();
    }
    struct Job { uint32_t depth; uint64_t seq; std::function<void()> F;
        bool operator<(const Job &o) const { return depth != o.depth ? depth > o.depth : seq > o.seq; } };   // top: least depth, first asked
    size_t W; std::mutex Mu; std::condition_variable Cv; std::priority_queue<Job> Q; uint64_t Seq = 0;
    std::atomic<int> Active{0};                                         // jobs underway
};
} // namespace

void QuiesceForFork() { Pool::Get().Quiesce(); }

struct CodedByteSource::Impl : std::enable_shared_from_this<CodedByteSource::Impl> {
    Description D; std::unique_ptr<Spec> S; uint64_t total = 0, payloadAt = 0, size = 0;
    std::vector<std::vector<uint8_t>> sideBytes; std::vector<Side> sides;   // ISA 10: the side inputs 1.., held whole
    uint64_t sideHeld = 0;                                                  // their bytes, charged to the process's budget
    ~Impl() { if (sideHeld) SideBudget(0, sideHeld); }
    std::vector<Ck> cks; std::shared_ptr<ByteSource> rec, content;
    std::mutex mu;
    struct Waiters { std::condition_variable cv; int n = 0; };
    std::map<size_t, Waiters> waits;                                        // readers waiting on a segment being decoded: only they are woken
    std::map<size_t, std::shared_ptr<const Seg>> segs;                      // decoded segments, shared by every reader
    std::map<size_t, uint64_t> used; uint64_t clock = 0;                    // when each was last read (least recently used goes)
    uint64_t ends[8] = {0}; int nend = 0;                                   // where recent reads ended (readers going front to back)
    std::atomic<uint64_t> decodes{0}, generated{0};
    std::set<size_t> queued, running, bad;                                  // asked of the pool, not started; being decoded; failed
    bool dropOnWake = false;                                                // (tests) the next woken reader loses its segment
    uint32_t depth = 0;                                                     // coded layers under this one (the pool runs lower ones first)
    bool predicted = false;                                                 // a VGCQ record: its runs take the families' predictions
    std::shared_ptr<PredictCache> pcache = std::make_shared<PredictCache>();
    std::shared_ptr<BehindCache> behind;                                    // what its segments read behind their place, shared

    uint64_t segEnd(size_t k) const { return k + 1 < cks.size() ? cks[k + 1].out : size; }
    size_t segOf(uint64_t off) const { size_t lo = 0, hi = cks.size(); while (hi - lo > 1) { const size_t m = (lo + hi) / 2; if (cks[m].out <= off) lo = m; else hi = m; } return lo; }
    bool payload(size_t j, std::vector<uint8_t> &p) const {
        std::vector<uint8_t> z((size_t)cks[j].recLen);
        return rec->preadAll(z.data(), z.size(), payloadAt + cks[j].rec) && Unzstd(z, p);
    }
    // segment j's decisions, from its payload q after the snapshot (at `at`)
    bool chunk(size_t j, const std::vector<uint8_t> &q, size_t at, std::vector<uint32_t> &c, uint64_t &base) const {
        Rd r{q.data(), q.size()}; r.at = at; const uint64_t n = r.var(); if (r.bad || n > q.size() - r.at) return false;
        c.resize((size_t)n); for (auto &x : c) x = (uint32_t)r.var();
        base = cks[j].dec; return !r.bad && r.at == q.size() && base + n == (j + 1 < cks.size() ? cks[j + 1].dec : total);
    }
    // a machine paused at checkpoint k, its decisions loading segment by segment as the run reaches them
    std::unique_ptr<Cursor> start(size_t k) {
        std::vector<uint8_t> p; if (!payload(k, p)) return nullptr;
        Rd r{p.data(), p.size()}; const uint64_t sn = r.var(); if (r.bad || r.at + sn > p.size()) return nullptr;
        auto c = std::make_unique<Cursor>(); c->base = cks[k].out; c->seg = k;
        c->m = std::make_unique<Machine>(D, *S, kCode); Machine &m = *c->m; m.sides = &sides; m.out = &c->out; m.maxCache = size + 1; m.outBase = cks[k].out;
        if (!m.restore(p.data() + r.at, (size_t)sn)) return nullptr;
        m.X.src = content.get(); m.X.size = content->size(); m.X.window = D.window;
        m.X.behind = behind.get();
        m.noPredict = !predicted; m.pcache = pcache; m.prog0 = m.progress();
        if (!chunk(k, p, r.at + (size_t)sn, m.Dc.chunk, m.Dc.base)) return nullptr;
        m.Dc.setChunk(); m.Dc.total = total;
        Cursor *cp = c.get();
        m.Dc.next = [this, cp](std::vector<uint32_t> &ch, uint64_t &base) {
            if (cp->seg + 1 >= cks.size()) return false;
            std::vector<uint8_t> q; if (!payload(++cp->seg, q)) return false;
            Rd rr{q.data(), q.size()}; const uint64_t s2 = rr.var(); if (rr.bad || rr.at + s2 > q.size()) return false;
            return chunk(cp->seg, q, rr.at + (size_t)s2, ch, base);
        };
        return c;
    }
    // decode segment k whole: exactly the bytes between its checkpoint and the next (both taken at the same MARKs)
    //why the last segment that failed did (a reader's, a log's): under mu
    std::string lastWhy;
    void failed(size_t k, const std::string &Why) { std::lock_guard<std::mutex> g(mu); lastWhy = "segment " + std::to_string(k) + " (from byte " + std::to_string(cks[k].out) + "): " + Why; }
    std::shared_ptr<const Seg> decode(size_t k) {
        auto c = start(k); if (!c) { failed(k, "its checkpoint does not restore (or its record does not read)"); return nullptr; }
        auto g = std::make_shared<Seg>(); Machine &m = *c->m; m.runs = &g->runs;
        const uint64_t len = segEnd(k) - cks[k].out;
        m.stopAt = k + 1 < cks.size() ? len : UINT64_MAX;
        const int res = m.run(D.entryStream, true);
        if (res == 0 || m.X.err || c->out.size() + m.copied < len) {
            failed(k, res == 0 ? std::string(m.why ? m.why : "refused") : m.X.err ? std::string("the content does not read") : std::string("it ends short of the next checkpoint"));
            return nullptr; }
        // exactly `len` bytes: a run (or generated bytes) past the segment's end belong to the next one
        uint64_t kept = 0; auto &R = g->runs;
        while (!R.empty() && R.back().at >= len) R.pop_back();
        if (!R.empty() && R.back().at + R.back().n > len) R.back().n = (uint32_t)(len - R.back().at);
        for (const auto &r : R) kept += r.n;
        c->out.resize((size_t)(len - kept)); g->pool = std::move(c->out); g->len = len;
        if (predicted) {                                                  // the segment's bytes, against the mint's
            uint64_t h = 1469598103934665603ull, pos = 0, pool = 0; std::vector<uint8_t> b;
            for (const auto &r : g->runs) {
                h = SegmentHash(g->pool.data() + pool, (size_t)(r.at - pos), h); pool += r.at - pos;
                b.resize(r.n); if (!content->preadAll(b.data(), b.size(), r.from)) { failed(k, "the content does not read"); return nullptr; }
                h = SegmentHash(b.data(), b.size(), h); pos = r.at + r.n;
            }
            h = SegmentHash(g->pool.data() + pool, g->pool.size() - pool, h);
            if (h != cks[k].hash) { failed(k, "its bytes are not the mint's (a family made other bytes here)"); return nullptr; }
        }
        return g;
    }
    // the pieces of [from, from+n) of segment g, for dst (caller holds a reference to g while they are used)
    static void pieces(const Seg &g, uint64_t from, size_t n, uint8_t *dst, std::vector<Piece> &P) {
        const uint64_t end = from + n; uint64_t pos = from;
        auto it = std::partition_point(g.runs.begin(), g.runs.end(), [&](const CopyRun &r) { return r.at + r.n <= pos; });
        while (pos < end) {
            if (it != g.runs.end() && it->at <= pos) {                       // inside a copy run: handed down
                const uint64_t m = std::min<uint64_t>(end, it->at + it->n) - pos;
                P.push_back({dst + (pos - from), nullptr, it->from + (pos - it->at), (size_t)m}); pos += m; ++it; continue;
            }
            const uint64_t stop = it == g.runs.end() ? end : std::min<uint64_t>(end, it->at);   // generated bytes up to the next run
            const uint64_t at = it == g.runs.end() ? g.pool.size() - (g.len - pos) : it->pool - (it->at - pos);
            P.push_back({dst + (pos - from), g.pool.data() + at, 0, (size_t)(stop - pos)}); pos = stop;
        }
    }
    // decode segment k in this thread (caller holds mu through `l`, which is released while decoding)
    void run(size_t k, std::unique_lock<std::mutex> &l) {
        queued.erase(k); running.insert(k);
        l.unlock(); auto out = decode(k); ++decodes; l.lock();
        running.erase(k);
        if (out) { generated += out->pool.size(); segs[k] = std::move(out); used[k] = ++clock; } else bad.insert(k);
        const size_t cap = 4 * Pool::Get().size() + 8;                       // keep a few: the least recently read go
        while (segs.size() > cap) {
            size_t victim = SIZE_MAX; uint64_t oldest = UINT64_MAX;
            //never one a reader is waiting for: it was decoded for that reader, who has not taken it yet
            for (const auto &[j, t] : used) if (t < oldest && j != k && !waits.count(j)) { oldest = t; victim = j; }
            if (victim == SIZE_MAX) break;
            segs.erase(victim); used.erase(victim);
        }
        if (auto w = waits.find(k); w != waits.end()) w->second.cv.notify_all();
    }
    // ask the pool for segments [from, to) not decoded, queued or underway (caller holds mu)
    void ahead(size_t from, size_t to) {
        to = std::min(to, cks.size());
        for (size_t k = from; k < to; ++k) {
            if (segs.count(k) || queued.count(k) || running.count(k) || bad.count(k)) continue;
            queued.insert(k);
            std::weak_ptr<Impl> w = shared_from_this();
            Pool::Get().Post(depth, [w, k] {
                auto self = w.lock(); if (!self) return;
                std::unique_lock<std::mutex> l(self->mu);
                if (!self->queued.count(k)) return;                          // a reader took it over
                self->run(k, l);
            });
        }
    }
    // wait for segment j: decode it here if it is only queued (WORK STEALING: a reader never waits on a job that has not
    // started, so readers nested at any depth, inside pool workers or not, cannot deadlock the pool)
    void await(size_t j, std::unique_lock<std::mutex> &l) {
        while (!segs.count(j) && !bad.count(j)) {
            if (queued.count(j)) { run(j, l); continue; }
            //neither decoded, queued nor underway: decoded and gone again before this reader woke (read-ahead filled
            //the cache under a slow content read) — decode it once more, here
            if (!running.count(j)) { queued.insert(j); run(j, l); continue; }
            Waiters &w = waits[j]; ++w.n; w.cv.wait(l); if (--w.n == 0) waits.erase(j);
            if (dropOnWake && segs.count(j)) { dropOnWake = false; segs.erase(j); used.erase(j); }   // (tests)
        }
    }
};

std::shared_ptr<CodedByteSource> CodedByteSource::Create(std::shared_ptr<ByteSource> Desc, std::shared_ptr<ByteSource> Record,
                                                         std::shared_ptr<ByteSource> Content, uint64_t ShippedSize, std::string &Err,
                                                         const std::vector<std::shared_ptr<ByteSource>> &Sides) {
    if (!Desc || !Record || !Content) { Err = "no description, record or content"; return nullptr; }
    auto S = std::shared_ptr<CodedByteSource>(new CodedByteSource());
    S->I = std::make_shared<Impl>();
    std::vector<uint8_t> d(Desc->size());
    if (d.size() > (64u << 20) || (!d.empty() && !Desc->preadAll(d.data(), d.size(), 0))) { Err = "the description does not read"; return nullptr; }
    if (!Parse(d.data(), d.size(), S->I->D, Err)) return nullptr;
    if (S->I->D.view) { Err = "a VIEW lists files; it codes no stream"; return nullptr; }
    S->I->S = std::make_unique<Spec>(S->I->D);
    S->I->behind = std::make_shared<BehindCache>(S->I->D.window);
    if (!S->I->S->ok) { Err = "a description too complex to run"; return nullptr; }
    if (Content->size() > MaxContent(S->I->D)) { Err = S->I->D.width == 64 ? "content over 1 TiB is not supported" : "content over 4 GiB needs WIDTH 64"; return nullptr; }
    //ISA 10: its side inputs, read whole (a header, a table: kMaxSideBytes together)
    {
        const Description &D = S->I->D;
        if (D.sides > 1 && Sides.size() < (size_t)D.sides - 1u) { Err = "the description reads " + std::to_string(D.sides - 1) + " side input(s) the layer does not give"; return nullptr; }
        uint64_t Total = 0;
        for (const auto &Sd : Sides) {
            if (!Sd) { Err = "a side input that is not there"; return nullptr; }
            if (Sd->size() > kMaxSideBytes - Total) { Err = "side inputs over 256 MiB together"; return nullptr; }
            Total += Sd->size();
        }
        //and every coded layer's together in this process (a peer's mount naming one big side a thousand times)
        if (!SideBudget(Total)) { Err = "side inputs over 1 GiB held in this process"; return nullptr; }
        S->I->sideHeld = Total;
        for (const auto &Sd : Sides) {
            S->I->sideBytes.emplace_back((size_t)Sd->size());
            if (!Sd->preadAll(S->I->sideBytes.back().data(), S->I->sideBytes.back().size(), 0)) { Err = "a side input that does not read"; return nullptr; }
        }
        for (const auto &B : S->I->sideBytes) S->I->sides.push_back({ B.data(), B.size() });
    }
    // the record's index
    const uint64_t rn = Record->size(); std::vector<uint8_t> h((size_t)std::min<uint64_t>(rn, 1u << 16));
    if (h.size() < 4 || !Record->preadAll(h.data(), h.size(), 0) || memcmp(h.data(), "VGC", 3) != 0 || (h[3] != 'R' && h[3] != 'Q')) { Err = "not a coding record"; return nullptr; }
    S->I->predicted = h[3] == 'Q';
    for (;;) {
        Rd r{h.data(), h.size()}; r.at = 4; S->Cks.clear();
        const uint64_t shipped = r.var(); S->I->total = r.var(); const uint64_t nck = r.var();
        if (!r.bad && S->I->D.sides > 1) {                  // the side inputs it was minted with
            bool Same = r.var() == (uint64_t)S->I->D.sides - 1u;
            for (size_t k = 0; Same && !r.bad && k + 1 < S->I->D.sides; ++k) {
                const uint64_t SideLen = r.var(), SideHash = r.var();
                Same = k < S->I->sides.size() && SideLen == S->I->sides[k].n && SideHash == SegmentHash(S->I->sides[k].p, (size_t)S->I->sides[k].n);
            }
            if (!r.bad && !Same) { Err = "the record was minted with other side inputs than the layer gives"; return nullptr; }
        }
        if (!r.bad && ShippedSize && shipped != ShippedSize) { Err = "the record is for a stream of another size"; return nullptr; }
        if (!r.bad) ShippedSize = shipped;
        uint64_t off = 0, lastOut = 0, lastDec = 0;
        bool ok = !r.bad && nck >= 1 && nck <= (1u << 24);
        for (uint64_t k = 0; ok && k < nck; ++k) {
            Ck c; c.out = r.var(); c.dec = r.var(); c.recLen = r.var(); c.rec = off;
            if (S->I->predicted) c.hash = r.var();
            if (r.bad) break;
            if (c.recLen > rn || off + c.recLen > rn) { ok = false; break; }
            off += c.recLen;
            if ((k == 0 && (c.out || c.dec)) || (k && (c.out < lastOut || c.dec < lastDec)) || c.dec > S->I->total || c.out > ShippedSize) { ok = false; break; }
            lastOut = c.out; lastDec = c.dec; S->Cks.push_back(c);
        }
        if (r.bad && h.size() < rn) { h.resize((size_t)std::min<uint64_t>(rn, h.size() * 4)); if (!Record->preadAll(h.data(), h.size(), 0)) { Err = "the record does not read"; return nullptr; } continue; }
        if (!ok || r.bad) { Err = "a malformed coding record"; return nullptr; }
        S->I->payloadAt = r.at;
        if (r.at + off != rn) { Err = "the record is not the size its index says"; return nullptr; }
        break;
    }
    if (auto below = std::dynamic_pointer_cast<CodedByteSource>(Content)) S->I->depth = below->I->depth + 1;
    S->Rec = Record; S->Content = Content; S->Size = ShippedSize;
    S->I->pcache->streamBudget = MaxWorkPerByte(S->I->D) * (ShippedSize + Content->size() + 2 * kLz4hcMaxBlock);
    S->I->cks = S->Cks; S->I->rec = std::move(Record); S->I->content = std::move(Content); S->I->size = ShippedSize;
    return S;
}

uint64_t CodedByteSource::segmentsDecoded() const { return I->decodes.load(); }
bool CodedByteSource::predicted() const { return I->predicted; }

bool ExpandInto(std::shared_ptr<ByteSource> Desc, std::shared_ptr<ByteSource> Record, std::shared_ptr<ByteSource> Content,
                uint8_t *ShippedBuf, size_t ShippedCap, uint8_t *ContentBuf, size_t ContentCap, uint64_t Spacing,
                std::vector<uint8_t> &Plain, std::string &Err, const std::vector<std::shared_ptr<ByteSource>> &Sides) {
    auto C = CodedByteSource::Create(Desc, Record, Content, 0, Err, Sides);
    if (!C) return false;
    const uint64_t n = C->size(), cn = Content->size();
    //what a record says the stream's size is, the content must account for (a stream is its content coded, plus framing)
    if (n > cn + cn / 8 + Record->size() + (1u << 20)) { Err = "the record claims a stream far bigger than its content"; return false; }
    if (n > ShippedCap || cn > ContentCap) { Err = "the buffers are too small for this stream"; return false; }
    // the shipped bytes, through the predicted record (read front to back: segments decode ahead in the pool)
    for (uint64_t at = 0; at < n;) {
        const size_t k = (size_t)std::min<uint64_t>(n - at, 8u << 20);
        C->prefetch(at + k, std::min<uint64_t>(n - at - k, 64u << 20));
        if (!C->preadAll(ShippedBuf + at, k, at)) { Err = "the stream does not read through its record"; return false; }
        at += k;
    }
    const Description &D = C->I->D;
    size_t len = 0;
    if (!MintInto(D, ShippedBuf, (size_t)n, (size_t)cn, ContentBuf, ContentCap, Spacing, len, Plain, Err, false, C->I->sides)) return false;
    // the plain mint's content is the stream's own: it must be the content the record was minted over
    std::vector<uint8_t> b(1u << 20);
    for (uint64_t at = 0; at < cn;) {
        const size_t k = (size_t)std::min<uint64_t>(cn - at, b.size());
        if (!Content->preadAll(b.data(), k, at)) { Err = "the content does not read"; return false; }
        if (memcmp(b.data(), ContentBuf + at, k) != 0) { Err = "the stream codes from other content than its own"; return false; }
        at += k;
    }
    return true;
}
void CodedByteSource::debugHoldWaiter(uint64_t Off, bool On) {
    std::lock_guard<std::mutex> g(I->mu);
    const size_t j = I->segOf(Off);
    if (On) ++I->waits[j].n; else if (I->waits.count(j) && --I->waits[j].n <= 0) I->waits.erase(j);
}
std::string CodedByteSource::lastError() const { std::lock_guard<std::mutex> g(I->mu); return I->lastWhy; }
bool CodedByteSource::debugCached(uint64_t Off) const { std::lock_guard<std::mutex> g(I->mu); return I->segs.count(I->segOf(Off)) > 0; }
void CodedByteSource::debugStreamBudget(uint64_t Steps) { I->pcache->streamBudget = Steps; }
void CodedByteSource::debugLzxKept(uint64_t Bytes) { I->pcache->lzxKept = Bytes; }
void CodedByteSource::debugFlacKept(uint64_t Bytes) {
    I->pcache->flacKept = Bytes;
    auto fam = I->pcache->flacFamily();
    std::lock_guard<std::mutex> g(fam->m);
    fam->frames.clear(); fam->order.clear(); fam->kept = 0;
}
void CodedByteSource::debugLzmaKept(uint64_t Bytes) {            // (and every stream made again when next asked)
    I->pcache->lzmaKept = Bytes;
    auto fam = I->pcache->lzmaFamily();
    std::lock_guard<std::mutex> g(fam->m);
    for (auto &[K, St] : fam->streams) {
        std::lock_guard<std::mutex> v(St->sm);
        St->drop(); fam->kept -= St->kept; St->chunks.clear(); St->kept = 0; St->base = 0; St->ended = false; St->dead = false;
    }
}
void CodedByteSource::debugDropOnNextWake() { std::lock_guard<std::mutex> g(I->mu); I->dropOnWake = true; }
uint64_t CodedByteSource::bytesGenerated() const { return I->generated.load(); }

void CodedByteSource::prefetch(uint64_t Off, uint64_t N) {
    if (Off >= Size || !N) return;
    std::lock_guard<std::mutex> g(I->mu);
    //at most half the segments kept: asking further ahead only decodes what is evicted before it is read
    const size_t From = I->segOf(Off), Cap = (4 * Pool::Get().size() + 8) / 2;
    I->ahead(From, std::min<size_t>(I->segOf(std::min<uint64_t>(Size - 1, Off + N - 1)) + 1, From + Cap));
}

void SwapPairs(const Description &D, uint8_t *P, uint64_t From, size_t N, uint64_t Total) {
    for (const auto &[a, n] : D.swap16) {
        const uint64_t e = n == 0xFFFFFFFFu ? Total : std::min<uint64_t>(Total, (uint64_t)a + n);
        if (e <= a) continue;
        const uint64_t pe = a + ((e - a) & ~1ull);                  // the pairs' end (a last odd byte stays)
        uint64_t q = std::max<uint64_t>(a, From);
        if ((q - a) & 1) ++q;
        for (; q + 2 <= pe && q + 2 <= From + N; q += 2) std::swap(P[q - From], P[q + 1 - From]);
    }
}

ssize_t CodedByteSource::pread(void *Buf, size_t N, uint64_t Off) {
    if (I->D.swap16.empty()) return preadCoder(Buf, N, Off);
    if (Off >= Size || !N) return 0;
    if (N > Size - Off) N = (size_t)(Size - Off);
    //SWAP16: read pair-aligned, swap back, hand out what was asked
    uint64_t A = Off, B = Off + N;
    for (const auto &[a, n] : I->D.swap16) {
        const uint64_t e = n == 0xFFFFFFFFu ? Size : std::min<uint64_t>(Size, (uint64_t)a + n), pe = e > a ? a + ((e - a) & ~1ull) : a;
        if (A > a && A < pe && ((A - a) & 1)) --A;
        if (B > a && B < pe && ((B - a) & 1)) ++B;
    }
    std::vector<uint8_t> T((size_t)(B - A));
    for (size_t Got = 0; Got < T.size();) {
        const ssize_t R = preadCoder(T.data() + Got, T.size() - Got, A + Got);
        if (R <= 0) return R < 0 ? R : -EIO;
        Got += (size_t)R;
    }
    SwapPairs(I->D, T.data(), A, T.size(), Size);
    std::memcpy(Buf, T.data() + (Off - A), N);
    return (ssize_t)N;
}

ssize_t CodedByteSource::preadCoder(void *Buf, size_t N, uint64_t Off) {
    if (Off >= Size || !N) return 0;
    if (N > Size - Off) N = (size_t)(Size - Off);
    Impl &M = *I; uint8_t *dst = static_cast<uint8_t *>(Buf);
    // Every read is served from whole decoded segments, shared by every reader (a layer above reads this one from many
    // pool workers at once, each front to back in its own region): a segment is decoded once however many read it.
    // A read that continues where a recent one ended asks the pool for the segments after it (read-ahead).
    std::unique_lock<std::mutex> l(M.mu);
    bool continues = Off == 0;
    for (int e = 0; e < M.nend && !continues; ++e) continues = Off >= M.ends[e] ? Off - M.ends[e] <= (256u << 10) : M.ends[e] - Off <= (256u << 10);
    uint64_t at = Off; size_t done = 0;
    std::vector<std::shared_ptr<const Seg>> hold; std::vector<Piece> P;
    while (done < N) {
        const size_t j = M.segOf(at);
        M.ahead(j, j + 1 + (continues ? Pool::Get().size() : 0));
        M.await(j, l);
        auto it = M.segs.find(j);
        if (it == M.segs.end()) return -EIO;                                 // it does not decode
        M.used[j] = ++M.clock;
        const uint64_t from = at - M.cks[j].out, n = std::min<uint64_t>(N - done, it->second->len - from);
        Impl::pieces(*it->second, from, (size_t)n, dst + done, P); hold.push_back(it->second); done += (size_t)n; at += n;
    }
    remember(M, Off, N);
    l.unlock();
    // the pieces, outside the lock: generated bytes copied, copy runs handed down to the content (which serves its own
    // copy runs the same way, so the bytes are written once, by the layer that holds them)
    for (const Piece &p : P) {
        if (p.mem) memcpy(p.dst, p.mem, p.n);
        else if (!Content->preadAll(p.dst, p.n, p.from)) return -EIO;
    }
    return (ssize_t)N;
}

void CodedByteSource::remember(Impl &M, uint64_t Off, size_t N) {
    int slot = 0; for (int e = 1; e < M.nend; ++e) if (M.ends[e] < M.ends[slot]) slot = e;   // remember this end (replacing the oldest-placed)
    if (M.nend < 8) slot = M.nend++;
    for (int e = 0; e < M.nend; ++e) if (M.ends[e] == Off) { slot = e; break; }           // a reader moving on replaces its own end
    M.ends[slot] = Off + N;
}

} // namespace coding

// ================================================================================================ DECODED (ISA 10)
// A layer whose bytes are what its description DECODES from a stored stream (a CHD, an RVZ): its record holds no
// decisions, only checkpoints, each a DECODE machine's state at a MARK (decodeSnapshot) and where the content stood.
// Record: "VGDR" | varint stream size | varint FNV-1a 64 of the stream | varint content size | varint checkpoints | per
// checkpoint (= the segment from it to the next): varint content offset, varint payload length, varint the furthest
// place the segment wrote (an OCUT takes place back: its writes are bounded by this), varint FNV-1a 64 of its bytes |
// payloads (each one zstd frame of a decode snapshot).
//
// Every segment is decoded the one way (RunSegment): a fresh machine restored from its checkpoint, over a map holding
// exactly the WINDOW of content before it and zeros everywhere else, its writes bounded by its own peak. The mint
// decodes the stream once, then decodes every segment that way again and refuses unless each is what the first pass
// made (a reference past the WINDOW, or state a checkpoint does not keep, is refused at the mint, never served); a
// reader checks each segment's digest besides (another stream, a damaged record: refused, never wrong bytes).
namespace coding {
namespace {
constexpr uint64_t kDecodedMaxCks = 1u << 22;
constexpr uint64_t kDecodedMaxSeg = 64u << 20;          // a segment, and what it may write past its end (a MARK at least this often)
constexpr uint64_t kDecodedMaxWindow = 32u << 20;       // the content a segment may reach back to (kept cached, so reads walk from it)
std::shared_ptr<DecList> DiscardList() { auto L = std::make_shared<DecList>(); L->setDiscard(true); return L; }

bool DecodedDescription(const Description &D, std::string &Err) {
    if (D.view) { Err = "a VIEW lists files; it decodes no stream"; return false; }
    if (UsesE8(D) || UsesLzx(D) || UsesLzma(D) || UsesFlac(D)) { Err = "a DECODED layer's description runs no encoder family (its decoder is the description)"; return false; }
    if (!D.swap16.empty()) { Err = "a DECODED layer's description swaps no bytes (SWAP16)"; return false; }
    if (D.window > kDecodedMaxWindow) { Err = "a DECODED layer's WINDOW over 32 MiB"; return false; }
    return true;
}

//[lo, hi) of a private anonymous map back to zeros (whole pages given back)
void Zero(uint8_t *W, uint64_t lo, uint64_t hi) {
    if (hi <= lo) return;
    const uint64_t pg = (uint64_t)::sysconf(_SC_PAGESIZE), a = (lo + pg - 1) / pg * pg, b = hi / pg * pg;
    if (b > a + 16 * pg) {
        memset(W + lo, 0, (size_t)(a - lo)); memset(W + b, 0, (size_t)(hi - b));
        if (::madvise(W + a, (size_t)(b - a), MADV_DONTNEED) != 0) memset(W + a, 0, (size_t)(b - a));
    } else memset(W + lo, 0, (size_t)(hi - lo));
}

struct DecSeg { uint64_t at = 0, peak = 0, hash = 0; };

//segment [a, b) from its checkpoint into W, as every reader decodes it (see above); false: why says
bool RunSegment(const Description &D, const Spec &S, const uint8_t *In, size_t InN, const std::vector<Side> *Sides,
                uint8_t *W, const std::vector<uint8_t> &Snap, uint64_t a, uint64_t b, uint64_t Peak, bool Last, std::string &Why) {
    auto Dec = DiscardList();
    auto m = std::make_unique<Machine>(D, S, kDecode);                   // (on the heap: a walk runs many, one at a time)
    m->in = In; m->inn = InN; m->X.w = W; m->X.cap = Peak; m->decOut = Dec.get(); m->sides = Sides; m->side0 = In;
    m->noPredict = true; m->decodedLayer = true;
    if (!m->decodeRestore(Snap.data(), Snap.size())) { Why = m->why ? m->why : "its checkpoint does not restore"; return false; }
    if (m->place() != a) { Why = "its checkpoint is not where the record says"; return false; }
    m->prog0 = m->progress(); m->fuelBase = m->fuel + m->X.work;      // (its budget counts what it does from here)
    m->stopPlace = Last ? UINT64_MAX : b;
    const int r = m->run(D.entryStream, true);
    if (r == 0) { Why = std::string(m->why ? m->why : "refused") + (m->failOp >= 0 ? " (op " + std::to_string(m->failOp) + ", content place " + std::to_string(m->place()) + ")" : std::string()); return false; }
    if (m->place() != b || (r == 1) != Last) { Why = "it does not end where the next checkpoint begins"; return false; }
    return true;
}

//segments J..K in order in one map: on entry W holds the window before J ([floor J, at J), zeros elsewhere); each
//segment's own floor is zeroed below as the walk moves on, and what it wrote past its end after it. Sink(k, bytes, n)
//sees each segment's bytes; false stops the walk.
template <class Snap, class Sink>
bool Walk(const Description &D, const Spec &S, const uint8_t *In, size_t InN, const std::vector<Side> *Sides, uint8_t *W,
          const std::vector<DecSeg> &Cks, uint64_t ContentSize, size_t J, size_t K, Snap &&SnapOf, Sink &&Out, size_t &FailedAt, std::string &Why) {
    const uint64_t Win = D.window;
    uint64_t Floor = Cks[J].at - std::min<uint64_t>(Cks[J].at, Win);
    for (size_t k = J; k <= K; ++k) {
        FailedAt = k;
        const uint64_t a = Cks[k].at, b = k + 1 < Cks.size() ? Cks[k + 1].at : ContentSize, f = a - std::min<uint64_t>(a, Win);
        if (f > Floor) { Zero(W, Floor, f); Floor = f; }
        std::vector<uint8_t> Sn;
        if (!SnapOf(k, Sn, Why)) return false;
        if (!RunSegment(D, S, In, InN, Sides, W, Sn, a, b, Cks[k].peak, k + 1 == Cks.size(), Why)) return false;
        if (!Out(k, W + a, (size_t)(b - a))) return false;
        Zero(W, b, Cks[k].peak);
    }
    return true;
}

struct Map {
    uint8_t *p = nullptr; size_t n = 0;
    explicit Map(size_t N) : n(N) { void *M = ::mmap(nullptr, N, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0); if (M != MAP_FAILED) p = static_cast<uint8_t *>(M); }
    ~Map() { if (p) ::munmap(p, n); }
    Map(const Map &) = delete; Map &operator=(const Map &) = delete;
};
}

bool MintDecoded(const Description &D, const uint8_t *Stream, size_t N, uint8_t *Buf, size_t Cap, uint64_t Spacing,
                 const uint8_t *Expected, size_t ExpectedN, size_t &ContentLen, std::vector<uint8_t> &Record, std::string &Err,
                 const std::vector<Side> &Sides) {
    if (!DecodedDescription(D, Err)) return false;
    if (Cap > MaxContent(D)) { Err = D.width == 64 ? "content over 1 TiB is not supported" : "content over 4 GiB needs WIDTH 64"; return false; }
    if (D.sides > 1 && Sides.size() < (size_t)D.sides - 1u) { Err = "the description reads side inputs the mint was not given"; return false; }
    Spec S(D);
    if (!S.ok) { Err = "a description too complex to run"; return false; }
    if (!Spacing) Spacing = 1u << 20;
    if (Spacing > kDecodedMaxSeg) { Err = "checkpoints more than 64 MiB apart"; return false; }
    //the first pass: the content, and a checkpoint at the first MARK past every Spacing bytes
    std::vector<DecSeg> cks; std::vector<std::vector<uint8_t>> pay;     // (each snapshot compressed as it is taken)
    {   auto Dec = DiscardList();
        auto mp = std::make_unique<Machine>(D, S, kDecode); Machine &m = *mp;
        m.in = Stream; m.inn = N; m.X.w = Buf; m.X.cap = Cap; m.decOut = Dec.get(); m.sides = &Sides; m.side0 = Stream;
        m.noPredict = true; m.decodedLayer = true; m.pc = D.entryStream;
        if (D.coder == kRange) { m.ip = 1; for (int i = 0; i < 4; ++i) m.code = (m.code << 8) | m.inByte(); }
        cks.push_back({0, 0, 0}); pay.push_back(Zstd(m.decodeSnapshot()));
        for (bool first = true;; first = false) {
            m.stopPlace = cks.back().at + Spacing;
            const int r = m.run(D.entryStream, !first);
            if (r == 0) { Err = std::string("decode: ") + (m.why ? m.why : "refused") + (m.failOp >= 0 ? " (op " + std::to_string(m.failOp) + ", content place " + std::to_string(m.place()) + ")" : std::string()); return false; }
            if (m.place() > Cap) { Err = "decode: content past its buffer"; return false; }
            if (m.place() - cks.back().at > kDecodedMaxSeg || std::max(m.peakPlace, m.place()) - m.place() > kDecodedMaxSeg) {
                Err = "decode: more than 64 MiB of content between MARKs (" + std::to_string(cks.back().at) + " to " + std::to_string(m.place()) + ")"; return false; }
            cks.back().peak = std::max<uint64_t>(cks.back().peak, std::max(m.peakPlace, m.place()));
            if (r == 1) break;
            if (m.place() == cks.back().at) continue;                    // (a MARK where nothing more was decoded)
            if (cks.size() >= kDecodedMaxCks) { Err = "more than 4 M checkpoints"; return false; }
            cks.push_back({m.place(), m.place(), 0}); pay.push_back(Zstd(m.decodeSnapshot()));
            if (pay.back().size() > kDecodedMaxSeg) { Err = "a checkpoint over 64 MiB compressed (the description's arrays)"; return false; }
            m.peakPlace = m.place();
        }
        ContentLen = m.place();
    }
    if (Expected && (ExpectedN != ContentLen || memcmp(Buf, Expected, ContentLen) != 0)) {
        size_t i = 0; const size_t lim = std::min(ExpectedN, ContentLen); while (i < lim && Buf[i] == Expected[i]) ++i;
        Err = "the decoded content is not the expected file (first at byte " + std::to_string(i) + "; decoded " + std::to_string(ContentLen) + " bytes, expected " + std::to_string(ExpectedN) + ")";
        return false;
    }
    //the second: every segment as a reader decodes it, which must be what the first made
    uint64_t Peak = ContentLen; for (const auto &c : cks) Peak = std::max(Peak, c.peak);
    Map W((size_t)Peak + 1);
    if (!W.p) { Err = "no room to map the content again"; return false; }
    size_t At = 0; std::string Why;
    const bool Ok = Walk(D, S, Stream, N, &Sides, W.p, cks, ContentLen, 0, cks.size() - 1,
        [&](size_t k, std::vector<uint8_t> &Sn, std::string &Wy) { if (!Unzstd(pay[k], Sn)) { Wy = "a checkpoint that does not decompress"; return false; } return true; },
        [&](size_t k, const uint8_t *B, size_t n) {
            if (memcmp(B, Buf + cks[k].at, n) != 0) { Why = "it decodes otherwise from its checkpoint than in one pass (a reference past the description's WINDOW, or state a checkpoint does not keep)"; return false; }
            cks[k].hash = SegmentHash(B, n); return true; }, At, Why);
    if (!Ok) { Err = "decode: segment " + std::to_string(At) + " (from byte " + std::to_string(cks[At].at) + "): " + Why; return false; }
    Record = {'V', 'G', 'D', 'R'}; PutVar(Record, N); PutVar(Record, SegmentHash(Stream, N)); PutVar(Record, ContentLen); PutVar(Record, cks.size());
    for (size_t k = 0; k < cks.size(); ++k) { PutVar(Record, cks[k].at); PutVar(Record, pay[k].size()); PutVar(Record, cks[k].peak); PutVar(Record, cks[k].hash); }
    for (const auto &p : pay) Record.insert(Record.end(), p.begin(), p.end());
    return true;
}

struct DecodedByteSource::Impl {
    Description D; std::unique_ptr<Spec> S;
    std::shared_ptr<ByteSource> stream; std::shared_ptr<void> held; const uint8_t *in = nullptr; size_t inn = 0;
    std::vector<std::vector<uint8_t>> sideBytes; std::vector<Side> sides; uint64_t sideHeld = 0;
    std::shared_ptr<ByteSource> record; uint64_t contentSize = 0, peak = 0, payBase = 0;
    std::vector<DecSeg> cks; std::vector<uint64_t> off, len;
    //the segments kept: least recently read first in lru; at least the WINDOW and two of the largest segments, so a
    //sequential read always finds the window of the next one at hand
    struct Kept { std::shared_ptr<const std::vector<uint8_t>> seg; std::list<size_t>::iterator at; };
    std::mutex mu; std::unordered_map<size_t, Kept> segs; std::list<size_t> lru; uint64_t held2 = 0, budget = kDecodedMaxSeg;
    std::set<size_t> busy; std::condition_variable cv; std::string lastWhy;
    ~Impl() { if (sideHeld) SideBudget(0, sideHeld); }
    uint64_t segEnd(size_t k) const { return k + 1 < cks.size() ? cks[k + 1].at : contentSize; }
    size_t segOf(uint64_t o) const {
        size_t lo = 0, hi = cks.size();
        while (hi - lo > 1) { const size_t mid = (lo + hi) / 2; if (cks[mid].at <= o) lo = mid; else hi = mid; }
        return lo;
    }
    uint64_t floorOf(size_t k) const { return cks[k].at - std::min<uint64_t>(cks[k].at, D.window); }
    //(mu held) the segments holding [floor k, at k), all cached: a walk can start at k
    //(mu held) the latest J <= k whose window [floor J, at J) is all cached (0: its window is empty). A segment missing
    //from J's window rules out every J' above it whose window reaches it: the search jumps to it
    size_t walkStart(size_t k) const {
        size_t J = k;
        while (J > 0) {
            const uint64_t f = floorOf(J); if (f == cks[J].at) return J;
            size_t Miss = SIZE_MAX;
            for (size_t j = J; j-- > segOf(f);) if (!segs.count(j)) { Miss = j; break; }
            if (Miss == SIZE_MAX) return J;
            J = Miss;
        }
        return 0;
    }
    void touch(size_t k) { auto &K = segs.at(k); lru.splice(lru.end(), lru, K.at); }   // (mu held)
    void keep(size_t k, std::shared_ptr<const std::vector<uint8_t>> Seg) {   // (mu held)
        if (segs.count(k)) { touch(k); return; }
        lru.push_back(k); segs[k] = {Seg, std::prev(lru.end())}; held2 += Seg->size();
        while (held2 > budget && segs.size() > 1) {                        // past the budget: the least recently read go
            const size_t Old = lru.front(); lru.pop_front();
            held2 -= segs.at(Old).seg->size(); segs.erase(Old);
        }
    }
    std::shared_ptr<const std::vector<uint8_t>> get(size_t k) {
        std::unique_lock<std::mutex> l(mu);
        for (;;) {
            auto It = segs.find(k);
            if (It != segs.end()) { touch(k); return It->second.seg; }
            if (!busy.count(k)) break;
            cv.wait(l);
        }
        busy.insert(k);
        struct Release { Impl &I; size_t k; std::unique_lock<std::mutex> &l;
                         ~Release() { if (!l.owns_lock()) l.lock(); I.busy.erase(k); I.cv.notify_all(); } } Rel{*this, k, l};
        //the walk starts at the latest segment whose window is at hand (segment 0's is empty): nothing recurses, and
        //what the walk decodes on its way is kept too
        const size_t J = walkStart(k);
        std::vector<std::shared_ptr<const std::vector<uint8_t>>> Hold;
        const uint64_t F = floorOf(J);
        if (F < cks[J].at) for (size_t j = segOf(F); j < J; ++j) Hold.push_back(segs.at(j).seg);
        l.unlock();
        std::string Why; size_t At = J; std::shared_ptr<const std::vector<uint8_t>> Mine;
        try {
            Map W((size_t)peak + 1);
            if (!W.p) { Why = "no room to map its content"; }
            else {
                for (size_t i = 0; i < Hold.size(); ++i) {                    // the window before J, from the segments cached
                    const size_t j = segOf(F) + i; const uint64_t a = cks[j].at, b = segEnd(j), lo = std::max(a, F);
                    memcpy(W.p + lo, Hold[i]->data() + (lo - a), (size_t)(b - lo));
                }
                Walk(D, *S, in, inn, &sides, W.p, cks, contentSize, J, k,
                    [&](size_t j, std::vector<uint8_t> &Sn, std::string &Wy) {
                        std::vector<uint8_t> p((size_t)len[j]);
                        if (!record->preadAll(p.data(), p.size(), payBase + off[j])) { Wy = "its record does not read"; return false; }
                        if (!Unzstd(p, Sn)) { Wy = "its checkpoint does not decompress"; return false; }
                        return true; },
                    [&](size_t j, const uint8_t *B, size_t n) {
                        if (SegmentHash(B, n) != cks[j].hash) { Why = "its bytes are not the mint's (another stream, or a damaged record)"; return false; }
                        auto Seg = std::make_shared<const std::vector<uint8_t>>(B, B + n);
                        { std::lock_guard<std::mutex> g(mu); keep(j, Seg); }
                        if (j == k) Mine = Seg;
                        return true; }, At, Why);
            }
        } catch (const std::bad_alloc &) { Why = "no memory to decode it"; }
        if (!Mine) {
            l.lock();
            lastWhy = "segment " + std::to_string(At) + " (from byte " + std::to_string(cks[At].at) + "): " + (Why.empty() ? "refused" : Why);
        }
        return Mine;
    }
};

std::shared_ptr<DecodedByteSource> DecodedByteSource::Create(std::shared_ptr<ByteSource> Desc, std::shared_ptr<ByteSource> Record,
                                                             std::shared_ptr<ByteSource> Stream, std::string &Err,
                                                             const std::vector<std::shared_ptr<ByteSource>> &Sides) {
    auto S = std::shared_ptr<DecodedByteSource>(new DecodedByteSource());
    S->I = std::make_shared<Impl>();
    Impl &I = *S->I;
    std::vector<uint8_t> d(Desc->size());
    if (d.size() > (64u << 20) || (!d.empty() && !Desc->preadAll(d.data(), d.size(), 0))) { Err = "the description does not read"; return nullptr; }
    if (!Parse(d.data(), d.size(), I.D, Err)) return nullptr;
    if (!DecodedDescription(I.D, Err)) return nullptr;
    I.S = std::make_unique<Spec>(I.D);
    if (!I.S->ok) { Err = "a description too complex to run"; return nullptr; }
    //the stream, as memory: a file is mapped (page cache), anything else read whole (at most 1 GiB). Not digested here
    //(a DVD's CHD would be read whole at every mount): each segment's digest refuses another stream's bytes
    I.stream = Stream; I.inn = (size_t)Stream->size();
    if (auto *Mm = dynamic_cast<MmapByteSource *>(Stream.get())) I.in = Mm->p;
    else if (auto *Fd = dynamic_cast<FdByteSource *>(Stream.get()); Fd && I.inn) {
        void *M = ::mmap(nullptr, I.inn, PROT_READ, MAP_SHARED, Fd->fd, 0);
        if (M == MAP_FAILED) { Err = "its stream does not map"; return nullptr; }
        const size_t Len = I.inn; I.held = std::shared_ptr<void>(M, [Len](void *P) { ::munmap(P, Len); }); I.in = static_cast<const uint8_t *>(M);
    } else {
        if (I.inn > (1ull << 30)) { Err = "its stream is over 1 GiB and not a file"; return nullptr; }
        auto B = std::make_shared<std::vector<uint8_t>>(I.inn);
        if (I.inn && !Stream->preadAll(B->data(), I.inn, 0)) { Err = "its stream does not read"; return nullptr; }
        I.in = B->data(); I.held = B;
    }
    //its side inputs, read whole (as a coded stream's)
    {   uint64_t Total = 0;
        if (I.D.sides > 1 && Sides.size() < (size_t)I.D.sides - 1u) { Err = "the description reads side inputs the layer does not give"; return nullptr; }
        for (const auto &Sd : Sides) { if (!Sd) { Err = "a side input that is not there"; return nullptr; } if (Sd->size() > kMaxSideBytes - Total) { Err = "side inputs over 256 MiB together"; return nullptr; } Total += Sd->size(); }
        if (!SideBudget(Total)) { Err = "side inputs over 1 GiB held in this process"; return nullptr; }
        I.sideHeld = Total;
        for (const auto &Sd : Sides) { I.sideBytes.emplace_back((size_t)Sd->size()); if (!Sd->preadAll(I.sideBytes.back().data(), I.sideBytes.back().size(), 0)) { Err = "a side input that does not read"; return nullptr; } }
        for (const auto &B : I.sideBytes) I.sides.push_back({ B.data(), B.size() });
    }
    //the record's index
    I.record = Record;
    //(its header, then exactly its index: at most 40 bytes a checkpoint; the payloads stay where they are)
    const uint64_t rn = Record->size(); std::vector<uint8_t> h((size_t)std::min<uint64_t>(rn, 64));
    if (!h.empty() && !Record->preadAll(h.data(), h.size(), 0)) { Err = "the record does not read"; return nullptr; }
    if (h.size() < 4 || memcmp(h.data(), "VGDR", 4) != 0) { Err = "not a decoded layer's record (VGDR)"; return nullptr; }
    uint64_t sn, cn, nk;
    {   Rd r0{h.data(), h.size()}; r0.at = 4; sn = r0.var(); (void)r0.var(); cn = r0.var(); nk = r0.var();
        if (r0.bad || !nk || nk > kDecodedMaxCks) { Err = "a malformed record"; return nullptr; } }
    h.resize((size_t)std::min<uint64_t>(rn, 64 + nk * 40));
    if (!Record->preadAll(h.data(), h.size(), 0)) { Err = "the record does not read"; return nullptr; }
    Rd r{h.data(), h.size()}; r.at = 4; for (int i = 0; i < 4; ++i) (void)r.var();
    if (sn != I.inn) { Err = "its stream is not the record's (its size)"; return nullptr; }
    if (cn > MaxContent(I.D)) { Err = "a content past what its description may make"; return nullptr; }
    I.contentSize = cn; I.peak = cn;
    uint64_t o = 0;
    for (uint64_t k = 0; k < nk; ++k) {
        const uint64_t at = r.var(), ln = r.var(), pk = r.var(), hs = r.var();
        if (r.bad || at > cn || (k == 0 && at != 0) || (k && at <= I.cks.back().at) || ln > (64u << 20) || o + ln < o) { Err = "a malformed record"; return nullptr; }
        I.cks.push_back({at, pk, hs}); I.off.push_back(o); I.len.push_back(ln); o += ln;
    }
    for (size_t k = 0; k < I.cks.size(); ++k) {
        const uint64_t b = I.segEnd(k), pk = I.cks[k].peak;
        if (b - I.cks[k].at > kDecodedMaxSeg || pk < b || pk - b > kDecodedMaxSeg || pk > MaxContent(I.D)) { Err = "a malformed record (a segment's size or peak)"; return nullptr; }
        I.peak = std::max(I.peak, pk);
        I.budget = std::max(I.budget, I.D.window + 2 * (b - I.cks[k].at));   // (WINDOW + twice the largest segment)
    }
    I.payBase = r.at;
    if (I.payBase + o != rn) { Err = "a malformed record (its payloads)"; return nullptr; }
    return S;
}

uint64_t DecodedByteSource::size() const { return I->contentSize; }
size_t DecodedByteSource::checkpoints() const { return I->cks.size(); }
std::string DecodedByteSource::lastError() const { std::lock_guard<std::mutex> g(I->mu); return I->lastWhy; }
ssize_t DecodedByteSource::pread(void *Buf, size_t N, uint64_t Off) {
    if (Off >= I->contentSize) return 0;
    N = (size_t)std::min<uint64_t>(N, I->contentSize - Off);
    uint8_t *o = static_cast<uint8_t *>(Buf); size_t done = 0;
    while (done < N) {
        const uint64_t at = Off + done; const size_t k = I->segOf(at);
        auto Seg = I->get(k);
        if (!Seg) {                                                       // (never a short read: a reader takes one as the end)
            static std::atomic<int> Said{0};
            if (Said.fetch_add(1) < 16) std::fprintf(stderr, "vidyagodfs: a DECODED layer's read failed: %s\n", lastError().c_str());
            return -EIO;
        }
        const uint64_t a = I->cks[k].at; const size_t m = (size_t)std::min<uint64_t>(N - done, I->segEnd(k) - at);
        memcpy(o + done, Seg->data() + (at - a), m); done += m;
    }
    return (ssize_t)done;
}
}  // namespace coding
