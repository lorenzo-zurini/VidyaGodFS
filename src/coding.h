#ifndef VIDYAGODFS_CODING_H
#define VIDYAGODFS_CODING_H

#include "bytesource.h"

#include <cstdint>
#include <memory>
#include <map>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// The coding algebra (MetaPackageFormat chapter 22.15): a compressed stream (LZMA, deflate, LZ4, ...) served from its
// DECODED content plus the DECISIONS its encoder made, through a DESCRIPTION of the format.
//
// A description is DATA, never code (USER 2026-11-26: "we shall never ship compiled code"; "no opaque blocks, if
// there's no ops, invent them"): ops and expressions over a fixed, versioned set of primitives - adaptive binary
// slots with a range coder, an LSB-first bit coder with canonical Huffman codes, registers, arrays, a copy history,
// content and decision ops. ONE description runs in three modes:
//   DECODE  shipped bytes -> content + decisions   (the mint's parse)
//   CODE    content + decisions -> shipped bytes   (the read)
//   PRICE   the cost of a candidate decision       (prediction)
// This engine knows no format and no encoder. Descriptions come from peers, so they are untrusted: Parse validates
// every index, expressions may only refer to earlier expressions (no cycles, no recursion), every slot, table and
// array access is bounds-checked, and a run is metered (fuel per byte), so a hostile description is refused, never
// obeyed.
// ---------------------------------------------------------------------------

namespace coding {

constexpr uint32_t kIsa = 10;         // the instruction set a description may use; newer is refused (3: HUFFRUN, BYTERUN; 4: STREAMPOS; 5: PREDICT; 6: U16 U32 U16BE U32BE;
                                      // 7: the BITS16M coder, RAWBYTES, DIV MOD, a bounded HUFFRUN; 8: E8FRAME E8END NEAREST;
                                      // 9: the LZX family: LZXFOLDER LZXEND LZXSIZE LZXEMIT; 10: VIEW mode, viewmode.h)
constexpr int kRegs = 64;
constexpr int kRegPlace = 0;          // register 0: the place in the content
constexpr uint32_t kNoSlot = 255;
constexpr uint32_t kNoPrediction = 0xFFFFFFFFu;
constexpr uint8_t kFamilyLz4hc = 1;

enum Mode : uint8_t { kCode = 1, kDecode = 2, kPrice = 4, kAll = 7, kCodePrice = 5 };
// kBits: bits LSB-first (deflate). kBits16M (ISA 7): bits MSB-first from 16-bit little-endian words (LZX), the words
// counted from where the bits begin (after bytes, the next bits start a new run of words where they stand: a container's
// bitstream begins wherever its block does); byte runs and RAWBYTES at word boundaries of the bits before them.
// kBits8M (ISA 10): bits MSB-first within bytes (FLAC, MPEG): codes as kBits16M writes them, byte boundaries as kBits.
enum Coder : uint8_t { kRange = 0, kBits = 1, kBits16M = 2, kBits8M = 3 };

enum ExOp : uint8_t {
    EX_CONST, EX_REG, EX_ADD, EX_SUB, EX_MUL, EX_SHL, EX_SHR, EX_AND, EX_OR, EX_XOR, EX_LT, EX_EQ, EX_NE, EX_GE,
    EX_BYTE,      // content byte at a (0 outside what exists)
    EX_TABLE,     // constant table imm [a]
    EX_ARR,       // array imm [a]
    EX_LOG2SLOT,  // 2*floor(log2 a) + the next bit; a below 4
    EX_BITPOS,    // the bit coder's position within its byte
    EX_DLEFT,     // decisions not yet consumed (CODE)
    EX_XLEFT,     // content bytes after the place
    EX_INLEFT,    // DECODE: shipped bits not yet read by the bit coder
    EX_STREAMPOS, // ISA 4: the shipped stream's byte position: read so far (DECODE), written so far (CODE); 0 in PRICE
    // ---- ISA 6: integers in the content, as containers store them (one value, not four byte reads and their shifts)
    EX_U16,       // the little-endian 16-bit integer at content place a (bytes outside what exists read as 0, as EX_BYTE)
    EX_U32,       // the little-endian 32-bit integer at a
    EX_U16BE,     // big-endian 16 bits at a
    EX_U32BE,     // big-endian 32 bits at a
    // ---- ISA 7
    EX_DIV,       // a / b (b 0: the run is refused)
    EX_MOD,       // a % b (b 0: the run is refused)
    // ---- ISA 10: SIDE INPUTS (read-only files beside the stream: an InstallShield cab's data1.hdr, a disc's other tracks).
    // Side imm: 0 the stream itself (DECODE: the shipped bytes; a VIEW: its content; CODE has none: refused), 1.. the files
    // the layer names in SIDES, in order. A read past a side's end refuses the run.
    EX_SBYTE,     // side imm's byte at a
    EX_SU16,      // side imm's little-endian 16-bit integer at a
    EX_SU32,      // side imm's little-endian 32-bit integer at a
    EX_SLEN,      // side imm's length (0xFFFFFFFF if longer)
    // ---- ISA 10
    EX_SAR,       // a >> b, arithmetic: a read as a signed number of the description's WIDTH (b at or past the width: all
                  // its sign); FLAC's LPC quantisation shift and mid/side
    EX_INBYTES,   // DECODE: shipped BYTES not yet read (inleft counts bits: past 2^29 bytes left, it saturates at WIDTH 32)
    EX_CRC,       // (crc K at n): CRC kind imm (0 CRC-32, 1 CRC-16/CCITT-FALSE, 2 FLAC's CRC-8, 3 FLAC's CRC-16) of content
                  // bytes [at, at+n) (DECODE: written ones; at most 16 MiB; one unit of fuel a byte)
    EX_COUNT
};
enum OpCode : uint8_t {
    OP_BIT, OP_TREE, OP_RTREE, OP_DIRECT, OP_MLIT,   // the range coder through adaptive slots
    OP_RAW, OP_HUFF,                              // the bit coder: raw bits, a symbol through a built code
    OP_BUILD,    // code imm from array nb [x, x+v) of code lengths: canonical; over-subscription refused
    OP_STA,      // array nb [x] = v
    OP_SET,      // register tgt = v
    OP_DEC,      // decision <-> register tgt
    OP_OUTLIT,   // content byte v at the place (DECODE writes it), place + 1
    OP_OUTCOPY,  // content: x bytes from distance v (DECODE copies), place + x
    OP_HMTF,     // history registers tgt .. tgt+nb: move slot v to the front
    OP_HPUSH,    // history: push v at the front
    OP_JZ, OP_JMP, OP_CALL, OP_RET,
    OP_ASSERT,   // v must hold, else the stream is refused
    OP_FLUSH,    // the coder writes out what it holds
    OP_MARK,     // a place where a checkpoint may be taken (between whole decisions)
    OP_END,
    // ---- ISA 3: runs (22.12 flattening: a run of literals is one op, not one program per byte)
    OP_HUFFRUN,  // a run of literals through code imm: CODE emits x content bytes then the terminating symbol in register nb;
                 // DECODE reads symbols below m as literals (into the content) until one is not, which goes to register nb;
                 // register tgt gets the run's length either way. ISA 7, flag kBounded: v BOUNDS the run (LZX: no end
                 // symbol): DECODE stops after v literals (register nb then 0xFFFFFFFF: "the count ran out"), and CODE
                 // writes no terminating symbol when the run's length is v
    OP_BYTERUN,  // x content bytes through the bit coder as they are (byte-aligned: copied whole)
    // ---- ISA 5: encoder families (22.15.4: a family predicts the encoder's decisions, so a record holds corrections)
    OP_PREDICT,  // registers tgt, tgt+1, tgt+2 = family nb's predicted token anchored at content place x, from its parse of
                 // the content [v, m) (a block), knob imm. Family 1: LZ4 high compression (lz4family.h), imm = its attempts;
                 // the token is (literals, copy length, distance), copy length 0 the block's last; no prediction at x (or a
                 // run that predicts nothing: PRICE, a plain mint) gives copy length kNoPrediction
    // ---- ISA 7
    OP_RAWBYTES, // x (1..4) stream bytes as a little-endian integer, at a byte boundary (BITS16M: a word boundary of the bits
                 // before it, or after bytes); a coding op (`free` makes it a decision)
    // ---- ISA 8: a TRANSLATED VIEW (LZX's E8: the encoder translated x86 CALL operands before compressing). The format's code
    // works on what the encoder saw; the content is the real bytes (so it dedups with the installed files)
    OP_E8FRAME,  // frame [x, x+v) of the content, its first byte at stream position m, filesize in register tgt: if the frame
                 // turns out translated (E8END), the code reads it translated (one decision: CODE learns it here)
    OP_E8END,    // the frame opened is translated if v (DECODE decides; the content becomes the real bytes when the run ends)
    OP_NEAREST,  // register tgt = the NEAREST distance d (1..m, never before content place v) at which the content repeats the x
                 // bytes at the place (an LZ copy's distance as match finders hand it out; x >= 2), or 0xFFFFFFFF: none
                 // found within 128 candidates, or no content ahead to look at (PRICE; the first, plain DECODE of a mint).
                 // A predictor like PREDICT: what it says is checked when minted, never trusted
    // ---- ISA 9: the LZX ENCODER FAMILY (MAKECAB 1.00's compressor, lzxmakecab.h): a whole CAB folder reproduced from its
    // content. Folders go through ONE compressor in stream order (state survives between folders of one knob, as in
    // MAKECAB), fed only as far as the frames asked for
    OP_LZXFOLDER,// folder [x, x+v) of the content, E8 filesize m, knob imm (window bits | second partition / 32 KiB << 8): one
                 // decision, the folder is the family's (DECODE decides at LZXEND); register tgt = 1 when the family is
                 // at hand (CODE: the decision says so; DECODE: a mint's second pass), else 0xFFFFFFFF
    OP_LZXEND,   // the folder opened is the family's if v AND the family made every frame asked for: DECODE drops every
                 // decision recorded since LZXFOLDER's (CODE makes the folder from the family's frames instead); closes it
    OP_LZXSIZE,  // register tgt = the byte size of the open folder's frame x (its CFDATA payload), or 0xFFFFFFFF (no such
                 // frame: past the folder's last, or the family not at hand)
    OP_LZXEMIT,  // frame x's payload at the stream's byte position: CODE writes it; DECODE compares (register tgt = 1 if the
                 // stream holds it there, else 0; nothing is read)
    // ---- ISA 10: VIEW mode (a description with view = true: no coder, no stream, no decisions). Run over a content (a disc
    // image, an archive), it lists the files in it: a file table (viewmode.h). The name being built is bytes, read in
    // the description's NAMES encoding when the entry is finished; '/' separates folders
    OP_ENAME,    // the name being built += content bytes [x, x+v) (inside the content; the name at most 4096 bytes)
    OP_ECHAR,    // the name being built += the byte v (0..255)
    OP_ETAB,     // the name being built += constant table imm, one byte per element
    OP_EDIR,     // the name built is a folder (an entry with no bytes); the name starts again
    OP_EFINISH,  // the name built is a file: content bytes [x, x+v); the name starts again
    OP_ESTRIDE,  // the name built is a file of v bytes taken imm at a time, one run every m bytes from x (a file of a raw
                 // 2352-byte CD image: 2048 of every 2352); runs that touch merge; the name starts again
    OP_EPART,    // the file being built gets content bytes [x, x+v) as its next extent (a file in several extents: UDF)
    OP_EFIN,     // the name built is a file: its parts (EPART's extents, WBYTE/WTAB's written bytes), in order; the name and
                 // parts start again
    OP_WBYTE,    // the file being built gets the byte v (0..255), written: bytes of the view's own, not the content's (a cue
                 // sheet made from a disc's table of contents, a WAV header before a track's samples)
    OP_WTAB,     // the file being built gets constant table imm, one written byte per element
    // ---- ISA 10: RANGE-CODER SEGMENTS, in any coder (a stream whose parts are range coded beside bits and bytes: LZMA2's
    // chunks, an installer's mixed zlib and LZMA2 chunks). In a description using them, range ops run only inside a
    // segment, the bit coder's ops and bytes only outside one (a RANGE description starts inside one)
    OP_RCSTART,  // a segment at a byte boundary: DECODE reads the coder's 5 start bytes (the first ignored), CODE starts fresh
    OP_RCEND,    // the segment ends: CODE flushes the coder (5 bytes); the stream goes on from where it stops
    OP_SLOTRESET,// adaptive slots [x, x+v) back to their start (LZMA2's state reset)
    // ---- ISA 10: the LZMA ENCODER FAMILY (lzmaenc.h: the LZMA SDK 9.20's LZMA2 encoder as we reimplement it, one thread): an LZMA2 stream
    // made from its content, chunk by chunk, as LZXFOLDER .. LZXEMIT make a CAB folder
    OP_LZMAOPEN, // the stream of content [x, x+v), knob imm (LzmaKnob): one decision; register tgt = 1 when the family is at
                 // hand (CODE: the decision says so; DECODE: a mint's second pass), else 0xFFFFFFFF
    OP_LZMAEND,  // the stream opened is the family's if v AND the family made every chunk asked for: DECODE drops the
                 // decisions recorded since LZMAOPEN (CODE makes the stream from the family's chunks instead); closes it
    OP_LZMASIZE, // register tgt = the byte size of chunk x of the open stream (its header and data; the end byte the last),
                 // or 0xFFFFFFFF (past its last, or the family not at hand)
    OP_LZMAEMIT, // chunk x at the stream's byte position: CODE writes it; DECODE compares (register tgt = 1 if it is there)
    // ---- ISA 10: the FLAC ENCODER FAMILY (flacstep.h: libFLAC 1.5.0's encoder, plain C): a FLAC stream's frames made from its
    // PCM, any frame from its own block alone (frames are independent at the levels it takes), as the LZMA family's chunks
    OP_FLACOPEN, // the frames of the PCM content [x, x+v) (interleaved signed little-endian samples), knob imm (FlacKnob),
                 // format m (FlacFormat): one decision; register tgt = 1 when the family is at hand, else 0xFFFFFFFF
    OP_FLACEND,  // the stream opened is the family's if v AND it made every frame asked for (DECODE drops the decisions since)
    OP_FLACSIZE, // register tgt = frame x's byte size (0xFFFFFFFF: no such frame, or the family does not make it)
    OP_FLACEMIT, // frame x at the stream's byte position: CODE writes it; DECODE compares (register tgt = 1 if it is there)
    // ---- ISA 10: CONTENT FIXUPS, DECODE only (a DECODED layer's description: what a format's decoder does to what it wrote),
    // within the bytes written since the last MARK
    OP_OPOKE,    // the content byte at x becomes v (CHD: a frame's sync and ECC, regenerated after its base is decoded)
    OP_OCUT,     // content [x, x+v) is removed, what follows moves back, place with it (CHD: a track's padding frames)
    OP_COUNT
};
// An LZMA family knob (OP_LZMAOPEN imm): bits 0-5 the LZMA2 dictionary property (0..40), 6-9 lc, 10-12 lp, 13-15 pb,
// 16-24 fast bytes (5..273), 25 the algorithm (1 normal), 26 binary-tree match finder, 27-28 hash bytes - 2, 29-31 the SDK
// (0: 9.20, Inno Setup 5.5)
bool LzmaKnob(uint32_t Knob);
// A FLAC family knob (OP_FLACOPEN imm): bits 0-3 the level (0 2 3 5 6 7 8: `flac -N`), 4-7 the least residual partition
// order and 8-11 the most (-r min,max) when bit 12 is set (else the level's), 13-28 the block size (16..65535), 29-31 the
// encoder (0: libFLAC 1.5.0, whose frames are 1.4.3's at these settings). Its format (OP_FLACOPEN m): bits 0-19 the
// sample rate, 20-22 channels - 1, 23-27 bits per sample - 1 (4..32; each sample ceil(bits/8) bytes in the content)
bool FlacKnob(uint32_t Knob);
bool FlacFormat(uint64_t Format);
bool FlacFamilyHere();                        // this machine and build make the family's frames (FMA + the pinned self-test)
constexpr uint8_t kFree = 1;          // op flag: its value is a decision
constexpr uint8_t kBounded = 2;       // op flag (HUFFRUN, ISA 7): v bounds the run (0 too: a run of no literals)

struct Ex { uint8_t op = 0; uint16_t a = 0, b = 0; uint32_t imm = 0; };
struct Op { uint8_t op = 0, modes = 0, flags = 0, nb = 0, tgt = 0; uint16_t x = 0, v = 0, m = 0, target = 0; uint32_t imm = 0; };

// How a VIEW's names are written in its content (ISA 10): read to UTF-8 when an entry is finished.
enum Names : uint8_t { kNamesUtf8 = 0, kNamesAscii = 1, kNamesLatin1 = 2, kNamesUtf16be = 3, kNamesCp932 = 4, kNamesCp437 = 5, kNamesLast = 5 };
// (cp932: Windows-31J, the Shift JIS table Windows tools show — 0x8160 is U+FF5E; cp437: the IBM PC's OEM code page)

constexpr uint32_t kMaxSides = 16;    // side inputs a description may read, the stream (side 0) among them
// A side input's bytes (held in memory: a side is a header or a table, not a payload).
struct Side { const uint8_t *p = nullptr; uint64_t n = 0; };
constexpr uint64_t kMaxSideBytes = 256ull << 20;   // every side input of a layer together (the stream not counted)

struct Description {
    std::string name;
    uint32_t isa = 4;                                   // the instruction set it needs (a builder using newer ops says so)
    bool view = false;                                  // ISA 10: MODE "VIEW" (viewmode.h), else a codec
    uint8_t names = kNamesUtf8;                         // VIEW: how its names are written
    uint8_t width = 32;                                 // ISA 10: WIDTH, a codec's register bits (32; 64: contents and streams past 4 GiB)
    uint8_t sides = 0;                                  // ISA 10: side inputs it reads ("SIDES": n, the stream as side 0 among them)
    //ISA 10: stream regions [at, at+n) the coder reads BYTE-PAIR SWAPPED (pairs from at; a last odd byte as it is; n
    //0xFFFFFFFF: to the stream's end), sorted, apart: a format of big-endian 16-bit words read LSB-first (Installer
    //VISE, bzip2 through BITS16M). The machine sees the swapped bytes; the shipped file is what it serves.
    std::vector<std::pair<uint32_t, uint32_t>> swap16;
    uint8_t coder = kRange;
    std::vector<Op> ops;
    std::vector<Ex> ex;
    uint32_t nslots = 0;
    uint8_t shift = 5;                                  // adaptive slots move 1/2^shift of the way
    std::vector<std::vector<uint32_t>> tables;          // constant
    std::vector<std::vector<uint32_t>> arrays;          // initial contents (their sizes are the arrays' sizes)
    uint8_t nhuff = 0;
    uint16_t entryStream = 0;
    int32_t entryToken = -1;
    // what the generic predictor needs to know (22.15.2, axioms 4 and 6)
    uint32_t window = 0, maxlen = 0;
    int8_t len1slot = -1;
    uint8_t histbase = 0, histlen = 0, tokK = 0, tokL = 0, tokSL = 0, tokD = 0;
};

// A description is KEPT as readable data in a node (chapter 22 §22.16: JSON, one instruction a string; codingtext.cpp),
// never as a binary. False (Err says why) for anything that is not a valid description this engine can run.
bool Validate(const Description &D, std::string &Err);
// Names a printed description uses for what it numbers (registers, labels at op indices, tables, arrays, codes);
// anything unnamed prints as r5, L12, t0, a0, h0.
struct TextNames {
    std::map<int, std::string> regs, labels;
    std::vector<std::string> tables, arrays, huffs;
};
// Print: the description's text (canonical: Read(Print(D)) runs as D does, and prints the same). False if it is not
// valid, or sets a field its text form cannot say.
bool Print(const Description &D, std::string &Out, std::string &Err, const TextNames *Names = nullptr);
// Read: a description's text, or a node whose CODED layers carry one (inline); validated. Names: what the text called things
// (Print(D, …, Names) gives the text back in canonical form with them).
bool Read(const std::string &Text, Description &D, std::string &Err, TextNames *Names = nullptr);
// The same as bytes (the text, UTF-8): what a ByteSource of a description holds. Serialize is empty if Print fails.
std::vector<uint8_t> Serialize(const Description &D);
bool Parse(const uint8_t *Data, size_t N, Description &D, std::string &Err);


// The checkpoint spacing a description suits: a coder without adaptive state (static codes, raw bytes) checkpoints
// cheaply, so often (every block or so: a read starts at most that far back, and segments decode in parallel); one
// with adaptive slots carries them in every checkpoint, so less often.
// `Shipped` (the stream's size, 0 unknown) lets a small stream still split into enough segments to decode in parallel.
// Plain: the spacing for a plain record of a description with families (an expansion's).
uint64_t SuggestedSpacing(const Description &D, uint64_t Shipped = 0, bool Plain = false);
uint64_t MaxContent(const Description &D);                           // the content its description may make: 4 GiB (WIDTH 32), 1 TiB (WIDTH 64)
// The folder a mint keeps its decisions in (a sparse file, so a stream of a billion decisions fills disk, not memory);
// "" (the default): memory
void SetMintScratch(const std::string &Dir);   // (this thread's mints)
std::string MintScratch();
void DebugMintDecisionsFirst(size_t N);        // (tests) a decision file's first size, in decisions (0: 2^26)
bool DebugMintUsedFile();                       // (tests) the last mint on this thread kept its decisions in a file
bool UsesFlacFamily(const Description &D);   // a description opening FLAC streams

// Mint: decode `Shipped` with `D` into its content and a RECORD (the decisions, plus checkpoints every `Spacing`
// shipped bytes at the description's MARK points), then code it back and refuse unless every byte matches.
// `ContentSize` is the expected content size (0: unknown, at most `ContentCap`).
// A description with PREDICT ops (ISA 5) mints a PREDICTED record ("VGCQ": its decisions are corrections against the
// families' predictions, so it is small, and a run of it runs the families); `Predict` false mints a PLAIN one ("VGCR":
// every decision as the stream has it; fast to run, larger).
bool UsesPrediction(const Description &D);
// ISA 10 SWAP16: swap the byte pairs of D's regions within P, the stream's bytes [From, From+N) of Total (pairs wholly
// inside only: a caller reads pair-aligned).
void SwapPairs(const Description &D, uint8_t *P, uint64_t From, size_t N, uint64_t Total);
// Sides: the side inputs 1.. (the layer's SIDES, in order; the shipped stream is side 0), at least D.sides - 1 of them.
bool Mint(const Description &D, const uint8_t *Shipped, size_t N, size_t ContentSize, size_t ContentCap, uint64_t Spacing,
          std::vector<uint8_t> &Content, std::vector<uint8_t> &Record, std::string &Err, bool Predict = true,
          const std::vector<Side> &Sides = {});
// The same into a caller's buffer of ContentCap bytes (a tool maps a big one lazily, so a stream of gigabytes costs only the
// pages its content fills); the content's length is returned in ContentLen.
bool MintInto(const Description &D, const uint8_t *Shipped, size_t N, size_t ContentSize, uint8_t *Buf, size_t ContentCap, uint64_t Spacing,
              size_t &ContentLen, std::vector<uint8_t> &Record, std::string &Err, bool Predict = true,
              const std::vector<Side> &Sides = {});

// A shipped stream served from a description, its content and its record: random access through the record's
// checkpoints, safe for concurrent reads. A reader going front to back (a game loading a bundle) is served by
// READ-AHEAD: every checkpoint segment decodes on its own, so a shared pool of threads decodes the segments after the
// one being read while it is read; decoded segments are kept in a small RAM ring, a few per stream, never on disk.
// Before the process forks (fuse's daemonize): the decoding pool's queued read-ahead is dropped and the decodes underway
// finish, so the fork serves every coded read itself until its own pool starts (no segment left marked as being decoded
// by a thread the fork does not have: such a read waited forever, BG2's catalogue 2026-11-29).
void QuiesceForFork();

class CodedByteSource : public ByteSource {
public:
    // ShippedSize: the size the caller expects (0: the record's own, which is always checked against it).
    // Sides: the side inputs 1.. (read whole into memory, kMaxSideBytes together).
    static std::shared_ptr<CodedByteSource> Create(std::shared_ptr<ByteSource> Desc, std::shared_ptr<ByteSource> Record,
                                                   std::shared_ptr<ByteSource> Content, uint64_t ShippedSize, std::string &Err,
                                                   const std::vector<std::shared_ptr<ByteSource>> &Sides = {});
    ssize_t  pread(void *Buf, size_t N, uint64_t Off) override;     // (the shipped bytes: SWAP16 regions swapped back)
    // [Off, Off+N) will be read soon: its segments are asked of the pool now, so a layer above that reads this one front
    // to back finds them decoded (layers PIPELINE: every layer decodes ahead of the one reading it)
    void     prefetch(uint64_t Off, uint64_t N) override;
    uint64_t size() const override { return Size; }
    size_t   checkpoints() const { return Cks.size(); }       // (tests)
    uint64_t segmentsDecoded() const;                          // (tests, benchmarks: work done, against checkpoints())
    bool     predicted() const;                                // a VGCQ record (its reads run the families: slower; see ExpandInto)
    uint64_t bytesGenerated() const;                           // (tests: bytes segments generated; copy runs are handed down, not counted)
    // (tests) the interleavings of a busy pool, forced: hold a reader's place on the segment holding Off (as a waiting
    // reader does: the segment is not evicted), ask whether that segment is decoded and kept, and have the next reader
    // woken from waiting lose its segment at that moment (as if read-ahead had evicted it while it woke).
    void     debugHoldWaiter(uint64_t Off, bool On);
    bool     debugCached(uint64_t Off) const;
    void     debugStreamBudget(uint64_t Steps);                // (tests) what the families may spend, the whole stream's
    void     debugLzxKept(uint64_t Bytes);                     // (tests) the LZX family's frames kept (64 MiB)
    void     debugLzmaKept(uint64_t Bytes);                    // (tests) the LZMA family's chunks kept (64 MiB); all made again
    std::string lastError() const;                             // why the last segment that failed to decode did ("": none)
    void     debugFlacKept(uint64_t Bytes);                    // (tests) the FLAC family's frames kept (64 MiB); all made again
    void     debugDropOnNextWake();
    struct Ck { uint64_t out = 0, rec = 0, recLen = 0, dec = 0, hash = 0; };   // hash: a predicted record's, of the segment's shipped bytes
    struct Impl;
private:
    ssize_t  preadCoder(void *Buf, size_t N, uint64_t Off);         // the bytes as the machine makes them
    static void remember(Impl &M, uint64_t Off, size_t N);   // where a read ended (read-ahead for readers going front to back)
    std::shared_ptr<Impl> I;
    std::shared_ptr<ByteSource> Rec, Content;
    std::vector<Ck> Cks;
    uint64_t Size = 0;
    friend bool ExpandInto(std::shared_ptr<ByteSource>, std::shared_ptr<ByteSource>, std::shared_ptr<ByteSource>, uint8_t *, size_t,
                           uint8_t *, size_t, uint64_t, std::vector<uint8_t> &, std::string &, const std::vector<std::shared_ptr<ByteSource>> &);
};

// DECODED (ISA 10): a layer whose bytes are what its description DECODES from a stored stream (a CHD, an RVZ: a
// format kept compressed as it ships, its decoded bytes the layer's). No decisions, no families: its record is
// checkpoints, a DECODE machine's state at MARKs. MintDecoded decodes Stream into Buf (Cap bytes), a checkpoint at the
// first MARK past every Spacing content bytes, and refuses unless the content is Expected (when given).
bool MintDecoded(const Description &D, const uint8_t *Stream, size_t N, uint8_t *Buf, size_t Cap, uint64_t Spacing,
                 const uint8_t *Expected, size_t ExpectedN, size_t &ContentLen, std::vector<uint8_t> &Record, std::string &Err,
                 const std::vector<Side> &Sides = {});
class DecodedByteSource : public ByteSource {
public:
    //Stream: the stored stream (another size is refused here; another stream's bytes fail each segment's digest at the read); Sides: its side inputs 1..
    static std::shared_ptr<DecodedByteSource> Create(std::shared_ptr<ByteSource> Desc, std::shared_ptr<ByteSource> Record,
                                                     std::shared_ptr<ByteSource> Stream, std::string &Err,
                                                     const std::vector<std::shared_ptr<ByteSource>> &Sides = {});
    ssize_t  pread(void *Buf, size_t N, uint64_t Off) override;
    uint64_t size() const override;
    size_t   checkpoints() const;                              // (tests)
    std::string lastError() const;                             // why the last segment that failed did
private:
    DecodedByteSource() = default;
    struct Impl; std::shared_ptr<Impl> I;
};

// EXPAND a predicted record into the plain one (the same stream, the same description, every decision stored: a machine
// keeps this beside the content so its reads run at plain speed, never the families). The shipped bytes are generated
// into ShippedBuf (the stream's size) and minted plain over ContentBuf (the content's size): a tool maps both lazily.
// Refused unless the plain mint reproduces the stream and its content is the content given.
bool ExpandInto(std::shared_ptr<ByteSource> Desc, std::shared_ptr<ByteSource> Record, std::shared_ptr<ByteSource> Content,
                uint8_t *ShippedBuf, size_t ShippedCap, uint8_t *ContentBuf, size_t ContentCap, uint64_t Spacing,
                std::vector<uint8_t> &Plain, std::string &Err, const std::vector<std::shared_ptr<ByteSource>> &Sides = {});

} // namespace coding

#endif // VIDYAGODFS_CODING_H
