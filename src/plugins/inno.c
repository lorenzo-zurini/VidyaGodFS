/* inno.c - the INNO and INNOEXE format plugins, version 1: Inno Setup 5.5, 5.6 and 6.0 to 6.3 installers, as GOG and
 * others ship them (vgplugin.h).
 *
 * An Inno Setup installer is a setup program (the setup loader, a Windows PE file) and its DATA: a run of CHUNKS, each a
 * 4-byte "zlb\x1a" and then its compressed bytes. The data is either inside the setup program (one run of chunks between
 * the loader and the setup header) or in SLICES beside it (setup-1.bin, setup-2.bin, …: each an 8-byte "idska32\x1a", a
 * 4-byte size of the whole slice, then data; a chunk that reaches a slice's end goes on right after the next slice's
 * 12-byte header). The setup program holds, in its loader's offset table (the PE resource RCDATA #11111), where the
 * setup header is (Offset0) and where its own data starts (Offset1, 0 when the data is in slices). The setup header is
 * a 64-byte version string and two blocks (CRC-checked, 4096-byte CRC-checked pieces, LZMA1): the first holds the
 * setup's settings and its entries (languages, messages, permissions, types, components, tasks, folders, FILES, icons,
 * …), the second the DATA ENTRIES: for each one, the chunk it is in (first and last slice, where the chunk starts), where
 * its bytes are in the chunk's decoded stream (suboffset, size), the chunk's compressed size, its SHA-1, and flags
 * (compressed, encrypted, x86 CALL filtered). A file entry names its destination ("{app}\…", Inno's constants as text)
 * and its data entry.
 *
 * Two plugins share this file, one per way the data is held:
 *   INNO     the CONTAINER is the slices, joined in order (setup-1.bin, setup-2.bin, …: the host joins them into one), and
 *            SIDE INPUT 1 (nsides = 1) is the setup program, read for its setup header and data entries.
 *   INNOEXE  the CONTAINER is a setup program that holds its own data (Offset1 > 0); no side inputs.
 * An INNOEXE content starts with the setup program's own bytes (every byte of it outside its data, in the order they are
 * in it: the loader, then the setup header and what follows it), so the encoder reads the setup header from there.
 *
 * Setup data versions read: "Inno Setup Setup Data (5.5.0) (u)", "(5.5.6) (u)", "(5.5.7) (u)", "(5.6.2) (u)", "(6.0.0) (u)", "(6.1.0) (u)"
 * and "(6.3.0)" (the Unicode builds of Inno Setup 5.5.0 to 5.6.2, the ones GOG's installers use, and every Inno Setup 6
 * from 6.0.0 to 6.3.3: 6.2 writes 6.1.0's data, and 6.3 has no ANSI build so no "(u)"); any other is refused (6.4 hashes
 * its files with SHA-256 and its password with PBKDF2: a layout of its own). The versions differ in the setup header's
 * strings and fixed fields and in the data entries' size (kVersions); their entries are alike. Chunks are stored, LZMA2
 * (the setup header's compression 4) or zlib (compression 1); bzip2, LZMA1 and encrypted chunks are refused. The LZMA SDK
 * 9.20's encoder makes Inno 6's LZMA2 chunks again as it makes Inno 5.5's (every chunk of a real 6.1.0 installer, with
 * the settings below).
 *
 * The CONTENT is (for INNOEXE, after the setup program's own bytes) every chunk's decoded stream, in the order the chunks
 * are in the data, with the x86 CALL filter undone on every file that has it: list's VG_IN_CONTENT extents are ranges of
 * it. Each chunk's decoded length must be exactly what its data entries cover (Inno writes nothing else into a chunk),
 * so the content's layout follows from the headers alone. Every file's bytes are checked against its data entry's SHA-1.
 *
 * The x86 CALL filter (data entry flag 0x10, Inno 5.3.9 and later): a file is cut into 64 KiB blocks from its start;
 * in each block, every E8 or E9 byte at least 5 bytes before the block's end is an opcode and the 4 bytes after it its
 * operand (skipped either way); an operand whose high byte is 00 or FF had its low 24 bits made absolute (plus the
 * offset of the next instruction in the file, modulo 2^24), and its high byte inverted when bit 23 of the relative
 * address was set. Undoing it subtracts and then tests bit 23.
 *
 * The RECORD holds what the content does not, so that the container is made again bit for bit:
 *   - an LZMA2 chunk (its first byte the LZMA2 dictionary property, then the LZMA2 stream) is made again by the LZMA SDK
 *     9.20's LZMA2 encoder (lzmaenc.h: our reimplementation of the version Inno 5.x links) with the dictionary its property gives, lc lp pb
 *     from its stream, and the encoder settings that make it: decode tries 64 fast bytes, normal mode, BT4 (Inno 5.5's
 *     "max"/"ultra"/"ultra64", as GOG's 5.5.0 installers have them), then 5 fast bytes (what GOG's 5.5.7 and 5.6.2
 *     installers have), then 273 and 32, then fast mode with HC4 (the settings that made the chunk before first), each
 *     with the SDK's match finder of one thread and of two (LzFindMt, its stages run in turn on one thread in lzmaenc.c; the
 *     two agree but for rare places, so a chunk made only in part by one is tried whole with the other), each on the
 *     chunk's first LZMA2 sub-block. A stream whose dictionary is first reset where the SDK's first BLOCK ends (4 times
 *     the dictionary, at least 1 MiB: the SDK's block threads, as GOG's 5.5.7 installers were made) is made in blocks,
 *     each from a reset dictionary. The record keeps the settings and how many of the chunk's bytes the encoder makes
 *     (all of them when it reproduces), the rest as bytes, and for a stream in blocks where each block starts;
 *   - a zlib chunk is made again by the system zlib (deflate, the level the header hints first, then the others), the
 *     same way; (this is the only zlib use here: when the zlib family of src/plugins/deflate.c lands, these calls should
 *     move into it);
 *   - bytes between chunks: after an LZMA2 chunk Inno leaves 2 bytes, its property byte and 00 (an empty LZMA2 stream),
 *     which the record names; any other bytes there are kept as they are;
 *   - the slices' sizes (their headers are made from them).
 * The record is a magic, the bytes it keeps, an INDEX (every chunk's place, sizes and decisions, every gap), and a
 * 24-byte footer pointing at the index. The setup program (INNO's side input) is not in the record: the index holds its
 * size and CRC-32, and the encoder refuses another.
 *
 * Decode refuses unless the container is made again bit for bit: every chunk's made bytes are compared with the
 * original as they are made, the filter is checked to give each block back, the index is read back, and a container
 * whose content and record fit in 32 MiB is encoded again whole through the encoder and compared.
 *
 * Random access: every chunk is a checkpoint, and so is every block of an LZMA2 stream in blocks. A stored chunk's bytes
 * are the content's (filtered again, one 64 KiB block at a time). An LZMA2 or zlib chunk is made by its encoder from its
 * start (or from the block a read falls in), which the encoder handle keeps running forward for the next read; the
 * bytes it made are kept in 8 windows of at most 8 MiB each (64 MiB in all, the oldest window goes first), and a read
 * before what is kept starts that chunk's encoder again (at its start, or at that read's block). One encoder runs at a
 * time per handle (the LZMA2 encoder of a 64 MiB dictionary takes about 700 MiB; of GOG's 256 KiB ones, a few MiB).
 *
 * Bounds (installers come from peers): every count, size and offset is checked before use; setup blocks at most 64 MiB
 * stored and 256 MiB decoded; at most 65536 slices and 2^22 entries of each kind; chunks' decoded bytes at most 1024
 * times the container plus 64 MiB; LZMA2 dictionaries for decoding at most 256 MiB (the decoder's is cut to the chunk's
 * length) and the encoder is used up to property 28 (64 MiB; larger chunks are kept as bytes).
 *
 * A DATA-LESS SETUP PROGRAM (INNOEXE) of a setup data version not read above (S.T.A.L.K.E.R.'s setup-bp.exe, 5.1.10): its
 * loader table says its data is empty (Offset1 = Offset0: no bytes between them, and no slices: Offset1 is not 0), and the
 * setup header's second block, read as every version since 4.1.6 has it (CRC-checked pieces, LZMA1), decodes to no
 * bytes: no data entries. It has no members; its content is empty and its record is the whole setup program (a magic,
 * its bytes, a footer: its size and CRC-32, and the magic again). The first block is only checked to read: no layout of
 * an unread version is assumed. A data-less setup program of a version read above takes the general path (its content
 * its own bytes, no chunks).
 *
 * GOG's "Galaxy" installers (5.6.2) hold most files as stored chunks of their own zlib streams, named by a hash under
 * {tmp} (their scripts inflate and rename them after Inno has installed them): those members are listed as Inno has
 * them, the zlib streams; inflating them is a layer over the member (a zlib format), not this plugin's.
 *
 * VERSION 2 of INNOEXE decodes and encodes as version 1 (its records are version 1's, and either version reads them), and
 * lists one more member: "{srcexe}" (Inno's constant for the setup program), the content's first bytes, which are the
 * setup program's own bytes (its loader, setup header and setup.e32, the data cut out), so that the INNOSETUP plugin
 * decodes them in turn. A file entry that already takes that path keeps it, and the member is "{srcexe}~2" (or ~3, …).
 * A data-less setup program still lists nothing (its bytes are all in the record).
 *
 * VERSION 3 of INNOEXE (arc-galaxy, 12-24) is version 2 with GOG's "Galaxy" installers decoded: each of their {tmp} hash
 * files is a zlib stream (RFC 1950) of one PART of one game file, inflated by the installer's script after Inno has
 * installed it. The setup data says which: a file entry whose AfterInstall and BeforeInstall scripts are exactly
 *     after_install('<MD5 of the part, inflated>', <stored size>, <inflated size>)
 *     before_install('<MD5 of the whole file>', '<its path under {app}>', <number of parts N>)
 * (or the _dependency forms of either, the redistributables') is a file's FIRST part, and the N - 1 file entries right
 * after it, each with the after script alone, are its other parts in order (GOG cuts files over 10 MiB into 10 MiB
 * parts). Such a file (a TARGET) is one member, "{app}/" and its path (Pascal's '' one quote, '\' and '/' separating
 * parts as above), listed where its first part's file entry is, its extents its parts' inflated bytes in part order: so
 * the game file has its own CID, and a part's file entries are not listed. A target is kept only when the headers alone
 * say its parts are what they claim: each part's data entry stored (not compressed by Inno, not filtered, not encrypted),
 * its bytes from its chunk's start and exactly its stored size, at least 7 bytes, its inflated size at most 1032 times
 * that plus 1024; a file of one part whose two MD5s are the same; every data entry of its parts' chunks a part of the
 * same size, inflated size and MD5 in every target that uses it; and no file entry outside the kept targets installing
 * those data entries as they are. Targets that break a rule are dropped until none does (at most 64 rounds, then none is
 * kept); a part file entry that is in no kept target (a stray part, a file missing parts) is listed as version 2 lists it
 * (its {tmp} name, its zlib stream). Data entries are grouped by chunk by their first slice and start.
 *
 * Its CONTENT is version 2's, but each kept part's chunk is there as its INFLATED bytes (the size its after script says)
 * instead of its stored zlib stream. Its RECORD is of LAYOUT 2 when the setup has any kept target (else layout 1, the
 * very bytes versions 1 and 2 write): the index's first number is 2, and a part's chunk (how 3) gives, after its place
 * and sizes, its inflated size, its 2-byte zlib header, where its DEFLATE UNIT is in the record (deflate.h: the stream
 * from after the header to the chunk's end, the Adler-32 its tail; the zlib family's setting when zlib makes it again,
 * zfamily.h, else 7-Zip's emulation, the model or the tokens), that unit's length and its stream's bytes. Decode checks
 * each part's header, that it inflates to exactly the size its script says with its script's MD5, the data entry's
 * SHA-1 over the stored bytes, and each multi-part file's MD5 over its parts joined (when its parts come in part order,
 * as GOG writes them); any of these failing refuses the installer (version 2 takes it). Versions 1 and 2 refuse a record
 * of layout 2; version 3 reads both layouts. Data-less setup programs are as in version 2. VERSION 2 of INNO is the same
 * for slices (GOG's bigger Galaxy installers: Imperator: Rome's setup and its -1.bin); INNO 1 refuses layout 2 records.
 * Random access in a part: its unit is a checkpoint (each part at most 10 MiB inflated); a family unit's encoder keeps
 * its own checkpoints as it runs forward, a token unit is read from its stream's start.
 *
 * Member paths: a file entry's destination as Inno has it, UTF-16 made UTF-8, with '\' and '/' both separating parts
 * (so "{app}\data\a.dat" is "{app}/data/a.dat": Inno's constants stay as the text of the first part); empty and "."
 * parts dropped, ".." made "%2E%2E", control characters %XX, an empty name "%2E". File entries with no data entry (the
 * uninstaller, external files) are not listed. Several file entries of one data entry are one member each, with the
 * same extents; a path already taken by another data entry's file (or by a folder) gets "~2", "~3", … after it, in file
 * entry order, and the same path for the same data entry twice is one member.
 */
#include "vgplugin.h"
#include "deflate.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "md5.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INNO_FBLOCK 65536u                  /* a block of the x86 CALL filter */
#define INNO_MAX_STORED (64u << 20)         /* a setup block as stored */
#define INNO_MAX_HEADER (256u << 20)        /* a setup block decoded */
#define INNO_MAX_SLICES 65536u
#define INNO_MAX_ENTRIES (1u << 22)
#define INNO_MAX_SIDE (256u << 20)          /* a setup program read whole for its CRC */
#define INNO_STEP (1u << 20)                /* bytes moved at a time */
#define INNO_TEE (32u << 20)                /* content + record decode keeps for its whole-container check */
#define INNO_NKEEP 8u                       /* windows of made bytes an encoder keeps */
#define INNO_KEEP_ONE (8u << 20)            /* … each at most this */
#define INNO_MAX_LZMA_ENC_PROP 28u          /* the LZMA2 encoder up to a 64 MiB dictionary */
#define INNO_MAX_LZMA_DEC_DICT (256u << 20)
#define INNO_PROBE_MORE (2u << 20)          /* input a probe gives the encoder past the first sub-block */
#define INNO_ZPROBE (1u << 20)              /* input a zlib probe gives */

enum { MODE_SLICES = 0, MODE_EXE = 1 };
enum { C_STORED = 0, C_ZLIB = 1, C_BZIP2 = 2, C_LZMA1 = 3, C_LZMA2 = 4 };    /* the setup header's compression */
enum { H_STORED = 0, H_LZMA2 = 1, H_ZLIB = 2, H_GALAXY = 3 };                /* how a chunk is made (H_GALAXY: INNOEXE 3) */
enum { G_BYTES = 0, G_TRAILER = 1 };                                         /* a gap's bytes: kept, or Inno's 2 */
#define DF_CALL 0x10u
#define DF_ENCRYPTED 0x40u
#define DF_COMPRESSED 0x80u

static const char REC_MAGIC[8] = { 'V', 'G', 'I', 'N', 'N', 'O', 'R', '1' };
static const char IDX_MAGIC[8] = { 'V', 'G', 'I', 'N', 'N', 'O', 'X', '1' };
static const char DL_MAGIC[8] = { 'V', 'G', 'I', 'N', 'N', 'O', 'D', '1' };    /* a data-less setup program's record */
static const uint8_t CHUNK_ID[4] = { 'z', 'l', 'b', 0x1a };
static const uint8_t SLICE_ID[8] = { 'i', 'd', 's', 'k', 'a', '3', '2', 0x1a };
static const uint8_t TABLE_ID[12] = { 'r', 'D', 'l', 'P', 't', 'S', 0xcd, 0xe6, 0xd7, 0x7b, 0x0b, 0x2a };

/* ------------------------------------------------------------------------------------------------------------------ */
/* small helpers                                                                                                        */

static int fail(char *err, size_t errlen, const char *fmt, ...)
{
    if (err && errlen) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, errlen, fmt, ap);
        va_end(ap);
    }
    return VG_ERR;
}

static uint32_t le16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const uint8_t *p) { return le16(p) | le16(p + 2) << 16; }
static uint64_t le64(const uint8_t *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void st32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint64_t min64(uint64_t a, uint64_t b) { return a < b ? a : b; }

static uint32_t crc32_of(uint32_t c, const void *p, size_t n)
{
    const uint8_t *b = p;
    while (n) { uInt k = (uInt)min64(n, 1u << 30); c = (uint32_t)crc32(c, b, k); b += k; n -= k; }
    return c;
}

/* n bytes at `at` of a reader, all inside it */
static int rread(const vg_reader *r, uint64_t at, void *b, size_t n)
{
    if (n == 0) return VG_OK;
    if (at > r->size || n > r->size - at) return VG_ERR;
    return r->read(r->ctx, at, b, n) == VG_OK ? VG_OK : VG_ERR;
}

static void *zalloc_n(size_t n, size_t s) { return calloc(n ? n : 1, s); }

/* A growing byte buffer. Running out of memory sets oom and turns every later put into nothing: the caller checks once. */
typedef struct buf { uint8_t *p; size_t n, cap; int oom; } buf;

static int buf_room(buf *b, size_t add)
{
    if (b->oom) return 0;
    if (add > SIZE_MAX / 4 - b->n) { b->oom = 1; return 0; }
    if (b->n + add <= b->cap) return 1;
    size_t c = b->cap ? b->cap : 256;
    while (c < b->n + add) c *= 2;
    uint8_t *q = realloc(b->p, c);
    if (!q) { b->oom = 1; return 0; }
    b->p = q; b->cap = c;
    return 1;
}
static void buf_put(buf *b, const void *d, size_t n) { if (n && buf_room(b, n)) { memcpy(b->p + b->n, d, n); b->n += n; } }
static void buf_u8(buf *b, unsigned v) { uint8_t c = (uint8_t)v; buf_put(b, &c, 1); }
static void buf_v(buf *b, uint64_t v)   /* LEB128 */
{
    uint8_t t[10]; size_t n = 0;
    do { t[n] = (uint8_t)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    buf_put(b, t, n);
}
static void buf_free(buf *b) { free(b->p); memset(b, 0, sizeof *b); }

/* A cursor over bytes. Reading past the end sets bad and gives zeros: the caller checks bad. */
typedef struct cur { const uint8_t *p; size_t n, i; int bad; } cur;

static unsigned cur_u8(cur *c)
{
    if (c->i >= c->n) { c->bad = 1; return 0; }
    return c->p[c->i++];
}
static uint64_t cur_v(cur *c)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        unsigned b = cur_u8(c);
        if (c->bad) return 0;
        if (s == 63 && (b & 0x7e)) { c->bad = 1; return 0; }
        v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return v;
    }
    c->bad = 1;
    return 0;
}
static const uint8_t *cur_take(cur *c, uint64_t n)
{
    if (c->bad || n > c->n - c->i) { c->bad = 1; return NULL; }
    const uint8_t *p = c->p + c->i;
    c->i += (size_t)n;
    return p;
}
static uint32_t cur_u32(cur *c) { const uint8_t *p = cur_take(c, 4); return p ? le32(p) : 0; }
/* an Inno string: a 32-bit length, then its bytes */
static const uint8_t *cur_str(cur *c, uint32_t *len)
{
    *len = cur_u32(c);
    return cur_take(c, *len);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* SHA-1 (FIPS 180-1), for the data entries' checksums                                                                  */

typedef struct sha1 { uint32_t h[5]; uint64_t n; uint8_t b[64]; uint32_t bn; } sha1;

static uint32_t rol(uint32_t x, int s) { return x << s | x >> (32 - s); }
static void sha1_block(sha1 *s, const uint8_t *p)
{
    uint32_t w[80], a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e;
}
static void sha1_init(sha1 *s)
{
    static const uint32_t h0[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    memcpy(s->h, h0, sizeof h0); s->n = 0; s->bn = 0;
}
static void sha1_update(sha1 *s, const uint8_t *p, size_t n)
{
    s->n += n;
    if (s->bn) {
        size_t k = min64(n, 64 - s->bn);
        memcpy(s->b + s->bn, p, k); s->bn += (uint32_t)k; p += k; n -= k;
        if (s->bn == 64) { sha1_block(s, s->b); s->bn = 0; }
    }
    while (n >= 64) { sha1_block(s, p); p += 64; n -= 64; }
    if (n) { memcpy(s->b, p, n); s->bn = (uint32_t)n; }
}
static void sha1_final(sha1 *s, uint8_t out[20])
{
    uint64_t bits = s->n * 8;
    uint8_t pad = 0x80, z = 0, len[8];
    sha1_update(s, &pad, 1);
    while (s->bn != 56) sha1_update(s, &z, 1);
    for (int i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha1_update(s, len, 8);
    for (int i = 0; i < 5; i++) { out[4 * i] = (uint8_t)(s->h[i] >> 24); out[4 * i + 1] = (uint8_t)(s->h[i] >> 16); out[4 * i + 2] = (uint8_t)(s->h[i] >> 8); out[4 * i + 3] = (uint8_t)s->h[i]; }
}

static uint64_t lzma2_dict(unsigned prop) { return prop >= 40 ? 0xFFFFFFFFu : (uint64_t)(2u | (prop & 1)) << (prop / 2 + 11); }

/* ------------------------------------------------------------------------------------------------------------------ */
/* the setup loader's offset table: PE resource RCDATA #11111                                                           */

typedef struct pe { uint32_t nsec; uint8_t sec[96 * 40]; } pe;

static int pe_rva(const pe *P, uint32_t rva, uint32_t len, const vg_reader *r, uint64_t *off)
{
    for (uint32_t i = 0; i < P->nsec; i++) {
        const uint8_t *s = P->sec + 40 * i;
        uint32_t vsize = le32(s + 8), va = le32(s + 12), rsize = le32(s + 16), ptr = le32(s + 20);
        uint32_t span = vsize > rsize ? vsize : rsize;
        if (rva >= va && rva - va < span && (uint64_t)rva - va + len <= rsize) {
            *off = (uint64_t)ptr + (rva - va);
            return *off <= r->size && len <= r->size - *off ? VG_OK : VG_ERR;
        }
    }
    return VG_ERR;
}

/* the entry of a resource directory at `dir` (an offset from the resource root) whose ID is id, or the first when
 * id < 0: its OffsetToData */
static int pe_find(const vg_reader *r, uint64_t root, uint32_t rsize, uint32_t dir, int64_t id, uint32_t *to)
{
    uint8_t h[16], e[8];
    if ((uint64_t)dir + 16 > rsize || rread(r, root + dir, h, 16)) return VG_ERR;
    uint32_t named = le16(h + 12), ids = le16(h + 14);
    if (named + ids > 4096) return VG_ERR;
    for (uint32_t i = 0; i < named + ids; i++) {
        uint64_t at = (uint64_t)dir + 16 + 8u * i;
        if (at + 8 > rsize || rread(r, root + at, e, 8)) return VG_ERR;
        uint32_t name = le32(e);
        if (id < 0 || (!(name & 0x80000000u) && name == (uint32_t)id)) { *to = le32(e + 4); return VG_OK; }
    }
    return VG_ERR;
}

static int find_table(const vg_reader *r, uint64_t *at, uint32_t *len)
{
    uint8_t d[64], h[24], o[240];
    if (rread(r, 0, d, 64) || d[0] != 'M' || d[1] != 'Z') return VG_ERR;
    const uint32_t lfa = le32(d + 0x3c);
    if (rread(r, lfa, h, 24) || memcmp(h, "PE\0\0", 4) != 0) return VG_ERR;
    pe P;
    P.nsec = le16(h + 6);
    const uint32_t optsize = le16(h + 20);
    if (P.nsec == 0 || P.nsec > 96 || optsize < 2 || optsize > sizeof o) return VG_ERR;
    if (rread(r, (uint64_t)lfa + 24, o, optsize)) return VG_ERR;
    const uint32_t magic = le16(o), ddat = magic == 0x10b ? 96 : magic == 0x20b ? 112 : 0;
    if (!ddat || optsize < ddat + 24 || le32(o + ddat - 4) < 3) return VG_ERR;
    const uint32_t res_rva = le32(o + ddat + 16), res_size = le32(o + ddat + 20);
    if (rread(r, (uint64_t)lfa + 24 + optsize, P.sec, 40u * P.nsec)) return VG_ERR;
    uint64_t root, data;
    uint32_t t, n, l;
    uint8_t de[16];
    if (res_size < 16 || pe_rva(&P, res_rva, 16, r, &root)) return VG_ERR;
    const uint32_t rs = (uint32_t)min64(res_size, r->size - root);
    if (pe_find(r, root, rs, 0, 10, &t) || !(t & 0x80000000u)) return VG_ERR;                     /* RT_RCDATA */
    if (pe_find(r, root, rs, t & 0x7fffffffu, 11111, &n) || !(n & 0x80000000u)) return VG_ERR;   /* #11111 */
    if (pe_find(r, root, rs, n & 0x7fffffffu, -1, &l) || (l & 0x80000000u)) return VG_ERR;       /* its language */
    if ((uint64_t)l + 16 > rs || rread(r, root + l, de, 16)) return VG_ERR;
    if (pe_rva(&P, le32(de), le32(de + 4), r, &data)) return VG_ERR;
    *at = data; *len = le32(de + 4);
    return VG_OK;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the setup header                                                                                                     */

typedef struct dentry {
    uint32_t first, last, start;     /* its chunk: first and last slice, and where it starts in the first */
    uint64_t sub, size, csize;       /* its bytes in the chunk's decoded stream; the chunk's compressed size */
    uint8_t sha1[20];
    uint32_t flags;
} dentry;
/* name, aft, bef: in the first setup block, UTF-16LE (aft, bef: the AfterInstall and BeforeInstall scripts, which GOG's
 * Galaxy installers use to join their parts: INNOEXE 3) */
typedef struct fentry { uint32_t loc; size_t name, namelen, aft, aftlen, bef, beflen; } fentry;
/* (INNOEXE 3) a GOG Galaxy target: a game file made of the parts in file entries f0 .. f0 + n - 1 */
typedef struct gtarget { uint32_t f0, n; size_t path, pathlen; uint8_t md5[16]; } gtarget;

typedef struct setup {
    int ver;
    uint32_t comp;
    uint64_t size, total, off0, off1;
    uint32_t nd, nf;
    dentry *d;
    fentry *f;
    uint8_t *h;                      /* the first setup block, decoded (the file entries' names point into it) */
    /* (INNOEXE 3) GOG Galaxy parts, from the file entries' scripts (galaxy_build); NULL when it has not run */
    uint64_t *gusize;                /* each data entry: its part's inflated size, or UINT64_MAX when it is not a part */
    uint8_t *gmd5;                   /* each data entry: its part's MD5, inflated (16 bytes) */
    uint32_t ngt; gtarget *gt;       /* the targets */
    uint32_t *gfile, *gpart;         /* each file entry: its target (UINT32_MAX: none) and which part it is */
} setup;

/* A setup data version read. The setup header's first block: nstr strings, the 16 entry counts, the Windows version
 * range (20 bytes), then `fixed` bytes of fields (compression at `compat` among them) and the entries. Its second block:
 * the data entries, `desize` bytes each (chunk place and sizes, the SHA-1, the file time and version, the flags as a
 * 16-bit set at byte 72, and from 6.3 a byte for how Inno signs the file). From innoextract's reading of each version
 * (its header.cpp, data.cpp): 5.5.6 added the setup mutex (a string); 5.5.7 dropped the image back color and added the image alpha format; 5.6.1 moved
 * ChangesEnvironment and ChangesAssociations from flags to strings (2 more); 6.0 added the wizard style and resize
 * percentages (9 bytes), the privileges override set (1) and three header flags; 6.3 made the architectures strings (2
 * more strings, their two 1-byte sets gone), added the UninstallLogging flag (49 flags: 7 bytes) and the data entries'
 * sign byte (the Sign and SignOnce flags gone from their set). The language, message, permission, type, component, task,
 * folder and file entries are alike from 5.5.0 to 6.3. */
typedef struct sver { const char *id; int ver; uint32_t nstr, fixed, compat, desize; } sver;
static const sver kVersions[] = {
    { "Inno Setup Setup Data (5.5.0) (u)", 550, 31, 76, 57, 74 },
    { "Inno Setup Setup Data (5.5.6) (u)", 556, 32, 76, 57, 74 },   /* 5.5.6: the setup mutex string */
    { "Inno Setup Setup Data (5.5.7) (u)", 557, 32, 73, 54, 74 },
    { "Inno Setup Setup Data (5.6.2) (u)", 562, 34, 73, 54, 74 },
    { "Inno Setup Setup Data (6.0.0) (u)", 600, 34, 83, 64, 74 },
    { "Inno Setup Setup Data (6.1.0) (u)", 610, 34, 83, 64, 74 },   /* Inno Setup 6.1.0 to 6.2.2 */
    { "Inno Setup Setup Data (6.3.0)", 630, 36, 82, 64, 75 },       /* 6.3.0 to 6.3.3: every 6.3 build is Unicode */
};

static void setup_free(setup *S)
{
    free(S->d); free(S->f); free(S->h);
    free(S->gusize); free(S->gmd5); free(S->gt); free(S->gfile); free(S->gpart);
    memset(S, 0, sizeof *S);
}

static const sver *version_of(const char *id)
{
    for (size_t i = 0; i < sizeof kVersions / sizeof kVersions[0]; i++) if (strcmp(id, kVersions[i].id) == 0) return &kVersions[i];
    return NULL;
}

/* a setup block at `at`: its bytes (LZMA1 decoded when it is compressed), and where it ends */
static int setup_block(const vg_reader *r, uint64_t at, buf *out, uint64_t *end, char *err, size_t errlen)
{
    uint8_t h[9];
    if (rread(r, at, h, 9)) return fail(err, errlen, "a setup block's header does not read");
    if (crc32_of(0, h + 4, 5) != le32(h)) return fail(err, errlen, "a setup block's header CRC differs");
    const uint32_t stored = le32(h + 4);
    if (stored > INNO_MAX_STORED || at + 9 > r->size || stored > r->size - at - 9) return fail(err, errlen, "a setup block is past the setup program's end");
    buf raw = { 0 };
    uint8_t piece[4096 + 4];
    uint64_t p = at + 9, left = stored;
    while (left) {
        if (left < 5) { buf_free(&raw); return fail(err, errlen, "a setup block ends inside a piece's CRC"); }
        size_t n = (size_t)min64(4096, left - 4);
        if (rread(r, p, piece, n + 4)) { buf_free(&raw); return fail(err, errlen, "a setup block does not read"); }
        if (crc32_of(0, piece + 4, n) != le32(piece)) { buf_free(&raw); return fail(err, errlen, "a setup block's piece CRC differs"); }
        buf_put(&raw, piece + 4, n);
        p += n + 4; left -= n + 4;
    }
    if (raw.oom) { buf_free(&raw); return fail(err, errlen, "out of memory"); }
    *end = p;
    if (!h[8]) { *out = raw; return VG_OK; }
    /* LZMA1: 5 property bytes, then the stream (decoded until its input ends or its end mark) */
    if (raw.n < 5 || le32(raw.p + 1) > INNO_MAX_HEADER) { buf_free(&raw); return fail(err, errlen, "a setup block's LZMA properties are not ones read"); }
    /* decoded until its end mark, or until a symbol would need bytes past its input (into a buffer that grows) */
    buf o = { 0 };
    int rc = VG_OK;
    for (size_t cap = raw.n * 4 > (1u << 20) ? raw.n * 4 : (1u << 20);; cap *= 2) {
        if (cap > (size_t)INNO_MAX_HEADER + 1) cap = (size_t)INNO_MAX_HEADER + 1;
        buf_free(&o);
        if (!buf_room(&o, cap)) { rc = fail(err, errlen, "out of memory"); break; }
        size_t dn, sn;
        int st;
        if (lzma1_decode_mem(raw.p, raw.p + 5, raw.n - 5, o.p, cap, LZ1_UNTIL, &dn, &sn, &st) != 0) { rc = fail(err, errlen, "a setup block's LZMA stream is damaged"); break; }
        o.n = dn;
        if (st != LZ1_STATUS_FULL) break;
        if (cap > INNO_MAX_HEADER) { rc = fail(err, errlen, "a setup block decodes to more than %u bytes", INNO_MAX_HEADER); break; }
    }
    buf_free(&raw);
    if (rc) { buf_free(&o); return rc; }
    *out = o;
    return VG_OK;
}

/* skips n entries of k strings and then `fixed` bytes each */
static void skip_entries(cur *c, uint32_t n, uint32_t k, uint32_t fixed)
{
    uint32_t len;
    for (uint32_t i = 0; i < n && !c->bad; i++) {
        for (uint32_t j = 0; j < k; j++) cur_str(c, &len);
        cur_take(c, fixed);
    }
}

/* the setup program's loader table and setup header: its data entries and file entries */
static int setup_parse(const vg_reader *r, setup *S, char *err, size_t errlen)
{
    memset(S, 0, sizeof *S);
    S->size = r->size;
    uint64_t tat; uint32_t tlen;
    uint8_t t[44];
    if (find_table(r, &tat, &tlen) || tlen < 44 || rread(r, tat, t, 44)) return fail(err, errlen, "no Inno Setup loader table (PE resource RCDATA #11111)");
    if (memcmp(t, TABLE_ID, 12) != 0) return fail(err, errlen, "the loader table is not one of Inno Setup 5.1.5 or later");
    if (le32(t + 12) != 1) return fail(err, errlen, "the loader table's version is %u, not 1", le32(t + 12));
    if (crc32_of(0, t, 40) != le32(t + 40)) return fail(err, errlen, "the loader table's CRC differs");
    S->total = le32(t + 16); S->off0 = le32(t + 32); S->off1 = le32(t + 36);
    if (S->total > r->size || S->off0 + 64 > S->total || (S->off1 && S->off1 > S->off0)) return fail(err, errlen, "the loader table's offsets are past the setup program");
    char id[65];
    if (rread(r, S->off0, id, 64)) return fail(err, errlen, "the setup header does not read");
    id[64] = 0;
    const sver *V = version_of(id);
    if (!V) {
        for (int i = 0; i < 64; i++) if ((unsigned char)id[i] < 0x20 || (unsigned char)id[i] > 0x7e) id[i] = id[i] ? '?' : 0;
        return fail(err, errlen, "setup data \"%s\" is not a version this plugin reads (5.5.0, 5.5.6, 5.5.7, 5.6.2, 6.0.0, 6.1.0 Unicode; 6.3.0)", id);
    }
    S->ver = V->ver;
    buf h1 = { 0 }, h2 = { 0 };
    uint64_t e1, e2;
    if (setup_block(r, S->off0 + 64, &h1, &e1, err, errlen)) return VG_ERR;
    if (setup_block(r, e1, &h2, &e2, err, errlen)) { buf_free(&h1); return VG_ERR; }
    S->h = h1.p;
    cur c = { h1.p, h1.n, 0, 0 };
    uint32_t len, cnt[16];
    for (uint32_t i = 0; i < V->nstr; i++) cur_str(&c, &len);
    for (int i = 0; i < 16; i++) { cnt[i] = cur_u32(&c); if (cnt[i] > INNO_MAX_ENTRIES) c.bad = 1; }
    const uint8_t *fx = cur_take(&c, 20 + V->fixed);
    if (c.bad || !fx) { buf_free(&h2); return fail(err, errlen, "the setup header is cut short"); }
    S->comp = fx[20 + V->compat];
    if (S->comp > C_LZMA2) { buf_free(&h2); return fail(err, errlen, "the setup header's compression %u is not one Inno has", S->comp); }
    skip_entries(&c, cnt[0], 10, 21);   /* languages */
    skip_entries(&c, cnt[1], 2, 4);     /* custom messages */
    skip_entries(&c, cnt[2], 1, 0);     /* permissions */
    skip_entries(&c, cnt[3], 4, 30);    /* types */
    skip_entries(&c, cnt[4], 5, 42);    /* components */
    skip_entries(&c, cnt[5], 6, 26);    /* tasks */
    skip_entries(&c, cnt[6], 7, 27);    /* folders */
    S->nf = cnt[7];
    S->f = zalloc_n(S->nf, sizeof *S->f);
    if (!S->f) { buf_free(&h2); return fail(err, errlen, "out of memory"); }
    for (uint32_t i = 0; i < S->nf && !c.bad; i++) {
        const uint8_t *dst = NULL;
        const uint8_t *aft = NULL, *bef = NULL;
        for (int j = 0; j < 10; j++) {
            const uint8_t *s = cur_str(&c, &len);
            if (j == 1) { dst = s; S->f[i].namelen = len; }
            if (j == 8) { aft = s; S->f[i].aftlen = len; }
            if (j == 9) { bef = s; S->f[i].beflen = len; }
        }
        const uint8_t *q = cur_take(&c, 43);
        if (c.bad || !q) break;
        S->f[i].name = (size_t)(dst - h1.p);
        S->f[i].aft = aft ? (size_t)(aft - h1.p) : 0;
        S->f[i].bef = bef ? (size_t)(bef - h1.p) : 0;
        S->f[i].loc = le32(q + 20);
    }
    if (c.bad) { buf_free(&h2); return fail(err, errlen, "the setup header's entries are cut short"); }
    S->nd = cnt[8];
    if ((uint64_t)S->nd * V->desize != h2.n) { buf_free(&h2); return fail(err, errlen, "the data entries block is %zu bytes, not %u entries of %u", h2.n, S->nd, V->desize); }
    S->d = zalloc_n(S->nd, sizeof *S->d);
    if (!S->d) { buf_free(&h2); return fail(err, errlen, "out of memory"); }
    for (uint32_t i = 0; i < S->nd; i++) {
        const uint8_t *q = h2.p + (size_t)i * V->desize;
        dentry *D = &S->d[i];
        D->first = le32(q); D->last = le32(q + 4); D->start = le32(q + 8);
        D->sub = le64(q + 12); D->size = le64(q + 20); D->csize = le64(q + 28);
        memcpy(D->sha1, q + 36, 20);
        D->flags = le16(q + 72);
        if (D->sub > (1ull << 50) || D->size > (1ull << 50) || D->csize > (1ull << 50)) { buf_free(&h2); return fail(err, errlen, "data entry %u's sizes are not ones an installer has", i); }
    }
    buf_free(&h2);
    return VG_OK;
}

/* A data-less setup program of a version setup_parse does not read (the rule at the top): VG_OK, or why not */
static int dataless_parse(const vg_reader *r, char *err, size_t errlen)
{
    uint64_t tat; uint32_t tlen;
    uint8_t t[44];
    if (find_table(r, &tat, &tlen) || tlen < 44 || rread(r, tat, t, 44) || memcmp(t, TABLE_ID, 12) != 0 || le32(t + 12) != 1 || crc32_of(0, t, 40) != le32(t + 40))
        return fail(err, errlen, "no Inno Setup loader table of version 1");
    const uint64_t total = le32(t + 16), off0 = le32(t + 32), off1 = le32(t + 36);
    if (total > r->size || off0 + 64 > total) return fail(err, errlen, "the loader table's offsets are past the setup program");
    if (!off1 || off1 != off0) return fail(err, errlen, "the setup program has data");
    char id[65];
    if (rread(r, off0, id, 64)) return fail(err, errlen, "the setup header does not read");
    id[64] = 0;
    if (memcmp(id, "Inno Setup Setup Data (", 23) != 0) return fail(err, errlen, "no setup header at the loader table's Offset0");
    if (version_of(id)) return fail(err, errlen, "a setup data version read in full");
    buf h1 = { 0 }, h2 = { 0 };
    uint64_t e1, e2;
    if (setup_block(r, off0 + 64, &h1, &e1, err, errlen)) return VG_ERR;
    buf_free(&h1);
    if (setup_block(r, e1, &h2, &e2, err, errlen)) return VG_ERR;
    const size_t nd = h2.n;
    buf_free(&h2);
    if (e2 > total) return fail(err, errlen, "the setup header is past the setup program");
    if (nd) return fail(err, errlen, "the setup header has data entries (%zu bytes of them)", nd);
    return VG_OK;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* (INNOEXE 3) GOG Galaxy parts: the file entries' scripts                                                              */

/* a cursor over a UTF-16LE script, in code units */
typedef struct u16c { const uint8_t *p; size_t n, i; } u16c;
static int u16_lit(u16c *c, const char *s)
{
    const size_t k = strlen(s);
    if (k > c->n - c->i) return 0;
    for (size_t j = 0; j < k; j++) if (le16(c->p + 2 * (c->i + j)) != (uint8_t)s[j]) return 0;
    c->i += k;
    return 1;
}
static int u16_hex(u16c *c, uint8_t out[16])
{
    if (32 > c->n - c->i) return 0;
    for (int j = 0; j < 32; j++) {
        const uint32_t u = le16(c->p + 2 * (c->i + j));
        const int v = u >= '0' && u <= '9' ? (int)(u - '0') : u >= 'a' && u <= 'f' ? (int)(u - 'a' + 10) : u >= 'A' && u <= 'F' ? (int)(u - 'A' + 10) : -1;
        if (v < 0) return 0;
        if (j % 2 == 0) out[j / 2] = (uint8_t)(v << 4); else out[j / 2] |= (uint8_t)v;
    }
    c->i += 32;
    return 1;
}
static int u16_num(u16c *c, uint64_t *v)
{
    size_t k = 0;
    *v = 0;
    while (c->i < c->n && k < 16) {
        const uint32_t u = le16(c->p + 2 * c->i);
        if (u < '0' || u > '9') break;
        *v = *v * 10 + (u - '0'); c->i++; k++;
    }
    return k > 0;
}

/* after_install('<MD5 of the part, inflated>', <stored size>, <inflated size>) (or after_install_dependency): 1 when the
 * script is exactly that */
static int parse_after(const uint8_t *p, size_t n, uint8_t md5[16], uint64_t *cs, uint64_t *us)
{
    if (n % 2) return 0;
    u16c c = { p, n / 2, 0 };
    if (!u16_lit(&c, "after_install")) return 0;
    u16_lit(&c, "_dependency");
    return u16_lit(&c, "('") && u16_hex(&c, md5) && u16_lit(&c, "', ") && u16_num(&c, cs) && u16_lit(&c, ", ") && u16_num(&c, us)
        && u16_lit(&c, ")") && c.i == c.n;
}
/* before_install('<MD5 of the whole file>', '<its path>', <number of parts>) (or before_install_dependency): 1 when the
 * script is exactly that; the path (Pascal's '' for a quote kept) as [*at, *at + *len) bytes of p */
static int parse_before(const uint8_t *p, size_t n, uint8_t md5[16], size_t *at, size_t *len, uint64_t *parts)
{
    if (n % 2) return 0;
    u16c c = { p, n / 2, 0 };
    if (!u16_lit(&c, "before_install")) return 0;
    u16_lit(&c, "_dependency");
    if (!u16_lit(&c, "('") || !u16_hex(&c, md5) || !u16_lit(&c, "', '")) return 0;
    const size_t s = c.i;
    for (;;) {
        if (c.i >= c.n) return 0;
        if (le16(p + 2 * c.i) == '\'') {
            if (c.i + 1 < c.n && le16(p + 2 * (c.i + 1)) == '\'') { c.i += 2; continue; }
            break;
        }
        c.i++;
    }
    if (c.i == s) return 0;
    *at = 2 * s; *len = 2 * (c.i - s);
    return u16_lit(&c, "', ") && u16_num(&c, parts) && u16_lit(&c, ")") && c.i == c.n;
}

typedef struct gkey { uint64_t key; uint32_t d; } gkey;
static int gkey_cmp(const void *a, const void *b)
{
    const gkey *x = a, *y = b;
    if (x->key != y->key) return x->key < y->key ? -1 : 1;
    return x->d < y->d ? -1 : x->d > y->d;
}

#define INNO_GX_ROUNDS 64u

/* The GOG Galaxy targets of a setup (the rule at the top, INNOEXE 3): S->gusize and the rest filled in (none found is not
 * an error: every gusize is then UINT64_MAX) */
static int galaxy_build(setup *S, char *err, size_t errlen)
{
    const uint32_t nf = S->nf, nd = S->nd;
    typedef struct gf { uint8_t pm[16], wm[16]; uint64_t cs, us, n; size_t path, plen; uint8_t a, b; } gf;
    gf *F = zalloc_n(nf, sizeof *F);
    gtarget *T = zalloc_n(nf, sizeof *T);
    uint8_t *alive = zalloc_n(nf, 1), *claim = zalloc_n(nd, 1), *conf = zalloc_n(nd, 1);
    uint64_t *cus = zalloc_n(nd, sizeof *cus);
    uint8_t *cmd5 = zalloc_n(nd, 16);
    gkey *K = zalloc_n(nd, sizeof *K);
    S->gfile = zalloc_n(nf, sizeof *S->gfile); S->gpart = zalloc_n(nf, sizeof *S->gpart);
    S->gusize = zalloc_n(nd, sizeof *S->gusize); S->gmd5 = zalloc_n(nd, 16);
    int rc = VG_ERR;
    if (!F || !T || !alive || !claim || !conf || !cus || !cmd5 || !K || !S->gfile || !S->gpart || !S->gusize || !S->gmd5) { fail(err, errlen, "out of memory"); goto out; }
    for (uint32_t i = 0; i < nf; i++) {
        S->gfile[i] = UINT32_MAX;
        if (S->f[i].loc >= nd) continue;
        F[i].a = (uint8_t)parse_after(S->h + S->f[i].aft, S->f[i].aftlen, F[i].pm, &F[i].cs, &F[i].us);
        F[i].b = (uint8_t)parse_before(S->h + S->f[i].bef, S->f[i].beflen, F[i].wm, &F[i].path, &F[i].plen, &F[i].n);
        F[i].path += S->f[i].bef;
    }
    /* the targets: a file entry with both scripts, then the entries of its other parts (the after script alone) */
    uint32_t nt = 0;
    for (uint32_t i = 0; i < nf;) {
        int ok = F[i].a && F[i].b && F[i].n >= 1 && F[i].n <= nf - i;
        for (uint64_t j = 1; ok && j < F[i].n; j++) if (!F[i + j].a || F[i + j].b || S->f[i + j].loc >= nd) ok = 0;
        if (!ok) { i++; continue; }
        gtarget *G = &T[nt];
        G->f0 = i; G->n = (uint32_t)F[i].n; G->path = F[i].path; G->pathlen = F[i].plen;
        memcpy(G->md5, F[i].wm, 16);
        /* one part: the whole file is the part; and each part's data entry stored as it is, the stored size its own */
        alive[nt] = G->n > 1 || memcmp(F[i].wm, F[i].pm, 16) == 0;
        for (uint32_t j = 0; j < G->n; j++) {
            const gf *P = &F[i + j];
            const dentry *D = &S->d[S->f[i + j].loc];
            if ((D->flags & (DF_COMPRESSED | DF_CALL | DF_ENCRYPTED)) || D->sub != 0 || D->size != P->cs || P->cs < 7 || P->us > P->cs * 1032 + 1024) alive[nt] = 0;
            S->gfile[i + j] = nt; S->gpart[i + j] = j;
        }
        nt++;
        i += G->n;
    }
    /* the data entries by chunk (the same first slice and start: the same chunk) */
    for (uint32_t d = 0; d < nd; d++) { K[d].key = (uint64_t)S->d[d].first << 32 | S->d[d].start; K[d].d = d; }
    qsort(K, nd, sizeof *K, gkey_cmp);
    /* drop every target that a data entry's other uses contradict, until none does */
    uint32_t round = 0;
    for (;; round++) {
        if (round == INNO_GX_ROUNDS) { memset(alive, 0, nf); break; }
        memset(claim, 0, nd); memset(conf, 0, nd);
        for (uint32_t t = 0; t < nt; t++) {
            if (!alive[t]) continue;
            for (uint32_t j = 0; j < T[t].n; j++) {
                const uint32_t f = T[t].f0 + j, d = S->f[f].loc;
                if (!claim[d]) { claim[d] = 1; cus[d] = F[f].us; memcpy(cmd5 + 16 * (size_t)d, F[f].pm, 16); }
                else if (cus[d] != F[f].us || memcmp(cmd5 + 16 * (size_t)d, F[f].pm, 16) != 0) conf[d] = 1;
            }
        }
        /* a file entry outside the targets that installs a part's bytes as they are */
        for (uint32_t i = 0; i < nf; i++) {
            const uint32_t d = S->f[i].loc;
            if (d < nd && claim[d] && (S->gfile[i] == UINT32_MAX || !alive[S->gfile[i]])) conf[d] = 1;
        }
        /* a chunk of a part holds that part alone (every data entry of it the same part) */
        for (uint32_t a = 0; a < nd;) {
            uint32_t b = a + 1;
            while (b < nd && K[b].key == K[a].key) b++;
            int any = 0, mixed = 0;
            const dentry *D0 = &S->d[K[a].d];
            for (uint32_t k = a; k < b; k++) {
                const uint32_t d = K[k].d;
                if (claim[d]) any = 1; else mixed = 1;
                if (S->d[d].sub != D0->sub || S->d[d].size != D0->size) mixed = 1;
                if (claim[d] && claim[K[a].d] && (cus[d] != cus[K[a].d] || memcmp(cmd5 + 16 * (size_t)d, cmd5 + 16 * (size_t)K[a].d, 16) != 0)) mixed = 1;
            }
            if (any && mixed) for (uint32_t k = a; k < b; k++) if (claim[K[k].d]) conf[K[k].d] = 1;
            a = b;
        }
        int changed = 0;
        for (uint32_t t = 0; t < nt; t++) {
            if (!alive[t]) continue;
            for (uint32_t j = 0; j < T[t].n; j++) if (conf[S->f[T[t].f0 + j].loc]) { alive[t] = 0; changed = 1; break; }
        }
        if (!changed) break;
    }
    /* what is kept */
    uint32_t *remap = zalloc_n(nt, sizeof *remap);
    if (!remap) { fail(err, errlen, "out of memory"); goto out; }
    S->ngt = 0;
    for (uint32_t t = 0; t < nt; t++) { remap[t] = alive[t] ? S->ngt : UINT32_MAX; if (alive[t]) T[S->ngt++] = T[t]; }
    for (uint32_t i = 0; i < nf; i++) if (S->gfile[i] != UINT32_MAX) S->gfile[i] = remap[S->gfile[i]];
    free(remap);
    for (uint32_t d = 0; d < nd; d++) {
        S->gusize[d] = UINT64_MAX;
        memset(S->gmd5 + 16 * (size_t)d, 0, 16);
    }
    for (uint32_t t = 0; t < S->ngt; t++)
        for (uint32_t j = 0; j < T[t].n; j++) {
            const uint32_t f = T[t].f0 + j, d = S->f[f].loc;
            S->gusize[d] = F[f].us; memcpy(S->gmd5 + 16 * (size_t)d, F[f].pm, 16);
        }
    S->gt = T; T = NULL;
    rc = VG_OK;
out:
    free(F); free(T); free(alive); free(claim); free(conf); free(cus); free(cmd5); free(K);
    return rc;
}

/* a file entry's destination as a member path (the rule at the top); NULL, or why not */
static const char *dest_path(const uint8_t *u16, size_t n, char *out, size_t *on)
{
    size_t o = 0, part = 0;
    if (n % 2) return "is not UTF-16";
    for (size_t i = 0; i <= n; i += 2) {
        uint32_t u = 0;
        int sep = i == n;
        if (!sep) {
            u = le16(u16 + i);
            if (u >= 0xD800 && u < 0xDC00 && i + 2 < n && le16(u16 + i + 2) >= 0xDC00 && le16(u16 + i + 2) < 0xE000) {
                u = 0x10000 + ((u - 0xD800) << 10) + (le16(u16 + i + 2) - 0xDC00);
                i += 2;
            } else if (u >= 0xD800 && u < 0xE000) u = 0xFFFD;
            sep = u == '\\' || u == '/';
        }
        if (sep) {
            size_t plen = o - part;
            if (plen == 0) continue;
            if (plen == 1 && out[part] == '.') { o = part; continue; }
            if (plen == 2 && out[part] == '.' && out[part + 1] == '.') { o = part; if (o + 6 > VG_MAX_PATH) return "is too long"; memcpy(out + o, "%2E%2E", 6); o += 6; }
            if (i < n) { if (o + 1 > VG_MAX_PATH) return "is too long"; out[o++] = '/'; part = o; }
            continue;
        }
        if (o + 4 > VG_MAX_PATH) return "is too long";
        if (u < 0x20 || u == 0x7f) o += (size_t)sprintf(out + o, "%%%02X", (unsigned)u);
        else if (u < 0x80) out[o++] = (char)u;
        else if (u < 0x800) { out[o++] = (char)(0xC0 | u >> 6); out[o++] = (char)(0x80 | (u & 63)); }
        else if (u < 0x10000) { out[o++] = (char)(0xE0 | u >> 12); out[o++] = (char)(0x80 | ((u >> 6) & 63)); out[o++] = (char)(0x80 | (u & 63)); }
        else { out[o++] = (char)(0xF0 | u >> 18); out[o++] = (char)(0x80 | ((u >> 12) & 63)); out[o++] = (char)(0x80 | ((u >> 6) & 63)); out[o++] = (char)(0x80 | (u & 63)); }
    }
    while (o && out[o - 1] == '/') o--;
    if (o == 0) { memcpy(out, "%2E", 3); o = 3; }
    out[o] = 0;
    *on = o;
    return NULL;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the data's layout: slices, chunks, the content                                                                       */

typedef struct region { uint64_t at, n; } region;   /* a filtered file in its chunk's decoded stream */
typedef struct chunk {
    uint64_t dpos, csize, ulen, cstart;   /* its "zlb\x1a" in the data stream; its sizes; its decoded bytes' place */
    uint64_t clen;                        /* its bytes in the content: ulen, or a Galaxy part's inflated size */
    uint32_t e0, ne;                      /* its data entries: ord[e0 .. e0 + ne), by suboffset */
    uint32_t r0, nr;                      /* its filtered files: rg[r0 .. r0 + nr) */
    uint32_t how;                         /* H_STORED, H_LZMA2, H_ZLIB or H_GALAXY (a stored GOG Galaxy part) */
} chunk;
typedef struct layout {
    int mode;
    uint64_t size;                        /* the container */
    uint32_t ns;
    uint64_t *ssize, *sbase, *cbase;      /* slices: size, where its body starts in the data stream, and it in the container */
    uint64_t dsize;                       /* the data stream: the slices' bodies, or the setup program's data */
    uint64_t off0, off1, head;            /* MODE_EXE: the data is [off1, off0) of the setup program; head: its other bytes */
    uint32_t nc;
    chunk *c;
    uint32_t *ord, *dchunk;               /* the data entries by chunk; each data entry's chunk */
    region *rg;
    uint64_t usize;                       /* the chunks' decoded bytes */
} layout;

static uint32_t region_at(const layout *L, const chunk *C, uint64_t p);

static void layout_free(layout *L)
{
    free(L->ssize); free(L->sbase); free(L->cbase); free(L->c); free(L->ord); free(L->dchunk); free(L->rg);
    memset(L, 0, sizeof *L);
}

/* the slices of a joined container */
static int read_slices(const vg_reader *r, uint32_t *ns, uint64_t **ssize, char *err, size_t errlen)
{
    buf b = { 0 };
    uint64_t at = 0;
    uint32_t n = 0;
    while (at < r->size) {
        uint8_t h[12];
        if (n >= INNO_MAX_SLICES) { buf_free(&b); return fail(err, errlen, "more than %u slices", INNO_MAX_SLICES); }
        if (rread(r, at, h, 12) || memcmp(h, SLICE_ID, 8) != 0) { buf_free(&b); return fail(err, errlen, "no slice header (\"idska32\") at %llu", (unsigned long long)at); }
        uint64_t s = le32(h + 8);
        if (s < 12 || s > r->size - at) { buf_free(&b); return fail(err, errlen, "slice %u's size %llu is past the container", n, (unsigned long long)s); }
        buf_put(&b, &s, sizeof s);
        at += s; n++;
    }
    if (b.oom) { buf_free(&b); return fail(err, errlen, "out of memory"); }
    if (n == 0) return fail(err, errlen, "no slices");
    *ns = n; *ssize = (uint64_t *)b.p;
    return VG_OK;
}

static int ord_cmp_key(const setup *S, const uint64_t *dp, uint32_t a, uint32_t b)
{
    if (dp[a] != dp[b]) return dp[a] < dp[b] ? -1 : 1;
    if (S->d[a].sub != S->d[b].sub) return S->d[a].sub < S->d[b].sub ? -1 : 1;
    if (S->d[a].size != S->d[b].size) return S->d[a].size < S->d[b].size ? -1 : 1;
    return a < b ? -1 : a > b;
}
/* the data entries by chunk position, suboffset, size: a merge sort (qsort has no context argument) */
static void sort_ord(const setup *S, const uint64_t *dp, uint32_t *v, uint32_t *tmp, uint32_t n)
{
    if (n < 2) return;
    uint32_t h = n / 2;
    sort_ord(S, dp, v, tmp, h);
    sort_ord(S, dp, v + h, tmp, n - h);
    uint32_t i = 0, j = h, k = 0;
    while (i < h && j < n) tmp[k++] = ord_cmp_key(S, dp, v[j], v[i]) < 0 ? v[j++] : v[i++];
    while (i < h) tmp[k++] = v[i++];
    while (j < n) tmp[k++] = v[j++];
    memcpy(v, tmp, n * sizeof *v);
}

/* how a data entry's chunk is made (a GOG Galaxy part: only once galaxy_build has run, INNOEXE 3) */
static uint32_t how_of(const setup *S, uint32_t e)
{
    if (S->gusize && S->gusize[e] != UINT64_MAX) return H_GALAXY;
    return (S->d[e].flags & DF_COMPRESSED) ? (S->comp == C_LZMA2 ? H_LZMA2 : H_ZLIB) : H_STORED;
}

/* The layout of the data from the setup (and, MODE_SLICES, the slices' sizes; ssize is taken over). */
static int layout_build(const setup *S, int mode, uint64_t size, uint32_t ns, uint64_t *ssize, layout *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    L->mode = mode; L->size = size; L->ns = ns; L->ssize = ssize;
    uint64_t *dp = NULL;
    uint32_t *tmp = NULL;
    int rc = VG_ERR;
    if (mode == MODE_SLICES) {
        if (S->off1) { fail(err, errlen, "the setup program holds its own data: it is INNOEXE's, not slices'"); goto out; }
        L->sbase = zalloc_n(ns, sizeof *L->sbase); L->cbase = zalloc_n(ns, sizeof *L->cbase);
        if (!L->sbase || !L->cbase) { fail(err, errlen, "out of memory"); goto out; }
        uint64_t d = 0, c = 0;
        for (uint32_t k = 0; k < ns; k++) { L->sbase[k] = d; L->cbase[k] = c; d += ssize[k] - 12; c += ssize[k]; }
        if (c != size) { fail(err, errlen, "the slices are %llu bytes, the container %llu", (unsigned long long)c, (unsigned long long)size); goto out; }
        L->dsize = d;
    } else {
        if (!S->off1) { fail(err, errlen, "the setup program's data is in slices: it is INNO's, with the slices as its container"); goto out; }
        L->off0 = S->off0; L->off1 = S->off1;
        L->dsize = S->off0 - S->off1;
        L->head = size - L->dsize;
    }
    dp = zalloc_n(S->nd, sizeof *dp);
    L->ord = zalloc_n(S->nd, sizeof *L->ord); L->dchunk = zalloc_n(S->nd, sizeof *L->dchunk); tmp = zalloc_n(S->nd, sizeof *tmp);
    if (!dp || !L->ord || !L->dchunk || !tmp) { fail(err, errlen, "out of memory"); goto out; }
    for (uint32_t i = 0; i < S->nd; i++) {
        const dentry *D = &S->d[i];
        uint64_t end;
        if (D->flags & DF_ENCRYPTED) { fail(err, errlen, "data entry %u is encrypted", i); goto out; }
        if (D->flags & DF_COMPRESSED) {
            if (S->comp != C_LZMA2 && S->comp != C_ZLIB) { fail(err, errlen, "the setup's compression %u (bzip2 or LZMA1) is not read by version 1", S->comp); goto out; }
        }
        if (mode == MODE_SLICES) {
            if (D->first >= ns || D->last >= ns || D->first > D->last) { fail(err, errlen, "data entry %u names slices %u..%u of %u", i, D->first, D->last, ns); goto out; }
            if (D->start < 12 || D->start >= ssize[D->first]) { fail(err, errlen, "data entry %u's chunk starts outside its slice", i); goto out; }
            dp[i] = L->sbase[D->first] + D->start - 12;
            end = dp[i] + 4 + D->csize;
            const uint64_t lb = L->sbase[D->last], le = lb + ssize[D->last] - 12;
            if (end > le || (D->first != D->last && end <= lb)) { fail(err, errlen, "data entry %u's chunk does not end in slice %u", i, D->last); goto out; }
        } else {
            if (D->first != 0 || D->last != 0) { fail(err, errlen, "data entry %u names slices in a setup program that holds its data", i); goto out; }
            dp[i] = D->start;
            end = dp[i] + 4 + D->csize;
            if (end > L->dsize) { fail(err, errlen, "data entry %u's chunk is past the data", i); goto out; }
        }
        L->ord[i] = i;
    }
    sort_ord(S, dp, L->ord, tmp, S->nd);
    L->c = zalloc_n(S->nd, sizeof *L->c);
    L->rg = zalloc_n(S->nd, sizeof *L->rg);
    if (!L->c || !L->rg) { fail(err, errlen, "out of memory"); goto out; }
    uint32_t nr = 0;
    uint64_t cs = L->head;
    for (uint32_t i = 0; i < S->nd;) {
        const uint32_t e = L->ord[i];
        chunk *C = &L->c[L->nc];
        C->dpos = dp[e]; C->csize = S->d[e].csize; C->e0 = i; C->r0 = nr;
        C->how = how_of(S, e);
        uint32_t j = i;
        uint64_t ulen = 0, rend = 0;
        for (; j < S->nd && dp[L->ord[j]] == C->dpos; j++) {
            const dentry *D = &S->d[L->ord[j]];
            const uint32_t how = how_of(S, L->ord[j]);
            if (D->csize != C->csize || how != C->how) { fail(err, errlen, "data entries %u and %u share a chunk but not its size or compression", e, L->ord[j]); goto out; }
            if (D->sub + D->size > ulen) ulen = D->sub + D->size;
            L->dchunk[L->ord[j]] = L->nc;
            if ((D->flags & DF_CALL) && D->size) {
                if (nr > C->r0 && L->rg[nr - 1].at == D->sub && L->rg[nr - 1].n == D->size) continue;   /* the same file again */
                if (D->sub < rend) { fail(err, errlen, "filtered data entry %u overlaps another in its chunk", L->ord[j]); goto out; }
                L->rg[nr].at = D->sub; L->rg[nr].n = D->size; nr++;
                rend = D->sub + D->size;
            }
        }
        C->ne = j - i; C->nr = nr - C->r0; C->ulen = ulen;
        C->clen = C->how == H_GALAXY ? S->gusize[e] : ulen;
        /* a data entry that touches a filtered file is that very file, filtered: the content holds it unfiltered */
        for (uint32_t q = i; q < j; q++) {
            const dentry *D = &S->d[L->ord[q]];
            if (!D->size) continue;
            const uint32_t ri = region_at(L, C, D->sub);
            if (ri < C->r0 + C->nr && L->rg[ri].at < D->sub + D->size && !((D->flags & DF_CALL) && L->rg[ri].at == D->sub && L->rg[ri].n == D->size)) {
                fail(err, errlen, "data entry %u overlaps a filtered file of its chunk", L->ord[q]); goto out;
            }
        }
        if ((C->how == H_STORED || C->how == H_GALAXY) && ulen != C->csize) { fail(err, errlen, "a stored chunk of %llu bytes holds %llu", (unsigned long long)C->csize, (unsigned long long)ulen); goto out; }
        if (C->how == H_LZMA2 && C->csize < 2) { fail(err, errlen, "an LZMA2 chunk of %llu bytes", (unsigned long long)C->csize); goto out; }
        if (L->nc && L->c[L->nc - 1].dpos + 4 + L->c[L->nc - 1].csize > C->dpos) { fail(err, errlen, "two chunks overlap at %llu", (unsigned long long)C->dpos); goto out; }
        C->cstart = cs;
        cs += C->clen;
        if (cs - L->head > (L->size < (1ull << 40) ? L->size * 1024 + (64ull << 20) : 1ull << 50)) { fail(err, errlen, "the chunks decode to more than 1024 times the container"); goto out; }
        L->nc++;
        i = j;
    }
    L->usize = cs - L->head;
    rc = VG_OK;
out:
    free(dp); free(tmp);
    if (rc) { L->ssize = NULL; layout_free(L); }
    return rc;
}

/* n bytes of the data stream at `at`, from the container */
static int dread(const layout *L, const vg_reader *r, uint64_t at, uint8_t *b, size_t n)
{
    if (at > L->dsize || n > L->dsize - at) return VG_ERR;
    if (L->mode == MODE_EXE) return rread(r, L->off1 + at, b, n);
    while (n) {
        uint32_t lo = 0, hi = L->ns;
        while (hi - lo > 1) { uint32_t m = (lo + hi) / 2; if (L->sbase[m] <= at) lo = m; else hi = m; }
        const uint64_t in = at - L->sbase[lo], body = L->ssize[lo] - 12;
        if (in >= body) return VG_ERR;
        size_t k = (size_t)min64(n, body - in);
        if (rread(r, L->cbase[lo] + 12 + in, b, k)) return VG_ERR;
        b += k; at += k; n -= k;
    }
    return VG_OK;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Inno's x86 CALL filter, on one 64 KiB block of a file (base: the block's offset in the file)                         */

static void call_filter(uint8_t *p, uint32_t n, uint32_t base, int encode)
{
    if (n < 5) return;
    for (uint32_t i = 0; i < n - 4;) {
        const uint8_t b = p[i++];
        if (b != 0xE8 && b != 0xE9) continue;
        if (p[i + 3] == 0x00 || p[i + 3] == 0xFF) {
            const uint32_t addr = (base + i + 4) & 0xFFFFFFu;
            uint32_t rel = (uint32_t)p[i] | (uint32_t)p[i + 1] << 8 | (uint32_t)p[i + 2] << 16;
            if (!encode) rel -= addr;
            if (rel & 0x800000u) p[i + 3] = (uint8_t)~p[i + 3];
            if (encode) rel += addr;
            p[i] = (uint8_t)rel; p[i + 1] = (uint8_t)(rel >> 8); p[i + 2] = (uint8_t)(rel >> 16);
        }
        i += 4;
    }
}

/* the filtered file of chunk C at or after stream position p (its index in rg), or C->r0 + C->nr */
static uint32_t region_at(const layout *L, const chunk *C, uint64_t p)
{
    uint32_t lo = C->r0, hi = C->r0 + C->nr;
    while (lo < hi) { uint32_t m = (lo + hi) / 2; if (L->rg[m].at + L->rg[m].n <= p) lo = m + 1; else hi = m; }
    return lo;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* a chunk's decoder over the data stream: LZMA2 or zlib                                                                */

typedef struct sdec {
    uint32_t how;
    lz2dec *d;
    z_stream z; int zinit;
    const layout *L; const vg_reader *r;
    uint64_t at0, at, end;            /* the stream's first byte, the next to read, and the end it may not pass */
    uint8_t *in; size_t ip, il;
    uint64_t out;
    int done;
} sdec;

static void sdec_close(sdec *s)
{
    lz2dec_free(s->d);
    if (s->zinit) inflateEnd(&s->z);
    free(s->in);
    memset(s, 0, sizeof *s);
}

static int sdec_open(sdec *s, uint32_t how, const layout *L, const vg_reader *r, uint64_t at, uint64_t end, unsigned prop, uint64_t ulen)
{
    memset(s, 0, sizeof *s);
    s->how = how; s->L = L; s->r = r; s->at0 = s->at = at; s->end = end;
    s->in = malloc(1 << 16);
    if (!s->in) return VG_ERR;
    if (how == H_LZMA2) {
        /* the decoder's dictionary needs to hold no more than the chunk */
        unsigned p = prop;
        while (p > 0 && lzma2_dict(p - 1) >= ulen) p--;
        if (prop > 40 || lzma2_dict(p) > INNO_MAX_LZMA_DEC_DICT) return VG_ERR;
        if (!(s->d = lz2dec_new((uint32_t)lzma2_dict(p)))) return VG_ERR;
    } else {
        if (inflateInit(&s->z) != Z_OK) return VG_ERR;
        s->zinit = 1;
    }
    return VG_OK;
}

static int sdec_fill(sdec *s)
{
    if (s->ip < s->il) return VG_OK;
    size_t k = (size_t)min64(1 << 16, s->end - s->at);
    s->ip = s->il = 0;
    if (k && dread(s->L, s->r, s->at, s->in, k)) return VG_ERR;
    s->at += k; s->il = k;
    return VG_OK;
}

/* exactly n decoded bytes */
static int sdec_read(sdec *s, uint8_t *b, size_t n)
{
    int stall = 0;
    while (n) {
        if (s->done || sdec_fill(s)) return VG_ERR;
        const size_t avail = s->il - s->ip;
        size_t got, used;
        if (s->how == H_LZMA2) {
            size_t dn = n, sn = avail;
            const int r = lz2dec_run(s->d, s->in + s->ip, &sn, b, &dn);
            if (r == LZ2_ERR) return VG_ERR;
            got = dn; used = sn;
            if (r == LZ2_END) s->done = 1;
        } else {
            s->z.next_in = s->in + s->ip; s->z.avail_in = (uInt)avail;
            s->z.next_out = b; s->z.avail_out = (uInt)min64(n, 1u << 30);
            const uInt before = s->z.avail_out;
            int zr = inflate(&s->z, Z_NO_FLUSH);
            if (zr != Z_OK && zr != Z_STREAM_END && zr != Z_BUF_ERROR) return VG_ERR;
            got = before - s->z.avail_out; used = avail - s->z.avail_in;
            if (zr == Z_STREAM_END) s->done = 1;
        }
        s->ip += used; b += got; n -= got; s->out += got;
        if (got == 0 && used == 0 && (s->done || s->at >= s->end || ++stall > 8)) return VG_ERR;
        if (got || used) stall = 0;
    }
    return VG_OK;
}

/* the stream ends here (its end mark read); *used: the compressed bytes it took */
static int sdec_end(sdec *s, uint64_t *used)
{
    for (int guard = 0; !s->done && guard < 64; guard++) {
        if (sdec_fill(s)) return VG_ERR;
        const size_t avail = s->il - s->ip;
        if (s->how == H_LZMA2) {
            size_t dn = 0, sn = avail;
            uint8_t one;
            const int r = lz2dec_run(s->d, s->in + s->ip, &sn, &one, &dn);
            if (r == LZ2_ERR) return VG_ERR;
            s->ip += sn;
            if (r == LZ2_END) s->done = 1;
            else if (sn == 0) return VG_ERR;
        } else {
            uint8_t one;
            s->z.next_in = s->in + s->ip; s->z.avail_in = (uInt)avail;
            s->z.next_out = &one; s->z.avail_out = 1;
            int zr = inflate(&s->z, Z_NO_FLUSH);
            if (s->z.avail_out == 0) return VG_ERR;   /* more bytes than the chunk holds */
            s->ip += avail - s->z.avail_in;
            if (zr == Z_STREAM_END) s->done = 1;
            else if (zr != Z_OK && zr != Z_BUF_ERROR) return VG_ERR;
            else if (avail == 0 && s->at >= s->end) return VG_ERR;
        }
    }
    if (!s->done) return VG_ERR;
    *used = s->at - s->il + s->ip - s->at0;
    return VG_OK;
}

/* the LZMA2 stream's structure from its sub-block headers (no decoding): its length with the end byte, its decoded
 * bytes, lc lp pb from its first properties, and where its dictionary is first reset after its start (UINT64_MAX: never) */
static int lzma2_scan(const layout *L, const vg_reader *r, uint64_t at, uint64_t max, uint64_t *len, uint64_t *ulen, unsigned *lclppb, uint64_t *reset,
                      uint64_t bsize, buf *starts)
{
    /* starts: with bsize, where in the stream (its property byte at 0) each dictionary reset at a multiple of bsize is,
     * while they are at every multiple in turn */
    int in_turn = 1;
    uint64_t p = 0, u = 0;
    int have = 0;
    *lclppb = 3 + 9 * 0 + 45 * 2;
    *reset = UINT64_MAX;
    for (;;) {
        uint8_t h[6];
        if (p >= max || dread(L, r, at + p, h, 1)) return VG_ERR;
        const unsigned c = h[0];
        if (c == 0) { *len = p + 1; *ulen = u; return VG_OK; }
        if ((c == 1 || c >= 0xE0) && u > 0 && *reset == UINT64_MAX) *reset = u;
        if (bsize && (c == 1 || c >= 0xE0) && u > 0 && in_turn) {
            if (u == (starts->n / sizeof(uint64_t) + 1) * bsize) { uint64_t q = 1 + p; buf_put(starts, &q, sizeof q); }
            else in_turn = 0;
        }
        if (c == 1 || c == 2) {
            if (p + 3 > max || dread(L, r, at + p, h, 3)) return VG_ERR;
            const uint64_t n = (((uint64_t)h[1] << 8) | h[2]) + 1;
            u += n; p += 3 + n;
        } else if (c >= 0x80) {
            const unsigned hl = c >= 0xC0 ? 6 : 5;
            if (p + hl > max || dread(L, r, at + p, h, hl)) return VG_ERR;
            const uint64_t un = (((uint64_t)(c & 31) << 16) | ((uint64_t)h[1] << 8) | h[2]) + 1, pk = (((uint64_t)h[3] << 8) | h[4]) + 1;
            if (hl == 6) {
                if (h[5] >= 9 * 5 * 5) return VG_ERR;
                if (!have) { *lclppb = h[5]; have = 1; }
            }
            u += un; p += hl + pk;
        } else return VG_ERR;
        if (u > (1ull << 50)) return VG_ERR;
    }
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* a chunk's maker: its compressed bytes made again from its (filtered) decoded bytes                                   */

typedef int (*src_fn)(void *arg, uint64_t off, uint8_t *b, size_t n);

/* An LZMA2 knob: fast bytes (9 bits), normal mode, binary tree, hash bytes - 2 (2 bits), lc lp pb as one byte, the
 * property byte, and BLOCKS: the input cut into blocks each encoded on its own from a reset dictionary, the way the
 * SDK's LZMA2 encoder works with more than one block thread (blocks of 4 times the dictionary, at least 1 MiB and at
 * most 256 MiB; GOG's Inno 5.5.7 installers have them). A zlib knob: level, memLevel, window bits, strategy. */
#define KNOB_LZ(fb, algo, bt, hb, lclppb, prop) ((uint64_t)(fb) | (uint64_t)(algo) << 9 | (uint64_t)(bt) << 10 | (uint64_t)((hb) - 2) << 11 | (uint64_t)(lclppb) << 13 | (uint64_t)(prop) << 21)
#define KNOB_Z(level, mem, wbits, strat) ((uint64_t)(level) | (uint64_t)(mem) << 4 | (uint64_t)(wbits) << 8 | (uint64_t)(strat) << 12)
#define LZ_PROP(k) ((unsigned)(((k) >> 21) & 63))
#define KNOB_LZ_BLOCKS (1ull << 27)
#define KNOB_LZ_MT (1ull << 28)                 /* the SDK's match finder of two threads (LzFindMt) */
#define KNOB_LZ_SETTINGS (((1ull << 13) - 1) | KNOB_LZ_MT)   /* what is carried from one chunk to the next */

/* the SDK 9.20's LZMA2 block size for a dictionary (Lzma2EncProps_Normalize) */
static uint64_t lzma2_block(unsigned prop)
{
    const uint64_t d = lzma2_dict(prop);
    uint64_t b = d << 2;
    if (b < (1u << 20)) b = 1u << 20;
    if (b > (1u << 28)) b = 1u << 28;
    if (b < d) b = d;
    return b;
}

typedef struct maker {
    uint32_t how; uint64_t knob, ulen;
    src_fn src; void *arg; int srcbad;
    Lzma2Step *lz; uint64_t bsize, boff, bend;   /* the block being encoded: [boff, bend) of the input */
    z_stream z; int zinit; uint64_t zin; int zend;
    uint8_t *zbuf, *zout;
    uint8_t prop; int sent_prop, ended;
} maker;

static void maker_close(maker *M)
{
    Lzma2StepFree(M->lz);
    if (M->zinit) deflateEnd(&M->z);
    free(M->zbuf); free(M->zout);
    memset(M, 0, sizeof *M);
}

static size_t maker_read(void *arg, uint64_t off, uint8_t *b, size_t n)
{
    maker *M = arg;
    if (M->srcbad || M->src(M->arg, M->boff + off, b, n)) { M->srcbad = 1; return 0; }
    return n;
}

/* the LZMA2 encoder over the block from boff */
static int maker_block(maker *M)
{
    const uint64_t k = M->knob;
    const unsigned prop = LZ_PROP(k), lclppb = (unsigned)((k >> 13) & 255);
    M->bend = M->bsize && M->ulen - M->boff > M->bsize ? M->boff + M->bsize : M->ulen;
    M->lz = Lzma2StepNew2((uint32_t)lzma2_dict(prop), (int)(lclppb % 9), (int)((lclppb / 9) % 5), (int)(lclppb / 45), (int)(k & 511),
                          (int)((k >> 9) & 1), (int)((k >> 10) & 1), (int)((k >> 11) & 3) + 2, (k & KNOB_LZ_MT) ? 2 : 1, maker_read, M, M->bend - M->boff);
    return M->lz ? VG_OK : VG_ERR;
}

static int maker_open(maker *M, uint32_t how, uint64_t knob, uint64_t ulen, src_fn src, void *arg)
{
    memset(M, 0, sizeof *M);
    M->how = how; M->knob = knob; M->ulen = ulen; M->src = src; M->arg = arg;
    if (how == H_LZMA2) {
        const unsigned prop = LZ_PROP(knob), lclppb = (unsigned)((knob >> 13) & 255);
        if (prop > INNO_MAX_LZMA_ENC_PROP || lclppb >= 225) return VG_ERR;
        M->prop = (uint8_t)prop;
        M->bsize = (knob & KNOB_LZ_BLOCKS) ? lzma2_block(prop) : 0;
        return maker_block(M);
    }
    const int level = (int)(knob & 15), mem = (int)((knob >> 4) & 15), wbits = (int)((knob >> 8) & 15), strat = (int)((knob >> 12) & 7);
    if (level > 9 || mem < 1 || mem > 9 || wbits < 8 || wbits > 15 || strat > 4) return VG_ERR;
    M->zbuf = malloc(1 << 16); M->zout = malloc(1 << 16);
    if (!M->zbuf || !M->zout || deflateInit2(&M->z, level, Z_DEFLATED, wbits, mem, strat) != Z_OK) return VG_ERR;
    M->zinit = 1;
    return VG_OK;
}

/* LZMA2 in blocks: the maker started again at block j (its bytes from that block's first sub-block on) */
static int maker_seek_block(maker *M, uint64_t j)
{
    Lzma2StepFree(M->lz); M->lz = NULL;
    M->sent_prop = 1;
    if (!M->bsize || j > M->ulen / M->bsize) return VG_ERR;
    M->boff = j * M->bsize;
    if (M->boff >= M->ulen) return VG_ERR;
    return maker_block(M);
}

/* the next bytes made (*n == 0: the end) */
static int maker_next(maker *M, const uint8_t **p, size_t *n)
{
    *p = NULL; *n = 0;
    if (M->ended) return VG_OK;
    if (M->how == H_LZMA2) {
        if (!M->sent_prop) { M->sent_prop = 1; *p = &M->prop; *n = 1; return VG_OK; }
        static const uint8_t kEnd = 0;
        for (;;) {
            int end;
            if (!M->lz) {
                if (M->boff >= M->ulen) { M->ended = 1; *p = &kEnd; *n = 1; return VG_OK; }
                if (maker_block(M)) return VG_ERR;
            }
            if (Lzma2StepNext(M->lz, p, n, &end) != 0 || M->srcbad) return VG_ERR;
            if (!end) return VG_OK;
            /* the block's own end byte is not the stream's: the stream ends once, after its last block */
            Lzma2StepFree(M->lz); M->lz = NULL;
            M->boff = M->bend;
            *p = NULL; *n = 0;
            if (M->boff >= M->ulen) { M->ended = 1; *p = &kEnd; *n = 1; return VG_OK; }
        }
    }
    for (;;) {
        if (M->zend) { M->ended = 1; return VG_OK; }
        if (M->z.avail_in == 0 && M->zin < M->ulen) {
            size_t k = (size_t)min64(1 << 16, M->ulen - M->zin);
            if (M->src(M->arg, M->zin, M->zbuf, k)) return VG_ERR;
            M->zin += k;
            M->z.next_in = M->zbuf; M->z.avail_in = (uInt)k;
        }
        M->z.next_out = M->zout; M->z.avail_out = 1 << 16;
        int zr = deflate(&M->z, M->zin == M->ulen ? Z_FINISH : Z_NO_FLUSH);
        if (zr == Z_STREAM_END) M->zend = 1;
        else if (zr != Z_OK && zr != Z_BUF_ERROR) return VG_ERR;
        const size_t got = (1u << 16) - M->z.avail_out;
        if (got) { *p = M->zout; *n = got; return VG_OK; }
    }
}

/* the knobs decode tries, in order (each binary-tree one with the match finder of one thread, then of two) */
static int lz_candidates(unsigned prop, unsigned lclppb, uint64_t *k)
{
    static const uint16_t c[][4] = { { 64, 1, 1, 4 }, { 5, 1, 1, 4 }, { 273, 1, 1, 4 }, { 32, 1, 1, 4 }, { 32, 0, 0, 4 } };
    int n = 0;
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        k[n++] = KNOB_LZ(c[i][0], c[i][1], c[i][2], c[i][3], lclppb, prop);
        if (c[i][2]) k[n++] = KNOB_LZ(c[i][0], c[i][1], c[i][2], c[i][3], lclppb, prop) | KNOB_LZ_MT;
    }
    return n;
}
static int z_candidates(unsigned cmf, unsigned flg, uint64_t *k)
{
    static const int order[4][10] = { { 1, 0, 2, 3, 4, 5, 6, 7, 8, 9 }, { 2, 3, 4, 5, 6, 1, 7, 8, 9, 0 }, { 6, 5, 7, 4, 8, 3, 9, 2, 1, 0 }, { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 } };
    const unsigned wbits = (cmf >> 4) + 8;
    int n = 0;
    if ((cmf & 15) != 8 || wbits > 15) return 0;
    for (int i = 0; i < 10; i++) k[n++] = KNOB_Z(order[flg >> 6][i], 8, wbits, 0);
    return n;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the record's index                                                                                                   */

/* bs0, nbs: an LZMA2 chunk in blocks: where its blocks 1, 2, … start in its stream (the encoder's checkpoints), in the
 * index's bs from bs0 */
/* clen, zh, uat, un, used: (layout 2) a GOG Galaxy part: its inflated size, its zlib header (2 bytes), its deflate unit's
 * record bytes [uat, uat + un), and its deflate stream's bytes */
typedef struct ichunk { uint64_t dpos, csize, ulen, knob, made, xat, bs0, clen, zh, uat, un, used; uint32_t how, nbs; } ichunk;
typedef struct igap { uint64_t n, at; uint32_t kind; } igap;
typedef struct rindex_t {
    uint32_t ver;                    /* the record's layout: 1, 2 (INNOEXE 3: with GOG Galaxy parts) or 3 (INNOEXE 4:
                                        GOG Galaxy parts, every chunk and unit made exactly) */
    uint32_t mode, ns, nc;
    uint64_t size, side_size, dsize;
    uint32_t side_crc;
    uint64_t *ssize;
    ichunk *c;
    igap *g;                         /* nc + 1: before the first chunk, then after each */
    buf bs;                          /* the chunks' block starts (uint64_t each) */
    uint64_t recsize;
} rindex_t;

static void index_free(rindex_t *X) { free(X->ssize); free(X->c); free(X->g); buf_free(&X->bs); memset(X, 0, sizeof *X); }
static uint64_t index_bs(const rindex_t *X, const ichunk *C, uint32_t j) { uint64_t v; memcpy(&v, X->bs.p + (C->bs0 + j) * sizeof v, sizeof v); return v; }

static void index_write(const rindex_t *X, buf *b)
{
    buf_v(b, X->ver); buf_v(b, X->mode); buf_v(b, X->size); buf_v(b, X->side_size); buf_v(b, X->side_crc); buf_v(b, X->dsize);
    buf_v(b, X->ns);
    for (uint32_t k = 0; k < X->ns; k++) buf_v(b, X->ssize[k]);
    buf_v(b, X->nc);
    for (uint32_t k = 0; k <= X->nc; k++) {
        const igap *G = &X->g[k];
        buf_u8(b, G->kind); buf_v(b, G->n);
        if (G->kind == G_BYTES && G->n) buf_v(b, G->at);
        if (k == X->nc) break;
        const ichunk *C = &X->c[k];
        buf_v(b, C->dpos); buf_v(b, C->csize); buf_v(b, C->ulen); buf_u8(b, C->how);
        if (C->how == H_GALAXY) { buf_v(b, C->clen); buf_v(b, C->zh); buf_v(b, C->uat); buf_v(b, C->un); buf_v(b, C->used); }
        else if (C->how != H_STORED) {
            buf_v(b, C->knob); buf_v(b, C->made);
            if (C->made < C->csize) buf_v(b, C->xat);
            if (C->how == H_LZMA2 && (C->knob & KNOB_LZ_BLOCKS)) {
                buf_v(b, C->nbs);
                uint64_t prev = 0;
                for (uint32_t j = 0; j < C->nbs; j++) { const uint64_t q = index_bs(X, C, j); buf_v(b, q - prev); prev = q; }
            }
        }
    }
}

/* maxver: the newest layout the caller reads (2 for INNOEXE 3 and INNO 2 and before, 3 for INNOEXE 4 and INNO 3) */
static int index_parse(rindex_t *X, const uint8_t *p, size_t n, uint64_t recsize, uint32_t maxver, char *err, size_t errlen)
{
    memset(X, 0, sizeof *X);
    cur c = { p, n, 0, 0 };
    const uint64_t ver = cur_v(&c);
    if (ver < 1 || ver > maxver) return fail(err, errlen, maxver == 2 ? "the record's index is not of layout 1 or 2" : "the record's index is not of layout 1, 2 or 3");
    X->ver = (uint32_t)ver;
    X->mode = (uint32_t)cur_v(&c); X->size = cur_v(&c); X->side_size = cur_v(&c); X->side_crc = (uint32_t)cur_v(&c); X->dsize = cur_v(&c);
    uint64_t ns = cur_v(&c);
    if (c.bad || X->mode > MODE_EXE || ns > INNO_MAX_SLICES || ns > n) return fail(err, errlen, "the record's index does not read");
    X->ns = (uint32_t)ns;
    X->ssize = zalloc_n(X->ns, sizeof *X->ssize);
    if (!X->ssize) return fail(err, errlen, "out of memory");
    for (uint32_t k = 0; k < X->ns; k++) X->ssize[k] = cur_v(&c);
    uint64_t nc = cur_v(&c);
    if (c.bad || nc > INNO_MAX_ENTRIES || nc > n) { index_free(X); return fail(err, errlen, "the record's index does not read"); }
    X->nc = (uint32_t)nc;
    X->c = zalloc_n(X->nc, sizeof *X->c); X->g = zalloc_n(X->nc + 1, sizeof *X->g);
    if (!X->c || !X->g) { index_free(X); return fail(err, errlen, "out of memory"); }
    for (uint32_t k = 0; k <= X->nc && !c.bad; k++) {
        igap *G = &X->g[k];
        G->kind = cur_u8(&c); G->n = cur_v(&c);
        if (G->kind > G_TRAILER || (G->kind == G_TRAILER && (G->n != 2 || k == 0 || X->c[k - 1].how != H_LZMA2))) c.bad = 1;
        if (G->kind == G_BYTES && G->n) { G->at = cur_v(&c); if (G->at > recsize || G->n > recsize - G->at) c.bad = 1; }
        if (k == X->nc) break;
        ichunk *C = &X->c[k];
        C->dpos = cur_v(&c); C->csize = cur_v(&c); C->ulen = cur_v(&c); C->how = cur_u8(&c);
        if (C->how > (X->ver >= 2 ? H_GALAXY : H_ZLIB)) c.bad = 1;
        if (C->how == H_STORED) C->made = C->csize;
        else if (C->how == H_GALAXY) {
            C->made = C->csize;
            C->clen = cur_v(&c); C->zh = cur_v(&c); C->uat = cur_v(&c); C->un = cur_v(&c); C->used = cur_v(&c);
            if (C->clen > (1ull << 50) || C->zh > 0xFFFF || C->uat > recsize || C->un > recsize - C->uat || C->csize < 2 || C->used > C->csize - 2) c.bad = 1;
        }
        else {
            C->knob = cur_v(&c); C->made = cur_v(&c);
            if (C->made > C->csize || (X->ver == 3 && C->made != C->csize)) c.bad = 1;   /* (layout 3 keeps no chunk's bytes) */
            if (C->made < C->csize) { C->xat = cur_v(&c); if (C->xat > recsize || C->csize - C->made > recsize - C->xat) c.bad = 1; }
            if (C->how == H_LZMA2 && (C->knob & KNOB_LZ_BLOCKS) && !c.bad) {
                const uint64_t nbs = cur_v(&c);
                if (nbs > C->made / 2 || nbs > n) { c.bad = 1; break; }
                C->nbs = (uint32_t)nbs; C->bs0 = X->bs.n / sizeof(uint64_t);
                uint64_t q = 0;
                for (uint32_t j = 0; j < C->nbs && !c.bad; j++) {
                    const uint64_t d = cur_v(&c);
                    if (d == 0 || d > C->made - q - 1) c.bad = 1;
                    q += d;
                    buf_put(&X->bs, &q, sizeof q);
                }
                if (X->bs.oom) c.bad = 1;
            }
        }
    }
    if (c.bad || c.i != c.n) { index_free(X); return fail(err, errlen, "the record's index does not read"); }
    X->recsize = recsize;
    return VG_OK;
}

static int index_read(rindex_t *X, const vg_reader *record, uint32_t maxver, char *err, size_t errlen)
{
    uint8_t ft[24];
    if (record->size < 32 || rread(record, record->size - 24, ft, 24) || memcmp(ft + 16, IDX_MAGIC, 8) != 0) return fail(err, errlen, "not an INNO record");
    uint8_t mg[8];
    if (rread(record, 0, mg, 8) || memcmp(mg, REC_MAGIC, 8) != 0) return fail(err, errlen, "not an INNO record");
    const uint64_t at = le64(ft), n = le64(ft + 8);
    if (at < 8 || at > record->size - 24 || n != record->size - 24 - at || n > (1u << 30)) return fail(err, errlen, "the record's index is not where its footer says");
    uint8_t *p = malloc(n ? (size_t)n : 1);
    if (!p) return fail(err, errlen, "out of memory");
    if (rread(record, at, p, (size_t)n)) { free(p); return fail(err, errlen, "the record's index does not read"); }
    int rc = index_parse(X, p, (size_t)n, at, maxver, err, errlen);
    free(p);
    return rc;
}

/* the index against a layout (both made from what the encoder has) */
static int index_matches(const rindex_t *X, const layout *L)
{
    if (X->mode != (uint32_t)L->mode || X->size != L->size || X->dsize != L->dsize || X->nc != L->nc) return 0;
    for (uint32_t k = 0; k < X->nc; k++) {
        const ichunk *I = &X->c[k]; const chunk *C = &L->c[k];
        if (I->dpos != C->dpos || I->csize != C->csize || I->ulen != C->ulen || I->how != C->how) return 0;
        if (C->how == H_GALAXY && I->clen != C->clen) return 0;
        const uint64_t end = C->dpos + 4 + C->csize, next = k + 1 < L->nc ? L->c[k + 1].dpos : L->dsize;
        if (X->g[k + 1].n != next - end) return 0;
    }
    return X->g[0].n == (L->nc ? L->c[0].dpos : L->dsize);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* list                                                                                                                 */

/* loc: its data entry, or UINT32_MAX for a folder; tgt: (INNOEXE 3) its GOG Galaxy target, or UINT32_MAX */
typedef struct lmem { char *p; uint32_t n; uint32_t loc, tgt; } lmem;

static int lmem_cmp(const void *a, const void *b)
{
    const lmem *x = a, *y = b;
    int d = memcmp(x->p, y->p, x->n < y->n ? x->n : y->n);
    if (d) return d;
    return x->n < y->n ? -1 : x->n > y->n;
}

/* a set of strings (open addressing) */
typedef struct sset { lmem *t; size_t cap, n; } sset;
static uint64_t str_hash(const char *p, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)p[i]) * 1099511628211ull; return h; }
static lmem *sset_find(sset *S, const char *p, size_t n)
{
    size_t i = (size_t)(str_hash(p, n) & (S->cap - 1));
    while (S->t[i].p) {
        if (S->t[i].n == n && memcmp(S->t[i].p, p, n) == 0) return &S->t[i];
        i = (i + 1) & (S->cap - 1);
    }
    return &S->t[i];
}

#define LOC_SRCEXE (UINT32_MAX - 1u)   /* (INNOEXE 2) the member of the setup program's own bytes */

/* (INNOEXE 3) a target's path as a file entry's destination would be: "{app}\" and the path its script names (Pascal's
 * '' made one quote), UTF-16LE, into u */
static int target_dest(const setup *S, const gtarget *G, buf *u)
{
    static const char APP[] = "{app}\\";
    u->n = 0;
    for (const char *a = APP; *a; a++) { buf_u8(u, (uint8_t)*a); buf_u8(u, 0); }
    const uint8_t *p = S->h + G->path;
    for (size_t i = 0; i + 1 < G->pathlen; i += 2) {
        buf_put(u, p + i, 2);
        if (le16(p + i) == '\'' && i + 3 < G->pathlen && le16(p + i + 2) == '\'') i += 2;
    }
    return u->oom ? VG_ERR : VG_OK;
}

/* the members; srcexe > 0 (INNOEXE 2): also "{srcexe}", content [0, srcexe), named after Inno's constant for the setup
 * program (when a file entry takes that path, "{srcexe}~2", …); with galaxy_build's targets (INNOEXE 3), each target one
 * member at its own path, its extents its parts' inflated bytes in part order, where its first part's file entry is */
static int inno_members(const setup *S, const layout *L, uint64_t srcexe, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    int rc = VG_ERR;
    char tmp[VG_MAX_PATH + 16];
    buf pool = { 0 }, u16 = { 0 };
    size_t *at = zalloc_n(S->nf, sizeof *at), *len = zalloc_n(S->nf, sizeof *len);
    sset Set = { 0 };
    buf names = { 0 };
    lmem *m = NULL;
    vg_extent *xs = NULL;
    size_t nm = 0;
    uint32_t maxparts = 1;
    if (!at || !len) { fail(err, errlen, "out of memory"); goto out; }
    for (uint32_t t = 0; t < S->ngt; t++) if (S->gt[t].n > maxparts) maxparts = S->gt[t].n;
    xs = zalloc_n(maxparts, sizeof *xs);
    if (!xs) { fail(err, errlen, "out of memory"); goto out; }
    /* each item's key: a file entry's data entry, or its target */
#define TGT_OF(i) (S->gfile ? S->gfile[i] : UINT32_MAX)
    /* every listed file's path, and every folder they imply */
    size_t nfold = 0;
    for (uint32_t i = 0; i < S->nf; i++) {
        at[i] = SIZE_MAX;
        if (S->f[i].loc >= S->nd) continue;
        size_t on;
        const char *why;
        const uint32_t t = TGT_OF(i);
        if (t != UINT32_MAX) {
            if (S->gpart[i] != 0) continue;   /* a later part: its target is listed where its first part is */
            if (target_dest(S, &S->gt[t], &u16)) { fail(err, errlen, "out of memory"); goto out; }
            why = dest_path(u16.p, u16.n, tmp, &on);
            if (why) { fail(err, errlen, "file entry %u's GOG Galaxy path %s", i, why); goto out; }
        } else {
            why = dest_path(S->h + S->f[i].name, S->f[i].namelen, tmp, &on);
            if (why) { fail(err, errlen, "file entry %u's destination %s", i, why); goto out; }
        }
        at[i] = pool.n; len[i] = on;
        buf_put(&pool, tmp, on + 1);
        for (size_t k = 0; k < on; k++) if (tmp[k] == '/') nfold++;
    }
    if (pool.oom) { fail(err, errlen, "out of memory"); goto out; }
    Set.cap = 64;
    while (Set.cap < 2 * (S->nf + nfold) + 64) Set.cap *= 2;
    Set.t = zalloc_n(Set.cap, sizeof *Set.t);
    m = zalloc_n(S->nf + nfold + 1, sizeof *m);
    if (!Set.t || !m) { fail(err, errlen, "out of memory"); goto out; }
    char *P = (char *)pool.p;
    for (uint32_t i = 0; i < S->nf; i++) {
        if (at[i] == SIZE_MAX) continue;
        const char *p = P + at[i];
        for (size_t k = 0; k < len[i]; k++) {
            if (p[k] != '/') continue;
            lmem *e = sset_find(&Set, p, k);
            if (!e->p) { e->p = (char *)p; e->n = (uint32_t)k; e->loc = UINT32_MAX; e->tgt = UINT32_MAX; Set.n++; m[nm++] = *e; }
        }
    }
    /* the files, in file entry order: a taken path gets ~2, ~3, … */
    for (uint32_t i = 0; i < S->nf; i++) {
        if (at[i] == SIZE_MAX) continue;
        const char *p = P + at[i];
        const uint32_t loc = S->f[i].loc, tgt = TGT_OF(i);
        lmem *e = sset_find(&Set, p, len[i]);
        if (e->p && e->loc == loc && e->tgt == tgt) continue;   /* the same path for the same data entry (or target): one member */
        if (!e->p) { e->p = (char *)p; e->n = (uint32_t)len[i]; e->loc = loc; e->tgt = tgt; Set.n++; m[nm++] = *e; continue; }
        for (uint32_t k = 2;; k++) {
            int tn = snprintf(tmp, sizeof tmp, "%s~%u", p, k);
            if (tn <= 0 || (size_t)tn > VG_MAX_PATH) { fail(err, errlen, "file entry %u's destination is too long", i); goto out; }
            lmem *f = sset_find(&Set, tmp, (size_t)tn);
            if (f->p) continue;
            char *q = malloc((size_t)tn + 1);
            if (!q) { fail(err, errlen, "out of memory"); goto out; }
            memcpy(q, tmp, (size_t)tn + 1);
            buf_put(&names, &q, sizeof q);
            f->p = q; f->n = (uint32_t)tn; f->loc = loc; f->tgt = tgt; Set.n++; m[nm++] = *f;
            break;
        }
    }
#undef TGT_OF
    if (srcexe) {   /* (INNOEXE 2) after every file entry, so that none is renamed for it */
        static const char SRCEXE[] = "{srcexe}";
        lmem *e = sset_find(&Set, SRCEXE, 8);
        if (!e->p) { e->p = (char *)SRCEXE; e->n = 8; e->loc = LOC_SRCEXE; e->tgt = UINT32_MAX; Set.n++; m[nm++] = *e; }
        else for (uint32_t k = 2;; k++) {
            int tn = snprintf(tmp, sizeof tmp, "%s~%u", SRCEXE, k);
            lmem *f = sset_find(&Set, tmp, (size_t)tn);
            if (f->p) continue;
            char *q = malloc((size_t)tn + 1);
            if (!q) { fail(err, errlen, "out of memory"); goto out; }
            memcpy(q, tmp, (size_t)tn + 1);
            buf_put(&names, &q, sizeof q);
            f->p = q; f->n = (uint32_t)tn; f->loc = LOC_SRCEXE; f->tgt = UINT32_MAX; Set.n++; m[nm++] = *f;
            break;
        }
    }
    if (names.oom || nm > VG_MAX_MEMBERS) { fail(err, errlen, names.oom ? "out of memory" : "more than %u members", VG_MAX_MEMBERS); }
    else {
        qsort(m, nm, sizeof *m, lmem_cmp);
        size_t total = 0;
        for (size_t i = 0; i < nm; i++) {
            if (m[i].tgt != UINT32_MAX) {
                const gtarget *G = &S->gt[m[i].tgt];
                for (uint32_t j = 0; j < G->n; j++) if (S->gusize[S->f[G->f0 + j].loc]) total++;
            } else if (m[i].loc == LOC_SRCEXE || (m[i].loc != UINT32_MAX && S->d[m[i].loc].size)) total++;
        }
        if (total > VG_MAX_EXTENTS) fail(err, errlen, "more than %u extents", VG_MAX_EXTENTS);
        else {
            rc = VG_OK;
            for (size_t i = 0; i < nm; i++) {
                vg_member M; vg_extent X;
                memset(&M, 0, sizeof M);
                memcpy(tmp, m[i].p, m[i].n); tmp[m[i].n] = 0;
                M.path = tmp; M.where = VG_IN_CONTENT;
                if (m[i].loc == UINT32_MAX) M.kind = VG_DIR;
                else if (m[i].tgt != UINT32_MAX) {
                    const gtarget *G = &S->gt[m[i].tgt];
                    M.kind = VG_FILE;
                    for (uint32_t j = 0; j < G->n; j++) {
                        const chunk *C = &L->c[L->dchunk[S->f[G->f0 + j].loc]];
                        if (!C->clen) continue;
                        xs[M.nextents].at = C->cstart; xs[M.nextents].n = C->clen;
                        M.size += C->clen; M.nextents++;
                    }
                    if (M.nextents) M.extents = xs;
                } else if (m[i].loc == LOC_SRCEXE) {
                    M.kind = VG_FILE; M.size = srcexe;
                    X.at = 0; X.n = srcexe;
                    M.nextents = 1; M.extents = &X;
                } else {
                    const dentry *D = &S->d[m[i].loc];
                    M.kind = VG_FILE; M.size = D->size;
                    X.at = L->c[L->dchunk[m[i].loc]].cstart + D->sub; X.n = D->size;
                    if (D->size) { M.nextents = 1; M.extents = &X; }
                }
                int r = fn(user, &M);
                if (r == VG_STOP) break;
                if (r != VG_OK) { rc = fail(err, errlen, "the member callback refused \"%s\"", tmp); break; }
            }
        }
    }
out:
    for (size_t i = 0; i + sizeof(char *) <= names.n; i += sizeof(char *)) { char *q; memcpy(&q, names.p + i, sizeof q); free(q); }
    buf_free(&names);
    free(at); free(len); free(Set.t); free(m); free(xs); buf_free(&pool); buf_free(&u16);
    return rc;
}

/* the setup and layout of a container (MODE_SLICES: with its setup program) */
/* (gx: with GOG Galaxy parts, INNOEXE 3) */
static int open_layout(int mode, const vg_reader *container, const vg_reader *exe, int gx, setup *S, layout *L, char *err, size_t errlen)
{
    uint32_t ns = 1;
    uint64_t *ss = NULL;
    if (setup_parse(mode == MODE_SLICES ? exe : container, S, err, errlen)) { setup_free(S); return VG_ERR; }
    if (gx && galaxy_build(S, err, errlen)) { setup_free(S); return VG_ERR; }
    if (mode == MODE_SLICES && read_slices(container, &ns, &ss, err, errlen)) { setup_free(S); return VG_ERR; }
    if (layout_build(S, mode, container->size, ns, ss, L, err, errlen)) { free(ss); setup_free(S); return VG_ERR; }
    return VG_OK;
}

static int innoexe_list(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (dataless_parse(container, NULL, 0) == VG_OK) return VG_OK;   /* (no members) */
    setup S; layout L;
    if (open_layout(MODE_EXE, container, NULL, 0, &S, &L, err, errlen)) return VG_ERR;
    int rc = inno_members(&S, &L, 0, fn, user, err, errlen);
    layout_free(&L); setup_free(&S);
    return rc;
}

/* INNOEXE 2: as version 1, and the setup program's own bytes (the content's first L.head bytes) as "{srcexe}" */
static int innoexe2_list(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (dataless_parse(container, NULL, 0) == VG_OK) return VG_OK;   /* (no members: its bytes are all in the record) */
    setup S; layout L;
    if (open_layout(MODE_EXE, container, NULL, 0, &S, &L, err, errlen)) return VG_ERR;
    int rc = inno_members(&S, &L, L.head, fn, user, err, errlen);
    layout_free(&L); setup_free(&S);
    return rc;
}

/* INNOEXE 3: as version 2, with each GOG Galaxy target one member of its parts' inflated bytes */
static int innoexe3_list(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (dataless_parse(container, NULL, 0) == VG_OK) return VG_OK;
    setup S; layout L;
    if (open_layout(MODE_EXE, container, NULL, 1, &S, &L, err, errlen)) return VG_ERR;
    int rc = inno_members(&S, &L, L.head, fn, user, err, errlen);
    layout_free(&L); setup_free(&S);
    return rc;
}

static int inno_list_sides(const vg_reader *container, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    setup S; layout L;
    if (open_layout(MODE_SLICES, container, &sides[0], 0, &S, &L, err, errlen)) return VG_ERR;
    int rc = inno_members(&S, &L, 0, fn, user, err, errlen);
    layout_free(&L); setup_free(&S);
    return rc;
}
/* INNO 2: as version 1, with GOG Galaxy parts (as INNOEXE 3) */
static int inno2_list_sides(const vg_reader *container, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    setup S; layout L;
    if (open_layout(MODE_SLICES, container, &sides[0], 1, &S, &L, err, errlen)) return VG_ERR;
    int rc = inno_members(&S, &L, 0, fn, user, err, errlen);
    layout_free(&L); setup_free(&S);
    return rc;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the encoder                                                                                                          */

typedef struct kept { uint32_t chunk; int used; uint64_t lo; uint8_t *p; size_t n, cap; } kept;

/* INNOEXE: the setup program read from the content's head (its data is not there) */
typedef struct headr { const vg_reader *content; uint64_t off0, off1; } headr;
static int headr_read(void *ctx, uint64_t at, void *b, size_t n)
{
    const headr *H = ctx;
    uint8_t *o = b;
    while (n) {
        size_t k;
        if (at < H->off1) { k = (size_t)min64(n, H->off1 - at); if (rread(H->content, at, o, k)) return VG_ERR; }
        else if (at >= H->off0) { k = n; if (rread(H->content, H->off1 + (at - H->off0), o, k)) return VG_ERR; }
        else return VG_ERR;
        o += k; at += k; n -= k;
    }
    return VG_OK;
}

typedef struct enc {
    const vg_reader *content, *record;
    vg_reader exe; headr H;
    setup S; layout L; rindex_t X;
    maker M; int mlive; uint32_t mchunk; uint64_t mpos; uint32_t mslot;
    kept k[INNO_NKEEP]; uint32_t knext;
    uint8_t *fb; uint32_t fchunk; uint64_t fbs; uint32_t fbn; int fvalid;   /* the last filtered block */
    uint32_t schunk;                                                         /* the chunk a maker's source reads */
    int dl; uint64_t dlsize;                                                 /* a data-less setup program: the record holds it */
    vgu_cursor *uc; int uopen; uint32_t uchunk;                              /* (layout 2) the Galaxy part's deflate unit open */
} enc;

static void enc_close(void *p)
{
    enc *E = p;
    if (!E) return;
    maker_close(&E->M);
    vgu_cursor_free(E->uc);
    for (uint32_t i = 0; i < INNO_NKEEP; i++) free(E->k[i].p);
    free(E->fb);
    layout_free(&E->L); setup_free(&E->S); index_free(&E->X);
    free(E);
}

/* chunk c's filtered decoded bytes [off, off + n), from the content */
static int fsrc_read(enc *E, uint32_t c, uint64_t off, uint8_t *o, size_t n)
{
    const layout *L = &E->L;
    const chunk *C = &L->c[c];
    if (off > C->ulen || n > C->ulen - off) return VG_ERR;
    while (n) {
        const uint32_t ri = region_at(L, C, off);
        if (ri == C->r0 + C->nr || off < L->rg[ri].at) {
            const uint64_t lim = ri == C->r0 + C->nr ? C->ulen : L->rg[ri].at;
            size_t k = (size_t)min64(n, lim - off);
            if (rread(E->content, C->cstart + off, o, k)) return VG_ERR;
            o += k; off += k; n -= k;
            continue;
        }
        const region *R = &L->rg[ri];
        const uint64_t bs = R->at + (off - R->at) / INNO_FBLOCK * INNO_FBLOCK;
        const uint32_t bn = (uint32_t)min64(INNO_FBLOCK, R->at + R->n - bs);
        if (!E->fvalid || E->fchunk != c || E->fbs != bs) {
            E->fvalid = 0;
            if (rread(E->content, C->cstart + bs, E->fb, bn)) return VG_ERR;
            call_filter(E->fb, bn, (uint32_t)(bs - R->at), 1);
            E->fvalid = 1; E->fchunk = c; E->fbs = bs; E->fbn = bn;
        }
        size_t k = (size_t)min64(n, bs + bn - off);
        memcpy(o, E->fb + (off - bs), k);
        o += k; off += k; n -= k;
    }
    return VG_OK;
}
static int enc_src(void *arg, uint64_t off, uint8_t *b, size_t n) { enc *E = arg; return fsrc_read(E, E->schunk, off, b, n); }

/* made bytes of chunk c already kept, from a */
static size_t kept_copy(enc *E, uint32_t c, uint64_t a, uint8_t *o, size_t n)
{
    for (uint32_t i = 0; i < INNO_NKEEP; i++) {
        const kept *K = &E->k[i];
        if (K->used && K->chunk == c && a >= K->lo && a < K->lo + K->n) {
            size_t t = (size_t)min64(n, K->lo + K->n - a);
            memcpy(o, K->p + (a - K->lo), t);
            return t;
        }
    }
    return 0;
}

/* bytes [a, a + n) that chunk c's maker makes */
static int made_bytes(enc *E, uint32_t c, uint64_t a, uint8_t *o, size_t n, char *err, size_t errlen)
{
    const ichunk *I = &E->X.c[c];
    while (n) {
        size_t got = kept_copy(E, c, a, o, n);
        if (got) { a += got; o += got; n -= got; continue; }
        /* the checkpoint (an LZMA2 block's start) at or before a, if the chunk has them */
        uint32_t j = 0;
        uint64_t start = 0;
        {
            uint32_t lo = 0, hi = I->nbs;
            while (lo < hi) { uint32_t m = (lo + hi) / 2; if (index_bs(&E->X, I, m) <= a) lo = m + 1; else hi = m; }
            j = lo;
            if (j) start = index_bs(&E->X, I, j - 1);
        }
        if (!E->mlive || E->mchunk != c || E->mpos > a || (j && start > E->mpos)) {
            maker_close(&E->M); E->mlive = 0;
            E->schunk = c;
            if (maker_open(&E->M, I->how, I->knob, E->L.c[c].ulen, enc_src, E) || (j && maker_seek_block(&E->M, j))) return fail(err, errlen, "chunk %u's encoder does not start", c);
            E->mlive = 1; E->mchunk = c; E->mpos = start;
            E->mslot = E->knext; E->knext = (E->knext + 1) % INNO_NKEEP;
            kept *K = &E->k[E->mslot];
            K->used = 1; K->chunk = c; K->lo = start; K->n = 0;
        }
        const uint8_t *p; size_t pn;
        E->schunk = c;
        if (maker_next(&E->M, &p, &pn)) { maker_close(&E->M); E->mlive = 0; return fail(err, errlen, "chunk %u's encoder fails", c); }
        if (pn == 0) { maker_close(&E->M); E->mlive = 0; return fail(err, errlen, "chunk %u's encoder ends before its made bytes", c); }
        kept *K = &E->k[E->mslot];
        if (!K->used || K->chunk != c) { K->used = 1; K->chunk = c; K->lo = E->mpos; K->n = 0; }
        if (K->n + pn > INNO_KEEP_ONE) {
            size_t keep = pn >= INNO_KEEP_ONE / 2 ? 0 : (size_t)min64(K->n, INNO_KEEP_ONE / 2);
            memmove(K->p, K->p + (K->n - keep), keep);
            K->lo += K->n - keep; K->n = keep;
        }
        if (K->n + pn > K->cap) {
            size_t cap = K->cap ? K->cap : 65536;
            while (cap < K->n + pn) cap *= 2;
            uint8_t *q = realloc(K->p, cap);
            if (!q) return fail(err, errlen, "out of memory");
            K->p = q; K->cap = cap;
        }
        memcpy(K->p + K->n, p, pn); K->n += pn;
        E->mpos += pn;
    }
    return VG_OK;
}

/* (layout 2) bytes [off, off + n) of GOG Galaxy part c's deflate stream and what follows it (its unit's range) */
static int galaxy_bytes(enc *E, uint32_t c, uint64_t off, uint8_t *o, size_t n, char *err, size_t errlen)
{
    const chunk *C = &E->L.c[c];
    const ichunk *I = &E->X.c[c];
    if (!E->uopen || E->uchunk != c) {
        E->uopen = 0;
        const vgu_unit u = { I->uat, I->uat + I->un, C->cstart, C->clen, 0, C->csize - 2, I->used, NULL, 0 };
        if (vgu_cursor_open(E->uc, E->content, E->record, &u, err, errlen) != VG_OK) return VG_ERR;
        E->uopen = 1; E->uchunk = c;
    }
    if (vgu_cursor_read(E->uc, off, o, n, err, errlen) != VG_OK) { E->uopen = 0; return VG_ERR; }
    return VG_OK;
}

/* the data stream's bytes [d, d + n) */
static int data_bytes(enc *E, uint64_t d, uint8_t *o, size_t n, char *err, size_t errlen)
{
    const layout *L = &E->L;
    while (n) {
        uint32_t lo = 0, hi = L->nc;
        while (lo < hi) { uint32_t m = (lo + hi) / 2; if (L->c[m].dpos <= d) lo = m + 1; else hi = m; }
        /* lo: chunks before or at d; the gap or chunk d is in */
        size_t take;
        if (lo > 0 && d < L->c[lo - 1].dpos + 4 + L->c[lo - 1].csize) {
            const uint32_t c = lo - 1;
            const chunk *C = &L->c[c];
            const ichunk *I = &E->X.c[c];
            uint64_t q = d - C->dpos;
            if (q < 4) { take = (size_t)min64(n, 4 - q); memcpy(o, CHUNK_ID + q, take); }
            else {
                q -= 4;
                take = (size_t)min64(n, C->csize - q);
                if (C->how == H_GALAXY) {
                    if (q < 2) {
                        const uint8_t zh[2] = { (uint8_t)(I->zh >> 8), (uint8_t)I->zh };
                        take = (size_t)min64(take, 2 - q);
                        memcpy(o, zh + q, take);
                    } else if (galaxy_bytes(E, c, q - 2, o, take, err, errlen)) return VG_ERR;
                } else if (q < I->made) {
                    take = (size_t)min64(take, I->made - q);
                    if (C->how == H_STORED) { if (fsrc_read(E, c, q, o, take)) return fail(err, errlen, "the INNO content does not read"); }
                    else if (made_bytes(E, c, q, o, take, err, errlen)) return VG_ERR;
                } else if (rread(E->record, I->xat + (q - I->made), o, take)) return fail(err, errlen, "the INNO record does not read");
            }
        } else {
            const uint64_t gs = lo ? L->c[lo - 1].dpos + 4 + L->c[lo - 1].csize : 0;
            const igap *G = &E->X.g[lo];
            const uint64_t g = d - gs;
            if (g >= G->n) return fail(err, errlen, "past the data");
            take = (size_t)min64(n, G->n - g);
            if (G->kind == G_TRAILER) {
                const uint8_t t[2] = { (uint8_t)LZ_PROP(E->X.c[lo - 1].knob), 0 };
                memcpy(o, t + g, take);
            } else if (rread(E->record, G->at + g, o, take)) return fail(err, errlen, "the INNO record does not read");
        }
        o += take; d += take; n -= take;
    }
    return VG_OK;
}

static int inno_encode(void *p, uint64_t at, void *bufp, size_t n, char *err, size_t errlen)
{
    enc *E = p;
    const layout *L = &E->L;
    uint8_t *o = bufp;
    if (E->dl) {   /* a data-less setup program: its bytes are the record's */
        if (at > E->dlsize || n > E->dlsize - at) return fail(err, errlen, "past the container's end");
        return n && rread(E->record, 8 + at, o, n) ? fail(err, errlen, "the record does not read") : VG_OK;
    }
    if (at > L->size || n > L->size - at) return fail(err, errlen, "past the container's end");
    while (n) {
        size_t take;
        if (L->mode == MODE_SLICES) {
            uint32_t lo = 0, hi = L->ns;
            while (hi - lo > 1) { uint32_t m = (lo + hi) / 2; if (L->cbase[m] <= at) lo = m; else hi = m; }
            const uint64_t in = at - L->cbase[lo];
            if (in < 12) {
                uint8_t h[12];
                memcpy(h, SLICE_ID, 8); st32(h + 8, (uint32_t)L->ssize[lo]);
                take = (size_t)min64(n, 12 - in);
                memcpy(o, h + in, take);
            } else {
                take = (size_t)min64(n, L->ssize[lo] - in);
                if (data_bytes(E, L->sbase[lo] + in - 12, o, take, err, errlen)) return VG_ERR;
            }
        } else if (at < L->off1) {
            take = (size_t)min64(n, L->off1 - at);
            if (rread(E->content, at, o, take)) return fail(err, errlen, "the INNOEXE content does not read");
        } else if (at < L->off0) {
            take = (size_t)min64(n, L->off0 - at);
            if (data_bytes(E, at - L->off1, o, take, err, errlen)) return VG_ERR;
        } else {
            take = n;
            if (rread(E->content, L->off1 + (at - L->off0), o, take)) return fail(err, errlen, "the INNOEXE content does not read");
        }
        o += take; at += take; n -= take;
    }
    return VG_OK;
}

static int side_crc(const vg_reader *r, uint32_t *crc)
{
    if (r->size > INNO_MAX_SIDE) return VG_ERR;
    uint8_t *b = malloc(INNO_STEP);
    if (!b) return VG_ERR;
    uint32_t c = 0;
    for (uint64_t at = 0; at < r->size;) {
        size_t k = (size_t)min64(INNO_STEP, r->size - at);
        if (rread(r, at, b, k)) { free(b); return VG_ERR; }
        c = crc32_of(c, b, k); at += k;
    }
    free(b);
    *crc = c;
    return VG_OK;
}

/* gxok: 0, a record of layout 1 alone is read; 1, layouts 1 and 2 (INNOEXE 3's); 2, layouts 1 to 3 (INNOEXE 4's) */
static void *enc_open(int mode, const vg_reader *content, const vg_reader *record, const vg_reader *sides, int gxok, char *err, size_t errlen)
{
    enc *E = calloc(1, sizeof *E);
    if (!E) { fail(err, errlen, "out of memory"); return NULL; }
    E->content = content; E->record = record;
    E->fb = malloc(INNO_FBLOCK);
    if (!E->fb) { fail(err, errlen, "out of memory"); goto bad; }
    if (index_read(&E->X, record, gxok >= 2 ? 3 : 2, err, errlen)) goto bad;
    if (E->X.mode != (uint32_t)mode) { fail(err, errlen, "the record is the other INNO plugin's"); goto bad; }
    if (E->X.ver == 2 && !gxok) { fail(err, errlen, "the record is of layout 2 (INNOEXE 3's, with GOG Galaxy parts), not one this version reads"); goto bad; }
    const vg_reader *exe;
    if (mode == MODE_SLICES) {
        uint32_t crc;
        if (sides[0].size != E->X.side_size || side_crc(&sides[0], &crc) || crc != E->X.side_crc) { fail(err, errlen, "the setup program is not the one the record was made with"); goto bad; }
        exe = &sides[0];
    } else {
        /* the setup program's loader table first, from the head (it is before the data) */
        E->H.content = content; E->H.off0 = E->X.size; E->H.off1 = E->X.size;
        E->exe.ctx = &E->H; E->exe.size = E->X.size; E->exe.read = headr_read;
        uint64_t tat; uint32_t tlen; uint8_t t[44];
        if (E->X.size < E->X.dsize || content->size < E->X.size - E->X.dsize) { fail(err, errlen, "the content is shorter than the setup program's own bytes"); goto bad; }
        if (find_table(&E->exe, &tat, &tlen) || tlen < 44 || rread(&E->exe, tat, t, 44)) { fail(err, errlen, "the content's setup program has no loader table"); goto bad; }
        E->H.off1 = le32(t + 36); E->H.off0 = le32(t + 32);
        if (E->H.off1 > E->H.off0 || E->H.off0 - E->H.off1 != E->X.dsize) { fail(err, errlen, "the content's setup program is not the record's"); goto bad; }
        exe = &E->exe;
    }
    if (setup_parse(exe, &E->S, err, errlen)) goto bad;
    if (E->X.ver >= 2 && galaxy_build(&E->S, err, errlen)) goto bad;
    uint64_t *ss = NULL;
    if (mode == MODE_SLICES) {
        ss = zalloc_n(E->X.ns, sizeof *ss);
        if (!ss) { fail(err, errlen, "out of memory"); goto bad; }
        memcpy(ss, E->X.ssize, E->X.ns * sizeof *ss);
        for (uint32_t k = 0; k < E->X.ns; k++) if (ss[k] < 12 || ss[k] > 0xFFFFFFFFu) { free(ss); fail(err, errlen, "the record's slices are not ones a container has"); goto bad; }
    }
    if (layout_build(&E->S, mode, E->X.size, mode == MODE_SLICES ? E->X.ns : 1, ss, &E->L, err, errlen)) { free(ss); goto bad; }
    if (!index_matches(&E->X, &E->L)) { fail(err, errlen, "the record does not describe this setup's data"); goto bad; }
    if (content->size != E->L.head + E->L.usize) { fail(err, errlen, "the content is %llu bytes, the record says %llu", (unsigned long long)content->size, (unsigned long long)(E->L.head + E->L.usize)); goto bad; }
    if (E->X.ver >= 2) {
        if (!(E->uc = vgu_cursor_new())) { fail(err, errlen, "out of memory"); goto bad; }
        for (uint32_t k = 0; k < E->X.nc; k++) {
            const ichunk *I = &E->X.c[k];
            if (I->how != H_GALAXY) continue;
            char why[256];
            if (vgu_check(E->uc, record, I->uat, I->uat + I->un, why, sizeof why) != VG_OK) { fail(err, errlen, "GOG Galaxy part %u's deflate unit: %s", k, why); goto bad; }
        }
    }
    return E;
bad:
    enc_close(E);
    return NULL;
}

/* a data-less setup program's record: its size (VG_OK), the CRC-32 checked when `check` */
static int dl_record(const vg_reader *record, uint64_t *size, int check, char *err, size_t errlen)
{
    uint8_t ft[24], mg[8];
    if (record->size < 32 || rread(record, record->size - 24, ft, 24) || memcmp(ft + 16, DL_MAGIC, 8) != 0 || rread(record, 0, mg, 8) || memcmp(mg, DL_MAGIC, 8) != 0)
        return fail(err, errlen, "not a data-less INNOEXE record");
    const uint64_t n = le64(ft);
    if (n != record->size - 32 || le32(ft + 12) != 0) return fail(err, errlen, "the data-less INNOEXE record's footer is not its size");
    if (check) {
        uint8_t *b = malloc(INNO_STEP);
        if (!b) return fail(err, errlen, "out of memory");
        uint32_t c = 0;
        for (uint64_t at = 0; at < n;) {
            size_t k = (size_t)min64(INNO_STEP, n - at);
            if (rread(record, 8 + at, b, k)) { free(b); return fail(err, errlen, "the data-less INNOEXE record does not read"); }
            c = crc32_of(c, b, k); at += k;
        }
        free(b);
        if (c != le32(ft + 8)) return fail(err, errlen, "the data-less INNOEXE record's CRC-32 differs");
    }
    *size = n;
    return VG_OK;
}

static void *innoexe_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint8_t mg[8];
    if (record->size >= 32 && rread(record, 0, mg, 8) == VG_OK && memcmp(mg, DL_MAGIC, 8) == 0) {
        uint64_t n;
        if (dl_record(record, &n, 1, err, errlen)) return NULL;
        if (content->size != 0) { fail(err, errlen, "a data-less setup program's content is empty, not %llu bytes", (unsigned long long)content->size); return NULL; }
        enc *E = calloc(1, sizeof *E);
        if (!E) { fail(err, errlen, "out of memory"); return NULL; }
        E->content = content; E->record = record; E->dl = 1; E->dlsize = n;
        return E;
    }
    return enc_open(MODE_EXE, content, record, NULL, 0, err, errlen);
}
/* INNOEXE 3: records of layout 1 and 2 */
static void *innoexe3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint8_t mg[8];
    if (record->size >= 32 && rread(record, 0, mg, 8) == VG_OK && memcmp(mg, DL_MAGIC, 8) == 0) return innoexe_encoder_open(content, record, err, errlen);
    return enc_open(MODE_EXE, content, record, NULL, 1, err, errlen);
}
static void *inno_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return enc_open(MODE_SLICES, content, record, sides, 0, err, errlen);
}
static void *inno2_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return enc_open(MODE_SLICES, content, record, sides, 1, err, errlen);
}
static uint64_t innoexe_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    (void)content;
    uint8_t mg[8];
    if (record->size >= 32 && rread(record, 0, mg, 8) == VG_OK && memcmp(mg, DL_MAGIC, 8) == 0) {
        uint64_t n;
        return dl_record(record, &n, 0, err, errlen) ? UINT64_MAX : n;
    }
    rindex_t X;
    if (index_read(&X, record, 2, err, errlen)) return UINT64_MAX;
    uint64_t s = X.mode == MODE_EXE && X.ver == 1 ? X.size : UINT64_MAX;
    if (s == UINT64_MAX) fail(err, errlen, X.ver != 1 ? "the record is of layout 2 (INNOEXE 3's)" : "the record is the other INNO plugin's");
    index_free(&X);
    return s;
}
static uint64_t innoexe3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    (void)content;
    uint8_t mg[8];
    if (record->size >= 32 && rread(record, 0, mg, 8) == VG_OK && memcmp(mg, DL_MAGIC, 8) == 0) return innoexe_encoded_size(content, record, err, errlen);
    rindex_t X;
    if (index_read(&X, record, 2, err, errlen)) return UINT64_MAX;
    uint64_t s = X.mode == MODE_EXE ? X.size : UINT64_MAX;
    if (s == UINT64_MAX) fail(err, errlen, "the record is the other INNO plugin's");
    index_free(&X);
    return s;
}
static uint64_t inno_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)content; (void)sides;
    rindex_t X;
    if (index_read(&X, record, 2, err, errlen)) return UINT64_MAX;
    uint64_t s = X.mode == MODE_SLICES && X.ver == 1 ? X.size : UINT64_MAX;
    if (s == UINT64_MAX) fail(err, errlen, X.ver != 1 ? "the record is of layout 2 (INNO 2's)" : "the record is the other INNO plugin's");
    index_free(&X);
    return s;
}
static uint64_t inno2_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)content; (void)sides;
    rindex_t X;
    if (index_read(&X, record, 2, err, errlen)) return UINT64_MAX;
    uint64_t s = X.mode == MODE_SLICES ? X.size : UINT64_MAX;
    if (s == UINT64_MAX) fail(err, errlen, "the record is the other INNO plugin's");
    index_free(&X);
    return s;
}

/* INNOEXE 4 and INNO 3: records of layouts 1 to 3 */
static void *innoexe4_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint8_t mg[8];
    if (record->size >= 32 && rread(record, 0, mg, 8) == VG_OK && memcmp(mg, DL_MAGIC, 8) == 0) return innoexe_encoder_open(content, record, err, errlen);
    return enc_open(MODE_EXE, content, record, NULL, 2, err, errlen);
}
static void *inno3_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return enc_open(MODE_SLICES, content, record, sides, 2, err, errlen);
}
static uint64_t inno4_size(const vg_reader *record, uint32_t mode, char *err, size_t errlen)
{
    rindex_t X;
    if (index_read(&X, record, 3, err, errlen)) return UINT64_MAX;
    uint64_t s = X.mode == mode ? X.size : UINT64_MAX;
    if (s == UINT64_MAX) fail(err, errlen, "the record is the other INNO plugin's");
    index_free(&X);
    return s;
}
static uint64_t innoexe4_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint8_t mg[8];
    if (record->size >= 32 && rread(record, 0, mg, 8) == VG_OK && memcmp(mg, DL_MAGIC, 8) == 0) return innoexe_encoded_size(content, record, err, errlen);
    return inno4_size(record, MODE_EXE, err, errlen);
}
static uint64_t inno3_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)content; (void)sides;
    return inno4_size(record, MODE_SLICES, err, errlen);
}

/* RECORD_KEPT (vgplugin.h) of INNOEXE 4's and INNO 3's records: an LZMA2 or zlib chunk's bytes past what its encoder
 * makes (layouts 1 and 2 only: layout 3 has none), and a Galaxy part's deflate unit when it is not an exact kind
 * (vgu_record_kept: tokens, model, 7-Zip's emulation; layout 2 only). The index, the slices' sizes, the gaps between
 * chunks (bytes Inno leaves there, as they are: layout) and a data-less setup program's record (the program itself,
 * no member decoded) are layout: 0. UINT64_MAX: not a record of the mode's, or it does not read. */
static uint64_t inno4_kept(const vg_reader *record, uint32_t mode)
{
    char err[64];
    uint8_t mg[8];
    if (mode == MODE_EXE && record->size >= 32 && rread(record, 0, mg, 8) == VG_OK && memcmp(mg, DL_MAGIC, 8) == 0) {
        uint64_t n;
        return dl_record(record, &n, 0, err, sizeof err) ? UINT64_MAX : 0;
    }
    rindex_t X;
    if (index_read(&X, record, 3, err, sizeof err)) return UINT64_MAX;
    uint64_t nkept = X.mode == mode ? 0 : UINT64_MAX;
    for (uint32_t k = 0; nkept != UINT64_MAX && k < X.nc; k++) {
        const ichunk *C = &X.c[k];
        if (C->how == H_GALAXY) {
            const uint64_t u = vgu_record_kept(record, C->uat, C->un);
            nkept = u == UINT64_MAX ? UINT64_MAX : nkept + u;
        } else if (C->how != H_STORED) nkept += C->csize - C->made;
    }
    index_free(&X);
    return nkept;
}
static uint64_t innoexe4_record_kept(const vg_reader *record) { return inno4_kept(record, MODE_EXE); }
static uint64_t inno3_record_kept(const vg_reader *record) { return inno4_kept(record, MODE_SLICES); }

/* ------------------------------------------------------------------------------------------------------------------ */
/* decode                                                                                                               */

typedef struct dec {
    const vg_reader *r; vg_writer *content, *record;
    setup S; layout L; rindex_t X;
    uint64_t recn, conn;
    buf tc, tr; int tee;
    char *err; size_t errlen;
    uint8_t *io;                       /* INNO_STEP bytes */
    uint64_t last_knob[3];             /* the knob that made the last chunk of each kind */
    buf starts;                        /* the LZMA2 chunk's block starts, from its scan */
    /* the content sink of the chunk being decoded */
    const chunk *C; uint64_t pos; uint32_t ri;
    uint8_t *blk, *ublk, *cblk; uint32_t bn;
    uint32_t *chk; uint32_t nchk, ci; sha1 sh;
    /* (INNOEXE 3) GOG Galaxy parts: the zlib family's search; each multi-part target's MD5 over its parts as they come
     * in part order, and its next part; each data entry's part uses (rhead, rnext, rt, rj) */
    vgz_search *zs;
    int exact;                         /* INNOEXE 4 and INNO 3: every chunk and Galaxy part made exactly, or refused */
    vg_md5 *gw; uint32_t *gnext, *gmark;
    uint32_t *rhead, *rnext, *rt, *rj;
    buf act;                           /* the targets the part being decoded continues (uint32_t each) */
    vg_md5 part; uint64_t gout;
} dec;

static int dec_content(dec *D, const void *p, size_t n)
{
    if (!n) return VG_OK;
    if (D->content->write(D->content->ctx, p, n) != VG_OK) return fail(D->err, D->errlen, "the content writer is out of room");
    D->conn += n;
    if (D->tee) { if (D->tc.n + D->tr.n + n > INNO_TEE) { D->tee = 0; buf_free(&D->tc); buf_free(&D->tr); } else buf_put(&D->tc, p, n); }
    return VG_OK;
}
static int dec_record(dec *D, const void *p, size_t n)
{
    if (!n) return VG_OK;
    if (D->record->write(D->record->ctx, p, n) != VG_OK) return fail(D->err, D->errlen, "the record writer is out of room");
    D->recn += n;
    if (D->tee) { if (D->tc.n + D->tr.n + n > INNO_TEE) { D->tee = 0; buf_free(&D->tc); buf_free(&D->tr); } else buf_put(&D->tr, p, n); }
    return VG_OK;
}
/* data stream bytes [at, at + n) copied into the record */
static int dec_keep(dec *D, uint64_t at, uint64_t n)
{
    while (n) {
        size_t k = (size_t)min64(n, INNO_STEP);
        if (dread(&D->L, D->r, at, D->io, k)) return fail(D->err, D->errlen, "the data does not read");
        if (dec_record(D, D->io, k)) return VG_ERR;
        at += k; n -= k;
    }
    return VG_OK;
}

/* --- the content sink: a chunk's decoded (filtered) bytes in order; the filter undone and checked; the SHA-1s --- */

static void sink_start(dec *D, const chunk *C)
{
    D->C = C; D->pos = 0; D->ri = C->r0; D->bn = 0; D->nchk = 0; D->ci = 0;
    /* the data entries whose SHA-1 is checked: each one that does not overlap the one checked before it */
    uint64_t end = 0;
    for (uint32_t j = 0; j < C->ne; j++) {
        const uint32_t e = D->L.ord[C->e0 + j];
        const dentry *E = &D->S.d[e];
        if (D->nchk && E->sub < end) continue;
        D->chk[D->nchk++] = e;
        end = E->sub + E->size;
    }
    sha1_init(&D->sh);
}

/* unfiltered bytes at chunk position p: to the content and the SHA-1s */
static int sink_out(dec *D, uint64_t p, const uint8_t *b, size_t n)
{
    if (dec_content(D, b, n)) return VG_ERR;
    for (;;) {
        if (D->ci >= D->nchk) return VG_OK;
        const dentry *E = &D->S.d[D->chk[D->ci]];
        const uint64_t es = E->sub, ee = E->sub + E->size;
        if (p < es) {
            size_t s = (size_t)min64(n, es - p);
            p += s; b += s; n -= s;
            if (p < es) return VG_OK;
        }
        size_t t = (size_t)min64(n, ee - p);
        sha1_update(&D->sh, b, t);
        p += t; b += t; n -= t;
        if (p < ee) return VG_OK;
        uint8_t h[20];
        sha1_final(&D->sh, h);
        if (memcmp(h, E->sha1, 20) != 0) return fail(D->err, D->errlen, "data entry %u's bytes do not have its SHA-1", D->chk[D->ci]);
        /* every other data entry of the very same bytes has the same SHA-1 */
        for (uint32_t j = 0; j < D->C->ne; j++) {
            const dentry *F = &D->S.d[D->L.ord[D->C->e0 + j]];
            if (F != E && F->sub == E->sub && F->size == E->size && memcmp(F->sha1, E->sha1, 20) != 0) return fail(D->err, D->errlen, "two data entries of the same bytes differ in SHA-1");
        }
        D->ci++;
        sha1_init(&D->sh);
    }
}

static int sink_push(dec *D, const uint8_t *b, size_t n)
{
    const layout *L = &D->L;
    const chunk *C = D->C;
    if (n > C->ulen - D->pos) return fail(D->err, D->errlen, "a chunk decodes to more than its data entries hold");
    while (n) {
        while (D->ri < C->r0 + C->nr && L->rg[D->ri].at + L->rg[D->ri].n <= D->pos) D->ri++;
        if (D->ri == C->r0 + C->nr || D->pos < L->rg[D->ri].at) {
            const uint64_t lim = D->ri == C->r0 + C->nr ? C->ulen : L->rg[D->ri].at;
            size_t k = (size_t)min64(n, lim - D->pos);
            if (sink_out(D, D->pos, b, k)) return VG_ERR;
            D->pos += k; b += k; n -= k;
            continue;
        }
        const region *R = &L->rg[D->ri];
        const uint64_t bs = R->at + (D->pos - R->at) / INNO_FBLOCK * INNO_FBLOCK;
        const uint32_t bl = (uint32_t)min64(INNO_FBLOCK, R->at + R->n - bs);
        size_t k = (size_t)min64(n, bs + bl - D->pos);
        memcpy(D->blk + D->bn, b, k); D->bn += (uint32_t)k; D->pos += k; b += k; n -= k;
        if (D->bn < bl) continue;
        memcpy(D->ublk, D->blk, bl);
        call_filter(D->ublk, bl, (uint32_t)(bs - R->at), 0);
        memcpy(D->cblk, D->ublk, bl);
        call_filter(D->cblk, bl, (uint32_t)(bs - R->at), 1);
        if (memcmp(D->cblk, D->blk, bl) != 0) return fail(D->err, D->errlen, "the x86 filter does not give a block back");
        D->bn = 0;
        if (sink_out(D, bs, D->ublk, bl)) return VG_ERR;
    }
    return VG_OK;
}

static int sink_end(dec *D)
{
    if (sink_out(D, D->pos, NULL, 0)) return VG_ERR;
    if (D->pos != D->C->ulen || D->bn) return fail(D->err, D->errlen, "a chunk decodes to fewer bytes than its data entries hold");
    if (D->ci != D->nchk) return fail(D->err, D->errlen, "a chunk's data entries were not all seen");
    return VG_OK;
}

/* --- the lockstep: an encoder's input decoded from the original stream as it asks for it --- */

typedef struct lock { dec *D; sdec sd; uint64_t done; int bad, to_sink; uint64_t limit; } lock;
static int lock_src(void *arg, uint64_t off, uint8_t *b, size_t n)
{
    lock *K = arg;
    if (off != K->done || n > K->limit - off) { K->bad = 1; return VG_ERR; }
    if (sdec_read(&K->sd, b, n)) { K->bad = 1; return VG_ERR; }
    if (K->to_sink && sink_push(K->D, b, n)) { K->bad = 2; return VG_ERR; }
    K->done += n;
    return VG_OK;
}

/* where the compressed stream of chunk C starts (after its ID), and where the decoder starts reading */
static uint64_t cstream(const chunk *C) { return C->dpos + 4; }

/* The made bytes of knob k against the original, for at most `upto` of them: how many are the same. A probe gives the
 * encoder only `limit` decoded bytes. */
static int run_maker(dec *D, const chunk *C, uint64_t knob, uint64_t limit, int to_sink, uint64_t upto, uint64_t *same, int *complete)
{
    const unsigned prop = C->how == H_LZMA2 ? LZ_PROP(knob) : 0;
    lock K;
    memset(&K, 0, sizeof K);
    K.D = D; K.to_sink = to_sink; K.limit = limit;
    const uint64_t s0 = cstream(C) + (C->how == H_LZMA2 ? 1 : 0);
    if (sdec_open(&K.sd, C->how, &D->L, D->r, s0, cstream(C) + C->csize, prop, C->ulen)) { sdec_close(&K.sd); return fail(D->err, D->errlen, "a chunk's decoder does not start"); }
    maker M;
    *same = 0; *complete = 0;
    int ok = maker_open(&M, C->how, knob, limit, lock_src, &K) == VG_OK;
    uint8_t *orig = D->io;
    while (ok && *same < upto) {
        const uint8_t *p; size_t pn;
        if (maker_next(&M, &p, &pn)) { ok = 0; break; }
        if (pn == 0) { *complete = 1; break; }
        size_t i = 0;
        while (i < pn && *same < upto) {
            size_t k = (size_t)min64(min64(pn - i, upto - *same), INNO_STEP);
            if (*same + k > C->csize) k = (size_t)(C->csize - *same);
            if (k == 0) { ok = 0; break; }
            if (dread(&D->L, D->r, cstream(C) + *same, orig, k)) { ok = 0; break; }
            size_t q = 0;
            while (q < k && orig[q] == p[i + q]) q++;
            *same += q; i += q;
            if (q < k) { ok = 0; break; }
        }
    }
    maker_close(&M);
    if (K.bad == 2) { sdec_close(&K.sd); return VG_ERR; }
    if (to_sink) {
        /* the rest of the chunk's decoded bytes, past what the encoder asked for */
        while (K.done < C->ulen) {
            size_t k = (size_t)min64(INNO_STEP, C->ulen - K.done);
            if (sdec_read(&K.sd, orig, k)) { sdec_close(&K.sd); return fail(D->err, D->errlen, "chunk at %llu: its stream does not decode", (unsigned long long)C->dpos); }
            if (sink_push(D, orig, k)) { sdec_close(&K.sd); return VG_ERR; }
            K.done += k;
        }
        uint64_t used;
        if (sdec_end(&K.sd, &used)) { sdec_close(&K.sd); return fail(D->err, D->errlen, "chunk at %llu: its stream does not end where its data entries do", (unsigned long long)C->dpos); }
    }
    sdec_close(&K.sd);
    if (!ok) *complete = 0;
    return VG_OK;
}

/* a checkpoint: the maker started at block j makes, from `at`, the chunk's bytes (as far as its first sub-block) */
typedef struct bsrc { dec *D; sdec sd; uint64_t done; } bsrc;
static int bsrc_read(void *arg, uint64_t off, uint8_t *b, size_t n)
{
    /* the decoded bytes from the start (the decoder cannot start in the middle): skipped up to off */
    bsrc *S = arg;
    while (S->done < off) {
        size_t k = (size_t)min64(INNO_STEP, off - S->done);
        if (sdec_read(&S->sd, S->D->io, k)) return VG_ERR;
        S->done += k;
    }
    if (off != S->done || sdec_read(&S->sd, b, n)) return VG_ERR;
    S->done += n;
    return VG_OK;
}
static int dec_check_block_start(dec *D, const chunk *C, uint64_t knob, uint64_t j, uint64_t at, uint64_t made)
{
    bsrc S;
    memset(&S, 0, sizeof S);
    S.D = D;
    int ok = 0;
    uint8_t *orig = malloc(1 << 17);
    maker M;
    if (orig && sdec_open(&S.sd, H_LZMA2, &D->L, D->r, cstream(C) + 1, cstream(C) + C->csize, LZ_PROP(knob), C->ulen) == VG_OK
        && maker_open(&M, H_LZMA2, knob, C->ulen, bsrc_read, &S) == VG_OK) {
        const uint8_t *p; size_t pn;
        if (maker_seek_block(&M, j) == VG_OK && maker_next(&M, &p, &pn) == VG_OK && pn) {
            size_t k = (size_t)min64(min64(pn, made - at), 1 << 17);
            ok = dread(&D->L, D->r, cstream(C) + at, orig, k) == VG_OK && memcmp(orig, p, k) == 0;
        }
        maker_close(&M);
    }
    sdec_close(&S.sd); free(orig);
    return ok ? VG_OK : fail(D->err, D->errlen, "chunk at %llu: its last LZMA2 block does not start where the encoder would", (unsigned long long)C->dpos);
}

static int dec_galaxy(dec *D, uint32_t c);

static int dec_chunk(dec *D, uint32_t c)
{
    const chunk *C = &D->L.c[c];
    ichunk *I = &D->X.c[c];
    I->dpos = C->dpos; I->csize = C->csize; I->ulen = C->ulen; I->how = C->how;
    uint8_t id[4];
    if (dread(&D->L, D->r, C->dpos, id, 4) || memcmp(id, CHUNK_ID, 4) != 0) return fail(D->err, D->errlen, "no chunk (\"zlb\\x1a\") at %llu of the data", (unsigned long long)C->dpos);
    if (C->how == H_GALAXY) return dec_galaxy(D, c);
    sink_start(D, C);
    if (C->how == H_STORED) {
        I->made = C->csize;
        for (uint64_t at = 0; at < C->csize;) {
            size_t k = (size_t)min64(INNO_STEP, C->csize - at);
            if (dread(&D->L, D->r, cstream(C) + at, D->io, k)) return fail(D->err, D->errlen, "a stored chunk does not read");
            if (sink_push(D, D->io, k)) return VG_ERR;
            at += k;
        }
        return sink_end(D);
    }
    uint64_t cand[24];
    int nc = 0;
    if (C->how == H_LZMA2) {
        uint8_t prop;
        uint64_t len, ul, reset;
        unsigned lclppb;
        buf starts = { 0 };
        if (dread(&D->L, D->r, cstream(C), &prop, 1) || prop > 40) return fail(D->err, D->errlen, "chunk at %llu: an LZMA2 dictionary property past 40", (unsigned long long)C->dpos);
        if (lzma2_scan(&D->L, D->r, cstream(C) + 1, C->csize - 1, &len, &ul, &lclppb, &reset, prop <= 40 ? lzma2_block(prop) : 0, &starts) || starts.oom) {
            buf_free(&starts);
            return fail(D->err, D->errlen, "chunk at %llu: its LZMA2 stream's structure is damaged", (unsigned long long)C->dpos);
        }
        free(D->starts.p); D->starts = starts;
        if (ul != C->ulen) return fail(D->err, D->errlen, "chunk at %llu: its LZMA2 stream holds %llu bytes, its data entries %llu", (unsigned long long)C->dpos, (unsigned long long)ul, (unsigned long long)C->ulen);
        /* blocks when the dictionary is first reset where the SDK's first block ends */
        const uint64_t blocks = reset != UINT64_MAX && reset == lzma2_block(prop) ? KNOB_LZ_BLOCKS : 0;
        I->knob = KNOB_LZ(64, 1, 1, 4, lclppb, prop) | blocks;
        if (prop <= INNO_MAX_LZMA_ENC_PROP) {
            nc = lz_candidates(prop, lclppb, cand);
            for (int q = 0; q < nc; q++) cand[q] |= blocks;
            if (D->last_knob[H_LZMA2]) { cand[nc++] = cand[0]; cand[0] = (D->last_knob[H_LZMA2] & KNOB_LZ_SETTINGS) | (cand[0] & ~KNOB_LZ_SETTINGS); }
        }
    } else {
        uint8_t h[2];
        if (C->csize < 2 || dread(&D->L, D->r, cstream(C), h, 2) || ((h[0] << 8) | h[1]) % 31) return fail(D->err, D->errlen, "chunk at %llu is not a zlib stream", (unsigned long long)C->dpos);
        nc = z_candidates(h[0], h[1], cand);
        I->knob = nc ? cand[0] : KNOB_Z(6, 8, 15, 0);
        if (nc && D->last_knob[H_ZLIB]) { cand[nc++] = cand[0]; cand[0] = D->last_knob[H_ZLIB]; }
    }
    /* the knob that makes the first sub-block (LZMA2) or the first 64 KiB (zlib) */
    int found = 0;
    for (int i = 0; i < nc && !found; i++) {
        if (i > 0 && cand[i] == cand[0]) continue;
        uint64_t limit = C->ulen, upto;
        if (C->how == H_LZMA2) {
            /* the first sub-block's bytes, from its header */
            uint8_t h[6];
            if (dread(&D->L, D->r, cstream(C) + 1, h, 1)) return fail(D->err, D->errlen, "the data does not read");
            uint64_t u1 = 0, n1 = 1;
            if (h[0] == 1 || h[0] == 2) { if (dread(&D->L, D->r, cstream(C) + 1, h, 3)) return VG_ERR; u1 = ((uint64_t)h[1] << 8 | h[2]) + 1; n1 = 3 + u1; }
            else if (h[0] >= 0x80) { if (dread(&D->L, D->r, cstream(C) + 1, h, 5)) return VG_ERR; u1 = (((uint64_t)(h[0] & 31) << 16) | (uint64_t)h[1] << 8 | h[2]) + 1; n1 = (h[0] >= 0xC0 ? 6 : 5) + ((uint64_t)h[3] << 8 | h[4]) + 1; }
            limit = min64(C->ulen, u1 + INNO_PROBE_MORE);
            upto = 1 + n1;
            if (limit < C->ulen) upto = 1 + n1 - 1;   /* (a cut input may end its sub-block differently: not its last byte) */
        } else {
            limit = min64(C->ulen, INNO_ZPROBE);
            upto = limit < C->ulen ? 4096 : C->csize;
        }
        uint64_t same; int complete;
        if (run_maker(D, C, cand[i], limit, 0, upto, &same, &complete)) return VG_ERR;
        if (same >= min64(upto, C->csize) && same > (C->how == H_LZMA2 ? 1u : 2u)) { found = 1; I->knob = cand[i]; }
    }
    uint64_t same = 0; int complete = 0;
    if (found) {
        if (run_maker(D, C, I->knob, C->ulen, 1, C->csize, &same, &complete)) return VG_ERR;
        /* made only in part: the two match finders agree but for rare places, so the other one is tried on the whole
         * chunk (the content is written: this pass only compares) */
        if (same < C->csize && C->how == H_LZMA2 && (I->knob & (1u << 10))) {
            uint64_t same2; int complete2;
            const uint64_t alt = I->knob ^ KNOB_LZ_MT;
            if (run_maker(D, C, alt, C->ulen, 0, C->csize, &same2, &complete2)) return VG_ERR;
            if (same2 > same) { same = same2; I->knob = alt; }
        }
        D->last_knob[C->how] = I->knob;
    } else {
        /* nothing makes it: decoded for the content, kept as bytes */
        lock K;
        memset(&K, 0, sizeof K);
        K.D = D; K.to_sink = 1; K.limit = C->ulen;
        const unsigned prop = C->how == H_LZMA2 ? LZ_PROP(I->knob) : 0;
        if (sdec_open(&K.sd, C->how, &D->L, D->r, cstream(C) + (C->how == H_LZMA2 ? 1 : 0), cstream(C) + C->csize, prop, C->ulen)) { sdec_close(&K.sd); return fail(D->err, D->errlen, "chunk at %llu: its decoder does not start", (unsigned long long)C->dpos); }
        while (K.done < C->ulen) {
            size_t k = (size_t)min64(INNO_STEP, C->ulen - K.done);
            if (lock_src(&K, K.done, D->io, k)) { sdec_close(&K.sd); return K.bad == 2 ? VG_ERR : fail(D->err, D->errlen, "chunk at %llu: its stream does not decode", (unsigned long long)C->dpos); }
        }
        uint64_t used;
        int e = sdec_end(&K.sd, &used);
        sdec_close(&K.sd);
        if (e) return fail(D->err, D->errlen, "chunk at %llu: its stream does not end where its data entries do", (unsigned long long)C->dpos);
    }
    if (sink_end(D)) return VG_ERR;
    I->made = same;
    if (D->exact && I->made < C->csize)
        return fail(D->err, D->errlen, "chunk at %llu (%s): no encoder here makes it again exactly (%llu of its %llu bytes made), a plugin gap",
                    (unsigned long long)C->dpos, C->how == H_LZMA2 ? "LZMA2" : "zlib", (unsigned long long)I->made, (unsigned long long)C->csize);
    /* LZMA2 in blocks: the starts of the blocks the encoder makes (checkpoints), the last of them checked */
    if (C->how == H_LZMA2 && (I->knob & KNOB_LZ_BLOCKS) && found) {
        const uint64_t *st = (const uint64_t *)D->starts.p;
        uint32_t nbs = 0;
        while (nbs < D->starts.n / sizeof(uint64_t) && st[nbs] < I->made) nbs++;
        if (nbs && dec_check_block_start(D, C, I->knob, nbs, st[nbs - 1], I->made)) return VG_ERR;
        I->nbs = nbs; I->bs0 = D->X.bs.n / sizeof(uint64_t);
        buf_put(&D->X.bs, st, nbs * sizeof *st);
        if (D->X.bs.oom) return fail(D->err, D->errlen, "out of memory");
    }
    if (I->made < C->csize) { I->xat = D->recn; if (dec_keep(D, cstream(C) + I->made, C->csize - I->made)) return VG_ERR; }
    return VG_OK;
}

/* --- (INNOEXE 3) a GOG Galaxy part: its zlib stream inflated to the content, the stream a deflate unit in the record --- */

typedef struct dsr { const layout *L; const vg_reader *r; } dsr;
static int dsr_read(void *ctx, uint64_t at, void *b, size_t n) { const dsr *s = ctx; return dread(s->L, s->r, at, b, n); }

static int gsink_write(void *ctx, const void *p, size_t n)
{
    dec *D = ctx;
    if (dec_content(D, p, n)) return VG_ERR;
    vg_md5_update(&D->part, p, n);
    for (size_t i = 0; i + sizeof(uint32_t) <= D->act.n; i += sizeof(uint32_t)) { uint32_t t; memcpy(&t, D->act.p + i, sizeof t); vg_md5_update(&D->gw[t], p, n); }
    D->gout += n;
    return VG_OK;
}
static int grec_write(void *ctx, const void *p, size_t n) { return dec_record(ctx, p, n); }

/* the part uses of each data entry, and the multi-part targets' MD5 states */
static int galaxy_refs(dec *D)
{
    const setup *S = &D->S;
    uint64_t nr = 0;
    for (uint32_t t = 0; t < S->ngt; t++) if (S->gt[t].n > 1) nr += S->gt[t].n;
    D->gw = zalloc_n(S->ngt, sizeof *D->gw); D->gnext = zalloc_n(S->ngt, sizeof *D->gnext); D->gmark = zalloc_n(S->ngt, sizeof *D->gmark);
    D->rhead = zalloc_n(S->nd, sizeof *D->rhead);
    D->rnext = zalloc_n((size_t)nr, sizeof *D->rnext); D->rt = zalloc_n((size_t)nr, sizeof *D->rt); D->rj = zalloc_n((size_t)nr, sizeof *D->rj);
    if (!D->gw || !D->gnext || !D->gmark || !D->rhead || !D->rnext || !D->rt || !D->rj) return fail(D->err, D->errlen, "out of memory");
    for (uint32_t d = 0; d < S->nd; d++) D->rhead[d] = UINT32_MAX;
    uint32_t r = 0;
    for (uint32_t t = 0; t < S->ngt; t++) {
        vg_md5_init(&D->gw[t]);
        if (S->gt[t].n < 2) continue;
        for (uint32_t j = 0; j < S->gt[t].n; j++) {
            const uint32_t d = S->f[S->gt[t].f0 + j].loc;
            D->rt[r] = t; D->rj[r] = j; D->rnext[r] = D->rhead[d]; D->rhead[d] = r; r++;
        }
    }
    return VG_OK;
}

static int dec_galaxy(dec *D, uint32_t c)
{
    const chunk *C = &D->L.c[c];
    ichunk *I = &D->X.c[c];
    const setup *S = &D->S;
    const uint32_t d0 = D->L.ord[C->e0];
    uint8_t zh[2];
    if (dread(&D->L, D->r, cstream(C), zh, 2) || (zh[0] & 15) != 8 || (zh[0] >> 4) > 7 || ((zh[0] << 8) | zh[1]) % 31 || (zh[1] & 0x20))
        return fail(D->err, D->errlen, "GOG Galaxy part at %llu of the data is not a zlib stream", (unsigned long long)C->dpos);
    I->zh = (uint64_t)zh[0] << 8 | zh[1];
    I->clen = C->clen; I->made = C->csize;
    /* the stored bytes against every data entry's SHA-1 */
    {
        sha1 h1s;
        sha1_init(&h1s);
        for (uint64_t at = 0; at < C->csize;) {
            size_t k = (size_t)min64(INNO_STEP, C->csize - at);
            if (dread(&D->L, D->r, cstream(C) + at, D->io, k)) return fail(D->err, D->errlen, "the data does not read");
            sha1_update(&h1s, D->io, k); at += k;
        }
        uint8_t dg[20];
        sha1_final(&h1s, dg);
        for (uint32_t q = 0; q < C->ne; q++)
            if (memcmp(dg, S->d[D->L.ord[C->e0 + q]].sha1, 20) != 0) return fail(D->err, D->errlen, "data entry %u's bytes do not have its SHA-1", D->L.ord[C->e0 + q]);
    }
    /* the multi-part targets this part continues, in part order */
    D->act.n = 0;
    for (uint32_t q = 0; q < C->ne; q++)
        for (uint32_t r = D->rhead[D->L.ord[C->e0 + q]]; r != UINT32_MAX; r = D->rnext[r]) {
            const uint32_t t = D->rt[r];
            if (D->rj[r] == D->gnext[t] && D->gmark[t] != c + 1) { D->gmark[t] = c + 1; buf_put(&D->act, &t, sizeof t); }
        }
    if (D->act.oom) return fail(D->err, D->errlen, "out of memory");
    vg_md5_init(&D->part); D->gout = 0;
    dsr ds = { &D->L, D->r };
    const vg_reader dr = { &ds, D->L.dsize, dsr_read };
    vg_writer W = { D, gsink_write }, R = { D, grec_write };
    I->uat = D->recn;
    vgu_decode_args ua = { &dr, cstream(C) + 2, C->csize - 2, C->clen, NULL, 0, &W, &R, D->recn, NULL, NULL, D->zs, NULL, NULL };
    vgu_decode_result res;
    char why[256] = "";
    if ((D->exact ? vgu_decode_exact_with(&ua, VGU_X_GO | VGU_X_7Z, &res, why, sizeof why) : vgu_decode(&ua, &res, why, sizeof why)) != VG_OK)
        return fail(D->err, D->errlen, "GOG Galaxy part at %llu of the data: %s", (unsigned long long)C->dpos, why[0] ? why : "a writer failed");
    if (res.produced != C->clen || D->gout != C->clen) return fail(D->err, D->errlen, "GOG Galaxy part at %llu inflates to %llu bytes, its script says %llu", (unsigned long long)C->dpos, (unsigned long long)res.produced, (unsigned long long)C->clen);
    if (res.record_end != D->recn) return fail(D->err, D->errlen, "GOG Galaxy part at %llu: its unit is not the bytes written", (unsigned long long)C->dpos);
    I->un = D->recn - I->uat; I->used = res.used;
    uint8_t h[16];
    vg_md5_final(&D->part, h);
    if (memcmp(h, S->gmd5 + 16 * (size_t)d0, 16) != 0) return fail(D->err, D->errlen, "GOG Galaxy part at %llu does not have its script's MD5", (unsigned long long)C->dpos);
    for (size_t i = 0; i + sizeof(uint32_t) <= D->act.n; i += sizeof(uint32_t)) {
        uint32_t t; memcpy(&t, D->act.p + i, sizeof t);
        if (++D->gnext[t] < S->gt[t].n) continue;
        vg_md5_final(&D->gw[t], h);
        if (memcmp(h, S->gt[t].md5, 16) != 0) return fail(D->err, D->errlen, "GOG Galaxy file %u's parts joined do not have its script's MD5", t);
    }
    D->act.n = 0;
    return VG_OK;
}

/* the gap before chunk k (k == nc: after the last) */
static int dec_gap(dec *D, uint32_t k)
{
    const layout *L = &D->L;
    igap *G = &D->X.g[k];
    const uint64_t gs = k ? L->c[k - 1].dpos + 4 + L->c[k - 1].csize : 0, ge = k < L->nc ? L->c[k].dpos : L->dsize;
    G->n = ge - gs; G->kind = G_BYTES; G->at = 0;
    if (G->n == 0) return VG_OK;
    if (G->n == 2 && k && L->c[k - 1].how == H_LZMA2) {
        uint8_t t[2];
        if (dread(L, D->r, gs, t, 2)) return fail(D->err, D->errlen, "the data does not read");
        if (t[0] == LZ_PROP(D->X.c[k - 1].knob) && t[1] == 0) { G->kind = G_TRAILER; return VG_OK; }
    }
    G->at = D->recn;
    return dec_keep(D, gs, G->n);
}

typedef struct memr { const uint8_t *p; } memr;
static int memr_read(void *ctx, uint64_t at, void *b, size_t n) { memcpy(b, ((memr *)ctx)->p + at, n); return VG_OK; }

/* the whole container encoded from the content and record decode kept, against the container */
static int dec_check_whole(dec *D, const vg_reader *sides)
{
    if (D->tc.oom || D->tr.oom) return VG_OK;
    memr mc = { D->tc.p }, mr = { D->tr.p };
    vg_reader rc = { &mc, D->tc.n, memr_read }, rr = { &mr, D->tr.n, memr_read };
    char why[256];
    uint8_t *a = malloc(1 << 16), *b = malloc(1 << 16);
    void *E = a && b ? enc_open(D->L.mode, &rc, &rr, sides, D->exact ? 2 : 1, why, sizeof why) : NULL;
    int rc2 = VG_ERR;
    if (!a || !b) fail(D->err, D->errlen, "out of memory");
    else if (!E) fail(D->err, D->errlen, "the record does not open: %s", why);
    else {
        for (uint64_t at = 0; at < D->L.size;) {
            size_t n = (size_t)min64(1 << 16, D->L.size - at);
            if (inno_encode(E, at, a, n, why, sizeof why)) { fail(D->err, D->errlen, "the container does not encode: %s", why); goto out; }
            if (rread(D->r, at, b, n) || memcmp(a, b, n)) { fail(D->err, D->errlen, "the container encodes other than it is at %llu", (unsigned long long)at); goto out; }
            at += n;
        }
        rc2 = VG_OK;
    }
out:
    enc_close(E); free(a); free(b);
    return rc2;
}

/* gx: 0, as versions 1 and 2; 1, with GOG Galaxy parts (INNOEXE 3; its record is of layout 2 when the setup has any);
 * 2, with Galaxy parts and no fallback (INNOEXE 4: layout 3 when the setup has any parts) */
static int dec_run(int mode, const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record, int gx, char *err, size_t errlen)
{
    dec *D = calloc(1, sizeof *D);
    if (!D) return fail(err, errlen, "out of memory");
    int rc = VG_ERR;
    buf ix = { 0 };
    D->r = container; D->content = content; D->record = record; D->err = err; D->errlen = errlen; D->tee = 1;
    if (open_layout(mode, container, mode == MODE_SLICES ? &sides[0] : NULL, gx, &D->S, &D->L, err, errlen)) { free(D); return VG_ERR; }
    const layout *L = &D->L;
    D->io = malloc(INNO_STEP); D->blk = malloc(INNO_FBLOCK); D->ublk = malloc(INNO_FBLOCK); D->cblk = malloc(INNO_FBLOCK);
    D->chk = zalloc_n(D->S.nd, sizeof *D->chk);
    rindex_t *X = &D->X;
    X->ver = 1; X->mode = (uint32_t)mode; X->size = L->size; X->dsize = L->dsize; X->nc = L->nc;
    for (uint32_t k = 0; k < L->nc; k++) if (L->c[k].how == H_GALAXY) X->ver = gx >= 2 ? 3 : 2;
    D->exact = gx >= 2;
    X->c = zalloc_n(L->nc, sizeof *X->c); X->g = zalloc_n(L->nc + 1, sizeof *X->g);
    if (!D->io || !D->blk || !D->ublk || !D->cblk || !D->chk || !X->c || !X->g) { fail(err, errlen, "out of memory"); goto out; }
    if (mode == MODE_SLICES) {
        X->ns = L->ns;
        X->ssize = zalloc_n(L->ns, sizeof *X->ssize);
        if (!X->ssize) { fail(err, errlen, "out of memory"); goto out; }
        memcpy(X->ssize, L->ssize, L->ns * sizeof *X->ssize);
        X->side_size = sides[0].size;
        if (side_crc(&sides[0], &X->side_crc)) { fail(err, errlen, "the setup program does not read (or is past %u bytes)", INNO_MAX_SIDE); goto out; }
    }
    if (X->ver >= 2) {
        if (!(D->zs = vgz_search_new())) { fail(err, errlen, "out of memory"); goto out; }
        if (galaxy_refs(D)) goto out;
    }
    if (dec_record(D, REC_MAGIC, 8)) goto out;
    if (mode == MODE_EXE) {
        /* the setup program's own bytes: before its data, then from its setup header on */
        for (uint64_t at = 0; at < L->size;) {
            if (at == L->off1 && L->off0 > L->off1) { at = L->off0; continue; }   /* (no data: nothing to skip) */
            const uint64_t to = at < L->off1 ? L->off1 : L->size;
            size_t k = (size_t)min64(INNO_STEP, to - at);
            if (rread(container, at, D->io, k) || dec_content(D, D->io, k)) { fail(err, errlen, "the setup program does not read"); goto out; }
            at += k;
        }
        if (D->conn != L->head) { fail(err, errlen, "the head is not as long as the layout says"); goto out; }
    }
    for (uint32_t k = 0; k <= L->nc; k++) {
        if (dec_gap(D, k)) goto out;
        if (k < L->nc && dec_chunk(D, k)) goto out;
    }
    if (D->conn != L->head + L->usize) { fail(err, errlen, "the content is not as long as the layout says"); goto out; }
    index_write(X, &ix);
    if (ix.oom) { fail(err, errlen, "out of memory"); goto out; }
    {
        const uint64_t ixat = D->recn;
        rindex_t Y;
        char why[256];
        if (index_parse(&Y, ix.p, ix.n, ixat, 3, why, sizeof why)) { fail(err, errlen, "the index does not read back: %s", why); goto out; }
        int same = Y.ver == X->ver && index_matches(&Y, L) && Y.side_size == X->side_size && Y.side_crc == X->side_crc && Y.ns == X->ns;
        for (uint32_t k = 0; same && k < L->nc; k++) {
            same = Y.c[k].knob == X->c[k].knob && Y.c[k].made == X->c[k].made && (Y.c[k].made == Y.c[k].csize || Y.c[k].xat == X->c[k].xat) && Y.c[k].nbs == X->c[k].nbs
                && Y.c[k].clen == X->c[k].clen && Y.c[k].zh == X->c[k].zh && Y.c[k].uat == X->c[k].uat && Y.c[k].un == X->c[k].un && Y.c[k].used == X->c[k].used;
            for (uint32_t j = 0; same && j < Y.c[k].nbs; j++) same = index_bs(&Y, &Y.c[k], j) == index_bs(X, &X->c[k], j);
        }
        for (uint32_t k = 0; same && k <= L->nc; k++) same = Y.g[k].kind == X->g[k].kind && (Y.g[k].kind != G_BYTES || !Y.g[k].n || Y.g[k].at == X->g[k].at);
        for (uint32_t k = 0; same && k < X->ns; k++) same = Y.ssize[k] == X->ssize[k];
        index_free(&Y);
        if (!same) { fail(err, errlen, "the index reads back other than it was written"); goto out; }
        uint8_t ft[24];
        st32(ft, (uint32_t)ixat); st32(ft + 4, (uint32_t)(ixat >> 32)); st32(ft + 8, (uint32_t)ix.n); st32(ft + 12, 0);
        memcpy(ft + 16, IDX_MAGIC, 8);
        if (dec_record(D, ix.p, ix.n) || dec_record(D, ft, 24)) goto out;
    }
    if (D->tee && dec_check_whole(D, sides)) goto out;
    rc = VG_OK;
out:
    buf_free(&ix);
    buf_free(&D->tc); buf_free(&D->tr);
    free(D->io); free(D->blk); free(D->ublk); free(D->cblk); free(D->chk); buf_free(&D->starts);
    if (D->zs) vgz_search_free(D->zs);
    free(D->gw); free(D->gnext); free(D->gmark); free(D->rhead); free(D->rnext); free(D->rt); free(D->rj); buf_free(&D->act);
    index_free(&D->X); layout_free(&D->L); setup_free(&D->S);
    free(D);
    return rc;
}

/* a data-less setup program: the record is it (the rule at the top) */
static int dataless_decode(const vg_reader *container, vg_writer *record, char *err, size_t errlen)
{
    uint8_t *b = malloc(INNO_STEP);
    if (!b) return fail(err, errlen, "out of memory");
    uint32_t c = 0;
    int rc = VG_OK;
    if (record->write(record->ctx, DL_MAGIC, 8)) rc = fail(err, errlen, "the record does not write");
    for (uint64_t at = 0; !rc && at < container->size;) {
        size_t k = (size_t)min64(INNO_STEP, container->size - at);
        if (rread(container, at, b, k)) rc = fail(err, errlen, "the setup program does not read");
        else if (record->write(record->ctx, b, k)) rc = fail(err, errlen, "the record does not write");
        else { c = crc32_of(c, b, k); at += k; }
    }
    free(b);
    if (rc) return rc;
    uint8_t ft[24];
    st32(ft, (uint32_t)container->size); st32(ft + 4, (uint32_t)(container->size >> 32)); st32(ft + 8, c); st32(ft + 12, 0);
    memcpy(ft + 16, DL_MAGIC, 8);
    if (record->write(record->ctx, ft, 24)) return fail(err, errlen, "the record does not write");
    return VG_OK;
}

static int innoexe_decode(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (dataless_parse(container, NULL, 0) == VG_OK) return dataless_decode(container, record, err, errlen);
    return dec_run(MODE_EXE, container, NULL, content, record, 0, err, errlen);
}
static int innoexe3_decode(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (dataless_parse(container, NULL, 0) == VG_OK) return dataless_decode(container, record, err, errlen);
    return dec_run(MODE_EXE, container, NULL, content, record, 1, err, errlen);
}
static int inno_decode_sides(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return dec_run(MODE_SLICES, container, sides, content, record, 0, err, errlen);
}
static int inno2_decode_sides(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return dec_run(MODE_SLICES, container, sides, content, record, 1, err, errlen);
}
static int innoexe4_decode(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (dataless_parse(container, NULL, 0) == VG_OK) return dataless_decode(container, record, err, errlen);
    return dec_run(MODE_EXE, container, NULL, content, record, 2, err, errlen);
}
static int inno3_decode_sides(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return dec_run(MODE_SLICES, container, sides, content, record, 2, err, errlen);
}

/* ------------------------------------------------------------------------------------------------------------------ */

static int inno_recognise(const vg_reader *r)
{
    uint8_t h[12];
    if (r->size < 12 || rread(r, 0, h, 12) || memcmp(h, SLICE_ID, 8) != 0) return 0;
    const uint32_t s = le32(h + 8);
    return s >= 12 && s <= r->size;
}

static int innoexe_recognise(const vg_reader *r)
{
    uint64_t at; uint32_t len;
    uint8_t t[44], id[23];
    if (find_table(r, &at, &len) || len < 44 || rread(r, at, t, 44) || memcmp(t, TABLE_ID, 12) != 0 || crc32_of(0, t, 40) != le32(t + 40)) return 0;
    const uint32_t off0 = le32(t + 32), off1 = le32(t + 36);
    if (!off1 || off1 > off0 || off0 + 64 > r->size || rread(r, off0, id, 23)) return 0;
    return memcmp(id, "Inno Setup Setup Data (", 23) == 0;
}

const vg_plugin vg_plugin_inno = {
    VG_PLUGIN_ABI, "INNO", 1,
    "Inno Setup 5.5.0-5.6.2 (Unicode) data slices, joined in order; side input 1: the setup program (setup.exe)",
    inno_recognise, NULL, NULL, NULL, NULL, inno_encode, enc_close,
    1, inno_list_sides, inno_decode_sides, inno_encoded_size_sides, inno_encoder_open_sides,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_inno2 = {
    VG_PLUGIN_ABI, "INNO", 2,
    "Inno Setup data slices, joined in order, as version 1, with GOG Galaxy's parts inflated and joined (as INNOEXE 3); "
    "side input 1: the setup program (setup.exe)",
    inno_recognise, NULL, NULL, NULL, NULL, inno_encode, enc_close,
    1, inno2_list_sides, inno2_decode_sides, inno2_encoded_size_sides, inno2_encoder_open_sides,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_innoexe = {
    VG_PLUGIN_ABI, "INNOEXE", 1,
    "Inno Setup 5.5.0-5.6.2 (Unicode) and 6.0-6.3 setup program holding its own data; LZMA2 made again by the LZMA SDK 9.20; "
    "a data-less setup program of any other version (5.1.10's) kept whole in the record",
    innoexe_recognise, innoexe_list, innoexe_decode, innoexe_encoded_size, innoexe_encoder_open, inno_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_innoexe3 = {
    VG_PLUGIN_ABI, "INNOEXE", 3,
    "Inno Setup setup program holding its own data, as version 2, with GOG Galaxy's parts (each {tmp} hash file one zlib "
    "stream of a part of a game file, as the installer's scripts name them) inflated and joined: each game file one member",
    innoexe_recognise, innoexe3_list, innoexe3_decode, innoexe3_encoded_size, innoexe3_encoder_open, inno_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_innoexe2 = {
    VG_PLUGIN_ABI, "INNOEXE", 2,
    "Inno Setup setup program holding its own data, as version 1 (the same content and record), and the setup program's "
    "own bytes (its loader, setup header and setup.e32: INNOSETUP's) listed as the member {srcexe}",
    innoexe_recognise, innoexe2_list, innoexe_decode, innoexe_encoded_size, innoexe_encoder_open, inno_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

/* arc-deflatezoo (12-28): no fallback; Go's and 7-Zip's deflate made exactly for Galaxy parts */
const vg_plugin vg_plugin_inno3 = {
    VG_PLUGIN_ABI, "INNO", 3,
    "Inno Setup data slices, joined in order, as version 2 with no fallback: every LZMA2 and zlib chunk and GOG Galaxy part "
    "made again exactly (the zlib family, Go's compress/flate, 7-Zip's Deflate) or the installer refused; "
    "side input 1: the setup program (setup.exe)",
    inno_recognise, NULL, NULL, NULL, NULL, inno_encode, enc_close,
    1, inno2_list_sides, inno3_decode_sides, inno3_encoded_size_sides, inno3_encoder_open_sides,
    .record_kept = inno3_record_kept
};

const vg_plugin vg_plugin_innoexe4 = {
    VG_PLUGIN_ABI, "INNOEXE", 4,
    "Inno Setup setup program holding its own data, as version 3 with no fallback: every LZMA2 and zlib chunk and GOG "
    "Galaxy part made again exactly (the zlib family, Go's compress/flate, 7-Zip's Deflate) or the installer refused",
    innoexe_recognise, innoexe3_list, innoexe4_decode, innoexe4_encoded_size, innoexe4_encoder_open, inno_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = innoexe4_record_kept
};
