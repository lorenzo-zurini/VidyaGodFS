/* innosetup.c - the INNOSETUP format plugin, version 1 (vgplugin.h): an Inno Setup SETUP PROGRAM's own bytes - the
 * setup loader, the setup header's two blocks and the compressed setup.e32 - decoded to their parts. It reads no side
 * inputs.
 *
 * An Inno Setup 5.1.5 or later setup program (setup.exe) is the SETUP LOADER (SetupLdr.e32: a Windows PE whose resource
 * RCDATA #11111 is the loader's offset table), then, at the table's Offset0, the SETUP HEADER: a 64-byte version string
 * ("Inno Setup Setup Data (5.5.7) (u)") and two BLOCKS (the setup's settings and entries; its data entries), then at
 * OffsetEXE the SETUP PROGRAM proper, setup.e32, as one more block. The installer's data is either in slices beside it
 * (setup-1.bin, …: the table's Offset1 is 0) or inside it, between the loader and the header (Offset1 > 0: the INNOEXE
 * plugin's). Signers and stores add bytes after the setup.e32 block (GOG's "…#GOGCRCSTRING", an Authenticode signature).
 *
 * A BLOCK (Inno's TCompressedBlockWriter) is a 9-byte header - the CRC-32 of its next 5 bytes, the STORED size (every
 * byte after the header: pieces and their CRCs), and 1 when the block is LZMA-compressed (0: stored) - then PIECES of at
 * most 4096 bytes, each after the CRC-32 of its bytes. A compressed block's bytes are LZMA1: 5 property bytes, then the
 * stream (Inno writes an end mark). setup.e32 was given to LZMA after Inno's CALL TRANSFORM (TransformCallInstructions,
 * over the whole file from offset 0: an E8 or E9 followed by an operand whose high byte is 00 or FF has the low 24 bits
 * of its operand made absolute and its high byte inverted when bit 23 of the relative address was set); the loader table
 * keeps setup.e32's decoded size and the CRC-32 of the file after the transform is undone.
 *
 * WHAT THIS PLUGIN READS: a setup program whose data is not inside it (Offset1 0: Baldur's Gate II's and Medal of Honor:
 * Pacific Assault's GOG setup programs, the side inputs of their slices; or Offset1 = Offset0: a data-less one), and the
 * same with its data CUT OUT: the bytes [0, Offset1) and [Offset0, end) of a setup program that holds its data, as the
 * INNOEXE plugin's content begins (INNOEXE 2 lists them as its member "{srcexe}"): there the header is at Offset1, and
 * every place the table gives at or after Offset0 is Offset0 - Offset1 bytes earlier. A setup program that still holds
 * its data is INNOEXE's and refused here. The header's contents are not parsed (any setup data version reads): only the
 * blocks' framing, their LZMA and setup.e32's transform.
 *
 * CONTENT: the program in its own order with each block replaced by its decoded bytes: the loader and the version
 * string as they are, setup.0 (the first header block), setup.1 (the second), whatever lies between the header and
 * setup.e32, setup.e32 (the transform undone, when the table's CRC-32 then holds; else as LZMA gave it), and whatever
 * follows it. MEMBERS (VG_IN_CONTENT): "setup.0", "setup.1", "setup.e32" (the blocks, named as innoextract's
 * --dump-headers names the header's) and "setupldr.e32" (the loader: the bytes before the setup header).
 *
 * RECORD: an LZMA block is MADE again from the content by the LZMA SDK 9.20's LZMA encoder (lzmaenc.h) at one of the
 * settings below (Inno's "normal": normal mode, binary-tree match finder BT4, 32 fast bytes, with an end mark, is what
 * every real block here was made with), or KEPT (its compressed bytes in the record: no setting made it, or it decodes to
 * more than IS_MAX_MADE bytes). Block headers and piece CRCs are made from the payload, so a block costs the record a few
 * numbers. The record is the kept payloads, then an INDEX (varints: the pieces in container order, each raw (its length)
 * or a block (its role, compression, payload and decoded sizes, and when made: its setting, end mark, properties, the
 * CRC-32 of its stream, its transform), then a 40-byte trailer: "VGINSTP1", the container's size, the content's size,
 * where the index is and how long. The encoder makes a made block's stream and refuses it unless its CRC-32 is the
 * record's (another encoder's bytes are refused there, never given).
 *
 * Decode checks itself: the whole program is made again from the content and the record (as the encoder makes it) and
 * compared byte for byte. The encoder makes the whole program at open (it is small: at most IS_MAX_CONTAINER bytes).
 *
 * Bounds (setup programs come from peers): the program at most 128 MiB, a block's stored bytes at most 64 MiB and its
 * decoded bytes at most 256 MiB, LZMA properties lc <= 8, lp <= 4, pb <= 4 and a dictionary of at most 256 MiB (the
 * encoder is used up to 64 MiB). Every offset is checked against the program's size before it is read.
 */
#include "vgplugin.h"
#include "cutshort.h"
#include "lzmadec.h"
#include "lzmaenc.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define IS_MAX_CONTAINER (128u << 20)
#define IS_MAX_STORED (64u << 20)
#define IS_MAX_DECODED (256u << 20)
#define IS_MAX_MADE (64u << 20)
#define IS_MAX_DICT (256u << 20)
#define IS_MAX_ENC_DICT (64u << 20)
#define IS_TRAILER 40
#define IS_MAX_PIECES 8u

static const char MAGIC[8] = { 'V', 'G', 'I', 'N', 'S', 'T', 'P', '1' };
static const char MAGIC2[8] = { 'V', 'G', 'I', 'N', 'S', 'T', 'P', '2' };   /* (version 2) */
#define VG_CUT 2   /* (version 2) layout's answer for a program cut short: err holds vg_cut_short's message */
static const uint8_t TABLE_ID[12] = { 'r', 'D', 'l', 'P', 't', 'S', 0xcd, 0xe6, 0xd7, 0x7b, 0x0b, 0x2a };
static const char HEADER_ID[] = "Inno Setup Setup Data (";

enum { PK_RAW = 0, PK_BLOCK = 1 };
enum { RL_HDR0 = 0, RL_HDR1 = 1, RL_EXE = 2 };          /* setup.0, setup.1, setup.e32 */
enum { BK_STORED = 0, BK_MADE = 1, BK_KEPT = 2, BK_DAMAGED = 3 };   /* (BK_KEPT: version 1 only; BK_DAMAGED: version 2 only) */

/* the LZMA SDK's settings decode tries, in order: Inno's lzma/normal first (sdk4: the LZMA SDK 4.x's pricing) */
typedef struct setting { int sdk4, fb, algo, bt, hash; } setting;
static const setting SETTINGS[] = {
    { 0, 32, 1, 1, 4 },    /* Inno 5.x "normal" (2 MiB dictionary): its headers and setup.e32 */
    { 0, 64, 1, 1, 4 },    /* "max", "ultra" */
    { 0, 273, 1, 1, 4 },   /* "ultra64" */
    { 0, 5, 1, 1, 4 },
    { 0, 32, 0, 0, 4 },    /* "fast": hash chain */
    { 1, 32, 1, 1, 4 },    /* the LZMA SDK 4.x (Inno 5.1 to 5.2) */
    { 1, 64, 1, 1, 4 },
    /* (version 2 only, arc-misc4) the LZMA SDK 4.43 (lzmaenc.h's SDK443), which Inno Setup 5.1.8 to 5.1.13 linked: "ultra"
     * and "max" (fast bytes 64), "normal" (32), and 273 */
    { 4, 64, 1, 1, 4 },
    { 4, 32, 1, 1, 4 },
    { 4, 273, 1, 1, 4 },
};
#define NSETTINGS1 7u   /* version 1 tries and reads the first 7 */
#define NSETTINGS2 (sizeof SETTINGS / sizeof SETTINGS[0])
#define NSETTINGS(ver) ((ver) >= 2 ? NSETTINGS2 : NSETTINGS1)

static int fail(char *err, size_t errlen, const char *fmt, ...)
{
    if (err && errlen) {
        va_list ap;
        va_start(ap, fmt);
        int n = snprintf(err, errlen, "innosetup: ");
        if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
        va_end(ap);
    }
    return VG_ERR;
}

static uint32_t le16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const uint8_t *p) { return le16(p) | le16(p + 2) << 16; }
static void st32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint64_t rd64le(const uint8_t *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void st64(uint8_t *p, uint64_t v) { st32(p, (uint32_t)v); st32(p + 4, (uint32_t)(v >> 32)); }
static uint32_t crc(const void *p, size_t n) { return (uint32_t)crc32(crc32(0L, Z_NULL, 0), p, (uInt)n); }

static int rd(const vg_reader *r, uint64_t at, void *b, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, b, n) : VG_OK;
}

/* ---- the loader's offset table: PE resource RCDATA #11111 ------------------------------------------------------------ */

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

static int pe_find(const vg_reader *r, uint64_t root, uint32_t rsize, uint32_t dir, int64_t id, uint32_t *to)
{
    uint8_t h[16], e[8];
    if ((uint64_t)dir + 16 > rsize || rd(r, root + dir, h, 16)) return VG_ERR;
    uint32_t named = le16(h + 12), ids = le16(h + 14);
    if (named + ids > 4096) return VG_ERR;
    for (uint32_t i = 0; i < named + ids; i++) {
        uint64_t at = (uint64_t)dir + 16 + 8u * i;
        if (at + 8 > rsize || rd(r, root + at, e, 8)) return VG_ERR;
        uint32_t name = le32(e);
        if (id < 0 || (!(name & 0x80000000u) && name == (uint32_t)id)) { *to = le32(e + 4); return VG_OK; }
    }
    return VG_ERR;
}

static int find_table(const vg_reader *r, uint8_t t[44])
{
    uint8_t d[64], h[24], o[240];
    if (r->size < 512 || rd(r, 0, d, 64) || d[0] != 'M' || d[1] != 'Z') return VG_ERR;
    const uint32_t lfa = le32(d + 0x3c);
    if (rd(r, lfa, h, 24) || memcmp(h, "PE\0\0", 4) != 0) return VG_ERR;
    pe P;
    P.nsec = le16(h + 6);
    const uint32_t optsize = le16(h + 20);
    if (P.nsec == 0 || P.nsec > 96 || optsize < 2 || optsize > sizeof o) return VG_ERR;
    if (rd(r, (uint64_t)lfa + 24, o, optsize)) return VG_ERR;
    const uint32_t magic = le16(o), ddat = magic == 0x10b ? 96 : magic == 0x20b ? 112 : 0;
    if (!ddat || optsize < ddat + 24 || le32(o + ddat - 4) < 3) return VG_ERR;
    const uint32_t res_rva = le32(o + ddat + 16), res_size = le32(o + ddat + 20);
    if (rd(r, (uint64_t)lfa + 24 + optsize, P.sec, 40u * P.nsec)) return VG_ERR;
    uint64_t root, data;
    uint32_t tt, n, l;
    uint8_t de[16];
    if (res_size < 16 || pe_rva(&P, res_rva, 16, r, &root)) return VG_ERR;
    const uint32_t rs = (uint32_t)(res_size < r->size - root ? res_size : r->size - root);
    if (pe_find(r, root, rs, 0, 10, &tt) || !(tt & 0x80000000u)) return VG_ERR;                     /* RT_RCDATA */
    if (pe_find(r, root, rs, tt & 0x7fffffffu, 11111, &n) || !(n & 0x80000000u)) return VG_ERR;   /* #11111 */
    if (pe_find(r, root, rs, n & 0x7fffffffu, -1, &l) || (l & 0x80000000u)) return VG_ERR;       /* its language */
    if ((uint64_t)l + 16 > rs || rd(r, root + l, de, 16)) return VG_ERR;
    if (le32(de + 4) < 44 || pe_rva(&P, le32(de), 44, r, &data) || rd(r, data, t, 44)) return VG_ERR;
    if (memcmp(t, TABLE_ID, 12) != 0 || le32(t + 12) != 1 || crc(t, 40) != le32(t + 40)) return VG_ERR;
    return VG_OK;
}

/* ---- Inno's call transform (TransformCallInstructions, over a whole file from offset 0) ------------------------------- */

static void transform(uint8_t *p, size_t n, int encode)
{
    if (n < 5) return;
    for (size_t i = 0; i < n - 4;) {
        const uint8_t b = p[i++];
        if (b != 0xE8 && b != 0xE9) continue;
        if (p[i + 3] == 0x00 || p[i + 3] == 0xFF) {
            const uint32_t addr = (uint32_t)(i + 4) & 0xFFFFFFu;
            uint32_t rel = (uint32_t)p[i] | (uint32_t)p[i + 1] << 8 | (uint32_t)p[i + 2] << 16;
            if (!encode) rel -= addr;
            if (rel & 0x800000u) p[i + 3] = (uint8_t)~p[i + 3];
            if (encode) rel += addr;
            p[i] = (uint8_t)rel; p[i + 1] = (uint8_t)(rel >> 8); p[i + 2] = (uint8_t)(rel >> 16);
        }
        i += 4;
    }
}

/* ---- the program's pieces ------------------------------------------------------------------------------------------- */

typedef struct piece {
    int kind;                    /* PK_RAW or PK_BLOCK */
    uint64_t at, n;              /* in the container */
    uint64_t cat, cn;            /* in the content */
    /* a block */
    int role, bkind, setting, endmark, filter;
    uint8_t flag;                /* its header's compressed byte */
    uint64_t plen;               /* its payload (the pieces' bytes together) */
    uint8_t props[5];
    uint32_t scrc;               /* made: the CRC-32 of its LZMA stream (after the properties) */
    uint64_t kept_at;            /* kept: its payload in the record */
} piece;

typedef struct prog {
    uint64_t size, loader;       /* the program's size; the loader's (the bytes before the setup header) */
    uint32_t npc;
    piece pc[IS_MAX_PIECES];
} prog;

/* a block's payload (its pieces' bytes, CRCs checked) and where it ends. (Version 2: damaged not NULL) a piece whose CRC-32
 * differs sets *damaged and the block is read on; a block past the program's end is VG_CUT, cut short. */
static int read_block(const vg_reader *r, uint64_t at, uint8_t **pay, uint64_t *plen, uint8_t *flag, uint64_t *end, int *damaged,
                      char *err, size_t errlen)
{
    uint8_t h[9];
    if (damaged) *damaged = 0;
    if (damaged && at <= r->size && r->size - at < 9) { vg_cut_short(err, errlen, at + 9, r->size); return VG_CUT; }
    if (rd(r, at, h, 9)) return fail(err, errlen, "a setup block's header at %llu does not read", (unsigned long long)at);
    if (crc(h + 4, 5) != le32(h)) return fail(err, errlen, "the setup block at %llu: its header's CRC-32 differs", (unsigned long long)at);
    const uint64_t stored = le32(h + 4);
    if (h[8] > 1) return fail(err, errlen, "the setup block at %llu: compression %u (0 or 1 are Inno's)", (unsigned long long)at, h[8]);
    if (damaged && stored <= IS_MAX_STORED && stored > r->size - at - 9) { vg_cut_short(err, errlen, at + 9 + stored, r->size); return VG_CUT; }
    if (stored > IS_MAX_STORED || stored > r->size - at - 9) return fail(err, errlen, "the setup block at %llu is past the program's end", (unsigned long long)at);
    const uint64_t npieces = (stored + 4099) / 4100;
    if (stored && stored - (npieces - 1) * 4100 < 5) return fail(err, errlen, "the setup block at %llu ends inside a piece's CRC-32", (unsigned long long)at);
    const uint64_t n = stored - 4 * npieces;
    uint8_t *p = malloc(n ? (size_t)n : 1), piecebuf[4100];
    if (!p) return fail(err, errlen, "out of memory");
    uint64_t q = at + 9, o = 0;
    for (uint64_t k = 0; k < npieces; k++) {
        size_t m = (size_t)(n - o < 4096 ? n - o : 4096);
        if (rd(r, q, piecebuf, m + 4)) { free(p); return fail(err, errlen, "the setup block at %llu does not read", (unsigned long long)at); }
        if (crc(piecebuf + 4, m) != le32(piecebuf)) {
            if (damaged) *damaged = 1;
            else { free(p); return fail(err, errlen, "the setup block at %llu: piece %llu's CRC-32 differs", (unsigned long long)at, (unsigned long long)k); }
        }
        memcpy(p + o, piecebuf + 4, m);
        o += m; q += m + 4;
    }
    *pay = p; *plen = n; *flag = h[8]; *end = q;
    return VG_OK;
}

/* an LZMA payload (properties, stream) decoded: its bytes, and whether its stream ended in an end mark. VG_OK; VG_ERR; or
 * (version 2's damage: properties no LZMA reads, a damaged stream, bytes after it, setup.e32 not its table's size)
 * DAMAGED, err set as VG_ERR's would be. */
#define DAMAGED 1
static int lzma_decode(const uint8_t *pay, uint64_t plen, uint64_t want, uint8_t **out, uint64_t *olen, int *mark, char *err, size_t errlen)
{
    if (plen < 5 || pay[0] >= 9 * 5 * 5 || le32(pay + 1) > IS_MAX_DICT) { fail(err, errlen, "a setup block's LZMA properties are not ones Inno writes"); return DAMAGED; }
    /* (setup.e32's size is known: one byte more of room lets an end mark after it be read) */
    size_t cap = want ? (size_t)want + 1 : (plen * 4 > (1u << 20) ? (size_t)plen * 4 : (1u << 20));
    for (;;) {
        if (cap > IS_MAX_DECODED) cap = IS_MAX_DECODED;
        uint8_t *o = malloc(cap ? cap : 1);
        if (!o) return fail(err, errlen, "out of memory");
        size_t dn, sn;
        int st;
        if (lzma1_decode_mem(pay, pay + 5, (size_t)plen - 5, o, cap, LZ1_UNTIL, &dn, &sn, &st) != 0) { free(o); fail(err, errlen, "a setup block's LZMA stream is damaged"); return DAMAGED; }
        if (st == LZ1_STATUS_FULL && !want && cap < IS_MAX_DECODED) { free(o); cap *= 2; continue; }
        if (st == LZ1_STATUS_FULL && !want) { free(o); return fail(err, errlen, "a setup block decodes to more than %u bytes", IS_MAX_DECODED); }
        if (want && (dn != want || st == LZ1_STATUS_FULL)) { free(o); fail(err, errlen, "setup.e32 does not decode to the %llu bytes its table says", (unsigned long long)want); return DAMAGED; }
        if (sn != plen - 5) { free(o); fail(err, errlen, "a setup block holds bytes after its LZMA stream"); return DAMAGED; }
        *out = o; *olen = dn; *mark = st == LZ1_STATUS_MARK;
        return VG_OK;
    }
}

/* where the stream an encoder makes is compared with the original, or kept */
typedef struct cmpsink { const uint8_t *want; uint64_t n, at; int bad; } cmpsink;
typedef struct memin { const uint8_t *p; uint64_t n; } memin;
static size_t memin_read(void *arg, uint64_t off, uint8_t *b, size_t n)
{
    const memin *m = arg;
    if (off >= m->n) return 0;
    size_t k = (size_t)(m->n - off < n ? m->n - off : n);
    memcpy(b, m->p + off, k);
    return k;
}

/* The stream setting s makes of in[0, n): compared with want[0, wn) as it is made (stopping at the first difference:
 * returns 1 when it is want exactly), or (want NULL) written to *made (*madelen). -1: out of memory, or settings refused. */
static int lzma_make(const setting *s, const uint8_t props[5], int endmark, const uint8_t *in, uint64_t n, const uint8_t *want,
                     uint64_t wn, uint8_t **made, uint64_t *madelen)
{
    const unsigned p0 = props[0];
    const uint32_t dict = le32(props + 1);
    if (dict > IS_MAX_ENC_DICT) return -1;
    memin mi = { in, n };
    Lzma1Step *e = Lzma1StepNew(s->sdk4, dict, (int)(p0 % 9), (int)(p0 / 9 % 5), (int)(p0 / 45), s->fb, s->algo, s->bt, s->hash, endmark, memin_read, &mi, n);
    if (!e) return -1;
    uint64_t at = 0, cap = 0;
    uint8_t *buf = NULL;
    int rc = 1;
    for (;;) {
        const uint8_t *o;
        size_t k;
        int end;
        if (Lzma1StepNext(e, &o, &k, &end)) { rc = -1; break; }
        if (want) {
            if (at + k > wn || memcmp(o, want + at, k) != 0) { rc = 0; break; }
        } else if (k) {
            if (at + k > cap) {
                uint64_t c = cap ? cap * 2 : 65536;
                while (c < at + k) c *= 2;
                uint8_t *q = realloc(buf, (size_t)c);
                if (!q) { rc = -1; break; }
                buf = q; cap = c;
            }
            memcpy(buf + at, o, k);
        }
        at += k;
        if (end) { if (want && at != wn) rc = 0; break; }
    }
    Lzma1StepFree(e);
    if (want || rc != 1) { free(buf); if (!want && rc == 1) rc = -1; return rc; }
    *made = buf; *madelen = at;
    return 1;
}

/* The program's pieces (and, when content is not NULL, its content written out and its blocks' decisions made). */
typedef struct out { uint8_t *p; uint64_t n, cap; int oom; } out;
static void out_put(out *o, const void *b, uint64_t n)
{
    if (o->oom || !n) return;
    if (o->n + n > o->cap) {
        uint64_t c = o->cap ? o->cap * 2 : 65536;
        while (c < o->n + n) c *= 2;
        uint8_t *q = realloc(o->p, (size_t)c);
        if (!q) { o->oom = 1; return; }
        o->p = q; o->cap = c;
    }
    memcpy(o->p + o->n, b, (size_t)n);
    o->n += n;
}

/* the layout of a setup program: its pieces in order (blocks found, sizes known, nothing decoded). Version 2: VG_CUT when
 * the program ends before its loader table's total size (a program with its data inside: before setup.e32's block's end)
 * or inside a block. */
static int layout(const vg_reader *r, prog *G, uint8_t t[44], int ver, char *err, size_t errlen)
{
    int dmg, *dp = ver >= 2 ? &dmg : NULL, rb;
    memset(G, 0, sizeof *G);
    G->size = r->size;
    if (r->size > IS_MAX_CONTAINER) return fail(err, errlen, "a setup program of more than %u bytes", IS_MAX_CONTAINER);
    if (find_table(r, t)) return fail(err, errlen, "no Inno Setup loader table (PE resource RCDATA #11111, version 1)");
    const uint64_t offexe = le32(t + 20), off0 = le32(t + 32), off1 = le32(t + 36);
    uint8_t id[23];
    uint64_t H, shift = 0;
    if (ver >= 2 && (off1 == 0 || off1 == off0) && le32(t + 16) > r->size) { vg_cut_short(err, errlen, le32(t + 16), r->size); return VG_CUT; }
    if (off1 == 0 || off1 == off0) {
        H = off0;
        if (rd(r, H, id, 23) || memcmp(id, HEADER_ID, 23) != 0) return fail(err, errlen, "no setup header at the loader table's Offset0");
    } else {
        if (off1 > off0) return fail(err, errlen, "the loader table's Offset1 is past its Offset0");
        if (rd(r, off0, id, 23) == VG_OK && memcmp(id, HEADER_ID, 23) == 0)
            return fail(err, errlen, "the setup program holds its data: it is INNOEXE's");
        H = off1; shift = off0 - off1;   /* its data cut out (INNOEXE's content) */
        if (rd(r, H, id, 23) || memcmp(id, HEADER_ID, 23) != 0) return fail(err, errlen, "no setup header at Offset0 nor, its data cut out, at Offset1");
    }
    G->loader = H;
    uint8_t *pay;
    uint64_t plen, end1, end2, end3 = 0;
    uint8_t f1, f2, f3 = 0;
    if ((rb = read_block(r, H + 64, &pay, &plen, &f1, &end1, dp, err, errlen)) != VG_OK) return rb;
    free(pay);
    if ((rb = read_block(r, end1, &pay, &plen, &f2, &end2, dp, err, errlen)) != VG_OK) return rb;
    free(pay);
    uint64_t E = 0;
    if (offexe) {
        if (shift && offexe >= off1 && offexe < off0) return fail(err, errlen, "setup.e32 lies in the cut-out data");
        E = offexe >= off0 ? offexe - shift : offexe;
        if (E < end2) return fail(err, errlen, "setup.e32 is not after the setup header");
        if (ver >= 2 && E >= r->size) { vg_cut_short(err, errlen, E + 9, r->size); return VG_CUT; }
        if ((rb = read_block(r, E, &pay, &plen, &f3, &end3, dp, err, errlen)) != VG_OK) return rb;
        free(pay);
    }
    piece *p = G->pc;
    uint32_t k = 0;
    p[k++] = (piece){ .kind = PK_RAW, .at = 0, .n = H + 64 };
    p[k++] = (piece){ .kind = PK_BLOCK, .at = H + 64, .n = end1 - H - 64, .role = RL_HDR0, .flag = f1 };
    p[k++] = (piece){ .kind = PK_BLOCK, .at = end1, .n = end2 - end1, .role = RL_HDR1, .flag = f2 };
    if (offexe) {
        if (E > end2) p[k++] = (piece){ .kind = PK_RAW, .at = end2, .n = E - end2 };
        p[k++] = (piece){ .kind = PK_BLOCK, .at = E, .n = end3 - E, .role = RL_EXE, .flag = f3 };
        if (end3 < r->size) p[k++] = (piece){ .kind = PK_RAW, .at = end3, .n = r->size - end3 };
    } else if (end2 < r->size) p[k++] = (piece){ .kind = PK_RAW, .at = end2, .n = r->size - end2 };
    G->npc = k;
    return VG_OK;
}

/* The pieces decoded: content sizes (and, with content, the content written and every block's decision; with kept, the
 * kept payloads appended). Version 2: a damaged block is BK_DAMAGED, its bytes as shipped in the content; a block no
 * setting makes refuses the program (a plugin gap); nothing is kept. */
static int copy_out(const vg_reader *r, uint64_t at, uint64_t n, out *content, char *err, size_t errlen)
{
    uint8_t b[65536];
    for (uint64_t o = 0; o < n;) {
        size_t m = (size_t)(n - o < sizeof b ? n - o : sizeof b);
        if (rd(r, at + o, b, m)) return fail(err, errlen, "the program does not read");
        out_put(content, b, m);
        o += m;
    }
    return VG_OK;
}
static const char *role_name(int role) { return role == RL_HDR0 ? "setup.0" : role == RL_HDR1 ? "setup.1" : "setup.e32"; }
static int decode_pieces(const vg_reader *r, prog *G, const uint8_t t[44], int ver, out *content, out *kept, char *err, size_t errlen)
{
    uint64_t cat = 0;
    for (uint32_t i = 0; i < G->npc; i++) {
        piece *P = &G->pc[i];
        P->cat = cat;
        if (P->kind == PK_RAW) {
            P->cn = P->n;
            if (content) {
                uint8_t b[65536];
                for (uint64_t o = 0; o < P->n;) {
                    size_t m = (size_t)(P->n - o < sizeof b ? P->n - o : sizeof b);
                    if (rd(r, P->at + o, b, m)) return fail(err, errlen, "the program does not read");
                    out_put(content, b, m);
                    o += m;
                }
            }
            cat += P->cn;
            continue;
        }
        uint8_t *pay, *dec = NULL;
        uint64_t plen, end, dlen;
        uint8_t flag;
        int dmg = 0, rb;
        if ((rb = read_block(r, P->at, &pay, &plen, &flag, &end, ver >= 2 ? &dmg : NULL, err, errlen)) != VG_OK) return rb;
        P->plen = plen;
        const uint64_t want = P->role == RL_EXE ? le32(t + 24) : 0;
        int mark = 0, ld = VG_OK;
        if (!dmg && flag) {
            ld = lzma_decode(pay, plen, want, &dec, &dlen, &mark, err, errlen);
            if (ld == VG_ERR || (ld == DAMAGED && ver < 2)) { free(pay); return VG_ERR; }
        }
        if (dmg || ld == DAMAGED) {   /* (version 2) damaged as shipped: the block whole, as it is, in the content */
            P->bkind = BK_DAMAGED;
            P->cn = P->n;
            free(pay);
            free(dec);
            if (content && copy_out(r, P->at, P->n, content, err, errlen)) return VG_ERR;
            cat += P->cn;
            continue;
        }
        if (flag == 0) {
            P->bkind = BK_STORED;
            P->cn = plen;
            if (content) out_put(content, pay, plen);
            free(pay);
            cat += P->cn;
            continue;
        }
        memcpy(P->props, pay, 5);
        P->endmark = mark;
        P->cn = dlen;
        if (P->role == RL_EXE) {   /* the transform undone, when the table's CRC-32 says that is setup.e32 */
            uint8_t *u = malloc(dlen ? (size_t)dlen : 1);
            if (!u) { free(pay); free(dec); return fail(err, errlen, "out of memory"); }
            memcpy(u, dec, (size_t)dlen);
            transform(u, (size_t)dlen, 0);
            if (crc(u, (size_t)dlen) == le32(t + 28)) {
                uint8_t *again = malloc(dlen ? (size_t)dlen : 1);
                if (again) { memcpy(again, u, (size_t)dlen); transform(again, (size_t)dlen, 1); }
                P->filter = again && memcmp(again, dec, (size_t)dlen) == 0;
                free(again);
            }
            if (content) out_put(content, P->filter ? u : dec, dlen);
            free(u);
        } else if (content) out_put(content, dec, dlen);
        if (content) {
            /* the encoder's decision: a setting that makes the stream again, else the payload kept */
            P->bkind = BK_KEPT;
            if (dlen <= IS_MAX_MADE && le32(P->props + 1) <= IS_MAX_ENC_DICT)
                for (uint32_t s = 0; s < NSETTINGS(ver); s++) {
                    int m = lzma_make(&SETTINGS[s], P->props, P->endmark, dec, dlen, pay + 5, plen - 5, NULL, NULL);
                    if (m == 1) { P->bkind = BK_MADE; P->setting = (int)s; P->scrc = crc(pay + 5, (size_t)(plen - 5)); break; }
                }
            if (P->bkind == BK_KEPT && ver >= 2) {
                free(pay); free(dec);
                return fail(err, errlen, "a plugin gap: no LZMA setting here (the LZMA SDK 9.20's, 4.x's or 4.43's) makes %s's block at %llu "
                            "again (properties %02x, dictionary %u, %llu bytes decoded)", role_name(P->role), (unsigned long long)P->at,
                            P->props[0], le32(P->props + 1), (unsigned long long)dlen);
            }
            if (P->bkind == BK_KEPT) { P->kept_at = kept->n; out_put(kept, pay, plen); }
        } else P->bkind = BK_MADE;
        free(pay);
        free(dec);
        cat += P->cn;
    }
    return VG_OK;
}

/* (version 2: a program cut short is recognised, and refused with vg_cut_short's message by list and decode) */
static int recognise_v(const vg_reader *r, int ver)
{
    prog *G = malloc(sizeof *G);
    uint8_t t[44];
    if (!G) return 0;
    const int l = layout(r, G, t, ver, NULL, 0);
    free(G);
    return l == VG_OK || (ver >= 2 && l == VG_CUT);
}
static int innosetup_recognise(const vg_reader *r) { return recognise_v(r, 1); }
static int innosetup_recognise2(const vg_reader *r) { return recognise_v(r, 2); }

static int emit(vg_member_fn fn, void *user, const char *path, uint64_t at, uint64_t n)
{
    vg_extent x = { at, n };
    vg_member m = { path, n, VG_FILE, VG_IN_CONTENT, NULL, n ? 1 : 0, &x };
    return fn(user, &m);
}

static int list_v(const vg_reader *r, vg_member_fn fn, void *user, int ver, char *err, size_t errlen)
{
    prog *G = malloc(sizeof *G);
    uint8_t t[44];
    if (!G) return fail(err, errlen, "out of memory");
    int rc = layout(r, G, t, ver, err, errlen);
    if (rc == VG_OK) rc = decode_pieces(r, G, t, ver, NULL, NULL, err, errlen);
    if (rc == VG_CUT) rc = VG_ERR;
    if (rc == VG_OK) {
        const piece *h0 = NULL, *h1 = NULL, *ex = NULL;
        for (uint32_t i = 0; i < G->npc; i++) {
            if (G->pc[i].kind != PK_BLOCK) continue;
            if (G->pc[i].role == RL_HDR0) h0 = &G->pc[i];
            else if (G->pc[i].role == RL_HDR1) h1 = &G->pc[i];
            else ex = &G->pc[i];
        }
        /* bytewise path order: setup.0, setup.1, setup.e32, setupldr.e32 (version 2: a damaged block is "<its name>.block",
         * its bytes as shipped, which sorts in the same place) */
        int s = emit(fn, user, h0->bkind == BK_DAMAGED ? "setup.0.block" : "setup.0", h0->cat, h0->cn);
        if (s == VG_OK) s = emit(fn, user, h1->bkind == BK_DAMAGED ? "setup.1.block" : "setup.1", h1->cat, h1->cn);
        if (s == VG_OK && ex) s = emit(fn, user, ex->bkind == BK_DAMAGED ? "setup.e32.block" : "setup.e32", ex->cat, ex->cn);
        if (s == VG_OK) s = emit(fn, user, "setupldr.e32", 0, G->loader);
        rc = s == VG_ERR ? fail(err, errlen, "the member callback refused a member") : VG_OK;
    }
    free(G);
    return rc;
}
static int innosetup_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(r, fn, user, 1, err, errlen); }
static int innosetup_list2(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(r, fn, user, 2, err, errlen); }

/* ---- the record ------------------------------------------------------------------------------------------------------ */

static void vb_v(out *b, uint64_t v)
{
    uint8_t t[10];
    size_t n = 0;
    do { t[n] = (uint8_t)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    out_put(b, t, n);
}
static int iv(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

static void put_index(out *b, const prog *G, uint64_t content_size, uint64_t index_at, int ver)
{
    const uint64_t start = b->n;
    vb_v(b, G->npc);
    for (uint32_t i = 0; i < G->npc; i++) {
        const piece *P = &G->pc[i];
        vb_v(b, (uint64_t)P->kind);
        vb_v(b, P->n);
        if (P->kind == PK_RAW) continue;
        vb_v(b, (uint64_t)P->role); vb_v(b, P->flag); vb_v(b, P->plen); vb_v(b, P->cn); vb_v(b, (uint64_t)P->bkind);
        if (P->bkind == BK_STORED || P->bkind == BK_DAMAGED) continue;
        vb_v(b, (uint64_t)P->filter);
        if (P->bkind == BK_KEPT) continue;
        vb_v(b, (uint64_t)P->setting); vb_v(b, (uint64_t)P->endmark);
        out_put(b, P->props, 5);
        vb_v(b, P->scrc);
    }
    uint8_t t[IS_TRAILER];
    memcpy(t, ver >= 2 ? MAGIC2 : MAGIC, 8);
    st64(t + 8, G->size); st64(t + 16, content_size); st64(t + 24, index_at); st64(t + 32, b->n - start);
    out_put(b, t, IS_TRAILER);
}

/* the index, every number checked against the others before an encoder uses it (version 1 reads only INNOSETUP/1 records,
 * version 2 only INNOSETUP/2 records: no kept block, damaged blocks, its settings) */
static int load_index(const vg_reader *record, uint64_t content_size, prog *G, uint64_t *kept_n, int ver, char *err, size_t errlen)
{
    uint8_t t[IS_TRAILER];
    memset(G, 0, sizeof *G);
    if (record->size < IS_TRAILER || rd(record, record->size - IS_TRAILER, t, IS_TRAILER) || memcmp(t, ver >= 2 ? MAGIC2 : MAGIC, 8) != 0)
        return fail(err, errlen, ver >= 2 ? "the record is not an INNOSETUP 2 record" : "the record is not an INNOSETUP 1 record");
    const uint64_t size = rd64le(t + 8), csize = rd64le(t + 16), ia = rd64le(t + 24), in = rd64le(t + 32);
    if (ia > record->size - IS_TRAILER || in != record->size - IS_TRAILER - ia || in > 4096) return fail(err, errlen, "the record's index does not fit it");
    if (csize != content_size) return fail(err, errlen, "the content is not the size its record says");
    if (size > IS_MAX_CONTAINER) return fail(err, errlen, "the record names a program of more than %u bytes", IS_MAX_CONTAINER);
    uint8_t b[4096];
    if (rd(record, ia, b, (size_t)in)) return fail(err, errlen, "the record's index does not read");
    size_t i = 0, n = (size_t)in;
    uint64_t np, at = 0, cat = 0, kat = 0, v;
    int bad = iv(b, n, &i, &np) || np == 0 || np > IS_MAX_PIECES;
    for (uint64_t k = 0; !bad && k < np; k++) {
        piece *P = &G->pc[k];
        uint64_t kind, len;
        if (iv(b, n, &i, &kind) || iv(b, n, &i, &len) || kind > PK_BLOCK || len > size - at) { bad = 1; break; }
        P->kind = (int)kind; P->at = at; P->n = len; P->cat = cat;
        at += len;
        if (kind == PK_RAW) { P->cn = len; if (len > csize - cat) { bad = 1; break; } cat += len; continue; }
        uint64_t role, flag, plen, cn, bk;
        if (iv(b, n, &i, &role) || iv(b, n, &i, &flag) || iv(b, n, &i, &plen) || iv(b, n, &i, &cn) || iv(b, n, &i, &bk) ||
            role > RL_EXE || flag > 1 || bk > BK_DAMAGED || (ver >= 2 ? bk == BK_KEPT : bk == BK_DAMAGED) ||
            (bk == BK_STORED && flag != 0) || (bk != BK_STORED && bk != BK_DAMAGED && flag == 0) || cn > csize - cat || plen > IS_MAX_STORED) { bad = 1; break; }
        const uint64_t npieces = (plen + 4095) / 4096;
        if (len != 9 + plen + 4 * npieces || (bk == BK_STORED && cn != plen) || (bk == BK_DAMAGED && cn != len)) { bad = 1; break; }
        P->role = (int)role; P->flag = (uint8_t)flag; P->plen = plen; P->cn = cn; P->bkind = (int)bk;
        cat += cn;
        if (bk == BK_STORED || bk == BK_DAMAGED) continue;
        if (iv(b, n, &i, &v) || v > 1) { bad = 1; break; }
        P->filter = (int)v;
        if (bk == BK_KEPT) { P->kept_at = kat; kat += plen; continue; }
        uint64_t s, em, sc;
        if (iv(b, n, &i, &s) || iv(b, n, &i, &em) || s >= NSETTINGS(ver) || em > 1 || i + 5 > n) { bad = 1; break; }
        memcpy(P->props, b + i, 5); i += 5;
        if (iv(b, n, &i, &sc) || sc > 0xFFFFFFFFu || P->props[0] >= 9 * 5 * 5 || le32(P->props + 1) > IS_MAX_ENC_DICT || cn > IS_MAX_MADE || plen < 5) { bad = 1; break; }
        P->setting = (int)s; P->endmark = (int)em; P->scrc = (uint32_t)sc;
    }
    if (!bad && (i != n || at != size || cat != csize || kat != ia)) bad = 1;
    if (bad) return fail(err, errlen, "the record's index is not consistent");
    G->npc = (uint32_t)np;
    G->size = size;
    *kept_n = kat;
    return VG_OK;
}

/* The program made from content + record, whole (every made stream checked against its CRC-32). */
static int make_program(const vg_reader *content, const vg_reader *record, const prog *G, uint8_t **prog_out, char *err, size_t errlen)
{
    uint8_t *o = malloc(G->size ? (size_t)G->size : 1);
    if (!o) return fail(err, errlen, "out of memory");
    for (uint32_t i = 0; i < G->npc; i++) {
        const piece *P = &G->pc[i];
        if (P->kind == PK_RAW) {
            if (rd(content, P->cat, o + P->at, (size_t)P->n)) { free(o); return fail(err, errlen, "the content does not read"); }
            continue;
        }
        if (P->bkind == BK_DAMAGED) {   /* (version 2) the block as shipped */
            if (rd(content, P->cat, o + P->at, (size_t)P->n)) { free(o); return fail(err, errlen, "the content does not read"); }
            continue;
        }
        uint8_t *pay = NULL;
        uint64_t plen = 0;
        if (P->bkind == BK_KEPT || P->bkind == BK_STORED) {
            pay = malloc(P->plen ? (size_t)P->plen : 1);
            if (!pay) { free(o); return fail(err, errlen, "out of memory"); }
            plen = P->plen;
            if (P->bkind == BK_KEPT ? rd(record, P->kept_at, pay, (size_t)plen) : rd(content, P->cat, pay, (size_t)plen)) {
                free(pay); free(o); return fail(err, errlen, "a block's bytes do not read");
            }
        } else {
            uint8_t *in = malloc(P->cn ? (size_t)P->cn : 1), *made = NULL;
            uint64_t mlen = 0;
            if (!in) { free(o); return fail(err, errlen, "out of memory"); }
            if (rd(content, P->cat, in, (size_t)P->cn)) { free(in); free(o); return fail(err, errlen, "the content does not read"); }
            if (P->filter) transform(in, (size_t)P->cn, 1);
            int m = lzma_make(&SETTINGS[P->setting], P->props, P->endmark, in, P->cn, NULL, 0, &made, &mlen);
            free(in);
            if (m != 1) { free(o); return fail(err, errlen, "the LZMA encoder does not run (out of memory?)"); }
            if (mlen + 5 != P->plen || crc(made, (size_t)mlen) != P->scrc) {
                free(made); free(o); return fail(err, errlen, "the LZMA encoder made other bytes than the record's (another encoder?)");
            }
            pay = malloc((size_t)P->plen);
            if (!pay) { free(made); free(o); return fail(err, errlen, "out of memory"); }
            memcpy(pay, P->props, 5); memcpy(pay + 5, made, (size_t)mlen);
            free(made);
            plen = P->plen;
        }
        /* the block: its header, then pieces of 4096 bytes after their CRC-32s */
        uint8_t *w = o + P->at;
        const uint64_t npieces = (plen + 4095) / 4096, stored = plen + 4 * npieces;
        st32(w + 4, (uint32_t)stored); w[8] = P->flag; st32(w, crc(w + 4, 5));
        w += 9;
        for (uint64_t q = 0; q < plen; q += 4096) {
            size_t m = (size_t)(plen - q < 4096 ? plen - q : 4096);
            st32(w, crc(pay + q, m)); memcpy(w + 4, pay + q, m);
            w += 4 + m;
        }
        free(pay);
    }
    *prog_out = o;
    return VG_OK;
}

typedef struct enc { uint8_t *p; uint64_t n; } enc;

static uint64_t encoded_size_v(const vg_reader *content, const vg_reader *record, int ver, char *err, size_t errlen)
{
    prog *G = malloc(sizeof *G);
    uint64_t kn, n = UINT64_MAX;
    if (!G) { fail(err, errlen, "out of memory"); return UINT64_MAX; }
    if (load_index(record, content->size, G, &kn, ver, err, errlen) == VG_OK) n = G->size;
    free(G);
    return n;
}
static uint64_t innosetup_encoded_size(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return encoded_size_v(c, r, 1, err, errlen); }
static uint64_t innosetup_encoded_size2(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return encoded_size_v(c, r, 2, err, errlen); }

static void *encoder_open_v(const vg_reader *content, const vg_reader *record, int ver, char *err, size_t errlen)
{
    prog *G = malloc(sizeof *G);
    enc *e = calloc(1, sizeof *e);
    uint64_t kn;
    if (!G || !e) { free(G); free(e); fail(err, errlen, "out of memory"); return NULL; }
    if (load_index(record, content->size, G, &kn, ver, err, errlen) || make_program(content, record, G, &e->p, err, errlen)) { free(G); free(e); return NULL; }
    e->n = G->size;
    free(G);
    return e;
}
static void *innosetup_encoder_open(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return encoder_open_v(c, r, 1, err, errlen); }
static void *innosetup_encoder_open2(const vg_reader *c, const vg_reader *r, char *err, size_t errlen) { return encoder_open_v(c, r, 2, err, errlen); }

static int innosetup_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = h;
    if (at > e->n || n > e->n - at) return fail(err, errlen, "a read past the program's end");
    memcpy(buf, e->p + at, n);
    return VG_OK;
}

static void innosetup_encoder_close(void *h)
{
    enc *e = h;
    if (e) free(e->p);
    free(e);
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

static int mem_read(void *ctx, uint64_t at, void *b, size_t n) { memcpy(b, (const uint8_t *)ctx + at, n); return VG_OK; }

static int decode_v(const vg_reader *r, vg_writer *content_w, vg_writer *record_w, int ver, char *err, size_t errlen)
{
    prog *G = malloc(sizeof *G), *back = malloc(sizeof *back);
    uint8_t t[44], *again = NULL, *cmp = NULL;
    out content = { 0 }, rec = { 0 };
    uint64_t kn;
    int rc = VG_ERR;
    if (!G || !back) { fail(err, errlen, "out of memory"); goto done; }
    if (layout(r, G, t, ver, err, errlen) || decode_pieces(r, G, t, ver, &content, &rec, err, errlen)) goto done;
    if (content.oom || rec.oom) { fail(err, errlen, "out of memory"); goto done; }
    const uint64_t index_at = rec.n;
    put_index(&rec, G, content.n, index_at, ver);
    if (rec.oom) { fail(err, errlen, "out of memory"); goto done; }
    /* the check: the program made again from what decode wrote, as an encoder makes it */
    vg_reader cr = { content.p, content.n, mem_read }, rr = { rec.p, rec.n, mem_read };
    if (load_index(&rr, content.n, back, &kn, ver, err, errlen)) goto done;
    if (make_program(&cr, &rr, back, &again, err, errlen)) goto done;
    cmp = malloc(65536);
    if (!cmp) { fail(err, errlen, "out of memory"); goto done; }
    for (uint64_t o = 0; o < r->size; o += 65536) {
        size_t m = (size_t)(r->size - o < 65536 ? r->size - o : 65536);
        if (rd(r, o, cmp, m)) { fail(err, errlen, "the program does not read"); goto done; }
        if (memcmp(cmp, again + o, m) != 0) { fail(err, errlen, "the program is not made again bit for bit (near byte %llu)", (unsigned long long)o); goto done; }
    }
    if (content_w->write(content_w->ctx, content.p, (size_t)content.n) != VG_OK || record_w->write(record_w->ctx, rec.p, (size_t)rec.n) != VG_OK) {
        fail(err, errlen, "the content or the record cannot be written"); goto done;
    }
    rc = VG_OK;
done:
    free(G); free(back); free(again); free(cmp); free(content.p); free(rec.p);
    return rc;
}
static int innosetup_decode(const vg_reader *r, vg_writer *c, vg_writer *w, char *err, size_t errlen) { return decode_v(r, c, w, 1, err, errlen); }
static int innosetup_decode2(const vg_reader *r, vg_writer *c, vg_writer *w, char *err, size_t errlen) { return decode_v(r, c, w, 2, err, errlen); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t innosetup_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_innosetup = {
    VG_PLUGIN_ABI, "INNOSETUP", 1,
    "Inno Setup 5.1.5+ setup program without its data (slices beside it, or INNOEXE's content with its data cut out): the "
    "loader, the setup header's two blocks and setup.e32 decoded; LZMA made again by the LZMA SDK 9.20 where it can be",
    innosetup_recognise, innosetup_list, innosetup_decode, innosetup_encoded_size, innosetup_encoder_open, innosetup_encode,
    innosetup_encoder_close, 0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = innosetup_record_kept
};

/* ---- record_kept (vgplugin.h): a block made again by the LZMA encoder keeps its setting, properties and CRC (exact); a
 * KEPT block's compressed payload is kept; raw pieces and the index are layout ---- */
static uint64_t innosetup_record_kept(const vg_reader *record)
{
    char err[160];
    uint8_t t[IS_TRAILER];
    uint64_t kept = 0;
    if (record->size < IS_TRAILER || rd(record, record->size - IS_TRAILER, t, IS_TRAILER)) return UINT64_MAX;
    prog *G = malloc(sizeof *G);
    if (!G) return UINT64_MAX;
    int rc = load_index(record, rd64le(t + 16), G, &kept, 1, err, sizeof err);
    free(G);
    return rc == VG_OK ? kept : UINT64_MAX;
}

/* ---- version 2 (arc-misc4, 12-29: no fallbacks) ----------------------------------------------------------------------
 * VERSION 2 lists, decodes and encodes as version 1 except in four things.
 *   - Every exact path of version 1 is kept (stored blocks; LZMA made again by the LZMA SDK 9.20's settings and the SDK
 *     4.x's, setup.e32's transform), and it adds the LZMA SDK 4.43's encoder (lzmaenc.h's SDK443: Inno Setup 5.1.8 to
 *     5.1.13 linked that SDK) at fast bytes 64, 32 and 273, tried after version 1's settings. S.T.A.L.K.E.R.: Shadow of
 *     Chernobyl's setup-bp.exe (Inno Setup 5.1.10, "lzma/ultra": normal mode, BT4, 64 fast bytes, a 32 MiB dictionary,
 *     an end mark) is made so: its setup.0 and setup.e32, which version 1 kept, were found by running the SDK 4.43's
 *     lzma.exe as a black box (-a1 -d25 -fb64 -mfbt4 -eos makes both bit for bit).
 *   - NO FALLBACK: a compressed block no setting makes again refuses the program ("a plugin gap"); the record keeps no
 *     block. record_kept is 0 for every record it reads.
 *   - DAMAGED AS SHIPPED: a block whose header reads (its CRC-32 holds) but whose payload is damaged - a piece's CRC-32
 *     differs, its LZMA properties or stream do not decode, bytes follow its stream, or setup.e32 decodes to another size
 *     than its table's - is kept exactly as shipped: the whole block (header, pieces and their CRC-32s) is a range of
 *     the content, listed as "<its name>.block" (setup.0.block, setup.1.block, setup.e32.block) in its place.
 *   - CUT SHORT: a program that ends before its loader table's total size (when its data is not cut out of it), or
 *     inside a block, is recognised and refused in list and decode with "cut short: the format says N bytes, the file
 *     has M" (cutshort.h).
 * RECORD LAYOUT INNOSETUP/2: version 1's index with a block kind BK_DAMAGED (3: no fields after its kind; its content is
 * the block's n bytes) and none BK_KEPT, setting numbers up to 9, and the trailer "VGINSTP2". Version 1 refuses an
 * INNOSETUP/2 record and version 2 an INNOSETUP/1 record. The converter needs nothing new: recognition is version 1's
 * (plus the programs cut short). */
static uint64_t innosetup_record_kept2(const vg_reader *record)
{
    char err[160];
    uint8_t t[IS_TRAILER];
    uint64_t kept = 0;
    if (record->size < IS_TRAILER || rd(record, record->size - IS_TRAILER, t, IS_TRAILER)) return UINT64_MAX;
    prog *G = malloc(sizeof *G);
    if (!G) return UINT64_MAX;
    int rc = load_index(record, rd64le(t + 16), G, &kept, 2, err, sizeof err);
    free(G);
    return rc == VG_OK ? kept : UINT64_MAX;   /* (kept is 0: version 2 reads no kept block) */
}

const vg_plugin vg_plugin_innosetup2 = {
    VG_PLUGIN_ABI, "INNOSETUP", 2,
    "Inno Setup 5.1.5+ setup program without its data: the loader, the setup header's two blocks and setup.e32 decoded; LZMA "
    "made again exactly by the LZMA SDK 9.20, 4.x and 4.43 encoders or refused (no fallback); damaged blocks kept as shipped",
    innosetup_recognise2, innosetup_list2, innosetup_decode2, innosetup_encoded_size2, innosetup_encoder_open2, innosetup_encode,
    innosetup_encoder_close, 0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = innosetup_record_kept2
};
