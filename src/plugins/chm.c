/* chm.c - the CHM format plugin, version 1: Microsoft Compiled HTML Help files (ITSF, "InfoTech Storage") (vgplugin.h).
 *
 * A CHM is an ITSF header (version 2 or 3), a header section (its own size, at 0x38), a DIRECTORY (an ITSP header, then
 * chunks of a fixed size: PMGL chunks list the files, PMGI chunks index them; quick-reference tables at each chunk's end)
 * and the data of SECTION 0 (stored files, at the header's content offset). Each directory entry is a name (UTF-8), its
 * section, an offset in that section and a length (the numbers as "encints": 7 bits a byte, most significant first).
 * Section 1, "MSCompressed", is one LZX stream, itself a file of section 0 (::DataSpace/Storage/MSCompressed/Content),
 * described by its ControlData ("LZXC": the window, and the RESET INTERVAL: every so many 32 KiB frames the coder starts
 * over, so a reader can begin at any interval), its reset table (each frame's offset in the stream, the lengths) and its
 * SpanInfo (the uncompressed length). Every other file (the topics' HTML, images, /#SYSTEM, /#TOPICS, /#URLTBL,
 * /#STRINGS, /$FIftiMain, ...) is a range of section 1's uncompressed bytes.
 *
 * The CONTENT this plugin decodes a CHM into is every byte of the file but the compressed stream (the header, the
 * directory, section 0 with its small files and the reset table, as they are), then section 1's uncompressed bytes. So
 * list's VG_IN_CONTENT extents are plain ranges of it: a file of section 0 sits where it sits in the CHM (less the
 * stream's length when it comes after it), a file of section 1 at the CHM's size less the stream's length, plus its offset.
 *
 * The RECORD holds how to make the stream again. The HTML Help compiler (hhc.exe) and every program that writes CHMs
 * through Microsoft's storage (itss.dll) compress with the same LZX compressor MAKECAB 1.00 has (lzxmakecab.h) but for
 * one choice among repeated offsets (its ITSS variant): each reset interval is one "folder" of it (flushed, then reset;
 * the statistics it keeps between folders carry over), and the last frame is filled up to 32 KiB with zeros before it is
 * compressed (the stream codes the zeros: readers stop at the uncompressed length). When the compressor gives back an
 * interval bit for bit, the record says only that (with its compressed length); otherwise the interval's compressed
 * bytes are kept in the record as they are (RAW: never more than the CHM held). The compressor still runs over a RAW
 * interval's bytes, so that what it carries into the next interval is what decode had: every interval after it is made
 * again as decode found it. Bytes of the stream after its last interval are kept in the record too.
 *
 * The record: a magic, the numbers (the CHM's size, where the stream is and how long, the uncompressed length, the window,
 * the reset interval, the compressor's second partition and variant, the zeros the last frame was filled with), each
 * interval's compressed length and kind, the stream's tail length, then the RAW intervals' bytes and the tail, in order.
 *
 * Random access: the header, directory and section 0 are content. The stream cannot be resumed in the middle (what the
 * compressor carries from one interval to the next is not exposed by its interface), so the encoder runs it forward and
 * keeps what it has made (at most CHM_KEEP bytes; the oldest go first), starting over only when a part it dropped is
 * asked for again.
 *
 * VERSION 2 decodes as version 1, and takes LZX with E8 translation too (the HTML Help 1.0 compiler of 1997 turned it on:
 * NAM's Internet Explorer 4 help files). The header that starts every reset interval then names a translation size (all
 * the intervals the same one); section 1 is the stream's bytes with the translation undone as libmspack undoes it (each
 * frame on its own: every 0xE8 before the frame's last 10 bytes, its 32-bit operand an absolute target made relative
 * again when it falls in [-position, size), the position counted from the INTERVAL's start, as the compressor counts it
 * (it starts over at each reset), and only in an interval's first 32768 frames). The encoder translates the content's
 * frames forward again (that direction is exactly the inverse: the 0xE8 bytes and the operands it skips are the same in
 * both) and hands the compressor the translated window. The record then starts VGCHMRC2 and names the size after the
 * variant; a CHM without the translation writes version 1's record (VGCHMRC1), so version 2 changes nothing it did.
 *
 * VERSION 3 decodes and lists as version 2, and takes a CHM whose compressed section runs past the file's end (the
 * directory's ::DataSpace/Storage/MSCompressed/Content entry longer than the bytes left): such a CHM was cut or had bytes
 * taken out of it (zlib's contrib/dotzlib/DotZLib.chm, in Strife's source tarball: 2 bytes short of the size its own
 * header gives, one byte missing in the LZX frame 3 and one in frame 12, so no reader decodes it). Its section is kept
 * as it is: the CONTENT is the CHM unchanged, the record version 1's record of a CHM with no stream (VGCHMRC1, stream
 * length 0; versions 1 and 2 close it the same), and the files of section 0 that lie inside the file are listed (section
 * 1's files, inside the stream, are not). Every CHM whose section lies inside the file decodes, lists and is refused
 * exactly as under version 2.
 *
 * VERSION 4 (arc-chm, 29 December) carries every exact path of version 3 (every CHM whose intervals the compressor makes
 * again: E8 or not, any window and reset interval, the last frame filled with zeros or not, bytes after the last interval,
 * no section 1 at all) with the same records, and keeps NO FALLBACK: an interval the compressor does not make again is a
 * refusal ("an LZX interval no compressor here makes"), and its encoder closes no record holding a RAW interval. What it
 * changes:
 * - The compressor's work bound is 8192 match finder steps a byte (plus a million an interval), not 64. That was what
 *   versions 1 to 3 missed in dxdiager.chm, the DirectX Diagnostic Tool's help in every DirectX 8.1 and 9 redistributable's
 *   DirectX.cab: the HTML Help compiler made all its intervals exactly as the ITSS variant does (found by decoding its
 *   stream and comparing it token for token and byte for byte with the variant's: equal), but its long runs of repeated
 *   table markup take the match finder 119 to 167 steps a byte, so version 3 stopped the compressor at its bound and kept
 *   every interval RAW (23,038 bytes of a 31,824-byte CHM). The bound only guards against crafted input; 8192 is CAB 12's.
 * - A CHM CUT SHORT is refused with "cut short: the format says N bytes, the file has M" (cutshort.h), in list and decode.
 *   N is the largest of what the format states past the file's end: the file size in the header section (at its offset
 *   8), the directory's end, and the end of any section 0 file (the compressed stream among them); M the file's size.
 *   Version 3's keeping of such a CHM (zlib's DotZLib.chm: its header says 72,728 bytes, the file has 72,726) is gone.
 * - A compressed stream inside the file that does not decode (damaged as shipped: a block of an unknown type, a code no
 *   symbol has, a match outside its interval, data past the stream's end) is kept exactly as shipped: the content is the
 *   CHM unchanged and the record version 1's record of no stream (as version 3 wrote for DotZLib); the stream is listed as
 *   a member of its own (::DataSpace/Storage/MSCompressed/Content) with the other files of section 0, and section 1's
 *   files are not listed. list decodes the stream too (bytes of one interval at a time, nothing kept), so list and decode
 *   always agree. A stream this decoder does not take but a reader may (E8 translation that changes between intervals)
 *   is refused, not kept.
 * The record is version 3's (layout CHM/1, VGCHMRC1, or CHM/2, VGCHMRC2 with an E8 size), every interval MADE; a record of
 * dxdiager.chm is 31 bytes. Versions 1 to 3 do not close every such record (their bound stops the compressor first).
 * record_kept: 0 for a record of MADE intervals only, UINT64_MAX for any other (one with a RAW interval does not read as
 * version 4's).
 *
 * Refused in version 1: LZX with E8 translation (never in a CHM: the readers' handling of it is not settled), control
 * data other than LZXC version 1 or 2, a window other than 2^15..2^21, a reset interval that is not whole frames, LZX
 * data that does not decode, and anything that does not encode back bit for bit. Directory entries whose names are not
 * valid member paths, that lie outside their section, or in a section other than 0 and 1, are not listed (their bytes are
 * in the content all the same: the CHM is made again whole).
 *
 * Bounds (a CHM comes from a peer): every count and offset is checked against the file's size before use; directory
 * chunks of 32 bytes to 1 MiB; names at most VG_MAX_PATH bytes; at most VG_MAX_MEMBERS entries; the uncompressed length at
 * most 1024 times the file plus 64 MiB (a decompression bomb is refused before anything is decoded); the compressor's work
 * at most 64 steps a byte plus a million an interval (LzxMakecabLimit). Every loop consumes input or produces output.
 */
#include "vgplugin.h"
#include "cutshort.h"
#include "lzxmakecab.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHM_FRAME 32768u                 /* an LZX frame */
#define CHM_MIN_CHUNK 32u
#define CHM_MAX_CHUNK (1u << 20)
#define CHM_MAX_FRAMES (1u << 20)        /* a reset interval, in frames (32 GiB) */
#ifndef CHM_KEEP
#define CHM_KEEP (64u << 20)             /* stream bytes an encoder keeps (a test build may make it small) */
#endif
#define CHM_SECOND_PARTITION 0x10000u    /* the compressor's second partition (MAKECAB's; hhc's is not told apart by any CHM) */
#define CHM_IO (1u << 20)                /* bytes copied at once */
#define CHM_WORK 64u                     /* the compressor's work bound in versions 1-3: match finder steps a byte (plus a
                                            million an interval) */
#define CHM_WORK4 8192u                  /* (version 4) the same bound: dxdiager.chm's table markup takes 119-167 */
enum { MODE_V1 = 0, MODE_V3 = 1, MODE_V4 = 2 };   /* chm_parse: version 3 keeps a section past the end, version 4 refuses it */

static const char REC_MAGIC[8] = { 'V', 'G', 'C', 'H', 'M', 'R', 'C', '1' };
static const char REC_MAGIC2[8] = { 'V', 'G', 'C', 'H', 'M', 'R', 'C', '2' };   /* (version 2) with an E8 translation size */
enum { IV_MADE = 0, IV_RAW = 1 };

static const char N_CONTENT[] = "::DataSpace/Storage/MSCompressed/Content";
static const char N_CONTROL[] = "::DataSpace/Storage/MSCompressed/ControlData";
static const char N_SPAN[] = "::DataSpace/Storage/MSCompressed/SpanInfo";
static const char N_RESET[] = "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";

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
static uint64_t min64(uint64_t a, uint64_t b) { return a < b ? a : b; }

static int rread(const vg_reader *r, uint64_t at, void *b, size_t n)
{
    if (n == 0) return VG_OK;
    if (at > r->size || n > r->size - at) return VG_ERR;
    return r->read(r->ctx, at, b, n) == VG_OK ? VG_OK : VG_ERR;
}

/* A growing byte buffer. Running out of memory sets oom and turns every later put into nothing: the caller checks once. */
typedef struct buf { uint8_t *p; size_t n, cap; int oom; } buf;

static int buf_room(buf *b, size_t add)
{
    if (b->oom) return 0;
    if (add > SIZE_MAX / 2 - b->n) { b->oom = 1; return 0; }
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

/* an ENCINT of the directory: 7 bits a byte, most significant first, the top bit set on every byte but the last */
static int encint(cur *c, uint64_t *v)
{
    uint64_t x = 0;
    for (int i = 0; i < 9; i++) {
        unsigned b = cur_u8(c);
        if (c->bad) return -1;
        x = x << 7 | (b & 0x7f);
        if (!(b & 0x80)) { *v = x; return 0; }
    }
    return -1;   /* (more than 63 bits) */
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the CHM's headers and directory                                                                                      */

typedef struct chment { size_t name_at; uint32_t name_n; uint64_t sec, off, len; } chment;

typedef struct chm {
    uint64_t size;                /* the CHM */
    uint32_t ver;
    uint64_t dataoff;             /* section 0's start */
    chment *e; size_t ne, ecap;
    buf names;                    /* every entry's name, back to back */
    int coded;                    /* there is a compressed stream */
    uint64_t cat, clen;           /* the stream: where it is in the CHM, and its length */
    uint64_t ulen;                /* section 1's uncompressed length */
    uint32_t wbits, rframes;      /* the window (bits), the reset interval (frames) */
} chm;

static void chm_free(chm *c) { free(c->e); buf_free(&c->names); memset(c, 0, sizeof *c); }

static const chment *chm_find(const chm *c, const char *name)
{
    const size_t n = strlen(name);
    for (size_t i = 0; i < c->ne; i++)
        if (c->e[i].name_n == n && memcmp(c->names.p + c->e[i].name_at, name, n) == 0) return &c->e[i];
    return NULL;
}

/* a file of section 0 into memory: its first max bytes at most */
static uint8_t *chm_read0(const vg_reader *r, const chm *c, const chment *e, size_t max, size_t *n)
{
    if (!e || e->sec != 0 || e->off > r->size || c->dataoff > r->size - e->off || e->len > r->size - c->dataoff - e->off) return NULL;
    const size_t k = (size_t)min64(e->len, max);
    uint8_t *p = malloc(k ? k : 1);
    if (!p) return NULL;
    if (rread(r, c->dataoff + e->off, p, k)) { free(p); return NULL; }
    *n = k;
    return p;
}

static uint64_t sat_add(uint64_t a, uint64_t b) { return a > UINT64_MAX - b ? UINT64_MAX : a + b; }

/* mode: MODE_V3, version 3's rule, a compressed section that runs past the file's end is kept as it is (no stream
 * decoded); MODE_V4, version 4's, a CHM that ends before the format says is refused as cut short */
static int chm_parse(const vg_reader *r, chm *c, int mode, char *err, size_t errlen)
{
    const int keep = mode == MODE_V3;
    uint64_t says = 0;   /* (version 4) the farthest end the format states */
    uint8_t h[0x60], sp[0x54];
    memset(c, 0, sizeof *c);
    c->size = r->size;
    if (r->size < 0x58 || rread(r, 0, h, (size_t)min64(r->size, 0x60))) return fail(err, errlen, "not a CHM: too short");
    if (memcmp(h, "ITSF", 4) != 0) return fail(err, errlen, "not a CHM: no ITSF magic");
    c->ver = le32(h + 4);
    const uint32_t hlen = le32(h + 8);
    if (c->ver < 2 || c->ver > 3) return fail(err, errlen, "an ITSF header of version %u", c->ver);
    if (hlen < 0x58 || hlen > r->size || (c->ver == 3 && hlen < 0x60)) return fail(err, errlen, "an ITSF header of %u bytes", hlen);
    const uint64_t diroff = le64(h + 0x48), dirlen = le64(h + 0x50);
    if (mode == MODE_V4) {   /* the file's size the header section states; the directory's end */
        const uint64_t hs = le64(h + 0x38), hsl = le64(h + 0x40);
        uint8_t q[16];
        if (hsl >= 16 && hs <= r->size && r->size - hs >= 16) { if (rread(r, hs, q, 16) == VG_OK) says = le64(q + 8); }
        else if (hsl >= 16 && hs < (1ull << 40)) says = sat_add(hs, hsl);   /* (the header section itself cut) */
        if (sat_add(diroff, dirlen) > says) says = sat_add(diroff, dirlen);
        if (says > r->size) { vg_cut_short(err, errlen, says, r->size); return VG_ERR; }
    }
    if (diroff > r->size || dirlen > r->size - diroff || dirlen < 0x54) return fail(err, errlen, "a directory past the end");
    c->dataoff = c->ver == 3 ? le64(h + 0x58) : diroff + dirlen;
    if (mode == MODE_V4 && c->dataoff > r->size) { vg_cut_short(err, errlen, c->dataoff, r->size); return VG_ERR; }
    if (c->dataoff > r->size) return fail(err, errlen, "section 0 past the end");
    if (rread(r, diroff, sp, 0x54) || memcmp(sp, "ITSP", 4) != 0) return fail(err, errlen, "no ITSP directory header");
    const uint32_t sphlen = le32(sp + 8), chunk = le32(sp + 0x10), nchunks = le32(sp + 0x2c);
    if (sphlen < 0x54 || sphlen > dirlen) return fail(err, errlen, "an ITSP header of %u bytes", sphlen);
    if (chunk < CHM_MIN_CHUNK || chunk > CHM_MAX_CHUNK) return fail(err, errlen, "directory chunks of %u bytes", chunk);
    if (nchunks > (dirlen - sphlen) / chunk) return fail(err, errlen, "%u directory chunks past the directory's end", nchunks);
    uint8_t *ck = malloc(chunk);
    if (!ck) return fail(err, errlen, "out of memory");
    for (uint32_t k = 0; k < nchunks; k++) {
        if (rread(r, diroff + sphlen + (uint64_t)k * chunk, ck, chunk)) { free(ck); return fail(err, errlen, "a directory chunk does not read"); }
        if (memcmp(ck, "PMGL", 4) != 0) continue;   /* (PMGI: the index, made of the same names; anything else: nothing listed) */
        const uint32_t freesp = le32(ck + 4);
        if (freesp > chunk - 20) { free(ck); return fail(err, errlen, "a PMGL chunk with %u bytes free of %u", freesp, chunk); }
        cur q = { ck, chunk - freesp, 20, 0 };
        while (q.i < q.n) {
            uint64_t nl, sec, off, len;
            if (encint(&q, &nl) || nl > VG_MAX_PATH || nl > q.n - q.i) { free(ck); return fail(err, errlen, "a directory entry's name past its chunk"); }
            const uint8_t *name = q.p + q.i;
            q.i += (size_t)nl;
            if (encint(&q, &sec) || encint(&q, &off) || encint(&q, &len)) { free(ck); return fail(err, errlen, "a directory entry past its chunk"); }
            if (c->ne == VG_MAX_MEMBERS) { free(ck); return fail(err, errlen, "more than %u directory entries", VG_MAX_MEMBERS); }
            if (c->ne == c->ecap) {
                size_t nc = c->ecap ? c->ecap * 2 : 256;
                chment *ne = realloc(c->e, nc * sizeof *ne);
                if (!ne) { free(ck); return fail(err, errlen, "out of memory"); }
                c->e = ne; c->ecap = nc;
            }
            chment *e = &c->e[c->ne++];
            e->name_at = c->names.n; e->name_n = (uint32_t)nl; e->sec = sec; e->off = off; e->len = len;
            buf_put(&c->names, name, (size_t)nl);
            if (c->names.oom) { free(ck); return fail(err, errlen, "out of memory"); }
        }
    }
    free(ck);
    if (mode == MODE_V4) {   /* every file of section 0 inside the file (the compressed stream among them) */
        for (size_t i = 0; i < c->ne; i++)
            if (c->e[i].sec == 0 && c->e[i].len && sat_add(sat_add(c->dataoff, c->e[i].off), c->e[i].len) > says)
                says = sat_add(sat_add(c->dataoff, c->e[i].off), c->e[i].len);
        if (says > r->size) { vg_cut_short(err, errlen, says, r->size); return VG_ERR; }
    }

    /* section 1 */
    const chment *ce = chm_find(c, N_CONTENT);
    if (!ce || ce->len == 0) { c->coded = 0; c->cat = c->size; c->clen = 0; return VG_OK; }
    if (ce->sec != 0 || ce->off > r->size - c->dataoff || ce->len > r->size - c->dataoff - ce->off) {
        if (keep && ce->sec == 0) { c->coded = 0; c->cat = c->size; c->clen = 0; return VG_OK; }   /* (version 3) */
        return fail(err, errlen, "the compressed section past the end");
    }
    c->coded = 1; c->cat = c->dataoff + ce->off; c->clen = ce->len;
    size_t n;
    uint8_t *cd = chm_read0(r, c, chm_find(c, N_CONTROL), 4096, &n);
    if (!cd) return fail(err, errlen, "a compressed section without its control data");
    if (n < 24 || memcmp(cd + 4, "LZXC", 4) != 0) { free(cd); return fail(err, errlen, "control data that is not LZXC"); }
    const uint32_t cver = le32(cd + 8);
    uint64_t reset = le32(cd + 12), window = le32(cd + 16);
    free(cd);
    if (cver == 2) { reset *= CHM_FRAME; window *= CHM_FRAME; }
    else if (cver != 1) return fail(err, errlen, "LZXC control data of version %u", cver);
    c->wbits = 0;
    for (uint32_t b = 15; b <= 21; b++) if (window == (1ull << b)) c->wbits = b;
    if (!c->wbits) return fail(err, errlen, "an LZX window of %llu bytes", (unsigned long long)window);
    if (reset == 0 || reset % CHM_FRAME || reset / CHM_FRAME > CHM_MAX_FRAMES) return fail(err, errlen, "a reset interval of %llu bytes", (unsigned long long)reset);
    c->rframes = (uint32_t)(reset / CHM_FRAME);
    /* the uncompressed length: the reset table's, else SpanInfo's (as libmspack reads them) */
    uint8_t *rt = chm_read0(r, c, chm_find(c, N_RESET), 0x28, &n);
    if (rt && n >= 0x28) c->ulen = le64(rt + 0x10);
    else {
        free(rt);
        rt = chm_read0(r, c, chm_find(c, N_SPAN), 8, &n);
        if (!rt || n < 8) { free(rt); return fail(err, errlen, "a compressed section of no known length (no reset table, no SpanInfo)"); }
        c->ulen = le64(rt);
    }
    free(rt);
    if (c->ulen > c->size * 1024 + (64u << 20)) return fail(err, errlen, "a decompression bomb: %llu bytes from %llu", (unsigned long long)c->ulen, (unsigned long long)c->size);
    return VG_OK;
}

/* the content's size: the CHM less its stream, then section 1 */
static uint64_t chm_content_size(const chm *c) { return c->size - c->clen + c->ulen; }

/* (version 4) is what the decoder could not take damage (kept as shipped), or a stream it does not take (refused)? */
static int why_damaged(const char *why)
{
    return strcmp(why, "out of memory") != 0 && strstr(why, "E8") == NULL;
}

/* (version 4) a CHM whose stream does not decode: no stream, the content the CHM as it is */
static void chm_no_stream(chm *c) { c->coded = 0; c->cat = c->size; c->clen = 0; c->ulen = 0; }


/* ------------------------------------------------------------------------------------------------------------------ */
/* list                                                                                                                 */

typedef struct lmem { char *path; uint64_t size, at; uint32_t kind; size_t order; } lmem;

static int lmem_cmp(const void *a, const void *b)
{
    const lmem *x = a, *y = b;
    int r = strcmp(x->path, y->path);
    if (r) return r;
    if (x->kind != y->kind) return x->kind == VG_DIR ? -1 : 1;   /* (a folder wins over a file of its name) */
    return x->order < y->order ? -1 : x->order > y->order;
}

static int utf8_ok(const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        uint8_t c = s[i];
        size_t k = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : 9;
        if (k == 9 || (k == 1 && c < 0xC2) || k > n - i - 1) return 0;
        for (size_t j = 1; j <= k; j++) if ((s[i + j] & 0xC0) != 0x80) return 0;
        if (k == 2 && ((c == 0xE0 && s[i + 1] < 0xA0) || (c == 0xED && s[i + 1] >= 0xA0))) return 0;
        if (k == 3 && ((c == 0xF0 && s[i + 1] < 0x90) || c > 0xF4 || (c == 0xF4 && s[i + 1] >= 0x90))) return 0;
        i += k + 1;
    }
    return 1;
}

/* An entry's member path ("/" taken off the front; a folder's off the end), or NULL when it is none: the root, or a name
 * that is not a valid path (empty parts, "." or "..", '\\', control characters, bad UTF-8). */
static char *entry_path(const uint8_t *name, size_t n, int *dir)
{
    *dir = 0;
    if (n && name[0] == '/') { name++; n--; }
    if (n && name[n - 1] == '/') { *dir = 1; n--; }
    if (n == 0 || !utf8_ok(name, n)) return NULL;
    for (size_t i = 0, s = 0; i <= n; i++) {
        if (i < n && (name[i] == 0 || name[i] == '\\' || name[i] == '\t' || name[i] == '\r' || name[i] == '\n')) return NULL;
        if (i == n || name[i] == '/') {
            size_t l = i - s;
            if (l == 0 || (l == 1 && name[s] == '.') || (l == 2 && name[s] == '.' && name[s + 1] == '.')) return NULL;
            s = i + 1;
        }
    }
    char *p = malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, name, n); p[n] = 0;
    return p;
}

static int lm_add(lmem **v, size_t *n, size_t *cap, char *path, uint32_t kind, uint64_t size, uint64_t at, size_t order)
{
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 256;
        lmem *q = realloc(*v, nc * sizeof *q);
        if (!q) return -1;
        *v = q; *cap = nc;
    }
    (*v)[*n].path = path; (*v)[*n].kind = kind; (*v)[*n].size = size; (*v)[*n].at = at; (*v)[*n].order = order;
    (*n)++;
    return 0;
}

/* What decoding a stream found: section 1's bytes (out, ulen and the zeros after it the last frame was filled with: pad),
 * and each interval's start in the stream (istart[0..nint], istart[nint] where the last one ends). */
typedef struct lzxrun { uint8_t *out; uint64_t pad; uint64_t *istart; uint32_t nint; uint32_t e8; } lzxrun;
static const char *lzx_decode(const chm *c, const uint8_t *s, size_t sn, lzxrun *R, int e8ok, int validate);

static int chm_list_v(const vg_reader *container, int mode, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    chm c;
    if (chm_parse(container, &c, mode, err, errlen)) { chm_free(&c); return VG_ERR; }
    if (mode == MODE_V4 && c.coded) {   /* (version 4) whether the stream decodes, as decode finds it */
        uint8_t *s = malloc((size_t)c.clen);
        lzxrun L;
        memset(&L, 0, sizeof L);
        const char *why = !s ? "out of memory" : rread(container, c.cat, s, (size_t)c.clen) ? "the CHM does not read" : lzx_decode(&c, s, (size_t)c.clen, &L, 1, 1);
        free(s); free(L.out); free(L.istart);
        if (why && why_damaged(why) && strcmp(why, "the CHM does not read") != 0) chm_no_stream(&c);
        else if (why) { fail(err, errlen, "%s", why); chm_free(&c); return VG_ERR; }
    }
    lmem *v = NULL;
    size_t n = 0, cap = 0;
    int rc = VG_OK;
    const uint64_t s1 = c.size - c.clen;   /* where section 1 starts in the content */
    for (size_t i = 0; i < c.ne && rc == VG_OK; i++) {
        const chment *e = &c.e[i];
        int dir;
        char *p = entry_path(c.names.p + e->name_at, e->name_n, &dir);
        if (!p) continue;
        uint64_t at = 0;
        int ok = 1;
        if (dir) ok = e->len == 0;
        else if (e->sec == 0) {
            const uint64_t a = c.dataoff + e->off;
            if (e->off > c.size - c.dataoff || e->len > c.size - a) ok = 0;
            else if (e->len == 0) at = 0;
            else if (a + e->len <= c.cat) at = a;
            else if (a >= c.cat + c.clen) at = a - c.clen;
            else ok = 0;   /* (the stream itself, or a file overlapping it) */
        } else if (e->sec == 1 && c.coded) {
            if (e->off > c.ulen || e->len > c.ulen - e->off) ok = 0;
            else at = s1 + e->off;
        } else ok = 0;
        if (!ok) { free(p); continue; }
        /* its folders, then itself */
        for (char *s = strchr(p, '/'); s && rc == VG_OK; s = strchr(s + 1, '/')) {
            char *f = malloc((size_t)(s - p) + 1);
            if (!f || lm_add(&v, &n, &cap, f, VG_DIR, 0, 0, i)) { free(f); rc = fail(err, errlen, "out of memory"); break; }
            memcpy(f, p, (size_t)(s - p)); f[s - p] = 0;
        }
        if (rc == VG_OK && lm_add(&v, &n, &cap, p, dir ? VG_DIR : VG_FILE, dir ? 0 : e->len, at, i)) { free(p); rc = fail(err, errlen, "out of memory"); }
        else if (rc != VG_OK) free(p);
    }
    if (rc == VG_OK) {
        if (n) qsort(v, n, sizeof *v, lmem_cmp);
        for (size_t i = 0; i < n; i++) {
            if (i && strcmp(v[i].path, v[i - 1].path) == 0) continue;   /* (a name given twice: the first; a folder first) */
            vg_extent x = { v[i].at, v[i].size };
            vg_member m = { v[i].path, v[i].kind == VG_FILE ? v[i].size : 0, v[i].kind, VG_IN_CONTENT, NULL,
                            v[i].kind == VG_FILE && v[i].size ? 1u : 0u, &x };
            int r = fn(user, &m);
            if (r == VG_STOP) break;
            if (r != VG_OK) { rc = fail(err, errlen, "the host stopped the listing"); break; }
        }
    }
    for (size_t i = 0; i < n; i++) free(v[i].path);
    free(v);
    chm_free(&c);
    return rc;
}

static int chm_list(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen) { return chm_list_v(container, 0, fn, user, err, errlen); }
static int chm_list3(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen) { return chm_list_v(container, MODE_V3, fn, user, err, errlen); }
static int chm_list4(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen) { return chm_list_v(container, MODE_V4, fn, user, err, errlen); }

/* ------------------------------------------------------------------------------------------------------------------ */
/* LZX: the decoder (as libmspack reads a CHM's stream: frames of 32 KiB, each ending on a 16-bit word; a reset at each  */
/* interval: repeated offsets 1, tree lengths 0, the E8 header read again)                                              */

#define LZX_MAX_MAIN (256 + 8 * 50)
#define LZX_NLEN 249
#define HB 10

static const uint8_t lzx_extra[51] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17 };

static uint32_t lzx_slots(uint32_t wbits)
{
    uint32_t pos = 4, n = 4;
    do { n++; pos += 1u << lzx_extra[n - 1]; } while (pos < (1u << wbits));
    return n;
}

/* bits most significant first, in 16-bit little-endian words from `start` on; past the data, words read as zero (the
 * decoder checks the position it ends at) */
typedef struct br { const uint8_t *p; size_t n, pos, start; uint64_t buf; int bits; } br;
static void br_at(br *b, size_t at) { b->pos = at; b->start = at; b->buf = 0; b->bits = 0; }
static inline void br_fill(br *b)
{
    while (b->bits <= 48) {
        uint32_t w = 0;
        if (b->pos < b->n) w = b->p[b->pos];
        if (b->pos + 1 < b->n) w |= (uint32_t)b->p[b->pos + 1] << 8;
        b->pos += 2;
        b->buf |= (uint64_t)w << (48 - b->bits);
        b->bits += 16;
    }
}
static inline uint64_t br_used(const br *b) { return (uint64_t)b->pos * 8 - (uint64_t)b->bits; }
static inline uint32_t br_get(br *b, int n)
{
    if (!n) return 0;
    br_fill(b);
    uint32_t v = (uint32_t)(b->buf >> (64 - n));
    b->buf <<= n; b->bits -= n;
    return v;
}
/* to the next word (whole: a whole word when already on one); the byte the reader then stands on */
static size_t br_align(br *b, int whole)
{
    int r = (int)((br_used(b) - (uint64_t)b->start * 8) % 16);
    int pad = r ? 16 - r : whole ? 16 : 0;
    br_get(b, pad);
    return (size_t)(br_used(b) / 8);
}

typedef struct huff { uint16_t count[17]; uint16_t sym[LZX_MAX_MAIN]; uint16_t tab[1 << HB]; } huff;

static int huff_build(huff *h, const uint8_t *len, int n)
{
    uint16_t offs[17];
    int left = 1;
    memset(h->count, 0, sizeof h->count);
    for (int i = 0; i < n; i++) { if (len[i] > 16) return -1; h->count[len[i]]++; }
    h->count[0] = 0;
    for (int l = 1; l <= 16; l++) { left <<= 1; left -= h->count[l]; if (left < 0) return -1; }
    offs[1] = 0;
    for (int l = 1; l < 16; l++) offs[l + 1] = (uint16_t)(offs[l] + h->count[l]);
    for (int i = 0; i < n; i++) if (len[i]) h->sym[offs[len[i]]++] = (uint16_t)i;
    memset(h->tab, 0, sizeof h->tab);
    uint32_t code = 0;
    int k = 0;
    for (int l = 1; l <= 16; l++, code <<= 1)
        for (int j = 0; j < h->count[l]; j++, k++, code++) {
            if (l > HB) continue;
            uint16_t e = (uint16_t)(h->sym[k] << 5 | l);
            uint32_t base = code << (HB - l);
            for (uint32_t f = 0; f < (1u << (HB - l)); f++) h->tab[base + f] = e;
        }
    return 0;
}
/* a symbol, or -1 when the code has none */
static int huff_get(const huff *h, br *b)
{
    br_fill(b);
    uint16_t e = h->tab[b->buf >> (64 - HB)];
    if (e) { b->buf <<= (e & 31); b->bits -= (e & 31); return e >> 5; }
    uint64_t bits = b->buf;
    int code = 0, first = 0, index = 0;
    for (int l = 1; l <= 16; l++) {
        code |= (int)(bits >> 63); bits <<= 1;
        int cnt = h->count[l];
        if (code - first < cnt) { b->buf <<= l; b->bits -= l; return h->sym[index + code - first]; }
        index += cnt; first += cnt; first <<= 1; code <<= 1;
    }
    return -1;
}

typedef struct lzxd {
    uint32_t nps, nmain, wsize, base[51];
    uint8_t main[LZX_MAX_MAIN], len[LZX_NLEN], al[8];
    huff hmain, hlen, hal, hpre;
} lzxd;

static const char *lzxd_tree(lzxd *d, br *b, uint8_t *lens, uint32_t n)
{
    uint8_t pl[20];
    for (int i = 0; i < 20; i++) pl[i] = (uint8_t)br_get(b, 4);
    if (huff_build(&d->hpre, pl, 20)) return "an over-subscribed LZX pretree";
    for (uint32_t x = 0; x < n;) {
        int s = huff_get(&d->hpre, b);
        uint32_t run;
        if (s < 0) return "an LZX pretree code no symbol has";
        if (s <= 16) { lens[x] = (uint8_t)((lens[x] + 17 - s) % 17); x++; continue; }
        if (s == 17) { run = 4 + br_get(b, 4); if (run > n - x) return "an LZX zero run past its tree"; memset(lens + x, 0, run); }
        else if (s == 18) { run = 20 + br_get(b, 5); if (run > n - x) return "an LZX zero run past its tree"; memset(lens + x, 0, run); }
        else {
            run = 4 + br_get(b, 1);
            int s2 = huff_get(&d->hpre, b);
            if (s2 < 0 || s2 > 16) return "an LZX same-length run without a length";
            if (run > n - x) return "an LZX run past its tree";
            memset(lens + x, (lens[x] + 17 - s2) % 17, run);
        }
        x += run;
    }
    return NULL;
}


/* (version 2) E8 translation over one frame b[0, n) at position pos of its interval: undone (dir 0, as libmspack's lzxd
 * undoes it) or done again (dir 1, its exact inverse). Every 0xE8 before the frame's last 10 bytes; its operand skipped. */
static void chm_e8(uint8_t *b, uint32_t n, uint64_t pos, uint32_t size, int dir)
{
    if (n <= 10 || !size) return;
    const int64_t F = size;
    for (uint32_t i = 0; i < n - 10; i++) {
        if (b[i] != 0xE8) continue;
        const int64_t cur = (int64_t)pos + i, v = (int32_t)le32(b + i + 1);
        int64_t w = v;
        if (!dir) { if (v >= -cur && v < F) w = v >= 0 ? v - cur : v + F; }
        else if (v >= -cur && v < F) w = v < F - cur ? v + cur : v - F;
        const uint32_t u = (uint32_t)w;
        b[i + 1] = (uint8_t)u; b[i + 2] = (uint8_t)(u >> 8); b[i + 3] = (uint8_t)(u >> 16); b[i + 4] = (uint8_t)(u >> 24);
        i += 4;
    }
}

/* every frame of section 1's bytes out[0, total) (intervals of I bytes), in the direction dir */
static void chm_e8_all(uint8_t *out, uint64_t total, uint64_t I, uint32_t size, int dir)
{
    if (!size) return;
    for (uint64_t fs = 0; fs < total; fs += CHM_FRAME) {
        const uint64_t inpos = fs % I;
        if (inpos / CHM_FRAME >= 32768) continue;
        chm_e8(out + fs, (uint32_t)min64(CHM_FRAME, total - fs), inpos, size, dir);
    }
}

/* the whole stream s[0, sn); validate (version 4's list): only whether it decodes, R->out holding one interval at a time
 * (matches never reach before their interval) and the E8 translation not undone */
static const char *lzx_decode(const chm *c, const uint8_t *s, size_t sn, lzxrun *R, int e8ok, int validate)
{
    lzxd *d = malloc(sizeof *d);
    const uint64_t I = (uint64_t)c->rframes * CHM_FRAME, ulen = c->ulen, ulenp = (ulen + CHM_FRAME - 1) / CHM_FRAME * CHM_FRAME;
    const uint32_t nint = (uint32_t)((ulen + I - 1) / I);
    memset(R, 0, sizeof *R);
    R->out = malloc(validate ? (size_t)min64(I, ulenp ? ulenp : 1) : ulenp ? (size_t)ulenp : 1);
    R->istart = malloc((nint + 1u) * sizeof *R->istart);
    R->nint = nint;
    if (!d || !R->out || !R->istart) { free(d); return "out of memory"; }
    memset(d, 0, sizeof *d);
    d->nps = lzx_slots(c->wbits); d->nmain = 256 + 8 * d->nps; d->wsize = 1u << c->wbits;
    for (int i = 0; i < 50; i++) d->base[i + 1] = d->base[i] + (1u << lzx_extra[i]);
    uint8_t *out = R->out;
    size_t at = 0;            /* the stream's byte the next interval starts on */
    uint64_t o = 0;           /* section 1's bytes made */
    const char *why = NULL;
    br b = { s, sn, 0, 0, 0, 0 };
    for (uint32_t k = 0; k < nint && !why; k++) {
        const uint64_t istart = (uint64_t)k * I, iend = min64(istart + I, ulenp);
        const uint64_t ob = validate ? istart : 0;   /* out[o - ob] holds section 1's byte o */
        R->istart[k] = at;
        uint32_t R0 = 1, R1 = 1, R2 = 1;
        memset(d->main, 0, sizeof d->main); memset(d->len, 0, sizeof d->len);
        int btype = 0, raw = 0, odd = 0;   /* raw: inside an uncompressed block (reading bytes at `at`) */
        uint64_t bremain = 0;
        uint32_t bsize = 0;
        br_at(&b, at);
        if (br_get(&b, 1)) {
            if (!e8ok) { why = "LZX with E8 translation (refused in version 1)"; break; }
            const uint32_t hi = br_get(&b, 16), e8 = hi << 16 | br_get(&b, 16);
            if (e8 == 0) { why = "LZX with E8 translation of size 0"; break; }   /* (the compressor writes no header bit then) */
            if (k && e8 != R->e8) { why = "LZX with E8 translation of another size in a later interval"; break; }
            R->e8 = e8;
        } else if (R->e8) { why = "LZX with E8 translation in some intervals only"; break; }
        int done = 0;
        for (uint64_t fs = istart; fs < iend && !done && !why; fs += CHM_FRAME) {
            const uint64_t fend = fs + CHM_FRAME;
            while (o < fend) {
                if (o >= ulen && bremain == 0) { done = 1; break; }   /* (the last frame: the stream may stop with ulen) */
                if (bremain == 0) {
                    if (raw || odd) {   /* after an uncompressed block: the next header starts on the byte after it */
                        if (odd) { if (at >= sn) { why = "an LZX pad byte past the stream's end"; break; } at++; }
                        br_at(&b, at); raw = 0; odd = 0;
                    }
                    btype = (int)br_get(&b, 3);
                    bsize = br_get(&b, 24);
                    if (btype < 1 || btype > 3) { why = "an LZX block of an unknown type"; break; }
                    if (bsize == 0) { why = "an LZX block of no bytes"; break; }
                    bremain = bsize;
                    if (btype == 2) {
                        for (int i = 0; i < 8; i++) d->al[i] = (uint8_t)br_get(&b, 3);
                        if (huff_build(&d->hal, d->al, 8)) { why = "an over-subscribed LZX aligned offset tree"; break; }
                    }
                    if (btype != 3) {
                        if ((why = lzxd_tree(d, &b, d->main, 256)) || (why = lzxd_tree(d, &b, d->main + 256, 8 * d->nps))
                            || (why = lzxd_tree(d, &b, d->len, LZX_NLEN))) break;
                        if (huff_build(&d->hmain, d->main, (int)d->nmain) || huff_build(&d->hlen, d->len, LZX_NLEN)) { why = "an over-subscribed LZX tree"; break; }
                    } else {
                        at = br_align(&b, 1);
                        if (at > sn || sn - at < 12) { why = "an LZX uncompressed block past the stream's end"; break; }
                        R0 = le32(s + at); R1 = le32(s + at + 4); R2 = le32(s + at + 8);
                        at += 12;
                        raw = 1;
                    }
                }
                if (btype == 3) {
                    uint64_t n = min64(bremain, fend - o);
                    if (n > sn - at) { why = "an LZX uncompressed block past the stream's end"; break; }
                    if (n > ulenp - o) { why = "an LZX block past the section's end"; break; }
                    memcpy(out + (o - ob), s + at, (size_t)n);
                    at += (size_t)n; o += n; bremain -= n;
                    if (!bremain && (bsize & 1)) odd = 1;
                    continue;
                }
                int sym = huff_get(&d->hmain, &b);
                if (sym < 0) { why = "an LZX main tree code no symbol has"; break; }
                if (sym < 256) {
                    if (o >= ulenp) { why = "an LZX block past the section's end"; break; }
                    out[o - ob] = (uint8_t)sym; o++; bremain--;
                    continue;
                }
                uint32_t m = (uint32_t)sym - 256, lh = m & 7, slot = m >> 3, len = lh + 2, off;
                if (lh == 7) { int t = huff_get(&d->hlen, &b); if (t < 0) { why = "an LZX length tree code no symbol has"; break; } len += (uint32_t)t; }
                if (slot >= 3) {
                    uint32_t eb = lzx_extra[slot], foot;
                    if (btype == 2 && eb >= 3) {
                        uint32_t hi = eb > 3 ? br_get(&b, (int)eb - 3) : 0;
                        int a = huff_get(&d->hal, &b);
                        if (a < 0) { why = "an LZX aligned offset code no symbol has"; break; }
                        foot = hi << 3 | (uint32_t)a;
                    } else foot = br_get(&b, (int)eb);
                    off = d->base[slot] + foot - 2;
                    R2 = R1; R1 = R0; R0 = off;
                } else if (slot == 0) off = R0;
                else if (slot == 1) { off = R1; R1 = R0; R0 = off; }
                else { off = R2; R2 = R0; R0 = off; }
                if (len > bremain || len > iend - o) { why = "an LZX match past its block or its interval"; break; }
                if (off == 0 || off > o - istart || off > d->wsize) { why = "an LZX match before its interval or past the window"; break; }
                for (uint32_t i = 0; i < len; i++) out[o + i - ob] = out[o + i - off - ob];
                o += len; bremain -= len;
            }
            if (why) break;
            if (!raw) at = br_align(&b, 0);   /* (the frame's end: on to its word; inside an uncompressed block, nothing) */
            if (at > sn) { why = "LZX data past the stream's end"; break; }
        }
        if (why) break;
        if (bremain) { why = "an LZX block across a reset"; break; }
        if (odd) { if (at >= sn) { why = "an LZX pad byte past the stream's end"; break; } at++; }
    }
    if (!why) { R->istart[nint] = at; R->pad = o > ulen ? o - ulen : 0; if (!validate) chm_e8_all(out, o, I, R->e8, 0); }
    free(d);
    return why;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the record                                                                                                           */

typedef struct rec {
    uint64_t size, cat, clen, ulen, pad, tail, tail_at;
    uint32_t wbits, rframes, second, variant, nint, e8;   /* e8: (version 2) the E8 translation size, or 0 */
    uint64_t *ilen, *istart, *raw_at;   /* per interval: its compressed length, start in the stream, its bytes in the record (raw) */
    uint8_t *kind;
} rec;

static void rec_free(rec *R) { free(R->ilen); free(R->istart); free(R->raw_at); free(R->kind); memset(R, 0, sizeof *R); }

static void rec_write(buf *o, const rec *R, const uint8_t *stream)
{
    buf_put(o, R->e8 ? REC_MAGIC2 : REC_MAGIC, 8);
    buf_v(o, R->size); buf_v(o, R->cat); buf_v(o, R->clen); buf_v(o, R->ulen); buf_v(o, R->wbits); buf_v(o, R->rframes);
    buf_v(o, R->second); buf_v(o, R->variant);
    if (R->e8) buf_v(o, R->e8);
    buf_v(o, R->pad); buf_v(o, R->nint);
    for (uint32_t k = 0; k < R->nint; k++) { buf_v(o, R->ilen[k]); buf_u8(o, R->kind[k]); }
    buf_v(o, R->tail);
    for (uint32_t k = 0; k < R->nint; k++) if (R->kind[k] == IV_RAW) buf_put(o, stream + R->istart[k], (size_t)R->ilen[k]);
    if (R->tail) buf_put(o, stream + (R->clen - R->tail), (size_t)R->tail);
}

/* the record's numbers (its bytes in memory: the RAW bytes are read where they are, by offset) */
static int rec_parse(rec *R, const uint8_t *p, size_t n, uint64_t recsize, uint64_t content_size, char *err, size_t errlen)
{
    memset(R, 0, sizeof *R);
    cur c = { p, n, 0, 0 };
    if (n < 8 || (memcmp(p, REC_MAGIC, 8) != 0 && memcmp(p, REC_MAGIC2, 8) != 0)) return fail(err, errlen, "not a CHM record");
    const int has_e8 = p[7] == '2';
    c.i = 8;
    R->size = cur_v(&c); R->cat = cur_v(&c); R->clen = cur_v(&c); R->ulen = cur_v(&c);
    const uint64_t wb = cur_v(&c), rf = cur_v(&c), sec = cur_v(&c), var = cur_v(&c), e8 = has_e8 ? cur_v(&c) : 0;
    R->pad = cur_v(&c);
    const uint64_t ni = cur_v(&c);
    if (c.bad) return fail(err, errlen, "a CHM record cut short");
    if (has_e8 && (e8 == 0 || e8 > 0xFFFFFFFFu || R->clen == 0)) return fail(err, errlen, "a CHM record of another E8 translation");
    R->e8 = (uint32_t)e8;
    if (R->cat > R->size || R->clen > R->size - R->cat) return fail(err, errlen, "a CHM record's stream past its CHM");
    if (R->ulen > R->size * 1024 + (64u << 20)) return fail(err, errlen, "a CHM record of a decompression bomb");
    if (content_size != UINT64_MAX && content_size != R->size - R->clen + R->ulen) return fail(err, errlen, "a CHM record for content of another size");
    if (R->clen == 0) {
        if (R->ulen || ni || R->pad) return fail(err, errlen, "a CHM record of no stream with intervals");
    } else {
        if (wb < 15 || wb > 21 || rf == 0 || rf > CHM_MAX_FRAMES || sec > (1u << 20) || var > LZXMK_VARIANT_ITSS) return fail(err, errlen, "a CHM record of another coder");
        if (R->pad >= CHM_FRAME || (R->pad && (R->ulen + R->pad) % CHM_FRAME)) return fail(err, errlen, "a CHM record's padding out of place");
        const uint64_t I = rf * CHM_FRAME;
        if (ni != (R->ulen + R->pad + I - 1) / I) return fail(err, errlen, "a CHM record of %llu intervals", (unsigned long long)ni);
    }
    R->wbits = (uint32_t)wb; R->rframes = (uint32_t)rf; R->second = (uint32_t)sec; R->variant = (uint32_t)var; R->nint = (uint32_t)ni;
    if (ni > n) return fail(err, errlen, "a CHM record cut short");
    R->ilen = malloc((ni + 1) * sizeof *R->ilen); R->istart = malloc((ni + 1) * sizeof *R->istart);
    R->raw_at = malloc((ni + 1) * sizeof *R->raw_at); R->kind = malloc(ni + 1);
    if (!R->ilen || !R->istart || !R->raw_at || !R->kind) return fail(err, errlen, "out of memory");
    uint64_t s = 0;
    for (uint32_t k = 0; k < ni; k++) {
        R->ilen[k] = cur_v(&c); R->kind[k] = (uint8_t)cur_u8(&c);
        if (c.bad || R->kind[k] > IV_RAW || R->ilen[k] > R->clen - s) return fail(err, errlen, "a CHM record's intervals past its stream");
        R->istart[k] = s; s += R->ilen[k];
    }
    R->tail = cur_v(&c);
    if (c.bad || R->tail != R->clen - s) return fail(err, errlen, "a CHM record's intervals do not make its stream");
    uint64_t at = c.i;
    for (uint32_t k = 0; k < ni; k++) if (R->kind[k] == IV_RAW) { R->raw_at[k] = at; at += R->ilen[k]; }
    R->tail_at = at; at += R->tail;
    if (at != recsize) return fail(err, errlen, "a CHM record of %llu bytes, %llu expected", (unsigned long long)recsize, (unsigned long long)at);
    return VG_OK;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the stream again: the compressor run forward over the intervals                                                      */

typedef struct gen {
    const vg_reader *content, *record;
    const rec *R;
    LzxMakecab *m;
    int dead;                    /* the compressor stopped (every later interval is RAW) */
    uint32_t next;               /* the next interval to make */
    buf out;                     /* stream bytes [base, base + out.n) */
    uint64_t base;
    buf iv;                      /* the interval being made */
    uint8_t *in;                 /* a frame of input */
    uint32_t work;               /* the compressor's work bound, steps a byte (CHM_WORK; version 4 CHM_WORK4) */
} gen;

static int gen_sink(void *arg, const uint8_t *p, uint32_t n, uint32_t un)
{
    (void)un;
    buf *b = arg;
    buf_put(b, p, n);
    return b->oom ? 1 : 0;
}

static void gen_free(gen *g) { LzxMakecabFree(g->m); buf_free(&g->out); buf_free(&g->iv); free(g->in); memset(g, 0, sizeof *g); }

static int gen_start(gen *g, char *err, size_t errlen)
{
    LzxMakecabFree(g->m);
    g->m = NULL; g->dead = 0; g->next = 0; g->out.n = 0; g->base = 0;
    if (!g->in && !(g->in = malloc(CHM_FRAME))) return fail(err, errlen, "out of memory");
    if (g->R->nint == 0) return VG_OK;
    g->m = LzxMakecabNew(g->R->wbits, g->R->second);
    if (!g->m || LzxMakecabVariant(g->m, (int)g->R->variant) != LZXMK_OK) return fail(err, errlen, "the LZX compressor does not start");
    return VG_OK;
}

/* Interval k of the compressor into g->iv (its output when it ran to the end; g->dead when it stopped). The input is
 * section 1's bytes from the content, then the last frame's zeros. */
static int gen_compress(gen *g, uint32_t k, char *err, size_t errlen)
{
    const rec *R = g->R;
    const uint64_t I = (uint64_t)R->rframes * CHM_FRAME, istart = (uint64_t)k * I, iend = min64(istart + I, R->ulen + R->pad);
    const uint64_t s1 = R->size - R->clen;
    g->iv.n = 0;
    if (g->dead) return VG_OK;
    if (k && LzxMakecabNextFolder(g->m) != LZXMK_OK) { g->dead = 1; return VG_OK; }
    LzxMakecabLimit(g->m, LzxMakecabSteps(g->m) + (uint64_t)g->work * (iend - istart) + 1000000);
    for (uint64_t a = istart; a < iend;) {
        const uint32_t n = (uint32_t)min64(CHM_FRAME, iend - a);
        const uint64_t have = a < R->ulen ? min64(n, R->ulen - a) : 0;
        if (rread(g->content, s1 + a, g->in, (size_t)have)) return fail(err, errlen, "the content does not read");
        memset(g->in + have, 0, n - have);
        if (R->e8 && (a - istart) / CHM_FRAME < 32768) chm_e8(g->in, n, a - istart, R->e8, 1);   /* (version 2) */
        if (LzxMakecabCompress(g->m, g->in, n, R->e8, 0, gen_sink, &g->iv) != LZXMK_OK) { g->dead = 1; g->iv.n = 0; break; }
        a += n;
    }
    if (!g->dead && LzxMakecabFlush(g->m, gen_sink, &g->iv) != LZXMK_OK) { g->dead = 1; g->iv.n = 0; }
    if (g->iv.oom) return fail(err, errlen, "out of memory");
    return VG_OK;
}

/* the next interval (or, after the last, the tail) appended to g->out */
static int gen_step(gen *g, char *err, size_t errlen)
{
    const rec *R = g->R;
    const size_t at = g->out.n;
    if (g->next < R->nint) {
        const uint32_t k = g->next;
        if (gen_compress(g, k, err, errlen)) return VG_ERR;
        if (R->kind[k] == IV_MADE) {
            if (g->dead || g->iv.n != R->ilen[k]) return fail(err, errlen, "the LZX compressor did not make interval %u again", k);
            buf_put(&g->out, g->iv.p, g->iv.n);
        } else if (buf_room(&g->out, (size_t)R->ilen[k])) {
            if (rread(g->record, R->raw_at[k], g->out.p + at, (size_t)R->ilen[k])) return fail(err, errlen, "the record does not read");
            g->out.n += (size_t)R->ilen[k];
        }
    } else if (g->next == R->nint) {
        if (buf_room(&g->out, (size_t)R->tail)) {
            if (rread(g->record, R->tail_at, g->out.p + at, (size_t)R->tail)) return fail(err, errlen, "the record does not read");
            g->out.n += (size_t)R->tail;
        }
    } else return fail(err, errlen, "past the stream's end");
    if (g->out.oom) return fail(err, errlen, "out of memory");
    g->next++;
    return VG_OK;
}

/* stream bytes [s, s + n) into o */
static int gen_read(gen *g, uint64_t s, uint8_t *o, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (s < g->base) { if (gen_start(g, err, errlen)) return VG_ERR; }
        while (s >= g->base + g->out.n) {
            /* drop what is behind s when over the bound (it is made again from the start when asked for) */
            if (g->out.n > CHM_KEEP) {
                const size_t drop = (size_t)min64(g->out.n, s - g->base);
                memmove(g->out.p, g->out.p + drop, g->out.n - drop);
                g->out.n -= drop; g->base += drop;
            }
            if (gen_step(g, err, errlen)) return VG_ERR;
        }
        const size_t k = (size_t)min64(n, g->base + g->out.n - s);
        memcpy(o, g->out.p + (s - g->base), k);
        o += k; s += k; n -= k;
    }
    return VG_OK;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* encode                                                                                                               */

typedef struct enc { const vg_reader *content, *record; rec R; gen g; } enc;

/* (version 4) does the record keep an interval RAW (a fallback)? */
static int rec_has_raw(const rec *R)
{
    for (uint32_t k = 0; k < R->nint; k++) if (R->kind[k] != IV_MADE) return 1;
    return 0;
}

static void chm_encoder_close(void *p)
{
    enc *E = p;
    if (!E) return;
    gen_free(&E->g);
    rec_free(&E->R);
    free(E);
}

static int rec_load(const vg_reader *record, const vg_reader *content, rec *R, char *err, size_t errlen)
{
    /* the numbers and the interval table come first: read at most what they can take (intervals: at most 11 + 1 bytes each) */
    const uint64_t want = min64(record->size, 8 + 10 * 11 + (uint64_t)12 * (content->size / CHM_FRAME + 2) + 10);
    uint8_t *p = malloc(want ? (size_t)want : 1);
    if (!p) return fail(err, errlen, "out of memory");
    if (rread(record, 0, p, (size_t)want)) { free(p); return fail(err, errlen, "the record does not read"); }
    int r = rec_parse(R, p, (size_t)want, record->size, content->size, err, errlen);
    free(p);
    return r;
}

static void *chm_encoder_open_x(const vg_reader *content, const vg_reader *record, int v4, char *err, size_t errlen)
{
    enc *E = calloc(1, sizeof *E);
    if (!E) { fail(err, errlen, "out of memory"); return NULL; }
    E->content = content; E->record = record;
    if (rec_load(record, content, &E->R, err, errlen)) { chm_encoder_close(E); return NULL; }
    if (v4 && rec_has_raw(&E->R)) { chm_encoder_close(E); fail(err, errlen, "a CHM record that keeps an interval RAW: version 4 closes no fallback"); return NULL; }
    E->g.content = content; E->g.record = record; E->g.R = &E->R; E->g.work = v4 ? CHM_WORK4 : CHM_WORK;
    if (gen_start(&E->g, err, errlen)) { chm_encoder_close(E); return NULL; }
    return E;
}
static void *chm_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return chm_encoder_open_x(content, record, 0, err, errlen); }
static void *chm_encoder_open4(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return chm_encoder_open_x(content, record, 1, err, errlen); }

static int chm_encode(void *p, uint64_t at, void *bufp, size_t n, char *err, size_t errlen)
{
    enc *E = p;
    const rec *R = &E->R;
    uint8_t *o = bufp;
    if (at > R->size || n > R->size - at) return fail(err, errlen, "past the CHM's end");
    while (n) {
        size_t k;
        if (at < R->cat) {
            k = (size_t)min64(n, R->cat - at);
            if (rread(E->content, at, o, k)) return fail(err, errlen, "the content does not read");
        } else if (at < R->cat + R->clen) {
            k = (size_t)min64(n, R->cat + R->clen - at);
            if (gen_read(&E->g, at - R->cat, o, k, err, errlen)) return VG_ERR;
        } else {
            k = n;
            if (rread(E->content, at - R->clen, o, k)) return fail(err, errlen, "the content does not read");
        }
        o += k; at += k; n -= k;
    }
    return VG_OK;
}

static uint64_t chm_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    rec R;
    uint64_t s = UINT64_MAX;
    if (rec_load(record, content, &R, err, errlen) == VG_OK) s = R.size;
    rec_free(&R);
    return s;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* decode                                                                                                               */

/* the content as decode makes it, without writing it: the CHM less its stream, then section 1 */
typedef struct vcontent { const vg_reader *chm; uint64_t cat, clen, s1; const uint8_t *sec1; } vcontent;
static int vcontent_read(void *ctx, uint64_t at, void *b, size_t n)
{
    const vcontent *v = ctx;
    uint8_t *o = b;
    while (n) {
        size_t k;
        if (at < v->cat) { k = (size_t)min64(n, v->cat - at); if (rread(v->chm, at, o, k)) return VG_ERR; }
        else if (at < v->s1) { k = (size_t)min64(n, v->s1 - at); if (rread(v->chm, at + v->clen, o, k)) return VG_ERR; }
        else { k = n; memcpy(o, v->sec1 + (at - v->s1), k); }
        o += k; at += k; n -= k;
    }
    return VG_OK;
}
typedef struct memr { const uint8_t *p; } memr;
static int memr_read(void *ctx, uint64_t at, void *b, size_t n) { memcpy(b, ((const memr *)ctx)->p + at, n); return VG_OK; }

static int copy_out(const vg_reader *r, uint64_t at, uint64_t n, vg_writer *w, uint8_t *tmp)
{
    while (n) {
        const size_t k = (size_t)min64(n, CHM_IO);
        if (rread(r, at, tmp, k) || w->write(w->ctx, tmp, k) != VG_OK) return VG_ERR;
        at += k; n -= k;
    }
    return VG_OK;
}

static int chm_decode_v(const vg_reader *container, vg_writer *content, vg_writer *record, int e8ok, int mode, char *err, size_t errlen)
{
    const int v4 = mode == MODE_V4;
    chm c;
    rec R;
    lzxrun L;
    buf rb = { 0 };
    gen g;
    uint8_t *stream = NULL, *tmp = NULL;
    int rc = VG_ERR;
    memset(&R, 0, sizeof R); memset(&L, 0, sizeof L); memset(&g, 0, sizeof g);
    if (chm_parse(container, &c, mode, err, errlen)) goto out;
    if (c.coded) {
        stream = malloc((size_t)c.clen);
        if (!stream) { fail(err, errlen, "out of memory"); goto out; }
        if (rread(container, c.cat, stream, (size_t)c.clen)) { fail(err, errlen, "the CHM does not read"); goto out; }
        const char *why = lzx_decode(&c, stream, (size_t)c.clen, &L, e8ok, 0);
        if (why && v4 && why_damaged(why)) {   /* (version 4) damaged as shipped: kept as it is */
            chm_no_stream(&c);
            free(stream); stream = NULL; free(L.out); free(L.istart); memset(&L, 0, sizeof L);
        } else if (why) { fail(err, errlen, "%s", why); goto out; }
    }
    R.size = c.size; R.cat = c.cat; R.clen = c.clen; R.ulen = c.ulen;
    if (c.coded) {
        R.wbits = c.wbits; R.rframes = c.rframes; R.second = CHM_SECOND_PARTITION; R.variant = LZXMK_VARIANT_ITSS;
        /* the zeros the last frame was filled with: up to its end, all zero, or the last interval is RAW (and no zeros) */
        int lastok = 1;
        for (uint64_t i = c.ulen; i < c.ulen + L.pad; i++) if (L.out[i]) lastok = 0;
        if (L.pad && (c.ulen + L.pad) % CHM_FRAME) lastok = 0;
        if (!lastok && v4) { fail(err, errlen, "an LZX stream whose last frame is filled with other bytes than zeros: no compressor here makes it"); goto out; }
        if (!lastok) L.pad = 0;
        R.pad = L.pad; R.nint = L.nint; R.e8 = L.e8;
        R.ilen = calloc(L.nint + 1u, sizeof *R.ilen); R.istart = calloc(L.nint + 1u, sizeof *R.istart);
        R.raw_at = calloc(L.nint + 1u, sizeof *R.raw_at); R.kind = calloc(L.nint + 1u, 1);
        if (!R.ilen || !R.istart || !R.raw_at || !R.kind) { fail(err, errlen, "out of memory"); goto out; }
        for (uint32_t k = 0; k < L.nint; k++) { R.istart[k] = L.istart[k]; R.ilen[k] = L.istart[k + 1] - L.istart[k]; R.kind[k] = IV_RAW; }
        R.tail = c.clen - L.istart[L.nint];
        /* the compressor over every interval, in order: the ones it gives back are MADE */
        vcontent vc = { container, c.cat, c.clen, c.size - c.clen, L.out };
        vg_reader cr = { &vc, chm_content_size(&c), vcontent_read };
        g.content = &cr; g.R = &R; g.work = v4 ? CHM_WORK4 : CHM_WORK;
        if (gen_start(&g, err, errlen)) goto out;
        for (uint32_t k = 0; k < L.nint; k++) {
            if (gen_compress(&g, k, err, errlen)) goto out;
            if (g.dead) break;
            if (k + 1 == L.nint && !lastok) continue;
            if (g.iv.n == R.ilen[k] && memcmp(g.iv.p, stream + R.istart[k], g.iv.n) == 0) R.kind[k] = IV_MADE;
        }
        const int dead = g.dead;
        gen_free(&g);
        if (v4) for (uint32_t k = 0; k < L.nint; k++)   /* (version 4) no fallback */
            if (R.kind[k] != IV_MADE) {
                fail(err, errlen, dead ? "the LZX compressor stopped before interval %u of %u (its work bound, or no reproduction): no compressor here makes it"
                                       : "an LZX interval no compressor here makes (interval %u of %u)", k, L.nint);
                goto out;
            }
    } else R.second = CHM_SECOND_PARTITION;
    rec_write(&rb, &R, stream);
    if (rb.oom) { fail(err, errlen, "out of memory"); goto out; }

    /* the check: the CHM again from content + record, through the encoder, whole */
    {
        vcontent vc = { container, c.cat, c.clen, c.size - c.clen, L.out };
        vg_reader cr = { &vc, chm_content_size(&c), vcontent_read };
        memr mr = { rb.p };
        vg_reader rr = { &mr, rb.n, memr_read };
        if (chm_encoded_size(&cr, &rr, err, errlen) != c.size) goto out;
        void *E = chm_encoder_open_x(&cr, &rr, v4, err, errlen);
        if (!E) goto out;
        tmp = malloc(2 * (size_t)CHM_IO);
        if (!tmp) { chm_encoder_close(E); fail(err, errlen, "out of memory"); goto out; }
        for (uint64_t at = 0; at < c.size;) {
            const size_t k = (size_t)min64(CHM_IO, c.size - at);
            if (chm_encode(E, at, tmp, k, err, errlen)) { chm_encoder_close(E); goto out; }
            if (rread(container, at, tmp + CHM_IO, k)) { chm_encoder_close(E); fail(err, errlen, "the CHM does not read"); goto out; }
            if (memcmp(tmp, tmp + CHM_IO, k) != 0) { chm_encoder_close(E); fail(err, errlen, "the CHM is not made again bit for bit (at %llu)", (unsigned long long)at); goto out; }
            at += k;
        }
        chm_encoder_close(E);
    }

    /* content, then record */
    if (copy_out(container, 0, c.cat, content, tmp) || copy_out(container, c.cat + c.clen, c.size - c.cat - c.clen, content, tmp)
        || (c.ulen && content->write(content->ctx, L.out, (size_t)c.ulen) != VG_OK)) { fail(err, errlen, "the content does not write"); goto out; }
    for (size_t at = 0; at < rb.n;) {
        const size_t k = (size_t)min64(rb.n - at, CHM_IO);
        if (record->write(record->ctx, rb.p + at, k) != VG_OK) { fail(err, errlen, "the record does not write"); goto out; }
        at += k;
    }
    rc = VG_OK;
out:
    gen_free(&g);
    rec_free(&R);
    free(L.out); free(L.istart);
    buf_free(&rb);
    free(stream); free(tmp);
    chm_free(&c);
    return rc;
}

static int chm_decode(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return chm_decode_v(container, content, record, 0, 0, err, errlen);
}

static int chm_decode2(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return chm_decode_v(container, content, record, 1, 0, err, errlen);
}

static int chm_decode3(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return chm_decode_v(container, content, record, 1, MODE_V3, err, errlen);
}

static int chm_decode4(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return chm_decode_v(container, content, record, 1, MODE_V4, err, errlen);
}

/* ------------------------------------------------------------------------------------------------------------------ */

static int chm_recognise(const vg_reader *r)
{
    uint8_t h[12];
    if (r->size < 0x58 || rread(r, 0, h, 12)) return 0;
    if (memcmp(h, "ITSF", 4) != 0) return 0;
    const uint32_t v = le32(h + 4), hl = le32(h + 8);
    return (v == 2 || v == 3) && hl >= 0x58 && hl <= r->size;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t chm_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_chm = {
    VG_PLUGIN_ABI, "CHM", 1,
    "Microsoft Compiled HTML Help (ITSF): its files by name; the LZX section made again by the HTML Help compiler's own compressor (the LZX family's ITSS variant), where it can be",
    chm_recognise, chm_list, chm_decode, chm_encoded_size, chm_encoder_open, chm_encode, chm_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = chm_record_kept
};

const vg_plugin vg_plugin_chm2 = {
    VG_PLUGIN_ABI, "CHM", 2,
    "Microsoft Compiled HTML Help (ITSF): as version 1, and LZX with E8 translation (HTML Help 1.0's CHMs) undone into the "
    "files, done again for the compressor",
    chm_recognise, chm_list, chm_decode2, chm_encoded_size, chm_encoder_open, chm_encode, chm_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = chm_record_kept
};

const vg_plugin vg_plugin_chm3 = {
    VG_PLUGIN_ABI, "CHM", 3,
    "Microsoft Compiled HTML Help (ITSF): as version 2, and a CHM whose compressed section runs past the file's end (cut "
    "short or damaged) kept as it is, its section 0 files listed",
    chm_recognise, chm_list3, chm_decode3, chm_encoded_size, chm_encoder_open, chm_encode, chm_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = chm_record_kept
};

/* ---- record_kept (vgplugin.h): an interval made again by MAKECAB's or ITSS's LZX compressor is its length and kind
 * (exact); a RAW interval's compressed bytes are kept; the numbers, the interval table and the stream's tail are layout.
 * The record is parsed without a content (rec_parse skips the content's size check for UINT64_MAX). ---- */
static uint64_t chm_record_kept(const vg_reader *record)
{
    char err[160];
    rec R;
    memset(&R, 0, sizeof R);
    const uint64_t want = min64(record->size, 64u << 20);
    uint8_t *p = malloc(want ? (size_t)want : 1);
    if (!p) return UINT64_MAX;
    int r = rread(record, 0, p, (size_t)want) ? VG_ERR : rec_parse(&R, p, (size_t)want, record->size, UINT64_MAX, err, sizeof err);
    free(p);
    uint64_t kept = 0;
    if (r == VG_OK) for (uint32_t k = 0; k < R.nint; ++k) if (R.kind[k] == IV_RAW) kept += R.ilen[k];
    rec_free(&R);
    return r == VG_OK ? kept : UINT64_MAX;
}

/* ---- (version 4) record_kept: 0 for a record whose intervals are all made again (the numbers, the interval table and
 * the stream's tail are layout), UINT64_MAX for any other: a record with a RAW interval is not version 4's, which closes
 * no fallback ---- */
static uint64_t chm_record_kept4(const vg_reader *record)
{
    const uint64_t k = chm_record_kept(record);
    return k == 0 ? 0 : UINT64_MAX;
}

const vg_plugin vg_plugin_chm4 = {
    VG_PLUGIN_ABI, "CHM", 4,
    "Microsoft Compiled HTML Help (ITSF): version 3's exact paths with no fallback: the HTML Help compiler's LZX made again "
    "with the compressor's work bound raised (dxdiager.chm), an interval it does not make refused; a CHM cut short refused; "
    "a stream that does not decode kept as shipped",
    chm_recognise, chm_list4, chm_decode4, chm_encoded_size, chm_encoder_open4, chm_encode, chm_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = chm_record_kept4
};
