/* h3lod2.c - the H3LOD format plugin, versions 2 and 3 (vgplugin.h; version 1 is in zwrap.c and stays): Heroes of Might
 * and Magic III's .lod archives, the plain ones version 1 reads and Horn of the Abyss's protected HotA.lod (HotA 1.7 and
 * later: 1.8.0's Data/HotA.lod, 109 MB, 5,169 files). It reads no side inputs. Both versions write record layout
 * H3LOD/2 (below); version 3 is version 2 plus kind 4, the method 2 files made again (see VERSION 3), and reads every
 * record version 2 writes. Version 2 is unchanged: it never writes kind 4 and refuses it.
 *
 * THE PLAIN LOD (as version 1): "LOD\0", a 32-bit kind (200, 500), the number of files N, 80 bytes, then N entries of 32
 * bytes from offset 92: a 16-byte name (up to its NUL; what follows it is kept), the offset, the decoded size, a type and
 * the stored size (0: stored as it is, the decoded size of bytes; else a zlib stream). Members: the names.
 *
 * THE HOTA LOD (HotA.dll 1.8.0, reversed from the mod's own program: its LOD find, seek and read hooks). The header is
 * the same, but its word at offset 12 (zero in a plain LOD) is a KEY K (0x18525487 in 1.8.0; 0 or 0x7E0213 mean a plain
 * LOD to HotA.dll), and the other 76 header bytes are noise. Each 32-byte entry is
 *     +0   the 32-bit FNV-1a hash of the file's name (the name itself is not in the file: HotA.dll hashes the name the
 *          game asks for, lower-cased by the C library, and looks for the entry whose hash matches)
 *     +4   the offset XOR K        +8  the decoded size XOR K        +12  the stored size XOR K (0: stored as it is)
 *     +16  the method (one byte): with a stored size, 1 HotA's own coder (none in 1.8.0's files; refused here), 2 a cut
 *          lzip member, 3 a zlib stream
 *     +17  15 bytes of noise.
 * The files follow the directory back to back. A METHOD 2 file is an lzip member (an LZMA stream: lc 3, lp 0, pb 2, an
 * end mark, the 20-byte trailer) with its head cut: lzip's 6 bytes "LZIP", the version and the coded dictionary size
 * are replaced by ONE byte, an index into HotA's table of 13 (dictionary, match length limit) levels, like lzip's levels
 * extended: (4 KiB, 5), (64 KiB, 6), (512 KiB, 7), (1 MiB, 8), (1.5 MiB, 10), (2 MiB, 16), (3 MiB, 20), (4 MiB, 28),
 * (8 MiB, 36), (16 MiB, 68), (24 MiB, 132), (32 MiB, 273), (64 MiB, 273); every file of 1.8.0 has index 0. The trailer
 * keeps lzip's layout, its data CRC-32 blanked to FF FF FF FF, its data size, and its member size (the cut member's
 * size + 5, the size it had with lzip's 6-byte head). HotA.dll decodes it with LZMA props 0x5D and the table's dictionary.
 * Members: each file under its hash as 8 lower-case hexadecimal digits ("1a2b3c4d"; a hash twice: "~2"), in file order:
 * the names cannot be had from the archive (about four in five can be found by hashing the strings of the mod's own
 * files; that list is not the archive's and is not used here).
 *
 * RECORD LAYOUT H3LOD/2: segrec's (segrec.h) with magic "VGH3LOD2" and no head: the header and directory RAW, a stored
 * file STORED, a zlib stream a coded segment of kind 3 (zwrap.c's: its 2 header bytes, a varint of its deflate bytes, then
 * the deflate unit (deflate.h): the zlib family's setting when zlib makes it again, else its tokens), a method 2 file KEPT
 * (its bytes in the record, its decoded bytes in the content: no encoder here makes lzlib's streams again). Kind 4 is
 * reserved in this layout for a method 2 file made again (its index byte, its 4 CRC bytes and its 16 trailer bytes, then
 * the encoder's settings) by a later version with lzlib's exact encoder; version 2 never writes it and refuses it.
 * Seeking: a zlib file's unit has deflate.h's restart points; a kept file is read where it is.
 *
 * VERSION 3: the method 2 files MADE AGAIN. HotA.dll's lzip members are the LZMA SDK 9.20 encoder's streams (normal mode,
 * binary tree BT4 with its 2- and 3-byte hashes, the level's dictionary, fast bytes = the level's match length limit, an
 * end mark) with ONE difference: the hash functions mix with a table of zeros where the SDK has the CRC table, so the
 * 2-byte hash is byte 1 alone and the 3-byte and main hashes are bytes 1 and 2 (lzmaenc.h's lzma_sdk920z_encode). How it
 * was found, by differential testing only (no encoder's code was read): every lzip release that could be built (lzlib
 * 0.1 to 1.16, lzip 0.4 to 1.26, clzip 1.1 to 1.16, pdlzip 1.7 to 1.15, run as black-box programs at a 4 KiB dictionary
 * and match length limit 5) and our SDK 9.20, SDK 4.x and SDK 19.00 encoders at every finder and fast bytes part from
 * HotA's streams within the first bytes; the nearest was SDK 9.20 at normal mode, BT4 and fast bytes 5 (1 file in 30
 * equal). Its streams and HotA's, token by token, part where SDK 9.20 codes a short match HotA does not see, for example
 * a 2-byte match 3 back over "46 49 49 | 46 49" (HotA: literals), a 3-byte match 4 back over "00 00 00 60 | 00 00 00"
 * (HotA: a literal and a rep): each time a position in between has the same LATER bytes (here "49 49", "60 00 00"), so a
 * hash of the later bytes alone sends both to one head, and the nearer, wrong one hides the match. A zero mixing table is
 * exactly such a hash; with it, all 2,970 method 2 files of 1.8.0 are made again bit for bit (and with BT2, BT3, HC4,
 * SDK 4.x prices or fast bytes 6, almost none are).
 * A KIND 4 segment (arg 0): its content is the file's decoded bytes; its record is the level index byte, the trailer's 4
 * CRC bytes and its 16 size bytes (as the file has them), then the encoder's settings: one byte, the encoder (1: the
 * one above), and a varint, the fast bytes (5 to 273). The generator writes the index byte, the stream lzma_sdk920z_encode
 * makes of the content at the level's dictionary (halved while it stays at least 4 KiB and at least the content's size:
 * the same stream, since no distance reaches past the content and the zero table's hashes do not depend on the mask, and
 * no 64 MiB tables for a small file), which must fill the segment to its last 20 bytes exactly, then the 20 trailer
 * bytes. Decode tries the level's own fast bytes and keeps the file (as version 2 does) when the stream differs. Seeking:
 * a kind 4 file is made whole when any byte of it is read (1.8.0's decode to 781 bytes up to 7.7 MB, half under 7.6 KB).
 *
 * Every decoded size must be what the directory says, every method 2 trailer must state the decoded size and the member
 * size, and its stream must end with an end mark exactly before its trailer, else the container is refused, as it is
 * when a file runs past the end, overlaps another or sits inside the directory. Bounds: at most 2^20 entries; a coded or
 * kept file of at most SR_MAX_SEG bytes (container and content).
 */
#include "deflate.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { K_ZLIB = SR_CODED, K_LZIP = SR_CODED + 1 };
#define LOD_MAX (1u << 20)
#define HOTA_PLAIN 0x7E0213u
#define LZIP_TRAILER 20u
static const uint32_t HOTA_DICT[13] = { 0x1000, 0x10000, 0x80000, 0x100000, 0x180000, 0x200000, 0x300000, 0x400000,
                                         0x800000, 0x1000000, 0x1800000, 0x2000000, 0x4000000 };
/* (version 3) each level's match length limit, the encoder's fast bytes */
static const uint16_t HOTA_MLEN[13] = { 5, 6, 7, 8, 10, 16, 20, 28, 36, 68, 132, 273, 273 };
enum { LZ_ENC_SDK920Z = 1, LZ_REC_MIN = 1 + 4 + 16 + 1 + 1 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static int zlib_head_ok(const unsigned char *p) { return (p[0] & 0x0F) == 8 && (p[0] >> 4) <= 7 && ((unsigned)p[0] << 8 | p[1]) % 31 == 0 && !(p[1] & 0x20); }

/* ---- the zlib segment (zwrap.c's kind 3, the same record) --------------------------------------------------------- */

typedef struct mem { const unsigned char *p; } mem;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((mem *)ctx)->p + at, n); return VG_OK; }

typedef struct rbuf { unsigned char *p; size_t n, cap; int oom; } rbuf;
static void rb_put(rbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 4096;
        while (cap < b->n + n) cap *= 2;
        unsigned char *q = realloc(b->p, cap);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = cap;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static int rb_w(void *ctx, const void *d, size_t n) { rb_put(ctx, d, n); return ((rbuf *)ctx)->oom ? VG_ERR : VG_OK; }

typedef struct gstate { vgu_cursor *uc; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "h3lod: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) g->uc = vgu_cursor_new();
    if (!g || !g->uc) { free(g); sr_seterr(err, errlen, "h3lod: out of memory"); return NULL; }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    vgu_cursor_free(g->uc);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_LZIP) { sr_seterr(err, errlen, "h3lod: a method 2 file made again (kind 4) needs lzlib's encoder: a later version of H3LOD"); return VG_ERR; }
    if (s->kind != K_ZLIB || s->arg || s->r_n < 3u || s->n < 2u) { sr_seterr(err, errlen, "h3lod: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    if (s->kind != K_ZLIB) { sr_seterr(err, errlen, "h3lod: no generator for kind %u", (unsigned)s->kind); return VG_ERR; }
    size_t q = 2;
    uint64_t used;
    if (sr_get_v(rec, (size_t)s->r_n, &q, &used) || used > s->n - 2) { sr_seterr(err, errlen, "h3lod: a stream's record does not read"); return VG_ERR; }
    memcpy(out, rec, 2);
    mem cm = { content }, rm = { rec };
    vg_reader cr = { &cm, s->c_n, mem_read }, rr = { &rm, s->r_n, mem_read };
    vgu_unit u = { q, s->r_n, 0, s->c_n, 0, s->n - 2, used, NULL, 0 };
    if (vgu_check(g->uc, &rr, q, s->r_n, err, errlen) != VG_OK) return VG_ERR;
    if (vgu_cursor_open(g->uc, &cr, &rr, &u, err, errlen) != VG_OK) return VG_ERR;
    return vgu_cursor_read(g->uc, 0, out + 2, (size_t)(s->n - 2), err, errlen);
}

static const sr_plugin SP_LOD2 = { "h3lod", { 'V', 'G', 'H', '3', 'L', 'O', 'D', '2' }, 2, gen, g_new, g_free, g_check };

/* ---- version 3: kind 4, a method 2 file made again ----------------------------------------------------------------- */

/* the encoder's dictionary for a level and a content of n bytes (see VERSION 3) */
static uint32_t lz_dict(unsigned level, uint64_t n)
{
    uint32_t d = HOTA_DICT[level];
    while (d / 2 >= 0x1000 && d / 2 >= n) d /= 2;
    return d;
}

/* a kind 4 record: the level, the encoder and its fast bytes (VG_ERR: it does not read) */
static int lz_rec(const unsigned char *rec, uint64_t r_n, unsigned *level, uint32_t *fb)
{
    size_t q = 1 + 4 + 16 + 1;
    uint64_t v;
    if (r_n < LZ_REC_MIN || r_n > 32 || rec[0] >= sizeof HOTA_DICT / sizeof HOTA_DICT[0] || rec[21] != LZ_ENC_SDK920Z ||
        sr_get_v(rec, (size_t)r_n, &q, &v) || q != r_n || v < 5 || v > 273)
        return VG_ERR;
    *level = rec[0];
    *fb = (uint32_t)v;
    return VG_OK;
}

static int g3_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_LZIP) {
        if (s->arg || s->r_n < LZ_REC_MIN || s->r_n > 32 || s->n < 1 + 5 + LZIP_TRAILER) { sr_seterr(err, errlen, "h3lod: a method 2 segment's sizes do not fit"); return VG_ERR; }
        return VG_OK;
    }
    return g_check(s, err, errlen);
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    if (s->kind != K_LZIP) return gen(state, src, i, s, content, rec, out, err, errlen);
    unsigned level;
    uint32_t fb;
    if (lz_rec(rec, s->r_n, &level, &fb) != VG_OK) { sr_seterr(err, errlen, "h3lod: a method 2 file's record does not read"); return VG_ERR; }
    const size_t room = (size_t)(s->n - 1 - LZIP_TRAILER);
    size_t ol = room;
    uint8_t props[5];
    out[0] = (unsigned char)level;
    if (lzma_sdk920z_encode(content, (size_t)s->c_n, lz_dict(level, s->c_n), 3, 0, 2, (int)fb, 1, 1, 4, 1, props, out + 1, &ol) != 0 || ol != room) {
        sr_seterr(err, errlen, "h3lod: the encoder does not make the method 2 file's %llu bytes", (unsigned long long)s->n);
        return VG_ERR;
    }
    memcpy(out + 1 + room, rec + 1, LZIP_TRAILER);
    return VG_OK;
}

static const sr_plugin SP_LOD3 = { "h3lod", { 'V', 'G', 'H', '3', 'L', 'O', 'D', '2' }, 2, gen3, g_new, g_free, g3_check };

typedef struct dstats { vgz_search *zs; uint64_t made, kept, lzip, lzmade; int v3; } dstats;

/* a zlib stream: the container's bytes [at, at + n), decoding to exactly dn bytes (else VG_ERR); coded, or kept */
static int put_zlib(sr_build *b, dstats *x, const vg_reader *c, uint64_t at, uint64_t n, uint64_t dn, char *err, size_t errlen)
{
    if (n > SR_MAX_SEG || dn > SR_MAX_SEG) { sr_seterr(err, errlen, "h3lod: a stream at %llu is over %u bytes", (unsigned long long)at, SR_MAX_SEG); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *src = malloc(n ? (size_t)n : 1);
    rbuf cw = { 0 }, unit = { 0 }, rec = { 0 };
    if (!src) { sr_seterr(err, errlen, "h3lod: out of memory"); return VG_ERR; }
    if (sr_rd(c, at, src, (size_t)n) != VG_OK || n < 3 || !zlib_head_ok(src)) {
        sr_seterr(err, errlen, "h3lod: the zlib stream at %llu does not read", (unsigned long long)at);
        goto done;
    }
    mem mm = { src };
    vg_reader sr = { &mm, n, mem_read };
    vg_writer W = { &cw, rb_w }, U = { &unit, rb_w };
    vgu_decode_args ua = { &sr, 2, n - 2, dn, NULL, 0, &W, &U, 0, NULL, NULL, x->zs, NULL, NULL };
    vgu_decode_result res;
    char why[256] = "";
    if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK || cw.n != dn) {
        sr_seterr(err, errlen, "h3lod: the stream at %llu does not decode to its %llu bytes%s%s", (unsigned long long)at,
                  (unsigned long long)dn, why[0] ? ": " : "", why);
        goto done;
    }
    unsigned char t[10];
    rb_put(&rec, src, 2);
    rb_put(&rec, t, sr_put_v(t, res.used));
    rb_put(&rec, unit.p, unit.n);
    if (rec.oom || cw.oom || unit.oom) { sr_seterr(err, errlen, "h3lod: out of memory"); goto done; }
    int ok = sr_check(b, sr_build_count(b), K_ZLIB, 0, src, n, cw.p, dn, rec.p, rec.n, err, errlen);
    if (ok < 0) goto done;
    if (ok) { rc = sr_put(b, K_ZLIB, 0, n, cw.p, dn, rec.p, rec.n, err, errlen); x->made++; }
    else { rc = sr_keep(b, src, n, cw.p, dn, err, errlen); x->kept++; }
done:
    free(src);
    free(cw.p);
    free(unit.p);
    free(rec.p);
    return rc;
}

/* a cut lzip member (method 2): the container's bytes [at, at + n) decoding to exactly dn bytes; kept (else VG_ERR) */
static int put_lzip(sr_build *b, dstats *x, const vg_reader *c, uint64_t at, uint64_t n, uint64_t dn, char *err, size_t errlen)
{
    if (n > SR_MAX_SEG || dn > SR_MAX_SEG) { sr_seterr(err, errlen, "h3lod: a method 2 file at %llu is over %u bytes", (unsigned long long)at, SR_MAX_SEG); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *src = malloc((size_t)n), *dec = malloc(dn ? (size_t)dn : 1);
    if (!src || !dec) { sr_seterr(err, errlen, "h3lod: out of memory"); goto done; }
    if (n < 1 + 5 + LZIP_TRAILER || sr_rd(c, at, src, (size_t)n) != VG_OK) { sr_seterr(err, errlen, "h3lod: the method 2 file at %llu does not read", (unsigned long long)at); goto done; }
    const unsigned char *tr = src + n - LZIP_TRAILER;
    if (src[0] >= sizeof HOTA_DICT / sizeof HOTA_DICT[0] || rd64(tr + 4) != dn || rd64(tr + 12) != n + 5) {
        sr_seterr(err, errlen, "h3lod: the method 2 file at %llu is not a cut lzip member of %llu bytes (its level, its trailer's sizes)", (unsigned long long)at, (unsigned long long)dn);
        goto done;
    }
    const uint32_t dict = HOTA_DICT[src[0]];
    const uint8_t props[5] = { 0x5D, (uint8_t)dict, (uint8_t)(dict >> 8), (uint8_t)(dict >> 16), (uint8_t)(dict >> 24) };
    size_t outlen = 0, used = 0;
    int status = 0;
    if (lzma1_decode_mem(props, src + 1, (size_t)n - 1 - LZIP_TRAILER, dec, (size_t)dn, LZ1_EXACT, &outlen, &used, &status) != 0 ||
        outlen != dn || used != n - 1 - LZIP_TRAILER || status != LZ1_STATUS_MARK) {
        sr_seterr(err, errlen, "h3lod: the method 2 file at %llu does not decode to its %llu bytes and an end mark", (unsigned long long)at, (unsigned long long)dn);
        goto done;
    }
    if (x->v3) {   /* made again by the level's encoder settings, else kept */
        unsigned char rec[32];
        size_t rn = 0;
        rec[rn++] = src[0];
        memcpy(rec + rn, tr, LZIP_TRAILER);
        rn += LZIP_TRAILER;
        rec[rn++] = LZ_ENC_SDK920Z;
        rn += sr_put_v(rec + rn, HOTA_MLEN[src[0]]);
        const int ok = sr_check(b, sr_build_count(b), K_LZIP, 0, src, n, dec, dn, rec, rn, err, errlen);
        if (ok < 0) goto done;
        if (ok) {
            rc = sr_put(b, K_LZIP, 0, n, dec, dn, rec, rn, err, errlen);
            x->lzmade++;
            goto done;
        }
    }
    rc = sr_keep(b, src, n, dec, dn, err, errlen);
    x->lzip++;
done:
    free(src);
    free(dec);
    return rc;
}

/* ---- the directory ------------------------------------------------------------------------------------------------- */

typedef struct lent { uint64_t at, n, dn; uint32_t hash; unsigned char method, comp; unsigned char name[16]; size_t name_n; } lent;
typedef struct lod { lent *e; size_t ne; uint32_t *ord; int hota; } lod;

static void lod_free(lod *a) { free(a->e); free(a->ord); memset(a, 0, sizeof *a); }

static int lod_open(const vg_reader *c, lod *a)
{
    memset(a, 0, sizeof *a);
    unsigned char h[16];
    if (c->size < 92 || c->read(c->ctx, 0, h, 16) != VG_OK || memcmp(h, "LOD\0", 4) != 0) return 0;
    const uint64_t n = rd32(h + 8);
    const uint32_t K = rd32(h + 12);
    if (n > LOD_MAX || n > (c->size - 92) / 32) return 0;
    a->hota = K != 0 && K != HOTA_PLAIN;
    a->ne = (size_t)n;
    a->e = calloc(n ? n : 1, sizeof *a->e);
    a->ord = malloc((n ? n : 1) * sizeof *a->ord);
    unsigned char *d = malloc(n ? 32 * n : 1);
    if (!a->e || !a->ord || !d || (n && c->read(c->ctx, 92, d, 32 * n) != VG_OK)) { free(d); lod_free(a); return 0; }
    for (size_t i = 0; i < n; ++i) {
        lent *e = &a->e[i];
        const unsigned char *p = d + 32 * i;
        if (a->hota) {
            e->hash = rd32(p);
            e->at = rd32(p + 4) ^ K;
            e->dn = rd32(p + 8) ^ K;
            const uint32_t cs = rd32(p + 12) ^ K;
            e->method = p[16];
            e->comp = cs ? e->method : 0;
            if (cs && e->method != 2 && e->method != 3) { free(d); lod_free(a); return 0; }   /* (1: HotA's own coder) */
            e->n = cs ? cs : e->dn;
        } else {
            memcpy(e->name, p, 16);
            while (e->name_n < 16 && p[e->name_n]) ++e->name_n;
            e->at = rd32(p + 16);
            e->dn = rd32(p + 20);
            const uint32_t cs = rd32(p + 28);
            e->comp = cs ? 3 : 0;
            e->n = cs ? cs : e->dn;
        }
        if (e->at > c->size || e->n > c->size - e->at) { free(d); lod_free(a); return 0; }
        a->ord[i] = (uint32_t)i;
    }
    free(d);
    /* by place: a merge sort (a stable order: entries at one place keep the directory's order) */
    uint32_t *tmp = malloc((n ? n : 1) * sizeof *tmp);
    if (!tmp) { lod_free(a); return 0; }
    for (size_t w = 1; w < a->ne; w *= 2) {
        for (size_t lo = 0; lo < a->ne; lo += 2 * w) {
            size_t mid = lo + w < a->ne ? lo + w : a->ne, hi = lo + 2 * w < a->ne ? lo + 2 * w : a->ne, i = lo, j = mid, k = lo;
            while (i < mid && j < hi) tmp[k++] = a->e[a->ord[j]].at < a->e[a->ord[i]].at ? a->ord[j++] : a->ord[i++];
            while (i < mid) tmp[k++] = a->ord[i++];
            while (j < hi) tmp[k++] = a->ord[j++];
        }
        memcpy(a->ord, tmp, a->ne * sizeof *tmp);
    }
    free(tmp);
    uint64_t end = 92 + 32 * n;
    for (size_t k = 0; k < a->ne; ++k) {
        const lent *e = &a->e[a->ord[k]];
        if (!e->n) continue;
        if (e->at < end) { lod_free(a); return 0; }
        end = e->at + e->n;
    }
    return 1;
}

static int lod_recognise(const vg_reader *c) { lod a; int ok = lod_open(c, &a); lod_free(&a); return ok; }

static int lod_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    lod a;
    if (!lod_open(c, &a)) { sr_seterr(err, errlen, "h3lod: not a Heroes III LOD archive, plain or HotA's (its entries within it, none overlapping)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "h3lod: out of memory"); goto done; }
    for (size_t k = 0; k < a.ne; ++k) {
        const lent *e = &a.e[a.ord[k]];
        const uint64_t dn = e->n ? e->dn : 0;
        char hx[9];
        if (a.hota) snprintf(hx, sizeof hx, "%08x", (unsigned)e->hash);
        if (sr_list_add(l, a.hota ? (const unsigned char *)hx : e->name, a.hota ? 8 : e->name_n, at, dn, err, errlen) != VG_OK) goto done;
        at += dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    lod_free(&a);
    return rc;
}

static int lod_decode_v(int v3, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    lod a;
    if (!lod_open(c, &a)) { sr_seterr(err, errlen, "h3lod: not a Heroes III LOD archive, plain or HotA's (its entries within it, none overlapping)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t nst = 0;
    dstats x = { vgz_search_new(), 0, 0, 0, 0, v3 };
    sr_build *b = sr_build_new(v3 ? &SP_LOD3 : &SP_LOD2, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "h3lod: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t k = 0; k < a.ne; ++k) {
        const lent *e = &a.e[a.ord[k]];
        if (!e->n) continue;
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (!e->comp) {
            if (sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done;
            ++nst;
        } else if (e->comp == 3) {
            if (put_zlib(b, &x, c, e->at, e->n, e->dn, err, errlen) != VG_OK) goto done;
        } else if (put_lzip(b, &x, c, e->at, e->n, e->dn, err, errlen) != VG_OK) goto done;
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK && v3)
        sr_seterr(err, errlen, "h3lod: %s, %zu files, %llu stored, %llu zlib made again, %llu kept, %llu lzip made again, %llu lzip kept",
                  a.hota ? "HotA" : "plain", a.ne, (unsigned long long)nst, (unsigned long long)x.made, (unsigned long long)x.kept,
                  (unsigned long long)x.lzmade, (unsigned long long)x.lzip);
    else if (rc == VG_OK)
        sr_seterr(err, errlen, "h3lod: %s, %zu files, %llu stored, %llu zlib made again, %llu kept, %llu lzip kept", a.hota ? "HotA" : "plain",
                  a.ne, (unsigned long long)nst, (unsigned long long)x.made, (unsigned long long)x.kept, (unsigned long long)x.lzip);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    lod_free(&a);
    return rc;
}

static int lod_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return lod_decode_v(0, c, content, record, err, errlen); }
static int lod_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return lod_decode_v(1, c, content, record, err, errlen); }

static uint64_t lod_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP_LOD2, content, record, err, errlen); }
static void *lod_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP_LOD2, content, record, err, errlen); }
static int lod_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void lod_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t h3lod2_record_kept(const vg_reader *record);
static uint64_t h3lod3_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_h3lod2 = {
    VG_PLUGIN_ABI, "H3LOD", 2,
    "Heroes of Might and Magic III .lod archive, plain or Horn of the Abyss's (hashed names, a keyed directory, lzip and zlib files), coded",
    lod_recognise, lod_list, lod_decode, lod_encoded_size, lod_encoder_open, lod_encode, lod_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = h3lod2_record_kept
};

static uint64_t lod3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP_LOD3, content, record, err, errlen); }
static void *lod3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP_LOD3, content, record, err, errlen); }

const vg_plugin vg_plugin_h3lod3 = {
    VG_PLUGIN_ABI, "H3LOD", 3,
    "Heroes of Might and Magic III .lod archive, plain or Horn of the Abyss's (hashed names, a keyed directory, lzip and zlib files, both made again), coded",
    lod_recognise, lod_list, lod_decode3, lod3_encoded_size, lod3_encoder_open, lod_encode, lod_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = h3lod3_record_kept
};

/* ---- record_kept (vgplugin.h): a K_ZLIB segment's deflate unit (after the zlib header and a varint: layout) by
 * vgu_record_kept; a K_LZIP segment (version 3) is exact: the level byte, the trailer's bytes and the encoder's
 * setting; KEPT lzip members (SR_KEEP) keep their bytes. Version 2 refuses a kind 4 record, as its encoder does. ---- */
static uint64_t h3lod_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    if (s->kind == K_LZIP) return 0;
    return sr_unit_kept(s, record, 2, 1);
}
static uint64_t h3lod2_record_kept(const vg_reader *record) { return sr_record_kept(&SP_LOD2, record, 0, h3lod_kept_seg); }
static uint64_t h3lod3_record_kept(const vg_reader *record) { return sr_record_kept(&SP_LOD3, record, 0, h3lod_kept_seg); }
