/* lzip.c - the LZIP format plugin, versions 1 and 2 (vgplugin.h): lzip files (.lz, .tlz: one member or several back to back;
 * shared-mime-info's test.lz, test.pdf.lz and test.tar.lz in TimeSplitters' system sources). It reads no side inputs.
 *
 * THE FORMAT (lzip's manual). A member is a 6-byte header ("LZIP", the version 1, the coded dictionary size: 2^(bits 0-4)
 * less (bits 5-7) sixteenths of it), an LZMA stream (lc 3, lp 0, pb 2, that dictionary, always ending in an end mark),
 * and a 20-byte trailer (the data's CRC-32, its size and the member's size, 64-bit, all little-endian; version 0, lzip
 * before 1.4: a 12-byte trailer without the member's size, as shared-mime-info's test.lz has it). Bytes after the
 * last member are kept.
 *
 * The member is the decoded bytes of every lzip member, one file ("data"). Each LZMA stream is a UNIT: MADE when the
 * LZMA SDK 9.20's one-shot encoder (lzmaenc.h: lzip's settings, an end mark) makes it again from its decoded bytes at
 * one of the settings tried (fast bytes 36, the lzip default, then 16, 32, 64, 128, 273; normal mode, BT4), else RAW
 * (its bytes in the record). lzip's own encoder is not the SDK's: its streams are usually RAW (the content still gives
 * the decoded file for its CID). Headers and trailers are kept as they are.
 *
 * RECORD LAYOUT LZIP/1: per member its header, then (raw) its stream, then its trailer; the bytes after the last member;
 * then the INDEX, per member 64-bit little-endian: its stream's bytes, its decoded bytes, its kind (0 raw, 1 made) and
 * (made) its fast bytes; then a 40-byte trailer: "VGLZIPR1", the container's size, the content's size, the number of
 * members, the index's place in the record.
 *
 * VERSION 2 (arc-lzmazoo, 12-28: no fallbacks) decodes as version 1, but every member's stream must be MADE: by lzlib's
 * encoder (lzlibenc.h: lzlib 1.13, 2-clause BSD, adapted; lzip, clzip and lzlib make the same streams) at one of lzip's
 * levels -0 to -9 (its dictionary and match length limit; the dictionary the member's header names is the one the encoder
 * writes, sized to an input it takes whole), tried -6 (lzip's default) first, or by version 1's exact path (the LZMA SDK
 * 9.20 at its fast bytes). A member neither makes refuses the file (no raw stream, ever). shared-mime-info's test.pdf.lz
 * is lzip's -7 (and -8, -9: the same bytes; found by running lzlib's minilzip 1.9, 1.11 and 1.13 as black boxes, then
 * made by lzlibenc.c). RECORD LAYOUT LZIP/2: version 1's, its trailer "VGLZIPR2", each member's kind 1 (SDK 9.20: its fast
 * bytes in the last field) or 2 (lzlib: the level's dictionary size times 65536 plus its match length limit), never 0.
 * Version 2's encoder refuses another record, version 1's a version 2 record. record_kept: 0 for a version 2 record.
 * A damaged member (its stream does not decode, its trailer does not match) refuses the file: the file is one stream, so
 * kept whole it is kept exactly as shipped.
 *
 * Bounds: a member decodes to at most LZIP_MAX bytes (decode and encoder work in memory); at most LZIP_MEMBERS members.
 * Recognised: "LZIP", version 0 or 1, a dictionary of 4 KiB to 512 MiB.
 */
#include "lzlibenc.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define WHO "lzip"
#define LZIP_MAX (256u << 20)
#define LZIP_MEMBERS 65536u
#define TRAILER 40u
#define IDX 32u
static const unsigned char MAGIC[8] = { 'V', 'G', 'L', 'Z', 'I', 'P', 'R', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'L', 'Z', 'I', 'P', 'R', '2' };   /* (version 2) */
static const int FBS[] = { 36, 16, 32, 64, 128, 273 };
/* (version 2) lzip's levels: dictionary size and match length limit, tried in this order (-6, its default, first) */
static const int LEVELS[10][2] = { { 1 << 23, 36 }, { 1 << 25, 273 }, { 3 << 23, 132 }, { 1 << 24, 68 }, { 1 << 22, 20 }, { 3 << 20, 12 },
                                   { 1 << 21, 8 }, { 3 << 19, 6 }, { 1 << 20, 5 }, { 65535, 16 } };
#define K_SDK 1u     /* the LZMA SDK 9.20 (version 1's), its fast bytes */
#define K_LZLIB 2u   /* (version 2) lzlib, dictionary << 16 | match length limit */

/* (version 2) the member lzlib makes with (dict, mlen) of dec[0, dlen): its stream bytes (between header and trailer)
 * equal src[0, slen)? out: room for the member */
static int lzlib_makes(const unsigned char *dec, uint64_t dlen, int dict, int mlen, const unsigned char *src, uint64_t slen, unsigned char *out, size_t cap)
{
    size_t on = cap;
    if (lzlibenc_member(dec, (size_t)dlen, dict, mlen, out, &on) != 0 || on < 26 || on - 26 != slen) return 0;
    return memcmp(out + 6, src, (size_t)slen) == 0;
}

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* a write of n bytes (none when n is 0: a writer is never called with nothing) */
static int put(vg_writer *w, const void *p, size_t n) { return n ? w->write(w->ctx, p, n) : VG_OK; }

static uint32_t dict_of(unsigned b)
{
    const unsigned e = b & 31;
    if (e < 12 || e > 29) return 0;
    const uint32_t base = 1u << e;
    return base - (base / 16) * (b >> 5);
}

/* the member at `at`: its stream's bytes and decoded bytes (decoded into *dec: the stream ends at its end mark) */
typedef struct member { uint64_t at, slen, dlen; uint32_t dict; unsigned tn; } member;

static unsigned trailer_of(unsigned version) { return version ? 20u : 12u; }

/* the decoded size the member at `at` states in its trailer, found from the file's end back (lzip's own way: each
 * trailer gives its member's size); UINT64_MAX when the chain does not reach `at` */
static uint64_t stated_size(const vg_reader *c, uint64_t at)
{
    uint64_t end = c->size;
    for (int k = 0; k < (int)LZIP_MEMBERS && end > at; ++k) {
        unsigned char t[20];
        if (end < 26 || rd(c, end - 20, t, 20) != VG_OK) return UINT64_MAX;
        const uint64_t ms = le64(t + 12);
        if (ms < 26 || ms > end) return UINT64_MAX;
        if (end - ms == at) return le64(t + 4);
        end -= ms;
    }
    return UINT64_MAX;
}

static int member_at(const vg_reader *c, uint64_t at, member *m, unsigned char **dec, unsigned char **src, char *err, size_t errlen)
{
    unsigned char h[6];
    if (c->size - at < 18 || rd(c, at, h, 6) != VG_OK || memcmp(h, "LZIP", 4) != 0 || h[4] > 1 || !dict_of(h[5])) return 1;   /* not a member */
    m->tn = trailer_of(h[4]);
    m->at = at;
    m->dict = dict_of(h[5]);
    const uint64_t avail = c->size - at - 6;
    if (avail > LZIP_MAX + LZIP_MAX / 8 + 4096) { seterr(err, errlen, WHO ": a member over %u bytes", LZIP_MAX); return -1; }
    /* room for the decoded bytes: what the trailers state, else a bound (a stream that makes more is refused) */
    uint64_t cap = h[4] ? stated_size(c, at) : UINT64_MAX;
    if (cap == UINT64_MAX || cap > LZIP_MAX) cap = avail * 64 + (1u << 20) < LZIP_MAX ? avail * 64 + (1u << 20) : LZIP_MAX;
    free(*src);
    free(*dec);
    *src = malloc((size_t)avail);
    *dec = malloc((size_t)cap + 1);
    if (!*src || !*dec) { seterr(err, errlen, WHO ": out of memory"); return -1; }
    if (rd(c, at + 6, *src, (size_t)avail) != VG_OK) { seterr(err, errlen, WHO ": the file does not read"); return -1; }
    const uint8_t props[5] = { 3 + 9 * 0 + 45 * 2, (uint8_t)m->dict, (uint8_t)(m->dict >> 8), (uint8_t)(m->dict >> 16), (uint8_t)(m->dict >> 24) };
    size_t outlen = 0, used = 0;
    int status = 0;
    if (lzma1_decode_mem(props, *src, (size_t)avail, *dec, (size_t)cap + 1, LZ1_UNTIL, &outlen, &used, &status) != 0 || status != LZ1_STATUS_MARK || outlen > cap) {
        seterr(err, errlen, WHO ": a member's LZMA stream does not decode to its end mark");
        return -1;
    }
    m->slen = used;
    m->dlen = outlen;
    unsigned char t[20];
    if (avail - used < m->tn || rd(c, at + 6 + used, t, m->tn) != VG_OK) { seterr(err, errlen, WHO ": a member's trailer is cut short"); return -1; }
    if (le32(t) != (uint32_t)crc32(0, *dec, (uInt)outlen) || le64(t + 4) != outlen || (m->tn == 20 && le64(t + 12) != 6 + used + 20)) {
        seterr(err, errlen, WHO ": a member's trailer does not match its data");
        return -1;
    }
    return 0;
}

/* every member: sizes (and, with content/record writers, the content and the record's bytes and index) */
typedef struct walk { member *m; size_t n, cap; uint64_t end, content; int *made; uint64_t *how; } walk;   /* how: (version 2) a member's last index field */

static int walk_file(const vg_reader *c, walk *W, vg_writer *content, vg_writer *record, int v2, char *err, size_t errlen)
{
    memset(W, 0, sizeof *W);
    unsigned char *dec = NULL, *src = NULL, *again = NULL;
    int rc = VG_ERR;
    uint64_t at = 0;
    for (;;) {
        if (at >= c->size) break;
        member m;
        const int r = member_at(c, at, &m, &dec, &src, err, errlen);
        if (r < 0) goto out;
        if (r > 0) break;
        if (W->n == LZIP_MEMBERS) { seterr(err, errlen, WHO ": more than %u members", LZIP_MEMBERS); goto out; }
        if (W->n == W->cap) {
            const size_t cap = W->cap ? W->cap * 2 : 8;
            member *nm = realloc(W->m, cap * sizeof *nm);
            int *nmade = realloc(W->made, cap * sizeof *nmade);
            uint64_t *nhow = realloc(W->how, cap * sizeof *nhow);
            if (nm) W->m = nm;
            if (nmade) W->made = nmade;
            if (nhow) W->how = nhow;
            if (!nm || !nmade || !nhow) { seterr(err, errlen, WHO ": out of memory"); goto out; }
            W->cap = cap;
        }
        W->made[W->n] = 0;
        W->how[W->n] = 0;
        if (content) {
            if (put(content, dec, (size_t)m.dlen) != VG_OK) goto wfail;
            /* the unit: tried at each setting, compared whole */
            const size_t cap = (size_t)m.slen + 64 + (v2 ? (size_t)m.dlen + (size_t)m.dlen / 8 + 4096 : 0);
            free(again);
            again = malloc(cap);
            if (!again) { seterr(err, errlen, WHO ": out of memory"); goto out; }
            if (v2 && m.tn == 20)   /* (version 2) lzlib at lzip's levels (lzip writes version 1 members) */
                for (size_t k = 0; k < 10 && !W->made[W->n]; ++k)
                    if (lzlib_makes(dec, m.dlen, LEVELS[k][0], LEVELS[k][1], src, m.slen, again, cap)) {
                        W->made[W->n] = (int)K_LZLIB;
                        W->how[W->n] = (uint64_t)LEVELS[k][0] << 16 | (uint64_t)LEVELS[k][1];
                    }
            for (size_t k = 0; k < sizeof FBS / sizeof *FBS && !W->made[W->n]; ++k) {
                uint8_t props[5];
                size_t on = cap;
                if (lzma_sdk920_encode(dec, (size_t)m.dlen, m.dict, 3, 0, 2, FBS[k], 1, 1, 4, 1, props, again, &on) == 0 && on == m.slen && !memcmp(again, src, on)) {
                    W->made[W->n] = v2 ? (int)K_SDK : FBS[k];
                    W->how[W->n] = (uint64_t)FBS[k];
                }
            }
            if (v2 && !W->made[W->n]) {
                seterr(err, errlen, WHO ": member %zu's stream is made by neither lzlib at lzip's levels nor the LZMA SDK 9.20 (version 2 keeps no stream as it is)", W->n);
                goto out;
            }
            unsigned char h[6], t[20];
            if (rd(c, at, h, 6) != VG_OK || rd(c, at + 6 + m.slen, t, m.tn) != VG_OK || record->write(record->ctx, h, 6) != VG_OK
                || (!W->made[W->n] && put(record, src, (size_t)m.slen) != VG_OK) || record->write(record->ctx, t, m.tn) != VG_OK) goto wfail;
        }
        W->m[W->n++] = m;
        W->content += m.dlen;
        at += 6 + m.slen + m.tn;
    }
    if (!W->n) { seterr(err, errlen, WHO ": not an lzip file"); goto out; }
    W->end = at;
    if (record && at < c->size) {
        unsigned char b[4096];
        for (uint64_t p = at; p < c->size;) {
            const size_t k = c->size - p < sizeof b ? (size_t)(c->size - p) : sizeof b;
            if (rd(c, p, b, k) != VG_OK || record->write(record->ctx, b, k) != VG_OK) goto wfail;
            p += k;
        }
    }
    rc = VG_OK;
    goto out;
wfail:
    seterr(err, errlen, WHO ": a reader or writer failed");
out:
    free(dec); free(src); free(again);
    if (rc != VG_OK) { free(W->m); free(W->made); free(W->how); memset(W, 0, sizeof *W); }
    return rc;
}

static int lzip_recognise(const vg_reader *c)
{
    unsigned char h[6];
    return c->size >= 18 && rd(c, 0, h, 6) == VG_OK && !memcmp(h, "LZIP", 4) && h[4] <= 1 && dict_of(h[5]) != 0;
}

static int lzip_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    walk W;
    if (walk_file(c, &W, NULL, NULL, 0, err, errlen) != VG_OK) return VG_ERR;
    vg_extent x = { 0, W.content };
    vg_member m = { "data", W.content, VG_FILE, VG_IN_CONTENT, NULL, W.content ? 1 : 0, &x };
    free(W.m); free(W.made); free(W.how);
    const int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

typedef struct counting { vg_writer *w; uint64_t n; } counting;
static int counting_write(void *ctx, const void *buf, size_t n) { counting *c = ctx; c->n += n; return c->w->write(c->w->ctx, buf, n); }

static int lzip_decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, int v2, char *err, size_t errlen)
{
    walk W;
    counting rc = { record, 0 };
    vg_writer rw = { &rc, counting_write };
    if (walk_file(c, &W, content, &rw, v2, err, errlen) != VG_OK) return VG_ERR;
    unsigned char *ix = malloc(W.n * IDX + TRAILER);
    int ok = ix != NULL;
    if (ok) {
        for (size_t i = 0; i < W.n; ++i) {
            wr64(ix + i * IDX, W.m[i].slen);
            wr64(ix + i * IDX + 8, W.m[i].dlen);
            wr64(ix + i * IDX + 16, v2 ? (uint64_t)W.made[i] : W.made[i] ? 1 : 0);
            wr64(ix + i * IDX + 24, v2 ? W.how[i] : (uint64_t)W.made[i]);
        }
        unsigned char *t = ix + W.n * IDX;
        memcpy(t, v2 ? MAGIC2 : MAGIC, 8);
        wr64(t + 8, c->size);
        wr64(t + 16, W.content);
        wr64(t + 24, W.n);
        wr64(t + 32, rc.n);
        ok = record->write(record->ctx, ix, W.n * IDX + TRAILER) == VG_OK;
    }
    free(ix); free(W.m); free(W.made); free(W.how);
    if (!ok) { seterr(err, errlen, WHO ": a writer failed or out of memory"); return VG_ERR; }
    return VG_OK;
}
static int lzip_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return lzip_decode_v(c, content, record, 0, err, errlen); }
static int lzip_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return lzip_decode_v(c, content, record, 1, err, errlen); }

/* the encoder: the file made whole in memory (members of at most LZIP_MAX bytes each way) */
typedef struct lenc { unsigned char *f; uint64_t n; } lenc;

static lenc *make(const vg_reader *content, const vg_reader *record, int v2, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, v2 ? MAGIC2 : MAGIC, 8) != 0) {
        seterr(err, errlen, WHO ": not an LZIP/%d record", v2 ? 2 : 1);
        return NULL;
    }
    const uint64_t size = le64(t + 8), csize = le64(t + 16), n = le64(t + 24), where = le64(t + 32);
    if (csize != content->size || !n || n > LZIP_MEMBERS || size > 2ull * LZIP_MAX * LZIP_MEMBERS || where > record->size - TRAILER
        || record->size - TRAILER - where != n * IDX || size > (uint64_t)LZIP_MAX * 4) {
        seterr(err, errlen, WHO ": the record's trailer does not fit its content");
        return NULL;
    }
    lenc *e = calloc(1, sizeof *e);
    unsigned char *ix = malloc((size_t)n * IDX), *dec = NULL;
    if (e) e->f = malloc(size ? (size_t)size : 1);
    if (!e || !e->f || !ix) goto oom;
    e->n = size;
    if (rd(record, where, ix, (size_t)n * IDX) != VG_OK) goto bad;
    uint64_t o = 0, r = 0, d = 0;
    for (uint64_t i = 0; i < n; ++i) {
        const uint64_t slen = le64(ix + i * IDX), dlen = le64(ix + i * IDX + 8), kind = le64(ix + i * IDX + 16), fb = le64(ix + i * IDX + 24);
        if (slen > size || 18 > size - o || slen > size - o - 18 || dlen > csize - d || kind > (v2 ? 2u : 1u) || (v2 && kind == 0) || dlen > LZIP_MAX) goto bad;
        if (rd(record, r, e->f + o, 6) != VG_OK || e->f[o + 4] > 1) goto bad;
        const unsigned tn = trailer_of(e->f[o + 4]);
        if (tn > size - o - 6 - slen) goto bad;
        const uint32_t dict = dict_of(e->f[o + 5]);
        r += 6; o += 6;
        if (kind == 0) {
            if (rd(record, r, e->f + o, (size_t)slen) != VG_OK) goto bad;
            r += slen;
        } else {
            free(dec);
            dec = malloc(dlen ? (size_t)dlen : 1);
            if (!dec) goto oom;
            if (rd(content, d, dec, (size_t)dlen) != VG_OK || !dict) goto bad;
            uint8_t props[5];
            size_t on = (size_t)slen;
            if (kind == K_LZLIB) {
                /* (version 2) lzlib's member: its stream between its header and trailer */
                const int ld = (int)(fb >> 16), lm = (int)(fb & 0xFFFF);
                const size_t cap = (size_t)slen + 26 + (size_t)dlen / 8 + 4096;
                unsigned char *mb = (fb >> 16) <= (1u << 29) ? malloc(cap) : NULL;
                size_t mn = cap;
                if (!mb || lzlibenc_member(dec, (size_t)dlen, ld, lm, mb, &mn) != 0 || mn != slen + 26) {
                    free(mb);
                    seterr(err, errlen, WHO ": a member's stream is not made again");
                    goto fail;
                }
                memcpy(e->f + o, mb + 6, (size_t)slen);
                free(mb);
            } else if (lzma_sdk920_encode(dec, (size_t)dlen, dict, 3, 0, 2, (int)fb, 1, 1, 4, 1, props, e->f + o, &on) != 0 || on != slen) {
                seterr(err, errlen, WHO ": a member's stream is not made again");
                goto fail;
            }
        }
        o += slen;
        d += dlen;
        if (rd(record, r, e->f + o, tn) != VG_OK) goto bad;
        r += tn; o += tn;
    }
    if (d != csize || where - r != size - o || rd(record, r, e->f + o, (size_t)(size - o)) != VG_OK) goto bad;
    free(ix); free(dec);
    return e;
oom:
    seterr(err, errlen, WHO ": out of memory");
    goto fail;
bad:
    seterr(err, errlen, WHO ": the record does not fit its content");
fail:
    free(ix); free(dec);
    if (e) free(e->f);
    free(e);
    return NULL;
}

static uint64_t lzip_encoded_size_v(const vg_reader *content, const vg_reader *record, int v2, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, v2 ? MAGIC2 : MAGIC, 8) != 0 || le64(t + 16) != content->size) {
        seterr(err, errlen, WHO ": not an LZIP/%d record of this content", v2 ? 2 : 1);
        return UINT64_MAX;
    }
    return le64(t + 8);
}
static uint64_t lzip_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return lzip_encoded_size_v(content, record, 0, err, errlen); }
static uint64_t lzip_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return lzip_encoded_size_v(content, record, 1, err, errlen); }

static void *lzip_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return make(content, record, 0, err, errlen); }
static void *lzip_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return make(content, record, 1, err, errlen); }

/* record_kept (vgplugin.h): a version 2 record keeps nothing (every stream is made: kinds 1 and 2; the rest is layout) */
static uint64_t lzip_record_kept2(const vg_reader *record)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC2, 8) != 0) return UINT64_MAX;
    const uint64_t n = le64(t + 24), where = le64(t + 32);
    if (!n || n > LZIP_MEMBERS || where > record->size - TRAILER || record->size - TRAILER - where != n * IDX) return UINT64_MAX;
    uint64_t kept = 0;
    for (uint64_t i = 0; i < n; ++i) {
        unsigned char x[IDX];
        if (rd(record, where + i * IDX, x, IDX) != VG_OK) return UINT64_MAX;
        const uint64_t kind = le64(x + 16);
        if (kind == 0) kept += le64(x);
        else if (kind > 2) return UINT64_MAX;
    }
    return kept;
}

static int lzip_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    lenc *e = encoder;
    if (at > e->n || n > e->n - at) { seterr(err, errlen, WHO ": a read past the file's end"); return VG_ERR; }
    memcpy(buf, e->f + at, n);
    return VG_OK;
}

static void lzip_encoder_close(void *encoder)
{
    lenc *e = encoder;
    if (!e) return;
    free(e->f);
    free(e);
}

const vg_plugin vg_plugin_lzip = {
    VG_PLUGIN_ABI, "LZIP", 1,
    "lzip file (.lz): its decoded bytes as one file; each member's LZMA stream made again by the LZMA SDK 9.20's encoder "
    "with lzip's settings when it can, else kept as it is",
    lzip_recognise, lzip_list, lzip_decode, lzip_encoded_size, lzip_encoder_open, lzip_encode, lzip_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

const vg_plugin vg_plugin_lzip2 = {
    VG_PLUGIN_ABI, "LZIP", 2,
    "lzip file (.lz): its decoded bytes as one file; each member's LZMA stream made again by lzlib's encoder (lzip's) at "
    "lzip's levels, or by the LZMA SDK 9.20 with lzip's settings; a member neither makes refuses the file (no fallback)",
    lzip_recognise, lzip_list, lzip_decode2, lzip_encoded_size2, lzip_encoder_open2, lzip_encode, lzip_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = lzip_record_kept2
};
