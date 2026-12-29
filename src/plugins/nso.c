/* nso.c - the NSO format plugin, version 1 (vgplugin.h): a Nintendo Switch executable (an ExeFS's main, rtld, sdk and
 * subsdk*, as the NCA plugin's ExeFS PFS0 lists them), its three segments decoded. It reads no side inputs.
 *
 * THE FORMAT (little-endian; as Switchbrew's NSO page and hactool's nso.h describe it: hactool is ISC, Copyright (c) 2018
 * SciresM). A 0x100-byte HEADER: "NSO0", a version, 4 reserved bytes, the FLAGS (bits 0-2: text, rodata, data
 * compressed; bits 3-5: their hashes checked), then per segment (text at 0x10, rodata at 0x20, data at 0x30) its file
 * offset, memory offset and decompressed size (32-bit each; the 4 bytes after them: the module name's offset, its size,
 * the bss size), the module ID (0x40, 32 bytes), the three segments' sizes in the file (0x60), reserved bytes, the API
 * info and dynamic symbol ranges (0x88), and the SHA-256 of each segment's decompressed bytes (0xA0, 0xC0, 0xE0). The
 * module name (usually one zero byte at 0x100) and the segments follow. A compressed segment is one LZ4 block.
 *
 * CONTENT: the segments' decompressed bytes, back to back in the order they lie in the file. MEMBERS: "text", "rodata"
 * and "data" (a segment of no bytes: an empty member).
 *
 * RECORD: how each segment is made again: STORED (not compressed: its bytes are the content's), V194 (LZ4 1.9.4's
 * LZ4_compress_default makes the block exactly from its bytes: lz4x.h; the games' own code is compressed so), OPS (the
 * block's instructions without its literals, lztok.h: exact whatever made it; Nintendo's prebuilt rtld and some SDK
 * modules), or RAW (a block that does not decode to its stated size: its bytes kept, zeros as its content); every byte
 * outside the segments (the header, the module name) kept, except each segment hash that is the SHA-256 of its content
 * (made again; one that is not is kept).
 *   Layout: "VGNSO01\0", the file's and the content's sizes (64-bit), the hash flags (32-bit: bit k, hash k made again)
 *   and 4 zero bytes, then per segment in file order 40 bytes: its index (0 text, 1 rodata, 2 data), its kind (32-bit
 *   each), its file offset, its size in the file, its decompressed size and its payload's size (OPS: the ops; RAW: its
 *   bytes; 64-bit each); then the bytes outside the segments in file order (hashes made again as zeros), then the
 *   payloads in segment order.
 *
 * VERSION 2 (arc-smallclosed2, 12-29; NO FALLBACK, USER 12-28): every compressed segment is made again by an LZ4 compressor
 * here from its bytes alone, or the NSO is REFUSED: V194 as version 1 (its exact path, carried), or R131 (4): lz4 r131's
 * LZ4_compress_default as a 64-bit build runs it (lz4x.h: a 5-byte hash for both tables, the search ending 12 bytes before
 * the end), which made all 111 segments of the 37 Switch 19.0.0 system modules version 1 kept as ops (found by building
 * lz4 r131, 1.7.5, 1.8.3, 1.9.2 and 1.9.4, 32- and 64-bit, as oracles: r131 64-bit makes every one). No OPS, no RAW: a
 * block that does not decode, or that no compressor here makes, is refused (the file stays whole, as it was shipped).
 *   Layout NSO/2: version 1's with the magic "VGNSO02\0" and the kinds 0 (stored), 1 (V194), 4 (R131), each with no
 *   payload. record_kept: 0. Seeking: a segment is made whole (one LZ4 block, no restart points).
 */
#include "lz4x.h"
#include "lztok.h"
#include "sha256.h"
#include "vgsegplug.h"

#define WHO "nso"
static const char MAGIC[8] = { 'V', 'G', 'N', 'S', 'O', '0', '1', 0 };
static const char MAGIC2[8] = { 'V', 'G', 'N', 'S', 'O', '0', '2', 0 };
#define SEG_MAX (1ull << 30)
#define RHEAD 32u
#define RSEG 40u

enum { K_STORED = 0, K_V194 = 1, K_OPS = 2, K_RAW = 3, K_R131 = 4 };
static const char *const SEG_NAME[3] = { "text", "rodata", "data" };

static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void p64(unsigned char *p, uint64_t v) { p32(p, (uint32_t)v); p32(p + 4, (uint32_t)(v >> 32)); }

typedef struct seg { uint32_t idx, kind; uint64_t at, n, dn, pn; } seg;   /* pn: the payload's size in the record */

/* the three segments from the header, in file order: VG_OK, or VG_ERR with err */
static int segments(const unsigned char *h, uint64_t size, seg s[3], uint32_t *flags, char *err, size_t errlen)
{
    if (size < 0x100 || memcmp(h, "NSO0", 4) != 0) { seterr(err, errlen, "nso: not an NSO"); return VG_ERR; }
    *flags = le32(h + 12);
    for (uint32_t i = 0; i < 3; ++i) {
        seg x = { i, K_STORED, le32(h + 0x10 + 16 * i), le32(h + 0x60 + 4 * i), le32(h + 0x18 + 16 * i), 0 };
        if (!(*flags >> i & 1)) x.n = x.dn;   /* stored: its decompressed size is its size in the file */
        if (x.at < 0x100 || x.at > size || x.n > size - x.at || x.dn > SEG_MAX) { seterr(err, errlen, "nso: segment %u lies outside the file", i); return VG_ERR; }
        s[i] = x;
    }
    for (int a = 1; a < 3; ++a) for (int b = a; b > 0 && s[b].at < s[b - 1].at; --b) { seg t = s[b]; s[b] = s[b - 1]; s[b - 1] = t; }
    for (int i = 1; i < 3; ++i) if (s[i - 1].at + s[i - 1].n > s[i].at) { seterr(err, errlen, "nso: its segments overlap"); return VG_ERR; }
    return VG_OK;
}

static int read_segments(const vg_reader *c, seg s[3], uint32_t *flags, char *err, size_t errlen)
{
    unsigned char h[0x100];
    if (c->size < 0x100 || rd(c, 0, h, 0x100) != VG_OK) { seterr(err, errlen, "nso: shorter than its header"); return VG_ERR; }
    return segments(h, c->size, s, flags, err, errlen);
}

static int nso_recognise(const vg_reader *c)
{
    seg s[3];
    uint32_t f;
    return read_segments(c, s, &f, NULL, 0) == VG_OK;
}

static int nso_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    seg s[3];
    uint32_t f;
    if (read_segments(c, s, &f, err, errlen) != VG_OK) return VG_ERR;
    uint64_t cat[3], x = 0, dn[3];
    for (int i = 0; i < 3; ++i) { cat[s[i].idx] = x; dn[s[i].idx] = s[i].dn; x += s[i].dn; }
    static const int order[3] = { 2, 1, 0 };   /* "data" < "rodata" < "text" */
    for (int k = 0; k < 3; ++k) {
        int i = order[k];
        vg_extent e = { cat[i], dn[i] };
        vg_member m = { SEG_NAME[i], dn[i], VG_FILE, VG_IN_CONTENT, NULL, dn[i] ? 1u : 0u, dn[i] ? &e : NULL };
        int r = fn(user, &m);
        if (r == VG_STOP) return VG_OK;
        if (r != VG_OK) { seterr(err, errlen, "nso: listing stopped"); return VG_ERR; }
    }
    return VG_OK;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------- */

typedef struct nenc {
    const vg_reader *content, *record;
    uint64_t size, content_n;
    uint32_t hflags;
    seg s[3];
    uint64_t cat[3];                     /* each segment's place in the content (file order) */
    uint64_t gap_at, pay_at[3];          /* where the outside bytes and each payload are in the record */
    unsigned char *made[3];              /* a V194 or OPS segment's bytes, made when first read */
    unsigned char hash[3][32];
    int have_hash[3];
    char *err;
    size_t errlen;
    int v;                               /* the version whose record it is */
} nenc;

static void enc_free(nenc *e) { for (int i = 0; i < 3; ++i) free(e->made[i]); }

static int read_rec(nenc *e, const vg_reader *rec, int v, char *err, size_t errlen)
{
    memset(e, 0, sizeof *e);
    e->v = v;
    unsigned char h[RHEAD + 3 * RSEG];
    if (rec->size < sizeof h || rd(rec, 0, h, sizeof h) != VG_OK || memcmp(h, v == 2 ? MAGIC2 : MAGIC, 8) != 0 || le32(h + 28)) { seterr(err, errlen, "nso: not an NSO record"); return VG_ERR; }
    e->size = le64(h + 8); e->content_n = le64(h + 16); e->hflags = le32(h + 24);
    uint64_t inside = 0, cx = 0, end = 0x100;
    int seen = 0;
    for (int i = 0; i < 3; ++i) {
        const unsigned char *q = h + RHEAD + RSEG * i;
        seg x = { le32(q), le32(q + 4), le64(q + 8), le64(q + 16), le64(q + 24), le64(q + 32) };
        if (v == 2 ? (x.kind != K_STORED && x.kind != K_V194 && x.kind != K_R131) : x.kind > K_RAW) goto bad;
        if (x.kind == K_R131 && x.pn) goto bad;
        if (x.idx > 2 || (seen >> x.idx & 1) || x.at < end || x.at > e->size || x.n > e->size - x.at || x.dn > SEG_MAX ||
            (x.kind == K_STORED && (x.n != x.dn || x.pn)) || (x.kind == K_V194 && x.pn) || (x.kind == K_RAW && x.pn != x.n) || x.pn > rec->size) goto bad;
        seen |= 1 << x.idx;
        end = x.at + x.n;
        e->s[i] = x;
        e->cat[i] = cx;
        cx += x.dn; inside += x.n;
    }
    if (e->hflags > 7 || cx != e->content_n || e->size < 0x100) goto bad;
    e->gap_at = sizeof h;
    uint64_t at = e->gap_at + (e->size - inside);
    for (int i = 0; i < 3; ++i) { e->pay_at[i] = at; at += e->s[i].pn; }
    if (at != rec->size) goto bad;
    e->record = rec;
    return VG_OK;
bad:
    seterr(err, errlen, "nso: the record is broken");
    return VG_ERR;
}

/* segment i's file bytes, made (V194, OPS) and kept */
static int make_seg(nenc *e, int i)
{
    if (e->made[i]) return VG_OK;
    const seg *s = &e->s[i];
    unsigned char *dec = malloc(s->dn ? s->dn : 1), *out = NULL, *ops = NULL;
    int rc = VG_ERR;
    if (!dec || rd(e->content, e->cat[i], dec, (size_t)s->dn) != VG_OK) { seterr(e->err, e->errlen, "nso: the content does not read"); goto done; }
    if (s->kind == K_V194 || s->kind == K_R131) {
        size_t cap = LZ4X_BOUND(s->dn) + 64;
        lz4x *x = lz4x_new();
        out = malloc(cap);
        long m = !x || !out ? -1 : s->kind == K_V194 ? lz4x_v194(x, dec, (size_t)s->dn, 0, out, cap) : lz4x_r131_fast(x, dec, (size_t)s->dn, out, cap);
        lz4x_free(x);
        if (m < 0 || (uint64_t)m != s->n) { seterr(e->err, e->errlen, "nso: segment %u does not compress to its size", s->idx); goto done; }
    } else {
        ops = malloc(s->pn ? s->pn : 1);
        out = malloc(s->n ? s->n : 1);
        if (!ops || !out || rd(e->record, e->pay_at[i], ops, (size_t)s->pn) != VG_OK) { seterr(e->err, e->errlen, "nso: the record does not read"); goto done; }
        if (lzt_lz4_build(ops, (size_t)s->pn, dec, s->dn, out, (size_t)s->n) != 0) { seterr(e->err, e->errlen, "nso: segment %u's ops do not make it", s->idx); goto done; }
    }
    e->made[i] = out; out = NULL;
    rc = VG_OK;
done:
    free(dec); free(out); free(ops);
    return rc;
}

static int seg_hash(nenc *e, uint32_t idx, unsigned char out[32])
{
    if (!e->have_hash[idx]) {
        int i = 0;
        while (e->s[i].idx != idx) ++i;
        vg_sha256 h;
        vg_sha256_init(&h);
        unsigned char *b = malloc(1u << 20);
        if (!b) { seterr(e->err, e->errlen, "nso: out of memory"); return VG_ERR; }
        for (uint64_t a = 0; a < e->s[i].dn;) {
            size_t k = e->s[i].dn - a < (1u << 20) ? (size_t)(e->s[i].dn - a) : (1u << 20);
            if (rd(e->content, e->cat[i] + a, b, k) != VG_OK) { free(b); seterr(e->err, e->errlen, "nso: the content does not read"); return VG_ERR; }
            vg_sha256_update(&h, b, k);
            a += k;
        }
        free(b);
        vg_sha256_final(&h, e->hash[idx]);
        e->have_hash[idx] = 1;
    }
    memcpy(out, e->hash[idx], 32);
    return VG_OK;
}

static int enc_read(nenc *e, uint64_t at, unsigned char *buf, size_t n)
{
    if (at > e->size || n > e->size - at) { seterr(e->err, e->errlen, "nso: a read past the end"); return VG_ERR; }
    uint64_t gap_before = 0;   /* outside bytes before the piece being walked */
    uint64_t pos = 0;
    for (int i = 0; i <= 3 && n; ++i) {
        uint64_t g1 = i < 3 ? e->s[i].at : e->size;   /* the outside bytes [pos, g1), then segment i */
        if (at < g1) {
            size_t k = g1 - at < n ? (size_t)(g1 - at) : n;
            uint64_t go = gap_before + (at - pos);
            if (rd(e->record, e->gap_at + go, buf, k) != VG_OK) { seterr(e->err, e->errlen, "nso: the record does not read"); return VG_ERR; }
            for (uint32_t j = 0; j < 3; ++j)     /* hashes made again: they lie in the header (outside bytes) */
                if (e->hflags >> j & 1) {
                    uint64_t ha = 0xA0 + 32 * j;
                    if (ha + 32 > at && ha < at + k) {
                        unsigned char hh[32];
                        if (seg_hash(e, j, hh) != VG_OK) return VG_ERR;
                        for (uint64_t b = ha > at ? ha : at; b < ha + 32 && b < at + k; ++b) buf[b - at] = hh[b - ha];
                    }
                }
            buf += k; at += k; n -= k;
        }
        gap_before += g1 - pos;
        if (i == 3 || !n) break;
        const seg *s = &e->s[i];
        if (at < s->at + s->n) {
            size_t k = s->at + s->n - at < n ? (size_t)(s->at + s->n - at) : n;
            uint64_t o = at - s->at;
            int r = VG_OK;
            if (s->kind == K_STORED) r = rd(e->content, e->cat[i] + o, buf, k);
            else if (s->kind == K_RAW) r = rd(e->record, e->pay_at[i] + o, buf, k);
            else { if (make_seg(e, i) != VG_OK) return VG_ERR; memcpy(buf, e->made[i] + o, k); }
            if (r != VG_OK) { seterr(e->err, e->errlen, "nso: a segment's bytes do not read"); return VG_ERR; }
            buf += k; at += k; n -= k;
        }
        pos = s->at + s->n;
    }
    return VG_OK;
}

static uint64_t nso_encoded_size_v(const vg_reader *content, const vg_reader *record, int v, char *err, size_t errlen)
{
    nenc e;
    if (read_rec(&e, record, v, err, errlen) != VG_OK) return UINT64_MAX;
    if (content->size != e.content_n) { seterr(err, errlen, "nso: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)e.content_n); return UINT64_MAX; }
    return e.size;
}

static void *nso_encoder_open_v(const vg_reader *content, const vg_reader *record, int v, char *err, size_t errlen)
{
    nenc *e = malloc(sizeof *e);
    if (!e) { seterr(err, errlen, "nso: out of memory"); return NULL; }
    if (read_rec(e, record, v, err, errlen) != VG_OK) { free(e); return NULL; }
    if (content->size != e->content_n) { seterr(err, errlen, "nso: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)e->content_n); free(e); return NULL; }
    e->content = content;
    return e;
}

static uint64_t nso_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return nso_encoded_size_v(content, record, 1, err, errlen); }
static void *nso_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return nso_encoder_open_v(content, record, 1, err, errlen); }
static uint64_t nso2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return nso_encoded_size_v(content, record, 2, err, errlen); }
static void *nso2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return nso_encoder_open_v(content, record, 2, err, errlen); }

static int nso_encode(void *enc, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    nenc *e = enc;
    e->err = err; e->errlen = errlen;
    return enc_read(e, at, buf, n);
}

static void nso_encoder_close(void *enc)
{
    if (!enc) return;
    enc_free(enc);
    free(enc);
}

/* ---- decode ------------------------------------------------------------------------------------------------------ */

typedef struct mem { const unsigned char *p; } mem;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((const mem *)ctx)->p + at, n); return VG_OK; }
typedef struct grow { unsigned char *p; size_t n, cap; } grow;
static int grow_put(grow *g, const void *b, size_t n)
{
    if (g->n + n > g->cap) {
        size_t c = g->cap ? g->cap : 4096;
        while (c < g->n + n) c *= 2;
        unsigned char *q = realloc(g->p, c);
        if (!q) return VG_ERR;
        g->p = q; g->cap = c;
    }
    if (n) memcpy(g->p + g->n, b, n);
    g->n += n;
    return VG_OK;
}

static int nso_decode_v(const vg_reader *c, int v, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    seg s[3];
    uint32_t flags;
    if (read_segments(c, s, &flags, err, errlen) != VG_OK) return VG_ERR;
    if (c->size > SEG_MAX) { seterr(err, errlen, "nso: larger than %llu bytes", SEG_MAX); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *file = malloc(c->size), *dec[3] = { NULL, NULL, NULL };
    grow cont = { 0 }, gap = { 0 }, pay[3] = { { 0 } }, rec = { 0 };
    lz4x *x = lz4x_new();
    nenc e;
    memset(&e, 0, sizeof e);
    if (!file || !x) goto oom;
    if (rd(c, 0, file, (size_t)c->size) != VG_OK) { seterr(err, errlen, "nso: the file does not read"); goto done; }
    for (int i = 0; i < 3; ++i) {
        seg *q = &s[i];
        if (!(dec[i] = malloc(q->dn ? q->dn : 1))) goto oom;
        const unsigned char *src = file + q->at;
        if (!(flags >> q->idx & 1) && q->n == q->dn) { q->kind = K_STORED; memcpy(dec[i], src, (size_t)q->dn); continue; }
        long got = lz4x_block_decode(src, (size_t)q->n, dec[i], (size_t)q->dn, 0);
        if ((got < 0 || (uint64_t)got != q->dn) && v == 2) { seterr(err, errlen, "nso: segment %u is not an LZ4 block of its stated size (refused)", q->idx); goto done; }
        if (got < 0 || (uint64_t)got != q->dn) {   /* not a block of its stated size: kept whole, zeros as its content */
            q->kind = K_RAW; q->pn = q->n;
            memset(dec[i], 0, (size_t)q->dn);
            if (grow_put(&pay[i], src, (size_t)q->n) != VG_OK) goto oom;
            continue;
        }
        size_t cap = LZ4X_BOUND(q->dn) + 64;
        unsigned char *o = malloc(cap);
        if (!o) goto oom;
        long m = lz4x_v194(x, dec[i], (size_t)q->dn, 0, o, cap);
        int same = m >= 0 && (uint64_t)m == q->n && memcmp(o, src, (size_t)q->n) == 0;
        free(o);
        if (same) { q->kind = K_V194; continue; }
        if (v == 2) {
            unsigned char *o2 = malloc(cap);
            if (!o2) goto oom;
            long m2 = lz4x_r131_fast(x, dec[i], (size_t)q->dn, o2, cap);
            int same2 = m2 >= 0 && (uint64_t)m2 == q->n && memcmp(o2, src, (size_t)q->n) == 0;
            free(o2);
            if (same2) { q->kind = K_R131; continue; }
            seterr(err, errlen, "nso: segment %u: no LZ4 compressor here makes its block (a plugin gap)", q->idx);
            goto done;
        }
        size_t on = 0, used = 0;
        uint64_t made = 0;
        unsigned char *ops = malloc(q->n ? q->n : 1), *d2 = malloc(q->dn ? q->dn : 1);
        char e2[128];
        int ok = ops && d2 && lzt_lz4_split(src, (size_t)q->n, d2, 0, q->dn, ops, &on, &made, &used, e2, sizeof e2) == 0 && made == q->dn && used == q->n;
        free(d2);
        if (ok) { q->kind = K_OPS; q->pn = on; ok = grow_put(&pay[i], ops, on) == VG_OK; free(ops); if (!ok) goto oom; continue; }
        free(ops);
        q->kind = K_RAW; q->pn = q->n;
        memset(dec[i], 0, (size_t)q->dn);
        if (grow_put(&pay[i], src, (size_t)q->n) != VG_OK) goto oom;
    }
    /* content, the outside bytes, the hashes that are their segments' */
    for (int i = 0; i < 3; ++i) if (grow_put(&cont, dec[i], (size_t)s[i].dn) != VG_OK) goto oom;
    uint32_t hflags = 0;
    unsigned char *hdr = file;
    for (int i = 0; i < 3; ++i) {
        unsigned char h[32];
        vg_sha256_of(dec[i], (size_t)s[i].dn, h);
        if (s[i].kind != K_RAW && memcmp(h, hdr + 0xA0 + 32 * s[i].idx, 32) == 0) hflags |= 1u << s[i].idx;
    }
    uint64_t pos = 0;
    for (int i = 0; i <= 3; ++i) {
        uint64_t g1 = i < 3 ? s[i].at : c->size;
        size_t from = gap.n;
        if (grow_put(&gap, file + pos, (size_t)(g1 - pos)) != VG_OK) goto oom;
        for (uint32_t j = 0; j < 3; ++j)
            if (hflags >> j & 1)
                for (uint64_t b = 0xA0 + 32 * j; b < 0xC0 + 32 * j; ++b) if (b >= pos && b < g1) gap.p[from + (b - pos)] = 0;
        if (i < 3) pos = s[i].at + s[i].n;
    }
    unsigned char h[RHEAD + 3 * RSEG];
    memset(h, 0, sizeof h);
    memcpy(h, v == 2 ? MAGIC2 : MAGIC, 8);
    p64(h + 8, c->size); p64(h + 16, cont.n); p32(h + 24, hflags);
    for (int i = 0; i < 3; ++i) {
        unsigned char *q = h + RHEAD + RSEG * i;
        p32(q, s[i].idx); p32(q + 4, s[i].kind); p64(q + 8, s[i].at); p64(q + 16, s[i].n); p64(q + 24, s[i].dn); p64(q + 32, s[i].pn);
    }
    if (grow_put(&rec, h, sizeof h) != VG_OK || grow_put(&rec, gap.p, gap.n) != VG_OK) goto oom;
    for (int i = 0; i < 3; ++i) if (grow_put(&rec, pay[i].p, pay[i].n) != VG_OK) goto oom;
    /* the record, read back as the encoder reads it, makes the whole NSO again */
    {
        mem cm = { cont.p }, rm = { rec.p };
        vg_reader cr = { &cm, cont.n, mem_read }, rr = { &rm, rec.n, mem_read };
        if (read_rec(&e, &rr, v, err, errlen) != VG_OK) goto done;
        e.content = &cr;
        e.err = err; e.errlen = errlen;
        unsigned char *o = malloc(c->size ? c->size : 1);
        if (!o) goto oom;
        int same = enc_read(&e, 0, o, (size_t)c->size) == VG_OK && memcmp(o, file, (size_t)c->size) == 0;
        free(o);
        if (!same) { seterr(err, errlen, "nso: the record does not make the NSO again"); goto done; }
    }
    if (content->write(content->ctx, cont.p, cont.n) != VG_OK || record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "nso: a writer refused"); goto done; }
    rc = VG_OK;
    goto done;
oom:
    seterr(err, errlen, "nso: out of memory");
done:
    enc_free(&e);
    lz4x_free(x);
    free(file);
    for (int i = 0; i < 3; ++i) { free(dec[i]); free(pay[i].p); }
    free(cont.p); free(gap.p); free(rec.p);
    return rc;
}

static int nso_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return nso_decode_v(c, 1, content, record, err, errlen); }
static int nso2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return nso_decode_v(c, 2, content, record, err, errlen); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t nso_record_kept(const vg_reader *record);
static uint64_t nso2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_nso = {
    VG_PLUGIN_ABI, "NSO", 1,
    "Nintendo Switch NSO executable (ExeFS main, rtld, sdk, subsdk): its text, rodata and data segments decoded, each LZ4 "
    "block made again by LZ4 1.9.4's default compressor or from its ops; the segment hashes made again",
    nso_recognise, nso_list, nso_decode, nso_encoded_size, nso_encoder_open, nso_encode, nso_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = nso_record_kept
};

/* ---- record_kept (vgplugin.h): a segment LZ4 1.9.4 makes (V194) or stored is exact; an OPS segment's instructions and a
 * RAW segment's bytes (a block that does not decode) are kept; the bytes outside the segments are layout ---- */
static uint64_t nso_record_kept(const vg_reader *record)
{
    char err[160];
    nenc *e = malloc(sizeof *e);
    if (!e) return UINT64_MAX;
    if (read_rec(e, record, 1, err, sizeof err) != VG_OK) { free(e); return UINT64_MAX; }
    uint64_t kept = 0;
    for (unsigned i = 0; i < 3; ++i) if (e->s[i].kind == K_OPS || e->s[i].kind == K_RAW) kept += e->s[i].pn;
    enc_free(e);
    free(e);
    return kept;
}

/* ---- version 2 (arc-smallclosed2) ---- */
const vg_plugin vg_plugin_nso2 = {
    VG_PLUGIN_ABI, "NSO", 2,
    "Nintendo Switch NSO executable: its text, rodata and data segments decoded, each LZ4 block made again by LZ4 1.9.4's "
    "or r131's default compressor (any other refused); the segment hashes made again",
    nso_recognise, nso_list, nso2_decode, nso2_encoded_size, nso2_encoder_open, nso_encode, nso_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = nso2_record_kept
};

/* record_kept: an NSO/2 record keeps nothing (its kinds are stored, V194 and R131 only) */
static uint64_t nso2_record_kept(const vg_reader *record)
{
    char err[160];
    nenc *e = malloc(sizeof *e);
    if (!e) return UINT64_MAX;
    const int ok = read_rec(e, record, 2, err, sizeof err) == VG_OK;
    if (ok) enc_free(e);
    free(e);
    return ok ? 0 : UINT64_MAX;
}
