/* cso.c - the CSO format plugin, version 1 (vgplugin.h): compressed ISO images of the PSP and PS2 scene, CISO (".cso":
 * versions 0 and 1, deflate blocks; version 2, maxcso's, deflate or LZ4 blocks) and ZISO (".zso": LZ4 blocks). The
 * content is the ISO image, one member "image.iso" (the ISO9660 plugin's). It reads no side inputs.
 *
 * THE FORMAT (little-endian). A 24-byte header: "CISO" or "ZISO", the header's size, the image's size (64 bits), the
 * block size, the version, the index alignment (a shift), 2 reserved bytes. Then the INDEX at 24: one 32-bit entry per
 * block and one more; an entry's low 31 bits shifted left by the alignment are where its block's bytes begin, the next
 * entry's where they end (the SLOT: the block's bytes, then any alignment padding). Bit 31: in CISO 0 and 1 the block
 * is stored as it is; in CISO 2 it is LZ4; in ZISO it is stored. A block that is not stored is raw deflate (CISO 0, 1;
 * CISO 2 when its slot is smaller than a block) or a raw LZ4 block (ZISO; CISO 2 with bit 31); a CISO 2 block whose
 * slot holds a whole block or more is stored. Every block decodes to the block size, the last to what the image has left.
 *
 * RECORD. Every byte outside the blocks' slots (the header, the index, anything between) is kept as it is: SPANS. A
 * block's bytes are made again: stored blocks from the content; deflate blocks by the system zlib at the SETTING decode
 * finds (level 9 to 1, memLevel 8 or 9, the default strategy, a 32 KiB window, one call to deflate with Z_FINISH, as
 * ciso and its kin call it; its known-answer check is in the record); LZ4 blocks by lz4x.h's encoders (lz4 1.9.4 at
 * levels 12, 10, 11 and its fast one, lz4 r131's HC at 3 to 16). Decode keeps every candidate setting that made every
 * block so far (a block they all fail is a fallback and does not narrow them) and records the first one left. The padding after a block's bytes in its slot is zeros; any other byte there is an EXCEPTION kept in the
 * record. A block no setting makes again is a FALLBACK: its bytes in the record (maxcso's zopfli and 7-zip deflate are
 * such). A CRC-32 of every 64 blocks' made bytes is kept: an encoder gives no byte of a group it has not checked.
 *
 * RECORD LAYOUT: span bytes, then blobs (fallback blocks and exceptions, as decode met them), the INDEX (varints: the
 * container size, the zlib setting (level, memLevel; 0 0: none) and its check, the LZ4 setting (engine 0 none, 1 lz4
 * 1.9.4, 2 r131; level), the spans (offset, length), the blobs (kind 0 block: block number delta, length; kind 1
 * exception: offset delta from the last exception's end, length), the group CRCs), and a 24-byte trailer "VGCSOR01",
 * the index's offset and length. The encoder reads the header and index from the spans with the code list uses, and
 * checks the spans are what the slots leave.
 *
 * Bounds: block sizes 512 B to 256 KiB (a power of two), at most 2^26 blocks, an alignment of at most 16, an image of at
 * most 1 TiB; slots in order, inside the file, past the index.
 */
#include "lz4x.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HDR 24u
#define MAX_BLOCKS (1u << 26)
#define GROUP 64u
#define TRAILER 24u
static const unsigned char TRAILER_MAGIC[8] = { 'V', 'G', 'C', 'S', 'O', 'R', '0', '1' };

enum { K_STORED = 0, K_DEFLATE = 1, K_LZ4 = 2 };
enum { E_NONE = 0, E_V194 = 1, E_R131 = 2 };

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

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the container's structure ------------------------------------------------------------------------------------ */

typedef struct slot { uint64_t at, n; uint32_t dec; uint8_t kind; } slot;
typedef struct span { uint64_t at, n; } span;
typedef struct cso {
    int ziso;
    uint32_t bs, nblocks, ver, align;
    uint64_t total, size;
    slot *b;
} cso;

static int cso_parse(const vg_reader *r, cso *c, char *err, size_t errlen)
{
    memset(c, 0, sizeof *c);
    unsigned char h[HDR];
    if (rd(r, 0, h, HDR) || (memcmp(h, "CISO", 4) != 0 && memcmp(h, "ZISO", 4) != 0)) { seterr(err, errlen, "CSO: no CISO or ZISO header"); return VG_ERR; }
    c->ziso = h[0] == 'Z';
    c->size = r->size;
    c->total = le64(h + 8);
    c->bs = le32(h + 16);
    c->ver = h[20];
    c->align = h[21];
    if (c->bs < 512 || c->bs > (256u << 10) || (c->bs & (c->bs - 1)) || c->align > 16 || c->total > (1ull << 40) || c->ver > 2) {
        seterr(err, errlen, "CSO: block size %u, alignment %u, version %u", c->bs, c->align, c->ver);
        return VG_ERR;
    }
    const uint64_t nb = (c->total + c->bs - 1) / c->bs;
    if (nb > MAX_BLOCKS || HDR + (nb + 1) * 4 > r->size) { seterr(err, errlen, "CSO: the index does not fit"); return VG_ERR; }
    c->nblocks = (uint32_t)nb;
    c->b = calloc(nb ? nb : 1, sizeof *c->b);
    if (!c->b) { seterr(err, errlen, "CSO: out of memory"); return VG_ERR; }
    unsigned char buf[4096];
    uint32_t prev = 0;
    uint64_t prev_end = HDR + (nb + 1) * 4;
    for (uint64_t i = 0; i <= nb; ++i) {
        if (i % 1024 == 0) {
            const uint64_t k = nb + 1 - i < 1024 ? nb + 1 - i : 1024;
            if (rd(r, HDR + i * 4, buf, (size_t)k * 4)) { free(c->b); c->b = NULL; seterr(err, errlen, "CSO: the index does not read"); return VG_ERR; }
        }
        const uint32_t e = le32(buf + (i % 1024) * 4);
        if (i) {
            slot *s = &c->b[i - 1];
            s->at = (uint64_t)(prev & 0x7FFFFFFFu) << c->align;
            const uint64_t end = (uint64_t)(e & 0x7FFFFFFFu) << c->align;
            s->dec = (uint32_t)(c->total - (i - 1) * c->bs < c->bs ? c->total - (i - 1) * c->bs : c->bs);
            if (s->at < prev_end || end < s->at || end > r->size) { free(c->b); c->b = NULL; seterr(err, errlen, "CSO: block %llu's slot is out of order or past the file", (unsigned long long)(i - 1)); return VG_ERR; }
            s->n = end - s->at;
            const int hi = (prev >> 31) & 1;
            if (c->ziso) s->kind = hi ? K_STORED : K_LZ4;
            else if (c->ver == 2) s->kind = hi ? K_LZ4 : s->n >= c->bs ? K_STORED : K_DEFLATE;
            else s->kind = hi ? K_STORED : K_DEFLATE;
            if (s->kind == K_STORED && s->n < s->dec) { free(c->b); c->b = NULL; seterr(err, errlen, "CSO: stored block %llu is short", (unsigned long long)(i - 1)); return VG_ERR; }
            prev_end = end;
        }
        prev = e;
    }
    return VG_OK;
}

/* the spans: what the slots leave */
static int spans_of(const cso *c, span **out, size_t *n)
{
    span *s = malloc(sizeof *s * ((size_t)c->nblocks + 2));
    if (!s) return -1;
    size_t k = 0;
    uint64_t pos = 0;
    for (uint32_t i = 0; i < c->nblocks; ++i) {
        if (!c->b[i].n) continue;
        if (c->b[i].at > pos) { s[k].at = pos; s[k].n = c->b[i].at - pos; k++; }
        pos = c->b[i].at + c->b[i].n;
    }
    if (pos < c->size) { s[k].at = pos; s[k].n = c->size - pos; k++; }
    *out = s;
    *n = k;
    return 0;
}

static int cso_recognise(const vg_reader *r)
{
    unsigned char h[HDR];
    if (r->size < HDR + 8 || rd(r, 0, h, HDR)) return 0;
    if (memcmp(h, "CISO", 4) != 0 && memcmp(h, "ZISO", 4) != 0) return 0;
    const uint32_t bs = le32(h + 16);
    return bs >= 512 && bs <= (256u << 10) && !(bs & (bs - 1)) && h[20] <= 2 && h[21] <= 16;
}

static int cso_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    cso c;
    if (cso_parse(r, &c, err, errlen)) return VG_ERR;
    vg_extent x = { 0, c.total };
    vg_member m = { "image.iso", c.total, VG_FILE, VG_IN_CONTENT, NULL, c.total ? 1 : 0, &x };
    (void)fn(user, &m);
    free(c.b);
    return VG_OK;
}

/* ---- the codecs --------------------------------------------------------------------------------------------------- */

typedef struct zset { int level, memlevel; } zset;
typedef struct lset { int engine, level; } lset;

typedef struct codec { z_stream zd, zi; int zd_ok, zi_ok; zset zs; lz4x *lz; } codec;

static int codec_init(codec *k)
{
    memset(k, 0, sizeof *k);
    if (inflateInit2(&k->zi, -MAX_WBITS) != Z_OK) return -1;
    k->zi_ok = 1;
    k->lz = lz4x_new();
    return k->lz ? 0 : -1;
}
static void codec_free(codec *k)
{
    if (k->zd_ok) deflateEnd(&k->zd);
    if (k->zi_ok) inflateEnd(&k->zi);
    if (k->lz) lz4x_free(k->lz);
    memset(k, 0, sizeof *k);
}

static uint32_t z_enc(codec *k, zset s, const uint8_t *src, uint32_t n, uint8_t *dst, uint32_t cap)
{
    if (!k->zd_ok || k->zs.level != s.level || k->zs.memlevel != s.memlevel) {
        if (k->zd_ok) deflateEnd(&k->zd);
        k->zd_ok = 0;
        memset(&k->zd, 0, sizeof k->zd);
        if (deflateInit2(&k->zd, s.level, Z_DEFLATED, -MAX_WBITS, s.memlevel, Z_DEFAULT_STRATEGY) != Z_OK) return 0;
        k->zd_ok = 1;
        k->zs = s;
    } else if (deflateReset(&k->zd) != Z_OK) return 0;
    k->zd.next_in = (Bytef *)src;
    k->zd.avail_in = n;
    k->zd.next_out = dst;
    k->zd.avail_out = cap;
    return deflate(&k->zd, Z_FINISH) == Z_STREAM_END ? (uint32_t)k->zd.total_out : 0;
}

/* a deflate stream at the start of src[0, n) decoded to exactly out bytes: the stream's length, 0 when it does not */
static uint32_t z_dec(codec *k, const uint8_t *src, uint32_t n, uint8_t *dst, uint32_t out)
{
    if (inflateReset(&k->zi) != Z_OK) return 0;
    k->zi.next_in = (Bytef *)src;
    k->zi.avail_in = n;
    k->zi.next_out = dst;
    k->zi.avail_out = out;
    const int zr = inflate(&k->zi, Z_FINISH);
    return zr == Z_STREAM_END && k->zi.total_out == out ? (uint32_t)k->zi.total_in : 0;
}

static uint32_t l_enc(codec *k, lset s, const uint8_t *src, uint32_t n, uint8_t *dst, size_t cap)
{
    if (s.engine == E_V194) { const long r = lz4x_v194(k->lz, src, n, s.level, dst, cap); return r > 0 ? (uint32_t)r : 0; }
    if (s.engine == E_R131) return (uint32_t)lz4x_r131_hc(k->lz, src, n, s.level, dst, cap);
    return 0;
}

/* a raw LZ4 block in src[0, n), perhaps followed by zero padding: the block's length, 0 when none decodes to out bytes */
static uint32_t l_dec(const uint8_t *src, uint32_t n, uint8_t *dst, uint32_t out)
{
    uint32_t m = n;
    for (int tries = 0; tries < 64 && m; ++tries) {
        if (lz4x_block_decode(src, m, dst, out, 0) == (long)out) return m;
        if (src[m - 1] != 0) return 0;
        m--;
    }
    return 0;
}

static const zset ZSETS[] = { { 9, 8 }, { 6, 8 }, { 1, 8 }, { 9, 9 }, { 2, 8 }, { 3, 8 }, { 4, 8 }, { 5, 8 }, { 7, 8 }, { 8, 8 },
                              { 1, 9 }, { 2, 9 }, { 3, 9 }, { 4, 9 }, { 5, 9 }, { 6, 9 }, { 7, 9 }, { 8, 9 } };
static const lset LSETS[] = { { E_V194, 12 }, { E_V194, 10 }, { E_V194, 11 }, { E_V194, 0 }, { E_R131, 9 }, { E_R131, 16 },
                              { E_R131, 12 }, { E_R131, 3 }, { E_R131, 4 }, { E_R131, 5 }, { E_R131, 6 }, { E_R131, 7 },
                              { E_R131, 8 }, { E_R131, 10 }, { E_R131, 11 }, { E_R131, 13 }, { E_R131, 14 }, { E_R131, 15 } };

/* ---- varints ------------------------------------------------------------------------------------------------------ */

typedef struct obuf { uint8_t *p; size_t n, cap; int bad; } obuf;
static void ob_put(obuf *o, const void *p, size_t n)
{
    if (o->bad) return;
    if (o->n + n > o->cap) {
        size_t c = o->cap ? o->cap * 2 : 4096;
        while (c < o->n + n) c *= 2;
        uint8_t *q = realloc(o->p, c);
        if (!q) { o->bad = 1; return; }
        o->p = q; o->cap = c;
    }
    memcpy(o->p + o->n, p, n);
    o->n += n;
}
static void ob_v(obuf *o, uint64_t v) { uint8_t b[10]; size_t n = 0; do { b[n] = (uint8_t)(v & 0x7f); v >>= 7; if (v) b[n] |= 0x80; n++; } while (v); ob_put(o, b, n); }
static void ob_u32(obuf *o, uint32_t v) { uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) }; ob_put(o, b, 4); }
typedef struct ibuf { const uint8_t *p; size_t n, at; int bad; } ibuf;
static uint64_t ib_v(ibuf *b)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (b->at >= b->n) { b->bad = 1; return 0; }
        const uint8_t x = b->p[b->at++];
        v |= (uint64_t)(x & 0x7f) << s;
        if (!(x & 0x80)) return v;
    }
    b->bad = 1;
    return 0;
}
static uint32_t ib_u32(ibuf *b) { if (b->at > b->n || b->n - b->at < 4) { b->bad = 1; return 0; } const uint32_t v = le32(b->p + b->at); b->at += 4; return v; }

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct blob { uint8_t kind; uint64_t key, n; } blob;
typedef struct dstate {
    vg_writer *record;
    blob *b;
    size_t nb, cap;
    uint64_t rec_at;
} dstate;

static int add_blob(dstate *d, uint8_t kind, uint64_t key, const uint8_t *p, uint64_t n)
{
    if (d->nb == d->cap) {
        const size_t c = d->cap ? d->cap * 2 : 256;
        blob *q = realloc(d->b, c * sizeof *q);
        if (!q) return VG_ERR;
        d->b = q; d->cap = c;
    }
    d->b[d->nb].kind = kind; d->b[d->nb].key = key; d->b[d->nb].n = n; d->nb++;
    if (n && d->record->write(d->record->ctx, p, (size_t)n)) return VG_ERR;
    d->rec_at += n;
    return VG_OK;
}

/* the slot's bytes past its block's: nonzero stretches as exceptions */
static int keep_pad(dstate *d, uint64_t at, const uint8_t *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        while (i < n && !p[i]) i++;
        if (i == n) break;
        size_t j = i, zeros = 0;
        while (j < n && zeros < 16) { if (p[j]) zeros = 0; else zeros++; j++; }
        if (add_blob(d, 1, at + i, p + i, j - zeros - i)) return VG_ERR;
        i = j;
    }
    return VG_OK;
}

static int cso_decode(const vg_reader *r, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    cso c;
    if (cso_parse(r, &c, err, errlen)) return VG_ERR;
    codec k;
    dstate d = { record, NULL, 0, 0, 0 };
    span *sp = NULL;
    size_t nsp = 0;
    uint32_t *gcrc = NULL;
    uint8_t *slotb = NULL, *dec = NULL, *made = NULL;
    int rc = VG_ERR, zused = 0;
    /* the settings that made every block made so far (all of them at first): a block none of them makes is a fallback */
    uint32_t zmask = (1u << (sizeof ZSETS / sizeof ZSETS[0])) - 1, lmask = (1u << (sizeof LSETS / sizeof LSETS[0])) - 1;
    zset zs = { 0, 0 };
    lset ls = { E_NONE, 0 };
    uint32_t kat = 0;
    const size_t made_cap = LZ4X_BOUND((size_t)c.bs) + (size_t)c.bs + 64;
    if (codec_init(&k) || spans_of(&c, &sp, &nsp)) { seterr(err, errlen, "CSO: out of memory"); goto done; }
    gcrc = calloc((size_t)c.nblocks / GROUP + 2, sizeof *gcrc);
    dec = malloc(c.bs);
    made = malloc(made_cap);
    if (!gcrc || !dec || !made) { seterr(err, errlen, "CSO: out of memory"); goto done; }
    for (size_t i = 0; i < nsp; ++i) {
        uint8_t tmp[65536];
        for (uint64_t at = 0; at < sp[i].n;) {
            const size_t n = sp[i].n - at < sizeof tmp ? (size_t)(sp[i].n - at) : sizeof tmp;
            if (rd(r, sp[i].at + at, tmp, n) || record->write(record->ctx, tmp, n)) { seterr(err, errlen, "CSO: the container does not read"); goto done; }
            at += n;
            d.rec_at += n;
        }
    }
    for (uint32_t i = 0; i < c.nblocks; ++i) {
        const slot *s = &c.b[i];
        free(slotb);
        slotb = malloc(s->n ? (size_t)s->n : 1);
        if (!slotb || rd(r, s->at, slotb, (size_t)s->n)) { seterr(err, errlen, "CSO: block %u does not read", i); goto done; }
        uint32_t used = 0;
        if (s->kind == K_STORED) { memcpy(dec, slotb, s->dec); used = s->dec; }
        else if (s->kind == K_DEFLATE) used = z_dec(&k, slotb, (uint32_t)s->n, dec, s->dec);
        else used = l_dec(slotb, (uint32_t)s->n, dec, s->dec);
        if (!used) { seterr(err, errlen, "CSO: block %u does not decode", i); goto done; }
        if (content->write(content->ctx, dec, s->dec)) { seterr(err, errlen, "CSO: the content does not write"); goto done; }
        /* made again? */
        int ok = s->kind == K_STORED;
        if (s->kind == K_DEFLATE) {
            zused = 1;
            uint32_t m = 0;
            for (size_t j = 0; j < sizeof ZSETS / sizeof ZSETS[0]; ++j)
                if (zmask >> j & 1) {
                    const uint32_t n = z_enc(&k, ZSETS[j], dec, s->dec, made, (uint32_t)made_cap);
                    if (n == used && memcmp(made, slotb, used) == 0) m |= 1u << j;
                }
            if (m) { ok = 1; zmask = m; }
        } else if (s->kind == K_LZ4) {
            uint32_t m = 0;
            for (size_t j = 0; j < sizeof LSETS / sizeof LSETS[0]; ++j)
                if (lmask >> j & 1) {
                    const uint32_t n = l_enc(&k, LSETS[j], dec, s->dec, made, made_cap);
                    if (n == used && memcmp(made, slotb, used) == 0) m |= 1u << j;
                }
            if (m) { ok = 1; lmask = m; }
        }
        if (ok) gcrc[i / GROUP] = (uint32_t)crc32(gcrc[i / GROUP], slotb, used);
        else if (add_blob(&d, 0, i, slotb, used)) { seterr(err, errlen, "CSO: the record does not write"); goto done; }
        if (used < s->n && keep_pad(&d, s->at + used, slotb + used, (size_t)(s->n - used))) { seterr(err, errlen, "CSO: the record does not write"); goto done; }
    }
    /* the setting: the first of those left (each made every block that was made) */
    for (size_t j = 0; j < sizeof ZSETS / sizeof ZSETS[0]; ++j) if (zmask >> j & 1) { zs = ZSETS[j]; break; }
    for (size_t j = 0; j < sizeof LSETS / sizeof LSETS[0]; ++j) if (lmask >> j & 1) { ls = LSETS[j]; break; }
    if (!zused) zs.level = zs.memlevel = 0;
    int lused = 0;
    for (uint32_t i = 0; i < c.nblocks; ++i) lused |= c.b[i].kind == K_LZ4;
    if (!lused) ls.engine = ls.level = 0;
    if (zused && vgz_kat(&(vgz_setting){ (uint8_t)zs.level, 15, (uint8_t)zs.memlevel, 0, VGZ_FINISH, 0, 0, 0, VGZ_ENGINE_ZLIB }, &kat) != VG_OK) {
        seterr(err, errlen, "CSO: zlib does not start");
        goto done;
    }
    obuf o = { 0 };
    ob_v(&o, c.size);
    ob_v(&o, (uint64_t)zs.level); ob_v(&o, (uint64_t)zs.memlevel); ob_u32(&o, kat);
    ob_v(&o, (uint64_t)ls.engine); ob_v(&o, (uint64_t)ls.level);
    ob_v(&o, nsp);
    for (size_t i = 0; i < nsp; ++i) { ob_v(&o, sp[i].at); ob_v(&o, sp[i].n); }
    ob_v(&o, d.nb);
    uint64_t lastb = 0, laste = 0;
    for (size_t i = 0; i < d.nb; ++i) {
        ob_v(&o, d.b[i].kind);
        if (d.b[i].kind == 0) { ob_v(&o, d.b[i].key - lastb); lastb = d.b[i].key; }
        else { ob_v(&o, d.b[i].key - laste); laste = d.b[i].key + d.b[i].n; }
        ob_v(&o, d.b[i].n);
    }
    const uint32_t groups = (c.nblocks + GROUP - 1) / GROUP;
    ob_v(&o, groups);
    for (uint32_t g = 0; g < groups; ++g) ob_u32(&o, gcrc[g]);
    uint8_t t[TRAILER];
    memcpy(t, TRAILER_MAGIC, 8);
    for (int i = 0; i < 8; ++i) { t[8 + i] = (uint8_t)(d.rec_at >> (8 * i)); t[16 + i] = (uint8_t)((uint64_t)o.n >> (8 * i)); }
    if (o.bad || record->write(record->ctx, o.p, o.n) || record->write(record->ctx, t, TRAILER)) { free(o.p); seterr(err, errlen, "CSO: the record does not write"); goto done; }
    free(o.p);
    rc = VG_OK;
done:
    codec_free(&k);
    free(c.b); free(sp); free(gcrc); free(slotb); free(dec); free(made); free(d.b);
    return rc;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct exc { uint64_t at, n, rec; } exc;
typedef struct enc {
    const vg_reader *content, *record;
    cso c;
    zset zs;
    lset ls;
    span *sp;
    uint64_t *rsp;
    size_t nsp;
    uint64_t *fb_rec, *fb_n;          /* per block: its fallback bytes' record offset + 1 (0: none), their count */
    exc *ex;
    size_t nex;
    uint32_t *gcrc;
    codec k;
    uint32_t group;
    uint8_t *gbuf, *dec;
    uint64_t gofs[GROUP + 1];
} enc;

static void enc_free(enc *e)
{
    if (!e) return;
    free(e->c.b); free(e->sp); free(e->rsp); free(e->fb_rec); free(e->fb_n); free(e->ex); free(e->gcrc); free(e->gbuf); free(e->dec);
    codec_free(&e->k);
    free(e);
}

static int span_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    enc *e = ctx;
    uint8_t *p = buf;
    while (n) {
        size_t lo = 0, hi = e->nsp;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo == e->nsp || at < e->sp[lo].at) return VG_ERR;
        const uint64_t in = at - e->sp[lo].at, k = e->sp[lo].n - in < n ? e->sp[lo].n - in : n;
        if (rd(e->record, e->rsp[lo] + in, p, (size_t)k)) return VG_ERR;
        p += k; at += k; n -= (size_t)k;
    }
    return VG_OK;
}

static int read_trailer(const vg_reader *record, uint8_t **ix, uint64_t *at, uint64_t *n, char *err, size_t errlen)
{
    uint8_t t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) || memcmp(t, TRAILER_MAGIC, 8) != 0) { seterr(err, errlen, "CSO: not a CSO record"); return VG_ERR; }
    *at = le64(t + 8);
    *n = le64(t + 16);
    if (*n > (1ull << 30) || *at > record->size - TRAILER || *n != record->size - TRAILER - *at) { seterr(err, errlen, "CSO: the record's index does not fit"); return VG_ERR; }
    *ix = malloc(*n ? (size_t)*n : 1);
    if (!*ix || rd(record, *at, *ix, (size_t)*n)) { free(*ix); *ix = NULL; seterr(err, errlen, "CSO: the record does not read"); return VG_ERR; }
    return VG_OK;
}

static void *cso_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    uint8_t *ix = NULL;
    uint64_t ix_at = 0, ix_n = 0;
    if (read_trailer(record, &ix, &ix_at, &ix_n, err, errlen)) return NULL;
    enc *e = calloc(1, sizeof *e);
    if (!e) { free(ix); seterr(err, errlen, "CSO: out of memory"); return NULL; }
    e->content = content; e->record = record; e->group = UINT32_MAX;
    ibuf b = { ix, (size_t)ix_n, 0, 0 };
    const uint64_t size = ib_v(&b);
    e->zs.level = (int)ib_v(&b); e->zs.memlevel = (int)ib_v(&b);
    const uint32_t kat = ib_u32(&b);
    e->ls.engine = (int)ib_v(&b); e->ls.level = (int)ib_v(&b);
    const uint64_t nsp = ib_v(&b);
    if (b.bad || nsp > ix_n || e->zs.level > 9 || e->zs.memlevel > 9 || (e->zs.level && !e->zs.memlevel) || e->ls.engine > E_R131 || e->ls.level > 16) goto bad;
    e->sp = malloc((nsp ? nsp : 1) * sizeof *e->sp);
    e->rsp = malloc((nsp ? nsp : 1) * sizeof *e->rsp);
    if (!e->sp || !e->rsp) goto oom;
    e->nsp = (size_t)nsp;
    uint64_t rat = 0, prev = 0;
    for (size_t i = 0; i < e->nsp; ++i) {
        e->sp[i].at = ib_v(&b); e->sp[i].n = ib_v(&b);
        if (b.bad || e->sp[i].at < prev || (i && e->sp[i].at == prev) || !e->sp[i].n || e->sp[i].n > size || e->sp[i].at > size - e->sp[i].n || e->sp[i].n > ix_at - rat) goto bad;
        e->rsp[i] = rat;
        rat += e->sp[i].n;
        prev = e->sp[i].at + e->sp[i].n;
    }
    vg_reader vr = { e, size, span_read };
    if (cso_parse(&vr, &e->c, err, errlen)) { enc_free(e); free(ix); return NULL; }
    span *sp = NULL;
    size_t n2 = 0;
    if (spans_of(&e->c, &sp, &n2)) goto oom;
    int same = n2 == e->nsp;
    for (size_t i = 0; same && i < n2; ++i) same = sp[i].at == e->sp[i].at && sp[i].n == e->sp[i].n;
    free(sp);
    if (!same) goto bad;
    const uint64_t nblobs = ib_v(&b);
    if (b.bad || nblobs > ix_n) goto bad;
    e->fb_rec = calloc(e->c.nblocks ? e->c.nblocks : 1, sizeof *e->fb_rec);
    e->fb_n = calloc(e->c.nblocks ? e->c.nblocks : 1, sizeof *e->fb_n);
    e->ex = malloc((nblobs ? nblobs : 1) * sizeof *e->ex);
    if (!e->fb_rec || !e->fb_n || !e->ex) goto oom;
    uint64_t lastb = 0, laste = 0;
    for (uint64_t i = 0; i < nblobs; ++i) {
        const uint64_t kind = ib_v(&b), key = ib_v(&b), n = ib_v(&b);
        if (b.bad || n > ix_at - rat) goto bad;
        if (kind == 0) {
            const uint64_t blk = lastb + key;
            if (blk >= e->c.nblocks || e->fb_rec[blk] || !n || n > e->c.b[blk].n || e->c.b[blk].kind == K_STORED) goto bad;
            e->fb_rec[blk] = rat + 1; e->fb_n[blk] = n;
            lastb = blk;
        } else if (kind == 1) {
            const uint64_t at = laste + key;
            if (!n || at > size || n > size - at) goto bad;
            e->ex[e->nex].at = at; e->ex[e->nex].n = n; e->ex[e->nex].rec = rat; e->nex++;
            laste = at + n;
        } else goto bad;
        rat += n;
    }
    if (rat != ix_at) goto bad;
    const uint64_t groups = ib_v(&b);
    if (b.bad || groups != (e->c.nblocks + GROUP - 1) / GROUP) goto bad;
    e->gcrc = malloc((groups ? groups : 1) * sizeof *e->gcrc);
    if (!e->gcrc) goto oom;
    for (uint64_t g = 0; g < groups; ++g) e->gcrc[g] = ib_u32(&b);
    if (b.bad || b.at != b.n) goto bad;
    if (content->size != e->c.total) { seterr(err, errlen, "CSO: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)e->c.total); goto fail; }
    if (e->zs.level) {
        uint32_t mine = 0;
        if (vgz_kat(&(vgz_setting){ (uint8_t)e->zs.level, 15, (uint8_t)e->zs.memlevel, 0, VGZ_FINISH, 0, 0, 0, VGZ_ENGINE_ZLIB }, &mine) != VG_OK || mine != kat) {
            seterr(err, errlen, "CSO: this build's zlib %s does not deflate as the one that decoded the record", zlibVersion());
            goto fail;
        }
    }
    if (codec_init(&e->k)) goto oom;
    e->gbuf = malloc(((size_t)e->c.bs + LZ4X_BOUND((size_t)e->c.bs) + 64) * GROUP);
    e->dec = malloc(e->c.bs);
    if (!e->gbuf || !e->dec) goto oom;
    free(ix);
    return e;
bad:
    seterr(err, errlen, "CSO: the record does not read");
    goto fail;
oom:
    seterr(err, errlen, "CSO: out of memory");
fail:
    enc_free(e);
    free(ix);
    return NULL;
}

/* group g's slots, made (block bytes, zero padding, exceptions), back to back; checked against the group CRC */
static int make_group(enc *e, uint32_t g, char *err, size_t errlen)
{
    const cso *c = &e->c;
    const size_t room = (size_t)c->bs + LZ4X_BOUND((size_t)c->bs) + 64;
    uint32_t crc = 0;
    uint64_t at = 0;
    for (uint32_t i = 0; i < GROUP; ++i) {
        const uint32_t blk = g * GROUP + i;
        e->gofs[i] = at;
        if (blk >= c->nblocks) continue;
        const slot *s = &c->b[blk];
        uint8_t *p = e->gbuf + at;
        uint32_t n = 0;
        if (e->fb_rec[blk]) {
            if (rd(e->record, e->fb_rec[blk] - 1, p, (size_t)e->fb_n[blk])) { seterr(err, errlen, "CSO: the record does not read"); return VG_ERR; }
            n = (uint32_t)e->fb_n[blk];
        } else {
            if (rd(e->content, (uint64_t)blk * c->bs, e->dec, s->dec)) { seterr(err, errlen, "CSO: the content does not read"); return VG_ERR; }
            if (s->kind == K_STORED) { memcpy(p, e->dec, s->dec); n = s->dec; }
            else if (s->kind == K_DEFLATE) n = e->zs.level ? z_enc(&e->k, e->zs, e->dec, s->dec, p, (uint32_t)room) : 0;
            else n = l_enc(&e->k, e->ls, e->dec, s->dec, p, room);
            if (!n || n > s->n) { seterr(err, errlen, "CSO: block %u is not made again", blk); return VG_ERR; }
            crc = (uint32_t)crc32(crc, p, n);
        }
        if (s->n > room) { seterr(err, errlen, "CSO: block %u's slot is too large", blk); return VG_ERR; }
        memset(p + n, 0, (size_t)(s->n - n));
        /* exceptions in the slot's padding */
        size_t lo = 0, hi = e->nex;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->ex[mid].at + e->ex[mid].n <= s->at) lo = mid + 1; else hi = mid; }
        for (size_t x = lo; x < e->nex && e->ex[x].at < s->at + s->n; ++x) {
            if (e->ex[x].at < s->at + n || e->ex[x].at + e->ex[x].n > s->at + s->n) { seterr(err, errlen, "CSO: the record does not read"); return VG_ERR; }
            if (rd(e->record, e->ex[x].rec, p + (e->ex[x].at - s->at), (size_t)e->ex[x].n)) { seterr(err, errlen, "CSO: the record does not read"); return VG_ERR; }
        }
        at += s->n;
    }
    e->gofs[GROUP] = at;
    if (crc != e->gcrc[g]) { seterr(err, errlen, "CSO: blocks %u-%u are not made again (their CRC differs)", g * GROUP, g * GROUP + GROUP - 1); return VG_ERR; }
    e->group = g;
    return VG_OK;
}

static int cso_encode(void *ep, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc *e = ep;
    uint8_t *p = buf;
    if (at > e->c.size || n > e->c.size - at) { seterr(err, errlen, "CSO: past the container's end"); return VG_ERR; }
    while (n) {
        size_t lo = 0, hi = e->nsp;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->sp[mid].at + e->sp[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo < e->nsp && at >= e->sp[lo].at) {
            const uint64_t in = at - e->sp[lo].at, k = e->sp[lo].n - in < n ? e->sp[lo].n - in : n;
            if (rd(e->record, e->rsp[lo] + in, p, (size_t)k)) { seterr(err, errlen, "CSO: the record does not read"); return VG_ERR; }
            p += k; at += k; n -= (size_t)k;
            continue;
        }
        lo = 0; hi = e->c.nblocks;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (e->c.b[mid].at + e->c.b[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo == e->c.nblocks || at < e->c.b[lo].at) { seterr(err, errlen, "CSO: no block at %llu", (unsigned long long)at); return VG_ERR; }
        const uint32_t blk = (uint32_t)lo;
        const uint32_t g = blk / GROUP;
        if (e->group != g && make_group(e, g, err, errlen)) { e->group = UINT32_MAX; return VG_ERR; }
        const uint64_t in = at - e->c.b[blk].at, k = e->c.b[blk].n - in < n ? e->c.b[blk].n - in : n;
        memcpy(p, e->gbuf + e->gofs[blk % GROUP] + in, (size_t)k);
        p += k; at += k; n -= (size_t)k;
    }
    return VG_OK;
}

static uint64_t cso_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    (void)content;
    uint8_t *ix = NULL;
    uint64_t at, n;
    if (read_trailer(record, &ix, &at, &n, err, errlen)) return UINT64_MAX;
    ibuf b = { ix, (size_t)n, 0, 0 };
    const uint64_t size = ib_v(&b);
    free(ix);
    if (b.bad) { seterr(err, errlen, "CSO: the record does not read"); return UINT64_MAX; }
    return size;
}

static void cso_encoder_close(void *e) { enc_free(e); }

const vg_plugin vg_plugin_cso = {
    VG_PLUGIN_ABI, "CSO", 1,
    "CISO (v0-v2: deflate or LZ4 blocks) and ZISO (LZ4 blocks) compressed ISO images: the ISO",
    cso_recognise, cso_list, cso_decode, cso_encoded_size, cso_encoder_open, cso_encode, cso_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
