/* dk2wad.c - the DK2WAD format plugin, versions 1 and 2 (vgplugin.h): the WAD archive of Bullfrog's Dungeon Keeper 2 ("DWFB":
 * EngineTextures.WAD, FrontEnd.WAD, Meshes.WAD, Paths.WAD, Sprite.WAD, …), whose files are stored or compressed with
 * EA's RefPack. It reads no side inputs.
 *
 * THE FORMAT. "DWFB", a version (32-bit; 2), 64 bytes, then at 0x48 the number of entries, the offset and size of the
 * name block and 4 bytes (32-bit little-endian each); the entries follow at 0x58, 40 bytes each: 4 bytes, the offset
 * and length of its name in the name block (NUL-terminated, '\' separating folders), the offset and size of its data,
 * its kind (0 stored, 4 RefPack), its decoded size (0 when stored), 12 bytes. Data lies anywhere outside the directory.
 *
 * RefPack (also called QFS; EA's BIG files use it too): a 2-byte head (0x10FB, bit 0 of its first byte: a compressed
 * size follows; bit 7: sizes of 4 bytes, not 3), the decoded size big-endian, then opcodes, each giving literals (copied
 * from the stream) and then a match (copied from the bytes decoded): 0x00-0x7F (2 bytes), 0x80-0xBF (3), 0xC0-0xDF
 * (4), 0xE0-0xFB literals only (4 to 112), 0xFC-0xFF 0 to 3 literals and the end. The plugin reads a stream into its
 * decoded bytes and its OPS: the stream with every literal byte taken out (head and opcodes alone, in order). The ops
 * and the decoded bytes give the stream back exactly, so no RefPack compressor is needed (EA's is closed); a stream
 * costs the record its opcodes, about a third of its compressed bytes on DK2's meshes. A stream that ends before its
 * data does (bytes after its end), or decodes to another size than its head states, is kept RAW (its compressed bytes
 * in the record). A stream that does not decode refuses the archive.
 *
 * PIECES. Every entry of one or more bytes is a range of the container, a PIECE: two entries with the very same range
 * share one (they must agree on the kind); pieces must not overlap and must lie within the container. The bytes outside
 * every piece (the header, the entries, the name block, any gap) are kept by the record as they are.
 *
 * CONTENT: each piece's decoded bytes (a stored piece's as they are), in the order of the pieces in the container.
 * MEMBERS: every entry, in directory order, its name read as a path (arcnames.h: '\' and '/' separate folders); two of
 * one path: the later gets "~2", "~3", …; an entry of no bytes is an empty member; a name outside the name block is
 * named by its index ("#12"). Every member is VG_IN_CONTENT.
 *
 * RECORD: "VGDK2W1\0", then 64-bit little-endian: the container's size, the content's size, the number of pieces, the
 * length of the INDEX, of the OPS and of the GAPS; the INDEX (varints, per piece in container order: the gap before
 * it, its size in the container, its kind (0 stored, 1 RefPack, 2 RAW), its decoded size, the length of its ops); the
 * OPS of every RefPack piece in order; the GAPS (every byte outside the pieces, in container order, then the RAW
 * pieces' compressed bytes in order). Decode checks itself: the whole container is made again by the encoder from the
 * record and the content and compared.
 *
 * VERSION 2 (magic "VGDK2W2\0") keeps a RefPack piece as kind 3, RPM, when the LZ model makes it in fewer bytes than
 * its opcodes: the OPS region holds the model's body in its place (lzmodel.h: what a predictor run over the piece's
 * decoded bytes does not guess, a few percent of the opcodes), the index states its length. Version 1 is unchanged.
 *
 * VERSION 3 (arc-refpack, 12-28; magic "VGDK2W3\0", record layout DK2WAD/3): NO FALLBACK. A RefPack piece is kind 4,
 * RPX: made again exactly by one of refpackx.h's RefPack encoders (Bullfrog's: RPX_TOEND, all 2,015 streams of the
 * game's five WADs), its OPS region holding only the variant's byte and the stream's head (2 bytes and its sizes); a stream no
 * variant makes, or one with bytes after its end or another decoded size than it states (version 1's RAW), refuses the
 * archive. Stored pieces and the gaps are as before (version 1's and 2's exact paths); kinds 1 to 3 are not version 3's.
 *
 * Bounds: at most VG_MAX_MEMBERS entries; a RefPack piece of at most 256 MiB compressed or decoded (DK2_MAX), stating at
 * most 260 times its compressed size (RefPack makes at most 1028 bytes of 4); at most 1 GiB of content in all.
 * Recognised: "DWFB" and entries that lie within the file.
 */
#include "arcnames.h"
#include "lzmodel.h"
#include "refpackx.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


#define DK2_HDR 0x58u
#define DK2_ENT 40u
#define DK2_MAX (256u << 20)
#define DK2_RATIO 260u                 /* RefPack makes at most 1028 bytes of 4 */
#define DK2_MAX_CONTENT (1ull << 30)   /* decode holds the content in memory */
#define REC_HDR 56u
#define CHUNK (1u << 20)
static const unsigned char MAGIC[8] = { 'V', 'G', 'D', 'K', '2', 'W', '1', 0 };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'D', 'K', '2', 'W', '2', 0 };
static const unsigned char MAGIC3[8] = { 'V', 'G', 'D', 'K', '2', 'W', '3', 0 };

enum { K_STORED = 0, K_REFPACK = 1, K_RAW = 2, K_RPM = 3, K_RPX = 4 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- RefPack ------------------------------------------------------------------------------------------------------ */

/* A stream's head: its length (2 + sizes) and the decoded size it states. 0, or -1 when it is not RefPack's. */
static int rp_head(const unsigned char *p, size_t n, size_t *len, uint64_t *size)
{
    if (n < 2 || (p[0] & 0x3E) != 0x10 || p[1] != 0xFB) return -1;
    size_t w = (p[0] & 0x80) ? 4 : 3, k = 2 + ((p[0] & 1) ? w : 0);
    if (n < k + w) return -1;
    uint64_t s = 0;
    for (size_t i = 0; i < w; ++i) s = s << 8 | p[k + i];
    *len = k + w;
    *size = s;
    return 0;
}

/* One opcode's bytes from p[*i, n): its literals (which come first), its match's length and distance (0: none).
 * 0: read; 1: the end (its literals still follow); -1: it does not read. */
static int rp_next(const unsigned char *p, size_t n, size_t *i, uint64_t *lit, uint64_t *mlen, uint64_t *dist)
{
    if (*i >= n) return -1;
    unsigned b0 = p[(*i)++];
    *mlen = 0;
    *dist = 0;
    if (b0 < 0x80) {
        if (n - *i < 1) return -1;
        unsigned b1 = p[(*i)++];
        *lit = b0 & 3;
        *mlen = ((b0 & 0x1C) >> 2) + 3;
        *dist = ((uint64_t)(b0 & 0x60) << 3) + b1 + 1;
    } else if (b0 < 0xC0) {
        if (n - *i < 2) return -1;
        unsigned b1 = p[*i], b2 = p[*i + 1];
        *i += 2;
        *lit = (b1 >> 6) & 3;
        *mlen = (b0 & 0x3F) + 4;
        *dist = ((uint64_t)(b1 & 0x3F) << 8) + b2 + 1;
    } else if (b0 < 0xE0) {
        if (n - *i < 3) return -1;
        unsigned b1 = p[*i], b2 = p[*i + 1], b3 = p[*i + 2];
        *i += 3;
        *lit = b0 & 3;
        *mlen = ((uint64_t)(b0 & 0x0C) << 6) + b3 + 5;
        *dist = ((uint64_t)(b0 & 0x10) << 12) + ((uint64_t)b1 << 8) + b2 + 1;
    } else if (b0 < 0xFC) {
        *lit = ((uint64_t)(b0 & 0x1F) << 2) + 4;
    } else {
        *lit = b0 & 3;
        return 1;
    }
    return 0;
}

/* A stream src[0, n) into out (exactly its stated size, at most cap) and its ops (room: n). *used: the stream's bytes
 * up to its end. 0: read; 1: it reads but is not exactly its stated size; -1: it does not decode (err set). */
static int rp_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t cap, uint64_t *made,
                    unsigned char *ops, size_t *ops_n, size_t *used, char *err, size_t errlen)
{
    size_t h;
    uint64_t want;
    if (rp_head(src, n, &h, &want) != 0) { seterr(err, errlen, "dk2wad: a RefPack stream's head does not read"); return -1; }
    memcpy(ops, src, h);
    *ops_n = h;
    size_t i = h;
    uint64_t o = 0;
    for (;;) {
        size_t start = i;
        uint64_t lit, mlen, dist;
        int r = rp_next(src, n, &i, &lit, &mlen, &dist);
        if (r < 0) { seterr(err, errlen, "dk2wad: a RefPack stream does not read at its byte %zu", start); return -1; }
        memcpy(ops + *ops_n, src + start, i - start);
        *ops_n += i - start;
        if (lit > n - i || lit > cap - o) { seterr(err, errlen, "dk2wad: a RefPack stream's literals run past its end"); return -1; }
        memcpy(out + o, src + i, (size_t)lit);
        i += (size_t)lit;
        o += lit;
        if (r == 1) break;
        if (dist > o) { seterr(err, errlen, "dk2wad: a RefPack match reaches before the stream's first byte"); return -1; }
        if (mlen > cap - o) { seterr(err, errlen, "dk2wad: a RefPack stream decodes to more than it states"); return -1; }
        for (uint64_t k = 0; k < mlen; ++k) out[o + k] = out[o - dist + k];
        o += mlen;
    }
    *made = o;
    *used = i;
    return o == want && i == n ? 0 : 1;
}

/* A stream made again from its ops and its decoded bytes dec[0, dn) into dst (exactly cs bytes). 0, or -1. */
static int rp_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, uint64_t cs)
{
    size_t h;
    uint64_t want;
    if (rp_head(ops, ops_n, &h, &want) != 0 || want != dn || h > cs) return -1;
    memcpy(dst, ops, h);
    size_t i = h;
    uint64_t o = 0, w = h;
    for (;;) {
        size_t start = i;
        uint64_t lit, mlen, dist;
        int r = rp_next(ops, ops_n, &i, &lit, &mlen, &dist);
        if (r < 0 || i - start > cs - w) return -1;
        memcpy(dst + w, ops + start, i - start);
        w += i - start;
        if (lit > dn - o || lit > cs - w) return -1;
        memcpy(dst + w, dec + o, (size_t)lit);
        w += lit;
        o += lit;
        if (r == 1) break;
        if (mlen > dn - o) return -1;
        o += mlen;
    }
    return i == ops_n && o == dn && w == cs ? 0 : -1;
}

/* ---- the archive ------------------------------------------------------------------------------------------------- */

typedef struct dpiece { uint64_t at, n, content_at, out_n; uint8_t comp; } dpiece;
typedef struct darc {
    uint64_t size, content_size;
    uint32_t n;
    unsigned char *ents;
    uint32_t *piece;
    dpiece *p;
    uint32_t np;
} darc;

static void dfree(darc *a)
{
    free(a->ents);
    free(a->piece);
    free(a->p);
    memset(a, 0, sizeof *a);
}

static int header(const vg_reader *c, uint32_t *n)
{
    unsigned char h[DK2_HDR];
    if (c->size < DK2_HDR || c->read(c->ctx, 0, h, DK2_HDR) != VG_OK || memcmp(h, "DWFB", 4) != 0) return 0;
    *n = rd32(h + 0x48);
    return *n <= VG_MAX_MEMBERS && (uint64_t)DK2_HDR + (uint64_t)DK2_ENT * *n <= c->size;
}

static int dk2_recognise(const vg_reader *c)
{
    uint32_t n;
    return header(c, &n);
}

static void sort_ix(uint32_t *ix, uint32_t *tmp, size_t n, const unsigned char *ents)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ix(ix, tmp, h, ents);
    sort_ix(ix + h, tmp, n - h, ents);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        const unsigned char *a = ents + (size_t)DK2_ENT * ix[i], *b = ents + (size_t)DK2_ENT * ix[j];
        uint32_t aa = rd32(a + 12), ba = rd32(b + 12), an = rd32(a + 16), bn = rd32(b + 16);
        int le = aa != ba ? aa < ba : an <= bn;
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

/* the pieces; a RefPack piece's decoded size comes from its head (read here: list reads only heads) */
static int dopen(darc *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    uint32_t n;
    if (!header(c, &n)) { seterr(err, errlen, "dk2wad: not a DK2 WAD (\"DWFB\" and entries that fit)"); return VG_ERR; }
    a->size = c->size;
    a->n = n;
    a->ents = malloc((size_t)DK2_ENT * n + 1);
    a->piece = malloc(sizeof *a->piece * (n ? n : 1));
    a->p = malloc(sizeof *a->p * (n ? n : 1));
    uint32_t *ix = malloc(sizeof *ix * (n ? n : 1)), *tmp = malloc(sizeof *tmp * (n ? n : 1));
    int rc = VG_ERR;
    if (!a->ents || !a->piece || !a->p || !ix || !tmp) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
    if (n && c->read(c->ctx, DK2_HDR, a->ents, (size_t)DK2_ENT * n) != VG_OK) { seterr(err, errlen, "dk2wad: its entries do not read"); goto done; }
    size_t m = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *e = a->ents + (size_t)DK2_ENT * i;
        uint64_t at = rd32(e + 12), len = rd32(e + 16);
        uint32_t kind = rd32(e + 20);
        a->piece[i] = UINT32_MAX;
        if (!len) continue;
        if (kind != 0 && kind != 4) { seterr(err, errlen, "dk2wad: entry %u has kind %u (only 0, stored, and 4, RefPack, are known)", i, kind); goto done; }
        if (at > a->size || len > a->size - at) { seterr(err, errlen, "dk2wad: entry %u's data runs past the file's end", i); goto done; }
        ix[m++] = i;
    }
    sort_ix(ix, tmp, m, a->ents);
    uint64_t cat = 0;
    for (size_t k = 0; k < m; ++k) {
        uint32_t i = ix[k];
        const unsigned char *e = a->ents + (size_t)DK2_ENT * i;
        uint64_t at = rd32(e + 12), len = rd32(e + 16);
        uint8_t comp = rd32(e + 20) == 4;
        if (a->np && a->p[a->np - 1].at == at && a->p[a->np - 1].n == len) {
            if (a->p[a->np - 1].comp != comp) { seterr(err, errlen, "dk2wad: two entries share bytes of different kinds"); goto done; }
            a->piece[i] = a->np - 1;
            continue;
        }
        if (a->np && a->p[a->np - 1].at + a->p[a->np - 1].n > at) { seterr(err, errlen, "dk2wad: entry %u's data overlaps another's", i); goto done; }
        uint64_t out = len;
        if (comp) {
            unsigned char hd[10];
            size_t hl, k2 = len < sizeof hd ? (size_t)len : sizeof hd;
            if (rd(c, at, hd, k2) != VG_OK || rp_head(hd, k2, &hl, &out) != 0) { seterr(err, errlen, "dk2wad: entry %u is not a RefPack stream", i); goto done; }
            if (len > DK2_MAX || out > DK2_MAX) { seterr(err, errlen, "dk2wad: entry %u is larger than %u bytes", i, DK2_MAX); goto done; }
            if (out > DK2_RATIO * len + 64) { seterr(err, errlen, "dk2wad: entry %u states more bytes than its stream can make", i); goto done; }
        }
        dpiece q = { at, len, cat, out, comp };
        a->p[a->np] = q;
        a->piece[i] = a->np++;
        cat += out;
        if (cat > DK2_MAX_CONTENT) { seterr(err, errlen, "dk2wad: its files decode to more than %llu bytes", (unsigned long long)DK2_MAX_CONTENT); goto done; }
    }
    a->content_size = cat;
    rc = VG_OK;
done:
    free(ix);
    free(tmp);
    if (rc != VG_OK) dfree(a);
    return rc;
}

static int dk2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    darc a;
    if (dopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(a.n ? a.n : 1, sizeof *e);
    unsigned char *names = NULL, *idx = malloc(16u * (a.n ? a.n : 1));
    uint64_t no = 0, ns = 0;
    int rc = VG_ERR;
    if (!e || !idx) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
    {
        unsigned char b[8];
        if (rd(c, 0x4C, b, 8) != VG_OK) { seterr(err, errlen, "dk2wad: it does not read"); goto done; }
        no = rd32(b);
        ns = rd32(b + 4);
        if (no > a.size || ns > a.size - no) ns = 0;
        names = malloc((size_t)ns + 1);
        if (!names || rd(c, no, names, (size_t)ns) != VG_OK) { seterr(err, errlen, "dk2wad: its name block does not read"); goto done; }
    }
    for (uint32_t i = 0; i < a.n; ++i) {
        const unsigned char *d = a.ents + (size_t)DK2_ENT * i;
        uint64_t nat = rd32(d + 4), nn = rd32(d + 8);
        if (nat >= no && nat - no <= ns && nn <= ns - (nat - no)) {
            const unsigned char *s = names + (nat - no);
            size_t k = 0;
            while (k < nn && s[k]) ++k;
            e[i].name = s;
            e[i].name_n = k;
        } else {
            unsigned char *s = idx + 16u * (size_t)i;
            e[i].name = s;
            e[i].name_n = (size_t)snprintf((char *)s, 16, "#%u", i);
        }
        if (a.piece[i] != UINT32_MAX) { e[i].at = a.p[a.piece[i]].content_at; e[i].n = a.p[a.piece[i]].out_n; }
    }
    rc = vgarc_emit(e, a.n, 0, VG_IN_CONTENT, "dk2wad", fn, user, err, errlen);
done:
    free(e);
    free(names);
    free(idx);
    dfree(&a);
    return rc;
}

/* ---- the record and the encoder ------------------------------------------------------------------------------------ */

typedef struct vbuf { unsigned char *p; size_t n, cap; int bad; } vbuf;

static int vb_reserve(vbuf *b, size_t n)
{
    if (b->bad) return -1;
    if (b->n + n <= b->cap) return 0;
    size_t c = b->cap ? b->cap * 2 : 4096;
    while (c < b->n + n) c *= 2;
    unsigned char *q = realloc(b->p, c);
    if (!q) { b->bad = 1; return -1; }
    b->p = q;
    b->cap = c;
    return 0;
}

static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (!n || vb_reserve(b, n)) return;
    memcpy(b->p + b->n, d, n);
    b->n += n;
}

static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    int k = 0;
    do { t[k] = (unsigned char)(v & 127); v >>= 7; if (v) t[k] |= 128; ++k; } while (v);
    vb_put(b, t, (size_t)k);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return VG_ERR;
        unsigned b = p[(*i)++];
        *v |= (uint64_t)(b & 127) << s;
        if (!(b & 128)) return VG_OK;
    }
    return VG_ERR;
}

/* a run of the container: from the record (a gap, a RAW piece), the content (a stored piece) or a RefPack piece */
typedef struct seg { uint64_t at, n, src; uint8_t kind; uint64_t out_n, ops_at, ops_n; } seg;   /* kind: 0 record, 1 content, 2 RefPack, 3 RAW (record), 4 RefPack by the model, 5 RefPack made again (RPX) */

typedef struct denc {
    const vg_reader *content, *record;
    uint64_t size, content_size;
    seg *s;
    size_t ns;
    int64_t cached;
    unsigned char *body, *dec, *ops;
    size_t body_cap, dec_cap, ops_cap;
    lzm_ctx *lzx;
} denc;

static void denc_free(denc *e)
{
    if (!e) return;
    free(e->s);
    free(e->body);
    free(e->dec);
    free(e->ops);
    lzm_ctx_free(e->lzx);
    free(e);
}

static denc *load(const vg_reader *content, const vg_reader *record, const unsigned char *magic, char *err, size_t errlen)
{
    unsigned char h[REC_HDR];
    if (rd(record, 0, h, REC_HDR) != VG_OK || memcmp(h, magic, 8) != 0) { seterr(err, errlen, "dk2wad: not a DK2WAD record of this version"); return NULL; }
    const int v3 = magic[6] == '3';
    const uint64_t kmax = v3 ? K_RPX : magic[6] == '2' ? K_RPM : K_RAW;
    uint64_t size = rd64(h + 8), csize = rd64(h + 16), np = rd64(h + 24), ilen = rd64(h + 32), olen = rd64(h + 40), glen = rd64(h + 48);
    uint64_t avail = record->size - REC_HDR;
    if (np > VG_MAX_MEMBERS || ilen > avail || olen > avail - ilen || glen != avail - ilen - olen || ilen > 50ull * (np + 1)) { seterr(err, errlen, "dk2wad: its record's head does not add up"); return NULL; }
    if (content->size != csize) { seterr(err, errlen, "dk2wad: the content is %llu bytes, its record wants %llu", (unsigned long long)content->size, (unsigned long long)csize); return NULL; }
    unsigned char *ix = malloc((size_t)ilen + 1);
    denc *e = calloc(1, sizeof *e);
    if (e) e->s = malloc(sizeof *e->s * (size_t)(2 * np + 1));
    if (!ix || !e || !e->s) { seterr(err, errlen, "dk2wad: out of memory"); free(ix); denc_free(e); return NULL; }
    e->content = content;
    e->record = record;
    e->size = size;
    e->content_size = csize;
    e->cached = -1;
    int ok = rd(record, REC_HDR, ix, (size_t)ilen) == VG_OK;
    size_t i = 0;
    const uint64_t obase = REC_HDR + ilen, gbase = obase + olen;
    uint64_t pos = 0, cat = 0, oat = 0, gat = 0;
    /* the RAW pieces' bytes follow the gaps: first the gaps' total */
    uint64_t gaps = 0, raws = 0;
    for (uint64_t k = 0; ok && k < np; ++k) {
        uint64_t gap, n, kind, out, on;
        ok = iv(ix, (size_t)ilen, &i, &gap) == VG_OK && iv(ix, (size_t)ilen, &i, &n) == VG_OK && iv(ix, (size_t)ilen, &i, &kind) == VG_OK
             && iv(ix, (size_t)ilen, &i, &out) == VG_OK && iv(ix, (size_t)ilen, &i, &on) == VG_OK && kind <= kmax && n
             && (v3 ? kind == K_STORED || kind == K_RPX : kind != K_RPX);
        ok = ok && gap <= size - pos && n <= size - pos - gap && out <= csize - cat;
        ok = ok && (kind == K_STORED ? out == n && !on : kind == K_RAW ? !on && out <= DK2_MAX : on <= n && n <= DK2_MAX && out <= DK2_MAX && on <= olen - oat);
        if (!ok) break;
        if (gap) { seg g = { pos, gap, gbase + gat, 0, 0, 0, 0 }; e->s[e->ns++] = g; gat += gap; gaps += gap; }
        pos += gap;
        seg q = { pos, n, cat, 1, out, 0, 0 };
        if (kind == K_RAW) { q.kind = 3; q.src = raws; raws += n; }   /* src: fixed below */
        if (kind == K_REFPACK || kind == K_RPM || kind == K_RPX) { q.kind = kind == K_RPX ? 5 : kind == K_RPM ? 4 : 2; q.ops_at = obase + oat; q.ops_n = on; oat += on; }
        e->s[e->ns++] = q;
        pos += n;
        cat += out;
    }
    ok = ok && i == ilen && cat == csize && oat == olen && pos <= size;
    if (ok) {
        uint64_t tail = size - pos;
        ok = gaps + tail + raws == glen;
        if (ok && tail) { seg g = { pos, tail, gbase + gat, 0, 0, 0, 0 }; e->s[e->ns++] = g; }
        /* the RAW pieces' bytes come after every gap */
        uint64_t rb = gbase + gaps + tail;
        for (size_t k = 0; ok && k < e->ns; ++k) if (e->s[k].kind == 3) e->s[k].src += rb;
    }
    free(ix);
    if (!ok) { seterr(err, errlen, "dk2wad: its record's index does not add up"); denc_free(e); return NULL; }
    return e;
}

static int grow(unsigned char **p, size_t *cap, uint64_t n)
{
    if (n <= *cap) return 0;
    unsigned char *q = realloc(*p, (size_t)n);
    if (!q) return -1;
    *p = q;
    *cap = (size_t)n;
    return 0;
}

static int make_body(denc *e, size_t k, char *err, size_t errlen)
{
    if (e->cached == (int64_t)k) return VG_OK;
    const seg *s = &e->s[k];
    e->cached = -1;
    if (grow(&e->body, &e->body_cap, s->n) || grow(&e->dec, &e->dec_cap, s->out_n ? s->out_n : 1) || grow(&e->ops, &e->ops_cap, s->ops_n ? s->ops_n : 1)) { seterr(err, errlen, "dk2wad: out of memory"); return VG_ERR; }
    if (rd(e->content, s->src, e->dec, (size_t)s->out_n) != VG_OK) { seterr(err, errlen, "dk2wad: its content does not read"); return VG_ERR; }
    if (rd(e->record, s->ops_at, e->ops, (size_t)s->ops_n) != VG_OK) { seterr(err, errlen, "dk2wad: its record does not read"); return VG_ERR; }
    if (s->kind == 5) {
        size_t hl;
        uint64_t stated;
        if (s->ops_n < 6 || s->ops_n > 11 || e->ops[0] == 0 || e->ops[0] >= RPX_VARIANTS || rp_head(e->ops + 1, (size_t)s->ops_n - 1, &hl, &stated) != 0 || hl != s->ops_n - 1 || stated != s->out_n || hl > s->n) {
            seterr(err, errlen, "dk2wad: a piece's variant or head does not read"); return VG_ERR;
        }
        memcpy(e->body, e->ops + 1, hl);
        if (rpx_encode(e->dec, (size_t)s->out_n, e->ops[0], e->body + hl, (size_t)s->n - hl) != s->n - hl) { seterr(err, errlen, "dk2wad: a piece's stream is not made again at its size"); return VG_ERR; }
    } else if (s->kind == 4) {
        char why[160];
        if (!e->lzx && !(e->lzx = lzm_ctx_new())) { seterr(err, errlen, "dk2wad: out of memory"); return VG_ERR; }
        if (lzm_build(e->lzx, LZM_REFPACK, e->ops, (size_t)s->ops_n, e->dec, 0, s->out_n, e->body, (size_t)s->n, why, sizeof why)) {
            seterr(err, errlen, "dk2wad: a piece's model does not make its stream (%s)", why); return VG_ERR;
        }
    } else if (rp_build(e->ops, (size_t)s->ops_n, e->dec, s->out_n, e->body, s->n) != 0) { seterr(err, errlen, "dk2wad: a piece's ops do not make its stream"); return VG_ERR; }
    e->cached = (int64_t)k;
    return VG_OK;
}

static int denc_read(denc *e, uint64_t at, unsigned char *buf, size_t n, char *err, size_t errlen)
{
    if (at > e->size || n > e->size - at) { seterr(err, errlen, "dk2wad: a read past the container's end"); return VG_ERR; }
    size_t lo = 0, hi = e->ns;
    while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (e->s[mid].at <= at) lo = mid; else hi = mid; }
    for (size_t k = lo; n; ++k) {
        if (k >= e->ns) { seterr(err, errlen, "dk2wad: its record does not cover the container"); return VG_ERR; }
        const seg *s = &e->s[k];
        uint64_t off = at - s->at;
        size_t m = s->n - off < n ? (size_t)(s->n - off) : n;
        if (s->kind == 2 || s->kind == 4 || s->kind == 5) { if (make_body(e, k, err, errlen) != VG_OK) return VG_ERR; memcpy(buf, e->body + off, m); }
        else if (rd(s->kind == 1 ? e->content : e->record, s->src + off, buf, m) != VG_OK) { seterr(err, errlen, "dk2wad: its %s does not read", s->kind == 1 ? "content" : "record"); return VG_ERR; }
        buf += m;
        at += m;
        n -= m;
    }
    return VG_OK;
}

static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, (const unsigned char *)ctx + at, n); return VG_OK; }

static int dk2_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    darc a;
    if (dopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    vbuf ix = { 0 }, ops = { 0 }, gaps = { 0 }, raws = { 0 }, cont = { 0 }, rec = { 0 };
    unsigned char *buf = malloc(CHUNK), *chk = malloc(CHUNK), *src = NULL;
    size_t src_cap = 0;
    denc *e = NULL;
    uint64_t nraw = 0;
    lzm_ctx *lzx = v2 == 1 ? lzm_ctx_new() : NULL;
    lzm_memory mem;
    memset(&mem, 0, sizeof mem);
    if (v2 == 1 && !lzx) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
    if (!buf || !chk || vb_reserve(&cont, (size_t)a.content_size + 1)) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
    uint64_t pos = 0;
    for (uint32_t k = 0; k <= a.np; ++k) {
        uint64_t end = k < a.np ? a.p[k].at : a.size;
        for (uint64_t g = pos; g < end;) {
            size_t m = end - g < CHUNK ? (size_t)(end - g) : CHUNK;
            if (rd(c, g, buf, m) != VG_OK) { seterr(err, errlen, "dk2wad: it does not read"); goto done; }
            vb_put(&gaps, buf, m);
            g += m;
        }
        if (k == a.np) break;
        const dpiece *q = &a.p[k];
        uint64_t kind = K_STORED, on = 0;
        if (grow(&src, &src_cap, q->n)) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
        if (rd(c, q->at, src, (size_t)q->n) != VG_OK) { seterr(err, errlen, "dk2wad: it does not read"); goto done; }
        if (!q->comp) vb_put(&cont, src, (size_t)q->n);
        else {
            uint64_t made;
            size_t on2 = 0, used;
            if (vb_reserve(&ops, (size_t)q->n) || vb_reserve(&cont, (size_t)q->out_n)) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
            int r = rp_split(src, (size_t)q->n, cont.p + cont.n, q->out_n, &made, ops.p + ops.n, &on2, &used, err, errlen);
            if (r < 0) goto done;
            if (made != q->out_n) { seterr(err, errlen, "dk2wad: a RefPack stream decodes to %llu bytes, its head states %llu", (unsigned long long)made, (unsigned long long)q->out_n); goto done; }
            if (r == 0 && v2 == 3) {
                /* the variant that makes the opcodes again; its byte and the head are the piece's ops */
                size_t hl;
                uint64_t stated;
                int var = rp_head(src, (size_t)q->n, &hl, &stated) == 0 ? rpx_find(cont.p + cont.n, (size_t)made, src + hl, used - hl) : 0;
                if (var < 0) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
                if (var == 0 || used != q->n) { seterr(err, errlen, "dk2wad: the RefPack stream at %llu is not made again by any RefPack encoder known", (unsigned long long)q->at); goto done; }
                ops.p[ops.n] = (unsigned char)var;
                memcpy(ops.p + ops.n + 1, src, hl);
                kind = K_RPX;
                on = hl + 1;
                ops.n += on;
            } else if (r == 0) {
                kind = K_REFPACK;
                on = on2;
                if (v2) {
                    /* the model's body in the opcodes' place, when it makes them in fewer bytes */
                    unsigned char *mb = NULL;
                    size_t nb = 0;
                    char why[160];
                    int m = lzm_make(lzx, LZM_REFPACK, ops.p + ops.n, on2, cont.p + cont.n, 0, made, &mem, &mb, &nb, why, sizeof why);
                    if (m < 0) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
                    if (m && nb < on2) { memcpy(ops.p + ops.n, mb, nb); kind = K_RPM; on = nb; }
                    free(mb);
                }
                ops.n += on;
            }
            else if (v2 == 3) { seterr(err, errlen, "dk2wad: the RefPack stream at %llu does not end where its data does", (unsigned long long)q->at); goto done; }
            else { kind = K_RAW; vb_put(&raws, src, (size_t)q->n); ++nraw; }
            cont.n += (size_t)made;
        }
        vb_v(&ix, q->at - pos); vb_v(&ix, q->n); vb_v(&ix, kind); vb_v(&ix, q->out_n); vb_v(&ix, on);
        pos = q->at + q->n;
    }
    if (ix.bad || ops.bad || gaps.bad || raws.bad || cont.bad || cont.n != a.content_size) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
    unsigned char hd[REC_HDR];
    const unsigned char *mg = v2 == 3 ? MAGIC3 : v2 ? MAGIC2 : MAGIC;
    memcpy(hd, mg, 8);
    wr64(hd + 8, a.size);
    wr64(hd + 16, a.content_size);
    wr64(hd + 24, a.np);
    wr64(hd + 32, ix.n);
    wr64(hd + 40, ops.n);
    wr64(hd + 48, gaps.n + raws.n);
    vb_put(&rec, hd, REC_HDR);
    vb_put(&rec, ix.p, ix.n);
    vb_put(&rec, ops.p, ops.n);
    vb_put(&rec, gaps.p, gaps.n);
    vb_put(&rec, raws.p, raws.n);
    if (rec.bad) { seterr(err, errlen, "dk2wad: out of memory"); goto done; }
    vg_reader cr = { cont.p, cont.n, mem_read }, rr = { rec.p, rec.n, mem_read };
    e = load(&cr, &rr, mg, err, errlen);
    if (!e) goto done;
    for (uint64_t p = 0; p < a.size;) {
        size_t m = a.size - p < CHUNK ? (size_t)(a.size - p) : CHUNK;
        if (rd(c, p, buf, m) != VG_OK) { seterr(err, errlen, "dk2wad: it does not read"); goto done; }
        if (denc_read(e, p, chk, m, err, errlen) != VG_OK) goto done;
        if (memcmp(buf, chk, m) != 0) { seterr(err, errlen, "dk2wad: its bytes at %llu are not made again", (unsigned long long)p); goto done; }
        p += m;
    }
    if (content->write(content->ctx, cont.p, cont.n) != VG_OK) { seterr(err, errlen, "dk2wad: the content does not write"); goto done; }
    if (record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "dk2wad: the record does not write"); goto done; }
    if (nraw && err && errlen) seterr(err, errlen, "dk2wad: %llu RefPack stream(s) kept RAW", (unsigned long long)nraw);
    rc = VG_OK;
done:
    denc_free(e);
    lzm_ctx_free(lzx);
    free(buf);
    free(chk);
    free(src);
    free(ix.p);
    free(ops.p);
    free(gaps.p);
    free(raws.p);
    free(cont.p);
    free(rec.p);
    dfree(&a);
    return rc;
}

static int dk2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return dk2_decode_v(c, 0, content, record, err, errlen); }
static int dk2_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return dk2_decode_v(c, 1, content, record, err, errlen); }
static int dk2_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return dk2_decode_v(c, 3, content, record, err, errlen); }

static uint64_t encoded_size(const vg_reader *content, const vg_reader *record, const unsigned char *magic, char *err, size_t errlen)
{
    denc *e = load(content, record, magic, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->size;
    denc_free(e);
    return n;
}
static uint64_t dk2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return encoded_size(content, record, MAGIC, err, errlen); }
static uint64_t dk2_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return encoded_size(content, record, MAGIC2, err, errlen); }
static void *dk2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return load(content, record, MAGIC, err, errlen); }
static void *dk2_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return load(content, record, MAGIC2, err, errlen); }
static uint64_t dk2_encoded_size3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return encoded_size(content, record, MAGIC3, err, errlen); }
static void *dk2_encoder_open3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return load(content, record, MAGIC3, err, errlen); }

static int dk2_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return denc_read(h, at, buf, n, err, errlen);
}

static void dk2_encoder_close(void *h) { denc_free(h); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t dk2_record_kept(const vg_reader *record);
static uint64_t dk2_record_kept2(const vg_reader *record);
static uint64_t dk2_record_kept3(const vg_reader *record);

const vg_plugin vg_plugin_dk2wad = {
    VG_PLUGIN_ABI,
    "DK2WAD",
    1,
    "Dungeon Keeper 2's WAD (\"DWFB\"): files stored or EA RefPack (kept as its opcodes), by their paths",
    dk2_recognise,
    dk2_list,
    dk2_decode,
    dk2_encoded_size,
    dk2_encoder_open,
    dk2_encode,
    dk2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dk2_record_kept
};

const vg_plugin vg_plugin_dk2wad2 = {
    VG_PLUGIN_ABI,
    "DK2WAD",
    2,
    "Dungeon Keeper 2's WAD (\"DWFB\"): files stored or EA RefPack (by the LZ model, else its opcodes), by their paths",
    dk2_recognise,
    dk2_list,
    dk2_decode2,
    dk2_encoded_size2,
    dk2_encoder_open2,
    dk2_encode,
    dk2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dk2_record_kept2
};

const vg_plugin vg_plugin_dk2wad3 = {
    VG_PLUGIN_ABI,
    "DK2WAD",
    3,
    "Dungeon Keeper 2's WAD (\"DWFB\"): files stored or EA RefPack made again exactly by Bullfrog's RefPack encoder (else refused), by their paths; record DK2WAD/3",
    dk2_recognise,
    dk2_list,
    dk2_decode3,
    dk2_encoded_size3,
    dk2_encoder_open3,
    dk2_encode,
    dk2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = dk2_record_kept3
};

/* ---- record_kept (vgplugin.h): a RefPack piece's ops and (version 2) the LZ model's body are kept, and so is a RAW
 * piece's compressed bytes; stored pieces and the gaps are layout ---- */
static uint64_t dk2_kept(const vg_reader *record, const unsigned char *magic)
{
    char err[160];
    unsigned char h[REC_HDR];
    if (rd(record, 0, h, REC_HDR) != VG_OK) return UINT64_MAX;
    vg_reader none = { NULL, rd64(h + 16), NULL };   /* the content's size as the record states it: never read */
    denc *e = load(&none, record, magic, err, sizeof err);
    if (!e) return UINT64_MAX;
    uint64_t kept = 0;
    for (size_t k = 0; k < e->ns; ++k) kept += e->s[k].kind == 2 || e->s[k].kind == 4 ? e->s[k].ops_n : e->s[k].kind == 3 ? e->s[k].n : 0;
    denc_free(e);
    return kept;
}
static uint64_t dk2_record_kept(const vg_reader *record) { return dk2_kept(record, MAGIC); }
static uint64_t dk2_record_kept2(const vg_reader *record) { return dk2_kept(record, MAGIC2); }
static uint64_t dk2_record_kept3(const vg_reader *record) { return dk2_kept(record, MAGIC3); }   /* (kind 5, RPX: layout, 0) */
