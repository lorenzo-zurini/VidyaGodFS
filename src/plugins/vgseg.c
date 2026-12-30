/* vgseg.c - a container as pieces and gaps (vgseg.h). */
#include "vgseg.h"

#include "arcnames.h"
#include "deflate.h"
#include "dizip.h"
#include "lzmodel.h"
#include "yaz0nx.h"
#include "yaz0mk8.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define F_KIND 15u
#define F_ADLER 16u
#define F_GAPRAW 32u
#define F_YFAM 64u
#define F_YMOD 128u   /* a Yaz0 stream's ops as the LZ model's body (vgs_decode_m with lzmodel set) */
#define F_YNX 256u   /* a Yaz0 stream Nintendo's Wii U / Switch encoder makes again (yaz0nx.h; vgs_decode_m, lzmodel bit 1) */
#define F_YMK8 512u   /* a Yaz0 stream Mario Kart 8 Deluxe's run-time encoder makes again (yaz0mk8.h; lzmodel bit 6, arc-lzss3) */
#define F_ALL 1023u
#define INDEX_MAX (512ull << 20)
#define CP_FIELDS 7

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

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}
static void vb_free(vbuf *b) { free(b->p); memset(b, 0, sizeof *b); }

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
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

/* ---- the plan ----------------------------------------------------------------------------------------------------- */

static int before(const vgs_piece *a, size_t ia, const vgs_piece *b, size_t ib)
{
    if (a->at != b->at) return a->at < b->at;
    if (a->n != b->n) return a->n < b->n;
    return ia < ib;
}

static void sort_ix(size_t *ix, size_t *tmp, size_t n, const vgs_piece *p)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ix(ix, tmp, h, p);
    sort_ix(ix + h, tmp, n - h, p);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) tmp[k++] = before(&p[ix[j]], ix[j], &p[ix[i]], ix[i]) ? ix[j++] : ix[i++];
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

void vgs_plan_free(vgs_plan *plan)
{
    free(plan->p);
    free(plan->content_at);
    memset(plan, 0, sizeof *plan);
}

int vgs_plan_make(const vgs_piece *in, size_t n, uint64_t container_size, vgs_plan *plan, size_t *idx, const char *who,
                  char *err, size_t errlen)
{
    memset(plan, 0, sizeof *plan);
    plan->container_size = container_size;
    if (n > VG_MAX_EXTENTS) { seterr(err, errlen, "%s: more than %u pieces", who, VG_MAX_EXTENTS); return VG_ERR; }
    size_t *ix = malloc((n ? n : 1) * sizeof *ix), *tmp = malloc((n ? n : 1) * sizeof *tmp);
    plan->p = malloc((n ? n : 1) * sizeof *plan->p);
    plan->content_at = malloc((n ? n : 1) * sizeof *plan->content_at);
    if (!ix || !tmp || !plan->p || !plan->content_at) { free(ix); free(tmp); vgs_plan_free(plan); seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    size_t m = 0;
    for (size_t i = 0; i < n; ++i) {
        if (idx) idx[i] = SIZE_MAX;
        const vgs_piece *q = &in[i];
        if (!q->n) continue;
        if (q->at > container_size || q->n > container_size - q->at) {
            free(ix); free(tmp); vgs_plan_free(plan);
            seterr(err, errlen, "%s: a file's data (%llu bytes at %llu) runs past the end", who, (unsigned long long)q->n, (unsigned long long)q->at);
            return VG_ERR;
        }
        if (q->kind != VGS_STORED && q->kind != VGS_ZLIB && q->kind != VGS_DEFLATE && q->kind != VGS_YAZ0) {
            free(ix); free(tmp); vgs_plan_free(plan); seterr(err, errlen, "%s: a piece of an unknown kind", who); return VG_ERR;
        }
        if (q->kind == VGS_STORED ? q->dn != q->n : (q->n > VGS_PIECE_MAX || q->dn > VGS_PIECE_MAX)) {
            free(ix); free(tmp); vgs_plan_free(plan);
            seterr(err, errlen, "%s: a compressed file at %llu larger than %llu bytes", who, (unsigned long long)q->at, (unsigned long long)VGS_PIECE_MAX);
            return VG_ERR;
        }
        ix[m++] = i;
    }
    sort_ix(ix, tmp, m, in);
    free(tmp);
    uint64_t end = 0, cat = 0;
    for (size_t k = 0; k < m; ++k) {
        const vgs_piece *q = &in[ix[k]];
        if (plan->np) {
            const vgs_piece *l = &plan->p[plan->np - 1];
            if (q->at == l->at && q->n == l->n) {
                if (q->kind != l->kind || q->dn != l->dn) {
                    free(ix); vgs_plan_free(plan);
                    seterr(err, errlen, "%s: two files share the data at %llu but decode it differently", who, (unsigned long long)q->at);
                    return VG_ERR;
                }
                if (idx) idx[ix[k]] = plan->np - 1;
                continue;
            }
        }
        if (q->at < end) {
            free(ix); vgs_plan_free(plan);
            seterr(err, errlen, "%s: two files' data overlap at %llu", who, (unsigned long long)q->at);
            return VG_ERR;
        }
        plan->p[plan->np] = *q;
        plan->content_at[plan->np] = cat;
        if (idx) idx[ix[k]] = plan->np;
        plan->np++;
        cat += q->dn;
        end = q->at + q->n;
    }
    free(ix);
    plan->content_size = cat;
    return VG_OK;
}

/* ---- Yaz0 --------------------------------------------------------------------------------------------------------- */

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

int vgs_yaz0_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dcap, unsigned char *ops, size_t *opsn,
                    size_t *used)
{
    if (n < 16 || memcmp(src, "Yaz0", 4) != 0) return VG_ERR;
    size_t dn = be32(src + 4);
    if (dn > dcap) return VG_ERR;
    size_t s = 16, d = 0, o = 0;
    while (d < dn) {
        if (s >= n) return VG_ERR;
        unsigned code = src[s++];
        if (ops) ops[o++] = (unsigned char)code;
        for (int b = 0; b < 8 && d < dn; ++b, code <<= 1) {
            if (code & 0x80) {
                if (s >= n) return VG_ERR;
                dst[d++] = src[s++];
                continue;
            }
            if (s + 2 > n) return VG_ERR;
            unsigned b1 = src[s], b2 = src[s + 1];
            size_t len = b1 >> 4, dist = ((size_t)(b1 & 15) << 8 | b2) + 1;
            if (ops) { ops[o++] = (unsigned char)b1; ops[o++] = (unsigned char)b2; }
            s += 2;
            if (len == 0) {
                if (s >= n) return VG_ERR;
                if (ops) ops[o++] = src[s];
                len = (size_t)src[s++] + 0x12;
            } else len += 2;
            if (dist > d || len > dn - d) return VG_ERR;
            for (size_t k = 0; k < len; ++k, ++d) dst[d] = dst[d - dist];
        }
    }
    if (opsn) *opsn = o;
    *used = s;
    return VG_OK;
}

int vgs_yaz0_rebuild(const unsigned char *hdr, const unsigned char *ops, size_t opsn, const unsigned char *dec, size_t dn,
                     unsigned char *out, size_t used)
{
    if (used < 16 || be32(hdr + 4) != dn) return VG_ERR;
    memcpy(out, hdr, 16);
    size_t s = 16, d = 0, o = 0;
    while (d < dn) {
        if (o >= opsn || s >= used) return VG_ERR;
        unsigned code = ops[o++];
        out[s++] = (unsigned char)code;
        for (int b = 0; b < 8 && d < dn; ++b, code <<= 1) {
            if (code & 0x80) {
                if (s >= used) return VG_ERR;
                out[s++] = dec[d++];
                continue;
            }
            if (o + 2 > opsn || s + 2 > used) return VG_ERR;
            unsigned b1 = ops[o++], b2 = ops[o++];
            out[s++] = (unsigned char)b1;
            out[s++] = (unsigned char)b2;
            size_t len = b1 >> 4, dist = ((size_t)(b1 & 15) << 8 | b2) + 1;
            if (len == 0) {
                if (o >= opsn || s >= used) return VG_ERR;
                len = (size_t)ops[o] + 0x12;
                out[s++] = ops[o++];
            } else len += 2;
            if (dist > d || len > dn - d) return VG_ERR;
            d += len;
        }
    }
    return o == opsn && s == used ? VG_OK : VG_ERR;
}

/* Nintendo's GameCube-era Yaz0 encoder, as it is known from its output (the "nintendoEnc" of thakis' yaz0enc): at each
 * position the longest match (3 to 0x111 bytes, never past the end) within the 0x1000 bytes before it, the earliest of
 * equally long ones; when one is found, the match one byte later is looked at too, and when that one is at least 2
 * bytes longer, a literal goes first and that match after it. Here with hash chains over 3-byte prefixes (a match
 * shorter than 3 is no match), walked from the oldest candidate in the window (stopping at a match of the longest
 * length allowed): the same choices. */
typedef struct ynin { const unsigned char *d; size_t n, inserted; uint32_t *first, *last, *next; } ynin;
#define YH(p) ((((uint32_t)(p)[0] << 16) ^ ((uint32_t)(p)[1] << 8) ^ (p)[2]) * 2654435761u >> 16)

/* Each 3-byte prefix's positions are a list, oldest first (1-based; 0 ends it); positions before the window are dropped
 * from its front as searches move on (searches only ever move forward). */
static size_t ynin_find(ynin *y, size_t pos, size_t *mp)
{
    size_t lim = y->n - pos < 0x111 ? y->n - pos : 0x111;
    if (lim < 3) return 1;
    for (; y->inserted < pos; ++y->inserted) {
        size_t p = y->inserted;
        if (p + 3 > y->n) break;
        uint32_t h = YH(y->d + p);
        y->next[p] = 0;
        if (y->last[h]) y->next[y->last[h] - 1] = (uint32_t)p + 1; else y->first[h] = (uint32_t)p + 1;
        y->last[h] = (uint32_t)p + 1;
    }
    size_t start = pos > 0x1000 ? pos - 0x1000 : 0, best = 0;
    uint32_t h = YH(y->d + pos);
    while (y->first[h] && y->first[h] - 1 < start) { y->first[h] = y->next[y->first[h] - 1]; if (!y->first[h]) y->last[h] = 0; }
    for (uint32_t c = y->first[h]; c && c - 1 < pos; c = y->next[c - 1]) {
        const unsigned char *a = y->d + c - 1, *b = y->d + pos;
        if (best && a[best] != b[best]) continue;          /* it cannot be longer than the best */
        size_t L = 0;
        while (L < lim && a[L] == b[L]) ++L;
        if (L > best) { best = L; *mp = c - 1; if (best == lim) break; }
    }
    return best >= 3 ? best : 1;
}

/* The stream (header hdr) of d[0, n) by Nintendo's encoder into out (cap bytes); its length, or SIZE_MAX when it
 * would pass cap or, with expect, differ from expect's bytes (stopping there). */
static size_t yaz0_nintendo(const unsigned char *hdr, const unsigned char *d, size_t n, unsigned char *out, size_t cap,
                            const unsigned char *expect)
{
    ynin *y = malloc(sizeof *y);
    uint32_t *first = calloc(65536, sizeof *first), *last = calloc(65536, sizeof *last), *next = malloc((n ? n : 1) * sizeof *next);
    size_t op = SIZE_MAX;
    if (!y || !first || !last || !next || cap < 16) goto done;
    y->d = d; y->n = n; y->inserted = 0; y->first = first; y->last = last; y->next = next;
    memcpy(out, hdr, 16);
    if (expect && memcmp(out, expect, 16) != 0) goto done;
    size_t o = 16, pos = 0, mp = 0, nb1 = 0, mp1 = 0;
    int pending = 0;
    while (pos < n) {
        if (o >= cap) goto done;
        size_t ca = o++;
        unsigned code = 0;
        for (int b = 0; b < 8 && pos < n; ++b) {
            size_t nb;
            if (pending) { nb = nb1; mp = mp1; pending = 0; }
            else {
                nb = ynin_find(y, pos, &mp);
                if (nb >= 3) { nb1 = ynin_find(y, pos + 1, &mp1); if (nb1 >= nb + 2) { nb = 1; pending = 1; } }
            }
            if (nb < 3) {
                if (o >= cap) goto done;
                code |= 0x80u >> b;
                out[o++] = d[pos++];
            } else {
                size_t dist = pos - mp - 1;
                if (o + 3 > cap) goto done;
                if (nb >= 0x12) { out[o++] = (unsigned char)(dist >> 8); out[o++] = (unsigned char)dist; out[o++] = (unsigned char)(nb - 0x12); }
                else { out[o++] = (unsigned char)(((nb - 2) << 4) | (dist >> 8)); out[o++] = (unsigned char)dist; }
                pos += nb;
            }
        }
        out[ca] = (unsigned char)code;
        if (expect && memcmp(out + ca, expect + ca, o - ca) != 0) goto done;
    }
    op = o;
done:
    free(y);
    free(first);
    free(last);
    free(next);
    return op;
}

/* ---- the record's layout, as an encoder reads it ------------------------------------------------------------------ */

typedef struct epiece {
    uint64_t at, n, dn, pad, used, unit_n;
    uint32_t flags;
    uint64_t gap_n, gap_at;        /* gap_at: in the gaps (lit) or, when raw, in the record */
    uint64_t body_at, content_at;
    vgd_checkpoint *cp;
    size_t ncp;
} epiece;

typedef struct elayout {
    uint64_t container_size, content_size, np, final_gap, final_gap_at;
    int final_raw;
    epiece *p;
    vgd_checkpoint *cps;
    unsigned char *lit;
    uint64_t lit_n;
} elayout;

static void free_elayout(elayout *L)
{
    free(L->p);
    free(L->cps);
    free(L->lit);
    memset(L, 0, sizeof *L);
}

static uint64_t tail_n(const epiece *q)
{
    switch (q->flags & F_KIND) {
    case VGS_ZLIB: return q->n - 2 - q->used - ((q->flags & F_ADLER) ? 4 : 0);
    case VGS_DEFLATE:
    case VGS_YAZ0: return q->n - q->used;
    default: return 0;
    }
}

static uint64_t body_n(const epiece *q)
{
    switch (q->flags & F_KIND) {
    case VGS_ZLIB: return 2 + q->unit_n + tail_n(q);
    case VGS_DEFLATE: return q->unit_n + tail_n(q);
    case VGS_YAZ0: return 16 + q->unit_n + tail_n(q);
    case VGS_RAW: return q->n;
    default: return 0;
    }
}

static int inflate_all(const vg_reader *r, uint64_t at, uint64_t zn, unsigned char *out, uint64_t n)
{
    unsigned char *z = malloc(zn ? (size_t)zn : 1);
    if (!z || rd(r, at, z, (size_t)zn) != VG_OK) { free(z); return VG_ERR; }
    uLongf got = (uLongf)n;
    int zr = uncompress(out, &got, z, (uLong)zn);
    free(z);
    return zr == Z_OK && got == n ? VG_OK : VG_ERR;
}

static int load_layout(const char *magic, const char *who, const vg_reader *record, uint64_t content_size, elayout *L,
                       char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char t[VGS_TRAILER];
    if (record->size < VGS_TRAILER || rd(record, record->size - VGS_TRAILER, t, VGS_TRAILER) != VG_OK || memcmp(t, magic, 8) != 0) {
        seterr(err, errlen, "%s: the record is not one of this plugin's", who); return VG_ERR;
    }
    L->container_size = rd64(t + 8);
    L->content_size = rd64(t + 16);
    uint64_t lit_at = rd64(t + 24), lit_zn = rd64(t + 32), lit_n = rd64(t + 40);
    uint64_t ix_at = rd64(t + 48), ix_zn = rd64(t + 56), ix_n = rd64(t + 64);
    L->np = rd64(t + 72);
    L->final_gap = rd64(t + 80);
    uint64_t rend = record->size - VGS_TRAILER;
    if (L->content_size != content_size) { seterr(err, errlen, "%s: the content is not the size its record says", who); return VG_ERR; }
    if (lit_at > rend || lit_zn > rend - lit_at || ix_at != lit_at + lit_zn || ix_zn != rend - ix_at || lit_n > VGS_LIT_MAX ||
        ix_n > INDEX_MAX || lit_zn > lit_n + lit_n / 100 + 1024 || ix_zn > ix_n + ix_n / 100 + 1024 || L->np > VG_MAX_EXTENTS ||
        L->np > ix_n || rd64(t + 88) != 0) {
        seterr(err, errlen, "%s: the record's trailer is not consistent", who); return VG_ERR;
    }
    L->lit = malloc(lit_n ? (size_t)lit_n : 1);
    unsigned char *ix = malloc(ix_n ? (size_t)ix_n : 1);
    L->p = calloc(L->np ? (size_t)L->np : 1, sizeof *L->p);
    if (!L->lit || !ix || !L->p) { free(ix); seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    L->lit_n = lit_n;
    if (inflate_all(record, lit_at, lit_zn, L->lit, lit_n) != VG_OK || inflate_all(record, ix_at, ix_zn, ix, ix_n) != VG_OK) {
        free(ix); seterr(err, errlen, "%s: the record's gaps or index do not decompress", who); return VG_ERR;
    }
    size_t i = 0, n = (size_t)ix_n;
    uint64_t pos = 0, cat = 0, rat = 0, lat = 0, total_cp = 0;
    int bad = 0;
    /* first pass: the pieces; checkpoints are counted, then read in a second pass */
    size_t cp_start = 0;
    for (uint64_t k = 0; k < L->np && !bad; ++k) {
        epiece *q = &L->p[k];
        uint64_t fl, ncp = 0;
        if (iv(ix, n, &i, &fl) || fl > F_ALL || iv(ix, n, &i, &q->gap_n) || iv(ix, n, &i, &q->n) || iv(ix, n, &i, &q->dn) ||
            iv(ix, n, &i, &q->pad) || iv(ix, n, &i, &q->used) || iv(ix, n, &i, &q->unit_n)) { bad = 1; break; }
        q->flags = (uint32_t)fl;
        unsigned kind = q->flags & F_KIND;
        if (kind != VGS_STORED && kind != VGS_ZLIB && kind != VGS_DEFLATE && kind != VGS_YAZ0 && kind != VGS_RAW) { bad = 1; break; }
        if ((q->flags & F_ADLER) && kind != VGS_ZLIB) { bad = 1; break; }
        if (q->n == 0 || q->gap_n > L->container_size - pos || q->n > L->container_size - pos - q->gap_n) { bad = 1; break; }
        q->at = pos + q->gap_n;
        if (kind == VGS_STORED ? (q->dn != q->n || q->pad || q->used || q->unit_n) : (q->dn > VGS_PIECE_MAX || q->n > VGS_PIECE_MAX)) { bad = 1; break; }
        if (kind == VGS_RAW ? (q->pad != q->dn || q->used || q->unit_n) : q->pad > q->dn) { bad = 1; break; }
        if (kind == VGS_ZLIB) {
            if (q->n < 3 || q->used == 0 || q->used > q->n - 2 - ((q->flags & F_ADLER) ? 4 : 0) || q->unit_n == 0) { bad = 1; break; }
        } else if (kind == VGS_DEFLATE) {
            if (q->used == 0 || q->used > q->n || q->unit_n == 0) { bad = 1; break; }
        } else if (kind == VGS_YAZ0) {
            if (q->used < 16 || q->used > q->n || q->unit_n > q->used - 16 || ((q->flags & (F_YFAM | F_YNX | F_YMK8)) && q->unit_n)) { bad = 1; break; }
        }
        if ((q->flags & F_YFAM) && kind != VGS_YAZ0) { bad = 1; break; }
        if ((q->flags & F_YMOD) && (kind != VGS_YAZ0 || (q->flags & F_YFAM) || q->unit_n < 8)) { bad = 1; break; }
        if ((q->flags & F_YNX) && (kind != VGS_YAZ0 || (q->flags & (F_YFAM | F_YMOD)))) { bad = 1; break; }
        if ((q->flags & F_YMK8) && (kind != VGS_YAZ0 || (q->flags & (F_YFAM | F_YMOD | F_YNX)))) { bad = 1; break; }
        if (kind == VGS_ZLIB || kind == VGS_DEFLATE) {
            if (iv(ix, n, &i, &ncp) || ncp > (ix_n - i) / CP_FIELDS) { bad = 1; break; }
            for (uint64_t c = 0; c < ncp * CP_FIELDS; ++c) { uint64_t v; if (iv(ix, n, &i, &v)) { bad = 1; break; } }
            q->ncp = (size_t)ncp;
            total_cp += ncp;
        }
        if (q->flags & F_GAPRAW) { q->gap_at = rat; if (q->gap_n > rend - rat) { bad = 1; break; } rat += q->gap_n; }
        else { q->gap_at = lat; if (q->gap_n > lit_n - lat) { bad = 1; break; } lat += q->gap_n; }
        q->body_at = rat;
        uint64_t bs = body_n(q);
        if (bs > lit_at - rat) { bad = 1; break; }
        rat += bs;
        q->content_at = cat;
        if (q->dn > L->content_size - cat) { bad = 1; break; }
        cat += q->dn;
        pos = q->at + q->n;
    }
    uint64_t ffl = 0;
    if (!bad && (iv(ix, n, &i, &ffl) || (ffl & ~(uint64_t)F_GAPRAW))) bad = 1;
    if (!bad) {
        L->final_raw = (ffl & F_GAPRAW) != 0;
        if (L->container_size - pos != L->final_gap) bad = 1;
        else if (L->final_raw) { L->final_gap_at = rat; if (L->final_gap > lit_at - rat) bad = 1; else rat += L->final_gap; }
        else { L->final_gap_at = lat; if (L->final_gap > lit_n - lat) bad = 1; else lat += L->final_gap; }
    }
    if (bad || i != n || cat != L->content_size || rat != lit_at || lat != lit_n) {
        free(ix); seterr(err, errlen, "%s: the record's index is not consistent", who); return VG_ERR;
    }
    /* the checkpoints */
    L->cps = calloc(total_cp ? (size_t)total_cp : 1, sizeof *L->cps);
    if (!L->cps) { free(ix); seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    i = 0;
    for (uint64_t k = 0; k < L->np; ++k) {
        epiece *q = &L->p[k];
        uint64_t v;
        for (int f = 0; f < 7; ++f) iv(ix, n, &i, &v);
        unsigned kind = q->flags & F_KIND;
        if (kind != VGS_ZLIB && kind != VGS_DEFLATE) continue;
        iv(ix, n, &i, &v);
        q->cp = L->cps + cp_start;
        uint64_t ubeg = q->body_at + (kind == VGS_ZLIB ? 2 : 0);
        for (size_t c = 0; c < q->ncp; ++c) {
            vgd_checkpoint *p = &q->cp[c];
            uint64_t f[CP_FIELDS];
            for (int x = 0; x < CP_FIELDS; ++x) iv(ix, n, &i, &f[x]);
            p->obit = f[0]; p->cpos = f[1]; p->rbit = f[2] + ubeg * 8; p->hbit = f[3] ? f[3] - 1 + ubeg * 8 : 0;
            p->mode = (uint8_t)f[4]; p->final = (uint8_t)f[5]; p->partial = (uint8_t)f[6];
            if (f[4] > 2 || f[5] > 1 || f[6] > 255 || p->rbit > (ubeg + q->unit_n) * 8 || p->hbit > (ubeg + q->unit_n) * 8 ||
                p->obit > q->used * 8 || p->cpos > q->dn - q->pad || (c == 0 && (p->obit || p->cpos || p->mode))) bad = 1;
        }
        cp_start += q->ncp;
    }
    free(ix);
    if (bad) { seterr(err, errlen, "%s: the record's checkpoints are not consistent", who); return VG_ERR; }
    return VG_OK;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct senc {
    elayout L;
    const vg_reader *content, *record;
    const char *who;
    vgu_cursor *cur;
    uint64_t cur_piece;            /* the piece the unit cursor is open on, or UINT64_MAX */
    uint64_t ad_piece;             /* the piece whose Adler-32 ad is, or UINT64_MAX */
    uint32_t ad;
    unsigned char *yz;             /* a Yaz0 piece's stream, made whole */
    uint64_t yz_piece;
    lzm_ctx *lzx;               /* F_YMOD: the model's buffers */
    uint8_t *izimg;                /* (arc-oldzip) Info-ZIP's carried window before piece iz_before, in mode iz_mode */
    uint64_t iz_before;
    int iz_mode;
} senc;

void vgs_encoder_close(void *h)
{
    senc *e = h;
    if (!e) return;
    free_elayout(&e->L);
    vgu_cursor_free(e->cur);
    free(e->yz);
    free(e->izimg);
    lzm_ctx_free(e->lzx);
    free(e);
}

uint64_t vgs_encoded_size(const char *magic, const char *who, const vg_reader *content, const vg_reader *record, char *err,
                          size_t errlen)
{
    unsigned char t[VGS_TRAILER];
    if (record->size < VGS_TRAILER || rd(record, record->size - VGS_TRAILER, t, VGS_TRAILER) != VG_OK || memcmp(t, magic, 8) != 0) {
        seterr(err, errlen, "%s: the record is not one of this plugin's", who); return UINT64_MAX;
    }
    if (rd64(t + 16) != content->size) { seterr(err, errlen, "%s: the content is not the size its record says", who); return UINT64_MAX; }
    return rd64(t + 8);
}

void *vgs_encoder_open(const char *magic, const char *who, const vg_reader *content, const vg_reader *record, char *err,
                       size_t errlen)
{
    senc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "%s: out of memory", who); return NULL; }
    e->content = content;
    e->record = record;
    e->who = who;
    e->cur_piece = e->ad_piece = e->yz_piece = e->iz_before = UINT64_MAX;
    if (load_layout(magic, who, record, content->size, &e->L, err, errlen) != VG_OK) { vgs_encoder_close(e); return NULL; }
    e->cur = vgu_cursor_new();
    if (!e->cur) { vgs_encoder_close(e); seterr(err, errlen, "%s: out of memory", who); return NULL; }
    for (uint64_t i = 0; i < e->L.np; ++i) {
        const epiece *q = &e->L.p[i];
        unsigned kind = q->flags & F_KIND;
        if (kind != VGS_ZLIB && kind != VGS_DEFLATE) continue;
        uint64_t u = q->body_at + (kind == VGS_ZLIB ? 2 : 0);
        char why[512];
        if (vgu_check(e->cur, record, u, u + q->unit_n, why, sizeof why) != VG_OK) {
            seterr(err, errlen, "%s: the stream at byte %llu: %s", who, (unsigned long long)q->at, why);
            vgs_encoder_close(e);
            return NULL;
        }
    }
    return e;
}

static int from_record(senc *e, uint64_t at, void *buf, size_t k, char *err, size_t errlen)
{
    if (rd(e->record, at, buf, k) != VG_OK) { seterr(err, errlen, "%s: the record does not read", e->who); return VG_ERR; }
    return VG_OK;
}

static int from_content(senc *e, uint64_t at, void *buf, size_t k, char *err, size_t errlen)
{
    if (rd(e->content, at, buf, k) != VG_OK) { seterr(err, errlen, "%s: the content does not read", e->who); return VG_ERR; }
    return VG_OK;
}

static int gap_read(senc *e, int raw, uint64_t gap_at, uint64_t off, void *o, size_t k, char *err, size_t errlen)
{
    if (raw) return from_record(e, gap_at + off, o, k, err, errlen);
    memcpy(o, e->L.lit + gap_at + off, k);
    return VG_OK;
}

static size_t mn(uint64_t a, size_t b) { return a < b ? (size_t)a : b; }

/* (arc-oldzip) Info-ZIP's window carried through the container's deflate pieces (zlib and raw deflate, in order, each by
 * its content): before piece i in mode 1 (from zeros), or in mode 2 (the streams made twice over: from the window a
 * whole first pass over every such piece left). Kept for the next piece, so a container read in order costs one pass. */
static int iz_push_piece(senc *e, uint64_t j, dizip_wstate *st, char *err, size_t errlen)
{
    const epiece *q = &e->L.p[j];
    unsigned kind = q->flags & F_KIND;
    if (kind != VGS_ZLIB && kind != VGS_DEFLATE) return VG_OK;
    uint64_t dec = q->dn - q->pad;
    unsigned char tmp[16384];
    memset(st, 0, sizeof *st);
    for (uint64_t p = 0; p < dec;) {
        size_t k = mn(dec - p, sizeof tmp);
        if (from_content(e, q->content_at + p, tmp, k, err, errlen) != VG_OK) return VG_ERR;
        dizip_wpush(e->izimg, st, tmp, k);
        p += k;
    }
    dizip_wend(e->izimg, st);
    return VG_OK;
}
static int iz_window_before(senc *e, uint64_t i, int mode, char *err, size_t errlen)
{
    /* (arc-zipmakers2) mode 3 + k: the mode 1 window before the (k + 1)-th zlib or deflate piece before piece i, that is
     * without the last k + 1 of them (a file the compiler compressed earlier than it stored it) */
    if (mode >= 3) {
        uint64_t back = (uint64_t)mode - 2, j = i;
        while (back && j > 0) {
            --j;
            unsigned kind = e->L.p[j].flags & F_KIND;
            if (kind == VGS_ZLIB || kind == VGS_DEFLATE) --back;
        }
        if (back) { seterr(err, errlen, "%s: a unit whose window leaves out more streams than come before it", e->who); return VG_ERR; }
        return iz_window_before(e, j, 1, err, errlen);
    }
    if (e->iz_before == i && e->iz_mode == mode) return VG_OK;
    if (!e->izimg && !(e->izimg = malloc(DIZIP_WINDOW))) { seterr(err, errlen, "%s: out of memory", e->who); return VG_ERR; }
    dizip_wstate st;
    uint64_t j = 0;
    if (e->iz_before != UINT64_MAX && e->iz_mode == mode && e->iz_before < i) j = e->iz_before;
    else {
        memset(e->izimg, 0, DIZIP_WINDOW);
        if (mode == 2)
            for (uint64_t a = 0; a < e->L.np; ++a) if (iz_push_piece(e, a, &st, err, errlen) != VG_OK) { e->iz_before = UINT64_MAX; return VG_ERR; }
    }
    e->iz_before = UINT64_MAX;
    for (; j < i; ++j) if (iz_push_piece(e, j, &st, err, errlen) != VG_OK) return VG_ERR;
    e->iz_before = i;
    e->iz_mode = mode;
    return VG_OK;
}

/* up to k bytes of piece i from offset off of its range; how many in *got */
static int piece_read(senc *e, uint64_t i, uint64_t off, unsigned char *o, size_t k, size_t *got, char *err, size_t errlen)
{
    const epiece *q = &e->L.p[i];
    unsigned kind = q->flags & F_KIND;
    uint64_t dec = q->dn - q->pad;
    size_t m = mn(q->n - off, k);
    *got = m;
    switch (kind) {
    case VGS_STORED: return from_content(e, q->content_at + off, o, m, err, errlen);
    case VGS_RAW: return from_record(e, q->body_at + off, o, m, err, errlen);
    case VGS_YAZ0: {
        if (off >= q->used) return from_record(e, q->body_at + 16 + q->unit_n + (off - q->used), o, m, err, errlen);
        m = mn(q->used - off, k);
        *got = m;
        if (e->yz_piece != i) {
            e->yz_piece = UINT64_MAX;
            free(e->yz);
            e->yz = NULL;
            unsigned char *hdr_ops = malloc((size_t)(16 + q->unit_n)), *d = malloc(dec ? (size_t)dec : 1), *s = malloc((size_t)q->used + 1);
            int ok = hdr_ops && d && s && rd(e->record, q->body_at, hdr_ops, (size_t)(16 + q->unit_n)) == VG_OK &&
                     rd(e->content, q->content_at, d, (size_t)dec) == VG_OK;
            if (ok && (q->flags & F_YMOD)) {
                char why[160];
                ok = (e->lzx || (e->lzx = lzm_ctx_new())) &&
                     lzm_build(e->lzx, LZM_YAZ0, hdr_ops + 16, (size_t)q->unit_n, d, 0, dec, s, (size_t)q->used, why, sizeof why) == 0 &&
                     memcmp(s, hdr_ops, 16) == 0;
            } else if (ok) {
                ok = (q->flags & F_YMK8)   ? yaz0mk8_encode(hdr_ops, d, (size_t)dec, s, (size_t)q->used, NULL) == q->used
                   : (q->flags & F_YNX)    ? yaz0nx_encode(hdr_ops, d, (size_t)dec, s, (size_t)q->used, NULL) == q->used
                   : (q->flags & F_YFAM) ? yaz0_nintendo(hdr_ops, d, (size_t)dec, s, (size_t)q->used + 1, NULL) == q->used
                                         : vgs_yaz0_rebuild(hdr_ops, hdr_ops + 16, (size_t)q->unit_n, d, (size_t)dec, s, (size_t)q->used) == VG_OK;
            }
            free(hdr_ops);
            free(d);
            if (!ok) { free(s); seterr(err, errlen, "%s: the Yaz0 stream at byte %llu is not made again", e->who, (unsigned long long)q->at); return VG_ERR; }
            e->yz = s;
            e->yz_piece = i;
        }
        memcpy(o, e->yz + off, m);
        return VG_OK;
    }
    default: break;
    }
    /* zlib or deflate: [header] unit [Adler-32] tail */
    uint64_t ub = q->body_at;
    if (kind == VGS_ZLIB) {
        if (off < 2) { m = mn(2 - off, k); *got = m; return from_record(e, q->body_at + off, o, m, err, errlen); }
        off -= 2;
        ub += 2;
    }
    if (off < q->used) {
        m = mn(q->used - off, k);
        *got = m;
        if (e->cur_piece != i) {
            vgu_unit u = { ub, ub + q->unit_n, q->content_at, dec, 0, q->used, q->used, q->ncp ? q->cp : NULL, q->ncp, NULL };
            /* (arc-oldzip) an Info-ZIP unit whose window is carried: the window the pieces before left */
            int mode = vgu_iz_carried(e->record, ub, ub + q->unit_n);
            if (mode < 0) { seterr(err, errlen, "%s: the stream at byte %llu: a unit that does not read", e->who, (unsigned long long)q->at); return VG_ERR; }
            if (mode) {
                if (iz_window_before(e, i, mode, err, errlen) != VG_OK) return VG_ERR;
                u.izwindow = e->izimg;
            }
            e->cur_piece = UINT64_MAX;
            if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
            e->cur_piece = i;
        }
        if (vgu_cursor_read(e->cur, off, o, m, err, errlen) != VG_OK) { e->cur_piece = UINT64_MAX; return VG_ERR; }
        return VG_OK;
    }
    off -= q->used;
    uint64_t tb = ub + q->unit_n;
    if (q->flags & F_ADLER) {
        if (off < 4) {
            if (e->ad_piece != i) {
                uint32_t ad = (uint32_t)adler32(0, NULL, 0);
                unsigned char tmp[65536];
                for (uint64_t p = 0; p < dec;) {
                    size_t c = mn(dec - p, sizeof tmp);
                    if (from_content(e, q->content_at + p, tmp, c, err, errlen) != VG_OK) return VG_ERR;
                    ad = (uint32_t)adler32(ad, tmp, (uInt)c);
                    p += c;
                }
                e->ad = ad;
                e->ad_piece = i;
            }
            unsigned char t4[4] = { (unsigned char)(e->ad >> 24), (unsigned char)(e->ad >> 16), (unsigned char)(e->ad >> 8), (unsigned char)e->ad };
            m = mn(4 - off, k);
            *got = m;
            memcpy(o, t4 + off, m);
            return VG_OK;
        }
        off -= 4;
    }
    m = mn(tail_n(q) - off, k);
    *got = m;
    return from_record(e, tb + off, o, m, err, errlen);
}

int vgs_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    senc *e = h;
    const elayout *L = &e->L;
    unsigned char *o = buf;
    if (at > L->container_size || n > L->container_size - at) { seterr(err, errlen, "%s: read past the container's end", e->who); return VG_ERR; }
    while (n) {
        size_t k;
        /* the first piece that ends after `at` */
        uint64_t lo = 0, hi = L->np;
        while (lo < hi) {
            uint64_t mid = (lo + hi) / 2;
            if (L->p[mid].at + L->p[mid].n <= at) lo = mid + 1; else hi = mid;
        }
        const epiece *q = lo < L->np ? &L->p[lo] : NULL;
        if (!q) {
            uint64_t gs = L->container_size - L->final_gap;
            k = mn(L->container_size - at, n);
            if (gap_read(e, L->final_raw, L->final_gap_at, at - gs, o, k, err, errlen) != VG_OK) return VG_ERR;
        } else if (at < q->at) {
            uint64_t gs = q->at - q->gap_n;
            k = mn(q->at - at, n);
            if (gap_read(e, (q->flags & F_GAPRAW) != 0, q->gap_at, at - gs, o, k, err, errlen) != VG_OK) return VG_ERR;
        } else if (piece_read(e, lo, at - q->at, o, n, &k, err, errlen) != VG_OK) return VG_ERR;
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

/* a writer that counts, and keeps a copy while `keep` is set and the copies stay under their bound */
typedef struct tee { vg_writer *w; uint64_t n; vbuf *copy; int keep; uint64_t *budget; } tee;
static int tee_write(void *ctx, const void *b, size_t n)
{
    tee *t = ctx;
    if (t->w->write(t->w->ctx, b, n) != VG_OK) return VG_ERR;
    t->n += n;
    if (t->keep && t->copy && *t->budget) {
        if (n > *t->budget) { *t->budget = 0; vb_free(t->copy); }
        else { *t->budget -= n; vb_put(t->copy, b, n); if (t->copy->oom) { *t->budget = 0; vb_free(t->copy); } }
    }
    return VG_OK;
}

static int copy_range(const vg_reader *r, uint64_t at, uint64_t n, vg_writer *w, unsigned char *buf, size_t bufn)
{
    while (n) {
        size_t k = mn(n, bufn);
        if (rd(r, at, buf, k) != VG_OK || w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
        at += k;
        n -= k;
    }
    return VG_OK;
}

static int write_zeros(vg_writer *w, uint64_t n)
{
    static const unsigned char z[4096];
    while (n) {
        size_t k = mn(n, sizeof z);
        if (w->write(w->ctx, z, k) != VG_OK) return VG_ERR;
        n -= k;
    }
    return VG_OK;
}

/* Inflates the raw deflate stream at [at, at + n) without keeping its bytes: the bytes it uses and makes, and their
 * Adler-32. 1: a whole stream of at most max bytes; 0: not. */
static int zpre_w(const vg_reader *c, uint64_t at, uint64_t n, uint64_t max, uint64_t *used, uint64_t *made, uint32_t *adler,
                  unsigned char *ib, unsigned char *ob, size_t bufn, uint8_t *img);
static int zpre(const vg_reader *c, uint64_t at, uint64_t n, uint64_t max, uint64_t *used, uint64_t *made, uint32_t *adler,
                unsigned char *ib, unsigned char *ob, size_t bufn)
{
    return zpre_w(c, at, n, max, used, made, adler, ib, ob, bufn, NULL);
}
/* (arc-oldzip) zpre, its output also pushed through Info-ZIP's window img when given (dizip_wpush, then dizip_wend) */
static int zpre_w(const vg_reader *c, uint64_t at, uint64_t n, uint64_t max, uint64_t *used, uint64_t *made, uint32_t *adler,
                  unsigned char *ib, unsigned char *ob, size_t bufn, uint8_t *img)
{
    dizip_wstate wst = { 0 };
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return 0;
    uint64_t in = 0, out = 0;
    uint32_t ad = (uint32_t)adler32(0, NULL, 0);
    int r = Z_OK;
    while (r == Z_OK) {
        if (z.avail_in == 0) {
            if (in >= n) break;
            size_t k = mn(n - in, bufn);
            if (rd(c, at + in, ib, k) != VG_OK) break;
            in += k;
            z.next_in = ib;
            z.avail_in = (uInt)k;
        }
        z.next_out = ob;
        z.avail_out = (uInt)bufn;
        r = inflate(&z, Z_NO_FLUSH);
        size_t got = bufn - z.avail_out;
        ad = (uint32_t)adler32(ad, ob, (uInt)got);
        if (img) dizip_wpush(img, &wst, ob, got);
        out += got;
        if (out > max) { r = Z_DATA_ERROR; break; }
        if (r == Z_BUF_ERROR && z.avail_in == 0 && in < n) r = Z_OK;
    }
    int ok = r == Z_STREAM_END;
    if (img) dizip_wend(img, &wst);
    *used = in - z.avail_in;
    *made = out;
    *adler = ad;
    inflateEnd(&z);
    return ok;
}

typedef struct cpvec { vgd_checkpoint *p; size_t n, cap; int oom; } cpvec;
static int cp_add(void *user, const vgd_checkpoint *cp)
{
    cpvec *v = user;
    if (v->n == v->cap) {
        size_t c = v->cap ? v->cap * 2 : 16;
        vgd_checkpoint *q = realloc(v->p, c * sizeof *q);
        if (!q) { v->oom = 1; return VG_ERR; }
        v->p = q;
        v->cap = c;
    }
    v->p[v->n++] = *cp;
    return VG_OK;
}

/* a content reader for the whole check: stored pieces from the container, coded ones from the copy */
typedef struct vcontent { const vg_reader *c; const vgs_plan *plan; const unsigned char *coded; const uint64_t *coded_at; } vcontent;
static int vcontent_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const vcontent *v = ctx;
    unsigned char *o = buf;
    while (n) {
        size_t lo = 0, hi = v->plan->np;
        while (hi - lo > 1) {
            size_t m = (lo + hi) / 2;
            if (v->plan->content_at[m] <= at) lo = m; else hi = m;
        }
        if (lo >= v->plan->np) return VG_ERR;
        const vgs_piece *q = &v->plan->p[lo];
        uint64_t off = at - v->plan->content_at[lo];
        if (off >= q->dn) return VG_ERR;
        size_t k = mn(q->dn - off, n);
        if (q->kind == VGS_STORED) { if (rd(v->c, q->at + off, o, k) != VG_OK) return VG_ERR; }
        else memcpy(o, v->coded + v->coded_at[lo] + off, k);
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}
typedef struct mspan { const unsigned char *p; } mspan;
typedef struct tspan { const unsigned char *p; uint64_t at, n; } tspan;
static int tspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const tspan *t = ctx;
    if (at < t->at || at - t->at > t->n || n > t->n - (at - t->at)) return VG_ERR;
    memcpy(buf, t->p + (at - t->at), n);
    return VG_OK;
}
static int mspan_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((const mspan *)ctx)->p + at, n); return VG_OK; }

int vgs_decode(const vg_reader *c, const vgs_plan *plan, const char *magic, const char *who, vg_writer *content_out,
               vg_writer *record_out, vgs_stats *st_out, char *err, size_t errlen)
{
    return vgs_decode_m(c, plan, magic, who, 0, content_out, record_out, st_out, err, errlen);
}

int vgs_decode_m(const vg_reader *c, const vgs_plan *plan, const char *magic, const char *who, int lzmodel,
                 vg_writer *content_out, vg_writer *record_out, vgs_stats *st_out, char *err, size_t errlen)
{
    lzm_ctx *lzx = NULL;
    lzm_memory lzmem;
    memset(&lzmem, 0, sizeof lzmem);
    lzmem.trust = 1;   /* each body makes its Yaz0 stream again and is compared */
    vgs_stats st;
    memset(&st, 0, sizeof st);
    uint64_t budget = VGS_VERIFY_MAX;
    vbuf ccopy = { 0 }, rcopy = { 0 }, lit = { 0 }, ix = { 0 }, tail = { 0 };
    tee ct = { content_out, 0, &ccopy, 0, &budget }, rt = { record_out, 0, &rcopy, 1, &budget };
    vg_writer content_w = { &ct, tee_write }, record_w = { &rt, tee_write };
    vg_writer *content = &content_w, *record = &record_w;
    size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *ob = malloc(bufn), *ysrc = NULL, *ydst = NULL, *yops = NULL, *yre = NULL;
    uint64_t *coded_at = calloc(plan->np ? plan->np : 1, sizeof *coded_at);
    unsigned char *zl = NULL, *zi = NULL;
    uint8_t *iz1 = NULL, *iz2 = NULL, *izt = NULL;   /* (arc-oldzip, lzmodel bit 3) */
    /* (arc-zipmakers2, lzmodel bit 3) the mode 1 window before each of the last VGU_IZ_BACK_MAX streams (izring[(nring - 1 -
     * k) % MAX] before the last k + 1), for VGU_X_WISEB */
    uint8_t *izring[VGU_IZ_BACK_MAX] = { 0 };
    const unsigned char *izback[VGU_IZ_BACK_MAX];
    size_t nring = 0;
    /* (lzmodel bit 4, arc-smallclosed2: the zlib family's old engines too, zlib 1.0's and 1.1's: JJ2 2; it was bit 3 on its
     * branch, moved at the merge because arc-oldzip's carried Info-ZIP window took bit 3) */
    /* (lzmodel bit 7, arc-zipmakers2: with bit 4, zlib 1.1's engine with the truncation every 8192 symbols too: JJ2 3) */
    vgz_search *zs = (lzmodel & 16) ? vgz_search_new_flags(VGZ_OLD_ZLIB | VGZ_ZLIB11 | ((lzmodel & 128) ? VGZ_ZLIB11T : 0u))
                                    : vgz_search_new();
    cpvec cps = { 0 };
    elayout back;
    memset(&back, 0, sizeof back);
    int rc = VG_ERR;
    if (!buf || !ob || !zs || !coded_at) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    if (plan->content_size && plan->np == 0) { seterr(err, errlen, "%s: internal error: a plan without pieces", who); goto done; }
    /* (arc-oldzip, lzmodel bit 3) Info-ZIP's window carried through the deflate pieces: iz1 from zeros (mode 1), iz2 from
     * the window a whole first pass over them left (mode 2, the streams made twice over), each piece that decodes
     * (zlib or raw deflate) pushed through both once it is a unit */
    if (lzmodel & 8) {
        iz1 = calloc(1, DIZIP_WINDOW); iz2 = calloc(1, DIZIP_WINDOW); izt = malloc(DIZIP_WINDOW);
        if (!iz1 || !iz2 || !izt) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        for (size_t i = 0; i < plan->np; ++i) {
            const vgs_piece *q = &plan->p[i];
            if (q->kind != VGS_ZLIB && q->kind != VGS_DEFLATE) continue;
            unsigned char h2[2] = { 0, 0 };
            uint64_t sat = q->at + (q->kind == VGS_ZLIB ? 2 : 0), sn = q->n - (q->kind == VGS_ZLIB ? 2 : 0), u0 = 0, m0 = 0;
            uint32_t a0 = 0;
            int ok = q->n >= 3;
            if (ok && q->kind == VGS_ZLIB)
                ok = rd(c, q->at, h2, 2) == VG_OK && (h2[0] & 0x0F) == 8 && (h2[0] >> 4) <= 7 && !(h2[1] & 0x20) &&
                     ((unsigned)h2[0] << 8 | h2[1]) % 31 == 0;
            memcpy(izt, iz2, DIZIP_WINDOW);
            if (ok && zpre_w(c, sat, sn, q->dn, &u0, &m0, &a0, buf, ob, bufn, izt) && u0 > 0) memcpy(iz2, izt, DIZIP_WINDOW);
        }
    }
    uint64_t pos = 0;
    for (size_t i = 0; i < plan->np; ++i) {
        const vgs_piece *q = &plan->p[i];
        uint64_t gap = q->at - pos;
        unsigned flags = 0;
        if (gap) {
            if (lit.n + gap <= VGS_LIT_MAX) {
                size_t was = lit.n;
                vb_put(&lit, NULL, 0);
                if (lit.oom) { seterr(err, errlen, "%s: out of memory", who); goto done; }
                /* grow and read in place */
                if (lit.n + gap > lit.cap) {
                    size_t cap = lit.cap ? lit.cap : 4096;
                    while (cap < lit.n + gap) cap *= 2;
                    unsigned char *np = realloc(lit.p, cap);
                    if (!np) { seterr(err, errlen, "%s: out of memory", who); goto done; }
                    lit.p = np;
                    lit.cap = cap;
                }
                if (rd(c, pos, lit.p + was, (size_t)gap) != VG_OK) { seterr(err, errlen, "%s: the container does not read", who); goto done; }
                lit.n += (size_t)gap;
            } else {
                flags |= F_GAPRAW;
                st.gaps_raw++;
                if (copy_range(c, pos, gap, record, buf, bufn) != VG_OK) { seterr(err, errlen, "%s: the record cannot be written", who); goto done; }
            }
        }
        uint64_t body_at = rt.n, used = 0, unit_n = 0, pad = 0, made = 0;
        unsigned kind = q->kind;
        cps.n = 0;
        cps.oom = 0;
        if (kind != VGS_STORED) { coded_at[i] = ccopy.n; ct.keep = 1; }
        if (kind == VGS_STORED) {
            st.stored++;
            ct.keep = 0;
            if (copy_range(c, q->at, q->n, content, buf, bufn) != VG_OK) { seterr(err, errlen, "%s: the content cannot be written", who); goto done; }
        } else if (kind == VGS_ZLIB || kind == VGS_DEFLATE) {
            unsigned char h2[2] = { 0, 0 };
            uint64_t sat = q->at + (kind == VGS_ZLIB ? 2 : 0), sn = q->n - (kind == VGS_ZLIB ? 2 : 0);
            uint32_t ad = 0;
            int ok = q->n >= 3;
            if (ok && kind == VGS_ZLIB)
                ok = rd(c, q->at, h2, 2) == VG_OK && (h2[0] & 0x0F) == 8 && (h2[0] >> 4) <= 7 && !(h2[1] & 0x20) &&
                     ((unsigned)h2[0] << 8 | h2[1]) % 31 == 0;
            ok = ok && zpre(c, sat, sn, q->dn, &used, &made, &ad, buf, ob, bufn) && used > 0;
            if (ok) {
                if (kind == VGS_ZLIB && record->write(record->ctx, h2, 2) != VG_OK) { seterr(err, errlen, "%s: the record cannot be written", who); goto done; }
                uint64_t rec_at = rt.n;
                vgu_decode_args ua = { c, sat, used, made, NULL, 0, content, record, rec_at, cp_add, &cps, zs, NULL, NULL, iz1, iz2 };
                if (iz1) {
                    size_t nb = nring < VGU_IZ_BACK_MAX ? nring : VGU_IZ_BACK_MAX;
                    for (size_t k = 0; k < nb; k++) izback[k] = izring[(nring - 1 - k) % VGU_IZ_BACK_MAX];
                    ua.izback = izback;
                    ua.nizback = nb;
                }
                vgu_decode_result res;
                char why[512];
                /* (lzmodel bit 2: exact only, by the encoders lzmodel >> 8 names: vgu_decode_exact_with) */
                int udr = (lzmodel & 4) ? vgu_decode_exact_with(&ua, (unsigned)(lzmodel >> 8), &res, why, sizeof why) : vgu_decode(&ua, &res, why, sizeof why);
                if (udr != VG_OK) { seterr(err, errlen, "%s: the stream at byte %llu: %s", who, (unsigned long long)sat, why); goto done; }
                if (cps.oom) { seterr(err, errlen, "%s: out of memory", who); goto done; }
                if (res.used != used || res.produced != made || res.record_end != rt.n) {
                    seterr(err, errlen, "%s: the stream at byte %llu does not read the same twice", who, (unsigned long long)sat); goto done;
                }
                unit_n = res.record_end - rec_at;
                if (iz1) {
                    /* (arc-oldzip) the stream's content through both carried windows */
                    uint64_t u1 = 0, m1 = 0;
                    uint32_t a1 = 0;
                    /* (arc-zipmakers2) the window before this stream kept in the ring first */
                    uint8_t **slot = &izring[nring % VGU_IZ_BACK_MAX];
                    if (!*slot && !(*slot = malloc(DIZIP_WINDOW))) { seterr(err, errlen, "%s: out of memory", who); goto done; }
                    memcpy(*slot, iz1, DIZIP_WINDOW);
                    nring++;
                    if (!zpre_w(c, sat, used, made, &u1, &m1, &a1, buf, ob, bufn, iz1) || !zpre_w(c, sat, used, made, &u1, &m1, &a1, buf, ob, bufn, iz2)) {
                        seterr(err, errlen, "%s: the stream at byte %llu does not inflate again", who, (unsigned long long)sat); goto done;
                    }
                }
                if (res.kind == VGU_FAMILY) { if (kind == VGS_ZLIB) st.zfamily++; else st.deflate_family++; cps.n = 0; }
                else if (res.kind == VGU_MODEL) { if (kind == VGS_ZLIB) st.zmodel++; else st.deflate_model++; cps.n = 0; }
                else if (res.kind == VGU_7Z) { st.z7++; cps.n = 0; }
                else if (res.kind >= VGU_7ZX) cps.n = 0;   /* (an exact encoder's unit: no checkpoints) */
                else { if (kind == VGS_ZLIB) st.ztokens++; else st.deflate_tokens++; }
                uint64_t tat = sat + used, tn = sn - used;
                if (kind == VGS_ZLIB && tn >= 4) {
                    unsigned char tb[4];
                    if (rd(c, tat, tb, 4) != VG_OK) { seterr(err, errlen, "%s: the container does not read", who); goto done; }
                    if (be32(tb) == ad) { flags |= F_ADLER; tat += 4; tn -= 4; }
                }
                if (copy_range(c, tat, tn, record, buf, bufn) != VG_OK) { seterr(err, errlen, "%s: the record cannot be written", who); goto done; }
                pad = q->dn - made;
            } else kind = VGS_RAW;
        } else if (kind == VGS_YAZ0) {
            size_t n = (size_t)q->n, dn = (size_t)q->dn, opsn = 0, u = 0;
            unsigned char *s2 = realloc(ysrc, n + 1), *d2 = realloc(ydst, dn ? dn : 1), *o2 = realloc(yops, n), *r2 = realloc(yre, n + 1);
            if (s2) ysrc = s2;
            if (d2) ydst = d2;
            if (o2) yops = o2;
            if (r2) yre = r2;
            if (!s2 || !d2 || !o2 || !r2) { seterr(err, errlen, "%s: out of memory (a Yaz0 stream of %zu bytes)", who, n); goto done; }
            if (rd(c, q->at, ysrc, n) != VG_OK) { seterr(err, errlen, "%s: the container does not read", who); goto done; }
            int ok = n >= 16 && be32(ysrc + 4) == dn && vgs_yaz0_decode(ysrc, n, ydst, dn, yops, &opsn, &u) == VG_OK &&
                     vgs_yaz0_rebuild(ysrc, yops, opsn, ydst, dn, yre, u) == VG_OK && memcmp(yre, ysrc, u) == 0;
            /* (yaz0_nintendo wants room for a 3-byte match even where a 2-byte one ends the stream: versions that read
             * flag 256 give it that byte, so a stream ending so is the family's too; earlier ones decide as they did) */
            if (ok && yaz0_nintendo(ysrc, ydst, dn, yre, (lzmodel & 2) ? u + 1 : u, ysrc) == u) { flags |= F_YFAM; opsn = 0; st.yaz0_family++; }
            else if (ok && (lzmodel & 2) && yaz0nx_encode(ysrc, ydst, dn, yre, u, ysrc) == u) { flags |= F_YNX; opsn = 0; st.yaz0_nx++; }
            /* (lzmodel bit 6, arc-lzss3 12-30: Mario Kart 8 Deluxe's run-time encoder) */
            else if (ok && (lzmodel & 64) && yaz0mk8_encode(ysrc, ydst, dn, yre, u, ysrc) == u) { flags |= F_YMK8; opsn = 0; st.yaz0_mk8++; }
            /* (lzmodel bit 5, arc-lzss3 12-29: Yaz0 pieces exact only, the no fallback ruling: a stream that decodes but
             * that no Nintendo encoder here makes again refuses the container; one that does not decode stays RAW, the
             * damage kept as shipped) */
            if (ok && (lzmodel & 32) && !(flags & (F_YFAM | F_YNX | F_YMK8))) {
                seterr(err, errlen, "%s: the Yaz0 stream at byte %llu (piece %zu): no exact encoder makes it (Nintendo's two tried)",
                       who, (unsigned long long)q->at, i);
                goto done;
            }
            if (ok && lzmodel && opsn) {
                /* the model's body in the ops' place when it makes the stream again in fewer bytes (its ops: the
                 * header then these) */
                unsigned char *mb = NULL, *o16 = malloc(opsn + 16);
                size_t nb = 0;
                char why[160];
                if (!o16 || (!lzx && !(lzx = lzm_ctx_new()))) { free(o16); seterr(err, errlen, "%s: out of memory", who); goto done; }
                memcpy(o16, ysrc, 16);
                memcpy(o16 + 16, yops, opsn);
                int m = lzm_make(lzx, LZM_YAZ0, o16, opsn + 16, ydst, 0, dn, &lzmem, &mb, &nb, why, sizeof why);
                free(o16);
                if (m < 0) { seterr(err, errlen, "%s: out of memory", who); goto done; }
                if (m && nb < opsn && lzm_build(lzx, LZM_YAZ0, mb, nb, ydst, 0, dn, yre, u, why, sizeof why) == 0 && memcmp(yre, ysrc, u) == 0) {
                    memcpy(yops, mb, nb);
                    opsn = nb;
                    flags |= F_YMOD;
                    st.yaz0_model++;
                }
                free(mb);
            }
            if (ok) {
                st.yaz0++;
                used = u;
                unit_n = opsn;
                made = dn;
                if (record->write(record->ctx, ysrc, 16) != VG_OK || (opsn && record->write(record->ctx, yops, opsn) != VG_OK) ||
                    (n > u && record->write(record->ctx, ysrc + u, n - u) != VG_OK) || (dn && content->write(content->ctx, ydst, dn) != VG_OK)) {
                    seterr(err, errlen, "%s: the content or record cannot be written", who); goto done;
                }
            } else kind = VGS_RAW;
        }
        if (kind == VGS_RAW) {
            st.raw++;
            used = unit_n = made = 0;
            cps.n = 0;
            if (rt.n != body_at) { seterr(err, errlen, "%s: internal error: a RAW piece after its record was written", who); goto done; }
            if (copy_range(c, q->at, q->n, record, buf, bufn) != VG_OK) { seterr(err, errlen, "%s: the record cannot be written", who); goto done; }
            pad = q->dn;
        }
        if (kind != VGS_STORED && kind != VGS_RAW && q->dn - made) st.padded++;
        if (kind != VGS_STORED && kind != VGS_RAW) pad = q->dn - made;
        if (pad && write_zeros(content, pad) != VG_OK) { seterr(err, errlen, "%s: the content cannot be written", who); goto done; }
        ct.keep = 0;
        flags |= kind;
        vb_v(&ix, flags);
        vb_v(&ix, gap);
        vb_v(&ix, q->n);
        vb_v(&ix, q->dn);
        vb_v(&ix, pad);
        vb_v(&ix, used);
        vb_v(&ix, unit_n);
        if (kind == VGS_ZLIB || kind == VGS_DEFLATE) {
            uint64_t ubeg = body_at + (kind == VGS_ZLIB ? 2 : 0);
            vb_v(&ix, cps.n);
            for (size_t k = 0; k < cps.n; ++k) {
                const vgd_checkpoint *p = &cps.p[k];
                if (p->rbit < ubeg * 8 || (p->hbit && p->hbit < ubeg * 8)) { seterr(err, errlen, "%s: internal error: a checkpoint before its unit", who); goto done; }
                vb_v(&ix, p->obit); vb_v(&ix, p->cpos); vb_v(&ix, p->rbit - ubeg * 8); vb_v(&ix, p->hbit ? p->hbit - ubeg * 8 + 1 : 0);
                vb_v(&ix, p->mode); vb_v(&ix, p->final); vb_v(&ix, p->partial);
            }
        }
        /* the body's size as an encoder computes it */
        epiece e;
        memset(&e, 0, sizeof e);
        e.n = q->n; e.used = used; e.unit_n = unit_n; e.flags = flags;
        if (rt.n - body_at != body_n(&e)) { seterr(err, errlen, "%s: internal error: piece %zu's body", who, i); goto done; }
        pos = q->at + q->n;
    }
    if (ct.n != plan->content_size) { seterr(err, errlen, "%s: decode wrote %llu content bytes, the plan states %llu", who, (unsigned long long)ct.n, (unsigned long long)plan->content_size); goto done; }
    uint64_t final_gap = c->size - pos;
    unsigned ffl = 0;
    if (final_gap) {
        if (lit.n + final_gap <= VGS_LIT_MAX) {
            size_t was = lit.n;
            if (lit.n + final_gap > lit.cap) {
                size_t cap = lit.cap ? lit.cap : 4096;
                while (cap < lit.n + final_gap) cap *= 2;
                unsigned char *np = realloc(lit.p, cap);
                if (!np) { seterr(err, errlen, "%s: out of memory", who); goto done; }
                lit.p = np;
                lit.cap = cap;
            }
            if (rd(c, pos, lit.p + was, (size_t)final_gap) != VG_OK) { seterr(err, errlen, "%s: the container does not read", who); goto done; }
            lit.n += (size_t)final_gap;
        } else {
            ffl = F_GAPRAW;
            st.gaps_raw++;
            if (copy_range(c, pos, final_gap, record, buf, bufn) != VG_OK) { seterr(err, errlen, "%s: the record cannot be written", who); goto done; }
        }
    }
    vb_v(&ix, ffl);
    if (ix.oom || lit.oom) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    /* the gaps and the index, compressed */
    uLongf lzn = compressBound((uLong)lit.n), izn = compressBound((uLong)ix.n);
    zl = malloc((size_t)lzn);
    zi = malloc((size_t)izn);
    if (!zl || !zi || compress2(zl, &lzn, lit.p ? lit.p : (const unsigned char *)"", (uLong)lit.n, 9) != Z_OK ||
        compress2(zi, &izn, ix.p, (uLong)ix.n, 9) != Z_OK) { seterr(err, errlen, "%s: the gaps or index do not compress", who); goto done; }
    uint64_t lit_at = rt.n;
    unsigned char t[VGS_TRAILER];
    memset(t, 0, sizeof t);
    memcpy(t, magic, 8);
    wr64(t + 8, c->size); wr64(t + 16, plan->content_size); wr64(t + 24, lit_at); wr64(t + 32, lzn); wr64(t + 40, lit.n);
    wr64(t + 48, lit_at + lzn); wr64(t + 56, izn); wr64(t + 64, ix.n); wr64(t + 72, plan->np); wr64(t + 80, final_gap);
    vb_put(&tail, zl, (size_t)lzn);
    vb_put(&tail, zi, (size_t)izn);
    vb_put(&tail, t, VGS_TRAILER);
    if (tail.oom) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    if (record->write(record->ctx, tail.p, tail.n) != VG_OK) { seterr(err, errlen, "%s: the record cannot be written", who); goto done; }
    /* the record read back as an encoder reads it: the same pieces, gaps and places; and, when the coded pieces'
     * decoded bytes and the record were kept, the whole container made again from them and compared */
    if (budget > 0 && rcopy.p && rcopy.n == rt.n && (ccopy.p || !ccopy.n)) {
        mspan rs = { rcopy.p };
        vg_reader rr = { &rs, rt.n, mspan_read };
        vcontent vc = { c, plan, ccopy.p, coded_at };
        vg_reader cr = { &vc, plan->content_size, vcontent_read };
        senc *e = vgs_encoder_open(magic, who, &cr, &rr, err, errlen);
        if (!e) goto done;
        int same = e->L.np == plan->np && e->L.container_size == c->size;
        for (size_t i = 0; same && i < plan->np; ++i)
            same = e->L.p[i].at == plan->p[i].at && e->L.p[i].n == plan->p[i].n && e->L.p[i].dn == plan->p[i].dn &&
                   e->L.p[i].content_at == plan->content_at[i];
        if (!same) { vgs_encoder_close(e); seterr(err, errlen, "%s: the record's layout does not read back as written", who); goto done; }
        for (uint64_t at = 0; at < c->size;) {
            size_t k = mn(c->size - at, bufn);
            if (vgs_encode(e, at, buf, k, err, errlen) != VG_OK) { vgs_encoder_close(e); goto done; }
            if (rd(c, at, ob, k) != VG_OK) { vgs_encoder_close(e); seterr(err, errlen, "%s: the container does not read", who); goto done; }
            if (memcmp(buf, ob, k) != 0) {
                size_t d = 0;
                while (buf[d] == ob[d]) ++d;
                vgs_encoder_close(e);
                seterr(err, errlen, "%s: the container is not made again: byte %llu differs", who, (unsigned long long)(at + d));
                goto done;
            }
            at += k;
        }
        vgs_encoder_close(e);
        st.verified_whole = 1;
    } else {
        /* the trailer, gaps and index alone, read at their places (the bodies were checked piece by piece) */
        tspan ts = { tail.p, lit_at, tail.n };
        vg_reader trr = { &ts, rt.n, tspan_read };
        if (load_layout(magic, who, &trr, plan->content_size, &back, err, errlen) != VG_OK) goto done;
        int same = back.np == plan->np && back.container_size == c->size;
        for (size_t i = 0; same && i < plan->np; ++i)
            same = back.p[i].at == plan->p[i].at && back.p[i].n == plan->p[i].n && back.p[i].dn == plan->p[i].dn &&
                   back.p[i].content_at == plan->content_at[i];
        if (!same) { seterr(err, errlen, "%s: the record's layout does not read back as written", who); goto done; }
    }
    st.pieces = plan->np;
    if (st_out) *st_out = st;
    rc = VG_OK;
done:
    lzm_ctx_free(lzx);
    free(buf);
    free(ob);
    free(ysrc);
    free(ydst);
    free(yops);
    free(yre);
    free(coded_at);
    free(zl);
    free(zi);
    free(cps.p);
    vb_free(&ccopy);
    vb_free(&rcopy);
    vb_free(&lit);
    vb_free(&ix);
    vb_free(&tail);
    free(iz1); free(iz2); free(izt);
    for (size_t k = 0; k < VGU_IZ_BACK_MAX; k++) free(izring[k]);
    free_elayout(&back);
    vgz_search_free(zs);
    return rc;
}

/* ---- a parsed archive --------------------------------------------------------------------------------------------- */

static int grow(void **p, size_t *cap, size_t need, size_t size)
{
    if (need <= *cap) return 0;
    size_t c = *cap ? *cap : 64;
    while (c < need) c *= 2;
    void *q = realloc(*p, c * size);
    if (!q) return -1;
    *p = q;
    *cap = c;
    return 0;
}

void vgs_add_file(vgs_parse *P, const void *name, size_t n)
{
    if (P->oom) return;
    if (grow((void **)&P->f, &P->capf, P->nf + 1, sizeof *P->f) || grow((void **)&P->names, &P->names_cap, P->names_n + n + 1, 1)) { P->oom = 1; return; }
    vgs_file *f = &P->f[P->nf++];
    f->name_at = P->names_n;
    f->name_n = n;
    f->first = P->np;
    f->count = 0;
    if (n) memcpy(P->names + P->names_n, name, n);
    P->names_n += n;
}

void vgs_add_piece(vgs_parse *P, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind)
{
    if (P->oom || !P->nf) { P->oom = 1; return; }
    if (grow((void **)&P->p, &P->capp, P->np + 1, sizeof *P->p)) { P->oom = 1; return; }
    vgs_piece *q = &P->p[P->np++];
    q->at = at;
    q->n = n;
    q->dn = dn;
    q->kind = kind;
    P->f[P->nf - 1].count++;
}

void vgs_parse_free(vgs_parse *P)
{
    free(P->p);
    free(P->f);
    free(P->names);
    memset(P, 0, sizeof *P);
}

int vgs_list_parsed(const vgs_parse *P, uint64_t container_size, unsigned arcflags, const char *who, vg_member_fn fn, void *user,
                    char *err, size_t errlen)
{
    if (P->oom) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    vgs_plan plan;
    size_t *idx = malloc((P->np ? P->np : 1) * sizeof *idx);
    vgarc_entry *e = calloc(P->nf ? P->nf : 1, sizeof *e);
    if (!idx || !e) { free(idx); free(e); seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    if (vgs_plan_make(P->p, P->np, container_size, &plan, idx, who, err, errlen) != VG_OK) { free(idx); free(e); return VG_ERR; }
    int rc = VG_OK;
    for (size_t i = 0; i < P->nf && rc == VG_OK; ++i) {
        const vgs_file *f = &P->f[i];
        e[i].name = (const unsigned char *)P->names + f->name_at;
        e[i].name_n = f->name_n;
        uint64_t at = 0, n = 0;
        int started = 0;
        for (size_t k = f->first; k < f->first + f->count; ++k) {
            if (idx[k] == SIZE_MAX) continue;
            uint64_t a = plan.content_at[idx[k]], dn = plan.p[idx[k]].dn;
            if (!dn) continue;
            if (!started) { at = a; n = dn; started = 1; }
            else if (a == at + n) n += dn;
            else { seterr(err, errlen, "%s: a file's pieces do not lie back to back", who); rc = VG_ERR; }
        }
        e[i].at = at;
        e[i].n = n;
    }
    if (rc == VG_OK) rc = vgarc_emit(e, P->nf, arcflags, VG_IN_CONTENT, who, fn, user, err, errlen);
    vgs_plan_free(&plan);
    free(idx);
    free(e);
    return rc;
}

int vgs_decode_parsed(const vg_reader *c, const vgs_parse *P, const char *magic, const char *who, vg_writer *content,
                      vg_writer *record, vgs_stats *st, char *err, size_t errlen)
{
    if (P->oom) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    vgs_plan plan;
    if (vgs_plan_make(P->p, P->np, c->size, &plan, NULL, who, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode(c, &plan, magic, who, content, record, st, err, errlen);
    vgs_plan_free(&plan);
    return rc;
}

int vgs_decode_parsed_m(const vg_reader *c, const vgs_parse *P, const char *magic, const char *who, int lzmodel,
                        vg_writer *content, vg_writer *record, vgs_stats *st, char *err, size_t errlen)
{
    if (P->oom) { seterr(err, errlen, "%s: out of memory", who); return VG_ERR; }
    vgs_plan plan;
    if (vgs_plan_make(P->p, P->np, c->size, &plan, NULL, who, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_m(c, &plan, magic, who, lzmodel, content, record, st, err, errlen);
    vgs_plan_free(&plan);
    return rc;
}

size_t vgs_utf16_to_utf8(const unsigned char *s, size_t units, int be, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < units; ++i) {
        uint32_t u = be ? (uint32_t)s[2 * i] << 8 | s[2 * i + 1] : (uint32_t)s[2 * i + 1] << 8 | s[2 * i];
        if (u >= 0xD800 && u < 0xDC00 && i + 1 < units) {
            uint32_t v = be ? (uint32_t)s[2 * i + 2] << 8 | s[2 * i + 3] : (uint32_t)s[2 * i + 3] << 8 | s[2 * i + 2];
            if (v >= 0xDC00 && v < 0xE000) { u = 0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00); ++i; }
            else u = 0xFFFD;
        } else if (u >= 0xD800 && u < 0xE000) u = 0xFFFD;
        if (u < 0x80) out[o++] = (char)u;
        else if (u < 0x800) { out[o++] = (char)(0xC0 | u >> 6); out[o++] = (char)(0x80 | (u & 63)); }
        else if (u < 0x10000) { out[o++] = (char)(0xE0 | u >> 12); out[o++] = (char)(0x80 | ((u >> 6) & 63)); out[o++] = (char)(0x80 | (u & 63)); }
        else { out[o++] = (char)(0xF0 | u >> 18); out[o++] = (char)(0x80 | ((u >> 12) & 63)); out[o++] = (char)(0x80 | ((u >> 6) & 63)); out[o++] = (char)(0x80 | (u & 63)); }
    }
    return o;
}

int vgs_record_stats(const char *magic, const vg_reader *record, vgs_stats *st, char *err, size_t errlen)
{
    memset(st, 0, sizeof *st);
    unsigned char t[VGS_TRAILER];
    if (record->size < VGS_TRAILER || rd(record, record->size - VGS_TRAILER, t, VGS_TRAILER) != VG_OK) { seterr(err, errlen, "the record is too short"); return VG_ERR; }
    elayout L;
    if (load_layout(magic, "stats", record, rd64(t + 16), &L, err, errlen) != VG_OK) return VG_ERR;
    st->pieces = L.np;
    for (uint64_t i = 0; i < L.np; ++i) {
        const epiece *q = &L.p[i];
        unsigned kind = q->flags & F_KIND;
        unsigned char k = 0;
        if (kind == VGS_ZLIB || kind == VGS_DEFLATE) rd(record, q->body_at + (kind == VGS_ZLIB ? 2 : 0), &k, 1);
        switch (kind) {
        case VGS_STORED: st->stored++; break;
        case VGS_ZLIB: if (k == VGU_FAMILY) st->zfamily++; else if (k == VGU_MODEL) st->zmodel++; else if (k == VGU_7Z) st->z7++; else st->ztokens++; break;
        case VGS_DEFLATE:
            if (k == VGU_FAMILY) st->deflate_family++; else if (k == VGU_MODEL) st->deflate_model++; else if (k == VGU_7Z) st->z7++; else st->deflate_tokens++;
            break;
        case VGS_YAZ0: st->yaz0++; if (q->flags & F_YFAM) st->yaz0_family++; if (q->flags & F_YMOD) st->yaz0_model++; if (q->flags & F_YNX) st->yaz0_nx++; if (q->flags & F_YMK8) st->yaz0_mk8++; break;
        default: st->raw++; break;
        }
        if (kind != VGS_RAW && kind != VGS_STORED && q->pad) st->padded++;
        if (q->flags & F_GAPRAW) st->gaps_raw++;
        if (q->flags & F_ADLER) st->adler_implied++;
    }
    if (L.final_raw) st->gaps_raw++;
    free_elayout(&L);
    return VG_OK;
}

/* ---- record_kept (vgplugin.h) -------------------------------------------------------------------------------------- */

uint64_t vgs_record_kept(const char *magic, const vg_reader *record)
{
    char err[256];
    unsigned char t[VGS_TRAILER];
    if (record->size < VGS_TRAILER || rd(record, record->size - VGS_TRAILER, t, VGS_TRAILER) != VG_OK) return UINT64_MAX;
    elayout L;
    if (load_layout(magic, "record_kept", record, rd64(t + 16), &L, err, sizeof err) != VG_OK) { free_elayout(&L); return UINT64_MAX; }
    uint64_t sum = 0;
    for (uint64_t i = 0; i < L.np; ++i) {
        const epiece *q = &L.p[i];
        unsigned kind = q->flags & F_KIND;
        uint64_t x = 0;
        if (kind == VGS_ZLIB || kind == VGS_DEFLATE) {
            x = vgu_record_kept(record, q->body_at + (kind == VGS_ZLIB ? 2 : 0), q->unit_n);
            if (x == UINT64_MAX) { sum = UINT64_MAX; break; }
        } else if (kind == VGS_YAZ0) x = (q->flags & (F_YFAM | F_YNX | F_YMK8)) ? 0 : q->unit_n;
        else if (kind == VGS_RAW) x = q->n;
        sum += x;
    }
    free_elayout(&L);
    return sum;
}
