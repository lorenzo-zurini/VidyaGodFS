/* bzmodel.c - the bzip2 model (bzmodel.h). bzip2 1.0.8's block sort and table builder are the vendored ones
 * (third_party/bzip2108, symbols renamed); 7-Zip's Huffman_Generate is written here from its algorithm (C/HuffEnc.c: the
 * symbols sorted by count then index, two queues merged, a leaf first on equal counts, depths past the longest moved up to
 * the deepest free level); the parser follows bzip2 1.0.8's decompress.c. */
#include "bzmodel.h"

#include "bzip2108/bz108_names.h"
#include "bzip2108/bzlib_private.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GS 50u                       /* symbols per group */
#define MAXSEL 18002u                /* selectors, at most (2 + 900000 / 50) */
#define MAXT 6u                      /* tables */
#define MAXA 258u                    /* alphabet */
#define SMALL_BODY 48u               /* a body this small: the hint's parameters are right */

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* ---- the range coder (dmodel.c's: LZMA's carry-less coder, two adaptation rates mixed) ------------------------------ */

typedef struct prob { uint16_t a, b; } prob;

static inline unsigned pget(const prob *p) { return ((unsigned)p->a + p->b) >> 1; }
static inline void pupd(prob *p, int bit)
{
    if (bit) { p->a = (uint16_t)(p->a - (p->a >> 4)); p->b = (uint16_t)(p->b - (p->b >> 7)); }
    else { p->a = (uint16_t)(p->a + ((65536u - p->a) >> 4)); p->b = (uint16_t)(p->b + ((65536u - p->b) >> 7)); }
}
static void pinit(prob *p, size_t n) { for (size_t i = 0; i < n; i++) p[i].a = p[i].b = 32768; }

typedef struct rcoder {
    int dec;
    uint32_t range;
    uint64_t low, csz;
    unsigned char cache;
    unsigned char *o;
    size_t on, ocap;
    int oom;
    const unsigned char *i;
    size_t in, ipos;
    uint32_t code;
} rcoder;

static void rc_out(rcoder *c, unsigned char b)
{
    if (c->on == c->ocap) {
        size_t cap = c->ocap ? c->ocap * 2 : 4096;
        unsigned char *q = realloc(c->o, cap);
        if (!q) { c->oom = 1; return; }
        c->o = q;
        c->ocap = cap;
    }
    c->o[c->on++] = b;
}

static void rc_shift(rcoder *c)
{
    if ((uint32_t)c->low < 0xFF000000u || (c->low >> 32) != 0) {
        unsigned char t = c->cache;
        do { rc_out(c, (unsigned char)(t + (unsigned char)(c->low >> 32))); t = 0xFF; } while (--c->csz);
        c->cache = (unsigned char)((uint32_t)c->low >> 24);
    }
    c->csz++;
    c->low = (uint64_t)((uint32_t)c->low << 8);
}

static void rc_enc_init(rcoder *c)
{
    c->dec = 0;
    c->range = 0xFFFFFFFFu;
    c->low = 0;
    c->csz = 1;
    c->cache = 0;
    c->on = 0;
    c->oom = 0;
}

static void rc_enc_flush(rcoder *c) { for (int i = 0; i < 5; i++) rc_shift(c); }

static inline uint32_t rc_in(rcoder *c) { return c->ipos < c->in ? c->i[c->ipos++] : (c->ipos++, 0u); }

static void rc_dec_init(rcoder *c, const unsigned char *p, size_t n)
{
    c->dec = 1;
    c->i = p;
    c->in = n;
    c->ipos = 0;
    c->code = 0;
    c->range = 0xFFFFFFFFu;
    for (int k = 0; k < 5; k++) c->code = (c->code << 8) | rc_in(c);
}

static inline int rc_bit(rcoder *c, prob *p, int bit)
{
    uint32_t bound = (c->range >> 16) * pget(p);
    if (c->dec) {
        if (c->code < bound) { c->range = bound; bit = 0; }
        else { c->code -= bound; c->range -= bound; bit = 1; }
        pupd(p, bit);
        while (c->range < (1u << 24)) { c->range <<= 8; c->code = (c->code << 8) | rc_in(c); }
    } else {
        bit = bit != 0;
        if (!bit) c->range = bound;
        else { c->low += bound; c->range -= bound; }
        pupd(p, bit);
        while (c->range < (1u << 24)) { c->range <<= 8; rc_shift(c); }
    }
    return bit;
}

/* k bits with no model, the highest first */
static uint32_t rc_direct(rcoder *c, uint32_t v, int k)
{
    uint32_t r = 0;
    for (int i = k - 1; i >= 0; --i) {
        c->range >>= 1;
        int b;
        if (c->dec) { b = c->code >= c->range; if (b) c->code -= c->range; }
        else { b = (int)((v >> i) & 1); if (b) c->low += c->range; }
        r = r << 1 | (uint32_t)b;
        while (c->range < (1u << 24)) {
            c->range <<= 8;
            if (c->dec) c->code = (c->code << 8) | rc_in(c); else rc_shift(c);
        }
    }
    return r;
}

static int ilog2(uint32_t v) { int n = 0; while (v >>= 1) n++; return n; }

/* A value below 2^23: its bit count less one in unary, then its bits below the top one (the first two modelled). */
typedef struct gam { prob u[24]; prob m[24][3]; } gam;

static uint32_t rc_gamma(rcoder *c, gam *g, uint32_t v)
{
    uint32_t x = v + 1;
    int n = c->dec ? 0 : ilog2(x), k = 0;
    while (k < 23 && rc_bit(c, &g->u[k], k < n)) k++;
    n = k;
    uint32_t r = 1;
    for (int i = n - 1; i >= 0; --i) {
        int want = (int)((x >> i) & 1), at = n - 1 - i, b;
        if (at == 0) b = rc_bit(c, &g->m[n][0], want);
        else if (at == 1) b = rc_bit(c, &g->m[n][1 + (r & 1)], want);
        else b = (int)rc_direct(c, (uint32_t)want, 1);
        r = r << 1 | (uint32_t)b;
    }
    return r - 1;
}

/* ---- bits, most significant first (bzip2's order) ------------------------------------------------------------------ */

/* n <= 32 bits of src at bit p (src has 8 bytes of slack past every bit read) */
static inline uint32_t peekbits(const unsigned char *src, uint64_t p, unsigned n)
{
    const unsigned char *q = src + (p >> 3);
    uint64_t v = (uint64_t)q[0] << 56 | (uint64_t)q[1] << 48 | (uint64_t)q[2] << 40 | (uint64_t)q[3] << 32 |
                 (uint64_t)q[4] << 24 | (uint64_t)q[5] << 16 | (uint64_t)q[6] << 8 | (uint64_t)q[7];
    v <<= (p & 7);
    return n ? (uint32_t)(v >> (64 - n)) : 0;
}

typedef struct bitr { const unsigned char *p; uint64_t pos, end; int bad; } bitr;

static inline uint32_t br_get(bitr *b, unsigned n)
{
    if (b->bad || n > b->end - b->pos) { b->bad = 1; return 0; }
    uint32_t v = peekbits(b->p, b->pos, n);
    b->pos += n;
    return v;
}

typedef struct bitw { unsigned char *p; size_t n, cap; uint64_t acc; unsigned nacc; int oom; } bitw;

static int bw_reserve(bitw *w, size_t more)
{
    if (w->n + more + 16 <= w->cap) return 0;
    size_t cap = w->cap ? w->cap : 65536;
    while (cap < w->n + more + 16) cap *= 2;
    unsigned char *q = realloc(w->p, cap);
    if (!q) { w->oom = 1; return -1; }
    w->p = q;
    w->cap = cap;
    return 0;
}

/* k <= 32 bits (room reserved before) */
static inline void bw_put(bitw *w, uint32_t v, unsigned k)
{
    w->acc = (w->acc << k) | (k == 32 ? v : (v & ((1u << k) - 1)));
    w->nacc += k;
    while (w->nacc >= 8) { w->nacc -= 8; w->p[w->n++] = (unsigned char)(w->acc >> w->nacc); }
}

/* ---- the model's state ---------------------------------------------------------------------------------------------- */

struct vgbm {
    /* the block as parsed */
    const unsigned char *src;
    uint64_t bit, pblen, eblen;              /* the parsed block's bits; the bits serialize made */
    uint32_t pcrc, ecrc, optr, nblock, nmtf;
    unsigned level, rand, ninuse, alpha, ngroups, nsel;
    int canon;                               /* lengths written with moves one way, selectors as many as groups */
    uint8_t inuse[256];
    uint8_t len[MAXT][MAXA], start[MAXT];
    uint8_t *sel;                            /* MAXSEL */
    uint8_t *ll, *d;                         /* NBLOCK_MAX: the BWT's last column, the block's RLE1 bytes */
    uint32_t *tt;                            /* NBLOCK_MAX */
    unsigned char *content;                  /* the block's content (+ 8 of slack) */
    size_t ccap, cn;
    /* the forward path (content -> the symbols) */
    EState *es;
    uint32_t *arr1, *arr2, *ftab;
    uint32_t fn, fptr, fnmtf;
    unsigned falpha;
    uint8_t present[256];
    uint16_t *mtf;                           /* NBLOCK_MAX + 1 */
    int fvalid, mvalid;                      /* the sort made; the symbols made for mtf_inuse */
    unsigned fcap, frand;
    uint8_t mtf_inuse[256];
    /* the choices being coded or made */
    uint8_t clen[MAXT][MAXA], cstart[MAXT], cinuse[256];
    uint8_t *csel, *esel;                    /* MAXSEL */
    uint8_t plen[MAXT][MAXA];                /* the predicted lengths */
    uint32_t coptr;
    unsigned cng, crand, ccap259;
    uint16_t *gcost;                         /* MAXSEL * MAXT: the groups' costs */
    /* outputs */
    rcoder rc;
    unsigned char *best;
    size_t nbest, bestcap;
    bitw w;
    vgbm_stats st;
};

vgbm *vgbm_new(void)
{
    vgbm *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->sel = malloc(MAXSEL);
    m->csel = malloc(MAXSEL);
    m->esel = malloc(MAXSEL);
    m->ll = malloc(VGBM_NBLOCK_MAX);
    m->d = malloc(VGBM_NBLOCK_MAX);
    m->tt = malloc(VGBM_NBLOCK_MAX * sizeof *m->tt);
    m->es = calloc(1, sizeof *m->es);
    m->arr1 = malloc(VGBM_NBLOCK_MAX * sizeof *m->arr1);
    m->arr2 = malloc((VGBM_NBLOCK_MAX + BZ_N_OVERSHOOT) * sizeof *m->arr2);
    m->ftab = malloc(65537 * sizeof *m->ftab);
    m->mtf = malloc((VGBM_NBLOCK_MAX + 1) * sizeof *m->mtf);
    m->gcost = malloc((size_t)MAXSEL * MAXT * sizeof *m->gcost);
    if (!m->sel || !m->csel || !m->esel || !m->ll || !m->d || !m->tt || !m->es || !m->arr1 || !m->arr2 || !m->ftab || !m->mtf || !m->gcost) {
        vgbm_free(m);
        return NULL;
    }
    return m;
}

void vgbm_free(vgbm *m)
{
    if (!m) return;
    free(m->sel); free(m->csel); free(m->esel); free(m->ll); free(m->d); free(m->tt); free(m->es); free(m->arr1); free(m->arr2);
    free(m->ftab); free(m->mtf); free(m->gcost); free(m->content); free(m->rc.o); free(m->best); free(m->w.p);
    free(m);
}

void vgbm_last(const vgbm *m, vgbm_stats *st) { *st = m->st; }

static int content_room(vgbm *m, size_t n)
{
    if (n + 8 <= m->ccap) return 0;
    size_t cap = m->ccap ? m->ccap : (1u << 20);
    while (cap < n + 8) cap *= 2;
    unsigned char *q = realloc(m->content, cap);
    if (!q) return -1;
    m->content = q;
    m->ccap = cap;
    return 0;
}

/* ---- the parser (bzip2 1.0.8's decompress.c) ------------------------------------------------------------------------ */

typedef struct symrd {
    bitr *b;
    const vgbm *m;
    Int32 limit[MAXT][BZ_MAX_CODE_LEN], base[MAXT][BZ_MAX_CODE_LEN], perm[MAXT][MAXA];
    int minlen[MAXT];
    unsigned gno, gpos, t;                   /* gno: the next group's selector */
    uint32_t nsym;
} symrd;

/* the next symbol (GET_MTF_VAL), or -1 */
static int next_sym(symrd *R)
{
    if (R->gpos == 0) {
        if (R->gno >= R->m->nsel) return -1;
        R->t = R->m->sel[R->gno++];
        R->gpos = GS;
    }
    R->gpos--;
    unsigned t = R->t;
    int zn = R->minlen[t];
    uint32_t zvec = br_get(R->b, (unsigned)zn);
    for (;;) {
        if (zn > 20 || R->b->bad) return -1;
        if ((Int32)zvec <= R->limit[t][zn]) break;
        zn++;
        zvec = zvec << 1 | br_get(R->b, 1);
    }
    Int32 k = (Int32)zvec - R->base[t][zn];
    if (k < 0 || k >= (Int32)BZ_MAX_ALPHA_SIZE) return -1;
    R->nsym++;
    return (int)R->perm[t][k];
}

int vgbm_parse(vgbm *m, const unsigned char *src, uint64_t nbits, uint64_t bit, unsigned level, uint64_t *blen,
               uint32_t *crc, const unsigned char **content, size_t *cn, char *err, size_t errlen)
{
    bitr b = { src, bit, nbits, 0 };
    m->fvalid = m->mvalid = 0;
    m->src = src;
    m->bit = bit;
    m->level = level;
    if (level < 1 || level > 9 || bit > nbits) { seterr(err, errlen, "bzip2 model: no block there"); return -1; }
    uint32_t hi = br_get(&b, 24), lo = br_get(&b, 24);
    if (hi != 0x314159u || lo != 0x265359u) { seterr(err, errlen, "bzip2 model: not a block's magic"); return -1; }
    m->pcrc = br_get(&b, 32);
    m->rand = br_get(&b, 1);
    m->optr = br_get(&b, 24);
    if (m->optr > 10 + 100000u * level) { seterr(err, errlen, "bzip2 model: the original pointer is out of range"); return -1; }
    uint32_t u16 = br_get(&b, 16);
    memset(m->inuse, 0, sizeof m->inuse);
    m->ninuse = 0;
    for (unsigned i = 0; i < 16; ++i)
        if (u16 & (0x8000u >> i)) {
            uint32_t w = br_get(&b, 16);
            for (unsigned j = 0; j < 16; ++j)
                if (w & (0x8000u >> j)) { m->inuse[i * 16 + j] = 1; m->ninuse++; }
        }
    if (b.bad || m->ninuse == 0) { seterr(err, errlen, "bzip2 model: no bytes in use"); return -1; }
    m->alpha = m->ninuse + 2;
    m->ngroups = br_get(&b, 3);
    if (m->ngroups < 2 || m->ngroups > MAXT) { seterr(err, errlen, "bzip2 model: %u tables", m->ngroups); return -1; }
    m->nsel = br_get(&b, 15);
    if (b.bad || m->nsel < 1 || m->nsel > MAXSEL) { seterr(err, errlen, "bzip2 model: %u selectors", m->nsel); return -1; }
    {
        uint8_t pos[MAXT];
        for (unsigned t = 0; t < m->ngroups; ++t) pos[t] = (uint8_t)t;
        for (unsigned i = 0; i < m->nsel; ++i) {
            unsigned j = 0;
            while (br_get(&b, 1)) { if (++j >= m->ngroups || b.bad) { seterr(err, errlen, "bzip2 model: a selector out of range"); return -1; } }
            if (b.bad) { seterr(err, errlen, "bzip2 model: the block ends early"); return -1; }
            uint8_t v = pos[j];
            for (; j > 0; --j) pos[j] = pos[j - 1];
            pos[0] = v;
            m->sel[i] = v;
        }
    }
    m->canon = 1;
    for (unsigned t = 0; t < m->ngroups; ++t) {
        int cur = (int)br_get(&b, 5);
        m->start[t] = (uint8_t)cur;
        for (unsigned i = 0; i < m->alpha; ++i) {
            unsigned up = 0, down = 0;
            for (;;) {
                if (cur < 1 || cur > 20 || b.bad) { seterr(err, errlen, "bzip2 model: a code length out of range"); return -1; }
                if (!br_get(&b, 1)) break;
                if (br_get(&b, 1) == 0) { cur++; up++; } else { cur--; down++; }
            }
            if (b.bad) { seterr(err, errlen, "bzip2 model: the block ends early"); return -1; }
            if (up && down) m->canon = 0;
            m->len[t][i] = (uint8_t)cur;
        }
    }
    /* the symbols, as bzip2 1.0.8 decodes them */
    symrd R;
    R.b = &b;
    R.m = m;
    R.gno = R.gpos = R.t = 0;
    Int32 (*limit)[BZ_MAX_CODE_LEN] = R.limit, (*base)[BZ_MAX_CODE_LEN] = R.base, (*perm)[MAXA] = R.perm;
    int *minlen = R.minlen;
    memset(R.perm, 0, sizeof R.perm);
    for (unsigned t = 0; t < m->ngroups; ++t) {
        int mn = 32, mx = 0;
        for (unsigned i = 0; i < m->alpha; ++i) { if (m->len[t][i] > mx) mx = m->len[t][i]; if (m->len[t][i] < mn) mn = m->len[t][i]; }
        BZ2_hbCreateDecodeTables(limit[t], base[t], perm[t], m->len[t], mn, mx, (Int32)m->alpha);
        minlen[t] = mn;
    }
    uint8_t yy[256];
    unsigned nu = 0;
    for (unsigned i = 0; i < 256; ++i) if (m->inuse[i]) yy[nu++] = (uint8_t)i;
    const unsigned eob = m->ninuse + 1;
    const uint32_t nmax = 100000u * level;
    uint32_t nblock = 0, nmtf = 0, unz[256];
    memset(unz, 0, sizeof unz);
    R.nsym = 0;
    int sym = next_sym(&R);
    for (;;) {
        if (sym < 0) { seterr(err, errlen, "bzip2 model: a symbol does not decode"); return -1; }
        if ((unsigned)sym == eob) break;
        if (sym <= 1) {
            int64_t e = -1;
            uint32_t N = 1;
            do {
                if (N >= 2u * 1024 * 1024) { seterr(err, errlen, "bzip2 model: a run too long"); return -1; }
                e += (int64_t)(sym + 1) * N;
                N *= 2;
                sym = next_sym(&R);
                if (sym < 0) { seterr(err, errlen, "bzip2 model: a symbol does not decode"); return -1; }
            } while (sym <= 1);
            uint32_t es = (uint32_t)(e + 1);
            if ((uint64_t)nblock + es > nmax) { seterr(err, errlen, "bzip2 model: the block is too long"); return -1; }
            uint8_t uc = yy[0];
            unz[uc] += es;
            memset(m->ll + nblock, uc, es);
            nblock += es;
            continue;
        }
        if (nblock >= nmax) { seterr(err, errlen, "bzip2 model: the block is too long"); return -1; }
        unsigned nn = (unsigned)sym - 1;
        if (nn >= nu) { seterr(err, errlen, "bzip2 model: a symbol past the bytes in use"); return -1; }
        uint8_t uc = yy[nn];
        memmove(yy + 1, yy, nn);
        yy[0] = uc;
        unz[uc]++;
        m->ll[nblock++] = uc;
        sym = next_sym(&R);
    }
    nmtf = R.nsym;
    if (m->optr >= nblock) { seterr(err, errlen, "bzip2 model: the original pointer is past the block"); return -1; }
    m->nblock = nblock;
    m->nmtf = nmtf;
    m->pblen = b.pos - bit;
    /* the inverse BWT */
    {
        uint32_t cf[257];
        cf[0] = 0;
        for (unsigned i = 0; i < 256; ++i) cf[i + 1] = cf[i] + unz[i];
        for (uint32_t i = 0; i < nblock; ++i) m->tt[cf[m->ll[i]]++] = i;
        uint32_t p = m->tt[m->optr];
        for (uint32_t k = 0; k < nblock; ++k) { m->d[k] = m->ll[p]; p = m->tt[p]; }
    }
    if (m->rand) {
        Int32 togo = 0, tpos = 0;
        for (uint32_t k = 0; k < nblock; ++k) {
            if (togo == 0) { togo = BZ2_rNums[tpos]; if (++tpos == 512) tpos = 0; }
            togo--;
            m->d[k] ^= (uint8_t)(togo == 1);
        }
    }
    /* RLE1 undone (the 1.0.8 decompressor's runs: four of a byte, then a count) */
    size_t out = 0;
    for (uint32_t i = 0; i < nblock;) {
        uint8_t c = m->d[i++];
        unsigned r = 1;
        while (r < 4 && i < nblock && m->d[i] == c) { r++; i++; }
        if (r == 4) {
            if (i >= nblock) { seterr(err, errlen, "bzip2 model: a run without its count"); return -1; }
            r += m->d[i++];
        }
        if (content_room(m, out + r) != 0) { seterr(err, errlen, "bzip2 model: out of memory"); return -1; }
        memset(m->content + out, c, r);
        out += r;
    }
    m->cn = out;
    *blen = m->pblen;
    *crc = m->pcrc;
    *content = m->content;
    *cn = out;
    return 0;
}

/* ---- the forward path: content -> RLE1 -> (randomised) -> BWT -> MTF and zero runs ---------------------------------- */

/* RLE1 of c with runs of at most `cap` bytes, into dst (at most max bytes): its length, or UINT32_MAX when longer */
static uint32_t rle1(const unsigned char *c, size_t cn, unsigned cap, uint8_t *dst, uint32_t max)
{
    uint32_t n = 0;
    for (size_t i = 0; i < cn;) {
        uint8_t ch = c[i];
        size_t r = 1;
        while (i + r < cn && c[i + r] == ch && r < cap) r++;
        i += r;
        if (r < 4) {
            if (n + r > max) return UINT32_MAX;
            for (size_t k = 0; k < r; ++k) dst[n++] = ch;
        } else {
            if (n + 5 > max) return UINT32_MAX;
            dst[n] = dst[n + 1] = dst[n + 2] = dst[n + 3] = ch;
            dst[n + 4] = (uint8_t)(r - 4);
            n += 5;
        }
    }
    return n;
}

static int fwd_sort(vgbm *m, const unsigned char *c, size_t cn, unsigned cap, unsigned rnd, unsigned level)
{
    m->fvalid = m->mvalid = 0;
    uint8_t *blk = (uint8_t *)m->arr2;
    uint32_t n = rle1(c, cn, cap, blk, 100000u * level);
    if (n == UINT32_MAX || n == 0) return -1;
    if (rnd) {
        Int32 togo = 0, tpos = 0;
        for (uint32_t k = 0; k < n; ++k) {
            if (togo == 0) { togo = BZ2_rNums[tpos]; if (++tpos == 512) tpos = 0; }
            togo--;
            blk[k] ^= (uint8_t)(togo == 1);
        }
    }
    memset(m->present, 0, sizeof m->present);
    for (uint32_t k = 0; k < n; ++k) m->present[blk[k]] = 1;
    EState *s = m->es;
    s->arr1 = m->arr1;
    s->arr2 = m->arr2;
    s->ftab = m->ftab;
    s->ptr = m->arr1;
    s->block = blk;
    s->nblock = (Int32)n;
    s->workFactor = 30;
    s->verbosity = 0;
    s->origPtr = -1;
    BZ2_blockSort(s);
    if (s->origPtr < 0 || (uint32_t)s->origPtr >= n) return -1;
    m->fn = n;
    m->fptr = (uint32_t)s->origPtr;
    m->fcap = cap;
    m->frand = rnd;
    m->fvalid = 1;
    return 0;
}

/* the symbols with a used-byte map (it must hold every byte of the block) */
static int fwd_mtf(vgbm *m, const uint8_t *inuse)
{
    if (m->mvalid && memcmp(m->mtf_inuse, inuse, 256) == 0) return 0;
    m->mvalid = 0;
    uint8_t seq[256], yy[256];
    unsigned nu = 0;
    for (unsigned i = 0; i < 256; ++i) {
        if (m->present[i] && !inuse[i]) return -1;
        if (inuse[i]) { seq[i] = (uint8_t)nu; yy[nu] = (uint8_t)nu; nu++; }
    }
    if (nu == 0) return -1;
    const uint8_t *blk = (const uint8_t *)m->arr2;
    const uint32_t *ptr = m->arr1;
    uint32_t n = m->fn, wr = 0, zp = 0;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t j = ptr[i] ? ptr[i] - 1 : n - 1;
        uint8_t v = seq[blk[j]];
        if (yy[0] == v) { zp++; continue; }
        if (zp) {
            zp--;
            for (;;) {
                m->mtf[wr++] = (uint16_t)(zp & 1);
                if (zp < 2) break;
                zp = (zp - 2) / 2;
            }
            zp = 0;
        }
        unsigned k = 1;
        uint8_t prev = yy[0];
        yy[0] = v;
        while (yy[k] != v) { uint8_t t = yy[k]; yy[k] = prev; prev = t; k++; }
        yy[k] = prev;
        m->mtf[wr++] = (uint16_t)(k + 1);
    }
    if (zp) {
        zp--;
        for (;;) {
            m->mtf[wr++] = (uint16_t)(zp & 1);
            if (zp < 2) break;
            zp = (zp - 2) / 2;
        }
    }
    m->mtf[wr++] = (uint16_t)(nu + 1);
    m->fnmtf = wr;
    m->falpha = nu + 2;
    m->mvalid = 1;
    memcpy(m->mtf_inuse, inuse, 256);
    return 0;
}

/* ---- the table builders --------------------------------------------------------------------------------------------- */

static int u32cmp(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

/* 7-Zip's Huffman_Generate (C/HuffEnc.c) over freq[0, n) (every one at least 1), lengths at most maxlen: 0, or -1 when
 * they do not fit (a longest code too short: 7-Zip never asks it; a body may) */
#define H7BITS 10u
#define H7MASK ((1u << H7BITS) - 1)
static int huff7(const uint32_t *freq, unsigned n, unsigned maxlen, uint8_t *lens)
{
    uint32_t p[MAXA];
    for (unsigned i = 0; i < n; ++i) p[i] = i | (freq[i] << H7BITS);
    qsort(p, n, sizeof *p, u32cmp);
    uint32_t b = 0, e = 0, i = 0;
    do {
        uint32_t a, c, f;
        a = (i != n && (b == e || (p[i] >> H7BITS) <= (p[b] >> H7BITS))) ? i++ : b++;
        f = p[a] & ~H7MASK;
        p[a] = (p[a] & H7MASK) | (e << H7BITS);
        c = (i != n && (b == e || (p[i] >> H7BITS) <= (p[b] >> H7BITS))) ? i++ : b++;
        f += p[c] & ~H7MASK;
        p[c] = (p[c] & H7MASK) | (e << H7BITS);
        p[e] = (p[e] & H7MASK) | f;
        e++;
    } while (n - e > 1);
    uint32_t lc[33];
    memset(lc, 0, sizeof lc);
    p[--e] &= H7MASK;
    lc[1] = 2;
    while (e > 0) {
        uint32_t len = (p[p[--e] >> H7BITS] >> H7BITS) + 1;
        p[e] = (p[e] & H7MASK) | (len << H7BITS);
        if (len >= maxlen) {
            for (len = maxlen - 1; len > 0 && lc[len] == 0; len--) {}
            if (len == 0) return -1;
        }
        lc[len]--;
        lc[len + 1] += 2;
    }
    uint32_t tot = 0;
    for (uint32_t len = 1; len <= maxlen; ++len) tot += lc[len];
    if (tot != n || lc[maxlen + 1] != 0) return -1;
    i = 0;
    for (uint32_t len = maxlen; len != 0; len--)
        for (uint32_t k = lc[len]; k != 0; k--) lens[p[i++] & H7MASK] = (uint8_t)len;
    return 0;
}

static int build(unsigned builder, const uint32_t *rf, unsigned alpha, unsigned maxlen, uint8_t *lens)
{
    if (builder == 1) {
        uint32_t f[MAXA];
        for (unsigned v = 0; v < alpha; ++v) f[v] = rf[v] ? rf[v] : 1;
        return huff7(f, alpha, maxlen, lens);
    }
    Int32 f[MAXA];
    for (unsigned v = 0; v < alpha; ++v) f[v] = (Int32)rf[v];
    BZ2_hbMakeCodeLengths(lens, f, (Int32)alpha, (Int32)maxlen);
    return 0;
}

static int params_ok(const vgbm_params *p, unsigned alpha)
{
    return p->builder <= 1 && p->ties <= 1 && p->max_len >= 1 && p->max_len <= 20 && (1u << p->max_len) >= alpha && p->iters >= 1 && p->iters <= 16;
}

/* the costs of every group under lens (gcost[g * MAXT + t]) */
static void group_costs(vgbm *m, uint8_t lens[MAXT][MAXA], unsigned ng)
{
    uint32_t n = m->fnmtf, groups = (n + GS - 1) / GS;
    for (uint32_t g = 0; g < groups; ++g) {
        uint32_t a = g * GS, e = a + GS < n ? a + GS : n;
        for (unsigned t = 0; t < ng; ++t) {
            const uint8_t *L = lens[t];
            unsigned c = 0;
            for (uint32_t i = a; i < e; ++i) c += L[m->mtf[i]];
            m->gcost[(size_t)g * MAXT + t] = (uint16_t)c;
        }
    }
}

/* The encoder's table procedure: m->esel (emulated selectors), m->plen (predicted lengths). 0, or -1 (no tables). */
static int emulate(vgbm *m, const vgbm_params *p, unsigned ng)
{
    const unsigned alpha = m->falpha;
    const uint32_t n = m->fnmtf, groups = (n + GS - 1) / GS;
    uint32_t freq[MAXA];
    memset(freq, 0, sizeof freq);
    for (uint32_t i = 0; i < n; ++i) freq[m->mtf[i]]++;
    /* bzip2's first tables: the symbols cut into ng runs of about equal counts */
    {
        int npart = (int)ng, gs = 0;
        uint32_t remf = n;
        while (npart > 0) {
            uint32_t tf = remf / (uint32_t)npart, af = 0;
            int ge = gs - 1;
            while (af < tf && ge < (int)alpha - 1) { ge++; af += freq[ge]; }
            if (ge > gs && npart != (int)ng && npart != 1 && ((ng - (unsigned)npart) % 2 == 1)) { af -= freq[ge]; ge--; }
            for (unsigned v = 0; v < alpha; ++v) m->plen[npart - 1][v] = (uint8_t)((int)v >= gs && (int)v <= ge ? 0 : 15);
            npart--;
            gs = ge + 1;
            remf -= af;
        }
    }
    uint32_t rf[MAXT][MAXA];
    for (unsigned it = 0; it < p->iters; ++it) {
        memset(rf, 0, sizeof rf);
        for (uint32_t g = 0; g < groups; ++g) {
            uint32_t a = g * GS, e = a + GS < n ? a + GS : n;
            unsigned best = 0, bc = 0xFFFFFFFFu;
            for (unsigned t = 0; t < ng; ++t) {
                const uint8_t *L = m->plen[t];
                unsigned c = 0;
                for (uint32_t i = a; i < e; ++i) c += L[m->mtf[i]];
                if (c < bc || (p->ties && c == bc)) { bc = c; best = t; }
            }
            m->esel[g] = (uint8_t)best;
            for (uint32_t i = a; i < e; ++i) rf[best][m->mtf[i]]++;
        }
        for (unsigned t = 0; t < ng; ++t) if (build(p->builder, rf[t], alpha, p->max_len, m->plen[t]) != 0) return -1;
    }
    return 0;
}

/* ---- the body ----------------------------------------------------------------------------------------------------- */

typedef struct ctxs { prob lz[2][4], ls[2], r0[2], r1[2]; gam lm; } ctxs;

static unsigned lbucket(unsigned p) { return p <= 3 ? 0 : p <= 6 ? 1 : p <= 10 ? 2 : 3; }

/* the tables in rank order for group g: the emulated one, the cheapest under the actual lengths, the rest by cost */
static unsigned rank_list(const vgbm *m, uint32_t g, unsigned ng, unsigned ties, uint8_t *order)
{
    const uint16_t *c = m->gcost + (size_t)g * MAXT;
    unsigned a = 0;
    for (unsigned t = 1; t < ng; ++t) if (c[t] < c[a] || (ties && c[t] == c[a])) a = t;
    unsigned e = m->esel[g], k = 0;
    order[k++] = (uint8_t)e;
    if (a != e) order[k++] = (uint8_t)a;
    uint8_t used[MAXT] = { 0 };
    used[e] = used[a] = 1;
    while (k < ng) {
        unsigned b = MAXT;
        for (unsigned t = 0; t < ng; ++t) if (!used[t] && (b == MAXT || c[t] < c[b])) b = t;
        used[b] = 1;
        order[k++] = (uint8_t)b;
    }
    return a != e;
}

/* The body's decisions, coded (rc encoding: from m's c* fields) or read (rc decoding: into them). The forward path must be
 * made for (ccap259, crand) between the head and the rest: done here through fwd_sort unless it is already. 0, or -1 with
 * err set (a body that does not read, or a block that cannot be one). */
static int code_body(vgbm *m, rcoder *c, vgbm_params *p, const unsigned char *content, size_t cn, unsigned level, char *err, size_t errlen)
{
    ctxs X;
    pinit(&X.lz[0][0], sizeof X.lz / sizeof(prob));
    pinit(X.ls, 2);
    pinit(X.r0, 2);
    pinit(X.r1, 2);
    pinit(X.lm.u, sizeof X.lm.u / sizeof(prob));
    pinit(&X.lm.m[0][0], sizeof X.lm.m / sizeof(prob));
    p->builder = rc_direct(c, p->builder, 1);
    p->ties = rc_direct(c, p->ties, 1);
    p->max_len = rc_direct(c, p->max_len - 1, 5) + 1;
    p->iters = rc_direct(c, p->iters - 1, 4) + 1;
    m->crand = rc_direct(c, m->crand, 1);
    m->ccap259 = rc_direct(c, m->ccap259, 1);
    unsigned cap = m->ccap259 ? 259 : 255;
    if (!(m->fvalid && m->fcap == cap && m->frand == m->crand)) {
        if (fwd_sort(m, content, cn, cap, m->crand, level) != 0) { seterr(err, errlen, "bzip2 model: the content is not a block"); return -1; }
    }
    unsigned optr_given = rc_direct(c, m->coptr != m->fptr, 1);
    if (optr_given) m->coptr = rc_direct(c, m->coptr, 24); else m->coptr = m->fptr;
    if (m->coptr >= m->fn) { seterr(err, errlen, "bzip2 model: the original pointer is past the block"); return -1; }
    int inuse_given = 0;
    if (!c->dec) for (unsigned i = 0; i < 256; ++i) if (m->cinuse[i] != m->present[i]) inuse_given = 1;
    inuse_given = (int)rc_direct(c, (uint32_t)inuse_given, 1);
    if (inuse_given) for (unsigned i = 0; i < 256; ++i) m->cinuse[i] = (uint8_t)rc_direct(c, m->cinuse[i], 1);
    else memcpy(m->cinuse, m->present, 256);
    if (fwd_mtf(m, m->cinuse) != 0) { seterr(err, errlen, "bzip2 model: the used-byte map misses a byte of the block"); return -1; }
    unsigned alpha = m->falpha;
    m->cng = rc_direct(c, m->cng, 3);
    if (m->cng < 2 || m->cng > MAXT) { seterr(err, errlen, "bzip2 model: %u tables", m->cng); return -1; }
    if (!params_ok(p, alpha)) { seterr(err, errlen, "bzip2 model: parameters this block cannot have"); return -1; }
    unsigned ng = m->cng;
    if (emulate(m, p, ng) != 0) { seterr(err, errlen, "bzip2 model: no tables of those parameters"); return -1; }
    uint64_t lmiss = 0;
    /* the lengths: all as predicted (1 bit), else per table (1 bit), else per symbol */
    int all = 1, tab[MAXT];
    for (unsigned t = 0; t < ng; ++t) {
        tab[t] = 1;
        if (!c->dec) for (unsigned v = 0; v < alpha; ++v) if (m->clen[t][v] != m->plen[t][v]) tab[t] = all = 0;
    }
    all = (int)rc_direct(c, (uint32_t)all, 1);
    for (unsigned t = 0; t < ng; ++t) {
        tab[t] = all ? 1 : (int)rc_direct(c, (uint32_t)tab[t], 1);
        if (tab[t]) { memcpy(m->clen[t], m->plen[t], alpha); continue; }
        unsigned prev = 0;
        for (unsigned v = 0; v < alpha; ++v) {
            unsigned P = m->plen[t][v];
            int dl = c->dec ? 0 : (int)m->clen[t][v] - (int)P;
            int nz = rc_bit(c, &X.lz[prev][lbucket(P)], dl != 0);
            if (nz) {
                int neg = rc_bit(c, &X.ls[prev], dl < 0);
                uint32_t mag = rc_gamma(c, &X.lm, (uint32_t)(dl < 0 ? -dl : dl) - 1) + 1;
                if (c->dec) {
                    if (mag > 19) { seterr(err, errlen, "bzip2 model: a code length out of range"); return -1; }
                    dl = neg ? -(int)mag : (int)mag;
                }
                lmiss++;
            }
            int L = (int)P + dl;
            if (L < 1 || L > 20) { seterr(err, errlen, "bzip2 model: a code length out of range"); return -1; }
            m->clen[t][v] = (uint8_t)L;
            prev = (unsigned)nz;
        }
    }
    for (unsigned t = 0; t < ng; ++t) {
        unsigned given = rc_direct(c, m->cstart[t] != m->clen[t][0], 1);
        if (given) { m->cstart[t] = (uint8_t)rc_direct(c, m->cstart[t], 5); if (m->cstart[t] < 1 || m->cstart[t] > 20) { seterr(err, errlen, "bzip2 model: a start out of range"); return -1; } }
        else m->cstart[t] = m->clen[t][0];
    }
    uint32_t groups = (m->fnmtf + GS - 1) / GS;
    uint64_t smiss = 0;
    /* the selectors: all the emulated ones (1 bit), else per group its rank */
    int asis = 1;
    if (!c->dec) for (uint32_t g = 0; g < groups; ++g) if (m->csel[g] != m->esel[g]) { asis = 0; break; }
    asis = (int)rc_direct(c, (uint32_t)asis, 1);
    if (asis) memcpy(m->csel, m->esel, groups);
    else group_costs(m, m->clen, ng);
    if (!asis) for (uint32_t g = 0; g < groups; ++g) {
        uint8_t order[MAXT];
        unsigned k = rank_list(m, g, ng, p->ties, order), r = 0;
        if (!c->dec) while (order[r] != m->csel[g]) r++;
        if (rc_bit(c, &X.r0[k], r > 0)) {
            if (ng == 2) r = 1;
            else if (rc_bit(c, &X.r1[k], r > 1)) {
                r = rc_direct(c, r - 2, 2) + 2;
                if (r >= ng) { seterr(err, errlen, "bzip2 model: a selector out of range"); return -1; }
            } else r = 1;
            smiss++;
        } else r = 0;
        m->csel[g] = order[r];
    }
    m->st.p = *p;
    m->st.groups = groups;
    m->st.sel_missed = smiss;
    m->st.lens = (uint64_t)ng * alpha;
    m->st.lens_missed = lmiss;
    m->st.ngroups = ng;
    return 0;
}

/* the block's bits from m's c* choices and the forward path, into m->w */
static int serialize(vgbm *m, const unsigned char *content, size_t cn)
{
    bitw *w = &m->w;
    w->n = 0;
    w->acc = 0;
    w->nacc = 0;
    unsigned ng = m->cng, alpha = m->falpha;
    uint32_t groups = (m->fnmtf + GS - 1) / GS;
    if (bw_reserve(w, 64 + 32 * 17 + (size_t)groups * 1 + 8 * 1600) != 0) return -1;
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < cn; ++i) crc = (crc << 8) ^ BZ2_crc32Table[(crc >> 24) ^ content[i]];
    crc = ~crc;
    bw_put(w, 0x314159u, 24);
    bw_put(w, 0x265359u, 24);
    bw_put(w, crc, 32);
    bw_put(w, m->crand, 1);
    bw_put(w, m->coptr, 24);
    unsigned u16 = 0;
    for (unsigned i = 0; i < 16; ++i)
        for (unsigned j = 0; j < 16; ++j) if (m->cinuse[i * 16 + j]) u16 |= 0x8000u >> i;
    bw_put(w, u16, 16);
    for (unsigned i = 0; i < 16; ++i)
        if (u16 & (0x8000u >> i)) {
            unsigned v = 0;
            for (unsigned j = 0; j < 16; ++j) if (m->cinuse[i * 16 + j]) v |= 0x8000u >> j;
            bw_put(w, v, 16);
        }
    bw_put(w, ng, 3);
    bw_put(w, groups, 15);
    if (bw_reserve(w, (size_t)groups) != 0) return -1;
    {
        uint8_t pos[MAXT];
        for (unsigned t = 0; t < ng; ++t) pos[t] = (uint8_t)t;
        for (uint32_t g = 0; g < groups; ++g) {
            uint8_t v = m->csel[g];
            unsigned j = 0;
            while (pos[j] != v) j++;
            for (unsigned k = j; k > 0; --k) pos[k] = pos[k - 1];
            pos[0] = v;
            bw_put(w, ((1u << j) - 1) << 1, j + 1);
        }
    }
    uint32_t code[MAXT][MAXA];
    for (unsigned t = 0; t < ng; ++t) {
        if (bw_reserve(w, 1 + (size_t)alpha * 6) != 0) return -1;
        int cur = m->cstart[t];
        bw_put(w, (uint32_t)cur, 5);
        for (unsigned v = 0; v < alpha; ++v) {
            int L = m->clen[t][v];
            while (cur < L) { bw_put(w, 2, 2); cur++; }
            while (cur > L) { bw_put(w, 3, 2); cur--; }
            bw_put(w, 0, 1);
        }
        int mn = 32, mx = 0;
        for (unsigned v = 0; v < alpha; ++v) { if (m->clen[t][v] > mx) mx = m->clen[t][v]; if (m->clen[t][v] < mn) mn = m->clen[t][v]; }
        uint32_t vec = 0;
        for (int L = mn; L <= mx; ++L) {
            for (unsigned v = 0; v < alpha; ++v) if (m->clen[t][v] == L) code[t][v] = vec++;
            vec <<= 1;
        }
    }
    if (bw_reserve(w, (size_t)m->fnmtf * 3 + 16) != 0) return -1;
    for (uint32_t i = 0; i < m->fnmtf; ++i) {
        unsigned t = m->csel[i / GS], s = m->mtf[i];
        bw_put(w, code[t][s], m->clen[t][s]);
    }
    uint64_t nbits = (uint64_t)w->n * 8 + w->nacc;
    if (w->nacc) { w->p[w->n++] = (unsigned char)(w->acc << (8 - w->nacc)); }
    memset(w->p + w->n, 0, 8);
    m->eblen = nbits;
    m->ecrc = crc;
    return 0;
}

static int emit_body(vgbm *m, const unsigned char *content, size_t cn, unsigned level, const unsigned char *body, size_t nbody,
                     char *err, size_t errlen)
{
    rcoder c;
    memset(&c, 0, sizeof c);
    rc_dec_init(&c, body, nbody);
    vgbm_params p = { 0, 1, 1, 0 };
    if (code_body(m, &c, &p, content, cn, level, err, errlen) != 0) return -1;
    if (c.ipos > nbody + 4) { seterr(err, errlen, "bzip2 model: the body ends early"); return -1; }
    if (serialize(m, content, cn) != 0) { seterr(err, errlen, "bzip2 model: out of memory"); return -1; }
    return 0;
}

int vgbm_emit(vgbm *m, const unsigned char *content, size_t cn, unsigned level, const unsigned char *body, size_t nbody,
              const unsigned char **bits, uint64_t *blen, uint32_t *crc, char *err, size_t errlen)
{
    m->fvalid = m->mvalid = 0;
    if (level < 1 || level > 9 || cn > VGBM_CONTENT_MAX) { seterr(err, errlen, "bzip2 model: no block of that size"); return -1; }
    if (emit_body(m, content, cn, level, body, nbody, err, errlen) != 0) return -1;
    *bits = m->w.p;
    *blen = m->eblen;
    *crc = m->ecrc;
    return 0;
}

/* ---- making a body -------------------------------------------------------------------------------------------------- */

static int same_bits(const unsigned char *a, uint64_t abit, const unsigned char *b, uint64_t n)
{
    uint64_t p = 0;
    for (; p + 32 <= n; p += 32) if (peekbits(a, abit + p, 32) != peekbits(b, p, 32)) return 0;
    unsigned k = (unsigned)(n - p);
    return k == 0 || peekbits(a, abit + p, k) == peekbits(b, p, k);
}

/* the body for parameters p from the parsed choices into m->rc.o; its size, or SIZE_MAX (the block cannot have them) */
static size_t try_params(vgbm *m, vgbm_params p, char *err, size_t errlen)
{
    if (!params_ok(&p, m->falpha)) return SIZE_MAX;
    memcpy(m->clen, m->len, sizeof m->clen);
    memcpy(m->cstart, m->start, sizeof m->cstart);
    memcpy(m->cinuse, m->inuse, sizeof m->cinuse);
    memcpy(m->csel, m->sel, m->nsel);
    m->coptr = m->optr;
    m->cng = m->ngroups;
    m->crand = m->rand;
    rc_enc_init(&m->rc);
    if (code_body(m, &m->rc, &p, m->content, m->cn, m->level, err, errlen) != 0) return SIZE_MAX;
    rc_enc_flush(&m->rc);
    return m->rc.oom ? SIZE_MAX - 1 : m->rc.on;
}

/* tries p (unless tried), keeping the smallest body in m->best */
static int consider(vgbm *m, vgbm_params p, vgbm_params *tried, unsigned *ntried, vgbm_params *bestp, size_t *bestn)
{
    for (unsigned i = 0; i < *ntried; ++i)
        if (tried[i].builder == p.builder && tried[i].max_len == p.max_len && tried[i].iters == p.iters && tried[i].ties == p.ties) return 0;
    tried[(*ntried)++] = p;
    size_t s = try_params(m, p, NULL, 0);
    if (s == SIZE_MAX - 1) return -1;
    if (s >= *bestn) return 0;
    if (s > m->bestcap) {
        unsigned char *q = realloc(m->best, s);
        if (!q) return -1;
        m->best = q;
        m->bestcap = s;
    }
    memcpy(m->best, m->rc.o, s);
    m->nbest = s;
    *bestn = s;
    *bestp = p;
    return 0;
}

int vgbm_model(vgbm *m, vgbm_params *hint, int search, const unsigned char **body, size_t *nbody, char *err, size_t errlen)
{
    if (!m->canon) { seterr(err, errlen, "bzip2 model: code lengths written another way"); return 0; }
    /* RLE1 as bzip2 makes it (runs of 255 at most) or as 7-Zip does (259) */
    uint8_t *scratch = (uint8_t *)m->tt;
    uint32_t n255 = rle1(m->content, m->cn, 255, scratch, VGBM_NBLOCK_MAX);
    if (n255 == m->nblock && memcmp(scratch, m->d, m->nblock) == 0) m->ccap259 = 0;
    else {
        uint32_t n259 = rle1(m->content, m->cn, 259, scratch, VGBM_NBLOCK_MAX);
        if (n259 == m->nblock && memcmp(scratch, m->d, m->nblock) == 0) m->ccap259 = 1;
        else { seterr(err, errlen, "bzip2 model: runs coded another way"); return 0; }
    }
    if (fwd_sort(m, m->content, m->cn, m->ccap259 ? 259 : 255, m->rand, m->level) != 0 || m->fn != m->nblock) {
        seterr(err, errlen, "bzip2 model: the block does not sort");
        return 0;
    }
    if (fwd_mtf(m, m->inuse) != 0 || m->fnmtf != m->nmtf || m->falpha != m->alpha) { seterr(err, errlen, "bzip2 model: other symbols"); return 0; }
    if (m->nsel != (m->nmtf + GS - 1) / GS) { seterr(err, errlen, "bzip2 model: %u selectors for %u groups", m->nsel, (m->nmtf + GS - 1) / GS); return 0; }
    unsigned maxobs = 1;
    for (unsigned t = 0; t < m->ngroups; ++t)
        for (unsigned v = 0; v < m->alpha; ++v) if (m->len[t][v] > maxobs) maxobs = m->len[t][v];
    vgbm_params tried[64], bestp = *hint;
    unsigned nt = 0;
    size_t bestn = SIZE_MAX;
    int oom = consider(m, *hint, tried, &nt, &bestp, &bestn);
    if (!oom && bestn > SMALL_BODY) {
        oom |= consider(m, (vgbm_params){ 1, 16, 4, 0 }, tried, &nt, &bestp, &bestn);
        oom |= consider(m, (vgbm_params){ 0, 17, 4, 0 }, tried, &nt, &bestp, &bestn);
        oom |= consider(m, (vgbm_params){ 0, 20, 4, 1 }, tried, &nt, &bestp, &bestn);
    }
    if (!oom && search && bestn > SMALL_BODY) {
        /* both builders at the usual longest codes and the block's, then the best of them with other iterations */
        const unsigned lens[4] = { 16, 17, 20, maxobs };
        for (unsigned b = 0; b < 2 && !oom; ++b)
            for (unsigned k = 0; k < 4 && !oom; ++k)
                for (unsigned ti = 0; ti < 2 && !oom; ++ti) oom |= consider(m, (vgbm_params){ b, lens[k], 4, ti }, tried, &nt, &bestp, &bestn);
        const unsigned its[7] = { 1, 2, 3, 5, 6, 8, 12 };
        vgbm_params k0 = bestp;
        for (unsigned k = 0; k < 7 && !oom; ++k) oom |= consider(m, (vgbm_params){ k0.builder, k0.max_len, its[k], k0.ties }, tried, &nt, &bestp, &bestn);
    }
    if (oom) { seterr(err, errlen, "bzip2 model: out of memory"); return -1; }
    if (bestn == SIZE_MAX) { seterr(err, errlen, "bzip2 model: no parameters fit the block"); return 0; }
    /* the block made again from its content and the body alone (the forward path kept: it is the content's) */
    if (emit_body(m, m->content, m->cn, m->level, m->best, m->nbest, err, errlen) != 0) return 0;
    if (m->eblen != m->pblen || m->ecrc != m->pcrc || !same_bits(m->src, m->bit, m->w.p, m->pblen)) {
        seterr(err, errlen, "bzip2 model: the block is not made again bit for bit");
        return 0;
    }
    *hint = bestp;
    *body = m->best;
    *nbody = m->nbest;
    return 1;
}
