/* arsenic.c - StuffIt's Arsenic compression (method 15), our own code: arsenic.h. */
#include "arsenic.h"

#include <stdlib.h>
#include <string.h>

#define ABITS 26u
#define AONE (1u << (ABITS - 1))
#define AHALF (1u << (ABITS - 2))
#define AMASK ((1u << ABITS) - 1u)
#define MAXBLOCKBITS 24u

const uint16_t arsenic_rand[256] = {
    238, 86, 248, 195, 157, 159, 174, 44, 173, 205, 36, 157, 166, 257, 24, 185,
    161, 130, 117, 233, 159, 85, 102, 106, 134, 113, 220, 132, 86, 150, 86, 161,
    132, 120, 183, 50, 106, 3, 227, 2, 17, 257, 8, 68, 131, 256, 67, 227,
    28, 240, 134, 106, 107, 15, 3, 45, 134, 23, 123, 16, 246, 128, 120, 122,
    161, 225, 239, 140, 246, 135, 75, 167, 226, 119, 250, 184, 129, 238, 119, 192,
    157, 41, 32, 39, 113, 18, 224, 107, 209, 124, 10, 137, 125, 135, 196, 257,
    193, 49, 175, 56, 3, 104, 27, 118, 121, 63, 219, 199, 27, 54, 123, 226,
    99, 129, 238, 12, 99, 139, 120, 56, 151, 155, 215, 143, 221, 242, 163, 119,
    140, 195, 57, 32, 179, 18, 17, 14, 23, 66, 128, 44, 196, 146, 89, 200,
    219, 64, 118, 100, 180, 85, 26, 158, 254, 95, 6, 60, 65, 239, 212, 170,
    152, 41, 205, 31, 2, 168, 135, 210, 160, 147, 152, 239, 12, 67, 237, 157,
    194, 235, 129, 233, 100, 35, 104, 30, 37, 87, 222, 154, 207, 127, 229, 186,
    65, 234, 234, 54, 26, 40, 121, 32, 94, 24, 78, 124, 142, 88, 122, 239,
    145, 2, 147, 187, 86, 161, 73, 27, 121, 146, 243, 88, 79, 82, 156, 2,
    119, 175, 42, 143, 73, 208, 153, 77, 152, 257, 96, 147, 256, 117, 49, 206,
    73, 32, 86, 87, 226, 245, 38, 43, 138, 191, 222, 208, 131, 52, 244, 23,
};

/* ---- models ---------------------------------------------------------------------------------------------------------- */

typedef struct amodel {
    int first, n, inc, limit, total;
    int f[128];
} amodel;

static void m_init(amodel *m, int first, int last, int inc, int limit)
{
    m->first = first; m->n = last - first + 1; m->inc = inc; m->limit = limit; m->total = inc * m->n;
    for (int i = 0; i < m->n; ++i) m->f[i] = inc;
}

static void m_bump(amodel *m, int s)
{
    m->f[s] += m->inc;
    m->total += m->inc;
    if (m->total > m->limit) {
        m->total = 0;
        for (int i = 0; i < m->n; ++i) { m->f[i] = (m->f[i] + 1) >> 1; m->total += m->f[i]; }
    }
}

typedef struct amodels { amodel bit, sel, mtf[7]; } amodels;

static void blockmodels_init(amodels *M)
{
    static const int inc[7] = { 8, 4, 4, 4, 2, 2, 1 };
    m_init(&M->sel, 0, 10, 8, 1024);
    for (int i = 0; i < 7; ++i) m_init(&M->mtf[i], 2 << i, (4 << i) - 1, inc[i], 1024);
}

static void models_init(amodels *M)
{
    m_init(&M->bit, 0, 1, 1, 256);
    blockmodels_init(M);
}

static uint32_t crc32_table[256];
static int crc32_ready;

static void crc32_init(void)
{
    if (crc32_ready) return;
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : c >> 1;
        crc32_table[i] = c;
    }
    crc32_ready = 1;   /* a benign race: every thread writes the same values */
}

static uint32_t crc32_of(const uint8_t *p, size_t n)
{
    crc32_init();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) c = crc32_table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return ~c;
}

/* ---- decoder ----------------------------------------------------------------------------------------------------------- */

typedef struct adec {
    const uint8_t *src;
    size_t n;
    uint64_t pos;
    uint32_t range, code;
    /* the encoder's side, followed alongside: its low and the bits it would have written (carries applied) */
    uint64_t low, obits;
    uint8_t *shadow;
    size_t shcap;
    int shbad;
} adec;

static void sh_putbit(adec *d, unsigned b)
{
    uint64_t byte = d->obits >> 3;
    if (byte >= d->shcap) { d->shbad = 1; ++d->obits; return; }
    if ((d->obits & 7) == 0) d->shadow[byte] = 0;
    if (b) d->shadow[byte] |= (uint8_t)(0x80u >> (d->obits & 7));
    ++d->obits;
}

static void sh_carry(adec *d)
{
    uint64_t p = d->obits;
    if (p > (uint64_t)d->shcap * 8) { d->shbad = 1; return; }
    while (p > 0) {
        --p;
        uint8_t m = (uint8_t)(0x80u >> (p & 7));
        if (d->shadow[p >> 3] & m) d->shadow[p >> 3] &= (uint8_t)~m;
        else { d->shadow[p >> 3] |= m; return; }
    }
    d->shbad = 1;
}

static inline uint32_t d_bit(adec *d)
{
    uint64_t p = d->pos++;
    return p >> 3 < d->n ? (uint32_t)(d->src[p >> 3] >> (7 - (p & 7)) & 1) : 0;
}

static int d_sym(adec *d, amodel *m)
{
    uint32_t r = d->range / (uint32_t)m->total;
    uint32_t fr = d->code / r;
    int cum = 0, s;
    for (s = 0; s < m->n - 1; ++s) {
        if ((uint32_t)(cum + m->f[s]) > fr) break;
        cum += m->f[s];
    }
    uint32_t low = r * (uint32_t)cum;
    d->code -= low;
    if (cum + m->f[s] == m->total) d->range -= low;
    else d->range = (uint32_t)m->f[s] * r;
    d->low += low;
    if (d->low > AMASK) { d->low &= AMASK; sh_carry(d); }
    while (d->range <= AHALF) {
        d->range <<= 1;
        d->code = d->code << 1 | d_bit(d);
        sh_putbit(d, (unsigned)(d->low >> (ABITS - 1)) & 1u);
        d->low = (d->low << 1) & AMASK;
    }
    m_bump(m, s);
    return m->first + s;
}

static uint32_t d_bits(adec *d, amodel *m, unsigned k)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < k; ++i) if (d_sym(d, m)) v |= 1u << i;
    return v;
}

int arsenic_decode(const uint8_t *src, size_t n, uint8_t *out, size_t outcap, size_t *outlen, arsenic_info *info)
{
    *outlen = 0;
    info->nblocks = 0;
    info->blockbits = 0;
    info->crc = 0;
    info->databits = 0;
    info->model_holds = 0;
    adec D;
    memset(&D, 0, sizeof D);
    D.src = src; D.n = n; D.range = AONE;
    D.shcap = n + 8;
    D.shadow = calloc(D.shcap, 1);
    if (!D.shadow) return -1;
    for (unsigned i = 0; i < ABITS; ++i) D.code = D.code << 1 | d_bit(&D);
    amodels M;
    models_init(&M);
    if (d_bits(&D, &M.bit, 8) != 'A' || d_bits(&D, &M.bit, 8) != 's') { free(D.shadow); return -1; }
    unsigned bb = d_bits(&D, &M.bit, 4) + 9;
    if (bb > MAXBLOCKBITS) { free(D.shadow); return -1; }
    info->blockbits = bb;
    uint32_t bs = 1u << bb;
    uint8_t *blk = malloc(bs);
    uint32_t *T = malloc((size_t)bs * sizeof *T);
    if (!blk || !T) { free(blk); free(T); free(D.shadow); return -1; }
    int eob = d_sym(&D, &M.bit), rc = 0;
    size_t o = 0;
    while (!eob) {
        if (info->nblocks >= info->maxblocks) { rc = -1; break; }
        uint8_t mt[256];
        for (int i = 0; i < 256; ++i) mt[i] = (uint8_t)i;
        arsenic_block *B = &info->blocks[info->nblocks];
        B->bit = D.obits;
        B->st.low = (uint32_t)D.low; B->st.range = D.range;
        B->st.f0 = (uint16_t)M.bit.f[0]; B->st.f1 = (uint16_t)M.bit.f[1];
        {
            uint64_t lb = D.obits >> 3;
            unsigned ln = (unsigned)(D.obits & 7);
            B->lead = ln && lb < D.shcap ? (uint8_t)(D.shadow[lb] >> (8 - ln)) : 0;
            for (int i = 0; i < 8; ++i) B->pre[i] = lb >= (uint64_t)(8 - i) && lb - (8 - i) < D.shcap ? D.shadow[lb - (8 - i)] : 0;
        }
        int rnd = d_sym(&D, &M.bit);
        uint32_t ti = d_bits(&D, &M.bit, bb), nb = 0;
        for (;;) {
            int sl = d_sym(&D, &M.sel);
            if (sl < 2) {
                uint64_t zs = 1, zc = 0;
                while (sl < 2) {
                    zc += sl == 0 ? zs : 2 * zs;
                    zs *= 2;
                    if (zc > bs) break;
                    sl = d_sym(&D, &M.sel);
                }
                if (zc > (uint64_t)(bs - nb)) { rc = -1; break; }
                memset(blk + nb, mt[0], (size_t)zc);
                nb += (uint32_t)zc;
            }
            if (sl == 10) break;
            int v = sl == 2 ? 1 : d_sym(&D, &M.mtf[sl - 3]);
            if (nb >= bs) { rc = -1; break; }
            uint8_t c = mt[v];
            memmove(mt + 1, mt, (size_t)v);
            mt[0] = c;
            blk[nb++] = c;
        }
        if (rc) break;
        if (ti >= nb) { rc = -1; break; }
        blockmodels_init(&M);
        eob = d_sym(&D, &M.bit);
        if (eob) info->crc = d_bits(&D, &M.bit, 32);
        info->nblocks++;
        B->n = nb; B->primary = ti; B->rnd = (uint8_t)rnd;
        size_t o0 = o;
        /* the transform undone, then the randomising, then the runs */
        uint32_t C[256] = { 0 }, sum = 0;
        for (uint32_t i = 0; i < nb; ++i) C[blk[i]]++;
        for (int i = 0; i < 256; ++i) { uint32_t t = C[i]; C[i] = sum; sum += t; }
        for (uint32_t i = 0; i < nb; ++i) T[C[blk[i]]++] = i;
        uint32_t p = ti, rcount = arsenic_rand[0];
        unsigned ri = 0, cnt = 0;
        int last = -1;
        for (uint32_t k = 0; k < nb; ++k) {
            p = T[p];
            uint8_t c = blk[p];
            if (rnd && rcount == k) { c ^= 1; ri = (ri + 1) & 255; rcount += arsenic_rand[ri]; }
            if (cnt == 4) {
                cnt = 0;
                if (c > outcap - o) { rc = -1; break; }
                memset(out + o, last, c);
                o += c;
                continue;
            }
            if (c == last) ++cnt;
            else { cnt = 1; last = c; }
            if (o >= outcap) { rc = -1; break; }
            out[o++] = c;
        }
        if (rc) break;
        B->dlen = o - o0;
    }
    free(blk); free(T);
    if (rc || crc32_of(out, o) != info->crc) { free(D.shadow); return -1; }
    info->databits = D.pos - ABITS;
    info->end.low = (uint32_t)D.low; info->end.range = D.range;
    info->end.f0 = (uint16_t)M.bit.f[0]; info->end.f1 = (uint16_t)M.bit.f[1];
    /* the stream's bits before databits against the encoder's */
    if (!D.shbad && D.obits == info->databits) {
        uint64_t whole = D.obits >> 3;
        unsigned rest = (unsigned)(D.obits & 7);
        int same = whole <= n && memcmp(D.shadow, src, (size_t)whole) == 0;
        if (same && rest) same = whole < n && ((D.shadow[whole] ^ src[whole]) >> (8 - rest)) == 0;
        info->model_holds = same;
    }
    free(D.shadow);
    *outlen = o;
    return 0;
}

/* ---- encoder ----------------------------------------------------------------------------------------------------------- */

uint64_t arsenic_rle_size(const uint8_t *d, size_t dn)
{
    uint64_t r = 0;
    size_t i = 0;
    while (i < dn) {
        size_t j = i;
        while (j < dn && d[j] == d[i] && j - i < 255) ++j;
        r += j - i < 4 ? j - i : 5;
        i = j;
    }
    return r;
}

struct arsenic_enc {
    uint8_t *out;
    size_t cap;
    uint64_t bits, carries_out;
    uint32_t range;
    uint64_t low;
    int bad;
    amodels M;
    uint8_t *r, *blk, *L;          /* a block's run coding, the block, its last column */
    uint32_t *sa;
    size_t bcap;
    uint32_t last_row;
};

static void e_putbit(arsenic_enc *e, unsigned b)
{
    uint64_t byte = e->bits >> 3;
    if (byte >= e->cap) { e->bad = 1; return; }
    if ((e->bits & 7) == 0) e->out[byte] = 0;
    if (b) e->out[byte] |= (uint8_t)(0x80u >> (e->bits & 7));
    ++e->bits;
}

/* adds 1 to the bits written so far (a carry out of low) */
static void e_carry(arsenic_enc *e)
{
    uint64_t p = e->bits;
    while (p > 0) {
        --p;
        uint8_t m = (uint8_t)(0x80u >> (p & 7));
        if (e->out[p >> 3] & m) e->out[p >> 3] &= (uint8_t)~m;
        else { e->out[p >> 3] |= m; return; }
    }
    ++e->carries_out;   /* past the first bit: into the bytes before this output */
}

static void e_sym(arsenic_enc *e, amodel *m, int sym)
{
    int s = sym - m->first, cum = 0;
    for (int i = 0; i < s; ++i) cum += m->f[i];
    uint32_t r = e->range / (uint32_t)m->total, lowinc = r * (uint32_t)cum;
    e->low += lowinc;
    if (s == m->n - 1) e->range -= lowinc;
    else e->range = (uint32_t)m->f[s] * r;
    if (e->low > AMASK) { e->low &= AMASK; e_carry(e); }
    while (e->range <= AHALF) {
        e->range <<= 1;
        e_putbit(e, (unsigned)(e->low >> (ABITS - 1)) & 1u);
        e->low = (e->low << 1) & AMASK;
    }
    m_bump(m, s);
}

static void e_bits(arsenic_enc *e, amodel *m, uint32_t v, unsigned k)
{
    for (unsigned i = 0; i < k; ++i) e_sym(e, m, (int)(v >> i & 1));
}

/* SA-IS (Nong, Zhang and Chan's induced sorting), our own code: the suffix array of T[0, n) whose last value is a
 * sentinel (0, once, smaller than every other value; values below K). 0, or -1 out of memory. */
static void sais_buckets(const int32_t *T, int32_t n, int32_t K, int32_t *bkt, int end)
{
    memset(bkt, 0, (size_t)K * sizeof *bkt);
    for (int32_t i = 0; i < n; ++i) bkt[T[i]]++;
    int32_t sum = 0;
    for (int32_t i = 0; i < K; ++i) { sum += bkt[i]; bkt[i] = end ? sum : sum - bkt[i]; }
}

#define SAIS_LMS(t, i) ((i) > 0 && (t)[i] && !(t)[(i) - 1])

static void sais_induce(const int32_t *T, int32_t *SA, int32_t n, int32_t K, int32_t *bkt, const uint8_t *t)
{
    sais_buckets(T, n, K, bkt, 0);
    for (int32_t i = 0; i < n; ++i) {
        int32_t j = SA[i] - 1;
        if (SA[i] > 0 && !t[j]) SA[bkt[T[j]]++] = j;
    }
    sais_buckets(T, n, K, bkt, 1);
    for (int32_t i = n; i-- > 0;) {
        int32_t j = SA[i] - 1;
        if (SA[i] > 0 && t[j]) SA[--bkt[T[j]]] = j;
    }
}

static int sais(const int32_t *T, int32_t *SA, int32_t n, int32_t K)
{
    uint8_t *t = malloc((size_t)n);
    int32_t *bkt = malloc((size_t)K * sizeof *bkt);
    if (!t || !bkt) { free(t); free(bkt); return -1; }
    t[n - 1] = 1;
    for (int32_t i = n - 1; i-- > 0;) t[i] = (uint8_t)(T[i] < T[i + 1] || (T[i] == T[i + 1] && t[i + 1]));
    sais_buckets(T, n, K, bkt, 1);
    for (int32_t i = 0; i < n; ++i) SA[i] = -1;
    for (int32_t i = 1; i < n; ++i) if (SAIS_LMS(t, i)) SA[--bkt[T[i]]] = i;
    sais_induce(T, SA, n, K, bkt, t);
    /* the sorted LMS substrings, named */
    int32_t n1 = 0;
    for (int32_t i = 0; i < n; ++i) if (SAIS_LMS(t, SA[i])) SA[n1++] = SA[i];
    for (int32_t i = n1; i < n; ++i) SA[i] = -1;
    int32_t name = 0, prev = -1;
    for (int32_t i = 0; i < n1; ++i) {
        int32_t pos = SA[i], diff = 0;
        for (int32_t d = 0; d < n; ++d) {
            if (prev == -1 || T[pos + d] != T[prev + d] || t[pos + d] != t[prev + d]) { diff = 1; break; }
            if (d > 0 && (SAIS_LMS(t, pos + d) || SAIS_LMS(t, prev + d))) break;
        }
        if (diff) { ++name; prev = pos; }
        SA[n1 + pos / 2] = name - 1;
    }
    for (int32_t i = n - 1, j = n - 1; i >= n1; --i) if (SA[i] >= 0) SA[j--] = SA[i];
    int32_t *s1 = SA + n - n1, *SA1 = SA;
    if (name < n1) {
        if (sais(s1, SA1, n1, name)) { free(t); free(bkt); return -1; }
    } else {
        for (int32_t i = 0; i < n1; ++i) SA1[s1[i]] = i;
    }
    /* the LMS suffixes in their order, then induced */
    sais_buckets(T, n, K, bkt, 1);
    for (int32_t i = 1, j = 0; i < n; ++i) if (SAIS_LMS(t, i)) s1[j++] = i;
    for (int32_t i = 0; i < n1; ++i) SA1[i] = s1[SA1[i]];
    for (int32_t i = n1; i < n; ++i) SA[i] = -1;
    for (int32_t i = n1; i-- > 0;) { int32_t j = SA[i]; SA[i] = -1; SA[--bkt[T[j]]] = j; }
    sais_induce(T, SA, n, K, bkt, t);
    free(t); free(bkt);
    return 0;
}

/* the rotations of b[0, n) sorted: sa[i] the start of row i (equal rotations: the later start first). The suffixes of
 * the block twice over and a sentinel, those that start in the first copy. 0, or -1 out of memory. */
static int sort_rotations(const uint8_t *b, uint32_t n, uint32_t *sa)
{
    if (n == 1) { sa[0] = 0; return 0; }
    int32_t m = (int32_t)(2 * n + 1);
    int32_t *T = malloc((size_t)m * sizeof *T), *SA = malloc((size_t)m * sizeof *SA);
    if (!T || !SA) { free(T); free(SA); return -1; }
    for (uint32_t i = 0; i < 2 * n; ++i) T[i] = (int32_t)b[i % n] + 1;
    T[m - 1] = 0;
    int rc = sais(T, SA, m, 257);
    if (!rc) {
        uint32_t k = 0;
        for (int32_t i = 0; i < m; ++i) if (SA[i] >= 0 && (uint32_t)SA[i] < n) sa[k++] = (uint32_t)SA[i];
        if (k != n) rc = -1;
    }
    free(T); free(SA);
    return rc;
}

arsenic_enc *arsenic_enc_new(uint8_t *out, size_t cap, const arsenic_state *st, uint32_t lead, unsigned lead_n)
{
    arsenic_enc *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->out = out;
    e->cap = cap;
    models_init(&e->M);
    if (st) {
        if (st->range == 0 || st->range > AONE || st->low > AMASK || st->f0 == 0 || st->f1 == 0 || st->f0 + st->f1 > 256 + 2) {
            free(e);
            return NULL;
        }
        e->low = st->low;
        e->range = st->range;
        e->M.bit.f[0] = st->f0;
        e->M.bit.f[1] = st->f1;
        e->M.bit.total = st->f0 + st->f1;
    } else {
        e->low = 0;
        e->range = AONE;
    }
    if (lead_n > 7) { free(e); return NULL; }
    for (unsigned i = lead_n; i-- > 0;) e_putbit(e, lead >> i & 1u);
    return e;
}

void arsenic_enc_free(arsenic_enc *e)
{
    if (!e) return;
    free(e->r); free(e->blk); free(e->L); free(e->sa);
    free(e);
}

int arsenic_enc_head(arsenic_enc *e, unsigned blockbits, int no_blocks)
{
    if (blockbits < 9 || blockbits > MAXBLOCKBITS) return -1;
    e_bits(e, &e->M.bit, 'A', 8);
    e_bits(e, &e->M.bit, 's', 8);
    e_bits(e, &e->M.bit, blockbits - 9, 4);
    e_sym(e, &e->M.bit, no_blocks ? 1 : 0);
    return e->bad ? -1 : 0;
}

static size_t rle(const uint8_t *d, size_t dn, uint8_t *o, size_t cap)
{
    size_t k = 0, i = 0;
    while (i < dn) {
        size_t j = i;
        while (j < dn && d[j] == d[i] && j - i < 255) ++j;
        size_t L = j - i, w = L < 4 ? L : 5;
        if (w > cap - k) return (size_t)-1;
        for (size_t t = 0; t < (L < 4 ? L : 4); ++t) o[k++] = d[i];
        if (L >= 4) o[k++] = (uint8_t)(L - 4);
        i = j;
    }
    return k;
}

int arsenic_enc_block(arsenic_enc *e, unsigned blockbits, const uint8_t *d, size_t dn, int rnd, uint32_t primary, int last,
                      uint32_t crc)
{
    if (blockbits < 9 || blockbits > MAXBLOCKBITS || e->bad) return -1;
    uint32_t bs = 1u << blockbits;
    if (e->bcap < bs) {
        free(e->r); free(e->blk); free(e->L); free(e->sa);
        e->r = malloc(bs); e->blk = malloc(bs); e->L = malloc(bs);
        e->sa = malloc((size_t)bs * sizeof *e->sa);
        e->bcap = bs;
        if (!e->r || !e->blk || !e->L || !e->sa) { e->bcap = 0; return -1; }
    }
    size_t nbz = rle(d, dn, e->blk, bs);
    if (nbz == (size_t)-1 || nbz == 0) return -1;
    uint32_t nb = (uint32_t)nbz;
    uint8_t *blk = e->blk, *L = e->L;
    uint32_t *sa = e->sa;
    if (rnd) {
        uint32_t rcount = arsenic_rand[0];
        unsigned ri = 0;
        /* the decoder flips byte number k of the block in its own order, which is the block's order */
        while (rcount < nb) { blk[rcount] ^= 1; ri = (ri + 1) & 255; rcount += arsenic_rand[ri]; }
    }
    if (sort_rotations(blk, nb, sa)) return -1;
    uint32_t row = 0;
    for (uint32_t i = 0; i < nb; ++i) {
        L[i] = blk[(sa[i] + nb - 1) % nb];
        if (sa[i] == 0) row = i;
    }
    if (primary != ARSENIC_ROW) {
        /* only a row whose rotation is the block's own (a block that repeats itself has several) */
        if (primary >= nb) return -1;
        uint32_t s0 = sa[primary];
        for (uint32_t i = 0; i < nb; ++i) if (blk[i] != blk[(i + s0) % nb]) return -1;
        row = primary;
    }
    e->last_row = row;
    e_sym(e, &e->M.bit, rnd ? 1 : 0);
    e_bits(e, &e->M.bit, row, blockbits);
    uint8_t mt[256];
    for (int i = 0; i < 256; ++i) mt[i] = (uint8_t)i;
    uint64_t zrun = 0;
    for (uint32_t i = 0; i <= nb; ++i) {
        int v = 0;
        if (i < nb) {
            uint8_t c = L[i];
            while (mt[v] != c) ++v;
            if (v == 0) { ++zrun; continue; }
            memmove(mt + 1, mt, (size_t)v);
            mt[0] = c;
        }
        while (zrun > 0) {   /* bijective base 2, least significant digit first */
            if (zrun & 1) { e_sym(e, &e->M.sel, 0); zrun = (zrun - 1) >> 1; }
            else { e_sym(e, &e->M.sel, 1); zrun = (zrun - 2) >> 1; }
        }
        if (i == nb) break;
        if (v == 1) e_sym(e, &e->M.sel, 2);
        else {
            int k = 0;
            while ((4 << k) <= v) ++k;
            e_sym(e, &e->M.sel, 3 + k);
            e_sym(e, &e->M.mtf[k], v);
        }
    }
    e_sym(e, &e->M.sel, 10);
    blockmodels_init(&e->M);
    e_sym(e, &e->M.bit, last ? 1 : 0);
    if (last) e_bits(e, &e->M.bit, crc, 32);
    return e->bad ? -1 : 0;
}

int arsenic_enc_flush(arsenic_enc *e)
{
    for (unsigned i = ABITS; i-- > 0;) e_putbit(e, (unsigned)(e->low >> i) & 1u);
    return e->bad ? -1 : 0;
}

void arsenic_enc_state(const arsenic_enc *e, arsenic_state *st)
{
    st->low = (uint32_t)e->low;
    st->range = e->range;
    st->f0 = (uint16_t)e->M.bit.f[0];
    st->f1 = (uint16_t)e->M.bit.f[1];
}

uint64_t arsenic_enc_bits(const arsenic_enc *e) { return e->bits; }
uint64_t arsenic_enc_carries_out(const arsenic_enc *e) { return e->carries_out; }
uint32_t arsenic_enc_last_row(const arsenic_enc *e) { return e->last_row; }

int arsenic_encode(const uint8_t *d, size_t dn, const arsenic_params *p, uint8_t *out, size_t cap, uint64_t *nbits,
                   uint64_t *databits)
{
    uint64_t sum = 0;
    for (size_t i = 0; i < p->nblocks; ++i) sum += p->blocks[i].dlen;
    if (sum != dn) return -1;
    arsenic_enc *e = arsenic_enc_new(out, cap, NULL, 0, 0);
    if (!e) return -1;
    int rc = arsenic_enc_head(e, p->blockbits, p->nblocks == 0);
    uint64_t at = 0;
    for (size_t i = 0; i < p->nblocks && !rc; ++i) {
        const arsenic_block *B = &p->blocks[i];
        rc = arsenic_enc_block(e, p->blockbits, d + at, (size_t)B->dlen, B->rnd, B->primary, i + 1 == p->nblocks, p->crc);
        at += B->dlen;
    }
    if (!rc && arsenic_enc_carries_out(e)) rc = -1;
    if (!rc) { *databits = arsenic_enc_bits(e); rc = arsenic_enc_flush(e); }
    if (!rc) *nbits = arsenic_enc_bits(e);
    arsenic_enc_free(e);
    return rc;
}
