/* dpk25.c - PKZIP 2.50 for Win32's deflate, normal compression, one block: an exact encoder (arc-zipgame, ZIP 14).
 * Our own code. How each rule was found is written in dpk25.h: differential tests of PKZIP25.EXE run as a black box under
 * Wine; nothing of PKWARE's code was opened. */
#include "dpk25.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* the classification weights, measured byte by byte (arc-pkzip, 29 December) */
static const uint8_t PK_W[256] = {
    1,1,1,1,1,1,1,1,1,0,0,1,1,0,1,1,1,1,1,1,1,1,1,1,1,1,3,0,1,1,1,1,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
    2,2,2,2,2,2,2,2,2,0,0,2,2,0,2,1,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,
    0,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,2,2,2,2 };

#define PK_WIN 32768
#define PK_BUDGET 40
#define PK_HBITS 16384

typedef struct pkm {
    const uint8_t *d;
    int64_t n;
    uint16_t *hv;      /* the hash of the trigram at each position (0 for the last two) */
    int32_t *prv;      /* the next older position of the same hash, -1 */
    int32_t *bstart;   /* positions of each hash in ascending order: bpos[bstart[h] .. bstart[h+1]) */
    int32_t *bpos;
} pkm;

static void seterr(char *err, size_t errlen, const char *m) { if (err && errlen) snprintf(err, errlen, "%s", m); }

static int pk_classify(const uint8_t *d, int64_t n)
{
    int64_t a = 0, b = n < 2048 ? n : 2048;
    if (n >= 12288) { a = 10240; b = 12288; }
    unsigned s = 0;
    for (int64_t i = a; i < b; i++) s += PK_W[d[i]];
    return s >= 256;
}

static int pk_prep(pkm *m)
{
    int64_t n = m->n;
    m->hv = calloc((size_t)n + 1, sizeof *m->hv);
    m->prv = malloc(((size_t)n + 1) * sizeof *m->prv);
    m->bstart = calloc(PK_HBITS + 1, sizeof *m->bstart);
    m->bpos = malloc(((size_t)n + 1) * sizeof *m->bpos);
    int32_t *last = malloc(PK_HBITS * sizeof *last);
    if (!m->hv || !m->prv || !m->bstart || !m->bpos || !last) { free(last); return -1; }
    for (int i = 0; i < PK_HBITS; i++) last[i] = -1;
    for (int64_t q = 0; q < n; q++) m->prv[q] = -1;
    for (int64_t q = 0; q + 2 < n; q++) {
        unsigned h = (((unsigned)m->d[q] << 10) + ((unsigned)m->d[q + 1] << 5) + m->d[q + 2]) & 0x3FFF;
        m->hv[q] = (uint16_t)h;
        m->prv[q] = last[h];
        last[h] = (int32_t)q;
        m->bstart[h + 1]++;
    }
    for (int h = 0; h < PK_HBITS; h++) m->bstart[h + 1] += m->bstart[h];
    for (int i = 0; i < PK_HBITS; i++) last[i] = m->bstart[i];
    for (int64_t q = 0; q + 2 < n; q++) m->bpos[last[m->hv[q]]++] = (int32_t)q;
    free(last);
    return 0;
}

/* the newest position of hash h older than x, -1 */
static int64_t nb(const pkm *m, unsigned h, int64_t x)
{
    int32_t lo = m->bstart[h], hi = m->bstart[h + 1];
    if (lo >= hi || m->bpos[lo] >= x) return -1;
    while (hi - lo > 1) {
        int32_t mid = lo + (hi - lo) / 2;
        if (m->bpos[mid] < x) lo = mid; else hi = mid;
    }
    return m->bpos[lo];
}

static int mlen(const uint8_t *d, int64_t a, int64_t p, int lim)
{
    int l = 0;
    while (l < lim && d[a + l] == d[p + l]) l++;
    return l;
}

static int run4(const pkm *m, int64_t p, int best, int lim)
{
    const uint8_t *d = m->d;
    return best >= 3 && best < lim && d[p + best - 3] == d[p + best - 2] && d[p + best - 2] == d[p + best - 1] &&
           d[p + best - 1] == d[p + best];
}

/* the search at p (nothing pending) */
static void find0(const pkm *m, int64_t p, int *bl, int64_t *bdo)
{
    const int64_t n = m->n;
    const int lim = n - p < 258 ? (int)(n - p) : 258;
    int best = 2, bud = PK_BUDGET, jumped = 0;
    int64_t bd = 0, kc = 0, q = m->prv[p], k = 0, B;
    B = p + k + 2 < n ? nb(m, m->hv[p + k], p) : -1;
    while (q >= 0 && p - q <= PK_WIN) {
        int L = mlen(m->d, q, p, lim);
        int ok = best >= lim || p + k + 2 >= n || m->hv[q + k] == m->hv[p + k];
        if (ok || run4(m, p, best, lim)) {
            if (B >= 0 && q == B - k) B = m->prv[B];
            if (L > best) {
                best = L; bd = p - q;
                if (L >= lim) break;
                if (!jumped) { k = best - 2; B = p + k + 2 >= n ? -1 : nb(m, m->hv[p + k], p); }
                else {
                    k = best - 3;
                    if (p + k + 2 >= n) B = -1;
                    else B = m->hv[q + k] == m->hv[p + k] ? m->prv[q + k] : nb(m, m->hv[p + k], q + k);
                }
            }
            if (--bud <= 0) break;
        } else {
            if (B >= 0 && B - k < q && B - k >= 0) {
                if (p - (B - k) > PK_WIN) break;
                q = B - k; kc = k; jumped = 1;
                continue;
            }
            if (--bud <= 0) break;
        }
        int64_t nq = m->prv[q + kc];
        if (nq < 0) break;
        q = nq - kc;
    }
    *bl = best; *bdo = bd;
}

/* the lazy search at p while a match of b0 waits at p - 1 */
static void findlz(const pkm *m, int64_t p, int b0, int *bl, int64_t *bdo)
{
    const int64_t n = m->n;
    const uint8_t *d = m->d;
    const int lim = n - p < 258 ? (int)(n - p) : 258;
    int best = b0 - 1, bud = PK_BUDGET, jumped = 0, fb = 0, fkset = 0, bcset = 0;
    int64_t bd = 0, kc = 0, q = m->prv[p], k, B, FK = 0, FB = -1, BC = -1;
    const int64_t c = b0 - 2;
    if (best >= lim) { *bl = 0; *bdo = 0; return; }
    k = best - 2;
    B = p + k + 2 < n ? nb(m, m->hv[p + k], p) : -1;
    while (q >= 0 && p - q <= PK_WIN) {
        int L = mlen(d, q, p, lim);
        if (!jumped) {
            int ok = best >= lim || p + k + 2 >= n || m->hv[q + k] == m->hv[p + k];
            if (ok || run4(m, p, best, lim)) {
                if (B >= 0 && q == B - k) B = m->prv[B];
                if (L > best) {
                    best = L; bd = p - q;
                    if (L >= lim) break;
                    k = best - 2;
                    B = p + k + 2 < n ? nb(m, m->hv[p + k], p) : -1;
                }
                if (--bud <= 0) break;
            } else {
                int64_t kk = k, BB = B;
                if (kk >= 1 && BB >= 0 && p + kk + 2 < n && memcmp(d + BB, d + p + kk, 3) != 0) {
                    int64_t B2 = nb(m, m->hv[p + kk - 1], p);
                    if (B2 >= 0 && B2 - (kk - 1) < q && B2 - (kk - 1) >= 0 && m->hv[p + kk - 1] != m->hv[p]) {
                        kk--; BB = B2; fb = 1;
                    }
                }
                if (BB >= 0 && BB - kk < q && BB - kk >= 0) {
                    if (p - (BB - kk) > PK_WIN) break;
                    q = BB - kk; kc = kk; jumped = 1;
                    continue;
                }
                if (--bud <= 0) break;
            }
        } else if (fb) {
            if (!fkset) { FK = kc; FB = -1; fkset = 1; }
            int ok = p + FK + 2 >= n || m->hv[q + FK] == m->hv[p + FK];
            if (ok) {
                if (FB >= 0 && q == FB - FK) FB = m->prv[FB];
                if (L > best) {
                    best = L; bd = p - q;
                    if (L >= lim) break;
                    FK = best - 3;
                    if (p + FK + 2 >= n) FB = -1;
                    else FB = m->hv[q + FK] == m->hv[p + FK] ? m->prv[q + FK] : nb(m, m->hv[p + FK], q + FK);
                }
                if (--bud <= 0) break;
            } else {
                if (FB >= 0 && FB - FK < q && FB - FK >= 0) {
                    if (p - (FB - FK) > PK_WIN) break;
                    q = FB - FK; kc = FK;
                    continue;
                }
                if (--bud <= 0) break;
            }
        } else {
            if (L > best) {
                best = L; bd = p - q;
                if (L >= lim) break;
                if (best - 3 > kc) kc = best - 3;
            }
            int ok = p + c + 2 >= n || m->hv[q + c] == m->hv[p + c];
            if (!bcset) { BC = p + c + 2 < n ? nb(m, m->hv[p + c], p) : -1; bcset = 1; }
            if (ok && BC >= 0 && q == BC - c) BC = m->prv[BC];
            if (ok) {
                if (--bud <= 0) break;
            } else if (BC >= 0 && BC - c < q && BC - c >= 0) {
                if (p - (BC - c) > PK_WIN) break;
                q = BC - c; kc = c;
                continue;
            }
        }
        int64_t nq = m->prv[q + kc];
        if (nq < 0) break;
        q = nq - kc;
    }
    *bl = best; *bdo = bd;
}

/* ---- tokens ---------------------------------------------------------------------------------------------------- */
typedef struct pktok { uint16_t len; uint16_t dist; uint8_t lit; } pktok;   /* len 0: a literal */
typedef struct pktoks { pktok *t; size_t n, cap; } pktoks;
static int tpush(pktoks *v, int len, int64_t dist, uint8_t lit)
{
    if (v->n == v->cap) {
        size_t c = v->cap ? v->cap * 2 : 4096;
        pktok *t = realloc(v->t, c * sizeof *t);
        if (!t) return -1;
        v->t = t; v->cap = c;
    }
    v->t[v->n].len = (uint16_t)len; v->t[v->n].dist = (uint16_t)dist; v->t[v->n].lit = lit; v->n++;
    return 0;
}

static void fnd(const pkm *m, int64_t p, int b0, int far3, int *L, int64_t *D)
{
    *L = 0; *D = 0;
    if (p + 3 > m->n) return;
    int l; int64_t dd;
    if (b0) findlz(m, p, b0, &l, &dd); else find0(m, p, &l, &dd);
    if (l < 3) return;
    if (l == 3 && dd > far3) return;
    *L = l; *D = dd;
}

static int pk_parse(const pkm *m, pktoks *out)
{
    const uint8_t *d = m->d;
    const int64_t n = m->n;
    int binr = pk_classify(d, n);
    int far3 = binr ? 16384 : (n < 16384 ? 512 : 256), pen = binr ? 512 : 2048, maxlazy = binr ? 12 : 14;
    int64_t p = 0, pd = 0;
    int pend = 0;
    while (p < n) {
        if (pend) {
            int cl = 0; int64_t cd = 0;
            if (pend <= maxlazy) fnd(m, p, pend, far3, &cl, &cd);
            if (!(cl > pend + 1 || (cl == pend + 1 && cd - pd < pen))) {
                if (tpush(out, pend, pd, 0)) return -1;
                p = p - 1 + pend; pend = 0;
                continue;
            }
            if (tpush(out, 0, 0, d[p - 1])) return -1;
            pend = cl; pd = cd; p++;
            continue;
        }
        int cl; int64_t cd;
        fnd(m, p, 0, far3, &cl, &cd);
        if (cl >= 3) { pend = cl; pd = cd; p++; }
        else { if (tpush(out, 0, 0, d[p])) return -1; p++; }
    }
    if (pend && tpush(out, pend, pd, 0)) return -1;
    return binr;
}

/* ---- the block ------------------------------------------------------------------------------------------------- */
static const uint16_t LBASE[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const uint8_t LEXT[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const uint16_t DBASE[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,
                                   6145,8193,12289,16385,24577};
static const uint8_t DEXT[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
static const uint8_t BLORD[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
static int lcode(int L) { if (L == 258) return 285; int i = 28; while (LBASE[i] > L) i--; return 257 + i; }
static int dcode(int D) { int i = 29; while (DBASE[i] > D) i--; return i; }

/* lengths of a tree over freq[0..N) (at most 286 symbols), at most maxbits */
static void pk_lengths(const uint32_t *freq, int N, int maxbits, uint8_t *len)
{
    int syms[286], ns = 0;
    memset(len, 0, (size_t)N);
    for (int i = 0; i < N; i++) if (freq[i]) syms[ns++] = i;
    if (ns == 0) return;
    if (ns == 1) { len[syms[0]] = 1; return; }
    uint64_t fr[2 * 286];
    int parent[2 * 286], heap[2 * 286 + 1], hn = 0, pops[286], np = 0;
    for (int i = 0; i < N; i++) fr[i] = freq[i];
    for (int i = 0; i < ns; i++) heap[++hn] = syms[i];
#define DOWN(k0) do { int k_ = (k0), v_ = heap[k_]; \
        while (2 * k_ <= hn) { int j_ = 2 * k_; \
            if (j_ < hn && fr[heap[j_ + 1]] <= fr[heap[j_]]) j_++; \
            if (fr[v_] < fr[heap[j_]]) break; \
            heap[k_] = heap[j_]; k_ = j_; } \
        heap[k_] = v_; } while (0)
    for (int k = hn / 2; k >= 1; k--) DOWN(k);
    int node = N;
    while (hn >= 2) {
        int a = heap[1];
        heap[1] = heap[hn--]; DOWN(1);
        int b = heap[1];
        if (a < N) pops[np++] = a;
        if (b < N) pops[np++] = b;
        fr[node] = fr[a] + fr[b]; parent[a] = node; parent[b] = node;
        heap[1] = node; DOWN(1); node++;
    }
#undef DOWN
    int root = heap[1], mx = 0, dep[286];
    for (int i = 0; i < ns; i++) {
        int x = syms[i], dd = 0;
        while (x != root) { x = parent[x]; dd++; }
        dep[i] = dd; if (dd > mx) mx = dd;
    }
    int bl[600]; memset(bl, 0, sizeof bl);
    for (int i = 0; i < ns; i++) bl[dep[i]]++;
    int top = mx > maxbits ? mx : maxbits;
    if (mx > maxbits) {
        int ov = 0;
        for (int b = maxbits + 1; b <= mx; b++) { ov += bl[b]; bl[b] = 0; }
        bl[maxbits] += ov;
        while (ov > 0) {
            int bits = maxbits - 1;
            while (bl[bits] == 0) bits--;
            bl[bits]--; bl[bits + 1] += 2; bl[maxbits]--;
            ov -= 2;
        }
        top = maxbits;
    }
    int i = 0;
    for (int b = top; b >= 1; b--)
        for (int c = 0; c < bl[b]; c++) len[pops[i++]] = (uint8_t)b;
}

static void pk_codes(const uint8_t *len, int N, uint16_t *code)
{
    int cnt[16] = {0}, nxt[16] = {0}, c = 0;
    for (int i = 0; i < N; i++) if (len[i]) cnt[len[i]]++;
    for (int b = 1; b < 16; b++) { c = (c + cnt[b - 1]) << 1; nxt[b] = c; }
    for (int i = 0; i < N; i++) {
        if (!len[i]) { code[i] = 0; continue; }
        unsigned v = (unsigned)nxt[len[i]]++, r = 0;
        for (int j = 0; j < len[i]; j++) { r = (r << 1) | (v & 1); v >>= 1; }
        code[i] = (uint16_t)r;
    }
}

typedef struct pkbw { uint8_t *b; size_t n, cap; uint64_t acc; int nb; uint64_t bits; int fail; } pkbw;
static void put(pkbw *w, unsigned v, int n)
{
    w->bits += (uint64_t)n;
    w->acc |= (uint64_t)v << w->nb; w->nb += n;
    while (w->nb >= 8) {
        if (w->b) {
            if (w->n == w->cap) {
                size_t c = w->cap ? w->cap * 2 : 4096;
                uint8_t *t = realloc(w->b, c);
                if (!t) { w->fail = 1; return; }
                w->b = t; w->cap = c;
            }
            w->b[w->n] = (uint8_t)w->acc;
        }
        w->n++;
        w->acc >>= 8; w->nb -= 8;
    }
}

/* the code-length symbols of one tree (zlib's send_tree, zero runs cut at 137, a repeat after a cut needing 4) */
static int pk_rle(const uint8_t *lens, int n, uint8_t *sym, uint8_t *ext)
{
    int k = 0, prevlen = -1, nextlen = n ? lens[0] : -1, count = 0;
    int max_count = nextlen == 0 ? 137 : 7, min_count = nextlen == 0 ? 3 : 4;
    for (int i = 0; i < n; i++) {
        int curlen = nextlen;
        nextlen = i + 1 < n ? lens[i + 1] : -1;
        count++;
        if (count < max_count && curlen == nextlen) continue;
        int cut = count == max_count;
        if (count < min_count) { for (int j = 0; j < count; j++) { sym[k] = (uint8_t)curlen; ext[k++] = 0; } }
        else if (curlen != 0) {
            if (curlen != prevlen) { sym[k] = (uint8_t)curlen; ext[k++] = 0; count--; }
            sym[k] = 16; ext[k++] = (uint8_t)count;
        } else if (count <= 10) { sym[k] = 17; ext[k++] = (uint8_t)count; }
        else { sym[k] = 18; ext[k++] = (uint8_t)count; }
        count = 0; prevlen = curlen;
        if (nextlen == 0) { max_count = 137; min_count = 3; }
        else if (curlen == nextlen) { max_count = 6; min_count = cut ? 4 : 3; }
        else { max_count = 7; min_count = 4; }
    }
    return k;
}

static void put_tokens(pkbw *w, const pktoks *t, const uint8_t *ll, const uint16_t *lc, const uint8_t *dl, const uint16_t *dc)
{
    for (size_t i = 0; i < t->n; i++) {
        const pktok *x = &t->t[i];
        if (!x->len) { put(w, lc[x->lit], ll[x->lit]); continue; }
        int c = lcode(x->len);
        put(w, lc[c], ll[c]);
        if (LEXT[c - 257]) put(w, (unsigned)(x->len - LBASE[c - 257]), LEXT[c - 257]);
        c = dcode(x->dist);
        put(w, dc[c], dl[c]);
        if (DEXT[c]) put(w, (unsigned)(x->dist - DBASE[c]), DEXT[c]);
    }
    put(w, lc[256], ll[256]);
}

/* one final block from the tokens: dynamic (want_dyn) or fixed; *bits its size; with w->b NULL only counted */
static void pk_block(pkbw *w, const pktoks *t, int fixed, int *hclen_out)
{
    uint8_t ll[288], dl[30];
    uint16_t lc[288], dc[30];
    if (fixed) {   /* (the fixed code has 288 lengths: 286 and 287 count in the canonical order) */
        for (int i = 0; i < 288; i++) ll[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        for (int i = 0; i < 30; i++) dl[i] = 5;
        pk_codes(ll, 288, lc); pk_codes(dl, 30, dc);
        put(w, 1, 1); put(w, 1, 2);
        put_tokens(w, t, ll, lc, dl, dc);
        return;
    }
    uint32_t lf[286] = {0}, df[30] = {0};
    int anyd = 0;
    for (size_t i = 0; i < t->n; i++) {
        if (t->t[i].len) { lf[lcode(t->t[i].len)]++; df[dcode(t->t[i].dist)]++; anyd = 1; }
        else lf[t->t[i].lit]++;
    }
    lf[256]++;
    pk_lengths(lf, 286, 15, ll);
    if (anyd) pk_lengths(df, 30, 15, dl); else { memset(dl, 0, sizeof dl); dl[0] = 1; }
    int hlit = 257, hdist = 1;
    for (int i = 285; i >= 0; i--) if (ll[i]) { if (i + 1 > hlit) hlit = i + 1; break; }
    for (int i = 29; i >= 0; i--) if (dl[i]) { if (i + 1 > hdist) hdist = i + 1; break; }
    uint8_t sym[320], ext[320];
    int ns = pk_rle(ll, hlit, sym, ext);
    ns += pk_rle(dl, hdist, sym + ns, ext + ns);
    uint32_t bf[19] = {0};
    for (int i = 0; i < ns; i++) bf[sym[i]]++;
    uint8_t bl[19]; uint16_t bc[19];
    pk_lengths(bf, 19, 7, bl);
    int hclen = 19;
    while (hclen > 4 && bl[BLORD[hclen - 1]] == 0) hclen--;
    *hclen_out = hclen;
    put(w, 1, 1); put(w, 2, 2);
    put(w, (unsigned)(hlit - 257), 5); put(w, (unsigned)(hdist - 1), 5); put(w, (unsigned)(hclen - 4), 4);
    for (int i = 0; i < hclen; i++) put(w, bl[BLORD[i]], 3);
    pk_codes(bl, 19, bc);
    for (int i = 0; i < ns; i++) {
        put(w, bc[sym[i]], bl[sym[i]]);
        if (sym[i] == 16) put(w, (unsigned)(ext[i] - 3), 2);
        else if (sym[i] == 17) put(w, (unsigned)(ext[i] - 3), 3);
        else if (sym[i] == 18) put(w, (unsigned)(ext[i] - 11), 7);
    }
    pk_codes(ll, 286, lc); pk_codes(dl, 30, dc);
    put_tokens(w, t, ll, lc, dl, dc);
}

int vgpk25_valid(const vgpk25_params *p) { return p && p->setting == 0; }

int vgpk25_encode(const vgpk25_params *p, const uint8_t *in, size_t n, uint8_t **out, size_t *outn, char *err, size_t errlen)
{
    *out = NULL; *outn = 0;
    if (!vgpk25_valid(p)) { seterr(err, errlen, "PKZIP 2.50: a setting this build does not make"); return 0; }
    if (n == 0) { seterr(err, errlen, "PKZIP 2.50: an empty input (PKZIP stores those)"); return 0; }
    if (n > 0x7FFFFFF0u) { seterr(err, errlen, "PKZIP 2.50: an input too large for one block"); return 0; }
    pkm m = { in, (int64_t)n, NULL, NULL, NULL, NULL };
    pktoks t = { NULL, 0, 0 };
    int rc = -1;
    if (pk_prep(&m)) goto done;
    int binr = pk_parse(&m, &t);
    if (binr < 0) goto done;
    /* one block only: PKZIP ends a block at a multiple of 16 tokens once literals + 3 x matches + tokens / 8 reaches its
     * buffer (20,480 binary, 24,576 text); a stream whose tokens reach that before their end has more blocks */
    {
        uint64_t lits = 0, mats = 0, buf = binr ? 20480 : 24576;
        for (size_t i = 0; i < t.n; i++) {
            if (t.t[i].len) mats++; else lits++;
            uint64_t nt = i + 1;
            if (nt % 16 == 0 && lits + 3 * mats + nt / 8 >= buf && nt < t.n) {
                seterr(err, errlen, "PKZIP 2.50: a stream of more than one block (the rule between blocks is not made)");
                rc = 0; goto done;
            }
        }
    }
    {
        /* the fixed codes for an input under 300 bytes, else a dynamic block, whatever their sizes (probes: a 19-token
         * input of 299 bytes takes the fixed codes, of 300 bytes a dynamic block; a 130-byte one the fixed codes though
         * they cost 21 bits more) */
        int h2;
        int fixed = n < 300;
        pkbw w = {0};
        w.b = malloc(4096); w.cap = 4096;
        if (!w.b) goto done;
        pk_block(&w, &t, fixed, &h2);
        if (w.nb) put(&w, 0, 8 - w.nb);
        if (w.fail) { free(w.b); goto done; }
        *out = w.b; *outn = w.n; rc = 1;
    }
done:
    if (rc < 0) seterr(err, errlen, "PKZIP 2.50: out of memory");
    free(m.hv); free(m.prv); free(m.bstart); free(m.bpos); free(t.t);
    return rc;
}
