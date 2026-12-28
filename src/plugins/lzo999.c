/* lzo999.c - LZO1X streams as lzo1x_999 + lzo1x_optimize make them (lzo999.h). Our own code, written clean room: from
 * the LZO1X stream format and from comparing outputs with a black-box oracle (lzo999.h says how).
 *
 * The finder gives, at a place i, the longest match among the CHAIN nearest earlier places sharing i's next 3 bytes
 * (within WIN), and per length the nearest. It finds them fast: the places of a BLOCK (1 MiB and the window before it)
 * are sorted by their next 3 bytes, then by place, so i's candidates are the entries just before i's own and the
 * CHAIN-th of them is an index away; once a candidate shares 8 bytes, only candidates sharing 8 bytes (an 8-byte hash
 * chain, back to that CHAIN-th place) can be longer. The answer is the same as walking all CHAIN candidates. */
#include "lzo999.h"

#include <stdlib.h>
#include <string.h>

#define WIN 49151u
#define MAXL 2048u
#define CHAIN 2048         /* (LZO1999_V9's; lzo999_variant sets another) */
#define RING 65536u

typedef struct tk { uint32_t pos, lit, len, dist; uint32_t dp; uint8_t kind; } tk;   /* a literal run, then a match */

struct lzo999 {
    uint32_t head2[65536], prv2[RING], head8[65536], prv8[RING];
    /* the candidates of a BLOCK of places: every place of [base, end) sorted by its next 3 bytes, then by place (ord3,
     * rank3: a place's index there), and by its next 8 bytes (ord8, rank8); places [base + WIN, end) (or from 0) can be
     * asked about */
    uint32_t *ord3, *rank3, *tmp, *ordh, *rankh;
    size_t ocap, base, end, qlo, m3;
    int oom;
    uint32_t best[MAXL + 1];
    /* the last search, kept: the predictor asks for i + 1, then (after a literal) for that place again */
    size_t c_at;
    uint64_t work;               /* 3-byte candidates looked at in the last call */
    uint32_t c_L, c_d2, c_best[MAXL + 1];
    /* V8: the searches, made once per place in order (s_next: the next place to search), the last 4 kept */
    size_t s_next, s_at[4];
    uint16_t *b3; size_t b3cap;   /* V8: per place, the longest match its own search found (0xFFFF: not searched) */
    uint32_t s_L[4], s_d2[4], s_best[4][MAXL + 1];
    const unsigned char *d;
    size_t n, ins;
    tk *t;                       /* tokens */
    size_t nt, tcap;
    /* the variant (lzo999_variant): LZO1Y's codes, the candidates a search looks at, the shorter-code rule, and LZO
     * 1's refusal of a 3-byte match of a 3-byte code after 4 literals or more */
    int y, old, v8, noopt;
    size_t force;                /* V8: a place the parse gives a literal without a decision (0: none; place + 1) */
    size_t cont_at; uint32_t cont_L;   /* V8: the place (+ 1) a lookahead match won at, and its shortened length */
    size_t chain;
};

lzo999 *lzo999_new(void)
{
    lzo999 *w = calloc(1, sizeof(lzo999));
    if (w) w->chain = CHAIN;
    return w;
}

int lzo999_variant(lzo999 *w, int fmt, int variant)
{
    if ((fmt != LZO999_1X && fmt != LZO999_1Y) || (variant != LZO999_V9 && variant != LZO999_V1997 && variant != LZO999_V8 && variant != LZO999_V8N)) return -1;
    if (fmt == LZO999_1Y && variant != LZO999_V1997) return -1;   /* (not one met: no oracle checked it) */
    w->y = fmt == LZO999_1Y;
    w->old = variant == LZO999_V1997;
    w->v8 = variant == LZO999_V8 || variant == LZO999_V8N;
    w->noopt = variant == LZO999_V8N;
    w->ocap = 0; free(w->ord3); free(w->rank3); free(w->tmp); free(w->ordh); free(w->rankh); w->ord3 = w->rank3 = w->tmp = w->ordh = w->rankh = NULL;
    w->chain = w->old ? 1024 : CHAIN;
    w->c_at = SIZE_MAX;   /* (the kept search was another variant's) */
    return 0;
}
void lzo999_free(lzo999 *w)
{
    if (!w) return;
    free(w->ord3); free(w->rank3); free(w->tmp); free(w->ordh); free(w->rankh);
    free(w->t);
    free(w);
}

/* ---- the match finder -------------------------------------------------------------------------------------------- */

/* how many bytes a and b have in common, from 3, at most lim (8 at a time) */
static uint32_t common(const unsigned char *a, const unsigned char *b, uint32_t lim)
{
    uint32_t L = 3;
    while (L + 8 <= lim) {
        uint64_t x, y;
        memcpy(&x, a + L, 8);
        memcpy(&y, b + L, 8);
        uint64_t z = x ^ y;
        if (z) {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
            return L + (uint32_t)(__builtin_ctzll(z) >> 3);
#else
            while (a[L] == b[L]) ++L;
            return L;
#endif
        }
        L += 8;
    }
    while (L < lim && a[L] == b[L]) ++L;
    return L;
}

#define BLOCK (1u << 20)

/* places p0 .. p0 + m - 1 (each with k bytes after it) sorted by those k bytes, then by place: an LSD radix sort */
static void sortk(const unsigned char *d, size_t p0, size_t m, int k, uint32_t *ord, uint32_t *tmp)
{
    uint32_t *a = ord, *b = tmp;
    for (size_t j = 0; j < m; ++j) a[j] = (uint32_t)(p0 + j);
    for (int byte = k - 1; byte >= 0; --byte) {
        size_t cnt[257];
        memset(cnt, 0, sizeof cnt);
        for (size_t j = 0; j < m; ++j) cnt[d[a[j] + byte] + 1]++;
        for (int c = 0; c < 256; ++c) cnt[c + 1] += cnt[c];
        for (size_t j = 0; j < m; ++j) b[cnt[d[a[j] + byte]]++] = a[j];
        uint32_t *t = a; a = b; b = t;
    }
    if (a != ord) memcpy(ord, a, m * sizeof *a);
}

/* the bucket of the 3 bytes at p (level 8's chains: found by black-box collision tests, lzo999.h) */
static uint32_t h3(const unsigned char *p) { uint32_t x = (((uint32_t)p[0] << 5 ^ p[1]) << 5) ^ p[2]; return ((x * 0x9f5fu) >> 5) & 0x3fffu; }

/* the block that can answer place i */
static int block(lzo999 *w, size_t i)
{
    const size_t n = w->n;
    size_t base = i >= WIN ? i - WIN : 0, end = i + BLOCK < n ? i + BLOCK : n;
    size_t cap = end - base;
    if (cap > w->ocap) {
        free(w->ord3); free(w->rank3); free(w->tmp); free(w->ordh); free(w->rankh);
        w->ord3 = malloc(cap * 4); w->rank3 = malloc(cap * 4); w->tmp = malloc(cap * 4); w->ordh = malloc(cap * 4); w->rankh = malloc(cap * 4);
        if (!w->ord3 || !w->rank3 || !w->tmp || !w->ordh || !w->rankh) {
            free(w->ord3); free(w->rank3); free(w->tmp); free(w->ordh); free(w->rankh);
            w->ord3 = w->rank3 = w->tmp = w->ordh = w->rankh = NULL; w->ocap = 0;
            return -1;
        }
        w->ocap = cap;
    }
    /* places with 3 (8) bytes after them within the data */
    size_t m3 = n >= 3 && end > base ? ((end < n - 2 ? end : n - 2) > base ? (end < n - 2 ? end : n - 2) - base : 0) : 0;
    sortk(w->d, base, m3, 3, w->ord3, w->tmp);
    for (size_t k = 0; k < m3; ++k) w->rank3[w->ord3[k] - base] = (uint32_t)k;
    if (w->v8) {
        /* the same places by their bucket (H3: 14 bits of the next 3 bytes), then by place: a counting sort */
        static const size_t NB = 16384;
        size_t *cnt = calloc(NB + 1, sizeof *cnt);
        if (!cnt) return -1;
        for (size_t k = 0; k < m3; ++k) cnt[h3(w->d + base + k) + 1]++;
        for (size_t b = 0; b < NB; ++b) cnt[b + 1] += cnt[b];
        for (size_t k = 0; k < m3; ++k) w->ordh[cnt[h3(w->d + base + k)]++] = (uint32_t)(base + k);
        for (size_t k = 0; k < m3; ++k) w->rankh[w->ordh[k] - base] = (uint32_t)k;
        free(cnt);
    }
    w->base = base; w->end = end; w->qlo = i; w->m3 = m3;
    return 0;
}

static int reset(lzo999 *w, const unsigned char *d, size_t n)
{
    memset(w->head2, 0, sizeof w->head2);
    memset(w->prv2, 0, sizeof w->prv2);
    w->d = d; w->n = n; w->ins = 0; w->nt = 0; w->c_at = SIZE_MAX; w->work = 0;
    w->s_next = 0; for (int k = 0; k < 4; ++k) w->s_at[k] = SIZE_MAX;
    w->force = 0; w->cont_at = 0;
    if (w->v8) {
        if (w->b3cap < n + 1) { free(w->b3); w->b3 = malloc((n + 1) * sizeof *w->b3); w->b3cap = w->b3 ? n + 1 : 0; if (!w->b3) return -1; }
        for (size_t k = 0; k <= n; ++k) w->b3[k] = 0xFFFF;
    }
    w->base = w->end = w->qlo = 0; w->m3 = 0; w->oom = 0;
    memset(w->head8, 0, sizeof w->head8);
    memset(w->prv8, 0, sizeof w->prv8);
    return 0;
}

static uint32_t h8(const unsigned char *p) { uint64_t x; memcpy(&x, p, 8); return (uint32_t)((x * 0x9E3779B97F4A7C15ull) >> 48); }

static void ensure(lzo999 *w, size_t x)
{
    const unsigned char *d = w->d;
    while (w->ins < x) {
        size_t i = w->ins++;
        if (i + 2 <= w->n) { uint32_t k = d[i] | (uint32_t)d[i + 1] << 8; w->prv2[i & (RING - 1)] = w->head2[k]; w->head2[k] = (uint32_t)i + 1; }
        if (i + 8 <= w->n) { uint32_t k = h8(d + i); w->prv8[i & (RING - 1)] = w->head8[k]; w->head8[k] = (uint32_t)i + 1; }
    }
}

/* at i: the longest match of 3 or more (0: none), w->best[L] the nearest distance of each length; *d2 the nearest
 * 2-byte match within 1,024 (0: none) */
static uint32_t find_(lzo999 *w, size_t i, uint32_t *d2);

static uint32_t find(lzo999 *w, size_t i, uint32_t *d2)
{
    if (w->c_at == i) {
        *d2 = w->c_d2;
        if (w->c_L) memcpy(w->best + 3, w->c_best + 3, (w->c_L - 2) * sizeof w->best[0]);
        return w->c_L;
    }
    uint32_t L = find_(w, i, d2);
    w->c_at = i; w->c_L = L; w->c_d2 = *d2;
    if (L) memcpy(w->c_best + 3, w->best + 3, (L - 2) * sizeof w->best[0]);
    return L;
}

static uint32_t find_(lzo999 *w, size_t i, uint32_t *d2)
{
    const unsigned char *d = w->d;
    const size_t n = w->n;
    ensure(w, i);
    uint32_t maxl = 2, lim = n - i < MAXL ? (uint32_t)(n - i) : MAXL;
    *d2 = 0;
    if (lim < 2) return 0;
    uint32_t p = w->head2[d[i] | (uint32_t)d[i + 1] << 8];
    while (p) {
        size_t q = p - 1;
        uint32_t np = w->prv2[q & (RING - 1)];
        if (q < i) { if (i - q <= 1024) *d2 = (uint32_t)(i - q); break; }
        if (np && np - 1 >= q) break;
        p = np;
    }
    if (lim < 3) return 0;
    /* the places before i with the same three bytes, nearest first: the entries before i's in the 3-byte order; at
     * most CHAIN of them, within WIN */
    if (i < w->qlo || i >= w->base + w->m3 || i >= w->end) { if (block(w, i)) { w->oom = 1; return 0; } }
    const uint32_t *o3 = w->ord3;
    const size_t r = w->rank3[i - w->base];
    size_t rh8 = 0, lim8 = SIZE_MAX;   /* V8: i's place in the bucket order, the deepest chain entry still walked */
    if (w->v8) { rh8 = w->rankh[i - w->base]; lim8 = w->chain - 1; }
    /* the lowest index of the candidates: CHAIN back, the key's first entry, the window's start (binary searches) */
    size_t lo = r > w->chain ? r - w->chain : 0;
    {
        size_t a = lo, b = r;   /* first index in [a, b) with the same 3 bytes */
        while (a < b) { size_t mid = a + (b - a) / 2; const unsigned char *x = d + o3[mid]; if (x[0] == d[i] && x[1] == d[i + 1] && x[2] == d[i + 2]) b = mid; else a = mid + 1; }
        lo = a;
        size_t minp = i >= WIN ? i - WIN : 0;
        if (w->v8) {
            /* the chain is the CHAIN nearest places of i's bucket within the window, whatever their 3 bytes */
            const uint32_t *oh = w->ordh;
            const size_t rh = w->rankh[i - w->base], hk = h3(d + i);
            size_t x = rh > w->chain ? rh - w->chain : 0, y = rh;
            while (x < y) { size_t mid = x + (y - x) / 2; if (h3(d + oh[mid]) == hk) y = mid; else x = mid + 1; }
            size_t y2 = rh;
            while (x < y2) { size_t mid = x + (y2 - x) / 2; if (oh[mid] >= minp) y2 = mid; else x = mid + 1; }
            if (x < rh && oh[x] > minp) minp = oh[x];
            else if (x >= rh) minp = i;
        }
        a = lo; b = r;          /* first index in [a, b) placed at minp or later */
        while (a < b) { size_t mid = a + (b - a) / 2; if (o3[mid] >= minp) b = mid; else a = mid + 1; }
        lo = a;
    }
    const size_t bound = lo < r ? o3[lo] : i;
    w->work += r - lo;
    const int have8 = lim >= 8 && i + 8 <= n;
    size_t k = r;
    while (k-- > lo) {
        size_t q = o3[k];
        uint32_t dist = (uint32_t)(i - q);
        size_t ci = w->v8 ? rh8 - 1 - w->rankh[q - w->base] : 0;   /* (its place in i's chain, nearest 0) */
        if (ci > lim8) break;
        /* (only a longer match than the longest so far changes anything: nearer ones set the shorter lengths) */
        if (maxl < 3 || d[q + maxl] == d[i + maxl]) {
            uint32_t L = common(d + q, d + i, lim);
            if (L > maxl) {
                for (uint32_t kk = maxl + 1; kk <= L; ++kk) w->best[kk] = w->v8 && kk < L ? 0 : dist;   /* (V8: the exact length only) */
                maxl = L;
                if (L == lim) return maxl;
                if (w->v8 && w->b3[q] != 0xFFFF && L > w->b3[q]) return maxl;   /* (longer than q's own longest: the search ends) */
            }
        }
        if (maxl >= 8 && have8) break;
    }
    if (maxl >= 8 && have8) {
        /* the rest share 8 bytes at least: only those, at bound or later, can be longer (the 8-byte chain) */
        uint32_t p8 = w->head8[h8(d + i)];
        while (p8) {
            size_t q = p8 - 1;
            uint32_t np = w->prv8[q & (RING - 1)];
            if (q < i) {
                if (q < bound) break;
                size_t ci = 0;
                if (w->v8 && !memcmp(d + q, d + i, 3)) { ci = rh8 - 1 - w->rankh[q - w->base]; if (ci > lim8) break; }
                if (!memcmp(d + q, d + i, 8) && d[q + maxl] == d[i + maxl]) {
                    uint32_t L = common(d + q, d + i, lim);
                    if (L > maxl) {
                        uint32_t dist = (uint32_t)(i - q);
                        for (uint32_t kk = maxl + 1; kk <= L; ++kk) w->best[kk] = w->v8 && kk < L ? 0 : dist;
                        maxl = L;
                        if (L == lim) break;
                        if (w->v8 && w->b3[q] != 0xFFFF && L > w->b3[q]) break;
                    }
                }
            }
            if (np && np - 1 >= q) break;   /* (a stale link: the ring wrapped) */
            p8 = np;
        }
    }
    return maxl >= 3 ? maxl : 0;
}

/* ---- costs and codes --------------------------------------------------------------------------------------------- */

/* LZO1Y's codes (y): its 2-byte M2 holds 3 to 14 bytes up to 1,024 back, its 3-byte M1 after a run 1,025 to 2,048 */
static long mcost(int y, uint32_t len, uint32_t dist, size_t run)
{
    if (len == 2) return 2;
    if (len == 3 && run >= 4 && dist > (y ? 1024u : 2048u) && dist <= (y ? 2048u : 3072u)) return 2;
    if (len <= (y ? 14u : 8u) && dist <= (y ? 1024u : 2048u)) return 2;
    if (dist <= 16384) return 3 + (len - 2 > 31);
    return 3 + (len - 2 > 7);
}

static long icost(size_t r) { return r == 0 ? 0 : r <= 3 ? 0 : r <= 18 ? 1 : 2; }
static long litcost(size_t run, size_t k) { return (long)k + icost(run + k) - icost(run); }

static uint8_t kind_of(int y, uint32_t len, uint32_t dist, size_t run)
{
    if (len == 2) return 1;
    if (len == 3 && run >= 4 && dist > (y ? 1024u : 2048u) && dist <= (y ? 2048u : 3072u)) return 1;
    if (len <= (y ? 14u : 8u) && dist <= (y ? 1024u : 2048u)) return 2;
    return dist <= 16384 ? 3 : 4;
}

/* ---- the predictor ------------------------------------------------------------------------------------------------- */

typedef struct act { uint32_t L, D; } act;

static void shorter(lzo999 *w, uint32_t *L, uint32_t *D)
{
    if (w->old) return;   /* (LZO 1's 999 had no such rule) */
    if (*L >= 4 && *L <= 9 && *D > 2048 && w->best[*L - 1] <= 2048) { *L -= 1; *D = w->best[*L]; }
}

static act predict(lzo999 *w, size_t i, size_t run, int first)
{
    act a = { 0, 0 };
    uint32_t d2, L = find(w, i, &d2), D = L ? w->best[L] : 0;
    if (L) shorter(w, &L, &D);
    if (w->old && L == 3 && run >= 4 && mcost(w->y, L, D, run) >= 3) L = 0;   /* (LZO 1: no gain, after a run) */
    long g0;
    if (L) { a.L = L; a.D = D; g0 = (long)L - mcost(w->y, L, D, run); }
    else if (run >= 1 && run <= 3 && d2 && !first) { a.L = 2; a.D = d2; g0 = 0; }
    else return a;
    if (i + 1 < w->n) {
        uint32_t e, L1 = find(w, i + 1, &e);
        if (L1) {
            uint32_t D1 = w->best[L1];
            shorter(w, &L1, &D1);
            if (w->old && L1 == 3 && run + 1 >= 4 && mcost(w->y, L1, D1, run + 1) >= 3) L1 = 0;
            long v1 = (long)L1 - mcost(w->y, L1, D1, run + 1) - litcost(run, 1);
            if (L1 && v1 >= g0) { a.L = 0; a.D = 0; }
        }
    }
    return a;
}


/* V8's search at i: the CHAIN nearest places of i's bucket, or a quarter of them (cut) for a search made while the
 * place being decided holds a match of 32 or more; each place is searched once, in order: a place searched before
 * (as a lookahead) gives that search's result again. */
static uint32_t find8(lzo999 *w, size_t i, int cut, uint32_t *d2)
{
    const int k = (int)(i & 3);
    if (w->s_at[k] == i) {
        *d2 = w->s_d2[k];
        if (w->s_L[k]) memcpy(w->best + 3, w->s_best[k] + 3, (w->s_L[k] - 2) * sizeof w->best[0]);
        return w->s_L[k];
    }
    w->s_next = i + 1;
    w->chain = cut ? CHAIN / 4 : CHAIN;
    uint32_t L = find_(w, i, d2);
    w->chain = CHAIN;
    w->s_at[k] = i; w->s_L[k] = L; w->s_d2[k] = *d2;
    w->b3[i] = (uint16_t)L;
    if (L) memcpy(w->s_best[k] + 3, w->best + 3, (L - 2) * sizeof w->best[0]);
    return L;
}

/* V8's shorter-code rule (lzo1x_999's "better match", arc-lzo8 12-28): with best[] holding, per length, the distance of
 * the search's candidate that first reached EXACTLY that length (0: none did), a match beyond 2,048 becomes
 *   - one shorter when it is 4 to 9 bytes and that length was reached within 2,048 (a 2-byte code);
 *   - else, beyond 16,384 and exactly 10 bytes, 8 bytes when 8 were reached within 2,048;
 *   - else, beyond 16,384 and 10 to 34 bytes, one shorter when that length was reached within 16,384;
 * at most one step. Found by black-box tests on liblzo2 2.10 (lzo999.h): textures_ui.db0's stream 8 at place 37,664
 * holds 8 bytes 16 back, 9 bytes 48 back and 10 bytes 16,816 back; the oracle codes 8@16, so the 10-to-8 step comes
 * before the one-shorter step, and lengths are exact (the 9 is not an "8 or more"). */
static void better8(const lzo999 *w, uint32_t *L, uint32_t *D)
{
    if (*L <= 3 || *D <= 2048) return;
    if (*L <= 9) { if (w->best[*L - 1] && w->best[*L - 1] <= 2048) { *L -= 1; *D = w->best[*L]; } return; }
    if (*D <= 16384) return;
    if (*L == 10 && w->best[8] && w->best[8] <= 2048) { *L = 8; *D = w->best[8]; return; }
    if (*L <= 34 && w->best[*L - 1] && w->best[*L - 1] <= 16384) { *L -= 1; *D = w->best[*L]; }
}

/* the bytes of a match's code after a literal run of `run` (lzo1x_999's own measure: 0 when no code can hold it) */
static long clen8(uint32_t L, uint32_t D, size_t run)
{
    if (L < 2) return 0;
    if (L == 2) return D <= 1024 && run > 0 && run < 4 ? 2 : 0;
    if (L <= 8 && D <= 2048) return 2;
    if (L == 3 && D <= 3072 && run >= 4) return 2;
    if (D > WIN) return 0;
    uint32_t base = D <= 16384 ? 33 : 9;
    if (L <= base) return 3;
    return 4 + (long)((L - base - 1) / 255);
}

/* the match a search found at i (raw: 2 for a 2-byte match within 1,024, 0 for none), its distance */
static uint32_t found8(lzo999 *w, size_t i, int cut, uint32_t *D)
{
    uint32_t d2, L = find8(w, i, cut, &d2);
    if (L) { *D = w->best[L]; return L; }
    *D = d2;
    return d2 ? 2 : 0;
}

/* LZO999_V8 (lzo1x_999 level 8, the lzo1x_999_compress default): the decision at a place after a run of `run`.
 *   - a literal when there is no match, a 2-byte match after a run of 0 or 4 or more (or beyond 1,024, or before the
 *     first match), at the very first place, or a 3-byte match beyond 3,072 after a run of 4 or more (raw lengths);
 *   - the match shortened by better8;
 *   - lookahead (none for a match of 128 or more): one place, and a second when the match's code takes 3 bytes or more.
 *     A later match is considered when it is longer, or as long and nearer (its raw length against the shortened
 *     current one); it is shortened by better8 and must have a code; it wins when its length reaches the current one's
 *     plus the GAIN: the places ahead, plus 2 when the run crosses from 3 to 4 or more, or 1 when it crosses from 18 to
 *     19 or more, plus twice the extra code bytes (never below 0). (arc-lzo8 12-28: the run crossing 18 costs one, not
 *     two: textures_ui.db0's stream 38 at place 487,055, an 11-byte match after 18 literals loses to 13 bytes one on.)
 *     The place then gets a literal, or, two places on, the current match cut to 2 bytes when that has a code; when the
 *     place two on wins, the next place is not decided again (w->force). A search made while the match being decided
 *     is 32 or more walks a quarter of the chain; that length is the match's raw one, or after a win the winner's
 *     shortened one (w->cont). */
static act predict8(lzo999 *w, size_t i, size_t run, int first)
{
    act a = { 0, 0 };
    uint32_t D, raw = found8(w, i, 0, &D), L = raw;
    const uint32_t ref = w->cont_at == i + 1 ? w->cont_L : raw;   /* (the length that cuts the lookahead's chain) */
    w->cont_at = 0;
    if (!L || (L == 2 && (D > 1024 || run == 0 || run >= 4 || first)) || (first && run == 0)) return a;
    if (L == 3 && D > 3072 && run >= 4) return a;
    better8(w, &L, &D);
    a.L = L; a.D = D;
    if (ref >= 128) return a;
    const long l1 = clen8(L, D, run);
    const uint32_t max_ahead = l1 - 1 < 2 ? (uint32_t)(l1 - 1) : 2;
    for (uint32_t k = 1; k <= max_ahead && w->n - (i + k - 1) > L; ++k) {
        uint32_t Dk, Lk = found8(w, i + k, ref >= 32, &Dk);
        if (Lk < L || (Lk == L && Dk >= D)) continue;
        better8(w, &Lk, &Dk);
        const long l2 = clen8(Lk, Dk, run + k);
        if (!l2) continue;
        long gain = (long)k + (run <= 3 ? (run + k <= 3 ? 0 : 2) : run <= 18 ? (run + k <= 18 ? 0 : 1) : 0) + 2 * (l2 - l1);
        if (gain < 0) gain = 0;
        if ((long)Lk < (long)L + gain) continue;
        /* the later match wins */
        w->cont_at = i + k + 1; w->cont_L = Lk;
        if (k == 2 && !first && clen8(2, D, run) == 2) { a.L = 2; return a; }
        a.L = 0; a.D = 0;
        if (k == 2) w->force = i + 2;   /* (two places on: both literals, no decision at the next place) */
        return a;
    }
    return a;
}

/* ---- tokens, the optimize pass, the bytes ------------------------------------------------------------------------ */

static int push(lzo999 *w, uint32_t pos, uint32_t lit, uint32_t len, uint32_t dist, uint32_t dp, uint8_t kind)
{
    if (w->nt == w->tcap) {
        size_t c = w->tcap ? w->tcap * 2 : 4096;
        tk *q = realloc(w->t, c * sizeof *q);
        if (!q) return -1;
        w->t = q; w->tcap = c;
    }
    tk *x = &w->t[w->nt++];
    x->pos = pos; x->lit = lit; x->len = len; x->dist = dist; x->dp = dp; x->kind = kind;
    return 0;
}

/* lzo1x_optimize's rule on the tokens t[from, to) (to: the last token, kept): a 2- or 3-byte match (not the far 3-byte
 * M1 form) becomes literals when the literal runs around it and the next instruction keep their byte counts; returns
 * the tokens kept, compacted at t[from..] */
static size_t optimize(tk *t, size_t from, size_t to)
{
    size_t wr = from;
    for (size_t k = from; k < to; ++k) {
        tk x = t[k];
        if (k + 1 < to && x.kind && x.len <= 3 && !(x.kind == 1 && x.len == 3) && x.pos != 0) {
            const tk *nx = &t[k + 1];
            long rb = x.lit, ra = nx->lit, mr = rb + (long)x.len + ra;
            long Lc = x.kind <= 2 ? 2 : 3;
            long rbI = rb == 0 ? 0 : rb <= 3 ? 0 : rb <= 18 ? 1 : 99;
            long raI = ra == 0 ? 0 : ra <= 3 ? 0 : ra <= 18 ? 1 : 99;
            long mI = mr <= 3 ? 0 : mr <= 18 ? 1 : 99;
            int ok = rbI < 99 && raI < 99 && mI < 99 && rbI + Lc + raI == mI + (long)x.len;
            if (ok && nx->kind == 1) { int c0 = ra == 0 ? 0 : ra <= 3 ? 1 : 2, c1 = mr <= 3 ? 1 : 2; if (c0 != c1) ok = 0; }
            if (ok) { t[k + 1].lit = (uint32_t)mr; t[k + 1].pos = x.pos; continue; }
        }
        t[wr++] = x;
    }
    return wr - from;
}

typedef struct ob { unsigned char *o; size_t n, cap; } ob;
static void put(ob *b, unsigned v) { if (b->n < b->cap) b->o[b->n] = (unsigned char)v; b->n++; }
static void putext(ob *b, uint32_t v) { while (v > 255) { put(b, 0); v -= 255; } put(b, v); }

static size_t encode(int y, const tk *t, size_t nt, const unsigned char *d, unsigned char *out, size_t cap)
{
    ob b = { out, 0, cap };
    size_t tl = SIZE_MAX;
    for (size_t k = 0; k < nt; ++k) {
        uint32_t L = t[k].lit;
        if (L) {
            if (k == 0) { if (L <= 238) put(&b, 17 + L); else { put(&b, 0); putext(&b, L - 18); } }
            else if (L <= 3) { if (tl < b.cap) b.o[tl] |= (unsigned char)L; }
            else if (L <= 18) put(&b, L - 3);
            else { put(&b, 0); putext(&b, L - 18); }
            for (uint32_t j = 0; j < L; ++j) put(&b, d[t[k].pos + j]);
        }
        if (!t[k].kind) { put(&b, 0x11); put(&b, 0); put(&b, 0); break; }
        uint32_t len = t[k].len, dist = t[k].dist;
        switch (t[k].kind) {
        case 1:
            if (len == 2) { uint32_t q = dist - 1; tl = b.n; put(&b, (q & 3) << 2); put(&b, q >> 2); }
            else { uint32_t q = dist - (y ? 1025 : 2049); tl = b.n; put(&b, (q & 3) << 2); put(&b, q >> 2); }
            break;
        case 2: { uint32_t q = dist - 1; tl = b.n;
                  if (y) { put(&b, (len + 1) << 4 | (q & 3) << 2); put(&b, q >> 2); } else { put(&b, (len - 1) << 5 | (q & 7) << 2); put(&b, q >> 3); }
                  break; }
        case 3: { uint32_t q = dist - 1; if (len - 2 <= 31) put(&b, 32 | (len - 2)); else { put(&b, 32); putext(&b, len - 33); }
                  tl = b.n; put(&b, (q << 2) & 0xFF); put(&b, (q >> 6) & 0xFF); break; }
        default: { uint32_t q = dist - 16384; if (len - 2 <= 7) put(&b, 16 | ((q >> 11) & 8) | (len - 2)); else { put(&b, 16 | ((q >> 11) & 8)); putext(&b, len - 9); }
                   tl = b.n; put(&b, (q << 2) & 0xFF); put(&b, (q >> 6) & 0xFF); break; }
        }
    }
    return b.n;
}

/* ---- varints ------------------------------------------------------------------------------------------------------ */

static int getv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t x = 0;
    for (unsigned s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned char c = p[(*i)++];
        x |= (uint64_t)(c & 0x7F) << s;
        if (!(c & 0x80)) { *v = x; return 0; }
    }
    return -1;
}

typedef struct vb { unsigned char *p; size_t n, cap; } vb;
static int putv(vb *b, uint64_t v)
{
    if (b->cap - b->n < 10) {
        size_t c = b->cap ? b->cap * 2 : 256;
        unsigned char *q = realloc(b->p, c);
        if (!q) return -1;
        b->p = q; b->cap = c;
    }
    do { unsigned char c = v & 0x7F; v >>= 7; b->p[b->n++] = (unsigned char)(c | (v ? 0x80 : 0)); } while (v);
    return 0;
}

/* ---- build -------------------------------------------------------------------------------------------------------- */

size_t lzo999_build(lzo999 *w, const unsigned char *dec, size_t dn, const unsigned char *corr, size_t cn,
                    unsigned char *out, size_t cap)
{
    if (reset(w, dec, dn)) return SIZE_MAX;
    size_t ci = 0, i = 0, lit = 0;
    uint64_t dp = 0, next = UINT64_MAX;
    int first = 1;
    if (ci < cn) { uint64_t g; if (getv(corr, cn, &ci, &g)) return SIZE_MAX; next = g; }
    while (i < dn) {
        act a;
        if (dp == next) {
            uint64_t v, dd = 0, g;
            if (getv(corr, cn, &ci, &v)) return SIZE_MAX;
            if (v && getv(corr, cn, &ci, &dd)) return SIZE_MAX;
            if (v > MAXL - 1 || dd > WIN || (v && (dd == 0 || dd > i || v + 1 > dn - i))) return SIZE_MAX;
            if (v == 1 && (i - lit < 1 || i - lit > 3 || dd > 1024 || first)) return SIZE_MAX;   /* (a 2-byte match only as M1) */
            a.L = v ? (uint32_t)v + 1 : 0; a.D = (uint32_t)dd;
            next = UINT64_MAX;
            if (ci < cn) { if (getv(corr, cn, &ci, &g)) return SIZE_MAX; next = dp + 1 + g; }
        } else if (w->v8 && w->force == i + 1) { a.L = 0; a.D = 0; w->force = 0; }
        else a = w->v8 ? predict8(w, i, i - lit, first) : predict(w, i, i - lit, first);
        ++dp;
        if (!a.L) { ++i; continue; }
        if (push(w, (uint32_t)lit, (uint32_t)(i - lit), a.L, a.D, 0, kind_of(w->y, a.L, a.D, i - lit))) return SIZE_MAX;
        i += a.L; lit = i; first = 0;
    }
    if (ci != cn || next != UINT64_MAX || w->oom) return SIZE_MAX;
    if (push(w, (uint32_t)lit, (uint32_t)(dn - lit), 0, 0, 0, 0)) return SIZE_MAX;
    size_t nt = w->noopt ? w->nt : optimize(w->t, 0, w->nt);
    return encode(w->y, w->t, nt, dec, out, cap);
}

/* ---- corrections ------------------------------------------------------------------------------------------------- */

/* the place of the segment's token made at decision dp, and the decision of the token at a place */
static uint64_t at_of(const lzo999 *w, size_t from, uint64_t dp)
{
    for (size_t q = from; q < w->nt; ++q) if (w->t[q].dp == dp) return (uint64_t)w->t[q].pos + w->t[q].lit;
    return UINT64_MAX;
}
static uint64_t ins_dp_of(const lzo999 *w, size_t from, uint64_t at)
{
    for (size_t q = from; q < w->nt; ++q) if ((uint64_t)w->t[q].pos + w->t[q].lit == at) return w->t[q].dp;
    return UINT64_MAX;
}

/* the tokens of an LZO1X stream src[0, n) over dn decoded bytes; -1 when it does not read */
static int parse(int y, const unsigned char *s, size_t n, size_t dn, tk **out, size_t *nout)
{
    size_t cap = 1024, nt = 0, i = 0;
    tk *t = malloc(cap * sizeof *t);
    if (!t) return -1;
    uint64_t o = 0, lit = 0;
    int state = 0;
#define NEED(k) do { if (n - i < (size_t)(k)) goto bad; } while (0)
#define EXT(base, v) do { uint64_t _x = 0; for (;;) { NEED(1); if (s[i] == 0) { _x += 255; ++i; if (_x > (1u << 30)) goto bad; } else break; } (v) = _x + (base) + s[i++]; } while (0)
    NEED(1);
    if (s[0] > 17) { lit = s[0] - 17u; i = 1; NEED(lit); i += lit; o += lit; state = lit >= 4 ? 4 : (int)lit; }
    for (;;) {
        NEED(1);
        unsigned b = s[i++];
        uint64_t len, dist;
        unsigned tl;
        uint8_t kind;
        if (b < 16) {
            if (state == 0) { uint64_t L; if (b) L = b + 3u; else { EXT(15, L); L += 3; } NEED(L); i += L; o += L; lit += L; state = 4; continue; }
            NEED(1);
            if (state < 4) { dist = 1 + (b >> 2) + ((uint64_t)s[i++] << 2); len = 2; }
            else { dist = (y ? 1025u : 2049u) + (b >> 2) + ((uint64_t)s[i++] << 2); len = 3; }
            tl = b & 3; kind = 1;
        } else if (b >= 64) {
            NEED(1);
            if (y) { len = (b >> 4) - 1; dist = ((b >> 2) & 3) + ((uint64_t)s[i++] << 2) + 1; }
            else { len = (b >> 5) + 1; dist = ((b >> 2) & 7) + ((uint64_t)s[i++] << 3) + 1; }
            tl = b & 3; kind = 2;
        }
        else if (b >= 32) { if (b & 31) len = (b & 31) + 2u; else { EXT(31, len); len += 2; } NEED(2); unsigned v = s[i] | s[i + 1] << 8; i += 2; dist = (v >> 2) + 1; tl = v & 3; kind = 3; }
        else {
            if (b & 7) len = (b & 7) + 2u; else { EXT(7, len); len += 2; }
            NEED(2); unsigned v = s[i] | s[i + 1] << 8; i += 2;
            dist = ((uint64_t)(b & 8) << 11) + (v >> 2); tl = v & 3;
            if (dist == 0) {
                if (len != 3 || tl || i != n || o != dn) goto bad;
                if (nt == cap) { cap *= 2; tk *q = realloc(t, cap * sizeof *t); if (!q) goto bad; t = q; }
                t[nt].pos = (uint32_t)(o - lit); t[nt].lit = (uint32_t)lit; t[nt].len = 0; t[nt].dist = 0; t[nt].kind = 0; t[nt].dp = 0; ++nt;
                *out = t; *nout = nt;
                return 0;
            }
            dist += 16384; kind = 4;
        }
        if (dist > o || dist > WIN || len > dn - o || len > MAXL) goto bad;
        if (nt == cap) { cap *= 2; tk *q = realloc(t, cap * sizeof *t); if (!q) goto bad; t = q; }
        t[nt].pos = (uint32_t)(o - lit); t[nt].lit = (uint32_t)lit; t[nt].len = (uint32_t)len; t[nt].dist = (uint32_t)dist; t[nt].kind = kind; t[nt].dp = 0; ++nt;
        o += len; lit = 0;
        if (tl) { NEED(tl); i += tl; o += tl; lit = tl; }
        state = (int)tl;
        if (o > dn) goto bad;
    }
bad:
    free(t);
    return -1;
#undef NEED
#undef EXT
}

int lzo999_corrections(lzo999 *w, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn,
                       unsigned char **corr, size_t *cn)
{
    tk *F = NULL;
    size_t nf = 0;
    *corr = NULL; *cn = 0;
    if (w->v8) return -1;   /* (V8 is an exact encoder: no corrections, arc-lzoexact) */
    if (dn > (1u << 30) || parse(w->y, src, n, dn, &F, &nf)) return -1;
    /* the stream must be in this encoder's shape: its tokens' kinds the shortest codes, and its bytes these tokens' */
    for (size_t k = 0; k < nf; ++k) if (F[k].kind && F[k].kind != kind_of(w->y, F[k].len, F[k].dist, F[k].lit)) { free(F); return -1; }
    {
        unsigned char *chk = malloc(n + 16);
        if (!chk) { free(F); return -1; }
        size_t m = encode(w->y, F, nf, dec, chk, n + 16);
        int same = m == n && !memcmp(chk, src, n);
        free(chk);
        if (!same) { free(F); return -1; }
    }
    if (reset(w, dec, dn)) { free(F); return -1; }
    vb cb = { NULL, 0, 0 };
    uint64_t dp = 0, lastc = 0;
    int first = 1, have = 0;
    size_t i = 0;
    uint64_t *forced = NULL;
    size_t nforced = 0, forcap = 0;
    int rc = -1;
    for (size_t fk = 0; fk < nf; ++fk) {
        const size_t s = F[fk].pos, e = s + F[fk].lit;
        if (s != i) goto done;
        const size_t seg_t = w->nt, seg_cb = cb.n;
        const uint64_t seg_dp = dp, seg_last = lastc;
        const int seg_first = first, seg_have = have;
        nforced = 0;
        uint64_t ins_at = UINT64_MAX;      /* a short match put where the predictor saw literals (the pass removes it) */
        uint32_t ins_L = 0, ins_D = 0;
        size_t try_j = s, try_k = 0;
        for (;;) {
            w->nt = seg_t; cb.n = seg_cb; dp = seg_dp; lastc = seg_last; first = seg_first; have = seg_have;
            i = s;
            size_t run_at = s;
            /* (positions searched past i stay in the chains: find skips them, so a retry sees what the first try saw) */
            for (;;) {
                if (i == e) {
                    if (!F[fk].kind) { if (push(w, (uint32_t)run_at, (uint32_t)(e - run_at), 0, 0, 0, 0)) goto done; break; }
                    act a = predict(w, i, i - run_at, first);
                    if (a.L != F[fk].len || a.D != F[fk].dist) {
                        if (putv(&cb, have ? dp - lastc - 1 : dp) || putv(&cb, F[fk].len - 1) || putv(&cb, F[fk].dist)) goto done;
                        lastc = dp; have = 1;
                    }
                    if (push(w, (uint32_t)run_at, (uint32_t)(i - run_at), F[fk].len, F[fk].dist, (uint32_t)dp, kind_of(w->y, F[fk].len, F[fk].dist, i - run_at))) goto done;
                    ++dp;
                    i += F[fk].len; first = 0;
                    break;
                }
                int force = 0;
                for (size_t q = 0; q < nforced; ++q) if (forced[q] == i) force = 1;
                act a = predict(w, i, i - run_at, first);
                if (i == ins_at) {
                    if (a.L != ins_L || a.D != ins_D) {
                        if (putv(&cb, have ? dp - lastc - 1 : dp) || putv(&cb, ins_L - 1) || putv(&cb, ins_D)) goto done;
                        lastc = dp; have = 1;
                    }
                    if (push(w, (uint32_t)run_at, (uint32_t)(i - run_at), ins_L, ins_D, (uint32_t)dp, kind_of(w->y, ins_L, ins_D, i - run_at))) goto done;
                    ++dp;
                    i += ins_L; run_at = i; first = 0;
                    continue;
                }
                if (a.L && (a.L > 3 || a.L > e - i || (kind_of(w->y, a.L, a.D, i - run_at) == 1 && a.L == 3))) force = 1;
                if (force && a.L) {
                    if (putv(&cb, have ? dp - lastc - 1 : dp) || putv(&cb, 0)) goto done;
                    lastc = dp; have = 1;
                    a.L = 0;
                }
                if (!a.L) { ++dp; ++i; continue; }
                if (push(w, (uint32_t)run_at, (uint32_t)(i - run_at), a.L, a.D, (uint32_t)dp, kind_of(w->y, a.L, a.D, i - run_at))) goto done;
                ++dp;
                i += a.L; run_at = i; first = 0;
            }
            /* the optimize pass over the token before the segment and the segment: it must leave exactly the stream's */
            size_t from = seg_t ? seg_t - 1 : 0, cnt = w->nt - from;
            tk *tmp = malloc(cnt * sizeof *tmp);
            if (!tmp) goto done;
            memcpy(tmp, w->t + from, cnt * sizeof *tmp);
            size_t kept = optimize(tmp, 0, cnt);
            int ok = 0;
            size_t want = seg_t ? 2 : 1;
            if (kept == want) {
                const tk *last = &tmp[kept - 1];
                ok = last->pos == s && last->lit == F[fk].lit && last->len == F[fk].len && last->dist == F[fk].dist && last->kind == F[fk].kind;
                if (ok && seg_t) ok = tmp[0].len == w->t[from].len && tmp[0].lit == w->t[from].lit;
            }
            /* a match of the segment's own is forced to a literal and the segment redone: the first that stayed, else
             * the first (it changed what the pass did to the token before the segment) */
            uint64_t bad = UINT64_MAX;
            if (!ok) {
                const uint64_t prev_dp = seg_t ? w->t[from].dp : UINT64_MAX;
                for (size_t q = 0; q + 1 < kept && bad == UINT64_MAX; ++q)
                    if (tmp[q].kind && !(seg_t && tmp[q].dp == prev_dp && tmp[q].len == w->t[from].len) && tmp[q].dp != ins_dp_of(w, seg_t, ins_at))
                        bad = tmp[q].dp;
                for (size_t q = seg_t; q + 1 < w->nt && bad == UINT64_MAX; ++q)
                    if (w->t[q].pos + w->t[q].lit != ins_at) bad = w->t[q].dp;
                if (bad != UINT64_MAX) bad = at_of(w, seg_t, bad);
            }
            free(tmp);
            if (ok) break;
            if (bad == UINT64_MAX) {
                /* nothing to force: the encoder had a short match here that the pass removed; try one at each place */
                int found = 0;
                size_t j = 0;
                while (!found && try_j + 2 <= e && try_j < s + 32) {
                    uint32_t d2, L3 = find(w, try_j, &d2);
                    j = try_j;
                    if (try_k == 0) { try_k = 1; if (j > s && j - s <= 3 && d2 && !seg_first) { ins_L = 2; ins_D = d2; found = 1; } }
                    else { try_k = 0; ++try_j; if (L3 && j + 3 <= e) { ins_L = 3; ins_D = w->best[3]; found = 1; } }
                }
                if (!found) goto done;   /* (not this encoder's stream) */
                ins_at = j;
                continue;
            }
            if (nforced == forcap) { forcap = forcap ? forcap * 2 : 16; uint64_t *q = realloc(forced, forcap * sizeof *q); if (!q) goto done; forced = q; }
            forced[nforced++] = bad;
        }
        /* the segment's tokens as the optimize pass leaves them, so the next segment sees the token before it */
        size_t from = seg_t ? seg_t - 1 : 0;
        w->nt = from + optimize(w->t, from, w->nt);
    }
    rc = w->oom ? -1 : 0;
done:
    free(forced);
    free(F);
    if (rc == 0) { *corr = cb.p; *cn = cb.n; if (!cb.p) { *corr = malloc(1); if (!*corr) return -1; } }
    else free(cb.p);
    return rc;
}

uint64_t lzo999_work(const lzo999 *w) { return w->work; }
