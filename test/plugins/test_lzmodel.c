/* test_lzmodel.c - the LZ model (lzmodel.h): a byte-oriented LZ77 stream's ops made again from its decoded bytes and a
 * small correction, for LZO1X, RefPack, Yaz0 and QuickLZ level 3.
 *
 * Streams are made here by a small match finder of several strategies (greedy, the longest and nearest; lazy, as zlib
 * looks one position ahead; the farthest of equal candidates; random choices: matches left out, cut short, taken from
 * another candidate) and written in each format's syntax, as its reference encoder writes it and with choices it does
 * not make (an LZO1X match in 4 bytes where 2 would do, a first literal run as any other; a RefPack match in a longer
 * opcode; Yaz0 padding bits that are set; a QuickLZ match in its 4-byte code), streams with history (LZO1X and QuickLZ
 * matches that reach into the bytes before). Each must make a body (lzm_make) that makes the very stream again
 * (lzm_build), the reference encoders' ones with no instruction kept whole and in far fewer bytes than their ops;
 * damaged and cut bodies are refused or make other bytes, never crash. */
#include "ptest.h"
#include "lzmodel.h"
#include "lztok.h"

static uint64_t rs = 0x2545F4914F6CDD1Dull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* text-like data with repeats near and far, runs, some noise */
static void gen(unsigned char *p, size_t n, uint64_t seed)
{
    static const char *const w[] = { "model ", "LZO ", "stream ", "the ", "of ", "chunk ", "\r\n", "match ", "0123", "zz" };
    uint64_t x = seed | 1;
    for (size_t i = 0; i < n;) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        int k = (int)(x % 100);
        if (k < 55) for (const char *s = w[(x >> 20) % 10]; *s && i < n; s++) p[i++] = (unsigned char)*s;
        else if (k < 85 && i > 300) {
            size_t d = 1 + (x >> 24) % (i < 60000 ? i : 60000), l = 3 + (x >> 40) % 60;
            for (size_t j = 0; j < l && i < n; j++, i++) p[i] = p[i - d];
        } else if (k < 88) {
            size_t l = 20 + (x >> 30) % 400;
            for (size_t j = 0; j < l && i < n; j++) p[i++] = 0;
        } else p[i++] = (unsigned char)(x >> 33);
    }
}

/* ---- the matches: a finder of several strategies ----------------------------------------------------------------- */

enum { F_LZO = LZM_LZO1X, F_RP = LZM_REFPACK, F_YZ = LZM_YAZ0, F_QZ = LZM_QLZ3 };
enum { S_GREEDY, S_LAZY, S_FAR, S_RANDOM };

typedef struct mt { uint32_t pos, len, dist; } mt;
typedef struct mlist { mt *m; size_t n, cap; } mlist;
static void mpush(mlist *L, uint32_t p, uint32_t l, uint32_t d)
{
    if (L->n == L->cap) { L->cap = L->cap ? L->cap * 2 : 1024; L->m = realloc(L->m, L->cap * sizeof *L->m); }
    L->m[L->n].pos = p; L->m[L->n].len = l; L->m[L->n].dist = d; L->n++;
}

static int ok_fmt(int f, uint32_t L, uint32_t D, uint32_t run)
{
    switch (f) {
    case F_LZO: return L == 2 ? run >= 1 && run <= 3 && D <= 1024 : L >= 3 && D <= 49151;
    case F_RP: return L >= 3 && L <= 1028 && (L == 3 ? D <= 1024 : L == 4 ? D <= 16384 : D <= 131072);
    case F_YZ: return L >= 3 && L <= 273 && D <= 4096;
    default: return L >= 3 && L <= 258 && D <= 131071;
    }
}
static uint32_t fmax_len(int f) { return f == F_LZO ? 100000 : f == F_RP ? 1028 : f == F_YZ ? 273 : 258; }
static uint32_t fmax_dist(int f) { return f == F_LZO ? 49151 : f == F_RP ? 131072 : f == F_YZ ? 4096 : 131071; }

/* the best match at p (W[0, end), the content from H): its length (0: none) and distance; far: the farthest of equal */
static uint32_t best_at(const unsigned char *W, uint32_t p, uint32_t end, int f, uint32_t run, int far, uint32_t *dist, uint32_t limit)
{
    uint32_t maxl = end - p, best = 0, bd = 0;
    if (f == F_QZ) maxl = maxl > 4 ? maxl - 4 : 0;
    if (maxl > fmax_len(f)) maxl = fmax_len(f);
    if (maxl < 2) return 0;
    uint32_t lo = p > fmax_dist(f) ? p - fmax_dist(f) : 0;
    if (p - lo > limit) lo = p - limit;
    for (uint32_t q = p; q-- > lo;) {
        if (W[q] != W[p] || W[q + 1] != W[p + 1]) continue;
        uint32_t l = 0;
        while (l < maxl && W[q + l] == W[p + l]) l++;
        if (!ok_fmt(f, l, p - q, run)) { if (l >= 3 && ok_fmt(f, 3, p - q, run)) l = 3; else if (l >= 2 && ok_fmt(f, 2, p - q, run)) l = 2; else continue; }
        if (l > best || (far && l == best)) { best = l; bd = p - q; }
    }
    *dist = bd;
    return best;
}

/* the content's matches by a strategy (H: the history before; the matches may reach into it) */
static void find(const unsigned char *W, uint32_t H, uint32_t end, int f, int strat, mlist *L, uint32_t limit)
{
    L->n = 0;
    uint32_t run = 0;
    for (uint32_t p = H; p < end;) {
        uint32_t d = 0, l = best_at(W, p, end, f, run, strat == S_FAR, &d, limit);
        if (f == F_LZO && p == H) l = 0;                     /* an LZO1X stream begins with literals */
        if (f == F_QZ && p + 11 >= end) l = 0;               /* QuickLZ: its last 10 bytes and more are literals */
        if (f == F_LZO && l == 2 && strat == S_LAZY) l = 0;
        if (l >= 2 && strat == S_LAZY && l < 32 && p + 1 < end) {
            uint32_t d1, l1 = best_at(W, p + 1, end, f, run + 1, 0, &d1, limit);
            if (l1 > l) l = 0;
        }
        if (l >= 2 && strat == S_RANDOM) {
            uint64_t r = rnd() % 16;
            if (r == 0) l = 0;                                          /* left out */
            else if (r == 1 && l > 4) { l = 3 + (uint32_t)(rnd() % (l - 3)); if (!ok_fmt(f, l, d, run)) l = 0; }   /* cut short */
            else if (r == 2) {                                          /* another candidate at least 3 long */
                uint32_t lo = p > 2000 + H ? p - 2000 : 0;
                for (uint32_t q = lo; q + 3 <= p; q++)
                    if (W[q] == W[p] && W[q + 1] == W[p + 1] && W[q + 2] == W[p + 2] && ok_fmt(f, 3, p - q, run) && p + 3 <= end - (f == F_QZ ? 4 : 0)) {
                        uint32_t k = 3;
                        while (k < l && W[q + k] == W[p + k]) k++;
                        if (ok_fmt(f, k, p - q, run)) { l = k; d = p - q; }
                        break;
                    }
            }
        }
        if (l >= 2) { mpush(L, p, l, d); p += l; run = 0; }
        else { p++; run++; }
    }
}

/* ---- the formats' writers ------------------------------------------------------------------------------------------ */

typedef struct out { unsigned char *p; size_t n, cap; } out;
static void put(out *o, unsigned v) { if (o->n == o->cap) { o->cap = o->cap ? o->cap * 2 : 65536; o->p = realloc(o->p, o->cap); } o->p[o->n++] = (unsigned char)v; }
static void putn(out *o, const unsigned char *s, size_t n) { for (size_t i = 0; i < n; i++) put(o, s[i]); }

/* LZO1X: var bit 0: some matches in a longer code (M3 for M2, M4-less), bit 1: the first run as any other run, bit 2:
 * lzo1x_1 (no 2-byte code for a 3-byte match after a literal run) */
static void lzo_ext(out *o, uint32_t t) { while (t > 255) { t -= 255; put(o, 0); } put(o, t); }
static void lzo_lits(out *o, const unsigned char *s, uint32_t R)
{
    if (R - 3 <= 15) put(o, R - 3);
    else { put(o, 0); lzo_ext(o, R - 18); }
    putn(o, s, R);
}
static void write_lzo(out *o, const unsigned char *W, uint32_t H, uint32_t end, const mlist *L, int var)
{
    uint32_t p = H;
    int st = -1;
    for (size_t k = 0; k <= L->n; k++) {
        uint32_t next = k < L->n ? L->m[k].pos : end, R = next - p;
        if (k == 0) {
            if (R) {
                if (R <= 238 && (R < 4 || !(var & 2))) { put(o, R + 17); putn(o, W + p, R); st = R >= 4 ? 4 : (int)R; }
                else { lzo_lits(o, W + p, R); st = 4; }
            }
        } else {
            /* the literals after match k - 1: in its last code's low bits, or a run */
            if (R <= 3) { o->p[o->n - 2] |= (unsigned char)R; putn(o, W + p, R); st = (int)R; }
            else { lzo_lits(o, W + p, R); st = 4; }
        }
        if (k == L->n) break;
        const mt *m = &L->m[k];
        uint32_t len = m->len, D = m->dist;
        int longer = (var & 1) && rnd() % 3 == 0;
        if (st < 0) st = 0;
        if (len == 2) { uint32_t off = D - 1; put(o, (off & 3) << 2); put(o, off >> 2); }
        else if (len <= 8 && D <= 2048 && !longer) { uint32_t off = D - 1; put(o, ((len - 1) << 5) | ((off & 7) << 2)); put(o, off >> 3); }
        else if (!(var & 4) && !longer && len == 3 && D > 2048 && D <= 3072 && st == 4) { uint32_t off = D - 2049; put(o, (off & 3) << 2); put(o, off >> 2); }
        else if (D <= 16384) {
            uint32_t off = D - 1;
            if (len <= 33) put(o, 32 | (len - 2)); else { put(o, 32); lzo_ext(o, len - 33); }
            put(o, (off & 63) << 2); put(o, (off >> 6) & 255);
        } else {
            uint32_t off = D - 16384, kk = (off & 0x4000) >> 11;
            if (len <= 9) put(o, 16 | kk | (len - 2)); else { put(o, 16 | kk); lzo_ext(o, len - 9); }
            put(o, (off & 63) << 2); put(o, (off >> 6) & 255);
        }
        p = m->pos + len;
        st = 0;
    }
    put(o, 17); put(o, 0); put(o, 0);
}

/* RefPack: var bit 0: some matches in a longer opcode; bit 1: literal runs cut in blocks of 4 */
static void write_rp(out *o, const unsigned char *W, uint32_t end, const mlist *L, int var)
{
    uint32_t dn = end;
    put(o, 0x10); put(o, 0xFB); put(o, dn >> 16); put(o, dn >> 8); put(o, dn);
    uint32_t p = 0;
    for (size_t k = 0; k <= L->n; k++) {
        uint32_t next = k < L->n ? L->m[k].pos : end, R = next - p;
        while (R > 3) {
            uint32_t b = R & ~3u;
            if (b > 112) b = 112;
            if (var & 2) b = 4;
            put(o, 0xE0 + (b >> 2) - 1); putn(o, W + p, b); p += b; R -= b;
        }
        if (k == L->n) { put(o, 0xFC | R); putn(o, W + p, R); break; }
        uint32_t len = L->m[k].len, off = L->m[k].dist - 1;
        int longer = (var & 1) && rnd() % 3 == 0;
        int c2 = len <= 10 && off < 1024, c3 = len >= 4 && len <= 67 && off < 16384, c4 = len >= 5;
        int use = c2 ? 2 : c3 ? 3 : 4;
        if (longer) use = c4 ? 4 : c3 ? 3 : 2;
        if (use == 2) { put(o, ((off >> 3) & 0x60) | ((len - 3) << 2) | R); put(o, off & 255); }
        else if (use == 3) { put(o, 0x80 | (len - 4)); put(o, (R << 6) | (off >> 8)); put(o, off & 255); }
        else { put(o, 0xC0 | ((off >> 12) & 0x10) | (((len - 5) >> 6) & 0x0C) | R); put(o, (off >> 8) & 255); put(o, off & 255); put(o, (len - 5) & 255); }
        putn(o, W + p, R);
        p = L->m[k].pos + len;
    }
}

/* Yaz0: var bit 0: the last flag byte's bits past the end set */
static void write_yz(out *o, const unsigned char *W, uint32_t end, const mlist *L, int var)
{
    put(o, 'Y'); put(o, 'a'); put(o, 'z'); put(o, '0');
    put(o, end >> 24); put(o, end >> 16); put(o, end >> 8); put(o, end);
    for (int i = 0; i < 8; i++) put(o, 0);
    uint32_t p = 0;
    size_t k = 0;
    while (p < end) {
        size_t fat = o->n;
        put(o, 0);
        unsigned f = 0;
        for (int b = 7; b >= 0; --b) {
            if (p >= end) { if (var & 1) f |= (1u << (b + 1)) - 1; break; }
            if (k < L->n && L->m[k].pos == p) {
                uint32_t off = L->m[k].dist - 1, len = L->m[k].len;
                if (len <= 17) { put(o, ((len - 2) << 4) | (off >> 8)); put(o, off & 255); }
                else { put(o, off >> 8); put(o, off & 255); put(o, len - 0x12); }
                p += len;
                k++;
            } else { f |= 1u << b; put(o, W[p++]); }
        }
        o->p[fat] = (unsigned char)f;
    }
}

/* QuickLZ level 3 (a chunk's body, its header not included): var bit 0: some matches in the 4-byte code */
static void write_qz(out *o, const unsigned char *W, uint32_t H, uint32_t end, const mlist *L, int var)
{
    uint32_t p = H;
    size_t k = 0, cwat = o->n;
    uint32_t cw = 0;
    int nb = 0;
    put(o, 0); put(o, 0); put(o, 0); put(o, 0);
    while (p < end) {
        if (nb == 31) {
            cw |= 1u << 31;
            for (int i = 0; i < 4; i++) o->p[cwat + i] = (unsigned char)(cw >> (8 * i));
            cwat = o->n; cw = 0; nb = 0;
            put(o, 0); put(o, 0); put(o, 0); put(o, 0);
        }
        if (k < L->n && L->m[k].pos == p) {
            uint32_t D = L->m[k].dist, len = L->m[k].len, f;
            unsigned n;
            cw |= 1u << nb;
            if ((var & 1) && rnd() % 3 == 0) { f = D << 15 | (len - 3) << 7 | 3; n = 4; }
            else if (len == 3 && D <= 63) { f = D << 2; n = 1; }
            else if (len == 3 && D <= 16383) { f = D << 2 | 1; n = 2; }
            else if (len <= 18 && D <= 1023) { f = D << 6 | (len - 3) << 2 | 2; n = 2; }
            else if (len <= 33) { f = D << 7 | (len - 2) << 2 | 3; n = 3; }
            else { f = D << 15 | (len - 3) << 7 | 3; n = 4; }
            for (unsigned i = 0; i < n; i++) put(o, (f >> (8 * i)) & 255);
            p += len;
            k++;
        } else put(o, W[p++]);
        nb++;
    }
    cw |= 1u << 31;
    for (int i = 0; i < 4; i++) o->p[cwat + i] = (unsigned char)(cw >> (8 * i));
}

/* ---- splits: a stream's ops and decoded bytes ----------------------------------------------------------------------- */

static int split_rp(const unsigned char *s, size_t n, unsigned char *ops, size_t *on)
{
    size_t i = 5;
    memcpy(ops, s, 5);
    *on = 5;
    for (;;) {
        if (i >= n) return -1;
        size_t st = i;
        unsigned b0 = s[i++], lit, end = 0;
        if (b0 < 0x80) { lit = b0 & 3; i += 1; }
        else if (b0 < 0xC0) { lit = (s[i] >> 6) & 3; i += 2; }
        else if (b0 < 0xE0) { lit = b0 & 3; i += 3; }
        else if (b0 < 0xFC) lit = ((b0 & 0x1F) << 2) + 4;
        else { lit = b0 & 3; end = 1; }
        memcpy(ops + *on, s + st, i - st);
        *on += i - st;
        i += lit;
        if (end) break;
    }
    return i == n ? 0 : -1;
}

static int split_yz(const unsigned char *s, size_t n, uint32_t dn, unsigned char *ops, size_t *on)
{
    memcpy(ops, s, 16);
    *on = 16;
    size_t i = 16;
    uint32_t o = 0;
    while (o < dn) {
        if (i >= n) return -1;
        unsigned f = s[i];
        ops[(*on)++] = s[i++];
        for (int b = 7; b >= 0 && o < dn; --b) {
            if (f >> b & 1) { i++; o++; continue; }
            unsigned b0 = s[i];
            size_t k = (b0 >> 4) ? 2 : 3;
            uint32_t L = (b0 >> 4) ? (b0 >> 4) + 2 : (uint32_t)s[i + 2] + 0x12;
            memcpy(ops + *on, s + i, k);
            *on += k;
            i += k;
            o += L;
        }
    }
    return i == n ? 0 : -1;
}

/* ---- the cases ------------------------------------------------------------------------------------------------------ */

static lzm_ctx *X;
static uint64_t T_ops, T_body;

/* a stream's model round trip: made, makes the stream again; *nesc the instructions kept whole */
static int model_trip(const char *label, int f, const unsigned char *stream, size_t sn, const unsigned char *W, uint32_t H,
                      uint32_t dn, size_t *nbody, size_t *nops, uint64_t *nesc, unsigned char **bodyp)
{
    unsigned char *ops = malloc(sn + 16), *dec = malloc(H + dn + 1), *re = malloc(sn + 16);
    size_t on = 0, used = 0;
    uint64_t made = 0;
    char err[256] = "";
    int ok;
    memcpy(dec, W, H);
    if (f == F_LZO) ok = lzt_lzo1x_split(stream, sn, dec, H, H + dn, ops, &on, &made, &used, err, sizeof err) == 0 && made == dn && used == sn;
    else if (f == F_QZ) ok = lzt_qlz3_split(stream, sn, dec, H, dn, ops, &on, &used, err, sizeof err) == 0 && used == sn;
    else if (f == F_RP) { ok = split_rp(stream, sn, ops, &on) == 0; memcpy(dec + H, W + H, dn); }
    else { ok = split_yz(stream, sn, dn, ops, &on) == 0; memcpy(dec + H, W + H, dn); }
    CHECK(ok);
    if (ok) CHECK(memcmp(dec + H, W + H, dn) == 0);
    lzm_memory mem;
    memset(&mem, 0, sizeof mem);
    unsigned char *body = NULL;
    size_t nb = 0;
    int r = ok ? lzm_make(X, f, ops, on, dec, H, dn, &mem, &body, &nb, err, sizeof err) : 0;
    /* (a stream whose body would not be a fifth smaller than its ops is not made: the caller keeps the ops) */
    int small = r == 0 && strstr(err, "not worth it") && on < 64;
    CHECK(r == 1 || small);
    if (r != 1 && !small) fprintf(stderr, "  %s: not made: %s\n", label, err);
    int same = 0;
    if (r == 1) {
        same = lzm_build(X, f, body, nb, dec, H, dn, re, sn, err, sizeof err) == 0 && memcmp(re, stream, sn) == 0;
        CHECK(same);
        if (!same) fprintf(stderr, "  %s: not made again: %s\n", label, err);
        size_t on2 = 0;
        CHECK(lzm_ops(X, f, body, nb, dec, H, dn, re, sn + 16, &on2, err, sizeof err) == 0 && on2 == on && memcmp(re, ops, on) == 0);
        /* and from a context of its own */
        CHECK(lzm_build(NULL, f, body, nb, dec, H, dn, re, sn, err, sizeof err) == 0 && memcmp(re, stream, sn) == 0);
        int f2;
        uint64_t on3;
        lzm_params pp;
        CHECK(lzm_describe(body, nb, &f2, &on3, &pp) == 0 && f2 == f && on3 == on);
        if (getenv("LZM_SHOW")) fprintf(stderr, "  %s: finder %u far %u minm %u depth %u syn %u: body %zu ops %zu\n", label, pp.finder, pp.far, pp.minm, pp.depth, pp.syn, nb, on);
    }
    *nbody = nb;
    *nops = on;
    *nesc = mem.escapes;
    T_ops += on;
    T_body += nb;
    if (bodyp) *bodyp = body; else free(body);
    free(ops); free(dec); free(re);
    return same;
}

static const char *FN[] = { "", "LZO1X", "RefPack", "Yaz0", "QuickLZ" };
static const char *SN[] = { "greedy", "lazy", "far", "random" };

static void write_fmt(out *o, int f, const unsigned char *W, uint32_t H, uint32_t end, const mlist *L, int var)
{
    o->n = 0;
    if (f == F_LZO) write_lzo(o, W, H, end, L, var);
    else if (f == F_RP) write_rp(o, W, end, L, var);
    else if (f == F_YZ) write_yz(o, W, end, L, var);
    else write_qz(o, W, H, end, L, var);
}

static void case_strategies(void)
{
    const uint32_t N = 24000;
    unsigned char *W = malloc(N + 20000);
    out o = { 0 };
    mlist L = { 0 };
    for (int f = F_LZO; f <= F_QZ; f++) {
        for (int st = S_GREEDY; st <= S_RANDOM; st++) {
            gen(W, N, 77 + (uint64_t)f * 13 + (uint64_t)st);
            find(W, 0, N, f, st, &L, 8192);
            write_fmt(&o, f, W, 0, N, &L, 0);
            char label[64];
            snprintf(label, sizeof label, "%s %s", FN[f], SN[st]);
            size_t nb, on;
            uint64_t ne;
            model_trip(label, f, o.p, o.n, W, 0, N, &nb, &on, &ne, NULL);
            /* as the reference encoders write them: no instruction kept whole; a predictable parse costs little */
            CHECK(ne == 0);
            /* the model searches the few nearest candidates: an encoder that searches them all is predicted less well (the
             * farthest of equal candidates in long runs of one byte lies past its search: it costs more) */
            size_t num = st == S_FAR ? 3 : st == S_RANDOM ? 4 : 2, den = 5;   /* at most 60%, 80%, 40% of the ops */
            CHECK(nb * den < on * num);
            if (nb * den >= on * num) fprintf(stderr, "  %s: body %zu of ops %zu\n", label, nb, on);
        }
    }
    free(W); free(o.p); free(L.m);
}

static void case_syntax(void)
{
    const uint32_t N = 20000;
    unsigned char *W = malloc(N);
    out o = { 0 };
    mlist L = { 0 };
    struct { int f, var; const char *what; } v[] = {
        { F_LZO, 1, "LZO1X matches in longer codes" }, { F_LZO, 2, "LZO1X first run as any" }, { F_LZO, 4, "lzo1x_1's 3-byte matches" },
        { F_LZO, 6, "lzo1x_1 and first run" }, { F_RP, 1, "RefPack longer opcodes" }, { F_RP, 2, "RefPack runs of 4" },
        { F_YZ, 1, "Yaz0 padding bits set" }, { F_QZ, 1, "QuickLZ 4-byte codes" } };
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        gen(W, N, 1000 + i);
        find(W, 0, N, v[i].f, S_GREEDY, &L, 8192);
        /* a first run longer than 3 (LZO1X's first-run forms differ only then) */
        if (v[i].f == F_LZO) { size_t k = 0; while (k < L.n && L.m[k].pos < 8) k++; memmove(L.m, L.m + k, (L.n - k) * sizeof *L.m); L.n -= k; }
        write_fmt(&o, v[i].f, W, 0, N, &L, v[i].var);
        size_t nb, on;
        uint64_t ne;
        model_trip(v[i].what, v[i].f, o.p, o.n, W, 0, N, &nb, &on, &ne, NULL);
        /* syntax the model knows (lzo1x_1's, a set pad) costs no escape; the rest is kept whole where it occurs */
        int want = v[i].f == F_RP || (v[i].var == 1 && v[i].f != F_YZ);
        CHECK(want ? ne > 0 : ne == 0);
        if (want ? !ne : ne) fprintf(stderr, "  %s: %llu escapes\n", v[i].what, (unsigned long long)ne);
        CHECK(nb < on);
    }
    free(W); free(o.p); free(L.m);
}

/* matches that reach into the history (OZLB's LZO1X chunks, QuickLZ's chunks of one stream) */
static void case_history(void)
{
    const uint32_t H = 30000, N = 16000;
    unsigned char *W = malloc(H + N);
    out o = { 0 };
    mlist L = { 0 };
    for (int f = F_LZO; f <= F_QZ; f += 3) {
        gen(W, H + N, 4242);
        memcpy(W + H, W + 1000, 3000);   /* the content begins with bytes of the history */
        find(W, H, H + N, f, S_GREEDY, &L, 1u << 20);
        size_t reach = 0;
        for (size_t k = 0; k < L.n; k++) reach += L.m[k].pos - L.m[k].dist < H;
        CHECK(reach > 10);
        write_fmt(&o, f, W, H, H + N, &L, 0);
        size_t nb, on;
        uint64_t ne;
        model_trip(f == F_LZO ? "LZO1X history" : "QuickLZ history", f, o.p, o.n, W, H, N, &nb, &on, &ne, NULL);
        CHECK(ne == 0 && nb * 2 < on);
        if (ne || nb * 2 >= on) fprintf(stderr, "  history: %llu escapes, body %zu of ops %zu\n", (unsigned long long)ne, nb, on);
        /* the same body over another history does not make the stream */
        unsigned char *body = NULL;
        model_trip("again", f, o.p, o.n, W, H, N, &nb, &on, &ne, &body);
        if (body) {
            unsigned char *W2 = malloc(H + N), *re = malloc(o.n);
            memcpy(W2, W, H + N);
            for (uint32_t i = 0; i < H; i += 7) W2[i] ^= 0x55;
            char err[256];
            CHECK(lzm_build(X, f, body, nb, W2, H, N, re, o.n, err, sizeof err) != 0 || memcmp(re, o.p, o.n) != 0);
            free(W2); free(re); free(body);
        }
    }
    free(W); free(o.p); free(L.m);
}

/* tiny and odd streams */
static void case_small(void)
{
    unsigned char W[64];
    out o = { 0 };
    mlist L = { 0 };
    for (int f = F_LZO; f <= F_QZ; f++) {
        for (uint32_t n = (f == F_QZ ? 1 : 0); n <= 40; n += 13) {
            for (uint32_t i = 0; i < n; i++) W[i] = (unsigned char)(i % 3 ? 'a' : 'b');
            find(W, 0, n, f, S_GREEDY, &L, 8192);
            write_fmt(&o, f, W, 0, n, &L, 0);
            size_t nb, on;
            uint64_t ne;
            char label[32];
            snprintf(label, sizeof label, "%s of %u", FN[f], n);
            model_trip(label, f, o.p, o.n, W, 0, n, &nb, &on, &ne, NULL);
        }
    }
    free(o.p); free(L.m);
}

/* damaged and cut bodies: refused or other bytes, never a crash; a body of another format or version is refused */
static void case_damaged(void)
{
    const uint32_t N = 12000;
    unsigned char *W = malloc(N), *re = malloc(N * 2), *bad = malloc(N * 2);
    out o = { 0 };
    mlist L = { 0 };
    for (int f = F_LZO; f <= F_QZ; f++) {
        gen(W, N, 99 + (uint64_t)f);
        find(W, 0, N, f, S_RANDOM, &L, 8192);
        write_fmt(&o, f, W, 0, N, &L, 0);
        size_t nb, on;
        uint64_t ne;
        unsigned char *body = NULL;
        model_trip("damage", f, o.p, o.n, W, 0, N, &nb, &on, &ne, &body);
        if (!body) continue;
        char err[256];
        int refused = 0, other = 0, same = 0;
        for (int t = 0; t < 300; t++) {
            memcpy(bad, body, nb);
            size_t n = nb;
            int k = (int)(rnd() % 3);
            if (k == 0) bad[rnd() % nb] ^= (unsigned char)(1 + rnd() % 255);
            else if (k == 1) n = (size_t)(rnd() % nb);
            else { size_t a = rnd() % nb; for (size_t j = a; j < nb && j < a + 8; j++) bad[j] = (unsigned char)rnd(); }
            int r = lzm_build(X, f, bad, n, W, 0, N, re, o.n, err, sizeof err);
            if (r) refused++;
            else if (memcmp(re, o.p, o.n)) other++;
            else same++;
        }
        CHECK(refused > 100 && refused + other > 250);
        memcpy(bad, body, nb);
        bad[0] = LZM_VERSION + 1;
        CHECK(lzm_describe(bad, nb, NULL, NULL, NULL) != 0 && lzm_build(X, f, bad, nb, W, 0, N, re, o.n, err, sizeof err) != 0);
        CHECK(lzm_build(X, f == F_LZO ? F_RP : F_LZO, body, nb, W, 0, N, re, o.n, err, sizeof err) != 0);
        CHECK(lzm_build(X, f, body, nb, W, 0, N, re, o.n - 1, err, sizeof err) != 0);
        free(body);
    }
    /* ops that are not the format's, or not the content's: not made */
    {
        unsigned char ops[8] = { 0x11, 0, 0 }, *b = NULL;
        size_t nb;
        char err[256];
        CHECK(lzm_make(X, LZM_LZO1X, ops, 3, W, 0, 10, NULL, &b, &nb, err, sizeof err) == 0);
        unsigned char rp[8] = { 0x10, 0xFB, 0, 0, 4, 0x00, 0x00, 0xFC };   /* a match before any byte */
        CHECK(lzm_make(X, LZM_REFPACK, rp, 8, W, 0, 4, NULL, &b, &nb, err, sizeof err) == 0);
        CHECK(lzm_make(X, 9, rp, 8, W, 0, 4, NULL, &b, &nb, err, sizeof err) == 0);
    }
    free(W); free(re); free(bad); free(o.p); free(L.m);
}

int main(void)
{
    X = lzm_ctx_new();
    CHECK(X != NULL);
    fprintf(stderr, "strategies\n");
    case_strategies();
    fprintf(stderr, "syntax\n");
    case_syntax();
    fprintf(stderr, "history\n");
    case_history();
    fprintf(stderr, "small\n");
    case_small();
    fprintf(stderr, "damaged\n");
    case_damaged();
    fprintf(stderr, "  ops %llu bytes, bodies %llu\n", (unsigned long long)T_ops, (unsigned long long)T_body);
    lzm_ctx_free(X);
    return PTEST_DONE();
}
