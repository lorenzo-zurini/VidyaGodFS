/* dcp2.c - the deflate of Dwango's "CP2" installer volumes, made again exactly (see dcp2.h for what it is and how it was
 * found). Our own code: the parse, the trees and the bit writer follow the shape of Gailly's deflate as zlib's documented
 * algorithms describe it, with the differences dcp2.h lists. Whole streams only: no restart point inside a stream. */
#include "dcp2.h"

#include <stdlib.h>
#include <string.h>

#define MIN_MATCH 3
#define MAX_MATCH 258
#define L_CODES 286
#define D_CODES 30
#define BL_CODES 19
#define MAX_BITS 15
#define MAX_BL_BITS 7
#define MAX_IN (64u << 20)

static const unsigned char LEXT[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const unsigned short LBASE[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const unsigned char DEXT[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
static const unsigned short DBASE[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const unsigned char BLORD[BL_CODES] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

void dcp2_default(dcp2_params *P)
{
    P->good = 32; P->lazy = 258; P->nice = 258; P->chain = 4096;
    P->hash_bits = 15; P->chunk = 4096; P->ring = 32768; P->block = 8192;
}

int dcp2_check(const dcp2_params *P)
{
    if (P->good < 1 || P->good > MAX_MATCH || P->lazy > MAX_MATCH || P->nice < MIN_MATCH || P->nice > MAX_MATCH) return -1;
    if (P->chain < 1 || P->chain > 65536 || P->hash_bits < 9 || P->hash_bits > 16) return -1;
    if (P->chunk < 1024 || P->chunk > 65536 || (P->chunk & (P->chunk - 1))) return -1;
    if (P->ring < P->chunk * 2 || P->ring > 32768 || (P->ring & (P->ring - 1))) return -1;
    if (P->block < 256 || P->block > 65536) return -1;
    return 0;
}

static size_t put_v(unsigned char *b, uint64_t v) { size_t k = 0; do { unsigned char c = v & 0x7F; v >>= 7; b[k++] = c | (v ? 0x80 : 0); } while (v); return k; }
static int get_v(const unsigned char *b, size_t n, size_t *q, uint32_t *v)
{
    uint64_t x = 0;
    for (unsigned s = 0; s < 35; s += 7) {
        if (*q >= n) return -1;
        unsigned char c = b[(*q)++];
        x |= (uint64_t)(c & 0x7F) << s;
        if (!(c & 0x80)) { if (x > 0xFFFFFFFFu) return -1; *v = (uint32_t)x; return 0; }
    }
    return -1;
}

size_t dcp2_put(const dcp2_params *P, unsigned char *buf)
{
    size_t k = put_v(buf, DCP2_VERSION);
    const uint32_t f[8] = { P->good, P->lazy, P->nice, P->chain, P->hash_bits, P->chunk, P->ring, P->block };
    for (int i = 0; i < 8; ++i) k += put_v(buf + k, f[i]);
    return k;
}

int dcp2_get(const unsigned char *buf, size_t n, size_t *q, dcp2_params *P)
{
    uint32_t v, f[8];
    if (get_v(buf, n, q, &v) || v != DCP2_VERSION) return -1;
    for (int i = 0; i < 8; ++i) if (get_v(buf, n, q, &f[i])) return -1;
    P->good = f[0]; P->lazy = f[1]; P->nice = f[2]; P->chain = f[3]; P->hash_bits = f[4]; P->chunk = f[5]; P->ring = f[6]; P->block = f[7];
    return dcp2_check(P);
}

/* ---- the parse ----------------------------------------------------------------------------------------------------- */

typedef struct { uint16_t len; uint16_t dist; unsigned char lit; } tok;   /* len 0: a literal */

typedef struct parser {
    const unsigned char *in; size_t n;
    const dcp2_params *P;
    unsigned char *ring; size_t rmask;
    int32_t *head, *prev; uint32_t hmask, hshift;
    size_t loaded;
    tok *t; size_t nt, ct;
} parser;

static void load_upto(parser *s, size_t e)
{
    while (s->loaded < e && s->loaded < s->n) {
        size_t end = (s->loaded / s->P->chunk + 1) * s->P->chunk;
        if (end > s->n) end = s->n;
        for (size_t q = s->loaded; q < end; ++q) s->ring[q & s->rmask] = s->in[q];
        s->loaded = end;
    }
}

static int32_t ins(parser *s, size_t q)
{
    const unsigned a = s->ring[q & s->rmask], b = s->ring[(q + 1) & s->rmask], c = s->ring[(q + 2) & s->rmask];
    const uint32_t h = ((((a << s->hshift) ^ b) << s->hshift) ^ c) & s->hmask;
    const int32_t old = s->head[h];
    s->prev[q & s->rmask] = old;
    s->head[h] = (int32_t)q;
    return old;
}

static int push(parser *s, unsigned len, unsigned dist, unsigned char lit)
{
    if (s->nt == s->ct) {
        size_t c = s->ct ? s->ct * 2 : 4096;
        tok *x = realloc(s->t, c * sizeof *x);
        if (!x) return -1;
        s->t = x; s->ct = c;
    }
    s->t[s->nt].len = (uint16_t)len; s->t[s->nt].dist = (uint16_t)dist; s->t[s->nt].lit = lit;
    s->nt++;
    return 0;
}

/* the longest match at p from the chain at cur that beats prev_len: its length (cut to the chunk's end) and distance */
static unsigned longest(parser *s, size_t p, int32_t cur, unsigned prev_len, unsigned *bd)
{
    const dcp2_params *P = s->P;
    const unsigned char *d = s->in;
    uint32_t ch = P->chain;
    unsigned best = prev_len;
    *bd = 0;
    if (prev_len >= P->good) ch >>= 2;
    size_t avail = (p / P->chunk + 1) * P->chunk;
    if (avail > s->n) avail = s->n;
    const size_t k = p / P->chunk, keep = P->ring / P->chunk - 1;
    const size_t lowest = k > keep ? (k - keep) * P->chunk : 0;
    const size_t nicel = P->nice < avail - p ? P->nice : avail - p;
    while (cur >= 0 && (size_t)cur >= lowest && p - (size_t)cur < P->ring) {
        const size_t c = (size_t)cur;
        if (p + best < avail && d[c + best] == d[p + best] && d[c + best - 1] == d[p + best - 1] && d[c] == d[p] && d[c + 1] == d[p + 1]) {
            unsigned l = 2;
            while (l < MAX_MATCH && p + l < avail && d[c + l] == d[p + l]) l++;
            if (l > best) {
                best = l;
                *bd = (unsigned)(p - c);
                if (l >= nicel) break;
            }
        }
        cur = s->prev[c & s->rmask];
        if (--ch == 0) break;
    }
    return best < avail - p ? best : (unsigned)(avail - p);
}

static int parse(parser *s)
{
    const dcp2_params *P = s->P;
    const size_t n = s->n;
    unsigned match_len = MIN_MATCH - 1, match_d = 0;
    int avail = 0;
    size_t p = 0;
    load_upto(s, P->chunk);
    while (p < n) {
        if (p >= s->loaded) load_upto(s, p + 1);
        const int32_t cur = ins(s, p);
        const unsigned prev_len = match_len, prev_d = match_d;
        match_len = MIN_MATCH - 1;
        if (cur != -1 && prev_len < P->lazy) {
            unsigned md, ml = longest(s, p, cur, prev_len, &md);
            if (ml > prev_len) { match_len = ml; match_d = md; }
        }
        if (prev_len >= MIN_MATCH && match_len <= prev_len) {
            if (push(s, prev_len, prev_d, 0)) return -1;
            const size_t end = p - 1 + prev_len;
            for (size_t q = p + 1; q < end; ++q) {
                if (q >= s->loaded) load_upto(s, q + 1);
                ins(s, q);
            }
            p = end;
            avail = 0;
            match_len = MIN_MATCH - 1;
            continue;
        } else if (avail) {
            if (push(s, 0, 0, s->in[p - 1])) return -1;
            p++;
        } else {
            avail = 1;
            p++;
        }
    }
    if (avail && push(s, 0, 0, s->in[n - 1])) return -1;
    return 0;
}

/* ---- the trees ----------------------------------------------------------------------------------------------------- */

#define MAXN L_CODES
#define HEAPN (2 * MAXN + 1)

/* zlib's build_tree + gen_bitlen with this maker's heap order and overflow fix-up; returns max_code, lens[0..nsym) */
static int build_tree(const uint32_t *freq, int nsym, int max_bits, unsigned char *lens)
{
    uint32_t fr[HEAPN];
    int dad[HEAPN], heap[HEAPN + 1], hp[HEAPN + 1];
    unsigned char ln[HEAPN];
    int hl = 0, max_code = -1;
    memset(ln, 0, sizeof ln);
    memset(dad, 0, sizeof dad);
    for (int i = 0; i < nsym; ++i) { fr[i] = freq[i]; if (fr[i]) { heap[++hl] = i; max_code = i; } }
    for (int i = nsym; i < HEAPN; ++i) fr[i] = 0;
    while (hl < 2) {
        int node = max_code < 2 ? ++max_code : 0;
        heap[++hl] = node;
        fr[node] = 1;
    }
    #define PQDOWN(k0) do { int k_ = (k0), v_ = heap[k_], j_ = k_ << 1;                                        \
        while (j_ <= hl) {                                                                                      \
            if (j_ < hl && fr[heap[j_ + 1]] < fr[heap[j_]]) j_++;                                               \
            if (fr[v_] <= fr[heap[j_]]) break;                                                                  \
            heap[k_] = heap[j_]; k_ = j_; j_ <<= 1;                                                             \
        }                                                                                                       \
        heap[k_] = v_; } while (0)
    for (int k = hl / 2; k >= 1; --k) PQDOWN(k);
    int node = nsym, hmax = 2 * nsym + 1;
    const int heap_size = 2 * nsym + 1;
    do {
        int nn = heap[1];
        heap[1] = heap[hl--];
        PQDOWN(1);
        int m = heap[1];
        hp[--hmax] = nn;
        hp[--hmax] = m;
        fr[node] = fr[nn] + fr[m];
        dad[nn] = dad[m] = node;
        heap[1] = node++;
        PQDOWN(1);
    } while (hl >= 2);
    hp[--hmax] = heap[1];
    #undef PQDOWN
    /* depths, clamped as zlib's gen_bitlen clamps them */
    int bl_count[MAX_BITS + 2];
    unsigned char depth[HEAPN];
    memset(bl_count, 0, sizeof bl_count);
    int overflow = 0;
    ln[hp[hmax]] = 0;
    depth[hp[hmax]] = 0;
    for (int h = hmax + 1; h < heap_size; ++h) {
        int nn = hp[h];
        int bits = ln[dad[nn]] + 1;
        depth[nn] = (unsigned char)(depth[dad[nn]] + 1 > 255 ? 255 : depth[dad[nn]] + 1);
        if (bits > max_bits) { bits = max_bits; overflow++; }
        ln[nn] = (unsigned char)bits;
        if (nn > max_code) continue;
        bl_count[bits]++;
    }
    if (overflow) {
        do {
            int bits = max_bits - 1;
            while (bl_count[bits] == 0) bits--;
            bl_count[bits]--;
            bl_count[bits + 1] += 2;
            bl_count[max_bits]--;
            overflow -= 2;
        } while (overflow > 0);
        /* leaves by depth, deepest first, then by symbol, highest first */
        int order[MAXN], no = 0;
        for (int dd = 255; dd >= 1; --dd)
            for (int m = max_code; m >= 0; --m)
                if (m < nsym && depth[m] == dd && dad[m]) order[no++] = m;
        int i = 0;
        for (int bits = max_bits; bits >= 1; --bits)
            for (int c = 0; c < bl_count[bits]; ++c)
                if (i < no) ln[order[i++]] = (unsigned char)bits;
    }
    for (int i = 0; i < nsym; ++i) lens[i] = (i <= max_code) ? ln[i] : 0;
    return max_code;
}

/* ---- the bits ------------------------------------------------------------------------------------------------------ */

typedef struct bw { unsigned char *p; size_t n, cap; uint64_t acc; unsigned nb; int oom; } bw;
static void bw_put(bw *w, uint32_t v, unsigned n)
{
    w->acc |= (uint64_t)v << w->nb;
    w->nb += n;
    while (w->nb >= 8) {
        if (w->n == w->cap) {
            size_t c = w->cap ? w->cap * 2 : 65536;
            unsigned char *x = realloc(w->p, c);
            if (!x) { w->oom = 1; w->n = 0; }
            else { w->p = x; w->cap = c; }
        }
        if (!w->oom) w->p[w->n++] = (unsigned char)w->acc;
        w->acc >>= 8;
        w->nb -= 8;
    }
}

static void canon(const unsigned char *lens, int n, uint16_t *codes)
{
    int cnt[MAX_BITS + 1] = { 0 }, nxt[MAX_BITS + 2];
    for (int i = 0; i < n; ++i) cnt[lens[i]]++;
    cnt[0] = 0;
    int c = 0;
    for (int b = 1; b <= MAX_BITS; ++b) { c = (c + cnt[b - 1]) << 1; nxt[b] = c; }
    for (int i = 0; i < n; ++i) {
        unsigned l = lens[i];
        if (!l) { codes[i] = 0; continue; }
        unsigned v = (unsigned)nxt[l]++, r = 0;
        for (unsigned k = 0; k < l; ++k) { r = (r << 1) | (v & 1); v >>= 1; }
        codes[i] = (uint16_t)r;
    }
}

static int lcode(unsigned len) { if (len == 258) return 285; int c = 28; while (LBASE[c] > len) c--; return 257 + c; }
static int dcode(unsigned dist) { int c = 29; while (DBASE[c] > dist) c--; return c; }

/* zlib's scan/send_tree run-length symbols of lens[0..max_code] into sym/ext; the count */
static int rle(const unsigned char *lens, int max_code, unsigned char *sym, unsigned char *ext)
{
    int k = 0, prevlen = -1, nextlen = lens[0], count = 0;
    int max_count = nextlen == 0 ? 138 : 7, min_count = nextlen == 0 ? 3 : 4;
    for (int n = 0; n <= max_code; ++n) {
        int curlen = nextlen;
        nextlen = n + 1 <= max_code ? lens[n + 1] : -1;
        if (++count < max_count && curlen == nextlen) continue;
        else if (count < min_count) { while (count--) { sym[k] = (unsigned char)curlen; ext[k++] = 0; } count = 0; }
        else if (curlen != 0) {
            if (curlen != prevlen) { sym[k] = (unsigned char)curlen; ext[k++] = 0; count--; }
            sym[k] = 16; ext[k++] = (unsigned char)(count - 3);
        } else if (count <= 10) { sym[k] = 17; ext[k++] = (unsigned char)(count - 3); }
        else { sym[k] = 18; ext[k++] = (unsigned char)(count - 11); }
        count = 0;
        prevlen = curlen;
        if (nextlen == 0) { max_count = 138; min_count = 3; }
        else if (curlen == nextlen) { max_count = 6; min_count = 3; }
        else { max_count = 7; min_count = 4; }
    }
    return k;
}

static void block(bw *w, const tok *t, size_t nt, int last)
{
    uint32_t lf[L_CODES] = { 0 }, df[D_CODES] = { 0 }, bf[BL_CODES] = { 0 };
    for (size_t i = 0; i < nt; ++i) {
        if (!t[i].len) lf[t[i].lit]++;
        else { lf[lcode(t[i].len)]++; df[dcode(t[i].dist)]++; }
    }
    lf[256] = 1;
    unsigned char ll[L_CODES], dl[D_CODES], bl[BL_CODES];
    int lmax = build_tree(lf, L_CODES, MAX_BITS, ll), dmax = build_tree(df, D_CODES, MAX_BITS, dl);
    unsigned char sym[L_CODES + D_CODES], ext[L_CODES + D_CODES];
    int ns = rle(ll, lmax, sym, ext);
    ns += rle(dl, dmax, sym + ns, ext + ns);
    for (int i = 0; i < ns; ++i) bf[sym[i]]++;
    build_tree(bf, BL_CODES, MAX_BL_BITS, bl);
    int mb = BL_CODES - 1;
    while (mb >= 3 && bl[BLORD[mb]] == 0) mb--;
    bw_put(w, (uint32_t)last, 1);
    bw_put(w, 2, 2);
    bw_put(w, (uint32_t)(lmax + 1 - 257), 5);
    bw_put(w, (uint32_t)(dmax + 1 - 1), 5);
    bw_put(w, (uint32_t)(mb + 1 - 4), 4);
    for (int i = 0; i <= mb; ++i) bw_put(w, bl[BLORD[i]], 3);
    uint16_t bc[BL_CODES], lc[L_CODES], dc[D_CODES];
    canon(bl, BL_CODES, bc);
    for (int i = 0; i < ns; ++i) {
        bw_put(w, bc[sym[i]], bl[sym[i]]);
        if (sym[i] == 16) bw_put(w, ext[i], 2);
        else if (sym[i] == 17) bw_put(w, ext[i], 3);
        else if (sym[i] == 18) bw_put(w, ext[i], 7);
    }
    canon(ll, L_CODES, lc);
    canon(dl, D_CODES, dc);
    for (size_t i = 0; i < nt; ++i) {
        if (!t[i].len) { bw_put(w, lc[t[i].lit], ll[t[i].lit]); continue; }
        int c = lcode(t[i].len);
        bw_put(w, lc[c], ll[c]);
        bw_put(w, t[i].len - LBASE[c - 257], LEXT[c - 257]);
        int e = dcode(t[i].dist);
        bw_put(w, dc[e], dl[e]);
        bw_put(w, t[i].dist - DBASE[e], DEXT[e]);
    }
    bw_put(w, lc[256], ll[256]);
}

int dcp2_encode(const unsigned char *in, size_t n, const dcp2_params *P, unsigned char **out, size_t *out_n)
{
    *out = NULL;
    *out_n = 0;
    if (dcp2_check(P) || n > MAX_IN) return -1;
    parser s;
    memset(&s, 0, sizeof s);
    s.in = in; s.n = n; s.P = P;
    s.rmask = P->ring - 1;
    s.hshift = (P->hash_bits + MIN_MATCH - 1) / MIN_MATCH;
    s.hmask = (1u << P->hash_bits) - 1;
    s.ring = calloc(P->ring, 1);
    s.head = malloc(sizeof(int32_t) << P->hash_bits);
    s.prev = malloc(sizeof(int32_t) * P->ring);
    int rc = -1;
    bw w;
    memset(&w, 0, sizeof w);
    if (!s.ring || !s.head || !s.prev) goto done;
    memset(s.head, 0xff, sizeof(int32_t) << P->hash_bits);
    memset(s.prev, 0xff, sizeof(int32_t) * P->ring);
    if (parse(&s)) goto done;
    size_t i = 0;
    do {
        size_t k = s.nt - i < P->block ? s.nt - i : P->block;
        block(&w, s.t + i, k, i + k >= s.nt);
        i += k;
    } while (i < s.nt);
    if (w.nb) bw_put(&w, 0, 8 - w.nb);
    if (w.oom) goto done;
    *out = w.p;
    *out_n = w.n;
    w.p = NULL;
    rc = 0;
done:
    free(w.p);
    free(s.ring);
    free(s.head);
    free(s.prev);
    free(s.t);
    return rc;
}
