/* test_oodle.c - Oodle's LZ streams (src/plugins/oodle.c): streams written here by a small writer of the format (its
 * own code, independent of the decoder: a greedy parse, then each part coded as the format allows) in every form the
 * decoder reads: Kraken chunks of both literal modes, entropy arrays raw (short and long headers), Huffman over one and
 * two sets of three streams (sparse, run and newer code length headers; one-symbol arrays), RLE (plain and with a coded
 * front; short and long commands), recursive arrays; stored blocks, stored
 * quanta and chunks, one-byte quanta, entropy-only chunks; streams over several chunks and blocks. Each decodes to its
 * bytes, makes a record smaller than itself where literals are holes, and is made again bit for bit from the record;
 * damaged streams and records are refused (never a crash), and what the decoder does not read (scaled offsets, other
 * codecs) is refused. Every stream this writer makes was also given to an independent decoder (a black-box oracle
 * built in scratch, not part of the repository): it decoded each to the same bytes.
 *
 * Extra arguments are real streams to round-trip too: files of an 8-byte little-endian decoded size, then the stream
 * (read only). Their numbers are printed.
 */
#include "oodle.h"
#include "pcodec.h"
#include "ptest.h"

/* ---- writers ----------------------------------------------------------------------------------------------------- */

static void put(ptest_buf *b, const void *p, size_t n) { if (n) ptest_buf_write(b, p, n); }
static void put1(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; put(b, &c, 1); }

typedef struct { ptest_buf b; uint32_t acc; int cnt; } mw;   /* MSB-first bits */
static void mw_put(mw *w, uint32_t v, int n)
{
    for (int i = n - 1; i >= 0; --i) {
        w->acc = w->acc << 1 | ((v >> i) & 1);
        if (++w->cnt == 8) { put1(&w->b, w->acc & 0xff); w->acc = 0; w->cnt = 0; }
    }
}
static void mw_end(mw *w) { while (w->cnt) mw_put(w, 0, 1); }

typedef struct { ptest_buf b; uint64_t acc; int cnt; } lw;   /* LSB-first bits */
static void lw_put(lw *w, uint32_t v, int n)
{
    w->acc |= (uint64_t)v << w->cnt;
    w->cnt += n;
    while (w->cnt >= 8) { put1(&w->b, (unsigned)(w->acc & 0xff)); w->acc >>= 8; w->cnt -= 8; }
}
static void lw_end(lw *w) { if (w->cnt) { put1(&w->b, (unsigned)(w->acc & 0xff)); w->acc = 0; w->cnt = 0; } }

static int bsr(uint32_t v) { return 31 - __builtin_clz(v); }

/* ---- entropy arrays ---------------------------------------------------------------------------------------------- */

enum { A_RAW, A_RAWLONG, A_HUFF2, A_HUFF4, A_HUFF2NEW, A_HUFF4NEW, A_RLE, A_RLEH, A_REC, A_HUFF2RUNS, A_HUFF4RUNS, A_HUFF2PM, A_HUFF4PM };

static int pad_bits;   /* a byte between a Kraken chunk's two raw bit streams (they then do not meet) */
static int dirty_pad;  /* the stream's first chunk: its forward raw bit stream padded with ones (decoders ignore them) */
static int long_hdr;   /* headers in their long form (a Kraken chunk's first array: a short header's top bit is a flag there) */

static void arr_header(ptest_buf *o, int type, size_t cs, size_t ds)
{
    if (cs < 1024 && ds - cs - 1 < 1024 && !long_hdr) {
        uint32_t bits = 1u << 23 | (uint32_t)type << 20 | (uint32_t)(ds - cs - 1) << 10 | (uint32_t)cs;
        put1(o, bits >> 16); put1(o, (bits >> 8) & 0xff); put1(o, bits & 0xff);
    } else {
        uint32_t d1 = (uint32_t)(ds - 1);
        put1(o, (unsigned)type << 4 | d1 >> 14);
        uint32_t bits = (d1 & 0x3fff) << 18 | (uint32_t)cs;
        put1(o, bits >> 24); put1(o, (bits >> 16) & 0xff); put1(o, (bits >> 8) & 0xff); put1(o, bits & 0xff);
    }
}

static void arr_raw(ptest_buf *o, const unsigned char *p, size_t n, int lng)
{
    if (n < 4096 && !lng && !long_hdr) { put1(o, 0x80 | (unsigned)(n >> 8)); put1(o, n & 0xff); }
    else { put1(o, (unsigned)(n >> 16)); put1(o, (n >> 8) & 0xff); put1(o, n & 0xff); }
    put(o, p, n);
}

/* lengths: present symbols (by count) get a complete code, the commoner ones no longer than the rarer */
static int huff_lengths(const unsigned char *p, size_t n, uint8_t len[256])
{
    size_t cnt[256] = { 0 };
    for (size_t i = 0; i < n; ++i) cnt[p[i]]++;
    int sym[256], k = 0;
    for (int s = 0; s < 256; ++s) if (cnt[s]) sym[k++] = s;
    for (int i = 1; i < k; ++i) for (int j = i; j > 0 && cnt[sym[j]] > cnt[sym[j - 1]]; --j) { int t = sym[j]; sym[j] = sym[j - 1]; sym[j - 1] = t; }
    memset(len, 0, 256);
    if (k < 2) { if (k == 1) len[sym[0]] = 1; return k; }
    int L = 0;
    while ((1 << L) < k) L++;
    int shorter = (1 << L) - k;   /* this many of length L-1, the rest L */
    for (int i = 0; i < k; ++i) len[sym[i]] = (uint8_t)(i < shorter ? L - 1 : L);
    /* a skewed code where it fits (lengths 1, 2, 3, ... down to 11): exercises long codes */
    if (k <= 12 && k >= 3 && cnt[sym[0]] * 2 > n) {
        for (int i = 0; i < k - 1; ++i) len[sym[i]] = (uint8_t)(i + 1 < 11 ? i + 1 : 11);
        len[sym[k - 1]] = len[sym[k - 2]];
        if (k == 12) len[sym[10]] = len[sym[11]] = 11;
    }
    return k;
}

/* package-merge lengths limited to 11 bits, as Kraken's arrays have them (the test's own: every item keeps its leaves'
 * counts of each symbol; leaves sorted by count then value, a list's leaves before its packages on equal weight) */
typedef struct pmx { uint64_t w; uint8_t c[256]; } pmx;
static int pm_lengths_test(const unsigned char *p, size_t n, uint8_t len[256])
{
    uint64_t cnt[256] = { 0 };
    for (size_t i = 0; i < n; ++i) cnt[p[i]]++;
    int sym[256], k = 0;
    for (int x = 0; x < 256; ++x) if (cnt[x]) sym[k++] = x;
    memset(len, 0, 256);
    if (k < 2) return k;
    for (int i = 1; i < k; ++i) for (int j = i; j > 0 && cnt[sym[j]] < cnt[sym[j - 1]]; --j) { int t = sym[j]; sym[j] = sym[j - 1]; sym[j - 1] = t; }
    pmx *leaves = calloc((size_t)k, sizeof *leaves), *cur = calloc(2 * (size_t)k, sizeof *cur), *nx = calloc(2 * (size_t)k, sizeof *nx);
    for (int i = 0; i < k; ++i) { leaves[i].w = cnt[sym[i]]; leaves[i].c[sym[i]] = 1; cur[i] = leaves[i]; }
    int nc = k;
    for (int it = 0; it < 10; ++it) {
        int np = nc / 2, a = 0, b = 0, m = 0;
        while (a < k || b < np) {
            uint64_t pw = b < np ? cur[2 * b].w + cur[2 * b + 1].w : 0;
            if (a < k && (b >= np || leaves[a].w <= pw)) nx[m++] = leaves[a++];
            else { nx[m].w = pw; for (int x = 0; x < 256; ++x) nx[m].c[x] = (uint8_t)(cur[2 * b].c[x] + cur[2 * b + 1].c[x]); m++; b++; }
        }
        pmx *t = cur; cur = nx; nx = t; nc = m;
    }
    for (int i = 0; i < 2 * k - 2; ++i) for (int x = 0; x < 256; ++x) len[x] = (uint8_t)(len[x] + cur[i].c[x]);
    free(leaves); free(cur); free(nx);
    return k;
}

static void huff_codes(const uint8_t len[256], uint32_t code[256])
{
    uint32_t next = 0;
    for (int L = 1; L <= 11; ++L) {
        for (int s = 0; s < 256; ++s) if (len[s] == L) code[s] = next++;
        next <<= 1;
    }
}

static uint32_t rev(uint32_t c, int L) { uint32_t r = 0; for (int i = 0; i < L; ++i) { r = r << 1 | (c & 1); c >>= 1; } return r; }

static void huff3(ptest_buf *o, const unsigned char *p, size_t n, const uint8_t len[256], const uint32_t code[256], int split_bytes)
{
    lw w[3];
    memset(w, 0, sizeof w);
    for (size_t i = 0; i < n; ++i) lw_put(&w[i % 3], rev(code[p[i]], len[p[i]]), len[p[i]]);
    for (int k = 0; k < 3; ++k) lw_end(&w[k]);
    if (split_bytes) { put1(o, w[0].b.n & 0xff); put1(o, (unsigned)(w[0].b.n >> 8)); }
    put(o, w[0].b.p, w[0].b.n);
    put(o, w[2].b.p, w[2].b.n);
    for (size_t i = w[1].b.n; i-- > 0;) put1(o, w[1].b.p[i]);
    for (int k = 0; k < 3; ++k) free(w[k].b.p);
}

static void gamma_run(mw *h, uint32_t z)   /* a run of z (1 or more): z+1 with as many zeros before it as bits after its top */
{
    uint32_t v = z + 1;
    int nb = bsr(v) + 1;
    mw_put(h, 0, nb - 2);
    mw_put(h, v, nb);
}

/* the code lengths header: sparse (older), runs (older; newer == 2) or the newer one (forced low bits as given) */
static void huff_header(mw *h, const uint8_t len[256], int newer, int forced)
{
    if (newer == 2) {
        mw_put(h, 0, 1); mw_put(h, 1, 1);
        mw_put(h, (uint32_t)forced, 2);
        mw_put(h, len[0] ? 1 : 0, 1);
        int sym = 0, avg = 32;
        while (sym < 256) {
            int z = 0;
            while (sym + z < 256 && !len[sym + z]) z++;
            if (z) { gamma_run(h, (uint32_t)z); sym += z; if (sym == 256) break; }
            int k = 0;
            while (sym + k < 256 && len[sym + k]) k++;
            gamma_run(h, (uint32_t)k);
            for (int i = 0; i < k; ++i, ++sym) {
                int d = len[sym] - ((avg + 2) >> 2);
                uint32_t v = d >= 0 ? (uint32_t)(2 * d) : (uint32_t)(-2 * d - 1);
                mw_put(h, 0, (int)(v >> forced));
                mw_put(h, 1, 1);
                mw_put(h, v & ((1u << forced) - 1), forced);
                avg = len[sym] + ((3 * avg + 2) >> 2);
            }
        }
        return;
    }
    if (!newer || newer == 3) {   /* sparse: lengths in 4 bits (0), or in as few as the longest needs (3, Kraken's) */
        int num = 0, mx = 0;
        for (int s = 0; s < 256; ++s) if (len[s]) { num++; if (len[s] > mx) mx = len[s]; }
        int clb = newer == 3 ? (mx > 1 ? bsr((uint32_t)(mx - 1)) + 1 : 0) : 4;
        mw_put(h, 0, 1); mw_put(h, 0, 1);
        mw_put(h, (uint32_t)num, 8);
        mw_put(h, (uint32_t)clb, 3);
        for (int s = 0; s < 256; ++s) if (len[s]) { mw_put(h, (uint32_t)s, 8); mw_put(h, len[s] - 1u, clb); }
        return;
    }
    mw_put(h, 1, 1); mw_put(h, 0, 1);
    int num = 0, rs[256], rn[256], nr = 0;
    for (int s = 0; s < 256; ++s) {
        if (!len[s]) continue;
        num++;
        if (nr && rs[nr - 1] + rn[nr - 1] == s) rn[nr - 1]++;
        else { rs[nr] = s; rn[nr] = 1; nr++; }
    }
    /* the range fields' widths (the "fluff" values) */
    int wv[600], nw = 0;
    uint32_t fv[600]; int fb[600];
    int P = 2 * (nr - 1) + (rs[0] > 0);
    if (rs[0] > 0) { int v = bsr((uint32_t)rs[0] + 1) - 1; wv[nw] = v; fv[nw] = (uint32_t)rs[0] + 1 - (1u << (v + 1)); fb[nw++] = v + 1; }
    for (int i = 0; i + 1 < nr; ++i) {
        int v = bsr((uint32_t)rn[i]); wv[nw] = v; fv[nw] = (uint32_t)rn[i] - (1u << v); fb[nw++] = v;
        int space = rs[i + 1] - rs[i] - rn[i];
        v = bsr((uint32_t)space + 1) - 1; wv[nw] = v; fv[nw] = (uint32_t)space + 1 - (1u << (v + 1)); fb[nw++] = v + 1;
    }
    mw_put(h, (uint32_t)forced, 2);
    mw_put(h, (uint32_t)(num - 1), 8);
    if (num != 256) {   /* fluff P, truncated binary below x */
        int x = 257 - num; if (x > num) x = num; x *= 2;
        int y = bsr((uint32_t)(x - 1)) + 1;
        uint32_t z = (1u << y) - (uint32_t)x;
        if ((uint32_t)P < z) mw_put(h, (uint32_t)P, y - 1);
        else mw_put(h, (uint32_t)P + z, y);
    }
    uint32_t cv[256];
    int k = 0;
    uint32_t run = 0x1e;
    for (int s = 0; s < 256; ++s) {
        if (!len[s]) continue;
        int d = len[s] - (int)(run >> 2) - 1;
        cv[k++] = d >= 0 ? (uint32_t)(2 * d) : (uint32_t)(-2 * d - 1);
        run += (uint32_t)d;
    }
    for (int i = 0; i < num; ++i) { for (uint32_t z = cv[i] >> forced; z; --z) mw_put(h, 0, 1); mw_put(h, 1, 1); }
    for (int i = 0; i < nw; ++i) { for (int z = wv[i]; z; --z) mw_put(h, 0, 1); mw_put(h, 1, 1); }
    for (int i = 0; i < num; ++i) mw_put(h, cv[i] & ((1u << forced) - 1), forced);
    for (int i = 0; i < nw; ++i) mw_put(h, fv[i], fb[i]);
}

static int arr_any(ptest_buf *o, const unsigned char *p, size_t n, int how);

/* Huffman type 2 or 4 (falls back to raw when it does not pay) */
static void arr_huff(ptest_buf *o, const unsigned char *p, size_t n, int type, int newer)
{
    uint8_t len[256];
    uint32_t code[256];
    int k = newer == 4 ? pm_lengths_test(p, n, len) : huff_lengths(p, n, len);
    if (k == 1 && n > 8) {   /* one symbol: the header alone (sparse, one entry) */
        unsigned char x[3] = { 0, 1, p[0] };   /* bits 0 0, count 1, the symbol */
        mw h1;
        memset(&h1, 0, sizeof h1);
        mw_put(&h1, 0, 2); mw_put(&h1, 1, 8); mw_put(&h1, p[0], 8); mw_end(&h1);
        (void)x;
        arr_header(o, type, h1.b.n, n); put(o, h1.b.p, h1.b.n);
        free(h1.b.p);
        return;
    }
    if (k < 2 || n < 16) { arr_raw(o, p, n, 0); return; }
    huff_codes(len, code);
    mw h;
    memset(&h, 0, sizeof h);
    if (newer == 4) {   /* Kraken's choice: sparse up to 4 symbols, else the newer header with the shortest forced bits */
        if (k <= 4) huff_header(&h, len, 3, 0);
        else {
            int bestf = 0; size_t bestn = SIZE_MAX;
            for (int f = 0; f < 4; ++f) { mw t; memset(&t, 0, sizeof t); huff_header(&t, len, 1, f); size_t nb = t.b.n * 8 + (size_t)t.cnt; if (nb < bestn) { bestn = nb; bestf = f; } free(t.b.p); }
            huff_header(&h, len, 1, bestf);
        }
    } else huff_header(&h, len, newer, newer ? (int)(n % 3) : 0);   /* (forced bits 0 to 2) */
    mw_end(&h);
    ptest_buf pay = { 0 };
    put(&pay, h.b.p, h.b.n);
    if (type == 2) huff3(&pay, p, n, len, code, 1);
    else {
        size_t half = (n + 1) / 2;
        ptest_buf a = { 0 }, b = { 0 };
        huff3(&a, p, half, len, code, 1);
        huff3(&b, p + half, n - half, len, code, 1);
        put1(&pay, a.n & 0xff); put1(&pay, (a.n >> 8) & 0xff); put1(&pay, (unsigned)(a.n >> 16));
        put(&pay, a.p, a.n); put(&pay, b.p, b.n);
        free(a.p); free(b.p);
    }
    if (pay.n >= n) arr_raw(o, p, n, 0);
    else { arr_header(o, type, pay.n, n); put(o, pay.p, pay.n); }
    free(pay.p); free(h.b.p);
}

/* RLE: runs of 3+ equal bytes; the data bytes in front (coded as a Huffman array when nested), the commands from the
 * end (the first one executed last in memory; a two-byte one as its low byte, then the command byte) */
typedef struct { unsigned char b[2]; int n; } rcmd;
static void rle_emit(rcmd *c, size_t *nc, size_t cpy, size_t rl)
{
    rcmd *x = &c[(*nc)++];
    if (rl >= 3 && rl <= 15 && cpy <= 15) { x->b[0] = (unsigned char)(rl << 4 | (15 - cpy)); x->n = 1; }
    else if (rl == 0 && cpy == 15) { x->b[0] = 0; x->n = 1; }
    else { unsigned data = (unsigned)(cpy | rl << 6) + 4096u; x->b[0] = data & 0xff; x->b[1] = (unsigned char)(data >> 8); x->n = 2; }
}

static void rle_long(rcmd *c, size_t *nc, unsigned hi_base, size_t k)   /* a long copy (64 k) or run (128 k) */
{
    unsigned u = hi_base + (unsigned)k;
    rcmd *x = &c[(*nc)++];
    x->b[0] = u & 0xff; x->b[1] = (unsigned char)(u >> 8); x->n = 2;
}

static void arr_rle(ptest_buf *o, const unsigned char *p, size_t n, int nested)
{
    size_t same = 0;
    while (same < n && p[same] == p[0]) same++;
    if (same == n && n > 1) { arr_header(o, 3, 1, n); put1(o, p[0]); return; }   /* one byte, all of it */
    ptest_buf front = { 0 };
    rcmd *c = malloc((3 * n + 8) * sizeof *c);
    size_t nc = 0, i = 0;
    unsigned rb = 0;
    while (i < n) {
        size_t j = i;
        while (j < n && !(j + 2 < n && p[j] == p[j + 1] && p[j] == p[j + 2])) j++;
        size_t rl = 0;
        if (j < n) { size_t e = j; while (e < n && p[e] == p[j] && e - j < 5000) e++; rl = e - j; }
        if (j - i >= 64) { size_t k = (j - i) / 64; put(&front, p + i, 64 * k); rle_long(c, &nc, 511, k); i += 64 * k; }
        while (j - i > 63) { put(&front, p + i, 63); rle_emit(c, &nc, 63, 0); i += 63; }
        size_t cpy = j - i;
        put(&front, p + i, cpy); i += cpy;
        if (!rl) { if (cpy) rle_emit(c, &nc, cpy, 0); continue; }
        if (p[j] != rb) {
            if (cpy) rle_emit(c, &nc, cpy, 0);
            cpy = 0;
            put1(&front, p[j]); rb = p[j];
            c[nc].b[0] = 1; c[nc].n = 1; nc++;
        }
        if (rl >= 128) { size_t k = rl / 128; if (cpy) { rle_emit(c, &nc, cpy, 0); cpy = 0; } rle_long(c, &nc, 0x8ff, k); i += 128 * k; rl -= 128 * k; }
        if (rl > 127) rl = 127;
        if (rl) rle_emit(c, &nc, cpy, rl);
        else if (cpy) rle_emit(c, &nc, cpy, 0);
        i += rl;
    }
    ptest_buf pay = { 0 };
    if (nested) arr_huff(&pay, front.p, front.n, 2, 1);
    else { put1(&pay, 0); put(&pay, front.p, front.n); }
    for (size_t k = nc; k-- > 0;) put(&pay, c[k].b, (size_t)c[k].n);
    if (pay.n >= n || pay.n < 2 || (nested && pay.p[0] == 0)) arr_raw(o, p, n, 0);
    else { arr_header(o, 3, pay.n, n); put(o, pay.p, pay.n); }
    free(pay.p); free(front.p); free(c);
}

/* recursive: two parts (raw, then Huffman) */
static void arr_rec(ptest_buf *o, const unsigned char *p, size_t n)
{
    if (n < 64) { arr_raw(o, p, n, 0); return; }
    ptest_buf pay = { 0 };
    put1(&pay, 2);
    arr_raw(&pay, p, n / 3, 0);
    arr_huff(&pay, p + n / 3, n - n / 3, 2, 1);
    if (pay.n >= n) arr_raw(o, p, n, 0);
    else { arr_header(o, 5, pay.n, n); put(o, pay.p, pay.n); }
    free(pay.p);
}

static int arr_any(ptest_buf *o, const unsigned char *p, size_t n, int how)
{
    switch (how) {
    case A_RAW: arr_raw(o, p, n, 0); break;
    case A_RAWLONG: arr_raw(o, p, n, 1); break;
    case A_HUFF2: arr_huff(o, p, n, 2, 0); break;
    case A_HUFF4: arr_huff(o, p, n, 4, 0); break;
    case A_HUFF2NEW: arr_huff(o, p, n, 2, 1); break;
    case A_HUFF4NEW: arr_huff(o, p, n, 4, 1); break;
    case A_RLE: arr_rle(o, p, n, 0); break;
    case A_RLEH: arr_rle(o, p, n, 1); break;
    case A_REC: arr_rec(o, p, n); break;
    case A_HUFF2RUNS: arr_huff(o, p, n, 2, 2); break;
    case A_HUFF4RUNS: arr_huff(o, p, n, 4, 2); break;
    case A_HUFF2PM: arr_huff(o, p, n, 2, 4); break;
    case A_HUFF4PM: arr_huff(o, p, n, 4, 4); break;
    }
    return 0;
}

/* ---- the parse --------------------------------------------------------------------------------------------------- */

static size_t mlen_at(const unsigned char *d, size_t pos, size_t from, size_t end)
{
    size_t k = 0;
    while (pos + k < end && d[from + k] == d[pos + k]) k++;
    return k;
}

/* ---- Kraken ------------------------------------------------------------------------------------------------------ */

typedef struct kopt { int mode, scale, lit, cmd; } kopt;

static void write_dist_old(mw *w, uint32_t d, ptest_buf *packed)
{
    uint32_t t = d + 248, low = t & 15, u = t >> 4;
    int n = bsr(u);
    put1(packed, (unsigned)((n - 4) << 4 | (int)low));
    mw_put(w, u - (1u << n), n);
}

static void write_len_big(mw *w, uint32_t v)
{
    uint32_t t = v + 64;
    int nb = bsr(t) + 1, lz = nb - 7;
    mw_put(w, 0, lz);
    mw_put(w, t, nb);
}

/* one Kraken LZ chunk of d[at, at+n) (the stream from d[0]); its bytes into o (header included) */
static void kraken_chunk(ptest_buf *o, const unsigned char *d, size_t at, size_t n, const kopt *K, uint32_t *hash)
{
    ptest_buf body = { 0 }, lit = { 0 }, cmd = { 0 }, offp = { 0 }, offx = { 0 }, lenp = { 0 };
    uint32_t offs[1 << 17]; size_t noff = 0;
    uint32_t big[600]; size_t nbig = 0;
    size_t pos = at, end = at + n, ll = 0;
    if (at == 0) { put(&body, d, 8); pos = 8; }
    int32_t R[3] = { 8, 8, 8 }, last = 8;   /* distances */
    size_t lstart = pos;
    uint32_t mind = K->scale == 0 ? 8 : 1;
    while (pos < end) {
        size_t best = 0, bd = 0; int bidx = -1;
        for (int k = 0; k < 3; ++k) {
            if ((size_t)R[k] > pos) continue;
            size_t L = mlen_at(d, pos, pos - (size_t)R[k], end);
            if (L > best) { best = L; bidx = k; bd = (size_t)R[k]; }
        }
        if (best < 3) { best = 0; bidx = -1; }
        if (pos + 4 <= end) {
            uint32_t h = (uint32_t)(d[pos] | d[pos + 1] << 8 | d[pos + 2] << 16 | (uint32_t)d[pos + 3] << 24) * 2654435761u >> 16;
            size_t cand = hash[h];
            hash[h] = (uint32_t)pos + 1;
            if (cand && cand - 1 < pos && pos - (cand - 1) >= mind && pos - (cand - 1) < (1u << 22)) {
                size_t L = mlen_at(d, pos, cand - 1, end);
                if (L >= 4 && L > best + 1) { best = L; bidx = 3; bd = pos - (cand - 1); }
            }
        }
        if (bidx < 0) { pos++; ll++; continue; }
        /* the command: literals, then the match */
        for (size_t k = 0; k < ll; ++k) {
            size_t q = lstart + k;
            put1(&lit, K->mode == 0 ? (unsigned)(d[q] - d[q - (size_t)last]) & 0xff : d[q]);
        }
        unsigned f = 0;
        if (ll < 3) f = (unsigned)ll;
        else { f = 3; uint32_t v = (uint32_t)ll - 3; if (v < 255) put1(&lenp, v); else { put1(&lenp, 255); big[nbig++] = v - 255; } }
        if (best <= 16) f |= (unsigned)(best - 2) << 2;
        else { f |= 15u << 2; uint32_t v = (uint32_t)best - 17; if (v < 255) put1(&lenp, v); else { put1(&lenp, 255); big[nbig++] = v - 255; } }
        f |= (unsigned)bidx << 6;
        put1(&cmd, f);
        if (bidx == 3) { offs[noff++] = (uint32_t)bd; R[2] = R[1]; R[1] = R[0]; R[0] = (int32_t)bd; }
        else { int32_t x = R[bidx]; for (int k = bidx; k > 0; --k) R[k] = R[k - 1]; R[0] = x; }
        last = (int32_t)bd;
        pos += best; ll = 0; lstart = pos;
        if (nbig > 500) break;   /* (the format's limit; the tests stay far below) */
    }
    for (size_t q = lstart; q < end; ++q) put1(&lit, K->mode == 0 ? (unsigned)(d[q] - d[q - (size_t)last]) & 0xff : d[q]);
    /* the raw bits: offsets and long lengths alternate between a forward and a backward stream */
    mw A, B;
    memset(&A, 0, sizeof A); memset(&B, 0, sizeof B);
    { uint32_t u = (uint32_t)nbig + 1; int nn = bsr(u); mw_put(&B, 0, nn); mw_put(&B, u, nn + 1); }
    for (size_t i = 0; i < noff; ++i) {
        mw *w = i & 1 ? &B : &A;
        if (K->scale == 0) write_dist_old(w, offs[i], &offp);
        else {
            uint32_t dd = offs[i], e = 0;
            if (K->scale == 2) { e = dd & 1; dd = (dd - e) / 2; if (dd == 0) { dd = 0; } }
            uint32_t t = dd + 8;
            int nn = bsr(t) - 3;
            put1(&offp, (unsigned)(nn << 3) | ((t >> nn) - 8));
            mw_put(w, t & ((1u << nn) - 1), nn);
            put1(&offx, e);
        }
    }
    for (size_t i = 0; i < nbig; ++i) write_len_big(i & 1 ? &B : &A, big[i]);
    int padb = (8 - A.cnt) % 8;
    mw_end(&A); mw_end(&B);
    if (dirty_pad && at == 0 && padb && A.b.n) A.b.p[A.b.n - 1] |= (unsigned char)((1u << padb) - 1);
    long_hdr = 1;
    ptest_buf la = { 0 };
    arr_any(&la, lit.p, lit.n, K->lit);
    long_hdr = 0;
    /* (only the array's own header: arrays inside it are free) */
    put(&body, la.p, la.n);
    free(la.p);
    arr_any(&body, cmd.p, cmd.n, K->cmd);
    if (K->scale) {
        put1(&body, 127u + (unsigned)K->scale);
        arr_raw(&body, offp.p, offp.n, 0);
        if (K->scale != 1) arr_raw(&body, offx.p, offx.n, 0);
    } else arr_raw(&body, offp.p, offp.n, 1);   /* (a short header's top bit would be the scale flag) */
    arr_raw(&body, lenp.p, lenp.n, 0);
    put(&body, A.b.p, A.b.n);
    if (pad_bits) put1(&body, 0);
    for (size_t i = B.b.n; i-- > 0;) put1(&body, B.b.p[i]);
    if (body.n >= n) {   /* stored */
        uint32_t h = 0x800000u | (uint32_t)n;
        put1(o, h >> 16); put1(o, (h >> 8) & 0xff); put1(o, h & 0xff);
        put(o, d + at, n);
    } else {
        uint32_t h = 0x800000u | (uint32_t)K->mode << 19 | (uint32_t)body.n;
        put1(o, h >> 16); put1(o, (h >> 8) & 0xff); put1(o, h & 0xff);
        put(o, body.p, body.n);
    }
    free(body.p); free(lit.p); free(cmd.p); free(offp.p); free(offx.p); free(lenp.p); free(A.b.p); free(B.b.p);
}

/* ---- streams ----------------------------------------------------------------------------------------------------- */

enum { Q_LZ, Q_STOREDBLOCK, Q_STOREDQ, Q_FILL, Q_ENTROPY };

/* a stream of d[0, n): codec 6 or 10; quantum kinds by block (qk[b % nq]) */
static ptest_buf stream(const unsigned char *d, size_t n, int codec, const kopt *K, const int *qk, int nq)
{
    ptest_buf s = { 0 };
    uint32_t *hash = calloc(1 << 16, 4);
    for (size_t at = 0, b = 0; at < n; at += OOD_BLOCK, ++b) {
        size_t bn = n - at < OOD_BLOCK ? n - at : OOD_BLOCK;
        int kind = qk[b % (size_t)nq];
        /* a whole block kept as it is is a stored block (a quantum's size of 2^18 is the one-byte quantum's mark) */
        if (kind == Q_STOREDQ && bn == OOD_BLOCK) kind = Q_STOREDBLOCK;
        ptest_buf q = { 0 };
        if (kind == Q_LZ || kind == Q_ENTROPY) {
            for (size_t c = at; c < at + bn; c += 0x20000) {
                size_t cn = at + bn - c < 0x20000 ? at + bn - c : 0x20000;
                if (kind == Q_ENTROPY || (c == 0 && cn < 16)) {
                    ptest_buf a = { 0 };
                    long_hdr = 1;
                    arr_huff(&a, d + c, cn, 2, K->lit == A_HUFF2PM || K->lit == A_HUFF4PM ? 4 : 1);
                    long_hdr = 0;
                    if (a.n >= 5 && a.p[0] < 0x80 && ((a.p[0] >> 4) & 7)) put(&q, a.p, a.n);
                    else { uint32_t h = 0x800000u | (uint32_t)cn; put1(&q, h >> 16); put1(&q, (h >> 8) & 0xff); put1(&q, h & 0xff); put(&q, d + c, cn); }
                    free(a.p);
                } else kraken_chunk(&q, d, c, cn, K, hash);
            }
            if (q.n >= bn) kind = bn == OOD_BLOCK ? Q_STOREDBLOCK : Q_STOREDQ;
        }
        if (kind == Q_STOREDBLOCK) { put1(&s, 0xCC); put1(&s, (unsigned)codec); put(&s, d + at, bn); free(q.p); continue; }
        put1(&s, 0x8C); put1(&s, (unsigned)codec);
        if (kind == Q_FILL) { put1(&s, 0x07); put1(&s, 0xff); put1(&s, 0xff); put1(&s, d[at]); free(q.p); continue; }
        if (kind == Q_STOREDQ) {
            uint32_t h = (uint32_t)bn - 1;
            put1(&s, h >> 16); put1(&s, (h >> 8) & 0xff); put1(&s, h & 0xff);
            put(&s, d + at, bn);
        } else {
            uint32_t h = (uint32_t)q.n - 1;
            put1(&s, h >> 16); put1(&s, (h >> 8) & 0xff); put1(&s, h & 0xff);
            put(&s, q.p, q.n);
        }
        free(q.p);
    }
    free(hash);
    return s;
}

/* literal-heavy bytes: a skewed alphabet, with some repeated stretches (kind 9 of the cases here) */
static void data(int kind, unsigned char *d, size_t n)
{
    if (kind == 11) {   /* four symbols, runs and repeats: Huffman arrays of 4 symbols or fewer (sparse headers) */
        pc_state = 0x4444ull ^ n;
        for (size_t i = 0; i < n; ++i) d[i] = i > 64 && pc_rnd() % 3 == 0 ? d[i - 1 - pc_rnd() % 64] : (unsigned char)("acgt"[pc_rnd() % 4]);
        return;
    }
    if (kind != 9) { pc_data(kind, d, n); return; }
    pc_state = 0x1234567ull ^ n;
    for (size_t i = 0; i < n; ++i) {
        if (i > 5000 && pc_rnd() % 512 == 0) {
            size_t from = i - 1000 - pc_rnd() % 4000, l = 8 + pc_rnd() % 40;
            for (size_t k = 0; k < l && i < n; ++k, ++i) d[i] = d[from + k];
            if (i >= n) break;
        }
        uint32_t r = pc_rnd() % 100;
        d[i] = (unsigned char)(r < 30 ? 'a' + (int)(pc_rnd() % 8) : r < 70 ? 'k' + (int)(pc_rnd() % 12) : 'A' + (int)(pc_rnd() % 26));
    }
}

/* (scratch: a hook that sees every stream made here, e.g. to give it to another decoder) */
static void (*on_stream)(const unsigned char *s, size_t n, const unsigned char *d, size_t dn);

/* kind 10: a random byte, then 6 bytes from 8 back, over and over: every command one literal and a match of 6 (the
 * length array empty) */
static void data10(unsigned char *d, size_t n)
{
    pc_state = 99;
    for (size_t i = 0; i < n; ++i) d[i] = i < 8 || (i - 8) % 7 == 0 ? (unsigned char)pc_rnd() : d[i - 8];
}

/* (recorded once from this build: OOD_KAT=1 prints them) */
static const size_t KA_LEN[8] = { 2192, 14581, 515, 3923, 7393, 3010, 8736, 501 };
static const uint64_t KA_HASH[8] = { 0x20b86644ff5841c6ull, 0x504a4eb2a25cef58ull, 0xb33ab9259c240f5bull, 0xac39632a726e09e7ull, 0x924dac7ddc1f3bd7ull, 0x88ea2e8ec2c0491aull, 0xf7bcdb50c79afb13ull, 0x1c7dddd3c0a99501ull };

static const size_t KA3_LEN[8] = { 2498, 29327, 506, 4338, 13257, 3797, 17842, 419 };
static const uint64_t KA3_HASH[8] = { 0x80c4012fdeaf00c5ull, 0x4195c609cb1eb06cull, 0x5babab7fcf6aa93eull, 0x359a76704f8e2b38ull, 0xc9b13a820b1309f4ull, 0x7360bf2b52fbd39eull, 0xcc0beb101a9082f9ull, 0xcee377a9051145a0ull };

static const size_t KA4_LEN[8] = { 2192, 14581, 515, 3813, 7359, 2859, 8654, 370 };
static const uint64_t KA4_HASH[8] = { 0x39172a3e1ee714ecull, 0x34c94bfe205399f6ull, 0x7cd77d0065d2212dull, 0xd1015f98c5505560ull, 0xe3792f8ac6bdc9d6ull, 0x72cd5dbc60616ed2ull, 0xbec247ce4c585fb6ull, 0x7e7668c96b586024ull };

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

/* ---- checks ------------------------------------------------------------------------------------------------------ */

static size_t last_rec2;            /* the OOD/2 record's size of the last round trip */
static uint64_t last_model;         /* and the LZ chunks its model made */
static size_t last_rec3;            /* the OOD/3 record's size */
static uint64_t last_hdr;           /* Huffman headers predicted (OOD/4), counted over every round trip */

static int roundtrip(const unsigned char *s, size_t n, const unsigned char *d, size_t dn, ood_stats *st, size_t *recn_out, int quiet)
{
    if (on_stream) on_stream(s, n, d, dn);
    unsigned char *dec = malloc(dn + 1), *rec = NULL, *back = malloc(n + 1);
    char err[256];
    size_t recn = 0;
    int ok = ood_decode(s, n, dec, dn, err, sizeof err) == 0 && memcmp(dec, d, dn) == 0;
    if (!ok && !quiet) fprintf(stderr, "  decode: %s\n", err);
    if (ok) {
        ok = ood_record(s, n, d, dn, &rec, &recn, st, err, sizeof err) == 0;
        if (!ok && !quiet) fprintf(stderr, "  record: %s\n", err);
    }
    if (ok) {
        ok = ood_build(rec, recn, d, dn, back, n, err, sizeof err) == 0 && memcmp(back, s, n) == 0;
        if (!ok && !quiet) fprintf(stderr, "  build: %s\n", err);
        uint64_t rn, rdn;
        ok = ok && ood_record_sizes(rec, recn, &rn, &rdn) == 0 && rn == n && rdn == dn;
    }
    if (ok) {
        /* OOD/2: the parse by the model; made again bit for bit, never larger than OOD/1 by more than its body list */
        unsigned char *rec2 = NULL;
        size_t rec2n = 0;
        ood_stats s2;
        memset(&s2, 0, sizeof s2);
        ok = ood_record2(s, n, d, dn, &rec2, &rec2n, &s2, err, sizeof err) == 0;
        if (!ok && !quiet) fprintf(stderr, "  record2: %s\n", err);
        if (ok) {
            memset(back, 0, n);
            ok = ood_build(rec2, rec2n, d, dn, back, n, err, sizeof err) == 0 && memcmp(back, s, n) == 0;
            if (!ok && !quiet) fprintf(stderr, "  build2: %s\n", err);
            ok = ok && rec2n <= recn + 16 && rec2[5] == '2';
            last_rec2 = rec2n; last_model = s2.model_chunks;
            if (st) { st->model_chunks += s2.model_chunks; st->body_bytes += s2.body_bytes; }
        }
        free(rec2);
    }
    if (ok) {
        /* OOD/3: the model with a shallow finder; made again bit for bit, never larger than OOD/1 by more than its list */
        unsigned char *rec3 = NULL;
        size_t rec3n = 0;
        ok = ood_record3(s, n, d, dn, &rec3, &rec3n, NULL, err, sizeof err) == 0;
        if (!ok && !quiet) fprintf(stderr, "  record3: %s\n", err);
        if (ok) {
            memset(back, 0, n);
            ok = ood_build(rec3, rec3n, d, dn, back, n, err, sizeof err) == 0 && memcmp(back, s, n) == 0 && rec3n <= recn + 16 && rec3[5] == '3';
            if (!ok && !quiet) fprintf(stderr, "  build3: %s\n", err);
            last_rec3 = rec3n;
        }
        free(rec3);
    }
    if (ok) {
        /* OOD/4: the full model and the predicted headers: never larger than OOD/2 by more than a few bytes */
        unsigned char *rec4 = NULL;
        size_t rec4n = 0;
        ood_stats s4;
        memset(&s4, 0, sizeof s4);
        ok = ood_record4(s, n, d, dn, &rec4, &rec4n, &s4, err, sizeof err) == 0;
        if (!ok && !quiet) fprintf(stderr, "  record4: %s\n", err);
        if (ok) {
            memset(back, 0, n);
            ok = ood_build(rec4, rec4n, d, dn, back, n, err, sizeof err) == 0 && memcmp(back, s, n) == 0 && rec4n <= last_rec2 + 8 && rec4[5] == '4';
            if (!ok && !quiet) fprintf(stderr, "  build4: %s\n", err);
            last_hdr += s4.hdr_holes;
        }
        free(rec4);
    }
    if (recn_out) *recn_out = recn;
    free(dec); free(rec); free(back);
    return ok;
}

static void case_kraken(int kind, size_t n, kopt K, const int *qk, int nq, double maxshare)
{
    unsigned char *d = malloc(n + 1);
    data(kind, d, n);
    for (size_t at = 0, b = 0; at < n; at += OOD_BLOCK, ++b)   /* a one-byte quantum's block is one byte repeated */
        if (qk[b % (size_t)nq] == Q_FILL) memset(d + at, d[at], n - at < OOD_BLOCK ? n - at : OOD_BLOCK);
    ptest_buf s = stream(d, n, OOD_KRAKEN, &K, qk, nq);
    ood_stats st;
    memset(&st, 0, sizeof st);
    size_t recn = 0;
    int ok = roundtrip(s.p, s.n, d, n, &st, &recn, 0);
    CHECK(ok);
    CHECK(ood_codec(s.p, s.n) == OOD_KRAKEN);
    if (maxshare > 0) CHECK((double)recn < maxshare * (double)s.n);
    /* an LZ stream of these kinds: the model makes every LZ chunk's parse, and the record shrinks by most of the parse */
    int lzonly = nq == 1 && qk[0] == Q_LZ && kind != 0 && n > 1000;
    if (lzonly) CHECK(last_model >= 1 && last_rec2 < recn);
    if (!ok || (maxshare > 0 && (double)recn >= maxshare * (double)s.n) || (lzonly && !(last_model >= 1 && last_rec2 < recn)))
        fprintf(stderr, "  kraken kind %d n %zu mode %d scale %d lit %d: stream %zu record %zu, OOD/2 %zu (%llu chunks modeled)\n", kind, n, K.mode, K.scale, K.lit, s.n, recn, last_rec2, (unsigned long long)last_model);
    free(d); free(s.p);
}

/* every literal coding gives a hole: the record is the stream less (most of) its literals */
static void test_kraken(void)
{
    int lz[1] = { Q_LZ };
    static const int lits[] = { A_RAW, A_RAWLONG, A_HUFF2, A_HUFF4, A_HUFF2NEW, A_HUFF4NEW, A_RLE, A_RLEH, A_REC, A_HUFF2RUNS, A_HUFF4RUNS, A_HUFF2PM, A_HUFF4PM };
    for (size_t li = 0; li < sizeof lits / sizeof lits[0]; ++li)
        for (int mode = 0; mode < 2; ++mode) {
            kopt K = { mode, 0, lits[li], A_RAW };
            case_kraken(1, 50000, K, lz, 1, 0);
            case_kraken(3, 40000, K, lz, 1, 0);
            /* literals most of the stream: the record keeps about the parse (a raw literal array: all of them) */
            case_kraken(9, 60000, K, lz, 1, lits[li] == A_RAW || lits[li] == A_RAWLONG ? 0.2 : 0.5);
            case_kraken(2, 60000, K, lz, 1, 0);   /* runs: RLE arrays with long runs and copies */
        }
    /* commands coded, many lengths */
    {
        kopt K = { 0, 0, A_HUFF2NEW, A_HUFF2NEW };
        case_kraken(4, 120000, K, lz, 1, 0);
        case_kraken(2, 60000, K, lz, 1, 0);
        case_kraken(9, 60000, K, lz, 1, 0.5);
    }
    /* several chunks and blocks, matches across them */
    kopt K = { 0, 0, A_HUFF4NEW, A_HUFF2 };
    case_kraken(4, 700000, K, lz, 1, 0);
    case_kraken(9, 700000, K, lz, 1, 0.5);
    kopt K1 = { 1, 0, A_HUFF2NEW, A_RAW };
    case_kraken(1, 300001, K1, lz, 1, 0);
    /* every quantum kind in one stream */
    int all[6] = { Q_LZ, Q_STOREDBLOCK, Q_FILL, Q_ENTROPY, Q_LZ, Q_STOREDQ };
    case_kraken(1, 5 * OOD_BLOCK + 1000, K, all, 6, 0);
    int ent[1] = { Q_ENTROPY };
    case_kraken(9, 200000, K, ent, 1, 0.05);
    /* random bytes: stored chunks or quanta, nothing of them kept */
    case_kraken(0, 100000, K, lz, 1, 0.01);
    /* tiny streams */
    case_kraken(1, 9, K, lz, 1, 0);
    case_kraken(1, 3, K, lz, 1, 0);
    int fill[1] = { Q_FILL };
    case_kraken(2, 1000, K, fill, 1, 0);
}

/* OOD/2's records are the format: known answers (the record's size and hash) for streams of this writer, so a change
 * to the model is a new layout, never a quiet one; an empty length array before the raw bits (a hole where an empty
 * payload is); a chunk the model refuses (its raw bits padded with ones) keeps its parse and the next chunk is modeled
 * from the probabilities as they were before it */
static void test_ood2(void)
{
    static const struct { int kind; size_t n; kopt K; size_t len; uint64_t hash; } KA[] = {
        { 1, 50000, { 0, 0, A_HUFF2NEW, A_RAW }, 0, 0 },
        { 4, 300000, { 1, 0, A_HUFF4NEW, A_HUFF2 }, 0, 0 },
        { 9, 60000, { 0, 0, A_RLEH, A_HUFF2RUNS }, 0, 0 },
        { 1, 90000, { 0, 0, A_HUFF4PM, A_HUFF2PM }, 0, 0 },
        { 11, 70000, { 1, 0, A_HUFF2PM, A_HUFF2PM }, 0, 0 },   /* (raw literals: arrays of the four symbols, sparse headers) */
        { 3, 120000, { 1, 0, A_HUFF2PM, A_HUFF4PM }, 0, 0 },
        { 4, 150000, { 0, 0, A_HUFF4PM, A_HUFF2PM }, 0, 0 },
        { 2, 50000, { 0, 0, A_HUFF2PM, A_HUFF2PM }, 0, 0 },
    };
    int lz[1] = { Q_LZ };
    char err[256];
    for (size_t i = 0; i < sizeof KA / sizeof KA[0]; ++i) {
        unsigned char *d = malloc(KA[i].n);
        data(KA[i].kind, d, KA[i].n);
        ptest_buf s = stream(d, KA[i].n, OOD_KRAKEN, &KA[i].K, lz, 1);
        unsigned char *r; size_t rn;
        CHECK(ood_record2(s.p, s.n, d, KA[i].n, &r, &rn, NULL, err, sizeof err) == 0);
        if (getenv("OOD_KAT")) printf("        { %d, %zu, ... }, %zu, 0x%016llxull\n", KA[i].kind, KA[i].n, rn, (unsigned long long)fnv(r, rn));
        else CHECK(rn == KA_LEN[i] && fnv(r, rn) == KA_HASH[i]);
        free(r);
        CHECK(ood_record3(s.p, s.n, d, KA[i].n, &r, &rn, NULL, err, sizeof err) == 0);
        if (getenv("OOD_KAT")) printf("        OOD/3 %zu, 0x%016llxull\n", rn, (unsigned long long)fnv(r, rn));
        else CHECK(rn == KA3_LEN[i] && fnv(r, rn) == KA3_HASH[i]);
        free(r);
        CHECK(ood_record4(s.p, s.n, d, KA[i].n, &r, &rn, NULL, err, sizeof err) == 0);
        if (getenv("OOD_KAT")) printf("        OOD/4 %zu, 0x%016llxull\n", rn, (unsigned long long)fnv(r, rn));
        else CHECK(rn == KA4_LEN[i] && fnv(r, rn) == KA4_HASH[i]);
        free(r); free(d); free(s.p);
    }
    {   /* Kraken's own lengths and headers (package-merge, its header choice): OOD/4 makes them again from the symbols */
        size_t n = 80000;
        unsigned char *d = malloc(n);
        data(1, d, n);
        kopt K = { 0, 0, A_HUFF2PM, A_HUFF4PM };
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, lz, 1);
        size_t recn;
        ood_stats st;
        memset(&st, 0, sizeof st);
        uint64_t h0 = last_hdr;
        CHECK(roundtrip(s.p, s.n, d, n, &st, &recn, 0));
        CHECK(last_hdr - h0 >= 2);
        free(d); free(s.p);
    }
    {   /* a header whose shortest forced bits tie (Kraken takes the fewest): an entropy-only chunk of such bytes */
        size_t n = 6000;
        unsigned char *d = malloc(n);
        int found = 0;
        for (uint64_t seed = 1; seed < 20000 && !found; ++seed) {
            /* symbols 0..nsym-1 by a power law of random steepness (a few attempts find lengths whose forced bits tie) */
            pc_state = seed * 0x9E3779B97F4A7C15ull;
            int nsym = 5 + (int)(pc_rnd() % 120), steep = 1 + (int)(pc_rnd() % 4);
            for (size_t i = 0; i < n; ++i) {
                uint32_t r = pc_rnd() % 4096, v = r;
                for (int k = 1; k < steep; ++k) v = v * r / 4096;
                d[i] = (unsigned char)(v * (uint32_t)nsym / 4096);
            }
            uint8_t len[256];
            if (pm_lengths_test(d, n, len) < 5) continue;
            size_t nb[4];
            for (int f = 0; f < 4; ++f) { mw t; memset(&t, 0, sizeof t); huff_header(&t, len, 1, f); nb[f] = t.b.n * 8 + (size_t)t.cnt; free(t.b.p); }
            size_t mn = nb[0]; for (int f = 1; f < 4; ++f) if (nb[f] < mn) mn = nb[f];
            int ties = 0; for (int f = 0; f < 4; ++f) ties += nb[f] == mn;
            found = ties >= 2;
        }
        CHECK(found);
        if (getenv("OOD_KAT")) printf("tie found: %d\n", found);
        if (found) {
            kopt K = { 0, 0, A_HUFF2PM, A_RAW };
            int ent[1] = { Q_ENTROPY };
            ptest_buf s = stream(d, n, OOD_KRAKEN, &K, ent, 1);
            size_t recn;
            ood_stats st;
            memset(&st, 0, sizeof st);
            uint64_t h0 = last_hdr;
            CHECK(roundtrip(s.p, s.n, d, n, &st, &recn, 0));
            CHECK(last_hdr - h0 == 1);
            free(s.p);
        }
        free(d);
    }
    {   /* the length array empty */
        size_t n = 40000;
        unsigned char *d = malloc(n);
        data10(d, n);
        kopt K = { 0, 0, A_HUFF2NEW, A_RAW };
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, lz, 1);
        size_t recn;
        ood_stats st;
        memset(&st, 0, sizeof st);
        CHECK(roundtrip(s.p, s.n, d, n, &st, &recn, 0));
        CHECK(last_model == 1 && last_rec2 * 4 < recn);
        free(d); free(s.p);
    }
    {   /* two chunks, the first refused by the model */
        size_t n = 200000;
        unsigned char *d = malloc(n);
        data(1, d, n);
        kopt K = { 0, 0, A_HUFF2NEW, A_HUFF2 };
        dirty_pad = 1;
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, lz, 1);
        dirty_pad = 0;
        size_t recn;
        ood_stats st;
        memset(&st, 0, sizeof st);
        CHECK(roundtrip(s.p, s.n, d, n, &st, &recn, 0));
        CHECK(last_model == 1);
        free(d); free(s.p);
    }
}

/* what this decoder does not read is refused, never misread: the scaled offset coding, other codecs */
static void test_refused(void)
{
    size_t n = 60000;
    unsigned char *d = malloc(n), *dec = malloc(n);
    data(1, d, n);
    char err[256];
    int lz[1] = { Q_LZ };
    for (int scale = 1; scale <= 2; ++scale) {
        kopt K = { 0, scale, A_HUFF2NEW, A_RAW };
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, lz, 1);
        CHECK(ood_decode(s.p, s.n, dec, n, err, sizeof err) != 0 && strstr(err, "scaled"));
        unsigned char *rec; size_t recn;
        CHECK(ood_record(s.p, s.n, d, n, &rec, &recn, NULL, err, sizeof err) != 0);
        free(s.p);
    }
    {   /* raw bit streams that leave a byte between them */
        kopt K = { 0, 0, A_HUFF2NEW, A_RAW };
        pad_bits = 1;
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, lz, 1);
        pad_bits = 0;
        CHECK(ood_decode(s.p, s.n, dec, n, err, sizeof err) != 0 && strstr(err, "meet"));
        free(s.p);
    }
    static const int codecs[] = { OOD_LZNA, OOD_MERMAID, OOD_SELKIE, OOD_LEVIATHAN };
    for (int i = 0; i < 4; ++i) {
        kopt K = { 0, 0, A_HUFF2NEW, A_RAW };
        ptest_buf s = stream(d, n, codecs[i], &K, lz, 1);
        CHECK(ood_codec(s.p, s.n) == codecs[i]);
        CHECK(ood_decode(s.p, s.n, dec, n, err, sizeof err) != 0 && strstr(err, "not read"));
        free(s.p);
    }
    free(d); free(dec);
}

/* damage: a stream cut, flipped or lengthened is refused or decodes to other bytes, never crashes; a record for other
 * bytes, cut or flipped is refused or builds other bytes */
static void test_damage(void)
{
    size_t n = 90000;
    unsigned char *d = malloc(n), *dec = malloc(n), *back = malloc(n * 2);
    pc_data(1, d, n);
    kopt K = { 0, 0, A_HUFF2NEW, A_HUFF2 };
    int lz[1] = { Q_LZ };
    ptest_buf s = stream(d, n, OOD_KRAKEN, &K, lz, 1);
    char err[256];
    CHECK(ood_decode(s.p, s.n, dec, n, err, sizeof err) == 0 && memcmp(dec, d, n) == 0);
    CHECK(ood_decode(s.p, s.n - 1, dec, n, err, sizeof err) != 0);
    CHECK(ood_decode(s.p, s.n, dec, n - 1, err, sizeof err) != 0);
    CHECK(ood_decode(s.p, s.n, dec, 0, err, sizeof err) != 0);
    unsigned char *m = malloc(s.n + 8);
    memcpy(m, s.p, s.n); m[s.n] = 0;
    CHECK(ood_decode(m, s.n + 1, dec, n, err, sizeof err) != 0);
    int refused = 0;
    pc_state = 7;
    for (int t = 0; t < 300; ++t) {
        memcpy(m, s.p, s.n);
        size_t at = pc_rnd() % s.n;
        m[at] ^= (unsigned char)(1u << (pc_rnd() % 8));
        if (ood_decode(m, s.n, dec, n, err, sizeof err) != 0 || memcmp(dec, d, n) != 0) refused++;
    }
    CHECK(refused > 250);
    CHECK(ood_codec(m, 1) == -1);
    m[0] = 0x8C; m[1] = 7;
    CHECK(ood_codec(m, 2) == -1);
    /* records */
    unsigned char *rec;
    size_t recn;
    int made = ood_record(s.p, s.n, d, n, &rec, &recn, NULL, err, sizeof err) == 0;
    CHECK(made);
    if (!made) { free(m); free(d); free(dec); free(back); free(s.p); return; }
    unsigned char *other = malloc(n);
    memcpy(other, d, n); other[n / 2] ^= 1;   /* (one byte: the stream may hold it in a match) */
    unsigned char *r2; size_t r2n;
    CHECK(ood_record(s.p, s.n, other, n, &r2, &r2n, NULL, err, sizeof err) != 0);
    CHECK(ood_build(rec, recn, d, n, back, s.n, err, sizeof err) == 0 && memcmp(back, s.p, s.n) == 0);
    CHECK(ood_build(rec, recn, d, n, back, s.n - 1, err, sizeof err) != 0);
    CHECK(ood_build(rec, recn - 1, d, n, back, s.n, err, sizeof err) != 0);
    CHECK(ood_build(rec, recn, d, n - 1, back, s.n, err, sizeof err) != 0);
    CHECK(ood_build(rec, 7, d, n, back, s.n, err, sizeof err) != 0);
    /* built from other bytes, the literal holes take them: the stream differs, or is refused */
    for (size_t i = 0; i < n; ++i) other[i] = (unsigned char)(d[i] ^ 0x55);
    int r = ood_build(rec, recn, other, n, back, s.n, err, sizeof err);
    CHECK(r != 0 || memcmp(back, s.p, s.n) != 0);
    int bad = 0;
    unsigned char *rr = malloc(recn);
    for (int t = 0; t < 200; ++t) {
        memcpy(rr, rec, recn);
        size_t at = 8 + pc_rnd() % (recn - 8);
        rr[at] ^= (unsigned char)(1u << (pc_rnd() % 8));
        if (ood_build(rr, recn, d, n, back, s.n * 2, err, sizeof err) != 0 || memcmp(back, s.p, s.n) != 0) bad++;
    }
    CHECK(bad == 200);
    /* a hole one byte longer and the next gap one shorter: the holes no longer lie on the stream's payloads */
    {
        size_t i = 8, v[3 + 2 * 64], nv = 3;
        for (size_t k = 0; k < nv; ++k) {
            v[k] = 0; int sh = 0;
            while (rec[i] & 0x80) { v[k] |= (size_t)(rec[i++] & 0x7f) << sh; sh += 7; }
            v[k] |= (size_t)rec[i++] << sh;
            if (k == 2) nv = 3 + 2 * (v[2] < 64 ? v[2] : 64);
        }
        CHECK(v[2] >= 1);
        if (v[2] >= 1 && v[2] <= 64) {
            /* the first hole one byte longer, the kept byte after it gone: it lies where the payload starts, too long */
            ptest_buf w = { 0 };
            put(&w, rec, 8);
            v[4]++;
            for (size_t k = 0; k < nv; ++k) { size_t x = v[k]; while (x >= 0x80) { put1(&w, (unsigned)(x | 0x80) & 0xff); x >>= 7; } put1(&w, (unsigned)x); }
            put(&w, rec + i, v[3]);
            put(&w, rec + i + v[3] + 1, recn - i - v[3] - 1);
            CHECK(ood_build(w.p, w.n, d, n, back, s.n * 2, err, sizeof err) != 0);
            free(w.p);
        }
    }
    /* OOD/2: flipped bodies or holes are refused or build other bytes; cut, it is refused */
    {
        unsigned char *r2; size_t r2n2;
        CHECK(ood_record2(s.p, s.n, d, n, &r2, &r2n2, NULL, err, sizeof err) == 0);
        if (r2) {
            CHECK(ood_build(r2, r2n2 - 1, d, n, back, s.n * 2, err, sizeof err) != 0);
            unsigned char *rq = malloc(r2n2);
            int bad2 = 0;
            for (int t = 0; t < 200; ++t) {
                memcpy(rq, r2, r2n2);
                size_t at = 8 + pc_rnd() % (r2n2 - 8);
                rq[at] ^= (unsigned char)(1u << (pc_rnd() % 8));
                if (ood_build(rq, r2n2, d, n, back, s.n * 2, err, sizeof err) != 0 || memcmp(back, s.p, s.n) != 0) bad2++;
            }
            CHECK(bad2 == 200);
            /* the last 40 bytes are the end of a body: flipped there, the parse differs or does not decode */
            int badb = 0;
            for (int t = 0; t < 40; ++t) {
                memcpy(rq, r2, r2n2);
                rq[r2n2 - 1 - (size_t)t] ^= 0x10;
                if (ood_build(rq, r2n2, d, n, back, s.n * 2, err, sizeof err) != 0 || memcmp(back, s.p, s.n) != 0) badb++;
            }
            CHECK(badb >= 30);
            free(rq); free(r2);
        }
    }
    free(rr); free(rec); free(other); free(m); free(d); free(dec); free(back); free(s.p);
}

static void real_file(const char *path)
{
    size_t n;
    unsigned char *f = ptest_slurp(path, &n);
    if (!f || n < 10) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); free(f); return; }
    uint64_t dn = 0;
    for (int i = 7; i >= 0; --i) dn = dn << 8 | f[i];
    unsigned char *d = malloc(dn + 1);
    char err[256];
    if (ood_decode(f + 8, n - 8, d, (size_t)dn, err, sizeof err)) { fprintf(stderr, "  %s: %s\n", path, err); CHECK(0); free(d); free(f); return; }
    ood_stats st;
    memset(&st, 0, sizeof st);
    size_t recn = 0;
    int ok = roundtrip(f + 8, n - 8, d, (size_t)dn, &st, &recn, 0);
    CHECK(ok);
    printf("%s: %zu bytes, %llu decoded, record %zu (%.1f%%), OOD/2 %zu (%.1f%%; %llu chunks modeled), holes %llu, literal arrays kept %llu\n", path, n - 8,
           (unsigned long long)dn, recn, 100.0 * (double)recn / (double)(n - 8), last_rec2, 100.0 * (double)last_rec2 / (double)(n - 8),
           (unsigned long long)last_model, (unsigned long long)st.holes, (unsigned long long)st.kept_lit);
    free(d); free(f);
}


/* ---- FORMS (arc-oodle-e): OOD/F records, parameters only ------------------------------------------------------- */

/* the OOD/F record of s for d, made again bit for bit from it; 0 when ood_form refuses s */
static int form_trip(const ptest_buf *s, const unsigned char *d, size_t n, unsigned char **rec_out, size_t *recn_out)
{
    unsigned char *rec = NULL;
    size_t recn = 0;
    if (ood_form(s->p, s->n, d, n, &rec, &recn) != 0) { CHECK(rec == NULL); return 0; }
    uint64_t on = 0, odn = 0;
    CHECK(ood_form_sizes(rec, recn, &on, &odn) == 0 && on == s->n && odn == n);
    CHECK(ood_record_sizes(rec, recn, &on, &odn) != 0);   /* (not an OOD/1 to OOD/4 record) */
    unsigned char *out = malloc(s->n + 16);
    char err[256] = "";
    int ok = ood_form_build(rec, recn, d, n, out, s->n + 16, err, sizeof err) == 0 && memcmp(out, s->p, s->n) == 0;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  form build: %s\n", err);
    free(out);
    if (rec_out) { *rec_out = rec; *recn_out = recn; } else free(rec);
    return 1;
}

static void test_forms(void)
{
    kopt K = { 1, 0, A_RAW, A_RAW };
    char err[256];
    /* a fill of 64 KiB: its record exactly (magic, sizes 6 and 65536, the header pair and form 3) */
    {
        size_t n = 65536;
        unsigned char *d = malloc(n);
        memset(d, 0x5A, n);
        int q[1] = { Q_FILL };
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, q, 1);
        CHECK(s.n == 6);
        unsigned char *rec = NULL;
        size_t recn = 0;
        CHECK(form_trip(&s, d, n, &rec, &recn));
        static const unsigned char want[] = { 'V', 'G', 'O', 'O', 'D', 'F', '1', 0, 6, 0x80, 0x80, 0x04, 0x8C, 0x06, 3 };
        CHECK(rec && recn == sizeof want && memcmp(rec, want, sizeof want) == 0);
        /* a record whose stated compressed size is not the forms' is refused; so is another form number or header */
        if (rec && recn == sizeof want) {
            unsigned char bad[sizeof want];
            uint64_t on, odn;
            unsigned char *out = malloc(64);
            memcpy(bad, rec, recn); bad[8] = 7;
            CHECK(ood_form_sizes(bad, recn, &on, &odn) != 0 && ood_form_build(bad, recn, d, n, out, 64, err, sizeof err) != 0);
            memcpy(bad, rec, recn); bad[14] = 4;
            CHECK(ood_form_sizes(bad, recn, &on, &odn) != 0);
            memcpy(bad, rec, recn); bad[13] = 0x86;   /* checksums: not a form */
            CHECK(ood_form_sizes(bad, recn, &on, &odn) != 0);
            memcpy(bad, rec, recn); bad[12] = 0xCC;   /* a stored block's header under form 3 */
            CHECK(ood_form_sizes(bad, recn, &on, &odn) != 0);
            CHECK(ood_form_sizes(rec, recn - 1, &on, &odn) != 0);
            /* other decoded bytes: not one byte repeated, so not built; another size is refused */
            d[100] ^= 1;
            CHECK(ood_form_build(rec, recn, d, n, out, 64, err, sizeof err) != 0);
            unsigned char *r3 = NULL;
            size_t r3n = 0;
            CHECK(ood_form(s.p, s.n, d, n, &r3, &r3n) != 0 && r3 == NULL);
            d[100] ^= 1;
            CHECK(ood_form_build(rec, recn, d, n - 1, out, 64, err, sizeof err) != 0);
            free(out);
        }
        free(rec); free(s.p); free(d);
    }
    /* stored quanta, stored blocks, fills, over several blocks; each is a form, made again from its record */
    {
        size_t n = 3 * OOD_BLOCK + 12345;
        unsigned char *d = malloc(n);
        data(1, d, n);
        memset(d + OOD_BLOCK, 0, OOD_BLOCK);   /* block 1: a fill */
        int q[4] = { Q_STOREDQ, Q_FILL, Q_STOREDBLOCK, Q_STOREDQ };
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, q, 4);
        unsigned char *rec = NULL;
        size_t recn = 0;
        CHECK(form_trip(&s, d, n, &rec, &recn));
        CHECK(rec && recn == 8 + 3 + 3 + 4 * 3);   /* parameters only: a few bytes for 800 KiB */
        /* one of its stored bytes changed: not this content's form */
        d[5] ^= 0x10;
        unsigned char *r2 = NULL;
        size_t r2n = 0;
        CHECK(ood_form(s.p, s.n, d, n, &r2, &r2n) != 0 && r2 == NULL);
        d[5] ^= 0x10;
        /* a byte after the stream, a stream cut short: not a form */
        ptest_buf longer = { 0 };
        ptest_buf_write(&longer, s.p, s.n);
        put1(&longer, 0);
        CHECK(ood_form(longer.p, longer.n, d, n, &r2, &r2n) != 0);
        CHECK(ood_form(s.p, s.n - 1, d, n, &r2, &r2n) != 0);
        free(longer.p); free(rec); free(s.p); free(d);
    }
    /* the last block short of 256 KiB, stored as a quantum and as a block */
    for (int k = 0; k < 2; ++k) {
        size_t n = 4689;
        unsigned char *d = malloc(n);
        data(2, d, n);
        int q[1] = { k ? Q_STOREDBLOCK : Q_STOREDQ };
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, q, 1);
        CHECK(s.n == n + (k ? 2u : 5u));
        CHECK(form_trip(&s, d, n, NULL, NULL));
        free(s.p); free(d);
    }
    /* LZ and entropy-only chunks are the encoder's decisions: no form */
    static const int kinds[2] = { Q_LZ, Q_ENTROPY };
    for (int k = 0; k < 2; ++k) {
        size_t n = 70000;
        unsigned char *d = malloc(n), *dec = malloc(n);
        data(1, d, n);
        int q[1] = { kinds[k] };
        ptest_buf s = stream(d, n, OOD_KRAKEN, &K, q, 1);
        CHECK(ood_decode(s.p, s.n, dec, n, err, sizeof err) == 0 && memcmp(dec, d, n) == 0);
        CHECK(!form_trip(&s, d, n, NULL, NULL));
        free(s.p); free(d); free(dec);
    }
    /* another codec's stored block, a stored block with checksums: not a form */
    {
        size_t n = 1000;
        unsigned char *d = malloc(n);
        data(2, d, n);
        int q[1] = { Q_STOREDBLOCK };
        ptest_buf s = stream(d, n, OOD_MERMAID, &K, q, 1);
        CHECK(!form_trip(&s, d, n, NULL, NULL));
        free(s.p);
        s = stream(d, n, OOD_KRAKEN, &K, q, 1);
        s.p[1] |= 0x80;
        CHECK(!form_trip(&s, d, n, NULL, NULL));
        free(s.p); free(d);
    }
}

int main(int argc, char **argv)
{
    test_kraken();
    test_forms();
    test_ood2();
    test_refused();
    test_damage();
    for (int i = 1; i < argc; ++i) real_file(argv[i]);
    return PTEST_DONE();
}
