/* arjenc.c - ARJ 2.x's encoder for method 1, made again exactly (arjenc.h).
 *
 * The Huffman part (make_tree, make_len, make_code, the table writers and send_block's order) is adapted from
 * Haruhiko Okumura's ar002 (1990), released by its author to the public domain: "ar002 -- written by Haruhiko Okumura
 * and released to the public domain". The parse is our own code. No ARJ code was read: every rule below was found by
 * differential testing against ARJ 2.41a and 2.50a run as black boxes under DOSBox-X (agent arj, 12-29; probe scripts in
 * the report arj.md), and each rule says how.
 *
 * HUFFMAN BLOCKS (ar002's). Tokens go to a 16,384-byte buffer (one flag byte per eight tokens, a literal one byte, a match
 * three); a block is sent when a new flag group would start at buffer position 16,360 or more, and at the end; then seven
 * zero bits. Found: every real block measured 16,360 to 16,373 buffer bytes; ar002's tables built from each real block's
 * frequencies equal ARJ's (164 blocks of README.TXT and GROUPA.PIG), and whole streams then came out equal.
 *
 * THE PARSE.
 * - Hash of the three bytes at a position: ((c0 << 10) ^ (c1 << 5) ^ c2) & 0x3FFF for files of 16,384 bytes or more,
 *   ((c0 << 8) ^ (c1 << 4) ^ c2) & 0xFFF for smaller ones. Found by group-testing random trigrams for chain collisions
 *   (a colliding trigram placed before a planted far match hides it), fitting the collisions, and the switch by planting
 *   one 12-bit-only collider in files of 16,380 to 16,390 bytes (it counts below 16,384, not from 16,384).
 * - Every position is inserted, newest first. A search walks the chain from the newest: an entry is compared only when
 *   the two bytes at offsets best-1 and best (best starts at 2) equal the current position's; the longest match wins,
 *   the nearest on ties; a match of 3 farther than 16,385 back is not taken. Found from 6,000 real decisions and the
 *   real streams (a one-byte check left 108 mismatches in 20 MB, the two-byte check 11).
 * - The walk's budget: entries are counted in groups of `group`; an entry that passes the check and leaves a match of 3
 *   or more ends its group (its group's entries are counted then); the walk stops at the end of a group when the count
 *   reaches `depth`. If it stops with no match found yet, one more entry is examined. Found with planted chains: 257
 *   plain entries reachable (2.41a), and colliders placed before the first match costing in steps of 4 (2.41a) or 6
 *   (2.50a) target ranks, colliders placed after it one each; the "one more" from walks with no match (real files).
 * - Window: at most 26,622 back. Found with a planted match at distances 26,619 to 26,624.
 * - Buffer: hist + 5,120 bytes (31,744 in -m1). At the top of each token (literal or match) at position t: when
 *   t >= base + hist + 5,120 - 516 and the file goes on past base + hist + 5,120, base += 5,120; when t >= n - 516,
 *   base = max(base, t - (hist - 518)). (-jm and -jm1: hist 27,136, found from their end-of-file cap of 26,619 against
 *   -m1's 26,107, and from real streams; no refused zone at distance 26,620 appears in them.) A search uses the base
 *   set at the top of the token it is made in (the lazy search at p+1 at p's top, the search after a match at the match's
 *   top) and never reaches before base. Found with one planted match at distance 26,620 refused exactly for positions
 *   31,229 to 31,739 and again every 5,120 (two contents), with matches that cross a slide point (the slide waits for
 *   the next token), and near the end of files (a cap of 26,107 from 516 bytes before the end).
 * - Bytes past the end: compares run on into ARJ's buffer, so a candidate is measured against what the buffer holds
 *   there: the file's own bytes 5,120 earlier when the buffer slid, otherwise the caller's stale bytes. Found from
 *   README.TXT's last match. The length is then cut to what is left of the file.
 * - Lazy evaluation, one step: with a match (l, d) at p and (l2, d2) at p+1, a literal is sent when l2 > l + 1, or
 *   l2 = l + 1 and d2 - 1 < 2 (d - 1). Found from real decisions (the ratio boundary, and the cases d = 13 / d2 = 25 and
 *   d = 146 / d2 = 291 that keep the match).
 */
#include "arjenc.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NC 510
#define NP 17
#define NT 19
#define CBIT 9
#define PBIT 5
#define TBIT 5
#define BUFSIZ_H 16384u
#define RING 32768u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

size_t arjenc_modes(unsigned v, arjenc_mode *m, size_t cap)
{
    static const arjenc_mode v6[] = { { 4, 256, 26624 }, { 4, 3000, 27136 }, { 4, 512, 27136 },
                                      { 6, 260, 26624 }, { 6, 3000, 27136 }, { 6, 512, 27136 } };
    static const arjenc_mode v7[] = { { 6, 260, 26624 }, { 6, 3000, 27136 }, { 6, 512, 27136 },
                                      { 4, 256, 26624 }, { 4, 3000, 27136 }, { 4, 512, 27136 } };
    const arjenc_mode *s = v >= 7 ? v7 : v6;
    size_t n = 6 < cap ? 6 : cap;
    memcpy(m, s, n * sizeof *m);
    return n;
}

typedef struct enc {
    const uint8_t *w;
    size_t n;
    uint8_t stale[600];
    unsigned hm, ha, hb;
    int32_t *head, *prv;
    size_t ins;
    long base;            /* the buffer's first position */
    unsigned group, depth;
    long hist;            /* the history kept when the buffer slides (26,624; 27,136 in -jm and -jm1) */
    /* bit output */
    uint8_t *ob;
    size_t on, ocap;
    uint32_t bitbuf;
    unsigned bitcnt;
    int fail;
    /* huffman (ar002) */
    uint16_t left[2 * NC - 1], right[2 * NC - 1];
    int hn, heapsize;
    int16_t heap[NC + 1];
    uint16_t *freq, *sortptr, len_cnt[17];
    uint8_t *len;
    int depth_;
    uint8_t c_len[NC], pt_len[NT];
    uint16_t c_freq[2 * NC - 1], c_code[NC], p_freq[2 * NP - 1], pt_code[NT], t_freq[2 * NT - 1];
    uint8_t buf[BUFSIZ_H];
    unsigned output_pos, output_mask, cpos;
} enc;

static inline uint8_t at(const enc *e, size_t i) { return i < e->n ? e->w[i] : e->stale[i - e->n < sizeof e->stale ? i - e->n : 0]; }
static inline unsigned hash(const enc *e, size_t p) { return (((unsigned)e->w[p] << e->ha) ^ ((unsigned)e->w[p + 1] << e->hb) ^ e->w[p + 2]) & e->hm; }

static void insert_to(enc *e, size_t p)
{
    for (; e->ins < p && e->ins + 3 <= e->n; ++e->ins) {
        unsigned h = hash(e, e->ins);
        e->prv[e->ins & (RING - 1)] = e->head[h];
        e->head[h] = (int32_t)e->ins;
    }
}

static void looptop(enc *e, long t)
{
    if (t >= e->base + e->hist + 5120 - 516 && (size_t)(e->base + e->hist + 5120) < e->n) e->base += 5120;
    if (t >= (long)e->n - 516) { long s = t - (e->hist - 518); if (s > e->base) e->base = s; }
}

/* the match at p: its length (0: none) and distance */
static int find(enc *e, size_t p, long base, unsigned *dist)
{
    insert_to(e, p);
    *dist = 0;
    if (p + 3 > e->n) return 0;
    int best = 2, last = 0;
    long q = e->head[hash(e, p)];
    unsigned cnt = 0, k = 0;
    while (q >= 0) {
        if ((long)p - q > 26622 || q < base) break;
        k++;
        int stop = 0;
        size_t uq = (size_t)q;
        if (at(e, uq + best) == at(e, p + best) && at(e, uq + best - 1) == at(e, p + best - 1)) {
            int m = 0;
            while (m < 256 && at(e, uq + m) == at(e, p + m)) m++;
            if (m > best && !(m == 3 && p - uq > 16385)) {
                best = m;
                *dist = (unsigned)(p - uq);
                if (m == 256) break;
            }
            if (best >= 3) { cnt += k; k = 0; if (cnt >= e->depth) stop = 1; }
            else if (k == e->group) { cnt += k; k = 0; if (cnt >= e->depth) stop = 1; }
        } else if (k == e->group) { cnt += k; k = 0; if (cnt >= e->depth) stop = 1; }
        if (last) break;
        if (stop) { if (best < 3) last = 1; else break; }
        q = e->prv[uq & (RING - 1)];
        if (q >= (long)uq) break;   /* a link to a newer position: the ring has moved on */
    }
    if (best < 3) return 0;
    if ((size_t)best > e->n - p) best = (int)(e->n - p);
    return best >= 3 ? best : 0;
}

/* ---- bits ---- */
static void putbits(enc *e, int nb, unsigned x)
{
    while (nb > 0) {
        int k = nb > 8 ? 8 : nb;
        nb -= k;
        e->bitbuf = (e->bitbuf << k) | ((x >> nb) & ((1u << k) - 1));
        e->bitcnt += (unsigned)k;
        while (e->bitcnt >= 8) {
            if (e->on == e->ocap) {
                size_t c = e->ocap ? e->ocap * 2 : 65536;
                uint8_t *q = realloc(e->ob, c);
                if (!q) { e->fail = 1; e->bitcnt = 0; return; }
                e->ob = q; e->ocap = c;
            }
            e->ob[e->on++] = (uint8_t)(e->bitbuf >> (e->bitcnt - 8));
            e->bitcnt -= 8;
        }
    }
}

/* ---- ar002's tree (public domain, H. Okumura), adapted ---- */
static void count_len(enc *e, int i)
{
    if (i < e->hn) e->len_cnt[e->depth_ < 16 ? e->depth_ : 16]++;
    else { e->depth_++; count_len(e, e->left[i]); count_len(e, e->right[i]); e->depth_--; }
}
static void make_len(enc *e, int root)
{
    int i, k;
    unsigned cum = 0;
    for (i = 0; i <= 16; i++) e->len_cnt[i] = 0;
    count_len(e, root);
    for (i = 16; i > 0; i--) cum += (unsigned)e->len_cnt[i] << (16 - i);
    while ((cum & 0xffff) != 0) {
        e->len_cnt[16]--;
        for (i = 15; i > 0; i--) if (e->len_cnt[i]) { e->len_cnt[i]--; e->len_cnt[i + 1] += 2; break; }
        cum--;
    }
    for (i = 16; i > 0; i--) { k = e->len_cnt[i]; while (--k >= 0) e->len[*e->sortptr++] = (uint8_t)i; }
}
static void downheap(enc *e, int i)
{
    int j, k = e->heap[i];
    while ((j = 2 * i) <= e->heapsize) {
        if (j < e->heapsize && e->freq[e->heap[j]] > e->freq[e->heap[j + 1]]) j++;
        if (e->freq[k] <= e->freq[e->heap[j]]) break;
        e->heap[i] = e->heap[j];
        i = j;
    }
    e->heap[i] = (int16_t)k;
}
static void make_code(enc *e, int nn, const uint8_t *lp, uint16_t *code)
{
    uint16_t start[18];
    start[1] = 0;
    for (int i = 1; i <= 16; i++) start[i + 1] = (uint16_t)((start[i] + e->len_cnt[i]) << 1);
    for (int i = 0; i < nn; i++) code[i] = start[lp[i]]++;
}
static int make_tree(enc *e, int nparm, uint16_t *fp, uint8_t *lp, uint16_t *code)
{
    int i, j, k = 0, avail;
    e->hn = nparm; e->freq = fp; e->len = lp; avail = nparm; e->heapsize = 0; e->heap[1] = 0;
    for (i = 0; i < nparm; i++) { lp[i] = 0; if (fp[i]) e->heap[++e->heapsize] = (int16_t)i; }
    if (e->heapsize < 2) { code[e->heap[1]] = 0; return e->heap[1]; }
    for (i = e->heapsize / 2; i >= 1; i--) downheap(e, i);
    e->sortptr = code;
    do {
        i = e->heap[1];
        if (i < nparm) *e->sortptr++ = (uint16_t)i;
        e->heap[1] = e->heap[e->heapsize--];
        downheap(e, 1);
        j = e->heap[1];
        if (j < nparm) *e->sortptr++ = (uint16_t)j;
        k = avail++;
        fp[k] = (uint16_t)(fp[i] + fp[j]);
        e->heap[1] = (int16_t)k;
        downheap(e, 1);
        e->left[k] = (uint16_t)i; e->right[k] = (uint16_t)j;
    } while (e->heapsize > 1);
    e->sortptr = code;
    make_len(e, k);
    make_code(e, nparm, lp, code);
    return k;
}
static void count_t_freq(enc *e)
{
    int i, k, nn = NC, count;
    for (i = 0; i < NT; i++) e->t_freq[i] = 0;
    while (nn > 0 && e->c_len[nn - 1] == 0) nn--;
    i = 0;
    while (i < nn) {
        k = e->c_len[i++];
        if (k == 0) {
            count = 1;
            while (i < nn && e->c_len[i] == 0) { i++; count++; }
            if (count <= 2) e->t_freq[0] += (uint16_t)count;
            else if (count <= 18) e->t_freq[1]++;
            else if (count == 19) { e->t_freq[0]++; e->t_freq[1]++; }
            else e->t_freq[2]++;
        } else e->t_freq[k + 2]++;
    }
}
static void write_pt_len(enc *e, int nn, int nbit, int i_special)
{
    int i, k;
    while (nn > 0 && e->pt_len[nn - 1] == 0) nn--;
    putbits(e, nbit, (unsigned)nn);
    i = 0;
    while (i < nn) {
        k = e->pt_len[i++];
        if (k <= 6) putbits(e, 3, (unsigned)k); else putbits(e, k - 3, (1u << (k - 3)) - 2);
        if (i == i_special) { while (i < 6 && e->pt_len[i] == 0) i++; putbits(e, 2, (unsigned)(i - 3) & 3); }
    }
}
static void write_c_len(enc *e)
{
    int i, k, nn = NC, count;
    while (nn > 0 && e->c_len[nn - 1] == 0) nn--;
    putbits(e, CBIT, (unsigned)nn);
    i = 0;
    while (i < nn) {
        k = e->c_len[i++];
        if (k == 0) {
            count = 1;
            while (i < nn && e->c_len[i] == 0) { i++; count++; }
            if (count <= 2) { for (k = 0; k < count; k++) putbits(e, e->pt_len[0], e->pt_code[0]); }
            else if (count <= 18) { putbits(e, e->pt_len[1], e->pt_code[1]); putbits(e, 4, (unsigned)count - 3); }
            else if (count == 19) { putbits(e, e->pt_len[0], e->pt_code[0]); putbits(e, e->pt_len[1], e->pt_code[1]); putbits(e, 4, 15); }
            else { putbits(e, e->pt_len[2], e->pt_code[2]); putbits(e, CBIT, (unsigned)count - 20); }
        } else putbits(e, e->pt_len[k + 2], e->pt_code[k + 2]);
    }
}
static void encode_p(enc *e, unsigned p)
{
    unsigned c = 0, q = p;
    while (q) { q >>= 1; c++; }
    putbits(e, e->pt_len[c], e->pt_code[c]);
    if (c > 1) putbits(e, (int)c - 1, p & (0xffffu >> (17 - c)));
}
static void send_block(enc *e)
{
    unsigned i, k, flags = 0, root, pos, size;
    root = (unsigned)make_tree(e, NC, e->c_freq, e->c_len, e->c_code);
    size = e->c_freq[root];
    putbits(e, 16, size);
    if (root >= NC) {
        count_t_freq(e);
        root = (unsigned)make_tree(e, NT, e->t_freq, e->pt_len, e->pt_code);
        if (root >= NT) write_pt_len(e, NT, TBIT, 3); else { putbits(e, TBIT, 0); putbits(e, TBIT, root); }
        write_c_len(e);
    } else { putbits(e, TBIT, 0); putbits(e, TBIT, 0); putbits(e, CBIT, 0); putbits(e, CBIT, root); }
    root = (unsigned)make_tree(e, NP, e->p_freq, e->pt_len, e->pt_code);
    if (root >= NP) write_pt_len(e, NP, PBIT, -1); else { putbits(e, PBIT, 0); putbits(e, PBIT, root); }
    pos = 0;
    for (i = 0; i < size; i++) {
        if (i % 8 == 0) flags = e->buf[pos++]; else flags <<= 1;
        if (flags & 0x80) {
            putbits(e, e->c_len[e->buf[pos] + 256], e->c_code[e->buf[pos] + 256]);
            pos++;
            k = (unsigned)e->buf[pos++] << 8;
            k += e->buf[pos++];
            encode_p(e, k);
        } else { putbits(e, e->c_len[e->buf[pos]], e->c_code[e->buf[pos]]); pos++; }
    }
    for (i = 0; i < NC; i++) e->c_freq[i] = 0;
    for (i = 0; i < NP; i++) e->p_freq[i] = 0;
}
static void output(enc *e, unsigned c, unsigned p)
{
    if ((e->output_mask >>= 1) == 0) {
        e->output_mask = 0x80;
        if (e->output_pos >= BUFSIZ_H - 24) { send_block(e); e->output_pos = 0; }
        e->cpos = e->output_pos++;
        e->buf[e->cpos] = 0;
    }
    e->buf[e->output_pos++] = (uint8_t)c;
    e->c_freq[c]++;
    if (c >= 256) {
        e->buf[e->cpos] |= (uint8_t)e->output_mask;
        e->buf[e->output_pos++] = (uint8_t)(p >> 8);
        e->buf[e->output_pos++] = (uint8_t)p;
        c = 0;
        while (p) { p >>= 1; c++; }
        e->p_freq[c]++;
    }
}

int arjenc_encode(const uint8_t *data, size_t n, const arjenc_mode *md, const uint8_t *stale, size_t stale_n,
                  uint8_t **out, size_t *outn, char *err, size_t errlen)
{
    *out = NULL; *outn = 0;
    unsigned group = md->group, depth = md->depth;
    if (group < 1 || group > 64 || depth < 1 || md->hist < 26624 || md->hist > 27136) { seterr(err, errlen, "arjenc: bad parameters"); return -1; }
    enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "arjenc: out of memory"); return -1; }
    e->w = data; e->n = n; e->group = group; e->depth = depth; e->hist = md->hist;
    if (n >= 16384) { e->ha = 10; e->hb = 5; e->hm = 0x3fff; } else { e->ha = 8; e->hb = 4; e->hm = 0xfff; }
    if (n > (size_t)e->hist + 5120) { for (size_t i = 0; i < sizeof e->stale; ++i) e->stale[i] = data[n + i - 5120]; }
    else if (stale) memcpy(e->stale, stale, stale_n < sizeof e->stale ? stale_n : sizeof e->stale);
    e->head = malloc((e->hm + 1) * sizeof *e->head);
    e->prv = malloc(RING * sizeof *e->prv);
    int rc = -1;
    if (!e->head || !e->prv) { seterr(err, errlen, "arjenc: out of memory"); goto done; }
    memset(e->head, 0xff, (e->hm + 1) * sizeof *e->head);
    e->buf[0] = 0;
    size_t p = 0;
    unsigned d = 0, d2;
    int l = n ? find(e, 0, 0, &d) : 0;
    while (p < n) {
        looptop(e, (long)p);
        long base = e->base;
        if (l >= 3) {
            int l2 = find(e, p + 1, base, &d2);
            if (l2 > l + 1 || (l2 == l + 1 && d2 - 1 < 2 * (d - 1))) { output(e, data[p], 0); p++; l = l2; d = d2; continue; }
            output(e, (unsigned)l + 253, d - 1);
            p += (size_t)l;
        } else { output(e, data[p], 0); p++; }
        l = p < n ? find(e, p, base, &d) : 0;
        if (e->fail) break;
    }
    send_block(e);
    putbits(e, 7, 0);
    if (e->fail) { seterr(err, errlen, "arjenc: out of memory"); goto done; }
    *out = e->ob; *outn = e->on; e->ob = NULL;
    rc = 0;
done:
    free(e->head); free(e->prv); free(e->ob); free(e);
    return rc;
}
