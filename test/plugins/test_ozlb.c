/* test_ozlb.c - the OZLB plugin, versions 1 and 2 (version 2: the LZ model's bodies): oZlB files made here (LZO1X chunks from a small LZO1X writer below that
 * uses every instruction kind: the first byte's literals, literal runs short and extended, the two- and three-byte
 * matches after literals, 64-255, 32-63 and 16-31 matches with extended lengths and distances past 16 KiB, matches
 * reaching into the chunk before; stored chunks, one of them with a size above 0x8000; zero words before a chunk;
 * padding that is not zeros; a chunk with bytes after its stream's end (kept RAW); a tail that is not zeros) decode to
 * their bytes and are made again bit for bit from content + record, at any offset. The record holds the instructions
 * without their literals. A stream that does not decode, a match before the first byte and damaged files and records
 * are refused or read without a crash.
 *
 * Extra arguments are real oZlB files (Jak II, Jak 3 DGO/CGO) to round-trip too (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

/* ---- an LZO1X writer (greedy, hash chains): enough to make every instruction kind ----------------------------------- */

typedef struct lzw {
    ptest_buf *b;
    size_t sbits;      /* where the last match's literal-count bits are */
    int state;         /* -1: nothing yet; 0: a match without literals; 1-3: a match with them; 4: a literal run */
} lzw;

/* how many of each instruction kind the writer made: the first byte's literals, a literal run, an extended one, the
 * two- and three-byte matches after literals, 64-255, 32-63, 32-63 extended, 16-31, 16-31 past 32 KiB, 16-31 extended */
enum { I_FIRST, I_RUN, I_RUNX, I_M1A, I_M1B, I_M2, I_M3, I_M3X, I_M4, I_M4HI, I_M4X, I_KINDS };
static unsigned made_kinds[I_KINDS];

static void ext(ptest_buf *b, size_t v) { while (v > 255) { b_u8(b, 0); v -= 255; } b_u8(b, (unsigned)v); }

static void put_literals(lzw *w, const unsigned char *p, size_t L)
{
    if (!L) return;
    if (w->state < 0) {
        if (L <= 238) { b_u8(w->b, (unsigned)(17 + L)); w->state = L >= 4 ? 4 : (int)L; ++made_kinds[I_FIRST]; }
        else { b_u8(w->b, 0); ext(w->b, L - 3 - 15); w->state = 4; ++made_kinds[I_RUNX]; }
    } else if (L <= 3) {
        w->b->p[w->sbits] |= (unsigned char)L;
        w->state = (int)L;
    } else {
        if (L - 3 <= 15) { b_u8(w->b, (unsigned)(L - 3)); ++made_kinds[I_RUN]; }
        else { b_u8(w->b, 0); ext(w->b, L - 3 - 15); ++made_kinds[I_RUNX]; }
        w->state = 4;
    }
    b_put(w->b, p, L);
}

/* a match the state allows (the caller made sure): 1 written, 0 not encodable */
static int put_match(lzw *w, size_t len, size_t dist)
{
    ptest_buf *b = w->b;
    if (w->state >= 1 && w->state <= 3 && len == 2 && dist <= 1024) {
        w->sbits = b->n; b_u8(b, (unsigned)(((dist - 1) & 3) << 2)); b_u8(b, (unsigned)((dist - 1) >> 2));
        ++made_kinds[I_M1A];
    } else if (len == 2) return 0;
    else if (w->state == 4 && len == 3 && dist >= 2049 && dist <= 3072) {
        w->sbits = b->n; b_u8(b, (unsigned)(((dist - 2049) & 3) << 2)); b_u8(b, (unsigned)((dist - 2049) >> 2));
        ++made_kinds[I_M1B];
    } else if (len <= 8 && dist <= 2048) {
        w->sbits = b->n; b_u8(b, (unsigned)(((len - 1) << 5) | (((dist - 1) & 7) << 2))); b_u8(b, (unsigned)((dist - 1) >> 3));
        ++made_kinds[I_M2];
    } else if (dist <= 16384) {
        size_t L = len - 2;
        if (L <= 31) { b_u8(b, (unsigned)(32 | L)); ++made_kinds[I_M3]; } else { b_u8(b, 32); ext(b, L - 31); ++made_kinds[I_M3X]; }
        w->sbits = b->n; b_u16(b, (unsigned)((dist - 1) << 2));
    } else if (dist <= 49151) {
        size_t x = dist - 16384, L = len - 2;
        unsigned t = 16 | (unsigned)((x >> 14) << 3);
        if (L <= 7) { b_u8(b, t | (unsigned)L); ++made_kinds[I_M4]; } else { b_u8(b, t); ext(b, L - 7); ++made_kinds[I_M4X]; }
        if (x >> 14) ++made_kinds[I_M4HI];
        w->sbits = b->n; b_u16(b, (unsigned)((x & 0x3FFF) << 2));
    } else return 0;
    w->state = 0;
    return 1;
}

#define HBITS 15
/* all[s, e) as one LZO1X stream into b; matches may reach back to all[lo] */
static void lzo_compress(const unsigned char *all, size_t lo, size_t s, size_t e, ptest_buf *b)
{
    int32_t *head = malloc(sizeof *head << HBITS), *prev = malloc(sizeof *prev * (e + 1));
    for (size_t i = 0; i < (1u << HBITS); ++i) head[i] = -1;
    lzw w = { b, 0, -1 };
    size_t lit = s;
#define H(p) ((((unsigned)all[p] << 10) ^ ((unsigned)all[(p) + 1] << 5) ^ all[(p) + 2]) & ((1u << HBITS) - 1))
    for (size_t p = lo; p + 2 < s; ++p) { unsigned h = H(p); prev[p] = head[h]; head[h] = (int32_t)p; }
    size_t i = s;
    while (i < e) {
        size_t best = 0, bd = 0;
        if (i + 2 < e) {
            unsigned h = H(i);
            int depth = 0;
            for (int32_t c = head[h]; c >= 0 && depth < 64; c = prev[c], ++depth) {
                size_t d = i - (size_t)c;
                if (d > 49151) break;
                size_t k = 0;
                while (i + k < e && all[c + k] == all[i + k]) ++k;
                if (k > best) { best = k; bd = d; }
            }
        }
        /* the state the match would follow: literals pending change it */
        size_t L = i - lit;
        int st = L == 0 ? w.state : (w.state < 0 ? (L >= 4 ? 4 : (int)L) : (L <= 3 ? (int)L : 4));
        int take = best >= 3 && !(w.state < 0 && L == 0);   /* a stream begins with literals: a first byte above 17 is */
        if (!take && st >= 1 && st <= 3 && i + 1 < e)   /* a two-byte match, when one is near */
            for (size_t d = 1; d <= 1024 && d <= i - lo; ++d)
                if (all[i - d] == all[i] && all[i - d + 1] == all[i + 1]) { best = 2; bd = d; take = 1; break; }
        if (take) {
            put_literals(&w, all + lit, L);
            if (!put_match(&w, best, bd)) { fprintf(stderr, "  lzo writer: %zu at %zu not encodable\n", best, bd); abort(); }
            for (size_t k = 0; k < best; ++k) if (i + k + 2 < e) { unsigned h2 = H(i + k); prev[i + k] = head[h2]; head[h2] = (int32_t)(i + k); }
            i += best;
            lit = i;
        } else {
            if (i + 2 < e) { unsigned h2 = H(i); prev[i] = head[h2]; head[h2] = (int32_t)i; }
            ++i;
        }
    }
    put_literals(&w, all + lit, e - lit);
    b_u8(b, 0x11); b_u8(b, 0); b_u8(b, 0);
#undef H
    free(head);
    free(prev);
}

/* ---- oZlB files ------------------------------------------------------------------------------------------------ */

typedef struct copt { int stored, rawjunk, cross, zw; unsigned stored_cs; } copt;

/* data[0, n) in 0x8000 chunks; per chunk its options (NULL: all plain LZO1X, independent) */
static void make_ozlb(ptest_buf *b, const unsigned char *data, size_t n, const copt *o, int nzpad, size_t tail, int tail_nz)
{
    memset(b, 0, sizeof *b);
    b_put(b, "oZlB", 4);
    b_u32(b, (uint32_t)n);
    size_t k = 0;
    for (size_t at = 0; at < n; at += 0x8000, ++k) {
        size_t m = n - at < 0x8000 ? n - at : 0x8000;
        copt c = o ? o[k] : (copt){ 0, 0, 0, 0, 0 };
        for (int z = 0; z < c.zw; ++z) b_u32(b, 0);
        if (c.stored) { b_u32(b, c.stored_cs ? c.stored_cs : 0x8000); b_put(b, data + at, 0x8000); }
        else {
            ptest_buf s = { 0 };
            lzo_compress(data, c.cross ? 0 : at, at, at + m, &s);
            if (c.rawjunk) b_put(&s, "junk", 4);
            if (s.n >= 0x8000) { fprintf(stderr, "  a test chunk does not compress\n"); abort(); }
            b_u32(b, (uint32_t)s.n);
            b_put(b, s.p, s.n);
            free(s.p);
        }
        if (at + m < n) while (b->n % 4) b_u8(b, nzpad ? 0xEE : 0);
    }
    for (size_t i = 0; i < tail; ++i) b_u8(b, tail_nz && i == tail / 2 ? 7 : 0);
}

/* what the record holds: chunks, then the lengths of index, ops and raw */
static void record_head(const ptest_buf *r, uint64_t *nch, uint64_t *ops, uint64_t *raw)
{
    uint64_t v[7];
    for (int i = 0; i < 7; ++i) { v[i] = 0; for (int k = 7; k >= 0; --k) v[i] = v[i] << 8 | r->p[8 + 8 * i + k]; }
    *nch = v[2]; *ops = v[4]; *raw = v[5];
}

static unsigned char *mixed(size_t n)
{
    unsigned char *p = ps_bytes(n, 0), *r = ps_bytes(n, 1);
    for (size_t i = 0; i < n; ++i) {
        size_t blk = i / 1500;
        if (blk % 7 == 1) p[i] = r[i];                     /* random: literal runs, extended */
        else if (blk % 7 == 3) p[i] = 0;                   /* zeros: long matches, extended lengths */
        else if (blk % 7 == 5 && i >= 20000) p[i] = p[i - 20000 + (i % 3)];   /* far matches: 16-31 */
        if (i % 97 == 0) p[i] = r[(i * 31) % n];           /* short literal runs between matches */
    }
    /* a block repeated 40,000 bytes on, in the third chunk (beyond 32 KiB: a 16-31 match with the high distance bit,
     * when that chunk may reach into those before it) */
    for (size_t i = 0; 70000 + i < n && i < 3000; ++i) p[70000 + i] = r[i + 5], p[30000 + i] = r[i + 5];
    free(r);
    return p;
}

static void case_plain(void)
{
    size_t n = 5 * 0x8000 + 1234;
    unsigned char *d = mixed(n);
    ptest_buf b, c, r;
    make_ozlb(&b, d, n, NULL, 0, 228000, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    ps_later_version(P, vg_plugin_find("OZLB", 2), "plain v2", b.p, b.n, 3.0);
    if (ps_round_trip(P, "plain", b.p, b.n, &c, &r, 80)) {
        CHECK(c.n == n && memcmp(c.p, d, n) == 0);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && L.n == 1 && ps_member_is(&L, "data", c.p, d, n) && L.m[0].where == VG_IN_CONTENT);
        ps_free_listing(&L);
        uint64_t nch, ops, raw;
        record_head(&r, &nch, &ops, &raw);
        CHECK(nch == 6 && raw == 0);
        CHECK(r.n < b.n - 228000);                      /* the literals are not in the record; the tail of zeros costs nothing */
        fprintf(stderr, "  %zu bytes in %zu (tail 228000), record %zu (ops %llu)\n", n, b.n, r.n, (unsigned long long)ops);
        ps_hostile_record(P, &c, &r, b.n, 56 + 40, 400);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, b.p, b.n, 3000, 120);
    free(b.p);
    free(d);
}

static void case_kinds(void)
{
    size_t n = 7 * 0x8000 + 77;
    unsigned char *d = mixed(n);
    copt o[8] = {
        { 0, 0, 0, 0, 0 },
        { 1, 0, 0, 3, 0 },          /* stored, after three zero words */
        { 0, 0, 1, 0, 0 },          /* matches into the chunk before */
        { 1, 0, 0, 0, 0x8123 },     /* stored, its size above 0x8000 */
        { 0, 1, 0, 1, 0 },          /* bytes after its stream's end: RAW */
        { 0, 0, 1, 2000, 0 },       /* far after many zero words */
        { 0, 0, 0, 0, 0 },
        { 0, 0, 1, 0, 0 },          /* the last: short */
    };
    ptest_buf b, c, r;
    memset(made_kinds, 0, sizeof made_kinds);
    make_ozlb(&b, d, n, o, 1, 101, 1);
    for (int k = 0; k < I_KINDS; ++k) { CHECK(made_kinds[k] > 0); if (!made_kinds[k]) fprintf(stderr, "  the writer made no instruction of kind %d\n", k); }
    ps_later_version(P, vg_plugin_find("OZLB", 2), "every kind v2", b.p, b.n, 1.2);   /* version 2: LZO1X by the LZ model */
    if (ps_round_trip(P, "every kind", b.p, b.n, &c, &r, 120)) {
        CHECK(c.n == n && memcmp(c.p, d, n) == 0);
        uint64_t nch, ops, raw;
        record_head(&r, &nch, &ops, &raw);
        CHECK(nch == 8);
        CHECK(raw > 0 && raw < 0x8000 + 101 + 8 * 3);    /* the RAW chunk, the padding that is not zeros, the tail */
        ps_hostile_record(P, &c, &r, b.n, 56 + 60, 400);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, b.p, b.n, b.n, 150);
    free(b.p);
    free(d);
}

static void case_refused(void)
{
    unsigned char *d = mixed(5000);
    ptest_buf b, c, r;
    char err[256] = "";
    make_ozlb(&b, d, 5000, NULL, 0, 0, 0);
    /* a match before the first byte: the stream begins with a 16-31 match (a first byte above 17 is literals) */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[12] = 0x11;
    x[13] = 0x04;
    x[14] = 0x00;
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR && strstr(err, "ozlb"));
    free(c.p); free(r.p);
    /* the stated size larger than the chunks give: it ends before */
    memcpy(x, b.p, b.n);
    p32(x + 4, 6000);
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR && strstr(err, "ends"));
    free(c.p); free(r.p);
    /* smaller: a stream decodes to more than its chunk may hold */
    p32(x + 4, 4000);
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR && strstr(err, "more than"));
    free(c.p); free(r.p);
    /* a stated size no stream of this file could make: refused before anything is decoded */
    p32(x + 4, 1u << 29);
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR && strstr(err, "can hold"));
    free(c.p); free(r.p);
    /* cut inside the stream */
    CHECK(ps_decode(P, b.p, b.n - 10, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    /* not oZlB */
    memcpy(x, b.p, b.n);
    x[1] = 'z';
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[1] = 'Z';
    p32(x + 4, 0);
    CHECK(ps_recognise(P, x, b.n) == 0);
    p32(x + 4, (1u << 30) + 1);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 11) == 0);
    /* a record that is not this plugin's, and content of the wrong size */
    CHECK(ps_round_trip(P, "small", b.p, b.n, &c, &r, 10));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n - 1), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "content"));
    r.p[3] = 'X';
    cr = ptest_reader(&cm, c.p, c.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
    free(c.p); free(r.p);
    free(x);
    free(b.p);
    free(d);
}

static void real_ozlb(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 50)) {
        uint64_t nch, ops, raw;
        record_head(&r, &nch, &ops, &raw);
        fprintf(stderr, "  %s: %zu bytes, %llu chunks, content %zu, record %zu (%.2f%%; ops %llu, raw %llu)\n", path, n, (unsigned long long)nch, c.n, r.n,
                100.0 * (double)r.n / (double)n, (unsigned long long)ops, (unsigned long long)raw);
    }
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("OZLB", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "LZO1X chunks, a tail of zeros\n");
    case_plain();
    fprintf(stderr, "every chunk kind\n");
    case_kinds();
    fprintf(stderr, "refused\n");
    case_refused();
    for (int i = 1; i < argc; ++i) real_ozlb(argv[i]);
    return PTEST_DONE();
}
