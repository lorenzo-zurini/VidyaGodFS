/* ppc.h - what the PC archive plugins' tests share (VFS4A, RFA, FORGE, ARXPAK, MPQ: src/plugins/segrec.h): their calls
 * over memory with or without side inputs, listing, a round trip read whole, in odd pieces and at random places, hostile
 * archives (bytes flipped, cut) and hostile records, and real files given on the command line. */
#ifndef PPC_H
#define PPC_H

#include "ptest.h"

static const vg_plugin *P;
static const unsigned char *SIDE;   /* the side input of the plugin's calls (NULL: none) */
static size_t SIDE_N;

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static inline void w8(ptest_buf *b, unsigned v) { unsigned char x = (unsigned char)v; ptest_buf_write(b, &x, 1); }
static inline void w16(ptest_buf *b, unsigned v) { w8(b, v & 0xFF); w8(b, (v >> 8) & 0xFF); }
static inline void w32(ptest_buf *b, uint32_t v) { unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, x, 4); }
static inline void wbytes(ptest_buf *b, const void *p, size_t n) { ptest_buf_write(b, p, n); }
static inline void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static inline uint32_t g32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct lmember { char *path; uint64_t size, at; uint32_t kind, where; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok, parents_ok; } listing;

static int collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    const char *slash = strrchr(m->path, '/');
    if (slash) {
        size_t pn = (size_t)(slash - m->path);
        int found = 0;
        for (size_t i = l->n; i-- > 0;)
            if (strlen(l->m[i].path) == pn && memcmp(l->m[i].path, m->path, pn) == 0 && l->m[i].kind == VG_DIR) { found = 1; break; }
        if (!found) l->parents_ok = 0;
    }
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) sum += m->extents[i].n;
    if (sum != m->size) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->nextents ? m->extents[0].at : 0, m->kind, m->where, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

static void free_listing(listing *l)
{
    for (size_t i = 0; i < l->n; ++i) free(l->m[i].path);
    free(l->m);
    memset(l, 0, sizeof *l);
}

static int do_list(const unsigned char *a, size_t n, listing *l, char *err)
{
    ptest_mem m, sm;
    vg_reader r = ptest_reader(&m, a, n), s = ptest_reader(&sm, SIDE, SIDE_N);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->nsides ? P->list_sides(&r, &s, collect, l, err, 256) : P->list(&r, collect, l, err, 256);
}

static const lmember *find_member(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}

static int do_decode(const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m, sm;
    vg_reader r = ptest_reader(&m, a, n), s = ptest_reader(&sm, SIDE, SIDE_N);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->nsides ? P->decode_sides(&r, &s, &cw, &rw, err, 256) : P->decode(&r, &cw, &rw, err, 256);
}

static uint64_t do_size(vg_reader *cr, vg_reader *rr, char *err)
{
    ptest_mem sm;
    vg_reader s = ptest_reader(&sm, SIDE, SIDE_N);
    return P->nsides ? P->encoded_size_sides(cr, rr, &s, err, 256) : P->encoded_size(cr, rr, err, 256);
}

static void *do_open(vg_reader *cr, vg_reader *rr, char *err)
{
    ptest_mem sm;
    vg_reader s = ptest_reader(&sm, SIDE, SIDE_N);
    return P->nsides ? P->encoder_open_sides(cr, rr, &s, err, 256) : P->encoder_open(cr, rr, err, 256);
}

static int enc_range(void *e, uint64_t at, unsigned char *out, size_t n)
{
    char err[256] = "";
    int r = P->encode(e, at, out, n, err, sizeof err);
    if (r != VG_OK) fprintf(stderr, "  encode %llu+%zu: %s\n", (unsigned long long)at, n, err);
    return r;
}

/* decode, then encode whole, front to back in odd pieces, and at random places: all of it the archive's bytes. *stats:
 * decode's message (its counts), when given */
static int round_trip(const char *label, const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, int nrandom, char *stats)
{
    char err[256] = "";
    int ok = do_decode(a, n, content, record, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    if (stats) strcpy(stats, err);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, record->p, record->n);
    CHECK(do_size(&cr, &rr, err) == n);
    void *e = do_open(&cr, &rr, err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    unsigned char *out = malloc(n ? n : 1);
    int whole = enc_range(e, 0, out, n) == VG_OK && memcmp(out, a, n) == 0;
    CHECK(whole);
    if (!whole) fprintf(stderr, "  %s: the whole archive is not made again\n", label);
    P->encoder_close(e);
    e = do_open(&cr, &rr, err);
    memset(out, 0, n);
    int seq = 1;
    for (size_t at = 0; at < n && seq;) {
        size_t k = 1 + (size_t)(rnd() % 9000);
        if (k > n - at) k = n - at;
        seq = enc_range(e, at, out + at, k) == VG_OK;
        at += k;
    }
    CHECK(seq && memcmp(out, a, n) == 0);
    int rnd_ok = 1;
    unsigned char *piece = malloc(200000);
    for (int i = 0; i < nrandom && rnd_ok && n; ++i) {
        uint64_t at = rnd() % n;
        size_t k = (size_t)(rnd() % (i % 4 == 0 ? 200000 : 300)) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = enc_range(e, at, piece, k) == VG_OK && memcmp(piece, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    free(piece);
    free(out);
    P->encoder_close(e);
    return whole && seq && rnd_ok;
}

/* the member at path holds want[0, n) in the content */
static void check_member(const listing *l, const ptest_buf *content, const char *path, const unsigned char *want, size_t n)
{
    const lmember *m = find_member(l, path);
    CHECK(m != NULL);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return; }
    CHECK(m->kind == VG_FILE && m->where == VG_IN_CONTENT && m->size == n);
    CHECK(m->at <= content->n && n <= content->n - m->at && (n == 0 || memcmp(content->p + m->at, want, n) == 0));
}

static int count_member(void *user, const vg_member *m) { (void)m; ++*(size_t *)user; return VG_OK; }

/* bytes flipped and the archive cut: list and decode refuse or succeed, never crash; what decodes encodes back */
static void fuzz_archive(const char *label, const unsigned char *a0, size_t n, int rounds)
{
    unsigned char *a = malloc(n ? n : 1);
    int made = 0;
    for (int r = 0; r < rounds; ++r) {
        memcpy(a, a0, n);
        size_t m = n;
        int kind = r % 3;
        if (kind == 0 || kind == 2) for (int k = 0; k < 1 + (int)(rnd() % 4); ++k) a[rnd() % n] ^= (unsigned char)(1 + rnd() % 255);
        if (kind >= 1) m = (size_t)(rnd() % n);
        size_t cnt = 0;
        char err[256];
        ptest_mem mm, sm;
        vg_reader rd = ptest_reader(&mm, a, m), s = ptest_reader(&sm, SIDE, SIDE_N);
        (void)P->recognise(&rd);
        if (P->nsides) (void)P->list_sides(&rd, &s, count_member, &cnt, err, sizeof err);
        else (void)P->list(&rd, count_member, &cnt, err, sizeof err);
        ptest_buf c, rec;
        if (do_decode(a, m, &c, &rec, err) == VG_OK) {
            ++made;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            void *e = do_open(&cr, &rr, err);
            unsigned char *o = malloc(m ? m : 1);
            int ok = e && enc_range(e, 0, o, m) == VG_OK && memcmp(o, a, m) == 0;
            CHECK(ok);
            if (!ok) fprintf(stderr, "  %s: a damaged archive (round %d) decoded but does not encode back\n", label, r);
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c.p);
        free(rec.p);
    }
    free(a);
    fprintf(stderr, "  %s: %d of %d damaged archives still decoded (and encoded back)\n", label, made, rounds);
}

/* records with bytes flipped and cut: the encoder refuses or makes bytes, never crashes */
static void fuzz_record(const char *label, const unsigned char *a, size_t n, int rounds)
{
    ptest_buf c, r;
    char err[256];
    if (do_decode(a, n, &c, &r, err) != VG_OK) { CHECK(0); fprintf(stderr, "  %s: decode: %s\n", label, err); return; }
    unsigned char *x = malloc(r.n), *o = malloc(n + 1);
    for (int k = 0; k < rounds; ++k) {
        memcpy(x, r.p, r.n);
        size_t m = r.n;
        if (k % 3 == 2) m = (size_t)(rnd() % r.n);
        else for (int j = 0; j < 1 + k % 3; ++j) x[rnd() % r.n] ^= (unsigned char)(1 + rnd() % 255);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, x, m);
        uint64_t sz = do_size(&cr, &rr, err);
        void *e = do_open(&cr, &rr, err);
        if (e) {
            if (sz != UINT64_MAX && sz <= n + 1) (void)P->encode(e, 0, o, (size_t)sz, err, sizeof err);
            P->encoder_close(e);
        }
    }
    free(x); free(o); free(c.p); free(r.p);
}

/* The plugin's later version P2 over an archive P1 (the current P) decodes too: made again bit for bit (whole, in pieces,
 * at random places), decode's message holding `want`, its record smaller than P1's by at least a factor `shrink`, each
 * version refusing the other's record; then its records damaged (never a crash). P is P1 again after. */
static inline void later_version(const char *label, const vg_plugin *P2, const unsigned char *a, size_t n, const char *want, double shrink)
{
    const vg_plugin *P1 = P;
    uint64_t keep_rs = rs;   /* (the caller's random sequence goes on as without this) */
    ptest_buf c1, r1, c2, r2;
    char err[256] = "", stats[256] = "";
    CHECK(do_decode(a, n, &c1, &r1, err) == VG_OK);
    P = P2;
    CHECK(round_trip(label, a, n, &c2, &r2, 80, stats));
    if (want && !strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted %s)\n", label, stats, want); }
    CHECK(c2.n == c1.n && memcmp(c2.p, c1.p, c1.n) == 0);
    CHECK((double)r2.n * shrink < (double)r1.n);
    fprintf(stderr, "  %s: record %zu bytes (version %u: %zu)\n", label, r2.n, P1->version, r1.n);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr = ptest_reader(&rm, r1.p, r1.n);
    CHECK(do_size(&cr, &rr, err) == UINT64_MAX);
    P = P1;
    vg_reader cr2 = ptest_reader(&cm, c2.p, c2.n), rr2 = ptest_reader(&rm, r2.p, r2.n);
    CHECK(do_size(&cr2, &rr2, err) == UINT64_MAX);
    P = P2;
    fuzz_record(label, a, n, 150);
    P = P1;
    rs = keep_rs;
    free(c1.p); free(r1.p); free(c2.p); free(r2.p);
}

/* a real file given on the command line (with its side input, when the plugin reads one) */
static void real_file(const char *path, const char *side)
{
    size_t n, sn = 0;
    unsigned char *a = ptest_slurp(path, &n), *s = side ? ptest_slurp(side, &sn) : NULL;
    if (!a || (side && !s)) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); free(a); free(s); return; }
    SIDE = s;
    SIDE_N = sn;
    ptest_buf c, r;
    char stats[256] = "";
    if (round_trip(path, a, n, &c, &r, 50, stats))
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu (%.3f%%): %s\n", path, n, c.n, r.n, 100.0 * (double)r.n / (double)n, stats);
    free(c.p); free(r.p); free(a); free(s);
    SIDE = NULL;
    SIDE_N = 0;
}

static inline void lzo_ext(ptest_buf *o, size_t v) { while (v > 255) { w8(o, 0); v -= 255; } w8(o, (unsigned)v); }

/* a greedy LZO1X stream of d[0, n) */
static inline void lzo1x(ptest_buf *o, const unsigned char *d, size_t n)
{
    typedef struct tok { size_t lit_at, lit_n, ml, dist; } tok;   /* literals, then a match (ml 0: none, the end) */
    tok *t = malloc((n + 2) * sizeof *t);
    size_t nt = 0, anchor = 0, i = 1;
    while (i + 3 <= n) {
        size_t best = 0, bd = 0;
        for (size_t back = 1; back <= 2000 && back <= i; ++back) {
            size_t L = 0;
            while (i + L < n && L < 600 && d[i + L] == d[i - back + L]) ++L;
            if (L > best) { best = L; bd = back; }
        }
        if (best < 3) { ++i; continue; }
        tok x = { anchor, i - anchor, best, bd };
        t[nt++] = x;
        i += best;
        anchor = i;
    }
    tok last = { anchor, n - anchor, 0, 0 };
    t[nt++] = last;
    for (size_t k = 0; k < nt; ++k) {
        size_t L = t[k].lit_n;
        if (k == 0) {
            if (L <= 238) w8(o, (unsigned)(17 + L));
            else { w8(o, 0); lzo_ext(o, L - 18); }
            wbytes(o, d + t[k].lit_at, L);
        } else if (L >= 4) {                 /* a literal run after a match that ended with none */
            if (L <= 18) w8(o, (unsigned)(L - 3)); else { w8(o, 0); lzo_ext(o, L - 18); }
            wbytes(o, d + t[k].lit_at, L);
        }
        if (!t[k].ml) break;
        size_t after = t[k + 1].lit_n, bits = after <= 3 ? after : 0, ml = t[k].ml - 2;
        if (ml <= 31) w8(o, (unsigned)(32 | ml)); else { w8(o, 32); lzo_ext(o, ml - 31); }
        w16(o, (unsigned)((t[k].dist - 1) << 2 | bits));
        if (bits) wbytes(o, d + t[k + 1].lit_at, bits);
    }
    w8(o, 0x11); w8(o, 0); w8(o, 0);
    free(t);
}

#endif
