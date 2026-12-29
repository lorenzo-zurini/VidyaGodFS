/* test_dgofl.c - Go's compress/flate made again exactly (dgofl.h) and its deflate unit (deflate.h's kind 6), against
 * KNOWN ANSWERS from Go's own encoder.
 *
 * The known answers: eleven generated inputs (ka_make below: text-like words, 300 KB; random 'a' and 'b', 150 KB; random
 * bytes, text, zeros and a run of 'x', 120 KB; 100 bytes of text; 16 and 20 bytes, BestSpeed's stored and Huffman-only
 * small blocks; nothing; 70,000 random bytes; 2 MB of skewed bytes; 17 MB of skewed bytes and text, past Go's 2^24 hash
 * offset; 200,000 random bytes with a copy of 100 bytes from 1000 back every 1000, whose level-1 blocks Huffman coding
 * shrinks by a little under a sixteenth, so the margin of BestSpeed's stored-or-dynamic choice decides them) were written to files (--dump) and compressed by Go's compress/flate (flate.NewWriter, one Write, Close) at
 * every level, -2 and 0 to 9 (the 17 MB one at 2 and 6), with the source of Go 1.26.0 built by the Go toolchain; Go
 * 1.8's, 1.12's, 1.16's and 1.21's sources give the same streams. Each stream is known here by its length and CRC-32;
 * the encoder must make every one of them. Then: the encoder's state saved between two pieces and restored gives the
 * same bytes; vgu_decode_exact_with(VGU_X_GO) takes each Go stream as a unit of kind 6 whose record is the level and two
 * sizes, its cursor makes the stream again whole and at random places, and record_kept is 0; a zlib stream stays the
 * family's and a 7-Zip stream 7-Zip's; the family alone and 7-Zip alone refuse Go's streams; Go's stream with a Flush in
 * the middle (made by Go, below) and a Go stream given history are refused; bodies of another version or level, or
 * with sizes that are not the unit's, are refused.
 *
 * With "--dump K FILE" it writes generated input K (0 to 10) to FILE. Extra arguments that are files are raw deflate
 * streams or zlib streams to try as Go's (each one's level and speeds printed).
 */
#define _GNU_SOURCE
#include "psimple.h"
#include "dgofl.h"
#include "d7zx.h"
#include "deflate.h"
#include "zfamily.h"

#include <time.h>
#include <zlib.h>

static uint32_t ka_lcg(uint32_t *s) { *s = *s * 1103515245u + 12345u; return *s >> 8; }
static unsigned char *ka_make(int kind, size_t n, uint32_t seed)
{
    static const char *const W[] = { "go ", "flate ", "writer ", "level ", "hash ", "chain ", "lazy ", "block ", "token ", "match ",
                                      "literal ", "stored ", "huffman ", "code\n", "window, ", "fast ", "offset. ", "close " };
    unsigned char *p = malloc(n ? n : 1);
    uint32_t s = seed;
    size_t i = 0;
    while (i < n) {
        if (kind == 1) { p[i++] = (ka_lcg(&s) >> 23) & 1 ? 'a' : 'b'; continue; }
        if (kind == 3) { p[i++] = (unsigned char)(ka_lcg(&s) >> 3); continue; }
        if (kind == 4) {   /* skewed bytes: small values often, runs now and then */
            uint32_t r = ka_lcg(&s);
            unsigned v = (r & 7) ? (r >> 4) % 9 : (r >> 4) & 255;
            size_t run = (r >> 20) % 13 == 0 ? (r >> 12) % 40 + 1 : 1;
            while (run-- && i < n) p[i++] = (unsigned char)v;
            continue;
        }
        if (kind == 5) {   /* 4 MiB pieces of skewed bytes and of text in turn */
            size_t piece = (i >> 22) & 1;
            uint32_t r = ka_lcg(&s);
            if (piece) { p[i++] = (unsigned char)((r & 7) ? (r >> 4) % 9 : (r >> 4) & 255); continue; }
        }
        if (kind == 6) {   /* random bytes, and every 1000 a copy of the 100 bytes from 1000 back */
            if (i % 1000 == 0 && i >= 1000) { for (size_t k = 0; k < 100 && i < n; k++, i++) p[i] = p[i - 1000]; continue; }
            p[i++] = (unsigned char)(ka_lcg(&s) >> 12);
            continue;
        }
        if (kind == 2) {
            size_t seg = i % 40000;
            if (seg < 6000) { p[i++] = (unsigned char)ka_lcg(&s); continue; }
            if (seg >= 20000 && seg < 20300) { p[i++] = 0; continue; }
            if (seg >= 30000 && seg < 35000) { p[i++] = 'x'; continue; }
        }
        const char *w = W[ka_lcg(&s) % 18];
        while (*w && i < n) p[i++] = (unsigned char)*w++;
    }
    return p;
}
#define NIN 11
static const struct { int kind; size_t n; uint32_t seed; } INPUT[NIN] = {
    { 0, 300000, 1 }, { 1, 150000, 2 }, { 2, 120000, 3 }, { 0, 100, 4 }, { 0, 16, 5 }, { 0, 0, 6 }, { 0, 20, 7 },
    { 3, 70000, 8 }, { 4, 2000000, 9 }, { 5, 17000000, 10 }, { 6, 200000, 11 } };

typedef struct ka { int input, level; size_t size; uint32_t crc; } ka;
static const ka KA[] = {
#include "test_dgofl_ka.h"
};

static unsigned char *inputs[NIN];

typedef struct mpull { const unsigned char *p; uint64_t n, at; } mpull;
static int mpull_fn(void *ctx, uint8_t *buf, size_t n)
{
    mpull *m = ctx;
    if (n > m->n - m->at) return -1;
    memcpy(buf, m->p + m->at, n);
    m->at += n;
    return 0;
}

static unsigned char *encode(int level, const unsigned char *d, size_t n, size_t *out_n)
{
    mpull m = { d, n, 0 };
    dgofl *e = dgofl_new(level, n, mpull_fn, &m);
    if (!e) return NULL;
    ptest_buf o = { 0 };
    for (;;) {
        const uint8_t *q;
        size_t k;
        int r = dgofl_more(e, &q, &k);
        if (r < 0) { free(o.p); dgofl_free(e); return NULL; }
        if (r == 0) break;
        b_put(&o, q, k);
    }
    *out_n = o.n;
    CHECK(dgofl_out_pos(e) == o.n);
    dgofl_free(e);
    return o.p ? o.p : malloc(1);
}

static void case_known(void)
{
    int bad = 0;
    for (size_t i = 0; i < sizeof KA / sizeof KA[0]; i++) {
        const ka *k = &KA[i];
        size_t n = 0;
        unsigned char *s = encode(k->level, inputs[k->input], INPUT[k->input].n, &n);
        uint32_t c = s ? (uint32_t)crc32(0, s, (uInt)n) : 0;
        int ok = s && n == k->size && c == k->crc;
        CHECK(ok);
        if (!ok && bad++ < 8) fprintf(stderr, "  input %d at level %d: %zu bytes, CRC %08x; Go's: %zu, %08x\n", k->input, k->level, n, c, k->size, k->crc);
        free(s);
    }
    /* -1 is 6; levels Go refuses are refused */
    size_t n6 = 0, nd = 0;
    unsigned char *a = encode(6, inputs[0], INPUT[0].n, &n6), *b = encode(-1, inputs[0], INPUT[0].n, &nd);
    CHECK(a && b && n6 == nd && memcmp(a, b, n6) == 0);
    free(a); free(b);
    CHECK(!dgofl_makes(10) && !dgofl_makes(-3) && dgofl_makes(-2) && dgofl_makes(9));
    CHECK(dgofl_new(10, 5, mpull_fn, NULL) == NULL && dgofl_new(-3, 5, mpull_fn, NULL) == NULL);
}

static void case_snapshots(void)
{
    static const int L[] = { 6, 1, 9, 2, -2 };
    static const int IN[] = { 0, 2, 1, 8, 7 };
    for (int t = 0; t < 5; t++) {
        const unsigned char *d = inputs[IN[t]];
        size_t n = INPUT[IN[t]].n, whole_n = 0;
        unsigned char *whole = encode(L[t], d, n, &whole_n);
        CHECK(whole != NULL);
        mpull m = { d, n, 0 };
        dgofl *e = dgofl_new(L[t], n, mpull_fn, &m);
        dgofl_snap *snap[8];
        int ns = 0, pieces = 0;
        for (;;) {
            if (ns < 8 && pieces >= 1 && pieces % 2) snap[ns++] = dgofl_save(e);
            const uint8_t *q;
            size_t k;
            int r = dgofl_more(e, &q, &k);
            if (r <= 0) break;
            pieces++;
        }
        CHECK(dgofl_out_pos(e) == whole_n);
        dgofl_free(e);
        CHECK(ns >= 1);
        for (int i = 0; i < ns; i++) {
            CHECK(snap[i] != NULL);
            if (!snap[i]) continue;
            uint64_t from = dgofl_snap_out_pos(snap[i]);
            mpull m2 = { d, n, dgofl_snap_pull_from(snap[i]) };
            dgofl *r = dgofl_restore(snap[i], mpull_fn, &m2);
            CHECK(r != NULL);
            ptest_buf o = { 0 };
            for (; r;) {
                const uint8_t *q;
                size_t k;
                int x = dgofl_more(r, &q, &k);
                if (x <= 0) break;
                b_put(&o, q, k);
            }
            CHECK(from + o.n == whole_n && (o.n == 0 || memcmp(o.p, whole + from, o.n) == 0));
            free(o.p);
            dgofl_free(r);
            dgofl_snap_free(snap[i]);
        }
        free(whole);
    }
}

/* ---- the unit ------------------------------------------------------------------------------------------------- */

typedef struct unit_run { ptest_buf content, record; vgu_decode_result res; char err[512]; int rc; } unit_run;

/* which: 0 vgu_decode_exact_with(GO | 7Z), 1 the family alone, 2 7-Zip alone, 3 GO alone */
static void decode_unit(const unsigned char *s, size_t n, const unsigned char *hist, size_t nhist, int which, unit_run *u)
{
    memset(u, 0, sizeof *u);
    ptest_mem cm;
    vg_reader c = ptest_reader(&cm, s, n);
    vg_writer cw = ptest_writer(&u->content), rw = ptest_writer(&u->record);
    vgz_search *zs = vgz_search_new();
    vgu_decode_args a = { &c, 0, n, 1ull << 32, hist, nhist, &cw, &rw, 0, NULL, NULL, zs, NULL, NULL };
    if (which == 1) u->rc = vgu_decode_exact(&a, &u->res, u->err, sizeof u->err);
    else if (which == 2) u->rc = vgu_decode_exact_7z(&a, &u->res, u->err, sizeof u->err);
    else u->rc = vgu_decode_exact_with(&a, which == 3 ? VGU_X_GO : VGU_X_GO | VGU_X_7Z, &u->res, u->err, sizeof u->err);
    vgz_search_free(zs);
}

static int rebuild_unit(const unit_run *u, const unsigned char *s, size_t n)
{
    ptest_mem cm, rm;
    vg_reader c = ptest_reader(&cm, u->content.p, u->content.n), r = ptest_reader(&rm, u->record.p, u->record.n);
    vgu_cursor *cur = vgu_cursor_new();
    char err[256] = "";
    int ok = vgu_check(cur, &r, 0, u->record.n, err, sizeof err) == VG_OK;
    vgu_unit un = { 0, u->record.n, 0, u->content.n, 0, n, u->res.used, NULL, 0 };
    ok = ok && vgu_cursor_open(cur, &c, &r, &un, err, sizeof err) == VG_OK;
    unsigned char *o = malloc(n ? n : 1);
    ok = ok && vgu_cursor_read(cur, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, s, n) == 0;
    for (int i = 0; ok && i < 40 && n; i++) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % 20000) + 1;
        if (k > n - at) k = (size_t)(n - at);
        ok = vgu_cursor_read(cur, at, o, k, err, sizeof err) == VG_OK && memcmp(o, s + at, k) == 0;
    }
    if (!ok) fprintf(stderr, "  rebuild: %s\n", err);
    free(o);
    vgu_cursor_free(cur);
    return ok;
}

static void case_unit(void)
{
    static const int L[] = { 6, 9, 1, 5, 4, 7, 8, 3, 2, -2, 0 };
    static const int IN[] = { 0, 2, 8 };
    for (size_t t = 0; t < sizeof L / sizeof L[0]; t++) {
        for (int j = 0; j < 3; j++) {
            int in = IN[j];
            size_t n = 0, cn = INPUT[in].n;
            unsigned char *s = encode(L[t], inputs[in], cn, &n);
            unsigned char *st = malloc(n + 3);
            memcpy(st, s, n);
            memcpy(st + n, "abc", 3);
            unit_run u;
            decode_unit(st, n + 3, NULL, 0, 0, &u);
            CHECK(u.rc == VG_OK);
            if (u.rc != VG_OK) fprintf(stderr, "  level %d input %d: %s\n", L[t], in, u.err);
            /* (a level whose stream another level makes the same is named by the first in decode's order) */
            CHECK(u.res.kind == VGU_GOFL && u.res.used == n && u.res.produced == cn);
            CHECK(u.content.n == cn && memcmp(u.content.p, inputs[in], cn) == 0);
            CHECK(u.record.n > 0 && u.record.p[0] == VGU_GOFL && u.record.p[1] == DGOFL_VERSION && u.record.n <= 1 + 2 + 2 * 4 + 3 && u.res.record_end == u.record.n);
            CHECK(memcmp(u.record.p + u.record.n - 3, "abc", 3) == 0);
            {
                ptest_mem km;
                vg_reader kr = ptest_reader(&km, u.record.p, u.record.n);
                CHECK(vgu_record_kept(&kr, 0, u.record.n) == 0);
            }
            CHECK(rebuild_unit(&u, st, n + 3));
            /* the family alone and 7-Zip alone refuse it (but where zlib or 7-Zip happens to make the same bytes) */
            if (in == 0 && L[t] >= 2) {
                unit_run v;
                decode_unit(s, n, NULL, 0, 1, &v); CHECK(v.rc == VG_ERR); free(v.content.p); free(v.record.p);
                decode_unit(s, n, NULL, 0, 2, &v); CHECK(v.rc == VG_ERR); free(v.content.p); free(v.record.p);
            }
            free(u.content.p); free(u.record.p); free(st); free(s);
        }
    }
    /* each level is named by its own number where no earlier level makes the same stream */
    {
        size_t n = 0;
        unsigned char *s = encode(9, inputs[0], INPUT[0].n, &n);
        unit_run u;
        decode_unit(s, n, NULL, 0, 3, &u);
        CHECK(u.rc == VG_OK && u.record.n >= 3 && u.record.p[2] == 9 + 2);
        free(u.content.p); free(u.record.p); free(s);
        s = encode(1, inputs[0], INPUT[0].n, &n);
        decode_unit(s, n, NULL, 0, 3, &u);
        CHECK(u.rc == VG_OK && u.record.n >= 3 && u.record.p[2] == 1 + 2);
        free(u.content.p); free(u.record.p); free(s);
        s = encode(-2, inputs[0], INPUT[0].n, &n);
        decode_unit(s, n, NULL, 0, 3, &u);
        CHECK(u.rc == VG_OK && u.record.n >= 3 && u.record.p[2] == 0);
        free(u.content.p); free(u.record.p); free(s);
    }
    /* a zlib stream stays the family's, a 7-Zip stream 7-Zip's */
    {
        size_t n = INPUT[0].n;
        uLongf zn = compressBound(n);
        unsigned char *z = malloc(zn);
        z_stream zs;
        memset(&zs, 0, sizeof zs);
        deflateInit2(&zs, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        zs.next_in = inputs[0]; zs.avail_in = (uInt)n; zs.next_out = z; zs.avail_out = (uInt)zn;
        deflate(&zs, Z_FINISH);
        size_t used = zs.total_out;
        deflateEnd(&zs);
        unit_run u;
        decode_unit(z, used, NULL, 0, 0, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_FAMILY);
        free(u.content.p); free(u.record.p); free(z);
        d7zx_params p = { 1, 32, 1, 32 };
        mpull m = { inputs[2], INPUT[2].n, 0 };
        d7zx *e = d7zx_new(&p, INPUT[2].n, mpull_fn, &m);
        ptest_buf o = { 0 };
        for (;;) { const uint8_t *q; size_t k; if (d7zx_more(e, &q, &k) <= 0) break; b_put(&o, q, k); }
        d7zx_free(e);
        decode_unit(o.p, o.n, NULL, 0, 0, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_7ZX);
        free(u.content.p); free(u.record.p);
        decode_unit(o.p, o.n, NULL, 0, 3, &u);   /* Go alone */
        CHECK(u.rc == VG_ERR);
        free(u.content.p); free(u.record.p); free(o.p);
    }
}

/* Go 1.26's compress/flate at level 6: Write("hello, hello, hello world\n" three times), Flush, Write("goodbye
 * goodbye\n"), Close (made by Go itself): it ends as Go's streams end, but no single Write makes it */
static const unsigned char GO_FLUSHED[] = {
    0xca, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0x40, 0xa6, 0x14, 0xca, 0xf3, 0x8b, 0x72, 0x52, 0xb8, 0xc8, 0x91, 0x01, 0x00,
    0x00, 0x00, 0xff, 0xff, 0x4a, 0xcf, 0xcf, 0x4f, 0x49, 0xaa, 0x4c, 0x55, 0x80, 0xd2, 0x5c, 0x80, 0x00, 0x00, 0x00, 0xff,
    0xff };

static void case_refused(void)
{
    unit_run u;
    decode_unit(GO_FLUSHED, sizeof GO_FLUSHED, NULL, 0, 0, &u);
    CHECK(u.rc == VG_ERR && strstr(u.err, "Go's compress/flate at any level"));
    CHECK(u.content.n == 26 * 3 + 16 || u.content.n == 0);
    free(u.content.p); free(u.record.p);
    /* a Go stream given history */
    {
        size_t n = 0;
        unsigned char *s = encode(6, inputs[0], 50000, &n);
        unsigned char hist[100];
        memset(hist, 'q', sizeof hist);
        decode_unit(s, n, hist, sizeof hist, 0, &u);
        CHECK(u.rc == VG_ERR);
        free(u.content.p); free(u.record.p);
        decode_unit(s, n - 1, NULL, 0, 0, &u);   /* cut */
        CHECK(u.rc == VG_ERR);
        free(u.content.p); free(u.record.p);
        free(s);
    }
    /* stored blocks of 1000 bytes ending with an empty stored block (Go's ending, not Go's blocks) */
    {
        ptest_buf b = { 0 };
        for (size_t at = 0; at < 20000; at += 1000) {
            b_u8(&b, 0);
            b_u16(&b, 1000); b_u16(&b, (unsigned)(~1000u & 0xffff));
            b_put(&b, inputs[2] + at, 1000);
        }
        b_u8(&b, 1); b_u16(&b, 0); b_u16(&b, 0xffff);
        decode_unit(b.p, b.n, NULL, 0, 0, &u);
        CHECK(u.rc == VG_ERR);
        free(u.content.p); free(u.record.p); free(b.p);
    }
    /* bodies refused: another version, level 12, level -1 (never written), sizes that are not the unit's */
    {
        size_t n = 0;
        unsigned char *s = encode(6, inputs[2], INPUT[2].n, &n);
        decode_unit(s, n, NULL, 0, 0, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_GOFL && u.record.p[2] == 8);
        ptest_mem cm, rm;
        vg_reader c = ptest_reader(&cm, u.content.p, u.content.n);
        char err[256];
        for (int f = 0; f < 5; f++) {
            unsigned char *r = malloc(u.record.n);
            memcpy(r, u.record.p, u.record.n);
            if (f == 0) r[1] = DGOFL_VERSION + 1;
            if (f == 1) r[2] = 12;
            if (f == 2) r[2] = 1;
            vg_reader rr = ptest_reader(&rm, r, u.record.n);
            vgu_cursor *cur = vgu_cursor_new();
            if (f < 3) CHECK(vgu_check(cur, &rr, 0, u.record.n, err, sizeof err) == VG_ERR);
            vgu_unit un = { 0, u.record.n, 0, u.content.n - (f == 3), 0, n, n - (f == 4), NULL, 0 };
            CHECK(vgu_cursor_open(cur, &c, &rr, &un, err, sizeof err) == VG_ERR);
            vgu_cursor_free(cur);
            free(r);
        }
        /* a level that opens but is not the stream's: the cursor's bytes differ (never the original's) */
        {
            unsigned char *r = malloc(u.record.n);
            memcpy(r, u.record.p, u.record.n);
            r[2] = 9 + 2;
            vg_reader rr = ptest_reader(&rm, r, u.record.n);
            vgu_cursor *cur = vgu_cursor_new();
            vgu_unit un = { 0, u.record.n, 0, u.content.n, 0, n, n, NULL, 0 };
            unsigned char *o = malloc(n);
            int same = vgu_cursor_open(cur, &c, &rr, &un, err, sizeof err) == VG_OK && vgu_cursor_read(cur, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, s, n) == 0;
            CHECK(!same);
            free(o);
            vgu_cursor_free(cur);
            free(r);
        }
        free(u.content.p); free(u.record.p); free(s);
    }
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static void real_file(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    size_t at = n > 6 && (a[0] & 15) == 8 && ((a[0] << 8) | a[1]) % 31 == 0 ? 2 : 0;   /* (a zlib header) */
    double t0 = now();
    unit_run u;
    decode_unit(a + at, n - at, NULL, 0, 0, &u);
    double t1 = now();
    int ok = u.rc == VG_OK && rebuild_unit(&u, a + at, n - at);
    double t2 = now();
    CHECK(ok);
    fprintf(stderr, "  %s: %s, unit kind %d level %d, stream %llu bytes, content %zu, record %zu; decode %.1f MB/s, rebuild %.1f MB/s%s%s\n", path,
            ok ? "BIT-EXACT" : "REFUSED", u.res.kind, u.res.kind == VGU_GOFL && u.record.n > 2 ? u.record.p[2] - 2 : 99,
            (unsigned long long)u.res.used, u.content.n, u.record.n, (n - at) / 1e6 / (t1 - t0), (n - at) / 1e6 / (t2 - t1), u.rc ? ": " : "", u.rc ? u.err : "");
    free(u.content.p); free(u.record.p); free(a);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--dump")) {
        int k = atoi(argv[2]);
        if (k < 0 || k >= NIN) return 2;
        unsigned char *p = ka_make(INPUT[k].kind, INPUT[k].n, INPUT[k].seed);
        FILE *f = fopen(argv[3], "wb");
        if (!f || (INPUT[k].n && fwrite(p, 1, INPUT[k].n, f) != INPUT[k].n)) return 1;
        fclose(f);
        free(p);
        return 0;
    }
    for (int k = 0; k < NIN; k++) inputs[k] = ka_make(INPUT[k].kind, INPUT[k].n, INPUT[k].seed);
    if (argc > 1) { for (int i = 1; i < argc; i++) real_file(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "known answers from Go's compress/flate\n");
    case_known();
    fprintf(stderr, "snapshots\n");
    case_snapshots();
    fprintf(stderr, "the unit (kind 6)\n");
    case_unit();
    fprintf(stderr, "refused\n");
    case_refused();
    for (int k = 0; k < NIN; k++) free(inputs[k]);
    return PTEST_DONE();
}
