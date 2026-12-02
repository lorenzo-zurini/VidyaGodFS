/* test_bzip2.c - the BZIP2 plugin, version 1: bzip2 files made here with the plugins' own bzip2 1.0.8 (one block; many
 * blocks at block size 1, with long runs of one byte across their ends, where bzip2 carries the open run into the next
 * block; several streams at several block sizes, an empty one; tails of zeros and of junk; a stream whose padding bits are
 * not zeros: kept raw) decode to their bytes and are made again bit for bit from content + record, at any offset.
 * Damaged files and records are refused or read without a crash.
 *
 * Extra arguments are real bzip2 files to round-trip too (read only): their streams, how many were made again, the record
 * size and speeds are printed.
 */
#include "psimple.h"

#include "bzip2108/bz108_names.h"
#include "bzip2108/bzlib.h"

#include <time.h>

static const vg_plugin *P;

static void stream(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    unsigned cap = (unsigned)(n + n / 100 + 1200);
    char *o = malloc(cap);
    unsigned m = cap;
    int r = BZ2_bzBuffToBuffCompress(o, &m, (char *)(uintptr_t)d, (unsigned)n, level, 0, 30);
    CHECK(r == BZ_OK);
    b_put(b, o, m);
    free(o);
}

/* the record's index, as bzip2.c writes it */
typedef struct rstat { uint64_t streams, made, raw, blocks, tail_n, tail_mode; } rstat;

static int rv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned c = p[(*i)++]; *v |= (uint64_t)(c & 127) << s; if (!(c & 128)) return 0; }
    return -1;
}

static int record_stats(const ptest_buf *r, rstat *st)
{
    memset(st, 0, sizeof *st);
    if (r->n < 40 || memcmp(r->p + r->n - 40, "VGBZIP21", 8) != 0) return -1;
    const unsigned char *t = r->p + r->n - 40;
    uint64_t ia = 0, in = 0;
    for (int k = 0; k < 8; ++k) { ia |= (uint64_t)t[24 + k] << (8 * k); in |= (uint64_t)t[32 + k] << (8 * k); }
    const unsigned char *x = r->p + ia;
    size_t i = 0, n = (size_t)in;
    if (rv(x, n, &i, &st->streams)) return -1;
    for (uint64_t s = 0; s < st->streams; ++s) {
        uint64_t made, level, used, usize, nb, v;
        if (rv(x, n, &i, &made) || rv(x, n, &i, &level) || rv(x, n, &i, &used) || rv(x, n, &i, &usize)) return -1;
        if (!made) { ++st->raw; continue; }
        ++st->made;
        if (rv(x, n, &i, &nb)) return -1;
        st->blocks += nb;
        for (uint64_t k = 0; k < 3 * nb; ++k) if (rv(x, n, &i, &v)) return -1;
    }
    if (rv(x, n, &i, &st->tail_n) || rv(x, n, &i, &st->tail_mode)) return -1;
    return 0;
}

static int content_is(const ptest_buf *c, const unsigned char *d, size_t n) { return c->n == n && (n == 0 || memcmp(c->p, d, n) == 0); }

/* text, random bytes and runs of one byte (some of them past 255, some far longer) */
static unsigned char *mixed(size_t n)
{
    unsigned char *d = malloc(n), *t = ps_bytes(n, 0);
    size_t i = 0;
    while (i < n) {
        size_t k = 1 + (size_t)(ps_rnd() % 4000);
        if (k > n - i) k = n - i;
        int kind = (int)(ps_rnd() % 4);
        if (kind == 0) memcpy(d + i, t + i, k);
        else if (kind == 1) for (size_t j = 0; j < k; ++j) d[i + j] = (unsigned char)ps_rnd();
        else memset(d + i, kind == 2 ? 'a' : (int)(ps_rnd() & 255), k);
        i += k;
    }
    free(t);
    return d;
}

static void case_one(void)
{
    size_t n = 200000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    stream(&b, d, n, 9);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_round_trip(P, "one block", b.p, b.n, &c, &r, 60));
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.streams == 1 && st.made == 1 && st.blocks == 1 && st.tail_n == 0);
    CHECK(r.n < 100);
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && ps_member_is(&l, "data", c.p, d, n));
    ps_free_listing(&l);
    free(c.p); free(r.p); free(b.p); free(d);
}

static void case_blocks(void)
{
    for (int round = 0; round < 3; ++round) {
        size_t n = 1500000 + (size_t)round * 77777;
        unsigned char *d = mixed(n);
        /* runs that straddle where block size 1's blocks end, whatever they are */
        for (size_t at = 90000; at + 3000 < n; at += 97001) memset(d + at, 'z', 2000 + (size_t)round * 400);
        ptest_buf b = { 0 }, c, r;
        stream(&b, d, n, 1);
        char label[32];
        snprintf(label, sizeof label, "blocks %d", round);
        CHECK(ps_round_trip(P, label, b.p, b.n, &c, &r, 80));
        CHECK(content_is(&c, d, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.made == 1 && st.blocks >= 5);
        fprintf(stderr, "  %zu bytes in %llu blocks: record %zu bytes for %zu\n", n, (unsigned long long)st.blocks, r.n, b.n);
        free(c.p); free(r.p); free(b.p); free(d);
    }
}

static void case_streams(void)
{
    size_t n = 300000;
    unsigned char *d = mixed(n);
    ptest_buf b = { 0 }, c, r, want = { 0 };
    stream(&b, d, 120000, 2); b_put(&want, d, 120000);
    stream(&b, d, 0, 9);
    stream(&b, d + 120000, 180000, 9); b_put(&want, d + 120000, 180000);
    b_zeros(&b, 700);
    CHECK(ps_round_trip(P, "streams", b.p, b.n, &c, &r, 80));
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.streams == 3 && st.made == 3 && st.tail_n == 700 && st.tail_mode == 0);
    free(c.p); free(r.p);
    b.n -= 700;
    b_put(&b, "BZh9 but not a stream at all", 28);
    CHECK(ps_round_trip(P, "junk tail", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, want.p, want.n));
    CHECK(record_stats(&r, &st) == 0 && st.streams == 3 && st.tail_n == 28 && st.tail_mode == 1);
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, b.n, 60);
    free(want.p); free(b.p); free(d);
}

static void case_raw(void)
{
    /* a stream whose last byte has padding bits: one of them set */
    unsigned char *d = mixed(60000);
    ptest_buf b = { 0 }, c, r;
    size_t n = 50000;
    for (;; ++n) {
        b.n = 0;
        stream(&b, d, n, 9);
        /* the padding: bits after the combined CRC; find them by making the stream with a zero bit flipped */
        unsigned char last = b.p[b.n - 1];
        if ((last & 1) == 0) {
            b.p[b.n - 1] |= 1;
            ptest_buf c2, r2;
            char err[256];
            int ok = ps_decode(P, b.p, b.n, &c2, &r2, err) == VG_OK;
            rstat st;
            int raw = ok && record_stats(&r2, &st) == 0 && st.raw == 1;
            free(c2.p); free(r2.p);
            if (raw) break;
            b.p[b.n - 1] = last;
        }
        if (n > 50200) { CHECK(0); break; }
    }
    CHECK(ps_round_trip(P, "raw", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.raw == 1 && st.made == 0 && r.n >= b.n);
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    free(c.p); free(r.p); free(b.p); free(d);
}

static void case_refused(void)
{
    size_t n = 100000;
    unsigned char *d = ps_bytes(n, 0);
    ptest_buf b = { 0 }, c, r;
    char err[256] = "";
    stream(&b, d, n, 9);
    CHECK(ps_decode(P, b.p, b.n - 20, &c, &r, err) == VG_ERR && strstr(err, "bzip2"));
    free(c.p); free(r.p);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[3] = '0';
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[3] = '9';
    x[4] = 0;
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n);
    x[b.n / 2] ^= 0x10;   /* the block's CRC no longer holds */
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    CHECK(ps_recognise(P, b.p, 13) == 0);
    CHECK(ps_round_trip(P, "refused", b.p, b.n, &c, &r, 10));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n - 1), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "content"));
    /* a record whose block CRC is not the block's: refused when the block is made */
    ps_hostile_record(P, &c, &r, b.n, r.n, 300);
    r.p[r.n - 40 + 2] = 'X';
    cr = ptest_reader(&cm, c.p, c.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "not a BZIP2"));
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, 64, 40);
    free(x); free(b.p); free(d);
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static void real_bz(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    char err[512] = "";
    double t0 = now();
    int ok = ps_decode(P, a, n, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free(a); free(c.p); free(r.p); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(n ? n : 1);
    int same = e && P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    double t2 = now();
    CHECK(same);
    if (!same) fprintf(stderr, "  %s: %s\n", path, err);
    int rnd_ok = 1;
    for (int i = 0; e && i < 20 && rnd_ok && n; ++i) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % 100000) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = P->encode(e, at, o, k, err, sizeof err) == VG_OK && memcmp(o, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    if (e) P->encoder_close(e);
    rstat st;
    record_stats(&r, &st);
    fprintf(stderr, "  %s: %s, %zu bytes, %llu streams (%llu made, %llu raw), %llu blocks, tail %llu; content %zu, record %zu (%.3f%%); "
            "decode %.1f MB/s, rebuild %.1f MB/s\n", path, same && rnd_ok ? "BIT-EXACT" : "DIFFERS", n, (unsigned long long)st.streams,
            (unsigned long long)st.made, (unsigned long long)st.raw, (unsigned long long)st.blocks, (unsigned long long)st.tail_n,
            c.n, r.n, 100.0 * (double)r.n / (double)n, n / 1e6 / (t1 - t0), n / 1e6 / (t2 - t1));
    free(o); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BZIP2", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_bz(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "one block\n");
    case_one();
    fprintf(stderr, "many blocks, runs across their ends\n");
    case_blocks();
    fprintf(stderr, "several streams, tails\n");
    case_streams();
    fprintf(stderr, "a raw stream\n");
    case_raw();
    fprintf(stderr, "refused\n");
    case_refused();
    return PTEST_DONE();
}
