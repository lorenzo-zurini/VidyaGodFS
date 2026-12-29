/* test_dcldir.c - the DCLDIR plugin (a directory of PKWARE DCL imploded files: the .Z parts of the Netscape/EarthLink
 * installer): directories built here (binary and ASCII streams of each dictionary size, an empty file, junk after the
 * names' NULs (an empty file's stream, too short to explode, stored), a stream with tail bytes after its end marker, a stream implode does not make: its bytes kept, and one
 * that does not explode: stored), the members are the exploded files, everything round-trips bit for bit; streams that
 * do not reach the file's end or do not follow each other are not recognised; hostile files and records never crash.
 *
 * VERSION 2 (arc-implode, 12-29): version 1's directory (binary and ASCII streams of each dictionary size, a tail) decodes
 * with a record of layout and implode's parameters only; the empty file's stream (too short to explode) is an empty
 * member made by implode; a stream that does not explode is kept as shipped as "<name>.dcl"; a stream PKWARE's implode
 * does not make (literals only) refuses the file where version 1 keeps it; version 1's record with that kept stream,
 * under version 2's magic, is refused by version 2's encoder and its record_kept.
 *
 * Extra arguments are real .Z files to round-trip too (read only), by both versions.
 */
#include "psimple.h"
#include "dcl.h"

#include <time.h>

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static const vg_plugin *P;

static ptest_buf implode(const unsigned char *d, size_t n, unsigned mode, unsigned dbits)
{
    dcl *W = dcl_new();
    size_t len = 0;
    dcl_implode(W, d, n, mode, dbits, NULL, 0, &len);
    ptest_buf z = { 0 };
    z.p = malloc(len + 1); z.cap = len + 1;
    dcl_implode(W, d, n, mode, dbits, z.p, len, &len);
    z.n = len;
    dcl_free(W);
    return z;
}

typedef struct f { const char *name; ptest_buf z; const unsigned char *d; size_t n; int exploded; } f;

static ptest_buf build(f *fs, int nf)
{
    ptest_buf a = { 0 };
    b_u32(&a, (uint32_t)nf);
    size_t at = 4 + 29 * (size_t)nf;
    for (int i = 0; i < nf; ++i) {
        unsigned char nm[13];
        memset(nm, 0xAB, 13);                                 /* junk after the NUL */
        memcpy(nm, fs[i].name, strlen(fs[i].name) + 1);
        b_put(&a, nm, 13);
        b_u32(&a, 0x339bad83u); b_u32(&a, 0x01bb3933u);
        b_u32(&a, (uint32_t)at); b_u32(&a, (uint32_t)(at + fs[i].z.n));
        at += fs[i].z.n;
    }
    for (int i = 0; i < nf; ++i) b_put(&a, fs[i].z.p, fs[i].z.n);
    return a;
}

/* a stream PKWARE's implode does not make: every byte a literal (binary), then the end marker as implode writes it */
static ptest_buf literals_only(const unsigned char *d, size_t n)
{
    ptest_buf e = implode(d, 0, 0, 6);
    unsigned endbits = (unsigned)e.p[2] | (unsigned)e.p[3] << 8;
    ptest_buf z = { 0 };
    b_u8(&z, 0); b_u8(&z, 6);
    uint64_t acc = 0; unsigned have = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i < n) { acc |= (uint64_t)d[i] << (have + 1); have += 9; }
        else { acc |= (uint64_t)endbits << have; have += 16; }
        while (have >= 8) { b_u8(&z, (unsigned)(acc & 255)); acc >>= 8; have -= 8; }
    }
    if (have) b_u8(&z, (unsigned)(acc & 255));
    free(e.p);
    return z;
}

static uint64_t kept(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}


/* the listing and the decode agree: the files' sizes add up to the content */
static int sizes_match(const listing *l, size_t content_n)
{
    uint64_t t = 0;
    for (size_t k = 0; k < l->n; ++k) if (l->m[k].kind != VG_DIR) t += l->m[k].size;
    return t == content_n;
}

static void case_v2(void)
{
    const vg_plugin *P2 = vg_plugin_find("DCLDIR", 2);
    CHECK(P2 != NULL && P2->record_kept != NULL);
    if (!P2) return;
    unsigned char *t1 = ps_bytes(20000, 0), *t2 = ps_bytes(5000, 1), *t3 = ps_bytes(70000, 0);
    f fs[7] = { { "access.exe", implode(t2, 5000, 0, 6), t2, 5000, 1 }, { "license.txt", implode(t1, 20000, 1, 4), t1, 20000, 1 },
                { "big.dat", implode(t3, 70000, 0, 5), t3, 70000, 1 }, { "empty.txt", implode(t1, 0, 0, 6), t1, 0, 1 },
                { "tail.bin", implode(t1, 3000, 0, 6), t1, 3000, 1 }, { "raw.bin", { 0 }, t2, 50, 0 },
                { "ascii6.txt", implode(t3, 9000, 1, 6), t3, 9000, 1 } };
    b_put(&fs[4].z, "\x5a\xa5\x11", 3);
    b_put(&fs[5].z, "\x07\x09", 2); b_put(&fs[5].z, t2, 48);
    b_put(&fs[6].z, "\x01\x02", 2);                        /* an ASCII stream's tail too */
    ptest_buf a = build(fs, 7);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P2, a.p, a.n) == 1);
    CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 7 && l.order_ok);
    CHECK(ps_find(&l, "raw.bin") == NULL && ps_find(&l, "empty.txt.dcl") == NULL);
    ptest_buf c, r;
    if (ps_round_trip(P2, "dcldir2", a.p, a.n, &c, &r, 80)) {
        CHECK(sizes_match(&l, c.n));
        for (int i = 0; i < 7; ++i)
            if (i != 3 && i != 5) CHECK(ps_member_is(&l, fs[i].name, c.p, fs[i].d, fs[i].n));
        const lmember *e = ps_find(&l, "empty.txt");
        CHECK(e != NULL && e->size == 0);
        CHECK(ps_member_is(&l, "raw.bin.dcl", c.p, fs[5].z.p, fs[5].z.n));
        CHECK(r.n >= 64 && memcmp(r.p + r.n - 64, "VGDCLD2", 8) == 0 && r.n < 4 + 29 * 7 + 3 + 200);
        CHECK(kept(P2, &r) == 0);
        ps_hostile_record(P2, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(a.p);
    /* a stream implode does not make: version 2 refuses the file, version 1 keeps it */
    free(fs[6].z.p);
    fs[6].z = literals_only(t3, 9000);
    fs[6].name = "hand.txt";
    a = build(fs, 7);
    {
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, a.p, a.n);
        ptest_buf cw = { 0 }, rw = { 0 };
        vg_writer W = ptest_writer(&cw), R = ptest_writer(&rw);
        err[0] = 0;
        CHECK(P2->decode(&rd, &W, &R, err, sizeof err) == VG_ERR && strstr(err, "hand.txt") && strstr(err, "plugin gap"));
        free(cw.p); free(rw.p);
    }
    if (ps_round_trip(P, "dcldir1-kept", a.p, a.n, &c, &r, 10)) {
        CHECK(kept(P, &r) >= fs[6].z.n);
        memcpy(r.p + r.n - 64, "VGDCLD2", 8);
        CHECK(kept(P2, &r) == UINT64_MAX);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL && strstr(err, "kept segment"));
        if (e) P2->encoder_close(e);
        free(c.p); free(r.p);
    }
    free(a.p);
    for (int i = 0; i < 7; ++i) free(fs[i].z.p);
    free(t1); free(t2); free(t3);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DCLDIR", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *t1 = ps_bytes(20000, 0), *t2 = ps_bytes(5000, 1), *t3 = ps_bytes(70000, 0);
    f fs[6] = { { "access.exe", implode(t2, 5000, 0, 6), t2, 5000, 1 }, { "license.txt", implode(t1, 20000, 1, 4), t1, 20000, 1 },
                { "big.dat", implode(t3, 70000, 0, 5), t3, 70000, 1 }, { "empty.txt", implode(t1, 0, 0, 6), t1, 0, 1 },
                { "tail.bin", implode(t1, 3000, 0, 6), t1, 3000, 1 }, { "raw.bin", { 0 }, t2, 50, 0 } };
    b_put(&fs[4].z, "\x5a\xa5\x11", 3);                      /* bytes after the end marker */
    b_put(&fs[5].z, "\x07\x09", 2); b_put(&fs[5].z, t2, 48);  /* no DCL header: stored as it is */
    ptest_buf a = build(fs, 6);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 6 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "dcldir", a.p, a.n, &c, &r, 80)) {
        for (int i = 0; i < 5; ++i)
            if (i != 3) CHECK(ps_member_is(&l, fs[i].name, c.p, fs[i].d, fs[i].n));
        /* an empty file's stream is too short for PKWARE's reader (it reads a byte ahead): stored as it is */
        CHECK(ps_member_is(&l, "empty.txt", c.p, fs[3].z.p, fs[3].z.n));
        CHECK(ps_member_is(&l, "raw.bin", c.p, fs[5].z.p, fs[5].z.n));
        fprintf(stderr, "  record %zu bytes\n", r.n);
        CHECK(r.n < 4 + 29 * 6 + 3 + 50 + 160);              /* (the headers, the tail, the stored stream, segrec's table) */
        ps_hostile_record(P, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, 4 + 29 * 6 + 64, 300);
    /* a stream implode does not make (a literal sent as a copy is not PKWARE's choice): kept, still made again */
    {
        f g[1] = { { "odd.bin", implode(t1, 1000, 0, 6), t1, 1000, 1 } };
        g[0].z.p[5] ^= 0x01;                                  /* (changes what it explodes to, or fails) */
        ptest_buf b = build(g, 1);
        if (ps_recognise(P, b.p, b.n) == 1 && ps_round_trip(P, "kept", b.p, b.n, &c, &r, 20)) { free(c.p); free(r.p); }
        free(b.p); free(g[0].z.p);
    }
    /* one byte more after the last stream; a stream that does not start where the one before ends */
    b_u8(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.n--;
    p32(a.p + 4 + 29 + 21, (uint32_t)(4 + 29 * 6 + fs[0].z.n + 1));
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    for (int i = 0; i < 6; ++i) free(fs[i].z.p);
    free(t1); free(t2); free(t3);
    case_v2();
    const vg_plugin *P2 = vg_plugin_find("DCLDIR", 2);
    for (int i = 1; i < argc && P2; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        for (int v = 1; v <= 2; ++v) {
            const vg_plugin *Q = v == 1 ? P : P2;
            double t0 = now_s();
            if (ps_round_trip(Q, argv[i], x, n, &c, &r, 20)) {
                fprintf(stderr, "  DCLDIR %d %s: content %zu, record %zu (container %zu), record_kept %llu, %.2f s\n", v, argv[i], c.n, r.n, n,
                        (unsigned long long)kept(Q, &r), now_s() - t0);
                free(c.p); free(r.p);
            }
        }
        free(x);
    }
    return PTEST_DONE();
}
