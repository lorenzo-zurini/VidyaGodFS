/* test_dcldir.c - the DCLDIR plugin (a directory of PKWARE DCL imploded files: the .Z parts of the Netscape/EarthLink
 * installer): directories built here (binary and ASCII streams of each dictionary size, an empty file, junk after the
 * names' NULs (an empty file's stream, too short to explode, stored), a stream with tail bytes after its end marker, a stream implode does not make: its bytes kept, and one
 * that does not explode: stored), the members are the exploded files, everything round-trips bit for bit; streams that
 * do not reach the file's end or do not follow each other are not recognised; hostile files and records never crash.
 *
 * Extra arguments are real .Z files to round-trip too (read only).
 */
#include "psimple.h"
#include "dcl.h"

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
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        if (ps_round_trip(P, argv[i], x, n, &c, &r, 20)) {
            fprintf(stderr, "  %s: content %zu, record %zu (container %zu)\n", argv[i], c.n, r.n, n);
            free(c.p); free(r.p);
        }
        free(x);
    }
    return PTEST_DONE();
}
