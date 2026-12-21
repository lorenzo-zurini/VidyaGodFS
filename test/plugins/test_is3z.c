/* test_is3z.c - the IS3Z plugin (InstallShield 3 Z archives, _SETUP.LIB): archives built here (the 255-byte header,
 * imploded streams of each literal mode, a stream with tail bytes, a stream that does not explode, two directories, the
 * tables at the end), the members are the exploded files by directory and name, everything round-trips bit for bit; a
 * file table that does not end the archive, a stream overlapping the tables are not recognised; hostile files and
 * records never crash.
 *
 * Extra arguments are real Z archives to round-trip too (read only).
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
    z.p = malloc(len + 8); z.cap = len + 8;
    dcl_implode(W, d, n, mode, dbits, z.p, len, &len);
    z.n = len;
    dcl_free(W);
    return z;
}

typedef struct f { const char *name; unsigned dir; ptest_buf z; } f;

static ptest_buf build(f *fs, int nf, const char *const *dirs, int nd)
{
    ptest_buf a = { 0 };
    b_zeros(&a, 255);
    size_t *off = calloc((size_t)nf, sizeof *off);
    for (int i = 0; i < nf; ++i) { off[i] = a.n; b_put(&a, fs[i].z.p, fs[i].z.n); }
    size_t dt = a.n;
    for (int d = 0; d < nd; ++d) {
        size_t nl = strlen(dirs[d]), es = 6 + nl + 5;
        unsigned cnt = 0;
        for (int i = 0; i < nf; ++i) cnt += fs[i].dir == (unsigned)d;
        b_u16(&a, cnt); b_u16(&a, (unsigned)es); b_u16(&a, (unsigned)nl); b_put(&a, dirs[d], nl); b_zeros(&a, 5);
    }
    size_t ft = a.n;
    for (int i = 0; i < nf; ++i) {
        size_t nl = strlen(fs[i].name), el = 30 + nl + 12;
        b_u8(&a, 0); b_u16(&a, fs[i].dir); b_u32(&a, 12345); b_u32(&a, (uint32_t)fs[i].z.n); b_u32(&a, (uint32_t)off[i]);
        b_u32(&a, 0x5bce1f92u); b_u32(&a, 0x80); b_u16(&a, (unsigned)el); b_u32(&a, 0); b_u8(&a, (unsigned)nl);
        b_put(&a, fs[i].name, nl); b_zeros(&a, 12);
    }
    p32(a.p, 0x8C655D13u); a.p[4] = 0x3a; a.p[5] = 1; a.p[6] = 2;
    a.p[12] = (unsigned char)nf; a.p[13] = 0;
    p32(a.p + 18, (uint32_t)a.n);
    p32(a.p + 41, (uint32_t)dt); p32(a.p + 45, (uint32_t)(ft - dt)); a.p[49] = (unsigned char)nd; a.p[50] = 0;
    p32(a.p + 51, (uint32_t)ft); p32(a.p + 55, (uint32_t)(a.n - ft));
    free(off);
    return a;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("IS3Z", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *t1 = ps_bytes(30000, 0), *t2 = ps_bytes(4000, 1);
    f fs[4] = { { "INST.BMP", 0, implode(t1, 30000, 0, 6) }, { "readme.txt", 1, implode(t1, 7000, 1, 5) },
                { "tail.dll", 1, implode(t2, 4000, 0, 4) }, { "raw.bin", 0, { 0 } } };
    b_put(&fs[2].z, "\x11\x22", 2);
    b_put(&fs[3].z, "\x09\x09", 2); b_put(&fs[3].z, t2, 100);
    const char *dirs[2] = { "", "PROGRAM" };
    ptest_buf a = build(fs, 4, dirs, 2);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 5);
    ptest_buf c, r;
    if (ps_round_trip(P, "is3z", a.p, a.n, &c, &r, 80)) {
        CHECK(ps_member_is(&l, "INST.BMP", c.p, t1, 30000));
        CHECK(ps_member_is(&l, "PROGRAM/readme.txt", c.p, t1, 7000));
        CHECK(ps_member_is(&l, "PROGRAM/tail.dll", c.p, t2, 4000));
        CHECK(ps_member_is(&l, "raw.bin", c.p, fs[3].z.p, fs[3].z.n));
        ps_hostile_record(P, &c, &r, a.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, 255, 200);
    /* a byte after the file table */
    b_u8(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.n--;
    /* the last stream's size reaching into the tables (entry 3: raw.bin, the last stream) */
    size_t ft = (size_t)a.p[51] | (size_t)a.p[52] << 8 | (size_t)a.p[53] << 16;
    size_t e3 = ft;
    for (int i = 0; i < 3; ++i) e3 += (size_t)a.p[e3 + 23] | (size_t)a.p[e3 + 24] << 8;
    p32(a.p + e3 + 7, (uint32_t)(fs[3].z.n + 1));
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    p32(a.p + e3 + 7, (uint32_t)fs[3].z.n);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    /* bytes in the file table after its last entry */
    b_zeros(&a, 3);
    p32(a.p + 55, (uint32_t)(a.n - ft));
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    for (int i = 0; i < 4; ++i) free(fs[i].z.p);
    free(t1); free(t2);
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
