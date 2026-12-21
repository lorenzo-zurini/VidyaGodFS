/* test_pdbembed.c - the PDBEMBED plugin (programs carrying their PDB zlib-compressed, PDB_EMBED_V1): programs built here
 * (the stream by zlib, the 28-byte trailer, zero padding, a signature; and without a signature), the members are the
 * program and the inflated PDB, everything round-trips bit for bit; a stream zlib does not make (stored blocks of odd
 * sizes) is kept by another unit and still made again; a trailer whose sizes do not fit, a non-zero padding byte are not
 * recognised; hostile files and records never crash.
 *
 * Extra arguments are real files to round-trip too (read only).
 */
#include "ppe.h"
#include "vgseg.h"

#include <zlib.h>

static const vg_plugin *P;

static void b_u64(ptest_buf *b, uint64_t v) { b_u32(b, (uint32_t)v); b_u32(b, (uint32_t)(v >> 32)); }

static size_t build(ptest_buf *a, const unsigned char *pdb, size_t n, int stored, size_t pad, int sign)
{
    size_t E = ppe_make(a, 3, 2500, NULL), z0 = a->n;
    if (!stored) {
        uLongf cn = compressBound(n);
        unsigned char *z = malloc(cn);
        compress2(z, &cn, pdb, n, 9);
        b_put(a, z, cn);
        free(z);
    } else {
        b_u8(a, 0x78); b_u8(a, 0x01);
        for (size_t at = 0; at < n; at += 999) {
            size_t k = n - at < 999 ? n - at : 999;
            b_u8(a, at + k == n); b_u16(a, (unsigned)k); b_u16(a, (unsigned)~k & 0xffff); b_put(a, pdb + at, k);
        }
        uLong ad = adler32(1, pdb, (uInt)n);
        for (int i = 3; i >= 0; --i) b_u8(a, (ad >> (8 * i)) & 255);
    }
    size_t zn = a->n - z0;
    b_u64(a, n); b_u64(a, zn); b_put(a, "PDB_EMBED_V1", 12);
    b_zeros(a, pad);
    if (sign) { unsigned char *s = ps_bytes(1500, 1); ppe_set_cert(a, (uint32_t)a->n, 1500); b_put(a, s, 1500); free(s); }
    return E;
}

static void check(const char *label, const unsigned char *pdb, size_t n, int stored, size_t pad, int sign)
{
    ptest_buf a;
    size_t E = build(&a, pdb, n, stored, pad, sign);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 2 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, label, a.p, a.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "program", c.p, a.p, E));
        CHECK(ps_member_is(&l, "program.pdb", c.p, pdb, n));
        vgs_stats st;
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(vgs_record_stats("VGPDBE1", &rr, &st, err, sizeof err) == VG_OK && st.raw == 0);
        CHECK(stored ? st.zfamily == 0 : st.zfamily == 1);
        ps_hostile_record(P, &c, &r, a.n, r.n, 80);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(a.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PDBEMBED", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *pdb = ps_bytes(60000, 0);
    memcpy(pdb, "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS", 30);
    check("signed", pdb, 60000, 0, 11, 1);
    check("unsigned", pdb, 60000, 0, 0, 0);
    check("stored", pdb, 60000, 1, 4, 1);
    ptest_buf a;
    build(&a, pdb, 60000, 0, 7, 1);
    ps_hostile_container(P, a.p, a.n, a.n, 150);
    size_t t = 0;
    for (size_t i = 0; i + 12 <= a.n; ++i) if (memcmp(a.p + i, "PDB_EMBED_V1", 12) == 0) t = i;
    a.p[t + 12 + 3] = 1;                                     /* a padding byte that is not zero */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.p[t + 12 + 3] = 0;
    a.p[t - 8] ^= 1;                                         /* the stream's size */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    free(pdb);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        ptest_buf c, r;
        if (ps_round_trip(P, argv[i], x, n, &c, &r, 10)) {
            fprintf(stderr, "  %s: content %zu, record %zu (container %zu)\n", argv[i], c.n, r.n, n);
            free(c.p); free(r.p);
        }
        free(x);
    }
    return PTEST_DONE();
}
