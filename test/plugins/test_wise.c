/* test_wise.c - the WISE plugin (Wise Installation System self-extractors): programs built here (a header with its font
 * and texts, then files as raw deflate streams each with its CRC-32: one by zlib, one of stored blocks with the zero
 * byte Wise leaves after such a stream, an empty one, a program), the members are the stub and the inflated files by
 * place with their extensions, everything round-trips bit for bit; a wrong CRC or bytes after the last file are refused;
 * hostile files and records never crash.
 *
 * Extra arguments are real Wise installers to round-trip too (read only).
 */
#include "ppe.h"
#include "vgseg.h"

#include <zlib.h>

static const vg_plugin *P;

static void raw_deflate(ptest_buf *b, const unsigned char *d, size_t n, int level)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    size_t cap = deflateBound(&z, n) + 16;
    unsigned char *o = malloc(cap);
    z.next_in = (unsigned char *)d; z.avail_in = (uInt)n; z.next_out = o; z.avail_out = (uInt)cap;
    deflate(&z, Z_FINISH);
    b_put(b, o, cap - z.avail_out);
    deflateEnd(&z);
    free(o);
}

/* stored blocks of 700 bytes, then Wise's zero byte */
static void raw_stored(ptest_buf *b, const unsigned char *d, size_t n)
{
    for (size_t at = 0; at < n; at += 700) {
        size_t k = n - at < 700 ? n - at : 700;
        b_u8(b, at + k == n); b_u16(b, (unsigned)k); b_u16(b, (unsigned)~k & 0xffff); b_put(b, d + at, k);
    }
    b_u8(b, 0);
}

static void file(ptest_buf *b, const unsigned char *d, size_t n, int stored)
{
    if (stored) raw_stored(b, d, n); else raw_deflate(b, d, n, 9);
    b_u32(b, (uint32_t)crc32(0, d, (uInt)n));
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WISE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    ptest_buf a;
    size_t E = ppe_make(&a, 4, 1200, NULL);
    for (int i = 0; i < 20; ++i) b_u32(&a, (uint32_t)ps_rnd());
    b_u8(&a, 8);
    const char *texts = "MS Sans Serif\0Test Installation\0Initializing Wise Installation Wizard...";
    b_put(&a, texts, 14 + 18 + 41);
    unsigned char *bmp = ps_bytes(9000, 0), *gif = ps_bytes(3000, 1), *prog = ps_bytes(20000, 0);
    bmp[0] = 40; bmp[1] = bmp[2] = bmp[3] = 0;
    memcpy(gif, "GIF89a", 6);
    prog[0] = 'M'; prog[1] = 'Z';
    file(&a, bmp, 9000, 0);
    file(&a, gif, 3000, 1);
    file(&a, NULL, 0, 0);
    file(&a, prog, 20000, 0);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 5 && l.order_ok);
    ptest_buf c, r;
    if (ps_round_trip(P, "wise", a.p, a.n, &c, &r, 80)) {
        CHECK(ps_member_is(&l, "0000.dib", c.p, bmp, 9000));
        CHECK(ps_member_is(&l, "0001.gif", c.p, gif, 3000));
        CHECK(ps_member_is(&l, "0002.bin", c.p, NULL, 0));
        CHECK(ps_member_is(&l, "0003.exe", c.p, prog, 20000));
        CHECK(ps_member_is(&l, "stub.exe", c.p, a.p, E));
        vgs_stats st;
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(vgs_record_stats("VGWISE1", &rr, &st, err, sizeof err) == VG_OK && st.raw == 0);
        CHECK(st.deflate_family >= 2);                        /* the zlib-made streams cost a setting */
        ps_hostile_record(P, &c, &r, a.n, r.n, 100);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 150);
    /* a wrong CRC on the last file: the walk does not reach the end */
    a.p[a.n - 1] ^= 1;
    CHECK(ps_list(P, a.p, a.n, &l, err) != VG_OK);
    a.p[a.n - 1] ^= 1;
    /* a byte after the last file */
    b_u8(&a, 0x55);
    CHECK(ps_list(P, a.p, a.n, &l, err) != VG_OK);
    /* version 2: zero padding after the last file is the record's; a non-zero byte still refused */
    {
        const vg_plugin *P2 = vg_plugin_find("WISE", 2);
        CHECK(P2 != NULL);
        a.p[a.n - 1] = 0; b_zeros(&a, 85);
        CHECK(ps_list(P, a.p, a.n, &l, err) != VG_OK);
        CHECK(P2 && ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 5);
        ps_free_listing(&l);
        if (P2 && ps_round_trip(P2, "wise 2, zero padding", a.p, a.n, &c, &r, 40)) { free(c.p); free(r.p); }
        a.p[a.n - 10] = 1;
        CHECK(P2 && ps_list(P2, a.p, a.n, &l, err) != VG_OK);
    }
    free(a.p); free(bmp); free(gif); free(prog);
    P = vg_plugin_find("WISE", 2);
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
