/* test_arenabsa.c - the ARENABSA plugin, version 1 (listed only): The Elder Scrolls: Arena's GLOBAL.BSA. An archive made
 * here (a count, the data back to back, the directory of 14-byte names and sizes at the end) lists every file at its
 * bytes, by its name (a 12-character name filling the field but its last two bytes, a file of no bytes, a repeated name
 * "~2"); not recognised: sizes that do not add up to the directory's place, a name with a byte after its NUL, a control
 * byte or a '/', a count of 0 or too large; damaged archives never crash it.
 *
 *   vgfs_ptest_arenabsa            the synthetic tests
 *   vgfs_ptest_arenabsa FILE…      real archives: listed, every member inside
 */
#include "plist.h"

static const vg_plugin *P;

static void make_bsa(ptest_buf *b, const char *const *names, const size_t *sizes, const unsigned char *const *data, size_t n)
{
    memset(b, 0, sizeof *b);
    b_u16(b, (unsigned)n);
    for (size_t i = 0; i < n; ++i) b_put(b, data[i], sizes[i]);
    for (size_t i = 0; i < n; ++i) { b_name(b, names[i], 14); b_u32(b, (uint32_t)sizes[i]); }
}

static void case_bsa(void)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(4000, 1);
    const char *names[] = { "01AXE.CFA", "01BARATT.CFA", "EMPTY.INF", "START.MIF", "01AXE.CFA", "ZOMBIE6.CFA" };
    size_t sizes[] = { 3000, 4000, 0, 50, 70, 1234 };
    const unsigned char *d[] = { t, r, NULL, t + 3000, t + 4000, t + 5000 };
    ptest_buf b;
    make_bsa(&b, names, sizes, d, 6);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 6);
    CHECK(ps_member_is(&l, "01AXE.CFA", b.p, t, 3000));
    CHECK(ps_member_is(&l, "01BARATT.CFA", b.p, r, 4000));
    CHECK(ps_member_is(&l, "EMPTY.INF", b.p, NULL, 0));
    CHECK(ps_member_is(&l, "START.MIF", b.p, t + 3000, 50));
    CHECK(ps_member_is(&l, "01AXE.CFA~2", b.p, t + 4000, 70));
    CHECK(ps_member_is(&l, "ZOMBIE6.CFA", b.p, t + 5000, 1234));
    for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&l);
    /* not recognised: a size one more (the sizes no longer add up), a byte after a name's NUL, a control byte, a '/', a
     * count of 0, a count too large, a byte more at the end */
    const size_t dir = b.n - 6 * 18;
    b.p[dir + 18 + 14] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "add up"));
    ps_free_listing(&l);
    b.p[dir + 18 + 14] -= 2;   /* (one less: the sizes fall short of the directory's place) */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[dir + 18 + 14] += 1;
    b.p[dir + 12] = 'X';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[dir + 12] = 0;
    b.p[dir + 2] = 0x07;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[dir + 2] = '/';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[dir + 2] = 'A';
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    b.p[0] = 0; b.p[1] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[0] = 0xff; b.p[1] = 0xff;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[0] = 6; b.p[1] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_recognise(P, b.p, b.n - 1) == 0);
    {   ptest_buf c = { 0 }; b_put(&c, b.p, b.n); b_u8(&c, 0); CHECK(ps_recognise(P, c.p, c.n) == 0); free(c.p); }
    ps_hostile_container(P, b.p, b.n, b.n, 3000);
    free(b.p);
    free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ARENABSA", 1);
    CHECK(P != NULL && P->decode == NULL && P->nsides == 0);
    if (!P) return PTEST_DONE();
    case_bsa();
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
