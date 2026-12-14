/* test_dfbsa.c - the DFBSA plugin, version 1 (listed only): The Elder Scrolls II: Daggerfall's .BSA. Archives made here
 * (a count, a directory type, the data back to back, the directory at the end) list every file at its bytes: a NAMES
 * archive (a 12-character name, a file of no bytes, a repeated name "~2") and a NUMBERS archive (numbers in decimal,
 * one past 65535, a repeated number "~2"); not recognised: a directory type of neither kind, sizes that do not add up
 * to the directory's place (one more, one less), a name with a byte after its NUL, a control byte or a '/', a count of
 * 0 or too large, a byte more at the end, and Arena's GLOBAL.BSA layout; damaged archives never crash it.
 *
 *   vgfs_ptest_dfbsa            the synthetic tests
 *   vgfs_ptest_dfbsa FILE…      real archives: listed, every member inside
 */
#include "plist.h"

static const vg_plugin *P;

static void make_names(ptest_buf *b, const char *const *names, const size_t *sizes, const unsigned char *const *data, size_t n)
{
    memset(b, 0, sizeof *b);
    b_u16(b, (unsigned)n); b_u16(b, 0x0100);
    for (size_t i = 0; i < n; ++i) b_put(b, data[i], sizes[i]);
    for (size_t i = 0; i < n; ++i) { b_name(b, names[i], 14); b_u32(b, (uint32_t)sizes[i]); }
}

static void make_numbers(ptest_buf *b, const uint32_t *ids, const size_t *sizes, const unsigned char *const *data, size_t n)
{
    memset(b, 0, sizeof *b);
    b_u16(b, (unsigned)n); b_u16(b, 0x0200);
    for (size_t i = 0; i < n; ++i) b_put(b, data[i], sizes[i]);
    for (size_t i = 0; i < n; ++i) { b_u32(b, ids[i]); b_u32(b, (uint32_t)sizes[i]); }
}

static void case_names(void)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(4000, 1);
    const char *names[] = { "WALLAA03.RMB", "MAPPITEM.000", "EMPTY.000", "D1.HMI", "WALLAA03.RMB", "ASCR0000.ANC" };
    size_t sizes[] = { 3000, 4000, 0, 50, 70, 1234 };
    const unsigned char *d[] = { t, r, NULL, t + 3000, t + 4000, t + 5000 };
    ptest_buf b;
    make_names(&b, names, sizes, d, 6);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 6);
    CHECK(ps_member_is(&l, "WALLAA03.RMB", b.p, t, 3000));
    CHECK(ps_member_is(&l, "MAPPITEM.000", b.p, r, 4000));
    CHECK(ps_member_is(&l, "EMPTY.000", b.p, NULL, 0));
    CHECK(ps_member_is(&l, "D1.HMI", b.p, t + 3000, 50));
    CHECK(ps_member_is(&l, "WALLAA03.RMB~2", b.p, t + 4000, 70));
    CHECK(ps_member_is(&l, "ASCR0000.ANC", b.p, t + 5000, 1234));
    for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&l);
    const size_t dir = b.n - 6 * 18;
    /* sizes that do not add up: one more, one less */
    b.p[dir + 18 + 14] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "add up"));
    ps_free_listing(&l);
    b.p[dir + 18 + 14] -= 2;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[dir + 18 + 14] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    /* a byte after a name's NUL (its 13th byte), a control byte, a '/' */
    b.p[dir + 13] = 'X';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[dir + 13] = 0;
    b.p[dir + 2] = 0x07;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[dir + 2] = '/';
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "name"));
    ps_free_listing(&l);
    b.p[dir + 2] = 'L';
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    /* a directory type of neither kind; Daggerfall's numbers type over a names directory */
    b.p[3] = 3;
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "type"));
    ps_free_listing(&l);
    b.p[3] = 2;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[3] = 1;
    /* a count of 0, too large; a byte more at the end */
    b.p[0] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[0] = 0xff; b.p[1] = 0xff;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[0] = 6; b.p[1] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    {   ptest_buf c = { 0 }; b_put(&c, b.p, b.n); b_u8(&c, 0); CHECK(ps_recognise(P, c.p, c.n) == 0); free(c.p); }
    ps_hostile_container(P, b.p, b.n, b.n, 3000);
    free(b.p);
    /* Arena's GLOBAL.BSA (a count, its data from byte 2, the same 18-byte records) is not Daggerfall's */
    {
        ptest_buf a = { 0 };
        b_u16(&a, 2); b_put(&a, t, 300); b_put(&a, r, 0x100);
        b_name(&a, "START.MIF", 14); b_u32(&a, 300); b_name(&a, "01AXE.CFA", 14); b_u32(&a, 0x100);
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        free(a.p);
    }
    free(t); free(r);
}

static void case_numbers(void)
{
    unsigned char *t = ps_bytes(20000, 0);
    const uint32_t ids[] = { 44005, 99902, 162, 44005, 0 };
    size_t sizes[] = { 4104, 2206, 7, 900, 33 };
    const unsigned char *d[] = { t, t + 5000, t + 8000, t + 9000, t + 10000 };
    ptest_buf b;
    make_numbers(&b, ids, sizes, d, 5);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 5);
    const uint64_t at0 = 4;
    CHECK(ps_member_is(&l, "44005", b.p, t, 4104));
    CHECK(ps_member_is(&l, "99902", b.p, t + 5000, 2206));
    CHECK(ps_member_is(&l, "162", b.p, t + 8000, 7));
    CHECK(ps_member_is(&l, "44005~2", b.p, t + 9000, 900));
    CHECK(ps_member_is(&l, "0", b.p, t + 10000, 33));
    { const lmember *m = ps_find(&l, "44005"); CHECK(m && m->at == at0); }
    { const lmember *m = ps_find(&l, "99902"); CHECK(m && m->at == at0 + 4104); }
    ps_free_listing(&l);
    /* a size one more: refused */
    b.p[b.n - 4] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[b.n - 4] -= 1;
    ps_hostile_container(P, b.p, b.n, b.n, 2000);
    free(b.p);
    free(t);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DFBSA", 1);
    CHECK(P != NULL && P->decode == NULL && P->nsides == 0);
    if (!P) return PTEST_DONE();
    case_names();
    case_numbers();
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
