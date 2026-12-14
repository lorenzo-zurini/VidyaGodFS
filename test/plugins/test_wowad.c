/* test_wowad.c - the WOWAD plugin, version 1 (listed only): Wipeout's track.wad. A WAD made here (a count, 25-byte
 * records whose names have leftover bytes after their NUL, the data back to back) lists every file at its bytes (a file
 * of no bytes, a repeated name "~2"); not recognised: stored sizes that do not add up to the WAD's size, a name with no
 * NUL in its 16 bytes, a control byte or a '/', a count of 0, a byte more at the end; a packed record (stored size not
 * its size) is refused by list; damaged WADs never crash it.
 *
 *   vgfs_ptest_wowad            the synthetic tests
 *   vgfs_ptest_wowad FILE…      real WADs: listed, every member inside
 */
#include "plist.h"

static const vg_plugin *P;

static void make_wad(ptest_buf *b, const char *const *names, const size_t *sizes, const unsigned char *const *data, size_t n)
{
    memset(b, 0, sizeof *b);
    b_u16(b, (unsigned)n);
    for (size_t i = 0; i < n; ++i) {
        unsigned char nm[16];
        memset(nm, 0xA1, sizeof nm);   /* (what memory held after the NUL) */
        memcpy(nm, names[i], strlen(names[i]) + 1);
        b_put(b, nm, 16);
        b_u32(b, (uint32_t)sizes[i]); b_u32(b, (uint32_t)sizes[i]); b_u8(b, 0);
    }
    for (size_t i = 0; i < n; ++i) b_put(b, data[i], sizes[i]);
}

static void case_wad(void)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(4000, 1);
    const char *names[] = { "track.trv", "library.cmp", "empty.ttf", "sky.prm", "track.trv" };
    size_t sizes[] = { 3000, 4000, 0, 77, 500 };
    const unsigned char *d[] = { t, r, NULL, t + 3000, t + 4000 };
    ptest_buf b;
    make_wad(&b, names, sizes, d, 5);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 5);
    CHECK(ps_member_is(&l, "track.trv", b.p, t, 3000));
    CHECK(ps_member_is(&l, "library.cmp", b.p, r, 4000));
    CHECK(ps_member_is(&l, "empty.ttf", b.p, NULL, 0));
    CHECK(ps_member_is(&l, "sky.prm", b.p, t + 3000, 77));
    CHECK(ps_member_is(&l, "track.trv~2", b.p, t + 4000, 500));
    { const lmember *m = ps_find(&l, "track.trv"); CHECK(m && m->at == 2 + 5 * 25 && m->where == VG_IN_CONTAINER); }
    ps_free_listing(&l);
    const size_t r1 = 2 + 25;   /* the second record */
    /* a stored size one more: they no longer add up */
    b.p[r1 + 20] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "add up"));
    ps_free_listing(&l);
    b.p[r1 + 20] -= 1;
    /* packed: its size (not its stored size) changed; still adds up, list refuses it */
    b.p[r1 + 16] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "packed"));
    ps_free_listing(&l);
    b.p[r1 + 16] -= 1;
    /* a name with no NUL in its 16 bytes, a control byte, a '/' */
    {
        unsigned char keep[16];
        memcpy(keep, b.p + r1, 16);
        memset(b.p + r1, 'a', 16);
        CHECK(ps_recognise(P, b.p, b.n) == 0);
        memcpy(b.p + r1, keep, 16);
    }
    b.p[r1 + 1] = 0x09;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[r1 + 1] = '/';
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[r1 + 1] = 'i';
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    /* a count of 0; a byte more at the end */
    b.p[0] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[0] = 5;
    {   ptest_buf c = { 0 }; b_put(&c, b.p, b.n); b_u8(&c, 0); CHECK(ps_recognise(P, c.p, c.n) == 0); free(c.p); }
    ps_hostile_container(P, b.p, b.n, b.n, 3000);
    free(b.p);
    free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WOWAD", 1);
    CHECK(P != NULL && P->decode == NULL && P->nsides == 0);
    if (!P) return PTEST_DONE();
    case_wad();
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
