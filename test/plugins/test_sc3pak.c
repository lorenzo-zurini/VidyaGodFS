/* test_sc3pak.c - the SC3PAK plugin, version 1 (listed only): SimCity 3000's SYS.PAK. A pack made here (a count, the
 * directory of names and offsets, each file its counted lines) lists every file at its bytes (a file of no lines, a
 * repeated name "~2"); not recognised: a first offset not where the directory ends, a first file whose lines run past
 * it or end before it does, a name with a control byte, an empty name, a count of 0; listing refuses a later file whose
 * lines do not fill it and offsets out of order; damaged packs never crash it.
 *
 *   vgfs_ptest_sc3pak            the synthetic tests
 *   vgfs_ptest_sc3pak FILE…      real packs: listed, every member inside
 */
#include "plist.h"

static const vg_plugin *P;

/* an .ini as the pack keeps it: its line count, then each line's length and bytes */
static void ini(ptest_buf *b, const char *const *lines, size_t n)
{
    memset(b, 0, sizeof *b);
    b_u32(b, (uint32_t)n);
    for (size_t i = 0; i < n; ++i) { b_u32(b, (uint32_t)strlen(lines[i])); b_put(b, lines[i], strlen(lines[i])); }
}

static void make_pak(ptest_buf *b, const char *const *names, const ptest_buf *files, size_t n)
{
    memset(b, 0, sizeof *b);
    size_t dir = 4;
    for (size_t i = 0; i < n; ++i) dir += 8 + strlen(names[i]);
    b_u32(b, (uint32_t)n);
    size_t off = dir;
    for (size_t i = 0; i < n; ++i) { b_u32(b, (uint32_t)strlen(names[i])); b_put(b, names[i], strlen(names[i])); b_u32(b, (uint32_t)off); off += files[i].n; }
    for (size_t i = 0; i < n; ++i) b_put(b, files[i].p, files[i].n);
}

static void case_pak(void)
{
    const char *a[] = { "[Admin]", "Enabled=ON", "[TAX_RATE_CUTOFFS]", "TaxGrowthThreshold=500" };
    const char *c[] = { "", "250 = 0x000000FA 0" };
    ptest_buf f[4];
    ini(&f[0], a, 4);
    ini(&f[1], NULL, 0);
    ini(&f[2], c, 2);
    ini(&f[3], a, 2);
    const char *names[] = { "Advisor-Budget.ini", "Empty.ini", "Tiles.ini", "Advisor-Budget.ini" };
    ptest_buf b;
    make_pak(&b, names, f, 4);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
    CHECK(ps_member_is(&l, "Advisor-Budget.ini", b.p, f[0].p, f[0].n));
    CHECK(ps_member_is(&l, "Empty.ini", b.p, f[1].p, f[1].n));
    CHECK(ps_member_is(&l, "Tiles.ini", b.p, f[2].p, f[2].n));
    CHECK(ps_member_is(&l, "Advisor-Budget.ini~2", b.p, f[3].p, f[3].n));
    for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&l);
    const size_t o0 = 4 + 4 + strlen(names[0]);   /* the first file's offset field */
    /* a first offset one past where the directory ends */
    b.p[o0] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 0 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "offset"));
    ps_free_listing(&l);
    b.p[o0] -= 1;
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    /* the first file's line count one more: its lines no longer fill it */
    const size_t d0 = b.n - f[0].n - f[1].n - f[2].n - f[3].n;
    b.p[d0] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[d0] -= 2;   /* (one less: the lines end before the file does) */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[d0] += 1;
    /* a later file's line length one more: recognised (only the first is walked), listing refuses it */
    const size_t d2 = d0 + f[0].n + f[1].n;
    b.p[d2 + 4] += 1;
    CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "lines"));
    ps_free_listing(&l);
    b.p[d2 + 4] -= 1;
    /* offsets out of order: the third file's before the second's */
    {
        const size_t o2 = o0 + 4 + 4 + strlen(names[1]) + 4 + 4 + strlen(names[2]);
        const uint32_t was = (uint32_t)b.p[o2] | (uint32_t)b.p[o2 + 1] << 8;
        p32(b.p + o2, (uint32_t)d0 + 2);
        CHECK(ps_list(P, b.p, b.n, &l, err) == VG_ERR);
        CHECK(ps_recognise(P, b.p, b.n) == 0);   /* (arc-recmem, 12-23: recognise checks the order too) */
        ps_free_listing(&l);
        p32(b.p + o2, was);
        CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK);
        ps_free_listing(&l);
    }
    /* a control byte in a name; an empty name; a count of 0 */
    b.p[8] = 0x01;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[8] = 'A';
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    {
        ptest_buf e = { 0 };
        b_u32(&e, 1); b_u32(&e, 0); b_u32(&e, 12); b_put(&e, f[1].p, f[1].n);
        CHECK(ps_recognise(P, e.p, e.n) == 0);
        free(e.p);
    }
    {   /* (arc-recmem, 12-23) four bytes between the directory and the first file, every offset moved past them: the
         * first file's lines still fill it, but it does not start where the directory ends */
        ptest_buf g = { 0 };
        b_put(&g, b.p, d0);
        b_u32(&g, 0);
        b_put(&g, b.p + d0, b.n - d0);
        size_t o = 4;
        for (int i = 0; i < 4; ++i) { o += 4 + strlen(names[i]); p32(g.p + o, (uint32_t)(g.p[o] | g.p[o + 1] << 8 | g.p[o + 2] << 16) + 4); o += 4; }
        CHECK(ps_recognise(P, g.p, g.n) == 0);
        p32(g.p + 4 + 4 + strlen(names[0]), (uint32_t)d0);   /* (the first offset back at the directory's end: the 4 bytes its first) */
        CHECK(ps_recognise(P, g.p, g.n) == 0);
        free(g.p);
    }
    b.p[0] = 0;
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[0] = 4;
    ps_hostile_container(P, b.p, b.n, b.n, 3000);
    free(b.p);
    for (int i = 0; i < 4; ++i) free(f[i].p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SC3PAK", 1);
    CHECK(P != NULL && P->decode == NULL && P->nsides == 0);
    if (!P) return PTEST_DONE();
    case_pak();
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
