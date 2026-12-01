/* test_grp.c - the GRP plugin, version 1 (listed only): a group file made here lists every file at its bytes (back to
 * back after the directory), named by the stated rules (a 12-character name without a NUL, duplicates ~2, a file of
 * no bytes, bytes after the last file belong to none); a file that runs past the end is cut and those after it are
 * empty; what is not a group file is not recognised, and damaged ones never crash it.
 *
 * Extra arguments are real group files to list too (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void make_grp(ptest_buf *b, const char *const *names, const size_t *sizes, const unsigned char *const *data, size_t n, size_t trailer)
{
    memset(b, 0, sizeof *b);
    b_put(b, "KenSilverman", 12);
    b_u32(b, (uint32_t)n);
    for (size_t i = 0; i < n; ++i) { b_name(b, names[i], 12); b_u32(b, (uint32_t)sizes[i]); }
    for (size_t i = 0; i < n; ++i) b_put(b, data[i], sizes[i]);
    b_zeros(b, trailer);
}

static void case_grp(void)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(4000, 1);
    const char *names[] = { "DUKE3D.CON", "TILES000.ART", "EMPTY.DAT", "duke3d.con", "DUKE3D.CON", "E1L1.MAP" };
    size_t sizes[] = { 3000, 4000, 0, 50, 70, 1234 };
    const unsigned char *d[] = { t, r, NULL, t + 3000, t + 4000, t + 5000 };
    ptest_buf b;
    make_grp(&b, names, sizes, d, 6, 17);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok && L.n == 6);
    CHECK(ps_member_is(&L, "DUKE3D.CON", b.p, t, 3000));
    CHECK(ps_member_is(&L, "TILES000.ART", b.p, r, 4000));
    CHECK(ps_member_is(&L, "EMPTY.DAT", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "duke3d.con", b.p, t + 3000, 50));
    CHECK(ps_member_is(&L, "DUKE3D.CON~2", b.p, t + 4000, 70));
    CHECK(ps_member_is(&L, "E1L1.MAP", b.p, t + 5000, 1234));
    for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, 16 + 16 * 6, 400);
    /* cut: the last file reaches past the end; then the fifth too, so the last is empty */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    p32(x + 16 + 16 * 5 + 12, 5000);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_OK);
    const lmember *m = ps_find(&L, "E1L1.MAP");
    CHECK(m && m->size == 1234 + 17);
    ps_free_listing(&L);
    p32(x + 16 + 16 * 4 + 12, 0x7FFFFFFF);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_OK);
    m = ps_find(&L, "E1L1.MAP");
    CHECK(m && m->size == 0);
    m = ps_find(&L, "DUKE3D.CON~2");
    CHECK(m && m->size == 70 + 1234 + 17);
    ps_free_listing(&L);
    /* not group files */
    memcpy(x, b.p, b.n);
    x[0] = 'k';
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[0] = 'K';
    p32(x + 12, 1000000);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "grp"));
    ps_free_listing(&L);
    CHECK(ps_recognise(P, b.p, 15) == 0);
    free(x);
    free(b.p);
    free(t);
    free(r);
}

static void real_grp(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    uint64_t bytes = 0;
    for (size_t i = 0; i < L.n; ++i) { bytes += L.m[i].size; CHECK(L.m[i].at + L.m[i].size <= n); }
    fprintf(stderr, "  %s: %zu bytes, %zu files, %zu bytes in no file %s\n", path, n, L.n, n - (size_t)bytes, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GRP", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "a group file\n");
    case_grp();
    for (int i = 1; i < argc; ++i) real_grp(argv[i]);
    return PTEST_DONE();
}
