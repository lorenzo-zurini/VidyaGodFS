/* test_dgo.c - the DGO plugin, version 1 (listed only): DGO and CGO files made here list every object at its bytes,
 * named by its name (two objects of one name: ~2), objects whose sizes are not multiples of 16 followed by the next at
 * the next multiple of 16, zeros after the last allowed; and since a DGO has no magic number, files that only look like
 * one (a chain that does not end at the end, an unprintable name, a name that does not end, bytes after the last
 * object that are not zeros, no objects) are not recognised. Damaged DGOs never crash it.
 *
 * Extra arguments are real DGO/CGO files (plain: Jak and Daxter's, or the content of an OZLB) to list too (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void make_dgo(ptest_buf *b, const char *self, const char *const *names, const size_t *sizes, const unsigned char *const *data, size_t n, size_t tail)
{
    memset(b, 0, sizeof *b);
    b_u32(b, (uint32_t)n);
    b_name(b, self, 60);
    for (size_t i = 0; i < n; ++i) {
        b_u32(b, (uint32_t)sizes[i]);
        b_name(b, names[i], 60);
        b_put(b, data[i], sizes[i]);
        if (i + 1 < n) b_zeros(b, (16 - b->n % 16) % 16);
    }
    b_zeros(b, tail);
}

static void case_dgo(void)
{
    unsigned char *t = ps_bytes(20000, 0), *r = ps_bytes(9000, 1);
    const char *names[] = { "evilbro", "tpage-1455", "evilbro", "empty", "odd-size", "after-odd" };
    size_t sizes[] = { 4336, 9000, 1440, 0, 77, 160 };
    const unsigned char *d[] = { t, r, t + 5000, NULL, t + 8000, t + 9000 };
    ptest_buf b;
    make_dgo(&b, "INT.DGO", names, sizes, d, 6, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok && L.n == 6);
    CHECK(ps_member_is(&L, "evilbro", b.p, t, 4336));
    CHECK(ps_member_is(&L, "evilbro~2", b.p, t + 5000, 1440));
    CHECK(ps_member_is(&L, "tpage-1455", b.p, r, 9000));
    CHECK(ps_member_is(&L, "empty", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "odd-size", b.p, t + 8000, 77));
    CHECK(ps_member_is(&L, "after-odd", b.p, t + 9000, 160));
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, b.n, 400);
    free(b.p);
    /* zeros after the last object (a short run) */
    make_dgo(&b, "KERNEL.CGO", names, sizes, d, 2, 1000);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    b.p[b.n - 3] = 1;   /* not zeros: not a DGO */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_ERR && strstr(err, "dgo"));
    ps_free_listing(&L);
    free(b.p);
    make_dgo(&b, "KERNEL.CGO", names, sizes, d, 2, 70000);   /* a long run: not a DGO */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    /* what only looks like a DGO */
    make_dgo(&b, "ART.CGO", names, sizes, d, 3, 0);
    unsigned char *x = malloc(b.n + 64);
    memcpy(x, b.p, b.n);
    CHECK(ps_recognise(P, x, b.n) == 1);
    CHECK(ps_recognise(P, x, b.n - 1) == 0);           /* the chain runs past the end */
    memset(x + b.n, 0xAB, 64);
    CHECK(ps_recognise(P, x, b.n + 64) == 0);          /* bytes after the chain */
    p32(x, 4);
    CHECK(ps_recognise(P, x, b.n) == 0);               /* one object more than there is */
    p32(x, 0);
    CHECK(ps_recognise(P, x, b.n) == 0);               /* no objects */
    p32(x, 3);
    x[6] = 0x01;
    CHECK(ps_recognise(P, x, b.n) == 0);               /* the file's name is not printable */
    x[6] = 'T';
    x[60] = 'x';
    CHECK(ps_recognise(P, x, b.n) == 0);               /* bytes after the file's name */
    x[60] = 0;
    x[4] = 0;
    CHECK(ps_recognise(P, x, b.n) == 0);               /* an empty name */
    x[4] = 'A';
    memset(x + 68, 'a', 60);
    CHECK(ps_recognise(P, x, b.n) == 0);               /* an object's name with no end */
    free(x);
    free(b.p);
    free(t);
    free(r);
}

static void real_dgo(const char *path)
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
    fprintf(stderr, "  %s: %zu bytes, %zu objects, %zu bytes in none %s\n", path, n, L.n, n - (size_t)bytes, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DGO", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "DGO and CGO files, and what only looks like one\n");
    case_dgo();
    for (int i = 1; i < argc; ++i) real_dgo(argv[i]);
    return PTEST_DONE();
}
