/* test_paq.c - the CLPAQ plugin, version 1 (listed only): a paq archive made here (files in folders, a name with '\',
 * an empty file, a duplicate) lists every file at its bytes; an archive whose last entry runs past its end, or that has
 * bytes after its last entry that do not make an entry, or whose name has no NUL, is not recognised; damaged ones never
 * crash it.
 *
 * Extra arguments are real .paq archives (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void make_paq(ptest_buf *b, const char *const *names, const unsigned char *const *data, const size_t *sizes, size_t n)
{
    memset(b, 0, sizeof *b);
    b_put(b, "paq", 4);
    for (size_t i = 0; i < n; ++i) { b_put(b, names[i], strlen(names[i]) + 1); b_u32(b, (uint32_t)sizes[i]); b_put(b, data[i], sizes[i]); }
}

static void case_paq(void)
{
    unsigned char *t = ps_bytes(9000, 1);
    const char *names[] = { "autorifle_fire.ogg", "gfx/ui/menu.jaz", "data\\levels.txt", "empty.dat", "autorifle_fire.ogg" };
    const unsigned char *d[] = { t, t + 1000, t + 3000, NULL, t + 5000 };
    size_t sizes[] = { 1000, 2000, 777, 0, 1234 };
    ptest_buf b;
    make_paq(&b, names, d, sizes, 5);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, "autorifle_fire.ogg", b.p, t, 1000));
    CHECK(ps_member_is(&L, "autorifle_fire.ogg~2", b.p, t + 5000, 1234));
    CHECK(ps_member_is(&L, "gfx/ui/menu.jaz", b.p, t + 1000, 2000));
    CHECK(ps_member_is(&L, "data/levels.txt", b.p, t + 3000, 777));
    CHECK(ps_member_is(&L, "empty.dat", b.p, NULL, 0));
    CHECK(ps_find(&L, "gfx") && ps_find(&L, "gfx/ui") && ps_find(&L, "data"));
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, 64, 600);
    unsigned char *x = malloc(b.n + 3);
    memcpy(x, b.p, b.n);
    CHECK(ps_recognise(P, x, b.n - 1) == 0);             /* the last entry runs past the end */
    x[b.n] = 'a'; x[b.n + 1] = 0; x[b.n + 2] = 1;        /* bytes after the last entry that make no entry */
    CHECK(ps_recognise(P, x, b.n + 3) == 0);
    CHECK(ps_list(P, x, b.n + 3, &L, err) == VG_ERR && strstr(err, "paq"));
    ps_free_listing(&L);
    x[3] = '!';
    CHECK(ps_recognise(P, x, b.n) == 0);                 /* no magic */
    free(x);
    free(b.p);
    /* a name with no NUL within 1024 bytes */
    ptest_buf c;
    memset(&c, 0, sizeof c);
    b_put(&c, "paq", 4);
    for (int i = 0; i < 1100; ++i) b_u8(&c, 'n');
    b_zeros(&c, 8);
    CHECK(ps_recognise(P, c.p, c.n) == 0);
    free(c.p);
    /* an archive of no files */
    CHECK(ps_recognise(P, (const unsigned char *)"paq", 4) == 1);
    free(t);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    uint64_t bytes = 0, files = 0;
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].kind == VG_FILE) { bytes += L.m[i].size; ++files; }
    fprintf(stderr, "  %s: %zu bytes, %llu files, %llu bytes in them %s\n", path, n, (unsigned long long)files, (unsigned long long)bytes, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CLPAQ", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "a paq archive\n");
    case_paq();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
