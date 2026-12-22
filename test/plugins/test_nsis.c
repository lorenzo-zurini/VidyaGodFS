/* test_nsis.c - the NSIS plugin (Nullsoft Scriptable Install System installers).
 *
 * Extra arguments are real installers: each is decoded and made again bit for bit, and its members are printed. */
#include "ppe.h"

#include <zlib.h>

static const vg_plugin *P;

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.order_ok);
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%):", path, n, l.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        for (size_t i = 0; i < l.n && i < (getenv("NSIS_ALL") ? l.n : 40); ++i) fprintf(stderr, " [%s %llu]", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NSIS", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
