/* plist.h - what the listed-only archive plugins' tests of the archives branch share (test_hhar.c, test_sh3arc.c,
 * test_ilffres.c, test_lgres.c): real files (or path:offset:size ranges of one) listed with every member inside them. */
#ifndef PLIST_H
#define PLIST_H

#include "psimple.h"

/* a file, or bytes [off, off + len) of one ("path:off:len"); NULL when it does not read */
static inline unsigned char *pl_read_spec(const char *spec, size_t *n)
{
    char path[4096];
    snprintf(path, sizeof path, "%s", spec);
    char *a = strrchr(path, ':'), *b = NULL;
    unsigned long long off = 0, len = 0;
    if (a && a[1] >= '0' && a[1] <= '9') {
        *a = 0;
        b = strrchr(path, ':');
        if (b && b[1] >= '0' && b[1] <= '9') { *b = 0; off = strtoull(b + 1, NULL, 10); len = strtoull(a + 1, NULL, 10); }
        else { *a = ':'; b = NULL; }
    }
    if (!b) return ptest_slurp(path, n);
    FILE *f = fopen(path, "rb");
    unsigned char *p = malloc(len ? len : 1);
    if (!f || !p || fseeko(f, (off_t)off, SEEK_SET) || fread(p, 1, len, f) != len) { free(p); p = NULL; }
    if (f) fclose(f);
    *n = len;
    return p;
}

static inline void pl_real(const vg_plugin *P, const char *spec)
{
    size_t n;
    unsigned char *a = pl_read_spec(spec, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok && L.parents_ok);
    uint64_t bytes = 0;
    for (size_t i = 0; i < L.n; ++i) { bytes += L.m[i].size; CHECK(L.m[i].at + L.m[i].size <= n); }
    fprintf(stderr, "  %s: %zu bytes, %zu members, %llu bytes in no member %s\n", spec, n, L.n, (unsigned long long)(n - bytes), ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

#endif
