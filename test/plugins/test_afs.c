/* test_afs.c - the AFS plugin, version 1 (listed only): archives made here with the name table's pointer right after
 * the file table, with it in the 8 bytes before the first file's data, and with no name table list every file at its
 * bytes, named by the name table (duplicates ~2) or by a zero-padded index; empty slots are empty members; a bad name
 * table pointer is not followed; damaged archives never crash it.
 *
 * Extra arguments are real AFS archives to list too (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

#define ALIGN 0x800u

/* where: 0 the pointer after the file table, 1 before the first file's data, 2 none */
static void make_afs(ptest_buf *b, const char *const *names, const size_t *sizes, const unsigned char *const *data, size_t n, int where)
{
    memset(b, 0, sizeof *b);
    b_put(b, "AFS", 4);
    b_u32(b, (uint32_t)n);
    size_t at = ALIGN;
    uint32_t *off = calloc(n + 1, sizeof *off);
    for (size_t i = 0; i < n; ++i) { off[i] = sizes[i] ? (uint32_t)at : 0; b_u32(b, off[i]); b_u32(b, (uint32_t)sizes[i]); if (sizes[i]) at = (at + sizes[i] + ALIGN - 1) / ALIGN * ALIGN; }
    size_t tab = at;
    b_zeros(b, ALIGN - b->n);
    if (where == 0) p32(b->p + 8 + 8 * n, (uint32_t)tab), p32(b->p + 12 + 8 * n, (uint32_t)(48 * n));
    if (where == 1) p32(b->p + ALIGN - 8, (uint32_t)tab), p32(b->p + ALIGN - 4, (uint32_t)(48 * n));
    for (size_t i = 0; i < n; ++i)
        if (sizes[i]) { b_put(b, data[i], sizes[i]); b_zeros(b, (ALIGN - b->n % ALIGN) % ALIGN); }
    if (where != 2)
        for (size_t i = 0; i < n; ++i) { b_name(b, names[i], 32); b_u16(b, 2003); b_u16(b, 5); b_u16(b, 23); b_u16(b, 10); b_u16(b, 0); b_u16(b, 0); b_u32(b, (uint32_t)sizes[i]); }
    b_zeros(b, 100);
    free(off);
}

static void case_named(int where)
{
    unsigned char *t = ps_bytes(10000, 0), *r = ps_bytes(6000, 1);
    const char *names[] = { "000save.adx", "voice.adx", "empty.adx", "voice.adx", "a_name_of_thirty_two_characters!" };
    size_t sizes[] = { 3000, 2049, 0, 6000, 1 };
    const unsigned char *d[] = { t, t + 3000, NULL, r, t + 9000 };
    ptest_buf b;
    make_afs(&b, names, sizes, d, 5, where);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok && L.n == 5);
    CHECK(ps_member_is(&L, "000save.adx", b.p, t, 3000));
    CHECK(ps_member_is(&L, "voice.adx", b.p, t + 3000, 2049));
    CHECK(ps_member_is(&L, "voice.adx~2", b.p, r, 6000));
    CHECK(ps_member_is(&L, "empty.adx", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "a_name_of_thirty_two_characters!", b.p, t + 9000, 1));
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, ALIGN, 300);
    free(b.p);
    free(t);
    free(r);
}

static void case_unnamed(void)
{
    enum { N = 12 };
    unsigned char *t = ps_bytes(N * 100, 1);
    const char *names[N];
    size_t sizes[N];
    const unsigned char *d[N];
    for (int i = 0; i < N; ++i) { names[i] = ""; sizes[i] = (size_t)(i == 5 ? 0 : 50 + i); d[i] = t + 100 * i; }
    ptest_buf b;
    make_afs(&b, names, sizes, d, N, 2);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.n == N);
    CHECK(ps_member_is(&L, "00", b.p, t, 50));
    CHECK(ps_member_is(&L, "05", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "11", b.p, t + 1100, 61));
    ps_free_listing(&L);
    /* a pointer to a name table that does not fit is not followed: index names */
    p32(b.p + 8 + 8 * N, (uint32_t)b.n - 10);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && ps_find(&L, "07") != NULL);
    ps_free_listing(&L);
    /* nor one that points into the file table (it would name the files by their offsets' bytes) */
    p32(b.p + 8 + 8 * N, 8);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && ps_find(&L, "07") != NULL);
    ps_free_listing(&L);
    /* one file: width 1 */
    unsigned char one[16 + 8] = { 'A', 'F', 'S', 0, 1, 0, 0, 0, 16, 0, 0, 0, 8, 0, 0, 0 };
    memcpy(one + 16, "12345678", 8);
    CHECK(ps_list(P, one, sizeof one, &L, err) == VG_OK && ps_member_is(&L, "0", one, "12345678", 8));
    ps_free_listing(&L);
    /* a file past the end is cut; one beginning past it is empty */
    p32(one + 12, 100);
    CHECK(ps_list(P, one, sizeof one, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 8);
    ps_free_listing(&L);
    p32(one + 8, 1000);
    CHECK(ps_list(P, one, sizeof one, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 0);
    ps_free_listing(&L);
    /* not AFS */
    one[3] = ' ';
    CHECK(ps_recognise(P, one, sizeof one) == 0);
    one[3] = 0;
    p32(one + 4, 3);
    CHECK(ps_recognise(P, one, sizeof one) == 0);
    CHECK(ps_list(P, one, sizeof one, &L, err) == VG_ERR && strstr(err, "afs"));
    ps_free_listing(&L);
    free(b.p);
    free(t);
}

static void real_afs(const char *path)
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
    fprintf(stderr, "  %s: %zu bytes, %zu files (first %s), %zu bytes in no file %s\n", path, n, L.n, L.n ? L.m[0].path : "-", n - (size_t)bytes, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("AFS", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "named, the pointer after the file table\n");
    case_named(0);
    fprintf(stderr, "named, the pointer before the first file\n");
    case_named(1);
    fprintf(stderr, "unnamed, and what is not AFS\n");
    case_unnamed();
    for (int i = 1; i < argc; ++i) real_afs(argv[i]);
    return PTEST_DONE();
}
