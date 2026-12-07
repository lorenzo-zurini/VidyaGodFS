/* test_sh3arc.c - the SH3ARC plugin, version 1 (listed only): a Silent Hill 3 archive made here lists every file at its
 * bytes, named by its number (0000, 0001, ...: 10000 files and more take 5 digits), an empty file has no extent; an
 * archive whose file runs past its end, whose two sizes differ or whose table does not fit is not recognised; damaged
 * ones never crash it.
 *
 * Extra arguments are real archives (or path:offset:size ranges) to list too (read only).
 */
#include "plist.h"

static const vg_plugin *P;

static void make(ptest_buf *b, const size_t *sizes, const unsigned char *const *data, size_t n)
{
    memset(b, 0, sizeof *b);
    size_t tab = 16 + 16 * n, at = tab + 4 * n + 64;   /* the slots, then padding */
    b_u32(b, 0x20030507u); b_u32(b, (uint32_t)n); b_u32(b, (uint32_t)(at - 100)); b_u32(b, 0);
    size_t x = at;
    for (size_t i = 0; i < n; ++i) { b_u32(b, (uint32_t)x); b_u32(b, (uint32_t)(tab + 4 * i)); b_u32(b, (uint32_t)sizes[i]); b_u32(b, (uint32_t)sizes[i]); x += sizes[i]; }
    b_zeros(b, at - tab);
    for (size_t i = 0; i < n; ++i) b_put(b, data[i], sizes[i]);
}

static void case_arc(void)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(5000, 1);
    size_t sizes[] = { 3000, 5000, 0, 6000 };
    const unsigned char *d[] = { t, r, NULL, t + 3000 };
    ptest_buf b;
    make(&b, sizes, d, 4);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.n == 4);
    CHECK(ps_member_is(&L, "0000", b.p, t, 3000));
    CHECK(ps_member_is(&L, "0001", b.p, r, 5000));
    CHECK(ps_member_is(&L, "0002", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "0003", b.p, t + 3000, 6000));
    for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, 16 + 16 * 4, 400);
    unsigned char *x = malloc(b.n);
    /* the last file runs past the end: not this format's */
    memcpy(x, b.p, b.n); p32(x + 16 + 16 * 3 + 8, 6001); p32(x + 16 + 16 * 3 + 12, 6001);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "sh3arc"));
    ps_free_listing(&L);
    /* two sizes that differ */
    memcpy(x, b.p, b.n); p32(x + 16 + 16 * 1 + 12, 4999);
    CHECK(ps_recognise(P, x, b.n) == 0);
    /* a file inside the table */
    memcpy(x, b.p, b.n); p32(x + 16, 20);
    CHECK(ps_recognise(P, x, b.n) == 0);
    /* a table larger than the archive, another magic, a non-zero last header word */
    memcpy(x, b.p, b.n); p32(x + 4, 100000);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[0] = 0x17;   /* arc.arc's own magic (0x20030417) */
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[12] = 1;
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 15) == 0);
    free(x); free(b.p);
    /* 10001 empty files: names grow to 5 digits, in path order */
    size_t big = 10001;
    size_t *sz = calloc(big, sizeof *sz);
    const unsigned char **dd = calloc(big, sizeof *dd);
    make(&b, sz, dd, big);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.n == big && L.order_ok && ps_find(&L, "10000") && ps_find(&L, "9999"));
    ps_free_listing(&L);
    free(b.p); free(sz); free(dd); free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SH3ARC", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "a Silent Hill 3 archive\n");
    case_arc();
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
