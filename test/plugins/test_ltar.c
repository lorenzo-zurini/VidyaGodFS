/* test_ltar.c - the LTAR plugin, version 1 (listed only): an .Arch00 made here (version 3: name table, files, directories
 * whose names are whole paths, files given to directories in order) lists every file at its bytes as "dir/sub/name";
 * duplicates ~2; a compressed file, a file outside the archive, a name outside the name table and counts that do not
 * add up are refused; what is not one is not recognised; damaged ones never crash.
 *
 * Extra arguments are real .Arch00 files to list too (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void u64(ptest_buf *b, uint64_t v) { b_u32(b, (uint32_t)v); b_u32(b, (uint32_t)(v >> 32)); }

typedef struct lf { const char *name; size_t n; const unsigned char *d; } lf;

/* dirs[i] holds cnt[i] files, in order */
static void make(ptest_buf *b, const char *const *dirs, const int *cnt, size_t nd, const lf *f, size_t nf)
{
    /* the name table: dirs then files, each at a 4-byte boundary */
    ptest_buf nt;
    memset(&nt, 0, sizeof nt);
    uint32_t doff[16], foff[16];
    for (size_t i = 0; i < nd; ++i) { doff[i] = (uint32_t)nt.n; b_put(&nt, dirs[i], strlen(dirs[i]) + 1); while (nt.n % 4) b_u8(&nt, 0); }
    for (size_t i = 0; i < nf; ++i) { foff[i] = (uint32_t)nt.n; b_put(&nt, f[i].name, strlen(f[i].name) + 1); while (nt.n % 4) b_u8(&nt, 0); }
    memset(b, 0, sizeof *b);
    b_put(b, "LTAR", 4);
    b_u32(b, 3);
    b_u32(b, (uint32_t)nt.n);
    b_u32(b, (uint32_t)nd);
    b_u32(b, (uint32_t)nf);
    b_u32(b, 1); b_u32(b, 0); b_u32(b, 0);
    b_zeros(b, 16);
    b_put(b, nt.p, nt.n);
    size_t at = 48 + nt.n + 32 * nf + 16 * nd;
    for (size_t i = 0; i < nf; ++i) { b_u32(b, foff[i]); u64(b, at); u64(b, f[i].n); u64(b, f[i].n); b_u32(b, 0); at += f[i].n; }
    for (size_t i = 0; i < nd; ++i) { b_u32(b, doff[i]); b_u32(b, 0xFFFFFFFFu); b_u32(b, 0xFFFFFFFFu); b_u32(b, (uint32_t)cnt[i]); }
    for (size_t i = 0; i < nf; ++i) b_put(b, f[i].d, f[i].n);
    free(nt.p);
}

static void case_ltar(void)
{
    unsigned char *t = ps_bytes(6000, 0);
    const char *dirs[] = { "", "chars", "chars\\models", "Worlds\\Release" };
    int cnt[] = { 1, 1, 2, 1 };
    lf f[] = { { "top.txt", 100, t }, { "Alma.ltb", 2000, t + 100 }, { "a.ltb", 300, t + 2100 }, { "a.ltb", 0, t }, { "M01.World00p", 3000, t + 2400 } };
    ptest_buf b;
    make(&b, dirs, cnt, 4, f, 5);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, "top.txt", b.p, t, 100));
    CHECK(ps_member_is(&L, "chars/Alma.ltb", b.p, t + 100, 2000));
    CHECK(ps_member_is(&L, "chars/models/a.ltb", b.p, t + 2100, 300));
    CHECK(ps_member_is(&L, "chars/models/a.ltb~2", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "Worlds/Release/M01.World00p", b.p, t + 2400, 3000));
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, 48 + 64 + 32 * 5 + 16 * 4, 600);
    size_t files = b.n - 5400 - 32 * 5 - 16 * 4;   /* where the file entries begin: the data is 5400 bytes */
    unsigned char *x = malloc(b.n);
    /* compressed */
    memcpy(x, b.p, b.n);
    p32(x + files + 32 * 1 + 28, 1);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "compressed"));
    ps_free_listing(&L);
    /* outside */
    memcpy(x, b.p, b.n);
    p32(x + files + 32 * 4 + 4, 0x7FFFFFF0u);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "outside"));
    ps_free_listing(&L);
    /* a name outside the table */
    memcpy(x, b.p, b.n);
    p32(x + files + 32 * 2, 0x10000);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "name"));
    ps_free_listing(&L);
    /* counts that do not add up */
    memcpy(x, b.p, b.n);
    p32(x + files + 32 * 5 + 16 * 3 + 12, 2);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    p32(x + files + 32 * 5 + 16 * 3 + 12, 0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    /* not one */
    memcpy(x, b.p, b.n);
    p32(x + 4, 4);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 40) == 0);
    free(x);
    free(b.p);
    free(t);
}

static void real_ltar(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    fprintf(stderr, "  %s: %zu members %s\n", path, L.n, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("LTAR", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "an .Arch00\n");
    case_ltar();
    for (int i = 1; i < argc; ++i) real_ltar(argv[i]);
    return PTEST_DONE();
}
