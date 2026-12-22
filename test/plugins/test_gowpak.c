/* test_gowpak.c - the GOWPAK plugin (God of War's PART1.PAK / PART2.PAK, side 1: GODOFWAR.TOC): an index of both PAKs
 * made here (a name of 12 characters with no NUL, three copies of one file in one PAK, a file of no bytes, the US disc's
 * 12 zero bytes at the end) lists each PAK's own files at their sectors, the copies "~2" and "~3"; an index none of whose
 * PAKs ends at the container's size, an entry past the end, a PAK number other than 0 and 1, and an index that is not
 * one are refused; a container is never recognised by its bytes alone, one that is not whole sectors is refused; damaged indexes never crash.
 *
 * Extra arguments are real pairs "PART2.PAK:GODOFWAR.TOC" (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void entry(ptest_buf *t, const char *name, uint32_t part, uint32_t size, uint32_t sector)
{
    b_name(t, name, 12);
    b_u32(t, part);
    b_u32(t, size);
    b_u32(t, sector);
}

static int list_with(const unsigned char *a, size_t n, const unsigned char *t, size_t tn, listing *L, char *err)
{
    ptest_mem m, mt;
    vg_reader r = ptest_reader(&m, a, n), side = ptest_reader(&mt, t, tn);
    memset(L, 0, sizeof *L);
    L->order_ok = L->parents_ok = 1;
    return P->list_sides(&r, &side, ps_collect, L, err, 256);
}

static ptest_buf toc(void)
{
    ptest_buf t = { 0 };
    entry(&t, "R_PERM.WAD", 0, 5000, 0);
    entry(&t, "BONUS03.PSS", 1, 4096, 0);
    entry(&t, "TIT1E1_2.VPK", 0, 3000, 3);       /* 12 characters: no NUL */
    entry(&t, "TIT1E1_2.VPK", 0, 3000, 5);       /* copies of it */
    entry(&t, "A01HL01.VAG", 1, 100, 2);
    entry(&t, "TIT1E1_2.VPK", 0, 3000, 7);
    entry(&t, "EMPTY.TXT", 0, 0, 9);
    entry(&t, "LAST.WAD", 0, 2049, 9);           /* PART1 ends at 9 * 2048 + 2049: 11 sectors */
    entry(&t, "P2LAST.VAG", 1, 1, 6);            /* PART2 ends at 6 * 2048 + 1: 7 sectors */
    b_zeros(&t, 12);                             /* (as the US disc's) */
    return t;
}

static void case_paks(void)
{
    ptest_buf t = toc();
    unsigned char *p1 = ps_bytes(11 * 2048, 1), *p2 = ps_bytes(7 * 2048, 2);
    CHECK(ps_recognise(P, p1, 11 * 2048) == 0);   /* (never by its bytes alone) */
    CHECK(ps_recognise(P, p1, 11 * 2048 - 1) == 0);
    CHECK(ps_recognise(P, p1, 0) == 0);
    listing L;
    char err[256] = "";
    CHECK(list_with(p1, 11 * 2048, t.p, t.n, &L, err) == VG_OK && L.order_ok);
    CHECK(L.n == 6);
    const lmember *m = ps_find(&L, "R_PERM.WAD");
    CHECK(m && m->at == 0 && m->size == 5000 && m->where == VG_IN_CONTAINER);
    m = ps_find(&L, "TIT1E1_2.VPK");
    CHECK(m && m->at == 3 * 2048 && m->size == 3000);
    m = ps_find(&L, "TIT1E1_2.VPK~2");
    CHECK(m && m->at == 5 * 2048);
    m = ps_find(&L, "TIT1E1_2.VPK~3");
    CHECK(m && m->at == 7 * 2048);
    m = ps_find(&L, "EMPTY.TXT");
    CHECK(m && m->size == 0 && m->kind == VG_FILE);
    m = ps_find(&L, "LAST.WAD");
    CHECK(m && m->at == 9 * 2048 && m->size == 2049);
    CHECK(!ps_find(&L, "BONUS03.PSS") && !ps_find(&L, "P2LAST.VAG"));
    ps_free_listing(&L);
    CHECK(list_with(p2, 7 * 2048, t.p, t.n, &L, err) == VG_OK);
    CHECK(L.n == 3);
    m = ps_find(&L, "A01HL01.VAG");
    CHECK(m && m->at == 2 * 2048 && m->size == 100);
    m = ps_find(&L, "P2LAST.VAG");
    CHECK(m && m->at == 6 * 2048 && m->size == 1);
    CHECK(!ps_find(&L, "R_PERM.WAD"));
    ps_free_listing(&L);
    /* the index without its zero bytes, or ending in half an entry: the same */
    CHECK(list_with(p2, 7 * 2048, t.p, t.n - 12, &L, err) == VG_OK && L.n == 3);
    ps_free_listing(&L);
    CHECK(list_with(p2, 7 * 2048, t.p, t.n - 5, &L, err) == VG_OK && L.n == 3);
    ps_free_listing(&L);
    /* a PAK of another size: neither PAK's */
    CHECK(list_with(p1, 10 * 2048, t.p, t.n, &L, err) != VG_OK && strstr(err, "no PAK"));
    CHECK(list_with(p1, 12 * 2048, t.p, t.n, &L, err) != VG_OK);
    /* both PAKs ending at one size: refused */
    unsigned char *x = malloc(t.n);
    memcpy(x, t.p, t.n);
    p32(x + 8 * 24 + 16, 2049);   /* P2LAST.VAG 2049 bytes at sector 6: 8 sectors */
    p32(x + 7 * 24 + 16, 2049);   /* (as before) */
    p32(x + 8 * 24 + 20, 9);      /* at sector 9: 11 sectors, as PART1 */
    CHECK(list_with(p1, 11 * 2048, x, t.n, &L, err) != VG_OK && strstr(err, "both"));
    /* a PAK number 2 */
    memcpy(x, t.p, t.n);
    p32(x + 4 * 24 + 12, 2);
    CHECK(list_with(p1, 11 * 2048, x, t.n, &L, err) != VG_OK);
    /* a file that runs past the PAK's end: refused */
    memcpy(x, t.p, t.n);
    p32(x + 0 * 24 + 16, 11 * 2048 + 1);
    CHECK(list_with(p1, 11 * 2048, x, t.n, &L, err) != VG_OK);
    free(x);
    /* an index that is not one: empty, a first entry with no name, bigger than any index */
    CHECK(list_with(p1, 11 * 2048, t.p, 0, &L, err) != VG_OK);
    unsigned char z[48] = { 0 };
    CHECK(list_with(p1, 11 * 2048, z, sizeof z, &L, err) != VG_OK);
    /* random damage never crashes */
    unsigned char *y = malloc(t.n);
    for (int k = 0; k < 2000; ++k) {
        memcpy(y, t.p, t.n);
        for (int f = 0; f < 4; ++f) y[ps_rnd() % t.n] = (unsigned char)ps_rnd();
        size_t yn = k % 4 == 1 ? (size_t)(ps_rnd() % t.n) : t.n;
        if (list_with(p1, 11 * 2048, y, yn, &L, err) == VG_OK) {
            for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].kind != VG_FILE || L.m[i].at + L.m[i].size <= 11 * 2048);
            ps_free_listing(&L);
        }
    }
    free(y);
    free(p1);
    free(p2);
    free(t.p);
}

static void real(const char *spec)
{
    char path[4096];
    snprintf(path, sizeof path, "%s", spec);
    char *colon = strrchr(path, ':');
    if (!colon) { CHECK(0); return; }
    *colon = 0;
    FILE *f = fopen(path, "rb");
    size_t tn;
    unsigned char *t = ptest_slurp(colon + 1, &tn);
    if (!f || !t) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); if (f) fclose(f); free(t); return; }
    fseek(f, 0, SEEK_END);
    const uint64_t n = (uint64_t)ftell(f);
    fclose(f);
    /* the listing needs the PAK's size only: a reader of that size that reads nothing */
    listing L;
    char err[256] = "";
    ptest_mem m, mt;
    vg_reader r = ptest_reader(&m, NULL, n), side = ptest_reader(&mt, t, tn);
    memset(&L, 0, sizeof L);
    L.order_ok = L.parents_ok = 1;
    const int ok = P->list_sides(&r, &side, ps_collect, &L, err, sizeof err) == VG_OK;
    CHECK(ok);
    uint64_t bytes = 0;
    for (size_t i = 0; i < L.n; ++i) bytes += L.m[i].size;
    fprintf(stderr, "  %s: %llu bytes, %zu files of %llu bytes %s\n", path, (unsigned long long)n, L.n, (unsigned long long)bytes, ok ? "" : err);
    ps_free_listing(&L);
    free(t);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GOWPAK", 1);
    CHECK(P != NULL && P->nsides == 1 && P->list_sides && !P->decode_sides && !P->list);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "God of War PAKs\n");
    case_paks();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
