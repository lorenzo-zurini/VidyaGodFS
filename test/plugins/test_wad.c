/* test_wad.c - the WAD plugin, version 1 (listed only): an IWAD and a PWAD made here list every lump at its bytes, named
 * by the stated rules (duplicates ~2, ~3 in directory order; a backslash kept in the name; an 8-character name without
 * a NUL; markers of no bytes), lumps that run past the end cut, lumps that begin past it empty; what is not a WAD is
 * not recognised, and damaged WADs never crash it.
 *
 * Extra arguments are real WADs to list too (read only): members, empty markers, and the bytes no lump covers.
 */
#include "psimple.h"

static const vg_plugin *P;

typedef struct lump { const char *name; uint32_t at, n; } lump;

/* a WAD: header, the lumps' data in order, then the directory (lumps with at = UINT32_MAX get their data's place) */
static void make_wad(ptest_buf *b, const char *magic, lump *l, size_t nl, const unsigned char *const *data)
{
    memset(b, 0, sizeof *b);
    b_put(b, magic, 4);
    b_u32(b, (uint32_t)nl);
    b_u32(b, 0);
    for (size_t i = 0; i < nl; ++i)
        if (l[i].at == UINT32_MAX) { l[i].at = (uint32_t)b->n; b_put(b, data[i], l[i].n); }
    p32(b->p + 8, (uint32_t)b->n);
    for (size_t i = 0; i < nl; ++i) { b_u32(b, l[i].at); b_u32(b, l[i].n); b_name(b, l[i].name, 8); }
}

static void case_iwad(void)
{
    unsigned char *t = ps_bytes(5000, 0), *r = ps_bytes(3000, 1);
    lump l[] = {
        { "E1M1", 0, 0 },            /* a map marker */
        { "THINGS", UINT32_MAX, 100 },
        { "LINEDEFS", UINT32_MAX, 200 },   /* 8 characters: no NUL */
        { "E1M2", 0, 0 },
        { "THINGS", UINT32_MAX, 120 },
        { "VILE\\1", UINT32_MAX, 300 },
        { "THINGS", UINT32_MAX, 7 },
        { "SHARED", 0, 0 },           /* the same bytes as the first THINGS (set below) */
        { "..", UINT32_MAX, 5 },
        { "F_START", 12345678, 0 },  /* a marker whose offset means nothing */
    };
    const unsigned char *d[] = { NULL, t, t + 100, NULL, r, r + 120, t + 400, NULL, r + 900, NULL };
    ptest_buf b;
    make_wad(&b, "IWAD", l, 10, d);
    /* SHARED: the first THINGS' range */
    unsigned char *dir = b.p + (b.n - 16 * 10);
    p32(dir + 16 * 7, l[1].at);
    p32(dir + 16 * 7 + 4, 100);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(L.n == 10);
    CHECK(ps_member_is(&L, "THINGS", b.p, t, 100));
    CHECK(ps_member_is(&L, "THINGS~2", b.p, r, 120));
    CHECK(ps_member_is(&L, "THINGS~3", b.p, t + 400, 7));
    CHECK(ps_member_is(&L, "LINEDEFS", b.p, t + 100, 200));
    CHECK(ps_member_is(&L, "VILE%5C1", b.p, r + 120, 300));
    CHECK(ps_member_is(&L, "SHARED", b.p, t, 100));
    CHECK(ps_member_is(&L, "%2E%2E", b.p, r + 900, 5));
    CHECK(ps_member_is(&L, "E1M1", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "E1M2", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "F_START", b.p, NULL, 0));
    for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].where == VG_IN_CONTAINER && L.m[i].kind == VG_FILE);
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, b.n, 400);
    /* a lump past the end is cut, one beginning past it is empty */
    p32(dir + 16 * 2 + 4, 0x7FFFFFF0);   /* LINEDEFS: huge */
    p32(dir + 16 * 4, 0xFFFFFFF0);       /* THINGS~2: past the end */
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    const lmember *m = ps_find(&L, "LINEDEFS");
    CHECK(m && m->at == l[2].at && m->size == b.n - l[2].at);
    m = ps_find(&L, "THINGS~2");
    CHECK(m && m->size == 0 && m->nx == 0);
    ps_free_listing(&L);
    free(b.p);
    free(t);
    free(r);
}

static void case_pwad_and_not(void)
{
    lump l[] = { { "MAP01", 0, 0 }, { "DEHACKED", UINT32_MAX, 11 } };
    const unsigned char *d[] = { NULL, (const unsigned char *)"Patch File " };
    ptest_buf b;
    make_wad(&b, "PWAD", l, 2, d);
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && L.n == 2);
    CHECK(ps_member_is(&L, "DEHACKED", b.p, "Patch File ", 11));
    ps_free_listing(&L);
    /* not WADs: another magic, a directory past the end, a directory inside the header, too short */
    unsigned char x[64];
    memcpy(x, b.p, b.n < 64 ? b.n : 64);
    memcpy(x, "WAD2", 4);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, "PWAD", 4);
    p32(x + 8, (uint32_t)b.n - 16);   /* 2 entries need 32 bytes */
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "wad"));
    ps_free_listing(&L);
    p32(x + 8, 4);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 11) == 0);
    /* an empty WAD: no lumps */
    unsigned char e[12] = { 'I', 'W', 'A', 'D', 0, 0, 0, 0, 12, 0, 0, 0 };
    CHECK(ps_recognise(P, e, 12) == 1);
    CHECK(ps_list(P, e, 12, &L, err) == VG_OK && L.n == 0);
    ps_free_listing(&L);
    free(b.p);
}

static void real_wad(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    unsigned char *cov = calloc(n ? n : 1, 1);
    size_t empty = 0;
    for (size_t i = 0; i < L.n; ++i) { if (!L.m[i].size) ++empty; else { CHECK(L.m[i].at + L.m[i].size <= n); memset(cov + L.m[i].at, 1, L.m[i].size); } }
    size_t own = 0;
    for (size_t i = 0; i < n; ++i) own += !cov[i];
    fprintf(stderr, "  %s: %zu bytes, %zu lumps (%zu empty), %zu bytes in no lump %s\n", path, n, L.n, empty, own, ok ? "" : err);
    free(cov);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WAD", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "an IWAD\n");
    case_iwad();
    fprintf(stderr, "a PWAD, and what is not a WAD\n");
    case_pwad_and_not();
    for (int i = 1; i < argc; ++i) real_wad(argv[i]);
    return PTEST_DONE();
}
