/* test_nbstore.c - the NBSTORE plugin (Nebula's game.pak): stores made here (folders nested, an empty folder, an empty
 * file, children out of name order, files laid out out of entry order at multiples of 32) list every file at its bytes
 * and every folder; a child naming another parent, children past the entries, an entry not reached, a name past the
 * names or without its NUL, and a file past the end are refused; a wrong version, a root that is no folder and tables
 * past the end are not recognised; damage never crashes.
 *
 * Extra arguments are real game.pak files (their member count is printed; read only).
 */
#include "psimple.h"

static const vg_plugin *P;

static void b_u64(ptest_buf *b, uint64_t v) { b_u32(b, (uint32_t)v); b_u32(b, (uint32_t)(v >> 32)); }

/* an entry: its name, its parent, a folder (first child, count) or a file (size) */
typedef struct ne { const char *name; uint32_t parent; int dir; uint32_t first; uint64_t count; size_t size; } ne;

#define NE 8
static const ne T[NE] = {
    { "", 0, 1, 1, 3, 0 },
    { "ObjectData", 0, 1, 4, 2, 0 },
    { "zeta.bin", 0, 0, 0, 0, 5000 },
    { "Empty", 0, 1, 0, 0, 0 },
    { "Mario.arc", 1, 1, 6, 2, 0 },
    { "b.bcsv", 1, 0, 0, 0, 0 },
    { "mario.bdl", 4, 0, 0, 0, 3000 },
    { "Mario.btk", 4, 0, 0, 0, 77 },
};
static const int ORDER[3] = { 7, 2, 6 };   /* the files' data, in this order */

static unsigned char filebyte(int i, size_t j) { return (unsigned char)(i * 41 + j * 7 + (j >> 8)); }

static uint64_t AT[NE];

static unsigned char *make_store(const ne *t, size_t *n, uint64_t *names_at)
{
    ptest_buf b = { 0 };
    b_put(&b, "NBSTORE\0", 8); b_u32(&b, 9); b_u32(&b, NE);
    b_zeros(&b, 32); b_put(&b, "RMGE01", 6); b_zeros(&b, 10);
    for (int k = 0; k < 3; ++k) {
        const int i = ORDER[k];
        AT[i] = b.n;
        for (size_t j = 0; j < t[i].size; ++j) b_u8(&b, filebyte(i, j));
        b_zeros(&b, (32 - b.n % 32) % 32);
    }
    /* names: one after another from a NUL (the root's name) */
    ptest_buf nm = { 0 };
    uint32_t no[NE];
    b_u8(&nm, 0);
    for (int i = 0; i < NE; ++i) {
        if (!*t[i].name) { no[i] = 0; continue; }
        no[i] = (uint32_t)nm.n;
        b_put(&nm, t[i].name, strlen(t[i].name)); b_u8(&nm, 0);
    }
    const uint64_t ent_at = b.n;
    for (int i = 0; i < NE; ++i) {
        uint64_t a = t[i].dir ? 64 : (t[i].size ? AT[i] : 0), z = t[i].dir ? 0 : t[i].size;
        b_u64(&b, a); b_u64(&b, z); b_u32(&b, no[i]); b_u32(&b, t[i].parent); b_u32(&b, (uint32_t)t[i].dir);
        b_u32(&b, t[i].first); b_u64(&b, t[i].count);
    }
    const uint64_t hash_at = b.n;
    for (int i = 0; i < NE; ++i) { b_u64(&b, 0x1000u * (uint64_t)i); b_u64(&b, (uint64_t)i); }
    *names_at = b.n;
    b_put(&b, nm.p, nm.n);
    unsigned char *h = b.p + 16;
    for (int i = 0; i < 8; ++i) { h[i] = (unsigned char)(ent_at >> (8 * i)); h[8 + i] = (unsigned char)(hash_at >> (8 * i));
                                 h[16 + i] = (unsigned char)(*names_at >> (8 * i)); h[24 + i] = (unsigned char)(nm.n >> (8 * i)); }
    free(nm.p);
    *n = b.n;
    return b.p;
}

static int listed_as(const listing *L, const unsigned char *a, int i, const char *path)
{
    unsigned char *w = malloc(T[i].size + 1);
    for (size_t j = 0; j < T[i].size; ++j) w[j] = filebyte(i, j);
    const int ok = ps_member_is(L, path, a, w, T[i].size);
    const lmember *m = ps_find(L, path);
    free(w);
    return ok && m && (T[i].size == 0 || (m->where == VG_IN_CONTAINER && m->at == AT[i]));
}

static void case_store(void)
{
    size_t n;
    uint64_t names_at;
    unsigned char *a = make_store(T, &n, &names_at);
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
    CHECK(listed_as(&L, a, 2, "zeta.bin"));
    CHECK(listed_as(&L, a, 5, "ObjectData/b.bcsv"));
    CHECK(listed_as(&L, a, 6, "ObjectData/Mario.arc/mario.bdl"));
    CHECK(listed_as(&L, a, 7, "ObjectData/Mario.arc/Mario.btk"));
    const char *dirs[3] = { "Empty", "ObjectData", "ObjectData/Mario.arc" };
    for (int k = 0; k < 3; ++k) { const lmember *m = ps_find(&L, dirs[k]); CHECK(m && m->kind == VG_DIR); }
    CHECK(L.n == 7);
    ps_free_listing(&L);

    /* refused: each damage below, made to the entries in the clear */
    unsigned char *x = malloc(n);
    uint64_t e0 = 0;                                          /* where the entries begin */
    for (int i = 0; i < 8; ++i) e0 |= (uint64_t)a[16 + i] << (8 * i);
    for (int k = 0; k < 6; ++k) {
        memcpy(x, a, n);
        unsigned char *e = x + e0;
        if (k == 0) p32(e + 40 * 7 + 20, 1);                  /* Mario.btk names ObjectData as its parent */
        if (k == 1) p32(e + 40 * 1 + 32, 5);                  /* ObjectData's 5 children run past the entries */
        if (k == 2) p32(e + 40 * 0 + 32, 2);                  /* the root's children stop before Empty */
        if (k == 3) p32(e + 40 * 6 + 16, (uint32_t)(n - names_at));      /* a name past the names */
        if (k == 4) x[n - 1] = 'x';                           /* the last name loses its NUL */
        if (k == 5) p32(e + 40 * 2 + 8, (uint32_t)n);         /* zeta.bin runs past the store */
        CHECK(ps_recognise(P, x, n) == 1 && ps_list(P, x, n, &L, err) != VG_OK);
        if (k == 0) CHECK(strstr(err, "parent") != NULL);
        if (k == 1) CHECK(strstr(err, "children are not among the entries") != NULL);
        if (k == 2) CHECK(strstr(err, "not reached") != NULL);
    }
    /* not recognised: another version, a root that is no folder, entries past the end, no names */
    for (int k = 0; k < 4; ++k) {
        memcpy(x, a, n);
        if (k == 0) x[8] = 8;
        if (k == 1) p32(x + e0 + 24, 0);
        if (k == 2) p32(x + 16, (uint32_t)(n - 40 * NE + 1));
        if (k == 3) memset(x + 40, 0, 8);
        CHECK(ps_recognise(P, x, n) == 0 && ps_list(P, x, n, &L, err) != VG_OK);
    }
    /* random damage never crashes */
    for (int k = 0; k < 3000; ++k) {
        memcpy(x, a, n);
        for (int j = 0; j < 3; ++j) {
            const size_t at = k % 2 ? 0 : e0;
            x[at + ps_rnd() % (n - at)] = (unsigned char)ps_rnd();
        }
        const size_t xn = k % 7 == 3 ? (size_t)(ps_rnd() % n) : n;
        if (ps_recognise(P, x, xn) == 1 && ps_list(P, x, xn, &L, err) == VG_OK) ps_free_listing(&L);
    }
    free(x);
    free(a);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    const int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    fprintf(stderr, "  %s: %zu bytes, %zu members %s\n", path, n, ok ? L.n : 0, ok ? "" : err);
    if (ok) ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("NBSTORE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "Nebula stores\n");
    case_store();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
