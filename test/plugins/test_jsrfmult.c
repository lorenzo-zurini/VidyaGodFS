/* test_jsrfmult.c - the JSRFMULT plugin (src/plugins/jsrfmult.c): Jet Set Radio Future's "MULT" resource bundles.
 *
 * A synthetic bundle: a "MULT" of four entries (a "NORM" of a model, an empty slot and a 5-byte resource padded to 16; an
 * empty slot; a 16-byte resource; a "NORM" holding a "MULT" holding one resource). Names, ranges, folders before their
 * members and path order. Refused or not recognised: another tag at 0, a nonzero word in a head, a flag of 2, an empty slot
 * with a size, an item not right after its entry, an item longer than its span, a span not a whole chain (a byte after
 * the end, the last next short), a nested node's chain broken. Random damage: refused or listed, never a crash, and never
 * recognised but refused by list. Real files as arguments: each listed, with its count of resources. */
#include "ptest.h"

extern const vg_plugin vg_plugin_jsrfmult;
static const vg_plugin *P = &vg_plugin_jsrfmult;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; uint32_t kind; } mem;
typedef struct lst { mem m[32]; size_t n, files; int order; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n && strcmp(L->m[L->n - 1].path, m->path) >= 0) L->order = 0;
    if (m->kind == VG_FILE) L->files++;
    if (L->n >= 32) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0; x->kind = m->kind;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    L->order = 1;
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char A[1024];
static size_t N, E_MDLB, E_EMPTY, E_LAST, D_MDLB, D_FIVE, D_SIXTEEN, D_DEEP, NORM2, MULT2;

/* a node head at h, its entries written by the caller */
static void head(size_t h, const char *tag, uint32_t cnt) { memcpy(A + h, tag, 4); w32(A + h + 4, cnt); }
/* an entry at e of a node at h: an item of n bytes padded to 16 (or an empty slot); the next entry's place */
static size_t ent(size_t h, size_t e, uint32_t n, int empty)
{
    const uint32_t q = (uint32_t)(e - h), nx = empty ? q + 16 : q + 16 + ((n + 15) & ~15u);
    w32(A + e, q + 16); w32(A + e + 4, nx); w32(A + e + 8, empty ? 0 : n); w32(A + e + 12, empty ? 1 : 0);
    return h + nx;
}
static void make(void)
{
    memset(A, 0, sizeof A);
    head(0, "MULT", 4);
    /* [0] a NORM of three */
    size_t e = 16;
    const size_t n0 = 16 + 16 + 32 + 16 + 16 + 16;   /* (head, model entry + 20 padded to 32, empty, 5 padded to 16) */
    size_t nx = ent(0, e, (uint32_t)n0, 0);
    size_t h = e + 16;
    head(h, "NORM", 3);
    E_MDLB = h + 16; D_MDLB = E_MDLB + 16;
    size_t f = ent(h, E_MDLB, 20, 0); memcpy(A + D_MDLB, "MDLB", 4); for (int i = 4; i < 20; ++i) A[D_MDLB + i] = (unsigned char)i;
    E_EMPTY = f; f = ent(h, f, 0, 1);
    D_FIVE = f + 16; f = ent(h, f, 5, 0); memcpy(A + D_FIVE, "\x11\x22\x33\x44\x55", 5);
    /* [1] empty */
    e = nx; nx = ent(0, e, 0, 1);
    /* [2] a 16-byte resource */
    e = nx; D_SIXTEEN = e + 16; nx = ent(0, e, 16, 0); for (int i = 0; i < 16; ++i) A[D_SIXTEEN + i] = (unsigned char)(0xA0 + i);
    /* [3] a NORM holding a MULT holding one 8-byte resource */
    e = nx; E_LAST = e;
    const uint32_t inner = 16 + 16 + 16, outer = 16 + 16 + inner;
    nx = ent(0, e, outer, 0);
    NORM2 = e + 16; head(NORM2, "NORM", 1);
    ent(NORM2, NORM2 + 16, inner, 0);
    MULT2 = NORM2 + 32; head(MULT2, "MULT", 1);
    D_DEEP = MULT2 + 32; ent(MULT2, MULT2 + 16, 8, 0); memcpy(A + D_DEEP, "deepdata", 8);
    N = nx;
}

static int dam(size_t at, uint32_t v) { static unsigned char x[sizeof A]; memcpy(x, A, sizeof A); w32(x + at, v); return recog(x, N); }

int main(int argc, char **argv)
{
    char err[256] = "";
    lst L;
    const mem *m;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            const int ok = recog(a, n) && list(a, n, &L, err, sizeof err) == VG_OK && L.order;
            CHECK(ok);
            fprintf(stderr, "  %s: %s %zu resources %s\n", argv[i], ok ? "listed" : "REFUSED", L.files, ok ? "" : err);
            free(a);
        }
        return PTEST_DONE();
    }
    make();
    CHECK(recog(A, N) == 1 && list(A, N, &L, err, sizeof err) == VG_OK && L.files == 4 && L.order);
    CHECK((m = find(&L, "0000")) && m->kind == VG_DIR && m == &L.m[0]);
    CHECK((m = find(&L, "0000/0000.mdlb")) && m->at == D_MDLB && m->size == 20);
    CHECK((m = find(&L, "0000/0002.bin")) && m->at == D_FIVE && m->size == 5);
    CHECK(!find(&L, "0000/0001.bin") && !find(&L, "0001.bin"));
    CHECK((m = find(&L, "0002.bin")) && m->at == D_SIXTEEN && m->size == 16);
    CHECK(find(&L, "0003") && find(&L, "0003/0000") && (m = find(&L, "0003/0000/0000.bin")) && m->at == D_DEEP && m->size == 8);
    CHECK(L.n == 7);
    CHECK(recog(A, N + 16) == 0 && recog(A, N - 16) == 0 && recog(A, N + 1) == 0);
    CHECK(dam(0, 0x4D524F4E) == 0);                     /* ("NORM" at 0) */
    CHECK(dam(8, 1) == 0 && dam(12, 1) == 0);
    CHECK(dam(E_MDLB + 12, 2) == 0);
    CHECK(dam(E_EMPTY + 8, 4) == 0);
    CHECK(dam(E_MDLB, 36) == 0);                        /* (the item 4 bytes after its entry ends, still inside its span) */
    CHECK(dam(E_MDLB + 8, 33) == 0);                    /* (longer than its span) */
    CHECK(dam(E_LAST + 4, (uint32_t)(N - 16)) == 0);    /* (the last next short of the end) */
    CHECK(dam(MULT2 + 4, 2) == 0);                      /* (a nested chain broken) */
    CHECK(dam(E_MDLB + 8, 32) == 1);                    /* (the item may fill its span) */
    {
        static unsigned char x[sizeof A]; memcpy(x, A, sizeof A); w32(x + E_MDLB + 12, 2);
        CHECK(list(x, N, &L, err, sizeof err) == VG_ERR && strstr(err, "MULT") && L.n == 0);   /* (nothing given) */
    }
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0, no = 0;
    static unsigned char x[sizeof A];
    for (int it = 0; it < 6000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 3; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % N] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, N)) { if (list(x, N, &L, err, sizeof err) == VG_OK && L.order) ok++; else bad++; } else no++;
    }
    fprintf(stderr, "random damage: %d listed, %d refused, %d not recognised (no crash)\n", ok, bad, no);
    CHECK(bad == 0 && no > 1000);
    return PTEST_DONE();
}
