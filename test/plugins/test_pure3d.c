/* test_pure3d.c - P3DPNG (src/plugins/pure3d.c): the PNG files of a Pure3D file's image chunks, listed.
 *
 * A synthetic Pure3D file as Scarface's: a texture chunk holding an image chunk (a name) holding an image data chunk
 * (a size word and a PNG), a mesh chunk with children of its own, a second texture whose image has no name, and an image
 * data chunk that holds no PNG (not listed). Not recognised: another magic, a total size that is not the file's, a
 * child running past its parent, a chunk tree with no PNG. Random damage never crashes it. Extra arguments: real files,
 * each must list; the members are counted. */
#include "ptest.h"

extern const vg_plugin vg_plugin_p3dpng;
static const vg_plugin *P = &vg_plugin_p3dpng;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[96]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE || L->n >= 16) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); char err[256]; memset(L, 0, sizeof *L); return P->list(&r, on_member, L, err, sizeof err); }
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }
static int count(void *u, const vg_member *m) { if (m->kind == VG_FILE) ++*(size_t *)u; return VG_OK; }

static unsigned char A[8192], X[8192];

/* a chunk at p: id, own data (n bytes from d), children (cn bytes from ch); its total size */
static size_t chunk(unsigned char *p, uint32_t id, const unsigned char *d, size_t n, const unsigned char *ch, size_t cn)
{
    w32(p, id); w32(p + 4, (uint32_t)(12 + n)); w32(p + 8, (uint32_t)(12 + n + cn));
    memcpy(p + 12, d, n); memcpy(p + 12 + n, ch, cn);
    return 12 + n + cn;
}

static size_t png(unsigned char *p, size_t n, int seed)
{
    static const unsigned char sig[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
    memcpy(p, sig, 8);
    for (size_t k = 8; k < n; ++k) p[k] = (unsigned char)(k * 5 + seed);
    return n;
}

static size_t PNG_AT[3], PNG_N[3], LASTKID;

static size_t image(unsigned char *out, const char *name, size_t pn, int seed, size_t base, int k)
{
    unsigned char d[1024], dd[1100], img[1300];
    w32(dd, (uint32_t)pn); png(dd + 4, pn, seed);
    size_t dn = chunk(d, 0x19002, dd, 4 + pn, NULL, 0);
    unsigned char own[64];
    size_t on = 0;
    own[on++] = (unsigned char)strlen(name); memcpy(own + on, name, strlen(name)); on += strlen(name);
    for (int i = 0; i < 6; ++i) { w32(own + on, (uint32_t)(i + 1)); on += 4; }
    size_t in = chunk(img, 0x19001, own, on, d, dn);
    unsigned char tname[16] = { 4, 't', 'e', 'x', '1', 0, 0, 0, 0 };
    size_t tn = chunk(out, 0x19000, tname, 9, img, in);
    if (k >= 0) { PNG_AT[k] = base + 12 + 9 + 12 + on + 16; PNG_N[k] = pn; }
    return tn;
}

static size_t make(void)
{
    size_t n = 12;
    memset(A, 0, sizeof A);
    w32(A, 0xFF443350); w32(A + 4, 12);
    n += image(A + n, "tex1.bmp", 300, 1, n, 0);
    /* a mesh: own data (its first byte 0x22: no name, it is no image chunk), three children of its own: two chunks and
     * an image data chunk with a PNG (listed with no name) */
    unsigned char kids[600], own[20], pd[300];
    memset(own, 0x22, sizeof own);
    size_t kn = chunk(kids, 0x10003, own, 20, NULL, 0);
    kn += chunk(kids + kn, 0x10004, own, 8, NULL, 0);
    w32(pd, 150); png(pd + 4, 150, 7);
    PNG_AT[2] = n + 12 + 20 + kn + 16; PNG_N[2] = 150;
    kn += chunk(kids + kn, 0x19002, pd, 154, NULL, 0);
    LASTKID = n + 12 + 20 + 12 + 20;                  /* (the mesh's second child) */
    n += chunk(A + n, 0x10000, own, 20, kids, kn);
    n += image(A + n, "", 200, 2, n, 1);
    /* an image data chunk with no PNG */
    unsigned char raw[40]; w32(raw, 36); memset(raw + 4, 0x7E, 36);
    n += chunk(A + n, 0x19002, raw, 40, NULL, 0);
    w32(A + 8, (uint32_t)n);
    return n;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        size_t total = 0;
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            if (!a) { CHECK(0); continue; }
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            char err[256] = "";
            size_t k = 0;
            int rec = P->recognise(&r);
            if (rec) { CHECK(P->list(&r, count, &k, err, sizeof err) == VG_OK && k > 0); total += k; }
            else fprintf(stderr, "  %s: not recognised (no PNG, or not a chunk tree)\n", argv[i]);
            free(a);
        }
        fprintf(stderr, "  %zu PNG files\n", total);
        return PTEST_DONE();
    }
    size_t n = make();
    lst L;
    CHECK(recog(A, n) == 1 && list(A, n, &L) == VG_OK && L.n == 3);
    const mem *m;
    CHECK((m = find(&L, "0000_tex1.bmp.png")) && m->at == PNG_AT[0] && m->size == PNG_N[0]);
    CHECK((m = find(&L, "0001.png")) && m->at == PNG_AT[2] && m->size == PNG_N[2]);
    CHECK((m = find(&L, "0002.png")) && m->at == PNG_AT[1] && m->size == PNG_N[1]);
    memcpy(X, A, n); w32(X + 8, (uint32_t)n - 1);        CHECK(recog(X, n) == 0);    /* (the total not the file's) */
    /* the mesh's second child longer by 4 own bytes: it runs into the PNG chunk after it */
    memcpy(X, A, n); w32(X + LASTKID + 4, 12 + 8 + 4); w32(X + LASTKID + 8, 12 + 8 + 4);
    CHECK(recog(X, n) == 0);
    /* the mesh's last child (the PNG chunk) 4 bytes longer: it runs past its parent's end */
    memcpy(X, A, n); w32(X + PNG_AT[2] - 16 + 4, 12 + 154 + 4); w32(X + PNG_AT[2] - 16 + 8, 12 + 154 + 4);
    CHECK(recog(X, n) == 0);
    memcpy(X, A, n); X[0] = 0x51;                         CHECK(recog(X, n) == 0 && list(X, n, &L) == VG_ERR);
    CHECK(recog(A, n - 1) == 0);
    memcpy(X, A, n); w32(X + 8, (uint32_t)n + 4);         CHECK(recog(X, n + 4) == 0);
    memcpy(X, A, n); w32(X + 12 + 8, 5000);               CHECK(recog(X, n) == 0);    /* (the texture past the file) */
    memcpy(X, A, n); X[PNG_AT[0] + 1] = 'Q';              CHECK(list(X, n, &L) == VG_OK && L.n == 2 && find(&L, "0000.png"));
    memcpy(X, A, n); w32(X + PNG_AT[0] - 4, (uint32_t)PNG_N[0] - 1);   /* (the size word not the chunk's) */
    CHECK(list(X, n, &L) == VG_OK && L.n == 2);
    memcpy(X, A, n); X[PNG_AT[0] + 1] = 'Q'; X[PNG_AT[1] + 1] = 'Q'; X[PNG_AT[2] + 1] = 'Q';   CHECK(recog(X, n) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(X, A, n);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; X[(s >> 8) % n] ^= (unsigned char)(1u << (s % 8)); }
        int r = recog(X, n), l = list(X, n, &L) == VG_OK;
        CHECK(r == l);
        if (l) ok++; else bad++;
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    return PTEST_DONE();
}
