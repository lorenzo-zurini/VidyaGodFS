/* test_dk2tex.c - the DK2TEX plugin (Dungeon Keeper 2's EngineTextures.dat, side 1: its EngineTextures.dir): a cache
 * made here (names with folders, mip levels, two entries of one name, the .dir in descending offset order as the game
 * writes it, bytes between textures no entry names) lists every texture at its range after its frame, named by the
 * .dir; a .dir of another magic, version or stated size, an entry past the .dir, bytes left after the entries, an offset
 * with no frame, a frame whose width is not its texture's, overlapping textures and two names for one texture are
 * refused; damaged caches and .dirs never crash.
 *
 * Extra arguments are real caches "EngineTextures.dat:EngineTextures.dir" (read through the files): every texture's
 * frame must be named exactly once, the textures and their frames must cover the .dat exactly, and the listing must be
 * stable.
 */
#include "psimple.h"

static const vg_plugin *P;

typedef struct tex { const char *name; unsigned w, h, n; uint32_t flags; } tex;

/* a cache of the textures in `t` (gap: bytes no entry names after texture `gap_after`), its .dir in `dir`, each
 * texture's offset in `off` */
static void make(const tex *t, size_t k, ptest_buf *dat, ptest_buf *dir, uint32_t *off, size_t gap_after)
{
    memset(dat, 0, sizeof *dat);
    memset(dir, 0, sizeof *dir);
    for (size_t i = 0; i < k; ++i) {
        off[i] = (uint32_t)dat->n;
        b_u32(dat, t[i].w);
        b_u32(dat, t[i].h);
        b_u32(dat, t[i].n + 8);
        b_u16(dat, t[i].w);
        b_u16(dat, t[i].h);
        b_u32(dat, t[i].flags);
        for (unsigned j = 0; j < t[i].n; ++j) b_u8(dat, (unsigned)(i * 31 + j * 7));
        if (i == gap_after) b_put(dat, "GAP!", 4);
    }
    b_put(dir, "TCHC", 4);
    b_u32(dir, 0);
    b_u32(dir, 4);
    b_u32(dir, (uint32_t)k);
    for (size_t i = k; i-- > 0;) {
        b_put(dir, t[i].name, strlen(t[i].name) + 1);
        b_u32(dir, off[i]);
    }
    p32(dir->p + 4, (uint32_t)dir->n);
}

static int list2(const unsigned char *a, size_t n, const unsigned char *d, size_t dn, listing *L, char *err)
{
    ptest_mem m, md;
    vg_reader r = ptest_reader(&m, a, n), side = ptest_reader(&md, d, dn);
    memset(L, 0, sizeof *L);
    L->order_ok = L->parents_ok = 1;
    return P->list_sides(&r, &side, ps_collect, L, err, 256);
}

static const tex T[] = {
    { "#ADD#Bile-SmashMM0", 64, 64, 300, 0x75 },
    { "#ADD#Bile-SmashMM1", 32, 32, 90, 0x75 },
    { "GUI\\C-Spells\\c-windMM0", 128, 64, 1000, 0xF5 },
    { "GUI\\C-Spells\\c-windMM1", 64, 32, 0, 0xF5 },        /* (a texture of its 8-byte head alone) */
    { "GUI\\C-Spells\\c-windMM0", 16, 16, 20, 0x75 },        /* (a second of one name) */
    { "Terrain/Lava", 4096, 1, 33, 0x75 },
};
#define NT (sizeof T / sizeof T[0])

static void case_cache(void)
{
    ptest_buf dat, dir;
    uint32_t off[NT];
    make(T, NT, &dat, &dir, off, 1);
    CHECK(ps_recognise(P, dat.p, dat.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(list2(dat.p, dat.n, dir.p, dir.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
    size_t files = 0;
    for (size_t i = 0; i < L.n; ++i) files += L.m[i].kind == VG_FILE;
    CHECK(files == NT && L.n == NT + 3);   /* three folders: GUI, GUI/C-Spells, Terrain */
    const lmember *a = ps_find(&L, "#ADD#Bile-SmashMM0"), *b = ps_find(&L, "GUI/C-Spells/c-windMM0"),
                  *b2 = ps_find(&L, "GUI/C-Spells/c-windMM0~2"), *c = ps_find(&L, "GUI/C-Spells/c-windMM1"),
                  *t = ps_find(&L, "Terrain/Lava"), *f = ps_find(&L, "GUI/C-Spells");
    CHECK(a && a->at == off[0] + 12 && a->size == 308 && a->where == VG_IN_CONTAINER);
    /* the .dir lists in descending order: the later texture of one name is met first and keeps the name */
    CHECK(b && b->at == off[4] + 12 && b->size == 28);
    CHECK(b2 && b2->at == off[2] + 12 && b2->size == 1008);
    CHECK(c && c->at == off[3] + 12 && c->size == 8);
    CHECK(t && t->at == off[5] + 12 && t->size == 41);
    CHECK(f && f->kind == VG_DIR);
    /* the member's bytes are the texture, its own head first */
    CHECK(a && dat.p[a->at] == 64 && dat.p[a->at + 4] == 0x75);
    CHECK(b2 && dat.p[b2->at] == 128 && dat.p[b2->at + 2] == 64 && dat.p[b2->at + 4] == 0xF5);
    ps_free_listing(&L);

    /* refusals */
    unsigned char *x = malloc(dir.n + 8);
    memcpy(x, dir.p, dir.n);
    x[0] = 'X';
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "TCHC"));
    ps_free_listing(&L);
    memcpy(x, dir.p, dir.n);
    p32(x + 8, 5);
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "version 5"));
    ps_free_listing(&L);
    memcpy(x, dir.p, dir.n);
    p32(x + 4, (uint32_t)dir.n + 1);
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "stating"));
    ps_free_listing(&L);
    memcpy(x, dir.p, dir.n);                                 /* one entry fewer than the .dir holds */
    p32(x + 12, NT - 1);
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "after its"));
    ps_free_listing(&L);
    memcpy(x, dir.p, dir.n);                                 /* one more */
    p32(x + 12, NT + 1);
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "past the .dir"));
    ps_free_listing(&L);
    memcpy(x, dir.p, dir.n);                                 /* the last entry's offset 4 bytes on: no frame there */
    p32(x + dir.n - 4, off[0] + 4);
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "no texture frame"));
    ps_free_listing(&L);
    memcpy(x, dir.p, dir.n);                                 /* past the .dat */
    p32(x + dir.n - 4, (uint32_t)dat.n);
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "no texture frame"));
    ps_free_listing(&L);
    memcpy(x, dir.p, dir.n);                                 /* two names for one texture */
    p32(x + dir.n - 4, off[1]);
    CHECK(list2(dat.p, dat.n, x, dir.n, &L, err) == VG_ERR && strstr(err, "overlap"));
    ps_free_listing(&L);
    {   /* a frame whose width is not its texture's */
        unsigned char *y = malloc(dat.n);
        memcpy(y, dat.p, dat.n);
        y[off[2] + 12] ^= 1;
        CHECK(list2(y, dat.n, dir.p, dir.n, &L, err) == VG_ERR && strstr(err, "no texture frame"));
        ps_free_listing(&L);
        /* a frame whose size runs into the next texture: overlap */
        y[off[2] + 12] ^= 1;
        p32(y + off[2] + 8, 1008 + 12);
        CHECK(list2(y, dat.n, dir.p, dir.n, &L, err) == VG_ERR && strstr(err, "overlap"));
        ps_free_listing(&L);
        /* the last frame's size past the end */
        p32(y + off[2] + 8, 1008);
        p32(y + off[5] + 8, 42);
        CHECK(list2(y, dat.n, dir.p, dir.n, &L, err) == VG_ERR && strstr(err, "no texture frame"));
        ps_free_listing(&L);
        free(y);
    }
    /* not recognised: a first frame whose texture's height differs, a width of 0, a size past the end */
    {
        unsigned char *y = malloc(dat.n);
        memcpy(y, dat.p, dat.n);
        y[14] ^= 1;
        CHECK(ps_recognise(P, y, dat.n) == 0);
        memcpy(y, dat.p, dat.n);
        memset(y, 0, 4);
        memset(y + 12, 0, 2);
        CHECK(ps_recognise(P, y, dat.n) == 0);
        CHECK(ps_recognise(P, dat.p, 12 + 300) == 0);
        CHECK(ps_recognise(P, dat.p, 12 + 308) == 1);
        free(y);
    }
    /* no entries: an empty listing */
    {
        unsigned char e[16] = { 'T', 'C', 'H', 'C', 16, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0 };
        CHECK(list2(dat.p, dat.n, e, 16, &L, err) == VG_OK && L.n == 0);
        ps_free_listing(&L);
    }
    /* damaged .dirs and caches never crash */
    for (int k = 0; k < 600; ++k) {
        memcpy(x, dir.p, dir.n);
        for (int f2 = 0; f2 < 3; ++f2) x[ps_rnd() % dir.n] = (unsigned char)ps_rnd();
        (void)list2(dat.p, dat.n, x, dir.n - (k % 5 == 0 ? (size_t)(ps_rnd() % dir.n) : 0), &L, err);
        ps_free_listing(&L);
    }
    unsigned char *y = malloc(dat.n);
    for (int k = 0; k < 600; ++k) {
        memcpy(y, dat.p, dat.n);
        for (int f2 = 0; f2 < 4; ++f2) y[ps_rnd() % 64 + (k & 1 ? off[2] : 0)] = (unsigned char)ps_rnd();
        size_t n = dat.n - (k % 7 == 0 ? (size_t)(ps_rnd() % dat.n) : 0);
        (void)ps_recognise(P, y, n);
        (void)list2(y, n, dir.p, dir.n, &L, err);
        ps_free_listing(&L);
    }
    free(y);
    free(x);
    free(dat.p);
    free(dir.p);
}

/* ---- real caches, read through the file ---- */
typedef struct fctx { FILE *f; } fctx;
static int fread_at(void *c, uint64_t at, void *b, size_t n)
{
    FILE *f = ((fctx *)c)->f;
    if (fseeko(f, (off_t)at, SEEK_SET)) return VG_ERR;
    return fread(b, 1, n, f) == n ? VG_OK : VG_ERR;
}

static int by_at(const void *a, const void *b)
{
    const lmember *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static void real(const char *spec)
{
    char path[4096];
    snprintf(path, sizeof path, "%s", spec);
    char *colon = strrchr(path, ':');
    if (!colon) { fprintf(stderr, "  %s: want dat:dir\n", spec); CHECK(0); return; }
    *colon = 0;
    fctx fc = { fopen(path, "rb") };
    size_t tn = 0;
    unsigned char *t = ptest_slurp(colon + 1, &tn);
    if (!fc.f || !t) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); free(t); if (fc.f) fclose(fc.f); return; }
    fseeko(fc.f, 0, SEEK_END);
    vg_reader r = { &fc, (uint64_t)ftello(fc.f), fread_at };
    ptest_mem mt;
    vg_reader side = ptest_reader(&mt, t, tn);
    listing L, L2;
    char err[256] = "";
    memset(&L, 0, sizeof L);
    L.order_ok = L.parents_ok = 1;
    memset(&L2, 0, sizeof L2);
    L2.order_ok = L2.parents_ok = 1;
    CHECK(P->recognise(&r) == 1);
    int ok = P->list_sides(&r, &side, ps_collect, &L, err, sizeof err) == VG_OK;
    CHECK(ok && L.order_ok && L.parents_ok);
    CHECK(P->list_sides(&r, &side, ps_collect, &L2, err, sizeof err) == VG_OK && L2.n == L.n);
    for (size_t i = 0; i < L.n && i < L2.n; ++i) CHECK(!strcmp(L.m[i].path, L2.m[i].path) && L.m[i].at == L2.m[i].at && L.m[i].size == L2.m[i].size);
    /* the textures and their frames tile the .dat */
    lmember *s = malloc(sizeof *s * (L.n ? L.n : 1));
    size_t nf = 0;
    uint64_t bytes = 0, end = 0;
    for (size_t i = 0; i < L.n; ++i) if (L.m[i].kind == VG_FILE) { s[nf++] = L.m[i]; bytes += L.m[i].size; }
    qsort(s, nf, sizeof *s, by_at);
    size_t gaps = 0;
    for (size_t i = 0; i < nf; ++i) {
        gaps += s[i].at != end + 12;
        end = s[i].at + s[i].size;
    }
    CHECK(gaps == 0 && end == r.size);
    fprintf(stderr, "  %s: %llu bytes, %zu textures of %llu bytes (frames %llu), %zu gaps %s\n", path, (unsigned long long)r.size, nf,
            (unsigned long long)bytes, (unsigned long long)(r.size - bytes), gaps, ok ? "" : err);
    free(s);
    ps_free_listing(&L);
    ps_free_listing(&L2);
    free(t);
    fclose(fc.f);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DK2TEX", 1);
    CHECK(P && P->nsides == 1 && P->list_sides && !P->list && !P->decode && P->recognise);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "DK2TEX: a cache made here\n");
    case_cache();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
