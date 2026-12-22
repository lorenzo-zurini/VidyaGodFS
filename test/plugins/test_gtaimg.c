/* test_gtaimg.c - the GTAIMG2 (VER2, San Andreas) and GTAIMG1 (GTA III / Vice City, side 1: the .dir) plugins: archives
 * made here (a name of 24 characters with no NUL, two files of one name, an entry of no sectors, a VER2 entry whose size
 * is in its second field, unused sectors between files) list every file at its sectors, padded to whole sectors, the
 * second of one name "~2"; an entry past the end, an entry over a VER2 directory, a .dir that is not whole entries and a
 * VER2 directory longer than its file are refused or not recognised; damaged archives and .dirs never crash.
 *
 * Extra arguments are real files (read only, through the file, never read whole): "x.img" (VER2) or "x.img:x.dir"
 * (VER1). Every member that starts as a RenderWare chunk (a clump, a texture dictionary, an animation dictionary) must
 * hold its whole chunk (some entries keep spare sectors after it); the members' sectors must not overlap.
 */
#include "psimple.h"

static const vg_plugin *P2, *P1;

static void ent(ptest_buf *d, uint32_t sector, uint32_t a, uint32_t b, const char *name, int v2)
{
    b_u32(d, sector);
    if (v2) { b_u16(d, a); b_u16(d, b); }
    else b_u32(d, a);
    b_name(d, name, 24);
}

static int list1(const unsigned char *a, size_t n, const unsigned char *t, size_t tn, listing *L, char *err)
{
    ptest_mem m, mt;
    vg_reader r = ptest_reader(&m, a, n), side = ptest_reader(&mt, t, tn);
    memset(L, 0, sizeof *L);
    L->order_ok = L->parents_ok = 1;
    return P1->list_sides(&r, &side, ps_collect, L, err, 256);
}

static void case_v2(void)
{
    ptest_buf v = { 0 };
    b_put(&v, "VER2", 4);
    b_u32(&v, 6);
    ent(&v, 1, 2, 0, "infernus.dff", 1);
    ent(&v, 3, 1, 0, "infernus.txd", 1);
    ent(&v, 4, 0, 1, "abcdefghijklmnopqrstuvwx", 1);    /* 24 characters, and the size in the second field */
    ent(&v, 6, 1, 0, "infernus.dff", 1);                /* (a second of one name; sector 5 is no file's) */
    ent(&v, 0, 0, 0, "empty.col", 1);
    ent(&v, 5, 1, 3, "both.col", 1);                    /* both sizes: the first counts */
    b_zeros(&v, 7 * 2048 - v.n);
    for (size_t i = 2048; i < v.n; ++i) v.p[i] = (unsigned char)(i / 2048);
    CHECK(ps_recognise(P2, v.p, v.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P2, v.p, v.n, &L, err) == VG_OK && L.n == 6 && L.order_ok);
    const lmember *bo = ps_find(&L, "both.col");
    CHECK(bo && bo->at == 5 * 2048 && bo->size == 2048);
    const lmember *a = ps_find(&L, "infernus.dff"), *b = ps_find(&L, "infernus.dff~2"), *c = ps_find(&L, "abcdefghijklmnopqrstuvwx"), *e = ps_find(&L, "empty.col");
    CHECK(a && a->at == 2048 && a->size == 4096 && a->where == VG_IN_CONTAINER);
    CHECK(b && b->at == 6 * 2048 && b->size == 2048);
    CHECK(c && c->at == 4 * 2048 && c->size == 2048);
    CHECK(e && e->size == 0 && e->nx == 0);
    ps_free_listing(&L);
    ps_hostile_container(P2, v.p, v.n, 200, 300);
    /* an entry past the end; an entry over the directory; a directory longer than the file */
    p32(v.p + 8 + 32 * 3, 7);
    CHECK(ps_list(P2, v.p, v.n, &L, err) == VG_ERR && strstr(err, "outside"));
    ps_free_listing(&L);
    p32(v.p + 8 + 32 * 3, 0);
    CHECK(ps_list(P2, v.p, v.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    p32(v.p + 8 + 32 * 3, 6);
    p32(v.p + 4, 0x100000);
    CHECK(ps_recognise(P2, v.p, v.n) == 0);
    p32(v.p + 4, 0);                                        /* no entries: an empty listing */
    CHECK(ps_list(P2, v.p, v.n, &L, err) == VG_OK && L.n == 0);
    ps_free_listing(&L);
    v.p[3] = '1';
    CHECK(ps_recognise(P2, v.p, v.n) == 0);
    free(v.p);
}

static void case_v1(void)
{
    ptest_buf d = { 0 };
    ent(&d, 0, 2, 0, "radar00.txd", 0);
    ent(&d, 2, 1, 0, "BET.ifp", 0);
    ent(&d, 4, 0, 0, "nothing.dff", 0);
    ent(&d, 3, 1, 0, "bet.ifp", 0);                         /* (another case: another path) */
    ent(&d, 4, 1, 0, "radar00.txd", 0);
    unsigned char *img = ps_bytes(5 * 2048, 1);
    listing L;
    char err[256] = "";
    CHECK(P1->recognise != NULL);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, img, 5 * 2048);
    CHECK(P1->recognise(&r) == 0);   /* (never by its bytes alone: the converter offers it *.img beside a .dir) */
    CHECK(list1(img, 5 * 2048 - 1, d.p, d.n, &L, err) == VG_ERR);   /* (not a whole number of sectors) */
    ps_free_listing(&L);
    {   /* a part sector after entries that all fit: refused for the part sector alone */
        ptest_buf d2 = { 0 };
        ent(&d2, 0, 2, 0, "radar00.txd", 0);
        CHECK(list1(img, 4 * 2048 + 100, d2.p, d2.n, &L, err) == VG_ERR);
        ps_free_listing(&L);
        CHECK(list1(img, 4 * 2048, d2.p, d2.n, &L, err) == VG_OK && L.n == 1);
        ps_free_listing(&L);
        free(d2.p);
    }
    CHECK(list1(img, 5 * 2048, d.p, d.n, &L, err) == VG_OK && L.n == 5 && L.order_ok);
    const lmember *a = ps_find(&L, "radar00.txd"), *b = ps_find(&L, "radar00.txd~2"), *c = ps_find(&L, "BET.ifp"), *z = ps_find(&L, "nothing.dff");
    CHECK(a && a->at == 0 && a->size == 4096 && b && b->at == 4 * 2048 && c && c->at == 4096 && z && z->size == 0);
    ps_free_listing(&L);
    CHECK(list1(img, 5 * 2048, d.p, d.n - 1, &L, err) == VG_ERR && strstr(err, "entries"));       /* not whole entries */
    ps_free_listing(&L);
    CHECK(list1(img, 4 * 2048, d.p, d.n, &L, err) == VG_ERR && strstr(err, "outside"));           /* the last past the end */
    ps_free_listing(&L);
    /* a file of more than 65535 sectors (the .dir's sizes are 32-bit); the .img is never read to list */
    {
        ptest_buf big = { 0 };
        ent(&big, 0, 70000, 0, "huge.ifp", 0);
        ptest_mem bm, bt;
        vg_reader br = ptest_reader(&bm, NULL, 70000ull * 2048), bs = ptest_reader(&bt, big.p, big.n);
        memset(&L, 0, sizeof L);
        L.order_ok = L.parents_ok = 1;
        CHECK(P1->list_sides(&br, &bs, ps_collect, &L, err, sizeof err) == VG_OK && L.n == 1 && L.m[0].size == 70000ull * 2048);
        ps_free_listing(&L);
        free(big.p);
    }
    /* damaged .dirs never crash */
    unsigned char *x = malloc(d.n);
    for (int k = 0; k < 400; ++k) {
        memcpy(x, d.p, d.n);
        for (int f = 0; f < 3; ++f) x[ps_rnd() % d.n] = (unsigned char)ps_rnd();
        (void)list1(img, 5 * 2048, x, d.n - (k % 5 == 0 ? (size_t)(ps_rnd() % d.n) : 0), &L, err);
        ps_free_listing(&L);
    }
    free(x);
    free(img);
    free(d.p);
}

/* ---- real files, read through the file ---- */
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
    const char *dir = NULL;
    if (colon) { *colon = 0; dir = colon + 1; }
    fctx fc = { fopen(path, "rb") };
    if (!fc.f) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); return; }
    fseeko(fc.f, 0, SEEK_END);
    vg_reader r = { &fc, (uint64_t)ftello(fc.f), fread_at };
    listing L;
    char err[256] = "";
    memset(&L, 0, sizeof L);
    L.order_ok = L.parents_ok = 1;
    int ok;
    if (dir) {
        size_t tn = 0;
        unsigned char *t = ptest_slurp(dir, &tn);
        ptest_mem mt;
        vg_reader side = ptest_reader(&mt, t, tn);
        CHECK(P1->recognise(&r) == 0);
        ok = t && P1->list_sides(&r, &side, ps_collect, &L, err, sizeof err) == VG_OK;
        free(t);
    } else {
        CHECK(P2->recognise(&r) == 1);
        ok = P2->list(&r, ps_collect, &L, err, sizeof err) == VG_OK;
    }
    CHECK(ok && L.order_ok);
    /* RenderWare chunks end in their member's last sector; no two members share a sector */
    size_t rw = 0, rwok = 0, overlaps = 0, nonempty = 0;
    uint64_t bytes = 0;
    lmember *s = malloc(sizeof *s * (L.n ? L.n : 1));
    for (size_t i = 0; i < L.n; ++i) {
        bytes += L.m[i].size;
        if (L.m[i].size) s[nonempty++] = L.m[i];
        unsigned char h[12];
        if (L.m[i].size >= 12 && fread_at(&fc, L.m[i].at, h, 12) == VG_OK) {
            uint32_t type = h[0] | h[1] << 8 | h[2] << 16 | (uint32_t)h[3] << 24, len = h[4] | h[5] << 8 | h[6] << 16 | (uint32_t)h[7] << 24;
            if (type == 0x10 || type == 0x16 || type == 0x2B) {
                ++rw;
                uint64_t end = 12 + (uint64_t)len;
                if (end <= L.m[i].size) ++rwok;
                else if (rw - rwok <= 3) fprintf(stderr, "    %s: chunk of %llu bytes in %llu\n", L.m[i].path, (unsigned long long)end, (unsigned long long)L.m[i].size);
            }
        }
    }
    qsort(s, nonempty, sizeof *s, by_at);
    for (size_t i = 1; i < nonempty; ++i) overlaps += s[i - 1].at + s[i - 1].size > s[i].at;
    CHECK(rwok == rw && overlaps == 0);
    fprintf(stderr, "  %s: %llu bytes, %zu files of %llu bytes, %zu RenderWare chunks (%zu whole), %zu overlaps %s\n", path,
            (unsigned long long)r.size, L.n, (unsigned long long)bytes, rw, rwok, overlaps, ok ? "" : err);
    free(s);
    ps_free_listing(&L);
    fclose(fc.f);
}

int main(int argc, char **argv)
{
    P2 = vg_plugin_find("GTAIMG2", 1);
    P1 = vg_plugin_find("GTAIMG1", 1);
    CHECK(P2 && P1 && P2->nsides == 0 && P2->list && !P2->decode && P1->nsides == 1 && P1->list_sides && !P1->list);
    if (!P2 || !P1) return PTEST_DONE();
    fprintf(stderr, "VER2\n");
    case_v2();
    fprintf(stderr, "VER1\n");
    case_v1();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
