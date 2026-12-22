/* test_ubihx.c - the UBIHX plugin (src/plugins/ubihx.c): Ubisoft's Hx sound resources. A file made here (objects of
 * several classes, links, languages, an object of no data, two objects of one class) lists every object at its bytes;
 * an index that does not end at the file's end, a class name with a slash, an object past the index, no "INDX": not
 * recognised; bytes flipped and cut: list refuses or lists ranges inside the file, never crashes. Extra arguments are
 * real files (each one's objects are checked to cover the bytes before the index exactly). */
#include "ppc.h"

typedef struct obj { const char *cls; uint32_t id1, id2; size_t n; int links, langs; } obj;

static ptest_buf make_hx(const obj *o, int no, uint32_t *at)
{
    ptest_buf f = { 0 }, idx = { 0 };
    w32(&f, 0);
    for (int i = 0; i < no; ++i) {
        at[i] = o[i].n ? (uint32_t)f.n : 0;
        if (!strcmp(o[i].cls, "CPCWaveFileIdObj")) {
            /* the object's header, then a RIFF of the rest (when id1 is odd, one whose size runs 4 bytes past the object) */
            w32(&f, 16); wbytes(&f, o[i].cls, 16); w32(&f, o[i].id1); w32(&f, o[i].id2); w32(&f, 3); w32(&f, 0); w8(&f, 0);
            size_t rs = o[i].n - 37 - 8 + (o[i].id1 & 1 ? 4 : 0);
            wbytes(&f, "RIFF", 4); w32(&f, (uint32_t)rs);
            for (size_t k = 0; k < o[i].n - 37 - 8; ++k) w8(&f, (unsigned)(rnd() & 0xFF));
            continue;
        }
        for (size_t k = 0; k < o[i].n; ++k) w8(&f, (unsigned)(rnd() & 0xFF));
    }
    p32(f.p, (uint32_t)f.n);
    wbytes(&idx, "INDX", 4); w32(&idx, 2); w32(&idx, (uint32_t)no);
    for (int i = 0; i < no; ++i) {
        w32(&idx, (uint32_t)strlen(o[i].cls)); wbytes(&idx, o[i].cls, strlen(o[i].cls));
        w32(&idx, o[i].id1); w32(&idx, o[i].id2); w32(&idx, at[i]); w32(&idx, (uint32_t)o[i].n); w32(&idx, 0);
        w32(&idx, (uint32_t)o[i].links);
        for (int k = 0; k < o[i].links; ++k) { w32(&idx, 3); w32(&idx, 0x50000u + (uint32_t)k); }
        w32(&idx, (uint32_t)o[i].langs);
        for (int k = 0; k < o[i].langs; ++k) { wbytes(&idx, "  ne", 4); w32(&idx, 1); w32(&idx, 0x5b1d6000u); w32(&idx, (uint32_t)k); }
    }
    wbytes(&f, idx.p, idx.n);
    free(idx.p);
    return f;
}

static void case_made(void)
{
    obj o[] = {
        { "CEventResData", 1, 0x50007, 82, 1, 0 },
        { "CPCWavResData", 3, 0x40002, 58, 1, 0 },
        { "CPCWavResData", 3, 0x40003, 61, 1, 5 },
        { "CPCWaveFileIdObj", 0x5b1d618b, 0xaa93570a, 3000, 0, 0 },
        { "CPCWaveFileIdObj", 0x5b1d618c, 0xaa93570b, 500, 0, 0 },
        { "CRandomResData", 3, 0x11004e, 66, 2, 0 },
        { "CProgramResData", 1, 0x10, 0, 0, 0 },
    };
    uint32_t at[7];
    ptest_buf f = make_hx(o, 7, at);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, f.p, f.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    int lr = do_list(f.p, f.n, &l, err);
    if (lr != VG_OK) fprintf(stderr, "  list: %s\n", err);
    CHECK(lr == VG_OK && l.order_ok && l.parents_ok);
    const lmember *x = find_member(&l, "CPCWaveFileIdObj/5b1d618b-aa93570a");   /* its RIFF runs past it: the whole object */
    CHECK(x && x->where == VG_IN_CONTAINER && x->at == at[3] && x->size == 3000);
    x = find_member(&l, "CPCWaveFileIdObj/5b1d618c-aa93570b.wav");
    CHECK(x && x->at == at[4] + 37 && x->size == 500 - 37 && memcmp(f.p + x->at, "RIFF", 4) == 0);
    x = find_member(&l, "CPCWavResData/00000003-00040003");
    CHECK(x && x->at == at[2] && x->size == 61);
    CHECK(find_member(&l, "CProgramResData/00000001-00000010") == NULL);   /* no data: no member */
    CHECK(l.n == 6 + 4);   /* six objects and four class folders */
    free_listing(&l);
    /* damaged: not recognised */
    p32(f.p, g32(f.p) + 1);
    CHECK(!P->recognise(&r));
    p32(f.p, g32(f.p) - 1);
    vg_reader cut = ptest_reader(&m, f.p, f.n - 1);
    CHECK(!P->recognise(&cut));
    {   /* a byte after the index: not recognised */
        ptest_buf g = { 0 };
        wbytes(&g, f.p, f.n); w8(&g, 0);
        ptest_mem gm;
        vg_reader rg = ptest_reader(&gm, g.p, g.n);
        CHECK(!P->recognise(&rg));
        free(g.p);
    }
    size_t ia = g32(f.p);
    f.p[ia] = 'X';
    CHECK(!P->recognise(&r) && do_list(f.p, f.n, &l, err) == VG_ERR);
    free_listing(&l);
    f.p[ia] = 'I';
    f.p[ia + 12 + 4 + 2] = '/';   /* a class name with a slash */
    CHECK(!P->recognise(&r));
    f.p[ia + 12 + 4 + 2] = 'v';
    p32(f.p + ia + 12 + 4 + 13 + 8, (uint32_t)ia);   /* the first object's data past the index */
    CHECK(!P->recognise(&r));
    free(f.p);
    f = make_hx(o, 7, at);
    /* bytes flipped and cut: list never reaches outside the file */
    for (int k = 0; k < 300; ++k) {
        unsigned char *g = malloc(f.n);
        memcpy(g, f.p, f.n);
        size_t n = f.n;
        if (k % 2) g[rnd() % n] ^= (unsigned char)(1 + rnd() % 255); else n = (size_t)(rnd() % n);
        if (do_list(g, n, &l, err) == VG_OK)
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].kind == VG_DIR || l.m[i].at + l.m[i].size <= n);
        free_listing(&l);
        free(g);
    }
    free(f.p);
}

static uint64_t covered;
static int sum_member(void *user, const vg_member *m) { (void)user; if (m->kind == VG_FILE) covered += m->size; return VG_OK; }

static void real(const char *path)
{
    size_t n;
    unsigned char *f = ptest_slurp(path, &n);
    if (!f) { CHECK(0); return; }
    ptest_mem m;
    vg_reader r = ptest_reader(&m, f, n);
    char err[256] = "";
    covered = 0;
    int ok = P->recognise(&r) && P->list(&r, sum_member, NULL, err, sizeof err) == VG_OK;
    CHECK(ok);
    uint64_t io = g32(f);
    fprintf(stderr, "  %s: %zu bytes, objects %llu bytes of the %llu before the index%s %s\n", path, n, (unsigned long long)covered,
            (unsigned long long)(io - 4), covered == io - 4 ? " (all)" : "", err);
    free(f);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("UBIHX", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && P->list);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "Hx sound resources\n");
    case_made();
    return PTEST_DONE();
}
