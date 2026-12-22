/* test_smallarc5.c - the arc-small5 listed-only plugins of src/plugins/smallarc.c: T17DIR (Team17's DIR archives),
 * ELFGFX version 2 (alpha images and bare records), C2TWT (Carmageddon 2's .twt) and JADEBF (Jade engine BigFiles).
 * For T17DIR:
 * Synthetic archives: members at their ranges (names with '\' folders, a file of no bytes, two entries chained in one
 * bucket), and what it must refuse (the size field not the file's, a directory past the end or under its bucket table, a
 * chain that loops, an entry off its 4-byte boundary, a file past the directory, no entries, another magic); damage
 * anywhere (list refuses or lists ranges inside the file, never crashes). Then real files given on the command line. */
#include "ppc.h"

static unsigned char D[300000];

static void listed(const char *label, ptest_buf *a, size_t want_n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    int rc = do_list(a->p, a->n, &l, err);
    CHECK(rc == VG_OK && l.order_ok && l.parents_ok && l.n == want_n);
    if (rc != VG_OK || l.n != want_n) fprintf(stderr, "  %s: %s, %zu members\n", label, rc == VG_OK ? "listed" : err, l.n);
    free_listing(&l);
}

static void at_range(ptest_buf *a, const char *path, const unsigned char *want, size_t n)
{
    listing l;
    char err[256];
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK);
    const lmember *m = find_member(&l, path);
    CHECK(m != NULL);
    if (!m) fprintf(stderr, "  no member %s\n", path);
    else {
        CHECK(m->kind == VG_FILE && m->where == VG_IN_CONTAINER && m->size == n);
        CHECK(n == 0 || (m->at <= a->n && n <= a->n - m->at && memcmp(a->p + m->at, want, n) == 0));
    }
    free_listing(&l);
}

static int refused(ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    listing l;
    memset(&l, 0, sizeof l);
    char err[256];
    int no = !P->recognise(&r) && do_list(a->p, a->n, &l, err) == VG_ERR;
    free_listing(&l);
    return no;
}

static void damage(const char *label, ptest_buf *a, int rounds)
{
    int still = 0;
    for (int k = 0; k < rounds; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a->p, a->n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 4; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        listing l;
        char err[256];
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].size == 0 || (l.m[i].at <= b.n && l.m[i].size <= b.n - l.m[i].at));
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  %s: %d of %d damaged files still listed\n", label, still, rounds);
}

/* ---- T17DIR ---- */

typedef struct { const char *name; uint32_t from, n, bucket; } t17f;

/* files t[0..k) (bytes D[from, from + n)), each into its bucket (a bucket's entries chained in order). bad: 1 the size
 * field one more, 2 the directory's offset past the end, 3 a chain looping onto its own entry, 4 an entry one byte off
 * its boundary, 5 a file reaching into the directory, 6 every bucket empty, 7 another magic, 8 two buckets heading the
 * same entry, 9 a file starting inside the 12-byte head, 10 a byte after the directory (the size field as it was), 11 the
 * entries packed with no padding (off their 4-byte boundaries) */
static ptest_buf make_t17(const t17f *t, int k, int bad)
{
    ptest_buf a = { 0 };
    uint32_t off[16];
    wbytes(&a, "DIR\x1a", 4);
    w32(&a, 0); w32(&a, 0);
    for (int i = 0; i < k; ++i) {
        while (a.n % 4) w8(&a, 0);
        off[i] = (uint32_t)a.n;
        wbytes(&a, D + t[i].from, t[i].n);
    }
    while (a.n % 4) w8(&a, 0);
    const uint32_t dir = (uint32_t)a.n;
    /* the entries' places: after the bucket table, each 12 bytes and the name, padded to 4 */
    uint32_t ent[16], at = 4100;
    for (int i = 0; i < k; ++i) { ent[i] = at; at += (uint32_t)(bad == 11 ? 12 + strlen(t[i].name) + 1 : (12 + strlen(t[i].name) + 1 + 3) & ~3u); }
    w32(&a, 10);
    for (uint32_t b = 0; b < 1024; ++b) {
        uint32_t head = 0;
        if (bad != 6) for (int i = 0; i < k; ++i) if (t[i].bucket == b) { head = ent[i]; break; }
        if (bad == 8 && b == 5) head = ent[0];
        w32(&a, head);
    }
    for (int i = 0; i < k; ++i) {
        uint32_t next = 0;
        for (int j = i + 1; j < k; ++j) if (t[j].bucket == t[i].bucket) { next = ent[j]; break; }
        if (bad == 3 && i == k - 1) next = ent[i];
        if (bad == 4 && next) next += 1;
        w32(&a, next);
        w32(&a, bad == 9 && i == 0 ? 4u : off[i]);
        w32(&a, t[i].n + (bad == 5 && i == k - 1 ? 8u : 0u));
        wbytes(&a, t[i].name, strlen(t[i].name) + 1);
        while (bad != 11 && (a.n - dir) % 4) w8(&a, 0);
    }
    p32(a.p + 4, (uint32_t)a.n + (bad == 1));
    p32(a.p + 8, bad == 2 ? (uint32_t)a.n + 4 : dir);
    if (bad == 7) a.p[3] = 0x1b;
    if (bad == 10) w8(&a, 0);
    return a;
}

static void case_t17dir(void)
{
    P = vg_plugin_find("T17DIR", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    if (!P) return;
    static const t17f t[5] = {
        { "cdrom.spr", 0, 1301, 736 }, { "layer\\layer.spr", 2000, 7, 91 }, { "fill.img", 3000, 0, 494 },
        { "bubble1.spr", 4000, 309, 91 }, { "Palette.pal", 9000, 768, 1023 } };
    ptest_buf a = make_t17(t, 5, 0);
    listed("t17dir", &a, 6);   /* five files and the folder "layer" */
    at_range(&a, "cdrom.spr", D, 1301);
    at_range(&a, "layer/layer.spr", D + 2000, 7);
    at_range(&a, "fill.img", D, 0);
    at_range(&a, "bubble1.spr", D + 4000, 309);
    at_range(&a, "Palette.pal", D + 9000, 768);
    damage("t17dir", &a, 300);
    free(a.p);
    for (int bad = 1; bad <= 11; ++bad) {
        ptest_buf b = make_t17(t, 5, bad);
        CHECK(refused(&b));
        if (!refused(&b)) fprintf(stderr, "  t17dir: bad %d not refused\n", bad);
        free(b.p);
    }
    ptest_buf s = make_t17(t, 1, 0);
    s.n = 4000;   /* shorter than its bucket table */
    CHECK(refused(&s));
    free(s.p);
}

/* a reader that fails the test when a plugin reads past the file (the host's readers refuse such reads; ptest's would
 * read past the buffer) */
typedef struct { const unsigned char *p; uint64_t n; int past; } strictmem;
static int strict_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    strictmem *m = ctx;
    if (at > m->n || n > m->n - at) { m->past = 1; return VG_ERR; }
    memcpy(buf, m->p + at, n);
    return VG_OK;
}

/* refused, and no read past the file on the way */
static int refused_strictly(ptest_buf *a)
{
    strictmem m = { a->p, a->n, 0 };
    vg_reader r = { &m, a->n, strict_read };
    listing l;
    memset(&l, 0, sizeof l);
    l.order_ok = l.parents_ok = 1;
    char err[256];
    int no = !P->recognise(&r) && P->list(&r, collect, &l, err, sizeof err) == VG_ERR;
    free_listing(&l);
    CHECK(!m.past);
    return no && !m.past;
}

/* ---- ELFGFX 2 ---- */

static void gfx_field(ptest_buf *a, const char *s)
{
    unsigned char f[256];
    memset(f, 0, sizeof f);
    if (s) memcpy(f, s, strlen(s));
    wbytes(a, f, 256);
}

/* a record: path, alpha path (or none), size, data, [alpha size, alpha data], short name */
static void gfx_rec(ptest_buf *a, const char *path, const char *alpha, const unsigned char *d, size_t n, const unsigned char *ad, size_t an)
{
    char num[32];
    gfx_field(a, path);
    gfx_field(a, alpha);
    snprintf(num, sizeof num, "%zu", n);
    gfx_field(a, num);
    wbytes(a, d, n);
    if (alpha) { snprintf(num, sizeof num, "%zu", an); gfx_field(a, num); wbytes(a, ad, an); }
    gfx_field(a, "short/name");
}

static void gfx_bare(ptest_buf *a, const char *path) { gfx_field(a, path); gfx_field(a, NULL); }
static void gfx_end(ptest_buf *a) { gfx_field(a, "< THIS IS THE END OF A GFX FILE >"); }

static void case_elfgfx2(void)
{
    const vg_plugin *v1 = vg_plugin_find("ELFGFX", 1);
    P = vg_plugin_find("ELFGFX", 2);
    CHECK(P && v1 && !P->decode && P->nsides == 0);
    if (!P || !v1) return;
    /* version 1's records: the same listing from both */
    ptest_buf a = { 0 };
    gfx_rec(&a, "gfx/ui/a.png", NULL, D, 1000, NULL, 0);
    gfx_rec(&a, "gfx/ui/b.jpg", NULL, D + 5000, 37, NULL, 0);
    gfx_end(&a);
    listed("elfgfx2-plain", &a, 4);   /* gfx, gfx/ui and two files */
    at_range(&a, "gfx/ui/b.jpg", D + 5000, 37);
    {
        const vg_plugin *keep = P;
        P = v1;
        listed("elfgfx1-plain", &a, 4);
        at_range(&a, "gfx/ui/b.jpg", D + 5000, 37);
        P = keep;
    }
    free(a.p);
    /* an alpha image and bare records (between records and before the end): version 2 only */
    a = (ptest_buf){ 0 };
    gfx_rec(&a, "gfx/effects/MagnetWave.png", NULL, D, 4045, NULL, 0);
    gfx_bare(&a, "gfx/models/items/ball_blue.x");
    gfx_rec(&a, "gfx/effects/comboblow.15.jpg", "gfx/effects/comboblow_a.15.jpg", D + 10000, 12456, D + 30000, 1320);
    gfx_bare(&a, "gfx/effects/comboblow_a.15.jpg");
    gfx_rec(&a, "gfx/effects/drop1.png", NULL, D + 50000, 0, NULL, 0);
    gfx_bare(&a, "gfx/models/elf/elf.x");
    gfx_end(&a);
    listed("elfgfx2", &a, 6);         /* gfx, gfx/effects and four files */
    at_range(&a, "gfx/effects/comboblow.15.jpg", D + 10000, 12456);
    at_range(&a, "gfx/effects/comboblow_a.15.jpg", D + 30000, 1320);
    at_range(&a, "gfx/effects/drop1.png", D, 0);
    {
        const vg_plugin *keep = P;
        P = v1;
        CHECK(refused(&a));
        P = keep;
    }
    damage("elfgfx2", &a, 300);
    /* refused: a byte after the end marker; the end marker missing; an alpha size that is not a number, or past the end */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        w8(&b, 0);
        CHECK(refused(&b));
        b.n = a.n - 256;
        CHECK(refused(&b));
        free(b.p);
        b = (ptest_buf){ 0 };
        gfx_rec(&b, "a.jpg", "a_a.jpg", D, 100, D, 10);
        gfx_end(&b);
        listed("elfgfx2-small", &b, 2);
        b.p[768 + 100] = 'x';        /* the alpha size field */
        CHECK(refused(&b));
        b.p[768 + 100] = '9'; b.p[768 + 101] = '9'; b.p[768 + 102] = '9'; b.p[768 + 103] = '9';
        CHECK(refused_strictly(&b));
        free(b.p);
    }
    /* the end marker alone: no record, refused */
    {
        ptest_buf b = { 0 };
        gfx_end(&b);
        CHECK(refused_strictly(&b));
        free(b.p);
    }
    /* only bare records: a file with no members */
    {
        ptest_buf b = { 0 };
        gfx_bare(&b, "gfx/models/bonus/medalka.x");
        gfx_end(&b);
        listed("elfgfx2-bare", &b, 0);
        free(b.p);
    }
    free(a.p);
}

/* ---- C2TWT ---- */

/* files sizes sz[0..n) with names; bad: 1 the size field one less, 2 a name empty, 3 the middle padding missing, 4 a
 * byte after the end, 5 a count of 0, 6 the last file padded (good), 7 a file past the end */
static ptest_buf make_twt(const uint32_t *sz, int n, int bad)
{
    ptest_buf a = { 0 };
    w32(&a, 0);
    w32(&a, bad == 5 ? 0u : (uint32_t)n);
    for (int i = 0; i < n; ++i) {
        unsigned char e[52];
        memset(e, 0xCD, sizeof e);
        char nm[52];
        int k = snprintf(nm, sizeof nm, "FILE%02d.P16", i);
        memcpy(e, nm, (size_t)k);
        e[k] = 0;
        if (bad == 2 && i == 1) e[0] = 0;
        w32(&a, sz[i] + (bad == 7 && i == n - 1 ? 100u : 0u));
        wbytes(&a, e, 52);
    }
    uint32_t from = 0;
    for (int i = 0; i < n; ++i) {
        wbytes(&a, D + from, sz[i]);
        from += sz[i];
        if ((i + 1 < n && !(bad == 3 && i == 0)) || bad == 6) while (a.n % 4) w8(&a, 0xCD);
    }
    if (bad == 4) w8(&a, 0xCD);
    p32(a.p, (uint32_t)a.n - (bad == 1));
    return a;
}

static void case_c2twt(void)
{
    P = vg_plugin_find("C2TWT", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    if (!P) return;
    static const uint32_t sz[4] = { 146, 4097, 0, 33 };
    ptest_buf a = make_twt(sz, 4, 0);
    listed("c2twt", &a, 4);
    /* the files: at 8 + 4 * 56 = 232, then each on a 4-byte boundary */
    at_range(&a, "FILE00.P16", D, 146);
    at_range(&a, "FILE01.P16", D + 146, 4097);
    at_range(&a, "FILE02.P16", D, 0);
    at_range(&a, "FILE03.P16", D + 146 + 4097, 33);
    {
        listing l;
        char err[256];
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        const lmember *m = find_member(&l, "FILE01.P16");
        CHECK(m && m->at == 232 + 148);
        free_listing(&l);
    }
    damage("c2twt", &a, 300);
    free(a.p);
    ptest_buf b = make_twt(sz, 4, 6);
    listed("c2twt-padded", &b, 4);
    free(b.p);
    for (int bad = 1; bad <= 7; ++bad) {
        if (bad == 6) continue;
        b = make_twt(sz, 4, bad);
        CHECK(refused(&b));
        if (!refused(&b)) fprintf(stderr, "  c2twt: bad %d not refused\n", bad);
        free(b.p);
    }
}

/* ---- JADEBF ---- */

/* 3 files in 3 folders (ROOT, ROOT/Sub1, ROOT/Sub1/Sub2), a table of 4 entries. bad: 1 a size word not its record's,
 * 2 a next table, 3 two tables, 4 a folder's parent past the folders, 5 a folder loop, 6 a file past the end (its record
 * and size word agreeing), 7 a file inside the table (on a word equal to its size), 8 an empty file name */
static ptest_buf make_jbf(int bad)
{
    enum { MAX = 4, NF = 3, ND = 3 };
    static const char *fname[NF] = { "a.bin", "b.wad", "c.bik" };
    static const uint32_t fdir[NF] = { 0, 2, 1 }, fsz[NF] = { 300, 1201, 0 };
    static const char *dname[ND] = { "ROOT", "Sub1", "Sub2" };
    static const uint32_t dpar[ND] = { 0xFFFFFFFFu, 0, 1 };
    ptest_buf a = { 0 };
    wbytes(&a, "BIG\0", 4);
    w32(&a, 0x22); w32(&a, NF); w32(&a, ND); w32(&a, 0); w32(&a, 0); w32(&a, 0xFFFFFFFFu); w32(&a, 0xFFFFFFFFu);
    w32(&a, MAX); w32(&a, bad == 3 ? 2u : 1u); w32(&a, 0x71003FF9u);
    w32(&a, NF); w32(&a, ND); w32(&a, 0x44); w32(&a, bad == 2 ? 0x44u : 0xFFFFFFFFu); w32(&a, 0); w32(&a, MAX - 1);
    const uint32_t data0 = 0x44 + 176 * MAX;
    uint32_t off[NF], at = data0;
    for (int i = 0; i < NF; ++i) { off[i] = at; at += 4 + fsz[i]; }
    /* (bad 7: file 0 at 0x64, its own record's size word: 300, as a file's size word would be) */
    for (int i = 0; i < MAX; ++i) { w32(&a, i < NF ? (bad == 7 && i == 0 ? 0x64u : off[i]) : 0); w32(&a, i < NF ? 0x71000000u + (uint32_t)i : 0); }
    for (int i = 0; i < MAX; ++i) {
        unsigned char nm[64];
        memset(nm, 0, sizeof nm);
        if (i < NF && !(bad == 8 && i == 2)) memcpy(nm, fname[i], strlen(fname[i]));
        w32(&a, i < NF ? fsz[i] + (bad == 6 && i == 1 ? 100u : 0u) : 0); w32(&a, 0); w32(&a, 0xFFFFFFFFu); w32(&a, i < NF ? fdir[i] : 0); w32(&a, 0x5D8CD431u);
        wbytes(&a, nm, 64);
    }
    for (int i = 0; i < MAX; ++i) {
        unsigned char nm[64];
        memset(nm, 0, sizeof nm);
        if (i < ND) memcpy(nm, dname[i], strlen(dname[i]));
        uint32_t par = i < ND ? dpar[i] : 0xFFFFFFFFu;
        if (bad == 4 && i == 2) par = 7;
        if (bad == 5 && i == 0) par = 2;
        w32(&a, 0); w32(&a, 0xFFFFFFFFu); w32(&a, 0xFFFFFFFFu); w32(&a, 0xFFFFFFFFu); w32(&a, par);
        wbytes(&a, nm, 64);
    }
    uint32_t from = 0;
    for (int i = 0; i < NF; ++i) {
        w32(&a, fsz[i] + (bad == 1 && i == 1 ? 1u : 0u) + (bad == 6 && i == 1 ? 100u : 0u));
        wbytes(&a, D + from, fsz[i]);
        from += fsz[i];
    }
    return a;
}

static void case_jadebf(void)
{
    P = vg_plugin_find("JADEBF", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    if (!P) return;
    ptest_buf a = make_jbf(0);
    listed("jadebf", &a, 6);   /* ROOT, ROOT/Sub1, ROOT/Sub1/Sub2 and three files */
    at_range(&a, "ROOT/a.bin", D, 300);
    at_range(&a, "ROOT/Sub1/Sub2/b.wad", D + 300, 1201);
    at_range(&a, "ROOT/Sub1/c.bik", D, 0);
    damage("jadebf", &a, 300);
    free(a.p);
    for (int bad = 1; bad <= 8; ++bad) {
        ptest_buf b = make_jbf(bad);
        CHECK(refused_strictly(&b));
        if (!refused(&b)) fprintf(stderr, "  jadebf: bad %d not refused\n", bad);
        free(b.p);
    }
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(rnd() >> 24);
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t pn = 0;
            unsigned char *pa = ptest_slurp(argv[i], &pn);
            ptest_mem pm;
            vg_reader pr = ptest_reader(&pm, pa, pa ? pn : 0);
            static const char *names[] = { "C2TWT", "ELFGFX", "T17DIR", "JADEBF" };
            P = NULL;
            for (int k = 0; k < 4 && pa && !P; ++k) {
                const vg_plugin *q = vg_plugin_find(names[k], k == 1 ? 2 : 1);
                if (q && q->recognise(&pr)) P = q;
            }
            free(pa);
            if (!P) { fprintf(stderr, "  %s: no plugin of this test takes it\n", argv[i]); CHECK(0); continue; }
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            listing l;
            char err[256] = "";
            int rc = a ? do_list(a, n, &l, err) : VG_ERR;
            uint64_t in = 0;
            if (rc == VG_OK) for (size_t k = 0; k < l.n; ++k) in += l.m[k].size;
            fprintf(stderr, "  %s: %s, %zu members, %llu of %zu bytes in members\n", argv[i], rc == VG_OK ? "listed" : err,
                    rc == VG_OK ? l.n : 0, (unsigned long long)in, n);
            CHECK(rc == VG_OK);
            if (rc == VG_OK) free_listing(&l);
            free(a);
        }
        return PTEST_DONE();
    }
    fprintf(stderr, "T17DIR, ELFGFX 2, C2TWT, JADEBF\n");
    case_t17dir();
    case_elfgfx2();
    case_c2twt();
    case_jadebf();
    return PTEST_DONE();
}
