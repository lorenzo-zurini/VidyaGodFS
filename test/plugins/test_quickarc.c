/* test_quickarc.c - the arc-quick6 listed-only plugins of src/plugins/quickarc.c: RCTCSS, IL2CPPRES and LHSAD 2.
 * Synthetic files of each: members at their ranges (names, sizes, bytes), what each must refuse (a first offset not the
 * table's end, a format that is not PCM or whose sizes disagree, too many bytes between sounds or after the last; a
 * header not filled exactly, an empty name, resources not reaching the end exactly; a table of neither entry size, a
 * sound past the wave data), and damage anywhere (list refuses or lists ranges inside the file, never crashes). LHSAD 2
 * lists a Black & White .sad exactly as LHSAD 1 does. Then real files given on the command line, each to the plugin
 * that recognises it (read through a file, never whole). */
#include "ppc.h"

static unsigned char D[300000];

static int refused(ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    listing l;
    char err[256];
    int rc = do_list(a->p, a->n, &l, err);
    free_listing(&l);
    return !P->recognise(&r) && rc == VG_ERR;
}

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

/* a member's bytes are the container's bytes at its range */
static void at_range(ptest_buf *a, const char *path, const unsigned char *want, size_t n)
{
    listing l;
    char err[256];
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK);
    const lmember *m = find_member(&l, path);
    CHECK(m && m->kind == VG_FILE && m->where == VG_IN_CONTAINER && m->size == n && m->at + n <= a->n && memcmp(a->p + m->at, want, n) == 0);
    if (!m) fprintf(stderr, "  no member %s\n", path);
    free_listing(&l);
}

static void damage(const char *label, ptest_buf *a, int rounds)
{
    int still = 0;
    listing l;
    char err[256];
    for (int k = 0; k < rounds; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a->p, a->n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 3; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].size == 0 || (l.m[i].at <= b.n && l.m[i].size <= b.n - l.m[i].at));
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  %s: %d of %d damaged files still listed\n", label, still, rounds);
}

/* ---- RCTCSS ---- */

/* a sound's 22-byte head: its size and a PCM WAVEFORMATEX */
static void css_head(ptest_buf *a, uint32_t s, unsigned ch, unsigned rate, unsigned bits)
{
    w32(a, s);
    w16(a, 1); w16(a, ch); w32(a, rate); w32(a, rate * ch * bits / 8); w16(a, ch * bits / 8); w16(a, bits); w16(a, 0);
}

static void case_rctcss(void)
{
    P = vg_plugin_find("RCTCSS", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    if (!P) return;
    static const uint32_t sz[3] = { 1000, 2002, 4000 };
    static const unsigned gap[3] = { 6, 4, 6 };
    ptest_buf a = { 0 };
    w32(&a, 3);
    const size_t t = a.n;
    for (int i = 0; i < 3; ++i) w32(&a, 0);
    size_t from = 0;
    for (int i = 0; i < 3; ++i) {
        p32(a.p + t + 4 * i, (uint32_t)a.n);
        css_head(&a, sz[i], i == 2 ? 2 : 1, 22050, 16);
        wbytes(&a, D + from, sz[i]);
        from += sz[i];
        for (unsigned k = 0; k < gap[i]; ++k) w8(&a, 0);
    }
    listed("css", &a, 3);
    at_range(&a, "00.pcm", D, 1000);
    at_range(&a, "01.pcm", D + 1000, 2002);
    at_range(&a, "02.pcm", D + 3002, 4000);
    damage("css", &a, 300);
    const size_t s1 = t + 12 + 22 + 1000 + 6;   /* (the second sound) */
    struct { size_t at; uint32_t v; int w16; } bad[] = {
        { t, (uint32_t)(t + 12 + 4), 0 },     /* the first offset not the table's end */
        { s1 + 4, 2, 1 },                     /* format 2 (ADPCM), not PCM */
        { s1 + 16, 4, 1 },                    /* a block align of 4 for one channel of 16 bits */
        { s1 + 12, 44101, 0 },                /* bytes a second not rate x align */
        { s1 + 20, 22, 1 },                   /* an extra size */
        { s1, 2003, 0 },                      /* a size not a whole number of blocks */
        { s1, 2010, 0 },                      /* a sound running into the next one */
        { t + 4, (uint32_t)(s1 + 8), 0 },     /* the second sound 8 bytes after the first's end */
        { 0, 4, 0 },                          /* a count the table does not hold */
        { 0, 0, 0 },                          /* no sounds */
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; ++k) {
        unsigned char keep[4];
        memcpy(keep, a.p + bad[k].at, 4);
        if (bad[k].w16) { a.p[bad[k].at] = (unsigned char)bad[k].v; a.p[bad[k].at + 1] = (unsigned char)(bad[k].v >> 8); }
        else p32(a.p + bad[k].at, bad[k].v);
        CHECK(refused(&a));
        if (!refused(&a)) fprintf(stderr, "  bad %zu listed\n", k);
        memcpy(a.p + bad[k].at, keep, 4);
    }
    listed("css again", &a, 3);
    for (int k = 0; k < 2; ++k) w8(&a, 0);   /* 8 bytes after the last sound */
    CHECK(refused(&a));
    a.n -= 2;
    a.n -= 6;                                 /* the last sound ending at the end */
    listed("css with no tail", &a, 3);
    free(a.p);
    {   /* 4 bytes between the table and the first sound (the first offset pointing past them): refused; 7 bytes
         * between two sounds: listed; 8: refused */
        for (int k = 0; k < 3; ++k) {
            ptest_buf b = { 0 };
            w32(&b, 2); w32(&b, 0); w32(&b, 0);
            if (k == 0) w32(&b, 0);
            p32(b.p + 4, (uint32_t)b.n);
            css_head(&b, 100, 1, 22050, 16); wbytes(&b, D, 100);
            for (int g = 0; g < (k == 2 ? 8 : 7); ++g) w8(&b, 0);
            p32(b.p + 8, (uint32_t)b.n);
            css_head(&b, 200, 1, 22050, 16); wbytes(&b, D + 100, 200);
            if (k == 1) listed("css with 7 bytes between", &b, 2);
            else CHECK(refused(&b));
            free(b.p);
        }
    }
}

/* ---- IL2CPPRES ---- */

/* bad: 1 the header size 1 more, 2 the count 1 more, 3 a name of 0 bytes, 4 the last resource 1 byte longer, 5 a byte
 * after the last resource, 6 a count of 0 */
static ptest_buf make_res(int bad)
{
    static const char *const names[3] = { "go-previous.png", "System.Windows.Forms/odd name", "FxResources.SR.resources" };
    static const uint32_t sz[3] = { 655, 0, 1757 };
    ptest_buf h = { 0 };
    w32(&h, bad == 6 ? 0u : bad == 2 ? 4u : 3u);
    for (int i = 0; i < 3; ++i) {
        w32(&h, sz[i] + (bad == 4 && i == 2));
        const uint32_t nl = bad == 3 && i == 1 ? 0 : (uint32_t)strlen(names[i]);
        w32(&h, nl);
        wbytes(&h, names[i], nl);
    }
    ptest_buf a = { 0 };
    w32(&a, (uint32_t)h.n + (bad == 1));
    wbytes(&a, h.p, h.n);
    if (bad == 1) w8(&a, 0);
    size_t from = 0;
    for (int i = 0; i < 3; ++i) { wbytes(&a, D + from, sz[i]); from += sz[i]; }
    if (bad == 5) w8(&a, 0);
    free(h.p);
    return a;
}

static void case_il2cppres(void)
{
    P = vg_plugin_find("IL2CPPRES", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    if (!P) return;
    ptest_buf a = make_res(0);
    listed("res", &a, 3);
    at_range(&a, "go-previous.png", D, 655);
    at_range(&a, "System.Windows.Forms%2Fodd name", D + 655, 0);
    at_range(&a, "FxResources.SR.resources", D + 655, 1757);
    damage("res", &a, 300);
    free(a.p);
    for (int bad = 1; bad <= 6; ++bad) {
        ptest_buf b = make_res(bad);
        CHECK(refused(&b));
        if (!refused(&b)) fprintf(stderr, "  bad %d listed\n", bad);
        free(b.p);
    }
}

/* ---- LHSAD 2 ---- */

static void seg(ptest_buf *a, const char *name, const void *d, size_t n)
{
    char nm[32] = { 0 };
    memcpy(nm, name, strlen(name));
    wbytes(a, nm, 32); w32(a, (uint32_t)n); wbytes(a, d, n);
}

/* a bank of two sounds: esz 640 (Black & White) or 652 (Black & White 2: five entries, one an empty slot, one with no
 * path naming the first sound, one repeating the first entry); *tab: where the sample table starts */
static ptest_buf make_bank(size_t esz, ptest_buf *w, size_t *tab)
{
    const size_t s1 = 900, s2 = 1300;
    memset(w, 0, sizeof *w);
    wbytes(w, "RIFF", 4); w32(w, (uint32_t)s1 - 8); wbytes(w, D, s1 - 8);
    wbytes(w, "RIFF", 4); w32(w, (uint32_t)s2 - 8); wbytes(w, D + 50, s2 - 8);
    ptest_buf t = { 0 };
    const int n = esz == 640 ? 2 : 5;
    if (esz == 640) w32(&t, 2);
    else { w16(&t, (unsigned)n); w16(&t, 7); }
    static const char *const p640[2] = { "S:\\Black and White\\Dialogue\\HELP_A.wav", "" };
    static const char *const p652[5] = { "V:\\English\\22\\Spooky\\VOICE_1.wav", "", "K:\\WORK\\sfx\\Rain.wav", "", "V:\\English\\22\\Spooky\\VOICE_1.wav" };
    static const int which[5] = { 0, -1, 1, 0, 0 };   /* (entry 3: no path, the first sound; entry 4: entry 0 again) */
    for (int i = 0; i < n; ++i) {
        unsigned char e[652] = { 0 };
        const char *path = esz == 640 ? p640[i] : p652[i];
        const int s = esz == 640 ? i : which[i];
        memcpy(e, path, strlen(path));
        p32(e + 256 + 4, (uint32_t)i + 1); p32(e + 256 + 8, (uint32_t)i + 1);
        if (s >= 0) { p32(e + 256 + 12, (uint32_t)(s ? s2 : s1)); p32(e + 256 + 16, (uint32_t)(s ? s1 : 0)); }
        p32(e + 256 + 36, 0x10001); p32(e + 256 + 40, 22050);
        wbytes(&t, e, esz);
    }
    ptest_buf a = { 0 };
    wbytes(&a, "LiOnHeAd", 8);
    if (esz == 652) seg(&a, "LHAudioBankMetaData", D + 9, 44);
    seg(&a, "LHFileSegmentBankInfo", D, 520);
    seg(&a, "LHAudioWaveData", w->p, w->n);
    *tab = a.n + 36;
    seg(&a, "LHAudioBankSampleTable", t.p, t.n);
    seg(&a, esz == 640 ? "LHAudioListViewText" : "LHAudioBankCriteiaInfo", D, 24);
    free(t.p);
    return a;
}

/* both versions list a .sad the same: the same members at the same ranges */
static void same_as_v1(ptest_buf *a)
{
    const vg_plugin *v1 = vg_plugin_find("LHSAD", 1), *v2 = P;
    listing l1, l2;
    char err[256];
    P = v1;
    int r1 = do_list(a->p, a->n, &l1, err);
    P = v2;
    int r2 = do_list(a->p, a->n, &l2, err);
    CHECK(r1 == VG_OK && r2 == VG_OK && l1.n == l2.n);
    for (size_t i = 0; i < l1.n && i < l2.n; ++i)
        CHECK(strcmp(l1.m[i].path, l2.m[i].path) == 0 && l1.m[i].at == l2.m[i].at && l1.m[i].size == l2.m[i].size && l1.m[i].kind == l2.m[i].kind);
    free_listing(&l1);
    free_listing(&l2);
}

static void case_lhsad2(void)
{
    P = vg_plugin_find("LHSAD", 2);
    CHECK(P && !P->decode && P->nsides == 0);
    if (!P) return;
    size_t tab;
    ptest_buf w;
    /* Black & White: as version 1 */
    ptest_buf a = make_bank(640, &w, &tab);
    listed("sad", &a, 4);
    at_range(&a, "Black and White/Dialogue/HELP_A.wav", w.p, 900);
    at_range(&a, "0001.wav", w.p + 900, 1300);
    same_as_v1(&a);
    free(a.p); free(w.p);
    /* Black & White 2 */
    a = make_bank(652, &w, &tab);
    {   /* (version 1 does not take it) */
        const vg_plugin *v2 = P;
        P = vg_plugin_find("LHSAD", 1);
        CHECK(P && refused(&a));
        P = v2;
    }
    listed("lug", &a, 8);   /* VOICE_1.wav, Rain.wav, 0003.wav and the folders English, English/22, English/22/Spooky, WORK, WORK/sfx */
    at_range(&a, "English/22/Spooky/VOICE_1.wav", w.p, 900);
    at_range(&a, "WORK/sfx/Rain.wav", w.p + 900, 1300);
    at_range(&a, "0003.wav", w.p, 900);
    damage("lug", &a, 300);
    p32(a.p + tab + 4 + 652 * 2 + 256 + 12, 1301);   /* a sound past the wave data */
    CHECK(refused(&a));
    p32(a.p + tab + 4 + 652 * 2 + 256 + 12, 1300);
    a.p[tab] = 6;                                    /* a count the table's size does not hold */
    CHECK(refused(&a));
    a.p[tab] = 4;
    CHECK(refused(&a));
    a.p[tab] = 5;
    a.p[tab + 4 + 652 * 4 + 23] = 'X';               /* the repeated entry under another path: a member at the same range */
    listed("lug with another path", &a, 9);
    at_range(&a, "English/22/Spooky/VOXCE_1.wav", w.p, 900);
    a.p[tab + 4 + 652 * 4 + 23] = 'I';
    p32(a.p + tab + 4 + 652 * 4 + 256 + 12, 892);    /* ... or with another size */
    listed("lug with another size", &a, 9);
    at_range(&a, "English/22/Spooky/VOICE_1.wav~2", w.p, 892);
    p32(a.p + tab + 4 + 652 * 4 + 256 + 12, 900);
    a.p[tab + 4 + 652] = 'x';                        /* the empty slot given a path: a member of no bytes */
    listed("lug with a named empty slot", &a, 9);
    a.p[tab + 4 + 652] = 0;
    memset(a.p + tab + 4, 'y', 256);                 /* a path with no NUL */
    CHECK(refused(&a));
    free(a.p); free(w.p);
    {   /* a bank with no sounds (Beach.lug): listed, no members */
        ptest_buf b = { 0 };
        unsigned char zero[4] = { 0 };
        wbytes(&b, "LiOnHeAd", 8);
        seg(&b, "LHFileSegmentBankInfo", D, 520);
        seg(&b, "LHAudioWaveData", D, 0);
        seg(&b, "LHAudioBankSampleTable", zero, 4);
        listed("empty lug", &b, 0);
        free(b.p);
    }
}

/* ---- real files: read through a FILE, never whole ------------------------------------------------------------------ */

typedef struct fsrc { FILE *f; } fsrc;
static int f_read(void *c, uint64_t at, void *b, size_t n)
{
    FILE *f = ((fsrc *)c)->f;
    if (fseeko(f, (off_t)at, SEEK_SET)) return VG_ERR;
    return fread(b, 1, n, f) == n ? VG_OK : VG_ERR;
}

static int count_extents(void *user, const vg_member *m)
{
    uint64_t *s = user;
    if (m->kind == VG_FILE) { s[0]++; s[1] += m->size; }
    for (size_t i = 0; i < m->nextents; ++i) if (m->extents[i].at > s[3] || m->extents[i].n > s[3] - m->extents[i].at) s[2]++;
    return VG_OK;
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    if (argc == 1) {
        fprintf(stderr, "RCTCSS\n"); case_rctcss();
        fprintf(stderr, "IL2CPPRES\n"); case_il2cppres();
        fprintf(stderr, "LHSAD 2\n"); case_lhsad2();
    }
    static const char *const names[] = { "RCTCSS", "IL2CPPRES", "LHSAD" };
    static const uint32_t versions[] = { 1, 1, 2 };
    const size_t nn = sizeof names / sizeof names[0];
    uint64_t tot[3] = { 0, 0, 0 };
    for (int i = 1; i < argc; ++i) {
        fsrc fs = { fopen(argv[i], "rb") };
        if (!fs.f) { CHECK(0); fprintf(stderr, "  %s: cannot open\n", argv[i]); continue; }
        fseeko(fs.f, 0, SEEK_END);
        vg_reader r = { &fs, (uint64_t)ftello(fs.f), f_read };
        P = NULL;
        for (size_t k = 0; k < nn && !P; ++k) {
            const vg_plugin *q = vg_plugin_find(names[k], versions[k]);
            if (q && q->recognise(&r)) P = q;
        }
        if (!P) { CHECK(0); fprintf(stderr, "  %s: no plugin of these recognises it\n", argv[i]); fclose(fs.f); continue; }
        uint64_t s[4] = { 0, 0, 0, r.size };
        char err[256] = "";
        int rc = P->list(&r, count_extents, s, err, sizeof err);
        CHECK(rc == VG_OK && s[2] == 0);
        fprintf(stderr, "  %s: %s %u, %llu members, %llu of %llu bytes%s%s\n", argv[i], P->name, P->version, (unsigned long long)s[0],
                (unsigned long long)s[1], (unsigned long long)r.size, rc == VG_OK ? "" : ": ", rc == VG_OK ? "" : err);
        tot[0] += s[0]; tot[1] += s[1]; tot[2] += r.size;
        fclose(fs.f);
    }
    if (argc > 1) fprintf(stderr, "  all: %llu members, %llu of %llu bytes\n", (unsigned long long)tot[0], (unsigned long long)tot[1], (unsigned long long)tot[2]);
    return PTEST_DONE();
}
