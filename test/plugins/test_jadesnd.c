/* test_jadesnd.c - the JADESND plugin (src/plugins/jadesnd.c): Jade engine sound banks. Synthetic banks: sounds with
 * their samples (a member of two extents: a whole WAV file), a sound whose samples are elsewhere (its header alone), a
 * key met twice, padding; refused: a header that is not RIFF WAVE, samples past the end, a non-zero byte after the
 * samples, a count of 0; damage anywhere (list refuses or lists ranges inside the file). Then real files. */
#include "ppc.h"

static unsigned char D[100000];

/* a bank of n sounds: keys[i], words[i] (0: samples here), sizes[i] of samples; bad: 1 a header "RIFX", 2 the last
 * samples cut short, 3 a non-zero byte after the samples, 4 a count of 0 and zeros only */
static ptest_buf bank(const uint32_t *keys, const uint32_t *words, const uint32_t *sizes, int n, int bad)
{
    ptest_buf a = { 0 };
    if (bad == 4) { w32(&a, 0); for (int i = 0; i < 300; ++i) w8(&a, 0); return a; }   /* a count of 0, zeros */
    w32(&a, (uint32_t)n);
    for (int i = 0; i < n; ++i) { w32(&a, keys[i]); w32(&a, words[i]); }
    for (int i = 0; i < n; ++i) {
        wbytes(&a, bad == 1 && i == 1 ? "RIFX" : "RIFF", 4);
        w32(&a, 4 + 26 + 8 + sizes[i]);
        wbytes(&a, "WAVEfmt ", 8);
        w32(&a, 18);
        w16(&a, 2); w16(&a, 1); w32(&a, 22050); w32(&a, 11155); w16(&a, 512); w16(&a, 4); w16(&a, 0);
        wbytes(&a, "data", 4);
        w32(&a, sizes[i]);
    }
    uint32_t from = 0;
    for (int i = 0; i < n; ++i) if (!words[i]) { wbytes(&a, D + from, sizes[i]); from += sizes[i]; }
    if (bad == 2) a.n -= 3;
    for (int i = 0; i < 300; ++i) w8(&a, 0);
    if (bad == 3) a.p[a.n - 7] = 5;
    if (bad == 2) a.n -= 300;
    return a;
}

static void at_ranges(ptest_buf *a, const char *path, uint64_t size, uint32_t want_nx)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    listing l;
    char err[256];
    CHECK(P->recognise(&r));
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK && l.order_ok);
    const lmember *x = find_member(&l, path);
    CHECK(x && x->size == size && x->nx == want_nx && x->where == VG_IN_CONTAINER);
    if (!x) fprintf(stderr, "  no %s (%zu members)\n", path, l.n);
    free_listing(&l);
}

/* the bytes of a member (its extents one after another), through the plugin's listing */
typedef struct { const char *path; const unsigned char *a; ptest_buf out; int found; } grab_t;
static int grab_fn(void *user, const vg_member *m)
{
    grab_t *g = user;
    if (strcmp(m->path, g->path)) return VG_OK;
    g->found = 1;
    for (size_t i = 0; i < m->nextents; ++i) wbytes(&g->out, g->a + m->extents[i].at, m->extents[i].n);
    return VG_OK;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("JADESND", 1);
    CHECK(P && !P->decode);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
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
    fprintf(stderr, "JADESND\n");
    static const uint32_t keys[5] = { 0x9E003ED2u, 0x260016F2u, 0x87000999u, 0x260016F2u, 0x870008C7u };
    static const uint32_t words[5] = { 0, 0, 8, 0, 0 };
    static const uint32_t sizes[5] = { 3600, 1944, 42620, 0, 2016 };
    ptest_buf a = bank(keys, words, sizes, 5, 0);
    at_ranges(&a, "9E003ED2.wav", 46 + 3600, 2);
    at_ranges(&a, "260016F2.wav", 46 + 1944, 2);
    at_ranges(&a, "260016F2.wav~2", 46, 1);       /* a key met again; no samples */
    at_ranges(&a, "87000999.wavhead", 46, 1);     /* samples elsewhere */
    at_ranges(&a, "870008C7.wav", 46 + 2016, 2);
    {   /* a member is a whole WAV: its header, then its samples (the fourth sound's, after the first two) */
        grab_t g = { "870008C7.wav", a.p, { 0 }, 0 };
        ptest_mem m;
        vg_reader r = ptest_reader(&m, a.p, a.n);
        char err[256];
        CHECK(P->list(&r, grab_fn, &g, err, sizeof err) == VG_OK && g.found);
        CHECK(g.out.n == 46 + 2016 && memcmp(g.out.p, "RIFF", 4) == 0 && g32(g.out.p + 4) == 4 + 26 + 8 + 2016 &&
              memcmp(g.out.p + 46, D + 3600 + 1944, 2016) == 0);
        free(g.out.p);
    }
    /* damage: whatever still lists keeps its ranges inside the file */
    int still = 0;
    for (int k = 0; k < 300; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 4; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        listing l;
        char err[256];
        if (do_list(b.p, b.n, &l, err) == VG_OK) {
            ++still;
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].at <= b.n && l.m[i].size <= b.n);
        }
        free_listing(&l);
        free(b.p);
    }
    fprintf(stderr, "  jadesnd: %d of 300 damaged banks still listed\n", still);
    free(a.p);
    for (int bad = 1; bad <= 4; ++bad) {
        ptest_buf b = bank(keys, words, sizes, 5, bad);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, b.p, b.n);
        listing l;
        memset(&l, 0, sizeof l);
        char err[256];
        CHECK(!P->recognise(&r) && do_list(b.p, b.n, &l, err) == VG_ERR);
        if (P->recognise(&r)) fprintf(stderr, "  bad %d recognised\n", bad);
        free_listing(&l);
        free(b.p);
    }
    return PTEST_DONE();
}
