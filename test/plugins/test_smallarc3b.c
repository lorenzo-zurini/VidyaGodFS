/* test_smallarc3b.c - the arc-small3-b listed-only plugins of src/plugins/smallarc.c: DESCHOG, MJZ, NHPACK and LHSAD. Synthetic
 * files of each: members at their ranges (names, sizes, bytes), and what each must refuse (a stated size not the file's,
 * another version, entries of another size, overlapping files, a file inside the table, a name without its NULs, damage
 * anywhere: list refuses or lists ranges inside the file, never crashes). Then real files given on the command line,
 * each to the plugin that recognises it (read through a file, never whole). */
#include <zlib.h>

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
    CHECK(rc == VG_OK && l.order_ok && l.n == want_n);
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
    memset(&l, 0, sizeof l);   /* (do_list does not run when recognise says yes) */
    char err[256];
    int no = !P->recognise(&r) && do_list(a->p, a->n, &l, err) == VG_ERR;
    free_listing(&l);
    return no;
}

/* damage: every listing that still succeeds keeps its ranges inside the file */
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

/* ---- DESCHOG ---- */

static void case_deschog(void)
{
    P = vg_plugin_find("DESCHOG", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    ptest_buf a = { 0 };
    wbytes(&a, "DHF", 3);
    static const char *const nm[3] = { "descent.txb", "earth.bbm", "level01.rdl" };
    const size_t sz[3] = { 1500, 0, 7000 };
    for (int i = 0; i < 3; ++i) {
        unsigned char f[13];
        memset(f, 0x16, 13);   /* (what follows a name's NUL: kept) */
        memcpy(f, nm[i], strlen(nm[i]) + 1);
        wbytes(&a, f, 13); w32(&a, (uint32_t)sz[i]); wbytes(&a, D + 100 * i, sz[i]);
    }
    listed("hog", &a, 3);
    at_range(&a, "level01.rdl", D + 200, 7000);
    at_range(&a, "earth.bbm", D, 0);
    damage("hog", &a, 300);
    w8(&a, 0);                                        /* (a byte after the last file) */
    CHECK(refused(&a));
    a.n--;
    a.p[3 + 2] = 0x07;                                /* (a control byte in a name) */
    CHECK(refused(&a));
    a.p[3 + 2] = 's';
    memset(a.p + 3, 'x', 13);                         /* (a name without its NUL) */
    CHECK(refused(&a));
    free(a.p);
}

/* ---- MJZ ---- */

static void case_mjz(void)
{
    P = vg_plugin_find("MJZ", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    ptest_buf a = { 0 };
    wbytes(&a, "MJZ0", 4); w32(&a, 0); w32(&a, 3); w32(&a, 39014);
    const uint32_t te = 16 + 3 * 144;
    struct { const char *n; uint32_t kind, at, sz; } e[3] = { { "data/bitmaps", 1, 0, 0 }, { "data/bitmaps/a.tga", 0, te, 900 }, { "data/fonts/b.fnt", 0, te + 900, 300 } };
    for (int i = 0; i < 3; ++i) {
        unsigned char f[128] = { 0 };
        memcpy(f, e[i].n, strlen(e[i].n));
        wbytes(&a, f, 128); w32(&a, e[i].kind); w32(&a, e[i].at); w32(&a, e[i].sz); w32(&a, e[i].sz);
    }
    wbytes(&a, D, 1200);
    listed("mjz", &a, 5);   /* (two files and the folders data, data/bitmaps, data/fonts) */
    at_range(&a, "data/fonts/b.fnt", D + 900, 300);
    damage("mjz", &a, 300);
    p32(a.p + 16 + 144 + 140, 901);                   /* (the two sizes differ: compressed, not read here) */
    CHECK(refused(&a));
    p32(a.p + 16 + 144 + 140, 900);
    p32(a.p + 16 + 144 + 128, 2);                     /* (another kind, on a file) */
    CHECK(refused(&a));
    p32(a.p + 16 + 144 + 128, 0);
    p32(a.p + 16 + 144 + 132, 16);                    /* (a file inside the table) */
    CHECK(refused(&a));
    free(a.p);
}

/* ---- NHPACK ---- */

static void case_nhpack(void)
{
    P = vg_plugin_find("NHPACK", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    ptest_buf a = { 0 };
    wbytes(&a, "NovaHackPack", 12); w32(&a, 0); wbytes(&a, "LumpDataBegin", 13);
    wbytes(&a, D, 3000);
    wbytes(&a, "LumpDataEnd", 11);
    p32(a.p + 12, (uint32_t)a.n);
    wbytes(&a, "DictionaryBegin", 15); w32(&a, 2);
    static const char *const nm[2] = { "data/AnimDefs.txt", "data/effects/aether_01.effect" };
    const uint32_t at[2] = { 29, 29 + 1000 }, sz[2] = { 1000, 2000 };
    for (int i = 0; i < 2; ++i) { w16(&a, (unsigned)strlen(nm[i])); wbytes(&a, nm[i], strlen(nm[i])); w32(&a, at[i]); w32(&a, sz[i]); }
    wbytes(&a, "DictionaryEnd", 13);
    listed("nhp", &a, 4);   /* (two files, and the folders data, data/effects) */
    at_range(&a, "data/effects/aether_01.effect", D + 1000, 2000);
    damage("nhp", &a, 300);
    const size_t le = g32(a.p + 12) - 11;            /* (no "LumpDataEnd") */
    a.p[le] = 'l';
    CHECK(refused(&a));
    a.p[le] = 'L';
    a.p[a.n - 1] = 'x';                               /* (no "DictionaryEnd") */
    CHECK(refused(&a));
    a.p[a.n - 1] = 'd';
    p32(a.p + 12, g32(a.p + 12) + 1);                 /* (the dictionary not where the header says) */
    CHECK(refused(&a));
    p32(a.p + 12, g32(a.p + 12) - 1);
    const size_t e1 = a.n - 13 - 8;                   /* (the last file past the lump data) */
    p32(a.p + e1 + 4, 2001);
    CHECK(refused(&a));
    p32(a.p + e1 + 4, 2000);
    listed("nhp again", &a, 4);
    free(a.p);
}

/* ---- LHSAD ---- */

static void seg(ptest_buf *a, const char *name, const void *d, size_t n)
{
    char nm[32] = { 0 };
    memcpy(nm, name, strlen(name));
    wbytes(a, nm, 32); w32(a, (uint32_t)n); wbytes(a, d, n);
}

static void case_lhsad(void)
{
    P = vg_plugin_find("LHSAD", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    ptest_buf w = { 0 }, t = { 0 };
    const size_t s1 = 900, s2 = 1300;
    wbytes(&w, "RIFF", 4); w32(&w, (uint32_t)s1 - 8); wbytes(&w, D, s1 - 8);
    wbytes(&w, "RIFF", 4); w32(&w, (uint32_t)s2 - 8); wbytes(&w, D + 50, s2 - 8);
    w32(&t, 2);
    static const char *const path[2] = { "S:\\Black and White\\Dialogue\\HELP_A.wav", "" };
    for (int i = 0; i < 2; ++i) {
        unsigned char e[640] = { 0 };
        memcpy(e, path[i], strlen(path[i]));
        p32(e + 256 + 4, (uint32_t)i + 1); p32(e + 256 + 8, (uint32_t)i + 1);
        p32(e + 256 + 12, (uint32_t)(i ? s2 : s1)); p32(e + 256 + 16, (uint32_t)(i ? s1 : 0));
        wbytes(&t, e, 640);
    }
    ptest_buf a = { 0 };
    wbytes(&a, "LiOnHeAd", 8);
    seg(&a, "LHFileSegmentBankInfo", D, 532);
    const size_t wd = a.n + 36;
    seg(&a, "LHAudioWaveData", w.p, w.n);
    seg(&a, "LHAudioBankSampleTable", t.p, t.n);
    seg(&a, "LHAudioListViewText", D, 77);
    listed("sad", &a, 4);   /* (the two sounds and the folders Black and White, its Dialogue) */
    at_range(&a, "Black and White/Dialogue/HELP_A.wav", w.p, s1);
    at_range(&a, "0001.wav", w.p + s1, s2);
    (void)wd;
    damage("sad", &a, 300);
    w8(&a, 0);                                        /* (a byte after the last segment) */
    CHECK(refused(&a));
    a.n--;
    const size_t tab = 8 + 36 + 532 + 36 + w.n + 36;  /* (a sound past the wave data) */
    p32(a.p + tab + 4 + 640 + 256 + 12, (uint32_t)s2 + 1);
    CHECK(refused(&a));
    p32(a.p + tab + 4 + 640 + 256 + 12, (uint32_t)s2);
    p32(a.p + tab, 3);                                /* (a count the table's size does not hold) */
    CHECK(refused(&a));
    p32(a.p + tab, 1);                                /* (a count of fewer entries than the table holds) */
    CHECK(refused(&a));
    p32(a.p + tab, 2);
    listed("sad again", &a, 4);
    {   /* a last segment stating more bytes than the file holds */
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        char nm[32] = "LHAudioWaveNumTable";
        wbytes(&b, nm, 32); w32(&b, 1000); wbytes(&b, D, 10);
        CHECK(refused(&b));
        free(b.p);
    }
    free(a.p); free(w.p); free(t.p);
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
    fprintf(stderr, "DESCHOG\n"); case_deschog();
    fprintf(stderr, "MJZ\n"); case_mjz();
    fprintf(stderr, "NHPACK\n"); case_nhpack();
    fprintf(stderr, "LHSAD\n"); case_lhsad();
    static const char *const names[] = { "DESCHOG", "MJZ", "NHPACK", "LHSAD" };
    const size_t nn = sizeof names / sizeof names[0];
    for (int i = 1; i < argc; ++i) {
        fsrc fs = { fopen(argv[i], "rb") };
        if (!fs.f) { CHECK(0); fprintf(stderr, "  %s: cannot open\n", argv[i]); continue; }
        fseeko(fs.f, 0, SEEK_END);
        vg_reader r = { &fs, (uint64_t)ftello(fs.f), f_read };
        P = NULL;
        for (size_t k = 0; k < nn && !P; ++k) {
            const vg_plugin *q = vg_plugin_find(names[k], 1);
            if (q && q->recognise(&r)) P = q;
        }
        if (!P) { CHECK(0); fprintf(stderr, "  %s: no plugin of these recognises it\n", argv[i]); fclose(fs.f); continue; }
        uint64_t s[4] = { 0, 0, 0, r.size };
        char err[256] = "";
        int rc = P->list(&r, count_extents, s, err, sizeof err);
        CHECK(rc == VG_OK && s[2] == 0);
        fprintf(stderr, "  %s: %s, %llu members, %llu of %llu bytes%s%s\n", argv[i], P->name, (unsigned long long)s[0],
                (unsigned long long)s[1], (unsigned long long)r.size, rc == VG_OK ? "" : ": ", rc == VG_OK ? "" : err);
        fclose(fs.f);
    }
    return PTEST_DONE();
}
