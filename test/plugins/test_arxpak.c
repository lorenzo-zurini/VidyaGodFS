/* test_arxpak.c - the ARXPAK plugin (src/plugins/arxpak.c): Arx Fatalis .pak archives. Synthetic paks: stored and
 * imploded files (binary and ASCII, 1, 2 and 4 KiB dictionaries; made here by dcl.c's implode), an imploded file whose
 * last bytes PKWARE's DCL left otherwise (kept as its tail), one with junk after its end marker (kept whole), an empty
 * file, two files sharing their bytes; damaged paks and records; then real paks given on the command line.
 * VERSION 2 (arc-implode, 12-29): the same pak without the junk stream decodes with every exact path of version 1 (stored,
 * imploded in both modes and the three dictionary sizes, a tail, a shared piece, an empty imploded file) into a record of
 * layout and parameters only (VGARXPK2, record_kept 0); the junk stream (one implode does not make) refuses the pak,
 * where version 1 keeps it; version 1's record with it, under version 2's magic, is refused by version 2's encoder and
 * record_kept. Real paks run by both versions. */
#include "dcl.h"

#include "ppc.h"

static const char KEY[] = "AVQF3FCKE50GRIAYXJP2AMEYO5QGA0JGIIH2NHBTVOA1VOGGU5H3GSSIARKPRQPQKKYEOIAQG1XRX0J4F5OEAEFI4DD3LL45VJTVOA1VOGGUKE50GRIAYX";
static unsigned char *TEXT, *MIXED, *RAND;
static const size_t TEXT_N = 120000, MIXED_N = 90000, RAND_N = 20000;

static void make_sources(void)
{
    static const char *words[] = { "arx ", "fatalis ", "goblin ", "rune ", "akbaa ", "spell ", "arkane ", "\r\n" };
    TEXT = malloc(TEXT_N); MIXED = malloc(MIXED_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = (unsigned char)(i % 5 ? 'a' + rnd() % 4 : rnd());
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

static void imploded(ptest_buf *o, const unsigned char *d, size_t n, unsigned type, unsigned dsize)
{
    dcl *w = dcl_new();
    unsigned char *s = malloc(n + n / 2 + 64);
    size_t len;
    dcl_implode(w, d, n, type, dsize == 1024 ? 4 : dsize == 2048 ? 5 : 6, s, n + n / 2 + 64, &len);
    ptest_buf_write(o, s, len);
    free(s);
    dcl_free(w);
}

enum { M_STORED, M_IMP, M_IMP_TAIL, M_IMP_JUNK, M_SHARE };
typedef struct afile { const char *dir, *name; const unsigned char *d; size_t n; int mode; unsigned type, dsize; } afile;

static ptest_buf make_pak(const afile *f, int nf)
{
    ptest_buf a = { 0 }, fat = { 0 };
    uint32_t off[16], cs[16];
    w32(&a, 0);
    for (int i = 0; i < nf; ++i) {
        if (f[i].mode == M_SHARE) { off[i] = off[i - 1]; cs[i] = cs[i - 1]; continue; }
        off[i] = f[i].n || f[i].mode != M_STORED ? (uint32_t)a.n : 0;
        if (f[i].mode == M_STORED) wbytes(&a, f[i].d, f[i].n);
        else {
            ptest_buf s = { 0 };
            imploded(&s, f[i].d, f[i].n, f[i].type, f[i].dsize);
            if (f[i].mode == M_IMP_TAIL) { w8(&s, 0x33); w8(&s, 0x0F); w8(&s, 0xD1); }   /* the DCL's last bytes: some more after the end */
            if (f[i].mode == M_IMP_JUNK) for (int k = 0; k < 40; ++k) w8(&s, (unsigned)k);  /* junk after the end marker */
            wbytes(&a, s.p, s.n);
            free(s.p);
        }
        cs[i] = (uint32_t)(a.n - off[i]);
        if (f[i].mode == M_STORED && !f[i].n) cs[i] = 0;
    }
    /* the FAT: folders in order of first use */
    for (int i = 0; i < nf;) {
        int j = i;
        while (j < nf && strcmp(f[j].dir, f[i].dir) == 0) ++j;
        wbytes(&fat, f[i].dir, strlen(f[i].dir) + 1);
        w32(&fat, (uint32_t)(j - i));
        for (int k = i; k < j; ++k) {
            int imp = f[k].mode != M_STORED && !(f[k].mode == M_SHARE && f[k - 1].mode == M_STORED);
            wbytes(&fat, f[k].name, strlen(f[k].name) + 1);
            w32(&fat, off[k]); w32(&fat, imp ? 1 : 0); w32(&fat, imp ? (uint32_t)f[k].n : 0); w32(&fat, cs[k]);
        }
        i = j;
    }
    p32(a.p, (uint32_t)a.n);
    w32(&a, (uint32_t)fat.n);
    for (size_t i = 0; i < fat.n; ++i) w8(&a, fat.p[i] ^ (unsigned char)KEY[i % (sizeof KEY - 1)]);
    free(fat.p);
    return a;
}

static void case_pak(void)
{
    afile f[] = {
        { "", "readme.txt", TEXT, 3000, M_STORED, 0, 0 },
        { "GRAPH\\levels\\", "level0.dlf", TEXT, TEXT_N, M_IMP, 1, 4096 },
        { "GRAPH\\levels\\", "copy.dlf", TEXT, TEXT_N, M_SHARE, 1, 4096 },
        { "GRAPH\\obj3d\\", "mixed.bin", MIXED, MIXED_N, M_IMP, 0, 1024 },
        { "GRAPH\\obj3d\\", "mixed2.bin", MIXED, 50000, M_IMP, 0, 2048 },
        { "GRAPH\\obj3d\\", "tail.bin", TEXT + 77, 9000, M_IMP_TAIL, 0, 4096 },
        { "GRAPH\\obj3d\\", "junk.bin", RAND, RAND_N, M_IMP_JUNK, 0, 4096 },
        { "SFX\\", "empty.wav", TEXT, 0, M_STORED, 0, 0 },
        { "SFX\\", "nothing.bin", TEXT, 0, M_IMP, 0, 4096 },
        { "SFX\\", "noise.wav", RAND, RAND_N, M_STORED, 0, 0 },
    };
    int nf = 10;
    ptest_buf a = make_pak(f, nf);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("pak", a.p, a.n, &c, &rec, 80, stats));
    if (!strstr(stats, "2 stored, 5 imploded made again (3 tail bytes kept), 1 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < nf; ++i) {
        char p[256];
        snprintf(p, sizeof p, "%s%s", f[i].dir, f[i].name);
        for (char *q = p; *q; ++q) if (*q == '\\') *q = '/';
        check_member(&l, &c, p, f[i].d, f[i].n);
    }
    /* the record keeps the FAT and the junk stream whole, little else */
    CHECK(rec.n < 2000 + RAND_N * 6 / 5 + 200);   /* the junk stream: random bytes imploded grow by about an eighth */
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("pak", a.p, a.n, 200);
    fuzz_record("pak", a.p, a.n, 300);
    /* an imploded file that explodes to fewer bytes than it states: refused */
    {
        ptest_buf x = make_pak(f + 3, 1);
        size_t fo = g32(x.p);
        unsigned char *fat = x.p + fo + 4;
        size_t at = strlen("GRAPH\\obj3d\\") + 1 + 4 + strlen("mixed.bin") + 1 + 8;   /* its decoded size */
        for (int k = 0; k < 4; ++k) fat[at + k] ^= (unsigned char)KEY[(at + k) % (sizeof KEY - 1)];
        p32(fat + at, (uint32_t)MIXED_N + 1);
        for (int k = 0; k < 4; ++k) fat[at + k] ^= (unsigned char)KEY[(at + k) % (sizeof KEY - 1)];
        ptest_buf c2, r2;
        CHECK(do_decode(x.p, x.n, &c2, &r2, err) == VG_ERR && strstr(err, "explode"));
        free(c2.p); free(r2.p);
        /* a FAT past the end: not recognised, refused */
        p32(x.p, (uint32_t)x.n);
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR);
        free_listing(&l);
        free(x.p);
    }
    /* two files overlapping: refused */
    {
        ptest_buf x = make_pak(f, 2);
        size_t fo = g32(x.p);
        unsigned char *fat = x.p + fo + 4;
        size_t at = 1 + 4 + strlen("readme.txt") + 1;    /* readme's offset */
        for (int k = 0; k < 4; ++k) fat[at + k] ^= (unsigned char)KEY[(at + k) % (sizeof KEY - 1)];
        p32(fat + at, 6);
        for (int k = 0; k < 4; ++k) fat[at + k] ^= (unsigned char)KEY[(at + k) % (sizeof KEY - 1)];
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "overlaps"));
        free_listing(&l);
        free(x.p);
    }
    free(a.p);
}

static uint64_t kept(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}

static void case_v2(void)
{
    const vg_plugin *P1 = P, *P2 = vg_plugin_find("ARXPAK", 2);
    CHECK(P2 != NULL && P2->record_kept != NULL);
    if (!P2) return;
    afile f[] = {
        { "", "readme.txt", TEXT, 3000, M_STORED, 0, 0 },
        { "GRAPH\\levels\\", "level0.dlf", TEXT, TEXT_N, M_IMP, 1, 4096 },
        { "GRAPH\\levels\\", "copy.dlf", TEXT, TEXT_N, M_SHARE, 1, 4096 },
        { "GRAPH\\obj3d\\", "mixed.bin", MIXED, MIXED_N, M_IMP, 0, 1024 },
        { "GRAPH\\obj3d\\", "mixed2.bin", MIXED, 50000, M_IMP, 0, 2048 },
        { "GRAPH\\obj3d\\", "tail.bin", TEXT + 77, 9000, M_IMP_TAIL, 0, 4096 },
        { "SFX\\", "empty.wav", TEXT, 0, M_STORED, 0, 0 },
        { "SFX\\", "nothing.bin", TEXT, 0, M_IMP, 0, 4096 },
        { "SFX\\", "noise.wav", RAND, RAND_N, M_STORED, 0, 0 },
        { "SFX\\", "junk.bin", RAND, RAND_N, M_IMP_JUNK, 0, 4096 },
    };
    P = P2;
    ptest_buf a = make_pak(f, 9);
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    char stats[256] = "";
    if (round_trip("pak v2", a.p, a.n, &c, &rec, 80, stats)) {
        if (!strstr(stats, "2 stored, 5 imploded made again (3 tail bytes kept), 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        for (int i = 0; i < 9; ++i) {
            char p[256];
            snprintf(p, sizeof p, "%s%s", f[i].dir, f[i].name);
            for (char *q = p; *q; ++q) if (*q == '\\') *q = '/';
            check_member(&l, &c, p, f[i].d, f[i].n);
        }
        CHECK(rec.n >= 64 && memcmp(rec.p + rec.n - 64, "VGARXPK2", 8) == 0 && kept(P2, &rec) == 0);
        free(c.p); free(rec.p);
    } else CHECK(0);
    free_listing(&l);
    free(a.p);
    /* the junk stream: version 2 refuses, version 1 keeps it */
    a = make_pak(f, 10);
    {
        ptest_buf c2, r2;
        CHECK(do_decode(a.p, a.n, &c2, &r2, err) == VG_ERR && strstr(err, "plugin gap"));
        free(c2.p); free(r2.p);
    }
    P = P1;
    if (round_trip("pak v1 keeps", a.p, a.n, &c, &rec, 10, stats)) {
        CHECK(kept(P1, &rec) >= RAND_N);
        memcpy(rec.p + rec.n - 64, "VGARXPK2", 8);
        CHECK(kept(P2, &rec) == UINT64_MAX);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL && strstr(err, "kept segment"));
        if (e) P2->encoder_close(e);
        free(c.p); free(rec.p);
    } else CHECK(0);
    free(a.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ARXPAK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    fprintf(stderr, "Arx Fatalis paks\n");
    case_pak();
    fprintf(stderr, "version 2\n");
    case_v2();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    P = vg_plugin_find("ARXPAK", 2);
    for (int i = 1; i < argc && P; ++i) real_file(argv[i], NULL);
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
