/* test_smallarc2.c - the arc-small2 listed-only plugins of src/plugins/smallarc.c: BOF4SND, ACBAO, T3CSC and COCXBD. Synthetic files of each:
 * members at their ranges (names, sizes, bytes), an empty slot, and what each must refuse (a sound not where the one
 * before it ends, a sound that is not RIFF WAVE, bytes after the last sound, damage anywhere: list refuses or lists
 * ranges inside the file, never crashes). Then real files given on the command line, each to the plugin that recognises
 * it (read through a file, never whole). */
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

/* a RIFF WAVE file of n bytes (n even, at least 16) into b; its bytes after the header from D + seed */
static void wav(ptest_buf *b, size_t n, size_t seed)
{
    wbytes(b, "RIFF", 4); w32(b, (uint32_t)(n - 8)); wbytes(b, "WAVEfmt ", 8); wbytes(b, D + seed, n - 16);
}

/* ---- BOF4SND ------------------------------------------------------------------------------------------------------ */

static void case_bof4snd(void)
{
    P = vg_plugin_find("BOF4SND", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    /* 32 definitions, 8 bytes, slots: two sounds, an empty slot, a third with a loop point, a terminating empty slot */
    ptest_buf a = { 0 };
    for (int i = 0; i < 32; ++i) { w32(&a, 0x07000206u + 0x2000000u * (unsigned)i); w32(&a, 0x16); w32(&a, 0xAC445404u); w32(&a, 0xAC444504u); w32(&a, 0); w32(&a, 0); }
    w32(&a, 0); w32(&a, 0);
    const uint32_t first = 776 + 5 * 8;
    w32(&a, first); w32(&a, 0xFFFFFFFFu);
    w32(&a, first + 1000); w32(&a, 0xFFFFFFFFu);
    w32(&a, 0); w32(&a, 0);
    w32(&a, first + 1000 + 2400); w32(&a, 0x50F0);
    w32(&a, 0); w32(&a, 0);
    CHECK(a.n == first);
    wav(&a, 1000, 3); wav(&a, 2400, 50); wav(&a, 60, 9);
    listed("bof4snd", &a, 3);
    at_range(&a, "000.wav", a.p + first, 1000);
    at_range(&a, "001.wav", a.p + first + 1000, 2400);
    at_range(&a, "003.wav", a.p + first + 3400, 60);
    damage("bof4snd", &a, 300);
    /* the first slot empty: the table still runs up to the first sound */
    ptest_buf e = { 0 };
    wbytes(&e, a.p, 776); w32(&e, 0); w32(&e, 0); w32(&e, first); w32(&e, 0xFFFFFFFFu); w32(&e, 0); w32(&e, 0); w32(&e, 0); w32(&e, 0); w32(&e, 0); w32(&e, 0);
    wav(&e, 500, 1);
    listed("bof4snd empty first slot", &e, 1);
    at_range(&e, "001.wav", e.p + first, 500);
    free(e.p);
    w8(&a, 0);                                       /* (a byte after the last sound) */
    CHECK(refused(&a));
    a.n--;
    p32(a.p + 776 + 8, first + 1002);                /* (a sound not where the one before it ends) */
    CHECK(refused(&a));
    p32(a.p + 776 + 8, first + 1000);
    a.p[first + 1000 + 8] = 'X';                     /* (not WAVE) */
    CHECK(refused(&a));
    a.p[first + 1000 + 8] = 'W';
    p32(a.p + 776 + 16 + 4, 7);                      /* (an empty slot with a loop point) */
    CHECK(refused(&a));
    p32(a.p + 776 + 16 + 4, 0);
    p32(a.p + 776, first + 4);                       /* (a first sound not a whole pair past the table) */
    CHECK(refused(&a));
    p32(a.p + 776, first);
    listed("bof4snd restored", &a, 3);
    free(a.p);
    /* a member of another kind (an image) is not a sound bank */
    ptest_buf g = { 0 };
    wbytes(&g, D, 5000);
    CHECK(refused(&g));
    free(g.p);
}

/* ---- ACBAO -------------------------------------------------------------------------------------------------------- */

/* an Assassin's Creed sound object: n streams of the given audio sizes (an Ogg page head, or other bytes when raw) */
static void bao(ptest_buf *b, int n, const uint32_t *an, int raw_at)
{
    ptest_buf t = { 0 };
    w32(&t, 0x5D60FF0Bu); w32(&t, 0xD8295DCBu); w32(&t, 0x3650543Bu); w32(&t, 0); w8(&t, 0x0F); w8(&t, 1); w32(&t, (uint32_t)n);
    for (int i = 0; i < n; ++i) {
        w32(&t, (uint32_t)i + 1); w32(&t, an[i] + 40);
        w32(&t, 0x00011B01u); w32(&t, 40); w32(&t, 0xBB); w32(&t, 0x12); w32(&t, 0xFFFFFFFFu); w32(&t, 0); w32(&t, 0x97EC82D1u); w32(&t, 0x01C82C5Eu); w32(&t, 0x30000000u); w32(&t, 0x15F3A950u);
        if (i != raw_at && an[i] >= 4) { wbytes(&t, "OggS", 4); wbytes(&t, D + 100 * (size_t)i, an[i] - 4); }
        else wbytes(&t, D + 7 + 100 * (size_t)i, an[i]);
    }
    w32(b, 0xD8295DCBu); w32(b, (uint32_t)t.n); w32(b, 14); wbytes(b, "BAO_0x3650543b", 14); w8(b, 0);
    wbytes(b, t.p, t.n);
    free(t.p);
}

static void case_acbao(void)
{
    P = vg_plugin_find("ACBAO", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    const uint32_t an[5] = { 24440, 3000, 0, 9000, 12608 };
    ptest_buf a = { 0 };
    bao(&a, 5, an, 3);
    const size_t s0 = 49 + 48;
    listed("acbao", &a, 5);
    at_range(&a, "1.ogg", a.p + s0, 24440);
    at_range(&a, "2.ogg", a.p + s0 + 24440 + 48, 3000);
    at_range(&a, "3.raw", a.p, 0);
    at_range(&a, "4.raw", a.p + s0 + 24440 + 48 + 3000 + 48 + 48, 9000);
    at_range(&a, "5.ogg", a.p + a.n - 12608, 12608);
    damage("acbao", &a, 300);
    ptest_buf one = { 0 };
    bao(&one, 1, an + 1, -1);
    listed("acbao one stream", &one, 1);
    at_range(&one, "1.ogg", one.p + s0, 3000);
    free(one.p);
    w8(&a, 0);                                       /* (a byte after the last stream; the size field says so too) */
    p32(a.p + 4, g32(a.p + 4) + 1);
    CHECK(refused(&a));
    a.n--;
    p32(a.p + 4, g32(a.p + 4) - 1);
    listed("acbao restored", &a, 5);
    p32(a.p + s0 + 24440, 3);                        /* (stream 2 numbered 3) */
    CHECK(refused(&a));
    p32(a.p + s0 + 24440, 2);
    a.p[s0 + 24440 + 8] = 2;                         /* (not a BAO stream header) */
    CHECK(refused(&a));
    a.p[s0 + 24440 + 8] = 1;
    p32(a.p + 49 + 4, 39);                           /* (a stream shorter than its header) */
    CHECK(refused(&a));
    p32(a.p + 49 + 4, 24480);
    p32(a.p + 4, g32(a.p + 4) - 1);                  /* (the size field not the object's) */
    CHECK(refused(&a));
    p32(a.p + 4, g32(a.p + 4) + 1);
    p32(a.p + 31, 0x12345678u);                      /* (the type not repeated) */
    CHECK(refused(&a));
    p32(a.p + 31, 0xD8295DCBu);
    listed("acbao restored again", &a, 5);
    free(a.p);
}

/* ---- T3CSC -------------------------------------------------------------------------------------------------------- */

static uint32_t crc_ogg(const unsigned char *p, size_t n)
{
    uint32_t c = 0;
    for (size_t i = 0; i < n; ++i) { c ^= (uint32_t)p[i] << 24; for (int k = 0; k < 8; ++k) c = c & 0x80000000u ? c << 1 ^ 0x04C11DB7u : c << 1; }
    return c;
}

/* one Ogg page of body n (from D + seed), flags 2 first, 4 last, its CRC right */
static void ogg_page(ptest_buf *b, uint32_t serial, unsigned flags, uint32_t seq, size_t n, size_t seed)
{
    size_t at = b->n, ns = n / 255 + 1;
    wbytes(b, "OggS", 4); w8(b, 0); w8(b, flags); w32(b, seq * 1000); w32(b, 0); w32(b, serial); w32(b, seq); w32(b, 0); w8(b, (unsigned)ns);
    for (size_t i = 0; i < ns; ++i) w8(b, i + 1 < ns ? 255 : (unsigned)(n % 255));
    wbytes(b, D + seed, n);
    p32(b->p + at + 22, crc_ogg(b->p + at, b->n - at));
}

static size_t ogg_file(ptest_buf *b, uint32_t serial, int pages, size_t seed)
{
    size_t at = b->n;
    for (int i = 0; i < pages; ++i) ogg_page(b, serial, (i == 0 ? 2u : 0u) | (i == pages - 1 ? 4u : 0u), (uint32_t)i, 300 + 700 * (size_t)i, seed + 13 * (size_t)i);
    return b->n - at;
}

static size_t lip(ptest_buf *b, const char *name, size_t n)
{
    size_t at = b->n;
    w8(b, 1); w8(b, (unsigned)strlen(name) + 1); wbytes(b, name, strlen(name) + 1);
    for (size_t i = 0; i < n; ++i) w8(b, (unsigned)(i * 7 % 200));   /* (no sound signature in it) */
    return b->n - at;
}

static void case_t3csc(void)
{
    P = vg_plugin_find("T3CSC", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    /* the hard drive file: a schema, a WAV, an Ogg file */
    ptest_buf a = { 0 };
    w16(&a, 13); w16(&a, 5); for (int i = 0; i < 3000; ++i) w8(&a, (unsigned)("+blame minor major "[i % 19]));
    size_t s0 = a.n;
    wav(&a, 2000, 1);
    size_t s1 = a.n, n1 = ogg_file(&a, 0x6C9F, 3, 40);
    listed("t3csc schema", &a, 2);
    at_range(&a, "00000.wav", a.p + s0, 2000);
    at_range(&a, "00001.ogg", a.p + s1, n1);
    damage("t3csc schema", &a, 200);
    w8(&a, 0);                                       /* (a byte after the last sound) */
    CHECK(refused(&a));
    a.n--;
    a.p[s1 + 14] ^= 1;                               /* (the first page's serial not the next ones': its CRC is wrong too) */
    CHECK(refused(&a));
    a.p[s1 + 14] ^= 1;
    a.p[s1 + 5] = 0;                                 /* (no first page flag) */
    CHECK(refused(&a));
    free(a.p);
    /* a DVD file: Ogg files with lip blocks, a WAV after a lip block, an Ogg file without one */
    ptest_buf d = { 0 };
    size_t o0 = ogg_file(&d, 1, 2, 0), l0 = d.n, ln0 = lip(&d, "h3_iarr_gone_pl1", 1358);
    size_t w1 = d.n; wav(&d, 900, 3);
    size_t l1 = d.n, ln1 = lip(&d, "g5_yret1", 40);
    size_t o2 = d.n, on2 = ogg_file(&d, 2, 4, 77);
    size_t o3 = d.n, on3 = ogg_file(&d, 3, 1, 5);
    size_t l3 = d.n, ln3 = lip(&d, "m08c0302", 10);
    listed("t3csc dvd", &d, 7);
    at_range(&d, "00000.ogg", d.p, o0);
    at_range(&d, "00000.lip", d.p + l0, ln0);
    at_range(&d, "00001.wav", d.p + w1, 900);
    at_range(&d, "00001.lip", d.p + l1, ln1);
    at_range(&d, "00002.ogg", d.p + o2, on2);
    at_range(&d, "00003.ogg", d.p + o3, on3);
    at_range(&d, "00003.lip", d.p + l3, ln3);
    damage("t3csc dvd", &d, 200);
    d.p[l1 + 1 + 9] = 'x';                           /* (a lip name not ending in NUL) */
    CHECK(refused(&d));
    d.p[l1 + 1 + 9] = 0;
    /* a lip block holding "OggS" with a wrong CRC is not a sound: the block runs on to the real one */
    ptest_buf e = { 0 };
    ogg_file(&e, 1, 1, 0);
    size_t el = e.n; lip(&e, "abc", 20); wbytes(&e, "OggS", 4); w8(&e, 0); w8(&e, 2); for (int i = 0; i < 40; ++i) w8(&e, 0);
    size_t eo = e.n, eon = ogg_file(&e, 9, 2, 9);
    listed("t3csc false page", &e, 3);
    at_range(&e, "00000.lip", e.p + el, eo - el);
    at_range(&e, "00001.ogg", e.p + eo, eon);
    free(e.p);
    free(d.p);
    /* one lone Ogg file, or a WAV, is not a .csc; nor is a schema with no sound */
    ptest_buf g = { 0 };
    ogg_file(&g, 5, 3, 1);
    CHECK(refused(&g));
    g.n = 0; wav(&g, 800, 2);
    CHECK(refused(&g));
    g.n = 0; w16(&g, 13); w16(&g, 5); wbytes(&g, D, 4000);
    for (size_t i = 0; i + 4 <= g.n; ++i) if (memcmp(g.p + i, "OggS", 4) == 0 || memcmp(g.p + i, "RIFF", 4) == 0) g.p[i] = 0;
    CHECK(refused(&g));
    free(g.p);
}

/* ---- COCXBD ------------------------------------------------------------------------------------------------------- */

static void tex(ptest_buf *b, unsigned i, const char *fmt, size_t n, size_t seed)
{
    w16(b, i); wbytes(b, fmt, 4); w16(b, 32); w16(b, 32); w32(b, (uint32_t)n); wbytes(b, "DDS ", 4); wbytes(b, D + seed, n - 4);
}

static void case_cocxbd(void)
{
    P = vg_plugin_find("COCXBD", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    ptest_buf a = { 0 };
    tex(&a, 0, "DXT5", 1520, 0); tex(&a, 1, "DXT1", 4000, 9); tex(&a, 2, "DXT5", 128, 3);
    size_t lv = a.n;
    w16(&a, 0x26); w16(&a, 0x10); wbytes(&a, D + 500, 3000);    /* (the level data) */
    listed("cocxbd", &a, 3);
    at_range(&a, "000.dds", a.p + 14, 1520);
    at_range(&a, "001.dds", a.p + 14 + 1520 + 14, 4000);
    at_range(&a, "002.dds", a.p + lv - 128, 128);
    damage("cocxbd", &a, 300);
    /* an index out of order ends the textures there */
    a.p[14 + 1520] = 5;
    listed("cocxbd index", &a, 1);
    a.p[14 + 1520] = 1;
    a.p[14 + 1520 + 14 + 1] = 'X';                   /* (the second texture not a DDS file) */
    listed("cocxbd not dds", &a, 1);
    a.p[14 + 1520 + 14 + 1] = 'D';
    p32(a.p + 14 + 1520 + 10, (uint32_t)a.n);        /* (a size past the end) */
    listed("cocxbd past end", &a, 1);
    p32(a.p + 14 + 1520 + 10, 4000);
    a.p[2] = 'd';                                    /* (a format not of capitals and digits: no first record) */
    CHECK(refused(&a));
    a.p[2] = 'D';
    a.p[0] = 1;                                      /* (a first index not 0) */
    CHECK(refused(&a));
    free(a.p);
    ptest_buf k = { 0 };
    wbytes(&k, "KNHC", 4); w32(&k, 1); w32(&k, 6); wbytes(&k, D, 3000);
    CHECK(refused(&k));
    free(k.p);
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
    fprintf(stderr, "BOF4SND\n"); case_bof4snd();
    fprintf(stderr, "ACBAO\n"); case_acbao();
    fprintf(stderr, "T3CSC\n"); case_t3csc();
    fprintf(stderr, "COCXBD\n"); case_cocxbd();
    static const char *const names[] = { "BOF4SND", "ACBAO", "T3CSC", "COCXBD" };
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
