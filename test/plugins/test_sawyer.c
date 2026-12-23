/* test_sawyer.c - the SAWYER plugin (src/plugins/sawyer.c): an object (each coding), a scenario (chunks of every coding and
 * its sum), a track design (its checksum), made here by the plugin's own encoders' rules written out independently in
 * the test (RLE runs, the repeat code); known answers of the codings; hostile files and records (ppc.h); and what is
 * not this format. Then real files given on the command line. */
#include "ppc.h"

static unsigned char D[200000];

/* the test's own encoders (the rules of the format's tools, written again here) */
static size_t t_rle(const unsigned char *b, size_t n, unsigned char *o)
{
    size_t i = 0, k = 0;
    while (i < n) {
        size_t j = i + 1;
        while (j < n && b[j] == b[i] && j - i < 125) ++j;
        if (j - i >= 2) { o[k++] = (unsigned char)(257 - (j - i)); o[k++] = b[i]; i = j; continue; }
        size_t e = i;
        while (e < n && e - i < 125 && !(e + 1 < n && b[e + 1] == b[e] && e - i < 124)) ++e;
        o[k++] = (unsigned char)(e - i - 1); memcpy(o + k, b + i, e - i); k += e - i; i = e;
    }
    return k;
}
static size_t t_rep(const unsigned char *b, size_t n, unsigned char *o)
{
    size_t pos = 0, k = 0;
    while (pos < n) {
        size_t best = 0, bd = 0;
        for (size_t d = 32; d >= 1; --d) {
            if (d > pos) continue;
            size_t l = 0, mx = d < 8 ? d : 8;
            while (l < mx && pos + l < n && b[pos + l - d] == b[pos + l]) ++l;
            if (l > best) { best = l; bd = d; }
        }
        if (best) { o[k++] = (unsigned char)((32 - bd) << 3 | (best - 1)); pos += best; }
        else { o[k++] = 0xFF; o[k++] = b[pos++]; }
    }
    return k;
}
static void t_rot(unsigned char *b, size_t n) { unsigned c = 1; for (size_t i = 0; i < n; ++i) { b[i] = (unsigned char)(b[i] << c | b[i] >> (8 - c)); c = (c + 2) & 7; } }

static void chunk(ptest_buf *a, unsigned e, const unsigned char *d, size_t n)
{
    unsigned char *o = malloc(4 * n + 16), *t = malloc(4 * n + 16);
    size_t k;
    if (e == 0) { memcpy(o, d, n); k = n; }
    else if (e == 1) k = t_rle(d, n, o);
    else if (e == 2) { size_t m = t_rep(d, n, t); k = t_rle(t, m, o); }
    else { memcpy(o, d, n); t_rot(o, n); k = n; }
    w8(a, e); w32(a, (uint32_t)k); wbytes(a, o, k);
    free(o); free(t);
}

static void sawyer_case(const char *label, ptest_buf *a, size_t nm, const char *want)
{
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a->p, a->n, &l, err) == VG_OK && l.n == nm);
    ptest_buf c, rec;
    CHECK(round_trip(label, a->p, a->n, &c, &rec, 40, stats));
    if (!strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s: %s\n", label, stats); }
    free_listing(&l);
    free(c.p); free(rec.p);
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 3000 < 900 ? 0 : (i % 7 < 3 ? (i / 50) & 0xFF : rnd() % 8));
    P = vg_plugin_find("SAWYER", 1);
    CHECK(P && !P->nsides && P->decode);
    /* objects: a 16-byte head, one chunk of each coding */
    for (unsigned e = 0; e <= 3; ++e) {
        ptest_buf a = { 0 };
        w32(&a, 0x0C58B180); wbytes(&a, "REVCAR  ", 8); w32(&a, 0x1234);
        chunk(&a, e, D, 40000);
        listing l;
        char err[256];
        sawyer_case("object", &a, 1, "an object, 1 chunks");
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
        ptest_buf c, rec;
        CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_OK);
        check_member(&l, &c, "00.bin", D, 40000);
        free_listing(&l); free(c.p); free(rec.p);
        if (e == 1) { fuzz_archive("object", a.p, a.n, 40); fuzz_record("object", a.p, a.n, 100); }
        /* (arc-recognise) a name not of 8 printable characters: listed, not recognised */
        ptest_mem mo;
        vg_reader ro = ptest_reader(&mo, a.p, a.n);
        a.p[4 + e] = (unsigned char)(e == 2 ? 0x7F : 0x1F);
        CHECK(!P->recognise(&ro));
        a.p[4 + e] = (unsigned char)"REVCAR  "[e];
        CHECK(P->recognise(&ro));
        /* (arc-recmem, 12-23) recognise measures the chunk count-only: on damaged chunks (the head and name kept) it
         * answers as the listing, which decodes them (a repeat before the start, a 0xFF at the end, a run past the
         * chunk, a size past 64 MiB) */
        if (e == 1 || e == 2) {
            int agree = 0, still = 0;
            for (int r = 0; r < 300; ++r) {
                ptest_buf x = { 0 };
                wbytes(&x, a.p, a.n);
                const int hits = 1 + (int)(rnd() % 3);
                for (int k = 0; k < hits; ++k) x.p[21 + rnd() % (x.n - 21)] ^= (unsigned char)(1 + rnd() % 255);
                if (r % 5 == 0) x.p[x.n - 1 - rnd() % 4] = 0xFF;
                ptest_mem mx;
                vg_reader rx = ptest_reader(&mx, x.p, x.n);
                listing lx;
                char ex[256];
                const int rec = P->recognise(&rx), lst = do_list(x.p, x.n, &lx, ex) == VG_OK;
                free_listing(&lx);
                agree += rec == lst; still += rec;
                CHECK(rec == lst);
                free(x.p);
            }
            fprintf(stderr, "  sawyer: recognise agrees with the listing on %d of 300 damaged chunks (coding %u, %d taken)\n", agree, e, still);
        }
        free(a.p);
    }
    /* (arc-recmem, 12-23) objects whose repeat-coded chunk reaches before its start: refused by recognise as by the
     * listing; and the same chunk reaching back no further than it has made: taken */
    {
        static const unsigned char rle[3][4] = {
            { 0x00, 0x00, 0, 0 },          /* (RLE: 1 byte as it is: the repeat code 00, 1 byte from 32 back, at the start) */
            { 0x02, 0xFF, 0x41, 0x00 },    /* (3 bytes: a literal A, then 1 byte from 32 back, 1 byte made) */
            { 0x02, 0xFF, 0x41, 0xF8 },    /* (a literal A, then 1 byte from 1 back: AA) */
        };
        for (int k = 0; k < 3; ++k) {
            ptest_buf a = { 0 };
            w32(&a, 0x0C58B180); wbytes(&a, "REVCAR  ", 8); w32(&a, 0x1234);
            const unsigned cl = k == 0 ? 2 : 4;
            w8(&a, 2); w32(&a, cl); wbytes(&a, rle[k], cl);
            ptest_mem ma;
            vg_reader ra = ptest_reader(&ma, a.p, a.n);
            listing l;
            char err[256];
            const int rec = P->recognise(&ra), lst = do_list(a.p, a.n, &l, err) == VG_OK;
            CHECK(rec == lst && rec == (k == 2));
            free_listing(&l);
            free(a.p);
        }
    }
    /* (arc-recognise) a "scenario" of 5 empty stored chunks and a sum of 0 (29 zero bytes: HeXen's REJECT lump); with
     * one byte in each chunk and its sum it is one */
    {
        unsigned char z[29] = { 0 };
        ptest_mem mz;
        vg_reader rz = ptest_reader(&mz, z, sizeof z);
        CHECK(!P->recognise(&rz));
        ptest_buf q = { 0 };
        for (int i = 0; i < 5; ++i) { w8(&q, 0); w32(&q, 1); w8(&q, (unsigned)(i + 1)); }
        uint32_t qs = 0;
        for (size_t i = 0; i < q.n; ++i) qs += q.p[i];
        w32(&q, qs);
        rz = ptest_reader(&mz, q.p, q.n);
        CHECK(P->recognise(&rz));
        free(q.p);
    }
    /* (arc-recognise) an object of an empty chunk (a 21-byte Unreal export, a WAD's REJECT lump had this shape) */
    {
        ptest_buf a = { 0 };
        w32(&a, 3); wbytes(&a, "REVCAR  ", 8); w32(&a, 1);
        w8(&a, 0); w32(&a, 0);
        ptest_mem mo;
        vg_reader ro = ptest_reader(&mo, a.p, a.n);
        CHECK(!P->recognise(&ro));
        free(a.p);
    }
    /* a scenario: four chunks and the sum */
    ptest_buf s = { 0 };
    chunk(&s, 3, D + 7, 32); chunk(&s, 1, D + 100, 5000); chunk(&s, 2, D + 900, 60000); chunk(&s, 0, D + 3, 77);
    uint32_t sum = 0;
    for (size_t i = 0; i < s.n; ++i) sum += s.p[i];
    w32(&s, sum);
    sawyer_case("scenario", &s, 4, "a scenario, 4 chunks, 3 made again, 0 kept");
    fuzz_archive("scenario", s.p, s.n, 40);
    s.p[s.n - 1] ^= 1;                                /* (a wrong sum) */
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, s.p, s.n);
    CHECK(!P->recognise(&rd));
    free(s.p);
    /* a track: an RLE stream and its checksum */
    ptest_buf t = { 0 };
    unsigned char *o = malloc(30000);
    size_t k = t_rle(D + 50, 12000, o);
    wbytes(&t, o, k);
    uint32_t r = 0;
    for (size_t i = 0; i < k; ++i) { r = (r & 0xFFFFFF00u) | ((r + o[i]) & 0xFF); r = r << 3 | r >> 29; }
    w32(&t, r - 120001u);
    sawyer_case("track", &t, 1, "a track, 1 chunks, 1 made again");
    t.p[0] ^= 1;                                      /* (the checksum no longer right) */
    rd = ptest_reader(&m, t.p, t.n);
    CHECK(!P->recognise(&rd));
    free(t.p); free(o);
    /* RLE's edge: 124 bytes with no two equal, then a pair: the literal takes the pair's first byte as its 125th */
    {
        unsigned char e[300];
        for (int i = 0; i < 124; ++i) e[i] = (unsigned char)i;
        e[124] = e[125] = 0xEE;
        for (int i = 126; i < 300; ++i) e[i] = (unsigned char)(i * 13);
        ptest_buf g = { 0 };
        w32(&g, 0x0C58B180); wbytes(&g, "EDGE    ", 8); w32(&g, 0);
        unsigned char o[600];
        const size_t k = t_rle(e, 300, o);
        CHECK(o[0] == 124 && o[126] != 0xFF);   /* (125 literals, then the 0xEE that is left as a literal) */
        w8(&g, 1); w32(&g, (uint32_t)k); wbytes(&g, o, k);
        sawyer_case("edge", &g, 1, "1 chunks, 1 made again, 0 kept");
        free(g.p);
    }
    /* a chunk an encoder does not make (a literal run of one byte before a run of the same: RLE allows it): kept */
    ptest_buf f = { 0 };
    w32(&f, 0x0C58B180); wbytes(&f, "ODD     ", 8); w32(&f, 0);
    const unsigned char odd[] = { 0x00, 0x41, 0xFE, 0x41, 0x00, 0x42 };   /* "A" literal, then 3 x "A", then "B" */
    w8(&f, 1); w32(&f, sizeof odd); wbytes(&f, odd, sizeof odd);
    sawyer_case("odd", &f, 1, "1 chunks, 0 made again, 1 kept");
    free(f.p);
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    return PTEST_DONE();
}
