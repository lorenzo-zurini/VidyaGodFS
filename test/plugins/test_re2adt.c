/* test_re2adt.c - Resident Evil 2 PC's LZ + Huffman streams (src/plugins/re2lz.c) and the RE2ADT 1 and RE2BIN 2 plugins
 * (src/plugins/re2adt.c). Codec: streams of six kinds of data at many sizes and block sizes (pre2lz.h's writer: flat
 * codes, a greedy parse the predictor does not make, so every one needs fixes) decoded and made again from their records,
 * the 4 skipped bytes and stray pad bits kept, the record pinned by a known answer, cut and damaged streams refused,
 * damaged records refused or harmless. Plugins: an .adt file made again, an offset table of 24 slots (empty slots, a
 * repeated offset, an entry that is no stream: kept as it is) listed and made again, refusals and damage. With file
 * arguments: each real file (.adt: RE2ADT, else RE2BIN 2) made again. */
#include "re2lz.h"

#include "pcodec.h"
#include "ppc.h"
#include "pre2lz.h"

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

static const unsigned char HEAD[4] = { 0x7F, 0xFE, 0xFB, 0xFF };
#define KA0 0xc65f8e9394bf0800ull
#define KA1 0x364f263f84cc0bc8ull
#define KA2 0x78931f67957a091aull

static int codec_round(const unsigned char *s, size_t sn, const unsigned char *d, size_t n, size_t *nrec)
{
    unsigned char *o = malloc(n + 16), *rec = NULL, *b = malloc(sn + 16);
    size_t dn = 0, nr = 0;
    int ok = re2lz_decode(s, sn, o, n + 16, &dn) == sn && dn == n && (n == 0 || memcmp(o, d, n) == 0);
    if (ok) ok = re2lz_record(s, sn, d, n, &rec, &nr) == 0;
    if (ok) ok = re2lz_encode(d, n, rec, nr, b, sn + 16) == sn && memcmp(b, s, sn) == 0;
    if (ok && nrec) *nrec = nr;
    free(o); free(rec); free(b);
    return ok;
}

static void case_codec(void)
{
    static const size_t sizes[] = { 1, 2, 3, 4, 258, 259, 1000, 16384, 16385, 40000, 120000 };
    static const unsigned per[] = { 1, 7, 65535 };
    unsigned char *d = malloc(120000), *s = malloc(200000);
    int bad = 0;
    for (int kind = 0; kind < 6; ++kind)
        for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k)
            for (int p = 0; p < 3; ++p) {
                size_t n = sizes[k];
                if ((per[p] == 1 && n > 4000) || (per[p] == 7 && n > 40000)) continue;
                pc_data(kind, d, n);
                size_t m = pre2lz_write(d, n, per[p], HEAD, s);
                if (!codec_round(s, m, d, n, NULL)) { ++bad; fprintf(stderr, "  kind %d size %zu per %u\n", kind, n, per[p]); }
            }
    CHECK(bad == 0);
    /* an empty stream: no block at all */
    { unsigned char e[6] = { 1, 2, 3, 4, 0, 0 }; CHECK(codec_round(e, 6, d, 0, NULL)); }
    /* stray pad bits after the end block, and other skipped bytes */
    pc_data(1, d, 5000);
    size_t m = pre2lz_write(d, 5000, 65535, (const unsigned char *)"\x01\x02\x03\x04", s);
    unsigned char last = s[m - 1];
    int padded = 0;
    for (unsigned x = 1; x < 256 && !padded; ++x) {   /* (set the first unused bit there is) */
        s[m - 1] = (unsigned char)(last | x);
        size_t dn;
        unsigned char *o = malloc(5016);
        if (re2lz_decode(s, m, o, 5016, &dn) == m && dn == 5000 && !memcmp(o, d, 5000) && s[m - 1] != last) padded = codec_round(s, m, d, 5000, NULL);
        free(o);
        s[m - 1] = last;
    }
    CHECK(padded);
    /* the record: a known answer */
    pc_data(4, d, 60000);
    m = pre2lz_write(d, 60000, 65535, HEAD, s);
    unsigned char *rec = NULL, *o0 = malloc(40000);
    size_t nr = 0;
    CHECK(re2lz_record(s, m, d, 60000, &rec, &nr) == 0);
    uint64_t h = fnv(rec, nr);
#define KA_N 18396
#define KA_H 0xfd37a76cd9044b21ull
    CHECK(nr == KA_N && h == KA_H);
    if (nr != KA_N || h != KA_H) fprintf(stderr, "  known answer: %zu 0x%016llxull\n", nr, (unsigned long long)h);
    /* fixes really there (the writer's parse is not the predictor's) */
    CHECK(nr > 1000);
    /* the predictor's own parse: no fix (the record is the 4 bytes, the block's code-length bits and a few varints) */
    {
        unsigned char *r0 = NULL;
        size_t n0 = 0, m0 = pre2lz_write_x(d, 12000, 65535, HEAD, o0, 1);
        CHECK(re2lz_record(o0, m0, d, 12000, &r0, &n0) == 0 && n0 < 40 && codec_round(o0, m0, d, 12000, NULL));
        if (n0 >= 40) fprintf(stderr, "  the predictor's parse: record %zu\n", n0);
        free(r0);
    }
    /* damaged records: refused or another stream, never a crash */
    unsigned char *o = malloc(m + 64), *x = malloc(nr);
    int refused = 0;
    for (int i = 0; i < 300; ++i) {
        memcpy(x, rec, nr);
        size_t n2 = nr;
        if (i % 3 == 2) n2 = (size_t)rnd() % nr;
        else x[rnd() % nr] ^= (unsigned char)(1 + rnd() % 255);
        size_t r = re2lz_encode(d, 60000, x, n2, o, m + 64);
        if (r != m || memcmp(o, s, m)) ++refused;
    }
    CHECK(refused > 250);
    /* the record of other bytes: refused */
    d[777] ^= 1;
    unsigned char *r2 = NULL;
    CHECK(re2lz_record(s, m, d, 60000, &r2, &nr) == -1);
    d[777] ^= 1;
    free(rec); free(o); free(x); free(o0);
    /* cut and damaged streams */
    size_t dn;
    unsigned char *big = malloc(70000);
    int cut = 0;
    for (size_t c = 4; c < m; c += m / 40 + 1) if (re2lz_decode(s, c, big, 70000, &dn) == SIZE_MAX) ++cut;
    CHECK(cut >= 38);
    {   /* (arc-recmem, 12-23) re2lz_measure through a window, at an offset and cut, answers as re2lz_decode does */
        unsigned char *pad = malloc(m + 100);
        memset(pad, 0xA5, 100);
        memcpy(pad + 100, s, m);
        ptest_mem mm;
        vg_reader rr = ptest_reader(&mm, pad, m + 100);
        size_t d1 = 0, d2 = 0;
        CHECK(re2lz_measure(&rr, 100, m, 70000, &d1) == m && d1 == 60000);
        for (size_t c = 4; c < m; c += m / 40 + 1)
            CHECK(re2lz_measure(&rr, 100, c, 70000, &d1) == re2lz_decode(s, c, big, 70000, &d2));
        CHECK(re2lz_measure(&rr, 100, m, 59999, &d1) == SIZE_MAX);
        CHECK(re2lz_measure(&rr, 101, m, 70000, &d1) == SIZE_MAX);   /* (past the end) */
        free(pad);
    }
    CHECK(re2lz_decode(s, m, big, 59999, &dn) == SIZE_MAX);   /* (more than its room) */
    for (int i = 0; i < 300; ++i) {
        unsigned char *y = malloc(m);
        memcpy(y, s, m);
        y[4 + rnd() % (m - 4)] ^= (unsigned char)(1 + rnd() % 255);
        size_t u = re2lz_decode(y, m, big, 70000, &dn);
        {   /* (arc-recmem, 12-23) and on damaged streams */
            ptest_mem mm;
            vg_reader rr = ptest_reader(&mm, y, m);
            size_t d1 = 0;
            const size_t u1 = re2lz_measure(&rr, 0, m, 70000, &d1);
            CHECK(u1 == u && (u == SIZE_MAX || d1 == dn));
        }
        if (u != SIZE_MAX) { unsigned char *r3 = NULL; size_t n3; if (re2lz_record(y, u, big, dn, &r3, &n3) == 0) { unsigned char *z = malloc(u + 8); CHECK(re2lz_encode(big, dn, r3, n3, z, u + 8) == u && !memcmp(z, y, u)); free(z); } free(r3); }
        free(y);
    }
    free(big);
    free(d); free(s);
}

static void case_adt(void)
{
    P = vg_plugin_find("RE2ADT", 1);
    CHECK(P != NULL);
    if (!P) return;
    static unsigned char D[30000];
    pc_data(3, D, sizeof D);
    unsigned char *s = malloc(120000);
    size_t m = pre2lz_write_x(D, sizeof D, 2000, HEAD, s, 1);
    ptest_buf c, rec;
    ptest_mem mm;
    char stats[256] = "", err[256];
    CHECK(round_trip("re2adt", s, m, &c, &rec, 60, stats) && strcmp(stats, "re2adt: made again") == 0);
    CHECK(c.n == sizeof D && memcmp(c.p, D, sizeof D) == 0 && rec.n < m / 3);
    listing l;
    CHECK(do_list(s, m, &l, err) == VG_OK && l.n == 1);
    check_member(&l, &c, "data", D, sizeof D);
    free_listing(&l);
    free(c.p); free(rec.p);
    /* bytes after the stream: not an .adt (the whole file is one stream), nor an empty stream (any 6 bytes whose
     * fifth and sixth are zero would be one) */
    s[m] = 0x55; s[m + 1] = 0xAA;
    vg_reader rt = ptest_reader(&mm, s, m + 2);
    CHECK(!P->recognise(&rt) && do_list(s, m + 2, &l, err) == VG_ERR);
    free_listing(&l);
    unsigned char e6[8] = { 1, 2, 3, 4, 0, 0, 0x55, 0x55 };
    rt = ptest_reader(&mm, e6, 8);
    CHECK(!P->recognise(&rt));
    fuzz_archive("re2adt", s, m, 60);
    fuzz_record("re2adt", s, m, 150);
    /* not a stream */
    unsigned char junk[64];
    for (int i = 0; i < 64; ++i) junk[i] = (unsigned char)(i * 37);
    vg_reader r = ptest_reader(&mm, junk, sizeof junk);
    CHECK(!P->recognise(&r) && do_list(junk, sizeof junk, &l, err) == VG_ERR);
    free_listing(&l);
    free(s);
}

static void case_bin(void)
{
    P = vg_plugin_find("RE2BIN", 2);
    CHECK(P != NULL);
    if (!P) return;
    enum { NS = 24 };
    static unsigned char D[NS][9000];
    ptest_buf e[NS];
    size_t dn[NS];
    unsigned char *s = malloc(20000);
    for (int i = 0; i < NS; ++i) {
        memset(&e[i], 0, sizeof e[i]);
        dn[i] = 0;
        if (i % 5 == 3) continue;                       /* an empty slot */
        dn[i] = 500 + (size_t)i * 300;
        pc_data(1 + i % 5, D[i], dn[i]);
        if (i == 7) { wbytes(&e[i], D[i], 40); dn[i] = 40; continue; }   /* no stream: kept */
        size_t m = pre2lz_write_x(D[i], dn[i], 65535, HEAD, s, 1);   /* (the predictor's parse) */
        wbytes(&e[i], s, m);
    }
    free(s);
    ptest_buf a = { 0 };
    size_t tn = 4 * NS, at = tn;
    for (int i = 0; i < NS; ++i) { w32(&a, e[i].n ? (uint32_t)at : (i == 13 ? (uint32_t)at : 0)); at += e[i].n; }   /* (slot 13: empty, a repeated offset) */
    for (int i = 0; i < NS; ++i) wbytes(&a, e[i].p, e[i].n);
    ptest_buf c, rec;
    char stats[256] = "", err[256];
    CHECK(round_trip("re2bin", a.p, a.n, &c, &rec, 60, stats));
    fprintf(stderr, "  re2bin: %zu bytes, record %zu: %s\n", a.n, rec.n, stats);
    CHECK(strstr(stats, "18 entries made again, 1 kept") != NULL);
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 19);
    for (int i = 0; i < NS; ++i) {
        char nm[16];
        snprintf(nm, sizeof nm, "%04d.bin", i);
        if (e[i].n) check_member(&l, &c, nm, D[i], dn[i]);
        else CHECK(find_member(&l, nm) == NULL);
    }
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("re2bin", a.p, a.n, 60);
    fuzz_record("re2bin", a.p, a.n, 150);
    /* refusals: a table of too few slots, an offset going down */
    unsigned char *x = malloc(a.n);
    memcpy(x, a.p, a.n);
    p32(x + 8, g32(x + 4) - 1);
    CHECK(do_list(x, a.n, &l, err) == VG_ERR); free_listing(&l);
    ptest_mem mm;
    vg_reader r = ptest_reader(&mm, x, 40);
    CHECK(!P->recognise(&r));
    /* (arc-recognise) recognised only when the first entry is one whole stream: the same table with its first entry made
     * 40 bytes of no stream (Breath of Fire IV's own offset tables) is listed (that entry kept) but not recognised */
    r = ptest_reader(&mm, a.p, a.n);
    CHECK(P->recognise(&r));
    ptest_buf y = { 0 };
    for (int i = 0; i < NS; ++i) w32(&y, g32(a.p + 4 * i) ? g32(a.p + 4 * i) - (uint32_t)e[0].n + 40 : 0);
    p32(y.p, (uint32_t)tn);
    wbytes(&y, D[0], 40);
    wbytes(&y, a.p + tn + e[0].n, a.n - tn - e[0].n);
    r = ptest_reader(&mm, y.p, y.n);
    CHECK(!P->recognise(&r));
    CHECK(do_list(y.p, y.n, &l, err) == VG_OK && l.n == 19); free_listing(&l);
    free(y.p);
    /* the first entry its stream and one byte more: not one whole stream */
    ptest_buf z = { 0 };
    for (int i = 0; i < NS; ++i) w32(&z, i == 0 ? (uint32_t)tn : g32(a.p + 4 * i) ? g32(a.p + 4 * i) + 1 : 0);
    wbytes(&z, a.p + tn, e[0].n);
    w8(&z, 0x5A);
    wbytes(&z, a.p + tn + e[0].n, a.n - tn - e[0].n);
    r = ptest_reader(&mm, z.p, z.n);
    CHECK(!P->recognise(&r));
    free(z.p);
    free(x);
    for (int i = 0; i < NS; ++i) free(e[i].p);
    free(a.p);
}

/* ---- RE2ADT 2 and RE2BIN 3 (arc-capcom): streams from their decoded bytes alone, or refused ---- */
static uint64_t KA_FNV[3] = { 0, 0, 0 };   /* pinned below: the streams re2lz_make gave when it made 88 real .adt files */
static void case_v2(void)
{
    fprintf(stderr, "RE2ADT 2, RE2BIN 3\n");
    const vg_plugin *A1 = vg_plugin_find("RE2ADT", 1), *A2 = vg_plugin_find("RE2ADT", 2), *B2 = vg_plugin_find("RE2BIN", 2), *B3 = vg_plugin_find("RE2BIN", 3);
    CHECK(A1 && A2 && B2 && B3 && A2->record_kept && B3->record_kept && !A2->nsides && !B3->nsides);
    if (!A1 || !A2 || !B2 || !B3) return;
    static unsigned char D[200000];
    unsigned char *s = malloc(400000);
    char stats[256] = "", err[256];
    ptest_buf c, rec, c1, r1;
    /* known answers: one block; several (LHA's block closing); a block with one literal value and no match */
    static const size_t sizes[3] = { 30000, 200000, 1 };
    for (int k = 0; k < 3; ++k) {
        if (k < 2) pc_data(3 + k, D, sizes[k]); else D[0] = 0x41;
        size_t m = re2lz_make(D, sizes[k], HEAD, 0, s, 400000);
        CHECK(m != SIZE_MAX && m <= 400000);
        if (m == SIZE_MAX || m > 400000) continue;
        size_t dn;
        unsigned char *back = malloc(sizes[k] + 16);
        CHECK(re2lz_decode(s, m, back, sizes[k] + 16, &dn) == m && dn == sizes[k] && memcmp(back, D, dn) == 0);
        free(back);
        uint64_t h = fnv(s, m);
        if (getenv("RE2_PRINT_KA")) fprintf(stderr, "  known answer %d: %zu bytes, fnv %016llx\n", k, m, (unsigned long long)h);
        static const uint64_t WANT[3] = { KA0, KA1, KA2 };
        CHECK(h == WANT[k]);
        KA_FNV[k] = h;
        P = A2;
        CHECK(round_trip("re2adt v2", s, m, &c, &rec, 40, stats));
        CHECK(c.n == sizes[k] && memcmp(c.p, D, c.n) == 0);
        { ptest_mem rm; vg_reader rr = ptest_reader(&rm, rec.p, rec.n); CHECK(A2->record_kept(&rr) == 0); }
        if (k == 0) {
            /* each version refuses the other's record */
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            P = A1;
            CHECK(do_open(&cr, &rr, err) == NULL);
            CHECK(do_decode(s, m, &c1, &r1, err) == VG_OK);
            vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
            P = A2;
            CHECK(do_open(&cr1, &rr1, err) == NULL);
            CHECK(A2->record_kept(&rr1) == UINT64_MAX);
            free(c1.p); free(r1.p);
            /* the pad byte must fit the free bits: a record naming other pad bits makes another stream or none */
            fuzz_record("re2adt v2", s, m, 120);
        }
        free(c.p); free(rec.p);
    }
    /* a stream of the predictor's parse with flat codes: version 1 makes it (keeping its code bits), version 2 refuses */
    pc_data(3, D, 30000);
    size_t m = pre2lz_write_x(D, 30000, 2000, HEAD, s, 1);
    P = A1;
    CHECK(do_decode(s, m, &c1, &r1, err) == VG_OK);
    free(c1.p); free(r1.p);
    P = A2;
    CHECK(do_decode(s, m, &c, &rec, err) == VG_ERR && strstr(err, "not what any encoder here makes"));
    free(c.p); free(rec.p);
    /* RE2BIN 3: entries made by re2lz_make, a slot of no stream (stored), empty slots */
    enum { NS = 24 };
    static unsigned char E[NS][9000];
    ptest_buf e[NS];
    size_t en[NS];
    for (int flat = 0; flat < 2; ++flat) {
        for (int i = 0; i < NS; ++i) {
            memset(&e[i], 0, sizeof e[i]);
            en[i] = 0;
            if (i % 5 == 3) continue;
            en[i] = 600 + (size_t)i * 300;
            pc_data(1 + i % 5, E[i], en[i]);
            if (i == 7) { wbytes(&e[i], E[i], 40); en[i] = 40; continue; }
            size_t q = flat && i == 9 ? pre2lz_write_x(E[i], en[i], 65535, HEAD, s, 1) : re2lz_make(E[i], en[i], HEAD, 0, s, 400000);
            wbytes(&e[i], s, q);
        }
        ptest_buf a = { 0 };
        size_t at = 4 * NS;
        for (int i = 0; i < NS; ++i) { w32(&a, e[i].n ? (uint32_t)at : 0); at += e[i].n; }
        for (int i = 0; i < NS; ++i) wbytes(&a, e[i].p, e[i].n);
        P = B3;
        if (!flat) {
            CHECK(round_trip("re2bin v3", a.p, a.n, &c, &rec, 40, stats));
            listing l;
            CHECK(do_list(a.p, a.n, &l, err) == VG_OK);
            for (int i = 0; i < NS; ++i) {
                char nm[16];
                snprintf(nm, sizeof nm, "%04d.bin", i);
                if (e[i].n) check_member(&l, &c, nm, E[i], en[i]);
            }
            free_listing(&l);
            { ptest_mem rm; vg_reader rr = ptest_reader(&rm, rec.p, rec.n); CHECK(B3->record_kept(&rr) == 0); }
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            P = B2;
            CHECK(do_open(&cr, &rr, err) == NULL);
            free(c.p); free(rec.p);
        } else {
            P = B2;
            CHECK(do_decode(a.p, a.n, &c1, &r1, err) == VG_OK);
            ptest_mem cm, rm;
            vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
            P = B3;
            CHECK(do_open(&cr1, &rr1, err) == NULL);
            free(c1.p); free(r1.p);
            CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_ERR && strstr(err, "not what any encoder here makes"));
            free(c.p); free(rec.p);
        }
        for (int i = 0; i < NS; ++i) free(e[i].p);
        free(a.p);
    }
    free(s);
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t L = strlen(argv[i]);
            int adt = L > 4 && (strcmp(argv[i] + L - 4, ".adt") == 0 || strcmp(argv[i] + L - 4, ".ADT") == 0);
            int nv = getenv("RE2_NEW") != NULL;
            P = vg_plugin_find(adt ? "RE2ADT" : "RE2BIN", adt ? 1 + nv : 2 + nv);
            real_file(argv[i], NULL);
        }
        return PTEST_DONE();
    }
    fprintf(stderr, "RE2 LZ + Huffman, RE2ADT, RE2BIN 2\n");
    case_codec();
    case_adt();
    case_bin();
    case_v2();
    return PTEST_DONE();
}
