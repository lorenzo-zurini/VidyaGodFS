/* test_icodf.c - the ICODF plugin (src/plugins/zwrap.c): ICO's DATA.DF. Synthetic archives: .DF files as raw deflate
 * streams (zlib's, made again exactly), stored files, names with old bytes after their NUL, non-zero padding; the
 * members are the decoded and stored bytes; refused: two files overlapping, a name with no NUL, a file inside the table,
 * more than 2,048 bytes after the last file, a count of 0; damaged archives and records. Real files on the command line
 * are read whole (small ones only; the 867 MB original is checked by a separate in-place run).
 *
 * VERSION 2 (arc-refpack, 12-28): version 1's archive again with a record of layout only (stored files and the zlib
 * family's units: every exact path of version 1); refused where version 1 took: a .DF stream zlib does not make (two
 * stored blocks where zlib writes one: version 1 keeps it), a file off a 2,048-byte boundary, a name byte outside
 * printable ASCII, and a World of Goo 2 .anim.bin (a count, then pairs of a count and an offset: its "name" the byte
 * 0xDC). */
#include <zlib.h>

#include "ppc.h"
#include "dizip.h"

/* (version 3) Info-ZIP's deflate of in[0, n) with gzip -6's parameters (level 6, 15-bit hash and literal buffer) */
typedef struct { const unsigned char *p; size_t n, at; } izsrc;
static int iz_pull(void *ctx, uint8_t *buf, size_t k) { izsrc *z = ctx; if (k > z->n - z->at) return -1; memcpy(buf, z->p + z->at, k); z->at += k; return 0; }
static size_t izip6(const unsigned char *in, size_t n, unsigned char *out, size_t cap)
{
    dizip_params prm = { 6, 15, 15, 0, 0, 0, 0 };
    izsrc z = { in, n, 0 };
    dizip *e = dizip_new(&prm, n, NULL, iz_pull, &z);
    size_t m = 0;
    const uint8_t *o;
    size_t k;
    int r;
    while (e && (r = dizip_more(e, &o, &k)) == 1) { if (m + k <= cap) memcpy(out + m, o, k); m += k; }
    dizip_free(e);
    return m;
}
static uint64_t fnv64(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

static unsigned char D[400000];

static size_t raw_deflate(const unsigned char *in, size_t n, unsigned char *out, size_t cap, int level)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    z.next_in = (unsigned char *)in; z.avail_in = (uInt)n; z.next_out = out; z.avail_out = (uInt)cap;
    deflate(&z, Z_FINISH);
    size_t m = z.total_out;
    deflateEnd(&z);
    return m;
}

/* files: kind 0 deflated, 1 stored. bad: 1 overlap, 2 a name with no NUL, 3 a file inside the table, 4 3,000 bytes
 * after the last file, 5 a count of 0; version 1 takes these, version 2 refuses them: 6 MOTION2.DF as two stored deflate
 * blocks, 7 the last file 4 bytes off its boundary, 8 a name byte 0x81 */
static ptest_buf make_df(int bad)
{
    static const char *names[4] = { "COMMON.DF", "00.int", "MOTION2.DF", "data_EG01.jim" };
    static const size_t from[4] = { 0, 100000, 150000, 300000 }, len[4] = { 90000, 33000, 120000, 5000 };
    static const int kind[4] = { 0, 1, 0, 1 };
    unsigned char *s = malloc(200000), *body[4];
    size_t bn[4];
    for (int i = 0; i < 4; ++i) {
        body[i] = malloc(200000);
        if (kind[i] == 0) bn[i] = raw_deflate(D + from[i], len[i], body[i], 200000, i == 0 ? 9 : 6);
        else { memcpy(body[i], D + from[i], len[i]); bn[i] = len[i]; }
        if (bad == 6 && i == 2) {   /* two stored blocks: 60,000 bytes (not final), then 60,000 (final) */
            unsigned char *q = body[i];
            for (int b = 0; b < 2; ++b) {
                *q++ = (unsigned char)b; *q++ = 0x60; *q++ = 0xEA; *q++ = 0x9F; *q++ = 0x15;
                memcpy(q, D + from[i] + 60000 * b, 60000); q += 60000;
            }
            bn[i] = (size_t)(q - body[i]);
        }
    }
    ptest_buf a = { 0 };
    w32(&a, bad == 5 ? 0u : 4u);
    uint32_t off[4], at = 8192;
    for (int i = 0; i < 4; ++i) { off[i] = at; at = (uint32_t)((at + bn[i] + 2047) & ~2047u); }
    if (bad == 1) off[2] = off[1] + 10;
    if (bad == 3) off[3] = 20;          /* the small last file inside the table, overlapping no other file */
    if (bad == 7) off[3] += 4;
    for (int i = 0; i < 4; ++i) {
        unsigned char nm[32];
        memset(nm, 0x7f, sizeof nm);                      /* old bytes after the NUL */
        memcpy(nm, names[i], strlen(names[i]) + (bad == 2 && i == 3 ? 0 : 1));
        if (bad == 2 && i == 3) memset(nm + strlen(names[i]), 'x', 32 - strlen(names[i]));
        if (bad == 8 && i == 1) nm[2] = 0x81;
        wbytes(&a, nm, 32); w32(&a, off[i]); w32(&a, (uint32_t)bn[i]);
    }
    for (int i = 0; i < 4; ++i) {
        while (a.n < off[i]) w8(&a, (unsigned char)(a.n * 7));   /* padding with old bytes */
        if (bad == 1 && i == 2) a.n = off[2];
        if (bad == 3 && i == 3) continue;
        wbytes(&a, body[i], bn[i]);
    }
    if (bad == 4) for (int i = 0; i < 3000; ++i) w8(&a, 0);
    for (int i = 0; i < 4; ++i) free(body[i]);
    free(s);
    return a;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ICODF", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)(i % 97 < 40 ? (uint64_t)(unsigned char)"jail boy queen yorda shadows castle "[i % 36] : rnd());
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "ICODF\n");
    ptest_buf a = make_df(0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 4);
    ptest_buf c, rec;
    CHECK(round_trip("icodf", a.p, a.n, &c, &rec, 60, stats) && strstr(stats, "2 stored, 2 deflated made again, 0 kept"));
    fprintf(stderr, "  %s; record %zu of %zu\n", stats, rec.n, a.n);
    check_member(&l, &c, "COMMON.DF", D, 90000);
    check_member(&l, &c, "MOTION2.DF", D + 150000, 120000);
    check_member(&l, &c, "00.int", D + 100000, 33000);
    check_member(&l, &c, "data_EG01.jim", D + 300000, 5000);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("icodf", a.p, a.n, 40);
    fuzz_record("icodf", a.p, a.n, 80);
    free(a.p);
    for (int bad = 1; bad <= 5; ++bad) {
        ptest_buf b = make_df(bad);
        vg_reader rb = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rb) && do_list(b.p, b.n, &l, err) == VG_ERR);
        if (P->recognise(&rb)) fprintf(stderr, "  bad %d recognised\n", bad);
        free(b.p);
    }

    /* ---- version 2 ---- */
    const vg_plugin *P1 = P;
    P = vg_plugin_find("ICODF", 2);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "ICODF 2\n");
    a = make_df(0);
    r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    stats[0] = 0;
    CHECK(round_trip("icodf2", a.p, a.n, &c, &rec, 60, stats) && strstr(stats, "2 stored, 2 deflated made again, 0 kept"));
    {
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P->record_kept(&rr) == 0);
        int has2 = 0;   /* the trailer's magic, within its last 64 bytes */
        for (size_t k = rec.n > 64 ? rec.n - 64 : 0; k + 8 <= rec.n; ++k) has2 |= memcmp(rec.p + k, "VGICODF2", 8) == 0;
        CHECK(has2);
    }
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 4);
    check_member(&l, &c, "COMMON.DF", D, 90000);
    check_member(&l, &c, "00.int", D + 100000, 33000);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("icodf2", a.p, a.n, 40);
    fuzz_record("icodf2", a.p, a.n, 80);
    free(a.p);
    for (int bad = 1; bad <= 8; ++bad) {
        ptest_buf b = make_df(bad);
        vg_reader rb = ptest_reader(&m, b.p, b.n);
        if (bad <= 5) { CHECK(!P->recognise(&rb)); free(b.p); continue; }
        /* version 1 takes it */
        CHECK(P1->recognise(&rb));
        if (bad == 6) {
            /* recognised (its table is ICO's), but the stream is not made again: refused, nothing kept */
            ptest_buf c2 = { 0 }, r2 = { 0 };
            vg_writer cw = ptest_writer(&c2), rw = ptest_writer(&r2);
            char e2[256] = "";
            CHECK(P->recognise(&rb) && P->decode(&rb, &cw, &rw, e2, sizeof e2) != VG_OK);
            if (e2[0]) fprintf(stderr, "  bad 6 refused: %s\n", e2);
            free(c2.p); free(r2.p);
        } else CHECK(!P->recognise(&rb));
        free(b.p);
    }
    /* a World of Goo 2 .anim.bin: a count of 2, then (count, offset) pairs from 0xDC; version 1 read it as one entry */
    {
        ptest_buf w = { 0 };
        uint32_t words[] = { 1, 0xDC, 0x1A, 0xF4, 0x50, 0x364, 0x22B, 0x724, 0x18F, 0x2128, 0x11 };
        for (size_t i = 0; i < sizeof words / sizeof words[0]; ++i) w32(&w, words[i]);
        while (w.n < 0x2128 + 0x11 + 200) w8(&w, (unsigned char)(w.n * 13));
        vg_reader rw2 = ptest_reader(&m, w.p, w.n);
        CHECK(P1->recognise(&rw2) && !P->recognise(&rw2));
        free(w.p);
    }
    /* ---- version 3 (arc-refpack-b): Info-ZIP's deflate (gzip -6), which made ICO's .DF streams ---- */
    const vg_plugin *P2 = P;
    P = vg_plugin_find("ICODF", 3);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "ICODF 3\n");
    {
        static const char T[] = "jail boy queen yorda shadows castle ";
        unsigned char *x = malloc(60000), *z = malloc(70000);
        uint64_t st = 12345;
        for (size_t i = 0; i < 60000; ++i) { st = st * 6364136223846793005ull + 1442695040888963407ull; x[i] = i % 97 < 60 ? (unsigned char)T[(i * 7 + i / 13) % 36] : (unsigned char)(st >> 56); }
        size_t zn = izip6(x, 60000, z, 70000);
        CHECK(zn == 25556 && fnv64(z, zn) == 0x155e5dfec48dd5daull);   /* GNU gzip 1.15 -6's deflate of it (the oracle) */
        /* an archive of that stream as a .DF and a stored file */
        ptest_buf ar = { 0 };
        w32(&ar, 2);
        unsigned char nm[32];
        memset(nm, 0, 32); memcpy(nm, "STGTEST.DF", 10); wbytes(&ar, nm, 32); w32(&ar, 2048); w32(&ar, (uint32_t)zn);
        uint32_t at2 = (uint32_t)((2048 + zn + 2047) & ~(size_t)2047);
        memset(nm, 0, 32); memcpy(nm, "00.int", 6); wbytes(&ar, nm, 32); w32(&ar, at2); w32(&ar, 5000);
        while (ar.n < 2048) w8(&ar, 0);
        wbytes(&ar, z, zn);
        while (ar.n < at2) w8(&ar, 0);
        wbytes(&ar, x, 5000);
        stats[0] = 0;
        CHECK(round_trip("icodf3", ar.p, ar.n, &c, &rec, 40, stats) && strstr(stats, "1 stored, 1 deflated made again, 0 kept"));
        CHECK(c.n == 65000 && memcmp(c.p, x, 60000) == 0);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P->record_kept(&rr) == 0 && rec.n < 4500);   /* (the table and the padding to the 2,048-byte boundaries) */
        fprintf(stderr, "  icodf3: record %zu, kept %llu\n", rec.n, (unsigned long long)P->record_kept(&rr));
        free(c.p); free(rec.p);
        /* version 2 refuses it (the zlib family does not make it); version 1 keeps it */
        const vg_plugin *P3 = P;
        P = P2;
        ptest_buf c2 = { 0 }, r2 = { 0 };
        vg_writer cw = ptest_writer(&c2), rw = ptest_writer(&r2);
        vg_reader ra = ptest_reader(&m, ar.p, ar.n);
        char e2[256] = "";
        CHECK(P->decode(&ra, &cw, &rw, e2, sizeof e2) != VG_OK);
        free(c2.p); free(r2.p);
        P = P3;
        /* version 2's exact archive (zlib streams, stored files) is version 3's too */
        ptest_buf a2 = make_df(0);
        CHECK(round_trip("icodf3-zlib", a2.p, a2.n, &c, &rec, 20, NULL));
        free(c.p); free(rec.p); free(a2.p);
        fuzz_record("icodf3", ar.p, ar.n, 40);
        free(ar.p); free(x); free(z);
    }
    return PTEST_DONE();
}
