/* test_bof4lz.c - the BOF4LZ plugin (src/plugins/bof4lz.c) and its codec (caplzh.h). A known answer (a stream of 2,048
 * bytes as the codec makes it, checked against a reference decoder that decodes all 1,821 of the game's streams), round
 * trips of synthetic textures (runs, text, noise, more than the 4096-byte window, a halving of the counts), a stream whose
 * matches the model would choose otherwise (exceptions in the record), what it must refuse (set bits after the end mark,
 * a byte after it, a size not a whole number of tiles, a cut stream), damage, and hostile records. Then real files given on
 * the command line (each a BOF4DAT kind-1 entry): made again, with their exceptions counted. */
#include <zlib.h>

#include "ppc.h"
#include "caplzh.h"

static const unsigned char KA[150] = {
    0xfd, 0xfa, 0x1d, 0xe8, 0x3d, 0xd0, 0x3d, 0xd0, 0x3b, 0xd0, 0x1e, 0xe8, 0x0e, 0x74, 0x07, 0xba, 0x03, 0xed, 0x0e, 0xcc,
    0x3b, 0x7b, 0xa4, 0xb5, 0xf9, 0xf8, 0x85, 0xc3, 0xb5, 0xa6, 0x2b, 0xf5, 0x03, 0x8d, 0x0d, 0xfb, 0x2f, 0x1d, 0xcb, 0x8f,
    0xf2, 0xa3, 0xfc, 0x28, 0x3f, 0x2a, 0x8f, 0xca, 0xa3, 0xf2, 0xa8, 0x3e, 0x6a, 0xf8, 0x68, 0xdc, 0xd4, 0x39, 0x8b, 0x57,
    0x6d, 0xdc, 0xd1, 0x7f, 0xd8, 0xd8, 0x29, 0xb3, 0x17, 0xad, 0xdc, 0xb0, 0xbd, 0x6f, 0xe8, 0x98, 0xc9, 0xb3, 0x16, 0xae,
    0x58, 0xbf, 0x6d, 0xef, 0x90, 0xd1, 0x93, 0x66, 0x2e, 0x58, 0xbe, 0x6e, 0xeb, 0x9e, 0xc1, 0xa3, 0x26, 0xce, 0x98, 0xbf,
    0x6c, 0xed, 0x96, 0xdd, 0x83, 0x46, 0x4e, 0x98, 0x6e, 0x2e, 0x5d, 0xb3, 0x79, 0xd7, 0xc0, 0x11, 0xe3, 0xa7, 0xcd, 0x5d,
    0xb2, 0x7a, 0xd3, 0xce, 0x01, 0xc3, 0xe5, 0xbf, 0xfc, 0x97, 0xff, 0xf2, 0x5f, 0xfe, 0xcb, 0x7f, 0xfd, 0xaf, 0xff, 0xf5,
    0xbf, 0xfe, 0xd7, 0xff, 0x1b, 0xff, 0x6f, 0x06, 0xf8, 0x01,
};

static void ka_data(unsigned char *d)
{
    for (int i = 0; i < 2048; i++) d[i] = (unsigned char)(i < 600 ? 0 : i < 1200 ? "BREATH OF FIRE IV "[i % 18] : (i * 7) & 0x3F);
}

/* the second known answer: 61,440 bytes of noise with 6-byte repeats at every distance (40,985 symbols: the counts are
 * halved), its stream 46,097 bytes, CRC-32 E70D55C5 (checked against the reference decoder as the first) */
static void ka2_data(unsigned char *d)
{
    uint32_t x = 12345;
    for (int i = 0; i < 61440;) {
        x = x * 1103515245u + 12345u;
        if (i > 4096 && (x >> 16) % 9 == 0) { int dist = 1 + (int)((x >> 4) % 4095); for (int k = 0; k < 6 && i < 61440; k++, i++) d[i] = d[i - dist]; }
        else d[i++] = (unsigned char)(x >> 24);
    }
}

#define KA3_N 117961u
#define KA3_CRC 0xae0e95a2u
static int recog(const unsigned char *p, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, p, n); return P->recognise(&r); }

/* a texture of n bytes: runs, repeats and some noise */
static unsigned char *texture(size_t n, unsigned seed)
{
    unsigned char *d = malloc(n);
    rs ^= seed;
    for (size_t i = 0; i < n;) {
        size_t run = 1 + rnd() % 300;
        unsigned k = (unsigned)(rnd() % 4);
        for (size_t j = 0; j < run && i < n; ++j, ++i)
            d[i] = k == 0 ? 0 : k == 1 ? (unsigned char)(i * 3) : k == 2 && i > 5000 ? d[i - 4100 + (rnd() % 3)] : (unsigned char)rnd();
    }
    return d;
}

static void round_one(const char *label, const unsigned char *s, size_t n, int want_exc)
{
    ptest_buf content, record;
    char stats[256] = "";
    CHECK(recog(s, n));
    int ok = round_trip(label, s, n, &content, &record, 40, stats);
    CHECK(ok && strstr(stats, "made again") != NULL);
    if (ok && want_exc >= 0) {
        int has = strstr(stats, " 0 exceptions") == NULL;
        CHECK(has == want_exc);
        if (has != want_exc) fprintf(stderr, "  %s: %s\n", label, stats);
    }
    listing l;
    char err[256];
    CHECK(do_list(s, n, &l, err) == VG_OK && l.n == 1 && l.m[0].where == VG_IN_CONTENT && l.m[0].size == content.n);
    free_listing(&l);
    free(content.p);
    free(record.p);
}

/* ---- version 2 (arc-capcom): the same streams with no exceptions, or refused ---- */
static void version2(caplzh *w)
{
    fprintf(stderr, "BOF4LZ 2\n");
    const vg_plugin *P1 = vg_plugin_find("BOF4LZ", 1), *P2 = vg_plugin_find("BOF4LZ", 2);
    CHECK(P1 && P2 && P2->record_kept && !P2->nsides);
    if (!P1 || !P2) return;
    P = P2;
    /* version 1's exact path carried: the known answers and a texture past the window, records of layout only */
    ptest_buf c, r, c1, r1;
    char err[256], stats[256];
    CHECK(round_trip("v2 known answer", KA, sizeof KA, &c, &r, 20, stats));
    { ptest_mem m; vg_reader rr = ptest_reader(&m, r.p, r.n); CHECK(P2->record_kept(&rr) == 0); }
    /* version 1's record refused by version 2, and version 2's by version 1 */
    P = P1;
    CHECK(do_decode(KA, sizeof KA, &c1, &r1, err) == VG_OK);
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(do_open(&cr, &rr, err) == NULL);                      /* v1 opens v2's record: no */
        vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        P = P2;
        CHECK(do_open(&cr1, &rr1, err) == NULL);                    /* v2 opens v1's record: no */
        CHECK(P2->record_kept(&rr1) == UINT64_MAX);
    }
    free(c.p); free(r.p); free(c1.p); free(r1.p);
    P = P2;
    unsigned char *t = texture(65536, 7), *s = malloc(65536 * 2 + 64);
    size_t sn = caplzh_encode(w, t, 65536, NULL, 0, s, 65536 * 2 + 64);
    CHECK(round_trip("v2 texture 65536", s, sn, &c, &r, 20, stats));
    CHECK(r.n < 200);
    free(c.p); free(r.p);
    /* a stream with exceptions: version 1 makes it (keeping them), version 2 refuses it */
    caplzh_exc e[2] = { { 2, 67, 1 }, { 40, 1, 0 } };
    memset(t, 0, 8192);
    size_t sn2 = caplzh_encode(w, t, 65536, e, 2, s, 65536 * 2 + 64);
    CHECK(sn2 != SIZE_MAX);
    P = P1;
    CHECK(do_decode(s, sn2, &c1, &r1, err) == VG_OK);
    free(c1.p); free(r1.p);
    P = P2;
    CHECK(do_decode(s, sn2, &c, &r, err) != VG_OK && strstr(err, "no encoder here makes this stream"));
    if (strstr(err, "no encoder") == NULL) fprintf(stderr, "  v2 exceptions: %s\n", err);
    /* a record of version 2 with record bytes in its segment is refused (built from version 1's record of a stream
     * with exceptions, magic changed: its segment keeps bytes) */
    P = P1;
    CHECK(do_decode(s, sn2, &c1, &r1, err) == VG_OK);
    if (r1.n >= 64) {
        memcpy(r1.p + r1.n - 64, "VGBF4LZ2", 8);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr = ptest_reader(&rm, r1.p, r1.n);
        P = P2;
        CHECK(do_open(&cr, &rr, err) == NULL);
        CHECK(P2->record_kept(&rr) == UINT64_MAX);
    }
    free(c1.p); free(r1.p);
    /* Capcom's tree (caplzh_variant 1): a texture of 262,144 bytes made by it, pinned by its CRC-32 (the value it gave when
     * it made 1,375 of the game's streams); LZHUF.C's tree makes another stream of the same texture. Version 2 makes it
     * with a record of layout only; version 1 keeps exceptions. */
    {
        unsigned char *t2 = texture(262144, 9), *s2 = malloc(600000), *s0 = malloc(600000);
        caplzh_variant(w, 1);
        size_t n1 = caplzh_encode(w, t2, 262144, NULL, 0, s2, 600000);
        caplzh_variant(w, 0);
        size_t n0 = caplzh_encode(w, t2, 262144, NULL, 0, s0, 600000);
        if (getenv("BOF4_PRINT_KA")) fprintf(stderr, "  variant 1: %zu bytes, crc %08lx\n", n1, crc32(0, s2, (uInt)n1));
        CHECK(n1 == KA3_N && crc32(0, s2, (uInt)n1) == KA3_CRC);
        CHECK(n0 != n1 || memcmp(s0, s2, n1) != 0);
        unsigned char *b2 = malloc(262144);
        CHECK(caplzh_decode(w, s2, n1, b2, 262144, NULL, 1) == 262144 && memcmp(b2, t2, 262144) == 0);
        free(b2);
        P = P2;
        CHECK(round_trip("v2 Capcom's tree", s2, n1, &c, &r, 20, stats));
        { ptest_mem m; vg_reader rr = ptest_reader(&m, r.p, r.n); CHECK(P2->record_kept(&rr) == 0); }
        free(c.p); free(r.p);
        P = P1;
        CHECK(do_decode(s2, n1, &c1, &r1, err) == VG_OK && strstr(err, " 0 exceptions") == NULL);
        free(c1.p); free(r1.p);
        /* LZHUF.C's stream of the same texture: version 2 makes it too (version 1's exact path, tree 0) */
        P = P2;
        CHECK(round_trip("v2 LZHUF.C's tree", s0, n0, &c, &r, 10, stats));
        free(c.p); free(r.p);
        free(t2); free(s2); free(s0);
    }
    free(t); free(s);
    P = P1;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BOF4LZ", getenv("BOF4LZ_VER") ? atoi(getenv("BOF4LZ_VER")) : 1);
    CHECK(P && P->decode && !P->nsides);
    if (!P) return PTEST_DONE();
    caplzh *w = caplzh_new();
    if (argc > 1) {
        int made = 0;
        unsigned long long all = 0, rec = 0;
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            ptest_buf content, record;
            char stats[256] = "";
            int ok = a && round_trip(argv[i], a, n, &content, &record, 4, stats);
            CHECK(ok && strstr(stats, "made again"));
            if (ok) { made++; all += n; rec += record.n; free(content.p); free(record.p); }
            if (!ok) fprintf(stderr, "  %s: %s\n", argv[i], stats);
            free(a);
        }
        fprintf(stderr, "  %d of %d made again, records %llu of %llu bytes\n", made, argc - 1, rec, all);
        caplzh_free(w);
        return PTEST_DONE();
    }
    fprintf(stderr, "BOF4LZ\n");
    /* the known answer */
    unsigned char d[2048], out[8192], back[4096];
    ka_data(d);
    size_t n = caplzh_encode(w, d, 2048, NULL, 0, out, sizeof out);
    CHECK(n == sizeof KA && memcmp(out, KA, n) == 0);
    size_t used = 0;
    CHECK(caplzh_decode(w, KA, sizeof KA, back, sizeof back, &used, 1) == 2048 && used == sizeof KA && memcmp(back, d, 2048) == 0);
    round_one("known answer", KA, sizeof KA, 0);
    {
        unsigned char *d2 = malloc(61440), *o2 = malloc(1 << 17), *b2 = malloc(61440);
        ka2_data(d2);
        size_t n2 = caplzh_encode(w, d2, 61440, NULL, 0, o2, 1 << 17);
        CHECK(n2 == 46097 && crc32(0, o2, (uInt)n2) == 0xE70D55C5u);
        CHECK(caplzh_decode(w, o2, n2, b2, 61440, NULL, 1) == 61440 && memcmp(b2, d2, 61440) == 0);
        round_one("known answer 2", o2, n2, 0);
        free(d2); free(o2); free(b2);
    }
    /* textures: one tile, several, past the window, long enough to halve the counts (the root reaches 0x8000) */
    static const size_t sizes[4] = { 2048, 6144, 65536, 262144 };
    for (int k = 0; k < 4; ++k) {
        unsigned char *t = texture(sizes[k], (unsigned)k + 1);
        unsigned char *s = malloc(sizes[k] * 2 + 64);
        size_t sn = caplzh_encode(w, t, sizes[k], NULL, 0, s, sizes[k] * 2 + 64);
        char label[32];
        snprintf(label, sizeof label, "texture %zu", sizes[k]);
        round_one(label, s, sn, 0);
        if (k == 3) {
            /* exceptions: items the model makes matches made literals */
            caplzh_exc e[20];
            size_t ne = 0;
            for (unsigned q = 0; q < 20; ++q) e[ne++] = (caplzh_exc){ 3 * q + 1, 1, 0 };   /* literals, wherever the model matches */
            memset(t, 0, 4096);   /* (zeros first: the model matches every item after the first) */
            e[0] = (caplzh_exc){ 0, 1, 0 };   /* (no exception: the model's literal) */
            e[1] = (caplzh_exc){ 2, 67, 1 };  /* the zeros' match at distance 2, not 1 */
            unsigned char *s2 = malloc(sizes[k] * 2 + 64);
            size_t sn2 = caplzh_encode(w, t, sizes[k], e, ne, s2, sizes[k] * 2 + 64);
            CHECK(sn2 != SIZE_MAX && sn2 <= sizes[k] * 2 + 64);
            unsigned char *dec2 = malloc(sizes[k]);
            CHECK(caplzh_decode(w, s2, sn2, dec2, sizes[k], NULL, 1) == sizes[k] && memcmp(dec2, t, sizes[k]) == 0);
            caplzh_exc *got;
            size_t ng;
            CHECK(caplzh_exceptions(w, s2, sn2, t, sizes[k], &got, &ng) == 0);
            /* (an item the model takes as a literal anyway is no exception: only the ones it would have matched count) */
            CHECK(ng == 19 && got[0].item == 2 && got[0].len == 67 && got[0].pos == 1);
            if (ng != 19) fprintf(stderr, "  %zu exceptions found\n", ng);
            free(got);
            round_one("texture with exceptions", s2, sn2, ng > 0);
            free(dec2);
            free(s2);
            /* refusals */
            ptest_buf b = { 0 };
            wbytes(&b, s, sn);
            unsigned last = b.p[sn - 1];
            int hi = 7;
            while (hi >= 0 && !((last >> hi) & 1)) --hi;
            if (hi < 7) { b.p[sn - 1] |= (unsigned char)(0x80); CHECK(!recog(b.p, b.n)); b.p[sn - 1] = (unsigned char)last; }
            w8(&b, 0);                                   /* a byte after the end mark */
            CHECK(!recog(b.p, b.n));
            b.n -= 2;                                    /* cut */
            CHECK(!recog(b.p, b.n));
            free(b.p);
            /* damage */
            int still = 0;
            unsigned char *db = malloc(1u << 20);
            for (int r = 0; r < 200; ++r) {
                ptest_buf x = { 0 };
                wbytes(&x, s, sn);
                x.p[rnd() % x.n] ^= (unsigned char)(1 + rnd() % 255);
                {   /* (arc-recmem, 12-23) the count-only measure through a window answers as the decode does */
                    ptest_mem mm;
                    vg_reader rr = ptest_reader(&mm, x.p, x.n);
                    size_t u1 = 0, u2 = 0;
                    const size_t m1 = caplzh_measure(w, &rr, 1u << 20, &u1, 1), m2 = caplzh_decode(w, x.p, x.n, db, 1u << 20, &u2, 1);
                    CHECK(m1 == m2 && (m1 == SIZE_MAX || u1 == u2));
                }
                if (recog(x.p, x.n)) {
                    ++still;
                    ptest_buf c2, r2;
                    char st[256];
                    round_trip("damaged", x.p, x.n, &c2, &r2, 2, st);
                    free(c2.p); free(r2.p);
                }
                free(x.p);
            }
            free(db);
            fprintf(stderr, "  bof4lz: %d of 200 damaged streams still decode (each made again)\n", still);
        }
        free(t);
        free(s);
    }
    /* a size that is not a whole number of tiles */
    {
        unsigned char t[3000];
        memset(t, 0, sizeof t);
        size_t sn = caplzh_encode(w, t, sizeof t, NULL, 0, out, sizeof out);
        CHECK(!recog(out, sn));
        CHECK(caplzh_decode(w, out, sn, back, sizeof back, NULL, 1) == sizeof t);
    }
    /* an exception that does not fit: refused by the encoder */
    {
        caplzh_exc e = { 0, 5, 3 };   /* a match at the first byte */
        CHECK(caplzh_encode(w, d, 2048, &e, 1, out, sizeof out) == SIZE_MAX);
        caplzh_exc e2 = { 99999, 1, 0 };   /* past the last item */
        CHECK(caplzh_encode(w, d, 2048, &e2, 1, out, sizeof out) == SIZE_MAX);
    }
    /* hostile records: the known answer's record with every byte flipped is refused or makes the stream exactly */
    {
        ptest_buf content, record;
        char err[256];
        CHECK(do_decode(KA, sizeof KA, &content, &record, err) == VG_OK);
        int refused = 0, same = 0;
        for (size_t i = 0; i < record.n; ++i) {
            for (int bit = 0; bit < 8; bit += 3) {
                record.p[i] ^= (unsigned char)(1 << bit);
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
                void *e = do_open(&cr, &rr, err);
                if (!e) refused++;
                else {
                    uint64_t sz = do_size(&cr, &rr, err);
                    unsigned char *o = sz != UINT64_MAX && sz < (1u << 20) ? malloc((size_t)sz + 1) : NULL;
                    if (!o || P->encode(e, 0, o, (size_t)sz, err, sizeof err) != VG_OK) refused++;
                    else if (sz == sizeof KA && memcmp(o, KA, sizeof KA) == 0) same++;
                    else refused++;   /* (a record that still reads makes some stream: never a crash) */
                    free(o);
                    P->encoder_close(e);
                }
                record.p[i] ^= (unsigned char)(1 << bit);
            }
        }
        fprintf(stderr, "  bof4lz: flipped records: %d refused or other, %d the same stream\n", refused, same);
        free(content.p);
        free(record.p);
    }
    version2(w);
    caplzh_free(w);
    return PTEST_DONE();
}
