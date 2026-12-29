/* test_ozlb3.c - OZLB version 3 (src/plugins/ozlb.c, arc-lzo8): Naughty Dog's oZlB files whose LZO1X chunks are made
 * exactly, with no fallback, by lzo1x1's carried dictionary (LZO 1.08's lzo1x_1 with its work memory reused uncleared
 * over every chunk, each read into the same buffer). Known answers of the carried compressor: four k8gen.h inputs cut in
 * 32 KiB chunks whose streams, as LZO 1.08 made them that way (run once in scratch as a black-box oracle: total length and
 * FNV-1a of the streams back to back), lzo1x1_compress_dict makes again (two of them differ with a fresh dictionary per
 * chunk). Files: chunks made so, a stored chunk (its size word that stream's length: the tool compressed it too), zero
 * words before a chunk, padding that is not zeros and a tail that is not zeros (versions 1 and 2's exact paths) round-trip
 * with no ops in the record and record_kept 0; REFUSED: chunks made with a fresh dictionary each or by another
 * compressor, every gap counted, and a chunk with bytes after its stream's end; each version refuses the other's record;
 * damaged files and records. Then real files on the command line. */
#include "lzo1x1.h"

#include "ppc.h"

#include "k8gen.h"

typedef struct ka { int kind; size_t n; uint64_t total, fnv; } ka;
static const ka KA[] = {
    { 0, 3 * 32768 + 5000, 29475, 0x3c96cdb8f5f089b4ull },
    { 1, 4 * 32768, 44774, 0xb4d1f4c042cb84fbull },
    { 2, 2 * 32768 + 77, 41608, 0xc9c41446a23aeb7cull },
    { 3, 3 * 32768, 42197, 0xf85ccb10b322d6b1ull },
};

static void known_answers(void)
{
    static unsigned char d[200000], o[1 << 17];
    static uint32_t dic[LZO1X1_SLOTS];
    int bad = 0, fresh_differs = 0;
    for (size_t t = 0; t < sizeof KA / sizeof KA[0]; ++t) {
        k8_make(KA[t].kind, KA[t].n, d);
        memset(dic, 0, sizeof dic);
        uint64_t h = 0xcbf29ce484222325ull, total = 0;
        for (size_t at = 0; at < KA[t].n; at += 32768) {
            size_t k = KA[t].n - at < 32768 ? KA[t].n - at : 32768;
            size_t m = lzo1x1_compress_dict(d + at, k, o, sizeof o, dic);
            for (size_t i = 0; i < m; ++i) { h ^= o[i]; h *= 0x100000001b3ull; }
            total += m;
            static unsigned char f[1 << 17];
            size_t fm = lzo1x1_compress(d + at, k, f, sizeof f);
            if (fm != m || memcmp(f, o, m)) fresh_differs++;
        }
        if (total != KA[t].total || h != KA[t].fnv) { bad++; fprintf(stderr, "  carried known answer %zu: %llu bytes, want %llu\n", t, (unsigned long long)total, (unsigned long long)KA[t].total); }
    }
    CHECK(bad == 0);
    CHECK(fresh_differs > 0);   /* (the carried dictionary matters) */
}

/* an oZlB file of data[0, n) in 32 KiB chunks: chunk k stored when bit k of stored; made with a fresh dictionary (bit k of
 * fresh) or by ppc.h's greedy writer (bit k of greedy) instead of the carried one; zw zero words before chunk 1; the
 * padding after chunk 0 not zeros when padnz; a tail of `tail` bytes, not zeros when tailnz; bytes after chunk 2's stream
 * when after */
typedef struct oopt { unsigned stored, fresh, greedy; int zw, padnz, tailnz, after; size_t tail; } oopt;

static ptest_buf make_ozlb(const unsigned char *data, size_t n, const oopt *o)
{
    ptest_buf b = { 0 };
    static uint32_t dic[LZO1X1_SLOTS];
    memset(dic, 0, sizeof dic);
    unsigned char *s = malloc(LZO1X1_BOUND(32768) + 8);
    wbytes(&b, "oZlB", 4); w32(&b, (uint32_t)n);
    unsigned k = 0;
    for (size_t at = 0; at < n; at += 32768, ++k) {
        size_t c = n - at < 32768 ? n - at : 32768;
        size_t m = lzo1x1_compress_dict(data + at, c, s, LZO1X1_BOUND(32768), dic);   /* (the dictionary goes on for every chunk) */
        if (k == 1) for (int z = 0; z < o->zw; ++z) w32(&b, 0);
        if ((o->stored >> k) & 1) { CHECK(c == 32768 && m >= 32768); w32(&b, (uint32_t)m); wbytes(&b, data + at, 32768); }
        else {
            ptest_buf alt = { 0 };
            if ((o->fresh >> k) & 1) { m = lzo1x1_compress(data + at, c, s, LZO1X1_BOUND(32768)); }
            else if ((o->greedy >> k) & 1) { lzo1x(&alt, data + at, c); memcpy(s, alt.p, alt.n); m = alt.n; }
            free(alt.p);
            size_t extra = o->after && k == 2 ? 3 : 0;
            w32(&b, (uint32_t)(m + extra));
            wbytes(&b, s, m);
            for (size_t e = 0; e < extra; ++e) w8(&b, 0x5a);
        }
        if (at + c < n) while (b.n & 3) w8(&b, o->padnz && k == 0 ? 0xEE : 0);
    }
    for (size_t t = 0; t < o->tail; ++t) w8(&b, o->tailnz && t == o->tail / 2 ? 7 : 0);
    free(s);
    return b;
}

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *rec)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, rec->p, rec->n);
    return Q->record_kept ? Q->record_kept(&r) : UINT64_MAX - 1;
}

static unsigned char *D;
static const size_t DN = 5 * 32768 + 1234;

static void case_ozlb3(void)
{
    char err[512], stats[256];
    /* chunks 0 to 5: carried lzo1x_1; chunk 1 incompressible and stored; zero words before chunk 1; padding after
     * chunk 0 not zeros; a tail of 1,000 bytes not zeros */
    oopt o = { 0x2, 0, 0, 3, 1, 1, 0, 1000 };
    ptest_buf a = make_ozlb(D, DN, &o);
    ptest_buf c, rec;
    stats[0] = 0;
    CHECK(round_trip("ozlb3", a.p, a.n, &c, &rec, 80, stats));
    CHECK(strstr(stats, "6 chunks: 5 LZO1X by lzo1x_1 with the carried dictionary, 1 stored (1 of them stating that stream's length)") != NULL);
    fprintf(stderr, "  ozlb3: %zu bytes, content %zu, record %zu: %s\n", a.n, c.n, rec.n, stats);
    CHECK(c.n == DN && memcmp(c.p, D, DN) == 0);
    CHECK(rec.n < 1200);              /* (the index and the non-zero padding and tail: no stream bytes) */
    CHECK(kept_of(P, &rec) == 0);
    /* each version refuses the other's record */
    {
        const vg_plugin *P2 = vg_plugin_find("OZLB", 2);
        ptest_buf c2 = { 0 }, r2 = { 0 };
        const vg_plugin *keep = P; P = P2;
        CHECK(do_decode(a.p, a.n, &c2, &r2, err) == VG_OK);
        P = keep;
        ptest_mem cm, rm, cm2, rm2;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        vg_reader cr2 = ptest_reader(&cm2, c2.p, c2.n), rr2 = ptest_reader(&rm2, r2.p, r2.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        CHECK(P->encoder_open(&cr2, &rr2, err, sizeof err) == NULL);
        CHECK(kept_of(P, &r2) == UINT64_MAX);
        CHECK(kept_of(P2, &r2) > 0);
        free(c2.p); free(r2.p);
    }
    free(c.p); free(rec.p);
    fuzz_archive("ozlb3", a.p, a.n, 60);
    fuzz_record("ozlb3", a.p, a.n, 120);
    free(a.p);
    /* refused, where version 2 falls back: a fresh dictionary per chunk (chunks 2 and 4) and another compressor's
     * stream (chunk 3), every gap counted; then a chunk with bytes after its stream's end */
    {
        oopt g = { 0x2, 0x14, 0x8, 0, 0, 0, 0, 0 };
        ptest_buf x = make_ozlb(D, DN, &g);
        ptest_buf c3 = { 0 }, r3 = { 0 };
        CHECK(do_decode(x.p, x.n, &c3, &r3, err) == VG_ERR && strstr(err, "3 of 5 LZO1X chunks") && strstr(err, "gaps"));
        if (!strstr(err, "3 of 5 LZO1X chunks")) fprintf(stderr, "  refused: %s\n", err);
        free(c3.p); free(r3.p);
        const vg_plugin *keep = P; P = vg_plugin_find("OZLB", 2);
        CHECK(do_decode(x.p, x.n, &c3, &r3, err) == VG_OK);   /* (version 2 kept them: its model and ops) */
        P = keep;
        free(c3.p); free(r3.p);
        free(x.p);
        oopt h = { 0x2, 0, 0, 0, 0, 0, 1, 0 };
        x = make_ozlb(D, DN, &h);
        CHECK(do_decode(x.p, x.n, &c3, &r3, err) == VG_ERR && strstr(err, "1 of 5 LZO1X chunks"));
        free(c3.p); free(r3.p);
        free(x.p);
    }
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("OZLB", 3);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open && P->record_kept);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "OZLB 3\n");
    known_answers();
    /* the data: words, copies, then random bytes (chunk 1: incompressible), then words again */
    D = malloc(DN);
    k8_make(0, 32768, D);
    for (size_t i = 32768; i < 65536; ++i) D[i] = (unsigned char)rnd();
    k8_make(1, DN - 65536, D + 65536);
    case_ozlb3();
    free(D);
    return PTEST_DONE();
}
