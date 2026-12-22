/* test_scivol.c - the SCIVOL plugin (src/plugins/scivol.c) and SCI's codecs (src/plugins/scicomp.c). Codecs: round
 * trips of LZW and LZW1 under several plans (a reset first, resets after given codes, SCI0's every-3839-codes rule, the
 * end code or none, zero bytes after) and of Huffman with a tree that escapes; streams cut short refused. Volumes: an
 * SCI0 volume (stored, LZW long enough to reset, Huffman with and without stray bits after its end), an SCI1 volume
 * (LZW1 with named resets and zero bytes after it, a picture's LZW1 whose stored layout is smaller than its header
 * says, Huffman), a resource met twice, a stream no plan makes (kept), damaged volumes and records; then real volumes
 * given on the command line. */
#include "scicomp.h"

#include "ppc.h"

static unsigned char *TEXT;
static const size_t TEXT_N = 60000;

static void make_sources(void)
{
    static const char *words[] = { "(instance ", "egoActions ", "of Code", ")\n", "(method (doit)", " (super doit:)", "\t", "rosella " };
    TEXT = malloc(TEXT_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
}

/* a small Huffman tree: 'e' (0), ' ' (100), 't' (101), escape (11) */
static const unsigned char TREE[] = { 6, 0, 0, 0x12, 'e', 0, 0, 0x10, 0, 0x12, ' ', 0, 't', 0 };

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }
#define KA_N0 3068
#define KA_H0 0xfcbde8fda384c16full
#define KA_N1 3068
#define KA_H1 0x68542837cee21099ull

static ptest_buf lzw(int kind, const unsigned char *d, size_t n, const scilzw_plan *pl)
{
    scilzw *w = scilzw_new();
    ptest_buf o = { 0 };
    o.cap = n * 2 + 64;
    o.p = malloc(o.cap);
    o.n = scilzw_encode(w, kind, d, n, pl, o.p, o.cap);
    scilzw_free(w);
    return o;
}

static ptest_buf huf(const unsigned char *d, size_t n, int stray)
{
    ptest_buf o = { 0 };
    o.cap = n * 3 + 64;
    o.p = malloc(o.cap);
    o.n = scihuf_encode(TREE, sizeof TREE, d, n, 1, o.p, o.cap);
    if (stray) o.p[o.n - 1] |= 1;   /* (the escape of 0 ends in zero bits: a stray bit after them) */
    return o;
}

static void case_codecs(void)
{
    scilzw *w = scilzw_new();
    static scilzw_info inf;
    unsigned char *out = malloc(TEXT_N + 1);
    uint32_t ep[2] = { 700, 2000 };
    scilzw_plan plans[] = {
        { 1, 1, 0, 3839, 0, NULL }, { 0, 1, 2, 0, 3, ep }, { 0, 0, 0, 0, 0, NULL }, { 1, 1, 1, 900, 0, ep },
    };
    for (int kind = 0; kind < 2; ++kind)
        for (int p = 0; p < 4; ++p) {
            ptest_buf s = lzw(kind, TEXT, TEXT_N, &plans[p]);
            size_t u = scilzw_decode(w, kind, s.p, s.n, out, TEXT_N, &inf);
            CHECK(u != SIZE_MAX && u + plans[p].pad == s.n && inf.made == TEXT_N && memcmp(out, TEXT, TEXT_N) == 0);
            CHECK(inf.lead == plans[p].lead && inf.ended == plans[p].end);
            if (p == 1) CHECK(inf.nepochs >= 2 && inf.epoch[0] == 700 && inf.epoch[1] == 2000);
            if (p == 0) { CHECK(inf.nepochs >= 1); for (uint32_t k = 0; k < inf.nepochs; ++k) CHECK(inf.epoch[k] == 3839); }
            /* the same plan back from what decode saw makes the same stream */
            scilzw_plan again = { inf.lead, inf.ended, inf.nepochs, 0, (uint32_t)(s.n - u), inf.epoch };
            ptest_buf t = lzw(kind, TEXT, TEXT_N, &again);
            CHECK(t.n == s.n && memcmp(t.p, s.p, s.n) == 0);
            /* cut short: refused (no end, not all bytes) */
            CHECK(scilzw_decode(w, kind, s.p, s.n / 2, out, TEXT_N, &inf) == SIZE_MAX);
            free(s.p); free(t.p);
        }
    /* known answers: the widths change where SCI0's and SCI1's decoders change them */
    {
        scilzw_plan pl = { 1, 1, 0, 3839, 0, NULL }, p1 = { 0, 1, 0, 0, 0, NULL };
        ptest_buf a = lzw(SCI_LZW0, TEXT, 20000, &pl), b = lzw(SCI_LZW1, TEXT, 20000, &p1);
        uint64_t ha = fnv(a.p, a.n), hb = fnv(b.p, b.n);
        CHECK(a.n == KA_N0 && ha == KA_H0 && b.n == KA_N1 && hb == KA_H1);
        if (a.n != KA_N0 || ha != KA_H0 || b.n != KA_N1 || hb != KA_H1) fprintf(stderr, "  lzw0 %zu 0x%016llxull, lzw1 %zu 0x%016llxull\n", a.n, (unsigned long long)ha, b.n, (unsigned long long)hb);
        free(a.p); free(b.p);
    }
    /* Huffman */
    unsigned char txt[3000];
    for (size_t i = 0; i < sizeof txt; ++i) txt[i] = "eeee tt eXe Q"[rnd() % 13];
    ptest_buf h = huf(txt, sizeof txt, 0);
    CHECK(scihuf_decode(h.p, h.n, out, sizeof txt) == h.n && memcmp(out, txt, sizeof txt) == 0);
    CHECK(scihuf_decode(h.p, h.n / 2, out, sizeof txt) == SIZE_MAX);
    unsigned char zero = 0;
    CHECK(scihuf_encode(TREE, sizeof TREE, &zero, 1, 1, out, 100) == SIZE_MAX);   /* the terminator as a byte */
    free(h.p);
    free(out);
    scilzw_free(w);
}

typedef struct vres { unsigned type, number, method; const unsigned char *d; size_t n; size_t claim; ptest_buf s; } vres;

static ptest_buf volume(vres *r, int nr, int sci1)
{
    ptest_buf v = { 0 };
    for (int i = 0; i < nr; ++i) {
        const unsigned char *p = r[i].s.p ? r[i].s.p : r[i].d;
        size_t n = r[i].s.p ? r[i].s.n : r[i].n;
        size_t us = r[i].claim ? r[i].claim : r[i].n;
        if (sci1) { w8(&v, 0x80 | r[i].type); w16(&v, r[i].number); }
        else w16(&v, r[i].type << 11 | r[i].number);
        w16(&v, (unsigned)n + 4); w16(&v, (unsigned)us); w16(&v, r[i].method);
        wbytes(&v, p, n);
    }
    return v;
}

static void check_volume(const char *label, vres *r, int nr, int sci1, const char *want)
{
    ptest_buf v = volume(r, nr, sci1);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, v.p, v.n);
    CHECK(P->recognise(&rd));
    listing l;
    char err[256];
    CHECK(do_list(v.p, v.n, &l, err) == VG_OK && l.order_ok);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip(label, v.p, v.n, &c, &rec, 60, stats));
    if (!strstr(stats, want)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted %s)\n", label, stats, want); }
    static const char *const T[] = { "view", "pic", "script", "text", "sound" };
    for (int i = 0; i < nr; ++i) {
        char name[32];
        snprintf(name, sizeof name, "%s.%03u", T[r[i].type], r[i].number);
        const lmember *x = find_member(&l, name);
        if (i > 0 && r[i].type == r[i - 1].type && r[i].number == r[i - 1].number) { strcat(name, "~2"); x = find_member(&l, name); }
        CHECK(x != NULL);
        if (x) check_member(&l, &c, x->path, r[i].d, r[i].n);
    }
    fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu: %s\n", label, v.n, c.n, rec.n, stats);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive(label, v.p, v.n, 120);
    fuzz_record(label, v.p, v.n, 200);
    free(v.p);
}

static void case_sci0(void)
{
    scilzw_plan sci0 = { 1, 1, 0, 3839, 0, NULL };
    unsigned char txt[3000];
    for (size_t i = 0; i < sizeof txt; ++i) txt[i] = "eeee tt eXe Q"[rnd() % 13];
    vres r[] = {
        { 2, 12, 1, TEXT, 30000, 0, { 0 } },          /* LZW, resets */
        { 3, 300, 2, txt, 3000, 0, { 0 } },           /* Huffman */
        { 3, 301, 2, txt + 500, 2000, 0, { 0 } },     /* Huffman, a stray bit after it */
        { 0, 5, 0, TEXT + 7, 900, 0, { 0 } },         /* stored */
        { 0, 5, 1, TEXT + 99, 4000, 0, { 0 } },       /* met twice */
        { 4, 1, 1, TEXT + 5, 3000, 0, { 0 } },        /* LZW no plan makes (a code changed, still valid) */
    };
    r[0].s = lzw(SCI_LZW0, r[0].d, r[0].n, &sci0);
    r[1].s = huf(r[1].d, r[1].n, 0);
    r[2].s = huf(r[2].d, r[2].n, 1);
    r[4].s = lzw(SCI_LZW0, r[4].d, r[4].n, &sci0);
    /* a stream whose second code is a literal where the dictionary had a longer string: decodes alike, no plan makes it */
    {
        ptest_buf t = { 0 };
        t.cap = 9000; t.p = calloc(1, t.cap);
        /* by hand: reset, then every byte as a literal (9 bits, LSB first) for 30 bytes, then the end */
        uint64_t pos = 0;
        unsigned codes[40];
        int nc = 0;
        codes[nc++] = 256;
        for (int i = 0; i < 30; ++i) codes[nc++] = TEXT[5 + i];
        codes[nc++] = 257;
        for (int k = 0; k < nc; ++k) for (int b = 0; b < 9; ++b, ++pos) if (codes[k] >> b & 1) t.p[pos >> 3] |= (unsigned char)(1u << (pos & 7));
        t.n = (size_t)((pos + 7) >> 3);
        r[5].n = 30;
        r[5].s = t;
    }
    check_volume("sci0", r, 6, 0, "1 stored, 2 LZW made again (0 resets named), 2 Huffman (1 with their last byte kept), 1 kept");
    for (int i = 0; i < 6; ++i) free(r[i].s.p);
}

static void case_sci1(void)
{
    uint32_t ep[1] = { 1234 };
    scilzw_plan named = { 0, 1, 1, 0, 3, ep }, plain = { 0, 1, 0, 0, 2, NULL };
    unsigned char txt[2000];
    for (size_t i = 0; i < sizeof txt; ++i) txt[i] = "eeee tt eXe Q"[rnd() % 13];
    vres r[] = {
        { 0, 100, 2, TEXT, 40000, 0, { 0 } },            /* LZW1, a reset named, 3 zero bytes after */
        { 1, 100, 4, TEXT + 50, 5000, 6200, { 0 } },     /* a picture's LZW1: its stored layout, 5000 bytes, of 6200 */
        { 3, 7, 1, txt, 2000, 0, { 0 } },                /* Huffman */
        { 4, 9, 0, TEXT + 11, 500, 0, { 0 } },           /* stored */
    };
    r[0].s = lzw(SCI_LZW1, r[0].d, r[0].n, &named);
    r[1].s = lzw(SCI_LZW1, r[1].d, r[1].n, &plain);
    r[2].s = huf(r[2].d, r[2].n, 0);
    check_volume("sci1", r, 4, 1, "1 stored, 2 LZW made again (1 resets named), 1 Huffman (0 with their last byte kept), 0 kept");
    for (int i = 0; i < 4; ++i) free(r[i].s.p);
}

static void case_refusals(void)
{
    char err[256];
    vres r[] = { { 2, 1, 1, TEXT, 3000, 0, { 0 } } };
    scilzw_plan sci0 = { 1, 1, 0, 3839, 0, NULL };
    r[0].s = lzw(SCI_LZW0, r[0].d, r[0].n, &sci0);
    r[0].claim = 3001;   /* decodes to fewer bytes than its header says */
    ptest_buf v = volume(r, 1, 0);
    ptest_buf c, rec;
    CHECK(do_decode(v.p, v.n, &c, &rec, err) == VG_ERR && strstr(err, "does not decode"));
    free(c.p); free(rec.p);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, v.p, v.n - 1);
    CHECK(!P->recognise(&rd));   /* the walk does not end at the end */
    rd = ptest_reader(&m, v.p, v.n);
    CHECK(!P->recognise(&rd));   /* one resource: too little to tell a volume */
    {   /* MechWarrior 4's 10-byte "{handle}" record: one stored SCI0 resource of 2 bytes, not recognised; two such are */
        static const unsigned char h[20] = { 0x0c, 0, 6, 0, 2, 0, 0, 0, 0, 0, 0x0d, 0, 6, 0, 2, 0, 0, 0, 1, 0 };
        ptest_mem m2;
        vg_reader r2 = ptest_reader(&m2, h, 10);
        CHECK(!P->recognise(&r2));
        r2 = ptest_reader(&m2, h, 20);
        CHECK(P->recognise(&r2));
    }
    {   /* SCI1 headers, one type byte without its top bit: no header kind walks it */
        vres q[] = { { 0, 3, 0, TEXT, 40, 0, { 0 } }, { 1, 4, 0, TEXT + 40, 40, 0, { 0 } } };
        ptest_buf v1 = volume(q, 2, 1);
        ptest_mem m1;
        vg_reader r1 = ptest_reader(&m1, v1.p, v1.n);
        CHECK(P->recognise(&r1));
        v1.p[9 + 40] &= 0x7F;
        CHECK(!P->recognise(&r1));
        free(v1.p);
    }
    {   /* two resources, the first with a method no SCI0 volume has */
        vres r2[2] = { r[0], r[0] };
        r2[1].claim = 0;
        ptest_buf v2 = volume(r2, 2, 0);
        ptest_mem m2;
        vg_reader rd2 = ptest_reader(&m2, v2.p, v2.n);
        CHECK(P->recognise(&rd2));
        v2.p[6] = 9;
        CHECK(!P->recognise(&rd2));
        free(v2.p);
    }
    free(v.p);
    free(r[0].s.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SCIVOL", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); free(TEXT); return PTEST_DONE(); }
    fprintf(stderr, "SCI resource volumes\n");
    case_codecs();
    case_sci0();
    case_sci1();
    case_refusals();
    free(TEXT);
    return PTEST_DONE();
}
