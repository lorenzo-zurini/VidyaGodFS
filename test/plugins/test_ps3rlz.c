/* test_ps3rlz.c - Sony's RLZ codec (src/plugins/rlz.h) and the PS3RLZ plugin (src/plugins/ps3rlz.c).
 * Codec: round trips of several kinds of data for every type byte; the encoder's bytes pinned by known answers (recorded
 * once rlz_encode had made all 82 streams of the PS3 system software's two .LZRC files bit for bit from their items);
 * Sony's encoder's choices at each length's distance ceiling and the window's edge; stored streams; streams cut short or
 * reaching before their start refused. Plugin: a 2RLZ file of three streams (two coded, one stored) made with the
 * predicted items (no corrections), one with items the prediction does not give (corrections), one whose last byte
 * another coder would write (kept), damaged files and records; then real files given on the command line. */
#include "rlz.h"
#include "segrec.h"

#include "ppc.h"

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

static unsigned char D[300000];

static void make(void)
{
    static const char *w[] = { "caption ", "font ", "\x55\x55\x55\x55\x55\x55", "\x00\x00\xfd\xff", "glyph", "\x03\x00", "  " };
    size_t i = 0;
    while (i < sizeof D) {
        int k = (int)(rnd() % 8);
        if (k == 7) { D[i++] = (unsigned char)rnd(); continue; }
        size_t L = k == 3 ? 4 : k == 5 ? 2 : strlen(w[k]);
        for (size_t j = 0; j < L && i < sizeof D; ++j) D[i++] = (unsigned char)w[k][j];
    }
}

/* the items: Sony's encoder's choices, or the predictor's with every n-th item turned into a literal */
typedef struct { rlz_pred *p; int every; long k; } pfeed;
static int nx_pred(void *u, uint64_t pos, rlz_item *it)
{
    pfeed *f = u;
    *it = rlz_predict_at(f->p, pos);
    if (f->every && ++f->k % f->every == 0) it->len = 1, it->dist = 0;
    return 0;
}

static size_t enc(const unsigned char *d, size_t n, int type, int every, unsigned char *out, size_t cap)
{
    pfeed f = { rlz_pred_new(d, n), every, 0 };
    size_t m = rlz_encode(d, n, type, nx_pred, &f, out, cap);
    rlz_pred_free(f.p);
    return m;
}

typedef struct { rlz_item it[64]; uint64_t pos[64]; int n; } items;
static int got(void *u, uint64_t pos, rlz_item it) { items *s = u; if (s->n < 64) { s->it[s->n] = it; s->pos[s->n] = pos; } s->n++; return 0; }

#define KA_N1 38827
#define KA_H1 0x0f662c401a30c062ull
#define KA_N2 2151
#define KA_H2 0x4754eb0bfd7a4326ull

static void case_codec(void)
{
    unsigned char *s = malloc(400000), *o = malloc(300001);
    static const size_t sizes[] = { 0, 1, 2, 3, 4, 5, 255, 256, 300, 4096, 70000, 300000 };
    int bad = 0;
    for (int type = 0; type < 8; ++type)
        for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
            size_t n = sizes[k];
            const unsigned char *d = n < 200000 ? D + (k * 37) % 1000 : D;
            size_t m = enc(d, n, type, type == 3 ? 5 : 0, s, 400000);
            int t; uint64_t dn = 0;
            o[n] = 0xA5;
            if (m > 400000 || rlz_decode(s, m, o, n, &t, &dn, NULL, NULL) != m || t != type || dn != n || memcmp(o, d, n) || o[n] != 0xA5) {
                ++bad;
                fprintf(stderr, "  type %d size %zu\n", type, n);
            }
        }
    CHECK(bad == 0);
    /* a run compresses to a few bytes; the room exactly the decoded size; one byte less refused */
    unsigned char z[5000];
    memset(z, 0x55, sizeof z);
    size_t m = enc(z, sizeof z, 6, 0, s, 400000);
    int t; uint64_t dn;
    CHECK(m < 40 && rlz_decode(s, m, o, sizeof z, &t, &dn, NULL, NULL) == m && dn == sizeof z && memcmp(o, z, sizeof z) == 0);
    CHECK(rlz_decode(s, m, o, sizeof z - 1, &t, &dn, NULL, NULL) == SIZE_MAX);
    /* known answers: the encoder's bytes (Sony's coder, as the real files pin it) */
    size_t m1 = enc(D, 200000, 6, 0, s, 400000);
    uint64_t h1 = fnv(s, m1);
    size_t m2 = enc(D + 11, 9000, 7, 4, s, 400000);
    uint64_t h2 = fnv(s, m2);
    CHECK(m1 == KA_N1 && h1 == KA_H1 && m2 == KA_N2 && h2 == KA_H2);
    if (m1 != KA_N1 || h1 != KA_H1 || m2 != KA_N2 || h2 != KA_H2)
        fprintf(stderr, "  known answers: %zu 0x%016llxull %zu 0x%016llxull\n", m1, (unsigned long long)h1, m2, (unsigned long long)h2);
    /* cut short: refused */
    m = enc(D, 5000, 5, 0, s, 400000);
    CHECK(rlz_decode(s, m - 1, o, 300000, &t, &dn, NULL, NULL) == SIZE_MAX);
    CHECK(rlz_decode(s, m / 2, o, 300000, &t, &dn, NULL, NULL) == SIZE_MAX);
    CHECK(rlz_decode(s, 4, o, 300000, &t, &dn, NULL, NULL) == SIZE_MAX);
    /* items reported in order, and an item reaching before the start refused by the encoder */
    {
        static const unsigned char abc[] = "abcabcabcabcx";
        m = enc(abc, 13, 6, 0, s, 400000);
        items it = { 0 };
        CHECK(rlz_decode(s, m, o, 13, &t, &dn, got, &it) == m && it.n == 5);
        CHECK(it.it[3].len == 9 && it.it[3].dist == 3 && it.pos[3] == 3 && it.it[4].len == 1 && it.pos[4] == 12);
        CHECK(rlz_decode(s, m, o, 12, &t, &dn, got, &it) == SIZE_MAX);
    }
    /* a stored stream: type, length, bytes, pad */
    {
        unsigned char st[] = { 0x80, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o', 0x00 };
        CHECK(rlz_decode(st, sizeof st, o, 100, &t, &dn, NULL, NULL) == sizeof st && t == -128 && dn == 5 && memcmp(o, "hello", 5) == 0);
        CHECK(rlz_decode(st, sizeof st - 1, o, 100, &t, &dn, NULL, NULL) == SIZE_MAX);
        CHECK(rlz_decode(st, sizeof st, o, 4, &t, &dn, NULL, NULL) == SIZE_MAX);
    }
    CHECK(rlz_encode(D, 10, 128, NULL, NULL, s, 100) == SIZE_MAX);
    free(s); free(o);
}

/* items: the prediction, except item number `at` (from 0) replaced by `it` */
typedef struct { rlz_pred *p; long k, at; rlz_item it; } ofeed;
static int nx_over(void *u, uint64_t pos, rlz_item *it)
{
    ofeed *f = u;
    *it = rlz_predict_at(f->p, pos);
    if (f->k++ == f->at) *it = f->it;
    return 0;
}

/* a 2RLZ file of one stream over d[0, n) with one item replaced */
static ptest_buf one_stream(const unsigned char *d, size_t n, long at, rlz_item it)
{
    ptest_buf o = { 0 };
    unsigned char s[256];
    wbytes(&o, "2RLZ", 4);
    ofeed f = { rlz_pred_new(d, n), 0, at, it };
    size_t m = rlz_encode(d, n, 6, nx_over, &f, s, sizeof s);
    rlz_pred_free(f.p);
    CHECK(m < sizeof s);
    wbytes(&o, s, m);
    return o;
}

/* a PS3RLZ record made by hand (segrec's builder, the plugin's magic): "2RLZ" raw, then one coded stream of n bytes over
 * content d[0, dn) with the corrections given */
static int tp_gen(void *st, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *c, const unsigned char *r, unsigned char *o, char *err, size_t errlen)
{ (void)st; (void)src; (void)i; (void)s; (void)c; (void)r; (void)o; (void)err; (void)errlen; return VG_ERR; }
static int tp_check(const sr_seg *s, char *err, size_t errlen) { (void)s; (void)err; (void)errlen; return VG_OK; }
static const sr_plugin TP = { "ps3rlz", { 'V', 'G', 'P', 'S', '3', 'R', 'Z', '1' }, 2, tp_gen, NULL, NULL, tp_check };

static int encode_with(const unsigned char *file, size_t n, const unsigned char *d, size_t dn, const unsigned char *corr, size_t cn)
{
    ptest_buf c = { 0 }, r = { 0 };
    vg_writer cw = ptest_writer(&c), rw = ptest_writer(&r);
    char err[256] = "";
    sr_build *b = sr_build_new(&TP, &cw, &rw, NULL, 0, err, sizeof err);
    int ok = b && sr_raw_mem(b, "2RLZ", 4, err, sizeof err) == VG_OK && sr_put(b, 3, 6, n - 4, d, dn, corr, cn, err, sizeof err) == VG_OK &&
             sr_finish(b, n, err, sizeof err) == VG_OK;
    sr_build_free(b);
    CHECK(ok);
    int made = 0;
    if (ok) {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        void *e = do_open(&cr, &rr, err);
        unsigned char *out = malloc(n);
        made = e && P->encode(e, 0, out, n, err, sizeof err) == VG_OK && memcmp(out, file, n) == 0;
        if (e) P->encoder_close(e);
        free(out);
    }
    free(c.p); free(r.p);
    return made;
}

static void case_records(void)
{
    static const unsigned char abc[] = "abcabcabcabcx";
    ptest_buf c, rec;
    char stats[256] = "";
    /* the match at place 3 (9 bytes at distance 3) made 5 bytes long: one correction with its distance */
    ptest_buf a = one_stream(abc, 13, 3, (rlz_item){ 5, 3 });
    CHECK(round_trip("ps3rlz-shorter", a.p, a.n, &c, &rec, 10, stats) && strstr(stats, "1 streams made again (1 corrections), 0 kept"));
    CHECK(rec.n > 8 && memcmp(rec.p, "2RLZ\x01\x03\x05\x03", 8) == 0);
    free(c.p); free(rec.p); free(a.p);
    /* a literal there instead: the record's correction moved past the stream's last item is never used: refused */
    a = one_stream(abc, 13, 3, (rlz_item){ 1, 0 });
    CHECK(round_trip("ps3rlz-literal", a.p, a.n, &c, &rec, 10, stats) && strstr(stats, "(1 corrections), 0 kept"));
    CHECK(rec.n > 7 && memcmp(rec.p, "2RLZ\x01\x03\x01", 7) == 0);
    if (rec.n > 7) {
        rec.p[5] = 0x7F;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        char err[256] = "";
        void *e = do_open(&cr, &rr, err);
        unsigned char out[64];
        CHECK(e == NULL || P->encode(e, 0, out, a.n, err, sizeof err) == VG_ERR);
        if (e) P->encoder_close(e);
    }
    /* the same corrections by hand make it; with one more correction after them, never reached: refused */
    static const unsigned char good[] = { 1, 3, 1 }, extra[] = { 2, 3, 1, 0x7F, 1 };
    CHECK(encode_with(a.p, a.n, abc, 13, good, sizeof good));
    CHECK(!encode_with(a.p, a.n, abc, 13, extra, sizeof extra));
    free(c.p); free(rec.p); free(a.p);
}

/* the prediction at place p of a buffer holding a pattern at p - d (and noise elsewhere) */
static rlz_item pred_with(size_t d, size_t len, size_t extra_near)
{
    size_t n = d + 600;
    unsigned char *b = malloc(n);
    uint64_t r = 12345;
    for (size_t i = 0; i < n; ++i) { r = r * 6364136223846793005ull + 1442695040888963407ull; b[i] = (unsigned char)(r >> 56); }
    size_t p = d + 300;
    /* the pattern: len bytes of 'P'... that differ from what follows */
    for (size_t i = 0; i < len; ++i) b[p + i] = b[p - d + i] = (unsigned char)('A' + i);
    b[p + len] = 0x01; b[p - d + len] = 0x02;
    if (extra_near) { for (size_t i = 0; i < 2 && i < len; ++i) b[p - extra_near + i] = (unsigned char)('A' + i); b[p - extra_near + 2] = 0x03; }
    rlz_pred *P = rlz_pred_new(b, n);
    rlz_item it = rlz_predict_at(P, p);
    rlz_pred_free(P);
    free(b);
    return it;
}

static void case_predict(void)
{
    rlz_item it;
    it = pred_with(4, 2, 0);       CHECK(it.len == 2 && it.dist == 4);
    it = pred_with(5, 2, 0);       CHECK(it.len == 1);
    it = pred_with(127, 3, 0);     CHECK(it.len == 3 && it.dist == 127);
    it = pred_with(128, 3, 0);     CHECK(it.len == 1);
    it = pred_with(128, 3, 3);     CHECK(it.len == 2 && it.dist == 3);    /* the far 3 bytes refused, a 2-byte match near */
    it = pred_with(17409, 4, 0);   CHECK(it.len == 4 && it.dist == 17409);
    it = pred_with(17410, 4, 0);   CHECK(it.len == 1);
    it = pred_with(27137, 5, 0);   CHECK(it.len == 5 && it.dist == 27137);
    it = pred_with(27138, 5, 0);   CHECK(it.len == 1);
    it = pred_with(20000, 5, 0);   CHECK(it.len == 5 && it.dist == 20000);
    it = pred_with(164808, 6, 0);  CHECK(it.len == 6 && it.dist == 164808);
    it = pred_with(164809, 6, 0);  CHECK(it.len == 1);
    it = pred_with(262143, 7, 0);  CHECK(it.len == 7 && it.dist == 262143);
    it = pred_with(262144, 7, 0);  CHECK(it.len == 1);
    it = pred_with(30000, 6, 0);   CHECK(it.len == 6 && it.dist == 30000);
    /* the nearest of equally long matches; the longest over a nearer shorter one; at most 255 */
    {
        unsigned char b[2000];
        memset(b, 0, sizeof b);
        for (size_t i = 0; i < sizeof b; ++i) b[i] = (unsigned char)(i * 7 + (i >> 3));
        memcpy(b + 1000, b + 100, 20);   /* 20 bytes at distance 900 */
        memcpy(b + 700, b + 100, 20);    /* and at 300 */
        memcpy(b + 950, b + 100, 8);     /* 8 at 50 */
        rlz_pred *P = rlz_pred_new(b, sizeof b);
        it = rlz_predict_at(P, 1000);
        CHECK(it.len == 20 && it.dist == 300);
        rlz_pred_free(P);
        memset(b + 500, 'q', 600);
        P = rlz_pred_new(b, sizeof b);
        it = rlz_predict_at(P, 501);
        CHECK(it.len == 255 && it.dist == 1);
        it = rlz_predict_at(P, 1096);    /* 4 'q' left: a 4-byte match at distance 1 */
        CHECK(it.len == 4 && it.dist == 1);
        rlz_pred_free(P);
    }
}

/* a 2RLZ file of streams: each part encoded with the predicted items (every: a literal every so many items), or stored */
static ptest_buf file_of(const unsigned char *d, const size_t *cut, int nparts, const int *types, int every)
{
    ptest_buf o = { 0 };
    wbytes(&o, "2RLZ", 4);
    unsigned char *s = malloc(400000);
    size_t at = 0;
    for (int i = 0; i < nparts; ++i) {
        if (types[i] < 0) {
            w8(&o, (unsigned)types[i] & 0xFF);
            w8(&o, (unsigned)(cut[i] >> 24)); w8(&o, (unsigned)(cut[i] >> 16) & 255); w8(&o, (unsigned)(cut[i] >> 8) & 255); w8(&o, (unsigned)cut[i] & 255);
            wbytes(&o, d + at, cut[i]);
            w8(&o, 0x7E);
        } else {
            size_t m = enc(d + at, cut[i], types[i], every, s, 400000);
            wbytes(&o, s, m);
        }
        at += cut[i];
    }
    free(s);
    return o;
}

static void case_plugin(void)
{
    static const size_t cut[3] = { 9360, 129600, 700 };
    static const int types[3] = { 6, 7, -128 };
    ptest_buf a = file_of(D, cut, 3, types, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 1);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("ps3rlz", a.p, a.n, &c, &rec, 60, stats) && strstr(stats, "3 streams made again (0 corrections), 0 kept"));
    if (!strstr(stats, "(0 corrections)")) fprintf(stderr, "  %s\n", stats);
    check_member(&l, &c, "data", D, 9360 + 129600 + 700);
    CHECK(rec.n < 200);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("ps3rlz", a.p, a.n, 60);
    fuzz_record("ps3rlz", a.p, a.n, 120);
    /* items the prediction does not give: corrections */
    {
        static const size_t cut2[2] = { 20000, 5000 };
        static const int types2[2] = { 5, 6 };
        ptest_buf b = file_of(D + 3, cut2, 2, types2, 7);
        CHECK(round_trip("ps3rlz-corrections", b.p, b.n, &c, &rec, 40, stats) && strstr(stats, "2 streams made again") && !strstr(stats, "(0 corrections)"));
        CHECK(c.n == 25000 && memcmp(c.p, D + 3, 25000) == 0);
        free(c.p); free(rec.p);
        fuzz_record("ps3rlz-corrections", b.p, b.n, 80);
        /* the last stream's last byte as another coder might end it (the same items): kept */
        CHECK(b.p[b.n - 1] != 0xFF);
        b.p[b.n - 1] += 1;
        int t; uint64_t dn;
        unsigned char *o = malloc(30000);
        size_t first = rlz_decode(b.p + 4, b.n - 4, o, 30000, &t, &dn, NULL, NULL);
        size_t second = rlz_decode(b.p + 4 + first, b.n - 4 - first, o, 30000, &t, &dn, NULL, NULL);
        CHECK(second == b.n - 4 - first && dn == 5000 && memcmp(o, D + 3 + 20000, 5000) == 0);
        CHECK(round_trip("ps3rlz-kept", b.p, b.n, &c, &rec, 20, stats) && strstr(stats, "1 streams made again") && strstr(stats, "1 kept"));
        CHECK(c.n == 25000 && memcmp(c.p, D + 3, 25000) == 0);
        free(c.p); free(rec.p);
        free(o);
        free(b.p);
    }
    /* not a 2RLZ file of whole streams: another magic, a byte cut off, a byte more */
    {
        ptest_buf b = { 0 };
        wbytes(&b, a.p, a.n);
        vg_reader rb = ptest_reader(&m, b.p, b.n - 1);
        CHECK(!P->recognise(&rb));
        CHECK(do_decode(b.p, b.n - 1, &c, &rec, err) == VG_ERR);
        free(c.p); free(rec.p);
        w8(&b, 0);
        rb = ptest_reader(&m, b.p, b.n);
        CHECK(!P->recognise(&rb));
        b.p[0] = '3';
        rb = ptest_reader(&m, b.p, b.n - 1);
        CHECK(!P->recognise(&rb));
        CHECK(do_list(b.p, b.n - 1, &l, err) == VG_ERR);
        free_listing(&l);
        free(b.p);
    }
    free(a.p);
}

/* ---- version 2 (arc-capcom): no corrections, or refused ---- */
static void case_v2(void)
{
    fprintf(stderr, "PS3RLZ 2\n");
    const vg_plugin *P1 = vg_plugin_find("PS3RLZ", 1), *P2 = vg_plugin_find("PS3RLZ", 2);
    CHECK(P1 && P2 && P2->record_kept && !P2->nsides);
    if (!P1 || !P2) return;
    static const size_t cut[3] = { 9360, 129600, 700 };
    static const int types[3] = { 6, 7, -128 };
    ptest_buf a = file_of(D, cut, 3, types, 0), c, rec, c1, rec1;
    char err[256], stats[256] = "";
    P = P2;
    /* version 1's exact paths carried: predicted streams and a stored one, a record of layout only */
    CHECK(round_trip("ps3rlz v2", a.p, a.n, &c, &rec, 40, stats) && strstr(stats, "3 streams made again (0 corrections), 0 kept"));
    CHECK(c.n == 9360 + 129600 + 700 && memcmp(c.p, D, c.n) == 0);
    { ptest_mem m; vg_reader rr = ptest_reader(&m, rec.p, rec.n); CHECK(P2->record_kept(&rr) == 0); }
    /* each version refuses the other's record */
    P = P1;
    CHECK(do_decode(a.p, a.n, &c1, &rec1, err) == VG_OK);
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(do_open(&cr, &rr, err) == NULL);
        vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, rec1.p, rec1.n);
        P = P2;
        CHECK(do_open(&cr1, &rr1, err) == NULL);
        CHECK(P2->record_kept(&rr1) == UINT64_MAX);
        /* version 1's record with version 2's magic: its K_RLZ segments carry a correction count, refused */
        memcpy(rec1.p + rec1.n - 64, "VGPS3RZ2", 8);
        CHECK(do_open(&cr1, &rr1, err) == NULL);
    }
    free(c.p); free(rec.p); free(c1.p); free(rec1.p);
    /* a stream that needs corrections: version 1 makes it, version 2 refuses the file */
    static const size_t cut2[2] = { 20000, 5000 };
    static const int types2[2] = { 5, 6 };
    ptest_buf b = file_of(D + 3, cut2, 2, types2, 7);
    P = P1;
    CHECK(do_decode(b.p, b.n, &c1, &rec1, err) == VG_OK);
    free(c1.p); free(rec1.p);
    P = P2;
    CHECK(do_decode(b.p, b.n, &c, &rec, err) == VG_ERR && strstr(err, "price decisions"));
    free(c.p); free(rec.p);
    /* a stream whose last byte another coder ended differently: version 1 keeps it, version 2 refuses */
    {
        static const int types3[1] = { 5 };
        static const size_t cut3[1] = { 20000 };
        ptest_buf x = file_of(D + 3, cut3, 1, types3, 0);
        x.p[x.n - 1] += 1;
        P = P1;
        CHECK(do_decode(x.p, x.n, &c1, &rec1, err) == VG_OK);
        free(c1.p); free(rec1.p);
        P = P2;
        CHECK(do_decode(x.p, x.n, &c, &rec, err) == VG_ERR);
        free(c.p); free(rec.p);
        free(x.p);
    }
    free(a.p); free(b.p);
    P = P1;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PS3RLZ", getenv("PS3RLZ_VER") ? atoi(getenv("PS3RLZ_VER")) : 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    make();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "PS3RLZ\n");
    case_codec();
    case_predict();
    case_records();
    case_plugin();
    case_v2();
    return PTEST_DONE();
}
