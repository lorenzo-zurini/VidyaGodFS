/* test_zwsync.c - ZLIBWRAP version 2 (src/plugins/zwsync.c): a header then a zlib stream ending in a sync flush.
 *
 * A synthetic "CWS" file as Bejeweled's drm.swf (level 9) and one at level 1 with the filtered strategy: recognised,
 * one member "data" of the inflated size, decoded and made again bit for bit by the encoder (every byte, and a read in
 * the middle). A file version 1 takes (a stream that ends) is version 1's: same listing, its record made again by version
 * 1's code through version 2. Not recognised: no sync flush at the end, a byte cut off, a stream that reaches its end
 * and then has bytes after it. Refused by decode: a stream with no end no zlib setting makes (a stored block by hand).
 * Random damage never crashes it. Extra arguments: real files, each decoded and made again; the record size printed.
 * ZLIBWRAP 3 (arc-deflatezoo): version 2's cases again, then a header and a zlib stream made by zlib 1.0's decisions
 * (zold.c: Claw's 1997 levels are so made) exact from a record that keeps nothing, where version 2 keeps the stream;
 * version 3's encoder refuses version 2's record; a stream no setting makes refuses the file. */
#include "ptest.h"
#include "zold.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_zlibwrap2, vg_plugin_zlibwrap, vg_plugin_zlibwrap3;
static const vg_plugin *P = &vg_plugin_zlibwrap2;

static size_t make(unsigned char *out, size_t cap, const unsigned char *src, size_t n, int level, int strat, int end)
{
    memcpy(out, "CWS\x07", 4);
    out[4] = (unsigned char)(n + 8); out[5] = (unsigned char)((n + 8) >> 8); out[6] = (unsigned char)((n + 8) >> 16); out[7] = 0;
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, level, Z_DEFLATED, 15, 8, strat);
    z.next_in = (Bytef *)src; z.avail_in = (uInt)n;
    z.next_out = out + 8; z.avail_out = (uInt)(cap - 8);
    deflate(&z, Z_NO_FLUSH);
    deflate(&z, end ? Z_FINISH : Z_SYNC_FLUSH);
    size_t k = 8 + z.total_out;
    deflateEnd(&z);
    return k;
}

typedef struct cnt { size_t n; uint64_t size; char path[32]; } cnt;
static int on_m(void *u, const vg_member *m) { cnt *c = u; if (m->kind == VG_FILE) { c->n++; c->size = m->size; snprintf(c->path, sizeof c->path, "%s", m->path); } return VG_OK; }

/* decode, then make it again from content + record; 1 when every byte matches */
static int round_trip(const vg_plugin *Pl, const unsigned char *a, size_t n, size_t *recn, char *err)
{
    ptest_mem m, mc, mr;
    vg_reader r = ptest_reader(&m, a, n);
    ptest_buf C = { 0 }, R = { 0 };
    vg_writer wc = ptest_writer(&C), wr = ptest_writer(&R);
    int ok = Pl->decode(&r, &wc, &wr, err, 256) == VG_OK;
    if (ok) {
        vg_reader rc = ptest_reader(&mc, C.p, C.n), rr = ptest_reader(&mr, R.p, R.n);
        ok = Pl->encoded_size(&rc, &rr, err, 256) == n;
        void *e = ok ? Pl->encoder_open(&rc, &rr, err, 256) : NULL;
        unsigned char *b = malloc(n);
        ok = ok && e && b && Pl->encode(e, 0, b, n, err, 256) == VG_OK && !memcmp(b, a, n);
        if (ok && n > 100) ok = Pl->encode(e, n / 2, b, 40, err, 256) == VG_OK && !memcmp(b, a + n / 2, 40);
        if (e) Pl->encoder_close(e);
        free(b);
        *recn = R.n;
    }
    free(C.p); free(R.p);
    return ok;
}

static unsigned char SRC[300000], A[400000], X[400000];

/* (ZLIBWRAP 3) a 16-byte header, then a zlib stream zlib 1.0's decisions made (level 6, memLevel 8: blocks cut at 4096
 * symbols where they compress badly) */
static size_t make_old(unsigned char *out, size_t cap, const unsigned char *src, size_t n)
{
    memcpy(out, "WAP32 world 1.0\0", 16);
    out[16] = 0x78; out[17] = 0x9C;
    vgzold *h = vgzold_new(6, 15, 8, 0, 0);
    const unsigned char *ip = src;
    unsigned in_n = (unsigned)n, on = (unsigned)(cap - 22);
    unsigned char *op = out + 18;
    vgzold_deflate(h, &ip, &in_n, &op, &on, Z_FINISH);
    vgzold_free(h);
    size_t k = (size_t)(op - out);
    uLong ad = adler32(adler32(0, NULL, 0), src, (uInt)n);
    out[k++] = (unsigned char)(ad >> 24); out[k++] = (unsigned char)(ad >> 16); out[k++] = (unsigned char)(ad >> 8); out[k++] = (unsigned char)ad;
    return k;
}

static void case_v3(void)
{
    const vg_plugin *P3 = &vg_plugin_zlibwrap3, *P2 = &vg_plugin_zlibwrap2;
    char err[256] = "";
    size_t recn = 0;
    ptest_mem m;
    CHECK(P3->version == 3 && P3->record_kept);
    /* version 2's own cases */
    for (int v = 0; v < 2; ++v) {
        size_t n = make(A, sizeof A, SRC, sizeof SRC, v ? 1 : 9, v ? Z_FILTERED : Z_DEFAULT_STRATEGY, 0);
        CHECK(round_trip(P3, A, n, &recn, err) && recn == 8 + 32);
    }
    size_t n = make(A, sizeof A, SRC, sizeof SRC, 6, Z_DEFAULT_STRATEGY, 1);
    CHECK(round_trip(P3, A, n, &recn, err));
    /* zlib 1.0's stream: data in turns of text and noise, so some 4096-symbol stretches compress badly */
    uint64_t s = 0x1234567ull;
    int noise = 0;
    for (size_t i = 0; i < sizeof SRC; ++i) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        if (s % 1000 < 3) noise = !noise;
        SRC[i] = noise ? (unsigned char)(s >> 24) : (unsigned char)("tile plane world claw "[i % 22]);
    }
    n = make_old(A, sizeof A, SRC, sizeof SRC);
    {   /* (today's zlib makes other bytes) */
        uLongf zn = sizeof X;
        compress2(X, &zn, SRC, sizeof SRC, 6);
        CHECK(zn != n - 16 || memcmp(X, A + 16, zn) != 0);
    }
    ptest_buf C = { 0 }, R = { 0 }, C2 = { 0 }, R2 = { 0 };
    vg_reader r = ptest_reader(&m, A, n);
    vg_writer wc = ptest_writer(&C), wr = ptest_writer(&R), wc2 = ptest_writer(&C2), wr2 = ptest_writer(&R2);
    CHECK(P3->decode(&r, &wc, &wr, err, sizeof err) == VG_OK);
    r = ptest_reader(&m, A, n);
    CHECK(P2->decode(&r, &wc2, &wr2, err, sizeof err) == VG_OK);
    ptest_mem km;
    vg_reader kr = ptest_reader(&km, R.p, R.n);
    CHECK(P3->record_kept(&kr) == 0);
    kr = ptest_reader(&km, R2.p, R2.n);
    uint64_t k2 = P2->record_kept(&kr);
    CHECK(k2 > 0 && k2 != UINT64_MAX);
    CHECK(round_trip(P3, A, n, &recn, err));
    fprintf(stderr, "  ZLIBWRAP 3: zlib 1.0's stream, %zu bytes, record %zu (version 2 keeps %llu bytes)\n", n, recn, (unsigned long long)k2);
    /* version 3's encoder does not close version 2's record that keeps the stream */
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, C2.p, C2.n), rr = ptest_reader(&rm, R2.p, R2.n);
        void *e = P3->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL && strstr(err, "fallback"));
        if (e) P3->encoder_close(e);
    }
    free(C.p); free(R.p); free(C2.p); free(R2.p);
    /* a stream no setting makes (stored blocks of 1000 bytes by hand): refused */
    {
        size_t k = 0;
        memcpy(X, "WAP32 world 1.0\0", 16); k = 16; X[k++] = 0x78; X[k++] = 0x9C;
        for (size_t at = 0; at < 5000; at += 1000) {
            X[k++] = (unsigned char)(at + 1000 >= 5000); X[k++] = 0xE8; X[k++] = 0x03; X[k++] = 0x17; X[k++] = 0xFC;
            memcpy(X + k, SRC + at, 1000); k += 1000;
        }
        uLong ad = adler32(adler32(0, NULL, 0), SRC, 5000);
        X[k++] = (unsigned char)(ad >> 24); X[k++] = (unsigned char)(ad >> 16); X[k++] = (unsigned char)(ad >> 8); X[k++] = (unsigned char)ad;
        ptest_buf C3 = { 0 }, R3 = { 0 };
        vg_writer wc3 = ptest_writer(&C3), wr3 = ptest_writer(&R3);
        r = ptest_reader(&m, X, k);
        CHECK(P3->recognise(&r) && P3->decode(&r, &wc3, &wr3, err, sizeof err) == VG_ERR);
        free(C3.p); free(R3.p);
    }
}

int main(int argc, char **argv)
{
    char err[256] = "";
    size_t recn = 0;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            if (!a) { CHECK(0); continue; }
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            int ok = P->recognise(&r) && round_trip(P, a, n, &recn, err);
            CHECK(ok);
            fprintf(stderr, "  %s: %s, %zu bytes, record %zu bytes %s\n", argv[i], ok ? "bit for bit" : "FAILED", n, recn, err);
            free(a);
        }
        return PTEST_DONE();
    }
    for (size_t i = 0; i < sizeof SRC; ++i) SRC[i] = (unsigned char)("<swf frame tag shape>"[i % 21] + (i / 997) % 3);
    ptest_mem m;
    for (int v = 0; v < 2; ++v) {
        size_t n = make(A, sizeof A, SRC, sizeof SRC, v ? 1 : 9, v ? Z_FILTERED : Z_DEFAULT_STRATEGY, 0);
        CHECK(A[n - 4] == 0 && A[n - 3] == 0 && A[n - 2] == 0xFF && A[n - 1] == 0xFF);
        vg_reader r = ptest_reader(&m, A, n);
        cnt c = { 0 };
        CHECK(P->recognise(&r) == 1 && vg_plugin_zlibwrap.recognise(&r) == 0);
        CHECK(P->list(&r, on_m, &c, err, sizeof err) == VG_OK && c.n == 1 && c.size == sizeof SRC && !strcmp(c.path, "data"));
        CHECK(round_trip(P, A, n, &recn, err) && recn == 8 + 32);
        r = ptest_reader(&m, A, n - 1);
        CHECK(P->recognise(&r) == 0 && P->list(&r, on_m, &c, err, sizeof err) == VG_ERR);
        memcpy(X, A, n); X[n - 1] = 0xFE;
        r = ptest_reader(&m, X, n);
        CHECK(P->recognise(&r) == 0);
    }
    /* a stream that ends: version 1's, made again through version 2 */
    size_t n = make(A, sizeof A, SRC, sizeof SRC, 6, Z_DEFAULT_STRATEGY, 1);
    vg_reader r = ptest_reader(&m, A, n);
    CHECK(P->recognise(&r) == 1 && vg_plugin_zlibwrap.recognise(&r) == 1);
    CHECK(round_trip(P, A, n, &recn, err));
    /* bytes after a stream that ends */
    memcpy(X, A, n); X[n] = 0; X[n + 1] = 0; X[n + 2] = 0xFF; X[n + 3] = 0xFF;
    r = ptest_reader(&m, X, n + 4);
    CHECK(P->recognise(&r) == 0);
    /* a stream with no end that zlib does not make: one stored block of 5 bytes by hand, then a sync flush */
    unsigned char h[] = { 'C', 'W', 'S', 7, 13, 0, 0, 0, 0x78, 0xDA, 0x00, 5, 0, 0xFA, 0xFF, 'h', 'e', 'l', 'l', 'o', 0x00, 0x00, 0x00, 0xFF, 0xFF };
    r = ptest_reader(&m, h, sizeof h);
    ptest_buf C = { 0 }, R = { 0 };
    vg_writer wc = ptest_writer(&C), wr = ptest_writer(&R);
    CHECK(P->recognise(&r) == 1 && P->decode(&r, &wc, &wr, err, sizeof err) == VG_ERR && strstr(err, "no zlib setting"));
    free(C.p); free(R.p);
    /* a second empty stored block after the sync flush: zlib's stream is only a prefix of it, so no setting makes it */
    n = make(A, sizeof A, SRC, 50000, 9, Z_DEFAULT_STRATEGY, 0);
    A[n] = 0x00; A[n + 1] = 0x00; A[n + 2] = 0x00; A[n + 3] = 0xFF; A[n + 4] = 0xFF;
    r = ptest_reader(&m, A, n + 5);
    {
        ptest_buf C2 = { 0 }, R2 = { 0 };
        vg_writer wc2 = ptest_writer(&C2), wr2 = ptest_writer(&R2);
        CHECK(P->recognise(&r) == 1 && P->decode(&r, &wc2, &wr2, err, sizeof err) == VG_ERR);
        free(C2.p); free(R2.p);
    }
    /* random damage */
    n = make(A, sizeof A, SRC, 20000, 9, Z_DEFAULT_STRATEGY, 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 400; ++it) {
        memcpy(X, A, n);
        for (int j = 0; j < 1 + it % 3; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; X[(s >> 8) % n] ^= (unsigned char)(1u << (s % 8)); }
        r = ptest_reader(&m, X, n);
        cnt c = { 0 };
        if (P->recognise(&r) && P->list(&r, on_m, &c, err, sizeof err) == VG_OK) ok++; else bad++;
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    fprintf(stderr, "ZLIBWRAP 3\n");
    case_v3();
    return PTEST_DONE();
}
