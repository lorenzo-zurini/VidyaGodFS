/* test_xcompress.c - the XCOMPRESS plugin, version 1 (XMemCompress native streams) and the LZX decoder (lzxdec.h).
 *
 * Streams are made here by the LZX family (lzxmakecab.h) in both settings the plugin knows (Microsoft's XMemCompress:
 * the ITSS variant with a 512 KiB second partition; MAKECAB 1.00), one or several blocks, frames of 32 KiB and a short
 * last one: each decodes to its bytes (the one member "data"), its blocks are coded (the record a few bytes a frame)
 * and the stream is made again bit for bit, whole, in pieces and at random places. A block no setting makes (an LZX
 * uncompressed block, written here by hand) is kept (the per-block fallback) and the rest still coded. Damaged streams are
 * refused or kept, never crash; what is not a stream is not recognised.
 *
 * Extra arguments are real streams (or path:offset:size ranges of a file) to code too (read only).
 */
#include "psimple.h"
#include "lzxdec.h"
#include "../../src/lzxmakecab.h"

static const vg_plugin *P;

static void be32p(ptest_buf *b, uint32_t v) { for (int i = 3; i >= 0; --i) b_u8(b, (v >> (8 * i)) & 255); }

/* the frames the LZX family makes of one block: appended to b as XMemCompress frames */
typedef struct fsink { ptest_buf *b; } fsink;
static int put_frame(void *a, const uint8_t *pl, uint32_t n, uint32_t unc)
{
    fsink *s = a;
    if (unc == LZX_FRAME) { b_u8(s->b, n >> 8); b_u8(s->b, n & 255); }
    else { b_u8(s->b, 0xFF); b_u8(s->b, unc >> 8); b_u8(s->b, unc & 255); b_u8(s->b, n >> 8); b_u8(s->b, n & 255); }
    b_put(s->b, pl, n);
    return 0;
}

/* an XMemCompress stream of d[0, n): blocks of `block` bytes, each compressed by the LZX family (variant, second
 * partition) with a window of 2^wb; uncompressed_block >= 0: that block is written as an LZX uncompressed block */
static void make_stream(ptest_buf *out, const unsigned char *d, size_t n, size_t block, uint32_t wb, int variant, uint32_t sp, int raw_block)
{
    ptest_buf body = { 0 };
    size_t nb = 0;
    for (size_t at = 0; at < n; at += block, ++nb) {
        size_t k = n - at < block ? n - at : block;
        ptest_buf blk = { 0 };
        if ((int)nb == raw_block) {
            /* one frame per 32 KiB: the first holds the E8 bit, the block header (type 3, size), padding to the word, R0-R2;
             * then the bytes (each frame's own), a pad byte after an odd-sized block */
            for (size_t f = 0; f < k; f += LZX_FRAME) {
                size_t fs = k - f < LZX_FRAME ? k - f : LZX_FRAME;
                ptest_buf fr = { 0 };
                if (f == 0) {
                    uint32_t bits = 0u << 27 | 3u << 24 | (uint32_t)k;   /* e8 0, type 3, 24-bit size: 28 bits */
                    uint32_t w1 = bits >> 12 & 0xFFFF, w2 = (bits & 0xFFF) << 4;
                    b_u8(&fr, w1 & 255); b_u8(&fr, w1 >> 8); b_u8(&fr, w2 & 255); b_u8(&fr, w2 >> 8);
                    for (int r = 0; r < 3; ++r) b_u32(&fr, 1);
                }
                b_put(&fr, d + at + f, fs);
                if (f + fs == k && (k & 1)) b_u8(&fr, 0);
                fsink s = { &blk };
                put_frame(&s, fr.p, (uint32_t)fr.n, (uint32_t)fs);
                free(fr.p);
            }
        } else {
            LzxMakecab *m = LzxMakecabNew(wb, sp);
            LzxMakecabVariant(m, variant);
            fsink s = { &blk };
            for (size_t f = 0; f < k; f += LZX_FRAME) {
                uint32_t fs = (uint32_t)(k - f < LZX_FRAME ? k - f : LZX_FRAME);
                CHECK(LzxMakecabCompress(m, d + at + f, fs, 0, 0, put_frame, &s) == LZXMK_OK);
            }
            CHECK(LzxMakecabFlush(m, put_frame, &s) == LZXMK_OK);
            LzxMakecabFree(m);
        }
        b_u8(&blk, 0); b_u8(&blk, 0); b_u8(&blk, 0);   /* the 0 that ends the frames, and a byte */
        be32p(&body, (uint32_t)blk.n);
        b_put(&body, blk.p, blk.n);
        free(blk.p);
    }
    memset(out, 0, sizeof *out);
    be32p(out, 0x0FF512EEu); be32p(out, 0x01030000u); be32p(out, 0); be32p(out, 0);
    be32p(out, 1u << wb); be32p(out, 0x80000u);
    be32p(out, 0); be32p(out, (uint32_t)n); be32p(out, 0); be32p(out, (uint32_t)body.n);
    be32p(out, (uint32_t)block); be32p(out, 0);
    b_put(out, body.p, body.n);
    free(body.p);
}

/* a stream's content is d[0, n), listed as "data" */
static void check_content(const ptest_buf *s, const ptest_buf *c, const unsigned char *d, size_t n)
{
    CHECK(c->n == n && memcmp(c->p, d, n) == 0);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, s->p, s->n, &L, err) == VG_OK);
    CHECK(L.n == 1 && L.m[0].where == VG_IN_CONTENT && L.m[0].size == n && !strcmp(L.m[0].path, "data"));
    ps_free_listing(&L);
}

static unsigned char *mixed(size_t n)
{
    unsigned char *t = ps_bytes(n, 0), *r = ps_bytes(n, 1);
    for (size_t i = 0; i < n; ++i) if ((i / 5000) % 3 == 1) t[i] = r[i] & 0x0F;   /* some noise in the text */
    free(r);
    return t;
}

/* 8-byte records drawn from a pool, far apart: matches at distances that are multiples of 8, the LZX family's aligned
 * offset blocks */
static unsigned char *records(size_t n)
{
    unsigned char *p = malloc(n), pool[256 * 8];
    for (size_t i = 0; i < sizeof pool; ++i) pool[i] = (unsigned char)ps_rnd();
    for (size_t i = 0; i < n; i += 8) {
        size_t k = (size_t)(ps_rnd() % 256);
        for (size_t j = 0; j < 8 && i + j < n; ++j) p[i + j] = pool[8 * k + j];
    }
    return p;
}

static void case_settings(void)
{
    size_t n = 150000;
    unsigned char *d = mixed(n);
    /* XMemCompress's own setting: two blocks of 96 KiB (frames of 32 KiB, the last short) */
    ptest_buf s, c, r;
    make_stream(&s, d, n, 96 * 1024, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    CHECK(ps_recognise(P, s.p, s.n) == 1);
    if (ps_round_trip(P, "itss", s.p, s.n, &c, &r, 60)) {
        check_content(&s, &c, d, n);
        CHECK(r.n < 400);   /* the header, two skeletons, the table, the trailer */
        fprintf(stderr, "  itss: %zu bytes, record %zu\n", s.n, r.n);
        ps_hostile_record(P, &c, &r, s.n, r.n, 150);
        free(c.p); free(r.p);
    }
    free(s.p);
    /* MAKECAB's setting, a window of 2^16 */
    make_stream(&s, d, n, n, 16, LZXMK_VARIANT_MAKECAB, 0x10000, -1);
    if (ps_round_trip(P, "makecab", s.p, s.n, &c, &r, 40)) {
        check_content(&s, &c, d, n);
        CHECK(r.n < 400);
        free(c.p); free(r.p);
    }
    free(s.p);
    /* a block no setting makes (an uncompressed one) between two that are made: kept, the others coded */
    make_stream(&s, d, n, 50001, 17, LZXMK_VARIANT_ITSS, 0x80000, 1);
    if (ps_round_trip(P, "kept", s.p, s.n, &c, &r, 40)) {
        check_content(&s, &c, d, n);
        CHECK(r.n > 50001 && r.n < 50001 + 600);   /* the kept block whole, the two others' skeletons */
        free(c.p); free(r.p);
    }
    free(s.p);
    free(d);
    /* 700 KiB in one block: XMemCompress's second partition (512 KiB) makes other choices than MAKECAB's (64 KiB) */
    n = 700 * 1024;
    d = mixed(n);
    for (size_t i = 0; i + 300000 < n; i += 3) d[i + 300000] = d[i];   /* far repeats */
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    if (ps_round_trip(P, "itss 700 KiB", s.p, s.n, &c, &r, 20)) {
        check_content(&s, &c, d, n);
        CHECK(r.n < 400);
        free(c.p); free(r.p);
    }
    free(s.p);
    free(d);
    /* random bytes of an odd count: the LZX family ends with an uncompressed block and its pad byte, which
     * XMemCompress leaves out at the stream's end: the stream without it is made again too */
    n = 40001;
    d = ps_bytes(n, 1);
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    {
        /* the last frame: its header is 5 bytes before its payload; the block ends 3 bytes after it */
        size_t end = s.n - 3, p = 48 + 4, last = 0, lcs = 0;
        while (p < end) {
            size_t h = s.p[p] == 0xFF ? 5 : 2, cs = (size_t)s.p[p + h - 2] << 8 | s.p[p + h - 1];
            last = p; lcs = cs; p += h + cs;
        }
        size_t h = s.p[last] == 0xFF ? 5 : 2;
        CHECK(p == end && s.p[end - 1] == 0);
        if (p == end && s.p[end - 1] == 0) {
            memmove(s.p + end - 1, s.p + end, 3); s.n--;
            lcs--; s.p[last + h - 2] = (unsigned char)(lcs >> 8); s.p[last + h - 1] = (unsigned char)lcs;
            uint32_t bn = (uint32_t)(s.n - 48 - 4);
            for (int i = 0; i < 4; ++i) s.p[48 + i] = (unsigned char)(bn >> (24 - 8 * i));
            if (ps_round_trip(P, "no final pad", s.p, s.n, &c, &r, 20)) {
                check_content(&s, &c, d, n);
                CHECK(r.n < 400);
                free(c.p); free(r.p);
            }
        }
    }
    free(s.p);
    free(d);
    /* aligned offset blocks */
    n = 200000;
    d = records(n);
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    if (ps_round_trip(P, "records", s.p, s.n, &c, &r, 20)) {
        check_content(&s, &c, d, n);
        CHECK(r.n < 400);
        free(c.p); free(r.p);
    }
    free(s.p);
    free(d);
}

/* a block of more than a segment (64 MiB decoded): coded in parts of 32 MiB of input, each made by the compressor the
 * part before left; an encoder asked for a later part first makes the parts before it again */
static void case_parts(void)
{
    size_t n = 70u << 20;
    unsigned char *d = malloc(n);
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)"xmemcompress parts of a large block "[(i + i / 7919) % 36];
    for (size_t i = 0; i < n; i += 4099) d[i] = (unsigned char)ps_rnd();
    ptest_buf s, c, r;
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    char err[256] = "";
    int ok = ps_decode(P, s.p, s.n, &c, &r, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  parts: %s\n", err); free(s.p); free(d); return; }
    check_content(&s, &c, d, n);
    CHECK(r.n < 2 * (n / LZX_FRAME) + 600);   /* two bytes a frame's header, the parts' entries */
    fprintf(stderr, "  parts: %zu bytes, content %zu, record %zu\n", s.n, c.n, r.n);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == s.n);
    unsigned char *o = malloc(s.n);
    /* the last bytes first (the third part: made after the two before it), then the first, then the whole */
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(e != NULL);
    if (e) {
        size_t k = 1000;   /* (the third part's bytes: 6 MiB of input, a few KB) */
        CHECK(P->encode(e, s.n - k, o, k, err, sizeof err) == VG_OK && !memcmp(o, s.p + s.n - k, k));
        k = 100000;
        CHECK(P->encode(e, 10, o, k, err, sizeof err) == VG_OK && !memcmp(o, s.p + 10, k));
        CHECK(P->encode(e, 0, o, s.n, err, sizeof err) == VG_OK && !memcmp(o, s.p, s.n));
        P->encoder_close(e);
    }
    free(o); free(c.p); free(r.p); free(s.p); free(d);
}

static void case_damage(void)
{
    size_t n = 40000;
    unsigned char *d = mixed(n);
    ptest_buf s, c, r;
    char err[256] = "";
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    unsigned char *x = malloc(s.n);
    /* not streams */
    memcpy(x, s.p, s.n); x[0] ^= 1;
    CHECK(ps_recognise(P, x, s.n) == 0);
    memcpy(x, s.p, s.n); x[19] = 3;   /* a window that is no power of two */
    CHECK(ps_recognise(P, x, s.n) == 0);
    memcpy(x, s.p, s.n); x[17] = 0x40;   /* 2^22: too large */
    CHECK(ps_recognise(P, x, s.n) == 0);
    CHECK(ps_recognise(P, s.p, 50) == 0);
    /* a block size past the stream: refused */
    memcpy(x, s.p, s.n); x[48] = 0x7F;
    CHECK(ps_decode(P, x, s.n, &c, &r, err) == VG_ERR && strstr(err, "xcompress"));
    free(c.p); free(r.p);
    /* cut short: refused */
    CHECK(ps_decode(P, s.p, s.n - 100, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    /* a larger decoded size than the blocks give: refused */
    memcpy(x, s.p, s.n); x[31] ^= 0x10;
    CHECK(ps_decode(P, x, s.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    /* random damage: refused, or made again bit for bit */
    ps_hostile_container(P, s.p, s.n, 120, 40);
    free(x); free(s.p); free(d);
}

/* the decoder alone over a stream made here: the bytes back, frame by frame; a payload cut short is refused */
static void case_lzxdec(void)
{
    size_t n = 100000;
    unsigned char *d = mixed(n), *o = malloc(n);
    ptest_buf s;
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_MAKECAB, 0x10000, -1);
    lzxdec *z = lzxdec_new(17);
    CHECK(z != NULL && lzxdec_new(14) == NULL && lzxdec_new(22) == NULL);
    size_t p = 48 + 4, got = 0;
    int ok = 1;
    while (got < n && ok) {
        uint32_t fs = LZX_FRAME, cs;
        if (s.p[p] == 0xFF) { fs = (uint32_t)s.p[p + 1] << 8 | s.p[p + 2]; cs = (uint32_t)s.p[p + 3] << 8 | s.p[p + 4]; p += 5; }
        else { cs = (uint32_t)s.p[p] << 8 | s.p[p + 1]; p += 2; }
        size_t used;
        ok = lzxdec_frame(z, s.p + p, cs, fs, o + got, &used) == NULL && used == cs;
        if (got == 0) { lzxdec *y = lzxdec_new(17); CHECK(lzxdec_frame(y, s.p + p, cs / 2, fs, o, &used) != NULL); lzxdec_free(y); }
        p += cs; got += fs;
    }
    CHECK(ok && got == n && memcmp(o, d, n) == 0);
    uint32_t e8s;
    CHECK(lzxdec_e8(z, &e8s) == 0);
    lzxdec_free(z);
    free(s.p); free(d); free(o);
}

static void real(const char *spec)
{
    char path[4096];
    snprintf(path, sizeof path, "%s", spec);
    unsigned long long off = 0, len = 0;
    char *a = strrchr(path, ':'), *b = NULL;
    if (a && a[1] >= '0' && a[1] <= '9') { *a = 0; b = strrchr(path, ':'); if (b && b[1] >= '0' && b[1] <= '9') { *b = 0; off = strtoull(b + 1, NULL, 10); len = strtoull(a + 1, NULL, 10); } else { *a = ':'; b = NULL; } }
    size_t n;
    unsigned char *all = NULL;
    if (b) {
        FILE *f = fopen(path, "rb");
        all = malloc(len ? len : 1);
        if (!f || fseeko(f, (off_t)off, SEEK_SET) || fread(all, 1, len, f) != len) { free(all); all = NULL; }
        if (f) fclose(f);
        n = len;
    } else all = ptest_slurp(path, &n);
    if (!all) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, spec, all, n, &c, &r, 20)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", spec, n, c.n, r.n); free(c.p); free(r.p); }
    free(all);
}

/* XCOMPRESS 2 (arc-lzx): version 1's exact path with no fallback. Each of version 1's exact cases (XMemCompress's own
 * setting in blocks of 96 KiB, MAKECAB's at a window of 2^16, 700 KiB in one block, the final pad left out) is made again
 * by version 2 with version 1's record byte for byte (record_kept 0); the stream with a block no setting makes, which
 * version 1 keeps, is refused, and version 1's record of it (a kept block) does not open in version 2's encoder. */
static void v2_same(const vg_plugin *P1, const vg_plugin *P2, const char *label, const ptest_buf *s)
{
    ptest_buf c1, r1, c2, r2;
    char err[256] = "";
    int ok1 = ps_decode(P1, s->p, s->n, &c1, &r1, err) == VG_OK;
    CHECK(ok1);
    if (!ok1) return;
    if (ps_round_trip(P2, label, s->p, s->n, &c2, &r2, 20)) {
        CHECK(r1.n == r2.n && !memcmp(r1.p, r2.p, r1.n) && c1.n == c2.n && !memcmp(c1.p, c2.p, c1.n));
        ptest_mem km; vg_reader kr = ptest_reader(&km, r2.p, r2.n);
        CHECK(P2->record_kept(&kr) == 0);
        fprintf(stderr, "  version 2, %s: %zu bytes, record %zu (as version 1's)\n", label, s->n, r2.n);
        free(c2.p); free(r2.p);
    }
    free(c1.p); free(r1.p);
}

static void case_v2(void)
{
    const vg_plugin *P1 = vg_plugin_find("XCOMPRESS", 1), *P2 = vg_plugin_find("XCOMPRESS", 2);
    CHECK(P1 && P2 && P2->version == 2 && P2->record_kept);
    if (!P1 || !P2) return;
    size_t n = 150000;
    unsigned char *d = mixed(n);
    ptest_buf s;
    make_stream(&s, d, n, 96 * 1024, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    v2_same(P1, P2, "itss", &s); free(s.p);
    make_stream(&s, d, n, n, 16, LZXMK_VARIANT_MAKECAB, 0x10000, -1);
    v2_same(P1, P2, "makecab", &s); free(s.p);
    /* the kept block: version 2 refuses the stream, and closes no record that keeps it */
    make_stream(&s, d, n, 50001, 17, LZXMK_VARIANT_ITSS, 0x80000, 1);
    {
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_decode(P2, s.p, s.n, &c, &r, err) != VG_OK && strstr(err, "keeps no block"));
        int ok1 = ps_decode(P1, s.p, s.n, &c, &r, err) == VG_OK;
        CHECK(ok1);
        if (ok1) {
            ptest_mem cm, rm, km;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n), kr = ptest_reader(&km, r.p, r.n);
            CHECK(P2->record_kept(&kr) > 50000);
            void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(e == NULL && strstr(err, "no fallback"));
            if (e) P2->encoder_close(e);
            e = P1->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(e != NULL);
            if (e) P1->encoder_close(e);
            free(c.p); free(r.p);
        }
    }
    free(s.p); free(d);
    n = 700 * 1024;
    d = mixed(n);
    for (size_t i = 0; i + 300000 < n; i += 3) d[i + 300000] = d[i];
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    v2_same(P1, P2, "itss 700 KiB", &s); free(s.p); free(d);
    /* the final pad left out */
    n = 40001;
    d = ps_bytes(n, 1);
    make_stream(&s, d, n, n, 17, LZXMK_VARIANT_ITSS, 0x80000, -1);
    {
        size_t end = s.n - 3, p = 48 + 4, last = 0, lcs = 0;
        while (p < end) { size_t h = s.p[p] == 0xFF ? 5 : 2, cs = (size_t)s.p[p + h - 2] << 8 | s.p[p + h - 1]; last = p; lcs = cs; p += h + cs; }
        size_t h = s.p[last] == 0xFF ? 5 : 2;
        CHECK(p == end && s.p[end - 1] == 0);
        if (p == end && s.p[end - 1] == 0) {
            memmove(s.p + end - 1, s.p + end, 3); s.n--;
            lcs--; s.p[last + h - 2] = (unsigned char)(lcs >> 8); s.p[last + h - 1] = (unsigned char)lcs;
            uint32_t bn = (uint32_t)(s.n - 48 - 4);
            for (int i = 0; i < 4; ++i) s.p[48 + i] = (unsigned char)(bn >> (24 - 8 * i));
            v2_same(P1, P2, "no final pad", &s);
        }
    }
    free(s.p); free(d);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("XCOMPRESS", getenv("XC_VERSION") ? (uint32_t)atoi(getenv("XC_VERSION")) : 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "the LZX decoder\n");
    case_lzxdec();
    fprintf(stderr, "streams of both settings, and a kept block\n");
    case_settings();
    fprintf(stderr, "a block in parts\n");
    case_parts();
    fprintf(stderr, "damaged streams\n");
    case_damage();
    fprintf(stderr, "version 2: version 1's exact path, no kept block\n");
    case_v2();
    {   /* (version 2) the block in parts: version 1's other exact path */
        const vg_plugin *keep = P;
        P = vg_plugin_find("XCOMPRESS", 2);
        fprintf(stderr, "version 2: a block in parts\n");
        if (P) case_parts(); else CHECK(0);
        P = keep;
    }
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
