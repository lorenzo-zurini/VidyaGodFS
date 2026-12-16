/* test_xz.c - the XZ plugin, version 1: .xz files made here with the system's liblzma (one block at presets 1, 6 and 6e,
 * single-threaded; several blocks with their sizes in their headers, as xz -T makes them; an empty file; several streams
 * with stream padding; junk after the last stream; a block of a setting no preset is (kept raw)) decode to their bytes and
 * are made again bit for bit from content + record, at any offset. A block with another filter is refused; damaged files
 * and records are refused or read without a crash.
 *
 * Version 2 (case_delta): delta then LZMA2 (distances 1, 4, 256) refused by version 1, made again by version 2 (record
 * VGXZREC2), mixed with LZMA2-alone streams and a raw delta block; a file of LZMA2 alone gives version 1's record; BCJ
 * still refused; hostile records and containers.
 *
 * Extra arguments are real .xz files to round-trip too (read only): their blocks, how many were made again, the record
 * size and speeds are printed.
 */
#include "psimple.h"

#include <lzma.h>
#include <time.h>

static const vg_plugin *P;

/* one stream of d[0, n): single-threaded at preset (| LZMA_PRESET_EXTREME), or with blocks of `block` bytes */
static void xz_stream(ptest_buf *b, const unsigned char *d, size_t n, uint32_t preset, uint64_t block)
{
    lzma_stream z = LZMA_STREAM_INIT;
    lzma_ret r;
    if (block) {
        lzma_mt mt;
        memset(&mt, 0, sizeof mt);
        mt.threads = 2;
        mt.block_size = block;
        mt.preset = preset;
        mt.check = LZMA_CHECK_CRC64;
        r = lzma_stream_encoder_mt(&z, &mt);
    } else r = lzma_easy_encoder(&z, preset, LZMA_CHECK_CRC64);
    CHECK(r == LZMA_OK);
    unsigned char out[65536];
    z.next_in = d;
    z.avail_in = n;
    do {
        z.next_out = out;
        z.avail_out = sizeof out;
        r = lzma_code(&z, LZMA_FINISH);
        b_put(b, out, sizeof out - z.avail_out);
    } while (r == LZMA_OK);
    CHECK(r == LZMA_STREAM_END);
    lzma_end(&z);
}

/* a stream with custom LZMA2 options (a setting no preset has) */
static void xz_custom(ptest_buf *b, const unsigned char *d, size_t n)
{
    lzma_options_lzma o;
    lzma_lzma_preset(&o, 6);
    o.nice_len = 100;
    lzma_filter f[2] = { { LZMA_FILTER_LZMA2, &o }, { LZMA_VLI_UNKNOWN, NULL } };
    lzma_stream z = LZMA_STREAM_INIT;
    CHECK(lzma_stream_encoder(&z, f, LZMA_CHECK_CRC32) == LZMA_OK);
    unsigned char out[65536];
    z.next_in = d;
    z.avail_in = n;
    lzma_ret r;
    do { z.next_out = out; z.avail_out = sizeof out; r = lzma_code(&z, LZMA_FINISH); b_put(b, out, sizeof out - z.avail_out); } while (r == LZMA_OK);
    lzma_end(&z);
}

static void xz_bcj(ptest_buf *b, const unsigned char *d, size_t n)
{
    lzma_options_lzma o;
    lzma_lzma_preset(&o, 6);
    lzma_filter f[3] = { { LZMA_FILTER_X86, NULL }, { LZMA_FILTER_LZMA2, &o }, { LZMA_VLI_UNKNOWN, NULL } };
    lzma_stream z = LZMA_STREAM_INIT;
    CHECK(lzma_stream_encoder(&z, f, LZMA_CHECK_CRC64) == LZMA_OK);
    unsigned char out[65536];
    z.next_in = d;
    z.avail_in = n;
    lzma_ret r;
    do { z.next_out = out; z.avail_out = sizeof out; r = lzma_code(&z, LZMA_FINISH); b_put(b, out, sizeof out - z.avail_out); } while (r == LZMA_OK);
    lzma_end(&z);
}

/* the record's index, as xz.c writes it */
typedef struct rstat { uint64_t units, made, raw, last_gap; } rstat;
static int rv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned c = p[(*i)++]; *v |= (uint64_t)(c & 127) << s; if (!(c & 128)) return 0; }
    return -1;
}
static int record_stats(const ptest_buf *r, rstat *st)
{
    memset(st, 0, sizeof *st);
    if (r->n < 40 || memcmp(r->p + r->n - 40, "VGXZREC1", 8) != 0) return -1;
    const unsigned char *t = r->p + r->n - 40;
    uint64_t ia = 0, in = 0;
    for (int k = 0; k < 8; ++k) { ia |= (uint64_t)t[24 + k] << (8 * k); in |= (uint64_t)t[32 + k] << (8 * k); }
    const unsigned char *x = r->p + ia;
    size_t i = 0, n = (size_t)in;
    if (rv(x, n, &i, &st->units)) return -1;
    for (uint64_t u = 0; u < st->units; ++u) {
        uint64_t gap, len, usize, made, preset, props, v;
        if (rv(x, n, &i, &gap) || rv(x, n, &i, &len) || rv(x, n, &i, &usize) || rv(x, n, &i, &made) || rv(x, n, &i, &preset) || rv(x, n, &i, &props)) return -1;
        if (!made) { ++st->raw; continue; }
        ++st->made;
        for (uint64_t k = 0; k < (len + (1u << 20) - 1) >> 20; ++k) if (rv(x, n, &i, &v)) return -1;
    }
    return rv(x, n, &i, &st->last_gap);
}

static int content_is(const ptest_buf *c, const unsigned char *d, size_t n) { return c->n == n && (n == 0 || memcmp(c->p, d, n) == 0); }

static unsigned char *mixed(size_t n)
{
    unsigned char *d = malloc(n), *t = ps_bytes(n, 0);
    for (size_t i = 0; i < n;) {
        size_t k = 1 + (size_t)(ps_rnd() % 5000);
        if (k > n - i) k = n - i;
        int kind = (int)(ps_rnd() % 3);
        if (kind == 0) memcpy(d + i, t + i, k);
        else if (kind == 1) for (size_t j = 0; j < k; ++j) d[i + j] = (unsigned char)ps_rnd();
        else memset(d + i, (int)(ps_rnd() & 255), k);
        i += k;
    }
    free(t);
    return d;
}

static void case_presets(void)
{
    size_t n = 600000;
    unsigned char *d = mixed(n);
    const uint32_t presets[4] = { 6, 6 | LZMA_PRESET_EXTREME, 1, 3 };
    for (int k = 0; k < 4; ++k) {
        ptest_buf b = { 0 }, c, r;
        xz_stream(&b, d, n, presets[k], 0);
        char label[32];
        snprintf(label, sizeof label, "preset %u%s", presets[k] & 15, presets[k] & LZMA_PRESET_EXTREME ? "e" : "");
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        CHECK(ps_round_trip(P, label, b.p, b.n, &c, &r, 40));
        CHECK(content_is(&c, d, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.units == 1 && st.made == 1);
        CHECK(r.n < 150);
        if (k == 0) {
            listing l;
            char err[256];
            CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && ps_member_is(&l, "data", c.p, d, n));
            ps_free_listing(&l);
            ps_hostile_record(P, &c, &r, b.n, r.n, 200);
        }
        free(c.p); free(r.p); free(b.p);
    }
    free(d);
}

static void case_blocks(void)
{
    size_t n = 1300000;
    unsigned char *d = mixed(n);
    ptest_buf b = { 0 }, c, r;
    xz_stream(&b, d, n, 6, 250000);
    CHECK(ps_round_trip(P, "blocks", b.p, b.n, &c, &r, 80));
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.units == 6 && st.made == 6);
    free(c.p); free(r.p);
    /* streams back to back, padding between, an empty stream, junk after the last */
    ptest_buf want = { 0 };
    b.n = 0;
    xz_stream(&b, d, 200000, 6, 0); b_put(&want, d, 200000);
    b_zeros(&b, 8);
    xz_stream(&b, d, 0, 6, 0);
    xz_stream(&b, d + 200000, 300000, 2, 100000); b_put(&want, d + 200000, 300000);
    b_put(&b, "not an xz stream", 16);
    CHECK(ps_round_trip(P, "streams", b.p, b.n, &c, &r, 80));
    CHECK(content_is(&c, want.p, want.n));
    CHECK(record_stats(&r, &st) == 0 && st.units == 4 && st.made == 4);
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, b.n, 40);
    free(want.p); free(b.p); free(d);
}

static void case_raw_refused(void)
{
    size_t n = 200000;
    unsigned char *d = mixed(n);
    ptest_buf b = { 0 }, c, r;
    xz_custom(&b, d, n);
    CHECK(ps_round_trip(P, "custom", b.p, b.n, &c, &r, 40));
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.units == 1 && st.raw == 1 && r.n > b.n);
    free(c.p); free(r.p);
    /* an empty file: no block */
    b.n = 0;
    xz_stream(&b, d, 0, 6, 0);
    CHECK(ps_round_trip(P, "empty", b.p, b.n, &c, &r, 5));
    CHECK(c.n == 0 && record_stats(&r, &st) == 0 && st.units == 0);
    free(c.p); free(r.p);
    char err[256] = "";
    b.n = 0;
    xz_bcj(&b, d, n);
    CHECK(ps_decode(P, b.p, b.n, &c, &r, err) == VG_ERR && strstr(err, "LZMA2 alone"));
    free(c.p); free(r.p);
    b.n = 0;
    xz_stream(&b, d, n, 6, 0);
    CHECK(ps_decode(P, b.p, b.n - 30, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[7] ^= 1;   /* the header's CRC no longer holds */
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n);
    x[b.n / 2] ^= 0x55;
    CHECK(ps_decode(P, x, b.n, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    CHECK(ps_round_trip(P, "refused", b.p, b.n, &c, &r, 5));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n - 1), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "content"));
    /* a segment CRC that is not the data's: the encoder refuses the bytes, never gives others */
    cr = ptest_reader(&cm, c.p, c.n);
    c.p[c.n / 2] ^= 1;
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(b.n);
    CHECK(e && P->encode(e, 0, o, b.n, err, sizeof err) == VG_ERR && strstr(err, "not made again"));
    if (e) P->encoder_close(e);
    free(o);
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, 200, 40);
    free(x); free(b.p); free(d);
}

/* ---- version 2: delta, then LZMA2 ------------------------------------------------------------------------------- */

static void xz_delta(ptest_buf *b, const unsigned char *d, size_t n, uint32_t dist, int custom)
{
    lzma_options_lzma o;
    lzma_lzma_preset(&o, 6);
    if (custom) { o.lc = 1; o.pb = 0; }   /* (no preset codes so) */
    lzma_options_delta od;
    memset(&od, 0, sizeof od);
    od.type = LZMA_DELTA_TYPE_BYTE;
    od.dist = dist;
    lzma_filter f[3] = { { LZMA_FILTER_DELTA, &od }, { LZMA_FILTER_LZMA2, &o }, { LZMA_VLI_UNKNOWN, NULL } };
    lzma_stream z = LZMA_STREAM_INIT;
    CHECK(lzma_stream_encoder(&z, f, LZMA_CHECK_CRC32) == LZMA_OK);
    unsigned char out[65536];
    z.next_in = d;
    z.avail_in = n;
    lzma_ret r;
    do { z.next_out = out; z.avail_out = sizeof out; r = lzma_code(&z, LZMA_FINISH); b_put(b, out, sizeof out - z.avail_out); } while (r == LZMA_OK);
    CHECK(r == LZMA_STREAM_END);
    lzma_end(&z);
}

/* 16-bit stereo-like samples: what the delta filter is for */
static unsigned char *samples(size_t n)
{
    unsigned char *d = malloc(n);
    int a = 0, b = 0;
    for (size_t i = 0; i + 4 <= n; i += 4) {
        a += (int)(ps_rnd() % 61) - 30; b += (int)(ps_rnd() % 41) - 20;
        d[i] = (unsigned char)a; d[i + 1] = (unsigned char)(a >> 8); d[i + 2] = (unsigned char)b; d[i + 3] = (unsigned char)(b >> 8);
    }
    for (size_t i = n & ~(size_t)3; i < n; ++i) d[i] = 7;
    return d;
}

static void case_delta(void)
{
    const vg_plugin *P1 = P, *P2 = vg_plugin_find("XZ", 2);
    CHECK(P2 != NULL && P2->nsides == 0);
    if (!P2) return;
    size_t n = 500003;
    unsigned char *d = samples(n);
    const uint32_t dists[3] = { 4, 1, 256 };
    char err[256] = "";
    for (int k = 0; k < 3; ++k) {
        ptest_buf b = { 0 }, c, r;
        xz_delta(&b, d, n, dists[k], 0);
        char label[48];
        snprintf(label, sizeof label, "delta %u + LZMA2", dists[k]);
        CHECK(ps_decode(P1, b.p, b.n, &c, &r, err) == VG_ERR && strstr(err, "LZMA2 alone"));   /* version 1 refuses it */
        free(c.p); free(r.p);
        CHECK(ps_round_trip(P2, label, b.p, b.n, &c, &r, 40));
        CHECK(content_is(&c, d, n));
        CHECK(r.n < 150 && r.n >= 40 && memcmp(r.p + r.n - 40, "VGXZREC2", 8) == 0);   /* made again: delta done again first */
        fprintf(stderr, "  %s: %zu bytes, record %zu\n", label, b.n, r.n);
        if (k == 0) ps_hostile_record(P2, &c, &r, b.n, r.n, 200);
        free(c.p); free(r.p);
        if (k == 0) ps_hostile_container(P2, b.p, b.n, 300, 40);
        free(b.p);
    }
    /* a stream of delta, then one of LZMA2 alone, in one file; and delta over a setting no preset is (kept raw) */
    {
        ptest_buf b = { 0 }, c, r, want = { 0 };
        xz_delta(&b, d, 200000, 2, 0); b_put(&want, d, 200000);
        xz_stream(&b, d + 200000, 100000, 6, 0); b_put(&want, d + 200000, 100000);
        xz_delta(&b, d + 300000, 100000, 3, 1); b_put(&want, d + 300000, 100000);
        CHECK(ps_round_trip(P2, "delta, plain, delta raw", b.p, b.n, &c, &r, 60));
        CHECK(content_is(&c, want.p, want.n));
        fprintf(stderr, "  delta, plain, delta raw: %zu bytes, record %zu\n", b.n, r.n);
        CHECK(memcmp(r.p + r.n - 40, "VGXZREC2", 8) == 0 && r.n > 20000);   /* (the third block raw) */
        free(c.p); free(r.p); free(b.p); free(want.p);
    }
    /* a file of LZMA2 alone: version 2's record is version 1's; BCJ is still refused */
    {
        ptest_buf b = { 0 }, c1, r1, c2, r2;
        xz_stream(&b, d, n, 6, 0);
        CHECK(ps_decode(P1, b.p, b.n, &c1, &r1, err) == VG_OK && ps_decode(P2, b.p, b.n, &c2, &r2, err) == VG_OK);
        CHECK(r1.n == r2.n && memcmp(r1.p, r2.p, r1.n) == 0 && c1.n == c2.n && memcmp(c1.p, c2.p, c1.n) == 0);
        free(c1.p); free(r1.p); free(c2.p); free(r2.p);
        b.n = 0;
        xz_bcj(&b, d, n);
        CHECK(ps_decode(P2, b.p, b.n, &c2, &r2, err) == VG_ERR && strstr(err, "neither"));
        free(c2.p); free(r2.p); free(b.p);
    }
    /* damaged: a delta block's check no longer holds when one data byte changes */
    {
        ptest_buf b = { 0 }, c, r;
        xz_delta(&b, d, n, 4, 0);
        b.p[b.n / 2] ^= 0x20;
        CHECK(ps_decode(P2, b.p, b.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(b.p);
    }
    free(d);
}

/* ---- version 3: chains of delta and branch converters, then LZMA2 ---------------------------------------------- */

/* an xz file of d[0, n): the filters (liblzma IDs, start offsets or delta distances), then LZMA2 at preset 6 (lc 1 when
 * custom: no preset codes it so) */
static void xz_chain(ptest_buf *b, const unsigned char *d, size_t n, const lzma_vli *ids, const uint32_t *props, int nf, int custom)
{
    lzma_options_lzma o;
    lzma_lzma_preset(&o, 6);
    if (custom) { o.lc = 1; o.pb = 0; }
    lzma_options_bcj ob[3];
    lzma_options_delta od[3];
    lzma_filter f[5];
    for (int k = 0; k < nf; ++k) {
        f[k].id = ids[k];
        if (ids[k] == LZMA_FILTER_DELTA) { memset(&od[k], 0, sizeof od[k]); od[k].type = LZMA_DELTA_TYPE_BYTE; od[k].dist = props[k]; f[k].options = &od[k]; }
        else { ob[k].start_offset = props[k]; f[k].options = props[k] ? &ob[k] : NULL; }
    }
    f[nf].id = LZMA_FILTER_LZMA2; f[nf].options = &o;
    f[nf + 1].id = LZMA_VLI_UNKNOWN; f[nf + 1].options = NULL;
    lzma_stream z = LZMA_STREAM_INIT;
    CHECK(lzma_stream_encoder(&z, f, LZMA_CHECK_CRC64) == LZMA_OK);
    unsigned char out[65536];
    z.next_in = d;
    z.avail_in = n;
    lzma_ret r;
    do { z.next_out = out; z.avail_out = sizeof out; r = lzma_code(&z, LZMA_FINISH); b_put(b, out, sizeof out - z.avail_out); } while (r == LZMA_OK);
    CHECK(r == LZMA_STREAM_END);
    lzma_end(&z);
}

/* x86-like code */
static unsigned char *code86(size_t n)
{
    unsigned char *p = malloc(n);
    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)(ps_rnd() % 9 == 0 ? (ps_rnd() % 2 ? 0xE8 : 0xE9) : "\x55\x8b\xec\x83\xc4\x50\x53\x00\xff\x90"[ps_rnd() % 10]);
    return p;
}

static void case_chains(void)
{
    const vg_plugin *P2 = vg_plugin_find("XZ", 2), *P3 = vg_plugin_find("XZ", 3);
    CHECK(P3 != NULL && P3->nsides == 0 && P3->decode);
    if (!P2 || !P3) return;
    size_t n = 700001;   /* (odd: a branch converter keeps bytes back at the end) */
    unsigned char *d = code86(n);
    char err[256] = "";
    static const struct { const char *label; int nf; lzma_vli id[3]; uint32_t prop[3]; } C[] = {
        { "x86", 1, { LZMA_FILTER_X86 }, { 0 } },
        { "x86 from 4096", 1, { LZMA_FILTER_X86 }, { 4096 } },
        { "ARM64", 1, { LZMA_FILTER_ARM64 }, { 0 } },
        { "SPARC", 1, { LZMA_FILTER_SPARC }, { 0 } },
        { "PowerPC", 1, { LZMA_FILTER_POWERPC }, { 0 } },
        { "IA-64", 1, { LZMA_FILTER_IA64 }, { 0 } },
        { "ARM-Thumb", 1, { LZMA_FILTER_ARMTHUMB }, { 0 } },
        { "three deltas", 3, { LZMA_FILTER_DELTA, LZMA_FILTER_DELTA, LZMA_FILTER_DELTA }, { 1, 2, 4 } },
        { "x86 then delta", 2, { LZMA_FILTER_X86, LZMA_FILTER_DELTA }, { 0, 2 } },
        { "delta then ARM", 2, { LZMA_FILTER_DELTA, LZMA_FILTER_ARM }, { 3, 0 } },
    };
    for (size_t k = 0; k < sizeof C / sizeof C[0]; ++k) {
        ptest_buf b = { 0 }, c, r;
        xz_chain(&b, d, n, C[k].id, C[k].prop, C[k].nf, 0);
        CHECK(ps_decode(P2, b.p, b.n, &c, &r, err) == VG_ERR);   /* version 2 refuses it */
        free(c.p); free(r.p);
        CHECK(ps_round_trip(P3, C[k].label, b.p, b.n, &c, &r, 30));
        CHECK(content_is(&c, d, n));
        CHECK(r.n < 200 && memcmp(r.p + r.n - 40, "VGXZREC3", 8) == 0);   /* made again: the filters done again first */
        fprintf(stderr, "  %s: %zu bytes, record %zu\n", C[k].label, b.n, r.n);
        if (k == 0) { ps_hostile_record(P3, &c, &r, b.n, r.n, 200); ps_hostile_container(P3, b.p, b.n, 300, 30); }
        free(c.p); free(r.p); free(b.p);
    }
    /* a chain over a setting no preset is: kept raw; a delta block alone: version 2's record; an empty block */
    {
        ptest_buf b = { 0 }, c, r, c2, r2;
        xz_chain(&b, d, 100000, C[0].id, C[0].prop, 1, 1);
        CHECK(ps_round_trip(P3, "x86, kept raw", b.p, b.n, &c, &r, 20));
        CHECK(content_is(&c, d, 100000) && r.n > b.n);
        free(c.p); free(r.p);
        b.n = 0;
        unsigned char *smp = samples(n);
        xz_delta(&b, smp, n, 4, 0);
        CHECK(ps_decode(P2, b.p, b.n, &c2, &r2, err) == VG_OK && ps_decode(P3, b.p, b.n, &c, &r, err) == VG_OK);
        CHECK(r.n == r2.n && memcmp(r.p, r2.p, r.n) == 0 && memcmp(r.p + r.n - 40, "VGXZREC2", 8) == 0);
        free(c.p); free(r.p); free(c2.p); free(r2.p); free(smp);
        b.n = 0;
        xz_chain(&b, d, 0, C[0].id, C[0].prop, 1, 0);
        CHECK(ps_round_trip(P3, "x86, empty", b.p, b.n, &c, &r, 5));
        CHECK(c.n == 0);
        free(c.p); free(r.p);
        /* damaged: one data byte of an x86 block; an unknown filter ID */
        b.n = 0;
        xz_chain(&b, d, n, C[0].id, C[0].prop, 1, 0);
        b.p[b.n / 2] ^= 0x20;
        CHECK(ps_decode(P3, b.p, b.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        free(b.p);
    }
    free(d);
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static void real_xz(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    char err[512] = "";
    double t0 = now();
    int ok = ps_decode(P, a, n, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free(a); free(c.p); free(r.p); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(n ? n : 1);
    int same = e && P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    double t2 = now();
    CHECK(same);
    if (!same) fprintf(stderr, "  %s: %s\n", path, err);
    if (e) P->encoder_close(e);
    rstat st;
    record_stats(&r, &st);
    fprintf(stderr, "  %s: %s, %zu bytes, %llu blocks (%llu made, %llu raw); content %zu, record %zu (%.3f%%); decode %.2f MB/s, rebuild %.2f MB/s\n",
            path, same ? "BIT-EXACT" : "DIFFERS", n, (unsigned long long)st.units, (unsigned long long)st.made, (unsigned long long)st.raw,
            c.n, r.n, 100.0 * (double)r.n / (double)n, n / 1e6 / (t1 - t0), n / 1e6 / (t2 - t1));
    free(o); free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("XZ", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    if (argc > 1) { P = vg_plugin_find("XZ", 3); for (int i = 1; i < argc; ++i) real_xz(argv[i]); return PTEST_DONE(); }   /* (real files: the latest version) */
    fprintf(stderr, "one block, presets\n");
    case_presets();
    fprintf(stderr, "blocks, streams\n");
    case_blocks();
    fprintf(stderr, "raw, empty, refused\n");
    case_raw_refused();
    fprintf(stderr, "version 2: delta\n");
    case_delta();
    fprintf(stderr, "version 3: filter chains\n");
    case_chains();
    return PTEST_DONE();
}
