/* test_dizip.c - Info-ZIP's deflate, Wise's and Microsoft's MSZIP made again exactly (dizip.h), and their deflate units
 * (deflate.h's kinds 7 and 8), against KNOWN ANSWERS from the real programs.
 *
 * The known answers (test_dizip_ka.h, made by ~/.fastwork/simtest/arc-deflatezoo/scripts/mkka_dizip.sh over --dump):
 *   - Info-ZIP zip 3.0's own source, built five ways (default; -DMEDIUM_MEM; -DSMALL_MEM; -DDEFL_UNDETERM; -DMEDIUM_MEM
 *     -DDEFL_UNDETERM) and a sixth with deflate()'s lazy loop at every level and -DDEFL_UNDETERM (Wise's, which makes
 *     the 189 streams of Dishonored's Wise installer), each run as "zip -N -X" on one generated input at a time, levels
 *     1 to 9: each deflated member's stream known by its length and CRC-32 (inputs zip chose to store are not listed);
 *   - Microsoft's Cabinet SDK cabarc.exe (1997), under Wine, "cabarc -m MSZIP n" on three generated inputs: each
 *     CFDATA block's deflate stream (after "CK") known by its length and CRC-32, made here from the block before it.
 * Then: the encoder's state saved and restored gives the same bytes; vgu_decode_exact_with(VGU_X_IZIP) takes Info-ZIP
 * streams as kind 7 units and (VGU_X_MS) MSZIP blocks as kind 8 units, each a few bytes (record_kept 0) whose cursor
 * makes the range again whole and at random places; a zlib stream stays the family's; refusals: an MSZIP block whose
 * history is not 32768 bytes, a body of another version or with parameters this build does not make, sizes that are
 * not the unit's, an Info-ZIP unit given history.
 */
#define _GNU_SOURCE
#include "psimple.h"
#include "dizip.h"
#include "deflate.h"
#include "zfamily.h"

#include <zlib.h>

static uint32_t ka_lcg(uint32_t *s) { *s = *s * 1103515245u + 12345u; return *s >> 8; }
static unsigned char *ka_make(int kind, size_t n, uint32_t seed)
{
    static const char *const W[] = { "info ", "zip ", "deflate ", "lazy ", "match ", "window ", "hash ", "chain ", "block ", "tally ",
                                      "stored ", "wise ", "cabinet ", "folder\n", "mszip, ", "gailly ", "adler. ", "trees " };
    unsigned char *p = malloc(n ? n : 1);
    uint32_t s = seed;
    size_t i = 0;
    while (i < n) {
        if (kind == 1) { p[i++] = (ka_lcg(&s) >> 23) & 1 ? 'a' : 'b'; continue; }
        if (kind == 3) { p[i++] = (unsigned char)(ka_lcg(&s) >> 3); continue; }
        if (kind == 4) {
            uint32_t r = ka_lcg(&s);
            unsigned v = (r & 7) ? (r >> 4) % 9 : (r >> 4) & 255;
            size_t run = (r >> 20) % 13 == 0 ? (r >> 12) % 40 + 1 : 1;
            while (run-- && i < n) p[i++] = (unsigned char)v;
            continue;
        }
        if (kind == 2) {
            size_t seg = i % 40000;
            if (seg < 6000) { p[i++] = (unsigned char)ka_lcg(&s); continue; }
            if (seg >= 20000 && seg < 20300) { p[i++] = 0; continue; }
            if (seg >= 30000 && seg < 35000) { p[i++] = 'x'; continue; }
        }
        const char *w = W[ka_lcg(&s) % 18];
        while (*w && i < n) p[i++] = (unsigned char)*w++;
    }
    return p;
}
#define NIN 8
static const struct { int kind; size_t n; uint32_t seed; } INPUT[NIN] = {
    { 0, 300000, 1 }, { 1, 150000, 2 }, { 2, 120000, 3 }, { 0, 100, 4 }, { 4, 200000, 5 }, { 0, 70000, 6 }, { 4, 90000, 7 },
    { 2, 33000, 8 } };

/* variant: 0 default, 1 MEDIUM_MEM, 2 SMALL_MEM, 3 DEFL_UNDETERM, 4 MEDIUM_MEM + DEFL_UNDETERM, 5 lazy + DEFL_UNDETERM */
typedef struct ka { int input, variant, level; size_t size; uint32_t crc; } ka;
typedef struct kams { int input, block; size_t size; uint32_t crc; } kams;
static const ka KA[] = {
#include "test_dizip_ka.h"
};
static const kams KAMS[] = {
#include "test_dizip_kams.h"
};

static unsigned char *inputs[NIN];

static dizip_params params_of(int variant, int level)
{
    dizip_params p = { (uint32_t)level, 15, 15, 0, 0, 0, 0 };
    if (variant == 1 || variant == 4) p.hash_bits = p.lit_bits = 14;
    if (variant == 2) p.hash_bits = p.lit_bits = 13;
    if (variant >= 3) p.undeterm = 1;
    if (variant == 5) p.lazy = 1;
    return p;
}

typedef struct mpull { const unsigned char *p; uint64_t n, at; } mpull;
static int mpull_fn(void *ctx, uint8_t *buf, size_t n)
{
    mpull *m = ctx;
    if (n > m->n - m->at) return -1;
    memcpy(buf, m->p + m->at, n);
    m->at += n;
    return 0;
}

static unsigned char *encode_hist(const dizip_params *p, const unsigned char *d, size_t hist, size_t n, size_t *out_n)
{
    mpull m = { d, hist + n, 0 };
    dizip *e = dizip_new_hist(p, hist, n, NULL, mpull_fn, &m);
    if (!e) return NULL;
    ptest_buf o = { 0 };
    for (;;) {
        const uint8_t *q;
        size_t k;
        int r = dizip_more(e, &q, &k);
        if (r < 0) { free(o.p); dizip_free(e); return NULL; }
        if (r == 0) break;
        b_put(&o, q, k);
    }
    CHECK(dizip_out_pos(e) == o.n);
    *out_n = o.n;
    dizip_free(e);
    return o.p ? o.p : malloc(1);
}
static unsigned char *encode(const dizip_params *p, const unsigned char *d, size_t n, size_t *out_n) { return encode_hist(p, d, 0, n, out_n); }

static void case_known(void)
{
    int bad = 0;
    for (size_t i = 0; i < sizeof KA / sizeof KA[0]; i++) {
        const ka *k = &KA[i];
        dizip_params p = params_of(k->variant, k->level);
        size_t n = 0;
        unsigned char *s = encode(&p, inputs[k->input], INPUT[k->input].n, &n);
        uint32_t c = s ? (uint32_t)crc32(0, s, (uInt)n) : 0;
        int ok = s && n == k->size && c == k->crc;
        CHECK(ok);
        if (!ok && bad++ < 8) fprintf(stderr, "  input %d variant %d level %d: %zu bytes, CRC %08x; Info-ZIP's: %zu, %08x\n", k->input, k->variant, k->level, n, c, k->size, k->crc);
        free(s);
    }
    /* MSZIP: each block from the block before */
    for (size_t i = 0; i < sizeof KAMS / sizeof KAMS[0]; i++) {
        const kams *k = &KAMS[i];
        dizip_params p = { 9, 15, 15, 0, 0, 1, 0 };
        size_t at = (size_t)k->block * 32768, hist = k->block ? 32768 : 0, len = INPUT[k->input].n - at < 32768 ? INPUT[k->input].n - at : 32768, n = 0;
        unsigned char *s = encode_hist(&p, inputs[k->input] + at - hist, hist, len, &n);
        uint32_t c = s ? (uint32_t)crc32(0, s, (uInt)n) : 0;
        int ok = s && n == k->size && c == k->crc;
        CHECK(ok);
        if (!ok && bad++ < 12) fprintf(stderr, "  MSZIP input %d block %d: %zu bytes, CRC %08x; cabarc's: %zu, %08x\n", k->input, k->block, n, c, k->size, k->crc);
        free(s);
    }
    dizip_params bp[] = { { 0, 15, 15, 0, 0, 0, 0 }, { 10, 15, 15, 0, 0, 0, 0 }, { 6, 12, 15, 0, 0, 0, 0 }, { 6, 15, 16, 0, 0, 0, 0 },
                          { 6, 15, 15, 2, 0, 0, 0 }, { 6, 15, 15, 0, 0, 1, 0 }, { 9, 15, 15, 1, 0, 1, 0 }, { 6, 15, 15, 0, 0, 0, 2 } };
    for (size_t i = 0; i < sizeof bp / sizeof bp[0]; i++) { CHECK(!dizip_makes(&bp[i])); CHECK(dizip_new(&bp[i], 10, NULL, mpull_fn, NULL) == NULL); }
    dizip_params ok = { 6, 15, 15, 0, 0, 0, 0 };
    CHECK(dizip_new_hist(&ok, 32768, 10, NULL, mpull_fn, NULL) == NULL);   /* (history only for MSZIP) */
}

static void case_snapshots(void)
{
    static const int V[] = { 0, 4, 5 }, L[] = { 6, 5, 3 }, IN[] = { 0, 4, 2 };
    for (int t = 0; t < 3; t++) {
        dizip_params p = params_of(V[t], L[t]);
        const unsigned char *d = inputs[IN[t]];
        size_t n = INPUT[IN[t]].n, whole_n = 0;
        unsigned char *whole = encode(&p, d, n, &whole_n);
        mpull m = { d, n, 0 };
        dizip *e = dizip_new(&p, n, NULL, mpull_fn, &m);
        dizip_snap *snap[6];
        int ns = 0, pieces = 0;
        for (;;) {
            if (ns < 6 && pieces >= 1) snap[ns++] = dizip_save(e);
            const uint8_t *q;
            size_t k;
            if (dizip_more(e, &q, &k) <= 0) break;
            pieces++;
        }
        dizip_free(e);
        CHECK(ns >= 1);
        for (int i = 0; i < ns; i++) {
            uint64_t from = dizip_snap_out_pos(snap[i]);
            mpull m2 = { d, n, dizip_snap_pull_from(snap[i]) };
            dizip *r = dizip_restore(snap[i], mpull_fn, &m2);
            ptest_buf o = { 0 };
            for (; r;) { const uint8_t *q; size_t k; if (dizip_more(r, &q, &k) <= 0) break; b_put(&o, q, k); }
            CHECK(r && from + o.n == whole_n && (o.n == 0 || memcmp(o.p, whole + from, o.n) == 0));
            free(o.p);
            dizip_free(r);
            dizip_snap_free(snap[i]);
        }
        free(whole);
    }
}

typedef struct unit_run { ptest_buf content, record; vgu_decode_result res; char err[512]; int rc; } unit_run;

static void decode_unit(const unsigned char *s, size_t n, const unsigned char *hist, size_t nhist, unsigned enc, unit_run *u)
{
    memset(u, 0, sizeof *u);
    ptest_mem cm;
    vg_reader c = ptest_reader(&cm, s, n);
    vg_writer cw = ptest_writer(&u->content), rw = ptest_writer(&u->record);
    vgz_search *zs = vgz_search_new();
    vgu_decode_args a = { &c, 0, n, 1ull << 32, hist, nhist, &cw, &rw, 0, NULL, NULL, zs, NULL, NULL };
    u->rc = vgu_decode_exact_with(&a, enc, &u->res, u->err, sizeof u->err);
    vgz_search_free(zs);
}

/* the unit made again from a content that holds hist_n bytes before the stream's own */
static int rebuild_unit(const unit_run *u, const unsigned char *hist, size_t hist_n, const unsigned char *s, size_t n)
{
    unsigned char *all = malloc(hist_n + u->content.n + 1);
    memcpy(all, hist, hist_n);
    memcpy(all + hist_n, u->content.p, u->content.n);
    ptest_mem cm, rm;
    vg_reader c = ptest_reader(&cm, all, hist_n + u->content.n), r = ptest_reader(&rm, u->record.p, u->record.n);
    vgu_cursor *cur = vgu_cursor_new();
    char err[256] = "";
    int ok = vgu_check(cur, &r, 0, u->record.n, err, sizeof err) == VG_OK;
    vgu_unit un = { 0, u->record.n, hist_n, u->content.n, hist_n, n, u->res.used, NULL, 0 };
    ok = ok && vgu_cursor_open(cur, &c, &r, &un, err, sizeof err) == VG_OK;
    unsigned char *o = malloc(n ? n : 1);
    ok = ok && vgu_cursor_read(cur, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, s, n) == 0;
    for (int i = 0; ok && i < 30 && n; i++) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % 20000) + 1;
        if (k > n - at) k = (size_t)(n - at);
        ok = vgu_cursor_read(cur, at, o, k, err, sizeof err) == VG_OK && memcmp(o, s + at, k) == 0;
    }
    if (!ok) fprintf(stderr, "  rebuild: %s\n", err);
    free(o); free(all);
    vgu_cursor_free(cur);
    return ok;
}

static void case_unit(void)
{
    /* Info-ZIP: Paradox's setting, the default build, Wise's, with three bytes after the stream */
    static const int V[] = { 4, 0, 0, 5, 3 }, L[] = { 5, 6, 9, 3, 1 };
    for (int t = 0; t < 5; t++)
        for (int in = 0; in < 3; in++) {
            dizip_params p = params_of(V[t], L[t]);
            size_t n = 0, cn = INPUT[in].n;
            unsigned char *s = encode(&p, inputs[in], cn, &n);
            unsigned char *st = malloc(n + 3);
            memcpy(st, s, n); memcpy(st + n, "abc", 3);
            unit_run u;
            decode_unit(st, n + 3, NULL, 0, VGU_X_IZIP, &u);
            CHECK(u.rc == VG_OK);
            if (u.rc != VG_OK) fprintf(stderr, "  variant %d level %d input %d: %s\n", V[t], L[t], in, u.err);
            /* (a zlib setting may make the same stream: then it is the family's, which is tried first) */
            CHECK(u.res.kind == VGU_IZIP || u.res.kind == VGU_FAMILY);
            CHECK(u.content.n == cn && memcmp(u.content.p, inputs[in], cn) == 0);
            CHECK(u.res.kind != VGU_IZIP || (u.record.n <= 1 + 9 * 3 + 3 && u.record.p[1] == DIZIP_VERSION));
            ptest_mem km;
            vg_reader kr = ptest_reader(&km, u.record.p, u.record.n);
            CHECK(vgu_record_kept(&kr, 0, u.record.n) == 0);
            CHECK(rebuild_unit(&u, NULL, 0, st, n + 3));
            if (in == 2 && t == 0) {
                /* the family alone refuses Paradox's stream, Info-ZIP's encoders take it as kind 7 */
                unit_run v;
                decode_unit(st, n + 3, NULL, 0, 0, &v); CHECK(v.rc == VG_ERR); free(v.content.p); free(v.record.p);
                CHECK(u.res.kind == VGU_IZIP && u.record.n > 3 && u.record.p[2] == 5 && u.record.p[3] == 14 && u.record.p[5] == 1);
                /* bodies refused: another version, level 10, sizes */
                for (int f = 0; f < 3; f++) {
                    unsigned char *r = malloc(u.record.n);
                    memcpy(r, u.record.p, u.record.n);
                    if (f == 0) r[1] = DIZIP_VERSION + 1;
                    if (f == 1) r[2] = 10;
                    ptest_mem rm, cm;
                    vg_reader rr = ptest_reader(&rm, r, u.record.n), c = ptest_reader(&cm, u.content.p, u.content.n);
                    vgu_cursor *cur = vgu_cursor_new();
                    char err[256];
                    if (f < 2) CHECK(vgu_check(cur, &rr, 0, u.record.n, err, sizeof err) == VG_ERR);
                    vgu_unit un = { 0, u.record.n, 0, u.content.n - (f == 2), 0, n + 3, u.res.used, NULL, 0 };
                    CHECK(vgu_cursor_open(cur, &c, &rr, &un, err, sizeof err) == VG_ERR);
                    vgu_unit uh = { 0, u.record.n, 0, u.content.n, 1, n + 3, u.res.used, NULL, 0 };   /* (given history) */
                    if (f == 2) CHECK(vgu_cursor_open(cur, &c, &rr, &uh, err, sizeof err) == VG_ERR);
                    vgu_cursor_free(cur);
                    free(r);
                }
            }
            free(u.content.p); free(u.record.p); free(st); free(s);
        }
    /* MSZIP: blocks 0 to 2 of input 4 as kind 8 units, each with the block before as history */
    dizip_params p = { 9, 15, 15, 0, 0, 1, 0 };
    const unsigned char *in4 = inputs[4];
    for (int b = 0; b < 3; b++) {
        size_t at = (size_t)b * 32768, hist = b ? 32768 : 0, n = 0;
        unsigned char *s = encode_hist(&p, in4 + at - hist, hist, 32768, &n);
        unit_run u;
        decode_unit(s, n, hist ? in4 + at - hist : NULL, hist, VGU_X_MS, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_MSZIP && u.res.used == n && u.content.n == 32768 && memcmp(u.content.p, in4 + at, 32768) == 0);
        if (u.rc != VG_OK) fprintf(stderr, "  MSZIP block %d: %s\n", b, u.err);
        CHECK(u.record.n > 0 && u.record.n <= 1 + 3 * 3 && u.record.p[0] == VGU_MSZIP);
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, u.record.p, u.record.n);
        CHECK(vgu_record_kept(&kr, 0, u.record.n) == 0);
        CHECK(rebuild_unit(&u, in4 + at - hist, hist, s, n));
        if (b == 2) {
            /* history that is not the block before's 32768 bytes: refused at decode and at open */
            unit_run v;
            decode_unit(s, n, in4 + at - 1000, 1000, VGU_X_MS, &v);
            CHECK(v.rc == VG_ERR);
            free(v.content.p); free(v.record.p);
            ptest_mem cm, rm;
            vg_reader c = ptest_reader(&cm, in4 + at - 1000, 1000 + 32768), r = ptest_reader(&rm, u.record.p, u.record.n);
            vgu_cursor *cur = vgu_cursor_new();
            char err[256];
            vgu_unit un = { 0, u.record.n, 1000, 32768, 1000, n, n, NULL, 0 };
            CHECK(vgu_cursor_open(cur, &c, &r, &un, err, sizeof err) == VG_ERR);
            vgu_cursor_free(cur);
        }
        free(u.content.p); free(u.record.p); free(s);
    }
    /* a zlib stream stays the family's */
    {
        size_t n = INPUT[0].n;
        uLongf zn = compressBound(n);
        unsigned char *z = malloc(zn);
        z_stream zs;
        memset(&zs, 0, sizeof zs);
        deflateInit2(&zs, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        zs.next_in = inputs[0]; zs.avail_in = (uInt)n; zs.next_out = z; zs.avail_out = (uInt)zn;
        deflate(&zs, Z_FINISH);
        size_t used = zs.total_out;
        deflateEnd(&zs);
        unit_run u;
        decode_unit(z, used, NULL, 0, VGU_X_IZIP, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_FAMILY);
        free(u.content.p); free(u.record.p); free(z);
    }
}

/* (CAB 11) MSZIP reading a byte past each block's end (ms_past) and warmed up from several blocks: a block made from
 * every block before it equals the continuous run, block for block; a trap at a block's end (its last 6 bytes seen
 * twice before, followed by 0x03 far back and by something else nearer) is decided by the byte read; the block before's bytes (DIZIP_PAST_BUFFER) and the
 * search at exactly 3 bytes left (ms_search3) each change a block made for them; both only for MSZIP. */
static void case_ms_past(void)
{
    const size_t NB = 4, N = NB * 32768 + 9000;
    unsigned char *d = malloc(N);
    memcpy(d, inputs[0], N < INPUT[0].n ? N : INPUT[0].n);
    static const unsigned char T[6] = { 'Q', 'W', 'E', 'R', 'T', 'Y' };
    for (size_t s = 0; s + 32768 <= N; s += 32768) {
        memcpy(d + s + 1000, T, 6); d[s + 1006] = 0x03;
        memcpy(d + s + 30000, T, 6); d[s + 30006] = 0x5A;
        d[s + 32768 - 7] = (unsigned char)(0x80 + s / 32768);
        memcpy(d + s + 32768 - 6, T, 6);
    }
    for (uint32_t past = 1; past <= 4; past += 3) {
        dizip_params p = { 9, 15, 15, 0, 0, 1, 0, past };
        size_t cn = 0;
        unsigned char *cont = encode(&p, d, N, &cn);
        ptest_buf all = { 0 };
        int ok = cont != NULL;
        for (size_t k = 0; ok && k * 32768 < N; k++) {
            size_t len = N - k * 32768 < 32768 ? N - k * 32768 : 32768, n = 0;
            unsigned char *s = encode_hist(&p, d, k * 32768, len, &n);
            if (!s) { ok = 0; break; }
            b_put(&all, s, n);
            free(s);
        }
        CHECK(ok && all.n == cn && memcmp(all.p, cont, cn) == 0);
        free(all.p); free(cont);
    }
    /* the trap: the byte read decides block 1's last match */
    dizip_params p3 = { 9, 15, 15, 0, 0, 1, 0, 0x03 + 1 }, p0 = { 9, 15, 15, 0, 0, 1, 0, 0x00 + 1 };
    size_t n3 = 0, n0 = 0;
    unsigned char *s3 = encode_hist(&p3, d, 32768, 32768, &n3), *s0 = encode_hist(&p0, d, 32768, 32768, &n0);
    CHECK(s3 && s0 && (n3 != n0 || memcmp(s3, s0, n3) != 0));
    free(s3); free(s0);
    dizip_params bad1 = { 6, 15, 15, 0, 0, 0, 0, 4, 0 }, bad2 = { 9, 15, 15, 0, 0, 1, 0, 259, 0 }, stale = { 9, 15, 15, 0, 0, 1, 0, 0, 0 };
    dizip_params bad3 = { 6, 15, 15, 0, 0, 0, 0, 0, 1 }, bad4 = { 9, 15, 15, 0, 0, 1, 0, 0, 2 }, buf = { 9, 15, 15, 0, 0, 1, 0, DIZIP_PAST_BUFFER, 1 };
    CHECK(!dizip_makes(&bad1) && !dizip_makes(&bad2) && !dizip_makes(&bad3) && !dizip_makes(&bad4) && dizip_makes(&buf));
    CHECK(dizip_new_hist(&stale, 32768 + 5, 10, NULL, mpull_fn, NULL) == NULL);   /* (history: whole blocks) */
    /* the block before's bytes at the same offsets (DirectX 7's reading) and the search at 3 bytes left change a trap */
    {
        size_t na = 0, nb = 0;
        dizip_params q3 = { 9, 15, 15, 0, 0, 1, 0, DIZIP_PAST_BUFFER, 0 };
        unsigned char *e = malloc(32768 + 5000);
        memcpy(e, d, 32768 + 5000);
        memcpy(e + 32768 + 1000, "XYZ", 3); e[32768 + 4996] = 0xEE; memcpy(e + 32768 + 4997, "XYZ", 3);
        unsigned char *sa = encode_hist(&q3, e, 32768, 5000, &na), *sb = encode_hist(&buf, e, 32768, 5000, &nb);
        CHECK(sa && sb && (na != nb || memcmp(sa, sb, na) != 0));
        free(sa); free(sb);
        /* a short last block ending with 6 bytes seen twice before, far followed by the block before's byte at the
         * offset just past the end (what a reused buffer holds there), near by another: only the buffer reading takes
         * the far one */
        const size_t L = 5000;
        memcpy(e, d, 32768 + L);
        const unsigned char b0 = e[L] ? e[L] : (e[L] = 0x41), other = (unsigned char)(b0 ^ 0x5A);
        memcpy(e + 32768 + 500, "QWERTY", 6); e[32768 + 506] = b0;
        memcpy(e + 32768 + 4000, "QWERTY", 6); e[32768 + 4006] = other;
        e[32768 + L - 7] = 0xEE; memcpy(e + 32768 + L - 6, "QWERTY", 6);
        dizip_params z0 = { 9, 15, 15, 0, 0, 1, 0, 0x00 + 1, 0 }, zb = { 9, 15, 15, 0, 0, 1, 0, DIZIP_PAST_BUFFER, 0 };
        unsigned char *s0 = encode_hist(&z0, e, 32768, L, &na), *sbf = encode_hist(&zb, e, 32768, L, &nb);
        CHECK(s0 && sbf && (na != nb || memcmp(s0, sbf, na) != 0));
        free(s0); free(sbf); free(e);
    }
    /* (arc-misc5) DirectX 8.1's reading, 03 10 03 10 ...: a block ending with 6 bytes seen twice before, far followed by
     * 03 10, near by 03 5A, takes the far one (8 bytes against 7); 0x03 alone takes the near one; the heap reading is
     * MSZIP's only, and a block made from every block before it equals the continuous run */
    {
        dizip_params ph = { 9, 15, 15, 0, 0, 1, 0, DIZIP_PAST_HEAP, 0 }, q3 = { 9, 15, 15, 0, 0, 1, 0, 0x03 + 1, 0 }, hz = { 6, 15, 15, 0, 0, 0, 0, DIZIP_PAST_HEAP, 0 };
        CHECK(dizip_makes(&ph) && !dizip_makes(&hz));
        unsigned char *e = malloc(2 * 32768);
        memcpy(e, d, 2 * 32768);
        memcpy(e + 32768 + 1000, "QWERTY", 6); e[32768 + 1006] = 0x03; e[32768 + 1007] = 0x10;
        memcpy(e + 32768 + 30000, "QWERTY", 6); e[32768 + 30006] = 0x03; e[32768 + 30007] = 0x5A;
        e[32768 + 32768 - 7] = 0xEE; memcpy(e + 32768 + 32768 - 6, "QWERTY", 6);
        size_t na = 0, nb = 0;
        unsigned char *sh = encode_hist(&ph, e, 32768, 32768, &na), *s3b = encode_hist(&q3, e, 32768, 32768, &nb);
        CHECK(sh && s3b && (na != nb || memcmp(sh, s3b, na) != 0));
        /* the same trap with 03 5A far and 03 10 near: both readings take the near one, alike */
        e[32768 + 1007] = 0x5A; e[32768 + 30007] = 0x10;
        size_t nc = 0, nd = 0;
        unsigned char *th = encode_hist(&ph, e, 32768, 32768, &nc), *t3 = encode_hist(&q3, e, 32768, 32768, &nd);
        CHECK(th && t3 && nc == nd && memcmp(th, t3, nc) == 0);
        free(sh); free(s3b); free(th); free(t3); free(e);
        size_t cn = 0;
        unsigned char *cont = encode(&ph, d, N, &cn);
        ptest_buf all = { 0 };
        int ok = cont != NULL;
        for (size_t k = 0; ok && k * 32768 < N; k++) {
            size_t len = N - k * 32768 < 32768 ? N - k * 32768 : 32768, n = 0;
            unsigned char *s = encode_hist(&ph, d, k * 32768, len, &n);
            if (!s) { ok = 0; break; }
            b_put(&all, s, n);
            free(s);
        }
        CHECK(ok && all.n == cn && memcmp(all.p, cont, cn) == 0);
        free(all.p); free(cont);
    }
    fprintf(stderr, "  MSZIP with the byte past the ends: warmed up from every block before = the continuous run; the trap decided\n");
    free(d);
}

/* (arc-oldzip) WinZip's configuration and the carried window: dizip_window_after (and dizip_wpush in uneven pieces) equals
 * the window the encoder leaves, for sizes around every read and slide, both first reads, from zeros and from an image;
 * WinZip's normal configuration (8, 16, 258, 32) makes other bytes than every level's row on one input (so the
 * configuration is used), and a window carried in changes a stream's last match; dizip_makes refuses a partial or out
 * of range configuration and one with ms. */
static void case_winzip(void)
{
    const size_t N = 300000;
    unsigned char *d = malloc(N), *img = malloc(DIZIP_WINDOW), *w2 = malloc(DIZIP_WINDOW), *w3 = malloc(DIZIP_WINDOW);
    uint64_t s = 5;
    for (size_t i = 0; i < N; i++) { s = s * 6364136223846793005ull + 1442695040888963407ull; d[i] = i % 7 ? (unsigned char)(i / 3) : (unsigned char)(s >> 56); }
    static const size_t SZ[] = { 0, 1, 2, 100, 261, 262, 263, 32768, 32769, 65536 - 262, 65536 - 263, 65536 - 261, 65535, 65536, 65537,
                                 98304 - 262, 98304 - 261, 98304, 98305, 131072, 131072 - 262, 131071, 200000, 262144 };
    int bad = 0, tot = 0;
    for (int r16 = 0; r16 < 2; r16++)
        for (int lv = 1; lv <= 9; lv += 4)
            for (size_t k = 0; k < sizeof SZ / sizeof SZ[0]; k++)
                for (int pre = 0; pre < 2; pre++) {
                    size_t n = SZ[k];
                    dizip_params p = { (uint32_t)lv, 15, 15, 1, (uint32_t)r16, 0, 0 };
                    for (size_t i = 0; i < DIZIP_WINDOW; i++) img[i] = pre ? (unsigned char)(i * 7 + 3) : 0;
                    mpull m = { d + 11, n, 0 };
                    dizip *e = dizip_new(&p, n, img, mpull_fn, &m);
                    const uint8_t *q;
                    size_t qn;
                    while (e && dizip_more(e, &q, &qn) == 1) {}
                    mpull m2 = { d + 11, n, 0 };
                    int ok = e && dizip_window_after(&p, pre ? img : NULL, n, mpull_fn, &m2, w2) == 0 && memcmp(w2, dizip_window(e), DIZIP_WINDOW) == 0;
                    /* the same pushed in pieces of 1, 777 and 40000 bytes */
                    memcpy(w3, img, DIZIP_WINDOW);
                    dizip_wstate st = { 0 };
                    size_t at = 0, piece[3] = { 1, 777, 40000 };
                    for (int j = 0; at < n; j++) { size_t c = piece[j % 3] < n - at ? piece[j % 3] : n - at; dizip_wpush(w3, &st, d + 11 + at, c); at += c; }
                    dizip_wend(w3, &st);
                    ok = ok && memcmp(w3, w2, DIZIP_WINDOW) == 0;
                    tot++;
                    if (!ok && bad++ < 4) fprintf(stderr, "  window after %zu bytes (16-bit first read %d, level %d, image %d) is not the encoder's\n", n, r16, lv, pre);
                    CHECK(ok);
                    dizip_free(e);
                }
    fprintf(stderr, "  dizip_window_after: %d of %d windows the encoder's\n", tot - bad, tot);
    /* WinZip's normal configuration differs from every level's row on one of the inputs */
    dizip_params wz = { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 258, 32 };
    CHECK(dizip_makes(&wz));
    int differs_all = 0;
    for (int in = 0; in < NIN && !differs_all; in++) {
        size_t nw = 0;
        unsigned char *sw = encode(&wz, inputs[in], INPUT[in].n, &nw);
        int same_level = 0;
        for (int lv = 1; lv <= 9; lv++) {
            dizip_params q = { (uint32_t)lv, 15, 15, 1, 0, 0, 1 };
            size_t nq = 0;
            unsigned char *sq = encode(&q, inputs[in], INPUT[in].n, &nq);
            same_level += sq && nq == nw && memcmp(sq, sw, nw) == 0;
            free(sq);
        }
        differs_all = sw && same_level == 0;
        free(sw);
    }
    CHECK(differs_all);
    /* a carried window changes a stream's last match: text, a member of 100,000 bytes or so, then a short one that
     * begins with its last 40 bytes (searched over cut points, as test_zip's ZIP 10 case) */
    {
        static const char *const W[] = { "textures/", "models/", "alice ", "queen ", "{\n", "}\n", "map ", "$lightmap ", "rgbGen ", "\t" };
        uint64_t sd = 2000;
        for (size_t i = 0; i < N;) { sd = sd * 6364136223846793005ull + 1; const char *w = W[(sd >> 33) % 10]; while (*w && i < N) d[i++] = (unsigned char)*w++; }
        int differs = 0;
        for (size_t k = 0; k < 400 && !differs; k++) {
            size_t c0 = 200000 + k * 97, bl = 150 + (k * 37) % 900;
            mpull m0 = { d + 100000, c0 - 100000, 0 };
            dizip_window_after(&wz, NULL, c0 - 100000, mpull_fn, &m0, img);
            const unsigned char *b = d + c0 - 40;
            mpull ma = { b, bl, 0 }, mb = { b, bl, 0 };
            dizip *e0 = dizip_new(&wz, bl, NULL, mpull_fn, &ma), *e1 = dizip_new(&wz, bl, img, mpull_fn, &mb);
            ptest_buf o0 = { 0 }, o1 = { 0 };
            const uint8_t *q;
            size_t qn;
            while (e0 && dizip_more(e0, &q, &qn) == 1) b_put(&o0, q, qn);
            while (e1 && dizip_more(e1, &q, &qn) == 1) b_put(&o1, q, qn);
            differs = o0.n != o1.n || memcmp(o0.p, o1.p, o0.n) != 0;
            dizip_free(e0); dizip_free(e1); free(o0.p); free(o1.p);
        }
        CHECK(differs);
    }
    /* Info-ZIP streams whose last match runs past one of the encoder's reads (65,536 bytes, then 32,768 at a time)
     * after inflate has taken every compressed byte: the unit's own inflate must still give the match's rest (before
     * arc-oldzip it failed there, refusing the stream: Alice's keep_brick1_4ash.ftx, its last 12 bytes). Ends of zeros
     * of several lengths across both read boundaries; each stream one the zlib family does not make. */
    {
        static const dizip_params PS[] = { { 5, 14, 14, 1, 0, 0, 0 }, { 3, 15, 15, 1, 0, 0, 1 }, { 4, 13, 13, 1, 0, 0, 0 },
                                           { 6, 13, 13, 0, 0, 0, 0 }, { 2, 15, 15, 0, 0, 0, 0 }, { 7, 14, 14, 1, 0, 0, 0 } };
        int tried = 0, good = 0;
        unsigned char *f = malloc(131072 + 4096);
        for (int k = 0; k < 96; k++) {
            /* (the end: a run of a 4-byte pattern, as a texture's last rows, ending 1 to 48 bytes past the read boundary,
             * so that its last match of 258 bytes or less straddles it: Alice's ends 00 00 00 FF repeated, 12 past) */
            size_t edge = k < 48 ? 65536 : 98304, pre = edge - 1500, run = 1500 + 1 + (size_t)(k % 48);
            memcpy(f, d + 1000, pre);
            for (size_t j = 0; j < run; j++) f[pre + j] = (j & 3) == 3 ? 0xFF : 0;
            size_t fl = pre + run;
            for (size_t pi = 0; pi < sizeof PS / sizeof PS[0]; pi++) {
                size_t fn = 0;
                unsigned char *fs = encode(&PS[pi], f, fl, &fn);
                unit_run u;
                decode_unit(fs, fn, NULL, 0, VGU_X_IZIP, &u);
                int family = u.rc == VG_OK && u.res.kind == VGU_FAMILY;
                if (!family) {
                    tried++;
                    int ok = u.rc == VG_OK && u.res.kind == VGU_IZIP && u.content.n == fl && memcmp(u.content.p, f, fl) == 0;
                    if (!ok) fprintf(stderr, "  a last match past a read (%zu + %zu zeros, setting %zu): %s\n", pre, run, pi, u.err);
                    good += ok;
                }
                free(u.content.p); free(u.record.p); free(fs);
                if (!family) break;
            }
        }
        fprintf(stderr, "  last matches past a read: %d of %d streams made again\n", good, tried);
        CHECK(tried >= 48 && good == tried);
        free(f);
    }
    dizip_params bp[] = { { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 0, 258, 32 }, { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 259, 32 },
                          { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 2, 32 }, { 5, 15, 15, 1, 0, 0, 1, 0, 0, 0, 16, 258, 32 },
                          { 5, 15, 15, 1, 0, 0, 1, 0, 0, 8, 16, 258, 0 }, { 9, 15, 15, 0, 0, 1, 0, 0, 0, 32, 258, 258, 4096 } };
    for (size_t i = 0; i < sizeof bp / sizeof bp[0]; i++) CHECK(!dizip_makes(&bp[i]));
    dizip_params msp = { 9, 15, 15, 0, 0, 1, 0 };
    mpull mm = { d, 10, 0 };
    CHECK(dizip_window_after(&msp, NULL, 10, mpull_fn, &mm, w2) == -1);
    free(d); free(img); free(w2); free(w3);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--dump")) {
        int k = atoi(argv[2]);
        if (k < 0 || k >= NIN) return 2;
        unsigned char *p = ka_make(INPUT[k].kind, INPUT[k].n, INPUT[k].seed);
        FILE *f = fopen(argv[3], "wb");
        if (!f || (INPUT[k].n && fwrite(p, 1, INPUT[k].n, f) != INPUT[k].n)) return 1;
        fclose(f);
        free(p);
        return 0;
    }
    for (int k = 0; k < NIN; k++) inputs[k] = ka_make(INPUT[k].kind, INPUT[k].n, INPUT[k].seed);
    fprintf(stderr, "known answers from Info-ZIP's zip and Microsoft's cabarc\n");
    case_known();
    fprintf(stderr, "snapshots\n");
    case_snapshots();
    fprintf(stderr, "the units (kinds 7 and 8)\n");
    case_unit();
    fprintf(stderr, "MSZIP's byte past the ends and longer warm-ups (CAB 11)\n");
    case_ms_past();
    fprintf(stderr, "WinZip's configuration and the carried window (arc-oldzip)\n");
    case_winzip();
    for (int k = 0; k < NIN; k++) free(inputs[k]);
    return PTEST_DONE();
}
