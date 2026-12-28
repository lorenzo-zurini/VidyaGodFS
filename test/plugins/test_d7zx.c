/* test_d7zx.c - 7-Zip's Deflate made again exactly (d7zx.h) and its deflate unit (deflate.h's kind 5), against KNOWN
 * ANSWERS from 7-Zip's own binaries.
 *
 * The known answers: six generated inputs (ka_make below: text-like words, 300 KB; random 'a' and 'b', 150 KB, whose
 * multi-pass top blocks end at the match memory's limit; random bytes, text, a run of zeros and a run of 5000 'x',
 * 120 KB, with stored blocks and matches past the fast bytes; 100 and 40 bytes of text; nothing) were written to files
 * and compressed with 7-Zip 26.06 for Linux ("7z a -tgzip" at -mx1, -mx5, -mx7, -mx9, "-mx5 -mfb=258 -mpass=15
 * -mmc=145" and "-mx1 -mfb=64 -mpass=3") and with 7-Zip 9.20's 7za.exe under Wine (-mx7 and -mx9, whose cycles are 32).
 * Each raw deflate stream (the gzip file without its header and trailer) is known here by its length and CRC-32; the
 * encoder must make every one of them. Then: the encoder's state saved between two pieces and restored gives the same
 * bytes from there; vgu_decode_exact_7z takes each 7-Zip stream as a unit of kind 5 whose record is the parameters and
 * two sizes, and its cursor makes the stream again whole and at random places; a zlib stream stays the family's; streams
 * no setting it tries makes (7-Zip at 40 fast bytes, stored blocks of 1000 bytes, a stream with history, a damaged one)
 * are refused; a body with another version, parameters or sizes is refused.
 *
 * With "--dump K FILE" it writes generated input K (0 to 9) to FILE (how the known answers were made). Extra arguments
 * that are files are raw deflate streams or gzip files to try as 7-Zip's (each one's setting and speeds printed).
 */
#define _GNU_SOURCE
#include "psimple.h"
#include "d7zx.h"
#include "deflate.h"
#include "zfamily.h"

#include <time.h>
#include <zlib.h>

/* ---- the known-answer inputs (written to files with --dump for the oracle runs) ---------------------------------- */

static uint32_t ka_lcg(uint32_t *s) { *s = *s * 1103515245u + 12345u; return *s >> 8; }
static unsigned char *ka_make(int kind, size_t n, uint32_t seed)
{
    static const char *const W[] = { "the ", "map ", "of ", "seven ", "zip ", "deflate ", "block ", "token ", "match ", "literal ",
                                      "price ", "pass ", "huffman ", "code\n", "window, ", "finder ", "tree. ", "hash " };
    unsigned char *p = malloc(n ? n : 1);
    uint32_t s = seed;
    size_t i = 0;
    while (i < n) {
        if (kind == 1) { p[i++] = (ka_lcg(&s) & 1) ? 'a' : 'b'; continue; }   /* (bit 8 of the state: it repeats every 512 bytes) */
        if (kind == 3) { p[i++] = (ka_lcg(&s) >> 23) & 1 ? 'a' : 'b'; continue; }   /* (bit 31: random) */
        if (kind == 4) {   /* map-like tiles: a terrain that changes now and then, a subtype, four zeros, a flag */
            static uint32_t t;
            if (i == 0) t = 0;
            if (ka_lcg(&s) % 10 == 0) t = (t + ((ka_lcg(&s) >> 12) & 1 ? 1 : 3)) % 4;
            unsigned char tile[7] = { (unsigned char)t, (unsigned char)((ka_lcg(&s) >> 4) % 21), 0, 0, 0, 0, (unsigned char)((ka_lcg(&s) >> 9) % 4) };
            for (int j = 0; j < 7 && i < n; j++) p[i++] = tile[j];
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
#define NIN 10
static const struct { int kind; size_t n; uint32_t seed; } INPUT[NIN] = {
    { 0, 300000, 1 }, { 1, 150000, 2 }, { 2, 120000, 3 }, { 0, 100, 4 }, { 0, 40, 5 }, { 0, 0, 6 },
    /* added after mutants passed: random 'a'/'b' (its multi-pass top blocks end at the match memory, and a match past
     * the fast bytes taken whole there); map-like tiles (7-Zip 9.20's cycles of 32 and today's 80 give other streams);
     * a text whose one block holds exactly 2,000 tokens at -mx5 (codes limited to 9 bits); a text where a top block and
     * its halves cost the same at -mx7 (7-Zip keeps the block) */
    { 3, 400000, 4 }, { 4, 150000, 7 }, { 0, 24145, 1 }, { 0, 25758, 2 } };

typedef struct ka { int input; d7zx_params p; size_t size; uint32_t crc; } ka;
static const ka KA[] = {
    /* 7-Zip 26.06, 7z a -tgzip -mx1 */
    { 0, { 0, 32, 1, 32 }, 51825, 0x06bcb85e }, { 1, { 0, 32, 1, 32 }, 23033, 0x24448960 }, { 2, { 0, 32, 1, 32 }, 36263, 0xa95f27f0 },
    { 3, { 0, 32, 1, 32 }, 77, 0xcad229ad }, { 4, { 0, 32, 1, 32 }, 45, 0x3da09639 }, { 5, { 0, 32, 1, 32 }, 5, 0x4564cc52 },
    /* -mx5 */
    { 0, { 1, 32, 1, 32 }, 43634, 0x1f09aa08 }, { 1, { 1, 32, 1, 32 }, 809, 0x80949d67 }, { 2, { 1, 32, 1, 32 }, 33691, 0xa0d3dde9 },
    { 3, { 1, 32, 1, 32 }, 77, 0xc81b397c }, { 4, { 1, 32, 1, 32 }, 45, 0x3da09639 }, { 5, { 1, 32, 1, 32 }, 5, 0x4564cc52 },
    /* -mx7 */
    { 0, { 1, 64, 3, 48 }, 43061, 0xf4e61294 }, { 1, { 1, 64, 3, 48 }, 807, 0xf4cc753b }, { 2, { 1, 64, 3, 48 }, 32650, 0xdf142323 },
    { 3, { 1, 64, 3, 48 }, 77, 0xc81b397c }, { 4, { 1, 64, 3, 48 }, 42, 0xc2c003d7 }, { 5, { 1, 64, 3, 48 }, 2, 0x6af4413c },
    /* -mx9 */
    { 0, { 1, 128, 10, 80 }, 43035, 0x63405d0c }, { 1, { 1, 128, 10, 80 }, 807, 0xf4cc753b }, { 2, { 1, 128, 10, 80 }, 31643, 0xe0129f63 },
    { 3, { 1, 128, 10, 80 }, 77, 0xc81b397c }, { 4, { 1, 128, 10, 80 }, 42, 0xc2c003d7 }, { 5, { 1, 128, 10, 80 }, 2, 0x6af4413c },
    /* -mx5 -mfb=258 -mpass=15 -mmc=145 */
    { 0, { 1, 258, 15, 145 }, 43019, 0x7e8a1363 }, { 1, { 1, 258, 15, 145 }, 846, 0x9ecd6e21 }, { 2, { 1, 258, 15, 145 }, 31742, 0x4df736de },
    { 3, { 1, 258, 15, 145 }, 77, 0xc81b397c }, { 4, { 1, 258, 15, 145 }, 42, 0xc2c003d7 }, { 5, { 1, 258, 15, 145 }, 2, 0x6af4413c },
    /* -mx1 -mfb=64 -mpass=3 */
    { 0, { 0, 64, 3, 48 }, 49946, 0xe1d1a641 }, { 1, { 0, 64, 3, 48 }, 23491, 0xf7f4b028 }, { 2, { 0, 64, 3, 48 }, 34566, 0xc0202aa5 },
    { 3, { 0, 64, 3, 48 }, 77, 0xcad229ad }, { 4, { 0, 64, 3, 48 }, 42, 0xc2c003d7 }, { 5, { 0, 64, 3, 48 }, 2, 0x6af4413c },
    /* 7-Zip 9.20, 7za.exe a -tgzip -mx7 and -mx9 */
    { 0, { 1, 64, 3, 32 }, 43061, 0xf4e61294 }, { 1, { 1, 64, 3, 32 }, 807, 0xf4cc753b }, { 2, { 1, 64, 3, 32 }, 32650, 0xdf142323 },
    { 0, { 1, 128, 10, 32 }, 43035, 0x63405d0c }, { 1, { 1, 128, 10, 32 }, 807, 0xf4cc753b }, { 2, { 1, 128, 10, 32 }, 31643, 0xe0129f63 },
    { 3, { 1, 128, 10, 32 }, 77, 0xc81b397c }, { 5, { 1, 128, 10, 32 }, 2, 0x6af4413c },
    /* random 'a'/'b': 7z -mx5 -mfb=32 -mpass=2, -mx7, -mx9, -mx5, -mx1 */
    { 6, { 1, 32, 2, 32 }, 56780, 0x45f45f87 }, { 6, { 1, 64, 3, 48 }, 56724, 0xd94bab31 }, { 6, { 1, 128, 10, 80 }, 56724, 0xd94bab31 },
    { 6, { 1, 32, 1, 32 }, 57640, 0x7075ebb0 }, { 6, { 0, 32, 1, 32 }, 66374, 0x1b103bbb },
    /* tiles: 7z -mx9, -mx7, -mx5; 7-Zip 9.20's 7za.exe -mx9 and -mx7 */
    { 7, { 1, 128, 10, 80 }, 29341, 0x7340fcb8 }, { 7, { 1, 64, 3, 48 }, 29382, 0x4cd6da4c }, { 7, { 1, 32, 1, 32 }, 30978, 0xb0d92b41 },
    { 7, { 1, 128, 10, 32 }, 29356, 0xe2da1606 }, { 7, { 1, 64, 3, 32 }, 29398, 0xffe1e902 },
    /* 2,000 tokens: 7z -mx5; a tie between a block and its halves: 7z -mx7 */
    { 8, { 1, 32, 1, 32 }, 4109, 0x573d5958 }, { 9, { 1, 64, 3, 48 }, 4170, 0xbf5adf92 },
};

static unsigned char *inputs[NIN];

/* ---- running the encoder over memory -------------------------------------------------------------------------- */

typedef struct mpull { const unsigned char *p; uint64_t n, at; } mpull;
static int mpull_fn(void *ctx, uint8_t *buf, size_t n)
{
    mpull *m = ctx;
    if (n > m->n - m->at) return -1;
    memcpy(buf, m->p + m->at, n);
    m->at += n;
    return 0;
}

/* the whole stream of d[0, n) with p (NULL: refused) */
static unsigned char *encode(const d7zx_params *p, const unsigned char *d, size_t n, size_t *out_n)
{
    mpull m = { d, n, 0 };
    d7zx *e = d7zx_new(p, n, mpull_fn, &m);
    if (!e) return NULL;
    ptest_buf o = { 0 };
    for (;;) {
        const uint8_t *q;
        size_t k;
        int r = d7zx_more(e, &q, &k);
        if (r < 0) { free(o.p); d7zx_free(e); return NULL; }
        if (r == 0) break;
        b_put(&o, q, k);
    }
    *out_n = o.n;
    d7zx_free(e);
    return o.p ? o.p : malloc(1);
}

static void case_known(void)
{
    int bad = 0;
    for (size_t i = 0; i < sizeof KA / sizeof KA[0]; i++) {
        const ka *k = &KA[i];
        size_t n = 0;
        unsigned char *s = encode(&k->p, inputs[k->input], INPUT[k->input].n, &n);
        uint32_t c = s ? (uint32_t)crc32(0, s, (uInt)n) : 0;
        int ok = s && n == k->size && c == k->crc;
        CHECK(ok);
        if (!ok && bad++ < 8)
            fprintf(stderr, "  input %d at %u,%u,%u,%u: %zu bytes, CRC %08x; 7-Zip's: %zu, %08x\n", k->input, k->p.algo, k->p.fb, k->p.passes,
                    k->p.mc, n, c, k->size, k->crc);
        free(s);
    }
    /* the levels as 7-Zip sets them */
    d7zx_params p;
    d7zx_level(1, &p); CHECK(p.algo == 0 && p.fb == 32 && p.passes == 1 && p.mc == 32);
    d7zx_level(4, &p); CHECK(p.algo == 0 && p.fb == 32 && p.passes == 1);
    d7zx_level(6, &p); CHECK(p.algo == 1 && p.fb == 32 && p.passes == 1 && p.mc == 32);
    d7zx_level(8, &p); CHECK(p.algo == 1 && p.fb == 64 && p.passes == 3 && p.mc == 48);
    d7zx_level(9, &p); CHECK(p.algo == 1 && p.fb == 128 && p.passes == 10 && p.mc == 80);
    d7zx_params badp[] = { { 2, 32, 1, 32 }, { 1, 2, 1, 32 }, { 1, 259, 1, 32 }, { 1, 32, 0, 32 }, { 1, 32, 16, 32 }, { 1, 32, 1, 0 } };
    for (size_t i = 0; i < sizeof badp / sizeof badp[0]; i++) { CHECK(!d7zx_makes(&badp[i])); CHECK(d7zx_new(&badp[i], 10, mpull_fn, NULL) == NULL); }
}

/* the state saved between pieces and restored makes the same bytes from there */
static void case_snapshots(void)
{
    static const d7zx_params P[] = { { 1, 64, 3, 48 }, { 0, 32, 1, 32 }, { 1, 32, 1, 32 } };
    static const int IN[] = { 2, 0, 1 };
    for (int t = 0; t < 3; t++) {
        const unsigned char *d = inputs[IN[t]];
        size_t n = INPUT[IN[t]].n, whole_n = 0;
        unsigned char *whole = encode(&P[t], d, n, &whole_n);
        CHECK(whole != NULL);
        mpull m = { d, n, 0 };
        d7zx *e = d7zx_new(&P[t], n, mpull_fn, &m);
        d7zx_snap *snap[8];
        int ns = 0, pieces = 0;
        for (;;) {
            if (ns < 8 && pieces >= 1) snap[ns++] = d7zx_save(e);
            const uint8_t *q;
            size_t k;
            int r = d7zx_more(e, &q, &k);
            if (r <= 0) break;
            pieces++;
        }
        CHECK(d7zx_out_pos(e) == whole_n);
        d7zx_free(e);
        CHECK(ns >= 2);
        for (int i = 0; i < ns; i++) {
            CHECK(snap[i] != NULL);
            if (!snap[i]) continue;
            uint64_t from = d7zx_snap_out_pos(snap[i]);
            mpull m2 = { d, n, d7zx_snap_pull_from(snap[i]) };
            d7zx *r = d7zx_restore(snap[i], mpull_fn, &m2);
            CHECK(r != NULL);
            ptest_buf o = { 0 };
            for (; r;) {
                const uint8_t *q;
                size_t k;
                int x = d7zx_more(r, &q, &k);
                if (x <= 0) break;
                b_put(&o, q, k);
            }
            CHECK(from + o.n == whole_n && (o.n == 0 || memcmp(o.p, whole + from, o.n) == 0));
            free(o.p);
            d7zx_free(r);
            d7zx_snap_free(snap[i]);
        }
        free(whole);
    }
}

/* ---- the unit ------------------------------------------------------------------------------------------------- */

typedef struct unit_run { ptest_buf content, record; vgu_decode_result res; char err[512]; int rc; } unit_run;

static void decode_unit(const unsigned char *s, size_t n, const unsigned char *hist, size_t nhist, size_t tail, unit_run *u)
{
    memset(u, 0, sizeof *u);
    ptest_mem cm;
    vg_reader c = ptest_reader(&cm, s, n);
    vg_writer cw = ptest_writer(&u->content), rw = ptest_writer(&u->record);
    vgz_search *zs = vgz_search_new();
    vgu_decode_args a = { &c, 0, n, 1ull << 32, hist, nhist, &cw, &rw, 0, NULL, NULL, zs, NULL, NULL };
    (void)tail;
    u->rc = vgu_decode_exact_7z(&a, &u->res, u->err, sizeof u->err);
    vgz_search_free(zs);
}

/* the unit's range made again by a cursor: whole, then at random places */
static int rebuild_unit(const unit_run *u, const unsigned char *s, size_t n)
{
    ptest_mem cm, rm;
    vg_reader c = ptest_reader(&cm, u->content.p, u->content.n), r = ptest_reader(&rm, u->record.p, u->record.n);
    vgu_cursor *cur = vgu_cursor_new();
    char err[256];
    int ok = vgu_check(cur, &r, 0, u->record.n, err, sizeof err) == VG_OK;
    vgu_unit un = { 0, u->record.n, 0, u->content.n, 0, n, u->res.used, NULL, 0 };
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
    free(o);
    vgu_cursor_free(cur);
    return ok;
}

static void case_unit(void)
{
    static const d7zx_params P[] = { { 1, 32, 1, 32 }, { 1, 64, 3, 48 }, { 1, 128, 10, 80 }, { 0, 32, 1, 32 }, { 1, 128, 10, 32 } };
    for (int t = 0; t < 5; t++) {
        for (int in = 0; in < 3; in++) {
            size_t n = 0, cn = INPUT[in].n;
            unsigned char *s = encode(&P[t], inputs[in], cn, &n);
            /* with three bytes after the stream (a tail) */
            unsigned char *st = malloc(n + 3);
            memcpy(st, s, n);
            memcpy(st + n, "abc", 3);
            unit_run u;
            decode_unit(st, n + 3, NULL, 0, 3, &u);
            CHECK(u.rc == VG_OK);
            if (u.rc != VG_OK) fprintf(stderr, "  setting %d input %d: %s\n", t, in, u.err);
            CHECK(u.res.kind == VGU_7ZX && u.res.used == n && u.res.produced == cn);
            CHECK(u.content.n == cn && memcmp(u.content.p, inputs[in], cn) == 0);
            CHECK(u.record.n > 0 && u.record.p[0] == VGU_7ZX && u.record.n <= 1 + 7 * 3 + 3 && u.res.record_end == u.record.n);
            CHECK(memcmp(u.record.p + u.record.n - 3, "abc", 3) == 0);
            {
                ptest_mem km;
                vg_reader kr = ptest_reader(&km, u.record.p, u.record.n);
                CHECK(vgu_record_kept(&kr, 0, u.record.n) == 0);   /* (an exact unit: no kept bytes) */
            }
            CHECK(rebuild_unit(&u, st, n + 3));
            free(u.content.p); free(u.record.p); free(st); free(s);
        }
    }
    /* 7-Zip 9.20's -mx9 on the tiles (today's -mx9 makes other bytes there): a unit whose cycles are 32 */
    {
        d7zx_params q = { 1, 128, 10, 32 };
        size_t n = 0;
        unsigned char *s = encode(&q, inputs[7], INPUT[7].n, &n);
        unit_run u;
        decode_unit(s, n, NULL, 0, 0, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_7ZX && u.record.n >= 8 && u.record.p[3] == 0x80 && u.record.p[4] == 1 && u.record.p[5] == 10 && u.record.p[6] == 32);   /* (kind, version, algorithm, fast bytes 128 in two bytes, passes, cycles) */
        CHECK(rebuild_unit(&u, s, n));
        free(u.content.p); free(u.record.p); free(s);
    }
    /* a zlib stream stays the family's */
    {
        size_t n = INPUT[0].n;
        uLongf zn = compressBound(n);
        unsigned char *z = malloc(zn);
        z_stream zs;
        memset(&zs, 0, sizeof zs);
        deflateInit2(&zs, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        zs.next_in = inputs[0]; zs.avail_in = (uInt)n; zs.next_out = z; zs.avail_out = (uInt)zn;
        deflate(&zs, Z_FINISH);
        size_t used = zs.total_out;
        deflateEnd(&zs);
        unit_run u;
        decode_unit(z, used, NULL, 0, 0, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_FAMILY);
        free(u.content.p); free(u.record.p); free(z);
    }
}

static void case_refused(void)
{
    unit_run u;
    /* 7-Zip at 40 fast bytes and 36 cycles: no setting decode tries */
    {
        d7zx_params p = { 1, 40, 1, 36 };
        size_t n = 0;
        unsigned char *s = encode(&p, inputs[0], INPUT[0].n, &n);
        decode_unit(s, n, NULL, 0, 0, &u);
        CHECK(u.rc == VG_ERR && strstr(u.err, "7-Zip"));
        free(u.content.p); free(u.record.p);
        /* the same stream with a bit of its last block changed (still a stream: a literal's code for another) */
        free(s);
    }
    /* stored blocks of 1000 bytes (neither zlib nor 7-Zip makes them) */
    {
        ptest_buf b = { 0 };
        const unsigned char *d = inputs[2];
        size_t n = 20000;
        for (size_t at = 0; at < n; at += 1000) {
            b_u8(&b, at + 1000 >= n ? 1 : 0);
            b_u16(&b, 1000); b_u16(&b, (unsigned)(~1000u & 0xffff));
            b_put(&b, d + at, 1000);
        }
        decode_unit(b.p, b.n, NULL, 0, 0, &u);
        CHECK(u.rc == VG_ERR);
        free(u.content.p); free(u.record.p); free(b.p);
    }
    /* a 7-Zip stream given history (an MSZIP block's): 7-Zip never makes one */
    {
        d7zx_params p = { 1, 32, 1, 32 };
        size_t n = 0;
        unsigned char *s = encode(&p, inputs[0], 50000, &n);
        unsigned char hist[100];
        memset(hist, 'q', sizeof hist);
        decode_unit(s, n, hist, sizeof hist, 0, &u);
        CHECK(u.rc == VG_ERR);
        free(u.content.p); free(u.record.p);
        /* a damaged stream: cut */
        decode_unit(s, n / 2, NULL, 0, 0, &u);
        CHECK(u.rc == VG_ERR);
        free(u.content.p); free(u.record.p);
        free(s);
    }
    /* bodies this build refuses: another version, parameters out of range, sizes that are not the unit's */
    {
        d7zx_params p = { 1, 32, 1, 32 };
        size_t n = 0;
        unsigned char *s = encode(&p, inputs[2], INPUT[2].n, &n);
        decode_unit(s, n, NULL, 0, 0, &u);
        CHECK(u.rc == VG_OK && u.res.kind == VGU_7ZX);
        ptest_mem cm, rm;
        vg_reader c = ptest_reader(&cm, u.content.p, u.content.n);
        char err[256];
        for (int f = 0; f < 4; f++) {
            unsigned char *r = malloc(u.record.n);
            memcpy(r, u.record.p, u.record.n);
            /* body: version, algo, fb, passes, mc, sizes (all one byte but fb's and the sizes) */
            if (f == 0) r[1] = D7ZX_VERSION + 1;
            if (f == 1) r[2] = 2;
            if (f == 2) r[4] = 0;          /* (fb 32 is one byte: passes 0) */
            vg_reader rr = ptest_reader(&rm, r, u.record.n);
            vgu_cursor *cur = vgu_cursor_new();
            if (f < 3) CHECK(vgu_check(cur, &rr, 0, u.record.n, err, sizeof err) == VG_ERR);
            vgu_unit un = { 0, u.record.n, 0, u.content.n - (f == 3), 0, n, n, NULL, 0 };
            CHECK(vgu_cursor_open(cur, &c, &rr, &un, err, sizeof err) == VG_ERR);
            vgu_cursor_free(cur);
            free(r);
        }
        free(u.content.p); free(u.record.p); free(s);
    }
}

/* ---- real files ------------------------------------------------------------------------------------------------ */

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static void real_file(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    size_t at = 0;
    if (n > 18 && a[0] == 0x1f && a[1] == 0x8b) {
        at = 10;
        if (a[3] & 4) at += 2 + (size_t)(a[at] | a[at + 1] << 8);
        if (a[3] & 8) { while (at < n && a[at]) at++; at++; }
        if (a[3] & 16) { while (at < n && a[at]) at++; at++; }
        if (a[3] & 2) at += 2;
    }
    double t0 = now();
    unit_run u;
    decode_unit(a + at, n - at, NULL, 0, 0, &u);
    double t1 = now();
    int ok = u.rc == VG_OK && rebuild_unit(&u, a + at, u.res.used);
    double t2 = now();
    CHECK(ok);
    fprintf(stderr, "  %s: %s, unit kind %d, stream %llu bytes, content %zu, record %zu; decode %.1f MB/s, rebuild %.1f MB/s%s%s\n", path,
            ok ? "BIT-EXACT" : "REFUSED", u.res.kind, (unsigned long long)u.res.used, u.content.n, u.record.n, (n - at) / 1e6 / (t1 - t0),
            (n - at) / 1e6 / (t2 - t1), u.rc ? ": " : "", u.rc ? u.err : "");
    free(u.content.p); free(u.record.p); free(a);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--dump")) {
        int k = atoi(argv[2]);
        if (k < 0 || k >= NIN) return 2;
        unsigned char *p = ka_make(INPUT[k].kind, INPUT[k].n, INPUT[k].seed);
        FILE *f = fopen(argv[3], "wb");
        if (!f || fwrite(p, 1, INPUT[k].n, f) != INPUT[k].n) return 1;
        fclose(f);
        free(p);
        return 0;
    }
    for (int k = 0; k < NIN; k++) inputs[k] = ka_make(INPUT[k].kind, INPUT[k].n, INPUT[k].seed);
    if (argc > 1) { for (int i = 1; i < argc; i++) real_file(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "known answers from 7-Zip 26.06 and 9.20\n");
    case_known();
    fprintf(stderr, "snapshots\n");
    case_snapshots();
    fprintf(stderr, "the unit (kind 5)\n");
    case_unit();
    fprintf(stderr, "refused\n");
    case_refused();
    for (int k = 0; k < NIN; k++) free(inputs[k]);
    return PTEST_DONE();
}
