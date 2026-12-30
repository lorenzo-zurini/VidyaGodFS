/* test_zfamily.c - the zlib family's engines (zfamily.h): the system zlib (engine 0) and zlib 1.0's decisions (zold.c,
 * engines 1 and 2), through deflate.h's units as the plugins use them.
 *
 * Streams are made here with each engine at many settings, from data that makes zlib 1.0's block truncation fire and
 * whose ends make the cap at the input's end matter. A search made with VGZ_OLD_ZLIB must find every one of them as a
 * family unit and encode it back bit for bit, whole and in random ranges (a long one through the checkpoints); a search
 * without it must never record engines 1 or 2. Engine 0's known-answer checks are pinned (ZIP 2's and CAB 2's records
 * hold them). Records whose engine, known-answer check or CRCs do not hold are refused, and a fuzz loop damages family
 * records under ASan. And engine 3, Microsoft's deflate (arc-deflatezoo: engine3 below). */
#include "ptest.h"
#include "deflate.h"
#include "zfamily.h"
#include "zold.h"

#include <zlib.h>

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* data in turns of words and noise, so that some 4096-symbol stretches look incompressible (truncation fires there) */
static void gen(unsigned char *p, size_t n, uint64_t seed)
{
    static const char *const w[] = { "the ", "old ", "zlib ", "block ", "cut ", "here ", "\r\n", "data1.cab ", "chunk ", "of " };
    uint64_t x = seed;
    int noise = 0;
    for (size_t i = 0; i < n;) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        if (x % 1000 < 4) noise = !noise;
        if (noise) p[i++] = (unsigned char)(x >> 24);
        else for (const char *s = w[(x >> 33) % 10]; *s && i < n; s++) p[i++] = (unsigned char)*s;
    }
}

/* a stream as a program would make it: input in pieces of 9973 bytes, then Z_FINISH */
static size_t make(int engine, const unsigned char *in, size_t n, int lv, int m, int w, int st, const unsigned char *dict,
                   size_t nd, unsigned char *out, size_t cap)
{
    size_t o = 0;
    if (engine == VGZ_ENGINE_ZLIB) {
        z_stream z;
        memset(&z, 0, sizeof z);
        if (deflateInit2(&z, lv, Z_DEFLATED, -w, m, st) != Z_OK) return 0;
        if (dict) deflateSetDictionary(&z, dict, (uInt)nd);
        z.next_out = out; z.avail_out = (uInt)cap;
        for (size_t at = 0;; ) {
            size_t k = n - at < 9973 ? n - at : 9973;
            z.next_in = (Bytef *)(in + at); z.avail_in = (uInt)k; at += k;
            int rc = deflate(&z, at == n ? Z_FINISH : Z_NO_FLUSH);
            if (at == n) { while (rc == Z_OK) rc = deflate(&z, Z_FINISH); break; }
        }
        o = z.total_out;
        deflateEnd(&z);
        return o;
    }
    vgzold *h = engine == VGZ_ENGINE_MSO ? vgzold_new_ex(lv, w, m, st, 1, 1, 1) : vgzold_new(lv, w, m, st, engine == VGZ_ENGINE_ZLIB10_CAP);
    if (!h) return 0;
    if (dict) vgzold_dict(h, dict, (unsigned)nd);
    unsigned char *op = out;
    unsigned on = (unsigned)cap;
    for (size_t at = 0;; ) {
        size_t k = n - at < 9973 ? n - at : 9973;
        const unsigned char *ip = in + at;
        unsigned in_n = (unsigned)k;
        at += k;
        int rc = vgzold_deflate(h, &ip, &in_n, &op, &on, at == n ? Z_FINISH : Z_NO_FLUSH);
        if (at == n) { while (rc == Z_OK) rc = vgzold_deflate(h, &ip, &in_n, &op, &on, Z_FINISH); break; }
    }
    o = cap - on;
    vgzold_free(h);
    return o;
}

typedef struct cplist { vgd_checkpoint *p; size_t n, cap; } cplist;
static int cp_push(void *user, const vgd_checkpoint *cp)
{
    cplist *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->p = realloc(l->p, l->cap * sizeof *l->p); }
    l->p[l->n++] = *cp;
    return VG_OK;
}

/* one stream as a unit: decoded (with the history before it, as MSZIP would give it), then encoded back */
typedef struct unit { ptest_buf c, r; cplist cps; vgu_decode_result res; int engine; } unit;

static void unit_free(unit *u) { free(u->c.p); free(u->r.p); free(u->cps.p); memset(u, 0, sizeof *u); }

static int decode_unit(const unsigned char *s, size_t sn, size_t usize, const unsigned char *hist, size_t nh, vgz_search *S, unit *u)
{
    memset(u, 0, sizeof *u);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, s, sn);
    vg_writer cw = ptest_writer(&u->c), rw = ptest_writer(&u->r);
    vgu_decode_args a = { &r, 0, sn, usize, hist, nh, &cw, &rw, 0, cp_push, &u->cps, S, NULL, NULL };
    char err[512] = "";
    if (vgu_decode(&a, &u->res, err, sizeof err) != VG_OK) { fprintf(stderr, "  decode: %s\n", err); return 0; }
    u->engine = u->res.kind == VGU_FAMILY && u->r.n > 5 ? u->r.p[5] >> 4 : -1;
    return u->res.produced == usize;
}

/* the content of a unit, with the history before it (the encoder reads the dictionary from there) */
static int encode_unit(const unit *u, const unsigned char *s, size_t sn, const unsigned char *hist, size_t nh, int ranges)
{
    ptest_buf c2 = { 0 };
    if (nh) ptest_buf_write(&c2, hist, nh);
    if (u->c.n) ptest_buf_write(&c2, u->c.p, u->c.n);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c2.p, c2.n), rr = ptest_reader(&rm, u->r.p, u->r.n);
    vgu_cursor *c = vgu_cursor_new();
    vgu_unit x = { 0, u->r.n, nh, u->c.n, nh, sn, u->res.used, u->cps.n ? u->cps.p : NULL, u->cps.n };
    char err[512] = "";
    unsigned char *o = malloc(sn + 1);
    int ok = vgu_check(c, &rr, 0, u->r.n, err, sizeof err) == VG_OK && vgu_cursor_open(c, &cr, &rr, &x, err, sizeof err) == VG_OK &&
             vgu_cursor_read(c, 0, o, sn, err, sizeof err) == VG_OK && memcmp(o, s, sn) == 0;
    for (int i = 0; ok && i < ranges; i++) {
        size_t at = sn ? (size_t)(rnd() % sn) : 0, k = (size_t)(rnd() % 70000) + 1;
        if (k > sn - at) k = sn - at;
        ok = vgu_cursor_read(c, at, o, k, err, sizeof err) == VG_OK && memcmp(o, s + at, k) == 0;
    }
    if (!ok) fprintf(stderr, "  encode: %s\n", err[0] ? err : "other bytes");
    vgu_cursor_free(c);
    free(o);
    free(c2.p);
    return ok;
}

/* The known-answer checks are pinned: engine 0's are what ZIP 2 and CAB 2 records hold, engines 1 and 2's what the
 * port gave when its records were checked against real InstallShield volumes (GTA III, Vice City, San Andreas, Worms 4).
 * Any change to the port's decisions changes them. And the engines' checks all differ from each other. */
static void known_answers(void)
{
    static const uint32_t PINNED[3][3] = {   /* [engine][level 1, 5, 9] */
        { 0xa6774c89u, 0xe9ef4e57u, 0x8b76cc6cu }, { 0xb3fb5c61u, 0x28a353b5u, 0x17cf093du }, { 0x7320eecdu, 0x4b33c6cbu, 0x98734198u } };
    for (int e = 0; e < 3; e++)
        for (int i = 0; i < 3; i++) {
            vgz_setting s = { (uint8_t)(1 + 4 * i), 15, 8, 0, 0, 0, 0, 0, (uint8_t)e };
            uint32_t k = 0;
            CHECK(vgz_kat(&s, &k) == VG_OK && k == PINNED[e][i]);
            if (k != PINNED[e][i]) fprintf(stderr, "  engine %d level %d: known answer %08x, pinned %08x\n", e, s.level, k, PINNED[e][i]);
        }
    int distinct = 1;
    for (int lv = 1; lv <= 9; lv++)
        for (int d = 0; d < 2; d++) {
            uint32_t k[3];
            for (int e = 0; e < 3; e++) { vgz_setting s = { (uint8_t)lv, 15, 8, 0, 0, 0, (uint8_t)d, 0, (uint8_t)e }; CHECK(vgz_kat(&s, &k[e]) == VG_OK); }
            if (k[0] == k[1] || k[0] == k[2] || k[1] == k[2]) distinct = 0;
        }
    CHECK(distinct);
    vgz_setting bad = { 6, 15, 8, 0, 0, 0, 0, 0, 6 };   /* (engines 0 to 5 exist: 3 Microsoft's, 4 zlib 1.1's, 5 (arc-zipmakers2) zlib 1.1's
                                                         with the truncation every 8192 symbols; 6 is none) */
    uint32_t k;
    CHECK(vgz_kat(&bad, &k) == VG_ERR);
    vgz_setting e5 = { 6, 15, 8, 0, 0, 0, 0, 0, 5 };
    CHECK(vgz_kat(&e5, &k) == VG_OK);
}

/* every engine, many settings, the data in IS-like 32 KiB chunks and in longer and shorter streams */
static void engines(void)
{
    static const size_t SIZES[] = { 32768, 32768, 12412, 538, 30884, 200000, 0 };
    static const int LEVELS[] = { 1, 3, 4, 6, 9 }, MEMS[] = { 8, 9, 6 };
    vgz_search *old = vgz_search_new_flags(VGZ_OLD_ZLIB), *plain = vgz_search_new();
    int total = 0, differ = 0, found = 0, roundtrips = 0, plain_old = 0, plain_found_differing = 0, engine_seen[3] = { 0 };
    unsigned char *d = malloc(200000), *s = malloc(400000), *s0 = malloc(400000);
    for (size_t zi = 0; zi < sizeof SIZES / sizeof *SIZES; zi++)
        for (int e = 1; e <= 2; e++)
            for (int li = 0; li < 5; li++)
                for (int mi = 0; mi < 3; mi++) {
                    size_t n = SIZES[zi];
                    gen(d, n, 1000 * zi + 10 * li + mi + 1);
                    /* an ending like the KAT's: an old copy of the last bytes followed by zeros, a recent one by 'q' */
                    if (n > 600) {
                        memcpy(d + n - 500, "vgzEN", 5); memset(d + n - 495, 0, 40);
                        memcpy(d + n - 100, "vgzENq", 6); memcpy(d + n - 6, "QvgzEN", 6);
                    }
                    int lv = LEVELS[li], m = MEMS[mi], w = zi == 3 ? 10 : 15;
                    size_t sn = make(e, d, n, lv, m, w, Z_DEFAULT_STRATEGY, NULL, 0, s, 400000);
                    size_t s0n = make(VGZ_ENGINE_ZLIB, d, n, lv, m, w, Z_DEFAULT_STRATEGY, NULL, 0, s0, 400000);
                    int dif = sn != s0n || memcmp(s, s0, sn) != 0;
                    total++;
                    differ += dif;
                    unit u;
                    if (decode_unit(s, sn, n, NULL, 0, old, &u)) {
                        int fam = u.res.kind == VGU_FAMILY;
                        found += fam;
                        if (fam && u.engine >= 0 && u.engine < 3) engine_seen[u.engine]++;
                        if (!fam) fprintf(stderr, "  engine %d level %d memLevel %d, %zu bytes: not found\n", e, lv, m, n);
                        roundtrips += encode_unit(&u, s, sn, NULL, 0, 6);
                    }
                    unit_free(&u);
                    if (decode_unit(s, sn, n, NULL, 0, plain, &u)) {
                        if (u.res.kind == VGU_FAMILY && u.engine != VGZ_ENGINE_ZLIB) plain_old++;
                        if (dif && u.res.kind == VGU_FAMILY) plain_found_differing++;
                        CHECK(encode_unit(&u, s, sn, NULL, 0, 2));
                    }
                    unit_free(&u);
                }
    CHECK(found == total && roundtrips == total);
    CHECK(differ >= total / 3);             /* (the data does make zlib 1.0's decisions differ from today's) */
    CHECK(engine_seen[1] > 0 && engine_seen[2] > 0);
    CHECK(plain_old == 0 && plain_found_differing == 0);
    fprintf(stderr, "engines: %d streams made by zlib 1.0's engines (%d differ from today's zlib); found with VGZ_OLD_ZLIB %d "
            "(as engine 0 %d, 1 %d, 2 %d), encoded back %d; without it never an old engine\n",
            total, differ, found, engine_seen[0], engine_seen[1], engine_seen[2], roundtrips);
    vgz_search_free(old);
    vgz_search_free(plain);
    free(d); free(s); free(s0);
}

/* one search over a run of 32 KiB chunks, as the ISCAB plugin decodes a file; and a chunk with a dictionary */
static void chunks_and_dict(void)
{
    size_t n = 32768 * 12 + 9000;
    unsigned char *d = malloc(n), *s = malloc(65536);
    gen(d, n, 4242);
    vgz_search *S = vgz_search_new_flags(VGZ_OLD_ZLIB);
    int all = 1, k = 0;
    for (size_t at = 0; at < n; at += 32768, k++) {
        size_t m = n - at < 32768 ? n - at : 32768;
        size_t sn = make(VGZ_ENGINE_ZLIB10, d + at, m, 6, 8, 15, 0, NULL, 0, s, 65536);
        unit u;
        int ok = decode_unit(s, sn, m, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && encode_unit(&u, s, sn, NULL, 0, 3);
        all = all && ok;
        unit_free(&u);
    }
    CHECK(all);
    /* with the 32 KiB before it as the dictionary (MSZIP's way) */
    size_t sn = make(VGZ_ENGINE_ZLIB10, d + 65536, 32768, 9, 8, 15, 0, d + 32768, 32768, s, 65536);
    unit u;
    CHECK(decode_unit(s, sn, 32768, d + 32768, 32768, S, &u) && u.res.kind == VGU_FAMILY && u.r.n > 5 && (u.r.p[5] & 8));
    CHECK(encode_unit(&u, s, sn, d + 32768, 32768, 8));
    unit_free(&u);
    /* then a chunk with no history, by the same setting: the latest hit (with a dictionary) is not one the search would
     * try for it, so the fast check does not keep it; the record says no dictionary */
    sn = make(VGZ_ENGINE_ZLIB10, d + 131072, 32768, 9, 8, 15, 0, NULL, 0, s, 65536);
    CHECK(decode_unit(s, sn, 32768, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && u.r.n > 5 && !(u.r.p[5] & 8));
    CHECK(encode_unit(&u, s, sn, NULL, 0, 4));
    unit_free(&u);
    vgz_search_free(S);
    fprintf(stderr, "chunks: %d chunks of one file through one search, and one with a dictionary\n", k);
    free(d); free(s);
}

/* one long stream: the cursor's checkpoints are copies of the old engine's state */
static void long_stream(void)
{
    size_t n = 6u << 20;
    unsigned char *d = malloc(n), *s = malloc(n);
    gen(d, n, 777);
    size_t sn = make(VGZ_ENGINE_ZLIB10, d, n, 6, 8, 15, 0, NULL, 0, s, n);
    vgz_search *S = vgz_search_new_flags(VGZ_OLD_ZLIB);
    unit u;
    CHECK(decode_unit(s, sn, n, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && u.engine != VGZ_ENGINE_ZLIB);
    CHECK(encode_unit(&u, s, sn, NULL, 0, 80));
    fprintf(stderr, "long: %zu bytes deflated to %zu, record %zu\n", n, sn, u.r.n);
    unit_free(&u);
    vgz_search_free(S);
    free(d); free(s);
}

/* an old engine's record, changed: refused at the check or at encode, never other bytes */
static void refusals(void)
{
    size_t n = 32768 * 3;
    unsigned char *d = malloc(n), *s = malloc(n);
    gen(d, n, 31337);
    size_t sn = make(VGZ_ENGINE_ZLIB10, d, n, 6, 8, 15, 0, NULL, 0, s, n), s0n;
    unsigned char *s0 = malloc(n);
    s0n = make(VGZ_ENGINE_ZLIB, d, n, 6, 8, 15, 0, NULL, 0, s0, n);
    CHECK(s0n != sn || memcmp(s0, s, sn) != 0);   /* (engine 0 makes other bytes from this data) */
    vgz_search *S = vgz_search_new_flags(VGZ_OLD_ZLIB);
    unit u;
    CHECK(decode_unit(s, sn, n, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && u.engine == VGZ_ENGINE_ZLIB10);
    unsigned char *keep = malloc(u.r.n);
    memcpy(keep, u.r.p, u.r.n);
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, u.c.p, u.c.n), rr = ptest_reader(&rm, u.r.p, u.r.n);
    vgu_unit x = { 0, u.r.n, 0, u.c.n, 0, sn, u.res.used, NULL, 0 };
    char err[512];
    unsigned char *o = malloc(sn);
    /* (1) the flags' top bits set: the record does not read (arc-zipmakers2: engine 1 | 0x40 is now engine 5, which exists;
     * | 0x60 names engine 7, which does not) */
    vgu_cursor *c = vgu_cursor_new();
    u.r.p[5] = (unsigned char)(u.r.p[5] | 0x60);
    CHECK(vgu_check(c, &rr, 0, u.r.n, err, sizeof err) == VG_ERR && strstr(err, "does not read"));
    /* (2) its known-answer check one bit off: refused, as zlib 1.0's decisions */
    memcpy(u.r.p, keep, u.r.n);
    u.r.p[6] ^= 1;
    CHECK(vgu_check(c, &rr, 0, u.r.n, err, sizeof err) == VG_ERR && strstr(err, "zlib 1.0") && strstr(err, "known-answer"));
    /* (3) engine 0 or 2 named instead, with their own right checks: the segment CRCs refuse their bytes */
    for (int e = 0; e <= 3; e += e == 0 ? 2 : 1) {   /* (engines 0, 2 and 3) */
        memcpy(u.r.p, keep, u.r.n);
        u.r.p[5] = (unsigned char)((u.r.p[5] & 0x0f) | e << 4);
        vgz_setting st = { u.r.p[1], u.r.p[2], u.r.p[3], u.r.p[4], 0, 0, 0, 0, (uint8_t)e };
        uint32_t k = 0;
        CHECK(vgz_kat(&st, &k) == VG_OK);
        u.r.p[6] = (unsigned char)k; u.r.p[7] = (unsigned char)(k >> 8); u.r.p[8] = (unsigned char)(k >> 16); u.r.p[9] = (unsigned char)(k >> 24);
        vgu_cursor *c2 = vgu_cursor_new();
        int opened = vgu_check(c2, &rr, 0, u.r.n, err, sizeof err) == VG_OK && vgu_cursor_open(c2, &cr, &rr, &x, err, sizeof err) == VG_OK;
        CHECK(opened);
        err[0] = 0;
        int rc = opened ? vgu_cursor_read(c2, 0, o, sn, err, sizeof err) : VG_ERR;
        /* (refused when that engine makes other bytes; when it makes the same, they are the right bytes) */
        unsigned char *se = malloc(n);
        size_t sen = make(e, d, n, 6, 8, 15, 0, NULL, 0, se, n);
        int same_bytes = sen == sn && memcmp(se, s, sn) == 0;
        CHECK(same_bytes ? rc == VG_OK && memcmp(o, s, sn) == 0 : rc == VG_ERR);
        fprintf(stderr, "  engine %d named instead: %s\n", e, rc == VG_ERR ? err : "the same bytes (that engine makes them too)");
        free(se);
        vgu_cursor_free(c2);
    }
    /* (4) damage anywhere in the record: refused or (where it does not matter) the same bytes; never a crash */
    int refused = 0, same = 0, wrong = 0;
    for (int it = 0; it < 400; it++) {
        memcpy(u.r.p, keep, u.r.n);
        for (int f = 1 + (int)(rnd() % 3); f > 0; f--) u.r.p[rnd() % u.r.n] ^= (unsigned char)(1u << (rnd() % 8));
        vg_reader r2 = ptest_reader(&rm, u.r.p, rnd() % 8 ? u.r.n : (size_t)(rnd() % u.r.n));
        vgu_cursor *c2 = vgu_cursor_new();
        vgu_unit x2 = x;
        x2.rec_end = r2.size;
        if (vgu_check(c2, &r2, 0, r2.size, err, sizeof err) != VG_OK || vgu_cursor_open(c2, &cr, &r2, &x2, err, sizeof err) != VG_OK ||
            vgu_cursor_read(c2, 0, o, sn, err, sizeof err) != VG_OK) refused++;
        else if (memcmp(o, s, sn) == 0) same++;
        else wrong++;
        vgu_cursor_free(c2);
    }
    CHECK(wrong == 0);
    fprintf(stderr, "refusals: a damaged old-engine record 400 times: %d refused, %d the same bytes, %d wrong\n", refused, same, wrong);
    vgu_cursor_free(c);
    unit_free(&u);
    vgz_search_free(S);
    free(keep); free(o); free(d); free(s); free(s0);
}

/* ---- the search's short cuts: each must find what the full search finds, and never keep a setting that misses ------ */

/* noise: random bytes (3-byte strings repeat by chance, far apart) */
static void noise(unsigned char *p, size_t n, uint64_t seed)
{
    uint64_t x = seed;
    for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i] = (unsigned char)(x >> 29); }
}

/* engine 0 through zlib with a flush every `every` content bytes (and at the end too when flush_end), in one call each */
static size_t make_flush(const unsigned char *in, size_t n, int lv, int flush, size_t every, int flush_end, unsigned char *out, size_t cap)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (deflateInit2(&z, lv, Z_DEFLATED, -15, 8, 0) != Z_OK) return 0;
    z.next_out = out; z.avail_out = (uInt)cap;
    for (size_t at = 0; at < n;) {
        size_t k = n - at < every ? n - at : every;
        z.next_in = (Bytef *)(in + at); z.avail_in = (uInt)k; at += k;
        if (at < n || (flush_end && k == every)) deflate(&z, flush);
        else deflate(&z, Z_NO_FLUSH);
    }
    while (deflate(&z, Z_FINISH) == Z_OK) {}
    size_t o = z.total_out;
    deflateEnd(&z);
    return o;
}

static int level_of(const unit *u) { return u->res.kind == VGU_FAMILY && u->r.n > 5 ? u->r.p[1] : -1; }

/* What the survey says about zlib's own streams is what level_fits relies on: at levels 4 to 9 (every engine) no match of
 * 3 bytes from more than 4096 back, and with the filtered strategy none of 5 bytes or fewer. Level 1 does make far ones
 * (so the flag is seen), and such a stream is still found. */
static void survey_rules(void)
{
    size_t n = 400000;
    unsigned char *d = malloc(n), *s = malloc(n + 65536);
    int checked = 0, far_at_1 = 0;
    for (int data = 0; data < 3; data++) {
        if (data == 0) noise(d, n, 99);
        else if (data == 1) gen(d, n, 5150);
        else { noise(d, n, 7); gen(d + n / 2, n / 2, 8); }   /* (noise, then words) */
        for (int e = 0; e <= 2; e++)
            for (int lv = 1; lv <= 9; lv++)
                for (int st = 0; st <= 1; st++) {
                    size_t sn = make(e, d, n, lv, 8, 15, st, NULL, 0, s, n + 65536);
                    vgd_survey *v = calloc(1, sizeof *v);
                    v->upto = 0;
                    v->dist1_only = 1;
                    v->first_type = -1;
                    v->first_stored = UINT64_MAX;
                    ptest_mem m;
                    vg_reader r = ptest_reader(&m, s, sn);
                    ptest_buf cb = { 0 };
                    vg_writer w = ptest_writer(&cb);
                    vgd_decode_args a = { &r, 0, sn, n, NULL, 0, &w, NULL, 0, NULL, NULL, v, NULL, NULL };
                    vgd_decode_result res;
                    char err[256];
                    CHECK(vgd_decode(&a, &res, err, sizeof err) == VG_OK && res.produced == n && memcmp(cb.p, d, n) == 0);
                    if (lv >= 4) CHECK(!v->far3);
                    if (lv >= 4 && st == Z_FILTERED) CHECK(!v->short_match);
                    if (lv == 1 && e == 0 && v->far3) far_at_1++;
                    checked++;
                    free(v);
                    free(cb.p);
                }
    }
    CHECK(far_at_1 >= 2);
    /* a level 1 stream with far matches: found (its level is not ruled out), and made again */
    noise(d, n, 7);
    gen(d + n / 2, n / 2, 8);
    size_t sn = make(VGZ_ENGINE_ZLIB, d, n, 1, 8, 15, 0, NULL, 0, s, n + 65536);
    vgz_search *S = vgz_search_new();
    unit u;
    CHECK(decode_unit(s, sn, n, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && level_of(&u) == 1 && encode_unit(&u, s, sn, NULL, 0, 4));
    unit_free(&u);
    uint64_t fast = 0, tries1 = 0, triesN = 0, checks = 0;
    vgz_search_counts(S, &fast, &tries1, &checks);
    CHECK(tries1 == 1);   /* (levels 6 and 9, before 1 in the search's order, are not tried) */
    vgz_search_free(S);
    /* a stream no one setting makes (level 9, then level 4 after 1500 bytes: the same deflate_slow, no block ends
     * there): kept as tokens, every check of it failed */
    gen(d, 200000, 6);
    {
        z_stream z;
        memset(&z, 0, sizeof z);
        CHECK(deflateInit2(&z, 9, Z_DEFLATED, -15, 8, 0) == Z_OK);
        z.next_out = s; z.avail_out = (uInt)(n + 65536);
        z.next_in = d; z.avail_in = 1500;
        deflate(&z, Z_NO_FLUSH);
        deflateParams(&z, 4, 0);
        z.avail_in += 200000 - 1500;
        while (deflate(&z, Z_FINISH) == Z_OK) {}
        sn = z.total_out;
        deflateEnd(&z);
    }
    S = vgz_search_new();
    /* (no setting makes it: the model unit takes it, dmodel.h) */
    CHECK(decode_unit(s, sn, 200000, NULL, 0, S, &u) && u.res.kind == VGU_MODEL && encode_unit(&u, s, sn, NULL, 0, 4));
    unit_free(&u);
    vgz_search_counts(S, &fast, &triesN, &checks);
    CHECK(triesN == 12);   /* (one window, memLevel 8: the default strategy's 9 levels, the filtered one's 1 to 3) */
    vgz_search_free(S);
    fprintf(stderr, "survey rules: %d streams of zlib's (3 engines, levels 1-9, default and filtered); level 1 reached far in %d; "
            "settings tried: %llu for a far-reaching level 1 stream, %llu for one zlib did not make\n", checked, far_at_1,
            (unsigned long long)tries1, (unsigned long long)triesN);
    free(d); free(s);
}

/* The fast check: a run of streams made with one setting, of every size the call pattern cares about (none, one byte,
 * a try's sizes, a piece's multiples, past a try): after the first, each is made by the fast check alone, and each
 * one's record makes it again. */
static void fast_runs(void)
{
    static const size_t SZ[] = { 50000, 0, 1, 2048, 3000, 16000, 20000, 65536, 131072, 262144, 262145, 300000, 700000 };
    const int NS = (int)(sizeof SZ / sizeof *SZ);
    size_t cap = 700000 + 65536;
    unsigned char *d = malloc(cap), *s = malloc(cap);
    vgz_search *S = vgz_search_new();
    int all = 1;
    for (int i = 0; i < NS; i++) {
        gen(d, SZ[i], 1000 + (uint64_t)i);
        size_t sn = make(VGZ_ENGINE_ZLIB, d, SZ[i], 9, 8, 15, 0, NULL, 0, s, cap);
        unit u;
        int ok = decode_unit(s, sn, SZ[i], NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && encode_unit(&u, s, sn, NULL, 0, 5);
        if (ok && SZ[i] >= 3000) ok = level_of(&u) == 9;
        if (!ok) fprintf(stderr, "  fast run: the stream of %zu bytes\n", SZ[i]);
        all = all && ok;
        unit_free(&u);
    }
    CHECK(all);
    uint64_t fast = 0, tries = 0, checks = 0;
    vgz_search_counts(S, &fast, &tries, &checks);
    CHECK(fast == (uint64_t)NS - 1);
    uint64_t tries_first = tries;
    /* streams a try made whole (up to 256 KiB of content) need no check of their own; a longer one, one */
    for (int k = 0; k < 2; k++) {
        size_t m = k ? 300000 : 200000;
        gen(d, m, 55 + (uint64_t)k);
        size_t sn = make(VGZ_ENGINE_ZLIB, d, m, 6, 8, 15, 0, NULL, 0, s, cap);
        vgz_search *S2 = vgz_search_new();
        unit u;
        uint64_t f2, t2, c2;
        CHECK(decode_unit(s, sn, m, NULL, 0, S2, &u) && u.res.kind == VGU_FAMILY && encode_unit(&u, s, sn, NULL, 0, 3));
        vgz_search_counts(S2, &f2, &t2, &c2);
        CHECK(c2 == (uint64_t)k && t2 == 1);
        unit_free(&u);
        vgz_search_free(S2);
    }
    /* a flush pattern (the fast check feeds the pieces that end at its flush points), the same setting again */
    for (int k = 0; k < 2; k++) {
        gen(d, 100000, 77 + (uint64_t)k);
        size_t sn = make_flush(d, 100000, 6, Z_SYNC_FLUSH, 25000, 0, s, cap);
        unit u;
        CHECK(decode_unit(s, sn, 100000, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && encode_unit(&u, s, sn, NULL, 0, 5));
        unit_free(&u);
    }
    vgz_search_counts(S, &fast, &tries, &checks);
    CHECK(fast == (uint64_t)NS);   /* (the second flushed stream: by the fast check) */
    fprintf(stderr, "fast runs: %d streams of one setting, %llu by the fast check, %llu settings tried in all (%llu on the first)\n",
            NS + 2, (unsigned long long)fast, (unsigned long long)tries, (unsigned long long)tries_first);
    vgz_search_free(S);
    free(d); free(s);
}

/* NEAR MISSES: settings that make the same bytes for a long way and then differ must not be kept for each other. */
static void near_misses(void)
{
    size_t nn = 1200000, nt = 300000, n = nn + nt, cap = n + n / 8 + 65536;
    unsigned char *d = malloc(n), *s8 = malloc(cap), *s9 = malloc(cap), *t = malloc(cap);
    /* two levels that make the same bytes of noise and part in the words after it */
    static const int PAIRS[][2] = { { 6, 7 }, { 7, 6 }, { 5, 6 }, { 8, 9 }, { 4, 5 } };
    int la = 0, lb = 0;
    size_t na = 0, nb = 0, same = 0;
    for (int p = 0; p < 5 && !la; p++)
        for (uint64_t seed = 1; seed <= 3 && !la; seed++) {
            noise(d, nn, 4321 * seed);
            gen(d + nn, nt, 1234 * seed);
            na = make(VGZ_ENGINE_ZLIB, d, n, PAIRS[p][0], 8, 15, 0, NULL, 0, s8, cap);
            nb = make(VGZ_ENGINE_ZLIB, d, n, PAIRS[p][1], 8, 15, 0, NULL, 0, s9, cap);
            same = 0;
            while (same < na && same < nb && s8[same] == s9[same]) same++;
            if (same > 400000 && (na != nb || same < na)) { la = PAIRS[p][0]; lb = PAIRS[p][1]; }
        }
    CHECK(la != 0);   /* (they agree well past every try, and differ) */
    vgz_search *S = vgz_search_new();
    unit u;
    /* level lb found first, from a stream of the words alone */
    size_t tn = make(VGZ_ENGINE_ZLIB, d + nn, nt, lb, 8, 15, 0, NULL, 0, t, cap);
    CHECK(decode_unit(t, tn, nt, NULL, 0, S, &u) && level_of(&u) == lb);
    unit_free(&u);
    /* level la's stream: lb is run along it and parts late; la is found */
    uint64_t f0, t0, f1, t1, checks;
    vgz_search_counts(S, &f0, &t0, &checks);
    CHECK(decode_unit(s8, na, n, NULL, 0, S, &u) && level_of(&u) == la && encode_unit(&u, s8, na, NULL, 0, 6));
    vgz_search_counts(S, &f1, &t1, &checks);
    CHECK(f1 == f0 && t1 > t0);
    unit_free(&u);
    /* and lb's (la the latest hit now): lb is found, not la */
    CHECK(decode_unit(s9, nb, n, NULL, 0, S, &u) && level_of(&u) == lb && encode_unit(&u, s9, nb, NULL, 0, 6));
    unit_free(&u);
    vgz_search_free(S);
    /* a stream that differs from the latest hit only at its end (a flush at the end too, or not) */
    S = vgz_search_new();
    gen(d, 100000, 31);
    size_t a = make_flush(d, 100000, 6, Z_SYNC_FLUSH, 25000, 0, s8, cap), b = make_flush(d, 100000, 6, Z_SYNC_FLUSH, 25000, 1, s9, cap);
    CHECK(a != b);
    CHECK(decode_unit(s8, a, 100000, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && u.r.n > 5 && !(u.r.p[5] & 4) && encode_unit(&u, s8, a, NULL, 0, 4));
    unit_free(&u);
    CHECK(decode_unit(s9, b, 100000, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && u.r.n > 5 && (u.r.p[5] & 4) && encode_unit(&u, s9, b, NULL, 0, 4));
    unit_free(&u);
    CHECK(decode_unit(s8, a, 100000, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY && u.r.n > 5 && !(u.r.p[5] & 4) && encode_unit(&u, s8, a, NULL, 0, 4));
    unit_free(&u);
    vgz_search_free(S);
    /* a stream zlib did not make, after hits: tokens, its content written once */
    S = vgz_search_new();
    gen(d, 60000, 5);
    size_t k = make(VGZ_ENGINE_ZLIB, d, 60000, 6, 8, 15, 0, NULL, 0, t, cap);
    CHECK(decode_unit(t, k, 60000, NULL, 0, S, &u) && u.res.kind == VGU_FAMILY);
    unit_free(&u);
    t[k / 2] ^= 0x01;   /* (one bit: it may no longer inflate, or inflate to other bytes zlib does not make) */
    int dec = decode_unit(t, k, 60000, NULL, 0, S, &u);
    if (dec) CHECK(u.c.n == u.res.produced && encode_unit(&u, t, k, NULL, 0, 4));   /* (its content written once) */
    int tokens = u.res.kind == VGU_TOKENS;
    unit_free(&u);
    vgz_search_free(S);
    fprintf(stderr, "near misses: levels %d and %d agree for %zu of %zu bytes and are told apart; flush at the end or not; a damaged stream%s\n",
            la, lb, same, na, dec ? (tokens ? " kept as tokens" : " (another stream zlib makes)") : " refused");
    free(d); free(s8); free(s9); free(t);
}

/* (arc-deflatezoo) ENGINE 3, Microsoft's deflate (zfamily.h, zold.c's vg_nil1): zlib's decisions with the string at window
 * index 0 matchable. Its known answer is EXCEL'S OWN STREAM: printerSettings1.bin of a workbook Excel saved (Age of
 * Empires II's Forgotten Empires, "Calculate gatherers wood-marathon.xlsx": every member zlib level 1 at memLevel 9 with
 * a sync flush at the end, then Z_FINISH), 220 bytes starting with 64 zeros, which Excel matches from the second byte at
 * distance 1 and zlib cannot. Then: zold with the cap, without the truncation and without vg_nil1 is zlib 1.4 itself (the
 * system zlib) at many settings; streams engine 3 makes from data that starts with a run, at many settings, are found
 * by a search made with VGZ_MSO_ZLIB as engine 3 (where zlib makes other bytes) and encoded back, whole and in ranges,
 * one long one through window slides and checkpoints and one with a dictionary; a search without the flag never records
 * engine 3 and refuses those streams; engine 3's known-answer checks are pinned and differ from the other engines'. */
static const unsigned char EXCEL_PS[220] = {
    [64] = 0x01, 0x04, 0x00, 0x06, 0xdc, 0x00, 0x00, 0x00, 0x03, 0xff, 0x00, 0x00, 0x01, 0x00, 0x09, 0x00, 0x9a, 0x0b, 0x34,
    0x08, 0x64, 0x00, 0x01, 0x00, 0x0f, 0x00, 0x58, 0x02, 0x02, 0x00, 0x01, 0x00, 0x58, 0x02, 0x02, 0x00, 0x00, 0x00, 0x41,
    0x00, 0x34, [180] = 0x01, [188] = 0x01, [192] = 0x02, [196] = 0x01, [200] = 0xff, 0xff, 0xff, 0xff };
static const unsigned char EXCEL_PS_Z[65] = {
    0x62, 0xa0, 0x10, 0x30, 0xb2, 0x30, 0xb0, 0xdd, 0x01, 0x9a, 0xc1, 0xfc, 0x9f, 0x81, 0x81, 0x91, 0x81, 0x93, 0x61, 0x16,
    0xb7, 0x09, 0x47, 0x0a, 0x90, 0xc5, 0xcf, 0x10, 0xc1, 0xc4, 0x04, 0xa4, 0x41, 0x24, 0x03, 0x83, 0x23, 0x83, 0x09, 0x85,
    0xf6, 0x20, 0x6b, 0x67, 0x84, 0x72, 0x40, 0x34, 0xc8, 0x74, 0x10, 0xfd, 0x1f, 0x08, 0xa0, 0xc2, 0x70, 0x0a, 0x00, 0x00,
    0x00, 0xff, 0xff, 0x03, 0x00 };

/* a stream as Excel writes a member: the content in one call with Z_SYNC_FLUSH, then Z_FINISH */
static size_t make_excel(int engine, const unsigned char *in, size_t n, unsigned char *out, size_t cap)
{
    if (engine == VGZ_ENGINE_ZLIB) {
        z_stream z;
        memset(&z, 0, sizeof z);
        if (deflateInit2(&z, 1, Z_DEFLATED, -15, 9, 0) != Z_OK) return 0;
        z.next_in = (Bytef *)in; z.avail_in = (uInt)n; z.next_out = out; z.avail_out = (uInt)cap;
        deflate(&z, Z_SYNC_FLUSH);
        deflate(&z, Z_FINISH);
        size_t o = z.total_out;
        deflateEnd(&z);
        return o;
    }
    vgzold *h = vgzold_new_ex(1, 15, 9, 0, 1, 1, 1);
    const unsigned char *ip = in;
    unsigned in_n = (unsigned)n, on = (unsigned)cap;
    unsigned char *op = out;
    vgzold_deflate(h, &ip, &in_n, &op, &on, Z_SYNC_FLUSH);
    vgzold_deflate(h, &ip, &in_n, &op, &on, Z_FINISH);
    vgzold_free(h);
    return cap - on;
}

static void engine3(void)
{
    unsigned char s[512], s0[512];
    /* Excel's own bytes */
    size_t sn = make_excel(VGZ_ENGINE_MSO, EXCEL_PS, sizeof EXCEL_PS, s, sizeof s);
    size_t s0n = make_excel(VGZ_ENGINE_ZLIB, EXCEL_PS, sizeof EXCEL_PS, s0, sizeof s0);
    CHECK(sn == sizeof EXCEL_PS_Z && memcmp(s, EXCEL_PS_Z, sn) == 0);
    CHECK(s0n != sn || memcmp(s0, EXCEL_PS_Z, sn) != 0);
    vgz_search *M = vgz_search_new_flags(VGZ_MSO_ZLIB), *plain = vgz_search_new_flags(VGZ_OLD_ZLIB | VGZ_END_FLUSH);
    unit u;
    CHECK(decode_unit(EXCEL_PS_Z, sizeof EXCEL_PS_Z, sizeof EXCEL_PS, NULL, 0, M, &u) && u.res.kind == VGU_FAMILY &&
          u.engine == VGZ_ENGINE_MSO && encode_unit(&u, EXCEL_PS_Z, sizeof EXCEL_PS_Z, NULL, 0, 4));
    unit_free(&u);
    CHECK(!decode_unit(EXCEL_PS_Z, sizeof EXCEL_PS_Z, sizeof EXCEL_PS, NULL, 0, plain, &u) || u.res.kind != VGU_FAMILY);
    unit_free(&u);

    /* zold without vg_nil1 (with the cap, without the truncation) is zlib 1.4 itself */
    size_t big = 300000;
    unsigned char *d = malloc(big), *a = malloc(2 * big), *b = malloc(2 * big);
    int same = 0, tried = 0;
    static const int LV[] = { 1, 3, 4, 6, 9 }, ML[] = { 9, 8, 5 }, ST[] = { 0, 1, 3 };
    for (int li = 0; li < 5; li++)
        for (int mi = 0; mi < 3; mi++)
            for (int si = 0; si < 3; si++) {
                gen(d, big, 50 + 9 * li + 3 * mi + si);
                z_stream z;
                memset(&z, 0, sizeof z);
                deflateInit2(&z, LV[li], Z_DEFLATED, -15, ML[mi], ST[si]);
                z.next_in = d; z.avail_in = (uInt)big; z.next_out = a; z.avail_out = (uInt)(2 * big);
                deflate(&z, Z_FINISH);
                size_t an = z.total_out;
                deflateEnd(&z);
                vgzold *h = vgzold_new_ex(LV[li], 15, ML[mi], ST[si], 1, 0, 1);
                const unsigned char *ip = d;
                unsigned in_n = (unsigned)big, on = (unsigned)(2 * big);
                unsigned char *op = b;
                vgzold_deflate(h, &ip, &in_n, &op, &on, Z_FINISH);
                vgzold_free(h);
                size_t bn = 2 * big - on;
                tried++;
                same += an == bn && memcmp(a, b, an) == 0;
            }
    CHECK(same == tried);

    /* engine 3's streams at many settings, from data that starts with a run: found as engine 3 where zlib differs */
    static const size_t SIZES[] = { 32768, 538, 70000, 200000 };
    int total = 0, differ = 0, found3 = 0, back = 0, plain_bad = 0;
    for (size_t zi = 0; zi < 4; zi++)
        for (int li = 0; li < 5; li++)
            for (int mi = 0; mi < 2; mi++) {
                size_t n = SIZES[zi];
                gen(d, n, 7000 + 100 * zi + 10 * li + mi);
                memset(d, zi & 1 ? 'A' : 0, n < 300 ? n / 2 : 300);
                int lv = LV[li], m = ML[mi];
                sn = make(VGZ_ENGINE_MSO, d, n, lv, m, 15, 0, NULL, 0, a, 2 * big);
                s0n = make(VGZ_ENGINE_ZLIB, d, n, lv, m, 15, 0, NULL, 0, b, 2 * big);
                int dif = sn != s0n || memcmp(a, b, sn) != 0;
                total++;
                differ += dif;
                if (decode_unit(a, sn, n, NULL, 0, M, &u) && u.res.kind == VGU_FAMILY) {
                    found3 += u.engine == VGZ_ENGINE_MSO || !dif;
                    back += encode_unit(&u, a, sn, NULL, 0, 3);
                } else fprintf(stderr, "  engine 3 level %d memLevel %d, %zu bytes: not found\n", lv, m, n);
                unit_free(&u);
                if (decode_unit(a, sn, n, NULL, 0, plain, &u) && u.res.kind == VGU_FAMILY && (u.engine == VGZ_ENGINE_MSO || dif)) plain_bad++;
                unit_free(&u);
            }
    CHECK(found3 == total && back == total && differ == total && plain_bad == 0);

    /* one long stream (window slides, checkpoints of zold's state) and one 32 KiB chunk with the 32 KiB before it as its
     * dictionary */
    size_t ln = 3u << 20;
    unsigned char *ld = malloc(ln), *ls = malloc(ln + 65536);
    gen(ld, ln, 99);
    memset(ld, 0, 1000);
    sn = make(VGZ_ENGINE_MSO, ld, ln, 6, 8, 15, 0, NULL, 0, ls, ln + 65536);
    CHECK(decode_unit(ls, sn, ln, NULL, 0, M, &u) && u.res.kind == VGU_FAMILY && u.engine == VGZ_ENGINE_MSO && encode_unit(&u, ls, sn, NULL, 0, 40));
    unit_free(&u);
    sn = make(VGZ_ENGINE_MSO, ld + 65536, 32768, 9, 8, 15, 0, ld + 32768, 32768, a, 2 * big);
    /* (behind a dictionary the content does not start at index 0, so engine 0 may make the same bytes and be found first) */
    CHECK(decode_unit(a, sn, 32768, ld + 32768, 32768, M, &u) && u.res.kind == VGU_FAMILY &&
          (u.engine == VGZ_ENGINE_MSO || u.engine == VGZ_ENGINE_ZLIB) && u.r.n > 5 && (u.r.p[5] & 8) &&
          encode_unit(&u, a, sn, ld + 32768, 32768, 4));
    unit_free(&u);

    /* the known-answer checks: pinned, and not the other engines' */
    static const uint32_t PIN3[3] = { 0xf349e9ceu, 0x4a929ddcu, 0xb1829e58u };   /* level 1, 5, 9 */
    int distinct = 1;
    for (int i = 0; i < 3; i++) {
        vgz_setting st = { (uint8_t)(1 + 4 * i), 15, 8, 0, 0, 0, 0, 0, VGZ_ENGINE_MSO };
        uint32_t k = 0;
        CHECK(vgz_kat(&st, &k) == VG_OK && k == PIN3[i]);
        if (k != PIN3[i]) fprintf(stderr, "  engine 3 level %d: known answer %08x, pinned %08x\n", st.level, k, PIN3[i]);
        for (int e = 0; e < 3; e++) {
            vgz_setting so = st;
            so.engine = (uint8_t)e;
            uint32_t ko = 0;
            CHECK(vgz_kat(&so, &ko) == VG_OK);
            if (ko == k) distinct = 0;
        }
    }
    CHECK(distinct);
    fprintf(stderr, "engine 3: Excel's stream made again; zold without vg_nil1 is zlib (%d of %d settings); %d streams of engine 3 "
            "(%d differ from zlib) found and encoded back %d; a long one and one with a dictionary\n", same, tried, total, differ, back);
    vgz_search_free(M);
    vgz_search_free(plain);
    free(d); free(a); free(b); free(ld); free(ls);
}

int main(void)
{
    known_answers();
    engines();
    chunks_and_dict();
    long_stream();
    refusals();
    survey_rules();
    fast_runs();
    near_misses();
    engine3();
    return PTEST_DONE();
}
