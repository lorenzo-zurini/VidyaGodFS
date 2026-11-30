/* test_zfamily.c - the zlib family's engines (zfamily.h): the system zlib (engine 0) and zlib 1.0's decisions (zold.c,
 * engines 1 and 2), through deflate.h's units as the plugins use them.
 *
 * Streams are made here with each engine at many settings, from data that makes zlib 1.0's block truncation fire and
 * whose ends make the cap at the input's end matter. A search made with VGZ_OLD_ZLIB must find every one of them as a
 * family unit and encode it back bit for bit, whole and in random ranges (a long one through the checkpoints); a search
 * without it must never record engines 1 or 2. Engine 0's known-answer checks are pinned (ZIP 2's and CAB 2's records
 * hold them). Records whose engine, known-answer check or CRCs do not hold are refused, and a fuzz loop damages family
 * records under ASan. */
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
    vgzold *h = vgzold_new(lv, w, m, st, engine == VGZ_ENGINE_ZLIB10_CAP);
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
    vgz_setting bad = { 6, 15, 8, 0, 0, 0, 0, 0, 3 };
    uint32_t k;
    CHECK(vgz_kat(&bad, &k) == VG_ERR);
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
    /* (1) the engine bits say 3: no engine; the record does not read */
    vgu_cursor *c = vgu_cursor_new();
    u.r.p[5] = (unsigned char)((u.r.p[5] & 0x0f) | 3 << 4);
    CHECK(vgu_check(c, &rr, 0, u.r.n, err, sizeof err) == VG_ERR && strstr(err, "does not read"));
    /* (2) its known-answer check one bit off: refused, as zlib 1.0's decisions */
    memcpy(u.r.p, keep, u.r.n);
    u.r.p[6] ^= 1;
    CHECK(vgu_check(c, &rr, 0, u.r.n, err, sizeof err) == VG_ERR && strstr(err, "zlib 1.0") && strstr(err, "known-answer"));
    /* (3) engine 0 or 2 named instead, with their own right checks: the segment CRCs refuse their bytes */
    for (int e = 0; e <= 2; e += 2) {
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

int main(void)
{
    known_answers();
    engines();
    chunks_and_dict();
    long_stream();
    refusals();
    return PTEST_DONE();
}
