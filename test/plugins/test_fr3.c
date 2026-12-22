/* test_fr3.c - the FR3 plugin (OpenGOAL .fr3: an 8-byte decoded size, then a zstd frame): files made here with the
 * system's libzstd at level 1 (what OpenGOAL uses) and level 19 (which ZSTD 1's encoders make again) list one member,
 * the decoded bytes, and round-trip bit for bit; a head that is not the decoded size is refused; a file without the
 * frame magic at byte 8 is not recognised; damaged files and records never crash.
 *
 * Extra arguments are real .fr3 files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

#include "zsengine.h"

#include <zlib.h>
#include <zstd.h>

#define ZS150_KAT_SIZE 32094u
#define ZS150_KAT_CRC 0x4eb1cb5fu

extern const vg_plugin vg_plugin_fr3, vg_plugin_fr32;
static const vg_plugin *P = &vg_plugin_fr3;

static ptest_buf fr3_make(const unsigned char *d, size_t n, int level, uint64_t head)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < 8; ++i) b_u8(&b, (unsigned)(head >> (8 * i)) & 255);
    size_t cap = ZSTD_compressBound(n);
    unsigned char *z = malloc(cap);
    size_t zn = ZSTD_compress(z, cap, d, n, level);
    if (!ZSTD_isError(zn)) b_put(&b, z, zn);
    free(z);
    return b;
}

/* (version 2) a file as OpenGOAL makes it: zstd 1.5.0's ZSTD_compress at level 1 (zs150, the engine version 2 uses) */
static ptest_buf fr3_make150(const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < 8; ++i) b_u8(&b, (unsigned)((uint64_t)n >> (8 * i)) & 255);
    const vgzs_cfg cfg = { 1, VGZS_LOAD, 0, 0, 1, n };
    size_t cap = ZSTD_compressBound(n);
    unsigned char *z = malloc(cap);
    size_t zn = zs150_enc_once(&cfg, NULL, 0, d, n, z, cap);
    CHECK(zn != 0);
    b_put(&b, z, zn);
    free(z);
    return b;
}

static void version2(void)
{
    const vg_plugin *P2 = &vg_plugin_fr32;
    ps_rs = 0x5EED0F0F5EED0F0Full;   /* (the known answer's input: its own random sequence) */
    unsigned char *t = ps_bytes(400000, 0);
    for (size_t i = 0; i < 400000; i += 37) t[i] = (unsigned char)ps_rnd();   /* (literals to code, matches of all lengths) */
    for (size_t i = 200000; i < 210000; ++i) t[i] = (unsigned char)ps_rnd();   /* (and a long run of literals: the step grows) */
    ptest_buf f = fr3_make150(t, 400000), c, r;
    /* made: the record is the head and the trailer */
    if (ps_round_trip(P2, "version 2, zstd 1.5.0 level 1", f.p, f.n, &c, &r, 60)) {
        CHECK(r.n == 8 + 32 && c.n == 400000 && memcmp(c.p, t, 400000) == 0);
        fprintf(stderr, "  version 2, zstd 1.5.0 level 1: %zu bytes, record %zu\n", f.n, r.n);
        ps_hostile_record(P2, &c, &r, f.n, r.n, 100);
        free(c.p); free(r.p);
    }
    ps_later_version(P, P2, "versions 1 and 2", f.p, f.n, 2.0);
    /* the KNOWN ANSWER: zstd 1.5.0 at level 1 (zs150 made every one of OpenGOAL's 405 .fr3 frames again; this is its
     * frame of this input, so a change to its match finder or its Huffman sort shows here) */
    {
        const uint32_t crc = (uint32_t)crc32(0, f.p + 8, (uInt)(f.n - 8));
        fprintf(stderr, "  zs150 known answer: %zu bytes, CRC-32 %08x\n", f.n - 8, crc);
        CHECK(f.n - 8 == ZS150_KAT_SIZE && crc == ZS150_KAT_CRC);
    }
    /* a record of another kind than 0 or 1: refused */
    {
        char err[256] = "";
        CHECK(ps_decode(P2, f.p, f.n, &c, &r, err) == VG_OK);
        r.p[r.n - 8] = 2;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX && P2->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        free(c.p); free(r.p);
    }
    free(f.p);
    /* a frame that decodes the same but is not zstd 1.5.0's (its window descriptor raised): kept as version 1 keeps it */
    {
        unsigned char *u = ps_bytes(700000, 0);
        for (size_t i = 0; i < 700000; i += 41) u[i] = (unsigned char)ps_rnd();
        ptest_buf g = fr3_make150(u, 700000);
        CHECK(g.p[8 + 4] == 0x80 && g.p[8 + 5] == 0x48);   /* (content size, no single segment: a window byte) */
        g.p[8 + 5] = 0x50;
        if (ps_round_trip(P2, "version 2, a larger window stated", g.p, g.n, &c, &r, 20)) {
            CHECK(r.n > 8 + 32 && r.p[r.n - 8] == 0);
            free(c.p); free(r.p);
        }
        free(g.p);
        free(u);
    }
    /* a frame zstd 1.5.0 does not make (the system's libzstd at level 19): kept as version 1 keeps it */
    f = fr3_make(t, 100000, 19, 100000);
    if (ps_round_trip(P2, "version 2, another encoder's frame", f.p, f.n, &c, &r, 40)) {
        CHECK(r.n > 8 + 32 && memcmp(r.p + r.n - 32, "VGFR3RC2", 8) == 0 && r.p[r.n - 8] == 0);
        /* that record called kind 1 (made, so no inner record): refused, its inner record is not empty */
        r.p[r.n - 8] = 1;
        char err[256] = "";
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX && P2->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        free(c.p); free(r.p);
    }
    free(f.p);
    free(t);
}

static void one(const char *label, size_t n, int kind, int level)
{
    unsigned char *d = ps_bytes(n, kind);
    ptest_buf f = fr3_make(d, n, level, n), c, r;
    CHECK(ps_recognise(P, f.p, f.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK);
    CHECK(l.n == 1 && l.order_ok);
    if (ps_round_trip(P, label, f.p, f.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "data", c.p, d, n));
        CHECK(c.n == n);
        /* the record ends with the head and "VGFR3RC1" */
        CHECK(r.n >= 32 && memcmp(r.p + r.n - 24, "VGFR3RC1", 8) == 0 && memcmp(r.p + r.n - 32, f.p, 8) == 0);
        fprintf(stderr, "  %s: %zu bytes, record %zu\n", label, f.n, r.n);
        ps_hostile_record(P, &c, &r, f.n, r.n, 60);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f.p, f.n, 40, 40);
    free(f.p);
    free(d);
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) {
        fprintf(stderr, "  %s: %zu bytes, decoded %zu, record %zu\n", path, n, c.n, r.n);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    one("text, level 1", 300000, 0, 1);
    one("random, level 1", 20000, 1, 1);
    one("text, level 19", 200000, 0, 19);
    one("zeros, level 1", 100000, 2, 1);
    one("empty, level 1", 0, 0, 1);

    /* the head is not the decoded size: refused */
    {
        unsigned char *d = ps_bytes(5000, 0);
        ptest_buf f = fr3_make(d, 5000, 1, 4999), c, r;
        char err[256] = "";
        CHECK(ps_recognise(P, f.p, f.n) == 1);
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        /* no frame magic at byte 8: not recognised, list refused */
        f.p[8] ^= 1;
        CHECK(ps_recognise(P, f.p, f.n) == 0);
        listing l;
        CHECK(ps_list(P, f.p, f.n, &l, err) != VG_OK);
        ps_free_listing(&l);
        /* a frame with nothing before it (a plain .zst) is not an .fr3 */
        f.p[8] ^= 1;
        CHECK(ps_recognise(P, f.p + 8, f.n - 8) == 0);
        /* too short */
        CHECK(ps_recognise(P, f.p, 15) == 0);
        free(f.p);
        free(d);
    }
    /* another plugin's record is refused */
    {
        unsigned char *d = ps_bytes(9000, 0);
        ptest_buf f = fr3_make(d, 9000, 1, 9000), c, r;
        char err[256] = "";
        CHECK(ps_decode(P, f.p, f.n, &c, &r, err) == VG_OK);
        r.p[r.n - 17] ^= 1;   /* the magic's last byte */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        r.p[r.n - 17] ^= 1;
        r.p[r.n - 8] ^= 1;    /* the container's size */
        CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        free(c.p); free(r.p); free(f.p); free(d);
    }
    version2();
    for (int i = 1; i < argc; ++i) { real(argv[i]); P = &vg_plugin_fr32; real(argv[i]); P = &vg_plugin_fr3; }
    return PTEST_DONE();
}
