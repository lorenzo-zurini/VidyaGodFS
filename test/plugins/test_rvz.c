/* test_rvz.c - the RVZ plugin, version 1: RVZ files made here as Dolphin lays them out (the head, the disc struct, the
 * zstd-compressed entry tables, zero space, groups at 4-byte aligned offsets) round-trip bit for bit:
 *   - a GameCube disc of 32 KiB chunks: zstd 1.5.2 level 19 groups (made again), a stored group, packed groups (data,
 *     a padding run with a seed, a zero-seed run; one stored, one compressed), an all-zero group, two groups sharing their bytes, and a group whose
 *     frame another zstd made (kept as a model or its bytes);
 *   - a Wii disc: raw areas and one partition (pd[0], pd[1]), whose groups carry exception lists (one exception), a
 *     stored partition group with its padding, a packed partition group.
 * The GameCube disc again with bzip2, LZMA2 and LZMA groups (bzip2 and LZMA2 made again, the other encoder's group and
 * every LZMA group kept). The content is the disc ("disc.iso") or the raw areas and the decrypted partition ("raw/...", "partition 00.bin"),
 * padding runs zero. A record whose group CRC lies is refused; damaged files and records never crash.
 *
 * Extra arguments are real RVZ files to round-trip (read whole: small ones only). */
#include "psimple.h"

#include "bz2x.h"
#include "lzmaenc.h"
#include "zsengine.h"

static const vg_plugin *P;

#define CHUNK 0x8000u

static void be(unsigned char *p, uint64_t v, int n) { for (int i = 0; i < n; ++i) p[i] = (unsigned char)(v >> (8 * (n - 1 - i))); }

static size_t z152(const unsigned char *s, size_t n, unsigned char *d, size_t cap)
{
    const vgzs_cfg c = { 19, VGZS_ATTACH, 0, 0, 1, n };
    return zs152_enc_once(&c, NULL, 0, s, n, d, cap);
}
static size_t z145(const unsigned char *s, size_t n, unsigned char *d, size_t cap)
{
    const vgzs_cfg c = { 19, VGZS_ATTACH, 0, 0, 1, n };
    return zs145_enc_once(&c, NULL, 0, s, n, d, cap);
}

/* the disc's method and level (5 zstd 19; 2 bzip2 9; 4 LZMA2 preset 6; 3 LZMA) and its encoder; `other`: another
 * encoder's bytes (zstd 1.4.5, bzip2 at level 1, LZMA2 preset 1) */
static int METHOD = 5, LEVEL = 19;
static size_t compress_as(const unsigned char *s, size_t n, unsigned char *d, size_t cap, int other)
{
    if (METHOD == 5) return other ? z145(s, n, d, cap) : z152(s, n, d, cap);
    if (METHOD == 2) { bz2x_enc *e = bz2x_enc_new(); size_t m = bz2x_compress(e, d, cap, s, n, other ? 1 : 9); bz2x_enc_free(e); return m; }
    if (METHOD == 4) {
        xz545_lzma2 *x = xz545_lzma2_new(other ? 1 : 6);
        size_t in = n, made = cap;
        int r = xz545_lzma2_code(x, s, &in, d, &made, 1);
        xz545_lzma2_free(x);
        return r == 1 ? made : 0;
    }
    unsigned char props[5];
    size_t out = cap;
    return lzma_sdk920_encode(s, n, 1u << 16, 3, 0, 2, 32, 1, 1, 4, 1, props, d, &out) ? 0 : out;
}

/* a group as the writer is told to make it */
enum { G_ZSTD, G_STORED, G_PACKED, G_ZERO, G_SHARE, G_OTHER, G_PACKZ };
typedef struct gspec { int how; int exc; } gspec;
typedef struct rawspec { uint64_t off, size; } rawspec;

typedef struct out { ptest_buf f; unsigned char groups[12 * 256]; uint32_t ng; uint64_t last_off; uint32_t last_size; } out;

/* one group's payload (exception lists for partition data, padding when stored) and its entry */
static void put_group(out *o, const unsigned char *data, size_t n, const gspec *g, int part)
{
    unsigned char *pay = malloc(n * 2 + 4096);
    size_t pn = 0, packed = 0;
    if (part) {
        if (g->exc) { be(pay, 1, 2); be(pay + 2, 0x60, 2); memset(pay + 4, 0xA5, 20); pn = 24; }
        else { be(pay, 0, 2); pn = 2; }
        if (g->how == G_STORED || g->how == G_PACKED) while (pn % 4) pay[pn++] = 0;
    }
    if (g->how == G_PACKED || g->how == G_PACKZ) {
        /* a data run (the first quarter), a padding run with a seed (the second), a zero-seed run, data again */
        const size_t q = n / 4;
        const size_t at0 = pn;
        be(pay + pn, q, 4); memcpy(pay + pn + 4, data, q); pn += 4 + q;
        be(pay + pn, q | 0x80000000u, 4); for (int i = 0; i < 68; ++i) pay[pn + 4 + i] = (unsigned char)(i * 37 + 11); pn += 72;
        be(pay + pn, q | 0x80000000u, 4); memset(pay + pn + 4, 0, 68); pn += 72;
        be(pay + pn, n - 3 * q, 4); memcpy(pay + pn + 4, data + 3 * q, n - 3 * q); pn += 4 + n - 3 * q;
        packed = pn - at0;
    } else { memcpy(pay + pn, data, n); pn += n; }
    unsigned char *e = o->groups + 12 * o->ng++;
    if (g->how == G_ZERO) { be(e, 0, 4); be(e + 4, 0, 4); be(e + 8, 0, 4); free(pay); return; }
    if (g->how == G_SHARE) { be(e, o->last_off / 4, 4); be(e + 4, o->last_size, 4); be(e + 8, 0, 4); free(pay); return; }
    while (o->f.n % 4) b_u8(&o->f, 0);
    const uint64_t off = o->f.n;
    uint32_t size;
    if (g->how == G_STORED || g->how == G_PACKED) { b_put(&o->f, pay, pn); size = (uint32_t)pn; }
    else {
        unsigned char *z = malloc(pn * 2 + 1024);
        const size_t zn = compress_as(pay, pn, z, pn + 1024, g->how == G_OTHER);
        b_put(&o->f, z, zn);
        size = (uint32_t)zn | 0x80000000u;
        free(z);
    }
    be(e, off / 4, 4); be(e + 4, size, 4); be(e + 8, packed, 4);
    o->last_off = off; o->last_size = size;
    free(pay);
}

/* the file: head, disc struct, partition entries, compressed tables, then zero space, then the groups */
static ptest_buf finish(out *o, const unsigned char *dhead, uint64_t iso, uint32_t type, const unsigned char *parts, uint32_t nparts,
                        const unsigned char *raws, uint32_t nraw, size_t table_room)
{
    unsigned char *f = o->f.p;
    memcpy(f, "RVZ\x01", 4); be(f + 4, 0x01000000, 4); be(f + 8, 0x00030000, 4); be(f + 12, 0xDC, 4);
    be(f + 0x24, iso, 8);
    unsigned char *d = f + 0x48;
    be(d, type, 4); be(d + 4, (uint64_t)METHOD, 4); be(d + 8, (uint64_t)LEVEL, 4); be(d + 12, CHUNK, 4);
    memcpy(d + 16, dhead, 0x80);
    unsigned char *q = d + 0x90;
    size_t at = 0x48 + 0xDC;
    be(q, nparts, 4); be(q + 4, 48, 4); be(q + 8, at, 8);
    memcpy(f + at, parts, (size_t)nparts * 48); at += (size_t)nparts * 48;
    if (METHOD == 4) { q[68] = 1; q[69] = 22; }                                  /* LZMA2 preset 6: 8 MiB */
    if (METHOD == 3) { q[68] = 5; q[69] = 3 + 45 * 2; be(q + 70, 0x00000100, 4); }  /* lc 3 pb 2, 64 KiB (LE) */
    unsigned char z[8192];
    size_t zn = compress_as(raws, (size_t)nraw * 24, z, sizeof z, 0);
    be(q + 36, nraw, 4); be(q + 40, at, 8); be(q + 48, zn, 4);
    memcpy(f + at, z, zn); at += zn;
    while (at % 4) at++;
    zn = compress_as(o->groups, (size_t)o->ng * 12, z, sizeof z, 0);
    be(q + 52, o->ng, 4); be(q + 56, at, 8); be(q + 64, zn, 4);
    memcpy(f + at, z, zn); at += zn;
    CHECK(at <= table_room);
    be(f + 0x2C, o->f.n, 8);
    return o->f;
}

static void round_trip(const char *label, ptest_buf *f, const char *member, const unsigned char *want, size_t wn, size_t record_max)
{
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, f->p, f->n) == 1);
    CHECK(ps_list(P, f->p, f->n, &l, err) == VG_OK);
    if (err[0]) fprintf(stderr, "  %s: %s\n", label, err);
    ptest_buf c, r;
    if (ps_round_trip(P, label, f->p, f->n, &c, &r, 80)) {
        CHECK(ps_member_is(&l, member, c.p, want, wn));
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", label, f->n, c.n, r.n);
        CHECK(r.n < record_max);   /* every group made again but the other encoder's (modelled or kept), seeds and spans */
        if (record_max < 2000) {
            /* a lying group CRC (the index's last 4 bytes) is refused */
            ptest_buf bad = { 0 };
            b_put(&bad, r.p, r.n);
            bad.p[bad.n - 24 - 1] ^= 0x10;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, bad.p, bad.n);
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *o = malloc(f->n);
            CHECK(e && P->encode(e, 0, o, f->n, err, sizeof err) == VG_ERR);
            if (e) P->encoder_close(e);
            free(o); free(bad.p);
            ps_hostile_record(P, &c, &r, f->n, r.n, 150);
            ps_hostile_container(P, f->p, f->n, 0x400, 150);
        }
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
}

static unsigned char *disc_bytes(size_t n, uint32_t seed)
{
    static const char *const words[8] = { "Nintendo ", "GameCube ", "file ", "data ", "sector ", "0x", "\n", "Dolphin " };
    unsigned char *a = malloc(n);
    uint64_t keep = ps_rs;
    ps_rs = 0x9E3779B97F4A7C15ull ^ seed;
    for (size_t i = 0; i < n;) { const char *w = words[ps_rnd() % 8]; for (; *w && i < n; ++w) a[i++] = (unsigned char)*w; }
    ps_rs = keep;
    return a;
}

static void case_gc(const char *label, size_t record_max)
{
    const uint32_t ng = 9;
    const uint64_t iso = (uint64_t)ng * CHUNK;
    unsigned char *disc = disc_bytes((size_t)iso, 1);
    memcpy(disc + 0x1C, "\xC2\x33\x9F\x3D", 4);
    memcpy(disc + 5 * CHUNK, disc + 4 * CHUNK, CHUNK);          /* group 5 shares group 4's bytes */
    memset(disc + 3 * CHUNK, 0, CHUNK);                        /* group 3: all zero */
    const gspec gs[9] = { { G_ZSTD, 0 }, { G_STORED, 0 }, { G_PACKED, 0 }, { G_ZERO, 0 }, { G_ZSTD, 0 }, { G_SHARE, 0 },
                          { G_OTHER, 0 }, { G_ZSTD, 0 }, { G_PACKZ, 0 } };
    out o = { 0 };
    const size_t room = 0x400;
    b_zeros(&o.f, room + 0x1000);
    for (uint32_t i = 0; i < ng; ++i) put_group(&o, disc + (size_t)i * CHUNK, CHUNK, &gs[i], 0);
    b_zeros(&o.f, 3);
    unsigned char raw[24];
    be(raw, 0x80, 8); be(raw + 8, iso - 0x80, 8); be(raw + 16, 0, 4); be(raw + 20, ng, 4);
    ptest_buf f = finish(&o, disc, iso, 1, NULL, 0, raw, 1, room);
    /* the content: the disc with the padding runs zero */
    unsigned char *want = malloc((size_t)iso);
    memcpy(want, disc, (size_t)iso);
    for (int g = 2; g <= 8; g += 6) memset(want + (size_t)g * CHUNK + CHUNK / 4, 0, CHUNK / 2);
    round_trip(label, &f, "disc.iso", want, (size_t)iso, record_max);
    free(f.p); free(disc); free(want);
}

static void case_wii(void)
{
    /* raw areas: [0, 0x50000) and [0x50000 + 0x20000 + 4 sectors... ) keep it simple: two raw areas around a partition
     * whose data runs cover sectors 14..17 (pd[0], one group) and 18..25 (pd[1], two groups) */
    const uint64_t iso = 0x100000;
    unsigned char *disc = disc_bytes((size_t)iso, 2);
    const uint32_t spg = CHUNK / 0x8000;                         /* one sector a group */
    (void)spg;
    unsigned char *pdata = disc_bytes(12 * 0x7C00, 3);
    out o = { 0 };
    const size_t room = 0x400;
    b_zeros(&o.f, room);
    /* raw 0: [0, 0x70000): groups 0..13; partition sectors 14..25: groups 14..25; raw 1: [0xD0000, 0x100000): 26..31 */
    for (uint32_t i = 0; i < 14; ++i) { gspec g = { i % 3 == 1 ? G_STORED : G_ZSTD, 0 }; put_group(&o, disc + (size_t)i * CHUNK, CHUNK, &g, 0); }
    for (uint32_t i = 0; i < 12; ++i) {
        gspec g = { i == 2 ? G_STORED : i == 5 ? G_PACKED : i == 7 ? G_ZERO : G_ZSTD, i == 1 || i == 2 };
        if (i == 7) memset(pdata + (size_t)i * 0x7C00, 0, 0x7C00);
        put_group(&o, pdata + (size_t)i * 0x7C00, 0x7C00, &g, 1);
    }
    for (uint32_t i = 26; i < 32; ++i) { gspec g = { G_ZSTD, 0 }; put_group(&o, disc + (size_t)i * CHUNK, CHUNK, &g, 0); }
    unsigned char parts[48] = { 0 };
    be(parts + 16, 14, 4); be(parts + 20, 4, 4); be(parts + 24, 14, 4); be(parts + 28, 4, 4);
    be(parts + 32, 18, 4); be(parts + 36, 8, 4); be(parts + 40, 18, 4); be(parts + 44, 8, 4);
    unsigned char raw[48];
    be(raw, 0x80, 8); be(raw + 8, 0x70000 - 0x80, 8); be(raw + 16, 0, 4); be(raw + 20, 14, 4);
    be(raw + 24, 0xD0000, 8); be(raw + 32, 0x30000, 8); be(raw + 40, 26, 4); be(raw + 44, 6, 4);
    ptest_buf f = finish(&o, disc, iso, 2, parts, 1, raw, 2, room);
    unsigned char *want = malloc(12 * 0x7C00);
    memcpy(want, pdata, 12 * 0x7C00);
    memset(want + 5 * 0x7C00 + 0x7C00 / 4, 0, 0x7C00 / 2);
    round_trip("Wii", &f, "partition 00.bin", want, 12 * 0x7C00, 1500);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK);
    CHECK(ps_find(&l, "raw/0000000000.bin") && ps_find(&l, "raw/00000d0000.bin") && l.order_ok && l.parents_ok);
    ps_free_listing(&l);
    free(f.p); free(disc); free(pdata); free(want);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RVZ", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    case_gc("GameCube, zstd", 1500);
    case_wii();
    METHOD = 2; LEVEL = 9;
    case_gc("GameCube, bzip2", 6000);       /* (the level-1 group kept) */
    METHOD = 4; LEVEL = 6;
    case_gc("GameCube, LZMA2", 8000);
    METHOD = 3; LEVEL = 6;
    case_gc("GameCube, LZMA (kept)", 200000);
    unsigned char junk[400] = "WIA\x01";
    CHECK(ps_recognise(P, junk, sizeof junk) == 0);
    for (int i = 1; i < argc; ++i) {
        size_t n = 0;
        unsigned char *a = ptest_slurp(argv[i], &n);
        ptest_buf c, r;
        if (a && ps_round_trip(P, argv[i], a, n, &c, &r, 20)) { fprintf(stderr, "  %s: content %zu, record %zu\n", argv[i], c.n, r.n); free(c.p); free(r.p); }
        free(a);
    }
    return PTEST_DONE();
}
