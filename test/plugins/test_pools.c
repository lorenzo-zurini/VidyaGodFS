/* test_pools.c - the pool plugins (src/plugins/pools.c): pools indexed by another file (side input 1), listed.
 *
 * UNITYRESS: synthetic serialized files (format 21 with "2019.4.1f1": 32-bit offsets; format 22 with "2020.2.3f1":
 * 64-bit) whose objects end StreamingInfos naming the .resS: every range listed once (a range named twice once), in
 * offset order. Refused: a side that is no serialized file, two .resS paths, a range past the .resS's end, two ranges
 * overlapping, no range. Never recognised (paired by name). Random damage to the side never crashes it.
 * Extra arguments: "<PLUGIN>[:<version>] <pool> <index> ..." real pairs, each must list; the members and the bytes covered are
 * printed. */
#include "ptest.h"

#include <fcntl.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_unityress, vg_plugin_unityress2, vg_plugin_jawave, vg_plugin_jawave2, vg_plugin_musyxsamp, vg_plugin_musyxsamp2;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
static void wbe(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

typedef struct mem { char path[64]; uint64_t size, at; } mem;
typedef struct lst { mem m[64]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE || L->n >= 64) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static int list2(const vg_plugin *P, const unsigned char *c, size_t cn, const unsigned char *s, size_t sn, lst *L, char *err)
{
    ptest_mem m1, m2;
    vg_reader r = ptest_reader(&m1, c, cn), sd[1] = { ptest_reader(&m2, s, sn) };
    memset(L, 0, sizeof *L);
    err[0] = 0;
    return P->list_sides(&r, sd, on_member, L, err, 256);
}

static unsigned char RS[4096], SA[8192], X[8192];

/* a serialized file: its header (format f), the version, then objects ending StreamingInfos (offset, size) on path */
static size_t assets(unsigned char *p, uint32_t f, const char *ver, int wide, const uint64_t *off, const uint32_t *sz, int n, const char *path)
{
    memset(p, 0, 8192);
    wbe(p + 8, f);
    size_t q = f >= 22 ? 48 : 20;
    memcpy(p + q, ver, strlen(ver) + 1);
    q += 200;
    for (int i = 0; i < n; ++i) {
        w32(p + q, 7); memcpy(p + q + 4, "texture", 7); q += 12;    /* (an object's name and fields) */
        w32(p + q, 0x40 + i); q += 4;
        if (wide) { w32(p + q, (uint32_t)off[i]); w32(p + q + 4, (uint32_t)(off[i] >> 32)); q += 8; }
        else { w32(p + q, (uint32_t)off[i]); q += 4; }
        w32(p + q, sz[i]); q += 4;
        size_t k = strlen(path);
        w32(p + q, (uint32_t)k); memcpy(p + q + 4, path, k); q += 4 + ((k + 3) & ~(size_t)3);
    }
    return q + 64;
}

static void t_unityress(void)
{
    const vg_plugin *P = &vg_plugin_unityress;
    lst L;
    char err[256];
    for (size_t i = 0; i < sizeof RS; ++i) RS[i] = (unsigned char)(i * 7);
    const uint64_t off[4] = { 0, 1040, 2000, 1040 };
    const uint32_t sz[4] = { 1000, 900, 2000, 900 };        /* (the fourth names the second's data again) */
    ptest_mem m;
    vg_reader r = ptest_reader(&m, RS, 4000);
    CHECK(P->recognise(&r) == 0 && P->nsides == 1);
    for (int wide = 0; wide < 2; ++wide) {
        size_t n = assets(SA, wide ? 22 : 21, wide ? "2020.2.3f1" : "2019.4.1f1", wide, off, sz, 4, "sharedassets3.assets.resS");
        CHECK(list2(P, RS, 4000, SA, n, &L, err) == VG_OK && L.n == 3);
        CHECK(L.n == 3 && !strcmp(L.m[0].path, "000000000000.bin") && L.m[0].at == 0 && L.m[0].size == 1000);
        CHECK(L.n == 3 && !strcmp(L.m[1].path, "000000001040.bin") && L.m[1].at == 1040 && L.m[1].size == 900);
        CHECK(L.n == 3 && !strcmp(L.m[2].path, "000000002000.bin") && L.m[2].size == 2000);
        CHECK(list2(P, RS, 3999, SA, n, &L, err) == VG_ERR && strstr(err, "past the .resS"));
    }
    /* the width follows the version: a 2019 file read as 2020 would see other offsets */
    size_t n = assets(SA, 21, "2019.4.1f1", 0, off, sz, 3, "archive:/CAB-0123/CAB-0123.resS");
    CHECK(list2(P, RS, 4000, SA, n, &L, err) == VG_OK && L.n == 3);
    memcpy(X, SA, n); memcpy(X + 20, "2020", 4);
    CHECK(list2(P, RS, 4000, X, n, &L, err) == VG_ERR || L.n != 3 || L.m[1].at != 1040);
    /* overlapping */
    const uint64_t o2[2] = { 0, 500 };
    const uint32_t s2[2] = { 1000, 100 };
    n = assets(SA, 21, "2019.4.1f1", 0, o2, s2, 2, "a.assets.resS");
    CHECK(list2(P, RS, 4000, SA, n, &L, err) == VG_ERR && strstr(err, "overlap"));
    /* two paths */
    n = assets(SA, 21, "2019.4.1f1", 0, off, sz, 2, "a.assets.resS");
    size_t n2 = assets(X, 21, "2019.4.1f1", 0, off + 2, sz + 2, 1, "b.assets.resS");
    memcpy(SA + n - 64, X + 220, n2 - 220 - 64);
    CHECK(list2(P, RS, 4000, SA, n + n2 - 220 - 64, &L, err) == VG_ERR && strstr(err, "two .resS paths"));
    /* no range; not a serialized file */
    n = assets(SA, 21, "2019.4.1f1", 0, off, sz, 0, "a.assets.resS");
    CHECK(list2(P, RS, 4000, SA, n, &L, err) == VG_ERR && strstr(err, "names no data"));
    n = assets(SA, 7, "2019.4.1f1", 0, off, sz, 2, "a.assets.resS");
    CHECK(list2(P, RS, 4000, SA, n, &L, err) == VG_ERR && strstr(err, "no Unity serialized file"));
    /* random damage to the side */
    n = assets(SA, 22, "2020.2.3f1", 1, off, sz, 4, "sharedassets3.assets.resS");
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; ++it) {
        memcpy(X, SA, n);
        for (int j = 0; j < 1 + it % 4; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; X[(s >> 8) % n] ^= (unsigned char)(1u << (s % 8)); }
        if (list2(P, RS, 4000, X, n, &L, err) == VG_OK) ok++; else bad++;
    }
    fprintf(stderr, "  UNITYRESS random damage: %d listed, %d refused (no crash)\n", ok, bad);
}

/* a Unity 4 serialized file (format 9, types stripped): a Texture2D, two streamed AudioClips (1000 bytes at 0, 2000 at
 * 1000) and one in memory; data at 512 */
static size_t u4(unsigned char *p, uint32_t clip2_off, uint32_t stream2)
{
    memset(p, 0, 4096);
    size_t q = 20;
    memcpy(p + q, "4.0.1f2", 8); q += 8;
    w32(p + q, 5); w32(p + q + 4, 0); w32(p + q + 8, 0); q += 12;     /* (platform, no types, big ids off) */
    w32(p + q, 5); q += 4;
    /* (object 0, a texture, and object 4, a clip with one word more, are shaped as streamed clips over [500, 3000):
     * neither is one, so neither is read) */
    const uint32_t st[5] = { 0, 64, 112, 160, 224 }, sz[5] = { 36, 36, 36, 60, 40 }, cl[5] = { 28, 83, 83, 83, 83 };
    for (int i = 0; i < 5; ++i) { w32(p + q, (uint32_t)i + 1); w32(p + q + 4, st[i]); w32(p + q + 8, sz[i]); w32(p + q + 12, cl[i]); p[q + 16] = (unsigned char)cl[i]; q += 20; }
    wbe(p, (uint32_t)(q - 20)); wbe(p + 4, 512 + 300); wbe(p + 8, 9); wbe(p + 12, 512);
    for (int k = 0; k < 5; k += 4) {
        unsigned char *o = p + 512 + st[k];
        w32(o, 6); memcpy(o + 4, "decoy_", 6);
        w32(o + 12, 2); w32(o + 16, 20); w32(o + 20, 0); w32(o + 24, 2); w32(o + 28, 2500); w32(o + 32, 500);
    }
    for (int k = 1; k < 4; ++k) {
        unsigned char *o = p + 512 + st[k];
        w32(o, 6); memcpy(o + 4, k == 3 ? "inmemo" : "clip_a", 6);
        w32(o + 12, 2); w32(o + 16, 20); w32(o + 20, 0); w32(o + 24, k == 3 ? 1 : (k == 2 ? stream2 : 2));
        w32(o + 28, k == 1 ? 1000 : k == 2 ? 2000 : 28); w32(o + 32, k == 1 ? 0 : k == 2 ? clip2_off : 0x46464952);
    }
    return 512 + 300;
}

static void t_unityress2(void)
{
    const vg_plugin *P = &vg_plugin_unityress2, *P1 = &vg_plugin_unityress;
    lst L;
    char err[256];
    size_t n = u4(SA, 1000, 2);
    memcpy(RS, "RIFF", 4); memcpy(RS + 1000, "OggS", 4);
    CHECK(list2(P, RS, 3000, SA, n, &L, err) == VG_OK && L.n == 2);
    CHECK(L.n == 2 && !strcmp(L.m[0].path, "000000000000.wav") && L.m[0].size == 1000);
    CHECK(L.n == 2 && !strcmp(L.m[1].path, "000000001000.ogg") && L.m[1].at == 1000 && L.m[1].size == 2000);
    CHECK(list2(P1, RS, 3000, SA, n, &L, err) == VG_ERR);                                 /* (version 1 reads no table) */
    CHECK(list2(P, RS, 2999, SA, n, &L, err) == VG_ERR && strstr(err, "past the .resS"));
    n = u4(SA, 900, 2);
    CHECK(list2(P, RS, 3000, SA, n, &L, err) == VG_ERR && strstr(err, "overlap"));
    n = u4(SA, 1000, 1);                                                                   /* (the second in memory) */
    CHECK(list2(P, RS, 3000, SA, n, &L, err) == VG_OK && L.n == 1);
    n = u4(SA, 1000, 2); w32(SA + 20 + 8 + 4, 3);                                          /* (type trees kept) */
    CHECK(list2(P, RS, 3000, SA, n, &L, err) == VG_ERR && strstr(err, "type trees"));
    n = u4(SA, 1000, 2); wbe(SA + 8, 15);                                                  /* (format 15) */
    CHECK(list2(P, RS, 3000, SA, n, &L, err) == VG_ERR);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    n = u4(SA, 1000, 2);
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; ++it) {
        memcpy(X, SA, n);
        for (int j = 0; j < 1 + it % 4; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; X[(s >> 8) % n] ^= (unsigned char)(1u << (s % 8)); }
        if (list2(P, RS, 3000, X, n, &L, err) == VG_OK) ok++; else bad++;
    }
    fprintf(stderr, "  UNITYRESS 2 random damage: %d listed, %d refused (no crash)\n", ok, bad);
}

/* a side holding a wave system: 64 bytes of something else, then "WSYS" with two groups: "b.aw" (waves at 0 and 96,
 * sizes 90 and 200: 296 -> an archive of 320) and "c.aw" (one wave, 1000 bytes) */
static size_t wsys(unsigned char *p, uint32_t second_size)
{
    memset(p, 0, 2048);
    memcpy(p, "AA_<junkjunk", 12);
    unsigned char *w = p + 64;
    memcpy(w, "WSYS", 4); wbe(w + 4, 1024); wbe(w + 8, 0); wbe(w + 16, 0x20);
    memcpy(w + 0x20, "WINF", 4); wbe(w + 0x24, 2); wbe(w + 0x28, 0x40); wbe(w + 0x2C, 0x200);
    /* group b.aw at 0x40: name, 2 waves at 0x100, 0x120 */
    memcpy(w + 0x40, "b.aw", 4); wbe(w + 0x40 + 0x70, 2); wbe(w + 0x40 + 0x74, 0x100); wbe(w + 0x40 + 0x78, 0x120);
    w[0x101] = 0; wbe(w + 0x108, 0); wbe(w + 0x10C, 90);
    w[0x121] = 3; wbe(w + 0x128, 96); wbe(w + 0x12C, second_size);
    memcpy(w + 0x200, "c.aw", 4); wbe(w + 0x200 + 0x70, 1); wbe(w + 0x200 + 0x74, 0x300);
    wbe(w + 0x308, 0); wbe(w + 0x30C, 1000);
    return 64 + 1024;
}

static void t_jawave(void)
{
    const vg_plugin *P = &vg_plugin_jawave;
    lst L;
    char err[256];
    ptest_mem m;
    vg_reader r = ptest_reader(&m, RS, 320);
    CHECK(P->recognise(&r) == 0 && P->nsides == 1);
    size_t n = wsys(SA, 200);
    CHECK(list2(P, RS, 320, SA, n, &L, err) == VG_OK && L.n == 2);
    CHECK(L.n == 2 && !strcmp(L.m[0].path, "0000.adpcm4") && L.m[0].at == 0 && L.m[0].size == 90);
    CHECK(L.n == 2 && !strcmp(L.m[1].path, "0001.pcm16") && L.m[1].at == 96 && L.m[1].size == 200);
    CHECK(list2(P, RS, 1000, SA, n, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 1000);   /* (c.aw's group) */
    CHECK(list2(P, RS, 296 + 40, SA, n, &L, err) == VG_ERR && strstr(err, "no wave group"));   /* (32 or more after) */
    CHECK(list2(P, RS, 290, SA, n, &L, err) == VG_ERR);                                      /* (a wave past the end) */
    n = wsys(SA, 200); wbe(SA + 64 + 0x128, 80);                                             /* (the second overlaps the first) */
    CHECK(list2(P, RS, 300, SA, n, &L, err) == VG_ERR && strstr(err, "overlap"));
    memset(X, 0, 2048);
    CHECK(list2(P, RS, 320, X, 2048, &L, err) == VG_ERR && strstr(err, "no wave system"));
    n = wsys(SA, 200);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; ++it) {
        memcpy(X, SA, n);
        for (int j = 0; j < 1 + it % 4; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; X[64 + (s >> 8) % (n - 64)] ^= (unsigned char)(1u << (s % 8)); }
        if (list2(P, RS, 320, X, n, &L, err) == VG_OK) ok++; else bad++;
    }
    fprintf(stderr, "  JAWAVE random damage: %d listed, %d refused (no crash)\n", ok, bad);
}

/* an "NSND" side as the Nebula port's: a bank of one archive (waves of 100 and 60 bytes at 0 and 100) and a bank of
 * three archives (2 waves of 50, 1 of 300, 1 of 40), the paths after each */
static size_t nwbk(unsigned char *p, int one, uint32_t a, uint32_t n)
{
    memset(p, 0, 40);
    memcpy(p, "NWBK", 4); w32(p + 4, 1); w32(p + 8, 9); w32(p + 12, one ? 1 : 3); w32(p + 16, one ? 2 : 4);
    w32(p + 24, one ? 0x20 : 0x58);
    size_t q = 40;
    static const uint32_t c3[3] = { 2, 1, 1 };
    if (one) { w32(p + q, 2); w32(p + q + 4, 0); q += 8; }
    else {
        uint32_t first = 0;
        for (int i = 0; i < 3; ++i) { first += c3[i]; w32(p + q, c3[i]); w32(p + q + 4, 0x1d); if (i < 2) { w32(p + q + 8, first); q += 12; } else q += 8; }
    }
    const uint32_t at1[2] = { 0, 100 }, n1[2] = { 100, 60 }, at3[4] = { 0, 50, 0, 0 }, n3[4] = { 50, 50, 300, 40 };
    const int W = one ? 2 : 4;
    for (int i = 0; i < W; ++i) {
        unsigned char *r = p + q + 36 * i;
        memset(r, 0, 36); w32(r, 0x3c00); w32(r + 4, 0x46ac4400);
        w32(r + 8, one ? at1[i] : at3[i]); w32(r + 12, one ? n1[i] : n3[i]); w32(r + 32, (uint32_t)i + 1);
    }
    if (one && n) w32(p + q + 36 + 12, n);
    (void)a;
    q += 36 * W;
    memcpy(p + q, "/AudioRes/Waves/x_0.aw", 23); q += 24;
    return q;
}

static void t_jawave2(void)
{
    const vg_plugin *P = &vg_plugin_jawave2, *P1 = &vg_plugin_jawave;
    lst L;
    char err[256];
    memcpy(SA, "NSND\1\0\0\0", 8);
    size_t n = 64;
    n += nwbk(SA + n, 1, 0, 0);
    n += nwbk(SA + n, 0, 0, 0);
    CHECK(list2(P, RS, 160, SA, n, &L, err) == VG_OK && L.n == 2 && L.m[1].at == 100 && L.m[1].size == 60 && !strcmp(L.m[0].path, "0000.pcm16"));
    CHECK(list2(P, RS, 100, SA, n, &L, err) == VG_OK && L.n == 2 && L.m[1].at == 50);         /* (the 3-archive bank's first) */
    CHECK(list2(P, RS, 300, SA, n, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 300);      /* (its second) */
    CHECK(list2(P, RS, 50, SA, n, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 40);        /* (its third, padded) */
    CHECK(list2(P, RS, 200, SA, n, &L, err) == VG_ERR && strstr(err, "no wave group"));
    CHECK(list2(P1, RS, 160, SA, n, &L, err) == VG_ERR && strstr(err, "no wave system"));     /* (version 1 reads no NWBK) */
    /* version 2 still reads version 1's wave systems */
    size_t m = wsys(SA, 200);
    CHECK(list2(P, RS, 320, SA, m, &L, err) == VG_OK && L.n == 2);
    /* two fitting archives with different waves */
    memcpy(SA, "NSND\1\0\0\0", 8);
    n = 64; n += nwbk(SA + n, 1, 0, 0); n += nwbk(SA + n, 1, 0, 61);    /* (the second's second wave 61 bytes: 161) */
    CHECK(list2(P, RS, 170, SA, n, &L, err) == VG_ERR && strstr(err, "two wave groups"));
    /* the same two banks 70 KiB apart (past the side's first 64 KiB read): still both looked at */
    {
        static unsigned char Big[80000];
        memset(Big, 0, sizeof Big);
        memcpy(Big, "NSND\1\0\0\0", 8);
        nwbk(Big + 64, 1, 0, 0);
        size_t bn = 72000 + nwbk(Big + 72000, 1, 0, 61);
        CHECK(list2(P, RS, 170, Big, bn, &L, err) == VG_ERR && strstr(err, "two wave groups"));
    }
    /* a bank of another version is not read */
    memcpy(SA, "NSND\1\0\0\0", 8);
    n = 64; n += nwbk(SA + n, 1, 0, 0); w32(SA + 64 + 4, 2);
    CHECK(list2(P, RS, 160, SA, n, &L, err) == VG_ERR);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    memcpy(SA, "NSND\1\0\0\0", 8);
    n = 64; n += nwbk(SA + n, 1, 0, 0); n += nwbk(SA + n, 0, 0, 0);
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; ++it) {
        memcpy(X, SA, n);
        for (int j = 0; j < 1 + it % 4; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; X[(s >> 8) % n] ^= (unsigned char)(1u << (s % 8)); }
        if (list2(P, RS, 160, X, n, &L, err) == VG_OK) ok++; else bad++;
    }
    fprintf(stderr, "  JAWAVE 2 random damage: %d listed, %d refused (no crash)\n", ok, bad);
}

/* a sample directory of three sounds (ids 0x107, 2, 0xFF09: 100, 14 and 1 samples, at 0, 64 and 96) and its end */
static size_t sdir(unsigned char *p, int fmt9)
{
    memset(p, 0, 256);
    const uint16_t id[3] = { 0x107, 2, 0xFF09 };
    const uint32_t at[3] = { 0, 64, 96 }, ns[3] = { 100, 14, 1 };
    for (int i = 0; i < 3; ++i) {
        unsigned char *e = p + 32 * i;
        e[0] = (unsigned char)(id[i] >> 8); e[1] = (unsigned char)id[i];
        wbe(e + 4, at[i]); wbe(e + 16, ns[i] | (i == 2 && fmt9 ? 0x01000000u : 0u));
    }
    p[96] = 0xFF; p[97] = 0xFF;
    return 128;
}

static void t_musyxsamp(void)
{
    const vg_plugin *P = &vg_plugin_musyxsamp;
    lst L;
    char err[256];
    size_t n = sdir(SA, 0);
    CHECK(P->nsides == 1);
    CHECK(list2(P, RS, 128, SA, n, &L, err) == VG_OK && L.n == 3);
    CHECK(L.n == 3 && !strcmp(L.m[0].path, "00002.dspadpcm") && L.m[0].at == 64 && L.m[0].size == 8);
    CHECK(L.n == 3 && !strcmp(L.m[1].path, "00263.dspadpcm") && L.m[1].at == 0 && L.m[1].size == 64);
    CHECK(L.n == 3 && !strcmp(L.m[2].path, "65289.dspadpcm") && L.m[2].at == 96 && L.m[2].size == 8);
    CHECK(list2(P, RS, 104, SA, n, &L, err) == VG_OK);                                        /* (no padding) */
    CHECK(list2(P, RS, 136, SA, n, &L, err) == VG_ERR && strstr(err, "after the last"));       /* (32 bytes after) */
    CHECK(list2(P, RS, 100, SA, n, &L, err) == VG_ERR && strstr(err, "past the pool"));
    n = sdir(SA, 1);
    CHECK(list2(P, RS, 128, SA, n, &L, err) == VG_ERR && strstr(err, "format"));
    n = sdir(SA, 0); wbe(SA + 32 + 4, 40);                                                     /* (the second overlaps the first) */
    CHECK(list2(P, RS, 128, SA, n, &L, err) == VG_ERR && strstr(err, "overlap"));
    n = sdir(SA, 0); SA[96] = 0;                                                               /* (no end) */
    CHECK(list2(P, RS, 128, SA, n, &L, err) == VG_ERR);
    memset(X, 0, 64); X[0] = 0xFF; X[1] = 0xFF;
    CHECK(list2(P, RS, 128, X, 64, &L, err) == VG_ERR && strstr(err, "no sound"));
    /* version 2: a Skies .info whose third section (from 512 to 640) is the directory */
    const vg_plugin *P2 = &vg_plugin_musyxsamp2;
    memset(X, 0x11, 1024);
    X[0] = 0; X[1] = 0x40; X[2] = 0; X[3] = 0x50; X[4] = 0; X[5] = 0x80; X[6] = 0; X[7] = 0xA0;   /* (256, 320, 512, 640) */
    sdir(X + 512, 0);
    CHECK(list2(P2, RS, 128, X, 1024, &L, err) == VG_OK && L.n == 3 && L.m[1].at == 0 && L.m[1].size == 64);
    CHECK(list2(P, RS, 128, X, 1024, &L, err) == VG_ERR);                                       /* (version 1: no .info) */
    n = sdir(SA, 0);
    CHECK(list2(P2, RS, 128, SA, n, &L, err) == VG_OK && L.n == 3);                              /* (a plain .sdir still) */
    X[1] = 0x41;                                                                                 /* (a first section not at 256: no .info) */
    CHECK(list2(P2, RS, 128, X, 1024, &L, err) == VG_ERR);
    X[1] = 0x40;
    /* three sections (a fourth offset of 0): the directory runs to the side's end */
    X[6] = 0; X[7] = 0;
    CHECK(list2(P2, RS, 128, X, 1024, &L, err) == VG_OK && L.n == 3);
    X[6] = 0; X[7] = 0xA0;
    X[7] = 0x98;                                                                                 /* (the section ends at 608: the end mark is past it) */
    CHECK(list2(P2, RS, 128, X, 1024, &L, err) == VG_ERR);
}

/* ---- real pairs ---- */
typedef struct { int fd; } fctx;
static int fread_at(void *ctx, uint64_t at, void *buf, size_t n)
{
    size_t got = 0;
    while (got < n) { ssize_t r = pread(((fctx *)ctx)->fd, (char *)buf + got, n - got, (off_t)(at + got)); if (r <= 0) return VG_ERR; got += (size_t)r; }
    return VG_OK;
}
typedef struct { size_t n; uint64_t bytes; int verbose; } tally;
static int on_count(void *u, const vg_member *m)
{
    tally *t = u;
    if (m->kind != VG_FILE) return VG_OK;
    t->n++; t->bytes += m->size;
    if (t->verbose) fprintf(stderr, "    %s %llu at %llu\n", m->path, (unsigned long long)m->size, m->nextents ? (unsigned long long)m->extents[0].at : 0ull);
    return VG_OK;
}

int main(int argc, char **argv)
{
    if (argc > 3) {
        char nm[32];
        snprintf(nm, sizeof nm, "%s", argv[1]);
        char *colon = strchr(nm, ':');                 /* ("JAWAVE:2": a version) */
        unsigned ver = 1;
        if (colon) { *colon = 0; ver = (unsigned)atoi(colon + 1); }
        const vg_plugin *P = vg_plugin_find(nm, ver);
        CHECK(P != NULL);
        for (int i = 2; P && i + 1 < argc; i += 2) {
            fctx a = { open(argv[i], O_RDONLY) }, b = { open(argv[i + 1], O_RDONLY) };
            CHECK(a.fd >= 0 && b.fd >= 0);
            if (a.fd < 0 || b.fd < 0) continue;
            vg_reader c = { &a, (uint64_t)lseek(a.fd, 0, SEEK_END), fread_at }, sd[1] = { { &b, (uint64_t)lseek(b.fd, 0, SEEK_END), fread_at } };
            char err[256] = "";
            tally t = { 0, 0, getenv("VERBOSE") != NULL };
            int ok = P->list_sides(&c, sd, on_count, &t, err, sizeof err) == VG_OK;
            CHECK(ok);
            fprintf(stderr, "  %s: %s %zu members, %llu of %llu bytes (%.1f%%) %s\n", argv[i], ok ? "ok" : "FAILED", t.n,
                    (unsigned long long)t.bytes, (unsigned long long)c.size, c.size ? 100.0 * (double)t.bytes / (double)c.size : 0.0, err);
            close(a.fd); close(b.fd);
        }
        return PTEST_DONE();
    }
    t_unityress();
    t_unityress2();
    t_jawave();
    t_jawave2();
    t_musyxsamp();
    return PTEST_DONE();
}
