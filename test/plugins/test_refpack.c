/* test_refpack.c - EA's RefPack made again exactly (src/plugins/refpackx.c) and the REFPACK plugin's version 3
 * (src/plugins/refpack.c, segs.h's REFPACKX segment), arc-refpack 12-28.
 *
 * KNOWN ANSWERS. RPX_EAC: ten synthetic inputs (made here by a 64-bit LCG) and the length and FNV-1a 64 of what EA
 * Canada's RefPack library (the Command & Conquer Generals source, GPL 3: built in scratch and run as a black box, never
 * read) writes for each: a match exactly 131,071 back used and 131,072 back not, matches cut at 1,028, runs of one
 * byte, two-byte repeats, short tokens, 300 KB of three letters (long chains), inputs of 13, 9 and 1 byte (the
 * ends) and a 3-byte repeat 7 bytes before the end (not searched). RPX_TOEND, RPX_EAC16 and RPX_TOEND_SKIP: real streams as the games shipped them (a 273-byte SimCity 4 QFS
 * resource, a 214-byte Dungeon Keeper 2 mesh, a 119-byte Harry Potter: Quidditch World Cup .ccd stream, a 2,290-byte map
 * of a SimCity 4 city the game saved), each made by its variant and by no variant with other ends or insertion. RPX_EAC16's window: a repeat 16,384 back is not used, one 16,383 back is.
 *
 * THE PLUGIN. REFPACK 3 makes the known streams again with a record of layout only (record_kept 0); it refuses a
 * RefPack stream that walks but that no variant makes (an all-literal encoding of matchable bytes); it does not
 * recognise what version 2 took and kept whole: a head 0x50FB, bytes after the end code, a stream cut short, a
 * match before the start, a decoded size other than the stated one, and a file that only begins like RefPack (an
 * object file's flags 0x10 0xFB, as RollerCoaster Tycoon 2's BULLET.DAT). Damaged containers and records never crash.
 */
#include "psimple.h"
#include "refpackx.h"

static const vg_plugin *P2, *P3;

static uint64_t lcg_x;
static unsigned lcg(void) { lcg_x = lcg_x * 6364136223846793005ull + 1442695040888963407ull; return (unsigned)(lcg_x >> 56); }
static void lcg_bytes(unsigned char *p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)lcg(); }
static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

/* the synthetic input k (as the oracle run had it); *n its length */
static unsigned char *synth(int k, size_t *n)
{
    lcg_x = (uint64_t)k + 1;
    unsigned char *p = NULL;
    if (k == 0 || k == 1) {
        size_t w = k == 0 ? 131071 : 131072;
        unsigned char *a = malloc(w + 2100);
        lcg_bytes(a, w + 2100);
        *n = w + 2000 + 100;
        p = malloc(*n);
        memcpy(p, a, w); memcpy(p + w, a, 2000); memcpy(p + w + 2000, a + w, 100);
        free(a);
    } else if (k == 2) {
        unsigned char b[3000];
        lcg_bytes(b, 3000);
        *n = 7520; p = malloc(*n);
        memcpy(p, b, 3000); memcpy(p + 3000, b, 3000); memcpy(p + 6000, b, 1500); lcg_bytes(p + 7500, 20);
    } else if (k == 3) { *n = 70000; p = calloc(1, *n); }
    else if (k == 4) { *n = 80000; p = malloc(*n); for (size_t i = 0; i < *n; ++i) p[i] = i & 1 ? 'b' : 'a'; }
    else if (k == 5) {
        unsigned char tok[30][8]; size_t tl[30], t = 0;
        for (int i = 0; i < 30; ++i) { tl[i] = 2 + lcg() % 7; lcg_bytes(tok[i], tl[i]); }
        p = malloc(60000 * 8);
        for (int i = 0; i < 60000; ++i) { unsigned j = lcg() % 30; memcpy(p + t, tok[j], tl[j]); t += tl[j]; }
        *n = t;
    } else if (k == 6) { *n = 300000; p = malloc(*n); for (size_t i = 0; i < *n; ++i) p[i] = "abc"[lcg() % 3]; }
    else if (k == 7 || k == 8) { *n = k == 7 ? 13 : 9; p = malloc(*n); for (size_t i = 0; i < *n; ++i) p[i] = "ab"[lcg() % 2]; }
    else if (k == 9) { *n = 1; p = malloc(1); p[0] = (unsigned char)lcg(); }
    else {   /* 10: a 3-byte repeat starting 7 bytes before the end (not searched: fewer than 8 left) */
        *n = 207; p = malloc(*n);
        lcg_bytes(p, 200); memcpy(p + 200, p + 50, 3); lcg_bytes(p + 203, 4);
    }
    return p;
}

/* the oracle's streams (EA Canada's library): length, head, FNV-1a 64 */
static const struct { size_t n; unsigned head; uint64_t h; } KA[11] = {
    { 132355u, 0x10FB, 0xb52bf3898ab62f95ull },
    { 134364u, 0x10FB, 0xea32e276824e9eeeull },
    { 3074u, 0x10FB, 0x621d59a930cd985full },
    { 288u, 0x10FB, 0x4fc7445183c46091ull },
    { 325u, 0x10FB, 0xc7f96241c09118ccull },
    { 80064u, 0x10FB, 0x06225aed5d621b0bull },
    { 98603u, 0x10FB, 0x505cb722356480bfull },
    { 18u, 0x10FB, 0x5ed06859f0823121ull },
    { 16u, 0x10FB, 0x84c2d96bdc1079d6ull },
    { 7u, 0x10FB, 0x252bbc48afa3d12bull },
    { 215u, 0x10FB, 0x215759b4b2121160ull },
};

/* a 0x10FB (or 0x90FB past 16 MiB) stream of dec by variant v into a new buffer; *sn its length */
static unsigned char *stream_of(const unsigned char *dec, size_t n, int v, size_t *sn)
{
    size_t cap = n * 2 + 64, h = 0;
    unsigned char *s = malloc(cap);
    s[h++] = 0x10; s[h++] = 0xFB; s[h++] = (unsigned char)(n >> 16); s[h++] = (unsigned char)(n >> 8); s[h++] = (unsigned char)n;
    size_t m = rpx_encode(dec, n, v, s + h, cap - h);
    *sn = m && m <= cap - h ? h + m : 0;
    return s;
}

/* a minimal RefPack decoder for the checks: the decoded bytes (NULL when it does not decode), the farthest match */
static unsigned char *rp_dec(const unsigned char *s, size_t n, size_t *dn, size_t *far)
{
    size_t w = (s[0] & 0x80) ? 4 : 3, i = 2 + ((s[0] & 1) ? w : 0), sz = 0, o = 0;
    for (size_t k = 0; k < w; ++k) sz = sz << 8 | s[i + k];
    i += w;
    unsigned char *p = malloc(sz + 1);
    *far = 0;
    for (;;) {
        if (i >= n) { free(p); return NULL; }
        unsigned b0 = s[i++]; size_t lit, ml = 0, d = 0; int end = 0;
        if (b0 < 0x80) { lit = b0 & 3; ml = ((b0 & 0x1C) >> 2) + 3; d = ((b0 & 0x60) << 3) + s[i] + 1; i += 1; }
        else if (b0 < 0xC0) { lit = s[i] >> 6; ml = (b0 & 0x3F) + 4; d = ((s[i] & 0x3F) << 8) + s[i + 1] + 1; i += 2; }
        else if (b0 < 0xE0) { lit = b0 & 3; ml = ((b0 & 0x0C) << 6) + s[i + 2] + 5; d = ((size_t)(b0 & 0x10) << 12) + ((size_t)s[i] << 8) + s[i + 1] + 1; i += 3; }
        else if (b0 < 0xFC) lit = ((b0 & 0x1F) << 2) + 4;
        else { lit = b0 & 3; end = 1; }
        if (lit > sz - o || i + lit > n) { free(p); return NULL; }
        memcpy(p + o, s + i, lit); i += lit; o += lit;
        if (end) break;
        if (d > o || ml > sz - o) { free(p); return NULL; }
        if (d > *far) *far = d;
        for (size_t k = 0; k < ml; ++k, ++o) p[o] = p[o - d];
    }
    if (o != sz || i != n) { free(p); return NULL; }
    *dn = sz;
    return p;
}

static unsigned char *unhex(const char *h, size_t *n)
{
    *n = strlen(h) / 2;
    unsigned char *p = malloc(*n);
    for (size_t i = 0; i < *n; ++i) { unsigned v; sscanf(h + 2 * i, "%2x", &v); p[i] = (unsigned char)v; }
    return p;
}

/* real streams as the games shipped them */
static const char *SC4 =   /* SimCity 4, EP1.dat, resource 5AD0E817-BADB57F1-01E60000 (Maxis, 2003) */
    "10fb0001ace533444d44883f0000484541440c0000000100050056455254060be0210400e60700014000807ee525c0df9ab840ec18b24000"
    "00f23e25497d3f78a31613284089c0134992f6e2f6f4afc09224fb3e00007b3f143b041304271413045d144f0b3b49927f14130427880013"
    "144f0463e0494e4458169f96090bb702001201010201090301c104091b01040909170604d5e05052494d0e3566020c390400043be04d4154"
    "530e15b70b0537abe0030100ff091e7f00120356f90103014521e02630314502003630e85f3132334575726f54696e79486f757365355f52"
    "24347831305f5a315300414e494dc9050c4e04900c00e001001f009800361a2a5f30e050524f50248b04001b0b524547fc";
static const char *DK2 =   /* Dungeon Keeper 2, Meshes.WAD entry 315 (Bullfrog, 1999) */
    "10fb0001c0e34b4d5348c00100001100000048454144010710000e0803e04d41544c1d0b4c02073240e1636f6d666c6f6f720b0770697408"
    "1c180c880000e344656661756c74456e764d6170004d45032b53485804630d473003386261740a42313389403b04e080bef304068bb53ee0"
    "4354524c11150ce0535052530907dc03074844508740ab029400039800000103050067055740151484e001020100938002030404711e0300"
    "80026380bf040b870011080789002319d603890035890023e047454f4d11fb3800038740073e140b8800031813fc";
static const char *HPQ =   /* Harry Potter: Quidditch World Cup, stadium/sum_cha/game.ccd's stream (head 0x15FB read as 0x90FB; EA UK, 2003) */
    "90fb000000c8e67374616469756d2e68656967687420300d0a70697463682e676f616c10131914320c1013196d617016193131091048e24d"
    "617050726f62203020302e92801b3334011b3192801b363702503220091850e0446566611b1f756c74041906196d610505630625736e0d0b"
    "20e06e680d0afc";

static const char *SC4CITY =   /* SimCity 4, Regions/Berlin/City - New City (12).sc4, resource 49B9E60A-299B2D1B-00000000
                                * (the game's own save: 493,424 bytes of a map in 2,290) */
    "10fb078770e637100000947cde49dc7e1c010100010ae6b949d0c2d56904000000020003110320e000008042100301073c00030018cc0002"
    "ffcc0403ffcc0403ffcc0403ea801036e041df1c9084d0369c041dcd1036ffe1cc0c0affcc0403ffcc0403ff8f0403801036e0fa2de6b884"
    "d0360cb42fce206dff30c3cc082fffcc0403ffcc0403ff8e0403801036e0a40331a684d036443434cd206dffd1cc082dffcc0403ffcc0403"
    "ff93206de07c7bbcaf84d036bc117acd1036ffe0cc082effcc0403ffcc0403ff901036e104000094fa79acec84903689efe06fbbd549012a"
    "08010303110310000611034301073ccc5112fc8024a4e0ba6c2d31858436eca4cd34dbff24cc0c65ffcc0403ffcc0403ff9324a4e175597a"
    "cab480280dc0658002cd24a4ffd2cc082effcc0403ffcc0403ff931036e0b764bdd984d0364c17a4cd1036ffe2cc082effcc0403ffcc0403"
    "ff901036e1000100e3f625f93c84b4db791fe0e0c3d569112a010107800403e000008041100301073d0003cc044fffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffc80403fde13700010093d2a95dd375ee0454be22dc0036ffcc0b1dffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc040322e13700010097d731c9d30036039c7431dd0036ffe2cc0b42ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "dc003626e0220fce23d30036039c656cdd0036fffacc0b42ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffdc003626e3f963da079c1d"
    "5e0d0100010ae6b949acdc0036ffcc0b42ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffdc003626e04b34a6a8d3003603f43f65e00e"
    "c4d569713e010107800403e000008041100301073d0003cc0763ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffc80403fde1"
    "37000100b7b2ca75d3003603ec96bcde0036ffe3c3cc0b1effcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc040321fc";

/* which variants make the real stream s (bit v) */
static unsigned makers(const unsigned char *s, size_t n)
{
    size_t dn, far, h = 2 + ((s[0] & 1) ? ((s[0] & 0x80) ? 4 : 3) : 0) + ((s[0] & 0x80) ? 4 : 3);
    unsigned char *d = rp_dec(s, n, &dn, &far);
    unsigned m = 0;
    if (!d) return 0;
    for (int v = 1; v < RPX_VARIANTS; ++v) if (rpx_check(d, dn, v, s + h, n - h) == 1) m |= 1u << v;
    free(d);
    return m;
}

static void known_answers(void)
{
    for (int k = 0; k < 11; ++k) {
        size_t n, sn;
        unsigned char *d = synth(k, &n), *s = stream_of(d, n, RPX_EAC, &sn);
        int ok = sn == KA[k].n && (unsigned)(s[0] << 8 | s[1]) == KA[k].head && fnv(s, sn) == KA[k].h;
        CHECK(ok);
        if (!ok) fprintf(stderr, "  synthetic %d: %zu bytes, fnv %016llx\n", k, sn, (unsigned long long)fnv(s, sn));
        size_t dn, far;
        unsigned char *back = rp_dec(s, sn, &dn, &far);
        CHECK(back && dn == n && memcmp(back, d, n) == 0);
        if (k == 0) CHECK(far == 131071);   /* the repeat exactly 131,071 back is used */
        if (k == 1) CHECK(far < 131071);    /* 131,072 back is not */
        CHECK(rpx_check(d, n, RPX_EAC, s + 5, sn - 5) == 1);
        CHECK(rpx_check(d, n, RPX_EAC, s + 5, sn - 6) == 0);   /* one byte short */
        free(back); free(d); free(s);
    }
    size_t n;
    unsigned char *s = unhex(SC4, &n);
    CHECK(makers(s, n) == (1u << RPX_TOEND));
    free(s);
    s = unhex(DK2, &n);
    CHECK(makers(s, n) == (1u << RPX_TOEND));
    free(s);
    s = unhex(HPQ, &n);
    CHECK(makers(s, n) == ((1u << RPX_EAC) | (1u << RPX_EAC16)));   /* (120 bytes: the window is not reached) */
    free(s);
    s = unhex(SC4CITY, &n);
    CHECK(makers(s, n) == (1u << RPX_TOEND_SKIP));   /* a match's other positions never in the chains */
    free(s);
    /* RPX_EAC16's window: a repeat 16,384 back is not used, one 16,383 back is */
    for (int w = 16383; w <= 16384; ++w) {
        unsigned char *d = malloc(w + 600);
        lcg_x = 99;
        lcg_bytes(d, (size_t)w);
        memcpy(d + w, d, 500);
        lcg_bytes(d + w + 500, 100);
        size_t sn, sn2, dn, far;
        unsigned char *a = stream_of(d, w + 600, RPX_EAC16, &sn), *b = stream_of(d, w + 600, RPX_EAC, &sn2);
        unsigned char *back = rp_dec(a, sn, &dn, &far);
        CHECK(back && dn == (size_t)w + 600 && memcmp(back, d, dn) == 0);
        if (w == 16383) CHECK(far == 16383 && sn == sn2 && memcmp(a, b, sn) == 0);
        else CHECK(far < 16384 && sn > sn2 + 400);
        free(back); free(a); free(b); free(d);
    }
    /* not a variant */
    unsigned char out[16];
    CHECK(rpx_encode((const unsigned char *)"abc", 3, 0, out, sizeof out) == 0);
    CHECK(rpx_encode((const unsigned char *)"abc", 3, RPX_VARIANTS, out, sizeof out) == 0);
    CHECK(rpx_encode((const unsigned char *)"abc", 3, RPX_TOEND, out, 2) > 2);   /* too small: its length, more than cap */
}

static int rec_kept(const vg_plugin *P, const ptest_buf *rec)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, rec->p, rec->n);
    return (int)P->record_kept(&r);
}

static void plugin(void)
{
    P2 = P3 = NULL;
    for (size_t i = 0; vg_plugins[i]; ++i) {
        if (!strcmp(vg_plugins[i]->name, "REFPACK") && vg_plugins[i]->version == 2) P2 = vg_plugins[i];
        if (!strcmp(vg_plugins[i]->name, "REFPACK") && vg_plugins[i]->version == 3) P3 = vg_plugins[i];
    }
    CHECK(P2 && P3);
    if (!P2 || !P3) return;
    const char *real[4] = { SC4, DK2, HPQ, SC4CITY };
    for (int k = 0; k < 4; ++k) {
        size_t n;
        unsigned char *s = unhex(real[k], &n);
        ptest_buf c, r;
        CHECK(ps_recognise(P3, s, n));
        CHECK(ps_round_trip(P3, "real", s, n, &c, &r, 50));
        CHECK(rec_kept(P3, &r) == 0 && r.n < 56 + 32);
        free(c.p); free(r.p);
        /* a byte after the end: version 2 takes it (kept RAW), version 3 does not recognise it */
        unsigned char *t = malloc(n + 1);
        memcpy(t, s, n); t[n] = 0;
        CHECK(!ps_recognise(P3, t, n + 1) && ps_recognise(P2, t, n + 1));
        /* cut short */
        CHECK(!ps_recognise(P3, s, n - 1));
        /* a head of 0x50FB (bit 6), as Bloodborne's textures */
        memcpy(t, s, n); t[0] |= 0x40;
        CHECK(!ps_recognise(P3, t, n));
        /* another stated size */
        memcpy(t, s, n); t[(t[0] & 0x80) ? 5 : 4] ^= 1;
        CHECK(!ps_recognise(P3, t, n));
        free(t);
        ps_hostile_container(P3, s, n, n, 200);
        free(s);
    }
    /* the oracle's streams on synthetic inputs (a 1-byte one, the ends, long matches) */
    int ks[4] = { 2, 4, 7, 9 };
    for (int j = 0; j < 4; ++j) {
        size_t n, sn;
        unsigned char *d = synth(ks[j], &n), *s = stream_of(d, n, RPX_EAC, &sn);
        ptest_buf c, r;
        CHECK(ps_round_trip(P3, "synthetic", s, sn, &c, &r, 20));
        CHECK(c.n == n && memcmp(c.p, d, n) == 0 && rec_kept(P3, &r) == 0);
        if (j == 0) ps_hostile_record(P3, &c, &r, sn, r.n, 200);
        free(c.p); free(r.p); free(d); free(s);
    }
    /* a RefPack stream no encoder of ours makes: walks (recognised), refused by decode; version 2 keeps its opcodes */
    {
        size_t n = 400;
        unsigned char d[400], s[600];
        for (size_t i = 0; i < n; ++i) d[i] = "abcd"[i % 4];
        size_t m = 0;
        s[m++] = 0x10; s[m++] = 0xFB; s[m++] = 0; s[m++] = (unsigned char)(n >> 8); s[m++] = (unsigned char)n;
        for (size_t i = 0; i < n; i += 100) { s[m++] = 0xE0 + 100 / 4 - 1; memcpy(s + m, d + i, 100); m += 100; }
        s[m++] = 0xFC;
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_recognise(P3, s, m));
        CHECK(ps_decode(P3, s, m, &c, &r, err) != VG_OK && strstr(err, "not made again"));
        free(c.p); free(r.p);
        CHECK(ps_round_trip(P2, "literals", s, m, &c, &r, 5));
        free(c.p); free(r.p);
    }
    /* what only begins like RefPack: an object file's flags 0x10 0xFB and a stated size, then its name and data
     * (RollerCoaster Tycoon 2's ObjData/BULLET.DAT, which version 2 kept whole) */
    {
        unsigned char f[4096];
        lcg_x = 7;
        lcg_bytes(f, sizeof f);
        f[0] = 0x10; f[1] = 0xFB; f[2] = 0x00; f[3] = 0x30; f[4] = 0x00;
        memcpy(f + 5, "BULLET  ", 8);
        CHECK(ps_recognise(P2, f, sizeof f) && !ps_recognise(P3, f, sizeof f));
    }
    /* a match before the start */
    {
        unsigned char s[] = { 0x10, 0xFB, 0, 0, 4, 0x01, 0x10, 'a', 0xFC };   /* 1 literal, then 3 bytes 17 back: 4 bytes */
        CHECK(!ps_recognise(P3, s, sizeof s));
    }
}

int main(void)
{
    known_answers();
    plugin();
    return PTEST_DONE();
}
