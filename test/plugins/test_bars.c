/* test_bars.c - the BARS plugin, version 1 (listed only): sets made here in both byte orders (Switch little-endian 1.02,
 * Wii U big-endian 1.01) list each sound's AMTA block and its audio at their bytes, named by the AMTA string whose CRC-32
 * the table holds; a sound whose name is no string of its block is named by its hash; two sounds sharing one audio list
 * it twice; a sound with no audio lists only its AMTA; an offset past the end and a block that is no AMTA are refused;
 * damaged sets never crash.
 *
 * Extra arguments are real BARS files to list too (read only): their members are printed.
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;

static void w32(ptest_buf *b, uint32_t v, int be) { for (int i = 0; i < 4; ++i) b_u8(b, (v >> (8 * (be ? 3 - i : i))) & 255); }
static void w16(ptest_buf *b, unsigned v, int be) { if (be) { b_u8(b, v >> 8); b_u8(b, v & 255); } else { b_u8(b, v & 255); b_u8(b, v >> 8); } }
static void put32(unsigned char *p, uint32_t v, int be) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * (be ? 3 - i : i))); }

/* an AMTA block naming `name` among other strings (or not at all) */
static void amta(ptest_buf *b, const char *name, int be, int named)
{
    size_t at = b->n;
    b_put(b, "AMTA", 4); w16(b, 0xFEFF, be); w16(b, 0x0500, be); w32(b, 0, be);
    for (int i = 0; i < 24; ++i) b_u8(b, (unsigned)i);
    if (named) b_put(b, name, strlen(name) + 1);
    b_put(b, "SendRoom", 9);
    while ((b->n - at) % 4) b_u8(b, 0);
    put32(b->p + at + 8, (uint32_t)(b->n - at), be);
}

static ptest_buf make(int be, const char *const *names, int n, int shared, int noaudio, int unnamed, size_t *aud_at, size_t *aud_n)
{
    ptest_buf b = { 0 };
    b_put(&b, "BARS", 4); w32(&b, 0, be); w16(&b, 0xFEFF, be); w16(&b, be ? 0x0101 : 0x0102, be); w32(&b, (uint32_t)n, be);
    for (int i = 0; i < n; ++i) w32(&b, (uint32_t)crc32(0, (const unsigned char *)names[i], (uInt)strlen(names[i])), be);
    size_t tab = b.n;
    for (int i = 0; i < n * 2; ++i) w32(&b, 0, be);
    size_t am[8], au[8];
    for (int i = 0; i < n; ++i) { am[i] = b.n; amta(&b, names[i], be, i != unnamed); }
    for (int i = 0; i < n; ++i) {
        while (b.n % 32) b_u8(&b, 0);
        if (i == noaudio) { au[i] = 0xFFFFFFFFu; continue; }
        if (i == shared) { au[i] = au[0]; continue; }
        au[i] = b.n;
        b_put(&b, be ? "FWAV" : "BWAV", 4);
        for (int k = 0; k < 900 + 300 * i; ++k) b_u8(&b, (unsigned)(k * 13 + i));
    }
    for (int i = 0; i < n; ++i) { put32(b.p + tab + (size_t)i * 8, (uint32_t)am[i], be); put32(b.p + tab + (size_t)i * 8 + 4, (uint32_t)au[i], be); }
    put32(b.p + 4, (uint32_t)b.n, be);
    for (int i = 0; i < n; ++i) { aud_at[i] = au[i]; aud_n[i] = 0; }
    return b;
}

static void case_sets(void)
{
    static const char *const names[] = { "DmT_GA_SageHelpRT", "Link_Jump", "Zelda_Laugh", "Ganon_Roar" };
    for (int be = 0; be < 2; ++be) {
        size_t at[8], an[8];
        ptest_buf b = make(be, names, 4, 3, 2, 1, at, an);   /* sound 3 shares sound 0's audio, 2 has none, 1 is unnamed */
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
        const char *ext = be ? "bfwav" : "bwav";
        char nm[64], h1[16];
        snprintf(h1, sizeof h1, "%08x", (unsigned)crc32(0, (const unsigned char *)names[1], (uInt)strlen(names[1])));
        snprintf(nm, sizeof nm, "DmT_GA_SageHelpRT.%s", ext);
        const lmember *a0 = ps_find(&L, nm);
        CHECK(a0 && a0->at == at[0] && a0->kind == VG_FILE && a0->where == VG_IN_CONTAINER);
        snprintf(nm, sizeof nm, "Ganon_Roar.%s", ext);
        const lmember *a3 = ps_find(&L, nm);
        CHECK(a3 && a0 && a3->at == a0->at && a3->size == a0->size);              /* shared audio, listed twice */
        snprintf(nm, sizeof nm, "Zelda_Laugh.%s", ext);
        CHECK(ps_find(&L, "Zelda_Laugh.amta") && !ps_find(&L, nm));               /* no audio */
        snprintf(nm, sizeof nm, "%s.amta", h1);
        CHECK(ps_find(&L, nm) != NULL);                                          /* named by its hash */
        snprintf(nm, sizeof nm, "%s.%s", h1, ext);
        const lmember *a1 = ps_find(&L, nm);
        CHECK(a1 && a1->at == at[1] && a1->at + a1->size == b.n);                /* the last audio runs to the end */
        CHECK(a0 && a0->size == 4 + 900u + (32 - (4 + 900u) % 32) % 32);          /* to the next block (the padding with it) */
        CHECK(L.n == 7 && L.order_ok);
        ps_free_listing(&L);
        if (!be) ps_hostile_container(P, b.p, b.n, b.n, 300);
        /* an offset past the end; a block that is no AMTA */
        unsigned char *x = malloc(b.n);
        memcpy(x, b.p, b.n); put32(x + 16 + 16 + 4, (uint32_t)b.n + 10, be);
        CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "past"));
        memcpy(x, b.p, b.n); { uint32_t a = 0; for (int i = 0; i < 4; ++i) a |= (uint32_t)x[16 + 16 + (be ? 3 - i : i)] << (8 * i); x[a] = 'X'; }
        CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "AMTA"));
        free(x);
        free(b.p);
    }
    CHECK(ps_recognise(P, (const unsigned char *)"BARX not a set, padding padding", 32) == 0);
}

static void real_bars(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "%s: cannot be read\n", path); return; }
    ptest_buf b = { 0 };
    unsigned char t[65536];
    size_t k;
    while ((k = fread(t, 1, sizeof t, f)) > 0) b_put(&b, t, k);
    fclose(f);
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_list(P, b.p, b.n, &L, err) == VG_OK);
    for (size_t i = 0; i < L.n; ++i) fprintf(stderr, "  %s at %llu, %llu bytes\n", L.m[i].path, (unsigned long long)L.m[i].at, (unsigned long long)L.m[i].size);
    ps_free_listing(&L);
    free(b.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BARS", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && P->list);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_bars(argv[i]); return PTEST_DONE(); }
    case_sets();
    return PTEST_DONE();
}
