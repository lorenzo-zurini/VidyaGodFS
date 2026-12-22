/* test_bars.c - the BARS plugin, version 1 (listed only): sets made here in both byte orders (Switch little-endian 1.02,
 * Wii U big-endian 1.01) list each sound's AMTA block and its audio at their bytes, named by the AMTA string whose CRC-32
 * the table holds; a sound whose name is no string of its block is named by its hash; two sounds sharing one audio list
 * it twice; a sound with no audio lists only its AMTA; an offset past the end and a block that is no AMTA are refused;
 * damaged sets never crash.
 * Version 2 lists all of that the same, and reads each AMTA block's size in the block's own byte order: a little-endian
 * set of big-endian AMTA blocks (Breath of the Wild's Switch voice banks) and the reverse are listed, where version 1
 * refuses them; a block whose mark is neither is read in the set's order, as version 1 reads it.
 *
 * Extra arguments are real BARS files to list too (read only): their members are printed.
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P;
static int amta_order = -1;   /* the AMTA blocks' byte order: -1 the set's, else 1 big-endian, 0 little-endian */
static int amta_lead = 0;     /* a byte right before the name (a big-endian STRG chunk's length: '!' for 33) */

static void w32(ptest_buf *b, uint32_t v, int be) { for (int i = 0; i < 4; ++i) b_u8(b, (v >> (8 * (be ? 3 - i : i))) & 255); }
static void w16(ptest_buf *b, unsigned v, int be) { if (be) { b_u8(b, v >> 8); b_u8(b, v & 255); } else { b_u8(b, v & 255); b_u8(b, v >> 8); } }
static void put32(unsigned char *p, uint32_t v, int be) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * (be ? 3 - i : i))); }

/* an AMTA block naming `name` among other strings (or not at all) */
static void amta(ptest_buf *b, const char *name, int be, int named)
{
    if (amta_order >= 0) be = amta_order;
    size_t at = b->n;
    b_put(b, "AMTA", 4); w16(b, 0xFEFF, be); w16(b, 0x0500, be); w32(b, 0, be);
    for (int i = 0; i < 24; ++i) b_u8(b, (unsigned)i);
    if (amta_lead) b_u8(b, (unsigned)amta_lead);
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

/* the two listings the same: every member's path, place and size */
static int same_listing(const listing *a, const listing *b)
{
    if (a->n != b->n) return 0;
    for (size_t i = 0; i < a->n; ++i)
        if (strcmp(a->m[i].path, b->m[i].path) || a->m[i].at != b->m[i].at || a->m[i].size != b->m[i].size || a->m[i].kind != b->m[i].kind) return 0;
    return 1;
}

static void case_v2(void)
{
    const vg_plugin *P1 = vg_plugin_find("BARS", 1), *P2 = vg_plugin_find("BARS", 2);
    CHECK(P1 && P2 && P2 != P1 && P2->nsides == 0 && !P2->decode);
    if (!P1 || !P2) return;
    static const char *const names[] = { "NV_Custom_NoActor_01", "NV_Link_Damage", "NV_Zelda_Call" };
    char err[256] = "";
    for (int be = 0; be < 2; ++be) {
        size_t at[8], an[8];
        listing L1, L2;
        memset(&L1, 0, sizeof L1); memset(&L2, 0, sizeof L2);   /* (a check that stops early leaves one unfilled) */
        /* blocks in the set's order: version 2 lists exactly what version 1 lists */
        ptest_buf b = make(be, names, 3, -1, -1, -1, at, an);
        CHECK(ps_list(P1, b.p, b.n, &L1, err) == VG_OK && ps_list(P2, b.p, b.n, &L2, err) == VG_OK && same_listing(&L1, &L2) && L2.n == 6);
        ps_free_listing(&L1); ps_free_listing(&L2);
        /* a block whose mark is neither order: read in the set's, by both versions */
        {
            uint32_t a0 = 0;
            for (int i = 0; i < 4; ++i) a0 |= (uint32_t)b.p[16 + 12 + (be ? 3 - i : i)] << (8 * i);
            b.p[a0 + 4] = 0xAB; b.p[a0 + 5] = 0xCD;
            CHECK(ps_list(P1, b.p, b.n, &L1, err) == VG_OK && ps_list(P2, b.p, b.n, &L2, err) == VG_OK && same_listing(&L1, &L2) && L2.n == 6);
            ps_free_listing(&L1); ps_free_listing(&L2);
        }
        free(b.p);
        /* AMTA blocks in the other order (a Switch voice bank: a little-endian set, big-endian blocks) */
        amta_order = !be;
        b = make(be, names, 3, -1, -1, -1, at, an);
        amta_order = -1;
        CHECK(ps_recognise(P1, b.p, b.n) == 1 && ps_recognise(P2, b.p, b.n) == 1);
        CHECK(ps_list(P1, b.p, b.n, &L1, err) == VG_ERR && strstr(err, "runs past the file's end"));
        CHECK(ps_list(P2, b.p, b.n, &L2, err) == VG_OK && L2.order_ok && L2.n == 6);
        const char *ext = be ? "bfwav" : "bwav";
        char nm[64];
        for (int i = 0; i < 3; ++i) {
            snprintf(nm, sizeof nm, "%s.amta", names[i]);
            const lmember *m = ps_find(&L2, nm);
            uint32_t a = 0, sz = 0;
            for (int k = 0; k < 4; ++k) a |= (uint32_t)b.p[16 + 12 + 8 * i + (be ? 3 - k : k)] << (8 * k);
            for (int k = 0; k < 4; ++k) sz |= (uint32_t)b.p[a + 8 + (!be ? 3 - k : k)] << (8 * k);   /* (the block's own order) */
            CHECK(m && m->at == a && m->size == sz && sz >= 40 && sz < 100 && memcmp(b.p + a, "AMTA", 4) == 0);
            snprintf(nm, sizeof nm, "%s.%s", names[i], ext);
            m = ps_find(&L2, nm);
            CHECK(m && m->at == at[i] && memcmp(b.p + m->at, be ? "FWAV" : "BWAV", 4) == 0);
        }
        ps_free_listing(&L2);
        if (!be) ps_hostile_container(P2, b.p, b.n, b.n, 300);
        free(b.p);
    }
    /* a printable byte right before each name: version 1 names the sounds by their hashes, version 2 by their names, every
     * member at the same place and size */
    {
        static const char *const nm2[] = { "NV_Custom_NoActor_StartWater00", "NV_Custom_NoActor_VagrantLaugh00" };
        size_t at[8], an[8];
        listing L1, L2;
        memset(&L1, 0, sizeof L1); memset(&L2, 0, sizeof L2);   /* (a check that stops early leaves one unfilled) */
        amta_order = 1; amta_lead = '!';
        ptest_buf b = make(0, nm2, 2, -1, -1, -1, at, an);
        amta_order = -1; amta_lead = 0;
        CHECK(ps_list(P2, b.p, b.n, &L2, err) == VG_OK && L2.n == 4 && ps_find(&L2, "NV_Custom_NoActor_StartWater00.amta")
              && ps_find(&L2, "NV_Custom_NoActor_VagrantLaugh00.bwav"));
        ps_free_listing(&L2);
        amta_lead = '!';
        ptest_buf b1 = make(0, nm2, 2, -1, -1, -1, at, an);   /* (the same, little-endian blocks: version 1 lists it) */
        amta_lead = 0;
        CHECK(ps_list(P1, b1.p, b1.n, &L1, err) == VG_OK && ps_list(P2, b1.p, b1.n, &L2, err) == VG_OK && L1.n == 4 && L2.n == 4);
        char h[16];
        snprintf(h, sizeof h, "%08x.amta", (unsigned)crc32(0, (const unsigned char *)nm2[0], (uInt)strlen(nm2[0])));
        CHECK(ps_find(&L1, h) != NULL && ps_find(&L2, h) == NULL && ps_find(&L2, "NV_Custom_NoActor_StartWater00.amta") != NULL);
        for (size_t i = 0; i < L1.n && i < L2.n; ++i) {   /* (the listings in path order: the same places and sizes as a set) */
            int found = 0;
            for (size_t j = 0; j < L2.n; ++j) found |= L1.m[i].at == L2.m[j].at && L1.m[i].size == L2.m[j].size;
            CHECK(found);
        }
        ps_free_listing(&L1); ps_free_listing(&L2);
        free(b.p); free(b1.p);
    }
    fprintf(stderr, "version 2: sets of AMTA blocks in either order, the other order, a mark of neither, a byte before the name\n");
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BARS", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && P->list);
    if (argc > 1) {
        P = vg_plugin_find("BARS", getenv("BARS_VERSION") ? (uint32_t)atoi(getenv("BARS_VERSION")) : 2);
        CHECK(P != NULL);
        if (P) for (int i = 1; i < argc; ++i) real_bars(argv[i]);
        return PTEST_DONE();
    }
    case_sets();
    P = vg_plugin_find("BARS", 2);   /* version 2 over the same sets */
    CHECK(P != NULL);
    if (P) case_sets();
    case_v2();
    return PTEST_DONE();
}
