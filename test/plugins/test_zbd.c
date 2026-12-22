/* test_zbd.c - the ZBDARC, ZBDTEX and ZBDGW plugins (src/plugins/zbd.c): Zipper Interactive's .zbd archives.
 *
 * ZBDARC: synthetic archives as MechWarrior 3's (trailer 1, N), Pirate's Moon's (2, N and a sum) and Pirate's Moon's
 * motion.zbd (every size field 1): every file by its name and range. ZBDTEX: a texture set without palettes and one with
 * two global palettes of 512 bytes before the textures. ZBDGW: an interpreter script table with folder paths. Refused or
 * not recognised: a wrong trailer, an entry not following the one before it, files not ending where the directory
 * begins, a head word that differs, a first offset that is not the table's (or palettes') end, offsets going down, an
 * offset past the file, an entry with no name. Random damage never crashes them. */
#include "psimple.h"

extern const vg_plugin vg_plugin_zbdarc, vg_plugin_zbdtex, vg_plugin_zbdgw;

static ptest_buf archive(int version, int ones, uint32_t *off, uint32_t *len)
{
    ptest_buf b = { 0 };
    const char *nm[3] = { "briefing.zrd", "annihilator_walk", "lab.flt" };
    const uint32_t sz[3] = { 300, 1, 777 };
    for (int i = 0; i < 3; ++i) { off[i] = (uint32_t)b.n; len[i] = sz[i]; for (uint32_t k = 0; k < sz[i]; ++k) b_u8(&b, (unsigned)(k * (i + 3) + 1)); }
    for (int i = 0; i < 3; ++i) {
        b_u32(&b, off[i]); b_u32(&b, ones ? 1 : len[i]); b_name(&b, nm[i], 64);
        for (int k = 0; k < 76; ++k) b_u8(&b, (unsigned)(0xA5 ^ k ^ i));
    }
    if (version == 1) { b_u32(&b, 1); b_u32(&b, 3); }
    else { b_u32(&b, 2); b_u32(&b, 3); b_u32(&b, 0x8538af96); }
    return b;
}

static void test_arc(void)
{
    const vg_plugin *P = &vg_plugin_zbdarc;
    char err[256] = "";
    listing l;
    for (int v = 1; v <= 3; ++v) {
        uint32_t off[3], len[3];
        ptest_buf a = archive(v == 1 ? 1 : 2, v == 3, off, len);
        CHECK(ps_recognise(P, a.p, a.n) == 1);
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
        const lmember *m;
        CHECK((m = ps_find(&l, "briefing.zrd")) && m->at == 0 && m->size == 300 && m->where == VG_IN_CONTAINER);
        CHECK((m = ps_find(&l, "annihilator_walk")) && m->at == 300 && m->size == 1);
        CHECK((m = ps_find(&l, "lab.flt")) && m->at == 301 && m->size == 777);
        ps_free_listing(&l);
        const size_t dir = 1078, tn = v == 1 ? 8 : 12;
        unsigned char *x = malloc(a.n);
        memcpy(x, a.p, a.n); p32(x + a.n - tn, 3);                                   CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR); ps_free_listing(&l);
        memcpy(x, a.p, a.n); p32(x + dir + 148 + 0, 299);
        if (v != 3) CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "entry 1"));
        else CHECK(ps_list(P, x, a.n, &l, err) == VG_OK && ps_find(&l, "briefing.zrd")->size == 299 && ps_find(&l, "annihilator_walk")->size == 2);   /* (lengths from the offsets) */
        ps_free_listing(&l);
        if (v == 3) { memcpy(x, a.p, a.n); p32(x + dir + 296, 299); CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "entry 1")); ps_free_listing(&l); }
        if (v != 3) { memcpy(x, a.p, a.n); p32(x + dir + 296 + 4, 776);                CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "end at")); ps_free_listing(&l); }
        memcpy(x, a.p, a.n); p32(x + dir + 4, 2);   /* (one size field not 1: the sizes are read as they are) */
        CHECK(ps_recognise(P, x, a.n) == 0); ps_free_listing(&l);
        memcpy(x, a.p, a.n); p32(x + a.n - tn + (v == 1 ? 4 : 4), 2);                 CHECK(ps_recognise(P, x, a.n) == 0);
        ps_hostile_container(P, a.p, a.n, a.n, 1500);
        free(x); free(a.p);
    }
}

static ptest_buf texset(uint32_t np, uint64_t *at, uint64_t *n)
{
    ptest_buf b = { 0 };
    b_u32(&b, 0); b_u32(&b, 1); b_u32(&b, np); b_u32(&b, 3); b_u32(&b, 0); b_u32(&b, 0);
    const char *nm[3] = { "annihilator01", "agrey", "demologo1" };
    const uint32_t sz[3] = { 16 + 64, 16 + 256, 16 + 100 };
    uint32_t o = 24 + 40 * 3 + 512 * np;
    for (int i = 0; i < 3; ++i) { b_name(&b, nm[i], 32); b_u32(&b, o); b_u32(&b, i == 1 && np ? 1u : 0xFFFFFFFFu); at[i] = o; n[i] = sz[i]; o += sz[i]; }
    for (uint32_t k = 0; k < 512 * np; ++k) b_u8(&b, (unsigned)(k * 7));
    for (int i = 0; i < 3; ++i) { b_u32(&b, 5); b_u16(&b, 8); b_u16(&b, 8); b_u32(&b, 0); b_u32(&b, 0); for (uint32_t k = 16; k < sz[i]; ++k) b_u8(&b, (unsigned)(k + i)); }
    return b;
}

static void test_tex(void)
{
    const vg_plugin *P = &vg_plugin_zbdtex;
    char err[256] = "";
    listing l;
    for (uint32_t np = 0; np <= 2; np += 2) {
        uint64_t at[3], n[3];
        ptest_buf a = texset(np, at, n);
        CHECK(ps_recognise(P, a.p, a.n) == 1 && ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3);
        const char *nm[3] = { "annihilator01.tex", "agrey.tex", "demologo1.tex" };
        for (int i = 0; i < 3; ++i) { const lmember *m = ps_find(&l, nm[i]); CHECK(m && m->at == at[i] && m->size == n[i]); }
        ps_free_listing(&l);
        unsigned char *x = malloc(a.n);
        memcpy(x, a.p, a.n); p32(x + 4, 2);                          CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "head")); ps_free_listing(&l);
        memcpy(x, a.p, a.n); p32(x + 8, np + 1);                     CHECK(ps_recognise(P, x, a.n) == 0);   /* (one palette more: the first offset is not the palettes' end) */
        memcpy(x, a.p, a.n); p32(x + 24 + 32, (uint32_t)at[0] + 4);  CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "entry 0")); ps_free_listing(&l);
        memcpy(x, a.p, a.n); p32(x + 24 + 80 + 32, (uint32_t)at[1] - 1);  CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "entry 2")); ps_free_listing(&l);
        memcpy(x, a.p, a.n); p32(x + 24 + 80 + 32, (uint32_t)a.n + 1);   CHECK(ps_recognise(P, x, a.n) == 0);
        memcpy(x, a.p, a.n); x[24 + 40] = 0;                         CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "no name")); ps_free_listing(&l);
        ps_hostile_container(P, a.p, a.n, 24 + 120, 1500);
        free(x); free(a.p);
    }
}

static void test_gw(void)
{
    const vg_plugin *P = &vg_plugin_zbdgw;
    ptest_buf b = { 0 };
    b_u8(&b, 0x19); b_u8(&b, 0x11); b_u8(&b, 0x97); b_u8(&b, 0x08); b_u32(&b, 7); b_u32(&b, 3);
    const char *nm[3] = { "Support\\c1.gw", "support\\c1\\m02.gw", "c1.gs" };
    const uint32_t sz[3] = { 50, 70, 9 };
    uint32_t o = 12 + 128 * 3;
    for (int i = 0; i < 3; ++i) { b_name(&b, nm[i], 120); b_u32(&b, 920000000u + (uint32_t)i); b_u32(&b, o); o += sz[i]; }
    for (int i = 0; i < 3; ++i) for (uint32_t k = 0; k < sz[i]; ++k) b_u8(&b, (unsigned)('a' + (k + (uint32_t)i) % 26));
    char err[256] = "";
    listing l;
    CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_list(P, b.p, b.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    const lmember *m;
    CHECK((m = ps_find(&l, "Support/c1.gw")) && m->at == 396 && m->size == 50);
    CHECK((m = ps_find(&l, "support/c1/m02.gw")) && m->at == 446 && m->size == 70);
    CHECK((m = ps_find(&l, "c1.gs")) && m->at == 516 && m->size == 9);
    ps_free_listing(&l);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n); x[4] = 8;                         CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + 12 + 124, 397);           CHECK(ps_recognise(P, x, b.n) == 0 && ps_list(P, x, b.n, &l, err) == VG_ERR && strstr(err, "entry 0")); ps_free_listing(&l);
    memcpy(x, b.p, b.n); p32(x + 8, 4);                    CHECK(ps_recognise(P, x, b.n) == 0);
    ps_hostile_container(P, b.p, b.n, 12 + 384, 1500);
    /* none of the three takes another's file */
    CHECK(ps_recognise(&vg_plugin_zbdtex, b.p, b.n) == 0 && ps_recognise(&vg_plugin_zbdarc, b.p, b.n) == 0);
    free(x); free(b.p);
}

int main(void)
{
    CHECK(vg_plugin_zbdarc.decode == NULL && vg_plugin_zbdtex.decode == NULL && vg_plugin_zbdgw.decode == NULL);
    test_arc();
    test_tex();
    test_gw();
    return PTEST_DONE();
}
