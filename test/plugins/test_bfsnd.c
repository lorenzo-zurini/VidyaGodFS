/* test_bfsnd.c - the BFSND plugin (src/plugins/bfsnd.c): Bullfrog's sound banks (Dungeon Keeper's SOUND.DAT).
 *
 * A synthetic bank as SOUND.DAT: three RIFF files word-aligned (a padding byte after the odd one), a directory of
 * 32-byte entries (a blank first, one sound named twice), the table (18 bytes, two unused slots of FF, the bank's slot,
 * cut to 13.5 records) and its place in the last 4 bytes. Every sound by its name and range (the twice-named one under
 * both names). Not recognised: a table place past the file, a sound that is not RIFF, a sound past its directory, two
 * sounds overlapping, a directory not a whole number of entries, a bank with no named sound. Random damage never
 * crashes it. Extra arguments: real banks (each must list). */
#include "psimple.h"

extern const vg_plugin vg_plugin_bfsnd;
static const vg_plugin *P = &vg_plugin_bfsnd;

static uint32_t AT[3], LEN[3], DIR, TAB;

static ptest_buf make(void)
{
    ptest_buf b = { 0 };
    const uint32_t body[3] = { 101, 40, 300 };
    for (int i = 0; i < 3; ++i) {
        AT[i] = (uint32_t)b.n; LEN[i] = 12 + body[i];
        b_put(&b, "RIFF", 4); b_u32(&b, 4 + body[i]); b_put(&b, "WAVE", 4);
        for (uint32_t k = 0; k < body[i]; ++k) b_u8(&b, (unsigned)(k * (i + 2)));
        if (b.n & 1) b_u8(&b, 0);
    }
    DIR = (uint32_t)b.n;
    const char *nm[4] = { "foot1a.wav", "swipe2.wav", "swipe2.wav", "IGAME000.WAV" };
    const int which[4] = { 0, 1, 1, 2 };
    b_zeros(&b, 26); b_u32(&b, DIR); b_zeros(&b, 2);                    /* the blank first entry */
    for (int i = 0; i < 4; ++i) { b_name(&b, nm[i], 18); b_u32(&b, AT[which[i]]); b_u32(&b, 0); b_u32(&b, LEN[which[i]]); b_u16(&b, 0x22); }
    TAB = (uint32_t)b.n;
    b_u32(&b, 0); b_u32(&b, 1); b_zeros(&b, 10);
    for (int k = 0; k < 32; ++k) b_u8(&b, 0xFF);
    b_u32(&b, DIR); b_u32(&b, 0); b_u32(&b, 5 * 32); b_u32(&b, DIR);
    for (int k = 0; k < 216 - 48; ++k) b_u8(&b, 0xFF);
    b_u32(&b, TAB);
    return b;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            listing l;
            char err[256] = "";
            int ok = a && ps_recognise(P, a, n) == 1 && ps_list(P, a, n, &l, err) == VG_OK;
            CHECK(ok);
            fprintf(stderr, "  %s: %zu sounds %s\n", argv[i], ok ? l.n : 0, ok ? "" : err);
            if (ok) ps_free_listing(&l);
            free(a);
        }
        return PTEST_DONE();
    }
    CHECK(P->decode == NULL && P->nsides == 0);
    ptest_buf a = make();
    char err[256] = "";
    listing l;
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 4 && l.order_ok);
    const lmember *m;
    CHECK((m = ps_find(&l, "foot1a.wav")) && m->at == AT[0] && m->size == LEN[0] && m->where == VG_IN_CONTAINER);
    CHECK((m = ps_find(&l, "swipe2.wav")) && m->at == AT[1] && m->size == LEN[1]);
    CHECK((m = ps_find(&l, "swipe2.wav~2")) && m->at == AT[1] && m->size == LEN[1]);
    CHECK((m = ps_find(&l, "IGAME000.WAV")) && m->at == AT[2] && m->size == LEN[2]);
    ps_free_listing(&l);
    unsigned char *x = malloc(a.n);
    const uint32_t e1 = DIR + 32, rec = TAB + 18 + 32;
    memcpy(x, a.p, a.n); p32(x + a.n - 4, (uint32_t)a.n);          CHECK(ps_recognise(P, x, a.n) == 0);
    memcpy(x, a.p, a.n); x[AT[2]] = 'r';                            CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "RIFF")); ps_free_listing(&l);
    memcpy(x, a.p, a.n); p32(x + e1 + 3 * 32 + 26, LEN[2] + 30);    CHECK(ps_recognise(P, x, a.n) == 0);   /* past the directory */
    memcpy(x, a.p, a.n); p32(x + e1 + 18, AT[1] - 2); p32(x + e1 + 26, LEN[0]);  /* (foot1a moved into nothing RIFF) */
    CHECK(ps_recognise(P, x, a.n) == 0);
    memcpy(x, a.p, a.n); p32(x + e1 + 32 + 26, LEN[1] + 2);         CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "overlap")); ps_free_listing(&l);
    memcpy(x, a.p, a.n); p32(x + rec + 8, 5 * 32 - 4);              CHECK(ps_recognise(P, x, a.n) == 0);
    memcpy(x, a.p, a.n); for (int i = 0; i < 4; ++i) x[e1 + 32 * i] = 0;  CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR && strstr(err, "no sounds")); ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 3000);
    free(x); free(a.p);
    return PTEST_DONE();
}
