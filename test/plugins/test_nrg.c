/* test_nrg.c - the NRG plugin, version 1: Nero images made here (NER5 with a DAOX table of a Mode 1 track and an audio
 * track with a pregap; NERO with DAOI; NER5 with a track-at-once ETN2 table; NERO with ETNF; two sessions) list each
 * track from its index 0 to its end as a range of the image. Damaged chains and tables are refused, random damage never
 * crashes.
 *
 * Extra arguments are real images to list (read whole: small ones only). */
#include "psimple.h"

static const vg_plugin *P;

static void be(ptest_buf *b, uint64_t v, int n) { for (int i = n - 1; i >= 0; --i) b_u8(b, (unsigned)(v >> (8 * i)) & 255); }

typedef struct tspec { uint32_t size, mode, pregap, sectors; } tspec;

/* sectors of the tracks, then the chain, then the footer; old: NERO / DAOI or ETNF; tao: ETN instead of DAO;
 * sessions: one DAO chunk per track */
static ptest_buf make_nrg(const tspec *t, int nt, int old, int tao, int sessions, uint64_t *at)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < nt; ++i) {
        at[i] = b.n;
        for (uint32_t s = 0; s < (t[i].pregap + t[i].sectors) * t[i].size; ++s) b_u8(&b, (unsigned)(s * 7 + i * 3) & 255);
    }
    const uint64_t chain = b.n;
    const int w = old ? 4 : 8;
    b_put(&b, "CUEX", 4); be(&b, 16, 4); b_zeros(&b, 16);
    if (tao) {
        b_put(&b, old ? "ETNF" : "ETN2", 4); be(&b, (uint64_t)nt * (2 * w + 12), 4);
        for (int i = 0; i < nt; ++i) { be(&b, at[i], w); be(&b, (uint64_t)(t[i].pregap + t[i].sectors) * t[i].size, w); be(&b, t[i].mode >> 8, 4); be(&b, 0, 4); be(&b, 0, 4); }
    } else {
        for (int s = 0; s < (sessions ? nt : 1); ++s) {
            const int first = sessions ? s : 0, last = sessions ? s : nt - 1, n = last - first + 1;
            b_put(&b, old ? "DAOI" : "DAOX", 4); be(&b, 22 + (uint64_t)n * (18 + 3 * w), 4);
            be(&b, 22 + (uint64_t)n * (18 + 3 * w), 4); b_zeros(&b, 14); b_u8(&b, 0); b_u8(&b, 0);
            b_u8(&b, (unsigned)first + 1); b_u8(&b, (unsigned)last + 1);
            for (int i = first; i <= last; ++i) {
                b_zeros(&b, 12); be(&b, t[i].size, 2); be(&b, t[i].mode, 2); b_zeros(&b, 2);
                be(&b, at[i], w); be(&b, at[i] + (uint64_t)t[i].pregap * t[i].size, w); be(&b, at[i] + (uint64_t)(t[i].pregap + t[i].sectors) * t[i].size, w);
            }
        }
    }
    b_put(&b, "SINF", 4); be(&b, 4, 4); be(&b, 1, 4);
    b_put(&b, "END!", 4); be(&b, 0, 4);
    if (old) { b_put(&b, "NERO", 4); be(&b, chain, 4); }
    else { b_put(&b, "NER5", 4); be(&b, chain, 8); }
    return b;
}

static const tspec DISC[2] = { { 2048, 0x0000, 0, 30 }, { 2352, 0x0700, 150 / 15, 12 } };

static void one(const char *label, int old, int tao, int sessions)
{
    uint64_t at[4];
    ptest_buf b = make_nrg(DISC, 2, old, tao, sessions, at);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK);
    if (err[0]) fprintf(stderr, "  %s: %s\n", label, err);
    const lmember *m = ps_find(&l, tao ? "Track 01.iso" : "Track 01.iso");
    CHECK(m && m->at == at[0] && m->size == 30u * 2048 && m->where == VG_IN_CONTAINER);
    m = ps_find(&l, "Track 02.bin");
    CHECK(m && m->at == at[1] && m->size == (10u + 12u) * 2352);
    CHECK(l.n == 2 && l.order_ok);
    fprintf(stderr, "  %s: %zu tracks\n", label, l.n);
    ps_free_listing(&l);
    ps_hostile_container(P, b.p, b.n, b.n, 300);
    free(b.p);
}

static void damaged(void)
{
    uint64_t at[4];
    ptest_buf b = make_nrg(DISC, 2, 0, 0, 0, at);
    const size_t chain = (size_t)at[1] + 22u * 2352;
    listing l;
    char err[256] = "";
    struct { size_t at; int n; uint64_t v; const char *what; } bad[] = {
        { b.n - 8, 8, b.n, "a chain past the footer" },
        { chain + 4, 4, 0x7FFFFFFF, "a chunk past the footer" },
        { chain + 24 + 8 + 22 + 18 + 16, 8, 1u << 30, "a track past the sectors" },
        { chain + 24 + 8 + 22 + 18 + 8, 8, 1u << 20, "index 1 past the end" },
        { chain + 24 + 8 + 21, 1, 0, "last track before the first" },
        { b.n - 12 - 8, 4, 0x454e4421u ^ 1, "no END!" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        ptest_buf x = { 0 };
        b_put(&x, b.p, b.n);
        for (int k = 0; k < bad[i].n; ++k) x.p[bad[i].at + k] = (unsigned char)(bad[i].v >> (8 * (bad[i].n - 1 - k)));
        const int rc = ps_list(P, x.p, x.n, &l, err);
        CHECK(rc == VG_ERR || ps_recognise(P, x.p, x.n) == 0);
        if (rc != VG_ERR) fprintf(stderr, "  not refused: %s\n", bad[i].what);
        ps_free_listing(&l);
        free(x.p);
    }
    unsigned char junk[64] = "not a nero image at all";
    CHECK(ps_recognise(P, junk, sizeof junk) == 0);
    free(b.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NRG", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->decode == NULL && P->nsides == 0);
    one("NER5 + DAOX", 0, 0, 0);
    one("NERO + DAOI", 1, 0, 0);
    one("NER5 + ETN2", 0, 1, 0);
    one("NERO + ETNF", 1, 1, 0);
    one("NER5, two sessions", 0, 0, 1);
    damaged();
    for (int i = 1; i < argc; ++i) {
        size_t n = 0;
        unsigned char *a = ptest_slurp(argv[i], &n);
        listing l;
        char err[256] = "";
        CHECK(a && ps_list(P, a, n, &l, err) == VG_OK);
        fprintf(stderr, "  %s: %zu tracks %s\n", argv[i], l.n, err);
        ps_free_listing(&l);
        free(a);
    }
    return PTEST_DONE();
}
