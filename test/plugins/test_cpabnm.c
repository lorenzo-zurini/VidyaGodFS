/* test_cpabnm.c - the CPABNM plugin (src/plugins/cpabnm.c): Ubisoft CPA's .bnm sound banks. A bank made here (two
 * events, sounds of the three regions, one streamed elsewhere, names met twice, a nameless one) lists its sounds at
 * their bytes; a header out of place, regions out of order or past the file: not recognised; bytes flipped and cut: list
 * refuses or lists ranges inside the bank, never crashes. Extra arguments are real banks (their sounds are listed). */
#include "ppc.h"

/* a bank: two events; sounds "Pal.WAV" (PCM, region 0), "Pal.WAV" again, "A_ES190.apm" (region 1), "far.apm" (an
 * external stream: not here), "Bnk_22.bnm" twice (region 2, at their offsets from the file's start), a nameless one */
enum { NEV = 2, NRES = 7, R0 = 1000 + 600, R1 = 700, R2 = 900 + 500 };
#define ROFF (44 + 32 * NEV)
#define DS (ROFF + 92 * NRES)

static ptest_buf bank(void)
{
    ptest_buf b = { 0 };
    const uint32_t e0 = DS + R0, e1 = e0 + R1, e2 = e1 + R2;
    w32(&b, 0); w32(&b, 44); w32(&b, NEV); w32(&b, ROFF); w32(&b, NRES);
    for (int i = 0; i < 3; ++i) w32(&b, DS);
    w32(&b, e0); w32(&b, e1); w32(&b, e2);
    for (uint32_t i = 0; i < 32 * NEV; ++i) w8(&b, (unsigned)(i * 7));
    const struct { uint32_t off, n; const char *name; } R[NRES] = {
        { 0, 1000, "Pal.WAV" }, { 1000, 600, "Pal.WAV" }, { 0, 700, "A_ES190.apm" }, { 344508, 9000, "far.apm" },
        { e1, 900, "Bnk_22.bnm" }, { e1 + 900, 500, "Bnk_22.bnm" }, { 0, 50, "" } };
    for (uint32_t i = 0; i < NRES; ++i) {
        size_t at = b.n;
        for (int k = 0; k < 92; ++k) w8(&b, 0);
        p32(b.p + at, 0xB90004u + i); p32(b.p + at + 4, 1);
        p32(b.p + at + 0x0C, R[i].n); p32(b.p + at + 0x10, R[i].off);
        memcpy(b.p + at + 0x48, R[i].name, strlen(R[i].name));
    }
    for (uint32_t i = 0; i < R0 + R1 + R2; ++i) w8(&b, (unsigned)(rnd() & 0xFF));
    return b;
}

static void case_made(void)
{
    ptest_buf b = bank();
    ptest_mem m;
    vg_reader r = ptest_reader(&m, b.p, b.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(b.p, b.n, &l, err) == VG_OK && l.n == 5);
    const uint32_t e0 = DS + R0, e1 = e0 + R1;
    const lmember *x = find_member(&l, "Pal.WAV"), *y = find_member(&l, "Pal.WAV~2"), *z = find_member(&l, "A_ES190.apm"),
                  *u = find_member(&l, "Bnk_22.bnm"), *v = find_member(&l, "Bnk_22.bnm~2");
    CHECK(x && x->where == VG_IN_CONTAINER && x->at == DS && x->size == 1000);
    CHECK(y && y->at == DS + 1000 && y->size == 600);
    CHECK(z && z->at == e0 && z->size == 700);
    CHECK(u && u->at == e1 && u->size == 900 && v && v->at == e1 + 900 && v->size == 500);
    CHECK(!find_member(&l, "far.apm"));
    free_listing(&l);
    /* damaged headers */
    p32(b.p + 4, 48); CHECK(!P->recognise(&r)); p32(b.p + 4, 44);
    p32(b.p + 12, 44 + 32); CHECK(!P->recognise(&r)); p32(b.p + 12, ROFF);
    p32(b.p + 40, (uint32_t)b.n + 1); CHECK(!P->recognise(&r)); p32(b.p + 40, (uint32_t)b.n);
    p32(b.p + 36, e0 - 1); CHECK(!P->recognise(&r)); p32(b.p + 36, e1);
    p32(b.p + 20, 44); CHECK(!P->recognise(&r)); p32(b.p + 20, DS);
    CHECK(P->recognise(&r));
    /* a sound past its region: not listed */
    p32(b.p + ROFF + 92 + 0x0C, 601);
    CHECK(do_list(b.p, b.n, &l, err) == VG_OK && l.n == 4);
    free_listing(&l);
    p32(b.p + ROFF + 92 + 0x0C, 600);
    for (int k = 0; k < 300; ++k) {
        unsigned char *g = malloc(b.n);
        memcpy(g, b.p, b.n);
        size_t n = b.n;
        if (k % 2) g[rnd() % n] ^= (unsigned char)(1 + rnd() % 255); else n = (size_t)(rnd() % n);
        if (do_list(g, n, &l, err) == VG_OK)
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].at + l.m[i].size <= n);
        free_listing(&l);
        free(g);
    }
    free(b.p);
}

static uint64_t listed;
static int show(void *user, const vg_member *mm) { (void)user; listed += mm->size; return VG_OK; }

int main(int argc, char **argv)
{
    P = vg_plugin_find("CPABNM", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(!P->decode && P->list);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *f = ptest_slurp(argv[i], &n);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, f, n);
        char err[256] = "";
        int ok = f && P->recognise(&r);
        CHECK(ok);
        listed = 0;
        if (ok) CHECK(P->list(&r, show, NULL, err, sizeof err) == VG_OK);
        fprintf(stderr, "  %s: %zu bytes, sounds %llu bytes\n", argv[i], n, (unsigned long long)listed);
        free(f);
    }
    if (argc > 1) return PTEST_DONE();
    fprintf(stderr, "CPA sound banks\n");
    case_made();
    return PTEST_DONE();
}
