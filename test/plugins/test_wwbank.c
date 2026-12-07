/* test_wwbank.c - the WWBANK plugin, version 1: Wwise banks as Wwise 2012 (bank version 62, BioShock Infinite's) lays
 * them out: BKHD, DIDX, DATA (sounds 16-byte aligned, one of no bytes, two entries over one sound), HIRC, STID; a bank of
 * no sounds (BKHD and HIRC only): members by ID, round trips bit for bit, no sound's bytes in the record; hostile banks
 * (a sound outside DATA, a chunk past the end, a DIDX without DATA, two DATA chunks) refused without a crash.
 *
 * Extra arguments are real banks to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"

static void w32(ptest_buf *b, uint64_t v) { unsigned char c[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) }; ptest_buf_write(b, c, 4); }
static void p32(ptest_buf *b, size_t at, uint64_t v) { for (int i = 0; i < 4; ++i) b->p[at + (size_t)i] = (unsigned char)(v >> (8 * i)); }
static void junk(ptest_buf *b, size_t n, unsigned seed) { for (size_t i = 0; i < n; ++i) { unsigned char c = (unsigned char)(0x11 + seed * 7 + i * 13); ptest_buf_write(b, &c, 1); } }

typedef struct snd { uint32_t id; const unsigned char *d; size_t n; int same_as_prev; } snd;

static ptest_buf make_bank(const snd *s, int n, int with_sounds)
{
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "BKHD", 4); w32(&b, 20); w32(&b, 62); w32(&b, 0x2F0E9D1B); junk(&b, 12, 1);
    if (with_sounds) {
        ptest_buf_write(&b, "DIDX", 4); w32(&b, 12 * (uint64_t)n);
        size_t ix = b.n;
        for (int i = 0; i < 3 * n; ++i) w32(&b, 0);
        ptest_buf_write(&b, "DATA", 4);
        size_t szat = b.n; w32(&b, 0);
        size_t data = b.n, last = 0;
        for (int i = 0; i < n; ++i) {
            if (s[i].same_as_prev) { p32(&b, ix + 12 * (size_t)i, s[i].id); p32(&b, ix + 12 * (size_t)i + 4, last); p32(&b, ix + 12 * (size_t)i + 8, s[i].n); continue; }
            while ((b.n - data) % 16) { unsigned char z = 0; ptest_buf_write(&b, &z, 1); }
            last = b.n - data;
            p32(&b, ix + 12 * (size_t)i, s[i].id); p32(&b, ix + 12 * (size_t)i + 4, last); p32(&b, ix + 12 * (size_t)i + 8, s[i].n);
            ptest_buf_write(&b, s[i].d, s[i].n);
        }
        p32(&b, szat, b.n - data);
    }
    ptest_buf_write(&b, "HIRC", 4); w32(&b, 33); junk(&b, 33, 2);
    ptest_buf_write(&b, "STID", 4); w32(&b, 21); junk(&b, 21, 3);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0xABCDEFull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WWBANK", 1);
    PMAGIC = "VGWWBK1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a = sample(30001, 1), *b2 = sample(77777, 2);
    const snd S[] = { { 117440512u, a, 30001, 0 }, { 42, b2, 77777, 0 }, { 43, b2, 77777, 1 }, { 7, a, 0, 0 } };
    ptest_buf c, r;
    listing l;
    char err[256];
    ptest_buf x = make_bank(S, 4, 1);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
    CHECK(round_trip("bank", x.p, x.n, NULL, &c, &r, 150));
    CHECK(member_is(&l, &c, "117440512.wem", a, 30001));
    CHECK(member_is(&l, &c, "42.wem", b2, 77777) && member_is(&l, &c, "43.wem", b2, 77777));
    CHECK(member_is(&l, &c, "7.wem", a, 0));
    CHECK(c.n == 30001 + 77777 && rec_stats(&r).stored == 2 && r.n < 500);
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 200);
    free_listing(&l); free(c.p); free(r.p);
    {   /* a bank of no sounds: no members, the bank the record's */
        ptest_buf y = make_bank(NULL, 0, 0);
        CHECK(do_list(y.p, y.n, NULL, &l, err) == VG_OK && l.n == 0);
        CHECK(round_trip("no sounds", y.p, y.n, NULL, &c, &r, 20));
        free_listing(&l); free(c.p); free(r.p); free(y.p);
    }
    {   /* hostile */
        ptest_buf y = { 0 };
        ptest_buf_write(&y, x.p, x.n);
        size_t ix = 8 + 20 + 8;                      /* the DIDX's entries */
        p32(&y, ix + 12 + 8, 999999);                /* a sound past DATA's end */
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "outside DATA"));
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        p32(&y, ix + 4, 0xFFFFFFF0u);                /* an offset past it */
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        p32(&y, 8 + 20 + 4, 12 * 4 + 100000000u);    /* the DIDX past the end */
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "past the end"));
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        memcpy(y.p + 8 + 20 + 8 + 48, "XATA", 4);    /* a DIDX without DATA */
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "without DATA"));
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        size_t hirc = x.n - (8 + 21) - (8 + 33);
        memcpy(y.p + hirc, "DATA", 4);               /* two DATA chunks */
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "two DATA"));
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        y.p[0] = 'X';
        rr = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&rr));
        free(y.p);
    }
    free(x.p); free(a); free(b2);
    real_files(argc, argv);
    return PTEST_DONE();
}
