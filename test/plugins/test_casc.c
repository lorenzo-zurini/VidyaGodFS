/* test_casc.c - the CASC plugin: data files made here (the 16 header-only segment entries, a BLTE entry of one 'N'
 * chunk without a chunk table, one of 'N' and 'Z' chunks (zlib at levels 6 and 9) with its table, an 'E' entry (kept
 * whole, unlisted), one whose 'Z' chunk inflates to less than its table says (unlisted), free space of zeros (a stored piece of zeros, nothing in the record) and of other bytes (a gap), an
 * entry found again after it): the members are the listed entries' decoded files by encoding key, every file is made
 * again bit for bit; damaged files and records never crash.
 *
 * Extra arguments are real data.NNN files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_casc;
static const vg_plugin *P = &vg_plugin_casc;
int vg_casc_stats(const vg_reader *c, uint64_t out[12], char *err, size_t errlen);

static void be32b(ptest_buf *b, uint32_t v) { b_u8(b, v >> 24); b_u8(b, (v >> 16) & 255); b_u8(b, (v >> 8) & 255); b_u8(b, v & 255); }
static void p32le(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

typedef struct chunk { char mode; const unsigned char *d; size_t n; int level; int lie; int shorter; } chunk;

/* an entry of key byte k: its header, then BLTE (table: 0 = one chunk, no table) */
static void entry(ptest_buf *f, unsigned k, const chunk *ch, int nch, int table)
{
    const size_t start = f->n;
    for (int i = 0; i < 16; ++i) b_u8(f, (k * 31 + (unsigned)i * 7) & 255);
    b_u32(f, 0);                 /* size: set below */
    b_u16(f, 0);
    b_u32(f, 0x11223344u + k); b_u32(f, 0x55667788u + k);
    ptest_buf body = { 0 }, tab = { 0 };
    for (int i = 0; i < nch; ++i) {
        ptest_buf one = { 0 };
        b_u8(&one, (unsigned char)ch[i].mode);
        if (ch[i].mode == 'Z') {
            uLongf zn = compressBound((uLong)ch[i].n);
            unsigned char *z = malloc(zn);
            compress2(z, &zn, ch[i].d, (uLong)ch[i].n, ch[i].level);
            b_put(&one, z, zn);
            free(z);
        } else b_put(&one, ch[i].d, ch[i].n);
        be32b(&tab, (uint32_t)(one.n - (size_t)ch[i].shorter)); be32b(&tab, (uint32_t)(ch[i].n + (size_t)ch[i].lie - (size_t)ch[i].shorter));
        for (int j = 0; j < 16; ++j) b_u8(&tab, (unsigned)(i * 13 + j));   /* (an MD5: kept as it is) */
        b_put(&body, one.p, one.n);
        free(one.p);
    }
    b_put(f, "BLTE", 4);
    if (table) {
        be32b(f, (uint32_t)(12 + tab.n));
        b_u8(f, 0x0F); b_u8(f, 0); b_u8(f, 0); b_u8(f, (unsigned)nch);
        b_put(f, tab.p, tab.n);
    } else be32b(f, 0);
    b_put(f, body.p, body.n);
    p32le(f->p + start + 16, (uint32_t)(f->n - start));
    free(body.p); free(tab.p);
}

static ptest_buf data_file(const unsigned char *t, const unsigned char *rnd)
{
    ptest_buf f = { 0 };
    for (int i = 0; i < 16; ++i) {   /* segment headers */
        b_zeros(&f, 7); b_u8(&f, 0xBC); b_u8(&f, 0x0C); b_u8(&f, 3); b_u8(&f, (unsigned)i); b_zeros(&f, 5);
        b_u32(&f, 30); b_u16(&f, 1); b_u32(&f, 0xABCD0000u + (unsigned)i); b_u32(&f, 0);
    }
    chunk a[1] = { { 'N', t, 700, 0, 0, 0 } };
    entry(&f, 1, a, 1, 0);
    chunk b[3] = { { 'Z', t, 20000, 6, 0, 0 }, { 'N', rnd, 3000, 0, 0, 0 }, { 'Z', t + 20000, 30000, 9, 0, 0 } };
    entry(&f, 2, b, 3, 1);
    chunk e[2] = { { 'Z', t, 5000, 6, 0, 0 }, { 'E', rnd, 900, 0, 0, 0 } };
    entry(&f, 3, e, 2, 1);
    b_zeros(&f, 9000);                                      /* free space: zeros */
    b_put(&f, rnd + 100, 333);                              /* free space: old bytes */
    b_zeros(&f, 100);                                       /* (a run too short to be a piece) */
    chunk d[1] = { { 'Z', t + 1000, 12000, 6, 0, 0 } };
    entry(&f, 4, d, 1, 1);
    chunk g[1] = { { 'Z', t, 4000, 6, 1, 0 } };                /* a table that says one byte more than the stream makes */
    entry(&f, 5, g, 1, 1);
    chunk h[1] = { { 'N', t, 600, 0, 0, 1 } };              /* a table whose sizes add up to one byte less than the entry */
    entry(&f, 6, h, 1, 1);
    b_zeros(&f, 5000);                                      /* zeros to the end */
    return f;
}

static void name_of(unsigned k, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 16; ++i) { const unsigned v = (k * 31 + (unsigned)(15 - i) * 7) & 255; out[2 * i] = hx[v >> 4]; out[2 * i + 1] = hx[v & 15]; }
    out[32] = 0;
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 30)) {
        uint64_t st[12];
        char err[256];
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, a, n);
        CHECK(vg_casc_stats(&rr, st, err, sizeof err) == VG_OK);
        fprintf(stderr, "  %s: %zu bytes, %llu entries (%llu listed, %llu not), content %zu, record %zu\n", path, n,
                (unsigned long long)st[0], (unsigned long long)st[1], (unsigned long long)st[2], c.n, r.n);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    unsigned char *t = ps_bytes(60000, 0), *rnd = ps_bytes(5000, 1);
    ptest_buf f = data_file(t, rnd), c, r;
    CHECK(ps_recognise(P, f.p, f.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK);
    CHECK(l.n == 3);   /* entries 1, 2 and 4 (3: encrypted; 5: a chunk that does not inflate to its stated size) */
    if (ps_round_trip(P, "a data file", f.p, f.n, &c, &r, 100)) {
        char nm[33];
        name_of(1, nm);
        CHECK(ps_member_is(&l, nm, c.p, t, 700));
        name_of(2, nm);
        unsigned char *want = malloc(53000);
        memcpy(want, t, 20000); memcpy(want + 20000, rnd, 3000); memcpy(want + 23000, t + 20000, 30000);
        CHECK(ps_member_is(&l, nm, c.p, want, 53000));
        free(want);
        name_of(3, nm);
        CHECK(ps_find(&l, nm) == NULL);   /* encrypted: unlisted */
        name_of(4, nm);
        CHECK(ps_member_is(&l, nm, c.p, t + 1000, 12000));
        /* the zeros are content (9000 and 5000), not record: the record is far below the free space */
        CHECK(c.n == 700 + 53000 + 12000 + 9000 + 5000);
        uint64_t st[12];
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, f.p, f.n);
        CHECK(vg_casc_stats(&rr, st, err, sizeof err) == VG_OK);
        name_of(5, nm);
        CHECK(ps_find(&l, nm) == NULL);
        name_of(6, nm);
        CHECK(ps_find(&l, nm) == NULL);   /* (not an entry: its bytes are free space) */
        CHECK(st[0] == 16 + 5 && st[1] == 3 && st[2] == 2 && st[3] == 16 && st[4] == 2 && st[5] == 14000 && st[11] == 1);
        fprintf(stderr, "  a data file: %zu bytes, content %zu, record %zu\n", f.n, c.n, r.n);
        ps_hostile_record(P, &c, &r, f.n, r.n, 300);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f.p, f.n, 1200, 300);
    /* not CASC: a first header whose size runs past the file */
    f.p[16] = 0xFF; f.p[17] = 0xFF; f.p[18] = 0xFF;
    CHECK(ps_recognise(P, f.p, f.n) == 0);
    free(f.p);
    for (int i = 1; i < argc; ++i) real(argv[i]);
    free(t); free(rnd);
    return PTEST_DONE();
}
