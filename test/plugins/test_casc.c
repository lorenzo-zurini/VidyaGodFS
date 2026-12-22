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

extern const vg_plugin vg_plugin_casc, vg_plugin_casc2;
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

/* ---- version 2: names from TVFS ---------------------------------------------------------------------------------- */

/* an entry whose key's first 9 bytes (as the tables spell them) are k9, its one 'Z' chunk of d[0, n) */
static void entry9(ptest_buf *f, const unsigned char k9[9], const unsigned char *d, size_t n)
{
    const size_t start = f->n;
    unsigned char key[16] = { 0 };
    for (int i = 0; i < 9; ++i) key[15 - i] = k9[i];
    b_put(f, key, 16);
    b_u32(f, 0); b_u16(f, 0); b_u32(f, 1); b_u32(f, 2);
    uLongf zn = compressBound((uLong)n);
    unsigned char *z = malloc(zn + 1);
    z[0] = 'Z';
    compress2(z + 1, &zn, d, (uLong)n, 6);
    b_put(f, "BLTE", 4);
    be32b(f, 12 + 24); b_u8(f, 0x0F); b_u8(f, 0); b_u8(f, 0); b_u8(f, 1);
    be32b(f, (uint32_t)zn + 1); be32b(f, (uint32_t)n); b_zeros(f, 16);
    b_put(f, z, zn + 1);
    free(z);
    p32le(f->p + start + 16, (uint32_t)(f->n - start));
}

static void segheads(ptest_buf *f) { for (int i = 0; i < 16; ++i) { b_zeros(f, 16); b_u32(f, 30); b_u16(f, 1); b_u32(f, 0); b_u32(f, 0); } }

/* a TVFS file: its path table bytes, and its files' keys (one span each: VFS entry i names CFT entry i) */
static ptest_buf tvfs(const unsigned char *pt, size_t ptn, const unsigned char (*keys)[9], int nk)
{
    ptest_buf vfs = { 0 }, cft = { 0 }, t = { 0 };
    for (int i = 0; i < nk; ++i) {   /* (CFT under 256 bytes: offsets of 1 byte) */
        b_u8(&vfs, 1); be32b(&vfs, 0); be32b(&vfs, 100); b_u8(&vfs, (unsigned)(17 * i));
        b_put(&cft, keys[i], 9); be32b(&cft, 120); be32b(&cft, 100);
    }
    b_put(&t, "TVFS", 4); b_u8(&t, 1); b_u8(&t, 38); b_u8(&t, 9); b_u8(&t, 9); be32b(&t, 0);
    be32b(&t, 38); be32b(&t, (uint32_t)ptn);
    be32b(&t, (uint32_t)(38 + ptn)); be32b(&t, (uint32_t)vfs.n);
    be32b(&t, (uint32_t)(38 + ptn + vfs.n)); be32b(&t, (uint32_t)cft.n);
    b_u8(&t, 0); b_u8(&t, 4);
    b_put(&t, pt, ptn); b_put(&t, vfs.p, vfs.n); b_put(&t, cft.p, cft.n);
    free(vfs.p); free(cft.p);
    return t;
}

static void frag(ptest_buf *b, const char *s) { b_u8(b, (unsigned)strlen(s)); b_put(b, s, strlen(s)); }
static void node(ptest_buf *b, uint32_t v) { b_u8(b, 0xFF); be32b(b, v); }

static void hex9(const unsigned char k[9], char *out) { static const char hx[] = "0123456789abcdef"; for (int i = 0; i < 9; ++i) { out[2 * i] = hx[k[i] >> 4]; out[2 * i + 1] = hx[k[i] & 15]; } out[18] = 0; }

static void version2(const unsigned char *t)
{
    const vg_plugin *P2 = &vg_plugin_casc2;
    static const unsigned char K1[9] = { 0x11, 1, 2, 3, 4, 5, 6, 7, 8 }, K2[9] = { 0x22, 1, 2, 3, 4, 5, 6, 7, 8 },
                               K3[9] = { 0x33, 1, 2, 3, 4, 5, 6, 7, 8 }, KS[9] = { 0x5A, 9, 9, 9, 9, 9, 9, 9, 9 },
                               KR[9] = { 0x7E, 9, 9, 9, 9, 9, 9, 9, 9 }, KO[9] = { 0x44, 1, 1, 1, 1, 1, 1, 1, 1 };
    /* the mounted TVFS: units/human/footman.mdx (K1: a folder "units/", then two fragments), a.txt and b.txt (both K2),
     * and "other/" mounting a TVFS that is not the build's (KO: no TVFS of it is known: a plain file) */
    ptest_buf pt = { 0 }, kids = { 0 };
    frag(&kids, "human"); frag(&kids, "footman.mdx"); node(&kids, 0);
    frag(&pt, "units"); b_u8(&pt, 0); node(&pt, 0x80000000u | (uint32_t)(kids.n + 4)); b_put(&pt, kids.p, kids.n);
    frag(&pt, "a.txt"); node(&pt, 10);
    frag(&pt, "b.txt"); node(&pt, 10);
    frag(&pt, "o.bin"); node(&pt, 20);
    const unsigned char ks[3][9] = { { 0x11, 1, 2, 3, 4, 5, 6, 7, 8 }, { 0x22, 1, 2, 3, 4, 5, 6, 7, 8 }, { 0x44, 1, 1, 1, 1, 1, 1, 1, 1 } };
    ptest_buf sub = tvfs(pt.p, pt.n, ks, 3);
    /* the root: war3.mpq mounting the TVFS above */
    ptest_buf rpt = { 0 };
    frag(&rpt, "war3.mpq"); node(&rpt, 0);
    const unsigned char rk[1][9] = { { 0x5A, 9, 9, 9, 9, 9, 9, 9, 9 } };
    ptest_buf root = tvfs(rpt.p, rpt.n, rk, 1);
    /* data.000: K1, K2, K3 (no name); data.001: the two TVFS files and KO */
    ptest_buf d0 = { 0 }, d1 = { 0 };
    segheads(&d0); entry9(&d0, K1, t, 3000); entry9(&d0, K2, t + 100, 700); entry9(&d0, K3, t + 7, 900);
    segheads(&d1); entry9(&d1, KS, sub.p, sub.n); entry9(&d1, KR, root.p, root.n); entry9(&d1, KO, t + 50, 222);
    char cfg[512], h1[19], h2[19];
    hex9(KR, h1); hex9(KS, h2);
    snprintf(cfg, sizeof cfg, "# Build Configuration\n\nroot = 00\nvfs-root = 0123456789abcdef0123456789abcdef %s00112233445566\nvfs-root-size = 1 2\nvfs-1 = 0123456789abcdef0123456789abcdef %s00112233445566\n", h1, h2);
    ptest_mem cm, m0, m1, cfm;
    vg_reader sides[3] = { ptest_reader(&cfm, cfg, strlen(cfg)), ptest_reader(&m0, d0.p, d0.n), ptest_reader(&m1, d1.p, d1.n) };
    vg_reader c = ptest_reader(&cm, d0.p, d0.n);
    listing l;
    char err[256] = "";
    memset(&l, 0, sizeof l);
    l.order_ok = l.parents_ok = 1;
    CHECK(P2->list_sides(&c, sides, ps_collect, &l, err, sizeof err) == VG_OK);
    if (*err) fprintf(stderr, "  version 2: %s\n", err);
    CHECK(l.order_ok && l.parents_ok);
    ptest_buf co = { 0 }, rec = { 0 };
    vg_writer cw = ptest_writer(&co), rw = ptest_writer(&rec);
    CHECK(P2->decode_sides(&c, sides, &cw, &rw, err, sizeof err) == VG_OK);
    CHECK(ps_member_is(&l, "war3.mpq/units/human/footman.mdx", co.p, t, 3000));
    CHECK(ps_member_is(&l, "war3.mpq/a.txt", co.p, t + 100, 700));
    CHECK(ps_member_is(&l, "war3.mpq/b.txt", co.p, t + 100, 700));
    CHECK(ps_find(&l, "_keys/330102030405060708000000000000") == NULL);   /* (32 digits: see below) */
    CHECK(ps_member_is(&l, "_keys/33010203040506070800000000000000", co.p, t + 7, 900));
    CHECK(l.n == 4 + 4);   /* the files above, and the folders _keys, war3.mpq, war3.mpq/units, war3.mpq/units/human */
    /* made again bit for bit; version 1's record is not version 2's */
    ptest_mem crm, rrm;
    vg_reader cr = ptest_reader(&crm, co.p, co.n), rr = ptest_reader(&rrm, rec.p, rec.n);
    CHECK(P2->encoded_size_sides(&cr, &rr, sides, err, sizeof err) == d0.n);
    void *e = P2->encoder_open_sides(&cr, &rr, sides, err, sizeof err);
    unsigned char *o = malloc(d0.n);
    CHECK(e && P2->encode(e, 0, o, d0.n, err, sizeof err) == VG_OK && memcmp(o, d0.p, d0.n) == 0);
    if (e) P2->encoder_close(e);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    /* the other data file lists under its keys and names too: the TVFS files are _keys, KO is a plain file */
    listing l1;
    memset(&l1, 0, sizeof l1);
    vg_reader c1 = ptest_reader(&cm, d1.p, d1.n);
    CHECK(P2->list_sides(&c1, sides, ps_collect, &l1, err, sizeof err) == VG_OK);
    CHECK(ps_find(&l1, "war3.mpq/o.bin") != NULL && ps_find(&l1, "_keys/7e09090909090909090000000000000000") == NULL);
    char rkn[64], skn[64];
    snprintf(rkn, sizeof rkn, "_keys/%s00000000000000", h1);
    snprintf(skn, sizeof skn, "_keys/%s00000000000000", h2);
    CHECK(ps_find(&l1, rkn) != NULL && ps_find(&l1, skn) != NULL);
    ps_free_listing(&l1);
    /* refused: a configuration without a vfs-root; data files without the root's TVFS */
    ptest_mem badm;   /* (its own: sides[0] keeps reading cfm) */
    vg_reader bad[3] = { ptest_reader(&badm, "root = 00\n", 10), sides[1], sides[2] };
    memset(&l1, 0, sizeof l1);
    CHECK(P2->list_sides(&c, bad, ps_collect, &l1, err, sizeof err) != VG_OK);
    ps_free_listing(&l1);
    vg_reader bad2[3] = { sides[0], sides[1], sides[1] };
    memset(&l1, 0, sizeof l1);
    CHECK(P2->list_sides(&c, bad2, ps_collect, &l1, err, sizeof err) != VG_OK);
    ps_free_listing(&l1);
    /* damaged TVFS files and configurations: refused or listed, never a crash */
    for (int k = 0; k < 400; ++k) {
        unsigned char *x = malloc(d1.n);
        memcpy(x, d1.p, d1.n);
        x[30 * 16 + (size_t)(ps_rnd() % (d1.n - 30 * 16))] ^= (unsigned char)(1u << (ps_rnd() % 8));
        ptest_mem xm;
        vg_reader xs[3] = { sides[0], sides[1], ptest_reader(&xm, x, d1.n) };
        memset(&l1, 0, sizeof l1);
        (void)P2->list_sides(&c, xs, ps_collect, &l1, err, sizeof err);
        ps_free_listing(&l1);
        free(x);
    }
    fprintf(stderr, "  version 2: %zu members, record %zu\n", l.n, rec.n);
    free(o);
    ps_free_listing(&l);
    free(co.p); free(rec.p); free(pt.p); free(kids.p); free(sub.p); free(rpt.p); free(root.p); free(d0.p); free(d1.p);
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
    version2(t);
    for (int i = 1; i < argc; ++i) real(argv[i]);
    free(t); free(rnd);
    return PTEST_DONE();
}
