/* test_nwnprem.c - NWNPREM version 1 (src/plugins/nwnprem.c), its Blowfish (src/plugins/blowfish.c) and ERF version 2
 * (src/plugins/biff.c). Blowfish: Schneier's published test vectors. NWNPREM: a synthetic premium module made as BioWare
 * made them, with MADE-UP CD keys (no real key anywhere in this file): a plain ERF "HAK V1.1" with Neverwinter Nights 1's
 * 16-byte resrefs whose reserved bytes 44 to 59 are the MD5 of a module .nwm, a 1024-byte .dat holding the 40 key bytes at
 * the offset its first byte gives (its last byte 40) encrypted under a CD key, and the ERF's bytes from 8 on encrypted
 * under those 40 bytes and the .nwm's MD5. Made again bit for bit through the three side inputs, the .dat unlocked by the
 * ini's second key line, read whole, in pieces and at random places; ERF 2 lists the decrypted ERF by its names where ERF
 * 1 does not. What it refuses: another module's .nwm, an ini without the key, a .dat whose last byte is not 40, a plain ERF,
 * a size not 8 + 8k, an encoder over another .nwm; hostile containers and records. */
#include "blowfish.h"
#include "md5.h"
#include "ppc.h"

static void bf_vectors(void)
{
    static const struct { const char *k, *p, *c; } V[] = {
        { "0000000000000000", "0000000000000000", "4EF997456198DD78" },
        { "FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "51866FD5B85ECB8A" },
        { "3000000000000000", "1000000000000001", "7D856F9A613063F2" },
        { "0123456789ABCDEF", "1111111111111111", "61F9C3802281B096" },
        { "FEDCBA9876543210", "0123456789ABCDEF", "0ACEAB0FC6A0A28D" },
    };
    for (size_t i = 0; i < sizeof V / sizeof V[0]; ++i) {
        unsigned char k[8], p[8], c[8];
        for (int j = 0; j < 8; ++j) {
            unsigned x;
            sscanf(V[i].k + 2 * j, "%2x", &x); k[j] = (unsigned char)x;
            sscanf(V[i].p + 2 * j, "%2x", &x); p[j] = (unsigned char)x;
            sscanf(V[i].c + 2 * j, "%2x", &x); c[j] = (unsigned char)x;
        }
        vg_blowfish b;
        vg_blowfish_init(&b, k, 8);
        unsigned char t[8];
        memcpy(t, p, 8);
        vg_blowfish_ecb_encrypt(&b, t, 8);
        CHECK(memcmp(t, c, 8) == 0);
        vg_blowfish_ecb_decrypt(&b, t, 8);
        CHECK(memcmp(t, p, 8) == 0);
    }
}

/* ---- the side inputs and the calls with them ---- */

static const unsigned char *SD[3];
static size_t SDN[3];

static void sides(vg_reader *s, ptest_mem *m)
{
    for (int i = 0; i < 3; ++i) s[i] = ptest_reader(&m[i], SD[i], SDN[i]);
}

static int nlist(const unsigned char *a, size_t n, listing *l, char *err)
{
    ptest_mem m, sm[3];
    vg_reader r = ptest_reader(&m, a, n), s[3];
    sides(s, sm);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list_sides(&r, s, collect, l, err, 256);
}

static int ndecode(const unsigned char *a, size_t n, ptest_buf *c, ptest_buf *rec, char *err)
{
    ptest_mem m, sm[3];
    vg_reader r = ptest_reader(&m, a, n), s[3];
    sides(s, sm);
    memset(c, 0, sizeof *c);
    memset(rec, 0, sizeof *rec);
    vg_writer cw = ptest_writer(c), rw = ptest_writer(rec);
    return P->decode_sides(&r, s, &cw, &rw, err, 256);
}

static void *nopen(const ptest_buf *c, const ptest_buf *rec, char *err, uint64_t *size)
{
    ptest_mem cm, rm, sm[3];
    static vg_reader cr, rr;   /* (the encoder keeps the readers: they outlive it here) */
    static ptest_mem kcm, krm;
    (void)cm; (void)rm;
    cr = ptest_reader(&kcm, c->p, c->n);
    rr = ptest_reader(&krm, rec->p, rec->n);
    vg_reader s[3];
    sides(s, sm);
    *size = P->encoded_size_sides(&cr, &rr, s, err, 256);
    return P->encoder_open_sides(&cr, &rr, s, err, 256);
}

/* decode, then encode whole, in odd pieces and at random places */
static int nround(const unsigned char *a, size_t n, ptest_buf *c, ptest_buf *rec, char *stats)
{
    char err[256] = "";
    if (ndecode(a, n, c, rec, err) != VG_OK) { CHECK(0); fprintf(stderr, "  decode: %s\n", err); return 0; }
    if (stats) strcpy(stats, err);
    uint64_t size;
    void *e = nopen(c, rec, err, &size);
    CHECK(e && size == n);
    if (!e) { fprintf(stderr, "  encoder_open: %s\n", err); return 0; }
    unsigned char *o = malloc(n);
    int ok = P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    CHECK(ok);
    memset(o, 0, n);
    for (size_t at = 0; at < n;) {
        size_t k = 1 + (size_t)(rnd() % 7000);
        if (k > n - at) k = n - at;
        if (P->encode(e, at, o + at, k, err, sizeof err) != VG_OK) { ok = 0; break; }
        at += k;
    }
    CHECK(ok && memcmp(o, a, n) == 0);
    for (int i = 0; i < 100 && ok; ++i) {
        uint64_t at = rnd() % n;
        size_t k = 1 + (size_t)(rnd() % 3000);
        if (k > n - at) k = (size_t)(n - at);
        ok = P->encode(e, at, o, k, err, sizeof err) == VG_OK && memcmp(o, a + at, k) == 0;
    }
    CHECK(ok);
    P->encoder_close(e);
    free(o);
    return ok;
}

/* ---- the module ---- */

/* a plain ERF "HAK V1.1" of nres resources, Neverwinter Nights 1's layout (16-byte resrefs), its bytes 44 to 59 check */
static ptest_buf make_erf(int nres, const unsigned char check[16], const char *magic)
{
    ptest_buf a = { 0 };
    const uint32_t loc = 160, locsz = 30, keys = loc + locsz, res = keys + 24 * (uint32_t)nres, data0 = res + 8 * (uint32_t)nres;
    wbytes(&a, magic, 8);
    w32(&a, 1); w32(&a, locsz); w32(&a, (uint32_t)nres); w32(&a, loc); w32(&a, keys); w32(&a, res);
    w32(&a, 105); w32(&a, 200); w32(&a, 0xFFFFFFFFu);
    wbytes(&a, check, 16);
    while (a.n < 160) w8(&a, 0);
    w32(&a, 0); w32(&a, locsz - 8);
    for (uint32_t i = 0; i < locsz - 8; ++i) w8(&a, 'a' + i % 26);
    uint32_t at = data0, sz[64];
    for (int i = 0; i < nres; ++i) {
        char rr[16] = { 0 };
        snprintf(rr, sizeof rr, "km_res%02d", i);
        wbytes(&a, rr, 16); w32(&a, (uint32_t)i); w16(&a, i % 2 ? 2014 : 2009); w16(&a, 0);
    }
    for (int i = 0; i < nres; ++i) { sz[i] = 100 + 37 * (uint32_t)i; w32(&a, at); w32(&a, sz[i]); at += sz[i]; }
    for (int i = 0; i < nres; ++i) for (uint32_t k = 0; k < sz[i]; ++k) w8(&a, (unsigned)rnd());
    while ((a.n - 8) % 8) w8(&a, 0);
    return a;
}

static void key56(const char *cdkey, unsigned char k[56])
{
    memset(k, 0, 56);
    size_t n = 0;
    for (const char *q = cdkey; *q && n < 56; ++q) if (*q != '-') k[n++] = (unsigned char)*q;
}

/* the .dat: 1024 bytes, the 40 key bytes at `off`, its last byte `last`, encrypted under the CD key */
static void make_dat(unsigned char dat[1024], const unsigned char mk40[40], unsigned off, unsigned last, const char *cdkey)
{
    for (int i = 0; i < 1024; ++i) dat[i] = (unsigned char)rnd();
    dat[0] = (unsigned char)off;
    memcpy(dat + off, mk40, 40);
    dat[1023] = (unsigned char)last;
    unsigned char k[56];
    key56(cdkey, k);
    vg_blowfish b;
    vg_blowfish_init(&b, k, 56);
    vg_blowfish_ecb_encrypt(&b, dat, 1024);
}

static void encrypt_erf(ptest_buf *a, const unsigned char mk40[40], const unsigned char md5[16])
{
    unsigned char k[56];
    memcpy(k, mk40, 40);
    memcpy(k + 40, md5, 16);
    vg_blowfish b;
    vg_blowfish_init(&b, k, 56);
    vg_blowfish_ecb_encrypt(&b, a->p + 8, a->n - 8);
}

/* made-up CD keys in the shape of the real ones (seven groups of five) */
static const char *INI =
    "[CDKEY]\r\n"
    "Key1=AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG\r\n"
    "Key2=TESTK-EYTWO-NOTAR-EALKE-YJUST-ATEST-VALUE\r\n"
    "Key3=QQQQQ-WWWWW-EEEEE-RRRRR-TTTTT-YYYYY-UUUUU\r\n"
    "\r\n;These are made-up keys.\r\n";

static void case_module(void)
{
    P = vg_plugin_find("NWNPREM", 1);
    CHECK(P && P->nsides == 3 && P->decode_sides && !P->decode && !P->list);
    unsigned char nwm[3000], other[3000], md5[16], mk[40], dat[1024];
    for (size_t i = 0; i < sizeof nwm; ++i) { nwm[i] = (unsigned char)rnd(); other[i] = nwm[i]; }
    other[1234] ^= 1;
    vg_md5_of(nwm, sizeof nwm, md5);
    for (int i = 0; i < 40; ++i) mk[i] = (unsigned char)rnd();
    make_dat(dat, mk, 199, 40, "TESTK-EYTWO-NOTAR-EALKE-YJUST-ATEST-VALUE");   /* the second line's key */
    ptest_buf plain = make_erf(12, md5, "HAK V1.1");
    ptest_buf a = { 0 };
    wbytes(&a, plain.p, plain.n);
    encrypt_erf(&a, mk, md5);
    SD[0] = dat; SDN[0] = 1024; SD[1] = nwm; SDN[1] = sizeof nwm; SD[2] = (const unsigned char *)INI; SDN[2] = strlen(INI);

    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    r = ptest_reader(&m, plain.p, plain.n);
    CHECK(!P->recognise(&r));                    /* a plain ERF is the ERF plugin's */
    listing l;
    char err[256], stats[256] = "";
    CHECK(nlist(a.p, a.n, &l, err) == VG_OK && l.n == 1 && strcmp(l.m[0].path, "data") == 0 && l.m[0].size == a.n);
    free_listing(&l);
    ptest_buf c, rec;
    const int rt = nround(a.p, a.n, &c, &rec, stats);
    CHECK(rt);
    if (!rt || !rec.n) { free(c.p); free(rec.p); free(a.p); free(plain.p); return; }
    CHECK(strstr(stats, "(CD key line 2)") != NULL);
    CHECK(c.n == plain.n && memcmp(c.p, plain.p, plain.n) == 0);   /* the content is the plain ERF */
    CHECK(rec.n == 24);

    /* ERF 2 lists the decrypted ERF by its names; ERF 1 reads its 16-byte resrefs as 32 */
    const vg_plugin *keep = P;
    P = vg_plugin_find("ERF", 2);
    listing le;
    CHECK(P && do_list(c.p, c.n, &le, err) == VG_OK && le.n == 12 && find_member(&le, "km_res00.nss") && find_member(&le, "km_res11.ifo"));
    free_listing(&le);
    P = vg_plugin_find("ERF", 1);
    listing l1;
    if (do_list(c.p, c.n, &l1, err) == VG_OK) CHECK(!find_member(&l1, "km_res00.nss"));
    free_listing(&l1);
    P = keep;

    /* the encoder over another module's .nwm: refused */
    SD[1] = other;
    uint64_t size;
    CHECK(nopen(&c, &rec, err, &size) == NULL);
    /* decode with another .nwm, an ini without the key, a .dat whose last byte is not 40: refused */
    ptest_buf c2, r2;
    CHECK(ndecode(a.p, a.n, &c2, &r2, err) == VG_ERR && strstr(err, "do not unlock"));
    free(c2.p); free(r2.p);
    SD[1] = nwm;
    static const char *INI2 = "[CDKEY]\nKey1=AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG\n";
    SD[2] = (const unsigned char *)INI2; SDN[2] = strlen(INI2);
    CHECK(ndecode(a.p, a.n, &c2, &r2, err) == VG_ERR);
    free(c2.p); free(r2.p);
    SD[2] = (const unsigned char *)INI; SDN[2] = strlen(INI);
    unsigned char dat2[1024];
    make_dat(dat2, mk, 199, 41, "TESTK-EYTWO-NOTAR-EALKE-YJUST-ATEST-VALUE");
    SD[0] = dat2;
    CHECK(ndecode(a.p, a.n, &c2, &r2, err) == VG_ERR);
    free(c2.p); free(r2.p);
    /* the key bytes elsewhere in the .dat (its first byte says where) */
    make_dat(dat2, mk, 5, 40, "TESTK-EYTWO-NOTAR-EALKE-YJUST-ATEST-VALUE");
    CHECK(ndecode(a.p, a.n, &c2, &r2, err) == VG_OK && c2.n == plain.n && memcmp(c2.p, plain.p, plain.n) == 0);
    free(c2.p); free(r2.p);
    SD[0] = dat;
    /* a size not 8 + 8k: not this format */
    r = ptest_reader(&m, a.p, a.n - 3);
    CHECK(!P->recognise(&r));

    /* hostile containers (bytes flipped, cut) and records */
    int made = 0;
    unsigned char *x = malloc(a.n);
    for (int k = 0; k < 60; ++k) {
        memcpy(x, a.p, a.n);
        size_t n = a.n;
        if (k % 2) n = (size_t)(rnd() % a.n); else for (int j = 0; j < 3; ++j) x[rnd() % a.n] ^= (unsigned char)(1 + rnd() % 255);
        ptest_mem mm;
        vg_reader rd = ptest_reader(&mm, x, n);
        (void)P->recognise(&rd);
        if (ndecode(x, n, &c2, &r2, err) == VG_OK) {
            ++made;
            void *e = nopen(&c2, &r2, err, &size);
            unsigned char *o = malloc(n ? n : 1);
            CHECK(e && P->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, x, n) == 0);
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c2.p); free(r2.p);
    }
    fprintf(stderr, "  module: %d of 60 damaged containers still decoded (and encoded back)\n", made);
    for (int k = 0; k < 60; ++k) {
        ptest_buf rr = { 0 };
        wbytes(&rr, rec.p, rec.n);
        if (k % 3 == 2) rr.n = (size_t)(rnd() % rec.n); else rr.p[rnd() % rec.n] ^= (unsigned char)(1 + rnd() % 255);
        void *e = nopen(&c, &rr, err, &size);
        if (e) { unsigned char o[64]; (void)P->encode(e, 0, o, 64, err, sizeof err); P->encoder_close(e); }
        free(rr.p);
    }
    free(x);
    free(c.p); free(rec.p); free(a.p); free(plain.p);
}

/* real files: container .dat .nwm nwncdkey.ini (repeated) */
static void real(const char *path, const char *d, const char *nm, const char *ini)
{
    size_t n, k[3];
    unsigned char *a = ptest_slurp(path, &n), *s0 = ptest_slurp(d, &k[0]), *s1 = ptest_slurp(nm, &k[1]), *s2 = ptest_slurp(ini, &k[2]);
    if (!a || !s0 || !s1 || !s2) { CHECK(0); fprintf(stderr, "  %s: does not read\n", path); return; }
    SD[0] = s0; SDN[0] = k[0]; SD[1] = s1; SDN[1] = k[1]; SD[2] = s2; SDN[2] = k[2];
    ptest_buf c, rec;
    char stats[256] = "";
    if (nround(a, n, &c, &rec, stats)) fprintf(stderr, "  %s: %zu bytes, record %zu: %s\n", path, n, rec.n, stats);
    free(c.p); free(rec.p); free(a); free(s0); free(s1); free(s2);
}

int main(int argc, char **argv)
{
    fprintf(stderr, "Blowfish\n");
    bf_vectors();
    fprintf(stderr, "NWNPREM\n");
    case_module();
    P = vg_plugin_find("NWNPREM", 1);
    for (int i = 1; i + 3 < argc; i += 4) real(argv[i], argv[i + 1], argv[i + 2], argv[i + 3]);
    return PTEST_DONE();
}
