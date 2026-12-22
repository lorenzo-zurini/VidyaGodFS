/* test_wogbin.c - the WOGBIN plugin, version 1: a 32-byte AES file encrypted by another implementation (Python's
 * pycryptodome, World of Goo's key) and a 21-byte Mac file masked by a separate script decode to their XML and are made
 * again; files made here in both layers, of sizes that leave every tail length (0 to 16 bytes, guard bytes, zeros or
 * leftovers after the XML) and long enough for several checkpoints, round-trip (whole, in odd pieces, at random places,
 * which go back and forth over the checkpoints); a file under neither layer, an AES file of the wrong size and a damaged
 * record are refused or not recognised; damaged files never crash it.
 *
 * Extra arguments are real World of Goo .bin files (read only): each must decode to text starting with '<' and be made
 * again.
 */
#include "psimple.h"
#include "aes.h"

static const vg_plugin *P;
static const unsigned char KEY[24] = { 0x0D, 0x06, 0x07, 0x07, 0x0C, 0x01, 0x08, 0x05, 0x06, 0x09, 0x09, 0x04,
                                       0x06, 0x0D, 0x03, 0x0F, 0x03, 0x06, 0x0E, 0x01, 0x0E, 0x02, 0x07, 0x0B };

/* AES layer: xml (n bytes) + tail (t bytes) encrypted, AES-192-CBC, IV zero */
static unsigned char *aes_file(const unsigned char *xml, size_t n, const unsigned char *tail, size_t t, size_t *outn)
{
    size_t m = n + t;
    unsigned char *x = malloc(m ? m : 1), prev[16] = { 0 };
    memcpy(x, xml, n);
    memcpy(x + n, tail, t);
    vg_aes a;
    vg_aes_init(&a, KEY, 24);
    for (size_t i = 0; i + 16 <= m; i += 16) {
        for (int j = 0; j < 16; ++j) x[i + j] ^= prev[j];
        vg_aes_encrypt(&a, x + i, x + i);
        memcpy(prev, x + i, 16);
    }
    *outn = m;
    return x;
}

static unsigned char *xor_file(const unsigned char *xml, size_t n)
{
    unsigned char *x = malloc(n ? n : 1);
    unsigned s = ((((n & 1) << 6) | ((n & 2) << 3) | (n & 4)) ^ 0xAB) & 255;
    for (size_t i = 0; i < n; ++i) {
        x[i] = (unsigned char)(xml[i] ^ s);
        s = (((s << 1) & 0xFE) | (s >> 7)) ^ x[i];
    }
    return x;
}

/* n bytes of XML-like text (no 0xFD) */
static unsigned char *xml_text(size_t n, int bom)
{
    unsigned char *p = malloc(n ? n : 1);
    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)(" <>abcdefghij=\"/\r\n\t"[ps_rnd() % 19]);
    size_t i = 0;
    if (bom && n >= 4) { p[0] = 0xEF; p[1] = 0xBB; p[2] = 0xBF; i = 3; }
    if (n > i) p[i] = '<';
    return p;
}

static void case_known(void)
{
    static const unsigned char ct[32] = { 0xf1, 0x38, 0x4c, 0x4c, 0x59, 0xa1, 0x2a, 0xbe, 0x45, 0x13, 0x84, 0x82, 0xe0, 0xe2, 0xd4, 0xce,
        0x46, 0x9c, 0x35, 0xab, 0xa4, 0xf1, 0x09, 0xd3, 0x2c, 0xe9, 0xe8, 0x83, 0xb4, 0x0d, 0x71, 0x1e };
    const char *xml = "<a>hello goo</a>\r\n";
    CHECK(ps_recognise(P, ct, 32) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, ct, 32, &L, err) == VG_OK && L.n == 1 && L.m[0].size == 18 && L.m[0].where == VG_IN_CONTENT && strcmp(L.m[0].path, "data.xml") == 0);
    ps_free_listing(&L);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "known AES", ct, 32, &c, &r, 50));
    CHECK(c.n == 18 && memcmp(c.p, xml, 18) == 0);
    CHECK(r.n == 24 && r.p[8] == 0 && r.p[9] == 14 && memcmp(r.p + 10, "\xfd\xfd\xfd\xfd\0\0\0\0\0\0\0\0\0\0", 14) == 0);
    free(c.p);
    free(r.p);

    static const unsigned char mac[21] = { 0xd3, 0x6e, 0x48, 0xc9, 0xe1, 0x83, 0x62, 0x81, 0x23, 0xd4, 0x8f, 0xe8, 0x4b, 0x89, 0xca, 0x07,
        0x45, 0x98, 0x95, 0x44, 0xba };
    CHECK(ps_recognise(P, mac, 21) == 1);
    CHECK(ps_round_trip(P, "known XOR", mac, 21, &c, &r, 50));
    CHECK(c.n == 21 && memcmp(c.p, "<b>mac goo, 2008</b>\n", 21) == 0);
    CHECK(r.n == 10 && r.p[8] == 1 && r.p[9] == 0);
    free(c.p);
    free(r.p);
}

static void case_made(void)
{
    /* AES: every place the XML can end in its last block, with guard bytes then zeros or leftovers */
    size_t sizes[] = { 1, 5, 12, 13, 15, 16, 17, 31, 32, 4096 * 16 - 3, 4096 * 16, 4096 * 16 * 3 + 7 };   /* (XML of 1 to 15 bytes: one block) */
    for (size_t s = 0; s < sizeof sizes / sizeof *sizes; ++s)
        for (int junk = 0; junk < 2; ++junk) {
            size_t n = sizes[s], t = (16 - n % 16) % 16;
            unsigned char *xml = xml_text(n, (int)(s % 3 == 2)), tail[16];
            for (size_t i = 0; i < t; ++i) tail[i] = i < 4 ? 0xFD : (junk ? (unsigned char)(ps_rnd() | 1) : 0);
            if (junk) for (size_t i = 4; i < t; ++i) if (tail[i] == 0xFD) tail[i] = 0x11;
            size_t m;
            unsigned char *x = aes_file(xml, n, tail, t, &m);
            ptest_buf c, r;
            char label[64];
            snprintf(label, sizeof label, "AES %zu bytes, junk %d", n, junk);
            CHECK(ps_recognise(P, x, m) == 1);
            int ok = ps_round_trip(P, label, x, m, &c, &r, 120);
            CHECK(ok && c.n == n && memcmp(c.p, xml, n) == 0);
            CHECK(ok && r.n == 10 + t && r.p[8] == 0 && r.p[9] == t && memcmp(r.p + 10, tail, t) == 0);
            if (ok && s == 11 && junk) {
                ps_hostile_container(P, x, m, 64, 200);
                ps_hostile_record(P, &c, &r, m, 8, 200);
                /* a record whose tail leaves the content off a block is refused */
                unsigned char rr[32];
                memcpy(rr, r.p, r.n);
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, rr, r.n - 1);
                rr[9] = (unsigned char)(t - 1);
                CHECK(P->encoded_size(&cr, &rd, label, sizeof label) == UINT64_MAX);
                rr[9] = (unsigned char)t;
                rr[8] = 2;
                rd = ptest_reader(&rm, rr, r.n);
                CHECK(P->encoder_open(&cr, &rd, label, sizeof label) == NULL);
                rr[8] = 0;
                rr[0] = 'X';
                CHECK(P->encoder_open(&cr, &rd, label, sizeof label) == NULL);
            }
            free(c.p);
            free(r.p);
            free(x);
            free(xml);
        }
    /* a whole block of guard and leftovers after an XML that ends on a block's end: a 16-byte tail */
    {
        unsigned char *xml = xml_text(32, 0), tail[16];
        memset(tail, 0xFD, 4);
        memset(tail + 4, 0x33, 12);
        size_t m;
        unsigned char *x = aes_file(xml, 32, tail, 16, &m);
        ptest_buf c, r;
        CHECK(ps_round_trip(P, "AES 16-byte tail", x, m, &c, &r, 60));
        CHECK(c.n == 32 && r.n == 26 && r.p[9] == 16);
        free(c.p);
        free(r.p);
        free(x);
        free(xml);
    }
    /* XOR */
    size_t xs[] = { 16, 17, 31, 32, 100, 4095, 4096, 4097, 4096 * 5 + 1234 };
    for (size_t s = 0; s < sizeof xs / sizeof *xs; ++s) {
        size_t n = xs[s];
        unsigned char *xml = xml_text(n, (int)(s % 2)), *x = xor_file(xml, n);
        ptest_buf c, r;
        char label[64];
        snprintf(label, sizeof label, "XOR %zu bytes", n);
        if (n % 16 == 0) {                       /* (a size AES could take: it must not) */
            CHECK(ps_recognise(P, x, n) == 1);
        }
        int ok = ps_round_trip(P, label, x, n, &c, &r, 120);
        CHECK(ok && c.n == n && memcmp(c.p, xml, n) == 0 && r.n == 10 && r.p[8] == 1);
        if (ok && s == sizeof xs / sizeof *xs - 1) {
            ps_hostile_container(P, x, n, 64, 200);
            ps_hostile_record(P, &c, &r, n, 8, 200);
        }
        free(c.p);
        free(r.p);
        free(x);
        free(xml);
    }
}

static void case_refused(void)
{
    char err[256] = "";
    listing L;
    unsigned char *p = ps_bytes(1000, 1);          /* noise: neither layer (1000 is no multiple of 16; no '<' unmasked) */
    p[0] = 0xAB ^ 'A';
    CHECK(ps_recognise(P, p, 1000) == 0);
    CHECK(ps_list(P, p, 1000, &L, err) == VG_ERR && strstr(err, "neither"));
    ps_free_listing(&L);
    unsigned char *xml = xml_text(1000, 0);
    xml[5] = 0x01;                                 /* a control byte in the first block: not text */
    unsigned char tail[16] = { 0xFD, 0xFD, 0xFD, 0xFD };
    size_t m;
    unsigned char *x = aes_file(xml, 1000, tail, 8, &m);
    CHECK(ps_recognise(P, x, m) == 0);
    CHECK(ps_list(P, x, m, &L, err) == VG_ERR);
    ps_free_listing(&L);
    ptest_buf c, r;
    CHECK(ps_decode(P, x, m, &c, &r, err) == VG_ERR);
    free(c.p);
    free(r.p);
    free(x);
    xml[5] = 'a';
    x = aes_file(xml, 1000, tail, 8, &m);
    CHECK(ps_recognise(P, x, m) == 1);
    CHECK(ps_recognise(P, x, m - 1) == 0);        /* (an AES file cut short: no layer gives text) */
    CHECK(ps_recognise(P, x, 0) == 0);
    free(x);
    x = xor_file(xml, 1000);
    CHECK(ps_recognise(P, x, 1000) == 1);
    CHECK(ps_recognise(P, x, 999) == 0);          /* (the mask starts from the size: another size, another start) */
    CHECK(ps_recognise(P, x, 15) == 0);           /* too short */
    x[0] ^= 0x40;                                  /* no '<' */
    CHECK(ps_recognise(P, x, 1000) == 0);
    free(x);
    xml[7] = 0xC3;                                 /* a byte past ASCII in the first 16: not taken (sound data passed so) */
    x = xor_file(xml, 1000);
    CHECK(ps_recognise(P, x, 1000) == 0);
    free(x);
    xml[7] = 'a';
    free(xml);
    free(p);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    CHECK(ps_recognise(P, a, n) == 1);
    ptest_buf c, r;
    int ok = ps_round_trip(P, path, a, n, &c, &r, 20);
    size_t i = c.n >= 3 && c.p[0] == 0xEF ? 3 : 0;
    CHECK(ok && c.n > i && c.p[i] == '<');
    fprintf(stderr, "  %s: %zu bytes, %s, XML of %zu bytes, record %zu bytes, made again: %s\n", path, n, r.n > 8 && r.p[8] ? "XOR" : "AES", c.n, r.n, ok ? "yes" : "NO");
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("WOGBIN", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "files encrypted elsewhere\n");
    case_known();
    fprintf(stderr, "files made here\n");
    case_made();
    fprintf(stderr, "refused\n");
    case_refused();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
