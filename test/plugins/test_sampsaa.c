/* test_sampsaa.c - XTEA (tea.c) against its published known answer; then the SAMPSAA plugin, version 1: archives made
 * here the way SA-MP's tool lays them out (a decoy header, the real one, files padded to 2048 with leftover bytes, 256
 * entries of which most are decoys, the table and files under the chained XTEA, a signature) list their files (by the
 * names the plugin knows, else by hash), decode and are made again bit for bit (whole, in pieces, at random places);
 * files of 0, 1, 2047, 2048 and 2049 bytes; a table that walks only with MASK 0; archives with no tiling chain, two
 * tiling chains or a bad header are refused or not recognised; damaged records are refused; damaged archives never
 * crash it.
 *
 * Extra arguments are real samp.saa files (read only): each must list, decode and be made again.
 */
#include "psimple.h"
#include "tea.h"

static const vg_plugin *P;
static const unsigned char TABLE_KEY_X[16] = { 0xb9, 0xea, 0x40, 0x0a, 0xa3, 0x1f, 0x01, 0x23, 0xb0, 0xea, 0x46, 0x64, 0x78, 0xaf, 0x50, 0x80 };

static void case_xtea(void)
{
    /* the published vector: key 000102..0f and block 41..48 as big-endian words */
    uint32_t k[4] = { 0x00010203u, 0x04050607u, 0x08090A0Bu, 0x0C0D0E0Fu }, v[2] = { 0x41424344u, 0x45464748u };
    vg_xtea_encrypt(k, v);
    CHECK(v[0] == 0x497DF3D0u && v[1] == 0x72612CB5u);
    vg_xtea_decrypt(k, v);
    CHECK(v[0] == 0x41424344u && v[1] == 0x45464748u);
}

/* lookup2, written again here from Bob Jenkins' lookup2.c */
static uint32_t l2(const char *s)
{
    const unsigned char *k = (const unsigned char *)s;
    uint32_t length = (uint32_t)strlen(s), len = length, a = 0x9E3779B9u, b = a, c = 0x12345678u;
#define MX do { a-=b;a-=c;a^=(c>>13);b-=c;b-=a;b^=(a<<8);c-=a;c-=b;c^=(b>>13);a-=b;a-=c;a^=(c>>12);b-=c;b-=a;b^=(a<<16);c-=a;c-=b;c^=(b>>5);a-=b;a-=c;a^=(c>>3);b-=c;b-=a;b^=(a<<10);c-=a;c-=b;c^=(b>>15); } while (0)
    while (len >= 12) {
        a += k[0] + ((uint32_t)k[1] << 8) + ((uint32_t)k[2] << 16) + ((uint32_t)k[3] << 24);
        b += k[4] + ((uint32_t)k[5] << 8) + ((uint32_t)k[6] << 16) + ((uint32_t)k[7] << 24);
        c += k[8] + ((uint32_t)k[9] << 8) + ((uint32_t)k[10] << 16) + ((uint32_t)k[11] << 24);
        MX;
        k += 12;
        len -= 12;
    }
    c += length;
    uint32_t sh[11] = { 0, 8, 16, 24, 0, 8, 16, 24, 8, 16, 24 };
    for (uint32_t i = 0; i < len; ++i) {
        if (i < 4) a += (uint32_t)k[i] << sh[i];
        else if (i < 8) b += (uint32_t)k[i] << sh[i];
        else c += (uint32_t)k[i] << sh[i];
    }
    MX;
    return c;
}

static void enc_chain(uint32_t key[4], unsigned char *p, size_t n)
{
    for (size_t i = 0; i + 8 <= n; i += 8) {
        uint32_t v[2];
        memcpy(v, p + i, 8);           /* (little-endian host) */
        vg_xtea_encrypt(key, v);
        memcpy(p + i, v, 8);
        key[0] ^= v[0]; key[1] ^= v[1]; key[2] ^= v[0]; key[3] ^= v[1];
    }
}

static uint32_t obf(uint32_t d, uint32_t hash, uint32_t mask)
{
    /* the inverse of d = (((w ^ 0x3D3E7) << 13) | ((w ^ 0xC107FFFF) >> 19)) ^ (hash & mask) */
    uint32_t x = d ^ (hash & mask);
    return (((x >> 13) ^ 0x3D3E7u) & 0x7FFFFu) | (((x & 0x1FFFu) << 19) ^ (0xC107FFFFu & 0xFFF80000u));
}

typedef struct mf { const char *name; size_t size; } mf;

/* an archive of nf files (sizes, names), decoys elsewhere; `mask` 1 or 0; `twin` adds a second tiling chain */
static unsigned char *make(const mf *fs, unsigned nf, int mask, int twin, size_t *outn, unsigned char ***bodies)
{
    unsigned invalid = 189;
    size_t area = 0;
    for (unsigned i = 0; i < nf; ++i) area += (fs[i].size + 2047) / 2048 * 2048;
    size_t n = 256 + area + 2176;
    unsigned char *a = malloc(n), table[2048];
    for (size_t i = 0; i < n; ++i) a[i] = (unsigned char)ps_rnd();
    memcpy(a, "SAA2\x16\0\0\0", 8);
    uint32_t hb = (uint32_t)ps_rnd() & ~(0xFFu << 5);
    hb |= invalid << 5;
    uint32_t x = 0x83433u | (2u << 20) | (128u << 23), ha = x ^ hb;
    p32(a + 248, ha);
    p32(a + 252, hb);
    uint32_t m = mask ? 0xFFFFFFFFu : 0;
    for (size_t i = 0; i < 2048; ++i) table[i] = (unsigned char)ps_rnd();
    /* decoys: a prev that never chains (a self loop) */
    for (unsigned e = 0; e < 256; ++e) {
        uint32_t h = (uint32_t)ps_rnd(), d = ((uint32_t)(ps_rnd() % 0xFFFFFF) << 8) | e;
        p32(table + 8 * e, h);
        p32(table + 8 * e + 4, obf(d, h, m));
    }
    unsigned slot[256], prev = invalid;
    *bodies = malloc(sizeof(unsigned char *) * (nf ? nf : 1));
    for (unsigned i = 0; i < nf; ++i) {
        slot[i] = (i * 37 + 11) % 256;
        if (slot[i] == invalid) slot[i] = 0;
        uint32_t h = l2(fs[i].name);
        p32(table + 8 * slot[i], h);
        p32(table + 8 * slot[i] + 4, obf((uint32_t)fs[i].size << 8 | prev, h, m));
        prev = slot[i];
    }
    if (twin && nf) {                     /* a decoy that ends where the last file does: two tiling chains */
        unsigned d = 250;
        uint32_t h = 0x1234567u, pv = nf >= 2 ? slot[nf - 2] : invalid;
        p32(table + 8 * d, h);
        p32(table + 8 * d + 4, obf((uint32_t)fs[nf - 1].size << 8 | pv, h, m));
    }
    size_t at = 256;
    for (unsigned i = 0; i < nf; ++i) {
        size_t pn = (fs[i].size + 2047) / 2048 * 2048;
        unsigned char *body = malloc(fs[i].size ? fs[i].size : 1);
        for (size_t j = 0; j < fs[i].size; ++j) body[j] = (unsigned char)("#objs 1700, kb_bed\r\n"[ps_rnd() % 20]);
        (*bodies)[i] = body;
        memcpy(a + at, body, fs[i].size);
        uint32_t key[4];
        memcpy(key, table + l2(fs[i].name) % 2032, 16);
        enc_chain(key, a + at, pn);
        at += pn;
    }
    unsigned char *t = a + n - 2176;
    memcpy(t, table, 2048);
    uint32_t key[4];
    unsigned char kb[16];
    for (int i = 0; i < 16; ++i) kb[i] = TABLE_KEY_X[i] ^ 0xAA;
    memcpy(key, kb, 16);
    enc_chain(key, t, 2048);
    *outn = n;
    return a;
}

static void case_made(void)
{
    mf fs[] = { { "gta.dat", 3828 }, { "handling.cfg", 64532 }, { "zzz_unknown.bin", 2048 }, { "main.scm", 1 }, { "peds.ide", 0 },
                { "vehicle.txd", 2047 }, { "logo.png", 2049 }, { "weapon.dat", 11585 } };
    for (int mask = 1; mask >= 0; --mask) {
        size_t n;
        unsigned char **bodies;
        unsigned nf = sizeof fs / sizeof *fs;
        unsigned char *a = make(fs, nf, mask, 0, &n, &bodies);
        CHECK(ps_recognise(P, a, n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.n == nf && L.order_ok);
        char hex[16];
        snprintf(hex, sizeof hex, "%08x", (unsigned)l2("zzz_unknown.bin"));
        CHECK(ps_find(&L, "gta.dat") && ps_find(&L, "handling.cfg") && ps_find(&L, hex) && ps_find(&L, "peds.ide") && ps_find(&L, "logo.png"));
        ptest_buf c, r;
        int ok = ps_round_trip(P, mask ? "made, mask 1" : "made, mask 0", a, n, &c, &r, 150);
        CHECK(ok);
        for (unsigned i = 0; ok && i < nf; ++i) {
            const char *nm = i == 2 ? hex : fs[i].name;
            const lmember *m = ps_find(&L, nm);
            CHECK(m && m->size == fs[i].size && m->where == VG_IN_CONTENT && (fs[i].size == 0 || memcmp(c.p + m->at, bodies[i], fs[i].size) == 0));
        }
        CHECK(ok && r.n > 8 && r.p[8] == mask);
        if (ok && mask) {
            ps_hostile_container(P, a, n, 300, 60);
            ps_hostile_record(P, &c, &r, n, 2600, 80);
            /* the record's last-file index pointing elsewhere, its mask flipped, its padding cut: refused */
            unsigned char *rr = malloc(r.n);
            memcpy(rr, r.p, r.n);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, rr, r.n);
            rr[9] ^= 1;
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            rr[9] ^= 1;
            rr[8] = 0;
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            rr[8] = 1;
            rd = ptest_reader(&rm, rr, r.n - 1);
            CHECK(P->encoded_size(&cr, &rd, err, sizeof err) == UINT64_MAX);
            unsigned char *rl = malloc(r.n + 1);                 /* one byte too many */
            memcpy(rl, r.p, r.n);
            rl[r.n] = 0;
            rd = ptest_reader(&rm, rl, r.n + 1);
            CHECK(P->encoded_size(&cr, &rd, err, sizeof err) == UINT64_MAX);
            free(rl);
            rd = ptest_reader(&rm, rr, r.n);
            cr = ptest_reader(&cm, c.p, c.n - 1);
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            free(rr);
        }
        ps_free_listing(&L);
        free(c.p);
        free(r.p);
        for (unsigned i = 0; i < nf; ++i) free(bodies[i]);
        free(bodies);
        free(a);
    }
}

static void case_refused(void)
{
    mf fs[] = { { "gta.dat", 3000 }, { "peds.ide", 5000 } };
    size_t n;
    unsigned char **bodies;
    char err[256] = "";
    listing L;
    unsigned char *a = make(fs, 2, 1, 1, &n, &bodies);            /* two chains tile it */
    CHECK(ps_recognise(P, a, n) == 1);
    CHECK(ps_list(P, a, n, &L, err) == VG_ERR && strstr(err, "tiles"));
    ps_free_listing(&L);
    free(bodies[0]);
    free(bodies[1]);
    free(bodies);
    free(a);
    a = make(fs, 2, 1, 0, &n, &bodies);
    unsigned char *b = malloc(n + 2048);                         /* a gap: no chain ends at the table */
    memcpy(b, a, n - 2176);
    memset(b + n - 2176, 0, 2048);
    memcpy(b + n - 2176 + 2048, a + n - 2176, 2176);
    CHECK(ps_list(P, b, n + 2048, &L, err) == VG_ERR);
    ps_free_listing(&L);
    free(b);
    a[248] ^= 1;                                                 /* not the id */
    CHECK(ps_recognise(P, a, n) == 0);
    a[248] ^= 1;
    CHECK(ps_recognise(P, a, 2431) == 0);                        /* too short */
    free(bodies[0]);
    free(bodies[1]);
    free(bodies);
    free(a);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    int ok = ps_round_trip(P, path, a, n, &c, &r, 100);
    size_t hashed = 0;
    for (size_t i = 0; i < L.n; ++i) hashed += strchr(L.m[i].path, '.') == NULL;
    fprintf(stderr, "  %s: %zu bytes, %zu files (%zu named by hash), content %zu bytes, record %zu bytes, made again: %s\n", path, n, L.n, hashed, c.n, r.n, ok ? "yes" : "NO");
    for (size_t i = 0; i < L.n; ++i) fprintf(stderr, "    %s %llu\n", L.m[i].path, (unsigned long long)L.m[i].size);
    ps_free_listing(&L);
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    fprintf(stderr, "XTEA known answer\n");
    case_xtea();
    CHECK(l2("handling.cfg") == 0x2cc7ce25u);    /* (the hash samp.saa's table holds for it) */
    P = vg_plugin_find("SAMPSAA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "archives made here\n");
    case_made();
    fprintf(stderr, "refused\n");
    case_refused();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
