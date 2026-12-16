/* test_vgdelta.c - VGDELTA 1 through the plugin ABI, over .vgdelta files written here by hand from the format's own
 * description (vgdelta.h: a 44-byte header, a zstd segment table, a zstd block index, then the ADD frames), so the
 * applier it wraps is checked against the format, not against its own writer (vgfs_tests checks it against that). */
#include "ptest.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

static void put32(ptest_buf *B, uint32_t v) { unsigned char b[4]; for (int i = 0; i < 4; ++i) b[i] = (unsigned char)(v >> (8 * i)); ptest_buf_write(B, b, 4); }
static void put64(ptest_buf *B, uint64_t v) { unsigned char b[8]; for (int i = 0; i < 8; ++i) b[i] = (unsigned char)(v >> (8 * i)); ptest_buf_write(B, b, 8); }
static void put_table(ptest_buf *B, const unsigned char *raw, size_t n)
{   /* u64 clen | u64 ulen | zstd(raw) */
    size_t cap = ZSTD_compressBound(n); unsigned char *c = malloc(cap ? cap : 1);
    size_t k = ZSTD_compress(c, cap, raw, n, 3);
    put64(B, k); put64(B, n); ptest_buf_write(B, c, k); free(c);
}

typedef struct { unsigned char kind; uint64_t len, src; } seg;

/* a delta: the segments (COPY from the base, ADD from the literal stream `add`, split into blocks of `bs`) */
static ptest_buf make_delta(const seg *s, int ns, const unsigned char *add, size_t addn, uint32_t bs, uint64_t base_size)
{
    ptest_buf B = { 0 };
    uint64_t target = 0; for (int i = 0; i < ns; ++i) target += s[i].len;
    uint32_t nb = (uint32_t)((addn + bs - 1) / bs);
    ptest_buf_write(&B, "VGD1", 4); put32(&B, 1); put32(&B, bs); put64(&B, target); put64(&B, base_size); put64(&B, 0); put32(&B, (uint32_t)ns); put32(&B, nb);
    unsigned char *raw = malloc((size_t)ns * 17 + 1);
    for (int i = 0; i < ns; ++i) { unsigned char *r = raw + i * 17; r[0] = s[i].kind; for (int k = 0; k < 8; ++k) { r[1 + k] = (unsigned char)(s[i].len >> (8 * k)); r[9 + k] = (unsigned char)(s[i].src >> (8 * k)); } }
    put_table(&B, raw, (size_t)ns * 17); free(raw);
    /* the ADD frames, each block compressed alone; the index says where each lies after the index */
    ptest_buf F = { 0 }; unsigned char *idx = malloc((size_t)nb * 16 + 1);
    for (uint32_t b = 0; b < nb; ++b)
    {
        size_t u = addn - (size_t)b * bs < bs ? addn - (size_t)b * bs : bs, cap = ZSTD_compressBound(u);
        unsigned char *c = malloc(cap); size_t k = ZSTD_compress(c, cap, add + (size_t)b * bs, u, 3);
        unsigned char *r = idx + b * 16;
        for (int j = 0; j < 8; ++j) r[j] = (unsigned char)((uint64_t)F.n >> (8 * j));
        for (int j = 0; j < 4; ++j) { r[8 + j] = (unsigned char)((uint32_t)k >> (8 * j)); r[12 + j] = (unsigned char)((uint32_t)u >> (8 * j)); }
        ptest_buf_write(&F, c, k); free(c);
    }
    put_table(&B, idx, (size_t)nb * 16); free(idx);
    ptest_buf_write(&B, F.p, F.n); free(F.p);
    return B;
}

static int no_member(void *u, const vg_member *m) { (void)u; (void)m; return VG_OK; }

int main(void)
{
    const vg_plugin *P = vg_plugin_find("VGDELTA", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->abi == VG_PLUGIN_ABI && P->decode == NULL && P->nsides == 0 && P->encoder_open && P->encode && P->encoded_size && P->encoder_close);
    CHECK(vg_plugin_find("VGDELTA", 2) == NULL);

    /* a base, and a target: base[100, 1100) + 3000 literal bytes + base[0, 50) + base[5000, 9000) */
    enum { NB = 10000, NA = 3000, BS = 1024 };
    unsigned char *base = malloc(NB), *add = malloc(NA);
    uint32_t h = 2463534242u;
    for (int i = 0; i < NB; ++i) { h ^= h << 13; h ^= h >> 17; h ^= h << 5; base[i] = (unsigned char)h; }
    for (int i = 0; i < NA; ++i) { h ^= h << 13; h ^= h >> 17; h ^= h << 5; add[i] = (unsigned char)(h >> 8); }
    const seg S[] = { { 0, 1000, 100 }, { 1, NA - 500, 0 }, { 0, 50, 0 }, { 1, 500, NA - 500 }, { 0, 4000, 5000 } };
    const size_t NT = 1000 + NA + 50 + 4000;
    unsigned char *want = malloc(NT); size_t w = 0;
    memcpy(want + w, base + 100, 1000); w += 1000; memcpy(want + w, add, NA - 500); w += NA - 500;
    memcpy(want + w, base, 50); w += 50; memcpy(want + w, add + NA - 500, 500); w += 500; memcpy(want + w, base + 5000, 4000); w += 4000;
    CHECK(w == NT);
    ptest_buf D = make_delta(S, 5, add, NA, BS, NB);

    ptest_mem mb, md, mx;
    vg_reader rb = ptest_reader(&mb, base, NB), rd = ptest_reader(&md, D.p, D.n);
    char err[256] = "";
    CHECK(P->recognise(&rb) == 0 && P->recognise(&rd) == 0);
    CHECK(P->list(&rb, no_member, NULL, err, sizeof err) == VG_ERR && err[0]);
    CHECK(P->encoded_size(&rb, &rd, err, sizeof err) == NT);
    void *E = P->encoder_open(&rb, &rd, err, sizeof err);
    CHECK(E != NULL);
    if (E)
    {
        unsigned char *got = malloc(NT);
        CHECK(P->encode(E, 0, got, NT, err, sizeof err) == VG_OK && memcmp(got, want, NT) == 0);
        memset(got, 0, NT);                                   /* any offset, pieces across every segment's edge */
        for (size_t at = 0; at < NT;) { size_t n = 1 + (at * 31) % 997; if (n > NT - at) n = NT - at; CHECK(P->encode(E, at, got + at, n, err, sizeof err) == VG_OK); at += n; }
        CHECK(memcmp(got, want, NT) == 0);
        CHECK(P->encode(E, NT - 10, got, 11, err, sizeof err) == VG_ERR);   /* past the end */
        P->encoder_close(E); free(got);
    }

    /* refused: a base of another size, another magic, another version, a cut file, a segment table that does not add
     * up, a block's frame past the end */
    vg_reader rs = ptest_reader(&mx, base, NB - 1);
    CHECK(P->encoded_size(&rs, &rd, err, sizeof err) == UINT64_MAX && P->encoder_open(&rs, &rd, err, sizeof err) == NULL);
    unsigned char *bad = malloc(D.n); ptest_mem mbad;
    memcpy(bad, D.p, D.n); bad[3] = '2';
    vg_reader rbad = ptest_reader(&mbad, bad, D.n);
    CHECK(P->encoded_size(&rb, &rbad, err, sizeof err) == UINT64_MAX);
    memcpy(bad, D.p, D.n); bad[4] = 2;
    CHECK(P->encoded_size(&rb, &rbad, err, sizeof err) == UINT64_MAX);
    memcpy(bad, D.p, D.n); bad[12] ^= 1;                      /* the target size: the segments no longer cover it */
    CHECK(P->encoded_size(&rb, &rbad, err, sizeof err) == UINT64_MAX);
    vg_reader rcut = ptest_reader(&mbad, D.p, 60);
    CHECK(P->encoded_size(&rb, &rcut, err, sizeof err) == UINT64_MAX);
    vg_reader rshort = ptest_reader(&mbad, D.p, D.n - 1);      /* the last frame cut by one byte */
    CHECK(P->encoder_open(&rb, &rshort, err, sizeof err) == NULL);
    const seg S2[] = { { 0, 1000, 9500 } };                    /* a copy past the base's end */
    ptest_buf D2 = make_delta(S2, 1, add, 0, BS, NB);
    ptest_mem m2; vg_reader r2 = ptest_reader(&m2, D2.p, D2.n);
    void *E2 = P->encoder_open(&rb, &r2, err, sizeof err);
    if (E2) { unsigned char g[1000]; CHECK(P->encode(E2, 0, g, sizeof g, err, sizeof err) == VG_ERR); P->encoder_close(E2); }
    free(D2.p); free(bad); free(D.p); free(want); free(add); free(base);
    return PTEST_DONE();
}
