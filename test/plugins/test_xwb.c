/* test_xwb.c - the XWB plugin (src/plugins/xwb.c): Xbox XACT wave banks.
 *
 * Synthetic banks: version 1 (three waves after the 20-byte entries), version 3 with 24-byte entries and a names segment
 * (one wave unnamed), version 3 compact (offsets in 2,048-byte units, lengths short of the next offset): names, ranges.
 * Refused or not recognised: another version, a wave past the data, a segment past the end, an entries segment of the
 * wrong size, compact offsets going back, a compact wave shorter than nothing. Random damage: refused or listed, never a
 * crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_xwb;
static const vg_plugin *P = &vg_plugin_xwb;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char A[16384];
static size_t v1(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "WBND", 4); w32(A + 4, 1); w32(A + 12, 3); memcpy(A + 16, "2000GT", 6);
    const uint32_t o[3] = { 0, 100, 300 }, l[3] = { 100, 150, 64 };
    for (int i = 0; i < 3; ++i) { w32(A + 0x50 + 20 * i, 0x800ac442u); w32(A + 0x54 + 20 * i, o[i]); w32(A + 0x58 + 20 * i, l[i]); }
    return 0x50 + 60 + 364;
}
static size_t v3(int compact)
{
    memset(A, 0, sizeof A);
    memcpy(A, "WBND", 4); w32(A + 4, 3);
    const uint32_t n = 3, esz = compact ? 4 : 24, W = 4096, WL = compact ? 3 * 2048 : 900;
    w32(A + 8, 0x28); w32(A + 12, 0x28); w32(A + 16, 0x50); w32(A + 20, n * esz);
    w32(A + 24, 0x200); w32(A + 28, compact ? 0 : 3 * 64);
    w32(A + 32, W); w32(A + 36, WL);
    w32(A + 0x28, compact ? 0x20001u : 1); w32(A + 0x2c, n); memcpy(A + 0x30, "AS_C1", 5);
    w32(A + 0x40, esz); w32(A + 0x44, 64); w32(A + 0x48, compact ? 1024 : 2048); w32(A + 0x4c, compact ? 1411205 : 0);
    if (compact) {
        w32(A + 0x50, 0 | 100u << 21); w32(A + 0x54, 2 | 0u << 21); w32(A + 0x58, 4 | 2047u << 21);   /* (in 1,024-byte units) */
    } else {
        const uint32_t o[3] = { 0, 400, 800 }, l[3] = { 300, 400, 100 };
        for (uint32_t i = 0; i < n; ++i) { w32(A + 0x50 + 24 * i + 4, 0x8017700au); w32(A + 0x50 + 24 * i + 8, o[i]); w32(A + 0x50 + 24 * i + 12, l[i]); }
        strcpy((char *)A + 0x200, "engine"); strcpy((char *)A + 0x200 + 128, "horn");
    }
    return W + WL;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    unsigned char *x = malloc(sizeof A);
    size_t n = v1();
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "0000.snd")) && m->at == 0x50 + 60 && m->size == 100);
    CHECK((m = find(&L, "0002.snd")) && m->at == 0x50 + 60 + 300 && m->size == 64);
    memcpy(x, A, sizeof A); w32(x + 0x58 + 40, 65); CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "outside"));
    memcpy(x, A, sizeof A); w32(x + 12, 0);         CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 4, 2);          CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "version 2"));
    n = v3(0);
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "engine")) && m->at == 4096 && m->size == 300);
    CHECK((m = find(&L, "0001.snd")) && m->at == 4096 + 400 && m->size == 400);
    CHECK((m = find(&L, "horn")) && m->at == 4096 + 800 && m->size == 100);
    memcpy(x, A, sizeof A); w32(x + 0x50 + 48 + 12, 101); CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 36, 5000);      CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "segment"));
    memcpy(x, A, sizeof A); w32(x + 20, 70);        CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 12, 20);        CHECK(recog(x, n) == 0);   /* (bank data under 40 bytes) */
    n = v3(1);
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "0000.snd")) && m->at == 4096 && m->size == 2048 - 100);
    CHECK((m = find(&L, "0001.snd")) && m->at == 4096 + 2048 && m->size == 2048);
    CHECK((m = find(&L, "0002.snd")) && m->at == 4096 + 4096 && m->size == 1);
    memcpy(x, A, sizeof A); w32(x + 0x54, 5);       CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "compact"));   /* (past the next one) */
    memcpy(x, A, sizeof A); w32(x + 36, 4096 + 100); CHECK(recog(x, n - 2048 + 100) == 0 && strstr((list(x, n - 2048 + 100, &L, err, sizeof err), err), "does not end"));   /* (the last one 2,047 short of a 100-byte end: shorter than nothing) */
    memcpy(x, A, sizeof A); w32(x + 0x58, 7);       CHECK(recog(x, n) == 0);           /* (past the wave data) */
    memcpy(x, A, sizeof A); w32(x + 0x48, 0);       CHECK(recog(x, n) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 0x60] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
