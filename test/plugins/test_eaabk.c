/* test_eaabk.c - the EAABK plugin (src/plugins/eaabk.c): Electronic Arts' .abk audio banks ("ABKC" with a "BNKl").
 *
 * A synthetic bank laid out as Need for Speed: Underground's (a module of 0x2500 bytes, then the BNKl: 5 slots, two empty,
 * three PT headers with a sub-patch marker, a rate, a sample count, the codec and the data offset 0x88; the sounds' data
 * after the headers; bytes after the bank): every sound by its slot, its range from its data to the next sound's (or the
 * bank's end), in slot order even when the data lie in another order. Refused: a size at 0x14 that is not the file's, no
 * "BNKl" at the header's offset, a bank past the file's end, a header that is no PT patch or runs past the bank, a sound
 * with no data tag, data before the headers or past the bank, a bank of no sounds. Two slots naming the same data share
 * one range. Random damage:
 * refused or listed, never a crash. Extra arguments: real files (each must list; its members printed). */
#include "ptest.h"

extern const vg_plugin vg_plugin_eaabk;
static const vg_plugin *P = &vg_plugin_eaabk;

static void w16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void w32(unsigned char *p, uint32_t v) { w16(p, v & 0xFFFF); w16(p + 2, v >> 16); }

typedef struct mem { char path[32]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16) return VG_ERR;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }
static int show(void *u, const vg_member *m) { (void)u; fprintf(stderr, "    %s %llu bytes at %llu\n", m->path, (unsigned long long)m->size, (unsigned long long)(m->nextents ? m->extents[0].at : 0)); return VG_OK; }

#define B0 0x2500u
static unsigned char A[B0 + 4096 + 64];
static size_t AN;
/* a PT header at bank offset p: 06 01 64, FD, 80 01 02, 85 03 <samples>, A0 01 08, 88 04 <data> (sub-patch marker FD), FF */
static size_t pt(unsigned char *bank, size_t p, uint32_t samples, uint32_t data, int nodata)
{
    unsigned char h[] = { 'P', 'T', 0, 0, 0x06, 1, 0x64, 0xFD, 0x80, 1, 2, 0x85, 3, (unsigned char)(samples >> 16), (unsigned char)(samples >> 8),
                          (unsigned char)samples, 0xA0, 1, 8, 0x88, 4, (unsigned char)(data >> 24), (unsigned char)(data >> 16), (unsigned char)(data >> 8),
                          (unsigned char)data, 0xFF };
    if (nodata) { h[19] = 0x89; }
    memcpy(bank + p, h, sizeof h);
    return sizeof h;
}
static size_t make(uint32_t d2, uint32_t d3, uint32_t d4, int nodata)
{
    memset(A, 0, sizeof A);
    memcpy(A, "ABKC\x01\x01", 6);
    w32(A + 0x18, B0);
    for (size_t k = 0x40; k < B0; ++k) A[k] = (unsigned char)(k * 7);   /* (the module) */
    unsigned char *b = A + B0;
    const uint32_t S = 2048;
    memcpy(b, "BNKl", 4); w16(b + 4, 5); w16(b + 6, 5); w32(b + 8, S);
    /* the slot table from 20: slots 0, 1 empty; 2, 3, 4 headers at 40, 80, 120 (offsets from each slot's own place) */
    size_t at[3] = { 40, 80, 120 };
    uint32_t d[3] = { d2, d3, d4 };
    for (int i = 0; i < 3; ++i) { w32(b + 20 + 4 * (2 + i), (uint32_t)(at[i] - (20 + 4 * (2 + i)))); pt(b, at[i], 100 + i, d[i], nodata && i == 1); }
    for (uint32_t k = 208; k < S; ++k) b[k] = (unsigned char)(k * 13 + 1);
    AN = B0 + S + 40;   /* (40 bytes after the bank) */
    w32(A + 0x14, (uint32_t)AN);
    return AN;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            char err[256] = "";
            fprintf(stderr, "  %s:\n", argv[i]);
            int ok = P->recognise(&r) == 1 && P->list(&r, show, NULL, err, sizeof err) == VG_OK;
            CHECK(ok);
            if (!ok) fprintf(stderr, "    refused: %s\n", err);
            free(a);
        }
        return PTEST_DONE();
    }
    lst L;
    char err[256] = "";
    size_t n = make(208, 700, 1500, 0);
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK(!strcmp(L.m[0].path, "2.snd") && L.m[0].at == B0 + 208 && L.m[0].size == 492);
    CHECK(!strcmp(L.m[1].path, "3.snd") && L.m[1].at == B0 + 700 && L.m[1].size == 800);
    CHECK(!strcmp(L.m[2].path, "4.snd") && L.m[2].at == B0 + 1500 && L.m[2].size == 548);
    CHECK(P->decode == NULL && P->encoder_open == NULL && P->nsides == 0);
    /* data in another order than the slots: ranges by data order, members by slot */
    n = make(1500, 208, 700, 0);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3 && !strcmp(L.m[0].path, "2.snd") && L.m[0].at == B0 + 1500 && L.m[0].size == 548
          && L.m[1].at == B0 + 208 && L.m[1].size == 492 && L.m[2].at == B0 + 700 && L.m[2].size == 800);
    /* refused */
    n = make(208, 700, 1500, 0); w32(A + 0x14, (uint32_t)n + 1);   CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "size"));
    n = make(208, 700, 1500, 0); A[B0] = 'b';                       CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "BNKl"));
    n = make(208, 700, 1500, 0); w32(A + B0 + 8, 2048 + 41);        CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "does not fit"));
    n = make(208, 700, 1500, 0); w32(A + B0 + 8, 2048 + 40);        CHECK(recog(A, n) == 1);   /* (to the file's end: still inside) */
    n = make(208, 700, 1500, 0); A[B0 + 80] = 'Q';                  CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "PT patch"));
    n = make(208, 700, 1500, 1);                                     CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no data"));
    n = make(100, 700, 1500, 0);                                     CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "after the headers"));
    n = make(208, 700, 2048, 0);                                     CHECK(recog(A, n) == 0);
    n = make(208, 700, 700, 0);                                      /* (two slots sharing one sound's data: the same range) */
    CHECK(recog(A, n) == 1 && list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3 && L.m[1].at == B0 + 700 && L.m[2].at == B0 + 700
          && L.m[1].size == 2048 - 700 && L.m[2].size == 2048 - 700 && L.m[0].size == 492);
    n = make(700, 208, 700, 0);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.m[0].size == 2048 - 700 && L.m[1].size == 492 && L.m[2].size == 2048 - 700);
    n = make(208, 700, 1500, 0); A[B0 + 120 + 24] = 0x00; A[B0 + 120 + 25] = 0x10;   /* (the last tag's FF gone: runs into the data) */
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK || strstr(err, "past the bank") || strstr(err, "tag"));
    n = make(208, 700, 1500, 0); memset(A + B0 + 20, 0, 20);        CHECK(recog(A, n) == 0 && list(A, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no sound"));
    n = make(208, 700, 1500, 0);                                     CHECK(recog(A, 63) == 0 && recog(A, B0 + 8) == 0);
    /* random damage */
    n = make(208, 700, 1500, 0);
    unsigned char *x = malloc(n);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, n);
        for (int j = 0; j < 1 + it % 5; j++) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            size_t at = (s >> 8) % 3 == 0 ? (s >> 12) % 64 : B0 + (s >> 12) % 200;
            x[at] ^= (unsigned char)(1u << (s % 8));
        }
        if (recog(x, n)) { if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}
