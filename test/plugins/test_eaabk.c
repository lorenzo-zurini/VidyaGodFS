/* test_eaabk.c - the EAABK plugin (src/plugins/eaabk.c): Electronic Arts' .abk audio banks ("ABKC" with a "BNKl").
 *
 * A synthetic bank laid out as Need for Speed: Underground's (a module of 0x2500 bytes, then the BNKl: 5 slots, two empty,
 * three PT headers with a sub-patch marker, a rate, a sample count, the codec and the data offset 0x88; the sounds' data
 * after the headers; bytes after the bank): every sound by its slot, its range from its data to the next sound's (or the
 * bank's end), in slot order even when the data lie in another order. Refused: a size at 0x14 that is not the file's, no
 * "BNKl" at the header's offset, a bank past the file's end, a header that is no PT patch or runs past the bank, a sound
 * with no data tag, data before the headers or past the bank, a bank of no sounds. Two slots naming the same data share
 * one range. Random damage:
 * refused or listed, never a crash. Extra arguments: real files (each must list; its members printed).
 *
 * VERSION 2: the same ABKC module lists the same members; a file of bare banks laid out as Harry Potter: Quidditch World
 * Cup's banks.dat (a bank at 0 ending off a 128-byte boundary, a stream table of two SCHl streams on the next boundary,
 * a second bank, then bytes that are neither): every sound by "<bank offset>/<slot>.snd", every stream by
 * "<table offset>/<n>.asf" from its SCHl to its SCEl's end; the walk ends at the bytes that are neither. Refused: no bank
 * at 0, a stream whose blocks break, a stream running over the next one's start, a damaged bank after the first. A table whose offsets
 * are not on 128-byte boundaries is no table (the walk ends there). Random damage: refused or listed, never a crash.
 *
 * VERSION 4 (arc-misc4): everything version 3 lists, the same; a bare version 5 bank with version 1's head whose PT headers
 * carry the platform byte 05 (SSX Tricky's realitylpz.bnk: "PT" 05 00), which version 3 refuses, as "00000000/<slot>.snd";
 * any platform byte in a version 4 head bank; modules and banks cut short refused with the exact message; random damage
 * refused (with that message only) or listed. */
#include "ptest.h"

extern const vg_plugin vg_plugin_eaabk;
extern const vg_plugin vg_plugin_eaabk2;
extern const vg_plugin vg_plugin_eaabk3;
extern const vg_plugin vg_plugin_eaabk4;
static const vg_plugin *P = &vg_plugin_eaabk;

static void w16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void w32(unsigned char *p, uint32_t v) { w16(p, v & 0xFFFF); w16(p + 2, v >> 16); }

typedef struct mem { char path[32]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;  /* (16: enough for every case here) */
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

/* ---- version 2 ---- */
static unsigned char Q[8192];
static size_t QN;
static void bank_at(unsigned char *b, uint32_t S, uint32_t d2, uint32_t d3, uint32_t d4)
{
    memcpy(b, "BNKl", 4); w16(b + 4, 5); w16(b + 6, 5); w32(b + 8, S);
    size_t at[3] = { 40, 80, 120 };
    uint32_t d[3] = { d2, d3, d4 };
    for (int i = 0; i < 3; ++i) { w32(b + 20 + 4 * (2 + i), (uint32_t)(at[i] - (20 + 4 * (2 + i)))); pt(b, at[i], 100 + i, d[i], 0); }
    for (uint32_t k = 208; k < S; ++k) b[k] = (unsigned char)(k * 13 + 1);
}
static size_t block(unsigned char *p, const char *tag, uint32_t n) { memcpy(p, tag, 4); w32(p + 4, n); for (uint32_t k = 8; k < n; ++k) p[k] = (unsigned char)(k * 5 + 9); return n; }
static size_t make2(void)
{
    memset(Q, 0, sizeof Q);
    bank_at(Q, 2000, 208, 700, 1500);
    unsigned char *t = Q + 2048;
    w32(t, 2); w32(t + 4, 128); w32(t + 8, 384);
    size_t p = 128;
    p += block(t + p, "SCHl", 16); p += block(t + p, "SCCl", 12); p += block(t + p, "SCDl", 100); p += block(t + p, "SCEl", 8);
    p = 384;
    p += block(t + p, "SCHl", 16); p += block(t + p, "SCDl", 40); p += block(t + p, "SCEl", 8);
    bank_at(Q + 2560, 1800, 208, 700, 1500);
    for (int k = 0; k < 64; ++k) Q[4480 + k] = (unsigned char)(0xE0 + k);
    QN = 4544;
    return QN;
}
static int list2(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return vg_plugin_eaabk2.list(&r, on_member, L, err, errlen);
}
static int recog2(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return vg_plugin_eaabk2.recognise(&r); }
static const mem *find2(const lst *L, const char *path) { for (size_t i = 0; i < L->n; ++i) if (!strcmp(L->m[i].path, path)) return &L->m[i]; return NULL; }

static void test_v2(void)
{
    lst L, L1;
    char err[256] = "";
    const mem *x;
    /* an ABKC module: version 1's members */
    size_t n = make(208, 700, 1500, 0);
    CHECK(recog2(A, n) == 1 && list2(A, n, &L, err, sizeof err) == VG_OK && list(A, n, &L1, err, sizeof err) == VG_OK && L.n == L1.n);
    for (size_t i = 0; i < L.n && i < L1.n; ++i) CHECK(!strcmp(L.m[i].path, L1.m[i].path) && L.m[i].at == L1.m[i].at && L.m[i].size == L1.m[i].size);
    /* bare banks */
    n = make2();
    CHECK(recog(Q, n) == 0 && recog2(Q, n) == 1);
    CHECK(list2(Q, n, &L, err, sizeof err) == VG_OK);
    CHECK(L.n == 3 + 8);   /* three folders, eight members */
    CHECK((x = find2(&L, "00000000")) && x->size == 0);
    CHECK((x = find2(&L, "00000000/2.snd")) && x->at == 208 && x->size == 492);
    CHECK((x = find2(&L, "00000000/4.snd")) && x->at == 1500 && x->size == 500);
    CHECK((x = find2(&L, "00000800/0.asf")) && x->at == 2048 + 128 && x->size == 136);
    CHECK((x = find2(&L, "00000800/1.asf")) && x->at == 2048 + 384 && x->size == 64);
    CHECK((x = find2(&L, "00000a00/3.snd")) && x->at == 2560 + 700 && x->size == 800);
    CHECK((x = find2(&L, "00000a00/4.snd")) && x->at == 2560 + 1500 && x->size == 300);
    for (size_t i = 1; i < L.n; ++i) CHECK(strcmp(L.m[i - 1].path, L.m[i].path) < 0);
    /* the end of the walk: the junk (a count of 0xE3E2E1E0) is no table; the file's end after a bank */
    CHECK(recog2(Q, 4360) == 1 && list2(Q, 4360, &L, err, sizeof err) == VG_OK && L.n == 11);
    /* a table not on 128-byte offsets: no table, the walk ends before it */
    n = make2(); w32(Q + 2048 + 4, 120);
    CHECK(list2(Q, n, &L, err, sizeof err) == VG_OK && L.n == 1 + 3);
    n = make2(); memcpy(Q + 2048 + 128, "SCHx", 4);
    CHECK(list2(Q, n, &L, err, sizeof err) == VG_OK && L.n == 1 + 3);   /* (no "SCHl" at its first offset: no table) */
    /* refused */
    n = make2(); memcpy(Q + 2048 + 384 + 56, "XXXX", 4);
    CHECK(recog2(Q, n) == 0 && list2(Q, n, &L, err, sizeof err) == VG_ERR && strstr(err, "stream table at 2048: stream 1"));
    n = make2(); w32(Q + 2048 + 128 + 28 + 4, 400);
    CHECK(recog2(Q, n) == 0 && list2(Q, n, &L, err, sizeof err) == VG_ERR && strstr(err, "stream 0"));
    n = make2(); memcpy(Q + 2048 + 128 + 16, "SCHl", 4);
    CHECK(recog2(Q, n) == 0 && list2(Q, n, &L, err, sizeof err) == VG_ERR && strstr(err, "stream 0"));   /* (a second header block) */
    n = make2(); w32(Q + 2048 + 156 + 4, 300); memcpy(Q + 2048 + 456, "SCEl", 4); w32(Q + 2048 + 460, 8);   /* (stream 0 runs over stream 1's start) */
    CHECK(recog2(Q, n) == 0 && list2(Q, n, &L, err, sizeof err) == VG_ERR && strstr(err, "stream 0 does not run"));
    n = make2(); Q[2560 + 80] = 'Q';
    CHECK(recog2(Q, n) == 0 && list2(Q, n, &L, err, sizeof err) == VG_ERR && strstr(err, "PT patch"));
    n = make2(); Q[0] = 'b';
    CHECK(recog2(Q, n) == 0 && list2(Q, n, &L, err, sizeof err) == VG_ERR);
    n = make2(); w32(Q + 2560 + 8, 64u << 20 | 1);
    CHECK(recog2(Q, n) == 0 && list2(Q, n, &L, err, sizeof err) == VG_ERR && strstr(err, "larger"));
    /* random damage */
    n = make2();
    unsigned char *y = malloc(n);
    uint64_t s = 0x2545F4914F6CDD1Dull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 5000; it++) {
        memcpy(y, Q, n);
        for (int j = 0; j < 1 + it % 4; j++) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            const size_t at = (s >> 8) % 4 == 0 ? (s >> 12) % 200 : (s >> 8) % 4 == 1 ? 2048 + (s >> 12) % 520 : (s >> 8) % 4 == 2 ? 2560 + (s >> 12) % 200 : 4480 + (s >> 12) % 64;
            y[at] ^= (unsigned char)(1u << (s % 8));
        }
        if (recog2(y, n)) { if (list2(y, n, &L, err, sizeof err) == VG_OK || L.n >= 16) ok++; else bad++; }
    }
    fprintf(stderr, "version 2 random damage: %d listed, %d refused after recognised (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(y);
}

/* ---- version 3: a bare version 4 bank (Need for Speed: Porsche Unleashed) ---- */
static unsigned char V4[2048];
static size_t make4(uint32_t H, uint32_t D)
{
    memset(V4, 0, sizeof V4);
    memcpy(V4, "BNKl", 4); w16(V4 + 4, 4); w16(V4 + 6, 4); w32(V4 + 8, H); w32(V4 + 12, D);
    for (uint32_t k = H; k < H + D; ++k) V4[k] = (unsigned char)(k * 3 + 7);   /* (first, so that a small H keeps the headers) */
    /* the word at 16: FFFFFFFF; the slot table from 20: slot 0 FFFFFFFF, slot 1 0 (both empty); slots 2, 3 headers at 40
     * and 80 (slot 3's "PT" 07 00, as SSX Tricky's) */
    w32(V4 + 16, 0xFFFFFFFFu); w32(V4 + 20, 0xFFFFFFFFu);
    w32(V4 + 20 + 8, 40 - (20 + 8)); pt(V4, 40, 100, H, 0);
    w32(V4 + 20 + 12, 80 - (20 + 12)); pt(V4, 80, 101, H + 300, 0); V4[82] = 7;
    return H + D;
}
static int list3(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return vg_plugin_eaabk3.list(&r, on_member, L, err, errlen);
}
static int recog3(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return vg_plugin_eaabk3.recognise(&r); }
static void test_v3(void)
{
    lst L, L2;
    char err[256] = "";
    size_t n = make4(128, 1000);
    CHECK(recog2(V4, n) == 0 && recog3(V4, n) == 1);
    CHECK(list3(V4, n, &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK(L.n == 2 && !strcmp(L.m[0].path, "2.snd") && L.m[0].at == 128 && L.m[0].size == 300);
    CHECK(L.n == 2 && !strcmp(L.m[1].path, "3.snd") && L.m[1].at == 428 && L.m[1].size == 700);
    n = make4(128, 1000); CHECK(recog3(V4, n + 1) == 0 && list3(V4, n + 1, &L, err, sizeof err) == VG_ERR && strstr(err, "sizes"));
    n = make4(128, 1000); w32(V4 + 8, 20); w32(V4 + 12, (uint32_t)n - 20); CHECK(recog3(V4, n) == 0 && strstr((list3(V4, n, &L, err, sizeof err), err), "sizes"));   /* (headers smaller than the slot table) */
    n = make4(60, 1068);                    CHECK(recog3(V4, n) == 0 && list3(V4, n, &L, err, sizeof err) == VG_ERR && strstr(err, "after the headers"));
    n = make4(128, 1000); w16(V4 + 4, 5);   CHECK(recog3(V4, n) == 1);   /* (version 5 with the head's sizes adding up: SSX Tricky's) */
    n = make4(128, 1000); w16(V4 + 4, 5); w32(V4 + 12, 0); w32(V4 + 8, (uint32_t)n); CHECK(recog3(V4, n) == 0);   /* (version 1's head: read as version 2 reads it) */
    n = make4(128, 1000); w16(V4 + 4, 6);   CHECK(recog3(V4, n) == 0);
    n = make4(128, 1000); V4[82] = 8;       CHECK(recog3(V4, n) == 0);   /* ("PT" 08 00) */
    n = make4(128, 1000); w16(V4 + 4, 5); V4[82] = 0; CHECK(recog3(V4, n) == 1);
    n = make4(128, 1000); V4[41] = 'Q';     CHECK(recog3(V4, n) == 0 && strstr((list3(V4, n, &L, err, sizeof err), err), "PT patch"));
    /* everything version 2 lists, version 3 lists the same */
    n = make2();
    CHECK(recog3(Q, n) == 1 && list3(Q, n, &L, err, sizeof err) == VG_OK && list2(Q, n, &L2, err, sizeof err) == VG_OK && L.n == L2.n);
    n = make(208, 700, 1500, 0);
    CHECK(recog3(A, n) == 1 && list3(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
}


/* ---- version 4 ---- */
static int list4(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return vg_plugin_eaabk4.list(&r, on_member, L, err, errlen);
}
static int recog4(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return vg_plugin_eaabk4.recognise(&r); }
static int same_list(const lst *x, const lst *y)
{
    if (x->n != y->n) return 0;
    for (size_t i = 0; i < x->n; ++i) if (strcmp(x->m[i].path, y->m[i].path) || x->m[i].at != y->m[i].at || x->m[i].size != y->m[i].size) return 0;
    return 1;
}
/* realitylpz.bnk's layout: a bare version 5 bank with version 1's head (its size at 8, 0 at 12), 6 slots (0 and 3 empty),
 * "PT" 05 00 headers, the sounds after them */
static unsigned char R5[4096];
static size_t make_r5(void)
{
    memset(R5, 0, sizeof R5);
    const uint32_t S = 3000;
    memcpy(R5, "BNKl", 4); w16(R5 + 4, 5); w16(R5 + 6, 6); w32(R5 + 8, S);
    const size_t at[4] = { 60, 100, 140, 180 };
    const int slot[4] = { 1, 2, 4, 5 };
    const uint32_t data[4] = { 400, 1000, 1700, 2200 };
    for (int i = 0; i < 4; ++i) { w32(R5 + 20 + 4 * slot[i], (uint32_t)(at[i] - (20 + 4 * slot[i]))); pt(R5, at[i], 200 + i, data[i], 0); R5[at[i] + 2] = 5; }
    for (uint32_t k = 400; k < S; ++k) R5[k] = (unsigned char)(k * 11 + 3);
    return S;
}
static void test_v4(void)
{
    lst L, L3;
    char err[256] = "", want[128];
    /* SSX Tricky's realitylpz.bnk layout: refused by version 3, listed by version 4 */
    size_t n = make_r5();
    CHECK(recog3(R5, n) == 0 && list3(R5, n, &L3, err, sizeof err) == VG_ERR && strstr(err, "PT patch"));
    CHECK(recog4(R5, n) == 1);
    CHECK(list4(R5, n, &L, err, sizeof err) == VG_OK && L.n == 5);   /* (the bank's folder, then its four sounds) */
    CHECK(L.n == 5 && !strcmp(L.m[0].path, "00000000") && L.m[0].size == 0);
    CHECK(L.n == 5 && !strcmp(L.m[1].path, "00000000/1.snd") && L.m[1].at == 400 && L.m[1].size == 600);
    CHECK(L.n == 5 && !strcmp(L.m[2].path, "00000000/2.snd") && L.m[2].at == 1000 && L.m[2].size == 700);
    CHECK(L.n == 5 && !strcmp(L.m[3].path, "00000000/4.snd") && L.m[3].at == 1700 && L.m[3].size == 500);
    CHECK(L.n == 5 && !strcmp(L.m[4].path, "00000000/5.snd") && L.m[4].at == 2200 && L.m[4].size == 800);
    n = make_r5(); R5[60] = 'Q';            CHECK(recog4(R5, n) == 0 && list4(R5, n, &L, err, sizeof err) == VG_ERR && strstr(err, "PT patch"));
    n = make_r5(); R5[63] = 1;              CHECK(recog4(R5, n) == 0);   /* ("PT" 05 01: no PT header) */
    /* version 3's members, the same under version 4: an ABKC module, a file of bare banks and tables, version 4 heads */
    n = make(208, 700, 1500, 0);
    CHECK(recog4(A, n) == 1 && list4(A, n, &L, err, sizeof err) == VG_OK && list3(A, n, &L3, err, sizeof err) == VG_OK && same_list(&L, &L3) && L.n == 3);
    n = make2();
    CHECK(recog4(Q, n) == 1 && list4(Q, n, &L, err, sizeof err) == VG_OK && list3(Q, n, &L3, err, sizeof err) == VG_OK && same_list(&L, &L3) && L.n == 11);
    n = make4(128, 1000);
    CHECK(recog4(V4, n) == 1 && list4(V4, n, &L, err, sizeof err) == VG_OK && list3(V4, n, &L3, err, sizeof err) == VG_OK && same_list(&L, &L3) && L.n == 2);
    n = make4(128, 1000); V4[82] = 8;       CHECK(recog3(V4, n) == 0 && recog4(V4, n) == 1);   /* ("PT" 08 00: another platform) */
    n = make4(60, 1068);                    CHECK(recog4(V4, n) == 0 && list4(V4, n, &L, err, sizeof err) == VG_ERR && strstr(err, "after the headers"));
    /* cut short: a module's size, a bare bank's size, a version 4 head's two sizes */
    n = make(208, 700, 1500, 0); w32(A + 0x14, (uint32_t)n + 1);
    snprintf(want, sizeof want, "cut short: the format says %zu bytes, the file has %zu", n + 1, n);
    CHECK(recog(A, n) == 0 && recog4(A, n) == 1 && list4(A, n, &L, err, sizeof err) == VG_ERR && !strcmp(err, want));
    n = make(208, 700, 1500, 0); w32(A + B0 + 8, 2048 + 41);
    snprintf(want, sizeof want, "cut short: the format says %u bytes, the file has %zu", B0 + 2048 + 41, n);
    CHECK(recog4(A, n) == 1 && list4(A, n, &L, err, sizeof err) == VG_ERR && !strcmp(err, want));
    n = make_r5();
    snprintf(want, sizeof want, "cut short: the format says %zu bytes, the file has %zu", n, n - 100);
    CHECK(recog3(R5, n - 100) == 0 && recog4(R5, n - 100) == 1 && list4(R5, n - 100, &L, err, sizeof err) == VG_ERR && !strcmp(err, want));
    n = make4(128, 1000);
    snprintf(want, sizeof want, "cut short: the format says %zu bytes, the file has %zu", n, n - 1);
    CHECK(recog4(V4, n - 1) == 1 && list4(V4, n - 1, &L, err, sizeof err) == VG_ERR && !strcmp(err, want));
    CHECK(recog4(V4, 12) == 0);
    /* random damage: listed, or refused with the cut-short message only when recognised */
    n = make_r5();
    unsigned char *x = malloc(n);
    uint64_t s = 0x1234567887654321ull;
    int ok = 0, cut = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, R5, n);
        for (int j = 0; j < 1 + it % 5; j++) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            x[(s >> 12) % 240] ^= (unsigned char)(1u << (s % 8));
        }
        if (recog4(x, n)) {
            if (list4(x, n, &L, err, sizeof err) == VG_OK) ok++;
            else if (strstr(err, "cut short: the format says ") == err) cut++;
            else bad++;
        }
    }
    fprintf(stderr, "version 4, random damage: %d listed, %d cut short, %d refused otherwise (no crash)\n", ok, cut, bad);
    CHECK(bad == 0 && ok > 0);
    free(x);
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
            const vg_plugin *Q2 = &vg_plugin_eaabk4;
            int ok = Q2->recognise(&r) == 1 && Q2->list(&r, show, NULL, err, sizeof err) == VG_OK;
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
    test_v2();
    test_v3();
    test_v4();
    return PTEST_DONE();
}
