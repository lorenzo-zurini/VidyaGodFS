/* test_wholefile.c - the "header around whole files" plugins (src/plugins/wholefile.c), each listed.
 *
 * Per plugin a synthetic container as the game's, every member's name and range checked; then damage that must not be
 * recognised (another magic, an inner file cut short or running past the end, a size word that disagrees) and random
 * damage that must never crash it. Extra arguments: "<PLUGIN> <file>[@@<offset>:<length>] ..." real containers (a
 * stretch of a file read in place), each must be recognised by that plugin and list; the members are printed. */
#include "ptest.h"

#include <fcntl.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_nwnbmu, vg_plugin_bof4bgm, vg_plugin_i76gpw, vg_plugin_rsdogg, vg_plugin_uesound, vg_plugin_shimsdb, vg_plugin_arxtea, vg_plugin_mp2agsc;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[64]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE || L->n >= 64) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const vg_plugin *P, const unsigned char *a, size_t n, lst *L)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    char err[256];
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, sizeof err);
}
static int recog(const vg_plugin *P, const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

/* random damage over [from, n): never a crash; listing agrees with recognising */
static void fuzz(const vg_plugin *P, const unsigned char *a, size_t n, size_t from)
{
    unsigned char *x = malloc(n);
    uint64_t s = 0x9E3779B97F4A7C15ull ^ n;
    int ok = 0, bad = 0;
    lst L;
    for (int it = 0; it < 2000; it++) {
        memcpy(x, a, n);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[from + (s >> 8) % (n - from)] ^= (unsigned char)(1u << (s % 8)); }
        int r = recog(P, x, n), l = list(P, x, n, &L) == VG_OK;
        CHECK(r == l);
        if (l) ok++; else bad++;
    }
    fprintf(stderr, "  %s random damage: %d listed, %d refused (no crash)\n", P->name, ok, bad);
    free(x);
}

static unsigned char A[1 << 16], X[1 << 16];

/* a RIFF WAVE file of n data bytes at p: its length */
static size_t wav(unsigned char *p, size_t n, int seed)
{
    memcpy(p, "RIFF", 4); w32(p + 4, (uint32_t)(4 + 8 + n)); memcpy(p + 8, "WAVEdata", 8); w32(p + 16, (uint32_t)n);
    for (size_t k = 0; k < n; ++k) p[20 + k] = (unsigned char)(k * 7 + seed);
    return 20 + n;
}

/* an MPEG-1 layer III frame stream of k frames of 417 bytes (128 kbit/s, 44.1 kHz) and an ID3v1 tag */
static size_t mp3(unsigned char *p, int k, int seed)
{
    size_t n = 0;
    for (int f = 0; f < k; ++f) {
        p[n] = 0xFF; p[n + 1] = 0xFB; p[n + 2] = 0x90; p[n + 3] = 0x44;
        for (int i = 4; i < 417; ++i) p[n + i] = (unsigned char)(i * 13 + f + seed);
        n += 417;
    }
    memcpy(p + n, "TAG", 3); memset(p + n + 3, ' ', 125);
    return n + 128;
}

static void t_nwnbmu(void)
{
    const vg_plugin *P = &vg_plugin_nwnbmu;
    lst L;
    memcpy(A, "BMU V1.0", 8);
    size_t n = 8 + mp3(A + 8, 3, 1);
    CHECK(recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && L.n == 1);
    const mem *m;
    CHECK((m = find(&L, "data.mp3")) && m->at == 8 && m->size == n - 8 && m->nx == 1);
    memcpy(X, A, n); X[4] = '2';                 CHECK(recog(P, X, n) == 0 && list(P, X, n, &L) == VG_ERR);
    CHECK(recog(P, A, 8) == 0);
    fuzz(P, A, n, 0);
}

static void t_bof4bgm(void)
{
    const vg_plugin *P = &vg_plugin_bof4bgm;
    lst L;
    memset(A, 0, 64);
    size_t pos = 48, at[3], sz[3];
    const uint32_t ids[3] = { 0x008E6E00, 0x008C6E01, 0x005D6E02 };
    for (int i = 0; i < 3; ++i) {
        at[i] = pos; sz[i] = mp3(A + pos, 2 + i, i);
        w32(A + 16 * i, i == 2 ? 0x30 : 0x31); w32(A + 16 * i + 4, ids[i]); w32(A + 16 * i + 8, (uint32_t)at[i]); w32(A + 16 * i + 12, (uint32_t)sz[i]);
        pos += sz[i];
    }
    size_t n = pos;
    CHECK(recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && L.n == 3);
    const mem *m;
    CHECK((m = find(&L, "00_008e6e00.mp3")) && m->at == 48 && m->size == sz[0]);
    CHECK((m = find(&L, "02_005d6e02.mp3")) && m->at == at[2] && m->size == sz[2]);
    memcpy(X, A, n); w32(X + 16 + 12, (uint32_t)sz[1] - 1);   CHECK(recog(P, X, n) == 0);   /* (a gap before the third) */
    memcpy(X, A, n); w32(X + 32 + 12, (uint32_t)sz[2] + 1);   CHECK(recog(P, X, n) == 0);   /* (past the end) */
    memcpy(X, A, n); X[at[1]] = 0x00;                         CHECK(recog(P, X, n) == 0);   /* (no MPEG frame) */
    memcpy(X, A, n); w32(X + 16, 0x22);                       CHECK(recog(P, X, n) == 0);
    memcpy(X, A, n); w32(X + 16, 0x32);                       CHECK(recog(P, X, n) == 0);
    CHECK(recog(P, A, n - 1) == 0);
    memcpy(X, A, n); X[n] = 0;                                CHECK(recog(P, X, n + 1) == 0);   /* (a byte after the last) */
    fuzz(P, A, n, 0);
}

static void t_i76gpw(void)
{
    const vg_plugin *P = &vg_plugin_i76gpw;
    lst L;
    memcpy(A, "GAS0", 4); memset(A + 4, 0xFF, 24); w32(A + 4, 60);
    size_t w = wav(A + 28, 101, 3);           /* (an odd size: a pad byte after it) */
    A[28 + w] = 0;
    CHECK(recog(P, A, 28 + w) == 1 && list(P, A, 28 + w, &L) == VG_OK && L.n == 1 && L.m[0].at == 28 && L.m[0].size == w);
    CHECK(recog(P, A, 28 + w + 1) == 1 && list(P, A, 28 + w + 1, &L) == VG_OK && L.m[0].size == w + 1);
    CHECK(recog(P, A, 28 + w + 2) == 0);      /* (a byte more than the pad) */
    memcpy(X, A, 28 + w); memcpy(X + 36, "WAVX", 4);  CHECK(recog(P, X, 28 + w) == 0);
    memcpy(X, A, 28 + w); X[0] = 'g';                 CHECK(recog(P, X, 28 + w) == 0 && list(P, X, 28 + w, &L) == VG_ERR);
    CHECK(recog(P, A, 28 + w - 1) == 0);
    fuzz(P, A, 28 + w, 0);
}

/* an Ogg stream of k pages (one serial), the last with the end-of-stream flag: its length */
static size_t ogg(unsigned char *p, int k, int seed)
{
    size_t n = 0;
    for (int g = 0; g < k; ++g) {
        memcpy(p + n, "OggS", 4); p[n + 4] = 0; p[n + 5] = (unsigned char)(g == 0 ? 2 : g == k - 1 ? 4 : 0);
        memset(p + n + 6, 0, 20); w32(p + n + 14, 0x1234); w32(p + n + 18, (uint32_t)g);
        p[n + 26] = 2; p[n + 27] = 255; p[n + 28] = (unsigned char)(10 + g + seed);
        size_t body = 255 + 10 + g + seed;
        for (size_t i = 0; i < body; ++i) p[n + 29 + i] = (unsigned char)(i * 5 + g);
        n += 29 + body;
    }
    return n;
}

static void t_rsdogg(void)
{
    const vg_plugin *P = &vg_plugin_rsdogg;
    lst L;
    memset(A, 0x2A, 2048); memcpy(A, "RSD6OOGV", 8); w32(A + 8, 1); w32(A + 12, 16);
    size_t o = ogg(A + 2048, 4, 1), n = 2048 + o;
    CHECK(recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && L.n == 1);
    const mem *m;
    CHECK((m = find(&L, "data.ogg")) && m->at == 2048 && m->size == o);
    memcpy(X, A, n); X[4] = 'P';                     CHECK(recog(P, X, n) == 0);   /* (RSD6PCM: no Ogg) */
    memcpy(X, A, n); X[2048 + 3] = 'T';              CHECK(recog(P, X, n) == 0 && list(P, X, n, &L) == VG_ERR);
    memcpy(X, A, n); X[n - (29 + 255 + 10 + 3 + 1) + 5] = 0;   /* (the last page loses its end flag) */
    CHECK(recog(P, X, n) == 0);
    CHECK(recog(P, A, n + 1) == 0 && recog(P, A, n - 1) == 0);
    fuzz(P, A, n, 2040);
}

/* an Unreal compact index of v at p: its length */
static size_t ci(unsigned char *p, uint32_t v)
{
    size_t k = 0;
    p[k] = (unsigned char)(v & 0x3F);
    v >>= 6;
    if (v) p[k] |= 0x40;
    for (++k; v; ++k) { p[k] = (unsigned char)(v & 0x7F); v >>= 7; if (v) p[k] |= 0x80; }
    return k;
}

static void t_uesound(void)
{
    const vg_plugin *P = &vg_plugin_uesound;
    lst L;
    /* Unreal II: None, the format, a 32-bit position, the length, a RIFF WAVE file */
    unsigned char w[600];
    size_t wn = wav(w, 500, 9);
    size_t n = 0;
    A[n++] = 0x00; A[n++] = 0x01; w32(A + n, 0x1762B0); n += 4;
    size_t h = n + ci(A + n, (uint32_t)wn);
    memcpy(A + h, w, wn); n = h + wn;
    CHECK(h == 8 && recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && L.n == 1);
    const mem *m;
    CHECK((m = find(&L, "data.wav")) && m->at == h && m->size == wn);
    CHECK(recog(P, A, n + 1) == 0 && recog(P, A, n - 1) == 0);
    memcpy(X, A, n); memcpy(X + h, "RIFX", 4);       CHECK(recog(P, X, n) == 0 && list(P, X, n, &L) == VG_ERR);
    fuzz(P, A, n, 0);
    /* a Music export of an older package: a byte, the format, the length, an Impulse Tracker module */
    n = 0; A[n++] = 0x01; A[n++] = 0x00;
    h = n + ci(A + n, 9000);
    memcpy(A + h, "IMPM", 4); for (size_t k = 4; k < 9000; ++k) A[h + k] = (unsigned char)(k * 3);
    n = h + 9000;
    CHECK(h == 5 && recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && (m = find(&L, "data.it")) && m->at == 5 && m->size == 9000);
    /* a ProTracker module, found by "M.K." at 1,080 */
    memcpy(A + h, "song", 4); memcpy(A + h + 1080, "M.K.", 4);
    CHECK(list(P, A, n, &L) == VG_OK && find(&L, "data.mod"));
    memcpy(A + h + 1080, "M.X.", 4);                 CHECK(recog(P, A, n) == 0);
}

static size_t tag(unsigned char *p, uint16_t t, const void *data, uint32_t n)
{
    p[0] = (unsigned char)t; p[1] = (unsigned char)(t >> 8);
    if ((t >> 12) >= 7) { w32(p + 2, n); memcpy(p + 6, data, n); return 6 + n; }
    memcpy(p + 2, data, n); return 2 + n;
}

static void t_shimsdb(void)
{
    const vg_plugin *P = &vg_plugin_shimsdb;
    lst L;
    static const unsigned char cfbm[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    unsigned char cf[600], pe[200], lb[2000], db[4000], st[200];
    memset(cf, 0x11, sizeof cf); memcpy(cf, cfbm, 8);
    memset(pe, 0, sizeof pe); pe[0] = 'M'; pe[1] = 'Z'; w32(pe + 60, 128); memcpy(pe + 128, "PE\0\0", 4);
    /* the string table: two items, "a.mst" at 6 from the table's tag, "shim.dll" after it */
    size_t sn = 0;
    unsigned char u[40];
    const char *names[2] = { "a.mst", "shim.dll" };
    size_t ref[2];
    for (int i = 0; i < 2; ++i) {
        size_t k = strlen(names[i]);
        for (size_t j = 0; j <= k; ++j) { u[2 * j] = (unsigned char)(j < k ? names[i][j] : 0); u[2 * j + 1] = 0; }
        ref[i] = 6 + sn;
        sn += tag(st + sn, 0x8801, u, (uint32_t)(2 * k + 2));
    }
    /* the database: a 0x700C list (name a.mst, the CFB), a 0x7002 list holding a 0x700C list (a dword, the program, its
     * name after it), and a 64-byte binary that is no file */
    size_t dn = 0, ln = 0;
    unsigned char r[4];
    w32(r, 0); /* (filled below) */
    size_t cfat, peat;
    ln = 0; w32(r, 0); ln += tag(lb + ln, 0x6001, r, 4); cfat = ln + 6; ln += tag(lb + ln, 0x9003, cf, sizeof cf);
    dn += tag(db + dn, 0x700C, lb, (uint32_t)ln);
    size_t first_list_ref = 6 + 2;                                    /* (where the reference's bytes are in db) */
    unsigned char inner[600], outer[700];
    size_t in = 0, on = 0;
    w32(r, 7); in += tag(inner + in, 0x4001, r, 4); peat = in + 6; in += tag(inner + in, 0x9008, pe, sizeof pe);
    size_t second_ref = in + 2; in += tag(inner + in, 0x6001, r, 4);
    on += tag(outer + on, 0x700C, inner, (uint32_t)in);
    size_t inner_at = dn + 6 + 6;                                     /* (the inner list's bytes in db) */
    dn += tag(db + dn, 0x7002, outer, (uint32_t)on);
    unsigned char junk[64]; memset(junk, 0x42, 64);
    dn += tag(db + dn, 0x9010, junk, 64);
    size_t n = 0;
    w32(A, 2); w32(A + 4, 0x2A41); memcpy(A + 8, "sdbf", 4); n = 12;
    size_t db_at = n + 6;
    n += tag(A + n, 0x7001, db, (uint32_t)dn);
    size_t st_at = n;
    n += tag(A + n, 0x7801, st, (uint32_t)sn);
    w32(A + db_at + first_list_ref, (uint32_t)ref[0]);
    w32(A + db_at + inner_at + second_ref, (uint32_t)ref[1]);
    (void)st_at;
    CHECK(recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && L.n == 2);
    const mem *m;
    CHECK((m = find(&L, "a.mst")) && m->at == db_at + 6 + cfat && m->size == sizeof cf);
    CHECK((m = find(&L, "shim.dll")) && m->at == db_at + inner_at + peat && m->size == sizeof pe);
    /* a reference to no string: the offset's name */
    memcpy(X, A, n); w32(X + db_at + first_list_ref, 3);
    char nm[32]; snprintf(nm, sizeof nm, "%08zu.cfb", db_at + 6 + cfat);
    CHECK(list(P, X, n, &L) == VG_OK && find(&L, nm));
    memcpy(X, A, n); X[8] = 'S';                        CHECK(recog(P, X, n) == 0);
    memcpy(X, A, n); w32(X + 14, (uint32_t)dn + 1);     CHECK(recog(P, X, n) == 0);   /* (the database past the end) */
    CHECK(recog(P, A, n - 1) == 0);
    memcpy(X, A, n); X[db_at + 6 + cfat + 5] = 0;       /* (D0 CF 11 E0 but not the rest of the magic: no file) */
    CHECK(list(P, X, n, &L) == VG_OK && L.n == 1 && find(&L, "shim.dll"));
    memcpy(X, A, n); X[db_at + 6 + cfat] = 0;           /* (no compound file: the program alone) */
    CHECK(list(P, X, n, &L) == VG_OK && L.n == 1 && find(&L, "shim.dll"));
    fuzz(P, A, n, 0);
}

static void t_arxtea(void)
{
    const vg_plugin *P = &vg_plugin_arxtea;
    lst L;
    memset(A, 0, 4000);
    memcpy(A, "Theo Animation File", 19);
    size_t n = 600, at[2], wl[2];
    const char *nm[2] = { "wooddoorclose", "bell/ring" };
    for (int i = 0; i < 2; ++i) {
        memset(A + n, 0, 256); memcpy(A + n, nm[i], strlen(nm[i])); n += 256;
        size_t k = wav(A + n + 4, 300 + 50 * i, i);
        memcpy(A + n + 4 + 40, "RIFF", 4);              /* (a "RIFF" inside the sound's own bytes) */
        /* and a whole RIFF WAVE file inside it with its own size before it: part of the sound, never a sound of its own */
        w32(A + n + 4 + 100, 12 + 20); memcpy(A + n + 4 + 104, "RIFF", 4); w32(A + n + 4 + 108, 4 + 20); memcpy(A + n + 4 + 112, "WAVE", 4);
        w32(A + n, (uint32_t)k); at[i] = n + 4; wl[i] = k; n += 4 + k;
        for (int j = 0; j < 77; ++j) A[n++] = (unsigned char)(j * 3);
    }
    CHECK(recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && L.n == 2);
    const mem *m;
    CHECK((m = find(&L, "00_wooddoorclose.wav")) && m->at == at[0] && m->size == wl[0]);
    CHECK((m = find(&L, "01_bell_ring.wav")) && m->at == at[1] && m->size == wl[1]);
    memcpy(X, A, n); w32(X + at[1] - 4, (uint32_t)wl[1] + 2);   /* (the size word disagrees: that sound is not one; the
                                                                   * whole RIFF file inside its bytes then is) */
    CHECK(list(P, X, n, &L) == VG_OK && L.n == 2 && !find(&L, "01_bell_ring.wav") && L.m[1].at == at[1] + 104 && L.m[1].size == 32);
    memcpy(X, A, n); X[0] = 't';                                CHECK(recog(P, X, n) == 0);
    memcpy(X, A, n); memcpy(X + 5, "Model", 5);                 CHECK(recog(P, X, n) == 0);   /* ("Theo Model File...") */
    CHECK(recog(P, A, at[0] + 20) == 0);                         /* (no whole sound) */
    fuzz(P, A, n, 0);
}

static void wbe32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

static void t_mp2agsc(void)
{
    const vg_plugin *P = &vg_plugin_mp2agsc;
    lst L;
    memset(A, 0, 2000);
    wbe32(A, 1); memcpy(A + 4, "Gibs", 5); A[9] = 0x02; A[10] = 0xB7;
    const uint32_t sz[4] = { 100, 40, 0, 700 };
    for (int k = 0; k < 4; ++k) wbe32(A + 11 + 4 * k, sz[k]);
    size_t n = 27 + 840;
    for (size_t k = 27; k < n; ++k) A[k] = (unsigned char)(k * 11);
    n += 29;                                  /* (the pak's padding) */
    CHECK(recog(P, A, n) == 1 && list(P, A, n, &L) == VG_OK && L.n == 3 && !find(&L, "Gibs.sdir"));
    const mem *m;
    CHECK((m = find(&L, "Gibs.pool")) && m->at == 27 && m->size == 100);
    CHECK((m = find(&L, "Gibs.proj")) && m->at == 127 && m->size == 40);
    CHECK((m = find(&L, "Gibs.samp")) && m->at == 167 && m->size == 700);
    CHECK(recog(P, A, n + 3) == 0 && recog(P, A, 27 + 839) == 0);
    memcpy(X, A, n); X[3] = 2;                CHECK(recog(P, X, n) == 0);
    memcpy(X, A, n); X[6] = 0x07;             CHECK(recog(P, X, n) == 0 && list(P, X, n, &L) == VG_ERR);
    /* no name: version 1, an empty name, the id and sizes moved up by 4 */
    memcpy(X, A, 4); X[4] = 0; memcpy(X + 5, A + 9, n - 9);
    CHECK(recog(P, X, n - 4) == 0);
    fuzz(P, A, n, 0);
}

/* ---- real files ---- */
typedef struct { int fd; uint64_t base; } fctx;
static int fread_at(void *ctx, uint64_t at, void *buf, size_t n)
{
    fctx *f = ctx;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(f->fd, (char *)buf + got, n - got, (off_t)(f->base + at + got));
        if (r <= 0) return VG_ERR;
        got += (size_t)r;
    }
    return VG_OK;
}
static int on_print(void *u, const vg_member *m)
{
    if (m->kind == VG_FILE) { fprintf(stderr, "    %s %llu at %llu\n", m->path, (unsigned long long)m->size, m->nextents ? (unsigned long long)m->extents[0].at : 0ull); ++*(size_t *)u; }
    return VG_OK;
}

int main(int argc, char **argv)
{
    if (argc > 2) {
        const vg_plugin *P = vg_plugin_find(argv[1], 1);
        CHECK(P != NULL);
        if (!P) return PTEST_DONE();
        for (int i = 2; i < argc; ++i) {
            char path[4096];
            snprintf(path, sizeof path, "%s", argv[i]);
            unsigned long long off = 0, len = 0;
            char *at = strstr(path, "@@");
            if (at) { *at = 0; sscanf(at + 2, "%llu:%llu", &off, &len); }
            fctx f = { open(path, O_RDONLY), off };
            CHECK(f.fd >= 0);
            if (f.fd < 0) continue;
            if (!at) len = (unsigned long long)lseek(f.fd, 0, SEEK_END);
            vg_reader r = { &f, len, fread_at };
            char err[256] = "";
            size_t k = 0;
            fprintf(stderr, "  %s (%llu bytes)\n", argv[i], len);
            int ok = P->recognise(&r) == 1 && P->list(&r, on_print, &k, err, sizeof err) == VG_OK && k > 0;
            CHECK(ok);
            if (!ok) fprintf(stderr, "    FAILED %s\n", err);
            close(f.fd);
        }
        return PTEST_DONE();
    }
    t_nwnbmu();
    t_bof4bgm();
    t_i76gpw();
    t_rsdogg();
    t_uesound();
    t_shimsdb();
    t_arxtea();
    t_mp2agsc();
    return PTEST_DONE();
}
