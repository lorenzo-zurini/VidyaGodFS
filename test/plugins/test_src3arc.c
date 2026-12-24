/* test_src3arc.c - the arc-src3 plugins (src/plugins/src3arc.c): DPIG, HWWXD, HWVCE, CRIBKS and COCXBD 2.
 *
 * Synthetic files laid out as the real ones:
 *   DPIG: a Descent II "PPIG" with a plain bitmap, an RLE bitmap (its size word), a bitmap whose wh_extra adds to its
 *     width and height, and two frames of an animation; a Descent pig with its game-data tables first, a large bitmap
 *     (dflags 128) and a sound. Checked: names, places and sizes; refused: a gap before the end, overlapping data, a bitmap
 *     past the end, another version, an RLE size under 4.
 *   HWWXD, HWVCE: chunk chains (three tracks; three lines, one with text). Refused: a chain that misses the end, a wrong tag,
 *     a size past the end, VCE pairs out of order.
 *   CRIBKS: a bank of 3 sounds in 2,048-byte units and its .ssh, and the same index at the end of a LevelDat.bin;
 *     refused: an index that leaves a gap, one shorter than the bank, a head of another size or version, an index not at
 *     the side's very end; never recognised by bytes.
 *   EASHPI: a set of three images out of table order, one with a chained block, one name with trailing spaces and two
 *     alike, after "Buy ERTS"; refused: a size field off the file's, an image inside the table, a chained block past its
 *     member, two images at one offset.
 *   PIKBUN: three records (one empty, a path with folders, a repeated name), a name filling its field (no NUL); refused:
 *     a walk that misses the end, an empty name, a size past the end, a type of 256.
 *   COCXBD 2: the PC layout listed as version 1 lists it; the Xbox layout's KNHC chunks with an XPR0 file in RESL behind
 *     0xCD padding, a false "XPR0" whose sizes are not 2,048 multiples skipped; refused: chunks that miss the end.
 * Random damage over each: refused or listed, never a crash.
 * Extra arguments: real files (each must be recognised and listed by one of the plugins; a .bks takes the .ssh of the
 * same name beside it, a level's Music.bks its LevelDat.bin); the member count, the bytes listed and the file's size are printed. */
#include "ptest.h"

#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_dpig, vg_plugin_hwwxd, vg_plugin_hwvce, vg_plugin_cribks, vg_plugin_cocxbd, vg_plugin_cocxbd2, vg_plugin_eashpi, vg_plugin_pikbun;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
static void w16(unsigned char *p, unsigned v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }

typedef struct mem { char path[96]; uint64_t size, at; uint32_t kind; } mem;
typedef struct lst { mem m[64]; size_t n, total; uint64_t bytes; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE) return VG_OK;
    L->bytes += m->size;
    L->total++;
    if (L->n >= 64) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0; x->kind = m->kind;
    return VG_OK;
}
static int list(const vg_plugin *P, const unsigned char *a, size_t n, lst *L)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    char err[256] = "";
    return P->list(&r, on_member, L, err, sizeof err);
}
static int list_side(const vg_plugin *P, const unsigned char *a, size_t n, const unsigned char *s, size_t sn, lst *L, char *err, size_t errlen)
{
    ptest_mem m, ms;
    vg_reader r[2] = { ptest_reader(&m, a, n), ptest_reader(&ms, s, sn) };
    memset(L, 0, sizeof *L);
    return P->list_sides(&r[0], &r[1], on_member, L, err, errlen);
}
static int recog(const vg_plugin *P, const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }
static const mem *find(const lst *L, const char *path)
{
    for (size_t i = 0; i < L->n; ++i) if (!strcmp(L->m[i].path, path)) return &L->m[i];
    return NULL;
}
static int has(const lst *L, const char *path, uint64_t at, uint64_t size)
{
    const mem *x = find(L, path);
    if (!x) fprintf(stderr, "  (no member %s)\n", path);
    else if (x->at != at || x->size != size) fprintf(stderr, "  (%s at %llu size %llu)\n", path, (unsigned long long)x->at, (unsigned long long)x->size);
    return x && x->at == at && x->size == size;
}

static unsigned rnd_state = 12345;
static unsigned rnd(void) { rnd_state = rnd_state * 1103515245u + 12345u; return rnd_state >> 8; }
static void damage(const vg_plugin *P, const unsigned char *a, size_t n)
{
    unsigned char *b = malloc(n);
    for (int k = 0; k < 400; ++k) {
        memcpy(b, a, n);
        int hits = 1 + (int)(rnd() % 4);
        for (int j = 0; j < hits; ++j) b[rnd() % n] = (unsigned char)rnd();
        size_t m = (rnd() % 5 == 0) ? rnd() % n : n;
        lst L;
        (void)recog(P, b, m);
        (void)list(P, b, m, &L);
    }
    free(b);
}

static unsigned char A[16384];

/* ---- DPIG ---- */

static void bm18(unsigned char *r, const char *name, unsigned dfl, unsigned w, unsigned h, unsigned ext, unsigned flags, uint32_t off)
{
    memset(r, 0, 18);
    memcpy(r, name, strlen(name));
    r[8] = (unsigned char)dfl; r[9] = (unsigned char)w; r[10] = (unsigned char)h; r[11] = (unsigned char)ext; r[12] = (unsigned char)flags;
    w32(r + 14, off);
}

/* a Descent II pig: 5 bitmaps; returns its size */
static size_t make_d2(unsigned char *a)
{
    memset(a, 0x55, 4096);
    memcpy(a, "PPIG", 4); w32(a + 4, 2); w32(a + 8, 5);
    const size_t base = 12 + 5 * 18;
    bm18(a + 12, "plain", 0, 4, 3, 0, 0, 0);               /* 12 bytes at 0 */
    bm18(a + 30, "rle", 0, 16, 16, 0, 8, 12);              /* RLE: size word 20 at 12 */
    w32(a + base + 12, 20);
    bm18(a + 48, "wide", 0, 1, 1, 0x01, 0, 32);           /* width 1 + 256, height 1: 257 bytes at 32 */
    bm18(a + 66, "anim", 64 | 0, 2, 2, 0, 0, 289);        /* frame 0: 4 bytes */
    bm18(a + 84, "anim", 64 | 1, 2, 2, 0, 0, 293);        /* frame 1: 4 bytes, ends at 297 */
    return base + 297;
}

static size_t make_d1(unsigned char *a)
{
    memset(a, 0x33, 4096);
    const uint32_t S = 40;                                  /* the game's tables in 4..40 */
    w32(a, S); w32(a + S, 2); w32(a + S + 4, 1);
    unsigned char *t = a + S + 8;
    const size_t base = S + 8 + 2 * 17 + 20;
    memset(t, 0, 2 * 17 + 20);
    memcpy(t, "big", 3); t[8] = 128; t[9] = 2; t[10] = 1; t[11] = 0; w32(t + 13, 0);   /* (2 + 256) x 1 = 258 */
    memcpy(t + 17, "eight888", 8); t[17 + 8] = 0; t[17 + 9] = 3; t[17 + 10] = 3; w32(t + 17 + 13, 258);   /* 9 bytes */
    memcpy(t + 34, "boom", 4); w32(t + 34 + 8, 50); w32(t + 34 + 12, 50); w32(t + 34 + 16, 267);
    return base + 317;
}

static void test_dpig(void)
{
    const vg_plugin *P = &vg_plugin_dpig;
    lst L;
    size_t n = make_d2(A);
    const uint64_t base = 12 + 5 * 18;
    CHECK(recog(P, A, n));
    CHECK(list(P, A, n, &L) == VG_OK);
    CHECK(L.n == 5);
    CHECK(has(&L, "bitmaps/plain.bm", base, 12));
    CHECK(has(&L, "bitmaps/rle.bm", base + 12, 20));
    CHECK(has(&L, "bitmaps/wide.bm", base + 32, 257));
    CHECK(has(&L, "bitmaps/anim.0.bm", base + 289, 4));
    CHECK(has(&L, "bitmaps/anim.1.bm", base + 293, 4));
    CHECK(!recog(P, A, n + 1));                             /* a byte past the last bitmap: a gap at the end */
    CHECK(!recog(P, A, n - 1));                             /* the last bitmap past the end */
    w32(A + 4, 1); CHECK(!recog(P, A, n)); w32(A + 4, 2);
    w32(A + 30 + 14, 8); CHECK(!recog(P, A, n)); w32(A + 30 + 14, 12);     /* overlapping the plain one */
    w32(A + base + 12, 3); CHECK(!recog(P, A, n)); w32(A + base + 12, 20); /* an RLE size under its own word */
    w32(A + base + 12, 21); CHECK(!recog(P, A, n)); w32(A + base + 12, 20);/* overlapping the next */
    A[48 + 11] = 0x11; CHECK(!recog(P, A, n)); A[48 + 11] = 0x01;         /* height's extra bits too: past the end */
    CHECK(recog(P, A, n));
    damage(P, A, n);

    n = make_d1(A);
    const uint64_t b1 = 40 + 8 + 2 * 17 + 20;
    CHECK(recog(P, A, n));
    CHECK(list(P, A, n, &L) == VG_OK);
    CHECK(L.n == 3);
    CHECK(has(&L, "bitmaps/big.bm", b1, 258));
    CHECK(has(&L, "bitmaps/eight888.bm", b1 + 258, 9));
    CHECK(has(&L, "sounds/boom.raw", b1 + 267, 50));
    A[48 + 8] = 0; CHECK(!recog(P, A, n)); A[48 + 8] = 128;                 /* without the large flag: a gap */
    w32(A, 4000); CHECK(!recog(P, A, n)); w32(A, 40);
    w32(A + 40, 0); w32(A + 44, 0); CHECK(!recog(P, A, n));
    make_d1(A);
    damage(P, A, n);
}

/* ---- HWWXD, HWVCE ---- */

static size_t chunk(unsigned char *a, size_t at, const char *tag, const char *data, size_t n)
{
    memcpy(a + at, tag, 4); w32(a + at + 4, (uint32_t)n);
    memcpy(a + at + 8, data, n);
    return at + 8 + n;
}

static void test_hw(void)
{
    lst L;
    const vg_plugin *W = &vg_plugin_hwwxd, *V = &vg_plugin_hwvce;
    memcpy(A, "WXD1", 4); w32(A + 4, 0x12345678);
    size_t n = chunk(A, 8, "DATA", "aaaa", 4);
    n = chunk(A, n, "DATA", "", 0);
    n = chunk(A, n, "DATA", "cccccc", 6);
    CHECK(recog(W, A, n));
    CHECK(list(W, A, n, &L) == VG_OK);
    CHECK(L.n == 3);
    CHECK(has(&L, "000.dat", 16, 4));
    CHECK(has(&L, "001.dat", 0, 0));
    CHECK(has(&L, "002.dat", 36, 6));
    CHECK(!recog(W, A, n + 1));
    CHECK(!recog(W, A, n - 1));
    A[20] = 'X'; CHECK(!recog(W, A, n)); A[20] = 'D';
    CHECK(!recog(W, A, 8));
    CHECK(!recog(V, A, n));
    damage(W, A, n);

    memcpy(A, "VCE0", 4); w32(A + 4, 1);
    n = chunk(A, 8, "INFO", "", 0);
    n = chunk(A, n, "DATA", "12345", 5);
    n = chunk(A, n, "INFO", "Hello", 5);
    n = chunk(A, n, "DATA", "678", 3);
    n = chunk(A, n, "INFO", "", 0);
    n = chunk(A, n, "DATA", "9", 1);
    CHECK(recog(V, A, n));
    CHECK(list(V, A, n, &L) == VG_OK);
    CHECK(L.n == 4);
    CHECK(has(&L, "00000.dat", 24, 5));
    CHECK(has(&L, "00001.txt", 37, 5));
    CHECK(has(&L, "00001.dat", 50, 3));
    CHECK(has(&L, "00002.dat", 69, 1));
    CHECK(!find(&L, "00000.txt"));
    CHECK(!recog(V, A, n - 9));                             /* ends after an INFO */
    memcpy(A + 29, "DATA", 4); CHECK(!recog(V, A, n)); memcpy(A + 29, "INFO", 4);   /* two DATA in a row */
    w32(A + 20, 1u << 30); CHECK(!recog(V, A, n)); w32(A + 20, 5);
    CHECK(recog(V, A, n));
    CHECK(!recog(W, A, n));
    damage(V, A, n);
}

/* ---- CRIBKS ---- */

static unsigned char B[3 * 2048 + 5 * 2048];
static void test_bks(void)
{
    const vg_plugin *P = &vg_plugin_cribks;
    unsigned char s[32 + 3 * 8];
    memset(s, 0, sizeof s);
    memcpy(s, "\x00\x90\x6d\x8e\xaf\x5e\x5c\x4f", 8); w32(s + 12, 5); w32(s + 16, 0x4000); s[20] = 1; s[21] = 2; w16(s + 22, 3); w32(s + 24, 32);
    w16(s + 32, 0); w16(s + 34, 2); w16(s + 36, 32000);
    w16(s + 40, 2); w16(s + 42, 5); w16(s + 44, 22050);
    w16(s + 48, 7); w16(s + 50, 1); w16(s + 52, 24000);
    const size_t n = 8 * 2048;
    for (size_t i = 0; i < n; ++i) B[i] = (unsigned char)(i * 7);
    lst L;
    char err[256] = "";
    CHECK(!recog(P, B, n));
    CHECK(P->nsides == 1 && P->list == NULL && P->list_sides != NULL);
    CHECK(list_side(P, B, n, s, sizeof s, &L, err, sizeof err) == VG_OK);
    CHECK(L.n == 3);
    CHECK(has(&L, "0000.snd", 0, 2 * 2048));
    CHECK(has(&L, "0001.snd", 2 * 2048, 5 * 2048));
    CHECK(has(&L, "0002.snd", 7 * 2048, 2048));
    CHECK(list_side(P, B, n - 2048, s, sizeof s, &L, err, sizeof err) == VG_ERR);   /* the last sound past the bank */
    CHECK(list_side(P, B, n + 2048, s, sizeof s, &L, err, sizeof err) == VG_ERR);   /* the bank longer than its sounds */
    w16(s + 40, 3); CHECK(list_side(P, B, n, s, sizeof s, &L, err, sizeof err) == VG_ERR); w16(s + 40, 2);   /* a gap */
    CHECK(list_side(P, B, n, s, sizeof s - 8, &L, err, sizeof err) == VG_ERR);       /* the index shorter than its count */
    w32(s + 12, 6); CHECK(list_side(P, B, n, s, sizeof s, &L, err, sizeof err) == VG_ERR); w32(s + 12, 5);
    w16(s + 50, 0); CHECK(list_side(P, B, n, s, sizeof s, &L, err, sizeof err) == VG_ERR); w16(s + 50, 1);
    CHECK(list_side(P, B, n, s, sizeof s, &L, err, sizeof err) == VG_OK);
    /* a level's LevelDat.bin: other data, then the index last */
    static unsigned char ld[300 + sizeof s];
    memset(ld, 0, 300);
    w32(ld + 100, 5); w32(ld + 112, 32);                       /* (a decoy: no entry count, never at the end) */
    memcpy(ld + 300, s, sizeof s);
    CHECK(list_side(P, B, n, ld, sizeof ld, &L, err, sizeof err) == VG_OK && L.n == 3 && has(&L, "0001.snd", 2 * 2048, 5 * 2048));
    CHECK(list_side(P, B, n, ld, sizeof ld - 1, &L, err, sizeof err) == VG_ERR);  /* not at the very end */
    ld[300 + 12] = 6; CHECK(list_side(P, B, n, ld, sizeof ld, &L, err, sizeof err) == VG_ERR); ld[300 + 12] = 5;
    unsigned char d[sizeof s];
    for (int k = 0; k < 400; ++k) {
        memcpy(d, s, sizeof s);
        d[rnd() % sizeof d] = (unsigned char)rnd();
        (void)list_side(P, B, n, d, sizeof d, &L, err, sizeof err);
    }
}

/* ---- COCXBD 2 ---- */

static void test_cocxbd(void)
{
    const vg_plugin *P = &vg_plugin_cocxbd2, *P1 = &vg_plugin_cocxbd;
    lst L, L1;
    /* the PC layout: two DDS records and level data */
    memset(A, 0x11, 600);
    size_t at = 0;
    for (unsigned i = 0; i < 2; ++i) {
        w16(A + at, i); memcpy(A + at + 2, "DXT5", 4); w16(A + at + 6, 4); w16(A + at + 8, 4); w32(A + at + 10, 100);
        memcpy(A + at + 14, "DDS ", 4);
        at += 114;
    }
    size_t n = at + 50;
    CHECK(recog(P, A, n));
    CHECK(list(P, A, n, &L) == VG_OK && list(P1, A, n, &L1) == VG_OK);
    CHECK(L.n == 2 && L1.n == 2);
    CHECK(has(&L, "000.dds", 14, 100) && has(&L, "001.dds", 128, 100));
    CHECK(has(&L1, "001.dds", 128, 100));

    /* the Xbox layout */
    memset(A, 0, 9000);
    memcpy(A, "KNHC", 4); w32(A + 4, 1); w32(A + 8, 3);
    at = 12;
    memcpy(A + at, "RAHC", 4); w32(A + at + 4, 4); at += 12;
    const size_t resl = at;
    const uint32_t rn = 16 + 96 + 12 + 4096 + 7 + 2 * 2048 + 3;
    memcpy(A + at, "LSER", 4); w32(A + at + 4, rn);
    unsigned char *r = A + at + 8;
    memset(r, 0xAB, rn);
    memcpy(r + 16 + 96, "XPR0", 4); w32(r + 16 + 96 + 4, 1000); w32(r + 16 + 96 + 8, 12);   /* not 2,048 multiples: skipped */
    memset(r + 16, 0xCD, 96);
    memcpy(r + 2400, "XPR0", 4); w32(r + 2400 + 4, 2048 + 5); w32(r + 2400 + 8, 2048);      /* a total not a 2,048 multiple: skipped */
    const size_t x = 16 + 96 + 12 + 4096 + 7;
    memcpy(r + x, "XPR0", 4); w32(r + x + 4, 2 * 2048); w32(r + x + 8, 2048);
    memcpy(r + x + 100, "XPR0", 4); w32(r + x + 104, 2048); w32(r + x + 108, 2048);           /* inside the file: not another */
    at += 8 + rn;
    memcpy(A + at, "SYHP", 4); w32(A + at + 4, 20); at += 28;
    n = at;
    CHECK(recog(P, A, n));
    CHECK(!recog(P1, A, n));
    CHECK(list(P, A, n, &L) == VG_OK);
    CHECK(L.n == 1);
    CHECK(has(&L, "00.xpr", resl + 8 + x, 2 * 2048));
    CHECK(!recog(P, A, n + 1));
    CHECK(!recog(P, A, n - 1));
    w32(A + 8, 4); CHECK(!recog(P, A, n)); w32(A + 8, 3);
    w32(r + x + 4, 3 * 2048); CHECK(list(P, A, n, &L) == VG_OK && L.n == 1 && has(&L, "00.xpr", resl + 8 + x + 100, 2048)); w32(r + x + 4, 2 * 2048);
    A[12] = 'r'; CHECK(!recog(P, A, n)); A[12] = 'R';
    memcpy(A + resl, "CSER", 4); CHECK(list(P, A, n, &L) == VG_OK && L.n == 1 && has(&L, "00.xpr", resl + 8 + x, 2 * 2048));   /* common.xbd's RESC */
    memcpy(A + resl, "LSEX", 4); CHECK(list(P, A, n, &L) == VG_OK && L.n == 0);                                               /* no resource chunk */
    memcpy(A + resl, "LSER", 4);
    CHECK(recog(P, A, n));
    damage(P, A, n);
}

/* ---- EASHPI ---- */

static void test_shpi(void)
{
    const vg_plugin *P = &vg_plugin_eashpi;
    lst L;
    memset(A, 0, 1024);
    memcpy(A, "SHPI", 4); w32(A + 8, 3); memcpy(A + 12, "G359", 4);
    memcpy(A + 16, "tp00", 4); w32(A + 20, 200);
    memcpy(A + 24, "a   ", 4); w32(A + 28, 48);
    memcpy(A + 32, "tp00", 4); w32(A + 36, 100);
    memcpy(A + 40, "Buy ERTS", 8);
    A[48] = 0x7d; A[49] = 20;                                  /* a's chained block at 68 */
    A[100] = 0x78;
    A[200] = 0x6d;
    const size_t n = 260;
    w32(A + 4, (uint32_t)n);
    CHECK(recog(P, A, n));
    CHECK(list(P, A, n, &L) == VG_OK);
    CHECK(L.n == 3);
    CHECK(has(&L, "a", 48, 52));
    CHECK(has(&L, "tp00~2", 100, 100));
    CHECK(has(&L, "tp00", 200, 60));
    CHECK(!recog(P, A, n - 1));                             /* the size field is not the file's */
    w32(A + 28, 40); CHECK(!recog(P, A, n)); w32(A + 28, 48);  /* inside the table */
    A[49] = 60; CHECK(!recog(P, A, n)); A[49] = 20;             /* the chained block past its member */
    w32(A + 20, 100); CHECK(!recog(P, A, n)); w32(A + 20, 200);/* two at one offset: the first 0 bytes long */
    w32(A + 8, 0); CHECK(!recog(P, A, n)); w32(A + 8, 3);
    memset(A + 24, 0, 4); CHECK(list(P, A, n, &L) == VG_OK && has(&L, "0001", 48, 52)); memcpy(A + 24, "a   ", 4);
    CHECK(recog(P, A, n));
    damage(P, A, n);
}

/* ---- PIKBUN ---- */

static void wbe32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }
static size_t pik_rec(unsigned char *a, size_t at, const char *name, size_t nl, uint32_t sz)
{
    wbe32(a + at, 1); wbe32(a + at + 4, sz); wbe32(a + at + 8, (uint32_t)nl);
    memset(a + at + 12, 0, nl); memcpy(a + at + 12, name, strlen(name));
    memset(a + at + 12 + nl, 0x5A, sz);
    return at + 12 + nl + sz;
}
static void test_pikbun(void)
{
    const vg_plugin *P = &vg_plugin_pikbun;
    lst L;
    memset(A, 0, 1024);
    wbe32(A, 3);
    size_t n = pik_rec(A, 4, "screen/eng_tex/0p.bti", 24, 40);
    n = pik_rec(A, n, "empty.bti", 12, 0);
    n = pik_rec(A, n, "screen/eng_tex/0p.bti", 24, 7);
    CHECK(recog(P, A, n));
    CHECK(list(P, A, n, &L) == VG_OK);
    CHECK(L.n == 3);
    CHECK(has(&L, "screen/eng_tex/0p.bti", 40, 40));
    CHECK(has(&L, "empty.bti", 0, 0));
    CHECK(has(&L, "screen/eng_tex/0p.bti~2", n - 7, 7));
    CHECK(!recog(P, A, n + 1));
    CHECK(!recog(P, A, n - 1));
    A[3] = 4; CHECK(!recog(P, A, n)); A[3] = 3;
    memcpy(A + 16 + 21, "xyz", 3); CHECK(list(P, A, n, &L) == VG_OK && has(&L, "screen/eng_tex/0p.btixyz", 40, 40));   /* a name filling its field */
    memset(A + 16 + 21, 0, 3);
    A[16] = 0; CHECK(!recog(P, A, n)); A[16] = 's';                                     /* an empty name */
    A[4] = 1; CHECK(!recog(P, A, n)); A[4] = 0;                                         /* a type over 255 */
    A[7] = 0; A[6] = 1; CHECK(!recog(P, A, n)); A[6] = 0; A[7] = 1;
    CHECK(recog(P, A, n));
    damage(P, A, n);
}

/* ---- real files ---- */

typedef struct fr { int fd; } fr;
static int fr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    fr *f = ctx;
    size_t got = 0;
    while (got < n) {
        ssize_t k = pread(f->fd, (char *)buf + got, n - got, (off_t)(at + got));
        if (k <= 0) return VG_ERR;
        got += (size_t)k;
    }
    return VG_OK;
}
static int open_reader(const char *path, fr *f, vg_reader *r)
{
    struct stat st;
    f->fd = open(path, O_RDONLY);
    if (f->fd < 0 || fstat(f->fd, &st) != 0) return 0;
    r->ctx = f; r->size = (uint64_t)st.st_size; r->read = fr_read;
    return 1;
}

static void real(const char *path)
{
    fr f, fs;
    vg_reader r, rs;
    if (!open_reader(path, &f, &r)) { CHECK(!"real file opens"); return; }
    const vg_plugin *ps[] = { &vg_plugin_dpig, &vg_plugin_hwwxd, &vg_plugin_hwvce, &vg_plugin_cocxbd2, &vg_plugin_eashpi, &vg_plugin_pikbun };
    lst L;
    memset(&L, 0, sizeof L);
    char err[256] = "";
    const char *who = NULL;
    int rc = VG_ERR;
    size_t pl = strlen(path);
    if (pl > 4 && !strcasecmp(path + pl - 4, ".bks")) {
        char s[4096];
        snprintf(s, sizeof s, "%.*s.ssh", (int)(pl - 4), path);
        if (access(s, R_OK) != 0 && pl > 9 && !strcasecmp(path + pl - 9, "Music.bks"))
            snprintf(s, sizeof s, "%.*sLevelDat.bin", (int)(pl - 9), path);
        if (!open_reader(s, &fs, &rs)) { CHECK(!"the .ssh opens"); close(f.fd); return; }
        who = "CRIBKS";
        rc = vg_plugin_cribks.list_sides(&r, &rs, on_member, &L, err, sizeof err);
        close(fs.fd);
    } else {
        for (size_t i = 0; i < 6 && !who; ++i)
            if (ps[i]->recognise(&r)) { who = ps[i]->name; rc = ps[i]->list(&r, on_member, &L, err, sizeof err); }
    }
    CHECK(who != NULL && rc == VG_OK);
    fprintf(stderr, "  %s: %s %s, %zu members, %llu bytes listed of %llu\n", path, who ? who : "none", rc == VG_OK ? "listed" : err,
            L.total, (unsigned long long)L.bytes, (unsigned long long)r.size);
    close(f.fd);
}

int main(int argc, char **argv)
{
    test_dpig();
    test_hw();
    test_bks();
    test_cocxbd();
    test_shpi();
    test_pikbun();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
