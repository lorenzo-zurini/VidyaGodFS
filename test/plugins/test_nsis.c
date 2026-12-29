/* test_nsis.c - the NSIS plugin (Nullsoft Scriptable Install System installers). Installers are built here: a PE stub,
 * the firstheader at a multiple of 512, a header (blocks table, entries that SetOutPath and extract files, a string table
 * with NSIS 2's or NSIS 3's variable codes, ANSI or UTF-16), then the data non-solid (u32 sizes, bit 31 compressed) or
 * solid (one stream), compressed with zlib's deflate (raw), NSIS's bzip2 (bz2x_compress_nsis, also NSIS 2.0 beta's
 * framing) or LZMA (the SDK 4.x encoder at NSIS's settings, an end mark), then the CRC and an appended signature. Each
 * decodes and is made again bit for bit; its members are the files under the names the script gives them. An LZMA
 * stream another encoder made is kept (the per-stream fallback), the rest made again; a deflate stream zlib does not
 * make is still exact (tokens). Not recognised: no firstheader; damaged installers and records never crash.
 *
 * Version 2 (arc-lzmazoo; case_v2): known answers of 7-Zip 4.20's -m0=LZMA:a=2:fb=64 (the LZMA SDK 4.x's max mode,
 * lzma_sdk4max_encode) of five generated inputs; installers whose streams are in max mode made again (record_kept 0,
 * "VGNSIS02") where version 1 keeps them; version 1's exact cases under version 2; the stream another encoder made refuses
 * the installer under version 2 (no fallback); each version refuses the other's records.
 *
 * Extra arguments are real installers: each is decoded and made again bit for bit (by version 2; NSIS_V1 set: version 1),
 * and its members are printed. */
#include "ppe.h"
#include "bz2x.h"
#include "lzmaenc.h"

#include <zlib.h>

static const vg_plugin *P;

static unsigned char *find12(unsigned char *p, size_t n, const char *w)
{
    for (size_t i = 0; i + 12 <= n; ++i) if (memcmp(p + i, w, 12) == 0) return p + i;
    return NULL;
}

enum { C_ZLIB, C_BZIP2, C_BZIP2B, C_LZMA, C_LZMA_OTHER, C_STORED_ALL, C_LZMA_MAX };

static void compress_with(ptest_buf *o, int how, const unsigned char *d, size_t n)
{
    memset(o, 0, sizeof *o);
    if (how == C_ZLIB) {
        z_stream z;
        memset(&z, 0, sizeof z);
        deflateInit2(&z, 9, Z_DEFLATED, -15, 9, Z_DEFAULT_STRATEGY);
        size_t cap = deflateBound(&z, (uLong)n) + 16;
        unsigned char *b = malloc(cap);
        z.next_in = (unsigned char *)d; z.avail_in = (uInt)n; z.next_out = b; z.avail_out = (uInt)cap;
        deflate(&z, Z_FINISH);
        b_put(o, b, cap - z.avail_out);
        deflateEnd(&z);
        free(b);
    } else if (how == C_BZIP2 || how == C_BZIP2B) {
        bz2x_enc *e = bz2x_enc_new();
        size_t cap = BZ2X_BOUND(n) + 64;
        unsigned char *b = malloc(cap);
        size_t k = bz2x_compress_nsis(e, b, cap, d, n, 9, how == C_BZIP2B);
        b_put(o, b, k);
        free(b);
        bz2x_enc_free(e);
    } else {
        size_t cap = n + n / 2 + 1024, k = cap;
        unsigned char *b = malloc(cap);
        uint8_t pr[5];
        if (how == C_LZMA) lzma_sdk4_encode(d, n, 1u << 16, 3, 0, 2, 64, 1, 1, 4, 1, pr, b, &k);
        else if (how == C_LZMA_MAX) lzma_sdk4max_encode(d, n, 1u << 16, 3, 0, 2, 64, 1, pr, b, &k);
        else lzma_sdk920_encode(d, n, 1u << 16, 3, 0, 2, 32, 0, 0, 4, 1, pr, b, &k);   /* (fast mode: not NSIS's) */
        b_put(o, pr, 5);
        b_put(o, b, k);
        free(b);
    }
}

/* a header: 3 extracts (two into $INSTDIR\sub via SetOutPath, one to an absolute $PLUGINSDIR name), the strings in
 * `style` (0 NSIS 2 ANSI, 1 NSIS 3 ANSI, 2 NSIS 3 Unicode, 3 NSIS 2 ANSI with no variable: plain C:\Game and C:\Plug,
 * and a 0xfc byte escaped by NSIS 2's skip code 252); data offsets of the three files given */
static void make_header(ptest_buf *h, int style, const uint32_t *offs)
{
    memset(h, 0, sizeof *h);
    ptest_buf s = { 0 };
    uint32_t so[6];
    /* the strings: "", "$INSTDIR\sub", "a.txt", "b.bin", "$PLUGINSDIR\x.dll", "unused" */
    unsigned var = style == 0 ? 253 : style == 1 ? 3 : 0xE001;
#define S_CHAR(c) do { if (style == 2) b_u16(&s, (unsigned)(c)); else b_u8(&s, (unsigned)(c)); } while (0)
#define S_VAR(v) do { if (style == 3) { S_TEXT((v) == 21 ? "C:\\Game" : "C:\\Plug"); break; } S_CHAR(var); if (style == 2) b_u16(&s, 0x8000u | (v)); else { b_u8(&s, ((v) & 0x7f) | 0x80); b_u8(&s, (((v) >> 7) & 0x7f) | 0x80); } } while (0)
#define S_TEXT(t) do { for (const char *q = (t); *q; ++q) S_CHAR(*q); } while (0)
#define S_AT() (style == 2 ? (uint32_t)(s.n / 2) : (uint32_t)s.n)
    so[0] = S_AT(); S_CHAR(0);
    so[1] = S_AT(); S_VAR(21); S_TEXT("\\sub"); S_CHAR(0);
    so[2] = S_AT(); if (style == 3) S_TEXT("a\xfc\xfc.txt"); else S_TEXT("a.txt"); S_CHAR(0);   /* (NSIS 2: 0xfc escaped by 252) */
    so[3] = S_AT(); S_TEXT("b.bin"); S_CHAR(0);
    so[4] = S_AT(); S_VAR(26); S_TEXT("\\x.dll"); S_CHAR(0);
    so[5] = S_AT(); S_TEXT("unused"); S_CHAR(0);
    /* entries: CREATEDIR(path, 1), EXTRACTFILE(flags, name, offset, time, time, -1) x3, a DELETEFILE naming offset 0's
     * neighbour (an opcode 21 entry that must not win) */
    ptest_buf e = { 0 };
    uint32_t ent[][7] = {
        { 11, so[1], 1, 0, 0, 0, 0 },
        { 20, 0, so[2], offs[0], 0, 0, 0 },
        { 20, 0, so[3], offs[1], 0, 0, 0 },
        { 21, so[0], offs[0], 0, 0, 0, 0 },
        { 21, so[5], offs[0], 0, 0, 0, 0 },
        { 20, 0, so[4], offs[2], 0, 0, 0 },
        { 20, 0, so[2], offs[0], 0, 0, 0 },   /* the same data again: listed once */
        { 1, 0, 0, 0, 0, 0, 0 },
    };
    for (size_t i = 0; i < sizeof ent / sizeof ent[0]; ++i) for (int k = 0; k < 7; ++k) b_u32(&e, ent[i][k]);
    uint32_t hdr_n = 4 + 8 * 8 + 64;
    uint32_t ent_at = hdr_n, str_at = ent_at + (uint32_t)e.n, lang_at = str_at + (uint32_t)s.n;
    b_u32(h, 0);
    uint32_t blocks[8][2] = { { hdr_n, 0 }, { hdr_n, 0 }, { ent_at, (uint32_t)(sizeof ent / sizeof ent[0]) }, { str_at, 0 }, { lang_at, 0 },
                              { lang_at, 0 }, { 0, 0 }, { lang_at + 16, 0 } };
    for (int i = 0; i < 8; ++i) { b_u32(h, blocks[i][0]); b_u32(h, blocks[i][1]); }
    b_zeros(h, 64);
    b_put(h, e.p, e.n);
    b_put(h, s.p, s.n);
    b_zeros(h, 16);   /* a language table */
    free(e.p); free(s.p);
#undef S_CHAR
#undef S_VAR
#undef S_TEXT
#undef S_AT
}

static unsigned char F1[3000], F2[20000], F3[700];

static void files_init(void)
{
    for (size_t i = 0; i < sizeof F1; ++i) F1[i] = (unsigned char)("Readme text, repeated a little.\n"[i % 32]);
    for (size_t i = 0; i < sizeof F2; ++i) F2[i] = (unsigned char)(((i * 7 + (i >> 5)) & 0xff) ^ (i % 97 == 0 ? 0x5a : 0));
    for (size_t i = 0; i < sizeof F3; ++i) F3[i] = (unsigned char)(i < 2 ? (unsigned)"MZ"[i] : (unsigned)((i * 13) & 0xff));
}

/* An installer. solid: one stream; else blocks (file 2 stored when store2). how: the compressor; uninst: the
 * uninstaller flag; sig: bytes after the CRC */
static void make(ptest_buf *a, int how, int solid, int style, int store2, int sig)
{
    size_t E = ppe_make(a, 2, 0x900, NULL);
    while (a->n % 512) b_u8(a, 0xcc);   /* (the stub may end anywhere: the firstheader is at a multiple of 512) */
    b_zeros(a, 512);
    (void)E;
    const unsigned char *fd[3] = { F1, F2, F3 };
    const size_t fn[3] = { sizeof F1, sizeof F2, sizeof F3 };
    /* the data offsets: non-solid, each block's u32 from the data's start (after the header block); solid, the same in
     * the decoded stream */
    uint32_t offs[3];
    ptest_buf blk[3];
    uint32_t at = 0;
    for (int i = 0; i < 3; ++i) {
        offs[i] = at;
        if (!solid && how != C_STORED_ALL && !(store2 && i == 1)) compress_with(&blk[i], how, fd[i], fn[i]);
        else { memset(&blk[i], 0, sizeof blk[i]); b_put(&blk[i], fd[i], fn[i]); }
        at += 4 + (uint32_t)(solid ? fn[i] : blk[i].n);
    }
    ptest_buf h;
    make_header(&h, style, offs);
    ptest_buf body = { 0 };
    if (!solid) {
        ptest_buf hc = { 0 };
        if (how == C_STORED_ALL) { b_u32(&body, (uint32_t)h.n); b_put(&body, h.p, h.n); }
        else { compress_with(&hc, how, h.p, h.n); b_u32(&body, 0x80000000u | (uint32_t)hc.n); b_put(&body, hc.p, hc.n); }
        for (int i = 0; i < 3; ++i) {
            int comp = how != C_STORED_ALL && !(store2 && i == 1);
            b_u32(&body, (comp ? 0x80000000u : 0) | (uint32_t)blk[i].n);
            b_put(&body, blk[i].p, blk[i].n);
        }
        free(hc.p);
    } else {
        ptest_buf plain = { 0 };
        b_u32(&plain, (uint32_t)h.n); b_put(&plain, h.p, h.n);
        for (int i = 0; i < 3; ++i) { b_u32(&plain, (uint32_t)fn[i]); b_put(&plain, fd[i], fn[i]); }
        compress_with(&body, how, plain.p, plain.n);
        free(plain.p);
    }
    size_t fh = a->n;
    b_u32(a, 0); b_u32(a, 0xDEADBEEFu); b_put(a, "NullsoftInst", 12);
    b_u32(a, (uint32_t)h.n);
    b_u32(a, (uint32_t)(28 + body.n + 4));
    b_put(a, body.p, body.n);
    b_u32(a, (uint32_t)crc32(0L, a->p, (uInt)a->n));
    if (sig) { b_zeros(a, 8); b_put(a, "signature bytes", 15); }
    (void)fh;
    for (int i = 0; i < 3; ++i) free(blk[i].p);
    free(h.p); free(body.p);
}

static void check_one(const char *label, int how, int solid, int style, int store2, int sig, int expect_small)
{
    ptest_buf a, c, r;
    make(&a, how, solid, style, store2, sig);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, label, a.p, a.n, &c, &r, 30)) {
        listing l; char err[256] = "";
        int ok = ps_list(P, a.p, a.n, &l, err) == VG_OK;
        CHECK(ok && l.order_ok && l.parents_ok);
        if (!ok) fprintf(stderr, "  %s: list: %s\n", label, err);
        CHECK(ps_member_is(&l, "$INSTDIR/sub/a.txt", c.p, F1, sizeof F1));
        CHECK(ps_member_is(&l, "$INSTDIR/sub/b.bin", c.p, F2, sizeof F2));
        CHECK(ps_member_is(&l, "$PLUGINSDIR/x.dll", c.p, F3, sizeof F3));
        CHECK(ps_find(&l, "header.bin") && ps_find(&l, "stub.exe"));
        CHECK(l.n == 8);   /* stub.exe, header.bin, $INSTDIR, $INSTDIR/sub, two files, $PLUGINSDIR, x.dll */
        if (expect_small) CHECK(r.n < 600);
        else CHECK(r.n > 1000);   /* (a kept LZMA stream: its bytes in the record) */
        fprintf(stderr, "  %s: %zu bytes, %zu members, record %zu\n", label, a.n, l.n, r.n);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a.p);
}

static void cases(int ver)
{
    files_init();
    check_one("non-solid zlib, NSIS 2 names", C_ZLIB, 0, 0, 0, 0, 1);
    check_one("non-solid zlib, a stored file, a signature", C_ZLIB, 0, 1, 1, 1, 1);
    check_one("non-solid bzip2, NSIS 3 names", C_BZIP2, 0, 1, 0, 0, 1);
    check_one("non-solid bzip2 of NSIS 2.0's betas", C_BZIP2B, 0, 0, 0, 0, 1);
    check_one("non-solid LZMA, Unicode names", C_LZMA, 0, 2, 0, 0, 1);
    if (ver == 1) check_one("non-solid LZMA another encoder made (kept)", C_LZMA_OTHER, 0, 0, 0, 0, 0);
    check_one("solid LZMA", C_LZMA, 1, 1, 0, 0, 1);
    check_one("solid bzip2", C_BZIP2, 1, 2, 0, 1, 1);
    check_one("solid zlib", C_ZLIB, 1, 0, 0, 0, 1);
    check_one("all stored", C_STORED_ALL, 0, 0, 0, 0, 1);

    /* NSIS 2's codes when no variable code tells the version: the skip code 252 escapes a byte */
    {
        ptest_buf a, c, r;
        make(&a, C_ZLIB, 0, 3, 0, 0);
        char err[256] = "";
        listing l;
        if (ps_decode(P, a.p, a.n, &c, &r, err) == VG_OK && ps_list(P, a.p, a.n, &l, err) == VG_OK) {
            CHECK(ps_member_is(&l, "C:/Game/sub/a\xc3\xbc.txt", c.p, F1, sizeof F1));   /* (0xfc in Windows-1252: U+00FC) */
            CHECK(ps_member_is(&l, "C:/Plug/x.dll", c.p, F3, sizeof F3));
            ps_free_listing(&l);
        } else CHECK(0);
        free(c.p); free(r.p); free(a.p);
    }
    /* not recognised: the signature damaged, or the firstheader not at a multiple of 512 */
    {
        ptest_buf a;
        make(&a, C_ZLIB, 0, 0, 0, 0);
        unsigned char *q = find12(a.p, a.n, "NullsoftInst");
        CHECK(q != NULL);
        if (q) {
            q[3] ^= 0x20;
            CHECK(ps_recognise(P, a.p, a.n) == 0);
            q[3] ^= 0x20;
            q[-4] ^= 1;   /* (FH_SIG) */
            CHECK(ps_recognise(P, a.p, a.n) == 0);
            q[-4] ^= 1;
        }
        free(a.p);
    }
    /* a stored length past the end: refused, never a crash */
    {
        ptest_buf a, c, r;
        make(&a, C_ZLIB, 0, 0, 0, 0);
        unsigned char *q = find12(a.p, a.n, "NullsoftInst");
        p32(q + 16, (uint32_t)(a.n));   /* length_of_all_following_data past the end */
        char err[256] = "";
        CHECK(ps_decode(P, a.p, a.n, &c, &r, err) != VG_OK);
        free(c.p); free(r.p);
        free(a.p);
    }
    /* hostile containers and records */
    {
        ptest_buf a, c, r;
        make(&a, C_LZMA, 1, 0, 0, 0);
        ps_hostile_container(P, a.p, a.n, a.n, 60);
        char err[256] = "";
        if (ps_decode(P, a.p, a.n, &c, &r, err) == VG_OK) ps_hostile_record(P, &c, &r, a.n, r.n, 60);
        free(c.p); free(r.p);
        free(a.p);
        make(&a, C_BZIP2, 0, 1, 0, 0);
        ps_hostile_container(P, a.p, a.n, a.n, 60);
        free(a.p);
    }
}

/* text-like words, records with small counters, short runs of zeros and repeats (an input 7-Zip 4.20's max mode was run on) */
static void mx_input(unsigned char *d, size_t n, uint32_t seed)
{
    static const char *const W[] = { "the ", "game ", "setup ", "data\\", "file ", "install ", "Program ", "Files ", "sound ", "level ",
                                     "texture", ".dll", ".exe", "\r\n", "uninstall ", "registry ", "key ", "value ", "%s ", "0x" };
    uint32_t rs = seed;
#define RND() (rs = rs * 1103515245u + 12345u, rs >> 16)
    size_t i = 0;
    while (i < n) {
        const uint32_t k = RND() % 10;
        if (k < 5) { const char *w = W[RND() % 20]; const size_t l = strlen(w); for (size_t j = 0; j < l && i < n; ++j) d[i++] = (unsigned char)w[j]; }
        else if (k < 7) { const uint32_t v = RND(); for (int j = 0; j < 8 && i < n; ++j) d[i++] = (unsigned char)(j < 2 ? v >> (8 * j) : j == 4 ? 0x40 : 0); }
        else if (k < 8 && i > 300) {
            const size_t back = 1 + RND() % (i < 4000 ? i - 1 : 4000), l = 3 + RND() % 40;
            for (size_t j = 0; j < l && i < n; ++j) { d[i] = d[i - back]; i++; }
        }
        else if (k < 9) { const size_t l = 1 + RND() % 20; for (size_t j = 0; j < l && i < n; ++j) d[i++] = 0; }
        else d[i++] = (unsigned char)RND();
    }
#undef RND
}
/* random bytes and copies of earlier stretches (3 to 12 bytes, up to 60000 back): many distinct 3-byte strings, so the
 * finder's 3-byte heads collide */
static void rc_input(unsigned char *d, size_t n, uint32_t seed)
{
    uint32_t rs = seed;
#define RND() (rs = rs * 1103515245u + 12345u, rs >> 16)
    size_t i = 0;
    while (i < n) {
        const uint32_t k = RND() % 4;
        if (k < 2 || i < 100) d[i++] = (unsigned char)RND();
        else {
            const size_t back = 1 + RND() % (i < 60000 ? i - 1 : 60000), l = 3 + RND() % 10;
            for (size_t j = 0; j < l && i < n; ++j) { d[i] = d[i - back]; i++; }
        }
    }
#undef RND
}
/* records of a fixed stride (8, 12 or 16 bytes) whose fields change now and then: short reps and near ties */
static void rec_input(unsigned char *d, size_t n, uint32_t seed)
{
    uint32_t rs = seed;
    unsigned char rec[16] = { 0 };
#define RND() (rs = rs * 1103515245u + 12345u, rs >> 16)
    size_t i = 0;
    unsigned stride = 8 + 4 * (RND() % 3);
    while (i < n) {
        if (RND() % 50 == 0) stride = 8 + 4 * (RND() % 3);
        const unsigned ch = RND() % 4;
        for (unsigned k = 0; k < ch; ++k) {   /* (the value is drawn before the field it goes to) */
            const unsigned v = RND() % 7 == 0 ? (unsigned)RND() : (unsigned)(rec[0] + k);
            rec[RND() % stride] = (unsigned char)v;
        }
        for (unsigned k = 0; k < stride && i < n; ++k) d[i++] = rec[k];
    }
#undef RND
}
static uint64_t fnv64(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

static void case_v2(void)
{
    const vg_plugin *P1 = vg_plugin_find("NSIS", 1), *P2 = vg_plugin_find("NSIS", 2);
    CHECK(P1 && P2 && P2->record_kept);
    if (!P1 || !P2 || !P2->record_kept) return;
    char err[256] = "";
    /* known answers: 7-Zip 4.20's 7za a -m0=LZMA:a=2:fb=64:d=<dict> of generated inputs, the raw streams (no end mark)
     * taken out of its .7z files. The finder's rules show in rc_input's (a 3-byte table of 2^18; the 2-byte head not
     * measured on), the short rep's comparison in rec_input's, the first position's rules in mx_input 4's. */
    static const struct { int kind; uint32_t seed, n, dict; size_t len; uint64_t h; } K[] = {
        { 0, 1, 40000, 16, 9620, 0x342d1116497b3141ull }, { 0, 2, 40000, 16, 9519, 0x75d61fccd8614db6ull },
        { 0, 4, 40000, 16, 9535, 0x65054acff3362c4eull }, { 1, 2, 100000, 20, 42024, 0x443e557dd494f032ull },
        { 2, 1, 50000, 16, 6787, 0x29eadc87fd5a850cull },
    };
    for (size_t k = 0; k < sizeof K / sizeof K[0]; ++k) {
        unsigned char *d = malloc(K[k].n), *z = malloc(K[k].n + 4096), pr[5];
        size_t on = K[k].n + 4096;
        if (K[k].kind == 0) mx_input(d, K[k].n, K[k].seed);
        else if (K[k].kind == 1) rc_input(d, K[k].n, K[k].seed);
        else rec_input(d, K[k].n, K[k].seed);
        CHECK(lzma_sdk4max_encode(d, K[k].n, 1u << K[k].dict, 3, 0, 2, 64, 0, pr, z, &on) == 0);
        const int ka = on == K[k].len && fnv64(z, on) == K[k].h;
        CHECK(ka);
        if (!ka) fprintf(stderr, "  known answer %zu: %zu bytes, %016llx\n", k, on, (unsigned long long)fnv64(z, on));
        free(d); free(z);
    }
    /* installers whose streams are in max mode: version 2 makes them again, version 1 keeps them */
    files_init();
    mx_input(F2, sizeof F2, 3);
    for (int solid = 0; solid <= 1; ++solid) {
        ptest_buf a, c, r, c1, r1;
        make(&a, C_LZMA_MAX, solid, solid ? 1 : 2, 0, solid);
        const char *label = solid ? "v2 solid LZMA in max mode" : "v2 non-solid LZMA in max mode";
        CHECK(ps_round_trip(P2, label, a.p, a.n, &c, &r, 30) && r.n < 600);
        listing l;
        if (ps_list(P2, a.p, a.n, &l, err) == VG_OK) {
            CHECK(ps_member_is(&l, "$INSTDIR/sub/b.bin", c.p, F2, sizeof F2));
            ps_free_listing(&l);
        } else CHECK(0);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->record_kept(&rr) == 0 && r.n >= 64 && memcmp(r.p + r.n - 64, "VGNSIS02", 8) == 0);
        CHECK(P1->encoder_open(&cr, &rr, err, sizeof err) == NULL && P1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        CHECK(ps_decode(P1, a.p, a.n, &c1, &r1, err) == VG_OK && r1.n > 4000);   /* version 1: kept */
        vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        CHECK(P2->encoder_open(&cr1, &rr1, err, sizeof err) == NULL && P2->record_kept(&rr1) == UINT64_MAX);
        if (solid) ps_hostile_record(P2, &c, &r, a.n, r.n, 60);
        fprintf(stderr, "  %s: %zu bytes, record %zu (version 1's %zu)\n", label, a.n, r.n, r1.n);
        free(c.p); free(r.p); free(c1.p); free(r1.p); free(a.p);
    }
    /* version 1's exact cases under version 2 */
    P = P2;
    cases(2);
    /* the stream another encoder made: version 2 refuses the installer, version 1 keeps the stream */
    {
        files_init();
        ptest_buf a, c, r;
        make(&a, C_LZMA_OTHER, 0, 0, 0, 0);
        CHECK(ps_decode(P2, a.p, a.n, &c, &r, err) == VG_ERR && strstr(err, "a plugin gap"));
        free(c.p); free(r.p);
        CHECK(ps_decode(P1, a.p, a.n, &c, &r, err) == VG_OK && r.n > 1000);
        free(c.p); free(r.p); free(a.p);
    }
    P = P1;
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.order_ok);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        const unsigned long long kept = P->record_kept ? (unsigned long long)P->record_kept(&rr) : 0;
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%, kept %llu):", path, n, l.n, c.n, r.n,
                100.0 * (double)r.n / (double)n, kept);
        for (size_t i = 0; i < l.n && i < (getenv("NSIS_ALL") ? l.n : 40); ++i) fprintf(stderr, " [%s %llu]", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NSIS", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) { cases(1); case_v2(); }
    if (argc > 1 && !getenv("NSIS_V1")) P = vg_plugin_find("NSIS", 2);
    for (int i = 1; i < argc && P; ++i) real(argv[i]);
    return PTEST_DONE();
}
