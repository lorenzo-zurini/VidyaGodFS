/* test_sevenzip.c - the SEVENZIP plugin, version 1: 7z archives made here (an LZMA2 folder at 7-Zip's -mx7 setting, an
 * LZMA folder at -mx5, a stored folder, an LZMA2 folder at a setting 7-Zip does not use (kept: the per-folder fallback),
 * a plain header and an LZMA-encoded one, files of no bytes and a folder entry) decode to every file's bytes, list them
 * by name in the content, and are made again bit for bit; damaged archives are refused or made again, never crash;
 * what is not a 7z archive, or holds a coder this version does not read, is refused.
 *
 * Version 2 runs the same cases, and archives of folders of a branch converter (x86, ARM, SPARC) and LZMA or LZMA2, in
 * both coder orders (7-Zip writes the coder first), one of them kept; its folder entries are folders, not empty files.
 *
 * Version 4 (two-thread LZMA): an input made so that the LZMA SDK's two-thread match finder and its one-thread one
 * report different matches (a string whose 4-byte hash bucket holds 60 other strings, inserted so that it lies 60 deep
 * in the bucket's binary tree, past the finder's cut: the one-thread finder still finds it through its 3-byte hash and
 * measures it, the two-thread one reports 3 bytes) is coded with the two-thread finder as 7-Zip 9.x and 4.x ran it: a
 * plain LZMA folder (9.20 pricing), a BCJ + LZMA folder (SDK 4.x pricing), a BCJ2 folder's main stream (SDK 4.x) and an
 * LZMA2 folder at fb 128 on two threads; version 3 keeps each of these streams, version 4 makes each again.
 *
 * Version 4 (PPMd folders): 7-Zip's own PPMd streams (a short one byte for byte, a long one whose model's memory fills
 * and restarts many times by its size and CRC-32, both made by 7-Zip 26.06 from the inputs below) are made again by our
 * encoder; archives of PPMd folders, alone and after a BCJ filter, are made again from records of a few bytes; a PPMd
 * stream our encoder does not make (a byte past its end) is kept; version 3 refuses them; damage is refused.
 *
 * Version 5: encrypted archives (a 7zAES folder alone, BCJ + LZMA2 + 7zAES, in plain and encoded headers, and an
 * encrypted encoded header) are refused as encrypted; an ID one byte off is not; without encryption its content and
 * record are version 4's.
 *
 * Version 6 (arc-lzmazoo; case_v6): known answers of 7-Zip 2.30 beta 28's -m0=LZMA:a=2:mf=bt4b:fb=255 (lzmaenc.h's
 * lzma_7z230max_encode) of four generated inputs (one with the shape of FEAD's jump stream where 2.30 tries match +
 * literal + rep0 after a shorter length); a plain LZMA folder and a BCJ2 folder (FEAD's NoShrink payloads' shape)
 * in that mode made again with records of layout only (record_kept 0, "VGSEVZ06"), where version 5 keeps them; a folder
 * no setting makes refuses the archive (no fallback; version 5 keeps it); version 3's and 4's exact cases under version
 * 6; each version refuses the other's records. SEVENZIP_V6_ONLY: those alone.
 *
 * Extra arguments are real .7z files (or path:offset:size ranges) to code too (read only, with version 2; with
 * SEVENZIP_VERSION=3, 4, 5 or 6, that version; SEVENZIP_RANGES: how many random ranges, 20).
 */
#include "plist.h"
#include "bcj.h"
#include "bcj2.h"
#include "lzmaenc.h"
#include "rar3ppm.h"

#include <zlib.h>

static const vg_plugin *P;
static uint64_t rs_ = 1;
static uint32_t rnd_(void) { rs_ ^= rs_ << 13; rs_ ^= rs_ >> 7; rs_ ^= rs_ << 17; return (uint32_t)(rs_ >> 16); }

static void num(ptest_buf *b, uint64_t v)   /* 7z's NUMBER */
{
    if (v < 0x80) { b_u8(b, (unsigned)v); return; }
    if (v < 0x4000) { b_u8(b, 0x80 | (unsigned)(v >> 8)); b_u8(b, v & 255); return; }
    if (v < 0x200000) { b_u8(b, 0xC0 | (unsigned)(v >> 16)); b_u8(b, v & 255); b_u8(b, (v >> 8) & 255); return; }
    b_u8(b, 0xFF); for (int i = 0; i < 8; ++i) b_u8(b, (v >> (8 * i)) & 255);
}

typedef struct src_ { const unsigned char *p; size_t n; } src_;
static size_t rdf(void *a, uint64_t off, uint8_t *buf, size_t n)
{
    src_ *s = a;
    if (off >= s->n) return 0;
    if (n > s->n - off) n = s->n - off;
    memcpy(buf, s->p + off, n);
    return n;
}

/* an LZMA2 stream of d[0, n) (dictionary prop byte dp) */
static void lzma2(ptest_buf *o, const unsigned char *d, size_t n, unsigned dp, int fb, int mt)
{
    uint32_t dict = (2u | (dp & 1)) << (dp / 2 + 11);
    src_ s = { d, n };
    Lzma2Step *e = Lzma2StepNew2(dict, 3, 0, 2, fb, 1, 1, 4, mt, rdf, &s, n);
    int end = 0;
    while (e && !end) { const uint8_t *q; size_t k; if (Lzma2StepNext(e, &q, &k, &end)) break; b_put(o, q, k); }
    Lzma2StepFree(e);
}

/* an LZMA stream (lc3 lp0 pb2, dict 1 MiB, fb), its 5 property bytes */
static void lzma1(ptest_buf *o, unsigned char props[5], const unsigned char *d, size_t n, int fb)
{
    size_t cap = n + n / 2 + 1024, ol = cap;
    unsigned char *t = malloc(cap);
    CHECK(lzma_sdk920_encode(d, n, 1u << 20, 3, 0, 2, fb, 1, 1, 4, 0, props, t, &ol) == 0);
    b_put(o, t, ol);
    free(t);
}

typedef struct fold {
    int coder; unsigned char props[5]; size_t nprops; ptest_buf pack; size_t unpack; size_t nsub; size_t sub[4];
    int filter, order;   /* (version 2) a branch converter's bcj.h kind (0: none); order 1: the coder written first, as 7-Zip does */
} fold;

static void coder(ptest_buf *h, const fold *F)
{
    if (F->coder == 0) { b_u8(h, 0x01); b_u8(h, 0x00); }
    else if (F->coder == 3) { b_u8(h, 0x23); b_put(h, "\x03\x04\x01", 3); num(h, 5); b_put(h, F->props, 5); }   /* PPMd */
    else if (F->coder == 2) { b_u8(h, 0x21); b_u8(h, 0x21); num(h, 1); b_u8(h, F->props[0]); }
    else if (F->coder == 4) { b_u8(h, 0x24); b_put(h, "\x06\xF1\x07\x01", 4); num(h, 3); b_put(h, "\x13\x01\x5A", 3); }   /* (version 5) 7zAES */
    else if (F->coder == 6) { b_u8(h, 0x24); b_put(h, "\x06\xF1\x07\x02", 4); num(h, 3); b_put(h, "\x13\x01\x5A", 3); }   /* (an ID one off) */
    else { b_u8(h, 0x23); b_u8(h, 3); b_u8(h, 1); b_u8(h, 1); num(h, 5); b_put(h, F->props, 5); }
}
static void filter_coder(ptest_buf *h, int kind)
{
    static const unsigned char ids[8][4] = { { 0 }, { 3, 3, 1, 3 }, { 3, 3, 2, 5 }, { 3, 3, 4, 1 }, { 3, 3, 5, 1 }, { 3, 3, 7, 1 }, { 3, 3, 8, 5 } };
    if (kind == VGBCJ_ARM64) { b_u8(h, 0x01); b_u8(h, 0x0A); return; }
    b_u8(h, 0x04); b_put(h, ids[kind], 4);
}

/* streams info: pack info, folders, substreams (sizes) */
static void streams(ptest_buf *h, uint64_t packpos, fold *F, size_t nf, int subs)
{
    b_u8(h, 0x06); num(h, packpos); num(h, nf); b_u8(h, 0x09);
    for (size_t i = 0; i < nf; ++i) num(h, F[i].pack.n);
    b_u8(h, 0x00);
    b_u8(h, 0x07); b_u8(h, 0x0B); num(h, nf); b_u8(h, 0);
    for (size_t i = 0; i < nf; ++i) {
        if (F[i].coder == 5) {   /* (version 5) BCJ, LZMA2, 7zAES as 7-Zip writes an encrypted executable's folder */
            num(h, 3); filter_coder(h, VGBCJ_X86); b_u8(h, 0x21); b_u8(h, 0x21); num(h, 1); b_u8(h, 16);
            b_u8(h, 0x24); b_put(h, "\x06\xF1\x07\x01", 4); num(h, 3); b_put(h, "\x13\x01\x5A", 3);
            num(h, 0); num(h, 1); num(h, 1); num(h, 2);
            continue;
        }
        if (!F[i].filter) { num(h, 1); coder(h, &F[i]); continue; }
        /* two coders; the bind pair: the filter's in stream from the coder's out stream */
        num(h, 2);
        if (F[i].order) { coder(h, &F[i]); filter_coder(h, F[i].filter); num(h, 1); num(h, 0); }
        else { filter_coder(h, F[i].filter); coder(h, &F[i]); num(h, 0); num(h, 1); }
    }
    b_u8(h, 0x0C);
    for (size_t i = 0; i < nf; ++i) { num(h, F[i].unpack); if (F[i].filter) num(h, F[i].unpack); if (F[i].coder == 5) { num(h, F[i].unpack); num(h, F[i].pack.n); } }
    b_u8(h, 0x00);
    if (subs) {
        b_u8(h, 0x08); b_u8(h, 0x0D);
        for (size_t i = 0; i < nf; ++i) num(h, F[i].nsub);
        b_u8(h, 0x09);
        for (size_t i = 0; i < nf; ++i) for (size_t k = 0; k + 1 < F[i].nsub; ++k) num(h, F[i].sub[k]);
        b_u8(h, 0x00);
    }
    b_u8(h, 0x00);
}

static void sig(ptest_buf *a, uint64_t off, const ptest_buf *nh)
{
    unsigned char t[20];
    for (int i = 0; i < 8; ++i) t[i] = (off >> (8 * i)) & 255;
    for (int i = 0; i < 8; ++i) t[8 + i] = ((uint64_t)nh->n >> (8 * i)) & 255;
    uint32_t hc = (uint32_t)crc32(0, nh->p, (uInt)nh->n);
    for (int i = 0; i < 4; ++i) t[16 + i] = (hc >> (8 * i)) & 255;
    uint32_t sc = (uint32_t)crc32(0, t, 20);
    memcpy(a->p + 6, "\x00\x04", 2);
    for (int i = 0; i < 4; ++i) a->p[8 + i] = (sc >> (8 * i)) & 255;
    memcpy(a->p + 12, t, 20);
}

/* the archive: files (name, data, n) in folders; empty files and a folder entry at the end */
static void make(ptest_buf *a, fold *F, size_t nf, const char *const *names, size_t nfiles, size_t nempty, int encoded)
{
    memset(a, 0, sizeof *a);
    b_put(a, "7z\xBC\xAF\x27\x1C", 6); b_zeros(a, 26);
    for (size_t i = 0; i < nf; ++i) b_put(a, F[i].pack.p, F[i].pack.n);
    ptest_buf h = { 0 };
    b_u8(&h, 0x01); b_u8(&h, 0x04);
    streams(&h, 0, F, nf, 1);
    b_u8(&h, 0x05); num(&h, nfiles);
    /* empty streams: the last nempty files */
    size_t bytes = (nfiles + 7) / 8;
    b_u8(&h, 0x0E); num(&h, bytes);
    for (size_t k = 0; k < bytes; ++k) {
        unsigned v = 0;
        for (size_t j = 0; j < 8; ++j) if (8 * k + j < nfiles && 8 * k + j >= nfiles - nempty) v |= 0x80u >> j;
        b_u8(&h, v);
    }
    /* kEmptyFile: of the entries with no stream, all but the last are empty files (the last is a folder) */
    if (nempty > 1) {
        size_t eb = (nempty + 7) / 8;
        b_u8(&h, 0x0F); num(&h, eb);
        for (size_t k = 0; k < eb; ++k) {
            unsigned v = 0;
            for (size_t j = 0; j < 8; ++j) if (8 * k + j + 1 < nempty) v |= 0x80u >> j;
            b_u8(&h, v);
        }
    }
    ptest_buf nm = { 0 };
    b_u8(&nm, 0);
    for (size_t i = 0; i < nfiles; ++i) { for (const char *s = names[i]; *s; ++s) { b_u8(&nm, (unsigned char)*s); b_u8(&nm, 0); } b_u8(&nm, 0); b_u8(&nm, 0); }
    b_u8(&h, 0x11); num(&h, nm.n); b_put(&h, nm.p, nm.n);
    b_u8(&h, 0x00); b_u8(&h, 0x00);
    free(nm.p);
    if (!encoded) { sig(a, a->n - 32, &h); b_put(a, h.p, h.n); free(h.p); return; }
    /* the header LZMA-compressed after the pack streams, and an encoded header naming it */
    fold E = { 1, { 0 }, 5, { 0 }, h.n, 1, { 0 }, 0, 0 };
    lzma1(&E.pack, E.props, h.p, h.n, 273);
    uint64_t hp = a->n - 32;
    b_put(a, E.pack.p, E.pack.n);
    ptest_buf eh = { 0 };
    b_u8(&eh, 0x17);
    streams(&eh, hp, &E, 1, 0);
    sig(a, a->n - 32, &eh);
    b_put(a, eh.p, eh.n);
    free(eh.p); free(E.pack.p); free(h.p);
}

static void case_archive(int encoded)
{
    unsigned char *t = ps_bytes(300000, 0), *r = ps_bytes(20000, 1);
    unsigned char *mix = malloc(160000);
    memcpy(mix, t + 1000, 100000); memcpy(mix + 100000, r, 20000); memcpy(mix + 120000, t, 40000);
    fold F[4];
    memset(F, 0, sizeof F);
    /* folder 0: LZMA2 at -mx7 (fb 64): two files; folder 1: LZMA at -mx5 (fb 32); folder 2: stored; folder 3: LZMA2 at
     * fb 100 (no setting of 7-Zip's: kept) */
    F[0].coder = 2; F[0].props[0] = 16; F[0].nprops = 1; lzma2(&F[0].pack, mix, 160000, 16, 64, 2); F[0].unpack = 160000; F[0].nsub = 2; F[0].sub[0] = 100000;
    F[1].coder = 1; F[1].nprops = 5; lzma1(&F[1].pack, F[1].props, mix + 90000, 70000, 32); F[1].unpack = 70000; F[1].nsub = 1;
    F[2].coder = 0; b_put(&F[2].pack, r + 100, 777); F[2].unpack = 777; F[2].nsub = 1;
    F[3].coder = 2; F[3].props[0] = 16; F[3].nprops = 1; lzma2(&F[3].pack, t + 7, 90000, 16, 100, 1); F[3].unpack = 90000; F[3].nsub = 1;
    const char *names[] = { "src/a.cpp", "src/b.bin", "readme.txt", "data\\raw.dat", "odd.txt", "empty.txt", "src/sub" };
    ptest_buf a, c, rec;
    make(&a, F, 4, names, 7, 2, encoded);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, encoded ? "encoded header" : "plain header", a.p, a.n, &c, &rec, 60)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        CHECK(ps_member_is(&L, "src/a.cpp", c.p, mix, 100000));
        CHECK(ps_member_is(&L, "src/b.bin", c.p, mix + 100000, 60000));
        CHECK(ps_member_is(&L, "readme.txt", c.p, mix + 90000, 70000));
        CHECK(ps_member_is(&L, "data/raw.dat", c.p, r + 100, 777));
        CHECK(ps_member_is(&L, "odd.txt", c.p, t + 7, 90000));
        CHECK(ps_member_is(&L, "empty.txt", c.p, NULL, 0));
        ps_free_listing(&L);
        /* the record: the header, the kept folder whole, the rest a few bytes */
        CHECK(rec.n > F[3].pack.n && rec.n < F[3].pack.n + 2000);
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu (kept folder %zu)\n", encoded ? "encoded" : "plain", a.n, c.n, rec.n, F[3].pack.n);
        ps_hostile_record(P, &c, &rec, a.n, rec.n, 100);
        free(c.p); free(rec.p);
    }
    ps_hostile_container(P, a.p, a.n, 32, 30);
    /* refused: another coder (BCJ's id in folder 2), a header past the end */
    unsigned char *x = malloc(a.n);
    char err[256] = "";
    if (!encoded) {
        memcpy(x, a.p, a.n);
        unsigned char *q = NULL;   /* folder 2: one coder, Copy (flags 1, id 0); then folder 3's LZMA2 */
        for (size_t i = 32; i + 5 <= a.n && !q; ++i) if (!memcmp(x + i, "\x01\x01\x00\x01\x21", 5)) q = x + i;
        CHECK(q != NULL);
        if (q) { q[2] = 0x04; CHECK(ps_decode(P, x, a.n, &c, &rec, err) == VG_ERR && strstr(err, "sevenzip")); free(c.p); free(rec.p); }
    }
    memcpy(x, a.p, a.n); x[20] = 0xFF;
    CHECK(ps_recognise(P, x, a.n) == 0);
    memcpy(x, a.p, a.n); x[2] = 0;
    CHECK(ps_recognise(P, x, a.n) == 0);
    CHECK(ps_recognise(P, a.p, 31) == 0);
    free(x); free(a.p);
    for (int i = 0; i < 4; ++i) free(F[i].pack.p);
    free(mix); free(t); free(r);
}

/* (version 2) folders of a branch converter and LZMA or LZMA2, in both coder orders; folders told from empty files */
static void case_filters(const vg_plugin *P1, const vg_plugin *P2)
{
    unsigned char *x86 = malloc(120000), *arm = malloc(80000), *sp = malloc(30000), *t = ps_bytes(50000, 0);
    for (size_t i = 0; i < 120000; ++i) x86[i] = (unsigned char)(ps_rnd() % 9 == 0 ? (ps_rnd() % 2 ? 0xE8 : 0xE9) : "\x55\x8b\xec\x83\xc4\x50\x53\x00\xff"[ps_rnd() % 9]);
    for (size_t i = 0; i < 80000; i += 4) { uint32_t r = (uint32_t)ps_rnd(); arm[i] = (unsigned char)r; arm[i + 1] = (unsigned char)(r >> 8); arm[i + 2] = (unsigned char)(r >> 16); arm[i + 3] = r % 3 ? 0xEB : 0xE1; }
    /* text with SPARC calls among it (text: so that 100 fast bytes make another stream than 7-Zip's settings do) */
    memcpy(sp, t + 11, 30000);
    for (size_t i = 0; i < 30000; i += 64) { sp[i] = 0x40; sp[i + 1] = (unsigned char)(ps_rnd() & 0x3F); }
    fold F[4];
    memset(F, 0, sizeof F);
    unsigned char *f0 = malloc(120000), *f1 = malloc(80000), *f3 = malloc(30000);
    memcpy(f0, x86, 120000); vgbcj_buffer(VGBCJ_X86, 0, 1, f0, 120000);
    memcpy(f1, arm, 80000); vgbcj_buffer(VGBCJ_ARM, 0, 1, f1, 80000);
    memcpy(f3, sp, 30000); vgbcj_buffer(VGBCJ_SPARC, 0, 1, f3, 30000);
    /* x86 + LZMA at -mx5, the coder first (7-Zip's order); ARM + LZMA2 at -mx7, the filter first; plain LZMA2; SPARC +
     * LZMA2 at fb 100 (no setting of 7-Zip's: kept) */
    F[0].coder = 1; F[0].nprops = 5; lzma1(&F[0].pack, F[0].props, f0, 120000, 32); F[0].unpack = 120000; F[0].nsub = 2; F[0].sub[0] = 70000; F[0].filter = VGBCJ_X86; F[0].order = 1;
    F[1].coder = 2; F[1].props[0] = 16; F[1].nprops = 1; lzma2(&F[1].pack, f1, 80000, 16, 64, 2); F[1].unpack = 80000; F[1].nsub = 1; F[1].filter = VGBCJ_ARM;
    F[2].coder = 2; F[2].props[0] = 16; F[2].nprops = 1; lzma2(&F[2].pack, t, 50000, 16, 64, 2); F[2].unpack = 50000; F[2].nsub = 1;
    F[3].coder = 2; F[3].props[0] = 16; F[3].nprops = 1; lzma2(&F[3].pack, f3, 30000, 16, 100, 1); F[3].unpack = 30000; F[3].nsub = 1; F[3].filter = VGBCJ_SPARC;
    const char *names[] = { "bin/game.exe", "bin/game.dll", "arm/lib.so", "readme.txt", "sparc/a.out", "bin/empty.cfg", "bin" };
    ptest_buf a, c, rec;
    make(&a, F, 4, names, 7, 2, 1);
    char err[256] = "";
    CHECK(ps_decode(P1, a.p, a.n, &c, &rec, err) == VG_ERR);   /* version 1: two coders refused */
    free(c.p); free(rec.p);
    if (ps_round_trip(P2, "branch converters", a.p, a.n, &c, &rec, 60)) {
        listing L;
        CHECK(ps_list(P2, a.p, a.n, &L, err) == VG_OK && L.order_ok && L.parents_ok);
        CHECK(ps_member_is(&L, "bin/game.exe", c.p, x86, 70000));
        CHECK(ps_member_is(&L, "bin/game.dll", c.p, x86 + 70000, 50000));
        CHECK(ps_member_is(&L, "arm/lib.so", c.p, arm, 80000));
        CHECK(ps_member_is(&L, "readme.txt", c.p, t, 50000));
        CHECK(ps_member_is(&L, "sparc/a.out", c.p, sp, 30000));
        CHECK(ps_member_is(&L, "bin/empty.cfg", c.p, NULL, 0));
        CHECK(L.n == 9);   /* 6 files, the folders arm, bin, sparc: the entry "bin" is that folder, not a file "bin~2" */
        CHECK(!ps_find(&L, "bin~2"));
        ps_free_listing(&L);
        CHECK(rec.n > F[3].pack.n && rec.n < F[3].pack.n + 2000);   /* the kept folder, and a few bytes */
        fprintf(stderr, "  branch converters: %zu bytes, content %zu, record %zu (kept folder %zu)\n", a.n, c.n, rec.n, F[3].pack.n);
        ps_hostile_record(P2, &c, &rec, a.n, rec.n, 150);
        /* version 1's encoder refuses the record (its magic) */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        free(c.p); free(rec.p);
    }
    ps_hostile_container(P2, a.p, a.n, 32, 30);
    free(a.p);
    for (int i = 0; i < 4; ++i) free(F[i].pack.p);
    free(x86); free(arm); free(sp); free(t); free(f0); free(f1); free(f3);
}

/* version 3: a 7-Zip 3.x-style archive: kHeader, a 0, kAdditionalStreamsInfo (one stored folder: the names, UTF-16LE),
 * kMainStreamsInfo with one BCJ2 folder (stored main, call and jump coders and the range coder's stream packed as it is),
 * kFilesInfo with external names, and no final kEnd. The data holds an E8 call that BCJ2 converted (its absolute address
 * in the call stream, a bit 1 in the range coder) and an E9 jump it left (a bit 0). */
static void case_v3(const vg_plugin *P2, const vg_plugin *P3)
{
    /* the output: "hello" E8 <rel to 0x40> "world" E9 <4 bytes kept> "!" */
    unsigned char out[] = { 'h', 'e', 'l', 'l', 'o', 0xE8, 0, 0, 0, 0, 'w', 'o', 'r', 'l', 'd', 0xE9, 1, 2, 3, 4, '!' };
    uint32_t rel = 0x40 - (6 + 4);
    for (int i = 0; i < 4; ++i) out[6 + i] = (unsigned char)(rel >> (8 * i));
    /* the streams: main without the converted operand; call: 0x40 big-endian; jump: none; rc: bit 1 then bit 0 */
    unsigned char mainb[] = { 'h', 'e', 'l', 'l', 'o', 0xE8, 'w', 'o', 'r', 'l', 'd', 0xE9, 1, 2, 3, 4, '!' };
    unsigned char call[] = { 0, 0, 0, 0x40 };
    /* the range coder (probabilities 1024): bit 1 (low += bound, range -= bound), bit 0 (range = bound), flush 5 bytes */
    uint64_t low = 0; uint32_t range = 0xFFFFFFFFu;
    { uint32_t b = (range >> 11) * 1024; low += b; range -= b; }
    { uint32_t b = (range >> 11) * 1024; range = b; }
    unsigned char rc[5];
    /* (no normalisation happened: range stayed over 2^24; the first byte is the coder's cache, 0) */
    rc[0] = (unsigned char)(low >> 32); for (int i = 0; i < 4; ++i) rc[1 + i] = (unsigned char)(low >> (24 - 8 * i));
    const char *nm[2] = { "code.bin", "note.txt" };
    ptest_buf names = { 0 };
    for (int f = 0; f < 2; ++f) { for (const char *q = nm[f]; *q; ++q) b_u16(&names, (unsigned)*q); b_u16(&names, 0); }
    const unsigned char note[] = "a note";
    /* packed streams: main, call, rc (jump empty: a stored stream of 0 bytes), note's folder (stored), then the names */
    ptest_buf a = { 0 };
    b_zeros(&a, 32);
    b_put(&a, mainb, sizeof mainb); b_put(&a, call, 4); b_put(&a, rc, 5); b_put(&a, note, 6);
    uint64_t names_pos = a.n - 32;
    b_put(&a, names.p, names.n);
    ptest_buf h = { 0 };
    b_u8(&h, 0x01); b_u8(&h, 0x00);
    /* additional streams: one stored folder of the names */
    b_u8(&h, 0x03); b_u8(&h, 0x06); num(&h, names_pos); num(&h, 1); b_u8(&h, 0x09); num(&h, names.n); b_u8(&h, 0x00);
    b_u8(&h, 0x07); b_u8(&h, 0x0B); num(&h, 1); b_u8(&h, 0x00); num(&h, 1); b_u8(&h, 0x01); b_u8(&h, 0x00);
    b_u8(&h, 0x0C); num(&h, names.n); b_u8(&h, 0x00); b_u8(&h, 0x00);
    /* main streams: 5 packed streams: main, call, jump (0 bytes), rc for the BCJ2 folder; note for a stored folder */
    b_u8(&h, 0x04); b_u8(&h, 0x06); num(&h, 0); num(&h, 5); b_u8(&h, 0x09);
    num(&h, sizeof mainb); num(&h, 4); num(&h, 0); num(&h, 5); num(&h, 6); b_u8(&h, 0x00);
    b_u8(&h, 0x07); b_u8(&h, 0x0B); num(&h, 2); b_u8(&h, 0x00);
    /* folder 0: Copy (main), Copy (call), Copy (jump), BCJ2 (4 in, 1 out) */
    num(&h, 4); for (int k = 0; k < 3; ++k) { b_u8(&h, 0x01); b_u8(&h, 0x00); }
    b_u8(&h, 0x14); b_put(&h, "\x03\x03\x01\x1b", 4); num(&h, 4); num(&h, 1);
    /* binds (in, out): BCJ2's main (in 3) <- out 0, call (in 4) <- out 1, jump (in 5) <- out 2; packed: in 0, 1, 2, 6 */
    num(&h, 3); num(&h, 0); num(&h, 4); num(&h, 1); num(&h, 5); num(&h, 2);
    num(&h, 0); num(&h, 1); num(&h, 2); num(&h, 6);
    /* folder 1: one stored coder */
    num(&h, 1); b_u8(&h, 0x01); b_u8(&h, 0x00);
    b_u8(&h, 0x0C); num(&h, sizeof mainb); num(&h, 4); num(&h, 0); num(&h, sizeof out); num(&h, 6); b_u8(&h, 0x00);
    b_u8(&h, 0x00);
    /* files: two, names external in additional stream 0 */
    b_u8(&h, 0x05); num(&h, 2);
    b_u8(&h, 0x11); num(&h, 2); b_u8(&h, 0x01); num(&h, 0);
    b_u8(&h, 0x00);
    uint64_t off = a.n - 32;
    b_put(&a, h.p, h.n);
    memcpy(a.p, "7z\xBC\xAF\x27\x1C", 6);
    sig(&a, off, &h);
    CHECK(ps_recognise(P3, a.p, a.n) == 1);
    ptest_buf c, r;
    char err[256] = "";
    CHECK(ps_decode(P2, a.p, a.n, &c, &r, err) != VG_OK || c.n == 0);   /* (version 2 does not read it) */
    free(c.p); free(r.p);
    if (ps_round_trip(P3, "version 3: an old header, a BCJ2 folder", a.p, a.n, &c, &r, 20)) {
        listing l;
        CHECK(ps_list(P3, a.p, a.n, &l, err) == VG_OK && l.n == 2);
        CHECK(ps_member_is(&l, "code.bin", c.p, out, sizeof out) && ps_member_is(&l, "note.txt", c.p, note, 6));
        ps_hostile_record(P3, &c, &r, a.n, r.n, 100);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P3, a.p, a.n, a.n, 200);
    /* damage the range coder's stream: the E8 now reads a bit 0, the output is shorter than stated: refused */
    a.p[32 + sizeof mainb + 4 + 1] ^= 0x80;
    CHECK(ps_decode(P3, a.p, a.n, &c, &r, err) != VG_OK);
    free(c.p); free(r.p);
    free(a.p); free(h.p); free(names.p);
}

/* the container from a content and a record: 1 its bytes are want's, 0 they differ, -1 refused */
static int enc_all(const vg_plugin *Pv, const ptest_buf *c, const ptest_buf *r, const unsigned char *want, size_t wn)
{
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c->p, c->n), rr = ptest_reader(&rm, r->p, r->n);
    char err[256] = "";
    if (Pv->encoded_size(&cr, &rr, err, sizeof err) != wn) return -1;
    void *e = Pv->encoder_open(&cr, &rr, err, sizeof err);
    if (!e) return -1;
    unsigned char *out = malloc(wn + 1);
    int rc = Pv->encode(e, 0, out, wn, err, sizeof err) == VG_OK ? (memcmp(out, want, wn) == 0 ? 1 : 0) : -1;
    Pv->encoder_close(e);
    free(out);
    return rc;
}

/* an LZMA stream of d[0, n) (lc lp pb, dict, fb, BT4 or BT2, 9.20 or 4.x pricing), its 5 property bytes */
static void lzma1x(ptest_buf *o, unsigned char props[5], const unsigned char *d, size_t n, int lc, int lp, int fb, int hash, int sdk4)
{
    size_t cap = n + n / 2 + 1024, ol = cap;
    unsigned char *t = malloc(cap);
    if (sdk4 == 3) CHECK(lzma_7z230max_encode(d, n, 1u << 20, lc, lp, 2, fb, 0, props, t, &ol) == 0);   /* (version 6: 7-Zip 2.30's max mode) */
    else CHECK((sdk4 ? lzma_sdk4_encode : lzma_sdk920_encode)(d, n, 1u << 20, lc, lp, 2, fb, 1, 1, hash, 0, props, t, &ol) == 0);
    b_put(o, t, ol);
    free(t);
}

/* A BCJ2 folder as 7-Zip writes one (a plain header): three LZMA coders (main; call and jump at lc0 lp2) and BCJ2, its
 * packed streams main, call, jump, range coder; two files. how: 0 7-Zip 9.x's settings; 1 an exception (a decision
 * BCJ2's rule does not make); 2 the main stream at a setting no list has (kept in the record); 3 7-Zip 4.x's (SDK 4.x
 * pricing, BT2 for call and jump); 4 the first-file rule (bcj2.h). Version 3 makes it again from its output, with a record of a few hundred bytes
 * (how 2: the main stream's size more); version 2 refuses it. */
static size_t mt_input(unsigned char *d);
static void lzma1mt(ptest_buf *o, unsigned char props[5], const unsigned char *d, size_t n, uint32_t dict, int fb, int sdk4, int mt);
static void case_bcj2(const vg_plugin *P2, const vg_plugin *P3, int how)
{
    rs_ = 0x51ED270B1234567ull + (uint64_t)how;
    size_t n1 = 90000, n = 150000;
    unsigned char *in = malloc(n);
    for (size_t i = 0; i < n; ++i) in[i] = rnd_() % 3 ? (unsigned char)"\x8B\x45\x08\x50\x6A\x00\xC3\x55"[rnd_() % 8] : (unsigned char)rnd_();
    size_t mn = 0;
    if (how == 5) { unsigned char *mb = malloc(8000); mn = mt_input(mb); memcpy(in + n - mn, mb, mn); free(mb); }
    for (size_t i = 0; i + 8 < n - mn; i += 3 + rnd_() % 29) {   /* (how 5: the two finders' input left as it is) */
        size_t at = i;
        unsigned k = rnd_() % 4;
        if (k == 0) in[at] = 0xE9; else if (k == 1) { in[at] = 0x0F; in[++at] = 0x84; } else in[at] = 0xE8;
        int32_t rel = (int32_t)(rnd_() % 60000) - 30000;
        for (int b = 0; b < 4; ++b) in[at + 1 + b] = (unsigned char)((uint32_t)rel >> (8 * b));
    }
    uint64_t ends[2] = { n1, n }, exc[3] = { 5, 6, 40 };
    bcj2_rule R = { how == 4 ? BCJ2_RULE_FIRST : BCJ2_RULE_FILES, 0, ends, 2 };
    bcj2_out o = { malloc(n), malloc(n), malloc(n), malloc(n + 16), 0, 0, 0, 0 };
    CHECK(bcj2_encode(in, n, &R, exc, how == 1 ? 3 : 0, &o) == 0);
    ptest_buf pm = { 0 }, pc = { 0 }, pj = { 0 };
    unsigned char prm[5], prc[5], prj[5];
    int s4 = how == 3 || how == 5;
    const int m230 = how == 6;   /* (version 6: the three streams in 7-Zip 2.30's max mode, fb 255, lc3 lp0: FEAD's NoShrink payloads) */
    if (how == 5) lzma1mt(&pm, prm, o.main_, o.mainn, 1u << 16, 64, 1, 2);   /* (7-Zip 4.x's main stream on two finder threads) */
    else if (m230) lzma1x(&pm, prm, o.main_, o.mainn, 3, 0, 255, 4, 3);
    else lzma1x(&pm, prm, o.main_, o.mainn, 3, 0, how == 2 ? 100 : 64, 4, s4);
    /* (call and jump: 9.x at fb 128 BT4; 4.x at fb 64 BT2; how 4: 9.x at fb 64 BT2, lc3 lp0 as 7-Zip 9.x writes them too) */
    const int cfb = s4 || how == 4 ? 64 : 128, chb = s4 || how == 4 ? 2 : 4, clc = how == 4 ? 3 : 0, clp = how == 4 ? 0 : 2;
    if (m230) { lzma1x(&pc, prc, o.call, o.calln, 3, 0, 255, 4, 3); lzma1x(&pj, prj, o.jump, o.jumpn, 3, 0, 255, 4, 3); }
    else {
        lzma1x(&pc, prc, o.call, o.calln, clc, clp, cfb, chb, s4);
        lzma1x(&pj, prj, o.jump, o.jumpn, clc, clp, cfb, chb, s4);
    }
    ptest_buf a = { 0 };
    b_put(&a, "7z\xBC\xAF\x27\x1C", 6); b_zeros(&a, 26);
    b_put(&a, pm.p, pm.n); b_put(&a, pc.p, pc.n); b_put(&a, pj.p, pj.n); b_put(&a, o.rc, o.rcn);
    ptest_buf h = { 0 };
    b_u8(&h, 0x01); b_u8(&h, 0x04);
    b_u8(&h, 0x06); num(&h, 0); num(&h, 4); b_u8(&h, 0x09); num(&h, pm.n); num(&h, pc.n); num(&h, pj.n); num(&h, o.rcn); b_u8(&h, 0x00);
    b_u8(&h, 0x07); b_u8(&h, 0x0B); num(&h, 1); b_u8(&h, 0x00);
    num(&h, 4);
    const unsigned char *pr[3] = { prm, prc, prj };
    for (int k = 0; k < 3; ++k) { b_u8(&h, 0x23); b_put(&h, "\x03\x01\x01", 3); num(&h, 5); b_put(&h, pr[k], 5); }
    b_u8(&h, 0x14); b_put(&h, "\x03\x03\x01\x1b", 4); num(&h, 4); num(&h, 1);
    num(&h, 3); num(&h, 0); num(&h, 4); num(&h, 1); num(&h, 5); num(&h, 2);
    num(&h, 0); num(&h, 1); num(&h, 2); num(&h, 6);
    b_u8(&h, 0x0C); num(&h, o.mainn); num(&h, o.calln); num(&h, o.jumpn); num(&h, n); b_u8(&h, 0x00);
    b_u8(&h, 0x08); b_u8(&h, 0x0D); num(&h, 2); b_u8(&h, 0x09); num(&h, n1); b_u8(&h, 0x00);
    b_u8(&h, 0x00);
    b_u8(&h, 0x05); num(&h, 2);
    ptest_buf nm = { 0 };
    b_u8(&nm, 0);
    const char *names[2] = { "game.exe", "lib/x.dll" };
    for (int f = 0; f < 2; ++f) { for (const char *s = names[f]; *s; ++s) { b_u8(&nm, (unsigned char)*s); b_u8(&nm, 0); } b_u8(&nm, 0); b_u8(&nm, 0); }
    b_u8(&h, 0x11); num(&h, nm.n); b_put(&h, nm.p, nm.n);
    b_u8(&h, 0x00); b_u8(&h, 0x00);
    sig(&a, a.n - 32, &h);
    b_put(&a, h.p, h.n);
    ptest_buf c, r;
    char err[256] = "";
    CHECK(ps_decode(P2, a.p, a.n, &c, &r, err) != VG_OK);
    free(c.p); free(r.p);
    char what[96];
    snprintf(what, sizeof what, "version %d: a BCJ2 folder (%s)", how == 6 ? 6 : how == 5 ? 4 : 3, how == 0 ? "7-Zip 9.x" : how == 1 ? "an exception" : how == 2 ? "a stream kept" : how == 3 ? "7-Zip 4.x" : how == 5 ? "7-Zip 4.x, its main stream on two finder threads" : how == 6 ? "7-Zip 2.30's max mode" : "the first file's size unknown");
    if (how == 6) {   /* version 5 keeps the three streams; version 6 makes them, its record of layout only */
        const vg_plugin *P5 = vg_plugin_find("SEVENZIP", 5);
        CHECK(ps_decode(P5, a.p, a.n, &c, &r, err) == VG_OK && r.n > pm.n + pc.n + pj.n);
        free(c.p); free(r.p);
    }
    if (how == 5) {   /* version 3 keeps the main stream */
        CHECK(ps_decode(P3, a.p, a.n, &c, &r, err) == VG_OK && r.n > pm.n);
        free(c.p); free(r.p);
        P3 = vg_plugin_find("SEVENZIP", 4);
    }
    if (how == 2 && P3->version >= 6) {   /* (version 6: a stream no setting makes refuses the archive; no B_KEPT) */
        CHECK(ps_decode(P3, a.p, a.n, &c, &r, err) == VG_ERR && strstr(err, "a plugin gap"));
        free(c.p); free(r.p);
    } else if (ps_round_trip(P3, what, a.p, a.n, &c, &r, 20)) {
        CHECK(c.n == n && memcmp(c.p, in, n) == 0);
        fprintf(stderr, "  %zu bytes, record %zu (main stream %zu)\n", a.n, r.n, pm.n);
        if (how == 2) CHECK(r.n > pm.n && r.n < pm.n + 1000);
        else CHECK(r.n < 1000 + h.n);
        listing l;
        CHECK(ps_list(P3, a.p, a.n, &l, err) == VG_OK && l.n >= 2);
        CHECK(ps_member_is(&l, "game.exe", c.p, in, n1) && ps_member_is(&l, "lib/x.dll", c.p, in + n1, n - n1));
        ps_free_listing(&l);
        if (how == 1) ps_hostile_record(P3, &c, &r, a.n, r.n, 60);
        if (how == 4) CHECK(r.n > 34 && r.p[32] == 2);   /* (the first-file rule chosen) */
        if (how <= 1 && r.n > 48 && r.p[32] == 1 && r.p[33] == 2) {
            /* the K_BCJ2 record after the signature header's 32 bytes: rule, 2 files (90000, 60000: 3 bytes each),
             * the exceptions (how 1: 3, gaps 5 0 33), the number of streams, then the first stream's input */
            const size_t js = 32 + 9 + (how == 1 ? 3 : 0) + 1;
            CHECK(r.p[js - 1] == 4 && r.p[js] == 0);
            CHECK(enc_all(P3, &c, &r, a.p, a.n) == 1);
            r.p[32 + 5] ^= 1;   /* the second file's size: the sizes no longer add up to the output */
            CHECK(enc_all(P3, &c, &r, a.p, a.n) == -1);
            r.p[32 + 5] ^= 1;
            r.p[js] = 5;        /* an input BCJ2 does not have */
            CHECK(enc_all(P3, &c, &r, a.p, a.n) == -1);
            r.p[js] = 0;
            CHECK(enc_all(P3, &c, &r, a.p, a.n) == 1);
        }
        free(c.p); free(r.p);
    }
    if (how == 0) ps_hostile_container(P3, a.p, a.n, a.n, 60);
    free(a.p); free(h.p); free(nm.p); free(pm.p); free(pc.p); free(pj.p);
    free(o.main_); free(o.call); free(o.jump); free(o.rc); free(in);
}

/* (version 4) words drawn from a small vocabulary, a line break now and then (the inputs 7-Zip coded below) */
static unsigned char *ppm_text(size_t n, uint64_t seed)
{
    static const char *const W[] = { "the", "sims", "world", "patch", "release", "crack", "group", "date", "of", "and", "notes",
                                     "install", "copy", "files", "over", "game", "folder", "enjoy", "support", "buy", "it" };
    unsigned char *p = malloc(n + 16);
    rs_ = seed;
    size_t i = 0;
    while (i < n) {
        const char *w = W[rnd_() % 21];
        while (*w && i < n) p[i++] = (unsigned char)*w++;
        if (i < n) p[i++] = rnd_() % 11 ? ' ' : '\n';
    }
    return p;
}

static void pput(void *a, uint8_t c) { b_u8((ptest_buf *)a, c); }
/* our PPMd encoder's stream of d[0, n) at order and memory; its 5 property bytes */
static void ppmd(ptest_buf *o, unsigned char props[5], const unsigned char *d, size_t n, unsigned order, uint32_t mem)
{
    r3ppm *m = r3ppm_new();
    CHECK(m && r3ppm_enc_start7z(m, order, mem, pput, o) == 0);
    for (size_t i = 0; i < n; ++i) CHECK(r3ppm_enc_char(m, d[i]) == 0);
    r3ppm_enc_flush(m);
    r3ppm_free(m);
    props[0] = (unsigned char)order;
    for (int i = 0; i < 4; ++i) props[1 + i] = (unsigned char)(mem >> (8 * i));
}

typedef struct pget_ { const unsigned char *p; size_t n, i; } pget_;
static int pget(void *a) { pget_ *g = a; return g->i < g->n ? g->p[g->i++] : -1; }

/* (version 4) PPMd folders */
static void case_ppmd(const vg_plugin *P3, const vg_plugin *P4)
{
    /* 7-Zip 26.06, -m0=PPMd:o=6:mem=16m, of ppm_text(400, 7): its packed stream */
    static const char K1[] =
        "006f0900cf56699f3951918f7e6e95d566a07128cd19666329e1a874a8d00de0c6565a609c529a75a7aede5021abf5580d18d2cd27381e86"
        "482c9b6054d73fe90f87706dfa10926eac404847198d453692c414ebb8e03fa8af1530c3242d64f349c133051a0fb3f769ec76631342cc79"
        "fde52849335f7a46e476371116e75d7c3507e38293d13645f08a1ccf46bb00a209d200";
    unsigned char k1[147];
    for (size_t i = 0; i < sizeof k1; ++i) { unsigned v; sscanf(K1 + 2 * i, "%2x", &v); k1[i] = (unsigned char)v; }
    unsigned char *t1 = ppm_text(400, 7), *t2 = ppm_text(300000, 9);
    unsigned char pr[5];
    ptest_buf s1 = { 0 }, s2 = { 0 };
    ppmd(&s1, pr, t1, 400, 6, 16u << 20);
    CHECK(s1.n == sizeof k1 && memcmp(s1.p, k1, sizeof k1) == 0);
    /* 7-Zip's -m0=PPMd:o=8:mem=64k of ppm_text(300000, 9): 50,898 bytes, CRC-32 bd75b606 (the model restarts often) */
    ppmd(&s2, pr, t2, 300000, 8, 64u << 10);
    CHECK(s2.n == 50898 && (uint32_t)crc32(0, s2.p, (uInt)s2.n) == 0xbd75b606u);
    /* and our decoder reads 7-Zip's stream back */
    {
        r3ppm *m = r3ppm_new();
        pget_ g = { k1, sizeof k1, 0 };
        int ok = m && r3ppm_start7z(m, 6, 16u << 20, pget, &g) == 0;
        for (size_t i = 0; ok && i < 400; ++i) ok = r3ppm_char(m) == t1[i];
        CHECK(ok);
        r3ppm_free(m);
        unsigned char bad[sizeof k1];
        memcpy(bad, k1, sizeof k1); bad[0] = 1;   /* the coder's first byte is always 0 */
        m = r3ppm_new(); g.p = bad; g.i = 0;
        CHECK(m && r3ppm_start7z(m, 6, 16u << 20, pget, &g) != 0);
        g.i = 0; g.p = k1;
        CHECK(r3ppm_start7z(m, 1, 16u << 20, pget, &g) != 0 && (g.i = 0, r3ppm_start7z(m, 65, 16u << 20, pget, &g) != 0));
        r3ppm_free(m);
    }
    /* an archive: folder 0 PPMd (7-Zip's stream, two files), folder 1 BCJ x86 + PPMd (ours), folder 2 PPMd whose stream
     * has a byte past its end (no encoder writes it: kept) */
    unsigned char *x86 = malloc(60000);
    for (size_t i = 0; i < 60000; ++i) x86[i] = (unsigned char)(ps_rnd() % 9 == 0 ? 0xE8 : "\x55\x8b\xec\x83\xc4\x50\x53\x00\xff"[ps_rnd() % 9]);
    unsigned char *f1 = malloc(60000);
    memcpy(f1, x86, 60000); vgbcj_buffer(VGBCJ_X86, 0, 1, f1, 60000);
    fold F[3];
    memset(F, 0, sizeof F);
    F[0].coder = 3; F[0].nprops = 5; ppmd(&F[0].pack, F[0].props, t2, 300000, 8, 64u << 10); F[0].unpack = 300000; F[0].nsub = 2; F[0].sub[0] = 123456;
    F[1].coder = 3; F[1].nprops = 5; ppmd(&F[1].pack, F[1].props, f1, 60000, 4, 1u << 20); F[1].unpack = 60000; F[1].nsub = 1; F[1].filter = VGBCJ_X86; F[1].order = 1;
    F[2].coder = 3; F[2].nprops = 5; ppmd(&F[2].pack, F[2].props, t1, 400, 6, 16u << 20); b_u8(&F[2].pack, 0x5A); F[2].unpack = 400; F[2].nsub = 1;
    const char *names[] = { "notes/a.txt", "notes/b.txt", "game.exe", "readme.txt" };
    ptest_buf a, c, rec;
    char err[256] = "";
    for (int enc = 0; enc < 2; ++enc) {
        make(&a, F, 3, names, 4, 0, enc);
        CHECK(ps_recognise(P4, a.p, a.n) == 1);
        CHECK(ps_decode(P3, a.p, a.n, &c, &rec, err) != VG_OK);   /* (version 3 does not read PPMd) */
        { listing L3; CHECK(ps_list(P3, a.p, a.n, &L3, err) != VG_OK); ps_free_listing(&L3); }
        free(c.p); free(rec.p);
        if (ps_round_trip(P4, enc ? "version 4: PPMd folders, encoded header" : "version 4: PPMd folders", a.p, a.n, &c, &rec, 40)) {
            listing L;
            CHECK(ps_list(P4, a.p, a.n, &L, err) == VG_OK && L.n >= 4 && L.order_ok && L.parents_ok);
            CHECK(ps_member_is(&L, "notes/a.txt", c.p, t2, 123456) && ps_member_is(&L, "notes/b.txt", c.p, t2 + 123456, 300000 - 123456));
            CHECK(ps_member_is(&L, "game.exe", c.p, x86, 60000) && ps_member_is(&L, "readme.txt", c.p, t1, 400));
            ps_free_listing(&L);
            /* the record: the header, folder 2's stream (kept), a few bytes for each made folder */
            fprintf(stderr, "  %zu bytes, content %zu, record %zu\n", a.n, c.n, rec.n);
            CHECK(rec.n > F[2].pack.n && rec.n < F[2].pack.n + 700);
            if (!enc) ps_hostile_record(P4, &c, &rec, a.n, rec.n, 60);
            /* a K_PPMD segment's properties changed: the stream no longer comes out the same */
            unsigned char *q = NULL;
            for (size_t i = 0; i + 5 <= rec.n && !q; ++i) if (!memcmp(rec.p + i, F[0].props, 5)) q = rec.p + i;
            CHECK(q != NULL);
            if (q) { CHECK(enc_all(P4, &c, &rec, a.p, a.n) == 1); q[0] = 7; CHECK(enc_all(P4, &c, &rec, a.p, a.n) != 1); q[0] = F[0].props[0]; }
            free(c.p); free(rec.p);
        }
        if (!enc) ps_hostile_container(P4, a.p, a.n, a.n, 40);
        free(a.p);
    }
    /* damage: folder 0's stream's first byte not 0: refused */
    make(&a, F, 3, names, 4, 0, 0);
    a.p[32] = 1;
    CHECK(ps_decode(P4, a.p, a.n, &c, &rec, err) != VG_OK);
    free(c.p); free(rec.p); free(a.p);
    for (int i = 0; i < 3; ++i) free(F[i].pack.p);
    free(s1.p); free(s2.p); free(t1); free(t2); free(x86); free(f1);
}

/* (version 4) the input above: filler, the string, 60 strings of its 4-byte hash bucket (none starting "ab", none with
 * its 3-byte hash), closest below it first, then the string again, filler; n bytes from d (room for 8000) */
static size_t mt_input(unsigned char *d)
{
    static uint32_t crc[256];
    for (uint32_t i = 0; i < 256; ++i) { uint32_t r = i; for (int j = 0; j < 8; ++j) r = (r >> 1) ^ (0xEDB88320u & (0u - (r & 1))); crc[i] = r; }
    const unsigned char S[16] = "abcdefghijklmnop";
    const unsigned t = (crc[S[0]] ^ S[1] ^ ((uint32_t)S[2] << 8) ^ (crc[S[3]] << 5)) & 0xFFFF;   /* (the mask of a 64 KiB dictionary) */
    /* the bucket's strings just below S's first 4 bytes, closest first: p0 below 'a', then by p1, p2, p3 */
    unsigned char keys[60][4];
    int nk = 0;
    for (int p0 = 'a' - 1; p0 >= 0 && nk < 60; --p0) {
        unsigned char b[256][4];
        int nb = 0;
        for (int p3 = 0; p3 < 256; ++p3) {
            if (p3 == 'd') continue;
            const unsigned x = (t ^ crc[p0] ^ (crc[p3] << 5)) & 0xFFFF;
            b[nb][0] = (unsigned char)p0; b[nb][1] = (unsigned char)(x & 255); b[nb][2] = (unsigned char)(x >> 8); b[nb][3] = (unsigned char)p3; nb++;
        }
        for (int i = 0; i < nb; ++i) for (int j = i + 1; j < nb; ++j) if (memcmp(b[j], b[i], 4) > 0) { unsigned char tt[4]; memcpy(tt, b[i], 4); memcpy(b[i], b[j], 4); memcpy(b[j], tt, 4); }
        for (int i = 0; i < nb && nk < 60; ++i) memcpy(keys[nk++], b[i], 4);
    }
    size_t n = 0;
    uint64_t r = 88172645463325252ull;
#define MT_FILL(m) for (int q = 0; q < (m); ++q) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; d[n++] = (unsigned char)('A' + (r >> 20) % 26); }
    MT_FILL(3000);
    memcpy(d + n, S, 16); n += 16;
    MT_FILL(40);
    for (int i = 0; i < 60; ++i) { memcpy(d + n, keys[i], 4); n += 4; MT_FILL(20); }
    memcpy(d + n, S, 16); n += 16;
    MT_FILL(3000);
#undef MT_FILL
    return n;
}

/* an LZMA stream of d[0, n) (lc3 lp0 pb2, dict, fb, BT4) on mt finder threads, priced as SDK 9.20 or 4.x */
static void lzma1mt(ptest_buf *o, unsigned char props[5], const unsigned char *d, size_t n, uint32_t dict, int fb, int sdk4, int mt)
{
    src_ s = { d, n };
    Lzma1Step *e = Lzma1StepNew2(sdk4, dict, 3, 0, 2, fb, 1, 1, 4, mt, 0, rdf, &s, n);
    CHECK(e != NULL);
    int end = 0;
    while (e && !end) { const uint8_t *q; size_t k; if (Lzma1StepNext(e, &q, &k, &end)) break; b_put(o, q, k); }
    Lzma1StepFree(e);
    props[0] = 0x5D;
    for (int i = 0; i < 4; ++i) props[1 + i] = (unsigned char)(dict >> (8 * i));
}

/* (version 4) streams of 7-Zip's two-thread finder: plain LZMA (9.20), BCJ + LZMA (4.x), LZMA2 at fb 128 */
static void case_mt(const vg_plugin *P3, const vg_plugin *P4)
{
    unsigned char *m = malloc(8000);
    const size_t mn = mt_input(m);
    /* the two finders' streams differ (else this case has no teeth) */
    {
        unsigned char pr[5];
        ptest_buf a1 = { 0 }, a2 = { 0 }, b1 = { 0 }, b2 = { 0 };
        lzma1mt(&a1, pr, m, mn, 1u << 16, 64, 0, 1); lzma1mt(&a2, pr, m, mn, 1u << 16, 64, 0, 2);
        lzma1mt(&b1, pr, m, mn, 1u << 16, 32, 1, 1); lzma1mt(&b2, pr, m, mn, 1u << 16, 32, 1, 2);
        CHECK(a1.n != a2.n || memcmp(a1.p, a2.p, a1.n));
        CHECK(b1.n != b2.n || memcmp(b1.p, b2.p, b1.n));
        free(a1.p); free(a2.p); free(b1.p); free(b2.p);
    }
    /* an LZMA2 input with long repeats (fb 128 and fb 64 parse it apart), then the input above */
    const size_t ln = 200000;
    unsigned char *l2 = ps_bytes(ln, 0);
    for (size_t i = 50000; i + 300 < ln; i += 997) memcpy(l2 + i, l2 + i - 40000 + (i % 7), 300);
    memcpy(l2 + ln - mn, m, mn);
    /* x86 code with calls, and the input above (for the BCJ folder) */
    const size_t xn = 40000 + mn;
    unsigned char *x = malloc(xn), *xf = malloc(xn);
    for (size_t i = 0; i < 40000; ++i) x[i] = (unsigned char)(ps_rnd() % 9 == 0 ? 0xE8 : "\x55\x8b\xec\x83\xc4\x50\x53\x00\xff"[ps_rnd() % 9]);
    memcpy(x + 40000, m, mn);
    memcpy(xf, x, xn); vgbcj_buffer(VGBCJ_X86, 0, 1, xf, xn);
    fold F[3];
    memset(F, 0, sizeof F);
    F[0].coder = 1; F[0].nprops = 5; lzma1mt(&F[0].pack, F[0].props, m, mn, 1u << 16, 64, 0, 2); F[0].unpack = mn; F[0].nsub = 1;
    F[1].coder = 1; F[1].nprops = 5; lzma1mt(&F[1].pack, F[1].props, xf, xn, 1u << 16, 32, 1, 2); F[1].unpack = xn; F[1].nsub = 1;
    F[1].filter = VGBCJ_X86; F[1].order = 1;
    F[2].coder = 2; F[2].props[0] = 16; F[2].nprops = 1; lzma2(&F[2].pack, l2, ln, 16, 128, 2); F[2].unpack = ln; F[2].nsub = 1;
    {   /* (and LZMA2 at fb 128 is not what fb 64 or fb 273 make of it) */
        ptest_buf q = { 0 }, q2 = { 0 };
        lzma2(&q, l2, ln, 16, 64, 2); lzma2(&q2, l2, ln, 16, 273, 2);
        CHECK((q.n != F[2].pack.n || memcmp(q.p, F[2].pack.p, q.n)) && (q2.n != F[2].pack.n || memcmp(q2.p, F[2].pack.p, q2.n)));
        free(q.p); free(q2.p);
    }
    const char *names[] = { "text.txt", "game.exe", "data.bin" };
    ptest_buf a, c, rec;
    char err[256] = "";
    make(&a, F, 3, names, 3, 0, 1);
    size_t all = F[0].pack.n + F[1].pack.n + F[2].pack.n;
    CHECK(ps_decode(P3, a.p, a.n, &c, &rec, err) == VG_OK && rec.n > all);   /* (version 3: the three streams kept) */
    fprintf(stderr, "  version 3: %zu bytes, record %zu (streams %zu)\n", a.n, rec.n, all);
    free(c.p); free(rec.p);
    if (ps_round_trip(P4, "version 4: two-thread LZMA and LZMA2 at fb 128", a.p, a.n, &c, &rec, 30)) {
        fprintf(stderr, "  version 4: record %zu\n", rec.n);
        CHECK(rec.n < 600);
        listing L;
        CHECK(ps_list(P4, a.p, a.n, &L, err) == VG_OK);
        CHECK(ps_member_is(&L, "text.txt", c.p, m, mn) && ps_member_is(&L, "game.exe", c.p, x, xn) && ps_member_is(&L, "data.bin", c.p, l2, ln));
        ps_free_listing(&L);
        ps_hostile_record(P4, &c, &rec, a.n, rec.n, 40);
        free(c.p); free(rec.p);
    }
    free(a.p);
    for (int i = 0; i < 3; ++i) free(F[i].pack.p);
    free(m); free(l2); free(x); free(xf);
}

/* (version 5) encrypted archives: a 7zAES folder alone, BCJ + LZMA2 + 7zAES (Warcraft III's beta patches), in a plain
 * and an LZMA-encoded header, and an encoded header that is itself encrypted, are refused as encrypted by version 5 and
 * otherwise by version 4; a coder ID one byte off is not taken for 7zAES; an archive without encryption decodes under
 * version 5 to version 4's content and record, and version 4's encoder makes it again */
static void case_aes(const vg_plugin *P4, const vg_plugin *P5)
{
    unsigned char *t = ps_bytes(60000, 0), *r = ps_bytes(4000, 1);
    const char *names[] = { "a.txt", "b.exe" };
    char err[256];
    ptest_buf a, c, rec;
    listing L;
    for (int shape = 4; shape <= 6; ++shape)
        for (int encoded = 0; encoded <= 1; ++encoded) {
            fold F[2];
            memset(F, 0, sizeof F);
            F[0].coder = 2; F[0].props[0] = 16; F[0].nprops = 1; lzma2(&F[0].pack, t, 60000, 16, 64, 2); F[0].unpack = 60000; F[0].nsub = 1;
            if (encoded) { F[0].filter = VGBCJ_X86; F[0].order = 1; }   /* (a folder of two coders and a bind pair before it) */
            F[1].coder = shape; b_put(&F[1].pack, r, 4000); F[1].unpack = 3990; F[1].nsub = 1;
            make(&a, F, 2, names, 2, 0, encoded);
            CHECK(ps_recognise(P5, a.p, a.n) == 1);
            err[0] = 0;
            CHECK(ps_list(P5, a.p, a.n, &L, err) != VG_OK);
            const int named = strstr(err, "encrypted (7zAES)") != NULL;
            CHECK(shape == 6 ? !named : named);
            err[0] = 0;
            CHECK(ps_decode(P5, a.p, a.n, &c, &rec, err) != VG_OK && (shape == 6 ? !strstr(err, "7zAES") : strstr(err, "encrypted (7zAES)") != NULL));
            free(c.p); free(rec.p);
            err[0] = 0;
            CHECK(ps_list(P4, a.p, a.n, &L, err) != VG_OK && !strstr(err, "7zAES"));
            free(a.p); free(F[0].pack.p); free(F[1].pack.p);
        }
    /* an encoded header whose own folder is 7zAES (7-Zip's -mhe) */
    {
        fold E;
        memset(&E, 0, sizeof E);
        E.coder = 4; b_put(&E.pack, r, 64); E.unpack = 60; E.nsub = 1;
        memset(&a, 0, sizeof a);
        b_put(&a, "7z\xBC\xAF\x27\x1C", 6); b_zeros(&a, 26);
        b_put(&a, E.pack.p, E.pack.n);
        ptest_buf eh = { 0 };
        b_u8(&eh, 0x17);
        streams(&eh, 0, &E, 1, 0);
        sig(&a, a.n - 32, &eh);
        b_put(&a, eh.p, eh.n);
        err[0] = 0;
        CHECK(ps_list(P5, a.p, a.n, &L, err) != VG_OK && strstr(err, "encrypted (7zAES)") != NULL);
        err[0] = 0;
        CHECK(ps_list(P4, a.p, a.n, &L, err) != VG_OK && !strstr(err, "7zAES"));
        free(eh.p); free(E.pack.p); free(a.p);
    }
    /* no encryption: version 5's content and record are version 4's, made again by the encoder version 5 names */
    for (int encoded = 0; encoded <= 1; ++encoded) {
        fold F[1];
        memset(F, 0, sizeof F);
        F[0].coder = 2; F[0].props[0] = 16; F[0].nprops = 1; lzma2(&F[0].pack, t, 60000, 16, 64, 2); F[0].unpack = 60000; F[0].nsub = 2; F[0].sub[0] = 25000;
        make(&a, F, 1, names, 2, 0, encoded);
        ptest_buf c4, r4;
        CHECK(ps_decode(P4, a.p, a.n, &c4, &r4, err) == VG_OK);
        if (ps_round_trip(P5, encoded ? "version 5, no encryption, encoded header" : "version 5, no encryption", a.p, a.n, &c, &rec, 20)) {
            CHECK(c.n == c4.n && !memcmp(c.p, c4.p, c.n) && rec.n == r4.n && !memcmp(rec.p, r4.p, rec.n));
            CHECK(ps_list(P5, a.p, a.n, &L, err) == VG_OK && ps_member_is(&L, "a.txt", c.p, t, 25000) && ps_member_is(&L, "b.exe", c.p, t + 25000, 35000));
            ps_free_listing(&L);
            free(c.p); free(rec.p);
        }
        free(c4.p); free(r4.p); free(a.p); free(F[0].pack.p);
    }
    free(t); free(r);
}

/* (version 6) the inputs 7-Zip 2.30 beta 28 coded below: kind 0 words and records with short runs of zeros, 3 the same with
 * long runs of zeros (100 to 700) whose ends repeat earlier bytes, 4 copies of earlier stretches (40 to 400 bytes) with a
 * byte or two changed */
static unsigned char *k30_input(int kind, size_t n, uint32_t seed)
{
    static const char *const W[] = { "the ", "game ", "setup ", "data\\", "file ", "install ", "Program ", "Files ", "sound ", "level ",
                                     "texture", ".dll", ".exe", "\r\n", "uninstall ", "registry ", "key ", "value ", "%s ", "0x" };
    unsigned char *d = calloc(n + 1, 1);
    uint32_t rs = seed;
#define RND() (rs = rs * 1103515245u + 12345u, rs >> 16)
    size_t i = 0;
    while (i < n) {
        const uint32_t k = RND() % 10;
        if (kind == 4 && i > 3000 && k < 3) {
            const size_t back = 500 + RND() % (i - 1000), l = 40 + RND() % 360, s0 = i;
            for (size_t j = 0; j < l && i < n; ++j) { d[i] = d[i - back]; i++; }
            for (unsigned x = 0, nx = 1 + RND() % 2; x < nx && i > s0; ++x) {   /* (the value drawn before its place) */
                const unsigned char v = (unsigned char)(1 + RND() % 255);
                d[s0 + RND() % (i - s0)] ^= v;
            }
            continue;
        }
        if (kind == 3 && k == 9 && i > 2000) {
            const size_t l = 100 + RND() % 600;
            for (size_t j = 0; j < l && i < n; ++j) d[i++] = 0;
            const size_t back = 1 + RND() % (i - 1000), t = 4 + RND() % 12;
            for (size_t j = 0; j < t && i < n; ++j) { d[i] = d[i - back] ? d[i - back] : 1; i++; }
            continue;
        }
        if (k < 5) { const char *w = W[RND() % 20]; const size_t l = strlen(w); for (size_t j = 0; j < l && i < n; ++j) d[i++] = (unsigned char)w[j]; }
        else if (k < 7) { const uint32_t x = RND(); for (int j = 0; j < 8 && i < n; ++j) d[i++] = (unsigned char)(j < 2 ? x >> (8 * j) : j == 4 ? 0x40 : 0); }
        else if (k < 8 && i > 300) {
            const size_t back = 1 + RND() % (i < 4000 ? i - 1 : 4000), l = 3 + RND() % 40;
            for (size_t j = 0; j < l && i < n; ++j) { d[i] = d[i - back]; i++; }
        }
        else if (k < 9) { const size_t l = 1 + RND() % 20; for (size_t j = 0; j < l && i < n; ++j) d[i++] = 0; }
        else d[i++] = (unsigned char)RND();
    }
#undef RND
    return d;
}
/* (version 6) the shape of FEAD's jump stream where 7-Zip 2.30 tries match + literal + rep0 after a length shorter than
 * the match's longest (at 890,251 it codes a match of 4 at distance 20,240, a literal and rep0 2 where the match is 7
 * long: length 4's distance prices know far slots, length 7's do not). Two kinds of 4-byte records: random ones, half
 * of which repeat a random one 16 to 32 KB back (far matches of exactly 4), and "a 02 C0 b" ones (literal, rep0 2,
 * literal: rep0 2 is cheap); 1 in 50 steps copies 7 bytes from 16 KB back or more where two "02 C0" records follow each
 * other (a lone 7-byte match that a match of 4, a literal and rep0 2 undercut). */
static unsigned char *j30_input(size_t n, uint32_t seed)
{
    unsigned char *d = calloc(n + 16, 1);
    size_t *ra = malloc(sizeof(size_t) * (n / 4 + 1)), *bb = malloc(sizeof(size_t) * (n / 4 + 1)), na = 0, nb = 0, i = 0, lastbat = 0;
    int lastb = 0;
    uint32_t rs = seed;
#define RND() (rs = rs * 1103515245u + 12345u, rs >> 16)
    while (i + 8 < n) {
        const uint32_t k = RND() % 50;
        if (k == 0 && nb > 16) {
            const size_t q = bb[nb - 1 - RND() % (nb < 64 ? nb : 64)], back = i - q;
            if (back >= 16384) {
                for (int j = 0; j < 7; ++j) { d[i] = d[i - back]; i++; }
                const unsigned char b = (unsigned char)RND();
                d[i] = b == d[i - back] ? (unsigned char)(b + 1) : b;
                i++;
                lastb = 0;
                continue;
            }
        }
        const uint32_t m = RND() % 4;
        if (m == 0 && na > 16) {
            const size_t q = ra[RND() % na];
            if (i - q >= 16384 && i - q < 32768) { for (int j = 0; j < 4; ++j) { d[i] = d[q + j]; i++; } lastb = 0; continue; }
        }
        if (m <= 1) { ra[na++] = i; for (int j = 0; j < 4; ++j) d[i++] = (unsigned char)RND(); lastb = 0; continue; }
        if (lastb) bb[nb++] = lastbat;
        lastb = 1; lastbat = i;
        const unsigned char a = (unsigned char)RND(), z = (unsigned char)RND();
        d[i++] = a; d[i++] = 0x02; d[i++] = 0xC0; d[i++] = z;
    }
#undef RND
    free(ra); free(bb);
    return d;
}
static uint64_t fnv64(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

/* (version 6) 7-Zip 2.30's max mode: known answers, a plain LZMA folder, a BCJ2 folder, a folder no setting makes */
static void case_v6(const vg_plugin *P5, const vg_plugin *P6)
{
    char err[256] = "";
    /* 7-Zip 2.30 beta 28's 7za a -m0=LZMA:a=2:mf=bt4b:fb=255:d=20 of k30_input: its raw streams. The long zero runs show
     * its taking a match only when longer than the fast bytes and its cut of 255; the changed copies its match + literal
     * + rep0 within the fast bytes; the short input the first byte counted towards the distance prices' refresh; all of
     * them its price table. */
    static const struct { int kind; uint32_t n, seed; size_t len; uint64_t h; } K[] = {
        { 3, 60000, 1, 3404, 0xb134e825dd7284f7ull }, { 4, 100000, 2, 5832, 0x49bf13104bdcdfd6ull }, { 0, 3000, 5, 879, 0x383f727910fe2a39ull },
    };
    for (size_t k = 0; k < sizeof K / sizeof K[0]; ++k) {
        unsigned char *d = k30_input(K[k].kind, K[k].n, K[k].seed), pr[5];
        size_t on = K[k].n + 4096;
        unsigned char *z = malloc(on);
        CHECK(lzma_7z230max_encode(d, K[k].n, 1u << 20, 3, 0, 2, 255, 0, pr, z, &on) == 0);
        const int ka = on == K[k].len && fnv64(z, on) == K[k].h;
        CHECK(ka);
        if (!ka) fprintf(stderr, "  known answer %zu: %zu bytes, %016llx\n", k, on, (unsigned long long)fnv64(z, on));
        free(d); free(z);
    }
    /* and of j30_input(100000, 3): match + literal + rep0 after every length (without it, our stream differs) */
    {
        unsigned char *d = j30_input(100000, 3), pr[5];
        size_t on = 100000 + 4096;
        unsigned char *z = malloc(on);
        CHECK(lzma_7z230max_encode(d, 100000, 1u << 20, 3, 0, 2, 255, 0, pr, z, &on) == 0);
        const int ka = on == 79852 && fnv64(z, on) == 0x57ed8a52a6992692ull;
        CHECK(ka);
        if (!ka) fprintf(stderr, "  known answer j30: %zu bytes, %016llx\n", on, (unsigned long long)fnv64(z, on));
        free(d); free(z);
    }
    /* a plain LZMA folder in 2.30's max mode: version 6 makes it again (record of layout only), version 5 keeps it */
    {
        unsigned char *d = k30_input(3, 60000, 1);
        fold F[1];
        memset(F, 0, sizeof F);
        F[0].coder = 1; F[0].nprops = 5; lzma1x(&F[0].pack, F[0].props, d, 60000, 3, 0, 255, 4, 3); F[0].unpack = 60000; F[0].nsub = 1;
        const char *names[] = { "data.bin" };
        ptest_buf a, c, r, c5, r5;
        make(&a, F, 1, names, 1, 0, 0);
        if (ps_round_trip(P6, "version 6: an LZMA folder in 7-Zip 2.30's max mode", a.p, a.n, &c, &r, 20)) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
            CHECK(c.n == 60000 && memcmp(c.p, d, 60000) == 0 && r.n < 400 && P6->record_kept(&rr) == 0);
            CHECK(r.n >= 64 && memcmp(r.p + r.n - 64, "VGSEVZ06", 8) == 0);
            CHECK(P5->encoder_open(&cr, &rr, err, sizeof err) == NULL);
            CHECK(ps_decode(P5, a.p, a.n, &c5, &r5, err) == VG_OK && r5.n > F[0].pack.n);   /* version 5: kept */
            vg_reader cr5 = ptest_reader(&cm, c5.p, c5.n), rr5 = ptest_reader(&rm, r5.p, r5.n);
            CHECK(P6->encoder_open(&cr5, &rr5, err, sizeof err) == NULL && P6->record_kept(&rr5) == UINT64_MAX);
            fprintf(stderr, "  %zu bytes, record %zu (version 5's %zu)\n", a.n, r.n, r5.n);
            ps_hostile_record(P6, &c, &r, a.n, r.n, 60);
            free(c.p); free(r.p); free(c5.p); free(r5.p);
        }
        free(a.p); free(F[0].pack.p); free(d);
    }
    /* version 4's settings under version 6: LZMA at -mx7 on two finder threads (an input where the two finders differ),
     * LZMA at -mx5, a stored folder, LZMA at 7-Zip 4.x's -mx7 */
    {
        unsigned char *t = ps_bytes(200000, 0), *m = malloc(8000);
        const size_t mn = mt_input(m);
        /* folder 0: long repeats (fast bytes 64 and 65 parse them apart), then the input where the two finders differ, so
         * that only that setting makes it */
        const size_t f0 = 60000;
        unsigned char *l = malloc(f0), *w = k30_input(0, f0, 9);   /* (text: the SDK 4.x's pricing parses it apart too) */
        memcpy(l, w, f0 - mn);
        free(w);
        for (size_t i = 20000; i + 300 < f0 - mn; i += 997) memcpy(l + i, l + i - 15000 + (i % 7), 300);
        memcpy(l + f0 - mn, m, mn);
        fold F[4];
        memset(F, 0, sizeof F);
        F[0].coder = 1; F[0].nprops = 5; lzma1mt(&F[0].pack, F[0].props, l, f0, 1u << 16, 64, 0, 2); F[0].unpack = f0; F[0].nsub = 1;
        {
            ptest_buf q = { 0 }, q2 = { 0 }, q3 = { 0 };
            unsigned char qp[5];
            lzma1mt(&q, qp, l, f0, 1u << 16, 64, 0, 1);
            lzma1mt(&q2, qp, l, f0, 1u << 16, 65, 0, 2);
            lzma1mt(&q3, qp, l, f0, 1u << 16, 64, 1, 2);
            CHECK(q.n != F[0].pack.n || memcmp(q.p, F[0].pack.p, q.n));
            CHECK(q2.n != F[0].pack.n || memcmp(q2.p, F[0].pack.p, q2.n));
            CHECK(q3.n != F[0].pack.n || memcmp(q3.p, F[0].pack.p, q3.n));
            free(q.p); free(q2.p); free(q3.p);
        }
        F[1].coder = 1; F[1].nprops = 5; lzma1(&F[1].pack, F[1].props, t + 100000, 60000, 32); F[1].unpack = 60000; F[1].nsub = 1;
        F[2].coder = 0; b_put(&F[2].pack, t + 3, 500); F[2].unpack = 500; F[2].nsub = 1;
        F[3].coder = 1; F[3].nprops = 5; lzma1x(&F[3].pack, F[3].props, t + 20000, 50000, 3, 0, 64, 4, 1); F[3].unpack = 50000; F[3].nsub = 1;
        const char *names[] = { "a.bin", "b.bin", "c.txt", "d.bin" };
        ptest_buf a, c, r;
        make(&a, F, 4, names, 4, 0, 1);
        if (ps_round_trip(P6, "version 6: version 4's settings", a.p, a.n, &c, &r, 20)) {
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P6->record_kept(&rr) == 0 && r.n < 600);
            free(c.p); free(r.p);
        }
        free(a.p); for (int k = 0; k < 4; ++k) free(F[k].pack.p); free(t); free(m); free(l);
    }
    /* a folder no setting makes (the SDK 9.20 at fast bytes 100): version 6 refuses the archive, version 5 keeps it */
    {
        unsigned char *d = k30_input(0, 30000, 7);
        fold F[1];
        memset(F, 0, sizeof F);
        F[0].coder = 1; F[0].nprops = 5; lzma1(&F[0].pack, F[0].props, d, 30000, 100); F[0].unpack = 30000; F[0].nsub = 1;
        const char *names[] = { "odd.bin" };
        ptest_buf a, c, r;
        make(&a, F, 1, names, 1, 0, 0);
        CHECK(ps_decode(P6, a.p, a.n, &c, &r, err) == VG_ERR && strstr(err, "a plugin gap"));
        free(c.p); free(r.p);
        CHECK(ps_decode(P5, a.p, a.n, &c, &r, err) == VG_OK && r.n > F[0].pack.n);
        free(c.p); free(r.p); free(a.p); free(F[0].pack.p); free(d);
    }
}

static void real(const char *spec)
{
    size_t n;
    unsigned char *a = pl_read_spec(spec, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, spec, a, n, &c, &r, getenv("SEVENZIP_RANGES") ? atoi(getenv("SEVENZIP_RANGES")) : 20)) {
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu, kept %llu\n", spec, n, c.n, r.n,
                P->record_kept ? (unsigned long long)P->record_kept(&rr) : 0ull);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    const vg_plugin *P1 = vg_plugin_find("SEVENZIP", 1), *P2 = vg_plugin_find("SEVENZIP", 2), *P3 = vg_plugin_find("SEVENZIP", 3);
    const vg_plugin *P4 = vg_plugin_find("SEVENZIP", 4);
    CHECK(P1 != NULL && P2 != NULL && P3 != NULL && P4 != NULL);
    if (!P1 || !P2 || !P3 || !P4) return PTEST_DONE();
    CHECK(P1->nsides == 0 && P1->decode && P1->encoder_open && P2->nsides == 0 && P2->decode && P2->encoder_open);
    const int ev = getenv("SEVENZIP_VERSION") ? atoi(getenv("SEVENZIP_VERSION")) : 2;
    P = argc > 1 ? (ev == 6 ? vg_plugin_find("SEVENZIP", 6) : ev == 5 ? vg_plugin_find("SEVENZIP", 5) : ev == 4 ? P4 : ev == 3 ? P3 : P2) : P1;
    for (int i = 1; i < argc; ++i) real(argv[i]);
    if (argc > 1) return PTEST_DONE();
    if (getenv("SEVENZIP_V6_ONLY")) {   /* (version 6's cases alone) */
        const vg_plugin *P5 = vg_plugin_find("SEVENZIP", 5), *P6 = vg_plugin_find("SEVENZIP", 6);
        CHECK(P5 && P6 && P6->record_kept);
        if (P5 && P6 && P6->record_kept) {
            case_v6(P5, P6);
            case_bcj2(P2, P6, 6);
            case_v3(P2, P6);
            for (int how = 0; how < 5; ++how) case_bcj2(P2, P6, how);
        }
        return PTEST_DONE();
    }
    for (int v = 1; v <= 2; ++v) {
        P = v == 1 ? P1 : P2;
        fprintf(stderr, "version %d: an archive, plain header\n", v);
        case_archive(0);
        fprintf(stderr, "version %d: an archive, encoded header\n", v);
        case_archive(1);
    }
    fprintf(stderr, "version 2: branch converters\n");
    case_filters(P1, P2);
    for (int v = 1; v <= 2; ++v) { P = P3; fprintf(stderr, "version 3 on version %d's archives\n", v); case_archive(v - 1); }
    fprintf(stderr, "version 3: old headers, BCJ2\n");
    case_v3(P2, P3);
    for (int how = 0; how < 5; ++how) case_bcj2(P2, P3, how);
    fprintf(stderr, "version 4: two-thread LZMA\n");
    case_bcj2(P2, P3, 5);
    case_mt(P3, P4);
    for (int v = 1; v <= 2; ++v) { P = P4; fprintf(stderr, "version 4 on version %d's archives\n", v); case_archive(v - 1); }
    P = P4;
    fprintf(stderr, "version 4 on version 3's\n");
    case_v3(P2, P4);
    case_bcj2(P2, P4, 1);
    fprintf(stderr, "version 4: PPMd\n");
    case_ppmd(P3, P4);
    const vg_plugin *P5 = vg_plugin_find("SEVENZIP", 5);
    CHECK(P5 != NULL && P5->decode && P5->encoder_open && P5->nsides == 0);
    if (P5) {
        fprintf(stderr, "version 5: encrypted archives\n");
        case_aes(P4, P5);
        P = P5;
        fprintf(stderr, "version 5 on version 1's archives\n");
        case_archive(0);
        case_archive(1);
    }
    const vg_plugin *P6 = vg_plugin_find("SEVENZIP", 6);
    CHECK(P6 != NULL && P6->decode && P6->encoder_open && P6->nsides == 0 && P6->record_kept);
    if (P5 && P6 && P6->record_kept) {
        fprintf(stderr, "version 6: 7-Zip 2.30's max mode, no fallback\n");
        case_v6(P5, P6);
        case_bcj2(P2, P6, 6);
        fprintf(stderr, "version 6 on version 3's and 4's exact cases\n");
        case_v3(P2, P6);
        for (int how = 0; how < 5; ++how) case_bcj2(P2, P6, how);   /* (2: a stream no setting makes, refused by version 6) */
    }
    return PTEST_DONE();
}
