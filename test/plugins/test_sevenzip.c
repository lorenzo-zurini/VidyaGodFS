/* test_sevenzip.c - the SEVENZIP plugin, version 1: 7z archives made here (an LZMA2 folder at 7-Zip's -mx7 setting, an
 * LZMA folder at -mx5, a stored folder, an LZMA2 folder at a setting 7-Zip does not use (kept: the per-folder fallback),
 * a plain header and an LZMA-encoded one, files of no bytes and a folder entry) decode to every file's bytes, list them
 * by name in the content, and are made again bit for bit; damaged archives are refused or made again, never crash;
 * what is not a 7z archive, or holds a coder this version does not read, is refused.
 *
 * Version 2 runs the same cases, and archives of folders of a branch converter (x86, ARM, SPARC) and LZMA or LZMA2, in
 * both coder orders (7-Zip writes the coder first), one of them kept; its folder entries are folders, not empty files.
 *
 * Extra arguments are real .7z files (or path:offset:size ranges) to code too (read only, with version 2).
 */
#include "plist.h"
#include "bcj.h"
#include "lzmaenc.h"

#include <zlib.h>

static const vg_plugin *P;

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
    else if (F->coder == 2) { b_u8(h, 0x21); b_u8(h, 0x21); num(h, 1); b_u8(h, F->props[0]); }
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
        if (!F[i].filter) { num(h, 1); coder(h, &F[i]); continue; }
        /* two coders; the bind pair: the filter's in stream from the coder's out stream */
        num(h, 2);
        if (F[i].order) { coder(h, &F[i]); filter_coder(h, F[i].filter); num(h, 1); num(h, 0); }
        else { filter_coder(h, F[i].filter); coder(h, &F[i]); num(h, 0); num(h, 1); }
    }
    b_u8(h, 0x0C);
    for (size_t i = 0; i < nf; ++i) { num(h, F[i].unpack); if (F[i].filter) num(h, F[i].unpack); }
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

static void real(const char *spec)
{
    size_t n;
    unsigned char *a = pl_read_spec(spec, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", spec); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, spec, a, n, &c, &r, 20)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", spec, n, c.n, r.n); free(c.p); free(r.p); }
    free(a);
}

int main(int argc, char **argv)
{
    const vg_plugin *P1 = vg_plugin_find("SEVENZIP", 1), *P2 = vg_plugin_find("SEVENZIP", 2);
    CHECK(P1 != NULL && P2 != NULL);
    if (!P1 || !P2) return PTEST_DONE();
    CHECK(P1->nsides == 0 && P1->decode && P1->encoder_open && P2->nsides == 0 && P2->decode && P2->encoder_open);
    P = argc > 1 ? P2 : P1;
    for (int i = 1; i < argc; ++i) real(argv[i]);
    if (argc > 1) return PTEST_DONE();
    for (int v = 1; v <= 2; ++v) {
        P = v == 1 ? P1 : P2;
        fprintf(stderr, "version %d: an archive, plain header\n", v);
        case_archive(0);
        fprintf(stderr, "version %d: an archive, encoded header\n", v);
        case_archive(1);
    }
    fprintf(stderr, "version 2: branch converters\n");
    case_filters(P1, P2);
    return PTEST_DONE();
}
