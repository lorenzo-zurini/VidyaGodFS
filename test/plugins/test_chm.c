/* test_chm.c - the CHM plugin's tests (chm.c).
 *
 * CHMs made here: a small ITSF writer (version 3 or 2, directory chunks of any size, PMGL chunks with a PMGI chunk when
 * there are several, section 0 files before and after the compressed stream, empty files and folders) with section 1
 * compressed four ways:
 *   ITSS     the HTML Help compiler's way (lzxmakecab's ITSS variant, a reset every so many frames, the last frame
 *            filled with zeros): every interval must be made again, the record a few bytes;
 *   MAKECAB  the same with MAKECAB's variant (on data where the two choose differently): the intervals where they differ
 *            are kept RAW, the CHM still made again bit for bit;
 *   HAND     a hand-made LZX coder (uncompressed blocks of odd sizes across frame ends, literal-only verbatim blocks,
 *            padding bits of ones): all RAW, bit for bit;
 *   UNPADDED the ITSS compressor without the last frame's zeros (the stream stops at the length): made again too;
 *   SPLICE   ITSS's stream with one interval coded by hand: that interval RAW, every one after it made again;
 *   TAIL     ITSS's stream with bytes after its last interval (kept in the record).
 * And a CHM with no section 1 at all.
 *
 * Version 2 (test_e8): CHMs whose LZX has E8 translation (MAKECAB's translator, a reset every 2 frames): refused by version
 * 1, decoded by version 2 to the files as they were, every interval made again; version 2's record of a CHM without the
 * translation is version 1's; MAKECAB's variant with E8 falls back to RAW intervals, still bit for bit.
 *
 * Version 3 (test_v3): a CHM cut short inside its compressed stream (zlib's DotZLib.chm lost 2 bytes): refused by versions
 * 1 and 2; version 3 keeps the section as it is (the content is the CHM unchanged, a record of no stream that version 1
 * closes too) and lists the section 0 files inside the file and none of section 1; a CHM whose section lies inside the file
 * decodes to version 2's content and record byte for byte, and one whose stream inside the file does not decode is still
 * refused.
 *
 * Real CHMs: every *.chm in the folders named by VGFS_CHM_DIRS (colon-separated; read only), each decoded (by version 2), encoded back
 * whole and in random ranges, and every file 7-Zip extracts from it compared with the member of its name.
 *
 * Hostile input: absurd counts and sizes, names past their chunk, encints of more than 63 bits, a decompression bomb, LZX
 * that does not decode, records cut or changed, and a fuzz loop of random byte changes (CHM_FUZZ iterations, default 1500).
 *
 * Scratch files (7-Zip's) go under $TMPDIR. */
#include "ptest.h"
#include "../../src/lzxmakecab.h"   /* (the test makes the HTML Help compiler's streams with it) */

#include <dirent.h>
#include <strings.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_chm;
extern const vg_plugin vg_plugin_chm2;
extern const vg_plugin vg_plugin_chm3;
static const vg_plugin *P = &vg_plugin_chm;   /* (test_e8 points it at version 2 for a while) */
#define ITSS_KAT_SIZE 26222u   /* (the ITSS variant's stream of the table data: pinned when it made all 14 CHMs of the library again) */
#define ITSS_KAT_HASH 0x917803706891f6d2ull

/* ---------------------------------------------------------------------------------------------------------------- */
/* helpers                                                                                                            */

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng >> 16); }

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

static void bput(ptest_buf *b, const void *p, size_t n) { ptest_buf_write(b, p, n); }
static void bu8(ptest_buf *b, unsigned v) { uint8_t c = (uint8_t)v; bput(b, &c, 1); }
static void bu32(ptest_buf *b, uint32_t v) { uint8_t t[4]; w32(t, v); bput(b, t, 4); }
static void bu64(ptest_buf *b, uint64_t v) { uint8_t t[8]; w64(t, v); bput(b, t, 8); }
static void benc(ptest_buf *b, uint64_t v)   /* an ENCINT */
{
    uint8_t t[10]; int n = 0;
    do { t[n++] = (uint8_t)(v & 0x7f); v >>= 7; } while (v);
    for (int i = n - 1; i >= 0; i--) bu8(b, t[i] | (i ? 0x80 : 0));
}

/* HTML-like text: tags, words, repeats at many distances (what makes MAKECAB's and ITSS's choices differ), and noise */
static void gen(uint8_t *p, size_t n, int kind)
{
    static const char *words[] = { "<p>", "</p>\r\n", "<a href=\"topic", ".htm\">", "</a>", "the ", "help ", "window ", "index ",
                                   "<b>", "</b>", "contents ", "of ", "and ", "<li>", "Tron ", "2.0 ", "<img src=\"pic" };
    size_t i = 0;
    while (i < n) {
        if (kind == 0) {
            const char *w = words[rnd() % 18];
            for (size_t k = 0; w[k] && i < n; k++) p[i++] = (uint8_t)w[k];
            if (rnd() % 3 == 0 && i < n) p[i++] = (uint8_t)('0' + rnd() % 10);
            if (rnd() % 40 == 0 && i > 300) {   /* a copy of something from before, a little changed */
                size_t from = i - 1 - rnd() % (i > 20000 ? 20000 : i - 1), len = 8 + rnd() % 60;
                for (size_t k = 0; k < len && i < n; k++) p[i++] = p[from + k];
            }
        } else if (kind == 2) {   /* a table: rows like the rows above, a field changed here and there (repeated offsets) */
            const size_t w = 48;
            if (i < 3 * w) p[i++] = (uint8_t)('a' + rnd() % 26);
            else { uint32_t r = rnd() % 100; p[i] = r < 6 ? (uint8_t)('a' + rnd() % 26) : r < 60 ? p[i - w] : r < 85 ? p[i - 2 * w] : p[i - 3 * w]; i++; }
        } else p[i++] = (uint8_t)rnd();
    }
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* LZX streams for section 1                                                                                         */

enum { Z_ITSS, Z_MAKECAB, Z_HAND, Z_UNPADDED, Z_NONE, Z_SPLICE, Z_TAIL };

static int sink(void *arg, const uint8_t *p, uint32_t n, uint32_t un) { (void)un; ptest_buf_write(arg, p, n); return 0; }

/* MAKECAB's compressor (either variant) over [0, n), a folder per reset interval */
static size_t iends[4096];   /* (where each interval the last lzx_family made ends in its output) */
static uint32_t lzx_e8 = 0;  /* (test_e8) the E8 translation size the compressor is given, translating itself (MAKECAB's way) */
static void lzx_family(const uint8_t *d, size_t n, uint32_t wbits, uint32_t rframes, int variant, int pad, ptest_buf *out)
{
    int k = 0;
    const size_t I = (size_t)rframes * 32768, np = pad ? (n + 32767) / 32768 * 32768 : n;
    uint8_t *z = calloc(np + 1, 1);
    memcpy(z, d, n);
    LzxMakecab *m = LzxMakecabNew(wbits, 0x10000);
    CHECK(m && LzxMakecabVariant(m, variant) == LZXMK_OK);
    for (size_t s = 0; s < np; s += I) {
        if (s) CHECK(LzxMakecabNextFolder(m) == LZXMK_OK);
        const size_t e = s + I < np ? s + I : np;
        for (size_t a = s; a < e; a += 32768) CHECK(LzxMakecabCompress(m, z + a, (uint32_t)(e - a < 32768 ? e - a : 32768), lzx_e8, lzx_e8 != 0, sink, out) == LZXMK_OK);
        CHECK(LzxMakecabFlush(m, sink, out) == LZXMK_OK);
        if (k < 4096) iends[k++] = out->n;
    }
    LzxMakecabFree(m);
    free(z);
}

/* the hand-made coder: per interval an uncompressed block of an odd size (crossing a frame end when it can), then
 * literal-only verbatim blocks; padding bits of ones; no fill after the length */
typedef struct hbw { ptest_buf *o; uint64_t acc; int bits; } hbw;
static void hput(hbw *w, int n, uint32_t v)
{
    w->acc = w->acc << n | (v & ((1ull << n) - 1)); w->bits += n;
    while (w->bits >= 16) { uint32_t x = (uint32_t)(w->acc >> (w->bits - 16)); bu8(w->o, x & 0xFF); bu8(w->o, (x >> 8) & 0xFF); w->bits -= 16; }
    w->acc &= (1ull << w->bits) - 1;
}
static void halign(hbw *w, int whole) { int r = w->bits % 16; if (r || whole) hput(w, r ? 16 - r : 16, 0xFFFF); }
static uint32_t slots(uint32_t wbits) { static const uint8_t e[51] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17 }; uint32_t pos = 4, n = 4; do { n++; pos += 1u << e[n - 1]; } while (pos < (1u << wbits)); return n; }
/* a tree part as sent: a pretree giving symbols 0 and 9 one bit each ('0' and '1'); each length a delta */
static void hpart(hbw *w, int n, int lit)
{
    for (int i = 0; i < 20; i++) hput(w, 4, i == 0 || i == 9 ? 1 : 0);
    for (int i = 0; i < n; i++) hput(w, 1, lit ? 1 : 0);   /* (9: 0 -> 8; 0: unchanged) */
}
static void lzx_hand(const uint8_t *d, size_t n, uint32_t wbits, uint32_t rframes, ptest_buf *out)
{
    const size_t I = (size_t)rframes * 32768;
    const uint32_t nps = slots(wbits);
    hbw w = { out, 0, 0 };
    for (size_t s = 0; s < n; s += I) {
        const size_t e = s + I < n ? s + I : n;
        size_t o = s, fend = s + 32768;
        int trees = 0;
        hput(&w, 1, 0);   /* no E8 */
        size_t u = (e - s) / 2 + 30000 < e - s ? 32767 + 2 * (rnd() % 400) : 1;   /* odd */
        if (u > e - s) u = 1;
        hput(&w, 3, 3); hput(&w, 24, (uint32_t)u);
        halign(&w, 1);
        bu32(out, 1); bu32(out, 1); bu32(out, 1);
        for (size_t i = 0; i < u; i++) { bu8(out, d[o++]); if (o == fend) fend += 32768; }
        bu8(out, 0);   /* (the pad byte) */
        while (o < e) {
            size_t b = e - o < 20000 ? e - o : 20000;
            hput(&w, 3, 1); hput(&w, 24, (uint32_t)b);
            if (!trees) { hpart(&w, 256, 1); hpart(&w, 8 * (int)nps, 0); hpart(&w, 249, 0); trees = 1; }
            else { hpart(&w, 256, 0); hpart(&w, 8 * (int)nps, 0); hpart(&w, 249, 0); }   /* (unchanged lengths) */
            for (size_t i = 0; i < b; i++) { hput(&w, 8, d[o++]); if (o == fend) { halign(&w, 0); fend += 32768; } }
        }
        halign(&w, 0);
    }
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* the ITSF writer                                                                                                   */

typedef struct tfile { const char *name; int sec; const uint8_t *data; size_t n; } tfile;
typedef struct topt { int ver, z, ctrl_ver; uint32_t wbits, rframes, chunk; } topt;
static size_t spliced;   /* (the hand-coded interval's length, Z_SPLICE) */

/* A CHM of these section-1 files (and a section-0 file "/sec0.txt" after the stream, an empty "/#ITBITS" and a folder
 * "/images/"); *ulen_out: section 1's length */
static void make_chm(const topt *o, const tfile *f, int nf, ptest_buf *out, size_t *ulen_out)
{
    ptest_buf s1 = { 0 }, z = { 0 }, s0 = { 0 };
    uint64_t *off1 = calloc((size_t)nf + 1, 8);
    for (int i = 0; i < nf; i++) { off1[i] = s1.n; bput(&s1, f[i].data, f[i].n); }
    const size_t ulen = s1.n;
    *ulen_out = ulen;
    if (o->z == Z_TAIL) { lzx_family(s1.p, ulen, o->wbits, o->rframes, LZXMK_VARIANT_ITSS, 1, &z); bput(&z, "tail!", 5); }   /* (bytes after the stream's last interval) */
    else if (o->z == Z_ITSS) lzx_family(s1.p, ulen, o->wbits, o->rframes, LZXMK_VARIANT_ITSS, 1, &z);
    else if (o->z == Z_MAKECAB) lzx_family(s1.p, ulen, o->wbits, o->rframes, LZXMK_VARIANT_MAKECAB, 1, &z);
    else if (o->z == Z_UNPADDED) lzx_family(s1.p, ulen, o->wbits, o->rframes, LZXMK_VARIANT_ITSS, 0, &z);
    else if (o->z == Z_HAND) lzx_hand(s1.p, ulen, o->wbits, o->rframes, &z);
    else if (o->z == Z_SPLICE) {   /* ITSS's, but interval 1 coded by hand (the compressor still saw its bytes: the rest is ITSS's) */
        ptest_buf a = { 0 }, h = { 0 };
        lzx_family(s1.p, ulen, o->wbits, o->rframes, LZXMK_VARIANT_ITSS, 1, &a);
        const size_t I = (size_t)o->rframes * 32768;
        CHECK(ulen > 2 * I);
        lzx_hand(s1.p + I, I, o->wbits, o->rframes, &h);
        bput(&z, a.p, iends[0]); bput(&z, h.p, h.n); bput(&z, a.p + iends[1], a.n - iends[1]);
        spliced = h.n;
        free(a.p); free(h.p);
    }
    /* section 0: NameList, Transform/List, SpanInfo, ControlData, ResetTable, Content, then sec0.txt */
    struct { const char *name; size_t at, n; } e0[8];
    int n0 = 0;
    const int coded = o->z != Z_NONE;
#define S0(nm, ...) do { e0[n0].name = nm; e0[n0].at = s0.n; __VA_ARGS__; e0[n0].n = s0.n - e0[n0].at; n0++; } while (0)
    if (coded) {
        S0("::DataSpace/NameList", { static const uint8_t nl[60] = { 0x1e, 0, 2, 0, 0x0c, 0, 'U', 0, 'n', 0, 'c', 0, 'o', 0, 'm', 0, 'p', 0, 'r', 0, 'e', 0, 's', 0, 's', 0, 'e', 0, 'd', 0, 0, 0,
                                                                      0x0c, 0, 'M', 0, 'S', 0, 'C', 0, 'o', 0, 'm', 0, 'p', 0, 'r', 0, 'e', 0, 's', 0, 's', 0, 'e', 0, 'd', 0, 0, 0 }; bput(&s0, nl, 60); });
        S0("::DataSpace/Storage/MSCompressed/Transform/List", { for (int i = 0; i < 38; i++) bu8(&s0, "{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}"[i]); });
        S0("::DataSpace/Storage/MSCompressed/SpanInfo", { bu64(&s0, ulen); });
        S0("::DataSpace/Storage/MSCompressed/ControlData", {
            bu32(&s0, 6); bput(&s0, "LZXC", 4); bu32(&s0, (uint32_t)o->ctrl_ver);
            const uint32_t div = o->ctrl_ver == 2 ? 32768 : 1;
            bu32(&s0, o->rframes * 32768u / div); bu32(&s0, (1u << o->wbits) / div); bu32(&s0, 1); bu32(&s0, 0); });
        S0("::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable", {
            const uint32_t nfr = (uint32_t)((ulen + 32767) / 32768);
            bu32(&s0, 2); bu32(&s0, nfr); bu32(&s0, 8); bu32(&s0, 0x28); bu64(&s0, ulen); bu64(&s0, z.n); bu64(&s0, 32768);
            for (uint32_t i = 0; i < nfr; i++) bu64(&s0, i * 1000u); });   /* (the frames' offsets: no reader here needs them) */
        S0("::DataSpace/Storage/MSCompressed/Content", { bput(&s0, z.p, z.n); });
    }
    S0("/sec0.txt", { for (int i = 0; i < 777; i++) bu8(&s0, 'A' + i % 26); });
#undef S0
    /* the directory entries: section 0's, section 1's, "/#ITBITS", "/images/" */
    ptest_buf ents[1024];
    int ne = 0;
    memset(ents, 0, sizeof ents);
#define ENT(nm, sec, at, len) do { size_t l_ = strlen(nm); benc(&ents[ne], l_); bput(&ents[ne], nm, l_); benc(&ents[ne], sec); benc(&ents[ne], at); benc(&ents[ne], len); ne++; } while (0)
    ENT("/", 0, 0, 0);
    ENT("/#ITBITS", 0, 0, 0);
    ENT("/images/", 0, 0, 0);
    for (int i = 0; i < nf; i++) ENT(f[i].name, 1, off1[i], f[i].n);
    for (int i = 0; i < n0; i++) ENT(e0[i].name, 0, e0[i].at, e0[i].n);
#undef ENT
    /* chunks */
    ptest_buf dir = { 0 };
    int nchunks = 0, i = 0;
    uint8_t *ck = malloc(o->chunk);
    while (i < ne) {
        memset(ck, 0, o->chunk);
        memcpy(ck, "PMGL", 4);
        size_t at = 20; int cnt = 0;
        while (i < ne && at + ents[i].n <= o->chunk - 8) { memcpy(ck + at, ents[i].p, ents[i].n); at += ents[i].n; i++; cnt++; }
        CHECK(cnt > 0);
        if (!cnt) break;
        w32(ck + 4, (uint32_t)(o->chunk - at)); w32(ck + 12, (uint32_t)(nchunks - 1)); w32(ck + 16, i < ne ? (uint32_t)(nchunks + 1) : 0xFFFFFFFFu);
        w16(ck + o->chunk - 2, (uint32_t)cnt);
        for (size_t k = at; k < o->chunk - 2; k++) ck[k] = (uint8_t)(k * 7);   /* (stale bytes, as hhc leaves) */
        bput(&dir, ck, o->chunk); nchunks++;
    }
    const int npmgl = nchunks;
    if (npmgl > 1) {   /* an index chunk */
        memset(ck, 0, o->chunk); memcpy(ck, "PMGI", 4); w32(ck + 4, o->chunk - 30);
        bput(&dir, ck, o->chunk); nchunks++;
    }
    free(ck);
    for (int k = 0; k < ne; k++) free(ents[k].p);
    /* the file */
    const uint32_t hlen = o->ver == 3 ? 0x60 : 0x58;
    const uint64_t diroff = hlen + 0x18, dirlen = 0x54 + dir.n, dataoff = diroff + dirlen, total = dataoff + s0.n;
    uint8_t h[0x60] = { 0 };
    memcpy(h, "ITSF", 4); w32(h + 4, (uint32_t)o->ver); w32(h + 8, hlen); w32(h + 12, 1); w32(h + 16, 0x12345678); w32(h + 20, 0x409);
    w64(h + 0x38, hlen); w64(h + 0x40, 0x18); w64(h + 0x48, diroff); w64(h + 0x50, dirlen);
    if (o->ver == 3) w64(h + 0x58, dataoff);
    bput(out, h, hlen);
    uint8_t hs[0x18] = { 0 };
    w32(hs, 0x1FE); w64(hs + 8, total);
    bput(out, hs, 0x18);
    uint8_t sp[0x54] = { 0 };
    memcpy(sp, "ITSP", 4); w32(sp + 4, 1); w32(sp + 8, 0x54); w32(sp + 12, 10); w32(sp + 0x10, o->chunk); w32(sp + 0x14, 2);
    w32(sp + 0x18, npmgl > 1 ? 2 : 1); w32(sp + 0x1c, npmgl > 1 ? (uint32_t)npmgl : 0xFFFFFFFFu); w32(sp + 0x20, 0); w32(sp + 0x24, (uint32_t)npmgl - 1);
    w32(sp + 0x28, 0xFFFFFFFFu); w32(sp + 0x2c, (uint32_t)nchunks); w32(sp + 0x30, 0x409); w32(sp + 0x44, 0x54);
    w32(sp + 0x48, 0xFFFFFFFFu); w32(sp + 0x4c, 0xFFFFFFFFu); w32(sp + 0x50, 0xFFFFFFFFu);
    bput(out, sp, 0x54);
    bput(out, dir.p, dir.n);
    bput(out, s0.p, s0.n);
    CHECK(out->n == total);
    free(dir.p); free(s0.p); free(s1.p); free(z.p); free(off1);
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* decode, check, encode back                                                                                        */

typedef struct lst { char path[64][160]; uint32_t kind[64]; uint64_t at[64], size[64]; int n, more; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 64) { L->more++; return VG_OK; }
    snprintf(L->path[L->n], 160, "%s", m->path);
    L->kind[L->n] = m->kind; L->size[L->n] = m->size;
    L->at[L->n] = m->nextents ? m->extents[0].at : 0;
    CHECK(m->where == VG_IN_CONTENT);
    CHECK(m->nextents == (m->kind == VG_FILE && m->size ? 1u : 0u));
    if (L->n) CHECK(strcmp(L->path[L->n - 1], m->path) < 0);
    L->n++;
    return VG_OK;
}
static int find(const lst *L, const char *path) { for (int i = 0; i < L->n; i++) if (!strcmp(L->path[i], path)) return i; return -1; }

/* decode a CHM; VG_OK and content + record when it does (every check of encoding back made) */
static int roundtrip(const uint8_t *chm, size_t n, ptest_buf *C, ptest_buf *R, int quiet)
{
    ptest_mem cm; vg_reader cr = ptest_reader(&cm, chm, n);
    vg_writer cw = ptest_writer(C), rw = ptest_writer(R);
    char err[256] = "";
    if (P->decode(&cr, &cw, &rw, err, sizeof err) != VG_OK) { if (!quiet) fprintf(stderr, "  decode: %s\n", err); return VG_ERR; }
    ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, C->p, C->n), rr = ptest_reader(&m2, R->p, R->n);
    CHECK(P->encoded_size(&rc, &rr, err, sizeof err) == n);
    void *E = P->encoder_open(&rc, &rr, err, sizeof err);
    CHECK(E != NULL);
    if (!E) return VG_ERR;
    uint8_t *got = malloc(n + 1);
    CHECK(P->encode(E, 0, got, n, err, sizeof err) == VG_OK);
    CHECK(memcmp(got, chm, n) == 0);
    /* random ranges, backwards and forwards */
    for (int t = 0; t < 40; t++) {
        uint64_t a = rnd() % n, l = rnd() % (n - a + 1);
        if (l > 70000) l = 70000;
        CHECK(P->encode(E, a, got, (size_t)l, err, sizeof err) == VG_OK);
        CHECK(memcmp(got, chm + a, (size_t)l) == 0);
    }
    CHECK(P->encode(E, n - 1, got, 2, err, sizeof err) == VG_ERR);   /* past the end */
    P->encoder_close(E);
    free(got);
    return VG_OK;
}

static void test_synthetic(void)
{
    static uint8_t html[700000], bin[90000], small[3000], table[200000];
    gen(html, sizeof html, 0); gen(bin, sizeof bin, 1); gen(small, sizeof small, 0); gen(table, sizeof table, 2);
    const tfile files[] = { { "/#SYSTEM", 1, small, 300 }, { "/index.htm", 1, html, 300000 }, { "/images/pic.gif", 1, bin, sizeof bin },
                            { "/topics/a.htm", 1, html + 300000, 400000 }, { "/empty.txt", 1, small, 0 }, { "/z.hhc", 1, small, 2999 },
                            { "/topics/table.htm", 1, table, sizeof table } };
    const int nf = 7;
    /* the precondition of the MAKECAB case: on this data the two variants choose differently */
    {
        ptest_buf a = { 0 }, b = { 0 };
        lzx_family(table, sizeof table, 16, 2, LZXMK_VARIANT_ITSS, 1, &a);
        lzx_family(table, sizeof table, 16, 2, LZXMK_VARIANT_MAKECAB, 1, &b);
        CHECK(a.n != b.n || memcmp(a.p, b.p, a.n) != 0);
        /* the known answer: the ITSS variant's stream as it was checked against every CHM of the library */
        uint64_t hsh = 1469598103934665603ull;
        for (size_t i = 0; i < a.n; i++) hsh = (hsh ^ a.p[i]) * 1099511628211ull;
        fprintf(stderr, "  ITSS stream of the table: %zu bytes, FNV-1a %016llx\n", a.n, (unsigned long long)hsh);
        CHECK(a.n == ITSS_KAT_SIZE && hsh == ITSS_KAT_HASH);
        free(a.p); free(b.p);
    }
    const topt opts[] = {
        { 3, Z_ITSS, 2, 16, 2, 4096 },     /* hhc's usual */
        { 2, Z_ITSS, 1, 17, 4, 512 },      /* version 2, LZXC version 1 (bytes), 128 KiB window, a reset every 4 frames, many chunks */
        { 3, Z_ITSS, 2, 15, 1, 8192 },     /* the smallest window, a reset every frame */
        { 3, Z_MAKECAB, 2, 16, 2, 4096 },
        { 3, Z_HAND, 2, 16, 2, 4096 },
        { 3, Z_HAND, 2, 21, 3, 1024 },
        { 3, Z_UNPADDED, 2, 16, 2, 4096 },
        { 3, Z_NONE, 2, 16, 2, 4096 },
        { 3, Z_SPLICE, 2, 16, 2, 4096 },
        { 3, Z_TAIL, 2, 16, 2, 4096 },
    };
    for (size_t t = 0; t < sizeof opts / sizeof *opts; t++) {
        const topt *o = &opts[t];
        ptest_buf chm = { 0 }, C = { 0 }, R = { 0 };
        size_t ulen;
        make_chm(o, files, o->z == Z_NONE ? 0 : nf, &chm, &ulen);
        ptest_mem m; vg_reader cr = ptest_reader(&m, chm.p, chm.n);
        CHECK(P->recognise(&cr) == 1);
        lst L = { .n = 0 };
        char err[256] = "";
        CHECK(P->list(&cr, on_member, &L, err, sizeof err) == VG_OK);
        CHECK(roundtrip(chm.p, chm.n, &C, &R, 0) == VG_OK);
        fprintf(stderr, "  case %zu (z %d): CHM %zu bytes, content %zu, record %zu\n", t, o->z, chm.n, C.n, R.n);
        /* every file is its bytes in the content */
        if (o->z != Z_NONE) {
            for (int i = 0; i < nf; i++) {
                int k = find(&L, files[i].name + 1);
                CHECK(k >= 0);
                if (k < 0) continue;
                CHECK(L.kind[k] == VG_FILE && L.size[k] == files[i].n);
                CHECK(L.at[k] + files[i].n <= C.n && (files[i].n == 0 || memcmp(C.p + L.at[k], files[i].data, files[i].n) == 0));
            }
            CHECK(find(&L, "topics") >= 0 && L.kind[find(&L, "topics")] == VG_DIR);
            CHECK(find(&L, "::DataSpace/Storage/MSCompressed/Content") < 0);   /* (the stream is not a member) */
            CHECK(find(&L, "::DataSpace/Storage/MSCompressed/ControlData") >= 0);
        } else CHECK(C.n == chm.n);
        int k = find(&L, "sec0.txt");   /* after the stream */
        CHECK(k >= 0 && L.size[k] == 777);
        if (k >= 0) CHECK(L.at[k] + 777 <= C.n && memcmp(C.p + L.at[k], "ABCDEFGHIJ", 10) == 0 && C.p[L.at[k] + 776] == 'A' + 776 % 26);
        k = find(&L, "#ITBITS");
        CHECK(k >= 0 && L.kind[k] == VG_FILE && L.size[k] == 0);
        k = find(&L, "images");
        CHECK(k >= 0 && L.kind[k] == VG_DIR);
        CHECK(find(&L, "") < 0 && L.more == 0);
        /* what the record costs */
        size_t z = chm.n - (C.n - ulen);   /* the stream's length */
        if (o->z == Z_ITSS || o->z == Z_NONE || o->z == Z_UNPADDED || o->z == Z_TAIL) CHECK(R.n < 200);   /* (unpadded: made again without zeros) */
        if (o->z == Z_HAND) CHECK(R.n >= z && R.n < z + 200);
        if (o->z == Z_MAKECAB) CHECK(R.n > 200 && R.n < z + 200);
        if (o->z == Z_SPLICE) CHECK(R.n >= spliced && R.n < spliced + 200);   /* (that interval RAW, every one after it made again) */
        free(chm.p); free(C.p); free(R.p);
    }
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* hostile input                                                                                                     */

static void must_refuse(const uint8_t *p, size_t n, const char *what)
{
    ptest_buf C = { 0 }, R = { 0 };
    ptest_mem m; vg_reader cr = ptest_reader(&m, p, n);
    vg_writer cw = ptest_writer(&C), rw = ptest_writer(&R);
    char err[256] = "";
    int r = P->decode(&cr, &cw, &rw, err, sizeof err);
    CHECK(r == VG_ERR);
    if (r != VG_ERR) fprintf(stderr, "  not refused: %s\n", what);
    CHECK(err[0] != 0);
    free(C.p); free(R.p);
}

static uint64_t find_bytes(const uint8_t *p, size_t n, const char *s)
{
    size_t l = strlen(s);
    for (size_t i = 0; i + l <= n; i++) if (!memcmp(p + i, s, l)) return i;
    return UINT64_MAX;
}

static void test_hostile(void)
{
    static uint8_t html[200000];
    gen(html, sizeof html, 0);
    const tfile files[] = { { "/a.htm", 1, html, sizeof html } };
    const topt o = { 3, Z_ITSS, 2, 16, 2, 4096 };
    ptest_buf chm = { 0 };
    size_t ulen;
    make_chm(&o, files, 1, &chm, &ulen);
    uint8_t *x = malloc(chm.n);
    const uint64_t dir = 0x60 + 0x18;
#define MUT(code, what) do { memcpy(x, chm.p, chm.n); code; must_refuse(x, chm.n, what); } while (0)
    must_refuse(chm.p, 0x50, "short");
    MUT(x[0] = 'X', "magic");
    MUT(w32(x + 4, 4), "ITSF version");
    MUT(w64(x + 0x48, chm.n), "directory past the end");
    MUT(w32(x + dir + 0x10, 0), "chunks of 0 bytes");
    MUT(w32(x + dir + 0x10, 1u << 30), "chunks of 1 GiB");
    MUT(w32(x + dir + 0x2c, 0x7FFFFFFF), "absurd chunk count");
    MUT(w32(x + dir + 0x54 + 4, 4096), "PMGL free space past the chunk");
    MUT(x[dir + 0x54 + 20] = 0xFF; x[dir + 0x54 + 21] = 0xFF, "a name past its chunk");
    MUT(memset(x + dir + 0x54 + 20, 0x81, 12), "an encint of more than 63 bits");
    uint64_t cd = find_bytes(chm.p, chm.n, "LZXC");
    CHECK(cd != UINT64_MAX);
    MUT(x[cd] = 'Q', "not LZXC");
    MUT(w32(x + cd + 4, 3), "LZXC version 3");
    MUT(w32(x + cd + 12, 3), "a window of 3 frames");
    MUT(w32(x + cd + 8, 0), "a reset interval of 0");
    const uint64_t rt = cd + 24, z = rt + 0x28 + 8 * ((ulen + 32767) / 32768);   /* the reset table after the control data; the stream */
    MUT(w64(x + rt + 0x10, (uint64_t)1 << 50), "a decompression bomb");
    {
        lst L = { .n = 0 };
        char err[256] = "";
        ptest_mem m; vg_reader cr = ptest_reader(&m, x, chm.n);
        CHECK(P->list(&cr, on_member, &L, err, sizeof err) == VG_ERR && strstr(err, "bomb"));   /* (refused before anything is made) */
    }
    MUT(w64(x + rt + 0x10, ulen + 100000), "more than the stream makes");
    MUT(x[z + 1] |= 0x80, "an E8 header");
    MUT(memset(x + z + 2, 0xFF, 40), "trees that do not decode");
#undef MUT
    for (int t = 0; t < 30; t++) {   /* a changed stream: refused, or made again bit for bit (RAW) */
        memcpy(x, chm.p, chm.n);
        x[z + rnd() % 2000] ^= (uint8_t)(1 + rnd() % 255);
        ptest_buf C2 = { 0 }, R2 = { 0 };
        (void)roundtrip(x, chm.n, &C2, &R2, 1);
        free(C2.p); free(R2.p);
    }
    /* records cut and changed: the encoder refuses or makes something, never crashes */
    ptest_buf C = { 0 }, R = { 0 };
    CHECK(roundtrip(chm.p, chm.n, &C, &R, 0) == VG_OK);
    for (int t = 0; t < 300 && R.n; t++) {
        uint8_t *r = malloc(R.n);
        memcpy(r, R.p, R.n);
        size_t rn = R.n;
        if (t % 3 == 0) rn = rnd() % R.n; else r[rnd() % R.n] ^= (uint8_t)(1 + rnd() % 255);
        ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, C.p, C.n), rr = ptest_reader(&m2, r, rn);
        char err[256];
        (void)P->encoded_size(&rc, &rr, err, sizeof err);
        void *E = P->encoder_open(&rc, &rr, err, sizeof err);
        if (E) {
            uint8_t *got = malloc(chm.n);
            (void)P->encode(E, 0, got, chm.n, err, sizeof err);
            P->encoder_close(E);
            free(got);
        }
        free(r);
    }
    /* the content of another size */
    {
        ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, C.p, C.n - 1), rr = ptest_reader(&m2, R.p, R.n);
        char err[256];
        CHECK(P->encoder_open(&rc, &rr, err, sizeof err) == NULL);
    }
    /* the fuzz loop */
    const char *fz = getenv("CHM_FUZZ");
    int iters = fz ? atoi(fz) : 1500, held = 0;
    for (int t = 0; t < iters; t++) {
        memcpy(x, chm.p, chm.n);
        int k = 1 + (int)(rnd() % 4);
        for (int j = 0; j < k; j++) {
            size_t at = rnd() % 3 ? rnd() % (size_t)(z + 64) : rnd() % chm.n;   /* (mostly the headers and directory) */
            x[at] ^= (uint8_t)(1 + rnd() % 255);
        }
        size_t n = rnd() % 10 ? chm.n : rnd() % chm.n;
        ptest_mem m; vg_reader cr = ptest_reader(&m, x, n);
        (void)P->recognise(&cr);
        lst L = { .n = 0 };
        char err[256];
        (void)P->list(&cr, on_member, &L, err, sizeof err);
        ptest_buf C2 = { 0 }, R2 = { 0 };
        if (roundtrip(x, n, &C2, &R2, 1) == VG_OK) held++;
        free(C2.p); free(R2.p);
    }
    fprintf(stderr, "  fuzz: %d of %d changed CHMs still decode (and encode back)\n", held, iters);
    free(C.p); free(R.p);
    free(x); free(chm.p);
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* real CHMs                                                                                                         */

typedef struct rl { char **path; uint64_t *at, *size; int n, cap; } rl;
static int on_real(void *u, const vg_member *m)
{
    rl *L = u;
    if (m->kind != VG_FILE) return VG_OK;
    if (L->n == L->cap) { L->cap = L->cap ? L->cap * 2 : 256; L->path = realloc(L->path, L->cap * sizeof *L->path); L->at = realloc(L->at, L->cap * 8); L->size = realloc(L->size, L->cap * 8); }
    L->path[L->n] = strdup(m->path); L->at[L->n] = m->nextents ? m->extents[0].at : 0; L->size[L->n] = m->size; L->n++;
    return VG_OK;
}

static int compare_tree(const char *root, const char *rel, const rl *L, const ptest_buf *C, int *files, int *bad)
{
    char p[4096];
    snprintf(p, sizeof p, "%s/%s", root, rel);
    DIR *d = opendir(p);
    if (!d) return -1;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char r2[4096], full[8192];
        snprintf(r2, sizeof r2, "%s%s%s", rel, *rel ? "/" : "", e->d_name);
        snprintf(full, sizeof full, "%s/%s", root, r2);
        struct stat st;
        if (stat(full, &st)) continue;
        if (S_ISDIR(st.st_mode)) { compare_tree(root, r2, L, C, files, bad); continue; }
        size_t n = 0;
        unsigned char *f = ptest_slurp(full, &n);
        int k = -1;
        for (int i = 0; i < L->n; i++) if (!strcmp(L->path[i], r2)) k = i;
        (*files)++;
        if (k < 0 || !f || L->size[k] != n || (n && memcmp(C->p + L->at[k], f, n))) { (*bad)++; fprintf(stderr, "    differs from 7-Zip's: %s\n", r2); }
        free(f);
    }
    closedir(d);
    return 0;
}

static void test_real(void)
{
    const char *dirs = getenv("VGFS_CHM_DIRS");
    if (!dirs || !*dirs) { fprintf(stderr, "real CHMs: VGFS_CHM_DIRS not set, skipped\n"); return; }
    const char *td = getenv("TMPDIR");
    char *list = strdup(dirs);
    int total = 0;
    for (char *dir = strtok(list, ":"); dir; dir = strtok(NULL, ":")) {
        DIR *d = opendir(dir);
        if (!d) continue;
        struct dirent *e;
        while ((e = readdir(d))) {
            size_t l = strlen(e->d_name);
            if (l < 4 || strcasecmp(e->d_name + l - 4, ".chm")) continue;
            char path[4096];
            snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
            size_t n = 0;
            unsigned char *chm = ptest_slurp(path, &n);
            if (!chm) continue;
            total++;
            ptest_buf C = { 0 }, R = { 0 };
            ptest_mem m; vg_reader cr = ptest_reader(&m, chm, n);
            rl L = { 0 };
            char err[256] = "";
            CHECK(P->recognise(&cr) == 1);
            CHECK(P->list(&cr, on_real, &L, err, sizeof err) == VG_OK);
            /* (version 2 reads every CHM version 1 reads, and the E8 ones of HTML Help 1.0: NAM's) */
            P = &vg_plugin_chm2;
            int ok = roundtrip(chm, n, &C, &R, 0) == VG_OK;
            P = &vg_plugin_chm;
            CHECK(ok);
            CHECK(R.n < 64 + n / 500);   /* (every CHM of the library: every interval made again, a few bytes each) */
            /* every file 7-Zip extracts is its member's bytes */
            int files = 0, bad = 0;
            char tmp[4096], cmd[20000];
            snprintf(tmp, sizeof tmp, "%s/vgfs_chm_%d", td && *td ? td : "/tmp", (int)getpid());
            snprintf(cmd, sizeof cmd, "rm -rf '%s' && mkdir -p '%s' && 7z x -y -o'%s' '%s' >/dev/null 2>&1", tmp, tmp, tmp, path);
            if (ok && system(cmd) == 0) { compare_tree(tmp, "", &L, &C, &files, &bad); CHECK(bad == 0 && files > 0); }
            snprintf(cmd, sizeof cmd, "rm -rf '%s'", tmp);
            if (system(cmd)) {}
            fprintf(stderr, "  %s: %zu bytes, %d files (%d checked against 7-Zip), content %zu, record %zu\n", e->d_name, n, L.n, files, C.n, R.n);
            for (int i = 0; i < L.n; i++) free(L.path[i]);
            free(L.path); free(L.at); free(L.size);
            free(C.p); free(R.p); free(chm);
        }
        closedir(d);
    }
    free(list);
    fprintf(stderr, "real CHMs: %d\n", total);
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* version 2: LZX with E8 translation (HTML Help 1.0's CHMs, NAM's Internet Explorer 4 help files)                    */

/* x86-like bytes: CALLs (E8 and a 32-bit relative target, near or far, forwards or back) among noise; no E8 in a frame's
 * last 10 bytes (where readers and MAKECAB's translator disagree), so the files must come back exactly */
static void gen_x86(uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n;) {
        if (i % 32768 >= 32768 - 16 || n - i < 16) { p[i] = (uint8_t)(rnd() % 0xE0); i++; continue; }
        uint32_t r = rnd() % 100;
        if (r < 12) {
            int32_t rel = r < 6 ? (int32_t)(rnd() % 400000) - 200000 : r == 11 ? 12000000 : (int32_t)rnd();   /* (11: exactly the translation size, kept as it is) */
            p[i] = 0xE8; p[i + 1] = (uint8_t)rel; p[i + 2] = (uint8_t)(rel >> 8); p[i + 3] = (uint8_t)(rel >> 16); p[i + 4] = (uint8_t)(rel >> 24);
            i += 5;
        } else if (r < 60 && i > 64) { p[i] = p[i - 1 - rnd() % 48]; if (p[i] == 0xE8) p[i] = 0x90; i++; }
        else { p[i] = (uint8_t)(rnd() % 0xE0); i++; }
    }
}

static void test_e8(void)
{
    static uint8_t code[300000], html[70000];
    gen_x86(code, sizeof code); gen(html, sizeof html, 0);
    size_t ne8 = 0;
    for (size_t i = 0; i < sizeof code; i++) ne8 += code[i] == 0xE8;
    const tfile files[] = { { "/bin/code.dll", 1, code, sizeof code }, { "/index.htm", 1, html, sizeof html } };
    const topt o = { 3, Z_ITSS, 2, 16, 2, 4096 };   /* a reset every 2 frames: 6 intervals, positions counted from each one */
    ptest_buf chm = { 0 }, C = { 0 }, R = { 0 }, C1 = { 0 }, R1 = { 0 };
    size_t ulen;
    lzx_e8 = 12000000u;   /* MAKECAB's */
    make_chm(&o, files, 2, &chm, &ulen);
    lzx_e8 = 0;
    fprintf(stderr, "  E8 CHM: %zu bytes, %zu E8 bytes in its code\n", chm.n, ne8);
    CHECK(ne8 > 5000);
    /* version 1 refuses it, as before */
    CHECK(vg_plugin_find("CHM", 2) == &vg_plugin_chm2);
    P = &vg_plugin_chm;
    CHECK(roundtrip(chm.p, chm.n, &C1, &R1, 1) == VG_ERR);
    /* version 2: decoded, every interval made again by the compressor (a record of a few bytes, VGCHMRC2) */
    P = &vg_plugin_chm2;
    CHECK(roundtrip(chm.p, chm.n, &C, &R, 0) == VG_OK);
    fprintf(stderr, "  E8 CHM: content %zu, record %zu\n", C.n, R.n);
    {   /* version 3 the same */
        ptest_buf C3 = { 0 }, R3 = { 0 };
        P = &vg_plugin_chm3;
        CHECK(roundtrip(chm.p, chm.n, &C3, &R3, 0) == VG_OK);
        CHECK(C3.n == C.n && R3.n == R.n && C.n && memcmp(C3.p, C.p, C.n) == 0 && memcmp(R3.p, R.p, R.n) == 0);
        P = &vg_plugin_chm2;
        free(C3.p); free(R3.p);
    }
    CHECK(R.n < 200 && R.n >= 8 && memcmp(R.p, "VGCHMRC2", 8) == 0);
    {
        ptest_mem m; vg_reader cr = ptest_reader(&m, chm.p, chm.n);
        lst L = { .n = 0 };
        char err[256] = "";
        CHECK(P->list(&cr, on_member, &L, err, sizeof err) == VG_OK);
        for (int i = 0; i < 2; i++) {   /* the files as they were before the translation */
            int k = find(&L, files[i].name + 1);
            CHECK(k >= 0);
            if (k >= 0) CHECK(L.size[k] == files[i].n && L.at[k] + files[i].n <= C.n && memcmp(C.p + L.at[k], files[i].data, files[i].n) == 0);
        }
    }
    /* the record changed: an E8 size of 0, a size changed, the magic of version 1 */
    {
        ptest_buf R2 = { 0 };
        ptest_buf_write(&R2, R.p, R.n);
        ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, C.p, C.n), rr = ptest_reader(&m2, R2.p, R2.n);
        char err[256];
        R2.p[7] = '1';
        CHECK(P->encoder_open(&rc, &rr, err, sizeof err) == NULL);
        free(R2.p);
    }
    /* a CHM without the translation: version 2's record is version 1's, byte for byte */
    {
        ptest_buf plain = { 0 }, Ca = { 0 }, Ra = { 0 }, Cb = { 0 }, Rb = { 0 };
        make_chm(&o, files, 2, &plain, &ulen);
        P = &vg_plugin_chm;
        CHECK(roundtrip(plain.p, plain.n, &Ca, &Ra, 0) == VG_OK);
        P = &vg_plugin_chm2;
        CHECK(roundtrip(plain.p, plain.n, &Cb, &Rb, 0) == VG_OK);
        CHECK(Ra.n == Rb.n && memcmp(Ra.p, Rb.p, Ra.n) == 0 && Ca.n == Cb.n && memcmp(Ca.p, Cb.p, Ca.n) == 0);
        CHECK(Rb.n >= 8 && memcmp(Rb.p, "VGCHMRC1", 8) == 0);
        free(plain.p); free(Ca.p); free(Ra.p); free(Cb.p); free(Rb.p);
    }
    /* a fallback: MAKECAB's variant with E8 (intervals it chooses otherwise kept RAW), still bit for bit */
    {
        ptest_buf mk = { 0 }, Cm = { 0 }, Rm = { 0 };
        const topt om = { 3, Z_MAKECAB, 2, 16, 2, 4096 };
        static uint8_t table[200000];
        gen(table, sizeof table, 2);
        const tfile f2[] = { { "/bin/code.dll", 1, code, sizeof code }, { "/t.htm", 1, table, sizeof table } };
        lzx_e8 = 12000000u;
        make_chm(&om, f2, 2, &mk, &ulen);
        lzx_e8 = 0;
        CHECK(roundtrip(mk.p, mk.n, &Cm, &Rm, 0) == VG_OK);
        fprintf(stderr, "  E8 CHM (MAKECAB's variant): record %zu of %zu\n", Rm.n, mk.n);
        CHECK(Rm.n > 200);
        free(mk.p); free(Cm.p); free(Rm.p);
    }
    /* damaged: the stream cut in its middle */
    {
        uint64_t at = find_bytes(chm.p, chm.n, "/sec0.txt");
        (void)at;
        ptest_buf cut = { 0 };
        ptest_buf_write(&cut, chm.p, chm.n);
        const size_t s0 = (size_t)(chm.n - (C.n - ulen)) / 2 + 0x2000;   /* (somewhere in the compressed stream) */
        for (size_t i = s0; i < s0 + 64 && i < cut.n; i++) cut.p[i] ^= 0x5A;
        ptest_buf Cd = { 0 }, Rd = { 0 };
        CHECK(roundtrip(cut.p, cut.n, &Cd, &Rd, 1) == VG_ERR || Rd.n > 200);
        free(cut.p); free(Cd.p); free(Rd.p);
    }
    P = &vg_plugin_chm;
    free(chm.p); free(C.p); free(R.p); free(C1.p); free(R1.p);
}

/* the listing of plugin Q */
static int list_q(const vg_plugin *Q, const uint8_t *p, size_t n, lst *L, char *err)
{
    memset(L, 0, sizeof *L);
    ptest_mem m; vg_reader cr = ptest_reader(&m, p, n);
    return Q->list(&cr, on_member, L, err, 256);
}

static void test_v3(void)
{
    static uint8_t html[150000];
    gen(html, sizeof html, 0);
    const tfile files[] = { { "/a.htm", 1, html, 100000 }, { "/b/c.htm", 1, html + 100000, 50000 } };
    const topt o = { 3, Z_ITSS, 2, 16, 2, 4096 };
    ptest_buf chm = { 0 }, C2 = { 0 }, R2 = { 0 }, C3 = { 0 }, R3 = { 0 };
    size_t ulen;
    make_chm(&o, files, 2, &chm, &ulen);
    CHECK(vg_plugin_find("CHM", 3) == &vg_plugin_chm3);
    char err[256] = "";
    lst L2, L3;
    /* a whole CHM: version 3 is version 2 */
    P = &vg_plugin_chm2;
    CHECK(roundtrip(chm.p, chm.n, &C2, &R2, 0) == VG_OK);
    P = &vg_plugin_chm3;
    CHECK(roundtrip(chm.p, chm.n, &C3, &R3, 0) == VG_OK);
    CHECK(C2.n == C3.n && memcmp(C2.p, C3.p, C2.n) == 0 && R2.n == R3.n && memcmp(R2.p, R3.p, R2.n) == 0);
    CHECK(list_q(&vg_plugin_chm2, chm.p, chm.n, &L2, err) == VG_OK && list_q(&vg_plugin_chm3, chm.p, chm.n, &L3, err) == VG_OK);
    CHECK(L2.n == L3.n && find(&L3, "a.htm") >= 0);
    for (int i = 0; i < L2.n && i < L3.n; i++) CHECK(!strcmp(L2.path[i], L3.path[i]) && L2.at[i] == L3.at[i] && L2.size[i] == L3.size[i]);
    free(C2.p); free(R2.p); free(C3.p); free(R3.p);
    memset(&C2, 0, sizeof C2); memset(&R2, 0, sizeof R2);
    /* cut short inside the stream: the stream's last 2 bytes gone, and /sec0.txt after it (777 bytes) */
    const size_t cutn = chm.n - 777 - 2;
    const uint8_t *cut = chm.p;
    P = &vg_plugin_chm;
    CHECK(roundtrip(cut, cutn, &C2, &R2, 1) == VG_ERR); free(C2.p); free(R2.p); memset(&C2, 0, sizeof C2); memset(&R2, 0, sizeof R2);
    P = &vg_plugin_chm2;
    CHECK(roundtrip(cut, cutn, &C2, &R2, 1) == VG_ERR); free(C2.p); free(R2.p); memset(&C2, 0, sizeof C2); memset(&R2, 0, sizeof R2);
    CHECK(list_q(&vg_plugin_chm2, cut, cutn, &L2, err) == VG_ERR && strstr(err, "past the end"));
    P = &vg_plugin_chm3;
    memset(&C3, 0, sizeof C3); memset(&R3, 0, sizeof R3);
    CHECK(roundtrip(cut, cutn, &C3, &R3, 0) == VG_OK);
    CHECK(C3.n == cutn && memcmp(C3.p, cut, cutn) == 0);                  /* the content is the CHM as it is */
    CHECK(R3.n >= 8 && R3.n < 64 && memcmp(R3.p, "VGCHMRC1", 8) == 0);    /* version 1's record of no stream */
    {
        ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, C3.p, C3.n), rr = ptest_reader(&m2, R3.p, R3.n);
        CHECK(vg_plugin_chm.encoded_size(&rc, &rr, err, sizeof err) == cutn);   /* (version 1 closes it) */
        void *E = vg_plugin_chm.encoder_open(&rc, &rr, err, sizeof err);
        uint8_t *got = malloc(cutn);
        CHECK(E && got && vg_plugin_chm.encode(E, 0, got, cutn, err, sizeof err) == VG_OK && memcmp(got, cut, cutn) == 0);
        if (E) vg_plugin_chm.encoder_close(E);
        free(got);
    }
    CHECK(list_q(&vg_plugin_chm3, cut, cutn, &L3, err) == VG_OK);
    CHECK(find(&L3, "a.htm") < 0 && find(&L3, "b/c.htm") < 0 && find(&L3, "sec0.txt") < 0);   /* section 1, and a file past the end */
    {
        int rt = find(&L3, "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable");
        int cd = find(&L3, "::DataSpace/Storage/MSCompressed/ControlData");
        CHECK(rt >= 0 && cd >= 0 && find(&L3, "::DataSpace/Storage/MSCompressed/Content") < 0);
        CHECK(cd >= 0 && L3.size[cd] == 28 && memcmp(C3.p + L3.at[cd] + 4, "LZXC", 4) == 0);   /* where it is in the CHM */
    }
    free(C3.p); free(R3.p);
    /* a stream inside the file that does not decode: refused as by version 2 */
    {
        uint64_t cdat = find_bytes(chm.p, chm.n, "LZXC");
        const uint64_t z = cdat + 24 + 0x28 + 8 * ((ulen + 32767) / 32768);
        uint8_t *x = malloc(chm.n);
        memcpy(x, chm.p, chm.n);
        memset(x + z + 2, 0xFF, 40);
        memset(&C3, 0, sizeof C3); memset(&R3, 0, sizeof R3);
        CHECK(roundtrip(x, chm.n, &C3, &R3, 1) == VG_ERR);
        free(C3.p); free(R3.p); free(x);
    }
    P = &vg_plugin_chm;
    free(chm.p);
    fprintf(stderr, "  version 3: a CHM cut inside its stream kept as it is; whole CHMs as version 2\n");
}

int main(void)
{
    CHECK(vg_plugin_find("CHM", 1) == P);
    test_synthetic();
    test_hostile();
    test_real();
    test_e8();   /* (last: the KAT above needs the generator's state as it was) */
    test_v3();
    return PTEST_DONE();
}
