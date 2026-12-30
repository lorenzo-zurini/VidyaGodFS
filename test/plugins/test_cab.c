/* test_cab.c - the CAB plugin's tests (cab.c).
 *
 * Cabinets made here: a small MSCF writer puts stored, MSZIP and LZX folders together (with header, folder and data
 * reserves, set names, odd checksums and names in Windows-1252 and UTF-8). MSZIP folders come from a little deflate
 * encoder here (fixed codes and stored blocks, the window carried between blocks, padding bits that are not zero);
 * LZX folders from the MAKECAB 1.00 compressor (lzxmakecab.h: a cabinet MAKECAB would make, which the plugin should
 * make again and record in a few bytes), and from a hand-made LZX encoder here (literal-only verbatim blocks and
 * odd-sized uncompressed blocks across frame ends: valid LZX no MAKECAB made, which must fall back to tokens).
 *
 * MSZIP folders made by zlib (each block deflateInit2 and Z_FINISH, with the folder's previous 32 KiB as its preset
 * dictionary as Microsoft's coder does, or without one as Wine's does) must become zlib family units of a few bytes,
 * the hand-made ones token units, and a family unit whose setting does not hold must be refused.
 *
 * Real cabinets: every MSCF file in the folders named by VGFS_CAB_DIRS (colon-separated; read only), each decoded,
 * encoded back whole and in random ranges, and every file's bytes compared with what cabextract extracts.
 *
 * Version 6 (test_set): two cabinets of a set made by hand from one MAKECAB LZX folder cut inside a frame: the first
 * decodes its whole frames and keeps the split one, the second keeps its continued folder and decodes the folder after
 * it; continued files are not listed; versions 5 and before refuse both; a cabinet that continues nothing gives version
 * 5's content and record; damaged sets are refused.
 *
 * Hostile input: absurd counts, offsets past the end, overruns, a decompression bomb, LZX trees that do not decode,
 * and a fuzz loop of random byte changes over cabinets and records (CAB_FUZZ iterations, default 1500).
 *
 * Scratch files (cabextract's) go under $TMPDIR. */
#include "ptest.h"
#include "dizip.h"
#include "../../src/lzxmakecab.h"   /* (the test makes MAKECAB cabinets with it; not on the test target's include path) */
#include "zfamily.h"
#include "qtm.h"
#include "qtmenc.h"

#include <zlib.h>

#include <dirent.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

extern const vg_plugin vg_plugin_cab2;
extern const vg_plugin vg_plugin_cab3;
extern const vg_plugin vg_plugin_cab4;
static const vg_plugin *P = &vg_plugin_cab2;

/* ---------------------------------------------------------------------------------------------------------------- */
/* helpers                                                                                                            */

#define RNG_START 0x9E3779B97F4A7C15ull
static uint64_t rng = RNG_START;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng >> 16); }

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v); w16(p + 2, v >> 16); }
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void bput(ptest_buf *b, const void *p, size_t n) { ptest_buf_write(b, p, n); }
static void bu8(ptest_buf *b, unsigned v) { uint8_t c = (uint8_t)v; bput(b, &c, 1); }
static void bu16(ptest_buf *b, unsigned v) { uint8_t t[2]; w16(t, v); bput(b, t, 2); }
static void bu32(ptest_buf *b, uint32_t v) { uint8_t t[4]; w32(t, v); bput(b, t, 4); }

static uint32_t csum(const uint8_t *p, size_t n, uint32_t s)
{
    size_t i = 0;
    for (; i + 4 <= n; i += 4) s ^= r32(p + i);
    uint32_t u = 0;
    switch (n & 3) { case 3: u |= (uint32_t)p[i++] << 16; /* fall through */ case 2: u |= (uint32_t)p[i++] << 8; /* fall through */ case 1: u |= p[i]; /* fall through */ default: break; }
    return s ^ u;
}

/* data that compresses like real files: words, x86-ish code with CALLs (E8), and noise */
static void gen(uint8_t *p, size_t n, int kind)
{
    static const char *words[] = { "the ", "cabinet ", "folder ", "LZX ", "window ", "frame ", "MSZIP ", "data ", "of ", "and ", "\r\n", "Age ", "Empires ", "0123 " };
    size_t i = 0;
    while (i < n) {
        if (kind == 0) { const char *w = words[rnd() % 14]; for (size_t k = 0; w[k] && i < n; k++) p[i++] = (uint8_t)w[k]; }
        else if (kind == 1) {
            uint32_t r = rnd() % 10;
            if (r < 3 && i + 5 <= n) { p[i++] = 0xE8; int32_t rel = (int32_t)(rnd() % 4000) - 2000; w32(p + i, (uint32_t)rel); i += 4; }
            else if (r < 6) p[i++] = (uint8_t)(0x50 + rnd() % 8);
            else p[i++] = (uint8_t)(rnd() % 32);
        } else p[i++] = (uint8_t)rnd();
    }
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* a test deflate encoder (MSZIP blocks): fixed codes, greedy matches over the folder's window, optional stored blocks  */

typedef struct dbw { uint8_t *p; size_t n; uint64_t acc; int bits; } dbw;
static void dput(dbw *w, int n, uint32_t v) { w->acc |= (uint64_t)(v & ((1ull << n) - 1)) << w->bits; w->bits += n; while (w->bits >= 8) { w->p[w->n++] = (uint8_t)w->acc; w->acc >>= 8; w->bits -= 8; } }
static void dcode(dbw *w, int len, uint32_t code) { for (int i = len - 1; i >= 0; i--) dput(w, 1, (code >> i) & 1); }
static void dlit(dbw *w, unsigned v)
{
    if (v < 144) dcode(w, 8, 0x30 + v); else if (v < 256) dcode(w, 9, 0x190 + v - 144); else if (v < 280) dcode(w, 7, v - 256); else dcode(w, 8, 0xC0 + v - 280);
}
static const uint16_t lb[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t le[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t db[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t de[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

/* one MSZIP payload for folder bytes [s, e) of d (matches reach back into earlier blocks); flags: 1 = a stored block
 * first, 2 = the final padding bits all ones, 4 = a trailing byte after the stream */
static size_t mszip_block(const uint8_t *d, size_t s, size_t e, uint8_t *out, int flags, int32_t *head)
{
    dbw w = { out, 0, 0, 0 };
    out[w.n++] = 'C'; out[w.n++] = 'K';
    size_t i = s;
    if (flags & 1) {
        size_t n = (e - s) / 3;
        dput(&w, 1, 0); dput(&w, 2, 0);
        if (w.bits) dput(&w, 8 - w.bits, 0);
        dput(&w, 16, (uint32_t)n); dput(&w, 16, (uint32_t)n ^ 0xFFFF);
        memcpy(out + w.n, d + i, n); w.n += n; i += n;
    }
    dput(&w, 1, 1); dput(&w, 2, 1);
    while (i < e) {
        uint32_t h = i + 3 <= e ? ((uint32_t)d[i] << 16 ^ (uint32_t)d[i + 1] << 8 ^ d[i + 2]) * 2654435761u >> 17 : 0;
        int32_t cand = i + 3 <= e ? head[h] : -1;
        size_t len = 0;
        if (cand >= 0 && i - (size_t)cand <= 32768) while (len < 258 && i + len < e && d[cand + len] == d[i + len]) len++;
        if (i + 3 <= e) head[h] = (int32_t)i;
        if (len >= 3) {
            int c = 28; while (lb[c] > len) c--;
            if (c == 28 && len != 258) c = 27;
            dlit(&w, 257 + (unsigned)c); dput(&w, le[c], (uint32_t)(len - lb[c]));
            uint32_t dist = (uint32_t)(i - (size_t)cand);
            int k = 29; while (db[k] > dist) k--;
            dcode(&w, 5, (uint32_t)k); dput(&w, de[k], dist - db[k]);
            i += len;
        } else dlit(&w, d[i++]);
    }
    dlit(&w, 256);
    if (w.bits) dput(&w, 8 - w.bits, (flags & 2) ? 0xFF : 0);
    if (flags & 4) out[w.n++] = 0x5A;
    return w.n;
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* a hand-made LZX encoder: literal-only verbatim blocks and uncompressed blocks, as a list of (type, size); its padding
 * bits (at frame ends and before uncompressed blocks) are ones, which decoders ignore and MAKECAB never writes        */

typedef struct lbw { uint8_t *p; size_t n; uint64_t acc; int bits; } lbw;
static void lput(lbw *w, int n, uint32_t v) { w->acc = w->acc << n | (v & ((1ull << n) - 1)); w->bits += n; while (w->bits >= 16) { uint32_t x = (uint32_t)(w->acc >> (w->bits - 16)); w->p[w->n++] = (uint8_t)x; w->p[w->n++] = (uint8_t)(x >> 8); w->bits -= 16; } w->acc &= (1ull << w->bits) - 1; }

typedef struct hframes { uint8_t *pay[512]; uint32_t n[512], un[512]; int count; } hframes;
static void hcut(hframes *H, lbw *w, uint32_t un) { H->pay[H->count] = malloc(w->n ? w->n : 1); memcpy(H->pay[H->count], w->p, w->n); H->n[H->count] = (uint32_t)w->n; H->un[H->count] = un; H->count++; w->n = 0; }

/* the pretree: symbols 0..11 four bits, 12..19 five (a complete code); lengths sent as plain deltas */
static void htree(lbw *w, const uint8_t *prev, const uint8_t *now, int n)
{
    for (int i = 0; i < 20; i++) lput(w, 4, i < 12 ? 4 : 5);
    for (int i = 0; i < n; i++) { int s = (prev[i] - now[i] + 17) % 17; if (s < 12) lput(w, 4, (uint32_t)s); else lput(w, 5, (uint32_t)(24 + s - 12)); }
}
static int lzx_hand(const uint8_t *d, uint32_t n, uint32_t wbits, const int *types, const uint32_t *sizes, int nblocks, hframes *H)
{
    uint8_t *fb = malloc(1 << 17);
    lbw w = { fb, 0, 0, 0 };
    uint32_t nps, pos;
    static const uint8_t eb[51] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17 };
    pos = 4; nps = 4; do { nps++; pos += 1u << eb[nps - 1]; } while (pos < (1u << wbits));
    uint8_t prev[256 + 400 + 249] = { 0 }, now[256 + 400 + 249] = { 0 };
    uint32_t at = 0, fend = n < 32768 ? n : 32768;
    int odd = 0;
    H->count = 0;
    lput(&w, 1, 0);
    for (int b = 0; b < nblocks && at < n; b++) {
        uint32_t size = sizes[b];
        if (odd) { w.p[w.n++] = 0; odd = 0; }
        lput(&w, 3, (uint32_t)types[b]); lput(&w, 24, size);
        if (types[b] == 1) {
            memset(now, 0, sizeof now); memset(now, 8, 256);
            htree(&w, prev, now, 256); htree(&w, prev + 256, now + 256, (int)(8 * nps)); htree(&w, prev + 256 + 400, now + 256 + 400, 249);
            memcpy(prev, now, sizeof now);
            for (uint32_t k = 0; k < size; k++) {
                lput(&w, 8, d[at++]);
                if (at == fend) { if (w.bits) lput(&w, 16 - w.bits, 0xFFFF); hcut(H, &w, fend - (uint32_t)(H->count * 32768u)); fend = at + 32768 < n ? at + 32768 : n; }
            }
        } else {
            lput(&w, w.bits ? 16 - w.bits : 16, 0xFFFF);   /* (padding bits of ones: kept as found) */
            for (int i = 0; i < 3; i++) { w32(w.p + w.n, 1); w.n += 4; }
            for (uint32_t k = 0; k < size; k++) {
                w.p[w.n++] = d[at++];
                if (at == fend) { hcut(H, &w, fend - (uint32_t)(H->count * 32768u)); fend = at + 32768 < n ? at + 32768 : n; }
            }
            odd = size & 1;
        }
    }
    free(fb);
    return at == n ? 0 : -1;
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* a small MSCF writer                                                                                                */

enum { T_STORED, T_MSZIP, T_LZX, T_LZX_HAND, T_MSZIP_ZLIB, T_MSZIP_MS, T_MSZIP_MS_PAST, T_QTM, T_QTM_GREEDY };   /* (CAB 14: T_QTM
                                                                                   qtmenc.h's frames, level in mszip_flags (bits 4-7: the level the
                                                                                   folder header names, when not the encoder's); T_QTM_GREEDY: frames
                                                                                   qtm_compress makes over a greedy parse, another encoder's) */   /* (T_MSZIP_MS: Microsoft's compressor, dizip.h;
                                                                                   T_MSZIP_MS_PAST: the same reading the byte wbits - 1 past a
                                                                                   block's end, warmed up from 4 blocks) */
typedef struct tfolder {
    int type; uint32_t wbits; uint8_t *data; uint32_t n;   /* (T_MSZIP_ZLIB: wbits is zlib's level) */
    int mszip_flags;            /* per block: flags of mszip_block, cycled (T_MSZIP_ZLIB: 1 = the previous 32 KiB as the
                                   dictionary, 2 = block 2 made by the hand encoder instead) */
    const int *htypes; const uint32_t *hsizes; int hn;
} tfolder;
typedef struct tfile { const char *name; int folder; uint32_t off, n; uint16_t attribs; } tfile;
typedef struct topts {
    uint32_t resH, resF, resD;   /* reserve sizes (RESERVE_PRESENT when any is nonzero, or force_reserve) */
    int force_reserve, set_names, bad_csums, zero_csums, csum_with_reserve, nonzero_reserve;
    LzxMakecab *warm;            /* an LZX context that has already compressed something (a folder MAKECAB would not make alone) */
    int tail_word;               /* two bytes after each LZX folder's last frame: valid LZX, never what MAKECAB writes */
    int itss;                    /* LZX by the ITSS compressor (cabinet.dll's), not MAKECAB's */
    int itss_from;               /* (when not 0) folders from this one on by a new ITSS compressor: two compressors' */
} topts;

static int lzx_sink(void *arg, const uint8_t *p, uint32_t n, uint32_t un)
{
    hframes *H = arg;
    H->pay[H->count] = malloc(n ? n : 1); memcpy(H->pay[H->count], p, n); H->n[H->count] = n; H->un[H->count] = un; H->count++;
    return 0;
}

typedef struct msp_t { const uint8_t *p; size_t n, at; } msp_t;
static int msp_fn(void *c, uint8_t *b, size_t n) { msp_t *m = c; if (n > m->n - m->at) return -1; memcpy(b, m->p + m->at, n); m->at += n; return 0; }
static uint8_t *make_cab(const tfolder *fo, int nf, const tfile *fi, int nfi, const topts *o, size_t *outn)
{
    ptest_buf h = { 0 }, data = { 0 };
    hframes *H = calloc((size_t)nf, sizeof *H);
    LzxMakecab *m = o->warm;
    uint32_t mwbits = o->warm ? 17 : 0;   /* (the warm compressor's window) */
    /* the payloads first */
    for (int f = 0; f < nf; f++) {
        const tfolder *F = &fo[f];
        if (F->type == T_MSZIP_MS || F->type == T_MSZIP_MS_PAST) {
            /* each block made by Microsoft's MSZIP compressor from the block before it (or the 4 before it) */
            dizip_params mp = { 9, 15, 15, 0, 0, 1, 0, F->type == T_MSZIP_MS_PAST ? F->wbits : 0,
                                (uint32_t)(F->type == T_MSZIP_MS_PAST && (F->mszip_flags & 1)) };   /* (flag 1: a search at 3 bytes left) */
            for (uint32_t s = 0; s < F->n; s += 32768) {
                uint32_t e = s + 32768 < F->n ? s + 32768 : F->n, hist = F->type == T_MSZIP_MS_PAST ? (s < 4 * 32768 ? s : 4 * 32768) : s ? 32768 : 0;
                uint8_t *pl = malloc(70000);
                size_t pn = 2;
                pl[0] = 'C'; pl[1] = 'K';
                msp_t mpp = { F->data + s - hist, hist + (e - s), 0 };
                dizip *de = dizip_new_hist(&mp, hist, e - s, NULL, msp_fn, &mpp);
                for (;;) { const uint8_t *q; size_t k; if (!de || dizip_more(de, &q, &k) <= 0) break; memcpy(pl + pn, q, k); pn += k; }
                dizip_free(de);
                H[f].pay[H[f].count] = pl; H[f].n[H[f].count] = (uint32_t)pn; H[f].un[H[f].count] = e - s; H[f].count++;
            }
        } else if (F->type == T_MSZIP_ZLIB) {
            int32_t *head = malloc(sizeof(int32_t) << 15);
            for (int i = 0; i < (1 << 15); i++) head[i] = -1;
            for (uint32_t s = 0; s < F->n; s += 32768) {
                uint32_t e = s + 32768 < F->n ? s + 32768 : F->n;
                uint8_t *pl = malloc(70000);
                size_t pn;
                if ((F->mszip_flags & 2) && H[f].count == 2) pn = mszip_block(F->data, s, e, pl, 0, head);
                else {
                    z_stream z;
                    memset(&z, 0, sizeof z);
                    deflateInit2(&z, (int)F->wbits, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
                    uint32_t nd = s < 32768 ? s : 32768;
                    if ((F->mszip_flags & 1) && nd) deflateSetDictionary(&z, F->data + s - nd, nd);
                    pl[0] = 'C'; pl[1] = 'K';
                    z.next_in = F->data + s; z.avail_in = e - s; z.next_out = pl + 2; z.avail_out = 70000 - 2;
                    deflate(&z, Z_FINISH);
                    pn = 2 + z.total_out;
                    deflateEnd(&z);
                }
                H[f].pay[H[f].count] = pl; H[f].n[H[f].count] = (uint32_t)pn; H[f].un[H[f].count] = e - s; H[f].count++;
            }
            free(head);
        } else if (F->type == T_STORED || F->type == T_MSZIP) {
            int32_t *head = malloc(sizeof(int32_t) << 15);
            for (int i = 0; i < (1 << 15); i++) head[i] = -1;
            for (uint32_t s = 0; s < F->n; s += 32768) {
                uint32_t e = s + 32768 < F->n ? s + 32768 : F->n;
                uint8_t *pl = malloc(70000);
                size_t pn;
                if (F->type == T_STORED) { memcpy(pl, F->data + s, e - s); pn = e - s; }
                else pn = mszip_block(F->data, s, e, pl, (F->mszip_flags >> (4 * (H[f].count % 4))) & 7, head);
                H[f].pay[H[f].count] = pl; H[f].n[H[f].count] = (uint32_t)pn; H[f].un[H[f].count] = e - s; H[f].count++;
            }
            free(head);
        } else if (F->type == T_LZX) {
            if (m && o->itss_from && f == o->itss_from) { if (m != o->warm) LzxMakecabFree(m); m = NULL; }
            if (!m) { m = LzxMakecabNew(F->wbits, 0x10000); if (o->itss || (o->itss_from && f >= o->itss_from)) LzxMakecabVariant(m, LZXMK_VARIANT_ITSS); }
            else if (F->wbits == mwbits) LzxMakecabNextFolder(m);
            else LzxMakecabNextFolderWindow(m, F->wbits, 0x10000);
            mwbits = F->wbits;
            for (uint32_t s = 0; s < F->n; s += 32768) {
                uint32_t e = s + 32768 < F->n ? s + 32768 : F->n;
                LzxMakecabCompress(m, F->data + s, e - s, 12000000, 1, lzx_sink, &H[f]);
            }
            LzxMakecabFlush(m, lzx_sink, &H[f]);
            if (o->tail_word && H[f].count) {
                int k = H[f].count - 1;
                H[f].pay[k] = realloc(H[f].pay[k], H[f].n[k] + 2);
                H[f].pay[k][H[f].n[k]] = 0xA5; H[f].pay[k][H[f].n[k] + 1] = 0x5A; H[f].n[k] += 2;
            }
        } else if (F->type == T_QTM || F->type == T_QTM_GREEDY) {
            qtmenc *qe = F->type == T_QTM ? qtmenc_new(F->wbits, F->mszip_flags & 15) : NULL;
            qtm *qg = F->type == T_QTM_GREEDY ? qtm_new(F->wbits) : NULL;
            uint8_t *pb = malloc(QTMENC_CAP), *ops = malloc(32768 * 30 + 16);
            for (uint32_t s = 0; s < F->n; s += 32768) {
                uint32_t e = s + 32768 < F->n ? s + 32768 : F->n;
                size_t pn = (size_t)-1;
                if (qe) pn = qtmenc_frame(qe, F->data + s, e - s, pb, QTMENC_CAP);
                else {
                    /* a greedy parse over the 2 KiB before (whole frame, matches of 3 to 259): valid Quantum, not Microsoft's */
                    size_t on = 0; uint32_t run = 0;
                    for (uint32_t q = s; q < e;) {
                        uint32_t best = 0, bd = 0;
                        for (uint32_t d = 1; d <= 2048 && d <= q; d++) { uint32_t l = 0; while (q + l < e && l < 259 && F->data[q + l] == F->data[q + l - d]) l++; if (l > best) { best = l; bd = d; } }
                        if (best == 3 && bd > 4096) best = 0;
                        if (best >= 3) {
                            for (uint64_t v = run;; v >>= 7) { ops[on++] = (uint8_t)(v >= 128 ? (v & 127) | 128 : v); if (v < 128) break; }
                            for (uint64_t v = best;; v >>= 7) { ops[on++] = (uint8_t)(v >= 128 ? (v & 127) | 128 : v); if (v < 128) break; }
                            for (uint64_t v = bd;; v >>= 7) { ops[on++] = (uint8_t)(v >= 128 ? (v & 127) | 128 : v); if (v < 128) break; }
                            run = 0; q += best;
                        } else { run++; q++; }
                    }
                    for (uint64_t v = run;; v >>= 7) { ops[on++] = (uint8_t)(v >= 128 ? (v & 127) | 128 : v); if (v < 128) break; }
                    pn = qtm_compress(qg, F->data + s, e - s, ops, on, pb, QTMENC_CAP);
                }
                H[f].pay[H[f].count] = malloc(pn != (size_t)-1 && pn ? pn : 1);
                if (pn != (size_t)-1) memcpy(H[f].pay[H[f].count], pb, pn);
                H[f].n[H[f].count] = pn == (size_t)-1 ? 0 : (uint32_t)pn; H[f].un[H[f].count] = e - s; H[f].count++;
            }
            qtmenc_free(qe); qtm_free(qg); free(pb); free(ops);
        } else lzx_hand(F->data, F->n, F->wbits, F->htypes, F->hsizes, F->hn, &H[f]);
    }
    if (m && m != o->warm) LzxMakecabFree(m);
    int res = o->force_reserve || o->resH || o->resF || o->resD;
    uint32_t flags = (res ? 4u : 0u) | (o->set_names ? 3u : 0u);
    /* sizes */
    size_t hdr = 36 + (res ? 4 + o->resH : 0);
    const char *setn[4] = { "PREV.CAB", "Disk 1", "NEXT.CAB", "Disk 3" };
    if (o->set_names) for (int i = 0; i < 4; i++) hdr += strlen(setn[i]) + 1;
    size_t ftab = (size_t)nf * (8 + o->resF), files = 0;
    for (int i = 0; i < nfi; i++) files += 16 + strlen(fi[i].name) + 1;
    size_t dat = hdr + ftab + files, total = dat;
    for (int f = 0; f < nf; f++) for (int k = 0; k < H[f].count; k++) total += 8 + o->resD + H[f].n[k];
    bput(&h, "MSCF", 4); bu32(&h, 0); bu32(&h, (uint32_t)total); bu32(&h, 0); bu32(&h, (uint32_t)(hdr + ftab)); bu32(&h, 0);
    bu8(&h, 3); bu8(&h, 1); bu16(&h, (unsigned)nf); bu16(&h, (unsigned)nfi); bu16(&h, flags); bu16(&h, 0x1234); bu16(&h, 0);
    if (res) { bu16(&h, o->resH); bu8(&h, o->resF); bu8(&h, o->resD); for (uint32_t i = 0; i < o->resH; i++) bu8(&h, 0xA0 + i); }
    if (o->set_names) for (int i = 0; i < 4; i++) bput(&h, setn[i], strlen(setn[i]) + 1);
    size_t at = dat;
    for (int f = 0; f < nf; f++) {
        const tfolder *F = &fo[f];
        unsigned type = F->type == T_STORED ? 0 : F->type == T_MSZIP || F->type == T_MSZIP_ZLIB || F->type == T_MSZIP_MS || F->type == T_MSZIP_MS_PAST ? 1 : 3 | F->wbits << 8;
        if (F->type == T_QTM || F->type == T_QTM_GREEDY) {
            const unsigned lv = (F->mszip_flags >> 4) & 15 ? (unsigned)(F->mszip_flags >> 4) & 15 : (unsigned)F->mszip_flags & 15;
            type = 2 | lv << 4 | F->wbits << 8;
        }
        bu32(&h, (uint32_t)at); bu16(&h, (unsigned)H[f].count); bu16(&h, type);
        for (uint32_t i = 0; i < o->resF; i++) bu8(&h, 0x10 + (unsigned)f + i);
        for (int k = 0; k < H[f].count; k++) at += 8 + o->resD + H[f].n[k];
    }
    for (int i = 0; i < nfi; i++) {
        bu32(&h, fi[i].n); bu32(&h, fi[i].off); bu16(&h, (unsigned)fi[i].folder); bu16(&h, 0x5A21); bu16(&h, 0x6000); bu16(&h, fi[i].attribs);
        bput(&h, fi[i].name, strlen(fi[i].name) + 1);
    }
    for (int f = 0; f < nf; f++)
        for (int k = 0; k < H[f].count; k++) {
            uint8_t hd[8 + 255];
            w16(hd + 4, H[f].n[k]); w16(hd + 6, H[f].un[k]);
            for (uint32_t i = 0; i < o->resD; i++) hd[8 + i] = o->nonzero_reserve ? (uint8_t)(k * 7 + i + 1) : 0;
            uint32_t s = csum(H[f].pay[k], H[f].n[k], 0);
            uint8_t t[4 + 255]; memcpy(t, hd + 4, 4);
            size_t tn = 4;
            if (o->csum_with_reserve) { memcpy(t + 4, hd + 8, o->resD); tn += o->resD; }
            s = csum(t, tn, s);
            if (o->zero_csums && k % 2 == 0) s = 0;
            if (o->bad_csums && k % 3 == 1) s = 0xDEADBEEF ^ (uint32_t)k;
            w32(hd, s);
            bput(&data, hd, 8 + o->resD); bput(&data, H[f].pay[k], H[f].n[k]);
            free(H[f].pay[k]);
        }
    bput(&h, data.p, data.n);
    free(data.p); free(H);
    *outn = h.n;
    return h.p;
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* the record's index, read here only to count each folder's method (the layout is cab.c's)                           */

static uint64_t gv(const uint8_t *p, size_t n, size_t *i) { uint64_t v = 0; for (int s = 0; *i < n && s < 64; s += 7) { uint8_t b = p[(*i)++]; v |= (uint64_t)(b & 127) << s; if (!(b & 128)) break; } return v; }
static int explicit_csums;   /* blocks whose checksum the last record keeps (neither computed nor zero) */
static int msz_blocks, msz_family;   /* the last record's MSZIP blocks, and those of them that are zlib family units */
static int rec_parts, rec_splits;    /* (version 8) a set's record: its folders' parts, and the frames split over two cabinets */
static int rec_fresh_itss;           /* (version 8) folders made by a new compressor of the ITSS variant */
static size_t msz_family_at;         /* (where the last family unit is, for the refusal test) */
static void rec_methods(const uint8_t *r, size_t rn, int cnt[9])
{
    explicit_csums = 0;
    msz_blocks = msz_family = 0;
    if (rn < 32) return;
    const uint8_t *ft = r + rn - 24;
    size_t at = (size_t)((uint64_t)r32(ft) | (uint64_t)r32(ft + 4) << 32), n = r32(ft + 8);
    const uint8_t *p = r + at;
    size_t i = 0;
    const int set = !memcmp(r, "VGCABRC3", 8);   /* (version 8) a joined set's: folders in parts */
    gv(p, n, &i); gv(p, n, &i);
    uint64_t resD = gv(p, n, &i), nf = gv(p, n, &i);
    rec_parts = rec_splits = rec_fresh_itss = 0;
    for (uint64_t f = 0; f < nf && i < n; f++) {
        int m = p[i++], fl = p[i++];
        gv(p, n, &i);
        uint64_t nb = gv(p, n, &i);
        gv(p, n, &i);
        if (set) {
            uint64_t np = gv(p, n, &i);
            rec_parts += (int)np;
            for (uint64_t q = 1; q < np && i < n; q++) {
                gv(p, n, &i); gv(p, n, &i);
                if (p[i++]) { rec_splits++; gv(p, n, &i); if (p[i++] == 2) i += 4; if (!(fl & 2)) i += (size_t)resD; }
            }
        }
        if (!(fl & 1)) for (uint64_t k = 0; k < nb; k++) gv(p, n, &i);
        if (!(fl & 4)) for (uint64_t k = 0; k < nb; k++) gv(p, n, &i);
        if (!(fl & 24)) for (uint64_t k = 0; k < nb; k++) { if (p[i++] == 2) { i += 4; explicit_csums++; } }
        if (!(fl & 2)) i += (size_t)(nb * resD);
        if (m == 3) { gv(p, n, &i); for (uint64_t k = 0; k < nb; k++) gv(p, n, &i); }
        if (m == 1) {
            /* the units: their kind byte first */
            uint64_t u = gv(p, n, &i);
            for (uint64_t k = 0; k < nb; k++) {
                uint64_t sn = gv(p, n, &i);
                gv(p, n, &i);
                msz_blocks++;
                if (u < rn && r[u] == 2) { msz_family++; msz_family_at = (size_t)u; }
                u += sn;
            }
        }
        if (m == 2 || m == 3 || m == 5 || m == 7) i++;
        if (m == 2 || m == 5 || m == 7) { gv(p, n, &i); gv(p, n, &i); }
        if (m == 7) { if (i < n && p[i] == 1) rec_fresh_itss++; i++; }   /* (version 8: a compressor started anew, its variant) */
        if (m == 3) { i++; gv(p, n, &i); gv(p, n, &i); gv(p, n, &i); }
        if (m == 4 || m == 6) gv(p, n, &i);   /* (version 3: the payloads kept; version 6: a KEPT folder's) */
        if (m == 8) i += 2;                   /* (version 14: a Quantum folder made again, its window and level) */
        if (m >= 0 && m < 9) cnt[m]++;
    }
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* one cabinet, round trip                                                                                            */

typedef struct mem { char *path; uint64_t size, at; int kind; size_t nx; } mem;
typedef struct lst { mem *m; size_t n, cap; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n == L->cap) { L->cap = L->cap ? L->cap * 2 : 64; L->m = realloc(L->m, L->cap * sizeof *L->m); }
    mem *x = &L->m[L->n++];
    x->path = strdup(m->path); x->size = m->size; x->kind = (int)m->kind; x->nx = m->nextents;
    x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static void lst_free(lst *L) { for (size_t i = 0; i < L->n; i++) free(L->m[i].path); free(L->m); memset(L, 0, sizeof *L); }
static const mem *lst_find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }

static char tmpdir[4096];
static int have_cabextract;

typedef struct rt { size_t record, content; int methods[9], explicit, mblocks, mfamily; int ok; lst L; ptest_buf c, r; } rt;

static int encode_all(const ptest_buf *c, const ptest_buf *r, const uint8_t *cab, size_t n, int backwards)
{
    ptest_mem mc, mr;
    vg_reader rc = ptest_reader(&mc, c->p, c->n), rr = ptest_reader(&mr, r->p, r->n);
    char err[512] = "";
    void *E = P->encoder_open(&rc, &rr, err, sizeof err);
    if (!E) { fprintf(stderr, "  encoder_open: %s\n", err); return 0; }
    uint8_t *b = malloc(65536);
    int ok = 1;
    for (size_t k = 0; ok && k < n; k += 40000) {
        size_t at = backwards ? (n - k > 40000 ? n - k - 40000 : 0) : k, len = backwards ? (n - k > 40000 ? 40000 : n - k) : (n - k < 40000 ? n - k : 40000);
        if (P->encode(E, at, b, len, err, sizeof err) != VG_OK) { fprintf(stderr, "  encode at %zu: %s\n", at, err); ok = 0; }
        else if (memcmp(b, cab + at, len)) { fprintf(stderr, "  encode differs at %zu+%zu\n", at, len); ok = 0; }
    }
    P->encoder_close(E);
    free(b);
    return ok;
}

static int random_ranges(const ptest_buf *c, const ptest_buf *r, const uint8_t *cab, size_t n, int count)
{
    ptest_mem mc, mr;
    vg_reader rc = ptest_reader(&mc, c->p, c->n), rr = ptest_reader(&mr, r->p, r->n);
    char err[512];
    void *E = P->encoder_open(&rc, &rr, err, sizeof err);
    if (!E) return 0;
    uint8_t *b = malloc(200000);
    int ok = 1;
    for (int i = 0; ok && i < count; i++) {
        size_t at = n ? rnd() % n : 0, len = rnd() % 200000;
        if (len > n - at) len = n - at;
        if (i % 7 == 6) len = n - at < 3 ? n - at : 3;
        if (P->encode(E, at, b, len, err, sizeof err) != VG_OK || memcmp(b, cab + at, len)) { fprintf(stderr, "  random range %zu+%zu fails: %s\n", at, len, err); ok = 0; }
    }
    P->encoder_close(E);
    free(b);
    return ok;
}

/* cabextract's files against the content's extents (only files cabextract names as we do) */
static int against_cabextract(const uint8_t *cab, size_t n, const rt *R, const char *label)
{
    if (!have_cabextract) return 1;
    char d[4200], f[4300], cmd[9000];
    snprintf(d, sizeof d, "%s/x", tmpdir);
    snprintf(cmd, sizeof cmd, "rm -rf '%s' && mkdir -p '%s'", d, d);
    if (system(cmd)) return 0;
    snprintf(f, sizeof f, "%s/t.cab", tmpdir);
    FILE *o = fopen(f, "wb"); fwrite(cab, 1, n, o); fclose(o);
    snprintf(cmd, sizeof cmd, "cabextract -q -s -e CP1252 -d '%s' '%s' >/dev/null 2>&1", d, f);
    if (system(cmd) != 0) { fprintf(stderr, "  cabextract refuses %s\n", label); return 0; }
    int ok = 1, seen = 0;
    for (size_t i = 0; i < R->L.n; i++) {
        const mem *m = &R->L.m[i];
        if (m->kind != VG_FILE) continue;
        char p[8500]; snprintf(p, sizeof p, "%s/%s", d, m->path);
        size_t fn = 0;
        unsigned char *x = ptest_slurp(p, &fn);
        if (!x) {
            /* (version 7's "~2": a second file of one path, which cabextract writes over the first) */
            const char *t = strrchr(m->path, '~');
            int dup = t && t[1] && strspn(t + 1, "0123456789") == strlen(t + 1);
            if (m->size && !dup) { fprintf(stderr, "  cabextract made no %s\n", m->path); ok = 0; }
            continue;
        }
        seen++;
        if (fn != m->size || (m->size && (m->at + m->size > R->c.n || memcmp(x, R->c.p + m->at, fn)))) { fprintf(stderr, "  %s: %s differs from cabextract's\n", label, m->path); ok = 0; }
        free(x);
    }
    (void)seen;
    return ok;
}

static int skip_list;   /* (test_lead: version 6 decodes what it cannot list) */

/* decode, encode whole (forwards and backwards), random ranges, cabextract; R keeps content, record and list */
static int roundtrip(const uint8_t *cab, size_t n, const char *label, int cabx, int ranges, rt *R)
{
    memset(R, 0, sizeof *R);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, cab, n);
    char err[512] = "";
    vg_writer wc = ptest_writer(&R->c), wr = ptest_writer(&R->r);
    int ok = 1;
    if (P->recognise(&rd) != 1) { fprintf(stderr, "  %s: not recognised\n", label); ok = 0; }
    if (!skip_list && P->list(&rd, on_member, &R->L, err, sizeof err) != VG_OK) { fprintf(stderr, "  %s: list: %s\n", label, err); return 0; }
    if (P->decode(&rd, &wc, &wr, err, sizeof err) != VG_OK) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    R->record = R->r.n; R->content = R->c.n;
    rec_methods(R->r.p, R->r.n, R->methods);
    R->explicit = explicit_csums;
    R->mblocks = msz_blocks;
    R->mfamily = msz_family;
    ptest_mem mc, mr;
    vg_reader rc = ptest_reader(&mc, R->c.p, R->c.n), rr = ptest_reader(&mr, R->r.p, R->r.n);
    if (P->encoded_size(&rc, &rr, err, sizeof err) != n) { fprintf(stderr, "  %s: encoded_size: %s\n", label, err); ok = 0; }
    for (size_t i = 0; i < R->L.n; i++) {
        const mem *x = &R->L.m[i];
        if (i && strcmp(R->L.m[i - 1].path, x->path) >= 0) { fprintf(stderr, "  %s: members out of order at %s\n", label, x->path); ok = 0; }
        if (x->kind == VG_FILE && x->size && (x->nx != 1 || x->at + x->size > R->c.n)) { fprintf(stderr, "  %s: %s's extent is off\n", label, x->path); ok = 0; }
    }
    if (!encode_all(&R->c, &R->r, cab, n, 0)) { fprintf(stderr, "  %s: forwards encode fails\n", label); ok = 0; }
    if (!encode_all(&R->c, &R->r, cab, n, 1)) { fprintf(stderr, "  %s: backwards encode fails\n", label); ok = 0; }
    if (ranges && !random_ranges(&R->c, &R->r, cab, n, ranges)) ok = 0;
    if (cabx && !against_cabextract(cab, n, R, label)) ok = 0;
    R->ok = ok;
    return ok;
}
static int roundtrip_nolist(const uint8_t *cab, size_t n, const char *label, rt *R)
{
    skip_list = 1;
    int ok = roundtrip(cab, n, label, 0, 16, R);
    skip_list = 0;
    return ok;
}
static void rt_free(rt *R) { lst_free(&R->L); free(R->c.p); free(R->r.p); memset(R, 0, sizeof *R); }

/* a file's bytes through its extent equal what the test put there */
static int member_is(const rt *R, const char *path, const uint8_t *want, uint64_t n)
{
    const mem *m = lst_find(&R->L, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    return m->kind == VG_FILE && m->size == n && (!n || (m->at + n <= R->c.n && memcmp(R->c.p + m->at, want, n) == 0));
}

/* ---------------------------------------------------------------------------------------------------------------- */

static int decode_refused(const uint8_t *cab, size_t n, const char *want)
{
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, cab, n);
    ptest_buf c = { 0 }, r = { 0 };
    vg_writer wc = ptest_writer(&c), wr = ptest_writer(&r);
    char err[512] = "";
    int rc = P->decode(&rd, &wc, &wr, err, sizeof err);
    free(c.p); free(r.p);
    if (rc == VG_OK) { fprintf(stderr, "  decoded, but should be refused (%s)\n", want); return 0; }
    if (want && !strstr(err, want)) { fprintf(stderr, "  refused as \"%s\", not \"%s\"\n", err, want); return 0; }
    return 1;
}

static void fuzz_cab(const uint8_t *cab, size_t n, int iters, const char *label)
{
    uint8_t *x = malloc(n + 1);
    int decoded = 0, refused = 0;
    for (int it = 0; it < iters; it++) {
        memcpy(x, cab, n);
        size_t xn = n;
        int k = 1 + (int)(rnd() % 6);
        for (int j = 0; j < k; j++) {
            size_t at = rnd() % 4 ? rnd() % (n < 512 ? n : 512) : rnd() % n;   /* the headers most of the time */
            if (rnd() % 2) x[at] ^= (uint8_t)(1u << (rnd() % 8)); else x[at] = (uint8_t)rnd();
        }
        if (rnd() % 16 == 0) xn = rnd() % n;
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, x, xn);
        char err[512];
        lst L = { 0 };
        P->recognise(&rd);
        P->list(&rd, on_member, &L, err, sizeof err);
        lst_free(&L);
        ptest_buf c = { 0 }, r = { 0 };
        vg_writer wc = ptest_writer(&c), wr = ptest_writer(&r);
        if (P->decode(&rd, &wc, &wr, err, sizeof err) == VG_OK) {
            decoded++;
            CHECK(encode_all(&c, &r, x, xn, 0));
            /* and a changed record: the encoder may refuse or make other bytes, never crash */
            if (r.n) {
                for (int j = 0; j < 3; j++) r.p[rnd() % r.n] ^= (uint8_t)(1u << (rnd() % 8));
                ptest_mem mc, mr;
                vg_reader rc = ptest_reader(&mc, c.p, c.n), rr = ptest_reader(&mr, r.p, r.n);
                uint64_t es = P->encoded_size(&rc, &rr, err, sizeof err);
                void *E = P->encoder_open(&rc, &rr, err, sizeof err);
                if (E && es != UINT64_MAX && es < (64u << 20)) {
                    uint8_t *b = malloc(65536);
                    for (uint64_t at = 0; at < es; at += 65536) if (P->encode(E, at, b, (size_t)(es - at < 65536 ? es - at : 65536), err, sizeof err) != VG_OK) break;
                    free(b);
                }
                if (E) P->encoder_close(E);
            }
        } else refused++;
        free(c.p); free(r.p);
    }
    fprintf(stderr, "  fuzz %s: %d changed cabinets, %d decoded, %d refused (no crash)\n", label, iters, decoded, refused);
    free(x);
}

/* the real cabinets of VGFS_CAB_DIRS */
static void real_cabinets(int fuzz_small)
{
    const char *dirs = getenv("VGFS_CAB_DIRS");
    if (!dirs || !*dirs) { fprintf(stderr, "real cabinets: VGFS_CAB_DIRS not set, skipped\n"); return; }
    char *ds = strdup(dirs), *save = NULL;
    int kept = 0, count = 0, same = 0, tokens = 0, mszip = 0, stored = 0, fuzzed[4] = { 0 }, mblocks = 0, mfamily = 0, msz_cabs = 0;
    size_t tot_cab = 0, tot_rec = 0, msz_cab = 0, msz_rec = 0;
    for (char *d = strtok_r(ds, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
        DIR *D = opendir(d);
        if (!D) { fprintf(stderr, "  no folder %s\n", d); continue; }
        struct dirent *e;
        char **names = NULL; size_t nn = 0;
        while ((e = readdir(D))) { names = realloc(names, (nn + 1) * sizeof *names); names[nn++] = strdup(e->d_name); }
        closedir(D);
        for (size_t i = 0; i < nn; i++) for (size_t j = i + 1; j < nn; j++) if (strcmp(names[i], names[j]) > 0) { char *t = names[i]; names[i] = names[j]; names[j] = t; }
        for (size_t q = 0; q < nn; q++) {
            char p[8192];
            snprintf(p, sizeof p, "%s/%s", d, names[q]);
            struct stat st;
            if (stat(p, &st) || !S_ISREG(st.st_mode) || st.st_size < 36 || st.st_size > (400 << 20)) { free(names[q]); continue; }
            size_t n;
            unsigned char *cab = ptest_slurp(p, &n);
            if (!cab || memcmp(cab, "MSCF", 4)) { free(cab); free(names[q]); continue; }
            rt R;
            int ok = roundtrip(cab, n, names[q], 1, 24, &R);
            CHECK(ok);
            CHECK(R.explicit == 0);   /* (every real cabinet here has its checksums right) */
            count++;
            same += R.methods[2] + R.methods[5]; tokens += R.methods[3]; kept += R.methods[4]; mszip += R.methods[1]; stored += R.methods[0];
            tot_cab += n; tot_rec += R.record;
            mblocks += R.mblocks; mfamily += R.mfamily;
            if (R.methods[1] && !R.methods[2] && !R.methods[3]) { msz_cabs++; msz_cab += n; msz_rec += R.record; }
            fprintf(stderr, "  %-44s %10zu bytes -> content %10zu, record %9zu (%.2f%%)  folders: %d stored, %d MSZIP (%d of %d blocks zlib family), %d LZX made again, %d LZX tokens  %s\n",
                    names[q], n, R.content, R.record, 100.0 * (double)R.record / (double)n, R.methods[0], R.methods[1], R.mfamily, R.mblocks, R.methods[2] + R.methods[5], R.methods[3], ok ? "ok" : "FAILED");
            const char *dump = getenv("CAB_DUMP");   /* (a folder to write each record to, to measure them) */
            if (dump && *dump) { char o[8400]; snprintf(o, sizeof o, "%s/%s.rec", dump, names[q]); FILE *fo = fopen(o, "wb"); if (fo) { fwrite(R.r.p, 1, R.r.n, fo); fclose(fo); } }
            /* fuzz two small real ones of each kind: MSZIP, LZX tokens, LZX made again */
            int kind = R.methods[2] || R.methods[5] ? 2 : R.methods[3] ? 3 : R.methods[1] ? 1 : 0;
            if (fuzz_small && n < 100000 && fuzzed[kind] < 2) { fuzz_cab(cab, n, fuzz_small, names[q]); fuzzed[kind]++; }
            rt_free(&R);
            free(cab); free(names[q]);
        }
        free(names);
    }
    free(ds);
    fprintf(stderr, "real cabinets: %d, %zu bytes, records %zu bytes (%.2f%%); folders: %d stored, %d MSZIP, %d LZX made again, %d LZX tokens, %d LZX payloads kept\n",
            count, tot_cab, tot_rec, tot_cab ? 100.0 * (double)tot_rec / (double)tot_cab : 0.0, stored, mszip, same, tokens, kept);
    fprintf(stderr, "real cabinets, MSZIP: %d of %d blocks the zlib family's; the %d cabinets of MSZIP folders only: %zu bytes, records %zu bytes (%.2f%%)\n",
            mfamily, mblocks, msz_cabs, msz_cab, msz_rec, msz_cab ? 100.0 * (double)msz_rec / (double)msz_cab : 0.0);
}

/* ---------------------------------------------------------------------------------------------------------------- */

/* ---------------------------------------------------------------------------------------------------------------- */
/* version 6: cabinets of a set whose folders continue from or into another cabinet (NAM's IE4_1..5.CAB)               */

typedef struct sfold { unsigned type; int nb; uint8_t **pay; uint32_t *n, *un; } sfold;   /* type as CFFOLDER has it */
typedef struct sfile { const char *name; unsigned ifolder; uint32_t off, n; } sfile;

static int set_icab = -1;   /* (version 8's tests) the cabinet's iCabinet, else 1 when it names a previous cabinet, 0 when not */
static int set_csum0;       /* (version 8's tests) every CFDATA's checksum 0 (not computed) */

/* an MSCF of these folders and files; flags 1: a previous cabinet named, 2: a next one */
static uint8_t *set_cab(unsigned flags, const sfold *fo, int nf, const sfile *fi, int nfi, size_t *outn)
{
    ptest_buf h = { 0 };
    const char *names[4] = { "ie4_1.CAB", "Disk A", "ie4_3.CAB", "Disk C" };
    size_t hdr = 36;
    if (flags & 1) hdr += strlen(names[0]) + 1 + strlen(names[1]) + 1;
    if (flags & 2) hdr += strlen(names[2]) + 1 + strlen(names[3]) + 1;
    size_t files = 0, total;
    for (int i = 0; i < nfi; i++) files += 16 + strlen(fi[i].name) + 1;
    size_t dat = hdr + (size_t)nf * 8 + files;
    total = dat;
    for (int f = 0; f < nf; f++) for (int k = 0; k < fo[f].nb; k++) total += 8 + fo[f].n[k];
    bput(&h, "MSCF", 4); bu32(&h, 0); bu32(&h, (uint32_t)total); bu32(&h, 0); bu32(&h, (uint32_t)(hdr + (size_t)nf * 8)); bu32(&h, 0);
    bu8(&h, 3); bu8(&h, 1); bu16(&h, (unsigned)nf); bu16(&h, (unsigned)nfi); bu16(&h, flags); bu16(&h, 19418); bu16(&h, set_icab >= 0 ? (unsigned)set_icab : flags & 1 ? 1 : 0);
    if (flags & 1) { bput(&h, names[0], strlen(names[0]) + 1); bput(&h, names[1], strlen(names[1]) + 1); }
    if (flags & 2) { bput(&h, names[2], strlen(names[2]) + 1); bput(&h, names[3], strlen(names[3]) + 1); }
    size_t at = dat;
    for (int f = 0; f < nf; f++) {
        bu32(&h, (uint32_t)at); bu16(&h, (unsigned)fo[f].nb); bu16(&h, fo[f].type);
        for (int k = 0; k < fo[f].nb; k++) at += 8 + fo[f].n[k];
    }
    for (int i = 0; i < nfi; i++) { bu32(&h, fi[i].n); bu32(&h, fi[i].off); bu16(&h, fi[i].ifolder); bu16(&h, 0x2731); bu16(&h, 0x5B8E); bu16(&h, 0x20); bput(&h, fi[i].name, strlen(fi[i].name) + 1); }
    for (int f = 0; f < nf; f++)
        for (int k = 0; k < fo[f].nb; k++) {
            uint8_t hd[8];
            w16(hd + 4, fo[f].n[k]); w16(hd + 6, fo[f].un[k]);
            uint32_t s = csum(fo[f].pay[k], fo[f].n[k], 0);
            s = csum(hd + 4, 4, s);
            w32(hd, set_csum0 ? 0 : s);
            bput(&h, hd, 8); bput(&h, fo[f].pay[k], fo[f].n[k]);
        }
    CHECK(h.n == total);
    *outn = h.n;
    return h.p;
}

static void test_set(void)
{
    const vg_plugin *P0 = P;
    const uint32_t NL = 7 * 32768 + 1234, NS = 20000;
    uint8_t *code = malloc(NL), *small = malloc(NS), *small2 = malloc(NS);
    gen(code, NL, 1); gen(small, NS, 0); gen(small2, NS, 2);
    /* one LZX folder of MAKECAB's, cut between the two cabinets inside its frame 4 (4 whole frames in A) */
    hframes H = { 0 };
    LzxMakecab *m = LzxMakecabNew(17, 0x10000);
    for (uint32_t s = 0; s < NL; s += 32768) LzxMakecabCompress(m, code + s, NL - s < 32768 ? NL - s : 32768, 12000000, 1, lzx_sink, &H);
    LzxMakecabFlush(m, lzx_sink, &H);
    LzxMakecabFree(m);
    CHECK(H.count == 8);
    const int K = 4;
    const uint32_t cut = H.n[K] / 2;
    uint8_t *pa[8], *pb[8]; uint32_t na[8], ua[8], nb_[8], ub[8];
    for (int k = 0; k < K; k++) { pa[k] = H.pay[k]; na[k] = H.n[k]; ua[k] = H.un[k]; }
    pa[K] = H.pay[K]; na[K] = cut; ua[K] = 0;                                   /* the split frame's first part */
    pb[0] = H.pay[K] + cut; nb_[0] = H.n[K] - cut; ub[0] = H.un[K];             /* its rest, with its bytes */
    for (int k = K + 1; k < H.count; k++) { pb[k - K] = H.pay[k]; nb_[k - K] = H.n[k]; ub[k - K] = H.un[k]; }
    uint8_t *spa[1] = { small }, *spb[1] = { small2 };
    uint32_t sn[1] = { NS }, su[1] = { NS };
    sfold A[2] = { { 0, 1, spa, sn, su }, { 3 | 17 << 8, K + 1, pa, na, ua } };
    sfold B[2] = { { 3 | 17 << 8, H.count - K, pb, nb_, ub }, { 0, 1, spb, sn, su } };
    /* files: whole ones in A's LZX folder, one across the cut, one after it in B's continued folder */
    const uint32_t w1 = 50000, w2 = 70000, sp_at = 3 * 32768 + 5000, sp_n = 2 * 32768, af_at = sp_at + sp_n, af_n = 9000;
    sfile fa[4] = { { "small\\a.txt", 0, 0, NS }, { "bin\\w1.dll", 1, 0, w1 }, { "bin\\w2.dll", 1, w1, w2 }, { "span.dll", 0xFFFE, sp_at, sp_n } };
    sfile fb[3] = { { "span.dll", 0xFFFD, sp_at, sp_n }, { "after.dll", 0, af_at, af_n }, { "small\\b.txt", 1, 0, NS } };
    size_t an, bn;
    uint8_t *ca = set_cab(2, A, 2, fa, 4, &an), *cb = set_cab(1, B, 2, fb, 3, &bn);
    /* versions 5 and before refuse both, as before */
    P = vg_plugin_find("CAB", 5);
    CHECK(P && decode_refused(ca, an, "refused in version 1") && decode_refused(cb, bn, "refused in version 1"));
    P = vg_plugin_find("CAB", 6);
    CHECK(P != NULL);
    rt R;
    /* A: the stored folder and the LZX folder's whole frames decoded; the split frame kept; span.dll not listed */
    CHECK(roundtrip(ca, an, "set: first cabinet", 0, 64, &R));
    CHECK(member_is(&R, "small/a.txt", small, NS) && member_is(&R, "bin/w1.dll", code, w1) && member_is(&R, "bin/w2.dll", code + w1, w2));
    CHECK(lst_find(&R.L, "span.dll") == NULL && R.L.n == 5);
    CHECK(R.methods[6] == 1 && R.methods[0] == 1);
    CHECK(R.content > (size_t)K * 32768 && R.content < (size_t)K * 32768 + NS + 1000);
    fprintf(stderr, "set, first cabinet: %zu bytes, content %zu, record %zu\n", an, R.content, R.record);
    rt_free(&R);
    /* B: its continued folder kept whole (no content), the stored folder after it decoded; only b.txt listed */
    CHECK(roundtrip(cb, bn, "set: last cabinet", 0, 64, &R));
    CHECK(member_is(&R, "small/b.txt", small2, NS));
    CHECK(lst_find(&R.L, "span.dll") == NULL && lst_find(&R.L, "after.dll") == NULL && R.L.n == 2);
    CHECK(R.methods[6] == 1 && R.methods[0] == 1 && R.content < bn);
    { size_t kept = 0; for (int k = 0; k < H.count - K; k++) kept += nb_[k]; CHECK(R.record > kept); }
    fprintf(stderr, "set, last cabinet: %zu bytes, content %zu, record %zu\n", bn, R.content, R.record);
    rt_free(&R);
    /* a cabinet that continues nothing: version 6's content and record are version 5's */
    {
        sfold C1[1] = { { 0, 1, spa, sn, su } };
        sfile fc[1] = { { "a.txt", 0, 0, NS } };
        size_t cn;
        uint8_t *cc = set_cab(0, C1, 1, fc, 1, &cn);
        rt R5, R6;
        P = vg_plugin_find("CAB", 5);
        CHECK(roundtrip(cc, cn, "plain v5", 0, 8, &R5));
        P = vg_plugin_find("CAB", 6);
        CHECK(roundtrip(cc, cn, "plain v6", 0, 8, &R6));
        CHECK(R5.r.n == R6.r.n && !memcmp(R5.r.p, R6.r.p, R5.r.n) && R5.c.n == R6.c.n && !memcmp(R5.c.p, R6.c.p, R5.c.n));
        rt_free(&R5); rt_free(&R6); free(cc);
    }
    /* damaged: a continued file the header names no cabinet for; a split block in a folder that is not the last */
    {
        size_t xn;
        uint8_t *x = set_cab(0, B, 2, fb, 3, &xn);
        CHECK(decode_refused(x, xn, "the header does not name"));
        free(x);
        sfold A2[2] = { A[1], A[0] };
        sfile fa2[2] = { { "small\\a.txt", 1, 0, NS }, { "bin\\w1.dll", 0, 0, w1 } };
        x = set_cab(2, A2, 2, fa2, 2, &xn);
        CHECK(decode_refused(x, xn, "holds no uncompressed bytes"));
        free(x);
        /* the record changed: a KEPT folder's size made standard */
        ptest_mem mm; vg_reader rd = ptest_reader(&mm, ca, an);
        ptest_buf c = { 0 }, r = { 0 };
        vg_writer wc = ptest_writer(&c), wr = ptest_writer(&r);
        char err[512];
        CHECK(P->decode(&rd, &wc, &wr, err, sizeof err) == VG_OK);
        r.p[r.n - 24 - 1] ^= 0xFF;   /* (the index's last byte) */
        ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, c.p, c.n), rr = ptest_reader(&m2, r.p, r.n);
        void *E = P->encoder_open(&rc, &rr, err, sizeof err);
        if (E) { uint8_t *got = malloc(an); CHECK(P->encode(E, 0, got, an, err, sizeof err) != VG_OK || memcmp(got, ca, an) != 0); free(got); P->encoder_close(E); }
        free(c.p); free(r.p);
    }
    /* version 7 decodes a set as version 6 does (the same record) */
    {
        rt R6, R7;
        P = vg_plugin_find("CAB", 6);
        CHECK(roundtrip(ca, an, "set: first cabinet, v6 again", 0, 8, &R6));
        P = vg_plugin_find("CAB", 7);
        CHECK(roundtrip(ca, an, "set: first cabinet, v7", 0, 8, &R7));
        CHECK(R6.r.n == R7.r.n && !memcmp(R6.r.p, R7.r.p, R6.r.n) && R7.L.n == 5);
        rt_free(&R6); rt_free(&R7);
        CHECK(roundtrip(cb, bn, "set: last cabinet, v7", 0, 8, &R7) && R7.L.n == 2);
        rt_free(&R7);
        P = vg_plugin_find("CAB", 6);
    }
    fuzz_cab(ca, an, 150, "set, first cabinet (v6)");
    fuzz_cab(cb, bn, 150, "set, last cabinet (v6)");
    for (int k = 0; k < H.count; k++) free(H.pay[k]);
    free(ca); free(cb); free(code); free(small); free(small2);
    P = P0;
}


/* Version 8: a whole set joined in one container (its cabinets back to back) read as one: the folder continued from one
 * cabinet into the next one folder, a frame split over two one block, every file listed once (record layout CAB/8); one
 * cabinet alone as version 7 reads it (the same content and record); sets that are not whole or do not agree refused. */
static uint8_t *join(const uint8_t *const *c, const size_t *cn, int k, size_t *n)
{
    size_t t = 0;
    for (int i = 0; i < k; i++) t += cn[i];
    uint8_t *x = malloc(t), *o = x;
    for (int i = 0; i < k; i++) { memcpy(o, c[i], cn[i]); o += cn[i]; }
    *n = t;
    return x;
}
static size_t set_data(const sfold *fo, int nf) { size_t t = 0; for (int f = 0; f < nf; f++) for (int k = 0; k < fo[f].nb; k++) t += 8 + fo[f].n[k]; return t; }

static int same_in_both(const uint8_t *cab, size_t n, const char *label, const vg_plugin *A, const vg_plugin *B, int *meth);   /* (CAB 12) */
static void test_set8(void)
{
    const vg_plugin *P0 = P;
    const vg_plugin *P7 = vg_plugin_find("CAB", 7), *P8 = vg_plugin_find("CAB", 8);
    CHECK(P7 != NULL && P8 != NULL);
    if (!P7 || !P8) return;
    const uint32_t NL = 7 * 32768 + 1234, NS = 20000;
    uint8_t *code = malloc(NL), *small = malloc(NS), *small2 = malloc(NS);
    gen(code, NL, 1); gen(small, NS, 0); gen(small2, NS, 2);
    hframes H = { 0 };
    LzxMakecab *m = LzxMakecabNew(17, 0x10000);
    for (uint32_t s = 0; s < NL; s += 32768) LzxMakecabCompress(m, code + s, NL - s < 32768 ? NL - s : 32768, 12000000, 1, lzx_sink, &H);
    LzxMakecabFlush(m, lzx_sink, &H);
    LzxMakecabFree(m);
    CHECK(H.count == 8);
    uint8_t *spa[1] = { small }, *spb[1] = { small2 };
    uint32_t sn[1] = { NS }, su[1] = { NS };
    const unsigned LZ = 3 | 17 << 8;
    const uint32_t w1 = 50000, w2 = 70000, sp_at = 3 * 32768 + 5000, sp_n = 2 * 32768, af_at = sp_at + sp_n, af_n = 9000;
    /* 1. two cabinets, the LZX folder cut inside its frame 4 (as test_set) */
    const int K = 4;
    const uint32_t cut = H.n[K] / 2;
    uint8_t *pa[8], *pb[8]; uint32_t na[8], ua[8], nb_[8], ub[8];
    for (int k = 0; k < K; k++) { pa[k] = H.pay[k]; na[k] = H.n[k]; ua[k] = H.un[k]; }
    pa[K] = H.pay[K]; na[K] = cut; ua[K] = 0;
    pb[0] = H.pay[K] + cut; nb_[0] = H.n[K] - cut; ub[0] = H.un[K];
    for (int k = K + 1; k < H.count; k++) { pb[k - K] = H.pay[k]; nb_[k - K] = H.n[k]; ub[k - K] = H.un[k]; }
    sfold A[2] = { { 0, 1, spa, sn, su }, { LZ, K + 1, pa, na, ua } };
    sfold B[2] = { { LZ, H.count - K, pb, nb_, ub }, { 0, 1, spb, sn, su } };
    sfile fa[4] = { { "small\\a.txt", 0, 0, NS }, { "bin\\w1.dll", 1, 0, w1 }, { "bin\\w2.dll", 1, w1, w2 }, { "span.dll", 0xFFFE, sp_at, sp_n } };
    sfile fb[3] = { { "span.dll", 0xFFFD, sp_at, sp_n }, { "after.dll", 0, af_at, af_n }, { "small\\b.txt", 1, 0, NS } };
    size_t cn[3];
    uint8_t *cc[3];
    cc[0] = set_cab(2, A, 2, fa, 4, &cn[0]); cc[1] = set_cab(1, B, 2, fb, 3, &cn[1]);
    size_t n;
    uint8_t *set = join((const uint8_t *const *)cc, cn, 2, &n);
    rt R;
    P = P8;
    CHECK(roundtrip(set, n, "set of two, joined (v8)", 0, 64, &R));
    /* (CAB 12, arc-lzx: version 11's set path, the same record) */
    CHECK(same_in_both(set, n, "CAB 12 = 11: a set of two, joined", vg_plugin_find("CAB", 11), vg_plugin_find("CAB", 12), NULL));
    P = P8;
    CHECK(member_is(&R, "small/a.txt", small, NS) && member_is(&R, "bin/w1.dll", code, w1) && member_is(&R, "bin/w2.dll", code + w1, w2));
    CHECK(member_is(&R, "span.dll", code + sp_at, sp_n) && member_is(&R, "after.dll", code + af_at, af_n) && member_is(&R, "small/b.txt", small2, NS));
    CHECK(R.L.n == 8);
    CHECK(R.methods[2] == 1 && R.methods[0] == 2 && R.methods[6] == 0 && R.methods[3] == 0 && R.methods[4] == 0);   /* MAKECAB's folder made again, whole */
    CHECK(rec_parts == 4 && rec_splits == 1);
    CHECK(R.content == n - set_data(A, 2) - set_data(B, 2) + 2 * NS + NL);
    CHECK(R.record < 300);
    fprintf(stderr, "set of two, joined: %zu bytes, content %zu, record %zu\n", n, R.content, R.record);
    /* the second cabinet's checksums all zero: the split frame's two CFDATA keep their own checksum modes */
    {
        size_t zn[2] = { cn[0], 0 }, sz;
        uint8_t *z[2] = { cc[0], NULL };
        set_csum0 = 1; z[1] = set_cab(1, B, 2, fb, 3, &zn[1]); set_csum0 = 0;
        uint8_t *sz0 = join((const uint8_t *const *)z, zn, 2, &sz);
        rt RZ;
        CHECK(roundtrip(sz0, sz, "set of two, the second's checksums zero (v8)", 0, 16, &RZ));
        CHECK(member_is(&RZ, "span.dll", code + sp_at, sp_n) && RZ.L.n == 8 && rec_splits == 1 && RZ.explicit == 0);
        rt_free(&RZ);
        free(sz0); free(z[1]);
    }
    /* versions 1-7 refuse a CAB/8 record */
    {
        ptest_mem mc, mr;
        vg_reader rc = ptest_reader(&mc, R.c.p, R.c.n), rr = ptest_reader(&mr, R.r.p, R.r.n);
        char err[512] = "";
        void *E = P7->encoder_open(&rc, &rr, err, sizeof err);
        CHECK(E == NULL && P7->encoded_size(&rc, &rr, err, sizeof err) == UINT64_MAX);
        if (E) P7->encoder_close(E);
    }
    /* a damaged record (one bit of its index): refused, or other bytes; never a crash */
    int nsame = 0;
    for (int t = 0; t < 40; t++) {
        uint8_t *y = malloc(R.r.n);
        memcpy(y, R.r.p, R.r.n);
        size_t ixat = (size_t)r32(y + R.r.n - 24), ixn = R.r.n - 24 - ixat;
        y[ixat + rnd() % ixn] ^= (uint8_t)(1u << (rnd() % 8));
        ptest_mem mc, mr;
        vg_reader rc = ptest_reader(&mc, R.c.p, R.c.n), rr = ptest_reader(&mr, y, R.r.n);
        char err[512];
        void *E = P8->encoder_open(&rc, &rr, err, sizeof err);
        if (E) {
            uint64_t es = P8->encoded_size(&rc, &rr, err, sizeof err);
            uint8_t *got = malloc(n);
            int same = es == n && P8->encode(E, 0, got, n, err, sizeof err) == VG_OK && memcmp(got, set, n) == 0;
            nsame += same;
            free(got);
            P8->encoder_close(E);
        }
        free(y);
    }
    fprintf(stderr, "  40 damaged set records: %d still made the set\n", nsame);
    rt_free(&R);
    /* one cabinet alone: version 7's content and record, byte for byte */
    for (int i = 0; i < 2; i++) {
        rt R7, R8;
        P = P7; CHECK(roundtrip(cc[i], cn[i], "one cabinet of the set (v7)", 0, 8, &R7));
        P = P8; CHECK(roundtrip(cc[i], cn[i], "one cabinet of the set (v8)", 0, 8, &R8));
        CHECK(R7.r.n == R8.r.n && !memcmp(R7.r.p, R8.r.p, R7.r.n) && R7.c.n == R8.c.n && !memcmp(R7.c.p, R8.c.p, R7.c.n) && R7.L.n == R8.L.n);
        rt_free(&R7); rt_free(&R8);
    }
    /* version 7 reads the joined container as its first cabinet (the rest bytes after it), as before */
    P = P7;
    CHECK(roundtrip(set, n, "set of two, joined (v7)", 0, 8, &R));
    CHECK(R.L.n == 5 && R.methods[6] == 1);
    rt_free(&R);
    P = P8;
    if (getenv("CAB_FUZZ") == NULL || atoi(getenv("CAB_FUZZ"))) fuzz_cab(set, n, 200, "set of two, joined (v8)");
    /* 2. cut on a frame's end: the folder continued, no frame split */
    {
        sfold A2[2] = { { 0, 1, spa, sn, su }, { LZ, K, pa, na, ua } };
        sfold B2[2] = { { LZ, H.count - K, H.pay + K, H.n + K, H.un + K }, { 0, 1, spb, sn, su } };
        size_t c2n[2]; uint8_t *c2[2];
        c2[0] = set_cab(2, A2, 2, fa, 4, &c2n[0]); c2[1] = set_cab(1, B2, 2, fb, 3, &c2n[1]);
        size_t n2; uint8_t *s2 = join((const uint8_t *const *)c2, c2n, 2, &n2);
        CHECK(roundtrip(s2, n2, "set cut on a frame's end (v8)", 0, 32, &R));
        CHECK(member_is(&R, "span.dll", code + sp_at, sp_n) && member_is(&R, "after.dll", code + af_at, af_n) && R.L.n == 8);
        CHECK(R.methods[2] == 1 && rec_parts == 4 && rec_splits == 0);
        rt_free(&R);
        free(s2); free(c2[0]); free(c2[1]);
    }
    /* 3. three cabinets: the folder over all three, split in frames 2 and 5, a file continued through the middle one */
    {
        const uint32_t c1 = H.n[2] / 3, c2 = H.n[5] - 7;
        uint8_t *p1[3] = { H.pay[0], H.pay[1], H.pay[2] }, *p2[4] = { H.pay[2] + c1, H.pay[3], H.pay[4], H.pay[5] }, *p3[3] = { H.pay[5] + c2, H.pay[6], H.pay[7] };
        uint32_t n1[3] = { H.n[0], H.n[1], c1 }, u1[3] = { H.un[0], H.un[1], 0 };
        uint32_t n2_[4] = { H.n[2] - c1, H.n[3], H.n[4], c2 }, u2[4] = { H.un[2], H.un[3], H.un[4], 0 };
        uint32_t n3[3] = { H.n[5] - c2, H.n[6], H.n[7] }, u3[3] = { H.un[5], H.un[6], H.un[7] };
        sfold X1[2] = { { 0, 1, spa, sn, su }, { LZ, 3, p1, n1, u1 } }, X2[1] = { { LZ, 4, p2, n2_, u2 } }, X3[2] = { { LZ, 3, p3, n3, u3 }, { 0, 1, spb, sn, su } };
        const uint32_t lg_at = 32768 + 100, lg_n = 5 * 32768, t_at = lg_at + lg_n, t_n = NL - t_at;
        sfile f1[3] = { { "a.txt", 0, 0, NS }, { "first.bin", 1, 0, lg_at }, { "long.dll", 0xFFFE, lg_at, lg_n } };
        sfile f2[1] = { { "long.dll", 0xFFFF, lg_at, lg_n } };
        sfile f3[3] = { { "long.dll", 0xFFFD, lg_at, lg_n }, { "tail.bin", 0, t_at, t_n }, { "b.txt", 1, 0, NS } };
        size_t c3n[3]; uint8_t *c3[3];
        set_icab = 0; c3[0] = set_cab(2, X1, 2, f1, 3, &c3n[0]);
        set_icab = 1; c3[1] = set_cab(3, X2, 1, f2, 1, &c3n[1]);
        set_icab = 2; c3[2] = set_cab(1, X3, 2, f3, 3, &c3n[2]);
        set_icab = -1;
        size_t n3s; uint8_t *s3 = join((const uint8_t *const *)c3, c3n, 3, &n3s);
        CHECK(roundtrip(s3, n3s, "set of three, joined (v8)", 0, 64, &R));
        CHECK(member_is(&R, "long.dll", code + lg_at, lg_n) && member_is(&R, "first.bin", code, lg_at) && member_is(&R, "tail.bin", code + t_at, t_n));
        CHECK(member_is(&R, "a.txt", small, NS) && member_is(&R, "b.txt", small2, NS) && R.L.n == 5);
        CHECK(R.methods[2] == 1 && rec_parts == 5 && rec_splits == 2);
        fprintf(stderr, "set of three, joined: %zu bytes, content %zu, record %zu\n", n3s, R.content, R.record);
        rt_free(&R);
        /* the middle cabinet's file not the first's continued: refused */
        sfile f2b[1] = { { "long.dlx", 0xFFFF, lg_at, lg_n } };
        free(c3[1]); set_icab = 1; c3[1] = set_cab(3, X2, 1, f2b, 1, &c3n[1]); set_icab = -1;
        free(s3); s3 = join((const uint8_t *const *)c3, c3n, 3, &n3s);
        CHECK(decode_refused(s3, n3s, "does not continue"));
        free(s3); for (int i = 0; i < 3; i++) free(c3[i]);
    }
    /* 4. sets refused */
    {
        size_t xn[2] = { cn[0], 0 }, sn2;
        uint8_t *x[2] = { cc[0], NULL }, *s2;
        /* the last cabinet names one after it */
        set_icab = 1; x[1] = set_cab(3, B, 2, fb, 3, &xn[1]); set_icab = -1;
        s2 = join((const uint8_t *const *)x, xn, 2, &sn2);
        CHECK(decode_refused(s2, sn2, "not whole"));
        free(s2); free(x[1]);
        /* a continued file of another size */
        sfile fbx[3] = { { "span.dll", 0xFFFD, sp_at, sp_n - 1 }, { "after.dll", 0, af_at, af_n }, { "small\\b.txt", 1, 0, NS } };
        x[1] = set_cab(1, B, 2, fbx, 3, &xn[1]);
        s2 = join((const uint8_t *const *)x, xn, 2, &sn2);
        CHECK(decode_refused(s2, sn2, "does not continue"));
        free(s2); free(x[1]);
        /* the next cabinet continues no file, though the first continues one into it */
        sfile fby[2] = { { "after.dll", 0, af_at, af_n }, { "small\\b.txt", 1, 0, NS } };
        x[1] = set_cab(1, B, 2, fby, 2, &xn[1]);
        s2 = join((const uint8_t *const *)x, xn, 2, &sn2);
        CHECK(decode_refused(s2, sn2, "do not agree"));
        free(s2); free(x[1]);
        /* the continued folder of another window */
        sfold Bw[2] = { B[0], B[1] }; Bw[0].type = 3 | 18 << 8;
        x[1] = set_cab(1, Bw, 2, fb, 3, &xn[1]);
        s2 = join((const uint8_t *const *)x, xn, 2, &sn2);
        CHECK(decode_refused(s2, sn2, "does not continue the folder"));
        free(s2); free(x[1]);
    }
    for (int k = 0; k < H.count; k++) free(H.pay[k]);
    free(set); free(cc[0]); free(cc[1]); free(code); free(small); free(small2);
    P = P0;
}

/* Version 7: names beginning with one backslash (PackageForTheWeb's older cabinets: "\\Disk1\\data1.cab") are listed
 * without it, "." parts dropped (".\\install.exe": the VS 2008 self-extractor's); content and record are version 6's byte for byte; version 6 refuses the listing; two backslashes, and a
 * name that meets another once its backslash goes, are still refused. */
static void test_lead(uint8_t *text, uint32_t n1)
{
    const vg_plugin *P0 = P;
    tfolder fo[1] = { { T_STORED, 0, text, n1, 0, 0, 0, 0 } };
    tfile fi[5] = { { "\\Disk1\\data1.cab", 0, 0, 1000, 0 }, { "\\setup.ini", 0, 1000, 500, 0 }, { "plain.txt", 0, 1500, 700, 0 },
                    { ".\\install.exe", 0, 2200, 300, 0 }, { "Disk1\\.\\x.res.dll", 0, 2500, 200, 0 } };
    topts o = { 0 };
    size_t n;
    uint8_t *cab = make_cab(fo, 1, fi, 5, &o, &n);
    char err[512];
    P = vg_plugin_find("CAB", 6);
    {
        ptest_mem mm; vg_reader rr = ptest_reader(&mm, cab, n); lst L = { 0 };
        CHECK(P && P->list(&rr, on_member, &L, err, sizeof err) == VG_ERR && strstr(err, "empty part"));
        lst_free(&L);
    }
    rt R6, R7;
    CHECK(P && roundtrip_nolist(cab, n, "leading backslash, version 6 (no list)", &R6));
    P = vg_plugin_find("CAB", 7);
    CHECK(P != NULL && P->version == 7);
    CHECK(roundtrip(cab, n, "leading backslash, version 7", 0, 16, &R7));
    CHECK(member_is(&R7, "Disk1/data1.cab", text, 1000) && member_is(&R7, "setup.ini", text + 1000, 500) && member_is(&R7, "plain.txt", text + 1500, 700));
    CHECK(lst_find(&R7.L, "Disk1") && lst_find(&R7.L, "Disk1")->kind == VG_DIR && R7.L.n == 6);
    CHECK(member_is(&R7, "install.exe", text + 2200, 300) && member_is(&R7, "Disk1/x.res.dll", text + 2500, 200));
    CHECK(R6.r.n == R7.r.n && !memcmp(R6.r.p, R7.r.p, R6.r.n) && R6.c.n == R7.c.n && !memcmp(R6.c.p, R7.c.p, R6.c.n));
    rt_free(&R6); rt_free(&R7); free(cab);
    /* "\\\\a.txt": still an empty part; "\\": empty; ".\\.": nothing but "." parts; "d\\.\\\\a.txt": an empty part */
    static const char *bad[4][2] = { { "\\\\a.txt", "b.txt" }, { "\\", "b.txt" }, { ".\\.", "b.txt" }, { "d\\.\\\\a.txt", "b.txt" } };
    static const char *why[4] = { "empty part", "empty part", "part only", "empty part" };
    for (int k = 0; k < 4; k++) {
        tfile fb[2] = { { bad[k][0], 0, 0, 10, 0 }, { bad[k][1], 0, 10, 10, 0 } };
        cab = make_cab(fo, 1, fb, 2, &o, &n);
        ptest_mem mm; vg_reader rr = ptest_reader(&mm, cab, n); lst L = { 0 };
        CHECK(P->list(&rr, on_member, &L, err, sizeof err) == VG_ERR && strstr(err, why[k]));
        lst_free(&L); free(cab);
    }
    /* two files of one path once "\\" and "." parts go: the later gets "~2" (and "~3" when a file is called "a.txt~2"
     * already); a file and a folder of one path are still refused */
    {
        tfile fb[5] = { { "a.txt", 0, 0, 10, 0 }, { ".\\.\\a.txt", 0, 10, 20, 0 }, { "\\a.txt", 0, 30, 30, 0 }, { "a.txt~2", 0, 60, 40, 0 }, { "b\\c", 0, 100, 5, 0 } };
        cab = make_cab(fo, 1, fb, 5, &o, &n);
        ptest_mem mm; vg_reader rr = ptest_reader(&mm, cab, n); lst L = { 0 };
        CHECK(P->list(&rr, on_member, &L, err, sizeof err) == VG_OK && L.n == 6);
        const mem *x0 = lst_find(&L, "a.txt"), *x2 = lst_find(&L, "a.txt~2"), *x3 = lst_find(&L, "a.txt~3"), *x4 = lst_find(&L, "a.txt~4");
        CHECK(x0 && x0->size == 10 && x2 && x2->size == 40 && x3 && x3->size == 20 && x4 && x4->size == 30);
        lst_free(&L); free(cab);
        P = vg_plugin_find("CAB", 6);
        tfile fc[2] = { { "a.txt", 0, 0, 10, 0 }, { "a.txt", 0, 10, 20, 0 } };   /* (version 6: refused, as before) */
        cab = make_cab(fo, 1, fc, 2, &o, &n);
        rr = ptest_reader(&mm, cab, n);
        CHECK(P->list(&rr, on_member, &L, err, sizeof err) == VG_ERR && strstr(err, "two files"));
        lst_free(&L); free(cab);
        P = vg_plugin_find("CAB", 7);
        tfile fd[2] = { { "b\\c", 0, 0, 10, 0 }, { ".\\b", 0, 10, 20, 0 } };
        cab = make_cab(fo, 1, fd, 2, &o, &n);
        rr = ptest_reader(&mm, cab, n);
        CHECK(P->list(&rr, on_member, &L, err, sizeof err) == VG_ERR && strstr(err, "both a file and a folder"));
        lst_free(&L); free(cab);
    }
    P = P0;
}

/* CAB 10 (arc-deflatezoo): Microsoft's MSZIP blocks made again exactly, beside the zlib family's and version 9's paths */
static void test_cab10(void)
{
    const vg_plugin *keep = P, *C9 = vg_plugin_find("CAB", 9), *C10 = vg_plugin_find("CAB", 10);
    CHECK(C9 && C10 && C10->version == 10);
    if (!C9 || !C10) return;
    uint32_t N = 150000;
    uint8_t *text = malloc(N), *mix = malloc(N);
    gen(text, N, 0); gen(mix, N, 3);
    char err[512];
    topts o; memset(&o, 0, sizeof o);
    /* a Microsoft folder, a zlib folder and a stored one */
    tfolder fo[3] = { { T_MSZIP_MS, 0, text, N, 0, 0, 0, 0 }, { T_MSZIP_ZLIB, 6, mix, N, 1, 0, 0, 0 }, { T_STORED, 0, mix, 40000, 0, 0, 0, 0 } };
    tfile fi[3] = { { "dx/text.dll", 0, 0, N, 0x20 }, { "dx/mix.inf", 1, 0, N, 0x20 }, { "dx/plain.cat", 2, 0, 40000, 0x20 } };
    size_t n;
    uint8_t *cab = make_cab(fo, 3, fi, 3, &o, &n);
    rt R; memset(&R, 0, sizeof R);
    P = C10;
    int made10 = roundtrip(cab, n, "CAB 10: Microsoft, zlib and stored folders", 0, 64, &R);
    CHECK(made10);
    if (made10) {
        CHECK(member_is(&R, "dx/text.dll", text, N) && member_is(&R, "dx/mix.inf", mix, N));
        ptest_mem km;
        vg_reader kr = ptest_reader(&km, R.r.p, R.r.n);
        CHECK(C10->record_kept(&kr) == 0);
        CHECK(R.r.n < 600);   /* parameters and sizes: no tokens */
        /* each Microsoft unit is kind 8 in the record */
        int k8 = 0;
        for (size_t i = 0; i + 1 < R.r.n; i++) if (R.r.p[i] == 8 && R.r.p[i + 1] == 1) k8++;
        CHECK(k8 >= 5);
        fprintf(stderr, "  CAB 10: %zu bytes, record %zu\n", n, R.r.n);
    }
    rt_free(&R);
    P = C9;
    CHECK(decode_refused(cab, n, "no setting of the zlib family"));
    /* a block the hand encoder made (neither the family nor Microsoft's): version 10 refuses */
    {
        tfolder f2[1] = { { T_MSZIP, 0, mix, 70000, 0, 0, 0, 0 } };
        tfile i2[1] = { { "hand.bin", 0, 0, 70000, 0 } };
        size_t n2;
        uint8_t *c2 = make_cab(f2, 1, i2, 1, &o, &n2);
        P = C10;
        CHECK(decode_refused(c2, n2, "Microsoft"));
        free(c2);
    }
    /* a zlib-only cabinet: version 10 writes version 9's record byte for byte */
    {
        tfolder f3[1] = { { T_MSZIP_ZLIB, 9, text, N, 1, 0, 0, 0 } };
        tfile i3[1] = { { "z.txt", 0, 0, N, 0 } };
        size_t n3;
        uint8_t *c3 = make_cab(f3, 1, i3, 1, &o, &n3);
        rt A, B; memset(&A, 0, sizeof A); memset(&B, 0, sizeof B);
        P = C9; CHECK(roundtrip(c3, n3, "CAB 9: zlib", 0, 8, &A));
        P = C10; CHECK(roundtrip(c3, n3, "CAB 10: zlib", 0, 8, &B));
        CHECK(A.r.n == B.r.n && memcmp(A.r.p, B.r.p, A.r.n) == 0 && A.c.n == B.c.n);
        rt_free(&A); rt_free(&B); free(c3);
    }
    /* a cabinet cut short: refused as version 9 refuses it */
    P = C10;
    CHECK(decode_refused(cab, n - 100, "cut short"));
    (void)err;
    free(cab); free(text); free(mix);
    P = keep;
}

/* CAB 11: Microsoft's MSZIP reading the byte past a block's end (0x03, as the DirectX 9.0c redistributables' cabinets;
 * 0x00, as the August 2005 SDK's) with up to 4 blocks of warm-up. Each block of the folder below ends with a trap: its
 * last 6 bytes occur twice before, once followed by the byte the compressor reads past the end (far) and once by what
 * the stale window holds there (near), so the last match is the far one only when the compressor reads that byte. CAB 10 refuses such a cabinet; CAB 11 makes it again from a record
 * of parameters and sizes (kind 8 units of body version 2), and makes version 10's cabinets too. */
static void put_traps(uint8_t *d, uint32_t n, uint8_t past)
{
    static const uint8_t T[6] = { 'Q', 'W', 'E', 'R', 'T', 'Y' };
    for (uint32_t s = 0; s + 32768 <= n; s += 32768) {
        if (d[s] == 0x03 || d[s] == 0x00) d[s] = 'a';
        memcpy(d + s + 1000, T, 6); d[s + 1006] = past;           /* far: what the compressor reads past the end */
        memcpy(d + s + 30000, T, 6); d[s + 30006] = d[s];         /* near: what the stale window holds there */
        d[s + 32768 - 7] = (uint8_t)(0x80 + (s >> 15));           /* (a byte no match starts with) */
        memcpy(d + s + 32768 - 6, T, 6);                          /* the block's end */
    }
}

static void test_cab11(void)
{
    const vg_plugin *keep = P, *C10 = vg_plugin_find("CAB", 10), *C11 = vg_plugin_find("CAB", 11);
    CHECK(C10 && C11 && C11->version == 11);
    if (!C10 || !C11) return;
    uint32_t N = 6 * 32768 + 5000;
    uint8_t *text = malloc(N), *mix = malloc(N);
    gen(mix, N, 3);
    topts o; memset(&o, 0, sizeof o);
    for (int pv = 0; pv < 3; pv++) {
        /* (pv 2: DirectX 7's search at exactly 3 bytes left: each block ends with 3 bytes seen 2000 bytes before) */
        const uint32_t past = pv == 1 ? 0x00 + 1 : 0x03 + 1;
        gen(text, N, 0);
        put_traps(text, N, (uint8_t)(past - 1));
        if (pv == 2)
            for (uint32_t s = 0; s + 32768 <= N; s += 32768) {
                memcpy(text + s + 32768 - 2000, "XYZ", 3);
                text[s + 32768 - 4] = (uint8_t)(0xC0 + (s >> 15));
                memcpy(text + s + 32768 - 3, "XYZ", 3);
            }
        tfolder fo[2] = { { T_MSZIP_MS_PAST, past, text, N, pv == 2, 0, 0, 0 }, { T_MSZIP_ZLIB, 6, mix, N, 1, 0, 0, 0 } };
        tfile fi[2] = { { "dx/bda.ax", 0, 0, N, 0x20 }, { "dx/bda.inf", 1, 0, N, 0x20 } };
        size_t n;
        uint8_t *cab = make_cab(fo, 2, fi, 2, &o, &n);
        rt R; memset(&R, 0, sizeof R);
        P = C11;
        int made = roundtrip(cab, n, pv == 2 ? "CAB 11: a search at 3 bytes left" : pv ? "CAB 11: 0x00 past the ends" : "CAB 11: 0x03 past the ends", 0, 64, &R);
        CHECK(made);
        if (made) {
            CHECK(member_is(&R, "dx/bda.ax", text, N) && member_is(&R, "dx/bda.inf", mix, N));
            ptest_mem km;
            vg_reader kr = ptest_reader(&km, R.r.p, R.r.n);
            CHECK(C11->record_kept(&kr) == 0);
            CHECK(R.r.n < 800);
            int v2 = 0, named = 0, s3 = 0;
            for (size_t i = 0; i + 3 < R.r.n; i++) if (R.r.p[i] == 8 && R.r.p[i + 1] == 2) { v2++; named += R.r.p[i + 2] == past; s3 += R.r.p[i + 3] >= 16; }
            CHECK(pv == 2 ? s3 >= 1 : v2 >= 6 && named >= 1);   /* (pv 2: the zlib family may make the later blocks) */
            fprintf(stderr, "  CAB 11 (byte %02x past the ends): %zu bytes, record %zu, %d units of body version 2\n", past - 1, n, R.r.n, v2);
            /* a unit naming another byte: refused at encode, never other bytes */
            for (size_t i = 0; i + 2 < R.r.n; i++)
                if (R.r.p[i] == 8 && R.r.p[i + 1] == 2 && R.r.p[i + 2] == past) {
                    ptest_buf bad = { 0 };
                    ptest_buf_write(&bad, R.r.p, R.r.n);
                    bad.p[i + 2] = (uint8_t)(past == 4 ? 1 : 4);
                    char err[512] = "";
                    ptest_mem cm, rm;
                    vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, bad.p, bad.n);
                    void *en = C11->encoder_open(&cr, &rr, err, sizeof err);
                    int same = 0;
                    if (en) {
                        uint8_t *o2 = malloc(n);
                        int r = C11->encode(en, 0, o2, n, err, sizeof err);
                        same = r == VG_OK && memcmp(o2, cab, n) == 0;
                        free(o2);
                        C11->encoder_close(en);
                    }
                    CHECK(!same);
                    free(bad.p);
                    break;
                }
        }
        rt_free(&R);
        P = C10;
        CHECK(decode_refused(cab, n, "Microsoft"));
        P = C11;
        CHECK(decode_refused(cab, n - 100, "cut short"));
        free(cab);
    }
    /* version 10's cabinet (the block before as warm-up, the stale window): made again by version 11 too */
    {
        uint32_t M = 150000;
        tfolder f3[2] = { { T_MSZIP_MS, 0, mix, M, 0, 0, 0, 0 }, { T_STORED, 0, text, 40000, 0, 0, 0, 0 } };
        tfile i3[2] = { { "x.dll", 0, 0, M, 0 }, { "y.cat", 1, 0, 40000, 0 } };
        size_t n3;
        uint8_t *c3 = make_cab(f3, 2, i3, 2, &o, &n3);
        rt A; memset(&A, 0, sizeof A);
        P = C11; CHECK(roundtrip(c3, n3, "CAB 11: version 10's cabinet", 0, 8, &A));
        rt_free(&A); free(c3);
    }
    free(text); free(mix);
    P = keep;
}

/* CAB 11: a block that needs two blocks of warm-up. The data: random bytes over 3 letters, with copies of 3 to 302 bytes
 * from up to 32000 back (gen_w2 below, 200,000 bytes: 7 blocks). The Cabinet SDK's cabarc.exe (1997, run under Wine as a
 * black box: cabarc -m MSZIP n) made the cabinet whose blocks are the known answers below; its block 6 (the short last
 * one) is not made from the block before alone: block 5's last match depends on the bytes past block 5's end in the
 * compressor's window, which only a warm-up from block 4 holds as cabarc's continuous run does. CAB 11 makes the cabinet
 * again with that block's unit naming 2 blocks of warm-up; CAB 10 refuses it; the unit's warm-up lowered to 1 does not
 * make the block (nor would giving it 32 KiB of history only). */
static void gen_w2(uint8_t *p, size_t n)
{
    uint64_t s = 0x9E3779B97F4A7C15ull ^ 2654435761u;
#define W2R() (s ^= s << 13, s ^= s >> 7, s ^= s << 17, (uint32_t)(s >> 16))
    for (size_t i = 0; i < n;) {
        uint32_t x = W2R();
        if (i > 40000 && x % 4 == 0) {
            size_t len = 3 + W2R() % 300, back = 1 + W2R() % 32000;
            for (size_t k = 0; k < len && i < n; k++, i++) p[i] = p[i - back];
        } else p[i++] = (uint8_t)('a' + x % 3);
    }
#undef W2R
}
static const struct { size_t n; uint32_t crc; } CABARC_W2[7] = {   /* cabarc.exe's blocks (deflate bytes after 'CK') */
    { 8170, 0x9269f679u }, { 2515, 0x9e7a2164u }, { 956, 0xd998c44eu }, { 931, 0xb6b20e9du }, { 969, 0x0e4e94e4u },
    { 977, 0x57b87886u }, { 113, 0xf9fabd49u } };

static void test_cab11_warm(void)
{
    const vg_plugin *keep = P, *C10 = vg_plugin_find("CAB", 10), *C11 = vg_plugin_find("CAB", 11);
    if (!C10 || !C11) { CHECK(0); return; }
    const uint32_t N = 200000;
    uint8_t *d = malloc(N);
    gen_w2(d, N);
    CHECK(crc32(0, d, N) == 0x7362d87cu);
    /* the known answers: Microsoft's continuous run (4 blocks of warm-up here) makes cabarc's blocks; one block alone does
     * not make block 6 */
    int all = 1, w1_differs = 0;
    for (uint32_t k = 0; k < 7; k++) {
        uint32_t s = k * 32768, e = s + 32768 < N ? s + 32768 : N;
        for (int w = 1; w <= 4; w += 3) {
            uint32_t hist = (k < (uint32_t)w ? k : (uint32_t)w) * 32768;
            dizip_params mp = { 9, 15, 15, 0, 0, 1, 0, 0, 0 };
            msp_t mpp = { d + s - hist, hist + (e - s), 0 };
            dizip *de = dizip_new_hist(&mp, hist, e - s, NULL, msp_fn, &mpp);
            ptest_buf o = { 0 };
            for (;;) { const uint8_t *q; size_t kk; if (!de || dizip_more(de, &q, &kk) <= 0) break; ptest_buf_write(&o, q, kk); }
            dizip_free(de);
            int same = o.n == CABARC_W2[k].n && crc32(0, o.p, (uInt)o.n) == CABARC_W2[k].crc;
            if (w == 4 && !same) all = 0;
            if (w == 1 && k == 6 && !same) w1_differs = 1;
            free(o.p);
        }
    }
    CHECK(all && w1_differs);
    topts o; memset(&o, 0, sizeof o);
    tfolder fo[1] = { { T_MSZIP_MS_PAST, 0, d, N, 0, 0, 0, 0 } };   /* (byte 0: the stale window; 4 blocks of warm-up) */
    tfile fi[1] = { { "w2.bin", 0, 0, N, 0x20 } };
    size_t n;
    uint8_t *cab = make_cab(fo, 1, fi, 1, &o, &n);
    rt R; memset(&R, 0, sizeof R);
    P = C11;
    int made = roundtrip(cab, n, "CAB 11: a block that needs two blocks of warm-up", 0, 16, &R);
    CHECK(made);
    if (made) {
        CHECK(member_is(&R, "w2.bin", d, N));
        size_t w2 = (size_t)-1;
        for (size_t i = 0; i + 3 < R.r.n; i++) if (R.r.p[i] == 8 && R.r.p[i + 1] == 2 && R.r.p[i + 2] == 0 && R.r.p[i + 3] == 2) w2 = i;
        CHECK(w2 != (size_t)-1);
        if (w2 != (size_t)-1) {
            /* that unit's warm-up lowered to 1: the cabinet is not made again */
            ptest_buf bad = { 0 };
            ptest_buf_write(&bad, R.r.p, R.r.n);
            bad.p[w2 + 3] = 1;
            char err[512] = "";
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, bad.p, bad.n);
            void *en = C11->encoder_open(&cr, &rr, err, sizeof err);
            int same = 0;
            if (en) {
                uint8_t *o2 = malloc(n);
                same = C11->encode(en, 0, o2, n, err, sizeof err) == VG_OK && memcmp(o2, cab, n) == 0;
                free(o2);
                C11->encoder_close(en);
            }
            CHECK(!same);
            free(bad.p);
        }
        fprintf(stderr, "  CAB 11 (two blocks of warm-up): %zu bytes, record %zu\n", n, R.r.n);
    }
    rt_free(&R);
    P = C10;
    CHECK(decode_refused(cab, n, "Microsoft"));
    free(cab); free(d);
    P = keep;
}

/* CAB 12 (arc-lzx): version 11's exact paths with the LZX family's work bound raised to 8192 steps a byte. The known
 * answer: Windows Server 2022's cabinet.dll (build 10.0.20348, run as a black box under Wine through its public FCI
 * interface: FCICreate, FCIAddFile with TCOMPfromLZXWindow(21), FCIFlushCabinet; setID 1234, the file's date 0x3a21,
 * time 0, attributes 0x20) made this cabinet of one file, ctr16.txt: the lines "%016d\n" for 0 to 2499 (42,500 bytes,
 * two frames). The family's match finder walks its binary trees long on such sorted text (1,345 steps a byte), past
 * version 11's bound (64 a byte and a million a folder): CAB 11 refuses it, CAB 12 makes it again from a record of
 * parameters and sizes (one folder of method 5, the ITSS variant). */
static const uint8_t WS2022_CTR16[2156] = {
    0x4d,0x53,0x43,0x46,0x00,0x00,0x00,0x00,0x6c,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x2c,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x03,0x01,0x01,0x00,0x01,0x00,0x00,0x00,0xd2,0x04,0x00,0x00,0x46,0x00,0x00,0x00,0x02,0x00,0x03,0x15,0x04,0xa6,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x21,0x3a,0x00,0x00,0x20,0x00,0x63,0x74,0x72,0x31,0x36,0x2e,0x74,0x78,0x74,0x00,0x7a,0xcc,
    0x13,0xbb,0xa0,0x06,0x00,0x80,0x5b,0x80,0x80,0x8d,0x0a,0x20,0x40,0x60,0x61,0x0a,0x00,0x83,0x00,0x04,0x20,0x02,0x00,0x00,
    0x42,0x00,0x5d,0x0f,0x32,0xd4,0x88,0x00,0xbf,0x5f,0xc6,0x7e,0x00,0x10,0x60,0x44,0x00,0x06,0x40,0x64,0x30,0x64,0x7d,0xe2,
    0x86,0xbe,0x98,0xff,0x95,0x51,0xf2,0xc4,0x5c,0x29,0x9a,0x2b,0xf8,0x5c,0xf8,0x5c,0xfc,0x5c,0xff,0xfc,0x40,0x50,0x00,0x00,
    0x00,0x00,0x00,0x00,0xc0,0x0c,0x63,0x80,0xf7,0x7b,0xdf,0xef,0xf8,0xa0,0xff,0xf7,0xfa,0xcf,0x8f,0xdf,0x5f,0xfa,0x3f,0x9f,
    0x7e,0x5e,0xf9,0xfc,0xf9,0xf3,0xd7,0xe7,0xdf,0x9f,0xde,0x3f,0x1f,0xff,0x7e,0x1e,0xfc,0x3c,0xfa,0xf9,0xf7,0xf3,0xcf,0xe7,
    0xcf,0x9f,0xbc,0x3e,0xf9,0xfe,0xf7,0xfe,0xf8,0xf9,0xf1,0xf3,0xe7,0xe7,0xd7,0xcf,0xbf,0x9f,0x7c,0x3e,0x79,0xfe,0xe7,0xf5,
    0xcf,0xf7,0xbf,0xf7,0xc7,0xd7,0x8f,0x9f,0x3e,0x3f,0xbc,0x7e,0xf9,0xfd,0xe7,0xf3,0xcf,0xf3,0x3f,0xaf,0x7f,0xbe,0xfe,0xbd,
    0x3c,0xfe,0x79,0xfc,0xf3,0xf9,0xe7,0xf5,0xcf,0xef,0x3f,0x9f,0x7d,0x9e,0xfd,0x79,0xfd,0xf3,0xe7,0xef,0xcf,0xe3,0x9f,0xc7,
    0x3f,0x9f,0x7e,0x5e,0xf9,0xfc,0xf9,0xf3,0xd7,0xe7,0xdf,0x9f,0xde,0x3f,0x9f,0xff,0x7e,0x1e,0xfc,0x3c,0xfa,0xf9,0xf7,0xf3,
    0xcf,0xe7,0xcf,0x9f,0xbc,0x3e,0xf9,0xfe,0xf7,0xfe,0xf1,0xf5,0xe3,0xe7,0xcf,0xcf,0xaf,0x9f,0x7e,0x3f,0xf9,0x7c,0xf3,0xfc,
    0xcf,0xeb,0x9f,0xef,0x7f,0xef,0x8f,0xdf,0x1e,0x3f,0x7c,0x7e,0x79,0xfd,0xf3,0xfb,0xcf,0xe7,0x9f,0xe7,0x7f,0x5e,0xff,0x7c,
    0xff,0x7b,0x79,0x7c,0xf3,0xf8,0xe7,0xf3,0xcf,0xeb,0x9f,0xdf,0x7f,0x3e,0xfa,0x3c,0xfb,0xf3,0xfd,0xe7,0x7e,0xf7,0xe7,0x3f,
    0xc7,0x91,0x71,0x1c,0x1c,0xc7,0xe3,0x67,0xff,0xcf,0x38,0x72,0x8e,0xe3,0xe3,0x38,0x3f,0x3f,0x71,0x04,0x1c,0xc7,0xc7,0x71,
    0xfa,0x19,0x23,0xf8,0x38,0x8e,0x8e,0xe3,0xcf,0x38,0xc1,0xdf,0x71,0x1c,0x1c,0xc7,0xc6,0x71,0xfc,0x7c,0xc7,0x11,0x71,0x1c,
    0x1c,0xc7,0xf3,0x67,0x8e,0xe0,0xe3,0x38,0x38,0x8e,0x3e,0xe3,0x08,0xbe,0x8e,0xe3,0xe3,0x38,0x33,0x8e,0xf0,0xfb,0x1c,0x47,
    0xc7,0x71,0x71,0x1c,0xef,0x9f,0x38,0x82,0x8e,0xe3,0xe3,0x38,0xfe,0x8d,0xe7,0x7f,0xff,0x96,0x9d,0xc1,0x79,0xe7,0x77,0xde,
    0xe7,0x9d,0xfc,0x7c,0xcc,0x7b,0x3b,0xef,0xf3,0xce,0xef,0xbc,0xce,0x3b,0xbe,0xf3,0x7d,0x7e,0x77,0xe6,0xe7,0x9d,0xde,0x79,
    0x9d,0x77,0x79,0xe7,0x3f,0xdf,0xf3,0x5e,0xce,0x3b,0xbc,0xf3,0x3b,0xef,0xf3,0xce,0xef,0xbc,0xbf,0x9f,0x9d,0x79,0x79,0xe7,
    0x77,0xde,0xe7,0x9d,0xde,0x79,0xcf,0x77,0x79,0x9f,0xe7,0x9d,0xde,0x79,0x9d,0x77,0x79,0xe7,0x77,0xde,0xe7,0xcf,0xce,0xbc,
    0xbc,0xf3,0x3b,0xef,0xf3,0xce,0xef,0xbc,0xe7,0x3b,0xbc,0xd7,0xf3,0xce,0xef,0xbc,0xce,0x3b,0xbc,0xf3,0x3b,0xef,0xf7,0xe7,
    0x67,0xde,0xde,0x79,0x9d,0x77,0x79,0xe7,0x77,0xde,0xf3,0x9d,0xef,0xfd,0xbc,0x33,0x3b,0xef,0xf3,0xce,0xef,0xbc,0xce,0x3b,
    0xfd,0xfb,0x7b,0x7c,0xef,0xcc,0xce,0x3b,0xbc,0xf3,0x3b,0xef,0xf3,0xce,0x7e,0xbe,0xe6,0x3d,0x9d,0x77,0x79,0xe7,0x77,0xde,
    0xe7,0x9d,0xdf,0x79,0x3e,0x3f,0x3b,0xf3,0xf9,0xce,0x85,0xff,0xeb,0x3f,0x47,0xf2,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,
    0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,
    0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc6,0x71,0xfc,0x7e,
    0xf9,0xfd,0xf3,0xfb,0xe7,0xf7,0xcf,0xef,0x9f,0xdf,0x3f,0xbf,0x7e,0x7e,0xfd,0xfc,0x11,0xfc,0x1c,0xc7,0xc7,0x71,0x71,0x1c,
    0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,
    0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,
    0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x3e,0x9f,0xf9,0x7c,0xe7,0xf3,0x9f,0xcf,0x7c,0x3e,0xf3,0xf9,
    0xcf,0xe7,0x3e,0x9f,0xfc,0x7c,0xc7,0x11,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,
    0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xcf,0x67,0x1c,0xc9,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,
    0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,
    0x71,0x1c,0xcf,0x9f,0x9e,0x3f,0x3c,0x7f,0x79,0xfe,0xf3,0xfc,0xe7,0xf9,0xcf,0xf3,0x9f,0xe7,0x3f,0xcf,0x04,0x9f,0xc7,0x71,
    0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,
    0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,
    0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xd7,0x67,0x5e,0x9f,0x79,0x7d,0xe7,0xf5,
    0x9f,0xd7,0x7d,0x5e,0xf5,0x79,0xd7,0xe7,0x5f,0x9f,0x71,0x04,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,
    0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,
    0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x5f,0x9f,0x71,0x44,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,
    0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xf7,0x67,0xef,0xcf,0xdf,0x9f,0xbe,0x3f,0x7c,0x7f,0xf9,0xfe,0xf3,0xfd,0xe7,0xfb,0xcf,0xf7,
    0xc1,0xef,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,
    0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,
    0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0x71,0x1c,0x1c,0xc7,0xc7,0x71,0xfe,0x19,0xff,0xf3,
    0xb0,0xf5,0x16,0xb6,0xd8,0xc2,0xc3,0x70,0x18,0x0e,0xc3,0x61,0x38,0x0c,0x87,0x61,0x30,0x0c,0x86,0xe1,0x30,0x1c,0x86,0xc3,
    0x70,0x18,0x0e,0xc3,0x61,0x18,0x0c,0xc3,0x61,0x38,0x0c,0x87,0xe1,0x30,0x1c,0x86,0xc3,0x30,0x18,0x86,0xc3,0x70,0x18,0x0e,
    0xc3,0x61,0x38,0x0c,0x87,0x61,0x30,0x0c,0x86,0xe1,0x71,0x38,0x3e,0xfe,0xef,0x3d,0xff,0xda,0x9a,0xd0,0xb6,0xfb,0xb2,0xdf,
    0x7e,0xdb,0x5a,0xce,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,
    0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,
    0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0xb3,0xc3,0x96,0x5e,0xf6,0xdb,0x6f,0x5b,0xcb,0xd9,0x30,0x4d,0xa6,0xe5,
    0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,
    0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,
    0xa6,0xe5,0x76,0x98,0xd2,0x6b,0x7e,0xdb,0x6d,0xcb,0x39,0xfb,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xf3,0x35,
    0x96,0xef,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,
    0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,0xd3,0xb4,0xcd,0x0e,0x5b,0x7a,
    0xd9,0x6f,0xbf,0x6d,0x2d,0x67,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,
    0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,
    0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xd9,0x61,0x4b,0xaf,0xfb,0x6d,0xb7,0x2d,0xe5,0xec,0x98,0xa6,
    0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xd3,0xec,
    0xcd,0x0e,0xec,0x30,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,
    0x69,0x39,0x1c,0xa6,0xd7,0xb4,0xb6,0xa5,0x96,0xfd,0xf6,0xdb,0xf6,0x5b,0x69,0xf9,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,
    0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,
    0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,0xd3,0xb4,0xcd,0x0e,
    0x5b,0x7a,0xd9,0x6f,0xbf,0x6d,0x2d,0x67,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,
    0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,
    0xa6,0x69,0x9a,0x1d,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x4b,0xaf,0xfb,0x6d,0xb7,0x2d,0xe5,0xec,
    0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,
    0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,
    0xe5,0x30,0x98,0xa6,0xd3,0x72,0x3b,0x4c,0xe9,0x35,0xbf,0x6d,0xb6,0x65,0x9c,0xfd,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,
    0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,
    0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,
    0x67,0x66,0x96,0x1e,0x7d,0xda,0xf6,0xdb,0x69,0xf9,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x5f,0x2d,0x00,0x00,0x4c,0x0f,
    0x6b,0x41,0x76,0x01,0x04,0x26,0xe9,0xff,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,
    0x69,0x39,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,
    0x3b,0x4c,0xc3,0x34,0xf3,0xb3,0xdb,0xe6,0xb7,0x9c,0x6e,0x39,0xdc,0x72,0x87,0xe1,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,
    0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,
    0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0xf4,0x9a,
    0xdf,0xb6,0xdb,0xb2,0xcb,0x7e,0xdf,0x7e,0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,
    0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x66,0x87,0x7d,0xbe,0xd3,0xf2,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,
    0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x4b,0xaf,0xfb,0x6d,0xb7,0x2d,
    0xe5,0xec,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,
    0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,0x69,0x39,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,
    0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x3b,0x4c,0xe9,0x35,0xbf,0x6d,0xb6,0x65,0x9c,0xfd,0xd3,0xb4,0x5a,0x0e,0x87,0x69,
    0x34,0x2d,0x96,0xc3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,
    0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x7d,0xbe,0xd3,0xf2,0x39,0x4c,0xa6,0x69,0xb4,0x1c,0x0e,0xd3,
    0x69,0x5a,0x66,0x87,0x2d,0xbd,0xec,0xb7,0xdf,0xb6,0x96,0xb3,0x61,0x9a,0x4d,0xcb,0xe5,0x30,0x98,0xa6,0xd3,0x72,0x39,0x4c,
    0xa6,0x69,0xb4,0x1c,0x0e,0xd3,0x69,0x5a,0x2d,0x87,0xc3,0x34,0x9a,0x96,0xcb,0x61,0x30,0x4d,0xa6,0xe5,0x72,0x98,0x4c,0xd3,
    0x69,0x39,0x1c,0xa6,0xd3,0xb4,0x5a,0x0e,0x87,0x69,0x34,0x2d,0x96,0xc3,0x61,0x9a,0xa6,0xd9,0xfb,0x1c
};

static void gen_ctr16(uint8_t *p, uint32_t lines)
{
    char t[24];
    for (uint32_t i = 0; i < lines; i++) { snprintf(t, sizeof t, "%016u\n", i); memcpy(p + 17 * (size_t)i, t, 17); }
}

/* a cabinet through two versions: both make it again, with the same record and content */
static int same_in_both(const uint8_t *cab, size_t n, const char *label, const vg_plugin *A, const vg_plugin *B, int *meth)
{
    const vg_plugin *keep = P;
    rt RA, RB; memset(&RA, 0, sizeof RA); memset(&RB, 0, sizeof RB);
    P = A; int ma = roundtrip(cab, n, label, 0, 16, &RA);
    P = B; int mb = roundtrip(cab, n, label, 0, 16, &RB);
    int same = ma && mb && RA.r.n == RB.r.n && memcmp(RA.r.p, RB.r.p, RA.r.n) == 0 && RA.c.n == RB.c.n && memcmp(RA.c.p, RB.c.p, RA.c.n) == 0;
    if (same && B->record_kept) { ptest_mem km; vg_reader kr = ptest_reader(&km, RB.r.p, RB.r.n); same = B->record_kept(&kr) == 0; }
    if (meth) memcpy(meth, RB.methods, sizeof RB.methods);
    fprintf(stderr, "  %s: record %zu, methods 0:%d 1:%d 2:%d 3:%d 4:%d 5:%d 6:%d 7:%d\n", label, RB.r.n, RB.methods[0], RB.methods[1], RB.methods[2], RB.methods[3], RB.methods[4], RB.methods[5], RB.methods[6], RB.methods[7]);
    if (!same) fprintf(stderr, "  %s: versions %u and %u differ (made %d %d)\n", label, A->version, B->version, ma, mb);
    rt_free(&RA); rt_free(&RB);
    P = keep;
    return same;
}

static void test_cab12(void)
{
    const vg_plugin *keep = P, *C11 = vg_plugin_find("CAB", 11), *C12 = vg_plugin_find("CAB", 12);
    CHECK(C11 && C12 && C12->version == 12 && C12->record_kept);
    if (!C11 || !C12) return;
    const uint32_t L = 2500, N = 17 * L;
    uint8_t *t = malloc(N);
    gen_ctr16(t, L);
    /* 1. the oracle's cabinet */
    {
        rt R; memset(&R, 0, sizeof R);
        P = C12;
        int made = roundtrip(WS2022_CTR16, sizeof WS2022_CTR16, "CAB 12: Windows Server 2022's cabinet.dll, sorted text", 0, 16, &R);
        CHECK(made);
        if (made) {
            CHECK(member_is(&R, "ctr16.txt", t, N));
            ptest_mem km; vg_reader kr = ptest_reader(&km, R.r.p, R.r.n);
            CHECK(C12->record_kept(&kr) == 0);
            CHECK(R.methods[5] == 1 && R.r.n < 200);
            fprintf(stderr, "  CAB 12 (cabinet.dll of 2025, sorted text): %zu bytes, record %zu\n", sizeof WS2022_CTR16, R.r.n);
            /* version 11's encoder stops at its bound: the record does not close there */
            char err[512] = "";
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, R.r.p, R.r.n);
            void *en = C11->encoder_open(&cr, &rr, err, sizeof err);
            int same = 0;
            if (en) {
                uint8_t *o2 = malloc(sizeof WS2022_CTR16);
                same = C11->encode(en, 0, o2, sizeof WS2022_CTR16, err, sizeof err) == VG_OK && memcmp(o2, WS2022_CTR16, sizeof WS2022_CTR16) == 0;
                free(o2);
                C11->encoder_close(en);
            }
            CHECK(!same);
        }
        rt_free(&R);
        P = C11;
        CHECK(decode_refused(WS2022_CTR16, sizeof WS2022_CTR16, "neither MAKECAB"));
        P = C12;
        CHECK(decode_refused(WS2022_CTR16, sizeof WS2022_CTR16 - 100, "cut short"));
    }
    /* 2. the family makes the oracle's payloads: the same folder by make_cab (the ITSS variant, no bound) */
    {
        tfolder fo[1] = { { T_LZX, 21, t, N, 0, 0, 0, 0 } };
        tfile fi[1] = { { "ctr16.txt", 0, 0, N, 0x20 } };
        topts o; memset(&o, 0, sizeof o); o.itss = 1;
        size_t n;
        uint8_t *cab = make_cab(fo, 1, fi, 1, &o, &n);
        /* the CFDATA blocks from the folder's coffCabStart on, both cabinets */
        uint32_t ca = r32(cab + 36), oa = r32(WS2022_CTR16 + 36);
        CHECK(n - ca == sizeof WS2022_CTR16 - oa && memcmp(cab + ca, WS2022_CTR16 + oa, n - ca) == 0);
        rt R; memset(&R, 0, sizeof R);
        P = C12; CHECK(roundtrip(cab, n, "CAB 12: the family's own cabinet of the sorted text", 0, 16, &R));
        rt_free(&R);
        free(cab);
    }
    /* 3. version 11's exact paths, each made again by version 12 with version 11's record byte for byte */
    {
        const uint32_t N2 = 150000, N4 = 90000, M = 6 * 32768 + 5000;
        uint8_t *code = malloc(N2), *text = malloc(N2), *mix = malloc(N4), *ms = malloc(M), *mix2 = malloc(M);
        /* main's data again (its generator's state as main begins): the ITSS compressor's choices differ from MAKECAB's
         * on it */
        const uint64_t rkeep = rng;
        rng = RNG_START;
        uint8_t *noise = malloc(100000);
        gen(text, N2, 0); gen(code, N2, 1); gen(noise, 100000, 2);
        for (uint32_t i = 0; i < N4; i += 1000) gen(mix + i, N4 - i < 1000 ? N4 - i : 1000, (int)(i / 1000) % 3);
        free(noise);
        rng = rkeep;
        gen(mix2, M, 3);
        int meth[9];
        size_t n;
        uint8_t *cab;
        /* MAKECAB 1.00's LZX over three folders (windows 16, 16, 21) and a stored one */
        {
            tfolder fo[4] = { { T_LZX, 16, code, N2, 0, 0, 0, 0 }, { T_LZX, 16, text, N2, 0, 0, 0, 0 }, { T_LZX, 21, mix, N4, 0, 0, 0, 0 }, { T_STORED, 0, mix, 1000, 0, 0, 0, 0 } };
            tfile fi[4] = { { "code.exe", 0, 0, N2, 0 }, { "text.txt", 1, 0, N2, 0 }, { "mix.bin", 2, 0, N4, 0 }, { "n", 3, 0, 1000, 0 } };
            topts o; memset(&o, 0, sizeof o);
            cab = make_cab(fo, 4, fi, 4, &o, &n);
            CHECK(same_in_both(cab, n, "CAB 12 = 11: MAKECAB's LZX", C11, C12, meth) && meth[2] == 3 && meth[0] == 1);
            free(cab);
            /* the ITSS compressor's (method 5; windows 17, 17, 21) */
            o.itss = 1;
            fo[0].wbits = fo[1].wbits = 17;
            cab = make_cab(fo, 4, fi, 4, &o, &n);
            CHECK(same_in_both(cab, n, "CAB 12 = 11: the ITSS compressor's LZX", C11, C12, meth) && meth[5] == 3);
            free(cab);
            /* MAKECAB's first folder, then a new ITSS compressor (method 7: a compressor started anew) */
            memset(&o, 0, sizeof o); o.itss_from = 1;
            fo[1].data = code; fo[0].data = text;
            cab = make_cab(fo, 3, fi, 3, &o, &n);
            CHECK(same_in_both(cab, n, "CAB 12 = 11: a compressor started anew", C11, C12, meth) && meth[7] >= 1 && meth[3] + meth[4] == 0);
            free(cab);
        }
        /* Microsoft's MSZIP with 0x03 past the blocks' ends, a zlib folder; and Microsoft's from the block before */
        {
            gen(ms, M, 0);
            put_traps(ms, M, 0x03);
            tfolder fo[2] = { { T_MSZIP_MS_PAST, 0x03 + 1, ms, M, 0, 0, 0, 0 }, { T_MSZIP_ZLIB, 6, mix2, M, 1, 0, 0, 0 } };
            tfile fi[2] = { { "dx/bda.ax", 0, 0, M, 0x20 }, { "dx/bda.inf", 1, 0, M, 0x20 } };
            topts o; memset(&o, 0, sizeof o);
            cab = make_cab(fo, 2, fi, 2, &o, &n);
            CHECK(same_in_both(cab, n, "CAB 12 = 11: Microsoft's MSZIP past the ends", C11, C12, meth) && meth[1] == 2);
            free(cab);
            tfolder f3[2] = { { T_MSZIP_MS, 0, mix2, M, 0, 0, 0, 0 }, { T_STORED, 0, ms, 40000, 0, 0, 0, 0 } };
            tfile i3[2] = { { "x.dll", 0, 0, M, 0 }, { "y.cat", 1, 0, 40000, 0 } };
            cab = make_cab(f3, 2, i3, 2, &o, &n);
            CHECK(same_in_both(cab, n, "CAB 12 = 11: Microsoft's MSZIP from the block before", C11, C12, meth));
            free(cab);
        }
        /* refused by both: a hand-made LZX folder (no compressor of ours makes it), and version 12 closes no fallback (a
         * version 8 record keeping its tokens) */
        {
            static const int ht[3] = { 1, 3, 1 };
            static const uint32_t hs[3] = { 40001, 24575, N2 - 40001 - 24575 };
            tfolder fo[1] = { { T_LZX_HAND, 15, code, N2, 0, ht, hs, 3 } };
            tfile fi[1] = { { "hand.bin", 0, 0, N2, 0 } };
            topts o; memset(&o, 0, sizeof o);
            cab = make_cab(fo, 1, fi, 1, &o, &n);
            P = C11; CHECK(decode_refused(cab, n, "neither MAKECAB"));
            P = C12; CHECK(decode_refused(cab, n, "neither MAKECAB"));
            rt R; memset(&R, 0, sizeof R);
            P = vg_plugin_find("CAB", 8);
            CHECK(roundtrip(cab, n, "CAB 8: hand-made LZX (its tokens kept)", 0, 8, &R) && R.methods[3] == 1);
            char err[512] = "";
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, R.r.p, R.r.n);
            void *en = C12->encoder_open(&cr, &rr, err, sizeof err);
            CHECK(en == NULL && strstr(err, "fallback"));
            if (en) C12->encoder_close(en);
            rt_free(&R);
            free(cab);
        }
        free(code); free(text); free(mix); free(ms); free(mix2);
    }
    free(t);
    P = keep;
}

/* CAB 13 (arc-misc5): version 12's exact paths, and DirectX 8.1's MSZIP: past a block's end its compressor compares 03 10
 * (dizip.h's DIZIP_PAST_HEAP, found on RollerCoaster Tycoon 2's dxnt.cab, block 541). The trap: each block ends with 6
 * bytes seen twice before, far followed by 03 10, near by 03 and another byte: with 0x03 past the end both reach 7 and the
 * near one is taken; reading 03 10 the far one reaches 8. Version 12 refuses the cabinet; version 13 makes it again with
 * units naming the reading 258 (record_kept 0), and not when a unit names the block before's bytes (257) instead. Version
 * 12's cabinets (Microsoft's MSZIP with 0x03, 0x00, the search at 3 bytes left, cabarc's two-block warm-up, the stale
 * window; the zlib family; MAKECAB's, the ITSS compressor's and a restarted compressor's LZX; cabinet.dll's sorted text at
 * the raised bound) are made again by version 13 with version 12's record byte for byte. */
static void put_heap_traps(uint8_t *d, uint32_t n)
{
    static const uint8_t T[6] = { 'Q', 'W', 'E', 'R', 'T', 'Y' };
    for (uint32_t s = 0; s + 32768 <= n; s += 32768) {
        if (d[s] == 0x03 || d[s] == 0x00) d[s] = 'a';
        memcpy(d + s + 1000, T, 6); d[s + 1006] = 0x03; d[s + 1007] = 0x10;    /* far: what DirectX 8.1's compressor reads */
        memcpy(d + s + 30000, T, 6); d[s + 30006] = 0x03; d[s + 30007] = 0x5A; /* near: 0x03 alone reaches as far */
        d[s + 32768 - 7] = (uint8_t)(0x80 + (s >> 15));
        memcpy(d + s + 32768 - 6, T, 6);
    }
}

static void test_cab13(void)
{
    const vg_plugin *keep = P, *C12 = vg_plugin_find("CAB", 12), *C13 = vg_plugin_find("CAB", 13);
    CHECK(C12 && C13 && C13->version == 13 && C13->record_kept && C13->abi == VG_PLUGIN_ABI);
    if (!C12 || !C13) return;
    const uint32_t M = 6 * 32768 + 5000;
    uint8_t *ms = malloc(M), *mix = malloc(M);
    gen(mix, M, 3);
    topts o; memset(&o, 0, sizeof o);
    int meth[9];
    size_t n;
    uint8_t *cab;
    /* 1. the heap reading */
    {
        gen(ms, M, 0);
        put_heap_traps(ms, M);
        /* the reading decides: 0x03 past the end and 03 10 make other blocks */
        dizip_params p3 = { 9, 15, 15, 0, 0, 1, 0, 0x03 + 1, 0 }, ph = { 9, 15, 15, 0, 0, 1, 0, DIZIP_PAST_HEAP, 0 };
        CHECK(dizip_makes(&ph));
        ptest_buf b3 = { 0 }, bh = { 0 };
        for (int w = 0; w < 2; w++) {
            msp_t mpp = { ms, 2 * 32768, 0 };
            dizip *de = dizip_new_hist(w ? &ph : &p3, 32768, 32768, NULL, msp_fn, &mpp);
            for (;;) { const uint8_t *q; size_t k; if (!de || dizip_more(de, &q, &k) <= 0) break; ptest_buf_write(w ? &bh : &b3, q, k); }
            dizip_free(de);
        }
        CHECK(b3.n && bh.n && (b3.n != bh.n || memcmp(b3.p, bh.p, b3.n) != 0));
        free(b3.p); free(bh.p);
        tfolder fo[2] = { { T_MSZIP_MS_PAST, DIZIP_PAST_HEAP, ms, M, 0, 0, 0, 0 }, { T_MSZIP_ZLIB, 6, mix, M, 1, 0, 0, 0 } };
        tfile fi[2] = { { "dx/dinput.dll", 0, 0, M, 0x20 }, { "dx/dinput.inf", 1, 0, M, 0x20 } };
        cab = make_cab(fo, 2, fi, 2, &o, &n);
        rt R; memset(&R, 0, sizeof R);
        P = C13;
        int made = roundtrip(cab, n, "CAB 13: DirectX 8.1's 03 10 past the ends", 0, 64, &R);
        CHECK(made);
        if (made) {
            CHECK(member_is(&R, "dx/dinput.dll", ms, M) && member_is(&R, "dx/dinput.inf", mix, M));
            ptest_mem km;
            vg_reader kr = ptest_reader(&km, R.r.p, R.r.n);
            CHECK(C13->record_kept(&kr) == 0);
            CHECK(R.r.n < 800);
            int heap = 0;
            size_t at = (size_t)-1;
            for (size_t i = 0; i + 3 < R.r.n; i++) if (R.r.p[i] == 8 && R.r.p[i + 1] == 2 && R.r.p[i + 2] == 0x82 && R.r.p[i + 3] == 0x02) { heap++; at = i; }
            CHECK(heap >= 6);
            fprintf(stderr, "  CAB 13 (03 10 past the ends): %zu bytes, record %zu, %d units reading 258\n", n, R.r.n, heap);
            if (at != (size_t)-1) {
                /* a unit naming the block before's bytes (257) instead: not made again */
                ptest_buf bad = { 0 };
                ptest_buf_write(&bad, R.r.p, R.r.n);
                bad.p[at + 2] = 0x81;
                char err[512] = "";
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, bad.p, bad.n);
                void *en = C13->encoder_open(&cr, &rr, err, sizeof err);
                int same = 0;
                if (en) {
                    uint8_t *o2 = malloc(n);
                    same = C13->encode(en, 0, o2, n, err, sizeof err) == VG_OK && memcmp(o2, cab, n) == 0;
                    free(o2);
                    C13->encoder_close(en);
                }
                CHECK(!same);
                /* a reading past the last one (259) does not read */
                bad.p[at + 2] = 0x83;
                vg_reader rr2 = ptest_reader(&rm, bad.p, bad.n);
                en = C13->encoder_open(&cr, &rr2, err, sizeof err);
                same = 0;
                if (en) {
                    uint8_t *o2 = malloc(n);
                    same = C13->encode(en, 0, o2, n, err, sizeof err) == VG_OK;
                    free(o2);
                    C13->encoder_close(en);
                }
                CHECK(!same);
                free(bad.p);
            }
        }
        rt_free(&R);
        P = C12;
        CHECK(decode_refused(cab, n, "Microsoft"));
        P = C13;
        CHECK(decode_refused(cab, n - 100, "cut short"));
        free(cab);
    }
    /* 2. version 12's MSZIP paths: 0x03, 0x00 and the search at 3 bytes left past the ends; the stale window from the
     * block before; cabarc's cabinet needing two blocks of warm-up */
    for (int pv = 0; pv < 3; pv++) {
        const uint32_t past = pv == 1 ? 0x00 + 1 : 0x03 + 1;
        gen(ms, M, 0);
        put_traps(ms, M, (uint8_t)(past - 1));
        if (pv == 2)
            for (uint32_t s = 0; s + 32768 <= M; s += 32768) {
                memcpy(ms + s + 32768 - 2000, "XYZ", 3);
                ms[s + 32768 - 4] = (uint8_t)(0xC0 + (s >> 15));
                memcpy(ms + s + 32768 - 3, "XYZ", 3);
            }
        tfolder fo[2] = { { T_MSZIP_MS_PAST, past, ms, M, pv == 2, 0, 0, 0 }, { T_MSZIP_ZLIB, 6, mix, M, 1, 0, 0, 0 } };
        tfile fi[2] = { { "dx/bda.ax", 0, 0, M, 0x20 }, { "dx/bda.inf", 1, 0, M, 0x20 } };
        cab = make_cab(fo, 2, fi, 2, &o, &n);
        CHECK(same_in_both(cab, n, pv == 2 ? "CAB 13 = 12: a search at 3 bytes left" : pv ? "CAB 13 = 12: 0x00 past the ends" : "CAB 13 = 12: 0x03 past the ends", C12, C13, meth) && meth[1] == 2);
        free(cab);
    }
    {
        tfolder f3[2] = { { T_MSZIP_MS, 0, mix, M, 0, 0, 0, 0 }, { T_STORED, 0, ms, 40000, 0, 0, 0, 0 } };
        tfile i3[2] = { { "x.dll", 0, 0, M, 0 }, { "y.cat", 1, 0, 40000, 0 } };
        cab = make_cab(f3, 2, i3, 2, &o, &n);
        CHECK(same_in_both(cab, n, "CAB 13 = 12: Microsoft's MSZIP from the block before", C12, C13, meth));
        free(cab);
        const uint32_t N = 200000;
        uint8_t *d = malloc(N);
        gen_w2(d, N);
        tfolder fw[1] = { { T_MSZIP_MS_PAST, 0, d, N, 0, 0, 0, 0 } };
        tfile iw[1] = { { "w2.bin", 0, 0, N, 0x20 } };
        cab = make_cab(fw, 1, iw, 1, &o, &n);
        CHECK(same_in_both(cab, n, "CAB 13 = 12: two blocks of warm-up", C12, C13, meth));
        free(cab); free(d);
    }
    /* 3. version 12's LZX paths: cabinet.dll's sorted text at the raised bound; MAKECAB's and the ITSS compressor's folders,
     * and a compressor started anew */
    CHECK(same_in_both(WS2022_CTR16, sizeof WS2022_CTR16, "CAB 13 = 12: cabinet.dll's sorted text", C12, C13, meth) && meth[5] == 1);
    {
        const uint32_t N2 = 150000;
        uint8_t *code = malloc(N2), *text = malloc(N2);
        gen(code, N2, 1); gen(text, N2, 0);
        tfolder fo[3] = { { T_LZX, 16, code, N2, 0, 0, 0, 0 }, { T_LZX, 21, text, N2, 0, 0, 0, 0 }, { T_STORED, 0, mix, 1000, 0, 0, 0, 0 } };
        tfile fi[3] = { { "code.exe", 0, 0, N2, 0 }, { "text.txt", 1, 0, N2, 0 }, { "n", 2, 0, 1000, 0 } };
        topts lo; memset(&lo, 0, sizeof lo);
        cab = make_cab(fo, 3, fi, 3, &lo, &n);
        CHECK(same_in_both(cab, n, "CAB 13 = 12: MAKECAB's LZX", C12, C13, meth) && meth[2] == 2 && meth[0] == 1);
        free(cab);
        lo.itss = 1; fo[0].wbits = 17;
        cab = make_cab(fo, 3, fi, 3, &lo, &n);
        CHECK(same_in_both(cab, n, "CAB 13 = 12: the ITSS compressor's LZX", C12, C13, meth) && meth[2] + meth[5] == 2);   /* (the ITSS
                                                                                     compressor's choices equal MAKECAB's on this data) */
        free(cab);
        memset(&lo, 0, sizeof lo); lo.itss_from = 1;
        cab = make_cab(fo, 2, fi, 2, &lo, &n);
        CHECK(same_in_both(cab, n, "CAB 13 = 12: a compressor started anew", C12, C13, meth) && meth[7] >= 1);
        free(cab);
        /* version 13 closes no fallback: a version 8 record keeping a hand-made LZX folder's tokens */
        static const int ht[3] = { 1, 3, 1 };
        static const uint32_t hs[3] = { 40001, 24575, N2 - 40001 - 24575 };
        tfolder fh[1] = { { T_LZX_HAND, 15, code, N2, 0, ht, hs, 3 } };
        tfile ih[1] = { { "hand.bin", 0, 0, N2, 0 } };
        memset(&lo, 0, sizeof lo);
        cab = make_cab(fh, 1, ih, 1, &lo, &n);
        P = C13; CHECK(decode_refused(cab, n, "neither MAKECAB"));
        rt R; memset(&R, 0, sizeof R);
        P = vg_plugin_find("CAB", 8);
        CHECK(roundtrip(cab, n, "CAB 8: hand-made LZX (its tokens kept)", 0, 8, &R) && R.methods[3] == 1);
        char err[512] = "";
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, R.r.p, R.r.n);
        void *en = C13->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(en == NULL && strstr(err, "fallback"));
        if (en) C13->encoder_close(en);
        rt_free(&R);
        free(cab); free(code); free(text);
    }
    free(ms); free(mix);
    P = keep;
}


/* CAB 14: Quantum folders made again by qtmenc.h (levels 1-3). The known answers are COMPRESS.EXE 2.50's (the Windows 98
 * Resource Kit's, from Microsoft's public FTP; run under Wine as a black box): `COMPRESS -zqN qka.bin` over qgen's 100,000
 * bytes (four frames, window 2^15) made these CFDATA payloads (their count, total size and FNV-1a 64 hash). */
static void qgen(uint8_t *p, size_t n)
{
    static const char *w[] = { "Quantum ", "cabinet ", "frame ", "window ", "Stafford ", "the ", "of ", "model ", "\r\n", "0x1F, ", "level ", "coder " };
    uint64_t s = 0x9E3779B97F4A7C15ull;
    size_t i = 0;
    while (i < n) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        uint32_t r = (uint32_t)(s >> 32), kind = (uint32_t)(i / 9000) % 4;
        if (kind == 0 || kind == 2) { const char *x = w[r % 12]; for (size_t k = 0; x[k] && i < n; k++) p[i++] = (uint8_t)x[k]; }
        else if (kind == 1) p[i++] = (uint8_t)(r % 7 ? (r >> 8) % 24 : r >> 16);
        else { if (i >= 600 && r % 5 == 0) { size_t l = 3 + (r >> 8) % 40, d = 1 + (r >> 16) % 500; for (size_t k = 0; k < l && i < n; k++, i++) p[i] = p[i - d]; } else p[i++] = (uint8_t)(r >> 24); }
    }
}

static void test_cab14(void)
{
    const vg_plugin *keep = P, *C13 = vg_plugin_find("CAB", 13), *C14 = vg_plugin_find("CAB", 14);
    CHECK(C13 && C14 && C14->version == 14 && C14->record_kept && C14->abi == VG_PLUGIN_ABI);
    if (!C13 || !C14) return;
    const uint32_t N = 100000;
    uint8_t *d = malloc(N), *pb = malloc(QTMENC_CAP);
    qgen(d, N);
    /* 1. the known answers: COMPRESS.EXE's payloads, frame for frame */
    static const struct { int level; uint32_t bytes; uint64_t fnv; } KA[3] = {
        { 1, 35116, 0x9eda52549078b11full }, { 2, 33116, 0x4b13480ec8084515ull }, { 3, 32652, 0x160500e03623485bull } };
    for (int t = 0; t < 3; t++) {
        qtmenc *e = qtmenc_new(15, KA[t].level);
        CHECK(e != NULL);
        uint64_t h = 0xcbf29ce484222325ull, tot = 0;
        int frames = 0;
        for (uint32_t s = 0; e && s < N; s += 32768) {
            uint32_t n = s + 32768 < N ? 32768 : N - s;
            size_t pn = qtmenc_frame(e, d + s, n, pb, QTMENC_CAP);
            CHECK(pn != (size_t)-1);
            if (pn == (size_t)-1) break;
            for (size_t k = 0; k < pn; k++) { h ^= pb[k]; h *= 0x100000001b3ull; }
            tot += pn; frames++;
        }
        qtmenc_free(e);
        CHECK(frames == 4 && tot == KA[t].bytes && h == KA[t].fnv);
        fprintf(stderr, "  CAB 14: COMPRESS.EXE -zq%d's payloads made again: %llu bytes, fnv %016llx (%s)\n", KA[t].level, (unsigned long long)tot, (unsigned long long)h, tot == KA[t].bytes && h == KA[t].fnv ? "the same" : "DIFFERENT");
    }
    CHECK(!qtmenc_level_known(0) && !qtmenc_level_known(4) && !qtmenc_level_known(7) && qtmenc_new(15, 7) == NULL && qtmenc_new(9, 1) == NULL && qtmenc_new(22, 1) == NULL);
    /* 2. cabinets of Quantum folders: each level, the windows the real ones use, a folder past its window (the frame
     * starts' hashes read the window a window back), beside a stored folder */
    {
        const uint32_t M = 3 * 32768 + 777;
        uint8_t *code = malloc(M), *text = malloc(M);
        gen(code, M, 1); gen(text, M, 0);
        tfolder fo[5] = { { T_QTM, 15, d, N, 1, 0, 0, 0 }, { T_STORED, 0, text, 5000, 0, 0, 0, 0 }, { T_QTM, 21, code, M, 2, 0, 0, 0 },
                          { T_QTM, 18, text, M, 3, 0, 0, 0 }, { T_QTM, 12, code, M, 1, 0, 0, 0 } };
        tfile fi[5] = { { "qka.bin", 0, 0, N, 0x20 }, { "readme.txt", 1, 0, 5000, 0x20 }, { "code.dll", 2, 0, M, 0x20 },
                        { "text.txt", 3, 0, M, 0x20 }, { "small.win", 4, 0, M, 0x20 } };
        topts o; memset(&o, 0, sizeof o);
        size_t n;
        uint8_t *cab = make_cab(fo, 5, fi, 5, &o, &n);
        rt R; memset(&R, 0, sizeof R);
        P = C14;
        int made = roundtrip(cab, n, "CAB 14: Quantum folders, levels 1-3, windows 12 to 21", 1, 32, &R);
        CHECK(made);
        if (made) {
            CHECK(R.methods[8] == 4 && R.methods[0] == 1);
            CHECK(member_is(&R, "qka.bin", d, N) && member_is(&R, "code.dll", code, M) && member_is(&R, "text.txt", text, M) && member_is(&R, "small.win", code, M));
            ptest_mem km; vg_reader kr = ptest_reader(&km, R.r.p, R.r.n);
            CHECK(C14->record_kept(&kr) == 0);
            CHECK(R.r.n < 400);
            CHECK(R.r.n >= 32 && memcmp(R.r.p + R.r.n - 8, "VGCABIX4", 8) == 0);
            fprintf(stderr, "  CAB 14 (Quantum folders): %zu bytes, record %zu\n", n, R.r.n);
            /* the level the record names: another known one does not make the folder; one no compressor knows does not open */
            for (size_t i = 0; i + 2 < R.r.n; i++)
                if (R.r.p[i] == 21 && R.r.p[i + 1] == 2) {
                    ptest_buf bad = { 0 }; ptest_buf_write(&bad, R.r.p, R.r.n);
                    char err[512] = "";
                    ptest_mem cm, rm;
                    vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n);
                    for (int lv = 1; lv <= 7; lv += 6) {
                        bad.p[i + 1] = (uint8_t)lv;
                        vg_reader rr = ptest_reader(&rm, bad.p, bad.n);
                        void *en = C14->encoder_open(&cr, &rr, err, sizeof err);
                        int same = 0;
                        if (en) { uint8_t *o2 = malloc(n); same = C14->encode(en, 0, o2, n, err, sizeof err) == VG_OK && memcmp(o2, cab, n) == 0; free(o2); C14->encoder_close(en); }
                        CHECK(!same);
                        if (lv == 7) CHECK(en == NULL);
                    }
                    free(bad.p);
                    break;
                }
            /* a version 13 build cannot open a CAB/14 record */
            ptest_mem cm2, rm2;
            vg_reader cr2 = ptest_reader(&cm2, R.c.p, R.c.n), rr2 = ptest_reader(&rm2, R.r.p, R.r.n);
            char err2[512] = "";
            void *e13 = C13->encoder_open(&cr2, &rr2, err2, sizeof err2);
            CHECK(e13 == NULL);
            if (e13) C13->encoder_close(e13);
        }
        rt_free(&R);
        P = C13; CHECK(decode_refused(cab, n, "Quantum"));
        P = C14; CHECK(decode_refused(cab, n - 50, "cut short"));
        free(cab);
        /* 3. refused: another encoder's Quantum folder, a level no compressor here knows, a header naming another level */
        tfolder fg[1] = { { T_QTM_GREEDY, 16, text, M, 1, 0, 0, 0 } };
        tfile ig[1] = { { "greedy.bin", 0, 0, M, 0x20 } };
        cab = make_cab(fg, 1, ig, 1, &o, &n);
        P = C14; CHECK(decode_refused(cab, n, "does not make it again"));
        free(cab);
        tfolder f7[1] = { { T_QTM, 21, text, M, 1 | 7 << 4, 0, 0, 0 } };
        cab = make_cab(f7, 1, ig, 1, &o, &n);
        P = C14; CHECK(decode_refused(cab, n, "level 7"));
        free(cab);
        tfolder f2[1] = { { T_QTM, 21, text, M, 1 | 2 << 4, 0, 0, 0 } };   /* (level 1's frames under a header naming level 2) */
        cab = make_cab(f2, 1, ig, 1, &o, &n);
        P = C14; CHECK(decode_refused(cab, n, "does not make it again"));
        free(cab);
        free(code); free(text);
    }
    /* 4. version 13's exact paths, every kind, give version 13's record byte for byte under version 14 */
    {
        const uint32_t M = 6 * 32768 + 5000;
        uint8_t *ms = malloc(M), *mix = malloc(M);
        gen(mix, M, 3); gen(ms, M, 0);
        int meth[9];
        size_t n;
        topts o; memset(&o, 0, sizeof o);
        put_heap_traps(ms, M);
        tfolder fo[2] = { { T_MSZIP_MS_PAST, DIZIP_PAST_HEAP, ms, M, 0, 0, 0, 0 }, { T_MSZIP_ZLIB, 6, mix, M, 1, 0, 0, 0 } };
        tfile fi[2] = { { "dx/dinput.dll", 0, 0, M, 0x20 }, { "dx/dinput.inf", 1, 0, M, 0x20 } };
        uint8_t *cab = make_cab(fo, 2, fi, 2, &o, &n);
        CHECK(same_in_both(cab, n, "CAB 14 = 13: DirectX 8.1's MSZIP and the zlib family", C13, C14, meth) && meth[1] == 2);
        free(cab);
        gen(ms, M, 0);
        put_traps(ms, M, 0x03);
        tfolder fp[2] = { { T_MSZIP_MS_PAST, 0x03 + 1, ms, M, 0, 0, 0, 0 }, { T_STORED, 0, mix, 40000, 0, 0, 0, 0 } };
        tfile ip[2] = { { "a.dll", 0, 0, M, 0 }, { "b.cat", 1, 0, 40000, 0 } };
        cab = make_cab(fp, 2, ip, 2, &o, &n);
        CHECK(same_in_both(cab, n, "CAB 14 = 13: Microsoft's MSZIP, 0x03 past the ends", C13, C14, meth) && meth[1] == 1 && meth[0] == 1);
        free(cab);
        CHECK(same_in_both(WS2022_CTR16, sizeof WS2022_CTR16, "CAB 14 = 13: cabinet.dll's sorted text (LZX, ITSS)", C13, C14, meth) && meth[5] == 1);
        const uint32_t N2 = 150000;
        uint8_t *code = malloc(N2), *text = malloc(N2);
        gen(code, N2, 1); gen(text, N2, 0);
        tfolder fl[3] = { { T_LZX, 16, code, N2, 0, 0, 0, 0 }, { T_LZX, 21, text, N2, 0, 0, 0, 0 }, { T_STORED, 0, mix, 1000, 0, 0, 0, 0 } };
        tfile il[3] = { { "code.exe", 0, 0, N2, 0 }, { "text.txt", 1, 0, N2, 0 }, { "n", 2, 0, 1000, 0 } };
        topts lo; memset(&lo, 0, sizeof lo);
        cab = make_cab(fl, 3, il, 3, &lo, &n);
        CHECK(same_in_both(cab, n, "CAB 14 = 13: MAKECAB's LZX", C13, C14, meth) && meth[2] == 2);
        free(cab);
        lo.itss_from = 1;
        cab = make_cab(fl, 2, il, 2, &lo, &n);
        CHECK(same_in_both(cab, n, "CAB 14 = 13: an LZX compressor started anew", C13, C14, meth) && meth[7] >= 1);
        free(cab);
        free(code); free(text); free(ms); free(mix);
    }
    /* 5. real Quantum cabinets of levels 1-3 when named (VGFS_QTM_CABS, files split by ':'): each made again whole. Only
     * they reach the frame edges a window of more than 2^15 has (the frame starts primed from the folder's first bytes,
     * the zeros past a frame's end): COMPRESS.EXE's window is one frame. */
    {
        const char *list = getenv("VGFS_QTM_CABS");
        char *ls = list && *list ? strdup(list) : NULL, *save = NULL;
        for (char *f = ls ? strtok_r(ls, ":", &save) : NULL; f; f = strtok_r(NULL, ":", &save)) {
            size_t n;
            unsigned char *cab = ptest_slurp(f, &n);
            CHECK(cab != NULL);
            if (!cab) continue;
            rt R; memset(&R, 0, sizeof R);
            P = C14;
            int made = roundtrip(cab, n, f, 0, 8, &R);
            CHECK(made && R.methods[8] >= 1);
            if (made) { ptest_mem km; vg_reader kr = ptest_reader(&km, R.r.p, R.r.n); CHECK(C14->record_kept(&kr) == 0); }
            fprintf(stderr, "  CAB 14 real: %s: %zu bytes, record %zu, %s\n", f, n, R.r.n, made ? "made again" : "NOT made again");
            rt_free(&R);
            free(cab);
        }
        free(ls);
    }
    free(d); free(pb);
    P = keep;
}

int main(void)
{
    const char *td = getenv("TMPDIR");
    snprintf(tmpdir, sizeof tmpdir, "%s/vgfs_ptest_cab_XXXXXX", td && *td ? td : "/tmp");
    if (!mkdtemp(tmpdir)) { perror("mkdtemp"); return 1; }
    have_cabextract = system("cabextract --version >/dev/null 2>&1") == 0;
    fprintf(stderr, "cabextract: %s\n", have_cabextract ? "found (files are compared with its)" : "not found (skipped)");
    const char *fz = getenv("CAB_FUZZ");
    int fuzz = fz ? atoi(fz) : 1500;

    CHECK(vg_plugin_find("CAB", 2) == P);
    CHECK(P->abi == VG_PLUGIN_ABI && P->decode && P->encoder_open);

    /* data */
    const uint32_t N1 = 70000, N2 = 150000, N3 = 100000, N4 = 90000;
    uint8_t *text = malloc(N2), *code = malloc(N2), *noise = malloc(N3), *mix = malloc(N4);
    gen(text, N2, 0); gen(code, N2, 1); gen(noise, N3, 2);
    for (uint32_t i = 0; i < N4; i += 1000) gen(mix + i, N4 - i < 1000 ? N4 - i : 1000, (int)(i / 1000) % 3);

    /* 1. stored folders, reserves everywhere, set names, names in 1252 and UTF-8, checksums computed, zero and wrong */
    {
        tfolder fo[2] = { { T_STORED, 0, text, N1, 0, 0, 0, 0 }, { T_STORED, 0, noise, 40000, 0, 0, 0, 0 } };
        tfile fi[5] = {
            { "dir\\a.txt", 0, 0, 1000, 0 }, { "dir\\sub\\b\xE9\x80.txt", 0, 1000, 60000, 0 }, { "c-\xC3\xA9t\xC3\xA9.bin", 1, 0, 40000, 0x80 },
            { "dir-x", 0, 61000, 9000, 0 }, { "empty", 1, 40000, 0, 0 } };
        topts o = { 7, 3, 5, 0, 1, 1, 1, 0, 1, NULL, 0, 0, 0 };
        size_t n;
        uint8_t *cab = make_cab(fo, 2, fi, 5, &o, &n);
        rt R;
        CHECK(roundtrip(cab, n, "stored+reserves", 0, 64, &R));
        CHECK(member_is(&R, "dir/a.txt", text, 1000));
        CHECK(member_is(&R, "dir/sub/b\xC3\xA9\xE2\x82\xAC.txt", text + 1000, 60000));   /* é and € from Windows-1252 */
        CHECK(member_is(&R, "c-\xC3\xA9t\xC3\xA9.bin", noise, 40000));
        CHECK(member_is(&R, "dir-x", text + 61000, 9000));
        CHECK(member_is(&R, "empty", NULL, 0));
        CHECK(lst_find(&R.L, "dir") && lst_find(&R.L, "dir")->kind == VG_DIR && lst_find(&R.L, "dir/sub") && R.L.n == 7);
        CHECK(R.L.n == 7 && !strcmp(R.L.m[0].path, "c-\xC3\xA9t\xC3\xA9.bin") && !strcmp(R.L.m[1].path, "dir") && !strcmp(R.L.m[2].path, "dir-x") && !strcmp(R.L.m[3].path, "dir/a.txt"));
        CHECK(R.methods[0] == 2 && R.methods[1] == 0);
        CHECK(R.record < 200);   /* stored: just the sizes and the odd checksums and reserves */
        CHECK(R.explicit == 2);  /* (block 1 of each folder: wrong on purpose; the rest computed or zero) */
        fprintf(stderr, "stored + reserves: %zu bytes, record %zu\n", n, R.record);
        rt_free(&R);
        /* the same with checksums that include the reserve, and all zero reserves */
        o.csum_with_reserve = 1; o.bad_csums = 0; o.zero_csums = 0;
        free(cab); cab = make_cab(fo, 2, fi, 5, &o, &n);
        CHECK(roundtrip(cab, n, "checksums with reserve", 0, 16, &R));
        CHECK(R.explicit == 0);
        rt_free(&R);
        o.csum_with_reserve = 0; o.nonzero_reserve = 0;
        free(cab); cab = make_cab(fo, 2, fi, 5, &o, &n);
        CHECK(roundtrip(cab, n, "plain checksums", have_cabextract, 16, &R));
        CHECK(R.record < 64 && R.explicit == 0);
        rt_free(&R);
        if (fuzz) fuzz_cab(cab, n, fuzz, "stored");
        free(cab);
    }

    /* 2. MSZIP folders: fixed codes, stored blocks, padding bits that are not zero, a byte after the stream */
    {
        tfolder fo[2] = { { T_MSZIP, 0, text, N2, 0x00, 0, 0, 0 }, { T_MSZIP, 0, mix, N4, 0x1 | 0x2 << 4 | 0x7 << 8 | 0x4 << 12, 0, 0, 0 } };
        tfile fi[2] = { { "text.txt", 0, 0, N2, 0 }, { "mix.bin", 1, 0, N4, 0 } };
        topts o = { 0 };
        size_t n;
        uint8_t *cab = make_cab(fo, 2, fi, 2, &o, &n);
        rt R;
        CHECK(roundtrip(cab, n, "MSZIP", have_cabextract, 64, &R));
        CHECK(member_is(&R, "text.txt", text, N2) && member_is(&R, "mix.bin", mix, N4));
        CHECK(R.methods[1] == 2 && R.explicit == 0);
        fprintf(stderr, "MSZIP: %zu bytes, record %zu\n", n, R.record);
        rt_free(&R);
        if (fuzz) fuzz_cab(cab, n, fuzz, "MSZIP");
        free(cab);
    }

    /* 2b. MSZIP made by zlib: the folder's previous 32 KiB as each block's dictionary (levels 6 and 9), no dictionary
     *     (level 6, as Wine's cabinet.dll makes it), and a folder whose third block is hand-made among zlib's (it stays
     *     tokens; the block after it is zlib's again, its dictionary the real bytes before it) */
    {
        tfolder fo[4] = { { T_MSZIP_ZLIB, 6, text, N2, 1, 0, 0, 0 }, { T_MSZIP_ZLIB, 9, code, N2, 1, 0, 0, 0 },
                          { T_MSZIP_ZLIB, 6, mix, N4, 0, 0, 0, 0 }, { T_MSZIP_ZLIB, 6, text, N2, 3, 0, 0, 0 } };
        tfile fi[4] = { { "text.txt", 0, 0, N2, 0 }, { "code.exe", 1, 0, N2, 0 }, { "mix.bin", 2, 0, N4, 0 }, { "again.txt", 3, 0, N2, 0 } };
        topts o = { 0 };
        size_t n;
        uint8_t *cab = make_cab(fo, 4, fi, 4, &o, &n);
        rt R;
        CHECK(roundtrip(cab, n, "MSZIP by zlib", have_cabextract, 64, &R));
        CHECK(member_is(&R, "text.txt", text, N2) && member_is(&R, "code.exe", code, N2) && member_is(&R, "mix.bin", mix, N4) &&
              member_is(&R, "again.txt", text, N2));
        CHECK(R.methods[1] == 4 && R.mblocks == 18 && R.mfamily == 17);
        fprintf(stderr, "MSZIP by zlib: %zu bytes, record %zu (%d of %d blocks the zlib family's)\n", n, R.record, R.mfamily, R.mblocks);
        /* a family unit's level changed, its known-answer check left: refused when the encoder opens */
        {
            uint8_t *y = malloc(R.r.n);
            memcpy(y, R.r.p, R.r.n);
            y[msz_family_at + 1] = (uint8_t)(y[msz_family_at + 1] == 6 ? 5 : 6);
            ptest_mem mc, mr;
            vg_reader rc = ptest_reader(&mc, R.c.p, R.c.n), rr = ptest_reader(&mr, y, R.r.n);
            char err[512] = "";
            void *E = P->encoder_open(&rc, &rr, err, sizeof err);
            CHECK(!E && strstr(err, "known-answer") && strstr(err, zlibVersion()));
            if (E) P->encoder_close(E);
            free(y);
        }
        rt_free(&R);
        if (fuzz) fuzz_cab(cab, n, fuzz / 3, "MSZIP by zlib");
        free(cab);
    }

    /* 3. LZX as MAKECAB 1.00 makes it: three folders through one compressor (windows 16, 16, 21), E8 translation */
    {
        tfolder fo[4] = { { T_LZX, 16, code, N2, 0, 0, 0, 0 }, { T_LZX, 16, text, N1, 0, 0, 0, 0 }, { T_LZX, 21, mix, N4, 0, 0, 0, 0 }, { T_STORED, 0, noise, 1000, 0, 0, 0, 0 } };
        tfile fi[4] = { { "code.exe", 0, 0, N2, 0 }, { "text.txt", 1, 0, N1, 0 }, { "mix.bin", 2, 0, N4, 0 }, { "n", 3, 0, 1000, 0 } };
        topts o = { 0 };
        size_t n;
        uint8_t *cab = make_cab(fo, 4, fi, 4, &o, &n);
        rt R;
        CHECK(roundtrip(cab, n, "LZX MAKECAB", have_cabextract, 48, &R));
        CHECK(member_is(&R, "code.exe", code, N2) && member_is(&R, "text.txt", text, N1) && member_is(&R, "mix.bin", mix, N4));
        CHECK(R.methods[2] == 3 && R.methods[3] == 0);   /* every LZX folder made again ... */
        CHECK(R.record < 200 && R.explicit == 0);         /* ... so the record is little more than the block sizes */
        fprintf(stderr, "LZX as MAKECAB makes it: %zu bytes, record %zu (folders made again: %d)\n", n, R.record, R.methods[2]);
        rt_free(&R);
        if (fuzz) fuzz_cab(cab, n, fuzz / 3, "LZX MAKECAB");
        free(cab);
    }

    /* 4. LZX coded by MAKECAB's compressor but not as MAKECAB wrote it (two bytes after each folder's last frame): the
     *    token record of MAKECAB's verbatim, aligned and uncompressed blocks */
    {
        tfolder fo[2] = { { T_LZX, 17, code, N2, 0, 0, 0, 0 }, { T_LZX, 17, mix, N4, 0, 0, 0, 0 } };
        tfile fi[2] = { { "code.exe", 0, 0, N2, 0 }, { "mix.bin", 1, 0, N4, 0 } };
        topts o = { 0 }; o.tail_word = 1;
        size_t n;
        uint8_t *cab = make_cab(fo, 2, fi, 2, &o, &n);
        rt R;
        CHECK(roundtrip(cab, n, "LZX tokens (MAKECAB-coded)", have_cabextract, 48, &R));
        CHECK(member_is(&R, "code.exe", code, N2) && member_is(&R, "mix.bin", mix, N4));
        CHECK(R.methods[3] == 2 && R.methods[2] == 0);
        fprintf(stderr, "LZX tokens of MAKECAB's blocks: %zu bytes, record %zu\n", n, R.record);
        rt_free(&R);
        if (fuzz) fuzz_cab(cab, n, fuzz / 3, "LZX tokens");
        free(cab);
    }

    /* 4b. version 3: the same kind of folders (coded by MAKECAB's compressor, not as MAKECAB wrote them); a folder whose
     *     tokens would cost more than its payloads keeps the payloads (method 4): the record never more than the
     *     payloads (and the index); version 2 keeps tokens; each reads the other's record or refuses it, never wrong */
    {
        tfolder fo[3] = { { T_LZX, 17, code, N2, 0, 0, 0, 0 }, { T_LZX, 21, text, N2, 0, 0, 0, 0 }, { T_LZX, 15, noise, N3, 0, 0, 0, 0 } };
        tfile fi[3] = { { "code.exe", 0, 0, N2, 0 }, { "text.txt", 1, 0, N2, 0 }, { "noise.bin", 2, 0, N3, 0 } };
        topts o = { 0 }; o.tail_word = 1;
        size_t n;
        uint8_t *cab = make_cab(fo, 3, fi, 3, &o, &n);
        rt R2, R3;
        const vg_plugin *P2 = P;
        CHECK(roundtrip(cab, n, "LZX tokens, version 2", 0, 16, &R2));
        P = &vg_plugin_cab3;
        CHECK(roundtrip(cab, n, "LZX tokens or payloads, version 3", have_cabextract, 48, &R3));
        CHECK(member_is(&R3, "code.exe", code, N2) && member_is(&R3, "text.txt", text, N2) && member_is(&R3, "noise.bin", noise, N3));
        CHECK(R2.methods[3] == 3 && R2.methods[4] == 0);
        CHECK(R3.methods[3] + R3.methods[4] == 3 && R3.methods[4] >= 1);
        CHECK(R3.record < R2.record && R3.record <= n);
        fprintf(stderr, "LZX version 3: %zu bytes, record %zu (version 2: %zu); folders: %d tokens, %d payloads kept\n", n, R3.record, R2.record, R3.methods[3], R3.methods[4]);
        /* a record whose kept payloads run past its index (100 bytes cut before it, the footer moved to match): refused
         * when it is opened, not when a block is read */
        {
            ptest_buf rr2 = { 0 };
            size_t ixat = (size_t)r32(R3.r.p + R3.r.n - 24), ixn = R3.r.n - 24 - ixat;
            ptest_buf_write(&rr2, R3.r.p, ixat - 100);
            ptest_buf_write(&rr2, R3.r.p + ixat, ixn + 24);
            w32(rr2.p + rr2.n - 24, (uint32_t)(ixat - 100));
            ptest_mem mc, mr;
            vg_reader rc = ptest_reader(&mc, R3.c.p, R3.c.n), rrd = ptest_reader(&mr, rr2.p, rr2.n);
            char e2[512];
            void *E = P->encoder_open(&rc, &rrd, e2, sizeof e2);
            CHECK(E == NULL);
            if (E) P->encoder_close(E);
            free(rr2.p);
        }
        /* version 2's encoder reads version 3's record (method 4) as version 3's does */
        P = P2;
        CHECK(encode_all(&R3.c, &R3.r, cab, n, 1));
        P = &vg_plugin_cab3;
        if (fuzz) fuzz_cab(cab, n, fuzz / 5, "LZX version 3");
        P = P2;
        rt_free(&R2); rt_free(&R3);
        free(cab);
    }

    /* 4c. version 4: LZX folders made by the ITSS compressor (cabinet.dll's: PhysX's installers), two windows; version
     *     2 keeps their tokens, version 4 makes them again (method 5); a cabinet of MAKECAB's still method 2 */
    {
        tfolder fo[3] = { { T_LZX, 17, code, N2, 0, 0, 0, 0 }, { T_LZX, 17, text, N2, 0, 0, 0, 0 }, { T_LZX, 21, mix, N4, 0, 0, 0, 0 } };
        tfile fi[3] = { { "code.exe", 0, 0, N2, 0 }, { "text.txt", 1, 0, N2, 0 }, { "mix.bin", 2, 0, N4, 0 } };
        topts o = { 0 }; o.itss = 1;
        size_t n;
        uint8_t *cab = make_cab(fo, 3, fi, 3, &o, &n);
        rt R2, R4;
        const vg_plugin *P2 = P;
        CHECK(roundtrip(cab, n, "LZX by ITSS, version 2", 0, 16, &R2));
        CHECK(R2.methods[2] == 0 && R2.methods[5] == 0);
        P = &vg_plugin_cab4;
        CHECK(roundtrip(cab, n, "LZX by ITSS, version 4", have_cabextract, 48, &R4));
        CHECK(member_is(&R4, "code.exe", code, N2) && member_is(&R4, "text.txt", text, N2) && member_is(&R4, "mix.bin", mix, N4));
        CHECK(R4.methods[5] == 3 && R4.methods[2] == 0 && R4.record < 400);
        fprintf(stderr, "LZX by ITSS: %zu bytes, record %zu (version 4), %zu (version 2)\n", n, R4.record, R2.record);
        if (fuzz) fuzz_cab(cab, n, fuzz / 5, "LZX ITSS version 4");
        rt_free(&R2); rt_free(&R4);
        free(cab);
        /* MAKECAB's folders under version 4: method 2 as before */
        topts o2 = { 0 };
        cab = make_cab(fo, 3, fi, 3, &o2, &n);
        CHECK(roundtrip(cab, n, "LZX by MAKECAB, version 4", 0, 16, &R4));
        CHECK(R4.methods[2] == 3 && R4.methods[5] == 0);
        rt_free(&R4);
        free(cab);
        /* MAKECAB's first folder, then folders by a new ITSS compressor: one cabinet's reproduced folders are one
         * compressor's, so its later folders keep their tokens (a record mixing methods 2 and 5 is refused) */
        topts o3 = { 0 }; o3.itss_from = 1;
        cab = make_cab(fo, 3, fi, 3, &o3, &n);
        CHECK(roundtrip(cab, n, "LZX by MAKECAB then ITSS, version 4", 0, 16, &R4));
        CHECK(R4.methods[2] == 1 && R4.methods[5] == 0 && R4.methods[3] + R4.methods[4] == 2);
        fprintf(stderr, "MAKECAB then ITSS: methods %d %d %d %d %d %d\n", R4.methods[0], R4.methods[1], R4.methods[2], R4.methods[3], R4.methods[4], R4.methods[5]);
        const size_t rec4 = R4.record;
        rt_free(&R4);
        /* version 8: a later folder's compressor started anew (method 7, here the third's: the second is made by the
         * MAKECAB compressor carried on as well): every folder made again; version 7 refuses the record; random reads
         * start the chain at the new one */
        const vg_plugin *Pv = P;
        P = vg_plugin_find("CAB", 8);
        CHECK(roundtrip(cab, n, "LZX by MAKECAB then ITSS, version 8", have_cabextract, 48, &R4));
        CHECK(R4.methods[2] >= 1 && R4.methods[7] >= 1 && R4.methods[2] + R4.methods[5] + R4.methods[7] == 3 && R4.methods[3] + R4.methods[4] == 0);
        CHECK(R4.record < 400 && R4.record < rec4);
        CHECK(member_is(&R4, "code.exe", code, N2) && member_is(&R4, "text.txt", text, N2) && member_is(&R4, "mix.bin", mix, N4));
        fprintf(stderr, "MAKECAB then ITSS, version 8: record %zu (version 4: %zu), methods %d %d %d %d %d %d %d %d\n", R4.record, rec4, R4.methods[0], R4.methods[1], R4.methods[2], R4.methods[3], R4.methods[4], R4.methods[5], R4.methods[6], R4.methods[7]);
        {
            ptest_mem mc, mr;
            vg_reader rc = ptest_reader(&mc, R4.c.p, R4.c.n), rr = ptest_reader(&mr, R4.r.p, R4.r.n);
            char e7[512];
            const vg_plugin *Q7 = vg_plugin_find("CAB", 7);
            void *E7 = Q7->encoder_open(&rc, &rr, e7, sizeof e7);
            CHECK(E7 == NULL);
            if (E7) Q7->encoder_close(E7);
        }
        if (fuzz) fuzz_cab(cab, n, fuzz / 5, "LZX MAKECAB then ITSS version 8");
        rt_free(&R4);
        /* and a folder only a NEW ITSS compressor makes (code: ITSS's choices differ from MAKECAB's there), after text by
         * MAKECAB's: method 7 of the ITSS variant; the folder after it carried on */
        {
            tfolder fo8[3] = { { T_LZX, 17, text, N2, 0, 0, 0, 0 }, { T_LZX, 17, code, N2, 0, 0, 0, 0 }, { T_LZX, 21, mix, N4, 0, 0, 0, 0 } };
            tfile fi8[3] = { { "text.txt", 0, 0, N2, 0 }, { "code.exe", 1, 0, N2, 0 }, { "mix.bin", 2, 0, N4, 0 } };
            size_t n8;
            uint8_t *c8 = make_cab(fo8, 3, fi8, 3, &o3, &n8);
            CHECK(roundtrip(c8, n8, "LZX: a folder only a new ITSS compressor makes, version 8", 0, 48, &R4));
            CHECK(R4.methods[7] == 1 && rec_fresh_itss == 1 && R4.methods[2] == 1 && R4.methods[3] + R4.methods[4] == 0 && R4.record < 400);
            CHECK(member_is(&R4, "code.exe", code, N2) && member_is(&R4, "mix.bin", mix, N4));
            fprintf(stderr, "a folder only a new ITSS compressor makes, version 8: record %zu, methods 2:%d 5:%d 7:%d\n", R4.record, R4.methods[2], R4.methods[5], R4.methods[7]);
            rt_free(&R4);
            free(c8);
        }
        P = Pv;
        free(cab);
        P = P2;
    }

    /* 5. hand-made LZX: verbatim literal blocks and odd uncompressed blocks, blocks and raw runs across frame ends */
    {
        static const int ht[6] = { 1, 3, 1, 3, 3, 1 };
        static const uint32_t hs[6] = { 40001, 24575, 999, 32769, 7, 60000 };   /* 158351 > N2: the last is cut at the end */
        uint32_t hn = 40001 + 24575 + 999 + 32769 + 7;
        uint32_t hs2[6]; memcpy(hs2, hs, sizeof hs); hs2[5] = N2 - hn;
        tfolder fo[1] = { { T_LZX_HAND, 15, code, N2, 0, ht, hs2, 6 } };
        tfile fi[1] = { { "hand.bin", 0, 0, N2, 0 } };
        topts o = { 0 };
        size_t n;
        uint8_t *cab = make_cab(fo, 1, fi, 1, &o, &n);
        rt R;
        CHECK(roundtrip(cab, n, "LZX hand-made", have_cabextract, 48, &R));
        CHECK(member_is(&R, "hand.bin", code, N2));
        CHECK(R.methods[3] == 1);
        fprintf(stderr, "LZX hand-made (uncompressed blocks across frames): %zu bytes, record %zu\n", n, R.record);
        rt_free(&R);
        if (fuzz) fuzz_cab(cab, n, fuzz / 3, "LZX hand-made");
        /* a tree that does not decode: the first block's pretree over-subscribed */
        {
            uint8_t *x = malloc(n); memcpy(x, cab, n);
            size_t at = r32(x + 36) + 8;            /* the first CFDATA's payload */
            x[at] = 0x11; x[at + 1] = 0x11;         /* (E8 bit, block type and size, then pretree lengths of 1: over-subscribed) */
            x[at + 4] = 0x11; x[at + 5] = 0x11; x[at + 6] = 0x11; x[at + 7] = 0x11;
            CHECK(decode_refused(x, n, NULL));
            free(x);
        }
        free(cab);
    }

    /* 6. hostile headers */
    {
        uint8_t h[64] = { 'M', 'S', 'C', 'F' };
        w32(h + 8, 64); w32(h + 16, 44); h[24] = 3; h[25] = 1; w16(h + 26, 65535); w16(h + 28, 65535);
        CHECK(decode_refused(h, 64, "folder table"));
        lst L = { 0 }; char err[256];
        ptest_mem m; vg_reader rd = ptest_reader(&m, h, 64);
        CHECK(P->list(&rd, on_member, &L, err, sizeof err) == VG_ERR); lst_free(&L);
        CHECK(P->recognise(&rd) == 1);
        uint8_t t[8] = { 'M', 'S', 'C', 'F' };
        ptest_mem m2; vg_reader r2 = ptest_reader(&m2, t, 8);
        CHECK(P->recognise(&r2) == 0);
        CHECK(decode_refused(t, 8, "too small"));
        /* a folder whose block runs past the end, one whose data overruns, Quantum, a continued file */
        tfolder fo[1] = { { T_STORED, 0, text, 5000, 0, 0, 0, 0 } };
        tfile fi[1] = { { "a", 0, 0, 5000, 0 } };
        topts o = { 0 };
        size_t n;
        uint8_t *cab = make_cab(fo, 1, fi, 1, &o, &n), *x = malloc(n);
        size_t ft = 36;
        memcpy(x, cab, n); w32(x + ft, (uint32_t)n - 4);                 CHECK(decode_refused(x, n, "past the end"));
        memcpy(x, cab, n); w16(x + r32(x + ft) + 4, 6000);               CHECK(decode_refused(x, n, "past the end"));
        memcpy(x, cab, n); w16(x + ft + 6, 2);                           CHECK(decode_refused(x, n, "Quantum"));
        memcpy(x, cab, n); w16(x + 44 + 8, 0xFFFD);                      CHECK(decode_refused(x, n, "continued"));
        memcpy(x, cab, n); w16(x + r32(x + ft) + 6, 0);                  CHECK(decode_refused(x, n, "continued"));
        memcpy(x, cab, n); w16(x + ft + 6, 3 | 22 << 8);                 CHECK(decode_refused(x, n, "window"));
        memcpy(x, cab, n); w32(x + 44 + 4, 4000);                        CHECK(decode_refused(x, n, "past its folder"));
        memcpy(x, cab, n); w32(x + ft, 10);                              CHECK(decode_refused(x, n, NULL));
        /* two folders over one run */
        tfolder fo2[2] = { { T_STORED, 0, text, 5000, 0, 0, 0, 0 }, { T_STORED, 0, text, 5000, 0, 0, 0, 0 } };
        tfile fi2[2] = { { "a", 0, 0, 10, 0 }, { "b", 1, 0, 10, 0 } };
        size_t n2; uint8_t *c2 = make_cab(fo2, 2, fi2, 2, &o, &n2);
        w32(c2 + 36 + 8, r32(c2 + 36));
        CHECK(decode_refused(c2, n2, "overlap"));
        free(c2);
        /* two files of one name; a file that is also a folder; a ".." part */
        tfile fi3[2] = { { "a\\b", 0, 0, 10, 0 }, { "a\\b", 0, 10, 10, 0 } };
        c2 = make_cab(fo, 1, fi3, 2, &o, &n2);
        { ptest_mem mm; vg_reader rr = ptest_reader(&mm, c2, n2); lst L3 = { 0 }; CHECK(P->list(&rr, on_member, &L3, err, sizeof err) == VG_ERR && strstr(err, "two files")); lst_free(&L3); }
        free(c2);
        tfile fi4[2] = { { "a", 0, 0, 10, 0 }, { "a\\b", 0, 10, 10, 0 } };
        c2 = make_cab(fo, 1, fi4, 2, &o, &n2);
        { ptest_mem mm; vg_reader rr = ptest_reader(&mm, c2, n2); lst L3 = { 0 }; CHECK(P->list(&rr, on_member, &L3, err, sizeof err) == VG_ERR && strstr(err, "both a file and a folder")); lst_free(&L3); }
        free(c2);
        tfile fi5[1] = { { "a\\..\\b", 0, 0, 10, 0 } };
        c2 = make_cab(fo, 1, fi5, 1, &o, &n2);
        { ptest_mem mm; vg_reader rr = ptest_reader(&mm, c2, n2); lst L3 = { 0 }; CHECK(P->list(&rr, on_member, &L3, err, sizeof err) == VG_ERR && strstr(err, "\"..\"")); lst_free(&L3); }
        free(c2);
        free(cab); free(x);
    }

    /* 7. a decompression bomb: 60000 LZX blocks of 2 bytes each claiming 32 KiB */
    {
        size_t nb = 60000, n = 36 + 8 + 16 + 2 + nb * 10;
        uint8_t *x = calloc(1, n);
        memcpy(x, "MSCF", 4); w32(x + 8, (uint32_t)n); w32(x + 16, 44); x[24] = 3; x[25] = 1; w16(x + 26, 1); w16(x + 28, 1);
        w32(x + 36, 62); w16(x + 40, (unsigned)nb); w16(x + 42, 3 | 21 << 8);
        w32(x + 44, 1u << 30); w32(x + 48, 0); w16(x + 52, 0); x[60] = 'b';
        for (size_t k = 0; k < nb; k++) { w16(x + 62 + k * 10 + 4, 2); w16(x + 62 + k * 10 + 6, 32768); }
        CHECK(decode_refused(x, n, "bomb"));
        free(x);
    }

    /* 8. the real ones */
    {   /* the real cabinets by version 3 when asked (CAB_VERSION=3) */
        const char *v = getenv("CAB_VERSION");
        if (v && atoi(v) == 3) P = &vg_plugin_cab3;
        if (v && atoi(v) == 4) P = &vg_plugin_cab4;
        if (v && atoi(v) >= 5) P = vg_plugin_find("CAB", (uint32_t)atoi(v));
    }
    real_cabinets(fuzz / 5);

    free(text); free(code); free(noise); free(mix);
    char cmd[4200]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", tmpdir);
    if (system(cmd)) {}
    test_set();
    test_set8();
    test_cab10();
    test_cab11();
    test_cab11_warm();
    test_cab12();
    test_cab13();
    test_cab14();
    {
        uint8_t *t = malloc(4000); gen(t, 4000, 0);
        test_lead(t, 4000);
        free(t);
    }
    return PTEST_DONE();
}
