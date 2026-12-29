/* sevenzip.c - the SEVENZIP format plugin, versions 1 to 6 (vgplugin.h; versions 3 to 6 below, by each plugin table): 7-Zip archives (.7z), their folders LZMA, LZMA2 or
 * stored, made again by the LZMA family (lzmaenc.h: the LZMA SDK 9.20 encoder that 7-Zip 9.20 and later links).
 *
 * THE FORMAT (7zFormat.txt). A 32-byte signature header ("7z\xBC\xAF\x27\x1C", the version, a CRC, where the next header
 * is from byte 32, its size and CRC), the PACKED STREAMS from byte 32 + packPos, back to back, and the NEXT HEADER: the
 * header itself (kHeader) or, mostly, an encoded header (kEncodedHeader: the streams of one folder whose output is the
 * header). The header's streams info gives the pack streams' sizes, the FOLDERS (each a graph of coders: this version
 * reads folders of one coder: Copy, LZMA or LZMA2) with their output sizes, and per folder the files' sizes inside its
 * output; its files info gives every file's name (UTF-16LE) and which files have no stream (empty files, folders).
 *
 * MEMBERS: every file with a stream, by its name, a range of its folder's output; every file without one, an empty
 * file (a folder of the archive is implied by its files' paths). CONTENT: every folder's output, in folder order.
 *
 * RECORD (segrec.h, magic "VGSEVZ01"): the signature header (raw); per folder its pack stream: stored (Copy), coded
 * (an LZMA2 or LZMA stream the LZMA family makes again from the folder's output at one of 7-Zip's SETTINGS: the
 * segment's arg names it, its record bytes are the coder's properties) or kept (no setting makes it: its bytes in the
 * record, its output in the content: the per-folder fallback); anything between and after the pack streams (the next
 * header) raw.
 *
 * VERSION 2 lists and decodes as version 1, and also takes a folder of TWO coders: a branch converter (BCJ, bcj.h: x86
 * 03030103, PowerPC 03030205, IA-64 03030401, ARM 03030501, ARM-Thumb 03030701, SPARC 03030805, ARM64 0A; no
 * properties) whose input is bound to an LZMA or LZMA2 coder's output, one packed stream (what 7-Zip writes for
 * executables, -mf=BCJ). Its output (the content) is after the converter is undone; it is made again by converting it
 * and then encoding it as version 1 does. Version 2 also tells folders from empty files: an entry with no stream is a
 * folder unless kEmptyFile marks it an empty file (7-Zip's rule), and a folder is implied by its files' paths and not
 * listed (version 1 lists it as an empty file, which its own folder then renames "~2"). Its record ("VGSEVZ02") has two more coded kinds, LZMA2 and LZMA after a
 * filter, whose record bytes are the properties and then the filter's kind; a version 2 record without such a folder
 * differs from version 1's only in its magic.
 *
 * Refused: a folder of another coder or of more than one, an encoded header that does not decode, more than one pack
 * stream to a folder, pack streams not in folder order, a folder larger than SR_MAX_SEG, sizes past the archive.
 * Bounds: a header of at most 64 MiB, at most VG_MAX_MEMBERS files and 2^20 folders; every count read is checked
 * against what is left of the header before it is used.
 */
#include "bcj.h"
#include "bcj2.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "rar3ppm.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SZ_HEADER_MAX (64u << 20)
#define SZ_MAX_FOLDERS (1u << 20)
enum { K_LZMA2 = SR_CODED, K_LZMA = SR_CODED + 1, K_LZMA2_F = SR_CODED + 2, K_LZMA_F = SR_CODED + 3,   /* _F: version 2, after a BCJ filter */
       K_BCJ2 = SR_CODED + 4,     /* version 3: a BCJ2 folder's packed streams */
       K_PPMD = SR_CODED + 5, K_PPMD_F = SR_CODED + 6 };   /* version 4: a PPMd folder (_F: after a BCJ filter) */
enum { C_COPY = 0, C_LZMA = 1, C_LZMA2 = 2, C_PPMD = 3 };

/* 7-Zip's settings of the LZMA SDK encoder (its levels; the match finder's threads), in the order decode tries them */
typedef struct setting { int fb, algo, bt, hash, mt, sdk4; } setting;   /* sdk4: priced as the LZMA SDK 4.x (lzmaenc.h); (version 6)
                                                                           2 the SDK 4.x's max mode, 3 7-Zip 2.30's max mode */
static const setting SETTINGS[] = {
    { 64, 1, 1, 4, 2, 0 },   /* -mx7, -mx9 (the default since 7-Zip 9.x for LZMA2: two match finder threads) */
    { 32, 1, 1, 4, 2, 0 },   /* -mx5 */
    { 64, 1, 1, 4, 1, 0 },
    { 32, 1, 1, 4, 1, 0 },
    { 32, 0, 0, 4, 1, 0 },   /* -mx1, -mx3: fast, hash chain */
    { 273, 1, 1, 4, 2, 0 },
};
#define NSETTINGS (sizeof SETTINGS / sizeof SETTINGS[0])
/* (version 3) a BCJ2 folder's streams: the settings above, then 7-Zip's for BCJ2's call and jump streams (9.x: fb 128,
 * BT4, or fb 64, BT2; 4.x: BT2), then 7-Zip 4.x's (the SDK 4.x pricing). A K_BCJ2 record names the setting it uses whole. */
static const setting BSETTINGS[] = {
    { 128, 1, 1, 4, 1, 0 },
    { 64, 1, 1, 2, 1, 0 },
    { 128, 1, 1, 2, 1, 1 },
    { 64, 1, 1, 2, 1, 1 },
    { 64, 1, 1, 4, 1, 1 },
    { 32, 1, 1, 4, 1, 1 },
    { 128, 1, 1, 4, 1, 1 },
    { 273, 1, 1, 4, 1, 1 },
};
#define NBSETTINGS (sizeof BSETTINGS / sizeof BSETTINGS[0])
/* (version 4) its settings for every LZMA and LZMA2 stream: version 3's, whose finder threads now apply to LZMA as to
 * LZMA2 (7-Zip 4.x and 9.x ran the two-thread finder for both whenever they had two threads: lzmaenc.h's Lzma1StepNew2),
 * then LZMA2 at fb 128 on two threads, and 7-Zip 4.x's (the SDK 4.x pricing) on two threads and on one; a BCJ2 stream
 * then tries BSETTINGS too. A segment's arg names an entry of this list. */
static const setting SETTINGS4[] = {
    { 64, 1, 1, 4, 2, 0 },
    { 32, 1, 1, 4, 2, 0 },
    { 64, 1, 1, 4, 1, 0 },
    { 32, 1, 1, 4, 1, 0 },
    { 32, 0, 0, 4, 1, 0 },
    { 273, 1, 1, 4, 2, 0 },
    { 128, 1, 1, 4, 2, 0 },  /* LZMA2 -mfb=128 (BioShock Infinite's cracks' BCJ2 main stream) */
    { 64, 1, 1, 4, 2, 1 },   /* 7-Zip 4.x, -mx7 and -mx9, two finder threads (its BCJ2 main streams) */
    { 32, 1, 1, 4, 2, 1 },   /* 7-Zip 4.x, -mx5, two finder threads */
    { 64, 1, 1, 4, 1, 1 },
    { 32, 1, 1, 4, 1, 1 },
};
#define NSETTINGS4 (sizeof SETTINGS4 / sizeof SETTINGS4[0])
/* (version 6) version 4's, then the max modes (-m0=LZMA:a=2) found by differential testing (lzmaenc.h): 7-Zip 2.30 beta 24
 * to 28's with BT4B and fast bytes 255 (lzma_7z230max_encode: FEAD's NoShrink payloads, their BCJ2 folders' three
 * streams and their header streams), and 7-Zip 3.09 to 4.20's with fast bytes 64 (lzma_sdk4max_encode) */
static const setting SETTINGS6[] = {
    { 64, 1, 1, 4, 2, 0 },
    { 32, 1, 1, 4, 2, 0 },
    { 64, 1, 1, 4, 1, 0 },
    { 32, 1, 1, 4, 1, 0 },
    { 32, 0, 0, 4, 1, 0 },
    { 273, 1, 1, 4, 2, 0 },
    { 128, 1, 1, 4, 2, 0 },
    { 64, 1, 1, 4, 2, 1 },
    { 32, 1, 1, 4, 2, 1 },
    { 64, 1, 1, 4, 1, 1 },
    { 32, 1, 1, 4, 1, 1 },
    { 255, 1, 1, 4, 1, 3 },  /* 7-Zip 2.30 b24-b28, a=2, mf=bt4b, fb 255 */
    { 64, 1, 1, 4, 1, 2 },   /* 7-Zip 3.09-4.20, a=2, fb 64 */
};
#define NSETTINGS6 (sizeof SETTINGS6 / sizeof SETTINGS6[0])
/* the settings a version tries: a plain or filtered folder's (a, the segment's arg names one), a BCJ2 stream's (a, then
 * b), and whether a setting's finder threads apply to LZMA (version 4) or only to LZMA2 (versions 1 to 3) */
typedef struct slist { const setting *a; size_t na; const setting *b; size_t nb; int lmt; int sdkmax; } slist;   /* sdkmax: the largest sdk4 a record may name */
static const slist L3 = { SETTINGS, NSETTINGS, BSETTINGS, NBSETTINGS, 0, 1 };
static const slist L4 = { SETTINGS4, NSETTINGS4, BSETTINGS, NBSETTINGS, 1, 1 };
static const slist L6 = { SETTINGS6, NSETTINGS6, BSETTINGS, NBSETTINGS, 1, 3 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }

/* ---- the header -------------------------------------------------------------------------------------------------------- */

typedef struct cur { const unsigned char *p; size_t n, i; int bad; } cur;
static unsigned c_u8(cur *c) { if (c->i >= c->n) { c->bad = 1; return 0; } return c->p[c->i++]; }
static uint64_t c_num(cur *c)
{
    unsigned f = c_u8(c), mask = 0x80;
    uint64_t v = 0;
    for (int k = 0; k < 8; ++k) {
        if (!(f & mask)) return v | (uint64_t)(f & (mask - 1)) << (8 * k);
        v |= (uint64_t)c_u8(c) << (8 * k);
        mask >>= 1;
    }
    return v;
}
static void c_skip(cur *c, uint64_t n) { if (n > c->n - c->i) { c->bad = 1; c->i = c->n; } else c->i += (size_t)n; }
/* a count of items, each at least `each` bytes of what is left */
static uint64_t c_count(cur *c, uint64_t each, uint64_t max)
{
    uint64_t v = c_num(c);
    if (v > max || (each && v > (c->n - c->i) / each)) { c->bad = 1; return 0; }
    return v;
}
/* digests: all defined, or a bit vector; then 4 bytes each defined */
static void c_digests(cur *c, uint64_t n)
{
    unsigned all = c_u8(c);
    uint64_t def = 0;
    if (all) def = n;
    else {
        unsigned b = 0, m = 0;
        for (uint64_t i = 0; i < n; ++i) { if (!m) { b = c_u8(c); m = 0x80; } if (b & m) def++; m >>= 1; }
    }
    c_skip(c, 4 * def);
}

typedef struct folder {
    int coder; unsigned char props[5]; size_t nprops; uint64_t unpack; uint64_t nsub;
    int filter;            /* (version 2) the BCJ filter before the coder (bcj.h's kind), or 0 */
    uint64_t mid;          /* (version 2) the coder's output: the filter's input (unpack without a filter) */
    /* (version 3) a BCJ2 folder: up to three simple coders (each fed by a packed stream) and BCJ2 */
    int bcj2, nco, bpos;
    uint64_t npk;                          /* its packed streams (1 for every other folder) */
    int sc_kind[4], sc_pk[4];
    unsigned char sc_props[4][5];
    size_t sc_nprops[4];
    uint64_t sc_unpack[4];
    int src[4];                            /* BCJ2's inputs: >= 0 a simple coder's output, < 0 packed stream -(1 + k) */
} folder;
typedef struct sz {
    uint64_t packpos, npack;
    uint64_t *packsize;
    folder *f;
    uint64_t nf;
    uint64_t *subsize;      /* every substream's size, folder by folder */
    uint64_t nsub;
    /* files */
    uint64_t nfiles;
    unsigned char *empty;   /* per file: 1 when it has no stream (version 2: 2 when it is a folder: no stream, not an empty file) */
    unsigned char *names;   /* UTF-16LE, each ended by a 0 unit */
    size_t names_n;
    unsigned char *hbuf;    /* the decoded header, when it was encoded */
    unsigned char **adata;  /* (version 3) the additional streams' data (a header's "external" properties) */
    uint64_t *adata_n, nadata;
} sz;

static void sz_free(sz *a)
{
    free(a->packsize); free(a->f); free(a->subsize); free(a->empty); free(a->names); free(a->hbuf);
    for (uint64_t i = 0; i < a->nadata; ++i) free(a->adata[i]);
    free(a->adata); free(a->adata_n);
    memset(a, 0, sizeof *a);
}

/* (version 2) a branch converter's coder ID: its bcj.h kind, or 0 */
static int filter_of(const unsigned char *id, size_t n)
{
    if (n == 1 && id[0] == 0x0A) return VGBCJ_ARM64;
    if (n != 4 || id[0] != 0x03 || id[1] != 0x03) return 0;
    const unsigned v = (unsigned)id[2] << 8 | id[3];
    return v == 0x0103 ? VGBCJ_X86 : v == 0x0205 ? VGBCJ_PPC : v == 0x0401 ? VGBCJ_IA64 : v == 0x0501 ? VGBCJ_ARM
         : v == 0x0701 ? VGBCJ_ARMT : v == 0x0805 ? VGBCJ_SPARC : 0;
}

static int coder_of(const unsigned char *id, size_t n)
{
    if (n == 1 && id[0] == 0x00) return C_COPY;
    if (n == 1 && id[0] == 0x21) return C_LZMA2;
    if (n == 3 && id[0] == 0x03 && id[1] == 0x01 && id[2] == 0x01) return C_LZMA;
    if (n == 3 && id[0] == 0x03 && id[1] == 0x04 && id[2] == 0x01) return C_PPMD;   /* (version 4) */
    return -1;
}

/* (version 3) a folder of BCJ2 and up to three simple coders (LZMA, LZMA2, Copy), each simple coder fed by a packed
 * stream and feeding one of BCJ2's four inputs (main, call, jump; the range coder's input may be packed as it is): its
 * coders, bind pairs and packed streams. 0, or -1 for any other shape. */
static int bcj2_folder(cur *c, folder *F, uint64_t ncoders)
{
    if (ncoders > 4) return -1;
    int nin = 0, nout = 0, cin0[4], cout0[4];
    F->bcj2 = 1; F->bpos = -1; F->nco = (int)ncoders;
    for (int k = 0; k < (int)ncoders; ++k) {
        unsigned fl = c_u8(c);
        size_t idn = fl & 15;
        if (c->bad || idn > c->n - c->i || (fl & 0xC0)) return -1;
        const unsigned char *id = c->p + c->i;
        c->i += idn;
        uint64_t ni = 1, no = 1;
        if (fl & 0x10) { ni = c_num(c); no = c_num(c); }
        unsigned char pr[5];
        size_t pn = 0;
        if (fl & 0x20) {
            uint64_t n = c_num(c);
            if (n > 5 || n > c->n - c->i) return -1;
            memcpy(pr, c->p + c->i, (size_t)n); pn = (size_t)n; c->i += (size_t)n;
        }
        cin0[k] = nin; cout0[k] = nout;
        if (idn == 4 && memcmp(id, "\x03\x03\x01\x1b", 4) == 0) {
            if (ni != 4 || no != 1 || pn || F->bpos >= 0) return -1;
            F->bpos = k;
        } else {
            int kind = coder_of(id, idn);
            if (kind < 0 || kind == C_PPMD || ni != 1 || no != 1 || (kind == C_LZMA && pn != 5) || (kind == C_LZMA2 && pn != 1)) return -1;
            F->sc_kind[k] = kind; memcpy(F->sc_props[k], pr, pn); F->sc_nprops[k] = pn;
        }
        nin += (int)ni; nout += (int)no;
        if (c->bad) return -1;
    }
    if (F->bpos < 0) return -1;
    int nb = nout - 1, bin[4], bout[4], bound_in[8] = { 0 }, bound_out[8] = { 0 };
    for (int k = 0; k < nb; ++k) {
        uint64_t x = c_num(c), y = c_num(c);
        if (c->bad || x >= (uint64_t)nin || y >= (uint64_t)nout || bound_in[x] || bound_out[y]) return -1;
        bin[k] = (int)x; bout[k] = (int)y; bound_in[x] = 1; bound_out[y] = 1;
    }
    if (bound_out[cout0[F->bpos]]) return -1;                /* BCJ2's output is the folder's */
    int npk = nin - nb, pk_in[8];
    if (npk == 1) { for (int x = 0; x < nin; ++x) if (!bound_in[x]) pk_in[0] = x; }
    else for (int k = 0; k < npk; ++k) { uint64_t x = c_num(c); if (c->bad || x >= (uint64_t)nin || bound_in[x]) return -1; pk_in[k] = (int)x; }
    F->npk = (uint64_t)npk;
    /* each simple coder's input packed; each BCJ2 input a simple coder's output or packed */
    for (int k = 0; k < (int)ncoders; ++k) {
        if (k == F->bpos) continue;
        F->sc_pk[k] = -1;
        for (int j = 0; j < npk; ++j) if (pk_in[j] == cin0[k]) F->sc_pk[k] = j;
        if (F->sc_pk[k] < 0) return -1;
    }
    for (int j = 0; j < 4; ++j) {
        int x = cin0[F->bpos] + j, found = 0;
        for (int k = 0; k < nb && !found; ++k)
            if (bin[k] == x) {
                for (int q = 0; q < (int)ncoders; ++q) if (q != F->bpos && cout0[q] == bout[k]) { F->src[j] = q; found = 1; }
                if (!found) return -1;
            }
        for (int k = 0; k < npk && !found; ++k) if (pk_in[k] == x) { F->src[j] = -1 - k; found = 1; }
        if (!found) return -1;
    }
    return 0;
}

/* kPackInfo .. kSubStreamsInfo (the streams info), into a; v2: folders of a BCJ filter and a coder too */
static int streams(cur *c, sz *a, int v2)
{
    unsigned t = c_u8(c);
    if (t == 0x06) {
        a->packpos = c_num(c);
        a->npack = c_count(c, 1, SZ_MAX_FOLDERS);
        if (c->bad) return -1;
        a->packsize = calloc(a->npack ? a->npack : 1, sizeof *a->packsize);
        if (!a->packsize) return -1;
        for (t = c_u8(c); t && !c->bad; t = c_u8(c)) {
            if (t == 0x09) for (uint64_t i = 0; i < a->npack; ++i) a->packsize[i] = c_num(c);
            else if (t == 0x0A) c_digests(c, a->npack);
            else return -1;
        }
        t = c_u8(c);
    }
    if (t == 0x07) {
        if (c_u8(c) != 0x0B) return -1;
        a->nf = c_count(c, 2, SZ_MAX_FOLDERS);
        if (c_u8(c) != 0 || c->bad) return -1;   /* (folders kept elsewhere: not read) */
        a->f = calloc(a->nf ? a->nf : 1, sizeof *a->f);
        if (!a->f) return -1;
        for (uint64_t i = 0; i < a->nf; ++i) {
            const uint64_t ncoders = c_num(c);
            int fpos = -1;
            a->f[i].npk = 1;
            if (v2 >= 2 && ncoders >= 3) {
                if (bcj2_folder(c, &a->f[i], ncoders) != 0) return -1;
                continue;
            }                          /* (version 2) the filter's place among the folder's two coders */
            if (ncoders == 2 && v2) {
                /* (version 2) a branch converter (no properties) and a coder, in either order: the one that is a filter */
                size_t at0 = c->i;
                unsigned fl0 = c_u8(c);
                size_t idn0 = fl0 & 15;
                if (c->bad || idn0 > c->n - c->i) return -1;
                int f0 = (fl0 & 0xF0) ? 0 : filter_of(c->p + c->i, idn0);
                if (f0) { a->f[i].filter = f0; fpos = 0; c->i += idn0; }
                else c->i = at0;                    /* the coder first: read below, the filter after it */
            } else if (ncoders != 1) return -1;     /* one coder */
            unsigned fl = c_u8(c);
            size_t idn = fl & 15;
            if (idn > c->n - c->i) return -1;
            a->f[i].coder = coder_of(c->p + c->i, idn);
            c->i += idn;
            if (a->f[i].coder < 0 || (fl & 0xD0)) return -1;   /* known, simple (one in, one out), no alternatives */
            if (fl & 0x20) {
                uint64_t pn = c_num(c);
                if (pn > 5 || pn > c->n - c->i) return -1;
                memcpy(a->f[i].props, c->p + c->i, (size_t)pn);
                a->f[i].nprops = (size_t)pn;
                c->i += (size_t)pn;
            }
            if ((a->f[i].coder == C_LZMA && a->f[i].nprops != 5) || (a->f[i].coder == C_LZMA2 && a->f[i].nprops != 1)) return -1;
            if (a->f[i].coder == C_PPMD && (v2 < 3 || a->f[i].nprops != 5)) return -1;   /* (version 4) PPMd: order, memory */
            if (ncoders == 2 && v2 && fpos < 0) {   /* the filter second */
                unsigned fl1 = c_u8(c);
                size_t idn1 = fl1 & 15;
                if (c->bad || idn1 > c->n - c->i || (fl1 & 0xF0)) return -1;
                a->f[i].filter = filter_of(c->p + c->i, idn1);
                c->i += idn1;
                if (!a->f[i].filter) return -1;
                fpos = 1;
            }
            if (a->f[i].filter) {
                /* one bind pair: the filter's in stream from the coder's out stream (each coder has one of each: its
                 * index), so one packed stream, the coder's in stream, named by no index */
                if (a->f[i].coder == C_COPY || c_num(c) != (uint64_t)fpos || c_num(c) != (uint64_t)(1 - fpos)) return -1;
                a->f[i].nsub = (uint64_t)fpos;     /* (kept here until the sizes are read) */
            } else a->f[i].nsub = 0;
        }
        if (c_u8(c) != 0x0C) return -1;
        for (uint64_t i = 0; i < a->nf; ++i) {
            if (a->f[i].bcj2) {
                /* (version 3) each coder's out stream's size, in coder order: BCJ2's is the folder's output */
                folder *F = &a->f[i];
                for (int k = 0; k < F->nco; ++k) F->sc_unpack[k] = c_num(c);
                F->unpack = F->mid = F->sc_unpack[F->bpos];
                F->nsub = 1;
                continue;
            }
            /* each out stream's size, in coder order: the filter's is the folder's output */
            const uint64_t s0 = c_num(c);
            if (!a->f[i].filter) { a->f[i].unpack = a->f[i].mid = s0; a->f[i].nsub = 1; continue; }
            const uint64_t s1 = c_num(c);
            a->f[i].unpack = a->f[i].nsub == 0 ? s0 : s1;
            a->f[i].mid = a->f[i].nsub == 0 ? s1 : s0;
            if (a->f[i].mid != a->f[i].unpack) return -1;   /* (a branch converter changes no size) */
            a->f[i].nsub = 1;
        }
        for (t = c_u8(c); t && !c->bad; t = c_u8(c)) {
            if (t == 0x0A) c_digests(c, a->nf);
            else return -1;
        }
        t = c_u8(c);
    }
    /* the substreams (files) of each folder: one each unless stated */
    uint64_t total = 0;
    if (t == 0x08) {
        t = c_u8(c);
        if (t == 0x0D) {
            for (uint64_t i = 0; i < a->nf; ++i) { a->f[i].nsub = c_num(c); if (a->f[i].nsub > VG_MAX_MEMBERS) return -1; }
            t = c_u8(c);
        }
        for (uint64_t i = 0; i < a->nf; ++i) { total += a->f[i].nsub; if (total > VG_MAX_MEMBERS) return -1; }
        a->subsize = calloc(total ? total : 1, sizeof *a->subsize);
        if (!a->subsize) return -1;
        uint64_t k = 0;
        int sizes = t == 0x09;
        for (uint64_t i = 0; i < a->nf; ++i) {
            uint64_t sum = 0, ns = a->f[i].nsub;
            if (!ns) continue;
            for (uint64_t j = 0; j + 1 < ns; ++j) {
                uint64_t s = sizes ? c_num(c) : 0;
                if (s > a->f[i].unpack - sum) return -1;
                a->subsize[k++] = s; sum += s;
            }
            a->subsize[k++] = a->f[i].unpack - sum;
        }
        if (sizes) t = c_u8(c);
        if (t == 0x0A) {
            uint64_t need = 0;   /* folders of one substream with a folder digest have none here; ignored: count all */
            for (uint64_t i = 0; i < a->nf; ++i) need += a->f[i].nsub;
            c_digests(c, need);
            t = c_u8(c);
        }
        if (t != 0) return -1;
        t = c_u8(c);
    } else {
        for (uint64_t i = 0; i < a->nf; ++i) total += a->f[i].nsub;
        a->subsize = calloc(total ? total : 1, sizeof *a->subsize);
        if (!a->subsize) return -1;
        for (uint64_t i = 0; i < a->nf; ++i) a->subsize[i] = a->f[i].unpack;
    }
    a->nsub = total;
    return t == 0 && !c->bad ? 0 : -1;
}

static int coder_decode(const folder *f, const unsigned char *in, size_t n, unsigned char *out);
/* a folder's output (its pack stream decoded, and (version 2) its filter undone) into out (f->unpack bytes) */
static int folder_decode(const folder *f, const unsigned char *in, size_t n, unsigned char *out)
{
    if (coder_decode(f, in, n, out) != 0) return -1;
    if (f->filter) vgbcj_buffer(f->filter, 0, 0, out, (size_t)f->unpack);
    return 0;
}

/* (version 4) PPMd's bytes in and out */
typedef struct pbuf { const unsigned char *p; size_t n, i; unsigned char *o; size_t cap, at; int over; } pbuf;
static int p_getc(void *a) { pbuf *b = a; return b->i < b->n ? b->p[b->i++] : -1; }
static void p_putc(void *a, uint8_t c) { pbuf *b = a; if (b->at < b->cap) b->o[b->at++] = c; else b->over = 1; }

/* (version 4) a PPMd stream (props: order, then memory, 32 bits) of `un` bytes from in[0, n) */
static int ppmd_decode(const unsigned char *props, const unsigned char *in, size_t n, unsigned char *out, uint64_t un)
{
    r3ppm *m = r3ppm_new();
    pbuf b = { in, n, 0, NULL, 0, 0, 0 };
    int rc = -1;
    if (m && r3ppm_start7z(m, props[0], rd32(props + 1), p_getc, &b) == 0) {
        uint64_t k = 0;
        for (; k < un; ++k) { int c = r3ppm_char(m); if (c < 0) break; out[k] = (unsigned char)c; }
        rc = k == un && b.i <= n ? 0 : -1;
    }
    r3ppm_free(m);
    return rc;
}

/* (version 4) the PPMd stream of d[0, dn) into out (cap bytes): its length, or (size_t)-1. With want (the original, wn
 * bytes): -1 at the first byte that differs from it. As 7-Zip's encoder writes it: every byte, then the coder's flush. */
static size_t ppmd_encode(const unsigned char *props, const unsigned char *d, size_t dn, unsigned char *out, size_t cap,
                          const unsigned char *want, size_t wn)
{
    r3ppm *m = r3ppm_new();
    pbuf b = { NULL, 0, 0, out, cap, 0, 0 };
    size_t r = (size_t)-1;
    if (m && r3ppm_enc_start7z(m, props[0], rd32(props + 1), p_putc, &b) == 0) {
        size_t k = 0, chk = 0;
        for (; k < dn && !b.over; ++k) {
            if (r3ppm_enc_char(m, d[k]) != 0) break;
            if (want && (k & 4095) == 4095) {   /* stopped early at a difference */
                if (b.at > wn || memcmp(out + chk, want + chk, b.at - chk)) break;
                chk = b.at;
            }
        }
        if (k == dn) {
            r3ppm_enc_flush(m);
            if (!b.over && (!want || (b.at == wn && memcmp(out, want, wn) == 0))) r = b.at;
        }
    }
    r3ppm_free(m);
    return r;
}

static int coder_decode(const folder *f, const unsigned char *in, size_t n, unsigned char *out)
{
    if (f->coder == C_COPY) { if (n != f->unpack) return -1; memcpy(out, in, n); return 0; }
    if (f->coder == C_PPMD) return ppmd_decode(f->props, in, n, out, f->unpack);
    if (f->coder == C_LZMA) {
        size_t ol = 0, used = 0;
        int st = 0;
        if (lzma1_decode_mem(f->props, in, n, out, (size_t)f->unpack, LZ1_EXACT, &ol, &used, &st) != 0 || ol != f->unpack) return -1;
        return 0;
    }
    unsigned p = f->props[0];
    if (p > 40) return -1;
    uint32_t dict = p == 40 ? 0xFFFFFFFFu : (2u | (p & 1)) << (p / 2 + 11);
    lz2dec *d = lz2dec_new(dict);
    if (!d) return -1;
    size_t il = n, ol = (size_t)f->unpack;
    int r = lz2dec_run(d, in, &il, out, &ol);
    lz2dec_free(d);
    return r == LZ2_END && il == n && ol == f->unpack ? 0 : -1;
}

/* (version 3) a BCJ2 folder's four inputs from its packed streams (pk: back to back, pn[k] bytes each, in its packed
 * order): in[j] (inn[j] bytes) a simple coder's output (co[k], which the caller frees) or a packed stream */
static int bcj2_inputs(const folder *F, const unsigned char *pk, const uint64_t *pn, unsigned char *co[4],
                       const unsigned char *in[4], size_t inn[4])
{
    const unsigned char *ps[8];
    uint64_t off = 0;
    for (uint64_t k = 0; k < F->npk; ++k) { ps[k] = pk + off; off += pn[k]; }
    for (int k = 0; k < 4; ++k) co[k] = NULL;
    for (int k = 0; k < F->nco; ++k) {
        if (k == F->bpos) continue;
        if (F->sc_unpack[k] > SR_MAX_SEG || !(co[k] = malloc(F->sc_unpack[k] ? (size_t)F->sc_unpack[k] : 1))) return -1;
        folder sf;
        memset(&sf, 0, sizeof sf);
        sf.coder = F->sc_kind[k]; memcpy(sf.props, F->sc_props[k], 5); sf.nprops = F->sc_nprops[k];
        sf.unpack = sf.mid = F->sc_unpack[k];
        if (coder_decode(&sf, ps[F->sc_pk[k]], (size_t)pn[F->sc_pk[k]], co[k]) != 0) return -1;
    }
    for (int j = 0; j < 4; ++j) {
        if (F->src[j] >= 0) { in[j] = co[F->src[j]]; inn[j] = (size_t)F->sc_unpack[F->src[j]]; }
        else { in[j] = ps[-1 - F->src[j]]; inn[j] = (size_t)pn[-1 - F->src[j]]; }
    }
    return 0;
}

static int bcj2_decode_folder(const folder *F, const unsigned char *pk, const uint64_t *pn, unsigned char *out)
{
    unsigned char *co[4];
    const unsigned char *in[4];
    size_t inn[4];
    int rc = -1;
    if (bcj2_inputs(F, pk, pn, co, in, inn) == 0)
        rc = bcj2_decode(in[0], inn[0], in[1], inn[1], in[2], inn[2], in[3], inn[3], out, (size_t)F->unpack);
    for (int k = 0; k < 4; ++k) free(co[k]);
    return rc;
}

static int parse(const vg_reader *c, sz *a, int v2, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[32];
    if (c->size < 32 || sr_rd(c, 0, h, 32) != VG_OK || memcmp(h, "7z\xBC\xAF\x27\x1C", 6) != 0) {
        sr_seterr(err, errlen, "sevenzip: not a 7z archive"); return VG_ERR;
    }
    uint64_t off = rd64(h + 12), len = rd64(h + 20);
    if (off > c->size - 32 || len > c->size - 32 - off || len > SZ_HEADER_MAX || len == 0) {
        sr_seterr(err, errlen, "sevenzip: the next header does not fit the archive"); return VG_ERR;
    }
    unsigned char *hb = malloc((size_t)len);
    if (!hb) { sr_seterr(err, errlen, "sevenzip: out of memory"); return VG_ERR; }
    if (sr_rd(c, 32 + off, hb, (size_t)len) != VG_OK) { free(hb); sr_seterr(err, errlen, "sevenzip: the next header does not read"); return VG_ERR; }
    cur C = { hb, (size_t)len, 0, 0 };
    if (hb[0] == 0x17) {
        /* an encoded header: one folder, one pack stream, whose output is the header */
        sz e;
        memset(&e, 0, sizeof e);
        C.i = 1;
        int bad = streams(&C, &e, v2) != 0 || e.nf != 1 || e.npack != 1 || e.f[0].unpack > SZ_HEADER_MAX || e.f[0].unpack == 0
                  || e.packpos > c->size - 32 || e.packsize[0] > c->size - 32 - e.packpos || e.packsize[0] > SZ_HEADER_MAX;
        unsigned char *pk = NULL, *dec = NULL;
        if (!bad) {
            pk = malloc((size_t)e.packsize[0] + 1);
            dec = malloc((size_t)e.f[0].unpack);
            bad = !pk || !dec || sr_rd(c, 32 + e.packpos, pk, (size_t)e.packsize[0]) != VG_OK
                  || folder_decode(&e.f[0], pk, (size_t)e.packsize[0], dec) != 0;
        }
        uint64_t un = bad ? 0 : e.f[0].unpack;
        free(pk); sz_free(&e); free(hb);
        if (bad) { free(dec); sr_seterr(err, errlen, "sevenzip: the encoded header does not decode"); return VG_ERR; }
        hb = dec;
        C.p = hb; C.n = (size_t)un; C.i = 0; C.bad = 0;
    }
    a->hbuf = hb;
    if (c_u8(&C) != 0x01) goto bad;
    unsigned t = c_u8(&C);
    if (t == 0x02) { for (unsigned k = c_u8(&C); k && !C.bad; k = c_u8(&C)) c_skip(&C, c_num(&C)); t = c_u8(&C); }
    if (v2 >= 2 && t == 0x00 && C.i < C.n && C.p[C.i] == 0x03) t = c_u8(&C);   /* (version 3) old headers: a 0 first */
    if (t == 0x03) {
        /* (version 3) additional streams: folders of one simple coder whose outputs the header's "external" properties
         * name by index */
        if (v2 < 2) goto bad;
        sz e;
        memset(&e, 0, sizeof e);
        if (streams(&C, &e, v2) != 0 || e.nf != e.npack || e.nf > 64) { sz_free(&e); goto bad; }
        a->adata = calloc(e.nf ? e.nf : 1, sizeof *a->adata);
        a->adata_n = calloc(e.nf ? e.nf : 1, sizeof *a->adata_n);
        if (!a->adata || !a->adata_n) { sz_free(&e); goto oom; }
        a->nadata = e.nf;
        uint64_t at2 = 32 + e.packpos;
        for (uint64_t k = 0; k < e.nf; ++k) {
            if (e.f[k].bcj2 || e.f[k].filter || e.packsize[k] > SZ_HEADER_MAX || e.f[k].unpack > SZ_HEADER_MAX || at2 > c->size ||
                e.packsize[k] > c->size - at2) { sz_free(&e); goto bad; }
            unsigned char *pk = malloc((size_t)e.packsize[k] + 1);
            a->adata[k] = malloc((size_t)e.f[k].unpack + 2);
            int okk = pk && a->adata[k] && sr_rd(c, at2, pk, (size_t)e.packsize[k]) == VG_OK &&
                      coder_decode(&e.f[k], pk, (size_t)e.packsize[k], a->adata[k]) == 0;
            free(pk);
            if (!okk) { sz_free(&e); goto bad; }
            a->adata_n[k] = e.f[k].unpack;
            at2 += e.packsize[k];
        }
        sz_free(&e);
        t = c_u8(&C);
    }
    if (t == 0x04) { if (streams(&C, a, v2) != 0) goto bad; t = c_u8(&C); }
    if (t == 0x05) {
        a->nfiles = c_count(&C, 0, VG_MAX_MEMBERS);
        a->empty = calloc(a->nfiles ? a->nfiles : 1, 1);
        if (!a->empty) goto oom;
        for (unsigned p = c_u8(&C); p && !C.bad; p = c_u8(&C)) {
            uint64_t sz_ = c_num(&C);
            if (sz_ > C.n - C.i) goto bad;
            cur P = { C.p + C.i, (size_t)sz_, 0, 0 };
            if (p == 0x0E) {
                unsigned b = 0, m = 0;
                for (uint64_t i = 0; i < a->nfiles; ++i) { if (!m) { b = c_u8(&P); m = 0x80; } a->empty[i] = (b & m) != 0; m >>= 1; }
                if (P.bad) goto bad;
                /* (version 2) an entry with no stream is a folder unless kEmptyFile (after this) says it is an empty file */
                if (v2) for (uint64_t i = 0; i < a->nfiles; ++i) if (a->empty[i]) a->empty[i] = 2;
            } else if (p == 0x0F && v2) {
                /* (version 2) kEmptyFile: of the entries with no stream, those that are empty files */
                unsigned b = 0, m = 0;
                for (uint64_t i = 0; i < a->nfiles; ++i) {
                    if (!a->empty[i]) continue;
                    if (!m) { b = c_u8(&P); m = 0x80; }
                    if (b & m) a->empty[i] = 1;
                    m >>= 1;
                }
                if (P.bad) goto bad;
            } else if (p == 0x11) {
                unsigned ext = c_u8(&P);
                const unsigned char *src = P.p + P.i;
                size_t srcn = P.n - P.i;
                if (ext == 1 && v2 >= 2) {
                    /* (version 3) the names in an additional stream */
                    uint64_t di = c_num(&P);
                    if (P.bad || di >= a->nadata) goto bad;
                    src = a->adata[di]; srcn = (size_t)a->adata_n[di];
                } else if (ext != 0 || P.bad) goto bad;
                a->names_n = srcn;
                a->names = malloc(a->names_n + 2);
                if (!a->names) goto oom;
                memcpy(a->names, src, a->names_n);
                a->names[a->names_n] = a->names[a->names_n + 1] = 0;
            }
            C.i += (size_t)sz_;
        }
        if (v2 >= 2 && C.i == C.n && !C.bad) t = 0;   /* (version 3) old headers end with the files' properties */
        else t = c_u8(&C);
    }
    if (t != 0 || C.bad) goto bad;
    /* the streams' files: as many as the substreams */
    uint64_t withs = 0;
    for (uint64_t i = 0; i < a->nfiles; ++i) withs += !a->empty[i];
    if (withs != a->nsub) goto bad;
    uint64_t npk_all = 0;
    for (uint64_t i = 0; i < a->nf; ++i) npk_all += a->f[i].npk;
    if (npk_all != a->npack) { sr_seterr(err, errlen, "sevenzip: %llu folders over %llu pack streams (one each is read)", (unsigned long long)a->nf, (unsigned long long)a->npack); sz_free(a); return VG_ERR; }
    uint64_t at = 32 + a->packpos, pi = 0;
    if (a->packpos > c->size - 32) goto bad;
    for (uint64_t i = 0; i < a->nf; ++i) {
        uint64_t fp = 0;
        for (uint64_t k = 0; k < a->f[i].npk; ++k, ++pi) {
            if (a->packsize[pi] > c->size - at) goto bad;
            at += a->packsize[pi];
            fp += a->packsize[pi];
        }
        if (a->f[i].unpack > SR_MAX_SEG || fp > SR_MAX_SEG) { sr_seterr(err, errlen, "sevenzip: a folder larger than %u bytes", SR_MAX_SEG); sz_free(a); return VG_ERR; }
        if (!a->f[i].bcj2 && a->f[i].coder == C_COPY && a->packsize[pi - 1] != a->f[i].unpack) goto bad;
    }
    if (at > 32 + off) goto bad;   /* the pack streams end before the next header */
    return VG_OK;
oom:
    sr_seterr(err, errlen, "sevenzip: out of memory"); sz_free(a); return VG_ERR;
bad:
    sr_seterr(err, errlen, "sevenzip: the header does not read (or holds what this version does not)"); sz_free(a); return VG_ERR;
}

/* ---- the encoders: a folder's pack stream from its output -------------------------------------------------------------- */

typedef struct gsrc { const unsigned char *p; size_t n; } gsrc;
static size_t g_read(void *a, uint64_t off, uint8_t *buf, size_t n)
{
    gsrc *s = a;
    if (off >= s->n) return 0;
    if (n > s->n - off) n = (size_t)(s->n - off);
    memcpy(buf, s->p + off, n);
    return n;
}

/* the pack stream of output d[0, dn) at setting st into out (cap bytes); its length, or (size_t)-1. With want (the
 * original, wn bytes), stops at the first byte that differs from it. */
static size_t encode1(int kind, const unsigned char *props, const setting *S, int lmt, const unsigned char *d, size_t dn,
                      unsigned char *out, size_t cap, const unsigned char *want, size_t wn);
/* (version 2: a filtered kind's output is converted by its filter first: filter, a bcj.h kind, else 0; lmt: version 4,
 * the setting's finder threads apply to LZMA too) */
static size_t encode(int kind, int filter, const unsigned char *props, const setting *S, int lmt, const unsigned char *d, size_t dn,
                     unsigned char *out, size_t cap, const unsigned char *want, size_t wn)
{
    if (!filter) return encode1(kind, props, S, lmt, d, dn, out, cap, want, wn);
    unsigned char *t = malloc(dn ? dn : 1);
    if (!t) return (size_t)-1;
    memcpy(t, d, dn);
    vgbcj_buffer(filter, 0, 1, t, dn);
    size_t r = encode1(kind, props, S, lmt, t, dn, out, cap, want, wn);
    free(t);
    return r;
}

static size_t encode1(int kind, const unsigned char *props, const setting *S, int lmt, const unsigned char *d, size_t dn,
                      unsigned char *out, size_t cap, const unsigned char *want, size_t wn)
{
    if (kind == K_PPMD) return ppmd_encode(props, d, dn, out, cap, want, wn);
    if (kind == K_LZMA2) {
        unsigned p = props[0];
        if (S->sdk4) return (size_t)-1;
        if (p > 40) return (size_t)-1;
        uint32_t dict = p == 40 ? 0xFFFFFFFFu : (2u | (p & 1)) << (p / 2 + 11);
        gsrc s = { d, dn };
        Lzma2Step *e = Lzma2StepNew2(dict, 3, 0, 2, S->fb, S->algo, S->bt, S->hash, S->mt, g_read, &s, dn);
        if (!e) return (size_t)-1;
        size_t at = 0;
        int end = 0;
        while (!end) {
            const uint8_t *o;
            size_t n;
            if (Lzma2StepNext(e, &o, &n, &end) || n > cap - at || (want && (at + n > wn || memcmp(want + at, o, n)))) { at = (size_t)-1; break; }
            memcpy(out + at, o, n);
            at += n;
        }
        Lzma2StepFree(e);
        return at;
    }
    unsigned pr = props[0];
    uint32_t dict = rd32(props + 1);
    unsigned char pp[5];
    size_t ol = cap;
    const int lt = lmt ? S->mt : 1;   /* (version 4: the finder's threads for LZMA too) */
    if (want || lt != 1 || S->sdk4 >= 2) {   /* (version 6: the max modes a piece at a time) */
        /* a piece at a time, stopped at the first byte that differs (the same stream: lzmaenc.h); the properties the
         * settings write, from an empty input */
        unsigned char e[16];
        size_t en = sizeof e;
        if ((S->sdk4 ? lzma_sdk4_encode : lzma_sdk920_encode)(d, 0, dict, (int)(pr % 9), (int)(pr / 9 % 5), (int)(pr / 45), S->fb, S->algo, S->bt, S->hash, 0, pp, e, &en) != 0 ||
            memcmp(pp, props, 5)) return (size_t)-1;
        gsrc s = { d, dn };
        Lzma1Step *st = Lzma1StepNew2(S->sdk4, dict, (int)(pr % 9), (int)(pr / 9 % 5), (int)(pr / 45), S->fb, S->algo, S->bt, S->hash, lt, 0, g_read, &s, dn);
        if (!st) return (size_t)-1;
        size_t at = 0;
        int end = 0;
        while (!end) {
            const uint8_t *o;
            size_t n;
            if (Lzma1StepNext(st, &o, &n, &end) || n > cap - at || (want && (at + n > wn || memcmp(want + at, o, n)))) { at = (size_t)-1; break; }
            memcpy(out + at, o, n);
            at += n;
        }
        Lzma1StepFree(st);
        return !want || at == wn ? at : (size_t)-1;
    }
    if ((S->sdk4 ? lzma_sdk4_encode : lzma_sdk920_encode)(d, dn, dict, (int)(pr % 9), (int)(pr / 9 % 5), (int)(pr / 45), S->fb, S->algo, S->bt, S->hash, 0, pp, out, &ol) != 0) return (size_t)-1;
    if (memcmp(pp, props, 5) || (want && (ol != wn || memcmp(out, want, ol)))) return (size_t)-1;
    return ol;
}

/* ---- (version 3) a BCJ2 folder's packed streams: BCJ2's encoder, then each stream's coder ------------------------------- */

enum { B_RAW = 0, B_CODED = 1, B_KEPT = 2 };   /* how a packed stream is made: an input of BCJ2 itself, coded, kept */

/* BCJ2's four inputs from the folder's output under the record's rule and exceptions (the K_BCJ2 layout, read from
 * r[*i]); bo's buffers the caller frees */
static int bcj2_rec_encode(const unsigned char *r, size_t rn, size_t *i, const unsigned char *d, size_t dn, bcj2_out *bo)
{
    uint64_t rule, nf, ne, v;
    uint64_t *ends = NULL, *exc = NULL;
    int rc = -1;
    memset(bo, 0, sizeof *bo);
    if (sr_get_v(r, rn, i, &rule) || (rule != BCJ2_RULE_FILES && rule != BCJ2_RULE_FIRST) || sr_get_v(r, rn, i, &nf) || nf > rn - *i || nf > VG_MAX_MEMBERS) return -1;
    ends = malloc((size_t)(nf ? nf : 1) * sizeof *ends);
    if (!ends) return -1;
    uint64_t e = 0;
    for (uint64_t k = 0; k < nf; ++k) {
        if (sr_get_v(r, rn, i, &v) || v > dn - e) goto out;
        e += v; ends[k] = e;
    }
    if (e != dn || sr_get_v(r, rn, i, &ne) || ne > rn - *i || ne > dn) goto out;
    exc = malloc((size_t)(ne ? ne : 1) * sizeof *exc);
    if (!exc) goto out;
    for (uint64_t k = 0, at = 0; k < ne; ++k) {   /* the first ordinal, then each one's gap after the one before, less 1 */
        if (sr_get_v(r, rn, i, &v) || v > dn - at) goto out;
        exc[k] = at + v; at = exc[k] + 1;
    }
    bo->main_ = malloc(dn + 1); bo->call = malloc(dn + 1); bo->jump = malloc(dn + 1); bo->rc = malloc(dn + 16);
    if (!bo->main_ || !bo->call || !bo->jump || !bo->rc) goto out;
    bcj2_rule R = { (int)rule, 0, ends, (size_t)nf };
    rc = bcj2_encode(d, dn, &R, exc, (size_t)ne, bo);
out:
    free(ends); free(exc);
    return rc;
}

static void bcj2_out_free(bcj2_out *bo) { free(bo->main_); free(bo->call); free(bo->jump); free(bo->rc); }

static int gen_bcj2(const sr_seg *s, const unsigned char *content, const unsigned char *r, int lmt, int sdkmax, unsigned char *out, char *err,
                    size_t errlen)
{
    size_t rn = (size_t)s->r_n, i = 0, at = 0;
    bcj2_out bo;
    int rc = VG_ERR;
    if (bcj2_rec_encode(r, rn, &i, content, (size_t)s->c_n, &bo) != 0) { sr_seterr(err, errlen, "sevenzip: BCJ2 does not make a folder again"); goto out; }
    const unsigned char *in[4] = { bo.main_, bo.call, bo.jump, bo.rc };
    size_t inn[4] = { bo.mainn, bo.calln, bo.jumpn, bo.rcn };
    if (i >= rn) goto bad;
    unsigned npk = r[i++];
    if (npk < 1 || npk > 8) goto bad;
    for (unsigned k = 0; k < npk; ++k) {
        if (rn - i < 2) goto bad;
        unsigned j = r[i++], how = r[i++];
        if (j > 3) goto bad;
        size_t room = (size_t)s->n - at, m;
        if (how == B_RAW) {
            if (inn[j] > room) goto bad;
            memcpy(out + at, in[j], inn[j]); m = inn[j];
        } else if (how == B_CODED) {
            setting S;
            uint64_t fb;
            if (rn - i < 7) goto bad;
            int kind = r[i++];
            S.sdk4 = r[i++]; S.algo = r[i++]; S.bt = r[i++]; S.hash = r[i++]; S.mt = r[i++];
            if (sr_get_v(r, rn, &i, &fb) || fb < 5 || fb > 273 || S.sdk4 > sdkmax || S.algo > 1 || S.bt > 1 || S.hash < 2 || S.hash > 4 ||
                S.mt < 1 || S.mt > 2 || i >= rn) goto bad;
            S.fb = (int)fb;
            unsigned np = r[i++];
            if ((kind != C_LZMA || np != 5) && (kind != C_LZMA2 || np != 1)) goto bad;
            if (rn - i < np) goto bad;
            m = encode1(kind == C_LZMA ? K_LZMA : K_LZMA2, r + i, &S, lmt, in[j], inn[j], out + at, room, NULL, 0);
            i += np;
            if (m == (size_t)-1) { sr_seterr(err, errlen, "sevenzip: the LZMA family does not make a folder again"); goto out; }
        } else if (how == B_KEPT) {
            uint64_t v;
            if (sr_get_v(r, rn, &i, &v) || v > rn - i || v > room) goto bad;
            memcpy(out + at, r + i, (size_t)v); i += (size_t)v; m = (size_t)v;
        } else goto bad;
        at += m;
    }
    if (at != s->n || i != rn) goto bad;
    rc = VG_OK;
    goto out;
bad:
    sr_seterr(err, errlen, "sevenzip: a BCJ2 segment's record does not read");
out:
    bcj2_out_free(&bo);
    return rc;
}

/* the K_BCJ2 record bytes of folder F (its output dec, dn bytes; its packed streams pk, pn[k] bytes each; ends: its
 * files' ends): BCJ2's rule and exceptions, then per packed stream how it is made. NULL (and nothing to free) when
 * BCJ2's encoder does not make it again; -1 in *fail: out of memory. */
static unsigned char *bcj2_record(const folder *F, const unsigned char *pk, const uint64_t *pn, const unsigned char *dec, size_t dn,
                                  const uint64_t *ends, size_t nends, const slist *L, int *bpref, size_t *rn, int nokeep)
{
    unsigned char *co[4], *r = NULL, *chk = NULL;
    const unsigned char *in[4];
    size_t inn[4], ne;
    uint64_t *exc = NULL, all = 0;
    bcj2_out bo;
    memset(&bo, 0, sizeof bo);
    for (uint64_t k = 0; k < F->npk; ++k) all += pn[k];
    if (bcj2_inputs(F, pk, pn, co, in, inn) != 0) goto fail;
    /* the rule with the fewer exceptions (7-Zip's two: every file's size known, or not the first one's) */
    int rule = BCJ2_RULE_FILES;
    bcj2_rule R1 = { BCJ2_RULE_FILES, 0, ends, nends }, R2 = { BCJ2_RULE_FIRST, 0, ends, nends };
    size_t n1 = bcj2_exceptions(dec, dn, &R1, in[3], inn[3], NULL, 0), n2 = bcj2_exceptions(dec, dn, &R2, in[3], inn[3], NULL, 0);
    if (n1 == (size_t)-1) goto fail;
    if (n2 < n1) rule = BCJ2_RULE_FIRST;
    bcj2_rule R = { rule, 0, ends, nends };
    size_t cap = (rule == BCJ2_RULE_FIRST ? n2 : n1) + 1;
    if (!(exc = malloc(cap * sizeof *exc))) goto fail;
    ne = bcj2_exceptions(dec, dn, &R, in[3], inn[3], exc, cap);
    if (ne == (size_t)-1 || ne >= cap) goto fail;
    /* the layout: rule, the files' sizes, the exceptions, the packed streams */
    size_t room = 1 + 10 + 10 * nends + 10 + 10 * ne + 1 + (size_t)F->npk * 32 + (size_t)all;
    if (room > SR_MAX_SEG || !(r = malloc(room)) || !(chk = malloc((size_t)all + 1))) goto fail;
    size_t i = 0;
    i += sr_put_v(r + i, (uint64_t)rule);
    i += sr_put_v(r + i, nends);
    for (size_t k = 0; k < nends; ++k) i += sr_put_v(r + i, ends[k] - (k ? ends[k - 1] : 0));
    i += sr_put_v(r + i, ne);
    for (size_t k = 0; k < ne; ++k) i += sr_put_v(r + i, exc[k] - (k ? exc[k - 1] + 1 : 0));
    size_t ri = 0;
    if (bcj2_rec_encode(r, i, &ri, dec, dn, &bo) != 0 || ri != i) goto fail;
    const unsigned char *mk[4] = { bo.main_, bo.call, bo.jump, bo.rc };
    size_t mkn[4] = { bo.mainn, bo.calln, bo.jumpn, bo.rcn };
    r[i++] = (unsigned char)F->npk;
    uint64_t off = 0;
    for (uint64_t k = 0; k < F->npk; off += pn[k], ++k) {
        int q = -1, j = -1;
        for (int x = 0; x < F->nco; ++x) if (x != F->bpos && F->sc_pk[x] == (int)k) q = x;
        for (int x = 0; x < 4; ++x) if ((q >= 0 && F->src[x] == q) || (q < 0 && F->src[x] == -1 - (int)k)) j = x;
        int same = j >= 0 && mkn[j] == inn[j] && memcmp(mk[j], in[j], inn[j]) == 0, made = 0;
        r[i++] = (unsigned char)(j < 0 ? 0 : j);
        if (same && (q < 0 || F->sc_kind[q] == C_COPY)) { r[i++] = B_RAW; continue; }
        if (same && q >= 0) {
            for (size_t t = 0; t < L->na + L->nb && !made; ++t) {
                size_t st = ((size_t)*bpref + t) % (L->na + L->nb);
                const setting *S = st < L->na ? &L->a[st] : &L->b[st - L->na];
                int kind = F->sc_kind[q] == C_LZMA ? K_LZMA : K_LZMA2;
                if (encode1(kind, F->sc_props[q], S, L->lmt, mk[j], mkn[j], chk, (size_t)pn[k], pk + off, (size_t)pn[k]) != pn[k]) continue;
                r[i++] = B_CODED; r[i++] = (unsigned char)F->sc_kind[q];
                r[i++] = (unsigned char)S->sdk4; r[i++] = (unsigned char)S->algo; r[i++] = (unsigned char)S->bt; r[i++] = (unsigned char)S->hash;
                r[i++] = (unsigned char)S->mt; i += sr_put_v(r + i, (uint64_t)S->fb);
                r[i++] = (unsigned char)F->sc_nprops[q];
                memcpy(r + i, F->sc_props[q], F->sc_nprops[q]); i += F->sc_nprops[q];
                made = 1; *bpref = (int)st;
            }
        }
        if (made) continue;
        if (nokeep) goto fail;   /* (version 6: no stream kept) */
        r[i++] = B_KEPT;
        i += sr_put_v(r + i, pn[k]);
        memcpy(r + i, pk + off, (size_t)pn[k]); i += (size_t)pn[k];
    }
    *rn = i;
    goto done;
fail:
    free(r); r = NULL;
done:
    free(exc); free(chk);
    for (int k = 0; k < 4; ++k) free(co[k]);
    bcj2_out_free(&bo);
    return r;
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if ((s->kind != K_LZMA2 && s->kind != K_LZMA) || s->arg >= NSETTINGS || s->r_n != (s->kind == K_LZMA2 ? 1u : 5u)) {
        sr_seterr(err, errlen, "sevenzip: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

/* (version 2) a filtered kind's record bytes: the coder's properties, then its filter's bcj.h kind */
static int g_check2(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_LZMA2 || s->kind == K_LZMA) return g_check(s, err, errlen);
    if ((s->kind != K_LZMA2_F && s->kind != K_LZMA_F) || s->arg >= NSETTINGS || s->r_n != (s->kind == K_LZMA2_F ? 2u : 6u)) {
        sr_seterr(err, errlen, "sevenzip: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

/* (version 3) and the BCJ2 kind: its record bytes read by its generator */
static int g_check3(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_BCJ2) {
        if (s->arg != 0 || s->r_n < 4) { sr_seterr(err, errlen, "sevenzip: a segment's sizes do not fit its kind"); return VG_ERR; }
        return VG_OK;
    }
    return g_check2(s, err, errlen);
}

static int gen_v(const slist *L, const sr_seg *s, const unsigned char *content, const unsigned char *rec, unsigned char *out, char *err,
                 size_t errlen)
{
    if (s->kind == K_BCJ2) return gen_bcj2(s, content, rec, L->lmt, L->sdkmax, out, err, errlen);
    int kind = (int)s->kind, filter = 0;
    if (kind == K_LZMA2_F || kind == K_LZMA_F || kind == K_PPMD_F) {   /* (version 2) the filter after the properties */
        filter = rec[s->r_n - 1];
        if (filter < VGBCJ_X86 || filter > VGBCJ_ARM64) { sr_seterr(err, errlen, "sevenzip: a segment's filter is not one this version has"); return VG_ERR; }
        kind = kind == K_LZMA2_F ? K_LZMA2 : kind == K_LZMA_F ? K_LZMA : K_PPMD;
    }
    if (s->arg >= L->na) { sr_seterr(err, errlen, "sevenzip: a segment's setting is not one this version has"); return VG_ERR; }
    if (encode(kind, filter, rec, &L->a[s->arg], L->lmt, content, (size_t)s->c_n, out, (size_t)s->n, NULL, 0) != s->n) {
        sr_seterr(err, errlen, "sevenzip: the LZMA family does not make a folder again");
        return VG_ERR;
    }
    return VG_OK;
}

/* versions 1 to 3, and version 4 (its settings: SETTINGS4, the finder's threads for LZMA too) */
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    return gen_v(&L3, s, content, rec, out, err, errlen);
}
static int gen4(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    return gen_v(&L4, s, content, rec, out, err, errlen);
}

/* (version 4) and the PPMd kinds: the coder's five properties (and the filter); an LZMA kind's arg names SETTINGS4 */
static int g_check4(const sr_seg *s, char *err, size_t errlen)
{
    int ok;
    switch (s->kind) {
    case K_PPMD: case K_PPMD_F: ok = s->arg == 0 && s->r_n == (s->kind == K_PPMD ? 5u : 6u); break;
    case K_BCJ2: ok = s->arg == 0 && s->r_n >= 4; break;
    case K_LZMA2: case K_LZMA: ok = s->arg < NSETTINGS4 && s->r_n == (s->kind == K_LZMA2 ? 1u : 5u); break;
    case K_LZMA2_F: case K_LZMA_F: ok = s->arg < NSETTINGS4 && s->r_n == (s->kind == K_LZMA2_F ? 2u : 6u); break;
    default: ok = 0;
    }
    if (!ok) { sr_seterr(err, errlen, "sevenzip: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP = { "sevenzip", { 'V', 'G', 'S', 'E', 'V', 'Z', '0', '1' }, 2, gen, NULL, NULL, g_check };
static const sr_plugin SP2 = { "sevenzip", { 'V', 'G', 'S', 'E', 'V', 'Z', '0', '2' }, 4, gen, NULL, NULL, g_check2 };
static const sr_plugin SP3 = { "sevenzip", { 'V', 'G', 'S', 'E', 'V', 'Z', '0', '3' }, 5, gen, NULL, NULL, g_check3 };
static const sr_plugin SP4 = { "sevenzip", { 'V', 'G', 'S', 'E', 'V', 'Z', '0', '4' }, 7, gen4, NULL, NULL, g_check4 };
/* (version 6) version 4's kinds; an LZMA kind's arg names SETTINGS6, a K_BCJ2 stream's setting may be a max mode */
static int gen6(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    return gen_v(&L6, s, content, rec, out, err, errlen);
}
static int g_check6(const sr_seg *s, char *err, size_t errlen)
{
    if ((s->kind == K_LZMA2 || s->kind == K_LZMA || s->kind == K_LZMA2_F || s->kind == K_LZMA_F) && s->arg >= NSETTINGS6) {
        sr_seterr(err, errlen, "sevenzip: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    if (s->kind == K_LZMA2 || s->kind == K_LZMA) return s->r_n == (s->kind == K_LZMA2 ? 1u : 5u) ? VG_OK : (sr_seterr(err, errlen, "sevenzip: a segment's sizes do not fit its kind"), VG_ERR);
    if (s->kind == K_LZMA2_F || s->kind == K_LZMA_F) return s->r_n == (s->kind == K_LZMA2_F ? 2u : 6u) ? VG_OK : (sr_seterr(err, errlen, "sevenzip: a segment's sizes do not fit its kind"), VG_ERR);
    return g_check4(s, err, errlen);
}
static const sr_plugin SP6 = { "sevenzip", { 'V', 'G', 'S', 'E', 'V', 'Z', '0', '6' }, 7, gen6, NULL, NULL, g_check6 };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int sz_recognise(const vg_reader *c)
{
    unsigned char h[32];
    if (c->size < 32 || sr_rd(c, 0, h, 32) != VG_OK || memcmp(h, "7z\xBC\xAF\x27\x1C", 6) != 0 || h[6] != 0) return 0;
    uint64_t off = rd64(h + 12), len = rd64(h + 20);
    return off <= c->size - 32 && len <= c->size - 32 - off && len > 0;
}

static int list_v(const vg_reader *c, int v2, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sz a;
    if (parse(c, &a, v2, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    char *name = malloc(3 * (a.names_n / 2) + 32);
    if (!l || !name) { sr_seterr(err, errlen, "sevenzip: out of memory"); goto done; }
    uint64_t sub = 0, cat = 0, fat = 0;      /* the next substream, where it is in the content, its folder's end */
    uint64_t fol = 0, left = a.nf ? a.f[0].nsub : 0;
    size_t np = 0;
    for (uint64_t i = 0; i < a.nfiles; ++i) {
        /* its name: UTF-16LE up to a 0 unit */
        size_t k = 0;
        while (np + 1 < a.names_n && (a.names[np] | a.names[np + 1])) {
            unsigned u = (unsigned)a.names[np] | (unsigned)a.names[np + 1] << 8;
            np += 2;
            if (u >= 0xD800 && u < 0xDC00 && np + 1 < a.names_n) {
                unsigned v = (unsigned)a.names[np] | (unsigned)a.names[np + 1] << 8;
                if (v >= 0xDC00 && v < 0xE000) { np += 2; u = 0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00); name[k++] = (char)(0xF0 | u >> 18); name[k++] = (char)(0x80 | (u >> 12 & 63)); name[k++] = (char)(0x80 | (u >> 6 & 63)); name[k++] = (char)(0x80 | (u & 63)); continue; }
            }
            if (u >= 0xD800 && u < 0xE000) u = 0xFFFD;
            if (u < 0x80) name[k++] = (char)u;
            else if (u < 0x800) { name[k++] = (char)(0xC0 | u >> 6); name[k++] = (char)(0x80 | (u & 63)); }
            else { name[k++] = (char)(0xE0 | u >> 12); name[k++] = (char)(0x80 | (u >> 6 & 63)); name[k++] = (char)(0x80 | (u & 63)); }
        }
        np += 2;
        if (!k) k = (size_t)snprintf(name, 32, "#%llu", (unsigned long long)i);
        if (a.empty[i] == 2) continue;   /* (version 2) a folder: implied by its files' paths */
        uint64_t at = 0, n = 0;
        if (!a.empty[i]) {
            while (!left && fol + 1 < a.nf) { fat += a.f[fol].unpack; cat = fat; left = a.f[++fol].nsub; }
            if (!left || sub >= a.nsub) { sr_seterr(err, errlen, "sevenzip: more files with streams than streams"); goto done; }
            n = a.subsize[sub++];
            at = cat;
            cat += n;
            left--;
        }
        if (sr_list_add(l, (const unsigned char *)name, k, at, n, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    free(name);
    sr_list_free(l);
    sz_free(&a);
    return rc;
}

#define SZ_GAP_MSG "sevenzip: folder %llu: no setting here makes its stream again (a plugin gap)"
static int decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    sz a;
    if (parse(c, &a, v2, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR, pref = 0, bpref = 0;
    unsigned char *pk = NULL, *dec = NULL, *chk = NULL;
    const slist *L = v2 >= 4 ? &L6 : v2 >= 3 ? &L4 : &L3;
    const int nokeep = v2 >= 4;   /* (version 6: no fallback, a folder no setting makes again refuses the archive) */
    sr_build *b = sr_build_new(v2 >= 4 ? &SP6 : v2 >= 3 ? &SP4 : v2 >= 2 ? &SP3 : v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    uint64_t at = 32 + a.packpos;
    if (sr_raw(b, c, 0, at, err, errlen) != VG_OK) goto done;
    for (uint64_t i = 0, pi = 0, sub0 = 0; i < a.nf; pi += a.f[i].npk, sub0 += a.f[i].nsub, ++i) {
        const folder *f = &a.f[i];
        size_t pn = (size_t)a.packsize[pi], dn = (size_t)f->unpack;
        if (f->bcj2) {
            /* (version 3) a BCJ2 folder: its packed streams together, kept (their LZMA encoder is not known here) */
            uint64_t all = 0;
            for (uint64_t k = 0; k < f->npk; ++k) all += a.packsize[pi + k];
            free(pk); free(dec);
            pk = malloc((size_t)all + 1); dec = malloc(dn + 1);
            if (!pk || !dec) { sr_seterr(err, errlen, "sevenzip: out of memory"); goto done; }
            if (sr_rd(c, at, pk, (size_t)all) != VG_OK || bcj2_decode_folder(f, pk, a.packsize + pi, dec) != 0) {
                sr_seterr(err, errlen, "sevenzip: folder %llu does not decode", (unsigned long long)i); goto done;
            }
            /* BCJ2's encoder and each stream's coder make the packed streams again (a stream they do not make is kept
             * in the segment's record); else the whole folder kept */
            int made = 0;
            uint64_t *ends = all <= SR_MAX_SEG ? malloc((size_t)(f->nsub + 1) * sizeof *ends) : NULL;
            if (ends) {
                uint64_t e = 0;
                for (uint64_t k = 0; k < f->nsub; ++k) { e += a.subsize[sub0 + k]; ends[k] = e; }
                size_t rn = 0;
                unsigned char *rb = e == dn ? bcj2_record(f, pk, a.packsize + pi, dec, dn, ends, (size_t)f->nsub, L, &bpref, &rn, nokeep) : NULL;
                free(ends);
                if (rb) {
                    int r = sr_check(b, sr_build_count(b), K_BCJ2, 0, pk, all, dec, dn, rb, rn, err, errlen);
                    if (r > 0) r = sr_put(b, K_BCJ2, 0, all, dec, dn, rb, rn, err, errlen) == VG_OK ? 2 : -1;
                    free(rb);
                    if (r < 0) goto done;
                    made = r == 2;
                }
            }
            if (!made && nokeep) { sr_seterr(err, errlen, SZ_GAP_MSG, (unsigned long long)i); goto done; }
            if (!made && sr_keep(b, pk, all, dec, dn, err, errlen) != VG_OK) goto done;
            at += all;
            continue;
        }
        if (f->coder == C_COPY) {
            if (sr_stored(b, c, at, pn, err, errlen) != VG_OK) goto done;
            at += pn;
            continue;
        }
        free(pk); free(dec); free(chk);
        pk = malloc(pn + 1); dec = malloc(dn + 1); chk = malloc(pn + 1);
        if (!pk || !dec || !chk) { sr_seterr(err, errlen, "sevenzip: out of memory"); goto done; }
        if (sr_rd(c, at, pk, pn) != VG_OK || folder_decode(f, pk, pn, dec) != 0) {
            sr_seterr(err, errlen, "sevenzip: folder %llu does not decode", (unsigned long long)i); goto done;
        }
        if (f->coder == C_PPMD) {
            /* (version 4) a PPMd folder: made again by our PPMd encoder at its properties (one way only: no settings) */
            unsigned char rb[6];
            size_t rn = 5;
            memcpy(rb, f->props, 5);
            if (f->filter) rb[rn++] = (unsigned char)f->filter;
            const uint32_t pkind = f->filter ? K_PPMD_F : K_PPMD;
            int r = encode(K_PPMD, f->filter, f->props, &SETTINGS[0], 0, dec, dn, chk, pn, pk, pn) == pn
                    ? sr_check(b, sr_build_count(b), pkind, 0, pk, pn, dec, dn, rb, rn, err, errlen) : 0;
            if (r < 0) goto done;
            if (r) { if (sr_put(b, pkind, 0, pn, dec, dn, rb, rn, err, errlen) != VG_OK) goto done; }
            else if (nokeep) { sr_seterr(err, errlen, SZ_GAP_MSG, (unsigned long long)i); goto done; }
            else if (sr_keep(b, pk, pn, dec, dn, err, errlen) != VG_OK) goto done;
            at += pn;
            continue;
        }
        int kind = f->coder == C_LZMA2 ? K_LZMA2 : K_LZMA, made = 0;
        /* the segment's record bytes: the properties (version 2, a filtered folder: and its filter) */
        unsigned char rb[6];
        size_t rn = f->nprops;
        memcpy(rb, f->props, f->nprops);
        if (f->filter) { rb[rn++] = (unsigned char)f->filter; }
        const int skind = f->filter ? (kind == K_LZMA2 ? K_LZMA2_F : K_LZMA_F) : kind;
        for (size_t k = 0; k < L->na && !made; ++k) {
            uint32_t st = (uint32_t)((pref + k) % L->na);
            /* the setting's stream, stopped at its first difference; then checked as an encoder makes it */
            if (encode(kind, f->filter, f->props, &L->a[st], L->lmt, dec, dn, chk, pn, pk, pn) != pn) continue;
            int r = sr_check(b, sr_build_count(b), (uint32_t)skind, st, pk, pn, dec, dn, rb, rn, err, errlen);
            if (r < 0) goto done;
            if (r) {
                if (sr_put(b, (uint32_t)skind, st, pn, dec, dn, rb, rn, err, errlen) != VG_OK) goto done;
                made = 1; pref = (int)st;
            }
        }
        if (!made && nokeep) { sr_seterr(err, errlen, SZ_GAP_MSG, (unsigned long long)i); goto done; }
        if (!made && sr_keep(b, pk, pn, dec, dn, err, errlen) != VG_OK) goto done;
        at += pn;
    }
    if (at < c->size && sr_raw(b, c, at, c->size - at, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
done:
    free(pk); free(dec); free(chk);
    sr_build_free(b);
    sz_free(&a);
    return rc;
}

static int sz_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 0, fn, user, err, errlen); }
static int sz_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 0, content, record, err, errlen); }
static int sz_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 1, fn, user, err, errlen); }
static int sz_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 1, content, record, err, errlen); }
static uint64_t sz_encoded_size(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP, ct, r, e, el); }
static void *sz_encoder_open(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP, ct, r, e, el); }
static uint64_t sz_encoded_size2(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP2, ct, r, e, el); }
static void *sz_encoder_open2(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP2, ct, r, e, el); }
static int sz_encode(void *enc, uint64_t at, void *buf, size_t n, char *e, size_t el) { return sr_enc_read(enc, at, buf, n, e, el); }
static void sz_encoder_close(void *enc) { sr_enc_close(enc); }
static int sz_list3(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 2, fn, user, err, errlen); }
static int sz_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 2, content, record, err, errlen); }
static uint64_t sz_encoded_size3(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP3, ct, r, e, el); }
static void *sz_encoder_open3(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP3, ct, r, e, el); }
static int sz_list4(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 3, fn, user, err, errlen); }
static int sz_decode4(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 3, content, record, err, errlen); }
static uint64_t sz_encoded_size4(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP4, ct, r, e, el); }
static void *sz_encoder_open4(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP4, ct, r, e, el); }

/* ---- (version 5) an archive whose folders are encrypted, named as such ------------------------------------------------ */

/* Walks one streams info (7zFormat.txt's grammar for any coders: pack info, then the folders) and says whether a folder
 * has the 7zAES coder (06 F1 07 01): 1, 0 when none has, -1 when it does not read. Only the coders are looked at. */
static int folders_aes(cur *c)
{
    unsigned t = c_u8(c);
    if (t == 0x06) {
        (void)c_num(c);
        const uint64_t np = c_count(c, 1, SZ_MAX_FOLDERS);
        for (t = c_u8(c); t && !c->bad; t = c_u8(c)) {
            if (t == 0x09) for (uint64_t i = 0; i < np && !c->bad; ++i) (void)c_num(c);
            else if (t == 0x0A) c_digests(c, np);
            else return -1;
        }
        t = c_u8(c);
    }
    if (c->bad) return -1;
    if (t != 0x07) return 0;
    if (c_u8(c) != 0x0B) return -1;
    const uint64_t nf = c_count(c, 2, SZ_MAX_FOLDERS);
    if (c_u8(c) != 0 || c->bad) return -1;
    for (uint64_t i = 0; i < nf; ++i) {
        const uint64_t nco = c_count(c, 2, 64);
        uint64_t tin = 0, tout = 0;
        if (nco == 0 || c->bad) return -1;
        for (uint64_t k = 0; k < nco; ++k) {
            const unsigned fl = c_u8(c);
            const size_t idn = fl & 15;
            if (c->bad || (fl & 0x80) || idn > c->n - c->i) return -1;
            if (idn == 4 && memcmp(c->p + c->i, "\x06\xF1\x07\x01", 4) == 0) return 1;
            c->i += idn;
            if (fl & 0x10) { tin += c_num(c); tout += c_num(c); } else { tin++; tout++; }
            if (fl & 0x20) c_skip(c, c_num(c));
            if (c->bad || tin > 64 || tout > 64) return -1;
        }
        if (tout == 0 || tin + 1 < tout) return -1;
        for (uint64_t k = 0; k + 1 < tout; ++k) { (void)c_num(c); (void)c_num(c); }
        const uint64_t np = tin - (tout - 1);
        if (np > 1) for (uint64_t k = 0; k < np; ++k) (void)c_num(c);
        if (c->bad) return -1;
    }
    return 0;
}

/* 1 when the archive's encoded header or a folder its header names is 7zAES-encrypted (its key is never looked for) */
static int sz_encrypted(const vg_reader *c)
{
    unsigned char h[32];
    if (c->size < 32 || sr_rd(c, 0, h, 32) != VG_OK || memcmp(h, "7z\xBC\xAF\x27\x1C", 6) != 0) return 0;
    const uint64_t off = rd64(h + 12), len = rd64(h + 20);
    if (off > c->size - 32 || len > c->size - 32 - off || len > SZ_HEADER_MAX || len == 0) return 0;
    unsigned char *hb = malloc((size_t)len);
    if (!hb) return 0;
    int enc = 0;
    if (sr_rd(c, 32 + off, hb, (size_t)len) != VG_OK) goto out;
    cur C = { hb, (size_t)len, 0, 0 };
    if (hb[0] == 0x17) {
        C.i = 1;
        const int r = folders_aes(&C);
        if (r != 0) { enc = r > 0; goto out; }
        /* an encoded header that is not encrypted: decoded as version 4 decodes it, then its own folders looked at */
        sz e;
        memset(&e, 0, sizeof e);
        C.i = 1; C.bad = 0;
        int bad = streams(&C, &e, 3) != 0 || e.nf != 1 || e.npack != 1 || e.f[0].unpack > SZ_HEADER_MAX || e.f[0].unpack == 0
                  || e.packpos > c->size - 32 || e.packsize[0] > c->size - 32 - e.packpos || e.packsize[0] > SZ_HEADER_MAX;
        unsigned char *pk = NULL, *dec = NULL;
        if (!bad) {
            pk = malloc((size_t)e.packsize[0] + 1);
            dec = malloc((size_t)e.f[0].unpack);
            bad = !pk || !dec || sr_rd(c, 32 + e.packpos, pk, (size_t)e.packsize[0]) != VG_OK
                  || folder_decode(&e.f[0], pk, (size_t)e.packsize[0], dec) != 0;
        }
        const uint64_t un = bad ? 0 : e.f[0].unpack;
        free(pk); sz_free(&e);
        if (bad) { free(dec); goto out; }
        free(hb);
        hb = dec;
        C.p = hb; C.n = (size_t)un; C.i = 0; C.bad = 0;
    }
    if (c_u8(&C) != 0x01) goto out;
    unsigned t = c_u8(&C);
    if (t == 0x02) { for (unsigned k = c_u8(&C); k && !C.bad; k = c_u8(&C)) c_skip(&C, c_num(&C)); t = c_u8(&C); }
    if (t == 0x03) { enc = folders_aes(&C) == 1; goto out; }   /* (7-Zip 3.x's additional streams: only they are looked at) */
    if (t == 0x04) enc = folders_aes(&C) == 1;
out:
    free(hb);
    return enc;
}

#define SZ_ENC_MSG "sevenzip: encrypted (7zAES): the key is not known"
static int sz_list5(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (sz_encrypted(c)) { sr_seterr(err, errlen, SZ_ENC_MSG); return VG_ERR; }
    return list_v(c, 3, fn, user, err, errlen);
}
static int sz_decode5(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (sz_encrypted(c)) { sr_seterr(err, errlen, SZ_ENC_MSG); return VG_ERR; }
    return decode_v(c, 3, content, record, err, errlen);
}

/* (version 6) as version 5, with the max modes and no fallback */
static int sz_list6(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (sz_encrypted(c)) { sr_seterr(err, errlen, SZ_ENC_MSG); return VG_ERR; }
    return list_v(c, 4, fn, user, err, errlen);
}
static int sz_decode6(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (sz_encrypted(c)) { sr_seterr(err, errlen, SZ_ENC_MSG); return VG_ERR; }
    return decode_v(c, 4, content, record, err, errlen);
}
static uint64_t sz_encoded_size6(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP6, ct, r, e, el); }
static void *sz_encoder_open6(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP6, ct, r, e, el); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t sz_record_kept(const vg_reader *record);
static uint64_t sz_record_kept6(const vg_reader *record);
static uint64_t sz_record_kept2(const vg_reader *record);
static uint64_t sz_record_kept3(const vg_reader *record);
static uint64_t sz_record_kept4(const vg_reader *record);

const vg_plugin vg_plugin_sevenzip = {
    VG_PLUGIN_ABI,
    "SEVENZIP",
    1,
    "7-Zip archive (.7z) of LZMA, LZMA2 or stored folders: made again by the LZMA SDK 9.20 encoder at 7-Zip's settings",
    sz_recognise,
    sz_list,
    sz_decode,
    sz_encoded_size,
    sz_encoder_open,
    sz_encode,
    sz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sz_record_kept
};

const vg_plugin vg_plugin_sevenzip2 = {
    VG_PLUGIN_ABI,
    "SEVENZIP",
    2,
    "7-Zip archive (.7z) as version 1, and folders of a branch converter (BCJ: x86, PowerPC, IA-64, ARM, ARM-Thumb, SPARC, "
    "ARM64) before LZMA or LZMA2 (7-Zip's executables: the Fallout High Resolution Patch's self-extractor)",
    sz_recognise,
    sz_list2,
    sz_decode2,
    sz_encoded_size2,
    sz_encoder_open2,
    sz_encode,
    sz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sz_record_kept2
};

/* VERSION 3 lists and decodes as version 2, and also reads old-style headers (7-Zip 3.x's, as NetOpSystems' FEAD packages
 * keep them: a 0 after kHeader, kAdditionalStreamsInfo whose decoded data the file names point to as "external", no
 * kEnd after the files info) and BCJ2 folders (bcj2.h: BCJ2 fed by up to three LZMA, LZMA2 or stored coders, each from a
 * packed stream, and packed streams of its own, its range coder's mostly). Its record ("VGSEVZ03") is version 2's with
 * one more coded kind, K_BCJ2 (SEVENZIP 3/BCJ2): a BCJ2 folder's packed streams, back to back, made from its output (the
 * content) by BCJ2's encoder and then each stream's coder. Its record bytes:
 *   varint rule (bcj2.h's: 1 BCJ2_RULE_FILES, 2 BCJ2_RULE_FIRST), varint the folder's number of files, varint each file's
 *   size (they add up to the output); varint the number of exceptions, varint each one (the first one's ordinal, then
 *   each one's gap after the one before less 1);
 *   u8 the number of packed streams, then per packed stream in the folder's packed order: u8 the BCJ2 input it makes (0
 *   main, 1 call, 2 jump, 3 range coder), u8 how: 0 the input itself (packed as it is, or through a stored coder);
 *   1 coded: u8 coder (1 LZMA, 2 LZMA2), u8 pricing (0 SDK 9.20, 1 SDK 4.x), u8 algorithm, u8 binary tree, u8 hash
 *   bytes, u8 finder threads, varint fast bytes, u8 the number of property bytes and the coder's properties;
 *   2 kept: varint n, n bytes.
 * When BCJ2's decisions cannot be made again (a conversion in the last 4 bytes) or the folder is past SR_MAX_SEG, the
 * folder is kept whole (SR_KEEP). Version 3 decodes every archive version 2 decodes to the same content and the same
 * record but for its magic. */
const vg_plugin vg_plugin_sevenzip3 = {
    VG_PLUGIN_ABI,
    "SEVENZIP",
    3,
    "7-Zip archive (.7z) as version 2, and 7-Zip 3.x's old headers (additional streams, external names) and BCJ2 folders",
    sz_recognise,
    sz_list3,
    sz_decode3,
    sz_encoded_size3,
    sz_encoder_open3,
    sz_encode,
    sz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sz_record_kept3
};

/* VERSION 4 lists and decodes as version 3, and also takes PPMd folders (coder 030401: PPMd variant H with 7z's range
 * coder, rar3ppm.h; properties: the model's order, then its memory in bytes, 32 bits little-endian), alone or after a BCJ
 * filter as version 2's filters; and it makes again LZMA streams that 7-Zip coded with its two-thread match finder (7-Zip
 * 4.x and 9.x ran it for LZMA as for LZMA2 whenever they had two threads: the BCJ2 main streams of 12 crack and no-CD
 * archives, a BCJ + LZMA folder), and 7-Zip 4.x's streams in plain folders.
 * Its record ("VGSEVZ04", layout SEVENZIP/4) is version 3's with these changes:
 *   - an LZMA, LZMA2, or filtered segment's arg names an entry of SETTINGS4 (version 3's six, then five more), and an
 *     entry's finder threads (2) apply to LZMA too (Lzma1StepNew2), where versions 1 to 3 run LZMA on one thread whatever
 *     the entry says;
 *   - a K_BCJ2 coded stream's "finder threads" byte likewise applies to LZMA too;
 *   - two more coded kinds: K_PPMD (record bytes: the five properties) and K_PPMD_F (the five properties, then the
 *     filter's bcj.h kind), arg 0: the stream made again by our PPMd encoder from the folder's output, every byte coded
 *     and then the coder flushed (7-Zip's encoder writes no end mark in a .7z). A PPMd stream it does not make again is
 *     kept (SR_KEEP).
 * Version 4 decodes every archive version 3 decodes, to the same content; its records differ where a stream is now made
 * on two threads or by another setting's index. */
const vg_plugin vg_plugin_sevenzip4 = {
    VG_PLUGIN_ABI,
    "SEVENZIP",
    4,
    "7-Zip archive (.7z) as version 3, and PPMd folders (PPMd variant H, made again by our own encoder)",
    sz_recognise,
    sz_list4,
    sz_decode4,
    sz_encoded_size4,
    sz_encoder_open4,
    sz_encode,
    sz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sz_record_kept4
};

/* VERSION 5 lists and decodes exactly as version 4 (its records are version 4's: layout SEVENZIP/4, "VGSEVZ04", closed by
 * version 4's encoder), and refuses an archive that is 7zAES-encrypted with its own words, SZ_ENC_MSG: an encoded header
 * whose folder has the 7zAES coder (06 F1 07 01: 7-Zip's -mhe), or a folder of the header's main or additional streams
 * that has it (Warcraft III's beta patches, war3b_patches.z: BCJ, LZMA2 and 7zAES, the names in the clear). Versions 1
 * to 4 refuse such an archive as one whose header holds what they do not read; an encrypted archive's key is never
 * looked for, and the refusal is what decoders.json's "unreadable" names. (arc-src1, 12-24) */
const vg_plugin vg_plugin_sevenzip5 = {
    VG_PLUGIN_ABI,
    "SEVENZIP",
    5,
    "7-Zip archive (.7z) as version 4 (its records), and 7zAES-encrypted archives refused as encrypted",
    sz_recognise,
    sz_list5,
    sz_decode5,
    sz_encoded_size4,
    sz_encoder_open4,
    sz_encode,
    sz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sz_record_kept4
};

/* VERSION 6 (arc-lzmazoo) lists and decodes as version 5, makes again the LZMA streams of two more settings, the LZMA max
 * modes (SETTINGS6: 7-Zip 2.30 beta 24 to 28's with BT4B and fast bytes 255, FEAD's NoShrink payloads; 7-Zip 3.09 to
 * 4.20's with fast bytes 64), in plain folders and in a BCJ2 folder's streams (a K_BCJ2 coded stream's sdk4 byte 2 or
 * 3), and keeps no fallback: a folder whose stream no setting makes again (or a BCJ2 folder one of whose packed streams
 * no setting makes again) refuses the archive with SZ_GAP_MSG, where versions 1 to 5 keep it (SR_KEEP, B_KEPT). Its
 * record ("VGSEVZ06") is version 4's layout with SETTINGS6's indices; it writes no SR_KEEP and no B_KEPT. */
const vg_plugin vg_plugin_sevenzip6 = {
    VG_PLUGIN_ABI,
    "SEVENZIP",
    6,
    "7-Zip archive (.7z) as version 5, and LZMA in 7-Zip 2.30's and 4.x's max mode; a stream no setting makes refuses the "
    "archive (no fallback)",
    sz_recognise,
    sz_list6,
    sz_decode6,
    sz_encoded_size6,
    sz_encoder_open6,
    sz_encode,
    sz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sz_record_kept6
};

/* ---- record_kept (vgplugin.h): the LZMA, LZMA2 and PPMd kinds (and after a filter) keep only the coder's properties and
 * the filter's kind: exact. A K_BCJ2 segment keeps BCJ2's EXCEPTIONS (the varints that name them) and every packed stream
 * kept as it is (B_KEPT: its bytes); its rule, the files' ends and each coded stream's setting are parameters. SR_KEEP
 * keeps its bytes. ---- */
static uint64_t sz_kept_bcj2(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    unsigned char *r = sr_seg_bytes(s, record);
    if (!r) return UINT64_MAX;
    size_t rn = (size_t)s->r_n, i = 0;
    uint64_t rule, nf, ne, v, kept = 0;
    if (sr_get_v(r, rn, &i, &rule) || sr_get_v(r, rn, &i, &nf) || nf > rn - i) goto bad;
    for (uint64_t k = 0; k < nf; ++k) if (sr_get_v(r, rn, &i, &v)) goto bad;
    if (sr_get_v(r, rn, &i, &ne) || ne > rn - i) goto bad;
    size_t e0 = i;
    for (uint64_t k = 0; k < ne; ++k) if (sr_get_v(r, rn, &i, &v)) goto bad;
    kept += i - e0;                                            /* the exceptions */
    if (i >= rn) goto bad;
    unsigned npk = r[i++];
    if (npk < 1 || npk > 8) goto bad;
    for (unsigned k = 0; k < npk; ++k) {
        if (rn - i < 2) goto bad;
        unsigned how = r[i + 1];
        i += 2;
        if (how == B_RAW) continue;
        if (how == B_CODED) {
            uint64_t fb;
            if (rn - i < 7) goto bad;
            i += 6;
            if (sr_get_v(r, rn, &i, &fb) || i >= rn) goto bad;
            unsigned np = r[i++];
            if (rn - i < np) goto bad;
            i += np;
        } else if (how == B_KEPT) {
            if (sr_get_v(r, rn, &i, &v) || v > rn - i) goto bad;
            kept += v;
            i += (size_t)v;
        } else goto bad;
    }
    if (i != rn) goto bad;
    free(r);
    return kept;
bad:
    free(r);
    return UINT64_MAX;
}
#define SZ_EXACT(n) ((1u << (n)) - 1u)    /* the first n coded kinds: properties (and a filter's kind) only */
static uint64_t sz_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, SZ_EXACT(2), NULL); }
static uint64_t sz_record_kept2(const vg_reader *record) { return sr_record_kept(&SP2, record, SZ_EXACT(4), NULL); }
static uint64_t sz_record_kept3(const vg_reader *record) { return sr_record_kept(&SP3, record, SZ_EXACT(4), sz_kept_bcj2); }
static uint64_t sz_record_kept4(const vg_reader *record)
{
    return sr_record_kept(&SP4, record, SZ_EXACT(4) | 1u << (K_PPMD - SR_CODED) | 1u << (K_PPMD_F - SR_CODED), sz_kept_bcj2);
}
static uint64_t sz_record_kept6(const vg_reader *record)
{
    return sr_record_kept(&SP6, record, SZ_EXACT(4) | 1u << (K_PPMD - SR_CODED) | 1u << (K_PPMD_F - SR_CODED), sz_kept_bcj2);
}
