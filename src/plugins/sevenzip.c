/* sevenzip.c - the SEVENZIP format plugin, version 1 (vgplugin.h): 7-Zip archives (.7z), their folders LZMA, LZMA2 or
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
#include "lzmadec.h"
#include "lzmaenc.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SZ_HEADER_MAX (64u << 20)
#define SZ_MAX_FOLDERS (1u << 20)
enum { K_LZMA2 = SR_CODED, K_LZMA = SR_CODED + 1, K_LZMA2_F = SR_CODED + 2, K_LZMA_F = SR_CODED + 3 };   /* _F: version 2, after a BCJ filter */
enum { C_COPY = 0, C_LZMA = 1, C_LZMA2 = 2 };

/* 7-Zip's settings of the LZMA SDK encoder (its levels; the match finder's threads), in the order decode tries them */
typedef struct setting { int fb, algo, bt, hash, mt; } setting;
static const setting SETTINGS[] = {
    { 64, 1, 1, 4, 2 },   /* -mx7, -mx9 (the default since 7-Zip 9.x for LZMA2: two match finder threads) */
    { 32, 1, 1, 4, 2 },   /* -mx5 */
    { 64, 1, 1, 4, 1 },
    { 32, 1, 1, 4, 1 },
    { 32, 0, 0, 4, 1 },   /* -mx1, -mx3: fast, hash chain */
    { 273, 1, 1, 4, 2 },
};
#define NSETTINGS (sizeof SETTINGS / sizeof SETTINGS[0])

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
} sz;

static void sz_free(sz *a)
{
    free(a->packsize); free(a->f); free(a->subsize); free(a->empty); free(a->names); free(a->hbuf);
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
    return -1;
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
            int fpos = -1;                          /* (version 2) the filter's place among the folder's two coders */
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

static int coder_decode(const folder *f, const unsigned char *in, size_t n, unsigned char *out)
{
    if (f->coder == C_COPY) { if (n != f->unpack) return -1; memcpy(out, in, n); return 0; }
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
    if (t == 0x03) goto bad;   /* additional streams: not read */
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
                if (c_u8(&P) != 0 || P.bad) goto bad;
                a->names_n = P.n - P.i;
                a->names = malloc(a->names_n + 2);
                if (!a->names) goto oom;
                memcpy(a->names, P.p + P.i, a->names_n);
                a->names[a->names_n] = a->names[a->names_n + 1] = 0;
            }
            C.i += (size_t)sz_;
        }
        t = c_u8(&C);
    }
    if (t != 0 || C.bad) goto bad;
    /* the streams' files: as many as the substreams */
    uint64_t withs = 0;
    for (uint64_t i = 0; i < a->nfiles; ++i) withs += !a->empty[i];
    if (withs != a->nsub) goto bad;
    if (a->nf != a->npack) { sr_seterr(err, errlen, "sevenzip: %llu folders over %llu pack streams (one each is read)", (unsigned long long)a->nf, (unsigned long long)a->npack); sz_free(a); return VG_ERR; }
    uint64_t at = 32 + a->packpos;
    if (a->packpos > c->size - 32) goto bad;
    for (uint64_t i = 0; i < a->npack; ++i) {
        if (a->packsize[i] > c->size - at) goto bad;
        at += a->packsize[i];
        if (a->f[i].unpack > SR_MAX_SEG || a->packsize[i] > SR_MAX_SEG) { sr_seterr(err, errlen, "sevenzip: a folder larger than %u bytes", SR_MAX_SEG); sz_free(a); return VG_ERR; }
        if (a->f[i].coder == C_COPY && a->packsize[i] != a->f[i].unpack) goto bad;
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
static size_t encode1(int kind, const unsigned char *props, const setting *S, const unsigned char *d, size_t dn, unsigned char *out,
                      size_t cap, const unsigned char *want, size_t wn);
/* (version 2: a filtered kind's output is converted by its filter first: filter, a bcj.h kind, else 0) */
static size_t encode(int kind, int filter, const unsigned char *props, const setting *S, const unsigned char *d, size_t dn,
                     unsigned char *out, size_t cap, const unsigned char *want, size_t wn)
{
    if (!filter) return encode1(kind, props, S, d, dn, out, cap, want, wn);
    unsigned char *t = malloc(dn ? dn : 1);
    if (!t) return (size_t)-1;
    memcpy(t, d, dn);
    vgbcj_buffer(filter, 0, 1, t, dn);
    size_t r = encode1(kind, props, S, t, dn, out, cap, want, wn);
    free(t);
    return r;
}

static size_t encode1(int kind, const unsigned char *props, const setting *S, const unsigned char *d, size_t dn, unsigned char *out,
                      size_t cap, const unsigned char *want, size_t wn)
{
    if (kind == K_LZMA2) {
        unsigned p = props[0];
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
    if (lzma_sdk920_encode(d, dn, dict, (int)(pr % 9), (int)(pr / 9 % 5), (int)(pr / 45), S->fb, S->algo, S->bt, S->hash, 0, pp, out, &ol) != 0) return (size_t)-1;
    if (memcmp(pp, props, 5) || (want && (ol != wn || memcmp(out, want, ol)))) return (size_t)-1;
    return ol;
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

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    int kind = (int)s->kind, filter = 0;
    if (kind == K_LZMA2_F || kind == K_LZMA_F) {   /* (version 2) the filter after the properties */
        filter = rec[s->r_n - 1];
        if (filter < VGBCJ_X86 || filter > VGBCJ_ARM64) { sr_seterr(err, errlen, "sevenzip: a segment's filter is not one this version has"); return VG_ERR; }
        kind = kind == K_LZMA2_F ? K_LZMA2 : K_LZMA;
    }
    if (encode(kind, filter, rec, &SETTINGS[s->arg], content, (size_t)s->c_n, out, (size_t)s->n, NULL, 0) != s->n) {
        sr_seterr(err, errlen, "sevenzip: the LZMA family does not make a folder again");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP = { "sevenzip", { 'V', 'G', 'S', 'E', 'V', 'Z', '0', '1' }, 2, gen, NULL, NULL, g_check };
static const sr_plugin SP2 = { "sevenzip", { 'V', 'G', 'S', 'E', 'V', 'Z', '0', '2' }, 4, gen, NULL, NULL, g_check2 };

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

static int decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    sz a;
    if (parse(c, &a, v2, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR, pref = 0;
    unsigned char *pk = NULL, *dec = NULL, *chk = NULL;
    sr_build *b = sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    uint64_t at = 32 + a.packpos;
    if (sr_raw(b, c, 0, at, err, errlen) != VG_OK) goto done;
    for (uint64_t i = 0; i < a.nf; ++i) {
        const folder *f = &a.f[i];
        size_t pn = (size_t)a.packsize[i], dn = (size_t)f->unpack;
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
        int kind = f->coder == C_LZMA2 ? K_LZMA2 : K_LZMA, made = 0;
        /* the segment's record bytes: the properties (version 2, a filtered folder: and its filter) */
        unsigned char rb[6];
        size_t rn = f->nprops;
        memcpy(rb, f->props, f->nprops);
        if (f->filter) { rb[rn++] = (unsigned char)f->filter; }
        const int skind = f->filter ? (kind == K_LZMA2 ? K_LZMA2_F : K_LZMA_F) : kind;
        for (size_t k = 0; k < NSETTINGS && !made; ++k) {
            uint32_t st = (uint32_t)((pref + k) % NSETTINGS);
            /* the setting's stream, stopped at its first difference; then checked as an encoder makes it */
            if (encode(kind, f->filter, f->props, &SETTINGS[st], dec, dn, chk, pn, pk, pn) != pn) continue;
            int r = sr_check(b, sr_build_count(b), (uint32_t)skind, st, pk, pn, dec, dn, rb, rn, err, errlen);
            if (r < 0) goto done;
            if (r) {
                if (sr_put(b, (uint32_t)skind, st, pn, dec, dn, rb, rn, err, errlen) != VG_OK) goto done;
                made = 1; pref = (int)st;
            }
        }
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
    0, NULL, NULL, NULL, NULL   /* no side inputs */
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
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
