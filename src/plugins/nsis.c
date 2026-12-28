/* nsis.c - the NSIS format plugin, versions 1 and 2 (vgplugin.h): Nullsoft Scriptable Install System installers and
 * uninstallers (a Windows program, the "exehead" stub, with the installer's data after it). A coded format over
 * segrec.h: the content is the stub, the installer's header (its compiled script) and every file the installer carries,
 * each as it really is; the record keeps the rest and each compressor's settings. It reads no side inputs.
 *
 * THE FORMAT (NSIS's own fileform.h, zlib licence; checked on the real files). After the stub, at an offset that is a
 * multiple of 512, the FIRSTHEADER (28 bytes): u32 flags (1 uninstaller, 2 silent, 4 no CRC check, 8 forced CRC check),
 * u32 0xDEADBEEF, "NullsoftInst", u32 the header's decoded size, u32 the length of everything from the firstheader on
 * (itself, the data and the CRC-32 that ends them). Then either
 *   NON-SOLID: BLOCKS back to back, each u32 n (bit 31: compressed) and n bytes: the header first, then each file's data
 *   (the uninstaller's data is one of them); a compressed block is one stream of the installer's compressor, or
 *   SOLID: one compressed stream of all of it: u32 the header's size, the header, then per file u32 n and its n bytes.
 * then the CRC-32 (4 bytes; kept as it is), then whatever follows (an Authenticode signature). The compressor is one of
 *   zlib      raw deflate (deflate.h UNITS: the zlib family's setting, the model's corrections, or the tokens);
 *   bzip2     NSIS's own fork of bzip2 1.0.0 (bz2x.h, bz2x_compress_nsis: no "BZh", 0x31 alone before a block, 0x17
 *             alone at the end, no CRCs; NSIS 2.0's betas also keep the randomised bit), block size 9;
 *   LZMA      5 property bytes and the stream with its end mark (lzmaenc.h: the LZMA SDK 4.x encoder NSIS links,
 *             normal mode, BT4, 64 fast bytes: CLZMA's settings).
 * A stored block is the file's bytes.
 *
 * CONTENT: the stub (bytes 0 to the firstheader), then NON-SOLID: every block's decoded bytes in order (the header
 * first); SOLID: the stream's decoded bytes (the u32 sizes inside it included: members are ranges of it).
 * MEMBERS: "stub.exe", "header.bin" (the decoded header), and each file's data under the name the header's script gives
 * it (EW_EXTRACTFILE: its output folder from the last SetOutPath, "$INSTDIR/..."; variables as "$NAME", shell folders as
 * "$SHELL<n>", language strings as "$(LS<n>)"); data no extract names: "$DATA/<offset in hex>.bin". Data two extracts
 * share is listed once, under the first name. The header is read only for names: a header this plugin does not read
 * leaves every file under "$DATA".
 *
 * RECORD LAYOUT NSIS/1 (segrec.h, trailer magic "VGNSIS01", no head): SR_STORED the stub; SR_RAW the firstheader;
 * NON-SOLID: per block SR_RAW its u32, then SR_STORED (stored), K_DEFLATE (3: arg = the stream's bytes, record = the
 * unit), K_BZIP2 (4: arg = the block size | 16 when the randomised bit is there; no record bytes), K_LZMA (5: arg = the
 * setting | 256 with an end mark; record = the 5 property bytes) or SR_KEEP (no encoder here makes it); SOLID: one coded
 * segment (or SR_KEEP) for the stream; then SR_RAW for the CRC and everything after it. Settings (K_LZMA's arg): 0 the
 * LZMA SDK 4.x pricing, normal, BT4, 64 fast bytes (NSIS 2.07 and later); 1 the same with the SDK 9.20's pricing.
 *
 * VERSION 2 (arc-lzmazoo; record magic "VGNSIS02", otherwise version 1's layout): version 1's settings and setting 2,
 * the LZMA SDK 4.x's max mode with 64 fast bytes (lzma_sdk4max_encode; 7-Zip 3.09 to 4.20's a=2), which NSIS 2.06's
 * makensis used: glidewrapper's uninstaller's solid stream (9,205 bytes in, an 8 MiB dictionary, an end mark) is made
 * bit for bit. No fallback: a stream that decodes but that no setting (or NSIS's bzip2, or the deflate units) makes again
 * refuses the installer, where version 1 keeps its bytes (SR_KEEP); version 2 writes no SR_KEEP. Each version reads
 * only its own records.
 *
 * Bounds: a coded block or stream of at most SR_MAX_SEG (64 MiB) bytes and as much decoded (a larger one is kept raw
 * and its files not listed), at most 2^20 blocks, the firstheader within 64 MiB after the stub's sections. NSIS 1.x
 * installers (another firstheader), 64-bit headers and LZMA streams with NSIS's x86 filter are not this version's.
 */
#include "bz2x.h"
#include "deflate.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "pehdr.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define WHO "nsis"
#define K_DEFLATE SR_CODED
#define K_BZIP2 (SR_CODED + 1)
#define K_LZMA (SR_CODED + 2)
#define MAXB (1u << 20)
#define FH_SCAN (64u << 20)
#define NS_LZMA_DICT_MAX (64u << 20)

enum { M_STORED = 0, M_DEFLATE = 1, M_BZIP2 = 2, M_LZMA = 3 };

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- buffers --------------------------------------------------------------------------------------------------- */

typedef struct mb { unsigned char *p; size_t n, cap; int oom; } mb;
static int mb_write(void *ctx, const void *b, size_t n)
{
    mb *m = ctx;
    if (m->n + n > m->cap) {
        size_t c = m->cap ? m->cap * 2 : 65536;
        while (c < m->n + n) c *= 2;
        unsigned char *q = realloc(m->p, c);
        if (!q) { m->oom = 1; return VG_ERR; }
        m->p = q; m->cap = c;
    }
    memcpy(m->p + m->n, b, n); m->n += n;
    return VG_OK;
}
typedef struct mr { const unsigned char *p; size_t n; } mr;
static int mr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    mr *m = ctx;
    if (at > m->n || n > m->n - at) return VG_ERR;
    memcpy(buf, m->p + at, n);
    return VG_OK;
}

/* ---- the codecs: decoding a stream in memory -------------------------------------------------------------------- */

/* raw deflate src[0, n): its bytes into *out (malloc'd), *used its stream's bytes. VG_OK or VG_ERR. */
static int inflate_mem(const unsigned char *src, size_t n, unsigned char **out, size_t *on, size_t *used)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return VG_ERR;
    size_t cap = n * 4 + 65536, o = 0;
    unsigned char *b = malloc(cap);
    int r = Z_OK;
    z.next_in = (unsigned char *)src; z.avail_in = (uInt)n;
    while (b && r == Z_OK) {
        if (o == cap) {
            if (cap >= SR_MAX_SEG) { r = Z_DATA_ERROR; break; }
            cap = cap * 2 > SR_MAX_SEG ? SR_MAX_SEG : cap * 2;
            unsigned char *q = realloc(b, cap);
            if (!q) break;
            b = q;
        }
        z.next_out = b + o; z.avail_out = (uInt)(cap - o);
        r = inflate(&z, Z_NO_FLUSH);
        o = cap - z.avail_out;
        if (r == Z_BUF_ERROR && z.avail_out) break;
        if (r == Z_BUF_ERROR) r = Z_OK;
    }
    int ok = b && r == Z_STREAM_END;
    if (ok) { *out = b; *on = o; *used = n - z.avail_in; } else free(b);
    inflateEnd(&z);
    return ok ? VG_OK : VG_ERR;
}

typedef struct memin { const unsigned char *p; size_t n, at; } memin;
static size_t memin_fn(void *user, unsigned char *buf, size_t cap)
{
    memin *m = user;
    size_t k = m->n - m->at < cap ? m->n - m->at : cap;
    memcpy(buf, m->p + m->at, k);
    m->at += k;
    return k;
}

/* NSIS's bzip2 (randbit: NSIS 2.0 beta's framing) */
static int bunzip_mem(const unsigned char *src, size_t n, int randbit, unsigned char **out, size_t *on, size_t *used)
{
    bz2x_dec *d = bz2x_dec_new();
    if (!d) return VG_ERR;
    memin m = { src, n, 0 };
    bz2x_dec_start_nsis(d, memin_fn, &m, 9, randbit);
    size_t cap = n * 4 + 65536, o = 0;
    unsigned char *b = malloc(cap);
    int rc = VG_ERR;
    while (b) {
        if (o == cap) {
            if (cap >= SR_MAX_SEG) break;
            cap = cap * 2 > SR_MAX_SEG ? SR_MAX_SEG : cap * 2;
            unsigned char *q = realloc(b, cap);
            if (!q) break;
            b = q;
        }
        size_t k;
        int r = bz2x_dec_read(d, b + o, cap - o, &k);
        o += k;
        if (r == BZ2X_END) { rc = VG_OK; break; }
        if (r != BZ2X_MORE) break;
    }
    if (rc == VG_OK) { *out = b; *on = o; *used = (size_t)bz2x_dec_used(d); } else free(b);
    bz2x_dec_free(d);
    return rc;
}

/* an LZMA block: 5 property bytes, then the stream to its end mark (or to the input's end) */
static int unlzma_mem(const unsigned char *src, size_t n, unsigned char **out, size_t *on, size_t *used, int *mark)
{
    if (n < 6) return VG_ERR;
    unsigned p0 = src[0];
    uint32_t dict = le32(src + 1);
    if (p0 >= 9 * 5 * 5 || dict > NS_LZMA_DICT_MAX) return VG_ERR;
    size_t cap = n * 8 + 65536;
    if (cap > SR_MAX_SEG) cap = SR_MAX_SEG;
    for (;;) {
        unsigned char *b = malloc(cap);
        if (!b) return VG_ERR;
        size_t ol, u;
        int st;
        if (lzma1_decode_mem(src, src + 5, n - 5, b, cap, LZ1_UNTIL, &ol, &u, &st) != 0) { free(b); return VG_ERR; }
        if (st == LZ1_STATUS_FULL) {
            free(b);
            if (cap >= SR_MAX_SEG) return VG_ERR;
            cap = cap * 4 > SR_MAX_SEG ? SR_MAX_SEG : cap * 4;
            continue;
        }
        if (st != LZ1_STATUS_MARK) { free(b); return VG_ERR; }   /* NSIS's streams end in a mark */
        *out = b; *on = ol; *used = 5 + u; *mark = 1;
        return VG_OK;
    }
}

/* one stream of `method` at src[0, n) */
static int decode_mem(int method, const unsigned char *src, size_t n, unsigned char **out, size_t *on, size_t *used, int *sub)
{
    *sub = 0;
    switch (method) {
    case M_DEFLATE: return inflate_mem(src, n, out, on, used);
    case M_BZIP2:
        if (bunzip_mem(src, n, 0, out, on, used) == VG_OK) return VG_OK;
        *sub = 1;
        return bunzip_mem(src, n, 1, out, on, used);
    case M_LZMA: return unlzma_mem(src, n, out, on, used, sub);
    default: return VG_ERR;
    }
}

/* ---- the encoders ------------------------------------------------------------------------------------------------ */

typedef struct lzset { int sdk4, fb, algo, bt, hb, max; } lzset;
/* the settings: 0 and 1 version 1's, 2 (version 2) the LZMA SDK 4.x's max mode with 64 fast bytes (NSIS 2.06) */
static const lzset LZSET[] = { { 1, 64, 1, 1, 4, 0 }, { 0, 64, 1, 1, 4, 0 }, { 1, 64, 1, 1, 4, 1 } };
#define NLZSET1 2u
#define NLZSET2 3u

/* the LZMA block of setting s (end mark em) and properties props made from c[0, cn) into out (n bytes exactly): VG_OK
 * when it is n bytes long */
static int lzma_make(const lzset *s, int em, const unsigned char *props, const unsigned char *c, size_t cn, unsigned char *out,
                     size_t n)
{
    if (n < 5) return VG_ERR;
    unsigned p0 = props[0];
    uint32_t dict = le32(props + 1);
    if (p0 >= 225 || dict > NS_LZMA_DICT_MAX) return VG_ERR;
    size_t cap = n - 5 + 64;
    unsigned char *tmp = malloc(cap);
    if (!tmp) return VG_ERR;
    size_t ol = cap;
    uint8_t pr[5];
    int r = s->max ? lzma_sdk4max_encode(c, cn, dict, (int)(p0 % 9), (int)(p0 / 9 % 5), (int)(p0 / 45), s->fb, em, pr, tmp, &ol)
          : s->sdk4 ? lzma_sdk4_encode(c, cn, dict, (int)(p0 % 9), (int)(p0 / 9 % 5), (int)(p0 / 45), s->fb, s->algo, s->bt, s->hb, em, pr, tmp, &ol)
                    : lzma_sdk920_encode(c, cn, dict, (int)(p0 % 9), (int)(p0 / 9 % 5), (int)(p0 / 45), s->fb, s->algo, s->bt, s->hb, em, pr, tmp, &ol);
    int ok = r == 0 && ol == n - 5;
    if (ok) { memcpy(out, props, 5); memcpy(out + 5, tmp, ol); }
    free(tmp);
    return ok ? VG_OK : VG_ERR;
}

/* ---- the generator ----------------------------------------------------------------------------------------------- */

typedef struct gst { vgu_cursor *cur; bz2x_enc *bz; } gst;
static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    gst *g = calloc(1, sizeof *g);
    if (g && !(g->cur = vgu_cursor_new())) { free(g); g = NULL; }
    if (!g) sr_seterr(err, errlen, WHO ": out of memory");
    return g;
}
static void g_free(void *s)
{
    gst *g = s;
    if (g) { vgu_cursor_free(g->cur); bz2x_enc_free(g->bz); free(g); }
}
static int g_check_v(const sr_seg *s, uint32_t nset, char *err, size_t errlen)
{
    int ok = 0;
    if (s->kind == K_DEFLATE) ok = s->arg != 0 && s->arg <= s->n && s->r_n != 0;
    else if (s->kind == K_BZIP2) ok = (s->arg & 15) >= 1 && (s->arg & 15) <= 9 && (s->arg >> 4) <= 1 && s->r_n == 0;
    else if (s->kind == K_LZMA) ok = (s->arg & 255) < nset && (s->arg >> 8) <= 1 && s->r_n == 5;
    if (!ok) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int g_check(const sr_seg *s, char *err, size_t errlen) { return g_check_v(s, NLZSET1, err, errlen); }
static int g_check2(const sr_seg *s, char *err, size_t errlen) { return g_check_v(s, NLZSET2, err, errlen); }
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gst *g = state;
    if (s->kind == K_DEFLATE) {
        mr mc = { content, (size_t)s->c_n }, mrr = { rec, (size_t)s->r_n };
        vg_reader rc = { &mc, s->c_n, mr_read }, rr = { &mrr, s->r_n, mr_read };
        vgu_unit u;
        memset(&u, 0, sizeof u);
        u.rec_at = 0; u.rec_end = s->r_n; u.content_at = 0; u.content_n = s->c_n; u.n = s->n; u.used = s->arg;
        char why[256];
        if (vgu_check(g->cur, &rr, 0, s->r_n, why, sizeof why) != VG_OK || vgu_cursor_open(g->cur, &rc, &rr, &u, why, sizeof why) != VG_OK ||
            vgu_cursor_read(g->cur, 0, out, (size_t)s->n, why, sizeof why) != VG_OK) {
            sr_seterr(err, errlen, WHO ": a deflate stream is not made again: %s", why);
            return VG_ERR;
        }
        return VG_OK;
    }
    if (s->kind == K_BZIP2) {
        if (!g->bz && !(g->bz = bz2x_enc_new())) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
        size_t cap = BZ2X_BOUND(s->c_n) + 64;
        unsigned char *tmp = malloc(cap);
        if (!tmp) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
        size_t zn = bz2x_compress_nsis(g->bz, tmp, cap, content, (size_t)s->c_n, s->arg & 15, (int)(s->arg >> 4));
        int ok = zn == s->n;
        if (ok) memcpy(out, tmp, zn);
        free(tmp);
        if (!ok) { sr_seterr(err, errlen, WHO ": NSIS's bzip2 does not make a stream again"); return VG_ERR; }
        return VG_OK;
    }
    if (s->kind == K_LZMA) {
        if (lzma_make(&LZSET[s->arg & 255], (int)(s->arg >> 8), rec, content, (size_t)s->c_n, out, (size_t)s->n) != VG_OK) {
            sr_seterr(err, errlen, WHO ": the LZMA encoder does not make a stream again");
            return VG_ERR;
        }
        return VG_OK;
    }
    sr_seterr(err, errlen, WHO ": a segment of an unknown kind");
    return VG_ERR;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'N', 'S', 'I', 'S', '0', '1' }, 3, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { WHO, { 'V', 'G', 'N', 'S', 'I', 'S', '0', '2' }, 3, gen, g_new, g_free, g_check2 };

/* ---- the installer's layout ------------------------------------------------------------------------------------- */

typedef struct nblk { uint64_t at, n; int comp; } nblk;   /* a non-solid block: its payload (after its u32) */
typedef struct nsarc {
    uint64_t fh, al, hl;          /* the firstheader's place; the length it states; the header's size */
    uint32_t flags;
    int solid, method;
    uint64_t end;                 /* where the data parsed ends (the CRC and the rest after it: raw) */
    nblk *b;                      /* NON-SOLID: the blocks, the header's first */
    size_t nb;
    uint64_t sn;                  /* SOLID: the stream's bytes */
} nsarc;

static void nsarc_free(nsarc *A) { free(A->b); memset(A, 0, sizeof *A); }

/* the firstheader: VG_OK with A's fh, flags, hl and al */
static int find_fh(const vg_reader *c, nsarc *A)
{
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK;
    uint64_t E = pi->end;
    free(pi);
    if (!ok || E >= c->size) return VG_ERR;
    uint64_t at = E / 512 * 512, lim = c->size - E > FH_SCAN ? E + FH_SCAN : c->size;
    for (; at + 28 <= lim; at += 512) {
        unsigned char h[28];
        if (sr_rd(c, at, h, 28) != VG_OK) return VG_ERR;
        if (le32(h + 4) != 0xDEADBEEFu || memcmp(h + 8, "NullsoftInst", 12) != 0) continue;
        uint32_t fl = le32(h), hl = le32(h + 20), al = le32(h + 24);
        if (fl > 15 || al < 32 || al > c->size - at || at < 512) return VG_ERR;
        A->fh = at; A->flags = fl; A->hl = hl; A->al = al;
        return VG_OK;
    }
    return VG_ERR;
}

/* reads a range into a fresh buffer */
static unsigned char *grab(const vg_reader *c, uint64_t at, uint64_t n)
{
    if (n > SR_MAX_SEG) return NULL;
    unsigned char *p = malloc(n ? (size_t)n : 1);
    if (p && sr_rd(c, at, p, (size_t)n) != VG_OK) { free(p); p = NULL; }
    return p;
}

/* the compressor of a compressed block or stream at `p` (its first bytes): a guess checked by decoding */
static int guess_method(const unsigned char *p, size_t n)
{
    if (n >= 5 && p[0] < 225 && p[0] == 0x5D) return M_LZMA;
    if (n >= 2 && p[0] == 0x31) return M_BZIP2;
    return M_DEFLATE;
}

/* the non-solid blocks from the data's start: VG_OK when they walk to the end (the CRC, or nothing, left) */
static int walk_blocks(const vg_reader *c, nsarc *A)
{
    uint64_t p = A->fh + 28, end = A->fh + A->al;
    size_t cap = 0;
    A->nb = 0;
    while (p < end) {
        if (A->nb && (end - p == 4)) break;                         /* the CRC */
        if (end - p < 4) return VG_ERR;
        unsigned char u[4];
        if (sr_rd(c, p, u, 4) != VG_OK) return VG_ERR;
        uint32_t v = le32(u);
        uint64_t n = v & 0x7fffffffu;
        if (n > end - p - 4 || A->nb >= MAXB) return VG_ERR;
        if (A->nb == cap) {
            cap = cap ? cap * 2 : 64;
            nblk *q = realloc(A->b, cap * sizeof *q);
            if (!q) return VG_ERR;
            A->b = q;
        }
        A->b[A->nb].at = p + 4; A->b[A->nb].n = n; A->b[A->nb].comp = (int)(v >> 31);
        A->nb++;
        p += 4 + n;
    }
    if (!A->nb) return VG_ERR;
    A->end = p;
    return VG_OK;
}

/* decodes block i of a non-solid installer (method A->method): VG_OK with its bytes */
static int block_bytes(const vg_reader *c, const nsarc *A, size_t i, unsigned char **out, size_t *on)
{
    const nblk *k = &A->b[i];
    unsigned char *s = grab(c, k->at, k->n);
    if (!s) return VG_ERR;
    if (!k->comp) { *out = s; *on = (size_t)k->n; return VG_OK; }
    size_t used;
    int sub, r = decode_mem(A->method, s, (size_t)k->n, out, on, &used, &sub);
    free(s);
    return r;
}

static int read_nsis(const vg_reader *c, nsarc *A)
{
    memset(A, 0, sizeof *A);
    if (find_fh(c, A) != VG_OK) return VG_ERR;
    uint64_t D = A->fh + 28, end = A->fh + A->al;
    /* NON-SOLID: the blocks walk to the end and the header block decodes to its stated size */
    if (walk_blocks(c, A) == VG_OK && (A->b[0].comp ? 1 : A->b[0].n == A->hl)) {
        /* the compressor, from the first compressed block */
        A->method = M_STORED;
        for (size_t i = 0; i < A->nb; ++i) {
            if (!A->b[i].comp || A->b[i].n == 0) continue;
            unsigned char h[8];
            size_t k = A->b[i].n < 8 ? (size_t)A->b[i].n : 8;
            if (sr_rd(c, A->b[i].at, h, k) != VG_OK) { nsarc_free(A); return VG_ERR; }
            A->method = guess_method(h, k);
            break;
        }
        int ok = 1;
        if (A->b[0].comp) {
            unsigned char *o = NULL;
            size_t on = 0;
            ok = A->b[0].n <= SR_MAX_SEG && block_bytes(c, A, 0, &o, &on) == VG_OK && on == A->hl;
            free(o);
        }
        if (ok) { A->solid = 0; return VG_OK; }
    }
    free(A->b); A->b = NULL; A->nb = 0;
    /* SOLID: one stream whose first u32 is the header's size */
    uint64_t n = end - D;
    if (n > SR_MAX_SEG || n < 8) return VG_ERR;
    unsigned char *s = grab(c, D, n);
    if (!s) return VG_ERR;
    A->method = guess_method(s, (size_t)n);
    unsigned char *o = NULL;
    size_t on = 0, used = 0;
    int sub, ok = decode_mem(A->method, s, (size_t)n, &o, &on, &used, &sub) == VG_OK && on >= 4 && le32(o) == A->hl && A->hl <= on - 4;
    free(s); free(o);
    if (!ok) { memset(A, 0, sizeof *A); return VG_ERR; }
    A->solid = 1; A->sn = used; A->end = D + used;
    return VG_OK;
}

/* ---- names from the header ---------------------------------------------------------------------------------------- */

typedef struct dref { uint64_t off; size_t name_at, name_n; } dref;   /* a data offset and the name an extract gives it */
typedef struct names { char *s; size_t n, cap; dref *r; size_t nr, capr; int oom; } names;

static void nm_put(names *N, const char *p, size_t k)
{
    if (N->n + k > N->cap) {
        size_t c = N->cap ? N->cap * 2 : 4096;
        while (c < N->n + k) c *= 2;
        char *q = realloc(N->s, c);
        if (!q) { N->oom = 1; return; }
        N->s = q; N->cap = c;
    }
    memcpy(N->s + N->n, p, k); N->n += k;
}

static const char *const VARS[] = { "CMDLINE", "INSTDIR", "OUTDIR", "EXEDIR", "LANGUAGE", "TEMP", "PLUGINSDIR", "EXEPATH",
                                    "EXEFILE", "HWNDPARENT", "_CLICK", "_OUTDIR" };

typedef struct hdr { const unsigned char *h; size_t n; uint64_t str_at, str_n; int uni, v3; } hdr;

/* the string at `off` of the string table as UTF-8 into N (at most 1024 characters) */
static void str_at(const hdr *H, uint32_t off, names *N)
{
    uint64_t at = H->uni ? H->str_at + 2ull * off : H->str_at + off, lim = H->str_at + H->str_n;
    char tmp[64];
    for (int k = 0; k < 1024 && at < lim; ++k) {
        unsigned ch;
        if (H->uni) { if (at + 2 > lim) break; ch = (unsigned)H->h[at] | (unsigned)H->h[at + 1] << 8; at += 2; }
        else ch = H->h[at++];
        if (ch == 0) break;
        unsigned lang = H->uni ? 0xE003 : H->v3 ? 1 : 255, shell = H->uni ? 0xE002 : H->v3 ? 2 : 254, var = H->uni ? 0xE001 : H->v3 ? 3 : 253,
                 skip = H->uni ? 0xE000 : H->v3 ? 4 : 252;
        if (ch == lang || ch == shell || ch == var || ch == skip) {
            unsigned a, b;
            if (H->uni) { if (at + 2 > lim) break; a = H->h[at]; b = H->h[at + 1]; at += 2; }
            else { if (at + 2 > lim) break; a = H->h[at]; b = H->h[at + 1]; at += 2; }
            if (ch == skip) { ch = H->uni ? (a | b << 8) : a; if (!H->uni) at--; goto plain; }
            unsigned v = H->uni ? ((a | b << 8) & 0x7fff) : ((b & 0x7f) << 7 | (a & 0x7f));
            int k2;
            if (ch == var) {
                if (v < 10) k2 = snprintf(tmp, sizeof tmp, "$%u", v);
                else if (v < 20) k2 = snprintf(tmp, sizeof tmp, "$R%u", v - 10);
                else if (v < 32) k2 = snprintf(tmp, sizeof tmp, "$%s", VARS[v - 20]);
                else k2 = snprintf(tmp, sizeof tmp, "$_%u_", v);
            } else if (ch == shell) k2 = snprintf(tmp, sizeof tmp, "$SHELL%u", H->uni ? (a | b << 8) & 0xff : a);
            else k2 = snprintf(tmp, sizeof tmp, "$(LS%u)", v);
            nm_put(N, tmp, (size_t)k2);
            continue;
        }
    plain:
        if (H->uni) {
            if (ch < 0x80) { tmp[0] = (char)ch; nm_put(N, tmp, 1); }
            else if (ch < 0x800) { tmp[0] = (char)(0xC0 | ch >> 6); tmp[1] = (char)(0x80 | (ch & 63)); nm_put(N, tmp, 2); }
            else {
                if (ch >= 0xD800 && ch < 0xE000) ch = 0xFFFD;
                tmp[0] = (char)(0xE0 | ch >> 12); tmp[1] = (char)(0x80 | (ch >> 6 & 63)); tmp[2] = (char)(0x80 | (ch & 63));
                nm_put(N, tmp, 3);
            }
        } else { tmp[0] = (char)ch; nm_put(N, tmp, 1); }   /* (bytes as they are: sr_list reads non-UTF-8 as Windows-1252) */
    }
}

/* The names the header's extracts give the data offsets in offs[0, no) (sorted): into N->r. Nothing when the header
 * does not read as an NSIS 2 / 3 header. */
static void header_names(const unsigned char *h, size_t n, const uint64_t *offs, size_t no, names *N)
{
    if (n < 4 + 8 * 8) return;
    uint32_t ent_at = le32(h + 4 + 8 * 2), ent_n = le32(h + 4 + 8 * 2 + 4);
    uint32_t str_at0 = le32(h + 4 + 8 * 3), lang_at = le32(h + 4 + 8 * 4);
    if (ent_at > n || ent_n > (n - ent_at) / 28 || str_at0 >= n || lang_at <= str_at0 || lang_at > n) return;
    hdr H = { h, n, str_at0, lang_at - str_at0, 0, 0 };
    /* Unicode: the table's odd bytes mostly zero (its codes are U+E000 skip, U+E001 variable, U+E002 shell folder, U+E003
     * language string, each followed by a unit). ANSI: NSIS 3's codes are 1 language, 2 shell, 3 variable, 4 skip, NSIS
     * 2's 255, 254, 253, 252: whichever variable code is followed more often by a CODE_SHORT (two bytes, high bits set) */
    {
        size_t z = 0, k = 0;
        for (uint64_t i = H.str_at + 1; i < H.str_at + H.str_n && k < 512; i += 2, ++k) z += h[i] == 0;
        H.uni = k >= 8 && z * 10 >= k * 7;
        if (H.uni) H.v3 = 1;
        else {
            size_t c2 = 0, c3 = 0;
            for (uint64_t i = H.str_at; i + 2 < H.str_at + H.str_n; ++i) {
                if ((h[i + 1] & 0x80) && (h[i + 2] & 0x80)) { c2 += h[i] == 253; c3 += h[i] == 3; }
            }
            H.v3 = c3 > c2;
        }
    }
    uint64_t smax = H.uni ? H.str_n / 2 : H.str_n;
    /* the extract opcode: the one whose entries name the most data offsets (20 in NSIS's default build) */
    int best = -1;
    size_t bestc = 0;
    static const int CAND[] = { 20, 19, 21, 22, 18, 23 };
    unsigned char *seen = calloc(no ? no : 1, 1);
    if (!seen) { N->oom = 1; return; }
    for (size_t ci = 0; ci < sizeof CAND / sizeof CAND[0]; ++ci) {
        size_t cnt = 0;
        memset(seen, 0, no ? no : 1);
        for (uint32_t e = 0; e < ent_n; ++e) {
            const unsigned char *q = h + ent_at + 28ull * e;
            uint32_t so = le32(q + 8);
            if ((int)le32(q) != CAND[ci] || so >= smax) continue;
            uint64_t sat = H.uni ? H.str_at + 2ull * so : H.str_at + so;
            if (h[sat] == 0 && (!H.uni || h[sat + 1] == 0)) continue;   /* (an extract names its file) */
            uint64_t off = le32(q + 12);
            size_t lo = 0, hi = no;
            while (lo < hi) { size_t m = (lo + hi) / 2; if (offs[m] < off) lo = m + 1; else hi = m; }
            if (lo < no && offs[lo] == off && !seen[lo]) { seen[lo] = 1; cnt++; }
        }
        if (cnt > bestc) { bestc = cnt; best = CAND[ci]; }   /* (the most distinct data named; a tie keeps the likelier) */
    }
    free(seen);
    if (best < 0) return;
    int mkdir = best - 9;            /* EW_CREATEDIR: nine before EW_EXTRACTFILE in every build */
    size_t od_at = 0, od_n = 0;      /* the output folder (SetOutPath) in N->s */
    int have_od = 0;
    for (uint32_t e = 0; e < ent_n && !N->oom; ++e) {
        const unsigned char *q = h + ent_at + 28ull * e;
        int w = (int)le32(q);
        if (w == mkdir && le32(q + 8) != 0 && le32(q + 4) < smax) {
            od_at = N->n;
            str_at(&H, le32(q + 4), N);
            od_n = N->n - od_at;
            have_od = 1;
            continue;
        }
        if (w != best || le32(q + 8) >= smax) continue;
        uint64_t off = le32(q + 12);
        size_t lo = 0, hi = no;
        while (lo < hi) { size_t m = (lo + hi) / 2; if (offs[m] < off) lo = m + 1; else hi = m; }
        if (lo >= no || offs[lo] != off) continue;
        size_t at = N->n;
        size_t fn_at = N->n;
        str_at(&H, le32(q + 8), N);
        size_t fn_n = N->n - fn_at;
        int absolute = fn_n > 0 && (N->s[fn_at] == '$' || (fn_n > 1 && N->s[fn_at + 1] == ':') || N->s[fn_at] == '\\');
        if (have_od && !absolute && !N->oom) {
            /* the name again after the folder: folder, '\', name */
            char *tmp = malloc(fn_n ? fn_n : 1);
            if (!tmp) { N->oom = 1; return; }
            memcpy(tmp, N->s + fn_at, fn_n);
            N->n = fn_at;
            nm_put(N, N->s + od_at, od_n);
            nm_put(N, "\\", 1);
            nm_put(N, tmp, fn_n);
            free(tmp);
        }
        if (N->oom) return;
        if (N->nr == N->capr) {
            size_t cc = N->capr ? N->capr * 2 : 64;
            dref *r = realloc(N->r, cc * sizeof *r);
            if (!r) { N->oom = 1; return; }
            N->r = r; N->capr = cc;
        }
        N->r[N->nr].off = off; N->r[N->nr].name_at = at; N->r[N->nr].name_n = N->n - at;
        N->nr++;
    }
}

/* ---- listing ------------------------------------------------------------------------------------------------------- */

/* a member per data block: offs[i] its data offset, cat[i] its content offset, sz[i] its size */
static int list_blocks(sr_list *l, const unsigned char *hdrp, size_t hdrn, const uint64_t *offs, const uint64_t *cat,
                       const uint64_t *sz, size_t no, char *err, size_t errlen)
{
    names N;
    memset(&N, 0, sizeof N);
    header_names(hdrp, hdrn, offs, no, &N);
    int rc = VG_ERR;
    char *done = calloc(no ? no : 1, 1);
    if (!done || N.oom) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    for (size_t k = 0; k < N.nr; ++k) {
        size_t lo = 0, hi = no;
        while (lo < hi) { size_t m = (lo + hi) / 2; if (offs[m] < N.r[k].off) lo = m + 1; else hi = m; }
        if (done[lo]) continue;
        done[lo] = 1;
        if (sr_list_add(l, (const unsigned char *)N.s + N.r[k].name_at, N.r[k].name_n, cat[lo], sz[lo], err, errlen) != VG_OK) goto out;
    }
    for (size_t i = 0; i < no; ++i) {
        if (done[i]) continue;
        char nm[48];
        int k = snprintf(nm, sizeof nm, "$DATA/%08llx.bin", (unsigned long long)offs[i]);
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, cat[i], sz[i], err, errlen) != VG_OK) goto out;
    }
    rc = VG_OK;
out:
    free(done); free(N.s); free(N.r);
    return rc;
}

static int nsis_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    nsarc A;
    if (read_nsis(c, &A) != VG_OK) { sr_seterr(err, errlen, WHO ": not an NSIS installer this version reads"); return VG_ERR; }
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    unsigned char *hb = NULL, *s = NULL, *o = NULL;
    uint64_t *offs = NULL, *cat = NULL, *sz = NULL;
    size_t hn = 0, no = 0;
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_list_add(l, (const unsigned char *)"stub.exe", 8, 0, A.fh, err, errlen) != VG_OK) goto out;
    if (!A.solid) {
        if (A.nb > 1 && (!(offs = malloc((A.nb - 1) * sizeof *offs)) || !(cat = malloc((A.nb - 1) * sizeof *cat)) || !(sz = malloc((A.nb - 1) * sizeof *sz)))) {
            sr_seterr(err, errlen, WHO ": out of memory"); goto out;
        }
        uint64_t pos = A.fh, doff = 0;
        for (size_t i = 0; i < A.nb; ++i) {
            const nblk *k = &A.b[i];
            uint64_t dn;
            if (!k->comp) dn = k->n;
            else {
                if (k->n > SR_MAX_SEG) { dn = UINT64_MAX; }
                else {
                    size_t on;
                    if (block_bytes(c, &A, i, &o, &on) != VG_OK) dn = UINT64_MAX;
                    else dn = on;
                    if (i == 0 && dn != UINT64_MAX) { hb = o; hn = on; o = NULL; }
                    free(o); o = NULL;
                }
            }
            if (i == 0 && !k->comp && !(hb = grab(c, k->at, k->n))) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
            if (i == 0) hn = hb ? (size_t)(k->comp ? hn : k->n) : 0;
            if (i == 0) {
                if (sr_list_add(l, (const unsigned char *)"header.bin", 10, pos, dn, err, errlen) != VG_OK) goto out;
            } else if (dn != UINT64_MAX) {
                offs[no] = doff; cat[no] = pos; sz[no] = dn; no++;
            }
            if (i > 0) doff += 4 + k->n;
            if (dn != UINT64_MAX) pos += dn;
        }
    } else {
        uint64_t n = A.sn;
        size_t on, used;
        int sub;
        if (!(s = grab(c, A.fh + 28, n)) || decode_mem(A.method, s, (size_t)n, &o, &on, &used, &sub) != VG_OK) {
            sr_seterr(err, errlen, WHO ": the solid stream does not decode"); goto out;
        }
        uint64_t base = A.fh;
        if (sr_list_add(l, (const unsigned char *)"header.bin", 10, base + 4, A.hl, err, errlen) != VG_OK) goto out;
        hb = malloc(A.hl ? (size_t)A.hl : 1);
        if (!hb) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
        memcpy(hb, o + 4, (size_t)A.hl);
        hn = (size_t)A.hl;
        size_t cap = 0;
        for (uint64_t p = 4 + A.hl; p + 4 <= on;) {
            uint64_t k = le32(o + p) & 0x7fffffffu;
            if (k > on - p - 4) break;
            if (no == cap) {
                cap = cap ? cap * 2 : 64;
                uint64_t *a = realloc(offs, cap * sizeof *a), *b2 = a ? realloc(cat, cap * sizeof *b2) : NULL, *c2 = b2 ? realloc(sz, cap * sizeof *c2) : NULL;
                if (a) offs = a;
                if (b2) cat = b2;
                if (c2) sz = c2;
                if (!a || !b2 || !c2) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
            }
            offs[no] = p - 4 - A.hl; cat[no] = base + p + 4; sz[no] = k; no++;
            p += 4 + k;
        }
    }
    if (list_blocks(l, hb, hn, offs, cat, sz, no, err, errlen) != VG_OK) goto out;
    rc = sr_list_emit(l, fn, user, err, errlen);
out:
    sr_list_free(l);
    free(hb); free(s); free(o); free(offs); free(cat); free(sz);
    nsarc_free(&A);
    return rc;
}

/* ---- decoding ------------------------------------------------------------------------------------------------------ */

/* one coded block or stream [at, at + n): put coded (its stream is `used` bytes of it; the rest after it raw), kept, or
 * (when it does not decode) raw. The stream's decoded bytes are what the content gets. */
static int put_coded(sr_build *b, const vg_reader *c, const nsarc *A, uint64_t at, uint64_t n, vgz_search *zs, int ver, char *err,
                     size_t errlen)
{
    if (n > SR_MAX_SEG) return sr_raw(b, c, at, n, err, errlen);
    unsigned char *s = grab(c, at, n), *o = NULL;
    if (!s) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    size_t on = 0, used = 0;
    int sub = 0, rc = VG_ERR;
    if (decode_mem(A->method, s, (size_t)n, &o, &on, &used, &sub) != VG_OK) { rc = sr_raw(b, c, at, n, err, errlen); goto out; }
    if (A->method == M_DEFLATE) {
        mr m = { s, (size_t)n };
        vg_reader sr = { &m, n, mr_read };
        mb cont = { 0 }, rec = { 0 };
        vg_writer wc = { &cont, mb_write }, wr = { &rec, mb_write };
        vgu_decode_args ua = { &sr, 0, used, SR_MAX_SEG, NULL, 0, &wc, &wr, 0, NULL, NULL, zs, NULL, NULL };
        vgu_decode_result res;
        char why[256];
        int r = 0;
        if (vgu_decode(&ua, &res, why, sizeof why) == VG_OK && !cont.oom && !rec.oom && res.used == used && cont.n == on) {
            r = sr_check(b, sr_build_count(b), K_DEFLATE, (uint32_t)used, s, used, cont.p, cont.n, rec.p, rec.n, err, errlen);
            if (r > 0) r = sr_put(b, K_DEFLATE, (uint32_t)used, used, cont.p, cont.n, rec.p, rec.n, err, errlen) == VG_OK ? 1 : -1;
        }
        free(cont.p); free(rec.p);
        if (r < 0) goto out;
        if (!r && ver >= 2) { sr_seterr(err, errlen, WHO ": a deflate stream the deflate units do not make again (a plugin gap)"); goto out; }
        if (!r && sr_keep(b, s, used, o, on, err, errlen) != VG_OK) goto out;
    } else if (A->method == M_BZIP2) {
        uint32_t arg = 9u | (uint32_t)sub << 4;
        int r = sr_check(b, sr_build_count(b), K_BZIP2, arg, s, used, o, on, NULL, 0, err, errlen);
        if (r < 0) goto out;
        if (r) { if (sr_put(b, K_BZIP2, arg, used, o, on, NULL, 0, err, errlen) != VG_OK) goto out; }
        else if (ver >= 2) { sr_seterr(err, errlen, WHO ": a bzip2 stream NSIS's bzip2 does not make again (a plugin gap)"); goto out; }
        else if (sr_keep(b, s, used, o, on, err, errlen) != VG_OK) goto out;
    } else {
        int r = 0;
        uint32_t arg = 0;
        const uint32_t nset = ver >= 2 ? NLZSET2 : NLZSET1;
        for (uint32_t k = 0; k < nset && !r; ++k) {
            arg = k | (uint32_t)sub << 8;
            r = sr_check(b, sr_build_count(b), K_LZMA, arg, s, used, o, on, s, 5, err, errlen);
            if (r < 0) goto out;
        }
        if (r) { if (sr_put(b, K_LZMA, arg, used, o, on, s, 5, err, errlen) != VG_OK) goto out; }
        else if (ver >= 2) { sr_seterr(err, errlen, WHO ": an LZMA stream no setting here makes again (a plugin gap)"); goto out; }
        else if (sr_keep(b, s, used, o, on, err, errlen) != VG_OK) goto out;
    }
    rc = used < n ? sr_raw(b, c, at + used, n - used, err, errlen) : VG_OK;
out:
    free(s); free(o);
    return rc;
}

static int nsis_decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, int ver, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    nsarc A;
    if (read_nsis(c, &A) != VG_OK) { sr_seterr(err, errlen, WHO ": not an NSIS installer this version reads"); return VG_ERR; }
    int rc = VG_ERR;
    sr_build *b = sr_build_new(ver >= 2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    vgz_search *zs = A.method == M_DEFLATE ? vgz_search_new_flags(VGZ_OLD_ZLIB) : NULL;
    if (!b || (A.method == M_DEFLATE && !zs)) { if (b) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_stored(b, c, 0, A.fh, err, errlen) != VG_OK || sr_raw(b, c, A.fh, 28, err, errlen) != VG_OK) goto out;
    if (!A.solid) {
        for (size_t i = 0; i < A.nb; ++i) {
            const nblk *k = &A.b[i];
            if (sr_raw(b, c, k->at - 4, 4, err, errlen) != VG_OK) goto out;
            if (!k->n) continue;
            if (!k->comp) { if (sr_stored(b, c, k->at, k->n, err, errlen) != VG_OK) goto out; }
            else if (put_coded(b, c, &A, k->at, k->n, zs, ver, err, errlen) != VG_OK) goto out;
        }
    } else if (put_coded(b, c, &A, A.fh + 28, A.sn, zs, ver, err, errlen) != VG_OK) goto out;
    if (A.end < c->size && sr_raw(b, c, A.end, c->size - A.end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
out:
    sr_build_free(b);
    vgz_search_free(zs);
    nsarc_free(&A);
    return rc;
}

static int nsis_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return nsis_decode_v(c, content, record, 1, err, errlen); }
static int nsis_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return nsis_decode_v(c, content, record, 2, err, errlen); }

static int nsis_recognise(const vg_reader *c)
{
    nsarc A;
    memset(&A, 0, sizeof A);
    return find_fh(c, &A) == VG_OK;
}

static uint64_t nsis_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *nsis_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int nsis_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void nsis_encoder_close(void *e) { sr_enc_close(e); }
static uint64_t nsis_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *nsis_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t nsis_record_kept(const vg_reader *record);
static uint64_t nsis_record_kept2(const vg_reader *record);

const vg_plugin vg_plugin_nsis = {
    VG_PLUGIN_ABI, "NSIS", 1,
    "Nullsoft Scriptable Install System installers and uninstallers (NSIS 2 and 3; solid or not; zlib, bzip2 or LZMA): "
    "the stub, the header and every file by the name its script gives it, made again by each compressor's encoder",
    nsis_recognise, nsis_list, nsis_decode, nsis_encoded_size, nsis_encoder_open, nsis_encode, nsis_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = nsis_record_kept
};

/* (arc-lzmazoo) version 2: version 1's paths, LZMA setting 2 (the SDK 4.x's max mode), and no fallback: a stream no
 * encoder here makes again refuses the installer (version 1 keeps it) */
const vg_plugin vg_plugin_nsis2 = {
    VG_PLUGIN_ABI, "NSIS", 2,
    "Nullsoft Scriptable Install System installers and uninstallers (NSIS 2 and 3; solid or not; zlib, bzip2 or LZMA, "
    "LZMA in the SDK 4.x's normal or max mode): the stub, the header and every file by the name its script gives it, made "
    "again by each compressor's encoder; a stream none makes refuses the installer (no fallback)",
    nsis_recognise, nsis_list, nsis_decode2, nsis_encoded_size2, nsis_encoder_open2, nsis_encode, nsis_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = nsis_record_kept2
};

/* ---- record_kept (vgplugin.h): K_DEFLATE's record is a deflate unit (kept unless a family unit); K_BZIP2 (no record
 * bytes) and K_LZMA (the 5 property bytes) are exact; SR_KEEP keeps its bytes ---- */
static uint64_t nsis_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    return s->kind == K_DEFLATE ? sr_unit_kept(s, record, 0, 0) : 0;
}
static uint64_t nsis_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, nsis_kept_seg); }
static uint64_t nsis_record_kept2(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, nsis_kept_seg); }
