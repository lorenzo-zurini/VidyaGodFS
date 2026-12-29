/* vise.c - the VISE format plugin, version 1 (vgplugin.h): MindVision Installer VISE for Windows self-extractors
 * ("ViseMain": Oni's ONISETUP.EXE, Quake III Arena's two update checkers). A coded format over segrec.h: the content is
 * the stub and every file the archive carries, as it really is; the record keeps the rest. It reads no side inputs.
 *
 * THE FORMAT (read from the stub's own code, which links zlib's deflate and inflate: its inflate at 0x404e40 in Oni's
 * stub reads 16-bit words and swaps their bytes before it takes their bits, and accepts stored and dynamic blocks only;
 * its deflate reports "Static trees will be used (ERROR)"). After the PE's sections, the archive: "ESIV", a u32, 1 and
 * the archive's length less 8 (or FFFFFFFF), then a small block of 32 to 80 bytes this plugin does not read (it ends
 * with u16 the number of files), then the files back to back, each: u8 the name's length, the name, u32 a date, two u32
 * (a version, or zero), u32 the data's size and the data: a raw deflate stream whose bytes are swapped in pairs (the pair
 * counted from the data's first byte; a last odd byte stays), up to its size (a byte may follow the stream). Then the
 * installer's catalog and script in the clear, to the trailer "ESIV" 00 10 01 00 at the file's end. The catalog's files
 * live in the game's own data, not here.
 *
 * Each file's stream, its pairs swapped back, is a deflate UNIT (deflate.h: the zlib family's setting when zlib makes it
 * again, else the model or its tokens) over the data's range.
 *
 * CONTENT: the stub (stored), then every file's inflated bytes. MEMBERS: "stub.exe" and every file by its name.
 * RECORD LAYOUT VISE/1 (segrec.h, trailer magic "VGVISE01", no head): SR_STORED (the stub), SR_RAW (the archive's
 * header and the block), per file SR_RAW (its header) and K_DEFLATE (3: arg = the stream's bytes; the record the
 * unit's bytes), SR_RAW (the catalog and the trailer). A file whose data does not inflate is SR_RAW and not listed.
 *
 * VERSION 2 (arc-vise, 12-29; RECORD LAYOUT VISE/2, trailer magic "VGVISE02"): no fallback. Each file's stream is made
 * again by VISE's own deflate (vised.h: zlib 1.0's deflate at level 9 with gzip's 15-bit hash, a 32 KiB symbol buffer and
 * no good-match cut, found from the streams) as kind K_VISEZ (4): arg the padding (the data is the stream padded with one
 * zero byte to an even length, then swapped in pairs: arg 1 when that byte is there, else 0), no record bytes. A stream
 * VISE's deflate does not make but the zlib family does keeps VISE 1's path (K_DEFLATE with a family unit: settings and
 * CRCs only); a stream neither makes exactly refuses the installer (no tokens, no model). A file whose data does not
 * inflate (damaged as shipped) is SR_STORED: its bytes as they are, a member of its own. The catalog and script in the
 * clear (everything after the files up to the 8-byte trailer) is SR_STORED too, the member "vise.catalog" (VISE 1 kept it
 * raw in the record: 701 KB of Project IGI's 714 KB record). MEMBERS: "stub.exe", every file by its name (the inflated
 * bytes, or the stored ones), and "vise.catalog". record_kept: 0 (the header, block, file headers and the
 * catalog in the clear are layout), UINT64_MAX when the record does not read.
 *
 * Bounds: at most 4096 files, the block found within 4 KiB of the header, every size inside the file.
 */
#include "deflate.h"
#include "vised.h"
#include "pehdr.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "vise"
#define MAXF 4096u
#define K_DEFLATE SR_CODED
#define VISE2_CATALOG "vise.catalog"   /* VISE 2's member: the catalog and script in the clear (to the trailer) */
#define K_VISEZ (SR_CODED + 1)   /* VISE/2: VISE's own deflate (vised.h); arg the zero pad byte (0 or 1) */

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct vfile { uint64_t hdr, at, n; uint32_t name_n; char name[64]; } vfile;
typedef struct varc { uint64_t E, first; uint32_t nf; vfile *f; uint64_t end; } varc;

/* the files from `p`, nf of them: VG_OK when every one reads */
static int chain(const vg_reader *c, uint64_t p, uint32_t nf, vfile *f, uint64_t lim, uint64_t *end)
{
    for (uint32_t i = 0; i < nf; ++i) {
        unsigned char h[64 + 17];
        if (p >= lim || sr_rd(c, p, h, 1) != VG_OK || h[0] == 0 || h[0] > 63 || p + 1 + h[0] + 16 > lim) return VG_ERR;
        uint32_t L = h[0];
        if (sr_rd(c, p + 1, h + 1, L + 16) != VG_OK) return VG_ERR;
        for (uint32_t k = 0; k < L; ++k) if (h[1 + k] < 0x20 || h[1 + k] > 0x7e) return VG_ERR;
        uint64_t n = le32(h + 1 + L + 12), at = p + 1 + L + 16;
        if (n == 0 || n > lim - at || n > SR_MAX_SEG) return VG_ERR;
        if (f) { f[i].hdr = p; f[i].at = at; f[i].n = n; f[i].name_n = L; memcpy(f[i].name, h + 1, L); f[i].name[L] = 0; }
        p = at + n;
    }
    *end = p;
    return VG_OK;
}

static void varc_free(varc *A) { free(A->f); memset(A, 0, sizeof *A); }

static int read_vise(const vg_reader *c, varc *A)
{
    memset(A, 0, sizeof *A);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK;
    A->E = pi->end;
    free(pi);
    unsigned char h[16], t[8];
    if (!ok || c->size < A->E + 16 + 8 || sr_rd(c, A->E, h, 16) != VG_OK || memcmp(h, "ESIV", 4) != 0 || le32(h + 8) != 1) return VG_ERR;
    if (sr_rd(c, c->size - 8, t, 8) != VG_OK || memcmp(t, "ESIV\0\x10\x01\0", 8) != 0) return VG_ERR;
    uint64_t lim = c->size - 8;
    /* the files begin after the block: right after a u16 count that a chain of that many files follows */
    for (uint64_t p = A->E + 16 + 4; p < A->E + 16 + 4096 && p < lim; ++p) {
        unsigned char cn[2];
        if (sr_rd(c, p - 2, cn, 2) != VG_OK) return VG_ERR;
        uint32_t nf = (uint32_t)cn[0] | (uint32_t)cn[1] << 8;
        uint64_t end;
        if (nf == 0 || nf > MAXF || chain(c, p, nf, NULL, lim, &end) != VG_OK) continue;
        A->f = calloc(nf, sizeof *A->f);
        if (!A->f) return VG_ERR;
        chain(c, p, nf, A->f, lim, &end);
        A->first = p; A->nf = nf; A->end = end;
        return VG_OK;
    }
    return VG_ERR;
}

/* ---- a reader of a range with its bytes swapped in pairs ---------------------------------------------------------- */

typedef struct swr { const vg_reader *c; uint64_t base, n; } swr;
static int sw_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    swr *s = ctx;
    unsigned char *o = buf;
    if (at > s->n || n > s->n - at) return VG_ERR;
    unsigned char tmp[4096 + 2];
    while (n) {
        uint64_t a = at & ~(uint64_t)1;
        size_t k = n + (size_t)(at - a);
        if (k > 4096) k = 4096;
        if (k & 1) k++;                                 /* (whole pairs: a pair's second byte is read with its first) */
        if (a + k > s->n) k = (size_t)(s->n - a);
        if (sr_rd(s->c, s->base + a, tmp, k) != VG_OK) return VG_ERR;
        for (size_t i = 0; i + 1 < k; i += 2) { unsigned char x = tmp[i]; tmp[i] = tmp[i + 1]; tmp[i + 1] = x; }
        size_t take = k - (size_t)(at - a);
        if (take > n) take = n;
        memcpy(o, tmp + (at - a), take);
        o += take; at += take; n -= take;
    }
    return VG_OK;
}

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

/* ---- the generator ----------------------------------------------------------------------------------------------- */

typedef struct gst { vgu_cursor *cur; } gst;
static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    gst *g = calloc(1, sizeof *g);
    if (g && !(g->cur = vgu_cursor_new())) { free(g); g = NULL; }
    if (!g) sr_seterr(err, errlen, WHO ": out of memory");
    return g;
}
static void g_free(void *s) { gst *g = s; if (g) { vgu_cursor_free(g->cur); free(g); } }
static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_DEFLATE || s->arg == 0 || s->arg > s->n || s->r_n == 0) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gst *g = state;
    mr mc = { content, (size_t)s->c_n }, mrr = { rec, (size_t)s->r_n };
    vg_reader rc = { &mc, s->c_n, mr_read }, rr = { &mrr, s->r_n, mr_read };
    vgu_unit u;
    memset(&u, 0, sizeof u);
    u.rec_at = 0; u.rec_end = s->r_n; u.content_at = 0; u.content_n = s->c_n; u.n = s->n; u.used = s->arg;
    char why[256];
    if (vgu_check(g->cur, &rr, 0, s->r_n, why, sizeof why) != VG_OK || vgu_cursor_open(g->cur, &rc, &rr, &u, why, sizeof why) != VG_OK ||
        vgu_cursor_read(g->cur, 0, out, (size_t)s->n, why, sizeof why) != VG_OK) {
        sr_seterr(err, errlen, WHO ": a file's stream is not made again: %s", why);
        return VG_ERR;
    }
    for (size_t k = 0; k + 1 < s->n; k += 2) { unsigned char x = out[k]; out[k] = out[k + 1]; out[k + 1] = x; }
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'V', 'I', 'S', 'E', '0', '1' }, 1, gen, g_new, g_free, g_check };

/* ---- VISE/2 ---- */
static int g_check2(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_DEFLATE) return g_check(s, err, errlen);
    if (s->kind != K_VISEZ || s->arg > 1 || s->arg >= s->n || s->r_n != 0) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind (VISE/2)"); return VG_ERR; }
    return VG_OK;
}
/* the data of a K_VISEZ segment: VISE's stream of the content, the pad byte, swapped in pairs; VG_OK or VG_ERR */
static int visez_make(const unsigned char *content, uint64_t c_n, uint32_t pad, unsigned char *out, uint64_t n)
{
    size_t m = vised_encode(content, (size_t)c_n, out, (size_t)n);
    if (m == SIZE_MAX || m + pad != n) return VG_ERR;
    if (pad) out[m] = 0;
    for (uint64_t k = 0; k + 1 < n; k += 2) { unsigned char x = out[k]; out[k] = out[k + 1]; out[k + 1] = x; }
    return VG_OK;
}
static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    if (s->kind == K_DEFLATE) return gen(state, src, i, s, content, rec, out, err, errlen);
    if (visez_make(content, s->c_n, s->arg, out, s->n) != VG_OK) { sr_seterr(err, errlen, WHO ": a file's stream is not made again by VISE's deflate"); return VG_ERR; }
    return VG_OK;
}
static const sr_plugin SP2 = { WHO, { 'V', 'G', 'V', 'I', 'S', 'E', '0', '2' }, 2, gen2, g_new, g_free, g_check2 };

/* one file's data as a unit: VG_OK with its content, record and stream length, or VG_ERR (not a stream) */
static int unit(const vg_reader *c, const vfile *f, vgz_search *zs, mb *cont, mb *rec, uint64_t *used, int *kind)
{
    swr s = { c, f->at, f->n };
    vg_reader sr = { &s, f->n, sw_read };
    vg_writer wc = { cont, mb_write }, wr = { rec, mb_write };
    vgu_decode_args ua = { &sr, 0, f->n, SR_MAX_SEG, NULL, 0, &wc, &wr, 0, NULL, NULL, zs, NULL, NULL };
    vgu_decode_result res;
    char why[256];
    cont->n = rec->n = 0;
    if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK || cont->oom || rec->oom) { if (getenv("VISE_DEBUG")) fprintf(stderr, "vise: %s: %s\n", f->name, why); return VG_ERR; }
    *used = res.used;
    if (kind) *kind = res.kind;
    return VG_OK;
}

static int vise_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    varc A;
    if (read_vise(c, &A) != VG_OK) { sr_seterr(err, errlen, WHO ": not a VISE installer (ESIV)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    mb cont = { 0 }, rec = { 0 };
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_list_add(l, (const unsigned char *)"stub.exe", 8, 0, A.E, err, errlen) != VG_OK) goto out;
    uint64_t cat = A.E;
    for (uint32_t i = 0; i < A.nf; ++i) {
        uint64_t used;
        if (unit(c, &A.f[i], NULL, &cont, &rec, &used, NULL) != VG_OK) continue;
        if (sr_list_add(l, (const unsigned char *)A.f[i].name, A.f[i].name_n, cat, cont.n, err, errlen) != VG_OK) goto out;
        cat += cont.n;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
out:
    sr_list_free(l);
    free(cont.p); free(rec.p);
    varc_free(&A);
    return rc;
}

static int vise_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    varc A;
    if (read_vise(c, &A) != VG_OK) { sr_seterr(err, errlen, WHO ": not a VISE installer (ESIV)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    vgz_search *zs = vgz_search_new();
    mb cont = { 0 }, rec = { 0 };
    unsigned char *orig = NULL;
    if (!b || !zs) { if (b) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_stored(b, c, 0, A.E, err, errlen) != VG_OK) goto out;
    if (sr_raw(b, c, A.E, A.first - A.E, err, errlen) != VG_OK) goto out;
    for (uint32_t i = 0; i < A.nf; ++i) {
        const vfile *f = &A.f[i];
        if (sr_raw(b, c, f->hdr, f->at - f->hdr, err, errlen) != VG_OK) goto out;
        uint64_t used;
        int r = 0;
        if (unit(c, f, zs, &cont, &rec, &used, NULL) == VG_OK && used <= UINT32_MAX) {
            free(orig);
            if (!(orig = malloc((size_t)f->n)) || sr_rd(c, f->at, orig, (size_t)f->n) != VG_OK) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
            r = sr_check(b, sr_build_count(b), K_DEFLATE, (uint32_t)used, orig, f->n, cont.p, cont.n, rec.p, rec.n, err, errlen);
            if (r < 0) goto out;
        }
        if (r) { if (sr_put(b, K_DEFLATE, (uint32_t)used, f->n, cont.p, cont.n, rec.p, rec.n, err, errlen) != VG_OK) goto out; }
        else if (sr_raw(b, c, f->at, f->n, err, errlen) != VG_OK) goto out;
    }
    if (sr_raw(b, c, A.end, c->size - A.end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
out:
    sr_build_free(b);
    vgz_search_free(zs);
    free(cont.p); free(rec.p); free(orig);
    varc_free(&A);
    return rc;
}

/* ---- VISE 2: exact or refused ---------------------------------------------------------------------------------- */

static int vise2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    varc A;
    if (read_vise(c, &A) != VG_OK) { sr_seterr(err, errlen, WHO ": not a VISE installer (ESIV)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    mb cont = { 0 }, rec = { 0 };
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_list_add(l, (const unsigned char *)"stub.exe", 8, 0, A.E, err, errlen) != VG_OK) goto out;
    uint64_t cat = A.E;
    for (uint32_t i = 0; i < A.nf; ++i) {
        uint64_t used, n = A.f[i].n;
        if (unit(c, &A.f[i], NULL, &cont, &rec, &used, NULL) == VG_OK) n = cont.n;
        if (sr_list_add(l, (const unsigned char *)A.f[i].name, A.f[i].name_n, cat, n, err, errlen) != VG_OK) goto out;
        cat += n;
    }
    /* the installer's catalog and script in the clear, to the trailer */
    if (A.end < c->size - 8 && sr_list_add(l, (const unsigned char *)VISE2_CATALOG, sizeof VISE2_CATALOG - 1, cat, c->size - 8 - A.end, err, errlen) != VG_OK) goto out;
    rc = sr_list_emit(l, fn, user, err, errlen);
out:
    sr_list_free(l);
    free(cont.p); free(rec.p);
    varc_free(&A);
    return rc;
}

static int vise2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    varc A;
    if (read_vise(c, &A) != VG_OK) { sr_seterr(err, errlen, WHO ": not a VISE installer (ESIV)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP2, content, record, NULL, 0, err, errlen);
    vgz_search *zs = vgz_search_new();
    mb cont = { 0 }, rec = { 0 };
    unsigned char *orig = NULL;
    uint64_t own = 0, fam = 0, damaged = 0;
    if (!b || !zs) { if (b) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_stored(b, c, 0, A.E, err, errlen) != VG_OK) goto out;
    if (sr_raw(b, c, A.E, A.first - A.E, err, errlen) != VG_OK) goto out;
    for (uint32_t i = 0; i < A.nf; ++i) {
        const vfile *f = &A.f[i];
        if (sr_raw(b, c, f->hdr, f->at - f->hdr, err, errlen) != VG_OK) goto out;
        uint64_t used;
        /* the stream inflated (no search: its tokens are not kept) */
        if (unit(c, f, NULL, &cont, &rec, &used, NULL) != VG_OK) {
            /* damaged as shipped: its bytes as they are, a member of its own */
            if (sr_stored(b, c, f->at, f->n, err, errlen) != VG_OK) goto out;
            ++damaged;
            continue;
        }
        free(orig);
        if (!(orig = malloc((size_t)f->n)) || sr_rd(c, f->at, orig, (size_t)f->n) != VG_OK) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
        int r = 0;
        uint64_t pad = f->n - used;
        if (pad <= 1 && (used + pad) % 2 == 0) {
            r = sr_check(b, sr_build_count(b), K_VISEZ, (uint32_t)pad, orig, f->n, cont.p, cont.n, NULL, 0, err, errlen);
            if (r < 0) goto out;
            if (r) {
                if (sr_put(b, K_VISEZ, (uint32_t)pad, f->n, cont.p, cont.n, NULL, 0, err, errlen) != VG_OK) goto out;
                ++own;
                continue;
            }
        }
        /* VISE 1's exact path: the zlib family */
        int kind = 0;
        if (unit(c, f, zs, &cont, &rec, &used, &kind) == VG_OK && kind == VGU_FAMILY && used <= UINT32_MAX) {
            r = sr_check(b, sr_build_count(b), K_DEFLATE, (uint32_t)used, orig, f->n, cont.p, cont.n, rec.p, rec.n, err, errlen);
            if (r < 0) goto out;
            if (r) {
                if (sr_put(b, K_DEFLATE, (uint32_t)used, f->n, cont.p, cont.n, rec.p, rec.n, err, errlen) != VG_OK) goto out;
                ++fam;
                continue;
            }
        }
        sr_seterr(err, errlen, WHO ": %s's stream (%llu bytes) is not one VISE's deflate or the zlib family makes exactly (VISE 2 keeps no stream): refused",
                  f->name, (unsigned long long)f->n);
        goto out;
    }
    if (A.end < c->size - 8 && sr_stored(b, c, A.end, c->size - 8 - A.end, err, errlen) != VG_OK) goto out;
    if (sr_raw(b, c, A.end < c->size - 8 ? c->size - 8 : A.end, A.end < c->size - 8 ? 8 : c->size - A.end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, WHO ": %u files: %llu by VISE's deflate, %llu by the zlib family, %llu damaged as shipped (stored); nothing kept",
                  A.nf, (unsigned long long)own, (unsigned long long)fam, (unsigned long long)damaged);
out:
    sr_build_free(b);
    vgz_search_free(zs);
    free(cont.p); free(rec.p); free(orig);
    varc_free(&A);
    return rc;
}

static int vise_recognise(const vg_reader *c)
{
    varc A;
    int ok = read_vise(c, &A) == VG_OK;
    varc_free(&A);
    return ok;
}

static uint64_t vise_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *vise_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int vise_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void vise_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t vise_record_kept(const vg_reader *record);
static uint64_t vise2_record_kept(const vg_reader *record);
static uint64_t vise2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *vise2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, WHO ": a VISE/2 record keeps no stream"); return NULL; }
    return e;
}

const vg_plugin vg_plugin_vise = {
    VG_PLUGIN_ABI, "VISE", 1,
    "MindVision Installer VISE for Windows self-extractors (ESIV: Oni, Quake III Arena's update checkers): the stub and "
    "every file the archive carries (deflate, its bytes swapped in pairs), made again by the zlib family or its tokens",
    vise_recognise, vise_list, vise_decode, vise_encoded_size, vise_encoder_open, vise_encode, vise_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = vise_record_kept
};

/* ---- arc-vise (12-29): VISE 2, VISE's own deflate, no fallback ---- */
const vg_plugin vg_plugin_vise2 = {
    VG_PLUGIN_ABI, "VISE", 2,
    "MindVision Installer VISE for Windows self-extractors (ESIV: Project IGI, Oni, Quake III Arena's update checkers): the stub and "
    "every file the archive carries, each stream made again exactly by VISE's own deflate (vised.h) or the zlib family, else refused; record VISE/2",
    vise_recognise, vise2_list, vise2_decode, vise2_encoded_size, vise2_encoder_open, vise_encode, vise_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = vise2_record_kept
};

/* ---- record_kept (vgplugin.h): a K_DEFLATE segment's record is a deflate unit: kept unless it is a family unit ---- */
static uint64_t vise_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{ (void)head; (void)head_n; return sr_unit_kept(s, record, 0, 0); }
static uint64_t vise_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, vise_kept_seg); }

/* VISE/2: K_VISEZ has no record bytes (exact); K_DEFLATE units are family units (parameters) */
static uint64_t vise2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 1u << 1, vise_kept_seg); }
