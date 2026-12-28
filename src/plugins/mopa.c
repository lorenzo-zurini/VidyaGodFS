/* mopa.c - the MOPA format plugin, version 1 (vgplugin.h): the .rez archives of EA Los Angeles' Medal of Honor Pacific
 * Assault (2004: main/pak0.rez … pak10.rez, _loc/<language>/main/pak6.rez and pak10.rez). Segments, record and listing:
 * segrec.h. It reads no side inputs.
 *
 * THE FORMAT (little-endian). "MOPA", its version (1), the size of the directory counted from byte 24, three codec
 * names of 4 bytes ("LZSS", "RLE ", "NONE"), a 1, the number of files; then 16 bytes per file: its data's offset in the
 * archive, its decoded size, a word whose top 3 bits are its coding (0 stored, 1 LZSS, 2 run-length) and whose low 29
 * bits are where its name begins (counted from byte 24), and its stored size; then the names (NUL-terminated, '/'
 * between folders); then the files' data, back to back in directory order.
 *   LZSS: lzsst.h's lzsst_ok_rel (Okumura's tree, matches as 12-bit offsets back from the current place). The packer
 *   never cleared its ring between files, so a stream's last items can depend on what earlier files left past its end.
 *   RUN-LENGTH: a control byte c; c < 128: the next c + 1 bytes as they are; else the next byte 257 - c times (2 to 129).
 *   The packer takes a run of 2 or more as a run, a literal block of 128 bytes at most, and a block of 127 takes one
 *   more byte even when it begins a run.
 *
 * PIECES: the files' data ranges (two files naming the very same range share one), not overlapping, after the
 * directory. Everything else (the directory, any gap) is kept RAW. CONTENT: each piece's decoded bytes, in container
 * order. MEMBERS: every file at its piece's decoded bytes, named by its path.
 * SEGMENTS: a stored file is SR_STORED. An LZSS file is K_LZ when lzsst_ok_rel makes it again: arg 0 with past-the-end
 * bytes of zeros (no record); arg 1 with the past-the-end bytes the ring held when the files before it (in directory
 * order) had gone through it (its record: those LZSST_OK_TAIL bytes); arg 3 when it is made again but for its last
 * bytes (its record: those bytes, then a varint place p, then the stream's bytes from p: at most PATCH_MAX). A run-length
 * file is K_RLE when the packer's rule makes it again (no record). Any other coded file is SR_KEEP (its stored bytes kept,
 * its decoded bytes still in the content). A file that does not decode to its decoded size refuses the archive.
 *
 * Bounds: a directory of at most 64 MiB, a coded file of at most SR_MAX_SEG bytes stored and decoded.
 */
#include "lzsst.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define DIR_MAX (64u << 20)
#define PATCH_MAX 64u
#define TAILN LZSST_OK_TAIL
enum { K_LZ = SR_CODED, K_RLE = SR_CODED + 1 };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct mfile { uint64_t off, us, cs; uint32_t coding, name_at, name_n, piece; } mfile;
typedef struct mpiece { uint64_t off, cs, us, content_at; uint32_t coding; } mpiece;

typedef struct mrez {
    uint64_t dir_end;
    unsigned char *dir;           /* bytes [0, dir_end) */
    mfile *f;
    size_t nf;
    mpiece *p;
    size_t np;
} mrez;

static void mfree(mrez *a) { free(a->dir); free(a->f); free(a->p); memset(a, 0, sizeof *a); }

static int head_ok(const vg_reader *c, unsigned char h[32])
{
    if (c->size < 32 || sr_rd(c, 0, h, 32) != VG_OK) return 0;
    if (memcmp(h, "MOPA", 4) || rd32(h + 4) != 1 || memcmp(h + 12, "LZSSRLE NONE", 12)) return 0;
    uint64_t dsz = rd32(h + 8), n = rd32(h + 28);
    return dsz <= DIR_MAX && 24 + dsz <= c->size && n <= VG_MAX_MEMBERS && 32 + 16 * n <= 24 + dsz;
}

static int mopen(mrez *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    unsigned char h[32];
    if (!head_ok(c, h)) { sr_seterr(err, errlen, "mopa: not a Pacific Assault .rez (\"MOPA\" 1, LZSS RLE NONE, a directory that fits)"); return VG_ERR; }
    a->dir_end = 24 + (uint64_t)rd32(h + 8);
    a->nf = rd32(h + 28);
    a->dir = malloc((size_t)a->dir_end);
    a->f = calloc(a->nf ? a->nf : 1, sizeof *a->f);
    a->p = calloc(a->nf ? a->nf : 1, sizeof *a->p);
    if (!a->dir || !a->f || !a->p) { sr_seterr(err, errlen, "mopa: out of memory"); mfree(a); return VG_ERR; }
    if (sr_rd(c, 0, a->dir, (size_t)a->dir_end) != VG_OK) { sr_seterr(err, errlen, "mopa: the directory does not read"); mfree(a); return VG_ERR; }
    for (size_t i = 0; i < a->nf; ++i) {
        const unsigned char *e = a->dir + 32 + 16 * i;
        mfile *f = &a->f[i];
        f->off = rd32(e);
        f->us = rd32(e + 4);
        f->coding = rd32(e + 8) >> 29;
        f->cs = rd32(e + 12);
        uint64_t na = 24 + (uint64_t)(rd32(e + 8) & 0x1FFFFFFFu);
        if (na >= a->dir_end) { sr_seterr(err, errlen, "mopa: file %zu's name lies past the directory", i); mfree(a); return VG_ERR; }
        const unsigned char *z = memchr(a->dir + na, 0, (size_t)(a->dir_end - na));
        if (!z) { sr_seterr(err, errlen, "mopa: file %zu's name does not end in the directory", i); mfree(a); return VG_ERR; }
        f->name_at = (uint32_t)na;
        f->name_n = (uint32_t)(z - (a->dir + na));
        if (f->coding > 2) { sr_seterr(err, errlen, "mopa: file %zu has coding %u (0 stored, 1 LZSS, 2 run-length)", i, f->coding); mfree(a); return VG_ERR; }
        if (f->coding == 0 && f->us != f->cs) { sr_seterr(err, errlen, "mopa: stored file %zu states two sizes", i); mfree(a); return VG_ERR; }
        if (f->coding && (f->cs > SR_MAX_SEG || f->us > SR_MAX_SEG)) { sr_seterr(err, errlen, "mopa: a coded file is larger than %u bytes", SR_MAX_SEG); mfree(a); return VG_ERR; }
        if (!f->cs && f->us) { sr_seterr(err, errlen, "mopa: a file of no stored bytes states decoded ones"); mfree(a); return VG_ERR; }
        if (f->off > c->size || f->cs > c->size - f->off) { sr_seterr(err, errlen, "mopa: file %zu lies past the archive's end", i); mfree(a); return VG_ERR; }
    }
    /* the pieces, in container order (the directory's order when the data follows it, as every real archive's does) */
    uint32_t *ix = malloc((a->nf ? a->nf : 1) * sizeof *ix);
    if (!ix) { sr_seterr(err, errlen, "mopa: out of memory"); mfree(a); return VG_ERR; }
    size_t m = 0;
    for (size_t i = 0; i < a->nf; ++i) {
        a->f[i].piece = UINT32_MAX;
        if (a->f[i].cs) ix[m++] = (uint32_t)i;
    }
    /* insertion sort by offset, stable (already sorted: linear) */
    for (size_t k = 1; k < m; ++k) {
        uint32_t v = ix[k];
        size_t j = k;
        while (j > 0 && (a->f[ix[j - 1]].off > a->f[v].off || (a->f[ix[j - 1]].off == a->f[v].off && a->f[ix[j - 1]].cs > a->f[v].cs))) { ix[j] = ix[j - 1]; --j; }
        ix[j] = v;
    }
    uint64_t end = a->dir_end, cat = 0;
    for (size_t k = 0; k < m; ++k) {
        mfile *f = &a->f[ix[k]];
        if (a->np) {
            mpiece *q = &a->p[a->np - 1];
            if (f->off == q->off && f->cs == q->cs) {
                if (f->us != q->us || f->coding != q->coding) { free(ix); sr_seterr(err, errlen, "mopa: two files share bytes but not their sizes or coding"); mfree(a); return VG_ERR; }
                f->piece = (uint32_t)(a->np - 1);
                continue;
            }
        }
        if (f->off < end) { free(ix); sr_seterr(err, errlen, "mopa: a file's data at %llu overlaps another's or the directory", (unsigned long long)f->off); mfree(a); return VG_ERR; }
        mpiece *q = &a->p[a->np];
        q->off = f->off; q->cs = f->cs; q->us = f->us; q->coding = f->coding; q->content_at = cat;
        f->piece = (uint32_t)a->np++;
        cat += f->us;
        end = f->off + f->cs;
    }
    free(ix);
    return VG_OK;
}

/* ---- run-length ---------------------------------------------------------------------------------------------------- */

/* src[0, n) decoded into out (exactly dn bytes); 0 when it makes exactly dn bytes from exactly n, else -1 */
static int rle_decode(const unsigned char *src, size_t n, unsigned char *out, size_t dn)
{
    size_t p = 0, o = 0;
    while (p < n) {
        unsigned c = src[p++];
        if (c < 128) {
            size_t k = c + 1u;
            if (k > n - p || k > dn - o) return -1;
            memcpy(out + o, src + p, k);
            p += k; o += k;
        } else {
            size_t k = 257u - c;
            if (p >= n || k > dn - o) return -1;
            memset(out + o, src[p++], k);
            o += k;
        }
    }
    return o == dn ? 0 : -1;
}

/* the packer's run-length coding of dec[0, dn) into out (room: cap); its length, more than cap when it does not fit */
static size_t rle_encode(const unsigned char *dec, size_t dn, unsigned char *out, size_t cap)
{
    size_t i = 0, w = 0;
    while (i < dn) {
        size_t j = i;
        while (j < dn && dec[j] == dec[i] && j - i < 129) ++j;
        if (j - i >= 2) {
            if (w + 2 > cap) return cap + 1;
            out[w++] = (unsigned char)(257 - (j - i));
            out[w++] = dec[i];
            i = j;
            continue;
        }
        size_t s = i, k = 0;
        while (i < dn && k < 128) {
            if (k > 0 && k < 127 && i + 1 < dn && dec[i] == dec[i + 1]) break;
            ++i; ++k;
        }
        if (w + 1 + k > cap) return cap + 1;
        out[w++] = (unsigned char)(k - 1);
        memcpy(out + w, dec + s, k);
        w += k;
    }
    return w;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

typedef struct gstate { lzsst *w; unsigned char *tmp; size_t cap; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n != 0) { sr_seterr(err, errlen, "mopa: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) g->w = lzsst_new();
    if (!g || !g->w) { free(g); sr_seterr(err, errlen, "mopa: out of memory"); return NULL; }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    lzsst_free(g->w);
    free(g->tmp);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = 0;
    if (s->kind == K_RLE) ok = s->arg == 0 && s->r_n == 0;
    else if (s->kind == K_LZ) ok = (s->arg == 0 && s->r_n == 0) || (s->arg == 1 && s->r_n == TAILN) ||
                                  (s->arg == 3 && s->r_n > TAILN && s->r_n <= TAILN + 10 + PATCH_MAX);
    if (!ok) { sr_seterr(err, errlen, "mopa: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    const size_t n = (size_t)s->n;
    if (s->kind == K_RLE) {
        if (rle_encode(content, (size_t)s->c_n, out, n) != n) { sr_seterr(err, errlen, "mopa: the run-length coding does not make a file again"); return VG_ERR; }
        return VG_OK;
    }
    const unsigned char *tail = s->arg ? rec : NULL;
    if (s->arg != 3) {
        if (lzsst_ok_rel(g->w, content, (size_t)s->c_n, tail, out, n) != n) { sr_seterr(err, errlen, "mopa: LZSS does not make a file again"); return VG_ERR; }
        return VG_OK;
    }
    /* made again up to place p, then the record's bytes */
    size_t k = TAILN;
    uint64_t p;
    if (sr_get_v(rec, (size_t)s->r_n, &k, &p) != VG_OK || p > n || n - p != s->r_n - k) { sr_seterr(err, errlen, "mopa: a file's patch does not read"); return VG_ERR; }
    if (g->cap < n + 64) {
        free(g->tmp);
        g->cap = n + 64;
        g->tmp = malloc(g->cap);
        if (!g->tmp) { g->cap = 0; sr_seterr(err, errlen, "mopa: out of memory"); return VG_ERR; }
    }
    size_t len = lzsst_ok_rel(g->w, content, (size_t)s->c_n, tail, g->tmp, g->cap);
    if (len > g->cap || len < p) { sr_seterr(err, errlen, "mopa: LZSS does not make a file again"); return VG_ERR; }
    memcpy(out, g->tmp, (size_t)p);
    memcpy(out + p, rec + k, (size_t)(n - p));
    return VG_OK;
}

static const sr_plugin SP = { "mopa", { 'V', 'G', 'M', 'O', 'P', 'A', 'R', '1' }, 2, gen, g_new, g_free, g_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int mopa_recognise(const vg_reader *c)
{
    unsigned char h[32];
    return head_ok(c, h);
}

static int mopa_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    mrez a;
    if (mopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "mopa: out of memory"); goto done; }
    for (size_t i = 0; i < a.nf; ++i) {
        const mfile *f = &a.f[i];
        uint64_t at = f->piece == UINT32_MAX ? 0 : a.p[f->piece].content_at;
        if (sr_list_add(l, a.dir + f->name_at, f->name_n, at, f->us, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    mfree(&a);
    return rc;
}

/* the packer's ring after a file's decoded bytes went through it (byte k at place N - F + k) */
static void ring_push(unsigned char *ring, const unsigned char *dec, size_t dn)
{
    size_t k = dn > LZSST_N ? dn - LZSST_N : 0;
    for (; k < dn; ++k) ring[(LZSST_N - LZSST_OK_F + k) & (LZSST_N - 1)] = dec[k];
}

static int mopa_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    mrez a;
    if (mopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nst = 0, nlz0 = 0, nlz1 = 0, nlz3 = 0, nrle = 0, nkeep = 0;
    unsigned char *src = NULL, *dec = NULL, *enc = NULL, ring[LZSST_N], tail[TAILN], rec[TAILN + 10 + PATCH_MAX];
    memset(ring, 0, sizeof ring);
    lzsst *w = lzsst_new();
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b || !w) { if (!w) sr_seterr(err, errlen, "mopa: out of memory"); goto done; }
    size_t srccap = 0, deccap = 0;
    uint64_t pos = 0;
    for (size_t i = 0; i < a.np; ++i) {
        const mpiece *q = &a.p[i];
        if (sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        pos = q->off + q->cs;
        if (q->coding == 0) {
            if (sr_stored(b, c, q->off, q->cs, err, errlen) != VG_OK) goto done;
            ++nst;
            /* (the packer ran every file through its ring: the last LZSST_N bytes are enough) */
            uint64_t k = q->cs > LZSST_N ? q->cs - LZSST_N : 0;
            unsigned char last[LZSST_N];
            if (sr_rd(c, q->off + k, last, (size_t)(q->cs - k)) != VG_OK) { sr_seterr(err, errlen, "mopa: the archive does not read"); goto done; }
            for (uint64_t j = k; j < q->cs; ++j) ring[(LZSST_N - LZSST_OK_F + j) & (LZSST_N - 1)] = last[j - k];
            continue;
        }
        if (q->cs > srccap || q->us + 1 > deccap) {
            free(src); free(dec); free(enc);
            srccap = q->cs > srccap ? (size_t)q->cs : srccap;
            deccap = q->us + 1 > deccap ? (size_t)q->us + 1 : deccap;
            src = malloc(srccap ? srccap : 1);
            dec = malloc(deccap);
            enc = malloc(srccap + 64);
            if (!src || !dec || !enc) { sr_seterr(err, errlen, "mopa: out of memory"); goto done; }
        }
        if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { sr_seterr(err, errlen, "mopa: the archive does not read"); goto done; }
        int r = 0;
        if (q->coding == 1) {
            if (lzsst_ok_rel_decode(src, (size_t)q->cs, dec, (size_t)q->us) != q->cs) {
                sr_seterr(err, errlen, "mopa: the LZSS file at %llu does not decode to its %llu bytes", (unsigned long long)q->off, (unsigned long long)q->us); goto done;
            }
            for (unsigned j = 0; j < TAILN; ++j) tail[j] = ring[(LZSST_N - LZSST_OK_F + q->us + j) & (LZSST_N - 1)];
            size_t len = 0;
            r = sr_check(b, sr_build_count(b), K_LZ, 0, src, q->cs, dec, q->us, NULL, 0, err, errlen);   /* (the encoder's own run) */
            if (r < 0) goto done;
            if (r && sr_put(b, K_LZ, 0, q->cs, dec, q->us, NULL, 0, err, errlen) != VG_OK) goto done;
            if (r) ++nlz0;
            if (!r) {
                len = lzsst_ok_rel(w, dec, (size_t)q->us, tail, enc, (size_t)q->cs + 64);
                if (len == q->cs && !memcmp(enc, src, (size_t)q->cs)) {
                    r = sr_check(b, sr_build_count(b), K_LZ, 1, src, q->cs, dec, q->us, tail, TAILN, err, errlen);
                    if (r < 0) goto done;
                    if (r && sr_put(b, K_LZ, 1, q->cs, dec, q->us, tail, TAILN, err, errlen) != VG_OK) goto done;
                    if (r) ++nlz1;
                }
            }
            if (!r && len <= (size_t)q->cs + 64) {
                size_t p = 0, m = len < q->cs ? len : (size_t)q->cs;
                while (p < m && enc[p] == src[p]) ++p;
                if (q->cs - p <= PATCH_MAX) {
                    memcpy(rec, tail, TAILN);
                    size_t rn = TAILN + sr_put_v(rec + TAILN, p);
                    memcpy(rec + rn, src + p, (size_t)(q->cs - p));
                    rn += (size_t)(q->cs - p);
                    r = sr_check(b, sr_build_count(b), K_LZ, 3, src, q->cs, dec, q->us, rec, rn, err, errlen);
                    if (r < 0) goto done;
                    if (r && sr_put(b, K_LZ, 3, q->cs, dec, q->us, rec, rn, err, errlen) != VG_OK) goto done;
                    if (r) ++nlz3;
                }
            }
        } else {
            if (rle_decode(src, (size_t)q->cs, dec, (size_t)q->us) != 0) {
                sr_seterr(err, errlen, "mopa: the run-length file at %llu does not decode to its %llu bytes", (unsigned long long)q->off, (unsigned long long)q->us); goto done;
            }
            r = sr_check(b, sr_build_count(b), K_RLE, 0, src, q->cs, dec, q->us, NULL, 0, err, errlen);
            if (r < 0) goto done;
            if (r && sr_put(b, K_RLE, 0, q->cs, dec, q->us, NULL, 0, err, errlen) != VG_OK) goto done;
            if (r) ++nrle;
        }
        if (!r) {
            if (sr_keep(b, src, q->cs, dec, q->us, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
        ring_push(ring, dec, (size_t)q->us);
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "mopa: %llu stored, %llu LZSS made again (%llu with their past-the-end bytes, %llu with their last bytes kept), %llu run-length, %llu kept",
                  (unsigned long long)nst, (unsigned long long)(nlz0 + nlz1 + nlz3), (unsigned long long)nlz1, (unsigned long long)nlz3,
                  (unsigned long long)nrle, (unsigned long long)nkeep);
done:
    sr_build_free(b);
    lzsst_free(w);
    free(src);
    free(dec);
    free(enc);
    mfree(&a);
    return rc;
}

static uint64_t mopa_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *mopa_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int mopa_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void mopa_encoder_close(void *e) { sr_enc_close(e); }

/* ---- stage2-archives (12-16): Medal of Honor Pacific Assault's .rez ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t mopa_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_mopa = {
    VG_PLUGIN_ABI, "MOPA", 1,
    "Medal of Honor Pacific Assault .rez (\"MOPA\"): its LZSS and run-length files made again as EA LA's packer made them",
    mopa_recognise, mopa_list, mopa_decode, mopa_encoded_size, mopa_encoder_open, mopa_encode, mopa_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mopa_record_kept
};

/* ---- record_kept (vgplugin.h): K_RLE and K_LZ with arg 0 or 1 are exact (the ring's tail bytes are parameters); a K_LZ
 * segment with arg 3 keeps its PATCH, the stream's own bytes from place p (after the tail and the varint p);
 * SR_KEEP keeps its bytes ---- */
static uint64_t mopa_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    if (s->kind != K_LZ || s->arg != 3) return 0;
    unsigned char b[TAILN + 10];
    size_t k = TAILN, want = (size_t)(s->r_n < sizeof b ? s->r_n : sizeof b);
    uint64_t p;
    if (s->r_n <= TAILN || record->read(record->ctx, s->r_at, b, want) != VG_OK || sr_get_v(b, want, &k, &p) != VG_OK) return UINT64_MAX;
    return s->r_n - k;
}
static uint64_t mopa_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, mopa_kept_seg); }
