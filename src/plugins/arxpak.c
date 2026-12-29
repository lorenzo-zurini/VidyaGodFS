/* arxpak.c - the ARXPAK format plugin, version 1 (vgplugin.h): the .pak archives of Arkane's Arx Fatalis (data.pak,
 * SFX.pak, SPEECH*.pak, LOC*.pak, as Arx Libertatis reads them). Segments, record and listing: segrec.h. It reads no side
 * inputs.
 *
 * THE FORMAT. A 32-bit offset of the FAT, the files' data, then at that offset the FAT's size (32-bit) and the FAT, every
 * byte XORed with a fixed key (the 116 characters of FAT_KEY, over and over). The FAT is folders, each its name (NUL-
 * terminated, ending in '\' but for the root's empty name), its file count (32-bit), then per file its name (NUL-
 * terminated), its data's offset in the archive, its flags (bit 0: imploded with the PKWARE DCL), its decoded size and
 * its stored size (32-bit each). A file's path is its folder's name and its own.
 *
 * PIECES: the files' ranges (two files naming the very same range and sizes share one), not overlapping, between the
 * first word and the FAT. Everything else (the first word, gaps, the FAT, bytes after it) is kept RAW.
 * CONTENT: each piece's decoded bytes, in container order. MEMBERS: every file at its piece's decoded bytes.
 * SEGMENTS: a stored file is SR_STORED (its decoded size, stated as 0, is its stored size); an imploded file is of kind IMP when
 * PKWARE's implode (dcl.c) makes it again (pkimp.h; its record: the bytes after what implode's output keeps), else
 * SR_KEEP. An imploded file that does not explode to its decoded size refuses the archive.
 *
 * Bounds: a FAT of at most 256 MiB, an imploded file of at most SR_MAX_SEG bytes stored and decoded.
 *
 * VERSION 2 (arc-implode, 12-29: the no-fallback ruling of 12-28) reads the same archives and keeps every exact path of
 * version 1: gaps and the FAT RAW, stored files STORED, every imploded file PKWARE's implode makes again of kind IMP (its
 * record the tail after implode's output, at most PKI_TAIL_MAX bytes: layout), shared pieces once. It keeps nothing
 * SR_KEEP: an imploded file implode does not make again refuses the archive (a plugin gap, named in the refusal). An
 * imploded file that does not explode to its decoded size refuses the archive, as in version 1 (none in the library).
 * Every real archive (44 records: Arx Fatalis's data, sound, speech and localisation paks; 37,468 imploded files) is made
 * by version 1's exact paths alone. RECORD: layout ARXPAK/2, segrec.h's with the magic "VGARXPK2"; its encoder refuses a
 * record with a kept segment. record_kept: 0, UINT64_MAX when the record does not read as version 2's.
 */
#include "pkimp.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define FAT_MAX (256u << 20)
enum { K_IMP = SR_CODED };

static const char FAT_KEY[] = "AVQF3FCKE50GRIAYXJP2AMEYO5QGA0JGIIH2NHBTVOA1VOGGU5H3GSSIARKPRQPQKKYEOIAQG1XRX0J4F5OEAEFI4DD3LL45VJTVOA1VOGGUKE50GRIAYX";
#define KEYN (sizeof FAT_KEY - 1)

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct afile { uint32_t dir_at, dir_n, name_at, name_n; uint64_t off, us, cs; uint32_t flags, piece; } afile;
typedef struct apiece { uint64_t off, cs, us, content_at; uint32_t flags; } apiece;

typedef struct apak {
    uint64_t fat_at, fat_n;
    unsigned char *fat;           /* descrambled */
    afile *f;
    size_t nf;
    apiece *p;
    size_t np;
    uint64_t content;
} apak;

static void afree(apak *a) { free(a->fat); free(a->f); free(a->p); memset(a, 0, sizeof *a); }

static int head_ok(const vg_reader *c, uint64_t *fat_at, uint64_t *fat_n)
{
    unsigned char h[4];
    if (c->size < 8 || sr_rd(c, 0, h, 4) != VG_OK) return 0;
    uint64_t fo = rd32(h);
    if (fo < 4 || fo > c->size - 4 || sr_rd(c, fo, h, 4) != VG_OK) return 0;
    uint64_t fs = rd32(h);
    if (fs > c->size - fo - 4 || fs > FAT_MAX || fs < 5) return 0;
    *fat_at = fo;
    *fat_n = fs;
    return 1;
}

static void sort_ix(uint32_t *ix, uint32_t *tmp, size_t n, const afile *e)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_ix(ix, tmp, h, e);
    sort_ix(ix + h, tmp, n - h, e);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) {
        const afile *a = &e[ix[i]], *b = &e[ix[j]];
        int le = a->off != b->off ? a->off < b->off : a->cs != b->cs ? a->cs < b->cs : ix[i] < ix[j];
        tmp[k++] = le ? ix[i++] : ix[j++];
    }
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

static int aopen(apak *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    if (!head_ok(c, &a->fat_at, &a->fat_n)) { sr_seterr(err, errlen, "arxpak: not an Arx Fatalis .pak (its FAT does not fit it)"); return VG_ERR; }
    size_t n = (size_t)a->fat_n;
    a->fat = malloc(n);
    if (!a->fat) { sr_seterr(err, errlen, "arxpak: out of memory"); return VG_ERR; }
    if (sr_rd(c, a->fat_at + 4, a->fat, n) != VG_OK) { sr_seterr(err, errlen, "arxpak: the FAT does not read"); afree(a); return VG_ERR; }
    for (size_t i = 0; i < n; ++i) a->fat[i] ^= (unsigned char)FAT_KEY[i % KEYN];
    const unsigned char *d = a->fat;
    size_t p = 0, cap = 0;
    while (p < n) {
        const unsigned char *z = memchr(d + p, 0, n - p);
        if (!z) goto bad;
        uint32_t dir_at = (uint32_t)p, dir_n = (uint32_t)(z - (d + p));
        p += dir_n + 1;
        if (n - p < 4) goto bad;
        uint32_t cnt = rd32(d + p);
        p += 4;
        if (cnt > (n - p) / 17) goto bad;
        for (uint32_t k = 0; k < cnt; ++k) {
            z = memchr(d + p, 0, n - p);
            if (!z) goto bad;
            afile f = { dir_at, dir_n, (uint32_t)p, (uint32_t)(z - (d + p)), 0, 0, 0, 0, 0 };
            p += f.name_n + 1;
            if (n - p < 16) goto bad;
            f.off = rd32(d + p); f.flags = rd32(d + p + 4); f.us = rd32(d + p + 8); f.cs = rd32(d + p + 12);
            p += 16;
            if (a->nf >= VG_MAX_MEMBERS) { sr_seterr(err, errlen, "arxpak: more than %u files", VG_MAX_MEMBERS); afree(a); return VG_ERR; }
            if (a->nf == cap) {
                cap = cap ? cap * 2 : 256;
                afile *q = realloc(a->f, cap * sizeof *q);
                if (!q) { sr_seterr(err, errlen, "arxpak: out of memory"); afree(a); return VG_ERR; }
                a->f = q;
            }
            a->f[a->nf++] = f;
        }
    }
    /* the pieces */
    uint32_t *ix = malloc((a->nf ? a->nf : 1) * sizeof *ix), *tmp = malloc((a->nf ? a->nf : 1) * sizeof *tmp);
    a->p = calloc(a->nf ? a->nf : 1, sizeof *a->p);
    if (!ix || !tmp || !a->p) { free(ix); free(tmp); sr_seterr(err, errlen, "arxpak: out of memory"); afree(a); return VG_ERR; }
    size_t m = 0;
    for (size_t i = 0; i < a->nf; ++i) {
        afile *f = &a->f[i];
        f->piece = UINT32_MAX;
        if (!(f->flags & 1)) f->us = f->cs;   /* a stored file states 0 as its decoded size */
        if ((f->flags & 1) && (f->cs > SR_MAX_SEG || f->us > SR_MAX_SEG)) { free(ix); free(tmp); sr_seterr(err, errlen, "arxpak: an imploded file is larger than %u bytes", SR_MAX_SEG); afree(a); return VG_ERR; }
        if (f->cs) ix[m++] = (uint32_t)i;
        else if (f->us) { free(ix); free(tmp); sr_seterr(err, errlen, "arxpak: a file of no stored bytes states decoded ones"); afree(a); return VG_ERR; }
    }
    sort_ix(ix, tmp, m, a->f);
    free(tmp);
    uint64_t end = 4, cat = 0;
    for (size_t k = 0; k < m; ++k) {
        afile *f = &a->f[ix[k]];
        if (a->np) {
            apiece *q = &a->p[a->np - 1];
            if (f->off == q->off && f->cs == q->cs) {
                if (f->us != q->us || (f->flags & 1) != (q->flags & 1)) { free(ix); sr_seterr(err, errlen, "arxpak: two files share bytes but not their sizes or flags"); afree(a); return VG_ERR; }
                f->piece = (uint32_t)(a->np - 1);
                continue;
            }
        }
        if (f->off < end || f->off > a->fat_at || f->cs > a->fat_at - f->off) {
            free(ix); sr_seterr(err, errlen, "arxpak: a file's data at %llu overlaps another's, the head or the FAT", (unsigned long long)f->off); afree(a); return VG_ERR;
        }
        apiece *q = &a->p[a->np];
        q->off = f->off; q->cs = f->cs; q->us = f->us; q->flags = f->flags & 1; q->content_at = cat;
        f->piece = (uint32_t)a->np++;
        cat += f->us;
        end = f->off + f->cs;
    }
    free(ix);
    a->content = cat;
    return VG_OK;
bad:
    sr_seterr(err, errlen, "arxpak: the FAT does not read at its byte %zu", p);
    afree(a);
    return VG_ERR;
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

typedef struct gstate { pki *w; unsigned char *tmp; size_t cap; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n != 0) { sr_seterr(err, errlen, "arxpak: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) g->w = pki_new();
    if (!g || !g->w) { free(g); sr_seterr(err, errlen, "arxpak: out of memory"); return NULL; }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    pki_free(g->w);
    free(g->tmp);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    /* arg: the stream's type (bit 0) and dictionary size bits (bits 8-15); its record: the tail after `keep` bytes */
    unsigned db = s->arg >> 8;
    if (s->kind != K_IMP || (s->arg & ~0xFF01u) || db < 4 || db > 6 || s->r_n > PKI_TAIL_MAX || s->r_n > s->n || s->n < 2) {
        sr_seterr(err, errlen, "arxpak: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    size_t keep = (size_t)(s->n - s->r_n), len;
    if (pki_implode(g->w, content, (size_t)s->c_n, s->arg & 1, s->arg >> 8, out, keep, &len) || len < keep) {
        sr_seterr(err, errlen, "arxpak: implode does not make a file again");
        return VG_ERR;
    }
    memcpy(out + keep, rec, (size_t)s->r_n);
    return VG_OK;
}

static const sr_plugin SP = { "arxpak", { 'V', 'G', 'A', 'R', 'X', 'P', 'K', '1' }, 1, gen, g_new, g_free, g_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int arx_recognise(const vg_reader *c)
{
    uint64_t fo, fs;
    if (!head_ok(c, &fo, &fs)) return 0;
    /* the FAT's first folder name ends within it, and its file count fits what follows */
    unsigned char b[300];
    size_t k = fs < sizeof b ? (size_t)fs : sizeof b;
    if (sr_rd(c, fo + 4, b, k) != VG_OK) return 0;
    for (size_t i = 0; i < k; ++i) b[i] ^= (unsigned char)FAT_KEY[i % KEYN];
    const unsigned char *z = memchr(b, 0, k);
    if (!z || (size_t)(z - b) + 5 > k) return 0;
    for (const unsigned char *q = b; q < z; ++q) if (*q < 0x20) return 0;
    return rd32(z + 1) <= fs / 17;
}

static int arx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    apak a;
    if (aopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    unsigned char *buf = malloc(2 * (size_t)VG_MAX_PATH + 2);
    if (!l || !buf) { sr_seterr(err, errlen, "arxpak: out of memory"); goto done; }
    for (size_t i = 0; i < a.nf; ++i) {
        const afile *f = &a.f[i];
        if ((size_t)f->dir_n + f->name_n > 2 * (size_t)VG_MAX_PATH) { sr_seterr(err, errlen, "arxpak: a path is too long"); goto done; }
        memcpy(buf, a.fat + f->dir_at, f->dir_n);
        memcpy(buf + f->dir_n, a.fat + f->name_at, f->name_n);
        uint64_t at = f->piece == UINT32_MAX ? 0 : a.p[f->piece].content_at;
        if (sr_list_add(l, buf, (size_t)f->dir_n + f->name_n, at, f->us, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    free(buf);
    sr_list_free(l);
    afree(&a);
    return rc;
}

static const sr_plugin SP2 = { "arxpak", { 'V', 'G', 'A', 'R', 'X', 'P', 'K', '2' }, 1, gen, g_new, g_free, g_check };

static int arx_decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int v2)
{
    apak a;
    if (aopen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nimp = 0, nkeep = 0, nstored = 0, tails = 0;
    unsigned char *src = NULL, *dec = NULL;
    pki *w = pki_new();
    sr_build *b = sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b || !w) { if (!w) sr_seterr(err, errlen, "arxpak: out of memory"); goto done; }
    size_t srccap = 0, deccap = 0;
    uint64_t pos = 0;
    for (size_t i = 0; i < a.np; ++i) {
        const apiece *q = &a.p[i];
        if (sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        pos = q->off + q->cs;
        if (!q->flags) {
            if (sr_stored(b, c, q->off, q->cs, err, errlen) != VG_OK) goto done;
            ++nstored;
            continue;
        }
        if (q->cs > srccap || q->us > deccap) {
            free(src); free(dec);
            srccap = q->cs > srccap ? (size_t)q->cs : srccap;
            deccap = q->us > deccap ? (size_t)q->us : deccap;
            src = malloc(srccap ? srccap : 1);
            dec = malloc(deccap ? deccap : 1);
            if (!src || !dec) { sr_seterr(err, errlen, "arxpak: out of memory"); goto done; }
        }
        if (sr_rd(c, q->off, src, (size_t)q->cs) != VG_OK) { sr_seterr(err, errlen, "arxpak: the archive does not read"); goto done; }
        if (pki_explode(w, src, (size_t)q->cs, dec, (size_t)q->us)) {
            sr_seterr(err, errlen, "arxpak: the file at %llu does not explode to its %llu bytes", (unsigned long long)q->off, (unsigned long long)q->us); goto done;
        }
        size_t keep;
        int r = 0;
        if (q->cs >= 2 && src[0] <= 1 && src[1] >= 4 && src[1] <= 6 && pki_match(w, src, (size_t)q->cs, dec, (size_t)q->us, &keep) == 0) {
            r = sr_check(b, sr_build_count(b), K_IMP, (uint32_t)src[0] | (uint32_t)src[1] << 8, src, q->cs, dec, q->us, src + keep, q->cs - keep, err, errlen);
            if (r < 0) goto done;
        }
        if (r) {
            if (sr_put(b, K_IMP, (uint32_t)src[0] | (uint32_t)src[1] << 8, q->cs, dec, q->us, src + keep, q->cs - keep, err, errlen) != VG_OK) goto done;
            ++nimp;
            tails += q->cs - keep;
        } else if (v2) {
            sr_seterr(err, errlen, "arxpak: the imploded file at %llu (%llu bytes) is not one PKWARE's implode makes again (a plugin gap; "
                      "version 2 keeps no stream)", (unsigned long long)q->off, (unsigned long long)q->cs);
            goto done;
        } else {
            if (sr_keep(b, src, q->cs, dec, q->us, err, errlen) != VG_OK) goto done;
            ++nkeep;
        }
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "arxpak: %llu stored, %llu imploded made again (%llu tail bytes kept), %llu kept", (unsigned long long)nstored,
                  (unsigned long long)nimp, (unsigned long long)tails, (unsigned long long)nkeep);
done:
    sr_build_free(b);
    pki_free(w);
    free(src);
    free(dec);
    afree(&a);
    return rc;
}

static int arx_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return arx_decode_v(c, content, record, err, errlen, 0); }

static uint64_t arx_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *arx_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int arx_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void arx_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t arxpak_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_arxpak = {
    VG_PLUGIN_ABI, "ARXPAK", 1,
    "Arx Fatalis .pak (scrambled FAT): PKWARE-imploded files made again by PKWARE's implode (dcl.c)",
    arx_recognise, arx_list, arx_decode, arx_encoded_size, arx_encoder_open, arx_encode, arx_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = arxpak_record_kept
};

/* ---- record_kept (vgplugin.h): K_IMP is PKWARE's implode, its record the bytes after the end marker (layout): exact;
 * SR_KEEP keeps its bytes; the scrambled FAT is RAW (layout) ---- */
static uint64_t arxpak_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }

/* ==== version 2 (arc-implode, 12-29): no fallback ======================================================================= */

static int arx2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return arx_decode_v(c, content, record, err, errlen, 1); }
static uint64_t arx2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *arx2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "arxpak: an ARXPAK/2 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}
/* record_kept: RAW (gaps, the FAT), STORED and IMP (implode's mode, dictionary size and tail) are layout and parameters;
 * a record with a kept segment does not read as version 2's (UINT64_MAX) */
static uint64_t arx2_record_kept(const vg_reader *record)
{
    sr_seg *s = NULL;
    uint64_t ns = 0;
    if (sr_record_segs(&SP2, record, &s, &ns) != VG_OK) return UINT64_MAX;
    for (uint64_t i = 0; i < ns; ++i) if (s[i].kind == SR_KEEP) { free(s); return UINT64_MAX; }
    free(s);
    return sr_record_kept(&SP2, record, 1u, NULL);
}

const vg_plugin vg_plugin_arxpak2 = {
    VG_PLUGIN_ABI, "ARXPAK", 2,
    "Arx Fatalis .pak (scrambled FAT): PKWARE-imploded files made again by PKWARE's implode (dcl.c); no fallback",
    arx_recognise, arx_list, arx2_decode, arx2_encoded_size, arx2_encoder_open, arx_encode, arx_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = arx2_record_kept
};
