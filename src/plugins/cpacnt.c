/* cpacnt.c - the CPACNT format plugin, version 1 (vgplugin.h): the .cnt texture and picture archives of Ubisoft's CPA
 * engine ("OpenSpace": Rayman 2's and Tonic Trouble's Textures.cnt and Vignette.cnt). Segments, record and listing:
 * segrec.h. It reads no side inputs.
 *
 * THE FORMAT (little-endian; as Raymap, the MIT-licensed OpenSpace viewer, reads it). The number of folders and of
 * files (32-bit each), then three bytes: names masked (1/0), checksums (1/0), the name mask byte. The folders: a length
 * and that many name bytes (each XORed with the mask when masked). A version byte. The files: its folder (32-bit, -1:
 * none), its name's length and name (masked as the folders'), a 4-byte key, a checksum, its data's offset and size
 * (32-bit each). The files' data: each byte i XORed with key[i mod 4], except the last (size mod 4) bytes, which are
 * as they are. The files' data tile the archive after the directory in the archives met.
 *
 * PIECES: each file's data range (two files naming the same range share it; ranges must not overlap otherwise).
 * Everything else (the directory, any gap) is kept RAW. CONTENT: each piece's bytes unmasked (a .gf picture as the
 * engine reads it), in archive order. MEMBERS: "<folder>/<name>" ('\' between folders) at its piece's bytes.
 *
 * RECORD LAYOUT CPACNT/1 (segrec.h: blobs, table, head, trailer magic "VGCPCN01"; no head). Segment kinds: SR_RAW,
 * SR_STORED (a file whose key is 0); K_XOR (3): a masked file, arg its key (little-endian 32-bit), no record bytes.
 *
 * Recognised: a directory that reads and files that tile the archive from its end to the archive's end. (arc-recmem,
 * 12-23: recognise walks the directory through a window before it allocates anything.)
 * Bounds: a directory of at most 64 MiB; a masked file of at most SR_MAX_SEG bytes (a larger one refuses the archive).
 */
#include "recwin.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define DIR_MAX (64u << 20)
enum { K_XOR = SR_CODED };

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct cfile { int32_t dir; uint32_t name_at, name_n; uint32_t key; uint64_t off, n; uint32_t piece; } cfile;
typedef struct cpiece { uint64_t off, n, content_at; uint32_t key; } cpiece;

typedef struct carc {
    unsigned char *dir;            /* the directory, names unmasked */
    size_t dir_n;
    uint32_t nd;
    uint32_t *dname_at, *dname_n;
    cfile *f;
    size_t nf;
    cpiece *p;
    size_t np;
} carc;

static void cfree(carc *a) { free(a->dir); free(a->dname_at); free(a->dname_n); free(a->f); free(a->p); memset(a, 0, sizeof *a); }

/* the directory parsed from buf[0, n): 0, -1 (it runs past n: read more), -2 (not this format) */
static int parse(carc *a, uint64_t size)
{
    const unsigned char *d = a->dir;
    size_t n = a->dir_n, p = 11;
    if (n < 11) return -1;
    uint32_t nd = rd32(d), nf = rd32(d + 4);
    if (d[8] > 1 || d[9] > 1 || nd > 65536 || nf > VG_MAX_MEMBERS) return -2;
    const int masked = d[8];
    const unsigned char key = d[10];
    a->nd = nd;
    a->dname_at = calloc(nd ? nd : 1, sizeof *a->dname_at);
    a->dname_n = calloc(nd ? nd : 1, sizeof *a->dname_n);
    a->f = calloc(nf ? nf : 1, sizeof *a->f);
    if (!a->dname_at || !a->dname_n || !a->f) return -3;
    for (uint32_t i = 0; i < nd; ++i) {
        if (n - p < 4) return -1;
        uint32_t L = rd32(d + p);
        if (L == 0 || L > VG_MAX_PATH) return -2;
        if (n - p - 4 < L) return -1;
        a->dname_at[i] = (uint32_t)(p + 4);
        a->dname_n[i] = L;
        p += 4 + L;
    }
    if (n - p < 1) return -1;
    p += 1;
    for (uint32_t i = 0; i < nf; ++i) {
        if (n - p < 8) return -1;
        int32_t di = (int32_t)rd32(d + p);
        uint32_t L = rd32(d + p + 4);
        if (di < -1 || di >= (int32_t)nd || L == 0 || L > VG_MAX_PATH) return -2;
        if (n - p - 8 < (size_t)L + 16) return -1;
        cfile *f = &a->f[i];
        f->dir = di;
        f->name_at = (uint32_t)(p + 8);
        f->name_n = L;
        p += 8 + L;
        f->key = rd32(d + p);
        f->off = rd32(d + p + 8);
        f->n = rd32(d + p + 12);
        p += 16;
        if (f->off > size || f->n > size - f->off) return -2;
    }
    a->nf = nf;
    (void)masked; (void)key;   /* (names are unmasked for the listing only: the record keeps the directory as it is) */
    return (int)p;
}

static int copen(carc *a, const vg_reader *c, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    size_t want = c->size < 65536 ? (size_t)c->size : 65536;
    for (;;) {
        free(a->dir); free(a->dname_at); free(a->dname_n); free(a->f);
        a->dname_at = NULL; a->dname_n = NULL; a->f = NULL;
        a->dir = malloc(want ? want : 1);
        a->dir_n = want;
        if (!a->dir) { sr_seterr(err, errlen, "cpacnt: out of memory"); cfree(a); return VG_ERR; }
        if (sr_rd(c, 0, a->dir, want) != VG_OK) { sr_seterr(err, errlen, "cpacnt: the archive does not read"); cfree(a); return VG_ERR; }
        int r = parse(a, c->size);
        if (r >= 0) { a->dir_n = (size_t)r; break; }
        if (r == -3) { sr_seterr(err, errlen, "cpacnt: out of memory"); cfree(a); return VG_ERR; }
        if (r == -2 || want == c->size || want >= DIR_MAX) { sr_seterr(err, errlen, "cpacnt: not a CPA .cnt archive (its directory does not read)"); cfree(a); return VG_ERR; }
        want = want * 4 > c->size ? (size_t)c->size : want * 4;
        if (want > DIR_MAX) want = DIR_MAX;
    }
    /* the pieces in archive order */
    uint32_t *ix = malloc((a->nf ? a->nf : 1) * sizeof *ix);
    a->p = calloc(a->nf ? a->nf : 1, sizeof *a->p);
    if (!ix || !a->p) { free(ix); sr_seterr(err, errlen, "cpacnt: out of memory"); cfree(a); return VG_ERR; }
    size_t m = 0;
    for (size_t i = 0; i < a->nf; ++i) { a->f[i].piece = UINT32_MAX; if (a->f[i].n) ix[m++] = (uint32_t)i; }
    for (size_t k = 1; k < m; ++k) {   /* insertion sort, stable (the archives met are in order: linear) */
        uint32_t v = ix[k];
        size_t j = k;
        while (j > 0 && (a->f[ix[j - 1]].off > a->f[v].off || (a->f[ix[j - 1]].off == a->f[v].off && a->f[ix[j - 1]].n > a->f[v].n))) { ix[j] = ix[j - 1]; --j; }
        ix[j] = v;
    }
    uint64_t end = a->dir_n, cat = 0;
    for (size_t k = 0; k < m; ++k) {
        cfile *f = &a->f[ix[k]];
        if (a->np && f->off == a->p[a->np - 1].off && f->n == a->p[a->np - 1].n) {
            if (f->key != a->p[a->np - 1].key) { free(ix); sr_seterr(err, errlen, "cpacnt: two files share bytes but not their key"); cfree(a); return VG_ERR; }
            f->piece = (uint32_t)(a->np - 1);
            continue;
        }
        if (f->off < end) { free(ix); sr_seterr(err, errlen, "cpacnt: a file's data at %llu overlaps another's or the directory", (unsigned long long)f->off); cfree(a); return VG_ERR; }
        if (f->key && f->n > SR_MAX_SEG) { free(ix); sr_seterr(err, errlen, "cpacnt: a masked file of more than %u bytes", SR_MAX_SEG); cfree(a); return VG_ERR; }
        cpiece *q = &a->p[a->np];
        q->off = f->off; q->n = f->n; q->key = f->key; q->content_at = cat;
        f->piece = (uint32_t)a->np++;
        cat += f->n;
        end = f->off + f->n;
    }
    free(ix);
    return VG_OK;
}

/* the engine's mask: byte i XORed with key[i mod 4], the last (n mod 4) bytes as they are (its own inverse) */
static void xmask(const unsigned char *src, unsigned char *dst, uint64_t n, uint32_t key)
{
    const uint64_t m = n - n % 4;
    for (uint64_t i = 0; i < n; ++i) dst[i] = i < m ? (unsigned char)(src[i] ^ (key >> (8 * (i % 4)))) : src[i];
}

/* ---- the generator ------------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_XOR || s->r_n != 0 || s->c_n != s->n) { sr_seterr(err, errlen, "cpacnt: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec; (void)err; (void)errlen;
    xmask(content, out, s->n, s->arg);
    return VG_OK;
}

static const sr_plugin SP = { "cpacnt", { 'V', 'G', 'C', 'P', 'C', 'N', '0', '1' }, 1, gen, NULL, NULL, g_check };

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

/* (arc-recmem, 12-23) the directory walked through a window first, nothing allocated: copen allocated 40 bytes for each
 * file the header's count says (up to 4 Mi of them: 80 MB for a 3,844-byte KeeperFX file) before reading one. The walk
 * is parse's over the most copen reads (the file, at most DIR_MAX), and with the files in archive order (every archive
 * met) it gives copen's and the tiling's answer itself: pieces of the same bytes share them (and their key), every
 * other piece starts where the one before ends, the first at the directory's end, the last ends at the archive's end. A
 * directory whose files are out of order goes on to copen as before, its count now known to be real. 1 or 0 decided
 * here, -1 to go on. */
static int cpacnt_walk(const vg_reader *c, const unsigned char *h)
{
    const uint64_t lim = c->size < DIR_MAX ? c->size : DIR_MAX;
    const uint32_t nd = rd32(h), nf = rd32(h + 4);
    if (nf > VG_MAX_MEMBERS) return 0;
    recwin w;
    if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    int rc = 0, sorted = 1, any = 0;
    uint64_t p = 11, first = 0, end = 0, po = 0, pn = 0;
    uint32_t pk = 0;
    const unsigned char *x;
    for (uint32_t i = 0; i < nd; ++i) {
        if (lim - p < 4 || !(x = recwin_at(&w, p, 4))) goto done;
        const uint32_t L = rd32(x);
        if (L == 0 || L > VG_MAX_PATH || lim - p - 4 < L) goto done;
        p += 4 + (uint64_t)L;
    }
    if (lim - p < 1) goto done;
    p += 1;
    int ok = 1;   /* (the answer while the files stay in order) */
    for (uint32_t i = 0; i < nf; ++i) {
        if (lim - p < 8 || !(x = recwin_at(&w, p, 8))) goto done;
        const int32_t di = (int32_t)rd32(x);
        const uint32_t L = rd32(x + 4);
        if (di < -1 || di >= (int32_t)nd || L == 0 || L > VG_MAX_PATH || lim - p - 8 < (uint64_t)L + 16) goto done;
        p += 8 + (uint64_t)L;
        if (!(x = recwin_at(&w, p, 16))) goto done;
        const uint32_t key = rd32(x);
        const uint64_t off = rd32(x + 8), n = rd32(x + 12);
        p += 16;
        if (off > c->size || n > c->size - off) goto done;
        if (!n || !sorted) continue;
        if (any && off == po && n == pn) { if (key != pk) ok = 0; continue; }   /* (the same bytes: one piece) */
        if (any && (off < po || (off == po && n < pn))) { sorted = 0; continue; }
        if (key && n > SR_MAX_SEG) ok = 0;
        if (!any) first = off;
        else if (off != end) ok = 0;   /* (an overlap refuses the archive, a gap the tiling) */
        any = 1; po = off; pn = n; pk = key; end = off + n;
    }
    rc = !sorted ? -1 : ok && (any ? first == p && end == c->size : p == c->size);
done:
    recwin_close(&w);
    return rc;
}

static int cpacnt_recognise(const vg_reader *c)
{
    unsigned char h[11];
    if (c->size < 11 || sr_rd(c, 0, h, 11) != VG_OK || h[8] > 1 || h[9] > 1 || rd32(h) > 65536 || rd32(h + 4) == 0) return 0;
    const int r = cpacnt_walk(c, h);
    if (r >= 0) return r;
    carc a;
    char err[8];
    if (copen(&a, c, err, sizeof err) != VG_OK) return 0;
    /* the files tile the archive from the directory's end: the layout every archive met has */
    uint64_t end = a.dir_n;
    int ok = 1;
    for (size_t i = 0; i < a.np; ++i) { if (a.p[i].off != end) ok = 0; end = a.p[i].off + a.p[i].n; }
    ok = ok && end == c->size;
    cfree(&a);
    return ok;
}

static int cpacnt_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    carc a;
    if (copen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    unsigned char *name = malloc(2 * VG_MAX_PATH + 2);
    if (!l || !name) { sr_seterr(err, errlen, "cpacnt: out of memory"); goto done; }
    const int masked = a.dir[8];
    const unsigned char key = a.dir[10];
    for (size_t i = 0; i < a.nf; ++i) {
        const cfile *f = &a.f[i];
        size_t k = 0;
        if (f->dir >= 0) {
            for (uint32_t j = 0; j < a.dname_n[f->dir]; ++j) name[k++] = (unsigned char)(a.dir[a.dname_at[f->dir] + j] ^ (masked ? key : 0));
            name[k++] = '\\';
        }
        for (uint32_t j = 0; j < f->name_n; ++j) name[k++] = (unsigned char)(a.dir[f->name_at + j] ^ (masked ? key : 0));
        uint64_t at = f->piece == UINT32_MAX ? 0 : a.p[f->piece].content_at;
        if (sr_list_add(l, name, k, at, f->n, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    free(name);
    sr_list_free(l);
    cfree(&a);
    return rc;
}

static int cpacnt_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    carc a;
    if (copen(&a, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nst = 0, nx = 0;
    unsigned char *src = NULL, *dec = NULL;
    size_t cap = 0;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    uint64_t pos = 0;
    for (size_t i = 0; i < a.np; ++i) {
        const cpiece *q = &a.p[i];
        if (sr_raw(b, c, pos, q->off - pos, err, errlen) != VG_OK) goto done;
        pos = q->off + q->n;
        if (!q->key) {
            if (sr_stored(b, c, q->off, q->n, err, errlen) != VG_OK) goto done;
            ++nst;
            continue;
        }
        if (q->n > cap) {
            free(src); free(dec);
            cap = (size_t)q->n;
            src = malloc(cap); dec = malloc(cap);
            if (!src || !dec) { sr_seterr(err, errlen, "cpacnt: out of memory"); goto done; }
        }
        if (sr_rd(c, q->off, src, (size_t)q->n) != VG_OK) { sr_seterr(err, errlen, "cpacnt: the archive does not read"); goto done; }
        xmask(src, dec, q->n, q->key);
        int r = sr_check(b, sr_build_count(b), K_XOR, q->key, src, q->n, dec, q->n, NULL, 0, err, errlen);
        if (r < 0) goto done;
        if (r && sr_put(b, K_XOR, q->key, q->n, dec, q->n, NULL, 0, err, errlen) != VG_OK) goto done;
        if (!r) { sr_seterr(err, errlen, "cpacnt: a masked file is not made again"); goto done; }
        ++nx;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "cpacnt: %llu files unmasked, %llu stored", (unsigned long long)nx, (unsigned long long)nst);
done:
    sr_build_free(b);
    free(src); free(dec);
    cfree(&a);
    return rc;
}

static uint64_t cpacnt_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *cpacnt_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int cpacnt_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void cpacnt_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs (12-21): Ubisoft CPA's .cnt archives ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t cpacnt_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_cpacnt = {
    VG_PLUGIN_ABI, "CPACNT", 1,
    "Ubisoft CPA .cnt archive (Rayman 2, Tonic Trouble Textures.cnt, Vignette.cnt): its files unmasked; record CPACNT/1",
    cpacnt_recognise, cpacnt_list, cpacnt_decode, cpacnt_encoded_size, cpacnt_encoder_open, cpacnt_encode, cpacnt_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cpacnt_record_kept
};

/* ---- record_kept (vgplugin.h): K_XOR (its key the arg, no record bytes) is exact ---- */
static uint64_t cpacnt_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
