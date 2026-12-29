/* is3z.c - the IS3Z format plugin, version 1 (vgplugin.h): InstallShield 3's "Z" archives (_SETUP.LIB on MechWarrior 2:
 * Mercenaries' disc; InstallShield 3's compressed setup archives), files PKWARE DCL imploded. Over the segment engine
 * (segrec.h); the streams are made again by PKWARE's implode (pkimp.h, dcl.h). It reads no side inputs.
 *
 * THE FORMAT (little-endian; checked on the real _SETUP.LIB). A 255-byte header: u32 13 5D 65 8C, ..., u16 the file
 * count at 12, u32 the archive's size at 18, u32 the directory table's offset at 41 and u32 its size at 45, u16 the
 * directory count at 49, u32 the file table's offset at 51 and u32 its size at 55. The files' streams back to back from
 * the header's end, then the directory table (per directory: u16 its file count, u16 its entry's size, u16 its name's
 * length, the name, padding to the entry's size), then the file table (per file: a byte, u16 its directory's index, u32
 * its size, u32 its stream's size, u32 its stream's offset, u32 a DOS date and time, u32 its attributes, u16 its entry's
 * size, 4 bytes, a byte the name's length, the name, padding to the entry's size), ending at the archive's end.
 *
 * CONTENT: every file exploded, in the order of their streams. MEMBERS: every file by its directory's name and its name
 * ('\' separating folders; sr_list's rules). SEGMENTS: the header, the bytes between streams and the tables RAW; each
 * stream CODED (kind 3: arg = mode | dictionary bits << 8, the record the bytes after implode's output, at most
 * PKI_TAIL_MAX) when implode makes it again, else KEEP (the per-member fallback); a stream that does not explode is
 * STORED (its member is the stream's bytes).
 *
 * RECORD: layout IS3Z/1, segrec.h's with the magic "VGIS3Z1\0" (no head). It never changes within this version.
 *
 * Recognised: the signature, the tables inside the file and ending at its end, every entry inside its table, every
 * stream inside the file after the header and before the tables, streams not overlapping. At most 65535 files.
 *
 * VERSION 2 (arc-implode, 12-29: the no-fallback ruling of 12-28) reads the same archives and keeps every exact path of
 * version 1: the header, the bytes between streams and the tables RAW; every stream PKWARE's implode makes again CODED
 * (kind 3, the same arg and the same tail of at most PKI_TAIL_MAX bytes after implode's output: the bits after the end
 * marker the coder's buffer held, layout). It keeps nothing SR_KEEP: a stream that explodes to the size its entry states
 * but that implode does not make again refuses the archive (a plugin gap, named in the refusal). A stream that does not
 * explode, or explodes to another size than its entry states, is DAMAGED AS SHIPPED: it is kept exactly as shipped, a
 * member of its own named "<its path>.dcl" whose bytes are the stream's (SR_STORED, in the content; version 1 kept a
 * stream that does not explode the same way under its own name, and one that explodes to another size SR_KEEP). The only
 * such stream in the library is Shadow Warrior's CENTRIC/DATA.Z 32\DATA\PROGRAM\NETSCAPE.EXE (Navigator 3.0): its entry
 * says 2,980,864 bytes (where the program's own section table ends), its stream explodes to 2,981,945, the 1,081 bytes
 * too many inside the program's .data section (its import, resource and relocation sections all start 1,081 bytes late).
 * The stream itself is damaged: without the 4 bytes C9 59 F8 3F at its offset 1,174,492 (of 1,463,523) it explodes to
 * exactly 2,980,864 bytes with every section where the table puts it, but implode of those bytes still differs from the
 * stream 37 bytes later, in bits damaged around that place (about 37 KB of the program's .data cannot be told from it).
 * Implode makes every byte of the stream before the damage, and its 4 KiB rounds after it fall where the true file's
 * would. See implode.md (12-29).
 * An EMPTY file's stream (its header and end marker: too short for PKWARE's reader, which reads a byte ahead, so version
 * 1 stored it) is an empty member made by the coded path when it is exactly implode's stream of no bytes.
 * RECORD: layout IS3Z/2, segrec.h's with the magic "VGIS3Z2\0" (no head); its encoder refuses a record with a kept
 * segment. record_kept: 0 (layout and parameters), UINT64_MAX when the record does not read as version 2's.
 * Seeking: each file's stream is a segment of its own; a read inside a stream runs that stream's implode from its start
 * (PKWARE's implode has no restart point inside a stream).
 */
#include "vgplugin.h"
#include "segrec.h"
#include "pkimp.h"

#include <stdlib.h>
#include <string.h>

#define WHO "is3z"
#define HDR 255u
#define K_IMP SR_CODED

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | le16(p + 2) << 16; }

typedef struct zf { uint64_t at, n, size; char name[1024]; size_t nn; } zf;
typedef struct dd {
    uint32_t n;
    zf *f;                         /* by stream offset */
    uint64_t tables;               /* where the tables begin */
} dd;

static void dd_free(dd *d) { free(d->f); memset(d, 0, sizeof *d); }

static int zf_cmp(const void *a, const void *b)
{
    const zf *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static int read_dd(const vg_reader *c, dd *d)
{
    memset(d, 0, sizeof *d);
    unsigned char h[HDR];
    if (c->size < HDR || sr_rd(c, 0, h, HDR) != VG_OK || le32(h) != 0x8C655D13u) return VG_ERR;
    uint32_t nf = le16(h + 12), nd = le16(h + 49);
    uint64_t dt = le32(h + 41), dsz = le32(h + 45), ft = le32(h + 51), fsz = le32(h + 55);
    if (nf == 0 || nd == 0 || dt < HDR || dt > c->size || dsz > c->size - dt || ft != dt + dsz || fsz != c->size - ft ||
        dsz > (16u << 20) || fsz > (16u << 20))
        return VG_ERR;
    unsigned char *t = malloc((size_t)(dsz + fsz) + 1);
    if (!t || sr_rd(c, dt, t, (size_t)(dsz + fsz)) != VG_OK) { free(t); return VG_ERR; }
    const unsigned char *dirs = t, *files = t + dsz;
    /* the directories' names */
    size_t *dat = calloc(nd, sizeof *dat), *dlen = calloc(nd, sizeof *dlen);
    d->f = calloc(nf, sizeof *d->f);
    int rc = VG_ERR;
    if (!dat || !dlen || !d->f) goto done;
    uint64_t p = 0;
    for (uint32_t i = 0; i < nd; ++i) {
        if (p + 6 > dsz) goto done;
        uint32_t es = le16(dirs + p + 2), nl = le16(dirs + p + 4);
        if (es < 6 || p + es > dsz || 6 + nl > es || nl > 512) goto done;
        dat[i] = (size_t)p + 6; dlen[i] = nl;
        p += es;
    }
    p = 0;
    for (uint32_t i = 0; i < nf; ++i) {
        if (p + 30 > fsz) goto done;
        const unsigned char *e = files + p;
        uint32_t di = le16(e + 1), el = le16(e + 23), nl = e[29];
        uint64_t sn = le32(e + 7), so = le32(e + 11);
        if (di >= nd || el < 30 + nl || p + el > fsz || so < HDR || so > dt || sn > dt - so || sn > SR_MAX_SEG) goto done;
        zf *f = &d->f[i];
        f->at = so; f->n = sn; f->size = le32(e + 3);
        if (dlen[di]) { memcpy(f->name, dirs + dat[di], dlen[di]); f->name[dlen[di]] = '\\'; f->nn = dlen[di] + 1; }
        memcpy(f->name + f->nn, e + 30, nl); f->nn += nl;
        p += el;
    }
    if (p != fsz) goto done;
    qsort(d->f, nf, sizeof *d->f, zf_cmp);
    for (uint32_t i = 1; i < nf; ++i) if (d->f[i].at < d->f[i - 1].at + d->f[i - 1].n) goto done;
    d->n = nf;
    d->tables = dt;
    rc = VG_OK;
done:
    free(t); free(dat); free(dlen);
    if (rc != VG_OK) dd_free(d);
    return rc;
}
/* ---- the generator ---- */

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    pki *w = pki_new();
    if (!w) sr_seterr(err, errlen, WHO ": out of memory");
    return w;
}
static void g_free(void *s) { pki_free(s); }
static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    const unsigned db = s->arg >> 8;
    if (s->kind != K_IMP || (s->arg & ~0xFF01u) || db < 4 || db > 6 || s->r_n > PKI_TAIL_MAX || s->r_n > s->n || s->n < 2) {
        sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    size_t keep = (size_t)(s->n - s->r_n), len;
    if (pki_implode(state, content, (size_t)s->c_n, s->arg & 1, s->arg >> 8, out, keep, &len) || len < keep) {
        sr_seterr(err, errlen, WHO ": implode does not make a stream again");
        return VG_ERR;
    }
    memcpy(out + keep, rec, (size_t)s->r_n);
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'I', 'S', '3', 'Z', '1', 0 }, 1, gen, g_new, g_free, g_check };

/* ---- the walk: each stream exploded (list and decode see the same) ---- */

typedef struct walk_cb {
    int (*file)(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded);
    void *u;
    int empty;   /* version 2: a stream too short to explode that is exactly implode's stream of no bytes is an empty file */
} walk_cb;

static int walk(const vg_reader *c, const dd *d, const walk_cb *k, char *err, size_t errlen)
{
    pki *w = pki_new();
    unsigned char *src = NULL, *dec = NULL;
    size_t deccap = 0;
    int rc = VG_ERR;
    if (!w) { sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    for (uint32_t i = 0; i < d->n; ++i) {
        uint64_t s = d->f[i].at, n = d->f[i].n;
        free(src);
        src = malloc(n ? (size_t)n : 1);
        if (!src || sr_rd(c, s, src, (size_t)n) != VG_OK) { sr_seterr(err, errlen, WHO ": a stream does not read"); goto done; }
        if (deccap < SR_MAX_SEG) { free(dec); deccap = SR_MAX_SEG; dec = malloc(deccap); }
        if (!dec) { sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
        size_t dn = 0;
        int ok = n >= 2 && src[0] <= 1 && src[1] >= 4 && src[1] <= 6 && pki_explode_n(w, src, (size_t)n, dec, deccap, &dn) == 0;
        if (!ok && k->empty && n >= 2 && src[0] <= 1 && src[1] >= 4 && src[1] <= 6) {
            size_t keep;
            ok = pki_match(w, src, (size_t)n, dec, 0, &keep) == 0;
            dn = 0;
        }
        if (k->file(k->u, i, src, (size_t)n, dec, ok ? dn : 0, ok)) goto done;
    }
    rc = VG_OK;
done:
    pki_free(w); free(src); free(dec);
    return rc;
}

/* list */
typedef struct lst { sr_list *l; const dd *d; uint64_t cat; char *err; size_t errlen; } lst;
static int l_file(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded)
{
    (void)src; (void)dec;
    lst *L = u;
    uint64_t size = exploded ? dn : n;
    if (sr_list_add(L->l, (const unsigned char *)L->d->f[i].name, L->d->f[i].nn, L->cat, size, L->err, L->errlen) != VG_OK) return 1;
    L->cat += size;
    return 0;
}

static int is3z_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 Z archive"); return VG_ERR; }
    lst L = { sr_list_new(), &d, 0, err, errlen };
    int rc = VG_ERR;
    if (!L.l) { sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    walk_cb k = { l_file, &L, 0 };
    if (walk(c, &d, &k, err, errlen) == VG_OK) rc = sr_list_emit(L.l, fn, user, err, errlen);
done:
    sr_list_free(L.l);
    dd_free(&d);
    return rc;
}

/* decode */
typedef struct dst { sr_build *b; const vg_reader *c; pki *w; char *err; size_t errlen; const dd *d; } dst;
static int d_file(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded)
{
    dst *D = u;
    uint64_t at = D->d->f[i].at, here = sr_build_at(D->b);              /* the bytes before this stream: raw */
    if (at > here && sr_raw(D->b, D->c, here, at - here, D->err, D->errlen) != VG_OK) return 1;
    if (!exploded) return sr_stored(D->b, D->c, sr_build_at(D->b), n, D->err, D->errlen) != VG_OK;
    size_t keep;
    if (pki_match(D->w, src, n, dec, dn, &keep) == 0) {
        const uint32_t arg = (uint32_t)src[0] | (uint32_t)src[1] << 8;
        int r = sr_check(D->b, sr_build_count(D->b), K_IMP, arg, src, n, dec, dn, src + keep, n - keep, D->err, D->errlen);
        if (r < 0) return 1;
        if (r) return sr_put(D->b, K_IMP, arg, n, dec, dn, src + keep, n - keep, D->err, D->errlen) != VG_OK;
    }
    return sr_keep(D->b, src, n, dec, dn, D->err, D->errlen) != VG_OK;
}

static int is3z_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    dd d;
    if (err && errlen) err[0] = 0;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 Z archive"); return VG_ERR; }
    dst D = { sr_build_new(&SP, content, record, NULL, 0, err, errlen), c, pki_new(), err, errlen, &d };
    int rc = VG_ERR;
    if (!D.b || !D.w) { if (D.b) sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    walk_cb k = { d_file, &D, 0 };
    if (walk(c, &d, &k, err, errlen) != VG_OK) goto done;
    if (sr_raw(D.b, c, sr_build_at(D.b), c->size - sr_build_at(D.b), err, errlen) != VG_OK) goto done;   /* the tables */
    rc = sr_finish(D.b, c->size, err, errlen);
done:
    sr_build_free(D.b);
    pki_free(D.w);
    dd_free(&d);
    return rc;
}

static int is3z_recognise(const vg_reader *c)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) return 0;
    dd_free(&d);
    return 1;
}

static uint64_t is3z_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *is3z_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int is3z_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void is3z_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t is3z_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_is3z = {
    VG_PLUGIN_ABI, "IS3Z", 1,
    "InstallShield 3 Z archive (_SETUP.LIB): the files exploded, made again by PKWARE's implode",
    is3z_recognise, is3z_list, is3z_decode, is3z_encoded_size, is3z_encoder_open, is3z_encode, is3z_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = is3z_record_kept
};

/* ---- record_kept (vgplugin.h): K_IMP is PKWARE's implode with the stream's mode, its record the few bytes after the
 * end marker (layout): exact; SR_KEEP (an InstallShield 3 stream implode does not make) keeps its bytes ---- */
static uint64_t is3z_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }

/* ==== version 2 (arc-implode, 12-29): no fallback; damaged streams kept as shipped ("<path>.dcl") ==================== */

static const sr_plugin SP2 = { WHO, { 'V', 'G', 'I', 'S', '3', 'Z', '2', 0 }, 1, gen, g_new, g_free, g_check };

/* damaged as shipped: the stream does not explode, or explodes to another size than its entry states */
static int damaged(const zf *f, size_t dn, int exploded) { return !exploded || (uint64_t)dn != f->size; }

static int too_big(const dd *d, char *err, size_t errlen)
{
    for (uint32_t i = 0; i < d->n; ++i)
        if (d->f[i].size > SR_MAX_SEG) { sr_seterr(err, errlen, WHO ": a file states more than 64 MiB"); return 1; }
    return 0;
}

static int l2_file(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded)
{
    (void)src; (void)dec;
    lst *L = u;
    const zf *f = &L->d->f[i];
    char nm[sizeof f->name + 4];
    size_t nn = f->nn;
    uint64_t size = dn;
    memcpy(nm, f->name, nn);
    if (damaged(f, dn, exploded)) { memcpy(nm + nn, ".dcl", 4); nn += 4; size = n; }
    if (sr_list_add(L->l, (const unsigned char *)nm, nn, L->cat, size, L->err, L->errlen) != VG_OK) return 1;
    L->cat += size;
    return 0;
}

static int is3z2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dd d;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 Z archive"); return VG_ERR; }
    lst L = { sr_list_new(), &d, 0, err, errlen };
    int rc = VG_ERR;
    if (!L.l) { sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (too_big(&d, err, errlen)) goto done;
    walk_cb k = { l2_file, &L, 1 };
    if (walk(c, &d, &k, err, errlen) == VG_OK) rc = sr_list_emit(L.l, fn, user, err, errlen);
done:
    sr_list_free(L.l);
    dd_free(&d);
    return rc;
}

static int d2_file(void *u, uint32_t i, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, int exploded)
{
    dst *D = u;
    const zf *f = &D->d->f[i];
    uint64_t at = f->at, here = sr_build_at(D->b);                     /* the bytes before this stream: raw */
    if (at > here && sr_raw(D->b, D->c, here, at - here, D->err, D->errlen) != VG_OK) return 1;
    if (damaged(f, dn, exploded)) return sr_stored(D->b, D->c, sr_build_at(D->b), n, D->err, D->errlen) != VG_OK;
    size_t keep;
    if (pki_match(D->w, src, n, dec, dn, &keep) == 0) {
        const uint32_t arg = (uint32_t)src[0] | (uint32_t)src[1] << 8;
        int r = sr_check(D->b, sr_build_count(D->b), K_IMP, arg, src, n, dec, dn, src + keep, n - keep, D->err, D->errlen);
        if (r < 0) return 1;
        if (r) return sr_put(D->b, K_IMP, arg, n, dec, dn, src + keep, n - keep, D->err, D->errlen) != VG_OK;
    }
    sr_seterr(D->err, D->errlen, WHO ": the stream of %.*s (%llu bytes) is not one PKWARE's implode makes again (a plugin gap; "
              "version 2 keeps no stream)", (int)f->nn, f->name, (unsigned long long)n);
    return 1;
}

static int is3z2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    dd d;
    if (err && errlen) err[0] = 0;
    if (read_dd(c, &d) != VG_OK) { sr_seterr(err, errlen, WHO ": not an InstallShield 3 Z archive"); return VG_ERR; }
    dst D = { NULL, c, NULL, err, errlen, &d };
    int rc = VG_ERR;
    if (too_big(&d, err, errlen)) goto done;
    D.b = sr_build_new(&SP2, content, record, NULL, 0, err, errlen);
    D.w = pki_new();
    if (!D.b || !D.w) { if (D.b) sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    walk_cb k = { d2_file, &D, 1 };
    if (walk(c, &d, &k, err, errlen) != VG_OK) goto done;
    if (sr_raw(D.b, c, sr_build_at(D.b), c->size - sr_build_at(D.b), err, errlen) != VG_OK) goto done;   /* the tables */
    rc = sr_finish(D.b, c->size, err, errlen);
done:
    sr_build_free(D.b);
    pki_free(D.w);
    dd_free(&d);
    return rc;
}

static uint64_t is3z2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *is3z2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP2, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, WHO ": an IS3Z/2 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

/* record_kept: every segment of an IS3Z/2 record is layout (RAW, STORED) or implode's parameters (kind 3: the stream's
 * mode, dictionary size and tail); a record with a kept segment does not read as version 2's (UINT64_MAX) */
static uint64_t is3z2_record_kept(const vg_reader *record)
{
    sr_seg *s = NULL;
    uint64_t ns = 0;
    if (sr_record_segs(&SP2, record, &s, &ns) != VG_OK) return UINT64_MAX;
    for (uint64_t i = 0; i < ns; ++i) if (s[i].kind == SR_KEEP) { free(s); return UINT64_MAX; }
    free(s);
    return sr_record_kept(&SP2, record, 1u, NULL);
}

const vg_plugin vg_plugin_is3z2 = {
    VG_PLUGIN_ABI, "IS3Z", 2,
    "InstallShield 3 Z archive (_SETUP.LIB, DATA.Z): the files exploded, made again by PKWARE's implode; damaged streams kept as shipped; no fallback",
    is3z_recognise, is3z2_list, is3z2_decode, is3z2_encoded_size, is3z2_encoder_open, is3z_encode, is3z_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = is3z2_record_kept
};
